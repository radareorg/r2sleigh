//! The preparation pool: pure tasks on workers, each key gathered and finished once on the database
//! thread in the workers' order, so gathers must commute (doc/adr-cold-closure.md, D695 as built).

use std::collections::{BTreeMap, BTreeSet};
use std::panic::AssertUnwindSafe;

/// What the database thread gathered for one key: a task for a worker, or the key's result where
/// nothing is left to run.
pub enum Step<T, R> {
    Run(T),
    Done(R),
}

/// A worker's stack: the main thread's under Linux's default `RLIMIT_STACK`, where r2s runs the
/// database, so a read that fits at W = 1 fits on a worker (an overflow aborts, never refuses).
pub const WORKER_STACK: usize = 8 << 20;

/// W workers, started by the first batch with a task to run; at W = 1 none, and each task runs on
/// the database thread in queue order.
pub struct Pool {
    width: usize,
    /// The workers, a resource and no program fact, or why the system refused them: then every
    /// batch runs on this thread, and the refusal is the caller's to state.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            cache_outside_query_database,
            reason = "the workers are a resource, no program fact"
        )
    )]
    workers: std::cell::OnceCell<Result<rayon::ThreadPool, rayon::ThreadPoolBuildError>>,
    /// How many of the first workers a pinned batch ran on: warm, their heaps already paid.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            cache_outside_query_database,
            reason = "the workers' schedule, no program fact"
        )
    )]
    warm: std::cell::Cell<usize>,
    /// Whether an `on_first` batch is live: its first workers wait in `pull` for its tasks alone.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            cache_outside_query_database,
            reason = "the workers' schedule, no program fact"
        )
    )]
    pinning: std::cell::Cell<bool>,
    apart: Apart,
}

/// How decoding batches go to workers: by their work, or, under `pool_faults`, for a test of the
/// workers' path on a small program, over every worker a batch has items for (D696, D767).
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Apart {
    #[default]
    ByWork,
    #[cfg(feature = "pool_faults")]
    Everywhere,
    /// As `Everywhere`, every worker's decoder refused: each row is taken here.
    #[cfg(feature = "pool_faults")]
    Unloaded,
    /// As `Everywhere`, every worker's read missing a question: each row is taken here.
    #[cfg(feature = "pool_faults")]
    Missed,
}

impl Apart {
    /// Whether the `Missed` test mode refuses every worker's read; never without `pool_faults`.
    pub(crate) const fn misses(self) -> bool {
        #[cfg(feature = "pool_faults")]
        return matches!(self, Self::Missed);
        #[cfg(not(feature = "pool_faults"))]
        false
    }

    /// Whether the `Unloaded` test mode refuses every worker's decoder; never without `pool_faults`.
    const fn unloads(self) -> bool {
        #[cfg(feature = "pool_faults")]
        return matches!(self, Self::Unloaded);
        #[cfg(not(feature = "pool_faults"))]
        false
    }

    /// A worker's own decoder of `profile`'s shared specification, certifying as the database
    /// thread's is, so its walk's lift is the capture's and no seal decodes again (D716, D719).
    pub fn load(
        self,
        profile: r2sleigh_lift::TrustedSleighProfile,
    ) -> Option<r2sleigh_lift::Disassembler> {
        let load = r2sleigh_lift::Disassembler::shared_trusted_profile;
        (!self.unloads()).then(|| load(profile).ok()).flatten()
    }
}

/// The fewest cold workers a decoding batch wakes, each a [`COLD_US`] share: at four, a cold start
/// beside a share is at most half the serial work (D696, D765).
pub const MARGIN: usize = 4;

/// A cold worker's share, in µs of a batch's estimated work: what repays its first heap pages
/// (2 to 31 MB measured) as well as its handoff (D765).
pub(crate) const COLD_US: u64 = 80_000;

/// A warm worker's share: four handoffs (0.25 ms each on two to four workers), so its handoff is
/// at most a quarter of its work; it holds no new heap (D765).
pub(crate) const WARM_US: u64 = 1_000;

// Item costs and these shares are medians measured on one shared 64-core host (D765, its ADR
// section): retune them where a host's handoff, heap or item cost moves.

/// The most workers a decoding batch is pinned to: survey walls stop falling past 8 to 16, each
/// holding a decoder of the one shared specification (D719). A schedule, never a bound (D696).
pub const DECODERS: usize = 16;

/// The widest default pool: past it CI's timed cases gain no wall and pay RSS (D784, its sweep in
/// doc/adr-cold-closure.md "Preparation's default width"). A width asked for is never capped.
pub const PAYING: usize = 16;

/// The default width on a host reporting `cores`: one where it reports none, at most [`PAYING`].
pub fn default_width(cores: Option<std::num::NonZeroUsize>) -> usize {
    cores.map_or(1, |cores| cores.get().min(PAYING))
}

impl Pool {
    /// A pool of `width` workers, which is a resource and never an analysis bound (D695).
    pub fn new(width: usize) -> Result<Self, crate::Refusal> {
        if width == 0 {
            return Err(crate::Refusal::NoWorkers);
        }
        Ok(Self {
            width,
            workers: std::cell::OnceCell::new(),
            warm: std::cell::Cell::new(0),
            pinning: std::cell::Cell::new(false),
            apart: Apart::ByWork,
        })
    }

    /// How decoding batches go to workers.
    pub const fn apart(&self) -> Apart {
        self.apart
    }

    #[doc(hidden)]
    pub fn set_apart(&mut self, apart: Apart) {
        self.apart = apart;
    }

    pub const fn width(&self) -> usize {
        self.width
    }

    /// A decoding batch's parts, `items` of `item_us` each: one per [`COLD_US`] where [`MARGIN`]
    /// fill, else the warm workers at [`WARM_US`] each; at most W and [`DECODERS`] (D696, D765).
    pub fn spread(&self, items: usize, item_us: u64) -> usize {
        if self.apart != Apart::ByWork {
            return items.clamp(1, self.width.min(DECODERS));
        }
        let work = u64::try_from(items)
            .unwrap_or(u64::MAX)
            .saturating_mul(item_us);
        let share = |each: u64| usize::try_from(work / each).unwrap_or(usize::MAX);
        let cold = Some(share(COLD_US)).filter(|cold| *cold >= MARGIN);
        let warm = self.warm.get().min(share(WARM_US));
        (cold.unwrap_or(1).max(warm)).clamp(1, self.width.min(DECODERS))
    }

    /// Why the workers did not start, where the system refused them (a thread or address-space
    /// limit): every batch since ran on one thread.
    pub fn refused(&self) -> Option<&rayon::ThreadPoolBuildError> {
        self.workers.get()?.as_ref().err()
    }

    /// The workers, started the first time; none at W = 1 or where the system refuses them.
    fn workers(&self) -> Option<&rayon::ThreadPool> {
        if self.width == 1 {
            return None;
        }
        let workers = self.workers.get_or_init(|| {
            let builder = rayon::ThreadPoolBuilder::new().num_threads(self.width);
            let builder = builder.stack_size(WORKER_STACK);
            let builder = builder.start_handler(|_| crate::allocation::worker_started());
            builder.thread_name(|_| "r2s-worker".to_owned()).build()
        });
        workers.as_ref().ok()
    }

    /// From `roots`, each key gathered and finished here once in the workers' order, the keys a
    /// finish names queued; `O(keys + edges)`. One taken early (`Results::take`) finishes `None`.
    pub fn breadth_first<K, T, R>(
        &self,
        roots: impl IntoIterator<Item = K>,
        results: &Results<R>,
        mut gather: impl FnMut(usize, &K) -> Step<T, R>,
        run: impl Fn(T) -> R + Sync,
        mut finish: impl FnMut(&K, Option<R>) -> Vec<K>,
    ) where
        K: Ord + Clone,
        T: Send,
        R: Send,
    {
        let mut queue = Queue::of(roots);
        let width = (results.first).map_or(self.width, |first| first.min(self.width.min(DECODERS)));
        // A batch asked inside a live `on_first` one runs here: those workers serve only that one.
        let pinned = results.first.is_some() && self.pinning.get();
        let Some(workers) = self.workers().filter(|_| width >= 2 && !pinned) else {
            return here(&mut queue, &mut gather, &run, &mut finish);
        };
        let window = Window::of(queue, width);
        if results.first.is_none() {
            return workers.in_place_scope(|scope| {
                let mut hand = |place, task| results.spawn(scope, place, task, &run);
                window.drive(results, &mut gather, &mut hand, &mut finish);
            });
        }
        self.warm.set(self.warm.get().max(width));
        let _live = Pinning::of(&self.pinning);
        let (handed, pulled) = std::sync::mpsc::channel::<(usize, T)>();
        let (pulled, run, sent) = (&std::sync::Mutex::new(pulled), &run, &results.sent);
        workers.in_place_scope(|scope| {
            // Each of the first workers pulls tasks until the batch drops `handed`.
            scope.spawn_broadcast(move |_, worker| {
                _ = (worker.index() < width).then(|| pull(pulled, run, sent))
            });
            let handed = handed;
            let mut hand = |place, task| {
                results.register(place);
                // A worker pulls it before the batch ends: the send cannot fail.
                let _ = handed.send((place, task));
            };
            window.drive(results, &mut gather, &mut hand, &mut finish);
        });
    }

    /// `parts` tasks on the first `parts` workers, each gathered here, their results in part order,
    /// all held until the last ends (return what is kept, D759); a panic unwinds here (D696).
    pub fn runs<T: Send, R: Send>(
        &self,
        parts: usize,
        mut gather: impl FnMut(usize) -> T,
        run: impl Fn(T) -> R + Sync,
    ) -> Vec<R> {
        let mut ran = BTreeMap::new();
        self.breadth_first(
            0..parts,
            &Results::on_first(parts),
            |_, part| Step::Run(gather(*part)),
            run,
            |part, result| {
                ran.insert(*part, result.expect("no part's result is taken early"));
                Vec::new()
            },
        );
        ran.into_values().collect()
    }
}

/// Marks an `on_first` batch live until it ends, however it ends.
struct Pinning<'a>(&'a std::cell::Cell<bool>);

impl<'a> Pinning<'a> {
    fn of(live: &'a std::cell::Cell<bool>) -> Self {
        live.set(true);
        Self(live)
    }
}

impl Drop for Pinning<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

/// The tasks a batch hands its first workers, by place, each pulled by one of them.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        cache_outside_query_database,
        reason = "one batch's tasks in flight, no program fact"
    )
)]
type Pulled<T> = std::sync::Mutex<std::sync::mpsc::Receiver<(usize, T)>>;

/// One of a batch's first workers: run each task it pulls until the batch drops the sender.
fn pull<T, R>(
    pulled: &Pulled<T>,
    run: &(impl Fn(T) -> R + Sync),
    sent: &std::sync::mpsc::Sender<Sent<R>>,
) {
    let next = || pulled.lock().ok().and_then(|pulled| pulled.recv().ok());
    while let Some((place, task)) = next() {
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| run(task)));
        // The receiver outlives the batch: the send cannot fail.
        let _ = sent.send((place, result));
        crate::allocation::task_ended();
    }
}

/// Each key of `queue` gathered, run and finished on this thread, in queue order.
fn here<K: Ord + Clone, T, R>(
    queue: &mut Queue<K>,
    gather: &mut impl FnMut(usize, &K) -> Step<T, R>,
    run: &impl Fn(T) -> R,
    finish: &mut impl FnMut(&K, Option<R>) -> Vec<K>,
) {
    while let Some((place, key)) = queue.next() {
        let result = match gather(place, &key) {
            Step::Run(task) => run(task),
            Step::Done(result) => result,
        };
        queue.extend(finish(&key, Some(result)));
    }
}

/// `items` in `parts` runs of consecutive items, the earlier runs one longer where they do not
/// divide evenly. `O(items)`.
pub fn parts<T>(items: impl IntoIterator<Item = T>, parts: usize) -> Vec<Vec<T>> {
    let items = items.into_iter().collect::<Vec<_>>();
    let parts = parts.clamp(1, items.len().max(1));
    let (each, longer) = (items.len() / parts, items.len() % parts);
    let mut items = items.into_iter();
    (0..parts)
        .map(|part| {
            (&mut items)
                .take(each + usize::from(part < longer))
                .collect()
        })
        .collect()
}

/// What a worker sends back: the place of its key in the queue, and its task's result or panic.
type Sent<R> = (usize, std::thread::Result<R>);

/// The results of the tasks a batch spawned, by their keys' places: each taken once, at its key's
/// turn or before it, on the database thread (D695).
pub struct Results<R> {
    /// Where its batch runs every task on the first workers alone, how many (D696).
    first: Option<usize>,
    sent: std::sync::mpsc::Sender<Sent<R>>,
    received: std::sync::mpsc::Receiver<Sent<R>>,
    /// Each place spawned and not taken: `None` until its result is here.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            cache_outside_query_database,
            reason = "one batch's results in flight, no program fact"
        )
    )]
    places: std::cell::RefCell<BTreeMap<usize, Option<std::thread::Result<R>>>>,
    /// How many places hold `None`: tasks spawned that have not sent their result.
    running: std::cell::Cell<usize>,
    /// The places spawned whose result arrived, or was taken, and that are not finished.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            cache_outside_query_database,
            reason = "one batch's schedule, no program fact"
        )
    )]
    arrived: std::cell::RefCell<BTreeSet<usize>>,
}

impl<R> Default for Results<R> {
    fn default() -> Self {
        let (sent, received) = std::sync::mpsc::channel();
        Self {
            first: None,
            sent,
            received,
            places: std::cell::RefCell::default(),
            running: std::cell::Cell::new(0),
            arrived: std::cell::RefCell::default(),
        }
    }
}

impl<R> Results<R> {
    /// A batch's results whose every task runs on its first `first` workers alone (at most W and
    /// [`DECODERS`]): the workers that ever decode are the first a batch spread over (D696).
    pub fn on_first(first: usize) -> Self {
        Self {
            first: Some(first),
            ..Self::default()
        }
    }

    /// The result of the task spawned at `place`, waiting on the workers until it is here; `None`
    /// where no task was spawned there or it was taken.
    pub fn take(&self, place: usize) -> Option<std::thread::Result<R>> {
        while self.places.borrow().get(&place)?.is_none() {
            self.receive(true);
        }
        self.places.borrow_mut().remove(&place).flatten()
    }

    /// The result that arrived at `place`, taken; a task's panic unwinds here.
    fn arrived_at(&self, place: usize) -> Option<R> {
        self.arrived.borrow_mut().remove(&place);
        self.take(place)
            .map(|result| result.unwrap_or_else(|payload| std::panic::resume_unwind(payload)))
    }

    /// File every result the workers have sent; where `wait`, wait for one first.
    fn receive(&self, wait: bool) {
        let mut next = match wait {
            true => Some(self.received.recv().expect("each task sends its result")),
            false => self.received.try_recv().ok(),
        };
        while let Some((done, result)) = next {
            if let Some(slot) = self.places.borrow_mut().get_mut(&done) {
                *slot = Some(result);
                self.running.set(self.running.get() - 1);
                self.arrived.borrow_mut().insert(done);
            }
            next = self.received.try_recv().ok();
        }
    }

    /// A task at `place` handed to a worker, its result awaited.
    fn register(&self, place: usize) {
        self.places.borrow_mut().insert(place, None);
        self.running.set(self.running.get() + 1);
    }

    /// Run `task` on a worker of `scope`, which sends its result back as `place`'s.
    fn spawn<'s, T: Send + 's>(
        &self,
        scope: &rayon::Scope<'s>,
        place: usize,
        task: T,
        run: &'s (impl Fn(T) -> R + Sync),
    ) where
        R: Send + 's,
    {
        self.register(place);
        let sent = self.sent.clone();
        scope.spawn(move |_| {
            let result = std::panic::catch_unwind(AssertUnwindSafe(|| run(task)));
            // The receiver is gone only where this thread unwinds: nothing reads it.
            let _ = sent.send((place, result));
            crate::allocation::task_ended();
        });
    }
}

/// The queue on workers: the keys gathered and not yet finished.
struct Window<K, R> {
    queue: Queue<K>,
    width: usize,
    /// Results a gather gave with no task, by place.
    done: BTreeMap<usize, R>,
    /// How many keys are gathered.
    gathered: usize,
}

impl<K: Ord + Clone, R: Send> Window<K, R> {
    fn of(queue: Queue<K>, width: usize) -> Self {
        Self {
            queue,
            width,
            done: BTreeMap::new(),
            gathered: 0,
        }
    }

    /// Finish each key as its result arrives, gather (and `hand` on) the next while fewer than `width`
    /// run, a panic unwinding at its finish; each step finishes, gathers or waits, so it ends.
    fn drive<T>(
        mut self,
        results: &Results<R>,
        gather: &mut impl FnMut(usize, &K) -> Step<T, R>,
        hand: &mut impl FnMut(usize, T),
        finish: &mut impl FnMut(&K, Option<R>) -> Vec<K>,
    ) {
        let mut finished = 0;
        loop {
            results.receive(false);
            let arrived = results.arrived.borrow().first().copied();
            let here = self.done.first_key_value().map(|(at, _)| *at);
            if let Some(at) = here.into_iter().chain(arrived).min() {
                let key = self.queue.keys[at].clone();
                let result = self.done.remove(&at).or_else(|| results.arrived_at(at));
                self.queue.extend(finish(&key, result));
                finished += 1;
            } else if self.gathered < self.queue.keys.len() && results.running.get() < self.width {
                let at = self.gathered;
                self.gathered += 1;
                match gather(at, &self.queue.keys[at].clone()) {
                    Step::Done(result) => _ = self.done.insert(at, result),
                    Step::Run(task) => hand(at, task),
                }
            } else if finished == self.queue.keys.len() {
                return;
            } else {
                results.receive(true);
            }
        }
    }
}

/// Keys in the order they joined, each once.
struct Queue<K> {
    keys: Vec<K>,
    seen: BTreeSet<K>,
    next: usize,
}

impl<K: Ord + Clone> Queue<K> {
    fn of(roots: impl IntoIterator<Item = K>) -> Self {
        let mut queue = Self {
            keys: Vec::new(),
            seen: BTreeSet::new(),
            next: 0,
        };
        queue.extend(roots);
        queue
    }

    fn extend(&mut self, keys: impl IntoIterator<Item = K>) {
        for key in keys {
            if self.seen.insert(key.clone()) {
                self.keys.push(key);
            }
        }
    }

    /// The next key and its place.
    fn next(&mut self) -> Option<(usize, K)> {
        let key = self.keys.get(self.next).cloned()?;
        self.next += 1;
        Some((self.next - 1, key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every core up to the width measured to pay, and no further: a wider host gets no more (D784).
    #[test]
    fn the_default_is_every_core_up_to_the_paying_width() {
        let at = |cores| default_width(std::num::NonZeroUsize::new(cores));
        let widths = [0, 1, PAYING - 1, PAYING, PAYING + 1, 88, usize::MAX].map(at);
        assert_eq!(widths, [1, 1, PAYING - 1, PAYING, PAYING, PAYING, PAYING]);
    }

    /// Keys 1..=n, each naming 2k and 2k + 1: the order every gather and finish takes.
    fn traced(width: usize, n: u32) -> (Vec<u32>, Vec<u32>, Vec<u64>) {
        let pool = Pool::new(width).expect("a pool");
        let (mut gathers, mut finishes, mut results) = (Vec::new(), Vec::new(), Vec::new());
        pool.breadth_first(
            [1u32],
            &Results::default(),
            |_, key| {
                gathers.push(*key);
                match key % 3 {
                    0 => Step::Done(u64::from(*key)),
                    _ => Step::Run(*key),
                }
            },
            // Later keys finish sooner, so a worker's order is not the queue's.
            |key| {
                std::thread::sleep(std::time::Duration::from_micros(u64::from(n - key.min(n))));
                u64::from(key) * 10
            },
            |key, result| {
                finishes.push(*key);
                results.push(result.expect("nothing takes a result early"));
                [2 * key, 2 * key + 1]
                    .into_iter()
                    .filter(|next| *next <= n)
                    .collect()
            },
        );
        (gathers, finishes, results)
    }

    #[test]
    fn every_width_gathers_and_finishes_each_key_once() {
        let mut one = traced(1, 200);
        // At W = 1 in queue order.
        assert_eq!(one.0, (1..=200).collect::<Vec<_>>());
        assert_eq!(one.0, one.1);
        one.2.sort_unstable();
        for width in [2, 4, 16] {
            let (mut gathers, mut finishes, mut results) = traced(width, 200);
            gathers.sort_unstable();
            finishes.sort_unstable();
            results.sort_unstable();
            assert_eq!((gathers, finishes, results), one, "W = {width}");
        }
    }

    #[test]
    fn a_batch_on_the_first_workers_runs_on_none_other_and_finishes_each_key_once() {
        for (width, first) in [(1, 4), (4, 1), (4, 2), (16, 3), (64, 16)] {
            let pool = Pool::new(width).expect("a pool");
            let mut finished = Vec::new();
            pool.breadth_first(
                [1u32],
                &Results::on_first(first),
                |_, key| Step::Run(*key),
                |key| (key, rayon::current_thread_index()),
                |key, result| {
                    finished.push(result.expect("nothing takes a result early"));
                    (2 * key..=2 * key + 1)
                        .filter(|next| *next <= 100)
                        .collect()
                },
            );
            finished.sort_unstable();
            let keys = finished.iter().map(|(key, _)| *key);
            assert_eq!(keys.collect::<Vec<_>>(), (1..=100).collect::<Vec<_>>());
            let on = finished.iter().map(|(_, worker)| *worker);
            let here = width == 1 || first < 2;
            assert!(on.into_iter().all(|worker| match here {
                true => worker.is_none(),
                false => worker.is_some_and(|worker| worker < first),
            }));
        }
        // A part's panic unwinds where the batch was asked.
        let pool = Pool::new(4).expect("a pool");
        let caught = std::panic::catch_unwind(AssertUnwindSafe(|| {
            pool.runs(
                3,
                |part| part,
                |part| assert_ne!(part, 1, "a defect in part 1"),
            )
        }));
        assert!(caught.is_err());
    }

    #[test]
    fn a_batch_on_the_first_workers_asked_inside_one_runs_here() {
        // The outer batch's workers wait for its tasks alone: an inner one would never run.
        let pool = Pool::new(4).expect("a pool");
        let mut inner = Vec::new();
        pool.breadth_first(
            [0u32, 1],
            &Results::on_first(2),
            |_, key| Step::Run(*key),
            |key| key,
            |_, _| {
                inner.push(pool.runs(2, |part| part, |_| rayon::current_thread_index()));
                Vec::new()
            },
        );
        assert_eq!(inner, [[None, None], [None, None]]);
        // Once it ends, a batch goes to the workers again.
        let after = pool.runs(2, |part| part, |_| rayon::current_thread_index());
        assert!(
            after
                .iter()
                .all(|worker| worker.is_some_and(|worker| worker < 2))
        );
    }

    /// Recurse through `depth` frames of 64 KiB each.
    fn deep(depth: usize) -> u8 {
        let frame = std::hint::black_box([depth as u8; 64 << 10]);
        match depth {
            0 => frame[0],
            _ => deep(depth - 1).wrapping_add(frame[1]),
        }
    }

    #[test]
    fn a_batch_spreads_only_as_far_as_its_work_repays_and_parts_keep_its_order() {
        let pool = Pool::new(8).expect("a pool");
        assert_eq!(pool.spread(0, 160), 1);
        // Less than four cold shares wakes no worker: the database thread reads it.
        assert_eq!(pool.spread(4 * 500 - 1, 160), 1);
        assert_eq!(pool.spread(4 * 500, 160), 4);
        assert_eq!(pool.spread(1 << 20, 160), 8);
        let wide = Pool::new(64).expect("a pool");
        assert_eq!(wide.spread(1 << 20, 160), DECODERS);
        // Once four workers ran a pinned batch, a smaller one takes them at a warm share each.
        assert_eq!(wide.runs(4, |part| part, |part| part), [0, 1, 2, 3]);
        assert_eq!(wide.spread(500, 160), 4);
        assert_eq!(wide.spread(13, 160), 2);
        assert_eq!(wide.spread(6, 160), 1);
        assert_eq!(parts(0..7, 3), [vec![0, 1, 2], vec![3, 4], vec![5, 6]]);
        assert_eq!(parts(0..2, 5), [vec![0], vec![1]]);
        assert_eq!(parts(std::iter::empty::<u8>(), 3), [Vec::<u8>::new()]);
    }

    #[test]
    fn a_worker_holds_what_the_database_thread_does() {
        // 3 MiB of frames or more: past a default 2 MiB thread, inside the main thread's 8 MiB.
        let pool = Pool::new(4).expect("a pool");
        let mut results = Vec::new();
        pool.breadth_first(
            [48usize],
            &Results::default(),
            |_, &depth| Step::Run(depth),
            deep,
            |_, result| {
                results.push(result);
                Vec::new()
            },
        );
        assert_eq!(results.len(), 1);
    }

    /// Keys 0..4, the gather of key 3 taking key 1's result before key 1 is finished; on workers
    /// keys 0 and 1 run until key 3 is gathered, so neither is finished first.
    fn taken_early(width: usize) -> (Vec<Option<u32>>, Option<u32>) {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let pool = Pool::new(width).expect("a pool");
        let results = Results::default();
        let last = AtomicBool::new(width == 1);
        let (mut early, mut finished) = (None, Vec::new());
        pool.breadth_first(
            [0u32, 1, 2, 3],
            &results,
            |place, key| {
                if *key == 3 {
                    last.store(true, SeqCst);
                    early = results.take(1).map(|result| result.expect("no panic"));
                }
                assert_eq!(place, *key as usize);
                Step::Run(*key)
            },
            |key| {
                while key < 2 && !last.load(SeqCst) {
                    std::thread::yield_now();
                }
                key * 10
            },
            |_, result| {
                finished.push(result);
                Vec::new()
            },
        );
        finished.sort_unstable();
        (finished, early)
    }

    #[test]
    fn a_result_taken_before_its_turn_is_finished_as_taken() {
        // At W = 1 key 1 is finished before key 3 is gathered: nothing is left to take.
        assert_eq!(
            taken_early(1),
            (vec![Some(0), Some(10), Some(20), Some(30)], None)
        );
        assert_eq!(
            taken_early(4),
            (vec![None, Some(0), Some(20), Some(30)], Some(10))
        );
    }

    #[test]
    fn a_slow_head_holds_no_worker_idle() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        // Key 0 runs until every other key is gathered: two workers, eight keys behind it.
        let gathered = AtomicUsize::new(0);
        let pool = Pool::new(2).expect("a pool");
        let mut finished = Vec::new();
        pool.breadth_first(
            0u32..9,
            &Results::default(),
            |_, key| {
                gathered.fetch_add(1, SeqCst);
                Step::Run(*key)
            },
            |key| {
                let waited = std::time::Instant::now();
                while key == 0 && gathered.load(SeqCst) < 9 {
                    assert!(
                        waited.elapsed().as_secs() < 10,
                        "the head held the rest back"
                    );
                    std::thread::yield_now();
                }
                key
            },
            |key, result| {
                finished.push((*key, result));
                Vec::new()
            },
        );
        finished.sort_unstable();
        let order = (0..9).map(|key| (key, Some(key))).collect::<Vec<_>>();
        assert_eq!(finished, order);
    }

    #[test]
    fn each_task_a_worker_ends_tells_the_allocator() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        static ON_WORKER: AtomicUsize = AtomicUsize::new(0);
        static ELSEWHERE: AtomicUsize = AtomicUsize::new(0);
        // Only the owning worker's collect returns its pages, so the hook runs on no other thread.
        crate::allocation::on_task_end(|| {
            let ended = match rayon::current_thread_index() {
                Some(_) => &ON_WORKER,
                None => &ELSEWHERE,
            };
            ended.fetch_add(1, SeqCst);
        });
        let batch = |pool: &Pool| {
            let ran = |key| key;
            let finish = |_: &u32, _| Vec::new();
            pool.breadth_first(
                0u32..32,
                &Results::default(),
                |_, key| Step::Run(*key),
                ran,
                finish,
            );
            assert_eq!(pool.runs(3, |part| part, |part| part), [0, 1, 2]);
            assert_eq!(pool.runs(1, |part| part, |part| part), [0]);
        };
        let before = ON_WORKER.load(SeqCst);
        batch(&Pool::new(4).expect("a pool"));
        // Other tests' workers may end tasks too: at least these 35 ended.
        assert!(ON_WORKER.load(SeqCst) - before >= 35);
        // W = 1 and a one-part batch run here: no task ends on a worker of theirs.
        batch(&Pool::new(1).expect("a pool"));
        assert_eq!(ELSEWHERE.load(SeqCst), 0);
    }

    #[test]
    fn each_worker_tells_the_allocator_it_started_before_its_first_task() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        static ON_WORKER: AtomicUsize = AtomicUsize::new(0);
        static ELSEWHERE: AtomicUsize = AtomicUsize::new(0);
        thread_local!(static MARKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
        // A worker purges on its own quantum (D782): the mark runs on workers alone, once each.
        crate::allocation::on_worker_start(|| {
            MARKED.with(|marked| marked.set(true));
            let started = rayon::current_thread_index().map_or(&ELSEWHERE, |_| &ON_WORKER);
            started.fetch_add(1, SeqCst);
        });
        let before = ON_WORKER.load(SeqCst);
        let pool = Pool::new(4).expect("a pool");
        let marked = pool.runs(4, |part| part, |_| MARKED.with(std::cell::Cell::get));
        assert_eq!(marked, [true; 4]);
        // Other tests' pools may start workers too: at least these 4 started.
        assert!(ON_WORKER.load(SeqCst) - before >= 4);
        Pool::new(1)
            .expect("a pool")
            .runs(2, |part| part, |part| part);
        assert_eq!(ELSEWHERE.load(SeqCst), 0);
    }

    #[test]
    fn a_task_that_panics_unwinds_at_its_finish() {
        let pool = Pool::new(4).expect("a pool");
        let mut finished = Vec::new();
        let caught = std::panic::catch_unwind(AssertUnwindSafe(|| {
            pool.breadth_first(
                [1u32, 2, 3],
                &Results::default(),
                |_, key| Step::Run(*key),
                |key| {
                    assert_ne!(key, 2, "a defect in task 2");
                    key
                },
                |key, _| {
                    finished.push(*key);
                    Vec::new()
                },
            );
        }));
        // Key 2 is never finished; whichever finished first, the defect unwinds.
        assert!(caught.is_err());
        assert!(!finished.contains(&2));
    }

    /// A pool the system refused states the build's own error and runs no workers (D777).
    #[test]
    fn a_refused_start_is_stated_as_the_builder_said() {
        let pool = Pool::new(2).expect("two workers");
        assert!(pool.refused().is_none(), "nothing was started");
        // The global pool builds once: a second build is the builder's typed error.
        let _ = rayon::ThreadPoolBuilder::new().build_global();
        let refused = (rayon::ThreadPoolBuilder::new().build_global()).expect_err("built once");
        let spelled = refused.to_string();
        assert!(pool.workers.set(Err(refused)).is_ok());
        assert_eq!(pool.refused().map(ToString::to_string), Some(spelled));
        assert!(pool.workers().is_none());
    }
}
