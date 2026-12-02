//! The preparation pool: pure tasks on workers, every gather and finish on the database's thread,
//! each key once; the order is the workers' at W > 1, so a caller's gathers must commute
//! (doc/adr-cold-closure.md, "D587 and D695 as built").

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
    #[cfg_attr(dylint_lib = "r2sleigh_lints", allow(cache_outside_query_database))]
    workers: std::cell::OnceCell<Result<rayon::ThreadPool, String>>,
}

impl Pool {
    /// A pool of `width` workers, which is a resource and never an analysis bound (D695).
    pub fn new(width: usize) -> Result<Self, String> {
        if width == 0 {
            return Err("a pool needs at least one worker".to_owned());
        }
        Ok(Self {
            width,
            workers: std::cell::OnceCell::new(),
        })
    }

    pub const fn width(&self) -> usize {
        self.width
    }

    /// How many parts a batch of `items` is split into, each run by one worker that first pays its
    /// specification load (D695), which about `per` items' work repays: at most W, and 1 (this
    /// thread, which holds its own) where the work cannot repay two. A schedule, never an analysis
    /// bound: each item's result is the same whichever part runs it (D696).
    pub fn spread(&self, items: usize, per: usize) -> usize {
        (items / per.max(1)).clamp(1, self.width)
    }

    /// Why the workers did not start, where the system refused them (a thread or address-space
    /// limit): every batch since ran on one thread.
    pub fn refused(&self) -> Option<&str> {
        let workers = self.workers.get()?;
        workers.as_ref().err().map(String::as_str)
    }

    /// The workers, started the first time; none at W = 1 or where the system refuses them.
    fn workers(&self) -> Option<&rayon::ThreadPool> {
        if self.width == 1 {
            return None;
        }
        let workers = self.workers.get_or_init(|| {
            let builder = rayon::ThreadPoolBuilder::new().num_threads(self.width);
            let builder = builder.stack_size(WORKER_STACK);
            let workers = builder.thread_name(|_| "r2s-worker".to_owned()).build();
            workers.map_err(|why| why.to_string())
        });
        workers.as_ref().ok()
    }

    /// From `roots`, each key gathered and finished here once, the keys a finish names joining the
    /// queue, so it ends; `O(keys + edges)` scheduling. At W = 1 each key is gathered, run and
    /// finished in queue order; on workers a key is finished as its result arrives and the next
    /// queued key gathered while fewer than `width` tasks run, so the order is the workers' and
    /// what a caller's gathers do must not depend on it. A key's task result is in `results` from
    /// its gather until taken: at its finish, or before (`Results::take`), where `finish` sees `None`.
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
        let Some(workers) = self.workers() else {
            while let Some((place, key)) = queue.next() {
                let result = match gather(place, &key) {
                    Step::Run(task) => run(task),
                    Step::Done(result) => result,
                };
                queue.extend(finish(&key, Some(result)));
            }
            return;
        };
        let window = Window {
            queue,
            width: self.width,
            done: BTreeMap::new(),
            gathered: 0,
        };
        workers
            .in_place_scope(|scope| window.drive(scope, results, &mut gather, &run, &mut finish));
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
            sent,
            received,
            places: std::cell::RefCell::default(),
            running: std::cell::Cell::new(0),
            arrived: std::cell::RefCell::default(),
        }
    }
}

impl<R> Results<R> {
    /// The result of the task spawned at `place`, waiting on the workers until it is here; `None`
    /// where no task was spawned there or it was taken.
    pub fn take(&self, place: usize) -> Option<std::thread::Result<R>> {
        while self.places.borrow().get(&place)?.is_none() {
            self.receive(true);
        }
        self.places.borrow_mut().remove(&place).flatten()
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
        self.places.borrow_mut().insert(place, None);
        self.running.set(self.running.get() + 1);
        let sent = self.sent.clone();
        scope.spawn(move |_| {
            let result = std::panic::catch_unwind(AssertUnwindSafe(|| run(task)));
            // The receiver is gone only where this thread unwinds: nothing reads it.
            let _ = sent.send((place, result));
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
    /// Finish each key as its result arrives (the first place among those here), gathering the
    /// next queued key while fewer than `width` tasks run; a task's panic unwinds at its finish.
    /// Each step finishes or gathers a key or waits on a running task, so it ends.
    fn drive<'s, T: Send + 's>(
        mut self,
        scope: &rayon::Scope<'s>,
        results: &Results<R>,
        gather: &mut impl FnMut(usize, &K) -> Step<T, R>,
        run: &'s (impl Fn(T) -> R + Sync),
        finish: &mut impl FnMut(&K, Option<R>) -> Vec<K>,
    ) where
        R: 's,
    {
        let mut finished = 0;
        loop {
            results.receive(false);
            let arrived = results.arrived.borrow().first().copied();
            let here = self.done.first_key_value().map(|(at, _)| *at);
            if let Some(at) = here.into_iter().chain(arrived).min() {
                let key = self.queue.keys[at].clone();
                let result = match self.done.remove(&at) {
                    Some(result) => Some(result),
                    None => {
                        results.arrived.borrow_mut().remove(&at);
                        results.take(at).map(|result| {
                            result.unwrap_or_else(|payload| std::panic::resume_unwind(payload))
                        })
                    }
                };
                self.queue.extend(finish(&key, result));
                finished += 1;
            } else if self.gathered < self.queue.keys.len() && results.running.get() < self.width {
                self.gather(scope, results, gather, run);
            } else if finished == self.queue.keys.len() {
                return;
            } else {
                results.receive(true);
            }
        }
    }

    /// Gather the next key: its result where nothing is left to run, else its task on a worker.
    fn gather<'s, T: Send + 's>(
        &mut self,
        scope: &rayon::Scope<'s>,
        results: &Results<R>,
        gather: &mut impl FnMut(usize, &K) -> Step<T, R>,
        run: &'s (impl Fn(T) -> R + Sync),
    ) where
        R: 's,
    {
        let at = self.gathered;
        self.gathered += 1;
        match gather(at, &self.queue.keys[at].clone()) {
            Step::Done(result) => {
                self.done.insert(at, result);
            }
            Step::Run(task) => results.spawn(scope, at, task, run),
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
        assert_eq!(pool.spread(0, 512), 1);
        assert_eq!(pool.spread(1023, 512), 1);
        assert_eq!(pool.spread(1024, 512), 2);
        assert_eq!(pool.spread(1 << 20, 512), 8);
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
}
