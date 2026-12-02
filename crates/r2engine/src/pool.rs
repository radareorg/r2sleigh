//! The preparation pool: pure tasks on workers, every gather and finish on the database's thread in
//! one queue order whatever the width (doc/adr-cold-closure.md, "D587 and D695 as built").

use std::collections::BTreeSet;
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
/// the database thread in the same order.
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

    /// Breadth first from `roots`: gathers and finishes here in queue order, at most `width` keys
    /// gathered and unfinished, each key once, so it ends; `O(keys + edges)` scheduling.
    pub fn breadth_first<K, T, R>(
        &self,
        roots: impl IntoIterator<Item = K>,
        mut gather: impl FnMut(&K) -> Step<T, R>,
        run: impl Fn(T) -> R + Sync,
        mut finish: impl FnMut(&K, R) -> Vec<K>,
    ) where
        K: Ord + Clone,
        T: Send,
        R: Send,
    {
        let mut queue = Queue::of(roots);
        let Some(workers) = self.workers() else {
            while let Some(key) = queue.next() {
                let result = match gather(&key) {
                    Step::Run(task) => run(task),
                    Step::Done(result) => result,
                };
                queue.extend(finish(&key, result));
            }
            return;
        };
        let window = Window::of(queue, self.width);
        workers.in_place_scope(|scope| window.drive(scope, &mut gather, &run, &mut finish));
    }
}

/// What a worker sends back: the place of its key in the queue, and its task's result or panic.
type Sent<R> = (usize, std::thread::Result<R>);

/// The queue on workers: the results of the keys gathered and not yet finished, by their place.
struct Window<K, R> {
    queue: Queue<K>,
    width: usize,
    ready: Vec<Option<std::thread::Result<R>>>,
    sent: std::sync::mpsc::Sender<Sent<R>>,
    received: std::sync::mpsc::Receiver<Sent<R>>,
}

impl<K: Ord + Clone, R: Send> Window<K, R> {
    fn of(queue: Queue<K>, width: usize) -> Self {
        let (sent, received) = std::sync::mpsc::channel();
        Self {
            queue,
            width,
            ready: Vec::new(),
            sent,
            received,
        }
    }

    /// Finish each key in queue order, gathering ahead until `width` are unfinished; a task's
    /// panic unwinds here, at its key's turn.
    fn drive<'s, T: Send + 's>(
        mut self,
        scope: &rayon::Scope<'s>,
        gather: &mut impl FnMut(&K) -> Step<T, R>,
        run: &'s (impl Fn(T) -> R + Sync),
        finish: &mut impl FnMut(&K, R) -> Vec<K>,
    ) where
        R: 's,
    {
        for finished in 0.. {
            self.fill(scope, finished, gather, run);
            let Some(key) = self.queue.keys.get(finished).cloned() else {
                return;
            };
            match self.take(finished) {
                Ok(result) => self.queue.extend(finish(&key, result)),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
    }

    /// Gather the keys after the last one gathered while fewer than `width` are unfinished.
    fn fill<'s, T: Send + 's>(
        &mut self,
        scope: &rayon::Scope<'s>,
        finished: usize,
        gather: &mut impl FnMut(&K) -> Step<T, R>,
        run: &'s (impl Fn(T) -> R + Sync),
    ) where
        R: 's,
    {
        while self.ready.len() < self.queue.keys.len() && self.ready.len() - finished < self.width {
            let at = self.ready.len();
            self.ready.push(None);
            match gather(&self.queue.keys[at]) {
                Step::Done(result) => self.ready[at] = Some(Ok(result)),
                Step::Run(task) => self.spawn(scope, at, task, run),
            }
        }
    }

    /// Run `task` on a worker of `scope`, which sends its result back as key `at`'s.
    fn spawn<'s, T: Send + 's>(
        &self,
        scope: &rayon::Scope<'s>,
        at: usize,
        task: T,
        run: &'s (impl Fn(T) -> R + Sync),
    ) where
        R: 's,
    {
        let sent = self.sent.clone();
        scope.spawn(move |_| {
            let result = std::panic::catch_unwind(AssertUnwindSafe(|| run(task)));
            // The receiver is gone only where this thread unwinds: nothing reads it.
            let _ = sent.send((at, result));
        });
    }

    /// Key `at`'s result, waiting on the workers until it is here.
    fn take(&mut self, at: usize) -> std::thread::Result<R> {
        while self.ready[at].is_none() {
            let (done, result) = self.received.recv().expect("each task sends its result");
            self.ready[done] = Some(result);
        }
        self.ready[at].take().expect("its result is here")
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

    fn next(&mut self) -> Option<K> {
        let key = self.keys.get(self.next).cloned();
        self.next += usize::from(key.is_some());
        key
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
            |key| {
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
                results.push(result);
                [2 * key, 2 * key + 1]
                    .into_iter()
                    .filter(|next| *next <= n)
                    .collect()
            },
        );
        (gathers, finishes, results)
    }

    #[test]
    fn every_width_gathers_and_finishes_in_one_order() {
        let one = traced(1, 200);
        assert_eq!(one.0, (1..=200).collect::<Vec<_>>());
        assert_eq!(one.0, one.1);
        for width in [2, 4, 16] {
            assert_eq!(traced(width, 200), one, "W = {width}");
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
    fn a_worker_holds_what_the_database_thread_does() {
        // 3 MiB of frames or more: past a default 2 MiB thread, inside the main thread's 8 MiB.
        let pool = Pool::new(4).expect("a pool");
        let mut results = Vec::new();
        pool.breadth_first(
            [48usize],
            |&depth| Step::Run(depth),
            deep,
            |_, result| {
                results.push(result);
                Vec::new()
            },
        );
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn a_task_that_panics_unwinds_at_its_turn() {
        let pool = Pool::new(4).expect("a pool");
        let mut finished = Vec::new();
        let caught = std::panic::catch_unwind(AssertUnwindSafe(|| {
            pool.breadth_first(
                [1u32, 2, 3],
                |key| Step::Run(*key),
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
        assert!(caught.is_err());
        assert_eq!(finished, [1]);
    }
}
