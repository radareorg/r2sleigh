//! The engine's own thread for one radare2 session (doc/adr-radare2-host.md, "Threads").

use super::{Body, Host, Piece, Refusal, Request, Session, Space};
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::{self, JoinHandle};

pub(super) const PANICKED: &str = "r2s engine panicked while answering radare2";
/// What a host call answers once radare2's side of the request has ended.
const ENDED: &str = "radare2's call ended before r2s read its view";

type Breaking = Arc<dyn Fn() -> bool + Send + Sync>;

/// One session's engine: its program lives and dies on the thread this owns, which alone builds,
/// refreshes and renders it; only requests, host calls and answers cross. Send by construction.
#[derive(Default)]
pub(super) struct Engine {
    thread: Option<(Sender<Job>, JoinHandle<()>)>,
    /// Descriptor offsets radare2 wrote at, handed over with the next request.
    written: Vec<Range<u64>>,
}

/// A request's answer and what its documents say beside it.
pub(super) struct Answered {
    pub(super) result: Result<Body, Refusal>,
    pub(super) notes: Vec<String>,
}

struct Job {
    written: Vec<Range<u64>>,
    request: Request,
    breaking: Breaking,
    asks: Sender<Asked>,
    replies: Receiver<Reply>,
}

/// What the engine thread asks of radare2's calling thread, last of all its answer.
enum Asked {
    Read {
        space: Space,
        address: u64,
        size: usize,
    },
    Pieces {
        address: u64,
        size: u64,
    },
    Done(Answered),
}

enum Reply {
    Read(Result<Vec<u8>, String>),
    Pieces(Result<Vec<Piece>, String>),
}

impl Engine {
    /// radare2 wrote at these descriptor offsets: the next request reads them again.
    pub(super) fn wrote(&mut self, offsets: impl IntoIterator<Item = Range<u64>>) {
        self.written.extend(offsets);
    }

    /// `request` answered on the engine thread, this thread serving its calls to `host` meanwhile.
    pub(super) fn run<H: Host + 'static>(&mut self, request: Request, host: &mut H) -> Answered {
        let (asks, asked) = channel();
        let (replies, replied) = channel();
        let job = Job {
            written: std::mem::take(&mut self.written),
            request,
            breaking: Arc::new(host.breaking()),
            asks,
            replies: replied,
        };
        let sent = self.jobs().and_then(|jobs| {
            jobs.send(job)
                .map_err(|_| Refusal::from("r2s engine thread ended"))
        });
        if let Err(refused) = sent {
            return Answered {
                result: Err(refused),
                notes: Vec::new(),
            };
        }
        // However this thread leaves, the engine drops the break before it returns.
        let mut pending = Pending {
            replies: Some(replies),
            asked,
            done: false,
        };
        while let Ok(asked) = pending.asked.recv() {
            let reply = match asked {
                Asked::Read {
                    space,
                    address,
                    size,
                } => Reply::Read(host.read(space, address, size)),
                Asked::Pieces { address, size } => Reply::Pieces(host.pieces(address, size)),
                Asked::Done(answered) => {
                    pending.done = true;
                    return answered;
                }
            };
            let replies = pending.replies.as_ref().expect("replies held until done");
            if replies.send(reply).is_err() {
                break;
            }
        }
        // The thread ended without an answer: the next request starts a fresh session.
        Answered {
            result: Err(PANICKED.into()),
            notes: Vec::new(),
        }
    }

    /// The engine thread's queue, the thread started anew where none runs.
    fn jobs(&mut self) -> Result<&Sender<Job>, Refusal> {
        if let Some((_, thread)) = self.thread.take_if(|(_, thread)| thread.is_finished()) {
            let _ = thread.join();
        }
        if self.thread.is_none() {
            let (jobs, queued) = channel();
            let thread = thread::Builder::new()
                .name("r2s-engine".into())
                .stack_size(r2engine::pool::WORKER_STACK)
                .spawn(move || serve(queued))
                .map_err(|error| format!("r2s could not start its engine thread: {error}"))?;
            self.thread = Some((jobs, thread));
        }
        Ok(&self.thread.as_ref().expect("an engine thread").0)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Some((jobs, thread)) = self.thread.take() {
            drop(jobs);
            let _ = thread.join();
        }
    }
}

/// A request radare2's thread is serving; dropped unanswered, it waits out the engine's request.
struct Pending {
    replies: Option<Sender<Reply>>,
    asked: Receiver<Asked>,
    done: bool,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if !self.done {
            // Every later host call fails, so the request ends.
            drop(self.replies.take());
            while self.asked.recv().is_ok() {}
        }
    }
}

/// The engine thread: one session, its requests in order; a panic drops the loaded view and the
/// thread answers on.
fn serve(jobs: Receiver<Job>) {
    let mut session = Session::default();
    for job in jobs {
        let Job {
            written,
            request,
            breaking,
            asks,
            replies,
        } = job;
        session.wrote(written);
        let mut remote = Remote {
            asks: asks.clone(),
            replies,
            breaking,
        };
        let result = catch_unwind(AssertUnwindSafe(|| session.run(request, &mut remote)))
            .unwrap_or_else(|_| {
                // A view a panic left partly refreshed is read whole again.
                session.loaded = None;
                Err(PANICKED.into())
            });
        // radare2's break is read no more once its call returns.
        drop(remote);
        let notes = session.notes();
        let _ = asks.send(Asked::Done(Answered { result, notes }));
    }
}

/// radare2 as the engine thread reads it: each call answered by radare2's calling thread.
struct Remote {
    asks: Sender<Asked>,
    replies: Receiver<Reply>,
    breaking: Breaking,
}

impl Remote {
    fn ask(&self, asked: Asked) -> Result<Reply, String> {
        self.asks.send(asked).map_err(|_| ENDED.to_owned())?;
        self.replies.recv().map_err(|_| ENDED.to_owned())
    }
}

impl Host for Remote {
    fn read(&mut self, space: Space, address: u64, size: usize) -> Result<Vec<u8>, String> {
        let asked = Asked::Read {
            space,
            address,
            size,
        };
        match self.ask(asked)? {
            Reply::Read(bytes) => bytes,
            Reply::Pieces(_) => unreachable!("a read answered with pieces"),
        }
    }

    fn pieces(&mut self, address: u64, size: u64) -> Result<Vec<Piece>, String> {
        match self.ask(Asked::Pieces { address, size })? {
            Reply::Pieces(pieces) => pieces,
            Reply::Read(_) => unreachable!("pieces answered with a read"),
        }
    }

    fn breaking(&self) -> impl Fn() -> bool + Send + Sync + use<> {
        let breaking = Arc::clone(&self.breaking);
        move || breaking()
    }
}

/// The handle radare2 holds crosses its threads; the compiler, not a comment, states it may.
const _: () = {
    const fn sent<T: Send>() {}
    sent::<Engine>();
};
