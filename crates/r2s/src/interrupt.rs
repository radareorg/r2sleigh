//! `^C`: it stops the statement running and returns to the prompt, as radare2's does; between
//! statements it ends the shell, as it did before (D689, doc/adr-cold-closure.md §6).
//!
//! The handler only stores to atomics. A line editor reading a line has the terminal raw, so
//! there `^C` is a key the prompt reads; SIGINT arrives only while a command runs or a pipe reads.

use crate::session::Session;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

/// The status a shell reports for a process SIGINT ended.
pub(crate) const INTERRUPTED: i32 = 128 + 2;

/// What SIGINT sets: the statement running's stop, and whether none runs.
struct Flags {
    stop: Arc<AtomicBool>,
    idle: Arc<AtomicBool>,
}

/// One per process, as the signal is.
static FLAGS: LazyLock<Flags> = LazyLock::new(|| Flags {
    stop: Arc::new(AtomicBool::new(false)),
    idle: Arc::new(AtomicBool::new(true)),
});

/// Take SIGINT from its default: idle, the shell exits [`INTERRUPTED`]; running, the statement
/// stops; a second one before the stop lands exits, so a stretch that never polls cannot hold
/// the shell. Actions run in the order registered.
pub(crate) fn install() {
    #[cfg(unix)]
    {
        use signal_hook::{consts::SIGINT, flag};
        let flags = &*FLAGS;
        let registered =
            flag::register_conditional_shutdown(SIGINT, INTERRUPTED, Arc::clone(&flags.idle))
                .and_then(|_| {
                    flag::register_conditional_shutdown(
                        SIGINT,
                        INTERRUPTED,
                        Arc::clone(&flags.stop),
                    )
                })
                .and_then(|_| flag::register(SIGINT, Arc::clone(&flags.stop)));
        if let Err(error) = registered {
            eprintln!("r2s: ^C ends the shell here: {error}");
        }
    }
}

/// Run one statement under the stop SIGINT sets; `None` where it was stopped, whatever it
/// answered, since a stopped answer is never printed.
pub(crate) fn during<T>(session: &mut Session, run: impl FnOnce(&mut Session) -> T) -> Option<T> {
    let flags = &*FLAGS;
    flags.stop.store(false, Ordering::SeqCst);
    let stop = r2engine::EngineCancellationToken::sharing(Arc::clone(&flags.stop));
    session.program.stop_on(stop);
    flags.idle.store(false, Ordering::SeqCst);
    // A reader outside any request (`names`) leaves where it was stopped too.
    let value = r2engine::Stopped::caught(|| run(session));
    let stopped = flags.stop.load(Ordering::SeqCst) || value.is_err();
    flags.idle.store(true, Ordering::SeqCst);
    session
        .program
        .stop_on(r2engine::EngineCancellationToken::default());
    value.ok().filter(|_| !stopped)
}
