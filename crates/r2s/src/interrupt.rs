//! `^C`: it stops the line running and returns to the prompt, as radare2's does; anywhere else,
//! waiting for input among them, it ends the shell as it did before (D689, doc/adr-cold-closure.md
//! §6).
//!
//! The handler only touches atomics. A line editor reading a line has the terminal raw, so there
//! `^C` is a key the prompt reads; SIGINT arrives only while a line runs or a pipe reads.

use crate::session::Session;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, LazyLock};

/// The status a shell reports for a process SIGINT ended.
pub(crate) const INTERRUPTED: i32 = 128 + 2;

/// No line runs (the shell waits for input): SIGINT ends the shell.
const IDLE: u8 = 0;
/// A line runs: SIGINT stops it; a second one before the stop lands ends the shell.
const RUNNING: u8 = 1;
/// The visual mode has the terminal raw, where `^C` is its key: SIGINT (a `kill -INT`) neither
/// stops nor ends anything, since ending would leave the terminal raw.
const VISUAL: u8 = 2;

/// What SIGINT reads and sets: the stop the line runs under, and what the shell is doing.
struct Flags {
    stop: Arc<AtomicBool>,
    mode: Arc<AtomicU8>,
}

/// One per process, as the signal is.
static FLAGS: LazyLock<Flags> = LazyLock::new(|| Flags {
    stop: Arc::new(AtomicBool::new(false)),
    mode: Arc::new(AtomicU8::new(IDLE)),
});

/// Take SIGINT from its default, by what the shell is doing (see [`IDLE`], [`RUNNING`],
/// [`VISUAL`]).
pub(crate) fn install() {
    #[cfg(unix)]
    {
        let (stop, mode) = (Arc::clone(&FLAGS.stop), Arc::clone(&FLAGS.mode));
        let handler = move || match mode.load(Ordering::SeqCst) {
            IDLE => signal_hook::low_level::exit(INTERRUPTED),
            RUNNING if stop.swap(true, Ordering::SeqCst) => {
                signal_hook::low_level::exit(INTERRUPTED)
            }
            _ => {}
        };
        // SAFETY: the handler loads and swaps atomics and calls `_exit`, all async-signal-safe.
        let registered =
            unsafe { signal_hook::low_level::register(signal_hook::consts::SIGINT, handler) };
        if let Err(error) = registered {
            eprintln!("r2s: ^C ends the shell here: {error}");
        }
    }
}

/// Puts the mode it found back however the scope ends.
struct Restore(u8);

impl Drop for Restore {
    fn drop(&mut self) {
        FLAGS.mode.store(self.0, Ordering::SeqCst);
    }
}

/// Run one line (or a whole `-qc` script) under a fresh stop: SIGINT then stops it, wherever
/// it lands, its output included.
pub(crate) fn running<T>(session: &mut Session, run: impl FnOnce(&mut Session) -> T) -> T {
    FLAGS.stop.store(false, Ordering::SeqCst);
    let _restore = Restore(FLAGS.mode.swap(RUNNING, Ordering::SeqCst));
    let ran = run(session);
    session
        .program
        .stop_on(r2engine::EngineCancellationToken::default());
    ran
}

/// Run one statement of a running line; `None` where it was stopped: a stop it saw, or one that
/// landed before it began (a `^C` between statements ends the line). A statement that finished is
/// its answer even if the stop landed after its work, which stands.
pub(crate) fn statement<T>(
    session: &mut Session,
    run: impl FnOnce(&mut Session) -> T,
) -> Option<T> {
    if pending() {
        return None;
    }
    let stop = r2engine::EngineCancellationToken::sharing(Arc::clone(&FLAGS.stop));
    session.program.stop_on(stop);
    // A reader outside any request (`names`) unwinds where it was stopped too.
    let value = r2engine::Stopped::caught(|| run(session)).ok()?;
    (!session.program.stopped()).then_some(value)
}

/// Whether SIGINT has landed since the line began.
pub(crate) fn pending() -> bool {
    FLAGS.stop.load(Ordering::SeqCst)
}

/// Run the visual mode, where SIGINT does nothing (see [`VISUAL`]).
pub(crate) fn visual<T>(run: impl FnOnce() -> T) -> T {
    let _restore = Restore(FLAGS.mode.swap(VISUAL, Ordering::SeqCst));
    run()
}

#[cfg(all(test, unix, feature = "sleigh"))]
mod tests {
    use super::*;

    /// SIGINT between two statements of one line ends the line and keeps the session; the next
    /// line runs. The only test that raises the signal in this process, so nothing races its mode.
    #[test]
    fn sigint_between_statements_ends_the_line_and_the_session_goes_on() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/rv_O0g");
        let mut session = Session::open(path).expect("the fixture opens");
        install();
        running(&mut session, |session| {
            assert_eq!(statement(session, |_| 1), Some(1));
            signal_hook::low_level::raise(signal_hook::consts::SIGINT).expect("it is raised");
            assert!(pending(), "the handler stopped the line");
            assert_eq!(statement(session, |_| 2), None, "the next statement ran");
        });
        assert_eq!(FLAGS.mode.load(Ordering::SeqCst), IDLE);
        let next = running(&mut session, |session| statement(session, |_| 3));
        assert_eq!(next, Some(3), "the next line does not inherit the stop");
    }
}
