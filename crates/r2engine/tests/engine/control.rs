//! A request can be stopped once it has started.
//!
//! Three sites used to mint an execution control inline and drop the owner, so
//! every native request carried tokens nothing could reach. Nothing had ever
//! run under a cancellation, which is why this exists.

use crate::common;

use common::{CALLER, ONE, opened};
use r2engine::EngineCancellationToken;

#[test]
fn a_cancelled_request_refuses_rather_than_answering() {
    let mut program = opened();
    let cancellation = EngineCancellationToken::default();
    program.stop_on(cancellation.clone());
    cancellation.cancel();
    assert!(
        program.prepared(ONE).is_err(),
        "a cancelled request produced an answer"
    );
}

#[test]
fn the_work_a_request_spent_is_read_from_its_own_control() {
    let mut program = opened();
    program.prepared(ONE).expect("it prepares");
    assert!(
        program.control().work_spent() > 0,
        "the control a caller reaches is not the one the request ran under"
    );
}

#[test]
fn the_next_request_does_not_inherit_the_last_one_s_stop() {
    let mut program = opened();
    let cancellation = EngineCancellationToken::default();
    program.stop_on(cancellation.clone());
    cancellation.cancel();
    let _ = program.prepared(ONE);
    program.stop_on(EngineCancellationToken::default());
    assert!(
        program.prepared(ONE).is_ok(),
        "a stop meant for one request refused the next"
    );
}

#[test]
fn each_request_counts_only_its_own_work() {
    // One meter spanning the session made every answer report the work of
    // every request before it; a held analysis costs nothing to hand out.
    let mut program = opened();
    program.prepared(ONE).expect("it prepares");
    assert!(
        program.control().work_spent() > 0,
        "the derivation spent nothing"
    );
    program.prepared(ONE).expect("it is served");
    assert_eq!(program.control().work_spent(), 0, "a memo hit counted work");
}

/// A program whose request is stopped at its `at`-th byte read, as a signal lands mid-request.
struct Stopping {
    literal: common::Literal,
    reads: std::sync::atomic::AtomicUsize,
    at: usize,
    stop: EngineCancellationToken,
}

impl r2engine::program::Source for Stopping {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let read = 1 + self
            .reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if read == self.at {
            self.stop.cancel();
        }
        self.literal.read(vaddr, max)
    }

    fn container(&self) -> &r2engine::program::Container {
        self.literal.container()
    }

    fn identity(&self) -> u64 {
        self.literal.identity()
    }

    fn byte_revision(&self) -> u64 {
        self.literal.byte_revision()
    }

    fn written_since(&self, revision: u64, range: &std::ops::Range<u64>) -> bool {
        self.literal.written_since(revision, range)
    }

    fn patched(&self, vaddr: u64) -> bool {
        self.literal.patched(vaddr)
    }
}

/// What a session prints of a program: its functions, its references, each function rendered.
fn answers<S: r2engine::program::Source + Sync>(
    program: &mut r2engine::program::OpenProgram<S>,
) -> Result<String, r2engine::Refusal> {
    let functions = program.functions()?;
    let references = program.references()?.value;
    let mut said = format!(
        "{functions:?}\n{:?}\n",
        references.facts().collect::<Vec<_>>()
    );
    for function in &functions {
        let rendering = program.rendered(function.address)?;
        said.push_str(&rendering.response.output.into_text());
    }
    Ok(said)
}

#[test]
fn a_stop_anywhere_in_a_request_moves_no_later_answer() {
    use r2engine::program::OpenProgram;
    let programs: [fn() -> common::Literal; 2] = [common::Literal::new, common::table_switch];
    for literal in programs {
        let fresh = answers(&mut OpenProgram::of(literal())).expect("it answers");
        // Every read a whole session makes is a place the stop can land.
        let counted = Stopping {
            literal: literal(),
            reads: std::sync::atomic::AtomicUsize::new(0),
            at: 0,
            stop: EngineCancellationToken::default(),
        };
        let mut program = OpenProgram::of(counted);
        answers(&mut program).expect("it answers");
        let reads = program
            .source()
            .reads
            .load(std::sync::atomic::Ordering::Relaxed);
        assert!(reads > 0);
        // The first and last reads and a fixed stride between: at most 24 sessions, so the sweep
        // grows with the reads rather than with their square.
        let strided = (1..=reads).step_by((reads / 8).max(1));
        let ends = (1..=reads.min(8)).chain(reads.saturating_sub(7).max(1)..=reads);
        for at in strided
            .chain(ends)
            .collect::<std::collections::BTreeSet<_>>()
        {
            let stop = EngineCancellationToken::default();
            let stopping = Stopping {
                literal: literal(),
                reads: std::sync::atomic::AtomicUsize::new(0),
                at,
                stop: stop.clone(),
            };
            let mut program = OpenProgram::of(stopping);
            program.stop_on(stop);
            let stopped = answers(&mut program);
            assert_eq!(stopped, Err(r2engine::Refusal::Stopped), "read {at}");
            program.stop_on(EngineCancellationToken::default());
            let again = answers(&mut program).expect("the next request answers");
            assert_eq!(again, fresh, "a stop at read {at} moved a later answer");
        }
    }
}

/// The same on four workers: a stop a worker sees, or the database thread, ends the request, and no
/// row a worker finished after it is held (D689, D695).
#[test]
fn a_stop_on_any_worker_moves_no_later_answer() {
    use r2engine::program::OpenProgram;
    let literal = common::Literal::new;
    let fresh = answers(&mut OpenProgram::of(literal())).expect("it answers");
    let counted = Stopping {
        literal: literal(),
        reads: std::sync::atomic::AtomicUsize::new(0),
        at: 0,
        stop: EngineCancellationToken::default(),
    };
    let mut program = OpenProgram::of(counted);
    program.set_threads(4).expect("the pool starts");
    assert_eq!(answers(&mut program).expect("it answers"), fresh);
    let reads = program
        .source()
        .reads
        .load(std::sync::atomic::Ordering::Relaxed);
    for at in (1..=reads).step_by((reads / 16).max(1)) {
        let stop = EngineCancellationToken::default();
        let stopping = Stopping {
            literal: literal(),
            reads: std::sync::atomic::AtomicUsize::new(0),
            at,
            stop: stop.clone(),
        };
        let mut program = OpenProgram::of(stopping);
        program.set_threads(4).expect("the pool starts");
        program.stop_on(stop);
        let stopped = answers(&mut program);
        assert_eq!(stopped, Err(r2engine::Refusal::Stopped), "read {at}");
        program.stop_on(EngineCancellationToken::default());
        let again = answers(&mut program).expect("the next request answers");
        assert_eq!(again, fresh, "a stop at read {at} moved a later answer");
    }
}

/// The work meters a session reports.
fn meters<S: r2engine::program::Source + Sync>(
    program: &r2engine::program::OpenProgram<S>,
) -> [u64; 6] {
    let stats = program.analysis_stats();
    [
        stats.frames_built,
        stats.static_prefixes,
        stats.frame_walk_steps,
        stats.frame_decision_steps,
        stats.table_seals,
        program.control().work_spent(),
    ]
}

/// A stopped request's work was thrown away, so it reaches no meter, and the program says the
/// engine saw the stop until the caller scopes a new one.
#[test]
fn a_stopped_request_counts_no_work_and_says_it_stopped() {
    use r2engine::program::OpenProgram;
    let counted = Stopping {
        literal: common::Literal::new(),
        reads: std::sync::atomic::AtomicUsize::new(0),
        at: 0,
        stop: EngineCancellationToken::default(),
    };
    let mut program = OpenProgram::of(counted);
    program.rendered(CALLER).expect("it renders");
    assert!(!program.stopped());
    assert!(meters(&program).iter().any(|meter| *meter > 0));
    let reads = program
        .source()
        .reads
        .load(std::sync::atomic::Ordering::Relaxed);
    for at in 1..=reads {
        let stop = EngineCancellationToken::default();
        let stopping = Stopping {
            literal: common::Literal::new(),
            reads: std::sync::atomic::AtomicUsize::new(0),
            at,
            stop: stop.clone(),
        };
        let mut program = OpenProgram::of(stopping);
        program.stop_on(stop);
        assert!(program.rendered(CALLER).is_err(), "read {at}");
        assert!(program.stopped(), "read {at}");
        assert_eq!(meters(&program), [0; 6], "read {at}");
        program.stop_on(EngineCancellationToken::default());
        assert!(!program.stopped());
    }
}
