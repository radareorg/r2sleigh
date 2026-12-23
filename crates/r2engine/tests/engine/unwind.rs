//! D570: a call's landing pad is a block of the function, held apart from the normal flow that
//! every analysis reads until D598 states a pad's entry.

use crate::common::{BASE, Faulting, Literal};
use r2abi::frames::LsdaRead;
use r2engine::program::{EdgeKind, OpenProgram};

const CALLEE: u64 = BASE + 0x20;
const PAD: u64 = BASE + 0x9;

/// `outer`: a call to `callee`, a return, then the call's pad, which reads RAX first.
const UNWINDING: &[u8] = &[
    0xe8, 0x1b, 0x00, 0x00, 0x00, // 0x1000 call 0x1020
    0x83, 0xc0, 0x01, // 0x1005 add eax, 1
    0xc3, // 0x1008 ret
    0x89, 0xc7, // 0x1009 mov edi, eax (the pad)
    0xe8, 0x10, 0x00, 0x00, 0x00, // 0x100b call 0x1020
    0xc3, // 0x1010 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xb8,
    0x07, 0x00, 0x00, 0x00, // 0x1020 mov eax, 7
    0xc3, // 0x1025 ret
];

fn literal(lsda: Option<LsdaRead>) -> Literal {
    let literal = Literal::of_code(UNWINDING, &[("outer", BASE, 0x11), ("callee", CALLEE, 6)]);
    match lsda {
        None => literal,
        Some(read) => literal.unwinding_to(BASE..BASE + 0x11, read),
    }
}

fn program(lsda: Option<LsdaRead>) -> OpenProgram<Literal> {
    OpenProgram::of(literal(lsda))
}

/// `__gxx_personality_v0`'s table with one record: the call at `BASE` unwinds to `PAD`.
fn read() -> Option<LsdaRead> {
    let row = r2abi::frames::LandingPadRow {
        call_site: BASE..BASE + 5,
        landing_pad: Some(PAD),
        action: 0,
    };
    let personality = &r2abi::runtime::PERSONALITIES[1];
    let rows = Box::new([row]);
    Some(LsdaRead::Read { personality, rows })
}

#[test]
fn a_pad_is_a_block_with_an_unwind_edge_and_no_analysis_reads_it() {
    let mut padded = program(read());
    let graph = padded.function_graph(BASE).expect("a graph");
    let starts = graph
        .blocks
        .iter()
        .map(|walked| walked.block.address)
        .collect::<Vec<_>>();
    assert_eq!(starts, [BASE, PAD]);
    let call = &graph.blocks[0];
    let edges = &call.block.edges;
    assert!(
        (edges.iter()).any(|edge| (edge.kind, edge.target) == (EdgeKind::Unwind, PAD)),
        "{edges:#x?}"
    );
    // `afb` lists the graph's blocks, the pad and its unwind edge with them, from the walk alone.
    let listed = (padded.function_blocks(BASE).expect("a function")).expect("walked");
    let graphed = (graph.blocks.iter()).map(|walked| &walked.block);
    assert!(listed.blocks.iter().eq(graphed));
    assert_eq!(padded.analysis_stats().analysed.computed, 0);
    // The prepared function is the normal flow alone.
    let prepared = padded.prepared(BASE).expect("prepared");
    let blocks = (prepared.outline().blocks.iter()).map(|block| block.addr);
    assert_eq!(blocks.collect::<Vec<_>>(), [BASE]);
    let info = padded.function_info(BASE).expect("described");
    assert_eq!(info.blocks.len(), 2);
    assert_eq!(info.edges(), 1);
    let text = (padded.rendered(BASE).expect("it renders").response.output).into_text();
    assert!(
        text.contains("; 1 landing pad not rendered: exceptional flow"),
        "{text}"
    );
}

/// The pad's read of RAX joins no lane of the callee's result: `callee` is described the same.
#[test]
fn a_pad_s_read_of_the_result_register_leaves_the_callee_unchanged() {
    let described = |lsda| {
        let info = program(lsda).function_info(CALLEE).expect("described");
        (info.returns, info.unproven)
    };
    assert_eq!(described(read()), described(None));
}

/// A personality no cited row names states no table: no pad joins the body.
#[test]
fn a_frame_whose_personality_has_no_row_joins_no_pad() {
    let mut unstated = program(Some(LsdaRead::PersonalityUnstated));
    let graph = unstated.function_graph(BASE).expect("a graph");
    let starts = graph
        .blocks
        .iter()
        .map(|walked| walked.block.address)
        .collect::<Vec<_>>();
    assert_eq!(starts, [BASE]);
    assert!(graph.blocks[0].block.edges.is_empty());
}

/// A defect at `outer`'s pad call refuses its pads' walk, never the survey: unwalked, `outer`
/// states no call, so nothing is proven of `callee` (D587) and its result is no read's.
#[test]
fn a_pads_walk_that_panics_refuses_that_walk_only() {
    let at = PAD + 2;
    let survey = |at| {
        let mut open = OpenProgram::of(Faulting {
            literal: literal(read()),
            at,
        });
        open.analyse_program().expect("the survey goes on");
        let rendering = open.rendered(CALLEE).expect("callee renders");
        // A call's read decides the result on the ub-free premise (R1, D721); no read, no premise.
        let closed = (rendering.response.premises).contains(&r2source::Premise::UbFreeSource);
        let returns = open.function_info(CALLEE).expect("described").returns;
        (open, closed, returns)
    };
    let (_, whole, returns) = survey(u64::MAX);
    assert!(whole, "every call is read where nothing faults");
    let (mut open, closed, refused_returns) = survey(at);
    assert!(!closed, "an unwalked body leaves the closed world unproven");
    // The read decided the width where `outer` was walked; unwalked, no call reads it (R1, D721).
    let basis = |returns: Option<r2source::Fact<_>>| returns.map(|fact| fact.confidence.basis);
    assert_eq!(basis(returns), Some(r2source::Basis::CarrierWidth));
    assert_eq!(basis(refused_returns), Some(r2source::Basis::Convention));
    let index = open.references().expect("the index is read").value;
    let defect = format!("a defect reading {at:#x}");
    assert!(
        matches!(
            index.coverage.unread.get(&BASE),
            Some(r2engine::query::references::Unread::Refused(
                r2engine::native::NativeRefusal::Panicked { message, .. }
            )) if message.contains(&defect)
        ),
        "{:?}",
        index.coverage.unread
    );
}

/// `outer` again, its pad calling through RAX: the pad's bytes and its opaque call are the body's.
const UNWINDING_OPAQUE: &[u8] = &[
    0xe8, 0x1b, 0x00, 0x00, 0x00, // 0x1000 call 0x1020
    0x83, 0xc0, 0x01, // 0x1005 add eax, 1
    0xc3, // 0x1008 ret
    0x89, 0xc7, // 0x1009 mov edi, eax (the pad)
    0xff, 0xd0, // 0x100b call rax
    0xc3, // 0x100d ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xb8, 0x07, 0x00, 0x00, 0x00, // 0x1020 mov eax, 7
    0xc3, // 0x1025 ret
];

/// The survey's extent and its unfollowed transfers count a pad's own instructions (D570).
#[test]
fn a_pads_bytes_and_opaque_call_join_the_surveyed_body() {
    let surveyed = |lsda: Option<LsdaRead>| {
        let functions = [("outer", BASE, 0xe), ("callee", CALLEE, 6)];
        let literal = Literal::of_code(UNWINDING_OPAQUE, &functions);
        let literal = match lsda {
            Some(read) => literal.unwinding_to(BASE..BASE + 0xe, read),
            None => literal,
        };
        let mut program = OpenProgram::of(literal);
        let extent = program.function_extents().expect("surveyed")[&BASE];
        let indirect = program
            .references()
            .expect("indexed")
            .value
            .coverage
            .indirect;
        (extent.bytes, indirect)
    };
    assert_eq!(surveyed(None), (9, Some(0)));
    assert_eq!(surveyed(read()), (9 + 5, Some(1)));
}

/// A worker's walk reads a call's pad from the same statement the database thread does (D845).
#[test]
#[cfg(feature = "pool_faults")]
fn a_worker_s_walk_joins_the_pad_the_lsda_states() {
    let functions = [("outer", BASE, 0xe), ("callee", CALLEE, 6)];
    let literal = Literal::of_code(UNWINDING_OPAQUE, &functions);
    let literal = literal.unwinding_to(BASE..BASE + 0xe, read().expect("a table"));
    let mut program = OpenProgram::of(literal);
    program.set_threads(4).expect("the pool starts");
    program.set_apart(r2engine::pool::Apart::Everywhere);
    let extent = program.function_extents().expect("surveyed")[&BASE];
    assert_eq!(extent.bytes, 9 + 5);
}
