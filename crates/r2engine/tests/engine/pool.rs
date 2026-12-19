//! The preparation pool (D695): workers read bodies alone, the database thread gathers and finishes
//! each row in their order; gathers commute, so the width moves no answer and no work count.

use crate::common::{self, BASE, Faulting, Literal};
use r2engine::pool::Apart;
use r2engine::program::OpenProgram;

/// `call` from `at` to `to`, as its five bytes.
fn call(at: u64, to: u64) -> [u8; 5] {
    let rel = (to.wrapping_sub(at + 5) as u32).to_le_bytes();
    [0xe8, rel[0], rel[1], rel[2], rel[3]]
}

/// A tree of `depth` levels, each body calling `width` with `rdi` and `rsi` untouched and a leaf
/// reading both: the hand-on closure is the whole tree.
fn tree(width: u64, depth: u64) -> Literal {
    const SIZE: u64 = 0x40;
    let mut code = Vec::new();
    let mut functions = Vec::new();
    let bodies = (0..=depth)
        .map(|level| width.pow(level as u32))
        .sum::<u64>();
    for at in 0..bodies {
        let entry = BASE + at * SIZE;
        let first = at * width + 1;
        let mut body = Vec::new();
        if first < bodies {
            for child in first..first + width {
                let site = entry + body.len() as u64;
                body.extend(call(site, BASE + child * SIZE));
            }
            body.push(0xc3);
        } else {
            body.extend([0x89, 0xf8, 0x01, 0xf0, 0xc3]); // mov eax, edi; add eax, esi; ret
        }
        let size = body.len() as u64;
        body.resize(SIZE as usize, 0xcc);
        code.extend(body);
        functions.push((format!("f{at}"), entry, size));
    }
    let functions = (functions.iter())
        .map(|(name, entry, size)| (name.as_str(), *entry, *size))
        .collect::<Vec<_>>();
    Literal::of_code(Box::leak(code.into_boxed_slice()), &functions)
}

/// What a session prints of a program, every function rendered, and the work it counted.
fn session(literal: Literal, width: usize) -> (String, String) {
    let mut program = OpenProgram::of(literal);
    program.set_threads(width).expect("the pool starts");
    let functions = program.functions().expect("it surveys");
    let mut said = format!("{functions:?}\n");
    for function in &functions {
        let rendering = program.rendered(function.address).expect("it renders");
        said.push_str(&rendering.response.output.into_text());
    }
    let work = program.control().work_spent();
    (said, format!("{:?} {work}", program.analysis_stats()))
}

/// W = 1, 4 and the default's [`PAYING`](r2engine::pool::PAYING) give the same bytes and counts,
/// whatever order the workers finish in (invariant 3, D784); a chain is surveyed a round per link.
#[test]
fn every_width_answers_alike_and_counts_alike() {
    let programs: [fn() -> Literal; 5] = [
        Literal::new,
        common::table_switch,
        || tree(3, 2),
        || tree(4, 3),
        || tree(1, 8),
    ];
    for literal in programs {
        let one = session(literal(), 1);
        for width in [2, 4, r2engine::pool::PAYING] {
            assert_eq!(session(literal(), width), one, "W = {width}");
        }
    }
}

/// The tree's alone reads ran on the pool: each was computed once, the same at every width, and
/// gathered in the batch before the brackets ask it (75 reuses; 51 if each were read when asked).
#[test]
fn a_tree_is_read_alone_once_per_body_at_every_width() {
    for width in [1, 4] {
        let mut program = OpenProgram::of(tree(3, 2));
        program.set_threads(width).expect("the pool starts");
        program.rendered(BASE).expect("it renders");
        let reads = program.analysis_stats().callee_reads;
        assert_eq!(reads.recomputed, 0, "W = {width}");
        assert_eq!(
            (reads.computed, reads.reused),
            (12, 75),
            "W = {width}: {reads:?}"
        );
    }
}

/// `NESTED_SWITCH` (an outer switch whose arm holds an inner one, read only in a later round)
/// copied `n` times, 0x60 apart, each dispatch's table address and table entries rebased to its copy.
fn switches(n: u64) -> Literal {
    const STRIDE: u64 = 0x60;
    let mut code = Vec::new();
    let mut functions = Vec::new();
    for at in 0..n {
        let base = at * STRIDE;
        let mut body = common::NESTED_SWITCH.to_vec();
        let mut rebase = |offset: usize, width: usize| {
            let mut word = [0u8; 8];
            word[..width].copy_from_slice(&body[offset..offset + width]);
            let moved = (u64::from_le_bytes(word) + base).to_le_bytes();
            body[offset..offset + width].copy_from_slice(&moved[..width]);
        };
        // Each `jmp [reg*8 + table]`'s displacement, then the four entries.
        for offset in [0x0a, 0x18] {
            rebase(offset, 4);
        }
        for offset in [0x40, 0x48, 0x50, 0x58] {
            rebase(offset, 8);
        }
        code.extend(body);
        functions.push((format!("s{at}"), BASE + base, 0x34));
    }
    let functions = (functions.iter())
        .map(|(name, entry, size)| (name.as_str(), *entry, *size))
        .collect::<Vec<_>>();
    Literal::of_code(Box::leak(code.into_boxed_slice()), &functions)
}

/// What a session surveys and renders of the entries `rendered`, and the work it counted.
fn surveyed(
    literal: Literal,
    (width, apart): (usize, Apart),
    rendered: &[u64],
) -> (String, String) {
    let mut program = OpenProgram::of(literal);
    program.set_threads(width).expect("the pool starts");
    program.set_apart(apart);
    let functions = program.functions().expect("it surveys");
    let mut said = format!("{functions:?}\n");
    for entry in rendered {
        let rendering = program.rendered(*entry).expect("it renders");
        said.push_str(&rendering.response.output.into_text());
    }
    let work = program.control().work_spent();
    (said, format!("{:?} {work}", program.analysis_stats()))
}

/// The reference index, `axt` of `wanted` and the counts a session lists.
fn indexed(literal: Literal, (width, apart): (usize, Apart), wanted: u64) -> [String; 3] {
    let mut program = OpenProgram::of(literal);
    program.set_threads(width).expect("the pool starts");
    program.set_apart(apart);
    let index = program.references().expect("it indexes").value;
    let to = program.references_to(wanted).expect("it lists").referring;
    let to = (to.iter()).map(|one| format!("{:?} {:?} {:?}\n", one.fact, one.owners, one.line));
    let stats = format!("{:?}", program.analysis_stats());
    [format!("{index:?}"), to.collect(), stats]
}

/// A program, the entry it renders and the address `axt` asks of.
type Spread = (fn() -> Literal, u64, u64);

/// Programs whose survey resumes walks over rounds, reads first and later tables, and lists bodies.
fn spread() -> [Spread; 3] {
    [
        (|| tree(1, 8), BASE + 0x40 * 8, BASE + 0x40 * 8),
        (|| tree(3, 3), BASE + 0x40 * 39, BASE + 0x40 * 39),
        (|| switches(24), BASE + 0x60 * 23, BASE + 0x60 * 7 + 0x1c),
    ]
}

/// A survey and an index spread over workers (every batch on as many as it has items, D696, D717)
/// answer and count as one thread does.
#[test]
#[cfg(feature = "pool_faults")]
fn a_survey_and_an_index_spread_over_workers_answer_as_one_thread_does() {
    for (literal, rendered, wanted) in spread() {
        let one = surveyed(literal(), (1, Apart::ByWork), &[rendered]);
        assert_eq!(
            surveyed(literal(), (4, Apart::Everywhere), &[rendered]),
            one
        );
        let one = indexed(literal(), (1, Apart::ByWork), wanted);
        assert!(!one[1].is_empty(), "{wanted:#x} is referenced");
        assert_eq!(indexed(literal(), (4, Apart::Everywhere), wanted), one);
    }
    let nested = surveyed(switches(24), (4, Apart::Everywhere), &[BASE + 0x60 * 11]).0;
    assert_eq!(nested.matches("switch (").count(), 2, "{nested}");
}

/// Every row a worker cannot take (its specification refused, or a question its snapshot does not
/// answer) is taken on the database thread: the bytes and counts are one thread's (D696, D717).
#[test]
#[cfg(feature = "pool_faults")]
fn every_row_a_worker_refuses_is_taken_here_as_one_thread_takes_it() {
    for (literal, rendered, wanted) in spread() {
        let one = surveyed(literal(), (1, Apart::ByWork), &[rendered]);
        let listed = indexed(literal(), (1, Apart::ByWork), wanted);
        for refused in [Apart::Unloaded, Apart::Missed] {
            let apart = (4, refused);
            assert_eq!(surveyed(literal(), apart, &[rendered]), one, "{refused:?}");
            assert_eq!(indexed(literal(), apart, wanted), listed, "{refused:?}");
        }
    }
}

/// A tree's alone reads failed on the workers under `Missed` are read here: the C, the reads and
/// the arities one thread's, and no defect (D763); only the walks a later gather dropped repeat.
#[test]
#[cfg(feature = "pool_faults")]
fn an_alone_read_a_worker_misses_is_read_here_as_one_thread_reads_it() {
    let read = |(width, apart)| {
        let mut program = OpenProgram::of(tree(3, 2));
        program.set_threads(width).expect("the pool starts");
        program.set_apart(apart);
        let said = program.rendered(BASE).expect("it renders").response.output;
        let stats = program.analysis_stats();
        (
            said.into_text(),
            stats.callee_reads,
            stats.arity,
            stats.defects,
        )
    };
    assert_eq!(read((4, Apart::Missed)), read((1, Apart::ByWork)));
}

/// A survey and an index too small to repay a spread over cold workers read on one thread at any
/// width: the same as W = 1 (D696).
#[test]
fn a_batch_that_repays_no_load_reads_on_one_thread() {
    for (literal, rendered, wanted) in spread() {
        let one = surveyed(literal(), (1, Apart::ByWork), &[rendered]);
        assert_eq!(surveyed(literal(), (64, Apart::ByWork), &[rendered]), one);
        let one = indexed(literal(), (1, Apart::ByWork), wanted);
        assert_eq!(indexed(literal(), (64, Apart::ByWork), wanted), one);
    }
}

/// `f`: `call g; ret`; `g`: `mov eax, [rip + word]; add eax, edi; ret`, its word inside `.rodata`.
const LOADS_A_WORD: &[u8] = &[
    0xe8, 0x0b, 0x00, 0x00, 0x00, // 1000 call 0x1010
    0xc3, // 1005 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1006 padding
    0x8b, 0x05, 0x0a, 0x00, 0x00, 0x00, // 1010 mov eax, [rip + 0xa]
    0x01, 0xf8, // 1016 add eax, edi
    0xc3, // 1018 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1019 padding
    0x2a, 0x00, 0x00, 0x00, // 1020 the word
];

/// A defect reading `g`'s word is the same refusal at W = 1 and W = 4 (D695); `f`'s own analysis
/// reads the word outside `g`'s isolated read, so `f` is refused.
#[test]
fn a_panic_on_a_worker_is_the_same_refusal_at_every_width() {
    let functions = [("f", BASE, 6), ("g", BASE + 0x10, 9)];
    let rendered = |width| {
        let literal = Literal::of_code(LOADS_A_WORD, &functions).with_data_after(BASE + 0x1c);
        let mut program = OpenProgram::of(Faulting {
            literal,
            at: BASE + 0x20,
        });
        program.set_threads(width).expect("the pool starts");
        let text = (program.rendered(BASE).expect("f renders").response.output).into_text();
        (text, format!("{:?}", program.analysis_stats()))
    };
    let one = rendered(1);
    assert!(one.0.contains("a defect reading 0x1020"), "{}", one.0);
    assert_eq!(rendered(4), one);
}

/// A worker reads its walk's lift and makes no decoder (else its read is handed back as a defect):
/// at every width nothing is decoded again and no defect counted (D716, D719).
#[test]
fn a_worker_reads_its_walk_s_lift_and_decodes_nothing() {
    for width in [1, 4] {
        let mut program = OpenProgram::of(tree(3, 2));
        program.set_threads(width).expect("the pool starts");
        program.rendered(BASE).expect("it renders");
        let stats = program.analysis_stats();
        assert_eq!((stats.relifted, stats.defects), (0, 0), "W = {width}");
    }
}

/// `wrap: mov edi, 1; call exit`, `user: call wrap; call other; ret`, `other: mov eax, 2; ret`.
const WRAPPED_THEN_CALLS: [u8; 0x96] = {
    let mut code = [0xcc; 0x96];
    let runs: [(usize, &[u8]); 5] = [
        (0x00, &[0xbf, 0x01, 0, 0, 0, 0xe8, 0x86, 0, 0, 0]), // wrap: mov edi, 1; call the stub
        (0x0a, &[0xe8, 0xf1, 0xff, 0xff, 0xff]),             // user: call wrap
        (0x0f, &[0xe8, 0x01, 0, 0, 0, 0xc3]),                // call other; ret
        (0x15, &[0xb8, 0x02, 0, 0, 0, 0xc3]),                // other: mov eax, 2; ret
        (0x90, &[0xff, 0x25, 0x02, 0, 0, 0]),                // the stub: jmp qword [rip + 2]
    ];
    let mut index = 0;
    while index < runs.len() {
        let (at, run) = runs[index];
        let mut offset = 0;
        while offset < run.len() {
            code[at + offset] = run[offset];
            offset += 1;
        }
        index += 1;
    }
    code
};

/// `caller: call [rip + 0x1a]; call other; ret`, the slot at 0x1020; `other: mov eax, 7; ret`.
const SLOT_THEN_CALLS: &[u8] = &[
    0xff, 0x15, 0x1a, 0, 0, 0, 0xe8, 0x05, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, // caller
    0xb8, 0x07, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // other
    0, 0, 0, 0, 0, 0, 0, 0, // 0x1020: the slot
];

/// Who refers to `other`, and the extent of the callers that call it after a call that never comes
/// back, with every body's listing a worker's at width 4.
fn after_never(literal: Literal, apart: (usize, Apart), other: u64) -> (Vec<Vec<u64>>, u64) {
    let mut program = OpenProgram::of(literal);
    program.set_threads(apart.0).expect("the pool starts");
    program.set_apart(apart.1);
    let referring = program.references_to(other).expect("it indexes").referring;
    let caller = program
        .function_info(BASE + 0xa)
        .map_or(0, |info| info.max_addr());
    (
        referring.into_iter().map(|refer| refer.owners).collect(),
        caller,
    )
}

/// A worker's listing asks its snapshot whether a call comes back (D797): nothing after a call of
/// `exit` or a sealed `_Exit` slot is listed, so no one calls `other`, at any width.
#[test]
fn a_worker_lists_nothing_after_a_call_that_never_comes_back() {
    let wrapped = || {
        let functions = [
            ("wrap", BASE, 10),
            ("user", BASE + 0xa, 5),
            ("other", BASE + 0x15, 6),
        ];
        Literal::of_code(&WRAPPED_THEN_CALLS, &functions).importing("exit")
    };
    let slot = BASE + 0x20;
    let sealed = || {
        Literal::of_code(
            SLOT_THEN_CALLS,
            &[("caller", BASE, 0xc), ("other", BASE + 0x10, 6)],
        )
        .running_on(common::GLIBC)
        .writable_data_after(slot)
        .loader_written(common::import_write(slot, 8, "_Exit"))
        .relocated(common::import_slot(slot, "_Exit"))
        .sealed(slot..slot + 8)
    };
    for apart in [(1, Apart::ByWork), (4, Apart::Everywhere)] {
        assert_eq!(
            after_never(wrapped(), apart, BASE + 0x15),
            (vec![], BASE + 0xf)
        );
        assert_eq!(
            after_never(sealed(), apart, BASE + 0x10).0,
            Vec::<Vec<u64>>::new()
        );
    }
}
