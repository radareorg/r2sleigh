//! The preparation pool (D695): the workers read bodies alone, and the database thread gathers and
//! finishes every row in one order, so the width moves no answer and no work count.

use crate::common::{self, BASE, Literal};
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

/// W = 1 and W = 4 give the same bytes and the same counts: the pool computes only pure values,
/// and the database's gathers and finishes take one order whatever the width (invariant 3).
#[test]
fn every_width_answers_alike_and_counts_alike() {
    let programs: [fn() -> Literal; 3] = [Literal::new, common::table_switch, || tree(3, 2)];
    for literal in programs {
        let one = session(literal(), 1);
        for width in [2, 4] {
            assert_eq!(session(literal(), width), one, "W = {width}");
        }
    }
}

/// The tree's alone reads ran on the pool: each was computed once, the same at every width.
#[test]
fn a_tree_is_read_alone_once_per_body_at_every_width() {
    for width in [1, 4] {
        let mut program = OpenProgram::of(tree(3, 2));
        program.set_threads(width).expect("the pool starts");
        program.rendered(BASE).expect("it renders");
        let reads = program.analysis_stats().callee_reads;
        assert_eq!(reads.recomputed, 0, "W = {width}");
        assert!(reads.computed >= 12, "W = {width}: {reads:?}");
    }
}

/// A literal program whose bytes at `at` cannot be read without a defect.
struct Faulting {
    literal: Literal,
    at: u64,
}

impl r2engine::program::Source for Faulting {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        assert_ne!(vaddr, self.at, "a defect reading {vaddr:#x}");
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
