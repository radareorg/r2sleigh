//! Recursive-descent body lift, from bytes at an address.

use r2sleigh_lift::Disassembler;
use std::collections::BTreeMap;

use r2engine::body::{Body, UnresolvedReason, lift_body};
use r2ssa::cfg::CFG;
use r2ssa::{EntryAffineForm, TripCount, TripRefusal, ValueId};

const BASE: u64 = 0x1000;

fn addrs(body: &Body) -> Vec<u64> {
    body.blocks
        .iter()
        .map(|block| block.lifted().addr)
        .collect()
}

fn lifted(body: &Body) -> Vec<r2il::R2ILBlock> {
    body.blocks
        .iter()
        .map(|block| block.lifted().clone())
        .collect()
}

fn x86_64() -> Disassembler {
    r2sleigh_lift::embedded_machine("x86-64")
        .expect("x86-64 is embedded")
        .disasm
}

/// One run of bytes mapped at `BASE`, in a program that declares no other
/// function.
struct Fixture {
    bytes: &'static [u8],
    entries: &'static [u64],
}

impl r2engine::body::Bytes for Fixture {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let offset = usize::try_from(vaddr.checked_sub(BASE)?).ok()?;
        let slice = self.bytes.get(offset..)?;
        (!slice.is_empty()).then(|| slice[..slice.len().min(max)].to_vec())
    }

    /// The bytes are one run of code.
    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        let end = BASE + self.bytes.len() as u64;
        (BASE..end)
            .contains(&vaddr)
            .then_some(r2engine::body::Region {
                start: BASE,
                end,
                file_end: end,
                execute: true,
                write: false,
            })
    }
}

impl r2engine::body::Program for Fixture {
    fn is_entry(&self, vaddr: u64) -> bool {
        self.entries.contains(&vaddr)
    }
}

fn reader(bytes: &'static [u8]) -> Fixture {
    Fixture {
        bytes,
        entries: &[],
    }
}

/// cmp rdi, 0; je +5; mov eax, 1; ret
const DIAMOND: &[u8] = &[
    0x48, 0x83, 0xff, 0x00, // 0x1000 cmp rdi, 0
    0x74, 0x05, // 0x1004 je 0x100b
    0xb8, 0x01, 0x00, 0x00, 0x00, // 0x1006 mov eax, 1
    0xc3, // 0x100b ret
];

#[test]
fn conditional_branch_splits_three_blocks() {
    let body = lift_body(BASE, &x86_64(), &reader(DIAMOND), &BTreeMap::new()).expect("body");
    assert_eq!(addrs(&body), vec![0x1000, 0x1006, 0x100b]);
    let sizes: Vec<u32> = body
        .blocks
        .iter()
        .map(|block| block.lifted().size)
        .collect();
    assert_eq!(sizes, vec![6, 5, 1]);
    // Every block keeps the bytes it is, for the capture to hand on.
    assert_eq!(body.blocks[2].bytes(), [0xc3]);
    assert!(body.unresolved.is_empty(), "{:?}", body.unresolved);
}

#[test]
fn a_block_states_where_control_leaves_it() {
    use r2source::AdvisorySuccessorKind::{Direct, Fallthrough};

    let body = lift_body(BASE, &x86_64(), &reader(DIAMOND), &BTreeMap::new()).expect("body");
    assert_eq!(
        body.blocks[0].successors,
        vec![(Direct, 0x100b), (Fallthrough, 0x1006)]
    );
    assert_eq!(body.blocks[1].successors, vec![(Fallthrough, 0x100b)]);
    // A return leaves the function, so it names no successor at all.
    assert!(body.blocks[2].successors.is_empty());
}

#[test]
fn the_walk_feeds_the_graph() {
    let body = lift_body(BASE, &x86_64(), &reader(DIAMOND), &BTreeMap::new()).expect("body");
    let lifted = lifted(&body);
    let cfg = CFG::from_blocks(&lifted).expect("cfg");
    assert_eq!(cfg.entry, 0x1000);
    assert_eq!(cfg.num_blocks(), 3);
    let mut successors = cfg.successors(0x1000);
    successors.sort_unstable();
    assert_eq!(successors, vec![0x1006, 0x100b]);
}

/// call 0x1010; ret. The callee is outside what this reader maps, which is the
/// point: a call is a fact about the body, not an invitation to walk into one.
const CALLING: &[u8] = &[
    0xe8, 0x0b, 0x00, 0x00, 0x00, // 0x1000 call 0x1010
    0xc3, // 0x1005 ret
];

#[test]
fn a_call_is_recorded_and_the_block_runs_on() {
    let body = lift_body(BASE, &x86_64(), &reader(CALLING), &BTreeMap::new()).expect("body");
    assert_eq!(body.calls, vec![0x1010]);
    assert_eq!(body.blocks.len(), 1);
    assert_eq!(body.blocks[0].lifted().addr, 0x1000);
    assert_eq!(body.blocks[0].lifted().size, 6);
}

/// jmp rax
const INDIRECT: &[u8] = &[0xff, 0xe0];

#[test]
fn an_indirect_branch_is_refused_not_guessed() {
    let body = lift_body(BASE, &x86_64(), &reader(INDIRECT), &BTreeMap::new()).expect("body");
    assert_eq!(body.blocks.len(), 1);
    assert_eq!(
        body.unresolved
            .iter()
            .map(|stop| (stop.addr, stop.reason))
            .collect::<Vec<_>>(),
        vec![(0x1000, UnresolvedReason::IndirectBranch)]
    );
}

#[test]
fn a_dispatch_told_it_goes_nowhere_is_still_unresolved() {
    // A table of no entries resolves nothing. Read as resolved, the branch
    // had no successor and no stop, which claims control ends there.
    let dispatched = BTreeMap::from([(BASE, Vec::new())]);
    let body = lift_body(BASE, &x86_64(), &reader(INDIRECT), &dispatched).expect("body");
    assert_eq!(
        body.unresolved
            .iter()
            .map(|stop| (stop.addr, stop.reason))
            .collect::<Vec<_>>(),
        vec![(0x1000, UnresolvedReason::IndirectBranch)]
    );
    assert!(body.blocks[0].successors.is_empty());
}

/// jmp rax; jmp rcx; ret: the first dispatch's arm is the second, whose arm is the `ret`.
const NESTED: &[u8] = &[0xff, 0xe0, 0xff, 0xe1, 0xc3];

#[test]
fn a_trace_follows_a_dispatch_an_arm_reaches_from_the_same_tables() {
    let (disasm, program) = (x86_64(), reader(NESTED));
    let mut trace = r2engine::body::Trace::start(BASE, &disasm, &program, false).expect("trace");
    let arms = BTreeMap::from([(BASE, vec![0x1002]), (0x1002, vec![0x1004])]);
    trace.dispatch(&arms, &disasm, &program);
    assert_eq!(trace.dispatches().collect::<Vec<_>>(), Vec::<u64>::new());
    assert_eq!(trace.spans(), vec![0x1000..0x1005]);
}

/// jmp rax; add rsi, 0x20; ret: an arm at 0x1005 lands on the `0x20` immediate, inside the `add` at 0x1002.
const OVERLAPPED: &[u8] = &[0xff, 0xe0, 0x48, 0x83, 0xc6, 0x20, 0xc3];

#[test]
fn an_arm_inside_a_decoded_instruction_is_refused_naming_both_starts() {
    let dispatched = BTreeMap::from([(BASE, vec![0x1005, 0x1002])]);
    let body = lift_body(BASE, &x86_64(), &reader(OVERLAPPED), &dispatched).expect("body");
    let starts = body.blocks.iter().map(|block| block.lifted().addr);
    assert_eq!(starts.collect::<Vec<_>>(), vec![0x1000, 0x1002]);
    assert_eq!(
        body.unresolved
            .iter()
            .map(|stop| (stop.addr, stop.reason))
            .collect::<Vec<_>>(),
        vec![(0x1005, UnresolvedReason::Overlaps { with: 0x1002 })]
    );
}

/// The arms 0x1002, 0x1005 and 0x1010, where the second is `jmp 0x1005`: an instruction states the start the first guessed.
const OVERLAP_STATED: &[u8] = &[
    0xff, 0xe0, 0x48, 0x83, 0xc6, 0x20, 0xc3, 0xc3, 0xc3, 0xc3, 0xc3, 0xc3, 0xc3, 0xc3, 0xc3, 0xc3,
    0xeb, 0xf3,
];

#[test]
fn an_arm_overlap_a_later_arm_states_directly_is_no_stop() {
    let dispatched = BTreeMap::from([(BASE, vec![0x1002, 0x1005, 0x1010])]);
    let body = lift_body(BASE, &x86_64(), &reader(OVERLAP_STATED), &dispatched).expect("body");
    let starts: Vec<_> = body
        .blocks
        .iter()
        .map(|block| block.lifted().addr)
        .collect();
    assert!(
        starts.contains(&0x1005) && starts.contains(&0x1002),
        "{starts:x?}"
    );
    assert!(body.unresolved.is_empty(), "{:?}", body.unresolved);
}

/// je +1; lock cmpxchg [rcx], rdx; ret: glibc's branch past the `lock` prefix runs the instruction both ways.
const PAST_LOCK: &[u8] = &[0x74, 0x01, 0xf0, 0x48, 0x0f, 0xb1, 0x11, 0xc3];

#[test]
fn a_branch_past_a_prefix_keeps_both_decodes() {
    let body = lift_body(BASE, &x86_64(), &reader(PAST_LOCK), &BTreeMap::new()).expect("body");
    let starts = body.blocks.iter().map(|block| block.lifted().addr);
    assert_eq!(starts.collect::<Vec<_>>(), vec![0x1000, 0x1002, 0x1003]);
    assert!(body.unresolved.is_empty());
}

/// A backward branch to the function's own entry: the walk terminates.
/// dec rdi; jne -5
const LOOP: &[u8] = &[
    0x48, 0xff, 0xcf, // 0x1000 dec rdi
    0x75, 0xfb, // 0x1003 jne 0x1000
    0xc3, // 0x1005 ret
];

#[test]
fn a_loop_terminates_and_keeps_one_block_per_leader() {
    let body = lift_body(BASE, &x86_64(), &reader(LOOP), &BTreeMap::new()).expect("body");
    assert_eq!(addrs(&body), vec![0x1000, 0x1005]);
}

#[test]
fn an_unmapped_entry_refuses() {
    let error =
        lift_body(0x9000, &x86_64(), &reader(DIAMOND), &BTreeMap::new()).expect_err("unmapped");
    assert_eq!(error.to_string(), "nothing mapped at 0x9000");
}

/// `jmp 0x1002` into bytes the program maps as data, which decode as `ret`.
const INTO_DATA: &[u8] = &[
    0xeb, 0x00, // 0x1000 jmp 0x1002
    0xc3, // 0x1002 data
];

/// `INTO_DATA` with its code ending at 0x1002 and the rest mapped where nothing runs.
struct DataAfterCode;

impl r2engine::body::Bytes for DataAfterCode {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        r2engine::body::Bytes::read(&reader(INTO_DATA), vaddr, max)
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        let region = |start, end, execute| r2engine::body::Region {
            start,
            end,
            file_end: end,
            execute,
            write: false,
        };
        [region(BASE, 0x1002, true), region(0x1002, 0x1003, false)]
            .into_iter()
            .find(|region| region.holds(vaddr, vaddr + 1))
    }
}

impl r2engine::body::Program for DataAfterCode {
    fn is_entry(&self, _vaddr: u64) -> bool {
        false
    }
}

#[test]
fn no_instruction_is_lifted_where_the_program_maps_data() {
    // Data decodes as readily as code: 0xc3 is a `ret`. Only the mapping says
    // control cannot run there, so the walk stops and an entry there begins
    // no function.
    let body = lift_body(BASE, &x86_64(), &DataAfterCode, &BTreeMap::new()).expect("body");
    assert_eq!(addrs(&body), vec![0x1000]);
    assert_eq!(
        body.unresolved
            .iter()
            .map(|stop| (stop.addr, stop.reason))
            .collect::<Vec<_>>(),
        vec![(0x1002, UnresolvedReason::NotExecutable)]
    );
    let error = lift_body(0x1002, &x86_64(), &DataAfterCode, &BTreeMap::new())
        .expect_err("data is no entry");
    assert_eq!(
        error.to_string(),
        "no instruction can run at 0x1002: the program maps it without execute permission"
    );
}

/// `INTO_DATA` in one executable run whose file holds only its first two bytes: from 0x1002 the
/// loader fills zeros, as a debug companion's `.text` or a packer's empty segment does.
struct ZeroFilledTail;

impl r2engine::body::Bytes for ZeroFilledTail {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        r2engine::body::Bytes::read(&reader(INTO_DATA), vaddr, max)
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        let region = r2engine::body::Region {
            start: BASE,
            end: 0x1003,
            file_end: 0x1002,
            execute: true,
            write: false,
        };
        region.holds(vaddr, vaddr + 1).then_some(region)
    }
}

impl r2engine::body::Program for ZeroFilledTail {
    fn is_entry(&self, _vaddr: u64) -> bool {
        false
    }
}

/// `ZeroFilledTail` with a patch holding 0x1002: `ret`, which a patch states as the file would.
struct PatchedZeroFill;

impl r2engine::body::Bytes for PatchedZeroFill {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        ZeroFilledTail.read(vaddr, max)
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        ZeroFilledTail.region(vaddr)
    }

    fn patched(&self, vaddr: u64) -> bool {
        vaddr == 0x1002
    }
}

impl r2engine::body::Program for PatchedZeroFill {
    fn is_entry(&self, _vaddr: u64) -> bool {
        false
    }
}

#[test]
fn a_patch_over_the_zero_fill_is_code() {
    let body = lift_body(BASE, &x86_64(), &PatchedZeroFill, &BTreeMap::new()).expect("body");
    assert_eq!(addrs(&body), vec![0x1000, 0x1002]);
    assert!(body.unresolved.is_empty(), "{:?}", body.unresolved);
}

#[test]
fn no_instruction_is_lifted_from_the_loaders_zero_fill() {
    // The zero fill decodes (`00 00` is `add [rax], al`), but the file states no byte there, so
    // the walk stops and an entry there begins no function.
    let body = lift_body(BASE, &x86_64(), &ZeroFilledTail, &BTreeMap::new()).expect("body");
    assert_eq!(addrs(&body), vec![0x1000]);
    assert_eq!(
        (body.unresolved.iter())
            .map(|stop| (stop.addr, stop.reason))
            .collect::<Vec<_>>(),
        vec![(0x1002, UnresolvedReason::Unbacked)]
    );
    let error = lift_body(0x1002, &x86_64(), &ZeroFilledTail, &BTreeMap::new())
        .expect_err("the zero fill is no entry");
    assert_eq!(
        error.to_string(),
        "the file holds no bytes at 0x1002: the loader fills zeros there"
    );
}

/// jmp 0x1010, where another function begins.
const TAIL: &[u8] = &[
    0xe9, 0x0b, 0x00, 0x00, 0x00, // 0x1000 jmp 0x1010
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // padding
    0x89, 0xf8, 0xc3, // 0x1010 mov eax, edi; ret
];

#[test]
fn a_branch_to_another_function_ends_the_body() {
    let program = Fixture {
        bytes: TAIL,
        entries: &[0x1010],
    };
    let body = lift_body(BASE, &x86_64(), &program, &BTreeMap::new()).expect("body");
    // One block, and the other function's code is not in it.
    assert_eq!(addrs(&body), vec![0x1000]);
    assert_eq!(body.tail_calls, vec![0x1010]);
    assert!(body.calls.is_empty());
}

#[test]
fn a_branch_to_a_function_the_program_does_not_declare_is_followed() {
    let program = Fixture {
        bytes: TAIL,
        entries: &[],
    };
    let body = lift_body(BASE, &x86_64(), &program, &BTreeMap::new()).expect("body");
    assert_eq!(addrs(&body), vec![0x1000, 0x1010]);
    assert!(body.tail_calls.is_empty());
}

/// `cmp r0, 0; it eq; moveq r0, 1; bx lr` in Thumb: the move runs only where
/// the comparison held.
const PREDICATED: &[u8] = &[
    0x00, 0x28, // cmp r0, 0
    0x08, 0xbf, // it eq
    0x01, 0x20, // moveq r0, 1
    0x70, 0x47, // bx lr
];

#[test]
fn a_run_keeps_the_decoder_context_that_predicates_it() {
    // Thumb's `it` says what the next instruction runs under, so a decoder
    // that starts afresh at each address reads it as unconditional. The walk
    // used to do exactly that and then disagreed with the block lift of the
    // same bytes about where control goes.
    let machine = r2sleigh_lift::embedded_machine("thumb").expect("thumb machine");
    let body =
        lift_body(BASE, &machine.disasm, &reader(PREDICATED), &BTreeMap::new()).expect("body");
    let ops = body
        .blocks
        .iter()
        .flat_map(|block| block.lifted().ops.iter())
        .collect::<Vec<_>>();
    assert!(
        ops.iter()
            .any(|op| matches!(op, r2il::R2ILOp::Select { .. })),
        "{ops:?}"
    );
}

/// Code mapped at `base`, in a program that declares no other function.
struct Mapped {
    base: u64,
    bytes: &'static [u8],
}

impl r2engine::body::Bytes for Mapped {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let offset = usize::try_from(vaddr.checked_sub(self.base)?).ok()?;
        let slice = self.bytes.get(offset..).filter(|slice| !slice.is_empty())?;
        Some(slice[..slice.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        let end = self.base + self.bytes.len() as u64;
        (self.base..end)
            .contains(&vaddr)
            .then_some(r2engine::body::Region {
                start: self.base,
                end,
                file_end: end,
                execute: true,
                write: false,
            })
    }
}

impl r2engine::body::Program for Mapped {
    fn is_entry(&self, _vaddr: u64) -> bool {
        false
    }
}

/// The function the bytes at `entry` begin, walked and prepared.
fn walked(code: Mapped, entry: u64) -> r2ssa::SsaArtifact {
    let machine = r2sleigh_lift::embedded_machine("x86-64").expect("x86-64 is embedded");
    let body = lift_body(entry, &machine.disasm, &code, &BTreeMap::new()).expect("the body lifts");
    r2ssa::SsaArtifact::for_decompile(&lifted(&body), Some(&r2ssa::Arch::new(machine.arch)))
        .expect("an artifact")
}

/// Each loop's trip count, once its stated trips recount the same from the graph.
fn trips_of(artifact: &r2ssa::SsaArtifact) -> Vec<Result<r2ssa::TripCount, r2ssa::TripRefusal>> {
    let loops = artifact.structured().loops.values();
    let checked = loops.inspect(|fact| assert!(fact.validate_trips(artifact)));
    checked.map(|fact| Ok(fact.trips.clone()?.count)).collect()
}

/// `fnv1a32` from `hashes_gcc_x64_O2`, `0x401330` to `0x401366`.
const FNV1A32: &[u8] = &[
    0xf3, 0x0f, 0x1e, 0xfa, 0x48, 0x85, 0xf6, 0x74, 0x27, 0x48, 0x01, 0xfe, 0xb8, 0xc5, 0x9d, 0x1c,
    0x81, 0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00, 0x0f, 0xb6, 0x17, 0x48, 0x83, 0xc7, 0x01, 0x31,
    0xd0, 0x69, 0xc0, 0x93, 0x01, 0x00, 0x01, 0x48, 0x39, 0xfe, 0x75, 0xec, 0xc3, 0x0f, 0x1f, 0x00,
    0xb8, 0xc5, 0x9d, 0x1c, 0x81, 0xc3,
];

#[test]
fn a_pointer_walked_to_its_end_runs_its_length_once_the_guard_excludes_zero() {
    let code = || Mapped {
        base: 0x401330,
        bytes: FNV1A32,
    };
    let artifact = walked(code(), 0x401330);
    let length = artifact
        .graph()
        .values
        .iter()
        .find(|value| value.var.to_string() == "RSI_0")
        .expect("rsi at entry")
        .id;
    let form = EntryAffineForm {
        width_bits: 64,
        terms: BTreeMap::from([(length, 1)]),
        constant: 0,
    };
    let [
        Ok(TripCount::Symbolic {
            form: counted,
            guard,
        }),
    ] = &trips_of(&artifact)[..]
    else {
        panic!("one symbolic count");
    };
    assert_eq!(*counted, form);
    // The guard is `test rsi, rsi; je` taken not equal, on the edge into the preheader.
    let (block, assumption) = (guard.block, &guard.assumption);
    assert_eq!(
        (block, assumption.predecessor, assumption.truth),
        (0x401339, 0x401330, false)
    );
    // The test is `cmp rsi, rdi` after `add rdi, 1`: the pointer's update against the end.
    let loop_fact = artifact
        .structured()
        .loops
        .values()
        .next()
        .expect("the loop");
    let test = loop_fact.trips.as_ref().expect("a count").test;
    let name = |value: ValueId| artifact.graph().value(value).map(|v| v.var.to_string());
    let tested = (name(test.induction), name(test.bound), test.reads_update);
    assert_eq!(tested, (Some("RDI_1".into()), Some("RSI_1".into()), true));
    // Entered past `test rsi, rsi; je`, nothing says the length is not zero, which is 2^64 trips.
    let unguarded = walked(code(), 0x401339);
    assert_eq!(trips_of(&unguarded), [Err(TripRefusal::ZeroNotExcluded)]);
}

/// A run longer than any function's (D18's budget) ends at the budget with a named stop, never
/// silently: hostile code chains overlapping jumps through megabytes of sections.
#[test]
fn a_body_past_the_budget_stops_there_by_name() {
    let mut bytes = vec![0x90u8; r2engine::body::BODY_INSTRUCTIONS + 16];
    bytes.push(0xc3);
    let program = reader(Box::leak(bytes.into_boxed_slice()));
    let body = lift_body(BASE, &x86_64(), &program, &BTreeMap::new()).expect("body");
    let walked: usize = (body.blocks.iter())
        .map(|block| block.lifted().size as usize)
        .sum();
    assert_eq!(walked, r2engine::body::BODY_INSTRUCTIONS);
    assert_eq!(
        body.unresolved.last().map(|stop| stop.reason),
        Some(UnresolvedReason::Budget)
    );
}

/// Two calls whose rel32 fields a static link fills: zero in the file, so read as they are each calls the next instruction.
const RELOCATED_CALLS: &[u8] = &[
    0xe8, 0x00, 0x00, 0x00, 0x00, // 0x1000 call <field at 0x1001>
    0xe8, 0x00, 0x00, 0x00, 0x00, // 0x1005 call <field at 0x1006>
    0xc3, // 0x100a ret
];

/// [`RELOCATED_CALLS`] with what the loader writes into each field.
struct Relocated(Vec<r2engine::program::LoaderWrite>);

impl r2engine::body::Bytes for Relocated {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        reader(RELOCATED_CALLS).read(vaddr, max)
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        reader(RELOCATED_CALLS).region(vaddr)
    }

    fn loader_writes(&self) -> &[r2engine::program::LoaderWrite] {
        &self.0
    }
}

impl r2engine::body::Program for Relocated {
    fn is_entry(&self, _vaddr: u64) -> bool {
        false
    }
}

fn field(
    place: u64,
    kind: r2engine::program::WriteKind,
    encoding: r2engine::program::Encoding,
) -> r2engine::program::LoaderWrite {
    r2engine::program::LoaderWrite {
        place,
        width: 4,
        kind,
        encoding,
    }
}

/// A call's target is where its stated relocation resolves, never the zero the file holds (audit W5).
#[test]
fn a_call_through_a_relocated_field_goes_where_the_relocation_resolves() {
    use r2engine::program::{Encoding, WriteKind};
    // `call g` as R_X86_64_PLT32 g - 4: the field holds g - 4 less its place.
    let program = Relocated(vec![
        field(0x1001, WriteKind::Absolute(0x2000 - 4), Encoding::FromPlace),
        field(0x1006, WriteKind::Absolute(0x3000 - 4), Encoding::FromPlace),
    ]);
    let body = lift_body(BASE, &x86_64(), &program, &BTreeMap::new()).expect("body");
    assert_eq!(body.calls, vec![0x2000, 0x3000]);
    assert!(body.unresolved.is_empty(), "{:?}", body.unresolved);
}

/// A field whose value the container does not state stops the walk with a typed reason: what its bytes decode to is not what runs.
#[test]
fn a_call_through_an_unstated_field_is_refused_not_read_from_the_file() {
    use r2engine::program::{Encoding, WriteKind};
    let program = Relocated(vec![
        field(0x1001, WriteKind::Absolute(0x2000 - 4), Encoding::FromPlace),
        field(0x1006, WriteKind::Unknown, Encoding::Typed),
    ]);
    let body = lift_body(BASE, &x86_64(), &program, &BTreeMap::new()).expect("body");
    assert_eq!(
        body.calls,
        vec![0x2000],
        "no call to 0x100a, the next instruction"
    );
    assert_eq!(
        (body.unresolved.iter())
            .map(|stop| (stop.addr, stop.reason))
            .collect::<Vec<_>>(),
        vec![(0x1005, UnresolvedReason::Relocated)]
    );
    let entry = Relocated(vec![field(0x1001, WriteKind::Unknown, Encoding::Typed)]);
    let error = lift_body(BASE, &x86_64(), &entry, &BTreeMap::new()).expect_err("refused");
    assert_eq!(error, r2engine::body::BodyError::EntryRelocated(BASE));
}

/// A capture of a walked body takes the walk's lift whole, block for block what decoding the
/// capture again gives; a capture of bytes no walked block holds is refused, never decoded (D716).
#[test]
fn a_capture_of_a_walk_takes_the_walk_s_lift() {
    use r2sleigh_lift::TrustedLiftedFunction;
    use r2source::native::{NativeBlock, NativeFunction};
    let embedded = r2sleigh_lift::embedded_machine("x86-64").expect("x86-64 is embedded");
    let body = lift_body(BASE, &embedded.disasm, &reader(DIAMOND), &BTreeMap::new()).expect("body");
    let profile = r2sleigh_lift::TrustedSleighProfile::X86_64;
    assert!(
        body.blocks
            .iter()
            .all(|block| block.lift.lifts_capture(profile))
    );
    let capture = |tampered: bool| {
        let blocks = body.blocks.iter().map(|block| {
            let mut bytes = block.bytes().to_vec();
            // `mov eax, 2` where the walk read `mov eax, 1`.
            if tampered && block.lifted().addr == 0x1006 {
                bytes[1] = 2;
            }
            NativeBlock {
                address: block.lifted().addr,
                bytes,
                successors: block.successors.clone(),
                switch: None,
                unresolved: false,
            }
        });
        let function = NativeFunction {
            address: BASE,
            name: "sym.diamond".to_owned(),
            blocks: blocks.collect(),
            calls: Vec::new(),
            string_literals: Vec::new(),
            immutable_literals: Vec::new(),
            read_only: Vec::new(),
            load: r2abi::statement::LoadBase::Unstated,
            static_data: Vec::new(),
            data_symbols: Vec::new(),
            data_types: None,
            code_pointer_tables: Vec::new(),
            interface: None,
            parameter_names: Vec::new(),
            stack_slot_names: Vec::new(),
            signature: None,
            closed_result: None,
            frame_saves: Vec::new(),
            landing_pads: 0,
            member_calls: Vec::new(),
        };
        let machine = crate::reuse::amd64(&embedded);
        r2source::native::capture(&machine, function).expect("a capture")
    };
    let walked = body.blocks.iter().map(|block| &block.lift);
    let walked = (TrustedLiftedFunction::from_walk(capture(false), walked))
        .expect("the walk holds the capture")
        .expect("the walk's lift");
    let decoded = r2sleigh_lift::Disassembler::lift_owned_function(capture(false)).expect("a lift");
    let blocks = |lift: &TrustedLiftedFunction| {
        let blocks = lift.lifted().blocks().iter();
        let block = |block: &r2sleigh_lift::GenuineLiftedBlock| {
            let spans = block.instruction_spans().to_vec();
            (block.block().addr, block.block().ops.clone(), spans)
        };
        blocks.map(block).collect::<Vec<_>>()
    };
    assert_eq!(blocks(&walked), blocks(&decoded));
    let other = body.blocks.iter().map(|block| &block.lift);
    let refused = TrustedLiftedFunction::from_walk(capture(true), other);
    let handed = refused.expect_err("a capture of bytes the walk did not lift");
    assert_eq!(
        handed.source.image().entry_address(),
        BASE,
        "the capture handed back"
    );
}
