//! ARM states the instruction set per function, in the low bit of the symbol
//! that names it. The same SLA decodes both, so the mode is a processor
//! context and Thumb is the specification Ghidra ships with `TMode` set.
#![cfg(feature = "arm")]

fn decoded(name: &str, bytes: &[u8], at: u64) -> (u32, usize) {
    let machine = r2sleigh_lift::embedded_machine(name).expect("embedded machine");
    let mut window = bytes.to_vec();
    window.resize(16, 0);
    let block = machine.disasm.lift(&window, at).expect("lift");
    (block.size, block.ops.len())
}

#[test]
fn thumb_reads_a_two_byte_push_where_arm_reads_four() {
    // push {r7, lr}; sub sp, 8   at 0x10548 of test/bins/elf/thumb-movpcadd
    let prologue = [0x80u8, 0xb5, 0x82, 0xb0];
    assert_eq!(decoded("arm-thumb", &prologue, 0x10548).0, 2);
    assert_eq!(decoded("arm", &prologue, 0x10548).0, 4);
}

#[test]
fn arm_and_thumb_are_the_same_instruction_set() {
    let arm = r2sleigh_lift::embedded_machine("arm").expect("arm machine");
    let thumb = r2sleigh_lift::embedded_machine("arm-thumb").expect("thumb machine");
    assert_eq!(arm.arch.name, thumb.arch.name);
}

/// The same move under `it eq` and under `it ne`: `cmp r0, #0; it <cond>; mov<cond> r0, #1`.
const EQ: [u8; 6] = [0x00, 0x28, 0x08, 0xbf, 0x01, 0x20];
const NE: [u8; 6] = [0x00, 0x28, 0x18, 0xbf, 0x01, 0x20];
const BASE: u64 = 0x1000;

fn window(code: &[u8], at: u64) -> Vec<u8> {
    let mut fetch = code[usize::try_from(at - BASE).expect("inside")..].to_vec();
    fetch.resize(16, 0);
    fetch
}

#[test]
fn a_decode_keeps_only_the_context_its_own_run_left() {
    use r2sleigh_lift::{Disassembler, TrustedSleighProfile};
    let profile = TrustedSleighProfile::ArmThumbLe;
    let ours = Disassembler::shared_trusted_profile(profile).expect("Thumb");
    let theirs = Disassembler::shared_trusted_profile(profile).expect("Thumb");
    assert!(ours.shares_loaded_specification(&theirs));
    let moved = BASE + 4;
    let spelled = |after: Option<r2sleigh_lift::Continuation>| {
        ours.decode(&window(&EQ, moved), moved, after.as_ref())
            .expect("decodes")
            .syntax
            .text()
    };
    let fresh = spelled(None);
    // The `it` of a run, and where it leaves the decoder for the move.
    let run = |disasm: &Disassembler, code: &[u8]| {
        [BASE, BASE + 2]
            .into_iter()
            .fold(None, |after: Option<r2sleigh_lift::Continuation>, at| {
                let one = disasm.decode(&window(code, at), at, after.as_ref());
                one.expect("decodes").continuation
            })
    };
    let own = spelled(run(&ours, &EQ));
    assert_ne!(own, fresh, "the `it` changed nothing");
    assert!(own.contains("eq"), "{own} runs under no `eq`");
    // Another run on the specification in between leaves its `it ne` with that run, not ours.
    let after = run(&ours, &EQ);
    run(&theirs, &NE);
    assert_eq!(spelled(after), own, "lost the run's own `it eq`");
}

/// `cmp r0, #0; itt eq; ldreq r0, [r1]; moveq r0, #1` and `cmp r0, #0; ite eq; moveq r0, #1;
/// movne r0, #0`: each instruction after the `it` decodes under its own condition.
const ITT: [u8; 8] = [0x00, 0x28, 0x04, 0xbf, 0x08, 0x68, 0x01, 0x20];
const ITE: [u8; 8] = [0x00, 0x28, 0x0c, 0xbf, 0x01, 0x20, 0x00, 0x20];

/// A read-only question asked of a decoder between two steps of a run.
#[derive(Debug, Clone, Copy)]
enum Query {
    Nothing,
    Spell,
    Native,
    Lift,
    Block,
    OtherRun,
}

const QUERIES: [Query; 6] = [
    Query::Nothing,
    Query::Spell,
    Query::Native,
    Query::Lift,
    Query::Block,
    Query::OtherRun,
];

fn ask(disasm: &r2sleigh_lift::Disassembler, query: Query) {
    // The other IT block's `it ne`, at the address the run continues from and elsewhere.
    let at = BASE + 4;
    let code = window(&NE, BASE + 2);
    match query {
        Query::Nothing => {}
        Query::Spell => drop(disasm.spell(&code, at, None)),
        Query::Native => drop(disasm.disasm_native(&code, at)),
        Query::Lift => drop(disasm.lift(&code, at)),
        Query::Block => drop(disasm.lift_block(&window(&NE, BASE), BASE, NE.len())),
        Query::OtherRun => {
            let other = r2sleigh_lift::Disassembler::shared_trusted_profile(
                r2sleigh_lift::TrustedSleighProfile::ArmThumbLe,
            )
            .expect("Thumb");
            let it = other.decode(&window(&NE, BASE + 2), BASE + 2, None);
            let after = it.expect("decodes").continuation;
            drop(other.decode(&window(&NE, BASE + 4), BASE + 4, after.as_ref()));
        }
    }
}

/// Decode `code` as one run with `between[i]` asked before step `i + 1`: each line's spelling and
/// the number of operations each instruction lifts to.
fn run_with(code: &[u8], between: &[Query]) -> (Vec<String>, Vec<usize>) {
    let disasm = r2sleigh_lift::Disassembler::shared_trusted_profile(
        r2sleigh_lift::TrustedSleighProfile::ArmThumbLe,
    )
    .expect("Thumb");
    let (mut at, mut after, mut spelled, mut lifted) = (BASE, None, Vec::new(), Vec::new());
    for step in 0..code.len() / 2 {
        if let Some(query) = step.checked_sub(1).and_then(|gap| between.get(gap)) {
            ask(&disasm, *query);
        }
        let fetch = window(code, at);
        let one = disasm.decode(&fetch, at, after.as_ref()).expect("decodes");
        let lift = disasm
            .lift_after(&fetch, at, after.as_ref())
            .expect("lifts");
        assert_eq!(
            Some(lift.continuation),
            one.continuation,
            "one context, two paths"
        );
        at += one.syntax.size as u64;
        after = one.continuation;
        spelled.push(one.syntax.text());
        lifted.push(lift.block.ops.len());
    }
    (spelled, lifted)
}

#[test]
fn an_it_block_keeps_each_condition_whatever_is_asked_between() {
    let (spelled, lifted) = run_with(&ITT, &[]);
    assert_eq!(
        spelled[1..],
        ["itt eq", "ldreq r0, [r1]", "moveq r0, 0x1"],
        "{spelled:?}"
    );
    let (ite, _) = run_with(&ITE, &[]);
    assert_eq!(
        ite[1..],
        ["ite eq", "moveq r0, 0x1", "movne r0, 0x0"],
        "{ite:?}"
    );
    // Every way of asking one question in each gap of the run leaves the run as it was.
    let gaps = ITT.len() / 2 - 1;
    for pattern in 0..QUERIES.len().pow(gaps as u32) {
        let between = (0..gaps)
            .map(|gap| QUERIES[pattern / QUERIES.len().pow(gap as u32) % QUERIES.len()])
            .collect::<Vec<_>>();
        assert_eq!(
            run_with(&ITT, &between),
            (spelled.clone(), lifted.clone()),
            "{between:?}"
        );
        assert_eq!(run_with(&ITE, &between).0, ite, "{between:?}");
    }
}

#[test]
fn a_spelling_after_an_it_reads_the_run_s_condition() {
    let thumb = r2sleigh_lift::embedded_machine("arm-thumb").expect("Thumb");
    let it = thumb.disasm.decode(&window(&ITT, BASE + 2), BASE + 2, None);
    let after = it.expect("decodes").continuation;
    let ld = thumb
        .disasm
        .spell(&window(&ITT, BASE + 4), BASE + 4, after.as_ref());
    assert_eq!(ld.expect("spells").text(), "ldreq r0, [r1]");
    let fresh = thumb.disasm.spell(&window(&ITT, BASE + 4), BASE + 4, None);
    assert_eq!(fresh.expect("spells").text(), "ldr r0, [r1]");
}

/// Decode `code` at `base` as one run, each instruction continuing the last; the spelling of each.
fn spelled_run(
    profile: r2sleigh_lift::TrustedSleighProfile,
    code: &[u8],
    base: u64,
) -> Vec<String> {
    let disasm = r2sleigh_lift::Disassembler::shared_trusted_profile(profile).expect("ARM");
    let (mut at, mut after, mut spelled) = (base, None, Vec::new());
    while at < base + code.len() as u64 {
        let mut fetch = code[usize::try_from(at - base).expect("inside")..].to_vec();
        fetch.resize(16, 0);
        let one = disasm.decode(&fetch, at, after.as_ref()).expect("decodes");
        at += one.syntax.size as u64;
        after = one.continuation;
        spelled.push(one.syntax.text());
    }
    spelled
}

#[test]
fn a_backward_blx_leaves_the_thumb_run_in_thumb() {
    // special-sym-with-dot.bin 0x472: `blx sym.imp.printf` back into ARM, then `mov.w lr, 0; str r0, [sp, 4]`.
    let code = [0xff, 0xf7, 0xa6, 0xef, 0x4f, 0xf0, 0x00, 0x0e, 0x01, 0x90];
    let spelled = spelled_run(
        r2sleigh_lift::TrustedSleighProfile::ArmThumbLe,
        &code,
        0x472,
    );
    assert_eq!(spelled.len(), 3, "{spelled:?}");
    assert!(spelled[1].starts_with("mov.w lr"), "{spelled:?}");
    // The target's instruction set is the decode's statement about that address alone.
    let thumb = r2sleigh_lift::embedded_machine("arm-thumb").expect("Thumb");
    let mut fetch = code.to_vec();
    fetch.resize(16, 0);
    let blx = thumb.disasm.decode(&fetch, 0x472, None).expect("decodes");
    let target = r2sleigh_lift::TargetContext {
        address: 0x3c0,
        foreign: true,
    };
    assert_eq!(blx.targets, [target]);
    fetch.rotate_left(4);
    let mov = thumb.disasm.decode(&fetch, 0x476, None).expect("decodes");
    assert!(mov.targets.is_empty(), "{:?}", mov.targets);
}

#[test]
fn a_backward_blx_leaves_the_arm_run_in_arm() {
    // `blx 0x1000` from 0x2000 into Thumb, then `mov r0, r1`.
    let code = [0xfe, 0xfb, 0xff, 0xfa, 0x01, 0x00, 0xa0, 0xe1];
    let spelled = spelled_run(
        r2sleigh_lift::TrustedSleighProfile::ArmCortexLe,
        &code,
        0x2000,
    );
    assert_eq!(spelled.len(), 2, "{spelled:?}");
    assert_eq!(spelled[1], "mov r0, r1", "{spelled:?}");
}

/// Decode `code` at `base` as one run; each instruction's spelling and the orderings its lift states.
fn ordered_run(code: &[u8], base: u64) -> Vec<(String, Vec<r2il::AccessOrdering>)> {
    let profile = r2sleigh_lift::TrustedSleighProfile::ArmThumbLe;
    let disasm = r2sleigh_lift::Disassembler::shared_trusted_profile(profile).expect("Thumb");
    let (mut at, mut after, mut run) = (base, None, Vec::new());
    while at < base + code.len() as u64 {
        let one = disasm
            .decode(&window_at(code, base, at), at, after.as_ref())
            .expect("decodes");
        let orderings = (one.lifted.expect("lifts").ops.iter())
            .filter_map(|op| op.access_ordering().map(|(ordering, _)| ordering))
            .collect();
        at += one.syntax.size as u64;
        after = one.continuation;
        run.push((one.syntax.text(), orderings));
    }
    run
}

fn window_at(code: &[u8], base: u64, at: u64) -> Vec<u8> {
    let mut fetch = code[usize::try_from(at - base).expect("inside")..].to_vec();
    fetch.resize(16, 0);
    fetch
}

/// An access's ordering is read from its P-code (D842), so the run's continuation holds and the
/// IT block's next instruction keeps its condition.
#[test]
fn an_it_block_keeps_its_conditions_past_a_load_and_states_the_acquire() {
    use r2il::AccessOrdering::{Acquire, Plain};
    // cmp r0, 0; itete eq; ldreq r0, [r1]; ldrne r0, [r2]; ldaeq r3, [r1]; ldrne r3, [r2]
    let f = [
        0x00, 0x28, 0x0b, 0xbf, 0x08, 0x68, 0x10, 0x68, 0xd1, 0xe8, 0xaf, 0x3f, 0x13, 0x68,
    ];
    let run = ordered_run(&f, 0x154);
    let spelled = run
        .iter()
        .map(|(text, _)| text.as_str())
        .collect::<Vec<_>>();
    assert_eq!(spelled.len(), 6, "{spelled:?}");
    for (at, prefix) in [(2, "ldreq r0"), (3, "ldrne r0"), (5, "ldrne r3")] {
        assert!(spelled[at].starts_with(prefix), "{at}: {spelled:?}");
    }
    assert_eq!(run[2].1, [Plain], "{run:?}");
    assert_eq!(run[4].1, [Acquire], "{spelled:?}");
    // cmp r0, 0; itt eq; ldaeq r3, [r1]; ldreq r2, [r1]
    let g = [0x00, 0x28, 0x04, 0xbf, 0xd1, 0xe8, 0xaf, 0x3f, 0x0a, 0x68];
    let run = ordered_run(&g, 0x166);
    assert!(run[3].0.starts_with("ldreq r2"), "{run:?}");
    assert_eq!(run[2].1, [Acquire], "{run:?}");
}

/// A predicated exclusive leaves the IT state as any instruction does: `moveq` after
/// `itt eq; ldrexeq` and after `itt eq; strexeq` keeps its condition.
#[test]
fn an_it_block_keeps_its_conditions_past_an_exclusive() {
    // cmp r0, 0; itt eq; ldrexeq r2, [r1]; moveq r0, 1
    let load = [0x00, 0x28, 0x04, 0xbf, 0x51, 0xe8, 0x00, 0x2f, 0x01, 0x20];
    // cmp r0, 0; itt eq; strexeq r3, r2, [r1]; moveq r0, 1
    let store = [0x00, 0x28, 0x04, 0xbf, 0x41, 0xe8, 0x00, 0x23, 0x01, 0x20];
    for (code, exclusive) in [(load, "ldrexeq r2"), (store, "strexeq r3")] {
        let run = spelled_run(
            r2sleigh_lift::TrustedSleighProfile::ArmThumbLe,
            &code,
            0x200,
        );
        assert_eq!(run.len(), 4, "{run:?}");
        assert!(run[2].starts_with(exclusive), "{run:?}");
        assert!(run[3].starts_with("moveq r0"), "{run:?}");
    }
}
