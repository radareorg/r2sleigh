//! The function an address is in is the engine's answer, and none is a refusal (D749).

use crate::common;

use common::{BASE, FORKED, Literal, ONE};
use r2engine::native::NativeRefusal;
use r2engine::program::{Containing, OpenProgram, Uncontained};

/// `forked`'s `test edi, edi`, seven bytes past its entry.
const INSIDE_FORKED: u64 = FORKED + 7;

/// A seek inside a listed body is that body's; a listed entry is its own; padding no body holds
/// and an unmapped address name no function, and nothing renders one there.
#[test]
fn a_seek_inside_a_function_is_answered_by_the_function_holding_it() {
    let mut program = OpenProgram::of(Literal::new());
    let at = |program: &mut OpenProgram<Literal>, address| {
        program.function_at(address, None).expect("surveyed")
    };
    assert_eq!(at(&mut program, ONE), Containing::Listed(ONE));
    assert_eq!(at(&mut program, INSIDE_FORKED), Containing::Held(FORKED));
    // The `int3` padding after `one`'s `ret` is mapped and held by no body.
    let padding = ONE + 6;
    assert_eq!(
        at(&mut program, padding),
        Containing::None(Uncontained::Unheld(padding))
    );
    let unmapped = BASE + 0x10_0000;
    assert_eq!(
        at(&mut program, unmapped),
        Containing::None(Uncontained::Unmapped(unmapped))
    );
    let refusal = at(&mut program, padding).entry().expect_err("no function");
    assert_eq!(
        refusal.to_string(),
        "no function holds 0x1006: no body the program lists reaches it"
    );
}

/// The rendering a seek mid-function asks for is the containing function's, named for its entry.
#[test]
fn a_seek_inside_a_function_renders_the_function_not_one_at_the_seek() {
    let mut program = OpenProgram::of(Literal::new());
    let entry = (program.function_at(INSIDE_FORKED, None))
        .expect("surveyed")
        .entry()
        .expect("forked holds it");
    let rendered = program.rendered(entry).expect("forked renders");
    let text = rendered.response.output.text();
    assert!(text.contains("forked("), "{text}");
    assert!(!text.contains(&format!("{INSIDE_FORKED:x}(")), "{text}");
}

/// `a` and `b` each jump to one tail at 0x1010 that neither states: both bodies hold it.
const SHARED_TAIL: &[u8] = &[
    0xeb, 0x0e, // 0x1000 a: jmp 0x1010
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, //
    0xeb, 0x06, // 0x1008 b: jmp 0x1010
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, //
    0xb8, 0x01, 0x00, 0x00, 0x00, // 0x1010 mov eax, 1
    0xc3, // 0x1015 ret
];

/// Where bodies share a tail, the nearest entry below holds it; a hint naming another holder picks
/// it, and a hint naming no holder is not followed.
#[test]
fn a_shared_tail_is_the_nearest_entrys_unless_the_hint_names_another_holder() {
    const A: u64 = BASE;
    const B: u64 = BASE + 8;
    const TAIL: u64 = BASE + 0x12;
    let literal = Literal::of_code(SHARED_TAIL, &[("a", A, 2), ("b", B, 2)]);
    let mut program = OpenProgram::of(literal);
    assert_eq!(program.functions_holding(TAIL).expect("surveyed"), [A, B]);
    let at = |program: &mut OpenProgram<Literal>, hint| {
        program.function_at(TAIL, hint).expect("surveyed")
    };
    assert_eq!(at(&mut program, None), Containing::Held(B));
    assert_eq!(at(&mut program, Some(A)), Containing::Held(A));
    assert_eq!(at(&mut program, Some(BASE + 2)), Containing::Held(B));
}

/// `b` at 0x1008 jumps back to a tail at 0x1000 that no function states, `dcmp`'s shape in
/// `float_params`: the one body holding the tail begins above it.
const TAIL_BELOW: &[u8] = &[
    0xb8, 0x01, 0x00, 0x00, 0x00, // 0x1000 mov eax, 1
    0xc3, // 0x1005 ret
    0xcc, 0xcc, //
    0xeb, 0xf6, // 0x1008 b: jmp 0x1000
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, //
];

/// A seek below every holder's entry is the nearest holder's; a hint at the seek names no holder,
/// so the listed body's walk outranks radare2's start there (D749).
#[test]
fn a_seek_below_every_holders_entry_is_the_holders_even_with_a_hint_there() {
    const B: u64 = BASE + 8;
    let mut program = OpenProgram::of(Literal::of_code(TAIL_BELOW, &[("b", B, 2)]));
    assert_eq!(program.functions_holding(BASE).expect("surveyed"), [B]);
    for hint in [None, Some(BASE), Some(B)] {
        let held = program.function_at(BASE, hint).expect("surveyed");
        assert_eq!(held, Containing::Held(B), "{hint:?}");
    }
}

/// `mov eax, 1; ret` at 0x1000, then `int3` padding, in a program that states no function.
const UNSTATED: &[u8] = &[
    0xb8, 0x01, 0x00, 0x00, 0x00, // 0x1000 mov eax, 1
    0xc3, // 0x1005 ret
    0xcc, 0xcc, //
];

/// Where the program lists no function, a caller's hinted start is walked: its body holding the
/// seek answers it; one that does not, or cannot be walked, is refused with why.
#[test]
fn a_hinted_start_answers_only_where_its_walk_holds_the_seek() {
    let mut program = OpenProgram::of(Literal::of_code(UNSTATED, &[]));
    let ret = BASE + 5;
    let at = |program: &mut OpenProgram<Literal>, address, hint| {
        program.function_at(address, hint).expect("surveyed")
    };
    assert_eq!(
        at(&mut program, ret, None),
        Containing::None(Uncontained::Unheld(ret))
    );
    assert_eq!(at(&mut program, ret, Some(BASE)), Containing::Hinted(BASE));
    assert_eq!(at(&mut program, BASE, Some(BASE)), Containing::Hinted(BASE));
    let padding = BASE + 6;
    assert_eq!(
        at(&mut program, padding, Some(BASE)),
        Containing::None(Uncontained::Unreached {
            address: padding,
            hint: BASE
        })
    );
    let unmapped = BASE + 0x10_0000;
    let Containing::None(Uncontained::Unwalked { refusal, .. }) =
        at(&mut program, ret, Some(unmapped))
    else {
        panic!("an unmapped hint walks nothing");
    };
    assert!(refusal.names_no_function(), "{refusal:?}");
    assert!(matches!(refusal, NativeRefusal::Body(_)), "{refusal:?}");
}

/// Containment walks nothing: a stated start asks no survey, cold or held; an address inside a
/// body reads the held survey once (D749).
#[test]
fn a_containment_answer_asks_no_survey_at_a_stated_start_and_walks_nothing() {
    let mut program = OpenProgram::of(Literal::new());
    assert_eq!(program.function_at(ONE, None), Ok(Containing::Listed(ONE)));
    assert_eq!(program.analysis_stats().survey.computed, 0);
    program.functions().expect("it surveys");
    for (address, reads) in [(ONE, 0), (INSIDE_FORKED, 1)] {
        let before = program.analysis_stats();
        program.function_at(address, None).expect("surveyed");
        let after = program.analysis_stats();
        assert_eq!(
            after.survey.reused,
            before.survey.reused + reads,
            "{address:#x}"
        );
        assert_eq!(
            after.survey.computed, before.survey.computed,
            "{address:#x}"
        );
        assert_eq!(after.walked, before.walked, "{address:#x}");
    }
}
