//! A call hands its callee exactly the arguments the callee's body states it takes, or shows what
//! it cannot prove (ROADMAP P7, audit W7): never the registers the caller happened to write.

use crate::common;

use common::{BASE, GLIBC, Literal};
use r2engine::program::info::{ArgumentHome, Fate};
use r2engine::program::{Libc, OpenProgram, PlatformEvidence};
use r2ssa::body_boundary::{SlotId, SlotUse};
use r2ssa::{SourceFloorCause, SourceUnprovenCall};

/// `f` writes both result registers and reads no argument (`xor eax, eax; pxor xmm0, xmm0`): its
/// result is unproven and its arity exact. `caller` sets `edi` and `esi` for nothing, then calls it.
const EXACT_WITH_AN_UNPROVEN_RESULT: &[u8] = &[
    0x31, 0xc0, // 1000 xor eax, eax
    0x66, 0x0f, 0xef, 0xc0, // 1002 pxor xmm0, xmm0
    0xc3, // 1006 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1007 padding
    0x53, // 1010 push rbx
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1011 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 1016 mov esi, 7
    0xe8, 0xe0, 0xff, 0xff, 0xff, // 101b call 0x1000
    0x5b, // 1020 pop rbx
    0x31, 0xc0, // 1021 xor eax, eax
    0xc3, // 1023 ret
];

/// `crc32_init(0x402060, 61)` was the registers gcc set for a later call: a callee whose arity is
/// exact keeps it when its result is unproven, so the call passes none (audit W7).
#[test]
fn an_exact_callee_with_an_unproven_result_is_called_with_exactly_its_arguments() {
    let text = OpenProgram::of(Literal::of_code(
        EXACT_WITH_AN_UNPROVEN_RESULT,
        &[("f", BASE, 0x07), ("caller", BASE + 0x10, 0x14)],
    ))
    .rendered(BASE + 0x10)
    .expect("it renders")
    .response
    .output
    .into_text();
    assert!(text.contains("f();"), "{text}");
    assert!(!text.contains("f(5"), "{text}");
}

/// `f`: `call g; add eax, 1; ret`, handing on the `rdi` it arrived with; `g`: `mov eax, [rdi]; ret`;
/// `caller`: `mov edi, 5; mov esi, 7; call f; ret`, `esi` set for nothing.
const HANDED_ON_ONE: &[u8] = &[
    0xe8, 0x0b, 0x00, 0x00, 0x00, // 1000 call 0x1010
    0x83, 0xc0, 0x01, // 1005 add eax, 1
    0xc3, // 1008 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1009 padding
    0x8b, 0x07, // 1010 mov eax, [rdi]
    0xc3, // 1012 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1013 padding
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1020 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 1025 mov esi, 7
    0xe8, 0xd1, 0xff, 0xff, 0xff, // 102a call 0x1000
    0xc3, // 102f ret
];

/// Resolved alone, `f`'s call to `g` may be handed any slot, so `f` takes at least none; under `aa`
/// `f` is resolved again against `g`, which takes exactly one, so `f` does too: `f(5)`, not the
/// `f(5, 7)` the caller's registers said (audit W7, `shape_bool_caller`).
#[test]
fn under_aa_a_floor_its_callee_owns_is_resolved_bottom_up() {
    let mut open = OpenProgram::of(Literal::of_code(
        HANDED_ON_ONE,
        &[
            ("f", BASE, 0x09),
            ("g", BASE + 0x10, 0x03),
            ("caller", BASE + 0x20, 0x10),
        ],
    ));
    open.analyse_program().expect("it surveys");
    let text = open
        .rendered(BASE + 0x20)
        .expect("it renders")
        .response
        .output
        .into_text();
    // `g` reads a dword through the slot, so it is a pointer to one (D610).
    assert!(
        text.contains("f((r2sleigh_word_u32*)(uint64_t)5U)"),
        "{text}"
    );
    assert!(!text.contains(", 7)"), "{text}");
}

/// Cold, `f` is resolved against `g` as under `aa` (D573): `f(5)`, never `f(5, 7)` nor a gap.
#[test]
fn a_cold_call_reads_its_callee_resolved_against_its_owner() {
    let text = OpenProgram::of(Literal::of_code(
        HANDED_ON_ONE,
        &[
            ("f", BASE, 0x09),
            ("g", BASE + 0x10, 0x03),
            ("caller", BASE + 0x20, 0x10),
        ],
    ))
    .rendered(BASE + 0x20)
    .expect("it renders")
    .response
    .output
    .into_text();
    assert!(
        text.contains("= (uint64_t)f((r2sleigh_word_u32*)(uint64_t)5U);"),
        "{text}"
    );
    assert!(!text.contains(", 7)"), "{text}");
    assert!(!text.contains("UnsupportedInstruction"), "{text}");
}

/// `g`'s row reads `rdi` exactly, so `f`'s floor naming `g` settles to one, exact; `f` prepared
/// against `g` at that arity (D610) recovers what `Arity` settles: the one rule's witness (D694).
#[test]
fn a_body_prepared_again_recovers_the_arity_its_row_settles() {
    let mut open = OpenProgram::of(Literal::of_code(
        HANDED_ON_ONE,
        &[
            ("f", BASE, 0x09),
            ("g", BASE + 0x10, 0x03),
            ("caller", BASE + 0x20, 0x10),
        ],
    ));
    let text = (open
        .rendered(BASE + 0x20)
        .expect("it renders")
        .response
        .output)
        .into_text();
    assert!(
        text.contains("f((r2sleigh_word_u32*)(uint64_t)5U)"),
        "{text}"
    );
    let stats = open.analysis_stats();
    assert_eq!(stats.arity_unwitnessed, 0, "{stats:?}");
    // One `Arity` composes `f` and `g`, the root's own one more (A1, D730); `g` is stated by its
    // alone read, never resolved.
    assert_eq!(
        (stats.arity.computed, stats.resolved.computed),
        (2, 1),
        "{stats:?}"
    );
}

/// `HANDED_ON_ONE` with `tail`: `mov edi, 5; mov esi, 7; jmp f` in place of `caller`.
const TAIL_PAST_A_FLOOR: &[u8] = &[
    0xe8, 0x0b, 0x00, 0x00, 0x00, // 1000 call 0x1010
    0x83, 0xc0, 0x01, // 1005 add eax, 1
    0xc3, // 1008 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1009 padding
    0x8b, 0x07, // 1010 mov eax, [rdi]
    0xc3, // 1012 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1013 padding
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1020 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 1025 mov esi, 7
    0xe9, 0xd1, 0xff, 0xff, 0xff, // 102a jmp 0x1000
];

/// A tail jump to `f`, resolved against `g` (D573), hands `f` its one slot: `return f(5)`.
#[test]
fn a_tail_jump_to_a_resolved_callee_hands_on_its_slots() {
    let text = OpenProgram::of(Literal::of_code(
        TAIL_PAST_A_FLOOR,
        &[
            ("f", BASE, 0x09),
            ("g", BASE + 0x10, 0x03),
            ("tail", BASE + 0x20, 0x0f),
        ],
    ))
    .rendered(BASE + 0x20)
    .expect("it renders")
    .response
    .output
    .into_text();
    assert!(
        text.contains("f((r2sleigh_word_u32*)(uint64_t)5U));"),
        "{text}"
    );
    assert!(!text.contains("TailTransferNotRendered"), "{text}");
}

/// `TAIL_PAST_A_FLOOR` with `tail` opening `sub rsp, 8`: the jump leaves a word above the
/// caller's return address.
const TAIL_BELOW_THE_ENTRY_FRAME: &[u8] = &[
    0xe8, 0x0b, 0x00, 0x00, 0x00, // 1000 call 0x1010
    0x83, 0xc0, 0x01, // 1005 add eax, 1
    0xc3, // 1008 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1009 padding
    0x8b, 0x07, // 1010 mov eax, [rdi]
    0xc3, // 1012 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1013 padding
    0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1024 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 1029 mov esi, 7
    0xe9, 0xcd, 0xff, 0xff, 0xff, // 102e jmp 0x1000
];

/// A jump with the stack pointer off its entry value is no tail call: `f` returns to the word
/// `tail` left on the stack, not to `tail`'s caller, so the text traps (D796).
#[test]
fn a_jump_below_the_entry_frame_is_no_tail_call() {
    let text = OpenProgram::of(Literal::of_code(
        TAIL_BELOW_THE_ENTRY_FRAME,
        &[
            ("f", BASE, 0x09),
            ("g", BASE + 0x10, 0x03),
            ("tail", BASE + 0x20, 0x13),
        ],
    ))
    .rendered(BASE + 0x20)
    .expect("it renders")
    .response
    .output
    .into_text();
    assert!(!text.contains("f("), "{text}");
    assert!(
        text.contains("the stack pointer is off its entry value"),
        "{text}"
    );
}

/// `caller`: `mov edi, 5; mov esi, 7; call [rip + 0x10]; ret`, the slot at 0x1020 the loader binds
/// to `puts`, in a segment the program may write.
const CALL_THROUGH_A_SLOT: &[u8] = &[
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1000 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 1005 mov esi, 7
    0xff, 0x15, 0x10, 0x00, 0x00, 0x00, // 100a call [rip + 0x10]
    0xc3, // 1010 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1011 padding
    0, 0, 0, 0, 0, 0, 0, 0, // 1020 the slot
];

/// `caller` over the slot bound to `import`, sealed after load or not.
fn slot_caller(import: &str, sealed: bool) -> String {
    slot_caller_in(
        Literal::of_code(CALL_THROUGH_A_SLOT, &[("caller", BASE, 0x11)]),
        import,
        sealed,
    )
}

/// `literal` with its slot at 0x1020 bound to `import`, sealed after load or not.
fn slot_bound(literal: Literal, import: &str, sealed: bool) -> Literal {
    let slot = BASE + 0x20;
    let literal = literal
        .writable_data_after(slot)
        .loader_written(common::import_write(slot, 8, import))
        .relocated(common::import_slot(slot, import));
    if sealed {
        literal.sealed(slot..slot + 8)
    } else {
        literal
    }
}

fn slot_caller_in(literal: Literal, import: &str, sealed: bool) -> String {
    OpenProgram::of(slot_bound(literal, import, sealed))
        .rendered(BASE)
        .expect("it renders")
        .response
        .output
        .into_text()
}

/// A call through a slot the loader binds to an import and seals is a call to that import, with
/// its declaration's arity: `puts(5)`, not a pointer call handed every register written (audit
/// W8). A slot the program may rebind stays a call through memory.
#[test]
fn a_call_through_a_sealed_import_slot_calls_the_import() {
    let text = slot_caller("puts", true);
    assert!(text.contains("puts((const char*)(uint64_t)5U)"), "{text}");
    assert!(!text.contains(", 7)"), "{text}");
    let text = slot_caller("puts", false);
    assert!(!text.contains("puts("), "{text}");
}

/// The import a sealed slot binds is called by name and refers to that slot, its only place in the
/// program, as radare2's `reloc.` flag and CALL xrefs place it; a slot it may rebind, nowhere (D751).
#[test]
fn a_call_through_a_sealed_slot_names_its_import_and_refers_to_the_slot() {
    let references = |sealed| {
        let literal = Literal::of_code(CALL_THROUGH_A_SLOT, &[("caller", BASE, 0x11)]);
        let rendered = (OpenProgram::of(slot_bound(literal, "puts", sealed)).rendered(BASE))
            .expect("it renders");
        let r2engine::EngineRendering::Function(function) = &rendered.response.output else {
            panic!("a function renders");
        };
        let emission = function.emission();
        let text = emission.definition();
        (emission.references().iter())
            .map(|(range, reference)| (text[range.clone()].to_owned(), *reference))
            .collect::<Vec<_>>()
    };
    let slot = r2dec::CReference::Import { slot: BASE + 0x20 };
    assert_eq!(references(true), [("puts".to_owned(), slot)]);
    assert_eq!(references(false), []);
}

/// `caller`: `call [rip + 0x1a]; jmp [rip + 0x14]`, both through the slot at 0x1020.
const CALL_THEN_TAIL_THROUGH_A_SLOT: &[u8] = &[
    0xff, 0x15, 0x1a, 0x00, 0x00, 0x00, // 1000 call [rip + 0x1a]
    0xff, 0x25, 0x14, 0x00, 0x00, 0x00, // 1006 jmp [rip + 0x14]
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, // 100c padding
    0, 0, 0, 0, 0, 0, 0, 0, // 1020 the slot
];

/// A call and a tail jump through one sealed slot both go through the import's slot: one
/// declaration, so the call is still written (bash's `array_dispose_element`, D751).
#[test]
fn a_call_and_a_tail_jump_through_one_sealed_slot_declare_one_import() {
    let literal = Literal::of_code(CALL_THEN_TAIL_THROUGH_A_SLOT, &[("caller", BASE, 0x0c)]);
    let rendered =
        (OpenProgram::of(slot_bound(literal, "free", true)).rendered(BASE)).expect("it renders");
    let r2engine::EngineRendering::Function(function) = &rendered.response.output else {
        panic!("a function renders");
    };
    let emission = function.emission();
    let text = emission.definition();
    assert!(!text.contains("disagrees"), "{text}");
    let references = (emission.references().iter())
        .map(|(range, reference)| (&text[range.clone()], *reference))
        .collect::<Vec<_>>();
    let free = ("free", r2dec::CReference::Import { slot: BASE + 0x20 });
    assert!(
        !references.is_empty() && references.iter().all(|r| *r == free),
        "{text}"
    );
}

/// `caller`: `mov edi, 5; jmp [rip + 0x15]`, the slot at 0x1020.
const TAIL_THROUGH_A_SLOT: &[u8] = &[
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1000 mov edi, 5
    0xff, 0x25, 0x15, 0x00, 0x00, 0x00, // 1005 jmp [rip + 0x15]
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 100b padding
    0, 0, 0, 0, 0, 0, 0, 0, // 1020 the slot
];

/// A jump through a sealed import slot is a tail call to the import: resolved, so no arity floor
/// and no unresolved transfer in the header; a slot the program may rebind stays unresolved (D705).
#[test]
fn a_tail_jump_through_a_sealed_slot_is_a_tail_call_to_its_import() {
    let open = |sealed| {
        let literal = Literal::of_code(TAIL_THROUGH_A_SLOT, &[("caller", BASE, 0x0b)]);
        OpenProgram::of(slot_bound(literal, "puts", sealed))
    };
    let mut sealed = open(true);
    let text = (sealed.rendered(BASE).expect("it renders").response.output).into_text();
    assert!(text.contains("puts((const char*)(uint64_t)5U)"), "{text}");
    assert!(text.contains("return "), "{text}");
    assert!(!text.contains("floor") && !text.contains("gap"), "{text}");
    let header = sealed.function_listing(BASE).expect("it lists").header;
    assert_eq!(header.unresolved, Some(0));
    let mut writable = open(false);
    let text = (writable.rendered(BASE).expect("it renders").response.output).into_text();
    assert!(!text.contains("puts"), "{text}");
    assert!(text.contains("UnresolvedIndirectBranch"), "{text}");
    let header = writable.function_listing(BASE).expect("it lists").header;
    assert_eq!(header.unresolved, Some(1));
}

/// `caller`: `push rbx; mov edi, 5; jmp [rip + 0x14]`, the slot at 0x1020.
const PUSH_THEN_TAIL_THROUGH_A_SLOT: &[u8] = &[
    0x53, // 1000 push rbx
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1001 mov edi, 5
    0xff, 0x25, 0x14, 0x00, 0x00, 0x00, // 1006 jmp [rip + 0x14]
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, // 100c padding
    0, 0, 0, 0, 0, 0, 0, 0, // 1020 the slot
];

/// A jump through a sealed slot with `rbx` pushed over the return address is no tail call: no
/// `return puts(5)`, the text traps, and the resolved target leaves the header's count at 0 (D796).
#[test]
fn a_jump_through_a_sealed_slot_off_the_entry_frame_is_no_tail_call() {
    let literal = Literal::of_code(PUSH_THEN_TAIL_THROUGH_A_SLOT, &[("caller", BASE, 0x0c)]);
    let mut program = OpenProgram::of(slot_bound(literal, "puts", true));
    let text = (program.rendered(BASE).expect("it renders").response.output).into_text();
    assert!(!text.contains("puts("), "{text}");
    assert!(
        text.contains("the stack pointer is off its entry value"),
        "{text}"
    );
    let header = program.function_listing(BASE).expect("it lists").header;
    assert_eq!(header.unresolved, Some(0));
}

/// `f`: `xor eax, eax; ret`; `caller`: `call f; movabs rax, f; call rax; ret`.
const DIRECT_AND_THROUGH_A_CONSTANT: &[u8] = &[
    0x31, 0xc0, // 1000 xor eax, eax
    0xc3, // 1002 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1003 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x48, 0xb8, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1015 movabs rax, 0x1000
    0xff, 0xd0, // 101f call rax
    0xc3, // 1021 ret
];

/// A register call whose target is the constant `f` enters `f` as the direct call does: one
/// declaration, and both names refer to its entry (D751).
#[test]
fn a_call_through_a_constant_register_enters_its_callee_as_a_direct_call_does() {
    let literal = Literal::of_code(
        DIRECT_AND_THROUGH_A_CONSTANT,
        &[("f", BASE, 0x03), ("caller", BASE + 0x10, 0x12)],
    );
    let rendered = (OpenProgram::of(literal).rendered(BASE + 0x10)).expect("it renders");
    let r2engine::EngineRendering::Function(function) = &rendered.response.output else {
        panic!("a function renders");
    };
    let emission = function.emission();
    let text = emission.definition();
    assert_eq!(text.matches("f();").count(), 2, "{text}");
    let references = (emission.references().iter())
        .map(|(range, reference)| (&text[range.clone()], *reference))
        .collect::<Vec<_>>();
    let f = ("f", r2dec::CReference::Function(BASE));
    assert_eq!(references, [f, f], "{text}");
}

/// `caller`: `call [rip + 0x1a]; mov eax, 7; ret`, the slot at 0x1020 the loader binds to an import.
pub(crate) const CALL_THROUGH_A_SLOT_THEN_RETURN_SEVEN: &[u8] = &[
    0xff, 0x15, 0x1a, 0x00, 0x00, 0x00, // 1000 call [rip + 0x1a]
    0xb8, 0x07, 0x00, 0x00, 0x00, // 1006 mov eax, 7
    0xc3, // 100b ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 100c padding
    0, 0, 0, 0, 0, 0, 0, 0, // 1020 the slot
];

/// A noreturn import ends the path only where the loader's binding stays: a slot the program may
/// rebind is an opaque call that comes back, so the code after it is walked and rendered.
#[test]
fn a_call_through_a_writable_noreturn_slot_comes_back_and_a_sealed_one_does_not() {
    let render = |sealed: bool| {
        let slot = BASE + 0x20;
        let mut literal = Literal::of_code(
            CALL_THROUGH_A_SLOT_THEN_RETURN_SEVEN,
            &[("caller", BASE, 0xc)],
        )
        .running_on(&[PlatformEvidence::Interpreter(Libc::Glibc)])
        .writable_data_after(slot)
        .loader_written(common::import_write(slot, 8, "_Exit"))
        .relocated(common::import_slot(slot, "_Exit"));
        if sealed {
            literal = literal.sealed(slot..slot + 8);
        }
        OpenProgram::of(literal)
            .rendered(BASE)
            .expect("it renders")
            .response
            .output
            .into_text()
    };
    let writable = render(false);
    assert!(writable.contains('7'), "{writable}");
    let sealed = render(true);
    assert!(sealed.contains("_Exit("), "{sealed}");
    assert!(!sealed.contains('7'), "{sealed}");
}

/// A sealed slot bound to gnulib's `xalloc_die`, which no row states (D406): the body after it is
/// kept, returns 7 and declares no `noreturn`, and the call carries a "may not return" marker (D797).
#[test]
fn a_call_through_a_sealed_slot_to_an_import_no_row_states_is_kept_and_may_not_return() {
    let slot = BASE + 0x20;
    let literal = Literal::of_code(
        CALL_THROUGH_A_SLOT_THEN_RETURN_SEVEN,
        &[("caller", BASE, 0xc)],
    )
    .running_on(&[PlatformEvidence::Interpreter(Libc::Glibc)])
    .writable_data_after(slot)
    .loader_written(common::import_write(slot, 8, "xalloc_die"))
    .relocated(common::import_slot(slot, "xalloc_die"))
    .sealed(slot..slot + 8);
    let mut open = OpenProgram::of(literal);
    let info = open.function_info(BASE).expect("it is described");
    assert!(info.noreturn.is_none(), "{:?}", info.noreturn);
    let text = open
        .rendered(BASE)
        .expect("it renders")
        .response
        .output
        .into_text();
    assert!(
        text.contains("call to xalloc_die: the import has no declaration"),
        "{text}"
    );
    let marker = "/* xalloc_die may not return: no library row states it */";
    assert!(text.contains(marker), "{text}");
    assert!(text.contains("return r2sleigh_carrier_u32(7);"), "{text}");
    assert!(natively(&open, BASE).contains(marker));
    assert!(!text.contains("noreturn"), "{text}");
}

/// ld.so's `call [__rtld_malloc]`: a sealed slot no relocation fills holds 0 in the file, and
/// start-up code may write it before the seal, so the call goes through memory, never to `fcn_0`.
#[test]
fn a_call_through_a_sealed_slot_the_loader_leaves_is_a_call_through_memory() {
    let slot = BASE + 0x20;
    let literal = Literal::of_code(CALL_THROUGH_A_SLOT, &[("caller", BASE, 0x11)])
        .writable_data_after(slot)
        .sealed(slot..slot + 8);
    let text = OpenProgram::of(literal)
        .rendered(BASE)
        .expect("it renders")
        .response
        .output
        .into_text();
    assert!(!text.contains("fcn_0"), "{text}");
    assert!(text.contains("call to an indirect target"), "{text}");
}

/// `mov eax, [rip + 0xa]; ret`, the word at 0x1010 holding 0x11223344 in the file.
const LOAD_A_WORD: &[u8] = &[
    0x8b, 0x05, 0x0a, 0x00, 0x00, 0x00, // 1000 mov eax, [rip + 0xa]
    0xc3, // 1006 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1007 padding
    0x44, 0x33, 0x22, 0x11, // 1010 the word
];

/// A RELRO word no record writes is the file's value when the interpreter relocates and seals the
/// image before its code runs; with no interpreter, start-up may write it first (ROADMAP M18, P5).
#[test]
fn a_load_of_a_sealed_word_folds_only_where_an_interpreter_seals_the_image() {
    let word = BASE + 0x10;
    let render = |interpreted: bool| {
        let mut literal = Literal::of_code(LOAD_A_WORD, &[("load", BASE, 0x7)])
            .writable_data_after(word)
            .sealed(word..word + 4);
        if interpreted {
            literal = literal.interpreted();
        }
        let rendered = OpenProgram::of(literal).rendered(BASE);
        rendered.expect("it renders").response.output.into_text()
    };
    assert!(render(true).contains("0x11223344"), "{}", render(true));
    assert!(!render(false).contains("0x11223344"), "{}", render(false));
}

/// A send to `objc_msgSend`, variadic as objc4 declares it, states no argument count: the call is
/// a gap naming the import and why, never an unsupported instruction (audit M3, RF's W10 case).
#[test]
fn a_variadic_call_with_no_count_is_a_gap_naming_its_callee() {
    let darwin = Literal::of_code(CALL_THROUGH_A_SLOT, &[("caller", BASE, 0x11)])
        .mach_o()
        .with_dylib("objc_msgSend", "/usr/lib/libobjc.A.dylib");
    let text = slot_caller_in(darwin, "objc_msgSend", true);
    assert!(
        text.contains(
            "call to objc_msgSend: variadic, its argument count unproven (no format parameter or tail count is declared) */"
        ),
        "{text}"
    );
    assert!(!text.contains("UnsupportedInstruction"), "{text}");
}

/// `entry` rendered by the native API over the program itself, not through a query's view.
fn natively(program: &OpenProgram<Literal>, entry: u64) -> String {
    use r2engine::native::Program;
    let target = program.target_at(entry).expect("a machine");
    let response = r2engine::native::decompile(&target, program, entry).expect("it decompiles");
    response.output.text().to_owned()
}

/// `caller` writes `edi` and calls the `.plt` stub bound to `import`, in a program the container
/// says runs on glibc.
fn plt_caller(import: &str) -> String {
    let glibc = r2engine::program::PlatformEvidence::Interpreter(r2engine::program::Libc::Glibc);
    OpenProgram::of(Literal::plt_passing(import).running_on(&[glibc]))
        .rendered(common::PLT_CALLER)
        .expect("it renders")
        .response
        .output
        .into_text()
}

/// An import's arity is its declaration's, never its stub's: `_Znwm`'s call renders one argument
/// (P7); its row cites no header (D411), so the caller's untouched `rsi` reaches it and floors it.
#[test]
fn an_import_takes_its_arity_from_its_declaration() {
    let text = plt_caller("_Znwm");
    assert!(text.contains("_Znwm(16"), "{text}");
    assert!(
        text.contains("the parameters are a floor: at least 0 (a register past them reaches the call to 0x1010)"),
        "{text}"
    );
}

/// An import no declaration states is a gap that says so, never a floor of 0 read off the
/// `jmp [slot]` its stub is (P7, C++ runtime).
#[test]
fn an_undeclared_import_is_a_gap_naming_its_missing_declaration() {
    let text = plt_caller("_ZN3Foo3barEv");
    assert!(
        text.contains(
            "call to _ZN3Foo3barEv: the import has no declaration to state its arguments */"
        ),
        "{text}"
    );
    assert!(!text.contains("_ZN3Foo3barEv(16"), "{text}");
}

/// A direct call to an import no row states is not "comes back" by default (D797): the code after
/// it is kept, a marker names the callee and why, and a stated import that returns carries none.
#[test]
fn a_call_to_an_import_no_row_states_is_kept_and_may_not_return() {
    let text = plt_caller("_ZN3Foo3barEv");
    let marker = "/* _ZN3Foo3barEv may not return: no library row states it */";
    let (before, after) = text.split_once(marker).expect(&text);
    assert!(before.contains("call to _ZN3Foo3barEv"), "{text}");
    assert!(after.contains("return"), "{text}");
    // `_Znwm`'s row is uncited: it states parameters, never whether the call comes back (D831).
    assert!(plt_caller("_Znwm").contains("/* _Znwm may not return: no library row states it */"));
    let glibc = PlatformEvidence::Interpreter(Libc::Glibc);
    let open = OpenProgram::of(Literal::plt_passing("_ZN3Foo3barEv").running_on(&[glibc]));
    assert!(natively(&open, common::PLT_CALLER).contains(marker));
}

/// glibc declares `__libc_start_main` with seven arguments: `place` puts the seventh in the
/// first stack slot, so a caller that stores none leaves that argument a gap naming it (D163).
#[test]
fn an_import_s_seventh_argument_is_placed_on_the_stack() {
    let text = plt_caller("__libc_start_main");
    assert!(
        text.contains("call to __libc_start_main: no value reaches its declared argument 6 */"),
        "{text}"
    );
}

/// After `.plt`: six register arguments, the seventh stored at `[rsp]`, then the call.
const SEVENTH_ON_THE_STACK: [u8; 0x56] = common::plt_then(&[
    0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
    0x48, 0xc7, 0x04, 0x24, 0x77, 0x00, 0x00, 0x00, // 1024 mov qword [rsp], 0x77
    0xbf, 0x01, 0x00, 0x00, 0x00, // 102c mov edi, 1
    0xbe, 0x02, 0x00, 0x00, 0x00, // 1031 mov esi, 2
    0xba, 0x03, 0x00, 0x00, 0x00, // 1036 mov edx, 3
    0xb9, 0x04, 0x00, 0x00, 0x00, // 103b mov ecx, 4
    0x41, 0xb8, 0x05, 0x00, 0x00, 0x00, // 1040 mov r8d, 5
    0x41, 0xb9, 0x06, 0x00, 0x00, 0x00, // 1046 mov r9d, 6
    0xe8, 0xbf, 0xff, 0xff, 0xff, // 104c call stub
    0x48, 0x83, 0xc4, 0x08, // 1051 add rsp, 8
    0xc3, // 1055 ret
]);

/// The declared seventh argument sits at entry + 8, past the return address the call pushes,
/// so the call reads the caller's `[rsp]` (D163, PR 352 review).
#[test]
fn a_declared_stack_argument_is_the_callers_outgoing_slot() {
    let literal = Literal::plt_wrapped("__libc_start_main", &SEVENTH_ON_THE_STACK);
    let text = OpenProgram::of(literal)
        .rendered(common::PLT_CALLER)
        .expect("it renders")
        .response
        .output
        .into_text();
    let arguments = common::call_arguments(&text, "__libc_start_main").unwrap_or_default();
    assert_eq!(arguments.len(), 7, "{text}");
    assert!(arguments[6].ends_with("119U"), "{text}");
}

/// A call's argument area starts at the stack pointer before the call pushes its return address,
/// so `__libc_start_main`'s seventh argument at the caller's `[rsp]` is an object it reaches (D351).
#[test]
fn a_declared_stack_argument_is_an_object_its_call_reaches() {
    let literal = Literal::plt_wrapped("__libc_start_main", &SEVENTH_ON_THE_STACK);
    let mut open = OpenProgram::of(literal);
    let prepared = open.prepared(common::PLT_CALLER).expect("it prepares");
    let artifact = prepared.artifact().shared_artifact();
    // `sub rsp, 8` puts the caller's `[rsp]` at entry - 8; the pushed return address is below it.
    let roots = &artifact.objects().entry_stack_roots;
    let argument = (roots.iter())
        .find(|(_, root)| root.offset == -8)
        .map(|(object, _)| *object)
        .expect("the seventh argument's object");
    let call = (artifact.graph().insts.iter())
        .find(|inst| {
            artifact
                .graph()
                .op(inst.id)
                .is_some_and(|op| op.call().is_some())
        })
        .expect("the call")
        .id;
    let reach = artifact.objects().frame_reach.call(call);
    assert_eq!(
        reach,
        &r2ssa::CallFrameReach::Objects([argument].into()),
        "{roots:?}"
    );
}

/// After `.plt`: `rdi` and `rsi` hold one value, and the call is `puts`, which reads `rdi` alone.
const ONE_VALUE_IN_TWO_REGISTERS: [u8; 0x2e] = common::plt_then(&[
    0xbf, 0x00, 0x10, 0x00, 0x00, // 1020 mov edi, 0x1000
    0x48, 0x89, 0xfe, // 1025 mov rsi, rdi
    0xe8, 0xe3, 0xff, 0xff, 0xff, // 1028 call stub
    0xc3, // 102d ret
]);

/// A call's read of a register its boundary does not pass is no read, found by the register the
/// `CallUse` names: `rsi` holds `puts`'s argument, yet `puts` reads only `rdi` (D283).
#[test]
fn a_register_holding_a_passed_value_is_no_read_where_the_call_does_not_pass_it() {
    let literal = Literal::plt_wrapped("puts", &ONE_VALUE_IN_TWO_REGISTERS);
    let mut open = OpenProgram::of(literal);
    let prepared = open.prepared(common::PLT_CALLER).expect("it prepares");
    let artifact = prepared.artifact().shared_artifact();
    let graph = artifact.graph();
    let boundary = (artifact.facts().boundaries.calls.values().next()).expect("the call boundary");
    let [argument] = boundary.arguments.as_slice() else {
        panic!("{boundary:?}");
    };
    let r2ssa::CallBoundarySlot::Register {
        storage: passed, ..
    } = argument.slot
    else {
        panic!("{argument:?}");
    };
    let reads = graph.call_boundary_reads(boundary.at);
    let unpassed = (reads.iter())
        .filter_map(|read| match graph.op(*read) {
            Some(r2ssa::SSAOp::CallUse { storage, .. }) if *storage != passed => Some(*read),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(!unpassed.is_empty(), "{reads:?}");
    for read in unpassed {
        let site = r2ssa::UseSite {
            inst: read,
            input_idx: 0,
        };
        assert!(
            artifact.ignored_reads().contains(&site),
            "{:?}",
            graph.op(read)
        );
    }
}

/// `f`: `test edi, edi; je ret; sub edi, 1; call f; ret`, a self-recursive function that never
/// writes `rsi`; `caller`: `mov edi, 5; mov esi, 7; call f; ret`.
const SELF_RECURSIVE: &[u8] = &[
    0x85, 0xff, // 1000 test edi, edi
    0x74, 0x08, // 1002 je 0x100c
    0x83, 0xef, 0x01, // 1004 sub edi, 1
    0xe8, 0xf4, 0xff, 0xff, 0xff, // 1007 call 0x1000
    0xc3, // 100c ret
    0xcc, 0xcc, 0xcc, // 100d padding
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1010 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 1015 mov esi, 7
    0xe8, 0xe1, 0xff, 0xff, 0xff, // 101a call 0x1000
    0xc3, // 101f ret
];

/// `root` rendered once `aa` surveyed the program.
fn surveyed(code: &'static [u8], functions: &[(&str, u64, u64)], root: u64) -> String {
    let mut open = OpenProgram::of(Literal::of_code(code, functions));
    open.analyse_program().expect("it surveys");
    open.rendered(root)
        .expect("it renders")
        .response
        .output
        .into_text()
}

/// Alone, `f`'s call to itself may be handed `rsi`, so its arity is a floor of one; the slot is
/// read only at a finite depth, so the least fixpoint is exact: `f(5)`, never `f(5, 7)`.
#[test]
fn under_aa_a_self_recursive_floor_is_its_least_fixpoint() {
    let functions = [("f", BASE, 0x0d), ("caller", BASE + 0x10, 0x10)];
    let text = surveyed(SELF_RECURSIVE, &functions, BASE + 0x10);
    assert!(
        text.contains("f(5") || text.contains("f((uint32_t)5"),
        "{text}"
    );
    assert!(!text.contains(", 7)"), "{text}");
    assert!(!text.contains("a floor"), "{text}");
}

/// gcc -O1's review.c `fact`: `mov eax, 1` before `cmp edi, 1`, so its call to itself is handed
/// `al` as well as `edi`.
const FACT_O1: &[u8] = &[
    0xf3, 0x0f, 0x1e, 0xfa, // 1000 endbr64
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1004 mov eax, 1
    0x83, 0xff, 0x01, // 1009 cmp edi, 1
    0x7f, 0x01, // 100c jg 0x100f
    0xc3, // 100e ret
    0x53, // 100f push rbx
    0x89, 0xfb, // 1010 mov ebx, edi
    0x8d, 0x7f, 0xff, // 1012 lea edi, [rdi - 1]
    0xe8, 0xe6, 0xff, 0xff, 0xff, // 1015 call 0x1000
    0x0f, 0xaf, 0xc3, // 101a imul eax, ebx
    0x5b, // 101d pop rbx
    0xc3, // 101e ret
];

/// Under `aa` the root reads itself resolved, as its callers do: its recursive call takes the one
/// argument `fact`'s least fixpoint states, never the `al` count W14 refuses on a floor.
#[test]
fn under_aa_a_recursive_root_calls_itself_with_its_resolved_arity() {
    let mut open =
        OpenProgram::of(Literal::of_code(FACT_O1, &[("fact", BASE, 0x1f)]).running_on(GLIBC));
    open.analyse_program().expect("it surveys");
    let text = open
        .rendered(BASE)
        .expect("it renders")
        .response
        .output
        .into_text();
    assert!(text.contains("= (uint64_t)(uint32_t)fact("), "{text}");
    assert!(!text.contains("vector count"), "{text}");
}

/// `a`: `test edi, edi; je ret; sub edi, 1; call b; ret`, handing `b` the `rsi` it never wrote;
/// `b`: `test esi, esi; je ret; sub edi, 1; call a; ret`; `caller` writes `edi`, `esi` and `edx`.
const MUTUAL_RISE: &[u8] = &[
    0x85, 0xff, // 1000 test edi, edi
    0x74, 0x08, // 1002 je 0x100c
    0x83, 0xef, 0x01, // 1004 sub edi, 1
    0xe8, 0x04, 0x00, 0x00, 0x00, // 1007 call 0x1010
    0xc3, // 100c ret
    0xcc, 0xcc, 0xcc, // 100d padding
    0x85, 0xf6, // 1010 test esi, esi
    0x74, 0x08, // 1012 je 0x101c
    0x83, 0xef, 0x01, // 1014 sub edi, 1
    0xe8, 0xe4, 0xff, 0xff, 0xff, // 1017 call 0x1000
    0xc3, // 101c ret
    0xcc, 0xcc, 0xcc, // 101d padding
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1020 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 1025 mov esi, 7
    0xba, 0x09, 0x00, 0x00, 0x00, // 102a mov edx, 9
    0xe8, 0xcc, 0xff, 0xff, 0xff, // 102f call 0x1000
    0xc3, // 1034 ret
];

/// Alone `a` reads one slot and `b` two, each a floor the other owns. Seeded exact there, `a` hands
/// `b` its `rsi` and rises to two, so `b` is resolved again: `a(5, 7)`, never `a(5)` nor `, 9)`.
#[test]
fn under_aa_a_two_member_cycle_rises_to_its_least_fixpoint() {
    let functions = [
        ("a", BASE, 0x0d),
        ("b", BASE + 0x10, 0x0d),
        ("caller", BASE + 0x20, 0x15),
    ];
    let text = surveyed(MUTUAL_RISE, &functions, BASE + 0x20);
    assert!(text.contains("a(5, 7)"), "{text}");
    assert!(!text.contains(", 9)"), "{text}");
    assert!(!text.contains("a floor"), "{text}");
}

/// `p` calls `q` and `q` calls `r`, each handing on the `rsi` it never wrote; `r` reads `esi` and
/// calls `p`; `caller` writes `edi`, `esi` and `edx` and calls `p`.
const RISE_THROUGH_A_CHAIN: &[u8] = &[
    0x85, 0xff, // 1000 test edi, edi
    0x74, 0x08, // 1002 je 0x100c
    0x83, 0xef, 0x01, // 1004 sub edi, 1
    0xe8, 0x04, 0x00, 0x00, 0x00, // 1007 call 0x1010
    0xc3, // 100c ret
    0xcc, 0xcc, 0xcc, // 100d padding
    0x85, 0xff, // 1010 test edi, edi
    0x74, 0x08, // 1012 je 0x101c
    0x83, 0xef, 0x01, // 1014 sub edi, 1
    0xe8, 0x04, 0x00, 0x00, 0x00, // 1017 call 0x1020
    0xc3, // 101c ret
    0xcc, 0xcc, 0xcc, // 101d padding
    0x85, 0xf6, // 1020 test esi, esi
    0x74, 0x08, // 1022 je 0x102c
    0x83, 0xef, 0x01, // 1024 sub edi, 1
    0xe8, 0xd4, 0xff, 0xff, 0xff, // 1027 call 0x1000
    0xc3, // 102c ret
    0xcc, 0xcc, 0xcc, // 102d padding
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1030 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 1035 mov esi, 7
    0xba, 0x09, 0x00, 0x00, 0x00, // 103a mov edx, 9
    0xe8, 0xbc, 0xff, 0xff, 0xff, // 103f call 0x1000
    0xc3, // 1044 ret
];

/// Resolved first against `q`'s seed of one, `p` stays at one; `q` then rises to two against `r`,
/// so `p`, which calls it, is resolved again and rises too: `p(5, 7)`, never `p(5)`.
#[test]
fn under_aa_a_rise_resolves_again_the_members_that_call_it() {
    let functions = [
        ("p", BASE, 0x0d),
        ("q", BASE + 0x10, 0x0d),
        ("r", BASE + 0x20, 0x0d),
        ("caller", BASE + 0x30, 0x15),
    ];
    let text = surveyed(RISE_THROUGH_A_CHAIN, &functions, BASE + 0x30);
    assert!(text.contains("p(5, 7)"), "{text}");
    assert!(!text.contains(", 9)"), "{text}");
    assert!(!text.contains("a floor"), "{text}");
}

/// `f`: `call [rdi]; call g; ret`, its result `g`'s; `g`: `test edi, edi; je ret; call f; ret`;
/// `caller`: `mov edi, 5; mov esi, 7; call g; ret`.
const CYCLE_THROUGH_AN_INDIRECT_CALL: &[u8] = &[
    0xff, 0x17, // 1000 call [rdi]
    0xe8, 0x09, 0x00, 0x00, 0x00, // 1002 call 0x1010
    0xc3, // 1007 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1008 padding
    0x85, 0xff, // 1010 test edi, edi
    0x74, 0x05, // 1012 je 0x1019
    0xe8, 0xe7, 0xff, 0xff, 0xff, // 1014 call 0x1000
    0xc3, // 1019 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 101a padding
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1020 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 1025 mov esi, 7
    0xe8, 0xe1, 0xff, 0xff, 0xff, // 102a call 0x1010
    0xc3, // 102f ret
];

/// `f`'s indirect call may be handed any slot, a floor no member owns, so `g`, which hands `f` its
/// `rdi`, stays a floor through it: the call is a gap, never `g(5)` nor `g(5, 7)`.
#[test]
fn under_aa_a_cycle_through_an_indirect_call_stays_a_floor() {
    let functions = [
        ("f", BASE, 0x08),
        ("g", BASE + 0x10, 0x0a),
        ("caller", BASE + 0x20, 0x10),
    ];
    let text = surveyed(CYCLE_THROUGH_AN_INDIRECT_CALL, &functions, BASE + 0x20);
    assert!(
        text.contains("call to g: its arity is only at least 1 (a floor), and this call writes 2"),
        "{text}"
    );
    assert!(!text.contains("g(5"), "{text}");
}

/// review.c's `dispatch(fn, a)`, writing `edx` before `call rax`: a floor of two listing `rcx` to
/// `r9`, never `rdx`; `three` writes `edi` to `edx` before calling it, `four` `ecx` as well.
const DISPATCH_PAST_A_WRITTEN_SLOT: &[u8] = &[
    0x48, 0x89, 0xf8, // 1000 mov rax, rdi
    0x89, 0xf7, // 1003 mov edi, esi
    0xba, 0x01, 0x00, 0x00, 0x00, // 1005 mov edx, 1
    0xff, 0xd0, // 100a call rax
    0xc3, // 100c ret
    0xcc, 0xcc, 0xcc, // 100d padding
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1010 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 1015 mov esi, 7
    0xba, 0x09, 0x00, 0x00, 0x00, // 101a mov edx, 9
    0xe8, 0xdc, 0xff, 0xff, 0xff, // 101f call 0x1000
    0xc3, // 1024 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1025 padding
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1030 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 1035 mov esi, 7
    0xba, 0x09, 0x00, 0x00, 0x00, // 103a mov edx, 9
    0xb9, 0x0b, 0x00, 0x00, 0x00, // 103f mov ecx, 11
    0xe8, 0xb7, 0xff, 0xff, 0xff, // 1044 call 0x1000
    0xc3, // 1049 ret
];

/// A floor lists what a call may read past it (D694): a call writing only unlisted slots past the
/// floor passes exactly the floor, `d(5, 7)`; one writing a listed slot stays a gap (D669).
#[test]
fn a_call_past_a_floor_passes_the_floor_where_the_callee_lists_no_written_slot() {
    let functions = [
        ("d", BASE, 0x0d),
        ("three", BASE + 0x10, 0x15),
        ("four", BASE + 0x30, 0x1a),
    ];
    let three = surveyed(DISPATCH_PAST_A_WRITTEN_SLOT, &functions, BASE + 0x10);
    assert!(three.contains("d(5, 7)"), "{three}");
    assert!(!three.contains("a floor), and this call writes"), "{three}");
    let four = surveyed(DISPATCH_PAST_A_WRITTEN_SLOT, &functions, BASE + 0x30);
    assert!(
        four.contains("call to d: its arity is only at least 2 (a floor), and this call writes 4"),
        "{four}"
    );
    assert!(!four.contains("d(5, 7"), "{four}");
}

/// `d` of `DISPATCH_PAST_A_WRITTEN_SLOT`, handing `xmm0` on to `call rax` unwritten; `fp` writes
/// `edi`, `esi` and `xmm0` before calling it, `fp_past` `edx` as well.
const DISPATCH_PAST_A_FLOAT: &[u8] = &[
    0x48, 0x89, 0xf8, // 1000 mov rax, rdi
    0x89, 0xf7, // 1003 mov edi, esi
    0xba, 0x01, 0x00, 0x00, 0x00, // 1005 mov edx, 1
    0xff, 0xd0, // 100a call rax
    0xc3, // 100c ret
    0xcc, 0xcc, 0xcc, // 100d padding
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1010 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 1015 mov esi, 7
    0x66, 0x0f, 0xef, 0xc0, // 101a pxor xmm0, xmm0
    0xe8, 0xdd, 0xff, 0xff, 0xff, // 101e call 0x1000
    0xc3, // 1023 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1024 padding
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1030 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 1035 mov esi, 7
    0xba, 0x09, 0x00, 0x00, 0x00, // 103a mov edx, 9
    0x66, 0x0f, 0xef, 0xc0, // 103f pxor xmm0, xmm0
    0xe8, 0xb8, 0xff, 0xff, 0xff, // 1043 call 0x1000
    0xc3, // 1048 ret
];

/// The same shapes on AArch64: `d` (`mov x16, x0; mov w0, w1; mov w2, 1; blr x16`) hands `d0` on
/// unwritten; `fp` writes `w0`, `w1` and `d0`, `three` `w0` to `w2`, `fp_past` all four.
const AARCH64_DISPATCH_PAST_A_FLOAT: &[u8] = &[
    0xfd, 0x7b, 0xbf, 0xa9, // 1000 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 1004 mov x29, sp
    0xf0, 0x03, 0x00, 0xaa, // 1008 mov x16, x0
    0xe0, 0x03, 0x01, 0x2a, // 100c mov w0, w1
    0x22, 0x00, 0x80, 0x52, // 1010 mov w2, 1
    0x00, 0x02, 0x3f, 0xd6, // 1014 blr x16
    0xfd, 0x7b, 0xc1, 0xa8, // 1018 ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 101c ret
    0xfd, 0x7b, 0xbf, 0xa9, // 1020 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 1024 mov x29, sp
    0xa0, 0x00, 0x80, 0x52, // 1028 mov w0, 5
    0xe1, 0x00, 0x80, 0x52, // 102c mov w1, 7
    0xe0, 0x03, 0x67, 0x9e, // 1030 fmov d0, xzr
    0xf3, 0xff, 0xff, 0x97, // 1034 bl 0x1000
    0xfd, 0x7b, 0xc1, 0xa8, // 1038 ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 103c ret
    0xfd, 0x7b, 0xbf, 0xa9, // 1040 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 1044 mov x29, sp
    0xa0, 0x00, 0x80, 0x52, // 1048 mov w0, 5
    0xe1, 0x00, 0x80, 0x52, // 104c mov w1, 7
    0x22, 0x01, 0x80, 0x52, // 1050 mov w2, 9
    0xeb, 0xff, 0xff, 0x97, // 1054 bl 0x1000
    0xfd, 0x7b, 0xc1, 0xa8, // 1058 ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 105c ret
    0xfd, 0x7b, 0xbf, 0xa9, // 1060 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 1064 mov x29, sp
    0xa0, 0x00, 0x80, 0x52, // 1068 mov w0, 5
    0xe1, 0x00, 0x80, 0x52, // 106c mov w1, 7
    0x22, 0x01, 0x80, 0x52, // 1070 mov w2, 9
    0xe0, 0x03, 0x67, 0x9e, // 1074 fmov d0, xzr
    0xe2, 0xff, 0xff, 0x97, // 1078 bl 0x1000
    0xfd, 0x7b, 0xc1, 0xa8, // 107c ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 1080 ret
];

/// A float register the floor may read is an argument the integer count never sees: a call writing
/// one stays a gap whether it writes the floor's integers or more, on both arches (D669).
#[test]
fn a_call_writing_a_float_register_its_floor_may_read_stays_a_gap() {
    let x86 = [
        ("d", BASE, 0x0d),
        ("fp", BASE + 0x10, 0x14),
        ("fp_past", BASE + 0x30, 0x19),
    ];
    let arm = [
        ("d", BASE, 0x20),
        ("fp", BASE + 0x20, 0x20),
        ("three", BASE + 0x40, 0x20),
        ("fp_past", BASE + 0x60, 0x24),
    ];
    let aarch64 = |root| {
        let literal = Literal::of_code(AARCH64_DISPATCH_PAST_A_FLOAT, &arm).in_aarch64();
        let mut open = OpenProgram::of(literal);
        open.analyse_program().expect("it surveys");
        let rendered = open.rendered(root).expect("it renders");
        rendered.response.output.into_text()
    };
    let three = aarch64(BASE + 0x40);
    assert!(three.contains("d(5, 7)"), "{three}");
    let gaps = [
        (surveyed(DISPATCH_PAST_A_FLOAT, &x86, BASE + 0x10), 3),
        (surveyed(DISPATCH_PAST_A_FLOAT, &x86, BASE + 0x30), 4),
        (aarch64(BASE + 0x20), 3),
        (aarch64(BASE + 0x60), 4),
    ];
    for (text, written) in gaps {
        let gap = format!(
            "call to d: its arity is only at least 2 (a floor), and this call writes {written}"
        );
        assert!(text.contains(&gap), "{text}");
        assert!(!text.contains("d(5, 7"), "{text}");
    }
}

/// A refused floor call still passes what its floor proves: the gap's residual names both values
/// below the floor, and never states the call itself (shared-analyses §6.3).
#[test]
fn a_call_refused_past_its_floor_still_passes_the_floor() {
    let x86 = [
        ("d", BASE, 0x0d),
        ("fp", BASE + 0x10, 0x14),
        ("fp_past", BASE + 0x30, 0x19),
    ];
    for root in [BASE + 0x10, BASE + 0x30] {
        let text = surveyed(DISPATCH_PAST_A_FLOAT, &x86, root);
        let gap =
            (text.lines()).find(|line| line.contains("call to d: its arity is only at least 2"));
        let gap = gap.unwrap_or_else(|| panic!("a floor gap: {text}"));
        let passed = gap
            .trim_start()
            .split("; /* r2dec gap")
            .next()
            .unwrap_or_default();
        assert!(passed.starts_with("r2sleigh_residual_void("), "{gap}");
        assert!(passed.ends_with(", (uint64_t)5U, (uint64_t)7U)"), "{gap}");
        assert!(!text.contains("d(5"), "{text}");
    }
}

/// The line of `text` holding the gap of a call to `d`, whose arity is a floor of two.
fn floor_gap(text: &str) -> &str {
    (text.lines())
        .find(|line| line.contains("call to d: its arity is only at least 2"))
        .unwrap_or_else(|| panic!("a floor gap: {text}"))
        .trim_start()
}

/// `d` reads `rsi`, overwrites `rdi` and hands the rest on to `call rax`; `holed` computes an
/// `edi`, writes `esi` and `edx` and calls it.
const DISPATCH_PAST_A_HOLE: &[u8] = &[
    0x48, 0x89, 0xf0, // 1000 mov rax, rsi
    0xbf, 0x01, 0x00, 0x00, 0x00, // 1003 mov edi, 1
    0xff, 0xd0, // 1008 call rax
    0xc3, // 100a ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 100b padding
    0x6b, 0xff, 0x07, // 1010 imul edi, edi, 7
    0xbe, 0x05, 0x00, 0x00, 0x00, // 1013 mov esi, 5
    0xba, 0x09, 0x00, 0x00, 0x00, // 1018 mov edx, 9
    0xe8, 0xde, 0xff, 0xff, 0xff, // 101d call 0x1000
    0xc3, // 1022 ret
];

/// A slot the floor's callee never reads is a hole in the gap as in a rendered call: its typed
/// residual, no value of the caller's, and the value read past it still passed.
#[test]
fn a_call_refused_past_its_floor_passes_a_hole_no_value() {
    let functions = [("d", BASE, 0x0b), ("holed", BASE + 0x10, 0x13)];
    let text = surveyed(DISPATCH_PAST_A_HOLE, &functions, BASE + 0x10);
    let passed = "r2sleigh_residual_void(1, (r2sleigh_unread_u64)0, (uint64_t)5U); ";
    assert!(floor_gap(&text).starts_with(passed), "{text}");
}

/// `d` of `DISPATCH_PAST_A_FLOAT`; `merged` passes `5`, or `9` where `esi` is set, with `7`, and
/// writes `xmm0`.
const DISPATCH_PAST_A_MERGE: &[u8] = &[
    0x48, 0x89, 0xf8, // 1000 mov rax, rdi
    0x89, 0xf7, // 1003 mov edi, esi
    0xba, 0x01, 0x00, 0x00, 0x00, // 1005 mov edx, 1
    0xff, 0xd0, // 100a call rax
    0xc3, // 100c ret
    0xcc, 0xcc, 0xcc, // 100d padding
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1010 mov edi, 5
    0x85, 0xf6, // 1015 test esi, esi
    0x74, 0x05, // 1017 je 0x101e
    0xbf, 0x09, 0x00, 0x00, 0x00, // 1019 mov edi, 9
    0xbe, 0x07, 0x00, 0x00, 0x00, // 101e mov esi, 7
    0x66, 0x0f, 0xef, 0xc0, // 1023 pxor xmm0, xmm0
    0xe8, 0xd4, 0xff, 0xff, 0xff, // 1027 call 0x1000
    0xc3, // 102c ret
];

/// A merged value only a refused call passes is a local both branches assign, never a residual.
#[test]
fn a_merged_value_a_gap_passes_is_the_local_its_branches_assign() {
    let functions = [("d", BASE, 0x0d), ("merged", BASE + 0x10, 0x1d)];
    let text = surveyed(DISPATCH_PAST_A_MERGE, &functions, BASE + 0x10);
    let assigned = "rdi_3 = (uint8_t)((uint32_t)arg1 == (uint32_t)0U) ? 5 : 9;";
    assert!(text.contains(assigned), "{text}");
    let passed = "r2sleigh_residual_void(1, rdi_3, (uint64_t)7U); ";
    assert!(floor_gap(&text).starts_with(passed), "{text}");
}

/// `d` of `DISPATCH_PAST_A_FLOAT`; `after` calls through `rdi`, passes what that left in `eax` with
/// `7`, and writes `xmm0`.
const DISPATCH_PAST_A_GAPPED_RESULT: &[u8] = &[
    0x48, 0x89, 0xf8, // 1000 mov rax, rdi
    0x89, 0xf7, // 1003 mov edi, esi
    0xba, 0x01, 0x00, 0x00, 0x00, // 1005 mov edx, 1
    0xff, 0xd0, // 100a call rax
    0xc3, // 100c ret
    0xcc, 0xcc, 0xcc, // 100d padding
    0xff, 0xd7, // 1010 call rdi
    0x89, 0xc7, // 1012 mov edi, eax
    0xbe, 0x07, 0x00, 0x00, 0x00, // 1014 mov esi, 7
    0x66, 0x0f, 0xef, 0xc0, // 1019 pxor xmm0, xmm0
    0xe8, 0xde, 0xff, 0xff, 0xff, // 101d call 0x1000
    0xc3, // 1022 ret
];

/// A refused call's argument no statement assigned is a residual in its gap, and the proof line
/// names the read as it does any other.
#[test]
fn a_never_assigned_value_a_gap_passes_is_on_the_proof_line() {
    let functions = [("d", BASE, 0x0d), ("after", BASE + 0x10, 0x13)];
    let text = surveyed(DISPATCH_PAST_A_GAPPED_RESULT, &functions, BASE + 0x10);
    let passed = ", (uint64_t)(uint32_t)r2sleigh_residual_u64(4), (uint64_t)7U); ";
    assert!(floor_gap(&text).contains(passed), "{text}");
    let proof = (text.lines()).find(|line| line.contains("r2dec proof"));
    let proof = proof.unwrap_or_else(|| panic!("a proof line: {text}"));
    let named = "1 never assigned, read as residuals (RAX_1 owed to a call gap)";
    assert!(proof.contains(named), "{text}");
}

/// `d` of `AARCH64_DISPATCH_PAST_A_FLOAT`; `assumed` stores a byte at an unbounded index of its
/// frame, then passes the frame word it loads with `7`, writing `w2` and `w3` past the floor.
const AARCH64_DISPATCH_PAST_AN_ASSUMED_LOAD: &[u8] = &[
    0xfd, 0x7b, 0xbf, 0xa9, // 1000 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 1004 mov x29, sp
    0xf0, 0x03, 0x00, 0xaa, // 1008 mov x16, x0
    0xe0, 0x03, 0x01, 0x2a, // 100c mov w0, w1
    0x22, 0x00, 0x80, 0x52, // 1010 mov w2, 1
    0x00, 0x02, 0x3f, 0xd6, // 1014 blr x16
    0xfd, 0x7b, 0xc1, 0xa8, // 1018 ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 101c ret
    0xff, 0xc3, 0x00, 0xd1, // 1020 sub sp, sp, 0x30
    0xfe, 0x13, 0x00, 0xf9, // 1024 str x30, [sp, 0x20]
    0xff, 0x6b, 0x20, 0x38, // 1028 strb wzr, [sp, x0]
    0xe0, 0x03, 0x40, 0xf9, // 102c ldr x0, [sp]
    0xe1, 0x00, 0x80, 0x52, // 1030 mov w1, 0x7
    0x22, 0x01, 0x80, 0x52, // 1034 mov w2, 0x9
    0x23, 0x01, 0x80, 0x52, // 1038 mov w3, 0x9
    0xf1, 0xff, 0xff, 0x97, // 103c bl 0x1000
    0xfe, 0x13, 0x40, 0xf9, // 1040 ldr x30, [sp, 0x20]
    0xff, 0xc3, 0x00, 0x91, // 1044 add sp, sp, 0x30
    0xc0, 0x03, 0x5f, 0xd6, // 1048 ret
];

/// An assumed frame access a refused call's gap absorbs is marked on the gap's own line, so each
/// one the proof line counts is marked (D799).
#[test]
fn an_assumed_access_a_gap_passes_is_marked_on_its_line() {
    let functions = [("d", BASE, 0x20), ("assumed", BASE + 0x20, 0x2c)];
    let literal = Literal::of_code(AARCH64_DISPATCH_PAST_AN_ASSUMED_LOAD, &functions).in_aarch64();
    let mut open = OpenProgram::of(literal);
    open.analyse_program().expect("it surveys");
    let rendered = open.rendered(BASE + 0x20).expect("it renders");
    let text = rendered.response.output.into_text();
    let marker = "/* r2dec assumed: frame extent (unbounded index) */";
    let gap = floor_gap(&text);
    assert!(gap.contains("r2sleigh_load_u64("), "{text}");
    assert!(gap.ends_with(marker), "{text}");
    assert!(text.contains("2 assumed (frame extent unproven)"), "{text}");
    assert_eq!(text.matches(marker).count(), 2, "{text}");
}

/// `d` of `DISPATCH_PAST_A_FLOAT`; `g` returns a double in `xmm0`, and `left` calls it, then writes
/// `edi` and `esi` and calls `d`, `xmm0` holding `g`'s result.
const DISPATCH_PAST_A_RESULT: &[u8] = &[
    0x48, 0x89, 0xf8, // 1000 mov rax, rdi
    0x89, 0xf7, // 1003 mov edi, esi
    0xba, 0x01, 0x00, 0x00, 0x00, // 1005 mov edx, 1
    0xff, 0xd0, // 100a call rax
    0xc3, // 100c ret
    0xcc, 0xcc, 0xcc, // 100d padding
    0x66, 0x0f, 0xef, 0xc0, // 1010 pxor xmm0, xmm0
    0xc3, // 1014 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1015 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1020 call 0x1010
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1025 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 102a mov esi, 7
    0xe8, 0xcc, 0xff, 0xff, 0xff, // 102f call 0x1000
    0xc3, // 1034 ret
];

/// The same on AArch64 (`g` returns `d0`), and `r` calling `e`, a floor 0 handing every argument
/// register to a loaded target, right after `h`, which returns `x0`.
const AARCH64_DISPATCH_PAST_A_RESULT: &[u8] = &[
    0xfd, 0x7b, 0xbf, 0xa9, // 1000 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 1004 mov x29, sp
    0xf0, 0x03, 0x00, 0xaa, // 1008 mov x16, x0
    0xe0, 0x03, 0x01, 0x2a, // 100c mov w0, w1
    0x22, 0x00, 0x80, 0x52, // 1010 mov w2, 1
    0x00, 0x02, 0x3f, 0xd6, // 1014 blr x16
    0xfd, 0x7b, 0xc1, 0xa8, // 1018 ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 101c ret
    0xe0, 0x03, 0x67, 0x9e, // 1020 fmov d0, xzr
    0xc0, 0x03, 0x5f, 0xd6, // 1024 ret
    0xfd, 0x7b, 0xbf, 0xa9, // 1028 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 102c mov x29, sp
    0xfc, 0xff, 0xff, 0x97, // 1030 bl 0x1020
    0xa0, 0x00, 0x80, 0x52, // 1034 mov w0, 5
    0xe1, 0x00, 0x80, 0x52, // 1038 mov w1, 7
    0xf1, 0xff, 0xff, 0x97, // 103c bl 0x1000
    0xfd, 0x7b, 0xc1, 0xa8, // 1040 ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 1044 ret
    0xfd, 0x7b, 0xbf, 0xa9, // 1048 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 104c mov x29, sp
    0x10, 0x00, 0x00, 0x90, // 1050 adrp x16, 0x1000
    0x10, 0x02, 0x40, 0xf9, // 1054 ldr x16, [x16]
    0x00, 0x02, 0x3f, 0xd6, // 1058 blr x16
    0xfd, 0x7b, 0xc1, 0xa8, // 105c ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 1060 ret
    0x60, 0x00, 0x80, 0xd2, // 1064 mov x0, 3
    0xc0, 0x03, 0x5f, 0xd6, // 1068 ret
    0xfd, 0x7b, 0xbf, 0xa9, // 106c stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 1070 mov x29, sp
    0xfc, 0xff, 0xff, 0x97, // 1074 bl 0x1064
    0xf4, 0xff, 0xff, 0x97, // 1078 bl 0x1048
    0xfd, 0x7b, 0xc1, 0xa8, // 107c ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 1080 ret
];

/// A result an earlier call left where the floor may read may be passed on (`d(5, 7, g())`), so
/// the call stays a gap on both arches, and a floor 0 after a call returning `x0` is no `e()` (D669).
#[test]
fn a_result_an_earlier_call_left_where_the_floor_may_read_stays_a_gap() {
    let x86 = [
        ("d", BASE, 0x0d),
        ("g", BASE + 0x10, 0x05),
        ("left", BASE + 0x20, 0x15),
    ];
    let arm = [
        ("d", BASE, 0x20),
        ("g", BASE + 0x20, 0x08),
        ("left", BASE + 0x28, 0x20),
        ("e", BASE + 0x48, 0x1c),
        ("h", BASE + 0x64, 0x08),
        ("r", BASE + 0x6c, 0x18),
    ];
    let aarch64 = |root| {
        let literal = Literal::of_code(AARCH64_DISPATCH_PAST_A_RESULT, &arm).in_aarch64();
        let mut open = OpenProgram::of(literal);
        open.analyse_program().expect("it surveys");
        let rendered = open.rendered(root).expect("it renders");
        rendered.response.output.into_text()
    };
    for text in [
        surveyed(DISPATCH_PAST_A_RESULT, &x86, BASE + 0x20),
        aarch64(BASE + 0x28),
    ] {
        let gap = "call to d: its arity is only at least 2 (a floor), and this call writes 3";
        assert!(text.contains(gap), "{text}");
        assert!(!text.contains("d(5, 7"), "{text}");
    }
    let r = aarch64(BASE + 0x6c);
    assert!(
        r.contains("call to e: its arity is only at least 0 (a floor), and this call writes 1"),
        "{r}"
    );
    assert!(!r.contains("e()"), "{r}");
}

/// `g` writes every result lane, `ecx` and `xmm2`; each `left_*` calls it, then a floor (`d_*`, a
/// `call rax` handing on what it leaves: `d_rdx` writes `xmm0`, `xmm1`; `d_xmm1` `edx`, `xmm0`).
const X86_RESULT_LANES: &[u8] = &[
    0x31, 0xc0, // 1000 xor eax, eax
    0x31, 0xd2, // 1002 xor edx, edx
    0x31, 0xc9, // 1004 xor ecx, ecx
    0x66, 0x0f, 0xef, 0xc0, // 1006 pxor xmm0, xmm0
    0x66, 0x0f, 0xef, 0xc9, // 100a pxor xmm1, xmm1
    0x66, 0x0f, 0xef, 0xd2, // 100e pxor xmm2, xmm2
    0xc3, // 1012 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1013 padding
    0x48, 0x89, 0xf8, // 1020 mov rax, rdi
    0x89, 0xf7, // 1023 mov edi, esi
    0x66, 0x0f, 0xef, 0xc0, // 1025 pxor xmm0, xmm0
    0x66, 0x0f, 0xef, 0xc9, // 1029 pxor xmm1, xmm1
    0xff, 0xd0, // 102d call rax
    0xc3, // 102f ret
    0x48, 0x89, 0xf8, // 1030 mov rax, rdi
    0x89, 0xf7, // 1033 mov edi, esi
    0xba, 0x01, 0x00, 0x00, 0x00, // 1035 mov edx, 1
    0x66, 0x0f, 0xef, 0xc0, // 103a pxor xmm0, xmm0
    0xff, 0xd0, // 103e call rax
    0xc3, // 1040 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1041 padding
    0x48, 0x89, 0xf8, // 1050 mov rax, rdi
    0x89, 0xf7, // 1053 mov edi, esi
    0x89, 0xd6, // 1055 mov esi, edx
    0x66, 0x0f, 0xef, 0xc0, // 1057 pxor xmm0, xmm0
    0x66, 0x0f, 0xef, 0xc9, // 105b pxor xmm1, xmm1
    0xff, 0xd0, // 105f call rax
    0xc3, // 1061 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1062 padding
    0xe8, 0x8b, 0xff, 0xff, 0xff, // 1070 call 0x1000
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1075 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 107a mov esi, 7
    0xe8, 0x9c, 0xff, 0xff, 0xff, // 107f call 0x1020
    0xc3, // 1084 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1085 padding
    0xe8, 0x6b, 0xff, 0xff, 0xff, // 1090 call 0x1000
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1095 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 109a mov esi, 7
    0xe8, 0x8c, 0xff, 0xff, 0xff, // 109f call 0x1030
    0xc3, // 10a4 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 10a5 padding
    0xe8, 0x4b, 0xff, 0xff, 0xff, // 10b0 call 0x1000
    0xbf, 0x05, 0x00, 0x00, 0x00, // 10b5 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 10ba mov esi, 7
    0xba, 0x09, 0x00, 0x00, 0x00, // 10bf mov edx, 9
    0xe8, 0x87, 0xff, 0xff, 0xff, // 10c4 call 0x1050
    0xc3, // 10c9 ret
];

/// The same on AArch64: `g` writes `x0` to `x2`, `v0`, `v1`, `v4`; each `e_*` hands on to `blr x16`
/// what it does not write (`e_x1`, `e_x2`: `v0` to `v3`; `e_v1`: `v0`).
const AARCH64_RESULT_LANES: &[u8] = &[
    0x00, 0x00, 0x80, 0xd2, // 1000 mov x0, 0
    0x01, 0x00, 0x80, 0xd2, // 1004 mov x1, 0
    0x02, 0x00, 0x80, 0xd2, // 1008 mov x2, 0
    0x00, 0xe4, 0x00, 0x6f, // 100c movi v0.2d, #0
    0x01, 0xe4, 0x00, 0x6f, // 1010 movi v1.2d, #0
    0x04, 0xe4, 0x00, 0x6f, // 1014 movi v4.2d, #0
    0xc0, 0x03, 0x5f, 0xd6, // 1018 ret
    0x00, 0x00, 0x00, 0x00, // 101c padding
    0xfd, 0x7b, 0xbf, 0xa9, // 1020 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 1024 mov x29, sp
    0xf0, 0x03, 0x00, 0xaa, // 1028 mov x16, x0
    0x00, 0xe4, 0x00, 0x6f, // 102c movi v0.2d, #0
    0x01, 0xe4, 0x00, 0x6f, // 1030 movi v1.2d, #0
    0x02, 0xe4, 0x00, 0x6f, // 1034 movi v2.2d, #0
    0x03, 0xe4, 0x00, 0x6f, // 1038 movi v3.2d, #0
    0x00, 0x02, 0x3f, 0xd6, // 103c blr x16
    0xfd, 0x7b, 0xc1, 0xa8, // 1040 ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 1044 ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1048 padding
    0xfd, 0x7b, 0xbf, 0xa9, // 1050 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 1054 mov x29, sp
    0xf0, 0x03, 0x00, 0xaa, // 1058 mov x16, x0
    0xe0, 0x03, 0x01, 0x2a, // 105c mov w0, w1
    0x00, 0xe4, 0x00, 0x6f, // 1060 movi v0.2d, #0
    0x00, 0x02, 0x3f, 0xd6, // 1064 blr x16
    0xfd, 0x7b, 0xc1, 0xa8, // 1068 ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 106c ret
    0xfd, 0x7b, 0xbf, 0xa9, // 1070 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 1074 mov x29, sp
    0xf0, 0x03, 0x00, 0xaa, // 1078 mov x16, x0
    0xe0, 0x03, 0x01, 0x2a, // 107c mov w0, w1
    0x00, 0xe4, 0x00, 0x6f, // 1080 movi v0.2d, #0
    0x01, 0xe4, 0x00, 0x6f, // 1084 movi v1.2d, #0
    0x02, 0xe4, 0x00, 0x6f, // 1088 movi v2.2d, #0
    0x03, 0xe4, 0x00, 0x6f, // 108c movi v3.2d, #0
    0x00, 0x02, 0x3f, 0xd6, // 1090 blr x16
    0xfd, 0x7b, 0xc1, 0xa8, // 1094 ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 1098 ret
    0x00, 0x00, 0x00, 0x00, // 109c padding
    0xfd, 0x7b, 0xbf, 0xa9, // 10a0 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 10a4 mov x29, sp
    0xd6, 0xff, 0xff, 0x97, // 10a8 bl 0x1000
    0xa0, 0x00, 0x80, 0x52, // 10ac mov w0, 5
    0xdc, 0xff, 0xff, 0x97, // 10b0 bl 0x1020
    0xfd, 0x7b, 0xc1, 0xa8, // 10b4 ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 10b8 ret
    0x00, 0x00, 0x00, 0x00, // 10bc padding
    0xfd, 0x7b, 0xbf, 0xa9, // 10c0 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 10c4 mov x29, sp
    0xce, 0xff, 0xff, 0x97, // 10c8 bl 0x1000
    0xa0, 0x00, 0x80, 0x52, // 10cc mov w0, 5
    0xe1, 0x00, 0x80, 0x52, // 10d0 mov w1, 7
    0xdf, 0xff, 0xff, 0x97, // 10d4 bl 0x1050
    0xfd, 0x7b, 0xc1, 0xa8, // 10d8 ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 10dc ret
    0xfd, 0x7b, 0xbf, 0xa9, // 10e0 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 10e4 mov x29, sp
    0xc6, 0xff, 0xff, 0x97, // 10e8 bl 0x1000
    0xa0, 0x00, 0x80, 0x52, // 10ec mov w0, 5
    0xe1, 0x00, 0x80, 0x52, // 10f0 mov w1, 7
    0xdf, 0xff, 0xff, 0x97, // 10f4 bl 0x1070
    0xfd, 0x7b, 0xc1, 0xa8, // 10f8 ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 10fc ret
];

/// A leftover in any result lane (`rdx`, `xmm1`; `x1`, `v1`) may be passed on, so a floor reading it
/// stays a gap; one in no result lane (`rcx`, `xmm2`; `x2`, `v4`) ends the count (D669).
#[test]
fn every_result_lane_an_earlier_call_left_keeps_the_floor_gap() {
    let x86 = [
        ("g", BASE, 0x13),
        ("d_rdx", BASE + 0x20, 0x10),
        ("d_xmm1", BASE + 0x30, 0x11),
        ("d_rcx", BASE + 0x50, 0x12),
        ("left_rdx", BASE + 0x70, 0x15),
        ("left_xmm1", BASE + 0x90, 0x15),
        ("left_rcx", BASE + 0xb0, 0x1a),
    ];
    let arm = [
        ("g", BASE, 0x1c),
        ("e_x1", BASE + 0x20, 0x28),
        ("e_v1", BASE + 0x50, 0x20),
        ("e_x2", BASE + 0x70, 0x2c),
        ("left_x1", BASE + 0xa0, 0x1c),
        ("left_v1", BASE + 0xc0, 0x20),
        ("left_x2", BASE + 0xe0, 0x20),
    ];
    let aarch64 = |root| {
        let literal = Literal::of_code(AARCH64_RESULT_LANES, &arm).in_aarch64();
        let mut open = OpenProgram::of(literal);
        open.analyse_program().expect("it surveys");
        let rendered = open.rendered(root).expect("it renders");
        rendered.response.output.into_text()
    };
    let gaps = [
        (
            surveyed(X86_RESULT_LANES, &x86, BASE + 0x70),
            "d_rdx",
            2,
            "d_rdx(5, 7",
        ),
        (
            surveyed(X86_RESULT_LANES, &x86, BASE + 0x90),
            "d_xmm1",
            2,
            "d_xmm1(5, 7",
        ),
        (aarch64(BASE + 0xa0), "e_x1", 1, "e_x1(5"),
        (aarch64(BASE + 0xc0), "e_v1", 2, "e_v1(5, 7"),
    ];
    for (text, callee, floor, call) in gaps {
        let gap = format!(
            "call to {callee}: its arity is only at least {floor} (a floor), and this call writes {}",
            floor + 1
        );
        assert!(text.contains(&gap), "{text}");
        assert!(!text.contains(call), "{text}");
    }
    let rcx = surveyed(X86_RESULT_LANES, &x86, BASE + 0xb0);
    assert!(rcx.contains("d_rcx(5, 7, 9);"), "{rcx}");
    let x2 = aarch64(BASE + 0xe0);
    assert!(x2.contains("e_x2(5, 7);"), "{x2}");
}

/// Why the function at `BASE` is only a floor of arity, as recovery states it (ROADMAP D37).
fn floor_cause(literal: Literal) -> Vec<SourceFloorCause> {
    let mut open = OpenProgram::of(literal);
    let prepared = open.prepared(BASE).expect("it prepares");
    let shared = prepared.artifact().shared_artifact();
    let interface = (shared.machine_context().function_interface()).expect("an interface");
    let floor = interface.arity_floor().expect("its arity is a floor");
    floor.causes().to_vec()
}

/// The bytes of `code` at `BASE`, padded to the slot at `BASE + 0x20` the programs below read.
const fn with_a_slot<const N: usize>(code: [u8; N]) -> [u8; 0x30] {
    let mut bytes = [0xcc; 0x30];
    let mut at = 0;
    while at < N {
        bytes[at] = code[at];
        at += 1;
    }
    bytes
}

/// `mov eax, 39; syscall; ret`: the kernel reads registers no operation names.
#[test]
fn a_supervisor_entry_is_a_floor_of_that_cause() {
    const CODE: &[u8] = &[0xb8, 0x27, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3];
    let cause = floor_cause(Literal::of_code(CODE, &[("f", BASE, 8)]));
    assert_eq!(cause, [SourceFloorCause::SupervisorEntry]);
}

/// `mov rax, rdi; jmp rax`: a jump through a register the walk cannot follow.
#[test]
fn an_unfollowed_transfer_is_a_floor_of_that_cause() {
    const CODE: &[u8] = &[0x48, 0x89, 0xf8, 0xff, 0xe0];
    let cause = floor_cause(Literal::of_code(CODE, &[("f", BASE, 5)]));
    assert_eq!(cause, [SourceFloorCause::UnresolvedTransfer]);
}

/// `f`, glibc's `_IO_sgetn` shape: a vtable slot's `jmp rax`, on its slow path after `rdi`, `rsi`
/// and `rdx` are spilled around `call check` and reloaded; `check: ret`.
const SPILLED_INTO_AN_UNRESOLVED_TAIL: &[u8] = &[
    0x53, // 1000 push rbx
    0x48, 0x83, 0xec, 0x20, // 1001 sub rsp, 0x20
    0x48, 0x8b, 0x9f, 0x98, 0x00, 0x00, 0x00, // 1005 mov rbx, [rdi + 0x98]
    0x48, 0x81, 0xfb, 0x00, 0x01, 0x00, 0x00, // 100c cmp rbx, 0x100
    0x76, 0x0b, // 1013 jbe 0x1020
    0x48, 0x8b, 0x43, 0x20, // 1015 mov rax, [rbx + 0x20]
    0x48, 0x83, 0xc4, 0x20, // 1019 add rsp, 0x20
    0x5b, // 101d pop rbx
    0xff, 0xe0, // 101e jmp rax
    0x48, 0x89, 0x3c, 0x24, // 1020 mov [rsp], rdi
    0x48, 0x89, 0x74, 0x24, 0x08, // 1024 mov [rsp + 8], rsi
    0x48, 0x89, 0x54, 0x24, 0x10, // 1029 mov [rsp + 0x10], rdx
    0xe8, 0x1d, 0x00, 0x00, 0x00, // 102e call 0x1050
    0x48, 0x8b, 0x3c, 0x24, // 1033 mov rdi, [rsp]
    0x48, 0x8b, 0x74, 0x24, 0x08, // 1037 mov rsi, [rsp + 8]
    0x48, 0x8b, 0x54, 0x24, 0x10, // 103c mov rdx, [rsp + 0x10]
    0x48, 0x8b, 0x43, 0x20, // 1041 mov rax, [rbx + 0x20]
    0x48, 0x83, 0xc4, 0x20, // 1045 add rsp, 0x20
    0x5b, // 1049 pop rbx
    0xff, 0xe0, // 104a jmp rax
    0xcc, 0xcc, 0xcc, 0xcc, // 104c padding
    0xc3, // 1050 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1051 padding
];

/// Registers that reach only an unresolved tail may be its target's arguments, never proven ones:
/// `f` reads `rdi`, so it takes at least one, a floor its transfer names (D37, D755).
#[test]
fn registers_only_an_unresolved_tail_may_read_leave_a_floor() {
    let functions = [("f", BASE, 0x4c), ("check", BASE + 0x50, 1)];
    let mut open = OpenProgram::of(Literal::of_code(
        SPILLED_INTO_AN_UNRESOLVED_TAIL,
        &functions,
    ));
    let info = open.function_info(BASE).expect("it is described");
    let floor = info.floor.as_ref().expect("its arity is a floor");
    assert!(
        floor
            .causes()
            .contains(&SourceFloorCause::UnresolvedTransfer),
        "{floor:?}"
    );
    assert_eq!(info.arguments.len(), 1, "{:?}", info.arguments);
}

/// `f` homes `rdi` and `rsi`, takes the first home's address into `rsi`, reloads both and leaves
/// through `jmp rax`.
const HOMES_RELOADED_FOR_AN_UNRESOLVED_TAIL: &[u8] = &[
    0x48, 0x83, 0xec, 0x28, // 1000 sub rsp, 0x28
    0x48, 0x89, 0x7c, 0x24, 0x08, // 1004 mov [rsp + 8], rdi
    0x48, 0x89, 0x74, 0x24, 0x10, // 1009 mov [rsp + 0x10], rsi
    0x48, 0x8d, 0x74, 0x24, 0x08, // 100e lea rsi, [rsp + 8]
    0x48, 0x8b, 0x74, 0x24, 0x10, // 1013 mov rsi, [rsp + 0x10]
    0x48, 0x8b, 0x7c, 0x24, 0x08, // 1018 mov rdi, [rsp + 8]
    0x48, 0x83, 0xc4, 0x28, // 101d add rsp, 0x28
    0xff, 0xe0, // 1021 jmp rax
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // padding
];

/// A dead frame address before an unresolved tail hands nothing on (escaped, it stated 2), and each
/// home reloaded into its register is a restore (OR22): at least 0, the tail's floor (D37, D755).
#[test]
fn a_dead_frame_address_before_an_unresolved_tail_observes_no_home() {
    let functions = [("f", BASE, 0x23)];
    let literal = Literal::of_code(HOMES_RELOADED_FOR_AN_UNRESOLVED_TAIL, &functions);
    let info = OpenProgram::of(literal)
        .function_info(BASE)
        .expect("it is described");
    let floor = info.floor.as_ref().expect("its arity is a floor");
    assert_eq!(floor.causes(), [SourceFloorCause::UnresolvedTransfer]);
    assert!(info.arguments.is_empty(), "{:?}", info.arguments);
}

/// libmagic.so `_JNIEnv::NewObject(_jclass*, _jmethodID*, ...)` at 0x6074 (Thumb): `r2` and `r3`
/// pushed just below entry.sp, and `va_list` (entry.sp-4) handed to `NewObjectV`.
const VA_LIST_FORWARDER: &[u8] = &[
    0x0c, 0xb4, // 1000 push {r2, r3}
    0x13, 0xb5, // 1002 push {r0, r1, r4, lr}
    0x04, 0xab, // 1004 add r3, sp, 0x10
    0x04, 0xcb, // 1006 ldm r3!, {r2}
    0x02, 0x68, // 1008 ldr r2, [r0]
    0x01, 0x93, // 100a str r3, [sp, 4]
    0x54, 0x6f, // 100c ldr r4, [r2, 0x74]
    0x04, 0x9a, // 100e ldr r2, [sp, 0x10]
    0xa0, 0x47, // 1010 blx r4
    0x16, 0xbc, // 1012 pop {r1, r2, r4}
    0x08, 0xbc, // 1014 pop {r3}
    0x02, 0xb0, // 1016 add sp, 8
    0x18, 0x47, // 1018 bx r3
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // padding
];

/// The `va_list` at entry.sp-4 walks through the spill of `r3` into the stack arguments, which
/// AAPCS32's row says the spill adjoins: an escape into the incoming area, so a floor (D762).
#[test]
fn a_va_list_below_the_entry_pointer_escapes_into_the_argument_area() {
    let functions = [("f", BASE, 0x1a)];
    let literal = Literal::of_code(VA_LIST_FORWARDER, &functions).in_thumb();
    let info = OpenProgram::of(literal)
        .function_info(BASE)
        .expect("it is described");
    let floor = info.floor.as_ref().expect("its arity is a floor");
    assert!(
        floor
            .causes()
            .contains(&SourceFloorCause::ArgumentAreaEscapes),
        "{:?}",
        floor.causes()
    );
}

/// Thumb `f` stores `&local` (entry.sp-8) through its second argument and spills no argument
/// register: a run up to the entry stack pointer with no spill walks into no argument.
const ESCAPE_WITHOUT_SPILL: &[u8] = &[
    0x82, 0xb0, // 1000 sub sp, 8
    0x68, 0x46, // 1002 mov r0, sp
    0x08, 0x60, // 1004 str r0, [r1]
    0x02, 0xb0, // 1006 add sp, 8
    0x70, 0x47, // 1008 bx lr
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

/// The row's contiguity reaches the argument area only through a spill of the last argument
/// register just below the entry stack pointer (D762).
#[test]
fn an_escape_up_to_the_entry_pointer_without_a_spill_reaches_no_argument() {
    let functions = [("f", BASE, 0xa)];
    let literal = Literal::of_code(ESCAPE_WITHOUT_SPILL, &functions).in_thumb();
    let info = OpenProgram::of(literal)
        .function_info(BASE)
        .expect("it is described");
    let causes = info.floor.as_ref().map(|floor| floor.causes().to_vec());
    assert!(
        !(causes.iter().flatten()).any(|cause| *cause == SourceFloorCause::ArgumentAreaEscapes),
        "{causes:?}"
    );
}

/// i386 `f` hands `&info` (entry.sp-0x3c) to `g`, glibc's `__sysinfo`: `mov ebx, [esp + 4]` for
/// `call gs:[0x10]`, the vDSO's system-call entry; `h` uses `int 0x80`. `f` reads what it wrote.
const I386_SYSCALL_WRAPPERS: &[u8] = &[
    0x83, 0xec, 0x4c, // 1000 sub esp, 0x4c
    0x8d, 0x44, 0x24, 0x10, // 1003 lea eax, [esp + 0x10]
    0x50, // 1007 push eax
    0xe8, 0x13, 0x00, 0x00, 0x00, // 1008 call 0x1020
    0x83, 0xc4, 0x04, // 100d add esp, 4
    0x8b, 0x44, 0x24, 0x14, // 1010 mov eax, [esp + 0x14]
    0x83, 0xc4, 0x4c, // 1014 add esp, 0x4c
    0xc3, // 1017 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // padding
    0x89, 0xda, // 1020 mov edx, ebx
    0x8b, 0x5c, 0x24, 0x04, // 1022 mov ebx, [esp + 4]
    0xb8, 0x74, 0x00, 0x00, 0x00, // 1026 mov eax, 0x74
    0x65, 0xff, 0x15, 0x10, 0x00, 0x00, 0x00, // 102b call gs:[0x10]
    0x89, 0xd3, // 1032 mov ebx, edx
    0xc3, // 1034 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // padding
    0x89, 0xda, // 1040 mov edx, ebx
    0x8b, 0x5c, 0x24, 0x04, // 1042 mov ebx, [esp + 4]
    0xb8, 0x74, 0x00, 0x00, 0x00, // 1046 mov eax, 0x74
    0xcd, 0x80, // 104b int 0x80
    0x89, 0xd3, // 104d mov ebx, edx
    0xc3, // 104f ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // padding
];

/// A wrapper handing the kernel its stack argument in `ebx` reads it, so its arity is no exact 0,
/// and the object `f` hands it escapes (level01 `__get_phys_pages` and its `struct sysinfo`).
#[test]
#[ignore = "red until D756: both wrappers state exactly 0 and f promotes its object's slots"]
fn an_i386_system_call_wrapper_reads_its_stack_argument() {
    let functions = [
        ("f", BASE, 0x18),
        ("g", BASE + 0x20, 0x15),
        ("h", BASE + 0x40, 0x10),
    ];
    let literal = Literal::of_code(I386_SYSCALL_WRAPPERS, &functions).in_i386();
    let mut open = OpenProgram::of(literal);
    for wrapper in [BASE + 0x20, BASE + 0x40] {
        let info = open.function_info(wrapper).expect("it is described");
        let exact = info.floor.is_none().then_some(info.arguments.len());
        assert_ne!(exact, Some(0), "{wrapper:#x}");
    }
    let info = open.function_info(BASE).expect("it is described");
    let object = (info.locals().iter()).find(|local| local.offset == -0x3c);
    assert!(
        object.is_some_and(|local| !matches!(local.fate, Some(Fate::Promoted { .. }))),
        "{:?}",
        info.locals()
    );
}

/// `mov eax, esi; ret`, and a caller that hands it `5` in `esi`.
const HOLE: &[u8] = &[
    0x89, 0xf0, 0xc3, // 1000 mov eax, esi; ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // padding
    0x6b, 0xff, 0x07, // 1010 imul edi, edi, 7
    0xbe, 0x05, 0x00, 0x00, 0x00, // 1013 mov esi, 5
    0xe8, 0xe3, 0xff, 0xff, 0xff, // 1018 call 0x1000
    0xc3, // 101d ret
];

/// An unread `rdi` below a read `rsi` is a hole: two parameters, the first spelled as the slot's
/// typedef, and no floor (W12; the prefix rule made `rsi` a floor and dropped it).
#[test]
fn an_unread_slot_below_a_read_one_is_a_hole_spelled_as_its_typedef() {
    let functions = [("f", BASE, 3), ("caller", BASE + 0x10, 0x0e)];
    let mut open = OpenProgram::of(Literal::of_code(HOLE, &functions));
    let prepared = open.prepared(BASE).expect("it prepares");
    let shared = prepared.artifact().shared_artifact();
    let interface = (shared.machine_context().function_interface()).expect("an interface");
    assert_eq!(interface.arity_floor(), None);
    let bases = (interface.parameters().iter())
        .map(|parameter| parameter.basis())
        .collect::<Vec<_>>();
    assert_eq!(
        bases,
        [r2source::Basis::Convention, r2source::Basis::Decoded]
    );
    // The evidence travels with the sealed artifact.
    let boundary = (shared.facts().body_boundary.as_ref()).expect("a recovered body states it");
    let uses = boundary.slots.iter().map(|(_, used)| used).take(2);
    assert!(matches!(
        uses.collect::<Vec<_>>()[..],
        [SlotUse::Unread, SlotUse::Read { .. }]
    ));
    let text = (open.rendered(BASE).expect("it renders").response.output).into_text();
    let header = (text.lines())
        .find(|line| line.contains("f("))
        .unwrap_or_default();
    assert!(
        header.contains("(r2sleigh_unread_u64 arg0, r2sleigh_unproven_u32 arg1)"),
        "{text}"
    );
    // The typedef is all that is said of a hole: its row claims no class, so none is refused.
    assert!(!text.contains("parameter 0 is unproven"), "{text}");
    assert!(text.contains("parameter 1 is unproven"), "{text}");
}

/// The caller passes the hole its typed residual: the `edi` it computed reaches no parameter, so
/// no value of it is shown (doc/adr-call-boundary.md, Refusals).
#[test]
fn a_caller_passes_a_hole_its_typed_residual_and_no_value() {
    let functions = [("f", BASE, 3), ("caller", BASE + 0x10, 0x0e)];
    let text = surveyed(HOLE, &functions, BASE + 0x10);
    assert!(text.contains("f((r2sleigh_unread_u64)0, 5)"), "{text}");
    assert!(!text.contains("* 7"), "{text}");
}

/// `mov eax, [rsp + 8]; ret`: the first argument-area slot is read, and no register slot is.
#[test]
fn an_argument_area_read_past_the_prefix_is_a_floor_of_that_cause() {
    const CODE: &[u8] = &[0x8b, 0x44, 0x24, 0x08, 0xc3];
    let cause = floor_cause(Literal::of_code(CODE, &[("f", BASE, 5)]));
    assert_eq!(cause, [SourceFloorCause::ArgumentAreaRead]);
}

/// `mov eax, [rsp + 0x40000000]; ret`: one load names slot 0x7fffffff of the argument area.
#[test]
fn a_read_far_up_the_argument_area_is_a_floor_past_the_hole_budget() {
    const CODE: &[u8] = &[0x8b, 0x84, 0x24, 0x00, 0x00, 0x00, 0x40, 0xc3];
    let cause = floor_cause(Literal::of_code(CODE, &[("f", BASE, 8)]));
    assert_eq!(
        cause,
        [
            SourceFloorCause::ArgumentAreaRead,
            SourceFloorCause::ArgumentAreaPastBudget
        ]
    );
}

/// The six integer registers summed, then `add rax, [rsp + 0x210]`: slot 65 of the argument area
/// is read behind a full section, so the 64 holes below it stand and the list is a floor.
#[test]
fn holes_past_the_budget_stop_the_stack_parameters_as_a_floor() {
    const CODE: &[u8] = &[
        0x48, 0x89, 0xf8, // mov rax, rdi
        0x48, 0x01, 0xf0, // add rax, rsi
        0x48, 0x01, 0xd0, // add rax, rdx
        0x48, 0x01, 0xc8, // add rax, rcx
        0x4c, 0x01, 0xc0, // add rax, r8
        0x4c, 0x01, 0xc8, // add rax, r9
        0x48, 0x03, 0x84, 0x24, 0x10, 0x02, 0x00, 0x00, // add rax, [rsp + 0x210]
        0xc3, // ret
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
        0xcc,
    ];
    let mut open = OpenProgram::of(Literal::of_code(CODE, &[("f", BASE, 0x1b)]));
    let prepared = open.prepared(BASE).expect("it prepares");
    let shared = prepared.artifact().shared_artifact();
    let interface = (shared.machine_context().function_interface()).expect("an interface");
    let floor = interface.arity_floor().expect("its arity is a floor");
    assert_eq!(floor.causes(), [SourceFloorCause::ArgumentAreaPastBudget]);
    assert_eq!(interface.parameters().len(), 6 + 64);
}

/// All six argument registers stored, then `ud2`: no exit places the argument area.
#[test]
fn an_argument_area_no_exit_places_is_a_floor_of_that_cause() {
    const CODE: &[u8] = &[
        0x48, 0x89, 0x37, // mov [rdi], rsi
        0x48, 0x89, 0x0a, // mov [rdx], rcx
        0x4d, 0x89, 0x08, // mov [r8], r9
        0x0f, 0x0b, // ud2
    ];
    let cause = floor_cause(Literal::of_code(CODE, &[("f", BASE, 11)]));
    assert_eq!(cause, [SourceFloorCause::ArgumentAreaUnplaced]);
}

/// A floor whose one cause is a call of unproven arity handed the `rdi` the function was entered with.
fn handed_to(call: SourceUnprovenCall) -> Vec<SourceFloorCause> {
    vec![SourceFloorCause::HandedOn(call)]
}

/// `call [rip + 0x1a]; ret`, the slot at 0x1020 in memory the program may write.
#[test]
fn a_call_through_memory_is_a_floor_handed_to_no_callee() {
    const CODE: [u8; 0x30] = with_a_slot([0xff, 0x15, 0x1a, 0, 0, 0, 0xc3]);
    let literal = Literal::of_code(&CODE, &[("f", BASE, 7)]).writable_data_after(BASE + 0x20);
    let cause = floor_cause(literal);
    assert_eq!(cause, handed_to(SourceUnprovenCall::Indirect));
}

/// `call 0x1000; ret`: the callee is the function itself, so its arity is the cycle's least
/// fixpoint, exactly none (doc/adr-resolved-bodies.md, "Arity").
#[test]
fn a_call_to_itself_is_exact_at_the_least_fixpoint() {
    const CODE: &[u8] = &[0xe8, 0xfb, 0xff, 0xff, 0xff, 0xc3];
    let mut open = OpenProgram::of(Literal::of_code(CODE, &[("f", BASE, 6)]));
    let prepared = open.prepared(BASE).expect("it prepares");
    let shared = prepared.artifact().shared_artifact();
    let interface = (shared.machine_context().function_interface()).expect("an interface");
    assert!(
        interface.arity().is_exact(),
        "{:?}",
        interface.arity_floor()
    );
    assert_eq!(interface.arity().floor(), 0);
}

/// `f`: `call g; ret`; `g`: `mov eax, [rsp + 8]; ret`, a floor of its own (D37's
/// `ArgumentAreaRead`).
#[test]
fn a_call_to_a_callee_that_is_a_floor_is_a_floor_handed_to_it() {
    const CODE: &[u8] = &[
        0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3, // 1000 call 0x1010; ret
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1006 padding
        0x8b, 0x44, 0x24, 0x08, 0xc3, // 1010 mov eax, [rsp + 8]; ret
    ];
    let functions = [("f", BASE, 6), ("g", BASE + 0x10, 5)];
    let cause = floor_cause(Literal::of_code(CODE, &functions));
    assert_eq!(cause, handed_to(SourceUnprovenCall::Floor(BASE + 0x10)));
}

/// `f`: `call g; ret`, writing no stack argument; `g` stores its six register arguments and reads
/// the seventh, `[rsp + 8]`, so it states seven arguments and the call reaches only six.
#[test]
fn a_call_whose_stated_argument_is_unreached_is_a_floor_handed_to_it() {
    const CODE: &[u8] = &[
        0xe8, 0x1b, 0x00, 0x00, 0x00, 0xc3, // 1000 call 0x1020; ret
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1006 padding
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1010 padding
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 101a padding
        0x48, 0x89, 0x37, // 1020 mov [rdi], rsi
        0x48, 0x89, 0x0a, // 1023 mov [rdx], rcx
        0x4d, 0x89, 0x08, // 1026 mov [r8], r9
        0x8b, 0x44, 0x24, 0x08, // 1029 mov eax, [rsp + 8]
        0xc3, // 102d ret
    ];
    let functions = [("f", BASE, 6), ("g", BASE + 0x20, 14)];
    let cause = floor_cause(Literal::of_code(CODE, &functions));
    assert_eq!(cause, handed_to(SourceUnprovenCall::Stated(BASE + 0x20)));
}

/// bash's `sh_unset_nodelay_mode` after `.plt`: the body moves `edi`, and two `fcntl` calls read `fd`.
const DECLARED_INT_MOVED: [u8; 0x42] = common::plt_then(&[
    0x53, // 1020 push rbx
    0x31, 0xd2, // 1021 xor edx, edx
    0x31, 0xc0, // 1023 xor eax, eax
    0x89, 0xfb, // 1025 mov ebx, edi
    0xbe, 0x03, 0x00, 0x00, 0x00, // 1027 mov esi, 3
    0xe8, 0xdf, 0xff, 0xff, 0xff, // 102c call stub
    0x89, 0xdf, // 1031 mov edi, ebx
    0xbe, 0x04, 0x00, 0x00, 0x00, // 1033 mov esi, 4
    0x89, 0xc2, // 1038 mov edx, eax
    0x31, 0xc0, // 103a xor eax, eax
    0x5b, // 103c pop rbx
    0xe9, 0xce, 0xff, 0xff, 0xff, // 103d jmp stub
]);

/// `return fcntl(fd, F_GETFL) & 4;` after `.plt`: `fd` is handed on untouched.
const DECLARED_INT: [u8; 0x38] = common::plt_then(&[
    0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
    0xbe, 0x03, 0x00, 0x00, 0x00, // 1024 mov esi, 3
    0x31, 0xc0, // 1029 xor eax, eax
    0xe8, 0xe0, 0xff, 0xff, 0xff, // 102b call stub
    0x48, 0x83, 0xc4, 0x08, // 1030 add rsp, 8
    0x83, 0xe0, 0x04, // 1034 and eax, 4
    0xc3, // 1037 ret
]);

/// The caller of `fcntl` at `code`'s one parameter type.
fn fcntl_caller_parameters(code: &'static [u8]) -> (String, Vec<(String, String)>) {
    let text = OpenProgram::of(Literal::plt_wrapped("fcntl", code))
        .rendered(common::PLT_CALLER)
        .expect("it renders")
        .response
        .output
        .into_text();
    let header = (text.lines())
        .find(|line| line.contains("fcn_1020(") && !line.ends_with(';'))
        .unwrap_or_default();
    let parameters = common::parameters(header);
    (text, parameters)
}

/// A declared integer is read at its own width, never the register's: the call's argument is
/// the `edi` lane the body read, so `int fd` is a 32-bit parameter (ROADMAP D105).
#[test]
fn a_declared_integer_is_read_at_its_width_not_the_registers() {
    let (text, parameters) = fcntl_caller_parameters(&DECLARED_INT_MOVED);
    assert_eq!(parameters.len(), 1, "{text}");
    assert_eq!(parameters[0].0, "r2sleigh_unproven_u32", "{text}");
}

/// A declared integer handed on untouched is the lane its callee holds (ROADMAP D105).
#[test]
fn a_declared_integer_handed_on_is_a_parameter_at_its_width() {
    let (text, parameters) = fcntl_caller_parameters(&DECLARED_INT);
    assert_eq!(parameters.len(), 1, "{text}");
    assert_eq!(parameters[0].0, "r2sleigh_unproven_u32", "{text}");
}

/// `int p_fcntl2(int fd, int flags) { return fcntl(fd, F_SETFL, flags); }` at clang -O0, after
/// `.plt`: `flags` reaches only `fcntl`'s uncounted tail.
const UNCOUNTED_TAIL: [u8; 0x46] = common::plt_then(&[
    0x55, // 1020 push rbp
    0x48, 0x89, 0xe5, // 1021 mov rbp, rsp
    0x48, 0x83, 0xec, 0x10, // 1024 sub rsp, 0x10
    0x89, 0x7d, 0xfc, // 1028 mov [rbp - 4], edi
    0x89, 0x75, 0xf8, // 102b mov [rbp - 8], esi
    0x8b, 0x7d, 0xfc, // 102e mov edi, [rbp - 4]
    0x8b, 0x55, 0xf8, // 1031 mov edx, [rbp - 8]
    0xbe, 0x04, 0x00, 0x00, 0x00, // 1034 mov esi, 4
    0xb0, 0x00, // 1039 mov al, 0
    0xe8, 0xd0, 0xff, 0xff, 0xff, // 103b call stub
    0x48, 0x83, 0xc4, 0x10, // 1040 add rsp, 0x10
    0x5d, // 1044 pop rbp
    0xc3, // 1045 ret
]);

/// A header whose parameters are only a floor says so on its proof line (ROADMAP D100): the
/// proven prefix is not the whole interface.
#[test]
fn a_floor_of_parameters_is_named_on_the_proof_line() {
    let (text, parameters) = fcntl_caller_parameters(&UNCOUNTED_TAIL);
    let proof = (text.lines())
        .find(|line| line.contains("r2dec proof"))
        .unwrap_or_default();
    assert!(
        proof.contains(&format!(
            "the parameters are a floor: at least {}",
            parameters.len()
        )),
        "{text}"
    );
}

/// gcc -O0 `int zero_of(int x) { return 0; }`: `x` is homed and never loaded. `caller` is
/// `mov edi, 5; call zero_of; ret`.
const HOMED_ONLY: &[u8] = &[
    0xf3, 0x0f, 0x1e, 0xfa, // 1000 endbr64
    0x55, // 1004 push rbp
    0x48, 0x89, 0xe5, // 1005 mov rbp, rsp
    0x89, 0x7d, 0xfc, // 1008 mov [rbp - 4], edi
    0xb8, 0x00, 0x00, 0x00, 0x00, // 100b mov eax, 0
    0x5d, // 1010 pop rbp
    0xc3, // 1011 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1012
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1020 mov edi, 5
    0xe8, 0xd6, 0xff, 0xff, 0xff, // 1025 call 0x1000
    0xc3, // 102a ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 102b padding
];

/// A floor whose only cause is a home nothing loads reads no slot past the parameters: the call
/// passes exactly them, and the register it wrote reaches nothing (D165).
#[test]
fn a_call_past_a_homed_only_floor_passes_exactly_the_parameters() {
    let functions = [("zero_of", BASE, 0x12), ("caller", BASE + 0x20, 0x0b)];
    let callee = floor_cause(Literal::of_code(HOMED_ONLY, &functions));
    assert_eq!(callee, [SourceFloorCause::Homed]);
    let text = surveyed(HOMED_ONLY, &functions, BASE + 0x20);
    assert!(text.contains("zero_of()"), "{text}");
    assert!(!text.contains("a floor), and this call writes"), "{text}");
}

/// `caller`: `mov rsi, rdi; mov edi, 5; call f; ret`, at `BASE + 0x20` behind an `f` of `N` bytes.
const fn before_its_caller<const N: usize>(f: [u8; N]) -> [u8; 0x2e] {
    const CALLER: [u8; 14] = [
        0x48, 0x89, 0xfe, // 1020 mov rsi, rdi
        0xbf, 0x05, 0x00, 0x00, 0x00, // 1023 mov edi, 5
        0xe8, 0xd3, 0xff, 0xff, 0xff, // 1028 call 0x1000
        0xc3, // 102d ret
    ];
    let mut bytes = [0xcc; 0x2e];
    let mut at = 0;
    while at < N {
        bytes[at] = f[at];
        at += 1;
    }
    at = 0;
    while at < CALLER.len() {
        bytes[0x20 + at] = CALLER[at];
        at += 1;
    }
    bytes
}

/// clang -O1 `table_walk`'s tail: `sete dl` stores the flag `je` branches on, so on the taken edge
/// DL is 1 and `cmove eax, ecx` keeps EAX; ECX is read only where `mov ecx, [rsi]` wrote it.
const DEAD_SELECT_ARM: [u8; 0x2e] = before_its_caller([
    0x48, 0x85, 0xff, // 1000 test rdi, rdi
    0x0f, 0x94, 0xc2, // 1003 sete dl
    0x74, 0x02, // 1006 je 0x100a
    0x8b, 0x0e, // 1008 mov ecx, [rsi]
    0x89, 0xf8, // 100a mov eax, edi
    0xf6, 0xc2, 0x01, // 100c test dl, 1
    0x0f, 0x44, 0xc1, // 100f cmove eax, ecx
    0xc3, // 1012 ret
]);

/// The same, with DL loaded from memory: nothing ties it to the edge, so the entry ECX is read.
const LIVE_SELECT_ARM: [u8; 0x2e] = before_its_caller([
    0x48, 0x85, 0xff, // 1000 test rdi, rdi
    0x8a, 0x56, 0x04, // 1003 mov dl, [rsi + 4]
    0x74, 0x02, // 1006 je 0x100a
    0x8b, 0x0e, // 1008 mov ecx, [rsi]
    0x89, 0xf8, // 100a mov eax, edi
    0xf6, 0xc2, 0x01, // 100c test dl, 1
    0x0f, 0x44, 0xc1, // 100f cmove eax, ecx
    0xc3, // 1012 ret
]);

/// R8B is 1 on the path that leaves ECX as it arrived and 0 on the one that loads it, and only
/// `r8b == 0` reaches `mov eax, ecx`: the merge's arrival arm is never read there.
const DEAD_BRANCH_ARM: [u8; 0x2e] = before_its_caller([
    0x48, 0x85, 0xff, // 1000 test rdi, rdi
    0x75, 0x08, // 1003 jne 0x100d
    0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, // 1005 mov r8d, 1
    0xeb, 0x05, // 100b jmp 0x1012
    0x8b, 0x0e, // 100d mov ecx, [rsi]
    0x45, 0x31, 0xc0, // 100f xor r8d, r8d
    0x45, 0x84, 0xc0, // 1012 test r8b, r8b
    0x74, 0x03, // 1015 je 0x101a
    0x31, 0xc0, // 1017 xor eax, eax
    0xc3, // 1019 ret
    0x89, 0xc8, // 101a mov eax, ecx
    0xc3, // 101c ret
]);

/// The same, with R8D loaded from memory on the arrival path: the entry ECX may reach the read.
const LIVE_BRANCH_ARM: [u8; 0x2e] = before_its_caller([
    0x48, 0x85, 0xff, // 1000 test rdi, rdi
    0x75, 0x08, // 1003 jne 0x100d
    0x44, 0x8b, 0x46, 0x04, // 1005 mov r8d, [rsi + 4]
    0x66, 0x90, // 1009 nop
    0xeb, 0x05, // 100b jmp 0x1012
    0x8b, 0x0e, // 100d mov ecx, [rsi]
    0x45, 0x31, 0xc0, // 100f xor r8d, r8d
    0x45, 0x84, 0xc0, // 1012 test r8b, r8b
    0x74, 0x03, // 1015 je 0x101a
    0x31, 0xc0, // 1017 xor eax, eax
    0xc3, // 1019 ret
    0x89, 0xc8, // 101a mov eax, ecx
    0xc3, // 101c ret
]);

/// `f` and its caller under `aa`, for a body of `size` bytes.
fn f_and_its_caller(code: &'static [u8], size: u64) -> (String, String) {
    let functions = [("f", BASE, size), ("caller", BASE + 0x20, 0x0e)];
    (
        surveyed(code, &functions, BASE),
        surveyed(code, &functions, BASE + 0x20),
    )
}

/// How many parameters `f`'s header states, past any type the rendering declares first.
fn parameter_count(f: &str) -> usize {
    let header = f.lines().find(|line| line.contains(" f(")).expect(f);
    common::parameters(header).len()
}

/// A merge arm no path reads is no read of the entry register: two parameters, and the caller
/// passes two arguments with no residual (ROADMAP D214).
fn assert_two_parameters((f, caller): (String, String)) {
    assert_eq!(parameter_count(&f), 2, "{f}");
    assert!(!f.contains("r2sleigh_residual"), "{f}");
    let arguments = common::call_arguments(&caller, "f").expect(&caller);
    assert_eq!(arguments.len(), 2, "{caller}");
    assert!(!caller.contains("r2sleigh_residual"), "{caller}");
}

#[test]
fn a_select_arm_dead_under_the_edge_that_carries_it_reads_no_parameter() {
    assert_two_parameters(f_and_its_caller(&DEAD_SELECT_ARM, 0x13));
}

#[test]
fn a_select_arm_whose_condition_no_edge_decides_is_read() {
    let (f, _) = f_and_its_caller(&LIVE_SELECT_ARM, 0x13);
    assert_eq!(parameter_count(&f), 4, "{f}");
}

#[test]
fn a_merge_arm_its_block_never_leaves_to_the_read_under_reads_no_parameter() {
    assert_two_parameters(f_and_its_caller(&DEAD_BRANCH_ARM, 0x1d));
}

#[test]
fn a_merge_arm_whose_flag_no_edge_decides_is_read() {
    let (f, _) = f_and_its_caller(&LIVE_BRANCH_ARM, 0x1d);
    assert_eq!(parameter_count(&f), 4, "{f}");
}

/// gcc -O2 `long k2(double x) { return fpi(0, 0, 0, 0, 0, 0, x) + 1; }` and `long h2(long a,
/// double y) { sinkv = a; return k2(y) + 1; }`: `fpi`'s call finds each integer written, xmm0 not.
const A_DOUBLE_HANDED_THROUGH: &[u8] = &[
    0x48, 0x83, 0xec, 0x08, // 1000 sub rsp, 8
    0x45, 0x31, 0xc9, // 1004 xor r9d, r9d
    0x31, 0xc9, // 1007 xor ecx, ecx
    0x45, 0x31, 0xc0, // 1009 xor r8d, r8d
    0x31, 0xd2, // 100c xor edx, edx
    0x31, 0xf6, // 100e xor esi, esi
    0x31, 0xff, // 1010 xor edi, edi
    0xff, 0x15, 0x48, 0x00, 0x00, 0x00, // 1012 call [rip + 0x48]: fpi
    0x48, 0x83, 0xc4, 0x08, // 1018 add rsp, 8
    0x48, 0x83, 0xc0, 0x01, // 101c add rax, 1
    0xc3, // 1020 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1021 padding
    0x48, 0x83, 0xec, 0x08, // 1030 sub rsp, 8
    0x48, 0x89, 0x3d, 0x2d, 0x00, 0x00, 0x00, // 1034 mov [rip + 0x2d], rdi: sinkv
    0xe8, 0xc0, 0xff, 0xff, 0xff, // 103b call 0x1000
    0x48, 0x83, 0xc4, 0x08, // 1040 add rsp, 8
    0x48, 0x83, 0xc0, 0x01, // 1044 add rax, 1
    0xc3, // 1048 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1049 padding
    0, 0, 0, 0, 0, 0, 0, 0, // 1060 fpi
    0, 0, 0, 0, 0, 0, 0, 0, // 1068 sinkv
];

/// `k2` may read a float an indirect call may read, none its parameter: `k2` floors, so `h2`,
/// handing it its `xmm0`, floors with a residual call, never `k2()` dropping the double (D694).
#[test]
fn a_float_register_an_indirect_call_may_read_floors_its_body_and_callers() {
    let literal = Literal::of_code(
        A_DOUBLE_HANDED_THROUGH,
        &[("k2", BASE, 0x21), ("h2", BASE + 0x30, 0x19)],
    )
    .writable_data_after(BASE + 0x60);
    let mut open = OpenProgram::of(literal);
    let render = |open: &mut OpenProgram<_>, at| {
        (open.rendered(at).expect("it renders").response.output).into_text()
    };
    let k2 = render(&mut open, BASE);
    assert!(k2.contains("the parameters are a floor"), "{k2}");
    let h2 = render(&mut open, BASE + 0x30);
    assert!(!h2.contains("k2()"), "{h2}");
    assert!(h2.contains("the parameters are a floor"), "{h2}");
}

/// After `.plt`: `printf(*fmt, 0, 0, 0, 0, 0)` behind `count`, `fmt` in writable data, so its tail
/// is unbounded; every float reaches the call as the function entered with it.
const fn printf_counting(count: [u8; 12]) -> [u8; 0x58] {
    let head: [u8; 0x17] = [
        0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
        0x48, 0x8b, 0x3d, 0x25, 0x00, 0x00, 0x00, // 1024 mov rdi, [rip + 0x25]: fmt
        0x31, 0xf6, // 102b xor esi, esi
        0x31, 0xd2, // 102d xor edx, edx
        0x31, 0xc9, // 102f xor ecx, ecx
        0x45, 0x31, 0xc0, // 1031 xor r8d, r8d
        0x45, 0x31, 0xc9, // 1034 xor r9d, r9d
    ];
    let tail: [u8; 0x0d] = [
        0xe8, 0xc8, 0xff, 0xff, 0xff, // 1043 call stub
        0x90, // 1048 nop
        0x48, 0x83, 0xc4, 0x08, // 1049 add rsp, 8
        0xc3, // 104d ret
        0xcc, 0xcc, // 104e padding; 1050 fmt
    ];
    let mut text = [0u8; 0x38];
    let parts: [&[u8]; 3] = [&head, &count, &tail];
    let (mut at, mut part) = (0, 0);
    while part < parts.len() {
        let mut byte = 0;
        while byte < parts[part].len() {
            text[at] = parts[part][byte];
            (at, byte) = (at + 1, byte + 1);
        }
        part += 1;
    }
    common::plt_then(&text)
}

/// Five bytes setting the count, then `nop`s.
const fn counting(set: [u8; 5]) -> [u8; 12] {
    let mut count = [0x90; 12];
    let mut at = 0;
    while at < set.len() {
        count[at] = set[at];
        at += 1;
    }
    count
}

/// gcc's `xor eax, eax` before a call passing no float.
const NO_VECTOR: [u8; 0x58] = printf_counting(counting([0x31, 0xc0, 0x90, 0x90, 0x90]));
/// gcc's `mov eax, 1` before a call passing one double.
const ONE_VECTOR: [u8; 0x58] = printf_counting(counting([0xb8, 0x01, 0x00, 0x00, 0x00]));
/// clang's `mov al, 1`, which leaves the rest of `rax` as it was.
const ONE_VECTOR_IN_AL: [u8; 0x58] = printf_counting(counting([0xb0, 0x01, 0x90, 0x90, 0x90]));
/// The count 1 or 0 as `fmt` is null or not: a merge of two constants.
const ONE_OR_NO_VECTOR: [u8; 0x58] = printf_counting([
    0x48, 0x85, 0xff, // 1037 test rdi, rdi
    0xb8, 0x01, 0x00, 0x00, 0x00, // 103a mov eax, 1
    0x74, 0x02, // 103f je 0x1043
    0x31, 0xc0, // 1041 xor eax, eax
]);
/// `mov eax, 9`, past the 8 the psABI's range allows: no bound.
const NINE_VECTORS: [u8; 0x58] = printf_counting(counting([0xb8, 0x09, 0x00, 0x00, 0x00]));
/// gcc `-fno-plt`'s `printf(*fmt, 0, 0, 0, 0, 0)` at `xor eax, eax`, through the import's slot.
const NO_VECTOR_THROUGH_THE_SLOT: &[u8] = &[
    0x48, 0x83, 0xec, 0x08, // 1000 sub rsp, 8
    0x48, 0x8b, 0x3d, 0x45, 0x00, 0x00, 0x00, // 1004 mov rdi, [rip + 0x45]: fmt
    0x31, 0xf6, // 100b xor esi, esi
    0x31, 0xd2, // 100d xor edx, edx
    0x31, 0xc9, // 100f xor ecx, ecx
    0x45, 0x31, 0xc0, // 1011 xor r8d, r8d
    0x45, 0x31, 0xc9, // 1014 xor r9d, r9d
    0x31, 0xc0, // 1017 xor eax, eax
    0xff, 0x15, 0x29, 0x00, 0x00, 0x00, // 1019 call [rip + 0x29]: the slot
    0x48, 0x83, 0xc4, 0x08, // 101f add rsp, 8
    0xc3, // 1023 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1024 padding
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1032 padding
    0xff, 0x25, 0x02, 0x00, 0x00, 0x00, // 1040 jmp [rip + 2]: the stub
    0xcc, 0xcc, // 1046 padding
    0, 0, 0, 0, 0, 0, 0, 0, // 1048 the slot
    0, 0, 0, 0, 0, 0, 0, 0, // 1050 fmt
];

/// The registers past the count of the function at `at` that its calls may read, where its arity
/// is a floor; `None` where it is exact.
fn listed_past_at(literal: Literal, at: u64) -> Option<Vec<u64>> {
    let mut open = OpenProgram::of(literal);
    let prepared = open.prepared(at).expect("it prepares");
    let shared = prepared.artifact().shared_artifact();
    let interface = (shared.machine_context().function_interface()).expect("an interface");
    let floor = interface.arity_floor()?;
    let past = floor
        .past()
        .expect("a floor listing what it may read past its count");
    Some(past.iter().map(|register| register.offset).collect())
}

/// [`listed_past_at`] of the function after `.plt` calling `import`, which takes no parameter.
fn listed_past(code: &'static [u8], import: &str) -> Option<Vec<u64>> {
    let literal = Literal::plt_wrapped(import, code).writable_data_after(BASE + 0x50);
    listed_past_at(literal, common::PLT_CALLER)
}

/// x86-64 Sleigh's `xmm0` to `xmm7`, the System V float argument registers in order.
const XMM: [u64; 8] = [
    0x1200, 0x1240, 0x1280, 0x12c0, 0x1300, 0x1340, 0x1380, 0x13c0,
];

/// `al` bounds the vectors a call to a cited variadic import passes (psABI 3.2.3): 0 is exact, 1 a
/// floor listing `xmm0`, a merge of constants its largest; through its slot as its stub (D715).
#[test]
fn a_variadic_calls_vector_count_bounds_the_float_registers_it_may_read() {
    assert_eq!(listed_past(&NO_VECTOR, "printf"), None);
    assert_eq!(listed_past(&ONE_VECTOR, "printf"), Some(vec![XMM[0]]));
    assert_eq!(listed_past(&ONE_VECTOR_IN_AL, "printf"), Some(vec![XMM[0]]));
    assert_eq!(listed_past(&ONE_OR_NO_VECTOR, "printf"), Some(vec![XMM[0]]));
    let slot = Literal::of_code(NO_VECTOR_THROUGH_THE_SLOT, &[("f", BASE, 0x24)])
        .importing_through(BASE + 0x40..BASE + 0x46, BASE + 0x48, "printf")
        .running_on(GLIBC)
        .writable_data_after(BASE + 0x50);
    assert_eq!(listed_past_at(slot, BASE), None);
}

/// A count past the psABI's 8 bounds nothing, and a callee no declaration states variadic ignores
/// `al`: every untouched float may be read.
#[test]
fn a_vector_count_bounds_no_callee_not_declared_variadic_and_none_past_eight() {
    assert_eq!(listed_past(&NINE_VECTORS, "printf"), Some(XMM.to_vec()));
    assert_eq!(listed_past(&NO_VECTOR, "_ZN3Foo3barEv"), Some(XMM.to_vec()));
}

/// gcc -O2 `int vlog(const char *fmt, ...) { hook(); va_start(ap, fmt); ... }`, saving under `test
/// al, al`, and `caller0`/`caller1` passing `al` 0 and 1: `hook` is handed every untouched `xmm`.
const VARIADIC_FORWARDING_ITS_FLOATS: &[u8] = &[
    0x53, // 1000 push rbx
    0x48, 0x89, 0xfb, // 1001 mov rbx, rdi
    0x48, 0x81, 0xec, 0xd0, 0x00, 0x00, 0x00, // 1004 sub rsp, 0xd0
    0x48, 0x89, 0x74, 0x24, 0x28, // 100b mov [rsp + 0x28], rsi
    0x48, 0x89, 0x54, 0x24, 0x30, // 1010 mov [rsp + 0x30], rdx
    0x48, 0x89, 0x4c, 0x24, 0x38, // 1015 mov [rsp + 0x38], rcx
    0x4c, 0x89, 0x44, 0x24, 0x40, // 101a mov [rsp + 0x40], r8
    0x4c, 0x89, 0x4c, 0x24, 0x48, // 101f mov [rsp + 0x48], r9
    0x84, 0xc0, // 1024 test al, al
    0x74, 0x37, // 1026 je 0x105f
    0x0f, 0x29, 0x44, 0x24, 0x50, // 1028 movaps [rsp + 0x50], xmm0
    0x0f, 0x29, 0x4c, 0x24, 0x60, // 102d movaps [rsp + 0x60], xmm1
    0x0f, 0x29, 0x54, 0x24, 0x70, // 1032 movaps [rsp + 0x70], xmm2
    0x0f, 0x29, 0x9c, 0x24, 0x80, 0x00, 0x00, 0x00, // 1037 movaps [rsp + 0x80], xmm3
    0x0f, 0x29, 0xa4, 0x24, 0x90, 0x00, 0x00, 0x00, // 103f movaps [rsp + 0x90], xmm4
    0x0f, 0x29, 0xac, 0x24, 0xa0, 0x00, 0x00, 0x00, // 1047 movaps [rsp + 0xa0], xmm5
    0x0f, 0x29, 0xb4, 0x24, 0xb0, 0x00, 0x00, 0x00, // 104f movaps [rsp + 0xb0], xmm6
    0x0f, 0x29, 0xbc, 0x24, 0xc0, 0x00, 0x00, 0x00, // 1057 movaps [rsp + 0xc0], xmm7
    0xff, 0x15, 0x8b, 0x00, 0x00, 0x00, // 105f call [rip + 0x8b]: hook
    0x48, 0x8d, 0x84, 0x24, 0xe0, 0x00, 0x00, 0x00, // 1065 lea rax, [rsp + 0xe0]
    0x48, 0x8d, 0x4c, 0x24, 0x08, // 106d lea rcx, [rsp + 8]: ap
    0x48, 0x89, 0xdf, // 1072 mov rdi, rbx
    0x48, 0x89, 0x44, 0x24, 0x10, // 1075 mov [rsp + 0x10], rax
    0x48, 0x8d, 0x44, 0x24, 0x20, // 107a lea rax, [rsp + 0x20]
    0xc7, 0x44, 0x24, 0x08, 0x08, 0x00, 0x00, 0x00, // 107f mov dword [rsp + 8], 8
    0xc7, 0x44, 0x24, 0x0c, 0x30, 0x00, 0x00, 0x00, // 1087 mov dword [rsp + 0xc], 0x30
    0x48, 0x89, 0x44, 0x24, 0x18, // 108f mov [rsp + 0x18], rax
    0x48, 0x89, 0xce, // 1094 mov rsi, rcx
    0xff, 0x15, 0x5b, 0x00, 0x00, 0x00, // 1097 call [rip + 0x5b]: sink
    0x48, 0x81, 0xc4, 0xd0, 0x00, 0x00, 0x00, // 109d add rsp, 0xd0
    0x5b, // 10a4 pop rbx
    0xc3, // 10a5 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 10a6 padding
    0x48, 0x83, 0xec, 0x08, // 10b0 sub rsp, 8
    0x31, 0xf6, // 10b4 xor esi, esi
    0x31, 0xd2, // 10b6 xor edx, edx
    0x31, 0xc9, // 10b8 xor ecx, ecx
    0x45, 0x31, 0xc0, // 10ba xor r8d, r8d
    0x45, 0x31, 0xc9, // 10bd xor r9d, r9d
    0x31, 0xc0, // 10c0 xor eax, eax
    0xe8, 0x39, 0xff, 0xff, 0xff, // 10c2 call 0x1000
    0x48, 0x83, 0xc4, 0x08, // 10c7 add rsp, 8
    0xc3, // 10cb ret
    0xcc, 0xcc, 0xcc, 0xcc, // 10cc padding
    0x48, 0x83, 0xec, 0x08, // 10d0 sub rsp, 8
    0x31, 0xf6, // 10d4 xor esi, esi
    0x31, 0xd2, // 10d6 xor edx, edx
    0x31, 0xc9, // 10d8 xor ecx, ecx
    0x45, 0x31, 0xc0, // 10da xor r8d, r8d
    0x45, 0x31, 0xc9, // 10dd xor r9d, r9d
    0xb8, 0x01, 0x00, 0x00, 0x00, // 10e0 mov eax, 1
    0xe8, 0x16, 0xff, 0xff, 0xff, // 10e5 call 0x1000
    0x48, 0x83, 0xc4, 0x08, // 10ea add rsp, 8
    0xc3, // 10ee ret
    0xcc, // 10ef padding
    0, 0, 0, 0, 0, 0, 0, 0, // 10f0 hook
    0, 0, 0, 0, 0, 0, 0, 0, // 10f8 sink
];

/// A walked variadic body's row states nothing of the floats past its homes that its own calls
/// are handed, so its callers' counts bound nothing: `vlog` may hand `hook` any `xmm` (D715).
#[test]
fn a_vector_count_bounds_no_walked_variadic_body() {
    let literal = || {
        Literal::of_code(
            VARIADIC_FORWARDING_ITS_FLOATS,
            &[
                ("vlog", BASE, 0xa6),
                ("caller0", BASE + 0xb0, 0x1c),
                ("caller1", BASE + 0xd0, 0x1f),
            ],
        )
        .writable_data_after(BASE + 0xf0)
    };
    let mut open = OpenProgram::of(literal());
    let prepared = open.prepared(BASE).expect("it prepares");
    let shared = prepared.artifact().shared_artifact();
    let vlog = (shared.machine_context().function_interface()).expect("an interface");
    assert!(vlog.is_variadic(), "{vlog:?}");
    for caller in [BASE + 0xb0, BASE + 0xd0] {
        assert_eq!(listed_past_at(literal(), caller), Some(XMM.to_vec()));
    }
}

/// gcc -O2 `shapes.c`'s `shape_mutual_odd` and `shape_mutual_even`, each a tail jump to the other
/// carrying `accumulator` in `rsi`, each base case `xor rax, rsi; ret`.
const MUTUAL_TAIL_JUMPS: &[u8] = &[
    0xf3, 0x0f, 0x1e, 0xfa, // 1000 endbr64
    0x48, 0x89, 0xf0, // 1004 mov rax, rsi
    0x48, 0x85, 0xff, // 1007 test rdi, rdi
    0x75, 0x0c, // 100a jne 0x1018
    0x48, 0x35, 0x5a, 0x5a, 0x5a, 0x5a, // 100c xor rax, 0x5a5a5a5a
    0xc3, // 1012 ret
    0x0f, 0x1f, 0x44, 0x00, 0x00, // 1013 nop
    0x48, 0xc1, 0xe0, 0x04, // 1018 shl rax, 4
    0x48, 0x01, 0xf0, // 101c add rax, rsi
    0x48, 0x8d, 0x34, 0xb8, // 101f lea rsi, [rax + rdi*4]
    0x48, 0x83, 0xef, 0x01, // 1023 sub rdi, 1
    0xeb, 0x07, // 1027 jmp 0x1030
    0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00, // 1029 nop
    0xf3, 0x0f, 0x1e, 0xfa, // 1030 endbr64
    0x48, 0x85, 0xff, // 1034 test rdi, rdi
    0x75, 0x0f, // 1037 jne 0x1048
    0xb8, 0xa5, 0xa5, 0xa5, 0xa5, // 1039 mov eax, 0xa5a5a5a5
    0x48, 0x31, 0xf0, // 103e xor rax, rsi
    0xc3, // 1041 ret
    0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00, // 1042 nop
    0x48, 0x89, 0xf0, // 1048 mov rax, rsi
    0x48, 0xc1, 0xe0, 0x05, // 104b shl rax, 5
    0x48, 0x29, 0xf0, // 104f sub rax, rsi
    0x48, 0x8d, 0x34, 0x38, // 1052 lea rsi, [rax + rdi]
    0x48, 0x83, 0xef, 0x01, // 1056 sub rdi, 1
    0xeb, 0xa4, // 105a jmp 0x1000
    0x0f, 0x1f, 0x40, 0x00, // 105c nop
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1060 padding
];

/// A read only a direct return beside a tail hands back is a read: both take two parameters, each
/// tail passes two, no accumulator residual (D694); both may-read sets hold `rsi` (A1, D730).
#[test]
fn a_read_a_direct_return_hands_back_beside_a_tail_is_a_parameter_of_both_members() {
    let mut open = OpenProgram::of(Literal::of_code(
        MUTUAL_TAIL_JUMPS,
        &[("odd", BASE, 0x29), ("even", BASE + 0x30, 0x2c)],
    ));
    for (at, partner) in [(BASE, "even"), (BASE + 0x30, "odd")] {
        let text = (open.rendered(at).expect("it renders").response.output).into_text();
        assert_eq!(common::parameters(&text).len(), 2, "{text}");
        let arguments = common::call_arguments(&text, partner).expect(&text);
        assert_eq!(arguments.len(), 2, "{text}");
        assert!(!text.contains("r2sleigh_residual"), "{text}");
    }
    let stats = open.analysis_stats();
    if let Some(contained) = witnessed(&stats) {
        assert!(contained >= 2, "{stats:?}");
    }
}

/// `keep` is glibc's `__lll_lock_wait_private` (`push rdx`/`pop rdx`); `caller` hands it rdi, rdx;
/// `moved` pops rdx into rax, `used` adds to it; `reads` reads rdx past `call keep` (openlog).
const KEPT_BY_PUSH_AND_POP: &[u8] = &[
    0x52, // 1000 push rdx
    0xba, 0x02, 0x00, 0x00, 0x00, // 1001 mov edx, 2
    0x8b, 0x07, // 1006 mov eax, [rdi]
    0x01, 0xd0, // 1008 add eax, edx
    0x5a, // 100a pop rdx
    0xc3, // 100b ret
    0xcc, 0xcc, 0xcc, 0xcc, // 100c padding
    0x53, // 1010 push rbx
    0xe8, 0xea, 0xff, 0xff, 0xff, // 1011 call 0x1000
    0x5b, // 1016 pop rbx
    0xc3, // 1017 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1018 padding
    0x52, // 1020 push rdx
    0x58, // 1021 pop rax
    0xc3, // 1022 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1023 padding
    0x52, // 1030 push rdx
    0x8d, 0x42, 0x01, // 1031 lea eax, [rdx + 1]
    0x5a, // 1034 pop rdx
    0xc3, // 1035 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1036 padding
    0xe8, 0xbb, 0xff, 0xff, 0xff, // 1040 call 0x1000
    0x48, 0x8d, 0x42, 0x01, // 1045 lea rax, [rdx + 1]
    0xc3, // 1049 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 104a padding
];

/// rdx back in rdx is no read (OR22), in rax or used it is; the kept set states the restore (D758),
/// so `keep` takes rdi exactly and `reads`, reading rdx past the call, takes it exactly.
#[test]
fn a_register_kept_by_push_and_pop_is_no_parameter_of_the_body_or_its_callers() {
    let mut open = OpenProgram::of(Literal::of_code(
        KEPT_BY_PUSH_AND_POP,
        &[
            ("keep", BASE, 0x0c),
            ("caller", BASE + 0x10, 0x08),
            ("moved", BASE + 0x20, 0x03),
            ("used", BASE + 0x30, 0x06),
            ("reads", BASE + 0x40, 0x0a),
        ],
    ));
    open.analyse_program().expect("it surveys");
    for (at, taken) in [
        (BASE, 1),
        (BASE + 0x10, 1),
        (BASE + 0x20, 3),
        (BASE + 0x30, 3),
    ] {
        let text = (open.rendered(at).expect("it renders").response.output).into_text();
        assert_eq!(common::parameters(&text).len(), taken, "{text}");
    }
    let text = (open
        .rendered(BASE + 0x10)
        .expect("it renders")
        .response
        .output)
        .into_text();
    assert_eq!(
        common::call_arguments(&text, "keep").map(|a| a.len()),
        Some(1),
        "{text}"
    );
    for (at, taken) in [(BASE, 1), (BASE + 0x40, 3)] {
        let info = open.function_info(at).expect("it is described");
        assert_eq!(info.arguments.len(), taken, "{:?}", info.arguments);
        assert_eq!(info.floor, None, "{at:#x}: {:?}", info.floor);
    }
    if let Some(contained) = witnessed(&open.analysis_stats()) {
        assert!(contained >= 5, "{contained}");
    }
}

/// `keep3` saves and restores rdi, rsi and rdx around writing them; `wrap` only calls it; `sum3` and
/// `sum3w` read all three past `call keep3` and `call wrap` (D758: the kept set states a restore).
const KEPT_THROUGH_A_RESTORE: &[u8] = &[
    0x57, // 1000 push rdi
    0x56, // 1001 push rsi
    0x52, // 1002 push rdx
    0xbf, 0x01, 0x00, 0x00, 0x00, // 1003 mov edi, 1
    0xbe, 0x02, 0x00, 0x00, 0x00, // 1008 mov esi, 2
    0xba, 0x03, 0x00, 0x00, 0x00, // 100d mov edx, 3
    0x31, 0xc0, // 1012 xor eax, eax
    0x5a, // 1014 pop rdx
    0x5e, // 1015 pop rsi
    0x5f, // 1016 pop rdi
    0xc3, // 1017 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1018 padding
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0xc3, // 1025 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1026 padding
    0xe8, 0xcb, 0xff, 0xff, 0xff, // 1030 call 0x1000
    0x48, 0x8d, 0x04, 0x37, // 1035 lea rax, [rdi + rsi]
    0x48, 0x01, 0xd0, // 1039 add rax, rdx
    0xc3, // 103c ret
    0xcc, 0xcc, 0xcc, // 103d padding
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1040 call 0x1020
    0x48, 0x8d, 0x04, 0x37, // 1045 lea rax, [rdi + rsi]
    0x48, 0x01, 0xd0, // 1049 add rax, rdx
    0xc3, // 104c ret
];

/// A caller reading registers its callee restores reads its own entry values, directly and through
/// a body that only calls the restorer: `sum3` takes 3 exactly, `keep3` none (D758, OR22).
#[test]
fn a_caller_reads_past_a_call_the_registers_its_callee_restores() {
    let mut open = OpenProgram::of(Literal::of_code(
        KEPT_THROUGH_A_RESTORE,
        &[
            ("keep3", BASE, 0x18),
            ("wrap", BASE + 0x20, 0x06),
            ("sum3", BASE + 0x30, 0x0d),
            ("sum3w", BASE + 0x40, 0x0d),
        ],
    ));
    open.analyse_program().expect("it surveys");
    for (at, taken) in [
        (BASE, 0),
        (BASE + 0x20, 0),
        (BASE + 0x30, 3),
        (BASE + 0x40, 3),
    ] {
        let info = open.function_info(at).expect("it is described");
        assert_eq!(info.arguments.len(), taken, "{at:#x}: {:?}", info.arguments);
        assert_eq!(info.floor, None, "{at:#x}: {:?}", info.floor);
    }
    for (at, callee) in [(BASE + 0x30, "keep3"), (BASE + 0x40, "wrap")] {
        let text = (open.rendered(at).expect("it renders").response.output).into_text();
        assert_eq!(common::parameters(&text).len(), 3, "{text}");
        let arguments = common::call_arguments(&text, callee).map(|a| a.len());
        assert_eq!(arguments, Some(0), "{text}");
        assert!(!text.contains("r2sleigh_residual"), "{text}");
    }
    if let Some(contained) = witnessed(&open.analysis_stats()) {
        assert!(contained >= 4, "{contained}");
    }
}

/// `read_into_save`: rdx saved, then `read(0, rsp, 8)` reads into its slot before `pop rdx`;
/// `use_read`: `call read_into_save; lea rax, [rdx + 1]`.
const READ_INTO_THE_SAVE: &[u8] = &[
    0x52, // 1000 push rdx
    0x48, 0x89, 0xe6, // 1001 mov rsi, rsp
    0x31, 0xc0, // 1004 xor eax, eax
    0x31, 0xff, // 1006 xor edi, edi
    0xba, 0x08, 0x00, 0x00, 0x00, // 1008 mov edx, 8
    0x0f, 0x05, // 100d syscall
    0x5a, // 100f pop rdx
    0xc3, // 1010 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1011 padding
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0x48, 0x8d, 0x42, 0x01, // 1025 lea rax, [rdx + 1]
    0xc3, // 1029 ret
];

/// A `syscall` may write the slot a save went to, so the load back is no restore: past the call the
/// caller reads what the callee left in rdx, never its own entry (D758, Non-Negotiable 8).
#[test]
fn a_save_an_unstated_write_may_reach_is_no_restore() {
    let mut open = OpenProgram::of(Literal::of_code(
        READ_INTO_THE_SAVE,
        &[
            ("read_into_save", BASE, 0x11),
            ("use_read", BASE + 0x20, 0x0a),
        ],
    ));
    open.analyse_program().expect("it surveys");
    let text = (open
        .rendered(BASE + 0x20)
        .expect("it renders")
        .response
        .output)
        .into_text();
    let returned = text
        .lines()
        .find(|line| line.trim_start().starts_with("return"));
    let returned = returned.expect("a return");
    assert!(!returned.contains("arg"), "{text}");
}

/// AArch64 gcc -O0 `narrow64` (`branchy.c`): x0 saved and loaded back, argument and result both;
/// `caller` hands it x1 and adds one to what comes back in w0.
const NARROW64: &[u8] = &[
    0xff, 0x43, 0x00, 0xd1, // 1000 sub sp, sp, 16
    0xe0, 0x07, 0x00, 0xf9, // 1004 str x0, [sp, 8]
    0xe0, 0x07, 0x40, 0xf9, // 1008 ldr x0, [sp, 8]
    0xff, 0x43, 0x00, 0x91, // 100c add sp, sp, 16
    0xc0, 0x03, 0x5f, 0xd6, // 1010 ret
    0x1f, 0x20, 0x03, 0xd5, // 1014 nop
    0x1f, 0x20, 0x03, 0xd5, // 1018 nop
    0x1f, 0x20, 0x03, 0xd5, // 101c nop
    0xfd, 0x7b, 0xbf, 0xa9, // 1020 stp x29, x30, [sp, -16]!
    0xfd, 0x03, 0x00, 0x91, // 1024 mov x29, sp
    0xe0, 0x03, 0x01, 0xaa, // 1028 mov x0, x1
    0xf5, 0xff, 0xff, 0x97, // 102c bl 0x1000
    0x00, 0x04, 0x00, 0x11, // 1030 add w0, w0, 1
    0xfd, 0x7b, 0xc1, 0xa8, // 1034 ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 1038 ret
];

/// x0 saved and loaded back is also the result `narrow64` names, so the copy back hands its parameter
/// back as that result, and `caller`'s call renders with x1 (D758, OR22).
#[test]
fn an_aarch64_slot_round_trip_into_the_result_register_is_its_parameter_returned() {
    let mut open = OpenProgram::of(
        Literal::of_code(
            NARROW64,
            &[("narrow64", BASE, 0x14), ("caller", BASE + 0x20, 0x1c)],
        )
        .in_aarch64(),
    );
    open.analyse_program().expect("it surveys");
    for (at, taken) in [(BASE, 1), (BASE + 0x20, 2)] {
        let info = open.function_info(at).expect("it is described");
        assert_eq!(info.arguments.len(), taken, "{at:#x}: {:?}", info.arguments);
        assert_eq!(info.floor, None, "{at:#x}: {:?}", info.floor);
    }
    let prepared = open.prepared(BASE).expect("it prepares");
    let shared = prepared.artifact().shared_artifact();
    let interface = (shared.machine_context().function_interface()).expect("an interface");
    assert!(interface.result_holds_input(), "{interface:?}");
    let text = (open
        .rendered(BASE + 0x20)
        .expect("it renders")
        .response
        .output)
        .into_text();
    let arguments = common::call_arguments(&text, "narrow64").map(|a| a.len());
    assert_eq!(arguments, Some(1), "{text}");
    assert_eq!(common::parameters(&text).len(), 2, "{text}");
}

/// `f`: `lea rax, [rdi + 1]; movapd xmm0, xmm1; ret`, writing both result lanes, so alone its result
/// is unproven; `caller`: `movapd xmm1, xmm0; mov edi, 5; call f; addsd xmm0, xmm0`.
const BOTH_LANES_WRITTEN: &[u8] = &[
    0x48, 0x8d, 0x47, 0x01, // 1000 lea rax, [rdi + 1]
    0x66, 0x0f, 0x28, 0xc1, // 1004 movapd xmm0, xmm1
    0xc3, // 1008 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1009 padding
    0x48, 0x83, 0xec, 0x08, // 1010 sub rsp, 8
    0x66, 0x0f, 0x28, 0xc8, // 1014 movapd xmm1, xmm0
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1018 mov edi, 5
    0xe8, 0xde, 0xff, 0xff, 0xff, // 101d call 0x1000
    0xf2, 0x0f, 0x58, 0xc0, // 1022 addsd xmm0, xmm0
    0x48, 0x83, 0xc4, 0x08, // 1026 add rsp, 8
    0xc3, // 102a ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 102b padding
];

/// A caller may read either lane of an unproven result, so what feeds the float lane is read: `f`
/// takes the `xmm1` `caller` hands it, never `f(5)` dropping the double (D694).
#[test]
fn a_read_feeding_a_lane_of_an_unproven_result_is_a_parameter() {
    let text = OpenProgram::of(Literal::of_code(
        BOTH_LANES_WRITTEN,
        &[("f", BASE, 0x09), ("caller", BASE + 0x10, 0x1b)],
    ))
    .rendered(BASE + 0x10)
    .expect("it renders")
    .response
    .output
    .into_text();
    let arguments = common::call_arguments(&text, "f").expect(&text);
    assert_eq!(arguments.len(), 3, "{text}");
    assert_eq!(common::bare(&arguments[2]), "arg0", "{text}");
    assert_eq!(common::parameters(&text).len(), 1, "{text}");
}

/// `g`: `sub rsp, 8; call rdi; add rsp, 8; ret`, so every slot but `rdi` it may hand the indirect
/// call is one it may read past its one parameter; `f`: `mov rdx, rsi; jmp g`.
const HANDED_TO_A_FLOOR: &[u8] = &[
    0x48, 0x83, 0xec, 0x08, // 1000 sub rsp, 8
    0xff, 0xd7, // 1004 call rdi
    0x48, 0x83, 0xc4, 0x08, // 1006 add rsp, 8
    0xc3, // 100a ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 100b padding
    0x48, 0x89, 0xf2, // 1010 mov rdx, rsi
    0xe9, 0xe8, 0xff, 0xff, 0xff, // 1013 jmp 0x1000
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1018 padding
];

/// `g`: `syscall; ret`, a floor listing no register; `f`: `mov rsi, rdi; xor edi, edi; jmp g`, so
/// `g` may read `rdi`'s entry in `rsi` (ld-2.31.so `print_missing_version`'s shape).
const MOVED_TO_A_PINNED_TAIL: &[u8] = &[
    0x0f, 0x05, // 1000 syscall
    0xc3, // 1002 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1003 padding
    0x48, 0x89, 0xfe, // 1010 mov rsi, rdi
    0x31, 0xff, // 1013 xor edi, edi
    0xe9, 0xe6, 0xff, 0xff, 0xff, // 1015 jmp 0x1000
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 101a padding
];

/// Thumb `g`: `svc 0; bx lr`, a floor listing nothing; `f`: armeb `0x11094`'s `push {lr}; movs r3,
/// 0; sub sp, 0xc; str r2, [sp, 4]; mov r2, r3; str r3, [sp]; bl g`: `g` may read `r2`'s entry.
const STORED_FOR_A_FLOOR: &[u8] = &[
    0x00, 0xdf, // 1000 svc 0
    0x70, 0x47, // 1002 bx lr
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1004 padding
    0x00, 0xb5, // 1010 push {lr}
    0x00, 0x23, // 1012 movs r3, 0
    0x83, 0xb0, // 1014 sub sp, 0xc
    0x01, 0x92, // 1016 str r2, [sp, 4]
    0x1a, 0x46, // 1018 mov r2, r3
    0x00, 0x93, // 101a str r3, [sp]
    0xff, 0xf7, 0xf0, 0xff, // 101c bl 0x1000
    0x03, 0xb0, // 1020 add sp, 0xc
    0x00, 0xbd, // 1022 pop {pc}
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1024 padding
];

/// `.plt`, `caller`: `test rdi, rdi; je out; cvtsi2ss xmm0, rdi; call ceilf; ret; out: call g; ret`,
/// `g`: `ret`. xmm0's upper bytes are the entry's, which `ceilf(float)` never reads (ts3server 0x5d1450).
const CEILF_OF_AN_INTEGER: [u8; 0x58] = common::plt_then(&[
    0x48, 0x85, 0xff, // 1020 test rdi, rdi
    0x74, 0x13, // 1023 je 0x1038
    0xf3, 0x48, 0x0f, 0x2a, 0xc7, // 1025 cvtsi2ss xmm0, rdi
    0x48, 0x83, 0xec, 0x08, // 102a sub rsp, 8
    0xe8, 0xdd, 0xff, 0xff, 0xff, // 102e call 0x1010
    0x48, 0x83, 0xc4, 0x08, // 1033 add rsp, 8
    0xc3, // 1037 ret
    0x48, 0x83, 0xec, 0x08, // 1038 sub rsp, 8
    0xe8, 0x07, 0x00, 0x00, 0x00, // 103c call 0x1048
    0x48, 0x83, 0xc4, 0x08, // 1041 add rsp, 8
    0xc3, // 1045 ret
    0xcc, 0xcc, // 1046 padding
    0xc3, // 1048 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1049
]);

/// `.plt`, then `caller`: `sub rsp, 8; addss xmm0, xmm1; call ceilf; add rsp, 8; ret`: ceilf's
/// listed float reads the entry xmm0 and xmm1 through the sum alone.
const CEILF_OF_A_SUM: [u8; 0x32] = common::plt_then(&[
    0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
    0xf3, 0x0f, 0x58, 0xc1, // 1024 addss xmm0, xmm1
    0xe8, 0xe3, 0xff, 0xff, 0xff, // 1028 call 0x1010
    0x48, 0x83, 0xc4, 0x08, // 102d add rsp, 8
    0xc3, // 1031 ret
]);

/// A1's own witness from below: the entry bytes a stated import's listed argument reads are read
/// raw, so narrowing its root to the listed bytes drops none of them (`mutants_d730.py`).
#[test]
fn a1_a_stated_import_reads_the_entry_bytes_its_listed_argument_covers() {
    use r2ssa::dense::DenseId;
    let literal = Literal::plt_wrapped("ceilf", &CEILF_OF_A_SUM);
    let mut open = OpenProgram::of(literal);
    let prepared = open.prepared(common::PLT_CALLER).expect("it prepares");
    let artifact = prepared.artifact().shared_artifact();
    let boundary = artifact.facts().body_boundary.as_ref();
    let skeleton = (boundary.and_then(|boundary| boundary.skeleton.as_ref())).expect("a skeleton");
    let raw = skeleton.raw.as_ref();
    assert_eq!(raw.is_some(), r2ssa::arity::WITNESS, "{skeleton:?}");
    let Some(raw) = raw else {
        return;
    };
    let float = (skeleton.registers.iter())
        .position(|(class, _)| *class == r2source::convention::SlotClass::Float)
        .expect("a float slot");
    let (xmm0, xmm1) = (SlotId::from_index(float), SlotId::from_index(float + 1));
    assert!(raw.contains(xmm0) && raw.contains(xmm1), "{skeleton:?}");
}

/// The rows A1 checked, none failing, where the build runs the witness; none counted otherwise (D743).
fn witnessed(stats: &r2engine::query::AnalysisStats) -> Option<u64> {
    let counted = (stats.arity_contained).zip(stats.arity_uncontained);
    assert_eq!(counted.is_some(), r2ssa::arity::WITNESS, "{stats:?}");
    counted.map(|(contained, uncontained)| {
        assert_eq!(uncontained, 0, "{stats:?}");
        contained
    })
}

/// A1, whatever renders: a slot a settled body reads raw or hands a callee where it may read is in
/// its may-read set, on every body of the fixtures below (D730; `mutants_d730.py`).
#[test]
fn a1_every_slot_a_settled_body_reads_raw_or_hands_on_is_one_it_may_read() {
    let contained = |literal: Literal, bodies: &[(&str, u64, u64)]| {
        let mut open = OpenProgram::of(literal);
        // `afi` asks the row where no C is graded (ARM 32-bit).
        for (_, at, _) in bodies {
            let _ = open.rendered(*at);
            let _ = open.function_info(*at);
        }
        let stats = open.analysis_stats();
        // Every body is a root here, so each has a row; a transient one may be solved again.
        if let Some(contained) = witnessed(&stats) {
            assert!(contained >= bodies.len() as u64, "{bodies:?}: {stats:?}");
        }
    };
    let of_code = |code, bodies: &[(&str, u64, u64)]| {
        contained(Literal::of_code(code, bodies), bodies);
    };
    // Both rows of the mutual recursion.
    of_code(
        MUTUAL_TAIL_JUMPS,
        &[("odd", BASE, 0x29), ("even", BASE + 0x30, 0x2c)],
    );
    // The two-lane callee and its caller.
    of_code(
        BOTH_LANES_WRITTEN,
        &[("f", BASE, 0x09), ("caller", BASE + 0x10, 0x1b)],
    );
    // `f` hands `rsi` to `g` in `rsi` and `rdx` and reads nothing itself.
    of_code(
        HANDED_TO_A_FLOOR,
        &[("g", BASE, 0x0b), ("f", BASE + 0x10, 0x08)],
    );
    // `f` hands `rdi` to a floor listing nothing, in `rsi` alone.
    of_code(
        MOVED_TO_A_PINNED_TAIL,
        &[("g", BASE, 0x03), ("f", BASE + 0x10, 0x0a)],
    );
    // `f` stores `r2` where a floor listing nothing may read its argument area.
    let bodies = [("g", BASE, 0x04), ("f", BASE + 0x10, 0x14)];
    contained(
        Literal::of_code(STORED_FOR_A_FLOOR, &bodies).in_thumb(),
        &bodies,
    );
    // A stated import reads its listed argument's bytes of the register it is handed.
    let ceilf = Literal::plt_wrapped("ceilf", &CEILF_OF_AN_INTEGER);
    contained(
        ceilf,
        &[("caller", common::PLT_CALLER, 0x26), ("g", BASE + 0x48, 1)],
    );
}

/// `f`: `addsd xmm0, xmm1; mov eax, 1; ret`, both result lanes written, so alone its result is
/// unproven; `caller`: `call f; add eax, 1; ret` decides it is eax.
const FLOAT_LANE_BESIDE_EAX: &[u8] = &[
    0xf2, 0x0f, 0x58, 0xc1, // 1000 addsd xmm0, xmm1
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1004 mov eax, 1
    0xc3, // 1009 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 100a padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x83, 0xc0, 0x01, // 1015 add eax, 1
    0xc3, // 1018 ret
];

/// `f`'s alone read, `Arity` row and own `pdd` (prepared against the decided `int`) state the two
/// floats its xmm0 lane reads (D734; pumasim `QWidget::repaint` stated 7, 7 and 6).
#[test]
fn a_root_states_its_row_whatever_its_result_decides() {
    let mut open = OpenProgram::of(Literal::of_code(
        FLOAT_LANE_BESIDE_EAX,
        &[("f", BASE, 0x0a), ("caller", BASE + 0x10, 0x09)],
    ));
    open.analyse_program().expect("it surveys");
    let own = (open.rendered(BASE).expect("it renders").response.output).into_text();
    let caller = (open
        .rendered(BASE + 0x10)
        .expect("it renders")
        .response
        .output)
        .into_text();
    assert!(own.contains("f(double arg0, double arg1)"), "{own}");
    assert!(caller.contains("f(arg0, arg1)"), "{caller}");
    let stats = open.analysis_stats();
    assert_eq!(stats.arity_unwitnessed, 0, "{stats:?}");
}

/// A32 `f`: `vstmia r0, {d0}; bx lr`, `__gnu_Unwind_Save_VFP_D`'s store of one double; `g`:
/// `vpush {d5}; str sp, [r0]; add sp, sp, 8; bx lr`, libarm.so `0x2d8f0`'s escaping save of d5.
const VFP_DOUBLES_STORED: &[u8] = &[
    0x02, 0x0b, 0x80, 0xec, // 1000 vstmia r0, {d0}
    0x1e, 0xff, 0x2f, 0xe1, // 1004 bx lr
    0x00, 0x00, 0xa0, 0xe1, 0x00, 0x00, 0xa0, 0xe1, // 1008 nop; nop
    0x02, 0x5b, 0x2d, 0xed, // 1010 vpush {d5}
    0x00, 0xd0, 0x80, 0xe5, // 1014 str sp, [r0]
    0x08, 0xd0, 0x8d, 0xe2, // 1018 add sp, sp, 8
    0x1e, 0xff, 0x2f, 0xe1, // 101c bx lr
    0x00, 0x00, 0xa0, 0xe1, 0x00, 0x00, 0xa0, 0xe1, 0x00, 0x00, 0xa0, 0xe1, 0x00, 0x00, 0xa0,
    0xe1, // 1020 padding
];

/// The float slots `at` reads and those it does not, by recovery and by A1's witness alike, and
/// where its one double parameter arrives (OR30, D760).
fn vfp_slots_read(at: u64, (read, unread): (&[usize], &[usize]), double: u64) {
    use r2ssa::dense::DenseId;
    let functions = [("f", BASE, 0x08), ("g", BASE + 0x10, 0x10)];
    let mut open = OpenProgram::of(Literal::of_code(VFP_DOUBLES_STORED, &functions).in_arm());
    let prepared = open.prepared(at).expect("it prepares");
    let artifact = prepared.artifact().shared_artifact();
    let boundary = artifact.facts().body_boundary.as_ref();
    let skeleton = (boundary.and_then(|boundary| boundary.skeleton.as_ref())).expect("a skeleton");
    let float = (skeleton.registers.iter())
        .position(|(class, _)| *class == r2source::convention::SlotClass::Float)
        .expect("a float slot");
    let lanes =
        (read.iter().map(|lane| (lane, true))).chain(unread.iter().map(|lane| (lane, false)));
    for (lane, reads) in lanes {
        assert_eq!(
            skeleton.uses[float + lane].proves(),
            reads,
            "s{lane}: {skeleton:?}"
        );
        if let Some(raw) = skeleton.raw.as_ref() {
            let witnessed = raw.contains(SlotId::from_index(float + lane));
            assert_eq!(witnessed, reads, "s{lane} witnessed: {skeleton:?}");
        }
    }
    let info = open.function_info(at).expect("it is described");
    let wide = (info.arguments.iter()).filter_map(|argument| match argument.home {
        ArgumentHome::Register(lane) => Some(lane),
        ArgumentHome::Frame { .. } => None,
    });
    let wide = wide
        .filter(|storage| storage.size == 8)
        .map(|storage| storage.offset);
    assert_eq!(wide.collect::<Vec<_>>(), [double], "{:?}", info.arguments);
}

/// A wide read reads every slot it covers (OR30, D760): `vstmia r0, {d0}` reads s0 and s1, and its
/// one parameter there is a double at d0, not two floats.
#[test]
fn a_double_stored_whole_reads_both_its_float_slots() {
    vfp_slots_read(BASE, (&[0, 1], &[2, 3]), 0x300);
}

/// `vpush {d5}` reads s10 and s11, the high half of q2, and not s8 or s9: recovery and A1's
/// witness place the read at its byte in q2, not from q2's first (D760).
#[test]
fn a_double_in_a_high_lane_reads_only_its_own_float_slots() {
    vfp_slots_read(BASE + 0x10, (&[10, 11], &[8, 9]), 0x328);
}

/// `r`, `q` and `w` each call the next; `p` writes every argument slot but `rdi` and calls `x`;
/// `x` stores `edi` and hands `y`, which reads `esi`, every other slot untouched.
const STABLE_ABOVE_AN_OPEN_CALLEE: &[u8] = &[
    0xe8, 0x0b, 0x00, 0x00, 0x00, // 1000 call 0x1010
    0x31, 0xc0, // 1005 xor eax, eax
    0xc3, // 1007 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1008
    0xe8, 0x03, 0x00, 0x00, 0x00, // 1010 call 0x1018
    0x31, 0xc0, // 1015 xor eax, eax
    0xc3, // 1017 ret
    0xe8, 0x03, 0x00, 0x00, 0x00, // 1018 call 0x1020
    0x31, 0xc0, // 101d xor eax, eax
    0xc3, // 101f ret
    0x31, 0xf6, // 1020 xor esi, esi
    0x31, 0xd2, // 1022 xor edx, edx
    0x31, 0xc9, // 1024 xor ecx, ecx
    0x45, 0x31, 0xc0, // 1026 xor r8d, r8d
    0x45, 0x31, 0xc9, // 1029 xor r9d, r9d
    0x66, 0x49, 0x0f, 0x6e, 0xc2, 0x66, 0x49, 0x0f, 0x6e, 0xca, // 102c movq xmm0-1, r10
    0x66, 0x49, 0x0f, 0x6e, 0xd2, 0x66, 0x49, 0x0f, 0x6e, 0xda, // 1036 movq xmm2-3, r10
    0x66, 0x49, 0x0f, 0x6e, 0xe2, 0x66, 0x49, 0x0f, 0x6e, 0xea, // 1040 movq xmm4-5, r10
    0x66, 0x49, 0x0f, 0x6e, 0xf2, 0x66, 0x49, 0x0f, 0x6e, 0xfa, // 104a movq xmm6-7, r10
    0xe8, 0x07, 0x00, 0x00, 0x00, // 1054 call 0x1060
    0x31, 0xc0, // 1059 xor eax, eax
    0xc3, // 105b ret
    0xcc, 0xcc, 0xcc, 0xcc, // 105c
    0x89, 0x3d, 0x9a, 0x01, 0x00, 0x00, // 1060 mov [rip + 0x19a], edi
    0xe8, 0x05, 0x00, 0x00, 0x00, // 1066 call 0x1070
    0x31, 0xc0, // 106b xor eax, eax
    0xc3, // 106d ret
    0xcc, 0xcc, // 106e
    0x89, 0xf0, // 1070 mov eax, esi
    0xc3, // 1072 ret
];

/// `q`'s brackets stop at the stable `p`, `y` unread: `w`'s row is deposited, `p`'s (over the open
/// `x`) is not, so `p` is its own root; read whole, `q` would deposit every row (D794).
#[test]
fn the_brackets_read_no_body_past_a_stable_caller() {
    let mut open = OpenProgram::of(Literal::of_code(
        STABLE_ABOVE_AN_OPEN_CALLEE,
        &[
            ("r", BASE, 8),
            ("q", BASE + 0x10, 8),
            ("w", BASE + 0x18, 8),
            ("p", BASE + 0x20, 0x3c),
            ("x", BASE + 0x60, 0x0e),
            ("y", BASE + 0x70, 3),
        ],
    ));
    for at in [BASE, BASE + 0x18, BASE + 0x20] {
        open.function_info(at).expect("it is described");
    }
    let stats = open.analysis_stats();
    // `q` and `r`, then `p` on its own; `w`'s row is held. A1, none vacuous: `q`'s two rows,
    // `r`'s, `p`'s three, and under the oracles `whole`'s three past `q`'s.
    assert_eq!(stats.arity.computed, 3, "{stats:?}");
    let whole = if cfg!(feature = "oracles") { 3 } else { 0 };
    let witnessed = (stats.arity_contained, stats.arity_vacuous);
    assert_eq!(witnessed, (Some(6 + whole), Some(0)), "{stats:?}");
    assert_eq!(stats.defects, 0, "{stats:?}");
}

/// AArch64 `f: ldr w0, [x0]; ret` and `tail: sub sp, sp, 0x20; add x3, sp, x0; strb w1, [x3];
/// ldr x0, [sp]; add sp, sp, 0x20; b f`: the store's unbounded index leaves the frame assumed.
const TAIL_OF_AN_ASSUMED_LOAD: &[u8] = &[
    0x00, 0x00, 0x40, 0xb9, 0xc0, 0x03, 0x5f, 0xd6, // 1000 f
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, // 1008 nop x2
    0xff, 0x83, 0x00, 0xd1, 0x1f, 0x20, 0x03, 0xd5, // 1010 tail: sub sp; nop
    0xe3, 0x63, 0x20, 0x8b, 0x61, 0x00, 0x00, 0x39, // 1018
    0xe0, 0x03, 0x40, 0xf9, 0xff, 0x83, 0x00, 0x91, // 1020
    0xf6, 0xff, 0xff, 0x17, // 1028 b 0x1000
];

/// A value-returning tail call that absorbs an assumed frame access into its argument marks it on
/// its own `return f(..)` line: each assumed access the proof line counts is marked (D799 review).
#[test]
fn a_tail_call_returning_a_value_marks_the_assumed_access_it_absorbs() {
    let functions = [("f", BASE, 0x08), ("tail", BASE + 0x10, 0x1c)];
    let literal = Literal::of_code(TAIL_OF_AN_ASSUMED_LOAD, &functions).in_aarch64();
    let text = (OpenProgram::of(literal)
        .rendered(BASE + 0x10)
        .expect("it renders")
        .response)
        .output
        .into_text();
    let marker = "/* r2dec assumed: frame extent (unbounded index) */";
    let tail = (text.lines())
        .find(|line| line.contains("return r2sleigh_carrier"))
        .expect(&text);
    assert!(
        tail.contains("f((r2sleigh_word_u32*)r2sleigh_load_u64(") && tail.ends_with(marker),
        "{text}"
    );
    assert!(text.contains("2 assumed (frame extent unproven)"), "{text}");
    assert_eq!(text.matches(marker).count(), 2, "{text}");
}

/// `r` returns `eax` alone and `v` nothing; `left_r` and `left_v` call one, then `d_rdx` of
/// `X86_RESULT_LANES`, a floor of two that may read `rdx`.
const X86_STATED_RESULT_LEFT: &[u8] = &[
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1000 mov eax, 1
    0x31, 0xd2, // 1005 xor edx, edx
    0xc3, // 1007 ret
    0x31, 0xd2, // 1008 xor edx, edx
    0xc3, // 100a ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 100b padding
    0x48, 0x89, 0xf8, // 1020 mov rax, rdi
    0x89, 0xf7, // 1023 mov edi, esi
    0x66, 0x0f, 0xef, 0xc0, // 1025 pxor xmm0, xmm0
    0x66, 0x0f, 0xef, 0xc9, // 1029 pxor xmm1, xmm1
    0xff, 0xd0, // 102d call rax
    0xc3, // 102f ret
    0xe8, 0xcb, 0xff, 0xff, 0xff, // 1030 call 0x1000
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1035 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 103a mov esi, 7
    0xe8, 0xdc, 0xff, 0xff, 0xff, // 103f call 0x1020
    0xc3, // 1044 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1045 padding
    0xe8, 0xb3, 0xff, 0xff, 0xff, // 1050 call 0x1008
    0xbf, 0x05, 0x00, 0x00, 0x00, // 1055 mov edi, 5
    0xbe, 0x07, 0x00, 0x00, 0x00, // 105a mov esi, 7
    0xe8, 0xbc, 0xff, 0xff, 0xff, // 105f call 0x1020
    0xc3, // 1064 ret
];

/// A leftover is a result only in a lane the earlier call's stated result occupies: `rdx` after
/// `r()`, returning `eax`, or after void `v()` is a clobber, so `d_rdx(5, 7)` renders (D669).
#[test]
fn a_leftover_outside_the_earlier_calls_stated_result_passes_the_floor() {
    let functions = [
        ("r", BASE, 0x08),
        ("v", BASE + 0x08, 0x03),
        ("d_rdx", BASE + 0x20, 0x10),
        ("left_r", BASE + 0x30, 0x15),
        ("left_v", BASE + 0x50, 0x15),
    ];
    for root in [BASE + 0x30, BASE + 0x50] {
        let text = surveyed(X86_STATED_RESULT_LEFT, &functions, root);
        assert!(text.contains("d_rdx(5, 7);"), "{text}");
        assert!(!text.contains("a floor), and this call writes"), "{text}");
    }
}
