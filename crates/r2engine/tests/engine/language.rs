//! A function's convention is its language's (ROADMAP LP1): Go's register ABI, or a refusal.

use crate::common;

use common::{BASE, GLIBC, Literal};
use r2engine::native::NativeRefusal;
use r2engine::program::OpenProgram;

/// `lea rax, [rax + rbx]; ret`: Go's ABIInternal passes its first two integers in RAX and RBX.
const ADDS: &[u8] = &[0x48, 0x8d, 0x04, 0x18, 0xc3];

/// The C, or the refusal record's reason where the analysis refused (ROADMAP D29).
fn rendered(program: Literal) -> Result<String, String> {
    let rendering = OpenProgram::of(program.running_on(GLIBC))
        .rendered(BASE)
        .expect("a refusal is a record, never an error");
    match rendering.refused {
        Some(refusal) => {
            assert!(
                matches!(refusal, NativeRefusal::Convention { .. }),
                "{refusal:?}"
            );
            let text = rendering.response.output.into_text();
            assert!(text.contains(&refusal.to_string()), "{text}");
            Err(refusal.to_string())
        }
        None => Ok(rendering.response.output.into_text()),
    }
}

/// The proof line's floor under a convention that assigns registers by type (D744).
const BY_TYPE: &str = "the parameters are a floor: at least 0 (the convention assigns registers by \
                       each argument's type)";

/// Go's ABIInternal assigns registers by each argument's type, so RAX and RBX may be one string
/// or two integers: a Go function states no parameter until LP's Go profile (ruling 2026-12-03).
#[test]
fn a_go_function_states_no_parameter_count() {
    let adds = || Literal::of_code(ADDS, &[("main.adds", BASE, 5)]);
    let go = rendered(adds().in_go(Some((1, 18)), Some(&[]))).expect("Go 1.18 renders");
    assert!(common::parameters(&go).is_empty(), "{go}");
    assert!(go.contains(BY_TYPE), "{go}");
    assert!(go.contains("residual"), "{go}");
    // The same bytes as C: RAX and RBX are no System V argument, and no floor is stated.
    let c = rendered(adds()).expect("C renders");
    assert!(common::parameters(&c).is_empty(), "{c}");
    assert!(
        c.contains("residual") && !c.contains("parameters are a floor"),
        "{c}"
    );
}

/// Go `caller`: `mov eax, 1; mov ebx, 2; call adds; ret`, then `adds` as [`ADDS`].
const CALLS_ADDS: &[u8] = &[
    0xb8, 0x01, 0x00, 0x00, 0x00, // 0x00 mov eax, 1
    0xbb, 0x02, 0x00, 0x00, 0x00, // 0x05 mov ebx, 2
    0xe8, 0x01, 0x00, 0x00, 0x00, // 0x0a call 0x10
    0xc3, // 0x0f ret
    0x48, 0x8d, 0x04, 0x18, 0xc3, // 0x10 adds: lea rax, [rax + rbx]; ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

/// Go `caller`: `call adds; ret`, handing on the RAX and RBX it arrived with.
const HANDS_ON: &[u8] = &[
    0xe8, 0x0b, 0x00, 0x00, 0x00, // 0x00 call 0x10
    0xc3, // 0x05 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 0x06
    0x48, 0x8d, 0x04, 0x18, 0xc3, // 0x10 adds: lea rax, [rax + rbx]; ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

/// Go `caller`: `call one; call adds; ret`, `adds(one(), ..)` with `one`'s result left in RAX.
const FORWARDS: &[u8] = &[
    0xe8, 0x0b, 0x00, 0x00, 0x00, // 0x00 call 0x10
    0xe8, 0x16, 0x00, 0x00, 0x00, // 0x05 call 0x20
    0xc3, // 0x0a ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 0x0b
    0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 0x10 one: mov eax, 1; ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 0x16
    0x48, 0x8d, 0x04, 0x18, 0xc3, // 0x20 adds: lea rax, [rax + rbx]; ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

/// The gap a call from a Go body leaves: no register run counts its arguments (D744).
const CALL_BY_TYPE: &str =
    "call to main_adds: the convention assigns registers by each argument's type";

/// A Go `caller` over `code`, its callee `main.adds` at `adds` (and `main.one` at 0x10).
fn go_caller(code: &'static [u8], adds: u64) -> Literal {
    let mut symbols = vec![("main.caller", BASE, 0x10), ("main.adds", BASE + adds, 5)];
    if adds == 0x20 {
        symbols.push(("main.one", BASE + 0x10, 6));
    }
    Literal::of_code(code, &symbols).in_go(Some((1, 21)), Some(&[]))
}

/// A Go callee's arity is unknown to its caller, whatever the caller leaves in the argument
/// registers: written, handed on or a forwarded result, no call to it renders, and neither header
/// spells `(void)`, which states no parameter (C17 6.7.6.3p10, D744).
#[test]
fn a_go_callee_s_arity_is_unknown_to_its_caller() {
    for (code, adds) in [(CALLS_ADDS, 0x10), (HANDS_ON, 0x10), (FORWARDS, 0x20)] {
        let mut program = OpenProgram::of(go_caller(code, adds).running_on(GLIBC));
        let callee = program.rendered(BASE + adds).expect("renders");
        let callee = callee.response.output.into_text();
        assert!(common::parameters(&callee).is_empty(), "{callee}");
        assert!(callee.contains("main_adds()"), "{callee}");
        let caller = rendered(go_caller(code, adds)).expect("Go renders");
        assert!(!caller.contains("main_adds("), "{caller}");
        assert!(caller.contains(CALL_BY_TYPE), "{caller}");
        assert!(!caller.contains("(void)"), "{caller}");
    }
}

#[test]
fn a_go_function_under_the_stack_abi_refuses_with_that_reason() {
    let adds = Literal::of_code(ADDS, &[("main.adds", BASE, 5)]).in_go(Some((1, 14)), None);
    let refused = rendered(adds).expect_err("ABI0 results are on the stack");
    assert!(refused.contains("golang_abi0"), "{refused}");
}

/// Go 1.17 on: compiled functions run ABIInternal, an assembly one keeps ABI0 behind its wrapper.
#[test]
fn an_assembly_go_function_keeps_abi0_and_an_unstated_one_refuses() {
    let adds = || Literal::of_code(ADDS, &[("main.adds", BASE, 5)]);
    let assembly = rendered(adds().in_go(Some((1, 18)), Some(&[BASE])))
        .expect_err("ABI0 results are on the stack");
    assert!(assembly.contains("golang_abi0"), "{assembly}");
    // Go 1.17's pclntab marks no function as assembly, so no function's ABI is stated.
    let unstated = rendered(adds().in_go(Some((1, 17)), None)).expect_err("no ABI is stated");
    assert!(unstated.contains("states no function's ABI"), "{unstated}");
}

/// Go's prologue, a body ending in `call runtime.throw`, and the growth block after that call:
/// `lea r12, [rsp-0x20]; cmp r12, [r14+0x10]; jbe grow; sub rsp, 0x28; call throw;
/// grow: call morestack_noctxt; jmp entry`.
const THROWS: &[u8] = &[
    0x4c, 0x8d, 0x64, 0x24, 0xe0, // 0x00 lea r12, [rsp - 0x20]
    0x4d, 0x3b, 0x66, 0x10, // 0x05 cmp r12, [r14 + 0x10]
    0x76, 0x09, // 0x09 jbe 0x14
    0x48, 0x83, 0xec, 0x28, // 0x0b sub rsp, 0x28
    0xe8, 0x2c, 0x00, 0x00, 0x00, // 0x0f call 0x40
    0xe8, 0x17, 0x00, 0x00, 0x00, // 0x14 call 0x30
    0xe9, 0xe2, 0xff, 0xff, 0xff, // 0x19 jmp 0x00
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, // 0x1e
    0xc3, // 0x30 runtime.morestack_noctxt
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xc3, // 0x40 runtime.throw
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

/// Go's compiler ends a block after `runtime.throw`, so under the runtime's contract the call
/// never returns: the check is decided and the premise is stated where the body ends and where
/// `afi` says it never returns. As C, `throw` returns, so nothing says either never returns.
#[test]
fn a_go_runtime_panic_ends_its_caller_under_the_runtime_s_contract() {
    let throws = || {
        Literal::of_code(
            THROWS,
            &[
                ("main.f", BASE, 0x1e),
                ("runtime.morestack_noctxt", BASE + 0x30, 1),
                ("runtime.throw", BASE + 0x40, 1),
            ],
        )
    };
    let go = rendered(throws().in_go(Some((1, 21)), Some(&[]))).expect("Go renders");
    assert!(!go.contains("morestack"), "{go}");
    assert!(
        go.contains("1 call never returns (assuming go-runtime)"),
        "{go}"
    );
    assert!(
        go.contains("compiler-inserted (assuming go-runtime)"),
        "{go}"
    );
    let mut program = OpenProgram::of(throws().in_go(Some((1, 21)), Some(&[])).running_on(GLIBC));
    // `runtime.throw` is the model's word; `main.f` composes it (D380).
    let go = std::collections::BTreeSet::from([r2engine::discovery::Premise::GoRuntime]);
    for (entry, proof) in [
        (BASE, r2engine::discovery::NeverProof::Composed),
        (BASE + 0x40, r2engine::discovery::NeverProof::Declared),
    ] {
        let info = program.function_info(entry).expect("described");
        let never = info.noreturn.expect("never returns");
        assert_eq!(
            (never.proof(), never.proves()),
            (proof, Some(&go)),
            "{entry:#x}"
        );
    }
    let c = rendered(throws()).expect("C renders");
    assert!(!c.contains("never return"), "{c}");
    // As C, `main.f` loops back to its entry and no walk reaches a return: a bound, never a proof (D380).
    let mut c = OpenProgram::of(throws().running_on(GLIBC));
    let noreturn =
        |c: &mut OpenProgram<Literal>, entry| c.function_info(entry).expect("described").noreturn;
    assert_eq!(
        noreturn(&mut c, BASE),
        Some(r2engine::discovery::Never::unreached())
    );
    assert_eq!(noreturn(&mut c, BASE + 0x40), None);
}

/// A refused convention leaves what the walk shows: `afi`'s blocks stand, and the parameters,
/// locals, convention and calls it would decide are unknown, not empty (ROADMAP D29).
#[test]
fn a_refused_convention_keeps_the_walks_facts() {
    let adds = Literal::of_code(ADDS, &[("main.adds", BASE, 5)]).in_go(Some((1, 14)), None);
    let mut program = OpenProgram::of(adds.running_on(GLIBC));
    let info = program.function_info(BASE).expect("a refusal is a record");
    let refused = info
        .refused
        .as_ref()
        .expect("ABI0 results are on the stack");
    assert_eq!(refused.kind(), "convention", "{refused}");
    assert_eq!((info.blocks.len(), info.instructions()), (1, 2));
    assert_eq!((info.min_addr(), info.max_addr()), (BASE, BASE + 5));
    assert!(info.convention.is_none() && info.arguments.is_empty() && info.locals.is_empty());
    assert!(info.returns.is_none() && info.calls.is_empty());
}

/// C `keeps`: `push rbx; mov ebx, 7; call rsi; mov eax, ebx; pop rbx; ret`.
const KEEPS_RBX: &[u8] = &[
    0x53, // 0x00 push rbx
    0xbb, 0x07, 0x00, 0x00, 0x00, // 0x01 mov ebx, 7
    0xff, 0xd6, // 0x06 call rsi
    0x89, 0xd8, // 0x08 mov eax, ebx
    0x5b, // 0x0a pop rbx
    0xc3, // 0x0b ret
];

/// A call through a value from C in a Go program may enter Go code, which keeps no rbx: the
/// unstated callee's model joins Go's, so rbx past the call is no 7 (D385, default-deny).
#[test]
fn a_c_call_through_a_value_in_a_go_program_keeps_no_rbx() {
    let keeps = || Literal::of_code(KEEPS_RBX, &[("keeps", BASE, 0x0c)]);
    let c = rendered(keeps()).expect("C renders");
    assert!(c.contains("_u32(7);"), "{c}");
    let c_range = BASE..BASE + 0x0c;
    let in_go = keeps()
        .in_go(Some((1, 18)), Some(&[]))
        .with_language_at(c_range, r2engine::program::SourceLanguage::C);
    let go = rendered(in_go).expect("a C function in a Go program renders");
    assert!(!go.contains("_u32(7);"), "{go}");
}

/// `runtime.morestack_noctxt` stated as C code is no Go routine: only a Go callee under the
/// runtime's premise re-enters its caller (D486), so the stack check stays a branch.
#[test]
fn a_c_program_naming_runtime_morestack_states_no_reentry() {
    let throws = || {
        Literal::of_code(
            THROWS,
            &[
                ("main.f", BASE, 0x1e),
                ("runtime.morestack_noctxt", BASE + 0x30, 1),
                ("runtime.throw", BASE + 0x40, 1),
            ],
        )
    };
    let go = rendered(throws().in_go(Some((1, 21)), Some(&[]))).expect("Go renders");
    assert!(
        go.contains("compiler-inserted (assuming go-runtime)"),
        "{go}"
    );
    let growth = BASE + 0x30..BASE + 0x31;
    let named = throws()
        .in_go(Some((1, 21)), Some(&[]))
        .with_language_at(growth, r2engine::program::SourceLanguage::C);
    let c = rendered(named).expect("renders");
    assert!(c.contains("morestack"), "{c}");
    assert!(!c.contains("compiler-inserted"), "{c}");
}
