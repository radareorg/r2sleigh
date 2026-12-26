//! One `CallBoundary` per callee and world decides its result (doc/adr-call-boundary.md, D166).

use crate::common;

use common::{BASE, Literal};
use r2engine::program::OpenProgram;

/// `f`: `mov eax, 7; ret`; `caller`: `call f; mov [rsi], eax; ret`, which reads EAX as left.
const READ: &[u8] = &[
    0xb8, 0x07, 0x00, 0x00, 0x00, // 1000 mov eax, 7
    0xc3, // 1005 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1006 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x89, 0x06, // 1015 mov [rsi], eax
    0xc3, // 1017 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1018 padding
];

/// A read makes a written result a value at `Solved` on the ub-free premise alone (R1, D721), stated
/// on the proof line and in the response, apart from "no call reads"; a cold `pdd` is the same (D573).
#[test]
fn a_closed_world_read_states_its_premise_and_a_cold_render_is_the_same() {
    let program = || Literal::of_code(READ, &[("f", BASE, 0x06), ("caller", BASE + 0x10, 0x08)]);
    let cold = OpenProgram::of(program())
        .rendered(BASE)
        .expect("it renders");
    let premises = &cold.response.premises.clone();
    assert!(
        premises.contains(&r2source::Premise::UbFreeSource),
        "{premises:?}"
    );
    assert!(
        !premises.contains(&r2source::Premise::ClosedWorld),
        "{premises:?}"
    );
    let cold = cold.response.output.into_text();
    let mut open = OpenProgram::of(program());
    open.analyse_program().expect("it surveys");
    let analysed = open.rendered(BASE).expect("it renders");
    assert_eq!(&analysed.response.premises, premises);
    let text = analysed.response.output.into_text();
    assert!(text.starts_with("r2sleigh_word_u32 f("), "{text}");
    // The premise is its own clause, never a column of the obligation list (D234).
    assert!(
        text.contains("; a call reads the result (assuming ub-free)"),
        "{text}"
    );
    assert!(!text.contains("refused, a call"), "{text}");
    assert!(!text.contains("no call reads the result"), "{text}");
    assert_eq!(cold, text);
}

/// AArch64 `keep` (`mov x2, #0x2000; str x1, [x2]; ret`) hands back x0; `caller` is `bl keep;
/// str x0, [x3]; ret`. `void f(long x, long y){sink=y;}` has `keep`'s bytes: never `void` (D208).
const KEEP: &[u8] = &[
    0x02, 0x00, 0x84, 0xd2, // 1000 mov x2, #0x2000
    0x41, 0x00, 0x00, 0xf9, // 1004 str x1, [x2]
    0xc0, 0x03, 0x5f, 0xd6, // 1008 ret
    0x1f, 0x20, 0x03, 0xd5, // 100c nop
    0xfc, 0xff, 0xff, 0x97, // 1010 bl 0x1000
    0x60, 0x00, 0x00, 0xf9, // 1014 str x0, [x3]
    0xc0, 0x03, 0x5f, 0xd6, // 1018 ret
    0x1f, 0x20, 0x03, 0xd5, // 101c nop
];

#[test]
fn an_aarch64_keep_is_never_void() {
    let program = || {
        Literal::of_code(KEEP, &[("keep", BASE, 0x0c), ("caller", BASE + 0x10, 0x0c)]).in_aarch64()
    };
    let cold = OpenProgram::of(program())
        .rendered(BASE)
        .expect("it renders");
    let text = cold.response.output.into_text();
    assert!(!text.starts_with("void keep("), "{text}");
    assert!(text.contains("EntryInput"), "{text}");
    // The return the text shows as a residual is counted, never "0 carried" alone (D233).
    assert!(text.contains("return r2sleigh_residual_u64(1);"), "{text}");
    assert!(
        text.contains("0 unproven-return carried, 1 unproven-return residual"),
        "{text}"
    );
    let mut open = OpenProgram::of(program());
    open.analyse_program().expect("it surveys");
    let text = open
        .rendered(BASE)
        .expect("it renders")
        .response
        .output
        .into_text();
    assert!(!text.starts_with("void keep("), "{text}");
}

/// `f`: `mov eax, 7; ret`; `caller`: `call f; xor eax, eax; xor edx, edx; xorps xmm0, xmm0;
/// xorps xmm1, xmm1; ret`, which writes every lane `f` may hold before reading any.
const UNREAD: &[u8] = &[
    0xb8, 0x07, 0x00, 0x00, 0x00, // 1000 mov eax, 7
    0xc3, // 1005 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1006 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x31, 0xc0, // 1015 xor eax, eax
    0x31, 0xd2, // 1017 xor edx, edx
    0x0f, 0x57, 0xc0, // 1019 xorps xmm0, xmm0
    0x0f, 0x57, 0xc9, // 101c xorps xmm1, xmm1
    0xc3, // 101f ret
];

/// Every call leaves every lane `f` may hold dead: the written result is unread, never void (D202).
#[test]
fn a_written_result_no_call_reads_is_unread_never_void() {
    let program = Literal::of_code(UNREAD, &[("f", BASE, 0x06), ("caller", BASE + 0x10, 0x10)]);
    let mut open = OpenProgram::of(program);
    open.analyse_program().expect("it surveys");
    let text = open
        .rendered(BASE)
        .expect("it renders")
        .response
        .output
        .into_text();
    assert!(text.starts_with("r2sleigh_result_u32 f("), "{text}");
    assert!(text.contains("unproven (Unread)"), "{text}");
    assert!(
        text.contains("no call reads the result (assuming closed-world)"),
        "{text}"
    );
}

/// `f`: `mov eax, 7; ret`; `g`: `call f; mov al, 0; ret`; `caller`: `call g; mov [rsi], al; ret`.
const LOW_BYTE_OVERWRITTEN: &[u8] = &[
    0xb8, 0x07, 0x00, 0x00, 0x00, // 1000 mov eax, 7
    0xc3, // 1005 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1006 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0xb0, 0x00, // 1015 mov al, 0
    0xc3, // 1017 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1018 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1020 call 0x1010
    0x88, 0x06, // 1025 mov [rsi], al
    0xc3, // 1027 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1028 padding
];

/// `g` returns `f`'s bytes 1 to 7 and its own AL, the one byte `caller` reads: no byte of `f`'s
/// reaches a read, so forwarding proves no read of `f`'s result.
#[test]
fn a_forwarded_read_of_bytes_the_forwarder_wrote_is_no_read_of_the_callee() {
    let functions = [
        ("f", BASE, 0x06),
        ("g", BASE + 0x10, 0x08),
        ("caller", BASE + 0x20, 0x08),
    ];
    let mut open = OpenProgram::of(Literal::of_code(LOW_BYTE_OVERWRITTEN, &functions));
    open.analyse_program().expect("it surveys");
    let text = (open.rendered(BASE).expect("it renders").response.output).into_text();
    assert!(text.starts_with("r2sleigh_result_u32 f("), "{text}");
    assert!(!text.contains("a call reads the result"), "{text}");
}

/// `a`: `test edi, edi; je 1f; call b; ret; 1: mov eax, 1; ret`; `b` the same over `esi`, calling
/// `a`; `c`: `call b; ret`; `d`: `call c; mov [rsi], eax; ret`. `a` and `b` forward into each other.
const FORWARDING_CYCLE: &[u8] = &[
    0x85, 0xff, // 1000 test edi, edi
    0x74, 0x06, // 1002 je 0x100a
    0xe8, 0x07, 0x00, 0x00, 0x00, // 1004 call 0x1010
    0xc3, // 1009 ret
    0xb8, 0x01, 0x00, 0x00, 0x00, // 100a mov eax, 1
    0xc3, // 100f ret
    0x85, 0xf6, // 1010 test esi, esi
    0x74, 0x06, // 1012 je 0x101a
    0xe8, 0xe7, 0xff, 0xff, 0xff, // 1014 call 0x1000
    0xc3, // 1019 ret
    0xb8, 0x01, 0x00, 0x00, 0x00, // 101a mov eax, 1
    0xc3, // 101f ret
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1020 call 0x1010
    0xc3, // 1025 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1026 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1030 call 0x1020
    0x89, 0x06, // 1035 mov [rsi], eax
    0xc3, // 1037 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1038 padding
];

/// What the closed world decides of `a`'s and `b`'s results once `order` is prepared after `aa`.
fn closed_after(order: &[u64]) -> Vec<Option<r2source::SourceClosedResult>> {
    let functions = [
        ("a", BASE, 0x10),
        ("b", BASE + 0x10, 0x10),
        ("c", BASE + 0x20, 0x06),
        ("d", BASE + 0x30, 0x08),
    ];
    let mut open = OpenProgram::of(Literal::of_code(FORWARDING_CYCLE, &functions));
    open.analyse_program().expect("it surveys");
    for &entry in order {
        open.prepared(entry).expect("it prepares");
    }
    [BASE, BASE + 0x10]
        .iter()
        .map(|&entry| {
            let prepared = open.prepared(entry).expect("it prepares");
            let shared = prepared.artifact().shared_artifact();
            let interface = shared.machine_context().function_interface();
            interface.and_then(r2source::SourceFunctionInterface::closed_result)
        })
        .collect()
}

/// A forwarding cycle's answer is the same whichever of its functions is asked first (AGENTS 7).
#[test]
fn a_forwarding_cycle_decides_the_same_whichever_function_is_asked_first() {
    let a_first = closed_after(&[BASE]);
    let b_first = closed_after(&[BASE + 0x10]);
    assert_eq!(a_first, b_first);
    assert!(
        a_first
            .iter()
            .all(|decided| matches!(decided, Some(r2source::SourceClosedResult::Read(_)))),
        "{a_first:?}"
    );
}

/// `UNREAD`, then `mov eax, 1; ret` at 0x1020, which no function holds.
const UNREAD_BESIDE_CODE: &[u8] = &[
    0xb8, 0x07, 0x00, 0x00, 0x00, // 1000 mov eax, 7
    0xc3, // 1005 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1006 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x31, 0xc0, // 1015 xor eax, eax
    0x31, 0xd2, // 1017 xor edx, edx
    0x0f, 0x57, 0xc0, // 1019 xorps xmm0, xmm0
    0x0f, 0x57, 0xc9, // 101c xorps xmm1, xmm1
    0xc3, // 101f ret
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1020 mov eax, 1
    0xc3, // 1025 ret
];

/// Code no body holds may call `f`, so the calls read are not every way in: the closed world refuses
/// before it builds the reference index, and the result stays unproven with no premise.
#[test]
fn code_no_body_holds_refuses_the_closed_world_before_the_reference_index() {
    let program = Literal::of_code(
        UNREAD_BESIDE_CODE,
        &[("f", BASE, 0x06), ("caller", BASE + 0x10, 0x10)],
    );
    let mut open = OpenProgram::of(program);
    open.analyse_program().expect("it surveys");
    let rendering = open.rendered(BASE).expect("it renders");
    let text = rendering.response.output.into_text();
    assert!(text.starts_with("r2sleigh_result_u32 f("), "{text}");
    assert!(!text.contains("no call reads the result"), "{text}");
    assert!(
        !rendering
            .response
            .premises
            .contains(&r2source::Premise::ClosedWorld)
    );
    assert_eq!(open.analysis_stats().references.computed, 0);
}

/// `f`: `pxor xmm0, xmm0; mov eax, 7; ret`; `g`: `call f; ret`; `caller_a`: `call g; movss [rsi],
/// xmm0; ret`; `caller_b`: `call g; movsd [rsi], xmm0; ret`.
const FORWARDED_AT_TWO_WIDTHS: &[u8] = &[
    0x66, 0x0f, 0xef, 0xc0, // 1000 pxor xmm0, xmm0
    0xb8, 0x07, 0x00, 0x00, 0x00, // 1004 mov eax, 7
    0xc3, // 1009 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 100a padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0xc3, // 1015 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1016 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1020 call 0x1010
    0xf3, 0x0f, 0x11, 0x06, // 1025 movss [rsi], xmm0
    0xc3, // 1029 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 102a padding
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1030 call 0x1010
    0xf2, 0x0f, 0x11, 0x06, // 1035 movsd [rsi], xmm0
    0xc3, // 1039 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 103a padding
];

/// `g`'s callers read XMM0 as a `float` and as a `double`: forwarded through `g`, the reads still
/// disagree, so `f` proves no width, where their joined bytes would make it a `double`.
#[test]
fn forwarded_float_reads_at_two_widths_prove_no_result() {
    let functions = [
        ("f", BASE, 0x0a),
        ("g", BASE + 0x10, 0x06),
        ("caller_a", BASE + 0x20, 0x0a),
        ("caller_b", BASE + 0x30, 0x0a),
    ];
    let mut open = OpenProgram::of(Literal::of_code(FORWARDED_AT_TWO_WIDTHS, &functions));
    open.analyse_program().expect("it surveys");
    let text = (open.rendered(BASE).expect("it renders").response.output).into_text();
    assert!(!text.starts_with("double f("), "{text}");
    assert!(!text.starts_with("float f("), "{text}");
}

/// `k` functions in a ring, each `test edi, edi; je 1f; call next; ret; 1: mov eax, 1; ret`, then
/// `c`: `call f0; ret` and `d`: `call c; mov [rsi], eax; ret`.
fn forwarding_ring(k: u64) -> Literal {
    let mut code = Vec::new();
    for at in 0..k {
        let next = BASE + 0x10 * ((at + 1) % k);
        let rel = (next.wrapping_sub(BASE + 0x10 * at + 9) as u32).to_le_bytes();
        code.extend([0x85, 0xff, 0x74, 0x06, 0xe8]);
        code.extend(rel);
        code.extend([0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
    }
    let c = BASE + 0x10 * k;
    code.extend([0xe8]);
    code.extend((BASE.wrapping_sub(c + 5) as u32).to_le_bytes());
    code.extend([0xc3; 11]);
    code.extend([0xe8]);
    code.extend((c.wrapping_sub(c + 0x10 + 5) as u32).to_le_bytes());
    code.extend([0x89, 0x06, 0xc3]);
    code.extend([0xcc; 24]);
    let names = (0..k).map(|at| format!("f{at}")).collect::<Vec<_>>();
    let mut functions = (names.iter().enumerate())
        .map(|(at, name)| (name.as_str(), BASE + 0x10 * at as u64, 0x10))
        .collect::<Vec<_>>();
    functions.extend([("c", c, 6), ("d", c + 0x10, 8)]);
    Literal::of_code(Box::leak(code.into_boxed_slice()), &functions)
}

/// The forwarder-graph nodes and the boundaries one request computes over a forwarding ring of `k`.
fn ring_work(k: u64) -> (u64, u64) {
    let mut open = OpenProgram::of(forwarding_ring(k));
    open.analyse_program().expect("it surveys");
    let before = open.analysis_stats();
    open.prepared(BASE).expect("it prepares");
    let after = open.analysis_stats();
    (
        after.direct_sites.computed - before.direct_sites.computed,
        after.call_boundaries.computed - before.call_boundaries.computed,
    )
}

/// A forwarding ring is one component solved once: each function's calls are joined once, where
/// asking per lane computed 3,282 boundaries for a ring of 8.
#[test]
fn a_forwarding_ring_is_solved_once_per_caller() {
    for k in [2, 8] {
        let (nodes, boundaries) = ring_work(k);
        assert!(nodes <= k + 2, "ring {k}: {nodes} joins");
        assert!(
            boundaries <= 2 * (k + 2),
            "ring {k}: {boundaries} boundaries"
        );
    }
}

/// `h`: `mov eax, 7; ret`; `g`: `call h; ret`; `caller`: `call g; movsd [rsi], xmm0; ret`. No
/// body writes XMM0, so the read is the caller's own bytes.
const UNWRITTEN_FLOAT_READ: &[u8] = &[
    0xb8, 0x07, 0x00, 0x00, 0x00, // 1000 mov eax, 7
    0xc3, // 1005 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1006 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0xc3, // 1015 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1016 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1020 call 0x1010
    0xf2, 0x0f, 0x11, 0x06, // 1025 movsd [rsi], xmm0
    0xc3, // 1029 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 102a padding
];

/// A read of a lane no body writes proves no result: neither `h` nor `g` is a `double` (default-deny).
#[test]
fn a_read_of_a_lane_no_body_writes_decides_no_result() {
    let functions = [
        ("h", BASE, 0x06),
        ("g", BASE + 0x10, 0x06),
        ("caller", BASE + 0x20, 0x0a),
    ];
    let mut open = OpenProgram::of(Literal::of_code(UNWRITTEN_FLOAT_READ, &functions));
    open.analyse_program().expect("it surveys");
    for at in [BASE, BASE + 0x10] {
        let text = (open.rendered(at).expect("it renders").response.output).into_text();
        assert!(!text.contains("double "), "{text}");
    }
}

/// `f`: `lea rax, [rdi + 1]; cvtsi2sd xmm0, rdi; ret`; `g`: `sub rsp, 0x28; call f; add rsp,
/// 0x28; ret`; `caller`: `call g; movsd [rsi], xmm0; ret`.
const FORWARDED_FLOAT: &[u8] = &[
    0x48, 0x8d, 0x47, 0x01, // 1000 lea rax, [rdi + 1]
    0xf2, 0x48, 0x0f, 0x2a, 0xc7, // 1004 cvtsi2sd xmm0, rdi
    0xc3, // 1009 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 100a padding
    0x48, 0x83, 0xec, 0x28, // 1010 sub rsp, 0x28
    0xe8, 0xe7, 0xff, 0xff, 0xff, // 1014 call 0x1000
    0x48, 0x83, 0xc4, 0x28, // 1019 add rsp, 0x28
    0xc3, // 101d ret
    0x90, 0x90, // 101e padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1020 call 0x1010
    0xf2, 0x0f, 0x11, 0x06, // 1025 movsd [rsi], xmm0
    0xc3, // 1029 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 102a padding
];

/// `g` hands back the `double` `f` states in XMM0, which `caller` reads: never `void`, though the
/// call leaves RAX outside `f`'s result (the f3 struct forwarders, gcc -O1).
#[test]
fn a_forwarder_of_a_stated_float_result_its_caller_reads_is_never_void() {
    let functions = [
        ("f", BASE, 0x0a),
        ("g", BASE + 0x10, 0x0e),
        ("caller", BASE + 0x20, 0x0a),
    ];
    let mut open = OpenProgram::of(Literal::of_code(FORWARDED_FLOAT, &functions));
    open.analyse_program().expect("it surveys");
    let mut header = |at| (open.rendered(at).expect("it renders").response.output).into_text();
    let text = header(BASE);
    assert!(text.starts_with("double f("), "{text}");
    let text = header(BASE + 0x10);
    assert!(text.starts_with("double g("), "{text}");
}

/// `f` is `ret`: RAX defines nothing and XMM0 holds its entry byte; `hlt` and a multi-byte `nop` pad
/// it. `caller` is `call f; mov [rsi], eax; mov [rdi], rdx; xorps xmm0, xmm0; xorps xmm1, xmm1; ret`.
const HANDED_BACK: &[u8] = &[
    0xc3, // 1000 ret
    0xf4, // 1001 hlt
    0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00, // 1002 nop word [rax + rax]
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1008 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x89, 0x06, // 1015 mov [rsi], eax
    0x48, 0x89, 0x17, // 1017 mov [rdi], rdx
    0x0f, 0x57, 0xc0, // 101a xorps xmm0, xmm0
    0x0f, 0x57, 0xc9, // 101d xorps xmm1, xmm1
    0xc3, // 1020 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1021 padding
];

/// `caller` reads XMM0 as `f` handed it back: `call f; movsd [rsi], xmm0; xorps xmm1, xmm1; ret`.
const FLOAT_READ: &[u8] = &[
    0xc3, // 1000 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xe8,
    0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0xf2, 0x0f, 0x11, 0x06, // 1015 movsd [rsi], xmm0
    0x0f, 0x57, 0xc9, // 1019 xorps xmm1, xmm1
    0xc3, // 101c ret
    0x90, 0x90, 0x90,
];

/// `f` is `ret` and nothing calls it: `caller` is `xor eax, eax; ret`.
const UNCALLED: &[u8] = &[
    0xc3, // 1000 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x31,
    0xc0, // 1010 xor eax, eax
    0xc3, // 1012 ret
    0x90,
];

fn analysed(program: Literal) -> String {
    let mut open = OpenProgram::of(program);
    open.analyse_program().expect("it surveys");
    let rendered = open.rendered(BASE).expect("it renders");
    rendered.response.output.into_text()
}

/// D213: an entry-input lane every call leaves dead is void, with the premise; a read of RAX or
/// RDX, which the body defines nothing in, reads the caller's own bytes. Cold, the same (D573).
#[test]
fn an_entry_input_lane_every_call_leaves_dead_is_void_under_the_closed_world() {
    let program = || {
        Literal::of_code(
            HANDED_BACK,
            &[("f", BASE, 0x01), ("caller", BASE + 0x10, 0x11)],
        )
    };
    let cold = OpenProgram::of(program())
        .rendered(BASE)
        .expect("it renders");
    let cold = cold.response.output.into_text();
    let text = analysed(program());
    assert!(text.starts_with("void f("), "{text}");
    assert!(text.contains("(assuming closed-world)"), "{text}");
    assert_eq!(cold, text);
}

/// A call that reads the XMM0 bytes `f` hands back keeps the result unproven.
#[test]
fn an_entry_input_lane_a_call_reads_is_never_void() {
    let program = Literal::of_code(
        FLOAT_READ,
        &[("f", BASE, 0x01), ("caller", BASE + 0x10, 0x0d)],
    );
    let text = analysed(program);
    assert!(!text.starts_with("void f("), "{text}");
}

/// `caller` stores ST0 after `call f`: the x87 stack is empty on entry (SysV 3.2.1), so `f` holds no
/// result there and the read is no evidence: `f` is void under `aa`.
const X87_READ: &[u8] = &[
    0xc3, // 1000 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xe8,
    0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0xdd, 0x1e, // 1015 fstp qword [rsi]
    0x0f, 0x57, 0xc0, // 1017 xorps xmm0, xmm0
    0x0f, 0x57, 0xc9, // 101a xorps xmm1, xmm1
    0xc3, // 101d ret
    0x90, 0x90,
];

/// `mid` is `call f; ret`, handing back what `f` left; `top` is `call mid; xorps xmm0, xmm0; xorps
/// xmm1, xmm1; ret`. The lanes `f` hands back die in `top`'s call: void, through `mid`.
const FORWARDED: &[u8] = &[
    0xc3, // 1000 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xe8,
    0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0xc3, // 1015 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1016 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1020 call 0x1010
    0x0f, 0x57, 0xc0, // 1025 xorps xmm0, xmm0
    0x0f, 0x57, 0xc9, // 1028 xorps xmm1, xmm1
    0xc3, // 102b ret
    0x90, 0x90, 0x90, 0x90,
];

/// `f` is `pxor xmm0, xmm0; ret`: a written float lane, which every call leaves dead.
const WRITTEN_FLOAT: &[u8] = &[
    0x66, 0x0f, 0xef, 0xc0, // 1000 pxor xmm0, xmm0
    0xc3, // 1004 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xe8, 0xeb, 0xff, 0xff,
    0xff, // 1010 call 0x1000
    0x0f, 0x57, 0xc0, // 1015 xorps xmm0, xmm0
    0x0f, 0x57, 0xc9, // 1018 xorps xmm1, xmm1
    0xc3, // 101b ret
    0x90, 0x90, 0x90, 0x90,
];

#[test]
fn an_x87_read_after_the_call_is_no_evidence_against_void() {
    let program = Literal::of_code(
        X87_READ,
        &[("f", BASE, 0x01), ("caller", BASE + 0x10, 0x0e)],
    );
    let text = analysed(program);
    assert!(text.starts_with("void f("), "{text}");
}

#[test]
fn an_entry_input_lane_a_caller_returns_into_a_dead_call_is_void() {
    let functions = [
        ("f", BASE, 0x01),
        ("mid", BASE + 0x10, 0x06),
        ("top", BASE + 0x20, 0x0c),
    ];
    let text = analysed(Literal::of_code(FORWARDED, &functions));
    assert!(text.starts_with("void f("), "{text}");
}

/// A written lane no call reads is unread, never void (D202), where the integer register holds nothing.
#[test]
fn a_written_float_no_call_reads_is_unread_never_void() {
    let program = Literal::of_code(
        WRITTEN_FLOAT,
        &[("f", BASE, 0x05), ("caller", BASE + 0x10, 0x0c)],
    );
    let text = analysed(program);
    assert!(!text.starts_with("void f("), "{text}");
    assert!(text.contains("unproven (Unread)"), "{text}");
}

/// A stored pointer to `f` is a way in no call shows: never void.
#[test]
fn an_entry_input_lane_a_pointer_enters_is_never_void() {
    let mut program = Literal::of_code(
        UNCALLED,
        &[("f", BASE, 0x01), ("caller", BASE + 0x10, 0x03)],
    );
    program.write(BASE + 0x08, &0x1000u64.to_le_bytes());
    let text = analysed(program);
    assert!(!text.starts_with("void f("), "{text}");
}

/// A function nothing calls keeps its open result: no call executes it, so no fact decides it
/// (doc/adr-result-side.md, section 3, the one-call minimum).
#[test]
fn an_entry_input_lane_nothing_calls_keeps_its_open_result() {
    let program = Literal::of_code(
        UNCALLED,
        &[("f", BASE, 0x01), ("caller", BASE + 0x10, 0x03)],
    );
    let text = analysed(program);
    assert!(!text.starts_with("void f("), "{text}");
    assert!(text.contains("EntryInput"), "{text}");
    assert!(!text.contains("closed-world"), "{text}");
}

/// `HANDED_BACK`'s `f` and `caller`, then `other` at 0x1028 (`ret`, room for an 8-byte instruction),
/// and 16 bytes at 0x1030 the tests map as data for a stored word.
const WAYS_IN: &[u8] = &[
    0xc3, // 1000 ret
    0xf4, // 1001 hlt
    0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00, // 1002 nop word [rax + rax]
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1008 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x89, 0x06, // 1015 mov [rsi], eax
    0x48, 0x89, 0x17, // 1017 mov [rdi], rdx
    0x0f, 0x57, 0xc0, // 101a xorps xmm0, xmm0
    0x0f, 0x57, 0xc9, // 101d xorps xmm1, xmm1
    0xc3, // 1020 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1021 padding
    0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1028 other: ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1030 data
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1038 data
];

/// `WAYS_IN` with its code ending at 0x1030 and the data after it.
fn ways_in() -> Literal {
    let functions = [
        ("f", BASE, 0x08),
        ("caller", BASE + 0x10, 0x11),
        ("other", BASE + 0x28, 0x08),
    ];
    Literal::of_code(WAYS_IN, &functions).with_data_after(BASE + 0x30)
}

/// A word the loader writes at 0x1030.
fn loader_word(kind: r2engine::program::WriteKind) -> r2engine::program::LoaderWrite {
    r2engine::program::LoaderWrite {
        place: BASE + 0x30,
        width: 8,
        kind,
        encoding: r2abi::statement::Encoding::Word,
    }
}

/// Every way into `f` the closed world reads (doc/adr-result-side.md, "The closed world"), each alone.
fn each_way_in() -> Vec<(&'static str, Literal)> {
    use r2engine::program::WriteKind;
    let exported = ways_in().declaring(r2abi::statement::Symbol {
        name: "f".into(),
        vaddr: BASE,
        size: 0x08,
        kind: r2abi::statement::SymbolKind::Function,
        defined: true,
        origin: r2abi::statement::SymbolOrigin {
            table: None,
            dynamic: Some(1),
            directory: None,
            minidebug: None,
        },
        ..r2abi::statement::Symbol::default()
    });
    let entered = ways_in().entering(BASE, r2abi::statement::EntryKind::Init);
    let mut named = ways_in();
    // 1028 lea rdi, [rip - 0x2f] (0x1000); 102f ret
    named.write(
        BASE + 0x28,
        &[0x48, 0x8d, 0x3d, 0xd1, 0xff, 0xff, 0xff, 0xc3],
    );
    let mut word = ways_in();
    word.write(BASE + 0x30, &0x1000u64.to_le_bytes());
    let mut half = ways_in();
    // Four bytes name `f`; no eight-byte window holds it.
    half.write(
        BASE + 0x30,
        &[0x00, 0x10, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff],
    );
    let mut thumb = ways_in();
    thumb.write(BASE + 0x30, &0x1001u64.to_le_bytes());
    let relative = ways_in().loader_written(loader_word(WriteKind::Relative(BASE)));
    let resolver = ways_in().loader_written(loader_word(WriteKind::Resolver(BASE)));
    let unknown = ways_in().loader_written(loader_word(WriteKind::Unknown));
    let mut unaccounted = ways_in();
    // 1021 mov eax, 1; 1026 ret: code in no function, which may call or name anything.
    unaccounted.write(BASE + 0x21, &[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
    let foreign = ways_in().in_language(r2engine::program::SourceLanguage::ObjectiveC);
    // 1012 lost, inside `caller`'s call: `ff ff` decodes to nothing, so no walk reads its body.
    let unwalked = ways_in().stating("lost", BASE + 0x12);
    vec![
        ("exported", exported),
        ("an entry no symbol states", entered),
        ("named by an instruction", named),
        ("an 8-byte stored word", word),
        ("a 4-byte stored word", half),
        ("a stored word with the Thumb bit", thumb),
        ("a relative loader write", relative),
        ("a resolver loader write", resolver),
        ("an unknown loader write", unknown),
        ("code no body holds", unaccounted),
        ("a language whose tables hold offsets", foreign),
        ("a body no walk reads", unwalked),
    ]
}

/// A word inside the loader's own tables that equals `f`'s entry names no way in; one the
/// program's data holds still does, a window partly outside the tables included (D740).
#[test]
fn a_word_only_the_loader_reads_is_no_way_in() {
    let stored = |tables: Option<std::ops::Range<u64>>| {
        let mut program = match tables {
            Some(range) => ways_in().loader_tables(range),
            None => ways_in(),
        };
        program.write(BASE + 0x30, &0x1000u64.to_le_bytes());
        analysed(program)
    };
    let tabled = stored(Some(BASE + 0x30..BASE + 0x38));
    assert!(tabled.starts_with("void f("), "{tabled}");
    // The four bytes at 0x1030 are the table's; the eight are not.
    for (way, text) in [
        ("in the data", stored(None)),
        ("partly in a table", stored(Some(BASE + 0x30..BASE + 0x34))),
        ("before a table", stored(Some(BASE + 0x31..BASE + 0x40))),
    ] {
        assert!(!text.starts_with("void f("), "{way}: {text}");
    }
}

/// The program `each_way_in` varies: `f`'s lanes die at its one call, so it is void under `aa`.
#[test]
fn every_way_in_is_read_before_a_closed_world_void() {
    let text = analysed(ways_in());
    assert!(text.starts_with("void f("), "{text}");
    for (way, program) in each_way_in() {
        let text = analysed(program);
        assert!(!text.starts_with("void f("), "{way}: {text}");
        assert!(!text.contains("closed-world"), "{way}: {text}");
    }
}

/// `WAYS_IN`'s `f` and `caller`; `stop` at 0x1028 never returns, `g` at 0x1030 calls it, and the 11
/// bytes at 0x1035 are `g`'s code laid out as if the call came back (bzip2 `BZ2_bz__AssertH__fail`).
const AFTER_AN_EXIT: &[u8] = &[
    0xc3, // 1000 ret
    0xf4, // 1001 hlt
    0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00, // 1002 nop word [rax + rax]
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1008 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x89, 0x06, // 1015 mov [rsi], eax
    0x48, 0x89, 0x17, // 1017 mov [rdi], rdx
    0x0f, 0x57, 0xc0, // 101a xorps xmm0, xmm0
    0x0f, 0x57, 0xc9, // 101d xorps xmm1, xmm1
    0xc3, // 1020 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1021 padding
    0xeb, 0xfe, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1028 stop: jmp 0x1028
    0xe8, 0xf3, 0xff, 0xff, 0xff, // 1030 g: call 0x1028
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1035 after the call
];

/// `AFTER_AN_EXIT` with `code` at 0x1035.
fn after_an_exit(code: &[u8]) -> Literal {
    let functions = [
        ("f", BASE, 0x08),
        ("caller", BASE + 0x10, 0x11),
        ("stop", BASE + 0x28, 0x02),
        ("g", BASE + 0x30, 0x05),
    ];
    let mut program = Literal::of_code(AFTER_AN_EXIT, &functions);
    program.write(BASE + 0x35, code);
    program
}

/// D244: code after a call that never returns is in no body. It is held where each instruction
/// decodes, transfers only to known code and names no function; what it names is a way in.
#[test]
fn code_after_an_exit_is_held_where_everything_it_names_escapes() {
    // 1035 mov edx, eax; 1037 test edx, edx; 1039 jg 0x1030; 103b jmp 0x1030
    let quiet = [0x89, 0xc2, 0x85, 0xd2, 0x7f, 0xf5, 0xeb, 0xf3];
    let text = analysed(after_an_exit(&quiet));
    assert!(text.starts_with("void f("), "{text}");
    assert!(text.contains("closed-world"), "{text}");
    // 1035 call 0x1000; 103a jmp 0x1030
    let calls = [0xe8, 0xc6, 0xff, 0xff, 0xff, 0xeb, 0xf4];
    // 1035 lea rax, [rip - 0x3c] (0x1000); 103c jmp 0x1030
    let names = [0x48, 0x8d, 0x05, 0xc4, 0xff, 0xff, 0xff, 0xeb, 0xf2];
    // 1035 mov edx, eax; 1037 jmp rax
    let indirect = [0x89, 0xc2, 0xff, 0xe0];
    // 1035 mov edx, eax; 1037 syscall; 1039 jmp 0x1030
    let supervisor = [0x89, 0xc2, 0x0f, 0x05, 0xeb, 0xf5];
    // 1035 mov eax, 0x1002; 103a sub eax, 2; 103d jmp 0x1030: `f`'s address, in no operand.
    let computed = [0xb8, 0x02, 0x10, 0x00, 0x00, 0x83, 0xe8, 0x02, 0xeb, 0xf1];
    let refused = [
        ("a computed address", &computed[..]),
        ("a call to f", &calls[..]),
        ("f's address", &names[..]),
        ("an indirect jump", &indirect[..]),
        ("a supervisor call", &supervisor[..]),
    ];
    for (what, code) in refused {
        let text = analysed(after_an_exit(code));
        assert!(!text.starts_with("void f("), "{what}: {text}");
    }
    // The quiet code after `caller`'s `ret` follows no exit: 1021 mov edx, eax; 1023 jmp 0x1010.
    let mut after_a_return = ways_in();
    after_a_return.write(BASE + 0x21, &[0x89, 0xc2, 0xeb, 0xeb]);
    let text = analysed(after_a_return);
    assert!(!text.starts_with("void f("), "{text}");
}

/// A `CallBoundary` decides from the open read and its forwarder component alone: no decision reaches
/// a function sealed in the closed world, nor another decision (doc/adr-result-side.md, section 5).
#[test]
fn a_call_boundary_reaches_no_closed_seal() {
    let programs = [
        Literal::of_code(
            HANDED_BACK,
            &[("f", BASE, 0x01), ("caller", BASE + 0x10, 0x11)],
        ),
        Literal::of_code(
            FORWARDED,
            &[
                ("f", BASE, 0x01),
                ("mid", BASE + 0x10, 0x06),
                ("top", BASE + 0x20, 0x0c),
            ],
        ),
        Literal::of_code(
            FORWARDER_CYCLE,
            &[
                ("f", BASE, 0x01),
                ("a", BASE + 0x10, 0x18),
                ("b", BASE + 0x30, 0x13),
            ],
        ),
        forwarding_ring(4),
        ways_in(),
    ];
    for program in programs {
        let mut open = OpenProgram::of(program);
        open.analyse_program().expect("it surveys");
        for entry in [BASE, BASE + 0x10, BASE + 0x20, BASE + 0x30] {
            let _ = open.rendered(entry);
        }
        assert_eq!(open.analysis_stats().defects, 0);
    }
}

/// `f` is `ret`. `a` and `b` each return early on a zero argument, else call the other and return
/// what it left; `a` calls `f` first and kills XMM0 after, `b` kills XMM1: the question ends.
const FORWARDER_CYCLE: &[u8] = &[
    0xc3, // 1000 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x85,
    0xff, // 1010 test edi, edi
    0x74, 0x0e, // 1012 jz 0x1022
    0xe8, 0xe7, 0xff, 0xff, 0xff, // 1014 call 0x1000
    0xe8, 0x12, 0x00, 0x00, 0x00, // 1019 call 0x1030
    0x0f, 0x57, 0xc0, // 101e xorps xmm0, xmm0
    0xc3, // 1021 ret
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1022 mov eax, 1
    0xc3, // 1027 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1028 padding
    0x85, 0xff, // 1030 test edi, edi
    0x74, 0x09, // 1032 jz 0x103d
    0xe8, 0xd7, 0xff, 0xff, 0xff, // 1034 call 0x1010
    0x0f, 0x57, 0xc9, // 1039 xorps xmm1, xmm1
    0xc3, // 103c ret
    0xb8, 0x01, 0x00, 0x00, 0x00, // 103d mov eax, 1
    0xc3, // 1042 ret
    0x90, 0x90, 0x90, 0x90, 0x90,
];

#[test]
fn forwarders_that_forward_to_each_other_end() {
    let functions = [
        ("f", BASE, 0x01),
        ("a", BASE + 0x10, 0x18),
        ("b", BASE + 0x30, 0x13),
    ];
    let text = analysed(Literal::of_code(FORWARDER_CYCLE, &functions));
    assert!(!text.starts_with("void f("), "{text}");
    assert!(!text.contains("closed-world"), "{text}");
}

/// `store_through` writes 9 through its seventh argument; `caller` passes `&local` there, on the
/// stack at `[rsp]`, from `r11`, which no convention passes, and reads `local` back.
const SEVENTH: &[u8] = &[
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1000 mov rax, [rsp + 0x8]: the seventh argument
    0xc7, 0x00, 0x09, 0x00, 0x00, 0x00, // 1005 mov dword [rax], 9
    0xc3, // 100b ret
    0xcc, 0xcc, 0xcc, 0xcc, // 100c padding
    0x48, 0x83, 0xec, 0x18, // 1010 sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x10, 0x05, 0x00, 0x00, 0x00, // 1014 mov dword [rsp + 0x10], 5
    0x4c, 0x8d, 0x5c, 0x24, 0x10, // 101c lea r11, [rsp + 0x10]
    0x4c, 0x89, 0x1c, 0x24, // 1021 mov [rsp], r11
    0x31, 0xff, // 1025 xor edi, edi
    0x31, 0xf6, // 1027 xor esi, esi
    0x31, 0xd2, // 1029 xor edx, edx
    0x31, 0xc9, // 102b xor ecx, ecx
    0x45, 0x31, 0xc0, // 102d xor r8d, r8d
    0x45, 0x31, 0xc9, // 1030 xor r9d, r9d
    0xe8, 0xc8, 0xff, 0xff, 0xff, // 1033 call 0x1000
    0x8b, 0x44, 0x24, 0x10, // 1038 mov eax, [rsp + 0x10]
    0x48, 0x83, 0xc4, 0x18, // 103c add rsp, 0x18
    0xc3, // 1040 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

/// A local whose address is the seventh SysV argument stays in memory: the callee reads the
/// outgoing slot that holds it, so its store stands before the call and its read after (D217).
#[test]
fn a_local_passed_as_the_seventh_argument_stays_in_memory() {
    let functions = [("store_through", BASE, 0xc), ("caller", BASE + 0x10, 0x31)];
    let mut open = OpenProgram::of(Literal::of_code(SEVENTH, &functions));
    let caller = open
        .rendered(BASE + 0x10)
        .expect("it renders")
        .response
        .output
        .into_text();
    common::assert_local_stays_in_memory(&caller);
}

/// `f` of the AArch64 programs below: off the page `adrp` builds, which would read as its address.
const F: u64 = BASE + 0x08;

/// AArch64 words at `BASE`, `printf`'s stub at `STUB` (`ldr x16, [slot]; br x16`) and its slot.
fn aarch64_with_printf(words: &[(u64, u32)]) -> &'static [u8] {
    let mut code = vec![0u8; 0xb0];
    for (at, word) in words {
        let at = (*at - BASE) as usize;
        code[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    code[0x90..0x94].copy_from_slice(&0x5800_0050u32.to_le_bytes());
    code[0x94..0x98].copy_from_slice(&0xd61f_0200u32.to_le_bytes());
    Box::leak(code.into_boxed_slice())
}

/// `f` is `ret`: it hands back x0 and q0 to q3 as its caller left them. `caller` builds the format
/// address in `held`, calls `f`, then `printf(format, 7)` with the format moved from `held`.
fn printing(held: u32, format: &[u8]) -> String {
    printing_from(held, format, false)
}

/// [`printing`], the format's bytes mapped writable where `writable`.
fn printing_from(held: u32, format: &[u8], writable: bool) -> String {
    printing_after(held, format, (writable, false))
}

/// [`printing_from`]; `f` clears the held register before it returns where `clears`.
fn printing_after(held: u32, format: &[u8], flags: (bool, bool)) -> String {
    let mut open = printing_open(held, format, flags);
    open.analyse_program().expect("it surveys");
    let rendered = open.rendered(F).expect("it renders");
    rendered.response.output.into_text()
}

/// The program [`printing_after`] renders, opened and its format written.
fn printing_open(
    held: u32,
    format: &[u8],
    (writable, clears): (bool, bool),
) -> OpenProgram<Literal> {
    let mut words = vec![(F, 0xd65f_03c0)]; // ret
    if clears {
        words = vec![(F, 0xaa1f_03e0 | held), (F + 4, 0xd65f_03c0)]; // mov xN, xzr; ret
    }
    words.extend([
        (BASE + 0x10, 0xa9bf_7bfd),                    // stp x29, x30, [sp, #-16]!
        (BASE + 0x14, 0x9000_0000 | held),             // adrp xN, 0x1000
        (BASE + 0x18, 0x9102_8000 | held << 5 | held), // add xN, xN, #0xa0
        (BASE + 0x1c, 0x97ff_fffb),                    // bl f
        (BASE + 0x20, 0xaa00_03e0 | held << 16),       // mov x0, xN
        (BASE + 0x24, 0x5280_00e1),                    // mov w1, #7
        (BASE + 0x28, 0x9400_001a),                    // bl printf
        (BASE + 0x2c, 0xa8c1_7bfd),                    // ldp x29, x30, [sp], #16
        (BASE + 0x30, 0xd65f_03c0),                    // ret
    ]);
    let code = aarch64_with_printf(&words);
    let size = if clears { 0x08 } else { 0x04 };
    let program = Literal::of_code(code, &[("f", F, size), ("caller", BASE + 0x10, 0x24)])
        .in_aarch64()
        .with_data()
        .importing("printf");
    let program = match writable {
        true => program.writable_data_after(common::TEXT),
        false => program,
    };
    let mut open = OpenProgram::of(program);
    open.source_mut().write(common::TEXT, format);
    open
}

/// clang -O0's shape (D221, Gb): `caller` spills the format to `[sp, #16]`, calls `f`, and reloads
/// it in the next block for `printf(format, 7)`. Where `handed` the slot's address is `f`'s x1.
fn printing_spilled(format: &[u8], handed: bool) -> String {
    let code = aarch64_with_printf(&[
        (F, 0xd65f_03c0),                                              // ret
        (BASE + 0x10, 0xa9be_7bfd),                                    // stp x29, x30, [sp, #-32]!
        (BASE + 0x14, 0x9000_0008),                                    // adrp x8, 0x1000
        (BASE + 0x18, 0x9102_8108),                                    // add x8, x8, #0xa0
        (BASE + 0x1c, 0xf900_0be8),                                    // str x8, [sp, #16]
        (BASE + 0x20, if handed { 0x9100_43e1 } else { 0xd503_201f }), // add x1, sp, #16 | nop
        (BASE + 0x24, 0x97ff_fff9),                                    // bl f
        (BASE + 0x28, 0x1400_0001),                                    // b 0x102c
        (BASE + 0x2c, 0xf940_0be0),                                    // ldr x0, [sp, #16]
        (BASE + 0x30, 0x5280_00e1),                                    // mov w1, #7
        (BASE + 0x34, 0x9400_0017),                                    // bl printf
        (BASE + 0x38, 0xa8c2_7bfd),                                    // ldp x29, x30, [sp], #32
        (BASE + 0x3c, 0xd65f_03c0),                                    // ret
    ]);
    let program = Literal::of_code(code, &[("f", F, 0x04), ("caller", BASE + 0x10, 0x30)])
        .in_aarch64()
        .with_data()
        .importing("printf");
    let mut open = OpenProgram::of(program);
    open.source_mut().write(common::TEXT, format);
    open.analyse_program().expect("it surveys");
    let rendered = open.rendered(F).expect("it renders");
    rendered.response.output.into_text()
}

/// clang -O0's shape (values.c `main`, D409): `caller` spills the format at `BASE + 0xb0` to
/// `[sp, #16]`, calls `printf(format, 7)` with it, then reloads it for `printf(format, 8)`.
fn printing_twice(format: &[u8], writable: bool) -> String {
    const FORMAT: u64 = BASE + 0xb0;
    let mut code = vec![0u8; 0x100];
    let words: [(u64, u32); 14] = [
        (BASE + 0x10, 0xa9be_7bfd), // stp x29, x30, [sp, #-32]!
        (BASE + 0x14, 0x9000_0008), // adrp x8, 0x1000
        (BASE + 0x18, 0x9102_c108), // add x8, x8, #0xb0
        (BASE + 0x1c, 0xf900_0be8), // str x8, [sp, #16]
        (BASE + 0x20, 0xaa08_03e0), // mov x0, x8
        (BASE + 0x24, 0x5280_00e1), // mov w1, #7
        (BASE + 0x28, 0x9400_001a), // bl printf
        (BASE + 0x2c, 0xf940_0be0), // ldr x0, [sp, #16]
        (BASE + 0x30, 0x5280_0101), // mov w1, #8
        (BASE + 0x34, 0x9400_0017), // bl printf
        (BASE + 0x38, 0xa8c2_7bfd), // ldp x29, x30, [sp], #32
        (BASE + 0x3c, 0xd65f_03c0), // ret
        (BASE + 0x90, 0x5800_0050), // printf: ldr x16, #8
        (BASE + 0x94, 0xd61f_0200), // br x16
    ];
    for (at, word) in words {
        let at = (at - BASE) as usize;
        code[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    let code = Box::leak(code.into_boxed_slice());
    let program = Literal::of_code(code, &[("caller", BASE + 0x10, 0x30)])
        .in_aarch64()
        .with_data_after(FORMAT)
        .importing("printf");
    let program = match writable {
        true => program.writable_data_after(FORMAT),
        false => program,
    };
    let mut open = OpenProgram::of(program);
    open.source_mut().write(FORMAT, format);
    let rendered = open.rendered(BASE + 0x10).expect("it renders");
    rendered.response.output.into_text()
}

/// The spill of [`printing_reloaded`]: `adrp x8, 0x1000; add x8, x8, #0xb0; str x8, [sp, #16]`.
const SPILL: [u32; 3] = [0x9000_0008, 0x9102_c108, 0xf900_0be8];

/// values.c clang -O0 `main`'s shape (D432): `caller` runs `prologue` (four words, a spill of the
/// format at `BASE + 0xb0` to `[sp, #16]` among them), then reloads it for each printf.
fn printing_reloaded(prologue: [u32; 4]) -> String {
    const FORMAT: u64 = BASE + 0xb0;
    let mut code = vec![0u8; 0x100];
    let words: [(u64, u32); 17] = [
        (F, 0xd65f_03c0),           // f: ret
        (BASE + 0x10, 0xa9be_7bfd), // stp x29, x30, [sp, #-32]!
        (BASE + 0x14, prologue[0]),
        (BASE + 0x18, prologue[1]),
        (BASE + 0x1c, prologue[2]),
        (BASE + 0x20, prologue[3]),
        (BASE + 0x24, 0xf940_0be0), // ldr x0, [sp, #16]
        (BASE + 0x28, 0x5280_00e1), // mov w1, #7
        (BASE + 0x2c, 0x9400_0019), // bl printf
        (BASE + 0x30, 0xf940_0be0), // ldr x0, [sp, #16]
        (BASE + 0x34, 0x5280_0101), // mov w1, #8
        (BASE + 0x38, 0x9400_0016), // bl printf
        (BASE + 0x3c, 0xa8c2_7bfd), // ldp x29, x30, [sp], #32
        (BASE + 0x40, 0xd65f_03c0), // ret
        (BASE + 0x90, 0x5800_0050), // printf: ldr x16, #8
        (BASE + 0x94, 0xd61f_0200), // br x16
        (BASE + 0x98, 0x0000_0000), // the stub's slot
    ];
    for (at, word) in words {
        let at = (at - BASE) as usize;
        code[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    let code = Box::leak(code.into_boxed_slice());
    let program = Literal::of_code(code, &[("f", F, 0x04), ("caller", BASE + 0x10, 0x34)])
        .in_aarch64()
        .with_data_after(FORMAT)
        .importing("printf");
    let mut open = OpenProgram::of(program);
    open.source_mut().write(FORMAT, b"%d\n\0");
    open.analyse_program().expect("it surveys");
    let rendered = open.rendered(BASE + 0x10).expect("it renders");
    rendered.response.output.into_text()
}

/// D432: every store to the slot is the immutable format and one reaches each reload past `f`
/// and the first printf, both bounded: both calls count their tails and the slot is promoted.
#[test]
fn a_format_reloaded_from_a_clean_slot_is_its_stored_literal() {
    let text = printing_reloaded([SPILL[0], SPILL[1], SPILL[2], 0x97ff_fffa]); // bl f
    assert!(text.contains(r#"printf("%d\n", (uint64_t)7U);"#), "{text}");
    assert!(text.contains(r#"printf("%d\n", (uint64_t)8U);"#), "{text}");
    assert!(!text.contains("the format is no literal"), "{text}");
    assert!(!text.contains("frame + 16U"), "{text}");
}

/// A reloaded format's row is built at most once per reload a walk round decides and once per
/// settled format (D432): a `work-meter` build counts both, process-wide, beside the rows.
#[cfg(feature = "work-meter")]
#[test]
fn a_reloaded_format_builds_one_row_per_reload_a_round_decides() {
    let _ = printing_reloaded([SPILL[0], SPILL[1], SPILL[2], 0x97ff_fffa]); // bl f
    let meter = r2engine::query::call_reads_built().expect("a work-meter build");
    assert!(meter.reloaded > 0, "{meter:?}");
    assert!(meter.reloaded <= meter.reload_bound, "{meter:?}");
}

/// Under frame isolation (D471) an indirect call writes no unexposed slot: each reload is the
/// stored literal and the proof line names the premise; `native.rs` gates its withdrawal.
#[test]
fn a_format_reloaded_past_an_indirect_call_is_its_literal_under_frame_isolation() {
    let text = printing_reloaded([SPILL[0], SPILL[1], SPILL[2], 0xd63f_0120]); // blr x9
    assert!(!text.contains("the format is no literal"), "{text}");
    assert!(!text.contains("frame + 16U"), "{text}");
    assert!(text.contains("(assuming frame-isolation)"), "{text}");
}

/// `cbz x0` skips the spill: no store reaches the reload on that path, so the format is no
/// literal and `printf` may write `[sp, #28]`, which `caller` returns (D432's unset key at entry).
#[test]
fn a_format_spilled_on_one_path_only_bounds_no_write() {
    const FORMAT: u64 = BASE + 0xb0;
    let mut code = vec![0u8; 0x100];
    let words: [(u64, u32); 16] = [
        (BASE + 0x10, 0xa9be_7bfd), // stp x29, x30, [sp, #-32]!
        (BASE + 0x14, 0x5280_00a9), // mov w9, #5
        (BASE + 0x18, 0xb900_1fe9), // str w9, [sp, #28]
        (BASE + 0x1c, 0xb400_0080), // cbz x0, 0x102c
        (BASE + 0x20, SPILL[0]),    // adrp x8, 0x1000
        (BASE + 0x24, SPILL[1]),    // add x8, x8, #0xb0
        (BASE + 0x28, SPILL[2]),    // str x8, [sp, #16]
        (BASE + 0x2c, 0xf940_0be0), // ldr x0, [sp, #16]
        (BASE + 0x30, 0x5280_00e1), // mov w1, #7
        (BASE + 0x34, 0x9400_0017), // bl printf
        (BASE + 0x38, 0xb940_1fe0), // ldr w0, [sp, #28]
        (BASE + 0x3c, 0xa8c2_7bfd), // ldp x29, x30, [sp], #32
        (BASE + 0x40, 0xd65f_03c0), // ret
        (BASE + 0x90, 0x5800_0050), // printf: ldr x16, #8
        (BASE + 0x94, 0xd61f_0200), // br x16
        (BASE + 0x98, 0x0000_0000), // the stub's slot
    ];
    for (at, word) in words {
        let at = (at - BASE) as usize;
        code[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    let code = Box::leak(code.into_boxed_slice());
    let program = Literal::of_code(code, &[("caller", BASE + 0x10, 0x34)])
        .in_aarch64()
        .with_data_after(FORMAT)
        .importing("printf");
    let mut open = OpenProgram::of(program);
    open.source_mut().write(FORMAT, b"%d\n\0");
    let rendered = open.rendered(BASE + 0x10).expect("it renders");
    let text = rendered.response.output.into_text();
    assert!(text.contains("the format is no literal"), "{text}");
    assert!(text.contains("frame + 28U"), "{text}");
}

/// hashes clang -O1 `main`'s shape (D409): `push rax` aligns the stack, `printf("%d\n", 7)` runs,
/// and the pushed slot is read back as the next `printf`'s operand.
fn printing_after_a_push() -> String {
    let mut code = vec![0x90u8; 0xb0];
    code[..0x28].copy_from_slice(&[
        0x50, // 1000 push rax
        0x48, 0x8d, 0x3d, 0x98, 0x00, 0x00, 0x00, // 1001 lea rdi, [rip + 0x98]: 0x10a0
        0xbe, 0x07, 0x00, 0x00, 0x00, // 1008 mov esi, 7
        0x31, 0xc0, // 100d xor eax, eax
        0xe8, 0x7c, 0x00, 0x00, 0x00, // 100f call 0x1090
        0x48, 0x8b, 0x34, 0x24, // 1014 mov rsi, [rsp]
        0x48, 0x8d, 0x3d, 0x81, 0x00, 0x00, 0x00, // 1018 lea rdi, [rip + 0x81]: 0x10a0
        0x31, 0xc0, // 101f xor eax, eax
        0xe8, 0x6a, 0x00, 0x00, 0x00, // 1021 call 0x1090
        0x59, // 1026 pop rcx
        0xc3, // 1027 ret
    ]);
    code[0x90..0x96].copy_from_slice(&common::JUMP_STUB);
    let code = Box::leak(code.into_boxed_slice());
    let program = Literal::of_code(code, &[("caller", BASE, 0x28)])
        .with_data()
        .importing("printf");
    let mut open = OpenProgram::of(program);
    open.source_mut().write(common::TEXT, b"%d\n\0");
    let rendered = open.rendered(BASE).expect("it renders");
    rendered.response.output.into_text()
}

/// D409 on x86-64: the format counts one operand, in RSI, so `printf` reads and writes none of
/// the caller's stack and the pushed slot still holds the entry RAX.
#[test]
fn a_printf_whose_format_counts_its_tail_leaves_a_pushed_slot_alone() {
    let text = printing_after_a_push();
    assert!(
        text.contains("held from entry, read as residuals (RAX_0)"),
        "{text}"
    );
    assert!(!text.contains("r2sleigh_load_u64("), "{text}");
}

/// D409: the first call's own format counts one operand, all in registers, so the call reads and
/// writes no caller stack: the spill stays the format and the second call counts its tail too.
#[test]
fn a_printf_whose_format_counts_its_tail_leaves_the_callers_slot_alone() {
    let text = printing_twice(b"%d\n\0", false);
    assert!(text.contains(r#"printf("%d\n", (uint64_t)8U);"#), "{text}");
}

/// pf64.so `b`'s shape, `printf(format, x, y)` with `y` in EDI: `mov esi, edi; lea rdi, [format];
/// mov eax, 1; call printf; ret`.
fn printing_format(format: &[u8]) -> String {
    let mut code = vec![0x90u8; 0xa0 + format.len()];
    code[..0x14].copy_from_slice(&[
        0x89, 0xfe, // 1000 mov esi, edi
        0x48, 0x8d, 0x3d, 0x97, 0x00, 0x00, 0x00, // 1002 lea rdi, [rip + 0x97]: 0x10a0
        0xb8, 0x01, 0x00, 0x00, 0x00, // 1009 mov eax, 1
        0xe8, 0x7d, 0x00, 0x00, 0x00, // 100e call 0x1090
        0xc3, // 1013 ret
    ]);
    code[0x90..0x96].copy_from_slice(&common::JUMP_STUB);
    let code = Box::leak(code.into_boxed_slice());
    let program = Literal::of_code(code, &[("caller", BASE, 0x14)])
        .with_data_of(format.len() as u64)
        .importing("printf");
    let mut open = OpenProgram::of(program);
    open.source_mut().write(common::TEXT, format);
    let rendered = open.rendered(BASE).expect("it renders");
    rendered.response.output.into_text()
}

/// D826: `%2$d` reads operand 2 and leaves operand 1 (pf64.so's double) with no stated class, so
/// the count refuses as the counted read does: no `arg3` from an operand nothing places.
#[test]
fn a_positional_format_with_a_gap_refuses_its_count() {
    let text = printing_format(b"%2$d\n\0");
    assert!(
        text.contains("(a tail operand's class is unstated)"),
        "{text}"
    );
    assert!(!text.contains("arg3"), "{text}");
}

/// D826: a 65th operand is past the classes a format records, so the count refuses.
#[test]
fn a_format_past_the_classed_operands_refuses_its_count() {
    let format = format!("{}\0", "%d".repeat(r2abi::format::CLASSED_OPERANDS + 1));
    let text = printing_format(format.as_bytes());
    assert!(
        text.contains("(a tail operand's class is unstated)"),
        "{text}"
    );
}

/// `error(0, 0, "%s", x)` with `x` the entry RCX, the entry R8 left alone (D433).
fn erroring_past_r8() -> String {
    let mut code = vec![0x90u8; 0xb0];
    code[..0x15].copy_from_slice(&[
        0x31, 0xff, // 1000 xor edi, edi
        0x31, 0xf6, // 1002 xor esi, esi
        0x48, 0x8d, 0x15, 0x95, 0x00, 0x00, 0x00, // 1004 lea rdx, [rip + 0x95]: 0x10a0
        0x31, 0xc0, // 100b xor eax, eax
        0xe8, 0x7e, 0x00, 0x00, 0x00, // 100d call 0x1090
        0x31, 0xc0, // 1012 xor eax, eax
        0xc3, // 1014 ret
    ]);
    code[0x90..0x96].copy_from_slice(&common::JUMP_STUB);
    let code = Box::leak(code.into_boxed_slice());
    let program = Literal::of_code(code, &[("caller", BASE, 0x15)])
        .with_data()
        .importing("error")
        .running_on(common::GLIBC);
    let mut open = OpenProgram::of(program);
    open.source_mut().write(common::TEXT, b"%s\0");
    let rendered = open.rendered(BASE).expect("it renders");
    rendered.response.output.into_text()
}

/// D433: the format counts one operand, so `error` reads RDI, RSI, RDX, RCX and AL (C17
/// 7.21.6.1p2): the entry R8 reaches no read, and the parameters are no floor.
#[test]
fn a_counted_printf_reads_only_its_placed_registers() {
    let text = erroring_past_r8();
    assert!(!text.contains("the parameters are a floor"), "{text}");
    assert!(text.contains("error(0, 0, \"%s\""), "{text}");
}

/// A format the program may write counts nothing for the whole run: the reload stays memory.
#[test]
fn a_printf_whose_format_the_program_may_write_bounds_no_stack() {
    let text = printing_twice(b"%d\n\0", true);
    assert!(text.contains("(the format is no literal)"), "{text}");
}

/// A `long double` operand takes no 8-byte slot this rule places: the reload stays memory.
#[test]
fn a_printf_whose_format_reads_a_long_double_bounds_no_stack() {
    let text = printing_twice(b"%Lf\n\0", false);
    assert!(text.contains("(the format is no literal)"), "{text}");
}

/// Ten operands put three on the stack, the third at the slot: the reload stays memory.
#[test]
fn a_printf_whose_counted_tail_covers_the_slot_keeps_it_a_load() {
    let text = printing_twice(b"%d%d%d%d%d%d%d%d%d%d\0", false);
    assert!(text.contains("(the format is no literal)"), "{text}");
}

/// Gb: `f` (`ret`) reads no argument, so the reload is the spill and q0 to q3 die at `printf`.
/// Fails (D376): `f`'s statement never reaches its caller's build, so the call is unstated (D369).
#[test]
fn a_spilled_format_reloaded_in_another_block_reads_no_vector_register() {
    let text = printing_spilled(b"%d\n\0", false);
    assert!(text.starts_with("void f("), "{text}");
}

/// A call handed the slot's address may write it: the reload is unknown and q0 stays taken.
#[test]
fn a_spilled_format_whose_slot_a_call_receives_keeps_q0_taken() {
    let text = printing_spilled(b"%d\n\0", true);
    assert!(!text.starts_with("void f("), "{text}");
}

/// D218: a format with no floating conversion reads no vector register, so `f`'s q0 to q3 die at
/// `printf`: void under `aa`, the format held in x19, which the call to `f` preserves.
#[test]
fn an_aarch64_printf_whose_format_has_no_float_reads_no_vector_register() {
    let text = printing(19, b"%d\n\0");
    assert!(text.starts_with("void f("), "{text}");
    assert!(text.contains("(assuming closed-world)"), "{text}");
}

/// `%f` reads q0: `f`'s q0 reaches the call, so `f` is never void.
#[test]
fn an_aarch64_printf_whose_format_has_a_float_keeps_q0_read() {
    let text = printing(19, b"%f\n\0");
    assert!(!text.starts_with("void f("), "{text}");
}

/// x9 is caller-saved and `f` clears it: the format at `printf` is unknown and the call may read
/// every vector argument register.
#[test]
fn an_aarch64_printf_whose_format_a_call_may_change_reads_every_vector_register() {
    let text = printing_after(9, b"%d\n\0", (false, true));
    assert!(!text.starts_with("void f("), "{text}");
}

/// D376: the frame record `caller` reloads after `bl f` asks `f` (`ret`) to state itself, and its
/// body keeps x9: the format is the literal and q0 to q3 die at `printf`. Unstated, it may change x9.
#[test]
fn an_aarch64_printf_whose_format_a_stated_call_keeps_reads_no_vector_register() {
    let text = printing(9, b"%d\n\0");
    assert!(text.starts_with("void f("), "{text}");
}

/// D399: `caller`'s build asks `f` to state itself (D376) and is restated against it, the build
/// it read moved: counted as rebuilt, as every rebuild is.
#[test]
fn a_build_a_callee_s_statement_moves_is_counted_rebuilt() {
    let mut open = printing_open(9, b"%d\n\0", (false, false));
    open.analyse_program().expect("it surveys");
    let text = open
        .rendered(F)
        .expect("it renders")
        .response
        .output
        .into_text();
    assert!(text.starts_with("void f("), "{text}");
    let stats = open.analysis_stats();
    assert_eq!(stats.rebuilt, 1, "{stats:?}");
}

/// D776: a call's arity and variadic state have one owner, r2ssa's boundary fact; the certificate,
/// the rendered C and `pddj` read the same call, and a call no statement makes variadic is fixed.
#[test]
fn a_calls_facts_read_the_same_through_every_consumer() {
    const CALLER: u64 = BASE + 0x10;
    let mut open = printing_open(19, b"%d\n\0", (false, false));
    open.analyse_program().expect("it surveys");
    let prepared = open.prepared(CALLER).expect("it prepares");
    let artifact = prepared.artifact().shared_artifact();
    let boundaries = &artifact.facts().boundaries.calls;
    let certificates = &artifact.certificates().callsites;
    assert_eq!(boundaries.len(), 2, "{boundaries:#?}");
    let site = |target: u64| {
        let certificate = (certificates.values())
            .find(|certificate| certificate.direct_target == Some(target))
            .expect("a call to the target");
        (certificate, &boundaries[&certificate.call_site])
    };
    let (printf, printf_boundary) = site(BASE + 0x90);
    assert_eq!(printf_boundary.variadic, Some(true), "{printf_boundary:#?}");
    assert_eq!(printf_boundary.fixed_argument_count, Some(1));
    assert!(printf_boundary.arguments_proven && printf_boundary.results_complete);
    let count: r2ssa::VariadicCallsiteArgumentCountEvidence =
        (printf_boundary.variadic_argument_count_evidence).expect("the literal's count");
    assert_eq!(printf.argument_values.len(), count.total_argument_count);
    assert_eq!(count.total_argument_count, 2);
    let (_, f_boundary) = site(F);
    assert_ne!(f_boundary.variadic, Some(true), "{f_boundary:#?}");

    let rendered = open.rendered(CALLER).expect("it renders");
    let text = rendered.response.output.text();
    assert!(text.contains("printf(\"%d\\n\", (uint64_t)7U)"), "{text}");
    let answer = rendered.answer("caller", CALLER);
    let calls = (answer.calls.iter())
        .map(|call| (call.callee.as_deref(), call.arguments, call.variadic))
        .collect::<Vec<_>>();
    assert_eq!(calls, [(Some("f"), 0, false), (Some("printf"), 2, true)]);
}

/// A format in writable data may change before the call (Codex review of #363): the call may read
/// every vector argument register, so `f` is never void.
#[test]
fn an_aarch64_printf_whose_format_the_program_may_write_reads_every_vector_register() {
    let text = printing_from(19, b"%d\n\0", true);
    assert!(!text.starts_with("void f("), "{text}");
}

/// D219: `mid` (`bl f; mov x0, #5; ret`) hands back `f`'s q0 to q3; `top` reads `mid`'s x0, then
/// `printf("%d\n", x)` kills the rest. Decided per lane: `f` is void though `mid`'s result is read.
#[test]
fn a_lane_forwarded_through_a_caller_whose_result_is_read_is_decided_per_lane() {
    let code = aarch64_with_printf(&[
        (F, 0xd65f_03c0),           // f: ret
        (BASE + 0x10, 0xa9bf_7bfd), // mid: stp x29, x30, [sp, #-16]!
        (BASE + 0x14, 0x97ff_fffd), // bl f
        (BASE + 0x18, 0xd280_00a0), // mov x0, #5
        (BASE + 0x1c, 0xa8c1_7bfd), // ldp x29, x30, [sp], #16
        (BASE + 0x20, 0xd65f_03c0), // ret
        (BASE + 0x30, 0xa9bf_7bfd), // top: stp x29, x30, [sp, #-16]!
        (BASE + 0x34, 0x97ff_fff7), // bl mid
        (BASE + 0x38, 0xaa00_03e1), // mov x1, x0
        (BASE + 0x3c, 0x9000_0000), // adrp x0, 0x1000
        (BASE + 0x40, 0x9102_8000), // add x0, x0, #0xa0
        (BASE + 0x44, 0x9400_0013), // bl printf
        (BASE + 0x48, 0xa8c1_7bfd), // ldp x29, x30, [sp], #16
        (BASE + 0x4c, 0xd65f_03c0), // ret
    ]);
    let functions = [
        ("f", F, 0x04),
        ("mid", BASE + 0x10, 0x14),
        ("top", BASE + 0x30, 0x20),
    ];
    let program = Literal::of_code(code, &functions)
        .in_aarch64()
        .with_data()
        .importing("printf");
    let mut open = OpenProgram::of(program);
    open.source_mut().write(common::TEXT, b"%d\n\0");
    open.analyse_program().expect("it surveys");
    let mid = open.rendered(BASE + 0x10).expect("it renders");
    let mid = mid.response.output.into_text();
    // x0 is read and written whole: a 64-bit word, exact by width and silent on its kind (R3, D721).
    assert!(mid.starts_with("r2sleigh_word_u64 mid("), "{mid}");
    assert!(!mid.contains("unproven"), "{mid}");
    let text = open.rendered(F).expect("it renders");
    let text = text.response.output.into_text();
    assert!(text.starts_with("void f("), "{text}");
}

/// `f`: `sub rsp, 8; add rsp, 8; ret`, which hands back the entry RAX as `_fini` does; no code calls
/// it. 0x1020 is the dynamic table's word naming `f`, and 0x1028 one more data word.
const FINI: &[u8] = &[
    0x48, 0x83, 0xec, 0x08, // 1000 sub rsp, 8
    0x48, 0x83, 0xc4, 0x08, // 1004 add rsp, 8
    0xc3, // 1008 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1009 padding
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90, // 1010 padding, or a caller
    0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1020 DT_FINI's value: f
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1028 a data word
];

/// `f` entered as `kind` from the word at 0x1020, with no symbol beyond its own.
fn entered(kind: r2abi::statement::EntryKind) -> Literal {
    Literal::of_code(FINI, &[("f", BASE, 0x09)])
        .data_mapped_after(BASE + 0x20)
        .text_ending(BASE + 0x20)
        .entering_from(BASE, kind, BASE + 0x20)
}

/// The loader calls `DT_FINI`'s function as an `atexit` handler (r2abi `loader_call`), which reads
/// no result: under `aa` it is `void`, decided by the container's tag, no name (D237).
#[test]
fn a_termination_function_the_loader_alone_calls_is_void() {
    use r2abi::statement::EntryKind;
    let text = analysed(entered(EntryKind::FiniHook));
    assert!(text.starts_with("void f(void)"), "{text}");
    assert!(
        text.contains("; no call reads the result (assuming closed-world)"),
        "{text}"
    );
    // A cold render joins the same calls (D573).
    let cold = OpenProgram::of(entered(EntryKind::FiniHook))
        .rendered(BASE)
        .expect("it renders");
    assert_eq!(cold.response.output.into_text(), text);
    // A library no container evidence names states no initialiser row (D240).
    let init = analysed(entered(EntryKind::InitHook));
    assert!(init.contains("return r2sleigh_residual_"), "{init}");
}

/// glibc calls each constructor as a statement (`elf/dl-init.c`, `csu/libc-start.c`), so a body
/// that reads none of `argc, argv, envp` is `void f(void)` under `aa`, keyed by the library (D240).
#[test]
fn a_glibc_constructor_reading_no_argument_is_void() {
    use r2abi::statement::EntryKind;
    for kind in [EntryKind::InitHook, EntryKind::Init, EntryKind::Preinit] {
        let text = analysed(entered(kind).running_on(common::GLIBC));
        assert!(text.starts_with("void f(void)"), "{kind:?}: {text}");
        assert!(
            text.contains("; no call reads the result (assuming closed-world)"),
            "{kind:?}: {text}"
        );
    }
}

/// musl's `do_init_fini` calls a constructor with no argument and drops its value (D240).
#[test]
fn a_musl_constructor_is_void() {
    use r2abi::statement::EntryKind;
    use r2engine::program::{Libc, PlatformEvidence};
    let musl = [PlatformEvidence::Interpreter(Libc::Musl)];
    let text = analysed(entered(EntryKind::Init).running_on(&musl));
    assert!(text.starts_with("void f(void)"), "{text}");
    // musl runs no preinit array: no row, so the entry stays a way in.
    let preinit = analysed(entered(EntryKind::Preinit).running_on(&musl));
    assert!(preinit.contains("return r2sleigh_residual_"), "{preinit}");
}

/// Bionic's linker and a library the container does not name have no cited row: the entry is a
/// way in whose read nothing states, so the result stays unproven (D240).
#[test]
fn an_unknown_library_constructor_escapes() {
    use r2abi::statement::EntryKind;
    use r2engine::program::{Libc, PlatformEvidence};
    let bionic = [PlatformEvidence::Interpreter(Libc::Bionic)];
    for program in [
        entered(EntryKind::Init),
        entered(EntryKind::Init).running_on(&bionic),
    ] {
        let text = analysed(program);
        assert!(text.contains("return r2sleigh_residual_"), "{text}");
    }
}

/// The row states what glibc reads, never what it passes: a constructor storing RDI keeps it as
/// its one parameter, and its result is still void (D240).
#[test]
fn a_constructor_reading_rdi_keeps_one_parameter() {
    use r2abi::statement::EntryKind;
    let mut program = Literal::of_code(FINI, &[("f", BASE, 0x09)])
        .writable_data_after(BASE + 0x20)
        .text_ending(BASE + 0x20)
        .entering_from(BASE, EntryKind::Init, BASE + 0x20)
        .running_on(common::GLIBC);
    // 1000 mov [rip + 0x21], rdi (0x1028); 1007 nop; 1008 ret
    program.write(
        BASE,
        &[0x48, 0x89, 0x3d, 0x21, 0x00, 0x00, 0x00, 0x90, 0xc3],
    );
    let text = analysed(program);
    assert!(
        text.starts_with("void f(r2sleigh_unproven_u64 arg0)"),
        "{text}"
    );
}

/// A PIE's fini array slot is a `RELA` record's place: the loader's word there and the record's
/// addend word both name the entry, and both are the slot's, so the loader's call is the one way in (D239).
#[test]
fn a_pie_fini_entry_named_by_a_relative_addend_is_unread() {
    use r2abi::statement::{Applies, EntryKind, Relocation, StatedAt};
    let relative = |place: u64| Relocation {
        vaddr: place,
        ntype: 8,
        width: 8,
        addend: Some(BASE as i64),
        addend_at: Some(StatedAt {
            offset: 0x28,
            vaddr: Some(BASE + 0x28),
        }),
        applies: Applies::Relative,
        ..Relocation::default()
    };
    let slot = BASE + 0x20;
    let addended = |record: Relocation, written: u64| {
        let mut program = (entered(EntryKind::Fini).relocated(record)).loader_written(
            r2engine::program::LoaderWrite {
                place: slot,
                width: 8,
                kind: r2engine::program::WriteKind::Relative(written),
                encoding: r2abi::statement::Encoding::Word,
            },
        );
        program.write(BASE + 0x28, &BASE.to_le_bytes());
        program
    };
    let text = analysed(addended(relative(slot), BASE));
    assert!(text.starts_with("void f(void)"), "{text}");
    // Placed, the addend is the link address and its word's link value may be `f`'s placed one.
    let placed = Relocation {
        addend: Some(BASE as i64 - 0x1000_0000),
        ..relative(slot)
    };
    let text = analysed(addended(placed, BASE));
    assert!(text.starts_with("void f(void)"), "{text}");
    // The addend word of a record writing elsewhere, or not writing `f`, names `f` once more.
    for (record, written) in [(relative(BASE + 0x30), BASE), (relative(slot), BASE + 1)] {
        let text = analysed(addended(record, written));
        assert!(text.contains("return r2sleigh_residual_"), "{text}");
    }
}

/// The row speaks for the loader's call alone: another word naming `f` is a way in it does not
/// cover, and a call reading the RAX `f` writes makes it a value (D237).
#[test]
fn a_termination_function_another_way_reaches_keeps_its_result() {
    use r2abi::statement::EntryKind;
    let mut stored = entered(EntryKind::FiniHook);
    stored.write(BASE + 0x28, &BASE.to_le_bytes());
    let text = analysed(stored);
    assert!(text.contains("return r2sleigh_residual_"), "{text}");
    // 1000 mov eax, 7; 1005 ret. 1010 call 0x1000; 1015 mov [rdi], rax; 1018 ret
    let mut read = entered(EntryKind::FiniHook).declaring(r2abi::statement::Symbol {
        name: "caller".into(),
        vaddr: BASE + 0x10,
        size: 0x09,
        kind: r2abi::statement::SymbolKind::Function,
        defined: true,
        ..r2abi::statement::Symbol::default()
    });
    read.write(
        BASE,
        &[0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3, 0x90, 0x90, 0x90],
    );
    read.write(
        BASE + 0x10,
        &[0xe8, 0xeb, 0xff, 0xff, 0xff, 0x48, 0x89, 0x07, 0xc3],
    );
    let text = analysed(read);
    // The call reads all of RAX and `f` writes EAX, zero above: 32 bits are exact for it (R3, D721).
    assert!(text.starts_with("r2sleigh_word_u32 f(void)"), "{text}");
    assert!(
        text.contains("; a call reads the result (assuming ub-free)"),
        "{text}"
    );
}

/// dyld hands `main`'s `int` to `exit` (r2abi `loader_call`, D227): a Mach-O `LC_MAIN` body
/// writing EAX and XMM0 returns its integer lane, cold or under `aa` (D573).
#[test]
fn dyld_reads_the_integer_lane_of_the_main_a_mach_o_names() {
    use r2abi::statement::EntryKind;
    let program = |format_mach_o: bool| {
        let mut program = Literal::of_code(FINI, &[("f", BASE, 0x09)])
            .data_mapped_after(BASE + 0x20)
            .text_ending(BASE + 0x20)
            .entering(BASE, EntryKind::CMain);
        // 1000 xorps xmm0, xmm0; 1003 mov eax, 7; 1008 ret
        program.write(
            BASE,
            &[0x0f, 0x57, 0xc0, 0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3],
        );
        match format_mach_o {
            true => program.mach_o(),
            false => program,
        }
    };
    let cold = OpenProgram::of(program(true))
        .rendered(BASE)
        .expect("it renders");
    let cold = cold.response.output.into_text();
    let text = analysed(program(true));
    // Its exported symbol is a way in another image may take; the width is `f`'s own (R3, D721).
    assert!(text.starts_with("r2sleigh_word_u32 f(void)"), "{text}");
    assert!(
        text.contains("; a call reads the result (assuming ub-free)"),
        "{text}"
    );
    assert_eq!(cold, text);
    // No ELF row states a `CMain`: nothing reads either lane.
    let elf = analysed(program(false));
    assert!(elf.contains("unproven"), "{elf}");
}

/// `f` is `fld1; ret`: its result is x87 st0, a lane no typed lane covers; `caller` stores st0 and
/// clears xmm0 and xmm1. `void` needs every lane of the return set held: never void (S36, D200).
const X87_WRITTEN: &[u8] = &[
    0xd9, 0xe8, // 1000 fld1
    0xc3, // 1002 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90, // 1003 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0xdd, 0x1e, // 1015 fstp qword [rsi]
    0x0f, 0x57, 0xc0, // 1017 xorps xmm0, xmm0
    0x0f, 0x57, 0xc9, // 101a xorps xmm1, xmm1
    0xc3, // 101d ret
    0x90, 0x90,
];

#[test]
fn a_written_x87_result_is_never_void_cold_or_under_the_closed_world() {
    let program = || {
        Literal::of_code(
            X87_WRITTEN,
            &[("f", BASE, 0x03), ("caller", BASE + 0x10, 0x0e)],
        )
    };
    let cold = OpenProgram::of(program())
        .rendered(BASE)
        .expect("it renders");
    let text = cold.response.output.into_text();
    assert!(!text.starts_with("void f("), "{text}");
    // Every typed lane is dead at the one call: before S36 the closed world made this `void`.
    let text = analysed(program());
    assert!(!text.starts_with("void f("), "{text}");
    assert!(text.contains("unproven"), "{text}");
}

/// `f` writes xmm0 and xmm1 (`struct { float a, b, c; }` comes back so); `caller` stores xmm1 and
/// clears eax. No contract states `f`'s result at the call, so the extern is no `void` (S36).
const SECOND_FLOAT_READ: &[u8] = &[
    0x0f, 0x57, 0xc0, // 1000 xorps xmm0, xmm0
    0x0f, 0x57, 0xc9, // 1003 xorps xmm1, xmm1
    0xc3, // 1006 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1007 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0xf3, 0x0f, 0x11, 0x0e, // 1015 movss [rsi], xmm1
    0x31, 0xc0, // 1019 xor eax, eax
    0xc3, // 101b ret
    0x90, 0x90, 0x90, 0x90,
];

#[test]
fn a_call_no_contract_states_declares_no_void_extern() {
    let program = || {
        Literal::of_code(
            SECOND_FLOAT_READ,
            &[("f", BASE, 0x07), ("caller", BASE + 0x10, 0x0c)],
        )
    };
    for analyse in [false, true] {
        let mut open = OpenProgram::of(program());
        if analyse {
            open.analyse_program().expect("it surveys");
        }
        let rendered = open.rendered(BASE + 0x10).expect("it renders");
        let text = rendered.response.output.into_text();
        assert!(text.contains(" f("), "{text}");
        assert!(!text.contains("void f("), "{text}");
    }
}

/// `f` is `push rax; call [rdi]; pop rax; ret`: RAX comes back as it was, XMM0 as the unstated call
/// left it (ldb.clang `p_ldb_forward_b`); `caller` stores XMM0. Never void (S36).
const FORWARDED_UNSTATED_FLOAT: &[u8] = &[
    0x50, // 1000 push rax
    0xff, 0x17, // 1001 call [rdi]
    0x58, // 1003 pop rax
    0xc3, // 1004 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1005 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0xf2, 0x0f, 0x11, 0x06, // 1015 movsd [rsi], xmm0
    0xc3, // 1019 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
];

#[test]
fn a_forwarded_unstated_float_result_is_never_void() {
    let program = || {
        Literal::of_code(
            FORWARDED_UNSTATED_FLOAT,
            &[("f", BASE, 0x05), ("caller", BASE + 0x10, 0x0a)],
        )
    };
    let cold = OpenProgram::of(program())
        .rendered(BASE)
        .expect("it renders");
    let text = cold.response.output.into_text();
    assert!(!text.starts_with("void f("), "{text}");
    let text = analysed(program());
    assert!(!text.starts_with("void f("), "{text}");
}

/// `text` at 0x1000, padded with `int3` to `atexit`'s stub at 0x1090, which jumps through 0x1098;
/// `handler` at 0x1010 calls `helper` at 0x1018 (`mov eax, 1; ret`), so its RAX is written.
fn at_exit(text: &[u8], import: &str) -> Literal {
    let mut code = vec![0xcc; 0xa0];
    code[..text.len()].copy_from_slice(text);
    code[0x10..0x1e].copy_from_slice(&[
        0xe8, 0x03, 0x00, 0x00, 0x00, // 1010 call 0x1018
        0xc3, // 1015 ret
        0xcc, 0xcc, // 1016 padding
        0xb8, 0x01, 0x00, 0x00, 0x00, // 1018 mov eax, 1
        0xc3, // 101d ret
    ]);
    code[0x90..0x96].copy_from_slice(&[0xff, 0x25, 0x02, 0x00, 0x00, 0x00]); // jmp [rip + 2]
    code[0x98..0xa0].fill(0);
    let mut functions = vec![("main", BASE, 0x10), ("handler", HANDLER, 0x06)];
    functions.push(("helper", BASE + 0x18, 0x06));
    if text.len() > 0x20 {
        functions.push(("wrapper", BASE + 0x20, text.len() as u64 - 0x20));
    }
    let code: &'static [u8] = Box::leak(code.into_boxed_slice());
    Literal::of_code(code, &functions)
        .importing(import)
        .running_on(common::GLIBC)
}

/// `lea rdi, [rip + 9]: handler; call the stub; xor eax, eax; ret`.
const TAKES_HANDLER: &[u8] = &[
    0x48, 0x8d, 0x3d, 0x09, 0x00, 0x00, 0x00, 0xe8, 0x84, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xc3,
];

/// `lea rdi, [rip + 9]: handler; call rdi` at 0x1007, then `ret`: the take reaches an indirect call.
const CALLS_HANDLER: &[u8] = &[
    0x48, 0x8d, 0x3d, 0x09, 0x00, 0x00, 0x00, 0xff, 0xd7, 0x31, 0xc0, 0xc3,
];

/// `main: lea rdi, [handler]; call wrapper; xor edi, edi; ret`, and `wrapper` at 0x1020 as
/// libc_nonshared's `atexit` (find `0x278e0`): `xor edx, edx; xor esi, esi; jmp __cxa_atexit`.
const WRAPS_HANDLER: &[u8] = &[
    0x48, 0x8d, 0x3d, 0x09, 0x00, 0x00, 0x00, // 1000 lea rdi, [rip + 9]: handler
    0xe8, 0x14, 0x00, 0x00, 0x00, // 1007 call 0x1020
    0x31, 0xff, 0xc3, // 100c xor edi, edi; ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 100f the handler's room
    0x31, 0xd2, 0x31, 0xf6, // 1020 xor edx, edx; xor esi, esi
    0xe9, 0x67, 0x00, 0x00, 0x00, // 1024 jmp the stub
];

/// [`TAKES_HANDLER`] that also calls the handler and stores its EAX: `call 0x1010; mov [rsi], eax`.
const READS_HANDLER: &[u8] = &[
    0x48, 0x8d, 0x3d, 0x09, 0x00, 0x00, 0x00, // 1000 lea rdi, [rip + 9]: handler
    0xe8, 0x84, 0x00, 0x00, 0x00, // 1007 call the stub
    0xeb, 0x12, // 100c jmp 0x1020
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, // 100e the handler's room
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1020 call 0x1010
    0x89, 0x06, 0xc3, // 1025 mov [rsi], eax; ret
];

const HANDLER: u64 = BASE + 0x10;

fn handler_rendered(literal: Literal, survey: bool) -> String {
    handler_answer(literal, survey).0
}

/// The handler's text and the premises its answer takes.
fn handler_answer(
    literal: Literal,
    survey: bool,
) -> (String, std::collections::BTreeSet<r2source::Premise>) {
    let mut open = OpenProgram::of(literal);
    if survey {
        open.analyse_program().expect("it surveys");
    }
    let rendered = open.rendered(HANDLER).expect("it renders");
    let premises = rendered.response.premises.clone();
    (rendered.response.output.into_text(), premises)
}

/// A handler whose address only reaches `atexit`'s cited `void (*)(void)` slot returns nothing
/// under the closed world, though its RAX is written; cold, the same (S30, D205, D573).
#[test]
fn a_handler_only_atexit_takes_is_void_under_the_closed_world() {
    let (closed, premises) = handler_answer(at_exit(TAKES_HANDLER, "atexit"), true);
    assert!(closed.contains("void handler(void)"), "{closed}");
    // The slot's type is how every caller calls only where no call is undefined (D227).
    assert!(
        closed.contains("no call reads the result (assuming closed-world, ub-free)"),
        "{closed}"
    );
    assert!(
        premises.contains(&r2source::Premise::UbFreeSource),
        "{premises:?}"
    );
    let cold = handler_rendered(at_exit(TAKES_HANDLER, "atexit"), false);
    assert_eq!(cold, closed);
}

/// A slot no cited row types `void` (`qsort`'s comparator returns `int`), or a take a call
/// through the register reads, proves nothing: the handler keeps its written result.
#[test]
fn a_take_into_no_void_slot_keeps_the_result() {
    let qsort = handler_rendered(at_exit(TAKES_HANDLER, "qsort"), true);
    assert!(!qsort.contains("void handler("), "{qsort}");
    let called = handler_rendered(at_exit(CALLS_HANDLER, "atexit"), true);
    assert!(!called.contains("void handler("), "{called}");
    // A direct call that reads the result decides it, whatever the slot says.
    let read = handler_rendered(at_exit(READS_HANDLER, "atexit"), true);
    assert!(!read.contains("void handler("), "{read}");
}

/// A wrapper that tail-jumps to `__cxa_atexit` with RDI untouched hands its parameter into the
/// cited `void (*)(void *)` slot, so a handler only it takes is void (S30, find's `close_stdout`).
#[test]
fn a_handler_a_wrapper_hands_to_cxa_atexit_is_void_under_the_closed_world() {
    let closed = handler_rendered(at_exit(WRAPS_HANDLER, "__cxa_atexit"), true);
    assert!(closed.contains("void handler(void)"), "{closed}");
}

/// `wrapper(f)` hands `f` to `qsort`'s comparator slot: `mov rcx, rdi`, zeroes, `jmp` the stub.
const WRAPS_COMPARATOR: &[u8] = &[
    0x48, 0x8d, 0x3d, 0x09, 0x00, 0x00, 0x00, // 1000 lea rdi, [rip + 9]: handler
    0xe8, 0x14, 0x00, 0x00, 0x00, // 1007 call 0x1020
    0x31, 0xff, 0xc3, // 100c xor edi, edi; ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 100f the handler's room
    0x48, 0x89, 0xf9, // 1020 mov rcx, rdi
    0x31, 0xff, 0x31, 0xf6, 0x31, 0xd2, // 1023 xor edi, edi; xor esi, esi; xor edx, edx
    0xe9, 0x62, 0x00, 0x00, 0x00, // 1029 jmp the stub
];

/// `wrapper(f)` hands `f` to `qsort`'s `size_t` count and to its comparator slot.
const WRAPS_COUNT_AND_COMPARATOR: &[u8] = &[
    0x48, 0x8d, 0x3d, 0x09, 0x00, 0x00, 0x00, // 1000 lea rdi, [rip + 9]: handler
    0xe8, 0x14, 0x00, 0x00, 0x00, // 1007 call 0x1020
    0x31, 0xff, 0xc3, // 100c xor edi, edi; ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 100f the handler's room
    0x48, 0x89, 0xf9, 0x48, 0x89, 0xfe, // 1020 mov rcx, rdi; mov rsi, rdi
    0x31, 0xff, 0x31, 0xd2, // 1026 xor edi, edi; xor edx, edx
    0xe9, 0x61, 0x00, 0x00, 0x00, // 102a jmp the stub
];

/// [`WRAPS_COUNT_AND_COMPARATOR`], its comparator `f` or a second parameter by a third.
const WRAPS_MERGED_COMPARATOR: &[u8] = &[
    0x48, 0x8d, 0x3d, 0x09, 0x00, 0x00, 0x00, // 1000 lea rdi, [rip + 9]: handler
    0xe8, 0x14, 0x00, 0x00, 0x00, // 1007 call 0x1020
    0x31, 0xff, 0xc3, // 100c xor edi, edi; ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 100f the handler's room
    0x48, 0x89, 0xf8, 0x85, 0xd2, // 1020 mov rax, rdi; test edx, edx
    0x74, 0x03, 0x48, 0x89, 0xf0, // 1025 je 0x102a; mov rax, rsi
    0x48, 0x89, 0xc1, 0x48, 0x89, 0xfe, // 102a mov rcx, rax; mov rsi, rdi
    0x31, 0xff, 0x31, 0xd2, // 1030 xor edi, edi; xor edx, edx
    0xe9, 0x57, 0x00, 0x00, 0x00, // 1034 jmp the stub
];

/// A slot declared a pointer to code types its argument as that pointer, never as an integer.
#[test]
fn a_parameter_handed_to_a_code_pointer_slot_is_that_pointer() {
    let wrapper = |text, import| {
        let mut open = OpenProgram::of(at_exit(text, import));
        open.analyse_program().expect("it surveys");
        let rendered = open.rendered(BASE + 0x20).expect("it renders");
        rendered.response.output.into_text()
    };
    let exits = wrapper(WRAPS_HANDLER, "__cxa_atexit");
    assert!(exits.contains("wrapper(void (*arg0)(void*))"), "{exits}");
    let sorts = wrapper(WRAPS_COMPARATOR, "qsort");
    assert!(
        sorts.contains("wrapper(int32_t (*arg0)(const void*, const void*))"),
        "{sorts}"
    );
    // An integer slot against the code pointer proves neither.
    for text in [WRAPS_COUNT_AND_COMPARATOR, WRAPS_MERGED_COMPARATOR] {
        let both = wrapper(text, "qsort");
        assert!(
            both.contains("wrapper(r2sleigh_unproven_u64 arg0"),
            "{both}"
        );
        assert!(
            both.contains("parameter 0 is unproven (IntegerBound)"),
            "{both}"
        );
    }
}

/// `main: lea rdi, [handler]; call 0x1020`; `0x1020: jmp 0x1028` and `0x1028: jmp 0x1020`: two
/// wrappers forwarding to each other hand the address nowhere, so no slot is proven.
const CYCLES_HANDLER: &[u8] = &[
    0x48, 0x8d, 0x3d, 0x09, 0x00, 0x00, 0x00, // 1000 lea rdi, [rip + 9]: handler
    0xe8, 0x14, 0x00, 0x00, 0x00, // 1007 call 0x1020
    0x31, 0xff, 0xc3, // 100c xor edi, edi; ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 100f the handler's room
    0xeb, 0x06, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1020 jmp 0x1028
    0xeb, 0xf6, // 1028 jmp 0x1020
];

#[test]
fn wrappers_forwarding_to_each_other_prove_no_slot() {
    let mut literal = at_exit(CYCLES_HANDLER, "atexit");
    literal = literal.stating("other", BASE + 0x28);
    let mut open = OpenProgram::of(literal);
    open.analyse_program().expect("it surveys");
    let text = open
        .rendered(HANDLER)
        .expect("it renders")
        .response
        .output
        .into_text();
    assert!(!text.contains("void handler("), "{text}");
    assert_eq!(open.analysis_stats().defects, 0);
}

/// `main`: `lea rdi, [h1]; call atexit; lea rdi, [h2]; call atexit; xor eax, eax; ret`, then
/// `h1` (`mov eax, 1; ret`) at 0x1030 and `h2` (`mov eax, 2; ret`) at 0x1040.
const TAKES_TWO: &[u8] = &[
    0x48, 0x8d, 0x3d, 0x29, 0x00, 0x00, 0x00, // 1000 lea rdi, [rip + 0x29]: h1
    0xe8, 0x84, 0x00, 0x00, 0x00, // 1007 call the stub
    0x48, 0x8d, 0x3d, 0x2d, 0x00, 0x00, 0x00, // 100c lea rdi, [rip + 0x2d]: h2
    0xe8, 0x78, 0x00, 0x00, 0x00, // 1013 call the stub
    0x31, 0xc0, 0xc3, // 1018 xor eax, eax; ret
];

/// Two takes in one owner read the owner once for both: each handler is void under the closed
/// world, and the owner's walk, flow and transfers are built once (D400).
#[test]
fn two_takes_in_one_owner_read_the_owner_once() {
    let mut code = vec![0xcc; 0xa0];
    code[..TAKES_TWO.len()].copy_from_slice(TAKES_TWO);
    code[0x30..0x36].copy_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
    code[0x40..0x46].copy_from_slice(&[0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3]);
    code[0x90..0x96].copy_from_slice(&[0xff, 0x25, 0x02, 0x00, 0x00, 0x00]); // jmp [rip + 2]
    code[0x98..0xa0].fill(0);
    let code: &'static [u8] = Box::leak(code.into_boxed_slice());
    let functions = [
        ("main", BASE, 0x1b),
        ("h1", BASE + 0x30, 6),
        ("h2", BASE + 0x40, 6),
    ];
    let literal = Literal::of_code(code, &functions)
        .importing("atexit")
        .running_on(common::GLIBC);
    let mut open = OpenProgram::of(literal);
    open.analyse_program().expect("it surveys");
    for (name, at) in [("h1", BASE + 0x30), ("h2", BASE + 0x40)] {
        let text = open.rendered(at).expect("it renders");
        let text = text.response.output.into_text();
        assert!(text.contains(&format!("void {name}(")), "{text}");
    }
    let stats = open.analysis_stats();
    assert_eq!(stats.owner_takes.computed, 1, "{stats:?}");
    assert_eq!(stats.defects, 0, "{stats:?}");
}

/// `main`'s extern for `atexit` spells the cited slot's code pointer.
#[test]
fn the_atexit_extern_spells_its_slot() {
    let mut open = OpenProgram::of(at_exit(TAKES_HANDLER, "atexit"));
    open.analyse_program().expect("it surveys");
    let text = open
        .rendered(BASE)
        .expect("it renders")
        .response
        .output
        .into_text();
    assert!(text.contains("int32_t atexit(void(*)(void));"), "{text}");
}

/// `_start`'s shape: `lea rdi, [rip + 9]: handler; call __libc_start_main; hlt`.
const STARTS_HANDLER: &[u8] = &[
    0x48, 0x8d, 0x3d, 0x09, 0x00, 0x00, 0x00, 0xe8, 0x84, 0x00, 0x00, 0x00, 0xf4,
];

/// [`STARTS_HANDLER`] handing the address in RCX, `__libc_start_main`'s `init`: `lea rcx, [rip + 9]`.
const STARTS_HANDLER_AS_INIT: &[u8] = &[
    0x48, 0x8d, 0x0d, 0x09, 0x00, 0x00, 0x00, 0xe8, 0x84, 0x00, 0x00, 0x00, 0xf4,
];

/// A function only `__libc_start_main`'s cited `int (*)(int, char **, char **)` slot takes returns
/// that `int`: LSB passes it to `exit` (D227), a read on the ub-free premise alone (R1, D721).
#[test]
fn a_main_only_libc_start_main_takes_returns_its_int_on_the_ub_free_premise() {
    let (closed, premises) = handler_answer(at_exit(STARTS_HANDLER, "__libc_start_main"), true);
    assert!(
        !premises.contains(&r2source::Premise::ClosedWorld),
        "{premises:?}"
    );
    assert!(
        closed.contains("r2sleigh_word_u32 handler(void)"),
        "{closed}"
    );
    assert!(
        closed.contains("reads the result (assuming ub-free)"),
        "{closed}"
    );
    assert!(
        premises.contains(&r2source::Premise::UbFreeSource),
        "{premises:?}"
    );
    let cold = handler_rendered(at_exit(STARTS_HANDLER, "__libc_start_main"), false);
    assert_eq!(cold, closed);
}

/// A non-PIE `_start` forms the address as an immediate, `mov edi, 0x1010`: the word inside that
/// instruction is the take itself, so it is no stored word and `main` is no escape (D227).
#[test]
fn a_main_an_immediate_hands_to_libc_start_main_returns_its_int() {
    const STARTS_BY_IMMEDIATE: &[u8] = &[
        0xbf, 0x10, 0x10, 0x00, 0x00, // 1000 mov edi, 0x1010
        0xe8, 0x86, 0x00, 0x00, 0x00, // 1005 call the stub
        0xf4, // 100a hlt
    ];
    let closed = handler_rendered(at_exit(STARTS_BY_IMMEDIATE, "__libc_start_main"), true);
    assert!(
        closed.contains("r2sleigh_word_u32 handler(void)"),
        "{closed}"
    );
}

/// `init`'s slot is `func`, which states no return, so a function taken into it keeps its residual.
#[test]
fn a_take_into_a_slot_that_states_no_return_reads_nothing() {
    let init = handler_rendered(at_exit(STARTS_HANDLER_AS_INIT, "__libc_start_main"), true);
    assert!(init.contains("the result is unproven"), "{init}");
}

/// `p1` at 0x1000 calls `p2` and `x`; `p2` at 0x1010 calls `x`; `x` at 0x1020 is `mov eax, 1; ret`.
const CALLERS_CALLING_EACH_OTHER: &[u8] = &[
    0xe8, 0x0b, 0x00, 0x00, 0x00, 0xe8, 0x16, 0x00, 0x00, 0x00, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
];

/// `x`'s calls are read from `p2`'s site fates before `p1`'s, which reads `p2`'s register effect:
/// that effect is then the deposited one, and no body is lifted twice (D354).
#[test]
fn a_caller_that_calls_another_caller_is_read_after_it() {
    let functions = [
        ("p1", BASE, 0x0b),
        ("p2", BASE + 0x10, 6),
        ("x", BASE + 0x20, 6),
    ];
    let mut open = OpenProgram::of(Literal::of_code(CALLERS_CALLING_EACH_OTHER, &functions));
    open.analyse_program().expect("it surveys");
    let before = open.analysis_stats().walked.computed;
    open.rendered(BASE + 0x20).expect("it renders");
    let stats = open.analysis_stats();
    assert_eq!(stats.defects, 0);
    let walked = stats.walked.computed - before;
    // `x` once, its own read asking its register effect (D758), `p2` and `p1` once each.
    assert_eq!(walked, 3, "walks during the request");
}

/// `a` (0x1000), `b` (0x1010) return `r`'s (0x1040); `c1` (0x1020) calls `a`, `d` (0x1050) and `c2`
/// (0x1030), which calls `b`: `c2` is no caller of `a`, so no order over `a`'s callers names it.
const A_CALLER_OF_ANOTHER_CALLEE: &[u8] = &[
    0xe8, 0x3b, 0x00, 0x00, 0x00, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xe8, 0x2b, 0x00, 0x00, 0x00, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xe8, 0xdb, 0xff, 0xff, 0xff, 0xe8, 0x26, 0x00, 0x00, 0x00, 0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3,
    0xe8, 0xdb, 0xff, 0xff, 0xff, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xc3,
];

#[test]
fn a_caller_of_another_callee_is_read_before_the_caller_calling_it() {
    let functions = [
        ("a", BASE, 6),
        ("b", BASE + 0x10, 6),
        ("c1", BASE + 0x20, 16),
        ("c2", BASE + 0x30, 6),
        ("r", BASE + 0x40, 6),
        ("d", BASE + 0x50, 1),
    ];
    let mut open = OpenProgram::of(Literal::of_code(A_CALLER_OF_ANOTHER_CALLEE, &functions));
    open.analyse_program().expect("it surveys");
    let before = open.analysis_stats();
    open.rendered(BASE + 0x40).expect("it renders");
    let stats = open.analysis_stats();
    assert_eq!(stats.defects, 0);
    // `r` once, its own read asking its effect (D758), then `a`, `b`, `c2`, `c1` and `d` once each.
    let walked = stats.walked.computed - before.walked.computed;
    assert_eq!(walked, 6, "walks during the request");
    assert_eq!(stats.site_fates_relifted, 0, "{stats:?}");
    // Every caller `DirectSites` joins was asked first, and every one asked is joined.
    assert_eq!(stats.site_fates_in_direct_sites, 0, "{stats:?}");
    assert_eq!(stats.site_fates_never_joined, 0, "{stats:?}");
}

/// glibc AArch64's `_start` hands `__wrap_main` (`nop; b main`, 0x1020) to `__libc_start_main`'s
/// stub (0x1080); `main` (0x1040) returns `helper`'s `w0`.
fn wrapped_main() -> Literal {
    let mut code = vec![0u8; 0x98];
    let words: [(usize, u32); 13] = [
        (0x00, 0x9000_0000), // adrp x0, 0x1000
        (0x04, 0x9100_8000), // add x0, x0, #0x20
        (0x08, 0x9400_001e), // bl 0x1080
        (0x0c, 0x9400_001d), // bl 0x1080, as `bl abort`
        (0x20, 0xd503_201f), // nop
        (0x24, 0x1400_0007), // b 0x1040
        (0x40, 0xa9bf_7bfd), // stp x29, x30, [sp, #-16]!
        (0x44, 0x9400_0007), // bl 0x1060
        (0x48, 0xa8c1_7bfd), // ldp x29, x30, [sp], #16
        (0x4c, 0xd65f_03c0), // ret
        (0x60, 0x5280_0020), // mov w0, #1
        (0x80, 0x5800_0090), // ldr x16, 0x1090
        (0x84, 0xd61f_0200), // br x16
    ];
    for (at, word) in words {
        code[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    code[0x64..0x68].copy_from_slice(&0xd65f_03c0_u32.to_le_bytes()); // ret
    let functions = [
        ("_start", BASE, 0x10),
        ("wrap", BASE + 0x20, 0x08),
        ("main", BASE + 0x40, 0x10),
        ("helper", BASE + 0x60, 0x08),
    ];
    Literal::of_code(Box::leak(code.into_boxed_slice()), &functions)
        .in_aarch64()
        .importing_through(BASE + 0x80..BASE + 0x88, BASE + 0x90, "__libc_start_main")
        .running_on(common::GLIBC)
}

/// `main` reached only by `__wrap_main`'s tail branch returns what `__wrap_main` returns, which
/// the cited slot reads as an `int` (D227): the branch forwards the read.
#[test]
fn a_main_a_wrapper_branches_to_returns_the_int_the_slot_reads() {
    let mut open = OpenProgram::of(wrapped_main());
    open.analyse_program().expect("it surveys");
    let rendered = open.rendered(BASE + 0x40).expect("it renders");
    let text = rendered.response.output.into_text();
    // No residual: the decision is `Read(Integer)`; `main` hands back `helper`'s whole x0 (R3).
    assert!(
        text.starts_with("r2sleigh_word_u64 fcn_1040(void)"),
        "{text}"
    );
    assert!(
        text.contains("reads the result (assuming ub-free)"),
        "{text}"
    );
}

/// musl's `__libc_start_main` runs `exit(main(argc, argv, envp))` (its cited row): the same take
/// decides `main`'s `int` on musl as on glibc (D227).
#[test]
fn a_main_musls_libc_start_main_takes_returns_its_int() {
    let musl = [r2abi::statement::PlatformEvidence::Interpreter(
        r2engine::program::Libc::Musl,
    )];
    let literal = at_exit(STARTS_HANDLER, "__libc_start_main").running_on(&musl);
    let (closed, premises) = handler_answer(literal, true);
    assert!(
        closed.contains("r2sleigh_word_u32 handler(void)"),
        "{closed}"
    );
    assert!(
        premises.contains(&r2source::Premise::UbFreeSource),
        "{premises:?}"
    );
}

/// `_start` hands `a` to a slot (`lea rdi`/`lea rcx`, `call __libc_start_main`); `a`, `b` and `c`
/// each return a constant or branch to the next (`test; je 1f; jmp next; 1: mov eax, k; ret`).
fn slotted_cycle(start: &[u8]) -> Literal {
    let mut code = vec![0xcc; 0xa0];
    code[..start.len()].copy_from_slice(start);
    let member = |test: [u8; 2], next: u32, k: u8| {
        let mut body = vec![test[0], test[1], 0x74, 0x05, 0xe9];
        body.extend(next.to_le_bytes());
        body.extend([0xb8, k, 0x00, 0x00, 0x00, 0xc3]);
        body
    };
    code[0x10..0x1f].copy_from_slice(&member([0x85, 0xff], 0x17, 1)); // a: jmp 0x1030
    code[0x30..0x3f].copy_from_slice(&member([0x85, 0xf6], 0x17, 2)); // b: jmp 0x1050
    code[0x50..0x5f].copy_from_slice(&member([0x85, 0xd2], 0xffff_ffb7, 3)); // c: jmp 0x1010
    code[0x90..0x96].copy_from_slice(&[0xff, 0x25, 0x02, 0x00, 0x00, 0x00]); // jmp [rip + 2]
    code[0x98..0xa0].fill(0);
    let functions = [
        ("_start", BASE, 0x0d),
        ("a", BASE + 0x10, 0x0f),
        ("b", BASE + 0x30, 0x0f),
        ("c", BASE + 0x50, 0x0f),
    ];
    Literal::of_code(Box::leak(code.into_boxed_slice()), &functions)
        .importing("__libc_start_main")
        .running_on(common::GLIBC)
}

/// Each member's text under `aa`.
fn slotted_cycle_rendered(start: &[u8]) -> Vec<String> {
    let mut open = OpenProgram::of(slotted_cycle(start));
    open.analyse_program().expect("it surveys");
    let texts = [BASE + 0x10, BASE + 0x30, BASE + 0x50].map(|at| {
        let rendered = open.rendered(at).expect("it renders");
        rendered.response.output.into_text()
    });
    assert_eq!(open.analysis_stats().defects, 0);
    texts.into()
}

/// D408: `main`'s cited `int` slot takes `a` of a three-member forwarding cycle, so no member decides
/// `ForwardCycle`; red on the parent, where `c`'s tail branch into `a` was no way in.
#[test]
fn a_three_member_forwarding_cycle_a_cited_slot_reads_returns_its_int() {
    for text in slotted_cycle_rendered(STARTS_HANDLER) {
        // Each tail hands back the next member's whole RAX: a whole word (R3, D721).
        assert!(text.starts_with("r2sleigh_word_u64 "), "{text}");
        assert!(
            text.contains("a call reads the result (assuming ub-free)"),
            "{text}"
        );
    }
}

/// [`TAKES_HANDLER`] padded to `wrapper` at 0x1020: `jmp handler`, the format's entry point, so its
/// own ways in are unknown and its tail branch forwards `handler`'s result to them.
fn branched_into_by_an_entry(import: &str) -> Literal {
    let mut text = TAKES_HANDLER.to_vec();
    text.resize(0x20, 0xcc);
    text.extend([0xe9, 0xeb, 0xff, 0xff, 0xff]); // 1020 jmp 0x1010
    let text: &'static [u8] = Box::leak(text.into_boxed_slice());
    at_exit(text, import).entering(BASE + 0x20, r2abi::statement::EntryKind::Main)
}

/// D408's exemption is a tail branch's, never its jumper's: `handler`, taken into `atexit`'s void
/// slot, is also branched into by an entry point that may read its result, so it is never void.
#[test]
fn a_handler_an_entry_point_branches_into_is_never_declared_void() {
    let text = handler_rendered(branched_into_by_an_entry("atexit"), true);
    assert!(!text.contains("void handler("), "{text}");
    assert!(!text.contains("no call reads the result"), "{text}");
}

/// `f` (0x1010, `ret`, handing back RAX) is called once by `main`, which drops it, and branched
/// into by an entry point (0x1020): its tail caller's ways in are unknown, so `f` is never void.
#[test]
fn a_callee_an_entry_point_branches_into_is_never_void() {
    let mut code = vec![0xcc; 0x30];
    code[..8].copy_from_slice(&[0xe8, 0x0b, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xc3]); // call f; xor; ret
    code[0x10] = 0xc3; // f: ret
    code[0x20..0x25].copy_from_slice(&[0xe9, 0xeb, 0xff, 0xff, 0xff]); // c: jmp 0x1010
    let functions = [
        ("main", BASE, 8),
        ("f", BASE + 0x10, 1),
        ("c", BASE + 0x20, 5),
    ];
    let literal = Literal::of_code(Box::leak(code.into_boxed_slice()), &functions)
        .entering(BASE + 0x20, r2abi::statement::EntryKind::Main)
        .running_on(common::GLIBC);
    let mut open = OpenProgram::of(literal);
    open.analyse_program().expect("it surveys");
    let text = open.rendered(BASE + 0x10).expect("it renders");
    let text = text.response.output.into_text();
    assert!(!text.starts_with("void f("), "{text}");
}

/// `init`'s slot states no return: the same cycle taken there decides no read (default-deny).
#[test]
fn a_three_member_forwarding_cycle_a_slot_stating_no_return_takes_stays_unproven() {
    for text in slotted_cycle_rendered(STARTS_HANDLER_AS_INIT) {
        assert!(!text.contains("reads the result"), "{text}");
    }
}

/// `caller` at 0x1000 calls `import` through the stub at 0x1090 after `code`, then returns 0; a
/// glibc program, so the import binds the glibc, C++ runtime and portable rows.
fn calling_import(code: &[u8], import: &str) -> String {
    let mut text = vec![0x90u8; 0xb0];
    text[..code.len()].copy_from_slice(code);
    text[0x90..0x96].copy_from_slice(&common::JUMP_STUB);
    let text = Box::leak(text.into_boxed_slice());
    let program = Literal::of_code(text, &[("caller", BASE, code.len() as u64)])
        .importing(import)
        .running_on(common::GLIBC);
    let rendered = OpenProgram::of(program).rendered(BASE).expect("it renders");
    rendered.response.output.into_text()
}

/// D448: libstdc++'s cxxabi.h states `void __cxa_finalize(void*);`, so the call reads RDI alone and
/// no entry register past it reaches the call: the caller's parameters are exact, never a floor.
#[test]
fn a_cxa_finalize_call_reads_no_register_past_its_one_argument() {
    let text = calling_import(
        &[
            0x31, 0xff, // 1000 xor edi, edi
            0xe8, 0x89, 0x00, 0x00, 0x00, // 1002 call 0x1090
            0x31, 0xc0, // 1007 xor eax, eax
            0xc3, // 1009 ret
        ],
        "__cxa_finalize",
    );
    assert!(!text.contains("the parameters are a floor"), "{text}");
    assert!(!text.contains("a register past them reaches"), "{text}");
    assert!(text.contains("__cxa_finalize("), "{text}");
}

/// `dcgettext(0, 0, 5)` through the stub at 0x1080, then `error(0, 0, "%s", that)` through 0x1090,
/// the format at 0x10a0: diff `fcn_17320`'s shape (D449).
fn translating_then_erroring() -> String {
    let mut code = vec![0x90u8; 0xb0];
    code[..0x29].copy_from_slice(&[
        0x31, 0xff, // 1000 xor edi, edi
        0x31, 0xf6, // 1002 xor esi, esi
        0xba, 0x05, 0x00, 0x00, 0x00, // 1004 mov edx, 5
        0xe8, 0x72, 0x00, 0x00, 0x00, // 1009 call 0x1080
        0x48, 0x89, 0xc1, // 100e mov rcx, rax
        0x31, 0xff, // 1011 xor edi, edi
        0x31, 0xf6, 0x90, 0x90, 0x90, // 1013 xor esi, esi
        0x48, 0x8d, 0x15, 0x81, 0x00, 0x00, 0x00, // 1018 lea rdx, [rip + 0x81]: 0x10a0
        0x31, 0xc0, // 101f xor eax, eax
        0xe8, 0x6a, 0x00, 0x00, 0x00, // 1021 call 0x1090
        0x31, 0xc0, // 1026 xor eax, eax
        0xc3, // 1028 ret
    ]);
    code[0x80..0x86].copy_from_slice(&common::JUMP_STUB);
    code[0x90..0x96].copy_from_slice(&common::JUMP_STUB);
    code[0xa0..0xa3].copy_from_slice(b"%s\0");
    let code = Box::leak(code.into_boxed_slice());
    let program = Literal::of_code(code, &[("caller", BASE, 0x29)])
        .importing_through(BASE + 0x80..BASE + 0x86, BASE + 0x88, "dcgettext")
        .importing("error")
        .with_data()
        .running_on(common::GLIBC);
    let rendered = OpenProgram::of(program).rendered(BASE).expect("it renders");
    rendered.response.output.into_text()
}

/// D449: glibc 2.39's libintl.h line 51 states `dcgettext`'s three parameters and no tail, so the
/// entry RCX, R8 and R9 reach no read and the caller's parameters are exact, never a floor.
#[test]
fn a_dcgettext_call_reads_exactly_its_three_arguments() {
    let text = translating_then_erroring();
    assert!(!text.contains("the parameters are a floor"), "{text}");
    assert!(
        text.contains("char* dcgettext(const char*, const char*, int32_t);"),
        "{text}"
    );
    let arguments = common::call_arguments(&text, "dcgettext").expect("a call");
    assert_eq!(arguments.len(), 3, "{text}");
}

/// `printf(dcgettext(0, "%d", 5), 7)`: the format is the msgid the translation was handed, read back
/// from the translation's result to its call, so the count is one trailing argument (D669).
#[test]
fn a_translated_format_counts_the_msgid_conversions() {
    let mut code = vec![0x90u8; 0xb0];
    code[..0x25].copy_from_slice(&[
        0x31, 0xff, // 1000 xor edi, edi
        0x48, 0x8d, 0x35, 0x97, 0x00, 0x00, 0x00, // 1002 lea rsi, [rip + 0x97]: 0x10a0
        0xba, 0x05, 0x00, 0x00, 0x00, // 1009 mov edx, 5
        0xe8, 0x6d, 0x00, 0x00, 0x00, // 100e call 0x1080
        0x48, 0x89, 0xc7, // 1013 mov rdi, rax
        0xbe, 0x07, 0x00, 0x00, 0x00, // 1016 mov esi, 7
        0x31, 0xc0, // 101b xor eax, eax
        0xe8, 0x6e, 0x00, 0x00, 0x00, // 101d call 0x1090
        0x31, 0xc0, // 1022 xor eax, eax
        0xc3, // 1024 ret
    ]);
    code[0x80..0x86].copy_from_slice(&common::JUMP_STUB);
    code[0x90..0x96].copy_from_slice(&common::JUMP_STUB);
    code[0xa0..0xa3].copy_from_slice(b"%d\0");
    let code = Box::leak(code.into_boxed_slice());
    let program = Literal::of_code(code, &[("caller", BASE, 0x25)])
        .importing_through(BASE + 0x80..BASE + 0x86, BASE + 0x88, "dcgettext")
        .importing("printf")
        .with_data()
        .running_on(common::GLIBC);
    let rendered = OpenProgram::of(program).rendered(BASE).expect("it renders");
    let text = rendered.response.output.into_text();
    let arguments = common::call_arguments(&text, "printf").expect("a printf call");
    assert_eq!(arguments.len(), 2, "{text}");
}

/// D151's hazard, struct pointer class: a cited prototype naming a struct renders each parameter
/// with its own type (`strftime`, `utime`), never every one `uint64_t` (D449).
#[test]
fn a_cited_struct_pointer_parameter_keeps_every_parameter_type() {
    let strftime = calling_import(&[0xe8, 0x8b, 0x00, 0x00, 0x00, 0xc3], "strftime");
    assert!(
        strftime.contains("strftime(char*, uint64_t, const char*, const struct tm*);"),
        "{strftime}"
    );
    let utime = calling_import(&[0xe8, 0x8b, 0x00, 0x00, 0x00, 0xc3], "utime");
    assert!(
        utime.contains("utime(const char*, const struct utimbuf*);"),
        "{utime}"
    );
    for text in [strftime, utime] {
        assert!(!text.contains("the parameters are a floor"), "{text}");
    }
}

/// D151's hazard, function pointer parameter: `qsort`'s comparator keeps its own type beside the
/// three data parameters (D449).
#[test]
fn a_cited_function_pointer_parameter_keeps_every_parameter_type() {
    let text = calling_import(
        &[
            0x48, 0x8d, 0x0d, 0x07, 0x00, 0x00, 0x00, // 1000 lea rcx, [rip + 7]: 0x100e
            0xe8, 0x84, 0x00, 0x00, 0x00, // 1007 call 0x1090
            0xc3, // 100c ret
            0x90, // 100d padding
            0x31, 0xc0, // 100e xor eax, eax: the comparator
            0xc3, // 1010 ret
        ],
        "qsort",
    );
    assert!(
        text.contains(
            "void qsort(void*, uint64_t, uint64_t, int32_t(*)(const void*, const void*));"
        ),
        "{text}"
    );
    assert!(!text.contains("the parameters are a floor"), "{text}");
}

/// `f`: `call [0x1020]; ret`, the slot at 0x1020 in memory the program may write and no import binds.
const CALL_THROUGH_AN_UNBOUND_SLOT: &[u8] = &[
    0xff, 0x14, 0x25, 0x20, 0x10, 0x00, 0x00, // 1000 call [0x1020]
    0xc3, // 1007 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1008 padding
    0, 0, 0, 0, 0, 0, 0, 0, // 1020 the slot
];

/// An indirect call that loads its target from one RAM slot names that slot in its gap (D521).
#[test]
fn a_call_through_an_unbound_slot_names_the_slot_in_its_gap() {
    let literal = Literal::of_code(CALL_THROUGH_AN_UNBOUND_SLOT, &[("f", BASE, 0x08)])
        .writable_data_after(BASE + 0x20);
    let text = OpenProgram::of(literal)
        .rendered(BASE)
        .expect("it renders")
        .response
        .output
        .into_text();
    assert!(
        text.contains("call to an indirect target through [0x1020]: "),
        "{text}"
    );
}

/// `f` reads five integer formals and a `double` in XMM0, then calls through RSI, so R9 may be handed
/// on (a floor); `caller` loads XMM0 with 86400.0 and leaves R9 unwritten (find `0x12588`, D546).
const MIXED_HOMES: &[u8] = &[
    0x48, 0x01, 0xf7, // 1000 add rdi, rsi
    0x48, 0x01, 0xd7, // 1003 add rdi, rdx
    0x48, 0x01, 0xcf, // 1006 add rdi, rcx
    0x4c, 0x01, 0xc7, // 1009 add rdi, r8
    0xf2, 0x0f, 0x11, 0x07, // 100c movsd [rdi], xmm0
    0xff, 0xd6, // 1010 call rsi
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1012 mov eax, 1
    0xc3, // 1017 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1018 padding
    0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0xf5, 0x40, // 1020 mov rax, 86400.0
    0x66, 0x48, 0x0f, 0x6e, 0xc0, // 102a movq xmm0, rax
    0xbf, 0x00, 0x20, 0x00, 0x00, // 102f mov edi, 0x2000
    0x31, 0xf6, // 1034 xor esi, esi
    0x31, 0xd2, // 1036 xor edx, edx
    0x31, 0xc9, // 1038 xor ecx, ecx
    0x45, 0x31, 0xc0, // 103a xor r8d, r8d
    0xe8, 0xbe, 0xff, 0xff, 0xff, // 103d call 0x1000
    0xc3, // 1042 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1043 padding
];

/// Argument k is read at the callee's k-th formal home: the sixth is XMM0, never R9 (psABI 3.2.3).
#[test]
fn a_site_passes_each_argument_at_its_callee_formal_home() {
    let program = Literal::of_code(
        MIXED_HOMES,
        &[("f", BASE, 0x18), ("caller", BASE + 0x20, 0x23)],
    );
    let rendered = OpenProgram::of(program)
        .rendered(BASE + 0x20)
        .expect("it renders");
    let text = rendered.response.output.into_text();
    assert!(text.contains("caller(void)"), "{text}");
    let call = (text.lines())
        .find(|line| line.contains("= (uint64_t)f(0x2000"))
        .unwrap_or_default();
    assert!(call.contains("0x40f5180000000000"), "{text}");
    assert!(
        !call.contains("arg") && !call.contains("residual"),
        "{text}"
    );
}

/// lua's `luaG_runerror` and `luaO_pushvfstring` at aarch64 -O2: the cycle through `caller`'s
/// seal back to `g`'s alone read (doc/adr-result-side.md, "D812 as built").
#[test]
fn a_format_seal_below_an_alone_read_asks_no_callee() {
    const G: u64 = BASE + 0x50;
    const R: u64 = BASE + 0x68;
    const Y: u64 = BASE + 0x78;
    let code = aarch64_with_printf(&[
        (BASE + 0x10, 0xa9be_7bfd), // stp x29, x30, [sp, #-32]!
        (BASE + 0x14, 0x9000_0008), // adrp x8, 0x1000
        (BASE + 0x18, 0x9102_8108), // add x8, x8, #0xa0
        (BASE + 0x1c, 0xf900_0be8), // str x8, [sp, #16]
        (BASE + 0x20, 0xd503_201f), // nop
        (BASE + 0x24, 0x9400_000b), // bl g
        (BASE + 0x28, 0x1400_0001), // b 0x102c
        (BASE + 0x2c, 0xf940_0be0), // ldr x0, [sp, #16]
        (BASE + 0x30, 0x5280_00e1), // mov w1, #7
        (BASE + 0x34, 0x9400_0017), // bl printf
        (BASE + 0x38, 0xa8c2_7bfd), // ldp x29, x30, [sp], #32
        (BASE + 0x3c, 0xd65f_03c0), // ret
        (G, 0xa9bf_7bfd),           // stp x29, x30, [sp, #-16]!
        (G + 0x04, 0xb400_0060),    // cbz x0, 0x1060
        (G + 0x08, 0x97ff_ffee),    // bl caller
        (G + 0x0c, 0x1400_0000),    // b 0x105c
        (G + 0x10, 0xa8c1_7bfd),    // ldp x29, x30, [sp], #16
        (G + 0x14, 0xd65f_03c0),    // ret
        (R, 0xa9bf_7bfd),           // stp x29, x30, [sp, #-16]!
        (R + 0x04, 0x9400_0003),    // bl y
        (R + 0x08, 0xa8c1_7bfd),    // ldp x29, x30, [sp], #16
        (R + 0x0c, 0xd65f_03c0),    // ret
        (Y, 0xa9be_7bfd),           // stp x29, x30, [sp, #-32]!
        (Y + 0x04, 0xf900_0be0),    // str x0, [sp, #16]
        (Y + 0x08, 0x97ff_fff4),    // bl g
        (Y + 0x0c, 0xf940_0be0),    // ldr x0, [sp, #16]
        (Y + 0x10, 0xa8c2_7bfd),    // ldp x29, x30, [sp], #32
        (Y + 0x14, 0xd65f_03c0),    // ret
    ]);
    let functions = [
        ("caller", BASE + 0x10, 0x30),
        ("g", G, 0x18),
        ("r", R, 0x10),
        ("y", Y, 0x18),
    ];
    let program = Literal::of_code(code, &functions)
        .in_aarch64()
        .with_data()
        .importing("printf");
    let mut open = OpenProgram::of(program);
    open.source_mut().write(common::TEXT, b"%d\n\0");
    // Isolation catches the panic and the seal falls back, so the C does not move: count raises.
    let raised = common::panics_raised(|| {
        for entry in [R, G, BASE + 0x10] {
            open.rendered(entry).expect("it renders");
        }
    });
    assert_eq!(raised, 0);
}
