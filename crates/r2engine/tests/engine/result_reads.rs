//! A body that writes both result registers returns the one its callers read
//! (doc/adr-resolved-bodies.md, "Caller reads").

use crate::common;

use common::{BASE, Literal};
use r2engine::program::OpenProgram;

/// `pxor xmm0, xmm0; mov eax, 7; ret`, as vectorized integer code leaves XMM0 written, then
/// `call f; mov [rsi], eax; ret`, which reads EAX as the call left it.
const READ_AS_INTEGER: &[u8] = &[
    0x66, 0x0f, 0xef, 0xc0, // 1000 pxor xmm0, xmm0
    0xb8, 0x07, 0x00, 0x00, 0x00, // 1004 mov eax, 7
    0xc3, // 1009 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 100a padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x89, 0x06, // 1015 mov [rsi], eax
    0xc3, // 1017 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1018 padding
];

/// `f` rendered after `aa`, which reads its callers.
fn rendered(program: Literal) -> String {
    let mut open = OpenProgram::of(program);
    open.analyse_program().expect("it surveys");
    fresh(open)
}

/// The function at `at` rendered after `aa`: its callees are read in the closed world too.
fn analysed_at(program: Literal, at: u64) -> String {
    let mut open = OpenProgram::of(program);
    open.analyse_program().expect("it surveys");
    let rendering = open.rendered(at).expect("it renders");
    rendering.response.output.into_text()
}

/// `f` rendered from its own body and callees: a fresh open, or one before `aa`.
fn fresh(mut open: OpenProgram<Literal>) -> String {
    let rendering = open.rendered(BASE).expect("it renders");
    rendering.response.output.into_text()
}

#[test]
fn a_caller_reading_the_integer_register_decides_the_result() {
    let program = || {
        Literal::of_code(
            READ_AS_INTEGER,
            &[("f", BASE, 0x0a), ("caller", BASE + 0x10, 0x08)],
        )
    };
    let text = rendered(program());
    assert!(text.starts_with("r2sleigh_unproven_u32 f("), "{text}");
    assert!(text.contains("7"), "{text}");
    assert!(!text.contains("r2sleigh_residual"), "{text}");
}

/// Before `aa`, the calls are read all the same: `aa` moves no answer in the session (D573).
#[test]
fn before_aa_a_function_reads_its_callers() {
    let functions = [("f", BASE, 0x0a), ("caller", BASE + 0x10, 0x08)];
    let mut open = OpenProgram::of(Literal::of_code(READ_AS_INTEGER, &functions));
    let before = open
        .rendered(BASE)
        .expect("it renders")
        .response
        .output
        .into_text();
    assert!(
        before.contains("a call reads the result (assuming ub-free)"),
        "{before}"
    );
    open.analyse_program().expect("it surveys");
    assert_eq!(before, fresh(open));
}

/// The same body with no call to it: nothing says which register is its result.
#[test]
fn without_a_reading_call_the_result_stays_a_residual() {
    let program = || Literal::of_code(READ_AS_INTEGER, &[("f", BASE, 0x0a)]);
    let text = rendered(program());
    assert!(text.contains("return r2sleigh_residual_"), "{text}");
}

/// clang -O0's `double first(double *v)`: RAX holds the loaded pointer, and XMM0 the result reloaded
/// from the frame slot two paths stored it to; the caller stores it with `movsd [rsi], xmm0`.
const RELOADED_DOUBLE: &[u8] = &[
    0x55, // 1000 push rbp
    0x48, 0x89, 0xe5, // 1001 mov rbp, rsp
    0x48, 0x89, 0x7d, 0xf0, // 1004 mov [rbp - 16], rdi
    0x48, 0x8b, 0x45, 0xf0, // 1008 mov rax, [rbp - 16]
    0xf2, 0x0f, 0x10, 0x00, // 100c movsd xmm0, [rax]
    0xf2, 0x0f, 0x11, 0x45, 0xf8, // 1010 movsd [rbp - 8], xmm0
    0x48, 0x85, 0xff, // 1015 test rdi, rdi
    0x74, 0x0a, // 1018 je 0x1024
    0xf2, 0x0f, 0x10, 0x40, 0x08, // 101a movsd xmm0, [rax + 8]
    0xf2, 0x0f, 0x11, 0x45, 0xf8, // 101f movsd [rbp - 8], xmm0
    0xf2, 0x0f, 0x10, 0x45, 0xf8, // 1024 movsd xmm0, [rbp - 8]
    0x5d, // 1029 pop rbp
    0xc3, // 102a ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 102b padding
    0xe8, 0xcb, 0xff, 0xff, 0xff, // 1030 call 0x1000
    0xf2, 0x0f, 0x11, 0x06, // 1035 movsd [rsi], xmm0
    0xc3, // 1039 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 103a padding
];

/// Under `aa` the caller's read makes `first` a `double`, and the reload from its promoted frame slot
/// is that `double`; uncertified, `first` was declared `void` beside an assigned result.
#[test]
fn a_float_result_reloaded_from_the_frame_is_declared_at_its_type() {
    let program = Literal::of_code(
        RELOADED_DOUBLE,
        &[("first", BASE, 0x2b), ("caller", BASE + 0x30, 0x0a)],
    );
    let text = analysed_at(program, BASE + 0x30);
    assert!(text.contains("double first("), "{text}");
    assert!(!text.contains("void first("), "{text}");
}

/// AArch64: `f` is `mov x0, #7; fmov d0, #1.0; ret`, and `caller` is `bl f; str d0, [x1]; ret`.
const A64_READ_AS_DOUBLE: &[u8] = &[
    0xe0, 0x00, 0x80, 0xd2, // 1000 mov x0, #7
    0x00, 0x10, 0x6e, 0x1e, // 1004 fmov d0, #1.0
    0xc0, 0x03, 0x5f, 0xd6, // 1008 ret
    0x1f, 0x20, 0x03, 0xd5, // 100c nop
    0xfc, 0xff, 0xff, 0x97, // 1010 bl 0x1000
    0x20, 0x00, 0x00, 0xfd, // 1014 str d0, [x1]
    0xc0, 0x03, 0x5f, 0xd6, // 1018 ret
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03,
    0xd5, // 101c padding
];

/// AArch64's float result slot is all of q0; the double the caller reads under `aa` is its d0
/// lane. Typed at q0 the return was never certified, and legacy declared `f` `void`.
#[test]
fn an_aarch64_float_result_is_its_lane() {
    let program = Literal::of_code(
        A64_READ_AS_DOUBLE,
        &[("f", BASE, 0x0c), ("caller", BASE + 0x10, 0x0c)],
    )
    .in_aarch64();
    let text = analysed_at(program, BASE + 0x10);
    assert!(text.contains("double f("), "{text}");
    assert!(!text.contains("void f("), "{text}");
}

/// AArch64: `f` is `cbz x0, 1f; fmov d0, #1.0; b 2f; 1: movi d0, #0; 2: mov x0, #7; ret`, and
/// `caller` is `bl f; str d0, [x1]; ret`. Each write of d0 lifts to a write of the whole Z register.
const A64_MERGED_DOUBLE: &[u8] = &[
    0x60, 0x00, 0x00, 0xb4, // 1000 cbz x0, 0x100c
    0x00, 0x10, 0x6e, 0x1e, // 1004 fmov d0, #1.0
    0x02, 0x00, 0x00, 0x14, // 1008 b 0x1010
    0x00, 0xe4, 0x00, 0x2f, // 100c movi d0, #0
    0xe0, 0x00, 0x80, 0xd2, // 1010 mov x0, #7
    0xc0, 0x03, 0x5f, 0xd6, // 1014 ret
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, // 1018 padding
    0xf8, 0xff, 0xff, 0x97, // 1020 bl 0x1000
    0x20, 0x00, 0x00, 0xfd, // 1024 str d0, [x1]
    0xc0, 0x03, 0x5f, 0xd6, // 1028 ret
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03,
    0xd5, // 102c padding
];

/// The double `f` returns is the low lane of the Z register both paths write; returned whole, the
/// struct carrier was no `double`, and the C did not compile.
#[test]
fn an_aarch64_float_merged_in_its_vector_register_returns_its_lane() {
    let program = Literal::of_code(
        A64_MERGED_DOUBLE,
        &[("f", BASE, 0x18), ("caller", BASE + 0x20, 0x0c)],
    )
    .in_aarch64();
    let text = rendered(program);
    assert!(text.contains("double f("), "{text}");
    let body = &text[text.find("double f(").expect("the definition")..];
    let returned = body
        .lines()
        .find(|line| line.trim_start().starts_with("return "))
        .expect("a return");
    assert!(
        returned.contains("r2sleigh_float_from_bits_64(r2sleigh_bits_extract_256_64("),
        "{text}"
    );
}

/// `f` as above, `caller_a`: `call f; mov [rsi], eax; ret`, `caller_b`: `call f; movsd [rsi], xmm0; ret`.
const READ_TWO_WAYS: &[u8] = &[
    0x66, 0x0f, 0xef, 0xc0, // 1000 pxor xmm0, xmm0
    0xb8, 0x07, 0x00, 0x00, 0x00, // 1004 mov eax, 7
    0xc3, // 1009 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 100a padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x89, 0x06, // 1015 mov [rsi], eax
    0xc3, // 1017 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1018 padding
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0xf2, 0x0f, 0x11, 0x06, // 1025 movsd [rsi], xmm0
    0xc3, // 1029 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 102a padding
];

/// The program's calls disagree, so `f` itself proves no result; every call declares `f` as its own
/// header does (D62, W46), and the read of XMM0 is a residual.
#[test]
fn every_call_declares_the_callee_as_its_header_does() {
    let program = || {
        Literal::of_code(
            READ_TWO_WAYS,
            &[
                ("f", BASE, 0x0a),
                ("caller_a", BASE + 0x10, 0x08),
                ("caller_b", BASE + 0x20, 0x0a),
            ],
        )
    };
    let render = |at| {
        OpenProgram::of(program())
            .rendered(at)
            .expect("it renders")
            .response
            .output
            .into_text()
    };
    let (a, b, f) = (render(BASE + 0x10), render(BASE + 0x20), render(BASE));
    assert!(f.starts_with("r2sleigh_result_u64 f(void)"), "{f}");
    // Two carriers leave the call no contract (W46's named class): no caller types the result.
    assert!(!a.contains("double f("), "{a}");
    assert!(!b.contains("double f("), "{b}");
    assert!(b.contains("r2sleigh_residual"), "{b}");
}

/// `f` as above, `caller_a`: `call f; movss [rsi], xmm0; ret`, `caller_b`: `call f; movsd [rsi], xmm0; ret`.
const READ_AT_TWO_WIDTHS: &[u8] = &[
    0x66, 0x0f, 0xef, 0xc0, // 1000 pxor xmm0, xmm0
    0xb8, 0x07, 0x00, 0x00, 0x00, // 1004 mov eax, 7
    0xc3, // 1009 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 100a padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0xf3, 0x0f, 0x11, 0x06, // 1015 movss [rsi], xmm0
    0xc3, // 1019 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 101a padding
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0xf2, 0x0f, 0x11, 0x06, // 1025 movsd [rsi], xmm0
    0xc3, // 1029 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 102a padding
];

/// The calls read XMM0 as a `float` and as a `double`: no one width is the result, so `f` proves
/// none, where the widest read made it a `double` beside a call that reads a `float`.
#[test]
fn float_reads_at_two_widths_prove_no_result() {
    let program = || {
        Literal::of_code(
            READ_AT_TWO_WIDTHS,
            &[
                ("f", BASE, 0x0a),
                ("caller_a", BASE + 0x10, 0x0a),
                ("caller_b", BASE + 0x20, 0x0a),
            ],
        )
    };
    let f = rendered(program());
    assert!(!f.starts_with("double f("), "{f}");
    assert!(f.contains("return r2sleigh_residual_"), "{f}");
}

/// `f(x)` is `pxor xmm0, xmm0; mov rax, rdi; ret`; `caller_a`: `call f; mov [rsi], eax; ret`,
/// `caller_b`: `call f; movsd [rsi], xmm0; ret`.
const TAKES_ONE_READ_TWO_WAYS: &[u8] = &[
    0x66, 0x0f, 0xef, 0xc0, // 1000 pxor xmm0, xmm0
    0x48, 0x89, 0xf8, // 1004 mov rax, rdi
    0xc3, // 1007 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1008 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x89, 0x06, // 1015 mov [rsi], eax
    0xc3, // 1017 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1018 padding
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0xf2, 0x0f, 0x11, 0x06, // 1025 movsd [rsi], xmm0
    0xc3, // 1029 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 102a padding
];

/// `f` proves no result, so its callers declare it with the parameter type its own header states
/// and no other: an unauthorized merged signature is never what they are handed.
#[test]
fn callers_declare_a_two_carrier_body_as_its_header_does() {
    let program = || {
        Literal::of_code(
            TAKES_ONE_READ_TWO_WAYS,
            &[
                ("f", BASE, 0x08),
                ("caller_a", BASE + 0x10, 0x08),
                ("caller_b", BASE + 0x20, 0x0a),
            ],
        )
    };
    let f = rendered(program());
    assert!(f.contains("return r2sleigh_residual_u64("), "{f}");
    let header = f.lines().next().expect("a header");
    let (_, parameter) = header.split_once("f(").expect("f's header");
    let (ty, _) = parameter.rsplit_once(' ').expect("one named parameter");
    for at in [BASE + 0x10, BASE + 0x20] {
        let caller = OpenProgram::of(program())
            .rendered(at)
            .expect("it renders")
            .response
            .output
            .into_text();
        assert!(caller.contains(&format!(" f({ty});")), "{f}\n{caller}");
    }
}

/// clang's `double avg(...)` shape: `cvtsi2sd xmm0, edi; ret` writes only XMM0 and leaves RAX as
/// the caller left it, and the caller stores XMM0 with `movsd [rdi], xmm0`.
const ONLY_XMM0_WRITTEN: &[u8] = &[
    0xf2, 0x0f, 0x2a, 0xc7, // 1000 cvtsi2sd xmm0, edi
    0xc3, // 1004 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1005 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0xf2, 0x0f, 0x11, 0x07, // 1015 movsd [rdi], xmm0
    0xc3, // 1019 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 101a padding
];

/// RAX handed back as the caller left it is no result where every reading call reads XMM0: the
/// float register is, at the width the reads take. With no call, nothing says so.
#[test]
fn a_float_result_beside_an_untouched_integer_register_is_the_one_callers_read() {
    let program =
        |functions: &[(&'static str, u64, u64)]| Literal::of_code(ONLY_XMM0_WRITTEN, functions);
    let text = rendered(program(&[("f", BASE, 5), ("caller", BASE + 0x10, 0x0a)]));
    assert!(text.starts_with("double f("), "{text}");
    assert!(!text.contains("r2sleigh_residual"), "{text}");
    let unread = rendered(program(&[("f", BASE, 5)]));
    assert!(unread.contains("return r2sleigh_residual_"), "{unread}");
}

/// AArch64's `uint8_t narrow8(int q) { return q; }` at -O1 is a bare `ret`: x0 is both the argument
/// and the result, and `caller` is `bl f; str w0, [x1]; ret`.
const A64_RETURNS_ITS_ARGUMENT: &[u8] = &[
    0xc0, 0x03, 0x5f, 0xd6, // 1000 ret
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, // 1004 padding
    0xfc, 0xff, 0xff, 0x97, // 1010 bl 0x1000
    0x20, 0x00, 0x00, 0xb9, // 1014 str w0, [x1]
    0xc0, 0x03, 0x5f, 0xd6, // 1018 ret
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03,
    0xd5, // 101c padding
];

/// An argument register handed back untouched stays unproven where a call reads it: under
/// `-fipa-ra` a `void` callee that leaves x0 alone has the same bytes (result-side ADR, D228).
#[test]
fn an_argument_register_handed_back_untouched_stays_unproven_where_a_call_reads_it() {
    let program = |functions: &[(&'static str, u64, u64)]| {
        Literal::of_code(A64_RETURNS_ITS_ARGUMENT, functions).in_aarch64()
    };
    for functions in [
        &[("f", BASE, 4), ("caller", BASE + 0x10, 0x0c)][..],
        &[("f", BASE, 4)],
    ] {
        let text = rendered(program(functions));
        assert!(text.contains("unproven (EntryInput)"), "{text}");
        assert!(!text.contains("return (uint64_t)arg0;"), "{text}");
    }
}

/// AArch64 `fmov d0, #1.0; ret` hands x0 back untouched beside the float it writes, and a caller
/// `bl f; str w0, [x1]` reads x0: no write of x0 proves a result there.
const A64_FLOAT_BESIDE_ITS_ARGUMENT: &[u8] = &[
    0x00, 0x10, 0x6e, 0x1e, // 1000 fmov d0, #1.0
    0xc0, 0x03, 0x5f, 0xd6, // 1004 ret
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, // 1008 padding
    0xfc, 0xff, 0xff, 0x97, // 1010 bl 0x1000
    0x20, 0x00, 0x00, 0xb9, // 1014 str w0, [x1]
    0xc0, 0x03, 0x5f, 0xd6, // 1018 ret
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03,
    0xd5, // 101c padding
];

#[test]
fn an_argument_handed_back_beside_a_written_float_stays_unproven_where_a_call_reads_it() {
    let program = Literal::of_code(
        A64_FLOAT_BESIDE_ITS_ARGUMENT,
        &[("f", BASE, 8), ("caller", BASE + 0x10, 0x0c)],
    )
    .in_aarch64();
    let text = rendered(program);
    assert!(text.contains("unproven (EntryInput)"), "{text}");
    assert!(!text.contains("return (uint64_t)arg0;"), "{text}");
}

/// `mov rax, rdi; mov rdx, rsi; ret`, a 16-byte value returned in RDX:RAX, then
/// `call f; mov rax, rdx; ret`, which reads the high half and returns it.
const PAIR: &[u8] = &[
    0x48, 0x89, 0xf8, // 1000 mov rax, rdi
    0x48, 0x89, 0xf2, // 1003 mov rdx, rsi
    0xc3, // 1006 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1007 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x48, 0x89, 0xd0, // 1015 mov rax, rdx
    0xc3, // 1018 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1019 padding
];

/// A body that writes both result registers on every return, called by code that reads the second,
/// returns one 128-bit value; the caller reads its high half. With no call, it returns RAX alone.
#[test]
fn a_value_in_two_registers_is_one_result_where_callers_read_the_second() {
    let program = |functions: &[(&'static str, u64, u64)]| Literal::of_code(PAIR, functions);
    let both = [("f", BASE, 7), ("caller", BASE + 0x10, 9)];
    let f = rendered(program(&both));
    let caller = analysed_at(program(&both), BASE + 0x10);
    assert!(f.starts_with("r2sleigh_unproven_u128 f("), "{f}");
    assert!(f.contains("<< 64U"), "the high half above the low: {f}");
    assert!(!f.contains("r2sleigh_residual"), "{f}");
    assert!(
        caller.contains("r2sleigh_unproven_u128 f(r2sleigh_unproven_u64, r2sleigh_unproven_u64);"),
        "{caller}"
    );
    assert!(
        caller.contains(">> 64U"),
        "the high half read from the pair: {caller}"
    );
    assert!(!caller.contains("r2sleigh_residual"), "{caller}");
    let open = "the result's second register is open";
    assert!(!f.contains(open), "{f}");
    // No call reads it: the body's written RAX is unproven (D201).
    let alone = rendered(program(&[("f", BASE, 7)]));
    assert!(alone.starts_with("r2sleigh_result_u64 f("), "{alone}");
    assert!(
        alone.contains(open),
        "no call read decides the high half: {alone}"
    );
    // Before `aa`, the calls are read all the same (D573).
    assert_eq!(fresh(OpenProgram::of(program(&both))), f);
}

/// `mov rax, rdi; xor edx, edx; ret` writes RDX on every return, and `call f; ret` reads only RAX:
/// the result stays the one register, and the caller is unchanged.
const SCRATCH_SECOND: &[u8] = &[
    0x48, 0x89, 0xf8, // 1000 mov rax, rdi
    0x31, 0xd2, // 1003 xor edx, edx
    0xc3, // 1005 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1006 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0xc3, // 1015 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1016 padding
];

#[test]
fn a_second_register_no_caller_reads_is_no_half_of_the_result() {
    let functions = [("f", BASE, 6), ("caller", BASE + 0x10, 6)];
    // The caller returns RAX, a forwarded fate and no read, so RAX stays written, not proven.
    let f = rendered(Literal::of_code(SCRATCH_SECOND, &functions));
    assert!(f.starts_with("r2sleigh_result_u64 f("), "{f}");
    assert!(!f.contains("__uint128_t"), "{f}");
    let caller = OpenProgram::of(Literal::of_code(SCRATCH_SECOND, &functions))
        .rendered(BASE + 0x10)
        .expect("it renders")
        .response
        .output
        .into_text();
    assert!(!caller.contains("__uint128_t"), "{caller}");
    assert!(!caller.contains("r2sleigh_residual"), "{caller}");
}

/// `PAIR`'s `f`, and a caller `call f; jmp 1f; 1: mov rax, rdx; ret` whose read of RDX is past the
/// call's block.
const SECOND_READ_PAST_A_JUMP: &[u8] = &[
    0x48, 0x89, 0xf8, // 1000 mov rax, rdi
    0x48, 0x89, 0xf2, // 1003 mov rdx, rsi
    0xc3, // 1006 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1007 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0xeb, 0x00, // 1015 jmp 0x1017
    0x48, 0x89, 0xd0, // 1017 mov rax, rdx
    0xc3, // 101a ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 101b padding
];

/// The site's fate follows the caller past its block's end (D166): a read of the second register
/// behind a jump is a read, so the value spans both.
#[test]
fn a_second_register_read_past_the_call_s_block_is_half_of_the_result() {
    let functions = [("f", BASE, 7), ("caller", BASE + 0x10, 0x0b)];
    let f = rendered(Literal::of_code(SECOND_READ_PAST_A_JUMP, &functions));
    assert!(f.starts_with("r2sleigh_unproven_u128 f("), "{f}");
    assert!(
        f.contains("a call reads the result (assuming ub-free)"),
        "{f}"
    );
}

/// `f` sets EDX to 1 or 2 on two paths that meet before `mov rax, rdi; ret`, and `caller` is
/// `call f; mov rax, rdx; ret`.
const PAIR_THROUGH_A_MERGE: &[u8] = &[
    0x48, 0x85, 0xff, // 1000 test rdi, rdi
    0x74, 0x07, // 1003 je 0x100c
    0xba, 0x01, 0x00, 0x00, 0x00, // 1005 mov edx, 1
    0xeb, 0x05, // 100a jmp 0x1011
    0xba, 0x02, 0x00, 0x00, 0x00, // 100c mov edx, 2
    0x48, 0x89, 0xf8, // 1011 mov rax, rdi
    0xc3, // 1014 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1015 padding
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0x48, 0x89, 0xd0, // 1025 mov rax, rdx
    0xc3, // 1028 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1029 padding
];

/// A high half that reaches the return through a merge of two constants is still written on every
/// return: the merge keeps its sources, as the first register's does.
#[test]
fn a_high_half_merged_from_two_paths_is_half_of_the_result() {
    let functions = [("f", BASE, 0x15), ("caller", BASE + 0x20, 9)];
    let f = rendered(Literal::of_code(PAIR_THROUGH_A_MERGE, &functions));
    assert!(f.starts_with("r2sleigh_unproven_u128 f("), "{f}");
    assert!(!f.contains("r2sleigh_residual"), "{f}");
}

/// AArch64: `f` is `add x1, x0, #2; add x0, x0, #1; ret`, a value in X1:X0, and `caller` is
/// `bl f; mov x0, x1; ret`, which returns the high half.
const A64_PAIR: &[u8] = &[
    0x01, 0x08, 0x00, 0x91, // 1000 add x1, x0, #2
    0x00, 0x04, 0x00, 0x91, // 1004 add x0, x0, #1
    0xc0, 0x03, 0x5f, 0xd6, // 1008 ret
    0x1f, 0x20, 0x03, 0xd5, // 100c nop
    0xfc, 0xff, 0xff, 0x97, // 1010 bl 0x1000
    0xe0, 0x03, 0x01, 0xaa, // 1014 mov x0, x1
    0xc0, 0x03, 0x5f, 0xd6, // 1018 ret
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03,
    0xd5, // 101c padding
];

#[test]
fn an_aarch64_value_in_x1_x0_is_one_result_where_callers_read_x1() {
    let functions = [("f", BASE, 0x0c), ("caller", BASE + 0x10, 0x0c)];
    let program = || Literal::of_code(A64_PAIR, &functions).in_aarch64();
    let f = rendered(program());
    assert!(f.starts_with("r2sleigh_unproven_u128 f("), "{f}");
    assert!(!f.contains("r2sleigh_residual"), "{f}");
    let caller = analysed_at(program(), BASE + 0x10);
    assert!(caller.contains(">> 64U"), "{caller}");
    assert!(!caller.contains("r2sleigh_residual"), "{caller}");
}

/// `f` is `call g; ret`, and its call takes `g`'s EAX alone: RDX at `f`'s return is what `g` left
/// there, no value of `f`'s, so a caller reading RDX after `f` makes no pair of it.
const CLOBBERED_SECOND: &[u8] = &[
    0xe8, 0x1b, 0x00, 0x00, 0x00, // 1000 call 0x1020
    0xc3, // 1005 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1006 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x48, 0x89, 0xd0, // 1015 mov rax, rdx
    0xc3, // 1018 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1019 padding
    0x31, 0xd2, // 1020 xor edx, edx
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1022 mov eax, 1
    0xc3, // 1027 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1028 padding
];

/// `g` writes RDX on every return and `f` returns it on; `caller` reads RDX after `f`. Forwarded
/// through `f`'s boundary (D166), the read decides `g`'s pair, which `f` returns whole.
#[test]
fn a_pair_a_callee_returns_on_is_its_callers_pair() {
    let functions = [
        ("f", BASE, 6),
        ("caller", BASE + 0x10, 9),
        ("g", BASE + 0x20, 8),
    ];
    let f = rendered(Literal::of_code(CLOBBERED_SECOND, &functions));
    assert!(f.starts_with("r2sleigh_unproven_u128 f("), "{f}");
    assert!(f.contains("r2sleigh_unproven_u128 g(void);"), "{f}");
    assert!(!f.contains("second register is open"), "{f}");
}

/// `test rdi, rdi; sete dl; mov rax, rdi; ret`: DL over the caller's other seven bytes of RDX, as
/// clang -O1's `table_walk` leaves it. A caller reading RDX after `f` makes no half of it.
const BYTE_OVER_THE_CALLERS: &[u8] = &[
    0x48, 0x85, 0xff, // 1000 test rdi, rdi
    0x0f, 0x94, 0xc2, // 1003 sete dl
    0x48, 0x89, 0xf8, // 1006 mov rax, rdi
    0xc3, // 1009 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 100a padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x48, 0x89, 0xd0, // 1015 mov rax, rdx
    0xc3, // 1018 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1019 padding
];

#[test]
fn a_byte_written_over_the_callers_register_is_no_half_of_the_result() {
    let functions = [("f", BASE, 0x0a), ("caller", BASE + 0x10, 9)];
    let f = rendered(Literal::of_code(BYTE_OVER_THE_CALLERS, &functions));
    assert!(
        f.starts_with("r2sleigh_result_u64 f(r2sleigh_unproven_u64 arg0)"),
        "{f}"
    );
    assert!(!f.contains("second register is open"), "{f}");
}

/// `f` returns in RDX:RAX, and `caller` reaches it through a register the instruction before loads:
/// `lea rax, [rip + f]; call rax; mov rax, rdx; ret`.
const FOLDED_PAIR: &[u8] = &[
    0x48, 0x89, 0xf8, // 1000 mov rax, rdi
    0x48, 0x89, 0xf2, // 1003 mov rdx, rsi
    0xc3, // 1006 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1007 padding
    0x48, 0x8d, 0x05, 0xe9, 0xff, 0xff, 0xff, // 1010 lea rax, [rip - 0x17]
    0xff, 0xd0, // 1017 call rax
    0x48, 0x89, 0xd0, // 1019 mov rax, rdx
    0xc3, // 101c ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 101d padding
];

#[test]
fn a_call_the_walk_folds_is_a_call_whose_reads_count() {
    let functions = [("f", BASE, 7), ("caller", BASE + 0x10, 0x0d)];
    let f = rendered(Literal::of_code(FOLDED_PAIR, &functions));
    assert!(f.starts_with("r2sleigh_unproven_u128 f("), "{f}");
    let caller = analysed_at(Literal::of_code(FOLDED_PAIR, &functions), BASE + 0x10);
    assert!(caller.contains(">> 64U"), "{caller}");
    assert!(!caller.contains("r2sleigh_residual"), "{caller}");
}

/// `pxor xmm0, xmm0; mov eax, 7; ret`, then its one caller `call f; xor rax, rax; pxor xmm0, xmm0;
/// ret`, which writes both result registers before reading either. Eight bytes at 0x1020 and eight
/// at 0x1028 are left for another way into `f`.
const CLOSED: &[u8] = &[
    0x66, 0x0f, 0xef, 0xc0, // 1000 pxor xmm0, xmm0
    0xb8, 0x07, 0x00, 0x00, 0x00, // 1004 mov eax, 7
    0xc3, // 1009 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 100a padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x48, 0x31, 0xc0, // 1015 xor rax, rax
    0x66, 0x0f, 0xef, 0xc0, // 1018 pxor xmm0, xmm0
    0xc3, // 101c ret
    0x90, 0x90, 0x90, // 101d padding, as GNU ld lays it
    0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1020 other: ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1028 a word
];

fn closed() -> Literal {
    Literal::of_code(
        CLOSED,
        &[
            ("f", BASE, 0x0a),
            ("caller", BASE + 0x10, 0x0d),
            ("other", BASE + 0x20, 0x08),
        ],
    )
}

/// Every call writes RAX and XMM0 before reading either, but returns RDX as `f` left it to a caller
/// `other` names: no call proves the result unread (D166), and it is never void.
#[test]
fn a_result_a_call_returns_on_is_never_void_in_a_closed_world() {
    let mut program = closed();
    // 1020 lea rdi, [rip - 0x17] (0x1010); 1027 ret
    program.write(
        BASE + 0x20,
        &[0x48, 0x8d, 0x3d, 0xe9, 0xff, 0xff, 0xff, 0xc3],
    );
    let text = rendered(program);
    assert!(text.starts_with("r2sleigh_result_u64 f("), "{text}");
    assert!(!text.contains("closed-world"), "{text}");
    let before = fresh(OpenProgram::of(closed()));
    assert!(before.contains("return r2sleigh_residual_"), "{before}");
}

/// `f` as in `CLOSED`, then `caller`: `call f` (its result overwritten at once), a guard, and a
/// dispatch whose first arm is `call f; mov [rsi], eax; ret`, which reads EAX as the call left it.
const ARM_READ: &[u8] = &{
    let mut code = [0xcc_u8; 0x90];
    let runs: [(usize, &[u8]); 7] = [
        (
            0x00,
            &[0x66, 0x0f, 0xef, 0xc0, 0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3],
        ),
        (0x10, &[0xe8, 0xeb, 0xff, 0xff, 0xff, 0x48, 0x31, 0xc0]),
        (
            0x18,
            &[0x66, 0x0f, 0xef, 0xc0, 0x83, 0xff, 0x01, 0x77, 0x3f],
        ),
        (
            0x21,
            &[0x89, 0xff, 0xff, 0x24, 0xfd, 0x80, 0x10, 0x00, 0x00],
        ),
        (
            0x2a,
            &[0xe8, 0xd1, 0xff, 0xff, 0xff, 0x89, 0x06, 0xc3, 0xc3],
        ),
        (0x60, &[0xc3]),
        (
            0x80,
            &[0x2a, 0x10, 0, 0, 0, 0, 0, 0, 0x32, 0x10, 0, 0, 0, 0, 0, 0],
        ),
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

/// A call inside a dispatch's arm is a call the program makes: its read decides the result, as one
/// outside it would. The caller's body is the one `pdf` lists, not the walk that follows no table.
#[test]
fn a_call_in_a_switch_arm_reads_the_result_as_any_call_does() {
    let program = Literal::of_code(
        ARM_READ,
        &[("f", BASE, 0x0a), ("caller", BASE + 0x10, 0x52)],
    );
    let text = rendered(program);
    // Code at 0x1061 no body holds may call `f` too: the width is `f`'s own (R3, D721).
    assert!(text.starts_with("r2sleigh_unproven_u32 f("), "{text}");
    assert!(text.contains("a call reads the result"), "{text}");
    assert!(!text.contains("the result is unproven"), "{text}");
    assert!(!text.contains("r2sleigh_residual"), "{text}");
}

/// Another way into `f` is a reader the calls do not show: the result stays a residual.
#[test]
fn a_result_another_way_in_may_read_stays_a_residual() {
    let mut handed = closed();
    // 1020 lea rdi, [rip - 0x27] (0x1000); 1027 ret
    handed.write(
        BASE + 0x20,
        &[0x48, 0x8d, 0x3d, 0xd9, 0xff, 0xff, 0xff, 0xc3],
    );
    let mut tailed = closed();
    // 1020 jmp 0x1000
    tailed.write(BASE + 0x20, &[0xe9, 0xdb, 0xff, 0xff, 0xff]);
    let mut stored = closed();
    stored.write(BASE + 0x28, &0x1000u64.to_le_bytes());
    let mut unread = closed();
    // 1028 mov eax, 1; 102d ret: code in no function, which may call or name anything.
    unread.write(
        BASE + 0x28,
        &[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x90, 0x90],
    );
    let mut filler = closed();
    // 1028 call 0x1000; 102d jmp 0x101c: filler between bodies whose transfers reach known code,
    // and a call from it is a way in no index holds.
    filler.write(
        BASE + 0x28,
        &[0xe8, 0xd3, 0xff, 0xff, 0xff, 0xeb, 0xed, 0x90],
    );
    let exported = closed().declaring(r2abi::statement::Symbol {
        name: "f".into(),
        vaddr: BASE,
        size: 0x0a,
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
    for (way, program) in [
        ("handed", handed),
        ("tail-called", tailed),
        ("stored", stored),
        ("in code no body holds", unread),
        ("called from filler", filler),
        ("exported", exported),
    ] {
        let text = rendered(program);
        assert!(text.contains("return r2sleigh_residual_"), "{way}: {text}");
    }
}

/// `f` writes EAX, XMM0 and EDX; `caller` overwrites the first two after `call f` and, on one path
/// past the call's block, stores RDX: a read of the second register no in-block scan sees.
const SECOND_READ_LATER: &[u8] = &[
    0x66, 0x0f, 0xef, 0xc0, // 1000 pxor xmm0, xmm0
    0xb8, 0x07, 0x00, 0x00, 0x00, // 1004 mov eax, 7
    0xba, 0x03, 0x00, 0x00, 0x00, // 1009 mov edx, 3
    0xc3, // 100e ret
    0x90, // 100f padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x31, 0xc0, // 1015 xor eax, eax
    0x66, 0x0f, 0xef, 0xc0, // 1017 pxor xmm0, xmm0
    0x85, 0xc9, // 101b test ecx, ecx
    0x74, 0x03, // 101d jz 0x1022
    0x48, 0x89, 0x16, // 101f mov [rsi], rdx
    0xc3, // 1022 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90, // 1023 padding
];

/// A second result register a later block reads keeps the result: the closed world needs every
/// register the body writes overwritten before any read.
#[test]
fn a_second_register_read_past_the_call_s_block_keeps_the_result() {
    let program = Literal::of_code(
        SECOND_READ_LATER,
        &[("f", BASE, 0x0f), ("caller", BASE + 0x10, 0x13)],
    );
    let text = rendered(program);
    assert!(!text.starts_with("void f("), "{text}");
}

/// `f` is `test edi, edi; jne g; mov eax, 1; ret`, and `g` is `mov eax, 2; ret`.
const CONDITIONAL_TAIL: &[u8] = &[
    0x85, 0xff, // 1000 test edi, edi
    0x0f, 0x85, 0x08, 0x00, 0x00, 0x00, // 1002 jne 0x1010
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1008 mov eax, 1
    0xc3, // 100d ret
    0x90, 0x90, // 100e padding
    0xb8, 0x02, 0x00, 0x00, 0x00, // 1010 mov eax, 2
    0xc3, // 1015 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1016 padding
];

/// No call-site contract names a conditional tail jump, so its arm has no result: the function
/// refuses rather than return what EAX held before the branch.
#[test]
fn a_conditional_tail_jump_returns_nothing_from_before_the_branch() {
    let functions = [("f", BASE, 0x0e), ("g", BASE + 0x10, 6)];
    let f = rendered(Literal::of_code(CONDITIONAL_TAIL, &functions));
    assert!(f.contains("r2sleigh refused f"), "{f}");
}

/// Cold, the caller's read of XMM0 decides `f`'s result as under `aa` (D573): the call assigns it.
#[test]
fn a_cold_caller_reads_the_float_result_its_read_decides() {
    let program = Literal::of_code(
        ONLY_XMM0_WRITTEN,
        &[("f", BASE, 5), ("caller", BASE + 0x10, 0x0a)],
    );
    let text = OpenProgram::of(program)
        .rendered(BASE + 0x10)
        .expect("it renders")
        .response
        .output
        .into_text();
    assert!(text.contains("double f("), "{text}");
    assert!(text.contains("r2sleigh_float_to_bits_64(f("), "{text}");
}

/// AArch64 `f`: `ldr d0, [x0]; ret`, which hands back x0 (its argument) untouched and writes d0;
/// `caller`: `bl f; str d0, [x1]; ret`.
const A64_FLOAT_BESIDE_A_HANDED_BACK_ARGUMENT: &[u8] = &[
    0x00, 0x00, 0x40, 0xfd, // 1000 ldr d0, [x0]
    0xc0, 0x03, 0x5f, 0xd6, // 1004 ret
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, // 1008 padding
    0xfc, 0xff, 0xff, 0x97, // 1010 bl 0x1000
    0x20, 0x00, 0x00, 0xfd, // 1014 str d0, [x1]
    0xc0, 0x03, 0x5f, 0xd6, // 1018 ret
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5,
    0x1f, 0x20, 0x03, 0xd5, // 101c padding
];

/// The integer register holds the argument the body was entered with and the float one what it
/// wrote: the calls read d0, so the result is the double (review.c `avg` on AArch64).
#[test]
fn an_aarch64_float_beside_a_handed_back_argument_is_the_result_callers_read() {
    let functions = [("f", BASE, 0x08), ("caller", BASE + 0x10, 0x0c)];
    let f = rendered(
        Literal::of_code(A64_FLOAT_BESIDE_A_HANDED_BACK_ARGUMENT, &functions).in_aarch64(),
    );
    assert!(f.starts_with("double f("), "{f}");
}

/// `f` at `BASE` (`pxor xmm0, xmm0; mov eax, 7; ret` writes both, or `mov eax, 7; ret` leaves XMM0),
/// then `caller`: `call f; call sqrt; ret`, `sqrt` at the import stub.
fn handed_to_sqrt(writes_xmm0: bool) -> &'static [u8] {
    let mut code = vec![0xccu8; 0xa0];
    let f: &[u8] = match writes_xmm0 {
        true => &[0x66, 0x0f, 0xef, 0xc0, 0xb8, 0x07, 0, 0, 0, 0xc3],
        false => &[0xb8, 0x07, 0, 0, 0, 0xc3],
    };
    code[..f.len()].copy_from_slice(f);
    let caller = [
        0x48, 0x83, 0xec, 0x08, // 1010 sub rsp, 8
        0xe8, 0xe7, 0xff, 0xff, 0xff, // 1014 call 0x1000
        0xe8, 0x72, 0x00, 0x00, 0x00, // 1019 call 0x1090: sqrt
        0x48, 0x83, 0xc4, 0x08, // 101e add rsp, 8
        0xc3, // 1022 ret
    ];
    code[0x10..0x10 + caller.len()].copy_from_slice(&caller);
    code[0x90..0x96].copy_from_slice(&[0xff, 0x25, 0x02, 0x00, 0x00, 0x00]);
    Box::leak(code.into_boxed_slice())
}

/// D228: `sqrt`'s cited `double` parameter reads XMM0 at the call, so the `f` before it returns
/// a `double` its caller hands on.
#[test]
fn a_cited_float_parameter_after_a_call_that_writes_xmm0_reads_its_result() {
    let functions = [("f", BASE, 0x0a), ("caller", BASE + 0x10, 0x13)];
    let program = Literal::of_code(handed_to_sqrt(true), &functions).importing("sqrt");
    let f = rendered(program);
    assert!(f.starts_with("double f("), "{f}");
}

/// A callee that leaves XMM0 as found hands `sqrt` its caller's bytes: no `double` of its own.
#[test]
fn a_cited_float_parameter_after_a_call_that_passes_xmm0_reads_no_result_of_it() {
    let functions = [("f", BASE, 0x06), ("caller", BASE + 0x10, 0x13)];
    let program = Literal::of_code(handed_to_sqrt(false), &functions).importing("sqrt");
    let f = rendered(program);
    assert!(!f.starts_with("double f("), "{f}");
}

/// `sqrtf`'s cited `float` reads XMM0's low four bytes: `f` is no `double`.
#[test]
fn a_cited_float_parameter_reads_only_its_own_width() {
    let functions = [("f", BASE, 0x0a), ("caller", BASE + 0x10, 0x13)];
    let program = Literal::of_code(handed_to_sqrt(true), &functions).importing("sqrtf");
    let f = rendered(program);
    assert!(!f.starts_with("double f("), "{f}");
}

/// grep O2-noinline `0x9570`'s shape (D458): `g` returns XMM0 as entered at one `ret` and after
/// `error(0, errnum, "x")` at the other; `caller` calls `g`, stores XMM0 and EAX, then tails to `g`.
fn calling_and_tailing_a_handed_back_float() -> &'static [u8] {
    let mut code = vec![0x90u8; 0x100];
    let g = [
        0x85, 0xff, // 1000 test edi, edi
        0x75, 0x01, // 1002 jne 0x1005
        0xc3, // 1004 ret
        0x89, 0xfe, // 1005 mov esi, edi
        0x48, 0x8d, 0x15, 0xa2, 0x00, 0x00, 0x00, // 1007 lea rdx, [rip + 0xa2]: "x"
        0x31, 0xff, // 100e xor edi, edi
        0x31, 0xc0, // 1010 xor eax, eax
        0xe8, 0x79, 0x00, 0x00, 0x00, // 1012 call 0x1090: error
        0xc3, // 1017 ret
    ];
    code[..g.len()].copy_from_slice(&g);
    let caller = [
        0x53, // 1020 push rbx
        0x48, 0x89, 0xf3, // 1021 mov rbx, rsi
        0xbf, 0x01, 0x00, 0x00, 0x00, // 1024 mov edi, 1
        0xe8, 0xd2, 0xff, 0xff, 0xff, // 1029 call 0x1000
        0xf2, 0x0f, 0x11, 0x03, // 102e movsd [rbx], xmm0
        0x89, 0x43, 0x08, // 1032 mov [rbx + 8], eax
        0xbf, 0x02, 0x00, 0x00, 0x00, // 1035 mov edi, 2
        0x5b, // 103a pop rbx
        0xe9, 0xc0, 0xff, 0xff, 0xff, // 103b jmp 0x1000
    ];
    code[0x20..0x20 + caller.len()].copy_from_slice(&caller);
    code[0x90..0x96].copy_from_slice(&common::JUMP_STUB);
    code[0xb0..0xb2].copy_from_slice(b"x\0");
    Box::leak(code.into_boxed_slice())
}

/// A float lane holding only entry bytes or calls' leftovers states no result (D458): the extern
/// is `g`'s header, and the XMM0 and EAX the caller stores are no value of `g`.
#[test]
fn a_call_to_an_unwritten_float_lane_keeps_the_callees_header() {
    let functions = [("g", BASE, 0x18), ("caller", BASE + 0x20, 0x20)];
    let program = Literal::of_code(calling_and_tailing_a_handed_back_float(), &functions)
        .with_data_after(BASE + 0xb0)
        .importing("error")
        .running_on(common::GLIBC);
    let mut open = OpenProgram::of(program);
    open.analyse_program().expect("it surveys");
    let render = |open: &mut OpenProgram<Literal>, at| {
        let rendering = open.rendered(at).expect("it renders");
        rendering.response.output.into_text()
    };
    let (caller, g) = (render(&mut open, BASE + 0x20), render(&mut open, BASE));
    assert_extern_is_header(&caller, &g, "g");
    assert!(!caller.contains("double"), "{caller}");
    assert!(!caller.contains("= g("), "{caller}");
}

/// Asserts `caller`'s extern of `name` spells the result and parameter types of `callee`'s header.
fn assert_extern_is_header(caller: &str, callee: &str, name: &str) {
    let named = format!(" {name}(");
    let header = callee
        .lines()
        .find(|line| line.contains(&named))
        .expect("a header");
    let header = header.trim_end_matches(['{', ' ']).trim();
    let header = header.split_once(&named).expect("a name");
    let extern_ = caller
        .lines()
        .find(|line| line.contains(&named) && line.trim_end().ends_with(");"));
    let extern_ = extern_.expect("an extern").trim().trim_end_matches(';');
    let extern_ = extern_.split_once(&named).expect("a name");
    let types = |parameters: &str| -> Vec<String> {
        let inner = parameters.trim_end_matches(')');
        let first = |one: &str| one.split_whitespace().next().unwrap_or_default().to_owned();
        inner.split(", ").map(first).collect()
    };
    assert_eq!(
        header.0,
        extern_.0.trim_start_matches("extern ").trim(),
        "{caller}\n{callee}"
    );
    assert_eq!(types(header.1), types(extern_.1), "{caller}\n{callee}");
}

/// `g` as in `calling_and_tailing_a_handed_back_float`; `h`: `mov edi, 2; jmp g`; `caller`: `call h`,
/// then stores XMM0 and EAX.
fn calling_a_forwarder_of_a_handed_back_float() -> &'static [u8] {
    let mut code = calling_and_tailing_a_handed_back_float().to_vec();
    code[0x20..0x60].fill(0x90);
    let h = [
        0xbf, 0x02, 0x00, 0x00, 0x00, // 1020 mov edi, 2
        0xe9, 0xd6, 0xff, 0xff, 0xff, // 1025 jmp 0x1000
    ];
    code[0x20..0x20 + h.len()].copy_from_slice(&h);
    let caller = [
        0x53, // 1040 push rbx
        0x48, 0x89, 0xf3, // 1041 mov rbx, rsi
        0xbf, 0x01, 0x00, 0x00, 0x00, // 1044 mov edi, 1
        0xe8, 0xd2, 0xff, 0xff, 0xff, // 1049 call 0x1020
        0xf2, 0x0f, 0x11, 0x03, // 104e movsd [rbx], xmm0
        0x89, 0x43, 0x08, // 1052 mov [rbx + 8], eax
        0x5b, // 1055 pop rbx
        0xc3, // 1056 ret
    ];
    code[0x40..0x40 + caller.len()].copy_from_slice(&caller);
    Box::leak(code.into_boxed_slice())
}

/// A forwarder whose tail's callee holds no value keeps result carriers (D525): the tail callee's
/// lanes are the forwarder's at its return, so `caller`'s extern of `h` is `h`'s own header.
#[test]
fn a_call_to_a_forwarder_whose_tail_holds_no_value_keeps_its_header() {
    let functions = [
        ("g", BASE, 0x18),
        ("h", BASE + 0x20, 0x0a),
        ("caller", BASE + 0x40, 0x17),
    ];
    let program = Literal::of_code(calling_a_forwarder_of_a_handed_back_float(), &functions)
        .with_data_after(BASE + 0xb0)
        .importing("error")
        .running_on(common::GLIBC);
    let mut open = OpenProgram::of(program);
    open.analyse_program().expect("it surveys");
    let mut render = |at| {
        let rendering = open.rendered(at).expect("it renders");
        rendering.response.output.into_text()
    };
    let (caller, h) = (render(BASE + 0x40), render(BASE + 0x20));
    assert_extern_is_header(&caller, &h, "h");
    assert!(!caller.contains("= h("), "{caller}");
}

/// `g` as in `calling_and_tailing_a_handed_back_float`; `h` returns `k`'s EAX where `edi` is 1, the
/// caller's RAX where it is 0, else `mov edi, 2; jmp g`; `caller`: `mov edi, 1; call h; xor eax, eax`.
fn calling_a_forwarder_with_a_direct_return() -> &'static [u8] {
    let mut code = calling_a_forwarder_of_a_handed_back_float().to_vec();
    code[0x20..0x70].fill(0x90);
    let h = [
        0x85, 0xff, // 1020 test edi, edi
        0x74, 0x0b, // 1022 je 0x102f
        0x83, 0xff, 0x01, // 1024 cmp edi, 1
        0x75, 0x07, // 1027 jne 0x1030
        0xe8, 0x32, 0x00, 0x00, 0x00, // 1029 call 0x1060
        0xc3, // 102e ret
        0xc3, // 102f ret
        0xbf, 0x02, 0x00, 0x00, 0x00, // 1030 mov edi, 2
        0xe9, 0xc6, 0xff, 0xff, 0xff, // 1035 jmp 0x1000
    ];
    code[0x20..0x20 + h.len()].copy_from_slice(&h);
    let caller = [
        0xbf, 0x01, 0x00, 0x00, 0x00, // 1040 mov edi, 1
        0xe8, 0xd6, 0xff, 0xff, 0xff, // 1045 call 0x1020
        0x31, 0xc0, // 104a xor eax, eax
        0xc3, // 104c ret
    ];
    code[0x40..0x40 + caller.len()].copy_from_slice(&caller);
    code[0x60..0x66].copy_from_slice(&[0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3]); // 1060 k: mov eax, 7; ret
    Box::leak(code.into_boxed_slice())
}

/// grep O2-noinline `fcn_9670`'s shape (D525): a direct return writes EAX beside a tail whose callee
/// holds no value, and no call reads it; the integer lane stays open, so the extern's result is `h`'s.
#[test]
fn a_forwarder_returning_a_value_beside_its_tail_keeps_its_result_type() {
    let functions = [
        ("g", BASE, 0x18),
        ("h", BASE + 0x20, 0x1a),
        ("caller", BASE + 0x40, 0x0d),
        ("k", BASE + 0x60, 0x06),
    ];
    let program = Literal::of_code(calling_a_forwarder_with_a_direct_return(), &functions)
        .with_data_after(BASE + 0xb0)
        .importing("error")
        .running_on(common::GLIBC);
    let mut open = OpenProgram::of(program);
    open.analyse_program().expect("it surveys");
    let mut render = |at| {
        let rendering = open.rendered(at).expect("it renders");
        rendering.response.output.into_text()
    };
    let (caller, h) = (render(BASE + 0x40), render(BASE + 0x20));
    let header = h
        .lines()
        .find(|line| line.contains(" h("))
        .expect("a header");
    let extern_ = caller
        .lines()
        .find(|line| line.contains(" h("))
        .expect("an extern");
    let result = |line: &str| line.trim().split_once(" h(").expect("a name").0.to_owned();
    assert_eq!(result(header), result(extern_), "{caller}\n{h}");
    assert!(header.starts_with("r2sleigh_result_u"), "{h}");
}

/// hashes -O0 `pearson`'s shape: `f` is `movzx eax, byte [rdi]; ret`; the caller at 0x1010 reads AL
/// alone, and, from 0x1020, a second caller may read EAX (`mov [rsi], eax`).
const READ_AS_BYTE: &[u8] = &[
    0x0f, 0xb6, 0x07, // 1000 movzx eax, byte [rdi]
    0xc3, // 1003 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1004 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x88, 0x06, // 1015 mov [rsi], al
    0xc3, // 1017 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1018 padding
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0x89, 0x06, // 1025 mov [rsi], eax
    0xc3, // 1027 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1028 padding
];

/// `READ_AS_BYTE`'s first caller alone, which reads AL: hashes -O0 `pearson` and its `main`.
const READ_AS_BYTE_ONCE: &[u8] = &[
    0x0f, 0xb6, 0x07, // 1000 movzx eax, byte [rdi]
    0xc3, // 1003 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1004 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x88, 0x06, // 1015 mov [rsi], al
    0xc3, // 1017 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1018 padding
];

/// `f`'s header line, rendered after `aa`.
fn header_of_f(program: Literal) -> String {
    let text = rendered(program);
    let header = text
        .lines()
        .find(|line| line.contains(" f("))
        .map(str::to_owned);
    header.unwrap_or(text)
}

/// Every way in reads AL of a body that writes EAX zero-extended: the body's 32 bits are exact for
/// a reader of any width, the read's own width states nothing (R3, D721).
#[test]
fn a_result_read_narrower_than_its_body_writes_is_the_bodys_width() {
    let functions = [("f", BASE, 0x04), ("caller", BASE + 0x10, 0x08)];
    let text = rendered(Literal::of_code(READ_AS_BYTE_ONCE, &functions));
    assert!(text.starts_with("r2sleigh_unproven_u32 f("), "{text}");
    assert!(!text.contains("the result is unproven"), "{text}");
}

/// Two ways in read AL and EAX of a body that writes EAX: the body's width, not the widest read's (R3).
#[test]
fn readers_of_two_widths_take_the_bodys_width() {
    let functions = [
        ("f", BASE, 0x04),
        ("caller", BASE + 0x10, 0x08),
        ("other", BASE + 0x20, 0x08),
    ];
    let header = header_of_f(Literal::of_code(READ_AS_BYTE, &functions));
    assert!(header.starts_with("r2sleigh_unproven_u32 f("), "{header}");
}

/// rv -O0 `fcn_1521`'s shape: `f`'s result is what an indirect call left (`call rdi`); its caller
/// stores RAX.
const READ_AFTER_INDIRECT: &[u8] = &[
    0x48, 0x83, 0xec, 0x08, // 1000 sub rsp, 8
    0xff, 0xd7, // 1004 call rdi
    0x48, 0x83, 0xc4, 0x08, // 1006 add rsp, 8
    0xc3, // 100a ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 100b padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x48, 0x89, 0x01, // 1015 mov [rcx], rax
    0xc3, // 1018 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1019 padding
];

/// A read result the body leaves unproven is still read: the clause spells the decision, never
/// the unproven cause (D721).
#[test]
fn a_read_result_left_unproven_says_a_call_reads_it() {
    let functions = [("f", BASE, 0x0b), ("caller", BASE + 0x10, 0x09)];
    let text = rendered(Literal::of_code(READ_AFTER_INDIRECT, &functions));
    assert!(text.contains("the result is unproven ("), "{text}");
    assert!(
        text.contains("; a call reads the result (assuming ub-free)"),
        "{text}"
    );
    assert!(!text.contains("no call reads the result"), "{text}");
}

/// The byte read, then `lea rax, [rip + f]; mov [rdx], rax`: a way in other than a call may read more.
const READ_AS_BYTE_AND_TAKEN: &[u8] = &[
    0x0f, 0xb6, 0x07, // 1000 movzx eax, byte [rdi]
    0xc3, // 1003 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1004 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x88, 0x06, // 1015 mov [rsi], al
    0x48, 0x8d, 0x05, 0xe2, 0xff, 0xff, 0xff, // 1017 lea rax, [rip - 0x1e]
    0x48, 0x89, 0x02, // 101e mov [rdx], rax
    0xc3, // 1021 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1022 padding
];

/// A way in that is not a call the program shows reads no other width: the body's decides (R3, D721).
#[test]
fn a_result_whose_ways_in_are_not_all_known_is_the_bodys_width() {
    let functions = [("f", BASE, 0x04), ("caller", BASE + 0x10, 0x12)];
    let text = rendered(Literal::of_code(READ_AS_BYTE_AND_TAKEN, &functions));
    assert!(text.starts_with("r2sleigh_unproven_u32 f("), "{text}");
    assert!(!text.contains("the result is unproven"), "{text}");
}

/// `f` is `lea rax, [rdi + 8]; ret`, and its one caller stores all of RAX.
const READ_AS_WORD: &[u8] = &[
    0x48, 0x8d, 0x47, 0x08, // 1000 lea rax, [rdi + 8]
    0xc3, // 1004 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1005 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x48, 0x89, 0x06, // 1015 mov [rsi], rax
    0xc3, // 1018 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1019 padding
];

/// A pointer-wide result no caller dereferences is a 64-bit word: exact by width, silent on whether
/// it is a pointer, and of no sign (R3, D721).
#[test]
fn a_pointer_wide_result_no_evidence_types_is_a_word() {
    let functions = [("f", BASE, 0x05), ("caller", BASE + 0x10, 0x09)];
    let text = rendered(Literal::of_code(READ_AS_WORD, &functions));
    assert!(text.starts_with("r2sleigh_unproven_u64 f("), "{text}");
    assert!(!text.contains("the result is unproven"), "{text}");
}
