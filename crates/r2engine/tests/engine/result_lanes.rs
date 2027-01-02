//! Per-lane fates at a call (doc/adr-call-boundary.md, "S16 as built"; D212, W46): what passes is the
//! caller's own, and a lane the callee's unproven result may be in is never void.

use crate::common;

use common::{BASE, Literal};
use r2engine::program::OpenProgram;

/// `pass` writes nothing; `some_paths` writes EAX on one path; `both` writes EAX and XMM0. The rest
/// call or tail to them, or through RSI; `fwd_*` restore RAX around the call (`push rax`, `pop rax`).
const LANES: &[u8] = &[
    0xc3, // 1000 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xb8,
    0x07, 0x00, 0x00, 0x00, // 1010 mov eax, 0x7
    0xeb, 0xe9, // 1015 jmp 0x1000
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xb8, 0x07, 0x00, 0x00,
    0x00, // 1020 mov eax, 0x7
    0xe8, 0xd6, 0xff, 0xff, 0xff, // 1025 call 0x1000
    0xc3, // 102a ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xeb, 0xce, // 1030 jmp 0x1000
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xf2, 0x0f,
    0x58, 0xc1, // 1040 addsd xmm0, xmm1
    0xeb, 0xba, // 1044 jmp 0x1000
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x85,
    0xff, // 1050 test edi, edi
    0x74, 0x05, // 1052 je 0x1059
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1054 mov eax, 0x1
    0xc3, // 1059 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xb8, 0x07, 0x00, 0x00, 0x00, // 1060 mov eax, 0x7
    0xe8, 0xe6, 0xff, 0xff, 0xff, // 1065 call 0x1050
    0xc3, // 106a ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xb8, 0x07, 0x00, 0x00, 0x00, // 1070 mov eax, 0x7
    0xff, 0xd6, // 1075 call rsi
    0xc3, // 1077 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x50, // 1080 push rax
    0xff, 0xd6, // 1081 call rsi
    0x58, // 1083 pop rax
    0xc3, // 1084 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xe8, 0xeb, 0xff, 0xff,
    0xff, // 1090 call 0x1080
    0xf2, 0x0f, 0x11, 0x07, // 1095 movsd qword ptr [rdi], xmm0
    0xc3, // 1099 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xb8, 0x08, 0x00, 0x00, 0x00, // 10a0 mov eax, 0x8
    0xf2, 0x0f, 0x58, 0xc1, // 10a5 addsd xmm0, xmm1
    0xc3, // 10a9 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xe8, 0xeb, 0xff, 0xff, 0xff, // 10b0 call 0x10a0
    0xc3, // 10b5 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x50, // 10c0 push rax
    0xe8, 0xda, 0xff, 0xff, 0xff, // 10c1 call 0x10a0
    0x58, // 10c6 pop rax
    0xc3, // 10c7 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x31, 0xc0, // 10d0 xor eax, eax
    0x83, 0xff, 0x05, // 10d2 cmp edi, 0x5
    0x0f, 0x9c, 0xc0, // 10d5 setl al
    0xc3, // 10d8 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xbf, 0x03, 0x00, 0x00,
    0x00, // 10e0 mov edi, 0x3
    0xe8, 0xe6, 0xff, 0xff, 0xff, // 10e5 call 0x10d0
    0xc3, // 10ea ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

const FUNCTIONS: &[(&str, u64, u64)] = &[
    ("pass", BASE, 0x01),
    ("tail_kept", BASE + 0x10, 0x07),
    ("call_kept", BASE + 0x20, 0x0b),
    ("tail_entry", BASE + 0x30, 0x02),
    ("tail_float", BASE + 0x40, 0x06),
    ("some_paths", BASE + 0x50, 0x0a),
    ("call_some", BASE + 0x60, 0x0b),
    ("indirect", BASE + 0x70, 0x08),
    ("fwd_float", BASE + 0x80, 0x05),
    ("reads_fwd", BASE + 0x90, 0x0a),
    ("both", BASE + 0xa0, 0x0a),
    ("calls_both", BASE + 0xb0, 0x06),
    ("fwd_both", BASE + 0xc0, 0x08),
];

fn cold(at: u64) -> String {
    let rendered = OpenProgram::of(Literal::of_code(LANES, FUNCTIONS)).rendered(at);
    rendered.expect("it renders").response.output.into_text()
}

fn analysed(at: u64) -> String {
    let mut open = OpenProgram::of(Literal::of_code(LANES, FUNCTIONS));
    open.analyse_program().expect("it surveys");
    let rendered = open.rendered(at).expect("it renders");
    rendered.response.output.into_text()
}

/// `mov eax, 7; call pass; ret`: `pass` leaves RAX as found, so the 7 is what `call_kept` returns.
#[test]
fn a_call_that_passes_the_lane_keeps_the_callers_bytes() {
    let text = cold(BASE + 0x20);
    assert!(text.contains("return r2sleigh_carrier_u32(7);"), "{text}");
    assert!(text.contains("r2sleigh_result_u64 pass(void);"), "{text}");
}

/// A callee that writes EAX on one path only defines it at the call: the 7 is not returned.
#[test]
fn a_callee_that_leaves_the_lane_on_some_paths_only_defines_it() {
    let text = cold(BASE + 0x60);
    assert!(!text.contains("carrier_u64(7)"), "{text}");
    assert!(!text.starts_with("void "), "{text}");
}

/// An indirect target passes nothing: the 7 before `call rsi` is not the result.
#[test]
fn an_indirect_target_never_passes() {
    let text = cold(BASE + 0x70);
    assert!(!text.contains("carrier_u64(7)"), "{text}");
    assert!(!text.starts_with("void "), "{text}");
}

/// `jmp pass` hands back the caller's own lanes: XMM0's entry byte, EntryInput, never void.
#[test]
fn an_entry_lane_across_a_passing_tail_is_entry_input() {
    let text = cold(BASE + 0x30);
    assert!(text.contains("EntryInput"), "{text}");
    assert!(!text.starts_with("void "), "{text}");
}

/// `addsd xmm0, xmm1; jmp pass`: the written float reaches the return through the tail.
#[test]
fn a_float_written_before_a_passing_tail_is_never_void() {
    for text in [cold(BASE + 0x40), analysed(BASE + 0x40)] {
        assert!(!text.starts_with("void "), "{text}");
    }
}

/// `push rax; call rsi; pop rax; ret`, whose caller reads XMM0: the indirect callee's XMM0 is handed
/// back (ldb's `p_ldb_forward_b`), so the function is no void one, cold or under `aa`.
#[test]
fn a_float_an_unstated_call_leaves_is_never_void() {
    for text in [cold(BASE + 0x80), analysed(BASE + 0x80)] {
        assert!(!text.starts_with("void "), "{text}");
    }
}

/// `both` writes RAX and XMM0: a call states RAX as its header does (W46), XMM0 stays a lane its
/// result may be in, the doubles read into it are parameters (D694), `fwd_both` is no void one.
#[test]
fn a_callee_with_two_written_lanes_mints_a_call_and_its_float_forwarder_is_not_void() {
    let header = cold(BASE + 0xa0);
    let header = header
        .lines()
        .find(|line| line.contains("both("))
        .expect("a header");
    let types = common::parameters(header)
        .into_iter()
        .map(|(ty, _)| ty)
        .collect::<Vec<_>>();
    assert_eq!(types, ["double", "double"], "{header}");
    let (result, _) = header.split_once(" both(").expect("a name");
    let caller = cold(BASE + 0xb0);
    let declared = format!("    {result} both({});", types.join(", "));
    assert!(caller.lines().any(|line| line == declared), "{caller}");
    for text in [cold(BASE + 0xc0), analysed(BASE + 0xc0)] {
        assert!(!text.starts_with("void "), "{text}");
    }
}

/// `two` writes XMM0 and XMM1 from its arguments and `reads_two` adds both after the call; `one`
/// writes XMM0 alone and `reads_one` doubles it.
const GROUPS: &[u8] = &[
    0x66, 0x0f, 0xef, 0xc0, // 1000 pxor xmm0, xmm0
    0xf2, 0x48, 0x0f, 0x2a, 0xc7, // 1004 cvtsi2sd xmm0, rdi
    0x66, 0x0f, 0xef, 0xc9, // 1009 pxor xmm1, xmm1
    0xf2, 0x48, 0x0f, 0x2a, 0xce, // 100d cvtsi2sd xmm1, rsi
    0xc3, // 1012 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1013
    0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
    0xe8, 0xd7, 0xff, 0xff, 0xff, // 1024 call 0x1000
    0xf2, 0x0f, 0x58, 0xc1, // 1029 addsd xmm0, xmm1
    0x48, 0x83, 0xc4, 0x08, // 102d add rsp, 8
    0xc3, // 1031 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1032
    0x66, 0x0f, 0xef, 0xc0, // 1040 pxor xmm0, xmm0
    0xf2, 0x48, 0x0f, 0x2a, 0xc7, // 1044 cvtsi2sd xmm0, rdi
    0xc3, // 1049 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 104a
    0x48, 0x83, 0xec, 0x08, // 1050 sub rsp, 8
    0xe8, 0xe7, 0xff, 0xff, 0xff, // 1054 call 0x1040
    0xf2, 0x0f, 0x58, 0xc0, // 1059 addsd xmm0, xmm0
    0x48, 0x83, 0xc4, 0x08, // 105d add rsp, 8
    0xc3, // 1061 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

const GROUP_FUNCTIONS: &[(&str, u64, u64)] = &[
    ("two", BASE, 0x13),
    ("reads_two", BASE + 0x20, 0x12),
    ("one", BASE + 0x40, 0x0a),
    ("reads_one", BASE + 0x50, 0x12),
];

/// A float result whose following lane the body writes and a call reads is one group across both
/// lanes: no read of XMM0 alone decides `double`, and each lane stays a residual (S24, Decided 1).
#[test]
fn a_float_result_beside_a_written_and_read_second_lane_is_no_double() {
    let analysed = |at: u64| {
        let mut open = OpenProgram::of(Literal::of_code(GROUPS, GROUP_FUNCTIONS));
        open.analyse_program().expect("it surveys");
        let rendered = open.rendered(at).expect("it renders");
        rendered.response.output.into_text()
    };
    let one = analysed(BASE + 0x40);
    assert!(one.starts_with("double one("), "{one}");
    let two = analysed(BASE);
    assert!(!two.starts_with("double "), "{two}");
    assert!(!two.starts_with("void "), "{two}");
    assert!(two.contains("the result is unproven (Written)"), "{two}");
}

/// AArch64 `fwd`: `mov x9, x30; bl pass; mov x30, x9; ret`; `pass` is `ret`, so x0 is the caller's own
/// past the call: an input handed back, EntryInput in the open world, never void.
const AARCH64: &[u8] = &[
    0xc0, 0x03, 0x5f, 0xd6, // 1000 ret
    0x1f, 0x20, 0x03, 0xd5, // 1004 nop
    0x1f, 0x20, 0x03, 0xd5, // 1008 nop
    0x1f, 0x20, 0x03, 0xd5, // 100c nop
    0xe9, 0x03, 0x1e, 0xaa, // 1010 mov x9, x30
    0xfb, 0xff, 0xff, 0x97, // 1014 bl 0x1000
    0xfe, 0x03, 0x09, 0xaa, // 1018 mov x30, x9
    0xc0, 0x03, 0x5f, 0xd6, // 101c ret
];

#[test]
fn an_aarch64_argument_passed_through_a_call_is_never_void() {
    let program = Literal::of_code(AARCH64, &[("pass", BASE, 0x04), ("fwd", BASE + 0x10, 0x10)]);
    let text = OpenProgram::of(program.in_aarch64())
        .rendered(BASE + 0x10)
        .expect("it renders")
        .response
        .output
        .into_text();
    assert!(!text.starts_with("void fwd("), "{text}");
    assert!(text.contains("EntryInput"), "{text}");
}

/// `narrow` writes EAX on one return path and leaves RAX unwritten on the other: no fill above.
/// `stores` writes XMM0 and EAX, so its result is unproven; `stores_whole` stores RAX whole.
const UNREAD_ABOVE: &[u8] = &[
    0x85, 0xff, // 1000 test edi, edi
    0x74, 0x04, // 1002 je 0x1008
    0x8d, 0x04, 0x7f, // 1004 lea eax, [rdi + rdi*2]
    0xc3, // 1007 ret
    0xc3, // 1008 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x66, 0x0f, 0xef, 0xc0, // 1010 pxor xmm0, xmm0
    0xe8, 0xe7, 0xff, 0xff, 0xff, // 1014 call 0x1000
    0x89, 0x06, // 1019 mov dword ptr [rsi], eax
    0xb8, 0x01, 0x00, 0x00, 0x00, // 101b mov eax, 0x1
    0xc3, // 1020 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x66,
    0x0f, 0xef, 0xc0, // 1030 pxor xmm0, xmm0
    0xe8, 0xc7, 0xff, 0xff, 0xff, // 1034 call 0x1000
    0x48, 0x89, 0x06, // 1039 mov qword ptr [rsi], rax
    0xb8, 0x01, 0x00, 0x00, 0x00, // 103c mov eax, 0x1
    0xc3, // 1041 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

fn unread_above(at: u64) -> String {
    let functions = &[
        ("narrow", BASE, 0x09),
        ("stores", BASE + 0x10, 0x11),
        ("stores_whole", BASE + 0x30, 0x12),
    ];
    let rendered = OpenProgram::of(Literal::of_code(UNREAD_ABOVE, functions)).rendered(at);
    rendered.expect("it renders").response.output.into_text()
}

/// A return whose result is unproven is a residual and reads no register, so the bytes of RAX above
/// `narrow`'s 32-bit result, which no store reads, are no residual at the call (ROADMAP D340).
#[test]
fn bits_above_a_call_result_no_store_reads_are_no_residual_where_the_return_is_unproven() {
    let text = unread_above(BASE + 0x10);
    assert!(text.starts_with("r2sleigh_result_u64 "), "{text}");
    assert!(text.contains("return r2sleigh_residual_u64(1);"), "{text}");
    assert!(!text.contains("<< 32"), "{text}");
}

/// The same caller storing RAX whole reads the bytes `narrow` does not state: they stay a residual.
#[test]
fn bits_above_a_call_result_a_store_reads_stay_a_residual_where_the_return_is_unproven() {
    let text = unread_above(BASE + 0x30);
    assert!(text.starts_with("r2sleigh_result_u64 "), "{text}");
    assert!(text.contains("| r2sleigh_residual_u64(1) << 32"), "{text}");
}

/// `leaf` writes EAX alone; `f` writes XMM0; `caller` calls `f`, then `leaf`, then stores XMM0;
/// `top` calls `caller`.
const KEPT: &[u8] = &[
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1000 mov eax, 1
    0xc3, // 1005 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x66, 0x0f, 0xef,
    0xc0, // 1010 pxor xmm0, xmm0
    0xf2, 0x0f, 0x58, 0xc1, // 1014 addsd xmm0, xmm1
    0xc3, // 1018 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xe8, 0xeb, 0xff, 0xff,
    0xff, // 1020 call 0x1010
    0xe8, 0xd6, 0xff, 0xff, 0xff, // 1025 call 0x1000
    0xf2, 0x0f, 0x11, 0x07, // 102a movsd qword ptr [rdi], xmm0
    0xc3, // 102e ret
    0xcc, 0xe8, 0xeb, 0xff, 0xff, 0xff, // 1030 call 0x1020
    0xc3, // 1035 ret
    0xcc, 0xcc,
];

/// `call f; call leaf; movsd [rdi], xmm0`: `leaf` keeps XMM0 on every path to its return, so the
/// store reads what `f` left, and the closed world decides `f`'s result is the double it wrote.
#[test]
fn a_read_past_a_callee_that_keeps_the_lane_is_the_earlier_calls_read() {
    let functions = [
        ("leaf", BASE, 0x06),
        ("f", BASE + 0x10, 0x09),
        ("caller", BASE + 0x20, 0x0f),
    ];
    let mut open = OpenProgram::of(Literal::of_code(KEPT, &functions));
    open.analyse_program().expect("it surveys");
    let rendered = open.rendered(BASE + 0x10).expect("it renders");
    let text = rendered.response.output.into_text();
    assert!(text.starts_with("double f("), "{text}");
    assert_eq!(open.analysis_stats().defects, 0);
}

/// `rec` (0x1000) runs `step`, then calls itself until `edi` is 0, and never writes XMM0; `f`
/// writes XMM0; `caller` calls `f`, then `rec`, then stores XMM0. `f`'s rendering under `aa`.
fn kept_across_recursion(step: [u8; 2]) -> String {
    let code: &[u8] = &[
        0x85, 0xff, // 1000 test edi, edi
        0x74, 0x07, // 1002 je 0x100b
        step[0], step[1], // 1004 step
        0xe8, 0xf5, 0xff, 0xff, 0xff, // 1006 call 0x1000
        0xc3, // 100b ret
        0xcc, 0xcc, 0xcc, 0xcc, //
        0x66, 0x0f, 0xef, 0xc0, // 1010 pxor xmm0, xmm0
        0xf2, 0x0f, 0x58, 0xc1, // 1014 addsd xmm0, xmm1
        0xc3, // 1018 ret
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, //
        0xe8, 0xeb, 0xff, 0xff, 0xff, // 1020 call 0x1010
        0xe8, 0xd6, 0xff, 0xff, 0xff, // 1025 call 0x1000
        0xf2, 0x0f, 0x11, 0x07, // 102a movsd qword ptr [rdi], xmm0
        0xc3, // 102e ret
        0xcc,
    ];
    let functions = [
        ("rec", BASE, 0x0c),
        ("f", BASE + 0x10, 0x09),
        ("caller", BASE + 0x20, 0x0f),
    ];
    let code = Box::leak(code.to_vec().into_boxed_slice());
    let mut open = OpenProgram::of(Literal::of_code(code, &functions));
    open.analyse_program().expect("it surveys");
    let rendered = open.rendered(BASE + 0x10).expect("it renders");
    assert_eq!(open.analysis_stats().defects, 0);
    rendered.response.output.into_text()
}

/// A recursive callee keeps what no operation of it writes (D413, the greatest fixpoint): `rec`
/// keeps XMM0 across its own call, so the store reads `f`'s double. A cycle kept nothing before.
#[test]
fn a_read_past_a_recursive_callee_that_keeps_the_lane_is_the_earlier_calls_read() {
    // dec edi
    let text = kept_across_recursion([0xff, 0xcf]);
    assert!(text.starts_with("double f("), "{text}");
}

/// A call naming no callee on `rec`'s path to its return keeps nothing, so neither does the cycle:
/// the store may read what that call left, and `f`'s result is not decided (default-deny).
#[test]
fn a_recursive_callee_with_a_call_naming_no_callee_keeps_nothing() {
    // call rcx
    let text = kept_across_recursion([0xff, 0xd1]);
    assert!(!text.starts_with("double f("), "{text}");
}

/// `a` (0x1000) and `b` (0x1010) call each other; `a` writes edi, `b` ecx, neither XMM0. `f`
/// (0x1020) writes XMM0; `caller` (0x1030) calls `f`, then `a`, then stores XMM0.
const KEPT_ACROSS_A_PAIR: &[u8] = &[
    0x85, 0xff, // 1000 test edi, edi
    0x74, 0x07, // 1002 je 0x100b
    0xff, 0xcf, // 1004 dec edi
    0xe8, 0x05, 0x00, 0x00, 0x00, // 1006 call 0x1010
    0xc3, // 100b ret
    0xcc, 0xcc, 0xcc, 0xcc, //
    0x85, 0xff, // 1010 test edi, edi
    0x74, 0x07, // 1012 je 0x101b
    0x31, 0xc9, // 1014 xor ecx, ecx
    0xe8, 0xe5, 0xff, 0xff, 0xff, // 1016 call 0x1000
    0xc3, // 101b ret
    0xcc, 0xcc, 0xcc, 0xcc, //
    0x66, 0x0f, 0xef, 0xc0, // 1020 pxor xmm0, xmm0
    0xf2, 0x0f, 0x58, 0xc1, // 1024 addsd xmm0, xmm1
    0xc3, // 1028 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, //
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1030 call 0x1020
    0xe8, 0xc6, 0xff, 0xff, 0xff, // 1035 call 0x1000
    0xf2, 0x0f, 0x11, 0x07, // 103a movsd qword ptr [rdi], xmm0
    0xc3, // 103e ret
    0xcc,
];

/// The pair's kept sets differ (`a` writes edi, `b` ecx), and each member's `Summary` is the one
/// greatest fixpoint whichever is asked first: every order renders every function alike (D413).
#[test]
fn a_cycles_kept_registers_are_one_answer_whichever_member_is_asked_first() {
    let functions = [
        ("a", BASE, 0x0c),
        ("b", BASE + 0x10, 0x0c),
        ("f", BASE + 0x20, 0x09),
        ("caller", BASE + 0x30, 0x0f),
    ];
    let rendered = |order: [u64; 4]| {
        let mut open = OpenProgram::of(Literal::of_code(KEPT_ACROSS_A_PAIR, &functions));
        open.analyse_program().expect("it surveys");
        let mut texts = order.map(|at| {
            let rendered = open.rendered(at).expect("it renders");
            (at, rendered.response.output.into_text())
        });
        assert_eq!(open.analysis_stats().defects, 0);
        texts.sort();
        texts
    };
    let first = rendered([BASE, BASE + 0x10, BASE + 0x20, BASE + 0x30]);
    let second = rendered([BASE + 0x10, BASE + 0x30, BASE, BASE + 0x20]);
    let third = rendered([BASE + 0x30, BASE + 0x20, BASE + 0x10, BASE]);
    assert_eq!(first, second);
    assert_eq!(first, third);
    let f = &first[2].1;
    assert!(f.starts_with("double f("), "{f}");
}

/// `narrow` (0x1000) leaves RAX above EAX unwritten on one path; `caller` (0x1020) calls it, then
/// `g` (0x1010, `body`, an indirect call so a parameter floor) on one path and stores EAX on the other.
fn read_by_a_walked_callee(body: &[u8]) -> String {
    let mut code = vec![0xcc_u8; 0x40];
    let narrow: &[u8] = &[
        0x85, 0xff, // 1000 test edi, edi
        0x74, 0x04, // 1002 je 0x1008
        0x8d, 0x04, 0x7f, // 1004 lea eax, [rdi + rdi*2]
        0xc3, // 1007 ret
        0xc3, // 1008 ret
    ];
    let caller: &[u8] = &[
        0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
        0x85, 0xff, // 1025 test edi, edi
        0x74, 0x07, // 1027 je 0x1030
        0xe8, 0xe2, 0xff, 0xff, 0xff, // 1029 call 0x1010
        0xeb, 0x02, // 102e jmp 0x1032
        0x89, 0x06, // 1030 mov dword ptr [rsi], eax
        0xb8, 0x01, 0x00, 0x00, 0x00, // 1032 mov eax, 0x1
        0xc3, // 1037 ret
    ];
    code[..narrow.len()].copy_from_slice(narrow);
    code[0x10..0x10 + body.len()].copy_from_slice(body);
    code[0x20..0x20 + caller.len()].copy_from_slice(caller);
    let functions = [
        ("narrow", BASE, 0x09),
        ("g", BASE + 0x10, body.len() as u64),
        ("caller", BASE + 0x20, 0x18),
    ];
    let code = Box::leak(code.into_boxed_slice());
    let mut open = OpenProgram::of(Literal::of_code(code, &functions));
    let rendered = open.rendered(BASE + 0x20).expect("it renders");
    rendered.response.output.into_text()
}

/// `g` writes RAX before reading it, so the call reads none of it and no byte above `narrow`'s
/// 32-bit result is a residual (D372's recovered half); the parent read RAX whole.
#[test]
fn a_walked_callee_that_writes_the_result_register_first_reads_no_bits_above_a_narrow_result() {
    // mov rax, rdi; call rax; ret
    let text = read_by_a_walked_callee(&[0x48, 0x89, 0xf8, 0xff, 0xd0, 0xc3]);
    assert!(!text.contains("<< 32"), "{text}");
    assert!(text.contains("narrow(arg0);"), "{text}");
}

/// `g` copies RAX before it writes it, so its register effect takes every byte: the call reads
/// RAX whole and the bytes above `narrow`'s result stay a residual (default-deny).
#[test]
fn a_walked_callee_that_reads_the_result_register_reads_the_bits_above_a_narrow_result() {
    // mov rdx, rax; mov rax, rdi; call rax; ret
    let text = read_by_a_walked_callee(&[0x48, 0x89, 0xc2, 0x48, 0x89, 0xf8, 0xff, 0xd0, 0xc3]);
    assert!(text.contains("| r2sleigh_residual_u64(1) << 32"), "{text}");
}

/// `g` hands RAX on unwritten in a register tail (D373's forward), so the call reads RAX whole and
/// the bits above `narrow`'s result stay a residual (default-deny).
#[test]
fn a_walked_callee_that_tails_the_result_register_on_reads_the_bits_above_a_narrow_result() {
    // jmp rdi
    let text = read_by_a_walked_callee(&[0xff, 0xe7]);
    assert!(text.contains("<< 32"), "{text}");
}

/// `caller`'s register effect is deposited by its own site fates where `f` is decided first, and
/// asked directly where `top` is: each order renders every function alike (ADR, "S31b as built").
#[test]
fn a_deposited_register_effect_renders_as_the_one_asked_directly() {
    let functions = [
        ("leaf", BASE, 0x06),
        ("f", BASE + 0x10, 0x09),
        ("caller", BASE + 0x20, 0x0f),
        ("top", BASE + 0x30, 0x06),
    ];
    let rendered = |order: [u64; 4]| {
        let mut open = OpenProgram::of(Literal::of_code(KEPT, &functions));
        open.analyse_program().expect("it surveys");
        let mut texts = order.map(|at| {
            let rendered = open.rendered(at).expect("it renders");
            (at, rendered.response.output.into_text())
        });
        texts.sort();
        assert_eq!(open.analysis_stats().defects, 0);
        texts
    };
    let deposited = rendered([BASE + 0x10, BASE + 0x20, BASE + 0x30, BASE]);
    let asked = rendered([BASE + 0x20, BASE + 0x10, BASE + 0x30, BASE]);
    assert_eq!(deposited, asked);
}

/// `stores` of [`UNREAD_ABOVE`], then `test eax, eax; jne 1f; jmp free; 1: mov eax, 1; ret`.
fn tail_to_free() -> &'static [u8] {
    let mut code = [0xcc_u8; 0xa0];
    code[..9].copy_from_slice(&UNREAD_ABOVE[..9]);
    code[0x10..0x1b].copy_from_slice(&UNREAD_ABOVE[0x10..0x1b]);
    code[0x1b..0x2a].copy_from_slice(&[
        0x85, 0xc0, 0x75, 0x05, 0xe9, 0x6c, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0xc3,
    ]);
    code[0x90..0x96].copy_from_slice(&common::JUMP_STUB);
    code[0x98..].fill(0);
    Box::leak(Box::new(code))
}

/// A tail transfer to a `void` import reads its arguments, and no caller reads an unproven
/// result, so the bytes above `narrow`'s 32-bit result are no residual at the call (D211).
#[test]
fn a_tail_to_a_void_callee_names_its_exit() {
    let functions = &[("narrow", BASE, 0x09), ("stores", BASE + 0x10, 0x1a)];
    let literal = Literal::of_code(tail_to_free(), functions).importing("free");
    let rendered = OpenProgram::of(literal).rendered(BASE + 0x10);
    let text = rendered.expect("it renders").response.output.into_text();
    assert!(!text.contains("<< 32"), "{text}");
    assert!(
        text.contains("rax_1 = (uint64_t)(uint32_t)narrow(arg0);"),
        "{text}"
    );
}

/// [`tail_to_free`] tailing into `printf`: a variadic tail reads every register a call reads
/// unnamed and `printf`'s `int`, so `narrow`'s upper bytes stay unread and no residual (D373).
#[test]
fn a_tail_to_a_variadic_callee_names_its_exit() {
    let functions = &[("narrow", BASE, 0x09), ("stores", BASE + 0x10, 0x1a)];
    let literal = Literal::of_code(tail_to_free(), functions).importing("printf");
    let rendered = OpenProgram::of(literal).rendered(BASE + 0x10);
    let text = rendered.expect("it renders").response.output.into_text();
    assert!(text.contains("call to printf: variadic"), "{text}");
    assert!(!text.contains("<< 32"), "{text}");
    assert!(
        text.contains("rax_1 = (uint64_t)(uint32_t)narrow(arg0);"),
        "{text}"
    );
}

/// `narrow` of [`UNREAD_ABOVE`]; `tails`: `pxor xmm0, xmm0; call narrow; <between>; jmp stub`,
/// the stub an import no row states.
fn tail_to_unstated(between: &[u8]) -> &'static [u8] {
    let mut code = [0xcc_u8; 0xa0];
    code[..9].copy_from_slice(&UNREAD_ABOVE[..9]);
    code[0x10..0x19].copy_from_slice(&UNREAD_ABOVE[0x10..0x19]);
    let jump = 0x19 + between.len();
    code[0x19..jump].copy_from_slice(between);
    let rel = i32::try_from(0x90 - (jump + 5)).expect("a near jump");
    code[jump] = 0xe9;
    code[jump + 1..jump + 5].copy_from_slice(&rel.to_le_bytes());
    code[0x90..0x96].copy_from_slice(&common::JUMP_STUB);
    code[0x98..].fill(0);
    Box::leak(Box::new(code))
}

/// The bytes demand reads of the RAX `call narrow` leaves, in `tails` of [`tail_to_unstated`].
fn demanded_of_narrow(between: &[u8]) -> Option<u64> {
    demanded_tailing_into(between, "unstated")
}

/// [`demanded_of_narrow`], the stub `import`.
fn demanded_tailing_into(between: &[u8], import: &str) -> Option<u64> {
    let functions = &[("narrow", BASE, 0x09), ("tails", BASE + 0x10, 0x30)];
    let literal = Literal::of_code(tail_to_unstated(between), functions).importing(import);
    let mut open = OpenProgram::of(literal);
    let prepared = open.prepared(BASE + 0x10).expect("it prepares");
    let artifact = prepared.artifact().shared_artifact();
    let graph = artifact.graph();
    let rax = (graph.insts.iter())
        .find_map(|inst| match graph.op(inst.id) {
            Some(r2ssa::SSAOp::CallDefine { dst }) => graph
                .value(*dst)
                .and_then(|value| value.canonical_storage)
                .filter(|storage| storage.offset == 0 && storage.size == 8)
                .map(|_| *dst),
            _ => None,
        })
        .expect("the RAX the call defines");
    artifact
        .facts()
        .demanded
        .as_ref()
        .map(|demand| demand.bytes(rax))
}

/// A tail to an unstated callee reads the count register: of the RAX `narrow` leaves, nothing
/// but AL's byte reaches the exit, so demand reads that byte alone (D373).
#[test]
fn a_tail_to_an_unstated_callee_reads_its_count_register() {
    assert_eq!(demanded_of_narrow(&[]), Some(0x1));
}

/// Default-deny: an unstated tail reads every argument register whole, so `mov rdi, rax` hands
/// `narrow`'s undefined upper bytes on and demand reads all eight (D373).
#[test]
fn a_tail_to_an_unstated_callee_reads_its_argument_registers_whole() {
    assert_eq!(demanded_of_narrow(&[0x48, 0x89, 0xc7]), Some(0xff));
}

/// `mov [rdi], r10; mov r10b, 1; <exit>`: whether demand is measured, and whether R10's entry
/// bytes are still the base of the lane write.
fn lane_write_before(exit: &[u8]) -> (bool, bool) {
    let code = [&[0x4c, 0x89, 0x17, 0x41, 0xb2, 0x01], exit, &[0xcc; 16]].concat();
    let size = 6 + exit.len() as u64;
    let literal = Literal::of_code(Box::leak(code.into_boxed_slice()), &[("f", BASE, size)]);
    let mut open = OpenProgram::of(literal);
    let prepared = open.prepared(BASE).expect("it prepares");
    let artifact = prepared.artifact().shared_artifact();
    let graph = artifact.graph();
    let based = (graph.insts.iter()).any(|inst| match graph.op(inst.id) {
        Some(r2ssa::SSAOp::Insert(insert)) => graph.var(insert.src).constant_bits().is_none(),
        _ => false,
    });
    (artifact.facts().demanded.is_some(), based)
}

/// The renderer prints a zero for a value demand says nothing reads. A register only an unresolved
/// jump may read is no such value: its bytes stay, and nothing measures them as unread (D998).
#[test]
fn a_register_only_an_unresolved_jump_reads_is_never_a_zero() {
    let jump = lane_write_before(&[0xff, 0xe0]); // jmp rax
    let back = lane_write_before(&[0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3]); // mov eax, 2; ret
    assert_eq!((jump, back), ((false, true), (true, false)));
    // ret: RAX holds nothing, so R10, the one register the body leaves written, is the result.
    assert_eq!(lane_write_before(&[0xc3]), (true, true));
}

/// `narrow` of [`UNREAD_ABOVE`]; `calls`: `pxor xmm0, xmm0; call narrow; <call>; mov eax, 1; ret`.
fn call_after_narrow(call: &[u8]) -> &'static [u8] {
    let mut code = [0xcc_u8; 0xa0];
    code[..9].copy_from_slice(&UNREAD_ABOVE[..9]);
    code[0x10..0x19].copy_from_slice(&UNREAD_ABOVE[0x10..0x19]);
    let after = 0x19 + call.len();
    code[0x19..after].copy_from_slice(call);
    code[after..after + 6].copy_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
    code[0x90..0x96].copy_from_slice(&common::JUMP_STUB);
    code[0x98..].fill(0);
    Box::leak(Box::new(code))
}

/// `call stub` at 0x1019.
const CALL_STUB: &[u8] = &[0xe8, 0x72, 0x00, 0x00, 0x00];

/// The bytes demand reads of the RAX `call narrow` leaves before `call`, and the rendered C.
fn read_at_call(call: &[u8], import: &str) -> (Option<u64>, String) {
    let functions = &[("narrow", BASE, 0x09), ("calls", BASE + 0x10, 0x20)];
    let code = call_after_narrow(call);
    let literal = || Literal::of_code(code, functions).importing(import);
    let mut open = OpenProgram::of(literal());
    let prepared = open.prepared(BASE + 0x10).expect("it prepares");
    let artifact = prepared.artifact().shared_artifact();
    let graph = artifact.graph();
    let rax = (graph.insts.iter())
        .find_map(|inst| match graph.op(inst.id) {
            Some(r2ssa::SSAOp::CallDefine { dst }) => graph
                .value(*dst)
                .and_then(|value| value.canonical_storage)
                .filter(|storage| storage.offset == 0 && storage.size == 8)
                .map(|_| *dst),
            _ => None,
        })
        .expect("the RAX the call defines");
    let demanded = (artifact.facts().demanded.as_ref()).map(|demand| demand.bytes(rax));
    let rendered = OpenProgram::of(literal()).rendered(BASE + 0x10);
    (
        demanded,
        rendered.expect("it renders").response.output.into_text(),
    )
}

/// An import's call reads AL alone of RAX (D431): demand reads one byte of `narrow`'s result at an
/// uncited row, an unstated import and a variadic one, so no residual stands for the upper bytes.
#[test]
fn an_import_call_reads_the_count_register_alone_of_its_register() {
    for import in ["dcgettext", "r2s_unstated_import", "printf"] {
        let (demanded, text) = read_at_call(CALL_STUB, import);
        assert_eq!(demanded, Some(0x1), "{import}: {text}");
        assert!(!text.contains("<< 32"), "{import}: {text}");
    }
}

/// A context builds each raw call site's reads once (D436): a `work-meter` build counts the
/// `CallReads` built against the rows every machine context states, a row per site and one more.
#[cfg(feature = "work-meter")]
#[test]
fn a_context_builds_each_call_sites_reads_once() {
    let _ = read_at_call(CALL_STUB, "dcgettext");
    let meter = r2ssa::call_reads_built().expect("a work-meter build");
    assert!(
        meter.built <= meter.rows,
        "{} CallReads built for {} call-site rows",
        meter.built,
        meter.rows
    );
}

/// Default-deny: `call rdi` may reach a local function, which the psABI does not bind (3.2), so
/// the call reads all of RAX (D431).
#[test]
fn an_indirect_call_reads_its_count_register_whole() {
    let (demanded, text) = read_at_call(&[0xff, 0xd7], "r2s_unstated_import");
    assert_eq!(demanded, Some(0xff), "{text}");
}

/// `test edi, edi; je tail; movabs rax, imm64; ret`: a direct return proves a 64-bit result.
const WIDE_BESIDE: &[u8] = &[
    0x85, 0xff, 0x74, 0x0b, 0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xc3,
];

/// A tail whose callee states no narrower result passes ours: beside a 64-bit return, all eight
/// bytes of the RAX `narrow` leaves reach the caller (D373).
#[test]
fn a_tail_stating_no_narrower_result_passes_a_wide_result_whole() {
    assert_eq!(demanded_tailing_into(WIDE_BESIDE, "unstated"), Some(0xff));
    assert_eq!(demanded_tailing_into(WIDE_BESIDE, "free"), Some(0xff));
}

/// `f`: `call ferror; test eax, eax; je 1f; movabs rax, imm64; 1: ret`, a 64-bit result whose one
/// path returns `ferror`'s `int` whole (bzip2 O2 `0x78b0`, D440).
const RETURNS_A_NARROW_CALL: &[u8] = &[
    0xe8, 0x8b, 0x00, 0x00, 0x00, // 1000 call 0x1090
    0x85, 0xc0, // 1005 test eax, eax
    0x74, 0x0a, // 1007 je 0x1013
    0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // 1009 movabs rax, imm64
    0xc3, // 1013 ret
];

/// `f`: `test edi, edi; je 1f; movabs rax, imm64; ret; 1: jmp ferror` (D440's tail form).
const TAILS_A_NARROW_CALL: &[u8] = &[
    0x85, 0xff, // 1000 test edi, edi
    0x74, 0x0b, // 1002 je 0x100f
    0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // 1004 movabs rax, imm64
    0xc3, // 100e ret
    0xe9, 0x7c, 0x00, 0x00, 0x00, // 100f jmp 0x1090
];

/// `call f; mov eax, 1; call rsi; ret`: RAX is written before any read, and the indirect call
/// leaves XMM0's fate unknown.
const OVERWRITES_RAX_ONLY: &[u8] = &[
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1025 mov eax, 1
    0xff, 0xd6, // 102a call rsi
    0xc3, // 102c ret
];

/// `call f; call rsi; ret`: the indirect call takes RAX as `f` left it.
const LEAVES_RAX_TO_AN_INDIRECT_CALL: &[u8] = &[
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0xff, 0xd6, // 1025 call rsi
    0xc3, // 1027 ret
];

/// `call f; xor eax, eax; xor edx, edx; xorps xmm0, xmm0; xorps xmm1, xmm1; ret`: every lane dead.
const OVERWRITES_EVERY_LANE: &[u8] = &[
    0xe8, 0xcb, 0xff, 0xff, 0xff, // 1030 call 0x1000
    0x31, 0xc0, // 1035 xor eax, eax
    0x31, 0xd2, // 1037 xor edx, edx
    0x0f, 0x57, 0xc0, // 1039 xorps xmm0, xmm0
    0x0f, 0x57, 0xc9, // 103c xorps xmm1, xmm1
    0xc3, // 103f ret
];

/// `lea rax, [rip - 0x47] (f); mov [rdi], rax; ret`: code names `f`'s address and stores it.
const STORES_F: &[u8] = &[
    0x48, 0x8d, 0x05, 0xb9, 0xff, 0xff, 0xff, // 1040 lea rax, [0x1000]
    0x48, 0x89, 0x07, // 1047 mov [rdi], rax
    0xc3, // 104a ret
];

/// `a`: `test edi, edi; je 1f; call b; ret; 1: call f; ret`; `b`: the same calling `a`, else
/// `mov eax, 1`; `c` calls `a`, writes every lane. `f`'s RAX goes on into the cycle `a`, `b`.
const FORWARDS_F_INTO_A_CYCLE: &[(u64, &[u8])] = &[
    (
        0x20,
        &[
            0x85, 0xff, 0x74, 0x06, 0xe8, 0x17, 0x00, 0x00, 0x00, 0xc3, 0xe8, 0xd1, 0xff, 0xff,
            0xff, 0xc3,
        ],
    ),
    (
        0x40,
        &[
            0x85, 0xf6, 0x74, 0x06, 0xe8, 0xd7, 0xff, 0xff, 0xff, 0xc3, 0xb8, 0x01, 0x00, 0x00,
            0x00, 0xc3,
        ],
    ),
    (
        0x50,
        &[
            0xe8, 0xcb, 0xff, 0xff, 0xff, 0x31, 0xc0, 0x31, 0xd2, 0x0f, 0x57, 0xc0, 0x0f, 0x57,
            0xc9, 0xc3,
        ],
    ),
];

/// Bodies placed beside `f`, each at its offset.
type Bodies = Vec<(u64, &'static [u8])>;

/// `f` at 0x1000 and each `(offset, bytes)` body, `ferror`'s stub at 0x1090, `f` rendered under `aa`.
fn narrow_result_under_aa(f: &[u8], bodies: &[(u64, &[u8])]) -> String {
    rendered_under_aa(f, bodies).0
}

/// `f`'s text under `aa`, and the build recoveries its rendering read.
fn rendered_under_aa(f: &[u8], bodies: &[(u64, &[u8])]) -> (String, u64) {
    rendered_under_aa_at(f, bodies, BASE)
}

/// The function at `at` rendered under `aa`, and the build recoveries its rendering read.
fn rendered_under_aa_at(f: &[u8], bodies: &[(u64, &[u8])], at: u64) -> (String, u64) {
    let mut code = [0xcc_u8; 0xa0];
    code[..f.len()].copy_from_slice(f);
    let mut functions = vec![("f", BASE, f.len() as u64)];
    let names = ["caller", "second", "third"];
    for (at, (offset, body)) in bodies.iter().enumerate() {
        let start = usize::try_from(*offset).expect("an offset");
        code[start..start + body.len()].copy_from_slice(body);
        functions.push((names[at], BASE + offset, body.len() as u64));
    }
    code[0x90..0x96].copy_from_slice(&common::JUMP_STUB);
    code[0x98..].fill(0);
    let code: &'static [u8] = Box::leak(Box::new(code));
    let mut open = OpenProgram::of(Literal::of_code(code, &functions).importing("ferror"));
    open.analyse_program().expect("it surveys");
    let before = open.analysis_stats().static_prefixes;
    let rendered = open.rendered(at).expect("it renders");
    let read = open.analysis_stats().static_prefixes - before;
    (rendered.response.output.into_text(), read)
}

/// `call f; 5 nops; call rsi; ret`: `OVERWRITES_RAX_ONLY` with RAX left to the indirect call.
const LEAVES_RAX_PADDED: &[u8] = &[
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0x90, 0x90, 0x90, 0x90, 0x90, // 1025 nop x5
    0xff, 0xd6, // 102a call rsi
    0xc3, // 102c ret
];

/// A decided body seals once: the decision is asked before the first seal, so `f` reads as many
/// build recoveries as its twin whose caller reads RAX and decides nothing (D442).
#[test]
fn a_body_the_closed_world_decides_seals_once() {
    let callers = |first: &'static [u8]| [(0x20, first), (0x30, OVERWRITES_EVERY_LANE)];
    let (text, decided) = rendered_under_aa(RETURNS_A_NARROW_CALL, &callers(OVERWRITES_RAX_ONLY));
    assert!(
        text.contains("no call reads the integer result register"),
        "{text}"
    );
    let (text, undecided) = rendered_under_aa(RETURNS_A_NARROW_CALL, &callers(LEAVES_RAX_PADDED));
    assert!(!text.contains("no call reads"), "{text}");
    assert_eq!(
        decided, undecided,
        "build recoveries, decided against undecided"
    );
    // Read as `caller`'s callee under `aa` (`Demand::Arity`), the decided `f` is read again in the
    // closed world: built once and sealed once, two recoveries its undecided twin does not read.
    let caller = BASE + 0x20;
    let (_, decided) =
        rendered_under_aa_at(RETURNS_A_NARROW_CALL, &callers(OVERWRITES_RAX_ONLY), caller);
    let (_, undecided) =
        rendered_under_aa_at(RETURNS_A_NARROW_CALL, &callers(LEAVES_RAX_PADDED), caller);
    assert_eq!(decided, undecided + 2, "build recoveries as a callee");
}

/// Every way in overwrites RAX before a read, so no bit above `ferror`'s `int` is a residual; XMM0
/// is unknown at one call, so only the integer lane is decided and the return stays a carrier (D440).
#[test]
fn a_result_whose_integer_lane_every_call_overwrites_reads_no_bits_above_a_narrow_callee() {
    let text = narrow_result_under_aa(
        RETURNS_A_NARROW_CALL,
        &[(0x20, OVERWRITES_RAX_ONLY), (0x30, OVERWRITES_EVERY_LANE)],
    );
    assert!(!text.contains("r2sleigh_residual_u64("), "{text}");
    assert!(text.contains("return r2sleigh_carrier_u64("), "{text}");
    assert!(
        text.contains("no call reads the integer result register (assuming closed-world)"),
        "{text}"
    );
}

/// The tail form: `jmp ferror` beside a 64-bit return reads no bits above the `int` (D440, C1a).
#[test]
fn a_tail_whose_integer_lane_every_call_overwrites_reads_no_bits_above_a_narrow_callee() {
    let text = narrow_result_under_aa(
        TAILS_A_NARROW_CALL,
        &[(0x20, OVERWRITES_RAX_ONLY), (0x30, OVERWRITES_EVERY_LANE)],
    );
    assert!(!text.contains("r2sleigh_residual_u64("), "{text}");
    assert!(
        text.contains("no call reads the integer result register (assuming closed-world)"),
        "{text}"
    );
}

/// Every call writes every lane: the closed world's `Unread` reads no register at the return, so no
/// bit above `ferror`'s `int` is a residual (D440, C1a).
#[test]
fn a_written_result_no_call_reads_reads_no_bits_above_a_narrow_callee() {
    let text = narrow_result_under_aa(
        RETURNS_A_NARROW_CALL,
        &[(0x20, OVERWRITES_EVERY_LANE), (0x30, OVERWRITES_EVERY_LANE)],
    );
    assert!(!text.contains("r2sleigh_residual_u64("), "{text}");
    assert!(text.contains("unproven (Unread)"), "{text}");
}

/// Default-deny: each way the integer lane is not proven dead keeps the residual above the `int`.
#[test]
fn an_integer_lane_not_dead_at_every_way_in_keeps_the_bits_above_a_narrow_callee() {
    let overwrites = (0x30, OVERWRITES_EVERY_LANE);
    let cases: [(&str, Bodies); 4] = [
        (
            "RAX taken at a call",
            vec![(0x20, LEAVES_RAX_TO_AN_INDIRECT_CALL), overwrites],
        ),
        (
            "address named by code and stored",
            vec![(0x20, OVERWRITES_RAX_ONLY), overwrites, (0x40, STORES_F)],
        ),
        ("no call", Vec::new()),
        ("a cycle on RAX", FORWARDS_F_INTO_A_CYCLE.to_vec()),
    ];
    for (case, bodies) in cases {
        let text = narrow_result_under_aa(RETURNS_A_NARROW_CALL, &bodies);
        assert!(text.contains("r2sleigh_residual_u64("), "{case}: {text}");
        assert!(!text.contains("integer result register"), "{case}: {text}");
    }
}

/// A decision on the integer lane alone states nothing of the result: with XMM0's fate unknown at a
/// call, the proof line never says no call reads the result (D440).
#[test]
fn an_integer_lane_decision_is_no_claim_about_the_result() {
    let text = narrow_result_under_aa(
        RETURNS_A_NARROW_CALL,
        &[(0x20, OVERWRITES_RAX_ONLY), (0x30, OVERWRITES_EVERY_LANE)],
    );
    assert!(!text.contains("no call reads the result"), "{text}");
    assert!(!text.contains("unproven (Unread)"), "{text}");
    assert!(text.contains("integer result register"), "{text}");
}

/// `call f; call *%rbx; ret`: RAX as `f` left it reaches an indirect call.
const CALLS_RBX: &[u8] = &[
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0xff, 0xd3, // 1025 call rbx
    0xc3, // 1027 ret
];

/// `call f; call g; ret`, `g` at 0x1040.
const CALLS_F_THEN_G: &[u8] = &[
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0xe8, 0x16, 0x00, 0x00, 0x00, // 1025 call 0x1040
    0xc3, // 102a ret
];

/// `g`: `call *%rbx; ret`, which hands RAX on unwritten to an indirect call.
const G_CALLS_RBX: &[u8] = &[0xff, 0xd3, 0xc3];

/// An indirect target may be a local function, which the psABI does not bind (3.2, line 410), so it
/// may read RAX whole: at the caller, and inside a walked callee's row, `f`'s residual stays (D446).
#[test]
fn a_result_left_to_an_indirect_call_keeps_the_bits_above_a_narrow_callee() {
    let cases: [(&str, Bodies); 2] = [
        ("at the caller", vec![(0x20, CALLS_RBX)]),
        (
            "inside a walked callee",
            vec![(0x20, CALLS_F_THEN_G), (0x40, G_CALLS_RBX)],
        ),
    ];
    for (case, bodies) in cases {
        let text = narrow_result_under_aa(RETURNS_A_NARROW_CALL, &bodies);
        assert!(text.contains("r2sleigh_residual_u64("), "{case}: {text}");
        assert!(!text.contains("integer result register"), "{case}: {text}");
    }
}

/// `call f; mov eax, 1; ret`: RAX is written before the return, and XMM0 goes back as `f` left it.
const OVERWRITES_RAX_FORWARDS_XMM0: &[u8] = &[
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1025 mov eax, 1
    0xc3, // 102a ret
];

/// `lea rax, [rip - 0x27] (caller); mov [rdi], rax; ret`: code names the caller's address and stores it.
const STORES_CALLER: &[u8] = &[
    0x48, 0x8d, 0x05, 0xd9, 0xff, 0xff, 0xff, // 1040 lea rax, [0x1020]
    0x48, 0x89, 0x07, // 1047 mov [rdi], rax
    0xc3, // 104a ret
];

/// `call f; ret`: the caller returns RAX as `f` left it.
const FORWARDS_RAX: &[u8] = &[
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0xc3, // 1025 ret
];

/// `call caller; xor eax, eax; xor edx, edx; xorps xmm0, xmm0; xorps xmm1, xmm1; ret`.
const CALLS_CALLER_OVERWRITES_EVERY_LANE: &[u8] = &[
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1030 call 0x1020
    0x31, 0xc0, 0x31, 0xd2, 0x0f, 0x57, 0xc0, 0x0f, 0x57, 0xc9, 0xc3,
];

/// `call f; call *%rbx; mov eax, 1; ret`: an indirect call between the call and the overwrite.
const CALLS_RBX_THEN_OVERWRITES_RAX: &[u8] = &[
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1020 call 0x1000
    0xff, 0xd3, // 1025 call rbx
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1027 mov eax, 1
    0xc3, // 102c ret
];

/// The integer lane's ways in are its own forwarders' (D444): the one caller overwrites RAX, so its
/// own way in, open where code stores its address, plays no part for that lane; XMM0 stays open.
#[test]
fn an_integer_lane_dead_at_a_caller_whose_own_way_in_is_open_reads_no_residual() {
    let cases: [(&str, Bodies); 2] = [
        (
            "the caller's way in closed",
            vec![(0x20, OVERWRITES_RAX_FORWARDS_XMM0)],
        ),
        (
            "the caller's address stored",
            vec![(0x20, OVERWRITES_RAX_FORWARDS_XMM0), (0x40, STORES_CALLER)],
        ),
    ];
    for (case, bodies) in cases {
        let text = narrow_result_under_aa(RETURNS_A_NARROW_CALL, &bodies);
        assert!(!text.contains("r2sleigh_residual_u64("), "{case}: {text}");
        assert!(text.contains("(assuming closed-world)"), "{case}: {text}");
    }
}

/// Default-deny on the integer lane's own ways in: each keeps the residual above the `int` (D444).
#[test]
fn an_integer_lane_forwarder_not_closed_keeps_the_bits_above_a_narrow_callee() {
    let cases: [(&str, Bodies); 3] = [
        (
            "a lane-0 forwarder whose address escapes",
            vec![
                (0x20, FORWARDS_RAX),
                (0x30, CALLS_CALLER_OVERWRITES_EVERY_LANE),
                (0x40, STORES_CALLER),
            ],
        ),
        ("a lane-0 forwarder cycle", FORWARDS_F_INTO_A_CYCLE.to_vec()),
        (
            "an indirect call before the overwrite",
            vec![(0x20, CALLS_RBX_THEN_OVERWRITES_RAX), (0x40, STORES_CALLER)],
        ),
    ];
    for (case, bodies) in cases {
        let text = narrow_result_under_aa(RETURNS_A_NARROW_CALL, &bodies);
        assert!(text.contains("r2sleigh_residual_u64("), "{case}: {text}");
        assert!(!text.contains("integer result register"), "{case}: {text}");
    }
}

/// `t`: `jmp f`.
const TAILS_TO_F: &[u8] = &[0xe9, 0xbb, 0xff, 0xff, 0xff];

/// `call t; mov eax, 1; call rsi; ret`.
const CALLS_T_OVERWRITES_RAX: &[u8] = &[
    0xe8, 0x1b, 0x00, 0x00, 0x00, // 1020 call 0x1040
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1025 mov eax, 1
    0xff, 0xd6, // 102a call rsi
    0xc3, // 102c ret
];

/// `call t; xor eax, eax; xor edx, edx; xorps xmm0, xmm0; xorps xmm1, xmm1; ret`.
const CALLS_T_OVERWRITES_EVERY_LANE: &[u8] = &[
    0xe8, 0x0b, 0x00, 0x00, 0x00, // 1030 call 0x1040
    0x31, 0xc0, 0x31, 0xd2, 0x0f, 0x57, 0xc0, 0x0f, 0x57, 0xc9, 0xc3,
];

/// `lea rax, [rip - 0x17] (t); mov [rdi], rax; ret`: code names `t`'s address and stores it.
const STORES_T: &[u8] = &[
    0x48, 0x8d, 0x05, 0xe9, 0xff, 0xff, 0xff, // 1050 lea rax, [0x1040]
    0x48, 0x89, 0x07, // 1057 mov [rdi], rax
    0xc3, // 105a ret
];

/// A tail caller is a way in on the integer lane: `f` has no call, and `t`'s every call overwrites
/// RAX, so nothing reads `f`'s RAX after its return (D445).
#[test]
fn a_function_only_tailed_to_by_a_dead_lane_caller_reads_no_residual() {
    let text = narrow_result_under_aa(
        RETURNS_A_NARROW_CALL,
        &[
            (0x20, CALLS_T_OVERWRITES_RAX),
            (0x30, CALLS_T_OVERWRITES_EVERY_LANE),
            (0x40, TAILS_TO_F),
        ],
    );
    assert!(!text.contains("r2sleigh_residual_u64("), "{text}");
    assert!(
        text.contains("no call reads the integer result register (assuming closed-world)"),
        "{text}"
    );
}

/// Default-deny: no call and no tail caller, or a tail caller whose own way in is open, keeps the
/// residual (D445).
#[test]
fn a_function_with_no_closed_lane_zero_way_in_keeps_the_bits_above_a_narrow_callee() {
    let cases: [(&str, Bodies); 2] = [
        ("no call and no tail caller", Vec::new()),
        (
            "a tail caller whose address escapes",
            vec![
                (0x20, CALLS_T_OVERWRITES_RAX),
                (0x40, TAILS_TO_F),
                (0x50, STORES_T),
            ],
        ),
    ];
    for (case, bodies) in cases {
        let text = narrow_result_under_aa(RETURNS_A_NARROW_CALL, &bodies);
        assert!(text.contains("r2sleigh_residual_u64("), "{case}: {text}");
        assert!(!text.contains("integer result register"), "{case}: {text}");
    }
}

/// AArch64 `scratch` writes v0 and leaves x0 (`fmov d0, #1.0; ret`); `top` calls it and reads
/// neither lane. hashes and review clang-O2 under equivalence left `equal` this way (D660).
const A64_UNREAD_LANES: &[u8] = &[
    0x00, 0x10, 0x6e, 0x1e, // 1000 fmov d0, #1.0
    0xc0, 0x03, 0x5f, 0xd6, // 1004 ret
    0x1f, 0x20, 0x03, 0xd5, // 1008 nop
    0x1f, 0x20, 0x03, 0xd5, // 100c nop
    0xfd, 0x7b, 0xbf, 0xa9, // 1010 stp x29, x30, [sp, -0x10]!
    0xfd, 0x03, 0x00, 0x91, // 1014 mov x29, sp
    0xfa, 0xff, 0xff, 0x97, // 1018 bl 0x1000
    0x00, 0x00, 0x80, 0xd2, // 101c mov x0, 0
    0xfd, 0x7b, 0xc1, 0xa8, // 1020 ldp x29, x30, [sp], 0x10
    0xc0, 0x03, 0x5f, 0xd6, // 1024 ret
];

/// A call reading neither lane of a callee that hands x0 back and writes v0 is written, whatever
/// the callee's result is.
#[test]
fn an_aarch64_call_reading_no_lane_of_a_written_float_callee_is_rendered() {
    let functions = &[("scratch", BASE, 0x08), ("top", BASE + 0x10, 0x18)];
    let mut open = OpenProgram::of(Literal::of_code(A64_UNREAD_LANES, functions).in_aarch64());
    open.analyse_program().expect("it surveys");
    let rendered = open.rendered(BASE + 0x10).expect("it renders");
    let text = rendered.response.output.into_text();
    assert!(!text.contains("CallNotRendered"), "{text}");
    assert!(text.contains("scratch()"), "{text}");
}

/// D358: a body no caller reads states its float section. AArch64 `fadd s0, s0, s1` hands x0 back
/// beside the written s0; `ucvtf d1, w0; fmul d0, d1, d0` reads w0 and d0.
const A64_FLOAT_BODIES: &[u8] = &[
    0x00, 0x28, 0x21, 0x1e, // 1000 fadd s0, s0, s1
    0xc0, 0x03, 0x5f, 0xd6, // 1004 ret
    0x01, 0x00, 0x63, 0x1e, // 1008 ucvtf d1, w0
    0x20, 0x08, 0x60, 0x1e, // 100c fmul d0, d1, d0
    0xc0, 0x03, 0x5f, 0xd6, // 1010 ret
];

#[test]
fn an_aarch64_float_body_no_caller_reads_names_its_float_parameters() {
    let functions = [("fadd", BASE, 0x08), ("dmul", BASE + 0x08, 0x0c)];
    let mut open = OpenProgram::of(Literal::of_code(A64_FLOAT_BODIES, &functions).in_aarch64());
    for (at, prototype) in [
        (BASE, "fadd(float arg0, float arg1)"),
        (BASE + 0x08, "dmul(r2sleigh_unproven_u32 arg0, double arg1)"),
    ] {
        let rendered = open.rendered(at).expect("it renders");
        let text = rendered.response.output.into_text();
        assert!(text.contains(prototype), "{text}");
        assert!(
            text.contains("the result is unproven (EntryInput)"),
            "{text}"
        );
    }
}

/// D358: a float lane written on one path hands the caller's entry back on the other, which is no
/// read of it; clang 18 -O2 `double scale(long *p, int n, double x)` at 0x1020.
const A64_PARTIAL_FLOATS: &[u8] = &[
    0x41, 0x00, 0x00, 0x34, // 1000 cbz w1, 0x1008
    0x00, 0x28, 0x62, 0x1e, // 1004 fadd d0, d0, d2
    0xc0, 0x03, 0x5f, 0xd6, // 1008 ret
    0x1f, 0x20, 0x03, 0xd5, // 100c nop
    0x41, 0x00, 0x00, 0x34, // 1010 cbz w1, 0x1018
    0x00, 0x28, 0x22, 0x1e, // 1014 fadd s0, s0, s2
    0xc0, 0x03, 0x5f, 0xd6, // 1018 ret
    0x1f, 0x20, 0x03, 0xd5, // 101c nop
    0x3f, 0x10, 0x00, 0x71, // 1020 cmp w1, 4
    0xab, 0x00, 0x00, 0x54, // 1024 b.lt 0x1038
    0x01, 0x00, 0x40, 0xfd, // 1028 ldr d1, [x0]
    0x02, 0x90, 0x60, 0x1e, // 102c fmov d2, 2.5
    0x21, 0xd8, 0x61, 0x5e, // 1030 scvtf d1, d1
    0x00, 0x04, 0x42, 0x1f, // 1034 fmadd d0, d0, d2, d1
    0xc0, 0x03, 0x5f, 0xd6, // 1038 ret
];

#[test]
fn an_aarch64_float_lane_written_on_one_path_keeps_every_parameter() {
    let functions = [
        ("dadd", BASE, 0x0c),
        ("sadd", BASE + 0x10, 0x0c),
        ("scale", BASE + 0x20, 0x1c),
    ];
    let mut open = OpenProgram::of(Literal::of_code(A64_PARTIAL_FLOATS, &functions).in_aarch64());
    for (at, prototype) in [
        (
            BASE,
            "dadd(r2sleigh_unread_u64 arg0, r2sleigh_unproven_u32 arg1, double arg2, r2sleigh_unread_f64 arg3, double arg4)",
        ),
        (
            BASE + 0x10,
            "sadd(r2sleigh_unread_u64 arg0, r2sleigh_unproven_u32 arg1, float arg2, r2sleigh_unread_f64 arg3, float arg4)",
        ),
        (
            BASE + 0x20,
            "scale(r2sleigh_unproven_u8* arg0, r2sleigh_unproven_u32 arg1, double arg2)",
        ),
    ] {
        let rendered = open.rendered(at).expect("it renders");
        let text = rendered.response.output.into_text();
        assert!(text.contains(prototype), "{text}");
    }
}

/// D358: `f` reads xmm0's low dword (`cvtss2sd`); `top` passes it a float. A merge of a lane's
/// written bytes with its entry ones above them is no read of the entry; `part` writes on one path.
const X64_FLOAT_LANES: &[u8] = &[
    0xf3, 0x0f, 0x5a, 0xc0, // 1000 cvtss2sd xmm0, xmm0
    0xf2, 0x0f, 0x58, 0xc0, // 1004 addsd xmm0, xmm0
    0xf2, 0x0f, 0x5a, 0xc0, // 1008 cvtsd2ss xmm0, xmm0
    0xc3, // 100c ret
    0xcc, 0xcc, 0xcc, //
    0xf3, 0x0f, 0x10, 0x07, // 1010 movss xmm0, [rdi]
    0xe8, 0xe7, 0xff, 0xff, 0xff, // 1014 call 0x1000
    0xc3, // 1019 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, //
    0x85, 0xf6, // 1020 test esi, esi
    0x74, 0x04, // 1022 je 0x1028
    0xf3, 0x0f, 0x58, 0xc1, // 1024 addss xmm0, xmm1
    0xc3, // 1028 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

#[test]
fn an_x86_64_float_parameter_is_read_at_its_width_by_header_and_extern() {
    let functions = [
        ("f", BASE, 0x0d),
        ("top", BASE + 0x10, 0x0a),
        ("part", BASE + 0x20, 0x09),
    ];
    let mut open = OpenProgram::of(Literal::of_code(X64_FLOAT_LANES, &functions));
    open.analyse_program().expect("it surveys");
    for (at, wanted) in [
        (BASE, "f(float arg0)"),
        (BASE + 0x10, "f(float);"),
        (
            BASE + 0x20,
            "part(r2sleigh_unread_u64 arg0, r2sleigh_unproven_u32 arg1, float arg2, float arg3)",
        ),
    ] {
        let rendered = open.rendered(at).expect("it renders");
        let text = rendered.response.output.into_text();
        assert!(text.contains(wanted), "{text}");
    }
}
