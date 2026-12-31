//! A register the caller keeps a value in across a call: the callee's body proves it kept, or its
//! value after the call is no value the caller wrote (ROADMAP D970).

use crate::common;

use common::{BASE, Literal};
use r2engine::program::OpenProgram;

/// `f` writes EAX alone; `caller` sums its results in R10 across the call.
const KEPT_LOOP: &[u8] = &[
    0x89, 0xf8, // 1000 mov eax, edi
    0xc3, // 1002 ret
    0x90, // 1003 nop
    0x90, // 1004 nop
    0x90, // 1005 nop
    0x90, // 1006 nop
    0x90, // 1007 nop
    0x90, // 1008 nop
    0x90, // 1009 nop
    0x90, // 100a nop
    0x90, // 100b nop
    0x90, // 100c nop
    0x90, // 100d nop
    0x90, // 100e nop
    0x90, // 100f nop
    0x45, 0x31, 0xc9, // 1010 xor r9d, r9d
    0x45, 0x31, 0xd2, // 1013 xor r10d, r10d
    0xbf, 0x02, 0x00, 0x00, 0x00, // 1016 mov edi, 0x2
    0x41, 0x83, 0xc1, 0x01, // 101b add r9d, 0x1
    0xe8, 0xdc, 0xff, 0xff, 0xff, // 101f call 0x1000
    0x49, 0x01, 0xc2, // 1024 add r10, rax
    0x44, 0x39, 0xce, // 1027 cmp esi, r9d
    0x75, 0xea, // 102a jne 0x1016
    0x4c, 0x89, 0xd0, // 102c mov rax, r10
    0xc3, // 102f ret
];

/// [`KEPT_LOOP`] with the sum in R11.
const KEPT_LOOP_R11: &[u8] = &[
    0x89, 0xf8, // 1000 mov eax, edi
    0xc3, // 1002 ret
    0x90, // 1003 nop
    0x90, // 1004 nop
    0x90, // 1005 nop
    0x90, // 1006 nop
    0x90, // 1007 nop
    0x90, // 1008 nop
    0x90, // 1009 nop
    0x90, // 100a nop
    0x90, // 100b nop
    0x90, // 100c nop
    0x90, // 100d nop
    0x90, // 100e nop
    0x90, // 100f nop
    0x45, 0x31, 0xc9, // 1010 xor r9d, r9d
    0x45, 0x31, 0xdb, // 1013 xor r11d, r11d
    0xbf, 0x02, 0x00, 0x00, 0x00, // 1016 mov edi, 0x2
    0x41, 0x83, 0xc1, 0x01, // 101b add r9d, 0x1
    0xe8, 0xdc, 0xff, 0xff, 0xff, // 101f call 0x1000
    0x49, 0x01, 0xc3, // 1024 add r11, rax
    0x44, 0x39, 0xce, // 1027 cmp esi, r9d
    0x75, 0xea, // 102a jne 0x1016
    0x4c, 0x89, 0xd8, // 102c mov rax, r11
    0xc3, // 102f ret
];

/// [`KEPT_LOOP`] after a call to `g`, which zeroes R10.
const KEPT_AFTER_WRITTEN: &[u8] = &[
    0x89, 0xf8, // 1000 mov eax, edi
    0xc3, // 1002 ret
    0x90, // 1003 nop
    0x90, // 1004 nop
    0x90, // 1005 nop
    0x90, // 1006 nop
    0x90, // 1007 nop
    0x45, 0x31, 0xd2, // 1008 xor r10d, r10d
    0xc3, // 100b ret
    0x90, // 100c nop
    0x90, // 100d nop
    0x90, // 100e nop
    0x90, // 100f nop
    0x45, 0x31, 0xc9, // 1010 xor r9d, r9d
    0xe8, 0xf0, 0xff, 0xff, 0xff, // 1013 call 0x1008
    0x45, 0x31, 0xd2, // 1018 xor r10d, r10d
    0xbf, 0x02, 0x00, 0x00, 0x00, // 101b mov edi, 0x2
    0x41, 0x83, 0xc1, 0x01, // 1020 add r9d, 0x1
    0xe8, 0xd7, 0xff, 0xff, 0xff, // 1024 call 0x1000
    0x49, 0x01, 0xc2, // 1029 add r10, rax
    0x44, 0x39, 0xce, // 102c cmp esi, r9d
    0x75, 0xea, // 102f jne 0x101b
    0x4c, 0x89, 0xd0, // 1031 mov rax, r10
    0xc3, // 1034 ret
];

/// [`KEPT_LOOP`] with an `f` that zeroes R10.
const WRITTEN_LOOP: &[u8] = &[
    0x89, 0xf8, // 1000 mov eax, edi
    0x45, 0x31, 0xd2, // 1002 xor r10d, r10d
    0xc3, // 1005 ret
    0x90, // 1006 nop
    0x90, // 1007 nop
    0x90, // 1008 nop
    0x90, // 1009 nop
    0x90, // 100a nop
    0x90, // 100b nop
    0x90, // 100c nop
    0x90, // 100d nop
    0x90, // 100e nop
    0x90, // 100f nop
    0x45, 0x31, 0xc9, // 1010 xor r9d, r9d
    0x45, 0x31, 0xd2, // 1013 xor r10d, r10d
    0xbf, 0x02, 0x00, 0x00, 0x00, // 1016 mov edi, 0x2
    0x41, 0x83, 0xc1, 0x01, // 101b add r9d, 0x1
    0xe8, 0xdc, 0xff, 0xff, 0xff, // 101f call 0x1000
    0x49, 0x01, 0xc2, // 1024 add r10, rax
    0x44, 0x39, 0xce, // 1027 cmp esi, r9d
    0x75, 0xea, // 102a jne 0x1016
    0x4c, 0x89, 0xd0, // 102c mov rax, r10
    0xc3, // 102f ret
];

/// [`KEPT_LOOP`] with an `f` that is one jump to `g`, which writes EAX alone.
const KEPT_TAIL: &[u8] = &[
    0xeb, 0x06, // 1000 jmp 0x1008
    0x90, // 1002 nop
    0x90, // 1003 nop
    0x90, // 1004 nop
    0x90, // 1005 nop
    0x90, // 1006 nop
    0x90, // 1007 nop
    0x89, 0xf8, // 1008 mov eax, edi
    0xc3, // 100a ret
    0x90, // 100b nop
    0x90, // 100c nop
    0x90, // 100d nop
    0x90, // 100e nop
    0x90, // 100f nop
    0x45, 0x31, 0xc9, // 1010 xor r9d, r9d
    0x45, 0x31, 0xd2, // 1013 xor r10d, r10d
    0xbf, 0x02, 0x00, 0x00, 0x00, // 1016 mov edi, 0x2
    0x41, 0x83, 0xc1, 0x01, // 101b add r9d, 0x1
    0xe8, 0xdc, 0xff, 0xff, 0xff, // 101f call 0x1000
    0x49, 0x01, 0xc2, // 1024 add r10, rax
    0x44, 0x39, 0xce, // 1027 cmp esi, r9d
    0x75, 0xea, // 102a jne 0x1016
    0x4c, 0x89, 0xd0, // 102c mov rax, r10
    0xc3, // 102f ret
];

/// `caller` sums in R10 what a call through a register returns.
const INDIRECT: &[u8] = &[
    0x89, 0xf8, // 1000 mov eax, edi
    0xc3, // 1002 ret
    0x90, // 1003 nop
    0x90, // 1004 nop
    0x90, // 1005 nop
    0x90, // 1006 nop
    0x90, // 1007 nop
    0x90, // 1008 nop
    0x90, // 1009 nop
    0x90, // 100a nop
    0x90, // 100b nop
    0x90, // 100c nop
    0x90, // 100d nop
    0x90, // 100e nop
    0x90, // 100f nop
    0x53, // 1010 push rbx
    0x55, // 1011 push rbp
    0x41, 0x54, // 1012 push r12
    0x48, 0x89, 0xfb, // 1014 mov rbx, rdi
    0x41, 0x89, 0xf4, // 1017 mov r12d, esi
    0x31, 0xed, // 101a xor ebp, ebp
    0x45, 0x31, 0xd2, // 101c xor r10d, r10d
    0xbf, 0x02, 0x00, 0x00, 0x00, // 101f mov edi, 0x2
    0x83, 0xc5, 0x01, // 1024 add ebp, 0x1
    0xff, 0xd3, // 1027 call rbx
    0x49, 0x01, 0xc2, // 1029 add r10, rax
    0x41, 0x39, 0xec, // 102c cmp r12d, ebp
    0x75, 0xee, // 102f jne 0x101f
    0x4c, 0x89, 0xd0, // 1031 mov rax, r10
    0x41, 0x5c, // 1034 pop r12
    0x5d, // 1036 pop rbp
    0x5b, // 1037 pop rbx
    0xc3, // 1038 ret
];

/// R10 is 5 or 9 before the call to `f`, which writes EAX alone; `caller` returns R10 + 1.
const KEPT_JOIN: &[u8] = &[
    0x89, 0xf8, // 1000 mov eax, edi
    0xc3, // 1002 ret
    0x90, // 1003 nop
    0x90, // 1004 nop
    0x90, // 1005 nop
    0x90, // 1006 nop
    0x90, // 1007 nop
    0x90, // 1008 nop
    0x90, // 1009 nop
    0x90, // 100a nop
    0x90, // 100b nop
    0x90, // 100c nop
    0x90, // 100d nop
    0x90, // 100e nop
    0x90, // 100f nop
    0x85, 0xf6, // 1010 test esi, esi
    0x74, 0x08, // 1012 je 0x101c
    0x41, 0xba, 0x05, 0x00, 0x00, 0x00, // 1014 mov r10d, 0x5
    0xeb, 0x06, // 101a jmp 0x1022
    0x41, 0xba, 0x09, 0x00, 0x00, 0x00, // 101c mov r10d, 0x9
    0xe8, 0xd9, 0xff, 0xff, 0xff, // 1022 call 0x1000
    0x49, 0x8d, 0x42, 0x01, // 1027 lea rax, [r10 + 0x1]
    0xc3, // 102b ret
];

/// XMM10 holds a loaded double, doubled on one arm, across the call to `f`, which writes EAX alone.
const KEPT_VECTOR: &[u8] = &[
    0x89, 0xf8, // 1000 mov eax, edi
    0xc3, // 1002 ret
    0x90, // 1003 nop
    0x90, // 1004 nop
    0x90, // 1005 nop
    0x90, // 1006 nop
    0x90, // 1007 nop
    0x90, // 1008 nop
    0x90, // 1009 nop
    0x90, // 100a nop
    0x90, // 100b nop
    0x90, // 100c nop
    0x90, // 100d nop
    0x90, // 100e nop
    0x90, // 100f nop
    0x53, // 1010 push rbx
    0x48, 0x89, 0xfb, // 1011 mov rbx, rdi
    0xf2, 0x44, 0x0f, 0x10, 0x17, // 1014 movsd xmm10, qword ptr [rdi]
    0x85, 0xf6, // 1019 test esi, esi
    0x74, 0x05, // 101b je 0x1022
    0xf2, 0x45, 0x0f, 0x58, 0xd2, // 101d addsd xmm10, xmm10
    0xe8, 0xd9, 0xff, 0xff, 0xff, // 1022 call 0x1000
    0xf2, 0x44, 0x0f, 0x11, 0x13, // 1027 movsd qword ptr [rbx], xmm10
    0x5b, // 102c pop rbx
    0xc3, // 102d ret
];

/// [`KEPT_LOOP`] in AArch64, the sum in X9, which AAPCS64 lets a callee change.
const KEPT_LOOP_A64: &[u8] = &[
    0xe0, 0x03, 0x01, 0x2a, // 1000 mov w0, w1
    0xc0, 0x03, 0x5f, 0xd6, // 1004 ret
    0x1f, 0x20, 0x03, 0xd5, // 1008 nop
    0x1f, 0x20, 0x03, 0xd5, // 100c nop
    0x09, 0x00, 0x80, 0xd2, // 1010 mov x9, #0x0
    0xea, 0x03, 0x1e, 0xaa, // 1014 mov x10, x30
    0x6b, 0x00, 0x80, 0x52, // 1018 mov w11, #0x3
    0x41, 0x00, 0x80, 0x52, // 101c mov w1, #0x2
    0xf8, 0xff, 0xff, 0x97, // 1020 bl 0x1000
    0x29, 0x01, 0x00, 0x8b, // 1024 add x9, x9, x0
    0x6b, 0x05, 0x00, 0x71, // 1028 subs w11, w11, #0x1
    0x81, 0xff, 0xff, 0x54, // 102c b.ne 0x101c
    0xe0, 0x03, 0x09, 0xaa, // 1030 mov x0, x9
    0x40, 0x01, 0x5f, 0xd6, // 1034 ret x10
];

/// V8 holds a loaded double, doubled on one arm, across a call through a register; its low half is stored.
const HALF_KEPT_A64: &[u8] = &[
    0xe0, 0x03, 0x01, 0x2a, // 1000 mov w0, w1
    0xc0, 0x03, 0x5f, 0xd6, // 1004 ret
    0x1f, 0x20, 0x03, 0xd5, // 1008 nop
    0x1f, 0x20, 0x03, 0xd5, // 100c nop
    0xfd, 0x7b, 0xbe, 0xa9, // 1010 stp x29, x30, [sp, #-0x20]!
    0xf3, 0x0b, 0x00, 0xf9, // 1014 str x19, [sp, #0x10]
    0xf3, 0x03, 0x00, 0xaa, // 1018 mov x19, x0
    0x08, 0x00, 0x40, 0xfd, // 101c ldr d8, [x0]
    0x41, 0x00, 0x00, 0x34, // 1020 cbz w1, 0x28
    0x08, 0x29, 0x68, 0x1e, // 1024 fadd d8, d8, d8
    0x40, 0x00, 0x3f, 0xd6, // 1028 blr x2
    0x68, 0x02, 0x00, 0xfd, // 102c str d8, [x19]
    0xf3, 0x0b, 0x40, 0xf9, // 1030 ldr x19, [sp, #0x10]
    0xfd, 0x7b, 0xc2, 0xa8, // 1034 ldp x29, x30, [sp], #0x20
    0xc0, 0x03, 0x5f, 0xd6, // 1038 ret
];

/// [`HALF_KEPT_A64`] with the whole of V8 stored.
const WHOLE_READ_A64: &[u8] = &[
    0xe0, 0x03, 0x01, 0x2a, // 1000 mov w0, w1
    0xc0, 0x03, 0x5f, 0xd6, // 1004 ret
    0x1f, 0x20, 0x03, 0xd5, // 1008 nop
    0x1f, 0x20, 0x03, 0xd5, // 100c nop
    0xfd, 0x7b, 0xbe, 0xa9, // 1010 stp x29, x30, [sp, #-0x20]!
    0xf3, 0x0b, 0x00, 0xf9, // 1014 str x19, [sp, #0x10]
    0xf3, 0x03, 0x00, 0xaa, // 1018 mov x19, x0
    0x08, 0x00, 0x40, 0xfd, // 101c ldr d8, [x0]
    0x41, 0x00, 0x00, 0x34, // 1020 cbz w1, 0x28
    0x08, 0x29, 0x68, 0x1e, // 1024 fadd d8, d8, d8
    0x40, 0x00, 0x3f, 0xd6, // 1028 blr x2
    0x68, 0x02, 0x80, 0x3d, // 102c str q8, [x19]
    0xf3, 0x0b, 0x40, 0xf9, // 1030 ldr x19, [sp, #0x10]
    0xfd, 0x7b, 0xc2, 0xa8, // 1034 ldp x29, x30, [sp], #0x20
    0xc0, 0x03, 0x5f, 0xd6, // 1038 ret
];

/// A `.plt` stub at 0x1010, then a `caller` that sums in R10 what it returns.
const IMPORT: [u8; 0x3d] = common::plt_then(&[
    0x53, // 1020 push rbx
    0x89, 0xf3, // 1021 mov ebx, esi
    0x45, 0x31, 0xd2, // 1023 xor r10d, r10d
    0xbf, 0x02, 0x00, 0x00, 0x00, // 1026 mov edi, 0x2
    0xe8, 0xe0, 0xff, 0xff, 0xff, // 102b call the stub
    0x49, 0x01, 0xc2, // 1030 add r10, rax
    0x83, 0xeb, 0x01, // 1033 sub ebx, 0x1
    0x75, 0xee, // 1036 jne 0x1026
    0x4c, 0x89, 0xd0, // 1038 mov rax, r10
    0x5b, // 103b pop rbx
    0xc3, // 103c ret
]);

fn rendered(program: Literal, at: u64) -> String {
    let mut open = OpenProgram::of(program);
    open.analyse_program().expect("it surveys");
    let text = open.rendered(at).expect("it renders");
    text.response.output.into_text()
}

/// `f` at `BASE`, `caller` at 0x1010.
fn caller(code: &'static [u8]) -> Literal {
    let size = code.len() as u64 - 0x10;
    Literal::of_code(code, &[("f", BASE, 0x03), ("caller", BASE + 0x10, size)])
}

/// The text without its casts.
fn plain(program: Literal, at: u64) -> String {
    let text = rendered(program, at);
    (text.replace("(uint64_t)", "")).replace("(uint32_t)", "")
}

/// Whether `text` starts `sum` at 0 and adds the call's result to it.
fn adds_up(text: &str, sum: &str, result: &str) -> bool {
    text.contains(&format!("{sum}_2 = 0;"))
        && text.contains(&format!("{sum}_2 = ({result}_2 + {sum}_2);"))
        && text.contains(&format!("return r2sleigh_carrier_u64({sum}_2);"))
}

#[test]
fn a_register_the_callee_keeps_carries_its_value_round_the_loop() {
    let text = plain(caller(KEPT_LOOP), BASE + 0x10);
    assert!(adds_up(&text, "r10", "rax"), "{text}");
    let text = plain(caller(KEPT_LOOP_R11), BASE + 0x10);
    assert!(adds_up(&text, "r11", "rax"), "{text}");
    let text = plain(caller(KEPT_LOOP_A64).in_aarch64(), BASE + 0x10);
    assert!(adds_up(&text, "x9", "x0"), "{text}");
}

/// Each call is asked for its own callee: `g` writes R10 before the loop, `f` keeps it inside.
#[test]
fn a_call_that_writes_a_register_says_nothing_of_another_call() {
    let code = KEPT_AFTER_WRITTEN;
    let size = code.len() as u64 - 0x10;
    let functions = [
        ("f", BASE, 0x03),
        ("g", BASE + 0x08, 0x04),
        ("caller", BASE + 0x10, size),
    ];
    let text = plain(Literal::of_code(code, &functions), BASE + 0x10);
    let text = text.replace("r10_3", "r10_2").replace("rax_3", "rax_2");
    assert!(adds_up(&text, "r10", "rax"), "{text}");
}

/// `f` enters `g` by a jump, so what `g` keeps `f` keeps.
#[test]
fn a_callee_that_leaves_by_a_tail_call_keeps_what_its_target_keeps() {
    let text = plain(caller(KEPT_TAIL), BASE + 0x10);
    assert!(adds_up(&text, "r10", "rax"), "{text}");
}

#[test]
fn a_register_the_callee_keeps_has_its_merge_at_a_join() {
    let text = plain(caller(KEPT_JOIN), BASE + 0x10);
    assert!(
        text.contains("r10_3 = (uint8_t)(arg1 == 0U) ? 9 : 5;"),
        "{text}"
    );
    assert!(text.contains("(r10_3 + 1U)"), "{text}");
}

#[test]
fn a_vector_register_the_callee_keeps_has_its_merge_at_a_join() {
    let text = plain(caller(KEPT_VECTOR), BASE + 0x10);
    assert!(!text.contains("r2sleigh_residual_"), "{text}");
    assert!(
        text.contains("r2sleigh_store_u64((void*)arg0, xmm10_4);"),
        "{text}"
    );
    assert_eq!(text.matches("xmm10_4 = ").count(), 2, "{text}");
}

/// A callee that writes R10, one no body proves, and an import: the loop adds to no known value.
#[test]
fn a_register_the_callee_may_write_is_a_residual_after_the_call() {
    let programs = [
        ("written", caller(WRITTEN_LOOP), BASE + 0x10),
        ("indirect", caller(INDIRECT), BASE + 0x10),
        ("import", Literal::plt_wrapped("abs", &IMPORT), BASE + 0x20),
    ];
    for (name, program, at) in programs {
        let text = plain(program, at);
        assert!(
            text.contains("r10_3 = (r2sleigh_residual_u64("),
            "{name}: {text}"
        );
        assert!(!text.contains("r10_2"), "{name}: {text}");
    }
}

/// AAPCS64 keeps the low half of V8 over any call, and the call may write the high one.
#[test]
fn a_register_kept_in_part_is_read_past_the_call_in_that_part() {
    let low = plain(caller(HALF_KEPT_A64).in_aarch64(), BASE + 0x10);
    let stored = "r2sleigh_store_u64((void*)arg0, r2sleigh_bits_extract_256_64(z8_9, 0U));";
    assert!(low.contains(stored), "{low}");
    let whole = plain(caller(WHOLE_READ_A64).in_aarch64(), BASE + 0x10);
    assert!(whole.contains("StoreNotSpelled"), "{whole}");
    assert!(!whole.contains("r2sleigh_store_"), "{whole}");
}
