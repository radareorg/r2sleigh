//! A parameter row whose evidence proves no class is unproven with the cause named, never a
//! default integer (blocker B4; ROADMAP D610, D862).

use crate::common;

use common::{BASE, Literal};
use r2engine::program::OpenProgram;

/// The function at `at` rendered after `aa`.
fn rendered(program: Literal, at: u64) -> String {
    let mut open = OpenProgram::of(program);
    open.analyse_program().expect("it surveys");
    let rendering = open.rendered(at).expect("it renders");
    rendering.response.output.into_text()
}

/// `f` spills `rdi` and reloads it into a store to a global: no use states its class; `k` calls
/// `f` with a constant.
const SPILLED: &[u8] = &[
    0x48, 0x89, 0x7c, 0x24, 0xf8, // 1000 f: mov [rsp-8], rdi
    0x48, 0x8b, 0x44, 0x24, 0xf8, // 1005 mov rax, [rsp-8]
    0x48, 0x89, 0x05, 0xf0, 0x0f, 0x00, 0x00, // 100a mov [rip+0xff0], rax
    0xc3, // 1011 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1012
    0xbf, 0x07, 0x00, 0x00, 0x00, // 1020 k: mov edi, 7
    0xe8, 0xd6, 0xff, 0xff, 0xff, // 1025 call f
    0xc3, // 102a ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 102b padding
];

/// A spilled and reloaded word stated nowhere is Top: its carrier is unproven, never the word
/// that claims an integer.
#[test]
fn a_parameter_only_spilled_and_stored_is_unproven_for_want_of_class_evidence() {
    let functions = [("f", BASE, 0x12), ("k", BASE + 0x20, 0xb)];
    let text = rendered(Literal::of_code(SPILLED, &functions), BASE);
    assert!(
        text.contains("parameter 0 is unproven (NoClassEvidence)"),
        "{text}"
    );
    assert!(text.contains("r2sleigh_unproven_u64 arg0"), "{text}");
    assert!(!text.contains("r2sleigh_word_u64 arg0"), "{text}");
}

/// `walk(p, end)` sums the words of `[p, end)` through its loop merge; `shift` loads through the
/// same merge and shifts it right arithmetically; `positive(x)` returns `x > 0`.
const MERGES: &[u8] = &[
    0x31, 0xc0, // 1000 walk: xor eax, eax
    0x48, 0x39, 0xf7, // 1002 cmp rdi, rsi
    0x73, 0x08, // 1005 jae 0x100f
    0x03, 0x07, // 1007 add eax, [rdi]
    0x48, 0x83, 0xc7, 0x04, // 1009 add rdi, 4
    0xeb, 0xf3, // 100d jmp 0x1002
    0xc3, // 100f ret
    0x31, 0xc0, // 1010 shift: xor eax, eax
    0x03, 0x07, // 1012 add eax, [rdi]
    0x48, 0x89, 0xf9, // 1014 mov rcx, rdi
    0x48, 0xc1, 0xf9, 0x03, // 1017 sar rcx, 3
    0x01, 0xc8, // 101b add eax, ecx
    0x48, 0x83, 0xc7, 0x04, // 101d add rdi, 4
    0xff, 0xce, // 1021 dec esi
    0x75, 0xed, // 1023 jne 0x1012
    0xc3, // 1025 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1026 padding
    0x31, 0xc0, // 1030 positive: xor eax, eax
    0x83, 0xff, 0x00, // 1032 cmp edi, 0
    0x0f, 0x9f, 0xc0, // 1035 setg al
    0xc3, // 1038 ret
];

fn merged(at: u64) -> String {
    let functions = [
        ("walk", BASE, 0x10),
        ("shift", BASE + 0x10, 0x16),
        ("positive", BASE + 0x30, 9),
    ];
    rendered(Literal::of_code(MERGES, &functions), at)
}

/// Pointers are ordered unsigned too, so a pointer-wide unsigned compare proves no integer: not of
/// the merge the loop loads through, nor of the bound it is compared with.
#[test]
fn an_unsigned_compare_proves_no_integer_at_pointer_width() {
    let text = merged(BASE);
    assert!(
        text.contains("walk(r2sleigh_unproven_u64 arg0, r2sleigh_unproven_u64 arg1)"),
        "{text}"
    );
    // The body reads four bytes through it, so the pointee is stated; no certified access is.
    assert!(
        text.contains("parameter 0 is unproven (PointerUncertified)"),
        "{text}"
    );
    assert!(
        text.contains("parameter 1 is unproven (NoClassEvidence)"),
        "{text}"
    );
}

/// A merge loaded through and shifted arithmetically is a pointer and an integer: the stated sign
/// does not hide the conflict.
#[test]
fn a_stated_sign_does_not_hide_a_class_conflict() {
    let text = merged(BASE + 0x10);
    assert!(
        text.contains("parameter 0 is unproven (ClassConflict)"),
        "{text}"
    );
    assert!(text.contains("shift(r2sleigh_unproven_u64 arg0"), "{text}");
}

/// A signed compare proves an integer whatever reads its result; no branch does here, so the sign
/// stays unstated (D265).
#[test]
fn a_returned_signed_compare_proves_an_integer() {
    let text = merged(BASE + 0x30);
    assert!(text.contains("positive(r2sleigh_word_u32 arg0)"), "{text}");
    assert!(!text.contains("NoClassEvidence"), "{text}");
}
