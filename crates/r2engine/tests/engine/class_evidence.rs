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
