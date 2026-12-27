//! The C data model a declaration is placed under is the target's cited row, never Unix's by
//! default: Windows ARM64 is LLP64 and runs no AAPCS64 (ROADMAP D832).

use crate::common;

use common::{BASE, Literal};
use r2engine::program::OpenProgram;

/// `f(info) { return UnhandledExceptionFilter(info); }` on arm64, the import's stub at `STUB`.
fn filtering() -> Literal {
    let mut code = vec![0u8; 0xa0];
    let words = [
        (0x30, 0xa9bf_7bfdu32), // stp x29, x30, [sp, #-16]!
        (0x34, 0x9400_0017),    // bl stub
        (0x38, 0xa8c1_7bfd),    // ldp x29, x30, [sp], #16
        (0x3c, 0xd65f_03c0),    // ret
        (0x90, 0x5800_0050),    // stub: ldr x16, [slot]
        (0x94, 0xd61f_0200),    // br x16
    ];
    for (at, word) in words {
        code[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    let code: &'static [u8] = Box::leak(code.into_boxed_slice());
    Literal::of_code(code, &[("f", BASE + 0x30, 0x10)])
        .in_aarch64()
        .importing_from("kernel32.dll", "UnhandledExceptionFilter")
        .pe()
}

/// An arm64 PE runs under no convention r2abi states, so nothing about it is AAPCS64's: its
/// function is refused, never placed under AAPCS64 with the `LONG` its import returns 8 bytes.
#[test]
fn an_arm64_pe_is_no_aapcs64_and_its_long_result_is_never_eight_bytes() {
    let mut program = OpenProgram::of(filtering());
    let info = program.function_info(BASE + 0x30).expect("it is described");
    assert_eq!(info.convention, None);
    let text = (program.rendered(BASE + 0x30).expect("it answers"))
        .response
        .output
        .into_text();
    assert!(
        text.contains("no calling convention for aarch64 64"),
        "{text}"
    );
    assert!(!text.contains("r2sleigh_unproven_u64"), "{text}");
}
