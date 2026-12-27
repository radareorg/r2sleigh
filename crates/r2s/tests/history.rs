//! An answer is a function of the bytes and the request, never of the commands before it (D573).

#![cfg(feature = "sleigh")]

use std::path::PathBuf;
use std::process::Command;

const HASHES: &str = "tests/coverage/pinned/hashes_gcc_x64_O2";
/// `fnv1a32`, whose result only a call in `main` reads.
const FNV1A32: u64 = 0x401330;
/// `djb2` and `murmur3_32`, asked before it in either order.
const OTHERS: [u64; 2] = [0x4013b0, 0x401680];

fn shell(fixture: &str, script: &str) -> String {
    let binary = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(fixture);
    let done = Command::new(env!("CARGO_BIN_EXE_r2s"))
        .env("R2S_THREADS", "1")
        .args(["-q", "-c", script])
        .arg(binary)
        .output()
        .expect("the shell runs");
    assert!(done.status.success(), "{script}: {done:?}");
    String::from_utf8_lossy(&done.stdout).into_owned()
}

/// `pdd`, `pdf`, `afi`, `afb` and `agf` print the same bytes alone, after `aa`, after `afl`, and
/// after two other functions' `pdd` in both orders.
#[test]
fn an_answer_is_the_same_whatever_ran_before_it() {
    let [one, two] = OTHERS;
    for command in ["pdd", "pdf", "afi", "afb", "agf"] {
        let asked = format!("{command} @ {FNV1A32:#x}");
        let alone = shell(HASHES, &asked);
        assert!(!alone.is_empty(), "{asked}");
        let prefixes = [
            "aa".to_owned(),
            "afl".to_owned(),
            format!("pdd @ {one:#x}; pdd @ {two:#x}"),
            format!("pdd @ {two:#x}; pdd @ {one:#x}"),
        ];
        for prefix in prefixes {
            let before = shell(HASHES, &prefix);
            let after = shell(HASHES, &format!("{prefix}; {asked}"));
            assert_eq!(after, format!("{before}{alone}"), "`{prefix}; {asked}`");
        }
    }
}

/// Every request reads the program's callers: `aa` is a survey and moves no answer. A call's read
/// rests on the ub-free source, never the closed world (R1, D721).
#[test]
fn a_cold_answer_names_the_premise_its_callers_read() {
    let text = shell(HASHES, &format!("pdd @ {FNV1A32:#x}"));
    assert!(
        text.contains("a call reads the result (assuming ub-free)"),
        "{text}"
    );
    assert!(!text.contains("closed-world"), "{text}");
}

/// `_init` writes RAX on its path to `ret` and nothing reads it: the `ret` note states the result
/// `afi` states, never `returns rax` (D584; bomb `phase_3` is the same class).
#[test]
fn a_ret_note_states_the_result_afi_states() {
    let listing = shell(HASHES, "pdf @ 0x401000");
    let info = shell(HASHES, "afi @ 0x401000");
    assert!(info.contains("result: unproven ; ! rax, Written"), "{info}");
    // An unproven result is a refusal kind: `!`, no basis word (D579's speller at the merge).
    assert!(
        listing.contains("ret                         ; ! result unproven (rax, Written)"),
        "{listing}"
    );
    assert!(!listing.contains("returns rax"), "{listing}");
}

const FP: &str = "tests/fixtures/float_params_clang_aarch64_O2";
const PARTIAL: &str = "tests/fixtures/float_partial_clang_aarch64_O2";

/// D358: clang 18 -O2 AArch64 float bodies name their parameters cold, as after `aa`: read by a
/// caller and written on one path (`scale`).
#[test]
fn a_cold_arm64_float_body_names_its_parameters_as_aa_does() {
    for (fixture, at, prototype) in [
        (FP, 0x210158, "float fcn_210158(float arg0, float arg1)"),
        (
            FP,
            0x210160,
            "double fcn_210160(r2sleigh_unproven_u32 arg0, double arg1)",
        ),
        (
            PARTIAL,
            0x210158,
            "double fcn_210158(r2sleigh_unproven_u8* arg0, r2sleigh_unproven_u32 arg1, double arg2)",
        ),
        (
            PARTIAL,
            0x210174,
            "float fcn_210174(r2sleigh_unproven_u32 arg0, float arg1, float arg2)",
        ),
    ] {
        let asked = format!("pdd @ {at:#x}");
        let cold = shell(fixture, &asked);
        let header = cold
            .lines()
            .find(|line| line.contains("fcn_"))
            .unwrap_or_default();
        assert!(header.ends_with(prototype), "{cold}");
        let surveyed = shell(fixture, "aa");
        assert_eq!(
            shell(fixture, &format!("aa; {asked}")),
            format!("{surveyed}{cold}"),
            "{asked}"
        );
    }
}

/// `dcmp`'s bytes are the tail of `entry0`'s body and `alone`'s no listed body's, so cold and
/// after `aa` `pdd` reads `entry0` at the one and refuses the other, as `afi` answers (D749).
#[test]
fn a_body_discovery_lists_no_function_for_is_no_function_pdd_renders() {
    let entry0 = shell(FP, "pdd @ entry0");
    for script in ["pdd @ 0x21016c", "aa; pdd @ 0x21016c"] {
        assert!(shell(FP, script).ends_with(&entry0), "{script}");
    }
    assert!(shell(FP, "afi @ 0x21016c").contains("addr: 0x00210178"));
    let binary = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(PARTIAL);
    for script in ["pdd @ 0x210188", "aa; pdd @ 0x210188", "afi @ 0x210188"] {
        let done = Command::new(env!("CARGO_BIN_EXE_r2s"))
            .args(["-q", "-c", script])
            .arg(&binary)
            .output()
            .expect("the shell runs");
        let said = String::from_utf8_lossy(&done.stderr);
        assert!(!done.status.success(), "{script}: {done:?}");
        let reason = "no function holds 0x210188: no body the program lists reaches it";
        assert!(said.contains(reason), "{script}: {said}");
        assert!(!String::from_utf8_lossy(&done.stdout).contains("fcn_210188"));
    }
}
