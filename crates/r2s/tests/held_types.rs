//! A declared type the graph holds whole prints as declared, and one it holds incompletely claims
//! its width alone (ROADMAP D890): `tests/fixtures/src/held_types.c`, and
//! `declarators.c` for clang's own.
#![cfg(feature = "sleigh")]

use std::path::PathBuf;
use std::process::Command;

const BUILDS: [&str; 4] = ["x64_O0", "x64_O2", "aarch64_O0", "aarch64_O2"];

/// What one script prints for one fixture.
fn ran(fixture: &str, script: &str) -> String {
    let binary = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(fixture);
    let done = Command::new(env!("CARGO_BIN_EXE_r2s"))
        .env("R2S_THREADS", "1")
        .args(["-q", "-c", script])
        .arg(binary)
        .output()
        .expect("the shell runs");
    assert!(done.status.success(), "{:?}", done.stderr);
    String::from_utf8_lossy(&done.stdout).into_owned()
}

fn decompiled(fixture: &str, function: &str) -> String {
    ran(fixture, &format!("s sym.{function};pdd"))
}

/// Each `(function, header)` prints that header in every build.
fn headers(cases: &[(&str, &str)]) {
    for build in BUILDS {
        for (function, header) in cases {
            let text = decompiled(&format!("held_types_gcc_{build}g"), function);
            assert!(text.lines().any(|line| line == *header), "{build}: {text}");
        }
    }
}

#[test]
fn a_declared_bool_prints_as_one() {
    headers(&[
        ("even", "_Bool even(uint32_t n)"),
        ("flagged", "int32_t flagged(_Bool b, int32_t x)"),
        ("both", "_Bool both(_Bool a, _Bool b)"),
        ("over", "_Bool over(int32_t k)"),
        ("on", "int32_t on(struct plain* p)"),
    ]);
    for build in BUILDS {
        let text = decompiled(&format!("held_types_gcc_{build}g"), "on");
        assert!(text.contains("    _Bool on;\n"), "{build}: {text}");
    }
}

/// C converts to `_Bool` by `!= 0` over the whole operand, and the ABI states the low byte alone.
#[test]
fn a_bool_is_converted_from_its_byte() {
    for build in BUILDS {
        for function in ["even", "both"] {
            let text = decompiled(&format!("held_types_gcc_{build}g"), function);
            assert!(!text.contains("CallNotRendered"), "{build}: {text}");
            assert!(text.contains("return (_Bool)"), "{build}: {text}");
            for cast in text.split("(_Bool)").skip(1) {
                assert!(cast.starts_with("(uint8_t)"), "{build}: {text}");
            }
        }
    }
}

/// The value the graph lacks a part of prints unproven; what it holds whole beside it does not.
#[test]
fn an_incomplete_type_claims_its_width_and_nothing_else() {
    headers(&[
        ("poll", "int32_t poll(r2sleigh_unproven_u8* status)"),
        (
            "status_of",
            "r2sleigh_unproven_u8* status_of(struct held* h)",
        ),
        ("indirect", "int32_t indirect(r2sleigh_unproven_u8* slot)"),
        (
            "widen",
            "r2sleigh_unproven_u8* widen(r2sleigh_unproven_u8* p)",
        ),
        (
            "watch",
            "int32_t watch(r2sleigh_unproven_u8* f, r2sleigh_unproven_u8* s)",
        ),
    ]);
    for build in BUILDS {
        let text = decompiled(&format!("held_types_gcc_{build}g"), "last_of");
        for member in [
            "_Bool ready;",
            "r2sleigh_unproven_u8* status;",
            "r2sleigh_unproven_u128 wide;",
            "int64_t last;",
        ] {
            assert!(text.contains(member), "{build}: no `{member}` in {text}");
        }
        let text = decompiled(&format!("held_types_gcc_{build}g"), "seq_of");
        for member in [
            "struct chain* next;",
            "r2sleigh_unproven_u32 seq;",
            "r2sleigh_unproven_u32 log[2];",
        ] {
            assert!(text.contains(member), "{build}: no `{member}` in {text}");
        }
    }
}

/// The low byte the result holds is the load itself, as for an integer of its width.
#[test]
fn a_bool_result_reads_its_carrier_low_byte() {
    for build in ["x64_O0", "aarch64_O0"] {
        let text = decompiled(&format!("held_types_gcc_{build}g"), "over");
        let returned = "return (_Bool)(uint8_t)r2sleigh_load_u8(";
        assert!(text.contains(returned), "{build}: {text}");
    }
}

/// The proof line and `pddj` say what the declaration states and the graph does not hold.
#[test]
fn the_refused_part_is_named() {
    for (function, named) in [
        ("poll", "parameter 0 (volatile)"),
        ("status_of", "the result (volatile)"),
        (
            "widen",
            "the result (float-format), parameter 0 (float-format)",
        ),
    ] {
        for build in BUILDS {
            let text = decompiled(&format!("held_types_gcc_{build}g"), function);
            let clause = format!("; declared, but not held whole: {named}");
            assert!(text.contains(&clause), "{build}: {text}");
        }
    }
    let json = ran("held_types_gcc_x64_O2g", "s sym.poll;pddj");
    let unheld = r#""unheld_types":[{"subject":"parameter 0","lacks":"volatile"}]"#;
    assert!(json.contains(unheld), "{json}");
    let whole = decompiled("held_types_gcc_x64_O2g", "even");
    assert!(!whole.contains("not held whole"), "{whole}");
}

/// A global is declared at a type held whole, and at none where `volatile` would be dropped.
#[test]
fn a_volatile_global_is_declared_at_no_type() {
    for build in ["x64_O0", "x64_O2"] {
        let fixture = format!("held_types_gcc_{build}g");
        let volatile = decompiled(&fixture, "tick");
        assert!(volatile.contains("extern char ticks[];"), "{volatile}");
        assert!(
            volatile.contains("1 data object type refused"),
            "{volatile}"
        );
        let whole = decompiled(&fixture, "is_armed");
        assert!(whole.contains("extern _Bool armed;"), "{whole}");
    }
}

/// `callback *` is a pointer to a pointer to code: neither level is lost.
#[test]
fn a_pointer_to_a_code_pointer_keeps_both_levels() {
    headers(&[
        (
            "call_slot",
            "int32_t call_slot(int32_t (**slot)(int32_t), int32_t x)",
        ),
        (
            "call_plain",
            "int32_t call_plain(int32_t (*f)(int32_t), int32_t x)",
        ),
    ]);
}

/// Clang states an array's `const` on the array: the spelling puts it on the element, and ends.
#[test]
fn a_pointer_to_a_const_array_is_spelled() {
    let text = ran("declarators_clang_x64_O0g", "s sym.same_row;pdd;afv");
    let cast = "return (const int32_t(*)[4])stack_m16_1;";
    assert!(text.contains(cast), "{text}");
    assert!(text.contains("var const int64_t(*)[2] t @"), "{text}");
}

/// `_Atomic` is stated and not held, as `volatile` is: a parameter, a member and a global.
#[test]
fn an_atomic_object_claims_its_width() {
    let fixture = "declarators_clang_x64_O0g";
    let text = decompiled(fixture, "bump");
    assert!(
        text.contains("int32_t bump(r2sleigh_unproven_u8* p)"),
        "{text}"
    );
    let clause = "; declared, but not held whole: parameter 0 (atomic)";
    assert!(text.contains(clause), "{text}");
    let text = decompiled(fixture, "end_of");
    for member in [
        "r2sleigh_unproven_u32 hits;",
        "r2sleigh_unproven_u8* last;",
        "r2sleigh_unproven_u32 log[2];",
        "int64_t end;",
    ] {
        assert!(text.contains(member), "no `{member}` in {text}");
    }
    let text = decompiled(fixture, "beat");
    assert!(text.contains("extern char beats[];"), "{text}");
}
