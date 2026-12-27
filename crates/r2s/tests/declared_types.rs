//! A printed type is a declared type (ROADMAP D884; doc/adr-declared-types.md): over
//! `tests/fixtures/src/declared_types.c`, whose operations state what its source does not.
#![cfg(feature = "sleigh")]

use std::path::PathBuf;
use std::process::Command;

const BUILDS: [&str; 4] = ["x64_O0", "x64_O2", "aarch64_O0", "aarch64_O2"];

/// What `script` prints for one fixture.
fn run(fixture: &str, script: &str) -> String {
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

/// `pdd` of every function `afl` lists in `fixture`.
fn every_function(fixture: &str) -> String {
    let listed = run(fixture, "afl");
    let entries = (listed.lines())
        .filter_map(|line| line.split_whitespace().next())
        .filter(|word| word.starts_with("0x"));
    let commands = entries.map(|entry| format!("pdd @ {entry}"));
    run(fixture, &commands.collect::<Vec<_>>().join(";"))
}

/// The subject a line declares: a `fcn_` header or extern, a member or a local.
fn subject(line: &str) -> Option<&'static str> {
    let text = line.trim();
    let statement = text.strip_suffix(';').unwrap_or(text);
    let function = |text: &str| {
        let head = text.split('(').next().unwrap_or_default();
        text.ends_with(')') && head.contains(" fcn_") && !head.contains('=')
    };
    if text.starts_with("return") || text.starts_with("typedef") {
        return None;
    }
    if function(statement) {
        return Some(if line.starts_with(' ') {
            "extern"
        } else {
            "header"
        });
    }
    let declares = line.starts_with("    ")
        && text.ends_with(';')
        && statement.contains(' ')
        && !statement.contains(['=', '(', '.', '>', '"']);
    let (_, name) = statement.rsplit_once(' ')?;
    // `r2sleigh_bits_N` is the prelude's own carrier of a wide register, not a subject.
    if name.starts_with("bytes[") {
        return None;
    }
    match name.starts_with("f_") || name.starts_with("_pad_") {
        _ if !declares || statement.starts_with("goto ") => None,
        true => Some("member"),
        false => Some("local"),
    }
}

/// Whether `text` holds a word that claims a sign, an integer class or a scalar pointee.
fn claims(text: &str) -> bool {
    let words = text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    let named = words.into_iter().any(|word| {
        let sized = word.trim_start_matches('_').trim_start_matches('u');
        (sized.starts_with("int") && sized.ends_with("_t"))
            || matches!(word, "char" | "_Bool" | "size_t" | "int" | "unsigned")
    });
    let float_pointee = text.contains("float*") || text.contains("double*");
    named || float_pointee || text.contains("void*")
}

#[test]
fn no_machine_operation_prints_a_sign_or_a_pointee() {
    for build in BUILDS {
        let text = every_function(&format!("declared_types_gcc_{build}"));
        let mut seen = std::collections::BTreeMap::<&str, usize>::new();
        for line in text.lines() {
            let Some(subject) = subject(line) else {
                continue;
            };
            *seen.entry(subject).or_default() += 1;
            assert!(!claims(line), "{build}: {subject} claims a type: {line}");
        }
        let subjects = seen.keys().copied().collect::<Vec<_>>();
        assert_eq!(subjects, ["extern", "header", "local", "member"], "{build}");
        assert!(seen["header"] > 100, "{build}: {seen:?}");
    }
}

/// A call returning in two registers is held in one local of both, which states no class either.
#[test]
fn the_local_holding_a_returned_pair_claims_no_type() {
    let text = every_function("../coverage/pinned/shapes_gcc_x64_O0");
    let pairs: Vec<_> = (text.lines())
        .filter(|line| subject(line) == Some("local") && line.contains(" pair_"))
        .collect();
    assert!(!pairs.is_empty(), "no call returns a pair");
    for line in pairs {
        assert!(!claims(line), "a pair claims a type: {line}");
    }
}

/// The proof line names each formal printed unproven and why, and none a declaration types.
#[test]
fn the_proof_line_names_each_unproven_parameter() {
    for build in BUILDS {
        for declared in ["", "g"] {
            let text = every_function(&format!("declared_types_gcc_{build}{declared}"));
            let (mut formals, mut named) = (Vec::new(), 0);
            for line in text.lines() {
                if subject(line) == Some("header") || line.ends_with(')') && !line.starts_with(' ')
                {
                    let list = line.split_once('(').expect("a header").1.split(", ");
                    formals = (list.enumerate())
                        .filter(|(_, formal)| formal.contains("r2sleigh_unproven_"))
                        .map(|(index, _)| index.to_string())
                        .collect();
                }
                let Some((_, proof)) = line.split_once("r2dec proof: ") else {
                    continue;
                };
                let lead = proof.split(';').next().unwrap_or_default();
                let noun = match formals.len() {
                    0 => {
                        assert!(!lead.contains("parameter"), "{build}{declared}: {line}");
                        continue;
                    }
                    1 => "parameter",
                    _ => "parameters",
                };
                let expected = format!("{noun} {}", formals.join(" "));
                assert!(lead.contains(&expected), "{build}{declared}: {line}");
                assert!(lead.contains("no declaration states"), "{line}");
                named += 1;
            }
            assert!(!declared.is_empty() || named > 100, "{build}: {named}");
        }
    }
}

/// A guard against losing a declaration: the same functions with their DWARF print what it declares,
/// as before D884: a signed and an unsigned scalar, a
/// pointee, a qualified pointee, a record's members and a result.
#[test]
fn a_declaration_prints_its_sign_and_its_pointee() {
    for build in BUILDS {
        let text = every_function(&format!("declared_types_gcc_{build}g"));
        for declared in [
            "uint64_t cstr(const uint8_t* b)",
            "uint32_t div_cast(uint32_t u)",
            "uint32_t udiv_cast(int32_t s)",
        ] {
            assert!(text.contains(declared), "{build}: no `{declared}`");
        }
        let members = text.split("struct A_A {").nth(1).unwrap_or_default();
        for member in ["int64_t x;", "int32_t y;", "char* z;"] {
            let body = members.split('}').next().unwrap_or_default();
            assert!(body.contains(member), "{build}: no `{member}` in {body}");
        }
    }
}
