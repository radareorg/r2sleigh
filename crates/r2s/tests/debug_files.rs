//! Where r2s finds a separate debug file, and what it says of one it refuses (D940). Each case is
//! its own directory, so the paths are this run's and the answers are compared, not blessed.

#![cfg(feature = "sleigh")]

use std::path::{Path, PathBuf};
use std::process::Command;

const PROGRAM: &str = "struct_pointers_x64";
const LINKED: &str = "struct_pointers_x64.debug";

fn fixture(name: &str) -> PathBuf {
    (Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/debug_files")).join(name)
}

/// A new directory of this case holding `files`, each `(path in it, fixture)`.
fn placed(case: &str, files: &[(&str, &str)]) -> PathBuf {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("debug_files_{case}"));
    let _ = std::fs::remove_dir_all(&directory);
    for (to, from) in files {
        let to = directory.join(to);
        std::fs::create_dir_all(to.parent().expect("in the case")).expect("made");
        std::fs::copy(fixture(from), to).expect("copied");
    }
    directory
}

fn run(program: &Path, settings: &[String], script: &str) -> (bool, String, String) {
    let done = Command::new(env!("CARGO_BIN_EXE_r2s"))
        .env("R2S_THREADS", "1")
        .args(settings.iter().flat_map(|setting| ["-e", setting]))
        .args(["-q", "-c", script])
        .arg(program)
        .output()
        .expect("the shell runs");
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim_end().to_owned();
    (
        done.status.success(),
        text(&done.stdout),
        text(&done.stderr),
    )
}

fn roots(directory: &Path) -> Vec<String> {
    vec![format!("dir.debuglink={}", directory.display())]
}

/// `idl` after the link's own line, for the program in `directory`.
fn said(directory: &Path, settings: &[String]) -> Vec<String> {
    let (ok, out, err) = run(&directory.join(PROGRAM), settings, "idl");
    assert!(ok && err.is_empty(), "{err}");
    let mut lines = out.lines().map(str::to_owned);
    assert_eq!(lines.next().as_deref(), Some(LINKED));
    lines.collect()
}

#[test]
fn a_debug_file_is_found_in_each_local_place() {
    let id = String::from_utf8(
        std::fs::read(fixture("struct_pointers_x64.build-id")).expect("the recorded build ID"),
    );
    let id = id.expect("hexadecimal");
    let by_id = format!("root/.build-id/{}/{}.debug", &id[..2], id[2..].trim());
    for (case, at) in [
        ("beside", LINKED),
        ("dot_debug", ".debug/struct_pointers_x64.debug"),
        ("by_id", &*by_id),
        ("flat", "root/struct_pointers_x64.debug"),
    ] {
        let directory = placed(case, &[(PROGRAM, PROGRAM), (at, LINKED)]);
        let used = format!("used {} (build-id)", directory.join(at).display());
        assert_eq!(said(&directory, &roots(&directory.join("root"))), [used]);
    }
}

#[test]
fn the_debug_file_gives_the_debug_builds_answer() {
    let directory = placed("answer", &[(PROGRAM, PROGRAM), (LINKED, LINKED)]);
    let script = "aflj; pddj @ sym.depth; pddj @ sym.free_pool; is; afl";
    let twin = fixture("../struct_pointers_O0g");
    let with = run(&directory.join(PROGRAM), &roots(&directory), script);
    assert_eq!(with, run(&twin, &[], script));
    assert!(
        with.1
            .contains("int32_t depth(struct Node* leaves, struct pool* p, int32_t index)"),
        "{}",
        with.1
    );
}

#[test]
fn bin_dbginfo_false_looks_for_nothing() {
    let beside = placed("disabled", &[(PROGRAM, PROGRAM), (LINKED, LINKED)]);
    let alone = placed("alone", &[(PROGRAM, PROGRAM)]);
    let off = ["bin.dbginfo=false".to_owned()];
    assert!(said(&beside, &off).is_empty());
    let script = "aflj; is; i~!file";
    let without = run(&alone.join(PROGRAM), &roots(&alone), script);
    assert_eq!(run(&beside.join(PROGRAM), &off, script), without);
}

/// Another program's debug file under the linked name, and one that is no ELF.
#[test]
fn a_file_that_is_not_the_programs_is_refused_by_name_and_reason() {
    let directory = placed(
        "refused",
        &[(PROGRAM, PROGRAM), (LINKED, "../held_types_gcc_x64_O2g")],
    );
    std::fs::create_dir(directory.join(".debug")).expect("made");
    std::fs::write(directory.join(".debug").join(LINKED), b"no ELF").expect("written");
    let refused = said(&directory, &roots(&directory));
    assert_eq!(refused.len(), 2, "{refused:?}");
    let first = format!(
        "refused {}: its build ID is ",
        directory.join(LINKED).display()
    );
    assert!(refused[0].starts_with(&first), "{refused:?}");
    assert!(refused[1].contains("it does not read: "), "{refused:?}");
    let (_, info, _) = run(&directory.join(PROGRAM), &roots(&directory), "i");
    assert_eq!(info.matches("debug file refused: ").count(), 2, "{info}");
    assert!(!info.contains("dbg_file"), "{info}");
}

#[test]
fn the_settings_are_read_at_opening_and_only_there() {
    let program = fixture(PROGRAM);
    let (_, out, err) = run(
        &program,
        &[],
        "e dir.debuglink; e dir.debuglink=/tmp; e bin.dbginfo=0",
    );
    assert_eq!(out, "/usr/lib/debug");
    assert_eq!(
        err.matches("is read when the program opens").count(),
        2,
        "{err}"
    );
    let (ok, _, err) = run(&program, &["bin.dbginfo=maybe".to_owned()], "i");
    assert!(!ok && err.contains("bin.dbginfo"), "{err}");
}

/// `i` and `ij` name the file under radare2's name for it.
#[test]
fn the_info_view_names_the_file() {
    let program = fixture(PROGRAM);
    let (_, out, _) = run(&program, &[], "i~dbg_file; ij");
    let path = fixture(LINKED).display().to_string();
    let mut lines = out.lines();
    let row = lines.next().expect("a row");
    assert!(
        row.starts_with("dbg_file") && row.ends_with(&format!("{path} (build-id)")),
        "{row}"
    );
    let json: serde_json::Value = serde_json::from_str(lines.next().expect("json")).expect("json");
    assert_eq!(json["bin"]["dbg_file"], path);
}

/// A section that does not read is named, and the function keeps its untyped answer.
#[test]
fn an_unread_section_is_named_in_i() {
    let mut bytes = std::fs::read(fixture("struct_pointers_x64_zstd")).expect("read");
    let magic = [0x28, 0xb5, 0x2f, 0xfd];
    let at = bytes.windows(4).position(|window| window == magic);
    bytes[at.expect("a zstd frame")] ^= 1;
    let directory = placed("unread", &[(PROGRAM, PROGRAM)]);
    let program = directory.join("damaged");
    std::fs::write(&program, bytes).expect("written");
    let (ok, out, _) = run(&program, &[], "i~debug section");
    assert!(
        ok && out.starts_with("debug section refused: .debug_info: "),
        "{out}"
    );
}
