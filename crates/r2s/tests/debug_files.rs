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

/// The fixture's bytes with the 20 bytes of its build ID set by `byte`.
fn with_id(name: &str, byte: impl Fn(usize) -> u8) -> Vec<u8> {
    let mut bytes = std::fs::read(fixture(name)).expect("read");
    let note = b"\x14\0\0\0\x03\0\0\0GNU\0";
    let at = bytes.windows(note.len()).position(|window| window == note);
    let at = at.expect("the note") + note.len();
    for (offset, held) in bytes[at..at + 20].iter_mut().enumerate() {
        *held = byte(offset);
    }
    bytes
}

/// What `i` says of the search, and how many functions carry a name of the debug file.
fn outcome(program: &Path, settings: &[String]) -> (String, usize) {
    let (ok, out, err) = run(
        program,
        settings,
        "i~debug file,dbg_file; afl~sym.free_pool",
    );
    assert!(ok && err.is_empty(), "{err}");
    let named = out.lines().filter(|line| line.contains("sym.free_pool"));
    (out.clone(), named.count())
}

/// `--build-id=0x00..`: every program so linked has the same ID, so it proves nothing.
#[test]
fn a_build_id_of_one_repeated_byte_proves_nothing() {
    let directory = placed("constant_id", &[]);
    std::fs::create_dir_all(&directory).expect("made");
    let program = directory.join("q");
    std::fs::write(&program, with_id(PROGRAM, |_| 0)).expect("written");
    std::fs::write(directory.join("q.debug"), with_id(LINKED, |_| 0)).expect("written");
    let (said, named) = outcome(&program, &roots(&directory));
    assert!(said.contains("q.debug: only its name matches"), "{said}");
    assert_eq!(named, 0, "{said}");
}

/// A second stripped copy has the build ID and nothing to say; the search goes past it.
#[test]
fn a_stripped_copy_is_refused_and_the_right_file_is_found() {
    let copy = ".debug/struct_pointers_x64";
    let directory = placed(
        "shadow",
        &[
            (PROGRAM, PROGRAM),
            (copy, PROGRAM),
            ("r/struct_pointers_x64.debug", LINKED),
        ],
    );
    let program = directory.join(PROGRAM);
    let (said, named) = outcome(&program, &roots(&directory.join("r")));
    assert!(
        said.contains("holds no DWARF and no symbol the program lacks"),
        "{said}"
    );
    assert!(
        said.contains("r/struct_pointers_x64.debug (build-id)"),
        "{said}"
    );
    assert_eq!(named, 1);
    let (said, named) = outcome(&program, &roots(&directory));
    assert!(!said.contains("dbg_file"), "{said}");
    assert_eq!(named, 0);
}

#[test]
fn a_damaged_debug_file_is_refused_and_the_right_file_is_found() {
    let directory = placed("damaged", &[("q", PROGRAM), ("r/q.debug", LINKED)]);
    let mut bytes = std::fs::read(fixture("struct_pointers_x64_zstd")).expect("read");
    let at = bytes
        .windows(4)
        .position(|window| window == [0x28, 0xb5, 0x2f, 0xfd]);
    bytes[at.expect("a zstd frame")] ^= 1;
    std::fs::write(directory.join("q.debug"), bytes).expect("written");
    let (said, named) = outcome(&directory.join("q"), &roots(&directory.join("r")));
    assert!(
        said.contains("q.debug: it does not read: .debug_info: "),
        "{said}"
    );
    assert!(said.contains("r/q.debug (build-id)"), "{said}");
    assert_eq!(named, 1);
}

/// `is` without its first column: a symbol keeps the row number of the program's own table, which
/// `strip` numbered anew.
fn symbols(of: &Path, settings: &[String]) -> Vec<Vec<String>> {
    let (_, out, _) = run(of, settings, "is");
    let row = |line: &str| line.split_whitespace().skip(1).map(str::to_owned).collect();
    let mut rows: Vec<Vec<String>> = out.lines().map(row).collect();
    rows.sort();
    rows
}

/// The program with its debug file answers as its unstripped build.
fn answers_as_its_twin(program: &Path, settings: &[String]) {
    let twin = fixture("../struct_pointers_O0g");
    assert_eq!(symbols(program, settings), symbols(&twin, &[]));
    let script = "aflj; pddj @ sym.depth";
    assert_eq!(run(program, settings, script), run(&twin, &[], script));
}

/// `strip -K main` leaves one symbol; the debug file's join it, each once.
#[test]
fn a_program_that_kept_one_symbol_gets_the_others() {
    let files = [("q", "struct_pointers_x64_main"), ("q.debug", LINKED)];
    answers_as_its_twin(&placed("kept_main", &files).join("q"), &[]);
}

/// The right build ID over a `.debug_info` cut to one byte, stored plainly.
#[test]
fn a_debug_file_with_cut_entries_is_refused_and_the_right_file_is_found() {
    let directory = placed("cut", &[("q", PROGRAM), ("r/q.debug", LINKED)]);
    let mut bytes = std::fs::read(fixture(LINKED)).expect("read");
    let word = |bytes: &[u8], at: usize, size: usize| {
        let held = bytes[at..at + size].iter().rev();
        held.fold(0, |value, byte| value << 8 | usize::from(*byte))
    };
    let (table, names) = (word(&bytes, 0x28, 8), word(&bytes, 0x3e, 2));
    let strings = word(&bytes, table + names * 64 + 0x18, 8);
    let header = (0..word(&bytes, 0x3c, 2))
        .map(|index| table + index * 64)
        .find(|header| bytes[strings + word(&bytes, *header, 4)..].starts_with(b".debug_info\0"));
    let size = header.expect("the section") + 0x20;
    bytes[size..size + 8].copy_from_slice(&1_u64.to_le_bytes());
    std::fs::write(directory.join("q.debug"), bytes).expect("written");
    let (said, named) = outcome(&directory.join("q"), &roots(&directory.join("r")));
    assert!(
        said.contains("q.debug: it does not read: .debug_info: "),
        "{said}"
    );
    assert!(said.contains("r/q.debug (build-id)"), "{said}");
    assert_eq!(named, 1);
}

/// `strip -g` leaves every symbol. The program's own copy adds none, and the DWARF is found.
#[test]
fn a_copy_with_the_same_symbols_does_not_end_the_search() {
    let copy = ".debug/struct_pointers_x64_g";
    let program = "struct_pointers_x64_g";
    let files = [
        (program, program),
        (copy, program),
        ("r/struct_pointers_x64_g.debug", LINKED),
    ];
    let directory = placed("same_symbols", &files);
    let settings = roots(&directory.join("r"));
    let (said, _) = outcome(&directory.join(program), &settings);
    assert!(said.contains("no symbol the program lacks"), "{said}");
    assert!(
        said.contains("r/struct_pointers_x64_g.debug (build-id)"),
        "{said}"
    );
    answers_as_its_twin(&directory.join(program), &settings);
}

/// A file with new symbols and no DWARF is used only where none with DWARF follows.
#[test]
fn a_file_with_symbols_alone_gives_way_to_dwarf() {
    let copy = ".debug/struct_pointers_x64";
    let symbols = "struct_pointers_x64_g";
    let files = [
        (PROGRAM, PROGRAM),
        (copy, symbols),
        ("r/struct_pointers_x64.debug", LINKED),
    ];
    let directory = placed("symbols_alone", &files);
    let program = directory.join(PROGRAM);
    let (said, named) = outcome(&program, &roots(&directory.join("absent")));
    assert!(
        said.contains(".debug/struct_pointers_x64 (build-id)"),
        "{said}"
    );
    assert_eq!(named, 1);
    let (said, named) = outcome(&program, &roots(&directory.join("r")));
    assert!(
        said.contains("holds no DWARF, and another file is used"),
        "{said}"
    );
    assert!(
        said.contains("r/struct_pointers_x64.debug (build-id)"),
        "{said}"
    );
    assert_eq!(named, 1);
}

/// Neither a size nor a kind of file is worth reading 3 GB or waiting for a writer.
#[test]
fn a_file_too_large_or_not_regular_is_refused_unread() {
    let directory = placed("unreadable", &[(PROGRAM, PROGRAM)]);
    let large = std::fs::File::create(directory.join(LINKED)).expect("made");
    large.set_len(3 << 30).expect("sparse");
    std::fs::create_dir_all(directory.join(".debug").join(LINKED)).expect("made");
    let fifo = directory.join(".debug").join(PROGRAM);
    let made = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo runs");
    assert!(made.success());
    let refused = said(&directory, &roots(&directory.join("r")));
    assert_eq!(refused.len(), 3, "{refused:?}");
    assert!(
        refused[0].ends_with("it is 3221225472 bytes, over the 1073741824-byte limit"),
        "{refused:?}"
    );
    assert!(
        refused[1..]
            .iter()
            .all(|line| line.ends_with("it is no regular file")),
        "{refused:?}"
    );
}

/// The link's name is printed, so one that holds an escape sequence names nothing.
#[test]
fn a_link_with_a_control_character_is_refused() {
    let directory = placed("escape", &[(LINKED, LINKED)]);
    let mut bytes = std::fs::read(fixture(PROGRAM)).expect("read");
    let at = bytes
        .windows(LINKED.len())
        .position(|window| window == LINKED.as_bytes());
    bytes[at.expect("the link")] = 0x1b;
    let program = directory.join("q");
    std::fs::write(&program, bytes).expect("written");
    let (_, out, _) = run(&program, &roots(&directory), "idl; i~debug file");
    assert!(out.contains("holds a control character"), "{out}");
    assert!(!out.contains('\u{1b}'), "{out:?}");
}

/// A stripped object file with a link says that its debug file is not read.
#[test]
fn a_relocatable_file_says_its_debug_file_is_not_read() {
    let (ok, out, _) = run(&fixture("relocatable.o"), &[], "i~debug file");
    assert!(
        ok && out.ends_with("the debug file of a relocatable file is not read"),
        "{out}"
    );
}
