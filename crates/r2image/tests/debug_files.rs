//! A stripped program with its separate debug file is the image its unstripped build is, and one
//! refused changes nothing (doc/adr-debug-files.md; tests/fixtures/README.md has the recipe).

use std::fs::File;
use std::path::PathBuf;

use r2image::{CompanionProof, CompanionRefusal, Image, Opening, SourceLanguage};

const PROGRAM: &str = "debug_files/struct_pointers_x64";
const DEBUG: &str = "debug_files/struct_pointers_x64.debug";
const TWIN: &str = "struct_pointers_O0g";
const LINK: &str = "struct_pointers_x64.debug";

fn fixture(name: &str) -> PathBuf {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures");
    PathBuf::from(root).join(name)
}

fn opening(name: &str) -> Opening {
    Opening::open(fixture(name)).expect("it maps")
}

fn offered(program: &str, file: &str) -> (Result<CompanionProof, CompanionRefusal>, Image) {
    let mut opening = opening(program);
    let file = File::open(fixture(file)).expect("the debug file");
    let answer = opening.offer("under another name", &file);
    let answer = answer.map(|taken| taken.proof);
    (answer, opening.image().expect("an elf").0)
}

#[test]
fn a_proved_debug_file_completes_the_image() {
    let (proof, image) = offered(PROGRAM, DEBUG);
    let twin = Image::open(fixture(TWIN)).expect("the unstripped build");
    assert_eq!(proof, Ok(CompanionProof::BuildId));
    assert_eq!(image.symbols(), twin.symbols());
    assert!((image.symbols().iter()).any(|symbol| symbol.section.is_some()));
    assert_eq!(
        image.container().declarations,
        twin.container().declarations
    );
    assert_eq!(image.container().languages, twin.container().languages);
    // `sym.depth` lies in the one compile unit, which states C.
    let ranges = &image.container().languages.ranges;
    assert!(
        ranges
            .iter()
            .any(|(range, language)| range.contains(&0x1199) && *language == SourceLanguage::C),
        "{ranges:?}"
    );
    assert_eq!(image.container().unwind, twin.container().unwind);
    assert_eq!(image.debug_refused(), []);
}

/// Go units declare no function, and the image says so once.
#[test]
fn an_image_states_that_its_go_units_declare_nothing() {
    let data = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/dwarf_go_gnu.elf");
    let image = Image::open(data).expect("an elf");
    let [(section, why)] = image.debug_refused() else {
        panic!("{:?}", image.debug_refused());
    };
    assert_eq!(*section, ".debug_info");
    assert!(why.starts_with("Go units declare no function"), "{why}");
    assert_eq!(image.container().declarations.functions().count(), 1);
}

#[test]
fn a_refused_file_changes_nothing() {
    let (refused, image) = offered(PROGRAM, "held_types_gcc_x64_O2g");
    assert!(matches!(refused, Err(CompanionRefusal::BuildId { .. })));
    let alone = Image::open(fixture(PROGRAM)).expect("an elf");
    assert_eq!(image.symbols(), alone.symbols());
    assert_eq!(image.container().declarations.functions().count(), 0);
}

/// The debug file's rows join its own, and a row both tables hold is one symbol.
#[test]
fn a_program_with_a_symbol_table_keeps_it() {
    let (proof, image) = offered(TWIN, DEBUG);
    assert_eq!(proof, Ok(CompanionProof::BuildId));
    let twin = Image::open(fixture(TWIN)).expect("an elf");
    assert_eq!(image.symbols(), twin.symbols());
}

#[test]
fn an_opening_says_which_debug_file_completes_it() {
    let wanted = opening(PROGRAM).wanted().expect("it holds no DWARF");
    let link = wanted.link.expect("a link").expect("a file name");
    assert_eq!(link.name, LINK);
    assert_eq!(wanted.build_id.map(|id| id.len()), Some(40));
    assert_eq!(opening(TWIN).wanted(), None);
}

/// A section that does not decode is listed by its uncompressed name.
#[test]
fn an_image_lists_the_debug_sections_that_do_not_read() {
    let mut bytes = std::fs::read(fixture("debug_files/struct_pointers_x64_zstd")).expect("read");
    let magic = [0x28, 0xb5, 0x2f, 0xfd];
    let at = bytes.windows(4).position(|window| window == magic);
    bytes[at.expect("a zstd frame")] ^= 1;
    let image = Image::parse(bytes).expect("an elf");
    let [(section, why)] = image.debug_refused() else {
        panic!("{:?}", image.debug_refused());
    };
    assert_eq!(*section, ".debug_info");
    assert!(why.contains("zstd"), "{why}");
    assert_eq!(image.container().declarations.functions().count(), 0);
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).expect("read")
}

/// `bytes` as a file of this test's own.
fn written(name: &str, bytes: &[u8]) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, bytes).expect("written");
    path
}

/// `field`, at its offset in the ELF64 header of the section named `name`, set to `value`.
fn with_section(mut bytes: Vec<u8>, name: &str, field: usize, value: u32) -> Vec<u8> {
    let word = |at: usize, size: usize| {
        let held = &bytes[at..at + size];
        held.iter()
            .rev()
            .fold(0, |value, byte| value << 8 | usize::from(*byte))
    };
    let (table, names) = (word(0x28, 8), word(0x3e, 2));
    let strings = word(table + names * 64 + 0x18, 8);
    let spelled = [name.as_bytes(), b"\0"].concat();
    let header = (0..word(0x3c, 2))
        .map(|index| table + index * 64)
        .find(|header| bytes[strings + word(*header, 4)..].starts_with(&spelled))
        .expect("the section");
    bytes[header + field..][..4].copy_from_slice(&value.to_le_bytes());
    bytes
}

const NAME: usize = 0;
const KIND: usize = 4;
const SIZE: usize = 0x20;

fn answered(name: &str, bytes: &[u8]) -> Result<CompanionProof, CompanionRefusal> {
    let file = File::open(written(name, bytes)).expect("the debug file");
    let taken = opening(PROGRAM).offer("under another name", &file)?;
    assert_eq!(taken.dwarf, name != "no_dwarf");
    Ok(taken.proof)
}

/// DWARF or symbols are enough, a proved file with neither or with a damaged section is refused.
#[test]
fn a_proved_file_must_hold_something_that_reads() {
    let debug = || read(DEBUG);
    let proved = Ok(CompanionProof::BuildId);
    let nameless = |bytes| with_section(bytes, ".debug_info", NAME, 0);
    let symbolless = |bytes| with_section(bytes, ".symtab", KIND, 1);
    assert_eq!(answered("no_symtab", &symbolless(debug())), proved);
    assert_eq!(answered("no_dwarf", &nameless(debug())), proved);
    let neither = nameless(symbolless(debug()));
    assert_eq!(
        answered("neither", &neither),
        Err(CompanionRefusal::Nothing)
    );
    let mut damaged = read("debug_files/struct_pointers_x64_zstd");
    let magic = [0x28, 0xb5, 0x2f, 0xfd];
    let at = damaged.windows(4).position(|window| window == magic);
    damaged[at.expect("a zstd frame")] ^= 1;
    let Err(CompanionRefusal::Unread(why)) = answered("damaged", &damaged) else {
        panic!("a damaged section was taken");
    };
    assert!(why.starts_with(".debug_info: invalid zstd"), "{why}");
}

/// Entries stored plainly are no more usable for it: a unit header or a first unit that does not
/// read refuses the file, wherever the bad header stands.
#[test]
fn a_debug_info_that_does_not_parse_is_no_dwarf() {
    let refused = |name: &str, bytes: &[u8]| match answered(name, bytes) {
        Err(CompanionRefusal::Unread(why)) => why,
        other => panic!("{name}: {other:?}"),
    };
    let one = with_section(read(DEBUG), ".debug_info", SIZE, 1);
    assert!(refused("one_byte", &one).starts_with(".debug_info: "));
    let table = with_section(read(DEBUG), ".debug_abbrev", SIZE, 0);
    assert!(refused("no_abbreviations", &table).starts_with(".debug_info: "));
    let long = |bytes: &[u8]| {
        let file = object::File::parse(bytes).expect("an elf");
        let section = object::Object::section_by_name(&file, ".debug_info").expect("held");
        object::ObjectSection::size(&section) as u32
    };
    let after = with_section(read(DEBUG), ".debug_info", SIZE, long(&read(DEBUG)) + 1);
    assert!(refused("a_byte_after", &after).starts_with(".debug_info: "));
}

/// The type and the size are judged before a byte is read; the file is sparse.
#[test]
fn a_file_over_the_limit_or_not_regular_is_not_read() {
    let path = written("at_the_limit", &read(DEBUG));
    let file = File::options().write(true).open(&path).expect("opened");
    let offer = |path: &PathBuf| {
        let file = File::open(path).expect("opened");
        let taken = opening(PROGRAM).offer("under another name", &file)?;
        Ok(taken.proof)
    };
    file.set_len(1 << 30).expect("sparse");
    assert_eq!(offer(&path), Ok(CompanionProof::BuildId));
    file.set_len((1 << 30) + 1).expect("sparse");
    let why = "it is 1073741825 bytes, over the 1073741824-byte limit";
    assert_eq!(offer(&path), Err(CompanionRefusal::Unread(why.to_owned())));
    let directory = offer(&fixture("debug_files"));
    let why = "it is no regular file".to_owned();
    assert_eq!(directory, Err(CompanionRefusal::Unread(why)));
}

/// Under the linked name the CRC is compared with the whole file, whatever was read of it before.
#[test]
fn the_crc_is_of_the_whole_file() {
    let offer = |bytes: &[u8]| {
        let file = File::open(written("linked", bytes)).expect("opened");
        opening(PROGRAM).offer(LINK, &file).map(|taken| taken.proof)
    };
    assert_eq!(offer(&read(DEBUG)), Ok(CompanionProof::BuildId));
    let longer = [read(DEBUG), vec![0; 100_000]].concat();
    assert!(matches!(
        offer(&longer),
        Err(CompanionRefusal::DebugLink { .. })
    ));
}

/// A program is searched for whatever it states, an object file only where it states something.
#[test]
fn what_a_program_must_state_to_be_searched_for() {
    let wanted = |name: &str, bytes: &[u8]| {
        let opening = Opening::open(written(name, bytes)).expect("it maps");
        opening.wanted()
    };
    let relocatable = opening("debug_files/relocatable.o").wanted();
    assert!(relocatable.is_some_and(|wanted| wanted.relocatable && wanted.link.is_some()));
    let unlinked = with_section(read(PROGRAM), ".gnu_debuglink", NAME, 0);
    let silent = with_section(unlinked, ".note.gnu.build-id", KIND, 1);
    let program = wanted("silent", &silent);
    assert!(program.is_some_and(|wanted| !wanted.relocatable && wanted.link.is_none()));
    let empty = with_section(read(TWIN), ".debug_info", SIZE, 0);
    assert!(wanted("empty_dwarf", &empty).is_some());
}

/// Symbols the program has add nothing; new ones are kept until a file with DWARF is offered.
#[test]
fn a_file_with_dwarf_replaces_one_with_symbols_alone() {
    let symbols = written(
        "symbols",
        &with_section(read(DEBUG), ".debug_info", NAME, 0),
    );
    let offer = |opening: &mut Opening, path: &PathBuf| {
        let file = File::open(path).expect("opened");
        opening.offer("under another name", &file)
    };
    let mut held = opening(TWIN);
    assert_eq!(offer(&mut held, &symbols), Err(CompanionRefusal::Nothing));
    let mut held = opening(PROGRAM);
    assert!(offer(&mut held, &symbols).is_ok_and(|taken| !taken.dwarf));
    assert_eq!(offer(&mut held, &symbols), Err(CompanionRefusal::Another));
    assert!(offer(&mut held, &fixture(DEBUG)).is_ok_and(|taken| taken.dwarf));
    assert_eq!(offer(&mut held, &symbols), Err(CompanionRefusal::Another));
    let (image, _) = held.image().expect("an elf");
    assert!(image.container().declarations.functions().count() > 0);
}

/// Sections decompressed for the proof are the image's: each under its own name.
#[test]
fn a_compressed_debug_file_declares_what_the_plain_one_does() {
    let plain = offered(PROGRAM, DEBUG).1;
    for file in ["_zlib", "_zlib-gnu", "_zstd"] {
        let (proof, image) = offered(PROGRAM, &format!("{PROGRAM}{file}"));
        assert_eq!(proof, Ok(CompanionProof::BuildId), "{file}");
        let declared = &image.container().declarations;
        assert_eq!(declared, &plain.container().declarations, "{file}");
    }
}

/// The file taken is read for the image only as it was when its proof began, DWARF or not; one that
/// changed is handed back as refused, and the program is read without it.
#[test]
fn a_file_that_changed_after_its_proof_is_dropped() {
    let named = |image: &Image| {
        let mut symbols = image.container().symbols.iter();
        symbols.any(|symbol| &*symbol.name == "free_pool")
    };
    let symbols = with_section(read(DEBUG), ".debug_info", NAME, 0);
    for (name, bytes, dwarf) in [("whole", read(DEBUG), true), ("alone", symbols, false)] {
        let path = written(name, &bytes);
        let offered = || {
            let mut opening = opening(PROGRAM);
            let file = File::open(&path).expect("opened");
            assert!(
                opening
                    .offer("q", &file)
                    .is_ok_and(|taken| taken.dwarf == dwarf)
            );
            opening
        };
        let (image, refused) = offered().image().expect("an elf");
        assert!(named(&image) && refused.is_none(), "{name}");
        let held = offered();
        let file = File::options().write(true).open(&path).expect("opened");
        file.set_len(100).expect("cut short");
        let (image, refused) = held.image().expect("an elf");
        assert_eq!(refused, Some(CompanionRefusal::Changed), "{name}");
        assert!(!named(&image), "{name}");
        let declared = &image.container().declarations;
        assert_eq!(declared.functions().count(), 0, "{name}");
    }
}
