//! A stripped program with its separate debug file is the image its unstripped build is, and one
//! refused changes nothing (doc/adr-debug-files.md; tests/fixtures/README.md has the recipe).

use std::fs::File;
use std::path::PathBuf;

use r2image::{CompanionProof, CompanionRefusal, Image, Opening, SourceLanguage};

const PROGRAM: &str = "debug_files/struct_pointers_x64";
const DEBUG: &str = "debug_files/struct_pointers_x64.debug";
const TWIN: &str = "struct_pointers_O0g";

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
    (answer, opening.image().expect("an elf"))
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

#[test]
fn a_refused_file_changes_nothing() {
    let (refused, image) = offered(PROGRAM, "held_types_gcc_x64_O2g");
    assert!(matches!(refused, Err(CompanionRefusal::BuildId { .. })));
    let alone = Image::open(fixture(PROGRAM)).expect("an elf");
    assert_eq!(image.symbols(), alone.symbols());
    assert_eq!(image.container().declarations.functions().count(), 0);
}

/// Its own `.symtab` stays the only table: the debug file's rows are not added to it.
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
    assert_eq!(link.name, "struct_pointers_x64.debug");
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
