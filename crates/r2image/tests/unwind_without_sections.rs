//! D785: an image that states no section headers still states its frames through `PT_GNU_EH_FRAME`.

use r2image::Image;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/../../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).expect("a committed fixture")
}

/// The ELF64 file with its section header table dropped: `e_shoff`, `e_shnum` and `e_shstrndx` zero.
fn without_sections(mut bytes: Vec<u8>) -> Vec<u8> {
    assert_eq!(&bytes[..5], b"\x7fELF\x02");
    bytes[0x28..0x30].fill(0);
    bytes[0x3c..0x40].fill(0);
    bytes
}

/// Every FDE the header's search table names reads as it does from `.eh_frame`, its call-site
/// table included, which the loaded segment holds where no section names it.
#[test]
fn a_section_less_image_reads_the_frames_its_eh_frame_header_names() {
    let bytes = fixture("cxx_try_catch_gcc_x64_O0");
    let full = Image::parse(bytes.clone()).expect("an elf");
    let bare = Image::parse(without_sections(bytes)).expect("an elf with no sections");
    assert!(bare.container().sections.is_empty());
    let frames = &full.container().unwind;
    assert!(frames.frames().count() > 1);
    let guarded = frames.at(0x12f0).expect("guarded's frame");
    assert!(!guarded.lsda.rows().is_empty(), "{guarded:?}");
    assert_eq!(&bare.container().unwind, frames);
}

/// `.eh_frame` is read from the segment whose bytes hold `eh_frame_ptr`, not one that ends there:
/// the text segment grown to end at 0x2058, where `.eh_frame` begins in the next.
#[test]
fn a_segment_that_ends_where_eh_frame_begins_does_not_hold_it() {
    let bytes = fixture("cxx_try_catch_gcc_x64_O0");
    let full = Image::parse(bytes.clone()).expect("an elf");
    let mut bare = without_sections(bytes);
    // The fourth program header, the text PT_LOAD at 0x1000: its p_filesz and p_memsz.
    let text = 0x40 + 3 * 0x38;
    assert_eq!(bare[text..text + 4], 1u32.to_le_bytes());
    bare[text + 0x20..text + 0x28].copy_from_slice(&0x1058u64.to_le_bytes());
    bare[text + 0x28..text + 0x30].copy_from_slice(&0x1058u64.to_le_bytes());
    let bare = Image::parse(bare).expect("an elf with no sections");
    assert_eq!(&bare.container().unwind, &full.container().unwind);
}
