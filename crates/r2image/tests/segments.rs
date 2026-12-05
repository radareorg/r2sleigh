//! The segments an image states are one disjoint map, laid out as the loader lays them (D750).

use r2image::Image;

/// `rv_O0g` with its `PT_GNU_STACK` rewritten into a read-only `PT_LOAD` at 0x1100..0x1110, inside
/// the text segment and after it in header order (audit M9).
fn contained() -> Vec<u8> {
    let mut bytes = include_bytes!("../../../tests/fixtures/rv_O0g").to_vec();
    let half = |at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
    let table = u64::from_le_bytes(bytes[0x20..0x28].try_into().unwrap()) as usize;
    let (size, count) = (half(0x36), half(0x38));
    let stack = (0..count)
        .map(|index| table + index * size)
        .find(|&at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) == 0x6474_e551)
        .expect("a PT_GNU_STACK");
    // p_type PT_LOAD, p_flags R, then offset, vaddr, paddr, filesz, memsz.
    bytes[stack..stack + 8].copy_from_slice(&[1, 0, 0, 0, 4, 0, 0, 0]);
    for (field, value) in [
        (8, 0x1100_u64),
        (16, 0x1100),
        (24, 0x1100),
        (32, 0x10),
        (40, 0x10),
    ] {
        bytes[stack + field..stack + field + 8].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

/// The later header maps over the earlier one, which keeps its tail: no address has two segments,
/// and the text past the contained segment reads as the file holds it.
#[test]
fn a_contained_segment_maps_over_the_text_and_the_text_keeps_its_tail() {
    let bytes = contained();
    let image = Image::parse(bytes.clone()).expect("the crafted ELF parses");
    let segments = image.segments();
    for pair in segments.windows(2) {
        assert!(pair[0].vaddr + pair[0].vsize <= pair[1].vaddr, "{pair:?}");
    }
    let at = |vaddr| image.segment_at(vaddr).expect("mapped");
    assert!(at(0x10ff).permissions.execute);
    assert!(!at(0x1100).permissions.execute && at(0x110f).vaddr == 0x1100);
    let tail = at(0x1110);
    assert!(tail.permissions.execute);
    assert_eq!((tail.vaddr, tail.file_offset), (0x1110, 0x1110));
    assert_eq!(tail.vaddr + tail.vsize, 0x17d9);
    let read = image.read_upto(0x10f0, 0x40).expect("mapped bytes");
    assert_eq!(read.as_ref(), &bytes[0x10f0..0x1130]);
}
