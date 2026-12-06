//! An image placed where a host maps it: its loader's placement, every address moved by one bias
//! (doc/adr-radare2-host.md, "Placement").

use r2image::{Image, ImageError, WriteKind};

const BIAS: u64 = 0x1000_0000;

fn rv_o0g() -> Image {
    Image::parse(include_bytes!("../../../tests/fixtures/rv_O0g").to_vec()).expect("a PIE")
}

/// At its own base an image is the parse, unchanged.
#[test]
fn an_image_at_its_own_base_is_the_parse() {
    let parsed = rv_o0g();
    let base = parsed.base_address();
    let placed = rv_o0g().placed(base).expect("its own base");
    assert_eq!(
        format!("{:?}", placed.container()),
        format!("{:?}", parsed.container())
    );
}

/// A PIE placed at +0x10000000 reads the same bytes there, and every mapped record moved with it.
#[test]
fn a_placed_pie_moves_every_mapped_record_by_the_bias() {
    let link = rv_o0g();
    let placed = rv_o0g().placed(BIAS).expect("a slid image");
    let (old, new) = (link.container(), placed.container());
    assert_eq!(new.base_address, link.base_address() + BIAS);
    for (old, new) in old.segments.iter().zip(&new.segments) {
        assert_eq!(
            (new.vaddr, new.file_offset),
            (old.vaddr + BIAS, old.file_offset)
        );
        let size = old.file_size.min(old.vsize) as usize;
        assert_eq!(placed.read(new.vaddr, size), link.read(old.vaddr, size));
    }
    for (old, new) in old.sections.iter().zip(&new.sections) {
        let moved = if old.loaded {
            old.vaddr + BIAS
        } else {
            old.vaddr
        };
        assert_eq!(new.vaddr, moved, "{}", old.name);
    }
    let entries = |c: &r2image::Container| c.entries.iter().map(|e| e.vaddr).collect::<Vec<_>>();
    assert_eq!(
        entries(new),
        entries(old).iter().map(|e| e + BIAS).collect::<Vec<_>>()
    );
    let starts = |c: &r2image::Container| c.unwind.frames().map(|f| f.start).collect::<Vec<_>>();
    assert!(!starts(old).is_empty());
    assert_eq!(
        starts(new),
        starts(old).iter().map(|s| s + BIAS).collect::<Vec<_>>()
    );
    for (old, new) in old.loader_writes.iter().zip(&new.loader_writes) {
        assert_eq!(new.place, old.place + BIAS);
        match (&old.kind, &new.kind) {
            (WriteKind::Relative(old), WriteKind::Relative(new)) => assert_eq!(*new, old + BIAS),
            (old, new) => assert_eq!(old, new),
        }
    }
    let main = |c: &r2image::Container| {
        let main = c.symbols.iter().find(|s| &*s.name == "main");
        main.expect("main").vaddr
    };
    assert_eq!(main(new), main(old) + BIAS);
    let printf = new.symbols.iter().find(|s| s.import && s.vaddr == 0);
    assert!(printf.is_some(), "an import at 0 stays at 0");
}

/// An `ET_EXEC` runs only where it is linked, and a patched image's patches are at its old
/// addresses: neither is placed.
#[test]
fn a_linked_or_patched_image_is_not_placed() {
    let fixed = include_bytes!("../../../tests/fixtures/float_partial_clang_aarch64_O2");
    let fixed = Image::parse(fixed.to_vec()).expect("an ET_EXEC");
    let link = fixed.base_address();
    let refused = fixed.placed(link + BIAS).map(|_| ()).expect_err("linked");
    assert_eq!(
        refused.to_string(),
        format!(
            "the image cannot be placed at {:#x}: its header states it runs only where it is linked, at {link:#x}",
            link + BIAS
        )
    );
    let mut patched = rv_o0g();
    let entry = patched.entry_points()[0].vaddr;
    patched.write(entry, &[0x90]).expect("mapped");
    let refused = patched.placed(BIAS).map(|_| ());
    assert!(matches!(refused, Err(ImageError::PlacedPatched)));
}

/// With no section header a dynamic symbol's section index names no section the image states, so
/// whether it moves is whether its value lies in a mapped segment, as its code does.
#[test]
fn an_unsectioned_library_moves_its_exported_definitions_with_its_code() {
    let mut bytes = include_bytes!("data/loader_values.so").to_vec();
    // `e_shoff`, `e_shnum` and `e_shstrndx` zeroed: an ELF64 with no section header.
    for (at, width) in [(0x28, 8), (0x3c, 2), (0x3e, 2)] {
        bytes[at..at + width].fill(0);
    }
    let link = Image::parse(bytes.clone()).expect("parses");
    assert!(link.container().sections.is_empty());
    let placed = Image::parse(bytes).expect("parses");
    let placed = placed
        .placed(link.base_address() + BIAS)
        .expect("an ET_DYN");
    let defined = |image: &Image| {
        let defined = image.symbols().iter().filter(|s| s.defined && s.size > 0);
        defined
            .map(|s| (s.name.to_string(), s.vaddr))
            .collect::<Vec<_>>()
    };
    let moved: Vec<_> = (defined(&link).into_iter())
        .map(|(name, vaddr)| (name, vaddr + BIAS))
        .collect();
    let names: Vec<_> = moved.iter().map(|(name, _)| name.as_str()).collect();
    assert!(
        names.contains(&"main") && names.contains(&"get"),
        "{names:?}"
    );
    assert_eq!(defined(&placed), moved);
}
