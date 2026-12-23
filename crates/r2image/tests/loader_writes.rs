//! What the loader writes, each expectation as the platform's own tool states it: `dyld_info -fixups`, or the dynamic relocations and psABI-reserved words.

/// Each written range, as its first byte and the byte past its last.
fn writes(bytes: &[u8]) -> Vec<(u64, u64)> {
    let image = r2image::Image::parse(bytes.to_vec()).expect("the fixture parses");
    let ranges = image.container().written_ranges();
    ranges
        .iter()
        .map(|range| (range.start, range.end))
        .collect()
}

/// Three chained rebases in `__const`, whose file words hold an encoded target and a link, not a pointer.
#[test]
fn a_chained_fixup_is_a_write_whatever_its_file_word_says() {
    let table = include_bytes!("../../../tests/fixtures/code_pointer_table_O0");
    assert_eq!(writes(table), [(0x1_0000_4000, 0x1_0000_4018)]);
    // A bind in `__got` and two rebases in `__const`, and nothing between them.
    let limits = include_bytes!("../../../tests/fixtures/manual_limits_O0");
    assert_eq!(
        writes(limits),
        [
            (0x1_0000_4000, 0x1_0000_4008),
            (0x1_0000_4020, 0x1_0000_4028),
            (0x1_0000_4048, 0x1_0000_4050),
        ]
    );
}

/// `manual_limits_O0` with `starts_offset` (file 0x8004) or `dataoff` (file 960) out of range: dyld
/// still writes `__DATA_CONST`, so all of it is written and none is a stated word (ROADMAP D830).
#[test]
fn chained_fixups_that_cannot_be_read_leave_their_segments_written() {
    let limits = include_bytes!("../../../tests/fixtures/manual_limits_O0");
    for (at, word) in [(0x8004usize, 0xffff_fff0u32), (960, 0xffff_ff00)] {
        let mut broken = limits.to_vec();
        broken[at..at + 4].copy_from_slice(&word.to_le_bytes());
        assert_eq!(writes(&broken), [(0x1_0000_4000, 0x1_0000_8000)], "{at:#x}");
        let image = r2image::Image::parse(broken).expect("the fixture parses");
        let stated = image.container().loader_write_at(0x1_0000_4020);
        assert_eq!(
            stated.map(|write| &write.kind),
            Some(&r2image::WriteKind::Unknown)
        );
    }
}

/// `manual_limits_O0` whose starts claim `u32::MAX` segments (file 0x8020): an index past the
/// image's segments names no bytes, so parse ends and the written words stay (ROADMAP D830).
#[test]
fn a_starts_table_claiming_more_segments_than_the_image_has_reads_the_ones_it_has() {
    let limits = include_bytes!("../../../tests/fixtures/manual_limits_O0");
    let mut hostile = limits.to_vec();
    hostile[0x8020..0x8024].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(writes(&hostile), writes(limits));
    let image = r2image::Image::parse(hostile).expect("the fixture parses");
    let stated = image.container().loader_write_at(0x1_0000_4020);
    assert!(stated.is_some_and(|write| write.kind != r2image::WriteKind::Unknown));
}

/// Two `GLOB_DAT` slots, then the link map and resolver words no relocation names, then one `JUMP_SLOT`.
#[test]
fn an_elf_writes_its_relocated_slots_and_the_table_words_its_abi_reserves() {
    let hashes = include_bytes!("../../../tests/coverage/pinned/hashes_gcc_x64_O2");
    assert_eq!(
        writes(hashes),
        [(0x40_3fd8, 0x40_3fe8), (0x40_3ff0, 0x40_4008)]
    );
    // A static executable with no relocations leaves every byte as the file holds it.
    let plain = include_bytes!("data/dwarf_prototypes.elf");
    assert_eq!(writes(plain), []);
}

/// What the loader writes at `place`, as the container states it.
fn at(image: &r2image::Image, place: u64) -> Option<r2image::WriteKind> {
    let write = image.container().loader_write_at(place)?;
    (write.place == place).then(|| write.kind.clone())
}

#[test]
fn a_relative_word_holds_its_addend_however_high_the_image_is_linked() {
    // `readelf -r`: 0x14018 RELATIVE 0x14010 and 0x14020 RELATIVE 0x14014,
    // in a PIE whose first segment is linked at 0x10000. The load bias is
    // what moves them; in link coordinates they are the addends, and adding
    // where the first byte is linked would put them past the image.
    let pie =
        r2image::Image::parse(include_bytes!("data/loader_values_pie_at_0x10000.elf").to_vec())
            .expect("the fixture parses");
    assert_eq!(
        at(&pie, 0x1_4018),
        Some(r2image::WriteKind::Relative(0x1_4010))
    );
    assert_eq!(
        at(&pie, 0x1_4020),
        Some(r2image::WriteKind::Relative(0x1_4014))
    );
    assert_eq!(
        at(&pie, 0x1_3fd8),
        Some(r2image::WriteKind::Import {
            symbol: "__libc_start_main".to_owned(),
            library: None,
        })
    );
}

/// A shared object shaped like libc.so.6 (`PT_INTERP` and `DT_SONAME`): naming an interpreter
/// does not make it the executable, so its own definitions stay preemptible (ROADMAP D828).
#[test]
fn an_interpreter_does_not_make_a_library_with_a_soname_the_executable() {
    // `readelf -r loader_values_libc_shaped.so`: R_X86_64_GLOB_DAT against `ptr_to_global`
    // at 0x4020 and R_X86_64_64 against `shared_global` at 0x4014, both defined here.
    let library =
        r2image::Image::parse(include_bytes!("data/loader_values_libc_shaped.so").to_vec())
            .expect("the fixture parses");
    assert_eq!(
        at(&library, 0x3fd8),
        Some(r2image::WriteKind::Preemptible {
            symbol: "ptr_to_global".to_owned(),
            default: 0x4020
        })
    );
    assert_eq!(
        at(&library, 0x4020),
        Some(r2image::WriteKind::Preemptible {
            symbol: "shared_global".to_owned(),
            default: 0x4014
        })
    );
}

/// The same shared object with `PT_INTERP` and no `DT_SONAME` is the executable: nothing loads
/// it by name, so its own definitions are the addresses its slots hold (ROADMAP D828).
#[test]
fn an_interpreter_without_a_soname_is_the_executable() {
    let image = r2image::Image::parse(include_bytes!("data/loader_values_interp.so").to_vec())
        .expect("the fixture parses");
    assert_eq!(
        at(&image, 0x3fd8),
        Some(r2image::WriteKind::Absolute(0x4020))
    );
    assert_eq!(
        at(&image, 0x4020),
        Some(r2image::WriteKind::Absolute(0x4014))
    );
}

#[test]
fn a_librarys_default_visibility_definition_is_its_own_only_until_another_image_interposes() {
    // `readelf -r loader_values.so`: R_X86_64_64 against `shared_global`,
    // defined here at 0x4014 with default visibility, so an executable or a
    // library ahead of this one in the lookup scope may replace it.
    let library = r2image::Image::parse(include_bytes!("data/loader_values.so").to_vec())
        .expect("the fixture parses");
    assert_eq!(
        at(&library, 0x4020),
        Some(r2image::WriteKind::Preemptible {
            symbol: "shared_global".to_owned(),
            default: 0x4014
        })
    );
    // The static one the linker made relative: nothing can replace it.
    assert_eq!(
        at(&library, 0x4018),
        Some(r2image::WriteKind::Relative(0x4010))
    );
    // The two words the psABI reserves for the loader are stated as its own.
    let reserved = library
        .loader_writes()
        .iter()
        .filter(|write| write.kind == r2image::WriteKind::Reserved)
        .count();
    assert_eq!(reserved, 2);
}

#[test]
fn a_chained_rebase_states_its_target_and_a_bind_its_import() {
    // `dyld_info -fixups manual_limits_O0`: `__got` binds `_memcpy`, which
    // is the C identifier `memcpy`, and `__const` holds two rebases to
    // strings in `__cstring`.
    let limits =
        r2image::Image::parse(include_bytes!("../../../tests/fixtures/manual_limits_O0").to_vec())
            .expect("the fixture parses");
    assert_eq!(
        at(&limits, 0x1_0000_4000),
        Some(r2image::WriteKind::Import {
            symbol: "memcpy".to_owned(),
            library: None,
        })
    );
    assert_eq!(
        at(&limits, 0x1_0000_4020),
        Some(r2image::WriteKind::Relative(0x1_0000_0fe4))
    );
}

#[test]
fn what_the_loader_seals_after_it_is_done_is_stated_beside_what_it_never_lets_the_program_write() {
    // `readelf -l rv_O0g`: GNU_RELRO covers 0x3da0..0x4000 of the writable
    // segment; `.data` after it stays writable.
    let rv = r2image::Image::parse(include_bytes!("../../../tests/fixtures/rv_O0g").to_vec())
        .expect("the fixture parses");
    let container = rv.container();
    let sealed: Vec<(u64, u64)> = container
        .sealed
        .iter()
        .map(|range| (range.start, range.end))
        .collect();
    assert_eq!(sealed, [(0x3da0, 0x4000)]);
    use r2image::Permanence;
    let at = |range: std::ops::Range<u64>| container.permanence(&range);
    assert_eq!(
        at(0x3fc8..0x3fd0),
        Permanence::SealedByInterpreter,
        "a GOT slot of an image `PT_INTERP` loads"
    );
    assert_eq!(at(0x2018..0x2038), Permanence::ReadOnly, "read-only data");
    assert_eq!(at(0x4018..0x4020), Permanence::Writable, "`g_msg`");
    assert_eq!(
        at(0x3ff8..0x4008),
        Permanence::Writable,
        "a range leaving the seal"
    );
    // `__DATA_CONST` of the Mach-O fixture is mapped writable for dyld and flagged `SG_READ_ONLY`.
    let table = r2image::Image::parse(
        include_bytes!("../../../tests/fixtures/code_pointer_table_O0").to_vec(),
    )
    .expect("the fixture parses");
    assert_eq!(
        table
            .container()
            .permanence(&(0x1_0000_4000..0x1_0000_4018)),
        Permanence::Sealed
    );
}
