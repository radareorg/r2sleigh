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

/// `fortified_glibc.elf` (PIE, `PT_INTERP`, RELRO over its GOT), with `edit` applied to its bytes
/// and `retag` to each `PT_DYNAMIC` entry's value by its tag.
fn malformed(edit: impl Fn(&mut Vec<u8>), retag: impl Fn(u64, &mut [u8; 8])) -> r2image::Image {
    let mut bytes = include_bytes!("data/fortified_glibc.elf").to_vec();
    edit(&mut bytes);
    // `readelf -l`: PT_DYNAMIC at file offset 0x2dc8, 0x1f0 bytes of 16-byte entries.
    for entry in (0x2dc8..0x2dc8 + 0x1f0).step_by(16) {
        let tag = u64::from_le_bytes(bytes[entry..entry + 8].try_into().expect("8 bytes"));
        let value: &mut [u8; 8] = (&mut bytes[entry + 8..entry + 16]).try_into().expect("8");
        retag(tag, value);
    }
    r2image::Image::parse(bytes).expect("the malformed fixture parses")
}

/// `e_shoff`, `e_shnum` and `e_shstrndx` cleared: no section header remains to read a table from.
fn unsectioned(bytes: &mut Vec<u8>) {
    bytes[0x28..0x30].fill(0);
    bytes[0x3c..0x40].fill(0);
}

/// `readelf -S`: `.rela.dyn` is section 9 of the table at 14040, 64 bytes each; `field` is its
/// offset in the header (0x18 `sh_offset`, 0x20 `sh_size`).
fn rela_dyn(field: usize, value: u64) -> impl Fn(&mut Vec<u8>) {
    move |bytes: &mut Vec<u8>| {
        let at = 14040 + 9 * 64 + field;
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
}

/// `readelf -d`: DT_RELA (7) at 0x568 and DT_RELASZ (8) 216 bytes.
fn set(wanted: u64, to: u64) -> impl Fn(u64, &mut [u8; 8]) {
    move |tag, value: &mut [u8; 8]| {
        if tag == wanted {
            *value = to.to_le_bytes();
        }
    }
}

/// D840 (I8): a relocation table the dynamic table states and no header places is unread, so
/// the loader's writes are open and RELRO is sealed, never sealed by the interpreter.
#[test]
fn a_stated_relocation_table_that_cannot_be_read_leaves_relro_unsealed() {
    use r2image::Permanence;
    // `readelf -r`: the GOT slot of `__libc_start_main` (0x3fd8) lies in RELRO.
    let got = 0x3fd8..0x3fe0;
    let unread = |image: &r2image::Image| image.container().unread_loader_tables.clone();
    let whole = malformed(unsectioned, |_, _| {});
    assert!(unread(&whole).is_empty());
    assert_eq!(
        whole.container().permanence(&got),
        Permanence::SealedByInterpreter
    );
    // DT_RELA moved past every PT_LOAD's file bytes, with no section, or with sections none of
    // which is at that address.
    let dropped = malformed(unsectioned, set(7, 0x9_0000));
    assert_eq!(unread(&dropped), ["DT_RELA"]);
    assert_eq!(dropped.container().permanence(&got), Permanence::Sealed);
    assert_eq!(unread(&malformed(|_| {}, set(7, 0x9_0000))), ["DT_RELA"]);
    // DT_RELASZ past the file: `.rela.dyn`, at DT_RELA's address, reads the table, unless it is
    // empty.
    let oversized = malformed(|_| {}, set(8, 0x10_0000));
    assert!(unread(&oversized).is_empty());
    assert_eq!(
        oversized.container().permanence(&got),
        Permanence::SealedByInterpreter
    );
    assert_eq!(
        unread(&malformed(rela_dyn(0x20, 0), set(8, 0x10_0000))),
        ["DT_RELA"]
    );
    // A relocation section whose bytes the file does not hold, and a PT_DYNAMIC past the file.
    assert_eq!(
        unread(&malformed(rela_dyn(0x18, 0x10_0000), |_, _| {})),
        ["SHT_RELA"]
    );
    let lost = malformed(
        |bytes| {
            // `readelf -l`: PT_DYNAMIC is program header 6 (at 0x40 + 6 * 56); its `p_offset`.
            let at = 0x40 + 6 * 56 + 8;
            assert_eq!(bytes[at - 8], 2, "PT_DYNAMIC");
            bytes[at..at + 8].copy_from_slice(&0x10_0000u64.to_le_bytes());
        },
        |_, _| {},
    );
    assert_eq!(unread(&lost).first(), Some(&"PT_DYNAMIC"));
    // A dynamic table the file holds whole and no DT_NULL ends is read to its stated size.
    let unterminated = malformed(
        |bytes| {
            for entry in (0x2dc8..0x2dc8 + 0x1f0).step_by(16) {
                if bytes[entry..entry + 8].iter().all(|byte| *byte == 0) {
                    bytes[entry] = 21; // DT_DEBUG
                }
            }
        },
        |_, _| {},
    );
    assert!(unread(&unterminated).is_empty());
    // A static image states no dynamic table, so none is unread.
    let static_image = include_bytes!("../../../tests/fixtures/syscalls_static_O2").to_vec();
    let static_image = r2image::Image::parse(static_image).expect("the static fixture");
    assert!(unread(&static_image).is_empty());
}

/// D840 (I9): a stated `.gnu.version_r` that cannot be read leaves every import's version
/// unreadable, never unversioned; ELF64 (`fortified_glibc.elf`) and ELF32 (ARM) read alike.
#[test]
fn a_corrupt_version_need_states_no_import_s_version() {
    let versions = |bytes: Vec<u8>| {
        let image = r2image::Image::parse(bytes).expect("the fixture parses");
        let imports = (image.container().symbols.iter())
            .filter(|symbol| symbol.import && symbol.origin.dynamic.is_some())
            .map(|symbol| symbol.version.clone())
            .collect::<Vec<_>>();
        assert!(!imports.is_empty(), "the fixture imports from libc");
        imports
    };
    // `readelf -V`: each `.gnu.version_r`'s first need, whose `vn_aux` is at +8.
    for (bytes, need) in [
        (include_bytes!("data/fortified_glibc.elf").as_slice(), 0x528),
        (
            include_bytes!("../../../tests/fixtures/special_sym_with_dot"),
            0x328,
        ),
    ] {
        let read = versions(bytes.to_vec());
        assert!(
            read.iter()
                .any(|version| matches!(version, Some(r2image::SymbolVersion::Needed { .. })))
        );
        let mut corrupt = bytes.to_vec();
        corrupt[need + 8..need + 12].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
        let corrupt = versions(corrupt);
        let unreadable = Some(r2image::SymbolVersion::Unreadable);
        assert!(
            corrupt.iter().all(|version| *version == unreadable),
            "{corrupt:?}"
        );
    }
}
