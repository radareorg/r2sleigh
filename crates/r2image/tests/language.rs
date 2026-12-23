//! A program's language is what its container states, wherever the language's own readers look.
//! The fixtures are written by `data/go_scanned.py`.

use r2image::SourceLanguage;

/// Build information found only by scanning `.data`, as Go's `debug/buildinfo` reads a stripped
/// PE, states Go: its version was read while the program was called C, so the Go ABI went unused.
#[test]
fn build_information_found_by_its_scan_states_go() {
    let bytes = include_bytes!("data/go_scanned.elf").to_vec();
    let image = r2image::Image::parse(bytes).expect("the scanned-Go fixture");
    let languages = &image.container().languages;
    let go_1_21 = r2abi::statement::GoVersions::exactly((1, 21));
    assert_eq!(languages.go_versions, Some(go_1_21));
    assert_eq!(languages.program, SourceLanguage::Go);
}

/// A development toolchain's version (`devel go1.24-...`) is on the way to Go 1.24, so it is at
/// least Go 1.23 (D838), and the build information states Go: its header is the statement.
#[test]
fn build_information_states_go_whatever_its_version_says() {
    let bytes = include_bytes!("data/go_devel.elf").to_vec();
    let image = r2image::Image::parse(bytes).expect("the devel-Go fixture");
    let languages = &image.container().languages;
    let at_least_1_23 = r2abi::statement::GoVersions {
        from: (1, 23),
        through: None,
    };
    assert_eq!(languages.go_versions, Some(at_least_1_23));
    assert_eq!(languages.program, SourceLanguage::Go);
}

/// D838: a pclntab whose header is Go 1.20's states Go and the releases that write that layout,
/// with no build information; its function table is absent, so no assembly is read.
#[test]
fn a_pclntab_alone_states_go_from_its_layout() {
    let bytes = include_bytes!("data/go_pclntab.elf").to_vec();
    let image = r2image::Image::parse(bytes).expect("the fixture parses");
    let languages = &image.container().languages;
    assert_eq!(languages.program, SourceLanguage::Go);
    let go_1_20_on = r2abi::statement::GoVersions {
        from: (1, 20),
        through: None,
    };
    assert_eq!(languages.go_versions, Some(go_1_20_on));
    assert_eq!(languages.go_assembly, None);
}

/// D837: C compile units state C; the same image stripped states no language, which is unknown.
#[test]
fn only_a_compile_unit_states_c() {
    let language = |bytes: &[u8]| {
        let image = r2image::Image::parse(bytes.to_vec()).expect("the fixture parses");
        image.container().languages.program
    };
    assert_eq!(
        language(include_bytes!("data/dwarf_prototypes.elf")),
        SourceLanguage::C
    );
    let stripped = include_bytes!("data/dwarf_prototypes_stripped.elf");
    assert_eq!(language(stripped), SourceLanguage::Unknown);
}
