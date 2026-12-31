//! A record is printed by the name its declaration gives it (ROADMAP D888; doc/adr-declared-types.md):
//! `tests/fixtures/src/typedef_names.c` names records by a tag, by a typedef alone, and not at all.
#![cfg(feature = "sleigh")]

use std::path::PathBuf;
use std::process::Command;

const BUILDS: [&str; 4] = ["x64_O0", "x64_O2", "aarch64_O0", "aarch64_O2"];

/// What `pdd` prints for one function of one fixture.
fn decompiled(fixture: &str, function: &str) -> String {
    let binary = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(fixture);
    let done = Command::new(env!("CARGO_BIN_EXE_r2s"))
        .env("R2S_THREADS", "1")
        .args(["-q", "-c", &format!("s sym.{function};pdd")])
        .arg(binary)
        .output()
        .expect("the shell runs");
    assert!(done.status.success(), "{:?}", done.stderr);
    String::from_utf8_lossy(&done.stdout).into_owned()
}

/// Asserts the function's header, each whole definition or declaration it needs, and no other
/// spelling of the names in `never`.
fn states(fixture: &str, function: &str, header: &str, needs: &[&str], never: &[&str]) {
    let text = decompiled(fixture, function);
    let shown = format!("{fixture} {function}: {text}");
    assert!(text.lines().any(|line| line == header), "{shown}");
    let first = text.find(header).expect("the header");
    for definition in needs {
        let at = text.find(definition).unwrap_or_else(|| panic!("{shown}"));
        assert!(at < first, "{definition} is not before its use in {shown}");
    }
    for spelling in never {
        assert!(!text.contains(spelling), "`{spelling}` in {shown}");
    }
}

fn each_build(function: &str, header: &str, needs: &[&str], never: &[&str]) {
    for build in BUILDS {
        let fixture = format!("typedef_names_gcc_{build}g");
        states(&fixture, function, header, needs, never);
    }
}

const CTX: &str = "typedef struct {\n    int32_t x;\n    char* s;\n} ctx;\n";

#[test]
fn a_record_only_a_typedef_names_is_printed_by_that_typedef() {
    let never = &["struct ctx"];
    each_build("by_typedef", "int32_t by_typedef(ctx* p)", &[CTX], never);
    each_build("by_const", "int32_t by_const(const ctx* p)", &[CTX], never);
    each_build("by_result", "ctx* by_result(ctx* p)", &[], never);
    let word = "typedef union {\n    int32_t i;\n    float f;\n} word;\n";
    let never = &["union word"];
    each_build("by_union", "int32_t by_union(word* p)", &[word], never);
}

/// A tag is still a tag, through its typedef or one of the same name.
#[test]
fn a_tagged_record_keeps_its_tag() {
    let tagged = "struct tagged {\n    int32_t y;\n    struct tagged* next;\n};\n";
    let header = "int32_t by_alias(struct tagged* p)";
    each_build("by_alias", header, &[tagged], &["typedef struct"]);
    let same = "struct same {\n    int32_t z;\n    int64_t w;\n};\n";
    let header = "int64_t by_same(struct same* p, struct same* q)";
    each_build("by_same", header, &[same], &["typedef struct"]);
    let header = "int32_t by_opaque(struct opaque* p, ctx** q)";
    each_build("by_opaque", header, &["struct opaque;\n", CTX], &[]);
}

/// `clash` and `struct clash` are two records of one unit: C keeps the two name spaces apart.
#[test]
fn a_typedef_and_a_tag_of_one_spelling_are_two_records() {
    let typedef = "typedef struct {\n    int32_t a;\n} clash;\n";
    let tag = "struct clash {\n    int64_t b;\n    int64_t c;\n};\n";
    let header = "int64_t by_clash(clash* p, struct clash* q)";
    each_build("by_clash", header, &[typedef, tag], &[]);
}

/// Two typedefs of one record are one type: its first name is the record's, as DWARF orders them.
#[test]
fn a_second_typedef_is_the_record_s_first_name() {
    let first = "typedef struct {\n    int32_t first_member;\n    int64_t pad;\n} first;\n";
    let header = "int64_t by_two(first* p, first* q)";
    each_build("by_two", header, &[first], &["struct first"]);
    let inner = "typedef struct {\n    int32_t w;\n    int64_t v;\n} inner_name;\n";
    let header = "int64_t by_chain(inner_name* p)";
    each_build("by_chain", header, &[inner], &["struct inner_name"]);
    let both = "typedef struct {\n    int64_t k;\n    int64_t m;\n} both;\n";
    let header = "int64_t by_both(both* p)";
    each_build("by_both", header, &[both], &["struct both"]);
}

/// A typedef name is undeclared until its definition, so a member or a prototype naming one puts
/// that definition first; a tag needs none.
#[test]
fn a_definition_stands_before_each_use_of_its_typedef() {
    let link = "typedef struct {\n    int32_t from;\n    ctx* to;\n} link;\n";
    let ordered = format!("{CTX}{link}");
    let header = "int64_t by_member(link* p)";
    each_build("by_member", header, &[&ordered], &["struct link"]);
    let visitor =
        "typedef struct {\n    int64_t total;\n    int64_t (*each)(ctx*, both*);\n} visitor;\n";
    let header = "int64_t by_code(visitor* v, int64_t (*each)(ctx*, both*), ctx* p)";
    each_build("by_code", header, &[CTX, visitor], &["struct ctx"]);
    let down = "typedef struct {\n    struct holder* up;\n    int64_t depth;\n} down;\n";
    let holder = "struct holder {\n    down* down_;\n    int64_t height;\n};\n";
    let ordered = format!("{down}{holder}");
    let header = "int64_t by_cycle(struct holder* p)";
    each_build("by_cycle", header, &[&ordered], &["struct down"]);
}

/// `outer` holds an unnamed record r2s has no spelling for, so it is declared and not laid out,
/// under a tag r2s owns.
#[test]
fn a_typedef_r2s_cannot_lay_out_is_declared_incomplete() {
    let incomplete = "typedef struct r2sleigh_incomplete_outer outer;\n";
    let header = "int64_t by_value(outer* p)";
    each_build("by_value", header, &[incomplete], &["struct outer"]);
    let keeper = "typedef struct {\n    outer* held;\n    int64_t count;\n} keeper;\n";
    let ordered = format!("{incomplete}{keeper}");
    let header = "int64_t by_undescribed(keeper* p)";
    each_build("by_undescribed", header, &[&ordered], &["struct keeper"]);
}

/// `ctx *ctx` hides the typedef from a body that casts to it: one name space (C17 6.2.3).
#[test]
fn a_parameter_does_not_hide_a_typedef_its_scope_names() {
    for build in BUILDS {
        let text = decompiled(&format!("typedef_names_gcc_{build}g"), "by_name");
        let body = text.split("by_name(").nth(1).expect("the definition");
        let (header, body) = body.split_once('{').expect("a body");
        let hides = header.contains("ctx* ctx)");
        assert!(hides || header.contains("ctx* ctx_)"), "{build}: {text}");
        assert!(!(hides && body.contains("(ctx*)")), "{build}: {text}");
    }
    let header = "int64_t by_hidden(first* first_, first* q)";
    each_build("by_hidden", header, &[], &[]);
}

/// A C++ class has a tag; `typedef struct { ... } Plain` has none.
#[test]
fn a_class_is_its_tag_and_an_untagged_record_its_typedef() {
    let fixture = "typedef_classes_gcc_x64_O0g";
    let shape = "struct Shape {\n    int32_t width;\n    int64_t height;\n};\n";
    let header = "int64_t by_class_alias(struct Shape* p)";
    states(fixture, "by_class_alias", header, &[shape], &[]);
    let plain = "typedef struct {\n    int32_t first;\n    int64_t second;\n} Plain;\n";
    let header = "int64_t by_plain(Plain* p)";
    states(fixture, "by_plain", header, &[plain], &["struct Plain"]);
}

/// A base class is layout r2s does not state, so a derived class prints no name. Its tag can be no
/// identifier (`Boxed<int>`), or another namespace's (`one::Twin`, `two::Twin`).
#[test]
fn a_derived_class_costs_no_other_declared_type() {
    let fixture = "typedef_classes_gcc_x64_O0g";
    let header = "int64_t by_derived(r2sleigh_unproven_u8* p)";
    states(fixture, "by_derived", header, &[], &["Square"]);
    let plain = "typedef struct {\n    int32_t first;\n    int64_t second;\n} Plain;\n";
    let header = "int64_t by_template(r2sleigh_unproven_u8* p, Plain* q, uint8_t c)";
    states(fixture, "by_template", header, &[plain], &[]);
    let twin = "struct Twin {\n    int32_t only;\n    int64_t other;\n};\n";
    let header = "int32_t by_twins(r2sleigh_unproven_u8* p, struct Twin* q)";
    states(fixture, "by_twins", header, &[twin], &["struct Twin* p"]);
    let header = "int32_t by_twin_call(r2sleigh_unproven_u8* p, struct Twin* q)";
    let never = &["CallNotRendered"];
    states(fixture, "by_twin_call", header, &[twin], never);
    let text = decompiled(fixture, "by_twin_call");
    assert!(text.contains("by_twin(p)"), "{text}");
}

/// The new name hides nothing: `pin_` is a typedef, `cog_` a function and `rod_` an object.
#[test]
fn a_renamed_parameter_hides_no_other_name() {
    let fixture = "typedef_hidden_gcc_x64_O2g";
    let header = "int32_t by_typedef(pin* pin__, pin_* q)";
    states(fixture, "by_typedef", header, &[], &[]);
    let header = "int32_t by_both(pin* pin___, pin_* pin__)";
    states(fixture, "by_both", header, &[], &[]);
    let header = "int32_t by_function(cog* cog__)";
    states(fixture, "by_function", header, &[], &[]);
    let header = "int32_t by_object(rod* rod__)";
    states(fixture, "by_object", header, &[], &[]);
    let header = "int32_t wag_(wag* wag__)";
    states(fixture, "wag_", header, &[], &[]);
}

/// Another unit's function `item` and object `tally` take the typedefs' names where a rendering
/// states them. A call whose prototype needs such a name is refused, and its arguments stay marked.
#[test]
fn a_typedef_whose_name_a_function_or_an_object_takes_is_not_declared() {
    let fixture = "typedef_units_gcc_x64_O2g";
    let item = "typedef struct {\n    int32_t value;\n    int64_t weight;\n} item;\n";
    states(fixture, "weigh", "int64_t weigh(item* p)", &[item], &[]);
    let never = &["typedef struct", "(item*)"];
    let header = "int64_t item(struct opaque_item* p)";
    states(fixture, "item", header, &[], never);
    let header = "int64_t both(struct opaque_item* p, struct opaque_tally* q)";
    states(fixture, "both", header, &[], never);
    let text = decompiled(fixture, "both");
    let refused = "call to count: its callee's declaration has no C spelling here";
    assert!(text.contains(refused), "{text}");
    let header = "r2sleigh_unproven_u8* taken(r2sleigh_unproven_u8* p)";
    states(fixture, "taken", header, &[], never);
    let shelf = "struct shelf {\n    r2sleigh_unproven_u8* top;\n    int64_t height;\n};\n";
    let header = "int64_t taken_member(struct shelf* s)";
    states(fixture, "taken_member", header, &[shelf], never);
}

/// A static local `tab.0` and a clone `pick.isra.0` print as `tab_0` and `pick_isra_0`, so each
/// takes the typedef of that name.
#[test]
fn a_typedef_named_as_a_dotted_symbol_prints_is_not_declared() {
    let (local, clone) = ("typedef_dotted_gcc_x64_O0g", "typedef_dotted_gcc_x64_O2g");
    let header = "int32_t by_static(r2sleigh_unproven_u8* p, int32_t n)";
    let never = &["typedef struct", "tab_0*"];
    states(local, "by_static", header, &[], never);
    let text = decompiled(local, "by_static");
    assert!(text.contains("extern int32_t tab_0[4];"), "{text}");
    let header = "int32_t by_clone(picked* p, r2sleigh_unproven_u8* q, int32_t n)";
    let picked = "typedef struct {\n    int32_t a;\n    int32_t b;\n    int64_t c;\n} picked;\n";
    let never = &["} pick_isra_0;", "pick_isra_0*"];
    states(clone, "by_clone", header, &[picked], never);
    let text = decompiled(clone, "by_clone");
    let callee = " pick_isra_0(r2sleigh_unproven_u8*, ";
    assert!(text.contains(callee), "{text}");
}

/// Clang names one record by three typedefs, the first a pointer's: the first that names the
/// record itself is its name, however a function reaches it. `<stdint.h>`'s names are taken.
#[test]
fn the_first_typedef_in_entry_order_names_the_record() {
    let fixture = "typedef_order_clang_x64_O0g";
    let record = "typedef struct {\n    int64_t k;\n    int64_t m;\n} ordered_again;\n";
    let header = "int64_t by_order(ordered_again* p)";
    states(fixture, "by_order", header, &[record], &["struct ordered"]);
    let header = "int64_t by_again(ordered_again* p)";
    states(fixture, "by_again", header, &[record], &["struct ordered"]);
    let header = "int64_t by_header_name(r2sleigh_unproven_u8* p)";
    states(fixture, "by_header_name", header, &[], &["typedef struct"]);
}
