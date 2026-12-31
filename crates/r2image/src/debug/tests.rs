use super::*;

use object::{Object as _, ObjectSymbol as _};

/// Built from `tests/data/dwarf_prototypes.c` with
/// `clang -target x86_64-unknown-linux-gnu -fuse-ld=lld -nostdlib -g -O1`.
/// It is linked rather than an object file because an object's debug
/// section offsets are relocations nothing has applied yet, so every name
/// in one reads as whatever sits at offset zero.
const PROTOTYPES: &[u8] = include_bytes!("../../tests/data/dwarf_prototypes.elf");
/// `tests/gold/review.c` at GCC 13.3.0 `-O0 -g`, the review fixture.
const REVIEW: &[u8] = include_bytes!("../../../../tests/fixtures/rv_O0g");
/// `tests/data/dwarf_graph.c` at GCC 13.3.0 `-O2 -g`; see its header.
const GRAPH: &[u8] = include_bytes!("../../tests/data/dwarf_graph.elf");
/// `tests/fixtures/src/two_units_{a,b}.c` at GCC 13.3.0 `-O0 -g`, one binary.
const TWO_UNITS: &[u8] = include_bytes!("../../../../tests/fixtures/two_units_O0g");
/// `tests/data/dwarf_nocall.c`; see its header.
const NOCALL: &[u8] = include_bytes!("../../tests/data/dwarf_nocall.elf");
/// `tests/data/dwarf_ms_abi.c`; see its header.
const MS_ABI: &[u8] = include_bytes!("../../tests/data/dwarf_ms_abi.elf");

/// `tests/fixtures/src/typedef_order.c` at clang `-O0 -g`, which states a function before its types.
const ORDER: &[u8] = include_bytes!("../../../../tests/fixtures/typedef_order_clang_x64_O0g");

/// `tests/data/dwarf_scopes.cc`; see its header.
const SCOPES: &[u8] = include_bytes!("../../tests/data/dwarf_scopes.elf");

/// `tests/data/dwarf_go.s`, its sections plain, `.zdebug_` and `SHF_COMPRESSED`; see its header.
const GO: &[u8] = include_bytes!("../../tests/data/dwarf_go.elf");
const GO_GNU: &[u8] = include_bytes!("../../tests/data/dwarf_go_gnu.elf");
const GO_ZLIB: &[u8] = include_bytes!("../../tests/data/dwarf_go_zlib.elf");

fn declarations(bytes: &[u8]) -> Declarations {
    let file = object::File::parse(bytes).expect("the fixture parses");
    read(&DebugSections::read(&file, None, None)).0
}

/// Where the symbol table puts a function, which is where its body begins.
fn symbol(bytes: &[u8], name: &str) -> u64 {
    let file = object::File::parse(bytes).expect("the fixture parses");
    file.symbols()
        .find(|symbol| symbol.name() == Ok(name))
        .map(|symbol| symbol.address())
        .unwrap_or_else(|| panic!("no symbol {name}"))
}

/// Every function the declarations state under one name, for asking about a
/// fixture; the engine never looks one up this way.
fn named<'a>(found: &'a Declarations, name: &str) -> Vec<(u64, &'a Prototype)> {
    found
        .functions()
        .filter(|(_, prototype)| prototype.name == name)
        .collect()
}

fn only<'a>(found: &'a Declarations, name: &str) -> &'a Prototype {
    match named(found, name).as_slice() {
        [(_, prototype)] => prototype,
        other => panic!("{name}: {} declarations", other.len()),
    }
}

fn spelled(found: &Declarations, name: &str) -> String {
    let prototype = only(found, name);
    let parameters = prototype
        .parameters
        .iter()
        .map(|parameter| match &parameter.name {
            Some(called) => format!("{} {called}", parameter.spelling.as_written()),
            None => parameter.spelling.as_written().to_owned(),
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!("{} {name}({parameters})", prototype.returns.as_written())
}

fn local<'a>(prototype: &'a Prototype, name: &str) -> &'a Local {
    prototype
        .locals
        .iter()
        .find(|local| local.name == name)
        .unwrap_or_else(|| panic!("no local {name}"))
}

const ADDRESS_64: CDataModel = CDataModel::unstated(64);

#[test]
fn a_declared_signature_is_read_with_its_own_spellings() {
    let found = declarations(PROTOTYPES);
    assert_eq!(spelled(&found, "add"), "int add(int a, int b)");
    assert_eq!(
        spelled(&found, "scale"),
        "ulong_t scale(ulong_t v, size_t n)"
    );
    assert_eq!(
        spelled(&found, "sum_point"),
        "int sum_point(const struct point * p)"
    );
    assert_eq!(
        spelled(&found, "pick"),
        "char * pick(char ** names, int index)"
    );
    assert_eq!(
        spelled(&found, "mean"),
        "double mean(const double * xs, int n)"
    );
}

#[test]
fn a_frame_variable_is_read_with_its_offset_and_its_type() {
    let found = declarations(PROTOTYPES);
    let shifted = only(&found, "shifted");
    assert_eq!(shifted.frame_base, Some(FrameBase::Register(6)));
    let moved = local(shifted, "moved");
    assert_eq!(
        moved.spelling.as_ref().map(r2abi::Spelled::as_written),
        Some("struct point")
    );
    assert!(moved.frame_offset < 0, "{moved:?}");
    // The record's extent is its declared size, so the slot has one.
    assert_eq!(moved.size_bytes, Some(8));
    // `i` is declared in the loop's own scope and `t` in the body's.
    let mean = only(&found, "mean");
    assert!(mean.locals.iter().any(|local| local.name == "t"));
    assert!(mean.locals.iter().any(|local| local.name == "i"));
}

#[test]
fn a_declaration_without_a_body_states_no_function() {
    // `counted` is declared and never defined, so it has no low address.
    assert!(named(&declarations(PROTOTYPES), "counted").is_empty());
}

/// `main` in the review fixture declares `unsigned v[4]`, three `struct node`
/// and `char buf[16]`; the reader used to decay every array to a pointer and
/// know a struct only by its tag, so none of them had an extent or a layout.
#[test]
fn a_local_array_and_a_local_struct_are_declared_whole() {
    let found = declarations(REVIEW);
    let graph = found.graph();
    let main = only(&found, "main");

    let v = local(main, "v");
    assert_eq!(v.size_bytes, Some(16));
    let Some(Type::Array {
        element,
        count: Some(4),
    }) = graph.resolved(v.ty)
    else {
        panic!("v is {:?}", graph.get(v.ty));
    };
    assert!(matches!(
        graph.resolved(*element),
        Some(Type::Scalar(Scalar {
            kind: ScalarKind::Unsigned,
            width: Width::Bits(32),
            ..
        }))
    ));
    assert_eq!(
        v.spelling.as_ref().map(|s| s.as_written()),
        Some("unsigned int[4]")
    );
    assert_eq!(local(main, "buf").size_bytes, Some(16));
    assert_eq!(local(main, "d").size_bytes, Some(24));

    let c = local(main, "c");
    assert_eq!(c.size_bytes, Some(24));
    let (node, _) = graph.peel(c.ty);
    let Some(Type::Record(record)) = graph.get(node) else {
        panic!("c is {:?}", graph.get(c.ty));
    };
    assert_eq!(record.name, Some(AggregateName::tag("node")));
    let offsets = record
        .members
        .iter()
        .map(|member| (member.name.as_deref(), member.offset_bits))
        .collect::<Vec<_>>();
    assert_eq!(
        offsets,
        [(Some("key"), 0), (Some("next"), 64), (Some("tag"), 128)]
    );
    // `next` points at the very node it is a member of.
    assert_eq!(
        graph.get(record.members[1].ty),
        Some(&Type::Pointer { target: node })
    );
    assert_eq!(graph.size_bits(record.members[2].ty, &ADDRESS_64), Some(64));
}

/// A parameter the compiler keeps in the frame states where, and that is the
/// parameter's home before anything is proved about the body.
#[test]
fn a_parameter_kept_in_the_frame_states_its_home() {
    let found = declarations(REVIEW);
    let main = only(&found, "main");
    let homes = main
        .parameters
        .iter()
        .map(|parameter| (parameter.name.as_deref(), parameter.frame_offset))
        .collect::<Vec<_>>();
    assert_eq!(
        homes,
        [(Some("argc"), Some(-228)), (Some("argv"), Some(-240))]
    );
    let list_len = only(&found, "list_len");
    assert_eq!(
        list_len.parameters[0].spelling.as_written(),
        "const struct node *"
    );
}

/// The review fixture's globals, whose types the renderer refused for want
/// of a statement: `2 data object types refused`.
#[test]
fn an_object_at_a_fixed_address_is_declared_with_its_type() {
    let found = declarations(REVIEW);
    let graph = found.graph();
    let spelled = |name: &str| {
        let (_, object) = found
            .objects()
            .find(|(_, object)| object.name == name)
            .unwrap_or_else(|| panic!("no object {name}"));
        (graph.declaration(object.ty, name), object.size_bytes)
    };
    assert_eq!(
        spelled("g_counter"),
        (Some("int g_counter".to_owned()), Some(4))
    );
    assert_eq!(
        spelled("g_table"),
        (Some("int g_table[16]".to_owned()), Some(64))
    );
    assert_eq!(
        spelled("g_msg"),
        (Some("const char *g_msg".to_owned()), Some(8))
    );
    assert_eq!(
        found
            .object_at(symbol(REVIEW, "g_counter"))
            .map(|o| o.name.as_str()),
        Some("g_counter")
    );
}

/// GCC specialises `scaled` into a clone whose concrete DWARF instance names
/// nothing and types nothing itself: all of it is its abstract origin's. The
/// clone is declared at its own body, with the source's prototype, and with
/// where each parameter really arrives -- which is not where the prototype
/// would place it.
#[test]
fn a_clone_is_read_through_its_origin_and_says_where_its_parameters_arrive() {
    let found = declarations(GRAPH);
    let entry = symbol(GRAPH, "scaled.constprop.0.isra.0");
    let scaled = found.function_at(entry).expect("the clone is declared");
    assert_eq!(scaled.name, "scaled");
    let parameters = scaled
        .parameters
        .iter()
        .map(|parameter| {
            (
                parameter.name.as_deref(),
                parameter.spelling.as_written(),
                parameter.arrival,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        parameters,
        [
            (Some("p"), "const struct pair *", None),
            // DWARF numbers `rdx` one.
            (Some("factor"), "int", Some(Arrival::Register(1))),
            (Some("bias"), "int", Some(Arrival::Unpassed)),
        ]
    );
    assert_eq!(scaled.returns.as_written(), "long int");
}

#[test]
fn a_pointer_to_an_incomplete_type_and_to_code_are_declared() {
    let found = declarations(GRAPH);
    let graph = found.graph();
    let use_opaque = only(&found, "use_opaque");
    let Some(Type::Pointer { target }) = graph.get(use_opaque.parameters[0].ty) else {
        panic!("{:?}", use_opaque.parameters[0]);
    };
    assert_eq!(
        graph.get(*target),
        Some(&Type::Opaque {
            keyword: Keyword::Struct,
            tag: "opaque".to_owned(),
        })
    );
    let apply = only(&found, "apply");
    assert_eq!(
        apply.parameters[0].spelling.as_written(),
        "int (*)(int, int)"
    );
    let Some(Type::Pointer { target }) = graph.get(apply.parameters[0].ty) else {
        panic!("{:?}", apply.parameters[0]);
    };
    let Some(Type::Code(signature)) = graph.get(*target) else {
        panic!("{:?}", graph.get(*target));
    };
    assert!(signature.prototyped && !signature.variadic);
    assert_eq!(signature.parameters.len(), 2);
}

#[test]
fn a_bit_field_a_flexible_array_a_union_and_an_enum_keep_their_layouts() {
    let found = declarations(GRAPH);
    let graph = found.graph();
    let read_flags = only(&found, "read_flags");
    let Some(Type::Pointer { target }) = graph.get(read_flags.parameters[0].ty) else {
        panic!("{:?}", read_flags.parameters[0]);
    };
    let Some(Type::Record(flags)) = graph.resolved(*target) else {
        panic!("{:?}", graph.get(*target));
    };
    let members = flags
        .members
        .iter()
        .map(|member| (member.name.as_deref(), member.offset_bits, member.bit_size))
        .collect::<Vec<_>>();
    assert_eq!(
        members,
        [
            (Some("ready"), 0, Some(1)),
            (Some("mode"), 1, Some(3)),
            (Some("tag"), 8, None),
            (Some("values"), 32, None),
        ]
    );
    assert!(matches!(
        graph.get(flags.members[3].ty),
        Some(Type::Array { count: None, .. })
    ));
    let Some(Type::Record(word)) = graph.resolved(read_flags.parameters[1].ty) else {
        panic!("{:?}", read_flags.parameters[1]);
    };
    assert_eq!(word.kind, RecordKind::Union);
    assert!(word.members.iter().all(|member| member.offset_bits == 0));
    assert!(matches!(
        graph.resolved(read_flags.parameters[2].ty),
        Some(Type::Enum { tag: Some(tag), .. }) if tag == "colour"
    ));
    assert_eq!(
        graph.size_bits(read_flags.parameters[2].ty, &ADDRESS_64),
        Some(32)
    );
}

#[test]
fn a_function_scope_static_and_a_two_dimensional_array_are_objects() {
    let found = declarations(GRAPH);
    let graph = found.graph();
    let object = |name: &str| {
        found
            .objects()
            .find(|(_, object)| object.name == name)
            .map(|(_, object)| object.clone())
            .unwrap_or_else(|| panic!("no object {name}"))
    };
    assert_eq!(object("calls").size_bytes, Some(4));
    let table = object("table");
    assert_eq!(table.size_bytes, Some(24));
    assert_eq!(
        graph.declaration(table.ty, "table").as_deref(),
        Some("int table[2][3]")
    );
    // The anonymous record is called by the only name the source gives it.
    let origin = object("origin");
    assert_eq!(
        graph.declaration(origin.ty, "origin").as_deref(),
        Some("point_t origin")
    );
    let (record, _) = graph.peel(origin.ty);
    let Some(Type::Record(record)) = graph.get(record) else {
        panic!("origin is a record");
    };
    assert_eq!(
        record.name,
        Some(AggregateName::Typedef("point_t".to_owned()))
    );
}

/// `by_order`, the unit's first entry, reaches the record through `ordered_pointer` alone; the
/// record is `ordered_again`, whose own entry only the scan has read by then.
#[test]
fn a_record_reached_before_its_typedef_is_read_is_named_by_it() {
    let found = declarations(ORDER);
    let graph = found.graph();
    let (pointer, _) = graph.peel(only(&found, "by_order").parameters[0].ty);
    let Some(Type::Pointer { target }) = graph.get(pointer) else {
        panic!("`ordered_pointer` is a pointer");
    };
    let Some(Type::Record(record)) = graph.get(graph.peel(*target).0) else {
        panic!("it points at a record");
    };
    let name = AggregateName::Typedef("ordered_again".to_owned());
    assert_eq!(record.name, Some(name));
}

/// A function defined in a namespace, and records whose only names are typedefs in a struct and in
/// a class: none is an entry of the unit itself.
#[test]
fn declarations_inside_a_namespace_a_struct_and_a_class_are_read() {
    let found = declarations(SCOPES);
    assert_eq!(spelled(&found, "twice"), "int twice(int count)");
    let graph = found.graph();
    for (function, typedef) in [("read_open", "Inner"), ("read_closed", "Hidden")] {
        let (pointer, _) = graph.peel(only(&found, function).parameters[0].ty);
        let Some(Type::Pointer { target }) = graph.get(pointer) else {
            panic!("{function} takes a pointer");
        };
        let Some(Type::Record(record)) = graph.get(graph.peel(*target).0) else {
            panic!("{function} takes a pointer to a record");
        };
        let name = AggregateName::Typedef(typedef.to_owned());
        assert_eq!(record.name, Some(name), "{function}");
    }
}

/// A Go unit declares no function, in any of the three spellings of its sections; the C unit beside
/// it does, and the reason is stated once.
#[test]
fn a_go_unit_declares_no_function() {
    for bytes in [GO, GO_GNU, GO_ZLIB] {
        let file = object::File::parse(bytes).expect("the fixture parses");
        let (found, refused) = read(&DebugSections::read(&file, None, None));
        let names: Vec<_> = (found.functions())
            .map(|(_, function)| function.name.as_str())
            .collect();
        assert_eq!(names, ["in_c"]);
        let (section, why) = refused.expect("a reason");
        assert_eq!(section, ".debug_info");
        assert!(why.starts_with("Go units declare no function"), "{why}");
    }
    let c = object::File::parse(GRAPH).expect("the fixture parses");
    assert_eq!(read(&DebugSections::read(&c, None, None)).1, None);
}

/// Two units each define a `static helper`. Keyed by name, the second
/// replaced the first, and its frame was applied to the other body.
#[test]
fn two_static_functions_of_one_name_are_each_their_own_units() {
    let found = declarations(TWO_UNITS);
    let helpers = named(&found, "helper");
    assert_eq!(helpers.len(), 2);
    let file = object::File::parse(TWO_UNITS).expect("the fixture parses");
    let mut entries = file
        .symbols()
        .filter(|symbol| symbol.name() == Ok("helper"))
        .map(|symbol| symbol.address())
        .collect::<Vec<_>>();
    entries.sort_unstable();
    let shapes = entries
        .iter()
        .map(|entry| {
            let helper = found.function_at(*entry).expect("each body is declared");
            (
                helper.returns.as_written().to_owned(),
                helper.parameters.len(),
                helper
                    .locals
                    .iter()
                    .map(|local| local.name.clone())
                    .collect::<Vec<_>>(),
            )
        })
        .collect::<Vec<_>>();
    assert!(shapes.contains(&("int".to_owned(), 1, vec!["doubled".to_owned()])));
    assert!(shapes.contains(&(
        "double".to_owned(),
        2,
        vec!["total".to_owned(), "i".to_owned()]
    )));
}

#[test]
fn a_binary_with_no_debug_information_states_nothing() {
    // The same translation unit compiled without `-g`.
    const STRIPPED: &[u8] = include_bytes!("../../tests/data/dwarf_prototypes_stripped.elf");
    assert!(declarations(STRIPPED).is_empty());
    // And the graph fixture after `strip --strip-all`: every node kind above,
    // and nothing left to read any of them from.
    const GRAPH_STRIPPED: &[u8] = include_bytes!("../../tests/data/dwarf_graph_stripped.elf");
    assert!(declarations(GRAPH_STRIPPED).is_empty());
}

/// Dead-argument elimination moves `add3`'s `c` into esi and states `DW_CC_nocall`, so the
/// declaration says no convention places it; `entry` keeps the default.
#[test]
fn a_nocall_function_says_no_convention_places_it() {
    let found = declarations(NOCALL);
    assert_eq!(only(&found, "add3").convention, StatedConvention::NoCall);
    assert_eq!(only(&found, "entry").convention, StatedConvention::Normal);
}

/// clang states `ms_abi` on the subprogram as `DW_CC_LLVM_Win64`; r2image reads the code and
/// chooses nothing, so the engine owns which convention it names (S20).
#[test]
fn an_ms_abi_function_states_its_convention() {
    let found = declarations(MS_ABI);
    assert_eq!(only(&found, "diff").convention, StatedConvention::LlvmWin64);
    assert_eq!(only(&found, "twice").convention, StatedConvention::Normal);
}

/// The three compressed spellings of `struct_pointers_O0g`, and the build itself.
const PLAIN: &[u8] = include_bytes!("../../../../tests/fixtures/struct_pointers_O0g");
const COMPRESSED: [&[u8]; 3] = [
    include_bytes!("../../../../tests/fixtures/debug_files/struct_pointers_x64_zlib"),
    include_bytes!("../../../../tests/fixtures/debug_files/struct_pointers_x64_zlib-gnu"),
    include_bytes!("../../../../tests/fixtures/debug_files/struct_pointers_x64_zstd"),
];

#[test]
fn compressed_sections_declare_what_the_plain_ones_do() {
    let plain = declarations(PLAIN);
    assert!(plain.functions().count() > 3);
    for bytes in COMPRESSED {
        assert_eq!(declarations(bytes), plain);
    }
}

/// The image takes the sections its proof decompressed: bytes changed in between are the ones
/// read, so nothing is decompressed twice.
#[test]
fn a_section_decompressed_before_is_not_decompressed_again() {
    for bytes in COMPRESSED {
        let file = object::File::parse(bytes).expect("the fixture parses");
        let mut decoded = DebugSections::read(&file, None, None).into_decoded();
        assert!(decoded.iter().any(|(name, _)| *name == ".debug_info"));
        for (_, bytes) in &mut decoded {
            bytes.push(0x5a);
        }
        let again = DebugSections::read(&file, None, Some(decoded.clone()));
        assert_eq!(again.into_decoded(), decoded);
    }
}

/// Without `.debug_info` nothing reads the other sections: the proof still refuses a damaged one,
/// and the image does not decompress it.
#[test]
fn sections_without_entries_are_read_for_the_proof_alone() {
    use object::{Object as _, ObjectSection as _};
    let refused = |bytes: &[u8], decoded| {
        let file = object::File::parse(bytes).expect("the fixture parses");
        let sections = DebugSections::read(&file, None, decoded).into_refused();
        sections
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>()
    };
    let mut bytes = COMPRESSED[2].to_vec();
    let file = object::File::parse(COMPRESSED[2]).expect("the fixture parses");
    let strings = file.section_by_name(".debug_str").expect("strings");
    let (at, _) = strings.file_range().expect("held");
    // `ch_size`, after `ch_type` and `ch_reserved`.
    bytes[at as usize + 12] = 0xff;
    assert_eq!(refused(&bytes, None), [".debug_str"]);
    assert_eq!(refused(&bytes, Some(Vec::new())), [".debug_str"]);
    let name = bytes
        .windows(12)
        .position(|window| window == b".debug_info\0");
    bytes[name.expect("the name") + 1] = b'_';
    assert_eq!(refused(&bytes, None), [".debug_str"]);
    assert!(refused(&bytes, Some(Vec::new())).is_empty());
}

/// A section stating 2^40 bytes, one whose stream is damaged, and one cut short: each is named,
/// and no declaration is read beside it.
#[test]
fn an_unreadable_section_is_named_and_nothing_is_declared() {
    use object::{Object as _, ObjectSection as _};
    let refused = |bytes: &[u8]| {
        let file = object::File::parse(bytes).expect("the fixture parses");
        let sections = DebugSections::read(&file, None, None);
        assert_eq!(read(&sections).0, Declarations::default());
        sections.into_refused()
    };
    for bytes in COMPRESSED {
        let file = object::File::parse(bytes).expect("the fixture parses");
        let section = file.section_by_name(".debug_str").expect("strings");
        let (at, size) = section.file_range().expect("held");
        let (at, size) = (at as usize, size as usize);
        let legacy = section.name() == Ok(".zdebug_str");
        // `ch_size` is a little-endian word at 8, the legacy header's a big-endian one at 4.
        let mut huge = bytes.to_vec();
        huge[at + if legacy { 8 } else { 12 }] = 0xff;
        let stated = refused(&huge);
        assert_eq!(stated.len(), 1);
        assert_eq!(stated[0].0, ".debug_str");
        assert!(
            stated[0].1.contains("over the 4194304-byte budget"),
            "{}",
            stated[0].1
        );
        let mut damaged = bytes.to_vec();
        damaged[at + size / 2..at + size].fill(0xff);
        assert_eq!(refused(&damaged).len(), 1);
        let mut less = bytes.to_vec();
        less[at + if legacy { 11 } else { 8 }] ^= 1;
        assert_eq!(refused(&less).len(), 1, "one byte more or less than stated");
    }
}

/// Entries a DWZ file completes are not read: an unresolved origin would lose a return type.
#[test]
fn a_file_a_dwz_file_completes_declares_nothing() {
    let mut bytes = PLAIN.to_vec();
    let name = b".note.ABI-tag\0";
    let at = bytes.windows(name.len()).position(|window| window == name);
    let at = at.expect("the section name");
    // `.gnu_debugaltlink` in place of two adjacent names in `.shstrtab`.
    let link = b".gnu_debugaltlink\0";
    bytes[at..at + link.len()].copy_from_slice(link);
    let file = object::File::parse(&*bytes).expect("still parses");
    let sections = DebugSections::read(&file, None, None);
    assert_eq!(read(&sections).0, Declarations::default());
    let refused = sections.into_refused();
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].0, ".gnu_debugaltlink");
}
