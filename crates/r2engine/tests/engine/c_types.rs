//! The C-type fact reaches every value of a rendered function, with the DWARF and the cited rows
//! it rests on (doc/adr-typed-spelling.md, "S0 as built", "Unstated locals").

use crate::common;

use common::{BASE, Literal, PLT_CALLER, plt_then};
use r2engine::program::{Libc, OpenProgram, PlatformEvidence};
use r2source::Basis;
use r2ssa::{InstPayload, SSAOp, ValueId};
use r2types::{CTypeBasis, CTypeFacts};

/// The rendered text, the sealed graph's value count and the fact, for the function at `at`.
fn sealed(literal: Literal, at: u64) -> (String, r2types::SourceOwnedFunctionFacts) {
    let mut open = OpenProgram::of(literal);
    let text = (open.rendered(at).expect("it renders").response.output).into_text();
    let prepared = open.prepared(at).expect("it prepares");
    let control = r2engine::EngineExecutionControl::default();
    let sealed = r2engine::native::sealed(&open, &prepared, &control).expect("it seals");
    (text, sealed.facts().clone())
}

/// The fact assembled as its reader does, with the projection r2dec builds.
fn types(facts: &r2types::SourceOwnedFunctionFacts) -> CTypeFacts {
    let projection = r2ssa::MachineProjection::from_artifact(facts.source()).expect("projected");
    let seeds: &r2types::CTypeSeeds = &facts.report().type_facts().c_type_seeds;
    CTypeFacts::of(facts.source(), seeds, &facts.formal_classes(), &projection)
}

/// Every value of the sealed graph reads an entry, and a fallback spells the type a local is declared at.
fn covers_every_value(facts: &r2types::SourceOwnedFunctionFacts) {
    let values = facts.source().graph().values.len();
    let types = types(facts);
    assert_eq!(types.values(), values);
    for index in 0..values {
        let entry: &r2types::CTypeEntry = types.entry(ValueId(index as u32)).expect("an entry");
        if let CTypeBasis::ClassAtWidth(_) = entry.basis {
            assert_eq!(entry.spelled, entry.declared_type());
        }
    }
}

/// `mov rax, rdi; ret`.
const RETURNS_ITS_ARGUMENT: &[u8] = &[0x48, 0x89, 0xf8, 0xc3];

/// What debug information says of the body at `BASE`: `size_t measured(const char *s)`.
fn measured() -> r2abi::Declarations {
    use r2abi::{Parameter, Prototype, Qualifiers, Scalar, ScalarKind, Type, TypeGraph, Width};
    let mut graph = TypeGraph::new();
    let scalar = |kind, bits, name: &str| {
        Type::Scalar(Scalar {
            kind,
            width: Width::Bits(bits),
            name: Some(name.to_owned()),
        })
    };
    let char_ = graph.add(scalar(ScalarKind::Signed, 8, "char"));
    let constant = graph.add(Type::Qualified {
        qualifiers: Qualifiers::CONST,
        target: char_,
    });
    let pointer = graph.add(Type::Pointer { target: constant });
    let unsigned_long = graph.add(scalar(ScalarKind::Unsigned, 64, "long unsigned int"));
    let size = graph.add(Type::Typedef {
        name: "size_t".to_owned(),
        target: unsigned_long,
    });
    let prototype = Prototype {
        name: "measured".to_owned(),
        parameters: vec![Parameter::new(pointer, "const char *", Some("s"))],
        returns: "size_t".into(),
        return_type: size,
        ..Prototype::default()
    };
    let mut declarations = r2abi::Declarations::new(graph);
    declarations.declare_function(BASE, prototype);
    declarations
}

/// The formal DWARF declares `const char *` is that pointer on `Dwarf`, and so is the copy of it
/// the body returns: the solve holds both as one variable.
#[test]
fn a_formal_dwarf_declares_is_typed_on_dwarf() {
    let code = RETURNS_ITS_ARGUMENT;
    let literal = Literal::of_code(code, &[("measured", BASE, code.len() as u64)])
        .with_declarations(measured());
    let (text, facts) = sealed(literal, BASE);
    covers_every_value(&facts);
    let fact = types(&facts);
    let formal = (facts.source().facts().boundaries.parameters.get(&0))
        .and_then(|parameter| parameter.value())
        .expect("rdi arrives");
    let entry = fact.entry(formal).expect("the formal's entry");
    assert_eq!(entry.basis, CTypeBasis::Dwarf, "{text}");
    assert_eq!(entry.basis.basis(), Some(Basis::DebugInfo));
    let spelled = entry
        .spelled
        .as_ref()
        .map(|ty| r2types::c_object_declaration(ty, "_"));
    assert_eq!(spelled.as_deref(), Some("const char* _"), "{text}");
    let graph = facts.source().graph();
    let copy = (graph.insts.iter()).find(|inst| {
        matches!(inst.payload, InstPayload::Op(SSAOp::Copy { .. }))
            && graph.inputs(inst.id) == [formal]
    });
    let copy = (copy.and_then(|inst| inst.output)).expect("rax copies the formal");
    assert_eq!(
        fact.entry(copy).map(|entry| &entry.basis),
        Some(&CTypeBasis::Dwarf),
        "{text}"
    );
}

/// `f(path) { return open(path, 0); }` after `.plt`.
const OPEN_READING: [u8; 0x32] = plt_then(&[
    0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
    0x31, 0xf6, // 1024 xor esi, esi
    0x31, 0xc0, // 1026 xor eax, eax
    0xe8, 0xe3, 0xff, 0xff, 0xff, // 1028 call stub
    0x48, 0x83, 0xc4, 0x08, // 102d add rsp, 8
    0xc3, // 1031 ret
]);

/// glibc's `open` row types its path `const char *`: the argument handed to it reads that row,
/// on `CitedRow`, and every value of the rendered caller has an entry.
#[test]
fn an_argument_a_cited_row_types_is_typed_on_the_row() {
    let literal = Literal::plt_wrapped("open", &OPEN_READING)
        .running_on(&[PlatformEvidence::Interpreter(Libc::Glibc)]);
    let (text, facts) = sealed(literal, PLT_CALLER);
    assert!(text.contains("(r2sleigh_unproven_u64 arg0)"), "{text}");
    covers_every_value(&facts);
    let fact = types(&facts);
    let certificates = facts.source().certificates();
    let call = certificates.callsites.values().next().expect("the call");
    let path = (call.argument_certificates.iter())
        .find(|argument| argument.index == 0)
        .expect("the path argument")
        .value;
    let entry = fact.entry(path).expect("the path's entry");
    assert_eq!(entry.basis, CTypeBasis::CitedRow, "{text}");
    let spelled = entry
        .spelled
        .as_ref()
        .map(|ty| r2types::c_object_declaration(ty, "_"));
    assert_eq!(spelled.as_deref(), Some("const char* _"), "{text}");
}

/// The function `code` is, rendered: `(header, text)`.
fn rendered(literal: Literal) -> (String, String) {
    let (text, _) = sealed(literal, BASE);
    let header = (text
        .lines()
        .find(|line| line.contains("arg0") || line.contains("char* s")))
    .unwrap_or_else(|| panic!("no header: {text}"));
    (header.to_owned(), text)
}

/// `f` with the body `code`.
fn body(code: &'static [u8]) -> Literal {
    Literal::of_code(code, &[("f", BASE, code.len() as u64)])
}

/// A local nothing types is declared as the carrier that claims no C type, and read as its
/// integer; an unsigned compare of it states no sign (D779, D884).
#[test]
fn a_local_nothing_types_is_declared_unproven() {
    const UNSTATED: &[u8] = &[
        0x48, 0x8b, 0x07, // mov rax, [rdi]
        0x48, 0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, // mov qword [rdi], 0
        0xc3, // ret
    ];
    let (_, text) = rendered(body(UNSTATED));
    assert!(
        text.contains("    r2sleigh_unproven_u64 tmp_1000_0_1;"),
        "{text}"
    );
    assert!(!text.contains("    uint64_t tmp_"), "{text}");
    assert!(!text.contains("(r2sleigh_unproven_u64)"), "{text}");
    const COMPARED: &[u8] = &[
        0x8b, 0x07, // mov eax, [rdi]
        0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, // mov dword [rdi], 0
        0x39, 0xf0, // cmp eax, esi
        0x72, 0x03, // jb 100f
        0x89, 0x47, 0x04, // mov [rdi+4], eax
        0xc3, // ret
    ];
    let (_, text) = rendered(body(COMPARED));
    assert!(text.contains("    r2sleigh_unproven_u32 tmp_"), "{text}");
    assert!(!text.contains("    uint32_t "), "{text}");
}

/// The type `afv` lists each promoted slot of the function at `BASE` with, by entry offset.
fn slot_types(literal: Literal) -> Vec<(i64, String)> {
    let info = (OpenProgram::of(literal).function_info(BASE)).expect("it is described");
    (info.locals().iter())
        .map(|local| (local.offset, local.ty.clone()))
        .collect()
}

/// A slot that holds one parameter is listed at the parameter's declaration (D876).
#[test]
fn a_slot_holding_a_declared_parameter_is_listed_at_its_declaration() {
    const HOMED: &[u8] = &[
        0x48, 0x89, 0x7c, 0x24, 0xf8, // mov [rsp-8], rdi
        0x48, 0x8b, 0x44, 0x24, 0xf8, // mov rax, [rsp-8]
        0xc3, // ret
    ];
    let functions = [("measured", BASE, HOMED.len() as u64)];
    let declared = Literal::of_code(HOMED, &functions).with_declarations(measured());
    assert_eq!(slot_types(declared), [(-8, "const char*".to_owned())]);
}

/// A slot no declaration types is listed unproven at its own width, as `pdd` declares it, whether
/// its writes agree or not (D876, D884).
#[test]
fn a_slot_no_declaration_types_is_listed_unproven_at_its_width() {
    const WRITTEN: &[u8] = &[
        0x48, 0x8b, 0x07, // mov rax, [rdi]
        0x48, 0x89, 0x44, 0x24, 0xf8, // mov [rsp-8], rax
        0x48, 0x8b, 0x4c, 0x24, 0xf8, // mov rcx, [rsp-8]
        0x48, 0x8b, 0x09, // mov rcx, [rcx]
        0x48, 0x89, 0x4f, 0x10, // mov [rdi+0x10], rcx
        0xc3, // ret
    ];
    const WRITTEN_AGAIN: &[u8] = &[
        0x48, 0x8b, 0x07, // mov rax, [rdi]
        0x48, 0x89, 0x44, 0x24, 0xf8, // mov [rsp-8], rax
        0x48, 0x8b, 0x4c, 0x24, 0xf8, // mov rcx, [rsp-8]
        0x48, 0x8b, 0x09, // mov rcx, [rcx]
        0x48, 0x89, 0x4f, 0x10, // mov [rdi+0x10], rcx
        0x48, 0x8b, 0x47, 0x08, // mov rax, [rdi+8]
        0x48, 0x89, 0x44, 0x24, 0xf8, // mov [rsp-8], rax
        0x48, 0x8b, 0x4c, 0x24, 0xf8, // mov rcx, [rsp-8]
        0x48, 0x89, 0x4f, 0x18, // mov [rdi+0x18], rcx
        0xc3, // ret
    ];
    let unproven = "r2sleigh_unproven_u64".to_owned();
    assert_eq!(slot_types(body(WRITTEN)), [(-8, unproven.clone())]);
    assert_eq!(slot_types(body(WRITTEN_AGAIN)), [(-8, unproven)]);
}

/// Widening a loaded byte states no sign of what the pointer points at, since a program may cast
/// each element; the type DWARF declares stands (D265, D779).
#[test]
fn a_loads_use_states_no_sign_of_the_pointee() {
    const ZERO_EXTENDED: &[u8] = &[0x0f, 0xb6, 0x07, 0xc3]; // movzx eax, byte [rdi]; ret
    const SIGN_EXTENDED: &[u8] = &[0x0f, 0xbe, 0x07, 0xc3]; // movsx eax, byte [rdi]; ret
    for code in [ZERO_EXTENDED, SIGN_EXTENDED] {
        let (header, text) = rendered(body(code));
        assert!(header.contains("(r2sleigh_unproven_u8* arg0)"), "{text}");
        let functions = [("measured", BASE, code.len() as u64)];
        let declared = Literal::of_code(code, &functions).with_declarations(measured());
        let (header, text) = rendered(declared);
        assert!(header.contains("(const char* s)"), "{text}");
    }
}

/// `f(s, out) { out[0] = out[1] = strlen(s); }` after `.plt`.
const STRLEN_STORING: [u8; 0x32] = plt_then(&[
    0x53, // 1020 push rbx
    0x48, 0x89, 0xf3, // 1021 mov rbx, rsi
    0xe8, 0xe7, 0xff, 0xff, 0xff, // 1024 call stub
    0x48, 0x89, 0x03, // 1029 mov [rbx], rax
    0x48, 0x89, 0x43, 0x08, // 102c mov [rbx+8], rax
    0x5b, // 1030 pop rbx
    0xc3, // 1031 ret
]);

/// A callee's prototype states its result, not the local that holds it (D884).
#[test]
fn a_call_result_a_prototype_states_leaves_its_local_unproven() {
    let literal = Literal::plt_wrapped("strlen", &STRLEN_STORING)
        .running_on(&[PlatformEvidence::Interpreter(Libc::Glibc)]);
    let (text, _) = sealed(literal, PLT_CALLER);
    let local = (text.lines().map(str::trim))
        .find_map(|line| line.split_once(" = strlen("))
        .unwrap_or_else(|| panic!("no local holds the result: {text}"));
    let declared = format!("    r2sleigh_unproven_u64 {};", local.0);
    assert!(text.contains(&declared), "{text}");
}
