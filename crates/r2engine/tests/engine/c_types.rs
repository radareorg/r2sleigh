//! The C-type fact reaches every value of a rendered function, with the DWARF and the cited rows
//! it rests on (ROADMAP D779, doc/adr-typed-spelling.md S0); nothing renders from it yet.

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

/// Every value of the sealed graph reads an entry, and a fallback spells its class's own type.
fn covers_every_value(facts: &r2types::SourceOwnedFunctionFacts) {
    let values = facts.source().graph().values.len();
    let types = types(facts);
    assert_eq!(types.values(), values);
    for index in 0..values {
        let entry: &r2types::CTypeEntry = types.entry(ValueId(index as u32)).expect("an entry");
        if let CTypeBasis::ClassAtWidth(_) = entry.basis {
            assert_eq!(entry.spelled, entry.class_type());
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
    assert!(text.contains("(const char* arg0)"), "{text}");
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
