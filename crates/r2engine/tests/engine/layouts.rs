//! Member names and layouts read the source type graph by type id (ROADMAP D345, D348).

use crate::common;

use common::{BASE, Literal};
use r2abi::{Member, Record, RecordKind, Signature, StatedConvention, Type, TypeGraph, TypeId};
use r2engine::program::{OpenProgram, Symbol, SymbolKind};

/// `int next_val(struct node *cur) { return cur->next->val; }`.
const NEXT_VAL: &[u8] = &[
    0x48, 0x8b, 0x47, 0x08, // 1000 mov rax, [rdi + 8]
    0x8b, 0x00, // 1004 mov eax, [rax]
    0xc3, // 1006 ret
];

/// `int two(struct node *a, struct node *b) { return a->next->val + b->next->val; }`.
const TWO_NODES: &[u8] = &[
    0x48, 0x8b, 0x47, 0x08, // 1000 mov rax, [rdi + 8]
    0x48, 0x8b, 0x4e, 0x08, // 1004 mov rcx, [rsi + 8]
    0x8b, 0x00, // 1008 mov eax, [rax]
    0x03, 0x01, // 100a add eax, [rcx]
    0xc3, // 100c ret
];

/// `void use(struct holder *h) { h->ops->f(h->ops->o, h->ops->o); }`.
const LOADED_MEMBER_CALL: &[u8] = &[
    0x48, 0x83, 0xec, 0x08, // 1000 sub rsp, 8
    0x48, 0x8b, 0x07, // 1004 mov rax, [rdi]
    0x48, 0x8b, 0x48, 0x08, // 1007 mov rcx, [rax + 8]
    0x48, 0x8b, 0x38, // 100b mov rdi, [rax]
    0x48, 0x89, 0xfe, // 100e mov rsi, rdi
    0xff, 0xd1, // 1011 call rcx
    0x48, 0x83, 0xc4, 0x08, // 1013 add rsp, 8
    0xc3, // 1017 ret
];

/// `void use(void *p) { struct ops o; o.o = p; o.f(o.o, o.o); }`, `o` at the frame's bottom.
const FRAME_MEMBER_CALL: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0x48, 0x89, 0x3c, 0x24, // 1004 mov [rsp], rdi
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1008 mov rax, [rsp + 8]
    0x48, 0x8b, 0x3c, 0x24, // 100d mov rdi, [rsp]
    0x48, 0x89, 0xfe, // 1011 mov rsi, rdi
    0xff, 0xd0, // 1014 call rax
    0x48, 0x83, 0xc4, 0x18, // 1016 add rsp, 0x18
    0xc3, // 101a ret
];

/// `int last(struct node *p) { while (p->next) p = p->next; return p->val; }`: `p` merges the
/// parameter with a load.
const WALKED: &[u8] = &[
    0x48, 0x8b, 0x47, 0x08, // 1000 mov rax, [rdi + 8]
    0x48, 0x85, 0xc0, // 1004 test rax, rax
    0x74, 0x05, // 1007 je 0x100e
    0x48, 0x89, 0xc7, // 1009 mov rdi, rax
    0xeb, 0xf2, // 100c jmp 0x1000
    0x8b, 0x07, // 100e mov eax, [rdi]
    0xc3, // 1010 ret
];

/// `cur->next` then a 2-byte read of the 4-byte `val`: no member is that read.
const NARROW_VAL: &[u8] = &[
    0x48, 0x8b, 0x47, 0x08, // 1000 mov rax, [rdi + 8]
    0x0f, 0xb7, 0x00, // 1004 movzx eax, word [rax]
    0xc3, // 1007 ret
];

/// `h->ops->o` then a read 8 bytes into what `o` points at: `void *` names no struct.
const THROUGH_VOID: &[u8] = &[
    0x48, 0x8b, 0x07, // 1000 mov rax, [rdi]
    0x48, 0x8b, 0x00, // 1003 mov rax, [rax]
    0x8b, 0x40, 0x08, // 1006 mov eax, [rax + 8]
    0xc3, // 1009 ret
];

/// `int at(struct table *t, unsigned i) { return t->a[i & 3]; }`, `a` at offset 4.
const MASKED_INDEX: &[u8] = &[
    0x83, 0xe6, 0x03, // 1000 and esi, 3
    0x8b, 0x44, 0xb7, 0x04, // 1003 mov eax, [rdi + rsi*4 + 4]
    0xc3, // 1007 ret
];

/// `if (i <= 3) return t->a[i]; return 0;`: only the guard bounds `i`, read where the address is computed (D370).
const GUARDED_INDEX: &[u8] = &[
    0x89, 0xf6, // 1000 mov esi, esi
    0x31, 0xc0, // 1002 xor eax, eax
    0x83, 0xfe, 0x03, // 1004 cmp esi, 3
    0x77, 0x04, // 1007 ja 0x100d
    0x8b, 0x44, 0xb7, 0x04, // 1009 mov eax, [rdi + rsi*4 + 4]
    0xc3, // 100d ret
];

/// `return t->a[i];` with nothing bounding `i`.
const UNBOUNDED_INDEX: &[u8] = &[
    0x89, 0xf6, // 1000 mov esi, esi
    0x8b, 0x44, 0xb7, 0x04, // 1002 mov eax, [rdi + rsi*4 + 4]
    0xc3, // 1006 ret
];

/// `t->a[i & 3]` one element up: `a[1 + (i & 3)]` reaches past `a[3]`.
const PAST_THE_END: &[u8] = &[
    0x83, 0xe6, 0x03, // 1000 and esi, 3
    0x8b, 0x44, 0xb7, 0x08, // 1003 mov eax, [rdi + rsi*4 + 8]
    0xc3, // 1007 ret
];

/// `int third(unsigned i) { struct s3 arr[4]; return arr[i & 3].third; }`, `arr` at the frame's
/// bottom: the read reaches `arr` from a base displaced by `third`'s offset.
const FRAME_ARRAY_INDEX: &[u8] = &[
    0x48, 0x83, 0xec, 0x38, // 1000 sub rsp, 0x38
    0x83, 0xe7, 0x03, // 1004 and edi, 3
    0x48, 0x8d, 0x04, 0x7f, // 1007 lea rax, [rdi + rdi*2]
    0x8b, 0x44, 0x84, 0x08, // 100b mov eax, [rsp + rax*4 + 8]
    0x48, 0x83, 0xc4, 0x38, // 100f add rsp, 0x38
    0xc3, // 1013 ret
];

/// [`FRAME_ARRAY_INDEX`] without the mask: nothing bounds `i`.
const FRAME_ARRAY_UNBOUNDED: &[u8] = &[
    0x48, 0x83, 0xec, 0x38, // 1000 sub rsp, 0x38
    0x89, 0xff, // 1004 mov edi, edi
    0x48, 0x8d, 0x04, 0x7f, // 1006 lea rax, [rdi + rdi*2]
    0x8b, 0x44, 0x84, 0x08, // 100a mov eax, [rsp + rax*4 + 8]
    0x48, 0x83, 0xc4, 0x38, // 100e add rsp, 0x38
    0xc3, // 1012 ret
];

/// [`FRAME_ARRAY_INDEX`] at -O0: `arr` declared at rbp - 0x30, read through the frame pointer.
const FRAME_POINTER_ARRAY_INDEX: &[u8] = &[
    0x55, // 1000 push rbp
    0x48, 0x89, 0xe5, // 1001 mov rbp, rsp
    0x48, 0x83, 0xec, 0x30, // 1004 sub rsp, 0x30
    0x83, 0xe7, 0x03, // 1008 and edi, 3
    0x48, 0x8d, 0x04, 0x7f, // 100b lea rax, [rdi + rdi*2]
    0x8b, 0x44, 0x85, 0xd8, // 100f mov eax, [rbp + rax*4 - 0x28]
    0xc9, // 1013 leave
    0xc3, // 1014 ret
];

/// Where `GLOBAL_MEMBER_CALL`'s `g_ops` lies, after its code.
const G_OPS: u64 = BASE + 0x20;

/// `void use(void) { g_ops.f(g_ops.o, g_ops.o); }`, then `g_ops`'s 16 bytes.
const GLOBAL_MEMBER_CALL: &[u8] = &[
    0x48, 0x83, 0xec, 0x08, // 1000 sub rsp, 8
    0x48, 0x8b, 0x3c, 0x25, 0x20, 0x10, 0x00, 0x00, // 1004 mov rdi, [0x1020]
    0x48, 0x8b, 0x04, 0x25, 0x28, 0x10, 0x00, 0x00, // 100c mov rax, [0x1028]
    0x48, 0x89, 0xfe, // 1014 mov rsi, rdi
    0xff, 0xd0, // 1017 call rax
    0x48, 0x83, 0xc4, 0x08, // 1019 add rsp, 8
    0xc3, // 101d ret
    0x90, 0x90, // 101e
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 1020 g_ops
];

/// `void use(void) { g_ops.f(0, 0); }`: only `g_ops + 8` is referenced, then `g_ops`'s 16 bytes.
const GLOBAL_MEMBER_ONLY: &[u8] = &[
    0x48, 0x83, 0xec, 0x08, // 1000 sub rsp, 8
    0x31, 0xff, // 1004 xor edi, edi
    0x31, 0xf6, // 1006 xor esi, esi
    0x48, 0x8b, 0x04, 0x25, 0x28, 0x10, 0x00, 0x00, // 1008 mov rax, [0x1028]
    0xff, 0xd0, // 1010 call rax
    0x48, 0x83, 0xc4, 0x08, // 1012 add rsp, 8
    0xc3, // 1016 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1017
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 1020 g_ops
];

/// The declared types: `struct node`, `struct ops { void *o; void (*f)(void *, void *); }` and
/// `struct holder { struct ops *ops; }`.
struct Types {
    graph: TypeGraph,
    int: TypeId,
    node_pointer: TypeId,
    ops: TypeId,
    holder_pointer: TypeId,
}

fn types() -> Types {
    use r2abi::{Scalar, ScalarKind, Width};
    let mut graph = TypeGraph::new();
    let field = |name: &str, ty, at| Member {
        name: Some(name.to_owned()),
        ty,
        offset_bits: at,
        bit_size: None,
    };
    let int = graph.add(Type::Scalar(Scalar {
        kind: ScalarKind::Signed,
        width: Width::Bits(32),
        name: Some("int".to_owned()),
    }));
    let node = graph.reserve();
    let node_pointer = graph.add(Type::Pointer { target: node });
    graph.define(
        node,
        Type::Record(Record {
            kind: RecordKind::Struct,
            name: Some(r2abi::AggregateName::tag("node")),
            size_bytes: 16,
            members: vec![field("val", int, 0), field("next", node_pointer, 64)],
        }),
    );
    let void_pointer = graph.add(Type::Pointer {
        target: TypeId::VOID,
    });
    let code = graph.add(Type::Code(Signature {
        returns: TypeId::VOID,
        parameters: vec![void_pointer; 2],
        variadic: false,
        prototyped: true,
        convention: StatedConvention::Normal,
    }));
    let function_pointer = graph.add(Type::Pointer { target: code });
    let ops = graph.add(Type::Record(Record {
        kind: RecordKind::Struct,
        name: Some(r2abi::AggregateName::tag("ops")),
        size_bytes: 16,
        members: vec![
            field("o", void_pointer, 0),
            field("f", function_pointer, 64),
        ],
    }));
    let ops_pointer = graph.add(Type::Pointer { target: ops });
    let holder = graph.add(Type::Record(Record {
        kind: RecordKind::Struct,
        name: Some(r2abi::AggregateName::tag("holder")),
        size_bytes: 8,
        members: vec![field("ops", ops_pointer, 0)],
    }));
    let holder_pointer = graph.add(Type::Pointer { target: holder });
    Types {
        graph,
        int,
        node_pointer,
        ops,
        holder_pointer,
    }
}

/// A function at `BASE` declared to take one parameter of `parameter` and return `returns`.
fn declaring(
    name: &str,
    parameter: Option<(TypeId, &str)>,
    returns: TypeId,
) -> r2abi::Declarations {
    use r2abi::{Parameter, Prototype};
    let types = types();
    let prototype = Prototype {
        name: name.to_owned(),
        parameters: (parameter.into_iter())
            .map(|(ty, spelled)| Parameter::new(ty, spelled, Some("p")))
            .collect(),
        returns: if returns == TypeId::VOID {
            "void"
        } else {
            "int"
        }
        .into(),
        return_type: returns,
        ..Prototype::default()
    };
    let mut declarations = r2abi::Declarations::new(types.graph);
    declarations.declare_function(BASE, prototype);
    declarations
}

fn program(code: &'static [u8], declarations: r2abi::Declarations) -> OpenProgram<Literal> {
    let functions = [("f", BASE, code.len() as u64)];
    OpenProgram::of(Literal::of_code(code, &functions).with_declarations(declarations))
}

/// Each projected access's member path and root kind, in access order.
fn projected(open: &mut OpenProgram<Literal>) -> Vec<(String, &'static str)> {
    let prepared = open.prepared(BASE).expect("it prepares");
    let shared = prepared.artifact().shared_artifact();
    let facts = shared.aggregate_accesses();
    let revision = facts.source_revision_identity().expect("a typed interface");
    (facts.projections_for_revision(revision).into_iter())
        .flat_map(|projections| projections.values())
        .map(|projection| {
            let root = match projection.root {
                r2ssa::AggregateRoot::Parameter(_) => "parameter",
                r2ssa::AggregateRoot::FrameSlot(_) => "frame",
                r2ssa::AggregateRoot::DataObject { .. } => "data",
                r2ssa::AggregateRoot::Member(_) => "member",
            };
            (projection.member_name.to_string(), root)
        })
        .collect()
}

/// The one call's member row and whether its argument count is proven.
fn member_call(open: &mut OpenProgram<Literal>) -> (bool, usize, bool) {
    let prepared = open.prepared(BASE).expect("it prepares");
    let shared = prepared.artifact().shared_artifact();
    let (&site, _) = (shared.facts().call_sites.by_id.iter().next()).expect("one call");
    let boundary = &shared.facts().boundaries.calls[&site];
    let row = matches!(shared.member_calls().get(site), Some(Ok(_)));
    (row, boundary.arguments.len(), boundary.arguments_proven)
}

/// D345: the member a parameter's load reads is named from the projection by type id. D348: the
/// struct a projected pointer member points at roots the next load.
#[test]
fn a_loaded_pointer_member_roots_the_next_projection() {
    let types = types();
    let mut open = program(
        NEXT_VAL,
        declaring(
            "next_val",
            Some((types.node_pointer, "struct node *")),
            types.int,
        ),
    );
    assert_eq!(
        projected(&mut open),
        [
            ("next".to_string(), "parameter"),
            ("val".to_string(), "member")
        ]
    );
}

/// D359: the projected `next`, read through the declared `struct node *`, spells as that member.
#[test]
fn a_projected_member_read_spells_as_the_member() {
    let types = types();
    let declared = declaring(
        "next_val",
        Some((types.node_pointer, "struct node *")),
        types.int,
    );
    let mut open = program(NEXT_VAL, declared);
    let text = (open.rendered(BASE).expect("it renders").response.output).into_text();
    assert!(text.contains("->next"), "{text}");
}

/// D359: `val`, read through the loaded `next`, spells as a member of the `struct node` `next`
/// points at; a read no member covers and a load through `void *` keep the byte spelling.
#[test]
fn a_member_read_through_a_loaded_pointer_spells_as_the_member() {
    let types = types();
    let node = || declaring("f", Some((types.node_pointer, "struct node *")), types.int);
    let text = |code, declarations| {
        let mut open = program(code, declarations);
        (open.rendered(BASE).expect("it renders").response.output).into_text()
    };
    let next_val = text(NEXT_VAL, node());
    assert!(next_val.contains("(struct node*)"), "{next_val}");
    assert!(next_val.contains("->val"), "{next_val}");
    let narrow = text(NARROW_VAL, node());
    assert!(!narrow.contains("->val"), "{narrow}");
    let holder = declaring(
        "f",
        Some((types.holder_pointer, "struct holder *")),
        types.int,
    );
    let through_void = text(THROUGH_VOID, holder);
    assert_eq!(through_void.matches("->").count(), 2, "{through_void}");
}

/// D359: each declared `struct node *` parameter spells its own `next`, from one grouping pass.
#[test]
fn two_projected_parameters_each_spell_their_member() {
    use r2abi::{Parameter, Prototype};
    let types = types();
    let node = |name: &str| Parameter::new(types.node_pointer, "struct node *", Some(name));
    let prototype = Prototype {
        name: "two".to_owned(),
        parameters: vec![node("a"), node("b")],
        returns: "int".into(),
        return_type: types.int,
        ..Prototype::default()
    };
    let mut declarations = r2abi::Declarations::new(types.graph);
    declarations.declare_function(BASE, prototype);
    let mut open = program(TWO_NODES, declarations);
    let text = (open.rendered(BASE).expect("it renders").response.output).into_text();
    assert_eq!(text.matches("->next").count(), 2, "{text}");
}

/// D348 gate 7: `h->ops->f(...)` takes the member's two declared parameters.
#[test]
fn a_call_through_a_loaded_members_member_takes_its_type_as_contract() {
    let types = types();
    let declarations = declaring(
        "use",
        Some((types.holder_pointer, "struct holder *")),
        TypeId::VOID,
    );
    let mut open = program(LOADED_MEMBER_CALL, declarations);
    let roots = projected(&mut open);
    assert!(roots.contains(&("f".to_string(), "member")), "{roots:?}");
    assert_eq!(member_call(&mut open), (true, 2, true));
}

/// D348 gate 7: `g_ops.f(...)`, a member of a struct-typed global, takes its type as contract.
#[test]
fn a_call_through_a_global_structs_member_takes_its_type_as_contract() {
    let types = types();
    let mut declarations = declaring("use", None, TypeId::VOID);
    declarations.declare_object(
        G_OPS,
        r2abi::DataObject {
            name: "g_ops".to_owned(),
            ty: types.ops,
            size_bytes: Some(16),
        },
    );
    let functions = [("use", BASE, 0x1e)];
    let literal = Literal::of_code(GLOBAL_MEMBER_CALL, &functions)
        .writable_data_after(G_OPS)
        .declaring(Symbol {
            name: "g_ops".into(),
            vaddr: G_OPS,
            size: 16,
            kind: SymbolKind::Data,
            defined: true,
            ..Symbol::default()
        })
        .with_declarations(declarations);
    let mut open = OpenProgram::of(literal);
    let roots = projected(&mut open);
    assert!(roots.contains(&("f".to_string(), "data")), "{roots:?}");
    assert_eq!(member_call(&mut open), (true, 2, true));
    let text = (open.rendered(BASE).expect("it renders").response.output).into_text();
    assert!(!text.contains("r2dec gap"), "{text}");
}

/// `code` with `g_ops` declared a `struct ops` and named by a 16-byte data symbol.
fn global_ops(code: &'static [u8], length: u64) -> OpenProgram<Literal> {
    let types = types();
    let mut declarations = declaring("use", None, TypeId::VOID);
    declarations.declare_object(
        G_OPS,
        r2abi::DataObject {
            name: "g_ops".to_owned(),
            ty: types.ops,
            size_bytes: Some(16),
        },
    );
    let literal = Literal::of_code(code, &[("use", BASE, length)])
        .writable_data_after(G_OPS)
        .declaring(Symbol {
            name: "g_ops".into(),
            vaddr: G_OPS,
            size: 16,
            kind: SymbolKind::Data,
            defined: true,
            ..Symbol::default()
        })
        .with_declarations(declarations);
    OpenProgram::of(literal)
}

/// D361: `call [g_ops + 8]` with `g_ops` itself never referenced still roots `g_ops`.
#[test]
fn a_member_read_alone_roots_its_declared_object() {
    let mut open = global_ops(GLOBAL_MEMBER_ONLY, 0x17);
    let roots = projected(&mut open);
    assert_eq!(roots, [("f".to_string(), "data")]);
}

/// D348 gate 7: `o.f(...)`, a member of a struct the frame declares by value.
#[test]
fn a_call_through_a_frame_structs_member_takes_its_type_as_contract() {
    use r2abi::{FrameBase, Local, Parameter, Prototype};
    let types = types();
    let void_pointer = (types.graph.iter())
        .find_map(|(id, ty)| {
            matches!(ty, Type::Pointer { target } if *target == TypeId::VOID).then_some(id)
        })
        .expect("void *");
    let prototype = Prototype {
        name: "use".to_owned(),
        parameters: vec![Parameter::new(void_pointer, "void *", Some("p"))],
        returns: "void".into(),
        return_type: TypeId::VOID,
        frame_base: Some(FrameBase::CallFrameCfa),
        locals: vec![Local {
            name: "o".to_owned(),
            spelling: None,
            frame_offset: -0x20,
            size_bytes: Some(16),
            ty: types.ops,
            scopes: Vec::new(),
        }],
        ..Prototype::default()
    };
    let mut declarations = r2abi::Declarations::new(types.graph);
    declarations.declare_function(BASE, prototype);
    let mut open = program(FRAME_MEMBER_CALL, declarations);
    let roots = projected(&mut open);
    assert!(roots.contains(&("f".to_string(), "frame")), "{roots:?}");
    // `o.f` is never written, so the read has no C spelling and the call stays a gap; the contract is the gate.
    assert_eq!(member_call(&mut open), (true, 2, true));
}

/// A local whose type the graph names and cannot size (`_Float64x x;`) keeps its extent and states
/// no type, and the local beside it keeps the type it states.
#[test]
fn a_local_of_an_unsized_type_states_its_extent_alone() {
    use r2abi::{FrameBase, Keyword, Local, Prototype};
    let types = types();
    let mut graph = types.graph;
    let unsized_name = graph.add(Type::Opaque {
        keyword: Keyword::Typedef,
        tag: "_Float64x".to_owned(),
    });
    let local = |name: &str, frame_offset, ty| Local {
        name: name.to_owned(),
        spelling: None,
        frame_offset,
        size_bytes: Some(16),
        ty,
        scopes: Vec::new(),
    };
    let prototype = Prototype {
        name: "use".to_owned(),
        returns: "void".into(),
        return_type: TypeId::VOID,
        frame_base: Some(FrameBase::CallFrameCfa),
        locals: vec![
            local("x", -0x30, unsized_name),
            local("o", -0x20, types.ops),
        ],
        ..Prototype::default()
    };
    let mut declarations = r2abi::Declarations::new(graph);
    declarations.declare_function(BASE, prototype);
    let mut open = program(FRAME_MEMBER_CALL, declarations);
    let prepared = open.prepared(BASE).expect("it prepares");
    let shared = prepared.artifact().shared_artifact();
    let interface = (shared.machine_context().function_interface()).expect("an interface");
    let slots = (interface.stack_slots().iter())
        .map(|slot| {
            (
                slot.offset(),
                slot.size_bytes(),
                slot.logical_type().is_some(),
            )
        })
        .collect::<Vec<_>>();
    // From the entry stack pointer, eight bytes under the canonical frame address.
    assert_eq!(slots, [(-0x28, 16, false), (-0x18, 16, true)]);
}

/// Frames whose `int a[4]` leaves through the first argument: the same body in both architectures,
/// with `x64` and `a64` between the array's store and the epilogue.
fn stored_array_frames(x64: &[u8], a64: &[u32]) -> [Literal; 2] {
    // sub rsp, 0x48; lea rax, [rsp + 0x10]; mov [rdi], rax; ..; add rsp, 0x48; ret
    let (enter, leave) = (
        [
            0x48, 0x83, 0xec, 0x48, 0x48, 0x8d, 0x44, 0x24, 0x10, 0x48, 0x89, 0x07,
        ],
        [0x48, 0x83, 0xc4, 0x48, 0xc3],
    );
    let x64 = [&enter[..], x64, &leave[..]].concat();
    // sub sp, sp, #0x50; add x8, sp, #0x10; str x8, [x0]; ..; add sp, sp, #0x50; ret
    let (enter, leave) = (
        [0xd101_43ff_u32, 0x9100_43e8, 0xf900_0008],
        [0x9101_43ff_u32, 0xd65f_03c0],
    );
    let a64 = ([&enter[..], a64, &leave[..]].concat().iter())
        .flat_map(|word| word.to_le_bytes())
        .collect::<Vec<_>>();
    [(x64, false), (a64, true)].map(|(code, aarch64)| beside_an_array(code, aarch64, 4, 2))
}

/// `f` over `code`, with `int a[count]` 0x40 below the entry stack pointer and `arity` of the
/// parameters `held`, `other`, `value`, `flag`. What follows its first return is a second function.
fn beside_an_array(code: Vec<u8>, aarch64: bool, count: u32, arity: usize) -> Literal {
    use r2abi::{FrameBase, Local, Parameter, Prototype};
    let mut types = types();
    let array = types.graph.add(Type::Array {
        element: types.int,
        count: Some(count.into()),
    });
    let pointer = types.graph.add(Type::Pointer { target: types.int });
    let held = types.graph.add(Type::Pointer { target: pointer });
    let parameters = [
        Parameter::new(held, "int **", Some("held")),
        Parameter::new(pointer, "int *", Some("other")),
        Parameter::new(pointer, "int *", Some("value")),
        Parameter::new(types.int, "int", Some("flag")),
    ];
    let mut declarations = r2abi::Declarations::new(types.graph);
    declarations.declare_function(
        BASE,
        Prototype {
            name: "f".to_owned(),
            parameters: parameters.into_iter().take(arity).collect(),
            returns: "void".into(),
            return_type: TypeId::VOID,
            frame_base: Some(FrameBase::CallFrameCfa),
            locals: vec![Local {
                name: "a".to_owned(),
                spelling: None,
                frame_offset: -0x40,
                size_bytes: Some(4 * count),
                ty: array,
                scopes: Vec::new(),
            }],
            ..Prototype::default()
        },
    );
    let length = code.len() as u64;
    let returns = 0xd65f_03c0_u32.to_le_bytes();
    let own = (code.chunks(4).position(|word| aarch64 && word == returns))
        .map_or(length, |at| 4 * (at as u64 + 1));
    let mut functions = vec![("f", BASE, own)];
    if own < length {
        functions.push(("g", BASE + own, length - own));
    }
    let literal = Literal::of_code(code.leak(), &functions).with_declarations(declarations);
    if aarch64 {
        literal.in_aarch64()
    } else {
        literal
    }
}

/// Whether the frame allocation of the one function of `program` is frame setup.
fn allocation_is_setup(program: Literal) -> bool {
    let mut open = OpenProgram::of(program);
    let prepared = open.prepared(BASE).expect("it prepares");
    let artifact = prepared.artifact().shared_artifact();
    let allocation = (artifact.graph().insts.iter())
        .find(|inst| {
            matches!(
                inst.payload,
                r2ssa::InstPayload::Op(r2ssa::SSAOp::IntSub { .. })
            )
        })
        .expect("the frame allocation");
    let geometry = &artifact.certificates().stack_geometry;
    geometry.frame_setup.contains(allocation.id)
}

/// The stack pointer a declared array's address is counted from is frame setup, and the text names
/// the array without it (D996).
#[test]
fn a_declared_arrays_address_leaves_the_allocation_frame_setup() {
    for program in stored_array_frames(&[], &[]) {
        let rendering = OpenProgram::of(program).rendered(BASE).expect("it answers");
        let text = rendering.response.output.into_text();
        assert!(!text.contains("r2sleigh refused"), "{text}");
        assert!(!text.contains("r2sleigh_residual"), "{text}");
    }
    assert_eq!(
        stored_array_frames(&[], &[]).map(allocation_is_setup),
        [true; 2]
    );
}

/// Beside the array, a stack pointer compared, indexed or taken to the caller's side is a value
/// the program reads (D996).
#[test]
fn a_stack_pointer_the_program_reads_is_no_frame_setup() {
    let cases: [(&str, &[u8], &[u32]); 4] = [
        // cmp rsp, rsi; sete [rdi + 8] | cmp sp, x1; cset w9, eq; strb w9, [x0, #8]
        (
            "compared",
            &[0x48, 0x39, 0xf4, 0x0f, 0x94, 0x47, 0x08],
            &[0xeb21_63ff, 0x1a9f_17e9, 0x3900_2009],
        ),
        // lea rax, [rsp + rsi]; mov [rdi + 8], rax | add x9, sp, x1; str x9, [x0, #8]
        (
            "indexed",
            &[0x48, 0x8d, 0x04, 0x34, 0x48, 0x89, 0x47, 0x08],
            &[0x8b21_63e9, 0xf900_0409],
        ),
        // mov [rsp + rsi], sil | strb w1, [sp, x1]
        (
            "accessed under an index",
            &[0x40, 0x88, 0x34, 0x34],
            &[0x3821_6be1],
        ),
        // lea rax, [rsp + 0x58]; mov [rdi + 8], rax | add x9, sp, #0x60; str x9, [x0, #8]
        (
            "above the entry stack pointer",
            &[0x48, 0x8d, 0x44, 0x24, 0x58, 0x48, 0x89, 0x47, 0x08],
            &[0x9101_83e9, 0xf900_0409],
        ),
    ];
    for (name, x64, a64) in cases {
        let setup = stored_array_frames(x64, a64).map(allocation_is_setup);
        assert_eq!(setup, [false; 2], "{name}");
    }
}

/// Whether `f`, AArch64 `words` beside `int a[8]`, is refused over its frame allocation.
fn refused_beside_an_array(words: &[u32]) -> bool {
    let code = (words.iter()).flat_map(|word| word.to_le_bytes()).collect();
    let program = beside_an_array(code, true, 8, 4);
    let rendering = OpenProgram::of(program).rendered(BASE).expect("it answers");
    let text = rendering.response.output.into_text();
    let refused = text.contains("r2sleigh refused");
    assert!(!refused || text.contains("live-value-producer"), "{text}");
    refused
}

/// `long a[4], *p = a + 2; if (c & 1) p = (long *)alloca(16) + 1;` by Clang -O1: the epilogue sets
/// the stack pointer from `x29`, so nothing reads the merge of its two places (D996).
#[test]
fn an_alloca_on_one_path_whose_merge_nothing_reads_stays_refused() {
    let body = |set_stack_pointer| {
        refused_beside_an_array(&[
            0xa9be_7bfd,       // stp x29, x30, [sp, #-0x20]!
            0xf900_0bf3,       // str x19, [sp, #0x10]
            0x9100_03fd,       // mov x29, sp
            0xd100_83ff,       // sub sp, sp, #0x20
            0x5280_0068,       // mov w8, #3
            0x5280_0089,       // mov w9, #4
            0xa93e_0ba1,       // stp x1, x2, [x29, #-0x20]
            0xa93f_27a8,       // stp x8, x9, [x29, #-0x10]
            0x3700_0083,       // tbnz w3, #0, the alloca
            0xd100_83a8,       // sub x8, x29, #0x20
            0x9100_4113,       // add x19, x8, #0x10
            0x1400_0005,       // b the merge
            0x9100_03e8,       // mov x8, sp
            0xd100_4109,       // sub x9, x8, #0x10
            set_stack_pointer, // mov sp, x9
            0xd100_2113,       // sub x19, x8, #8
            0xd100_83a0,       // sub x0, x29, #0x20
            0xf900_0262,       // str x2, [x19]
            0x9400_000d,       // bl g
            0xf940_0268,       // ldr x8, [x19]
            0xf85e_03aa,       // ldur x10, [x29, #-0x20]
            0x9100_0d08,       // add x8, x8, #3
            0xf900_0268,       // str x8, [x19]
            0xf85f_03a9,       // ldur x9, [x29, #-0x10]
            0x8b09_0529,       // add x9, x9, x9, lsl #1
            0x8b0a_0129,       // add x9, x9, x10
            0x8b08_0120,       // add x0, x9, x8
            0x9100_03bf,       // mov sp, x29
            0xf940_0bf3,       // ldr x19, [sp, #0x10]
            0xa8c2_7bfd,       // ldp x29, x30, [sp], #0x20
            0xd65f_03c0,       // ret
            0xd65f_03c0,       // g: ret
        ])
    };
    assert!(body(0x9100_013f), "mov sp, x9");
    assert!(!body(0xd503_201f), "nop: one place on both paths");
}

/// Each round of the loop sets the stack pointer anew from `x29`, so nothing reads the merge at its
/// head; only the back edge brings the second place (D996).
#[test]
fn a_loop_that_leaves_the_stack_pointer_elsewhere_stays_refused() {
    let body = |last_set| {
        refused_beside_an_array(&[
            0xa9be_7bfd, // stp x29, x30, [sp, #-0x20]!
            0x9100_03fd, // mov x29, sp
            0xd100_83ff, // sub sp, sp, #0x20
            0xa93e_0ba1, // stp x1, x2, [x29, #-0x20]
            0xa93f_0ba1, // stp x1, x2, [x29, #-0x10]
            0xd100_83bf, // the head: sub sp, x29, #0x20
            0xd100_83a8, // sub x8, x29, #0x20
            0xf900_0008, // str x8, [x0]
            0xd100_0463, // sub x3, x3, #1
            last_set,    // sub sp, x29, #0x30
            0xb5ff_ff63, // cbnz x3, the head
            0x9100_03bf, // mov sp, x29
            0xa8c2_7bfd, // ldp x29, x30, [sp], #0x20
            0xd65f_03c0, // ret
        ])
    };
    assert!(body(0xd100_c3bf), "sub sp, x29, #0x30");
    assert!(!body(0xd100_83bf), "sub sp, x29, #0x20: one place");
}

/// `at(struct table *t, unsigned i)`, `struct table { int n; int a[4]; }`.
fn table_index(code: &'static [u8]) -> OpenProgram<Literal> {
    use r2abi::{Parameter, Prototype, Scalar, ScalarKind, Width};
    let types = types();
    let mut graph = types.graph;
    let unsigned = graph.add(Type::Scalar(Scalar {
        kind: ScalarKind::Unsigned,
        width: Width::Bits(32),
        name: Some("unsigned int".to_owned()),
    }));
    let four = graph.add(Type::Array {
        element: types.int,
        count: Some(4),
    });
    let field = |name: &str, ty, at| Member {
        name: Some(name.to_owned()),
        ty,
        offset_bits: at,
        bit_size: None,
    };
    let table = graph.add(Type::Record(Record {
        kind: RecordKind::Struct,
        name: Some(r2abi::AggregateName::tag("table")),
        size_bytes: 20,
        members: vec![field("n", types.int, 0), field("a", four, 32)],
    }));
    let table_pointer = graph.add(Type::Pointer { target: table });
    let prototype = Prototype {
        name: "at".to_owned(),
        parameters: vec![
            Parameter::new(table_pointer, "struct table *", Some("t")),
            Parameter::new(unsigned, "unsigned int", Some("i")),
        ],
        returns: "int".into(),
        return_type: types.int,
        ..Prototype::default()
    };
    let mut declarations = r2abi::Declarations::new(graph);
    declarations.declare_function(BASE, prototype);
    program(code, declarations)
}

/// D360: an index a range keeps below the member array's count projects as that array's element,
/// as does one a dominating guard bounds (D370); an unbounded one, or past the last element, does not.
#[test]
fn a_bounded_index_into_an_array_member_projects_its_element() {
    let roots = |code| projected(&mut table_index(code));
    assert_eq!(roots(MASKED_INDEX), [("a[]".to_string(), "parameter")]);
    assert_eq!(roots(GUARDED_INDEX), [("a[]".to_string(), "parameter")]);
    assert_eq!(roots(UNBOUNDED_INDEX), []);
    assert_eq!(roots(PAST_THE_END), []);
}

/// `third(unsigned i)` declaring `struct s3 { int a, b, third; } arr[4]` at `frame`'s offset.
fn frame_array(code: &'static [u8], frame: (r2abi::FrameBase, i64)) -> OpenProgram<Literal> {
    use r2abi::{Local, Parameter, Prototype, Scalar, ScalarKind, Width};
    let types = types();
    let mut graph = types.graph;
    let unsigned = graph.add(Type::Scalar(Scalar {
        kind: ScalarKind::Unsigned,
        width: Width::Bits(32),
        name: Some("unsigned int".to_owned()),
    }));
    let field = |name: &str, at| Member {
        name: Some(name.to_owned()),
        ty: types.int,
        offset_bits: at,
        bit_size: None,
    };
    let s3 = graph.add(Type::Record(Record {
        kind: RecordKind::Struct,
        name: Some(r2abi::AggregateName::tag("s3")),
        size_bytes: 12,
        members: vec![field("a", 0), field("b", 32), field("third", 64)],
    }));
    let four = graph.add(Type::Array {
        element: s3,
        count: Some(4),
    });
    let prototype = Prototype {
        name: "third".to_owned(),
        parameters: vec![Parameter::new(unsigned, "unsigned int", Some("i"))],
        returns: "int".into(),
        return_type: types.int,
        frame_base: Some(frame.0),
        locals: vec![Local {
            name: "arr".to_owned(),
            spelling: None,
            frame_offset: frame.1,
            size_bytes: Some(48),
            ty: four,
            scopes: Vec::new(),
        }],
        ..Prototype::default()
    };
    let mut declarations = r2abi::Declarations::new(graph);
    declarations.declare_function(BASE, prototype);
    program(code, declarations)
}

/// D362: `arr[i & 3].third` in a declared frame array projects `third` through a bounded index,
/// measured from the CFA or the frame pointer; an unbounded index projects nothing.
#[test]
fn a_bounded_index_into_a_frame_struct_array_projects_its_member() {
    use r2abi::FrameBase;
    let cfa = (FrameBase::CallFrameCfa, -0x40);
    let member = [("[].third".to_string(), "frame")];
    assert_eq!(projected(&mut frame_array(FRAME_ARRAY_INDEX, cfa)), member);
    assert_eq!(projected(&mut frame_array(FRAME_ARRAY_UNBOUNDED, cfa)), []);
    // DWARF register 6 is rbp: the prologue proves its distance, so the slot is restated from rsp.
    let rbp = (FrameBase::Register(6), -0x30);
    let open = &mut frame_array(FRAME_POINTER_ARRAY_INDEX, rbp);
    assert_eq!(projected(open), member);
}

/// D348 default-deny: a merged base, a read no member covers, and a load through `void *` root
/// nothing.
#[test]
fn a_root_no_projection_proves_projects_nothing() {
    let types = types();
    let node = || declaring("f", Some((types.node_pointer, "struct node *")), types.int);
    let holder = declaring(
        "f",
        Some((types.holder_pointer, "struct holder *")),
        types.int,
    );
    let roots = |code, declarations| projected(&mut program(code, declarations));
    let walked = roots(WALKED, node());
    assert!(
        walked.iter().all(|(_, root)| *root == "parameter"),
        "{walked:?}"
    );
    assert!(!walked.iter().any(|(name, _)| name == "val"), "{walked:?}");
    assert_eq!(
        roots(NARROW_VAL, node()),
        [("next".to_string(), "parameter")]
    );
    assert_eq!(
        roots(THROUGH_VOID, holder),
        [
            ("ops".to_string(), "parameter"),
            ("o".to_string(), "member")
        ]
    );
}

/// The stripped copy of a member call keeps its gap: no graph roots anything.
#[test]
fn a_stripped_member_call_stays_residual() {
    let functions = [("use", BASE, LOADED_MEMBER_CALL.len() as u64)];
    let mut open = OpenProgram::of(Literal::of_code(LOADED_MEMBER_CALL, &functions));
    assert!(!member_call(&mut open).0);
}

/// D272: `pddj` states a member call's declared arity, so the certifier grades it; the
/// stripped copy states none.
#[test]
fn pddj_states_a_member_calls_declared_arity() {
    let types = types();
    let declarations = declaring(
        "use",
        Some((types.holder_pointer, "struct holder *")),
        TypeId::VOID,
    );
    let declared = |mut open: OpenProgram<Literal>| {
        let rendering = open.rendered(BASE).expect("it renders");
        let answer = rendering.answer("use", BASE);
        (answer.calls.iter())
            .map(|call| (call.kind, call.arguments, call.declared))
            .collect::<Vec<_>>()
    };
    let typed = declared(program(LOADED_MEMBER_CALL, declarations));
    assert_eq!(typed, [("pointer", 2, Some(2))]);
    let functions = [("use", BASE, LOADED_MEMBER_CALL.len() as u64)];
    let stripped = declared(OpenProgram::of(Literal::of_code(
        LOADED_MEMBER_CALL,
        &functions,
    )));
    assert!(
        stripped.iter().all(|(_, _, declared)| declared.is_none()),
        "{stripped:?}"
    );
}

/// `q = p->next; r = q + 8; p->val = r; p->next = q; return r->next`-shaped: the address `r` is held
/// in a variable, so the second `next`'s cell address is that variable, not `q` plus a literal.
const NEXT_THROUGH_HELD_ADDRESS: &[u8] = &[
    0x48, 0x8b, 0x47, 0x08, // 1000 mov rax, [rdi + 8]
    0x48, 0x8d, 0x48, 0x08, // 1004 lea rcx, [rax + 8]
    0x48, 0x89, 0x0f, // 1008 mov [rdi], rcx
    0x48, 0x89, 0x47, 0x08, // 100b mov [rdi + 8], rax
    0x48, 0x8b, 0x01, // 100f mov rax, [rcx]
    0xc3, // 1012 ret
];

/// D394: the last `next` is a member of the struct the first `next` points at, rooted at the load
/// the projection states, though its cell's address is a held variable and no `Add` of a literal.
#[test]
fn a_member_through_a_loaded_pointer_reads_its_root_from_the_projection() {
    let types = types();
    let declared = declaring(
        "f",
        Some((types.node_pointer, "struct node *")),
        types.node_pointer,
    );
    let mut open = program(NEXT_THROUGH_HELD_ADDRESS, declared);
    let text = (open.rendered(BASE).expect("it renders").response.output).into_text();
    assert_eq!(text.matches("->next").count(), 1, "{text}");
}

/// i386 `int next_val(struct node *cur) { return cur->next->val; }`, `next` at offset 4.
const NEXT_VAL_I386: &[u8] = &[
    0x8b, 0x44, 0x24, 0x04, // 1000 mov eax, [esp + 4]
    0x8b, 0x40, 0x04, // 1004 mov eax, [eax + 4]
    0x8b, 0x00, // 1007 mov eax, [eax]
    0xc3, // 1009 ret
];

/// D387: an i386 `struct node { int val; struct node *next; }` holds a 4-byte pointer, so C's
/// natural layout at 32 bits reproduces the interface's layout; read at 64 bits it refuses.
#[test]
fn a_32_bit_struct_holding_a_pointer_is_laid_out_at_its_width() {
    use r2abi::{Parameter, Prototype, Scalar, ScalarKind, Width};
    let mut graph = TypeGraph::new();
    let int = graph.add(Type::Scalar(Scalar {
        kind: ScalarKind::Signed,
        width: Width::Bits(32),
        name: Some("int".to_owned()),
    }));
    let node = graph.reserve();
    let node_pointer = graph.add(Type::Pointer { target: node });
    let field = |name: &str, ty, at| Member {
        name: Some(name.to_owned()),
        ty,
        offset_bits: at,
        bit_size: None,
    };
    graph.define(
        node,
        Type::Record(Record {
            kind: RecordKind::Struct,
            name: Some(r2abi::AggregateName::tag("node")),
            size_bytes: 8,
            members: vec![field("val", int, 0), field("next", node_pointer, 32)],
        }),
    );
    let prototype = Prototype {
        name: "next_val".to_owned(),
        parameters: vec![Parameter::new(node_pointer, "struct node *", Some("cur"))],
        returns: "int".into(),
        return_type: int,
        ..Prototype::default()
    };
    let mut declarations = r2abi::Declarations::new(graph);
    declarations.declare_function(BASE, prototype);
    let functions = [("f", BASE, NEXT_VAL_I386.len() as u64)];
    let literal = Literal::of_code(NEXT_VAL_I386, &functions).in_i386();
    let mut open = OpenProgram::of(literal.with_declarations(declarations));
    let prepared = open.prepared(BASE).expect("it prepares");
    let shared = prepared.artifact().shared_artifact();
    let interface = (shared.machine_context().function_interface()).expect("a declared interface");
    let graph = interface.type_graph().expect("a type graph");
    assert!(
        r2types::AggregateDefinitions::of(graph, 32)
            .get(&r2source::AggregateName::tag("node"))
            .is_some()
    );
    assert!(
        r2types::AggregateDefinitions::of(graph, 64)
            .get(&r2source::AggregateName::tag("node"))
            .is_none()
    );
}
