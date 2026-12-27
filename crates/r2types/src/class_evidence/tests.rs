//! The class lattice, what each slot type states, and each refusal's cause.

use super::*;
use crate::PointerRefusal as Why;
use crate::function_facts::SolvedFunction;
use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};
use r2ssa::SsaArtifact;

const ALL: [Evidence; 14] = [
    Evidence::SIGNED,
    Evidence::UNSIGNED,
    Evidence::INTEGER,
    Evidence::POINTER,
    Evidence::FLOAT,
    Evidence::RECORD,
    Evidence::DECLARED_SCALAR,
    Evidence::DOUBT,
    Evidence::POINTEE_STATED,
    Evidence::POINTEE_CONFLICT,
    Evidence::SLOT_SIGNED,
    Evidence::SLOT_UNSIGNED,
    Evidence::WEAK_SIGNED,
    Evidence::WEAK_UNSIGNED,
];

const WORD: Carrier = Carrier {
    bits: 64,
    pointer_wide: true,
    float_register: false,
    open_widths: false,
};

fn met(kinds: &[Evidence]) -> Evidence {
    kinds.iter().copied().fold(Evidence::NONE, Evidence::join)
}

/// The join is a semilattice over every set, and more evidence takes no class back to unstated or
/// to another: it stays or becomes a conflict.
#[test]
fn evidence_joins_in_any_order_and_a_class_only_becomes_a_conflict() {
    let sets = (0..1 << ALL.len()).map(Evidence).collect::<Vec<_>>();
    for a in sets.iter().copied() {
        assert_eq!(a.join(a), a);
        assert_eq!(a.join(Evidence::NONE), a);
        for b in ALL {
            let more = a.join(b);
            assert_eq!(more, b.join(a));
            assert!(more.has(a) && more.has(b));
            let (held, now) = (a.class(), more.class());
            assert!(
                held == ParameterClass::Unstated || now == held || now == ParameterClass::Conflict,
                "{held:?} became {now:?}"
            );
        }
    }
}

#[test]
fn only_one_class_stated_is_a_class() {
    use Evidence as E;
    for (kinds, class) in [
        (&[][..], ParameterClass::Unstated),
        (
            &[E::SIGNED, E::DOUBT, E::DECLARED_SCALAR],
            ParameterClass::Unstated,
        ),
        (&[E::INTEGER, E::SIGNED], ParameterClass::Integer),
        (&[E::POINTER, E::POINTEE_CONFLICT], ParameterClass::Pointer),
        (&[E::FLOAT], ParameterClass::Float),
        (&[E::RECORD], ParameterClass::Conflict),
        (&[E::POINTER, E::INTEGER], ParameterClass::Conflict),
        (&[E::FLOAT, E::INTEGER], ParameterClass::Conflict),
        (&[E::FLOAT, E::POINTER], ParameterClass::Conflict),
    ] {
        assert_eq!(met(kinds).class(), class, "{kinds:?}");
    }
}

#[test]
fn a_slot_states_its_type_s_class() {
    use Evidence as E;
    let to = |ty| CTypeLike::Pointer(Box::new(ty));
    let code = CTypeLike::Function {
        ret: Box::new(CTypeLike::Void),
        params: Box::new([CTypeLike::uint(64)]),
    };
    let stated = E::POINTER.join(E::POINTEE_STATED);
    let named = |ty| CTypeLike::Typedef {
        name: "named".into(),
        ty: Box::new(ty),
        prelude: None,
    };
    let signs = E::SLOT_SIGNED.join(E::SLOT_UNSIGNED);
    for (ty, kinds, scalar) in [
        (to(CTypeLike::Void), E::POINTER, false),
        (to(CTypeLike::Unknown), E::POINTER, false),
        (to(CTypeLike::uint(8)), stated, false),
        (named(to(CTypeLike::uint(8))), stated, false),
        (code, stated, false),
        (
            CTypeLike::UnprototypedFunction(Box::new(CTypeLike::Void)),
            stated,
            false,
        ),
        (CTypeLike::uint(64), E::INTEGER.join(E::SLOT_UNSIGNED), true),
        (
            CTypeLike::typedef("int64_t"),
            E::INTEGER.join(E::SLOT_SIGNED),
            true,
        ),
        (CTypeLike::Bool, E::INTEGER, true),
        (CTypeLike::Enum("e".into()), E::INTEGER, true),
        (
            CTypeLike::typedef("size_t"),
            E::INTEGER.join(E::SLOT_UNSIGNED),
            true,
        ),
        (CTypeLike::Float(64), E::FLOAT, true),
        (CTypeLike::Struct("s".into()), E::RECORD, false),
        (CTypeLike::Union("u".into()), E::RECORD, false),
        (CTypeLike::typedef("opaque"), E::NONE, false),
        (CTypeLike::Unknown, E::NONE, false),
        (crate::unstated_word(64), E::NONE, false),
        (crate::unproven_parameter(64), E::DOUBT, false),
        (crate::unproven_result(64), E::DOUBT, false),
    ] {
        // A callee's body reads its own copy as it likes, so only a declared sign is the argument's.
        assert_eq!(
            Evidence::of_slot(&ty, false),
            kinds.without(signs),
            "{ty:?}"
        );
        let declared = match scalar {
            true => kinds.join(E::DECLARED_SCALAR),
            false => kinds,
        };
        assert_eq!(Evidence::of_slot(&ty, true), declared, "{ty:?}");
    }
}

/// A slot of no stated type adds no class and no sign to any evidence, and names a cause only where
/// nothing else is known: taking a slot's type away proves nothing more (D835).
#[test]
fn a_slot_of_no_stated_type_only_doubts() {
    let hole = |float| CTypeLike::Typedef {
        name: "r2sleigh_unread".into(),
        ty: Box::new(if float {
            CTypeLike::Float(64)
        } else {
            CTypeLike::uint(64)
        }),
        prelude: Some(crate::PreludeTypedef::UnreadSlot),
    };
    let silent = [
        hole(false),
        hole(true),
        crate::unstated_word(64),
        CTypeLike::Unknown,
        CTypeLike::Void,
    ];
    let doubted = [crate::unproven_parameter(64), crate::unproven_result(64)];
    for declared in [true, false] {
        for ty in &silent {
            assert_eq!(Evidence::of_slot(ty, declared), Evidence::NONE, "{ty:?}");
        }
        for ty in &doubted {
            assert_eq!(Evidence::of_slot(ty, declared), Evidence::DOUBT, "{ty:?}");
        }
    }
    let narrow = Carrier {
        bits: 32,
        pointer_wide: false,
        ..WORD
    };
    let float = Carrier {
        float_register: true,
        ..WORD
    };
    let open = Carrier {
        open_widths: true,
        ..WORD
    };
    for known in (0..1 << ALL.len()).map(Evidence) {
        let beside = known.join(Evidence::DOUBT);
        assert_eq!(
            (beside.class(), beside.sign()),
            (known.class(), known.sign())
        );
        for carrier in [WORD, narrow, float, open] {
            let (alone, doubted) = (known.refusal(carrier), beside.refusal(carrier));
            let named = (alone, doubted) == (Some(Why::NoClassEvidence), Some(Why::HandedUnproven));
            assert!(
                alone == doubted || named,
                "{known:?}: {alone:?} {doubted:?}"
            );
        }
    }
}

/// Each cause, in the order the row takes them; a proven integer alone has none.
#[test]
fn a_refusal_names_the_first_thing_missing() {
    use Evidence as E;
    let narrow = Carrier {
        bits: 32,
        pointer_wide: false,
        ..WORD
    };
    let open = Carrier {
        open_widths: true,
        ..WORD
    };
    let float = Carrier {
        float_register: true,
        ..WORD
    };
    let lane = Carrier {
        bits: 32,
        pointer_wide: false,
        ..float
    };
    let vector = Carrier {
        bits: 128,
        pointer_wide: false,
        ..float
    };
    for (kinds, carrier, cause) in [
        (&[E::INTEGER][..], WORD, None),
        (&[E::INTEGER, E::DOUBT], WORD, None),
        (&[E::INTEGER, E::POINTEE_CONFLICT], open, None),
        (&[E::POINTER], narrow, Some(Why::NotPointerWide)),
        (&[E::POINTER, E::INTEGER], narrow, Some(Why::NotPointerWide)),
        (&[E::POINTER, E::INTEGER], WORD, Some(Why::ClassConflict)),
        (&[E::POINTER, E::INTEGER], open, Some(Why::ClassConflict)),
        (&[E::RECORD], WORD, Some(Why::ClassConflict)),
        (&[E::FLOAT], WORD, Some(Why::ClassConflict)),
        (
            &[E::FLOAT, E::DECLARED_SCALAR],
            WORD,
            Some(Why::IntegerBound),
        ),
        (
            &[E::POINTER, E::INTEGER, E::DECLARED_SCALAR],
            WORD,
            Some(Why::IntegerBound),
        ),
        (
            &[E::POINTER, E::POINTEE_CONFLICT],
            open,
            Some(Why::PointeeWidths),
        ),
        (
            &[E::POINTER, E::POINTEE_STATED, E::POINTEE_CONFLICT],
            WORD,
            Some(Why::PointeeConflict),
        ),
        (
            &[E::POINTER, E::POINTEE_STATED],
            WORD,
            Some(Why::PointerUncertified),
        ),
        (&[E::POINTER], WORD, Some(Why::PointeeUnstated)),
        (&[E::DOUBT], WORD, Some(Why::HandedUnproven)),
        (&[], WORD, Some(Why::NoClassEvidence)),
        // A float register at a float's width carries a float: only another class contradicts it.
        (&[], float, None),
        (&[E::FLOAT, E::DECLARED_SCALAR], float, None),
        (&[E::FLOAT], lane, None),
        (&[E::INTEGER], float, Some(Why::ClassConflict)),
        // A wider lane holds a vector, whose float operations type no scalar.
        (&[E::FLOAT], vector, Some(Why::NoClassEvidence)),
        (&[E::INTEGER], vector, None),
    ] {
        assert_eq!(met(kinds).refusal(carrier), cause, "{kinds:?} {carrier:?}");
    }
}

/// Facts reach every source of a chain and a cycle, never a sibling, and a literal nothing.
#[test]
fn evidence_travels_only_to_what_a_value_is_moved_from() {
    let [a, b, merged, used] = [0, 1, 2, 3].map(ValueId);
    let mut facts = IdMap::from_iter([(used, Evidence::INTEGER), (a, Evidence::POINTER)]);
    let sources = IdMap::from_iter([
        (used, vec![(merged, ())]),
        (merged, [a, b, used].map(|source| (source, ())).to_vec()),
    ]);
    let mut ready = facts.keys().collect();
    carry_back(&mut facts, &sources, &mut ready, |held, more, ()| {
        held.join(more)
    });
    assert_eq!(facts.get(merged), Some(&Evidence::INTEGER));
    assert_eq!(facts.get(b), Some(&Evidence::INTEGER));
    let both = Evidence::INTEGER.join(Evidence::POINTER);
    assert_eq!(facts.get(a), Some(&both));
    assert!(ready.is_empty());
}

/// What each link carries: a move all, a displacement the address alone, and a resizing the lanes
/// both ends have.
#[test]
fn a_link_carries_what_its_ends_share() {
    use Evidence as E;
    let kinds = E::INTEGER.join(E::POINTER);
    let lanes = (Lanes::default().with(1, E::SIGNED))
        .with(4, E::FLOAT)
        .with(8, E::DOUBT);
    let cell = Cell {
        kinds,
        pointer: Some(TypeId::default()),
        lanes,
    };
    assert_eq!(cell.through(Link::Moved), cell);
    let merged = cell.through(Link::Weak);
    assert_eq!((merged.kinds, merged.pointer), (kinds, cell.pointer));
    let weak = (Lanes::default().with(1, E::WEAK_SIGNED))
        .with(4, E::FLOAT)
        .with(8, E::DOUBT);
    assert_eq!(merged.lanes, weak);
    let signed = E::SIGNED.join(E::FACTOR).join(E::INTEGER);
    let signed = Cell::stated(signed).through(Link::Weak);
    assert_eq!(signed.kinds, E::WEAK_SIGNED.join(E::INTEGER));
    assert_eq!(cell.through(Link::Displaced), Cell::stated(E::POINTER));
    let read = cell.read_as(4);
    assert_eq!((read.kinds, read.pointer), (kinds, cell.pointer));
    assert_eq!(read.lanes, lanes.with(4, kinds));
    let low = cell.through(Link::Low(4));
    assert_eq!((low.kinds, low.pointer), (E::NONE, None));
    assert_eq!(low.lanes, lanes.with(4, kinds));
    let widened = cell.through(Link::Widened(4));
    assert_eq!((widened.kinds, widened.pointer), (E::FLOAT, None));
    assert_eq!(widened.lanes, Lanes::default().with(1, E::SIGNED));
    // An unsigned compare of a lane types no whole value; a signed one does.
    let ranged = (Lanes::default().with(1, E::UNSIGNED)).with(4, E::UNSIGNED.join(E::INTEGER));
    let widened = Cell {
        lanes: ranged,
        ..cell
    }
    .through(Link::Widened(4));
    assert_eq!(widened.kinds, E::WEAK_UNSIGNED.join(E::INTEGER));
    assert_eq!(widened.lanes, Lanes::default().with(1, E::WEAK_UNSIGNED));
}

/// A lane is a power of two up to 32 bytes; any other width holds nothing.
#[test]
fn a_lane_is_held_at_a_scalar_width() {
    let all = [1, 2, 3, 4, 8, 16, 32, 64];
    for bytes in all {
        let lanes = Lanes::default().with(bytes, Evidence::INTEGER);
        for read in all {
            let held = read == bytes && bytes != 3 && bytes != 64;
            let kinds = if held {
                Evidence::INTEGER
            } else {
                Evidence::NONE
            };
            assert_eq!(lanes.at(read), kinds, "{bytes} read at {read}");
        }
    }
    assert_eq!(
        Lanes::default().with(0, Evidence::INTEGER),
        Lanes::default()
    );
}

/// Slots of one sign type an integer with it, slots of two with none.
#[test]
fn slots_of_two_signs_state_no_sign() {
    let (signed, unsigned) = (Evidence::SLOT_SIGNED, Evidence::SLOT_UNSIGNED);
    assert_eq!(signed.slot_sign(), Some(Signedness::Signed));
    assert_eq!(unsigned.slot_sign(), Some(Signedness::Unsigned));
    assert_eq!(signed.join(unsigned).slot_sign(), None);
    assert_eq!(Evidence::INTEGER.slot_sign(), None);
}

/// A weak link keeps every kind but the sign, which then proves nothing alone and contradicts a
/// proven or handed one of the other kind.
#[test]
fn a_sign_through_a_merge_contradicts_and_proves_nothing() {
    use Evidence as E;
    let signs = [
        (E::SIGNED, E::SLOT_SIGNED, E::WEAK_SIGNED),
        (E::UNSIGNED, E::SLOT_UNSIGNED, E::WEAK_UNSIGNED),
    ];
    for (own, slot, weak) in signs {
        for stated in [own, slot, weak, own.join(slot), own.join(weak)] {
            let merged = stated.join(E::INTEGER).join(E::POINTER).weakened();
            assert_eq!(merged, weak.join(E::INTEGER).join(E::POINTER));
            assert_eq!((merged.signs(), merged.slot_sign()), (E::NONE, None));
            assert_eq!(merged.sign(), SignFact::Unstated);
        }
        for (other, handed, _) in signs {
            let met = if other == own { own } else { other.join(own) };
            assert_eq!(other.join(weak).signs(), met);
            let kept = if other == own { slot.slot_sign() } else { None };
            assert_eq!(handed.join(weak).slot_sign(), kept);
        }
    }
}

const RDI: u64 = 0;
const RSI: u64 = 8;
const RSP: u64 = 16;
const RAX: u64 = 32;

fn reg(offset: u64) -> Varnode {
    Varnode::register(offset, 8)
}

fn tmp(at: u64, size: u32) -> Varnode {
    Varnode::unique(at * 0x10, size)
}

/// The address of global cell `at`.
fn global(at: u64) -> Varnode {
    Varnode::constant(0x9000 + at * 8, 8)
}

fn load(dst: Varnode, addr: Varnode) -> R2ILOp {
    let space = SpaceId::Ram;
    R2ILOp::Load {
        dst,
        space,
        addr,
        ordering: r2il::AccessOrdering::Plain,
    }
}

fn store(addr: Varnode, val: Varnode) -> R2ILOp {
    let space = SpaceId::Ram;
    R2ILOp::Store {
        space,
        addr,
        val,
        ordering: r2il::AccessOrdering::Plain,
    }
}

fn add(dst: Varnode, a: Varnode, offset: u64) -> R2ILOp {
    let b = Varnode::constant(offset, 8);
    R2ILOp::IntAdd { dst, a, b }
}

fn storage(offset: u64) -> r2ssa::CanonicalStorageId {
    r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    }
}

/// `f(rdi, rsi) { ops }` over 64-bit formals, each slot's type resting on `basis`.
fn prepared(
    ops: Vec<R2ILOp>,
    basis: r2source::Basis,
    returns: r2ssa::SourceFunctionReturn,
) -> SsaArtifact {
    let formal = |index: u32, offset| {
        let slot = r2source::SourceSlot {
            basis,
            ..r2source::SourceSlot::integer(index)
        };
        r2ssa::SourceAbiParameterSpec::new(index, storage(offset), slot)
    };
    let interface = r2ssa::SourceFunctionInterface::new_exact(
        b"class-evidence".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [formal(0, RDI), formal(1, RSI)],
        returns,
        [],
    )
    .and_then(|interface| interface.with_stack_pointer_storage(storage(RSP)))
    .and_then(|interface| interface.with_return_address_storage(storage(24)))
    .expect("an exact interface");
    let mut arch = r2il::ArchSpec::new("x86-64");
    for (name, offset) in [
        ("rdi", RDI),
        ("rsi", RSI),
        ("rsp", RSP),
        ("rip", 24),
        ("rax", RAX),
    ] {
        arch.add_register(r2il::RegisterDef::new(name, offset, 8));
    }
    let mut block = R2ILBlock::new(0x1000, 4);
    ops.into_iter().for_each(|op| block.push(op));
    let arch = r2ssa::Arch::from(arch);
    SsaArtifact::for_decompile_with_interface(&[block], Some(&arch), interface).expect("prepared")
}

/// [`prepared`] with no declared slot and no result, solved with no signature.
fn solved(ops: Vec<R2ILOp>) -> (SsaArtifact, SolvedFunction) {
    let void = r2ssa::SourceFunctionReturn::Void;
    let source = prepared(ops, r2source::Basis::Decoded, void);
    let solved = SolvedFunction::of(&source, &BTreeMap::new(), 64);
    (source, solved)
}

/// What the body states of formal 0.
fn formal(ops: Vec<R2ILOp>) -> Evidence {
    let (_, solved) = solved(ops);
    solved.evidence.uses().formal(0, 64)
}

/// What the uses state of the value loaded from global `at`.
fn loaded(ops: Vec<R2ILOp>, at: u64) -> Evidence {
    let (source, solved) = solved(ops);
    let address = global(at).offset;
    let value = (source.certificates().memory_accesses.values())
        .filter(|access| !access.is_write)
        .find(|access| source.graph().var(access.address).constant_bits() == Some(address))
        .and_then(|access| access.value)
        .expect("the load");
    solved.evidence.uses().at(value)
}

/// `value`, 4 bytes at global 2, used by `uses`: the type the solve gives it, and its own sign.
fn read_signed(uses: Vec<R2ILOp>) -> (Option<CTypeLike>, SignFact) {
    let read = load(tmp(3, 4), global(2));
    let (source, solved) = solved([vec![read], uses].concat());
    let address = Some(global(2).offset);
    let value = (source.certificates().memory_accesses.values())
        .find(|access| source.graph().var(access.address).constant_bits() == address)
        .and_then(|access| access.value)
        .expect("the load");
    let ty = solved.evidence.value_type(value).cloned();
    (ty, solved.evidence.uses().at(value).sign())
}

/// An unsigned compare no branch reads may be a folded range check of a signed value, so the solve
/// keeps the sign a shift states, and a parameter's row, which has a mark, refuses both.
#[test]
fn a_weak_unsigned_sign_leaves_the_solve_the_signed_one() {
    let shift = R2ILOp::IntSRight {
        dst: tmp(1, 4),
        a: tmp(3, 4),
        b: Varnode::constant(3, 4),
    };
    let compare = R2ILOp::IntLess {
        dst: tmp(2, 1),
        a: tmp(3, 4),
        b: Varnode::constant(9, 4),
    };
    let shifted = vec![shift, store(global(0), tmp(1, 4))];
    let both = [shifted.clone(), vec![compare, store(global(1), tmp(2, 1))]].concat();
    let proven = SignFact::Signed(r2source::Basis::Decoded);
    assert_eq!(read_signed(shifted), (Some(CTypeLike::int(32)), proven));
    assert_eq!(
        read_signed(both),
        (Some(CTypeLike::int(32)), SignFact::Conflict)
    );
}

/// `imul r32, r32` sign-extends factors whose low product is the same for either sign: the solve
/// keeps that sign for a field, and no parameter's row states it. A product read whole proves it.
#[test]
fn a_factor_s_extension_proves_no_sign() {
    let product = |kept: Vec<R2ILOp>| {
        let (dst, src) = (tmp(4, 8), tmp(3, 4));
        let multiply = R2ILOp::IntMult {
            dst: tmp(5, 8),
            a: tmp(4, 8),
            b: Varnode::constant(7, 8),
        };
        read_signed([vec![R2ILOp::IntSExt { dst, src }, multiply], kept].concat())
    };
    let int = Some(CTypeLike::int(32));
    let (dst, src) = (tmp(6, 4), tmp(5, 8));
    let half = R2ILOp::Subpiece {
        dst,
        src,
        offset: 0,
    };
    let low = vec![half, store(global(0), tmp(6, 4))];
    assert_eq!(product(low), (int.clone(), SignFact::Unstated));
    let whole = vec![store(global(0), tmp(5, 8))];
    let proven = SignFact::Signed(r2source::Basis::Decoded);
    assert_eq!(product(whole), (int, proven));
}

/// The signs the solve reads: a proven signed one over a weak unsigned one, a factor's alone, and
/// both where two are proven.
#[test]
fn the_solve_reads_a_signed_use_over_a_range_check() {
    use Evidence as E;
    let both = E::SIGNED.join(E::UNSIGNED);
    for (kinds, solved) in [
        (E::NONE, E::NONE),
        (E::WEAK_SIGNED.join(E::WEAK_UNSIGNED), E::NONE),
        (E::FACTOR, E::SIGNED),
        (E::FACTOR.join(E::UNSIGNED), E::UNSIGNED),
        (E::SIGNED.join(E::WEAK_UNSIGNED), E::SIGNED),
        (E::UNSIGNED.join(E::WEAK_SIGNED), both),
        (both, both),
    ] {
        assert_eq!(kinds.solved_signs(), solved, "{kinds:?}");
    }
}

/// A select of two integers gives neither arm the other's sign, or its own reader's; one of two
/// pointers gives both one type.
#[test]
fn a_select_of_integers_equates_no_arm() {
    let select = |width| R2ILOp::Select {
        dst: tmp(5, width),
        cond: tmp(4, 1),
        if_true: tmp(1, width),
        if_false: tmp(2, width),
    };
    let ty = |width, uses: Vec<R2ILOp>| {
        let mut ops = vec![
            load(tmp(1, width), global(0)),
            load(tmp(2, width), global(1)),
            load(tmp(4, 1), global(2)),
            select(width),
        ];
        ops.extend(uses);
        let (source, solved) = solved(ops);
        let graph = source.graph();
        let arms = (graph.insts.iter()).find_map(|inst| match graph.op(inst.id)? {
            r2ssa::SSAOp::Select(select) => Some([select.if_true, select.if_false]),
            _ => None,
        });
        (arms.expect("the select")).map(|arm| solved.evidence.value_type(arm).cloned())
    };
    let shift = |src| R2ILOp::IntSRight {
        dst: tmp(6, 4),
        a: src,
        b: Varnode::constant(3, 4),
    };
    let kept = store(global(3), tmp(6, 4));
    let read = ty(4, vec![shift(tmp(5, 4)), kept.clone()]);
    assert!(!read.contains(&Some(CTypeLike::int(32))), "{read:?}");
    let arm = ty(
        4,
        vec![shift(tmp(1, 4)), kept.clone(), store(global(4), tmp(5, 4))],
    );
    // An arm left apart is still an integer, which no pointer elsewhere in its class can name.
    let unstated = CTypeLike::Int {
        bits: 32,
        signedness: Signedness::Unknown,
    };
    assert_eq!(arm, [Some(CTypeLike::int(32)), Some(unstated)]);
    let through = ty(8, vec![load(tmp(6, 4), tmp(5, 8)), kept]);
    assert!(
        matches!(&through, [Some(CTypeLike::Pointer(a)), Some(CTypeLike::Pointer(b))] if a == b),
        "{through:?}"
    );
}

const AT_POINTEE: Evidence = Evidence::POINTER.join(Evidence::POINTEE_STATED);

/// An access of any width states its address a pointer and the formal it is based on; only one a C
/// integer is as wide as states the pointee.
#[test]
fn an_access_states_its_formal_a_pointer_at_any_width() {
    for (width, kinds) in [(4, AT_POINTEE), (16, Evidence::POINTER)] {
        let through = |at: Varnode, mut ops: Vec<R2ILOp>| {
            ops.extend([load(tmp(2, width), at), store(global(0), tmp(2, width))]);
            formal(ops)
        };
        assert_eq!(through(reg(RDI), vec![]), kinds);
        assert_eq!(through(tmp(1, 8), vec![add(tmp(1, 8), reg(RDI), 8)]), kinds);
    }
}

/// A loaded value an access lies at a constant offset of is a pointer, its pointee stated only by an
/// access at offset 0; an offset inside the image leaves the value an index.
#[test]
fn a_loaded_value_an_access_is_placed_on_is_a_pointer() {
    let at = |offset| {
        let ops = vec![
            load(tmp(1, 8), global(0)),
            add(tmp(2, 8), tmp(1, 8), offset),
            load(tmp(3, 4), tmp(2, 8)),
            store(global(2), tmp(3, 4)),
        ];
        loaded(ops, 0)
    };
    assert_eq!(at(8), Evidence::POINTER);
    assert_eq!(at(0), AT_POINTEE);
}

/// The base of `base + index` is a pointer once the solve types it, whichever sum computes it.
#[test]
fn an_indexed_access_states_its_base_a_pointer() {
    // The solve types the select a pointer from its first arm; only the sum reads the select.
    let ops = |sum| {
        vec![
            load(tmp(1, 8), global(0)),
            load(tmp(2, 8), global(1)),
            load(tmp(3, 4), tmp(1, 8)),
            store(global(2), tmp(3, 4)),
            R2ILOp::Subpiece {
                dst: tmp(6, 1),
                src: reg(RDI),
                offset: 0,
            },
            R2ILOp::Select {
                dst: tmp(7, 8),
                cond: tmp(6, 1),
                if_true: tmp(1, 8),
                if_false: tmp(2, 8),
            },
            load(tmp(8, 8), global(4)),
            sum,
            load(tmp(5, 4), tmp(4, 8)),
            store(global(3), tmp(5, 4)),
        ]
    };
    let (dst, base, index) = (tmp(4, 8), tmp(7, 8), tmp(8, 8));
    let sum = R2ILOp::IntAdd {
        dst: dst.clone(),
        a: base.clone(),
        b: index.clone(),
    };
    let scaled = R2ILOp::PtrAdd {
        dst,
        base,
        index,
        element_size: 4,
    };
    for sum in [sum, scaled] {
        let kinds = loaded(ops(sum.clone()), 1);
        assert!(kinds.has(Evidence::POINTER), "{sum:?}: {kinds:?}");
        assert!(kinds.has(Evidence::POINTEE_STATED), "{sum:?}: {kinds:?}");
    }
}

/// Two members read off one parameter are one record class, which that parameter names.
#[test]
fn a_parameter_s_members_are_one_record() {
    let ops = vec![
        load(tmp(1, 4), reg(RDI)),
        store(global(0), tmp(1, 4)),
        add(tmp(2, 8), reg(RDI), 8),
        load(tmp(3, 8), tmp(2, 8)),
        store(global(1), tmp(3, 8)),
    ];
    let (_, solved) = solved(ops);
    let records = solved.evidence.records();
    let named = (records.iter())
        .find(|record| record.name == crate::evidence::RecordName::Parameter(0))
        .expect("the parameter's record");
    let spans = (named.accesses.iter()).map(|(at, width, _)| (*at, *width));
    assert_eq!(spans.collect::<Vec<_>>(), [(0, 4), (8, 8)]);
}

/// Each arm of a loop's header is the same variable: what enters the loop, and the step the header
/// takes. An arm that is neither carries its sign weakly.
#[test]
fn a_header_s_arms_are_links_of_one_variable() {
    let to = |at| Varnode::constant(at, 8);
    let value = reg(RDI);
    let looped = |body: R2ILOp| {
        let blocks = [
            (0x1000, vec![R2ILOp::Branch { target: to(0x1004) }]),
            (
                0x1004,
                vec![
                    store(global(0), value.clone()),
                    body,
                    R2ILOp::CBranch {
                        target: to(0x1004),
                        cond: Varnode::register(RSI, 1),
                    },
                ],
            ),
            (0x1008, vec![R2ILOp::Return { target: reg(24) }]),
        ]
        .map(|(at, ops)| {
            let mut block = R2ILBlock::new(at, 4);
            ops.into_iter().for_each(|op| block.push(op));
            block
        });
        let source = SsaArtifact::raw(&blocks, None).expect("raw SSA builds");
        let graph = source.graph();
        let header = (graph.insts.iter())
            .find(|inst| graph.moves(inst.id).len() == 2)
            .and_then(|inst| inst.output)
            .expect("the header's merge");
        let mut links = (links(&source).into_iter())
            .filter(|(_, derived, _)| *derived == header)
            .map(|(value, _, link)| (graph.def_inst(value).is_none(), link))
            .collect::<Vec<_>>();
        links.sort_by_key(|(entry, _)| !entry);
        links
    };
    let step = add(value.clone(), value.clone(), 1);
    assert_eq!(looped(step), [(true, Link::Moved), (false, Link::Moved)]);
    let other = load(value.clone(), global(1));
    assert_eq!(looped(other), [(true, Link::Moved), (false, Link::Weak)]);
}

/// Formal 0's one certified pointee, loaded at `width` and read by `uses` of `tmp(1)`.
fn pointee(width: u32, uses: Vec<R2ILOp>) -> CTypeLike {
    let mut ops = vec![load(tmp(1, width), reg(RDI))];
    ops.extend(uses);
    let (source, solved) = solved(ops);
    let entry = source.facts().boundaries.parameters[&0].value();
    let ty = entry.and_then(|entry| solved.evidence.value_type(entry));
    ty.expect("a pointer").clone()
}

/// A loaded value's pointee takes the sign every widening of it states, and none where two differ.
#[test]
fn a_loaded_pointee_takes_the_sign_it_is_widened_at() {
    let zero = |at| {
        let (dst, src) = (tmp(at, 8), tmp(1, 1));
        vec![R2ILOp::IntZExt { dst, src }, store(global(at), tmp(at, 8))]
    };
    let sign = |at| {
        let (dst, src) = (tmp(at, 8), tmp(1, 1));
        vec![R2ILOp::IntSExt { dst, src }, store(global(at), tmp(at, 8))]
    };
    let byte = |signedness| {
        CTypeLike::Pointer(Box::new(CTypeLike::Int {
            bits: 8,
            signedness,
        }))
    };
    assert_eq!(pointee(1, zero(2)), byte(Signedness::Unsigned));
    assert_eq!(pointee(1, sign(2)), byte(Signedness::Signed));
    let twice = [zero(2), zero(3)].concat();
    assert_eq!(pointee(1, twice), byte(Signedness::Unsigned));
    let both = [zero(2), sign(3)].concat();
    assert_eq!(pointee(1, both), byte(Signedness::Unknown));
}

/// The pointer formal 0's certified accesses read it as.
fn certified(ops: Vec<R2ILOp>) -> Option<CTypeLike> {
    let (source, _) = solved(ops);
    crate::signature_infer::certified_parameter_pointers(&source, &BTreeMap::new()).remove(&0)
}

/// A pointee every use of which reads a float is one; a pointee an integer operation reads is not,
/// and its uses state no sign of it (D876).
#[test]
fn a_certified_pointee_is_what_every_use_reads() {
    let read = |uses: Vec<R2ILOp>| {
        let mut ops = vec![
            load(tmp(1, 8), reg(RDI)),
            R2ILOp::Copy {
                dst: tmp(2, 8),
                src: tmp(1, 8),
            },
        ];
        ops.extend(uses);
        certified(ops).expect("a certified access")
    };
    let b = Varnode::constant(3, 8);
    let float = vec![
        R2ILOp::FloatAdd {
            dst: tmp(3, 8),
            a: tmp(2, 8),
            b: b.clone(),
        },
        store(global(3), tmp(3, 8)),
    ];
    let quotient = vec![
        R2ILOp::IntDiv {
            dst: tmp(4, 8),
            a: tmp(2, 8),
            b,
        },
        store(global(4), tmp(4, 8)),
    ];
    let to = |ty| CTypeLike::Pointer(Box::new(ty));
    let both = [float.clone(), quotient.clone()].concat();
    assert_eq!(read(float), to(CTypeLike::Float(64)));
    assert_eq!(read(quotient), to(crate::unstated_word(64)));
    assert_ne!(read(both), to(CTypeLike::Float(64)));
}

/// An access states its address a pointer, to the pointee its width names where C has one.
#[test]
fn an_access_carries_the_pointee_it_states() {
    let (source, _) = solved(vec![]);
    let mut stated = Stated::of(&source, &BTreeMap::new(), &[], 64);
    let to = crate::evidence::pointee_type_for_width(4);
    let read = stated.accessed(to.as_ref());
    assert_eq!((read.kinds, read.pointer.is_some()), (AT_POINTEE, true));
    let open = stated.accessed(None);
    assert_eq!((open.kinds, open.pointer), (Evidence::POINTER, None));
}

/// How many reloads of a formal's stack home `ops` leaves.
fn reloads(ops: Vec<R2ILOp>) -> usize {
    let (source, _) = solved(ops);
    crate::signature_infer::parameter_home_aliases(&source).len()
}

/// A stack home one store writes holds the formal, or its low lane, at every whole reload.
#[test]
fn a_home_written_once_holds_its_formal() {
    // The home's address reaches a global, so the slot stays memory.
    let homed = |stored: Varnode, width: u32| {
        vec![
            add(tmp(1, 8), reg(RSP), 0xffff_ffff_ffff_fff0),
            store(global(0), tmp(1, 8)),
            store(tmp(1, 8), stored),
            load(tmp(2, width), tmp(1, 8)),
            store(global(1), tmp(2, width)),
        ]
    };
    assert_eq!(reloads(homed(reg(RDI), 8)), 1);
    assert_eq!(reloads(homed(reg(RDI), 4)), 0);
    let low = |at: u32| R2ILOp::Subpiece {
        dst: tmp(3, 4),
        src: reg(RDI),
        offset: at,
    };
    let lane = |at| [vec![low(at)], homed(tmp(3, 4), 4)].concat();
    assert_eq!(reloads(lane(0)), 1);
    assert_eq!(reloads(lane(4)), 0);
    let twice = [homed(reg(RDI), 8), vec![store(tmp(1, 8), reg(RSI))]].concat();
    assert_eq!(reloads(twice), 0);
    // A global other code may write is no home.
    let cell = vec![
        store(global(0), reg(RDI)),
        load(tmp(1, 8), global(0)),
        store(global(1), tmp(1, 8)),
    ];
    assert_eq!(reloads(cell), 0);
}

/// `dst = src / 3`, signed or not, kept in global `cell`.
fn divided(dst: Varnode, src: Varnode, signed: bool, cell: u64) -> Vec<R2ILOp> {
    let (kept, b) = (dst.clone(), Varnode::constant(3, 8));
    let op = match signed {
        true => R2ILOp::IntSDiv { dst, a: src, b },
        false => R2ILOp::IntDiv { dst, a: src, b },
    };
    vec![op, store(global(cell), kept)]
}

/// The sign of a division by 3.
const fn division(signed: bool) -> Signedness {
    match signed {
        true => Signedness::Signed,
        false => Signedness::Unsigned,
    }
}

/// Loads through a formal state no sign of its pointee, however each is divided (D876).
#[test]
fn a_pointee_s_loads_state_no_sign_of_it() {
    for (at, signed) in [(1, true), (1, false), (2, true), (2, false)] {
        let mut ops = vec![
            load(tmp(1, 8), reg(RDI)),
            add(tmp(3, 8), reg(RDI), 8),
            load(tmp(2, 8), tmp(3, 8)),
            store(global(8), tmp(1, 8)),
            store(global(9), tmp(2, 8)),
        ];
        ops.extend(divided(tmp(4, 8), tmp(at, 8), signed, 10));
        assert_eq!(
            certified(ops),
            Some(CTypeLike::Pointer(Box::new(crate::unstated_word(64)))),
            "load {at}, signed {signed}"
        );
    }
}

/// A returned integer carrier takes the sign its value's other uses state.
#[test]
fn a_returned_carrier_takes_its_value_s_sign() {
    use crate::function_facts::{ReturnTypeEvidence, ReturnTypeFact};
    let returned = |divide: Option<bool>| {
        let mut ops = vec![load(reg(RAX), global(0))];
        if let Some(signed) = divide {
            ops.extend(divided(tmp(2, 8), reg(RAX), signed, 1));
        }
        ops.push(R2ILOp::Return { target: reg(24) });
        let result = r2ssa::SourceFunctionReturn::Register {
            storage: storage(RAX),
        };
        let source = prepared(ops, r2source::Basis::Decoded, result);
        let solved = SolvedFunction::of(&source, &BTreeMap::new(), 64);
        let fact = ReturnTypeFact::Decided {
            ty: CTypeLike::uint(64),
            by: ReturnTypeEvidence::Carrier,
        };
        let signed = fact.signed_by(&source, solved.evidence.uses());
        signed.decided().cloned().expect("still decided")
    };
    for signed in [true, false] {
        let int = CTypeLike::Int {
            bits: 64,
            signedness: division(signed),
        };
        assert_eq!(returned(Some(signed)), int);
    }
    assert_eq!(returned(None), crate::unstated_word(64));
}

/// The recovered path types a formal no declaration does, and leaves a declared slot and a hole.
#[test]
fn a_declared_slot_and_a_hole_are_not_recovered() {
    use r2source::Basis::{Convention, Declared, Decoded};
    let spelled = |basis| {
        let ops = vec![load(tmp(1, 4), reg(RDI)), store(global(0), tmp(1, 4))];
        let source = prepared(ops, basis, r2ssa::SourceFunctionReturn::Void);
        let solved = SolvedFunction::of(&source, &BTreeMap::new(), 64);
        let signature = crate::FunctionSignatureSpec {
            ret_type: Some(CTypeLike::Void),
            params: vec![crate::FunctionParamSpec {
                name: None,
                ty: None,
            }],
            basis: crate::SignatureBasis::Inferred,
        };
        let mut facts = crate::FunctionFacts::new(crate::FunctionTypeFacts {
            merged_signature: Some(signature),
            ..Default::default()
        });
        facts.apply_recovered_parameter_types(&source, &solved, 64);
        let signature = facts.type_facts().merged_signature.clone().expect("kept");
        signature.params[0].ty.clone()
    };
    assert!(matches!(spelled(Decoded), Some(CTypeLike::Pointer(_))));
    assert_eq!(spelled(Declared), None);
    assert_eq!(spelled(Convention), None);
}

/// The target an indirect transfer jumps through is a pointer whose pointee nothing states.
#[test]
fn an_indirect_transfer_states_its_target_a_pointer() {
    let through = R2ILOp::BranchInd { target: reg(RDI) };
    assert_eq!(formal(vec![through]), Evidence::POINTER);
}

/// No order of the uses moves a formal's row, recovered or evidenced: a pointer read of a merge
/// beside a shift and a division of one arm.
#[test]
fn the_order_of_the_uses_moves_no_row() {
    let merge = R2ILOp::Select {
        dst: tmp(1, 8),
        cond: tmp(9, 1),
        if_true: reg(RDI),
        if_false: reg(RSI),
    };
    let uses = [
        vec![load(tmp(2, 4), tmp(1, 8)), store(global(1), tmp(2, 4))],
        divided(tmp(3, 8), reg(RDI), true, 2),
        divided(tmp(4, 8), reg(RDI), false, 3),
    ];
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let rows = orders.map(|order| {
        let mut ops = vec![load(tmp(9, 1), global(0)), merge.clone()];
        ops.extend(order.into_iter().flat_map(|at| uses[at].clone()));
        let (source, solved) = solved(ops);
        [0, 1].map(|index| solved.recovered_parameter(&source, index, 64))
    });
    assert!(rows.iter().all(|row| *row == rows[0]), "{rows:?}");
    let causes = rows[0].clone().map(|(ty, row)| (ty, row.refused));
    let unproven = crate::unproven_parameter(64);
    assert_eq!(causes[0].0, unproven);
    assert_eq!(causes[1].0, unproven);
    assert_ne!(causes[0].1, None);
    assert_ne!(causes[0].1, causes[1].1);
}

/// A string operation reads or writes elements through each address it has; a fill's source is the
/// element, and one in another space addresses no memory C has.
#[test]
fn a_string_operation_states_its_addresses_pointers() {
    use r2il::BlockTransferKind::{Fill, Move};
    let stated = |kind, space, element_size| {
        let transfer = R2ILOp::BlockTransfer(Box::new(r2il::BlockTransfer {
            kind,
            space,
            destination: reg(RDI),
            source: reg(RSI),
            count: Varnode::constant(4, 8),
            element_size,
            direction: Varnode::constant(0, 1),
            answer: None,
        }));
        let (_, solved) = solved(vec![transfer]);
        [0, 1].map(|index| solved.evidence.uses().formal(index, 64))
    };
    assert_eq!(stated(Move, SpaceId::Ram, 8), [AT_POINTEE; 2]);
    assert_eq!(stated(Fill, SpaceId::Ram, 8), [AT_POINTEE, Evidence::NONE]);
    assert_eq!(stated(Move, SpaceId::Custom(3), 8), [Evidence::NONE; 2]);
}

/// A constant offset keeps an address a pointer to its base, through a merge as through a load.
#[test]
fn an_address_displaced_from_a_merge_states_each_arm() {
    let merge = R2ILOp::Select {
        dst: tmp(1, 8),
        cond: tmp(9, 1),
        if_true: reg(RDI),
        if_false: reg(RSI),
    };
    let ops = vec![
        merge,
        add(tmp(2, 8), tmp(1, 8), 8),
        load(tmp(3, 4), tmp(2, 8)),
        store(global(0), tmp(3, 4)),
    ];
    let (_, solved) = solved(ops);
    for index in [0, 1] {
        assert_eq!(solved.evidence.uses().formal(index, 64), Evidence::POINTER);
    }
}

/// An operation on a formal's low half is evidence of that lane, through a copy that resizes it and
/// a merge of the whole, and of no other width.
#[test]
fn a_lane_operation_proves_the_lane_alone() {
    let low = |dst, src| R2ILOp::Subpiece {
        dst,
        src,
        offset: 0,
    };
    let shift = |a: Varnode| R2ILOp::IntSRight {
        dst: tmp(8, a.size),
        b: Varnode::constant(3, a.size),
        a,
    };
    let widen = |dst, src| R2ILOp::IntZExt { dst, src };
    let merge = R2ILOp::Select {
        dst: tmp(1, 8),
        cond: tmp(9, 1),
        if_true: reg(RDI),
        if_false: reg(RSI),
    };
    let narrow = store(global(0), tmp(8, 4));
    let wide = store(global(0), tmp(8, 8));
    let stated = |ops: Vec<R2ILOp>, bits| {
        let (_, solved) = solved(ops);
        solved.evidence.uses().formal(0, bits).class()
    };
    let direct = vec![low(tmp(2, 4), reg(RDI)), shift(tmp(2, 4)), narrow.clone()];
    let merged = vec![merge, low(tmp(2, 4), tmp(1, 8)), shift(tmp(2, 4)), narrow];
    for ops in [direct, merged] {
        assert_eq!(stated(ops.clone(), 32), ParameterClass::Integer);
        assert_eq!(stated(ops.clone(), 16), ParameterClass::Unstated);
        assert_eq!(stated(ops, 64), ParameterClass::Unstated);
    }
    let widened = vec![
        low(tmp(2, 4), reg(RDI)),
        widen(tmp(3, 8), tmp(2, 4)),
        low(tmp(4, 4), tmp(3, 8)),
        shift(tmp(4, 4)),
        store(global(0), tmp(8, 4)),
    ];
    assert_eq!(stated(widened, 32), ParameterClass::Integer);
    let whole = vec![shift(reg(RDI)), wide];
    assert_eq!(stated(whole.clone(), 64), ParameterClass::Integer);
    assert_eq!(stated(whole, 32), ParameterClass::Unstated);
}

/// An address widened from a formal's low half states nothing of the lane, which no address is.
#[test]
fn an_address_widened_from_a_lane_states_no_pointer() {
    let ops = vec![
        R2ILOp::Subpiece {
            dst: tmp(2, 4),
            src: reg(RDI),
            offset: 0,
        },
        R2ILOp::IntSExt {
            dst: tmp(3, 8),
            src: tmp(2, 4),
        },
        load(tmp(4, 4), tmp(3, 8)),
        store(global(0), tmp(4, 4)),
    ];
    let (_, solved) = solved(ops);
    let lane = solved.evidence.uses().formal(0, 32);
    assert!(!lane.has(Evidence::POINTER), "{lane:?}");
}

/// Two loads of one address state one pointee, however each loaded value is widened (D876).
#[test]
fn a_loaded_value_s_sign_is_no_pointee_conflict() {
    let widened = |signed: bool, at| {
        let (src, dst) = (tmp(at, 4), tmp(at + 4, 8));
        let widen = match signed {
            true => R2ILOp::IntSExt { dst, src },
            false => R2ILOp::IntZExt { dst, src },
        };
        let read = load(tmp(at, 4), reg(RDI));
        [read, widen, store(global(at), tmp(at + 4, 8))]
    };
    for signs in [[true, true], [true, false]] {
        let uses = formal([widened(signs[0], 1), widened(signs[1], 2)].concat());
        assert!(uses.has(Evidence::POINTEE_STATED), "{signs:?}: {uses:?}");
        assert!(!uses.has(Evidence::POINTEE_CONFLICT), "{signs:?}: {uses:?}");
    }
}

/// What a count from zero is compared with is an integer; what a walk from a parameter is compared
/// with may be a pointer, which is ordered unsigned too.
#[test]
fn a_count_s_bound_is_an_integer() {
    let to = |at| Varnode::constant(at, 8);
    let flag = Varnode::register(RSI + 0x100, 1);
    let bound = |from: Varnode, at: Varnode| {
        let step = tmp(1, 8);
        let blocks = [
            (
                0x1000,
                vec![
                    R2ILOp::Copy {
                        dst: reg(16),
                        src: from,
                    },
                    R2ILOp::Branch { target: to(0x1004) },
                ],
            ),
            (
                0x1004,
                vec![
                    add(step.clone(), reg(16), 1),
                    R2ILOp::Copy {
                        dst: reg(16),
                        src: step.clone(),
                    },
                    R2ILOp::IntLess {
                        dst: flag.clone(),
                        a: at,
                        b: reg(RSI),
                    },
                    R2ILOp::CBranch {
                        target: to(0x1004),
                        cond: flag.clone(),
                    },
                ],
            ),
            (0x1008, vec![R2ILOp::Return { target: reg(24) }]),
        ]
        .map(|(at, ops)| {
            let mut block = R2ILBlock::new(at, 4);
            ops.into_iter().for_each(|op| block.push(op));
            block
        });
        let source = SsaArtifact::raw(&blocks, None).expect("raw SSA builds");
        let graph = source.graph();
        let compare = (graph.insts.iter()).find_map(|inst| match graph.op(inst.id) {
            Some(r2ssa::SSAOp::IntLess { b, .. }) => Some(*b),
            _ => None,
        });
        let compared = compare.expect("the compare");
        let stated = Stated::of(&source, &BTreeMap::new(), &[], 64);
        stated.values.get(compared).map(|cell| cell.kinds)
    };
    let unsigned = Evidence::UNSIGNED;
    let zero = || Varnode::constant(0, 8);
    let count = Some(unsigned.join(Evidence::INTEGER));
    assert_eq!(bound(zero(), tmp(1, 8)), count);
    assert_eq!(bound(reg(RDI), tmp(1, 8)), Some(unsigned));
}

/// The row of a parameter whose bytes are zero-extended: the access reads a byte, which the solve's
/// `uint8_t` does not tell from a `char`.
#[test]
fn a_parameter_s_byte_row_takes_no_sign_from_the_solve() {
    let ops = vec![
        load(tmp(1, 1), reg(RDI)),
        R2ILOp::IntZExt {
            dst: tmp(2, 8),
            src: tmp(1, 1),
        },
        store(global(0), tmp(2, 8)),
    ];
    let (source, solved) = solved(ops);
    let entry = (source.facts().boundaries.parameters.values())
        .find_map(r2ssa::SourceFormalParameterFact::value)
        .expect("the entry value");
    let byte = CTypeLike::ptr(CTypeLike::uint(8));
    assert_eq!(solved.evidence.value_type(entry), Some(&byte));
    let (row, _) = solved.recovered_parameter(&source, 0, 64);
    assert_eq!(row, CTypeLike::ptr(crate::unstated_word(8)));
}
