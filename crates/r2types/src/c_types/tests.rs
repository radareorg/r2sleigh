//! The C-type fact's rules: the class's type, holding, agreement, precedence and the joins.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use r2il::{R2ILBlock, R2ILOp, Varnode};
use r2source::Basis;
use r2ssa::{MachineSignedness, MachineType, ValueId};

use super::*;
use crate::signedness::ScalarSignednessEvidence::{Signed, Unsigned};
use crate::{CTypeLike, Signedness};

fn integer(width_bits: u32) -> MachineType {
    MachineType::Integer {
        width_bits,
        signedness: MachineSignedness::Unsigned,
    }
}

fn float(width_bits: u32) -> MachineType {
    MachineType::Float { width_bits }
}

fn seed(ty: CTypeLike, origin: Origin) -> Seed {
    Seed {
        ty: Some(ty),
        origin,
        own: None,
    }
}

fn agree(a: &CTypeLike, b: &CTypeLike) -> Option<Ordering> {
    let row = |ty: &CTypeLike| seed(ty.clone(), Origin::Dwarf);
    super::agree(&row(a), &row(b))
}

fn char_pointer() -> CTypeLike {
    CTypeLike::ptr(CTypeLike::plain_char(None))
}

#[test]
fn a_class_is_spelled_at_its_own_type() {
    assert_eq!(class_type(&float(32)), Some(CTypeLike::Float(32)));
    assert_eq!(class_type(&float(64)), Some(CTypeLike::Float(64)));
    assert_eq!(class_type(&float(80)), None, "an x87 float has no C type");
    assert_eq!(class_type(&integer(8)), Some(CTypeLike::u8()));
    assert_eq!(class_type(&integer(128)), Some(CTypeLike::uint(128)));
    assert_eq!(class_type(&integer(256)), Some(CTypeLike::BitVector(256)));
    assert_eq!(class_type(&integer(512)), Some(CTypeLike::BitVector(512)));
    assert_eq!(class_type(&integer(24)), None);
    assert_eq!(
        class_type(&MachineType::Bool { storage_bits: 8 }),
        Some(CTypeLike::u8())
    );
}

#[test]
fn a_class_erases_the_operations_sign_and_provenance() {
    let signed = MachineType::Integer {
        width_bits: 32,
        signedness: MachineSignedness::Signed,
    };
    assert_eq!(c_class(signed), integer(32));
    let address = MachineType::Address {
        width_bits: 64,
        space: r2ssa::MachineAddressSpace::Ram,
        provenance: r2ssa::MachineAddressProvenance::Unknown,
    };
    assert_eq!(c_class(address), integer(64));
    assert_eq!(c_class(float(64)), float(64));
    let boolean = MachineType::Bool { storage_bits: 8 };
    assert_eq!(c_class(boolean), boolean);
}

#[test]
fn a_type_holds_a_class_only_whole() {
    assert!(holds(&CTypeLike::Float(64), &float(64), 64));
    assert!(!holds(&CTypeLike::Float(32), &float(64), 64));
    assert!(!holds(&CTypeLike::i64(), &float(64), 64));
    assert!(!holds(&CTypeLike::Float(64), &float(80), 64));
    assert!(holds(&CTypeLike::i64(), &integer(64), 64));
    assert!(holds(
        &CTypeLike::named("size_t", CTypeLike::u64()),
        &integer(64),
        64
    ));
    assert!(!holds(&CTypeLike::u32(), &integer(64), 64));
    assert!(holds(&char_pointer(), &integer(64), 64));
    assert!(
        !holds(&char_pointer(), &integer(64), 32),
        "a pointer is the address's width"
    );
    assert!(!holds(&char_pointer(), &integer(32), 64));
    assert!(
        !holds(&CTypeLike::Bool, &integer(8), 64),
        "`_Bool` converts by `!= 0`"
    );
    assert!(!holds(&CTypeLike::Enum("e".into()), &integer(32), 64));
    assert!(!holds(&CTypeLike::BitVector(256), &integer(256), 64));
    assert!(!holds(&CTypeLike::i32(), &integer(24), 64));
}

#[test]
fn two_sources_agree_through_names_and_an_unstated_sign() {
    let some = |a: &CTypeLike, b: &CTypeLike| agree(a, b).is_some();
    let none = |a: &CTypeLike, b: &CTypeLike| agree(a, b).is_none();
    let unknown = CTypeLike::Int {
        bits: 32,
        signedness: Signedness::Unknown,
    };
    assert!(some(&CTypeLike::i32(), &unknown));
    assert!(some(&unknown, &CTypeLike::u32()));
    assert!(some(&CTypeLike::i32(), &CTypeLike::i32()));
    assert!(none(&CTypeLike::i32(), &CTypeLike::u32()));
    assert!(none(&CTypeLike::i32(), &CTypeLike::i64()));
    assert!(none(
        &unknown,
        &CTypeLike::Int {
            bits: 64,
            signedness: Signedness::Unknown,
        }
    ));
    assert!(some(
        &CTypeLike::named("size_t", CTypeLike::u64()),
        &CTypeLike::u64()
    ));
    assert!(some(
        &char_pointer(),
        &CTypeLike::ptr(CTypeLike::Int {
            bits: 8,
            signedness: Signedness::Signed,
        })
    ));
    assert!(none(&char_pointer(), &CTypeLike::ptr(CTypeLike::u32())));
    assert!(none(&char_pointer(), &CTypeLike::u64()));
    assert!(some(&CTypeLike::Float(64), &CTypeLike::Float(64)));
    assert_eq!(agree(&CTypeLike::i32(), &unknown), Some(Ordering::Greater));
    assert_eq!(agree(&unknown, &CTypeLike::u32()), Some(Ordering::Less));
    assert_eq!(agree(&unknown, &unknown), Some(Ordering::Equal));
    assert!(none(&CTypeLike::Float(64), &CTypeLike::Float(32)));
}

/// `malloc`'s `void *` handed to `strcpy`'s `char *` is one pointer to char, in every order.
#[test]
fn a_void_pointer_yields_to_an_object_pointer() {
    let void = CTypeLike::ptr(CTypeLike::Void);
    assert_eq!(agree(&void, &char_pointer()), Some(Ordering::Less));
    assert_eq!(agree(&char_pointer(), &void), Some(Ordering::Greater));
    assert_eq!(agree(&void, &void), Some(Ordering::Equal));
    // The unproven pointer states no pointee either (D884).
    let unproven = crate::unproven_pointer();
    assert_eq!(agree(&unproven, &char_pointer()), Some(Ordering::Less));
    assert_eq!(agree(&char_pointer(), &unproven), Some(Ordering::Greater));
    let deep = |ty: &CTypeLike| CTypeLike::ptr(ty.clone());
    assert_eq!(agree(&deep(&void), &deep(&char_pointer())), None);
    assert_eq!(agree(&void, &deep(&void)), Some(Ordering::Less));
    assert_eq!(agree(&void, &CTypeLike::u64()), None);
    let unresolved = CTypeLike::Typedef {
        name: "callback".to_string(),
        ty: Box::new(CTypeLike::Unknown),
        prelude: None,
    };
    for target in [CTypeLike::Unknown, unresolved] {
        assert_eq!(agree(&void, &CTypeLike::ptr(target)), None);
    }
    // `Function` is itself the pointer to code.
    let function = CTypeLike::Function {
        ret: Box::new(CTypeLike::Void),
        params: Box::new([]),
    };
    assert_eq!(agree(&void, &function), None);
    assert_eq!(agree(&void, &deep(&function)), Some(Ordering::Less));
    let dwarf = |ty| seed(ty, Origin::Dwarf);
    let char = dwarf(char_pointer());
    let three = [dwarf(void.clone()), char.clone(), dwarf(void.clone())];
    assert_eq!(order_independent(&three), Some(char.clone()));
    let conflict = [
        dwarf(void.clone()),
        char.clone(),
        dwarf(CTypeLike::ptr(CTypeLike::u32())),
    ];
    assert_eq!(order_independent(&conflict).and_then(|seed| seed.ty), None);
    // A parameter declared `void *` and handed to a `char *` parameter is still declared `void *`.
    let declared = Seed {
        own: Some(crate::Declaration::of_test(Basis::DebugInfo)),
        ..dwarf(void.clone())
    };
    let handed = [declared, dwarf(void), char];
    assert_eq!(order_independent(&handed).and_then(|seed| seed.ty), None);
}

#[test]
fn the_strongest_grade_wins_and_its_disagreement_is_a_conflict() {
    assert_eq!(strongest(Vec::new()), None);
    let dwarf = seed(CTypeLike::u64(), Origin::Dwarf);
    let body = seed(CTypeLike::i64(), Origin::Body(Basis::Decoded));
    assert_eq!(strongest(vec![body.clone(), dwarf.clone()]), Some(dwarf));
    let row = seed(CTypeLike::u64(), Origin::CitedRow);
    assert_eq!(strongest(vec![row, body.clone()]), Some(body.clone()));
    let unsigned = seed(CTypeLike::u64(), Origin::Body(Basis::Decoded));
    let conflict = strongest(vec![body.clone(), unsigned, body.clone()]);
    assert_eq!(conflict.and_then(|seed| seed.ty), None);
    let disagreeing = Seed {
        ty: None,
        origin: Origin::Body(Basis::Decoded),
        own: None,
    };
    assert_eq!(
        strongest(vec![disagreeing.clone(), body.clone()]).and_then(|s| s.ty),
        None
    );
    assert_eq!(
        strongest(vec![body.clone(), disagreeing]).and_then(|s| s.ty),
        None
    );
    let certified = seed(CTypeLike::i64(), Origin::Interface(Basis::Certified));
    assert_eq!(strongest(vec![body.clone(), certified]), Some(body));
}

/// Every order of `seeds` meets to one answer.
fn order_independent(seeds: &[Seed]) -> Option<Seed> {
    let mut order = (0..seeds.len()).collect::<Vec<_>>();
    let first = strongest(seeds.to_vec());
    // Heap's algorithm: every permutation of the indices, each checked against the first.
    let mut stack = vec![0; seeds.len()];
    let mut i = 1;
    while i < seeds.len() {
        if stack[i] < i {
            order.swap(if i % 2 == 0 { 0 } else { stack[i] }, i);
            let permuted = order.iter().map(|&at| seeds[at].clone()).collect();
            assert_eq!(strongest(permuted), first, "{order:?}");
            stack[i] += 1;
            i = 1;
        } else {
            stack[i] = 0;
            i += 1;
        }
    }
    first
}

#[test]
fn the_meet_of_one_grade_does_not_depend_on_the_seeds_order() {
    let int8 = |signedness| CTypeLike::Int {
        bits: 8,
        signedness,
    };
    let dwarf = |ty| seed(ty, Origin::Dwarf);
    let plain = dwarf(char_pointer());
    let signed = dwarf(CTypeLike::ptr(int8(Signedness::Signed)));
    let unsigned = dwarf(CTypeLike::ptr(int8(Signedness::Unsigned)));
    let three = [plain.clone(), signed.clone(), unsigned];
    assert_eq!(order_independent(&three).and_then(|seed| seed.ty), None);
    let two = [plain.clone(), signed.clone()];
    assert_eq!(order_independent(&two), Some(signed.clone()));
    // A declaration states only its own type: where another seed's type wins, none is declared.
    let declared = Seed {
        own: Some(crate::Declaration::of_test(Basis::DebugInfo)),
        ..plain.clone()
    };
    let two = [declared, signed.clone()];
    assert_eq!(order_independent(&two), Some(signed));
    let size = dwarf(CTypeLike::named("size_t", CTypeLike::u64()));
    let long = dwarf(CTypeLike::named("unsigned long", CTypeLike::u64()));
    let names = [dwarf(CTypeLike::u64()), long.clone(), size];
    assert_eq!(order_independent(&names), Some(long), "the greatest name");
    let body = seed(CTypeLike::i64(), Origin::Body(Basis::Decoded));
    let certified = seed(CTypeLike::i64(), Origin::Interface(Basis::Certified));
    assert_eq!(
        order_independent(&[certified, body.clone()]),
        Some(body),
        "the stronger basis"
    );
    let unnamed = dwarf(CTypeLike::ptr(int8(Signedness::Unknown)));
    assert_eq!(order_independent(&[unnamed, plain.clone()]), Some(plain));
}

#[test]
fn an_entry_states_its_type_or_the_cause_of_its_fallback() {
    let unstated = decide(integer(64), Vec::new(), 64);
    assert_eq!(
        unstated.basis,
        CTypeBasis::ClassAtWidth(ClassAtWidthCause::Unstated)
    );
    let carrier = Some(crate::unproven_parameter(64));
    assert_eq!(unstated.spelled, carrier);
    assert_eq!(unstated.declared_type(), carrier);
    assert_eq!(unstated.class_type(), Some(CTypeLike::u64()), "read whole");
    let wide = decide(integer(128), Vec::new(), 64);
    assert_eq!(wide.declared_type(), Some(crate::unproven_parameter(128)));
    let both = vec![
        seed(CTypeLike::i64(), Origin::Body(Basis::Decoded)),
        seed(CTypeLike::u64(), Origin::Body(Basis::Decoded)),
    ];
    let conflict = decide(integer(64), both, 64);
    assert_eq!(
        conflict.basis,
        CTypeBasis::ClassAtWidth(ClassAtWidthCause::Conflict)
    );
    assert_eq!(conflict.spelled, carrier);
    let row = vec![seed(CTypeLike::i32(), Origin::CitedRow)];
    let refused = decide(integer(64), row, 64);
    let cause = ClassAtWidthCause::NotHeld {
        refused: CTypeLike::i32(),
        basis: Basis::Declared,
    };
    assert_eq!(refused.basis, CTypeBasis::ClassAtWidth(cause));
    assert_eq!(refused.spelled, carrier);
    let stated = decide(integer(64), vec![seed(char_pointer(), Origin::Dwarf)], 64);
    assert_eq!(stated.basis, CTypeBasis::Dwarf);
    assert_eq!(stated.spelled, Some(char_pointer()));
    assert_eq!(stated.class, integer(64));
    assert_eq!(stated.declared_type(), carrier, "a callee's slot is not it");
}

/// A machine sign, a library row and a callee's DWARF leave a local unproven; only the variable's
/// own declaration, at the class the body reads it by, is printed (D884).
#[test]
fn only_its_own_declaration_types_a_local() {
    let carrier = Some(crate::unproven_parameter(64));
    for origin in [
        Origin::Body(Basis::Decoded),
        Origin::CitedRow,
        Origin::Dwarf,
    ] {
        for ty in [CTypeLike::i64(), CTypeLike::u64()] {
            let read = decide(integer(64), vec![seed(ty, origin)], 64);
            assert_eq!(read.declared_type(), carrier, "{origin:?}");
        }
    }
    let own = |ty| Seed {
        own: Some(crate::Declaration::of_test(Basis::DebugInfo)),
        ..seed(ty, Origin::Dwarf)
    };
    let declared = |ty| decide(integer(64), vec![own(ty)], 64).declared_type();
    assert_eq!(declared(CTypeLike::u64()), Some(CTypeLike::u64()));
    assert_eq!(declared(CTypeLike::i64()), carrier, "read unsigned (S6)");
}

#[test]
fn each_origin_maps_to_the_basis_that_grades_it() {
    assert_eq!(Origin::of_row(Basis::DebugInfo), Origin::Dwarf);
    assert_eq!(Origin::of_row(Basis::Declared), Origin::CitedRow);
    assert_eq!(
        Origin::of_row(Basis::Called),
        Origin::Interface(Basis::Called)
    );
    for (origin, basis) in [
        (Origin::Dwarf, Basis::DebugInfo),
        (Origin::CitedRow, Basis::Declared),
        (Origin::Interface(Basis::Certified), Basis::Certified),
        (Origin::Body(Basis::Solved), Basis::Solved),
    ] {
        assert_eq!(origin.basis(), basis);
        assert_eq!(origin.stated().basis(), Some(basis));
    }
    assert_eq!(
        Origin::Interface(Basis::Called).stated(),
        CTypeBasis::Interface(Basis::Called)
    );
    assert_eq!(
        Origin::Body(Basis::Solved).stated(),
        CTypeBasis::Body(Basis::Solved)
    );
    let fallback = CTypeBasis::ClassAtWidth(ClassAtWidthCause::Unstated);
    assert_eq!(fallback.basis(), None);
}

#[test]
fn the_body_seeds_a_sign_and_a_pointer() {
    let set = |signs: &[crate::signedness::ScalarSignednessEvidence]| {
        signs.iter().copied().collect::<BTreeSet<_>>()
    };
    let decoded = Origin::Body(Basis::Decoded);
    assert_eq!(sign_seed(Signs::of(None), 64), None);
    assert_eq!(sign_seed(Signs::of(Some(&set(&[Signed]))), 24), None);
    assert_eq!(sign_seed(Signs::of(Some(&set(&[]))), 64), None);
    assert_eq!(
        sign_seed(Signs::of(Some(&set(&[Signed]))), 64),
        Some(seed(CTypeLike::i64(), decoded))
    );
    assert_eq!(
        sign_seed(Signs::of(Some(&set(&[Unsigned]))), 8),
        Some(seed(CTypeLike::u8(), decoded))
    );
    let both = sign_seed(Signs::of(Some(&set(&[Signed, Unsigned]))), 32);
    assert_eq!(
        both,
        Some(Seed {
            ty: None,
            origin: decoded,
            own: None,
        })
    );
    let solved = Origin::Body(Basis::Solved);
    assert_eq!(
        pointer_seed(&char_pointer()),
        Some(seed(char_pointer(), solved))
    );
    let named = CTypeLike::named("string", char_pointer());
    assert_eq!(pointer_seed(&named), Some(seed(named, solved)));
    assert_eq!(pointer_seed(&CTypeLike::u64()), None);
}

#[test]
fn a_width_alone_states_no_type() {
    assert!(states_a_type(&CTypeLike::i32()));
    assert!(states_a_type(&char_pointer()));
    assert!(
        states_a_type(&CTypeLike::plain_char(None)),
        "plain `char` is named"
    );
    assert!(!states_a_type(&CTypeLike::Unknown));
    assert!(!states_a_type(&CTypeLike::Void));
    assert!(!states_a_type(&CTypeLike::Int {
        bits: 32,
        signedness: Signedness::Unknown,
    }));
    assert!(!states_a_type(&crate::unproven_parameter(64)));
    let mut seeds = Seeds::new(2);
    let unproven = seed(crate::unproven_parameter(64), Origin::CitedRow);
    seeds.add(ValueId(0), unproven);
    let unsigned_and_signed = Seed {
        ty: None,
        ..seed(CTypeLike::i64(), Origin::Body(Basis::Decoded))
    };
    seeds.add(ValueId(1), unsigned_and_signed);
    assert!(seeds.by_value.get(ValueId(0)).is_none());
    assert_eq!(seeds.by_value.get(ValueId(1)).map(Vec::len), Some(1));
}

/// Five values: 0 and 1 one local class of one C class, 2 a float of that local class, 3 and 4
/// alone; 1 and 3 one solve class, where 1's stated seed reaches 3.
#[test]
fn a_local_class_is_one_entry_and_a_stated_seed_reaches_its_solve_class() {
    let classes = [
        integer(64),
        integer(64),
        float(64),
        integer(64),
        integer(32),
    ];
    let class_of = |value: ValueId| classes[value.0 as usize];
    let local = |value: ValueId| ValueId(if value.0 <= 2 { 0 } else { value.0 });
    let solve = |value: ValueId| matches!(value.0, 1 | 3).then_some(7);
    let told = RefCell::new(Vec::new());
    let body = |value: ValueId, reached: bool, seeds: &mut Vec<Seed>| {
        told.borrow_mut().push((value.0, reached));
        if value.0 == 4 {
            seeds.push(seed(CTypeLike::i32(), Origin::Body(Basis::Decoded)));
        }
    };
    let mut stated = Seeds::new(5);
    stated.add(ValueId(1), seed(char_pointer(), Origin::CitedRow));
    stated.add(ValueId(2), seed(CTypeLike::Float(64), Origin::Dwarf));
    let joins = Joins {
        class_of: &class_of,
        local: &local,
        solve: &solve,
        body: &body,
    };
    let facts = joins.assemble(&stated, 64);
    assert_eq!(facts.values(), 5);
    assert_eq!(facts.entries().len(), 4);
    assert_eq!(facts.entry_id(ValueId(0)), facts.entry_id(ValueId(1)));
    assert_ne!(facts.entry_id(ValueId(0)), facts.entry_id(ValueId(2)));
    assert_eq!(facts.entry_id(ValueId(5)), None);
    assert!(facts.entry(ValueId(5)).is_none());
    let basis = |value| facts.entry(ValueId(value)).map(|entry| entry.basis.clone());
    assert_eq!(basis(0), Some(CTypeBasis::CitedRow));
    assert_eq!(
        basis(2),
        Some(CTypeBasis::Dwarf),
        "a value in no solve class keeps its own"
    );
    assert_eq!(
        basis(3),
        Some(CTypeBasis::CitedRow),
        "the row reaches its solve class"
    );
    assert_eq!(basis(4), Some(CTypeBasis::Body(Basis::Decoded)));
    let told = told.into_inner();
    assert_eq!(
        told,
        [(0, false), (1, true), (2, false), (3, true), (4, false)]
    );
    assert_eq!(CTypeFacts::default().values(), 0);
    assert!(CTypeFacts::default().entry(ValueId(0)).is_none());
}

/// `call 0x402000` handing `rdi`, the function's one formal, to the callee's first slot.
fn calling() -> r2ssa::SsaArtifact {
    let mut block = R2ILBlock::new(0x401000, 4);
    block.stamp_instruction(0, 0x401000);
    let target = Varnode::constant(0x402000, 8);
    block.push(R2ILOp::Call {
        target: target.clone(),
    });
    let storage = |offset| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    let revision = b"c-type-calling".to_vec();
    let slot = r2source::SourceSlot::integer(0);
    let function = r2ssa::SourceFunctionInterface::new_exact(
        revision.clone(),
        r2source::ConventionId::SysVAmd64,
        [r2ssa::SourceAbiParameterSpec::new(0, storage(0x10), slot)],
        r2ssa::SourceFunctionReturn::Void,
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(storage(0x30)))
    .and_then(|interface| interface.with_stack_pointer_storage(storage(0x28)))
    .expect("the caller's interface");
    let call = r2ssa::SourceCallSiteInterface::new(
        revision,
        r2ssa::SourceCallSiteIdentity::new(
            0x401000,
            r2ssa::CanonicalStorageId::from_varnode(&target),
        ),
        true,
        r2source::ConventionId::SysVAmd64,
        [r2ssa::SourceCallArgumentSpec::new(0, storage(0x10))],
        false,
        r2ssa::SourceCallResult::Void,
    )
    .expect("the call's interface");
    let mut arch = r2il::ArchSpec::new("x86-64");
    for (name, offset) in [("rax", 0x00), ("rdi", 0x10), ("rsi", 0x18), ("rbp", 0x20)] {
        arch.add_register(r2il::RegisterDef::new(name, offset, 8));
    }
    arch.add_register(r2il::RegisterDef::new("rsp", 0x28, 8));
    arch.add_register(r2il::RegisterDef::new("rip", 0x30, 8));
    let storages = |offsets: [u64; 3]| offsets.map(storage);
    let conventions = r2source::convention::testing::model(r2ssa::ConventionId::SysVAmd64)
        .killed(storages([0x00, 0x10, 0x18]))
        .preserved(storages([0x20, 0x28, 0x30]))
        .conventions();
    r2ssa::SsaArtifact::for_decompile_with(
        &[block],
        r2ssa::DecompileInputs {
            arch: Some(&r2ssa::Arch::new(arch)),
            function_interface: Some(function),
            conventions: Some(conventions),
            call_site_interfaces: vec![call],
            ..Default::default()
        },
    )
    .expect("prepared")
}

/// `f()` writes entry.sp-8 twice, the first write read back as an address, and entry.sp-16 twice,
/// each read back by a plain store.
fn slots_written_twice() -> r2ssa::SsaArtifact {
    let storage = |offset| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    let function = r2ssa::SourceFunctionInterface::new_exact(
        b"slots-written-twice".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [],
        r2ssa::SourceFunctionReturn::Void,
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(storage(0x30)))
    .and_then(|interface| interface.with_stack_pointer_storage(storage(0x28)))
    .expect("an exact interface");
    let mut arch = r2il::ArchSpec::new("x86-64");
    for (name, offset) in [("rax", 0x00), ("rsp", 0x28), ("rip", 0x30)] {
        arch.add_register(r2il::RegisterDef::new(name, offset, 8));
    }
    let mut block = R2ILBlock::new(0x401000, 4);
    let ram = r2il::SpaceId::Ram;
    for (index, (below, loaded)) in [(8, true), (8, false), (16, false), (16, false)]
        .into_iter()
        .enumerate()
    {
        let index = index as u64;
        let unique = |part| Varnode::unique(0x100 * (index + 1) + part, 8);
        let slot = unique(0x00);
        block.push(R2ILOp::IntSub {
            dst: slot.clone(),
            a: Varnode::register(0x28, 8),
            b: Varnode::constant(below, 8),
        });
        block.push(R2ILOp::Load {
            dst: unique(0x10),
            space: ram,
            addr: Varnode::constant(0x2000 + 8 * index, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Store {
            space: ram,
            addr: slot.clone(),
            val: unique(0x10),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Load {
            dst: unique(0x20),
            space: ram,
            addr: slot,
            ordering: r2il::AccessOrdering::Plain,
        });
        let read = match loaded {
            true => unique(0x30),
            false => unique(0x20),
        };
        if loaded {
            block.push(R2ILOp::Load {
                dst: read.clone(),
                space: ram,
                addr: unique(0x20),
                ordering: r2il::AccessOrdering::Plain,
            });
        }
        block.push(R2ILOp::Store {
            space: ram,
            addr: Varnode::constant(0x3000 + 8 * index, 8),
            val: read,
            ordering: r2il::AccessOrdering::Plain,
        });
    }
    block.push(R2ILOp::Return {
        target: Varnode::register(0x30, 8),
    });
    r2ssa::SsaArtifact::for_decompile_with_interface(
        &[block],
        Some(&r2ssa::Arch::new(arch)),
        function,
    )
    .expect("prepared")
}

/// A promoted slot has a type only where every write to it is declared at that one type (D876).
#[test]
fn a_slot_is_typed_only_where_every_write_declares_one_type() {
    let source = slots_written_twice();
    let writes = |offset: i64| {
        (source.graph().values.iter())
            .filter(|value| {
                let slot = (value.canonical_storage.as_ref()).and_then(r2ssa::promoted_slot_offset);
                slot == Some(offset) && source.graph().def_inst(value.id).is_some()
            })
            .map(|value| value.id)
            .collect::<Vec<_>>()
    };
    let solved = crate::function_facts::SolvedFunction::of(&source, &BTreeMap::new(), 64);
    let rows = crate::ParameterTypes::default();
    let seeds = super::CTypeSeeds::of(&source, &solved, &rows);
    let projection = r2ssa::MachineProjection::from_artifact(&source).expect("projected");
    let types = CTypeFacts::of(
        &source,
        &seeds,
        &super::FormalClasses::default(),
        &projection,
    );
    let declared = |offset| {
        (writes(offset).into_iter())
            .map(|value| types.entry(value).and_then(CTypeEntry::declared_type))
            .collect::<Vec<_>>()
    };
    let unproven = crate::unproven_parameter(64);
    assert_eq!(
        declared(-8),
        [Some(unproven.clone()), Some(unproven.clone())]
    );
    assert_eq!(
        declared(-16),
        [Some(unproven.clone()), Some(unproven.clone())]
    );
    assert_eq!(
        types.slot_types(&source),
        BTreeMap::from([(-8, unproven.clone()), (-16, unproven)]),
        "no declaration types either slot"
    );
}

/// The fact of `calling` with the callee's first slot typed `ty` on `basis`, and the formal's row.
fn called(ty: CTypeLike, basis: Basis, row: Option<crate::SlotType>) -> (ValueId, CTypeFacts) {
    let source = calling();
    let site = *source
        .certificates()
        .callsites
        .keys()
        .next()
        .expect("the call");
    let signature = crate::FunctionType {
        return_type: CTypeLike::Void,
        params: vec![ty],
        result_basis: basis,
        bases: vec![basis],
        variadic: false,
    };
    let solved = crate::function_facts::SolvedFunction::of(
        &source,
        &BTreeMap::from([(site, signature)]),
        64,
    );
    let mut rows = crate::ParameterTypes::over(vec![r2ssa::body_boundary::SlotId(0)]);
    if let Some(row) = row {
        rows.set(0, crate::ParameterType::stated(row));
    }
    let formal = source.facts().boundaries.parameters[&0]
        .value()
        .expect("rdi arrives");
    let seeds = super::CTypeSeeds::of(&source, &solved, &rows);
    let projection = r2ssa::MachineProjection::from_artifact(&source).expect("projected");
    let formals = super::FormalClasses::default();
    (
        formal,
        CTypeFacts::of(&source, &seeds, &formals, &projection),
    )
}

#[test]
fn a_callee_row_types_the_argument_on_its_basis() {
    let basis_of = |(formal, facts): (ValueId, CTypeFacts)| {
        let entry = facts.entry(formal).expect("the formal's entry").clone();
        (entry.basis, entry.spelled)
    };
    // The row reaches the formal's solve class and no other value's.
    let (_, facts) = called(char_pointer(), Basis::Declared, None);
    let rows = (facts.entries().iter())
        .filter(|entry| entry.basis.basis().is_some())
        .count();
    assert_eq!(rows, 1, "{:?}", facts.entries());
    let cited = basis_of(called(char_pointer(), Basis::Declared, None));
    assert_eq!(cited, (CTypeBasis::CitedRow, Some(char_pointer())));
    let dwarf = basis_of(called(CTypeLike::i64(), Basis::DebugInfo, None));
    assert_eq!(dwarf, (CTypeBasis::Dwarf, Some(CTypeLike::i64())));
    // A width-only basis states no C type; the solve's pointer is then the body's.
    let solved = basis_of(called(CTypeLike::u64(), Basis::Solved, None));
    assert_eq!(
        solved.0,
        CTypeBasis::ClassAtWidth(ClassAtWidthCause::Unstated)
    );
    let read = basis_of(called(char_pointer(), Basis::CarrierWidth, None));
    assert_eq!(
        read,
        (CTypeBasis::Body(Basis::Solved), Some(char_pointer()))
    );
}

#[test]
fn a_formal_row_types_the_formal_on_its_basis() {
    let width_only = (CTypeLike::u64(), Basis::Solved);
    let row = |ty: crate::SlotType| called(width_only.0.clone(), width_only.1, Some(ty));
    let basis_of = |(formal, facts): (ValueId, CTypeFacts)| {
        facts
            .entry(formal)
            .map(|entry| (entry.basis.clone(), entry.spelled.clone()))
    };
    let by = crate::Declaration::of_test(Basis::DebugInfo);
    let dwarf = row(crate::SlotType::declared(CTypeLike::i64(), by));
    assert_eq!(
        basis_of(dwarf),
        Some((CTypeBasis::Dwarf, Some(CTypeLike::i64())))
    );
    let read = |ty: &CTypeLike| {
        let printed = crate::PrintedType::undeclared(ty);
        row(crate::SlotType::read(printed, Basis::Certified))
    };
    let interface = CTypeBasis::Interface(Basis::Certified);
    let pointer = Some(crate::unproven_pointer());
    assert_eq!(basis_of(read(&char_pointer())), Some((interface, pointer)));
    let unstated = CTypeBasis::ClassAtWidth(ClassAtWidthCause::Unstated);
    let integer = read(&CTypeLike::i64());
    assert_eq!(
        basis_of(integer).map(|(basis, _)| basis),
        Some(unstated.clone())
    );
    // A pointer row that rests on the solve is the solve's own seed, never a second one.
    let solved = crate::SlotType::read(
        crate::PrintedType::undeclared(&char_pointer()),
        Basis::Solved,
    );
    assert_eq!(
        basis_of(row(solved)).map(|(basis, _)| basis),
        Some(unstated)
    );
}
