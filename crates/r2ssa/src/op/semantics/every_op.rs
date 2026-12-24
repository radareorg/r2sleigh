//! One property per column over every `R2ILOp` variant against what r2il states of it (OPSEM-7);
//! `variants` lists every variant, so a new variant fails to compile here.
use super::*;
use proptest::prelude::*;
use r2il::eval::AccessKind;
use r2il::{AtomicAccess, AtomicUpdate, BlockStop, BlockTransferKind, R2ILOp, Varnode};

/// The operands one generated op draws from: distinct registers, then the knobs of its variant.
#[derive(Debug, Clone)]
struct Knobs {
    sizes: [u32; 6],
    space: SpaceId,
    ordering: MemoryOrdering,
    fetch: AtomicFetchOp,
    kind: BlockTransferKind,
    result: bool,
    output: bool,
    userop: u32,
}

fn reg(knobs: &Knobs, slot: usize) -> Varnode {
    Varnode::register(0x100 + 0x10 * slot as u64, knobs.sizes[slot])
}

/// How many variants `R2ILOp` has. The one or-pattern lists each, so a variant added to the
/// enum fails to compile here until [`build`] is taught it.
macro_rules! listed {
    ($op:expr; $($pattern:pat),+ $(,)?) => {{
        match $op {
            $($pattern)|+ => {}
        }
        [$(stringify!($pattern)),+].len()
    }};
}

fn variants() -> usize {
    use R2ILOp::*;
    listed!(&R2ILOp::Nop;
        Copy { .. }, Load { .. }, Store { .. }, BlockTransfer(_), Fence { .. }, ClearExclusive,
        LoadLinked { .. }, StoreConditional { .. }, Atomic(_), IndivisibleAccess,
        LoadGuarded { .. }, StoreGuarded { .. }, IntAdd { .. }, IntSub { .. }, IntMult { .. },
        IntDiv { .. }, IntSDiv { .. }, IntRem { .. }, IntSRem { .. }, IntNegate { .. },
        IntCarry { .. }, IntSCarry { .. }, IntSBorrow { .. }, IntAnd { .. }, IntOr { .. },
        IntXor { .. }, IntNot { .. }, IntLeft { .. }, IntRight { .. }, IntSRight { .. },
        IntEqual { .. }, IntNotEqual { .. }, IntLess { .. }, IntSLess { .. }, IntLessEqual { .. },
        IntSLessEqual { .. }, IntZExt { .. }, IntSExt { .. }, BoolNot { .. }, BoolAnd { .. },
        BoolOr { .. }, BoolXor { .. }, Piece { .. }, Subpiece { .. }, PopCount { .. },
        Lzcount { .. }, Branch { .. }, CBranch { .. }, BranchInd { .. }, Call { .. },
        CallInd { .. }, Return { .. }, FloatAdd { .. }, FloatSub { .. }, FloatMult { .. },
        FloatDiv { .. }, FloatNeg { .. }, FloatAbs { .. }, FloatSqrt { .. }, FloatCeil { .. },
        FloatFloor { .. }, FloatRound { .. }, FloatNaN { .. }, FloatEqual { .. },
        FloatNotEqual { .. }, FloatLess { .. }, FloatLessEqual { .. }, Int2Float { .. },
        Float2Int { .. }, FloatFloat { .. }, Trunc { .. }, CallOther { .. }, Nop, Unimplemented,
        CpuId { .. }, Breakpoint, Multiequal { .. }, Indirect { .. }, PtrAdd { .. },
        PtrSub { .. }, SegmentOp { .. }, New { .. }, Cast { .. }, Extract { .. }, Insert { .. },
        Select { .. },
    )
}

/// What every family's constructor draws from `knobs`.
struct Operands {
    dst: Varnode,
    a: Varnode,
    b: Varnode,
    target: Varnode,
    space: SpaceId,
    ordering: MemoryOrdering,
    /// A comparison writes one byte and an extension widens: the lowering validates both.
    flag: Varnode,
    wide: Varnode,
    narrow: Varnode,
}

fn operands(knobs: &Knobs) -> Operands {
    Operands {
        dst: reg(knobs, 0),
        a: reg(knobs, 1),
        b: reg(knobs, 2),
        target: Varnode::ram(0x2000, 8),
        space: knobs.space,
        ordering: knobs.ordering,
        flag: Varnode::register(0x100, 1),
        wide: Varnode::register(0x100, 16),
        narrow: Varnode::register(0x110, knobs.sizes[1].min(8)),
    }
}

macro_rules! binary {
    ($variant:ident, $dst:ident, $a:ident, $b:ident) => {
        $variant {
            dst: $dst,
            a: $a,
            b: $b,
        }
    };
}

macro_rules! compare {
    ($variant:ident, $flag:ident, $a:ident, $b:ident) => {
        $variant {
            dst: $flag,
            a: $a,
            b: $b,
        }
    };
}

macro_rules! unary {
    ($variant:ident, $dst:ident, $a:ident) => {
        $variant { dst: $dst, src: $a }
    };
}

/// The variant at `index`, its operands drawn from `knobs`; `None` past the last.
fn build(index: usize, knobs: &Knobs) -> Option<R2ILOp> {
    memory(index, knobs, operands(knobs))
        .or_else(|| integer(index, knobs, operands(knobs)))
        .or_else(|| control(index, operands(knobs)))
        .or_else(|| float(index, operands(knobs)))
        .or_else(|| special(index, knobs, operands(knobs)))
}

/// A memory access or ordering.
fn memory(index: usize, knobs: &Knobs, o: Operands) -> Option<R2ILOp> {
    use R2ILOp::*;
    let r = |slot| reg(knobs, slot);
    let Operands {
        dst,
        a,
        b,
        space,
        ordering,
        ..
    } = o;
    Some(match index {
        0 => unary!(Copy, dst, a),
        1 => Load {
            dst,
            space,
            addr: a,
        },
        2 => Store {
            space,
            addr: a,
            val: b,
        },
        3 => BlockTransfer(Box::new(r2il::BlockTransfer {
            space,
            kind: knobs.kind,
            destination: a,
            source: b,
            count: r(3),
            direction: r(4),
            element_size: 1 + knobs.sizes[5] % 8,
            answer: knobs.result.then_some(dst),
        })),
        4 => Fence { ordering },
        5 => ClearExclusive,
        6 => LoadLinked {
            dst,
            space,
            addr: a,
            ordering,
        },
        7 => StoreConditional {
            result: knobs.result.then_some(dst),
            space,
            addr: a,
            val: b,
            ordering,
        },
        8 => atomic(knobs, operands(knobs), r(3)),
        9 => IndivisibleAccess,
        10 => LoadGuarded {
            dst,
            space,
            addr: a,
            guard: b,
            ordering,
        },
        11 => StoreGuarded {
            space,
            addr: a,
            val: b,
            guard: r(3),
            ordering,
        },
        _ => return None,
    })
}

/// An atomic access: a fetch-op where `knobs.output`, else a compare-exchange.
fn atomic(knobs: &Knobs, o: Operands, replacement: Varnode) -> R2ILOp {
    let Operands {
        dst,
        space,
        a,
        b,
        ordering,
        ..
    } = o;
    R2ILOp::Atomic(Box::new(AtomicAccess {
        dst,
        space,
        addr: a,
        update: if knobs.output {
            AtomicUpdate::Fetch {
                op: knobs.fetch,
                operand: b,
            }
        } else {
            AtomicUpdate::CompareExchange {
                expected: b,
                replacement,
            }
        },
        ordering,
    }))
}

/// An integer, boolean or bit operation.
fn integer(index: usize, knobs: &Knobs, o: Operands) -> Option<R2ILOp> {
    use R2ILOp::*;
    let Operands {
        dst,
        a,
        b,
        flag,
        wide,
        narrow,
        ..
    } = o;
    Some(match index {
        12 => binary!(IntAdd, dst, a, b),
        13 => binary!(IntSub, dst, a, b),
        14 => binary!(IntMult, dst, a, b),
        15 => binary!(IntDiv, dst, a, b),
        16 => binary!(IntSDiv, dst, a, b),
        17 => binary!(IntRem, dst, a, b),
        18 => binary!(IntSRem, dst, a, b),
        19 => unary!(IntNegate, dst, a),
        20 => binary!(IntCarry, dst, a, b),
        21 => binary!(IntSCarry, dst, a, b),
        22 => binary!(IntSBorrow, dst, a, b),
        23 => binary!(IntAnd, dst, a, b),
        24 => binary!(IntOr, dst, a, b),
        25 => binary!(IntXor, dst, a, b),
        26 => unary!(IntNot, dst, a),
        27 => binary!(IntLeft, dst, a, b),
        28 => binary!(IntRight, dst, a, b),
        29 => binary!(IntSRight, dst, a, b),
        30 => compare!(IntEqual, flag, a, b),
        31 => compare!(IntNotEqual, flag, a, b),
        32 => compare!(IntLess, flag, a, b),
        33 => compare!(IntSLess, flag, a, b),
        34 => compare!(IntLessEqual, flag, a, b),
        35 => compare!(IntSLessEqual, flag, a, b),
        36 => IntZExt {
            dst: wide,
            src: narrow,
        },
        37 => IntSExt {
            dst: wide,
            src: narrow,
        },
        38 => unary!(BoolNot, dst, a),
        39 => binary!(BoolAnd, dst, a, b),
        40 => binary!(BoolOr, dst, a, b),
        41 => binary!(BoolXor, dst, a, b),
        42 => Piece { dst, hi: a, lo: b },
        43 => Subpiece {
            dst,
            src: a,
            offset: knobs.sizes[5] % 4,
        },
        44 => unary!(PopCount, dst, a),
        45 => unary!(Lzcount, dst, a),
        _ => return None,
    })
}

/// A branch, call or return.
fn control(index: usize, o: Operands) -> Option<R2ILOp> {
    use R2ILOp::*;
    let Operands { a, target, .. } = o;
    Some(match index {
        46 => Branch { target },
        47 => CBranch { target, cond: a },
        48 => BranchInd { target: a },
        49 => Call { target },
        50 => CallInd { target: a },
        51 => Return { target: a },
        _ => return None,
    })
}

/// A floating-point operation.
fn float(index: usize, o: Operands) -> Option<R2ILOp> {
    use R2ILOp::*;
    let Operands { dst, a, b, .. } = o;
    Some(match index {
        52 => binary!(FloatAdd, dst, a, b),
        53 => binary!(FloatSub, dst, a, b),
        54 => binary!(FloatMult, dst, a, b),
        55 => binary!(FloatDiv, dst, a, b),
        56 => unary!(FloatNeg, dst, a),
        57 => unary!(FloatAbs, dst, a),
        58 => unary!(FloatSqrt, dst, a),
        59 => unary!(FloatCeil, dst, a),
        60 => unary!(FloatFloor, dst, a),
        61 => unary!(FloatRound, dst, a),
        62 => unary!(FloatNaN, dst, a),
        63 => binary!(FloatEqual, dst, a, b),
        64 => binary!(FloatNotEqual, dst, a, b),
        65 => binary!(FloatLess, dst, a, b),
        66 => binary!(FloatLessEqual, dst, a, b),
        67 => unary!(Int2Float, dst, a),
        68 => unary!(Float2Int, dst, a),
        69 => unary!(FloatFloat, dst, a),
        70 => unary!(Trunc, dst, a),
        _ => return None,
    })
}

/// A user operation, machine state, a merge or a pointer form.
fn special(index: usize, knobs: &Knobs, o: Operands) -> Option<R2ILOp> {
    use R2ILOp::*;
    let r = |slot| reg(knobs, slot);
    let Operands { dst, a, b, .. } = o;
    Some(match index {
        71 => CallOther {
            output: knobs.output.then_some(dst),
            userop: knobs.userop,
            inputs: vec![a, b],
        },
        72 => Nop,
        73 => Unimplemented,
        74 => CpuId { dst },
        75 => Breakpoint,
        76 => Multiequal {
            dst,
            inputs: vec![a, b],
        },
        77 => Indirect {
            dst,
            src: a,
            indirect: b,
        },
        78 => PtrAdd {
            dst,
            base: a,
            index: b,
            element_size: knobs.sizes[5],
        },
        79 => PtrSub {
            dst,
            base: a,
            index: b,
            element_size: knobs.sizes[5],
        },
        80 => SegmentOp {
            dst,
            segment: a,
            offset: b,
        },
        81 => unary!(New, dst, a),
        82 => unary!(Cast, dst, a),
        83 => Extract {
            dst,
            src: a,
            position: b,
        },
        84 => Insert {
            dst,
            src: a,
            value: b,
            position: r(3),
        },
        85 => Select {
            dst,
            cond: a,
            if_true: b,
            if_false: r(3),
        },
        _ => return None,
    })
}

/// The op lowered alone (a control op ends its block, any other is followed by a return). The
/// builder refuses a lifted `Multiequal`, whose SSA face is the `Phi` it would build.
fn lowered(op: &R2ILOp) -> SSAOp<crate::SSAVar> {
    if let R2ILOp::Multiequal { dst, inputs } = op {
        let var = |varnode: &Varnode| {
            crate::SSAVar::new(format!("r{:x}", varnode.offset), 1, varnode.size)
        };
        return SSAOp::Phi {
            dst: var(dst),
            sources: inputs.iter().map(var).collect(),
        };
    }
    let mut block = r2il::R2ILBlock::new(0x1000, 4);
    block.push(op.clone());
    if !op.is_control_flow() {
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
    }
    let function = crate::SSAFunction::from_blocks_raw(&[block], None).expect("it builds");
    let ops: Vec<_> = (function.named_blocks().into_iter())
        .flat_map(|block| block.ops().to_vec())
        .collect();
    let lowered = if op.is_control_flow() {
        ops.last()
    } else {
        ops.iter().rev().nth(1)
    };
    lowered.cloned().expect("the operation lowers")
}

fn knobs() -> impl Strategy<Value = Knobs> {
    let space = prop_oneof![
        Just(SpaceId::Ram),
        Just(SpaceId::Register),
        Just(SpaceId::Unique),
        any::<u32>().prop_map(SpaceId::Custom),
    ];
    let ordering = prop_oneof![
        Just(MemoryOrdering::Relaxed),
        Just(MemoryOrdering::Acquire),
        Just(MemoryOrdering::Release),
        Just(MemoryOrdering::AcqRel),
        Just(MemoryOrdering::SeqCst),
        Just(MemoryOrdering::Unknown),
    ];
    let fetch = prop_oneof![
        Just(AtomicFetchOp::Add),
        Just(AtomicFetchOp::Sub),
        Just(AtomicFetchOp::And),
        Just(AtomicFetchOp::Or),
        Just(AtomicFetchOp::Xor),
        Just(AtomicFetchOp::Swap),
        Just(AtomicFetchOp::SignedMax),
        Just(AtomicFetchOp::SignedMin),
        Just(AtomicFetchOp::UnsignedMax),
        Just(AtomicFetchOp::UnsignedMin),
    ];
    let stop = prop_oneof![Just(BlockStop::Equal), Just(BlockStop::Unequal)];
    let kind = prop_oneof![
        Just(BlockTransferKind::Move),
        Just(BlockTransferKind::Fill),
        stop.clone().prop_map(BlockTransferKind::Scan),
        stop.prop_map(BlockTransferKind::Compare),
    ];
    let size = prop_oneof![Just(1u32), Just(2), Just(4), Just(8), Just(16)];
    // One width per op: the lowering validates that a binary op's operands agree.
    let sizes =
        (size, 0u32..64).prop_map(|(width, knob)| [width, width, width, width, width, knob]);
    (
        sizes,
        space,
        ordering,
        fetch,
        kind,
        any::<bool>(),
        any::<bool>(),
        any::<u32>(),
    )
        .prop_map(
            |(sizes, space, ordering, fetch, kind, result, output, userop)| Knobs {
                sizes,
                space,
                ordering,
                fetch,
                kind,
                result,
                output,
                userop,
            },
        )
}

#[test]
fn built_variants_cover_the_enum() {
    let knobs = Knobs {
        sizes: [8; 6],
        space: SpaceId::Ram,
        ordering: MemoryOrdering::SeqCst,
        fetch: AtomicFetchOp::Add,
        kind: BlockTransferKind::Move,
        result: true,
        output: true,
        userop: 0,
    };
    // Each index builds a variant no other index builds, so `variants()` indices cover them all.
    let mut seen = Vec::new();
    for index in 0..variants() {
        let op = build(index, &knobs).expect("every index builds a variant");
        let kind = std::mem::discriminant(&op);
        assert!(!seen.contains(&kind), "{op:?} is built twice");
        seen.push(kind);
    }
    assert!(build(variants(), &knobs).is_none());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Memory: the table states a read, a write and an address exactly where r2il's
    /// `memory_accesses` does, in its space; it places nothing r2il leaves unplaced.
    #[test]
    fn the_memory_column_is_what_r2il_accesses(index in 0..variants(), knobs in knobs()) {
        let op = build(index, &knobs).expect("in range");
        let ssa = lowered(&op);
        let semantics = ssa.semantics();
        let kinds = |kind| op.memory_accesses().any(|access| access.kind == kind);
        prop_assert_eq!(semantics.memory.states_read(), kinds(AccessKind::Read), "{:?}", op);
        prop_assert_eq!(semantics.memory.states_write(), kinds(AccessKind::Write), "{:?}", op);
        // One stated address per distinct address r2il accesses through, in its space and width.
        let mut accessed: Vec<_> = op.memory_accesses().map(|access| (access.addr, access.space)).collect();
        accessed.dedup();
        let addresses: Vec<_> = (semantics.memory.stated().into_iter())
            .flat_map(MemoryEffect::addresses)
            .map(|(addr, space)| (addr.size, space))
            .collect();
        let accessed_spaces: Vec<_> = accessed.iter().map(|(addr, space)| (addr.size, *space)).collect();
        prop_assert_eq!(addresses, accessed_spaces, "{:?}", op);
        if let Some(cell) = semantics.memory.stated().and_then(MemoryEffect::cell) {
            prop_assert!(op.memory_accesses().all(|access| !access.repeated && access.size == cell.width.size), "{:?}", op);
        }
        let repeated = op.memory_accesses().any(|access| access.repeated);
        prop_assert_eq!(matches!(semantics.memory.stated(), Some(MemoryEffect::Block(_))), repeated, "{:?}", op);
        prop_assert_eq!(semantics.memory.writes_unstated(), op.writes_unstated(), "{:?}", op);
        if op.writes_unstated() {
            prop_assert!(semantics.memory.stated().is_none(), "{:?}", op);
        }
    }

    /// Registers: an unstated read or write is r2il's `reads_unstated` / `writes_unstated`.
    #[test]
    fn the_register_column_is_what_r2il_states(index in 0..variants(), knobs in knobs()) {
        let op = build(index, &knobs).expect("in range");
        let ssa = lowered(&op);
        let semantics = ssa.semantics();
        prop_assert_eq!(
            semantics.registers.reads == RegisterReads::Unstated,
            op.reads_unstated(),
            "{:?}", op
        );
        if op.writes_unstated() && !matches!(op, R2ILOp::CallOther { output: Some(_), .. }) {
            prop_assert_eq!(semantics.registers.writes, RegisterWrites::Unstated, "{:?}", op);
        }
    }

    /// Control (OPSEM-1): an op r2il calls control flow transfers, returns or traps; one whose
    /// writes r2il leaves unstated is `Unlisted`, never `Falls`; every other op falls through.
    #[test]
    fn the_control_column_is_what_r2il_states(index in 0..variants(), knobs in knobs()) {
        let op = build(index, &knobs).expect("in range");
        let ssa = lowered(&op);
        let semantics = ssa.semantics();
        let expected = match (op.is_control_flow(), op.writes_unstated()) {
            (true, _) => "leaves",
            (false, true) => "unlisted",
            (false, false) => "falls",
        };
        let stated = match semantics.control {
            ControlEffect::Transfer(_)
            | ControlEffect::Switch { .. }
            | ControlEffect::Return { .. }
            | ControlEffect::Trap => "leaves",
            ControlEffect::Unlisted => "unlisted",
            ControlEffect::Falls => "falls",
        };
        prop_assert_eq!(stated, expected, "{:?}", op);
        let transfer = ssa.transfer().map(|transfer| (transfer.direct, transfer.call));
        let r2il = op.transfer().map(|transfer| (transfer.direct, transfer.call));
        prop_assert_eq!(transfer, r2il, "{:?}", op);
    }

    /// Faults (OPSEM-2): an op r2il says accesses memory faults on its access; a division on a
    /// zero divisor; an op whose memory the table cannot place states none; only the rest never.
    #[test]
    fn the_faults_column_never_claims_never_for_an_access(index in 0..variants(), knobs in knobs()) {
        let op = build(index, &knobs).expect("in range");
        let ssa = lowered(&op);
        let semantics = ssa.semantics();
        let divides = matches!(
            op,
            R2ILOp::IntDiv { .. } | R2ILOp::IntSDiv { .. } | R2ILOp::IntRem { .. } | R2ILOp::IntSRem { .. }
        );
        let expected = if op.memory_accesses().next().is_some() {
            Faults::OnAccess
        } else if divides {
            Faults::OnZeroDivisor
        } else if semantics.memory.stated().is_none() {
            Faults::Unstated
        } else {
            Faults::Never
        };
        prop_assert_eq!(semantics.faults, expected, "{:?}", op);
        prop_assert!(!semantics.is_pure() || semantics.faults == Faults::Never, "{:?}", op);
    }

    /// Value (D863): an op states a flow exactly when it defines an output, and a flow that
    /// names operands names only operands the op reads.
    #[test]
    fn the_value_column_flows_from_the_ops_own_operands(index in 0..variants(), knobs in knobs()) {
        let op = build(index, &knobs).expect("in range");
        let ssa = lowered(&op);
        let semantics = ssa.semantics();
        prop_assert_eq!(matches!(semantics.value, ValueFlow::None), ssa.dst().is_none(), "{:?}", op);
        let named: Vec<&crate::SSAVar> = match semantics.value {
            ValueFlow::Copy(src) | ValueFlow::Restored(src) | ValueFlow::Negation(src) => vec![src],
            ValueFlow::Resize { src, .. } => vec![src],
            ValueFlow::Choice(sources) => sources.iter().collect(),
            ValueFlow::Either { a, b }
            | ValueFlow::Sum { a, b, .. }
            | ValueFlow::Difference { a, b, .. }
            | ValueFlow::Mask { a, b }
            | ValueFlow::Product { a, b }
            | ValueFlow::Shift { a, b } => vec![a, b],
            ValueFlow::None
            | ValueFlow::Fragment
            | ValueFlow::Arithmetic
            | ValueFlow::Test
            | ValueFlow::Loaded
            | ValueFlow::Opaque => Vec::new(),
        };
        let reads: Vec<&crate::SSAVar> = ssa.sources().collect();
        for operand in named {
            prop_assert!(reads.contains(&operand), "{:?} names {:?}", op, operand);
        }
    }
}
