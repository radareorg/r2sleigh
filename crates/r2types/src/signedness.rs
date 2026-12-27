//! What each operation states of the values it reads: a sign, and a class (D265, B4).

use r2ssa::dense::{DenseId, IdMap, IdSet};
use r2ssa::{SSAOp, ValueId};

use crate::class_evidence::Evidence;

/// What the operations whose machine semantics tell a signed value, an unsigned one, an integer, or
/// a float from any other state of their operands. Width alone states nothing.
///
/// Each operation comes with whether it is an extension that proves no sign: a zero one the
/// architecture performs on a write of a register's lower half (`Written::is_conventional_extension`),
/// or a sign one only a product's low bytes read (`SsaArtifact::extends_a_factor`). `facts` gives a value's width in bytes and whether it
/// is a literal; `pointer_bytes` is a data pointer's width. Linear in the operations and the links.
pub(crate) fn operation_evidence<'a, V: DenseId + 'a>(
    operations: impl IntoIterator<Item = (&'a SSAOp<V>, bool)>,
    links: impl IntoIterator<Item = (V, V)>,
    returned: impl IntoIterator<Item = V>,
    pointer_bytes: u32,
    facts: impl Fn(V) -> (u32, bool),
) -> IdMap<V, Evidence> {
    const SIGNED: Evidence = Evidence::SIGNED.join(Evidence::INTEGER);
    const UNSIGNED: Evidence = Evidence::UNSIGNED.join(Evidence::INTEGER);
    let operations = operations.into_iter().collect::<Vec<_>>();
    let condition_values = control_condition_values(&operations, &facts);
    let live = live_values(&operations, links, returned);
    let mut stated = IdMap::<V, Evidence>::default();
    let mut seed = |value: V, evidence: Evidence| {
        if evidence != Evidence::NONE && !facts(value).1 {
            let held = stated.get_or_insert_with(value, Evidence::default);
            *held = held.join(evidence);
        }
    };
    // A dead operation states nothing: `imul`'s sign extensions compute only its flags (D265).
    let operations =
        (operations.into_iter()).filter(|(op, _)| op.dst().is_none_or(|dst| live.contains(*dst)));
    for (op, conventional) in operations {
        match op {
            SSAOp::IntZExt { src, .. } if !conventional => seed(*src, UNSIGNED),
            SSAOp::IntSExt { src, .. } if conventional => {
                seed(*src, Evidence::FACTOR.join(Evidence::INTEGER))
            }
            SSAOp::IntSExt { src, .. } => seed(*src, SIGNED),
            // A compare's sign is proof where a branch reads it (D265), its class wherever it is read.
            SSAOp::IntLess { dst, a, b } | SSAOp::IntLessEqual { dst, a, b } => {
                let sign = match condition_values.contains(*dst) {
                    true => Evidence::UNSIGNED,
                    false => Evidence::WEAK_UNSIGNED,
                };
                // A pointer is ordered unsigned too, so the class is stated only below its width.
                let class = match facts(*a).0 < pointer_bytes {
                    true => Evidence::INTEGER,
                    false => Evidence::NONE,
                };
                seed(*a, sign.join(class));
                seed(*b, sign.join(class));
            }
            SSAOp::IntSLess { dst, a, b } | SSAOp::IntSLessEqual { dst, a, b } => {
                let evidence = match condition_values.contains(*dst) {
                    true => SIGNED,
                    false => Evidence::WEAK_SIGNED.join(Evidence::INTEGER),
                };
                seed(*a, evidence);
                seed(*b, evidence);
            }
            SSAOp::IntDiv { a, b, .. } | SSAOp::IntRem { a, b, .. } => {
                seed(*a, UNSIGNED);
                seed(*b, UNSIGNED);
            }
            SSAOp::IntSDiv { a, b, .. } | SSAOp::IntSRem { a, b, .. } => {
                seed(*a, SIGNED);
                seed(*b, SIGNED);
            }
            SSAOp::IntSRight { a, .. } => seed(*a, SIGNED),
            // The conversion reads an integer whose sign it does not name in C's terms.
            SSAOp::Int2Float { src, .. } => seed(*src, Evidence::INTEGER),
            op if op.float_op().is_some_and(r2il::FloatOp::reads_float) => {
                op.sources()
                    .for_each(|source| seed(*source, Evidence::FLOAT));
            }
            _ => {}
        }
    }
    stated
}

/// The values an effect, a return or a float operation reads, and every value they are computed
/// from through definitions and merges; each queued once, O(operations + aliases).
fn live_values<V: DenseId>(
    operations: &[(&SSAOp<V>, bool)],
    aliases: impl IntoIterator<Item = (V, V)>,
    returned: impl IntoIterator<Item = V>,
) -> IdSet<V> {
    let mut definitions = IdMap::<V, usize>::default();
    let mut merged = IdMap::<V, Vec<V>>::default();
    for (index, (op, _)) in operations.iter().enumerate() {
        if let Some(dst) = op.dst() {
            definitions.get_or_insert_with(*dst, || index);
        }
    }
    for (source, derived) in aliases {
        merged.get_or_insert_with(derived, Vec::new).push(source);
    }
    let mut pending = returned.into_iter().collect::<Vec<_>>();
    for (op, _) in operations {
        match op.dst() {
            None => op.sources().for_each(|source| pending.push(*source)),
            // No integer flag is computed in floats, so its result is read though the return is open.
            Some(dst) if op.float_op().is_some() => pending.push(*dst),
            Some(_) => {}
        }
    }
    let mut live = IdSet::default();
    while let Some(value) = pending.pop() {
        if !live.insert(value) {
            continue;
        }
        pending.extend(merged.get(value).into_iter().flatten().copied());
        if let Some((op, _)) = definitions.get(value).map(|index| operations[*index]) {
            op.sources().for_each(|source| pending.push(*source));
        }
    }
    live
}

/// The values a conditional branch tests, and every value they carry the
/// test from through a copy, a merge or boolean logic: one worklist from
/// the branches back through the definitions, each value queued once.
fn control_condition_values<V: DenseId>(
    operations: &[(&SSAOp<V>, bool)],
    facts: &impl Fn(V) -> (u32, bool),
) -> IdSet<V> {
    let mut definitions = IdMap::<V, usize>::default();
    for (index, (op, _)) in operations.iter().enumerate() {
        if let Some(dst) = op.dst() {
            definitions.get_or_insert_with(*dst, || index);
        }
    }
    let mut values = IdSet::default();
    let mut pending = operations
        .iter()
        .filter_map(|(op, _)| match op {
            SSAOp::CBranch { cond, .. } => Some(*cond),
            _ => None,
        })
        .collect::<Vec<_>>();
    while let Some(value) = pending.pop() {
        if !values.insert(value) {
            continue;
        }
        let Some((op, _)) = definitions.get(value).map(|index| operations[*index]) else {
            continue;
        };
        if !condition_carrier_op(op, facts) {
            continue;
        }
        op.sources().for_each(|source| {
            if !facts(*source).1 && !values.contains(*source) {
                pending.push(*source);
            }
        });
    }
    values
}

fn condition_carrier_op<V: Copy>(op: &SSAOp<V>, facts: &impl Fn(V) -> (u32, bool)) -> bool {
    matches!(
        op,
        SSAOp::Copy { .. }
            | SSAOp::Cast { .. }
            | SSAOp::New { .. }
            | SSAOp::Phi { .. }
            | SSAOp::BoolNot { .. }
            | SSAOp::BoolAnd { .. }
            | SSAOp::BoolOr { .. }
            | SSAOp::BoolXor { .. }
            | SSAOp::IntEqual { .. }
            | SSAOp::IntNotEqual { .. }
    ) || matches!(
        op,
        SSAOp::IntAnd { dst, .. } | SSAOp::IntOr { dst, .. } | SSAOp::IntXor { dst, .. }
            if facts(*dst).0 == 1
    )
}

/// [`operation_evidence`] of a prepared function's own operations, live through `links`.
pub(crate) fn operation_evidence_of(
    source: &r2ssa::SsaArtifact,
    links: impl IntoIterator<Item = (ValueId, ValueId)>,
) -> IdMap<ValueId, Evidence> {
    let graph = source.graph();
    let written = source.function().written();
    let operations = graph.insts.iter().filter_map(|inst| match &inst.payload {
        r2ssa::InstPayload::Op(op) => Some((
            op,
            match op {
                SSAOp::IntSExt { .. } => source.extends_a_factor(inst.id),
                _ => (graph.op_for_inst(inst.id))
                    .is_some_and(|op| written.is_conventional_extension(op)),
            },
        )),
        r2ssa::InstPayload::Phi { .. } => None,
    });
    let returned = (source.certificates().returns.iter())
        .flat_map(|certificate| std::iter::once(certificate.value).chain(certificate.high));
    let pointer_bytes = source
        .machine_context()
        .memory_model()
        .default_address_bits()
        / 8;
    operation_evidence(operations, links, returned, pointer_bytes, |value| {
        graph.value(value).map_or((0, false), |value| {
            (value.var.size, value.var.constant_bits().is_some())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2ssa::SSAVar;

    /// The evidence for named operations, interned the way a function's
    /// value table interns them; `conventional` marks every zero extension
    /// as the architecture's.
    fn infer(
        operations: &[SSAOp],
        aliases: &[(&SSAVar, &SSAVar)],
        conventional: bool,
    ) -> impl Fn(&SSAVar) -> Option<Evidence> + use<> {
        let mut table = r2ssa::ValueTable::default();
        let operations = operations
            .iter()
            .map(|op| (op.map(&mut |var| table.intern(var)), conventional))
            .collect::<Vec<_>>();
        let aliases = aliases
            .iter()
            .map(|(source, derived)| (table.intern(source), table.intern(derived)))
            .collect::<Vec<_>>();
        let observed = (operations.iter()).filter_map(|(op, _)| op.dst().copied());
        let mut inferred = operation_evidence(
            operations
                .iter()
                .map(|(op, conventional)| (op, *conventional)),
            aliases.iter().copied(),
            observed.collect::<Vec<_>>(),
            8,
            |id| {
                let var = table.var(id);
                (var.size, var.is_const())
            },
        );
        let mut sources = IdMap::default();
        for (source, derived) in aliases {
            (sources.get_or_insert_with(derived, Vec::new)).push((source, ()));
        }
        let mut ready = inferred.keys().collect();
        crate::class_evidence::carry_back(&mut inferred, &sources, &mut ready, |held, more, ()| {
            held.join(more)
        });
        move |var| inferred.get(table.id_of(var)?).copied()
    }

    const SIGNED: Evidence = Evidence::SIGNED.join(Evidence::INTEGER);
    const UNSIGNED: Evidence = Evidence::UNSIGNED.join(Evidence::INTEGER);

    #[test]
    fn exact_alias_propagates_extension_signedness_to_source() {
        let source = SSAVar::new("source", 1, 1);
        let reload = SSAVar::new("reload", 1, 1);
        let operations = [SSAOp::IntZExt {
            dst: SSAVar::new("wide", 1, 4),
            src: reload.clone(),
        }];

        let inferred = infer(&operations, &[(&source, &reload)], false);

        assert_eq!(inferred(&source), Some(UNSIGNED));
    }

    #[test]
    fn conflicting_machine_semantics_remain_explicit() {
        let value = SSAVar::new("value", 1, 1);
        let operations = [
            SSAOp::IntZExt {
                dst: SSAVar::new("unsigned_wide", 1, 4),
                src: value.clone(),
            },
            SSAOp::IntSExt {
                dst: SSAVar::new("signed_wide", 1, 4),
                src: value.clone(),
            },
        ];

        let inferred = infer(&operations, &[], false);

        assert_eq!(inferred(&value), Some(SIGNED.join(UNSIGNED)));
    }

    /// A zero extension r2ssa says the architecture performs -- a write of
    /// a register's lower half zeroing the rest -- is no evidence about the
    /// value written; the same extension written by the program is.
    #[test]
    fn a_conventional_zero_extension_is_not_unsigned_evidence() {
        let value = SSAVar::new("loaded", 1, 4);
        let operations = [SSAOp::IntZExt {
            dst: SSAVar::new("RAX", 1, 8),
            src: value.clone(),
        }];

        assert_eq!(infer(&operations, &[], true)(&value), None);
        assert_eq!(infer(&operations, &[], false)(&value), Some(UNSIGNED));
    }

    #[test]
    fn unsigned_compare_reaching_branch_types_its_operands() {
        let value = SSAVar::new("value", 1, 8);
        let carry = SSAVar::new("carry", 1, 1);
        let condition = SSAVar::new("condition", 1, 1);
        let operations = [
            SSAOp::IntLessEqual {
                dst: carry.clone(),
                a: value.clone(),
                b: SSAVar::new("bound", 1, 8),
            },
            SSAOp::Copy {
                dst: condition.clone(),
                src: carry,
            },
            SSAOp::CBranch {
                target: SSAVar::constant(0x2000, 8),
                cond: condition,
            },
        ];

        let inferred = infer(&operations, &[], false);

        assert_eq!(inferred(&value), Some(Evidence::UNSIGNED));
    }

    #[test]
    fn unread_unsigned_flag_does_not_type_signed_branch_operands() {
        let value = SSAVar::new("value", 1, 8);
        let operations = [
            SSAOp::IntLessEqual {
                dst: SSAVar::new("dead_carry", 1, 1),
                a: value.clone(),
                b: SSAVar::new("bound", 1, 8),
            },
            SSAOp::IntSLess {
                dst: SSAVar::new("negative", 1, 1),
                a: SSAVar::new("difference", 1, 8),
                b: SSAVar::constant(0, 8),
            },
            SSAOp::CBranch {
                target: SSAVar::constant(0x2000, 8),
                cond: SSAVar::new("negative", 1, 1),
            },
        ];

        let inferred = infer(&operations, &[], false);

        assert_eq!(inferred(&value), Some(Evidence::WEAK_UNSIGNED));
    }

    /// x86's three-operand `imul` sign-extends both factors only to compute its overflow flag; a
    /// flag nothing reads leaves the factor unsigned by no operation (D265).
    #[test]
    fn a_dead_flag_computation_seeds_no_sign() {
        let mut table = r2ssa::ValueTable::default();
        let mut id = |var: SSAVar| table.intern(&var);
        let (value, wide, product) = (
            id(SSAVar::new("EAX", 1, 4)),
            id(SSAVar::new("wide", 1, 8)),
            id(SSAVar::new("OF", 1, 8)),
        );
        let operations = [
            SSAOp::IntSExt {
                dst: wide,
                src: value,
            },
            SSAOp::IntMult {
                dst: product,
                a: wide,
                b: wide,
            },
        ];
        let ops = operations.iter().map(|op| (op, false));
        let dead = operation_evidence(ops.clone(), [], [], 8, |id| {
            let var = table.var(id);
            (var.size, var.is_const())
        });
        assert_eq!(dead.get(value), None);
        let live = operation_evidence(ops, [], [product], 8, |id| {
            let var = table.var(id);
            (var.size, var.is_const())
        });
        assert_eq!(live.get(value), Some(&SIGNED));
    }

    /// A conversion to float nothing certified reads still proves its operand an integer, and
    /// `ucvtf`'s zero extension its sign.
    #[test]
    fn an_unread_conversion_to_float_proves_an_integer() {
        let (value, wide) = (SSAVar::new("w0", 1, 4), SSAVar::new("wide", 1, 8));
        let mut table = r2ssa::ValueTable::default();
        let mut id = |var: &SSAVar| table.intern(var);
        let operations = [
            SSAOp::IntZExt {
                dst: id(&wide),
                src: id(&value),
            },
            SSAOp::Int2Float {
                dst: id(&SSAVar::new("d1", 1, 8)),
                src: id(&wide),
            },
        ];
        let (value, wide) = (id(&value), id(&wide));
        let ops = operations.iter().map(|op| (op, false));
        let stated = operation_evidence(ops, [], [], 8, |id| (table.var(id).size, false));
        assert_eq!(stated.get(value), Some(&UNSIGNED));
        assert_eq!(stated.get(wide), Some(&Evidence::INTEGER));
    }

    /// A compare no branch reads proves no sign (D265) and still proves an integer, except an
    /// unsigned one as wide as a pointer: pointers are ordered unsigned too.
    #[test]
    fn an_unread_compare_proves_an_integer_and_no_sign() {
        let value = |size| SSAVar::new("value", 1, size);
        let bound = |size| SSAVar::new("bound", 1, size);
        let dst = SSAVar::new("flag", 1, 1);
        let signed = |size| SSAOp::IntSLess {
            dst: dst.clone(),
            a: value(size),
            b: bound(size),
        };
        let unsigned = |size| SSAOp::IntLess {
            dst: dst.clone(),
            a: value(size),
            b: bound(size),
        };
        let below = Evidence::WEAK_SIGNED.join(Evidence::INTEGER);
        let above = Evidence::WEAK_UNSIGNED;
        // A literal operand is no value a sign types.
        let literal = SSAVar::constant(9, 4);
        let against = SSAOp::IntSLess {
            dst: dst.clone(),
            a: value(4),
            b: literal.clone(),
        };
        assert_eq!(infer(&[against], &[], false)(&literal), None);
        for (op, size, expected) in [
            (signed(8), 8, Some(below)),
            (signed(4), 4, Some(below)),
            (unsigned(4), 4, Some(above.join(Evidence::INTEGER))),
            (unsigned(8), 8, Some(above)),
        ] {
            let inferred = infer(&[op], &[], false);
            assert_eq!(inferred(&value(size)), expected, "{size}");
            assert_eq!(inferred(&bound(size)), expected, "{size}");
        }
    }

    /// An operation only a signed integer has proves both facts of each value it reads so, and a
    /// merge hands them to its sources.
    #[test]
    fn a_signed_operation_proves_a_signed_integer_through_a_merge() {
        let var = |name: &str| SSAVar::new(name, 1, 8);
        let signed = Some(SIGNED);
        let (dst, a, b) = (var("dst"), var("merged"), var("other"));
        let (entry, step) = (var("entry"), var("step"));
        let divide = SSAOp::IntSDiv {
            dst: dst.clone(),
            a: a.clone(),
            b: b.clone(),
        };
        let shift = SSAOp::IntSRight {
            dst,
            a: a.clone(),
            b: b.clone(),
        };
        for (op, amount) in [(divide, signed), (shift, None)] {
            let inferred = infer(&[op], &[(&entry, &a), (&step, &a)], false);
            for name in ["merged", "entry", "step"] {
                assert_eq!(inferred(&var(name)), signed, "{name}");
            }
            assert_eq!(inferred(&b), amount);
        }
    }

    /// A conversion from an integer states one; an operation that reads a float states a float, and
    /// a conversion to an integer states nothing of the integer it writes.
    #[test]
    fn a_conversion_states_the_class_of_what_it_reads() {
        let (dst, src) = (SSAVar::new("dst", 1, 8), SSAVar::new("src", 1, 8));
        let operand = |op: SSAOp| infer(&[op], &[], false)(&src);
        let to_float = SSAOp::Int2Float {
            dst: dst.clone(),
            src: src.clone(),
        };
        let to_integer = SSAOp::Float2Int {
            dst: dst.clone(),
            src: src.clone(),
        };
        let inferred = infer(std::slice::from_ref(&to_integer), &[], false);
        assert_eq!(inferred(&dst), None);
        assert_eq!(operand(to_float), Some(Evidence::INTEGER));
        assert_eq!(operand(to_integer), Some(Evidence::FLOAT));
    }
}
