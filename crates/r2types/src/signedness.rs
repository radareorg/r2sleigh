use std::collections::{BTreeSet, VecDeque};

use r2ssa::dense::{DenseId, IdMap, IdSet};
use r2ssa::{SSAOp, ValueId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ScalarSignednessEvidence {
    Signed,
    Unsigned,
}

/// Recover signedness only from operations whose machine semantics distinguish
/// signed from unsigned values, then flow that evidence backward through exact
/// same-width aliases. Width alone remains deliberately neutral.
///
/// Each operation comes with whether it is an extension that states no sign:
/// a zero extension the architecture performs on a write of a register's
/// lower half (r2ssa's `Written::is_conventional_extension`), or a sign
/// extension no reader reads above its source's width. `facts` gives a
/// value's width in bytes and whether it is a literal. Linear in the operations and the aliases, plus the evidence
/// carried backward, each value moving at most twice.
pub(crate) fn infer_scalar_signedness<'a, V: DenseId + 'a>(
    operations: impl IntoIterator<Item = (&'a SSAOp<V>, bool)>,
    aliases: impl IntoIterator<Item = (V, V)>,
    returned: impl IntoIterator<Item = V>,
    facts: impl Fn(V) -> (u32, bool),
) -> IdMap<V, BTreeSet<ScalarSignednessEvidence>> {
    let operations = operations.into_iter().collect::<Vec<_>>();
    let aliases = aliases.into_iter().collect::<Vec<_>>();
    let condition_values = control_condition_values(&operations, &facts);
    let live = live_values(&operations, &aliases, returned);
    let mut reverse_edges = IdMap::<V, Vec<V>>::default();
    let mut signedness = IdMap::<V, BTreeSet<ScalarSignednessEvidence>>::default();
    let mut link = |source: V, derived: V| {
        if facts(source).0 == facts(derived).0 {
            reverse_edges
                .get_or_insert_with(derived, Vec::new)
                .push(source);
        }
    };
    let mut seed = |value: V, evidence: ScalarSignednessEvidence| {
        if !facts(value).1 {
            signedness
                .get_or_insert_with(value, BTreeSet::new)
                .insert(evidence);
        }
    };

    for (source, derived) in aliases {
        link(source, derived);
    }
    // A dead operation states nothing: `imul`'s sign extensions compute only its flags (D265).
    let operations =
        (operations.into_iter()).filter(|(op, _)| op.dst().is_none_or(|dst| live.contains(*dst)));
    for (op, neutral) in operations {
        match op {
            SSAOp::Copy { dst, src } | SSAOp::Cast { dst, src } | SSAOp::New { dst, src } => {
                link(*src, *dst);
            }
            SSAOp::Phi { dst, sources } => {
                for source in sources {
                    link(*source, *dst);
                }
            }
            SSAOp::IntZExt { src, .. } if !neutral => {
                seed(*src, ScalarSignednessEvidence::Unsigned);
            }
            SSAOp::IntSExt { src, .. } if !neutral => {
                seed(*src, ScalarSignednessEvidence::Signed);
            }
            SSAOp::IntLess { dst, a, b } | SSAOp::IntLessEqual { dst, a, b }
                if condition_values.contains(*dst) =>
            {
                seed(*a, ScalarSignednessEvidence::Unsigned);
                seed(*b, ScalarSignednessEvidence::Unsigned);
            }
            SSAOp::IntSLess { dst, a, b } | SSAOp::IntSLessEqual { dst, a, b }
                if condition_values.contains(*dst) =>
            {
                seed(*a, ScalarSignednessEvidence::Signed);
                seed(*b, ScalarSignednessEvidence::Signed);
            }
            SSAOp::IntDiv { a, b, .. } | SSAOp::IntRem { a, b, .. } => {
                seed(*a, ScalarSignednessEvidence::Unsigned);
                seed(*b, ScalarSignednessEvidence::Unsigned);
            }
            SSAOp::IntSDiv { a, b, .. } | SSAOp::IntSRem { a, b, .. } => {
                seed(*a, ScalarSignednessEvidence::Signed);
                seed(*b, ScalarSignednessEvidence::Signed);
            }
            SSAOp::IntSRight { a, .. } => seed(*a, ScalarSignednessEvidence::Signed),
            _ => {}
        }
    }

    // Each value gains at most both kinds of evidence, so it is queued at
    // most twice and the propagation ends.
    let mut ready = signedness.keys().collect::<VecDeque<_>>();
    while let Some(derived) = ready.pop_front() {
        let Some(observed) = signedness.get(derived).cloned() else {
            continue;
        };
        let Some(sources) = reverse_edges.get(derived) else {
            continue;
        };
        for source in sources {
            let entry = signedness.get_or_insert_with(*source, BTreeSet::new);
            let before = entry.len();
            entry.extend(observed.iter().copied());
            if entry.len() != before {
                ready.push_back(*source);
            }
        }
    }
    signedness
}

/// The values an effect reads (an operation with no output, a returned value) and every value they
/// are computed from through definitions and merges; each queued once, O(operations + aliases).
fn live_values<V: DenseId>(
    operations: &[(&SSAOp<V>, bool)],
    aliases: &[(V, V)],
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
        merged.get_or_insert_with(*derived, Vec::new).push(*source);
    }
    let mut pending = returned.into_iter().collect::<Vec<_>>();
    for (op, _) in operations.iter().filter(|(op, _)| op.dst().is_none()) {
        op.sources().for_each(|source| pending.push(*source));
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

/// The scalar signedness of a prepared function's values: its live graph
/// operations, with each extension that states no sign set aside (the
/// architecture's own zero extension; a sign extension read only in its
/// source's bytes, such as `imul`'s factors when only the product's low half
/// is read), plus its merges and the same-width `aliases`.
pub(crate) fn scalar_signedness_of(
    source: &r2ssa::SsaArtifact,
    aliases: impl IntoIterator<Item = (ValueId, ValueId)>,
) -> IdMap<ValueId, BTreeSet<ScalarSignednessEvidence>> {
    let graph = source.graph();
    let written = source.function().written();
    let demanded = source.facts().demanded.as_ref();
    let width = |value: ValueId| graph.value(value).map_or(0, |value| value.var.size);
    let read_only_within = |dst: ValueId, src: ValueId| {
        demanded.is_some_and(|demanded| demanded.bytes(dst) & !low_bytes(width(src)) == 0)
    };
    let operations = graph.insts.iter().filter_map(|inst| match &inst.payload {
        r2ssa::InstPayload::Op(op) => {
            let neutral = match op {
                SSAOp::IntZExt { .. } => (graph.op_for_inst(inst.id))
                    .is_some_and(|op| written.is_conventional_extension(op)),
                SSAOp::IntSExt { dst, src } => read_only_within(*dst, *src),
                _ => false,
            };
            Some((op, neutral))
        }
        r2ssa::InstPayload::Phi { .. } => None,
    });
    let merge_links = graph
        .insts
        .iter()
        .filter_map(|inst| match &inst.payload {
            r2ssa::InstPayload::Phi { .. } => inst.output.map(|output| (inst, output)),
            r2ssa::InstPayload::Op(_) => None,
        })
        .flat_map(|(inst, output)| {
            graph
                .inputs(inst.id)
                .iter()
                .map(move |input| (*input, output))
        });
    let returned = (source.certificates().returns.iter())
        .flat_map(|certificate| std::iter::once(certificate.value).chain(certificate.high));
    infer_scalar_signedness(operations, merge_links.chain(aliases), returned, |value| {
        graph.value(value).map_or((0, false), |value| {
            (value.var.size, value.var.constant_bits().is_some())
        })
    })
}

/// Bit `b` set for each of a value's `size` bytes.
const fn low_bytes(size: u32) -> u64 {
    if size >= 64 {
        u64::MAX
    } else {
        (1u64 << size) - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2ssa::{SSAVar, SsaArtifact};

    /// The evidence for named operations, interned the way a function's
    /// value table interns them; `conventional` marks every zero extension
    /// as the architecture's.
    fn infer(
        operations: &[SSAOp],
        aliases: &[(&SSAVar, &SSAVar)],
        conventional: bool,
    ) -> impl Fn(&SSAVar) -> Option<BTreeSet<ScalarSignednessEvidence>> + use<> {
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
        let inferred = infer_scalar_signedness(
            operations
                .iter()
                .map(|(op, conventional)| (op, *conventional)),
            aliases,
            observed.collect::<Vec<_>>(),
            |id| {
                let var = table.var(id);
                (var.size, var.is_const())
            },
        );
        move |var| inferred.get(table.id_of(var)?).cloned()
    }

    #[test]
    fn exact_alias_propagates_extension_signedness_to_source() {
        let source = SSAVar::new("source", 1, 1);
        let reload = SSAVar::new("reload", 1, 1);
        let operations = [SSAOp::IntZExt {
            dst: SSAVar::new("wide", 1, 4),
            src: reload.clone(),
        }];

        let inferred = infer(&operations, &[(&source, &reload)], false);

        assert_eq!(
            inferred(&source),
            Some(BTreeSet::from([ScalarSignednessEvidence::Unsigned]))
        );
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

        assert_eq!(
            inferred(&value),
            Some(BTreeSet::from([
                ScalarSignednessEvidence::Signed,
                ScalarSignednessEvidence::Unsigned,
            ]))
        );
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
        assert_eq!(
            infer(&operations, &[], false)(&value),
            Some(BTreeSet::from([ScalarSignednessEvidence::Unsigned]))
        );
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

        assert_eq!(
            inferred(&value),
            Some(BTreeSet::from([ScalarSignednessEvidence::Unsigned]))
        );
    }

    #[test]
    fn dead_unsigned_flag_does_not_type_signed_branch_operands() {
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

        assert_eq!(inferred(&value), None);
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
        let dead = infer_scalar_signedness(ops.clone(), [], [], |id| {
            let var = table.var(id);
            (var.size, var.is_const())
        });
        assert_eq!(dead.get(value), None);
        let live = infer_scalar_signedness(ops, [], [product], |id| {
            let var = table.var(id);
            (var.size, var.is_const())
        });
        assert_eq!(
            live.get(value),
            Some(&BTreeSet::from([ScalarSignednessEvidence::Signed]))
        );
    }

    #[test]
    fn a_neutral_extension_seeds_nothing_and_a_phi_carries_what_its_merge_reads() {
        let (narrow, merged) = (SSAVar::new("narrow", 1, 4), SSAVar::new("merged", 1, 4));
        let extended = |var: &SSAVar| SSAOp::IntSExt {
            dst: SSAVar::new("wide", 1, 8),
            src: var.clone(),
        };
        let phi = SSAOp::Phi {
            dst: merged.clone(),
            sources: vec![narrow.clone()],
        };
        let signed = Some(BTreeSet::from([ScalarSignednessEvidence::Signed]));
        assert_eq!(infer(&[extended(&narrow)], &[], true)(&narrow), None);
        assert_eq!(
            infer(&[phi, extended(&merged)], &[], false)(&narrow),
            signed
        );
    }

    #[test]
    fn low_bytes_sets_one_bit_per_byte() {
        let masks = [0, 1, 2, 4, 8, 64].map(low_bytes);
        assert_eq!(masks, [0, 0b1, 0b11, 0xf, 0xff, u64::MAX]);
    }

    /// `rax = SEXT(edi) * SEXT(esi)`, read whole as the result, or only in its low half
    /// (`ZEXT(SUBPIECE(product, 0))`, the architecture's own extension), or through a
    /// narrower zero extension that is no convention's.
    fn multiplied(read: &str) -> (SsaArtifact, [ValueId; 2]) {
        let mut arch = r2il::ArchSpec::new("x86-64");
        for (name, offset, size) in [("RAX", 0, 8), ("RIP", 8, 8), ("RSP", 16, 8)] {
            arch.add_register(r2il::RegisterDef::new(name, offset, size));
        }
        for (name, offset) in [("EDI", 0x38), ("ESI", 0x30)] {
            arch.add_register(r2il::RegisterDef::new(name, offset, 4));
        }
        let register = |offset| r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let interface = r2ssa::SourceFunctionInterface::new_exact(
            format!("multiplied-{read}").into_bytes(),
            r2source::ConventionId::SysVAmd64,
            [],
            r2ssa::SourceFunctionReturn::Register {
                storage: register(0),
            },
            [],
        )
        .and_then(|interface| interface.with_return_address_storage(register(8)))
        .and_then(|interface| interface.with_stack_pointer_storage(register(16)))
        .expect("an exact interface");
        let (unique, rax) = (r2il::Varnode::unique, r2il::Varnode::register(0, 8));
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        for (dst, offset) in [(0x100, 0x38), (0x108, 0x30)] {
            block.push(r2il::R2ILOp::IntSExt {
                dst: unique(dst, 8),
                src: r2il::Varnode::register(offset, 4),
            });
        }
        let product = |dst| r2il::R2ILOp::IntMult {
            dst,
            a: unique(0x100, 8),
            b: unique(0x108, 8),
        };
        let narrow = |width| r2il::R2ILOp::Subpiece {
            dst: unique(0x118, width),
            src: unique(0x110, 8),
            offset: 0,
        };
        let widened = |width| r2il::R2ILOp::IntZExt {
            dst: rax.clone(),
            src: unique(0x118, width),
        };
        match read {
            "whole" => block.push(product(rax.clone())),
            "low half" => {
                block.push(product(unique(0x110, 8)));
                block.push(narrow(4));
                block.push(widened(4));
            }
            _ => {
                block.push(product(unique(0x110, 8)));
                block.push(narrow(2));
                block.push(widened(2));
            }
        }
        block.push(r2il::R2ILOp::Return {
            target: r2il::Varnode::register(8, 8),
        });
        let artifact = SsaArtifact::for_decompile_with_interface(
            &[block],
            Some(&r2ssa::Arch::from(arch)),
            interface,
        )
        .expect("a prepared function");
        let graph = artifact.graph();
        let factors = (graph.insts.iter()).filter_map(|inst| match &inst.payload {
            r2ssa::InstPayload::Op(SSAOp::IntSExt { src, .. }) => Some(src),
            _ => None,
        });
        let factors = factors
            .copied()
            .collect::<Vec<_>>()
            .try_into()
            .expect("two factors");
        (artifact, factors)
    }

    #[test]
    fn a_sign_extension_read_only_in_its_source_bytes_states_no_sign() {
        let evidence = |read| {
            let (artifact, factors) = multiplied(read);
            let inferred = scalar_signedness_of(&artifact, []);
            factors.map(|factor| inferred.get(factor).cloned())
        };
        let signed = Some(BTreeSet::from([ScalarSignednessEvidence::Signed]));
        assert_eq!(evidence("whole"), [signed.clone(), signed.clone()]);
        assert_eq!(evidence("low half"), [None, None]);
        assert_eq!(evidence("low quarter"), [None, None]);
    }

    #[test]
    fn only_the_architectures_zero_extension_is_set_aside() {
        let zero_extended = |read| {
            let (artifact, _) = multiplied(read);
            let graph = artifact.graph();
            let inferred = scalar_signedness_of(&artifact, []);
            let src = (graph.insts.iter()).find_map(|inst| match &inst.payload {
                r2ssa::InstPayload::Op(SSAOp::IntZExt { src, .. }) => Some(src),
                _ => None,
            });
            inferred.get(*src.expect("a zero extension")).cloned()
        };
        let unsigned = Some(BTreeSet::from([ScalarSignednessEvidence::Unsigned]));
        assert_eq!(zero_extended("low half"), None);
        assert_eq!(zero_extended("low quarter"), unsigned);
    }
}
