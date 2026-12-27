//! Merges that nothing observes.
//!
//! A lifted body merges every storage live across a join, so an exit block ends
//! up holding a phi for each condition-code bit and each Sleigh temporary that
//! happened to be written on either side. A twelve-instruction function produces
//! forty-nine of them, twenty-four at one loop header, and every rule that has to
//! decide what a loop carries, what deserves a name, or what the output owes has
//! to look at all of them and reject the ones that mean nothing.
//!
//! Removing them was not previously safe to attempt, because "nothing reads this"
//! was not a question the SSA could answer: the value a function returns has no
//! reader in its own body either. With [`crate::liveout`] saying what leaves
//! through the calling convention, the question is answerable, and the ordinary
//! answer applies -- a value is observed if something with an effect depends on
//! it, and a merge no observation depends on is not part of the program.
//!
//! This reports what it found rather than editing the function, and that is not
//! caution: the symbolic executor propagates machine state through merges, so a
//! merge no value observation depends on can still be the only thing telling the
//! executor what a register holds at a loop head. Removing them outright loses a
//! VM dispatch summary that depended on exactly such a merge. Two consumers hold
//! different and both-correct views of the same function, so the set is published
//! for the rules that reason about candidates and the function is left alone for
//! the rules that simulate it.

use std::collections::BTreeSet;

use crate::graph::{InstId, SsaGraph, UseSite, ValueId};
use crate::liveout::FunctionLiveOut;
use crate::obligation::{
    SemanticInstructionState, SemanticObligationInventory, SemanticObligationKind,
};
use crate::semantic::{PreparedFunctionFacts, SourceBoundaryFacts, SourceCallArgumentValue};

/// Which merges no observation depends on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeadPhis {
    values: crate::dense::IdSet<ValueId>,
    /// Complete pure value domain on which no program observation depends.
    ///
    /// This includes dead merge inputs such as an entry condition-code value,
    /// not only the merge outputs. Outputs of effectful operations are kept out
    /// even when nobody consumes their result: the operation still owes its
    /// memory/control/call occurrence.
    unobserved_values: crate::dense::IdSet<ValueId>,
    unobserved_insts: crate::dense::IdSet<InstId>,
    unobserved_uses: BTreeSet<UseSite>,
    /// Whether some live merge has an arm no path reads (ROADMAP D214): where none has, a reader
    /// asks nothing per arm.
    unread_arms: bool,
}

/// Values with positive evidence that the program observes them.
///
/// This is deliberately not the complement of [`DeadPhis::unobserved_values`].
/// An unsupported instruction can prevent a value from being proven dead, but
/// that uncertainty is refusal evidence, not positive proof that the source
/// program reads the value. Consumers such as interface recovery may make a
/// positive claim only from this narrower certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProvenProgramObservations {
    values: crate::dense::IdSet<ValueId>,
    /// The bytes of each observed value some observation reaches.
    bytes: crate::dense::IdMap<ValueId, ByteMask>,
    /// The value through which each observed value was reached, so a claim
    /// that something is observed can name the observation it rests on.
    parents: crate::dense::IdMap<ValueId, ValueId>,
    /// Why each root is one: the obligation that reads it, or the return.
    roots: crate::dense::IdMap<ValueId, String>,
    /// Values an instruction no rule models may read: not observed, and not proven dead either.
    unmodelled: crate::dense::IdSet<ValueId>,
}

pub(crate) use crate::bytes::ByteMask;

impl ProvenProgramObservations {
    /// Close `returned` (each at the bytes a caller reads) and the non-refusal obligations over
    /// def-use beside the calls `beside` names, whose arguments root nothing (cold-closure §1).
    pub(crate) fn find_beside(
        graph: &SsaGraph,
        returned: &[(ValueId, ByteMask)],
        facts: &PreparedFunctionFacts,
        machine_context: Option<&crate::SourceMachineContext>,
        beside: &dyn Fn(InstId) -> bool,
    ) -> Option<Self> {
        if !facts.obligations.is_complete() {
            return None;
        }
        let lanes = HeldArgumentLanes::of(facts, machine_context);
        let mut roots = crate::dense::IdMap::default();
        let mut masks = crate::dense::IdMap::<ValueId, ByteMask>::default();
        for &(value, demand) in returned {
            roots.get_or_insert_with(value, || "return".to_string());
            let joined = masks.get(value).map_or(demand, |known| known.union(demand));
            masks.insert(value, joined);
        }
        for obligation in facts.obligations.obligations().values() {
            let argument = obligation.id.kind == SemanticObligationKind::CallArgument;
            if !obligation.id.kind.is_positive_observation_root()
                || argument && obligation.source.graph_inst().is_some_and(beside)
            {
                continue;
            }
            for input in obligation.inputs.iter().copied() {
                roots.get_or_insert_with(input, || format!("{:?}", obligation.id));
                let mask = lanes.mask(obligation, input);
                let joined = masks.get(input).map_or(mask, |known| known.union(mask));
                masks.insert(input, joined);
            }
        }
        let roots_masked = (roots.keys()).map(|value| {
            let mask = masks.get(value).copied().unwrap_or(ByteMask::All);
            (value, mask, crate::edge_fold::ALL)
        });
        // An arm no path reads is found only where some block's fold drops an in-edge (D214).
        let closure = match facts.obligations.narrows() {
            true => crate::bytes::closure_under(graph, roots_masked),
            false => {
                crate::bytes::closure_of(graph, roots_masked.map(|(value, mask, _)| (value, mask)))
            }
        };
        // What an unmodelled instruction, or a call nothing bounds, reads, and what those values
        // depend on (D434). O(V + E).
        let unbounded = (facts.boundaries.calls.values())
            .filter(|boundary| boundary.may_read_unlisted() && !beside(boundary.at))
            .flat_map(|boundary| graph.call_boundary_reads(boundary.at));
        let unmodelled = (facts.obligations.unmodelled().iter())
            .chain(unbounded)
            .flat_map(|inst| graph.inputs(inst).iter().copied())
            .collect::<Vec<_>>();
        let unmodelled = match unmodelled.is_empty() {
            true => crate::dense::IdSet::default(),
            false => crate::bytes::closure(graph, unmodelled).values,
        };
        Some(Self {
            values: closure.values,
            bytes: closure.bytes,
            parents: closure.parents,
            roots,
            unmodelled,
        })
    }

    /// Whether nothing reads `value`: no observation depends on it, and no instruction whose
    /// semantics no rule models may. The complement of `contains` proves nothing (ROADMAP D327).
    pub(crate) fn proven_unread(&self, value: ValueId) -> bool {
        !self.values.contains(value) && !self.unmodelled.contains(value)
    }

    /// `proven_unread` of `bytes` alone: no observation reaches one of them (OR30, D760).
    pub(crate) fn proven_unread_bytes(&self, value: ValueId, bytes: ByteMask) -> bool {
        let seen = match self.values.contains(value) {
            true => self.observed_bytes(value).unwrap_or(ByteMask::All),
            false => ByteMask::NONE,
        };
        !self.unmodelled.contains(value) && seen.intersection(bytes).is_empty()
    }

    pub(crate) fn contains(&self, value: ValueId) -> bool {
        self.values.contains(value)
    }

    /// The bytes of a value some observation reaches.
    pub(crate) fn observed_bytes(&self, value: ValueId) -> Option<ByteMask> {
        self.bytes.get(value).copied()
    }

    /// How many of a value's least significant bytes some observation
    /// reaches, through the most significant one; `None` for a value
    /// nothing observes or one observed past the bytes a mask can name.
    pub(crate) fn observed_extent_bytes(&self, value: ValueId) -> Option<u32> {
        self.bytes.get(value)?.extent_bytes()
    }

    /// The chain of values from the root that observes `value` down to it.
    pub(crate) fn witness(&self, value: ValueId) -> (Option<&str>, Vec<ValueId>) {
        let mut chain = vec![value];
        let mut current = value;
        while let Some(parent) = self.parents.get(current) {
            chain.push(*parent);
            current = *parent;
        }
        chain.reverse();
        (self.roots.get(current).map(String::as_str), chain)
    }
}

/// The bytes of each register argument its call reads (`register_read_bytes`, D283), sorted by
/// `(value, index, storage)`; O(arguments log).
struct HeldArgumentLanes(Vec<((ValueId, u32, crate::CanonicalStorageId), ByteMask)>);

impl HeldArgumentLanes {
    fn of(
        facts: &PreparedFunctionFacts,
        machine_context: Option<&crate::SourceMachineContext>,
    ) -> Self {
        let mut lanes = Vec::new();
        for boundary in facts.boundaries.calls.values() {
            let identity = (facts.call_sites.by_id.get(&boundary.call_site))
                .and_then(|site| site.raw_identity);
            let reads = (machine_context.zip(identity)).and_then(|(context, identity)| {
                let reads = context.call_reads(Some(identity.instruction()))?;
                Some((context, reads, context.call_site_interface(identity)))
            });
            for argument in &boundary.arguments {
                let (
                    SourceCallArgumentValue::Value(value),
                    crate::semantic::CallBoundarySlot::Register { index, storage },
                ) = (argument.value, argument.slot)
                else {
                    continue;
                };
                let bytes = (reads.as_ref()).and_then(|(context, reads, interface)| {
                    crate::semantic::register_read_bytes(reads, context, *interface, storage)
                });
                lanes.push((
                    (value, index, storage),
                    bytes.map_or(ByteMask::All, ByteMask::whole),
                ));
            }
        }
        lanes.sort_unstable_by_key(|(key, _)| *key);
        // One argument handed to two calls is read at the wider of their lanes.
        lanes.dedup_by(|later, kept| {
            let same = later.0 == kept.0;
            if same {
                kept.1 = kept.1.union(later.1);
            }
            same
        });
        Self(lanes)
    }

    /// The bytes of `input` one observation root reads: a held argument's lane, else all.
    fn mask(&self, obligation: &crate::obligation::SemanticObligation, input: ValueId) -> ByteMask {
        use crate::obligation::SemanticObligationComponent;
        let SemanticObligationComponent::RegisterSlot { index, storage } = obligation.id.component
        else {
            return ByteMask::All;
        };
        if obligation.id.kind != SemanticObligationKind::CallArgument {
            return ByteMask::All;
        }
        let key = (input, index, storage);
        (self.0.binary_search_by_key(&key, |(key, _)| *key))
            .map_or(ByteMask::All, |found| self.0[found].1)
    }
}

/// The roots read however their block is entered: the live outputs, each parameter's entry value
/// (a rendered variable whether or not the body reads it) and each argument a call is passed.
fn entered_roots(
    live_out: &FunctionLiveOut,
    boundaries: &SourceBoundaryFacts,
) -> crate::dense::IdSet<ValueId> {
    let mut roots = crate::dense::IdSet::from_iter(live_out.iter());
    roots.extend((boundaries.parameters.values()).filter_map(|parameter| parameter.value()));
    for boundary in boundaries.calls.values() {
        for argument in &boundary.arguments {
            if let SourceCallArgumentValue::Value(value) = argument.value
                && !boundary.ignores(argument)
            {
                roots.insert(value);
            }
        }
    }
    roots
}

impl DeadPhis {
    /// Find the merges nothing observes, following what observation depends on.
    pub fn find(
        graph: &SsaGraph,
        live_out: &FunctionLiveOut,
        facts: &PreparedFunctionFacts,
    ) -> Self {
        Self::find_from(graph, live_out, &facts.obligations, &facts.boundaries)
    }

    /// The same answer, from the two fact tables it actually reads.
    ///
    /// Fact collection itself needs this set: a rule that asks whether the
    /// program reads a value must ask it before the certificates that depend
    /// on the answer are formed, and both inputs are complete by then.
    pub(crate) fn find_from(
        graph: &SsaGraph,
        live_out: &FunctionLiveOut,
        obligations: &SemanticObligationInventory,
        boundaries: &SourceBoundaryFacts,
    ) -> Self {
        // The obligation inventory is the canonical answer to whether an
        // instruction is observable. In particular, exact ABI call arguments
        // are boundary inputs rather than graph inputs, so reconstructing the
        // answer here from opcodes would silently delete their producers.
        if !obligations.is_complete() {
            return Self::default();
        }
        // A live merge an obligation names is read only on the in-edges the inventory found a
        // path reads (ROADMAP D214); every other root is read however its block is entered.
        let mut owed = crate::dense::IdSet::default();
        for obligation in obligations.obligations().values() {
            owed.extend(obligation.inputs.iter().copied());
        }
        let read_under = |value: ValueId| match graph.def_inst(value) {
            Some(inst) => obligations.read_under(inst),
            None => crate::edge_fold::ALL,
        };
        let roots = entered_roots(live_out, boundaries);
        // Whatever an observation depends on is observed, transitively. The walk
        // is over the graph's own instruction inputs, so it visits each edge once.
        let owed = (owed.iter()).map(|value| (value, ByteMask::All, read_under(value)));
        let roots = (roots.iter())
            .map(|value| (value, ByteMask::All, crate::edge_fold::ALL))
            .chain(owed);
        let closure = match obligations.narrows() {
            true => crate::bytes::closure_under(graph, roots),
            false => crate::bytes::closure_of(graph, roots.map(|(value, bytes, _)| (value, bytes))),
        };
        let observed = &closure.values;

        let unobserved_values = graph
            .values
            .iter()
            .filter(|value| {
                // A constant has no definition to elide; it is spelled where read.
                value.var.constant_bits().is_none()
                    && !observed.contains(value.id)
                    && graph
                        .def_inst(value.id)
                        .and_then(|inst| obligations.state_of(inst))
                        .is_none_or(|state| state == SemanticInstructionState::ProvenDead)
            })
            .map(|value| value.id)
            .collect();
        let unobserved_uses = match obligations.narrows() {
            true => closure.unread_arms(graph).collect::<BTreeSet<_>>(),
            false => BTreeSet::new(),
        };
        let mut dead = Self {
            unobserved_values,
            unread_arms: !unobserved_uses.is_empty(),
            unobserved_uses,
            ..Self::default()
        };
        for inst in &graph.insts {
            // An operation the inventory proved dead and that produces no value
            // is unobserved too. Only outputs were asked about, so a store that
            // owes nothing -- the write half of a memory round trip is the
            // case -- was never marked, and the renderer went on to lower it
            // and ask for an operand the plan had already elided.
            let proven_dead_effect = inst.output.is_none()
                && obligations
                    .state_of(inst.id)
                    .is_some_and(|state| state == SemanticInstructionState::ProvenDead);
            if !proven_dead_effect
                && !inst
                    .output
                    .is_some_and(|output| dead.unobserved_values.contains(output))
            {
                continue;
            }
            dead.unobserved_insts.insert(inst.id);
            dead.unobserved_uses
                .extend((0..graph.inputs(inst.id).len()).map(|input_idx| UseSite {
                    inst: inst.id,
                    input_idx,
                }));
        }
        for inst in &graph.insts {
            if matches!(inst.payload, crate::graph::InstPayload::Phi { .. })
                && inst
                    .output
                    .is_some_and(|value| dead.unobserved_values.contains(value))
            {
                dead.values.insert(inst.output.expect("checked phi output"));
            }
        }
        dead.report_values_observed_only_through_dead_merges(
            graph,
            live_out,
            obligations,
            observed,
        );
        dead
    }

    /// Name a value this analysis calls observed and also renders unreachable.
    ///
    /// A value whose every graph use sits inside an instruction the same walk
    /// proved unobserved has no occurrence any rendering can own, so the plan
    /// binds a cell the seal then demands and nothing can fill. It is reached
    /// from a root rather than through its uses, and which root decides whether
    /// the obligation's inputs are wrong or the merge is not dead.
    fn report_values_observed_only_through_dead_merges(
        &self,
        graph: &SsaGraph,
        live_out: &FunctionLiveOut,
        obligations: &SemanticObligationInventory,
        observed: &crate::dense::IdSet<ValueId>,
    ) {
        if !r2il::refusal_evidence::traces("observed-through-dead-merge") {
            return;
        }
        for value in &graph.values {
            if self.unobserved_values.contains(value.id) {
                continue;
            }
            let uses = graph.use_sites(value.id);
            if uses.is_empty()
                || !uses
                    .iter()
                    .all(|site| self.unobserved_insts.contains(site.inst))
            {
                continue;
            }
            let rooted_by = obligations
                .obligations()
                .values()
                .filter(|obligation| obligation.inputs.contains(&value.id))
                .map(|obligation| {
                    format!(
                        "{:?}/{}",
                        obligation.id.kind,
                        obligation.id.instruction.spelled(graph)
                    )
                })
                .collect::<Vec<_>>();
            let definition = graph
                .def_inst(value.id)
                .and_then(|inst| obligations.instruction_for_inst(graph, inst));
            let definition_state = definition.map(|instruction| format!("{:?}", instruction.state));
            let own_obligations = definition
                .map(|instruction| {
                    (obligations.owned(&instruction))
                        .map(|obligation| {
                            let id = obligation.id;
                            format!(
                                "{:?}/{:?}/{}",
                                id.kind,
                                id.component,
                                id.instruction.spelled(graph)
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let definition_site = graph.def_inst(value.id).map(|inst| {
                (
                    inst,
                    graph.walk_start(inst),
                    graph.inst(inst).map(|inst| format!("{:?}", inst.payload)),
                )
            });
            r2il::refusal_evidence!(
                "observed-through-dead-merge",
                "{:?} keeps a cell while every one of its {} uses is inside an unobserved merge; in_observed_closure={} live_out={} definition_state={definition_state:?} definition={definition_site:?} own_obligations={own_obligations:?} obligations={rooted_by:?}",
                value.id,
                uses.len(),
                observed.contains(value.id),
                live_out.contains(value.id)
            );
        }
    }

    pub fn contains(&self, value: ValueId) -> bool {
        self.values.contains(value)
    }

    pub fn iter(&self) -> impl Iterator<Item = ValueId> + '_ {
        self.values.iter()
    }

    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Every pure value outside the transitive observation slice.
    pub const fn unobserved_values(&self) -> &crate::dense::IdSet<ValueId> {
        &self.unobserved_values
    }

    /// Every pure definition whose output is in [`Self::unobserved_values`].
    pub const fn unobserved_insts(&self) -> &crate::dense::IdSet<InstId> {
        &self.unobserved_insts
    }

    /// Whether a path reads arm `input_idx` of the live merge `inst`: every arm where no fold
    /// drops an in-edge, with no lookup.
    pub fn arm_read(&self, inst: InstId, input_idx: usize) -> bool {
        !self.unread_arms || !self.unobserved_uses.contains(&UseSite { inst, input_idx })
    }

    /// Complete input-use domain of [`Self::unobserved_insts`].
    pub const fn unobserved_uses(&self) -> &BTreeSet<UseSite> {
        &self.unobserved_uses
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CanonicalStorageId, CanonicalStorageSpace, SSAFunction};
    use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, SpaceId, Varnode};

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode::new(SpaceId::Register, offset, size)
    }

    fn return_storages() -> [CanonicalStorageId; 1] {
        [CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset: 0,
            size: 8,
        }]
    }

    fn arch() -> crate::Arch {
        crate::Arch::new(arch_spec())
    }

    fn arch_spec() -> ArchSpec {
        let mut arch = ArchSpec::new("x86-64");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("RAX", 0, 8));
        arch.add_register(RegisterDef::new("RCX", 8, 8));
        arch.add_register(RegisterDef::new("RDX", 16, 8));
        arch.add_register(RegisterDef::new("ZF", 0x206, 1));
        arch.add_register(RegisterDef::new("RIP", 0x288, 8));
        arch
    }

    /// A diamond that merges one effect input and one dead condition code at exit.
    fn merging_function() -> SSAFunction {
        let entry = R2ILBlock {
            addr: 0x1000,
            size: 4,
            ops: vec![
                R2ILOp::IntEqual {
                    dst: reg(0x206, 1),
                    a: reg(8, 8),
                    b: Varnode::constant(0, 8),
                },
                R2ILOp::CBranch {
                    cond: reg(0x206, 1),
                    target: Varnode::constant(0x1008, 8),
                },
            ],
            ..R2ILBlock::default()
        };
        let left = R2ILBlock {
            addr: 0x1004,
            size: 4,
            ops: vec![
                R2ILOp::Copy {
                    dst: reg(0, 8),
                    src: Varnode::constant(1, 8),
                },
                R2ILOp::IntEqual {
                    dst: reg(0x206, 1),
                    a: reg(16, 8),
                    b: Varnode::constant(0, 8),
                },
                R2ILOp::Branch {
                    target: Varnode::constant(0x100c, 8),
                },
            ],
            ..R2ILBlock::default()
        };
        let right = R2ILBlock {
            addr: 0x1008,
            size: 4,
            ops: vec![
                R2ILOp::Copy {
                    dst: reg(0, 8),
                    src: Varnode::constant(2, 8),
                },
                R2ILOp::IntEqual {
                    dst: reg(0x206, 1),
                    a: reg(16, 8),
                    b: Varnode::constant(1, 8),
                },
                R2ILOp::Branch {
                    target: Varnode::constant(0x100c, 8),
                },
            ],
            ..R2ILBlock::default()
        };
        let exit = R2ILBlock {
            addr: 0x100c,
            size: 4,
            ops: vec![R2ILOp::Store {
                space: SpaceId::Ram,
                addr: Varnode::constant(0x2000, 8),
                val: reg(0, 8),
                ordering: r2il::AccessOrdering::Plain,
            }],
            ..R2ILBlock::default()
        };
        SSAFunction::from_blocks_with_arch(&[entry, left, right, exit], Some(&arch())).expect("ssa")
    }

    #[test]
    fn a_flag_merged_at_a_join_and_never_tested_again_is_not_part_of_the_program() {
        let func = merging_function();
        let graph = SsaGraph::from_function(&func);
        let live = FunctionLiveOut::compute(&func, &graph, &return_storages());

        let facts =
            crate::semantic::PreparedFunctionFacts::collect(&func, &graph).expect("settles");
        let dead = DeadPhis::find(&graph, &live, &facts);

        let exit = func.named_block(0x100c).expect("exit block");
        let zf = exit
            .phis()
            .iter()
            .find(|phi| phi.dst.name().eq_ignore_ascii_case("zf"))
            .and_then(|phi| graph.value_id_for_var(&phi.dst));
        assert!(
            zf.is_some_and(|value| dead.contains(value)),
            "a condition code merged and never tested is dead"
        );
        let zf = zf.expect("dead condition-code merge");
        let definition = graph
            .def_inst(zf)
            .and_then(|inst| graph.inst(inst))
            .expect("dead merge definition");
        assert!(dead.unobserved_values().contains(zf));
        assert!(dead.unobserved_insts().contains(definition.id));
        for (input_idx, input) in graph.inputs(definition.id).iter().copied().enumerate() {
            assert!(
                dead.unobserved_values().contains(input),
                "a value used only by the dead merge belongs to its pure support domain"
            );
            assert!(dead.unobserved_uses().contains(&UseSite {
                inst: definition.id,
                input_idx,
            }));
        }
    }

    #[test]
    fn the_merge_consumed_by_an_observable_effect_survives() {
        let func = merging_function();
        let graph = SsaGraph::from_function(&func);
        let live = FunctionLiveOut::compute(&func, &graph, &return_storages());

        let facts =
            crate::semantic::PreparedFunctionFacts::collect(&func, &graph).expect("settles");
        let dead = DeadPhis::find(&graph, &live, &facts);

        let exit = func.named_block(0x100c).expect("exit block");
        let rax = exit
            .phis()
            .iter()
            .find(|phi| phi.dst.name().eq_ignore_ascii_case("rax"))
            .and_then(|phi| graph.value_id_for_var(&phi.dst))
            .expect("the return register is merged at the exit");
        assert!(
            !dead.contains(rax),
            "the value written to memory is observed"
        );
        assert_eq!(graph.use_sites(rax).len(), 1, "the store owns its use site");
    }

    fn wide_arch() -> crate::Arch {
        crate::Arch::new(wide_arch_spec())
    }

    /// Registers of the widths the observation masks have to count: a word,
    /// a vector, and one wider than a mask word names.
    fn wide_arch_spec() -> ArchSpec {
        let mut arch = arch_spec();
        arch.add_register(RegisterDef::new("XMM0", 0x1200, 16));
        arch.add_register(RegisterDef::new("WIDE", 0x2000, 80));
        arch
    }

    /// What the proven observations of `ops`, followed by a return of RAX,
    /// reach of the value `register` holds on entry.
    fn observed_on_entry(ops: Vec<R2ILOp>, register: &str) -> Option<ByteMask> {
        let mut block = R2ILBlock::new(0x1000, 4);
        for op in ops {
            block.push(op);
        }
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let func = SSAFunction::from_blocks_with_arch(&[block], Some(&wide_arch())).expect("ssa");
        let graph = SsaGraph::from_function(&func);
        let live = FunctionLiveOut::compute(&func, &graph, &return_storages());
        let facts =
            crate::semantic::PreparedFunctionFacts::collect(&func, &graph).expect("settles");
        let returned = live
            .iter()
            .map(|value| (value, ByteMask::All))
            .collect::<Vec<_>>();
        let observations =
            ProvenProgramObservations::find_beside(&graph, &returned, &facts, None, &|_| false)
                .expect("complete obligations");
        let entry = graph
            .values
            .iter()
            .find(|value| {
                value.var.version == 0 && value.var.name().eq_ignore_ascii_case(register)
            })?
            .id;
        let bytes = observations.observed_bytes(entry);
        assert_eq!(
            bytes.is_some(),
            observations.contains(entry),
            "a value is observed exactly when some byte of it is"
        );
        bytes
    }

    #[test]
    fn a_slice_past_the_eighth_byte_observes_the_bytes_it_cuts() {
        // movhlps then movq: the returned word is the vector's high half.
        let high_half = observed_on_entry(
            vec![R2ILOp::Subpiece {
                dst: reg(0, 8),
                src: reg(0x1200, 16),
                offset: 8,
            }],
            "XMM0",
        );
        assert_eq!(high_half, Some(ByteMask::Bytes(0xff00)));

        // pextrd lane 3: four bytes at offset twelve, widened into the result.
        let top_lane = observed_on_entry(
            vec![
                R2ILOp::Subpiece {
                    dst: reg(8, 4),
                    src: reg(0x1200, 16),
                    offset: 12,
                },
                R2ILOp::IntZExt {
                    dst: reg(0, 8),
                    src: reg(8, 4),
                },
            ],
            "XMM0",
        );
        assert_eq!(top_lane, Some(ByteMask::Bytes(0xf000)));
    }

    #[test]
    fn the_high_tile_of_a_concatenation_is_observed_through_the_bytes_above_the_low_one() {
        // RAX = (RCX:RDX)[8..16], which is RCX and nothing of RDX.
        let ops = || {
            vec![
                R2ILOp::Piece {
                    dst: reg(0x1200, 16),
                    hi: reg(8, 8),
                    lo: reg(16, 8),
                },
                R2ILOp::Subpiece {
                    dst: reg(0, 8),
                    src: reg(0x1200, 16),
                    offset: 8,
                },
            ]
        };
        assert_eq!(observed_on_entry(ops(), "RCX"), Some(ByteMask::whole(8)));
        assert_eq!(observed_on_entry(ops(), "RDX"), None);
    }

    #[test]
    fn an_and_that_clears_one_bit_still_reads_every_byte() {
        // and rax, -2 keeps a bit of every byte, so the whole word is read.
        let and = |constant: u64| {
            vec![R2ILOp::IntAnd {
                dst: reg(0, 8),
                a: reg(8, 8),
                b: Varnode::constant(constant, 8),
            }]
        };
        let cleared_bit = observed_on_entry(and((-2i64).cast_unsigned()), "RCX");
        assert_eq!(cleared_bit, Some(ByteMask::whole(8)));
        assert_eq!(cleared_bit.and_then(ByteMask::extent_bytes), Some(8));

        // A constant that clears whole bytes still narrows what is read.
        assert_eq!(
            observed_on_entry(and(0xff), "RCX").and_then(ByteMask::extent_bytes),
            Some(1)
        );
        let second_byte = observed_on_entry(and(0xff00), "RCX");
        assert_eq!(second_byte, Some(ByteMask::Bytes(0b10)));
        // The lane that holds the second byte holds the first too.
        assert_eq!(second_byte.and_then(ByteMask::extent_bytes), Some(2));
    }

    #[test]
    fn a_value_wider_than_a_mask_word_saturates_rather_than_losing_bytes() {
        let at = |offset: u32| {
            observed_on_entry(
                vec![R2ILOp::Subpiece {
                    dst: reg(0, 8),
                    src: reg(0x2000, 80),
                    offset,
                }],
                "WIDE",
            )
        };
        assert_eq!(at(0), Some(ByteMask::Bytes(0xff)));
        assert_eq!(at(72), Some(ByteMask::All));
        assert_eq!(at(72).and_then(ByteMask::extent_bytes), None);
    }

    #[test]
    fn a_byte_mask_counts_bytes_and_saturates_on_overflow() {
        assert_eq!(ByteMask::whole(0), ByteMask::NONE);
        assert_eq!(ByteMask::whole(16), ByteMask::Bytes(0xffff));
        assert_eq!(ByteMask::whole(64), ByteMask::Bytes(u64::MAX));
        assert_eq!(ByteMask::whole(65), ByteMask::All);
        assert_eq!(ByteMask::whole(64).extent_bytes(), Some(64));

        assert_eq!(
            ByteMask::Bytes(0xff).shifted_up(56),
            ByteMask::Bytes(0xff << 56)
        );
        assert_eq!(ByteMask::Bytes(0xff).shifted_up(57), ByteMask::All);
        assert_eq!(ByteMask::Bytes(1).shifted_up(64), ByteMask::All);
        assert_eq!(ByteMask::NONE.shifted_up(64), ByteMask::NONE);

        assert_eq!(
            ByteMask::Bytes(0xff00).shifted_down(8),
            ByteMask::Bytes(0xff)
        );
        assert_eq!(ByteMask::Bytes(u64::MAX).shifted_down(64), ByteMask::NONE);
        assert_eq!(ByteMask::All.shifted_down(64), ByteMask::All);

        assert_eq!(
            ByteMask::All.intersection(ByteMask::whole(16)),
            ByteMask::whole(16)
        );
        assert_eq!(ByteMask::Bytes(0xf0).union(ByteMask::All), ByteMask::All);
        assert_eq!(ByteMask::Bytes(0b101).extent_bytes(), Some(3));
        assert_eq!(ByteMask::Bytes(0b1100).extent_bytes(), Some(4));
        assert_eq!(ByteMask::NONE.extent_bytes(), None);
    }

    #[test]
    fn a_flag_a_branch_still_tests_survives() {
        let func = merging_function();
        let graph = SsaGraph::from_function(&func);
        let live = FunctionLiveOut::compute(&func, &graph, &return_storages());

        let facts =
            crate::semantic::PreparedFunctionFacts::collect(&func, &graph).expect("settles");
        let dead = DeadPhis::find(&graph, &live, &facts);

        // The entry block's condition is tested by its own CBranch, so nothing
        // about merging flags elsewhere may reach back and call it unobserved.
        let entry = func.named_block(0x1000).expect("entry block");
        let tested = entry
            .ops()
            .iter()
            .find_map(|op| op.dst())
            .and_then(|dst| graph.value_id_for_var(dst))
            .expect("a defined condition");
        assert!(!dead.contains(tested));
    }

    /// A value nothing observes is moved from nowhere, and an unread arm is left out at its own
    /// input position, which a select's condition comes before.
    #[test]
    fn only_a_read_arm_of_an_observed_value_moves() {
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(r2il::R2ILOp::Select {
            dst: r2il::Varnode::unique(0x10, 8),
            cond: r2il::Varnode::register(0x20, 1),
            if_true: r2il::Varnode::register(0, 8),
            if_false: r2il::Varnode::register(8, 8),
        });
        let function = SSAFunction::from_blocks_raw(&[block], None).expect("raw SSA builds");
        let graph = SsaGraph::from_function(&function);
        let inst = (graph.insts.iter())
            .map(|inst| inst.id)
            .find(|inst| graph.moves(*inst).len() == 2)
            .expect("a select");
        let moved = |dead: &DeadPhis| {
            let moved = graph.read_moves(inst, dead);
            moved.map(|(_, value)| value).collect::<Vec<_>>()
        };
        assert_eq!(moved(&DeadPhis::default()), graph.moves(inst));
        for (input_idx, read) in [(1, 1), (2, 0)] {
            let unread = DeadPhis {
                unread_arms: true,
                unobserved_uses: BTreeSet::from([UseSite { inst, input_idx }]),
                ..DeadPhis::default()
            };
            assert_eq!(moved(&unread), [graph.moves(inst)[read]]);
        }
        let output = graph
            .inst(inst)
            .and_then(|inst| inst.output)
            .expect("an output");
        let unobserved = DeadPhis {
            unobserved_values: [output].into_iter().collect(),
            ..DeadPhis::default()
        };
        assert!(moved(&unobserved).is_empty());
    }

    /// A prepared function's moves are its graph's, less what its own dead merges leave unread.
    #[test]
    fn an_artifact_moves_what_its_graph_does() {
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(r2il::R2ILOp::Select {
            dst: r2il::Varnode::unique(0x10, 8),
            cond: r2il::Varnode::register(0x20, 1),
            if_true: r2il::Varnode::register(0, 8),
            if_false: r2il::Varnode::register(0x10, 8),
        });
        block.push(r2il::R2ILOp::Store {
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::register(8, 8),
            val: r2il::Varnode::unique(0x10, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        let artifact = crate::SsaArtifact::raw(&[block], None).expect("raw SSA builds");
        let graph = artifact.graph();
        let select = (graph.insts.iter())
            .map(|inst| inst.id)
            .find(|inst| graph.moves(*inst).len() == 2)
            .expect("the stored select");
        let moved = artifact.read_moves(select).collect::<Vec<_>>();
        assert_eq!(moved, graph.moves(select));
        assert_eq!(artifact.first_moved(select), None);
    }

    /// A product read in the bytes its factors were extended from is the same for either sign; one
    /// read whole, a factor read by anything else and an extension nothing reads are not that.
    #[test]
    fn a_factor_is_an_extension_only_low_products_read() {
        use r2il::{R2ILOp, Varnode};
        let unique = |at: u64, size| Varnode::unique(at * 0x10, size);
        let store = |at: u64, val| R2ILOp::Store {
            space: r2il::SpaceId::Ram,
            addr: Varnode::constant(0x9000 + at, 8),
            val,
            ordering: r2il::AccessOrdering::Plain,
        };
        let times = R2ILOp::IntMult {
            dst: unique(2, 8),
            a: unique(1, 8),
            b: Varnode::register(8, 8),
        };
        let low = R2ILOp::Subpiece {
            dst: unique(3, 4),
            src: unique(2, 8),
            offset: 0,
        };
        let high = R2ILOp::Subpiece {
            dst: unique(4, 4),
            src: unique(2, 8),
            offset: 4,
        };
        let kept = vec![times.clone(), low, store(0, unique(3, 4))];
        let with = |more: Vec<R2ILOp>| [kept.clone(), more].concat();
        for (uses, factor) in [
            (kept.clone(), true),
            (with(vec![high, store(8, unique(4, 4))]), false),
            (with(vec![store(8, unique(1, 8))]), false),
            (vec![times, store(0, unique(2, 8))], false),
            (vec![], false),
        ] {
            let mut block = r2il::R2ILBlock::new(0x1000, 4);
            block.push(R2ILOp::IntSExt {
                dst: unique(1, 8),
                src: Varnode::register(0, 4),
            });
            uses.iter().cloned().for_each(|op| block.push(op));
            let artifact = crate::SsaArtifact::raw(&[block], None).expect("raw SSA builds");
            let graph = artifact.graph();
            let extension = (graph.insts.iter())
                .find(|inst| matches!(graph.op(inst.id), Some(crate::SSAOp::IntSExt { .. })))
                .expect("the extension");
            assert_eq!(artifact.extends_a_factor(extension.id), factor, "{uses:?}");
        }
    }

    /// The caller reads the register the extension was written to, so its high bytes count.
    #[test]
    fn an_extension_the_caller_reads_is_no_factor_s() {
        use r2il::{R2ILOp, Varnode};
        let unique = |at: u64, size| Varnode::unique(at * 0x10, size);
        let store = |at: u64, val| R2ILOp::Store {
            space: r2il::SpaceId::Ram,
            addr: Varnode::constant(0x9000 + at, 8),
            val,
            ordering: r2il::AccessOrdering::Plain,
        };
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        let wide = Varnode::register(16, 8);
        block.push(R2ILOp::IntSExt {
            dst: wide.clone(),
            src: Varnode::register(0, 4),
        });
        block.push(R2ILOp::IntMult {
            dst: unique(2, 8),
            a: wide,
            b: Varnode::register(8, 8),
        });
        block.push(R2ILOp::Subpiece {
            dst: unique(3, 4),
            src: unique(2, 8),
            offset: 0,
        });
        block.push(store(0, unique(3, 4)));
        block.push(R2ILOp::Return {
            target: Varnode::register(24, 8),
        });
        let storage = |offset| CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let interface = crate::SourceFunctionInterface::new_exact(
            b"handed-back".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [],
            crate::SourceFunctionReturn::Register {
                storage: storage(16),
            },
            [],
        )
        .and_then(|interface| interface.with_return_address_storage(storage(24)))
        .expect("interface");
        let mut arch = ArchSpec::new("x86-64");
        arch.addr_size = 8;
        for (name, offset) in [("rdi", 0), ("rsi", 8), ("rax", 16), ("rip", 24)] {
            arch.add_register(RegisterDef::new(name, offset, 8));
        }
        let arch = crate::Arch::new(arch);
        let artifact =
            crate::SsaArtifact::for_decompile_with_interface(&[block], Some(&arch), interface)
                .expect("artifact");
        let graph = artifact.graph();
        let extension = (graph.insts.iter())
            .find(|inst| matches!(graph.op(inst.id), Some(crate::SSAOp::IntSExt { .. })))
            .expect("the extension");
        let held = extension.output.expect("a register");
        assert!(artifact.live_out().contains(held));
        assert!(!artifact.extends_a_factor(extension.id));
    }

    /// A loop's header first holds the value every way in brings, then its step; a join of two
    /// values holds neither.
    #[test]
    fn a_header_is_first_what_enters_the_loop() {
        let (value, flag) = (r2il::Varnode::register(0, 8), r2il::Varnode::register(8, 1));
        let to = |at| r2il::Varnode::constant(at, 8);
        let add = |by| r2il::R2ILOp::IntAdd {
            dst: value.clone(),
            a: value.clone(),
            b: r2il::Varnode::constant(by, 8),
        };
        let test = |target| r2il::R2ILOp::CBranch {
            target,
            cond: flag.clone(),
        };
        let store = r2il::R2ILOp::Store {
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::register(0x10, 8),
            val: value.clone(),
            ordering: r2il::AccessOrdering::Plain,
        };
        let end = r2il::R2ILOp::Return {
            target: r2il::Varnode::register(0x18, 8),
        };
        let first = |bodies: &[(u64, Vec<r2il::R2ILOp>)], at: u64| {
            let blocks = (bodies.iter())
                .map(|(addr, ops)| {
                    let mut block = r2il::R2ILBlock::new(*addr, 4);
                    ops.iter().cloned().for_each(|op| block.push(op));
                    block
                })
                .collect::<Vec<_>>();
            let artifact = crate::SsaArtifact::raw(&blocks, None).expect("raw SSA builds");
            let graph = artifact.graph();
            let merge = (graph.insts.iter())
                .find(|inst| {
                    let here = graph
                        .block(inst.block)
                        .is_some_and(|block| block.addr == at);
                    here && graph.moves(inst.id).len() == 2
                })
                .expect("a merge of the value");
            let steps = (graph.inputs(merge.id).iter()).filter(|arm| graph.steps(merge.id, **arm));
            let first = artifact.first_moved(merge.id);
            (
                first.map(|first| graph.def_inst(first).is_none()),
                steps.count(),
            )
        };
        let looped = [
            (0x1000, vec![r2il::R2ILOp::Branch { target: to(0x1004) }]),
            (0x1004, vec![store.clone(), add(1), test(to(0x1004))]),
            (0x1008, vec![end.clone()]),
        ];
        assert_eq!(first(&looped, 0x1004), (Some(true), 1));
        let joined = [
            (0x1000, vec![test(to(0x1008))]),
            (0x1004, vec![add(1)]),
            (0x1008, vec![store, end]),
        ];
        assert_eq!(first(&joined, 0x1008), (None, 0));
    }

    /// A count enters at the literal 0 and only steps, whatever joins it at the header.
    #[test]
    fn a_count_starts_at_zero_and_only_steps() {
        use r2il::{R2ILOp, Varnode};
        let value = Varnode::register(0, 8);
        let to = |at| Varnode::constant(at, 8);
        let set = |src| R2ILOp::Copy {
            dst: value.clone(),
            src,
        };
        let add = || R2ILOp::IntAdd {
            dst: value.clone(),
            a: value.clone(),
            b: Varnode::constant(1, 8),
        };
        let test = |target| R2ILOp::CBranch {
            target,
            cond: Varnode::register(8, 1),
        };
        let store = || R2ILOp::Store {
            space: r2il::SpaceId::Ram,
            addr: Varnode::register(0x10, 8),
            val: value.clone(),
            ordering: r2il::AccessOrdering::Plain,
        };
        // The header and its two ways back, each with its one operation.
        let counted = |enters: u64, back: R2ILOp, other: R2ILOp| {
            let blocks = [
                (
                    0x1000,
                    vec![set(to(enters)), R2ILOp::Branch { target: to(0x1004) }],
                ),
                (0x1004, vec![store(), test(to(0x100c))]),
                (0x1008, vec![back, R2ILOp::Branch { target: to(0x1004) }]),
                (0x100c, vec![other, test(to(0x1004))]),
                (
                    0x1010,
                    vec![R2ILOp::Return {
                        target: Varnode::register(0x18, 8),
                    }],
                ),
            ]
            .map(|(addr, ops)| {
                let mut block = r2il::R2ILBlock::new(addr, 4);
                ops.into_iter().for_each(|op| block.push(op));
                block
            });
            let artifact = crate::SsaArtifact::raw(&blocks, None).expect("raw SSA builds");
            let graph = artifact.graph();
            let stored = (graph.insts.iter())
                .find_map(|inst| match graph.op(inst.id) {
                    Some(crate::SSAOp::Store { val, .. }) => Some(*val),
                    _ => None,
                })
                .expect("the store");
            artifact.counts().contains(graph.copied_from(stored))
        };
        assert!(counted(0, add(), add()));
        assert!(!counted(1, add(), add()));
        assert!(!counted(0, add(), set(Varnode::register(0x20, 8))));
        // A value that is only ever 0 may be a null pointer.
        assert!(!counted(0, set(to(0)), set(to(0))));
    }
}
