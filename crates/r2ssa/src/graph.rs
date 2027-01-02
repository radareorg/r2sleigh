use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::arena::OpId;
use crate::function::SSAFunction;
use crate::op::SSAOp;
use crate::value_table::VarId;
use crate::var::SSAVar;
use crate::{CanonicalStorageId, CanonicalStorageSpace};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BlockId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InstId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ValueId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct UseSite {
    pub inst: InstId,
    pub input_idx: usize,
}

#[cfg(test)]
mod tests {
    use super::{InstId, InstPayload, SsaGraph, UseSite};
    use crate::function::SSAFunction;
    use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, SpaceId, Varnode};

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode::new(SpaceId::Register, offset, size)
    }

    proptest::proptest! {
        /// The window `entry_values_over` reads holds every candidate a scan of all finds (D760).
        #[test]
        fn the_overlap_window_finds_what_a_scan_finds(
            held in proptest::collection::vec((0u64..64, 0u32..20, proptest::bool::ANY), 0..24),
            slot in (0u64..64, 0u32..20, proptest::bool::ANY),
        ) {
            use crate::{CanonicalStorageId, CanonicalStorageSpace};
            let storage = |(offset, size, ram): (u64, u32, bool)| CanonicalStorageId {
                space: if ram { CanonicalStorageSpace::Ram } else { CanonicalStorageSpace::Register },
                offset,
                size,
            };
            let mut candidates = super::EntryCandidates::default();
            for (at, held) in held.into_iter().enumerate() {
                candidates.insert(storage(held), super::ValueId(at as u32));
            }
            let slot = storage(slot);
            let scan = (candidates.0.iter()).filter(|(held, _)| held.overlaps(slot)).collect::<Vec<_>>();
            let near = (candidates.near(slot).iter()).filter(|(held, _)| held.overlaps(slot)).collect::<Vec<_>>();
            proptest::prop_assert_eq!(near, scan);
        }
    }

    /// The sweep answers exactly what a scan of `overlaps` answers, over every small storage set.
    #[test]
    fn the_written_sweep_agrees_with_overlaps() {
        use crate::{CanonicalStorageId, CanonicalStorageSpace};
        let spaces = [CanonicalStorageSpace::Register, CanonicalStorageSpace::Ram];
        let storages = (spaces.into_iter())
            .flat_map(|space| (0..6u64).map(move |offset| (space, offset)))
            .flat_map(|(space, offset)| (0..4u32).map(move |size| (space, offset, size)))
            .map(|(space, offset, size)| CanonicalStorageId {
                space,
                offset,
                size,
            })
            .collect::<Vec<_>>();
        for mask in 0u32..512 {
            let picked = (0..9usize).filter(|bit| mask & (1 << bit) != 0);
            let written = picked
                .map(|bit| storages[bit * 5 % storages.len()])
                .collect::<Vec<_>>();
            let swept = super::Written::of(written.iter().copied());
            for held in &storages {
                let scanned = written.iter().any(|storage| storage.overlaps(*held));
                assert_eq!(
                    swept.overlaps(*held),
                    scanned,
                    "{written:?} against {held:?}"
                );
            }
        }
    }

    /// Two registers written on both arms of a branch, merged.
    fn two_phi_merge() -> SSAFunction {
        let mut arch = ArchSpec::new("two-phi-merge");
        arch.add_register(RegisterDef::new("first", 0, 8));
        arch.add_register(RegisterDef::new("second", 8, 8));
        arch.add_register(RegisterDef::new("cond", 32, 1));
        arch.add_register(RegisterDef::new("pc", 0x80, 8));
        let mut entry = R2ILBlock::new(0x1000, 4);
        entry.push(R2ILOp::CBranch {
            target: Varnode::constant(0x1008, 8),
            cond: reg(32, 1),
        });
        let arm = |addr: u64, first: u64, second: u64| {
            let mut block = R2ILBlock::new(addr, 4);
            block.push(R2ILOp::Copy {
                dst: reg(0, 8),
                src: Varnode::constant(first, 8),
            });
            block.push(R2ILOp::Copy {
                dst: reg(8, 8),
                src: Varnode::constant(second, 8),
            });
            block.push(R2ILOp::Branch {
                target: Varnode::constant(0x100c, 8),
            });
            block
        };
        let left = arm(0x1004, 0, 1);
        let right = arm(0x1008, 2, 3);
        let mut merge = R2ILBlock::new(0x100c, 4);
        merge.push(R2ILOp::Return {
            target: reg(0x80, 8),
        });
        SSAFunction::from_blocks_raw(
            &[entry, left, right, merge],
            Some(&crate::Arch::from(arch.clone())),
        )
        .expect("two phi merge SSA")
    }

    /// A phi that states no storage writes none, whatever its variable's table says.
    #[test]
    fn a_phi_without_storage_writes_none() {
        let mut func = two_phi_merge();
        let cleared = func.named_block(0x100c).expect("merge").phis()[0]
            .dst
            .clone();
        let mut merge = func.edit_block(0x100c).expect("merge block");
        merge.edit_phi(0, |phi| phi.canonical_storage = None);
        let graph = SsaGraph::from_function(&func);
        for inst in &graph.insts {
            let Some(output) = inst
                .output
                .filter(|_| matches!(inst.payload, InstPayload::Phi { .. }))
            else {
                continue;
            };
            let is_cleared = graph
                .value(output)
                .is_some_and(|value| value.var == cleared);
            assert_eq!(graph.written_storage(inst).is_none(), is_cleared);
        }
    }

    /// An undefined value no storage places is no entry (D693): the body wrote it, so a reaching
    /// walk roots it; construction refuses an undefined later version, so version 0 is the only one.
    #[test]
    fn an_undefined_value_no_storage_places_is_no_entry() {
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let mut func = SSAFunction::from_blocks_raw_no_arch(&[block]).expect("ssa");
        let unplaced = crate::SSAVar::new("x", 0, 8);
        let copy = crate::op::SSAOp::Copy {
            dst: crate::SSAVar::new("tmp:0", 1, 8),
            src: unplaced.clone(),
        };
        (func.edit_block(0x1000).expect("block")).replace_ops(crate::Pass::Fixture, vec![copy]);
        let graph = SsaGraph::from_function(&func);
        let value = graph.value_id_for_var(&unplaced).expect("a value");
        assert!(graph.def_inst(value).is_none() && graph.entry_storage(value).is_none());
        assert!(!graph.caller_supplied(value) && graph.written_by_body(value));
        assert!(!graph.entry_values().iter().any(|(_, held)| *held == value));
    }

    /// The arena's live count is every phi and operation the blocks hold, a removed phi gone.
    #[test]
    fn the_arena_counts_what_the_blocks_hold() {
        let held = |func: &SSAFunction| {
            func.blocks()
                .iter()
                .map(|block| block.phis().len() + block.ops().len())
                .sum::<usize>()
        };
        let mut func = two_phi_merge();
        assert_eq!(func.arena().live(), held(&func));
        let removed = func.named_block(0x100c).expect("merge").phis()[0]
            .dst
            .clone();
        let mut merge = func.edit_block(0x100c).expect("merge block");
        merge.retain_phis(crate::Pass::Fixture, |phi| phi.dst != removed);
        assert_eq!(func.arena().live(), held(&func));
        assert_eq!(SsaGraph::from_function(&func).insts.len(), held(&func));
    }

    /// A merge's storage belongs to the merge, not to its position in the block.
    ///
    /// This arrived with copy propagation, which asserted it by collapsing one
    /// of two phis and checking the survivor. Removing a phi is what exercises
    /// the property and the pass was only one way to do it, so the removal is
    /// done directly here and the pass is gone.
    #[test]
    fn phi_storage_identity_survives_removing_preceding_phi() {
        let mut func = two_phi_merge();
        let merge = func.named_block(0x100c).expect("merge block");
        assert_eq!(
            merge.phis().len(),
            2,
            "the fixture must merge two registers"
        );
        let retained_storage = merge.phis()[1]
            .canonical_storage
            .expect("second merge storage");
        let retained_dst = merge.phis()[1].dst.clone();
        let removed_dst = merge.phis()[0].dst.clone();
        assert_ne!(retained_storage, merge.phis()[0].canonical_storage.unwrap());

        let mut merge = func.edit_block(0x100c).expect("merge block");
        merge.retain_phis(crate::Pass::Fixture, |phi| phi.dst != removed_dst);

        let merge = func.named_block(0x100c).expect("merge block");
        assert_eq!(merge.phis().len(), 1);
        assert_eq!(merge.phis()[0].dst, retained_dst);
        assert_eq!(merge.phis()[0].canonical_storage, Some(retained_storage));

        let graph = SsaGraph::from_function(&func);
        let graph_phi = graph
            .insts
            .iter()
            .find(|inst| matches!(inst.payload, InstPayload::Phi { .. }))
            .expect("retained graph phi");
        assert_eq!(
            graph.written_storage(graph_phi),
            Some(retained_storage),
            "the graph must carry the surviving merge's own storage"
        );
    }

    /// `use_sites` is the inverse of `inputs`, phis and copies included: every input is a use site of
    /// its value, and every use site names an input (D411 rescans R5 reads it as the def-use).
    #[test]
    fn use_sites_invert_inputs() {
        let graph = SsaGraph::from_function(&two_phi_merge());
        assert!(
            (graph.insts.iter()).any(|inst| matches!(inst.payload, InstPayload::Phi { .. })),
            "the fixture merges"
        );
        let mut inputs = 0;
        for inst in graph.insts.iter() {
            for (input_idx, value) in graph.inputs(inst.id).iter().enumerate() {
                inputs += 1;
                let site = UseSite {
                    inst: inst.id,
                    input_idx,
                };
                assert!(
                    graph.use_sites(*value).contains(&site),
                    "{site:?} of {value:?}"
                );
            }
        }
        let sites = (graph.values.iter()).flat_map(|value| {
            (graph.use_sites(value.id).iter()).map(move |site| (value.id, *site))
        });
        let mut counted = 0;
        for (value, site) in sites {
            counted += 1;
            assert_eq!(graph.inputs(site.inst).get(site.input_idx), Some(&value));
        }
        assert_eq!(counted, inputs);
    }

    #[test]
    fn use_sites_have_stable_instruction_then_input_order() {
        let mut sites = [
            UseSite {
                inst: InstId(3),
                input_idx: 1,
            },
            UseSite {
                inst: InstId(2),
                input_idx: 4,
            },
            UseSite {
                inst: InstId(3),
                input_idx: 0,
            },
        ];

        sites.sort();

        assert_eq!(
            sites,
            [
                UseSite {
                    inst: InstId(2),
                    input_idx: 4,
                },
                UseSite {
                    inst: InstId(3),
                    input_idx: 0,
                },
                UseSite {
                    inst: InstId(3),
                    input_idx: 1,
                },
            ]
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphValue {
    pub id: ValueId,
    pub var: SSAVar,
    /// Name-independent storage retained from the lifted varnode.
    #[serde(default)]
    pub canonical_storage: Option<CanonicalStorageId>,
}

/// Graph instructions keep the canonical operation inline, so reading one is
/// not a pointer chase and building one is not an allocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum InstPayload {
    Phi {
        predecessors: Vec<BlockId>,
    },
    /// The operation over value ids: an operand is the value it reads or
    /// defines, and its name is `SsaGraph::value(id).var`, kept once.
    Op(SSAOp<ValueId>),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphInst {
    pub id: InstId,
    pub block: BlockId,
    pub ordinal: usize,
    pub output: Option<ValueId>,
    pub payload: InstPayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphBlock {
    pub id: BlockId,
    pub addr: u64,
    pub size: u32,
    pub predecessors: Vec<BlockId>,
    pub successors: Vec<BlockId>,
    pub insts: crate::dense::Metered<Vec<InstId>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SsaGraph {
    pub entry: BlockId,
    pub block_order: Vec<BlockId>,
    pub blocks: crate::dense::Metered<Vec<GraphBlock>>,
    pub insts: crate::dense::Metered<Vec<GraphInst>>,
    pub values: crate::dense::Metered<Vec<GraphValue>>,
    pub def_of: Vec<Option<InstId>>,
    /// The values each instruction reads, in operand order: one array for the function.
    pub(crate) inputs: crate::dense::Csr<InstId, ValueId>,
    /// Where each value is read, grouped by value.
    ///
    /// Flat, with an offset per value, rather than a vector per value: a
    /// function has one vector header and one allocation per value that way,
    /// and a thirty-thousand-value function had thirty thousand of each.
    /// Nothing adds a use to a value after the graph is built -- a value
    /// interned afterwards is read nowhere -- so the offsets never move.
    pub(crate) use_offsets: Vec<u32>,
    pub(crate) use_sites: Vec<UseSite>,
    /// Each function variable's value, by its [`crate::VarId`]; `None` for a
    /// variable no operation names. How an operand of the function crosses
    /// into the graph.
    pub(crate) value_of_var: Vec<Option<ValueId>>,
    pub block_by_addr: BTreeMap<u64, BlockId>,
    /// Each value addressed by its variable's hash, open-addressed over
    /// `values`: a slot holds a value's identifier plus one, and zero is
    /// empty.
    ///
    /// This was an ordered map from the variable to its value, then the values
    /// in the order their variables sort. Both held the variable twice and
    /// both answered a lookup by comparing variables, which is comparing
    /// names: a thirty-thousand-value function paid fifteen of those, each a
    /// random read into `values`, for every question. A probe reads the
    /// variable back out of `values`, which is where it already is, and asks
    /// once.
    pub(crate) value_index: crate::dense::HashIndex,
    /// The instruction each operation and phi became, indexed by its
    /// [`OpId`]: dense over the function's arena, `None` for an id whose
    /// operation is dead.
    pub(crate) inst_by_op: Vec<Option<InstId>>,
    /// The operation or phi each instruction is, indexed by [`InstId`].
    pub(crate) op_by_inst: Vec<OpId>,
    /// The machine instruction each operation came from, as runs over [`InstId`]; a phi and an
    /// operation the lifter stamped no address on are in none.
    pub(crate) instructions: r2il::InstructionRuns,
    /// Each instruction's runs, by address then run: a block the CFG split holds one in two.
    pub(crate) runs_by_instruction: Vec<(u64, u32)>,
    /// Entry-lane projections by value, valued by the lane's storage
    /// (`SSAFunction::mint_entry_lane_projections`).
    pub(crate) formal_projections: crate::dense::IdMap<ValueId, CanonicalStorageId>,
    /// Entry roots rebuilt from their declared lanes, valued by the root's
    /// storage (`SSAFunction::mint_entry_lane_projections`).
    pub(crate) formal_roots: crate::dense::IdMap<ValueId, CanonicalStorageId>,
    /// Each entry-lane formal at the low end of its root, with the root.
    pub(crate) entry_lanes: Vec<(SSAVar, SSAVar)>,
    /// The caller-supplied values a reaching walk finds at the entry, by storage.
    pub(crate) entry_candidates: EntryCandidates,
    /// The operations of each block a reaching walk may stop at.
    pub(crate) walk_stops: WalkStops,
}

/// Written storages by start, each with the furthest end so far in its space: whether any
/// overlaps a storage (`CanonicalStorageId::overlaps`) in O(log W), built in O(W log W).
struct Written {
    storages: Vec<CanonicalStorageId>,
    reach: Vec<u128>,
}

impl Written {
    fn end(storage: CanonicalStorageId) -> u128 {
        u128::from(storage.offset) + u128::from(storage.size)
    }

    fn of(storages: impl Iterator<Item = CanonicalStorageId>) -> Self {
        let mut storages = storages
            .filter(|storage| storage.size > 0)
            .collect::<Vec<_>>();
        storages.sort_unstable();
        let mut reach = Vec::<u128>::with_capacity(storages.len());
        for (at, storage) in storages.iter().enumerate() {
            let before = (at.checked_sub(1)).filter(|&left| storages[left].space == storage.space);
            let end = Self::end(*storage);
            reach.push(before.map_or(end, |left| reach[left].max(end)));
        }
        Self { storages, reach }
    }

    fn overlaps(&self, held: CanonicalStorageId) -> bool {
        let starts_before = |storage: &CanonicalStorageId| {
            (storage.space, u128::from(storage.offset)) < (held.space, Self::end(held))
        };
        let last = self.storages.partition_point(starts_before).checked_sub(1);
        held.size > 0
            && last.is_some_and(|at| {
                self.storages[at].space == held.space && self.reach[at] > u128::from(held.offset)
            })
    }
}

/// The caller's values at the entry by storage, each as wide as its storage: a root's entry
/// value or a formal lane's projection (B3; doc/adr-cold-closure.md, Reaching walks).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EntryCandidates(Vec<(CanonicalStorageId, ValueId)>, u32);

impl EntryCandidates {
    /// Each value `SsaGraph::entry_storage` places, by storage: O(V + C log C) for C candidates.
    pub(crate) fn of(graph: &SsaGraph) -> Self {
        let values = graph.values.iter();
        let mut candidates = (values
            .filter_map(|value| Some((graph.entry_storage(value.id)?, value.id))))
        .collect::<Vec<_>>();
        candidates.sort_unstable();
        let widest = (candidates.iter()).map(|(storage, _)| storage.size).max();
        Self(candidates, widest.unwrap_or(0))
    }

    /// The candidates for `storage`, by value.
    pub(crate) fn at(&self, storage: CanonicalStorageId) -> &[(CanonicalStorageId, ValueId)] {
        let start = self.0.partition_point(|(held, _)| *held < storage);
        let end = start + self.0[start..].partition_point(|(held, _)| *held == storage);
        &self.0[start..end]
    }

    /// The candidates at `location`, any width: storage order keeps them one run. O(log C).
    fn at_location(
        &self,
        location: r2source::CanonicalLocation,
    ) -> &[(CanonicalStorageId, ValueId)] {
        let start = self
            .0
            .partition_point(|(held, _)| held.location() < location);
        let end = start + self.0[start..].partition_point(|(held, _)| held.location() == location);
        &self.0[start..end]
    }

    /// The candidates that may overlap `slot`: each starting after `slot`'s start less the widest
    /// candidate and before its end, one run in storage order. O(log C).
    fn near(&self, slot: CanonicalStorageId) -> &[(CanonicalStorageId, ValueId)] {
        let key = |held: &CanonicalStorageId| (held.space, i128::from(held.offset));
        let first = (slot.space, i128::from(slot.offset) - i128::from(self.1));
        let end = (slot.space, i128::from(slot.offset) + i128::from(slot.size));
        let start = self.0.partition_point(|(held, _)| key(held) <= first);
        let stop = start + self.0[start..].partition_point(|(held, _)| key(held) < end);
        &self.0[start..stop]
    }

    /// Hold `value`, an entry value minted after the graph was built (`ensure_entry_value`).
    fn insert(&mut self, storage: CanonicalStorageId, value: ValueId) {
        let at = self.0.partition_point(|held| *held < (storage, value));
        self.0.insert(at, (storage, value));
        self.1 = self.1.max(storage.size);
    }
}

/// What a reaching walk's `step` reads of a register write besides its storage, so it decides
/// every write of one key alike (doc/adr-cold-closure.md, Reaching walks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub(crate) enum WriteKind {
    Call,
    CallDefine,
    /// The constant bit position, if any, and the inserted value's bytes.
    Insert(Option<u64>, u32),
    Other,
}

/// A register write: its block, storage, kind and operation index.
pub(crate) type RegisterWrite = (BlockId, CanonicalStorageId, WriteKind, u32);

/// Each block's operations a reaching walk may stop at, found before a boundary by search, not
/// by a scan: O(ops log ops) to build (doc/adr-cold-closure.md, Reaching walks).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WalkStops {
    /// Register writes by block, storage, kind, then operation index.
    writes: Vec<RegisterWrite>,
    /// Returns (`false`) and calls (`true`) by block, then operation index.
    barriers: Vec<(BlockId, bool, u32)>,
    /// Definitions with no canonical storage, which a walk passes over, by block.
    unstored: Vec<(BlockId, u32)>,
    /// The widest register write's bytes: a write overlapping `s` starts this close before it.
    widest: u32,
    /// Each block with no cycle among its ancestors, itself included (`acyclic_ancestry`).
    clean: Vec<bool>,
}

impl WalkStops {
    pub(crate) fn of(graph: &SsaGraph) -> Self {
        let mut stops = Self::default();
        let ops = graph.blocks.iter().flat_map(|block| {
            let insts = graph.op_insts(block.id).iter().enumerate();
            insts.map(move |(index, inst)| (block.id, index, *inst))
        });
        for (block, index, inst) in ops {
            if let (Some(op), Ok(index)) = (graph.op(inst), u32::try_from(index)) {
                stops.hold(graph, (block, index), (op, inst));
            }
        }
        stops.writes.sort_unstable();
        stops.barriers.sort_unstable();
        stops.unstored.sort_unstable();
        stops.clean = acyclic_ancestry(&graph.blocks);
        stops
    }

    /// Hold operation `index` of `block`, `op`, where a walk may stop at it.
    fn hold(
        &mut self,
        graph: &SsaGraph,
        (block, index): (BlockId, u32),
        (op, inst): (&SSAOp<ValueId>, InstId),
    ) {
        if matches!(op, SSAOp::Return { .. }) || op.is_call() {
            self.barriers.push((block, op.is_call(), index));
        }
        if op.dst().is_none() {
            return;
        }
        let Some(storage) = graph
            .inst(inst)
            .and_then(|inst| graph.written_storage(inst))
        else {
            self.unstored.push((block, index));
            return;
        };
        if storage.space != CanonicalStorageSpace::Register {
            return;
        }
        let kind = match op {
            _ if op.is_call() => WriteKind::Call,
            SSAOp::CallDefine { .. } => WriteKind::CallDefine,
            SSAOp::Insert(insert) => WriteKind::Insert(
                graph.var(insert.position).constant_bits(),
                graph.var(insert.value).size,
            ),
            _ => WriteKind::Other,
        };
        self.widest = self.widest.max(storage.size);
        self.writes.push((block, storage, kind, index));
    }

    /// Whether no cycle reaches `block`: a walk's answer at its end is then one per storage and
    /// policy, whatever path asked, so a batch of walks shares it (`ReachingWalks`).
    pub(crate) fn clean(&self, block: BlockId) -> bool {
        self.clean.get(block.0 as usize).copied().unwrap_or(false)
    }

    /// The register writes of `block` that may overlap `storage`, in runs of one storage and kind,
    /// each run's operation indices ascending: O(K log ops) for K keys near `storage`.
    pub(crate) fn writes_near(
        &self,
        block: BlockId,
        storage: CanonicalStorageId,
    ) -> impl Iterator<Item = &[RegisterWrite]> {
        let key = |offset: u64| CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size: 0,
        };
        let low = key(storage.offset.saturating_sub(u64::from(self.widest)));
        let high = key(storage.offset.saturating_add(u64::from(storage.size)));
        let register = storage.space == CanonicalStorageSpace::Register;
        let start = self
            .writes
            .partition_point(|(at, held, ..)| (*at, *held) < (block, low));
        let end = self
            .writes
            .partition_point(|(at, held, ..)| (*at, *held) < (block, high));
        let mut window = if register {
            &self.writes[start..end.max(start)]
        } else {
            &[][..]
        };
        std::iter::from_fn(move || {
            let (_, held, kind, _) = *window.first()?;
            let run = window.partition_point(|(_, at, of, _)| (*at, *of) == (held, kind));
            let (taken, rest) = window.split_at(run);
            window = rest;
            Some(taken)
        })
    }

    /// The last return (`calls` false) or call of `block` among operations `from..to`.
    pub(crate) fn last_barrier(
        &self,
        block: BlockId,
        calls: bool,
        from: usize,
        to: usize,
    ) -> Option<usize> {
        last_in(
            &self.barriers,
            |(at, call, index)| ((*at, *call), *index),
            (block, calls),
            from,
            to,
        )
    }

    /// The definitions with no storage of `block` among operations `from..to`, ascending.
    pub(crate) fn unstored(
        &self,
        block: BlockId,
        from: usize,
        to: usize,
    ) -> impl Iterator<Item = usize> + '_ {
        let start = self
            .unstored
            .partition_point(|(at, index)| (*at, (*index as usize)) < (block, from));
        let end = self
            .unstored
            .partition_point(|(at, index)| (*at, (*index as usize)) < (block, to));
        self.unstored[start..end.max(start)]
            .iter()
            .map(|(_, index)| *index as usize)
    }
}

/// Each block none of whose ancestors, by predecessor edges and itself included, lies on a cycle:
/// Kosaraju's components, then every block after a cyclic one marked. O(B + E).
fn acyclic_ancestry(blocks: &[GraphBlock]) -> Vec<bool> {
    let mut successors = vec![Vec::new(); blocks.len()];
    for block in blocks {
        for predecessor in &block.predecessors {
            successors[predecessor.0 as usize].push(block.id.0 as usize);
        }
    }
    let mut cyclic = cyclic_blocks(blocks, &finish_order(&successors));
    let mut work = (0..blocks.len())
        .filter(|block| cyclic[*block])
        .collect::<Vec<_>>();
    while let Some(block) = work.pop() {
        let after = successors[block].iter().copied();
        work.extend(after.filter(|successor| !std::mem::replace(&mut cyclic[*successor], true)));
    }
    cyclic.into_iter().map(|cyclic| !cyclic).collect()
}

/// Every block in the order a depth-first search over `successors` finishes it, iteratively: a CFG
/// may be deeper than the stack.
fn finish_order(successors: &[Vec<usize>]) -> Vec<usize> {
    let mut order = Vec::with_capacity(successors.len());
    let (mut seen, mut stack) = (vec![false; successors.len()], Vec::new());
    for root in 0..successors.len() {
        if !std::mem::replace(&mut seen[root], true) {
            stack.push((root, 0));
        }
        while let Some((node, next)) = stack.last_mut() {
            let node = *node;
            let Some(&successor) = successors[node].get(*next) else {
                order.push(node);
                stack.pop();
                continue;
            };
            *next += 1;
            if !std::mem::replace(&mut seen[successor], true) {
                stack.push((successor, 0));
            }
        }
    }
    order
}

/// Each block on a cycle: in a component of two or more over predecessors, taken in reverse
/// `order`, or on its own edge.
fn cyclic_blocks(blocks: &[GraphBlock], order: &[usize]) -> Vec<bool> {
    let index = |block: &BlockId| block.0 as usize;
    let (mut component, mut cyclic) = (vec![usize::MAX; blocks.len()], vec![false; blocks.len()]);
    for (id, root) in order.iter().copied().rev().enumerate() {
        if component[root] != usize::MAX {
            continue;
        }
        component[root] = id;
        let (mut members, mut stack) = (Vec::new(), vec![root]);
        while let Some(node) = stack.pop() {
            members.push(node);
            // Claimed one at a time, so a predecessor listed twice is taken once.
            let unseen = (blocks[node].predecessors.iter().map(index)).filter(|predecessor| {
                let fresh = component[*predecessor] == usize::MAX;
                if fresh {
                    component[*predecessor] = id;
                }
                fresh
            });
            stack.extend(unseen);
        }
        let looped = |node: &usize| blocks[*node].predecessors.iter().any(|p| index(p) == *node);
        let on_cycle = members.len() > 1 || members.iter().any(looped);
        members
            .into_iter()
            .for_each(|member| cyclic[member] = on_cycle);
    }
    cyclic
}

/// The last entry of a sorted run keyed `key` whose index is in `from..to`.
pub(crate) fn last_in<T, K: Ord + Copy>(
    entries: &[T],
    split: impl Fn(&T) -> (K, u32),
    key: K,
    from: usize,
    to: usize,
) -> Option<usize> {
    let before = entries.partition_point(|entry| {
        let (at, index) = split(entry);
        (at, index as usize) < (key, to)
    });
    let (at, index) = split(entries.get(before.checked_sub(1)?)?);
    (at == key && index as usize >= from).then_some(index as usize)
}

/// Each instruction's runs, by address, so the insts one instruction became are found by search.
pub(crate) fn runs_by_instruction(instructions: &r2il::InstructionRuns) -> Vec<(u64, u32)> {
    let mut runs = instructions
        .iter()
        .enumerate()
        .map(|(index, run)| {
            (
                run.addr,
                u32::try_from(index).expect("fewer than 2^32 runs"),
            )
        })
        .collect::<Vec<_>>();
    runs.sort_unstable();
    runs
}

/// Every value, addressed by its variable's hash.
pub(crate) fn value_index_of(values: &[GraphValue]) -> crate::dense::HashIndex {
    crate::dense::HashIndex::of(values.len(), |at| values[at as usize].var.index_hash())
}

/// The graph's values as the function's variables are first named: phis
/// before operations, sources before the destination, block by block in
/// order. Each variable is numbered once, in O(1), through the dense index
/// its id gives.
struct ValueNumbering<'f> {
    function: &'f SSAFunction,
    values: Vec<GraphValue>,
    by_var: Vec<Option<ValueId>>,
    def_of: Vec<Option<InstId>>,
}

impl<'f> ValueNumbering<'f> {
    fn new(function: &'f SSAFunction) -> Self {
        Self {
            function,
            values: Vec::new(),
            by_var: vec![None; function.values().len()],
            def_of: Vec::new(),
        }
    }

    /// The value `operand` names, numbered now if this is its first name.
    fn intern(&mut self, operand: VarId) -> ValueId {
        if let Some(id) = self.by_var[operand.0 as usize] {
            return id;
        }
        let var = self.function.var(operand);
        let id = ValueId(self.values.len() as u32);
        let canonical_storage = self.function.storage_of(operand).or_else(|| {
            var.constant_bits().map(|bits| CanonicalStorageId {
                space: CanonicalStorageSpace::Constant,
                offset: bits,
                size: var.size,
            })
        });
        self.values.push(GraphValue {
            id,
            var: var.clone(),
            canonical_storage,
        });
        self.by_var[operand.0 as usize] = Some(id);
        self.def_of.push(None);
        id
    }

    /// The value an operand already numbered names.
    fn value_of(&self, operand: VarId) -> ValueId {
        self.by_var[operand.0 as usize].expect("every operand is numbered before its payload")
    }

    /// The value `phi`, which `inst` became, defines. A merge's storage is the phi's to state, a
    /// cleared one included.
    fn merge(&mut self, inst: InstId, phi: &crate::function::PhiNode<VarId>) -> ValueId {
        let output = self.intern(phi.dst);
        self.values[output.0 as usize].canonical_storage = phi.canonical_storage;
        self.define(inst, Some(output));
        output
    }

    /// `inst` defines `output`.
    fn define(&mut self, inst: InstId, output: Option<ValueId>) {
        if let Some(output) = output {
            self.def_of[output.0 as usize] = Some(inst);
        }
    }
}

/// Where each of `values` values is read, as offsets and sites grouped by value: the transpose of
/// `inputs`, counted then placed in O(V + U), so a value's sites keep instruction then input order.
fn uses_by_value(
    values: usize,
    inputs: &crate::dense::Csr<InstId, ValueId>,
) -> (Vec<u32>, Vec<UseSite>) {
    let reads = || {
        (0..inputs.len() as u32).map(InstId).flat_map(|inst| {
            let row = inputs.get(inst).iter().enumerate();
            row.map(move |(input_idx, value)| (value.0 as usize, UseSite { inst, input_idx }))
        })
    };
    let mut offsets = vec![0u32; values + 1];
    for (value, _) in reads() {
        offsets[value + 1] += 1;
    }
    for value in 0..values {
        offsets[value + 1] += offsets[value];
    }
    let mut next = offsets.clone();
    let unplaced = UseSite {
        inst: InstId(0),
        input_idx: 0,
    };
    let mut sites = vec![unplaced; offsets[values] as usize];
    for (value, site) in reads() {
        sites[next[value] as usize] = site;
        next[value] += 1;
    }
    (offsets, sites)
}

impl SsaGraph {
    pub fn from_function(function: &SSAFunction) -> Self {
        Self::try_from_function(function).expect("SSA graph construction requires valid SSA")
    }

    /// Build a graph only after sealing the complete function-level SSA contract.
    #[expect(
        clippy::result_large_err,
        reason = "graph construction preserves the exact typed SSA validation failure at this artifact boundary"
    )]
    pub fn try_from_function(function: &SSAFunction) -> Result<Self, crate::SsaIntegrityError> {
        crate::validate_ssa_function(function)?;
        Ok(Self::from_function_with_storage(function))
    }

    pub(crate) fn from_function_with_storage(function: &SSAFunction) -> Self {
        let mut block_by_addr = BTreeMap::new();
        let mut block_order = Vec::new();
        let mut blocks = Vec::new();

        for (idx, &addr) in function.block_addrs().iter().enumerate() {
            let id = BlockId(idx as u32);
            block_by_addr.insert(addr, id);
            block_order.push(id);
            let size = function
                .get_block(addr)
                .map(|block| block.size)
                .unwrap_or_default();
            blocks.push(GraphBlock {
                id,
                addr,
                size,
                predecessors: Vec::new(),
                successors: Vec::new(),
                insts: Default::default(),
            });
        }

        for block in &mut blocks {
            block.predecessors = function
                .predecessors(block.addr)
                .into_iter()
                .map(|addr| {
                    block_by_addr
                        .get(&addr)
                        .copied()
                        .expect("validated predecessor must name an SSA block")
                })
                .collect();
            block.successors = function
                .successors(block.addr)
                .into_iter()
                .map(|addr| {
                    block_by_addr
                        .get(&addr)
                        .copied()
                        .expect("validated successor must name an SSA block")
                })
                .collect();
        }

        let mut numbering = ValueNumbering::new(function);
        // Sized from the arena's live count: an array grown by doubling holds up to twice its
        // instructions at the peak.
        let count = function.arena().live();
        let mut insts = Vec::with_capacity(count);
        let mut inputs = crate::dense::Csr::with_capacity(count, 2 * count);
        let mut reads = Vec::new();
        let mut inst_by_op = vec![None; function.id_limit()];
        let mut op_by_inst = Vec::with_capacity(count);
        let mut instructions = r2il::InstructionRuns::default();

        for block in function.blocks() {
            let block_id = block_by_addr[&block.addr];

            for (phi_idx, (op_id, phi)) in block.sited_phis().enumerate() {
                reads.clear();
                reads.extend(
                    phi.sources
                        .iter()
                        .map(|(_, value)| numbering.intern(*value)),
                );
                let inst_id = inputs.push_row(reads.iter().copied());
                let output = numbering.merge(inst_id, phi);
                let predecessors = phi
                    .sources
                    .iter()
                    .map(|(addr, _)| {
                        block_by_addr
                            .get(addr)
                            .copied()
                            .expect("validated phi predecessor must name an SSA block")
                    })
                    .collect();
                insts.push(GraphInst {
                    id: inst_id,
                    block: block_id,
                    ordinal: phi_idx,
                    output: Some(output),
                    payload: InstPayload::Phi { predecessors },
                });
                blocks[block_id.0 as usize].insts.push(inst_id);
                inst_by_op[op_id.index()] = Some(inst_id);
                op_by_inst.push(op_id);
            }

            for (op_idx, (op_id, op)) in block.sited().enumerate() {
                reads.clear();
                reads.extend(op.sources().map(|value| numbering.intern(*value)));
                let output = op.dst().map(|dst| numbering.intern(*dst));
                let payload = InstPayload::Op(op.map(&mut |operand| numbering.value_of(*operand)));
                let inst_id = inputs.push_row(reads.iter().copied());
                numbering.define(inst_id, output);
                insts.push(GraphInst {
                    id: inst_id,
                    block: block_id,
                    ordinal: block.phis().len() + op_idx,
                    output,
                    payload,
                });
                blocks[block_id.0 as usize].insts.push(inst_id);
                inst_by_op[op_id.index()] = Some(inst_id);
                op_by_inst.push(op_id);
                if let Some(from) = function.instruction_of(op_id) {
                    instructions.stamp(inst_id.0 as usize, from);
                }
            }
        }
        let entry = block_by_addr
            .get(&function.root())
            .copied()
            .unwrap_or(BlockId(0));

        let entry_lanes = function
            .entry_lanes()
            .map(|(lane, root)| (function.var(lane).clone(), function.var(root).clone()))
            .collect();
        let mut graph = Self {
            entry,
            block_order,
            blocks: blocks.into(),
            insts: insts.into(),
            values: Default::default(),
            def_of: Vec::new(),
            inputs,
            use_offsets: Vec::new(),
            use_sites: Vec::new(),
            value_of_var: Vec::new(),
            block_by_addr,
            value_index: Default::default(),
            inst_by_op,
            op_by_inst,
            runs_by_instruction: runs_by_instruction(&instructions),
            instructions,
            formal_projections: Default::default(),
            formal_roots: Default::default(),
            entry_lanes,
            entry_candidates: EntryCandidates::default(),
            walk_stops: WalkStops::default(),
        };
        graph.read_values(function, numbering);
        graph.index_walks();
        graph
    }

    /// This graph over `function` again, where an edit changed operands alone: which value an
    /// operation reads, never an operation, its place, its result or a width (ROADMAP D1006).
    /// The values are numbered anew and the places kept, so it is the graph built new. O(reads).
    pub(crate) fn renumbered(mut self, function: &SSAFunction) -> Self {
        let reads = self.use_sites.len();
        // What is numbered anew goes first, so one numbering is held at the peak.
        self.values = Default::default();
        (self.def_of, self.value_of_var) = (Vec::new(), Vec::new());
        (self.use_offsets, self.use_sites) = (Vec::new(), Vec::new());
        self.inputs = crate::dense::Csr::with_capacity(0, 0);
        self.value_index = Default::default();
        let mut numbering = ValueNumbering::new(function);
        let mut inputs = crate::dense::Csr::with_capacity(self.insts.len(), reads);
        for block in function.blocks() {
            for (_, phi) in block.sited_phis() {
                let reads = phi.sources.iter().map(|(_, value)| *value);
                let inst: InstId = inputs.push_row(reads.map(|value| numbering.intern(value)));
                self.insts[inst.0 as usize].output = Some(numbering.merge(inst, phi));
            }
            for (_, op) in block.sited() {
                let reads = op.sources().map(|value| numbering.intern(*value));
                let inst: InstId = inputs.push_row(reads);
                let output = op.dst().map(|dst| numbering.intern(*dst));
                numbering.define(inst, output);
                let held = &mut self.insts[inst.0 as usize];
                held.output = output;
                held.payload = InstPayload::Op(op.map(&mut |operand| numbering.value_of(*operand)));
            }
        }
        self.inputs = inputs;
        self.read_values(function, numbering);
        self.entry_candidates = EntryCandidates::of(&self);
        debug_assert!(
            self == Self::from_function_with_storage(function),
            "an operand edit moved more than the values"
        );
        self
    }

    /// Hold the values `numbering` named, and every index over them but the walks'.
    fn read_values(&mut self, function: &SSAFunction, numbering: ValueNumbering<'_>) {
        let ValueNumbering {
            values,
            by_var,
            def_of,
            ..
        } = numbering;
        let value = |operand: VarId| by_var[operand.0 as usize];
        self.formal_projections = (function.formal_projection_ids())
            .filter_map(|(operand, storage)| value(operand).map(|value| (value, *storage)))
            .collect();
        self.formal_roots = (function.formal_root_ids())
            .filter_map(|(operand, storage)| value(operand).map(|value| (value, *storage)))
            .collect();
        self.value_index = value_index_of(&values);
        (self.use_offsets, self.use_sites) = uses_by_value(values.len(), &self.inputs);
        self.values = values.into();
        self.def_of = def_of;
        self.value_of_var = by_var;
    }

    /// Build what a reaching walk reads of the graph instead of scanning it (`EntryCandidates`,
    /// `WalkStops`).
    pub(crate) fn index_walks(&mut self) {
        self.entry_candidates = EntryCandidates::of(self);
        self.walk_stops = WalkStops::of(self);
    }

    /// Whether the walk indexes still describe the graph: what a fixture that edits values breaks.
    pub(crate) fn walk_indexes_current(&self) -> bool {
        self.entry_candidates == EntryCandidates::of(self) && self.walk_stops == WalkStops::of(self)
    }

    /// The caller-supplied values of `storage` a walk reaching the entry finds, by value.
    pub(crate) fn entry_candidates(
        &self,
        storage: CanonicalStorageId,
    ) -> &[(CanonicalStorageId, ValueId)] {
        self.entry_candidates.at(storage)
    }

    /// Every caller-supplied value with its storage, in storage order (`EntryCandidates`).
    pub(crate) fn entry_values(&self) -> &[(CanonicalStorageId, ValueId)] {
        &self.entry_candidates.0
    }

    /// The caller's values at `location`, any width, by value (`EntryCandidates`). O(log C + k log k).
    pub fn entry_values_at(&self, location: r2source::CanonicalLocation) -> Vec<ValueId> {
        let held = self.entry_candidates.at_location(location).iter();
        let mut values = held.map(|(_, value)| *value).collect::<Vec<_>>();
        values.sort_unstable();
        values
    }

    /// The caller's values holding a byte of `slot`, by value: d0's holds s1's (OR30).
    /// O(log C + k log k), k the candidates starting within the widest one before `slot`.
    pub(crate) fn entry_values_over(&self, slot: CanonicalStorageId) -> Vec<ValueId> {
        let held = self.entry_candidates.near(slot).iter();
        let over = held.filter(|(storage, _)| storage.overlaps(slot));
        let mut values = over.map(|(_, value)| *value).collect::<Vec<_>>();
        values.sort_unstable();
        values
    }

    /// The caller's values no instruction's output overlaps a byte of, by value: what the body never
    /// writes (D774). A declared root's rebuild writes it whole, so its lanes stay out. O((I + C) log I).
    pub fn entry_values_unwritten(&self) -> Vec<ValueId> {
        let outputs = self.insts.iter().filter_map(|inst| inst.output);
        let written =
            Written::of(outputs.filter_map(|output| self.value(output)?.canonical_storage));
        let held = self.entry_candidates.0.iter();
        let unwritten = held.filter(|(storage, _)| !written.overlaps(*storage));
        let mut values = unwritten.map(|(_, value)| *value).collect::<Vec<_>>();
        values.sort_unstable();
        values
    }

    /// The one entry predicate (D693): the storage the caller filled that `value` is at the entry,
    /// as wide as it: a formal lane's projection its lane, an undefined version 0 its register.
    pub fn entry_storage(&self, value: ValueId) -> Option<CanonicalStorageId> {
        let held = self.value(value)?;
        let entry = || {
            (self.def_inst(value).is_none() && held.var.version == 0)
                .then_some(held.canonical_storage)
                .flatten()
        };
        let storage = self.formal_projection_storage(value).or_else(entry)?;
        (storage.size == held.var.size).then_some(storage)
    }

    /// `entry_storage` with no formal lane's projection: a register the caller left, not a lane a
    /// declaration states it passed (D774's projection-out ruling, for "hands back nothing").
    pub(crate) fn entry_storage_unprojected(&self, value: ValueId) -> Option<CanonicalStorageId> {
        (self.formal_projection_storage(value).is_none())
            .then(|| self.entry_storage(value))
            .flatten()
    }

    /// Whether the caller supplied this value: an entry value with no
    /// defining instruction, or a lane the declaration mints from one.
    pub fn caller_supplied(&self, value: ValueId) -> bool {
        self.entry_storage(value).is_some()
    }

    /// Whether this function's body wrote the value. It wrote no
    /// caller-supplied value, and no root the declaration rebuilt from its
    /// formals: the rebuild has a defining instruction, but that instruction
    /// restates what the caller passed rather than storing anything the body
    /// computed.
    pub fn written_by_body(&self, value: ValueId) -> bool {
        !self.caller_supplied(value) && !self.formal_roots.contains(value)
    }

    /// The lane storage an entry-lane projection stands for.
    pub fn formal_projection_storage(&self, value: ValueId) -> Option<CanonicalStorageId> {
        self.formal_projections.get(value).copied()
    }

    /// Every entry-lane projection with the lane it stands for.
    pub fn formal_projections(&self) -> impl Iterator<Item = (ValueId, &CanonicalStorageId)> {
        self.formal_projections.iter()
    }

    pub fn block_id_for_addr(&self, addr: u64) -> Option<BlockId> {
        self.block_by_addr.get(&addr).copied()
    }

    /// Return storage provenance already retained at the lift/SSA boundary.
    /// This lookup never parses or resolves the variable's display name.
    pub fn canonical_storage_for_var(&self, var: &SSAVar) -> Option<CanonicalStorageId> {
        self.value_id_for_var(var)
            .and_then(|value| self.value(value))
            .and_then(|value| value.canonical_storage)
    }

    pub fn value_id_for_var(&self, var: &SSAVar) -> Option<ValueId> {
        let values = &self.values;
        (self.value_index)
            .find(var.index_hash(), |at| values[at as usize].var == *var)
            .map(ValueId)
    }

    /// The instruction an operation or phi became.
    pub fn inst_for_op(&self, id: OpId) -> Option<InstId> {
        self.inst_by_op.get(id.index()).copied().flatten()
    }

    /// The operation or phi an instruction is.
    pub fn op_for_inst(&self, id: InstId) -> Option<OpId> {
        self.op_by_inst.get(id.0 as usize).copied()
    }

    /// Every block spelled by name, as the sealed function's `named_blocks` was: each operation
    /// and phi under its own `OpId`. For readers still keyed by name (F2.3's transitional
    /// readers, which P9 moves to values).
    pub fn named_blocks(&self) -> Vec<crate::SSABlock> {
        (self.blocks.iter())
            .map(|block| self.spelled_block(block))
            .collect()
    }

    /// One block spelled by name; see [`Self::named_blocks`].
    pub fn named_block(&self, addr: u64) -> Option<crate::SSABlock> {
        Some(self.spelled_block(self.block(self.block_id_for_addr(addr)?)?))
    }

    fn spelled_block(&self, block: &GraphBlock) -> crate::SSABlock {
        let spelled = |id: &ValueId| self.var(*id).clone();
        let insts = self.op_insts(block.id);
        let ops = (insts.iter())
            .filter_map(|inst| Some(self.op(*inst)?.map(&mut |id| spelled(id))))
            .collect();
        let ids = (insts.iter())
            .filter_map(|inst| self.op_for_inst(*inst))
            .collect();
        let phi_insts = self.phi_insts(block.id);
        let phis = (phi_insts.iter())
            .filter_map(|inst| {
                let phi = self.inst(*inst)?;
                let InstPayload::Phi { predecessors } = &phi.payload else {
                    return None;
                };
                let output = phi.output?;
                let sources = (predecessors.iter().zip(self.inputs(*inst)))
                    .filter_map(|(from, value)| Some((self.block(*from)?.addr, spelled(value))))
                    .collect();
                Some(crate::PhiNode {
                    dst: spelled(&output),
                    sources,
                    canonical_storage: self.value(output)?.canonical_storage,
                })
            })
            .collect();
        let phi_ids = (phi_insts.iter())
            .filter_map(|inst| self.op_for_inst(*inst))
            .collect();
        crate::SSABlock::with_ids(block.addr, block.size, (ops, ids), (phis, phi_ids))
    }

    /// The operation an instruction is; `None` for a phi.
    pub fn op(&self, id: InstId) -> Option<&SSAOp<ValueId>> {
        match &self.inst(id)?.payload {
            InstPayload::Op(op) => Some(op),
            InstPayload::Phi { .. } => None,
        }
    }

    /// A block's operations, in order, as its instructions after its phis.
    pub fn op_insts(&self, block: BlockId) -> &[InstId] {
        self.block(block)
            .map_or(&[][..], |held| &held.insts[self.phi_count(held)..])
    }

    /// A block's phis, as its first instructions.
    pub fn phi_insts(&self, block: BlockId) -> &[InstId] {
        self.block(block)
            .map_or(&[][..], |held| &held.insts[..self.phi_count(held)])
    }

    /// How many of a block's instructions are its phis: they stand first.
    fn phi_count(&self, block: &GraphBlock) -> usize {
        block.insts.partition_point(|inst| {
            self.insts
                .get(inst.0 as usize)
                .is_some_and(|inst| matches!(inst.payload, InstPayload::Phi { .. }))
        })
    }

    /// Where an operation's instruction stands among its block's operations,
    /// phis not counted. `None` for a phi.
    ///
    /// A presentation view of a sealed function, for spelling a site as
    /// `0x{block}:op:{n}` and for ordering what is spelled. A fact is keyed
    /// by the [`InstId`] or the [`OpId`], never by this.
    pub fn op_ordinal(&self, id: InstId) -> Option<usize> {
        let inst = self.inst(id)?;
        let block = self.blocks.get(inst.block.0 as usize)?;
        inst.ordinal.checked_sub(self.phi_count(block))
    }

    /// Where a walk over a sealed block from this instruction starts: the
    /// block's address and the instruction's place among the block's
    /// operations.
    ///
    /// A cursor for the walks that read the operations before or after an
    /// instruction, private to the crate. The way back from a place is the
    /// block's own [`SSABlock::op_id`](crate::FunctionSSABlock::op_id) and
    /// [`Self::inst_for_op`]; no fact is keyed by a place.
    pub(crate) fn walk_start(&self, id: InstId) -> Option<(u64, usize)> {
        Some((self.block_addr_of(id)?, self.op_ordinal(id)?))
    }

    /// The instruction a spelled site `0x{block}:{n}` names: the inverse of
    /// [`Self::op_ordinal`], for reading back a site a person wrote.
    /// The instructions of `block` strictly between two ordinals, in order.
    ///
    /// A block's instructions are held in ordinal order -- its phis, then its
    /// operations -- and an instruction's ordinal is its position there, so
    /// the range is a slice: `O(1)` to find rather than a walk of the block.
    pub fn insts_between(&self, block: BlockId, after: usize, before: usize) -> &[InstId] {
        self.block(block)
            .map(|block| &block.insts)
            .and_then(|insts| insts.get(after.saturating_add(1)..before.min(insts.len())))
            .unwrap_or(&[])
    }

    pub(crate) fn inst_spelled_at(&self, block_addr: u64, ordinal: usize) -> Option<InstId> {
        let block = self.block(self.block_id_for_addr(block_addr)?)?;
        block.insts.get(self.phi_count(block) + ordinal).copied()
    }

    /// The address of the block an instruction stands in.
    pub fn block_addr_of(&self, id: InstId) -> Option<u64> {
        Some(self.block(self.inst(id)?.block)?.addr)
    }

    /// Which machine instruction this operation came from.
    ///
    /// The one answer to that question. Looking it up in the lifted operations'
    /// index space instead was wrong from the first operation renaming added
    /// to a block, and wrong in silence.
    pub fn instruction_for_inst(&self, id: InstId) -> Option<u64> {
        self.instructions.of(id.0 as usize)
    }

    /// Every operation one machine instruction became, in order.
    ///
    /// This used to be answered by finding the instruction's span of *lifted*
    /// operations and reading that range out of the graph, which is a range in
    /// the wrong index space and misses a block the CFG split.
    pub fn insts_for_instruction(&self, from: u64) -> impl DoubleEndedIterator<Item = InstId> + '_ {
        let runs = &self.runs_by_instruction;
        let first = runs.partition_point(|(at, _)| *at < from);
        let end = runs.partition_point(|(at, _)| *at <= from);
        runs[first..end]
            .iter()
            .filter_map(|(_, run)| self.instructions.get(*run as usize))
            .flat_map(|run| (run.first..run.first + run.len).map(InstId))
    }

    /// What one instruction leaves in each storage it writes: the last value it defines there, in the order it leaves them.
    pub fn left_by(&self, from: u64) -> Vec<(CanonicalStorageId, ValueId)> {
        let mut seen = BTreeSet::new();
        let mut left = self
            .insts_for_instruction(from)
            .rev()
            .filter_map(|inst| self.inst(inst))
            .filter_map(|inst| Some((self.written_storage(inst)?, inst.output?)))
            .filter(|(storage, _)| seen.insert(*storage))
            .collect::<Vec<_>>();
        left.reverse();
        left
    }

    /// The value one instruction leaves in a storage.
    pub fn left_by_instruction(&self, from: u64, storage: CanonicalStorageId) -> Option<ValueId> {
        self.left_by(from)
            .into_iter()
            .find_map(|(held, value)| (held == storage).then_some(value))
    }

    pub fn block(&self, id: BlockId) -> Option<&GraphBlock> {
        self.blocks.get(id.0 as usize)
    }

    pub fn inst(&self, id: InstId) -> Option<&GraphInst> {
        self.insts.get(id.0 as usize)
    }

    /// The call a `CallUse` at `read` is read by: the first call after it in its block, which
    /// rename emits it for, a compiler-inserted one alike (D392: the one link). O(run).
    pub fn call_reading(&self, read: InstId) -> Option<InstId> {
        let inst = self.inst(read)?;
        let block = self.block(inst.block)?;
        (block.insts.get(inst.ordinal + 1..)?.iter())
            .copied()
            .find(|inst| self.op(*inst).is_some_and(|op| op.call().is_some()))
    }

    /// The values an instruction reads, in operand order; a phi's in its predecessors' order.
    pub fn inputs(&self, id: InstId) -> &[ValueId] {
        self.inputs.get(id)
    }

    /// Give back the room the values grew, once the seal has added the last entry value.
    pub(crate) fn shrink_to_fit(&mut self) {
        self.values.shrink_to_fit();
        self.def_of.shrink_to_fit();
        self.inputs.shrink_to_fit();
    }

    /// The storage an instruction writes: its output value's, which a phi shares with its merge.
    pub fn written_storage(&self, inst: &GraphInst) -> Option<CanonicalStorageId> {
        self.value(inst.output?)?.canonical_storage
    }

    pub fn value(&self, id: ValueId) -> Option<&GraphValue> {
        self.values.get(id.0 as usize)
    }

    /// An operation with each operand spelled as its variable, borrowed from
    /// this graph's one table of values. For a reader that still works in
    /// names (the renderer, until it reads values: doc/adr-renderer-printer.md);
    /// nothing is cloned.
    pub fn named_op(&self, op: &SSAOp<ValueId>) -> SSAOp<&SSAVar> {
        op.map(&mut |id| self.var(*id))
    }

    /// The value a function operand names, where an operation names it.
    pub fn value_of(&self, operand: crate::VarId) -> Option<ValueId> {
        self.value_of_var.get(operand.0 as usize).copied().flatten()
    }

    /// The variable a value is spelled as: its name, version and width.
    /// Every id an operation names is a value of this graph.
    pub fn var(&self, id: ValueId) -> &SSAVar {
        &self.values[id.0 as usize].var
    }

    /// Materialize an exact source-declared value at function entry.
    ///
    /// Calls read their register arguments implicitly. A parameter handed
    /// straight to a call therefore has no operation for graph construction to
    /// discover, even though the source function interface proves that the
    /// value exists. This adds that boundary value without inventing an
    /// instruction or a graph use; the exact call boundary supplies the read.
    pub(crate) fn ensure_entry_value(
        &mut self,
        var: SSAVar,
        storage: CanonicalStorageId,
    ) -> Option<ValueId> {
        if var.version != 0
            || var.size != storage.size
            || storage.space != CanonicalStorageSpace::Register
            || storage.size == 0
        {
            return None;
        }
        if let Some(id) = self.value_id_for_var(&var) {
            return (self.entry_storage(id) == Some(storage)).then_some(id);
        }
        let id = ValueId(u32::try_from(self.values.len()).ok()?);
        let hash = var.index_hash();
        self.values.push(GraphValue {
            id,
            var,
            canonical_storage: Some(storage),
        });
        let values = &self.values;
        (self.value_index).insert(id.0, hash, |at| values[at as usize].var.index_hash());
        self.def_of.push(None);
        self.use_offsets.push(self.use_sites.len() as u32);
        self.entry_candidates.insert(storage, id);
        Some(id)
    }

    /// Forget every recorded use. A fixture that empties the graph to make a
    /// malformed one uses this; nothing else may.
    #[cfg(test)]
    pub(crate) fn clear_use_sites(&mut self) {
        self.use_offsets.clear();
        self.use_sites.clear();
    }

    pub fn def_inst(&self, id: ValueId) -> Option<InstId> {
        self.def_of.get(id.0 as usize).copied().flatten()
    }

    /// The operation that defines `var`, when an operation rather than a
    /// phi does.
    pub fn defining_op(&self, var: &SSAVar) -> Option<&SSAOp<ValueId>> {
        let def = self.def_inst(self.value_id_for_var(var)?)?;
        match &self.inst(def)?.payload {
            InstPayload::Op(op) => Some(op),
            InstPayload::Phi { .. } => None,
        }
    }

    /// The `CallUse` reads minted just before the call spelled at `(block_addr, ordinal)`, found from
    /// its position: O(reads), where `call_boundary_reads` searches the block for the call.
    pub(crate) fn boundary_reads_spelled_at(&self, block_addr: u64, ordinal: usize) -> &[InstId] {
        let Some(block) = self
            .block_id_for_addr(block_addr)
            .and_then(|id| self.block(id))
        else {
            return &[];
        };
        let end = (self.phi_count(block) + ordinal).min(block.insts.len());
        let start = (block.insts[..end].iter().rev())
            .take_while(|inst| matches!(self.op(**inst), Some(SSAOp::CallUse { .. })))
            .count();
        &block.insts[end - start..end]
    }

    /// The `CallUse` reads `call` is read by, the inverse of `call_reading` (D392): each one after
    /// the call before it in its block. O(reads), from its ordinal (D389).
    pub fn call_boundary_reads(&self, call: InstId) -> Vec<InstId> {
        let Some((inst, block)) =
            (self.inst(call)).and_then(|inst| Some((inst, self.block(inst.block)?)))
        else {
            return Vec::new();
        };
        let before = inst.ordinal.min(block.insts.len());
        (block.insts[..before].iter().rev())
            .take_while(|inst| self.op(**inst).is_none_or(|op| op.call().is_none()))
            .filter(|inst| matches!(self.op(**inst), Some(SSAOp::CallUse { .. })))
            .copied()
            .collect()
    }

    pub fn use_sites(&self, id: ValueId) -> &[UseSite] {
        let start = self.use_offsets.get(id.0 as usize).copied().unwrap_or(0) as usize;
        let end = self
            .use_offsets
            .get(id.0 as usize + 1)
            .copied()
            .unwrap_or(self.use_sites.len() as u32) as usize;
        self.use_sites.get(start..end).unwrap_or(&[])
    }
}
