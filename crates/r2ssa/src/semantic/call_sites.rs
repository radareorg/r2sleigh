//! Where the body calls, in canonical identity.

use super::*;

#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub(crate) fn collect_call_sites(
    function: BuildFacts<'_>,
    graph: &SsaGraph,
    prep_facts: Option<&DecompilePrepFacts>,
) -> CallSiteFacts {
    let mut facts = CallSiteFacts::default();
    let mut next_id = 0u32;
    let mut frames = TailFrames::new(function, graph, prep_facts, &mut facts.off_frame_tails);

    for &block_addr in function.block_addrs() {
        let Some(block) = graph.block_id_for_addr(block_addr) else {
            continue;
        };
        let insts = graph.op_insts(block);
        let fallthrough = match function
            .cfg()
            .get_block(block_addr)
            .map(|block| &block.terminator)
        {
            Some(BlockTerminator::Call { fallthrough, .. })
            | Some(BlockTerminator::IndirectCall { fallthrough }) => *fallthrough,
            _ => None,
        };

        for (op_idx, &inst_id) in insts.iter().enumerate() {
            let Some(op) = graph.op(inst_id) else {
                continue;
            };
            let id = CallSiteId(next_id);
            // The raw input names which instructions are call sites; a transfer with no
            // instruction is synthetic and belongs to no source-described site.
            let Some(flow) = op.transfer() else {
                continue;
            };
            let target = *flow.target;
            let raw_identity =
                (flow.instruction).and_then(|instruction| function.raw_call_site_at(instruction));
            let tail = |identity| tails_through(function, graph, identity, (target, flow.direct));
            let transfer = if flow.call {
                CallSiteTransfer::Call
            } else if raw_identity.is_some_and(tail) && frames.leaves(block_addr, op_idx, inst_id) {
                CallSiteTransfer::TailCall
            } else {
                continue;
            };
            let target_id = target;
            next_id = next_id.saturating_add(1);
            let direct_target = resolve_graph_literal_value(graph, prep_facts, target_id)
                .or_else(|| raw_identity.and_then(direct_target_from_raw_identity))
                .or_else(|| function.slot_target(raw_identity?));
            // An indirect transfer enters only the constant its target is; a slot it reads is no
            // entry, and only the source's `CallSlot`/`TailSealedSlot` proves it a sealed import's.
            let entered = if flow.direct {
                direct_target
            } else {
                resolve_const_value(graph, prep_facts, target_id)
            };
            let reaches = entered.map(CallReach::Entry).or_else(|| {
                let slot = function.slot_target(raw_identity?);
                slot.map(CallReach::SealedImportSlot)
            });
            facts.by_inst.insert(inst_id, id);
            facts.by_id.insert(
                id,
                CallSiteFact {
                    id,
                    at: inst_id,
                    raw_identity,
                    target: target_id,
                    direct_target,
                    reaches,
                    target_slot: (flow.instruction)
                        .and_then(|instruction| function.raw_call_slot_at(instruction)),
                    fallthrough: if transfer == CallSiteTransfer::TailCall {
                        None
                    } else if op_idx + 1 == insts.len() {
                        fallthrough
                    } else {
                        None
                    },
                    transfer,
                    memory_effect: CallMemoryEffect::Unknown,
                    callee_linkage: raw_identity
                        .map_or(r2source::AdvisoryCalleeLinkage::Unknown, |identity| {
                            function.callee_linkage(identity)
                        }),
                },
            );
        }
    }

    facts
}

/// Whether a jump through `target` is the tail call the source names at `identity`.
fn tails_through(
    function: BuildFacts<'_>,
    graph: &SsaGraph,
    identity: SourceCallSiteIdentity,
    (target, direct): (crate::graph::ValueId, bool),
) -> bool {
    let named = graph
        .value(target)
        .is_some_and(|value| value.canonical_storage == Some(identity.target()));
    // A direct jump names its target; else a slot in memory or the register it goes through.
    let through =
        named || (!direct && identity.target().space == crate::CanonicalStorageSpace::Ram);
    function.is_tail_call_site(identity) && through
}

/// Where the stack pointer stands at the tails a body names: one reaching solve, built at the
/// first tail that asks, and the tails it refuses.
struct TailFrames<'a, 'r> {
    function: BuildFacts<'a>,
    graph: &'a SsaGraph,
    prep: Option<&'a DecompilePrepFacts>,
    stack_pointer: Option<Option<ReachingStorage<'a>>>,
    refused: &'r mut crate::dense::IdSet<InstId>,
}

impl<'a, 'r> TailFrames<'a, 'r> {
    fn new(
        function: BuildFacts<'a>,
        graph: &'a SsaGraph,
        prep: Option<&'a DecompilePrepFacts>,
        refused: &'r mut crate::dense::IdSet<InstId>,
    ) -> Self {
        Self {
            function,
            graph,
            prep,
            stack_pointer: None,
            refused,
        }
    }

    /// Whether the stack pointer stands at its entry value as the jump `inst` finds it: the
    /// caller's return address is where it was, so the callee returns to this one's caller (D796).
    fn leaves(&mut self, block_addr: u64, op_index: usize, inst: InstId) -> bool {
        let (function, graph) = (self.function, self.graph);
        let states = self.stack_pointer.get_or_insert_with(|| {
            (function.stack_pointer_carrier()).map(|sp| ReachingStorage::new(function, graph, sp))
        });
        let entering = super::shared::call_entering_stack_pointer_offset(
            self.prep,
            graph,
            block_addr,
            op_index,
            states.as_mut(),
        );
        let entry = StackAddressRoot {
            base: StackAddressBase::StackPointer,
            offset: 0,
        };
        if entering.is_some_and(|(root, moved)| root == entry && !moved) {
            return true;
        }
        r2il::refusal_evidence!(
            "tail-call-frame",
            "jump at ({block_addr:#x}, {op_index}) leaves with the stack pointer at {entering:?}, not its entry value"
        );
        self.refused.insert(inst);
        false
    }
}

pub(crate) fn direct_target_from_raw_identity(identity: SourceCallSiteIdentity) -> Option<u64> {
    let target = identity.target();
    matches!(
        target.space,
        CanonicalStorageSpace::Constant | CanonicalStorageSpace::Ram
    )
    .then_some(target.offset)
}
