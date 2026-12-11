//! What the certificates of a prepared function say renders no statement, read off r2ssa's facts
//! alone; the values and the ledger read the one set (ROADMAP D5).

use r2ssa::InstId;

/// The instructions a certificate says render no statement, indexed once per function.
pub(crate) struct Elisions {
    round_trips: r2ssa::dense::IdSet<InstId>,
}

impl Elisions {
    pub(crate) fn of(prepared: &r2ssa::SsaArtifact) -> Self {
        let round_trips = (prepared.certificates().memory_round_trips.covered())
            .map(|access| access.inst)
            .collect();
        Self { round_trips }
    }

    /// Why a certificate says `inst` renders no statement, or `None`.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entry_predicate_outside_graph,
            reason = "asks whether an output is a projection at all, not which lane the caller filled (D774)"
        )
    )]
    pub(crate) fn reason(
        &self,
        prepared: &r2ssa::SsaArtifact,
        inst: InstId,
    ) -> Option<crate::ledger::ElisionReason> {
        use crate::ledger::ElisionReason;
        let certificates = prepared.certificates();
        let graph = prepared.graph();
        let output = graph.inst(inst).and_then(|inst| inst.output);
        let call_define = graph.inst(inst).is_some_and(|inst| {
            matches!(
                inst.payload,
                r2ssa::InstPayload::Op(r2ssa::SSAOp::CallDefine { .. })
            )
        });
        if certificates.compiler_inserted.contains(inst) {
            Some(ElisionReason::CompilerInserted)
        } else if certificates.stack_frame_round_trip_by_inst.contains(inst) {
            Some(ElisionReason::StackFrame)
        } else if certificates.machine_return_control_by_inst.contains(inst)
            || certificates.return_control_carriers.contains(inst)
        {
            Some(ElisionReason::ReturnControl)
        } else if certificates.dead_frame_stores.contains(inst)
            || certificates.dead_frame_store_values.contains(inst)
        {
            // A store into a slot this function owns and nothing reads.
            Some(ElisionReason::DeadFrameSlotStore)
        } else if self.round_trips.contains(inst) {
            Some(ElisionReason::MemoryRoundTrip)
        } else if output.is_some_and(|value| graph.formal_projection_storage(value).is_some()) {
            // The lane of an entry register a formal was minted from: the declaration defines it.
            Some(ElisionReason::CallerSuppliedEntryValue)
        } else if call_define
            && output.is_some_and(|value| !certificates.call_results.contains(value))
        {
            // What a call left in a register no result certificate claims.
            Some(ElisionReason::UnclaimedCallClobber)
        } else if certificates.call_return_address_stores.contains(inst) {
            Some(ElisionReason::CallReturnAddress)
        } else if certificates.direct_call_target_carriers.contains(inst) {
            Some(ElisionReason::DirectCallTarget)
        } else if certificates.stack_geometry.insts.contains(inst) {
            Some(ElisionReason::DeadStackBase)
        } else {
            None
        }
    }
}
