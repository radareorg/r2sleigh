//! The three stages an SSA function passes through, each a type
//! (doc/adr-stable-identity.md, "Stages").
//!
//! - [`Lifted`]: built from the lift and open for change. Optimisation runs
//!   here, through the plans an `EditPlan` states.
//! - [`Prepared`]: the validator holds (`validate_ssa_function`, dominance
//!   included). Nothing is derived from it yet, and nothing changes it but
//!   [`Prepared::seal`].
//! - [`Sealed`]: the function as every fact describes it, with the facts.
//!   It has no `&mut` path to its blocks, so a fact can never answer for
//!   blocks that have since changed, and no revision has to say whether it
//!   still does.
//!
//! Sealing is one fixed sequence, private to this module: the boundary
//! constants, the entry lanes and the forwarded copies rewrite the blocks;
//! the demand pass plans its releases over a provisional graph; then the prep
//! facts are collected once, the graph is final, and the source's formals
//! are read off it. No step can be called on its own, so none can run twice.
//!
//! The validator is the precondition of both [`Prepared`] and [`Sealed`]: an
//! entry-lane formal is the caller's value, live at entry with no definition,
//! and the whole register it is a lane of is rebuilt at a fresh version from
//! the caller's own register (step 4 of the ADR).

use std::ops::Deref;

use crate::control::{SsaExecutionStopReason, SsaPrepareError, SsaWorkControl};
use crate::graph::SsaGraph;
use crate::integrity::{SsaIntegrityError, validate_ssa_function};
use crate::machine_context::SourceMachineContext;

use super::{DecompilePrepFacts, InterfaceQuestions, SSAFunction};

/// A function as the lift built it: the only stage whose blocks open for
/// change.
///
/// A pass changes it through an `EditPlan`; a test that writes a fixture
/// changes it a block at a time. Either way nothing has been derived from it
/// yet, so nothing can go stale.
#[derive(Debug, Clone)]
pub struct Lifted {
    ir: SSAFunction,
}

impl Lifted {
    /// A function to change before it is prepared.
    pub fn new(ir: SSAFunction) -> Self {
        Self { ir }
    }

    /// One block, open for any change in variables by name: what the block
    /// gains is minted an id and interned, and what it loses is tombstoned.
    pub fn edit_block(&mut self, addr: u64) -> Option<super::NamedBlockMut<'_>> {
        self.ir.named_block_for_change(addr)
    }

    /// Run the decompiler's optimisation over the function and validate what
    /// it leaves.
    ///
    /// The optimisation reads the interface for the return projection only.
    pub(crate) fn prepare<C: SsaWorkControl + ?Sized>(
        mut self,
        config: &crate::optimize::DecompilePrepConfig,
        (return_carriers, by_place, calls): (
            &[r2source::CanonicalStorageId],
            Option<&crate::phi::PlaceReads<'_>>,
            &crate::lanes::CallResults,
        ),
        control: &C,
    ) -> Result<Prepared, SsaPrepareError> {
        control.poll()?;
        // What each operation wrote, before an optimisation folds it away.
        self.ir.capture_written(calls);
        let config: crate::optimize::OptimizationConfig = config.into();
        crate::optimize::optimize_function_with_return_and_control(
            &mut self.ir,
            &config,
            return_carriers,
            by_place,
            control,
        )?;
        self.validate().map_err(super::integrity_refusal)
    }

    /// Run a configured optimisation and validate what it leaves.
    pub(crate) fn optimize_and_validate<C: SsaWorkControl + ?Sized>(
        mut self,
        config: &crate::optimize::OptimizationConfig,
        control: &C,
    ) -> Result<Prepared, SsaPrepareError> {
        // As `prepare`: what each operation wrote, before an optimisation folds it away.
        self.ir
            .capture_written(&crate::lanes::CallResults::default());
        crate::optimize::optimize_function_with_control(&mut self.ir, config, control)?;
        self.validate().map_err(super::integrity_refusal)
    }

    /// The function, prepared as it stands: the validator is the whole of
    /// the precondition. Its typed error names the block and the edge it
    /// disagreed about.
    #[expect(
        clippy::result_large_err,
        reason = "the validator's typed failure is the refusal; it is mapped once, at the artifact boundary"
    )]
    pub fn validate(self) -> Result<Prepared, SsaIntegrityError> {
        validate_ssa_function(&self.ir)?;
        Ok(Prepared { ir: self.ir })
    }
}

impl Deref for Lifted {
    type Target = SSAFunction;

    fn deref(&self) -> &SSAFunction {
        &self.ir
    }
}

/// A validated function, not yet sealed.
///
/// `validate_ssa_function` holds: every value defined once, every use
/// dominated, the blocks and the graph agree. Its only way forward is
/// [`Self::seal`], which consumes it, so it is sealed at most once:
///
/// ```compile_fail,E0382
/// fn twice(prepared: r2ssa::Prepared, context: &r2ssa::SourceMachineContext) {
///     let _first = prepared.seal(context);
///     let _second = prepared.seal(context);
/// }
/// ```
///
/// where sealing it once is what every artifact does:
///
/// ```no_run
/// fn once(prepared: r2ssa::Prepared, context: &r2ssa::SourceMachineContext) {
///     let _sealed = prepared.seal(context);
/// }
/// ```
#[derive(Debug)]
pub struct Prepared {
    ir: SSAFunction,
}

impl Prepared {
    /// The function as built, before its seal.
    pub(crate) const fn function(&self) -> &SSAFunction {
        &self.ir
    }

    /// The function, given back as an IR with no stage: whatever is done to
    /// it next starts again from [`Lifted`].
    pub fn into_function(self) -> SSAFunction {
        self.ir
    }

    /// The same prepared function under the name the source gives it. A
    /// name is presentation, and no fact reads it.
    pub(crate) fn named(mut self, name: String) -> Self {
        self.ir.name = Some(name);
        self
    }

    /// A pass over this function's provisional or recovery facts moved past its height: the seal
    /// refuses it.
    pub(crate) fn note_exhausted(&mut self, exhausted: crate::fixpoint::Exhausted) {
        self.ir.note_exhausted(exhausted);
    }

    /// State what each direct callee leaves as found, for a build kept against other statements.
    /// The frame walk decided again against a restatement's callees (D365): the build stands.
    pub(crate) fn restate_frame_points(&mut self, points: crate::semantic::FramePoints) {
        self.ir.restate_frame_points(points);
    }

    pub(crate) fn set_callee_passes(&mut self, preserved: &super::CalleePreservedCarriers) {
        self.ir.set_callee_passes(preserved);
    }

    /// The same function, its result's decision resting on `premise` (D592).
    pub(crate) fn assuming_result(mut self, premise: r2source::Premise) -> Self {
        self.ir.record_result_premise(premise);
        self
    }

    /// What each direct callee's parameter list rests on (D592).
    pub(crate) fn set_callee_premises(
        &mut self,
        premises: std::sync::Arc<std::collections::BTreeMap<u64, r2source::Premises>>,
    ) {
        self.ir.set_callee_premises(premises);
    }

    /// The same function, resting on `premises` beside its own (D701).
    pub(crate) fn assuming(mut self, premises: r2source::Premises) -> Self {
        for premise in premises.iter() {
            self.ir.record_premise(premise);
        }
        self
    }

    /// The same function, its walk having ended at these calls on a model's word.
    pub(crate) fn with_assumed_exits(mut self, exits: &super::AssumedExits) -> Self {
        self.ir.record_assumed_exits(exits);
        self
    }

    /// The def-use graph of the function as it stands: none of the passes sealing runs, and none of
    /// the facts it derives. `O(n)`.
    pub(crate) fn def_use_graph(&self) -> SsaGraph {
        SsaGraph::from_function_with_storage(&self.ir)
    }

    /// The prep facts of a function that is analysed here and never sealed:
    /// interface recovery reads them off the provisional function it
    /// recovers from.
    pub(crate) fn provisional_prep_facts<C: SsaWorkControl + ?Sized>(
        &self,
        control: &C,
    ) -> Result<super::Provisional, SsaExecutionStopReason> {
        let graph = SsaGraph::from_function_with_storage(&self.ir);
        let facts = (self.ir).collect_decompile_prep_facts_with_control(&graph, None, control)?;
        Ok(super::Provisional { graph, facts })
    }

    /// Seal the function: the fixed sequence that rewrites the blocks for
    /// the last time, then derives the facts every later stage reads from
    /// them.
    ///
    /// 1. Boundary constants the machine context states.
    /// 2. Entry-lane projections for every formal lane.
    /// 3. Copy forwarding, so a copied value's readers are counted where they
    ///    are.
    /// 4. The demand pass: over a graph of the function as it now stands,
    ///    plan the INSERT bases nothing reads; apply the plan and build the
    ///    graph again only where it released one.
    /// 5. The prep facts, collected once, with the interface's frame
    ///    geometry where the context's ABI model holds it coherent.
    /// 6. The source's formals, materialised in the graph and installed in
    ///    the prep facts where they are exact.
    ///
    /// `O(n)` per rewrite and per collection; the graph is built once, twice
    /// for a function the demand pass changes.
    ///
    /// The sealed function validates as the prepared one did, and a function whose recovery or
    /// prep pass exhausted refuses here, so no seal-only reader sees partial facts.
    pub fn seal(self, machine_context: &SourceMachineContext) -> Result<Sealed, SsaPrepareError> {
        let mut ir = self.ir;
        if let Some(exhausted) = ir.exhausted() {
            return Err(SsaPrepareError::Exhausted(exhausted));
        }
        ir.seal_written();
        ir.apply_boundary_constants(machine_context);
        ir.mint_entry_lane_projections(machine_context);
        // Before the graph, so every fact built from it counts readers of a
        // copied value where they are, not where the copy was. It rewrites
        // reads to variables the validated function already defines.
        ir.forward_copies();
        let graph = SsaGraph::from_function_with_storage(&ir);
        // A lane write whose untouched bytes nothing reads does not read the
        // value it was written into (`demand`); releasing those bases changes
        // an operand, so the graph is taken once more where it did.
        let released = super::release_undemanded_bytes(&ir, machine_context, &graph);
        let mut graph = if released.is_empty() {
            graph
        } else {
            // The first graph goes before the second is built, so one is held at the peak.
            drop(graph);
            ir.apply_edits(released);
            SsaGraph::from_function_with_storage(&ir)
        };
        // The last edit is behind: the sealed function lives as long as the analysis.
        ir.shrink_to_fit();
        let mut prep = ir
            .collect_decompile_prep_facts_with_control(
                &graph,
                InterfaceQuestions::new(machine_context).for_frame_geometry(),
                &crate::control::UncheckedSsaWorkControl,
            )
            .expect("an unchecked control never stops");
        if let Some(exhausted) = prep.exhausted {
            return Err(SsaPrepareError::Exhausted(exhausted));
        }
        crate::semantic::ensure_source_formal_parameter_values(&mut graph, machine_context);
        graph.shrink_to_fit();
        // Once per graph, not per walk (doc/adr-cold-closure.md, Reaching walks).
        debug_assert!(graph.walk_indexes_current(), "a walk index is stale");
        let formal_parameters =
            crate::semantic::collect_source_formal_parameter_facts(&graph, machine_context, None);
        prep.install_exact_formal_parameters(&graph, &formal_parameters);
        validate_ssa_function(&ir).map_err(super::integrity_refusal)?;
        ir.drop_operations();
        let folded = Folded {
            prepared: crate::constant::fold_all(&graph, Some(&prep)),
            bare: crate::constant::fold_all(&graph, None),
        };
        Ok(Sealed {
            ir,
            prep,
            graph,
            folded,
        })
    }
}

impl Deref for Prepared {
    type Target = SSAFunction;

    fn deref(&self) -> &SSAFunction {
        &self.ir
    }
}

/// A sealed function: its graph, which owns each operation from here, the prep facts collected
/// from it, and the function's control flow and records; its blocks of operations went at the seal
/// (doc/adr-one-ir.md, MM.6).
///
/// Nothing reaches the graph mutably. A sealed function, owned or not, hands out only shared
/// views of it:
///
/// ```compile_fail,E0596
/// fn edit(mut sealed: r2ssa::Sealed) {
///     sealed.graph().blocks.clear();
/// }
/// ```
///
/// while reading its operations is what every consumer does:
///
/// ```no_run
/// fn read(artifact: &r2ssa::SsaArtifact) -> usize {
///     artifact.named_blocks()[0].ops().len()
/// }
/// ```
#[derive(Debug, Clone)]
pub struct Sealed {
    ir: SSAFunction,
    prep: DecompilePrepFacts,
    graph: SsaGraph,
    folded: Folded,
}

/// What each value of the sealed graph folds to, computed once at the seal
/// (`crate::constant::fold_all`): with what preparation proved admitted, and
/// from the graph alone.
#[derive(Debug, Clone)]
pub(crate) struct Folded {
    pub(crate) prepared: crate::dense::IdVec<crate::graph::ValueId, Option<u64>>,
    pub(crate) bare: crate::dense::IdVec<crate::graph::ValueId, Option<u64>>,
}

impl Sealed {
    /// The function every fact describes.
    pub fn function(&self) -> &SSAFunction {
        &self.ir
    }

    /// The decompiler-prep facts, collected once, from these blocks.
    pub fn decompile_prep_facts(&self) -> &DecompilePrepFacts {
        &self.prep
    }

    /// The graph, built once, from these blocks.
    pub fn graph(&self) -> &SsaGraph {
        &self.graph
    }

    /// The constant folds of every value, computed once at the seal.
    pub(crate) fn folded(&self) -> &Folded {
        &self.folded
    }

    /// The same sealed function under the name the source gives it. A name
    /// is presentation, and no fact reads it.
    pub(super) fn named(mut self, name: String) -> Self {
        self.ir.name = Some(name);
        self
    }

    /// The artifact over this sealed function: liveness and the semantic
    /// facts, collected from the prep facts as they were sealed. Neither is
    /// written into the other afterwards (`SsaArtifact::formal_parameter_of`
    /// asks both).
    pub(super) fn into_artifact<C: SsaWorkControl + ?Sized>(
        self,
        machine_context: SourceMachineContext,
        finish: super::Finish,
        control: &C,
        prepare_entry_bytes: Option<usize>,
    ) -> Result<super::SsaArtifact, SsaPrepareError> {
        use r2il::allocation::{Evidence, grown, live_bytes};
        let prepared_bytes = live_bytes();
        let (mut facts, liveness) =
            crate::semantic::PreparedFunctionFacts::collect_with_context_and_control(
                crate::semantic::CollectionOver {
                    function: &self.ir,
                    prep: Some(&self.prep),
                    graph: &self.graph,
                    assumptions: &crate::AssumptionSet::default(),
                    machine_context: Some(&machine_context),
                    site: "prepare",
                    certified: crate::semantic::Certified::Whole,
                    prefix: None,
                },
                control,
            )?;
        // A fact that names a value its read does not stand behind is r2ssa's defect, refused with
        // the function rather than handed to a reader (ROADMAP D68).
        if !crate::fact_mutants::facts_unchecked() {
            crate::integrity::validate_boundary_values(&self.ir, &self.graph, &facts)
                .map_err(super::integrity_refusal)?;
        }
        // What one prepared function holds is the space every later stage has
        // to work above, so it is reported beside the phases that built it.
        r2il::refusal_evidence!(
            "prepare-held",
            "{:#x}/{} holds {} bytes after preparation: function+graph {} facts {}",
            self.ir.entry,
            self.ir.num_blocks(),
            Evidence(grown(prepare_entry_bytes, live_bytes())),
            Evidence(grown(prepare_entry_bytes, prepared_bytes)),
            Evidence(grown(prepared_bytes, live_bytes()))
        );
        let crate::semantic::CollectedLiveness {
            live_out,
            ignored_reads,
        } = liveness;
        facts.body_boundary = finish.body_boundary;
        let unobserved_merges = crate::deadphi::DeadPhis::find(&self.graph, &live_out, &facts);
        let aggregate_accesses = crate::aggregate_access::collect_aggregate_access_projections(
            &crate::aggregate_access::ProjectionSources {
                graph: &self.graph,
                views: &self.prep.views,
                addresses: &facts.addresses,
                accesses: &facts.structured.memory_accesses,
                stack_slots: &facts.certificates.stack_slots,
                machine_context: &machine_context,
                values: &facts.values,
                objects: &facts.objects,
            },
        );
        let member_calls = crate::member_call::collect_member_calls(
            &self.graph,
            &facts.call_sites,
            &aggregate_accesses,
            &machine_context,
        );
        // The obligations are about the native instructions of the lift the
        // function came from; a span the obligations cannot bind means the
        // lift and the function disagree.
        if let Some(spans) = finish.native_spans
            && !facts
                .obligations
                .bind_genuine_native_spans(spans, self.ir.compiler_inserted_blocks())
        {
            return Err(super::malformed_ssa_input());
        }
        control.poll()?;
        Ok(super::SsaArtifact {
            authority: super::SsaArtifactAuthority::new(),
            provenance: finish.provenance,
            sealed: self,
            liveness: super::ArtifactLiveness {
                live_out,
                ignored_reads,
            },
            unobserved_merges,
            facts,
            machine_context,
            aggregate_accesses,
            member_calls,
            spellings: finish.spellings,
        })
    }
}
