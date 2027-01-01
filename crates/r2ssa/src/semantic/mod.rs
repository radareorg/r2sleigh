//! Canonical semantic sidecar facts for prepared SSA functions.
//!
//! These facts keep object, memory, predicate, and call-site provenance in
//! `r2ssa` so downstream crates stop reconstructing them independently.

mod assumptions;
mod boundaries;
mod build_facts;
mod call_boundary;
mod call_sites;
mod certificates;
mod control_domains;
mod covering;
mod declared_slots;
mod facts;
mod frame_reach;
mod loops;
mod objects;
mod predicates;
mod prefix;
mod private_objects;
mod reaching;
mod shared;
mod structured;
mod supervisor;
#[cfg(test)]
mod tests;
mod trips;
mod versions;

pub use call_boundary::{BoundaryRefusal, CallBoundaries, CallBoundary};
pub use supervisor::SupervisorCall;
pub use versions::{
    LocationVersion, MemoryVersionFacts, OpenSpan, VersionRefusal, VersionedLocation,
};

pub(crate) use assumptions::*;
pub(crate) use boundaries::*;
pub(crate) use build_facts::BuildFacts;
pub(crate) use call_sites::*;
pub use certificates::*;
pub use control_domains::*;
pub(crate) use declared_slots::*;
pub use facts::*;
pub(crate) use frame_reach::{Access, Accesses, Evidence, FrameWalk, PlaceBits, PlaceFacts, walk};
pub use frame_reach::{CallFrameReach, DynamicFrame, FramePoints, FrameReach};
pub(crate) use loops::*;
pub(crate) use objects::*;
pub(crate) use predicates::*;
pub(crate) use prefix::*;
pub(crate) use private_objects::MemoryRoundTrips;
pub(crate) use private_objects::*;
pub(crate) use reaching::ReachingStorage;
pub(crate) use shared::*;
pub(crate) use structured::*;
pub(crate) use trips::*;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use r2il::SpaceId;
use serde::{Deserialize, Serialize};

use crate::address::{AddressProvenanceFacts, collect_address_provenance};
use crate::assumption::{AssumptionSet, AssumptionSubject, AssumptionUsageReport, AssumptionValue};
use crate::bytes::ByteMask;
use crate::cfg::BlockTerminator;
use crate::function::{DecompilePrepFacts, SSAFunction, StackAddressBase, StackAddressRoot};
use crate::graph::{InstId, InstPayload, SsaGraph, UseSite, ValueId};
use crate::machine_context::{
    MachineRegisterGeometryState, SOURCE_FUNCTION_INTERFACE_SCHEMA_VERSION,
    SOURCE_TYPE_GRAPH_SCHEMA_VERSION, SourceCallResult, SourceCallSiteIdentity, SourceCarrierKind,
    SourceFunctionReturn, SourceLogicalValue, SourceMachineContext, SourceStackAllocationContract,
    SourceStackSlotRole, SourceStackSlotSpec, SourceTypeKind,
};
use crate::obligation::{SeedingFacts, SemanticObligationInventory};
use crate::op::SSAOp;
use crate::span::StorageSpans;
use crate::var::{CanonicalStorageId, CanonicalStorageSpace, SSAVar};

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub struct PreparedFunctionFacts {
    /// The static phases' facts, shared with a kept build's held prefix (D289).
    pub addresses: std::sync::Arc<AddressProvenanceFacts>,
    /// What every value can be. One answer, where each question used to walk
    /// the graph for a bound of its own.
    pub values: std::sync::Arc<crate::values::ValueRanges>,
    pub objects: ObjectModel,
    pub memory: MemorySSAFacts,
    pub predicates: std::sync::Arc<PredicateFacts>,
    pub call_sites: std::sync::Arc<CallSiteFacts>,
    pub boundaries: SourceBoundaryFacts,
    pub structured: StructuredDataflowFacts,
    pub control_domains: ControlDomainFacts,
    /// The frame objects no address naming them ever leaves the function:
    /// not stored, handed to a call, returned, or used by an access the model
    /// could not place. Nothing outside the function can read or write them.
    pub private_stack_objects: BTreeSet<ObjectId>,
    pub certificates: PreparedFunctionCertificates,
    /// The bytes of each value the function's meaning reads; `None` where an exit hands registers
    /// to code outside the graph.
    pub demanded: Option<crate::demand::DemandedBytes>,
    /// Which values are one location's successive contents (D470): r2dec's renaming reads it.
    pub classes: crate::local_classes::LocalClasses,
    pub obligations: SemanticObligationInventory,
    pub assumptions: AssumptionSet,
    pub applied_assumption_bindings: Vec<PreparedAssumptionBinding>,
    pub assumption_usage: AssumptionUsageReport,
    /// What the body states at its boundary, where its interface was recovered from it: the slot
    /// uses its parameters were minted from and its result lanes' bytes (doc/adr-call-boundary.md).
    pub body_boundary: Option<std::sync::Arc<crate::body_boundary::BodyBoundary>>,
}

/// What one collection reads, so the phases take one name rather than six.
pub(crate) struct CollectionOver<'a> {
    pub(crate) function: &'a SSAFunction,
    /// The prep facts of `function`, where it was prepared: the sealed
    /// function's, or a provisional function's own.
    pub(crate) prep: Option<&'a crate::function::DecompilePrepFacts>,
    pub(crate) graph: &'a SsaGraph,
    pub(crate) assumptions: &'a AssumptionSet,
    pub(crate) machine_context: Option<&'a SourceMachineContext>,
    /// Which caller asked, so a trace says which of the three collections it is.
    pub(crate) site: &'static str,
    pub(crate) certified: Certified,
    /// The build's static facts where a construction holds them (D289); collected here otherwise.
    pub(crate) prefix: Option<&'a StaticPrefix>,
}

/// Which certificates a collection derives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Certified {
    Whole,
    /// The return controls alone, which is all interface recovery reads (doc/adr-callee-builds.md).
    ReturnControls,
}

/// What each phase of the collector cost, and how much it produced.
///
/// One function in a binary built at `-O2` grew past the harness's memory limit
/// inside this collector while the same function alone took two seconds; the
/// phase that grows is the one to trace, and nothing downstream could tell
/// which it was. The bytes matter as much as the milliseconds, and for the same
/// reason: a count of entries says nothing about what each entry holds.
///
/// Each mark reports the time and the bytes *that phase* spent, rather than the
/// running total from the collector's entry, so a reader does not have to
/// difference the lines. Off the trace, a mark costs a branch.
struct PhaseRecorder {
    tracing: bool,
    who: String,
    blocks: usize,
    since: std::time::Instant,
    bytes: Option<usize>,
}

impl PhaseRecorder {
    fn open(site: &'static str, function: &SSAFunction) -> Self {
        let tracing = r2il::refusal_evidence::traces("collect-phase");
        Self {
            tracing,
            who: if tracing {
                format!("{site}@{:#x}", function.entry)
            } else {
                String::new()
            },
            blocks: function.num_blocks(),
            since: std::time::Instant::now(),
            bytes: tracing.then(r2il::allocation::live_bytes).flatten(),
        }
    }

    fn mark(&mut self, name: &str, size: usize) {
        if !self.tracing {
            return;
        }
        let live = r2il::allocation::live_bytes();
        let grew = r2il::allocation::Evidence(r2il::allocation::grown(self.bytes, live));
        let spent = self.since.elapsed();
        self.bytes = live;
        self.since = std::time::Instant::now();
        // Against the blocks, because what a phase costs is only a defect when
        // it grows faster than the function it is reading.
        r2il::refusal_evidence!(
            "collect-phase",
            "{} {name} {}us size {size} bytes {grew} blocks {} us/block {}",
            self.who,
            spent.as_micros(),
            self.blocks,
            spent.as_micros() / self.blocks.max(1) as u128
        );
    }
}

impl PreparedFunctionFacts {
    /// The facts of a function, or the pass that moved a state past its stated height, which
    /// refuses the function (doc/adr-fixpoint.md).
    pub fn collect(
        function: &SSAFunction,
        graph: &SsaGraph,
    ) -> Result<Self, crate::fixpoint::Exhausted> {
        Self::collect_unchecked(CollectionOver {
            function,
            prep: None,
            graph,
            assumptions: &AssumptionSet::default(),
            machine_context: None,
            site: "collect",
            certified: Certified::Whole,
            prefix: None,
        })
    }

    pub(crate) fn collect_with_context(
        function: &SSAFunction,
        prep: Option<&crate::function::DecompilePrepFacts>,
        graph: &SsaGraph,
        assumptions: &AssumptionSet,
        machine_context: &SourceMachineContext,
        site: &'static str,
    ) -> Result<Self, crate::fixpoint::Exhausted> {
        Self::collect_unchecked(CollectionOver {
            function,
            prep,
            graph,
            assumptions,
            machine_context: Some(machine_context),
            site,
            certified: Certified::Whole,
            prefix: None,
        })
    }

    /// The facts interface recovery reads of a function built but not sealed.
    pub(crate) fn collect_for_recovery(
        function: &SSAFunction,
        (prep, graph): (Option<&crate::function::DecompilePrepFacts>, &SsaGraph),
        machine_context: &SourceMachineContext,
        prefix: Option<&StaticPrefix>,
    ) -> Result<Self, crate::fixpoint::Exhausted> {
        Self::collect_unchecked(CollectionOver {
            function,
            prep,
            graph,
            assumptions: &AssumptionSet::default(),
            machine_context: Some(machine_context),
            site: "recover",
            certified: Certified::ReturnControls,
            prefix,
        })
    }

    fn collect_unchecked(over: CollectionOver<'_>) -> Result<Self, crate::fixpoint::Exhausted> {
        match Self::collect_inner(over, &crate::control::UncheckedSsaWorkControl) {
            Ok((facts, _)) => Ok(facts),
            Err(crate::SsaPrepareError::Exhausted(exhausted)) => Err(exhausted),
            Err(_) => unreachable!("an unchecked control never stops"),
        }
    }

    /// The same collection, stopping between phases when the run is cancelled.
    ///
    /// Preparation is the most expensive thing the engine does and it used to
    /// be the one stretch a deadline could not reach, so a cancelled request
    /// still paid for every phase of it.
    pub(crate) fn collect_with_context_and_control<C: crate::SsaWorkControl + ?Sized>(
        over: CollectionOver<'_>,
        control: &C,
    ) -> Result<(Self, CollectedLiveness), crate::SsaPrepareError> {
        Self::collect_inner(over, control)
    }

    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
        )
    )]
    fn collect_inner<C: crate::SsaWorkControl + ?Sized>(
        over: CollectionOver<'_>,
        control: &C,
    ) -> Result<(Self, CollectedLiveness), crate::SsaPrepareError> {
        let CollectionOver {
            function,
            prep,
            graph,
            assumptions,
            machine_context,
            site,
            certified,
            prefix,
        } = over;
        let mut phases = PhaseRecorder::open(site, function);
        let collected;
        let prefix = match prefix {
            Some(prefix) => prefix,
            None => {
                collected =
                    StaticPrefix::collect(function, machine_context, (prep, graph), control)?;
                &collected
            }
        };
        let (declared_slots, live_out) = match certified {
            // Recovery's context states no interface: no slot is declared and no result read.
            Certified::ReturnControls => {
                debug_assert!(
                    (machine_context.and_then(SourceMachineContext::function_interface)).is_none()
                );
                let build = BuildFacts::of(function, machine_context);
                let live_out = crate::liveout::FunctionLiveOut::unstated(build, graph);
                (DeclaredStackSlots::default(), live_out)
            }
            Certified::Whole => {
                let return_storages = (machine_context
                    .and_then(SourceMachineContext::function_interface))
                .into_iter()
                .flat_map(|interface| interface.return_kind().storages())
                .collect::<Vec<_>>();
                let live_out =
                    crate::liveout::FunctionLiveOut::compute(function, graph, &return_storages);
                (collect_declared_stack_slots(machine_context), live_out)
            }
        };
        let MemoryPrefix {
            objects,
            memory,
            memory_accesses,
            member_run_stores,
        } = MemoryPrefix::collect(
            Body {
                function,
                prep,
                graph,
                machine_context,
            },
            (prefix, &declared_slots),
            &mut phases,
            control,
        )?;
        let StaticPrefix {
            addresses,
            call_sites,
            predicates,
            values,
            ..
        } = prefix;
        let (addresses, call_sites) = (Arc::clone(addresses), Arc::clone(call_sites));
        let (predicates, values) = (Arc::clone(predicates), Arc::clone(values));
        macro_rules! phase {
            ($name:literal, $size:expr) => {{
                phases.mark($name, $size);
                control.poll()?;
            }};
        }
        let boundaries = collect_source_boundary_facts(
            Body {
                function,
                prep,
                graph,
                machine_context,
            },
            &call_sites,
            &live_out,
            &objects,
        );
        phase!("boundaries", boundaries.calls.len());
        // The one liveness of this function. A call's conventional read of a
        // register its certified boundary does not pass is no read the text
        // performs, and two reads of the same bytes the same memory versions
        // reach hold one content; both are known here, before anything reads
        // a span, so liveness is computed once, with them.
        let ignored_reads = crate::function::unpassed_call_reads(graph, machine_context);
        let mut content = prefix.content();
        content.declare_same_content(&crate::function::same_content_reads(
            &memory_accesses,
            &memory,
        ));
        let body = Body {
            function,
            prep,
            graph,
            machine_context,
        };
        let demanded = demanded(body, (&call_sites, &boundaries), &live_out, &ignored_reads);
        let live_values = crate::liveness::ValueLiveness::compute_with_relocations(
            graph,
            &live_out,
            &crate::dense::IdMap::default(),
            content,
            (&ignored_reads, demanded),
        );
        let storage_spans = StorageSpans::compute(graph, &live_values);
        // Interface recovery renders nothing, so its collection states no classes.
        let classes = match certified {
            Certified::Whole => crate::local_classes::LocalClasses::compute(graph, &live_values),
            Certified::ReturnControls => crate::local_classes::LocalClasses::default(),
        };
        let demanded = live_values.into_bytes();
        phase!("liveness", 0);
        let (loops, inductions) = collect_structured_loop_facts(
            Body {
                function,
                prep,
                graph,
                machine_context,
            },
            LoopEvidence {
                predicates: &predicates,
                values: &values,
            },
            &live_out,
            &storage_spans,
        );
        phase!("loops", loops.len());
        let structured = StructuredDataflowFacts::new(StructuredParts {
            unstructured_cycle_blocks: collect_unstructured_cycle_blocks(graph, function.domtree()),
            inductions,
            loops,
            memory_accesses,
            member_run_stores,
            recursive_calls: collect_structured_recursive_call_facts(function, &call_sites),
        });
        phase!("structured", structured.memory_accesses.len());
        let control_domains = collect_control_domain_facts(function, &predicates, &structured)?;
        phase!("control_domains", 0);
        let private_stack_objects = private_stack_objects(&objects);
        // Before the obligations, because whether an access is a statement at
        // all depends on it: a round trip leaves the object as it found it, so
        // neither half is an observable effect.
        let memory_round_trips = collect_memory_round_trips(graph, &structured);
        let obligations = SemanticObligationInventory::collect(
            graph,
            &structured,
            &boundaries,
            machine_context,
            &SeedingFacts::new(
                &private_stack_objects,
                &memory_round_trips,
                &meeting_arms(function),
                (function.compiler_inserted().iter())
                    .filter_map(|op| graph.inst_for_op(op))
                    .collect(),
            ),
        );
        phase!("obligations", obligations.obligations().len());
        r2il::refusal_evidence!("obligation-shape", "{}", obligations.probe_shape());
        // A lifted body merges every storage live across a join, so the graph
        // records uses that carry no program observation. `DeadPhis` names
        // exactly those, and the merges stay in the function by design, so a
        // certificate that asks whether the program reads a value has to ask
        // this rather than count raw use sites.
        let unobserved =
            crate::deadphi::DeadPhis::find_from(graph, &live_out, &obligations, &boundaries);
        let body = Body {
            function,
            prep,
            graph,
            machine_context,
        };
        let derived = Derived {
            values: &values,
            boundaries: &boundaries,
            objects: &objects,
            memory: &memory,
            predicates: &predicates,
            call_sites: &call_sites,
            structured: &structured,
            obligations: &obligations,
        };
        let certificates = match certified {
            Certified::Whole => collect_prepared_function_certificates(
                body,
                derived,
                &unobserved,
                &live_out,
                &private_stack_objects,
                &declared_slots,
                memory_round_trips,
                &addresses,
            )?,
            Certified::ReturnControls => {
                // No call or compiler-inserted set is collected here, so their object sets stay empty.
                let controls = collect_machine_return_control_certificates(
                    &boundaries,
                    graph,
                    &objects,
                    &structured,
                    &unobserved,
                );
                PreparedFunctionCertificates {
                    machine_return_controls: controls.certificates,
                    machine_return_control_by_inst: controls.by_inst,
                    return_control_objects: controls.objects,
                    ..PreparedFunctionCertificates::default()
                }
            }
        };
        phase!("certificates", certificates.stack_slots.len());
        let (applied_assumption_bindings, assumption_usage) = collect_prepared_assumption_usage(
            graph,
            &objects,
            &predicates,
            assumptions,
            machine_context,
        );
        phase!("assumptions", 0);
        let facts = Self {
            addresses,
            values,
            objects,
            memory,
            predicates,
            call_sites,
            boundaries,
            structured,
            control_domains,
            private_stack_objects,
            certificates,
            demanded,
            classes,
            obligations,
            assumptions: assumptions.clone(),
            applied_assumption_bindings,
            assumption_usage,
            body_boundary: None,
        };
        Ok((
            facts,
            CollectedLiveness {
                live_out,
                ignored_reads,
            },
        ))
    }
}

/// What `DemandedBytes` says of `body`, where every exit is named. An integer result no call reads is
/// an assumption: the text's own returns read it, no caller does (ROADMAP D1007).
fn demanded(
    body: Body<'_>,
    calls: (&CallSiteFacts, &SourceBoundaryFacts),
    live_out: &crate::liveout::FunctionLiveOut,
    ignored: &BTreeSet<crate::graph::UseSite>,
) -> Option<crate::demand::DemandedBytes> {
    let interface = (body.machine_context).and_then(SourceMachineContext::function_interface);
    let result = interface.and_then(printed_bytes);
    // Such a return reads no register, so no return block is left unnamed.
    let unread = interface.is_some_and(returns_no_register);
    // A return a written result leaves undefined (case 1) reads no register either.
    let undefined = (calls.1.returns.values())
        .filter(|boundary| boundary.result_unproven && result.is_some())
        .filter_map(|boundary| body.graph.block_addr_of(boundary.at))
        .collect::<BTreeSet<_>>();
    let without = match unread {
        true => crate::liveout::FunctionLiveOut::default(),
        false => live_out.without(&undefined),
    };
    let live_out = &without;
    // A tail's callee may leave our result registers as it found them, unless no caller reads them.
    let ours = match unread {
        true => Some(Vec::new()),
        false => interface.map(|interface| {
            let read = |storage: CanonicalStorageId| match result {
                Some(result) if result.location() == storage.location() => (storage, result.size),
                _ => (storage, storage.size),
            };
            interface.return_kind().storages().map(read).collect()
        }),
    };
    let (tails, reads, passed) = tail_reads(body, calls, ours.as_deref());
    crate::demand::exits_are_named_beside(body.function, live_out.reach(), &tails).then(|| {
        let exits = crate::demand::ExitReads {
            result,
            unread: result.is_some() && interface.is_some_and(|it| it.integer_result_unread()),
            tails: &reads,
            passed: &passed,
        };
        crate::demand::DemandedBytes::of_returning(
            body.graph,
            live_out.reach(),
            exits,
            (ignored, body.machine_context),
        )
    })
}

/// Blocks that leave by a tail transfer, the bytes of each value their callees read, and those a
/// callee that leaves our result alone hands back.
type TailReads = (
    BTreeSet<u64>,
    Vec<(ValueId, ByteMask)>,
    Vec<(ValueId, ByteMask)>,
);

/// The low `bytes` of `storage` where `value` holds it from its first byte; else every byte.
fn lane_of(graph: &SsaGraph, value: ValueId, storage: CanonicalStorageId, bytes: u32) -> ByteMask {
    let held = graph.value(value).and_then(|held| held.canonical_storage);
    match held.is_some_and(|held| held.offset == storage.offset) {
        true => ByteMask::whole(bytes),
        false => ByteMask::All,
    }
}

/// Tail exits and what their callees read: fixed arguments, else each register a call reads unnamed;
/// a narrower lane, else ours (adr-call-boundary.md "S2 as built", D373). O(B + region per tail read).
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "the tail exits of one body: a few blocks, where a dense index costs O(blocks)"
    )
)]
fn tail_reads(
    body: Body<'_>,
    (call_sites, boundaries): (&CallSiteFacts, &SourceBoundaryFacts),
    ours: Option<&[(CanonicalStorageId, u32)]>,
) -> TailReads {
    let mut tails = BTreeSet::new();
    let (mut reads, mut passed) = (Vec::new(), Vec::new());
    let mut walker = crate::liveout::Reaching::new(body.function, body.graph);
    let tail_calls =
        (call_sites.by_id.values()).filter(|call| call.transfer == CallSiteTransfer::TailCall);
    for call in tail_calls {
        let refused = |why: &str| {
            r2il::refusal_evidence!(
                "exits-unnamed",
                "{:#x}: tail {:?} {why}",
                body.function.entry,
                call.id
            );
        };
        let Some(block) = (body.graph.inst(call.at)).and_then(|inst| body.graph.block(inst.block))
        else {
            refused("is in no block");
            continue;
        };
        let mut reaching = |storage| walker.from(storage, block.addr);
        let lane = |value, storage, bytes| lane_of(body.graph, value, storage, bytes);
        let boundary = boundaries.calls.get(&call.id);
        let narrow = match boundary.and_then(|boundary| boundary.result_kind) {
            Some(SourceCallResult::Register { storage, width }) if !width.fills(storage) => {
                Some((storage, width))
            }
            _ => None,
        };
        // A result no narrower lane states may leave ours as it found it: what reaches it passes.
        if narrow.is_none() && ours.is_none() {
            refused("states no narrower result, and no interface names ours");
            continue;
        }
        let fixed = boundary.filter(|boundary| {
            boundary.complete && boundary.arguments_complete && boundary.variadic == Some(false)
        });
        let unfixed = match fixed {
            Some(_) => None,
            None => match unfixed_tail_registers(body.machine_context, call) {
                Some(registers) => Some(registers),
                None => {
                    refused("is unfixed under no convention whose calls read registers");
                    continue;
                }
            },
        };
        tails.insert(block.addr);
        let arguments = fixed.iter().flat_map(|boundary| &boundary.arguments);
        reads.extend(arguments.filter_map(|argument| match argument.value {
            SourceCallArgumentValue::Value(value) => Some((value, ByteMask::All)),
            _ => None,
        }));
        for storage in unfixed.into_iter().flatten() {
            let read = reaching(storage);
            reads.extend(
                read.into_iter()
                    .map(|value| (value, lane(value, storage, storage.size))),
            );
        }
        match narrow {
            Some((storage, width)) => {
                let bytes = u32::from(width.logical);
                let read = reaching(storage);
                reads.extend(
                    read.into_iter()
                        .map(|value| (value, lane(value, storage, bytes))),
                );
            }
            None => {
                for (storage, bytes) in ours.into_iter().flatten() {
                    let mask = ByteMask::whole(*bytes);
                    passed.extend(reaching(*storage).into_iter().map(|value| (value, mask)));
                }
            }
        }
    }
    (tails, reads, passed)
}

/// The registers an unfixed tail reads: what its site's model says a call reads unnamed, less what a
/// stated `CallReads` leaves out (D283); none under no model or a refused effect (D373).
fn unfixed_tail_registers(
    context: Option<&SourceMachineContext>,
    call: &CallSiteFact,
) -> Option<Vec<CanonicalStorageId>> {
    let context = context?;
    let instruction = call.raw_identity.map(SourceCallSiteIdentity::instruction);
    let direct = call.raw_identity.and_then(direct_target_from_raw_identity);
    let model = context.site_model(instruction, direct)?;
    let stated = context.call_reads(instruction)?;
    let every = context.every_location_at(instruction)?;
    let unnamed = model.call_reads()?.iter().copied();
    Some(
        unnamed
            .filter(|storage| !stated.reads_none_within(every, *storage))
            .collect(),
    )
}

/// Whether no return of `interface` reads a register: a `void` one hands back nothing, and one whose
/// result is `Unproven` is a residual that stops before any caller reads (ROADMAP D340).
pub(crate) fn returns_no_register(interface: &r2source::SourceFunctionInterface) -> bool {
    matches!(
        interface.return_kind(),
        r2source::SourceFunctionReturn::Void | r2source::SourceFunctionReturn::Unproven
    )
}

/// The bytes of its result register a function's caller reads: none where no call reads the integer
/// register (D440), else what its return hands back.
pub fn returned_bytes(interface: &r2source::SourceFunctionInterface) -> Option<CanonicalStorageId> {
    let printed = printed_bytes(interface)?;
    Some(match interface.integer_result_unread() {
        true => CanonicalStorageId { size: 0, ..printed },
        false => printed,
    })
}

/// The bytes of its result register a function's return hands back: the low bytes the declared type
/// occupies there (an `int` in RAX), else all.
fn printed_bytes(interface: &r2source::SourceFunctionInterface) -> Option<CanonicalStorageId> {
    let r2source::SourceFunctionReturn::Register { storage } = interface.return_kind() else {
        return None;
    };
    let declared = (interface.return_logical_value())
        .map(|value| value.carrier())
        .filter(|carrier| carrier.offset_bits() == 0 && carrier.size_bits() % 8 == 0)
        .and_then(|carrier| u32::try_from(carrier.size_bits() / 8).ok())
        .filter(|bytes| *bytes > 0);
    Some(CanonicalStorageId {
        size: declared.map_or(storage.size, |bytes| bytes.min(storage.size)),
        ..storage
    })
}

/// What the sealed artifact keeps of the liveness a collection computed: the value liveness and
/// storage spans the loop facts read go with the collection (doc/adr-memory-model.md, decision 1).
pub(crate) struct CollectedLiveness {
    pub(crate) live_out: crate::liveout::FunctionLiveOut,
    /// Reads the text never performs: a call's conventional read of a
    /// register the certified call does not pass.
    pub(crate) ignored_reads: std::collections::BTreeSet<crate::graph::UseSite>,
}

/// Add the entry carriers that implicit call reads alone expose.
///
/// This is one pass over the existing graph plus one bounded pass over ABI
/// slots. The graph value has no defining instruction; it is an exact boundary
/// value whose eventual use is owned by a callsite certificate.
///
/// Two sets of storages need one: the source's declared formal parameters, and
/// the convention's argument registers. The second is what a call reads
/// implicitly. A function that hands its incoming first argument straight to a
/// callee never reads that register explicitly, so nothing else materializes
/// its entry carrier; the boundary then resolved the argument to
/// `PreservedEntry` with no value to name, and the whole call's argument list
/// was refused for it -- every argument, not just that one. It cost 100 call
/// sites of minigzip at -O0 and 125 at -O2 their certificates. Recovery
/// already treats such a carrier as a parameter, but a function whose captured
/// prototype names fewer parameters than it passes through is not recovered at
/// all, and that is where this bit.
///
/// The claim a materialized carrier makes is that the storage held some value
/// on entry, which is true of every register; it becomes load-bearing only
/// where something reads it, and a carrier nothing reads has no definition and
/// no uses, so it is elided.
pub(crate) fn ensure_source_formal_parameter_values(
    graph: &mut SsaGraph,
    machine_context: &SourceMachineContext,
) {
    let mut existing = unique_entry_values_by_storage(graph);
    let materialize = |graph: &mut SsaGraph,
                       existing: &mut BTreeMap<CanonicalStorageId, Option<ValueId>>,
                       storage: CanonicalStorageId| {
        if existing.contains_key(&storage) {
            return;
        }
        let entry = machine_context.entry_variable(storage);
        if let Some(value) = graph.ensure_entry_value(entry, storage) {
            existing.insert(storage, Some(value));
        }
    };
    for (_, graph_storage) in source_formal_parameter_projections(machine_context)
        .iter()
        .filter_map(|parameter| parameter.register())
    {
        materialize(graph, &mut existing, graph_storage);
    }
    // The convention's own argument slots, not the interface's parameter list:
    // what a call may read implicitly is fixed by the calling convention, and
    // a function whose captured prototype declares fewer parameters than it
    // passes through is exactly the case that needs this.
    if let Some(slots) = machine_context.convention() {
        let argument_storages = slots
            .arguments(r2source::convention::SlotClass::Integer)
            .to_vec();
        for storage in argument_storages {
            materialize(graph, &mut existing, storage);
        }
    }
}

/// The value a storage holds immediately before one operation of a sealed function: the walk a
/// call's own arguments take, which needs the seal and no collected fact.
pub(crate) fn value_reaching(
    sealed: &crate::Sealed,
    machine_context: &SourceMachineContext,
    op: crate::OpId,
    storage: CanonicalStorageId,
) -> Option<ValueId> {
    let graph = sealed.graph();
    let (block_addr, op_index) = graph.walk_start(graph.inst_for_op(op)?)?;
    match reaching_abi_value_in_block_with_policy(
        sealed.function(),
        Some(sealed.decompile_prep_facts()),
        graph,
        machine_context,
        block_addr,
        op_index,
        storage,
        true,
    )? {
        ReachingAbiState::Value(value) => Some(value),
        // A carrier the callee is entered with unchanged is a fact about this
        // function's own entry, not a value this body computed.
        ReachingAbiState::PreservedEntry => None,
    }
}

/// The predicates one function's branches establish, for a test that needs
/// the same narrowing the analysis phase gets.
#[cfg(test)]
pub(crate) fn collect_predicate_facts_for_test(
    function: &SSAFunction,
    graph: &SsaGraph,
) -> PredicateFacts {
    collect_predicate_facts(BuildFacts::bare(function), None, graph)
}

/// The blocks whose conditional branch sends both arms to one block: a direct transfer.
fn meeting_arms(function: &crate::SSAFunction) -> BTreeSet<u64> {
    (function.cfg().blocks())
        .filter(|block| {
            matches!(block.terminator, crate::cfg::BlockTerminator::ConditionalBranch {
                true_target, false_target } if true_target == false_target)
        })
        .map(|block| block.addr)
        .collect()
}
