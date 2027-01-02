//! Recovering a function's ABI from the machine code that implements it.
//!
//! A register a function reads before it writes is a value its caller supplied.
//! That is a dataflow fact, not an inference: SSA construction already assigns
//! version 0 to exactly those reads, because there is no prior definition in the
//! function to rename them to.
//!
//! Intersecting those reads with the calling convention's candidate slots yields
//! the parameters, and the convention's result slot yields the return. Nothing
//! here claims a type or a name, both of which compilation genuinely erases.

use std::collections::BTreeSet;

use r2il::SpaceId;
use r2source::{
    CanonicalStorageId, CanonicalStorageSpace, ConventionModel, ResultPlace,
    SourceAbiParameterSpec, SourceArityFloor, SourceCallArgumentSpec, SourceCallResult,
    SourceCallSiteIdentity, SourceCallSiteInterface, SourceCarrierKind, SourceCarrierProjection,
    SourceFloorCause, SourceFunctionInterface, SourceFunctionReturn, SourceLogicalValue,
    SourceMachineRoles, SourceParameterLocation, SourceResultCause, SourceResultWidth,
    SourceStackSlotSpec, SourceType, SourceTypeGraph, SourceTypeKind, SourceUnprovenCall,
    SourceUnprovenResult, SourceUnstatedCall, StackAddressBase,
};

use r2source::convention::SlotClass;

use crate::body_boundary::{Section, SlotUse};
use crate::function::SSAFunction;
use crate::graph::SsaGraph;

/// One argument slot the machine code proves the function reads.
///
/// The slot is what the convention names, and the read is what the function
/// actually did with it. They differ whenever a parameter is narrower than the
/// register that carries it: an `int` third argument on amd64 arrives in `rdx`
/// and the callee reads `edx`. Keeping only the slot claimed the function reads
/// all eight bytes, and no value of that width exists, so the parameter was
/// left without a fact and eventually rendered as an unnamed binding or trimmed
/// away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveredParameter {
    slot: CanonicalStorageId,
    observed: CanonicalStorageId,
    class: r2source::convention::SlotClass,
    basis: r2source::Basis,
}

impl RecoveredParameter {
    /// The convention's argument register.
    pub const fn slot(&self) -> CanonicalStorageId {
        self.slot
    }

    /// The entry read that satisfied it, never wider than the slot but for a float over the slots
    /// it spans (a double over s0 and s1, OR30); a hole's is the slot.
    pub const fn observed(&self) -> CanonicalStorageId {
        self.observed
    }

    /// The section's class: a float register's parameter is a float.
    pub const fn class(&self) -> r2source::convention::SlotClass {
        self.class
    }

    /// `Decoded` for a read, `Solved` for a slot handed on, `Convention` for a hole.
    pub const fn basis(&self) -> r2source::Basis {
        self.basis
    }

    /// Where the parameter arrives: a float in its register's low lane, as `place` puts it.
    fn location(&self) -> CanonicalStorageId {
        match self.class {
            r2source::convention::SlotClass::Float => self.observed,
            _ => self.slot,
        }
    }
}

/// One result slot the function proves it fills, and the part it actually fills.
///
/// The convention names the full carrier while the defining operation names the
/// logical width. They differ for an `int` returned in a 64-bit register, just
/// as they do for a narrow parameter arriving in a full argument register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveredResult {
    slot: CanonicalStorageId,
    observed: CanonicalStorageId,
    /// The carrier is the float result register, read by callers as a float of the observed width.
    float: bool,
    /// What every return path leaves above the observed bytes (doc/adr-result-side.md, section 2).
    above: r2source::SourceAbove,
}

impl RecoveredResult {
    /// The fill every return path leaves above the observed bytes, `Undefined` where they differ.
    pub const fn above(self) -> r2source::SourceAbove {
        self.above
    }

    /// The convention's result register.
    pub const fn slot(self) -> CanonicalStorageId {
        self.slot
    }

    /// The widest definition that contributes to the result.
    pub const fn observed(self) -> CanonicalStorageId {
        self.observed
    }

    /// Whether the result is a float in the float result register.
    pub const fn float(self) -> bool {
        self.float
    }
}

/// What the body proves it leaves for its caller.
///
/// `Void` is the claim that no return path fills a result carrier. `Unproven`
/// is the absence of a claim: a body nobody read owns the result boundary, so
/// the caller falls back to its convention instead of being told there is
/// nothing there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveredFunctionResult {
    Void,
    Register(RecoveredResult),
    /// One value in two registers, the low half in `low` (doc/adr-language-profile.md, item 1).
    Pair {
        low: CanonicalStorageId,
        high: CanonicalStorageId,
    },
    Unproven,
}

impl RecoveredFunctionResult {
    /// The carrier this result names, where it names one.
    pub const fn register(self) -> Option<RecoveredResult> {
        match self {
            Self::Register(result) => Some(result),
            Self::Void | Self::Pair { .. } | Self::Unproven => None,
        }
    }
}

/// One argument slot in the caller's frame the function reads before anything
/// in it writes there, and how much of it the read covered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveredStackParameter {
    offset: i64,
    slot_bytes: u32,
    observed_bytes: u32,
    read: StackSlotRead,
}

/// What the body proves about the reads of one argument-area slot below the highest observed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackSlotRead {
    /// A read of it reaches a program observation.
    Observed,
    /// A read at its exact place may reach an operation no rule proves, such as a call of unproven
    /// arity: neither observed nor proven unread (D434).
    Unproven,
    /// No read reaches it: a parameter by the convention's order alone.
    Unread,
}

impl RecoveredStackParameter {
    pub(crate) const fn new(
        offset: i64,
        slot_bytes: u32,
        observed_bytes: u32,
        read: StackSlotRead,
    ) -> Self {
        Self {
            offset,
            slot_bytes,
            observed_bytes,
            read,
        }
    }

    /// The slot's offset from the stack pointer at entry.
    pub const fn offset(self) -> i64 {
        self.offset
    }

    /// The convention's slot width.
    pub const fn slot_bytes(self) -> u32 {
        self.slot_bytes
    }

    /// The widest read of the slot, rounded to a machine width, never wider
    /// than the slot.
    pub const fn observed_bytes(self) -> u32 {
        self.observed_bytes
    }

    /// Whether no read reaches the slot: a hole below the highest one read.
    pub const fn is_hole(self) -> bool {
        matches!(self.read, StackSlotRead::Unread)
    }

    /// What the body proves about the slot's reads.
    pub const fn read(self) -> StackSlotRead {
        self.read
    }

    /// `Convention` for a hole, else `Decoded`.
    pub const fn basis(self) -> r2source::Basis {
        match self.read {
            StackSlotRead::Unread => r2source::Basis::Convention,
            StackSlotRead::Observed | StackSlotRead::Unproven => r2source::Basis::Decoded,
        }
    }
}

/// Where every exit of the function takes its return address from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveredReturnMechanism {
    /// A register, or the callee's own save of one.
    Link,
    /// The slot at the entry stack pointer, which the call left there.
    Stacked { slot_bytes: u32 },
}

/// What the machine code proves about a function's interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredInterface {
    parameters: Box<[RecoveredParameter]>,
    stack_parameters: Box<[RecoveredStackParameter]>,
    result: RecoveredFunctionResult,
    /// Whether that result is the return address the caller pushed.
    result_is_return_address: bool,
    return_mechanism: Option<RecoveredReturnMechanism>,
    /// Why the result is unproven, where it is (doc/adr-verified-layers.md, D37).
    unproven_result: Option<SourceUnprovenResult>,
    /// The registers an unproven result may be in, where a caller's read can say which.
    result_carriers: Option<r2source::SourceResultCarriers>,
    /// Why an argument slot past the parameters may be read, or a call's arguments are unproven.
    arity_floor: Option<SourceArityFloor>,
    /// Whether the body saves the argument registers past its parameters to the convention's
    /// register save area: arguments continue past them, which each call counts (`save_area`).
    variadic: bool,
    /// The parameter a tail-consuming loop is bounded by, where the body proves one (`tail_count`).
    tail_count: Option<r2source::SourceTailCount>,
    /// What the closed world decided and this recovery applied, with the premises it rests on.
    closed: Option<r2source::SourceClosedDecision>,
    /// Whether some return hands back a parameter through a merge: an entry input, spelled.
    result_holds_input: bool,
    /// No return path is reached, so the `Void` result states what a call leaves, never a type.
    unreached: bool,
    /// How the body uses each slot and the bytes it leaves in each result lane.
    boundary: crate::body_boundary::BodyBoundary,
    /// Whether the body is a proven `/GS` check (`security_cookie::proves_check`).
    security_check: bool,
}

impl RecoveredInterface {
    /// What the result's closed-world decision takes for granted; none where none was applied.
    pub(crate) const fn closed_premises(&self) -> &'static [r2source::Premise] {
        match self.closed {
            Some(decision) => decision.premises(),
            None => &[],
        }
    }

    /// Why the result is unproven, where it is.
    pub const fn unproven_result(&self) -> Option<&SourceUnprovenResult> {
        self.unproven_result.as_ref()
    }

    /// Whether arguments continue past the parameters, as the body's register save area proves.
    pub const fn is_variadic(&self) -> bool {
        self.variadic
    }

    /// Parameter slots in convention order, contiguous from index zero, each
    /// with the entry read that proved it.
    pub const fn parameters(&self) -> &[RecoveredParameter] {
        &self.parameters
    }

    /// Argument-area slots in convention order after the register slots,
    /// contiguous from the first one, each read by the function.
    pub const fn stack_parameters(&self) -> &[RecoveredStackParameter] {
        &self.stack_parameters
    }

    /// What the body proves it returns.
    pub const fn result(&self) -> RecoveredFunctionResult {
        self.result
    }

    /// Whether the result is the return address the caller pushed.
    pub const fn result_is_return_address(&self) -> bool {
        self.result_is_return_address
    }

    /// How the function returns, when every exit agrees.
    pub const fn return_mechanism(&self) -> Option<RecoveredReturnMechanism> {
        self.return_mechanism
    }

    /// What the body states at its boundary, the evidence the parameters were minted from.
    pub const fn boundary(&self) -> &crate::body_boundary::BodyBoundary {
        &self.boundary
    }
}

/// The stack slot every return reloads its control value from, when they agree.
fn return_address_object(
    facts: &crate::semantic::PreparedFunctionFacts,
) -> Option<crate::semantic::ObjectId> {
    let mut found = None;
    for at in facts.boundaries.returns.keys() {
        let object = facts
            .certificates
            .machine_return_controls
            .get(at)?
            .reload_object?;
        if found.is_some_and(|known| known != object) {
            return None;
        }
        found = Some(object);
    }
    found
}

/// Whether what the body leaves in its result carrier is the return address.
///
/// A position-independent thunk is `mov esi, [esp]; ret`: it hands its caller
/// back the address the call pushed. A stacked return mechanism already proves
/// every return takes its control value out of that entry slot, so a result
/// read from the same slot -- in a body that never writes it, which would make
/// the read and the return two different contents -- is the address control
/// goes back to.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "the members of one entity (a certificate, carrier, return or component): a few ids each, where a dense index would cost O(values) per entity"
    )
)]
fn result_is_the_return_address(
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    live_out: &crate::liveout::ReturnReach,
    mechanism: Option<RecoveredReturnMechanism>,
) -> bool {
    let Some(RecoveredReturnMechanism::Stacked { slot_bytes }) = mechanism else {
        return false;
    };
    let Some(object) = return_address_object(facts) else {
        return false;
    };
    let accesses = facts
        .structured
        .memory_accesses
        .values()
        .filter(|access| access.object == object);
    // A write of any width leaves the read and the return two contents apart.
    if accesses.clone().any(|access| access.is_write) {
        return false;
    }
    let read_values = accesses
        .filter(|access| access.width == slot_bytes)
        .filter_map(|access| access.value)
        .collect::<BTreeSet<_>>();
    let proven = !live_out.is_empty()
        && live_out
            .iter()
            .all(|value| read_values.contains(&crate::constant::root_of(graph, value)));
    if proven {
        r2il::refusal_evidence!(
            "interface-recovery",
            "the result is read from {object:?}, the slot every return takes its address from"
        );
    }
    proven
}

/// Where the function's exits take the return address from, when they agree.
///
/// A return whose control value is reloaded from the slot at the entry stack
/// pointer proves the call pushed it there; one that reads a register, or a
/// save of one in the function's own frame, proves a link register. A return
/// with no certified control chain proves nothing, and neither does a body
/// with no return.
fn recovered_return_mechanism(
    facts: &crate::semantic::PreparedFunctionFacts,
) -> Option<RecoveredReturnMechanism> {
    let mut mechanism = None;
    for (at, boundary) in &facts.boundaries.returns {
        let Some(return_address) = boundary.return_address else {
            r2il::refusal_evidence!(
                "interface-recovery",
                "return {at:?} has no return-address fact, so no return mechanism"
            );
            return None;
        };
        let Some(certificate) = facts.certificates.machine_return_controls.get(at) else {
            r2il::refusal_evidence!(
                "interface-recovery",
                "return {at:?} has no certified control chain, so no return mechanism"
            );
            return None;
        };
        r2il::refusal_evidence!(
            "interface-recovery",
            "return {at:?} takes {:?} from {:?}",
            return_address.storage,
            certificate
                .reload_object
                .and_then(|object| facts.objects.object(object))
                .map(|object| object.kind.clone())
        );
        let found = match certificate
            .reload_object
            .and_then(|object| facts.objects.object(object))
            .map(|object| &object.kind)
        {
            None => RecoveredReturnMechanism::Link,
            Some(crate::semantic::ObjectKind::StackSlot {
                base: StackAddressBase::StackPointer,
                offset,
                ..
            }) if *offset < 0 => RecoveredReturnMechanism::Link,
            Some(crate::semantic::ObjectKind::StackSlot {
                base: StackAddressBase::StackPointer,
                offset: 0,
                ..
            }) => RecoveredReturnMechanism::Stacked {
                slot_bytes: return_address.storage.size,
            },
            Some(_) => return None,
        };
        if mechanism.is_some_and(|known| known != found) {
            return None;
        }
        mechanism = Some(found);
    }
    mechanism
}

/// The argument-area reads of the body, from the first slot above the return address, as it holds
/// each on its own (`own`), with the value of each read it does not observe, which a walked call
/// may be handed: `settle` decides the slots (rule 4, doc/adr-cold-closure.md §1).
///
/// A read is evidence only when its value reaches a program observation, the same authority the
/// register slots rest on. A read that crosses a slot boundary describes something wider than one
/// slot and ends the prefix there. `O(accesses)`.
fn area_skeleton_of(
    (raw, facts, prep): (
        Option<&crate::arity::RawReads>,
        &crate::semantic::PreparedFunctionFacts,
        Option<&crate::DecompilePrepFacts>,
    ),
    own: &crate::deadphi::ProvenProgramObservations,
    first_offset: i64,
    slot_bytes: u32,
) -> (crate::arity::AreaSkeleton, Vec<crate::ValueId>) {
    use crate::arity::{AreaHeld, AreaSlotRead};
    let mut area = crate::arity::AreaSkeleton {
        first_offset,
        slot_bytes,
        reads: Box::default(),
        unplaced: false,
        unplaced_fed: Box::default(),
    };
    let mut fed = Vec::new();
    if slot_bytes == 0 {
        return (area, fed);
    }
    // A slot the body writes can still be a parameter: at -O0 a function with
    // no argument registers advances its own argument in place. The argument
    // area above the entry stack pointer is the caller's, so a read of it is a
    // read of what the caller left there whatever the body later stores.
    // The return address is the caller's too, and the return reads it.
    let control = facts
        .certificates
        .machine_return_controls
        .values()
        .flat_map(|certificate| certificate.insts.iter().copied())
        .collect::<crate::dense::IdSet<_>>();
    let (mut reads, mut unplaced_fed) = (Vec::new(), Vec::new());
    for access in facts.structured.memory_accesses.values() {
        if access.is_write || access.space != SpaceId::Ram || control.contains(access.id.inst) {
            continue;
        }
        let (value, relative, held) = match area_read((facts, prep), own, access, first_offset) {
            AreaRead::Placed { value, relative } => (value, relative, AreaHeld::Observed),
            AreaRead::Unproven { value, relative } => (value, relative, AreaHeld::Unproven),
            AreaRead::Unread { value, relative } => (value, relative, AreaHeld::Unread),
            AreaRead::Unplaced { value: Some(value) } => {
                unplaced_fed.push(fed.len());
                fed.push(value);
                continue;
            }
            AreaRead::Unplaced { value: None } => {
                area.unplaced = true;
                continue;
            }
            AreaRead::Elsewhere => continue,
        };
        let Some(relative) = relative
            .checked_sub(first_offset)
            .and_then(|relative| u64::try_from(relative).ok())
        else {
            continue;
        };
        let slot = relative / u64::from(slot_bytes);
        let inside = u32::try_from(relative % u64::from(slot_bytes)).unwrap_or(u32::MAX);
        r2il::refusal_evidence!(
            "interface-recovery",
            "stack slot {slot} at entry offset {}: {value:?} ({held:?}) reads {} bytes at +{inside}",
            first_offset.saturating_add(
                i64::try_from(slot)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(i64::from(slot_bytes))
            ),
            access.width
        );
        let feeds = (held != AreaHeld::Observed).then(|| {
            fed.push(value);
            fed.len() - 1
        });
        reads.push(AreaSlotRead {
            slot,
            end: inside.saturating_add(access.width),
            held,
            fed: feeds,
            raw: raw.map(|raw| raw.reads(value)),
        });
    }
    area.reads = reads.into_boxed_slice();
    area.unplaced_fed = unplaced_fed.into_boxed_slice();
    (area, fed)
}

/// What one frame read is to the argument area.
enum AreaRead {
    /// An observed value read at one entry offset.
    Placed {
        value: crate::ValueId,
        relative: i64,
    },
    /// A value read at one entry offset that is neither observed nor proven unread.
    Unproven {
        value: crate::ValueId,
        relative: i64,
    },
    /// A value read at one entry offset that nothing observes or reads: only a walked call may.
    Unread {
        value: crate::ValueId,
        relative: i64,
    },
    /// It may be of the area at no proven place: with the value where nothing else reads it.
    Unplaced { value: Option<crate::ValueId> },
    /// No read of the area, or proven unread at no exact place.
    Elsewhere,
}

/// Where an object starts from the entry stack pointer, for an object of the entry frame.
fn frame_start(
    facts: &crate::semantic::PreparedFunctionFacts,
    object: crate::ObjectId,
) -> Option<i64> {
    use crate::semantic::ObjectKind::{FrameObject, StackSlot};
    match facts.objects.object(object).map(|object| &object.kind)? {
        StackSlot { base, offset, .. } | FrameObject { base, offset, .. }
            if *base == StackAddressBase::StackPointer =>
        {
            Some(*offset)
        }
        _ => None,
    }
}

/// Classify one read (doc/adr-result-side.md, "S25 as built", finding 8). O(annotations).
fn area_read(
    (facts, prep): (
        &crate::semantic::PreparedFunctionFacts,
        Option<&crate::DecompilePrepFacts>,
    ),
    observations: &crate::deadphi::ProvenProgramObservations,
    access: &crate::semantic::StructuredMemoryAccessFact,
    first_offset: i64,
) -> AreaRead {
    let unread = (access.value).filter(|value| observations.proven_unread(*value));
    let start = frame_start(facts, access.object);
    // An address the frame places only up to an index names no one byte of its object.
    let indexed = prep.is_some_and(|prep| {
        prep.stack_address_root_of(access.address).is_none()
            && prep.indexed_stack_address_root_of(access.address).is_some()
    });
    let exact = (access.provenance_complete && !indexed)
        .then(|| start?.checked_add(access.object_offset?))
        .flatten();
    if let Some((value, relative)) = access.value.zip(exact) {
        return match (observations.contains(value), unread.is_some()) {
            (true, _) => AreaRead::Placed { value, relative },
            (false, false) => AreaRead::Unproven { value, relative },
            (false, true) => AreaRead::Unread { value, relative },
        };
    }
    // A place the model did not pin to one byte may still lie in the area.
    let annotated = |location: &crate::semantic::MemoryLocation| {
        frame_start(facts, location.object).is_some_and(|start| {
            match location.address.exact_offset() {
                Some(offset) => {
                    start
                        .saturating_add(offset)
                        .saturating_add(i64::from(location.size))
                        > first_offset
                }
                None => start >= first_offset,
            }
        })
    };
    let may = match access.provenance_complete {
        true => exact.or(start).is_some_and(|at| at >= first_offset),
        false => (facts
            .memory
            .uses_by_inst
            .get(access.id.inst)
            .into_iter()
            .flatten())
        .any(|read| annotated(&read.location)),
    };
    if !may {
        return AreaRead::Elsewhere;
    }
    if unread.is_some() {
        return AreaRead::Unplaced { value: unread };
    }
    r2il::refusal_evidence!(
        "interface-recovery",
        "a read {:?} that may be of the argument area has no proven place or observation: complete {} object {:?} offset {:?} value {:?}",
        access.id,
        access.provenance_complete,
        access.object,
        access.object_offset,
        access.value
    );
    AreaRead::Unplaced { value: None }
}

/// Storages this function reads before writing and whose values reach a program
/// observation.
///
/// SSA normalization deliberately preserves machine-state joins that symbolic
/// execution still needs. Those joins may mention every incoming convention
/// register even when the native program never observes it, so occurrence in a
/// phi or alias-composition op is not parameter evidence. The upstream positive
/// observation certificate is the authority for admitting an entry read; an
/// unsupported/unknown obligation can cause refusal but cannot prove a parameter.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        scan_in_loop,
        reason = "`reads` walks one entry value's own use sites: O(V + uses) over the loop"
    )
)]
fn observed_entry_read_storages(
    graph: &SsaGraph,
    observations: &crate::deadphi::ProvenProgramObservations,
    saved: Option<&crate::dense::IdSet<crate::ValueId>>,
) -> Vec<EntryRead> {
    let mut reads = Vec::new();
    let mut note = |read: EntryRead| {
        if !reads.contains(&read) {
            reads.push(read);
        }
    };
    let mut lanes = ReadLanes::new(graph, observations);
    for value in &graph.values {
        // Only a register carries an argument under these conventions: no constant is an entry read.
        if observations.contains(value.id)
            && saved.is_none_or(|saved| !saved.contains(value.id))
            && let Some(root) = (graph.entry_storage(value.id))
                .filter(|root| root.space == CanonicalStorageSpace::Register)
        {
            // Each lane read keeps its byte in the root, rounded up to a power of two (D760).
            let reads = lanes.reads(value.id);
            // Which observation this parameter rests on is the whole question
            // when the count is wrong, and it is knowable only here.
            let (from, chain) = observations.witness(value.id);
            let steps = chain
                .iter()
                .map(|step| {
                    let op = graph
                        .def_inst(*step)
                        .and_then(|inst| graph.inst(inst))
                        .map(|inst| match &inst.payload {
                            crate::graph::InstPayload::Phi { .. } => "phi".to_string(),
                            crate::graph::InstPayload::Op(op) => {
                                let text = format!("{op:?}");
                                text.split([' ', '(', '{'])
                                    .next()
                                    .unwrap_or("op")
                                    .to_string()
                            }
                        })
                        .unwrap_or_else(|| "entry".to_string());
                    format!("{step:?}:{op}")
                })
                .collect::<Vec<_>>();
            r2il::refusal_evidence!(
                "interface-recovery",
                "entry reads {reads:?} of {root:?} ({:?}, bytes {}) are observed from {}: {}",
                value.id,
                observations
                    .observed_bytes(value.id)
                    .unwrap_or(crate::deadphi::ByteMask::NONE),
                from.unwrap_or("?"),
                steps.join(" <- ")
            );
            for (at, size) in reads {
                note(EntryRead { root, at, size });
            }
        }
    }
    reads
}

/// One entry read: `size` bytes of `root` from its byte `at`, by significance (OR30, D760).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EntryRead {
    root: CanonicalStorageId,
    at: u32,
    size: u32,
}

impl EntryRead {
    /// A read of every byte of `storage`, as a carrier handed on whole is.
    const fn whole(storage: CanonicalStorageId) -> Self {
        Self {
            root: storage,
            at: 0,
            size: storage.size,
        }
    }

    fn bytes(self) -> crate::bytes::ByteMask {
        crate::bytes::ByteMask::whole(self.size).shifted_up(self.at)
    }
}

/// The power-of-two lane, aligned to its width, holding every byte of `bytes` of a `size`-byte
/// value: three bytes read through `& 0xffffff` take four, six the whole register.
fn aligned_lane(bytes: crate::bytes::ByteMask, size: u32) -> (u32, u32) {
    let crate::bytes::ByteMask::Bytes(mask) = bytes else {
        return (0, size);
    };
    let (low, high) = (mask.trailing_zeros(), 64 - mask.leading_zeros());
    let mut width = (high - low).next_power_of_two();
    while low / width * width + width < high {
        width *= 2;
    }
    match width >= size {
        true => (0, size),
        false => (low / width * width, width),
    }
}

/// The widest offset-0 lane of an entry value an operation reads whole, which is the width it is
/// read at; the bytes it demands are narrower under a mask (`and edi, 1` reads `edi`; D266).
struct ReadLanes<'a> {
    graph: &'a SsaGraph,
    observations: &'a crate::deadphi::ProvenProgramObservations,
    /// Bytes per value, `UNSEEN` before it is asked and `ASKING` on a cycle through merges.
    lanes: Vec<u32>,
}

impl<'a> ReadLanes<'a> {
    const UNSEEN: u32 = u32::MAX;
    const ASKING: u32 = u32::MAX - 1;

    fn new(
        graph: &'a SsaGraph,
        observations: &'a crate::deadphi::ProvenProgramObservations,
    ) -> Self {
        let lanes = vec![Self::UNSEEN; graph.values.len()];
        Self {
            graph,
            observations,
            lanes,
        }
    }

    /// The lanes an entry `value` is read in, each at its byte: an operation's offset-0 lane, a
    /// SUBPIECE's lane from its offset, and a lane holding any other byte observed of it (D760).
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            scan_in_loop,
            reason = "`lane` answers each value once (`lanes` memoizes it): O(uses reached) over every call"
        )
    )]
    fn reads(&mut self, value: crate::ValueId) -> Vec<(u32, u32)> {
        let size = self.graph.var(value).size;
        let (mut reads, mut covered) = (Vec::new(), crate::bytes::ByteMask::NONE);
        for site in self.graph.use_sites(value).to_vec() {
            let piece = (self.graph.inst(site.inst)).and_then(|inst| match &inst.payload {
                crate::graph::InstPayload::Op(crate::SSAOp::Subpiece { offset, .. })
                    if *offset > 0 && *offset < size =>
                {
                    Some((*offset, inst.output?))
                }
                _ => None,
            });
            let (at, lane) = match piece {
                Some((at, dst)) => (at, self.lane(dst).min(size - at)),
                None => (0, self.read_at(site, size).min(size)),
            };
            if lane > 0 && !reads.contains(&(at, lane)) {
                reads.push((at, lane));
                covered = covered.union(crate::bytes::ByteMask::whole(lane).shifted_up(at));
            }
        }
        let observed =
            (self.observations.observed_bytes(value)).unwrap_or(crate::bytes::ByteMask::All);
        let rest = observed
            .intersection(crate::bytes::ByteMask::whole(size))
            .without(covered);
        let lane = (!rest.is_empty()).then(|| aligned_lane(rest, size));
        if let Some(lane) = lane.filter(|lane| !reads.contains(lane)) {
            reads.push(lane);
        }
        reads
    }

    /// `value`'s lane in bytes, a power of two that covers every byte observed of it; 0 where
    /// nothing observes it. Each value is answered once: O(uses reached through merges).
    fn lane(&mut self, value: crate::ValueId) -> u32 {
        match self.lanes.get(value.0 as usize).copied() {
            Some(Self::ASKING) | None => return 0,
            Some(Self::UNSEEN) => {}
            Some(known) => return known,
        }
        self.lanes[value.0 as usize] = Self::ASKING;
        let size = self.graph.var(value).size;
        let extent = (self.observations.observed_extent_bytes(value)).unwrap_or(0);
        let mut lane = extent;
        for site in self.graph.use_sites(value).to_vec() {
            lane = lane.max(self.read_at(site, size));
        }
        let lane = match lane {
            0 => 0,
            lane => lane.next_power_of_two().min(size.next_power_of_two()),
        };
        self.lanes[value.0 as usize] = lane;
        lane
    }

    /// The bytes of a `size`-byte value the use at `site` reads beyond what it demands: a merge, a
    /// copy or an offset-0 SUBPIECE reads its output's lane, and a constant mask its output's bytes.
    fn read_at(&mut self, site: crate::graph::UseSite, size: u32) -> u32 {
        let Some(inst) = self.graph.inst(site.inst) else {
            return 0;
        };
        let Some(dst) = inst.output else {
            return 0;
        };
        let op = match &inst.payload {
            crate::graph::InstPayload::Phi { .. } => return self.lane(dst),
            crate::graph::InstPayload::Op(op) => op,
        };
        match op {
            crate::SSAOp::Copy { .. } | crate::SSAOp::Subpiece { offset: 0, .. } => self.lane(dst),
            crate::SSAOp::IntAnd { a, b, .. }
            | crate::SSAOp::IntOr { a, b, .. }
            | crate::SSAOp::IntXor { a, b, .. }
                if self.observations.contains(dst)
                    && [a, b].iter().any(|mask| self.graph.var(**mask).is_const()) =>
            {
                (self.observations.observed_extent_bytes(dst)).map_or(size, |bytes| bytes.min(size))
            }
            _ => 0,
        }
    }
}

/// Storages this function hands to a call without ever defining them.
///
/// A parameter is otherwise proven by an entry read, and a carrier the function
/// only passes on is never read explicitly: a call takes its arguments
/// implicitly, so the ordinary observation scan cannot see it. Depending on
/// register normalization, the boundary may retain that state as
/// `PreservedEntry` or as a producerless version-zero graph value; both are the
/// same exact entry carrier, while a value with a definition is not.
/// The consequence was that the argument had no parameter to name, the call
/// rendered with it dropped, and its obligation could never be discharged --
/// the affected `/bin/ls` calls refuse that way.
///
/// The evidence is the callee's, not a guess about this function. A boundary's
/// arguments come from the callee's own interface, so the argument exists
/// because the callee takes it, and `SourceCallArgumentValue::PreservedEntry`
/// says the value it receives is the one this function was entered with. That
/// is what a parameter is.
fn passed_through_entry_storages(
    boundaries: &crate::semantic::SourceBoundaryFacts,
    graph: &SsaGraph,
    held: impl Fn(
        crate::CallSiteId,
        u32,
        CanonicalStorageId,
        Option<crate::ValueId>,
    ) -> Option<CanonicalStorageId>,
) -> Vec<(CanonicalStorageId, crate::CallSiteId)> {
    let mut storages = Vec::new();
    for boundary in boundaries.calls.values() {
        // A slot the callee leaves a hole is no read of it (rule 1).
        let held = |index, storage, carrier| held(boundary.call_site, index, storage, carrier);
        let arguments = boundary.arguments.iter();
        let passed = (arguments.filter(|argument| !boundary.ignores(argument)))
            .filter_map(|argument| passed_through(graph, argument, &held))
            .map(|storage| (storage, boundary.call_site));
        for passed in passed {
            if !storages.contains(&passed) {
                storages.push(passed);
            }
        }
    }
    storages
}

/// The entry storage one argument hands on: a formal lane the boundary passes is a parameter of its
/// width, and so is an entry carrier handed whole to a callee holding its low lane (ROADMAP D105).
fn passed_through(
    graph: &SsaGraph,
    argument: &crate::semantic::SourceCallArgumentFact,
    held: &dyn Fn(u32, CanonicalStorageId, Option<crate::ValueId>) -> Option<CanonicalStorageId>,
) -> Option<CanonicalStorageId> {
    use crate::semantic::SourceCallArgumentValue::{PreservedEntry, Value};
    let crate::semantic::CallBoundarySlot::Register { index, storage } = argument.slot else {
        return None;
    };
    match argument.value {
        Value(value) if argument.lane_of.is_some() => graph.entry_storage(value),
        Value(value) if graph.entry_storage(value) != Some(storage) => None,
        Value(value) => Some(held(index, storage, Some(value)).unwrap_or(storage)),
        PreservedEntry => Some(held(index, storage, None).unwrap_or(storage)),
    }
}

/// What `read` observes of a slot: the slot's low lane holding every byte of it the read covers
/// (`w0` of `x0`; s1 of a d0 read, OR30), placed as A1's witness places it; `None` for no byte.
fn observed_in_slot(
    read: EntryRead,
    slot: CanonicalStorageId,
    machine_context: Option<&crate::SourceMachineContext>,
) -> Option<CanonicalStorageId> {
    let covered =
        crate::machine_context::slot_bytes_read(machine_context, read.root, read.bytes(), slot);
    if covered.is_empty() {
        return None;
    }
    let extent = covered.extent_bytes().unwrap_or(slot.size);
    let size = extent.next_power_of_two().min(slot.size);
    Some(CanonicalStorageId { size, ..slot })
}

/// The width of a read wider than `slot` that starts at its least significant byte: one float
/// parameter over the slots it covers, a double over s0 and s1 (OR30, D760).
fn spans_from(
    read: EntryRead,
    slot: CanonicalStorageId,
    machine_context: Option<&crate::SourceMachineContext>,
) -> Option<u32> {
    let low = crate::bytes::ByteMask::whole(1).shifted_up(read.at);
    let first = crate::machine_context::slot_bytes_read(machine_context, read.root, low, slot);
    (read.size > slot.size && first == crate::bytes::ByteMask::whole(1)).then_some(read.size)
}

/// The widest low slice that contributes to a recovered result.
///
/// A full-width base followed by a narrow overlay is still a full-width value,
/// while a function that only defines the low half has a narrow logical result.
/// Requiring every contributing value to belong to the convention's exact
/// location keeps an unrelated register from becoming return-width evidence.
/// What a live-out value says about the result, where a call defined it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReturnedByCall {
    /// A value the program produced, or one a call defines under a boundary that is not complete.
    Produced,
    /// The value a callee's complete boundary states it returns in this register.
    Stated,
    /// The callee returns nothing, so the register holds no value.
    Void,
    /// The callee's result is stated nowhere, so what the register holds is unproven.
    Unstated(crate::semantic::CallSiteId),
    /// A lane the call states nothing of where its callee's unproven result may be (D212, W46).
    Undecided(crate::semantic::CallSiteId),
}

/// Whether a call left this register undefined, unstated, or returned it.
///
/// A `CallDefine` stands for whatever a call may have written. When the
/// boundary proves the callee returns nothing, the register holds no value
/// the program produced, so reaching the exit through one is not a result.
fn returned_by_call(
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    value: crate::ValueId,
) -> ReturnedByCall {
    let define = graph.def_inst(value).and_then(|inst| graph.inst(inst));
    let Some(define) = define.filter(|inst| {
        let op = graph.op(inst.id);
        matches!(op, Some(crate::op::SSAOp::CallDefine { .. }))
    }) else {
        return ReturnedByCall::Produced;
    };
    let Some(block) = graph.block(define.block) else {
        return ReturnedByCall::Produced;
    };
    // A call and the definitions it stands for are separate instructions, so
    // the site is the nearest call above them in the same block.
    let site = (block.insts.iter())
        .take_while(|candidate| **candidate != define.id)
        .filter(|candidate| graph.op(**candidate).is_some_and(crate::op::SSAOp::is_call))
        .last()
        .and_then(|call| facts.call_sites.by_inst.get(*call));
    returned_by_site(graph, facts, value, site.copied())
}

/// The call site each `CallDefine` of a function stands for, by one pass over its blocks.
struct DefiningCalls(crate::dense::IdMap<crate::InstId, crate::semantic::CallSiteId>);

impl DefiningCalls {
    /// O(insts).
    fn of(graph: &SsaGraph, facts: &crate::semantic::PreparedFunctionFacts) -> Self {
        let blocks = graph.blocks.iter();
        let calls = blocks.flat_map(|block| defining_calls(graph, facts, &block.insts));
        Self(calls.collect())
    }

    /// The site whose call defines `value`, where one does. O(1).
    fn defining(
        &self,
        graph: &SsaGraph,
        value: crate::ValueId,
    ) -> Option<crate::semantic::CallSiteId> {
        self.0.get(graph.def_inst(value)?).copied()
    }
}

/// Each `CallDefine` of one block's `insts`, with the site of the nearest call above it.
fn defining_calls(
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    insts: &[crate::InstId],
) -> impl Iterator<Item = (crate::InstId, crate::semantic::CallSiteId)> {
    let sites = insts.iter().scan(None, |site, inst| {
        let op = graph.op(*inst);
        if op.is_some_and(crate::op::SSAOp::is_call) {
            *site = facts.call_sites.by_inst.get(*inst).copied();
        }
        let defines = matches!(op, Some(crate::op::SSAOp::CallDefine { .. }));
        Some(site.filter(|_| defines).map(|site| (*inst, site)))
    });
    sites.flatten()
}

/// What `value` is at a return, where the call at `site` defines it. O(the site's lanes).
fn returned_by_site(
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    value: crate::ValueId,
    site: Option<crate::semantic::CallSiteId>,
) -> ReturnedByCall {
    let Some(id) = site else {
        return ReturnedByCall::Produced;
    };
    let Some(boundary) = facts.boundaries.calls.get(&id) else {
        return ReturnedByCall::Produced;
    };
    r2il::refusal_evidence!(
        "interface-recovery",
        "live-out {value:?} is defined by call {id:?}: complete={} result={:?}",
        boundary.results_complete,
        boundary.result_kind
    );
    // A declared void callee proves no value; a boundary naming no result kind proves nothing either way.
    // A register outside the stated result holds what the callee left there, which is no value either.
    let held = graph.value(value).and_then(|value| value.canonical_storage);
    let outside = |result: crate::SourceCallResult| {
        held.is_some_and(|held| result.storages().all(|storage| !storage.overlaps(held)))
    };
    let unstated =
        held.is_some_and(|held| (boundary.unstated_lanes.iter()).any(|lane| lane.overlaps(held)));
    let grouped = matches!(
        boundary.result_kind,
        Some(SourceCallResult::Unproven { .. })
    );
    match (boundary.results_complete, boundary.result_kind) {
        (true, Some(_)) if unstated => ReturnedByCall::Undecided(id),
        (true, Some(result)) if grouped && !outside(result) => ReturnedByCall::Undecided(id),
        (true, Some(crate::SourceCallResult::Void)) => ReturnedByCall::Void,
        (true, None) => ReturnedByCall::Unstated(id),
        (true, Some(result)) if outside(result) => ReturnedByCall::Void,
        (true, Some(_)) => ReturnedByCall::Stated,
        _ => ReturnedByCall::Produced,
    }
}

/// The one carrier a body leaves defined at every exit, where the convention's
/// own result register is not one of them.
///
/// The convention says where a result would be; a body can still prove one
/// elsewhere, and the rule that a body-proven signature wins applies to the
/// result exactly as it does to arity. Two candidates prove nothing, because
/// nothing then says which one a caller reads.
fn body_proven_result(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    machine_context: Option<&crate::SourceMachineContext>,
    slots: &ConventionModel,
) -> Option<(CanonicalStorageId, crate::liveout::ReturnReach)> {
    let machine_context = machine_context?;
    let excluded = [
        machine_context.stack_pointer_carrier(),
        machine_context.return_address_carrier(),
        slots.result(),
    ];
    let mut candidates = graph
        .values
        .iter()
        .filter(|value| graph.def_inst(value.id).is_some())
        .filter_map(|value| value.canonical_storage)
        .filter(|storage| storage.space == crate::CanonicalStorageSpace::Register)
        .filter(|storage| !excluded.contains(&Some(*storage)))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|candidate| {
            let live_out = crate::liveout::ReturnReach::over(func, graph, &[candidate]);
            (!live_out.is_empty()
                && live_out.unresolved_blocks().next().is_none()
                && !restored_from_its_save(graph, facts, &live_out, candidate))
            .then_some((candidate, live_out))
        });
    let first = candidates.next()?;
    candidates
        .next()
        .is_none()
        .then_some(first)
        .filter(|(candidate, live_out)| {
            recovered_result(func, graph, facts, live_out, *candidate)
                .register()
                .is_some()
        })
}

/// Whether every value `live_out` hands back in `storage` is the caller's own, reloaded from the
/// frame slot the body saved it to (`push rbp` ... `pop rbp`): a preserved register is no result.
fn restored_from_its_save(
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    live_out: &crate::liveout::ReturnReach,
    storage: CanonicalStorageId,
) -> bool {
    let accesses = &facts.structured.memory_accesses;
    let saves_storage = |write: &crate::semantic::StructuredMemoryAccessFact| {
        let saved = write.value.and_then(|value| {
            crate::semantic::exact_copy_chain_to_entry_storage(graph, value, write.width)
        });
        saved.is_some_and(|(saved, ..)| saved == storage)
    };
    live_out.iter().all(|value| {
        let value = crate::constant::root_of(graph, value);
        let Some(read) =
            (accesses.values()).find(|access| !access.is_write && access.value == Some(value))
        else {
            return false;
        };
        let mut writes = (accesses.values())
            .filter(|access| access.object == read.object && access.is_write)
            .peekable();
        writes.peek().is_some()
            && writes.all(|write| {
                write.provenance_complete
                    && (write.width, write.object_offset) == (read.width, read.object_offset)
                    && saves_storage(write)
            })
    })
}

/// The result the returns prove; a walk that reaches no return proves void only where non-returning calls close the body.
///
/// Where the carrier is also an argument slot, the caller fills it, so an untouched one may be returned.
fn returned_result(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    live_out: &crate::liveout::ReturnReach,
    (slots, homes): (&ConventionModel, crate::arity::Homes),
) -> (RecoveredFunctionResult, Returned) {
    let Some(slot) = slots.result() else {
        return (RecoveredFunctionResult::Unproven, Returned::Value);
    };
    let entry_undefined = entry_defines_nothing(graph, slots, slot);
    let input = (slots
        .arguments(r2source::convention::SlotClass::Integer)
        .iter())
    .any(|argument| argument.location() == slot.location());
    let merged_entry = returns_the_callers_value(graph, live_out, (slot, homes));
    // A path holding the caller's carrier is untouched, unless its byte defines nothing (case 1)
    // or a merge hands back the parameter in an argument register, a value the text spells.
    let untouched = !entry_undefined
        && (live_out.unresolved_blocks().next().is_some() || (merged_entry && !input));
    let result = if !live_out.has_returns() {
        // A call leaves nothing where control never comes back; the header reads `unreached`.
        if closed_by_calls_that_do_not_return(func) {
            RecoveredFunctionResult::Void
        } else {
            RecoveredFunctionResult::Unproven
        }
    } else if live_out.clobbered_blocks().next().is_some() || untouched {
        // A call nothing states, a supervisor call, or an entry byte of an input leaves it unproven.
        RecoveredFunctionResult::Unproven
    } else {
        // Undefined joined with data is data: void where no return defines a byte.
        let returns = Returns {
            func,
            graph,
            facts,
            live_out,
            entry_undefined,
        };
        recovered_result_over(&returns, slot, false)
    };
    r2il::refusal_evidence!(
        "interface-recovery",
        "result at the returns: returns={} unresolved={} clobbered={} -> {result:?}",
        live_out.has_returns(),
        live_out.unresolved_blocks().count(),
        live_out.clobbered_blocks().count()
    );
    // Unproven only because the carrier may still hold what the caller left: no unstated call
    // touches it, so the register is the result's and the parameters are the body's own.
    let handed_back = result == RecoveredFunctionResult::Unproven
        && live_out.has_returns()
        && live_out.clobbered_blocks().next().is_none()
        && untouched;
    if result.register().is_some() && merged_entry && input {
        return (result, Returned::Input);
    }
    (
        result,
        if handed_back {
            Returned::HandedBack
        } else {
            Returned::Value
        },
    )
}

/// How the returns hold a register result: a value, the caller's own carrier, or a parameter a
/// merge hands back (an entry input, spelled).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Returned {
    Value,
    HandedBack,
    Input,
}

/// Whether some return hands back the carrier's whole entry value, directly or through the copies
/// and merges that reach it: OR22's walk (`arity::hands_back_the_callers`, D758).
fn returns_the_callers_value(
    graph: &SsaGraph,
    live_out: &crate::liveout::ReturnReach,
    (slot, homes): (CanonicalStorageId, crate::arity::Homes),
) -> bool {
    crate::arity::hands_back_the_callers(graph, live_out.iter(), (slot, homes))
}

/// Whether `slot`'s entry byte is no input and the body reads none of it, so it defines no result
/// (doc/adr-scratch-result.md, case 1).
fn entry_defines_nothing(
    graph: &SsaGraph,
    slots: &ConventionModel,
    slot: CanonicalStorageId,
) -> bool {
    let input = (slots
        .arguments(r2source::convention::SlotClass::Integer)
        .iter())
    .any(|argument| argument.location() == slot.location());
    !input && !read_on_entry(graph, slot)
}

/// Whether the body reads a byte of `slot` as it was entered (SysV's `al` vector count): a use
/// past copies and merges, other than a call's or a return's boundary read. O(uses reached).
fn read_on_entry(graph: &SsaGraph, slot: CanonicalStorageId) -> bool {
    // Every caller-supplied value over a byte of it, a declared lane's projection too (D774).
    let mut pending = graph.entry_values_over(slot);
    let mut seen = crate::dense::IdSet::default();
    while let Some(value) = pending.pop() {
        if !seen.insert(value) {
            continue;
        }
        for site in graph.use_sites(value) {
            let Some(inst) = graph.inst(site.inst) else {
                continue;
            };
            match &inst.payload {
                crate::graph::InstPayload::Phi { .. }
                | crate::graph::InstPayload::Op(
                    crate::op::SSAOp::Copy { .. }
                    | crate::op::SSAOp::IntZExt { .. }
                    | crate::op::SSAOp::Subpiece { .. },
                ) => pending.extend(inst.output),
                crate::graph::InstPayload::Op(
                    crate::op::SSAOp::CallUse { .. } | crate::op::SSAOp::Return { .. },
                ) => {}
                crate::graph::InstPayload::Op(_) => return true,
            }
        }
    }
    false
}

/// Whether every way out of the body is a call its source says does not come back.
fn closed_by_calls_that_do_not_return(func: &SSAFunction) -> bool {
    func.cfg().blocks().all(|block| {
        !block.successors().is_empty()
            || matches!(
                block.terminator,
                crate::cfg::BlockTerminator::Call {
                    fallthrough: None,
                    ..
                } | crate::cfg::BlockTerminator::IndirectCall { fallthrough: None }
            )
    })
}

/// The carrier the answered returns fill, void where none does, unproven where one is stated nowhere.
///
/// Its width is the widest any return path wrote (doc/adr-written-lanes.md):
/// The float result register and its live-out, where an operation of the body reaches a return
/// there through any merge: a call's clobber and the caller's own value are not the body's.
fn float_result_written(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    slots: &ConventionModel,
) -> Option<(CanonicalStorageId, crate::liveout::ReturnReach)> {
    // A lane a callee's unproven result may be in is a carrier, as a body's own write is (D212).
    let float = slots.results().float?;
    result_register_written(func, graph, float, Some(facts), (false, false))
}

/// `slot` and its live-out, where a body's operation, an `Undecided` lane (D212), a `stated` call's
/// result or, with `unstated`, a call stating none reaches a return there through any merge.
fn result_register_written(
    func: &SSAFunction,
    graph: &SsaGraph,
    float: CanonicalStorageId,
    facts: Option<&crate::semantic::PreparedFunctionFacts>,
    (stated, unstated): (bool, bool),
) -> Option<(CanonicalStorageId, crate::liveout::ReturnReach)> {
    let live_out = crate::liveout::ReturnReach::over(func, graph, &[float]);
    written_at_returns(graph, facts, &live_out, (stated, unstated)).then_some((float, live_out))
}

/// Whether a value `live_out` holds at a return is a body's operation, an `Undecided` lane, a
/// `stated` call's result or, with `unstated`, a call stating none, through any merge. O(V).
fn written_at_returns(
    graph: &SsaGraph,
    facts: Option<&crate::semantic::PreparedFunctionFacts>,
    live_out: &crate::liveout::ReturnReach,
    (stated, unstated): (bool, bool),
) -> bool {
    let mut seen = crate::dense::IdSet::default();
    let mut pending = live_out.iter().collect::<Vec<_>>();
    // Each value is taken once, so the walk ends after at most every value reaching a return.
    while let Some(value) = pending.pop() {
        if !seen.insert(value) || !graph.written_by_body(value) {
            continue;
        }
        let Some(inst) = graph.def_inst(value).and_then(|inst| graph.inst(inst)) else {
            continue;
        };
        match &inst.payload {
            crate::graph::InstPayload::Phi { .. } => {
                pending.extend(graph.inputs(inst.id).iter().copied())
            }
            crate::graph::InstPayload::Op(crate::op::SSAOp::CallDefine { .. }) => {
                let by = facts.map(|facts| returned_by_call(graph, facts, value));
                if (stated && by == Some(ReturnedByCall::Stated))
                    || matches!(by, Some(ReturnedByCall::Undecided(_)))
                    || (unstated && matches!(by, Some(ReturnedByCall::Unstated(_))))
                {
                    return true;
                }
            }
            crate::graph::InstPayload::Op(_) => return true,
        }
    }
    false
}

/// Why a lane past the typed three, or the float lane's call bytes, hold a result: the supply walk
/// of doc/adr-result-side.md, "S36 as built". O(V + lanes × (V + E)).
fn unheld_lane_written(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    machine_context: &crate::SourceMachineContext,
) -> Option<SourceResultCause> {
    let model = machine_context.convention()?;
    if model.results_complete.is_none() {
        return Some(SourceResultCause::LanesUnbounded);
    }
    let written = (graph.values.iter())
        .filter(|value| graph.def_inst(value.id).is_some())
        .filter_map(|value| value.canonical_storage)
        .collect::<BTreeSet<_>>();
    let walk = |lane: CanonicalStorageId, unstated_only: bool| {
        if !written.iter().any(|storage| storage.overlaps(lane)) {
            return None;
        }
        lane_supply(func, graph, facts, (machine_context, lane), unstated_only)
    };
    // The float lane's body writes are `float_result_written`'s; a call's bytes there are not yet.
    let typed = model.typed_results();
    if let Some(cause) = typed.float.and_then(|float| walk(float, true)) {
        return Some(cause);
    }
    let typed = [typed.integer, typed.float, typed.second];
    let mut holds = vec![false; model.results.len()];
    for (at, lane) in model.results.iter().enumerate() {
        let first_empty = lane.follows.is_some_and(|first| !holds[first]);
        if typed
            .iter()
            .flatten()
            .any(|held| held.overlaps(lane.storage))
            || lane.entry == r2source::convention::LaneEntry::Input
            || first_empty
        {
            continue;
        }
        if let Some(cause) = walk(lane.storage, false) {
            holds[at] = true;
            return Some(cause);
        }
    }
    None
}

/// What a return leaves in `lane` past its entry bytes, by copies and merges: a body write
/// (`Written`, unless `unstated_only`) or a call's bytes no contract states. O(V + E).
fn lane_supply(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    (machine_context, lane): (&crate::SourceMachineContext, CanonicalStorageId),
    unstated_only: bool,
) -> Option<SourceResultCause> {
    let live_out = crate::liveout::ReturnReach::over(func, graph, &[lane]);
    let mut seen = crate::dense::IdSet::default();
    let mut pending = live_out.iter().collect::<Vec<_>>();
    // Each value is taken once, so the walk ends after every value reaching a return.
    while let Some(value) = pending.pop() {
        let value = crate::constant::root_of(graph, value);
        if !seen.insert(value) || !graph.written_by_body(value) {
            continue;
        }
        let Some(inst) = graph.def_inst(value).and_then(|inst| graph.inst(inst)) else {
            continue;
        };
        let cause = match &inst.payload {
            crate::graph::InstPayload::Phi { .. } => {
                pending.extend(graph.inputs(inst.id).iter().copied());
                None
            }
            crate::graph::InstPayload::Op(crate::op::SSAOp::CallDefine { .. }) => {
                call_supply(graph, facts, machine_context, value, unstated_only)
            }
            crate::graph::InstPayload::Op(_) => {
                (!unstated_only).then_some(SourceResultCause::Written)
            }
        };
        if cause.is_some() {
            return cause;
        }
    }
    None
}

/// Why a call's bytes at a return are a result; on the float lane, a callee whose carriers leave it
/// out writes none there (scratch-result case 2; per-lane supply is S16's).
fn call_supply(
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    machine_context: &crate::SourceMachineContext,
    value: crate::ValueId,
    unstated_only: bool,
) -> Option<SourceResultCause> {
    let id = match returned_by_call(graph, facts, value) {
        ReturnedByCall::Void => return None,
        ReturnedByCall::Stated | ReturnedByCall::Produced => {
            return (!unstated_only).then_some(SourceResultCause::Written);
        }
        ReturnedByCall::Unstated(id) | ReturnedByCall::Undecided(id) => id,
    };
    let call = facts.call_sites.by_id.get(&id)?;
    let statement =
        (call.direct_target).and_then(|target| machine_context.callee_statement(target));
    if unstated_only
        && statement
            .and_then(|s| s.carriers)
            .is_some_and(|c| c.float.is_none())
    {
        return None;
    }
    let named =
        (call.direct_target).map_or(SourceUnstatedCall::Indirect, SourceUnstatedCall::Direct);
    Some(SourceResultCause::Returned(named))
}

/// `slot`, where every return hands back a value the body wrote there: no path leaves it as the
/// caller left it, and no call nothing states clobbers it.
fn written_on_every_return(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    (slot, homes): (Option<CanonicalStorageId>, crate::arity::Homes),
) -> Option<CanonicalStorageId> {
    let slot = slot?;
    let live_out = crate::liveout::ReturnReach::over(func, graph, &[slot]);
    let whole = live_out.has_returns()
        && live_out.unresolved_blocks().next().is_none()
        && live_out.clobbered_blocks().next().is_none()
        && !returns_the_callers_value(graph, &live_out, (slot, homes));
    // A half is the body's on every path: `sete dl` over the caller's other seven bytes is none.
    let written = func.written_or_captured();
    let held = HeldBytes::over(&written, graph, live_out.iter())?;
    let whole_width = |value: crate::ValueId| {
        let Some(storage) = graph.value(value).and_then(|value| value.canonical_storage) else {
            return false;
        };
        let bytes = held.of(value);
        !crate::lanes::keeps_callers(&bytes, storage)
    };
    (whole
        && live_out.iter().all(whole_width)
        && matches!(
            recovered_result(func, graph, facts, &live_out, slot),
            RecoveredFunctionResult::Register(_)
        ))
    .then_some(slot)
}

/// Whether some return hands back in `lane` what a call left there, stated or not, and whether every
/// one does, none unresolved. O(V + E).
fn left_by_calls(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    lane: CanonicalStorageId,
) -> (bool, bool) {
    let live_out = crate::liveout::ReturnReach::over(func, graph, &[lane]);
    let (mut some, mut every) = (false, true);
    for value in live_out.iter() {
        let called = matches!(
            returned_by_call(graph, facts, value),
            ReturnedByCall::Stated | ReturnedByCall::Unstated(_) | ReturnedByCall::Undecided(_)
        );
        some |= called;
        every &= called;
    }
    let resolved = live_out.has_returns() && live_out.unresolved_blocks().next().is_none();
    (some, resolved && every)
}

/// The float bytes a closed-world read takes.
fn float_bytes(closed: r2source::SourceClosedResult) -> Option<u8> {
    match closed {
        r2source::SourceClosedResult::Read(r2source::SourceReadLanes::Float { bytes }) => {
            Some(bytes)
        }
        _ => None,
    }
}

/// The low `bytes` of the float slot, where they fit it.
fn float_lane(float: CanonicalStorageId, bytes: u8) -> CanonicalStorageId {
    CanonicalStorageId {
        size: u32::from(bytes).min(float.size),
        ..float
    }
}

/// one past the highest byte some path computed or moved there, as lifted,
/// and the carrier's own where a path wrote none of it.
fn recovered_result(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    live_out: &crate::liveout::ReturnReach,
    slot: CanonicalStorageId,
) -> RecoveredFunctionResult {
    let returns = Returns::over(func, graph, facts, live_out);
    recovered_result_over(&returns, slot, false)
}

/// A body, its facts, and the values its returns hand back.
#[derive(Clone, Copy)]
struct Returns<'a> {
    func: &'a SSAFunction,
    graph: &'a SsaGraph,
    facts: &'a crate::semantic::PreparedFunctionFacts,
    live_out: &'a crate::liveout::ReturnReach,
    /// The carrier's entry bytes define nothing (doc/adr-scratch-result.md, case 1).
    entry_undefined: bool,
}

impl<'a> Returns<'a> {
    /// The returns `live_out` holds, whose carrier's entry bytes are the caller's.
    const fn over(
        func: &'a SSAFunction,
        graph: &'a SsaGraph,
        facts: &'a crate::semantic::PreparedFunctionFacts,
        live_out: &'a crate::liveout::ReturnReach,
    ) -> Self {
        Self {
            func,
            graph,
            facts,
            live_out,
            entry_undefined: false,
        }
    }
}

/// `recovered_result`, where `skip_unstated` sets aside the values a call defines and nothing states.
fn recovered_result_over(
    returns: &Returns<'_>,
    slot: CanonicalStorageId,
    skip_unstated: bool,
) -> RecoveredFunctionResult {
    let Returns {
        func,
        graph,
        facts,
        live_out,
        entry_undefined,
    } = *returns;
    let written = func.written_or_captured();
    let Some(held) = HeldBytes::over(&written, graph, live_out.iter()) else {
        return RecoveredFunctionResult::Unproven;
    };
    let mut observed = None;
    // Each path's bytes above its own width; a path that leaves none states no fill.
    let mut above = Vec::new();
    // A return no write reaches leaves the caller's bytes above: no fill is stated.
    let mut every_path_writes = live_out.unresolved_blocks().next().is_none();
    for value in live_out.iter() {
        match returned_by_call(graph, facts, value) {
            ReturnedByCall::Void => {
                every_path_writes = false;
                continue;
            }
            // A seed starts a cycle's fixpoint from its own paths: the calls' reads raise it.
            ReturnedByCall::Unstated(_) | ReturnedByCall::Undecided(_) if skip_unstated => continue,
            ReturnedByCall::Unstated(_) | ReturnedByCall::Undecided(_) => {
                return RecoveredFunctionResult::Unproven;
            }
            ReturnedByCall::Produced | ReturnedByCall::Stated => {}
        }
        let Some(storage) = graph.value(value).and_then(|value| value.canonical_storage) else {
            return RecoveredFunctionResult::Unproven;
        };
        if storage.location() != slot.location() || storage.size == 0 || storage.size > slot.size {
            return RecoveredFunctionResult::Unproven;
        }
        let bytes = held.of(value);
        // Undefined joined with data is data; a path of undefined bytes alone leaves no result.
        if crate::lanes::defines_nothing(&bytes, storage, entry_undefined) {
            every_path_writes = false;
            continue;
        }
        // A path that writes no byte of the carrier hands back what the
        // caller left there -- on arm64, the first argument, returned through
        // a spill and reload -- whose width the body does not narrow: the
        // carrier's. Whether that hands-back is a result at all is decided
        // above, by the definitions that reach the return.
        let observed_size = crate::lanes::written_width(&bytes, storage).unwrap_or(storage.size);
        every_path_writes &= storage.size == slot.size;
        above.push(bytes);
        let storage = CanonicalStorageId {
            space: slot.space,
            offset: slot.offset,
            size: observed_size,
        };
        if observed.is_none_or(|current: CanonicalStorageId| storage.size > current.size) {
            observed = Some(storage);
        }
    }
    observed.map_or(RecoveredFunctionResult::Void, |observed| {
        let above = match every_path_writes {
            true => crate::lanes::above(&above, observed.size),
            false => r2source::SourceAbove::Undefined,
        };
        RecoveredFunctionResult::Register(RecoveredResult {
            slot,
            observed,
            float: false,
            above,
        })
    })
}

/// The low bytes of `whole` every return fills, as a C integer's width; none where no return is
/// resolved, one is open or one hands `whole` back as found. O(insts + edges x bytes + returns).
fn filled_place(returns: &Returns<'_>, whole: CanonicalStorageId) -> Option<u32> {
    let Returns {
        func,
        graph,
        facts,
        live_out,
        ..
    } = *returns;
    if !live_out.has_returns() || live_out.unresolved_blocks().next().is_some() {
        return None;
    }
    let written = func.written_or_captured();
    let held = HeldBytes::over(&written, graph, live_out.iter())?;
    let calls = DefiningCalls::of(graph, facts);
    let run = live_out.iter().try_fold(whole.size, |run, value| {
        match returned_by_site(graph, facts, value, calls.defining(graph, value)) {
            ReturnedByCall::Produced | ReturnedByCall::Stated => {}
            _ => return None,
        }
        let storage = graph.value(value)?.canonical_storage?;
        let bytes = held.of(value);
        (storage.location() == whole.location())
            .then(|| run.min(crate::lanes::filled_run(&bytes, storage)))
    })?;
    [16, 8, 4].into_iter().find(|width| *width <= run)
}

/// What each byte of a value holds, low byte first: as its definition wrote it when the function
/// was lifted, else from what its inputs hold (doc/adr-result-side.md, "The place of a result").
struct HeldBytes<'a> {
    written: &'a crate::lanes::Written,
    graph: &'a SsaGraph,
    /// The values no record states, as the least fixpoint: one answer each, on a cycle too.
    solved: crate::dense::IdMap<crate::ValueId, crate::lanes::Bytes>,
}

impl<'a> HeldBytes<'a> {
    /// Solves every value `asked` reaches through values no record states; `None` for a solve that ran
    /// out. O(edges x bytes): a byte rises at most `lanes::HEIGHT` times.
    fn over(
        written: &'a crate::lanes::Written,
        graph: &'a SsaGraph,
        asked: impl Iterator<Item = crate::ValueId>,
    ) -> Option<Self> {
        let solved = crate::dense::IdMap::default();
        let mut held = Self {
            written,
            graph,
            solved,
        };
        let mut unstated = crate::dense::IdSet::<crate::ValueId>::default();
        // A value is listed when `listed` first takes it, so the walk ends within the graph's values.
        let mut listed = crate::dense::IdSet::<crate::ValueId>::default();
        let mut pending = asked
            .filter(|value| listed.insert(*value))
            .collect::<Vec<_>>();
        let (mut reads, mut width) = (Vec::new(), 0);
        while let Some(value) = pending.pop() {
            if held.stated(value).is_some() {
                continue;
            }
            unstated.insert(value);
            width = width.max(held.size(value));
            let inputs = graph.def_inst(value).map_or(&[][..], |at| graph.inputs(at));
            reads.extend(inputs.iter().map(|input| (*input, value)));
            pending.extend(inputs.iter().filter(|input| listed.insert(**input)));
        }
        if unstated.is_empty() {
            return Some(held);
        }
        let order = unstated.iter().collect::<Vec<_>>();
        let readers = crate::dense::Csr::from_pairs(graph.values.len(), reads);
        let height = width * crate::lanes::HEIGHT + 1;
        let eval = |value, cells: &_| held.by_inputs(value, cells);
        held.solved =
            crate::fixpoint::sparse("held-bytes", height, &order, &readers, Vec::new(), eval)
                .ok()?;
        Some(held)
    }

    fn size(&self, value: crate::ValueId) -> usize {
        (self.graph.value(value)).map_or(0, |value| value.var.size as usize)
    }

    /// What the lift or the entry states of `value`; none where its inputs decide.
    fn stated(&self, value: crate::ValueId) -> Option<crate::lanes::Bytes> {
        let size = self.size(value);
        let Some(inst) = self.graph.def_inst(value) else {
            let storage = (self.graph.value(value)).and_then(|value| value.canonical_storage);
            return Some(crate::lanes::entry_bytes(storage, size as u32));
        };
        let recorded = (self.graph.op_for_inst(inst)).and_then(|id| self.written.of(id));
        recorded.filter(|bytes| bytes.len() == size)
    }

    /// `value`'s bytes; one that nothing outside its cycle reaches is undefined.
    fn of(&self, value: crate::ValueId) -> crate::lanes::Bytes {
        let solved = || self.solved.get(value).cloned().unwrap_or_default();
        crate::lanes::reached(self.stated(value).unwrap_or_else(solved), self.size(value))
    }

    /// What `value`'s definition leaves, by what `cells` say its inputs hold so far.
    fn by_inputs(
        &self,
        value: crate::ValueId,
        cells: &crate::dense::IdMap<crate::ValueId, crate::lanes::Bytes>,
    ) -> crate::lanes::Bytes {
        let graph = self.graph;
        let input = |id: &crate::ValueId| {
            let solved = || cells.get(*id).filter(|bytes| !bytes.is_empty()).cloned();
            (self.stated(*id).or_else(solved))
                .unwrap_or_else(|| crate::lanes::unreached(self.size(*id)))
        };
        let Some(inst) = graph.def_inst(value).and_then(|inst| graph.inst(inst)) else {
            return Vec::new();
        };
        let crate::graph::InstPayload::Op(op) = &inst.payload else {
            let start = crate::lanes::unreached(self.size(value));
            return (graph.inputs(inst.id).iter().map(input))
                .fold(start, |held, bytes| crate::lanes::join(&held, &bytes));
        };
        let facts = |id: &crate::ValueId| crate::op::var_facts(graph.var(*id));
        // A definition the lift did not make states no instruction's extension, so none of its
        // fills is the architecture's.
        crate::lanes::transfer(op, false, facts, input)
    }
}

/// Recover what the machine code proves about this function's interface.
///
/// Parameters are the longest prefix of the convention's candidate slots that
/// the function reads before writing. The prefix stops at the first slot it does
/// not read: a gap cannot be resolved, because an unread slot is equally
/// consistent with an unused parameter and with the function taking fewer
/// arguments, and claiming either would be a guess. Under-reporting a trailing
/// unused parameter is the safe direction.
///
/// Returns `None` when the convention offers no candidates, which leaves the
/// caller to refuse rather than assume a convention. Production recovers on the
/// preliminary build, before the seal drops the lane record it reads.
#[cfg(test)]
pub(crate) fn recover_interface(
    func: &SSAFunction,
    slots: &ConventionModel,
) -> Option<RecoveredInterface> {
    let stated = Stated::default();
    recover_interface_inner(func, None, slots, None, stated).expect("a test function settles")
}

/// What the program states about a function beside its body: its callers' reads.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Stated {
    closed: Option<r2source::SourceClosedResult>,
    /// Whether no call reads the integer result register (`SourceClosedDecision::integer_unread`).
    integer_unread: bool,
    /// Whether that decision rests on a cited slot (`SourceClosedDecision::premises`).
    through_slot: bool,
    /// Whether the walk left a transfer it did not follow: code no read sees may take more arguments.
    unseen: bool,
}

impl Stated {
    pub(crate) fn of(source: &r2source::OwnedFunctionSnapshot) -> Self {
        let function = source.function();
        let decided = function.closed_decision();
        Self {
            closed: function.closed_result(),
            integer_unread: decided.is_some_and(|decided| decided.integer_unread),
            through_slot: decided.is_some_and(|decided| decided.through_slot),
            unseen: (source.image().blocks().iter()).any(|block| block.transfer_unresolved()),
        }
    }
}

/// Recover an interface while retaining exact source-owned call boundaries.
///
/// This is the production path. The context is provisional only in that it
/// does not yet contain the function interface being recovered; its call-site
/// identities and interfaces are already final source facts.
///
/// `prep` is the prep facts of `func`, which is prepared and never sealed.
pub(crate) fn recover_interface_with_context(
    func: &SSAFunction,
    (prep, prefix): (
        &crate::function::Provisional,
        &crate::semantic::StaticPrefix,
    ),
    slots: &ConventionModel,
    machine_context: &crate::SourceMachineContext,
    stated: Stated,
) -> Result<Option<RecoveredInterface>, crate::fixpoint::Exhausted> {
    let held = Some((prep, prefix));
    recover_interface_inner(func, held, slots, Some(machine_context), stated)
}

fn recover_interface_inner(
    func: &SSAFunction,
    provisional: Option<(
        &crate::function::Provisional,
        &crate::semantic::StaticPrefix,
    )>,
    slots: &ConventionModel,
    machine_context: Option<&crate::SourceMachineContext>,
    stated: Stated,
) -> Result<Option<RecoveredInterface>, crate::fixpoint::Exhausted> {
    // A convention with no argument registers still places its arguments: x86
    // cdecl puts every one on the stack. Only a convention that states neither
    // offers nothing to intersect the body's reads against.
    if slots
        .arguments(r2source::convention::SlotClass::Integer)
        .is_empty()
        && slots.stack_arguments().is_none()
    {
        return Ok(None);
    }
    // A bounded two-phase path: this provisional O(V + E) fact pass is the observation domain, and
    // the ordinary preparation pass seals the recovered interface into the final artifact.
    let built;
    let (graph, prep, prefix) = match provisional {
        Some((provisional, prefix)) => (&provisional.graph, Some(&provisional.facts), Some(prefix)),
        None => {
            built = SsaGraph::from_function(func);
            (&built, None, None)
        }
    };
    let facts = if let Some(machine_context) = machine_context {
        crate::semantic::PreparedFunctionFacts::collect_for_recovery(
            func,
            (prep, graph),
            machine_context,
            prefix,
        )?
    } else {
        crate::semantic::PreparedFunctionFacts::collect(func, graph)?
    };
    if !facts.obligations.is_complete() {
        r2il::refusal_evidence!(
            "interface-recovery",
            "the obligation inventory is incomplete, so no interface is recovered and \
             every ABI question about this function answers `unavailable`"
        );
        return Ok(None);
    }
    let body = crate::semantic::Body {
        function: func,
        prep,
        graph,
        machine_context,
    };
    Ok(Recovery::new(body, &facts, slots, stated).recover())
}

/// One function's recovery: its body and facts, its convention and what the program states beside
/// it. Each stage of the decision and of the arity is a method.
struct Recovery<'a> {
    body: crate::semantic::Body<'a>,
    facts: &'a crate::semantic::PreparedFunctionFacts,
    slots: &'a ConventionModel,
    stated: Stated,
    homes: crate::arity::Homes,
    lanes: r2source::convention::TypedResults,
}

/// The result the tails, the lanes and the closed world decide, and what decided it.
struct Decision {
    result: RecoveredFunctionResult,
    /// The values the decided result's returns hand back.
    live_out: crate::liveout::ReturnReach,
    carriers: Option<r2source::SourceResultCarriers>,
    causes: BTreeSet<SourceResultCause>,
    /// The closed world's decision, applied as stated (doc/adr-result-side.md).
    applied: Option<r2source::SourceClosedResult>,
    /// The bytes a closed float read decides, the width what feeds the lane is read at (D358).
    decided_bytes: Option<u32>,
    holds_input: bool,
    unreached: bool,
    no_tail_boundary: bool,
    tail_unproven: bool,
    /// The closed world's integer-lane decision, a fact of a result held there (D440).
    integer_unread: bool,
}

/// What the body's operations observe of its entry, from the decided result's roots (D734).
struct Observed {
    /// The result registers the decision names.
    named: Vec<CanonicalStorageId>,
    observations: crate::deadphi::ProvenProgramObservations,
    save_area: Option<crate::save_area::SaveArea>,
    cursor_count: Option<r2source::SourceTailCount>,
    observed: Vec<EntryRead>,
    handed_storages: Vec<EntryRead>,
    /// The entry reads the decided result's own observation makes, where it roots apart.
    decided_observed: Option<Vec<EntryRead>>,
    /// An escaped address may reach a homed argument or the argument area (FrameReach).
    escapes_incoming: bool,
    own: Own,
}

/// The body's own observations: the calls of walked bodies, whose statements `settle` reads, read
/// as reading nothing (doc/adr-cold-closure.md, §1).
struct Own {
    observations: crate::deadphi::ProvenProgramObservations,
    observed: Vec<EntryRead>,
    handed: Vec<(CanonicalStorageId, crate::CallSiteId)>,
    handed_storages: Vec<EntryRead>,
    ignored: BTreeSet<crate::graph::UseSite>,
}

/// The register sections in convention order: each slot's class and register, its use, each
/// section's span; and A1's raw witness (D730, `WITNESS` builds only).
struct Sections {
    registers: Vec<(SlotClass, CanonicalStorageId)>,
    uses: Vec<SlotUse>,
    spans: Vec<(Section, std::ops::Range<usize>)>,
    raw: Option<crate::arity::RawReads>,
}

impl<'a> Recovery<'a> {
    fn new(
        body: crate::semantic::Body<'a>,
        facts: &'a crate::semantic::PreparedFunctionFacts,
        slots: &'a ConventionModel,
        stated: Stated,
    ) -> Self {
        Self {
            homes: crate::arity::Homes::of_registers(body.machine_context),
            lanes: r2source::convention::TypedResults {
                integer: slots.result(),
                float: slots.results().float,
                second: slots.results().second,
            },
            body,
            facts,
            slots,
            stated,
        }
    }

    fn recover(&self) -> Option<RecoveredInterface> {
        let crate::semantic::Body {
            function: func,
            graph,
            machine_context,
            ..
        } = self.body;
        let mut decision = self.tail_decision();
        self.choose_lane(&mut decision);
        let seen = self.observe(&decision)?;
        let sections = self.sections(&seen);
        let return_mechanism = recovered_return_mechanism(self.facts);
        let area = self.argument_area(&sections, &seen.own.observations, return_mechanism);
        let skeleton = self.skeleton(&seen, &sections, area.as_ref(), return_mechanism);
        let registers = &sections.registers;
        let settled = self.settle(&skeleton, registers.len());
        let parameters = recovered_parameters(&skeleton, &settled);
        let uses = settled.uses.into_vec();
        let counts = (sections.spans.iter().zip(&settled.counts))
            .map(|((section, range), count)| (*section, range.clone(), *count))
            .collect::<Vec<_>>();
        let tail_count = self.tail_count(&seen);
        let result_is_return_address = decision.result.register().is_some()
            && result_is_the_return_address(
                graph,
                self.facts,
                &decision.live_out,
                return_mechanism,
            );
        // Rule 4: a stack slot is a parameter only behind a full register section it overflows
        // from, since SysV and AAPCS64 reach the stack with registers of another class still free.
        let stack_parameters = match (settled.full, settled.area) {
            (true, Some(area)) => area.slots,
            _ => Vec::new(),
        };
        let arity_floor = settled.floor;
        parameters_evidence(&parameters, &uses, arity_floor.as_ref());
        let boundary = crate::body_boundary::BodyBoundary {
            locations: slot_locations(&counts, registers, &stack_parameters),
            slots: boundary_slots(&uses, &stack_parameters),
            floor: arity_floor.clone(),
            skeleton: Some(std::sync::Arc::new(skeleton)),
        };
        let unproven_result = self.unproven_result(&mut decision);
        let Decision {
            result,
            carriers,
            applied,
            holds_input,
            unreached,
            integer_unread,
            ..
        } = decision;
        Some(RecoveredInterface {
            parameters: parameters.into_boxed_slice(),
            stack_parameters: stack_parameters.into_boxed_slice(),
            result,
            result_is_return_address,
            return_mechanism,
            unproven_result,
            result_carriers: carriers,
            arity_floor,
            variadic: seen.save_area.is_some(),
            tail_count,
            closed: (applied.is_some() || integer_unread).then_some(
                r2source::SourceClosedDecision {
                    result: applied,
                    integer_unread,
                    through_slot: self.stated.through_slot,
                },
            ),
            result_holds_input: holds_input,
            unreached: unreached && result == RecoveredFunctionResult::Void,
            boundary,
            security_check: machine_context
                .is_some_and(|machine| crate::security_cookie::proves_check(func, machine)),
        })
    }

    /// The skeleton settled by the one arity rule, each walked callee's statement read (D734).
    fn settle(
        &self,
        skeleton: &crate::arity::AritySkeleton,
        registers: usize,
    ) -> crate::arity::Settled {
        let placed = |storage: CanonicalStorageId| skeleton.slots_of(storage);
        let statement_of = |entry: u64| {
            let interface = self.body.machine_context?.body_statement(entry)?;
            Some(crate::arity::CalleeArity::of(interface, registers, &placed))
        };
        crate::arity::settle(skeleton, &statement_of)
    }

    /// The variadic tail's count where a save area is proven: the cursor's, or the area's own.
    fn tail_count(&self, seen: &Observed) -> Option<r2source::SourceTailCount> {
        let crate::semantic::Body {
            function: func,
            graph,
            prep,
            ..
        } = self.body;
        seen.save_area.as_ref().zip(prep).and_then(|(area, prep)| {
            seen.cursor_count.or_else(|| {
                let tail = (area, &seen.observations);
                crate::tail_count::tail_count(func, graph, prep, self.slots, tail)
            })
        })
    }

    /// What the tail transfers say about the result, and the direct returns' values in the lane a
    /// tail-exact result is decided over where finding it found them.
    fn tail(
        &self,
    ) -> (
        TailResult,
        Option<(CanonicalStorageId, crate::liveout::ReturnReach)>,
    ) {
        let crate::semantic::Body {
            function: func,
            graph,
            ..
        } = self.body;
        let facts = self.facts;
        let mut direct = None;
        let tail = match tail_result_storage(func, facts, self.lanes) {
            TailResult::NoTailBoundary => TailResult::NoTailBoundary,
            TailResult::Exact(result) => TailResult::Exact(result),
            // A tail to an undescribed callee leaves the result unread, unless a direct return writes
            // the lane (`shape_mutual_even`'s `return accumulator ^ ...`); an import thunk refuses.
            TailResult::Unproven => {
                let slot = self.lanes.integer;
                direct =
                    slot.zip(slot.and_then(|slot| direct_return_result(func, graph, facts, slot)));
                match direct.as_ref() {
                    Some((slot, _)) => {
                        r2il::refusal_evidence!(
                            "interface-recovery",
                            "a tail transfer owns one path and a direct return owns another; \
                             the direct return's {slot:?} is the result"
                        );
                        TailResult::Exact(SourceCallResult::register(*slot))
                    }
                    None => {
                        r2il::refusal_evidence!(
                            "interface-recovery",
                            "a tail transfer to a target without a complete prototype owns the \
                             result boundary, so the result is unproven; tails {:?}",
                            (facts.call_sites.by_id.values())
                                .filter(|call| call.transfer == crate::CallSiteTransfer::TailCall)
                                .map(|call| {
                                    let boundary = facts.boundaries.calls.get(&call.id);
                                    (
                                        call.id,
                                        call.at,
                                        call.direct_target,
                                        boundary.map(|boundary| boundary.complete),
                                        boundary.and_then(|boundary| boundary.result_kind),
                                    )
                                })
                                .collect::<Vec<_>>()
                        );
                        TailResult::Unproven
                    }
                }
            }
        };
        (tail, direct)
    }

    /// The result the tail transfers decide, beside what the direct returns hand back.
    fn tail_decision(&self) -> Decision {
        let crate::semantic::Body {
            function: func,
            graph,
            ..
        } = self.body;
        let facts = self.facts;
        let (tail, mut direct) = self.tail();
        // Why the direct returns beside void tails leave the result unproven, where they do.
        let mut beside_void_tails = None;
        let result = match tail {
            // A group states no exact tail result (`stated_result`).
            TailResult::Unproven
            | TailResult::Exact(
                SourceCallResult::Unproven { .. } | SourceCallResult::Unstated { .. },
            ) => RecoveredFunctionResult::Unproven,
            // The float register's place is what the direct returns fill, whatever a tail states.
            TailResult::Exact(SourceCallResult::Register {
                storage: slot,
                width,
            }) if (self.slots.float_register())
                .is_some_and(|whole| whole.location() == slot.location()) =>
            {
                let whole = self.slots.float_register().unwrap_or(slot);
                let (_, returned) =
                    direct.insert((whole, direct_returns(func, graph, facts, &[whole])));
                self.float_tail_place(returned, whole, width)
            }
            // The tail callee's value is this function's, at the width the callee states.
            TailResult::Exact(SourceCallResult::Register {
                storage: slot,
                width,
            }) => {
                let narrow = CanonicalStorageId {
                    size: u32::from(width.logical),
                    ..slot
                };
                let (observed, above) = match width.fills(slot) {
                    true => (slot, r2source::SourceAbove::Undefined),
                    false => {
                        let (_, returned) =
                            direct.insert((slot, direct_returns(func, graph, facts, &[slot])));
                        let returns = Returns::over(func, graph, facts, returned);
                        joined_with_direct_returns(&returns, slot, narrow, width)
                    }
                };
                RecoveredFunctionResult::Register(RecoveredResult {
                    slot,
                    observed,
                    float: false,
                    above,
                })
            }
            TailResult::Exact(SourceCallResult::Pair { low, high }) => {
                RecoveredFunctionResult::Pair { low, high }
            }
            // A void tail leaves nothing; a direct return that defines a byte is still a result.
            TailResult::Exact(SourceCallResult::Void) => match self.slots.result() {
                None => RecoveredFunctionResult::Void,
                Some(slot) => {
                    let (_, returned) =
                        direct.insert((slot, direct_returns(func, graph, facts, &[slot])));
                    let returns = Returns::over(func, graph, facts, returned);
                    let (result, cause) =
                        direct_returns_beside_void_tails(returns, self.slots, slot, self.homes);
                    beside_void_tails = cause;
                    result
                }
            },
            TailResult::NoTailBoundary => RecoveredFunctionResult::Void,
        };
        let no_tail_boundary = matches!(tail, TailResult::NoTailBoundary);
        // What the direct returns beside a tail hand back is a result a tail's statement or their own
        // write decides: those values are its roots, as a body's with no tail are (D694).
        let decided = match result {
            RecoveredFunctionResult::Register(decided) => vec![decided.slot()],
            RecoveredFunctionResult::Pair { low, high } => vec![low, high],
            _ => Vec::new(),
        };
        let live_out = match (direct, no_tail_boundary || decided.is_empty()) {
            (_, true) => crate::liveout::ReturnReach::default(),
            (Some((slot, returned)), false) if decided == [slot] => returned,
            (_, false) => direct_returns(func, graph, facts, &decided),
        };
        Decision {
            result,
            live_out,
            carriers: None,
            causes: beside_void_tails.into_iter().collect(),
            applied: None,
            decided_bytes: None,
            holds_input: false,
            unreached: false,
            no_tail_boundary,
            tail_unproven: matches!(tail, TailResult::Unproven),
            integer_unread: false,
        }
    }

    /// The low bytes of the float register `whole` every direct return fills, or the tail's `width`
    /// where they fill none.
    fn float_tail_place(
        &self,
        returned: &crate::liveout::ReturnReach,
        whole: CanonicalStorageId,
        width: r2source::SourceResultWidth,
    ) -> RecoveredFunctionResult {
        let crate::semantic::Body {
            function: func,
            graph,
            ..
        } = self.body;
        let returns = Returns::over(func, graph, self.facts, returned);
        let bytes = filled_place(&returns, whole).unwrap_or_else(|| u32::from(width.logical));
        let place = CanonicalStorageId {
            size: bytes,
            ..whole
        };
        r2il::refusal_evidence!(
            "float-tail-place",
            "{:#x}: {bytes} bytes; the integer register is written too: {}",
            func.entry,
            (self.slots.result()).is_some_and(|integer| result_register_written(
                func,
                graph,
                integer,
                Some(self.facts),
                (true, true)
            )
            .is_some())
        );
        RecoveredFunctionResult::Register(RecoveredResult {
            slot: place,
            observed: place,
            float: false,
            above: r2source::SourceAbove::Undefined,
        })
    }

    /// The lane the returns, the callees and the closed world choose for the result, in order.
    fn choose_lane(&self, decision: &mut Decision) {
        // An exact tail-call interface owns this boundary: the value present before the branch
        // would mistake a call argument for the value the callee returns into the same register.
        if decision.no_tail_boundary
            && let Some(candidate) = self.slots.result()
        {
            self.candidate(decision, candidate);
        }
        self.body_proven(decision);
        self.float_entry(decision);
        self.forwarder_carriers(decision);
        self.tail_carriers(decision);
        self.closed_world(decision);
    }

    /// The convention's integer result as the returns leave it, and the float and second lanes
    /// beside it, where no tail transfer owns the boundary.
    fn candidate(&self, decision: &mut Decision, candidate: CanonicalStorageId) {
        let crate::semantic::Body {
            function: func,
            graph,
            ..
        } = self.body;
        let mut live_out = crate::liveout::ReturnReach::over(func, graph, &[candidate]);
        let (recovered, returned) =
            returned_result(func, graph, self.facts, &live_out, (self.slots, self.homes));
        decision.result = recovered;
        decision.unreached = !live_out.has_returns();
        let handed_back = returned == Returned::HandedBack;
        decision.holds_input = returned == Returned::Input;
        if decision.result == RecoveredFunctionResult::Unproven {
            let causes = [
                (!live_out.has_returns()).then_some(SourceResultCause::NoReturn),
                (live_out.clobbered_blocks().next().is_some())
                    .then_some(SourceResultCause::Clobbered),
                handed_back.then_some(SourceResultCause::HandedBack),
            ];
            decision.causes.extend(causes.into_iter().flatten());
        }
        if handed_back {
            decision.carriers = Some(r2source::SourceResultCarriers {
                integer: candidate,
                float: None,
                second: None,
                integer_undefined: false,
                float_second: None,
                float_unwritten: false,
            });
        }
        self.both_written(decision, candidate, &mut live_out);
        self.float_beside(decision, candidate, handed_back, &mut live_out);
        self.second_written(decision, &mut live_out);
        let result = decision.result;
        if !live_out.is_empty()
            && (live_out.unresolved_blocks().next().is_none()
                || result.register().is_some()
                || matches!(result, RecoveredFunctionResult::Pair { .. }))
        {
            decision.live_out = live_out;
        }
    }

    /// A body that writes both result registers on its way out hands back one of them: the
    /// callers' reads say which, where they agree (doc/adr-resolved-bodies.md, "Caller reads").
    fn both_written(
        &self,
        decision: &mut Decision,
        candidate: CanonicalStorageId,
        live_out: &mut crate::liveout::ReturnReach,
    ) {
        let crate::semantic::Body {
            function: func,
            graph,
            ..
        } = self.body;
        let closed = self.stated.closed;
        if decision.result.register().is_none() {
            return;
        }
        let Some((float, float_live_out)) =
            float_result_written(func, graph, self.facts, self.slots)
        else {
            return;
        };
        let float_read = (closed.and_then(float_bytes)).map(|bytes| float_lane(float, bytes));
        match closed {
            Some(r2source::SourceClosedResult::Read(r2source::SourceReadLanes::Integer)) => {
                decision.applied = closed;
            }
            // The carrier is the lane the reads take, as a declared float's is (`low_lane`):
            // AArch64's float slot is all of q0, and a double is d0.
            _ if float_read.is_some() => {
                let observed = float_read.expect("checked");
                decision.result = RecoveredFunctionResult::Register(RecoveredResult {
                    slot: observed,
                    observed,
                    float: true,
                    above: r2source::SourceAbove::Undefined,
                });
                *live_out = float_live_out;
                decision.decided_bytes = Some(observed.size);
                decision.applied = closed;
            }
            _ => {
                decision.carriers = Some(r2source::SourceResultCarriers {
                    integer: candidate,
                    float: Some(float),
                    second: None,
                    integer_undefined: false,
                    float_second: None,
                    float_unwritten: false,
                });
                decision.result = RecoveredFunctionResult::Unproven;
                decision.causes.insert(SourceResultCause::Ambiguous);
            }
        }
    }

    /// An integer register holding nothing the body computed leaves the float one, which the body
    /// or a callee's stated result fills, as the result where every reading call reads it there.
    fn float_beside(
        &self,
        decision: &mut Decision,
        candidate: CanonicalStorageId,
        handed_back: bool,
        live_out: &mut crate::liveout::ReturnReach,
    ) {
        let crate::semantic::Body {
            function: func,
            graph,
            ..
        } = self.body;
        let (facts, closed) = (Some(self.facts), self.stated.closed);
        let integer_unheld = handed_back || decision.result == RecoveredFunctionResult::Void;
        let Some((float, float_live_out)) = (self.slots.results().float)
            .filter(|_| integer_unheld)
            .and_then(|float| result_register_written(func, graph, float, facts, (true, true)))
        else {
            return;
        };
        let carriers = |integer_undefined| r2source::SourceResultCarriers {
            integer: candidate,
            float: Some(float),
            second: None,
            integer_undefined,
            float_second: None,
            float_unwritten: false,
        };
        match (closed.and_then(float_bytes)).map(|bytes| float_lane(float, bytes)) {
            Some(observed) => {
                decision.result = RecoveredFunctionResult::Register(RecoveredResult {
                    slot: observed,
                    observed,
                    float: true,
                    above: r2source::SourceAbove::Undefined,
                });
                decision.carriers = None;
                *live_out = float_live_out;
                decision.decided_bytes = Some(observed.size);
                decision.applied = closed;
            }
            // A written float lane is a carrier no read decided: never void (D200). One an unstated
            // call fills is that call's (`result_calls`).
            None if decision.result == RecoveredFunctionResult::Void => {
                decision.result = RecoveredFunctionResult::Unproven;
                if result_register_written(func, graph, float, facts, (true, false)).is_some() {
                    decision.causes.insert(SourceResultCause::Written);
                }
                decision.carriers = Some(carriers(true));
            }
            // An argument handed back beside a written float: the callers' reads choose (D358).
            None if handed_back => decision.carriers = Some(carriers(false)),
            None => {}
        }
    }

    /// An integer result whose second register the body also writes on every return is one value
    /// in both where every reading call reads the second (doc/adr-language-profile.md, item 1).
    fn second_written(&self, decision: &mut Decision, live_out: &mut crate::liveout::ReturnReach) {
        let crate::semantic::Body {
            function: func,
            graph,
            ..
        } = self.body;
        let closed = self.stated.closed;
        let RecoveredFunctionResult::Register(low) = decision.result else {
            return;
        };
        let second = (self.slots.results().second, self.homes);
        let Some(high) = (!low.float())
            .then(|| written_on_every_return(func, graph, self.facts, second))
            .flatten()
        else {
            return;
        };
        let both = || crate::liveout::ReturnReach::over(func, graph, &[low.slot(), high]);
        let pair_read = closed
            == Some(r2source::SourceClosedResult::Read(
                r2source::SourceReadLanes::Pair,
            ));
        let integer_read = matches!(
            closed,
            Some(r2source::SourceClosedResult::Read(
                r2source::SourceReadLanes::Integer
            ))
        );
        // One closed-world call reading the second register is evidence the value spans both.
        if pair_read {
            decision.result = RecoveredFunctionResult::Pair {
                low: low.slot(),
                high,
            };
            *live_out = both();
            decision.applied = closed;
        } else if !integer_read {
            // The second register is a carrier a reading call may take; what feeds it is observed.
            decision.carriers = Some(r2source::SourceResultCarriers {
                integer: low.slot(),
                float: None,
                second: Some(high),
                integer_undefined: false,
                float_second: None,
                float_unwritten: false,
            });
            *live_out = both();
        }
    }

    /// A result the convention does not name, as a PIC thunk returns the address a call pushed;
    /// one carrier alone may qualify, and an unproven convention carrier may be the one read.
    fn body_proven(&self, decision: &mut Decision) {
        let crate::semantic::Body {
            function: func,
            graph,
            machine_context,
            ..
        } = self.body;
        if decision.no_tail_boundary && decision.result == RecoveredFunctionResult::Void {
            let facts = self.facts;
            let mut proven = body_proven_result(func, graph, facts, machine_context, self.slots);
            if let Some((candidate, candidate_live_out)) = proven.take() {
                decision.result =
                    recovered_result(func, graph, facts, &candidate_live_out, candidate);
                decision.live_out = candidate_live_out;
            }
        }
    }

    /// An entry byte of the float lane, an input, may be the result where the integer one holds none.
    fn float_entry(&self, decision: &mut Decision) {
        let crate::semantic::Body {
            function: func,
            graph,
            ..
        } = self.body;
        let Some(float) = (self.slots.results().float).filter(|_| {
            !decision.tail_unproven && decision.result == RecoveredFunctionResult::Void
        }) else {
            return;
        };
        let tails = owned_tail_blocks(func, graph, self.facts, &[float]);
        let float_live_out = crate::liveout::ReturnReach::beside(func, graph, &[float], &tails);
        // A path that never writes the lane reaches the entry unresolved, or through a merge's arm.
        if float_live_out.has_returns()
            && (float_live_out.unresolved_blocks().next().is_some()
                || returns_the_callers_value(graph, &float_live_out, (float, self.homes)))
        {
            decision.result = RecoveredFunctionResult::Unproven;
            decision.causes.insert(SourceResultCause::HandedBack);
            // The witness: no direct return's float byte is the body's or a call's result (D458).
            let facts = Some(self.facts);
            let unwritten = !written_at_returns(graph, facts, &float_live_out, (true, true));
            decision.carriers =
                (self.slots.result()).map(|integer| r2source::SourceResultCarriers {
                    integer,
                    float: Some(float),
                    second: None,
                    integer_undefined: true,
                    float_second: None,
                    float_unwritten: unwritten,
                });
        }
    }

    /// A forwarder's carriers are the lanes its calls leave at its returns, so the open read the
    /// decision reads names them though no callee is resolved there (D317).
    fn forwarder_carriers(&self, decision: &mut Decision) {
        let crate::semantic::Body {
            function: func,
            graph,
            ..
        } = self.body;
        let (facts, slots) = (self.facts, self.slots);
        let open = decision.no_tail_boundary
            && decision.result == RecoveredFunctionResult::Unproven
            && decision.carriers.is_none();
        let Some(integer) = slots.result().filter(|_| open) else {
            return;
        };
        let float = (slots.results().float).filter(|lane| {
            result_register_written(func, graph, *lane, Some(facts), (true, true)).is_some()
        });
        let second =
            (slots.results().second).filter(|lane| left_by_calls(func, graph, facts, *lane).1);
        // A forwarder whose callees keep the other lanes (the one call model) leaves only this one.
        if float.is_some() || second.is_some() || left_by_calls(func, graph, facts, integer).0 {
            decision.carriers = Some(r2source::SourceResultCarriers {
                integer,
                float,
                second,
                integer_undefined: false,
                float_second: None,
                float_unwritten: false,
            });
        }
    }

    /// A tail keeps the caller's return address, so a forwarder's lanes at return are its tail
    /// callees' lanes at theirs: none holds a value where each callee's carriers hold none (D525).
    fn tail_carriers(&self, decision: &mut Decision) {
        let crate::semantic::Body {
            function: func,
            graph,
            machine_context,
            ..
        } = self.body;
        let (facts, slots) = (self.facts, self.slots);
        if decision.tail_unproven
            && decision.carriers.is_none()
            && let (Some(context), Some(float)) = (machine_context, slots.results().float)
            && let Some(carrier) = tails_hold_no_value(func, facts, self.lanes, context)
        {
            decision.carriers = Some(forwarded_carriers(
                func,
                graph,
                facts,
                (slots, self.homes),
                (carrier, float),
            ));
        }
        // The lane after the float one, written at a return, makes a float result one group with it.
        if let Some(carriers) = &mut decision.carriers
            && let (Some(_), Some(context)) = (carriers.float, machine_context)
        {
            let results = convention_results(context.convention());
            let lanes = crate::site_boundary::ResultLanes::of(slots, &results);
            let model = context.convention().map(|model| &model.results[..]);
            carriers.float_second = model
                .and_then(|model| lanes.after_float(model))
                .filter(|(lane, _)| {
                    lane_supply(func, graph, facts, (context, *lane), false).is_some()
                })
                .and_then(|(_, id)| u8::try_from(id).ok());
        }
    }

    /// Void only where every lane of the return set holds nothing (S36), then the closed world's
    /// held decision, a stated input applied as stated (doc/adr-result-side.md).
    fn closed_world(&self, decision: &mut Decision) {
        let crate::semantic::Body {
            function: func,
            graph,
            machine_context,
            ..
        } = self.body;
        let closed = self.stated.closed;
        // Asked only of a `Void` the body or the closed world would decide, whose cause then keeps
        // it `Unproven`.
        let deciding_void = decision.result == RecoveredFunctionResult::Void
            || (decision.result == RecoveredFunctionResult::Unproven
                && closed == Some(r2source::SourceClosedResult::Void));
        let unheld = deciding_void
            .then(|| unheld_lane_written(func, graph, self.facts, machine_context?))
            .flatten();
        if let Some(cause) = unheld {
            decision.result = RecoveredFunctionResult::Unproven;
            decision.causes.insert(cause);
        }
        match closed {
            Some(r2source::SourceClosedResult::Read(_)) => decision.applied = closed,
            // A decided `void` yields to a lane the walk finds written: no `Void` unless every lane holds none.
            Some(r2source::SourceClosedResult::Void) if unheld.is_some() => {
                r2il::refusal_evidence!(
                    "interface-recovery",
                    "a closed-world void yields to {unheld:?}"
                );
            }
            // A cited `void` slot is the C type every way in calls it through: a written lane is no result (S30).
            Some(
                r2source::SourceClosedResult::Void | r2source::SourceClosedResult::DeclaredVoid(_),
            ) => {
                decision.result = RecoveredFunctionResult::Void;
                decision.live_out = crate::liveout::ReturnReach::default();
                decision.carriers = None;
                decision.causes.clear();
                decision.applied = closed;
            }
            Some(
                cause @ (r2source::SourceClosedResult::Unread
                | r2source::SourceClosedResult::ForwardCycle),
            ) => {
                if decision.result == RecoveredFunctionResult::Unproven {
                    decision.causes.insert(match cause {
                        r2source::SourceClosedResult::Unread => SourceResultCause::Unread,
                        _ => SourceResultCause::ForwardCycle,
                    });
                }
                decision.applied = closed;
            }
            None => {}
        }
        decision.integer_unread = self.stated.integer_unread
            && matches!(
                decision.result,
                RecoveredFunctionResult::Register(RecoveredResult { float: false, .. })
            );
    }

    /// A copy back is no read only into a register the body restores, which callers keep: one the
    /// result names is the call's output to them (`CalleeBoundaries` drops it), so it is read.
    fn kept(&self, named: &[CanonicalStorageId], storage: CanonicalStorageId) -> bool {
        self.body
            .machine_context
            .is_some_and(|context| context.restores(storage))
            && !(named.iter())
                .any(|named| crate::semantic::register_storages_overlap(*named, storage))
    }

    /// The program observations the decided result's roots and every result lane's make, the save
    /// area they leave a variadic prologue, and the body's own; `None` where none is proven.
    fn observe(&self, decision: &Decision) -> Option<Observed> {
        let crate::semantic::Body {
            function: func,
            graph,
            machine_context,
            ..
        } = self.body;
        let facts = self.facts;
        // Every result lane at the direct returns, whatever the decision, by A1's own rule: the
        // operations that wrote what a return hands back are read (D734, adr-cold-closure.md).
        let at_returns = (self.slots.results.iter()).flat_map(|lane| {
            let at = direct_returned_values(func, graph, facts, lane.storage);
            let all = |value| (value, crate::bytes::ByteMask::All);
            at.iter().map(all).collect::<Vec<_>>()
        });
        let named = match decision.result {
            RecoveredFunctionResult::Register(result) => vec![result.slot()],
            RecoveredFunctionResult::Pair { low, high } => vec![low, high],
            RecoveredFunctionResult::Void | RecoveredFunctionResult::Unproven => Vec::new(),
        };
        let kept = |storage| self.kept(&named, storage);
        let returned = crate::arity::handed_back_roots(graph, at_returns, self.homes, &kept);
        // What the decided result reads, by the same rule: the width a slot of `returned` is read at,
        // never whether it is one (D734). `None` where it roots what `returned` does.
        let decided = (decision.result != RecoveredFunctionResult::Unproven)
            .then(|| {
                let demand = (decision.decided_bytes)
                    .map_or(crate::bytes::ByteMask::All, crate::bytes::ByteMask::whole);
                let roots = decision.live_out.iter().map(|value| (value, demand));
                crate::arity::handed_back_roots(graph, roots, self.homes, &kept)
            })
            .filter(|decided| *decided != returned);
        r2il::refusal_evidence!(
            "interface-recovery",
            "observation roots: live_out={} returned={} unresolved_blocks={} positive obligations={}",
            decision.live_out.len(),
            returned.len(),
            decision.live_out.unresolved_blocks().count(),
            facts
                .obligations
                .obligations()
                .values()
                .filter(|obligation| obligation.id.kind.is_positive_observation_root())
                .count()
        );
        let Some(observations) = crate::deadphi::ProvenProgramObservations::find_beside(
            graph,
            &returned,
            facts,
            machine_context,
            &|_| false,
        ) else {
            r2il::refusal_evidence!(
                "interface-recovery",
                "no proven program observations: result_slot={:?} live_out={} unresolved_blocks={}",
                self.slots.result(),
                decision.live_out.len(),
                decision.live_out.unresolved_blocks().count()
            );
            return None;
        };
        Some(self.entry_reads(named, observations, &returned, decided))
    }

    /// A variadic prologue's saves to the register save area are its tail, not parameter reads; a
    /// home the body walks itself is a tail only where its count is proven.
    fn save_area(
        &self,
        observations: &crate::deadphi::ProvenProgramObservations,
    ) -> (
        Option<crate::save_area::SaveArea>,
        Option<r2source::SourceTailCount>,
    ) {
        let crate::semantic::Body {
            function: func,
            graph,
            prep,
            machine_context,
        } = self.body;
        let slots = self.slots;
        let mut cursor_count = None;
        let save_area = prep
            .and_then(|prep| crate::save_area::register_save_area(graph, prep, slots, observations))
            .or_else(|| {
                let (prep, machine) = prep.zip(machine_context)?;
                let homes = (graph, prep);
                crate::save_area::home_va_list(homes, self.facts, slots, machine, observations)
            })
            .or_else(|| {
                let (prep, machine) = prep.zip(machine_context)?;
                let area = crate::save_area::home_cursor((graph, prep), machine, observations)?;
                let tail = (&area, observations);
                cursor_count = Some(crate::tail_count::tail_count(
                    func, graph, prep, slots, tail,
                )?);
                Some(area)
            });
        (save_area, cursor_count)
    }

    /// The lane a call's callee holds of the carrier handed it at an index, where nothing beside
    /// the walked bodies' calls reads the carrier's entry above that lane (`crate::bytes`, D801).
    fn held<'b>(
        &'b self,
        observations: &'b crate::deadphi::ProvenProgramObservations,
    ) -> impl Fn(
        crate::CallSiteId,
        u32,
        CanonicalStorageId,
        Option<crate::ValueId>,
    ) -> Option<CanonicalStorageId>
    + 'b {
        move |call, index, storage, carrier| {
            let identity = self.facts.call_sites.by_id.get(&call)?.raw_identity?;
            let interface = self.body.machine_context?.call_site_interface(identity)?;
            let lane = crate::semantic::callee_held_lane(interface, index, storage)?;
            let views = self.body.prep.map(|prep| &prep.views);
            let whole = crate::bytes::ByteMask::whole;
            let above = whole(storage.size).without(whole(lane.size));
            let admitted = |carrier| {
                let root = views.map_or(carrier, |views| views.view(carrier).root);
                observations.proven_unread_bytes(root, above)
            };
            Option::<crate::ValueId>::is_none_or(carrier, admitted).then_some(lane)
        }
    }

    /// The entry reads the observations make, the save area a read past it contradicts, and the
    /// reads the decided result's own observation makes: a slot's width, never a slot.
    fn entry_reads(
        &self,
        named: Vec<CanonicalStorageId>,
        observations: crate::deadphi::ProvenProgramObservations,
        returned: &[(crate::ValueId, crate::bytes::ByteMask)],
        decided: Option<Vec<(crate::ValueId, crate::bytes::ByteMask)>>,
    ) -> Observed {
        let crate::semantic::Body {
            graph,
            prep,
            machine_context,
            ..
        } = self.body;
        let (facts, slots) = (self.facts, self.slots);
        let (mut save_area, cursor_count) = self.save_area(&observations);
        let beside = self.beside_bodies(returned);
        let handed = passed_through_entry_storages(&facts.boundaries, graph, self.held(&beside));
        let observed_reads = |saved: Option<&crate::dense::IdSet<crate::ValueId>>| {
            observed_entry_read_storages(graph, &observations, saved)
        };
        let mut observed = observed_reads(save_area.as_ref().map(|area| &area.saved));
        let read_at = |reads: &[EntryRead], slot: CanonicalStorageId| {
            (reads.iter()).any(|read| observed_in_slot(*read, slot, machine_context).is_some())
        };
        let handed_storages = handed
            .iter()
            .map(|(storage, _)| EntryRead::whole(*storage))
            .collect::<Vec<_>>();
        // A tail slot read past its save contradicts the area.
        if let Some(area) = &save_area
            && slots.arguments(r2source::convention::SlotClass::Integer)[area.named..]
                .iter()
                .any(|slot| read_at(&observed, *slot) || read_at(&handed_storages, *slot))
        {
            r2il::refusal_evidence!(
                "interface-recovery",
                "a register past the {} named slots is read beside its save, so no save area is proven",
                area.named
            );
            save_area = None;
            observed = observed_reads(None);
        }
        let saved = save_area.as_ref().map(|area| &area.saved);
        let decided_observed = decided.map(|decided| {
            let found = crate::deadphi::ProvenProgramObservations::find_beside(
                graph,
                &decided,
                facts,
                machine_context,
                &|_| false,
            );
            let found = found.expect("the inventory that observed the body is complete");
            observed_entry_read_storages(graph, &found, saved)
        });
        let own = self.own(beside, &handed, saved);
        // A body with no prep facts places no frame address (tests only).
        let escapes_incoming = prep.is_some_and(|prep| {
            let model = machine_context.and_then(crate::SourceMachineContext::convention);
            argument_place_escapes((graph, prep), facts, model)
        });
        Observed {
            named,
            observations,
            save_area,
            cursor_count,
            observed,
            handed_storages,
            decided_observed,
            escapes_incoming,
            own,
        }
    }

    /// Whether `target` is a walked body, whose statement `settle` reads.
    fn walked(&self, target: u64) -> bool {
        (self.body.machine_context).is_some_and(|context| context.walks(target))
    }

    /// Whether `call` reaches a walked body.
    fn walked_at(&self, call: crate::CallSiteId) -> bool {
        (self.facts.call_sites.by_id.get(&call))
            .is_some_and(|site| site.direct_target.is_some_and(|target| self.walked(target)))
    }

    /// The observations the body makes beside the walked bodies' calls: theirs are read as their
    /// statements settle, so neither their arguments nor their unlisted reads observe here.
    fn beside_bodies(
        &self,
        returned: &[(crate::ValueId, crate::bytes::ByteMask)],
    ) -> crate::deadphi::ProvenProgramObservations {
        let facts = self.facts;
        let body_call = |at: crate::InstId| {
            (facts.call_sites.by_inst.get(at)).is_some_and(|call| self.walked_at(*call))
        };
        crate::deadphi::ProvenProgramObservations::find_beside(
            self.body.graph,
            returned,
            facts,
            self.body.machine_context,
            &body_call,
        )
        .expect("the inventory that observed the body is complete")
    }

    /// The body's own observations, reads, handed carriers and ignored reads beside the walked
    /// bodies' calls; a call's read its certified boundary does not pass is no read (`liveness`).
    fn own(
        &self,
        observations: crate::deadphi::ProvenProgramObservations,
        handed: &[(CanonicalStorageId, crate::CallSiteId)],
        saved: Option<&crate::dense::IdSet<crate::ValueId>>,
    ) -> Own {
        let crate::semantic::Body {
            graph,
            machine_context,
            ..
        } = self.body;
        let facts = self.facts;
        let observed = observed_entry_read_storages(graph, &observations, saved);
        let handed = (handed.iter().copied())
            .filter(|(_, call)| !self.walked_at(*call))
            .collect::<Vec<_>>();
        let handed_storages = (handed.iter())
            .map(|(storage, _)| EntryRead::whole(*storage))
            .collect::<Vec<_>>();
        let mut ignored = crate::function::unpassed_call_reads(graph, machine_context);
        let body_calls = (facts.call_sites.by_id.values()).filter(|site| self.walked_at(site.id));
        for call in body_calls.map(|site| site.at) {
            for read in graph.call_boundary_reads(call) {
                let sites = (graph.inputs(read).iter()).flat_map(|value| graph.use_sites(*value));
                ignored.extend(sites.filter(|site| site.inst == read).copied());
            }
        }
        Own {
            observations,
            observed,
            handed,
            handed_storages,
            ignored,
        }
    }

    /// The call of unproven arity a `CallUse` at `inst` reads for, by the one link; a call with no
    /// boundary (a `/GS` check) is no other call's.
    fn handed_to(&self, inst: crate::InstId) -> Option<SourceUnprovenCall> {
        let at = self.body.graph.call_reading(inst)?;
        let call = self.facts.call_sites.by_inst.get(at)?;
        if self.walked_at(*call) {
            return None;
        }
        let call = self.facts.boundaries.calls.get(call)?;
        let context = self.body.machine_context;
        (call.may_read_unlisted()).then(|| unproven_call(self.facts, context, call.call_site))
    }

    /// Each register slot's use on the body's own (doc/adr-call-boundary.md, rule 3).
    fn use_of(&self, seen: &Observed, slot: CanonicalStorageId) -> SlotUse {
        let crate::semantic::Body {
            graph,
            machine_context,
            ..
        } = self.body;
        let (slots, own) = (self.slots, &seen.own);
        let integers = slots.arguments(r2source::convention::SlotClass::Integer);
        // The prologue saves every vector register under the count it is handed, and the area
        // records no float save apart from a named float's read: no float is named here.
        if seen.save_area.is_some()
            && slots
                .arguments(r2source::convention::SlotClass::Float)
                .contains(&slot)
        {
            return SlotUse::SaveArea;
        }
        let widest = |reads: &[EntryRead]| {
            (reads.iter())
                .filter_map(|read| observed_in_slot(*read, slot, machine_context))
                .max_by_key(|read| read.size)
        };
        let entries = graph.entry_values_over(slot);
        let saved = (seen.save_area.as_ref()).is_some_and(|area| {
            integers
                .get(area.named..)
                .is_some_and(|tail| tail.contains(&slot))
        });
        let home = (machine_context.and_then(crate::SourceMachineContext::convention))
            .zip(shared_position(slots, slot))
            .and_then(|(model, position)| model.home(position));
        let handed_to = |inst| self.handed_to(inst);
        if let Some(home) = home.filter(|_| !saved)
            && homed_in_its_home(
                graph,
                self.facts,
                &own.observations,
                home,
                (&entries, &handed_to),
            )
        {
            return SlotUse::Homed {
                loaded: false,
                escapes: seen.escapes_incoming,
            };
        }
        if let Some(read) = widest(&own.observed) {
            return SlotUse::Read {
                bytes: crate::site_boundary::ByteMask::low(read.size),
            };
        }
        if let Some(read) = widest(&own.handed_storages) {
            let mut to = (own.handed.iter())
                .filter(|(storage, _)| {
                    observed_in_slot(EntryRead::whole(*storage), slot, machine_context).is_some()
                })
                .map(|(_, call)| *call)
                .collect::<Vec<_>>();
            to.sort_unstable();
            to.dedup();
            return SlotUse::HandedOn {
                bytes: crate::site_boundary::ByteMask::low(read.size),
                to: to.into_boxed_slice(),
            };
        }
        if saved {
            return SlotUse::SaveArea;
        }
        let observations = &own.observations;
        let unread = |value| unread_in(graph, machine_context, observations, slot, value);
        match unobserved_use(
            (graph, self.facts),
            &own.ignored,
            &handed_to,
            &entries,
            &unread,
        ) {
            SlotUse::Homed { loaded, .. } => SlotUse::Homed {
                loaded,
                escapes: seen.escapes_incoming,
            },
            used => used,
        }
    }

    /// The register sections in convention order: each slot's class and register, and its use.
    fn sections(&self, seen: &Observed) -> Sections {
        let slots = self.slots;
        let (mut registers, mut uses, mut spans) = (Vec::new(), Vec::new(), Vec::new());
        if slots.shares_positions() {
            for (position, integer) in slots.arguments(SlotClass::Integer).iter().enumerate() {
                let (register, used) = self.shared_position(seen, position, *integer);
                registers.push(register);
                uses.push(used);
            }
            spans.push((Section::Shared, 0..registers.len()));
        } else {
            for (section, class) in [
                (Section::Integer, SlotClass::Integer),
                (Section::Float, SlotClass::Float),
            ] {
                let start = registers.len();
                let section_slots = slots.arguments(class);
                registers.extend(section_slots.iter().map(|slot| (class, *slot)));
                uses.extend(section_slots.iter().map(|slot| self.use_of(seen, *slot)));
                spans.push((section, start..registers.len()));
            }
        }
        let kept = |storage| self.kept(&seen.named, storage);
        Sections {
            registers,
            uses,
            spans,
            raw: crate::arity::WITNESS.then(|| self.raw_reads(&kept)),
        }
    }

    /// The register at a shared `position` and its use: Microsoft x64's position is a float where
    /// only its float register is read.
    fn shared_position(
        &self,
        seen: &Observed,
        position: usize,
        integer: CanonicalStorageId,
    ) -> ((SlotClass, CanonicalStorageId), SlotUse) {
        let integer_use = self.use_of(seen, integer);
        let float = (self.slots.arguments(SlotClass::Float).get(position))
            .map(|float| (*float, self.use_of(seen, *float)));
        match float {
            Some((float, float_use)) if float_use.proves() && !integer_use.proves() => {
                ((SlotClass::Float, float), float_use)
            }
            _ => ((SlotClass::Integer, integer), integer_use),
        }
    }

    /// The bytes a `CallUse` at `read` reads, A1's raw witness (D730): a call no walked body's
    /// statement or unlisted read decides reads its listed arguments' bytes.
    fn read_by_call(&self, read: crate::InstId) -> Option<crate::bytes::ByteMask> {
        let (graph, facts) = (self.body.graph, self.facts);
        let Some(crate::SSAOp::CallUse { storage, .. }) = graph.op(read) else {
            return None;
        };
        let call = graph.call_reading(read);
        let call = call.and_then(|at| facts.call_sites.by_inst.get(at));
        let boundary = (call.filter(|call| !self.walked_at(**call)))
            .and_then(|call| facts.boundaries.calls.get(call))
            .filter(|boundary| !boundary.may_read_unlisted());
        let arguments = boundary.into_iter().flat_map(|boundary| {
            (boundary.arguments.iter()).filter(|argument| !boundary.ignores(argument))
        });
        let listed = arguments.filter_map(|argument| match argument.slot {
            crate::semantic::CallBoundarySlot::Register {
                storage: listed, ..
            } => listed.overlaps(*storage).then_some(listed),
            crate::semantic::CallBoundarySlot::Stack(_) => None,
        });
        listed
            .map(|listed| crate::arity::listed_bytes(*storage, listed, self.homes))
            .reduce(crate::bytes::ByteMask::union)
    }

    /// The bytes the body's own operations read (D730, `WITNESS` builds only).
    fn raw_reads(&self, kept: &dyn Fn(CanonicalStorageId) -> bool) -> crate::arity::RawReads {
        let crate::semantic::Body {
            function: func,
            graph,
            ..
        } = self.body;
        let results = self.slots.results.iter().map(|lane| lane.storage);
        crate::arity::RawReads::of(
            (func, graph, self.homes),
            (self.facts, kept),
            results,
            |read| self.read_by_call(read),
        )
    }

    /// The argument area as the body reads it, or `None` where the exits do not agree on where it
    /// is; it starts where the convention's stack section does, past Microsoft x64's home.
    fn argument_area(
        &self,
        sections: &Sections,
        own: &crate::deadphi::ProvenProgramObservations,
        return_mechanism: Option<RecoveredReturnMechanism>,
    ) -> Option<(crate::arity::AreaSkeleton, Vec<crate::ValueId>)> {
        let slots = self.slots;
        // A convention with no argument registers takes its step from the stack entry the
        // specification declares instead.
        let slot_bytes = slots
            .arguments(r2source::convention::SlotClass::Integer)
            .first()
            .map_or_else(
                || {
                    slots
                        .stack_arguments()
                        .map_or(0, |placement| placement.stride_bytes())
                },
                |slot| slot.size,
            );
        let first = (slots.stack_arguments()).map_or(0, |placement| placement.first_offset());
        let held = (sections.raw.as_ref(), self.facts, self.body.prep);
        match return_mechanism {
            Some(RecoveredReturnMechanism::Link) => {
                Some(area_skeleton_of(held, own, first, slot_bytes))
            }
            Some(RecoveredReturnMechanism::Stacked { slot_bytes: spent }) => Some(
                area_skeleton_of(held, own, i64::from(spent) + first, slot_bytes),
            ),
            None => {
                r2il::refusal_evidence!(
                    "interface-recovery",
                    "the exits do not agree on a return mechanism, so the argument area is not read"
                );
                None
            }
        }
    }

    /// The body's arity skeleton beside what it states: the one arity rule (doc/adr-cold-closure.md
    /// §1) settles it; a by-type body settles from its uses and pins alone, so no column is built (D744).
    fn skeleton(
        &self,
        seen: &Observed,
        sections: &Sections,
        area: Option<&(crate::arity::AreaSkeleton, Vec<crate::ValueId>)>,
        return_mechanism: Option<RecoveredReturnMechanism>,
    ) -> crate::arity::AritySkeleton {
        let crate::semantic::Body {
            function: func,
            graph,
            machine_context,
            ..
        } = self.body;
        let registers = &sections.registers;
        // A proven variadic tail is that escape: its cursor walks the homes and the area.
        let escapes = seen.save_area.is_none() && seen.escapes_incoming;
        // A supervisor call reads registers no operation names, so what it is handed is no read here.
        let enters_supervisor = (graph.insts.iter()).any(|inst| {
            matches!(&inst.payload, crate::graph::InstPayload::Op(op) if func.enters_supervisor(op))
        });
        // A body with no return of its own spends what the call pushes before its callee reads the
        // argument area.
        let pushed = machine_context
            .filter(|context| context.call_moves_stack_pointer())
            .and_then(crate::SourceMachineContext::stack_pointer_carrier)
            .map_or(0, |carrier| i64::from(carrier.size));
        let spent = match return_mechanism {
            Some(RecoveredReturnMechanism::Stacked { slot_bytes }) => i64::from(slot_bytes),
            Some(RecoveredReturnMechanism::Link) => 0,
            None => pushed,
        };
        let stated = crate::arity::AritySkeleton {
            entry: func.entry,
            sections: sections.spans.clone().into_boxed_slice(),
            uses: sections.uses.as_slice().into(),
            widths: registers.iter().map(|(_, slot)| slot.size).collect(),
            registers: registers.clone().into_boxed_slice(),
            aliases: aliases_of(self.slots, registers.len()),
            observed: self.observed_widths(seen, registers),
            kept: crate::dense::IdSet::new(registers.len()),
            opaque: crate::dense::IdSet::new(registers.len()),
            raw: (sections.raw.as_ref())
                .map(|raw| crate::arity::raw_entry_reads((graph, raw), registers, machine_context)),
            columns: Box::default(),
            // The variadic tail starts at the first unnamed slot, so each slot below it is a parameter.
            save_area: seen.save_area.as_ref().map(|area| area.named),
            pins: [
                self.stated
                    .unseen
                    .then_some(SourceFloorCause::UnresolvedTransfer),
                enters_supervisor.then_some(SourceFloorCause::SupervisorEntry),
                escapes.then_some(SourceFloorCause::ArgumentAreaEscapes),
            ]
            .into_iter()
            .flatten()
            .collect(),
            area: area.map(|(area, _)| area.clone()),
            by_type: self.slots.assigned_by_type.is_some(),
        };
        if stated.by_type {
            return stated;
        }
        let fed = area.map_or(&[][..], |(_, fed)| fed);
        let around = Around::new(
            self.body,
            self.facts,
            registers,
            &sections.uses,
            (spent, fed),
        );
        arity_skeleton(around, stated)
    }

    /// Each slot's widest read the body observes or hands on: what types a parameter, at the width
    /// the decided result reads it where that reads it at all (D734).
    fn observed_widths(
        &self,
        seen: &Observed,
        registers: &[(SlotClass, CanonicalStorageId)],
    ) -> Box<[Option<CanonicalStorageId>]> {
        let machine_context = self.body.machine_context;
        (registers.iter().enumerate())
            .map(|(at, (class, slot))| {
                // A float read wider than its slot is one parameter over the run it covers (OR30).
                let run = |size: u32| {
                    let count = usize::try_from(size / slot.size.max(1)).ok()?;
                    let run = registers.get(at..at.checked_add(count)?)?;
                    let floats = run.iter().all(|(class, _)| *class == SlotClass::Float);
                    let slots = run.iter().map(|(_, slot)| *slot).collect::<Vec<_>>();
                    crate::place::run_storage(&slots).filter(|run| floats && run.size == size)
                };
                let observed = |read: &EntryRead| {
                    let span = (*class == SlotClass::Float)
                        .then(|| spans_from(*read, *slot, machine_context).and_then(run))
                        .flatten();
                    span.or_else(|| observed_in_slot(*read, *slot, machine_context))
                };
                let widest = |reads: &[EntryRead]| {
                    (reads.iter().chain(&seen.handed_storages))
                        .filter_map(observed)
                        .max_by_key(|read| read.size)
                };
                let read = widest(&seen.observed)?;
                Some(
                    (seen.decided_observed.as_deref())
                        .and_then(widest)
                        .unwrap_or(read),
                )
            })
            .collect()
    }

    /// The causes an unproven result carries, the calls that fill its lanes among them, and the
    /// seed a cycle's fixpoint starts from where only returned values leave it open.
    fn unproven_result(&self, decision: &mut Decision) -> Option<SourceUnprovenResult> {
        let crate::semantic::Body {
            function: func,
            graph,
            ..
        } = self.body;
        if decision.result != RecoveredFunctionResult::Unproven {
            return None;
        }
        let facts = self.facts;
        let mut causes = std::mem::take(&mut decision.causes);
        causes.extend(result_calls(
            func,
            graph,
            facts,
            self.lanes,
            decision.tail_unproven,
        ));
        if causes.is_empty() {
            causes.insert(SourceResultCause::Undefined);
        }
        let only_returned =
            (causes.iter()).all(|cause| matches!(cause, SourceResultCause::Returned(_)));
        let seed = (only_returned && decision.no_tail_boundary)
            .then(|| seed_result(func, graph, facts, (self.slots, self.homes)))
            .flatten();
        SourceUnprovenResult::of(causes, seed)
    }
}

/// The register parameters `settled` places; a hole spells its class's residual type: a float
/// register's at a double's width.
fn recovered_parameters(
    skeleton: &crate::arity::AritySkeleton,
    settled: &crate::arity::Settled,
) -> Vec<RecoveredParameter> {
    crate::arity::register_parameters(skeleton, settled)
        .expect("recovery places every slot")
        .into_iter()
        .map(|parameter| RecoveredParameter {
            slot: parameter.slot,
            observed: parameter.observed,
            class: parameter.class,
            basis: parameter.basis,
        })
        .collect()
}

/// The register parameters recovery settled, from which uses, beside the arity floor.
fn parameters_evidence(
    parameters: &[RecoveredParameter],
    uses: &[SlotUse],
    arity_floor: Option<&SourceArityFloor>,
) {
    r2il::refusal_evidence!(
        "interface-recovery",
        "register parameters {:?} from uses {:?}; a floor: {:?}",
        parameters
            .iter()
            .map(|parameter| (
                parameter.slot.offset,
                parameter.observed.size,
                parameter.basis
            ))
            .collect::<Vec<_>>(),
        uses,
        arity_floor
    );
}

/// Each register slot's use, then each argument-area parameter's read, as the boundary holds them.
fn boundary_slots(
    uses: &[SlotUse],
    stack_parameters: &[RecoveredStackParameter],
) -> crate::dense::IdVec<crate::body_boundary::SlotId, SlotUse> {
    crate::dense::IdVec::from_fn(uses.len() + stack_parameters.len(), |id| {
        let at = crate::dense::DenseId::index(id);
        match uses.get(at) {
            Some(used) => used.clone(),
            None => {
                let parameter = stack_parameters[at - uses.len()];
                match parameter.read() {
                    StackSlotRead::Unread => SlotUse::Unread,
                    StackSlotRead::Unproven => SlotUse::Unknown(SourceFloorCause::ArgumentAreaRead),
                    StackSlotRead::Observed => SlotUse::Read {
                        bytes: crate::site_boundary::ByteMask::low(parameter.observed_bytes()),
                    },
                }
            }
        }
    })
}

/// The body's arity skeleton (doc/adr-cold-closure.md §1): its uses, kept slots and each call that
/// may read past its list, beside `stated`'s: `O(calls × R)` reaching walks, `O(R(V + E))` feeds.
fn arity_skeleton(
    mut around: Around<'_>,
    stated: crate::arity::AritySkeleton,
) -> crate::arity::AritySkeleton {
    use crate::arity::Callee;
    let crate::semantic::Body {
        function: func,
        graph,
        machine_context,
        ..
    } = around.body;
    let (facts, registers, uses) = (around.facts, around.registers, around.uses);
    let area_fed = around.area.1;
    let kept = kept_past_merges(graph, registers);
    let walked = |target: u64| machine_context.is_some_and(|context| context.walks(target));
    let opaque = written_to_memory(graph, around.dependents.as_ref(), registers.len());
    // One solve of where the stack pointer stands, shared by every walked call's argument area.
    let mut stack_pointer = around
        .calls_a_body()
        .then(|| crate::semantic::stack_pointer_reaching(func, graph))
        .flatten();
    // Where the entry values the body reads nothing of are handed, A1's witness (D730).
    let handing = (stated.raw.as_ref())
        .filter(|_| !facts.boundaries.calls.is_empty())
        .map(|raw| crate::arity::Handing::of(graph, machine_context, registers, raw));
    let mut columns = Vec::new();
    for boundary in facts.boundaries.calls.values() {
        let call = facts.call_sites.by_id.get(&boundary.call_site);
        let target = call.and_then(|call| call.direct_target);
        let callee = match target.filter(|target| walked(*target)) {
            Some(entry) => Callee::Body(entry),
            None if boundary.may_read_unlisted() => {
                Callee::Fixed(unproven_call(facts, machine_context, boundary.call_site))
            }
            None => continue,
        };
        let walk = machine_context.zip(graph.walk_start(boundary.at));
        let mut column = column_at(&around, call, (boundary, walk), (callee, handing.as_ref()));
        if let Some(walk) = walk {
            arrive(&mut around, &mut column, walk);
        }
        // What a callee reading a slot finds there, whatever merges into it, and what that carries:
        // asked only where its statement can move the body (`Column::reached_by`, D694).
        let reached = column.reached_by((&kept, uses), !area_fed.is_empty());
        if let (Callee::Body(_), true, Some(walk)) = (callee, reached, walk) {
            feed_registers(&mut around, &mut column, walk);
            feed_above(&around, &opaque, &mut column, walk.0, boundary.at);
            feed_stack(&around, &mut column, boundary.at, stack_pointer.as_mut());
        }
        columns.push(column);
    }
    crate::arity::AritySkeleton {
        uses: uses.into(),
        kept,
        opaque,
        columns: columns.into_boxed_slice(),
        ..stated
    }
}

/// What each value carries: the entry slots and argument-area feeds that flow into it.
type Dependents = crate::dense::IdVec<crate::ValueId, Fed>;

/// The feeds one value carries, ascending, each with the bytes of the value that hold it.
#[derive(Debug, Clone, Default)]
struct Fed(Vec<(crate::body_boundary::SlotId, crate::bytes::ByteMask)>);

impl Fed {
    /// Whether `bytes` of `feed` are new here.
    fn add(&mut self, feed: crate::body_boundary::SlotId, bytes: crate::bytes::ByteMask) -> bool {
        if bytes.is_empty() {
            return false;
        }
        match self.0.binary_search_by_key(&feed, |(held, _)| *held) {
            Ok(at) => {
                let before = self.0[at].1;
                self.0[at].1 = before.union(bytes);
                self.0[at].1 != before
            }
            Err(at) => {
                self.0.insert(at, (feed, bytes));
                true
            }
        }
    }

    /// The feeds held in a byte `read` keeps.
    fn within(
        &self,
        read: impl Fn(crate::bytes::ByteMask) -> crate::bytes::ByteMask,
    ) -> impl Iterator<Item = crate::body_boundary::SlotId> {
        (self.0.iter())
            .filter(move |(_, bytes)| !read(*bytes).is_empty())
            .map(|(feed, _)| *feed)
    }
}

/// What each call's column reads of the body around it (doc/adr-cold-closure.md §1): its walks'
/// batch `walks`, the `arrivals` merges, and for a walked body's call each value's `dependents`.
struct Around<'a> {
    body: crate::semantic::Body<'a>,
    facts: &'a crate::semantic::PreparedFunctionFacts,
    registers: &'a [(SlotClass, CanonicalStorageId)],
    uses: &'a [SlotUse],
    walks: crate::semantic::ReachingWalks,
    arrivals: Option<crate::dense::IdSet<crate::ValueId>>,
    dependents: Option<Dependents>,
    /// Where a tail transfer's registers are rebuilt from these, each block's writes over the slots.
    writes: crate::dense::IdVec<crate::graph::BlockId, Vec<SlotWrite>>,
    /// What a transfer spends of the stack, and each argument-area read a value may carry.
    area: (i64, &'a [crate::ValueId]),
}

/// Where a call's walk starts: its machine context, and its block and operation.
type Walk<'a> = (&'a crate::SourceMachineContext, (u64, usize));

impl<'a> Around<'a> {
    /// The body around its calls: `arrivals` and `dependents` only where a call reaches a walked body.
    fn new(
        body: crate::semantic::Body<'a>,
        facts: &'a crate::semantic::PreparedFunctionFacts,
        registers: &'a [(SlotClass, CanonicalStorageId)],
        uses: &'a [SlotUse],
        area: (i64, &'a [crate::ValueId]),
    ) -> Self {
        let walked =
            |target: u64| (body.machine_context).is_some_and(|context| context.walks(target));
        let calls_a_body =
            (facts.call_sites.by_id.values()).any(|site| site.direct_target.is_some_and(walked));
        let mut sites = (facts.call_sites.by_id.values()).filter(|_| calls_a_body);
        let tail = sites.any(|site| site.transfer == crate::semantic::CallSiteTransfer::TailCall);
        Self {
            body,
            facts,
            registers,
            uses,
            writes: if tail {
                slot_writes(body.graph, registers)
            } else {
                crate::dense::IdVec::filled(0, Vec::new())
            },
            // The skeleton's walks share what no path changes (doc/adr-cold-closure.md, Reaching walks).
            walks: crate::semantic::ReachingWalks::default(),
            arrivals: calls_a_body.then(|| crate::semantic::arrival_merges(body.graph)),
            dependents: calls_a_body.then(|| dependents_of(body.graph, (registers, uses), area.1)),
            area,
        }
    }

    /// Whether a call reaches a walked body: `new` finds the dependents then alone.
    const fn calls_a_body(&self) -> bool {
        self.dependents.is_some()
    }

    /// The feed memory gives back: past the register slots and the argument-area reads (D694).
    fn memory(&self) -> crate::body_boundary::SlotId {
        use crate::dense::DenseId;
        crate::body_boundary::SlotId::from_index(self.registers.len() + self.area.1.len())
    }
}

/// The slots a caller-supplied value moved past merges overlaps: each stays reachable by any call.
fn kept_past_merges(
    graph: &SsaGraph,
    registers: &[(SlotClass, CanonicalStorageId)],
) -> crate::dense::IdSet<crate::body_boundary::SlotId> {
    use crate::body_boundary::SlotId;
    use crate::dense::{DenseId, IdSet};
    let mut kept = IdSet::new(registers.len());
    for value in &graph.values {
        let Some(storage) = value
            .canonical_storage
            .filter(|_| graph.caller_supplied(value.id))
        else {
            continue;
        };
        let mut read = None;
        for (at, (_, slot)) in registers.iter().enumerate() {
            if storage.overlaps(*slot)
                && *read.get_or_insert_with(|| moved_beyond_merges(graph, value.id))
            {
                kept.insert(SlotId::from_index(at));
            }
        }
    }
    kept
}

/// The slots whose entry value the body may write to memory: each may come back in a value read
/// from there (D694); none without `dependents`. O((V + E) x R / 64).
fn written_to_memory(
    graph: &SsaGraph,
    dependents: Option<&Dependents>,
    slots: usize,
) -> crate::dense::IdSet<crate::body_boundary::SlotId> {
    use crate::dense::{DenseId, IdSet};
    let mut opaque = IdSet::new(slots);
    let Some(dependents) = dependents else {
        return opaque;
    };
    for inst in &graph.insts {
        let crate::graph::InstPayload::Op(op) = &inst.payload else {
            continue;
        };
        if !to_memory(op) {
            continue;
        }
        for value in graph.inputs(inst.id) {
            for fed in (dependents[*value].within(|bytes| bytes)).filter(|fed| fed.index() < slots)
            {
                opaque.insert(fed);
            }
        }
    }
    opaque
}

/// The column of the call `boundary` bounds, to `callee`, before any slot is read: a fixed callee's
/// vector count where its cited declaration is variadic (D715), and A1's handed witness (D730).
fn column_at(
    around: &Around<'_>,
    call: Option<&crate::semantic::CallSiteFact>,
    (boundary, walk): (&crate::semantic::SourceCallBoundaryFact, Option<Walk<'_>>),
    (callee, handing): (crate::arity::Callee, Option<&crate::arity::Handing>),
) -> crate::arity::Column {
    use crate::dense::IdSet;
    let graph = around.body.graph;
    let slots = around.registers.len();
    let tail =
        call.is_some_and(|call| call.transfer == crate::semantic::CallSiteTransfer::TailCall);
    let body_call = matches!(callee, crate::arity::Callee::Body(_));
    crate::arity::Column {
        call: boundary.call_site,
        callee,
        tail,
        may: IdSet::new(slots),
        found: IdSet::new(slots),
        written: IdSet::new(slots),
        feeds: Box::default(),
        above: Box::default(),
        loaded: IdSet::new(slots),
        stack: Box::default(),
        formats: Box::default(),
        constants: Box::default(),
        vectors: walk
            .filter(|(context, _)| !body_call && declared_variadic(context, call))
            .and_then(|walk| passed_vectors(around, call, walk)),
        handed: handing.map(|handing| {
            handing.at(
                graph,
                around.registers,
                &graph.call_boundary_reads(boundary.at),
            )
        }),
    }
}

/// Whether each slot's entry value may arrive at the call `walk` starts (unseen, or no value the
/// body wrote; a proven slot is no probe and no hole), and a walked call's slots written (W7).
fn arrive(
    around: &mut Around<'_>,
    column: &mut crate::arity::Column,
    (context, (block, op)): Walk<'_>,
) {
    use crate::body_boundary::SlotId;
    use crate::dense::DenseId;
    let crate::semantic::Body {
        function,
        prep,
        graph,
        ..
    } = around.body;
    let body_call = matches!(column.callee, crate::arity::Callee::Body(_));
    for (at, (class, slot)) in around.registers.iter().enumerate() {
        let integer = *class == SlotClass::Integer;
        if !(body_call && integer || !around.uses[at].proves()) {
            continue;
        }
        let reached = crate::semantic::reaching_abi_value_from(
            (function, prep, graph, context),
            (block, op),
            *slot,
            (false, Some(&mut around.walks)),
        );
        let arrives = reached.is_none_or(|state| match state {
            crate::semantic::ReachingAbiState::PreservedEntry => true,
            crate::semantic::ReachingAbiState::Value(value) => !graph.written_by_body(value),
        });
        if arrives {
            column.may.insert(SlotId::from_index(at));
        }
        let arrivals = around.arrivals.as_ref().filter(|_| body_call && integer);
        if arrivals.is_some_and(|arrivals| crate::semantic::written_value(graph, reached, arrivals))
        {
            column.written.insert(SlotId::from_index(at));
        }
    }
}

/// What a callee reading each register slot at the call `walk` starts finds there, whatever merges
/// into it: the values found, what each carries, its integer constants and their printf literals.
fn feed_registers(
    around: &mut Around<'_>,
    column: &mut crate::arity::Column,
    (context, (block, op)): Walk<'_>,
) {
    use crate::body_boundary::SlotId;
    use crate::dense::{DenseId, IdSet};
    use crate::semantic::ReachingAbiState::{PreservedEntry, Value};
    let Some(dependents) = &around.dependents else {
        return;
    };
    let crate::semantic::Body {
        function,
        prep,
        graph,
        ..
    } = around.body;
    let slots = around.registers.len();
    let mut feeds = Vec::with_capacity(slots);
    let (mut formats, mut constants) = (Vec::new(), Vec::new());
    for (at, (class, slot)) in around.registers.iter().enumerate() {
        let reached = crate::semantic::reaching_abi_value_from(
            (function, prep, graph, context),
            (block, op),
            *slot,
            (true, Some(&mut around.walks)),
        );
        let mut fed = IdSet::new(slots);
        match reached {
            None => {}
            Some(PreservedEntry) => {
                column.found.insert(SlotId::from_index(at));
                fed.insert(SlotId::from_index(at));
            }
            Some(Value(value)) => {
                column.found.insert(SlotId::from_index(at));
                let constant = (*class == SlotClass::Integer)
                    .then(|| {
                        crate::semantic::resolve_const_value(graph, prep, value)
                            .or_else(|| crate::constant::prepared_folded_value(graph, prep, value))
                    })
                    .flatten();
                if let Some(constant) = constant {
                    constants.push((SlotId::from_index(at), constant));
                    let format = literal_format(context, constant);
                    formats.extend(format.map(|count| (SlotId::from_index(at), count)));
                }
                // An entry found in its own register is the caller's bytes of this slot alone (OR30).
                match graph
                    .entry_storage(value)
                    .filter(|entry| entry.overlaps(*slot))
                {
                    Some(_) => _ = fed.insert(SlotId::from_index(at)),
                    // A feed counts where the slot itself holds a byte of it.
                    None => {
                        let storage = graph.value(value).and_then(|value| value.canonical_storage);
                        let held = |bytes| match storage.filter(|root| root.overlaps(*slot)) {
                            Some(root) => crate::machine_context::slot_bytes_read(
                                Some(context),
                                root,
                                bytes,
                                *slot,
                            ),
                            None => bytes,
                        };
                        (dependents[value].within(held)).for_each(|feed| _ = fed.insert(feed));
                    }
                }
            }
        }
        if fed.remove(around.memory()) {
            column.loaded.insert(SlotId::from_index(at));
        }
        feeds.push(fed);
    }
    column.feeds = feeds.into_boxed_slice();
    column.formats = formats.into_boxed_slice();
    column.constants = constants.into_boxed_slice();
}

/// The values standing in the registers the transfer at `at` takes, each with its register: a
/// call's `CallUse`s, and what reaches a tail transfer, which mints none (D971).
fn taken_registers(
    around: &Around<'_>,
    tail: bool,
    at: crate::InstId,
) -> Vec<(crate::ValueId, CanonicalStorageId)> {
    let graph = around.body.graph;
    if tail {
        return definitions_reaching(graph, around.registers, &around.writes, at);
    }
    let reads = graph.call_boundary_reads(at).into_iter();
    let taken = reads.filter_map(|read| match graph.op(read) {
        Some(crate::SSAOp::CallUse { src, storage }) => Some((*src, *storage)),
        _ => None,
    });
    taken.collect()
}

/// A write over a slot: its place among the block's operations, where a merge has none, its value
/// and its register.
type SlotWrite = (Option<usize>, crate::ValueId, CanonicalStorageId);

/// Each block's writes over a slot of `registers`, the last one first. O(ops × R).
fn slot_writes(
    graph: &SsaGraph,
    registers: &[(SlotClass, CanonicalStorageId)],
) -> crate::dense::IdVec<crate::graph::BlockId, Vec<SlotWrite>> {
    crate::dense::IdVec::from_fn(graph.blocks.len(), |block| {
        let ops = graph.op_insts(block).iter().enumerate().rev();
        let ops = ops.map(|(at, inst)| (Some(at), inst));
        let phis = graph.phi_insts(block).iter().rev().map(|inst| (None, inst));
        let written = ops.chain(phis).filter_map(|(at, inst)| {
            let inst = graph.inst(*inst)?;
            Some((at, inst.output?, graph.written_storage(inst)?))
        });
        let over = |(_, _, storage): &SlotWrite| {
            (registers.iter()).any(|(_, slot)| storage.overlaps(*slot))
        };
        written.filter(over).collect()
    })
}

/// Every definition over a slot of `registers` that reaches `at` on some path, a call's clobber and
/// each narrower one included: a merge nothing reads keeps no phi. O(R × (blocks + writes)).
fn definitions_reaching(
    graph: &SsaGraph,
    registers: &[(SlotClass, CanonicalStorageId)],
    writes: &crate::dense::IdVec<crate::graph::BlockId, Vec<SlotWrite>>,
    at: crate::InstId,
) -> Vec<(crate::ValueId, CanonicalStorageId)> {
    use crate::body_boundary::SlotId;
    use crate::dense::{DenseId, IdSet};
    let mut found = Vec::new();
    let (Some(from), Some((_, ordinal))) =
        (graph.inst(at).map(|inst| inst.block), graph.walk_start(at))
    else {
        return found;
    };
    let slots = || (registers.iter().enumerate()).map(|(at, row)| (SlotId::from_index(at), row.1));
    // A block is walked again only for slots new to it, and the jump's own block whole where a loop
    // comes back to it.
    let mut entered = vec![IdSet::new(graph.blocks.len()); registers.len()];
    let all = slots().map(|(slot, _)| slot).collect::<IdSet<_>>();
    let mut pending = vec![(from, Some(ordinal), all)];
    while let Some((block, end, mut open)) = pending.pop() {
        let before_end = |place: &Option<usize>| end.is_none_or(|end| *place < Some(end));
        let written = writes[block].iter().filter(|(place, ..)| before_end(place));
        for (_, value, storage) in written {
            let mut met = false;
            for (slot, register) in slots() {
                if open.contains(slot) && storage.overlaps(register) {
                    met = true;
                    if crate::semantic::storage_contains(*storage, register) {
                        open.remove(slot);
                    }
                }
            }
            if met {
                found.push((*value, *storage));
            }
            if open.is_empty() {
                break;
            }
        }
        let before = graph.block(block).filter(|_| !open.is_empty());
        for predecessor in before.map_or(&[][..], |block| &block.predecessors) {
            let new = slots()
                .map(|(slot, _)| slot)
                .filter(|slot| open.contains(*slot))
                .filter(|slot| entered[slot.index()].insert(*predecessor));
            let new = new.collect::<IdSet<_>>();
            if !new.is_empty() {
                pending.push((*predecessor, None, new));
            }
        }
    }
    found
}

/// What stands in each register the transfer at `at` takes, outside every slot (D971); nothing for an
/// untouched one (doc/adr-cold-closure.md, "Limit above the slot"). O(taken × R).
fn feed_above(
    around: &Around<'_>,
    opaque: &crate::dense::IdSet<crate::body_boundary::SlotId>,
    column: &mut crate::arity::Column,
    context: &crate::SourceMachineContext,
    at: crate::InstId,
) {
    use crate::dense::IdSet;
    let Some(dependents) = &around.dependents else {
        return;
    };
    let slots = around.registers.len();
    let homes = crate::arity::Homes::of_registers(Some(context));
    let mut above = Vec::new();
    for (value, storage) in taken_registers(around, column.tail, at) {
        let held = |(_, slot): &(SlotClass, CanonicalStorageId)| storage.overlaps(*slot);
        let whole = crate::bytes::ByteMask::whole(storage.size);
        let covered = around.registers.iter().filter(|slot| held(slot));
        let rest = covered.fold(whole, |rest, (_, slot)| {
            rest.without(crate::arity::listed_bytes(storage, *slot, homes))
        });
        let standing = dependents[value].within(|bytes| bytes.intersection(rest));
        let mut over = standing.collect::<IdSet<_>>();
        if over.remove(around.memory()) {
            over.union_with(opaque);
        }
        if over.is_empty() {
            continue;
        }
        above.resize(slots, IdSet::new(slots));
        for (slot, above) in around.registers.iter().zip(&mut above) {
            if held(slot) {
                above.union_with(&over);
            }
        }
    }
    column.above = above.into_boxed_slice();
}

/// The argument-area homes stored before the call at `at`, from the first, with what each stored
/// value carries; `stack_pointer` is the solve every walked call shares.
fn feed_stack(
    around: &Around<'_>,
    column: &mut crate::arity::Column,
    at: crate::InstId,
    stack_pointer: Option<&mut crate::semantic::ReachingStorage<'_>>,
) {
    use crate::dense::IdSet;
    let Some(dependents) = &around.dependents else {
        return;
    };
    let (spent, area_fed) = around.area;
    let stored = crate::semantic::stored_stack_homes(around.body, (at, spent), stack_pointer);
    let home = |(offset, widths, values): (i64, _, Vec<_>)| {
        let mut feeds = IdSet::new(around.registers.len() + area_fed.len());
        for value in values {
            dependents[value]
                .within(|bytes| bytes)
                .for_each(|feed| _ = feeds.insert(feed));
        }
        let loaded = feeds.remove(around.memory());
        crate::arity::StackHome {
            offset,
            widths: Vec::into_boxed_slice(widths),
            feeds,
            loaded,
        }
    };
    column.stack = stored.into_iter().map(home).collect();
}

/// The operands the printf literal at `address` consumes, none floating: a variadic callee's
/// tail where its format parameter is handed it. `O(literal)`.
fn literal_format(context: &crate::SourceMachineContext, address: u64) -> Option<usize> {
    let literal = context.source_string_literal(address)?;
    let consumed = r2abi::format::printf_consumed_arguments(literal).ok()?;
    (!consumed.any_floating).then_some(consumed.count)
}

/// The most vector registers the call `walk` starts at passes, its count's bound (psABI 3.2.3), where
/// the convention's floats are the body's float slots and the bound fits them; else None. O(reads + R).
fn passed_vectors(
    around: &Around<'_>,
    call: Option<&crate::semantic::CallSiteFact>,
    walk: Walk<'_>,
) -> Option<u8> {
    let crate::semantic::Body { prep, graph, .. } = around.body;
    let (context, (block, op)) = walk;
    let identity = call.and_then(|call| call.raw_identity);
    let instruction = identity.map(crate::SourceCallSiteIdentity::instruction);
    let direct = identity.and_then(crate::semantic::direct_target_from_raw_identity);
    let site = context.site_model(instruction, direct)?;
    let floats = site.arguments(SlotClass::Float);
    let own = (around.registers.iter()).filter(|(class, _)| *class == SlotClass::Float);
    if !own.map(|(_, slot)| slot).eq(floats) {
        return None;
    }
    let count = site.forms.count_register?;
    let reads = graph.boundary_reads_spelled_at(block, op);
    let values = &around.facts.values;
    let passed = crate::semantic::count_register_bound((graph, prep, values), reads, count)?;
    let passed = u8::try_from(passed).ok()?;
    (usize::from(passed) <= floats.len()).then_some(passed)
}

/// Whether a cited row declares `call`'s callee variadic with no float parameter (D715); an uncited
/// row (D411) proves no `...`. O(parameters).
fn declared_variadic(
    context: &crate::SourceMachineContext,
    call: Option<&crate::semantic::CallSiteFact>,
) -> bool {
    let identity = call.and_then(|call| call.raw_identity);
    let Some(interface) = identity.and_then(|identity| context.call_site_interface(identity))
    else {
        return false;
    };
    let callee = interface.exact_callee_interface();
    interface.is_variadic()
        && callee.is_some_and(|callee| {
            callee.unbounded_reads().is_none()
                && (callee.parameters().iter())
                    .all(|parameter| parameter.class() != SlotClass::Float)
        })
}

/// Each value's feeds with the bytes that carry them, none from a proven slot or past a constant
/// fold; feed `R + j` is area read `area_fed[j]` (doc/adr-cold-closure.md, "D971 as built").
fn dependents_of(
    graph: &SsaGraph,
    (registers, uses): (&[(SlotClass, CanonicalStorageId)], &[SlotUse]),
    area_fed: &[crate::ValueId],
) -> Dependents {
    use crate::bytes::ByteMask;
    use crate::dense::DenseId;
    let mut carried = Dependents::from_fn(graph.values.len(), |_| Fed::default());
    let mut pending = Vec::new();
    for (at, ((_, slot), used)) in registers.iter().zip(uses).enumerate() {
        let entries = graph.entry_values_over(*slot);
        for value in entries.iter().filter(|_| !used.proves()) {
            if carried[*value].add(crate::body_boundary::SlotId::from_index(at), ByteMask::All) {
                pending.push(*value);
            }
        }
    }
    for (j, value) in area_fed.iter().enumerate() {
        let fed = crate::body_boundary::SlotId::from_index(registers.len() + j);
        if carried[*value].add(fed, ByteMask::All) {
            pending.push(*value);
        }
    }
    // What memory gives back carries feed `R + A`: any value the body wrote there (D694).
    let memory = crate::body_boundary::SlotId::from_index(registers.len() + area_fed.len());
    for inst in graph.insts.iter() {
        if let (crate::graph::InstPayload::Op(op), Some(output)) = (&inst.payload, inst.output)
            && from_memory(op)
            && carried[output].add(memory, ByteMask::All)
        {
            pending.push(output);
        }
    }
    let facts = |value: &crate::ValueId| {
        let var = graph.var(*value);
        (var.size, var.constant_bits())
    };
    while let Some(value) = pending.pop() {
        // A use whose output is `value` itself is a merge of it with itself, which adds nothing.
        let feeds = std::mem::take(&mut carried[value]);
        let size = graph.var(value).size;
        for site in graph.use_sites(value) {
            let Some((inst, output)) = (graph.inst(site.inst))
                .and_then(|inst| Some((inst, inst.output?)))
                .filter(|(_, output)| *output != value)
            else {
                continue;
            };
            let rule = match &inst.payload {
                crate::graph::InstPayload::Op(op) if folds_to_constant(graph, op) => continue,
                crate::graph::InstPayload::Op(op) => crate::bytes::rule(op, facts),
                crate::graph::InstPayload::Phi { .. } => crate::bytes::Rule::Copy,
            };
            // Every arm of a merge is read as its input 0 is.
            let index = match rule {
                crate::bytes::Rule::Copy => 0,
                _ => site.input_idx,
            };
            let width = graph.var(output).size;
            let mut rose = false;
            for (feed, bytes) in &feeds.0 {
                rose |= carried[output].add(*feed, rule.forward(index, *bytes, size, width));
            }
            if rose {
                pending.push(output);
            }
        }
        carried[value] = feeds;
    }
    carried
}

/// Whether an operation's output may be a value memory gives back: a read, or an unplaced effect.
fn from_memory(op: &crate::SSAOp<crate::ValueId>) -> bool {
    let semantics = op.semantics();
    semantics.memory.states_read() || semantics.memory.unplaced_over_operands()
}

/// Whether an operation may write what it reads to memory: a write, or an unplaced effect.
fn to_memory(op: &crate::SSAOp<crate::ValueId>) -> bool {
    let semantics = op.semantics();
    semantics.memory.states_write() || semantics.memory.unplaced_over_operands()
}

/// Under shared positions (Microsoft x64), each argument register by the position it names among
/// `count` slots, so a callee's parameter in either class's register takes that slot.
fn aliases_of(slots: &ConventionModel, count: usize) -> Box<[(CanonicalStorageId, usize)]> {
    let classes = [
        r2source::convention::SlotClass::Integer,
        r2source::convention::SlotClass::Float,
    ];
    let all = classes.into_iter().flat_map(|class| {
        let registers = slots.arguments(class).iter().copied().enumerate();
        registers.filter_map(|(at, register)| {
            let position = usize::from(shared_position(slots, register)?);
            (position == at && position < count).then_some((register, position))
        })
    });
    all.collect()
}

/// Whether `value` may be found outside its own register (D694): through merges, an operation takes
/// it other than a merge, its register's call read (`Column::may`) or a dead move. O(uses).
fn moved_beyond_merges(graph: &SsaGraph, value: crate::ValueId) -> bool {
    let mut seen = crate::dense::IdSet::default();
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        if !seen.insert(value) {
            continue;
        }
        for site in graph.use_sites(value) {
            let Some(inst) = graph.inst(site.inst) else {
                continue;
            };
            let dead_move = (inst.output)
                .is_some_and(|out| moves(graph, out) && graph.use_sites(out).is_empty());
            match &inst.payload {
                crate::graph::InstPayload::Phi { .. } => pending.extend(inst.output),
                crate::graph::InstPayload::Op(crate::SSAOp::CallUse { .. }) => {}
                crate::graph::InstPayload::Op(_) if dead_move => {}
                crate::graph::InstPayload::Op(_) => return true,
            }
        }
    }
    false
}

/// One call of unproven arity, as its callee's statement leaves it (D37).
fn unproven_call(
    facts: &crate::semantic::PreparedFunctionFacts,
    context: Option<&crate::SourceMachineContext>,
    call: crate::CallSiteId,
) -> SourceUnprovenCall {
    let Some((call, target)) =
        (facts.call_sites.by_id.get(&call)).and_then(|call| Some((call, call.direct_target?)))
    else {
        return SourceUnprovenCall::Indirect;
    };
    let declared = (call.raw_identity.zip(context))
        .is_some_and(|(identity, context)| context.call_site_interface(identity).is_some());
    match context.and_then(|context| context.callee_statement(target)) {
        Some(statement) if !statement.arity.is_exact() => SourceUnprovenCall::Floor(target),
        Some(_) => SourceUnprovenCall::Stated(target),
        None if declared => SourceUnprovenCall::Stated(target),
        None => SourceUnprovenCall::Unstated(target),
    }
}

/// The shared position a register is a location of (Microsoft x64), integer or float.
fn shared_position(slots: &ConventionModel, slot: CanonicalStorageId) -> Option<u8> {
    if !slots.shares_positions() {
        return None;
    }
    let at = |section: &[CanonicalStorageId]| section.iter().position(|of| *of == slot);
    let position = at(slots.arguments(r2source::convention::SlotClass::Integer))
        .or_else(|| at(slots.arguments(r2source::convention::SlotClass::Float)))?;
    u8::try_from(position).ok()
}

/// Rule 3 under Microsoft x64: an entry value read only by stores to its own home, which no load
/// reads and whose address does not escape, is homed. O(objects + accesses + uses).
fn homed_in_its_home(
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    observations: &crate::deadphi::ProvenProgramObservations,
    home: std::ops::Range<i64>,
    (entries, handed): (
        &[crate::ValueId],
        &dyn Fn(crate::InstId) -> Option<SourceUnprovenCall>,
    ),
) -> bool {
    let objects = (facts.objects.entry_stack_roots.iter())
        .filter(|(_, root)| {
            root.base == StackAddressBase::StackPointer && home.contains(&root.offset)
        })
        .map(|(object, _)| *object)
        .collect::<Vec<_>>();
    let reach = &facts.objects.frame_reach;
    if objects.is_empty() || objects.iter().any(|object| reach.escapes_directly(*object)) {
        return false;
    }
    let mut stores = crate::dense::IdSet::new(graph.insts.len());
    let accesses = facts.structured.memory_accesses.values();
    for access in accesses.filter(|access| objects.contains(&access.object)) {
        if !access.is_write {
            return false;
        }
        stores.insert(access.id.inst);
    }
    // A call that may read past its listed arguments may read the register, so it is no home only.
    let taken = |call_use| handed(call_use).is_some();
    !stores.is_empty()
        && (entries.iter()).all(|value| {
            crate::save_area::read_only_by(graph, *value, &stores, (observations, &taken))
        })
}

/// Whether an escaped address may point at an argument's place: a stack argument, a home holding
/// its position's entry register, or no place known. O(escaped offsets x homes + stores).
fn argument_place_escapes(
    (graph, prep): (&SsaGraph, &crate::DecompilePrepFacts),
    facts: &crate::semantic::PreparedFunctionFacts,
    model: Option<&r2source::ConventionModel>,
) -> bool {
    let Some(escaped) = facts.objects.frame_reach.escaped_incoming() else {
        return true;
    };
    let homes = (0..=u8::MAX)
        .map_while(|position| Some((position, model?.home(position)?)))
        .collect::<Vec<_>>();
    // Whether the home holds the entry value of a register passed at its position.
    let homed = |position: u8, home: &std::ops::Range<i64>| {
        let registers = [SlotClass::Integer, SlotClass::Float]
            .map(|class| model.and_then(|model| model.argument(class, usize::from(position))));
        let in_home = |object| {
            (facts.objects.entry_stack_roots.get(&object)).is_some_and(|root| {
                root.base == StackAddressBase::StackPointer && home.contains(&root.offset)
            })
        };
        (facts.structured.memory_accesses.values())
            .filter(|access| access.is_write && in_home(access.object))
            .filter_map(|access| graph.entry_storage(prep.views.copy_root(access.value?)))
            .any(|entry| (registers.iter().flatten()).any(|at| entry.location() == at.location()))
    };
    escaped.iter().any(|offset| {
        let home = homes.iter().find(|(_, home)| home.contains(offset));
        home.is_none_or(|(position, home)| homed(*position, home))
    })
}

/// Whether no observation reads the bytes entry `value` holds of `slot`: an entry wider than the
/// slot is unread here where none of those is (OR30, D760).
fn unread_in(
    graph: &SsaGraph,
    machine_context: Option<&crate::SourceMachineContext>,
    observations: &crate::deadphi::ProvenProgramObservations,
    slot: CanonicalStorageId,
    value: crate::ValueId,
) -> bool {
    let all = crate::bytes::ByteMask::All;
    let bytes = graph.entry_storage(value).map_or(all, |entry| {
        crate::machine_context::slot_bytes_read(machine_context, slot, all, entry)
    });
    observations.proven_unread_bytes(value, bytes)
}

/// `slot`'s use where no observation reads it (rule 3; doc/adr-result-side.md, "Parameter side"):
/// `Unknown` reaching an unproven call or not proven `dead`, `Homed` only copied, else `Unread`.
fn unobserved_use(
    (graph, facts): (&SsaGraph, &crate::semantic::PreparedFunctionFacts),
    ignored: &BTreeSet<crate::graph::UseSite>,
    handed: &dyn Fn(crate::InstId) -> Option<SourceUnprovenCall>,
    entries: &[crate::ValueId],
    unread: &dyn Fn(crate::ValueId) -> bool,
) -> SlotUse {
    let (mut moved, mut used) = (false, false);
    let storage = |value| graph.value(value).and_then(|value| value.canonical_storage);
    let own = entries
        .iter()
        .filter_map(|entry| storage(*entry))
        .collect::<Vec<_>>();
    let mut seen = crate::dense::IdSet::default();
    let mut pending = entries.to_vec();
    while let Some(value) = pending.pop() {
        if !seen.insert(value) {
            continue;
        }
        for site in graph.use_sites(value) {
            let Some(inst) = graph.inst(site.inst) else {
                continue;
            };
            if let crate::graph::InstPayload::Op(crate::SSAOp::CallUse { .. }) = &inst.payload
                && let Some(call) = handed(site.inst)
            {
                return SlotUse::Unknown(SourceFloorCause::HandedOn(call));
            }
            match (&inst.payload, inst.output) {
                _ if ignored.contains(site) => {}
                // A copy nothing reads is where the dropped home store was; a lane projection
                // nothing reads is the build's own (`xor ecx, ecx` folds the lane it read).
                (crate::graph::InstPayload::Op(op), Some(output)) if moves(graph, output) => {
                    // A copy back into its own register restores it (OR22): it is no dropped home.
                    let restores = storage(output).is_some_and(|back| own.contains(&back));
                    moved |= matches!(op, crate::SSAOp::Copy { .. })
                        && graph.use_sites(output).is_empty()
                        && !restores;
                    pending.push(output);
                }
                (crate::graph::InstPayload::Op(op), _) if folds_to_constant(graph, op) => {}
                (_, output) => {
                    used = true;
                    pending.extend(output);
                }
            }
        }
    }
    // `Unread` is a proof: an operation with no modelled semantics may read what nothing observes.
    if let Some(alive) = (entries.iter()).find(|value| !unread(**value)) {
        r2il::refusal_evidence!(
            "interface-recovery",
            "entry value {alive:?} is neither observed nor proven dead: {}",
            unproven_readers(graph, facts, *alive)
        );
        return SlotUse::Unknown(SourceFloorCause::RegisterRead);
    }
    match moved && !used {
        true => SlotUse::Homed {
            loaded: false,
            escapes: false,
        },
        false => SlotUse::Unread,
    }
}

/// The unmodelled instructions that may read `value`, for the trace. O(values reached).
fn unproven_readers(
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    value: crate::ValueId,
) -> String {
    let mut seen = crate::dense::IdSet::default();
    let mut pending = vec![value];
    let mut names = BTreeSet::new();
    while let Some(value) = pending.pop() {
        if !seen.insert(value) {
            continue;
        }
        for inst in (graph.use_sites(value).iter()).filter_map(|site| graph.inst(site.inst)) {
            if facts.obligations.unmodelled().contains(inst.id) {
                let text = format!("{:?}", inst.payload);
                names.insert(text.split([' ', '{']).next().unwrap_or("op").to_string());
            }
            pending.extend(inst.output);
        }
    }
    names.into_iter().collect::<Vec<_>>().join(",")
}

/// Whether `op` computes a constant whatever its inputs hold: `x ^ x`, `x - x`, `x & 0`.
fn folds_to_constant(graph: &SsaGraph, op: &crate::SSAOp<crate::ValueId>) -> bool {
    let zero = |value: &crate::ValueId| graph.var(*value).constant_bits() == Some(0);
    match op {
        crate::SSAOp::IntXor { a, b, .. } | crate::SSAOp::IntSub { a, b, .. } => a == b,
        crate::SSAOp::IntAnd { a, b, .. } => zero(a) || zero(b),
        _ => false,
    }
}

/// Whether `value` is a copy or a low lane of another, as `mov [rbp-4], edi` stores `rdi`'s.
fn moves(graph: &SsaGraph, value: crate::ValueId) -> bool {
    (graph.def_inst(value).and_then(|inst| graph.inst(inst))).is_some_and(|inst| {
        matches!(
            &inst.payload,
            crate::graph::InstPayload::Op(
                crate::SSAOp::Copy { .. } | crate::SSAOp::Subpiece { offset: 0, .. }
            )
        )
    })
}

/// Each slot's section, position and location: the register sections, then the stack slots read.
fn slot_locations(
    counts: &[(Section, std::ops::Range<usize>, usize)],
    registers: &[(SlotClass, CanonicalStorageId)],
    stack: &[RecoveredStackParameter],
) -> crate::dense::IdVec<crate::body_boundary::SlotId, crate::body_boundary::Slot> {
    let registers = counts.iter().flat_map(|(section, range, _)| {
        range.clone().map(move |at| crate::body_boundary::Slot {
            section: *section,
            position: u16::try_from(at - range.start).unwrap_or(u16::MAX),
            location: SourceParameterLocation::Register(registers[at].1),
        })
    });
    let stack = stack
        .iter()
        .enumerate()
        .map(|(position, parameter)| crate::body_boundary::Slot {
            section: Section::Stack,
            position: u16::try_from(position).unwrap_or(u16::MAX),
            location: SourceParameterLocation::Stack {
                offset: parameter.offset(),
                size_bytes: parameter.slot_bytes(),
                callee_offset: parameter.offset(),
            },
        });
    let all = registers.chain(stack).collect::<Vec<_>>();
    crate::dense::IdVec::from_fn(all.len(), |id| all[crate::dense::DenseId::index(id)])
}

/// The calls an unproven result waits on: a tail transfer to a target no prototype describes, or
/// a call whose unstated result reaches an exit. O(live-out + calls).
fn result_calls(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    lanes: r2source::convention::TypedResults,
    tails_unproven: bool,
) -> BTreeSet<SourceResultCause> {
    let named = |call: &crate::semantic::CallSiteFact| {
        call.direct_target
            .map_or(SourceUnstatedCall::Indirect, SourceUnstatedCall::Direct)
    };
    let unstated = |call: &crate::semantic::CallSiteFact| {
        let boundary = facts.boundaries.calls.get(&call.id);
        !boundary.is_some_and(|boundary| stated_result(boundary, lanes.float).is_some())
    };
    let tails = owned_tails(func, facts, lanes);
    let mut causes: BTreeSet<SourceResultCause> = tails
        .filter(|call| unstated(call))
        .map(|call| SourceResultCause::Tailed(named(call)))
        .collect();
    if tails_unproven && causes.is_empty() {
        causes.insert(SourceResultCause::TailsDisagree);
    }
    for slot in [lanes.integer, lanes.float].into_iter().flatten() {
        let live_out = crate::liveout::ReturnReach::over(func, graph, &[slot]);
        for value in live_out.iter() {
            if let ReturnedByCall::Unstated(id) | ReturnedByCall::Undecided(id) =
                returned_by_call(graph, facts, value)
                && let Some(call) = facts.call_sites.by_id.get(&id)
            {
                causes.insert(SourceResultCause::Returned(named(call)));
            }
        }
    }
    causes
}

/// What the paths that return a value of their own prove of an unproven result, were the calls
/// that define the carrier to return what the paths return: `None` where no path returns one.
fn seed_result(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    (slots, homes): (&ConventionModel, crate::arity::Homes),
) -> Option<ResultPlace> {
    let slot = slots.result()?;
    let live_out = crate::liveout::ReturnReach::over(func, graph, &[slot]);
    if !live_out.has_returns()
        || live_out.unresolved_blocks().next().is_some()
        || returns_the_callers_value(graph, &live_out, (slot, homes))
    {
        return None;
    }
    let returns = Returns::over(func, graph, facts, &live_out);
    let result = recovered_result_over(&returns, slot, true).register()?;
    let bits = storage_bits(result.observed())?;
    (storage_bits(result.slot()).is_some()).then_some(ResultPlace {
        slot: result.slot(),
        bits,
        above: result.above(),
    })
}

/// What the function's tail transfers say about its result.
enum TailResult {
    /// No exit is a tail transfer; ordinary live-out recovery answers.
    NoTailBoundary,
    /// Every tail transfer names a complete prototype and they agree on its result.
    Exact(SourceCallResult),
    /// Some tail transfer reaches a body whose prototype is unknown or
    /// incomplete, or two tail transfers disagree. The result is owned by a
    /// body not read here, so nothing can be recovered for it.
    Unproven,
}

/// The direct returns' values in `candidate` where they prove it the result of a body that also
/// leaves by a tail nothing describes, whose callee fills the same lane; else `None`.
fn direct_return_result(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    candidate: CanonicalStorageId,
) -> Option<crate::liveout::ReturnReach> {
    let tails = owned_tail_blocks(func, graph, facts, &[candidate]);
    if tails.is_empty() {
        return None;
    }
    let direct = crate::liveout::ReturnReach::beside(func, graph, &[candidate], &tails);
    // Every path the walk could not answer has to be one a tail transfer owns,
    // and at least one path has to have answered.
    if direct.unresolved_blocks().next().is_some() || direct.is_empty() {
        return None;
    }
    // A direct return answers only where it defines a byte: a canary's residue defines none (D200).
    let returns = Returns::over(func, graph, facts, &direct);
    let defines = recovered_result_over(&returns, candidate, false)
        .register()
        .is_some();
    defines.then_some(direct)
}

/// What `lanes` hold at the body's direct returns: a tail whose callee may write one is set aside,
/// one that passes them returns them (`owned_tail_blocks`). Linear passes (D443).
#[cfg_attr(feature = "work-meter", track_caller)]
fn direct_returns(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    lanes: &[CanonicalStorageId],
) -> crate::liveout::ReturnReach {
    let tails = owned_tail_blocks(func, graph, facts, lanes);
    crate::liveout::ReturnReach::beside(func, graph, lanes, &tails)
}

/// The values `direct_returns(&[lane])` holds.
#[cfg_attr(feature = "work-meter", track_caller)]
fn direct_returned_values(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    lane: CanonicalStorageId,
) -> crate::dense::IdSet<crate::ValueId> {
    direct_returns(func, graph, facts, &[lane]).into_values()
}

/// The tail callee's `narrow` width joined with every direct return's written width (an unknown
/// one keeps the whole `slot`), and the fill above that the tail and every direct return state alike.
fn joined_with_direct_returns(
    returns: &Returns<'_>,
    slot: CanonicalStorageId,
    narrow: CanonicalStorageId,
    tail: SourceResultWidth,
) -> (CanonicalStorageId, r2source::SourceAbove) {
    let undefined = r2source::SourceAbove::Undefined;
    if returns.live_out.unresolved_blocks().next().is_some() {
        return (slot, undefined);
    }
    if !returns.live_out.has_returns() {
        return (narrow, tail.above);
    }
    match recovered_result_over(returns, slot, false) {
        RecoveredFunctionResult::Void => (narrow, undefined),
        RecoveredFunctionResult::Register(direct) if !direct.float() => {
            match direct.observed().size.cmp(&narrow.size) {
                std::cmp::Ordering::Greater => (direct.observed(), undefined),
                std::cmp::Ordering::Equal if direct.above() == tail.above => (narrow, tail.above),
                _ => (narrow, undefined),
            }
        }
        _ => (slot, undefined),
    }
}

/// What the direct returns beside tail transfers to void callees leave: void where none defines a
/// byte, unproven, with its cause, where one is clobbered or hands back the caller's input.
fn direct_returns_beside_void_tails(
    returns: Returns<'_>,
    slots: &ConventionModel,
    slot: CanonicalStorageId,
    homes: crate::arity::Homes,
) -> (RecoveredFunctionResult, Option<SourceResultCause>) {
    let Returns {
        graph, live_out, ..
    } = returns;
    let entry_undefined = entry_defines_nothing(graph, slots, slot);
    let untouched = live_out.unresolved_blocks().next().is_some()
        || returns_the_callers_value(graph, live_out, (slot, homes));
    if live_out.clobbered_blocks().next().is_some() {
        let cause = SourceResultCause::Clobbered;
        return (RecoveredFunctionResult::Unproven, Some(cause));
    }
    if untouched && !entry_undefined {
        let cause = SourceResultCause::HandedBack;
        return (RecoveredFunctionResult::Unproven, Some(cause));
    }
    let returns = Returns {
        entry_undefined,
        ..returns
    };
    (recovered_result_over(&returns, slot, false), None)
}

/// What a declared body's returns leave in its integer and float result lanes, default deny: `None`
/// and `Written` are proven, else `Open` (D331). O(blocks + values reaching a return) per lane.
pub(crate) fn body_result_lanes(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    model: &r2source::ConventionModel,
) -> r2source::SourceBodyResult {
    use r2source::SourceBodyLane as Lane;
    use r2source::convention::Location;
    let arguments = (model.sections.iter()).flat_map(|section| section.locations.iter());
    let inputs = arguments
        .filter_map(|location| match location {
            Location::Register { storage, .. } => Some(*storage),
            _ => None,
        })
        .collect::<Vec<_>>();
    let read = |slot: CanonicalStorageId| {
        // A tail whose callee may write the lane proves nothing of it.
        if !owned_tail_blocks(func, graph, facts, &[slot]).is_empty() {
            return Lane::Open;
        }
        let reach = crate::liveout::ReturnReach::over(func, graph, &[slot]);
        if !reach.has_returns() || reach.clobbered_blocks().next().is_some() {
            return Lane::Open;
        }
        // The lane's entry byte at a return is the caller's, unless it defines nothing (case 1).
        let input = inputs.iter().any(|input| input.overlaps(slot));
        let entry_undefined = !input && !read_on_entry(graph, slot);
        if reach.unwritten() && !entry_undefined {
            return Lane::Open;
        }
        let walk = LaneWalk {
            slot,
            inputs: &inputs,
            entry_undefined,
        };
        let lane = lane_at_returns(func, graph, facts, &reach, &walk);
        r2il::refusal_evidence!("declared-body-result", "{slot:?}: {lane:?}");
        lane
    };
    let lanes = model.typed_results();
    r2source::SourceBodyResult {
        integer: lanes.integer.map(|slot| (slot, read(slot))),
        float: lanes.float.map(|slot| (slot, read(slot))),
    }
}

/// What reaches a return in one lane, read by `lane_at_returns`.
struct LaneWalk<'a> {
    slot: CanonicalStorageId,
    /// The convention's argument registers: an entry value in one is a parameter.
    inputs: &'a [CanonicalStorageId],
    /// The lane's own entry byte defines nothing (doc/adr-scratch-result.md, case 1).
    entry_undefined: bool,
}

/// One lane over each value a return's bytes come from, once: `Written` by a stated call, a
/// parameter or a computed byte, `None` by none, `Open` at anything unstated. O(values reached).
fn lane_at_returns(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    reach: &crate::liveout::ReturnReach,
    walk: &LaneWalk<'_>,
) -> r2source::SourceBodyLane {
    use crate::bytes::Rule;
    use crate::graph::InstPayload;
    use r2source::SourceBodyLane as Lane;
    // The seal keeps no per-operation record, so a check's residue would read as data.
    let checked = func.has_compiler_inserted_writes();
    let written = func.written();
    let var_facts = |id: &crate::ValueId| crate::op::var_facts(graph.var(*id));
    // `defined`: some byte is a C value. `moved`: a slice, concat or insert may hide which.
    let (mut defined, mut moved) = (false, false);
    let mut seen = crate::dense::IdSet::default();
    let mut pending = reach.iter().collect::<Vec<_>>();
    while let Some(value) = pending.pop() {
        if !seen.insert(value) {
            continue;
        }
        if var_facts(&value).1.is_some() {
            defined = true;
            continue;
        }
        let storage = graph.value(value).and_then(|value| value.canonical_storage);
        let inst = graph.def_inst(value).and_then(|inst| graph.inst(inst));
        let Some(inst) = inst.filter(|_| graph.written_by_body(value)) else {
            // The caller's value: the lane's own entry byte, a parameter, or nothing stated.
            let own = storage.is_some_and(|held| held.overlaps(walk.slot));
            let parameter =
                storage.is_some_and(|held| walk.inputs.iter().any(|input| input.overlaps(held)));
            match (own, parameter) {
                (true, _) if walk.entry_undefined => {}
                (false, true) => defined = true,
                _ => return Lane::Open,
            }
            continue;
        };
        let op = match &inst.payload {
            InstPayload::Phi { .. } => {
                pending.extend(graph.inputs(inst.id).iter().copied());
                continue;
            }
            InstPayload::Op(crate::op::SSAOp::CallDefine { .. }) => {
                match returned_by_call(graph, facts, value) {
                    ReturnedByCall::Void => {}
                    ReturnedByCall::Stated => defined = true,
                    _ => return Lane::Open,
                }
                continue;
            }
            InstPayload::Op(op) => op,
        };
        if checked {
            return Lane::Open;
        }
        let mut sources = op.sources();
        let conventional = graph
            .op_for_inst(inst.id)
            .is_some_and(|id| written.is_conventional_extension(id));
        // An operation that moves bytes hands on its sources'; any other computes data.
        match crate::bytes::rule(op, var_facts) {
            Rule::Copy => pending.extend(sources.next().copied()),
            Rule::Extend { .. } if conventional => pending.extend(sources.next().copied()),
            Rule::Slice { .. } => {
                moved = true;
                pending.extend(sources.next().copied());
            }
            Rule::Concat { .. } | Rule::Insert { .. } => {
                moved = true;
                pending.extend(sources.take(2).copied());
            }
            _ => defined = true,
        }
    }
    match (defined, moved) {
        (false, _) => Lane::None,
        (true, false) => Lane::Written,
        (true, true) => Lane::Open,
    }
}

/// The tail transfers that own the result: every one but a tail to a callee that leaves each result
/// lane as it found it (D212), whose block hands back what reaches it, as a return does.
fn owned_tails<'f>(
    func: &'f SSAFunction,
    facts: &'f crate::semantic::PreparedFunctionFacts,
    lanes: r2source::convention::TypedResults,
) -> impl Iterator<Item = &'f crate::semantic::CallSiteFact> + 'f {
    let lanes = [lanes.integer, lanes.float, lanes.second];
    let passes = move |target: u64| {
        (lanes.iter().flatten()).all(|lane| func.call_passes(target, *lane))
            && lanes.iter().any(Option::is_some)
    };
    (facts.call_sites.by_id.values())
        .filter(|call| call.transfer == crate::CallSiteTransfer::TailCall)
        .filter(move |call| !call.direct_target.is_some_and(passes))
}

/// The carrier every owned tail's contract states `Unstated` at, each callee's carriers holding no
/// value (D458, D525 in doc/adr-result-side.md). O(tails).
fn tails_hold_no_value(
    func: &SSAFunction,
    facts: &crate::semantic::PreparedFunctionFacts,
    lanes: r2source::convention::TypedResults,
    context: &crate::SourceMachineContext,
) -> Option<CanonicalStorageId> {
    let mut carriers = owned_tails(func, facts, lanes).map(|call| {
        let interface = context.call_site_interface(call.raw_identity?)?;
        let SourceCallResult::Unstated { carrier } = interface.result() else {
            return None;
        };
        let callee = interface.exact_callee_interface()?.result_carriers()?;
        (callee.hold_no_value() && callee.integer == carrier).then_some(carrier)
    });
    let first = carriers.next()??;
    carriers
        .all(|carrier| carrier == Some(first))
        .then_some(first)
}

/// A forwarder's carriers over tails whose callees hold no value, tail blocks kept as lane returns
/// (D525 in doc/adr-result-side.md). O(blocks + values reaching a return) per lane.
fn forwarded_carriers(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    (slots, homes): (&ConventionModel, crate::arity::Homes),
    (integer, float): (CanonicalStorageId, CanonicalStorageId),
) -> r2source::SourceResultCarriers {
    let direct = slots
        .result()
        .map_or((RecoveredFunctionResult::Void, None), |slot| {
            let returned = direct_returns(func, graph, facts, &[slot]);
            let returns = Returns::over(func, graph, facts, &returned);
            direct_returns_beside_void_tails(returns, slots, slot, homes)
        });
    if direct != (RecoveredFunctionResult::Void, None) {
        r2il::refusal_evidence!(
            "forwarded-carriers",
            "{:#x}: a direct return beside tails holding no value leaves {direct:?} in {integer:?}: \
             the integer lane is stated open",
            func.entry
        );
    }
    let float_live_out = crate::liveout::ReturnReach::over(func, graph, &[float]);
    r2source::SourceResultCarriers {
        integer,
        float: Some(float),
        second: None,
        integer_undefined: direct == (RecoveredFunctionResult::Void, None),
        float_second: None,
        float_unwritten: !written_at_returns(graph, Some(facts), &float_live_out, (true, true)),
    }
}

/// The blocks that leave by a tail transfer whose callee may change one of `lanes`; one that passes
/// them hands them back as a return does (`liveout::passing_tail`).
fn owned_tail_blocks(
    func: &SSAFunction,
    graph: &SsaGraph,
    facts: &crate::semantic::PreparedFunctionFacts,
    lanes: &[CanonicalStorageId],
) -> BTreeSet<u64> {
    let passes = |target: Option<u64>, lane: &CanonicalStorageId| {
        target.is_some_and(|target| func.call_passes(target, *lane))
    };
    (facts.call_sites.by_id.values())
        .filter(|call| call.transfer == crate::CallSiteTransfer::TailCall)
        .filter(|call| !lanes.iter().all(|lane| passes(call.direct_target, lane)))
        .filter_map(|call| graph.block_addr_of(call.at))
        .collect()
}

fn tail_result_storage(
    func: &SSAFunction,
    facts: &crate::semantic::PreparedFunctionFacts,
    lanes: r2source::convention::TypedResults,
) -> TailResult {
    let mut results = owned_tails(func, facts, lanes)
        .map(|call| {
            // What the tail callee returns is the prototype's claim, and an
            // argument count the body cannot prove -- a variadic import thunk
            // forwards a tail it never sees -- says nothing about the result.
            stated_result(facts.boundaries.calls.get(&call.id)?, lanes.float)
        })
        .peekable();
    if results.peek().is_none() {
        return TailResult::NoTailBoundary;
    }
    let Some(Some(mut first)) = results.next() else {
        return TailResult::Unproven;
    };
    for result in results {
        // Tails into one register agree; the result is as wide as the widest of them.
        first = match (first, result) {
            (
                SourceCallResult::Register { storage, width },
                Some(SourceCallResult::Register {
                    storage: other,
                    width: wider,
                }),
            ) if storage == other => SourceCallResult::Register {
                storage,
                width: width.join(wider),
            },
            (first, Some(result)) if result == first => first,
            // Two places in the float register: the bytes every tail fills (D1007).
            (
                SourceCallResult::Register { storage, .. },
                Some(SourceCallResult::Register { storage: other, .. }),
            ) if storage.location() == other.location()
                && lanes
                    .float
                    .is_some_and(|lane| lane.location() == storage.location()) =>
            {
                SourceCallResult::register(match storage.size <= other.size {
                    true => storage,
                    false => other,
                })
            }
            _ => return TailResult::Unproven,
        };
    }
    TailResult::Exact(first)
}

/// What a call's complete boundary states it returns, where no float lane it states nothing of may
/// hold its result instead (D212).
fn stated_result(
    boundary: &crate::semantic::SourceCallBoundaryFact,
    float: Option<CanonicalStorageId>,
) -> Option<SourceCallResult> {
    let open = (boundary.unstated_lanes.iter())
        .any(|lane| float.is_some_and(|float| lane.overlaps(float)));
    let result = boundary.result_kind?;
    let grouped = matches!(result, SourceCallResult::Unproven { .. });
    (boundary.results_complete && !open && !grouped).then_some(result)
}

/// The width of a register storage, where it is one an integer type can have.
fn storage_bits(storage: CanonicalStorageId) -> Option<u32> {
    let bits = storage.size.checked_mul(8)?;
    matches!(bits, 8 | 16 | 32 | 64).then_some(bits)
}

/// Build a source interface from what the machine code proves.
///
/// Every parameter is an unsigned integer of the register's own width. That is
/// not a claim about the source type, which compilation erased: it is the same
/// convention the renderer already applies to every machine value, where a
/// value is an unsigned bit pattern and signedness comes from the operations
/// applied to it. Signedness, pointer-ness and names are never asserted.
///
/// The return-address and stack-pointer carriers come from the machine roles,
/// which the source resolves without any recovered prototype. Certification
/// requires both, so a source lacking either yields no interface rather than a
/// half-formed one.
pub fn mint_recovered_interface(
    recovered: &RecoveredInterface,
    roles: &SourceMachineRoles,
    revision_identity: &[u8],
    convention: r2source::ConventionId,
    model: Option<&r2source::ConventionModel>,
) -> Option<SourceFunctionInterface> {
    let minted = placed(recovered, model)
        .and_then(|()| {
            mint_recovered_interface_inner(recovered, roles, revision_identity, convention)
        })
        .map(|interface| match &recovered.arity_floor {
            Some(floor) => interface.with_arity_floor(floor.clone()),
            None => interface,
        })
        .map(|interface| match recovered.variadic {
            true => interface.with_variadic_tail(),
            false => interface,
        })
        .map(|interface| match recovered.tail_count {
            Some(count) => match interface.clone().with_tail_count(count) {
                Ok(counted) => counted,
                Err(why) => {
                    r2il::refusal_evidence!("tail-count", "the proven count is refused: {why}");
                    interface
                }
            },
            None => interface,
        })
        .map(|interface| match recovered.result_carriers {
            Some(carriers) => interface.with_result_carriers(carriers),
            None => interface,
        })
        .map(|interface| match recovered.closed {
            Some(closed) => interface.with_closed_result(closed),
            None => interface,
        })
        .map(|interface| match recovered.result_holds_input {
            true => interface.with_result_holding_input(),
            false => interface,
        })
        .map(|interface| match recovered.unreached {
            true => interface.with_no_return_reached(),
            false => interface,
        })
        .map(|interface| match &recovered.unproven_result {
            Some(result) => interface.with_unproven_result(result.clone()),
            None => interface,
        });
    if minted.is_none() {
        r2il::refusal_evidence!(
            "interface-minting",
            "return_address={:?} stack_pointer={:?} identity={} convention={:?} \
             parameters={:?} result={:?}",
            roles.return_address_storage(),
            roles.stack_pointer_storage(),
            revision_identity.len(),
            convention,
            recovered
                .parameters()
                .iter()
                .map(|parameter| (parameter.slot().size, parameter.observed().size))
                .collect::<Vec<_>>(),
            recovered
                .result()
                .register()
                .map(|result| (result.slot().size, result.observed().size))
        );
    }
    minted
}

/// `place` puts each recovered parameter where the body read it; a disagreement mints nothing.
fn placed(recovered: &RecoveredInterface, model: Option<&r2source::ConventionModel>) -> Option<()> {
    let Some(model) = model else {
        return Some(());
    };
    let bytes = |size: u32| {
        u8::try_from(size)
            .ok()
            .map(crate::place::ParamClass::Integer)
    };
    let class = |parameter: &RecoveredParameter| match parameter.class() {
        SlotClass::Float => u8::try_from(parameter.observed().size)
            .ok()
            .map(crate::place::ParamClass::Float),
        _ => bytes(parameter.slot().size),
    };
    let classes = (recovered.parameters().iter())
        .map(class)
        .chain((recovered.stack_parameters().iter()).map(|parameter| bytes(parameter.slot_bytes())))
        .collect::<Option<Vec<_>>>()?;
    let read = (recovered.parameters().iter())
        .map(|parameter| SourceParameterLocation::Register(parameter.location()))
        .chain(recovered.stack_parameters().iter().map(|parameter| {
            SourceParameterLocation::Stack {
                offset: parameter.offset(),
                size_bytes: parameter.slot_bytes(),
                callee_offset: parameter.offset(),
            }
        }));
    let placement = crate::place::place(model, &classes);
    if placement.is_whole() && read.eq(placement.locations) {
        return Some(());
    }
    r2il::refusal_evidence!(
        "interface-minting",
        "the convention places the recovered parameters elsewhere than the body reads them"
    );
    None
}

/// A float result's own type node, after the integers in `types`: its id and width.
fn float_type(
    recovered: &RecoveredInterface,
    types: &mut Vec<SourceType>,
) -> Option<Option<(u32, u32)>> {
    let Some(result) = recovered
        .result()
        .register()
        .filter(|result| result.float())
    else {
        return Some(None);
    };
    let bits = storage_bits(result.observed())?;
    let id = u32::try_from(types.len()).ok()?;
    let (size, align) = (u64::from(bits), u64::from(bits));
    types.push(SourceType::new(id, SourceTypeKind::Float, size, align));
    Some(Some((id, bits)))
}

/// Each parameter's logical width, as read, and the float widths among them; `note` records each
/// integer width for the type graph.
fn parameter_widths(
    recovered: &RecoveredInterface,
    note: &mut dyn FnMut(u32),
) -> Option<(Vec<u32>, Vec<u32>)> {
    let (mut all, mut floats) = (Vec::new(), Vec::new());
    for parameter in recovered.parameters() {
        let bits = storage_bits(parameter.observed())?;
        match parameter.class() {
            SlotClass::Float if matches!(bits, 32 | 64) => floats.push(bits),
            SlotClass::Float => return None,
            _ => note(bits),
        }
        all.push(bits);
    }
    for parameter in recovered.stack_parameters() {
        let bits = parameter.observed_bytes().checked_mul(8)?;
        if !matches!(bits, 8 | 16 | 32 | 64) {
            return None;
        }
        note(bits);
        all.push(bits);
    }
    Some((all, floats))
}

/// Each float parameter's width as a type node of its own, after the integers; the result's where
/// it is as wide: each width and its node.
fn float_nodes(
    mut floats: Vec<u32>,
    result: Option<(u32, u32)>,
    types: &mut Vec<SourceType>,
) -> Option<Vec<(u32, u32)>> {
    floats.sort_unstable();
    floats.dedup();
    let node = |bits: u32, types: &mut Vec<SourceType>| {
        let id = u32::try_from(types.len()).ok()?;
        let (size, align) = (u64::from(bits), u64::from(bits));
        types.push(SourceType::new(id, SourceTypeKind::Float, size, align));
        Some(id)
    };
    (floats.into_iter())
        .map(|bits| match result {
            Some((id, result_bits)) if result_bits == bits => Some((bits, id)),
            _ => Some((bits, node(bits, types)?)),
        })
        .collect()
}

/// A float result's return: its own type node `id`, read at the low `bits` of its slot.
fn float_return(
    result: RecoveredResult,
    (id, bits): (u32, u32),
) -> Option<(SourceFunctionReturn, Option<SourceLogicalValue>)> {
    let kind = if bits < result.slot().size.checked_mul(8)? {
        SourceCarrierKind::LowBits
    } else {
        SourceCarrierKind::Full
    };
    let logical =
        SourceLogicalValue::new(id, SourceCarrierProjection::new(kind, 0, u64::from(bits)));
    let storage = result.slot();
    Some((SourceFunctionReturn::Register { storage }, Some(logical)))
}

fn mint_recovered_interface_inner(
    recovered: &RecoveredInterface,
    roles: &SourceMachineRoles,
    revision_identity: &[u8],
    convention: r2source::ConventionId,
) -> Option<SourceFunctionInterface> {
    let return_address_storage = roles.return_address_storage()?;
    let stack_pointer_storage = roles.stack_pointer_storage()?;
    if revision_identity.is_empty() {
        return None;
    }

    // One integer type per distinct width the interface actually uses, so the
    // graph describes exactly what is referenced and nothing more. The
    // constructor enforces that literally: a graph carrying a type no logical
    // value names is rejected outright.
    // Every integer is unsigned: its C sign is r2types' to state from the body (D265, RULING 1.7).
    let mut widths: Vec<u32> = Vec::new();
    fn note_bits(widths: &mut Vec<u32>, bits: u32) {
        if !widths.contains(&bits) {
            widths.push(bits);
        }
    }
    // The logical value is typed by what the function read, not by the size of
    // the register the convention put it in; a hole's is its slot's, its basis `Convention`.
    let (parameter_widths, floats) = parameter_widths(recovered, &mut |bits| {
        note_bits(&mut widths, bits);
    })?;
    // The slot's width decides whether the read covers the whole carrier or
    // only its low half, and nothing else. It names no logical value, so it
    // must not put a type in the graph: an `int` parameter arriving in a
    // sixty-four-bit register is read as thirty-two bits, and registering the
    // carrier's width added a type nothing referenced and made the constructor
    // reject the interface. The function was then left with no ABI at all --
    // every question about its return kind answering `unavailable`, its return
    // boundary incomplete, and the renderer refusing. That was the largest
    // single refusal cause in the corpus, and it fires for any function taking
    // a parameter narrower than the register that carries it.
    let parameter_slot_widths = recovered
        .parameters()
        .iter()
        .map(|parameter| storage_bits(parameter.location()))
        .chain(
            recovered
                .stack_parameters()
                .iter()
                .map(|parameter| parameter.slot_bytes().checked_mul(8)),
        )
        .collect::<Option<Vec<_>>>()?;
    let result_width = match recovered.result() {
        RecoveredFunctionResult::Register(result) if !result.float() => {
            // A whole vector register is its 128 bits (ROADMAP D1007).
            let bits = match result.observed().size {
                16 => 128,
                _ => storage_bits(result.observed())?,
            };
            note_bits(&mut widths, bits);
            Some(bits)
        }
        // One integer as wide as both halves (doc/adr-language-profile.md, item 1).
        RecoveredFunctionResult::Pair { low, high } => {
            let half = storage_bits(low).filter(|bits| Some(*bits) == storage_bits(high))?;
            let bits = half.checked_mul(2)?;
            note_bits(&mut widths, bits);
            Some(bits)
        }
        _ => None,
    };
    widths.sort_unstable();

    let mut types = widths
        .iter()
        .enumerate()
        .map(|(index, bits)| {
            SourceType::new(
                u32::try_from(index).ok()?,
                SourceTypeKind::UnsignedInteger,
                u64::from(*bits),
                u64::from(*bits),
            )
            .into()
        })
        .collect::<Option<Vec<SourceType>>>()?;
    let float_type = float_type(recovered, &mut types)?;
    let float_ids = float_nodes(floats, float_type, &mut types)?;
    let type_graph = SourceTypeGraph::new(types, []).ok()?;
    let type_id = |bits: u32| -> Option<u32> {
        widths
            .iter()
            .position(|candidate| *candidate == bits)
            .and_then(|index| u32::try_from(index).ok())
    };
    // `Full` where the read is the whole register, `LowBits` where it is the
    // register's low half. The second is what an `int` parameter looks like in
    // a 64-bit argument register, and it is the projection the parameter-fact
    // collector already knows how to narrow.
    let logical = |bits: u32, carrier_bits: u32| -> Option<SourceLogicalValue> {
        let kind = if bits < carrier_bits {
            SourceCarrierKind::LowBits
        } else {
            SourceCarrierKind::Full
        };
        Some(SourceLogicalValue::new(
            type_id(bits)?,
            SourceCarrierProjection::new(kind, 0, u64::from(bits)),
        ))
    };

    let register_count = recovered.parameters().len();
    // Each parameter is at the boundary slot of its location. O(parameters x slots).
    let slot = |location: SourceParameterLocation, class, basis| {
        let (id, _) =
            (recovered.boundary().locations.iter()).find(|(_, at)| at.location == location)?;
        Some(r2source::SourceSlot {
            id: id.0,
            class,
            basis,
        })
    };
    let parameters = recovered
        .parameters()
        .iter()
        .enumerate()
        .map(|(index, parameter)| {
            let slotted = SourceParameterLocation::Register(parameter.slot());
            Some(SourceAbiParameterSpec::new(
                u32::try_from(index).ok()?,
                parameter.location(),
                slot(slotted, parameter.class(), parameter.basis())?,
            ))
        })
        .chain(
            recovered
                .stack_parameters()
                .iter()
                .enumerate()
                .map(|(index, parameter)| {
                    let location = SourceParameterLocation::Stack {
                        offset: parameter.offset(),
                        size_bytes: parameter.slot_bytes(),
                        callee_offset: parameter.offset(),
                    };
                    Some(SourceAbiParameterSpec::with_location(
                        u32::try_from(register_count.checked_add(index)?).ok()?,
                        location,
                        slot(location, SlotClass::Stack, parameter.basis())?,
                    ))
                }),
        )
        .collect::<Option<Vec<_>>>()?;
    // A stack parameter is its own slot, declared at the width it was read,
    // as a source would declare `int` in an eight-byte slot.
    let stack_slots = recovered
        .stack_parameters()
        .iter()
        .enumerate()
        .map(|(index, parameter)| {
            Some(SourceStackSlotSpec::new_parameter(
                StackAddressBase::StackPointer,
                stack_pointer_storage,
                parameter.offset(),
                parameter.observed_bytes(),
                u32::try_from(register_count.checked_add(index)?).ok()?,
            ))
        })
        .collect::<Option<Vec<_>>>()?;
    let float_logical = |bits: u32| {
        let (_, id) = float_ids.iter().find(|(width, _)| *width == bits)?;
        Some(SourceLogicalValue::new(
            *id,
            SourceCarrierProjection::new(SourceCarrierKind::Full, 0, u64::from(bits)),
        ))
    };
    let classes = (recovered.parameters().iter())
        .map(|parameter| parameter.class())
        .chain(
            recovered
                .stack_parameters()
                .iter()
                .map(|_| SlotClass::Stack),
        );
    let parameter_logical_values = parameter_widths
        .iter()
        .zip(parameter_slot_widths.iter())
        .zip(classes)
        .map(|((bits, carrier_bits), class)| match class {
            SlotClass::Float => float_logical(*bits).map(Some),
            _ => logical(*bits, *carrier_bits).map(Some),
        })
        .collect::<Option<Vec<_>>>()?;
    let (return_kind, return_logical_value) = match (recovered.result(), result_width) {
        (RecoveredFunctionResult::Register(result), Some(bits)) => (
            SourceFunctionReturn::Register {
                storage: result.slot(),
            },
            Some(logical(bits, result.slot().size.checked_mul(8)?)?),
        ),
        (RecoveredFunctionResult::Register(result), None) if result.float() => {
            float_return(result, float_type?)?
        }
        (RecoveredFunctionResult::Pair { low, high }, Some(bits)) => (
            SourceFunctionReturn::Pair { low, high },
            Some(logical(bits, bits)?),
        ),
        // A pair is typed or the interface is not minted: no half of it stands for the whole.
        (RecoveredFunctionResult::Pair { .. }, None) => return None,
        // A body nobody read owns this result, so nothing is claimed for it.
        (RecoveredFunctionResult::Unproven, _) => (SourceFunctionReturn::Unproven, None),
        _ => (SourceFunctionReturn::Void, None),
    };

    // Exact: every stack slot here is a parameter's own, so the roles are
    // complete, which certification requires before it will trust the model.
    let interface = SourceFunctionInterface::new_exact_with_logical_types(
        revision_identity.to_vec(),
        convention,
        parameters,
        return_kind,
        stack_slots,
        parameter_logical_values,
        return_logical_value,
        Some(type_graph),
    )
    .inspect_err(|error| {
        r2il::refusal_evidence!("interface-minting", "constructor rejected it: {error:?}");
    })
    .ok()?
    .with_return_address_storage(return_address_storage)
    .ok()?
    .with_stack_pointer_storage(stack_pointer_storage)
    .ok()?
    // The carriers as the roles spell them: the trusted lift restates every
    // carrier in its own architecture's numbering by looking it up by name,
    // and an interface naming none had both storages cleared there while its
    // stacked return still stood -- a mechanism with no carriers, refused as
    // a conflict with the machine.
    .with_role_register_names(roles.role_register_names())
    .with_types(r2source::Confidence::of(r2source::Basis::CarrierWidth));
    let above = (recovered.result().register())
        .map_or(r2source::SourceAbove::Undefined, |held| held.above());
    let interface = interface.with_result_above(above);
    let interface = if recovered.result_is_return_address() {
        interface.with_body_proven_return_address().ok()?
    } else {
        interface
    };
    let interface = match recovered.security_check {
        true => interface.with_security_check(),
        false => interface,
    };
    with_stacked_return(recovered, interface)
}

/// A stacked return names the slot the call spent, which places the argument area at a call site;
/// a stack parameter without it would be read at the wrong offset, so no interface is minted.
fn with_stacked_return(
    recovered: &RecoveredInterface,
    interface: SourceFunctionInterface,
) -> Option<SourceFunctionInterface> {
    let Some(RecoveredReturnMechanism::Stacked { slot_bytes }) = recovered.return_mechanism()
    else {
        return Some(interface);
    };
    match interface
        .clone()
        .with_exact_stacked_return(0, slot_bytes, slot_bytes, slot_bytes)
    {
        Ok(interface) => Some(interface),
        Err(error) => {
            r2il::refusal_evidence!(
                "interface-minting",
                "the stacked return the body proves is rejected: {error:?}"
            );
            recovered.stack_parameters().is_empty().then_some(interface)
        }
    }
}

/// The lanes of a call to a callee whose result is unproven (D212): what the call states, and the
/// lanes left `Unproven`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallLanes {
    pub(crate) result: SourceCallResult,
    pub(crate) unproven: Vec<CanonicalStorageId>,
}

/// Each lane of `results` at a call to `callee`, default deny: `PassThrough`, `None` or `Unproven`;
/// `Void` needs no `Unproven` lane (doc/adr-call-boundary.md, "S16 as built").
pub(crate) fn call_lanes(
    callee: &SourceFunctionInterface,
    passes: Option<&BTreeSet<CanonicalStorageId>>,
    results: &[CanonicalStorageId],
) -> Option<CallLanes> {
    let carriers = callee.result_carriers()?;
    let passed = |lane| passes.is_some_and(|kept| crate::semantic::covers(kept, lane));
    let integer =
        (!carriers.integer_undefined && !passed(carriers.integer)).then_some(carriers.integer);
    let none = |lane: CanonicalStorageId| {
        carriers.integer_undefined
            && [Some(carriers.integer), carriers.second]
                .into_iter()
                .flatten()
                .any(|held| held.overlaps(lane))
    };
    // A float lane holding only entry bytes and calls' leftovers is no result lane (D458).
    let float = (carriers.float).filter(|float| !passed(*float) && !carriers.float_unwritten);
    let unstated = carriers.hold_no_value() && carriers.float.is_some_and(|float| !passed(float));
    if integer.is_some() && carriers.second.is_some_and(|second| !passed(second)) {
        return None;
    }
    let unproven = |result: SourceCallResult| {
        let stated = |lane: CanonicalStorageId| result.storages().any(|held| held.overlaps(lane));
        let lanes = results.iter().copied().chain(carriers.float);
        (lanes.chain([carriers.integer]))
            .filter(|lane| !stated(*lane) && !passed(*lane) && !none(*lane))
            .collect::<BTreeSet<_>>()
    };
    let result = match (integer, float) {
        // Two written carriers stay one unproven group: no constructor picks one.
        (Some(integer), Some(float)) => SourceCallResult::Unproven { integer, float },
        (Some(lane), None) | (None, Some(lane)) => SourceCallResult::register(lane),
        (None, None) if !results.is_empty() && unproven(SourceCallResult::Void).is_empty() => {
            SourceCallResult::Void
        }
        // An input handed back as found is the caller's own bytes in that register, as stated.
        (None, None) if !carriers.integer_undefined => SourceCallResult::register(carriers.integer),
        // No lane holds a value the callee states: the call keeps its contract and states none.
        (None, None) if unstated => SourceCallResult::Unstated {
            carrier: carriers.integer,
        },
        (None, None) => return None,
    };
    Some(CallLanes {
        result,
        unproven: unproven(result).into_iter().collect(),
    })
}

/// The storages of the convention's result lanes; none without a model.
pub(crate) fn convention_results(
    model: Option<&r2source::ConventionModel>,
) -> Vec<CanonicalStorageId> {
    (model.into_iter())
        .flat_map(|model| model.results.iter().map(|lane| lane.storage))
        .collect()
}

/// Mint a call-site interface from an interface recovered for the callee.
///
/// radare2 reports a prototype for a call only when it has one. For a local
/// function it usually has none: it correctly declines to assert a return type
/// it never inferred, and the snapshot carries that absence faithfully. The
/// call site is then left with no interface at all, its boundary never
/// completes, and every use of the call's result in the caller is refused.
///
/// But the callee's body arrives in the same capture, and its interface is
/// already recovered from its own SSA by `recover_interface` -- which is a
/// stronger fact than a prototype, because it is derived from the code rather
/// than declared about it. So where the source names no prototype and we hold
/// the callee, the call site is described from what the callee does.
///
/// The carriers come from the callee; the identity, revision and convention
/// come from the call site, so the result is indistinguishable from a
/// source-supplied interface to everything downstream and passes the same
/// admission gates.
pub fn mint_recovered_call_site_interface(
    callee: &SourceFunctionInterface,
    passes: Option<&BTreeSet<CanonicalStorageId>>,
    results: &[CanonicalStorageId],
    identity: SourceCallSiteIdentity,
    revision_identity: &[u8],
) -> Option<SourceCallSiteInterface> {
    // A stack parameter is named from the callee's entry stack pointer; the
    // call site names the same slot from its own stack pointer before the
    // transfer spends the return-address slot the callee's mechanism states.
    if !callee.arity().is_exact() {
        r2il::refusal_evidence!(
            "call-site-minting",
            "the callee reads an argument slot past its {} parameters, so its arity is no call's contract",
            callee.parameters().len()
        );
        return None;
    }
    let arguments = (callee.parameters().iter())
        .map(|parameter| {
            let location = callee.at_call_site(parameter.location())?;
            Some(SourceCallArgumentSpec::with_location(
                parameter.index(),
                location,
            ))
        })
        .collect::<Option<Vec<_>>>()?;
    // One result per callee at every call (D62): a call that does not read the high half of a pair
    // reads the low half; an unproven result with one carrier is that register.
    let result = match callee.return_kind() {
        SourceFunctionReturn::Void => SourceCallResult::Void,
        // The callee's width is complete: its declaration's, or its body's on every return.
        SourceFunctionReturn::Register { storage } => SourceCallResult::Register {
            storage,
            width: (callee.result_width()).unwrap_or(SourceResultWidth::whole(storage)),
        },
        SourceFunctionReturn::Pair { low, high } => SourceCallResult::Pair { low, high },
        SourceFunctionReturn::Unproven => match (
            callee.unstated_carrier(),
            call_lanes(callee, passes, results),
        ) {
            (Some(carrier), _) => SourceCallResult::Unstated { carrier },
            (None, Some(lanes)) => lanes.result,
            (None, None) => {
                r2il::refusal_evidence!(
                    "call-site-minting",
                    "the callee's result is unproven ({:?}), so its body describes no call contract",
                    callee.result_carriers()
                );
                return None;
            }
        },
    };
    let interface = SourceCallSiteInterface::new(
        revision_identity.to_vec(),
        identity,
        true,
        callee.convention(),
        arguments,
        callee.is_variadic(),
        result,
    )
    .and_then(|interface| interface.with_exact_callee_interface(callee.clone()))
    .ok()?;
    // The format the declaration names counts the tail at each call, else the one the callee's
    // body forwards; without either, a variadic call's tail is residualized, never dropped.
    match (
        callee.declared_format_parameter(),
        callee.body_proven_format_parameter(),
    ) {
        (Some(index), _) => interface.with_radare2_format_parameter(index).ok(),
        (None, Some(index)) => interface.with_body_proven_format_parameter(index).ok(),
        (None, None) => Some(interface),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, Varnode};
    use r2source::SourceCallSiteInterfaceError;

    use super::*;

    const AAPCS64: r2source::ConventionId = r2source::ConventionId::Aapcs64;

    /// Memory gives back a load's value or a user operation's, and takes a store's operands or a
    /// user operation's; a call's are its boundary's to state, and a sum touches none (D694).
    #[test]
    fn memory_takes_and_gives_back_what_the_table_places() {
        use crate::{SSAOp, ValueId as V};
        let (ram, user) = (SpaceId::Ram, vec![V(0)]);
        let cases = [
            (
                SSAOp::Load {
                    dst: V(2),
                    space: ram,
                    addr: V(0),
                    ordering: r2il::AccessOrdering::Plain,
                },
                (true, false),
            ),
            (
                SSAOp::Store {
                    space: ram,
                    addr: V(0),
                    val: V(1),
                    ordering: r2il::AccessOrdering::Plain,
                },
                (false, true),
            ),
            (
                SSAOp::CallOther {
                    output: Some(V(2)),
                    userop: 7,
                    inputs: user,
                },
                (true, true),
            ),
            (
                SSAOp::Call {
                    target: V(0),
                    instruction: None,
                },
                (false, false),
            ),
            (
                SSAOp::IntAdd {
                    dst: V(2),
                    a: V(0),
                    b: V(1),
                },
                (false, false),
            ),
        ];
        for (op, expected) in cases {
            assert_eq!((from_memory(&op), to_memory(&op)), expected, "{op:?}");
        }
    }

    fn arch() -> crate::Arch {
        crate::Arch::new(arch_spec())
    }

    fn arch_spec() -> ArchSpec {
        let mut arch = ArchSpec::new("aarch64");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("x0", 0, 8));
        arch.add_register(RegisterDef::new("w0", 0, 4));
        arch.add_register(RegisterDef::new("x1", 8, 8));
        arch.add_register(RegisterDef::new("x2", 16, 8));
        arch
    }

    fn register(offset: u64, size: u32) -> CanonicalStorageId {
        CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size,
        }
    }

    /// Recovery under a context, over a function prepared and never sealed,
    /// with the prep facts its preparation gives it.
    fn recover_in_context(
        function: &SSAFunction,
        context: &crate::SourceMachineContext,
    ) -> Option<RecoveredInterface> {
        recover_under(function, context, &candidates())
    }

    fn recover_under(
        function: &SSAFunction,
        context: &crate::SourceMachineContext,
        model: &ConventionModel,
    ) -> Option<RecoveredInterface> {
        let provisional = function.prep_facts_for_test();
        let prefix = crate::semantic::StaticPrefix::collect(
            function,
            Some(context),
            (Some(&provisional.facts), &provisional.graph),
            &crate::control::UncheckedSsaWorkControl,
        )
        .expect("an unchecked control never stops");
        recover_interface_with_context(
            function,
            (&provisional, &prefix),
            model,
            context,
            Stated::default(),
        )
        .expect("settles")
    }

    fn candidate_model() -> r2source::convention::testing::Model {
        r2source::convention::testing::model(AAPCS64)
            .arguments(
                r2source::convention::SlotClass::Integer,
                [register(0, 8), register(8, 8), register(16, 8)],
            )
            .result(r2source::convention::SlotClass::Integer, register(0, 8))
    }

    fn candidates() -> std::sync::Arc<ConventionModel> {
        candidate_model().build()
    }

    fn recovered(mut block: R2ILBlock) -> RecoveredInterface {
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        recovered_over(&[block])
    }

    fn recovered_over(blocks: &[R2ILBlock]) -> RecoveredInterface {
        let arch = arch();
        let func = SSAFunction::from_blocks_with_arch(blocks, Some(&arch)).expect("ssa");
        recover_interface(&func, &candidates()).expect("recovery")
    }

    /// Blocks of `ops`, each of four bytes, from 0x1000.
    fn blocks_of(ops: &[Vec<R2ILOp>]) -> Vec<R2ILBlock> {
        let blocks = ops.iter().enumerate().map(|(at, ops)| {
            let mut block = R2ILBlock::new(0x1000 + 4 * at as u64, 4);
            ops.iter().cloned().for_each(|op| block.push(op));
            block
        });
        blocks.collect()
    }

    /// The graph of blocks of `ops`, its outputs, and what each value carries of x0 to x2: x2 is read
    /// by the body, and the outputs at `area` are area reads.
    fn dependents_in(
        blocks: &[Vec<R2ILOp>],
        area: &[usize],
    ) -> (SsaGraph, Vec<crate::ValueId>, Dependents) {
        let mut blocks = blocks_of(blocks);
        let last = blocks.last_mut().expect("a block");
        last.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let function = SSAFunction::from_blocks_with_arch(&blocks, Some(&arch())).expect("ssa");
        let graph = SsaGraph::from_function(&function);
        let outputs = (graph.insts.iter())
            .filter_map(|inst| inst.output)
            .collect::<Vec<_>>();
        let registers = [0, 8, 16].map(|offset| (SlotClass::Integer, register(offset, 8)));
        let read = SlotUse::Read {
            bytes: crate::site_boundary::ByteMask::low(8),
        };
        let uses = [SlotUse::Unread, SlotUse::Unread, read];
        let area = area.iter().map(|at| outputs[*at]).collect::<Vec<_>>();
        let dependents = dependents_of(&graph, (&registers, &uses), &area);
        (graph, outputs, dependents)
    }

    /// The bits of `bytes` in a value of `size` bytes.
    fn bits_of(bytes: crate::bytes::ByteMask, size: u32) -> u64 {
        match bytes.intersection(crate::bytes::ByteMask::whole(size)) {
            crate::bytes::ByteMask::Bytes(bits) => bits,
            crate::bytes::ByteMask::All => panic!("a value of {size} bytes"),
        }
    }

    /// Each output of blocks of `ops`, with the feeds it carries and the bytes of it that hold them.
    fn carried(blocks: &[Vec<R2ILOp>], area: &[usize]) -> Vec<Vec<(usize, u64)>> {
        use crate::dense::DenseId;
        let (graph, outputs, dependents) = dependents_in(blocks, area);
        let held = |value: &crate::ValueId| {
            let size = graph.var(*value).size;
            (dependents[*value].0.iter())
                .map(|(feed, bytes)| (feed.index(), bits_of(*bytes, size)))
                .collect()
        };
        outputs.iter().map(held).collect()
    }

    fn copy(dst: Varnode, src: Varnode) -> R2ILOp {
        R2ILOp::Copy { dst, src }
    }

    fn half(dst: Varnode, src: Varnode, offset: u32) -> R2ILOp {
        R2ILOp::Subpiece { dst, src, offset }
    }

    fn joined(dst: Varnode, hi: Varnode, lo: Varnode) -> R2ILOp {
        R2ILOp::Piece { dst, hi, lo }
    }

    fn load(dst: Varnode, addr: Varnode) -> R2ILOp {
        R2ILOp::Load {
            dst,
            space: r2il::SpaceId::Ram,
            addr,
            ordering: r2il::AccessOrdering::Plain,
        }
    }

    fn store(addr: Varnode, val: Varnode) -> R2ILOp {
        R2ILOp::Store {
            space: r2il::SpaceId::Ram,
            addr,
            val,
            ordering: r2il::AccessOrdering::Plain,
        }
    }

    /// Two halves put together hold each entry value in its own half, whichever half is followed
    /// first; `x ^ x` holds none, nor does a copy of a slot the body reads.
    #[test]
    fn an_entry_value_is_carried_by_the_bytes_that_hold_it() {
        let (reg, unique) = (Varnode::register, Varnode::unique);
        let (low, high, both) = (unique(0x10, 4), unique(0x20, 4), unique(0x30, 8));
        let mixed = vec![
            half(low.clone(), reg(0, 8), 0),
            half(high.clone(), reg(8, 8), 4),
            joined(both.clone(), high.clone(), low.clone()),
            R2ILOp::IntXor {
                dst: unique(0x40, 8),
                a: both.clone(),
                b: both.clone(),
            },
            copy(unique(0x50, 8), reg(16, 8)),
        ];
        let expected = [
            vec![(0, 0x0f)],
            vec![(1, 0x0f)],
            vec![(0, 0x0f), (1, 0xf0)],
            vec![],
            vec![],
        ];
        assert_eq!(carried(&[mixed], &[]), expected);
        // The second half to arrive reaches the copy as the first did.
        let swapped = vec![
            half(low.clone(), reg(0, 8), 0),
            half(high.clone(), reg(0, 8), 4),
            joined(both.clone(), low, high),
            copy(unique(0x40, 8), both),
        ];
        let whole = vec![(0, 0xff)];
        assert_eq!(
            carried(&[swapped], &[]),
            [vec![(0, 0x0f)], vec![(0, 0x0f)], whole.clone(), whole]
        );
    }

    /// A merge holds what each arm holds, in the arm's bytes.
    #[test]
    fn a_merge_carries_each_arm_in_its_own_bytes() {
        let (reg, unique) = (Varnode::register, Varnode::unique);
        let zero = || Varnode::constant(0, 4);
        let past = R2ILOp::CBranch {
            target: Varnode::constant(0x1008, 8),
            cond: reg(16, 1),
        };
        let blocks = [
            vec![
                half(unique(0x10, 4), reg(0, 8), 0),
                joined(reg(24, 8), zero(), unique(0x10, 4)),
                past,
            ],
            vec![
                half(unique(0x20, 4), reg(8, 8), 0),
                joined(reg(24, 8), unique(0x20, 4), zero()),
            ],
            vec![copy(reg(32, 8), reg(24, 8))],
        ];
        let merged = vec![(0, 0x0f), (1, 0xf0)];
        let found = carried(&blocks, &[]);
        assert_eq!(found.last(), Some(&merged), "{found:x?}");
    }

    /// Past the three slots come the area reads in order, then what memory gives back.
    #[test]
    fn an_area_read_and_a_load_are_feeds_past_the_slots() {
        let unique = Varnode::unique;
        let at = |addr| Varnode::constant(addr, 8);
        let loads = [0x10, 0x20, 0x30].map(|dst| load(unique(dst, 8), at(0x9000 + dst)));
        let found = carried(&[loads.to_vec()], &[0, 1]);
        let memory = (5, 0xff);
        assert_eq!(
            found,
            [
                vec![(3, 0xff), memory],
                vec![(4, 0xff), memory],
                vec![memory]
            ]
        );
    }

    /// A slot whose entry value goes to memory may come back in any load; an area read or a loaded
    /// value stored there is no slot, and one the body reads anyway is already a parameter.
    #[test]
    fn a_slot_stored_to_memory_may_come_back_in_a_load() {
        let at = |addr| Varnode::constant(addr, 8);
        let (loaded, moved) = (Varnode::unique(0x10, 8), Varnode::unique(0x20, 8));
        let ops = vec![
            load(loaded.clone(), at(0x9000)),
            copy(moved.clone(), Varnode::register(0, 8)),
            store(at(0x9100), loaded),
            store(at(0x9200), moved),
            store(at(0x9300), Varnode::register(16, 8)),
        ];
        let (graph, _, dependents) = dependents_in(&[ops], &[0]);
        let opaque = written_to_memory(&graph, Some(&dependents), 3);
        assert_eq!(slots(&opaque), [0]);
    }

    /// `movzx edi, sil; mov dil, 5; sub rsp, 8; call g; add rsp, 8; ret`.
    const LOW_BYTE_OVER: &[u8] = &[
        0x40, 0x0f, 0xb6, 0xfe, 0x40, 0xb7, 0x05, 0x48, 0x83, 0xec, 0x08, 0xe8, 0xf0, 0x0f, 0x00,
        0x00, 0x48, 0x83, 0xc4, 0x08, 0xc3,
    ];
    /// `mov edi, esi; mov di, 5; sub rsp, 8; call g; add rsp, 8; ret`.
    const LOW_HALF_OVER: &[u8] = &[
        0x89, 0xf7, 0x66, 0xbf, 0x05, 0x00, 0x48, 0x83, 0xec, 0x08, 0xe8, 0xf1, 0x0f, 0x00, 0x00,
        0x48, 0x83, 0xc4, 0x08, 0xc3,
    ];
    /// `push rbx; movhps xmm0, [r10]; call g; pop rbx; ret`.
    const KEPT_BELOW: &[u8] = &[
        0x53, 0x41, 0x0f, 0x16, 0x02, 0xe8, 0xf6, 0x0f, 0x00, 0x00, 0x5b, 0xc3,
    ];
    /// `push rbx; movsd xmm3, [r10]; unpcklpd xmm3, xmm0; movaps xmm0, xmm3; call g; pop rbx; ret`.
    const MOVED_ABOVE: &[u8] = &[
        0x53, 0xf2, 0x41, 0x0f, 0x10, 0x1a, 0x66, 0x0f, 0x14, 0xd8, 0x0f, 0x28, 0xc3, 0xe8, 0xee,
        0x0f, 0x00, 0x00, 0x5b, 0xc3,
    ];
    /// `push rbx; unpcklpd xmm1, xmm0; movapd xmm0, xmm1; call g; pop rbx; ret`.
    const SWAPPED_HALVES: &[u8] = &[
        0x53, 0x66, 0x0f, 0x14, 0xc8, 0x66, 0x0f, 0x28, 0xc1, 0xe8, 0xf2, 0x0f, 0x00, 0x00, 0x5b,
        0xc3,
    ];
    /// `sub rsp, 24; mov rdi, rsi; mov rsi, [r10]; mov [rsp], rdx; mov [rsp + 8], rsi; call g;
    /// add rsp, 24; ret`.
    const EACH_SLOT: &[u8] = &[
        0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0xf7, 0x49, 0x8b, 0x32, 0x48, 0x89, 0x14, 0x24, 0x48,
        0x89, 0x74, 0x24, 0x08, 0xe8, 0xe8, 0x0f, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x18, 0xc3,
    ];

    /// The skeleton of x86-64 `code` at 0x1000 that calls `g`, a walked body with no statement. The
    /// slots are rdi, rsi, rdx, then the low halves of xmm0 and xmm1.
    fn calling_a_walked_body(code: &[u8]) -> std::sync::Arc<crate::arity::AritySkeleton> {
        const G: u64 = 0x2000;
        let machine = r2sleigh_lift::embedded_machine("x86-64").expect("an x86-64 machine");
        let (mut blocks, mut offset) = (Vec::new(), 0);
        while offset < code.len() {
            let mut window = code[offset..].to_vec();
            window.resize(window.len().max(16), 0);
            let at = 0x1000 + offset as u64;
            let mut block = machine.disasm.lift(&window, at).expect("a lift");
            (0..block.ops.len()).for_each(|op| block.stamp_instruction(op, at));
            offset += block.size as usize;
            blocks.push(block);
        }
        let storage = |name: &str| {
            let found = machine.arch.get_register(name).expect("a register");
            register(found.offset, found.size)
        };
        let model = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
            .arguments(SlotClass::Integer, ["RDI", "RSI", "RDX"].map(storage))
            .arguments(SlotClass::Float, ["XMM0_Qa", "XMM1_Qa"].map(storage))
            .result(SlotClass::Integer, storage("RAX"))
            .preserved(["RSP", "RBX"].map(storage))
            .killed(["RAX", "RDI", "RSI", "RDX", "R10", "XMM0", "XMM1"].map(storage))
            .stack(0, 8);
        let arch = crate::Arch::new(std::sync::Arc::clone(&machine.arch));
        let roles =
            SourceMachineRoles::new(Some(storage("RIP")), Some(storage("RSP"))).expect("roles");
        // A body that ends in a jump to `g` leaves by a tail transfer there.
        let tails = blocks.iter().flat_map(|block| {
            block.ops.iter().filter_map(|op| match op {
                R2ILOp::Branch { target } => Some(SourceCallSiteIdentity::new(
                    block.addr,
                    CanonicalStorageId::from_varnode(target),
                )),
                _ => None,
            })
        });
        let mut context = crate::SourceMachineContext::from_blocks_with_interfaces_and_tail_calls(
            &blocks,
            Some(&arch),
            None,
            roles,
            Some(model.clone().conventions()),
            Vec::new(),
            tails.collect(),
        );
        context.set_walked_callees(BTreeMap::from([(G, None)]));
        let function =
            SSAFunction::for_decompile_under(&blocks, Some(&arch), &context).expect("ssa");
        let recovered =
            recover_under(&function, &context, &model.build()).expect("contextual recovery");
        recovered.boundary.skeleton.expect("a skeleton")
    }

    fn slots(set: &crate::dense::IdSet<crate::body_boundary::SlotId>) -> Vec<usize> {
        set.iter().map(crate::dense::DenseId::index).collect()
    }

    /// `movsd xmm1, [rdi]; movlhps xmm1, xmm0; movaps xmm0, xmm1; jmp g`.
    const TAIL_ABOVE: &[u8] = &[
        0xf2, 0x0f, 0x10, 0x0f, 0x0f, 0x16, 0xc8, 0x0f, 0x28, 0xc1, 0xe9, 0xf1, 0x0f, 0x00, 0x00,
    ];
    /// `movlhps xmm1, xmm0; movaps xmm0, xmm1; movlpd xmm0, [rdi]; jmp g`: the slot is written last.
    const TAIL_LOW_LAST: &[u8] = &[
        0x0f, 0x16, 0xc8, 0x0f, 0x28, 0xc1, 0x66, 0x0f, 0x12, 0x07, 0xe9, 0xf1, 0x0f, 0x00, 0x00,
    ];
    /// `movsd xmm0, [rdi]; jmp g`.
    const TAIL_LOADED: &[u8] = &[0xf2, 0x0f, 0x10, 0x07, 0xe9, 0xf7, 0x0f, 0x00, 0x00];

    /// The statement of a callee that reads `slot` of `slots` and nothing else.
    fn reading_one(slots: usize, slot: usize) -> crate::arity::CalleeArity {
        let slot = crate::dense::DenseId::from_index(slot);
        let mut callee = crate::arity::CalleeArity::nothing(slots);
        callee.reads.insert(slot);
        callee.homes.insert(slot);
        callee.may_read.as_mut().expect("a list").insert(slot);
        callee
    }

    /// The slots `settled` proves read, and whether its floor names bytes above a slot.
    fn read_and_above(settled: &crate::arity::Settled) -> (Vec<usize>, bool) {
        let read = (0..settled.uses.len()).filter(|at| settled.uses[*at].proves());
        let mut causes = settled.floor.iter().flat_map(|floor| floor.causes());
        let above = |cause| matches!(cause, &r2source::SourceFloorCause::HandedAbove(_));
        (read.collect(), causes.any(above))
    }

    /// `push rbx; mov rbx, rdi; call g; test rax, rax; je 1f; call g; 1: mov rdi, rbx`, then
    /// `call g; pop rbx; ret`.
    const DESTROYED: &[u8] = &[
        0x53, 0x48, 0x89, 0xfb, 0xe8, 0xf7, 0x0f, 0x00, 0x00, 0x48, 0x85, 0xc0, 0x74, 0x05, 0xe8,
        0xed, 0x0f, 0x00, 0x00, 0x48, 0x89, 0xdf, 0xe8, 0xe5, 0x0f, 0x00, 0x00, 0x5b, 0xc3,
    ];
    /// The same, then `pop rbx; jmp g`.
    const DESTROYED_TAIL: &[u8] = &[
        0x53, 0x48, 0x89, 0xfb, 0xe8, 0xf7, 0x0f, 0x00, 0x00, 0x48, 0x85, 0xc0, 0x74, 0x05, 0xe8,
        0xed, 0x0f, 0x00, 0x00, 0x48, 0x89, 0xdf, 0x5b, 0xe9, 0xe4, 0x0f, 0x00, 0x00,
    ];

    /// What two calls left of a register meets at a merge and holds no entry value: neither a call
    /// nor a tail transfer after it hands one on above a slot.
    #[test]
    fn a_register_a_call_destroyed_hands_nothing_on_above_its_slot() {
        for (name, code, tail) in [("call", DESTROYED, false), ("tail", DESTROYED_TAIL, true)] {
            let skeleton = calling_a_walked_body(code);
            let [_, _, column] = &*skeleton.columns else {
                panic!("{name}: three calls: {:?}", skeleton.columns);
            };
            assert_eq!(column.tail, tail, "{name}");
            assert_eq!(slots(&column.feeds[0]), [0], "{name}");
            assert!(column.above.is_empty(), "{name}: {:?}", column.above);
        }
    }

    /// xmm0's entry stands above the slot of xmm0, and a callee that reads xmm1 alone never meets it.
    #[test]
    fn bytes_above_a_slot_the_callee_does_not_read_are_no_floor() {
        let skeleton = calling_a_walked_body(MOVED_ABOVE);
        assert_eq!(slots(&skeleton.columns[0].above[3]), [3]);
        for (slot, floor) in [(3, true), (4, false)] {
            let callee = reading_one(skeleton.uses.len(), slot);
            let settled = crate::arity::settle(&skeleton, &|_| Some(callee.clone()));
            assert_eq!(read_and_above(&settled).1, floor, "{slot}");
        }
    }

    /// A program of one to six blocks: each writes up to three registers, whole, in part or across
    /// two slots, or calls, and ends in a conditional branch; `seed` decides all of it.
    fn drawn_graph(seed: u64) -> SsaGraph {
        const WRITES: [(u64, u32); 10] = [
            (0x00, 16),
            (0x00, 8),
            (0x00, 4),
            (0x08, 8),
            (0x04, 8),
            (0x20, 8),
            (0x20, 2),
            (0x40, 8),
            (0x48, 8),
            (0x40, 16),
        ];
        let mut state = seed;
        let mut draw = |below: u64| {
            state = (state.wrapping_mul(6_364_136_223_846_793_005))
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % below
        };
        let write = |(offset, size): &(u64, u32)| R2ILOp::Copy {
            dst: Varnode::register(*offset, *size),
            src: Varnode::constant(seed, *size),
        };
        let target = Varnode::ram(0x5000, 8);
        let call = R2ILOp::Call { target };
        let step = |choice: u64| WRITES.get(choice as usize).map_or(call.clone(), write);
        let count = 1 + draw(6);
        let at = |block: u64| 0x1000 + 4 * block;
        let blocks = (0..count).map(|index| {
            let mut block = R2ILBlock::new(at(index), 4);
            (0..draw(4)).for_each(|_| block.push(step(draw(WRITES.len() as u64 + 1))));
            let target = Varnode::ram(at(draw(count)), 8);
            block.push(R2ILOp::CBranch {
                target,
                cond: Varnode::register(0x200, 1),
            });
            block
        });
        let mut blocks = blocks.collect::<Vec<_>>();
        let mut last = R2ILBlock::new(at(count), 4);
        last.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        blocks.push(last);
        let boundary = crate::rename::CallBoundaryConfig {
            clobbered: vec![register(0x00, 16), register(0x20, 8)],
            ..Default::default()
        };
        let function = SSAFunction::from_blocks_raw_with_policy_and_control(
            crate::cfg::CFG::from_blocks(&blocks).expect("a graph"),
            None,
            Some(&boundary),
            &[],
            &crate::control::UncheckedSsaWorkControl,
        );
        SsaGraph::from_function(&function.expect("raw SSA"))
    }

    /// The definition itself: some path runs on from `write` to `at`, and no write on it covers `slot`.
    fn runs_on_to(
        graph: &SsaGraph,
        write: crate::InstId,
        at: crate::InstId,
        slot: CanonicalStorageId,
    ) -> bool {
        let covers = |inst: &crate::InstId| {
            let written = graph.written_storage(graph.inst(*inst).expect("an instruction"));
            let end = |storage: CanonicalStorageId| storage.offset + u64::from(storage.size);
            written.is_some_and(|over| over.offset <= slot.offset && end(slot) <= end(over))
        };
        let home = &graph.blocks[graph.inst(write).expect("a write").block.0 as usize];
        let after = home.insts.iter().position(|inst| *inst == write);
        let mut entered = BTreeSet::new();
        let mut paths = vec![(home, after.expect("its place") + 1)];
        while let Some((block, from)) = paths.pop() {
            let mut rest = block.insts[from..].iter();
            let Some(end) = rest.find(|inst| **inst == at || covers(inst)) else {
                let next = block.successors.iter();
                let next = next.filter(|next| entered.insert(**next));
                paths.extend(next.map(|next| (&graph.blocks[next.0 as usize], 0)));
                continue;
            };
            if *end == at {
                return true;
            }
        }
        false
    }

    /// The instructions whose write over one of `registers` the definition lets reach `at`.
    fn writes_reaching(
        graph: &SsaGraph,
        registers: &[(SlotClass, CanonicalStorageId)],
        at: crate::InstId,
    ) -> Vec<crate::InstId> {
        let insts = (graph.blocks.iter()).flat_map(|block| block.insts.iter().copied());
        let reaches = |write: &crate::InstId| {
            let storage = graph
                .inst(*write)
                .and_then(|inst| graph.written_storage(inst));
            let mut over = (registers.iter().map(|(_, slot)| *slot))
                .filter(|slot| storage.is_some_and(|storage| storage.overlaps(*slot)));
            over.any(|slot| runs_on_to(graph, *write, at, slot))
        };
        insts.filter(reaches).collect()
    }

    /// The backward walk finds the writes the definition names, at every instruction of 400 drawn graphs.
    #[test]
    fn the_walk_back_finds_every_write_a_path_leads_on_from() {
        let registers = [0x00, 0x20, 0x44].map(|offset| (SlotClass::Integer, register(offset, 8)));
        let (mut parts, mut clobbers, mut round) = (0, 0, 0);
        let graphs = (0..400).map(|seed| {
            let graph = drawn_graph(seed);
            let writes = super::slot_writes(&graph, &registers);
            (graph, writes)
        });
        let graphs = graphs.collect::<Vec<_>>();
        let ends = graphs.iter().flat_map(|(graph, writes)| {
            let ops = (graph.blocks.iter()).flat_map(|block| graph.op_insts(block.id));
            ops.map(move |at| (graph, writes, *at))
        });
        for (graph, writes, at) in ends {
            let mut named = BTreeSet::new();
            for write in writes_reaching(graph, &registers, at) {
                let inst = graph.inst(write).expect("a write");
                let storage = graph.written_storage(inst).expect("its register");
                named.insert((inst.output.expect("its value"), storage));
                parts += usize::from(storage.size < 8);
                round += usize::from(write == at);
                let op = graph.op(write);
                clobbers += usize::from(matches!(op, Some(crate::SSAOp::CallDefine { .. })));
            }
            let found = super::definitions_reaching(graph, &registers, writes, at);
            let found = found.into_iter().collect::<BTreeSet<_>>();
            assert_eq!(found, named, "at {at:?} of {:?}", graph.blocks);
        }
        let seen = [parts, clobbers, round];
        assert!(seen.iter().all(|seen| *seen > 100), "{seen:?}");
    }

    /// A tail transfer mints no `CallUse`, and still states what stands above a slot as a call does.
    #[test]
    fn a_tail_transfer_hands_on_what_stands_above_its_slot() {
        for (name, code, over) in [
            ("above", TAIL_ABOVE, vec![3]),
            ("low half last", TAIL_LOW_LAST, vec![3]),
            ("loaded", TAIL_LOADED, vec![]),
        ] {
            let skeleton = calling_a_walked_body(code);
            let column = &skeleton.columns[0];
            assert!(column.tail, "{name}");
            assert_eq!(slots(&column.feeds[3]), [0usize; 0], "{name}");
            assert_eq!(column.above.get(3).map_or(vec![], slots), over, "{name}");
            let callee = reading_one(skeleton.uses.len(), 3);
            let settled = crate::arity::settle(&skeleton, &|_| Some(callee.clone()));
            let (read, above) = read_and_above(&settled);
            assert!(!read.contains(&3), "{name}: {read:?}");
            assert_eq!(above, !over.is_empty(), "{name}");
        }
    }

    /// `g` reads one slot. An entry value in the bytes of that slot is read; one in the register
    /// above it makes the list a floor. A1 refuses the list without either, and else asks for none.
    #[test]
    fn an_entry_value_in_or_above_the_slot_a_callee_reads() {
        use crate::body_boundary::SlotId;
        use crate::dense::DenseId;
        for (name, code, slot, fed, over) in [
            ("low byte over", LOW_BYTE_OVER, 0, vec![], vec![]),
            ("low half over", LOW_HALF_OVER, 0, vec![1], vec![]),
            ("kept below", KEPT_BELOW, 3, vec![3], vec![]),
            ("moved above", MOVED_ABOVE, 3, vec![], vec![3]),
        ] {
            let skeleton = calling_a_walked_body(code);
            let column = &skeleton.columns[0];
            assert_eq!(slots(&column.feeds[slot]), fed, "{name}");
            assert_eq!(column.above.get(slot).map_or(vec![], slots), over, "{name}");

            let callee = reading_one(skeleton.uses.len(), slot);
            let statement = |_| Some(callee.clone());
            let settled = crate::arity::settle(&skeleton, &statement);
            assert_eq!(
                read_and_above(&settled),
                (fed.clone(), !over.is_empty()),
                "{name}"
            );
            let found = |settled: &crate::arity::Settled| {
                let found = crate::arity::uncontained(&skeleton, settled, &statement)?;
                let handed = found.handed.into_iter().map(|(_, slots)| slots);
                Some(handed.collect::<Vec<_>>())
            };
            let witnessed = |lost: Vec<Vec<usize>>| crate::arity::WITNESS.then_some(lost);
            assert_eq!(found(&settled), witnessed(vec![]), "{name}");
            for lost in fed.into_iter().chain(over) {
                let mut settled = settled.clone();
                settled.may_read.remove(SlotId::from_index(lost));
                assert_eq!(found(&settled), witnessed(vec![vec![lost]]), "{name}");
            }
        }
    }

    /// The low half of xmm0 is xmm1's entry value. It is lost on the way to the call, also before
    /// D970: this test fails until that is mended.
    #[test]
    #[should_panic(expected = "xmm1's entry value stands in the slot of xmm0")]
    fn an_entry_value_beside_a_written_half_is_lost() {
        let skeleton = calling_a_walked_body(SWAPPED_HALVES);
        let fed = slots(&skeleton.columns[0].feeds[3]);
        assert_eq!(fed, [4], "xmm1's entry value stands in the slot of xmm0");
    }

    /// The call finds rsi's entry in rdi, a loaded value in rsi and in the second stack slot, and
    /// rdx's entry in rdx and in the first stack slot. An untouched xmm entry is no `CallUse`.
    #[test]
    fn a_walked_call_states_what_each_slot_carries() {
        let skeleton = calling_a_walked_body(EACH_SLOT);
        let [column] = &*skeleton.columns else {
            panic!("one call: {:?}", skeleton.columns);
        };
        let feeds = column.feeds.iter().map(slots).collect::<Vec<_>>();
        assert_eq!(feeds, [vec![1], vec![], vec![2], vec![3], vec![4]]);
        assert_eq!(slots(&column.loaded), [1]);
        let homes = (column.stack.iter())
            .map(|home| (home.offset, slots(&home.feeds), home.loaded))
            .collect::<Vec<_>>();
        let uses = &skeleton.uses;
        assert_eq!(homes, [(0, vec![2], false), (8, vec![], true)], "{uses:?}");
        let handed = (column.handed.iter().flatten())
            .map(|entry| (entry.slot, slots(&entry.entries)))
            .collect::<Vec<_>>();
        assert_eq!(handed, [(2, vec![2]), (0, vec![1])]);
    }

    /// `x0 = x1 + 1; ret`: x1 is read whether the closed world decides nothing, a read or a cited
    /// `void`. The observation is free of the result decision (D734).
    #[test]
    fn a_result_decision_moves_no_parameter() {
        let mut block = R2ILBlock::new(0x1000, 8);
        block.push(R2ILOp::IntAdd {
            dst: Varnode::register(0, 8),
            a: Varnode::register(8, 8),
            b: Varnode::constant(1, 8),
        });
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let func = SSAFunction::from_blocks_with_arch(&[block], Some(&arch())).expect("ssa");
        let slots = candidates();
        let parameters = |closed| {
            let stated = Stated {
                closed,
                ..Stated::default()
            };
            let recovered = recover_interface_inner(&func, None, &slots, None, stated)
                .expect("settles")
                .expect("recovery");
            (recovered.parameters().iter())
                .map(RecoveredParameter::slot)
                .collect::<Vec<_>>()
        };
        let slot = r2source::SourceSlotOrigin {
            import: 0x2000,
            parameter: 0,
        };
        let alone = parameters(None);
        assert_eq!(alone, [register(0, 8), register(8, 8)]);
        let read = r2source::SourceReadLanes::Integer;
        for decided in [
            r2source::SourceClosedResult::Read(read),
            r2source::SourceClosedResult::DeclaredVoid(slot),
            r2source::SourceClosedResult::Unread,
        ] {
            assert_eq!(parameters(Some(decided)), alone, "{decided:?}");
        }
    }

    /// `x0 = x1 + 1; q0 = 0; ret` writes both result registers: alone it is `Ambiguous`, and a call
    /// reading x0 decides the integer register, whatever the float one holds (D721).
    #[test]
    fn a_read_of_the_integer_register_decides_a_body_writing_both() {
        let mut spec = arch_spec();
        spec.add_register(RegisterDef::new("q0", 0x100, 16));
        let mut block = R2ILBlock::new(0x1000, 8);
        block.push(R2ILOp::IntAdd {
            dst: Varnode::register(0, 8),
            a: Varnode::register(8, 8),
            b: Varnode::constant(1, 8),
        });
        block.push(R2ILOp::Copy {
            dst: Varnode::register(0x100, 16),
            src: Varnode::constant(0, 16),
        });
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let arch = crate::Arch::new(spec);
        let func = SSAFunction::from_blocks_with_arch(&[block], Some(&arch)).expect("ssa");
        let slots = candidate_model()
            .result(r2source::convention::SlotClass::Float, register(0x100, 16))
            .build();
        let result = |closed| {
            let stated = Stated {
                closed,
                ..Stated::default()
            };
            let recovered = recover_interface_inner(&func, None, &slots, None, stated)
                .expect("settles")
                .expect("recovery");
            (recovered.result(), recovered.unproven_result().cloned())
        };
        let (alone, unproven) = result(None);
        assert_eq!(alone, RecoveredFunctionResult::Unproven);
        let causes = unproven.map(|unproven| unproven.causes().to_vec());
        assert!(causes.is_some_and(|causes| causes.contains(&SourceResultCause::Ambiguous)));
        let read = r2source::SourceClosedResult::Read(r2source::SourceReadLanes::Integer);
        let (decided, _) = result(Some(read));
        let slot = decided.register().map(RecoveredResult::slot);
        assert_eq!(slot, Some(register(0, 8)), "{decided:?}");
    }

    /// `q0 = (x2 + 1):(x1 + 1); ret`: a closed read of q0's low four bytes reads x1 at four and keeps x2,
    /// which only q0's high half reads: a decided width narrows a slot, never removes one (D734).
    #[test]
    fn a_narrower_decided_read_keeps_every_slot() {
        let mut spec = arch_spec();
        spec.add_register(RegisterDef::new("q0", 0x100, 16));
        let mut block = R2ILBlock::new(0x1000, 8);
        for x in [8, 16] {
            block.push(R2ILOp::IntAdd {
                dst: Varnode::register(x, 8),
                a: Varnode::register(x, 8),
                b: Varnode::constant(1, 8),
            });
        }
        block.push(R2ILOp::Piece {
            dst: Varnode::register(0x100, 16),
            hi: Varnode::register(16, 8),
            lo: Varnode::register(8, 8),
        });
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let arch = crate::Arch::new(spec);
        let func = SSAFunction::from_blocks_with_arch(&[block], Some(&arch)).expect("ssa");
        let slots = candidate_model()
            .arguments(
                r2source::convention::SlotClass::Float,
                [register(0x100, 16)],
            )
            .result(r2source::convention::SlotClass::Float, register(0x100, 16))
            .build();
        let parameters = |closed| {
            let stated = Stated {
                closed,
                ..Stated::default()
            };
            let recovered = recover_interface_inner(&func, None, &slots, None, stated)
                .expect("settles")
                .expect("recovery");
            (recovered.parameters().iter())
                .map(|parameter| (parameter.slot(), parameter.observed().size))
                .collect::<Vec<_>>()
        };
        let alone = parameters(None);
        assert_eq!(
            alone,
            [
                (register(0, 8), 8),
                (register(8, 8), 8),
                (register(16, 8), 8)
            ]
        );
        let float = r2source::SourceReadLanes::Float { bytes: 4 };
        let decided = parameters(Some(r2source::SourceClosedResult::Read(float)));
        assert_eq!(
            decided,
            [
                (register(0, 8), 8),
                (register(8, 8), 4),
                (register(16, 8), 8)
            ]
        );
    }

    /// A body writing x0 and x1 on every return, proven a pair by a call reading x1, is one register
    /// at a call reading only x0 (doc/adr-language-profile.md).
    #[test]
    fn a_call_reading_only_the_first_register_of_a_pair_takes_that_register() {
        let mut block = R2ILBlock::new(0x1000, 8);
        block.push(R2ILOp::IntAdd {
            dst: Varnode::register(8, 8),
            a: Varnode::register(0, 8),
            b: Varnode::constant(2, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::register(0, 8),
            a: Varnode::register(0, 8),
            b: Varnode::constant(1, 8),
        });
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let func = SSAFunction::from_blocks_with_arch(&[block], Some(&arch())).expect("ssa");
        let slots = candidate_model()
            .result(r2source::convention::SlotClass::Integer, register(8, 8))
            .build();
        let stated = Stated {
            closed: Some(r2source::SourceClosedResult::Read(
                r2source::SourceReadLanes::Pair,
            )),
            ..Stated::default()
        };
        let recovered = recover_interface_inner(&func, None, &slots, None, stated)
            .expect("settles")
            .expect("recovery");
        let (low, high) = (register(0, 8), register(8, 8));
        assert_eq!(
            recovered.result(),
            RecoveredFunctionResult::Pair { low, high }
        );
        let names = r2source::SourceRoleRegisterNames::new(Some("x30"), Some("sp"), None);
        let roles = SourceMachineRoles::new(Some(register(0x80, 8)), Some(register(0x88, 8)))
            .expect("machine roles")
            .with_role_register_names(names);
        let interface =
            mint_recovered_interface(&recovered, &roles, b"pair", AAPCS64, None).expect("a pair");
        let identity = SourceCallSiteIdentity::new(
            0x2003,
            CanonicalStorageId {
                space: CanonicalStorageSpace::Constant,
                offset: 0x1000,
                size: 8,
            },
        );
        // The pair is the callee's: every call takes it, read whole or not (D62).
        let site = mint_recovered_call_site_interface(&interface, None, &[], identity, b"pair")
            .expect("a call site");
        assert_eq!(site.result(), SourceCallResult::Pair { low, high });
        assert_eq!(site.exact_callee_interface(), Some(&interface));
    }

    fn lane_interface(carriers: r2source::SourceResultCarriers) -> SourceFunctionInterface {
        SourceFunctionInterface::new(
            b"lanes".to_vec(),
            AAPCS64,
            [],
            SourceFunctionReturn::Unproven,
            [],
        )
        .expect("an unproven interface")
        .with_result_carriers(carriers)
    }

    /// Each lane at a call, default deny (D212): `Void` only where every lane of the set passes or is
    /// none, two written carriers one group, and with no lane set no `Void`.
    #[test]
    fn a_call_states_void_only_where_every_lane_passes_or_is_none() {
        let (x0, x1, q0) = (register(0, 8), register(8, 8), register(0x5000, 16));
        let handed_back = r2source::SourceResultCarriers {
            integer: x0,
            float: Some(q0),
            second: None,
            integer_undefined: true,
            float_second: None,
            float_unwritten: false,
        };
        let callee = lane_interface(handed_back);
        let every = BTreeSet::from([x0, x1, q0]);
        let lanes = call_lanes(&callee, Some(&every), &[x0, x1, q0]).expect("lanes");
        assert_eq!(lanes.result, SourceCallResult::Void);
        assert!(lanes.unproven.is_empty());
        // x1 may change and nothing proves it holds no value: no `Void`.
        let some = BTreeSet::from([x0, q0]);
        assert_eq!(call_lanes(&callee, Some(&some), &[x0, x1, q0]), None);
        // No lane set: no `Void`.
        assert_eq!(call_lanes(&callee, Some(&every), &[]), None);
        // Two written carriers are one group: no lane is picked.
        let written = r2source::SourceResultCarriers {
            integer_undefined: false,
            ..handed_back
        };
        let lanes = call_lanes(&lane_interface(written), None, &[x0, x1, q0]).expect("lanes");
        assert_eq!(
            lanes.result,
            SourceCallResult::Unproven {
                integer: x0,
                float: q0
            }
        );
        assert_eq!(lanes.unproven, vec![x1]);
    }

    /// D458: an unwritten float lane states no result; the call states none at the integer carrier
    /// where that lane is undefined, else the integer register; a passed lane passes.
    #[test]
    fn an_unwritten_float_lane_states_no_result_at_a_call() {
        let (x0, x1, q0) = (register(0, 8), register(8, 8), register(0x5000, 16));
        let unwritten = r2source::SourceResultCarriers {
            integer: x0,
            float: Some(q0),
            second: None,
            integer_undefined: true,
            float_second: None,
            float_unwritten: true,
        };
        let results = [x0, x1, q0];
        let lanes = call_lanes(&lane_interface(unwritten), None, &results).expect("lanes");
        assert_eq!(lanes.result, SourceCallResult::Unstated { carrier: x0 });
        let defined = r2source::SourceResultCarriers {
            integer_undefined: false,
            ..unwritten
        };
        let lanes = call_lanes(&lane_interface(defined), None, &results).expect("lanes");
        assert_eq!(lanes.result, SourceCallResult::register(x0));
        assert_eq!(lanes.unproven, vec![x1, q0]);
        let every = BTreeSet::from([x0, x1, q0]);
        let lanes = call_lanes(&lane_interface(unwritten), Some(&every), &results);
        assert_eq!(lanes.expect("lanes").result, SourceCallResult::Void);
    }

    fn call_boundary_with(
        arguments: Vec<crate::semantic::SourceCallArgumentFact>,
    ) -> crate::semantic::SourceBoundaryFacts {
        let mut boundaries = crate::semantic::SourceBoundaryFacts::default();
        boundaries.calls.insert(
            crate::semantic::CallSiteId(0),
            crate::semantic::SourceCallBoundaryFact {
                call_site: crate::semantic::CallSiteId(0),
                at: crate::graph::InstId(0),
                convention: None,
                variadic: None,
                never: None,
                may_not_return: None,
                result_kind: None,
                unstated_lanes: Box::default(),
                callee_fills: None,
                unstated_carrier: None,
                fixed_argument_count: Some(arguments.len()),
                passed: arguments.len(),
                ignored: Box::default(),
                reads_bound: Some(crate::call_reads::ReadBound::arity()),
                variadic_argument_count_evidence: None,
                variadic_argument_count_refusal: None,
                arguments,
                results: Vec::new(),
                complete: true,
                arguments_complete: true,
                results_complete: true,
                arguments_proven: true,
                refusal: None,
            },
        );
        boundaries
    }

    fn graph_for(mut block: R2ILBlock) -> SsaGraph {
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let arch = arch();
        let function = SSAFunction::from_blocks_with_arch(&[block], Some(&arch)).expect("ssa");
        SsaGraph::from_function(&function)
    }

    fn register_argument(
        index: u32,
        storage: CanonicalStorageId,
        value: crate::semantic::SourceCallArgumentValue,
    ) -> crate::semantic::SourceCallArgumentFact {
        crate::semantic::SourceCallArgumentFact {
            slot: crate::semantic::CallBoundarySlot::Register { index, storage },
            value,
            lane_of: None,
        }
    }

    #[test]
    fn a_carrier_passed_straight_to_a_call_counts_as_read() {
        // The callee's own interface says the argument exists and
        // `PreservedEntry` says the value is the one this function was entered
        // with, so it is a parameter even though nothing here reads it: a call
        // takes its arguments implicitly and leaves no explicit read behind.
        let boundaries = call_boundary_with(vec![register_argument(
            0,
            register(0, 8),
            crate::semantic::SourceCallArgumentValue::PreservedEntry,
        )]);
        let graph = graph_for(R2ILBlock::new(0x1000, 4));
        assert_eq!(
            passed_through_entry_storages(&boundaries, &graph, |_, _, _, _| None),
            vec![(register(0, 8), crate::CallSiteId(0))]
        );
    }

    #[test]
    fn a_producerless_boundary_value_is_the_same_passed_entry_carrier() {
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Copy {
            dst: Varnode::register(8, 8),
            src: Varnode::register(0, 8),
        });
        let graph = graph_for(block);
        let entry = graph
            .values
            .iter()
            .find(|value| {
                value.canonical_storage == Some(register(0, 8))
                    && graph.def_inst(value.id).is_none()
            })
            .expect("producerless x0 entry value")
            .id;
        let boundaries = call_boundary_with(vec![register_argument(
            0,
            register(0, 8),
            crate::semantic::SourceCallArgumentValue::Value(entry),
        )]);

        assert_eq!(
            passed_through_entry_storages(&boundaries, &graph, |_, _, _, _| None),
            vec![(register(0, 8), crate::CallSiteId(0))]
        );
    }

    #[test]
    fn contextual_recovery_promotes_a_preserved_call_carrier() {
        let arch = arch();
        let target = Varnode::constant(0x401000, 8);
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Call {
            target: target.clone(),
        });
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        block.stamp_instruction(0, 0x1000);
        let blocks = [block];
        let call_interface = SourceCallSiteInterface::new(
            b"contextual-preserved-entry".to_vec(),
            SourceCallSiteIdentity::new(0x1000, CanonicalStorageId::from_varnode(&target)),
            true,
            AAPCS64,
            [SourceCallArgumentSpec::new(0, register(0, 8))],
            false,
            SourceCallResult::register(register(0, 8)),
        )
        .expect("exact callsite interface");
        // A call clobbers the argument registers, so the carrier reaches the call only from entry.
        let clobbered = [register(0, 8), register(8, 8), register(16, 8)];
        let machine_context = crate::SourceMachineContext::from_blocks_with_interfaces(
            &blocks,
            Some(&arch),
            None,
            SourceMachineRoles::default(),
            Some(candidate_model().killed(clobbered).conventions()),
            vec![call_interface],
        );
        let function = SSAFunction::for_decompile_under(&blocks, Some(&arch), &machine_context)
            .expect("decompile-normalized ssa");
        let recovered =
            recover_in_context(&function, &machine_context).expect("contextual recovery");

        assert_eq!(recovered.parameters().len(), 1);
        assert_eq!(recovered.parameters()[0].slot(), register(0, 8));
    }

    /// The slots a body's settled row proves read, and those A1 names once `lost` is taken from it.
    fn a1_without(body: &RecoveredInterface, lost: usize) -> (Vec<usize>, Option<Vec<usize>>) {
        use crate::dense::DenseId;
        let skeleton = body.boundary.skeleton.as_ref().expect("a skeleton");
        let mut settled = crate::arity::settle(skeleton, &|_| None);
        let read = (settled.uses.iter().enumerate())
            .filter(|(_, used)| used.proves())
            .map(|(at, _)| at)
            .collect();
        let whole = crate::arity::uncontained(skeleton, &settled, &|_| None);
        assert!(whole.is_none_or(|found| found.registers.is_empty()));
        settled
            .may_read
            .remove(crate::body_boundary::SlotId::from_index(lost));
        let found = crate::arity::uncontained(skeleton, &settled, &|_| None);
        (read, found.map(|found| found.registers))
    }

    /// A1 reads the bytes recovery does where a return hands them back: a low byte written over is
    /// no read of x1; one kept is.
    #[test]
    fn a1_reads_the_bytes_a_return_hands_back() {
        let reg = Varnode::register;
        let witnessed = |slots: Vec<usize>| crate::arity::WITNESS.then_some(slots);
        let widened = R2ILOp::IntZExt {
            dst: reg(0, 8),
            src: reg(8, 1),
        };
        let shifted = R2ILOp::IntRight {
            dst: reg(0, 8),
            a: reg(8, 8),
            b: Varnode::constant(32, 8),
        };
        let past = R2ILOp::CBranch {
            target: Varnode::constant(0x1008, 8),
            cond: reg(16, 1),
        };
        let zero = copy(reg(0, 8), Varnode::constant(0, 8));
        // `ext x0, x1:x2, #5`, as in `ext v3.16b, v3.16b, v1.16b, #13; ld1 {v3.s}[0], [x9]`.
        let extracted = vec![
            R2ILOp::IntRight {
                dst: Varnode::unique(0x100, 8),
                a: reg(8, 8),
                b: Varnode::constant(40, 8),
            },
            R2ILOp::IntLeft {
                dst: Varnode::unique(0x110, 8),
                a: reg(16, 8),
                b: Varnode::constant(24, 8),
            },
            R2ILOp::IntOr {
                dst: reg(0, 8),
                a: Varnode::unique(0x100, 8),
                b: Varnode::unique(0x110, 8),
            },
        ];
        // Each body leaves x1 in low bytes of x0; the first write covers them all, the second not.
        let shapes = [
            ("widened", vec![vec![widened.clone()]], reg(0, 1), reg(1, 1)),
            ("shifted", vec![vec![shifted]], reg(0, 4), reg(0, 2)),
            ("extracted", vec![extracted], reg(0, 4), reg(4, 4)),
            (
                "merged",
                vec![vec![widened, past], vec![zero], vec![]],
                reg(0, 1),
                reg(1, 1),
            ),
        ];
        for (name, blocks, over, beside) in shapes {
            for (written, reads) in [(over, false), (beside, true)] {
                let mut blocks = blocks_of(&blocks);
                let last = blocks.last_mut().expect("a block");
                let size = written.size;
                last.push(copy(written, Varnode::constant(5, size)));
                last.push(R2ILOp::Return {
                    target: Varnode::constant(0, 8),
                });
                let (read, lost) = a1_without(&recovered_over(&blocks), 1);
                assert_eq!(read.contains(&1), reads, "{name}: {read:?}");
                let expected = reads.then_some(1).into_iter().collect();
                assert_eq!(lost, witnessed(expected), "{name}, read {reads}");
            }
        }
    }

    /// `arch()` binding w0 as the low half of x0 and each x register as itself.
    fn lane_bound_arch() -> crate::Arch {
        let storage = |offset, size| r2il::RegisterStorage { offset, size };
        let bound = |written: r2il::RegisterStorage, carrier| r2il::RegisterProjection {
            written,
            disposition: r2il::RegisterProjectionDisposition::Bound {
                carrier,
                slice: r2il::RegisterBitSlice {
                    lsb_bit_offset: 0,
                    size_bits: u64::from(written.size) * 8,
                },
            },
        };
        let mut spec = arch_spec();
        let [x0, x1, x2] = [0, 8, 16].map(|offset| storage(offset, 8));
        spec.register_projections = vec![
            bound(storage(0, 4), x0),
            bound(x0, x0),
            bound(x1, x1),
            bound(x2, x2),
        ];
        crate::Arch::new(spec)
    }

    /// The parameter `f(x0)` recovers, handing x0 to a callee holding `int` in it and, where
    /// `whole_beside`, storing x0 whole before the call.
    fn handed_to_a_callee_holding_its_low_half(whole_beside: bool) -> RecoveredParameter {
        let arch = lane_bound_arch();
        let target = Varnode::constant(0x401000, 8);
        let mut block = R2ILBlock::new(0x1000, 4);
        if whole_beside {
            block.push(R2ILOp::Store {
                space: r2il::SpaceId::Ram,
                addr: Varnode::constant(0x8000, 8),
                val: Varnode::register(0, 8),
                ordering: r2il::AccessOrdering::Plain,
            });
        }
        block.push(R2ILOp::Call {
            target: target.clone(),
        });
        block.stamp_instruction(block.ops.len() - 1, 0x1000);
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let blocks = [block];
        let revision = b"held-low-half".to_vec();
        let int = SourceLogicalValue::new(
            0,
            SourceCarrierProjection::new(SourceCarrierKind::LowBits, 0, 32),
        );
        let callee = SourceFunctionInterface::new_exact_with_logical_types(
            revision.clone(),
            AAPCS64,
            [SourceAbiParameterSpec::new(
                0,
                register(0, 8),
                r2source::SourceSlot::integer(0),
            )],
            SourceFunctionReturn::Void,
            [],
            [Some(int)],
            None,
            Some(
                r2source::SourceTypeGraph::new(
                    [r2source::SourceType::new(
                        0,
                        SourceTypeKind::SignedInteger,
                        32,
                        32,
                    )],
                    [],
                )
                .expect("the callee's type graph"),
            ),
        )
        .expect("the callee's interface");
        let call_interface = SourceCallSiteInterface::new(
            revision,
            SourceCallSiteIdentity::new(0x1000, CanonicalStorageId::from_varnode(&target)),
            true,
            AAPCS64,
            [SourceCallArgumentSpec::new(0, register(0, 8))],
            false,
            SourceCallResult::Void,
        )
        .and_then(|call| call.with_exact_callee_interface(callee))
        .expect("the call's interface");
        let clobbered = [register(0, 8), register(8, 8), register(16, 8)];
        let machine_context = crate::SourceMachineContext::from_blocks_with_interfaces(
            &blocks,
            Some(&arch),
            None,
            SourceMachineRoles::default(),
            Some(candidate_model().killed(clobbered).conventions()),
            vec![call_interface],
        );
        let function = SSAFunction::for_decompile_under(&blocks, Some(&arch), &machine_context)
            .expect("decompile-normalized ssa");
        let recovered =
            recover_in_context(&function, &machine_context).expect("contextual recovery");
        recovered.parameters()[0]
    }

    /// A carrier handed straight to a callee that holds its low half is read at that half, unless
    /// the body reads it whole beside the call; either way its slot is the register (D105, D801).
    #[test]
    fn a_carrier_handed_to_a_callee_is_read_at_the_lane_the_callee_holds() {
        let held = handed_to_a_callee_holding_its_low_half(false);
        assert_eq!(
            (held.slot(), held.observed()),
            (register(0, 8), register(0, 4))
        );
        let whole = handed_to_a_callee_holding_its_low_half(true);
        assert_eq!(
            (whole.slot(), whole.observed()),
            (register(0, 8), register(0, 8))
        );
    }

    #[test]
    fn a_result_register_defined_at_the_return_is_the_result() {
        let mut block = R2ILBlock::new(0x2000, 4);
        block.push(R2ILOp::Copy {
            dst: Varnode::register(0, 8),
            src: Varnode::constant(7, 8),
        });
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let arch = arch();
        let func = SSAFunction::from_blocks_with_arch(&[block], Some(&arch)).expect("ssa");
        let observed = recover_interface(&func, &candidates()).expect("recovery");
        assert!(
            observed.result().register().is_some(),
            "the defined result register is live out"
        );
    }

    #[test]
    fn an_argument_this_function_computed_is_not_a_passed_through_carrier() {
        // A value defined here already has a producer and an SSA value naming
        // it, so it needs no help from this rule and must not be reported as an
        // entry read: that would claim a parameter the function may not have.
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Copy {
            dst: Varnode::register(0, 8),
            src: Varnode::constant(7, 8),
        });
        let graph = graph_for(block);
        let defined = graph
            .inst_spelled_at(0x1000, 0)
            .and_then(|inst| graph.inst(inst))
            .and_then(|inst| inst.output)
            .expect("defined x0 value");
        let boundaries = call_boundary_with(vec![register_argument(
            0,
            register(0, 8),
            crate::semantic::SourceCallArgumentValue::Value(defined),
        )]);
        assert!(passed_through_entry_storages(&boundaries, &graph, |_, _, _, _| None).is_empty());
    }

    #[test]
    fn a_register_read_before_any_write_is_a_parameter() {
        let mut block = R2ILBlock::new(0x1000, 4);
        // reads x0 and x1 without defining them first
        block.push(R2ILOp::IntAdd {
            dst: Varnode::register(0, 8),
            a: Varnode::register(0, 8),
            b: Varnode::register(8, 8),
        });
        let interface = recovered(block);
        assert_eq!(
            interface
                .parameters()
                .iter()
                .map(RecoveredParameter::slot)
                .collect::<Vec<_>>(),
            &[register(0, 8), register(8, 8)]
        );
        // x0 was written, so the result carrier is defined
        assert_eq!(
            interface.result(),
            RecoveredFunctionResult::Register(RecoveredResult {
                slot: register(0, 8),
                observed: register(0, 8),
                float: false,
                above: r2source::SourceAbove::Undefined,
            })
        );
    }

    #[test]
    fn a_narrow_result_keeps_the_full_slot_and_mints_its_observed_width() {
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Copy {
            dst: Varnode::register(0, 4),
            src: Varnode::constant(7, 4),
        });
        block.push(R2ILOp::IntZExt {
            dst: Varnode::register(0, 8),
            src: Varnode::register(0, 4),
        });
        let recovered = recovered(block);
        let result = recovered
            .result()
            .register()
            .expect("recovered narrow result");
        assert_eq!(result.slot(), register(0, 8));
        assert_eq!(result.observed(), register(0, 4));

        let names = r2source::SourceRoleRegisterNames::new(Some("x30"), Some("sp"), None);
        let roles = SourceMachineRoles::new(Some(register(0x80, 8)), Some(register(0x88, 8)))
            .expect("machine roles")
            .with_role_register_names(names);
        let interface =
            mint_recovered_interface(&recovered, &roles, b"narrow-return-revision", AAPCS64, None)
                .expect("minted narrow return interface");
        // The lift restates carriers by name; an interface minted without the
        // roles' names had its carriers cleared there.
        assert_eq!(interface.role_register_names(), names);
        assert_eq!(
            interface.return_kind(),
            SourceFunctionReturn::Register {
                storage: register(0, 8),
            }
        );
        let logical = interface
            .return_logical_value()
            .expect("logical return projection");
        assert_eq!(logical.carrier().kind(), SourceCarrierKind::LowBits);
        assert_eq!(logical.carrier().size_bits(), 32);
        let source_type = &interface.type_graph().expect("return type graph").types()
            [usize::try_from(logical.type_id()).expect("type index")];
        assert_eq!(source_type.kind(), SourceTypeKind::UnsignedInteger);
        assert_eq!(source_type.size_bits(), 32);

        let callsite = mint_recovered_call_site_interface(
            &interface,
            None,
            &[],
            SourceCallSiteIdentity::new(
                0x2003,
                CanonicalStorageId {
                    space: CanonicalStorageSpace::Constant,
                    offset: 0x4000,
                    size: 8,
                },
            ),
            b"narrow-return-revision",
        )
        .expect("callsite with recovered callee interface");
        assert_eq!(callsite.exact_callee_interface(), Some(&interface));

        let incompatible = SourceCallSiteInterface::new(
            b"narrow-return-revision".to_vec(),
            callsite.identity(),
            true,
            AAPCS64,
            [],
            false,
            SourceCallResult::Void,
        )
        .expect("physically valid void callsite")
        .with_exact_callee_interface(interface);
        assert_eq!(
            incompatible,
            Err(SourceCallSiteInterfaceError::IncompatibleCalleeInterface)
        );
    }

    #[test]
    fn a_register_written_before_it_is_read_is_not_a_parameter() {
        let mut block = R2ILBlock::new(0x1000, 4);
        // x0 is defined from a constant, then read: the read observes this
        // function's own value, not the caller's
        block.push(R2ILOp::Copy {
            dst: Varnode::register(0, 8),
            src: Varnode::constant(7, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::register(8, 8),
            a: Varnode::register(0, 8),
            b: Varnode::constant(1, 8),
        });
        let interface = recovered(block);
        assert!(interface.parameters().is_empty());
    }

    #[test]
    fn an_unread_slot_below_a_read_one_is_a_hole_not_the_end_of_the_parameters() {
        let mut block = R2ILBlock::new(0x1000, 4);
        // Reads x0 and x2, never x1: the old prefix stopped at x1 and dropped x2 (W12). Rule 2
        // makes x1 a hole at `Convention`, so a caller still places x2 where the body reads it.
        block.push(R2ILOp::IntAdd {
            dst: Varnode::register(0, 8),
            a: Varnode::register(0, 8),
            b: Varnode::register(16, 8),
        });
        let interface = recovered(block);
        let parameters = interface.parameters();
        assert_eq!(
            parameters
                .iter()
                .map(|parameter| (parameter.slot(), parameter.basis()))
                .collect::<Vec<_>>(),
            [
                (register(0, 8), r2source::Basis::Decoded),
                (register(8, 8), r2source::Basis::Convention),
                (register(16, 8), r2source::Basis::Decoded),
            ]
        );
        // Every register slot is a parameter, so an argument area no exit places is the floor.
        assert_eq!(
            interface.arity_floor.as_ref().map(SourceArityFloor::causes),
            Some(&[SourceFloorCause::ArgumentAreaUnplaced][..])
        );
        assert_eq!(
            interface.boundary().slots[crate::body_boundary::SlotId(1)],
            SlotUse::Unread
        );
    }

    /// A slot read one byte to an observation and eight bytes to a call nothing bounds keeps the
    /// unproven use of its other seven bytes (PR #401 review).
    #[test]
    fn an_unproven_read_wider_than_the_observed_one_keeps_the_slot_unknown() {
        let observed = BTreeMap::from([(0, Some(1)), (1, Some(8))]);
        let unproven = BTreeMap::from([(0, 8)]);
        let area = crate::arity::area_slots((&observed, &unproven), 8, 8);
        assert_eq!(area.slots[0].read(), StackSlotRead::Unproven);
        assert_eq!(area.slots[0].observed_bytes(), 8);
        let narrow = BTreeMap::from([(0, 1)]);
        let area = crate::arity::area_slots(
            (&BTreeMap::from([(0, Some(4)), (1, Some(8))]), &narrow),
            8,
            8,
        );
        assert_eq!(area.slots[0].read(), StackSlotRead::Observed);
        assert_eq!(area.slots[0].observed_bytes(), 4);
    }

    #[test]
    fn a_narrow_read_still_names_the_whole_candidate_slot() {
        let mut block = R2ILBlock::new(0x1000, 4);
        // reads w0, the low half of x0: same argument, narrower view
        block.push(R2ILOp::IntZExt {
            dst: Varnode::register(0, 8),
            src: Varnode::register(0, 4),
        });
        let interface = recovered(block);
        assert_eq!(
            interface
                .parameters()
                .iter()
                .map(RecoveredParameter::slot)
                .collect::<Vec<_>>(),
            &[register(0, 8)]
        );
    }

    #[test]
    fn an_untouched_result_carrier_that_is_also_an_argument_is_unproven() {
        let mut block = R2ILBlock::new(0x1000, 4);
        // x0 is only read, so the caller may read back the argument it passed: neither a result nor void is proven
        block.push(R2ILOp::Copy {
            dst: Varnode::register(8, 8),
            src: Varnode::register(0, 8),
        });
        let interface = recovered(block);
        assert_eq!(interface.result(), RecoveredFunctionResult::Unproven);
    }

    #[test]
    fn a_dead_entry_read_is_not_promoted_to_a_parameter() {
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntAdd {
            dst: Varnode::register(0, 8),
            a: Varnode::register(0, 8),
            b: Varnode::register(8, 8),
        });
        // x2 is a convention candidate and is genuinely read at the machine
        // level, but this pure result reaches no effect or return. Its presence
        // cannot prove a third source parameter.
        block.push(R2ILOp::IntAdd {
            dst: Varnode::register(16, 8),
            a: Varnode::register(16, 8),
            b: Varnode::constant(1, 8),
        });
        let interface = recovered(block);
        assert_eq!(
            interface
                .parameters()
                .iter()
                .map(RecoveredParameter::slot)
                .collect::<Vec<_>>(),
            &[register(0, 8), register(8, 8)]
        );
    }

    #[test]
    fn a_convention_without_candidates_recovers_nothing() {
        let arch = arch();
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Copy {
            dst: Varnode::register(8, 8),
            src: Varnode::register(0, 8),
        });
        let func = SSAFunction::from_blocks_with_arch(&[block], Some(&arch)).expect("ssa");
        let empty = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64).build();
        assert!(recover_interface(&func, &empty).is_none());
    }

    #[test]
    fn a_tail_transfer_to_an_unknown_target_leaves_the_result_unproven() {
        // An import thunk: load the relocated slot, jump through it. The body
        // writes no register, which says nothing about what the target
        // returns.
        let arch = arch();
        let slot = 0x4000u64;
        let slot_storage = CanonicalStorageId {
            space: CanonicalStorageSpace::Ram,
            offset: slot,
            size: 8,
        };
        let loaded = Varnode::unique(0x100, 8);
        let mut block = R2ILBlock::new(0x1000, 8);
        block.push(R2ILOp::Load {
            dst: loaded.clone(),
            space: r2il::SpaceId::Ram,
            addr: Varnode::constant(slot, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::BranchInd { target: loaded });
        block.stamp_instruction(1, 0x1001);
        let identity = SourceCallSiteIdentity::new(0x1001, slot_storage);
        let function =
            SSAFunction::from_blocks_for_decompile(std::slice::from_ref(&block), Some(&arch))
                .expect("thunk ssa");

        let unknown = crate::SourceMachineContext::from_blocks_with_interfaces_and_tail_calls(
            std::slice::from_ref(&block),
            Some(&arch),
            None,
            stack_roles(),
            Some(candidate_model().conventions()),
            Vec::new(),
            vec![identity],
        );
        let unproven = recover_in_context(&function, &unknown)
            .expect("an unproven result is still an interface");
        assert_eq!(
            unproven.result(),
            RecoveredFunctionResult::Unproven,
            "a body that hands its result to an unknown target proves nothing about it"
        );
        let roles = SourceMachineRoles::new(Some(register(0x80, 8)), Some(register(0x88, 8)))
            .expect("machine roles");
        let minted = mint_recovered_interface(&unproven, &roles, b"thunk-revision", AAPCS64, None)
            .expect("an unproven result mints an interface");
        assert_eq!(minted.return_kind(), SourceFunctionReturn::Unproven);
        // Nothing this body proves describes a call to it, arguments included.
        assert!(
            mint_recovered_call_site_interface(&minted, None, &[], identity, b"thunk-revision")
                .is_none(),
            "an unproven result cannot be a call site's exact contract"
        );

        // The same body behind a complete prototype recovers that prototype's
        // result.
        let interface = SourceCallSiteInterface::new(
            b"thunk-prototype".to_vec(),
            identity,
            true,
            AAPCS64,
            [SourceCallArgumentSpec::new(0, register(0, 8))],
            false,
            SourceCallResult::register(register(0, 8)),
        )
        .expect("exact tail interface");
        let known = crate::SourceMachineContext::from_blocks_with_interfaces_and_tail_calls(
            std::slice::from_ref(&block),
            Some(&arch),
            None,
            stack_roles(),
            Some(candidate_model().conventions()),
            vec![interface],
            vec![identity],
        );
        let recovered =
            recover_in_context(&function, &known).expect("a proven tail boundary owns the result");
        assert_eq!(
            recovered.result().register().map(|result| result.slot()),
            Some(register(0, 8))
        );
    }

    /// One way out of a body.
    #[derive(Clone, Copy)]
    enum Out {
        /// A return after a load of the low bytes of q0.
        Loads(u32),
        /// A tail to a callee stating its result there.
        Tails(CanonicalStorageId),
    }

    /// A body leaving by one of two ways, under results in x0 and q0: what its tails state, and what
    /// it recovers.
    fn leaving(ways: [Out; 2]) -> (TailResult, RecoveredInterface) {
        use r2source::convention::SlotClass;
        let mut spec = arch_spec();
        for (name, size) in [("q0", 16), ("d0", 8), ("s0", 4)] {
            spec.add_register(RegisterDef::new(name, 0x5000, size));
        }
        let arch = crate::Arch::new(spec);
        let model = candidate_model()
            .result(SlotClass::Float, register(0x5000, 8))
            .killed([register(0, 8), register(0x5000, 16)]);
        let mut entry = R2ILBlock::new(0x1000, 4);
        entry.push(R2ILOp::IntEqual {
            dst: Varnode::register(24, 1),
            a: Varnode::register(16, 8),
            b: Varnode::constant(0, 8),
        });
        entry.push(R2ILOp::CBranch {
            target: Varnode::ram(0x1008, 8),
            cond: Varnode::register(24, 1),
        });
        let (mut blocks, mut sites, mut identities) = (vec![entry], Vec::new(), Vec::new());
        for (at, way) in [0x1004u64, 0x1008].into_iter().zip(ways) {
            let mut block = R2ILBlock::new(at, 4);
            match way {
                Out::Loads(size) => {
                    block.push(load(
                        Varnode::register(0x5000, size),
                        Varnode::register(8, 8),
                    ));
                    block.push(R2ILOp::Return {
                        target: Varnode::constant(0, 8),
                    });
                }
                Out::Tails(result) => {
                    let callee = Varnode::ram(0x4000 + at, 8);
                    block.push(R2ILOp::Branch {
                        target: callee.clone(),
                    });
                    block.stamp_instruction(0, at);
                    let target = CanonicalStorageId::from_varnode(&callee);
                    let identity = SourceCallSiteIdentity::new(at, target);
                    let site = SourceCallSiteInterface::new(
                        b"leaving".to_vec(),
                        identity,
                        true,
                        AAPCS64,
                        [],
                        false,
                        SourceCallResult::register(result),
                    );
                    sites.push(site.expect("a tail's prototype"));
                    identities.push(identity);
                }
            }
            blocks.push(block);
        }
        let function = SSAFunction::from_blocks_for_decompile(&blocks, Some(&arch)).expect("ssa");
        let context = crate::SourceMachineContext::from_blocks_with_interfaces_and_tail_calls(
            &blocks,
            Some(&arch),
            None,
            stack_roles(),
            Some(model.clone().conventions()),
            sites,
            identities,
        );
        let graph = SsaGraph::from_function(&function);
        let facts = crate::semantic::PreparedFunctionFacts::collect_with_context(
            &function,
            None,
            &graph,
            &crate::assumption::AssumptionSet::default(),
            &context,
            "test",
        )
        .expect("facts");
        let model = model.build();
        let tails = tail_result_storage(&function, &facts, model.results());
        let recovered = recover_under(&function, &context, &model).expect("an interface");
        (tails, recovered)
    }

    /// Beside a tail stating 8 bytes of q0, the result is the bytes of q0 the direct return fills; a
    /// body of tails alone has the bytes each of them fills, and x0 is no float register (D1007).
    #[test]
    fn a_float_result_beside_a_tail_is_the_bytes_every_direct_return_fills() {
        let q0 = |size| register(0x5000, size);
        let place = |ways| {
            let (_, recovered) = leaving(ways);
            let result = recovered.result().register().expect("a register result");
            assert_eq!(result.slot(), result.observed());
            result.slot()
        };
        for size in [16, 8, 4] {
            assert_eq!(place([Out::Tails(q0(8)), Out::Loads(size)]), q0(size));
        }
        assert_eq!(place([Out::Tails(q0(8)), Out::Tails(q0(16))]), q0(8));
        let x0 = register(0, 8);
        assert_eq!(place([Out::Tails(x0), Out::Tails(x0)]), x0);

        let (_, whole) = leaving([Out::Tails(q0(8)), Out::Loads(16)]);
        let roles = SourceMachineRoles::new(Some(register(0x80, 8)), Some(register(0x88, 8)))
            .expect("machine roles");
        let minted = mint_recovered_interface(&whole, &roles, b"whole-q0", AAPCS64, None)
            .expect("an interface");
        let bits = minted.result_place().map(|place| (place.slot, place.bits));
        assert_eq!(bits, Some((q0(16), 128)));
    }

    /// `q0 = 0; ret`, its callers reading eight bytes of q0: the interface states a double, and no
    /// integer of that width beside it.
    #[test]
    fn a_register_callers_read_a_double_from_is_minted_as_one() {
        let mut spec = arch_spec();
        spec.add_register(RegisterDef::new("q0", 0x100, 16));
        let mut block = R2ILBlock::new(0x1000, 8);
        block.push(R2ILOp::Copy {
            dst: Varnode::register(0x100, 16),
            src: Varnode::constant(0, 16),
        });
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let arch = crate::Arch::new(spec);
        let func = SSAFunction::from_blocks_with_arch(&[block], Some(&arch)).expect("ssa");
        let slots = candidate_model()
            .result(r2source::convention::SlotClass::Float, register(0x100, 16))
            .build();
        let read = r2source::SourceReadLanes::Float { bytes: 8 };
        let stated = Stated {
            closed: Some(r2source::SourceClosedResult::Read(read)),
            ..Stated::default()
        };
        let recovered = recover_interface_inner(&func, None, &slots, None, stated)
            .expect("settles")
            .expect("recovery");
        let roles = SourceMachineRoles::new(Some(register(0x80, 8)), Some(register(0x88, 8)))
            .expect("machine roles");
        let minted = mint_recovered_interface(&recovered, &roles, b"double-d0", AAPCS64, None)
            .expect("an interface");
        let storage = register(0x100, 8);
        assert_eq!(
            minted.return_kind(),
            SourceFunctionReturn::Register { storage }
        );
        let graph = minted.type_graph().expect("a type graph");
        let kinds = (graph.types().iter()).map(|ty| (ty.kind(), ty.size_bits()));
        assert_eq!(kinds.collect::<Vec<_>>(), [(SourceTypeKind::Float, 64)]);
    }

    /// Two tails stating different sizes agree only in the float register, on the narrower.
    #[test]
    fn two_tails_into_the_float_register_agree_on_the_bytes_both_fill() {
        let q0 = |size| register(0x5000, size);
        for (one, other) in [(8, 16), (16, 8)] {
            let (tails, _) = leaving([Out::Tails(q0(one)), Out::Tails(q0(other))]);
            let TailResult::Exact(result) = tails else {
                panic!("{one} and {other} bytes agree")
            };
            assert_eq!(result, SourceCallResult::register(q0(8)));
        }
        let x0 = |size| register(0, size);
        for other in [x0(4), q0(8)] {
            let (tails, _) = leaving([Out::Tails(x0(8)), Out::Tails(other)]);
            assert!(matches!(tails, TailResult::Unproven), "{other:?}");
        }
    }

    /// A loop that swaps x0 and x1, x1 taking x0 whole and x0 the zero extension of x1's low half,
    /// with no record of what the lift wrote: each phi's bytes are read around the cycle.
    #[test]
    fn a_value_on_a_cycle_has_one_answer_whatever_else_is_asked() {
        use crate::lanes::{Byte, Fill, RegisterByte, Written};
        let reg = Varnode::register;
        let extend = |dst, low| R2ILOp::IntZExt {
            dst: reg(dst, 8),
            src: reg(low, 4),
        };
        let mut entry = R2ILBlock::new(0x1000, 4);
        entry.push(extend(0, 0));
        entry.push(extend(8, 8));
        let mut swap = R2ILBlock::new(0x1004, 4);
        swap.push(R2ILOp::Copy {
            dst: Varnode::unique(0x40, 8),
            src: reg(0, 8),
        });
        swap.push(extend(0, 8));
        swap.push(R2ILOp::Copy {
            dst: reg(8, 8),
            src: Varnode::unique(0x40, 8),
        });
        swap.push(R2ILOp::CBranch {
            target: Varnode::ram(0x1004, 8),
            cond: reg(16, 1),
        });
        let mut exit = R2ILBlock::new(0x1008, 4);
        exit.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let func = SSAFunction::from_blocks_with_arch(&[entry, swap, exit], Some(&arch()));
        let graph = SsaGraph::from_function(&func.expect("ssa"));
        let written = Written::default();
        let values = graph.values.iter().map(|value| value.id);
        let every = HeldBytes::over(&written, &graph, values.clone()).expect("solved");
        let alone = |value| {
            let held = HeldBytes::over(&written, &graph, [value].into_iter());
            held.expect("solved").of(value)
        };
        for value in values {
            assert_eq!(every.of(value), alone(value), "{value:?}");
        }
        // The cycle adds nothing of its own: a low byte is what x0 or x1 was entered with.
        let entered = |at: u64| {
            let byte = |offset| {
                Fill::Entry(RegisterByte {
                    space: CanonicalStorageSpace::Register,
                    address: offset + at,
                })
            };
            Byte::Filled(vec![byte(0), byte(8)])
        };
        let low = (0..4).map(entered);
        let held = low
            .chain(vec![Byte::Widened { sign: false }; 4])
            .collect::<Vec<_>>();
        let phis = (graph.insts.iter())
            .filter(|inst| matches!(inst.payload, crate::graph::InstPayload::Phi { .. }))
            .filter_map(|inst| inst.output)
            .filter(|value| graph.var(*value).size == 8);
        let phis = phis.map(|value| every.of(value)).collect::<Vec<_>>();
        assert!(phis.len() >= 2, "{phis:?}");
        for phi in phis {
            assert_eq!(phi, held);
        }
    }

    /// Thirty merges in a row on a cycle, each of a value and its own low half extended: 2^30 paths,
    /// one answer. The low bytes are x0's from entry, so none of them is filled.
    #[test]
    fn a_cycle_of_many_merges_is_solved_once() {
        let mut blocks = Vec::new();
        let branch = |to| R2ILOp::CBranch {
            target: Varnode::ram(to, 8),
            cond: Varnode::register(16, 1),
        };
        for at in (0x1000..).step_by(0x20).take(30) {
            let mut test = R2ILBlock::new(at, 0x10);
            test.push(branch(at + 0x20));
            let mut extend = R2ILBlock::new(at + 0x10, 0x10);
            extend.push(R2ILOp::IntZExt {
                dst: Varnode::register(0, 8),
                src: Varnode::register(0, 4),
            });
            blocks.extend([test, extend]);
        }
        let end = 0x1000 + 30 * 0x20;
        let mut again = R2ILBlock::new(end, 0x10);
        again.push(branch(0x1000));
        let mut exit = R2ILBlock::new(end + 0x10, 4);
        exit.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        blocks.extend([again, exit]);
        let func = SSAFunction::from_blocks_with_arch(&blocks, Some(&arch())).expect("ssa");
        let graph = SsaGraph::from_function(&func);
        let returned = crate::liveout::ReturnReach::over(&func, &graph, &[register(0, 8)]);
        let written = crate::lanes::Written::default();
        let held = HeldBytes::over(&written, &graph, returned.iter()).expect("solved");
        assert!(held.solved.len() >= 30, "{}", held.solved.len());
        for value in returned.iter() {
            let bytes = held.of(value);
            assert_eq!(
                crate::lanes::filled_run(&bytes, register(0, 8)),
                0,
                "{bytes:?}"
            );
        }
    }

    /// Each of two calls in one block defines the values after it, as the walk up the block says.
    #[test]
    fn a_call_define_stands_for_the_nearest_call_above_it() {
        let mut block = R2ILBlock::new(0x1000, 12);
        for (at, callee) in [0x4000, 0x5000].into_iter().enumerate() {
            block.push(R2ILOp::Call {
                target: Varnode::ram(callee, 8),
            });
            block.stamp_instruction(at, 0x1000 + 4 * at as u64);
        }
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let model = crate::testing::conventions([register(0, 8)], []);
        let artifact = crate::testing::prepared_under(&[block], &arch(), None, Vec::new(), model)
            .expect("artifact");
        let (graph, facts) = (artifact.graph(), artifact.facts());
        let calls = DefiningCalls::of(graph, facts);
        let (mut above, mut sites) = (0, Vec::new());
        for inst in graph.insts.iter() {
            match graph.op(inst.id) {
                Some(op) if op.is_call() => above += 1,
                Some(crate::op::SSAOp::CallDefine { .. }) => {
                    let value = inst.output.expect("a call's value");
                    let site = calls.defining(graph, value).expect("a call above");
                    assert_eq!(site, crate::semantic::CallSiteId(above - 1));
                    assert_eq!(
                        format!("{:?}", returned_by_site(graph, facts, value, Some(site))),
                        format!("{:?}", returned_by_call(graph, facts, value)),
                    );
                    sites.push(site);
                }
                _ => {
                    let defined = inst.output.and_then(|value| calls.defining(graph, value));
                    assert_eq!(defined, None);
                }
            }
        }
        sites.dedup();
        assert_eq!(sites.len(), 2);
    }

    /// A register a call defines, at a return: by whether the boundary is complete, the result it
    /// names, the lanes it leaves unstated and the register itself.
    #[test]
    fn a_register_after_a_call_is_what_its_boundary_says_of_it() {
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Call {
            target: Varnode::ram(0x4000, 8),
        });
        block.stamp_instruction(0, 0x1000);
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let (x0, x1, q0) = (register(0, 8), register(8, 8), register(0x100, 16));
        let model = crate::testing::conventions([x0], []);
        let artifact = crate::testing::prepared_under(&[block], &arch(), None, Vec::new(), model)
            .expect("artifact");
        let (mut graph, mut facts) = (artifact.graph().clone(), artifact.facts().clone());
        let defined = (graph.insts.iter())
            .find(|inst| matches!(graph.op(inst.id), Some(crate::op::SSAOp::CallDefine { .. })))
            .and_then(|inst| inst.output);
        let value = defined.expect("the call's value");
        let site = *facts.boundaries.calls.keys().next().expect("the call");
        let one = Some(SourceCallResult::register(x0));
        let group = Some(SourceCallResult::Unproven {
            integer: x0,
            float: q0,
        });
        let void = Some(SourceCallResult::Void);
        let undecided = ReturnedByCall::Undecided(site);
        let rows = [
            // An incomplete boundary says nothing, whatever result it names.
            (false, one, None, Some(x0), ReturnedByCall::Produced),
            (false, void, Some(x0), Some(x0), ReturnedByCall::Produced),
            // One register: it is the result, and any other holds no value.
            (true, one, None, Some(x0), ReturnedByCall::Stated),
            (true, one, None, Some(x1), ReturnedByCall::Void),
            // An unstated lane is open, whatever the result; another lane's state says nothing here.
            (true, one, Some(x0), Some(x0), undecided),
            (true, void, Some(x0), Some(x0), undecided),
            (true, one, Some(x1), Some(x0), ReturnedByCall::Stated),
            // A group of two registers decides neither, and nothing outside them is a result.
            (true, group, None, Some(x0), undecided),
            (true, group, None, Some(q0), undecided),
            (true, group, None, Some(x1), ReturnedByCall::Void),
            // A void callee leaves no value, in a place no register names as well.
            (true, void, None, Some(x0), ReturnedByCall::Void),
            (true, void, None, None, ReturnedByCall::Void),
            // A value in no named place is never shown to be outside what the call returns.
            (true, one, None, None, ReturnedByCall::Stated),
            (true, group, None, None, undecided),
            (true, None, None, Some(x0), ReturnedByCall::Unstated(site)),
        ];
        for (complete, result, unstated, held, expected) in rows {
            let boundary = (facts.boundaries.calls.get_mut(&site)).expect("the boundary");
            boundary.results_complete = complete;
            boundary.result_kind = result;
            boundary.unstated_lanes = unstated.into_iter().collect();
            let returned = (graph.values.get_mut(value.0 as usize)).expect("the value");
            returned.canonical_storage = held;
            assert_eq!(
                returned_by_site(&graph, &facts, value, Some(site)),
                expected,
                "{complete} {result:?} {unstated:?} {held:?}"
            );
        }
        let undefined = returned_by_site(&graph, &facts, value, None);
        assert_eq!(undefined, ReturnedByCall::Produced);
    }

    /// A literal is data at each byte, where the lift recorded nothing of the copy that takes it.
    #[test]
    fn a_copied_literal_holds_data_at_each_byte() {
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Copy {
            dst: Varnode::register(0, 8),
            src: Varnode::constant(7, 8),
        });
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let func = SSAFunction::from_blocks_with_arch(&[block], Some(&arch())).expect("ssa");
        let graph = SsaGraph::from_function(&func);
        let written = crate::lanes::Written::default();
        let mut copies = (graph.insts.iter())
            .filter(|inst| matches!(graph.op(inst.id), Some(crate::op::SSAOp::Copy { .. })))
            .filter_map(|inst| inst.output);
        let copy = copies.next().expect("the copy");
        let held = HeldBytes::over(&written, &graph, [copy].into_iter()).expect("solved");
        assert_eq!(held.of(copy), vec![crate::lanes::Byte::Data; 8]);
    }

    /// A copy a loop header reads before its source is solved takes one way of one byte at a time,
    /// then data: each byte rises `lanes::HEIGHT` times, the first time together.
    #[test]
    fn a_byte_rises_once_for_each_way_and_once_to_data() {
        for width in [1, 2] {
            assert_eq!(
                risen_one_way_at_a_time(width),
                vec![crate::lanes::Byte::Data; width as usize]
            );
        }
    }

    /// What the latch of an outer loop copies from `width` bytes an inner loop merges, each arm of
    /// it replacing one byte by another register's. Only a latch numbered first rises in steps.
    fn risen_one_way_at_a_time(width: u32) -> crate::lanes::Bytes {
        let byte = |offset| Varnode::register(offset, 1);
        let (held, merged) = (Varnode::register(0, width), Varnode::register(0x10, width));
        let (condition, kept, replaced) = (byte(0x20), 0x30, 0x40);
        let when = |to| R2ILOp::CBranch {
            target: Varnode::ram(to, 8),
            cond: condition.clone(),
        };
        let copy = |dst, src| R2ILOp::Copy { dst, src };
        // `merged` from the kept bytes, one of them replaced, each byte through a copy of its own.
        let merge = |block: &mut R2ILBlock, arm: Option<u64>| {
            let moved = |at: u64| Varnode::unique(0x100 + 2 * arm.map_or(0, |arm| arm + 1) + at, 1);
            for at in 0..u64::from(width) {
                let other = arm.filter(|arm| arm % u64::from(width) == at);
                block.push(copy(
                    moved(at),
                    byte(other.map_or(kept + at, |arm| replaced + arm)),
                ));
            }
            block.push(match width {
                1 => copy(merged.clone(), moved(0)),
                _ => R2ILOp::Piece {
                    dst: merged.clone(),
                    hi: moved(1),
                    lo: moved(0),
                },
            });
        };
        let arms = crate::lanes::MOST_WAYS as u64 * u64::from(width);
        let (head, inner) = (0x1008, 0x1010);
        let latch = inner + 8 * (arms + 1);
        let mut entry = R2ILBlock::new(0x1000, 8);
        merge(&mut entry, None);
        let mut outer = R2ILBlock::new(head, 8);
        outer.push(copy(Varnode::unique(0x80, width), held.clone()));
        let mut chosen = R2ILBlock::new(inner, 8);
        chosen.push(when(latch));
        let mut blocks = vec![entry, outer, chosen];
        for arm in 0..arms {
            let mut block = R2ILBlock::new(inner + 8 * (arm + 1), 8);
            merge(&mut block, Some(arm));
            block.push(match arm + 1 == arms {
                true => R2ILOp::Branch {
                    target: Varnode::ram(inner, 8),
                },
                false => when(inner),
            });
            blocks.push(block);
        }
        let mut back = R2ILBlock::new(latch, 8);
        back.push(copy(held, merged.clone()));
        back.push(when(head));
        let mut exit = R2ILBlock::new(latch + 8, 8);
        exit.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        blocks.extend([back, exit]);
        let mut spec = ArchSpec::new("bytes");
        spec.addr_size = 8;
        let bytes = (kept..kept + u64::from(width)).chain(replaced..replaced + arms);
        let registers =
            (bytes.chain([0x20]).map(|offset| (offset, 1))).chain([(0, width), (0x10, width)]);
        for (offset, size) in registers {
            spec.add_register(RegisterDef::new(format!("b{offset}"), offset, size));
        }
        let arch = crate::Arch::new(spec);
        let func = SSAFunction::from_blocks_with_arch(&blocks, Some(&arch)).expect("ssa");
        let graph = SsaGraph::from_function(&func);
        let written = crate::lanes::Written::default();
        let values = graph.values.iter().map(|value| value.id);
        let solved = HeldBytes::over(&written, &graph, values).expect("solved");
        let home = |value| graph.value(value).and_then(|value| value.canonical_storage);
        let copied = (graph.insts.iter())
            .filter(|inst| graph.op(inst.id).is_some())
            .filter_map(|inst| inst.output)
            .find(|value| home(*value) == Some(register(0, width)));
        solved.of(copied.expect("the latch's copy"))
    }

    /// One arm returns what a call nothing describes left in x0, the other `x1 ^ k`: the result is
    /// unproven, and a cycle's fixpoint starts from the eight bytes the second arm returns.
    #[test]
    fn a_result_only_a_call_leaves_open_is_seeded_by_the_other_returns() {
        let ret = || R2ILOp::Return {
            target: Varnode::constant(0, 8),
        };
        let recovered = |other: Option<R2ILOp>| {
            let mut entry = R2ILBlock::new(0x1000, 4);
            entry.push(R2ILOp::CBranch {
                target: Varnode::ram(0x1008, 8),
                cond: Varnode::register(24, 1),
            });
            let mut calls = R2ILBlock::new(0x1004, 4);
            calls.push(R2ILOp::Call {
                target: Varnode::ram(0x4000, 8),
            });
            calls.stamp_instruction(0, 0x1004);
            calls.push(ret());
            let mut direct = R2ILBlock::new(0x1008, 4);
            other.into_iter().for_each(|op| direct.push(op));
            direct.push(ret());
            let blocks = [entry, calls, direct];
            let model = candidate_model().killed([register(0, 8)]);
            let arch = arch();
            let context = crate::SourceMachineContext::from_blocks_with_interfaces_and_tail_calls(
                &blocks,
                Some(&arch),
                None,
                stack_roles(),
                Some(model.clone().conventions()),
                Vec::new(),
                Vec::new(),
            );
            let function = SSAFunction::for_decompile_under(&blocks, Some(&arch), &context);
            recover_under(&function.expect("ssa"), &context, &model.build()).expect("an interface")
        };
        let seed = |recovered: &RecoveredInterface| {
            assert_eq!(recovered.result(), RecoveredFunctionResult::Unproven);
            let unproven = recovered.unproven_result().expect("its causes");
            let named = SourceUnstatedCall::Direct(0x4000);
            assert_eq!(unproven.causes(), [SourceResultCause::Returned(named)]);
            unproven.seed().map(|place| (place.slot, place.bits))
        };
        let own = R2ILOp::IntXor {
            dst: Varnode::register(0, 8),
            a: Varnode::register(8, 8),
            b: Varnode::constant(0xa5a5_a5a5, 8),
        };
        assert_eq!(seed(&recovered(Some(own))), Some((register(0, 8), 64)));
    }

    /// `n` compare-and-return arms, arm `i` writing x0 and, when `i` is even, x1: an odd arm's x1
    /// is the caller's, its walk back reaching the entry through every compare before it.
    fn compare_and_return_arms(n: u64) -> SSAFunction {
        SSAFunction::from_blocks_with_arch(&compare_and_return_arm_blocks(n), Some(&arch()))
            .expect("ssa")
    }

    fn compare_and_return_arm_blocks(n: u64) -> Vec<R2ILBlock> {
        let mut blocks = Vec::new();
        for i in 0..n {
            let mut test = R2ILBlock::new(0x1000 + 0x10 * i, 0x10);
            test.push(R2ILOp::IntEqual {
                dst: Varnode::register(24, 1),
                a: Varnode::register(16, 8),
                b: Varnode::constant(i, 8),
            });
            test.push(R2ILOp::CBranch {
                target: Varnode::ram(0x10_0000 + 0x10 * i, 8),
                cond: Varnode::register(24, 1),
            });
            blocks.push(test);
        }
        let ret = || R2ILOp::Return {
            target: Varnode::constant(0, 8),
        };
        let mut last = R2ILBlock::new(0x1000 + 0x10 * n, 0x10);
        last.push(R2ILOp::Copy {
            dst: Varnode::register(0, 8),
            src: Varnode::constant(0, 8),
        });
        last.push(ret());
        blocks.push(last);
        for i in 0..n {
            let mut arm = R2ILBlock::new(0x10_0000 + 0x10 * i, 0x10);
            let lanes: &[u64] = if i % 2 == 0 { &[0, 8] } else { &[0] };
            for lane in lanes {
                arm.push(R2ILOp::IntAdd {
                    dst: Varnode::register(*lane, 8),
                    a: Varnode::register(16, 8),
                    b: Varnode::constant(i, 8),
                });
            }
            arm.push(ret());
            blocks.push(arm);
        }
        blocks
    }

    /// Roles naming a stack pointer nothing writes, so a tail leaves from the entry frame (D796).
    fn stack_roles() -> SourceMachineRoles {
        SourceMachineRoles::new(None, Some(register(0x88, 8))).expect("a stack pointer")
    }

    /// The arms with the first test's arm writing x0 and tail-jumping out of the body, to a callee
    /// nothing states keeps x0: a tail `owned_tail_blocks` sets aside.
    fn compare_and_return_arms_beside_a_tail(n: u64) -> (SSAFunction, crate::SourceMachineContext) {
        let mut blocks = compare_and_return_arm_blocks(n);
        let (at, callee) = (0x10_0000, Varnode::ram(0x5000, 8));
        let arm = (blocks.iter_mut())
            .find(|block| block.addr == at)
            .expect("arm 0");
        arm.ops.pop();
        arm.push(R2ILOp::Branch {
            target: callee.clone(),
        });
        arm.stamp_instruction(arm.ops.len() - 1, at);
        let identity = SourceCallSiteIdentity::new(at, CanonicalStorageId::from_varnode(&callee));
        let function =
            SSAFunction::from_blocks_for_decompile(&blocks, Some(&arch())).expect("tail ssa");
        let context = crate::SourceMachineContext::from_blocks_with_interfaces_and_tail_calls(
            &blocks,
            Some(&arch()),
            None,
            stack_roles(),
            None,
            Vec::new(),
            vec![identity],
        );
        (function, context)
    }

    /// The direct returns' values of a lane in one walk are those of a walk per return (D734).
    #[test]
    fn direct_returned_values_are_the_direct_returns_values() {
        let func = compare_and_return_arms(9);
        let graph = SsaGraph::from_function(&func);
        let facts = crate::semantic::PreparedFunctionFacts::collect(&func, &graph).expect("facts");
        for lane in [register(0, 8), register(8, 8)] {
            let one = direct_returned_values(&func, &graph, &facts, lane);
            let each = direct_returns(&func, &graph, &facts, &[lane]);
            let (one, each) = (
                one.iter().collect::<Vec<_>>(),
                each.iter().collect::<Vec<_>>(),
            );
            assert!(!one.is_empty(), "{lane:?}");
            assert_eq!(one, each, "{lane:?}");
        }
    }

    /// The same beside a tail its callee may write the lane through. For one lane the set-aside
    /// tail is no return (`passing_tail` asks that the lane pass), so both read the arms alone.
    #[test]
    fn direct_returned_values_set_aside_a_tail_the_callee_writes() {
        let (func, context) = compare_and_return_arms_beside_a_tail(9);
        let graph = SsaGraph::from_function(&func);
        let facts = crate::semantic::PreparedFunctionFacts::collect_with_context(
            &func,
            None,
            &graph,
            &crate::assumption::AssumptionSet::default(),
            &context,
            "test",
        )
        .expect("facts");
        for lane in [register(0, 8), register(8, 8)] {
            let tails = owned_tail_blocks(&func, &graph, &facts, &[lane]);
            assert_eq!(
                tails.into_iter().collect::<Vec<_>>(),
                [0x10_0000],
                "{lane:?}"
            );
            let one = direct_returned_values(&func, &graph, &facts, lane);
            let each = direct_returns(&func, &graph, &facts, &[lane]);
            let (one, each) = (
                one.iter().collect::<Vec<_>>(),
                each.iter().collect::<Vec<_>>(),
            );
            assert!(!one.is_empty(), "{lane:?}");
            assert_eq!(one, each, "{lane:?}");
        }
    }

    /// The values every result lane hands back cost one walk of the body, not one per return:
    /// doubling the arms at most doubles the visits beyond the empty body's (D734, D443).
    #[cfg(feature = "work-meter")]
    #[test]
    fn direct_returned_values_grow_linearly_with_the_returns() {
        let visits = |n| {
            let func = compare_and_return_arms(n);
            let graph = SsaGraph::from_function(&func);
            let facts =
                crate::semantic::PreparedFunctionFacts::collect(&func, &graph).expect("facts");
            let here =
                || crate::dense::element_visits_on_this_thread().expect("a work-meter build");
            let before = here();
            for lane in [register(0, 8), register(8, 8)] {
                direct_returned_values(&func, &graph, &facts, lane);
            }
            here() - before
        };
        let (fixed, once, twice) = (visits(0), visits(128), visits(256));
        let growth = (twice - fixed) as f64 / (once - fixed) as f64;
        assert!(
            growth <= 2.05,
            "{fixed} visits empty, {once} at 128 returns, {twice} at 256: {growth:.3}x"
        );
    }

    #[test]
    fn a_direct_return_owns_the_result_a_tail_transfer_leaves_open() {
        // One arm returns a value of its own, the other tails to a target
        // nothing describes -- the shape of a mutually recursive pair whose
        // partner has no prototype yet. The arm that returns says where the
        // result is.
        let arch = arch();
        let slot = 0x4000u64;
        let slot_storage = CanonicalStorageId {
            space: CanonicalStorageSpace::Ram,
            offset: slot,
            size: 8,
        };
        let mut entry = R2ILBlock::new(0x1000, 4);
        entry.push(R2ILOp::IntEqual {
            dst: Varnode::register(24, 1),
            a: Varnode::register(0, 8),
            b: Varnode::constant(0, 8),
        });
        entry.push(R2ILOp::CBranch {
            target: Varnode::ram(0x1008, 8),
            cond: Varnode::register(24, 1),
        });

        let mut tail = R2ILBlock::new(0x1004, 4);
        let loaded = Varnode::unique(0x100, 8);
        tail.push(R2ILOp::Load {
            dst: loaded.clone(),
            space: r2il::SpaceId::Ram,
            addr: Varnode::constant(slot, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        tail.push(R2ILOp::BranchInd { target: loaded });
        tail.stamp_instruction(1, 0x1005);

        let mut direct = R2ILBlock::new(0x1008, 4);
        direct.push(R2ILOp::IntXor {
            dst: Varnode::register(0, 8),
            a: Varnode::register(8, 8),
            b: Varnode::constant(0xa5a5_a5a5, 8),
        });
        direct.push(R2ILOp::Return {
            target: Varnode::register(16, 8),
        });

        let blocks = [entry, tail, direct];
        let identity = SourceCallSiteIdentity::new(0x1005, slot_storage);
        let function = SSAFunction::from_blocks_for_decompile(&blocks, Some(&arch))
            .expect("mutual recursion ssa");
        let context = crate::SourceMachineContext::from_blocks_with_interfaces_and_tail_calls(
            &blocks,
            Some(&arch),
            None,
            SourceMachineRoles::default(),
            Some(candidate_model().conventions()),
            Vec::new(),
            vec![identity],
        );
        let recovered = recover_in_context(&function, &context)
            .expect("a direct return answers the boundary the tail leaves open");
        assert_eq!(
            recovered.result().register().map(|result| result.slot()),
            Some(register(0, 8))
        );
    }

    /// What `ops; ret` leaves in x0 as a declared body's result lane, sealed unprepared with
    /// its conventional extensions recorded; x3 and its w3 are no argument.
    fn body_lane(ops: Vec<R2ILOp>) -> r2source::SourceBodyLane {
        let mut arch = arch_spec();
        arch.add_register(RegisterDef::new("w1", 8, 4));
        arch.add_register(RegisterDef::new("w2", 16, 4));
        arch.add_register(RegisterDef::new("x3", 24, 8));
        arch.add_register(RegisterDef::new("w3", 24, 4));
        let mut block = R2ILBlock::new(0x1000, 8);
        ops.into_iter().for_each(|op| block.push(op));
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let artifact =
            crate::SsaArtifact::from_blocks(&[block], Some(&crate::Arch::new(arch))).expect("ssa");
        let lanes = body_result_lanes(
            artifact.function(),
            artifact.graph(),
            artifact.facts(),
            &candidates(),
        );
        lanes.integer.expect("an integer lane").1
    }

    /// A byte moved into the lane is what its source is: a parameter's is written, one nothing
    /// states is open; a slice or a concatenation may hide which byte it moved.
    #[test]
    fn a_result_lane_follows_moved_bytes_to_their_source() {
        use r2source::SourceBodyLane as Lane;
        let (x0, w) = (Varnode::register(0, 8), |at| Varnode::register(at, 4));
        let copy = |at| R2ILOp::Copy {
            dst: x0.clone(),
            src: Varnode::register(at, 8),
        };
        assert_eq!(body_lane(vec![copy(8)]), Lane::Written);
        assert_eq!(body_lane(vec![copy(24)]), Lane::Open);
        let piece = |dst: Varnode, hi, lo| R2ILOp::Piece { dst, hi, lo };
        assert_eq!(body_lane(vec![piece(x0.clone(), w(8), w(16))]), Lane::Open);
        let pair = Varnode::unique(0x100, 16);
        let sliced = vec![
            piece(
                pair.clone(),
                Varnode::register(8, 8),
                Varnode::register(16, 8),
            ),
            R2ILOp::Subpiece {
                dst: x0.clone(),
                src: pair,
                offset: 0,
            },
        ];
        assert_eq!(body_lane(sliced), Lane::Open);
        // `w0 = w3` is the convention's zero extension and moves w3's bytes; a sign extension
        // computes its own.
        let zext = R2ILOp::IntZExt {
            dst: x0.clone(),
            src: w(24),
        };
        assert_eq!(body_lane(vec![zext]), Lane::Open);
        let sext = R2ILOp::IntSExt {
            dst: x0,
            src: w(24),
        };
        assert_eq!(body_lane(vec![sext]), Lane::Written);
    }

    #[test]
    fn a_body_whose_walk_reaches_no_return_proves_no_void() {
        let mut block = R2ILBlock::new(0x1000, 4);
        let target = Varnode::unique(0x100, 8);
        block.push(R2ILOp::Load {
            dst: target.clone(),
            space: r2il::SpaceId::Ram,
            addr: Varnode::register(8, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::BranchInd { target });
        let arch = arch();
        let function = SSAFunction::from_blocks_with_arch(&[block], Some(&arch)).expect("ssa");
        let recovered = recover_interface(&function, &candidates()).expect("recovery");
        assert_eq!(recovered.result(), RecoveredFunctionResult::Unproven);
    }
}

/// One stack slot the body proves a role for, in entry-stack-pointer
/// coordinates.
///
/// A capture that states these is stating what preparation already proved, so
/// the spill into a parameter's home stops being a memory access and becomes
/// the parameter again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveredStackSlot {
    pub offset: i64,
    pub size_bytes: u32,
    /// The parameter this slot homes, where the body proves it is one.
    pub parameter: Option<u32>,
}

/// The stack slots one prepared body proves, with the parameter each homes.
///
/// Preparation already certifies every stack slot: where it sits, how wide it
/// is, and which values were stored into it. This reads those certificates
/// rather than re-deriving them from the memory accesses, because a second
/// derivation is a second answer -- and the weaker one, since the certificate
/// knows about indexed access, callee-written extents and the frame carriers
/// this body manages for itself.
///
/// A home is a slot a formal parameter was stored into. Which formal a value
/// is is the preparation's answer too, so a parameter copied or narrowed
/// before the spill is still recognised.
pub fn recovered_stack_slots(prepared: &crate::SsaArtifact) -> Vec<RecoveredStackSlot> {
    let facts = prepared.decompile_prep_facts();
    let mut slots = Vec::new();
    for (object, certificate) in &prepared.certificates().stack_slots {
        // The frame carriers a function manages for itself are not the
        // source's to declare, and a slot with no stated extent is not a slot.
        if !prepared.declarable_stack_object(*object) {
            continue;
        }
        let (Some(size_bytes), StackAddressBase::StackPointer) =
            (certificate.size, certificate.base)
        else {
            continue;
        };
        let parameter = prepared.proved_parameter_home(*object).or_else(|| {
            certificate
                .stored_values
                .iter()
                .find_map(|value| facts.formal_parameter_of(value))
                .and_then(|index| u32::try_from(index).ok())
        });
        slots.push(RecoveredStackSlot {
            offset: certificate.offset,
            size_bytes,
            parameter,
        });
    }
    slots.sort_by_key(|slot| slot.offset);
    r2il::refusal_evidence!(
        "recovered-stack-slots",
        "{} certified slots, {} declarable ({} homes)",
        prepared.certificates().stack_slots.len(),
        slots.len(),
        slots.iter().filter(|slot| slot.parameter.is_some()).count()
    );
    slots
}
