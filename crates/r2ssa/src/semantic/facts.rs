//! The fact types more than one phase reads.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ObjectId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PredicateId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub(crate) struct ControlDomainId(pub(crate) u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CallSiteId(pub u32);

/// Stable identity for a semantic entity inside one prepared SSA artifact.
///
/// These IDs are derived only from canonical SSA/object identities and ABI
/// parameter slots. They deliberately do not depend on rendered names, AST
/// positions, or traversal order in downstream consumers. Re-preparing the
/// same canonical [`SSAFunction`] therefore produces the same semantic IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SemanticId {
    Expression(ValueId),
    Parameter(u32),
    StackSlot(ObjectId),
    LoopCarrier(ValueId),
    MemoryAccess(StructuredAccessId),
    Return(InstId),
    Call(CallSiteId),
    Predicate(PredicateId),
    Effect(InstId),
}

impl SemanticId {
    pub const fn expression(value: ValueId) -> Self {
        Self::Expression(value)
    }

    pub fn parameter(slot: usize) -> Option<Self> {
        u32::try_from(slot).ok().map(Self::Parameter)
    }

    pub const fn stack_slot(object: ObjectId) -> Self {
        Self::StackSlot(object)
    }

    pub const fn loop_carrier(phi: ValueId) -> Self {
        Self::LoopCarrier(phi)
    }

    pub const fn memory_access(access: StructuredAccessId) -> Self {
        Self::MemoryAccess(access)
    }

    pub const fn return_value(at: InstId) -> Self {
        Self::Return(at)
    }

    pub const fn call(call_site: CallSiteId) -> Self {
        Self::Call(call_site)
    }

    pub const fn predicate(predicate: PredicateId) -> Self {
        Self::Predicate(predicate)
    }
}

impl std::fmt::Display for SemanticId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Expression(value) => write!(f, "expr:{}", value.0),
            Self::Parameter(slot) => write!(f, "param:{slot}"),
            Self::StackSlot(object) => write!(f, "stack:{}", object.0),
            Self::LoopCarrier(phi) => write!(f, "loop-carrier:{}", phi.0),
            Self::MemoryAccess(access) => {
                write!(f, "memory:{}:{}", access.inst.0, access.ordinal)
            }
            Self::Return(at) => write!(f, "return:{}", at.0),
            Self::Call(call_site) => write!(f, "call:{}", call_site.0),
            Self::Predicate(predicate) => write!(f, "predicate:{}", predicate.0),
            Self::Effect(at) => write!(f, "effect:{}", at.0),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObjectSpaceId(pub SpaceId);

impl Ord for ObjectSpaceId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        memory_space_order(self.0).cmp(&memory_space_order(other.0))
    }
}

impl PartialOrd for ObjectSpaceId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MemoryObjectKey {
    pub value: ValueId,
    pub space: SpaceId,
}

impl Ord for MemoryObjectKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.value
            .cmp(&other.value)
            .then_with(|| memory_space_order(self.space).cmp(&memory_space_order(other.space)))
    }
}

impl PartialOrd for MemoryObjectKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StackObjectKey {
    pub root: StackAddressRoot,
    pub space: SpaceId,
}

impl Ord for StackObjectKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.root
            .cmp(&other.root)
            .then_with(|| memory_space_order(self.space).cmp(&memory_space_order(other.space)))
    }
}

impl PartialOrd for StackObjectKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ParameterObjectKey {
    pub index: usize,
    pub space: SpaceId,
}

impl Ord for ParameterObjectKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.index
            .cmp(&other.index)
            .then_with(|| memory_space_order(self.space).cmp(&memory_space_order(other.space)))
    }
}

impl PartialOrd for ParameterObjectKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GlobalObjectKey {
    pub space: SpaceId,
    pub address: u64,
}

impl Ord for GlobalObjectKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        memory_space_order(self.space)
            .cmp(&memory_space_order(other.space))
            .then_with(|| self.address.cmp(&other.address))
    }
}

impl PartialOrd for GlobalObjectKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectKind {
    StackSlot {
        space: SpaceId,
        base: StackAddressBase,
        offset: i64,
    },
    FrameObject {
        space: SpaceId,
        base: StackAddressBase,
        offset: i64,
    },
    Parameter {
        space: SpaceId,
        index: usize,
    },
    Global {
        space: SpaceId,
        address: u64,
    },
    HeapAlloc {
        space: SpaceId,
        call_site: CallSiteId,
    },
    EscapedUnknown {
        space: SpaceId,
    },
    /// The memory a pointer read from `base` at `offset` points to.
    ///
    /// `*(arg0 + 0x38)` is a pointer this function loaded; the object here is
    /// whatever it points at, and an access through it is at some offset
    /// inside this object. Before this kind existed every such access fell
    /// into `EscapedUnknown`, so a function that walked `strm->state->strm`
    /// had no name for either dereference. The base is itself an object --
    /// a parameter or another pointee -- so the identity is the whole access
    /// path from the parameter, and two different paths are two objects.
    Pointee {
        space: SpaceId,
        base: ObjectId,
        offset: i64,
        size: u32,
    },
}

impl ObjectKind {
    pub const fn space(&self) -> SpaceId {
        match self {
            Self::StackSlot { space, .. }
            | Self::FrameObject { space, .. }
            | Self::Parameter { space, .. }
            | Self::Global { space, .. }
            | Self::HeapAlloc { space, .. }
            | Self::EscapedUnknown { space }
            | Self::Pointee { space, .. } => *space,
        }
    }
}

/// The identity of a pointee object: the object the pointer was read from,
/// and where inside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PointeeObjectKey {
    pub base: ObjectId,
    pub offset: i64,
    pub size: u32,
    pub space: ObjectSpaceId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectFact {
    pub id: ObjectId,
    pub kind: ObjectKind,
}

/// Each object by its id. Ids are minted dense from 0, so the table is indexed by id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectTable(Vec<Option<ObjectFact>>);

impl ObjectTable {
    /// The object with this id: `O(1)`.
    pub fn get(&self, id: &ObjectId) -> Option<&ObjectFact> {
        self.0.get(usize::try_from(id.0).ok()?)?.as_ref()
    }

    pub fn get_mut(&mut self, id: &ObjectId) -> Option<&mut ObjectFact> {
        self.0.get_mut(usize::try_from(id.0).ok()?)?.as_mut()
    }

    /// Sets the object with this id; the builder mints ids in order, so this appends.
    pub fn insert(&mut self, id: ObjectId, fact: ObjectFact) {
        let Ok(at) = usize::try_from(id.0) else {
            return;
        };
        if self.0.len() <= at {
            self.0.resize(at + 1, None);
        }
        self.0[at] = Some(fact);
    }

    /// One past the highest id: the count, since the builder mints ids without a gap. `O(1)`.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&ObjectId, &ObjectFact)> {
        self.values().map(|fact| (&fact.id, fact))
    }

    pub fn keys(&self) -> impl Iterator<Item = &ObjectId> {
        self.values().map(|fact| &fact.id)
    }

    pub fn values(&self) -> impl Iterator<Item = &ObjectFact> {
        self.0.iter().flatten()
    }
}

impl<'a> IntoIterator for &'a ObjectTable {
    type Item = (&'a ObjectId, &'a ObjectFact);
    type IntoIter = Box<dyn Iterator<Item = (&'a ObjectId, &'a ObjectFact)> + 'a>;

    fn into_iter(self) -> Self::IntoIter {
        Box::new(self.iter())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub struct ObjectModel {
    pub objects: ObjectTable,
    pub value_objects: BTreeMap<MemoryObjectKey, ObjectId>,
    pub stack_objects: BTreeMap<StackObjectKey, ObjectId>,
    /// Machine-proven entry-SP coordinates for source-coordinate stack
    /// objects. Missing entries are intentionally treated as unknown.
    pub entry_stack_roots: BTreeMap<ObjectId, StackAddressRoot>,
    /// Exact modular address width for each source-owned memory space.
    /// Alias refinement is disabled when this source fact is unavailable.
    pub address_bits_by_space: BTreeMap<ObjectSpaceId, u32>,
    pub global_objects: BTreeMap<GlobalObjectKey, ObjectId>,
    pub escaped_unknown: BTreeMap<ObjectSpaceId, ObjectId>,
    /// Addresses that reach their object at an offset the machine computes.
    ///
    /// The object is exact -- `buf[i]` is inside `buf` -- and the offset within
    /// it is not known, which is the difference between an array element and a
    /// scalar slot. Every stage that would otherwise assume an access sits at
    /// its object's own offset has to ask this first.
    pub indexed_addresses: crate::dense::IdMap<ValueId, ValueId>,
    /// How far into its object an address sits, for a member of a declared
    /// aggregate or an address displaced from an object's base. Absent means
    /// the address is the object's own base.
    pub interior_offsets: crate::dense::IdMap<ValueId, i64>,
    /// Indexed addresses whose base is displaced from the object's base, so
    /// the index alone does not say where in the object the element is.
    pub displaced_indexed_addresses: crate::dense::IdSet<ValueId>,
    /// How far each of those starts from the object's base: `table[i].high`
    /// is the table's base plus four, indexed.
    pub indexed_displacements: crate::dense::IdMap<ValueId, i64>,
    /// How many bytes a callee is proven to write into each object from its base.
    pub callee_write_reach: BTreeMap<ObjectId, u32>,
    /// The stores into frame slots the compiler owns, an interior canary left out: the barriers
    /// of the escape runs and the seal alike (doc/adr-frame-model.md, "Escape spans").
    pub compiler_slots: Vec<ValueId>,
    /// Which frame objects outside code can touch: those whose address
    /// escapes, and each call's argument area (`frame_reach`).
    pub frame_reach: FrameReach,
    /// How many bytes each frame object can hold at most: from its start to
    /// the first position no object of the program's extends across -- a
    /// slot the convention restores a register from, or the entry stack
    /// pointer. MUST evidence; a reach only MAY evidence proves (an index's
    /// range) ends here under the UB-free premise.
    pub frame_ceilings: BTreeMap<ObjectId, u64>,
}

impl ObjectModel {
    /// Whether this indexed address starts from a displaced base.
    pub fn indexed_base_is_displaced(&self, value: ValueId) -> bool {
        self.displaced_indexed_addresses.contains(value)
    }

    /// Whether this address reaches its object at a computed offset.
    pub fn address_is_indexed(&self, value: ValueId) -> bool {
        self.indexed_addresses.contains(value)
    }

    /// How far into its object this address sits, for a declared aggregate's
    /// member. Absent means the address is the object's own base.
    pub fn interior_offset(&self, value: ValueId) -> Option<i64> {
        self.interior_offsets.get(value).copied()
    }

    /// The value that supplies a computed offset into an object.
    pub fn index_for_address(&self, value: ValueId) -> Option<ValueId> {
        self.indexed_addresses.get(value).copied()
    }

    /// How far an indexed address starts from its object's base.
    pub fn indexed_displacement(&self, value: ValueId) -> i64 {
        self.indexed_displacements.get(value).copied().unwrap_or(0)
    }

    pub fn object_for_value(&self, value: ValueId, space: SpaceId) -> Option<ObjectId> {
        self.value_objects
            .get(&MemoryObjectKey { value, space })
            .copied()
    }

    pub fn object_for_var(
        &self,
        graph: &SsaGraph,
        value: &SSAVar,
        space: SpaceId,
    ) -> Option<ObjectId> {
        graph
            .value_id_for_var(value)
            .and_then(|value_id| self.object_for_value(value_id, space))
    }

    pub fn object(&self, id: ObjectId) -> Option<&ObjectFact> {
        self.objects.get(&id)
    }

    /// The caller's argument-area object at `offset` from the entry stack pointer.
    pub fn argument_object(&self, offset: i64) -> Option<ObjectId> {
        let root = StackAddressRoot {
            base: StackAddressBase::StackPointer,
            offset,
        };
        let key = StackObjectKey {
            root,
            space: SpaceId::Ram,
        };
        self.stack_objects.get(&key).copied()
    }

    pub fn escaped_unknown_object(&self, space: SpaceId) -> Option<ObjectId> {
        self.escaped_unknown.get(&ObjectSpaceId(space)).copied()
    }

    /// The parameter a chain of pointee objects starts from, if it starts
    /// from one.
    pub fn root_parameter(&self, id: ObjectId) -> Option<usize> {
        let mut current = id;
        // A chain is acyclic by construction and no longer than the object
        // table; the bound only guards against a corrupt model.
        for _ in 0..=self.objects.len() {
            match &self.object(current)?.kind {
                ObjectKind::Parameter { index, .. } => return Some(*index),
                ObjectKind::Pointee { base, .. } => current = *base,
                _ => return None,
            }
        }
        None
    }

    pub fn memory_spaces(&self) -> impl Iterator<Item = SpaceId> + '_ {
        self.escaped_unknown.keys().map(|space| space.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemoryVersion {
    pub object: ObjectId,
    pub version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelativeMemoryAddress {
    Exact(i64),
    Affine {
        terms: Vec<crate::AffineAddressTerm>,
        offset: i64,
    },
    Unknown,
}

impl RelativeMemoryAddress {
    pub fn exact_offset(&self) -> Option<i64> {
        match self {
            Self::Exact(offset) => Some(*offset),
            Self::Affine { .. } | Self::Unknown => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MemoryLocation {
    pub space: SpaceId,
    pub object: ObjectId,
    pub address: RelativeMemoryAddress,
    pub size: u32,
}

impl Ord for MemoryLocation {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        memory_space_order(self.space)
            .cmp(&memory_space_order(other.space))
            .then_with(|| self.object.cmp(&other.object))
            .then_with(|| self.address.cmp(&other.address))
            .then_with(|| self.size.cmp(&other.size))
    }
}

impl PartialOrd for MemoryLocation {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryUseFact {
    pub location: MemoryLocation,
    pub version: MemoryVersion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryDefFact {
    pub location: MemoryLocation,
    pub previous_version: MemoryVersion,
    pub next_version: MemoryVersion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryPhiFact {
    pub object: ObjectId,
    pub location: MemoryLocation,
    pub output_version: MemoryVersion,
    pub inputs: Vec<(u64, MemoryVersion)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemorySSAFacts {
    pub uses_by_inst: crate::dense::IdMap<InstId, Vec<MemoryUseFact>>,
    pub defs_by_inst: crate::dense::IdMap<InstId, Vec<MemoryDefFact>>,
    pub phis_by_block: BTreeMap<u64, Vec<MemoryPhiFact>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareKind {
    Equal,
    NotEqual,
    Less,
    SignedLess,
    LessEqual,
    SignedLessEqual,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompareProvenance {
    pub kind: CompareKind,
    pub lhs: ValueId,
    pub rhs: ValueId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PredicateFact {
    pub id: PredicateId,
    pub block_addr: u64,
    pub condition: ValueId,
    pub comparison: Option<CompareProvenance>,
    /// Comparison at the machine branch program point before algebraic
    /// normalization (for example, `sub_result != 0`).
    pub evaluated_comparison: Option<CompareProvenance>,
    pub true_target: u64,
    pub false_target: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockAssumption {
    pub predecessor: u64,
    pub predicate: PredicateId,
    pub truth: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchPredicateFact {
    pub block_addr: u64,
    pub selector: Option<ValueId>,
    pub cases: Vec<(u64, u64)>,
    pub default: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PredicateFacts {
    pub predicates: BTreeMap<PredicateId, PredicateFact>,
    pub block_assumptions: BTreeMap<u64, Vec<BlockAssumption>>,
    pub switches: BTreeMap<u64, SwitchPredicateFact>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallMemoryEffect {
    ReadOnly,
    WriteOnly,
    ReadWrite,
    Alloc,
    Free,
    Unknown,
}

/// How control reaches and leaves one machine-proven call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallSiteTransfer {
    /// An ordinary call returns to a block in this function.
    Call,
    /// A direct branch enters another function and that callee returns on this
    /// function's behalf.
    TailCall,
}

/// Where a call's transfer goes in the program: an entry, or the sealed slot binding an import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallReach {
    /// The entry it enters: a direct target, or the constant an indirect target holds.
    Entry(u64),
    /// The slot the source states (`CallSlot`, `TailSealedSlot`) binds a sealed import; no entry.
    SealedImportSlot(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSiteFact {
    pub id: CallSiteId,
    pub at: InstId,
    /// Exact raw lifted identity when this fact belongs to an artifact-backed
    /// source machine context. Synthetic/context-free facts leave it absent.
    pub raw_identity: Option<SourceCallSiteIdentity>,
    pub target: ValueId,
    pub direct_target: Option<u64>,
    /// Where the transfer goes in the program, as proven; `None` where nothing proves it (D751).
    pub reaches: Option<CallReach>,
    /// The RAM slot an indirect call loads its target from in its block, bound or not (D521).
    pub target_slot: Option<u64>,
    pub fallthrough: Option<u64>,
    pub transfer: CallSiteTransfer,
    pub memory_effect: CallMemoryEffect,
    /// Who the site calls, as the source's symbol or relocation said.
    pub callee_linkage: r2source::AdvisoryCalleeLinkage,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub struct CallSiteFacts {
    pub by_id: BTreeMap<CallSiteId, CallSiteFact>,
    pub by_inst: crate::dense::IdMap<InstId, CallSiteId>,
    /// Jumps the source names tails that leave with the stack pointer off its entry value: no
    /// call site, since the callee would return past the caller's return address (D796).
    pub off_frame_tails: crate::dense::IdSet<InstId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CallBoundarySlot {
    Register {
        index: u32,
        storage: crate::CanonicalStorageId,
    },
    Stack(i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallBoundaryValueFact {
    pub slot: CallBoundarySlot,
    pub value: ValueId,
}

/// Where a call argument's value comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceCallArgumentValue {
    /// The function never defines this carrier before the call, so the value
    /// the callee receives is the one this function was entered with. No SSA
    /// value is named for it, because nothing in this function read it: a call
    /// takes its arguments implicitly.
    PreservedEntry,
    /// An exact value defined in this function reaches the call.
    Value(ValueId),
}

/// What a call passes at one position it is proven to pass (`SourceCallBoundaryFact::passed_slots`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassedSlot {
    Value(ValueId),
    /// What this function was entered with there, which no value names.
    Entry(crate::CanonicalStorageId),
    /// A register the callee ignores (D165): what is in it is no argument.
    Hole(crate::CanonicalStorageId),
}

impl PassedSlot {
    pub const fn value(self) -> Option<ValueId> {
        match self {
            Self::Value(value) => Some(value),
            Self::Entry(_) | Self::Hole(_) => None,
        }
    }
}

/// One argument carrier at a call boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceCallArgumentFact {
    pub slot: CallBoundarySlot,
    pub value: SourceCallArgumentValue,
    /// The wider register value the walk reached, where the views prove its low
    /// bits are exactly `value` (ROADMAP P5); the certificate checks both.
    pub lane_of: Option<ValueId>,
}

/// Per-callsite proof of a variadic argument count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VariadicCallsiteArgumentCountEvidence {
    pub basis: VariadicCountBasis,
    pub total_argument_count: usize,
}

impl VariadicCallsiteArgumentCountEvidence {
    /// The format literal that counted the tail, where one did.
    pub const fn format(&self) -> Option<&FormatCountEvidence> {
        match &self.basis {
            VariadicCountBasis::Format(format) => Some(format),
            VariadicCountBasis::Count(_) => None,
        }
    }
}

/// What counted a variadic tail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VariadicCountBasis {
    /// A literal format string, read by the rule that names the format parameter.
    Format(FormatCountEvidence),
    /// A constant count argument, which the callee's own loop bounds its tail by.
    Count(TailCountEvidence),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatCountEvidence {
    /// Which rule named the format parameter: radare2's recovered prototype,
    /// or the callee's own body. Orthogonal to `merged_literals`, which is
    /// about the literal rather than the parameter.
    pub parameter_rule: r2source::SourceFormatParameterRule,
    /// Whether several literals reach the format argument and agree on the
    /// count. A count is a property of the format, so formats that agree
    /// prove it the same way one does.
    pub merged_literals: bool,
    pub format_argument_index: usize,
    pub format_literal_address: u64,
    pub format_consumed_argument_count: usize,
    /// Bit `i` is set where tail operand `i` is a floating conversion's.
    pub floating_operands: u64,
}

impl FormatCountEvidence {
    /// Whether tail operand `operand` is a floating conversion's.
    pub fn is_floating(&self, operand: usize) -> bool {
        u32::try_from(operand)
            .ok()
            .and_then(|operand| self.floating_operands.checked_shr(operand))
            .is_some_and(|bits| bits & 1 == 1)
    }
}

/// The tail a callee's loop bound allows, read off the constant the call passes for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TailCountEvidence {
    pub bound: r2source::SourceTailCount,
    pub tail_arguments: usize,
}

/// Why a variadic callsite could not prove and project its own argument list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VariadicCallsiteArgumentCountRefusal {
    MissingFormatParameter,
    FormatArgumentUnavailable,
    FormatArgumentNotLiteral,
    InvalidFormatString,
    ArgumentCountOverflow,
    CallingConventionMismatch,
    InsufficientRegisterArgumentCarriers,
    UnresolvedArgumentCarrier,
    /// The format consumes a floating operand, which the convention carries in
    /// its floating sequence rather than the integer one this recovery walks.
    FloatingVariadicArgument,
    /// A tail operand's class is unstated: a `long double`, a positional gap, or past the
    /// operands a format records (D826, `PrintfConsumedArguments::classable`).
    UnclassedOperand,
    /// The callee's loop bounds its tail by a parameter the call does not carry.
    CountArgumentUnavailable,
    /// The callee's loop bounds its tail by a parameter this call passes no constant for.
    CountArgumentNotConstant,
    /// The callee reads its tail by a test of a flag this call passes no constant for.
    FlagNotConstant,
}

impl VariadicCallsiteArgumentCountRefusal {
    pub const fn kind(self) -> &'static str {
        match self {
            Self::MissingFormatParameter => "missing_format_parameter",
            Self::FormatArgumentUnavailable => "format_argument_unavailable",
            Self::FormatArgumentNotLiteral => "format_argument_not_literal",
            Self::InvalidFormatString => "invalid_format_string",
            Self::ArgumentCountOverflow => "argument_count_overflow",
            Self::CallingConventionMismatch => "calling_convention_mismatch",
            Self::InsufficientRegisterArgumentCarriers => "insufficient_register_argument_carriers",
            Self::UnresolvedArgumentCarrier => "unresolved_argument_carrier",
            Self::FloatingVariadicArgument => "floating_variadic_argument",
            Self::UnclassedOperand => "unclassed_operand",
            Self::CountArgumentUnavailable => "count_argument_unavailable",
            Self::CountArgumentNotConstant => "count_argument_not_constant",
            Self::FlagNotConstant => "flag_not_constant",
        }
    }

    /// The reason in a reader's words; JSON keeps [`Self::kind`].
    pub const fn spelled(self) -> &'static str {
        match self {
            Self::MissingFormatParameter => "no format parameter or tail count is declared",
            Self::FormatArgumentUnavailable => "no value reaches the format argument",
            Self::FormatArgumentNotLiteral => "the format is no literal",
            Self::InvalidFormatString => "the format string does not parse",
            Self::ArgumentCountOverflow => "the format's argument count overflows",
            Self::CallingConventionMismatch => "the convention does not place the tail",
            Self::InsufficientRegisterArgumentCarriers => {
                "the convention has too few argument registers for the tail"
            }
            Self::UnresolvedArgumentCarrier => "a tail argument's carrier is unresolved",
            Self::FloatingVariadicArgument => "the format reads a floating argument",
            Self::UnclassedOperand => "a tail operand's class is unstated",
            Self::CountArgumentUnavailable => "the call passes no count argument",
            Self::CountArgumentNotConstant => "the count argument is no constant",
            Self::FlagNotConstant => "the flag argument is no constant",
        }
    }
}

/// The first fact a call boundary could not prove: why the call is incomplete or its arguments are
/// not the callee's (audit M3). Slots and counts are argument positions, from zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CallBoundaryRefusal {
    /// No machine context or convention describes the call.
    NoConvention,
    /// The callee's declared interface is incomplete.
    InterfaceIncomplete,
    /// The convention passes arguments in a stack area whose place the walk cannot see.
    ArgumentAreaUnseen,
    /// The callee's declaration names argument `index`, and no value reaches it.
    DeclaredArgumentUnreached { index: u32 },
    /// The callee's body states exactly `count` arguments, and one reaches no value.
    StatedArgumentUnreached { count: u32 },
    /// The callee is variadic, and this call's argument count is unproven.
    VariadicCount(VariadicCallsiteArgumentCountRefusal),
    /// The callee declares a result, and no value it leaves reaches the caller.
    ResultUnreached,
    /// The callee takes at least `floor` arguments, and this call writes `written`, past it.
    Floor { floor: u32, written: u32 },
    /// Slot `slot` holds what this function was handed, which the call may pass on.
    MayHandOn { slot: u32 },
    /// Slot `slot` is unwritten, yet this function writes a later one.
    SlotSkipped { slot: u32 },
    /// Slot `slot` holds an earlier call's result, and this function writes a later one.
    ResultPassedOn { slot: u32 },
    /// No callee states an arity: the count is only the registers written before the call.
    CountFromRegisters,
    /// The body sets the convention's vector count for this call alone: the callee is variadic or
    /// unprototyped, and no register proves how many arguments it takes.
    CountRegisterSet,
    /// The callee is an import, which has no body here, and no placed declaration states its
    /// arguments; its stub's arity is the loader's, never the import's (ROADMAP P7).
    ImportUnstated(UnstatedImport),
    /// The caller's convention assigns argument registers by each argument's type, so no run of
    /// written registers counts a call's arguments (D744).
    AssignedByType,
}

/// The one speller of a refusal's words: listings, `pdd` gaps and `afi` read it.
impl std::fmt::Display for CallBoundaryRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let fixed = match *self {
            Self::NoConvention => "no calling convention describes it",
            Self::InterfaceIncomplete => "its declared interface is incomplete",
            Self::ArgumentAreaUnseen => "its stack argument area is not placed",
            Self::DeclaredArgumentUnreached { index } => {
                return write!(f, "no value reaches its declared argument {index}");
            }
            Self::StatedArgumentUnreached { count } => {
                return write!(f, "it takes {count} arguments, and one reaches no value");
            }
            Self::VariadicCount(why) => {
                return write!(
                    f,
                    "variadic, its argument count unproven ({})",
                    why.spelled()
                );
            }
            Self::ResultUnreached => "no value reaches its declared result",
            Self::Floor { floor, written } => {
                return write!(
                    f,
                    "its arity is only at least {floor} (a floor), and this call writes {written}"
                );
            }
            Self::MayHandOn { slot } => {
                return write!(
                    f,
                    "argument slot {slot} may hand on what this function was passed"
                );
            }
            Self::SlotSkipped { slot } => {
                return write!(
                    f,
                    "argument slot {slot} is unwritten, and a later one is written"
                );
            }
            Self::ResultPassedOn { slot } => {
                return write!(
                    f,
                    "argument slot {slot} holds an earlier call's result, and a later one is written"
                );
            }
            Self::CountFromRegisters => "no arity is stated, only the registers written before it",
            Self::CountRegisterSet => {
                "it is handed a vector count: variadic or unprototyped, its argument count unproven"
            }
            Self::ImportUnstated(UnstatedImport::Undeclared) => {
                "the import has no declaration to state its arguments"
            }
            Self::ImportUnstated(UnstatedImport::Unplaced) => {
                "the import's declaration has an argument this convention does not place"
            }
            Self::AssignedByType => {
                "the convention assigns registers by each argument's type, so no register run counts them"
            }
        };
        f.write_str(fixed)
    }
}

/// Why an import states no interface: the engine reads one only off its declaration (ROADMAP P7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnstatedImport {
    /// No table declares it.
    Undeclared,
    /// Its declaration names an argument this convention does not place.
    Unplaced,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceCallBoundaryFact {
    pub call_site: CallSiteId,
    pub at: InstId,
    pub convention: Option<r2source::ConventionId>,
    pub variadic: Option<bool>,
    /// The walk's closed call this is, with what says it never comes back (D384).
    pub never: Option<crate::ExitSite>,
    /// Why nothing decides this call comes back, where the walk kept the code after it anyway (D797).
    pub may_not_return: Option<r2source::ReturnUnknown>,
    pub result_kind: Option<SourceCallResult>,
    /// How many low bytes of `result_kind`'s one register the callee's own header fills
    /// (`SourceFunctionInterface::fills`, D1007); none where no callee's interface says.
    pub callee_fills: Option<u32>,
    /// Result lanes the call may change that no contract states (S36), or that a minted contract leaves
    /// `Unproven` (D212): what the call leaves there is a result no one states, never no value.
    pub unstated_lanes: Box<[crate::CanonicalStorageId]>,
    /// The carrier an unstated result is spelled in: the callee header's, else the convention's
    /// integer lane (D201). None where no lane is unstated.
    pub unstated_carrier: Option<r2source::ResultPlace>,
    pub arguments: Vec<SourceCallArgumentFact>,
    /// The positions the callee's interface or statement says it ignores (holes, D165): each is
    /// passed as a typed residual, so the value reaching it is no read and holds nothing live.
    pub ignored: Box<[u32]>,
    /// What bounds its `CallReads` to the listed registers (D283, D411); none where any may be read.
    pub reads_bound: Option<crate::call_reads::ReadBound>,
    /// How many leading entries of `arguments` the callee's prototype names.
    ///
    /// The rest are the tail a variadic call passes and no prototype can
    /// describe, so they are what makes two call sites of one callee differ.
    /// The split has to travel, because the declaration a rendering owes the
    /// callee can only spell the named ones.
    pub fixed_argument_count: Option<usize>,
    pub variadic_argument_count_evidence: Option<VariadicCallsiteArgumentCountEvidence>,
    pub variadic_argument_count_refusal: Option<VariadicCallsiteArgumentCountRefusal>,
    /// Result values this function actually observes.
    ///
    /// A complete non-void boundary may carry no entries here when the caller
    /// discards the result. `result_kind` still records the callee's exact
    /// result carrier; only a reaching SSA value is absent.
    pub results: Vec<CallBoundaryValueFact>,
    /// False until an ABI-aware boundary pass proves every argument and every
    /// result value the caller observes. An exact discarded result is complete
    /// because there is no caller-side value to identify.
    pub complete: bool,
    /// The same, per coordinate: each listed argument reaches the call. It bounds no arity, since
    /// the list may be the registers this body wrote (`arguments_proven` is the arity verdict).
    pub arguments_complete: bool,
    pub results_complete: bool,
    /// The one "arguments proven" verdict (audit D3): the callee states how many arguments it
    /// takes (a prototype, its exact interface or statement, or a floor no written slot passes)
    /// and each reaches the call. An arity read off the registers written before it is none.
    pub arguments_proven: bool,
    /// How many leading `arguments` the call provably passes: all where `arguments_proven`, else
    /// the positions below a stated floor that reach it; `ignored` says which the callee does not read.
    pub passed: usize,
    /// Why `complete` or `arguments_proven` is false; `None` exactly where both hold.
    pub refusal: Option<CallBoundaryRefusal>,
}

impl SourceCallBoundaryFact {
    /// Whether the call may read an argument location its listed arguments do not name: no
    /// statement of its callee bounds what it reads (`CallReads`), or a stated one is unreached.
    pub const fn may_read_unlisted(&self) -> bool {
        self.reads_bound.is_none() || !self.arguments_proven
    }

    /// The arguments the call provably passes, in position order, even where its arity is refused.
    pub(crate) fn passed_arguments(&self) -> &[SourceCallArgumentFact] {
        self.arguments.get(..self.passed).unwrap_or_default()
    }

    /// What the call passes at each position of `passed_arguments`.
    pub fn passed_slots(&self) -> impl Iterator<Item = PassedSlot> + '_ {
        (self.passed_arguments().iter()).filter_map(|argument| {
            match (argument.slot, argument.value) {
                (CallBoundarySlot::Register { storage, .. }, _) if self.ignores(argument) => {
                    Some(PassedSlot::Hole(storage))
                }
                (_, SourceCallArgumentValue::Value(value)) => Some(PassedSlot::Value(value)),
                (
                    CallBoundarySlot::Register { storage, .. },
                    SourceCallArgumentValue::PreservedEntry,
                ) => Some(PassedSlot::Entry(storage)),
                // The argument area is read as values alone (`reaching_stack_argument_before_call`).
                (CallBoundarySlot::Stack(_), SourceCallArgumentValue::PreservedEntry) => None,
            }
        })
    }

    /// Whether `argument` is a slot the callee ignores (`ignored`).
    pub fn ignores(&self, argument: &SourceCallArgumentFact) -> bool {
        matches!(argument.slot, CallBoundarySlot::Register { index, .. } if self.ignored.contains(&index))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceReturnBoundaryFact {
    pub at: InstId,
    pub values: Vec<CallBoundaryValueFact>,
    /// Exact source-declared return-address carrier consumed by this return.
    pub return_address: Option<SourceReturnAddressFact>,
    /// Exact full-width stack-pointer value reaching this return when the
    /// source interface declares the typed stack-pointer carrier.
    pub exit_stack_pointer: Option<SourceReturnStackPointerFact>,
    /// False when the current source facts cannot distinguish void from an
    /// unresolved return carrier or cannot recover declared exit machine state.
    pub complete: bool,
    /// True when the exit machine state alone is fully recovered: the return
    /// address carrier and the exit stack pointer are both known. This is
    /// independent of whether any ABI described the values the return carries,
    /// so it holds for functions with no recovered ABI at all.
    pub machine_state_complete: bool,
    /// The interface proves no result, so what a caller reads in the result carrier here is unproven.
    pub result_unproven: bool,
    /// Where the interface is unproven and the machine state complete: every register definition
    /// that may reach this return, a call's clobber left out (D254). Empty otherwise.
    pub live_registers: Vec<ValueId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceReturnAddressFact {
    /// Exact source-declared return-address carrier transported to the return.
    pub storage: CanonicalStorageId,
    /// Exact control-target value consumed by the return. This may either be
    /// the carrier itself or the result of one immediately preceding,
    /// full-width `Copy` from that carrier.
    pub value: ValueId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceReturnStackPointerFact {
    /// The lifted function never defines or consumes this carrier, and every
    /// predecessor path reaches the return without a call or overlapping
    /// partial/full-width write. The architectural entry value is therefore
    /// preserved without inventing an SSA value that does not exist.
    PreservedEntry { storage: CanonicalStorageId },
    /// A concrete graph value reaches the return. Its producer, when any, is
    /// rooted by the semantic-obligation inventory.
    ReachingValue {
        storage: CanonicalStorageId,
        value: ValueId,
    },
}

impl SourceReturnStackPointerFact {
    pub const fn storage(self) -> CanonicalStorageId {
        match self {
            Self::PreservedEntry { storage } | Self::ReachingValue { storage, .. } => storage,
        }
    }

    pub const fn value(self) -> Option<ValueId> {
        match self {
            Self::PreservedEntry { .. } => None,
            Self::ReachingValue { value, .. } => Some(value),
        }
    }
}

/// Where a formal parameter arrives (doc/adr-call-boundary.md, "The function's parameters").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormalHome {
    /// An entry register: `abi_storage` the convention's carrier, `graph_storage` the declared lane
    /// SSA reads, `value` its one entry value or lane projection.
    Register {
        abi_storage: CanonicalStorageId,
        graph_storage: CanonicalStorageId,
        value: ValueId,
    },
    /// A caller's argument-area slot `bytes` wide at `offset` from the entry stack pointer.
    Frame {
        object: ObjectId,
        offset: i64,
        bytes: u32,
    },
}

/// One formal parameter of the source interface, at its home.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceFormalParameterFact {
    pub index: u32,
    /// Exact logical projection when the source supplied one.
    pub logical_value: Option<SourceLogicalValue>,
    pub home: FormalHome,
}

impl SourceFormalParameterFact {
    /// The entry value of a register formal.
    pub const fn value(&self) -> Option<ValueId> {
        match self.home {
            FormalHome::Register { value, .. } => Some(value),
            FormalHome::Frame { .. } => None,
        }
    }

    /// The convention's carrier and the declared lane of a register formal.
    pub const fn register(&self) -> Option<(CanonicalStorageId, CanonicalStorageId)> {
        match self.home {
            FormalHome::Register {
                abi_storage,
                graph_storage,
                ..
            } => Some((abi_storage, graph_storage)),
            FormalHome::Frame { .. } => None,
        }
    }

    /// The argument-area object of a stack formal.
    pub const fn object(&self) -> Option<ObjectId> {
        match self.home {
            FormalHome::Frame { object, .. } => Some(object),
            FormalHome::Register { .. } => None,
        }
    }

    /// The formal's width in bytes.
    pub const fn bytes(&self) -> u32 {
        match self.home {
            FormalHome::Register { graph_storage, .. } => graph_storage.size,
            FormalHome::Frame { bytes, .. } => bytes,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub struct SourceBoundaryFacts {
    pub parameters: BTreeMap<u32, SourceFormalParameterFact>,
    pub calls: BTreeMap<CallSiteId, SourceCallBoundaryFact>,
    pub returns: crate::dense::IdMap<InstId, SourceReturnBoundaryFact>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LoopId(pub u32);

/// A control-flow fact that must hold whenever a block executes.
///
/// Switch arms retain all values targeting one edge because a multi-label arm
/// is a disjunction, not several independent guards.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub(crate) enum ControlGuard {
    Branch {
        predicate: PredicateId,
        truth: bool,
    },
    SwitchArm {
        block_addr: u64,
        case_values: Vec<u64>,
        includes_default: bool,
    },
}

/// Canonical control context shared by every path reaching a block.
/// A branch guard in `ControlDomainFacts`' chain of guarded edges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub(crate) struct GuardLinkId(pub(crate) u32);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub(crate) struct ControlDomain {
    pub id: ControlDomainId,
    /// The innermost branch guard; `ControlDomainFacts::guards` reads the rest of its chain.
    pub branch: Option<GuardLinkId>,
    /// One arm per switch whose arm holds, in guard order.
    pub arms: Vec<ControlGuard>,
    pub loops: Vec<LoopId>,
    /// False means the CFG had no fully representable path proof for this block.
    pub complete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructuredLoopKind {
    Natural,
    SelfLoop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoopCarrierEdgeValue {
    pub predecessor: u64,
    pub value: ValueId,
    /// Exact phi input consuming `value` on `predecessor`'s edge.
    ///
    /// Loop-carrier facts are an in-memory prepared-fact contract and are not
    /// part of r2ssa's serde schema, so this field does not change persisted
    /// artifact compatibility.
    pub site: UseSite,
}

impl LoopCarrierEdgeValue {
    /// Prove that this edge names the exact indexed input and predecessor of a
    /// canonical graph phi. This is O(1) in the size of the graph.
    pub fn validate(&self, graph: &SsaGraph) -> bool {
        loop_carrier_phi_input_matches(graph, self.predecessor, self.value, self.site)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "the members of one entity (a certificate, carrier, return or component): a few ids each, where a dense index would cost O(values) per entity"
    )
)]
pub struct LoopCarrierUpdateFact {
    pub predecessor: u64,
    pub value: ValueId,
    /// Exact header-phi input consuming `value` on `predecessor`'s edge.
    pub site: UseSite,
    /// Values bit-identical to `value` through same-width copy chains.
    pub identity_values: BTreeSet<ValueId>,
}

/// Exact program-point role one SSA value has in a certified loop carrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LoopCarrierMemberRole {
    HeaderPhi,
    Entry,
    LatchUpdate,
    UpdateIdentity,
    DominatingInitializer,
    StorageContinuation,
    PostLoopMerge,
    ProjectedPeer,
}

impl LoopCarrierMemberRole {
    /// Whether the role holds the carried state rather than the state entering the loop.
    pub(crate) const fn is_carried(self) -> bool {
        matches!(
            self,
            Self::LatchUpdate | Self::UpdateIdentity | Self::PostLoopMerge
        )
    }
}

/// One sorted, source-owned member row for a loop carrier.
///
/// A value may have more than one role: for example, an update value is also
/// one of its exact copy-chain identities. The dense graph remains the owner of
/// definitions and uses; this row only seals the coalescing relation already
/// proven by those facts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LoopCarrierMemberFact {
    pub value: ValueId,
    pub roles: BTreeSet<LoopCarrierMemberRole>,
}

impl LoopCarrierUpdateFact {
    /// Prove that this update names the exact indexed input and predecessor of
    /// a canonical graph phi. This is O(1) in the size of the graph.
    pub fn validate(&self, graph: &SsaGraph) -> bool {
        loop_carrier_phi_input_matches(graph, self.predecessor, self.value, self.site)
    }
}

/// How one loop-carried value changes on a single trip round the latch.
///
/// Only shapes that can be stated exactly appear here. A recurrence whose step
/// this cannot name is absent rather than approximated: a consumer reading a
/// step is entitled to assume it is the whole truth about the value's motion,
/// and an approximate step would let a renderer spell `a[i]` for a pointer
/// that does not advance the way the spelling claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InductionStep {
    /// `x = x + value`, wrapping at the value's width.
    AddConst(u64),
    /// `x = x - value`, wrapping at the value's width.
    SubConst(u64),
    /// `x = x * multiplier + addend`, wrapping at the value's width, with a
    /// multiplier that is not one -- a unit multiplier is an add or a subtract
    /// and is spelled as one.
    Affine { multiplier: u64, addend: u64 },
}

impl InductionStep {
    /// The value after one trip, given the value before it.
    ///
    /// Wrapping, because the machine wraps: a step that disagreed with the
    /// program at its width would be worse than no step at all.
    pub const fn apply(self, value: u64, width_bits: u32) -> u64 {
        let mask = if width_bits >= 64 {
            u64::MAX
        } else {
            (1u64 << width_bits) - 1
        };
        let stepped = match self {
            Self::AddConst(addend) => value.wrapping_add(addend),
            Self::SubConst(subtrahend) => value.wrapping_sub(subtrahend),
            Self::Affine { multiplier, addend } => {
                value.wrapping_mul(multiplier).wrapping_add(addend)
            }
        };
        stepped & mask
    }
}

/// One loop-carried value whose motion round the latch is known exactly.
///
/// This is induction-variable recovery stated as a fact rather than as a
/// transformation: the merge that carries the value, the value it holds on
/// entry, the value the latch writes back, and the step between them. It is
/// keyed by `ValueId` throughout, because a recurrence recognised by SSA
/// variable spelling is a recurrence that stops being recognised the moment a
/// name changes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct InductionFact {
    pub loop_id: LoopId,
    pub header: u64,
    /// The header merge carrying the value.
    pub phi: ValueId,
    /// What the merge holds on the edge into the loop.
    pub init: ValueId,
    /// What the latch writes back.
    pub update: ValueId,
    /// The latch block whose edge carries `update`.
    pub latch: u64,
    /// At most sixty-four, the widest a `u64` step describes exactly.
    pub width_bits: u32,
    pub step: InductionStep,
}

impl InductionFact {
    /// Prove this fact against the graph that owns it.
    ///
    /// The merge must be a phi, `init` and `update` must both be inputs of it,
    /// and re-deriving the step from `update`'s own definition must produce
    /// the step recorded here. The last check is the one that matters: it
    /// makes a stored step that no longer follows from the graph a validation
    /// failure rather than a fact a consumer would trust.
    pub fn validate(&self, graph: &SsaGraph) -> bool {
        let Some(phi_inst) = graph.def_inst(self.phi) else {
            return false;
        };
        let Some(inst) = graph.inst(phi_inst) else {
            return false;
        };
        if !matches!(inst.payload, InstPayload::Phi { .. }) {
            return false;
        }
        if !graph.inputs(inst.id).contains(&self.init)
            || !graph.inputs(inst.id).contains(&self.update)
        {
            return false;
        }
        induction_step_for_update(graph, self.phi, self.update, self.width_bits) == Some(self.step)
    }
}

/// A loop-carried mutable value proven directly from header phi edges.
///
/// `identity_values` contains phi outputs that denote the carrier state after
/// structured control flow chooses an incoming edge. Entry and update values
/// remain expressions; consumers must not globally replace them with the
/// carrier because their meaning depends on the edge program point.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "the members of one entity (a certificate, carrier, return or component): a few ids each, where a dense index would cost O(values) per entity"
    )
)]
pub struct LoopCarrierFact {
    pub id: SemanticId,
    pub loop_id: LoopId,
    pub header: u64,
    pub phi: ValueId,
    pub width: u32,
    pub identity_values: BTreeSet<ValueId>,
    pub entries: Vec<LoopCarrierEdgeValue>,
    pub updates: Vec<LoopCarrierUpdateFact>,
    /// Entry-valued predecessor edges that dominate the loop header and can
    /// initialize the coalesced carrier before zero-iteration exits.
    pub dominating_initializers: Vec<LoopCarrierEdgeValue>,
    /// Exact members, sorted by `ValueId` and sealed from the role facts above plus post-loop
    /// and projected-peer certificates; the rest of their spans' runs are the spans' to state.
    pub members: Vec<LoopCarrierMemberFact>,
}

impl LoopCarrierFact {
    /// Exact source-owned coalescing membership for this carrier.
    ///
    /// The rows are sealed in [`StructuredLoopFact::validate_carrier_members`];
    /// this projection deliberately contains no second membership algorithm.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "the members of one entity (a certificate, carrier, return or component): a few ids each, where a dense index would cost O(values) per entity"
        )
    )]
    pub fn coalescing_values(&self) -> BTreeSet<ValueId> {
        // A member whose only role is sharing a run with a real member is not
        // the carrier's claim: the run is the span's, and the span offers it to
        // the object under the liveness rule. Claiming it here put the folded
        // intermediates of an update -- `zext(byte)`, the xor -- in the
        // carrier's proposed set, and the carrier is still live where they
        // are written, so the whole union was declined for values that render
        // nothing.
        self.members
            .iter()
            .filter(|member| {
                member
                    .roles
                    .iter()
                    .any(|role| *role != LoopCarrierMemberRole::StorageContinuation)
            })
            .map(|member| member.value)
            .collect()
    }

    /// Validate every retained edge against the graph that owns this fact.
    ///
    /// Entry and update sites must be inputs of this carrier's header phi.
    /// Dominating initializer sites must be inputs of a phi whose output is
    /// one of this carrier's certified identity values.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "the members of one entity (a certificate, carrier, return or component): a few ids each, where a dense index would cost O(values) per entity"
        )
    )]
    pub fn validate(&self, graph: &SsaGraph) -> bool {
        let Some(phi_inst) = graph.def_inst(self.phi) else {
            return false;
        };
        let Some(inst) = graph.inst(phi_inst) else {
            return false;
        };
        if !matches!(inst.payload, InstPayload::Phi { .. })
            || inst.output != Some(self.phi)
            || graph.block(inst.block).map(|block| block.addr) != Some(self.header)
            || self.id != SemanticId::loop_carrier(self.phi)
        {
            return false;
        }

        let entry_values = self
            .entries
            .iter()
            .map(|entry| entry.value)
            .collect::<BTreeSet<_>>();

        self.entries
            .iter()
            .all(|edge| edge.site.inst == phi_inst && edge.validate(graph))
            && self
                .updates
                .iter()
                .all(|update| update.site.inst == phi_inst && update.validate(graph))
            && self.dominating_initializers.iter().all(|edge| {
                edge.site.inst != phi_inst
                    && edge.validate(graph)
                    && entry_values.contains(&edge.value)
                    && graph
                        .inst(edge.site.inst)
                        .and_then(|inst| inst.output)
                        .is_some_and(|output| self.identity_values.contains(&output))
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuredLoopFact {
    pub id: LoopId,
    pub kind: StructuredLoopKind,
    pub header: u64,
    pub latches: Vec<u64>,
    pub body: Vec<u64>,
    pub exits: Vec<u64>,
    pub condition: Option<PredicateId>,
    pub carriers: Vec<LoopCarrierFact>,
    /// How many times the header runs when control leaves through the one exit.
    pub trips: Result<LoopTrips, TripRefusal>,
}

/// The header's runs from entering the loop to leaving it, with the exit test that proves them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopTrips {
    pub count: TripCount,
    pub test: TripTest,
}

/// The runs, stated only for control that leaves through the one exit edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TripCount {
    Exact(u64),
    /// The form's value read unsigned at its width, which `guard` proves is not zero.
    Symbolic {
        form: EntryAffineForm,
        guard: TripGuard,
    },
}

/// The exit comparison a count solves: one induction's merge or update against a bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TripTest {
    pub predicate: PredicateId,
    /// The induction's header merge.
    pub induction: ValueId,
    /// Whether the test reads the update, a step ahead of the merge.
    pub reads_update: bool,
    pub bound: ValueId,
}

/// An assumption holding at `block`, which dominates the header, whose sides differ exactly when the count is nonzero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TripGuard {
    pub block: u64,
    pub assumption: BlockAssumption,
}

/// `Σ coefficient·value + constant` modulo `2^width_bits`, over values the function is entered with.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "a sparse affine form: a few terms each, where a dense index would cost O(values) per form"
    )
)]
pub struct EntryAffineForm {
    pub width_bits: u32,
    /// Nonzero coefficients by entry value.
    pub terms: BTreeMap<ValueId, u64>,
    pub constant: u64,
}

/// Why a loop states no trip count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TripRefusal {
    /// The body returns, branches indirectly or leaves for another function.
    BodyLeaves,
    /// Control leaves the loop by other than exactly one edge.
    MultipleExits,
    /// A trip can reach the latch without passing the exit test.
    ExitSkipped,
    /// The exit test reads no single-latch induction's merge or update at its width.
    ExitNotInduction,
    /// The induction multiplies rather than adds.
    AffineStep,
    /// The step is even and the equality may never hold.
    EvenStep,
    /// The bound is computed inside the loop from something that is not constant.
    BoundVariesInLoop,
    /// The start or bound is not an affine form of entry values.
    BoundNotAffine,
    /// An ordered or inequality exit whose start or bound is not constant.
    CountNotAffine,
    /// An iterate before the exit may wrap its width or cross its sign.
    MayWrap,
    /// The count read at its width may be zero, which is `2^width` trips.
    ZeroNotExcluded,
}

impl StructuredLoopFact {
    /// Recompute and validate the sorted carrier-member rows against their
    /// exact graph, storage-run, and source machine contracts.
    ///
    /// A single [`LoopCarrierFact`] cannot validate projected peers because
    /// peerhood is a relation among the carriers in one loop. Keeping this
    /// check on the loop fact prevents a stored peer row and its owning loop
    /// from becoming two independently mutable answers.
    pub fn validate_carrier_members(
        &self,
        graph: &SsaGraph,
        storage_spans: &StorageSpans,
        machine_context: Option<&SourceMachineContext>,
    ) -> bool {
        if self.carriers.iter().any(|carrier| {
            carrier.loop_id != self.id || carrier.header != self.header || !carrier.validate(graph)
        }) {
            return false;
        }
        let body = self.body.iter().copied().collect::<BTreeSet<_>>();
        let latches = self.latches.iter().copied().collect::<BTreeSet<_>>();
        loop_carrier_member_rows(
            graph,
            self.header,
            &latches,
            &body,
            storage_spans,
            machine_context,
            &self.carriers,
        )
        .is_some_and(|expected| {
            expected.len() == self.carriers.len()
                && self
                    .carriers
                    .iter()
                    .zip(expected)
                    .all(|(carrier, expected)| carrier.members == expected)
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StructuredAccessId {
    pub inst: InstId,
    pub ordinal: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuredMemoryAccessFact {
    pub id: StructuredAccessId,
    pub space: SpaceId,
    pub object: ObjectId,
    pub address: ValueId,
    pub value: Option<ValueId>,
    pub is_write: bool,
    pub width: u32,
    /// The access is an ordering action, never a plain anchor (D842, ruling R1).
    pub synchronises: bool,
    /// True only when exactly one memory-SSA fact annotates this raw subeffect.
    pub provenance_complete: bool,
    /// Where in the object this access lands, when the memory fact states it
    /// exactly. A member of a declared aggregate is the aggregate at an
    /// offset, and this is that offset.
    pub object_offset: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuredRecursiveCallFact {
    pub call_site: CallSiteId,
    pub at: InstId,
    pub target: u64,
}

/// A store that puts back into its object exactly what the object held.
///
/// A stack probe is the case. `or qword [rsp], 0` lifts to a load of the slot,
/// a copy of the loaded value, and a store of that copy back to the same
/// address: the page is touched, which is the instruction's whole purpose, and
/// memory ends as it began. So the store is not an assignment -- rendering it
/// would spell `x = x` for an object nothing ever assigned, which reads an
/// uninitialised variable -- and the load it puts back is not a program read.
///
/// The proof is local and exact: the stored value resolves through copies to a
/// load of the same object at the same offset and width, earlier in the same
/// block, with no other write to that object between the two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryRoundTripCertificate {
    pub write: StructuredAccessId,
    pub read: StructuredAccessId,
    pub object: ObjectId,
    /// Later loads of the same location, in the same block, with no write to
    /// the object between the certified read and them beyond the round trip's
    /// own. The location holds what it held, so each of these reads the value
    /// the certified read already produced and is the same read said again.
    /// The machine spells the flags of a read-modify-write this way: Sleigh
    /// re-loads the address once per flag it sets.
    pub redundant_reads: Vec<StructuredAccessId>,
}

/// One store of a proven constant whose bytes tile a run of declared members.
///
/// C has no spelling for a value wider than its widest scalar, so the store is
/// written as one assignment per member, each taking its slice of the constant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRunStoreCertificate {
    pub inst: InstId,
    pub object: ObjectId,
    pub address: ValueId,
    pub value: ValueId,
    /// Where the stored value is read, so the ledger can say it is not rendered.
    pub value_use: UseSite,
    pub members: Vec<MemberRunStoreMember>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRunStoreMember {
    /// The structured access this member's own assignment is, and is observed at.
    pub access: StructuredAccessId,
    /// How the rendering addresses this part of the object.
    pub place: MemberRunPlace,
    /// Byte offset in the object, which is where the member's name resolves.
    pub offset: u64,
    pub width: u32,
    pub source: MemberRunSource,
}

/// How a decomposed wide store's part is addressed in its object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberRunPlace {
    /// A named member of a struct or union.
    Field(String),
    /// An element of an array, by index. The declaration gives the width.
    Element(u64),
    /// One unit of an object that declares no parts. The width is the
    /// store's own, so the rendering has to spell it.
    Unit { index: u64, bits: u64 },
}

/// What one member of a decomposed wide store receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberRunSource {
    /// The member's slice of a proven constant.
    Constant(u64),
    /// A value exactly as wide as the member, composed into the stored value
    /// at the member's bytes.
    Lane(ValueId),
}

/// Where one byte of a value comes from, through the operations that only
/// move bytes: copies, zero extension, lane insertion and concatenation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ByteSource {
    Constant(u8),
    Lane { value: ValueId, byte: u32 },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub struct StructuredDataflowFacts {
    pub loops: BTreeMap<LoopId, StructuredLoopFact>,
    /// Loop-carried values whose motion round the latch is known exactly,
    /// keyed by the header merge that carries them.
    pub inductions: crate::dense::IdMap<ValueId, InductionFact>,
    /// Blocks on a cycle with more than one entry, inside a loop fact's body or not; `goto` writes it.
    pub unstructured_cycle_blocks: BTreeSet<u64>,
    pub memory_accesses:
        crate::dense::Metered<BTreeMap<StructuredAccessId, StructuredMemoryAccessFact>>,
    /// Each object's accesses in id order, built with `memory_accesses` (D422).
    accesses_by_object: crate::dense::Csr<ObjectId, StructuredAccessId>,
    /// Each instruction's first access's position in `memory_accesses`; ordinals follow it.
    first_access: crate::dense::IdMap<InstId, u32>,
    /// Wide constant stores written out one declared member at a time.
    pub member_run_stores: crate::dense::IdMap<InstId, MemberRunStoreCertificate>,
    pub recursive_calls: BTreeMap<CallSiteId, StructuredRecursiveCallFact>,
}

/// What a body's structured facts are built from.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub(crate) struct StructuredParts {
    pub(crate) loops: BTreeMap<LoopId, StructuredLoopFact>,
    pub(crate) inductions: crate::dense::IdMap<ValueId, InductionFact>,
    pub(crate) unstructured_cycle_blocks: BTreeSet<u64>,
    pub(crate) memory_accesses:
        crate::dense::Metered<BTreeMap<StructuredAccessId, StructuredMemoryAccessFact>>,
    pub(crate) member_run_stores: crate::dense::IdMap<InstId, MemberRunStoreCertificate>,
    pub(crate) recursive_calls: BTreeMap<CallSiteId, StructuredRecursiveCallFact>,
}

impl StructuredDataflowFacts {
    /// The facts with `accesses_by_object` sorted from the accesses, one counting sort, and each
    /// instruction's first position: `O(A + O)`.
    pub(crate) fn new(parts: StructuredParts) -> Self {
        let StructuredParts {
            loops,
            inductions,
            unstructured_cycle_blocks,
            memory_accesses,
            member_run_stores,
            recursive_calls,
        } = parts;
        let objects = (memory_accesses.iter())
            .map(|(_, access)| access.object.0 as usize + 1)
            .max()
            .unwrap_or(0);
        let accesses_by_object = crate::dense::Csr::from_pairs(
            objects,
            (memory_accesses.iter()).map(|(id, access)| (access.object, *id)),
        );
        let mut first_access = crate::dense::IdMap::default();
        for (position, id) in memory_accesses.keys().enumerate() {
            if id.ordinal == 0 {
                first_access.insert(id.inst, u32::try_from(position).unwrap_or(u32::MAX));
            }
        }
        Self {
            loops,
            inductions,
            unstructured_cycle_blocks,
            memory_accesses,
            accesses_by_object,
            first_access,
            member_run_stores,
            recursive_calls,
        }
    }

    /// Where `id` sits in `memory_accesses`, the index of its per-access columns: `O(1)`, since
    /// an instruction's ordinals run from 0 without a gap.
    pub fn position(&self, id: StructuredAccessId) -> Option<usize> {
        let first = *self.first_access.get(id.inst)?;
        usize::try_from(first.checked_add(id.ordinal)?).ok()
    }

    /// The ids of `object`'s accesses, ascending: `O(1)`.
    pub fn access_ids_of(&self, object: ObjectId) -> &[StructuredAccessId] {
        self.accesses_by_object.get(object)
    }

    /// `object`'s accesses, ascending by id: `O(k log A)` for its `k` accesses.
    #[cfg_attr(feature = "work-meter", track_caller)]
    pub fn accesses_of(
        &self,
        object: ObjectId,
    ) -> impl Iterator<Item = &StructuredMemoryAccessFact> {
        (self.accesses_by_object.row(object)).filter_map(|id| self.memory_accesses.get(id))
    }

    /// Every value a loop's header merge takes, where its loop runs a certified number of times
    /// from a constant start by a constant step without wrapping; `None` otherwise. O(log n).
    pub fn induction_range(
        &self,
        phi: ValueId,
        values: &crate::values::ValueRanges,
    ) -> Option<crate::StridedInterval> {
        let evidence = |why: &str| {
            r2il::refusal_evidence!("induction-range", "{phi:?}: {why}");
        };
        let Some(fact) = self.inductions.get(phi) else {
            evidence("no certified induction");
            return None;
        };
        let trips = match &self.loops.get(&fact.loop_id)?.trips {
            Ok(trips) => trips,
            Err(refusal) => {
                evidence(&format!("no run count: {refusal:?}"));
                return None;
            }
        };
        let TripCount::Exact(runs) = trips.count else {
            evidence("the loop's count is symbolic");
            return None;
        };
        let Some(start) = values.get(fact.init).and_then(|init| init.as_constant()) else {
            evidence("the induction starts at no constant");
            return None;
        };
        let width = fact.width_bits;
        let mask = u128::MAX >> (128 - width.clamp(1, 64));
        let reach = |step: u64, up: bool| {
            let travelled = u128::from(step).checked_mul(u128::from(runs.checked_sub(1)?))?;
            let end = match up {
                true => u128::from(start).checked_add(travelled)?,
                false => u128::from(start).checked_sub(travelled)?,
            };
            // A wrap makes the header's values no interval of the start and the step.
            (end <= mask).then_some(end as u64)
        };
        let (step, end, up) = match fact.step {
            InductionStep::AddConst(step) => (step, reach(step, true)?, true),
            InductionStep::SubConst(step) => (step, reach(step, false)?, false),
            InductionStep::Affine { .. } => return None,
        };
        let (low, high) = if up { (start, end) } else { (end, start) };
        Some(crate::StridedInterval::strided(
            width,
            step.max(1),
            low,
            high,
        ))
    }

    /// The memory accesses one instruction makes, by ordinal: a range of the map, `O(log n)`.
    pub fn accesses_at(&self, inst: InstId) -> impl Iterator<Item = &StructuredMemoryAccessFact> {
        let from = StructuredAccessId { inst, ordinal: 0 };
        let to = StructuredAccessId {
            inst,
            ordinal: u32::MAX,
        };
        self.memory_accesses
            .range(from..=to)
            .map(|(_, access)| access)
    }
}

/// Exact, prepared interpretation of an external assumption subject.
///
/// `AnalysisAssumption` keeps the user's source spelling for diagnostics. This
/// certificate is the semantic authority: register subjects retain canonical
/// storage and SSA value identity, and stack subjects retain a typed base and
/// object. Consumers must not re-resolve the source spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreparedAssumptionBindingKind {
    Predicate {
        predicate: PredicateId,
        block_addr: u64,
        predecessor: Option<u64>,
        truth: bool,
    },
    Register {
        storage: CanonicalStorageId,
        value: ValueId,
        state_name: String,
        bits: u32,
    },
    StackSlot {
        base: StackAddressBase,
        offset: i64,
        object: ObjectId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedAssumptionBinding {
    pub assumption: crate::AnalysisAssumption,
    pub binding: PreparedAssumptionBindingKind,
}

#[derive(Debug, Clone)]
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub(crate) struct ObjectModelBuilder<'a> {
    pub(crate) facts: Option<&'a DecompilePrepFacts>,
    pub(crate) addresses: &'a AddressProvenanceFacts,
    pub(crate) declared_slots: &'a DeclaredStackSlots,
    pub(crate) objects: ObjectTable,
    pub(crate) value_objects: BTreeMap<MemoryObjectKey, ObjectId>,
    pub(crate) indexed_addresses: crate::dense::IdMap<ValueId, ValueId>,
    /// How far into its object an address sits, for a member of a declared
    /// aggregate or an address displaced from an object's base.
    pub(crate) interior_offsets: crate::dense::IdMap<ValueId, i64>,
    pub(crate) displaced_indexed_addresses: crate::dense::IdSet<ValueId>,
    pub(crate) indexed_displacements: crate::dense::IdMap<ValueId, i64>,
    /// Frame positions something proves an object starts at: a declared slot,
    /// a direct access, or an address that leaves as a value.
    pub(crate) evidenced_roots: BTreeSet<StackAddressRoot>,
    /// How far each evidenced root's indexed accesses reach.
    pub(crate) evidenced_spans: BTreeMap<StackAddressRoot, i64>,
    /// `evidenced_spans` of the evidenced roots, to find the nearest one over a position.
    covering: super::covering::CoveringSpans,
    /// The evidenced spans that took in another root.
    pub(crate) evidenced_absorbing: BTreeSet<StackAddressRoot>,
    /// How far a callee writes from each root it is handed.
    pub(crate) callee_write_spans: BTreeMap<StackAddressRoot, i64>,
    pub(crate) compiler_slots: Vec<ValueId>,
    /// The positions no frame object extends across.
    pub(crate) frame_boundaries: FrameBoundaries,
    /// What every value can be, for an index's lower bound.
    pub(crate) values: &'a crate::values::ValueRanges,
    /// Addresses whose displaced parent is being resolved, against a cycle.
    pub(crate) resolving: crate::dense::IdSet<ValueId>,
    pub(crate) stack_pointer_carrier: Option<CanonicalStorageId>,
    pub(crate) machine_context: Option<&'a SourceMachineContext>,
    pub(crate) stack_objects: BTreeMap<StackObjectKey, ObjectId>,
    pub(crate) entry_stack_roots: BTreeMap<ObjectId, StackAddressRoot>,
    pub(crate) ambiguous_entry_stack_objects: BTreeSet<ObjectId>,
    pub(crate) address_bits_by_space: BTreeMap<ObjectSpaceId, u32>,
    pub(crate) parameter_objects: BTreeMap<ParameterObjectKey, ObjectId>,
    pub(crate) pointee_objects: BTreeMap<PointeeObjectKey, ObjectId>,
    pub(crate) global_objects: BTreeMap<GlobalObjectKey, ObjectId>,
    pub(crate) escaped_unknown: BTreeMap<ObjectSpaceId, ObjectId>,
    pub(crate) next_object_id: u32,
}

impl<'a> ObjectModelBuilder<'a> {
    pub(crate) fn new(
        facts: Option<&'a DecompilePrepFacts>,
        addresses: &'a AddressProvenanceFacts,
        declared_slots: &'a DeclaredStackSlots,
        machine_context: Option<&'a SourceMachineContext>,
    ) -> Self {
        let escaped_unknown_id = ObjectId(0);
        let mut objects = ObjectTable::default();
        objects.insert(
            escaped_unknown_id,
            ObjectFact {
                id: escaped_unknown_id,
                kind: ObjectKind::EscapedUnknown {
                    space: SpaceId::Ram,
                },
            },
        );
        let mut escaped_unknown = BTreeMap::new();
        escaped_unknown.insert(ObjectSpaceId(SpaceId::Ram), escaped_unknown_id);
        let address_bits_by_space = machine_context
            .filter(|context| context.memory_model().is_coherent())
            .map(|context| {
                context
                    .memory_model()
                    .spaces()
                    .iter()
                    .filter(|space| space.address_bits() > 0 && space.address_bits() <= 64)
                    .map(|space| (ObjectSpaceId(space.space()), space.address_bits()))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            facts,
            addresses,
            declared_slots,
            objects,
            value_objects: BTreeMap::new(),
            indexed_addresses: crate::dense::IdMap::default(),
            interior_offsets: crate::dense::IdMap::default(),
            displaced_indexed_addresses: crate::dense::IdSet::default(),
            indexed_displacements: crate::dense::IdMap::default(),
            evidenced_roots: BTreeSet::new(),
            evidenced_spans: BTreeMap::new(),
            covering: super::covering::CoveringSpans::default(),
            evidenced_absorbing: BTreeSet::new(),
            callee_write_spans: BTreeMap::new(),
            compiler_slots: Vec::new(),
            frame_boundaries: FrameBoundaries::default(),
            values: empty_value_ranges(),
            resolving: crate::dense::IdSet::default(),
            stack_pointer_carrier: machine_context
                .and_then(SourceMachineContext::stack_pointer_carrier),
            machine_context,
            stack_objects: BTreeMap::new(),
            entry_stack_roots: BTreeMap::new(),
            ambiguous_entry_stack_objects: BTreeSet::new(),
            address_bits_by_space,
            parameter_objects: BTreeMap::new(),
            pointee_objects: BTreeMap::new(),
            global_objects: BTreeMap::new(),
            escaped_unknown,
            next_object_id: 1,
        }
    }

    /// The displacement already recorded for an indexed address.
    fn indexed_displacement_of(&self, value: ValueId) -> i64 {
        self.indexed_displacements.get(value).copied().unwrap_or(0)
    }

    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
        )
    )]
    pub(crate) fn build(
        mut self,
        function: &SSAFunction,
        graph: &SsaGraph,
        values: &'a crate::values::ValueRanges,
    ) -> ObjectModel {
        self.values = values;
        if let Some(facts) = self.facts {
            let callee_spans =
                callee_write_spans(facts, function, graph, self.machine_context, values);
            let boundaries = FrameBoundaries::of(facts, graph, self.machine_context);
            for (start, end) in callee_spans.spans.iter().copied() {
                self.callee_write_spans
                    .entry(start)
                    .and_modify(|known| *known = (*known).max(end))
                    .or_insert(end);
            }
            // A MAY write stops at the next compiler slot: the spans and the reach read one end (D368).
            for (start, end) in &mut self.callee_write_spans {
                *end = clipped(&boundaries, *start, *end);
            }
            // A run an escaped address reaches is one object, seeded as a write span; a canary
            // inside it ends nothing, and an unbounded write reaches the next boundary (D290).
            let mut reach = self.callee_write_spans.clone();
            for root in &callee_spans.unbounded {
                let end = boundaries.ceiling(*root).unwrap_or(i64::MAX);
                let known = reach.entry(*root).or_insert(end);
                *known = (*known).max(end);
            }
            self.compiler_slots = super::frame_reach::compiler_slot_addresses(
                (function, graph, facts),
                self.declared_slots,
                &reach,
                self.machine_context,
            );
            let escapes = super::frame_reach::escape_spans(
                (function, graph, facts),
                self.declared_slots,
                &self.compiler_slots,
                self.machine_context,
            );
            for (start, end) in escapes {
                let root = StackAddressRoot {
                    base: StackAddressBase::StackPointer,
                    offset: start,
                };
                let end = clipped(&boundaries, root, end);
                let known = self.callee_write_spans.entry(root).or_insert(end);
                *known = (*known).max(end);
            }
            let evidenced = evidenced_stack_roots(
                facts,
                self.declared_slots,
                graph,
                self.stack_pointer_carrier,
                values,
                &self.callee_write_spans,
                &callee_spans.unbounded,
                &boundaries,
            );
            self.frame_boundaries = boundaries;
            self.covering = super::covering::CoveringSpans::of(&evidenced.spans, &evidenced.roots);
            self.evidenced_roots = evidenced.roots;
            self.evidenced_spans = evidenced.spans;
            self.evidenced_absorbing = evidenced.absorbing;

            let mut stack_roots: Vec<StackAddressRoot> =
                facts.stack_address_roots.values().copied().collect();
            stack_roots.sort_unstable();
            stack_roots.dedup();
            for root in stack_roots {
                if self.evidenced_roots.contains(&root) {
                    self.ensure_stack_object(root);
                }
            }
            for value in facts.stack_address_roots.keys() {
                let _ = self.object_for_address_value(graph, value, SpaceId::Ram);
            }
        }
        let parameter_indices = self
            .addresses
            .parameter_expressions
            .values()
            .map(|expression| expression.parameter)
            .chain(
                self.addresses
                    .pointee_expressions
                    .values()
                    .map(|expression| expression.root),
            )
            .collect::<BTreeSet<_>>();
        for parameter in parameter_indices {
            self.ensure_parameter_object(parameter);
        }
        // Seeded in path order so an object's id does not depend on which
        // access happened to be classified first.
        let pointee_chains = self
            .addresses
            .pointee_expressions
            .values()
            .map(|expression| (expression.root, expression.path.clone()))
            .collect::<BTreeSet<_>>();
        for (root, path) in pointee_chains {
            self.ensure_pointee_chain(root, &path);
        }

        for inst in &graph.insts {
            let crate::InstPayload::Op(op) = &inst.payload else {
                continue;
            };
            let semantics = op.semantics();
            if let Some(cell) = semantics
                .memory
                .stated()
                .and_then(crate::MemoryEffect::cell)
            {
                let _ = self.object_for_address_value(graph, *cell.addr, cell.space);
            }
        }

        // Each stack formal is an argument-area object, read or not (doc/adr-call-boundary.md, S5).
        let stack_formals = (self.machine_context)
            .and_then(SourceMachineContext::function_interface)
            .map(|interface| interface.parameters())
            .unwrap_or_default()
            .iter()
            .filter_map(|parameter| parameter.location().stack());
        for (offset, _) in stack_formals {
            self.ensure_stack_object(StackAddressRoot {
                base: StackAddressBase::StackPointer,
                offset,
            });
        }
        let callee_write_reach = self
            .stack_objects
            .iter()
            .filter_map(|(key, object)| {
                // A span that absorbed the places inside it is the object's extent, whoever's.
                let absorbed = self
                    .evidenced_spans
                    .get(&key.root)
                    .filter(|_| self.evidenced_absorbing.contains(&key.root));
                let end = [self.callee_write_spans.get(&key.root), absorbed]
                    .into_iter()
                    .flatten()
                    .max()?;
                let reach = end.checked_sub(key.root.offset).filter(|reach| *reach >= 0)?;
                let Ok(reach) = u32::try_from(reach) else {
                    r2il::refusal_evidence!(
                        "frame-callee-reach",
                        "{key:?} reaches {end} past every boundary: the object keeps its accesses' extent"
                    );
                    return None;
                };
                Some((*object, reach))
            })
            .collect();
        let frame_ceilings = self
            .stack_objects
            .iter()
            .filter_map(|(key, object)| {
                let ceiling = self.frame_boundaries.ceiling(key.root)?;
                let bytes = u64::try_from(ceiling.checked_sub(key.root.offset)?).ok()?;
                Some((*object, bytes))
            })
            .collect();
        ObjectModel {
            callee_write_reach,
            compiler_slots: self.compiler_slots,
            frame_reach: FrameReach::default(),
            frame_ceilings,
            objects: self.objects,
            value_objects: self.value_objects,
            indexed_addresses: self.indexed_addresses,
            interior_offsets: self.interior_offsets,
            displaced_indexed_addresses: self.displaced_indexed_addresses,
            indexed_displacements: self.indexed_displacements,
            stack_objects: self.stack_objects,
            entry_stack_roots: self.entry_stack_roots,
            address_bits_by_space: self.address_bits_by_space,
            global_objects: self.global_objects,
            escaped_unknown: self.escaped_unknown,
        }
    }

    fn object_for_address_value(
        &mut self,
        graph: &SsaGraph,
        value_id: ValueId,
        space: SpaceId,
    ) -> ObjectId {
        if graph.value(value_id).is_none() {
            return self.ensure_escaped_unknown(space);
        }
        let value = value_id;
        let key = MemoryObjectKey {
            value: value_id,
            space,
        };
        if let Some(object) = self.value_objects.get(&key).copied() {
            return object;
        }

        let _ = self.ensure_escaped_unknown(space);
        let object = if space == SpaceId::Ram {
            if let Some(root) = resolve_stack_root(self.facts, value) {
                // A member of a declared aggregate is that aggregate at an
                // offset, so the address resolves to the slot that contains it.
                let (root, interior) = match self.declared_slots.containing(root) {
                    Some((container, displacement)) => (container, Some(displacement)),
                    None => (root, None),
                };
                // A position nothing proves an object starts at is not one.
                // Inside the span an evidenced root's index reaches it is a
                // place in that buffer, whichever register it was measured
                // from; otherwise the address is its operand's object,
                // displaced.
                if interior.is_none() && !self.evidenced_roots.contains(&root) {
                    // The nearest evidenced span under the root that reaches it.
                    let containing = self.covering.nearest_below(root, root.offset);
                    if let Some(container) = containing {
                        let object = self.ensure_stack_object(container);
                        self.interior_offsets
                            .insert(value_id, root.offset - container.offset);
                        self.value_objects.insert(key, object);
                        return object;
                    }
                    if let Some(object) = self.displaced_object(graph, value_id) {
                        self.value_objects.insert(key, object);
                        return object;
                    }
                }
                let object = self.ensure_stack_object(root);
                if let Some(displacement) = interior {
                    self.interior_offsets.insert(value_id, displacement);
                } else if let Some(entry_root) = resolve_entry_stack_root(self.facts, value) {
                    self.record_entry_stack_root(object, entry_root);
                }
                object
            } else if let Some(root) = resolve_indexed_stack_root(self.facts, value) {
                // An address inside a stack object at an offset the machine
                // computes. It is the same object a constant offset from that
                // base would reach -- `buf[i]` and `buf[0]` are one buffer --
                // so it resolves to that object rather than escaping, which is
                // what left an indexed local with no identity at all.
                match self.indexed_object(graph, value_id) {
                    Some(object) => object,
                    None => {
                        if let Some(index) = self.index_operand_for_indexed_address(graph, value_id)
                        {
                            self.indexed_addresses.insert(value_id, index);
                        }
                        self.ensure_stack_object(root)
                    }
                }
            } else if let Some(object) = self.selected_object(graph, value_id) {
                object
            } else if let Some(expression) = self.addresses.parameter_expression(value_id) {
                self.ensure_parameter_object(expression.parameter)
            } else if let Some(expression) = self.addresses.pointee_expression(value_id) {
                self.ensure_pointee_chain(expression.root, &expression.path)
            } else if let Some(address) = resolve_const_value(graph, self.facts, value) {
                self.ensure_global_object(GlobalObjectKey { space, address })
            } else {
                self.ensure_escaped_unknown(space)
            }
        } else if let Some(address) = resolve_const_value(graph, self.facts, value) {
            self.ensure_global_object(GlobalObjectKey { space, address })
        } else {
            self.ensure_escaped_unknown(space)
        };
        self.value_objects.insert(key, object);
        object
    }

    /// The frame object a select of two of its addresses plus an index lies in, at an offset no
    /// index measures from its base (D260). O(1) per address.
    fn selected_object(&mut self, graph: &SsaGraph, value_id: ValueId) -> Option<ObjectId> {
        let def = |id: ValueId| match &graph.inst(graph.def_inst(id)?)?.payload {
            crate::InstPayload::Op(op) => Some(op.clone()),
            crate::InstPayload::Phi { .. } => None,
        };
        let crate::SSAOp::IntAdd { a, b, .. } = def(value_id)? else {
            return None;
        };
        let select = |id: ValueId| match def(id)? {
            crate::SSAOp::Select(select) => Some([select.if_true, select.if_false]),
            _ => None,
        };
        // A frame-address index was placed by its own root before this rule runs.
        let (arms, index) = match (select(a), select(b)) {
            (Some(arms), None) => (arms, b),
            (None, Some(arms)) => (arms, a),
            _ => return None,
        };
        let [one, two] = arms.map(|arm| self.object_for_address_value(graph, arm, SpaceId::Ram));
        let frame = matches!(
            self.objects.get(&one).map(|fact| &fact.kind),
            Some(ObjectKind::StackSlot { .. } | ObjectKind::FrameObject { .. })
        );
        if one != two || !frame {
            return None;
        }
        self.indexed_addresses.insert(value_id, index);
        self.displaced_indexed_addresses.insert(value_id);
        Some(one)
    }

    /// The object an address displaced from another stack address names:
    /// that address's object, with the displacement carried as the offset
    /// inside it. `None` when the address is not a displacement of one.
    fn displaced_object(&mut self, graph: &SsaGraph, value_id: ValueId) -> Option<ObjectId> {
        if !self.resolving.insert(value_id) {
            return None;
        }
        let result = self
            .displaced_parent(graph, value_id)
            .and_then(|(parent, delta)| {
                graph.value(parent)?;
                let object = self.object_for_address_value(graph, parent, SpaceId::Ram);
                if !matches!(
                    self.objects.get(&object).map(|fact| &fact.kind),
                    Some(ObjectKind::StackSlot { .. } | ObjectKind::FrameObject { .. })
                ) {
                    return None;
                }
                let offset = self.interior_offsets.get(parent).copied().unwrap_or(0) + delta;
                if offset != 0 {
                    self.interior_offsets.insert(value_id, offset);
                }
                Some(object)
            });
        self.resolving.remove(value_id);
        result
    }

    /// The stack address this one is computed from, and by how much.
    fn displaced_parent(&self, graph: &SsaGraph, value_id: ValueId) -> Option<(ValueId, i64)> {
        let inst = graph.inst(graph.def_inst(value_id)?)?;
        let rooted = |id: &ValueId| resolve_stack_root(self.facts, *id).is_some();
        // A displacement is signed at its width: i386's `ebp - 0x34` adds 0xffffffcc (D761).
        let delta = |id: &ValueId| {
            let var = graph.var(*id);
            var.constant_bits()
                .map(|bits| crate::constant::sign_extend(bits, var.size))
        };
        match &inst.payload {
            crate::InstPayload::Op(crate::SSAOp::IntAdd { a, b, .. }) => {
                match (rooted(a), delta(b), rooted(b), delta(a)) {
                    (true, Some(delta), _, _) => Some((*a, delta)),
                    (_, _, true, Some(delta)) => Some((*b, delta)),
                    _ => None,
                }
            }
            crate::InstPayload::Op(crate::SSAOp::IntSub { a, b, .. }) => {
                let delta = delta(b)?;
                rooted(a).then(|| (*a, delta.wrapping_neg()))
            }
            crate::InstPayload::Op(
                crate::SSAOp::Copy { src, .. }
                | crate::SSAOp::Cast { src, .. }
                | crate::SSAOp::CallRestore { src, .. },
            ) => rooted(src).then_some((*src, 0)),
            crate::InstPayload::Phi { .. } => graph
                .inputs(inst.id)
                .iter()
                .copied()
                .find(|input| graph.value(*input).is_some() && rooted(input))
                .map(|input| (input, 0)),
            _ => None,
        }
    }

    /// The object an indexed address reaches: its base operand's, with the
    /// index recorded, and marked displaced when the base is not that object's
    /// own address.
    fn indexed_object(&mut self, graph: &SsaGraph, value_id: ValueId) -> Option<ObjectId> {
        if !self.resolving.insert(value_id) {
            return None;
        }
        let result = (|| {
            let inst = graph.inst(graph.def_inst(value_id)?)?;
            let (base, index) = match &inst.payload {
                crate::InstPayload::Op(crate::SSAOp::IntAdd { a, b, .. }) => {
                    let index = self.index_operand_for_indexed_address(graph, value_id)?;
                    (if index == *a { *b } else { *a }, Some(index))
                }
                crate::InstPayload::Op(
                    crate::SSAOp::Copy { src, .. }
                    | crate::SSAOp::Cast { src, .. }
                    | crate::SSAOp::CallRestore { src, .. },
                ) => (*src, None),
                // Taken back by a constant from an address already inside the
                // object: the same object, at an offset nothing states.
                crate::InstPayload::Op(crate::SSAOp::IntSub { a, b, .. })
                    if graph.var(*b).constant_bits().is_some() =>
                {
                    (*a, None)
                }
                crate::InstPayload::Phi { .. } => (*graph.inputs(inst.id).first()?, None),
                _ => return None,
            };
            graph.value(base)?;
            // A base nothing proves an object starts at reaches its object
            // at the first byte its index takes, and is that object at a
            // negative displacement: `buf[i - 1]` is `buf` from one below.
            let contained = index.and_then(|index| {
                let position = resolve_stack_root(self.facts, base)?;
                if self.evidenced_roots.contains(&position) {
                    return None;
                }
                let first = self
                    .values
                    .lower_bound(index)
                    .and_then(|lower| i64::try_from(lower).ok())?;
                let reached = position.offset.checked_add(first)?;
                let at = StackAddressRoot {
                    base: position.base,
                    offset: reached,
                };
                let container = match self.evidenced_roots.contains(&at) {
                    true => at,
                    false => self.covering.nearest_below(at, reached)?,
                };
                Some((container, position.offset - container.offset))
            });
            let object = match contained {
                Some((container, displacement)) => {
                    let object = self.ensure_stack_object(container);
                    if displacement != 0 {
                        self.interior_offsets.insert(base, displacement);
                    }
                    self.value_objects.insert(
                        MemoryObjectKey {
                            value: base,
                            space: SpaceId::Ram,
                        },
                        object,
                    );
                    object
                }
                None => self.object_for_address_value(graph, base, SpaceId::Ram),
            };
            if !matches!(
                self.objects.get(&object).map(|fact| &fact.kind),
                Some(ObjectKind::StackSlot { .. } | ObjectKind::FrameObject { .. })
            ) {
                return None;
            }
            // A constant added to an address that is already indexed does not
            // index it again: `(table + i * 8) + 4` is the same element four
            // bytes in. The index stays the base's and the constant joins the
            // displacement, which is how a machine that folds a member offset
            // into its addressing mode spells the second half of a pair.
            let folded_constant = index
                .and_then(|index| crate::constant::signed_value_of(graph, index))
                .filter(|_| self.indexed_addresses.contains(base));
            let inherited = index.is_none() || folded_constant.is_some();
            let index = folded_constant
                .and(self.indexed_addresses.get(base).copied())
                .or(index)
                .or_else(|| self.indexed_addresses.get(base).copied())?;
            self.indexed_addresses.insert(value_id, index);
            // Where the address starts, when it is not the object's own base:
            // the index measures from there, so the reach does too.
            let displacement = self
                .interior_offsets
                .get(base)
                .copied()
                .unwrap_or_else(|| self.indexed_displacement_of(base))
                .saturating_add(folded_constant.unwrap_or(0));
            if displacement != 0 {
                self.indexed_displacements.insert(value_id, displacement);
            }
            // An index inherited through arithmetic no longer measures from the
            // object's base, so it cannot say which element this is.
            if inherited
                || self
                    .interior_offsets
                    .get(base)
                    .is_some_and(|offset| *offset != 0)
                || self.displaced_indexed_addresses.contains(base)
            {
                self.displaced_indexed_addresses.insert(value_id);
            }
            Some(object)
        })();
        self.resolving.remove(value_id);
        result
    }

    /// The operand of an indexed address that supplies the offset.
    ///
    /// The address is a sum of a value that carries a stack root and one that
    /// does not; the second is the index. Taking it from the graph rather than
    /// from the rendered expression keeps the answer exact -- the renderer
    /// would have to take an address apart again and guess which half is which.
    fn index_operand_for_indexed_address(
        &self,
        graph: &SsaGraph,
        address: ValueId,
    ) -> Option<ValueId> {
        let inst = graph.inst(graph.def_inst(address)?)?;
        let crate::InstPayload::Op(crate::SSAOp::IntAdd { a, b, .. }) = &inst.payload else {
            return None;
        };
        let rooted = |id: &ValueId| {
            resolve_stack_root(self.facts, *id).is_some()
                || resolve_indexed_stack_root(self.facts, *id).is_some()
        };
        match (rooted(a), rooted(b)) {
            (true, false) => Some(*b),
            (false, true) => Some(*a),
            _ => None,
        }
    }

    fn ensure_stack_object(&mut self, root: StackAddressRoot) -> ObjectId {
        let key = StackObjectKey {
            root,
            space: SpaceId::Ram,
        };
        if let Some(object) = self.stack_objects.get(&key).copied() {
            return object;
        }
        let id = self.alloc_object_id();
        self.objects.insert(
            id,
            ObjectFact {
                id,
                kind: ObjectKind::StackSlot {
                    space: SpaceId::Ram,
                    base: root.base,
                    offset: root.offset,
                },
            },
        );
        self.stack_objects.insert(key, id);
        id
    }

    fn ensure_global_object(&mut self, key: GlobalObjectKey) -> ObjectId {
        if let Some(object) = self.global_objects.get(&key).copied() {
            return object;
        }
        let id = self.alloc_object_id();
        self.objects.insert(
            id,
            ObjectFact {
                id,
                kind: ObjectKind::Global {
                    space: key.space,
                    address: key.address,
                },
            },
        );
        self.global_objects.insert(key, id);
        id
    }

    pub(crate) fn record_entry_stack_root(&mut self, object: ObjectId, root: StackAddressRoot) {
        if self.ambiguous_entry_stack_objects.contains(&object) {
            return;
        }
        match self.entry_stack_roots.get(&object) {
            Some(existing) if *existing == root => {}
            Some(_) => {
                self.entry_stack_roots.remove(&object);
                self.ambiguous_entry_stack_objects.insert(object);
            }
            None => {
                self.entry_stack_roots.insert(object, root);
            }
        }
    }

    fn ensure_parameter_object(&mut self, index: usize) -> ObjectId {
        let key = ParameterObjectKey {
            index,
            space: SpaceId::Ram,
        };
        if let Some(object) = self.parameter_objects.get(&key).copied() {
            return object;
        }
        let id = self.alloc_object_id();
        self.objects.insert(
            id,
            ObjectFact {
                id,
                kind: ObjectKind::Parameter {
                    space: SpaceId::Ram,
                    index,
                },
            },
        );
        self.parameter_objects.insert(key, id);
        id
    }

    /// The object at the end of a chain of loads from a parameter, creating
    /// every object along the way. Same path, same objects.
    fn ensure_pointee_chain(&mut self, root: usize, path: &[crate::PointeeStep]) -> ObjectId {
        let mut current = self.ensure_parameter_object(root);
        for step in path {
            let key = PointeeObjectKey {
                base: current,
                offset: step.offset,
                size: step.size,
                space: ObjectSpaceId(SpaceId::Ram),
            };
            current = if let Some(object) = self.pointee_objects.get(&key).copied() {
                object
            } else {
                let id = self.alloc_object_id();
                self.objects.insert(
                    id,
                    ObjectFact {
                        id,
                        kind: ObjectKind::Pointee {
                            space: SpaceId::Ram,
                            base: current,
                            offset: step.offset,
                            size: step.size,
                        },
                    },
                );
                self.pointee_objects.insert(key, id);
                id
            };
        }
        current
    }

    fn ensure_escaped_unknown(&mut self, space: SpaceId) -> ObjectId {
        let key = ObjectSpaceId(space);
        if let Some(object) = self.escaped_unknown.get(&key).copied() {
            return object;
        }
        let id = self.alloc_object_id();
        self.objects.insert(
            id,
            ObjectFact {
                id,
                kind: ObjectKind::EscapedUnknown { space },
            },
        );
        self.escaped_unknown.insert(key, id);
        id
    }

    fn alloc_object_id(&mut self) -> ObjectId {
        let id = ObjectId(self.next_object_id);
        self.next_object_id = self.next_object_id.saturating_add(1);
        id
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReachingAbiState {
    PreservedEntry,
    Value(ValueId),
}

/// What one path back from a boundary contributes to the value reaching it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReachingAbiPath {
    Reaches(ReachingAbiState),
    /// The path re-entered a block already on it without passing a
    /// definition, so it carries whatever the other paths do. A loop nothing
    /// in it writes brings the value that entered it round unchanged, and a
    /// definition inside it would have put a merge at the header first.
    Cycle,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ReachingAbiPolicy {
    pub(crate) allow_distinct_phi_inputs: bool,
    pub(crate) calls_are_barriers: bool,
    /// The stack pointer, whose merges of entry pointers are the entry pointer.
    pub(crate) stack_pointer: Option<CanonicalStorageId>,
    /// The carrier a call transfer moves by itself: the stack pointer, which
    /// the callee's return puts back only where the convention states it. A
    /// call is a barrier for this carrier and for nothing else, because every
    /// other register a call may change is a `CallDefine` the walk sees.
    pub(crate) transfer_carrier: Option<CanonicalStorageId>,
}

/// What reaches the end of `block_addr`, computed once per query.
///
/// A block's answer does not depend on the path that asked for it, except
/// for a block still being walked -- the root, scanned only up to its
/// boundary, or an ancestor on the current path, which a back edge asks
/// about -- and those keep the path's own scan. Without this the walk
/// enumerated every path through a diamond-shaped body and never finished.
/// The backward search for the value an ABI storage holds at a point.
///
/// The graph, the storage being traced and the policy that says
/// what may be crossed are fixed for the whole walk; only the point moves. The
/// two walkers below are mutually recursive, so stating the fixed part once is
/// also what keeps their signatures readable.
#[derive(Clone, Copy)]
pub(crate) struct ReachingAbi<'a> {
    /// The register geometry, which says when the storage wanted is the low
    /// lane of a root a call defines.
    pub(crate) machine_context: &'a crate::SourceMachineContext,
    pub(crate) prep: Option<&'a crate::DecompilePrepFacts>,
    pub(crate) graph: &'a SsaGraph,
    pub(crate) storage: CanonicalStorageId,
    pub(crate) policy: ReachingAbiPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReachingStorageState {
    Unknown,
    PreservedEntry,
    Value(ValueId),
    Conflict,
}

/// The frame positions an object starts at, and how far each reaches.
pub(crate) struct EvidencedStackRoots {
    pub(crate) roots: BTreeSet<StackAddressRoot>,
    pub(crate) spans: BTreeMap<StackAddressRoot, i64>,
    /// The spans that took in another root: their reach is their object's extent.
    pub(crate) absorbing: BTreeSet<StackAddressRoot>,
}

/// Declared stack slots, keyed by the coordinate objects are identified in.
///
/// A source declares every slot in entry coordinates, so the key is the
/// declaration and the object model and the certificates read the same table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DeclaredStackSlots {
    pub(crate) by_key: BTreeMap<(StackAddressBase, i64), SourceStackSlotSpec>,
}

impl DeclaredStackSlots {
    /// The declared slot this coordinate falls inside, and how far into it.
    ///
    /// A member of a declared aggregate is that aggregate at an offset, not an
    /// object of its own, so the address resolves to the slot that contains it.
    pub(crate) fn containing(&self, root: StackAddressRoot) -> Option<(StackAddressRoot, i64)> {
        self.by_key.iter().find_map(|((base, offset), slot)| {
            if *base != root.base || slot.size_bytes() == 0 {
                return None;
            }
            let displacement = root.offset.checked_sub(*offset)?;
            let inside = displacement > 0 && displacement < i64::from(slot.size_bytes());
            inside.then_some((
                StackAddressRoot {
                    base: *base,
                    offset: *offset,
                },
                displacement,
            ))
        })
    }
}

/// The function itself: its blocks, its graph, and the machine it was lifted
/// for.
///
/// The three are read by nearly every collector in this file and are never
/// apart, so they are one thing rather than three parameters each collector
/// repeats.
#[derive(Clone, Copy)]
pub(crate) struct Body<'a> {
    pub(crate) function: &'a SSAFunction,
    pub(crate) prep: Option<&'a crate::DecompilePrepFacts>,
    pub(crate) graph: &'a SsaGraph,
    pub(crate) machine_context: Option<&'a SourceMachineContext>,
}

#[derive(Debug, Clone)]
pub(crate) struct LoopCarrierPeerCandidate {
    pub(crate) phi: ValueId,
    pub(crate) width: u32,
    pub(crate) entries: Vec<LoopCarrierEdgeValue>,
    pub(crate) updates: Vec<LoopCarrierUpdateFact>,
}

#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "the members of one entity (a certificate, carrier, return or component): a few ids each, where a dense index would cost O(values) per entity"
    )
)]
pub(crate) type LoopCarrierMemberRoles = BTreeMap<ValueId, BTreeSet<LoopCarrierMemberRole>>;

/// What the memory annotations say one raw sub-effect touches.
pub(crate) struct RawMemoryProvenance {
    pub(crate) object: ObjectId,
    pub(crate) object_offset: Option<i64>,
    pub(crate) complete: bool,
}

/// Where a recorded effect goes, and the counter that orders the effects one
/// instruction produces.
pub(crate) struct EffectSink<'a> {
    pub(crate) facts: &'a mut BTreeMap<StructuredAccessId, StructuredMemoryAccessFact>,
    pub(crate) ordinal: &'a mut u32,
}

/// One raw memory access: what it touches, and what it does there.
#[derive(Clone, Copy)]
pub(crate) struct RawAccess {
    pub(crate) address: ValueId,
    pub(crate) space: SpaceId,
    pub(crate) value: Option<ValueId>,
    pub(crate) is_write: bool,
    pub(crate) width: u32,
    /// An ordering action (D842): it mints a version and never anchors a round trip.
    pub(crate) synchronises: bool,
}
