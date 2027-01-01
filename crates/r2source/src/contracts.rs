//! Source-owned storage, type, ABI, stack, and call-site contracts.
//!
//! These values are validated data, not certification authority. Only an
//! [`OwnedFunctionSnapshot`] created by the audited snapshot-ingress module
//! binds them to one immutable source capture.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::ConventionId;

use crate::type_graph::{
    SourceCarrierKind, SourceCarrierProjection, SourceLogicalValue, SourceType, SourceTypeGraph,
    SourceTypeKind,
};

/// Name-independent storage identity retained from a lifted varnode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CanonicalStorageSpace {
    Ram,
    Register,
    Unique,
    Constant,
    Custom(u32),
    /// Programmatically synthesized SSA with no lifted storage provenance.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CanonicalStorageId {
    pub space: CanonicalStorageSpace,
    pub offset: u64,
    pub size: u32,
}

/// Where a storage lives, without saying how much of it a write touched.
///
/// A `CanonicalStorageId` records a slice: `EAX` and `RAX` differ in it because
/// they differ in size, which makes two writes to one register look like writes
/// to two places. A location is the register, and the slice is what a
/// particular access took of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CanonicalLocation {
    pub space: CanonicalStorageSpace,
    pub offset: u64,
}

impl CanonicalStorageId {
    /// The place this slice is a slice of.
    pub const fn location(self) -> CanonicalLocation {
        CanonicalLocation {
            space: self.space,
            offset: self.offset,
        }
    }

    /// Whether the two slices share a byte: one space, and byte ranges that meet. The one overlap
    /// rule: ends sum in `u128` (no wrap, no saturation), an empty slice overlaps nothing.
    pub fn overlaps(self, other: Self) -> bool {
        let end = |storage: Self| u128::from(storage.offset) + u128::from(storage.size);
        self.space == other.space
            && self.size > 0
            && other.size > 0
            && u128::from(self.offset) < end(other)
            && u128::from(other.offset) < end(self)
    }

    pub const fn from_varnode(varnode: &r2il::Varnode) -> Self {
        let space = match varnode.space {
            r2il::SpaceId::Ram => CanonicalStorageSpace::Ram,
            r2il::SpaceId::Register => CanonicalStorageSpace::Register,
            r2il::SpaceId::Unique => CanonicalStorageSpace::Unique,
            r2il::SpaceId::Const => CanonicalStorageSpace::Constant,
            r2il::SpaceId::Custom(id) => CanonicalStorageSpace::Custom(id),
        };
        Self {
            space,
            offset: varnode.offset,
            size: varnode.size,
        }
    }

    pub const fn unknown(ordinal: u64, size: u32) -> Self {
        Self {
            space: CanonicalStorageSpace::Unknown,
            offset: ordinal,
            size,
        }
    }

    pub const fn is_unknown(self) -> bool {
        matches!(self.space, CanonicalStorageSpace::Unknown)
    }
}

/// Canonical base used to form a proven stack address.
///
/// `Realigned` is the stack pointer after a mask has aligned it. Its distance
/// from the entry pointer is what the mask threw away, so it is an origin of
/// its own rather than a position in the entry frame. No source declares one:
/// it is recovered from the body and never written back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum StackAddressBase {
    FramePointer,
    StackPointer,
    Realigned,
}

pub const SOURCE_FUNCTION_INTERFACE_SCHEMA_VERSION: u32 = 12;
pub const SOURCE_CALL_SITE_INTERFACE_SCHEMA_VERSION: u32 = 4;

/// Where one parameter or argument lives at a call boundary.
///
/// A convention places its first arguments in registers and the rest in the
/// caller-owned argument area on the stack. Both are the same kind of fact --
/// the caller wrote the value there and the callee reads it from there -- so
/// both are one location and neither is an incomplete version of the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum SourceParameterLocation {
    Register(CanonicalStorageId),
    /// A slot in the argument area. For a function's own parameter the offset
    /// is from the stack pointer as the function was entered, so the first
    /// slot on x86-64 sits at +8 above the return address; for a call-site
    /// argument it is from the stack pointer at the call instruction, before
    /// the transfer spends anything, so the first slot sits at +0.
    Stack {
        offset: i64,
        size_bytes: u32,
        /// The same slot named from the stack pointer the callee finds. A
        /// transfer that pushes no return address leaves the callee the
        /// pointer the jump had, so a tail call's arguments sit here.
        callee_offset: i64,
    },
}

impl SourceParameterLocation {
    pub const fn register(self) -> Option<CanonicalStorageId> {
        match self {
            Self::Register(storage) => Some(storage),
            Self::Stack { .. } => None,
        }
    }

    pub const fn stack(self) -> Option<(i64, u32)> {
        match self {
            Self::Register(_) => None,
            Self::Stack {
                offset, size_bytes, ..
            } => Some((offset, size_bytes)),
        }
    }

    /// The width of the carrier in bytes.
    pub const fn size_bytes(self) -> u32 {
        match self {
            Self::Register(storage) => storage.size,
            Self::Stack { size_bytes, .. } => size_bytes,
        }
    }

    /// A call-site slot `offset` bytes above the stack pointer before a transfer spending `spent`,
    /// with the coordinate the callee finds it at; none on overflow (D386).
    pub const fn before_transfer(offset: i64, size_bytes: u32, spent: i64) -> Option<Self> {
        match offset.checked_add(spent) {
            Some(callee_offset) => Some(Self::Stack {
                offset,
                size_bytes,
                callee_offset,
            }),
            None => None,
        }
    }

    fn is_valid(self) -> bool {
        match self {
            Self::Register(storage) => valid_register_storage(storage),
            Self::Stack {
                offset, size_bytes, ..
            } => size_bytes > 0 && offset.checked_add(i64::from(size_bytes)).is_some(),
        }
    }

    fn overlaps(self, other: Self) -> bool {
        match (self, other) {
            (Self::Register(a), Self::Register(b)) => a.overlaps(b),
            (
                Self::Stack {
                    offset: a,
                    size_bytes: a_size,
                    ..
                },
                Self::Stack {
                    offset: b,
                    size_bytes: b_size,
                    ..
                },
            ) => a < b.saturating_add(i64::from(b_size)) && b < a.saturating_add(i64::from(a_size)),
            _ => false,
        }
    }
}

/// One explicit parameter in a function snapshot, at the location the
/// convention gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceAbiParameterSpec {
    index: u32,
    location: SourceParameterLocation,
    /// The convention slot the parameter is at and what its declared type rests on
    /// (doc/adr-call-boundary.md, "The function's parameters").
    slot: SourceSlot,
}

/// One parameter's convention slot (r2ssa `body_boundary::SlotId`), its section, and its type's
/// basis: `DebugInfo` or `Declared` state a type, any other only a width (D261).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceSlot {
    pub id: u32,
    pub class: crate::convention::SlotClass,
    pub basis: crate::Basis,
}

impl SourceSlot {
    /// Integer slot `id` whose type rests on the width read alone.
    pub const fn integer(id: u32) -> Self {
        Self {
            id,
            class: crate::convention::SlotClass::Integer,
            basis: crate::Basis::Decoded,
        }
    }

    /// Stack slot `id` whose type rests on the width read alone.
    pub const fn stack(id: u32) -> Self {
        Self {
            class: crate::convention::SlotClass::Stack,
            ..Self::integer(id)
        }
    }
}

impl SourceAbiParameterSpec {
    /// A parameter passed in a register, at `slot`.
    pub const fn new(index: u32, storage: CanonicalStorageId, slot: SourceSlot) -> Self {
        Self::with_location(index, SourceParameterLocation::Register(storage), slot)
    }

    /// A parameter passed in the argument area, `offset` bytes above the
    /// stack pointer at entry, at `slot`.
    ///
    /// Entry is already the callee's own view, so the two coordinates agree.
    pub const fn on_stack(index: u32, offset: i64, size_bytes: u32, slot: SourceSlot) -> Self {
        let location = SourceParameterLocation::Stack {
            offset,
            size_bytes,
            callee_offset: offset,
        };
        Self::with_location(index, location, slot)
    }

    pub const fn with_location(
        index: u32,
        location: SourceParameterLocation,
        slot: SourceSlot,
    ) -> Self {
        Self {
            index,
            location,
            slot,
        }
    }

    pub const fn slot(&self) -> SourceSlot {
        self.slot
    }

    pub const fn class(&self) -> crate::convention::SlotClass {
        self.slot.class
    }

    /// Where the parameter comes from: `Convention` for a hole below a read slot.
    pub const fn basis(&self) -> crate::Basis {
        self.slot.basis
    }

    /// An unread slot below a read one: a parameter only by the convention's order.
    pub fn is_hole(&self) -> bool {
        self.basis() == crate::Basis::Convention
    }

    pub const fn index(&self) -> u32 {
        self.index
    }

    pub const fn location(&self) -> SourceParameterLocation {
        self.location
    }

    /// The register this parameter arrives in, when it arrives in one.
    pub const fn register_storage(&self) -> Option<CanonicalStorageId> {
        self.location.register()
    }
}

/// How many fixed arguments a function takes (ROADMAP P7): exactly its parameters, or at least them
/// where a slot past them may be read or handed on; each call counts a variadic tail (`is_variadic`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum SourceArity {
    Exact(usize),
    AtLeast(usize),
}

impl SourceArity {
    /// The arguments a call is known to pass, whichever the arity is.
    pub const fn floor(self) -> usize {
        match self {
            Self::Exact(count) | Self::AtLeast(count) => count,
        }
    }

    pub const fn is_exact(self) -> bool {
        matches!(self, Self::Exact(_))
    }
}

/// Why a call's arity is unproven where a function hands it a slot (doc/adr-verified-layers.md, D37).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum SourceUnprovenCall {
    /// No callee is named: only a statement the call itself makes could state its arity.
    Indirect,
    /// The callee at this entry has no prototype and no stated body (a missing one, or one a
    /// cycle's fixpoint has yet to resolve).
    Unstated(u64),
    /// The callee states its own arity as a floor.
    Floor(u64),
    /// The callee states its arity, and this call's arguments do not reach it.
    Stated(u64),
}

/// A branch of recovery where a slot past a function's parameters may still be read (D37).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum SourceFloorCause {
    /// A transfer the walk did not follow.
    UnresolvedTransfer,
    /// A supervisor entry, which reads registers no operation names.
    SupervisorEntry,
    /// Every register slot is a parameter, and the exits do not agree where the argument area is.
    ArgumentAreaUnplaced,
    /// The argument area is read past register slots not all of which are parameters, across two
    /// slots, or by a read whose place or observation is unproven.
    ArgumentAreaRead,
    /// The argument area is read past more unread slots than recovery holds: the slots below stand.
    ArgumentAreaPastBudget,
    /// An address of the caller's side of the frame (a home or the argument area) leaves the body,
    /// so code outside may read past the parameters.
    ArgumentAreaEscapes,
    /// A register slot past the parameters is read by a kind of read no rule proves.
    RegisterRead,
    /// A slot past the parameters is only stored to its home: -O0 homes parameters it never uses.
    Homed,
    /// The first slot past the parameters may be handed to this call.
    HandedOn(SourceUnprovenCall),
    /// A declared parameter of a class the convention places nowhere here; it and the rest drop.
    Unplaced(SourceUnplacedClass),
    /// The convention assigns registers by each argument's type, which no profile reads (D744).
    AssignedByType,
    /// Entry bytes stand in a register this call reads a slot of, above that slot (D971).
    HandedAbove(SourceUnprovenCall),
}

/// Why a call may read argument locations past the parameters its contract lists (D411).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum SourceUnboundedReads {
    /// The declaration is a library row no header cites: radare2's parameter list is a lower bound.
    UncitedRow,
}

/// A declared class no location takes here (doc/adr-call-boundary.md, Refusals).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum SourceUnplacedClass {
    /// A float of this many bits that is no `float` or `double` (`long double`).
    Float(u32),
    /// An integer wider than one register (`__int128`).
    WideInteger(u32),
    /// A record or array passed by value.
    Aggregate,
    /// A type the declaration does not size.
    Unsized,
    /// A stack slot this convention packs by size (Apple arm64).
    PackedStack,
}

/// Every cause a function's parameters are only a floor, sorted; never empty.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct SourceArityFloor {
    causes: Box<[SourceFloorCause]>,
    /// The argument registers past the parameters a call may read, sorted; `None` where any may be
    /// (D411). Only a body's settled arity states them (D694).
    past: Option<Box<[CanonicalStorageId]>>,
}

impl SourceArityFloor {
    /// The floor those causes make, or `None` where there are none and the arity is exact. A call
    /// that may be handed a slot is named for that alone, not for the bytes above one too.
    pub fn of(causes: impl IntoIterator<Item = SourceFloorCause>) -> Option<Self> {
        let causes: BTreeSet<_> = causes.into_iter().collect();
        let named = |cause: &&SourceFloorCause| match cause {
            SourceFloorCause::HandedAbove(call) => {
                !causes.contains(&SourceFloorCause::HandedOn(*call))
            }
            _ => true,
        };
        (!causes.is_empty()).then(|| Self {
            causes: causes.iter().filter(named).copied().collect(),
            past: None,
        })
    }

    /// The same floor, a call reading no argument register past the parameters but those in `past`.
    #[must_use]
    pub fn reading_past(mut self, past: impl IntoIterator<Item = CanonicalStorageId>) -> Self {
        let past: BTreeSet<_> = past.into_iter().collect();
        self.past = Some(past.into_iter().collect());
        self
    }

    /// The argument registers past the parameters a call may read; `None` where any may be.
    pub fn past(&self) -> Option<&[CanonicalStorageId]> {
        self.past.as_deref()
    }

    pub fn causes(&self) -> &[SourceFloorCause] {
        &self.causes
    }

    /// Whether a slot past the parameters may be read: not where every cause is a home nothing
    /// loads, so a call passes exactly the parameters (D165).
    pub fn reads_past(&self) -> bool {
        !self
            .causes
            .iter()
            .all(|cause| *cause == SourceFloorCause::Homed)
    }

    /// What a caller reads of the floor (`FloorReach`); never its causes' names.
    pub fn reach(&self) -> FloorReach<'_> {
        FloorReach {
            reads_past: self.reads_past(),
            past: self.past(),
        }
    }
}

/// What a caller reads of an arity floor: whether it reads past the parameters, and the argument
/// registers past them it lists (`None` where any may be read).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloorReach<'f> {
    pub reads_past: bool,
    pub past: Option<&'f [CanonicalStorageId]>,
}

/// One parameter a settled arity states (D694): where it is, its slot, and the bits it is read at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceSettledParameter {
    pub location: SourceParameterLocation,
    pub slot: SourceSlot,
    pub bits: u32,
}

/// A settled parameter's logical value: an unsigned integer, or a float in a float slot, of its
/// read bits, appended to `types` where none is that wide; `None` where no type or carrier fits.
fn settled_logical(
    types: &mut Vec<SourceType>,
    parameter: &SourceSettledParameter,
) -> Option<SourceLogicalValue> {
    let kind = match parameter.slot.class {
        crate::convention::SlotClass::Float if matches!(parameter.bits, 32 | 64) => {
            SourceTypeKind::Float
        }
        crate::convention::SlotClass::Float => return None,
        _ if matches!(parameter.bits, 8 | 16 | 32 | 64) => SourceTypeKind::UnsignedInteger,
        _ => return None,
    };
    let bits = u64::from(parameter.bits);
    let carrier = u64::from(parameter.location.size_bytes()).checked_mul(8)?;
    if bits > carrier {
        return None;
    }
    let id = match (types.iter()).position(|held| held.kind() == kind && held.size_bits() == bits) {
        Some(at) => u32::try_from(at).ok()?,
        None => {
            let id = u32::try_from(types.len()).ok()?;
            types.push(SourceType::new(id, kind, bits, bits));
            id
        }
    };
    // A float is its register's whole carrier, as the minted interface reads one.
    let projection = match kind != SourceTypeKind::Float && bits < carrier {
        true => SourceCarrierKind::LowBits,
        false => SourceCarrierKind::Full,
    };
    Some(SourceLogicalValue::new(
        id,
        SourceCarrierProjection::new(projection, 0, bits),
    ))
}

/// How a call a result waits on is named (doc/adr-verified-layers.md, D37).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum SourceUnstatedCall {
    /// No callee is named.
    Indirect,
    /// The callee at this entry states no result.
    Direct(u64),
}

/// A branch of recovery where a function's result is unproven (D37).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum SourceResultCause {
    /// A return path holds what a call defined, and the callee states no result.
    Returned(SourceUnstatedCall),
    /// An exit is a tail transfer to a target stating no result.
    Tailed(SourceUnstatedCall),
    /// The tail transfers state results that differ.
    TailsDisagree,
    /// No return path is reached, and no call that does not return closes the body.
    NoReturn,
    /// A supervisor call or an unseen transfer left a value nothing states at a return.
    Clobbered,
    /// A return path hands back what the caller left in the carrier.
    HandedBack,
    /// The body writes two result registers and its callers' reads do not choose between them.
    Ambiguous,
    /// A return path's value lies outside the carrier or is wider than it.
    Undefined,
    /// The body writes a result lane that no declaration and no reading call decides.
    Written,
    /// Under the closed world no call reads a written result (D202): unread, never void.
    Unread,
    /// A call returns the result on through a cycle of forwarders.
    ForwardCycle,
    /// No citation states the convention's result lanes complete, so no lane is proven empty (S36).
    LanesUnbounded,
    /// The declaration states parameters and no result (a mangled name): every killed lane is open.
    Unstated,
}

/// Where a result is: its register, the low bits the body fills there and what stands above them
/// (doc/adr-result-side.md, "The place of a result"). It states no C sign (RULING 1.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct ResultPlace {
    pub slot: CanonicalStorageId,
    pub bits: u32,
    /// What every such path leaves above `bits`.
    pub above: SourceAbove,
}

/// Every cause a function's result is unproven, sorted; never empty.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct SourceUnprovenResult {
    causes: Box<[SourceResultCause]>,
    seed: Option<ResultPlace>,
}

impl SourceUnprovenResult {
    /// The result those causes leave unproven, or `None` where there are none.
    pub fn of(
        causes: impl IntoIterator<Item = SourceResultCause>,
        seed: Option<ResultPlace>,
    ) -> Option<Self> {
        let causes: BTreeSet<_> = causes.into_iter().collect();
        (!causes.is_empty()).then(|| Self {
            causes: causes.into_iter().collect(),
            seed,
        })
    }

    pub fn causes(&self) -> &[SourceResultCause] {
        &self.causes
    }

    pub const fn seed(&self) -> Option<ResultPlace> {
        self.seed
    }
}

/// Explicit source return contract. Absence of an interface remains unknown;
/// `Void` is therefore materially different from no return information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SourceFunctionReturn {
    Void,
    Register {
        storage: CanonicalStorageId,
    },
    /// One value in two registers, its low half in the first: SysV's RDX:RAX, AAPCS64's X1:X0.
    Pair {
        low: CanonicalStorageId,
        high: CanonicalStorageId,
    },
    /// The body proves no result, which is not a claim that it returns nothing.
    ///
    /// A function whose result boundary is owned by a body nobody read -- a
    /// tail transfer to a target without a prototype -- knows everything about
    /// its parameters and nothing about its result. `Void` would be an active
    /// claim that displaces the caller's convention, so the caller must read
    /// this as unknown and fall back to what its convention says instead.
    Unproven,
}

impl SourceFunctionReturn {
    /// The registers the result occupies: none, one, or a pair's two, low first.
    pub fn storages(self) -> impl Iterator<Item = CanonicalStorageId> {
        let (first, second) = match self {
            Self::Void | Self::Unproven => (None, None),
            Self::Register { storage } => (Some(storage), None),
            Self::Pair { low, high } => (Some(low), Some(high)),
        };
        first.into_iter().chain(second)
    }
}

/// The register a return states, or `fallback` where it states none.
fn storage_or(kind: SourceFunctionReturn, fallback: CanonicalStorageId) -> CanonicalStorageId {
    match kind {
        SourceFunctionReturn::Register { storage } => storage,
        _ => fallback,
    }
}

/// What the bytes of a result register above its value hold (doc/adr-call-boundary.md, "Result
/// width follows five rules").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub enum SourceAbove {
    /// Zero on every path.
    Zero,
    /// The value's sign on every path.
    Sign,
    /// Nothing the callee states: a read of them is a residual.
    Undefined,
}

/// How many low bytes of a result register the value occupies, and what lies above them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct SourceResultWidth {
    pub logical: u8,
    pub above: SourceAbove,
}

impl SourceResultWidth {
    /// The whole of `storage`, which leaves nothing above.
    pub fn whole(storage: CanonicalStorageId) -> Self {
        Self {
            logical: u8::try_from(storage.size).unwrap_or(u8::MAX),
            above: SourceAbove::Undefined,
        }
    }

    /// Whether the value fills all of `storage`.
    pub fn fills(self, storage: CanonicalStorageId) -> bool {
        u32::from(self.logical) >= storage.size
    }

    /// The width either of two paths may leave: the wider value, and a fill both state.
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        Self {
            logical: self.logical.max(other.logical),
            above: match self.above == other.above {
                true => self.above,
                false => SourceAbove::Undefined,
            },
        }
    }
}

impl SourceCallResult {
    /// The whole of one register.
    pub fn register(storage: CanonicalStorageId) -> Self {
        Self::Register {
            storage,
            width: SourceResultWidth::whole(storage),
        }
    }

    /// The registers the call's result occupies, low first.
    pub fn storages(self) -> impl Iterator<Item = CanonicalStorageId> {
        let (first, second) = match self {
            Self::Void => (None, None),
            Self::Register { storage, .. } => (Some(storage), None),
            Self::Pair { low, high } => (Some(low), Some(high)),
            Self::Unproven { integer, float } => (Some(integer), Some(float)),
            Self::Unstated { carrier } => (Some(carrier), None),
        };
        first.into_iter().chain(second)
    }
}

/// Exact source-owned mechanism used to recover the return address and final
/// stack-pointer delta. Absence remains unknown and grants no authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SourceReturnMechanism {
    Stacked {
        stack_offset: i64,
        slot_size_bytes: u32,
        stack_pointer_delta_bytes: u32,
        address_size_bytes: u32,
    },
}

/// Exact source-owned direction in which a callee acquires private stack
/// storage by moving the architectural stack pointer away from its entry
/// value. This is an ownership contract, not an inference from an architecture
/// name, calling-convention string, or observed instruction spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
pub enum SourceStackGrowth {
    LowerAddresses,
    HigherAddresses,
}

/// Revision-bound stack-allocation authority supplied by the immutable source
/// snapshot. While an exact SP move in `growth` remains live and unrestored,
/// the half-open interval between the entry SP and that moved SP belongs to the
/// callee. `implicit_active_sp_bytes` describes exactly that many bytes beyond
/// the active SP in the growth direction, including when the active SP still
/// equals its entry value. This is geometric authority only: a consumer must
/// independently prove that no intervening call or other source-declared
/// invalidation can overwrite the implicit area while any certified value is
/// live. Absence grants no allocation or implicit-stack authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct SourceStackAllocationContract {
    growth: SourceStackGrowth,
    implicit_active_sp_bytes: u32,
}

impl SourceStackAllocationContract {
    /// Construct the exact legacy envelope with no implicit bytes beyond the
    /// active SP. Wire producers for the current schema must still transport
    /// the explicit zero field.
    pub const fn new(growth: SourceStackGrowth) -> Self {
        Self::with_implicit_active_sp_bytes(growth, 0)
    }

    pub const fn with_implicit_active_sp_bytes(
        growth: SourceStackGrowth,
        implicit_active_sp_bytes: u32,
    ) -> Self {
        Self {
            growth,
            implicit_active_sp_bytes,
        }
    }

    pub const fn growth(self) -> SourceStackGrowth {
        self.growth
    }

    pub const fn implicit_active_sp_bytes(self) -> u32 {
        self.implicit_active_sp_bytes
    }

    /// Return the exact half-open entry-SP-relative geometric envelope for
    /// `active_sp_offset`. The active offset must move in the source-owned
    /// growth direction (or remain zero), and all endpoint arithmetic is
    /// checked. This does not prove the implicit portion survives a call.
    pub fn owned_entry_relative_envelope(
        self,
        active_sp_offset: i64,
    ) -> Option<std::ops::Range<i64>> {
        let implicit_bytes = i64::from(self.implicit_active_sp_bytes);
        match self.growth {
            SourceStackGrowth::LowerAddresses if active_sp_offset <= 0 => {
                Some(active_sp_offset.checked_sub(implicit_bytes)?..0)
            }
            SourceStackGrowth::HigherAddresses if active_sp_offset >= 0 => {
                Some(0..active_sp_offset.checked_add(implicit_bytes)?)
            }
            SourceStackGrowth::LowerAddresses | SourceStackGrowth::HigherAddresses => None,
        }
    }

    /// Check that one non-empty byte range is wholly inside the exact owned
    /// envelope for the supplied active SP. This rejects endpoint overflow,
    /// opposite-direction SP movement, and ranges crossing either boundary.
    pub fn owns_entry_relative_range(
        self,
        active_sp_offset: i64,
        offset: i64,
        size_bytes: u32,
    ) -> bool {
        if size_bytes == 0 {
            return false;
        }
        let Some(end) = offset.checked_add(i64::from(size_bytes)) else {
            return false;
        };
        self.owned_entry_relative_envelope(active_sp_offset)
            .is_some_and(|envelope| offset >= envelope.start && end <= envelope.end)
    }

    pub fn owns_entry_relative_reservation(self, offset: i64, size_bytes: u32) -> bool {
        if size_bytes == 0 {
            return false;
        }
        match self.growth {
            SourceStackGrowth::LowerAddresses => {
                offset < 0 && offset.checked_add(i64::from(size_bytes)) == Some(0)
            }
            SourceStackGrowth::HigherAddresses => offset == 0,
        }
    }
}

impl SourceReturnMechanism {
    /// What a transfer spends of the stack pointer under `mechanism`: its return-address slot, or
    /// nothing where the address travels in a register or no mechanism is stated (D386).
    pub fn spent(mechanism: Option<Self>) -> i64 {
        mechanism.map_or(0, |mechanism| {
            i64::from(mechanism.stack_pointer_delta_bytes())
        })
    }

    pub const fn stack_offset(self) -> i64 {
        match self {
            Self::Stacked { stack_offset, .. } => stack_offset,
        }
    }

    pub const fn slot_size_bytes(self) -> u32 {
        match self {
            Self::Stacked {
                slot_size_bytes, ..
            } => slot_size_bytes,
        }
    }

    pub const fn stack_pointer_delta_bytes(self) -> u32 {
        match self {
            Self::Stacked {
                stack_pointer_delta_bytes,
                ..
            } => stack_pointer_delta_bytes,
        }
    }

    pub const fn address_size_bytes(self) -> u32 {
        match self {
            Self::Stacked {
                address_size_bytes, ..
            } => address_size_bytes,
        }
    }
}

/// One exactly sized stack resource supplied by the immutable source snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SourceStackSlotRole {
    /// Compatibility-only resource with no local or parameter-home authority.
    UnclassifiedResource,
    Local,
    ParameterHome {
        parameter_index: u32,
        home_storage: CanonicalStorageId,
    },
    /// The slot is the parameter itself: the caller wrote the value into the
    /// argument area and this function reads it from there. Unlike a home,
    /// nothing in this body ever assigns it, and a read of it is a read of
    /// the parameter.
    Parameter {
        parameter_index: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceStackSlotSpec {
    base: StackAddressBase,
    base_storage: CanonicalStorageId,
    offset: i64,
    size_bytes: u32,
    role: SourceStackSlotRole,
    /// The slot's declared type as a node of the interface's type graph.
    /// Absent when the interface carries no graph or the graph could not
    /// place the declaration; never a guess.
    logical_type: Option<u32>,
    /// Whether the source's debug information declares this slot, as opposed
    /// to radare2 inferring it from the body's stack accesses.
    declared_by_debug_info: bool,
}

impl SourceStackSlotSpec {
    /// Compatibility constructor. The result cannot prove a Local or parameter Home role.
    pub const fn new(
        base: StackAddressBase,
        base_storage: CanonicalStorageId,
        offset: i64,
        size_bytes: u32,
    ) -> Self {
        Self {
            base,
            base_storage,
            offset,
            size_bytes,
            role: SourceStackSlotRole::UnclassifiedResource,
            logical_type: None,
            declared_by_debug_info: false,
        }
    }

    pub const fn new_local(
        base: StackAddressBase,
        base_storage: CanonicalStorageId,
        offset: i64,
        size_bytes: u32,
    ) -> Self {
        Self {
            base,
            base_storage,
            offset,
            size_bytes,
            role: SourceStackSlotRole::Local,
            logical_type: None,
            declared_by_debug_info: false,
        }
    }

    pub const fn new_parameter_home(
        base: StackAddressBase,
        base_storage: CanonicalStorageId,
        offset: i64,
        size_bytes: u32,
        parameter_index: u32,
        home_storage: CanonicalStorageId,
    ) -> Self {
        Self {
            base,
            base_storage,
            offset,
            size_bytes,
            role: SourceStackSlotRole::ParameterHome {
                parameter_index,
                home_storage,
            },
            logical_type: None,
            declared_by_debug_info: false,
        }
    }

    /// A slot that is a stack-passed parameter's own storage.
    pub const fn new_parameter(
        base: StackAddressBase,
        base_storage: CanonicalStorageId,
        offset: i64,
        size_bytes: u32,
        parameter_index: u32,
    ) -> Self {
        Self {
            base,
            base_storage,
            offset,
            size_bytes,
            role: SourceStackSlotRole::Parameter { parameter_index },
            logical_type: None,
            declared_by_debug_info: false,
        }
    }

    /// The same slot with its declared type named as a graph node.
    pub const fn with_logical_type(self, type_id: u32) -> Self {
        Self {
            logical_type: Some(type_id),
            ..self
        }
    }

    pub const fn logical_type(&self) -> Option<u32> {
        self.logical_type
    }

    /// The same slot measured from another origin: its role, its type and
    /// who declared it are unchanged.
    pub const fn measured_from(
        self,
        base: StackAddressBase,
        base_storage: CanonicalStorageId,
        offset: i64,
    ) -> Self {
        Self {
            base,
            base_storage,
            offset,
            ..self
        }
    }

    /// The same slot, stated by the source's debug information.
    pub const fn with_debug_declaration(self) -> Self {
        Self {
            declared_by_debug_info: true,
            ..self
        }
    }

    pub const fn declared_by_debug_info(&self) -> bool {
        self.declared_by_debug_info
    }

    pub const fn base(&self) -> StackAddressBase {
        self.base
    }

    pub const fn base_storage(&self) -> CanonicalStorageId {
        self.base_storage
    }

    pub const fn offset(&self) -> i64 {
        self.offset
    }

    pub const fn size_bytes(&self) -> u32 {
        self.size_bytes
    }

    pub const fn role(&self) -> SourceStackSlotRole {
        self.role
    }
}

/// The register names a source spells for the machine role carriers.
///
/// A name is the only part of a source-reported carrier that means the same
/// thing to the architecture that gets lifted. Everything else about the
/// carrier -- its offset above all -- is stated in the source's own register
/// numbering and has to be re-derived from the name before it can be compared
/// with anything the lift produced.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRoleRegisterNames {
    return_address: Option<SourceRegisterName>,
    stack_pointer: Option<SourceRegisterName>,
    frame_pointer: Option<SourceRegisterName>,
}

/// One register spelling, stored inline.
///
/// Register names are short by construction, and holding one inline keeps the
/// carriers a machine states about itself copyable, which is what every
/// consumer of them already assumes. A name too long for the buffer is refused
/// rather than truncated: a truncated spelling would resolve to a different
/// register, which is the exact failure this type exists to prevent.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SourceRegisterName {
    bytes: [u8; SOURCE_REGISTER_NAME_MAX],
    len: u8,
}

/// Longest register spelling a source may state.
pub const SOURCE_REGISTER_NAME_MAX: usize = 32;

impl SourceRegisterName {
    /// Take a spelling, refusing one that is empty, over-long, or not plain
    /// ASCII -- a register name outside that set is not one this transport can
    /// compare, and guessing at it would place the wrong register.
    pub fn new(name: &str) -> Option<Self> {
        if name.is_empty() || name.len() > SOURCE_REGISTER_NAME_MAX || !name.is_ascii() {
            return None;
        }
        let mut bytes = [0u8; SOURCE_REGISTER_NAME_MAX];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Some(Self {
            bytes,
            len: name.len() as u8,
        })
    }

    pub fn as_str(&self) -> &str {
        // The only constructor accepts ASCII, so the prefix is always UTF-8.
        std::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or("")
    }
}

impl PartialEq for SourceRegisterName {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for SourceRegisterName {}

impl SourceRoleRegisterNames {
    /// A capture that spelled no carrier at all.
    pub const fn none() -> Self {
        Self {
            return_address: None,
            stack_pointer: None,
            frame_pointer: None,
        }
    }

    /// Record what the source called each carrier. An empty spelling is no
    /// name: a carrier the source could not name is one the consumer must do
    /// without, never one it may place by its offset.
    pub fn new(
        return_address: Option<&str>,
        stack_pointer: Option<&str>,
        frame_pointer: Option<&str>,
    ) -> Self {
        let spelled = |name: Option<&str>| name.and_then(SourceRegisterName::new);
        Self {
            return_address: spelled(return_address),
            stack_pointer: spelled(stack_pointer),
            frame_pointer: spelled(frame_pointer),
        }
    }

    pub fn return_address(&self) -> Option<&str> {
        self.return_address.as_ref().map(SourceRegisterName::as_str)
    }

    pub fn stack_pointer(&self) -> Option<&str> {
        self.stack_pointer.as_ref().map(SourceRegisterName::as_str)
    }

    pub fn frame_pointer(&self) -> Option<&str> {
        self.frame_pointer.as_ref().map(SourceRegisterName::as_str)
    }
}

/// What a declared body's own returns leave in one result lane (doc/adr-result-side.md,
/// "Declaration against body"); `None` and `Written` are proven.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
pub enum SourceBodyLane {
    /// Nothing proves either.
    #[default]
    Open,
    /// No return leaves a byte the body defines, or an input's entry byte.
    None,
    /// Every return's value is stated, and one leaves a byte the body defines.
    Written,
}

/// A typed result lane the body of a declared function is read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum SourceTypedLane {
    Integer,
    Float,
}

/// A declared body's integer and float result lanes, each with its register (D331).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
pub struct SourceBodyResult {
    pub integer: Option<(CanonicalStorageId, SourceBodyLane)>,
    pub float: Option<(CanonicalStorageId, SourceBodyLane)>,
}

/// The registers a result may be in beyond what is proven: the integer result register and the
/// float one where the body writes both, and the second integer register where the body also
/// writes it on every return. A call takes what its caller reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceResultCarriers {
    pub integer: CanonicalStorageId,
    pub float: Option<CanonicalStorageId>,
    /// The high half's register, beside a proven or unproven integer result: a call that reads it
    /// takes the pair (doc/adr-language-profile.md, item 1).
    pub second: Option<CanonicalStorageId>,
    /// No return leaves in the integer register a byte the body defines or an input's entry byte
    /// (doc/adr-scratch-result.md, cases 1 to 3), so neither it nor the second register holds a result.
    pub integer_undefined: bool,
    /// The dense lane id of the lane the convention fills after the float one (XMM1, q1), where a
    /// return leaves a written byte there: a call reading both reads one group (result-side ADR).
    pub float_second: Option<u8>,
    /// No return leaves in the float register a byte the body or a stated call result writes: each
    /// is its entry value or what a call left, so the lane states no result (D458).
    pub float_unwritten: bool,
}

impl SourceResultCarriers {
    /// Whether no lane holds a value: the integer register defines nothing at a return and the
    /// float one holds only its entry bytes or a call's leftovers (D458).
    pub const fn hold_no_value(&self) -> bool {
        self.integer_undefined && self.float_unwritten
    }

    /// Whether `storage` is one of them: the integer register, or a lane at the float one's low end.
    pub fn holds(&self, storage: CanonicalStorageId) -> bool {
        storage == self.integer
            || self.float.is_some_and(|float| {
                storage.space == float.space
                    && storage.offset == float.offset
                    && storage.size <= float.size
            })
    }
}

/// The fixed parameter that bounds a variadic callee's tail, and how its value counts the tail
/// (doc/adr-resolved-bodies.md, "Count-driven tail").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceTailCount {
    pub parameter_index: u32,
    pub rule: SourceTailRule,
}

/// How a counting parameter's value bounds the tail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SourceTailRule {
    /// The body runs one trip per tail argument while the value, `width_bytes` wide, is above the
    /// trip count; `signed` compares it signed, so a negative count bounds the tail at none.
    Trips { width_bytes: u32, signed: bool },
    /// A library body reads `then` tail arguments where the flag holds any bit of `any` or every
    /// bit of `all`, and none otherwise (glibc `__OPEN_NEEDS_MODE`).
    Flagged { any: u64, all: u64, then: u8 },
}

impl SourceTailCount {
    pub const fn trips(parameter_index: u32, width_bytes: u32, signed: bool) -> Self {
        Self {
            parameter_index,
            rule: SourceTailRule::Trips {
                width_bytes,
                signed,
            },
        }
    }

    /// The tail arguments a call passing `argument` (its register's bits) may be read for.
    pub fn bound(self, argument: u64) -> Option<usize> {
        let (width_bytes, signed) = match self.rule {
            SourceTailRule::Trips {
                width_bytes,
                signed,
            } => (width_bytes, signed),
            SourceTailRule::Flagged { any, all, then } => {
                let reads = argument & any != 0 || argument & all == all;
                return Some(if reads { usize::from(then) } else { 0 });
            }
        };
        let bits = width_bytes
            .checked_mul(8)
            .filter(|bits| (1..=64).contains(bits))?;
        let value = if bits == 64 {
            argument
        } else {
            argument & ((1u64 << bits) - 1)
        };
        if signed && value >> (bits - 1) != 0 {
            return Some(0);
        }
        usize::try_from(value).ok()
    }

    /// Whether the count is a flag test, which a call that does not fix the flag cannot decide.
    pub const fn is_flagged(self) -> bool {
        matches!(self.rule, SourceTailRule::Flagged { .. })
    }
}

/// An interface's facts that index a parameter: its format parameter, tail count and `va_list`.
struct IndexedFacts {
    format_parameter: Option<crate::confidence::Fact<u32>>,
    tail_count: Option<SourceTailCount>,
    va_list_parameter: Option<u32>,
}

/// Coherent, revision-bound function interface injected by the source owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceFunctionInterface {
    schema_version: u32,
    revision_identity: Box<[u8]>,
    convention: ConventionId,
    parameters: Box<[SourceAbiParameterSpec]>,
    return_kind: SourceFunctionReturn,
    return_address_storage: Option<CanonicalStorageId>,
    stack_pointer_storage: Option<CanonicalStorageId>,
    frame_pointer_storage: Option<CanonicalStorageId>,
    /// How the source spells each role carrier's register.
    ///
    /// The source numbers registers in its own arena, which says nothing about
    /// where the lifted architecture puts the same register: on arm64 the
    /// source calls the link register offset zero and the architecture calls it
    /// 16624. A storage taken from the source therefore names a different
    /// register, or none, until it is resolved through the architecture's own
    /// table -- and a comparison against a value's storage silently never
    /// matched. The name is what survives that translation, so it is what the
    /// capture carries.
    role_register_names: SourceRoleRegisterNames,
    return_mechanism: Option<SourceReturnMechanism>,
    stack_slots: Box<[SourceStackSlotSpec]>,
    /// One entry per parameter, absent where the capture could not place that
    /// parameter's type.
    ///
    /// Dense and non-optional until a root that would not place cost the
    /// function its *whole* graph -- every exact type, every layout and every
    /// source name, because one `double` in a signature had nowhere to go.
    /// A local already survived its own failure; a parameter does now too.
    parameter_logical_values: Box<[Option<SourceLogicalValue>]>,
    return_logical_value: Option<SourceLogicalValue>,
    type_graph: Option<SourceTypeGraph>,
    stack_slot_roles_complete: bool,
    /// Which of this function's own parameters is the format string that
    /// counts a variadic call's tail, and what says so: the declaration
    /// (its basis is the types'), or the body forwarding it to a callee's
    /// format (`Certified`), which only fills a gap a declaration left. A
    /// property of the function, unlike the per-callsite count rule a
    /// literal decides.
    format_parameter: Option<crate::confidence::Fact<u32>>,
    /// Whether arguments continue past the fixed ones, as a declaration or a body's register save
    /// area states; only a proven count (a literal format's conversions) says how many a call passes.
    variadic: bool,
    /// The fixed parameter the body's loop bounds its tail by, where it proves one.
    tail_count: Option<SourceTailCount>,
    /// The fixed parameter a declaration states carries a `va_list` (`Tail::VaList`).
    va_list_parameter: Option<u32>,
    /// Whether the body proves its result is the return address it was called
    /// with, which is what a position-independent code thunk returns.
    body_proven_return_address: bool,
    /// What every return path of the body leaves above a narrower integer result; a declaration
    /// states `Undefined` (doc/adr-result-side.md, section 2).
    result_above: SourceAbove,
    /// Whether the body is a `/GS` check: it returns only past its first argument equalling the
    /// load-config cookie, with no memory effect, and otherwise reaches a call that never returns.
    security_check: bool,
    /// Why the parameters are a floor, where a slot past them may be read or handed on.
    arity_floor: Option<SourceArityFloor>,
    /// Why a call may read past the listed parameters, which still render as its contract.
    unbounded_reads: Option<SourceUnboundedReads>,
    /// Why the result is unproven, where recovery states it.
    unproven_result: Option<SourceUnprovenResult>,
    /// Where the result is unproven, the registers it may be in: each call takes the one its
    /// caller reads.
    result_carriers: Option<SourceResultCarriers>,
    /// What the closed world decided of the result (doc/adr-call-boundary.md, D166).
    closed_result: Option<crate::SourceClosedDecision>,
    /// Whether a return hands back a parameter through a merge: its cause is an entry input.
    result_holds_input: bool,
    /// The body reaches no return: its `Void` states what a call leaves, and no type (S24).
    no_return_reached: bool,
    /// What the body's returns leave in the result lanes, where a declaration states the result.
    body_result: SourceBodyResult,
    /// What the logical types are read from (doc/adr-provenance.md):
    /// `DebugInfo` where the binary declares the body, `Declared` where a
    /// library's prototype was found by an import's name, `CarrierWidth`
    /// where a body recovery minted each carrier's width and declares
    /// nothing of pointer, sign or name. An interface nothing marked claims
    /// no more than `Convention`.
    types: crate::confidence::Confidence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceFunctionInterfaceError {
    InvalidFormatParameterIndex,
    InvalidTailCount,
    EmptyRevisionIdentity,
    InvalidParameterOrder,
    InvalidRegisterStorage,
    InvalidReturnAddressStorage,
    InvalidStackPointerStorage,
    InvalidFramePointerStorage,
    InvalidReturnMechanism,
    OverlappingRegisterStorages,
    InvalidStackSlot,
    InvalidStackSlotRole,
    OverlappingStackSlots,
    /// The logical types do not describe the physical interface. The reason
    /// names which of the five conditions failed: a consumer that only ever
    /// saw the verdict had no way to tell a lane that overran its carrier
    /// from a type nothing could reach.
    InvalidLogicalTypes {
        reason: &'static str,
    },
}

impl std::fmt::Display for SourceFunctionInterfaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let why = match self {
            Self::InvalidFormatParameterIndex => {
                "its format parameter is not one of its parameters"
            }
            Self::InvalidTailCount => {
                "its tail count is not one of its parameters of a variadic body"
            }
            Self::EmptyRevisionIdentity => "it names no source revision",
            Self::InvalidParameterOrder => "its parameters are out of order",
            Self::InvalidRegisterStorage => "a register it names is not a register storage",
            Self::InvalidReturnAddressStorage => "its return address storage is malformed",
            Self::InvalidStackPointerStorage => "its stack pointer storage is malformed",
            Self::InvalidFramePointerStorage => "its frame pointer storage is malformed",
            Self::InvalidReturnMechanism => "its return mechanism is malformed",
            Self::OverlappingRegisterStorages => "two of its registers overlap",
            Self::InvalidStackSlot => "a stack slot it names is malformed",
            Self::InvalidStackSlotRole => "a stack slot's role is malformed",
            Self::OverlappingStackSlots => "two of its stack slots overlap",
            Self::InvalidLogicalTypes { reason } => reason,
        };
        write!(f, "invalid source function interface: {why}")
    }
}

impl std::error::Error for SourceFunctionInterfaceError {}

/// The logical half of an interface: what type each value has, and the
/// graph those types are nodes of.
struct LogicalTypes {
    parameters: Vec<Option<SourceLogicalValue>>,
    returns: Option<SourceLogicalValue>,
    graph: Option<SourceTypeGraph>,
    slots: Vec<SourceStackSlotSpec>,
}

impl LogicalTypes {
    /// These types, checked against the physical interface, with the graph
    /// closed over exactly what they name.
    ///
    /// The graph holds every type the interface names and nothing else. That
    /// is made true here rather than demanded of the caller: a declaration
    /// interned item by item leaves a node nothing names once one item is
    /// dropped, and refusing the interface for it lost every other type.
    ///
    /// An exact interface states a logical value for every parameter and for
    /// a register result. Absence there meant only that a capture could not
    /// type something, and the consumer read it as "the whole carrier", which
    /// is a width nothing stated.
    fn validated(
        self,
        parameters: &[SourceAbiParameterSpec],
        return_kind: SourceFunctionReturn,
        exact: bool,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        let refused = |reason| Err(SourceFunctionInterfaceError::InvalidLogicalTypes { reason });
        let Some(graph) = self.graph.as_ref() else {
            if self.parameters.iter().any(Option::is_some) || self.returns.is_some() {
                return refused("logical values without a type graph");
            }
            if self.slots.iter().any(|slot| slot.logical_type.is_some()) {
                return refused("a slot names a type without a type graph");
            }
            return Ok(self);
        };
        if self.parameters.len() != parameters.len() {
            return refused("one logical value per parameter");
        }
        let unstated_result = return_kind.storages().next().is_some() && self.returns.is_none();
        if exact && (self.parameters.iter().any(Option::is_none) || unstated_result) {
            return refused("an exact interface states every logical value");
        }
        let fits = |value: &Option<SourceLogicalValue>, parameter: &SourceAbiParameterSpec| {
            value.is_none_or(|value| {
                graph.validates_logical_value(value, parameter.location.size_bytes())
            })
        };
        if !self
            .parameters
            .iter()
            .zip(parameters)
            .all(|(v, p)| fits(v, p))
        {
            return refused("a parameter's logical value does not fit its carrier");
        }
        match (return_kind, self.returns) {
            (SourceFunctionReturn::Register { storage }, Some(value))
                if !graph.validates_logical_value(value, storage.size) =>
            {
                return refused("the return's logical value does not fit its carrier");
            }
            (SourceFunctionReturn::Pair { low, high }, Some(value))
                if !graph.validates_logical_value(value, low.size + high.size) =>
            {
                return refused("the return's logical value does not fit its two carriers");
            }
            (SourceFunctionReturn::Void | SourceFunctionReturn::Unproven, Some(_)) => {
                return refused("a return that names no carrier has no logical value");
            }
            _ => {}
        }
        if self
            .slots
            .iter()
            .filter_map(|slot| slot.logical_type)
            .any(|id| !graph.names_object(id))
        {
            return refused("a slot's type is not an object of the graph");
        }
        Ok(self.closed())
    }

    /// The same values, over the graph of only what they name.
    fn closed(self) -> Self {
        let Some(graph) = self.graph.as_ref() else {
            return self;
        };
        let roots = self
            .parameters
            .iter()
            .flatten()
            .chain(&self.returns)
            .map(|value| value.type_id())
            .chain(self.slots.iter().filter_map(|slot| slot.logical_type));
        let closure = graph.closure(roots);
        let renumber = |value: SourceLogicalValue| {
            SourceLogicalValue::new(
                closure.id(value.type_id()).unwrap_or(value.type_id()),
                value.carrier(),
            )
        };
        Self {
            parameters: self
                .parameters
                .iter()
                .map(|value| value.map(renumber))
                .collect(),
            returns: self.returns.map(renumber),
            slots: self
                .slots
                .iter()
                .map(|slot| SourceStackSlotSpec {
                    logical_type: slot.logical_type.and_then(|id| closure.id(id)),
                    ..*slot
                })
                .collect(),
            graph: Some(closure.into_graph()),
        }
    }
}

impl SourceFunctionInterface {
    pub fn new(
        revision_identity: impl Into<Vec<u8>>,
        convention: ConventionId,
        parameters: impl IntoIterator<Item = SourceAbiParameterSpec>,
        return_kind: SourceFunctionReturn,
        stack_slots: impl IntoIterator<Item = SourceStackSlotSpec>,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        Self::new_with_logical_types_internal(
            revision_identity,
            convention,
            parameters,
            return_kind,
            stack_slots,
            Vec::new(),
            None,
            None,
            false,
        )
    }

    pub fn new_exact(
        revision_identity: impl Into<Vec<u8>>,
        convention: ConventionId,
        parameters: impl IntoIterator<Item = SourceAbiParameterSpec>,
        return_kind: SourceFunctionReturn,
        stack_slots: impl IntoIterator<Item = SourceStackSlotSpec>,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        Self::new_with_logical_types_internal(
            revision_identity,
            convention,
            parameters,
            return_kind,
            stack_slots,
            Vec::new(),
            None,
            None,
            true,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "standing structure debt from before D769, not counted by structure-report.sh"
    )]
    pub fn new_with_logical_types(
        revision_identity: impl Into<Vec<u8>>,
        convention: ConventionId,
        parameters: impl IntoIterator<Item = SourceAbiParameterSpec>,
        return_kind: SourceFunctionReturn,
        stack_slots: impl IntoIterator<Item = SourceStackSlotSpec>,
        parameter_logical_values: impl IntoIterator<Item = Option<SourceLogicalValue>>,
        return_logical_value: Option<SourceLogicalValue>,
        type_graph: Option<SourceTypeGraph>,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        Self::new_with_logical_types_internal(
            revision_identity,
            convention,
            parameters,
            return_kind,
            stack_slots,
            parameter_logical_values,
            return_logical_value,
            type_graph,
            false,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "standing structure debt from before D769, not counted by structure-report.sh"
    )]
    pub fn new_exact_with_logical_types(
        revision_identity: impl Into<Vec<u8>>,
        convention: ConventionId,
        parameters: impl IntoIterator<Item = SourceAbiParameterSpec>,
        return_kind: SourceFunctionReturn,
        stack_slots: impl IntoIterator<Item = SourceStackSlotSpec>,
        parameter_logical_values: impl IntoIterator<Item = Option<SourceLogicalValue>>,
        return_logical_value: Option<SourceLogicalValue>,
        type_graph: Option<SourceTypeGraph>,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        Self::new_with_logical_types_internal(
            revision_identity,
            convention,
            parameters,
            return_kind,
            stack_slots,
            parameter_logical_values,
            return_logical_value,
            type_graph,
            true,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "standing structure debt from before D769, not counted by structure-report.sh"
    )]
    fn new_with_logical_types_internal(
        revision_identity: impl Into<Vec<u8>>,
        convention: ConventionId,
        parameters: impl IntoIterator<Item = SourceAbiParameterSpec>,
        return_kind: SourceFunctionReturn,
        stack_slots: impl IntoIterator<Item = SourceStackSlotSpec>,
        parameter_logical_values: impl IntoIterator<Item = Option<SourceLogicalValue>>,
        return_logical_value: Option<SourceLogicalValue>,
        type_graph: Option<SourceTypeGraph>,
        require_exact_stack_slot_roles: bool,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        let revision_identity = revision_identity.into();
        if revision_identity.is_empty() {
            return Err(SourceFunctionInterfaceError::EmptyRevisionIdentity);
        }
        let parameters = parameters.into_iter().collect::<Vec<_>>();
        if parameters
            .iter()
            .enumerate()
            .any(|(index, parameter)| u32::try_from(index) != Ok(parameter.index))
        {
            return Err(SourceFunctionInterfaceError::InvalidParameterOrder);
        }
        if parameters
            .iter()
            .any(|parameter| !parameter.location.is_valid())
            || return_kind
                .storages()
                .any(|storage| !valid_register_storage(storage))
            || matches!(return_kind, SourceFunctionReturn::Pair { low, high }
                if low.overlaps(high))
        {
            return Err(SourceFunctionInterfaceError::InvalidRegisterStorage);
        }
        if parameters.iter().enumerate().any(|(index, parameter)| {
            parameters[index.saturating_add(1)..]
                .iter()
                .any(|other| parameter.location.overlaps(other.location))
        }) {
            return Err(SourceFunctionInterfaceError::OverlappingRegisterStorages);
        }
        let mut stack_slots = stack_slots.into_iter().collect::<Vec<_>>();
        // size zero means the extent was never established, which only an exact role claim may refuse
        if stack_slots.iter().any(|slot| {
            !valid_register_storage(slot.base_storage)
                || (require_exact_stack_slot_roles && slot.size_bytes == 0)
                || slot
                    .offset
                    .checked_add(i64::from(slot.size_bytes))
                    .is_none()
        }) {
            return Err(SourceFunctionInterfaceError::InvalidStackSlot);
        }
        stack_slots.sort_by_key(|slot| (slot.base, slot.offset, slot.size_bytes));
        if stack_slots.iter().enumerate().any(|(index, slot)| {
            stack_slots[index.saturating_add(1)..]
                .iter()
                .any(|other| slot.base == other.base && slot.base_storage != other.base_storage)
        }) {
            return Err(SourceFunctionInterfaceError::InvalidStackSlot);
        }
        if let Some(pair) = stack_slots.windows(2).find(|pair| {
            pair[0].base == pair[1].base
                && pair[0]
                    .offset
                    .checked_add(i64::from(pair[0].size_bytes))
                    .is_none_or(|end| end > pair[1].offset)
        }) {
            r2il::refusal_evidence!(
                "stack-slot-overlap",
                "slot at {:?}{:+} ({} bytes, {:?}) overlaps slot at {:?}{:+} ({} bytes, {:?})",
                pair[0].base,
                pair[0].offset,
                pair[0].size_bytes,
                pair[0].role,
                pair[1].base,
                pair[1].offset,
                pair[1].size_bytes,
                pair[1].role
            );
            return Err(SourceFunctionInterfaceError::OverlappingStackSlots);
        }
        let mut parameter_homes = BTreeSet::new();
        for slot in &stack_slots {
            match slot.role {
                SourceStackSlotRole::UnclassifiedResource => {
                    if require_exact_stack_slot_roles {
                        r2il::refusal_evidence!(
                            "stack-slot-role",
                            "slot at {:?}{:+} ({} bytes) is unclassified in an interface whose roles are stated exact",
                            slot.base,
                            slot.offset,
                            slot.size_bytes
                        );
                        return Err(SourceFunctionInterfaceError::InvalidStackSlotRole);
                    }
                }
                SourceStackSlotRole::Local => {}
                SourceStackSlotRole::Parameter { parameter_index } => {
                    // The slot is a parameter the convention passes on the
                    // stack, and the parameter must say it lives there with
                    // a carrier the slot fits in. More than one slot may
                    // name the same parameter: a debugger's location list
                    // gives the variable a second frame slot over a later
                    // range, and which slot is the parameter's own is decided
                    // by position once the frame is known, not here.
                    let Ok(parameter_index_usize) = usize::try_from(parameter_index) else {
                        return Err(SourceFunctionInterfaceError::InvalidStackSlotRole);
                    };
                    if parameters
                        .get(parameter_index_usize)
                        .is_none_or(|parameter| {
                            parameter.index != parameter_index
                                || parameter.location.stack().is_none_or(|(_, size_bytes)| {
                                    slot.size_bytes == 0 || slot.size_bytes > size_bytes
                                })
                        })
                    {
                        r2il::refusal_evidence!(
                            "stack-slot-role",
                            "slot at {:?}{:+} ({} bytes) names parameter {} which is {:?}",
                            slot.base,
                            slot.offset,
                            slot.size_bytes,
                            parameter_index,
                            parameters
                                .get(parameter_index_usize)
                                .map(|parameter| parameter.location)
                        );
                        return Err(SourceFunctionInterfaceError::InvalidStackSlotRole);
                    }
                }
                SourceStackSlotRole::ParameterHome {
                    parameter_index,
                    home_storage,
                } => {
                    let Ok(parameter_index_usize) = usize::try_from(parameter_index) else {
                        return Err(SourceFunctionInterfaceError::InvalidStackSlotRole);
                    };
                    if !valid_register_storage(home_storage)
                        || parameters
                            .get(parameter_index_usize)
                            .is_none_or(|parameter| {
                                parameter.index != parameter_index
                                    || parameter.register_storage() != Some(home_storage)
                            })
                        || !parameter_homes.insert(parameter_index)
                    {
                        r2il::refusal_evidence!(
                            "stack-slot-role",
                            "home at {:?}{:+} ({} bytes) for parameter {} in {:?} names {:?}; already claimed: {}",
                            slot.base,
                            slot.offset,
                            slot.size_bytes,
                            parameter_index,
                            home_storage,
                            parameters
                                .get(parameter_index_usize)
                                .map(|parameter| parameter.location),
                            parameter_homes.contains(&parameter_index)
                        );
                        return Err(SourceFunctionInterfaceError::InvalidStackSlotRole);
                    }
                }
            }
        }
        let LogicalTypes {
            parameters: parameter_logical_values,
            returns: return_logical_value,
            graph: type_graph,
            slots: stack_slots,
        } = LogicalTypes {
            parameters: parameter_logical_values.into_iter().collect(),
            returns: return_logical_value,
            graph: type_graph,
            slots: stack_slots,
        }
        .validated(&parameters, return_kind, require_exact_stack_slot_roles)?;
        Ok(Self {
            schema_version: SOURCE_FUNCTION_INTERFACE_SCHEMA_VERSION,
            revision_identity: revision_identity.into_boxed_slice(),
            convention,
            parameters: parameters.into_boxed_slice(),
            return_kind,
            return_address_storage: None,
            stack_pointer_storage: None,
            frame_pointer_storage: None,
            role_register_names: SourceRoleRegisterNames::none(),
            return_mechanism: None,
            stack_slots: stack_slots.into_boxed_slice(),
            parameter_logical_values: parameter_logical_values.into_boxed_slice(),
            return_logical_value,
            type_graph,
            stack_slot_roles_complete: require_exact_stack_slot_roles,
            format_parameter: None,
            variadic: false,
            tail_count: None,
            va_list_parameter: None,
            body_proven_return_address: false,
            result_above: SourceAbove::Undefined,
            security_check: false,
            arity_floor: None,
            unbounded_reads: None,
            unproven_result: None,
            result_carriers: None,
            closed_result: None,
            result_holds_input: false,
            no_return_reached: false,
            body_result: SourceBodyResult {
                integer: None,
                float: None,
            },
            types: crate::confidence::Confidence::of(crate::confidence::Basis::Convention),
        })
    }

    /// The same interface over other stack slots, stated against `revision`.
    ///
    /// Every other fact it states is kept: carriers, return mechanism, role
    /// names, the types and what they are read from, the variadic tail and
    /// its format parameter, a body-proven return address. The slots are
    /// checked as an exact interface checks them, and the carriers and the
    /// mechanism are placed on them again in the order their own checks
    /// need: carriers first, since one refuses to move once a mechanism is
    /// bound.
    pub fn restated(
        &self,
        stack_slots: impl IntoIterator<Item = SourceStackSlotSpec>,
        revision_identity: impl Into<Vec<u8>>,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        let rebuilt = Self::new_exact_with_logical_types(
            revision_identity,
            self.convention,
            self.parameters.iter().cloned(),
            self.return_kind,
            stack_slots,
            self.parameter_logical_values.iter().cloned(),
            self.return_logical_value,
            self.type_graph.clone(),
        )?
        .with_role_register_names(self.role_register_names);
        let rebuilt = self.with_machine_of(rebuilt)?;
        let indexed = IndexedFacts {
            format_parameter: self.format_parameter.clone(),
            tail_count: self.tail_count,
            va_list_parameter: self.va_list_parameter,
        };
        Ok(self.carrying(rebuilt, indexed, self.arity_floor.clone()))
    }

    /// This interface restated to `parameters` and `floor` (D694), O(parameters x slots): a kept
    /// location keeps its type, facts follow it; dropping a format, count or `va_list` is an error.
    pub fn with_settled_parameters(
        &self,
        parameters: &[SourceSettledParameter],
        floor: Option<SourceArityFloor>,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        let index_of = |location: SourceParameterLocation| {
            let at = parameters
                .iter()
                .position(|kept| kept.location == location)?;
            u32::try_from(at).ok()
        };
        let moved = |old: u32| {
            let old = self.parameters.get(usize::try_from(old).ok()?)?;
            index_of(old.location)
        };
        let refused = || SourceFunctionInterfaceError::InvalidParameterOrder;
        let mut types = (self.type_graph.as_ref()).map(|graph| graph.types().to_vec());
        let mut logical = Vec::with_capacity(parameters.len());
        let mut specs = Vec::with_capacity(parameters.len());
        for (index, parameter) in parameters.iter().enumerate() {
            let index = u32::try_from(index).map_err(|_| refused())?;
            specs.push(SourceAbiParameterSpec::with_location(
                index,
                parameter.location,
                parameter.slot,
            ));
            let held = (self.parameters.iter())
                .position(|own| own.location == parameter.location)
                .and_then(|at| self.parameter_logical_values.get(at).copied().flatten());
            logical.push(match (held, types.as_mut()) {
                (Some(value), _) => Some(value),
                (None, Some(types)) => settled_logical(types, parameter),
                (None, None) => None,
            });
        }
        let type_graph = match (types, self.type_graph.as_ref()) {
            (Some(types), Some(graph)) => Some(
                SourceTypeGraph::new(types, graph.aggregates().to_vec()).map_err(|_| refused())?,
            ),
            _ => None,
        };
        let rebuilt = Self::new_with_logical_types_internal(
            self.revision_identity.to_vec(),
            self.convention,
            specs,
            self.return_kind,
            self.stack_slots_moved(moved),
            logical,
            self.return_logical_value,
            type_graph,
            self.stack_slot_roles_complete,
        )?
        .with_role_register_names(self.role_register_names);
        let rebuilt = self.with_machine_of(rebuilt)?;
        let indexed = self.indexed_facts_moved(|old| moved(old).ok_or_else(refused))?;
        Ok(self.carrying(rebuilt, indexed, floor))
    }

    /// The stack slots with each parameter's index `moved`; one whose parameter is gone is dropped.
    fn stack_slots_moved(&self, moved: impl Fn(u32) -> Option<u32>) -> Vec<SourceStackSlotSpec> {
        let slots = self.stack_slots.iter().filter_map(|slot| {
            let role = match slot.role {
                SourceStackSlotRole::Parameter { parameter_index } => {
                    SourceStackSlotRole::Parameter {
                        parameter_index: moved(parameter_index)?,
                    }
                }
                SourceStackSlotRole::ParameterHome {
                    parameter_index,
                    home_storage,
                } => SourceStackSlotRole::ParameterHome {
                    parameter_index: moved(parameter_index)?,
                    home_storage,
                },
                role => role,
            };
            Some(SourceStackSlotSpec { role, ..*slot })
        });
        slots.collect::<Vec<_>>()
    }

    /// `rebuilt`, a reconstruction of this interface, with its return address, stack and frame
    /// pointers bound again, then its return mechanism, as `restated` states their checks need.
    fn with_machine_of(&self, mut rebuilt: Self) -> Result<Self, SourceFunctionInterfaceError> {
        if let Some(storage) = self.return_address_storage {
            rebuilt = rebuilt.with_return_address_storage(storage)?;
        }
        if let Some(storage) = self.stack_pointer_storage {
            rebuilt = rebuilt.with_stack_pointer_storage(storage)?;
        }
        if let Some(storage) = self.frame_pointer_storage {
            rebuilt = rebuilt.with_frame_pointer_storage(storage)?;
        }
        if let Some(mechanism) = self.return_mechanism {
            rebuilt = rebuilt.with_exact_stacked_return(
                mechanism.stack_offset(),
                mechanism.slot_size_bytes(),
                mechanism.stack_pointer_delta_bytes(),
                mechanism.address_size_bytes(),
            )?;
        }
        Ok(rebuilt)
    }

    /// The format parameter, tail count and `va_list` parameter, each at its index `moved`.
    fn indexed_facts_moved(
        &self,
        moved: impl Fn(u32) -> Result<u32, SourceFunctionInterfaceError>,
    ) -> Result<IndexedFacts, SourceFunctionInterfaceError> {
        let format_parameter = match &self.format_parameter {
            Some(fact) => Some(crate::confidence::Fact {
                value: moved(fact.value)?,
                confidence: fact.confidence.clone(),
            }),
            None => None,
        };
        let tail_count = match self.tail_count {
            Some(count) => Some(SourceTailCount {
                parameter_index: moved(count.parameter_index)?,
                ..count
            }),
            None => None,
        };
        let va_list_parameter = match self.va_list_parameter {
            Some(index) => Some(moved(index)?),
            None => None,
        };
        Ok(IndexedFacts {
            format_parameter,
            tail_count,
            va_list_parameter,
        })
    }

    /// `rebuilt` carrying every fact of this interface past its parameters and slots, those that
    /// index a parameter and the floor as given.
    fn carrying(
        &self,
        rebuilt: Self,
        indexed: IndexedFacts,
        arity_floor: Option<SourceArityFloor>,
    ) -> Self {
        let IndexedFacts {
            format_parameter,
            tail_count,
            va_list_parameter,
        } = indexed;
        Self {
            format_parameter,
            variadic: self.variadic,
            tail_count,
            va_list_parameter,
            body_proven_return_address: self.body_proven_return_address,
            result_above: self.result_above,
            security_check: self.security_check,
            arity_floor,
            unbounded_reads: self.unbounded_reads,
            unproven_result: self.unproven_result.clone(),
            result_carriers: self.result_carriers,
            closed_result: self.closed_result,
            result_holds_input: self.result_holds_input,
            no_return_reached: self.no_return_reached,
            body_result: self.body_result,
            types: self.types.clone(),
            ..rebuilt
        }
    }

    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub const fn revision_identity(&self) -> &[u8] {
        &self.revision_identity
    }

    pub const fn convention(&self) -> ConventionId {
        self.convention
    }

    /// Whether a call site's argument location names the same carrier as one
    /// of this function's parameters.
    ///
    /// A register is the same register on both sides. A stack slot is named
    /// from the caller's stack pointer at the call and from this function's
    /// stack pointer at entry, and the two differ by exactly what the
    /// transfer spends -- the return-address slot the return mechanism
    /// states, or nothing where the address travels in a register.
    pub fn argument_location_matches_parameter(
        &self,
        argument: SourceParameterLocation,
        parameter: SourceParameterLocation,
    ) -> bool {
        match (argument, parameter) {
            (SourceParameterLocation::Register(a), SourceParameterLocation::Register(b)) => a == b,
            (
                SourceParameterLocation::Stack {
                    offset: call_offset,
                    size_bytes: call_size,
                    ..
                },
                SourceParameterLocation::Stack {
                    offset: entry_offset,
                    size_bytes: entry_size,
                    ..
                },
            ) => {
                let spent = SourceReturnMechanism::spent(self.return_mechanism);
                call_size == entry_size && call_offset.checked_add(spent) == Some(entry_offset)
            }
            _ => false,
        }
    }

    /// `location`, a parameter named from the entry pointer, named from the call's pointer before the
    /// transfer: the one translation of the return-address spend; none on overflow (D386).
    pub fn at_call_site(
        &self,
        location: SourceParameterLocation,
    ) -> Option<SourceParameterLocation> {
        match location {
            SourceParameterLocation::Stack {
                offset,
                size_bytes,
                callee_offset,
            } => Some(SourceParameterLocation::Stack {
                offset: offset.checked_sub(SourceReturnMechanism::spent(self.return_mechanism))?,
                size_bytes,
                callee_offset,
            }),
            register => Some(register),
        }
    }

    pub const fn parameters(&self) -> &[SourceAbiParameterSpec] {
        &self.parameters
    }

    pub const fn return_kind(&self) -> SourceFunctionReturn {
        self.return_kind
    }

    /// Record which parameter this function's body forwards as a format
    /// string. Checked against the parameters the interface actually has, so a
    /// body-derived index cannot name one that does not exist.
    pub fn with_body_proven_format_parameter(
        mut self,
        parameter_index: u32,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        if usize::try_from(parameter_index)
            .ok()
            .is_none_or(|index| index >= self.parameters.len())
        {
            return Err(SourceFunctionInterfaceError::InvalidFormatParameterIndex);
        }
        // A declaration's format is the contract; a body proof fills a gap.
        if self.declared_format_parameter().is_none() {
            self.format_parameter = Some(crate::confidence::Fact::new(
                parameter_index,
                crate::confidence::Basis::Certified,
            ));
        }
        Ok(self)
    }

    /// Which parameter is the format string, and what says so.
    pub const fn format_parameter(&self) -> Option<&crate::confidence::Fact<u32>> {
        self.format_parameter.as_ref()
    }

    /// The format parameter where this function's body proved it.
    pub fn body_proven_format_parameter(&self) -> Option<u32> {
        self.format_parameter
            .as_ref()
            .filter(|fact| fact.confidence.basis == crate::confidence::Basis::Certified)
            .map(|fact| fact.value)
    }

    /// Record that the declaration is variadic, and which fixed parameter it
    /// names as the format string where it names one.
    pub fn with_declared_variadic(
        mut self,
        format_parameter: Option<u32>,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        if let Some(index) = format_parameter
            && usize::try_from(index)
                .ok()
                .is_none_or(|index| index >= self.parameters.len())
        {
            return Err(SourceFunctionInterfaceError::InvalidFormatParameterIndex);
        }
        self.variadic = true;
        self.format_parameter =
            format_parameter.map(|index| crate::confidence::Fact::new(index, self.types.clone()));
        Ok(self)
    }

    /// Record the fixed parameter a declaration names as the format of a `va_list` tail
    /// (`vfprintf`'s): the call takes no `...`, and a caller forwarding a format is seen through it.
    pub fn with_declared_format_parameter(
        mut self,
        parameter_index: u32,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        if usize::try_from(parameter_index)
            .ok()
            .is_none_or(|index| index >= self.parameters.len())
        {
            return Err(SourceFunctionInterfaceError::InvalidFormatParameterIndex);
        }
        self.format_parameter = Some(crate::confidence::Fact::new(
            parameter_index,
            self.types.clone(),
        ));
        Ok(self)
    }

    /// Record the fixed parameter a declaration states carries the caller's `va_list`.
    pub fn with_declared_va_list_parameter(
        mut self,
        parameter_index: u32,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        if usize::try_from(parameter_index)
            .ok()
            .is_none_or(|index| index >= self.parameters.len())
        {
            return Err(SourceFunctionInterfaceError::InvalidFormatParameterIndex);
        }
        self.va_list_parameter = Some(parameter_index);
        Ok(self)
    }

    /// The fixed parameter a declaration states carries a `va_list`, where it states one.
    pub const fn va_list_parameter(&self) -> Option<u32> {
        self.va_list_parameter
    }

    /// Record that arguments continue past the parameters, as a body's register save area proves.
    #[must_use]
    pub const fn with_variadic_tail(mut self) -> Self {
        self.variadic = true;
        self
    }

    /// Record the parameter a variadic callee's tail is bounded by: a body's proven count, or a
    /// cited library row's flag test. Checked against the parameters and the tail.
    pub fn with_tail_count(
        mut self,
        count: SourceTailCount,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        let named = usize::try_from(count.parameter_index)
            .ok()
            .is_some_and(|index| index < self.parameters.len());
        if !self.variadic || !named {
            return Err(SourceFunctionInterfaceError::InvalidTailCount);
        }
        self.tail_count = Some(count);
        Ok(self)
    }

    /// The parameter the callee's tail is bounded by, and how.
    pub const fn tail_count(&self) -> Option<SourceTailCount> {
        self.tail_count
    }

    /// Record that the parameters are a floor, and why.
    #[must_use]
    pub fn with_arity_floor(mut self, floor: SourceArityFloor) -> Self {
        self.arity_floor = Some(floor);
        self
    }

    /// The same interface, its calls reading past its parameters for `why`.
    #[must_use]
    pub const fn with_unbounded_reads(mut self, why: SourceUnboundedReads) -> Self {
        self.unbounded_reads = Some(why);
        self
    }

    /// Why a call may read past the parameters; `None` where they bound its reads.
    pub const fn unbounded_reads(&self) -> Option<SourceUnboundedReads> {
        self.unbounded_reads
    }

    /// Whether the parameters bound what a call reads: no variadic tail, no uncited row (D411) and
    /// no floor but homes nothing loads (D165).
    pub fn bounds_call_reads(&self) -> bool {
        !self.is_variadic() && self.bounds_all_but_a_tail()
    }

    /// Whether the parameters and a variadic tail, where a call fixes its count, bound what the call
    /// reads: no uncited row (D411) and no floor but homes nothing loads (D165).
    pub fn bounds_all_but_a_tail(&self) -> bool {
        self.bounds_all_but_a_tail_with(self.arity_floor())
    }

    /// `bounds_all_but_a_tail` of the interface restated to `floor` (`with_settled_parameters`).
    pub fn bounds_all_but_a_tail_with(&self, floor: Option<&SourceArityFloor>) -> bool {
        self.unbounded_reads.is_none() && !floor.is_some_and(SourceArityFloor::reads_past)
    }

    /// The argument registers past the parameters a call may read, under `floor`: none where they
    /// bound its reads, the floor's list; `None` (any) for a tail, an uncited row or no list (D669).
    pub fn may_read_past_with<'a>(
        &'a self,
        floor: Option<&'a SourceArityFloor>,
    ) -> Option<&'a [CanonicalStorageId]> {
        if self.is_variadic() || self.unbounded_reads.is_some() {
            return None;
        }
        match floor.filter(|floor| floor.reads_past()) {
            None => Some(&[]),
            Some(floor) => floor.past(),
        }
    }

    /// Why the parameters are a floor, where a slot past them may be read or handed on.
    pub const fn arity_floor(&self) -> Option<&SourceArityFloor> {
        self.arity_floor.as_ref()
    }

    /// Record why the result is unproven.
    #[must_use]
    pub fn with_unproven_result(mut self, result: SourceUnprovenResult) -> Self {
        self.unproven_result = Some(result);
        self
    }

    /// Why the result is unproven, where recovery states it.
    pub const fn unproven_result(&self) -> Option<&SourceUnprovenResult> {
        self.unproven_result.as_ref()
    }

    /// The lane a call's extern spells where a declaration states the parameters and no result:
    /// the call then states none, and every killed lane is unproven (D330).
    pub fn unstated_carrier(&self) -> Option<CanonicalStorageId> {
        let result = self.unproven_result.as_ref()?;
        let unstated = result.causes() == [SourceResultCause::Unstated];
        result.seed().filter(|_| unstated).map(|seed| seed.slot)
    }

    /// What a cycle's fixpoint assumes of a member: its parameters as stated, and the result
    /// `seed` states or none (doc/adr-resolved-bodies.md, "A cycle's results").
    #[must_use]
    pub fn assumed(mut self, seed: Option<ResultPlace>) -> Self {
        self.unproven_result = None;
        self.return_kind = SourceFunctionReturn::Unproven;
        self.return_logical_value = None;
        self.result_carriers = None;
        self.body_proven_return_address = false;
        self.result_above = SourceAbove::Undefined;
        self.no_return_reached = false;
        if let Some(seed) = seed {
            self.state_result(seed);
        }
        self
    }

    /// The one place of a result in one register: the register a return names at its value's width,
    /// else what the direct paths of an unproven one fill. O(1).
    pub fn result_place(&self) -> Option<ResultPlace> {
        let SourceFunctionReturn::Register { storage } = self.return_kind else {
            return self.unproven_result.as_ref()?.seed();
        };
        let whole = storage.size.saturating_mul(8);
        let logical = (self.return_logical_value)
            .and_then(|value| u32::try_from(value.carrier().size_bits()).ok());
        Some(ResultPlace {
            slot: storage,
            bits: logical.map_or(whole, |bits| bits.min(whole)),
            above: self.result_above,
        })
    }

    /// The place this function's header is spelled in: its result's, else the integer carrier of an
    /// unproven one, which states no byte of another register.
    pub fn header_place(&self) -> Option<ResultPlace> {
        self.result_place().or_else(|| {
            let carriers = (self.result_carriers())
                .filter(|_| self.return_kind == SourceFunctionReturn::Unproven)?;
            Some(ResultPlace {
                slot: carriers.integer,
                bits: carriers.integer.size.saturating_mul(8),
                above: SourceAbove::Undefined,
            })
        })
    }

    /// The low bytes of `storage` this function's header fills: none of another register.
    pub fn fills(&self, storage: CanonicalStorageId) -> Option<u32> {
        let place = self.header_place()?;
        Some(
            match (place.slot.location() == storage.location(), place.above) {
                (false, _) => 0,
                (true, SourceAbove::Undefined) => storage.size.min(place.bits / 8),
                (true, _) => storage.size.min(place.slot.size),
            },
        )
    }

    /// The place of the integer result this interface states; none for a float or an unproven one.
    pub fn stated_result(&self) -> Option<ResultPlace> {
        let SourceFunctionReturn::Register { .. } = self.return_kind else {
            return None;
        };
        let logical = usize::try_from(self.return_logical_value?.type_id()).ok()?;
        let held = self.type_graph.as_ref()?.types().get(logical)?;
        (held.kind().is_integer())
            .then(|| self.result_place())
            .flatten()
    }

    /// Return `seed.slot`, read at its `bits`: an integer the graph names at that width, else an
    /// unsigned one it gains (RULING 1.7: r2types owns the sign). A seed its slot cannot hold is none.
    fn state_result(&mut self, seed: ResultPlace) {
        let kind = SourceTypeKind::UnsignedInteger;
        let bits = u64::from(seed.bits);
        let graph = self.type_graph.as_ref();
        let mut types = graph.map_or_else(Vec::new, |graph| graph.types().to_vec());
        let integer = |kind| {
            matches!(
                kind,
                SourceTypeKind::SignedInteger | SourceTypeKind::UnsignedInteger
            )
        };
        let named = types
            .iter()
            .position(|held| integer(held.kind()) && held.size_bits() == bits);
        let id = named.unwrap_or(types.len());
        if named.is_none()
            && let Ok(id) = u32::try_from(id)
        {
            types.push(SourceType::new(id, kind, bits, bits));
        }
        let aggregates = graph.map_or_else(Vec::new, |graph| graph.aggregates().to_vec());
        let (Ok(graph), Ok(id)) = (SourceTypeGraph::new(types, aggregates), u32::try_from(id))
        else {
            return;
        };
        let carrier = match u64::from(seed.slot.size) * 8 > bits {
            true => SourceCarrierKind::LowBits,
            false => SourceCarrierKind::Full,
        };
        let value = SourceLogicalValue::new(id, SourceCarrierProjection::new(carrier, 0, bits));
        if !graph.validates_logical_value(value, seed.slot.size) {
            return;
        }
        self.return_kind = SourceFunctionReturn::Register { storage: seed.slot };
        self.result_above = seed.above;
        self.return_logical_value = Some(value);
        self.type_graph = Some(graph);
    }

    /// How many arguments a call hands this function: its parameters exactly, or at least them.
    pub fn arity(&self) -> SourceArity {
        match self.arity_floor {
            Some(_) => SourceArity::AtLeast(self.parameters.len()),
            None => SourceArity::Exact(self.parameters.len()),
        }
    }

    /// Record the registers the unproven result may be in.
    #[must_use]
    pub const fn with_result_carriers(mut self, carriers: SourceResultCarriers) -> Self {
        self.result_carriers = Some(carriers);
        self
    }

    /// The registers an unproven result may be in (doc/adr-resolved-bodies.md, "Caller reads").
    pub const fn result_carriers(&self) -> Option<SourceResultCarriers> {
        self.result_carriers
    }

    /// Record what r2engine's closed-world boundary decided of the result.
    #[must_use]
    pub const fn with_closed_result(mut self, closed: crate::SourceClosedDecision) -> Self {
        self.closed_result = Some(closed);
        self
    }

    /// Record that a return hands back a parameter through a merge.
    #[must_use]
    pub const fn with_result_holding_input(mut self) -> Self {
        self.result_holds_input = true;
        self
    }

    /// Record what the body's returns leave in the result lanes of a declared function.
    #[must_use]
    pub const fn with_body_result(mut self, body: SourceBodyResult) -> Self {
        self.body_result = body;
        self
    }

    /// The lanes where the body's returns contradict the declared result, which stays: a declared
    /// lane no return defines, or a lane a declared `void` leaves written (D331). O(lanes).
    pub fn body_disputed_lanes(
        &self,
    ) -> impl Iterator<Item = (SourceTypedLane, SourceBodyLane)> + '_ {
        let lanes = [
            (SourceTypedLane::Integer, self.body_result.integer),
            (SourceTypedLane::Float, self.body_result.float),
        ];
        let declared = self.types_are_declared();
        let holds = |lane: CanonicalStorageId| {
            (self.return_kind.storages()).any(|held| held.location() == lane.location())
        };
        lanes.into_iter().filter_map(move |(lane, body)| {
            let (storage, body) = body.filter(|_| declared)?;
            let disputed = match (self.return_kind, body) {
                (SourceFunctionReturn::Void, SourceBodyLane::Written) => true,
                (_, SourceBodyLane::None) => holds(storage),
                _ => false,
            };
            disputed.then_some((lane, body))
        })
    }

    /// Whether a return hands back a parameter: the result is an entry input, not a written value.
    pub const fn result_holds_input(&self) -> bool {
        self.result_holds_input
    }

    /// Record that the body reaches no return path (doc/adr-result-side.md, section 3).
    #[must_use]
    pub fn with_no_return_reached(mut self) -> Self {
        self.no_return_reached = true;
        self
    }

    /// Whether the body reaches no return path: a `Void` result then proves no `void` type.
    pub const fn no_return_reached(&self) -> bool {
        self.no_return_reached
    }

    /// What the closed world decided of the result, where a `CallBoundary` decided it.
    pub const fn closed_result(&self) -> Option<crate::SourceClosedResult> {
        match self.closed_result {
            Some(decision) => decision.result,
            None => None,
        }
    }

    /// Whether no call reads the integer result register's bytes under the closed world: the
    /// seal keeps the fact only where the result is in that register (D440).
    pub const fn integer_result_unread(&self) -> bool {
        match self.closed_result {
            Some(decision) => decision.integer_unread,
            None => false,
        }
    }

    /// Whether only the integer lane is decided unread: the result itself is not (D440).
    pub const fn only_integer_lane_unread(&self) -> bool {
        self.integer_result_unread()
            && !matches!(
                self.closed_result(),
                Some(crate::SourceClosedResult::Unread | crate::SourceClosedResult::Void)
            )
    }

    /// The closed world's decision of the result and the integer lane, where one was applied.
    pub const fn closed_decision(&self) -> Option<crate::SourceClosedDecision> {
        self.closed_result
    }

    /// Why a written result is unproven: the cause the closed world's decision names, else a
    /// handed-back input or a written value (doc/adr-result-side.md, section 3).
    pub const fn written_cause(&self) -> crate::SourceResultCause {
        match (self.closed_result(), self.result_holds_input) {
            (Some(crate::SourceClosedResult::Unread), _) => crate::SourceResultCause::Unread,
            (Some(crate::SourceClosedResult::ForwardCycle), _) => {
                crate::SourceResultCause::ForwardCycle
            }
            (_, true) => crate::SourceResultCause::HandedBack,
            (_, false) => crate::SourceResultCause::Written,
        }
    }

    /// Whether a closed-world call reads the result: a value at `Solved`, where the body alone
    /// proves only a written one (doc/adr-scratch-result.md, "Rendering of Unproven").
    pub const fn result_read_by_callers(&self) -> bool {
        matches!(
            self.closed_result(),
            Some(crate::SourceClosedResult::Read(_))
        )
    }

    /// Whether arguments continue past the fixed ones, which `arity` does not count.
    pub const fn is_variadic(&self) -> bool {
        self.variadic
    }

    /// The fixed parameter the declaration names as the format string.
    pub fn declared_format_parameter(&self) -> Option<u32> {
        self.format_parameter
            .as_ref()
            .filter(|fact| fact.confidence.basis != crate::confidence::Basis::Certified)
            .map(|fact| fact.value)
    }

    /// Record that the body hands its caller back the return address it was
    /// called with. Only a register return can carry one, so a return naming
    /// no carrier is refused rather than silently marked.
    pub fn with_body_proven_return_address(mut self) -> Result<Self, SourceFunctionInterfaceError> {
        if !matches!(self.return_kind, SourceFunctionReturn::Register { .. }) {
            return Err(SourceFunctionInterfaceError::InvalidRegisterStorage);
        }
        self.body_proven_return_address = true;
        Ok(self)
    }

    /// Whether the result is the return address the caller pushed.
    pub const fn body_proven_return_address(&self) -> bool {
        self.body_proven_return_address
    }

    /// Record what every return path of the body leaves above its narrower integer result.
    #[must_use]
    pub fn with_result_above(mut self, above: SourceAbove) -> Self {
        self.result_above = above;
        self
    }

    /// Record that the body is a proven `/GS` check (r2ssa `security_cookie::proves_check`).
    #[must_use]
    pub const fn with_security_check(mut self) -> Self {
        self.security_check = true;
        self
    }

    /// Whether the body is a proven `/GS` check, whose call a caller elides with its cookie.
    pub const fn security_check(&self) -> bool {
        self.security_check
    }

    /// The same interface, its logical types read from `types`.
    #[must_use]
    pub fn with_types(mut self, types: crate::confidence::Confidence) -> Self {
        self.types = types;
        self
    }

    /// What the logical types are read from.
    pub const fn types(&self) -> &crate::confidence::Confidence {
        &self.types
    }

    /// Whether a declaration states the logical types -- the binary's debug
    /// information or a library prototype -- rather than a recovery or a
    /// convention.
    pub fn types_are_declared(&self) -> bool {
        self.types.grade() <= crate::confidence::Grade::Declared
    }

    pub fn return_address_storage_is_valid(&self, storage: CanonicalStorageId) -> bool {
        valid_register_storage(storage)
            && !self
                .parameters
                .iter()
                .filter_map(SourceAbiParameterSpec::register_storage)
                .chain(self.return_kind.storages())
                .chain(self.stack_pointer_storage)
                .chain(self.frame_pointer_storage)
                .chain(
                    self.stack_slots
                        .iter()
                        .map(SourceStackSlotSpec::base_storage),
                )
                .chain(self.stack_slots.iter().filter_map(|slot| match slot.role {
                    SourceStackSlotRole::ParameterHome { home_storage, .. } => Some(home_storage),
                    SourceStackSlotRole::UnclassifiedResource
                    | SourceStackSlotRole::Local
                    | SourceStackSlotRole::Parameter { .. } => None,
                }))
                .any(|other| storage.overlaps(other))
    }

    pub fn stack_pointer_storage_is_valid(&self, storage: CanonicalStorageId) -> bool {
        let overlaps_non_stack_role = self
            .parameters
            .iter()
            .filter_map(SourceAbiParameterSpec::register_storage)
            .chain(self.return_kind.storages())
            .chain(self.return_address_storage)
            .chain(self.frame_pointer_storage)
            .chain(self.stack_slots.iter().filter_map(|slot| match slot.role {
                SourceStackSlotRole::ParameterHome { home_storage, .. } => Some(home_storage),
                SourceStackSlotRole::UnclassifiedResource
                | SourceStackSlotRole::Local
                | SourceStackSlotRole::Parameter { .. } => None,
            }))
            .chain(
                self.stack_slots
                    .iter()
                    .filter(|slot| slot.base == StackAddressBase::FramePointer)
                    .map(SourceStackSlotSpec::base_storage),
            )
            .any(|other| storage.overlaps(other));
        let mismatched_stack_base = self
            .stack_slots
            .iter()
            .filter(|slot| slot.base == StackAddressBase::StackPointer)
            .any(|slot| slot.base_storage != storage);
        let mismatched_frame_width = self
            .frame_pointer_storage
            .is_some_and(|frame_pointer| frame_pointer.size != storage.size);
        valid_register_storage(storage)
            && !overlaps_non_stack_role
            && !mismatched_stack_base
            && !mismatched_frame_width
    }

    pub fn frame_pointer_storage_is_valid(&self, storage: CanonicalStorageId) -> bool {
        let overlaps_non_frame_role = self
            .parameters
            .iter()
            .filter_map(SourceAbiParameterSpec::register_storage)
            .chain(self.return_kind.storages())
            .chain(self.return_address_storage)
            .chain(self.stack_pointer_storage)
            .chain(self.stack_slots.iter().filter_map(|slot| match slot.role {
                SourceStackSlotRole::ParameterHome { home_storage, .. } => Some(home_storage),
                SourceStackSlotRole::UnclassifiedResource
                | SourceStackSlotRole::Local
                | SourceStackSlotRole::Parameter { .. } => None,
            }))
            .chain(
                self.stack_slots
                    .iter()
                    .filter(|slot| slot.base == StackAddressBase::StackPointer)
                    .map(SourceStackSlotSpec::base_storage),
            )
            .any(|other| storage.overlaps(other));
        let mismatched_frame_base = self
            .stack_slots
            .iter()
            .filter(|slot| slot.base == StackAddressBase::FramePointer)
            .any(|slot| slot.base_storage != storage);
        let Some(stack_pointer) = self.stack_pointer_storage else {
            return false;
        };
        let mismatched_stack_width = stack_pointer.size != storage.size;
        valid_register_storage(storage)
            && !overlaps_non_frame_role
            && !mismatched_frame_base
            && !mismatched_stack_width
    }

    /// Bind the machine return-address carrier supplied by the immutable
    /// source snapshot. Exact frame/return certificates require this role;
    /// they never infer it from a register name.
    pub fn with_return_address_storage(
        mut self,
        storage: CanonicalStorageId,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        if self
            .return_mechanism
            .is_some_and(|_| self.return_address_storage != Some(storage))
        {
            return Err(SourceFunctionInterfaceError::InvalidReturnMechanism);
        }
        if !self.return_address_storage_is_valid(storage) {
            return Err(SourceFunctionInterfaceError::InvalidReturnAddressStorage);
        }
        self.return_address_storage = Some(storage);
        Ok(self)
    }

    pub const fn return_address_storage(&self) -> Option<CanonicalStorageId> {
        self.return_address_storage
    }

    /// Record how the source spelled each role carrier.
    pub const fn with_role_register_names(mut self, names: SourceRoleRegisterNames) -> Self {
        self.role_register_names = names;
        self
    }

    pub const fn role_register_names(&self) -> SourceRoleRegisterNames {
        self.role_register_names
    }

    /// Replace the role carriers with the storages the lifted architecture
    /// gives for the names the source spelled.
    ///
    /// This is the one place a source-numbered carrier becomes an
    /// architecture-numbered one, and it runs before anything compares a
    /// carrier with a value. A carrier the architecture cannot place is
    /// dropped rather than kept at its source offset: an absent carrier costs
    /// the certificates that need it, while a carrier at an offset belonging
    /// to some other register is a false statement about the machine.
    pub fn with_arch_resolved_role_carriers(
        mut self,
        return_address: Option<CanonicalStorageId>,
        stack_pointer: Option<CanonicalStorageId>,
        frame_pointer: Option<CanonicalStorageId>,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        if return_address.is_some_and(|storage| !self.return_address_storage_is_valid(storage)) {
            return Err(SourceFunctionInterfaceError::InvalidReturnAddressStorage);
        }
        if stack_pointer.is_some_and(|storage| !self.stack_pointer_storage_is_valid(storage)) {
            return Err(SourceFunctionInterfaceError::InvalidStackPointerStorage);
        }
        self.return_address_storage = return_address;
        self.stack_pointer_storage = stack_pointer;
        // The frame pointer is validated against the carriers just installed,
        // since its rule is that it overlaps neither of them.
        if frame_pointer.is_some_and(|storage| !self.frame_pointer_storage_is_valid(storage)) {
            return Err(SourceFunctionInterfaceError::InvalidFramePointerStorage);
        }
        self.frame_pointer_storage = frame_pointer;
        Ok(self)
    }

    /// Bind the source-owned full-width stack-pointer carrier. This identity
    /// is never inferred from stack resources or register names.
    pub fn with_stack_pointer_storage(
        mut self,
        storage: CanonicalStorageId,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        if self
            .return_mechanism
            .is_some_and(|_| self.stack_pointer_storage != Some(storage))
        {
            return Err(SourceFunctionInterfaceError::InvalidReturnMechanism);
        }
        if !self.stack_pointer_storage_is_valid(storage) {
            return Err(SourceFunctionInterfaceError::InvalidStackPointerStorage);
        }
        self.stack_pointer_storage = Some(storage);
        Ok(self)
    }

    pub const fn stack_pointer_storage(&self) -> Option<CanonicalStorageId> {
        self.stack_pointer_storage
    }

    /// Bind the source-owned full-width frame-pointer carrier. This explicit
    /// fact remains available when the source has no frame-based stack slots.
    pub fn with_frame_pointer_storage(
        mut self,
        storage: CanonicalStorageId,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        if self
            .frame_pointer_storage
            .is_some_and(|bound| bound != storage)
            || !self.frame_pointer_storage_is_valid(storage)
        {
            return Err(SourceFunctionInterfaceError::InvalidFramePointerStorage);
        }
        self.frame_pointer_storage = Some(storage);
        Ok(self)
    }

    pub const fn frame_pointer_storage(&self) -> Option<CanonicalStorageId> {
        self.frame_pointer_storage
    }

    /// Bind an exact stacked return-address contract. The return address is at
    /// entry SP + 0, occupies one complete address-sized slot, and the return
    /// advances SP by exactly that slot width.
    pub fn with_exact_stacked_return(
        mut self,
        stack_offset: i64,
        slot_size_bytes: u32,
        stack_pointer_delta_bytes: u32,
        address_size_bytes: u32,
    ) -> Result<Self, SourceFunctionInterfaceError> {
        let Some(return_address) = self.return_address_storage else {
            return Err(SourceFunctionInterfaceError::InvalidReturnMechanism);
        };
        let Some(stack_pointer) = self.stack_pointer_storage else {
            return Err(SourceFunctionInterfaceError::InvalidReturnMechanism);
        };
        let return_slot_end = i64::from(slot_size_bytes);
        let overlaps_stack_slot = self.stack_slots.iter().any(|slot| {
            if slot.base != StackAddressBase::StackPointer || slot.base_storage != stack_pointer {
                return false;
            }
            let Some(slot_end) = slot.offset.checked_add(i64::from(slot.size_bytes)) else {
                return true;
            };
            slot.offset < return_slot_end && 0 < slot_end
        });
        if stack_offset != 0
            || slot_size_bytes == 0
            || slot_size_bytes != stack_pointer_delta_bytes
            || slot_size_bytes != address_size_bytes
            || return_address.size != address_size_bytes
            || stack_pointer.size != address_size_bytes
            || !self.return_address_storage_is_valid(return_address)
            || !self.stack_pointer_storage_is_valid(stack_pointer)
            || return_address.overlaps(stack_pointer)
            || overlaps_stack_slot
        {
            return Err(SourceFunctionInterfaceError::InvalidReturnMechanism);
        }
        self.return_mechanism = Some(SourceReturnMechanism::Stacked {
            stack_offset,
            slot_size_bytes,
            stack_pointer_delta_bytes,
            address_size_bytes,
        });
        Ok(self)
    }

    pub const fn return_mechanism(&self) -> Option<SourceReturnMechanism> {
        self.return_mechanism
    }

    /// Return the unique full frame-pointer carrier from an exact stack-slot
    /// contract. This derives a storage identity only; it grants no frame
    /// certification authority.
    pub fn exact_frame_pointer_storage(&self) -> Option<CanonicalStorageId> {
        if let Some(storage) = self.frame_pointer_storage {
            return self
                .frame_pointer_storage_is_valid(storage)
                .then_some(storage);
        }
        // Derived from the bases, not from the roles. Every frame-pointer
        // slot names the same carrier or this refuses, and a slot whose role
        // the analysis could not attribute still names its base -- so one
        // unclassified local used to hide the frame pointer, and with it every
        // stack root, every frame object a call takes the address of, and
        // every escape those addresses stand for.
        let mut frame_slots = self
            .stack_slots
            .iter()
            .filter(|slot| slot.base == StackAddressBase::FramePointer);
        let storage = frame_slots.next()?.base_storage;
        if !valid_register_storage(storage) || frame_slots.any(|slot| slot.base_storage != storage)
        {
            return None;
        }
        let stack_pointer = self.stack_pointer_storage?;
        let return_address = self.return_address_storage?;
        if storage.size != stack_pointer.size
            || !self.stack_pointer_storage_is_valid(stack_pointer)
            || !self.return_address_storage_is_valid(return_address)
        {
            return None;
        }
        let overlaps_source_carrier = self
            .parameters
            .iter()
            .filter_map(SourceAbiParameterSpec::register_storage)
            .chain(self.return_kind.storages())
            .chain(Some(return_address))
            .chain(Some(stack_pointer))
            .chain(
                self.stack_slots
                    .iter()
                    .filter(|slot| slot.base == StackAddressBase::StackPointer)
                    .map(SourceStackSlotSpec::base_storage),
            )
            .chain(self.stack_slots.iter().filter_map(|slot| match slot.role {
                SourceStackSlotRole::ParameterHome { home_storage, .. } => Some(home_storage),
                SourceStackSlotRole::UnclassifiedResource
                | SourceStackSlotRole::Local
                | SourceStackSlotRole::Parameter { .. } => None,
            }))
            .any(|other| storage.overlaps(other));
        (!overlaps_source_carrier).then_some(storage)
    }

    pub const fn stack_slots(&self) -> &[SourceStackSlotSpec] {
        &self.stack_slots
    }

    pub const fn parameter_logical_values(&self) -> &[Option<SourceLogicalValue>] {
        &self.parameter_logical_values
    }

    /// The exact type of one parameter, when the capture placed it.
    pub fn parameter_logical_value(&self, index: usize) -> Option<SourceLogicalValue> {
        self.parameter_logical_values.get(index).copied().flatten()
    }

    pub const fn return_logical_value(&self) -> Option<SourceLogicalValue> {
        self.return_logical_value
    }

    /// The bytes of the result register the stated integer result occupies: its logical value's
    /// low bytes and the fill a body leaves above them; the whole register where no integer is stated.
    pub fn result_width(&self) -> Option<SourceResultWidth> {
        let SourceFunctionReturn::Register { storage } = self.return_kind else {
            return None;
        };
        let whole = SourceResultWidth::whole(storage);
        let Some(logical) = self.return_logical_value else {
            return Some(whole);
        };
        let integer = (self.type_graph.as_ref())
            .and_then(|graph| graph.types().get(usize::try_from(logical.type_id()).ok()?))
            .is_some_and(|held| held.kind().is_integer());
        let carrier = logical.carrier();
        let bits = carrier.size_bits();
        let narrower = carrier.offset_bits() == 0
            && bits % 8 == 0
            && bits > 0
            && bits < u64::from(storage.size) * 8;
        Some(match (integer && narrower, u8::try_from(bits / 8)) {
            (true, Ok(logical)) => SourceResultWidth {
                logical,
                above: self.result_above,
            },
            _ => whole,
        })
    }

    pub const fn type_graph(&self) -> Option<&SourceTypeGraph> {
        self.type_graph.as_ref()
    }

    pub const fn stack_slot_roles_complete(&self) -> bool {
        self.stack_slot_roles_complete
    }
}

pub(crate) fn valid_register_storage(storage: CanonicalStorageId) -> bool {
    storage.space == CanonicalStorageSpace::Register
        && storage.size > 0
        && storage
            .offset
            .checked_add(u64::from(storage.size))
            .is_some()
}

/// Stable identity of one call in the lifted input: the native instruction
/// the transfer was lifted from, and the storage it transfers to.
///
/// An instruction address survives everything SSA construction does to the
/// operation stream -- block splitting, the synthetic call-boundary
/// definitions, every rewrite that drops or reorders operations -- which is
/// what lets a fact recorded against the raw input find its operation in the
/// prepared function. A position in a block does not survive any of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct SourceCallSiteIdentity {
    instruction: u64,
    target: CanonicalStorageId,
}

impl SourceCallSiteIdentity {
    pub const fn new(instruction: u64, target: CanonicalStorageId) -> Self {
        Self {
            instruction,
            target,
        }
    }

    /// Address of the native instruction the transfer was lifted from.
    pub const fn instruction(self) -> u64 {
        self.instruction
    }

    pub const fn target(self) -> CanonicalStorageId {
        self.target
    }
}

/// One ordered, full-width register argument at an explicit call boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceCallArgumentSpec {
    index: u32,
    location: SourceParameterLocation,
}

impl SourceCallArgumentSpec {
    /// An argument passed in a register.
    pub const fn new(index: u32, storage: CanonicalStorageId) -> Self {
        Self {
            index,
            location: SourceParameterLocation::Register(storage),
        }
    }

    /// An argument passed in the argument area, `offset` bytes above the
    /// stack pointer at the call instruction.
    pub const fn on_stack(index: u32, offset: i64, size_bytes: u32) -> Self {
        Self::on_stack_with_callee_view(index, offset, size_bytes, offset)
    }

    /// The same argument, with the coordinate the callee will read it at.
    pub const fn on_stack_with_callee_view(
        index: u32,
        offset: i64,
        size_bytes: u32,
        callee_offset: i64,
    ) -> Self {
        Self {
            index,
            location: SourceParameterLocation::Stack {
                offset,
                size_bytes,
                callee_offset,
            },
        }
    }

    pub const fn with_location(index: u32, location: SourceParameterLocation) -> Self {
        Self { index, location }
    }

    pub const fn index(self) -> u32 {
        self.index
    }

    pub const fn location(self) -> SourceParameterLocation {
        self.location
    }

    /// The register this argument is passed in, when it is passed in one.
    pub const fn register_storage(self) -> Option<CanonicalStorageId> {
        self.location.register()
    }
}

/// Explicit result contract for one call. Absence of a callsite interface is
/// unknown and is deliberately distinct from `Void`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SourceCallResult {
    Void,
    /// One register, of which the low `width.logical` bytes are the callee's result.
    Register {
        storage: CanonicalStorageId,
        width: SourceResultWidth,
    },
    /// One value in two registers, its low half in the first.
    Pair {
        low: CanonicalStorageId,
        high: CanonicalStorageId,
    },
    /// An unproven result whose callee writes both the integer and the float register: one group,
    /// no lane decided (D212, W46). The integer register is the carrier the callee's header spells.
    Unproven {
        integer: CanonicalStorageId,
        float: CanonicalStorageId,
    },
    /// The callee's declaration states no result: every result lane the call kills is unproven,
    /// and `carrier` is the lane its extern spells (D330).
    Unstated {
        carrier: CanonicalStorageId,
    },
}

/// A callee that hands back one of its own arguments as a format string.
///
/// `printf(_("%s: %d"), ...)` is `printf(gettext("..."), ...)`, so the format
/// the callee receives is a translation chosen at run time and no literal
/// reaches the call. The msgid is in the binary, and gettext's contract is
/// that a translation carries the same conversion specifiers in the same
/// order -- `msgfmt -c` enforces it and a mismatch is a bug in the catalogue.
/// So the msgid settles how many arguments the call passed, which is the only
/// claim made here; it is not a claim that the program prints the msgid.
///
/// radare2 has no prototype for the gettext family at all, and could not
/// express this one if it did: the format is what the callee returns, not a
/// parameter it takes, and a type database has no key for that. The family is
/// therefore named where the source names are known, and travels as a fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceFormatForwardingRule {
    msgid_argument_index: u32,
}

impl SourceFormatForwardingRule {
    /// The gettext family, by the argument each one takes its msgid in.
    ///
    /// A closed list of one standardised API, not a guess: every entry returns
    /// a translation of the named argument, and nothing else in libc does.
    pub const FAMILY: &'static [(&'static str, u32)] = &[
        ("gettext", 0),
        ("dgettext", 1),
        ("dcgettext", 1),
        ("ngettext", 0),
        ("dngettext", 1),
        ("dcngettext", 1),
    ];

    /// The rule for a call target, by the name the call renders with.
    ///
    /// radare2 spells a target with a prefix it chose -- `sym.imp.gettext` for
    /// an ELF import, `sym._gettext` for Mach-O, where the linker's own
    /// leading underscore survives -- so the last path component is matched
    /// with leading underscores removed.
    pub fn for_target_name(name: &str) -> Option<Self> {
        let bare = name.rsplit(['.', ':']).next().unwrap_or(name);
        let bare = bare.trim_start_matches('_');
        Self::FAMILY
            .iter()
            .find(|(known, _)| *known == bare)
            .map(|(_, index)| Self {
                msgid_argument_index: *index,
            })
    }

    pub const fn msgid_argument_index(self) -> u32 {
        self.msgid_argument_index
    }
}

/// Which fixed parameter the callee consumes as a printf format, and what
/// proved it.
///
/// A variadic callsite counts its tail from the literal that reaches this
/// parameter. A callsite with a fixed prototype -- `vfprintf` and the
/// `va_list` half of every wrapper -- has nothing to count, and carries the
/// rule so that a caller's body can be seen to forward its own parameter as
/// a format through it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SourceFormatParameterRule {
    /// radare2's recovered prototype named this fixed parameter `format`.
    Radare2FormatString { parameter_index: u32 },
    /// The callee's own body forwards this fixed parameter as the format
    /// argument of a function whose prototype names one. radare2 has a
    /// prototype for the whole `v*printf` family and rarely for the wrapper,
    /// so the body is what identifies the wrapper's format parameter.
    BodyProvenFormatString { parameter_index: u32 },
}

impl SourceFormatParameterRule {
    /// The fixed parameter the rule names, whichever proved it.
    pub const fn parameter_index(self) -> u32 {
        match self {
            Self::Radare2FormatString { parameter_index }
            | Self::BodyProvenFormatString { parameter_index } => parameter_index,
        }
    }
}

/// Source-owned prototype and observed carrier contract for one exact raw
/// callsite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceCallSiteInterface {
    schema_version: u32,
    revision_identity: Box<[u8]>,
    identity: SourceCallSiteIdentity,
    complete: bool,
    convention: ConventionId,
    arguments: Box<[SourceCallArgumentSpec]>,
    variadic: bool,
    format_parameter_rule: Option<SourceFormatParameterRule>,
    /// Set when this call's target hands back one of its own arguments as a
    /// format string, so a caller can count from the msgid it passed.
    format_forwarding: Option<SourceFormatForwardingRule>,
    result: SourceCallResult,
    /// Exact callee-owned interface recovered from a body in the same capture.
    ///
    /// This is a runtime projection rather than snapshot input, so it is
    /// excluded from the source wire representation. The call-site carrier
    /// contract above remains the admission gate; [`Self::with_exact_callee_interface`]
    /// accepts this projection only when every carrier agrees.
    #[serde(skip)]
    exact_callee_interface: Option<Box<SourceFunctionInterface>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceCallSiteInterfaceError {
    EmptyRevisionIdentity,
    InvalidTargetStorage,
    InvalidArgumentOrder,
    InvalidRegisterStorage,
    OverlappingRegisterStorages,
    InvalidFormatParameterIndex,
    IncompatibleCalleeInterface,
}

impl std::fmt::Display for SourceCallSiteInterfaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let why = match self {
            Self::EmptyRevisionIdentity => "it names no source revision",
            Self::InvalidTargetStorage => "its target storage is malformed",
            Self::InvalidArgumentOrder => "its arguments are out of order",
            Self::InvalidRegisterStorage => "a register it names is not a register storage",
            Self::OverlappingRegisterStorages => "two of its registers overlap",
            Self::InvalidFormatParameterIndex => "its format argument is not one of its arguments",
            Self::IncompatibleCalleeInterface => "the callee's own interface disagrees with it",
        };
        write!(f, "invalid source callsite interface: {why}")
    }
}

impl std::error::Error for SourceCallSiteInterfaceError {}

impl SourceCallSiteInterface {
    #[allow(
        clippy::too_many_arguments,
        reason = "standing structure debt from before D769, not counted by structure-report.sh"
    )]
    pub fn new(
        revision_identity: impl Into<Vec<u8>>,
        identity: SourceCallSiteIdentity,
        complete: bool,
        convention: ConventionId,
        arguments: impl IntoIterator<Item = SourceCallArgumentSpec>,
        variadic: bool,
        result: SourceCallResult,
    ) -> Result<Self, SourceCallSiteInterfaceError> {
        let revision_identity = revision_identity.into();
        if revision_identity.is_empty() {
            return Err(SourceCallSiteInterfaceError::EmptyRevisionIdentity);
        }
        if !valid_call_target_storage(identity.target) {
            return Err(SourceCallSiteInterfaceError::InvalidTargetStorage);
        }
        let arguments = arguments.into_iter().collect::<Vec<_>>();
        if arguments
            .iter()
            .enumerate()
            .any(|(index, argument)| u32::try_from(index) != Ok(argument.index))
        {
            return Err(SourceCallSiteInterfaceError::InvalidArgumentOrder);
        }
        if arguments
            .iter()
            .any(|argument| !argument.location.is_valid())
            || result
                .storages()
                .any(|storage| !valid_register_storage(storage))
        {
            return Err(SourceCallSiteInterfaceError::InvalidRegisterStorage);
        }
        if arguments.iter().enumerate().any(|(index, argument)| {
            arguments[index.saturating_add(1)..]
                .iter()
                .any(|other| argument.location.overlaps(other.location))
        }) {
            return Err(SourceCallSiteInterfaceError::OverlappingRegisterStorages);
        }
        Ok(Self {
            schema_version: SOURCE_CALL_SITE_INTERFACE_SCHEMA_VERSION,
            revision_identity: revision_identity.into_boxed_slice(),
            identity,
            complete,
            convention,
            arguments: arguments.into_boxed_slice(),
            variadic,
            format_parameter_rule: None,
            format_forwarding: None,
            result,
            exact_callee_interface: None,
        })
    }

    /// Attach a callee-owned logical interface when its physical call
    /// contract is exactly this call site's contract.
    ///
    /// The two are not required to share a revision: a capture set is
    /// consistent by construction, every body in it current by the analysis
    /// epochs when the root was read, and a body kept across roots carries
    /// the revision of its own capture. A variadic call matches on its fixed
    /// prefix: the callee's interface names only that, and the tail is the
    /// call site's own.
    pub fn with_exact_callee_interface(
        mut self,
        callee: SourceFunctionInterface,
    ) -> Result<Self, SourceCallSiteInterfaceError> {
        let expected_result = match (callee.return_kind(), callee.result_carriers(), self.result) {
            (SourceFunctionReturn::Void, ..) => SourceCallResult::Void,
            // A call that reads the second register takes the pair the carriers name.
            (
                SourceFunctionReturn::Register { .. } | SourceFunctionReturn::Unproven,
                Some(carriers),
                SourceCallResult::Pair { low, high },
            ) if (storage_or(callee.return_kind(), carriers.integer) == low)
                && carriers.second == Some(high) =>
            {
                SourceCallResult::Pair { low, high }
            }
            (SourceFunctionReturn::Register { storage }, ..) => SourceCallResult::Register {
                storage,
                width: (callee.result_width()).unwrap_or(SourceResultWidth::whole(storage)),
            },
            // A call that reads only the pair's first register takes that register.
            (
                SourceFunctionReturn::Pair { low, .. },
                _,
                SourceCallResult::Register { storage, width },
            ) if storage == low => SourceCallResult::Register { storage, width },
            (SourceFunctionReturn::Pair { low, high }, ..) => SourceCallResult::Pair { low, high },
            // A carrier the unproven result may be in: its parameters are still the call's.
            (
                SourceFunctionReturn::Unproven,
                Some(carriers),
                SourceCallResult::Register { storage, width },
            ) if carriers.holds(storage) => SourceCallResult::Register { storage, width },
            // A call that reads no result of an unproven one is a statement.
            (SourceFunctionReturn::Unproven, Some(_), SourceCallResult::Void) => {
                SourceCallResult::Void
            }
            // Both written carriers, as one group.
            (
                SourceFunctionReturn::Unproven,
                Some(carriers),
                SourceCallResult::Unproven { integer, float },
            ) if carriers.integer == integer && carriers.float == Some(float) => {
                SourceCallResult::Unproven { integer, float }
            }
            // A declaration with no stated result: the call states none, at the seeded carrier.
            (SourceFunctionReturn::Unproven, _, SourceCallResult::Unstated { carrier })
                if callee.unstated_carrier() == Some(carrier) =>
            {
                SourceCallResult::Unstated { carrier }
            }
            // No lane holds a byte the body writes: none, at the integer carrier (D458).
            (
                SourceFunctionReturn::Unproven,
                Some(carriers),
                SourceCallResult::Unstated { carrier },
            ) if carriers.hold_no_value() && carriers.integer == carrier => {
                SourceCallResult::Unstated { carrier }
            }
            // An unproven result is no claim, so no exact contract holds it.
            (SourceFunctionReturn::Unproven, ..) => {
                return Err(SourceCallSiteInterfaceError::IncompatibleCalleeInterface);
            }
        };
        let carriers_match = self.complete
            && self.convention == callee.convention()
            && self.result == expected_result
            && self.arguments.len() == callee.parameters().len()
            && self
                .arguments
                .iter()
                .zip(callee.parameters())
                .all(|(argument, parameter)| {
                    argument.index() == parameter.index()
                        && callee.argument_location_matches_parameter(
                            argument.location(),
                            parameter.location(),
                        )
                });
        if !carriers_match {
            return Err(SourceCallSiteInterfaceError::IncompatibleCalleeInterface);
        }
        self.exact_callee_interface = Some(Box::new(callee));
        Ok(self)
    }

    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub const fn revision_identity(&self) -> &[u8] {
        &self.revision_identity
    }

    pub const fn identity(&self) -> SourceCallSiteIdentity {
        self.identity
    }

    pub const fn is_complete(&self) -> bool {
        self.complete
    }

    pub const fn convention(&self) -> ConventionId {
        self.convention
    }

    pub const fn arguments(&self) -> &[SourceCallArgumentSpec] {
        &self.arguments
    }

    pub const fn is_variadic(&self) -> bool {
        self.variadic
    }

    /// Bind the format parameter identified by the source owner's recovered
    /// prototype. The checked builder keeps an untrusted presentation name
    /// from manufacturing an out-of-range semantic role.
    pub fn with_radare2_format_parameter(
        mut self,
        parameter_index: u32,
    ) -> Result<Self, SourceCallSiteInterfaceError> {
        self.check_format_parameter(parameter_index)?;
        self.format_parameter_rule =
            Some(SourceFormatParameterRule::Radare2FormatString { parameter_index });
        Ok(self)
    }

    /// Bind the format parameter the callee's own body proves.
    ///
    /// radare2's prototype is not overridden where it has one: a rule already
    /// bound stands, so the two never disagree silently.
    pub fn with_body_proven_format_parameter(
        mut self,
        parameter_index: u32,
    ) -> Result<Self, SourceCallSiteInterfaceError> {
        self.check_format_parameter(parameter_index)?;
        if self.format_parameter_rule.is_none() {
            self.format_parameter_rule =
                Some(SourceFormatParameterRule::BodyProvenFormatString { parameter_index });
        }
        Ok(self)
    }

    fn check_format_parameter(
        &self,
        parameter_index: u32,
    ) -> Result<(), SourceCallSiteInterfaceError> {
        if usize::try_from(parameter_index)
            .ok()
            .is_none_or(|index| index >= self.arguments.len())
        {
            return Err(SourceCallSiteInterfaceError::InvalidFormatParameterIndex);
        }
        Ok(())
    }

    /// Record that this call's target returns a translation of one of its own
    /// arguments. Checked against the arguments the call actually carries, so
    /// a name match cannot name an argument that is not there.
    pub fn with_format_forwarding(
        mut self,
        rule: SourceFormatForwardingRule,
    ) -> Result<Self, SourceCallSiteInterfaceError> {
        if usize::try_from(rule.msgid_argument_index())
            .ok()
            .is_none_or(|index| index >= self.arguments.len())
        {
            return Err(SourceCallSiteInterfaceError::InvalidFormatParameterIndex);
        }
        self.format_forwarding = Some(rule);
        Ok(self)
    }

    pub const fn format_forwarding(&self) -> Option<SourceFormatForwardingRule> {
        self.format_forwarding
    }

    pub const fn format_parameter_rule(&self) -> Option<SourceFormatParameterRule> {
        self.format_parameter_rule
    }

    pub const fn result(&self) -> SourceCallResult {
        self.result
    }

    pub fn exact_callee_interface(&self) -> Option<&SourceFunctionInterface> {
        self.exact_callee_interface.as_deref()
    }
}

fn valid_call_target_storage(storage: CanonicalStorageId) -> bool {
    !storage.is_unknown()
        && storage.size > 0
        && storage
            .offset
            .checked_add(u64::from(storage.size))
            .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn register_storage(offset: u64, size: u32) -> CanonicalStorageId {
        CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size,
        }
    }

    #[test]
    fn storages_overlap_where_they_share_a_byte_of_one_space() {
        let rax = register_storage(0, 8);
        assert!(rax.overlaps(register_storage(4, 4)) && register_storage(4, 4).overlaps(rax));
        assert!(
            !rax.overlaps(register_storage(8, 8)),
            "adjacent slices share no byte"
        );
        assert!(
            !rax.overlaps(register_storage(0, 0)),
            "an empty slice holds no byte"
        );
        let ram = CanonicalStorageId {
            space: CanonicalStorageSpace::Ram,
            ..rax
        };
        assert!(!rax.overlaps(ram));
        // An end past `u64::MAX` neither wraps to overlap the bottom nor saturates short of a byte.
        let top = register_storage(u64::MAX - 3, 8);
        assert!(!top.overlaps(rax));
        assert!(top.overlaps(register_storage(u64::MAX, 1)));
    }

    /// A floor names each call once: entry bytes above a slot are its cause only where no whole slot
    /// may reach the same call. No cause makes no floor.
    #[test]
    fn a_floor_names_a_call_for_a_slot_before_the_bytes_above_one() {
        use SourceFloorCause::{HandedAbove, HandedOn, Homed};
        let (f, g) = (
            SourceUnprovenCall::Stated(0x1000),
            SourceUnprovenCall::Stated(0x2000),
        );
        let floor = SourceArityFloor::of([HandedAbove(g), HandedAbove(f), HandedOn(f), Homed]);
        let causes = floor.expect("a floor").causes().to_vec();
        assert_eq!(causes.len(), 3);
        assert!(
            [HandedOn(f), HandedAbove(g), Homed]
                .iter()
                .all(|cause| causes.contains(cause))
        );
        assert_eq!(SourceArityFloor::of([]), None);
    }

    /// A call reads past the parameters what one helper says: nothing where they bound it, the
    /// floor's list, and anything for a tail, an uncited row or a floor that lists none (D669).
    #[test]
    fn what_a_call_may_read_past_the_parameters_has_one_reading() {
        let rdx = register_storage(0x10, 8);
        let plain = exact_return_interface(b"plain", ConventionId::SysVAmd64, []);
        let handed = || {
            SourceArityFloor::of([SourceFloorCause::HandedOn(SourceUnprovenCall::Indirect)])
                .expect("a floor")
        };
        let listed = handed().reading_past([rdx]);
        let homed = SourceArityFloor::of([SourceFloorCause::Homed]).expect("a floor");
        assert_eq!(plain.may_read_past_with(None), Some(&[][..]));
        assert_eq!(plain.may_read_past_with(Some(&homed)), Some(&[][..]));
        assert_eq!(plain.may_read_past_with(Some(&listed)), Some(&[rdx][..]));
        assert_eq!(plain.may_read_past_with(Some(&handed())), None);
        let tail = plain.clone().with_variadic_tail();
        assert_eq!(tail.may_read_past_with(Some(&listed)), None);
        let row = plain.with_unbounded_reads(SourceUnboundedReads::UncitedRow);
        assert_eq!(row.may_read_past_with(None), None);
    }

    /// A result has one place: a stated one its register at its value's width, an unproven one its
    /// seed, and only a header spells the integer carrier where neither is known (D1007).
    #[test]
    fn a_result_has_one_place_and_a_header_fills_its_bytes() {
        let (rax, xmm0) = (register_storage(0, 8), register_storage(0x1200, 16));
        let void = exact_return_interface(b"place", ConventionId::SysVAmd64, []);
        let place = |above| ResultPlace {
            slot: rax,
            bits: 32,
            above,
        };
        let stated = |above| void.clone().assumed(Some(place(above)));
        let open = stated(SourceAbove::Undefined);
        assert_eq!(open.result_place(), Some(place(SourceAbove::Undefined)));
        assert_eq!(open.stated_result(), open.result_place());
        assert_eq!(open.header_place(), open.result_place());
        assert_eq!(open.fills(rax), Some(4));
        assert_eq!(open.fills(register_storage(0, 2)), Some(2));
        assert_eq!(open.fills(xmm0), Some(0), "another register");
        assert_eq!(stated(SourceAbove::Zero).fills(rax), Some(8));

        let carriers = SourceResultCarriers {
            integer: rax,
            float: Some(xmm0),
            second: None,
            integer_undefined: false,
            float_second: None,
            float_unwritten: false,
        };
        let unproven = void.clone().assumed(None).with_result_carriers(carriers);
        assert_eq!(unproven.result_place(), None);
        let header = unproven.header_place().expect("the integer carrier");
        assert_eq!((header.slot, header.bits), (rax, 64));
        assert_eq!(
            (unproven.fills(rax), unproven.fills(xmm0)),
            (Some(8), Some(0))
        );
        let seed = ResultPlace {
            slot: xmm0,
            bits: 128,
            above: SourceAbove::Undefined,
        };
        let cause = SourceUnprovenResult::of([SourceResultCause::Unstated], Some(seed));
        let seeded = unproven.with_unproven_result(cause.expect("a cause"));
        assert_eq!(seeded.header_place(), Some(seed));
        assert_eq!((seeded.fills(rax), seeded.fills(xmm0)), (Some(0), Some(16)));
        assert_eq!(
            seeded.stated_result(),
            None,
            "an unproven result states none"
        );

        let void = void.with_result_carriers(carriers);
        assert_eq!((void.header_place(), void.fills(rax)), (None, None));
    }

    fn exact_return_interface(
        revision: &[u8],
        convention: ConventionId,
        stack_slots: impl IntoIterator<Item = SourceStackSlotSpec>,
    ) -> SourceFunctionInterface {
        SourceFunctionInterface::new_exact(
            revision.to_vec(),
            convention,
            [],
            SourceFunctionReturn::Void,
            stack_slots,
        )
        .and_then(|interface| interface.with_return_address_storage(register_storage(80, 8)))
        .and_then(|interface| interface.with_stack_pointer_storage(register_storage(72, 8)))
        .expect("exact return carriers")
    }

    fn test_call_site(convention: ConventionId) -> SourceCallSiteInterface {
        SourceCallSiteInterface::new(
            b"abi-class-callsite".to_vec(),
            SourceCallSiteIdentity::new(
                0x1000,
                CanonicalStorageId {
                    space: CanonicalStorageSpace::Constant,
                    offset: 0x2000,
                    size: 8,
                },
            ),
            true,
            convention,
            [],
            false,
            SourceCallResult::Void,
        )
        .expect("test callsite")
    }

    /// The closed world's decision is stated as recorded, and none before one is applied (D721).
    #[test]
    fn a_function_states_the_closed_decision_it_was_given() {
        let interface = exact_return_interface(b"closed", ConventionId::SysVAmd64, []);
        assert_eq!(interface.closed_decision(), None);
        let decision = crate::SourceClosedDecision {
            result: Some(crate::SourceClosedResult::Unread),
            integer_unread: true,
            through_slot: false,
        };
        let decided = interface.with_closed_result(decision);
        assert_eq!(decided.closed_decision(), Some(decision));
    }

    /// An interface whose result is a `kind` of `bits` bits in the low bits of `slot`.
    fn low_bits_result(
        kind: SourceTypeKind,
        bits: u64,
        slot: CanonicalStorageId,
    ) -> SourceFunctionInterface {
        use crate::{SourceCarrierKind, SourceCarrierProjection};
        let types = vec![SourceType::new(0, kind, bits, bits)];
        let low = SourceCarrierProjection::new(SourceCarrierKind::LowBits, 0, bits);
        SourceFunctionInterface::new_exact_with_logical_types(
            b"low-bits".to_vec(),
            ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Register { storage: slot },
            [],
            [],
            Some(SourceLogicalValue::new(0, low)),
            SourceTypeGraph::new(types, []).ok(),
        )
        .expect("the interface states")
    }

    /// A cycle seeds its members with the byte a declared `_Bool` or `char` result holds (D890). The
    /// seed is an integer, so a float states none.
    #[test]
    fn a_result_of_one_byte_is_a_stated_one() {
        let slot = register_storage(0, 8);
        let signed = Some(true);
        for kind in [SourceTypeKind::Bool, SourceTypeKind::Char { signed }] {
            let interface = low_bits_result(kind, 8, slot);
            let seed = interface.stated_result().expect("a result");
            assert_eq!((seed.slot, seed.bits), (slot, 8), "{kind:?}");
        }
        let float = low_bits_result(SourceTypeKind::Float, 32, slot);
        assert_eq!(float.stated_result(), None);
    }

    /// A cycle's assumed result is the seed's integer in its register, whole or in its low bits. A
    /// register cannot hold a wider seed, so that one states no result.
    #[test]
    fn a_seed_wider_than_its_register_states_no_result() {
        let slot = register_storage(0, 4);
        let assumed = |bits| {
            let above = SourceAbove::Undefined;
            let seed = ResultPlace { slot, bits, above };
            let member = exact_return_interface(b"member", ConventionId::SysVAmd64, []);
            (member.assumed(Some(seed)), seed)
        };
        for bits in [8, 32] {
            let (interface, seed) = assumed(bits);
            assert_eq!(interface.stated_result(), Some(seed));
        }
        let (wide, _) = assumed(64);
        assert_eq!(wide.return_kind(), SourceFunctionReturn::Unproven);
        assert_eq!(wide.return_logical_value(), None);
    }

    /// An integer result is its own low bytes and the fill above them. A float states no fill, so it
    /// is read as its whole register, and a function with no result has no width.
    #[test]
    fn an_integer_result_is_as_wide_as_its_type() {
        let slot = register_storage(0, 8);
        for (kind, bits) in [
            (SourceTypeKind::Bool, 8),
            (SourceTypeKind::SignedInteger, 32),
        ] {
            let interface = low_bits_result(kind, bits, slot).with_result_above(SourceAbove::Zero);
            let width = interface.result_width().expect("a register result");
            assert_eq!(u64::from(width.logical) * 8, bits);
            assert_eq!(width.above, SourceAbove::Zero);
        }
        let vector = register_storage(256, 16);
        let double = low_bits_result(SourceTypeKind::Float, 64, vector);
        let whole = SourceResultWidth::whole(vector);
        assert_eq!(double.result_width(), Some(whole));
        let void = exact_return_interface(b"void", ConventionId::SysVAmd64, []);
        assert_eq!(void.result_width(), None);
    }

    /// Each contract carries the convention it was built under, as an id; no spelling is parsed.
    #[test]
    fn each_source_contract_carries_its_convention_id() {
        let function = SourceFunctionInterface::new_exact(
            b"convention-function".to_vec(),
            ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Void,
            [],
        )
        .expect("function interface");
        assert_eq!(function.convention(), ConventionId::SysVAmd64);
        assert_eq!(
            test_call_site(ConventionId::Aapcs64).convention(),
            ConventionId::Aapcs64
        );
    }

    #[test]
    fn a_format_count_rule_is_checked_against_the_variadic_fixed_prefix() {
        let identity = SourceCallSiteIdentity::new(
            0x1000,
            CanonicalStorageId {
                space: CanonicalStorageSpace::Constant,
                offset: 0x2000,
                size: 8,
            },
        );
        let arguments = [
            SourceCallArgumentSpec::new(0, register_storage(0, 8)),
            SourceCallArgumentSpec::new(1, register_storage(8, 8)),
        ];
        let variadic = SourceCallSiteInterface::new(
            b"format-rule".to_vec(),
            identity,
            true,
            crate::ConventionId::SysVAmd64,
            arguments,
            true,
            SourceCallResult::Void,
        )
        .expect("variadic interface")
        .with_radare2_format_parameter(1)
        .expect("second fixed parameter is the format");
        assert_eq!(
            variadic.format_parameter_rule(),
            Some(SourceFormatParameterRule::Radare2FormatString { parameter_index: 1 })
        );
        assert_eq!(
            variadic.with_radare2_format_parameter(2),
            Err(SourceCallSiteInterfaceError::InvalidFormatParameterIndex)
        );

        let fixed = SourceCallSiteInterface::new(
            b"fixed-format-rule".to_vec(),
            identity,
            true,
            crate::ConventionId::SysVAmd64,
            arguments,
            false,
            SourceCallResult::Void,
        )
        .expect("fixed interface")
        .with_radare2_format_parameter(1)
        .expect("a va_list callee names its format without a tail to count");
        assert!(!fixed.is_variadic());
        assert_eq!(
            fixed.format_parameter_rule(),
            Some(SourceFormatParameterRule::Radare2FormatString { parameter_index: 1 })
        );
    }

    #[test]
    fn a_tail_count_bounds_its_tail_at_its_width_and_sign() {
        let unsigned = SourceTailCount::trips(0, 4, false);
        // A register holds the argument's high bits too, which the body never compared.
        assert_eq!(unsigned.bound(3), Some(3));
        assert_eq!(unsigned.bound(0xdead_beef_0000_0002), Some(2));
        assert_eq!(unsigned.bound(0xffff_ffff), Some(0xffff_ffff));
        let signed = SourceTailCount::trips(0, 4, true);
        assert_eq!(signed.bound(3), Some(3));
        assert_eq!(signed.bound(0xffff_ffff), Some(0), "-1 runs no trip");
        assert_eq!(signed.bound(0x8000_0000), Some(0));
        let wide = SourceTailCount::trips(0, 8, false);
        assert_eq!(wide.bound(u64::MAX), usize::try_from(u64::MAX).ok());
        assert_eq!(SourceTailCount::trips(0, 0, false).bound(1), None);
        assert_eq!(SourceTailCount::trips(0, 9, false).bound(1), None);
    }

    /// glibc x86-64 `open`: `O_CREAT` (0100) or all of `__O_TMPFILE` (020200000) reads the mode.
    #[test]
    fn a_flag_test_passes_its_tail_only_where_the_flag_holds() {
        let open = SourceTailCount {
            parameter_index: 1,
            rule: SourceTailRule::Flagged {
                any: 0o100,
                all: 0o20200000,
                then: 1,
            },
        };
        assert!(open.is_flagged());
        assert_eq!(open.bound(0), Some(0), "O_RDONLY");
        assert_eq!(open.bound(0o101), Some(1), "O_CREAT | O_WRONLY");
        assert_eq!(open.bound(0o20200002), Some(1), "O_TMPFILE | O_RDWR");
        assert_eq!(open.bound(0o20000002), Some(0), "__O_TMPFILE's bit alone");
        assert_eq!(open.bound(0o200000), Some(0), "O_DIRECTORY");
    }

    #[test]
    fn a_body_proven_format_parameter_is_checked_and_never_overrides_radare2() {
        let identity = SourceCallSiteIdentity::new(
            0x1000,
            CanonicalStorageId {
                space: CanonicalStorageSpace::Constant,
                offset: 0x2000,
                size: 8,
            },
        );
        let arguments = [
            SourceCallArgumentSpec::new(0, register_storage(0, 8)),
            SourceCallArgumentSpec::new(1, register_storage(8, 8)),
        ];
        let bare = || {
            SourceCallSiteInterface::new(
                b"body-format-rule".to_vec(),
                identity,
                true,
                crate::ConventionId::SysVAmd64,
                arguments,
                true,
                SourceCallResult::Void,
            )
            .expect("variadic interface")
        };

        let proven = bare()
            .with_body_proven_format_parameter(0)
            .expect("first fixed parameter is the format");
        assert_eq!(
            proven.format_parameter_rule(),
            Some(SourceFormatParameterRule::BodyProvenFormatString { parameter_index: 0 })
        );
        assert_eq!(
            proven
                .format_parameter_rule()
                .map(|rule| rule.parameter_index()),
            Some(0)
        );

        // The same bound is applied whichever proved it.
        assert_eq!(
            bare().with_body_proven_format_parameter(2),
            Err(SourceCallSiteInterfaceError::InvalidFormatParameterIndex)
        );

        // radare2's prototype is the exact recovered contract; a body proof
        // fills a gap rather than contradicting one.
        let both = bare()
            .with_radare2_format_parameter(1)
            .expect("radare2 named the second")
            .with_body_proven_format_parameter(0)
            .expect("body proof is accepted and ignored");
        assert_eq!(
            both.format_parameter_rule(),
            Some(SourceFormatParameterRule::Radare2FormatString { parameter_index: 1 })
        );
    }

    /// Restating an interface over other slots changes the slots and the
    /// revision it is stated against, and nothing else it says.
    #[test]
    fn a_restated_interface_keeps_every_fact_but_its_slots() {
        let interface = SourceFunctionInterface::new_exact(
            b"variadic-function".to_vec(),
            crate::ConventionId::SysVAmd64,
            [
                SourceAbiParameterSpec::new(0, register_storage(0x38, 8), SourceSlot::integer(0)),
                SourceAbiParameterSpec::new(1, register_storage(0x30, 8), SourceSlot::integer(1)),
            ],
            SourceFunctionReturn::Register {
                storage: register_storage(0, 8),
            },
            [],
        )
        .expect("interface")
        .with_declared_variadic(Some(1))
        .expect("the second parameter is the format")
        .with_body_proven_format_parameter(1)
        .expect("the body forwards it")
        .with_body_proven_return_address()
        .expect("a register result")
        .with_types(crate::Confidence::of(crate::Basis::DebugInfo));
        let restated = interface
            .restated([], b"other-revision".to_vec())
            .expect("restates");
        assert_eq!(restated.revision_identity(), b"other-revision");
        assert!(restated.is_variadic());
        // The declaration's format is the contract; the body's proof of the
        // same parameter fills no gap and is not recorded over it.
        assert_eq!(restated.declared_format_parameter(), Some(1));
        assert_eq!(restated.body_proven_format_parameter(), None);
        assert_eq!(restated.format_parameter(), interface.format_parameter());
        assert!(restated.body_proven_return_address());
        assert_eq!(restated.types(), interface.types());
        assert_eq!(restated.parameters(), interface.parameters());
    }

    #[test]
    fn a_body_proven_format_parameter_must_name_a_parameter_the_function_has() {
        let interface = SourceFunctionInterface::new_exact(
            b"body-format-function".to_vec(),
            crate::ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Void,
            [],
        )
        .expect("bare function interface");
        assert_eq!(interface.body_proven_format_parameter(), None);
        assert_eq!(
            interface.with_body_proven_format_parameter(0),
            Err(SourceFunctionInterfaceError::InvalidFormatParameterIndex)
        );
    }

    #[test]
    fn slot_of_unestablished_extent_is_kept_without_an_exact_role_claim() {
        let stack_pointer = register_storage(72, 8);
        let slots = [
            SourceStackSlotSpec::new(StackAddressBase::StackPointer, stack_pointer, -40, 0),
            SourceStackSlotSpec::new(StackAddressBase::StackPointer, stack_pointer, -16, 8),
        ];
        let interface = SourceFunctionInterface::new(
            b"revision".to_vec(),
            crate::ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Void,
            slots,
        )
        .expect("a located slot of unknown extent is still a fact");
        assert_eq!(interface.stack_slots().len(), 2);
        assert!(!interface.stack_slot_roles_complete());
    }

    #[test]
    fn exact_role_claim_refuses_a_slot_of_unestablished_extent() {
        let stack_pointer = register_storage(72, 8);
        assert_eq!(
            SourceFunctionInterface::new_exact(
                b"revision".to_vec(),
                crate::ConventionId::SysVAmd64,
                [],
                SourceFunctionReturn::Void,
                [SourceStackSlotSpec::new_local(
                    StackAddressBase::StackPointer,
                    stack_pointer,
                    -40,
                    0,
                )],
            ),
            Err(SourceFunctionInterfaceError::InvalidStackSlot)
        );
    }

    /// A call site names an entry slot below by what the transfer spends and keeps the callee's
    /// coordinate; an offset past the address space is no location (D386).
    #[test]
    fn a_parameter_at_a_call_site_is_below_its_entry_offset_by_the_spend() {
        let stack_pointer = register_storage(72, 8);
        let slots = [SourceStackSlotSpec::new_local(
            StackAddressBase::StackPointer,
            stack_pointer,
            -8,
            8,
        )];
        let stacked = exact_return_interface(b"spend", ConventionId::SysVAmd64, slots)
            .with_exact_stacked_return(0, 8, 8, 8)
            .expect("exact stacked return");
        let entry = |offset| SourceParameterLocation::Stack {
            offset,
            size_bytes: 8,
            callee_offset: offset,
        };
        let at = stacked.at_call_site(entry(8)).expect("in range");
        assert_eq!(
            at,
            SourceParameterLocation::before_transfer(0, 8, 8).expect("in range")
        );
        assert_eq!(
            at,
            SourceParameterLocation::Stack {
                offset: 0,
                size_bytes: 8,
                callee_offset: 8
            }
        );
        assert!(stacked.argument_location_matches_parameter(at, entry(8)));
        assert_eq!(stacked.at_call_site(entry(i64::MIN)), None);
        assert_eq!(
            SourceParameterLocation::before_transfer(i64::MAX, 8, 8),
            None
        );
    }

    #[test]
    fn exact_stacked_return_is_revision_bound_and_name_independent() {
        let stack_pointer = register_storage(72, 8);
        let slots = [
            SourceStackSlotSpec::new_local(StackAddressBase::StackPointer, stack_pointer, -8, 8),
            SourceStackSlotSpec::new_local(StackAddressBase::StackPointer, stack_pointer, 8, 8),
        ];
        let exact = exact_return_interface(b"stacked-revision-a", ConventionId::SysVAmd64, slots)
            .with_exact_stacked_return(0, 8, 8, 8)
            .expect("exact stacked return");
        assert_eq!(
            exact.schema_version(),
            SOURCE_FUNCTION_INTERFACE_SCHEMA_VERSION
        );
        assert_eq!(exact.revision_identity(), b"stacked-revision-a");
        assert_eq!(
            exact.return_mechanism(),
            Some(SourceReturnMechanism::Stacked {
                stack_offset: 0,
                slot_size_bytes: 8,
                stack_pointer_delta_bytes: 8,
                address_size_bytes: 8,
            })
        );
        let mechanism = exact.return_mechanism().expect("stacked mechanism");
        assert_eq!(mechanism.stack_offset(), 0);
        assert_eq!(mechanism.slot_size_bytes(), 8);
        assert_eq!(mechanism.stack_pointer_delta_bytes(), 8);
        assert_eq!(mechanism.address_size_bytes(), 8);

        let renamed = exact_return_interface(b"stacked-revision-b", ConventionId::Win64, slots)
            .with_exact_stacked_return(0, 8, 8, 8)
            .expect("renamed exact stacked return");
        assert_eq!(renamed.return_mechanism(), exact.return_mechanism());
        assert_ne!(renamed.revision_identity(), exact.revision_identity());
        assert_ne!(renamed.convention(), exact.convention());
    }

    #[test]
    fn exact_stacked_return_rejects_missing_or_incoherent_carriers() {
        let unbound = SourceFunctionInterface::new_exact(
            b"stacked-unbound".to_vec(),
            crate::ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Void,
            [],
        )
        .expect("unbound exact interface");
        assert_eq!(
            unbound.clone().with_exact_stacked_return(0, 8, 8, 8),
            Err(SourceFunctionInterfaceError::InvalidReturnMechanism)
        );
        assert_eq!(
            unbound
                .clone()
                .with_return_address_storage(register_storage(80, 8))
                .expect("return-address-only interface")
                .with_exact_stacked_return(0, 8, 8, 8),
            Err(SourceFunctionInterfaceError::InvalidReturnMechanism)
        );
        assert_eq!(
            unbound
                .with_stack_pointer_storage(register_storage(72, 8))
                .expect("stack-pointer-only interface")
                .with_exact_stacked_return(0, 8, 8, 8),
            Err(SourceFunctionInterfaceError::InvalidReturnMechanism)
        );

        let exact = exact_return_interface(b"stacked-carriers", ConventionId::SysVAmd64, []);
        let mut invalid_return_address = exact.clone();
        invalid_return_address.return_address_storage = Some(CanonicalStorageId {
            space: CanonicalStorageSpace::Ram,
            offset: 80,
            size: 8,
        });
        assert_eq!(
            invalid_return_address.with_exact_stacked_return(0, 8, 8, 8),
            Err(SourceFunctionInterfaceError::InvalidReturnMechanism)
        );
        let mut overlapping = exact.clone();
        overlapping.return_address_storage = overlapping.stack_pointer_storage;
        assert_eq!(
            overlapping.with_exact_stacked_return(0, 8, 8, 8),
            Err(SourceFunctionInterfaceError::InvalidReturnMechanism)
        );
        let mut narrow_stack_pointer = exact;
        narrow_stack_pointer.stack_pointer_storage = Some(register_storage(72, 4));
        assert_eq!(
            narrow_stack_pointer.with_exact_stacked_return(0, 8, 8, 8),
            Err(SourceFunctionInterfaceError::InvalidReturnMechanism)
        );
    }

    #[test]
    fn exact_stacked_return_rejects_inexact_geometry_and_stack_overlap() {
        let exact = exact_return_interface(b"stacked-geometry", ConventionId::SysVAmd64, []);
        for geometry in [(1, 8, 8, 8), (0, 0, 0, 0), (0, 8, 4, 8), (0, 8, 8, 4)] {
            assert_eq!(
                exact
                    .clone()
                    .with_exact_stacked_return(geometry.0, geometry.1, geometry.2, geometry.3,),
                Err(SourceFunctionInterfaceError::InvalidReturnMechanism)
            );
        }

        let stack_pointer = register_storage(72, 8);
        for (offset, size) in [(0, 8), (-4, 8), (4, 8)] {
            let overlapping = exact_return_interface(
                b"stacked-overlap",
                ConventionId::SysVAmd64,
                [SourceStackSlotSpec::new_local(
                    StackAddressBase::StackPointer,
                    stack_pointer,
                    offset,
                    size,
                )],
            );
            assert_eq!(
                overlapping.with_exact_stacked_return(0, 8, 8, 8),
                Err(SourceFunctionInterfaceError::InvalidReturnMechanism)
            );
        }
    }

    #[test]
    fn exact_stacked_return_cannot_be_invalidated_by_carrier_rebinding() {
        let exact = exact_return_interface(b"stacked-sealed", ConventionId::SysVAmd64, [])
            .with_exact_stacked_return(0, 8, 8, 8)
            .expect("exact stacked return");
        assert!(
            exact
                .clone()
                .with_return_address_storage(register_storage(88, 8))
                .is_err()
        );
        assert!(
            exact
                .clone()
                .with_stack_pointer_storage(register_storage(96, 8))
                .is_err()
        );
        assert_eq!(
            exact
                .clone()
                .with_return_address_storage(register_storage(80, 8))
                .expect("idempotent return-address binding")
                .return_mechanism(),
            exact.return_mechanism()
        );
        assert_eq!(
            exact
                .clone()
                .with_stack_pointer_storage(register_storage(72, 8))
                .expect("idempotent stack-pointer binding")
                .return_mechanism(),
            exact.return_mechanism()
        );
    }

    #[test]
    fn exact_frame_pointer_storage_requires_one_disjoint_exact_base() {
        let parameter = register_storage(0, 8);
        let result = register_storage(8, 8);
        let frame_pointer = register_storage(64, 8);
        let stack_pointer = register_storage(72, 8);
        let return_address = register_storage(80, 8);
        let exact = SourceFunctionInterface::new_exact(
            b"exact-frame-pointer".to_vec(),
            crate::ConventionId::SysVAmd64,
            [SourceAbiParameterSpec::new(
                0,
                parameter,
                SourceSlot::integer(0),
            )],
            SourceFunctionReturn::Register { storage: result },
            [
                SourceStackSlotSpec::new_local(
                    StackAddressBase::FramePointer,
                    frame_pointer,
                    -16,
                    8,
                ),
                SourceStackSlotSpec::new_parameter_home(
                    StackAddressBase::FramePointer,
                    frame_pointer,
                    -8,
                    8,
                    0,
                    parameter,
                ),
                SourceStackSlotSpec::new_local(StackAddressBase::StackPointer, stack_pointer, 0, 8),
            ],
        )
        .and_then(|interface| interface.with_return_address_storage(return_address))
        .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
        .expect("coherent exact frame carriers");
        assert_eq!(exact.exact_frame_pointer_storage(), Some(frame_pointer));

        let unbound = SourceFunctionInterface::new_exact(
            b"unbound-frame-pointer".to_vec(),
            crate::ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Void,
            [SourceStackSlotSpec::new_local(
                StackAddressBase::FramePointer,
                frame_pointer,
                -8,
                8,
            )],
        )
        .expect("unbound exact stack roles");
        assert_eq!(unbound.exact_frame_pointer_storage(), None);
        assert_eq!(
            unbound
                .clone()
                .with_return_address_storage(return_address)
                .expect("return-address-only binding")
                .exact_frame_pointer_storage(),
            None
        );
        assert_eq!(
            unbound
                .with_stack_pointer_storage(stack_pointer)
                .expect("stack-pointer-only binding")
                .exact_frame_pointer_storage(),
            None
        );

        let inexact = SourceFunctionInterface::new(
            b"advisory-frame-pointer".to_vec(),
            crate::ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Void,
            [SourceStackSlotSpec::new(
                StackAddressBase::FramePointer,
                frame_pointer,
                -8,
                8,
            )],
        )
        .expect("advisory frame resource");
        assert_eq!(inexact.exact_frame_pointer_storage(), None);

        let stack_only = SourceFunctionInterface::new_exact(
            b"stack-only".to_vec(),
            crate::ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Void,
            [SourceStackSlotSpec::new_local(
                StackAddressBase::StackPointer,
                stack_pointer,
                0,
                8,
            )],
        )
        .expect("exact stack-only resource");
        assert_eq!(stack_only.exact_frame_pointer_storage(), None);

        let parameter_overlap = SourceFunctionInterface::new_exact(
            b"frame-parameter-overlap".to_vec(),
            crate::ConventionId::SysVAmd64,
            [SourceAbiParameterSpec::new(
                0,
                frame_pointer,
                SourceSlot::integer(0),
            )],
            SourceFunctionReturn::Void,
            [SourceStackSlotSpec::new_local(
                StackAddressBase::FramePointer,
                frame_pointer,
                -8,
                8,
            )],
        )
        .and_then(|interface| interface.with_return_address_storage(return_address))
        .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
        .expect("representable overlapping source carriers");
        assert_eq!(parameter_overlap.exact_frame_pointer_storage(), None);

        let result_overlap = SourceFunctionInterface::new_exact(
            b"frame-result-overlap".to_vec(),
            crate::ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Register {
                storage: frame_pointer,
            },
            [SourceStackSlotSpec::new_local(
                StackAddressBase::FramePointer,
                frame_pointer,
                -8,
                8,
            )],
        )
        .and_then(|interface| interface.with_return_address_storage(return_address))
        .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
        .expect("representable overlapping result carrier");
        assert_eq!(result_overlap.exact_frame_pointer_storage(), None);

        let narrow_frame_pointer = register_storage(88, 4);
        let width_mismatch = SourceFunctionInterface::new_exact(
            b"frame-stack-width-mismatch".to_vec(),
            crate::ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Void,
            [SourceStackSlotSpec::new_local(
                StackAddressBase::FramePointer,
                narrow_frame_pointer,
                -8,
                8,
            )],
        )
        .and_then(|interface| interface.with_return_address_storage(return_address))
        .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
        .expect("representable frame/SP width mismatch");
        assert_eq!(width_mismatch.exact_frame_pointer_storage(), None);

        let stack_overlap = SourceFunctionInterface::new_exact(
            b"frame-stack-overlap".to_vec(),
            crate::ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Void,
            [
                SourceStackSlotSpec::new_local(
                    StackAddressBase::FramePointer,
                    frame_pointer,
                    -8,
                    8,
                ),
                SourceStackSlotSpec::new_local(StackAddressBase::StackPointer, frame_pointer, 0, 8),
            ],
        )
        .expect("representable overlapping stack bases");
        assert_eq!(stack_overlap.exact_frame_pointer_storage(), None);
    }

    #[test]
    fn explicit_frame_pointer_storage_is_exact_without_stack_slots_and_name_independent() {
        let frame_pointer = register_storage(64, 8);
        let stack_pointer = register_storage(72, 8);
        let return_address = register_storage(80, 8);
        let build = |revision: &[u8], convention: ConventionId| {
            SourceFunctionInterface::new_exact(
                revision.to_vec(),
                convention,
                [],
                SourceFunctionReturn::Void,
                [],
            )
            .and_then(|interface| interface.with_return_address_storage(return_address))
            .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
            .and_then(|interface| interface.with_frame_pointer_storage(frame_pointer))
        };
        let explicit =
            build(b"explicit-frame-a", ConventionId::SysVAmd64).expect("explicit frame fact");
        assert_eq!(explicit.frame_pointer_storage(), Some(frame_pointer));
        assert_eq!(explicit.exact_frame_pointer_storage(), Some(frame_pointer));

        let renamed = build(b"explicit-frame-b", ConventionId::Win64).expect("renamed frame fact");
        assert_eq!(
            renamed.frame_pointer_storage(),
            explicit.frame_pointer_storage()
        );
        assert_eq!(
            renamed.exact_frame_pointer_storage(),
            explicit.exact_frame_pointer_storage()
        );
        assert_ne!(renamed.revision_identity(), explicit.revision_identity());
        assert_ne!(renamed.convention(), explicit.convention());
    }

    #[test]
    fn explicit_frame_pointer_storage_rejects_incoherent_carriers() {
        let parameter = register_storage(0, 8);
        let result = register_storage(8, 8);
        let frame_pointer = register_storage(64, 8);
        let stack_pointer = register_storage(72, 8);
        let return_address = register_storage(80, 8);
        let no_stack_pointer = SourceFunctionInterface::new_exact(
            b"explicit-frame-no-sp".to_vec(),
            crate::ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Void,
            [],
        )
        .expect("slotless interface");
        assert_eq!(
            no_stack_pointer.with_frame_pointer_storage(frame_pointer),
            Err(SourceFunctionInterfaceError::InvalidFramePointerStorage)
        );
        let base = SourceFunctionInterface::new_exact(
            b"explicit-frame-validation".to_vec(),
            crate::ConventionId::SysVAmd64,
            [SourceAbiParameterSpec::new(
                0,
                parameter,
                SourceSlot::integer(0),
            )],
            SourceFunctionReturn::Register { storage: result },
            [],
        )
        .and_then(|interface| interface.with_return_address_storage(return_address))
        .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
        .expect("bound source carriers");

        for overlapping in [parameter, result, stack_pointer, return_address] {
            assert_eq!(
                base.clone().with_frame_pointer_storage(overlapping),
                Err(SourceFunctionInterfaceError::InvalidFramePointerStorage)
            );
        }
        assert_eq!(
            base.clone()
                .with_frame_pointer_storage(register_storage(64, 4)),
            Err(SourceFunctionInterfaceError::InvalidFramePointerStorage)
        );
        assert_eq!(
            base.clone().with_frame_pointer_storage(CanonicalStorageId {
                space: CanonicalStorageSpace::Ram,
                offset: 64,
                size: 8,
            }),
            Err(SourceFunctionInterfaceError::InvalidFramePointerStorage)
        );

        let explicit = base
            .with_frame_pointer_storage(frame_pointer)
            .expect("valid frame pointer");
        assert_eq!(
            explicit
                .clone()
                .with_frame_pointer_storage(register_storage(88, 8)),
            Err(SourceFunctionInterfaceError::InvalidFramePointerStorage)
        );
        assert_eq!(
            explicit.clone().with_return_address_storage(frame_pointer),
            Err(SourceFunctionInterfaceError::InvalidReturnAddressStorage)
        );
        assert_eq!(
            explicit.with_stack_pointer_storage(register_storage(96, 4)),
            Err(SourceFunctionInterfaceError::InvalidStackPointerStorage)
        );
    }

    #[test]
    fn explicit_frame_pointer_storage_must_match_every_frame_slot_base() {
        let frame_pointer = register_storage(64, 8);
        let other_frame_pointer = register_storage(88, 8);
        let interface = SourceFunctionInterface::new_exact(
            b"explicit-frame-slots".to_vec(),
            crate::ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Void,
            [SourceStackSlotSpec::new_local(
                StackAddressBase::FramePointer,
                frame_pointer,
                -8,
                8,
            )],
        )
        .and_then(|interface| interface.with_stack_pointer_storage(register_storage(72, 8)))
        .expect("exact frame slot with stack pointer");
        assert_eq!(
            interface
                .clone()
                .with_frame_pointer_storage(other_frame_pointer),
            Err(SourceFunctionInterfaceError::InvalidFramePointerStorage)
        );
        assert_eq!(
            interface
                .with_frame_pointer_storage(frame_pointer)
                .expect("matching explicit frame base")
                .exact_frame_pointer_storage(),
            Some(frame_pointer)
        );
    }

    #[test]
    fn stack_allocation_contract_requires_exact_sp_and_owns_only_its_growth_interval() {
        let lower = SourceStackAllocationContract::new(SourceStackGrowth::LowerAddresses);
        let higher = SourceStackAllocationContract::new(SourceStackGrowth::HigherAddresses);
        let base = SourceMachineRoles::default();
        assert_eq!(
            base.with_stack_allocation_contract(lower),
            Err(SourceMachineRolesError::InvalidStackAllocationContract)
        );

        let exact = SourceMachineRoles::new(None, Some(register_storage(72, 8)))
            .and_then(|roles| roles.with_stack_allocation_contract(lower))
            .expect("exact downward stack allocation contract");
        assert_eq!(exact.stack_allocation_contract(), Some(lower));
        assert!(lower.owns_entry_relative_reservation(-16, 16));
        assert!(!lower.owns_entry_relative_reservation(0, 16));
        assert!(higher.owns_entry_relative_reservation(0, 16));
        assert!(!higher.owns_entry_relative_reservation(-16, 16));
        assert_eq!(
            exact.with_stack_allocation_contract(higher),
            Err(SourceMachineRolesError::InvalidStackAllocationContract)
        );
    }

    #[test]
    fn stack_allocation_contract_checks_implicit_active_sp_envelopes() {
        let lower = SourceStackAllocationContract::with_implicit_active_sp_bytes(
            SourceStackGrowth::LowerAddresses,
            128,
        );
        assert_eq!(lower.implicit_active_sp_bytes(), 128);
        assert_eq!(lower.owned_entry_relative_envelope(0), Some(-128..0));
        assert_eq!(lower.owned_entry_relative_envelope(-32), Some(-160..0));
        assert_eq!(lower.owned_entry_relative_envelope(1), None);
        assert_eq!(lower.owned_entry_relative_envelope(i64::MIN), None);
        assert!(lower.owns_entry_relative_range(0, -128, 128));
        assert!(lower.owns_entry_relative_range(-32, -160, 128));
        assert!(lower.owns_entry_relative_range(-32, -32, 32));
        assert!(!lower.owns_entry_relative_range(0, -129, 128));
        assert!(!lower.owns_entry_relative_range(0, -128, 0));
        assert!(!lower.owns_entry_relative_range(0, -1, 2));

        let higher = SourceStackAllocationContract::with_implicit_active_sp_bytes(
            SourceStackGrowth::HigherAddresses,
            128,
        );
        assert_eq!(higher.owned_entry_relative_envelope(0), Some(0..128));
        assert_eq!(higher.owned_entry_relative_envelope(32), Some(0..160));
        assert_eq!(higher.owned_entry_relative_envelope(-1), None);
        assert_eq!(higher.owned_entry_relative_envelope(i64::MAX), None);
        assert!(higher.owns_entry_relative_range(0, 0, 128));
        assert!(higher.owns_entry_relative_range(32, 32, 128));
        assert!(higher.owns_entry_relative_range(32, 0, 32));
        assert!(!higher.owns_entry_relative_range(0, 1, 128));
        assert!(!higher.owns_entry_relative_range(i64::MAX, i64::MAX, 1));

        let no_implicit = SourceStackAllocationContract::new(SourceStackGrowth::LowerAddresses);
        assert_eq!(no_implicit.owned_entry_relative_envelope(0), Some(0..0));
        assert!(!no_implicit.owns_entry_relative_range(0, 0, 1));
        assert!(no_implicit.owns_entry_relative_range(-16, -16, 16));
    }
}

/// Machine carriers radare2 knows from its register profile.
///
/// These are deliberately separate from [`SourceFunctionInterface`]. Which
/// register holds a return address, and which one is the stack pointer, are
/// properties of the machine: radare2 resolves them from register aliases and
/// they are available whether or not any ABI was recovered. The interface, by
/// contrast, describes an ABI — parameters, calling convention, return type —
/// and exists only when debug information supplied one.
///
/// Carrying both in one structure is what previously made the machine carriers
/// unreachable without debug information, because the whole structure was
/// captured all-or-nothing. Keeping them apart lets a function be reasoned
/// about on its machine facts while its ABI facts stay honestly absent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SourceMachineRoles {
    return_address_storage: Option<CanonicalStorageId>,
    stack_pointer_storage: Option<CanonicalStorageId>,
    /// How the source spells these two carriers, for the same reason the
    /// interface records it: the offsets beside them are in the source's
    /// register numbering and mean nothing to the lifted architecture.
    role_register_names: SourceRoleRegisterNames,
    stack_allocation_contract: Option<SourceStackAllocationContract>,
    /// Whether a call pushes its return address, as `<returnaddress>` says.
    #[serde(default)]
    call_pushes_return_address: Option<bool>,
    /// The register a frame-keeping function holds its frame base in, as the convention names it.
    #[serde(default)]
    frame_pointer_storage: Option<CanonicalStorageId>,
}

/// Whether a call leaves the frame carriers where they were, as the convention's call effect says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceCallPreservedCarriers {
    stack_pointer: bool,
    frame_pointer: bool,
}

impl SourceCallPreservedCarriers {
    pub const fn new(stack_pointer: bool, frame_pointer: bool) -> Self {
        Self {
            stack_pointer,
            frame_pointer,
        }
    }

    pub const fn stack_pointer(self) -> bool {
        self.stack_pointer
    }

    pub const fn frame_pointer(self) -> bool {
        self.frame_pointer
    }
}

/// The word a PE's load configuration names as its `/GS` cookie, at an absolute address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceSecurityCookie {
    pub address: u64,
    pub width: u32,
    /// The register the check takes the saved word in (`r2abi::CookieCheck`).
    pub argument: CanonicalStorageId,
}

/// A stack protector's global word where the container binds it (`r2abi::GuardRow::LinkedGlobal`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceLinkedGuard {
    /// The copy of it in this image (`R_*_COPY`), read at its own address.
    pub copy: Option<u64>,
    /// Each sealed word the loader writes its address into, ascending.
    pub slots: Box<[u64]>,
    pub slot_width: u32,
    pub width: u32,
}

/// Memory at a constant offset from a register's entry value: a stack protector's guard, or a
/// convention's stack bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceStackGuard {
    pub base: CanonicalStorageId,
    pub offset: u64,
    pub width: u32,
}

pub(crate) fn sorted_storages(
    storages: impl IntoIterator<Item = CanonicalStorageId>,
) -> Box<[CanonicalStorageId]> {
    let mut storages = storages.into_iter().collect::<Vec<_>>();
    storages.sort_unstable();
    storages.dedup();
    storages.into_boxed_slice()
}

pub(crate) fn storage_sets_overlap(
    left: &[CanonicalStorageId],
    right: &[CanonicalStorageId],
) -> bool {
    left.iter()
        .any(|left| right.iter().any(|right| left.overlaps(*right)))
}

/// Whether every byte of a register storage lies in `ranges`, sorted by offset.
///
/// One sweep over the ranges in offset order, extending the covered prefix.
pub(crate) fn covers_every_byte(
    ranges: &[CanonicalStorageId],
    storage: CanonicalStorageId,
) -> bool {
    let Some(end) = storage.offset.checked_add(u64::from(storage.size)) else {
        return false;
    };
    if storage.space != CanonicalStorageSpace::Register || storage.size == 0 {
        return false;
    }
    let mut covered = storage.offset;
    for range in ranges {
        if range.offset > covered {
            return false;
        }
        covered = covered.max(range.offset + u64::from(range.size));
        if covered >= end {
            return true;
        }
    }
    false
}

/// What a `va_list` holds of the general register save area a variadic prologue fills, argument
/// register `i` at area + slot width * i (doc/adr-resolved-bodies.md, "Variadic tail").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceRegisterSaveArea {
    pub anchor: SourceSaveAreaAnchor,
    /// The field `va_start` sets to the first unnamed slot's distance from the bound, in bytes
    /// from the bound's own field, and its width.
    pub offset_field: i64,
    pub offset_width: u32,
    /// The pointer `va_arg` fetches stack arguments through, in bytes from the bound's own field.
    pub stack_field: i64,
}

/// The bound of the general register save area a `va_list` holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SourceSaveAreaAnchor {
    /// Its start: System V AMD64's `reg_save_area`.
    Base,
    /// The byte past its end: AAPCS64's `__gr_top`.
    End,
}

/// `sp % alignment == residue` at a function's first instruction, as the convention states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceEntryStack {
    pub alignment: u32,
    pub residue: u32,
}

/// Where the convention puts an argument its registers cannot carry.
///
/// A call with more arguments than the convention has argument registers puts
/// the rest in the outgoing argument area, and the offsets are the
/// convention's to state: the first one, from the stack pointer at the call,
/// and the distance from each to the next. Two numbers rather than a list,
/// because how many there are is a fact about a call site and not about the
/// convention, and a list would have to guess how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceStackArgumentPlacement {
    first_offset: i64,
    stride_bytes: u32,
}

impl SourceStackArgumentPlacement {
    pub const fn new(first_offset: i64, stride_bytes: u32) -> Option<Self> {
        if stride_bytes == 0 {
            return None;
        }
        Some(Self {
            first_offset,
            stride_bytes,
        })
    }

    /// The offset of the argument at `position` past the register slots, from
    /// the stack pointer entering the call.
    pub fn offset_of(self, position_past_registers: usize) -> Option<i64> {
        let steps = i64::try_from(position_past_registers).ok()?;
        let stride = i64::from(self.stride_bytes);
        self.first_offset.checked_add(steps.checked_mul(stride)?)
    }

    pub const fn first_offset(self) -> i64 {
        self.first_offset
    }

    pub const fn stride_bytes(self) -> u32 {
        self.stride_bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceMachineRolesError {
    InvalidRegisterStorage,
    InvalidStackAllocationContract,
}

impl SourceMachineRoles {
    /// Build the machine carriers, rejecting any storage that is not a
    /// well-formed register location.
    pub fn new(
        return_address_storage: Option<CanonicalStorageId>,
        stack_pointer_storage: Option<CanonicalStorageId>,
    ) -> Result<Self, SourceMachineRolesError> {
        if return_address_storage.is_some_and(|storage| !valid_register_storage(storage))
            || stack_pointer_storage.is_some_and(|storage| !valid_register_storage(storage))
        {
            return Err(SourceMachineRolesError::InvalidRegisterStorage);
        }
        Ok(Self {
            return_address_storage,
            stack_pointer_storage,
            role_register_names: SourceRoleRegisterNames::none(),
            stack_allocation_contract: None,
            call_pushes_return_address: None,
            frame_pointer_storage: None,
        })
    }

    /// The same roles, with the register the convention keeps its frame base in.
    pub fn with_frame_pointer(
        mut self,
        frame_pointer: CanonicalStorageId,
    ) -> Result<Self, SourceMachineRolesError> {
        if !valid_register_storage(frame_pointer) {
            return Err(SourceMachineRolesError::InvalidRegisterStorage);
        }
        self.frame_pointer_storage = Some(frame_pointer);
        Ok(self)
    }

    /// The register the convention keeps a frame base in, where it names one.
    pub const fn frame_pointer_storage(&self) -> Option<CanonicalStorageId> {
        self.frame_pointer_storage
    }

    /// Record how the source spelled these carriers.
    #[must_use]
    pub const fn with_role_register_names(mut self, names: SourceRoleRegisterNames) -> Self {
        self.role_register_names = names;
        self
    }

    pub const fn role_register_names(&self) -> SourceRoleRegisterNames {
        self.role_register_names
    }

    /// Replace the carriers with the storages the lifted architecture gives
    /// for the names the source spelled, dropping one the architecture cannot
    /// place. This mirrors the interface's resolution and exists for the same
    /// reason: these offsets arrive in the source's numbering.
    pub fn with_arch_resolved_carriers(
        mut self,
        return_address: Option<CanonicalStorageId>,
        stack_pointer: Option<CanonicalStorageId>,
        frame_pointer: Option<CanonicalStorageId>,
    ) -> Result<Self, SourceMachineRolesError> {
        if return_address.is_some_and(|storage| !valid_register_storage(storage))
            || stack_pointer.is_some_and(|storage| !valid_register_storage(storage))
            || frame_pointer.is_some_and(|storage| !valid_register_storage(storage))
        {
            return Err(SourceMachineRolesError::InvalidRegisterStorage);
        }
        // The allocation contract is a statement about the stack pointer, so
        // it cannot outlive a stack pointer the architecture would not place.
        if stack_pointer.is_none() {
            self.stack_allocation_contract = None;
        }
        self.return_address_storage = return_address;
        self.stack_pointer_storage = stack_pointer;
        self.frame_pointer_storage = frame_pointer;
        Ok(self)
    }

    pub const fn call_pushes_return_address(&self) -> Option<bool> {
        self.call_pushes_return_address
    }

    #[must_use]
    pub const fn with_call_pushes_return_address(mut self, pushes: bool) -> Self {
        self.call_pushes_return_address = Some(pushes);
        self
    }

    /// Bind exact geometric ownership around the architectural stack pointer.
    /// This is a machine/convention fact and remains available when no exact
    /// function prototype was recovered.
    pub fn with_stack_allocation_contract(
        mut self,
        contract: SourceStackAllocationContract,
    ) -> Result<Self, SourceMachineRolesError> {
        if self.stack_pointer_storage.is_none()
            || self
                .stack_allocation_contract
                .is_some_and(|bound| bound != contract)
        {
            return Err(SourceMachineRolesError::InvalidStackAllocationContract);
        }
        self.stack_allocation_contract = Some(contract);
        Ok(self)
    }

    pub const fn return_address_storage(&self) -> Option<CanonicalStorageId> {
        self.return_address_storage
    }

    pub const fn stack_pointer_storage(&self) -> Option<CanonicalStorageId> {
        self.stack_pointer_storage
    }

    pub const fn stack_allocation_contract(&self) -> Option<SourceStackAllocationContract> {
        self.stack_allocation_contract
    }

    /// True when neither carrier is known, which is the state of a source that
    /// could not resolve its register aliases at all.
    pub const fn is_empty(&self) -> bool {
        self.return_address_storage.is_none()
            && self.stack_pointer_storage.is_none()
            && self.stack_allocation_contract.is_none()
    }
}
