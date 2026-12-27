//! What each use of a value states of its class, carried backward to the values it reads
//! (doc/adr-call-boundary.md, "Class (B4)"): the one owner of a parameter row's evidence.

use std::collections::{BTreeMap, VecDeque};

use r2ssa::ValueId;
use r2ssa::dense::{DenseId, IdMap};

use crate::evidence::{intern_structural, type_is_conflict};
use crate::lattice::TypeLattice;
use crate::model::{TypeArena, TypeId};
use crate::{CTypeLike, FunctionType, PointerRefusal, SignFact, Signedness};

/// The kinds of evidence met on one value: a set whose join is union, so no order of arrival
/// matters and no conflict is lost.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Evidence(u16);

/// The one class a set of evidence states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParameterClass {
    /// No evidence states a class.
    Unstated,
    Integer,
    Pointer,
    Float,
    /// Two classes no one value has, or a record in one carrier.
    Conflict,
}

impl Evidence {
    pub(crate) const NONE: Self = Self(0);
    /// A signed operation reads it.
    pub(crate) const SIGNED: Self = Self(1);
    /// An unsigned operation reads it: a sign, which a pointer-wide compare states of a pointer too.
    pub(crate) const UNSIGNED: Self = Self(2);
    /// Something only an integer has reads it.
    pub(crate) const INTEGER: Self = Self(4);
    pub(crate) const POINTER: Self = Self(8);
    pub(crate) const FLOAT: Self = Self(16);
    /// A slot types it a struct or a union, which no scalar is.
    pub(crate) const RECORD: Self = Self(32);
    /// A declaration types a slot it is handed to an integer or a float.
    pub(crate) const DECLARED_SCALAR: Self = Self(64);
    /// A slot that proves no type is handed it (D862).
    pub(crate) const DOUBT: Self = Self(128);
    /// The pointer's pointee is stated.
    pub(crate) const POINTEE_STATED: Self = Self(256);
    /// The pointees stated have no common type.
    pub(crate) const POINTEE_CONFLICT: Self = Self(512);
    /// A slot types it a signed integer: a sign no operation of this body reads it at.
    pub(crate) const SLOT_SIGNED: Self = Self(1024);
    pub(crate) const SLOT_UNSIGNED: Self = Self(2048);
    /// A sign stated of a value this one is merged into, or by a compare no branch reads: it
    /// contradicts another and proves none.
    pub(crate) const WEAK_SIGNED: Self = Self(4096);
    pub(crate) const WEAK_UNSIGNED: Self = Self(8192);
    /// A product reads it sign-extended, in low bytes that are the same for either sign.
    pub(crate) const FACTOR: Self = Self(16384);
    const CLASSES: Self = (Self::INTEGER.join(Self::POINTER))
        .join(Self::FLOAT)
        .join(Self::RECORD);
    /// What an operation states of the lane it reads, and nothing of a wider carrier.
    const LANE: Self = (Self::SIGNED.join(Self::UNSIGNED))
        .join(Self::WEAK_SIGNED.join(Self::WEAK_UNSIGNED))
        .join(Self::FACTOR)
        .join(Self::INTEGER);

    pub(crate) const fn join(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub(crate) const fn has(self, kinds: Self) -> bool {
        self.0 & kinds.0 == kinds.0
    }

    const fn only(self, kinds: Self) -> Self {
        Self(self.0 & kinds.0)
    }

    const fn without(self, kinds: Self) -> Self {
        Self(self.0 & !kinds.0)
    }

    pub(crate) fn sign(self) -> SignFact {
        let signs = self.signs();
        SignFact::of(signs.has(Self::SIGNED), signs.has(Self::UNSIGNED))
    }

    /// The signs its own uses state, with each weak one that contradicts them.
    pub(crate) const fn signs(self) -> Self {
        match self.only(Self::SIGNED.join(Self::UNSIGNED)) {
            Self::NONE => Self::NONE,
            stated => stated.join(self.weak()),
        }
    }

    /// The signs the solve types a value by. A field of no type prints unsigned with no mark, so a
    /// weak unsigned sign contradicts no signed use there, and a factor's sign stands alone.
    pub(crate) const fn solved_signs(self) -> Self {
        match self.only(Self::SIGNED.join(Self::UNSIGNED)) {
            Self::NONE if self.has(Self::FACTOR) => Self::SIGNED,
            Self::SIGNED => Self::SIGNED,
            _ => self.signs(),
        }
    }

    /// The one sign the slots it is handed to type it with.
    pub(crate) fn slot_sign(self) -> Option<Signedness> {
        let weak = self.weak();
        let signed = self.has(Self::SLOT_SIGNED);
        let unsigned = self.has(Self::SLOT_UNSIGNED);
        match (
            signed || unsigned && weak.has(Self::SIGNED),
            unsigned || signed && weak.has(Self::UNSIGNED),
        ) {
            (true, false) => Some(Signedness::Signed),
            (false, true) => Some(Signedness::Unsigned),
            (true, true) | (false, false) => None,
        }
    }

    /// The weak signs, as signs.
    const fn weak(self) -> Self {
        Self(self.only(Self::WEAK_SIGNED.join(Self::WEAK_UNSIGNED)).0 >> 12)
    }

    /// What is stated of a value rebuilt from a lane or read in the caller's frame: a range check of
    /// a signed value is one unsigned compare, so that sign proves only what it reads (D882).
    const fn rebuilt(self) -> Self {
        let kept = Self(self.0 & !Self::UNSIGNED.0);
        match self.has(Self::UNSIGNED) {
            true => kept.join(Self::WEAK_UNSIGNED),
            false => kept,
        }
    }

    /// What is stated of a value through [`Link::Weak`]: its class, and its signs weakly.
    const fn weakened(self) -> Self {
        let own = Self::SIGNED.join(Self::UNSIGNED);
        let slot = Self::SLOT_SIGNED.join(Self::SLOT_UNSIGNED);
        let signs = self.only(own).join(Self(self.only(slot).0 >> 10));
        (self.without(own.join(slot).join(Self::FACTOR))).join(Self(signs.0 << 12))
    }

    pub(crate) const fn class(self) -> ParameterClass {
        match self.only(Self::CLASSES) {
            Self::NONE => ParameterClass::Unstated,
            Self::INTEGER => ParameterClass::Integer,
            Self::POINTER => ParameterClass::Pointer,
            Self::FLOAT => ParameterClass::Float,
            _ => ParameterClass::Conflict,
        }
    }

    /// What a callee slot typed `ty` states of its argument: no class where it states no type (D835),
    /// and a sign only where `declared`, since a body reads its own copy as it likes.
    pub(crate) fn of_slot(ty: &CTypeLike, declared: bool) -> Self {
        if crate::parameter_types::doubted_width(ty).is_some() {
            return Self::DOUBT;
        }
        if !crate::c_types::states_a_type(ty) {
            return Self::NONE;
        }
        let scalar = match declared {
            true => Self::DECLARED_SCALAR,
            false => Self::NONE,
        };
        match ty.unaliased() {
            CTypeLike::Pointer(pointee) => {
                let unstated = crate::evidence::is_untyped_pointer(ty)
                    || *pointee.unaliased() == CTypeLike::Unknown;
                match unstated {
                    true => Self::POINTER,
                    false => Self::POINTER.join(Self::POINTEE_STATED),
                }
            }
            CTypeLike::Function { .. } | CTypeLike::UnprototypedFunction(_) => {
                Self::POINTER.join(Self::POINTEE_STATED)
            }
            CTypeLike::Float(_) => Self::FLOAT.join(scalar),
            CTypeLike::Int { signedness, .. } => {
                let sign = match signedness {
                    Signedness::Signed if declared => Self::SLOT_SIGNED,
                    Signedness::Unsigned if declared => Self::SLOT_UNSIGNED,
                    _ => Self::NONE,
                };
                Self::INTEGER.join(scalar).join(sign)
            }
            CTypeLike::Bool | CTypeLike::Enum(_) => Self::INTEGER.join(scalar),
            CTypeLike::Struct(_) | CTypeLike::Union(_) => Self::RECORD,
            // A standard name with no target resolves here; its class is the same at every width.
            CTypeLike::Typedef { name, .. } => crate::convert::standard_type(name, 64)
                .map_or(Self::NONE, |standard| Self::of_slot(&standard, declared)),
            _ => Self::NONE,
        }
    }

    /// Why this evidence proves no scalar its carrier could spell; `None` for a proven integer, and
    /// for a float register's lane nothing contradicts.
    pub(crate) const fn refusal(self, carrier: Carrier) -> Option<PointerRefusal> {
        // The convention puts a float at a float's width there; a wider lane holds a vector, which
        // a float operation reads and no scalar spells.
        let float_lane = carrier.float_register && matches!(carrier.bits, 32 | 64);
        let kinds = match (carrier.float_register, float_lane) {
            (_, true) => self.join(Self::FLOAT),
            (true, false) => self.without(Self::FLOAT),
            (false, false) => self,
        };
        let declared_scalar = self.has(Self::DECLARED_SCALAR);
        Some(match kinds.class() {
            ParameterClass::Integer => return None,
            ParameterClass::Float if float_lane => return None,
            _ if self.has(Self::POINTER) && !carrier.pointer_wide => PointerRefusal::NotPointerWide,
            ParameterClass::Float | ParameterClass::Conflict if declared_scalar => {
                PointerRefusal::IntegerBound
            }
            ParameterClass::Float | ParameterClass::Conflict => PointerRefusal::ClassConflict,
            ParameterClass::Pointer if carrier.open_widths => PointerRefusal::PointeeWidths,
            ParameterClass::Pointer if self.has(Self::POINTEE_CONFLICT) => {
                PointerRefusal::PointeeConflict
            }
            ParameterClass::Pointer if self.has(Self::POINTEE_STATED) => {
                PointerRefusal::PointerUncertified
            }
            ParameterClass::Pointer => PointerRefusal::PointeeUnstated,
            ParameterClass::Unstated if self.has(Self::DOUBT) => PointerRefusal::HandedUnproven,
            ParameterClass::Unstated => PointerRefusal::NoClassEvidence,
        })
    }
}

/// What a row's carrier is, beside what its uses state.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Carrier {
    pub(crate) bits: u32,
    pub(crate) pointer_wide: bool,
    /// The convention passes it in a float register (psABI 3.2.3, AAPCS64 6.8.2).
    pub(crate) float_register: bool,
    /// Callees it is handed whole access through it at no single width.
    pub(crate) open_widths: bool,
}

/// One value's evidence with the pointer type it states, met in the type lattice.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Cell {
    kinds: Evidence,
    pointer: Option<TypeId>,
    lanes: Lanes,
}

/// What is stated of a value's low bits alone, at each width a scalar has: `1 << at` bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Lanes([Evidence; 6]);

impl Lanes {
    fn map(self, kinds: impl Fn(Evidence) -> Evidence) -> Self {
        Self(self.0.map(kinds))
    }

    /// The place of a `bytes`-wide lane.
    fn place(bytes: u32) -> Option<usize> {
        let at = usize::try_from(bytes.trailing_zeros()).ok()?;
        (bytes.is_power_of_two() && at < Self::default().0.len()).then_some(at)
    }

    fn at(self, bytes: u32) -> Evidence {
        Self::place(bytes).map_or(Evidence::NONE, |at| self.0[at])
    }

    /// These lanes, and `kinds` of the one `bytes` wide.
    fn with(mut self, bytes: u32, kinds: Evidence) -> Self {
        if let Some(at) = Self::place(bytes) {
            self.0[at] = self.0[at].join(kinds);
        }
        self
    }

    /// The lanes narrower than `bytes`.
    fn below(self, bytes: u32) -> Self {
        let mut lanes = self;
        (lanes.0.iter_mut().enumerate())
            .filter(|(at, _)| 1 << at >= bytes)
            .for_each(|(_, kinds)| *kinds = Evidence::NONE);
        lanes
    }

    fn join(self, other: Self) -> Self {
        Self(std::array::from_fn(|at| self.0[at].join(other.0[at])))
    }
}

/// How a value is made of the one its evidence is carried back to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Link {
    /// It is that value.
    Moved,
    /// It is that value on one path and another on the next.
    Weak,
    /// It is that value's low bits, this many bytes of them.
    Low(u32),
    /// That value, this many bytes wide, is its low bits.
    Widened(u32),
    /// It is an address wherever that value is one, at a displacement.
    Displaced,
}

impl Cell {
    fn join(self, other: Self, arena: &mut TypeArena) -> Self {
        let pointer = match (self.pointer, other.pointer) {
            (Some(a), Some(b)) => Some(TypeLattice::meet(arena, a, b)),
            (held, more) => held.or(more),
        };
        Self {
            kinds: self.kinds.join(other.kinds),
            pointer,
            lanes: self.lanes.join(other.lanes),
        }
    }

    /// `kinds` alone, of the whole value.
    fn stated(kinds: Evidence) -> Self {
        Self {
            kinds,
            ..Self::default()
        }
    }

    /// The evidence on a home of a load `bytes` wide: the load's own, and that lane's.
    fn read_as(mut self, bytes: u32) -> Self {
        self.lanes = self.lanes.with(bytes, self.kinds);
        self
    }

    /// What this evidence of a value states of the one it is made of. A displaced address is one of
    /// its base; nothing said of the whole passes a change of width.
    fn through(self, link: Link) -> Self {
        let address = self.kinds.only(Evidence::POINTER);
        match link {
            Link::Moved => self,
            Link::Weak => Self {
                kinds: self.kinds.weakened(),
                lanes: self.lanes.map(Evidence::weakened),
                ..self
            },
            Link::Displaced => Self::stated(address),
            Link::Low(bytes) => Self {
                lanes: self.lanes.with(bytes, self.kinds),
                ..Self::default()
            },
            Link::Widened(bytes) => Self {
                lanes: self.lanes.below(bytes).map(Evidence::rebuilt),
                ..Self::stated(self.lanes.at(bytes).rebuilt())
            },
        }
    }

    fn sealed(self, arena: &TypeArena) -> Evidence {
        match self.pointer.is_some_and(|ty| type_is_conflict(arena, ty)) {
            true => self.kinds.join(Evidence::POINTEE_CONFLICT),
            false => self.kinds,
        }
    }
}

/// Drains `ready`, joining each value's facts into those of every value it is made of (`sources`),
/// `join` reading them through the link: a value is queued again only when its facts descend.
pub(crate) fn carry_back<V: DenseId, L: Copy, T: Copy + Default + PartialEq>(
    facts: &mut IdMap<V, T>,
    sources: &IdMap<V, Vec<(V, L)>>,
    ready: &mut VecDeque<V>,
    mut join: impl FnMut(T, T, L) -> T,
) {
    while let Some(derived) = ready.pop_front() {
        let Some(stated) = facts.get(derived).copied() else {
            continue;
        };
        for (source, link) in sources.get(derived).into_iter().flatten() {
            let held = facts.get_or_insert_with(*source, T::default);
            let met = join(*held, stated, *link);
            if met != *held {
                *held = met;
                ready.push_back(*source);
            }
        }
    }
}

/// The evidence on every value of one function, and on each formal, lane by lane.
#[derive(Debug, Clone, Default)]
pub(crate) struct ClassEvidence {
    values: IdMap<ValueId, Evidence>,
    formals: BTreeMap<u32, Formal>,
}

impl ClassEvidence {
    /// What the uses of `value` state, on every path it is moved along to one.
    pub(crate) fn at(&self, value: ValueId) -> Evidence {
        self.values.get(value).copied().unwrap_or_default()
    }

    /// Formal `index`'s evidence at `bits`: its carrier's, or its lane's at that width beside what
    /// is stated of the carrier's class; no operation on the wider carrier is one on the lane.
    pub(crate) fn formal(&self, index: u32, bits: u32) -> Evidence {
        let Some(formal) = self.formals.get(&index) else {
            return Evidence::NONE;
        };
        match formal.bits == Some(bits) {
            true => formal.kinds,
            false => {
                let lane = formal.lanes.at(bits / 8);
                formal.kinds.without(Evidence::LANE).join(lane)
            }
        }
    }
}

/// What is stated of one formal: of its whole carrier, and of each lane of it.
#[derive(Debug, Clone, Copy, Default)]
struct Formal {
    /// The carrier's width; none for a stack formal, which has no entry value.
    bits: Option<u32>,
    kinds: Evidence,
    lanes: Lanes,
}

/// The `(source, derived)` pairs evidence travels: every move an observation reads, and every
/// reload with the one value stored where it reads.
fn links(source: &r2ssa::SsaArtifact) -> Vec<(ValueId, ValueId, Link)> {
    let graph = source.graph();
    let moves = graph.insts.iter().flat_map(|inst| {
        let first = source.first_moved(inst.id);
        let link = move |value| match first == Some(graph.copied_from(value))
            || graph.steps(inst.id, value)
        {
            true => Link::Moved,
            false => Link::Weak,
        };
        let moved = source.read_moves(inst.id);
        moved.filter_map(move |value| Some((value, inst.output?, link(value))))
    });
    let reloads = crate::signature_infer::reload_aliases(source)
        .map(|(stored, reload)| (stored, reload, Link::Moved));
    moves
        .chain(reloads)
        .filter(|(source, derived, _)| graph.var(*source).size == graph.var(*derived).size)
        .collect()
}

/// The evidence as its sources state it, carried back as it is read.
pub(crate) struct Stated<'a> {
    source: &'a r2ssa::SsaArtifact,
    ptr_bits: u32,
    arena: TypeArena,
    values: IdMap<ValueId, Cell>,
    frames: BTreeMap<u32, Cell>,
    /// The values each value is made of.
    sources: IdMap<ValueId, Vec<(ValueId, Link)>>,
    /// The values whose evidence their sources have yet to read.
    ready: VecDeque<ValueId>,
}

impl<'a> Stated<'a> {
    /// A count is an integer, and so is what a read compare holds it against: C orders and equates
    /// no pointer with an integer other than a null one. O(V + E).
    fn counted(&mut self) {
        let (graph, counts) = (self.source.graph(), self.source.counts());
        let counted = |value: ValueId| counts.contains(graph.copied_from(value));
        for op in (graph.insts.iter()).filter_map(|inst| graph.op(inst.id)) {
            let (r2ssa::SSAOp::IntLess { dst, a, b }
            | r2ssa::SSAOp::IntLessEqual { dst, a, b }
            | r2ssa::SSAOp::IntEqual { dst, a, b }
            | r2ssa::SSAOp::IntNotEqual { dst, a, b }) = op
            else {
                continue;
            };
            let literal = |value: ValueId| graph.var(value).is_const();
            let read = !self.source.unobserved_values().contains(*dst);
            if read && (counted(*a) || counted(*b)) && !literal(*a) && !literal(*b) {
                self.value(*a, Cell::stated(Evidence::INTEGER));
                self.value(*b, Cell::stated(Evidence::INTEGER));
            }
        }
    }

    /// What the operations, the callee slots, the callees' accesses through each of `arguments` and
    /// the function's own state. O((V + E + A) x lattice height) with the drain.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
        )
    )]
    pub(crate) fn of(
        source: &'a r2ssa::SsaArtifact,
        signatures: &BTreeMap<r2ssa::CallSiteId, FunctionType>,
        arguments: &[(ValueId, r2ssa::AccessWidths)],
        ptr_bits: u32,
    ) -> Self {
        let links = links(source);
        let mut stated = Self {
            source,
            ptr_bits,
            arena: TypeArena::default(),
            values: IdMap::new(source.graph().values.len()),
            frames: BTreeMap::new(),
            sources: IdMap::default(),
            ready: VecDeque::new(),
        };
        let pairs = links.iter().map(|(moved, derived, _)| (*moved, *derived));
        for (value, kinds) in &crate::signedness::operation_evidence_of(source, pairs) {
            stated.value(value, Cell::stated(*kinds));
        }
        for (moved, derived, link) in links {
            stated.link(derived, moved, link);
        }
        stated.counted();
        stated.computed();
        stated.slots(signatures);
        for (value, widths) in arguments {
            let pointee = widths
                .only()
                .and_then(crate::evidence::pointee_type_for_width);
            stated.address(*value, pointee.as_ref());
        }
        stated.accesses();
        stated
    }

    fn link(&mut self, derived: ValueId, source: ValueId, link: Link) {
        (self.sources.get_or_insert_with(derived, Vec::new)).push((source, link));
    }

    /// Links each value to the one it is a resizing or a displacement of.
    fn computed(&mut self) {
        let graph = self.source.graph();
        for inst in &graph.insts {
            let Some(output) = inst.output else {
                continue;
            };
            let bytes = |value: ValueId| graph.var(value).size;
            if let Some(source) = graph.resized_from(inst.id) {
                let link = match bytes(output).checked_sub(bytes(source)) {
                    Some(_) => Link::Widened(bytes(source)),
                    None => Link::Low(bytes(output)),
                };
                self.link(output, source, link);
            }
            if let Some(base) = self.source.displaced_from(inst.id) {
                self.link(output, base, Link::Displaced);
            }
        }
    }

    /// Everything stated so far, at every value it reaches.
    pub(crate) fn evidence(&mut self) -> impl Iterator<Item = (ValueId, Evidence)> + '_ {
        self.settle();
        (self.values.iter()).map(|(value, cell)| (value, cell.kinds))
    }

    /// `value` is an address accessed as `pointer`; `None` where C spells no such pointee.
    pub(crate) fn address(&mut self, value: ValueId, pointer: Option<&CTypeLike>) {
        let cell = self.accessed(pointer);
        self.value(value, cell);
    }

    fn settle(&mut self) {
        let arena = &mut self.arena;
        let join = |held: Cell, more: Cell, link| held.join(more.through(link), arena);
        carry_back(&mut self.values, &self.sources, &mut self.ready, join);
    }

    /// One more statement of `value`. A literal is every use's own, so nothing is stated of it.
    fn value(&mut self, value: ValueId, cell: Cell) {
        if self.source.graph().var(value).constant_bits().is_some() {
            return;
        }
        let held = self.values.get_or_insert_with(value, Cell::default);
        *held = held.join(cell, &mut self.arena);
        self.ready.push_back(value);
    }

    /// What an access as `pointer` states of its address; `None` where C spells no such pointee.
    fn accessed(&mut self, pointer: Option<&CTypeLike>) -> Cell {
        let kinds = match pointer {
            Some(_) => Evidence::POINTER.join(Evidence::POINTEE_STATED),
            None => Evidence::POINTER,
        };
        let pointer = pointer.and_then(|ty| intern_structural(&mut self.arena, self.ptr_bits, ty));
        Cell {
            pointer,
            ..Cell::stated(kinds)
        }
    }

    /// Formal `index` states `cell`: its entry value, or the frame it has in place of one.
    fn formal(&mut self, index: usize, cell: Cell) {
        let formal = (u32::try_from(index).ok())
            .and_then(|index| self.source.facts().boundaries.parameters.get(&index));
        match formal.map(|formal| (formal.index, formal.value())) {
            Some((_, Some(value))) => self.value(value, cell),
            Some((index, None)) => {
                let held = self.frames.entry(index).or_default();
                *held = held.join(cell, &mut self.arena);
            }
            None => {}
        }
    }

    /// What each callee slot states of its argument.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
        )
    )]
    fn slots(&mut self, signatures: &BTreeMap<r2ssa::CallSiteId, FunctionType>) {
        for (site, certificate) in &self.source.certificates().callsites {
            let Some(signature) = signatures.get(site) else {
                continue;
            };
            let slots = (certificate.argument_certificates.iter())
                .filter_map(|argument| Some((argument, signature.params.get(argument.index)?)));
            for (argument, ty) in slots {
                let basis = signature.bases.get(argument.index);
                let kinds = Evidence::of_slot(ty, basis.is_some_and(|basis| basis.states_type()));
                let pointer = (kinds.has(Evidence::POINTER))
                    .then(|| self.pointer(ty))
                    .flatten();
                let cell = Cell {
                    pointer,
                    ..Cell::stated(kinds)
                };
                self.value(argument.value, cell);
            }
        }
    }

    /// The pointer `ty` spells, a pointer to code as one to its prototype.
    fn pointer(&mut self, ty: &CTypeLike) -> Option<TypeId> {
        match ty.unaliased() {
            CTypeLike::Function { .. } => {
                let code = self.arena.unknown_alias(ty.unaliased().to_string());
                Some(self.arena.ptr(code))
            }
            _ => intern_structural(&mut self.arena, self.ptr_bits, ty),
        }
    }

    /// Each certified access states its address a pointer, and the formal it is based on; a string
    /// operation's addresses and an indirect transfer's target are pointers too.
    fn accesses(&mut self) {
        let source = self.source;
        for access in source.certificates().memory_accesses.values() {
            if access.space != r2il::SpaceId::Ram {
                continue;
            }
            let pointer = crate::evidence::pointee_type_for_width(access.width);
            let cell = self.accessed(pointer.as_ref());
            self.value(access.address, cell);
            let formal = crate::signature_infer::certified_memory_parameter(source, access);
            if let Some(index) = formal {
                self.formal(index, cell);
            }
        }
        let graph = source.graph();
        for op in (graph.insts.iter()).filter_map(|inst| graph.op(inst.id)) {
            if let Some(transfer) = op.transfer().filter(|transfer| !transfer.direct) {
                self.address(*transfer.target, None);
            }
            let r2ssa::SSAOp::BlockTransfer(transfer) = op else {
                continue;
            };
            if transfer.space == r2il::SpaceId::Ram {
                let element = crate::evidence::pointee_type_for_width(transfer.element_size);
                (transfer.addresses()).for_each(|address| self.address(address, element.as_ref()));
            }
        }
    }

    /// The evidence carried back, each stack formal's joined over the loads of its unwritten home.
    pub(crate) fn seal(mut self) -> ClassEvidence {
        self.settle();
        let certificates = self.source.certificates();
        for access in certificates.memory_accesses.values() {
            let Some(r2ssa::CallerSlotSupply::Formal(index)) = certificates
                .caller_stack_slots
                .get(&access.object)
                .map(|slot| slot.supply)
            else {
                continue;
            };
            let read = access
                .value
                .zip(access.value.and_then(|value| self.values.get(value)));
            if let Some((value, cell)) = read {
                let bytes = self.source.graph().var(value).size;
                let held = self.frames.entry(index).or_default();
                let mut read = cell.read_as(bytes);
                read.lanes = read.lanes.map(Evidence::rebuilt);
                *held = held.join(read, &mut self.arena);
            }
        }
        let arena = &self.arena;
        ClassEvidence {
            values: (self.values.iter())
                .map(|(value, cell)| (value, cell.sealed(arena)))
                .collect(),
            formals: (self.source.facts().boundaries.parameters.iter())
                .filter_map(|(index, formal)| {
                    let entry = formal.value();
                    let cell = match entry {
                        Some(value) => self.values.get(value),
                        None => self.frames.get(index),
                    }?;
                    let formal = Formal {
                        bits: entry
                            .map(|value| self.source.graph().var(value).size.saturating_mul(8)),
                        kinds: cell.sealed(arena),
                        lanes: cell.lanes,
                    };
                    Some((*index, formal))
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
#[cfg_attr(test, mutants::skip)] // Kani proves it; no `cargo test` build compiles it.
mod kani_proofs {
    use super::{Evidence, ParameterClass};

    /// The join is a bounded semilattice, and more evidence never takes a class back: a stated
    /// class stays or becomes a conflict, and a conflict stays one.
    #[kani::proof]
    fn evidence_joins_as_a_bounded_semilattice() {
        let [a, b, c] = [(); 3].map(|()| Evidence(kani::any()));
        assert!(a.join(b) == b.join(a));
        assert!(a.join(b).join(c) == a.join(b.join(c)));
        assert!(a.join(a) == a && a.join(Evidence::NONE) == a);
        let (held, met) = (a.class(), a.join(b).class());
        assert!(held == ParameterClass::Unstated || met == held || met == ParameterClass::Conflict);
    }
}
