//! Types recovered from what the code does, for binaries that carry no types.
//!
//! With debug info the prototype is read; without it every type has to be
//! earned. This module gathers the evidence a prepared function already proves
//! -- the prototype of each callee at each call site, the width of every
//! certified memory access, the identities the SSA form guarantees -- and hands
//! the whole set to the type solver at once. Nothing here decides a type on its
//! own: a value keeps whatever the solved constraint system says, and a value no
//! constraint reaches stays unresolved.
//!
//! The nodes are the values and the memory objects of the prepared artifact
//! rather than SSA variables, because the evidence lives there: a call result is
//! a value, a stack home is an object, and the same solver runs over both.

use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet};

use crate::constraint::SolverNode;
use crate::convert::{CTypeLike, to_c_type_like};
use crate::facts::FunctionType;
use crate::model::{Signedness, Type, TypeArena, TypeId};

use crate::signedness::ScalarSignednessEvidence;
use crate::solver::IncrementalSolver;
use r2ssa::dense::{Condensation, Csr, DenseId, IdMap, Node};

/// A node of the recovered type graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum EvidenceNode {
    /// One SSA value of the prepared graph.
    Value(r2ssa::ValueId),
    /// One memory object: a stack home, a frame object, a heap block.
    Object(r2ssa::ObjectId),
}

impl SolverNode for EvidenceNode {
    fn solver_label(&self) -> String {
        match self {
            Self::Value(value) => format!("value{}", value.0),
            Self::Object(object) => format!("object{}", object.0),
        }
    }
}

/// What the solver concluded, spelled the way the evidence spelled it.
#[derive(Debug, Clone, Default)]
pub struct EvidenceTypes {
    value_types: r2ssa::dense::IdMap<r2ssa::ValueId, CTypeLike>,
    /// Each parameter entry value a declared callee slot types: the pointer, or why none (D262).
    declared: r2ssa::dense::IdMap<r2ssa::ValueId, DeclaredBound>,
    /// Each parameter entry value handed whole to callees whose bodies access through it: the
    /// widths they access at (D610).
    handed: r2ssa::dense::IdMap<r2ssa::ValueId, r2ssa::AccessWidths>,
    /// Each record class a parameter or a field-based loaded pointer roots (doc/adr-memory-places.md).
    records: Vec<RecordClass>,
    /// The record class each loaded base's load roots, by the load's access id.
    loaded_records: Vec<(r2ssa::StructuredAccessId, usize)>,
    /// Each value's equality class in the solve, numbered densely in value order (D779).
    classes: IdMap<r2ssa::ValueId, u32>,
    /// Each argument a callee slot types on a basis that states a C type, in call-site order.
    stated: Vec<(r2ssa::ValueId, CTypeLike, r2source::Basis)>,
    /// Each value whose class states no type its carrier could claim, and why (D862).
    doubts: IdMap<r2ssa::ValueId, ClassDoubt>,
}

/// Why a value's class reads as its unproven carrier: the lattice's top at the carrier's width
/// (doubt) met nothing below it, or its bounds met at bottom (D862).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClassDoubt {
    /// Only callee slots or results that prove no type bound it.
    Handed,
    /// Two of its bounds have no common type.
    Conflict,
}

impl ClassDoubt {
    /// A class's reading where its solved type is no type: `conflict` where its bounds met at
    /// bottom, else doubt where an unproven slot met it, else nothing was learned.
    fn of(conflict: bool, doubted: bool) -> Option<Self> {
        match (conflict, doubted) {
            (true, _) => Some(Self::Conflict),
            (false, true) => Some(Self::Handed),
            (false, false) => None,
        }
    }

    /// The type a `bits`-wide value of the class spells: doubt's spelling where it is that wide,
    /// else its carrier unproven; a conflict types nothing.
    fn spelled(self, held: Option<CTypeLike>, bits: u32) -> Option<CTypeLike> {
        if self != Self::Handed || !CTypeLike::is_integer_width(bits) {
            return None;
        }
        let held = held.filter(|held| crate::parameter_types::doubted_width(held) == Some(bits));
        Some(held.unwrap_or_else(|| crate::unproven_parameter(bits)))
    }

    /// The parameter row's refusal this reading names.
    pub(crate) const fn refusal(self) -> crate::PointerRefusal {
        match self {
            Self::Handed => crate::PointerRefusal::HandedUnproven,
            Self::Conflict => crate::PointerRefusal::ClassConflict,
        }
    }
}

/// What names a record class: its lowest parameter slot, else its lowest access, as its
/// instruction's address and its position in the access order (one instruction may root two).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecordName {
    Parameter(usize),
    At(u64, usize),
}

/// One record class: its accesses `(offset, width, value)` by offset then width, and whether its
/// pointer fields lead back to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordClass {
    pub name: RecordName,
    pub accesses: Vec<(i64, u32, Option<r2ssa::ValueId>)>,
    pub recursive: bool,
}

/// Where `field_based`'s walk stands at one access position.
#[derive(Clone, Copy, PartialEq)]
enum Based {
    Unseen,
    Open,
    Done(bool),
}

impl Based {
    /// Answer `start` and each position it is loaded through, on an explicit stack: a position is
    /// pushed only while unseen, so each is answered once.
    fn settle(
        start: usize,
        places: &[&r2ssa::AccessPlace],
        structured: &r2ssa::StructuredDataflowFacts,
        state: &mut [Based],
    ) {
        let mut stack = vec![start];
        while let Some(&at) = stack.last() {
            let place = places[at];
            let below = match place.base {
                r2ssa::PlaceBase::Loaded(load) => structured.position(load),
                _ => None,
            };
            let next = Based::next(place, below.map(|below| (below, state[below])));
            state[at] = next.map_or(Based::Open, Based::Done);
            match next {
                Ok(_) => _ = stack.pop(),
                Err(below) => stack.push(below),
            }
        }
    }

    /// A place's answer, or the position below it still to answer; a cycle of loads reads `false`.
    fn next(place: &r2ssa::AccessPlace, below: Option<(usize, Based)>) -> Result<bool, usize> {
        let field = matches!(place.place, r2ssa::Place::Field { .. });
        match (place.base, below) {
            (r2ssa::PlaceBase::Parameter(_), _) => Ok(field),
            (r2ssa::PlaceBase::Loaded(_), Some((_, Based::Done(based)))) => Ok(field && based),
            (r2ssa::PlaceBase::Loaded(_), Some((below, Based::Unseen))) => Err(below),
            _ => Ok(false),
        }
    }
}

/// The declared pointers met so far at one entry value; a conflict stays one (D262).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Met {
    Pointer(CTypeLike, r2source::Basis),
    /// Two pointees that differ, neither `void *`: `void *` whatever bound comes after.
    Conflict(r2source::Basis),
}

impl Met {
    /// One more declared pointer: `void *` refines to the other pointee, two others conflict, and
    /// a conflict absorbs every later bound.
    fn and(self, ty: CTypeLike, basis: r2source::Basis) -> Self {
        match self {
            Self::Conflict(held) => Self::Conflict(held.max(basis)),
            Self::Pointer(held, a) => match (is_untyped_pointer(&held), is_untyped_pointer(&ty)) {
                _ if held == ty => Self::Pointer(held, a.max(basis)),
                (true, false) => Self::Pointer(ty, a.max(basis)),
                (false, true) => Self::Pointer(held, a.max(basis)),
                _ => Self::Conflict(a.max(basis)),
            },
        }
    }

    fn bound(self) -> DeclaredBound {
        match self {
            Self::Pointer(ty, basis) => DeclaredBound::Pointer(ty, basis),
            Self::Conflict(basis) => {
                DeclaredBound::Pointer(CTypeLike::Pointer(Box::new(CTypeLike::Void)), basis)
            }
        }
    }
}

/// A value's identity with a parameter entry value: unknown yet, that one on every path, or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Identity {
    Top,
    Entry(r2ssa::ValueId),
    Bottom,
}

impl Identity {
    fn meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::Top, other) | (other, Self::Top) => other,
            (Self::Entry(a), Self::Entry(b)) if a == b => self,
            _ => Self::Bottom,
        }
    }
}

/// The integer argument registers the site numbers, and its callee's access widths where read.
fn site_of<'a>(
    source: &'a r2ssa::SsaArtifact,
    certificate: &r2ssa::CallsiteCertificate,
) -> (
    &'a [r2ssa::CanonicalStorageId],
    Option<&'a r2ssa::ArgumentWidths>,
) {
    let (graph, context) = (source.graph(), source.machine_context());
    let Some(target) = certificate.direct_target else {
        return (&[], None);
    };
    let instruction = graph.instruction_for_inst(certificate.at);
    let registers = context.site_integer_arguments(instruction, Some(target));
    (registers, context.callee_dereferenced(target))
}

/// The widths each parameter entry value is accessed at by the callees it is handed whole, at the
/// position the site's convention numbers it (D610). O(arguments).
fn handed_dereferenced(
    source: &r2ssa::SsaArtifact,
    identities: &r2ssa::dense::IdVec<r2ssa::ValueId, Option<r2ssa::ValueId>>,
) -> IdMap<r2ssa::ValueId, r2ssa::AccessWidths> {
    let mut handed = IdMap::<r2ssa::ValueId, r2ssa::AccessWidths>::new(source.graph().values.len());
    let boundaries = &source.facts().boundaries.calls;
    for certificate in source.certificates().callsites.values() {
        // A call whose arguments are unproven still hands on what its boundary found in its
        // registers (D669); `unstated` below opens those widths, so an access stays unproven.
        let unproven = (certificate.argument_certificates.is_empty())
            .then(|| boundaries.get(&certificate.call_site))
            .flatten()
            .filter(|boundary| !boundary.arguments_complete);
        let certified = (certificate.argument_certificates.iter()).map(|argument| {
            let storage = match argument.location {
                r2ssa::CallArgumentLocation::Register { storage } => Some(storage),
                _ => None,
            };
            (argument.value, storage)
        });
        let found = (unproven.into_iter())
            .flat_map(|boundary| boundary.arguments.iter())
            .filter_map(|argument| match (argument.slot, argument.value) {
                (
                    r2ssa::CallBoundarySlot::Register { storage, .. },
                    r2ssa::SourceCallArgumentValue::Value(value),
                ) => Some((value, Some(storage))),
                _ => None,
            });
        // Most arguments are no entry value: the site's numbering is read only for one that is.
        let mut site = None;
        for (value, storage) in certified.chain(found) {
            let Some(entry) = identities.get(value).copied().flatten() else {
                continue;
            };
            let (registers, stated) = *site.get_or_insert_with(|| site_of(source, certificate));
            // A callee no read body states, or a place its summary does not number, may access
            // through it at any width.
            let position = storage.and_then(|storage| registers.iter().position(|s| *s == storage));
            let widths = match (stated, position) {
                (Some(stated), Some(position)) => match stated.at(position) {
                    Some(widths) => widths,
                    None => continue,
                },
                _ => r2ssa::AccessWidths::OPEN_ONLY,
            };
            r2il::refusal_evidence!("handed", "{entry:?} at {position:?}: {widths:?}");
            let joined = handed.get(entry).map_or(widths, |held| held.join(widths));
            handed.insert(entry, joined);
        }
    }
    if handed.is_empty() {
        return handed;
    }
    // A call whose arguments are not all stated, or one no certificate states, may be handed any
    // parameter: each may then be accessed at a width nothing states.
    let certificates = &source.certificates().callsites;
    let unstated = (source.facts().call_sites.by_id.keys()).any(|site| {
        !certificates.contains_key(site)
            || !(boundaries.get(site)).is_some_and(|boundary| boundary.arguments_complete)
    });
    let parameters = source.facts().boundaries.parameters.values();
    let entries = parameters
        .filter_map(|parameter| parameter.value())
        .collect::<Vec<_>>();
    // The body's own accesses at no argument region, read only where a pointee would be claimed.
    let claims = !unstated
        && (entries.iter()).any(|entry| handed.get(*entry).is_some_and(|w| w.only().is_some()));
    let own = claims.then(|| r2ssa::own_unstated_access_formals(source));
    let own_open = |entry: r2ssa::ValueId| match own {
        Some(Some(bits)) => {
            (source.formal_parameter_of(entry)).is_none_or(|f| r2ssa::names_formal(bits, f))
        }
        Some(None) => true,
        None => false,
    };
    // Only a stated access proves an address; an open use alone states nothing.
    for entry in entries {
        match handed.get(entry).copied() {
            Some(widths) if !widths.accessed() => _ = handed.remove(entry),
            Some(widths) if unstated || own_open(entry) => {
                handed.insert(entry, widths.join(r2ssa::AccessWidths::OPEN_ONLY));
            }
            _ => {}
        }
    }
    handed
}

/// The entry value each value is on every path, once per function: a worklist where each value
/// only descends `Top`, `Entry`, `Bottom` and requeues its readers. O(insts + inputs).
fn entry_identities(
    graph: &r2ssa::SsaGraph,
    entries: &r2ssa::dense::IdSet<r2ssa::ValueId>,
) -> r2ssa::dense::IdVec<r2ssa::ValueId, Option<r2ssa::ValueId>> {
    use r2ssa::dense::IdVec;
    let transparent = |inst: &r2ssa::GraphInst| {
        matches!(
            inst.payload,
            r2ssa::InstPayload::Phi { .. } | r2ssa::InstPayload::Op(r2ssa::SSAOp::Copy { .. })
        )
    };
    let mut state = IdVec::from_fn(graph.values.len(), |value: r2ssa::ValueId| {
        let defined = graph.def_inst(value).and_then(|inst| graph.inst(inst));
        match defined {
            _ if entries.contains(value) => Identity::Entry(value),
            Some(inst) if transparent(inst) => Identity::Top,
            _ => Identity::Bottom,
        }
    });
    let mut pending = (graph.insts.iter())
        .filter(|inst| transparent(inst))
        .map(|inst| inst.id)
        .collect::<Vec<_>>();
    while let Some(at) = pending.pop() {
        let Some(inst) = graph.inst(at) else {
            continue;
        };
        let Some(output) = inst.output.filter(|output| !entries.contains(*output)) else {
            continue;
        };
        let inputs = graph.inputs(at);
        let read = match &inst.payload {
            r2ssa::InstPayload::Phi { .. } => inputs
                .iter()
                .fold(Identity::Top, |met, value| met.meet(state[*value])),
            _ => inputs
                .first()
                .map_or(Identity::Bottom, |value| state[*value]),
        };
        let met = state[output].meet(read);
        if met != state[output] {
            state[output] = met;
            let readers = graph.use_sites(output).iter().map(|site| site.inst);
            pending.extend(readers.filter(|reader| graph.inst(*reader).is_some_and(transparent)));
        }
    }
    IdVec::from_fn(graph.values.len(), |value| match state[value] {
        Identity::Entry(entry) => Some(entry),
        Identity::Top | Identity::Bottom => None,
    })
}

/// Whether a declared pointer says nothing of its pointee: `void *` or `const void *`.
pub(crate) fn is_untyped_pointer(ty: &CTypeLike) -> bool {
    let CTypeLike::Pointer(pointee) = ty.unaliased() else {
        return false;
    };
    match pointee.unaliased() {
        CTypeLike::Const(inner) => *inner.unaliased() == CTypeLike::Void,
        pointee => *pointee == CTypeLike::Void,
    }
}

/// What the declared callee slots a value's class is handed to state of it (D262, D71 A2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclaredBound {
    /// Every type-bearing slot is a pointer: this one, `void *` where two pointees differ, on the
    /// weakest of their bases.
    Pointer(CTypeLike, r2source::Basis),
    /// A type-bearing slot types it as no pointer.
    Integer,
}

impl EvidenceTypes {
    pub fn is_empty(&self) -> bool {
        self.value_types.is_empty()
    }

    pub fn value_type(&self, value: r2ssa::ValueId) -> Option<&CTypeLike> {
        self.value_types.get(value)
    }

    /// Why `value`'s class reads as its unproven carrier, where it does (D862). O(1).
    pub(crate) fn class_doubt(&self, value: r2ssa::ValueId) -> Option<ClassDoubt> {
        self.doubts.get(value).copied()
    }

    /// The equality class the solve put `value` in: one variable to the solver (copies, merges,
    /// a scalar cell's loads and stores).
    pub(crate) fn class_of(&self, value: r2ssa::ValueId) -> Option<u32> {
        self.classes.get(value).copied()
    }

    /// Each argument and call result a callee's DWARF or cited row types, with its basis.
    pub(crate) fn stated(&self) -> &[(r2ssa::ValueId, CTypeLike, r2source::Basis)] {
        &self.stated
    }

    /// What declared callee slots state of parameter entry value `value`, where one is handed it.
    pub fn declared_bound(&self, value: r2ssa::ValueId) -> Option<&DeclaredBound> {
        self.declared.get(value)
    }

    /// Each record class, in the order `loaded_record` indexes.
    pub fn records(&self) -> &[RecordClass] {
        &self.records
    }

    /// The record class each field-based loaded pointer roots, by its load's access id, sorted.
    pub fn loaded_records(&self) -> &[(r2ssa::StructuredAccessId, usize)] {
        &self.loaded_records
    }

    /// The widths callees access at through parameter entry value `value`, where one handed it
    /// whole loads or stores through it (D610).
    pub fn handed_dereferenced(&self, value: r2ssa::ValueId) -> Option<r2ssa::AccessWidths> {
        self.handed.get(value).copied()
    }
}

/// Solve the recovered types of one prepared function.
///
/// `callsite_signatures` supplies the prototype of the callee reached from each
/// call site; call sites without one contribute no type evidence rather than a
/// default prototype, because a guessed arity would type arguments that no
/// callee declares.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub(crate) fn solve_evidence_types(
    source: &r2ssa::SsaArtifact,
    callsite_signatures: &BTreeMap<r2ssa::CallSiteId, FunctionType>,
    signedness: &IdMap<r2ssa::ValueId, BTreeSet<ScalarSignednessEvidence>>,
    ptr_bits: u32,
) -> EvidenceTypes {
    let mut builder = EvidenceBuilder::new(source, ptr_bits);
    builder.gather_ssa_identities();
    builder.gather_scalar_signedness(signedness);
    builder.gather_callee_prototypes(callsite_signatures);
    builder.gather_memory_widths();
    builder.gather_allocation_element_widths(callsite_signatures);

    builder.gather_indexed_pointer_bases();
    builder.gather_fields();
    builder.read_back()
}

/// Interning that keeps the lattice structural and the spelling intact.
///
/// `size_t` and `unsigned long` are one type to the lattice and two names to a
/// reader, and `void *` is the pointer that any object pointer refines, which is
/// the arena's `Top` rather than a distinct pointee. Interning resolves both;
/// the spelling is remembered per assertion so the reader still sees the name
/// the evidence used.
struct SpelledType {
    ty: TypeId,
    spelling: CTypeLike,
}

struct EvidenceBuilder<'a> {
    source: &'a r2ssa::SsaArtifact,
    ptr_bits: u32,
    /// The classes and their types as the evidence arrives; its arena interns every type.
    solver: IncrementalSolver<EvidenceNode>,
    /// Spellings asserted on a node, kept to name the solved type.
    spellings: Vec<(EvidenceNode, TypeId, CTypeLike)>,
    /// Bounds already asserted, so the pointer-base worklist can tell what is new.
    asserted: FxHashSet<(EvidenceNode, TypeId)>,
    /// Each callee slot bound with the basis its callee states it on.
    callee_slots: Vec<(EvidenceNode, CTypeLike, r2source::Basis)>,
    /// Each call result its callee's DWARF or cited row types; one is no bound a parameter's row
    /// reads, as a slot is (`declared_bounds`).
    stated_results: Vec<(r2ssa::ValueId, CTypeLike, r2source::Basis)>,
    /// Each node an unproven callee slot or result was handed, with its spelling: doubt, which
    /// bounds nothing (D862).
    doubted: Vec<(EvidenceNode, CTypeLike)>,
    /// Whether each access, by position, is a field of a parameter or a field-based pointer.
    based: Vec<bool>,
}

impl<'a> EvidenceBuilder<'a> {
    fn new(source: &'a r2ssa::SsaArtifact, ptr_bits: u32) -> Self {
        Self {
            source,
            ptr_bits,
            solver: IncrementalSolver::new(TypeArena::default()),
            spellings: Vec::new(),
            asserted: FxHashSet::default(),
            callee_slots: Vec::new(),
            stated_results: Vec::new(),
            doubted: Vec::new(),
            based: Vec::new(),
        }
    }

    fn value_size(&self, value: r2ssa::ValueId) -> Option<u32> {
        self.source.value_var(value).map(|var| var.size)
    }

    fn value_is_constant(&self, value: r2ssa::ValueId) -> bool {
        self.source.graph().value(value).is_some_and(|graph_value| {
            let Some(bits) = graph_value.var.constant_bits() else {
                return false;
            };
            graph_value.canonical_storage.is_some_and(|storage| {
                storage.space == r2ssa::CanonicalStorageSpace::Constant
                    && storage.offset == bits
                    && storage.size == graph_value.var.size
            })
        })
    }

    fn equate(&mut self, a: r2ssa::ValueId, b: r2ssa::ValueId) {
        // A constant is compatible with every type, and one constant value is
        // shared by every use of that literal. Merging through it would fuse
        // unrelated variables into one class.
        if self.value_is_constant(a) || self.value_is_constant(b) {
            return;
        }
        if self.value_size(a) != self.value_size(b) {
            return;
        }
        self.solver
            .equal(&EvidenceNode::Value(a), &EvidenceNode::Value(b));
    }

    fn equate_nodes(&mut self, a: EvidenceNode, b: EvidenceNode) {
        self.solver.equal(&a, &b);
    }

    /// The bound `signature`'s slot states for `argument`, recorded with its basis. The unstated
    /// word bounds nothing; doubt, the top of its width, bounds nothing but marks (D265, D862).
    fn slot_bound(
        &mut self,
        signature: &FunctionType,
        argument: &r2ssa::CallArgumentCertificate,
    ) -> Option<(EvidenceNode, CTypeLike)> {
        let declared = signature.params.get(argument.index)?;
        if self.value_is_constant(argument.value) || crate::is_unstated_word(declared) {
            return None;
        }
        let node = EvidenceNode::Value(argument.value);
        if crate::parameter_types::doubted_width(declared).is_some() {
            self.doubt(node, declared);
            return None;
        }
        let basis = signature.bases.get(argument.index);
        (self.callee_slots).extend(basis.map(|basis| (node, declared.clone(), *basis)));
        Some((node, declared.clone()))
    }

    /// `node` met a slot or result that proves no type: seen, so its class exists, and bound by
    /// nothing.
    fn doubt(&mut self, node: EvidenceNode, spelling: &CTypeLike) {
        self.solver.class_seeing(&node);
        self.doubted.push((node, spelling.clone()));
    }

    /// Record an upper bound, and report whether it was not already recorded.
    fn bound(&mut self, node: EvidenceNode, spelled: SpelledType) -> bool {
        if !self.asserted.insert((node, spelled.ty)) {
            return false;
        }
        self.spellings.push((node, spelled.ty, spelled.spelling));
        // An upper bound, not an assignment: two prototypes that both describe
        // one value must intersect, so the more specific one survives whatever
        // order the evidence reaches them in.
        self.solver.bound(&node, spelled.ty);
        true
    }

    /// Values the SSA form proves are the same value.
    ///
    /// A merge no observation reads (`SsaArtifact::unobserved_merges`) is
    /// left out: it carries no value the program uses, so it is no evidence
    /// that its sources share a type. A register reused for an index on one
    /// path and a pointer on the other merges both at the join, and equating
    /// through that merge typed the index a pointer.
    fn gather_ssa_identities(&mut self) {
        let graph = self.source.graph();
        let unobserved = self.source.unobserved_merges();
        let mut pairs = Vec::new();
        for inst in &graph.insts {
            let Some(output) = inst.output else {
                continue;
            };
            match &inst.payload {
                r2ssa::InstPayload::Phi { .. } if unobserved.contains(output) => {}
                r2ssa::InstPayload::Phi { .. } => {
                    for input in graph.inputs(inst.id) {
                        pairs.push((output, *input));
                    }
                }
                r2ssa::InstPayload::Op(r2ssa::SSAOp::Copy { .. } | r2ssa::SSAOp::New { .. }) => {
                    if let Some(input) = graph.inputs(inst.id).first() {
                        pairs.push((output, *input));
                    }
                }
                r2ssa::InstPayload::Op(_) => {}
            }
        }
        for (a, b) in pairs {
            self.equate(a, b);
        }
    }

    /// Signed and unsigned machine operations type the values they consume.
    ///
    /// The signedness pass already follows transparent same-width operations.
    /// SSA phi/cell identities are constraints in this builder, so a seed on
    /// either side reaches the same solver class without a second alias model.
    /// Conflicting signed and unsigned uses are both asserted: their meet is
    /// `Bottom`, and readback refuses only that value.
    fn gather_scalar_signedness(
        &mut self,
        inferred: &IdMap<r2ssa::ValueId, BTreeSet<ScalarSignednessEvidence>>,
    ) {
        for (value, evidence) in inferred {
            let Some(var) = self.source.graph().value(value).map(|value| &value.var) else {
                continue;
            };
            let Some(bits) = var.size.checked_mul(8) else {
                continue;
            };
            if !CTypeLike::is_integer_width(bits) {
                continue;
            }
            for evidence in evidence {
                let signedness = match evidence {
                    ScalarSignednessEvidence::Signed => Signedness::Signed,
                    ScalarSignednessEvidence::Unsigned => Signedness::Unsigned,
                };
                let ty = CTypeLike::Int { bits, signedness };
                let Some(spelled) = self.intern_spelled(&ty) else {
                    continue;
                };
                self.bound(EvidenceNode::Value(value), spelled);
            }
        }
    }

    /// What each callee declares about the values it is handed and returns.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
        )
    )]
    fn gather_callee_prototypes(
        &mut self,
        callsite_signatures: &BTreeMap<r2ssa::CallSiteId, FunctionType>,
    ) {
        let certificates = self.source.certificates();
        let mut bounds = Vec::new();

        for (call_site, certificate) in &certificates.callsites {
            let Some(signature) = callsite_signatures.get(call_site) else {
                continue;
            };
            for argument in &certificate.argument_certificates {
                bounds.extend(self.slot_bound(signature, argument));
            }
        }

        for (value, certificate) in &certificates.call_results {
            let Some(signature) = callsite_signatures.get(&certificate.call_site) else {
                continue;
            };
            // A derived result is some function of the returned value, not the
            // returned value, so the callee's return type does not describe it.
            if !certificate.relation.is_identity()
                || crate::is_unstated_word(&signature.return_type)
            {
                continue;
            }
            if crate::parameter_types::doubted_width(&signature.return_type).is_some() {
                self.doubt(EvidenceNode::Value(value), &signature.return_type);
                continue;
            }
            if signature.result_basis.states_type() {
                (self.stated_results).push((
                    value,
                    signature.return_type.clone(),
                    signature.result_basis,
                ));
            }
            bounds.push((EvidenceNode::Value(value), signature.return_type.clone()));
        }

        for (node, declared) in bounds {
            let Some(spelled) = self.intern_spelled(&declared) else {
                continue;
            };
            self.bound(node, spelled);
        }
    }

    /// Every certified access says its address is a pointer and how wide the
    /// thing it points at is, and ties a whole-cell home to the value it holds.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
        )
    )]
    fn gather_memory_widths(&mut self) {
        let certificates = self.source.certificates();
        let mut address_bounds = Vec::new();
        let mut cell_pairs = Vec::new();

        let scalar_cells = self.scalar_memory_cells();

        for access in certificates.memory_accesses.values() {
            if access.space != r2il::SpaceId::Ram {
                continue;
            }
            if !self.value_is_constant(access.address)
                && let Some(elem) = pointee_type_for_width(access.width)
            {
                let elem = self.pointee_with_loaded_signedness(access, elem);
                address_bounds.push((EvidenceNode::Value(access.address), elem.clone()));
                if let Some(parameter) = self.provenance_parameter_value(access) {
                    address_bounds.push((EvidenceNode::Value(parameter), elem));
                }
            }
            let Some(value) = access.value else {
                continue;
            };
            if !scalar_cells.contains(&access.object) || self.value_is_constant(value) {
                continue;
            }
            cell_pairs.push((
                EvidenceNode::Value(value),
                EvidenceNode::Object(access.object),
            ));
        }

        for (node, elem) in address_bounds {
            let Some(spelled) = self.intern_spelled(&elem) else {
                continue;
            };
            self.bound(node, spelled);
        }
        for (value, object) in cell_pairs {
            self.equate_nodes(value, object);
        }
    }

    /// The exact formal parameter at the base of one certified RAM address.
    ///
    /// Affine provenance is the owner of base identity across arithmetic and
    /// proven stack spills. Matching its retained storage back to the source
    /// boundary keeps this keyed by `ValueId`; a positional index alone is not
    /// enough to assert a type on a graph value.
    fn provenance_parameter_value(
        &self,
        access: &r2ssa::MemoryAccessCertificate,
    ) -> Option<r2ssa::ValueId> {
        if access.space != r2il::SpaceId::Ram {
            return None;
        }
        let address = self
            .source
            .addresses()
            .parameter_expression(access.address)?;
        let slot = u32::try_from(address.parameter).ok()?;
        let parameter = self.source.facts().boundaries.parameters.get(&slot)?;
        let (_, graph_storage) = parameter.register()?;
        (parameter.index == slot
            && parameter.index as usize == address.parameter
            && address.parameter_storage == Some(graph_storage))
        .then_some(parameter.value()?)
    }

    /// The element width of a block the function allocated.
    ///
    /// An allocator declares `void *` because it cannot know; the accesses the
    /// caller makes to the block do know, and a block reached only at one width
    /// is a pointer to that width.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
        )
    )]
    fn gather_allocation_element_widths(
        &mut self,
        callsite_signatures: &BTreeMap<r2ssa::CallSiteId, FunctionType>,
    ) {
        let certificates = self.source.certificates();
        let mut widths: BTreeMap<r2ssa::CallSiteId, BTreeSet<u32>> = BTreeMap::new();
        for access in certificates.memory_accesses.values() {
            let Some(object) = self.source.objects().object(access.object) else {
                continue;
            };
            if let r2ssa::ObjectKind::HeapAlloc { call_site, .. } = object.kind {
                widths.entry(call_site).or_default().insert(access.width);
            }
        }

        let mut bounds = Vec::new();
        for (value, certificate) in &certificates.call_results {
            if !certificate.relation.is_identity() {
                continue;
            }
            // Only refine what the callee itself declared as a pointer: a call
            // whose prototype is unknown has not been shown to return one.
            let declares_pointer = callsite_signatures
                .get(&certificate.call_site)
                .is_some_and(|signature| matches!(signature.return_type, CTypeLike::Pointer(_)));
            if !declares_pointer {
                continue;
            }
            let Some(widths) = widths.get(&certificate.call_site) else {
                continue;
            };
            let [width] = widths.iter().copied().collect::<Vec<_>>()[..] else {
                continue;
            };
            let Some(elem) = pointee_type_for_width(width) else {
                continue;
            };
            bounds.push((EvidenceNode::Value(value), elem));
        }

        for (node, elem) in bounds {
            let Some(spelled) = self.intern_spelled(&elem) else {
                continue;
            };
            self.bound(node, spelled);
        }
    }

    /// The element each `base + index` access's base points at, once one operand is a pointer: a
    /// worklist over the accesses (doc/types.md, "Indexed bases").
    fn gather_indexed_pointer_bases(&mut self) {
        let source = self.source;
        let mut sums = Vec::new();
        for access in source.certificates().memory_accesses.values() {
            if access.space != r2il::SpaceId::Ram {
                continue;
            }
            let Some(elem) = pointee_type_for_width(access.width) else {
                continue;
            };
            let Some((left, right)) = self.address_sum_operands(access.address) else {
                continue;
            };
            sums.push((left, right, elem));
        }
        let mut readers = FxHashMap::<usize, Vec<usize>>::default();
        for (at, (left, right, _)) in sums.iter().enumerate() {
            for operand in [left, right] {
                let class = self.solver.class_seeing(&EvidenceNode::Value(*operand));
                readers.entry(class).or_default().push(at);
            }
        }
        let mut queued = vec![true; sums.len()];
        let mut queue = (0..sums.len()).collect::<std::collections::VecDeque<_>>();
        while let Some(at) = queue.pop_front() {
            queued[at] = false;
            let (left, right, ref elem) = sums[at];
            // Exactly one side has been shown to be a pointer; the other is the
            // index. Two pointers, or none, decides nothing.
            let base = match (self.solved_is_pointer(left), self.solved_is_pointer(right)) {
                (true, false) => left,
                (false, true) => right,
                _ => continue,
            };
            let index = if base == left { right } else { left };
            if self.value_is_constant(index) {
                continue;
            }
            let Some(spelled) = self.intern_spelled(elem) else {
                continue;
            };
            let node = EvidenceNode::Value(base);
            // Readers ask only whether a class is a pointer: a bound that leaves it one changes
            // nothing they decide, so each class wakes its readers at most once.
            if !self.bound(node, spelled) || self.solved_is_pointer(base) {
                continue;
            }
            let class = self.solver.class_seeing(&node);
            for &reader in readers.get(&class).into_iter().flatten() {
                if !std::mem::replace(&mut queued[reader], true) {
                    queue.push_back(reader);
                }
            }
        }
    }

    /// The two operands of an address that is one value plus another.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "a walk guard of one query: the few ids one walk visits, where a bitset would cost O(values) per query"
        )
    )]
    fn address_sum_operands(
        &self,
        address: r2ssa::ValueId,
    ) -> Option<(r2ssa::ValueId, r2ssa::ValueId)> {
        let graph = self.source.graph();
        let mut current = address;
        let mut seen = FxHashSet::default();
        while seen.insert(current) {
            let inst = graph.inst(graph.def_inst(current)?)?;
            match &inst.payload {
                r2ssa::InstPayload::Op(r2ssa::SSAOp::Copy { .. } | r2ssa::SSAOp::New { .. }) => {
                    current = *graph.inputs(inst.id).first()?;
                }
                r2ssa::InstPayload::Op(
                    r2ssa::SSAOp::IntAdd { .. } | r2ssa::SSAOp::PtrAdd { .. },
                ) => {
                    let [left, right] = graph.inputs(inst.id)[..] else {
                        return None;
                    };
                    return Some((left, right));
                }
                _ => return None,
            }
        }
        None
    }

    fn solved_is_pointer(&mut self, value: r2ssa::ValueId) -> bool {
        let ty = self.solver.type_of(&EvidenceNode::Value(value));
        ty.is_some_and(|ty| matches!(self.solver.arena().get(ty), Type::Ptr(_)))
    }

    /// Memory objects that hold exactly one value of one width.
    ///
    /// A home that is only ever read and written whole is the storage of one
    /// variable, so its type and the type of every value that passes through it
    /// are the same type. An object touched at more than one width, or narrower
    /// than itself, is an aggregate and is left alone.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
        )
    )]
    fn scalar_memory_cells(&self) -> FxHashSet<r2ssa::ObjectId> {
        let certificates = self.source.certificates();
        let mut widths: BTreeMap<r2ssa::ObjectId, BTreeSet<u32>> = BTreeMap::new();
        for access in certificates.memory_accesses.values() {
            if access.space != r2il::SpaceId::Ram {
                continue;
            }
            widths
                .entry(access.object)
                .or_default()
                .insert(access.width);
        }

        let mut cells = FxHashSet::default();
        for (object, widths) in widths {
            let [width] = widths.iter().copied().collect::<Vec<_>>()[..] else {
                continue;
            };
            let Some(fact) = self.source.objects().object(object) else {
                continue;
            };
            let identified = match fact.kind {
                r2ssa::ObjectKind::StackSlot {
                    space: r2il::SpaceId::Ram,
                    ..
                }
                | r2ssa::ObjectKind::FrameObject {
                    space: r2il::SpaceId::Ram,
                    ..
                } => true,
                // An unidentified region is a bucket, and two addresses that
                // landed in the same bucket are not the same storage. One
                // address expression over one set of SSA values is, so a bucket
                // reached only that way is still one cell.
                r2ssa::ObjectKind::EscapedUnknown {
                    space: r2il::SpaceId::Ram,
                } => self.object_has_single_address_identity(object),
                _ => false,
            };
            if !identified {
                continue;
            }
            if certificates
                .stack_slots
                .get(&object)
                .and_then(|slot| slot.size)
                .is_some_and(|size| size != width)
            {
                continue;
            }
            cells.insert(object);
        }
        cells
    }

    /// Whether every certified access to an object goes through one address.
    fn object_has_single_address_identity(&self, object: r2ssa::ObjectId) -> bool {
        let mut identity: Option<AddressIdentity> = None;
        for access in self.source.certificates().memory_accesses.values() {
            if access.object != object {
                continue;
            }
            let Some(current) = self.address_identity(access.address) else {
                return false;
            };
            match &identity {
                None => identity = Some(current),
                Some(existing) if *existing == current => {}
                Some(_) => return false,
            }
        }
        identity.is_some()
    }

    /// The address expression a value computes, as its operator and operands.
    fn address_identity(&self, address: r2ssa::ValueId) -> Option<AddressIdentity> {
        let graph = self.source.graph();
        let Some(inst) = graph.def_inst(address).and_then(|inst| graph.inst(inst)) else {
            return Some(AddressIdentity::Value(address));
        };
        match &inst.payload {
            r2ssa::InstPayload::Op(op) => Some(AddressIdentity::Computed {
                op: std::mem::discriminant(op),
                inputs: graph.inputs(inst.id).to_vec(),
            }),
            r2ssa::InstPayload::Phi { .. } => None,
        }
    }

    fn intern_spelled(&mut self, ty: &CTypeLike) -> Option<SpelledType> {
        let id = self.intern_structural(ty)?;
        Some(SpelledType {
            ty: id,
            spelling: ty.clone(),
        })
    }

    fn intern_structural(&mut self, ty: &CTypeLike) -> Option<TypeId> {
        match ty {
            CTypeLike::Const(inner) => self.intern_structural(inner),
            // `void` as a value type says nothing; as a pointee it is the top of
            // the pointee lattice, which is what `Top` already means.
            CTypeLike::Void
            | CTypeLike::Unknown
            | CTypeLike::BitVector(_)
            | CTypeLike::Function { .. }
            | CTypeLike::UnprototypedFunction(_) => None,
            CTypeLike::Bool => Some(self.solver.arena().bool_ty()),
            CTypeLike::Int { bits, signedness } => {
                Some(self.solver.arena_mut().int(*bits, *signedness))
            }
            CTypeLike::Float(bits) => Some(self.solver.arena_mut().float(*bits)),
            CTypeLike::Pointer(inner) => {
                let inner = match self.intern_structural(inner) {
                    Some(inner) => inner,
                    None => self.solver.arena().top(),
                };
                Some(self.solver.arena_mut().ptr(inner))
            }
            CTypeLike::Array(inner, len) => {
                let inner = self.intern_structural(inner)?;
                Some(self.solver.arena_mut().array(inner, *len, None))
            }
            CTypeLike::Struct(name) => Some(
                self.solver
                    .arena_mut()
                    .unknown_alias(format!("struct {name}")),
            ),
            CTypeLike::Union(name) => Some(
                self.solver
                    .arena_mut()
                    .unknown_alias(format!("union {name}")),
            ),
            CTypeLike::Enum(name) => Some(
                self.solver
                    .arena_mut()
                    .unknown_alias(format!("enum {name}")),
            ),
            CTypeLike::Typedef { name, ty, .. } => match ty.unaliased() {
                CTypeLike::Unknown => match crate::convert::standard_type(name, self.ptr_bits) {
                    Some(standard) => self.intern_structural(&standard),
                    None => Some(self.solver.arena_mut().unknown_alias(name.clone())),
                },
                target => {
                    let target = target.clone();
                    self.intern_structural(&target)
                }
            },
        }
    }

    /// The node an access's base is, where it is a parameter or a pointer loaded from a field
    /// of one (`based`); a pointer loaded from anywhere else joins nothing (invariant 3).
    fn base_node(&self, base: r2ssa::PlaceBase, based: &[bool]) -> Option<EvidenceNode> {
        let source = self.source;
        match base {
            r2ssa::PlaceBase::Parameter(slot) => (source.facts().boundaries.parameters.get(&slot))
                .and_then(|parameter| parameter.value())
                .map(EvidenceNode::Value),
            r2ssa::PlaceBase::Loaded(load) => {
                let structured = &source.facts().structured;
                (structured.position(load))
                    .filter(|at| based.get(*at) == Some(&true))
                    .and_then(|_| structured.memory_accesses.get(&load)?.value)
                    .map(EvidenceNode::Value)
            }
            _ => None,
        }
    }

    /// Whether each access, by position, is a field of a parameter's record or of a pointer loaded
    /// from one; each is resolved once on an explicit stack, a cycle of loads `false`. `O(A)`.
    fn field_based(&self) -> Vec<bool> {
        let source = self.source;
        let structured = &source.facts().structured;
        let places = source.certificates().places.iter().collect::<Vec<_>>();
        let mut state = vec![Based::Unseen; places.len()];
        for start in 0..places.len() {
            Based::settle(start, &places, structured, &mut state);
        }
        (state.into_iter())
            .map(|state| state == Based::Done(true))
            .collect()
    }

    /// One `Field` per access a parameter, or a pointer loaded from one of its fields, places at a
    /// constant offset, and one pointer field per load used as a base: `O(A)`.
    fn gather_fields(&mut self) {
        let source = self.source;
        let structured = &source.facts().structured;
        let based = self.field_based();
        let places = source.certificates().places.iter().collect::<Vec<_>>();
        let mut bases = vec![false; places.len()];
        for place in &places {
            if let r2ssa::PlaceBase::Loaded(load) = place.base
                && let Some(at) = structured.position(load)
                && let Some(slot) = bases.get_mut(at)
            {
                *slot = true;
            }
        }
        for (at, place) in places.iter().enumerate() {
            let r2ssa::Place::Field { offset, width } = place.place else {
                continue;
            };
            if !based[at] {
                continue;
            }
            let Some(base) = self.base_node(place.base, &based) else {
                continue;
            };
            let value = (structured.memory_accesses.get(&place.access))
                .and_then(|access| access.value)
                .map(EvidenceNode::Value);
            self.solver.field(&base, offset, width, value.as_ref());
            if bases[at]
                && let Some(value) = value
            {
                self.solver.pointer_field(&base, offset, &value);
            }
        }
        self.based = based;
    }

    /// Each record class a parameter or a field-based loaded pointer roots, its accesses, and
    /// whether its pointer fields lead back to it (`Recursive`, refused until D645).
    fn read_records(&mut self, types: &mut EvidenceTypes) {
        let source = self.source;
        let structured = &source.facts().structured;
        let places = source.certificates().places.iter().collect::<Vec<_>>();
        let mut roots = Vec::<(usize, EvidenceNode, RecordName)>::new();
        for (slot, parameter) in &source.facts().boundaries.parameters {
            let (Some(value), Ok(slot)) = (parameter.value(), usize::try_from(*slot)) else {
                continue;
            };
            let node = EvidenceNode::Value(value);
            let class = self.solver.class_seeing(&node);
            roots.push((class, node, RecordName::Parameter(slot)));
        }
        let mut loads = Vec::new();
        for (at, place) in places.iter().enumerate() {
            let r2ssa::PlaceBase::Loaded(load) = place.base else {
                continue;
            };
            if self.based.get(at) != Some(&true) {
                continue;
            }
            let Some(value) = structured
                .memory_accesses
                .get(&load)
                .and_then(|access| access.value)
            else {
                continue;
            };
            let node = EvidenceNode::Value(value);
            let class = self.solver.class_seeing(&node);
            let address = source
                .graph()
                .instruction_for_inst(place.access.inst)
                .unwrap_or(0);
            roots.push((class, node, RecordName::At(address, at)));
            loads.push((load, class));
        }
        // One record per class, named by its lowest parameter slot, else its lowest instruction.
        roots.sort_by_key(|(class, _, name)| (*class, *name));
        roots.dedup_by_key(|(class, ..)| *class);
        let index = (roots.iter().enumerate())
            .map(|(at, (class, ..))| (*class, at))
            .collect::<BTreeMap<_, _>>();
        // A class is recursive where its pointee edges close a cycle: r2ssa's condensation, O(N + E).
        let index = &index;
        let edges = (roots.iter().enumerate()).flat_map(|(at, (class, ..))| {
            let pointees = self.solver.pointees_of_class(*class).into_iter();
            pointees.filter_map(move |pointee| {
                Some((
                    Node::from_index(at),
                    Node::from_index(*index.get(&pointee)?),
                ))
            })
        });
        let edges = Csr::from_pairs(roots.len(), edges.collect::<Vec<_>>());
        let cycles = Condensation::of(&edges, []);
        for (at, (_, node, name)) in roots.iter().enumerate() {
            let recursive = cycles.is_cyclic(cycles.component(Node::from_index(at)));
            let accesses = (self.solver.record(node).into_iter())
                .map(|(offset, width, value)| {
                    let value = value.and_then(|node| match node {
                        EvidenceNode::Value(value) => Some(value),
                        EvidenceNode::Object(_) => None,
                    });
                    (offset, width, value)
                })
                .collect::<Vec<_>>();
            types.records.push(RecordClass {
                name: *name,
                accesses,
                recursive,
            });
        }
        let mut loaded = (loads.into_iter())
            .filter_map(|(load, class)| Some((load, *index.get(&class)?)))
            .collect::<Vec<_>>();
        loaded.sort();
        loaded.dedup();
        types.loaded_records = loaded;
    }

    fn read_back(&mut self) -> EvidenceTypes {
        // A spelling names the solved type only when it is that type. The class
        // carries it because every member of an equality class is one variable.
        let mut class_spellings: FxHashMap<usize, CTypeLike> = FxHashMap::default();
        for (node, ty, spelling) in std::mem::take(&mut self.spellings) {
            if self.solver.type_of(&node) != Some(ty) {
                continue;
            }
            let Some(root) = self.solver.class_of(&node) else {
                continue;
            };
            match class_spellings.get(&root) {
                None => {
                    class_spellings.insert(root, spelling);
                }
                Some(existing) if *existing == spelling => {}
                Some(_) => {
                    // Two names for one type is not a conflict about the type,
                    // but it is no longer evidence for either name.
                    class_spellings.insert(root, CTypeLike::Unknown);
                }
            }
        }

        let stated = (self.callee_slots.iter())
            .filter_map(|(node, ty, basis)| match node {
                EvidenceNode::Value(value) if basis.states_type() => {
                    Some((*value, ty.clone(), *basis))
                }
                _ => None,
            })
            .chain(std::mem::take(&mut self.stated_results))
            .collect();
        let classes = self.value_classes();
        let (declared, handed) = self.declared_bounds();
        let mut types = EvidenceTypes {
            declared,
            handed,
            classes,
            stated,
            ..EvidenceTypes::default()
        };
        for (node, ty) in self.solver.typed() {
            let EvidenceNode::Value(value) = node else {
                continue;
            };
            if let Some(resolved) = self.spell(&class_spellings, node, ty) {
                types.value_types.insert(value, resolved);
            }
        }
        self.read_doubts(&mut types);
        self.read_records(&mut types);
        types
    }

    /// Each value whose class solved to no type: doubt alone, its spelling at the value's width; a
    /// meet at bottom, the conflict, typed nothing (D862). O(V alpha(V) + doubts).
    fn read_doubts(&mut self, types: &mut EvidenceTypes) {
        let mut doubted = FxHashMap::<usize, Option<CTypeLike>>::default();
        for (node, spelling) in std::mem::take(&mut self.doubted) {
            let Some(root) = self.solver.class_of(&node) else {
                continue;
            };
            // Two spellings of doubt agree on no one name, so the class reads the parameter's.
            (doubted.entry(root))
                .and_modify(|held| *held = held.take().filter(|held| *held == spelling))
                .or_insert(Some(spelling));
        }
        let values = self.source.graph().values.len();
        types.doubts = IdMap::new(values);
        for index in 0..values {
            let value = r2ssa::ValueId(index as u32);
            let node = EvidenceNode::Value(value);
            let Some(root) = self.solver.class_of(&node) else {
                continue;
            };
            if types.value_types.get(value).is_some() {
                continue;
            }
            let solved = self.solver.type_of(&node);
            let conflict = solved.is_some_and(|ty| type_is_conflict(self.solver.arena(), ty));
            let held = doubted.get(&root);
            let Some(doubt) = ClassDoubt::of(conflict, held.is_some()) else {
                continue;
            };
            types.doubts.insert(value, doubt);
            let bits = self.value_size(value).map(|bytes| bytes * 8);
            let spelled = bits.and_then(|bits| doubt.spelled(held.cloned().flatten(), bits));
            if let Some(spelled) = spelled {
                types.value_types.insert(value, spelled);
            }
        }
    }

    /// Each value the solve saw, with its class renumbered densely by first value. O(V alpha(V)).
    fn value_classes(&mut self) -> IdMap<r2ssa::ValueId, u32> {
        let values = self.source.graph().values.len();
        let mut classes = IdMap::new(values);
        let mut numbered = FxHashMap::<usize, u32>::default();
        for index in 0..values {
            let value = r2ssa::ValueId(index as u32);
            let Some(root) = self.solver.class_of(&EvidenceNode::Value(value)) else {
                continue;
            };
            let next = numbered.len() as u32;
            classes.insert(value, *numbered.entry(root).or_insert(next));
        }
        classes
    }

    /// What typed callee slots state of each entry value, a pointer at itself and an integer in its
    /// class (D262), and its accessing callees' widths (D610). O(slots x walk + arguments).
    fn declared_bounds(
        &mut self,
    ) -> (
        IdMap<r2ssa::ValueId, DeclaredBound>,
        IdMap<r2ssa::ValueId, r2ssa::AccessWidths>,
    ) {
        let source = self.source;
        let values = source.graph().values.len();
        let mut entries = r2ssa::dense::IdSet::<r2ssa::ValueId>::new(values);
        let parameters = source.facts().boundaries.parameters.values();
        for value in parameters.filter_map(|parameter| parameter.value()) {
            entries.insert(value);
        }
        let identities = entry_identities(source.graph(), &entries);
        let mut integers = FxHashSet::<usize>::default();
        let mut pointers = IdMap::<r2ssa::ValueId, Met>::new(values);
        for (node, ty, basis) in std::mem::take(&mut self.callee_slots) {
            if !basis.states_type() {
                continue;
            }
            let CTypeLike::Pointer(_) = ty.unaliased() else {
                integers.extend(self.solver.class_of(&node));
                continue;
            };
            let EvidenceNode::Value(argument) = node else {
                continue;
            };
            let Some(entry) = identities.get(argument).copied().flatten() else {
                r2il::refusal_evidence!("declared-pointer", "{argument:?} is no entry value");
                continue;
            };
            let met = match pointers.remove(entry) {
                None => Met::Pointer(ty, basis),
                Some(held) => held.and(ty, basis),
            };
            pointers.insert(entry, met);
        }
        let mut declared = IdMap::new(values);
        let parameters = source.facts().boundaries.parameters.values();
        for value in parameters.filter_map(|parameter| parameter.value()) {
            let root = self.solver.class_of(&EvidenceNode::Value(value));
            if root.is_some_and(|root| integers.contains(&root)) {
                declared.insert(value, DeclaredBound::Integer);
            } else if let Some(met) = pointers.remove(value) {
                declared.insert(value, met.bound());
            }
        }
        (declared, handed_dereferenced(source, &identities))
    }

    fn spell(
        &mut self,
        class_spellings: &FxHashMap<usize, CTypeLike>,
        node: EvidenceNode,
        ty: TypeId,
    ) -> Option<CTypeLike> {
        // A `Bottom` anywhere is contradictory evidence, which is not a type.
        if type_is_unresolved(self.solver.arena(), ty) {
            return None;
        }
        let root = self.solver.class_of(&node);
        if let Some(spelling) = root.and_then(|root| class_spellings.get(&root))
            && !matches!(spelling, CTypeLike::Unknown)
        {
            return Some(spelling.clone());
        }
        let structural = structural_type_like(self.solver.arena(), ty);
        (!matches!(structural, CTypeLike::Unknown)).then_some(structural)
    }
}

/// How an address was computed, independent of the name of the result.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AddressIdentity {
    Value(r2ssa::ValueId),
    Computed {
        op: std::mem::Discriminant<r2ssa::SSAOp<r2ssa::ValueId>>,
        inputs: Vec<r2ssa::ValueId>,
    },
}

/// The arena's `Top` pointee is `void`, which is how C spells "points at
/// something this has not been shown to know".
fn structural_type_like(arena: &TypeArena, ty: TypeId) -> CTypeLike {
    match arena.get(ty) {
        Type::Ptr(inner) => {
            let inner = match arena.get(*inner) {
                Type::Top | Type::Bottom => CTypeLike::Void,
                _ => structural_type_like(arena, *inner),
            };
            CTypeLike::Pointer(Box::new(inner))
        }
        _ => to_c_type_like(arena, ty),
    }
}

/// Whether a solved type is two conclusions that cannot both hold: `Bottom`, or a pointer to it.
fn type_is_conflict(arena: &TypeArena, ty: TypeId) -> bool {
    match arena.get(ty) {
        Type::Bottom => true,
        Type::Ptr(inner) => matches!(arena.get(*inner), Type::Bottom),
        _ => false,
    }
}

/// Whether a solved type carries no conclusion, at the top level or inside.
///
/// `Top` is "nothing was learned" and `Bottom` is "two things were learned that
/// cannot both hold"; neither is a type, and a pointer to either is not one.
fn type_is_unresolved(arena: &TypeArena, ty: TypeId) -> bool {
    match arena.get(ty) {
        Type::Top | Type::Bottom => true,
        Type::Ptr(inner) => matches!(arena.get(*inner), Type::Bottom),
        _ => false,
    }
}

/// A pointee known only by the width of the accesses made through it.
impl EvidenceBuilder<'_> {
    /// Refine a pointee's signedness by how the loaded value is widened.
    ///
    /// The access width says how many bits are read and nothing about what
    /// they mean, so a pointee derived from it alone is `Signedness::Unknown`
    /// and spells `int8_t *` -- a signed pointee asserted from not knowing.
    /// The instruction after the load says which it is: the machine widens a
    /// byte it means as unsigned with a zero extension and one it means as
    /// signed with a sign extension, and that is a fact about the pointee
    /// rather than a reading of the C.
    fn pointee_with_loaded_signedness(
        &self,
        access: &r2ssa::MemoryAccessCertificate,
        elem: CTypeLike,
    ) -> CTypeLike {
        let CTypeLike::Pointer(pointee) = &elem else {
            return elem;
        };
        let CTypeLike::Int {
            bits,
            signedness: Signedness::Unknown,
        } = pointee.as_ref()
        else {
            return elem;
        };
        let Some(value) = access.value else {
            return elem;
        };
        let graph = self.source.graph();
        let mut signedness = None;
        for site in graph.use_sites(value) {
            let Some(inst) = graph.inst(site.inst) else {
                return elem;
            };
            let widened = match &inst.payload {
                r2ssa::InstPayload::Op(r2ssa::SSAOp::IntZExt { .. }) => Signedness::Unsigned,
                r2ssa::InstPayload::Op(r2ssa::SSAOp::IntSExt { .. }) => Signedness::Signed,
                _ => continue,
            };
            match signedness {
                None => signedness = Some(widened),
                // Widened both ways, so the bits are not one or the other.
                Some(seen) if seen != widened => return elem,
                Some(_) => {}
            }
        }
        let Some(signedness) = signedness else {
            return elem;
        };
        CTypeLike::Pointer(Box::new(CTypeLike::Int {
            bits: *bits,
            signedness,
        }))
    }
}

fn pointee_type_for_width(width: u32) -> Option<CTypeLike> {
    let bits = width.checked_mul(8)?;
    matches!(bits, 8 | 16 | 32 | 64).then(|| {
        CTypeLike::Pointer(Box::new(CTypeLike::Int {
            bits,
            signedness: Signedness::Unknown,
        }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Doubt reads its own spelling at its width, else the carrier unproven; a conflict, a width no
    /// integer spells, and a solve that met at no bottom read nothing (D862).
    #[test]
    fn a_doubted_class_reads_its_doubt_and_a_conflict_reads_nothing() {
        let result = crate::unproven_result(64);
        let handed = ClassDoubt::Handed;
        assert_eq!(
            handed.spelled(Some(result.clone()), 64),
            Some(result.clone())
        );
        let wide = Some(crate::unproven_parameter(64));
        assert_eq!(
            handed.spelled(Some(result), 32),
            Some(crate::unproven_parameter(32))
        );
        assert_eq!(handed.spelled(None, 64), wide);
        assert_eq!(handed.spelled(None, 12), None);
        assert_eq!(ClassDoubt::Conflict.spelled(wide, 64), None);
        let mut arena = TypeArena::default();
        let (bottom, top) = (arena.bottom(), arena.top());
        let (int, to_bottom) = (arena.int(64, Signedness::Unsigned), arena.ptr(bottom));
        let to_int = arena.ptr(int);
        assert!(type_is_conflict(&arena, bottom) && type_is_conflict(&arena, to_bottom));
        assert!(
            ![top, int, to_int]
                .iter()
                .any(|ty| type_is_conflict(&arena, *ty))
        );
    }

    /// `A *`, `B *`, then `A *` again is `void *`; `void *` refines to a typed pointee (D262).
    #[test]
    fn a_pointee_conflict_absorbs_every_later_bound() {
        let to = |ty: CTypeLike| CTypeLike::Pointer(Box::new(ty));
        let (a, b) = (
            to(CTypeLike::Struct("a".into())),
            to(CTypeLike::Struct("b".into())),
        );
        let declared = r2source::Basis::Declared;
        let met = Met::Pointer(a.clone(), declared)
            .and(b, declared)
            .and(a.clone(), declared);
        assert_eq!(
            met.bound(),
            DeclaredBound::Pointer(to(CTypeLike::Void), declared)
        );
        let refined = Met::Pointer(to(CTypeLike::Void), declared).and(a.clone(), declared);
        assert_eq!(refined, Met::Pointer(a, declared));
    }

    #[test]
    fn pointee_width_maps_to_addressable_integer_widths() {
        assert_eq!(
            pointee_type_for_width(1),
            Some(CTypeLike::Pointer(Box::new(CTypeLike::Int {
                bits: 8,
                signedness: Signedness::Unknown
            })))
        );
        assert_eq!(pointee_type_for_width(3), None);
        assert_eq!(pointee_type_for_width(0), None);
    }

    /// `r1 = SRC; loop { r1 = r1 }; return`, where nothing reads `r1`: the loop's phi and copy are
    /// dead, and each is the entry `r0` on every path only where `SRC` is `r0` (rescans R5).
    fn dead_loop_identities(src: r2il::Varnode) -> Vec<Option<bool>> {
        use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, SpaceId, Varnode};
        let reg = |offset, size| Varnode::new(SpaceId::Register, offset, size);
        let mut arch = ArchSpec::new("dead-loop");
        for (name, offset, size) in [("r0", 0, 8), ("r1", 8, 8), ("c", 32, 1), ("pc", 0x80, 8)] {
            arch.add_register(RegisterDef::new(name, offset, size));
        }
        let mut entry = R2ILBlock::new(0x1000, 4);
        entry.push(R2ILOp::Copy {
            dst: reg(8, 8),
            src,
        });
        entry.push(R2ILOp::Branch {
            target: Varnode::ram(0x1004, 8),
        });
        let mut body = R2ILBlock::new(0x1004, 4);
        body.push(R2ILOp::Copy {
            dst: reg(8, 8),
            src: reg(8, 8),
        });
        body.push(R2ILOp::CBranch {
            target: Varnode::ram(0x1004, 8),
            cond: reg(32, 1),
        });
        let mut exit = R2ILBlock::new(0x1008, 4);
        exit.push(R2ILOp::Return {
            target: reg(0x80, 8),
        });
        let artifact =
            r2ssa::SsaArtifact::raw(&[entry, body, exit], Some(&r2ssa::Arch::from(arch)))
                .expect("the loop prepares");
        let graph = artifact.graph();
        let named =
            |value: &r2ssa::GraphValue, name: &str| value.var.name().eq_ignore_ascii_case(name);
        let mut entries = r2ssa::dense::IdSet::new(graph.values.len());
        let r0 = (graph.values.iter())
            .find(|value| named(value, "r0") && graph.def_inst(value.id).is_none())
            .map(|value| value.id);
        if let Some(r0) = r0 {
            entries.insert(r0);
        }
        let identities = entry_identities(graph, &entries);
        (graph.values.iter())
            .filter(|value| named(value, "r1") && graph.def_inst(value.id).is_some())
            .map(|value| Some(r0.is_some() && identities[value.id] == r0))
            .collect()
    }

    #[test]
    fn a_dead_phi_on_a_cycle_is_the_entry_value_only_where_every_path_carries_it() {
        let copied = dead_loop_identities(r2il::Varnode::new(r2il::SpaceId::Register, 0, 8));
        assert!(copied.len() >= 2, "the phi and the copy: {copied:?}");
        assert!(copied.iter().all(|is| *is == Some(true)), "{copied:?}");
        let constant = dead_loop_identities(r2il::Varnode::constant(5, 8));
        assert!(constant.iter().all(|is| *is == Some(false)), "{constant:?}");
    }

    fn empty_artifact() -> r2ssa::SsaArtifact {
        r2ssa::SsaArtifact::raw(
            &[r2il::R2ILBlock {
                addr: 0x1000,
                size: 4,
                ops: Vec::new(),
                ..Default::default()
            }],
            None,
        )
        .expect("an empty block prepares")
    }

    #[test]
    fn interning_resolves_a_typedef_to_its_structure() {
        let source = empty_artifact();
        let mut builder = EvidenceBuilder::new(&source, 64);
        let size_t = builder
            .intern_structural(&CTypeLike::typedef("size_t"))
            .expect("size_t resolves");
        let unsigned_long = builder
            .intern_structural(&CTypeLike::Int {
                bits: 64,
                signedness: Signedness::Unsigned,
            })
            .expect("uint64 resolves");
        assert_eq!(size_t, unsigned_long);
    }

    #[test]
    fn a_void_pointee_interns_as_the_pointee_top() {
        let source = empty_artifact();
        let mut builder = EvidenceBuilder::new(&source, 64);
        let void_ptr = builder
            .intern_structural(&CTypeLike::Pointer(Box::new(CTypeLike::Void)))
            .expect("void* resolves");
        let top = builder.solver.arena().top();
        let expected = builder.solver.arena_mut().ptr(top);
        assert_eq!(void_ptr, expected);
        assert_eq!(
            structural_type_like(builder.solver.arena(), void_ptr),
            CTypeLike::Pointer(Box::new(CTypeLike::Void))
        );
    }

    #[test]
    fn contradictory_bounds_leave_a_value_unresolved() {
        let mut arena = TypeArena::default();
        let byte = arena.int(8, Signedness::Unknown);
        let byte_ptr = arena.ptr(byte);
        let word = arena.int(64, Signedness::Unsigned);
        let node = EvidenceNode::Value(r2ssa::ValueId(1));

        let constraints = [byte_ptr, word]
            .into_iter()
            .map(|ty| crate::Constraint::Subtype {
                var: node,
                ty,
                source: crate::ConstraintSource::SignatureRegistry,
            })
            .collect::<Vec<_>>();
        let solved = crate::solve_constraints(arena, &constraints);
        let solved_ty = solved.var_types.get(&node).copied().expect("node visited");
        assert!(type_is_unresolved(&solved.arena, solved_ty));
    }

    #[test]
    fn a_tighter_bound_survives_a_looser_one_whatever_the_order() {
        let mut arena = TypeArena::default();
        let top = arena.top();
        let void_ptr = arena.ptr(top);
        let byte = arena.int(8, Signedness::Unknown);
        let byte_ptr = arena.ptr(byte);
        let node = EvidenceNode::Value(r2ssa::ValueId(1));

        for order in [[void_ptr, byte_ptr], [byte_ptr, void_ptr]] {
            let constraints = order
                .into_iter()
                .map(|ty| crate::Constraint::Subtype {
                    var: node,
                    ty,
                    source: crate::ConstraintSource::SignatureRegistry,
                })
                .collect::<Vec<_>>();
            let solved = crate::solve_constraints(arena.clone(), &constraints);
            let solved_ty = solved.var_types.get(&node).copied().expect("node typed");
            assert_eq!(
                structural_type_like(&solved.arena, solved_ty),
                CTypeLike::Pointer(Box::new(CTypeLike::Int {
                    bits: 8,
                    signedness: Signedness::Unknown
                }))
            );
        }
    }

    #[test]
    fn memory_and_ssa_evidence_solve_without_callee_signatures() {
        let mut arch = r2il::ArchSpec::new("x86-64");
        arch.add_register(r2il::RegisterDef::new("rdi", 0, 8));
        arch.add_register(r2il::RegisterDef::new("rsp", 8, 8));
        arch.add_register(r2il::RegisterDef::new("rip", 16, 8));
        let register = |offset| r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let interface = r2ssa::SourceFunctionInterface::new_exact(
            b"evidence-without-callee-signatures".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [r2ssa::SourceAbiParameterSpec::new(
                0,
                register(0),
                r2source::SourceSlot::integer(0),
            )],
            r2ssa::SourceFunctionReturn::Void,
            [],
        )
        .and_then(|interface| interface.with_stack_pointer_storage(register(8)))
        .and_then(|interface| interface.with_return_address_storage(register(16)))
        .expect("exact source interface");
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(r2il::R2ILOp::Copy {
            dst: r2il::Varnode::unique(0x100, 8),
            src: r2il::Varnode::register(0, 8),
        });
        block.push(r2il::R2ILOp::Load {
            ordering: r2il::AccessOrdering::Plain,
            dst: r2il::Varnode::unique(0x200, 4),
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x100, 8),
        });
        let source = r2ssa::SsaArtifact::for_decompile_with_interface(
            &[block],
            Some(&r2ssa::Arch::from(arch.clone())),
            interface,
        )
        .expect("prepared source");
        let parameter = source
            .facts()
            .boundaries
            .parameters
            .get(&0)
            .expect("exact parameter")
            .value()
            .expect("a register formal");
        let address = source
            .certificates()
            .memory_accesses
            .values()
            .next()
            .expect("certified load")
            .address;

        let solved =
            crate::function_facts::SolvedFunction::of(&source, &BTreeMap::new(), 64).evidence;
        let expected = CTypeLike::Pointer(Box::new(CTypeLike::Int {
            bits: 32,
            signedness: Signedness::Unknown,
        }));
        assert_eq!(solved.value_type(address), Some(&expected));
        assert_eq!(
            solved.value_type(parameter),
            Some(&expected),
            "copy identity must carry memory evidence to the exact entry value"
        );
    }

    #[test]
    fn affine_address_provenance_bootstraps_the_indexed_parameter_base() {
        let mut arch = r2il::ArchSpec::new("x86-64");
        arch.add_register(r2il::RegisterDef::new("rdi", 0, 8));
        arch.add_register(r2il::RegisterDef::new("rsi", 8, 8));
        arch.add_register(r2il::RegisterDef::new("rsp", 16, 8));
        arch.add_register(r2il::RegisterDef::new("rip", 24, 8));
        let register = |offset| r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let spec = |index, offset| {
            let slot = r2source::SourceSlot::integer(index);
            r2ssa::SourceAbiParameterSpec::new(index, register(offset), slot)
        };
        let interface = r2ssa::SourceFunctionInterface::new_exact(
            b"indexed-parameter-evidence".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [spec(0, 0), spec(1, 8)],
            r2ssa::SourceFunctionReturn::Void,
            [],
        )
        .and_then(|interface| interface.with_stack_pointer_storage(register(16)))
        .and_then(|interface| interface.with_return_address_storage(register(24)))
        .expect("exact source interface");
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(r2il::R2ILOp::IntMult {
            dst: r2il::Varnode::unique(0x100, 8),
            a: r2il::Varnode::register(8, 8),
            b: r2il::Varnode::constant(4, 8),
        });
        block.push(r2il::R2ILOp::IntAdd {
            dst: r2il::Varnode::unique(0x108, 8),
            a: r2il::Varnode::register(0, 8),
            b: r2il::Varnode::unique(0x100, 8),
        });
        block.push(r2il::R2ILOp::Load {
            ordering: r2il::AccessOrdering::Plain,
            dst: r2il::Varnode::unique(0x200, 4),
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x108, 8),
        });
        let source = r2ssa::SsaArtifact::for_decompile_with_interface(
            &[block],
            Some(&r2ssa::Arch::from(arch.clone())),
            interface,
        )
        .expect("prepared source");
        let parameter = source.facts().boundaries.parameters[&0]
            .value()
            .expect("a register formal");
        let index = source.facts().boundaries.parameters[&1]
            .value()
            .expect("a register formal");
        let access = source
            .certificates()
            .memory_accesses
            .values()
            .next()
            .expect("certified indexed load");
        assert_eq!(
            source
                .addresses()
                .parameter_expression(access.address)
                .map(|address| address.parameter),
            Some(0)
        );

        let solved =
            crate::function_facts::SolvedFunction::of(&source, &BTreeMap::new(), 64).evidence;
        let expected = CTypeLike::Pointer(Box::new(CTypeLike::Int {
            bits: 32,
            signedness: Signedness::Unknown,
        }));
        assert_eq!(solved.value_type(parameter), Some(&expected));
        assert_eq!(
            solved.value_type(index),
            None,
            "the affine index is not a second pointer base"
        );
    }

    /// A function of a pointer in `rdi` and an index in `rsi`, with `rdx` free.
    fn pointer_and_index_source(blocks: &[r2il::R2ILBlock]) -> r2ssa::SsaArtifact {
        let mut arch = r2il::ArchSpec::new("x86-64");
        arch.add_register(r2il::RegisterDef::new("rdi", 0, 8));
        arch.add_register(r2il::RegisterDef::new("rsi", 8, 8));
        arch.add_register(r2il::RegisterDef::new("rsp", 16, 8));
        arch.add_register(r2il::RegisterDef::new("rip", 24, 8));
        arch.add_register(r2il::RegisterDef::new("rdx", 32, 8));
        let register = |offset| r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let interface = r2ssa::SourceFunctionInterface::new_exact(
            b"unobserved-merge-evidence".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [
                r2ssa::SourceAbiParameterSpec::new(
                    0,
                    register(0),
                    r2source::SourceSlot::integer(0),
                ),
                r2ssa::SourceAbiParameterSpec::new(
                    1,
                    register(8),
                    r2source::SourceSlot::integer(1),
                ),
            ],
            r2ssa::SourceFunctionReturn::Void,
            [],
        )
        .and_then(|interface| interface.with_stack_pointer_storage(register(16)))
        .and_then(|interface| interface.with_return_address_storage(register(24)))
        .expect("exact source interface");
        r2ssa::SsaArtifact::for_decompile_with_interface(
            blocks,
            Some(&r2ssa::Arch::from(arch.clone())),
            interface,
        )
        .expect("prepared source")
    }

    /// `rdx` holds the index on one path and the pointer on the other, and
    /// the join merges them; nothing the program observes reads that merge.
    /// It is no evidence that the index and the pointer share a type, and
    /// equating through it typed the index a pointer
    /// (manual_limits.c `out_param_parse`, gcc -O0).
    #[test]
    fn an_unobserved_merge_of_an_index_and_a_pointer_types_neither_as_the_other() {
        let rdx = r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 32,
            size: 8,
        };
        let mut entry = r2il::R2ILBlock::new(0x1000, 4);
        entry.push(r2il::R2ILOp::Load {
            ordering: r2il::AccessOrdering::Plain,
            dst: r2il::Varnode::unique(0x200, 4),
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::register(0, 8),
        });
        entry.push(r2il::R2ILOp::CBranch {
            target: r2il::Varnode::constant(0x1008, 8),
            cond: r2il::Varnode::unique(0x200, 1),
        });
        let mut index = r2il::R2ILBlock::new(0x1004, 4);
        index.push(r2il::R2ILOp::Copy {
            dst: r2il::Varnode::register(32, 8),
            src: r2il::Varnode::register(8, 8),
        });
        index.push(r2il::R2ILOp::Branch {
            target: r2il::Varnode::constant(0x100c, 8),
        });
        let mut pointer = r2il::R2ILBlock::new(0x1008, 4);
        pointer.push(r2il::R2ILOp::Copy {
            dst: r2il::Varnode::register(32, 8),
            src: r2il::Varnode::register(0, 8),
        });
        let mut join = r2il::R2ILBlock::new(0x100c, 4);
        join.push(r2il::R2ILOp::IntAdd {
            dst: r2il::Varnode::register(32, 8),
            a: r2il::Varnode::register(32, 8),
            b: r2il::Varnode::constant(1, 8),
        });
        join.push(r2il::R2ILOp::Return {
            target: r2il::Varnode::register(24, 8),
        });
        let source = pointer_and_index_source(&[entry, index, pointer, join]);
        let merged = source
            .graph()
            .insts
            .iter()
            .filter(|inst| matches!(inst.payload, r2ssa::InstPayload::Phi { .. }))
            .filter_map(|inst| inst.output)
            .find(|value| {
                source
                    .graph()
                    .value(*value)
                    .is_some_and(|value| value.canonical_storage == Some(rdx))
            })
            .expect("rdx merges at the join");
        assert!(
            source.unobserved_merges().contains(merged),
            "the merge is read only by an increment nothing observes"
        );
        let index = source.facts().boundaries.parameters[&1]
            .value()
            .expect("a register formal");
        let solved =
            crate::function_facts::SolvedFunction::of(&source, &BTreeMap::new(), 64).evidence;
        assert!(
            !matches!(solved.value_type(index), Some(CTypeLike::Pointer(_))),
            "{:?}",
            solved.value_type(index)
        );
    }

    #[test]
    fn signed_comparison_types_only_its_exact_parameter_value() {
        let mut arch = r2il::ArchSpec::new("x86-64");
        arch.add_register(r2il::RegisterDef::new("rdi", 0, 8));
        arch.add_register(r2il::RegisterDef::new("rsi", 8, 8));
        arch.add_register(r2il::RegisterDef::new("rsp", 16, 8));
        arch.add_register(r2il::RegisterDef::new("rip", 24, 8));
        let register = |offset| r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let interface = r2ssa::SourceFunctionInterface::new_exact(
            b"signed-parameter-evidence".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [
                r2ssa::SourceAbiParameterSpec::new(
                    0,
                    register(0),
                    r2source::SourceSlot::integer(0),
                ),
                r2ssa::SourceAbiParameterSpec::new(
                    1,
                    register(8),
                    r2source::SourceSlot::integer(1),
                ),
            ],
            r2ssa::SourceFunctionReturn::Void,
            [],
        )
        .and_then(|interface| interface.with_stack_pointer_storage(register(16)))
        .and_then(|interface| interface.with_return_address_storage(register(24)))
        .expect("exact source interface");
        let mut entry = r2il::R2ILBlock::new(0x1000, 4);
        entry.push(r2il::R2ILOp::IntSLess {
            dst: r2il::Varnode::unique(0x100, 1),
            a: r2il::Varnode::register(0, 8),
            b: r2il::Varnode::constant(10, 8),
        });
        entry.push(r2il::R2ILOp::IntEqual {
            dst: r2il::Varnode::unique(0x108, 1),
            a: r2il::Varnode::register(8, 8),
            b: r2il::Varnode::constant(0, 8),
        });
        entry.push(r2il::R2ILOp::BoolAnd {
            dst: r2il::Varnode::unique(0x110, 1),
            a: r2il::Varnode::unique(0x100, 1),
            b: r2il::Varnode::unique(0x108, 1),
        });
        entry.push(r2il::R2ILOp::CBranch {
            target: r2il::Varnode::constant(0x1008, 8),
            cond: r2il::Varnode::unique(0x110, 1),
        });
        let fallthrough = r2il::R2ILBlock::new(0x1004, 4);
        let taken = r2il::R2ILBlock::new(0x1008, 4);
        let source = r2ssa::SsaArtifact::for_decompile_with_interface(
            &[entry, fallthrough, taken],
            Some(&r2ssa::Arch::from(arch.clone())),
            interface,
        )
        .expect("prepared source");
        let signed = source.facts().boundaries.parameters[&0]
            .value()
            .expect("a register formal");
        let untouched = source.facts().boundaries.parameters[&1]
            .value()
            .expect("a register formal");

        let solved =
            crate::function_facts::SolvedFunction::of(&source, &BTreeMap::new(), 64).evidence;
        assert_eq!(
            solved.value_type(signed),
            Some(&CTypeLike::Int {
                bits: 64,
                signedness: Signedness::Signed,
            })
        );
        assert_eq!(solved.value_type(untouched), None);

        let machine = CTypeLike::u64();
        let signature = crate::FunctionSignatureSpec {
            ret_type: Some(CTypeLike::Void),
            params: vec![
                crate::FunctionParamSpec {
                    name: Some("lhs".to_string()),
                    ty: Some(machine.clone()),
                },
                crate::FunctionParamSpec {
                    name: Some("rhs".to_string()),
                    ty: Some(machine.clone()),
                },
            ],
            basis: crate::SignatureBasis::Declared,
        };
        let mut facts = crate::FunctionFacts::new(crate::FunctionTypeFacts {
            signature_certificate: crate::SignatureCertificate::from_signature(
                &signature,
                [crate::SignatureCertificateSource::LocalInference],
            ),
            merged_signature: Some(signature),
            ..crate::FunctionTypeFacts::default()
        });
        let solved =
            crate::function_facts::SolvedFunction::of(&source, &BTreeMap::new(), 64).evidence;
        facts.apply_recovered_evidence_types(&source, &solved, 64);
        let written = facts
            .type_facts()
            .render_authorized_signature()
            .expect("recovered parameter signature remains render-authorized");
        assert_eq!(
            written.params[0].ty,
            Some(CTypeLike::Int {
                bits: 64,
                signedness: Signedness::Signed,
            })
        );
        assert_eq!(written.params[1].ty, Some(machine));
    }

    #[test]
    fn unsigned_use_after_a_stack_spill_types_the_parameter() {
        let mut arch = r2il::ArchSpec::new("aarch64");
        arch.add_register(r2il::RegisterDef::new("x1", 8, 8));
        arch.add_register(r2il::RegisterDef::new("sp", 16, 8));
        arch.add_register(r2il::RegisterDef::new("lr", 24, 8));
        let register = |offset| r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let interface = r2ssa::SourceFunctionInterface::new_exact(
            b"unsigned-spilled-parameter".to_vec(),
            r2source::ConventionId::Aapcs64,
            [r2ssa::SourceAbiParameterSpec::new(
                0,
                register(8),
                r2source::SourceSlot::integer(0),
            )],
            r2ssa::SourceFunctionReturn::Void,
            [r2ssa::SourceStackSlotSpec::new_local(
                r2ssa::StackAddressBase::StackPointer,
                register(16),
                -8,
                8,
            )],
        )
        .and_then(|interface| interface.with_stack_pointer_storage(register(16)))
        .and_then(|interface| interface.with_return_address_storage(register(24)))
        .expect("exact source interface");

        let mut entry = r2il::R2ILBlock::new(0x1000, 4);
        entry.push(r2il::R2ILOp::IntSub {
            dst: r2il::Varnode::unique(0x100, 8),
            a: r2il::Varnode::register(16, 8),
            b: r2il::Varnode::constant(8, 8),
        });
        entry.push(r2il::R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x100, 8),
            val: r2il::Varnode::register(8, 8),
        });
        entry.push(r2il::R2ILOp::Load {
            ordering: r2il::AccessOrdering::Plain,
            dst: r2il::Varnode::unique(0x108, 8),
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x100, 8),
        });
        entry.push(r2il::R2ILOp::IntLess {
            dst: r2il::Varnode::unique(0x110, 1),
            a: r2il::Varnode::unique(0x108, 8),
            b: r2il::Varnode::constant(10, 8),
        });
        entry.push(r2il::R2ILOp::CBranch {
            target: r2il::Varnode::constant(0x1008, 8),
            cond: r2il::Varnode::unique(0x110, 1),
        });
        let fallthrough = r2il::R2ILBlock::new(0x1004, 4);
        let taken = r2il::R2ILBlock::new(0x1008, 4);
        let source = r2ssa::SsaArtifact::for_decompile_with_interface(
            &[entry, fallthrough, taken],
            Some(&r2ssa::Arch::from(arch.clone())),
            interface,
        )
        .expect("prepared source");
        let parameter = source.facts().boundaries.parameters[&0]
            .value()
            .expect("a register formal");
        let solved =
            crate::function_facts::SolvedFunction::of(&source, &BTreeMap::new(), 64).evidence;
        let unsigned = CTypeLike::Int {
            bits: 64,
            signedness: Signedness::Unsigned,
        };

        // Under no model x1 is kept by no call, so its spill is no save and promotes (S34): the
        // use-proven type lands on the parameter the reload reads.
        assert_eq!(solved.value_type(parameter), Some(&unsigned));

        let signed = CTypeLike::typedef("int64_t");
        let signature = crate::FunctionSignatureSpec {
            ret_type: Some(CTypeLike::Void),
            params: vec![crate::FunctionParamSpec {
                name: Some("length".to_string()),
                ty: Some(signed),
            }],
            basis: crate::SignatureBasis::Declared,
        };
        let mut facts = crate::FunctionFacts::new(crate::FunctionTypeFacts {
            signature_certificate: crate::SignatureCertificate::from_signature(
                &signature,
                [crate::SignatureCertificateSource::LocalInference],
            ),
            merged_signature: Some(signature),
            ..crate::FunctionTypeFacts::default()
        });
        let solved =
            crate::function_facts::SolvedFunction::of(&source, &BTreeMap::new(), 64).evidence;
        facts.apply_recovered_evidence_types(&source, &solved, 64);

        let type_facts = facts.type_facts();
        assert_eq!(
            type_facts
                .merged_signature
                .as_ref()
                .and_then(|signature| signature.params[0].ty.as_ref()),
            Some(&unsigned)
        );
    }

    fn register(offset: u64) -> r2ssa::CanonicalStorageId {
        r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        }
    }

    /// `f(p)`'s interfaces: `p` in rdi, and each `(at, target, variadic)` call handed rdi where fixed.
    fn handed_on_interfaces(
        calls: Vec<(u64, u64, bool)>,
    ) -> (
        r2ssa::SourceFunctionInterface,
        Vec<r2ssa::SourceCallSiteInterface>,
    ) {
        let revision = b"handed-on".to_vec();
        let slot = r2source::SourceSlot::integer(0);
        let function = r2ssa::SourceFunctionInterface::new_exact(
            revision.clone(),
            r2source::ConventionId::SysVAmd64,
            [r2ssa::SourceAbiParameterSpec::new(0, register(0x10), slot)],
            r2ssa::SourceFunctionReturn::Void,
            [],
        )
        .and_then(|interface| interface.with_return_address_storage(register(0x30)))
        .and_then(|interface| interface.with_stack_pointer_storage(register(0x28)))
        .expect("an exact interface");
        let constant = |offset| r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Constant,
            offset,
            size: 8,
        };
        let calls = (calls.into_iter())
            .map(|(at, target, variadic)| {
                let arguments = (!variadic)
                    .then(|| r2ssa::SourceCallArgumentSpec::new(0, register(0x10)))
                    .into_iter();
                r2ssa::SourceCallSiteInterface::new(
                    revision.clone(),
                    r2ssa::SourceCallSiteIdentity::new(at, constant(target)),
                    true,
                    r2source::ConventionId::SysVAmd64,
                    arguments,
                    variadic,
                    r2ssa::SourceCallResult::Void,
                )
                .expect("an exact call-site interface")
            })
            .collect();
        (function, calls)
    }

    /// x86-64 `f(p)`: `call 0x402000` loading 8 bytes through rdi, then `call 0x403000`, variadic
    /// with no count, where `unstated_call` (D610, D776); no `ret`, whose effect opens every width.
    fn handed_on(unstated_call: bool) -> Option<r2ssa::AccessWidths> {
        handed_through(false, unstated_call)
    }

    /// `handed_on`, where `first_unproven` makes the loading callee's arity a floor (D669).
    fn handed_through(first_unproven: bool, unstated_call: bool) -> Option<r2ssa::AccessWidths> {
        use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, Varnode};
        let mut arch = ArchSpec::new("x86-64");
        for (name, offset) in [("rax", 0x00), ("rdi", 0x10), ("rsp", 0x28), ("rip", 0x30)] {
            arch.add_register(RegisterDef::new(name, offset, 8));
        }
        let mut block = R2ILBlock::new(0x401000, 8);
        if first_unproven {
            // `mov rdi, rdi`: a body write, which the count shows past the floor.
            block.stamp_instruction(0, 0x401000);
            block.push(R2ILOp::Copy {
                dst: Varnode::register(0x10, 8),
                src: Varnode::register(0x10, 8),
            });
        }
        block.stamp_instruction(block.ops.len(), 0x401000);
        block.push(R2ILOp::Call {
            target: Varnode::constant(0x402000, 8),
        });
        // The loading callee's arity is only a floor of 0 it may read past: `p` is shown, unproven.
        let mut calls = (!first_unproven)
            .then_some((0x401000, 0x402000, false))
            .into_iter()
            .collect::<Vec<_>>();
        if unstated_call {
            block.stamp_instruction(1, 0x401005);
            block.push(R2ILOp::Call {
                target: Varnode::constant(0x403000, 8),
            });
            calls.push((0x401005, 0x403000, true));
        }
        let (function_interface, call_site_interfaces) = handed_on_interfaces(calls);
        let floor = r2source::SourceFloorCause::HandedOn(r2source::SourceUnprovenCall::Indirect);
        let floor = r2source::SourceArityFloor::of([floor]).expect("a floor");
        let callee = r2ssa::SourceFunctionInterface::new(
            b"loads".to_vec(),
            r2source::ConventionId::SysVAmd64,
            Vec::<r2ssa::SourceAbiParameterSpec>::new(),
            r2ssa::SourceFunctionReturn::Void,
            Vec::<r2source::SourceStackSlotSpec>::new(),
        )
        .expect("an interface")
        .with_arity_floor(floor);
        let callee_interfaces =
            (first_unproven.then_some((0x402000, callee)).into_iter()).collect();
        let conventions = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
            .arguments(r2source::convention::SlotClass::Integer, [register(0x10)])
            .preserved([0x00, 0x10, 0x28, 0x30].map(register))
            .conventions();
        let loads = r2ssa::ArgumentWidths::stated([(0, r2ssa::AccessWidths::of(8))]);
        let source = r2ssa::SsaArtifact::for_decompile_with_callee_widths(
            &[block],
            r2ssa::DecompileInputs {
                arch: Some(&r2ssa::Arch::new(arch)),
                function_interface: Some(function_interface),
                conventions: Some(conventions),
                call_site_interfaces,
                callee_interfaces,
                ..Default::default()
            },
            std::sync::Arc::new(BTreeMap::from([(0x402000, loads)])),
        )
        .expect("prepared");
        let entry = (source.facts().boundaries.parameters.get(&0))
            .and_then(|parameter| parameter.value())
            .expect("p's entry value");
        let signedness = IdMap::new(source.graph().values.len());
        solve_evidence_types(&source, &BTreeMap::new(), &signedness, 64).handed_dereferenced(entry)
    }

    /// A parameter handed whole to a callee that loads 8 bytes through it is accessed at 8 bytes;
    /// a call whose arguments the boundary does not state may be handed it too, at any width.
    #[test]
    fn a_handed_parameter_takes_its_callees_widths_open_where_a_call_is_unstated() {
        let eight = r2ssa::AccessWidths::of(8);
        assert_eq!(handed_on(false), Some(eight));
        assert_eq!(
            handed_on(true),
            Some(eight.join(r2ssa::AccessWidths::OPEN_ONLY))
        );
    }

    /// A parameter handed to a callee that loads 8 bytes through it, by a call whose arguments are
    /// unproven, is still handed: the access stays open, never a silent integer (D669, L0).
    #[test]
    fn a_parameter_handed_by_an_unproven_call_keeps_its_callees_widths_open() {
        let eight = r2ssa::AccessWidths::of(8);
        let open = Some(eight.join(r2ssa::AccessWidths::OPEN_ONLY));
        assert_eq!(handed_through(true, false), open);
    }

    /// x86-64 `f(p)`, `return g(p)`.
    fn returning_its_callee() -> r2ssa::SsaArtifact {
        use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, Varnode};
        let mut arch = ArchSpec::new("x86-64");
        for (name, offset) in [("rax", 0x00), ("rdi", 0x10), ("rsp", 0x28), ("rip", 0x30)] {
            arch.add_register(RegisterDef::new(name, offset, 8));
        }
        let mut block = R2ILBlock::new(0x401000, 8);
        block.stamp_instruction(0, 0x401000);
        block.push(R2ILOp::Call {
            target: Varnode::constant(0x402000, 8),
        });
        block.stamp_instruction(1, 0x401005);
        block.push(R2ILOp::Return {
            target: Varnode::register(0x30, 8),
        });
        let revision = b"returns-its-callee".to_vec();
        let slot = r2source::SourceSlot::integer(0);
        let function = r2ssa::SourceFunctionInterface::new_exact(
            revision.clone(),
            r2source::ConventionId::SysVAmd64,
            [r2ssa::SourceAbiParameterSpec::new(0, register(0x10), slot)],
            r2ssa::SourceFunctionReturn::Register {
                storage: register(0x00),
            },
            [],
        )
        .and_then(|interface| interface.with_return_address_storage(register(0x30)))
        .and_then(|interface| interface.with_stack_pointer_storage(register(0x28)))
        .expect("an exact interface");
        let target = r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Constant,
            offset: 0x402000,
            size: 8,
        };
        let call = r2ssa::SourceCallSiteInterface::new(
            revision,
            r2ssa::SourceCallSiteIdentity::new(0x401000, target),
            true,
            r2source::ConventionId::SysVAmd64,
            [r2ssa::SourceCallArgumentSpec::new(0, register(0x10))],
            false,
            r2ssa::SourceCallResult::register(register(0x00)),
        )
        .expect("an exact call-site interface");
        let conventions = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
            .arguments(r2source::convention::SlotClass::Integer, [register(0x10)])
            .killed([register(0x00), register(0x10)])
            .preserved([register(0x28), register(0x30)])
            .conventions();
        r2ssa::SsaArtifact::for_decompile_with(
            &[block],
            r2ssa::DecompileInputs {
                arch: Some(&r2ssa::Arch::new(arch)),
                function_interface: Some(function),
                conventions: Some(conventions),
                call_site_interfaces: vec![call],
                ..Default::default()
            },
        )
        .expect("prepared")
    }

    /// The types `g`'s declaration `params -> result` bounds [`returning_its_callee`]'s `p` and the
    /// call's result to.
    fn bounded_by_callee(params: CTypeLike, result: CTypeLike) -> [Option<CTypeLike>; 2] {
        let source = returning_its_callee();
        let entry = (source.facts().boundaries.parameters.get(&0))
            .and_then(|parameter| parameter.value())
            .expect("p's entry value");
        let call = *(source.certificates().callsites.keys().next()).expect("the call");
        let (returned, _) = (source.certificates().call_results.iter())
            .next()
            .expect("the call's result");
        let declared = FunctionType {
            return_type: result,
            params: vec![params],
            result_basis: r2source::Basis::Declared,
            bases: vec![r2source::Basis::Declared],
            variadic: false,
        };
        let signedness = IdMap::new(source.graph().values.len());
        let solved = solve_evidence_types(
            &source,
            &BTreeMap::from([(call, declared)]),
            &signedness,
            64,
        );
        [entry, returned].map(|value| solved.value_type(value).cloned())
    }

    /// A callee's declared argument and result types bound the caller's values; the unstated
    /// word states no type and bounds neither, and an unproven slot keeps its doubt (D265, D801).
    #[test]
    fn a_callee_s_unstated_words_bound_nothing() {
        let long = CTypeLike::Int {
            bits: 64,
            signedness: Signedness::Signed,
        };
        assert_eq!(
            bounded_by_callee(long.clone(), long.clone()),
            [Some(long.clone()), Some(long)]
        );
        let word = crate::unstated_word(64);
        assert_eq!(bounded_by_callee(word.clone(), word.clone()), [None, None]);
        // zlib `deflateSetDictionary` hands `dictionary` to `adler32`'s unproven slot (D801).
        let unproven = crate::unproven_parameter(64);
        assert_eq!(
            bounded_by_callee(unproven.clone(), word),
            [Some(unproven), None]
        );
    }
}
