//! Canonical parameter-relative address provenance.
//!
//! This pass owns affine pointer identity for prepared SSA. It propagates
//! parameter bases through arithmetic and proven stack spills so object,
//! memory-SSA, summary, symbolic, type, and render consumers share one fact.
//!
//! Which values are the same address is not decided here: it is the value
//! view's (`crate::view`), projected. A value is the address its
//! same-integer root is -- the end of its chain of copies, same-width casts
//! and zero extensions of a full-width root -- and nothing else is: a lane, a
//! truncation, a sign extension, a `New` or a cast of another width is a
//! different value, whatever it was read from.
//!
//! The affine scalar an address is displaced by is a form modulo `2^w` over
//! the unsigned values of its terms, `w` the width of the value it describes.
//! Addition, subtraction, negation and multiplication or shifting by a
//! constant keep the width, so they combine their operands' forms. A
//! zero-extended root is its root's unsigned value, one term, whatever form
//! the root had at its narrower width -- `(uint64_t)(uint32_t)(i + 1)` is not
//! `i + 1` where the addition wrapped. A sign extension and a truncation are
//! terms of their own.

use std::collections::{BTreeMap, BTreeSet};

use r2il::SpaceId;
use serde::{Deserialize, Serialize};

use r2source::{Basis, Evidenced, Known, Premise};

use crate::graph::InstPayload;
use crate::view::ValueViews;
use crate::{
    CanonicalStorageId, Discipline, Extension, SSAOp, SSAVar, SsaGraph, StackAddressBase,
    StackAddressRoot, ValueFlow, ValueId,
};

#[cfg(test)]
mod oracle;
mod provenance;

use provenance::{BaseSet, Provenance};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AffineAddressTerm {
    pub value: ValueId,
    pub coefficient: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ParameterAddressExpression {
    pub parameter: usize,
    /// Canonical full-width register storage that seeded this parameter base.
    /// Absent only when SSA was prepared without a machine context.
    pub parameter_storage: Option<CanonicalStorageId>,
    pub terms: Vec<AffineAddressTerm>,
    pub offset: i64,
}

/// One dereference on the way from a parameter to a pointee base.
///
/// `offset` is where the pointer was read from inside the object the step
/// starts in, and `size` is the width of that read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PointeeStep {
    pub offset: i64,
    pub size: u32,
}

/// An address relative to memory reached *through* a parameter.
///
/// `*(arg0 + 0x38)` is a pointer the function loaded, and `*(that + 0)` is an
/// address inside whatever it points to. Before this existed such an address
/// had no provenance at all: the loaded value is a fresh unknown, so every
/// access through it fell into the escaped-unknown object, and any analysis
/// that wanted to summarize it had to ask a solver to enumerate concrete
/// addresses for a pointer it had already been handed by name. The path is the
/// identity: the same parameter and the same sequence of loads reach the same
/// object, and two different paths are two objects that may alias.
///
/// A path is finite by construction. Each step is a distinct load on a
/// definition chain, and a phi only carries an expression its sources agree
/// on, so a loop that walks `p = p->next` produces no expression rather than an
/// unbounded one. The collector still bounds the length by the number of loads
/// in the function, which is the most steps any chain can have.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PointeeAddressExpression {
    /// The parameter the chain starts from.
    pub root: usize,
    pub root_storage: Option<CanonicalStorageId>,
    /// The loads taken from the parameter to the pointee base, in order.
    pub path: Vec<PointeeStep>,
    pub terms: Vec<AffineAddressTerm>,
    pub offset: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressProvenanceFacts {
    pub parameter_expressions: crate::dense::IdMap<ValueId, ParameterAddressExpression>,
    /// Addresses reached through at least one load from a parameter. Kept
    /// apart from `parameter_expressions` so that everything reading the
    /// latter keeps its meaning: a parameter expression is directly
    /// parameter-relative, a pointee expression never is.
    pub pointee_expressions: crate::dense::IdMap<ValueId, PointeeAddressExpression>,
    /// Each memory address the entry stack pointer roots, through register arithmetic only (D362).
    pub frame_expressions: crate::dense::IdMap<ValueId, FrameAddressExpression>,
    /// Each value's one base, or why it has none (ADDR, shared-analyses.md §3.2).
    provenance: crate::dense::IdMap<ValueId, Known<AddressBase, BaseRefusal>>,
    /// The frame addresses that leave ADDR's flow: a store's value, a call's operand (hole (e)).
    escapes: crate::dense::IdSet<ValueId>,
}

/// A memory address as the entry stack pointer plus an affine form; a spilled address has none.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FrameAddressExpression {
    pub terms: Vec<AffineAddressTerm>,
    pub offset: i64,
}

impl AddressProvenanceFacts {
    pub fn parameter_expression(&self, value: ValueId) -> Option<&ParameterAddressExpression> {
        self.parameter_expressions.get(value)
    }

    pub fn pointee_expression(&self, value: ValueId) -> Option<&PointeeAddressExpression> {
        self.pointee_expressions.get(value)
    }

    pub fn frame_expression(&self, value: ValueId) -> Option<&FrameAddressExpression> {
        self.frame_expressions.get(value)
    }

    /// The value's base, or why it has none; `None` only for an id outside the graph.
    pub fn provenance(&self, value: ValueId) -> Option<&Known<AddressBase, BaseRefusal>> {
        self.provenance.get(value)
    }

    /// Whether a frame address `value` may be leaves the function's own flow (hole (e)).
    pub fn escapes(&self, value: ValueId) -> bool {
        self.escapes.contains(value)
    }

    /// Every value refused, for a solve that did not settle.
    fn exhausted(graph: &SsaGraph) -> Self {
        let values =
            (0..graph.values.len()).map(|index| ValueId(u32::try_from(index).unwrap_or(u32::MAX)));
        Self {
            provenance: values
                .map(|value| (value, Known::Unknown(BaseRefusal::Exhausted)))
                .collect(),
            ..Self::default()
        }
    }

    /// The legacy views of a one-base cell, LOW(12) granted as their readers always did.
    fn project(&mut self, value: ValueId, base: &AddressBase) {
        let (terms, offset) = (base.terms.clone(), base.offset);
        match &base.origin {
            BaseOrigin::Formal { index, storage } => {
                let expression = ParameterAddressExpression {
                    parameter: *index,
                    parameter_storage: *storage,
                    terms,
                    offset,
                };
                self.parameter_expressions.insert(value, expression);
            }
            BaseOrigin::Pointee {
                root,
                root_storage,
                path,
            } => {
                let expression = PointeeAddressExpression {
                    root: *root,
                    root_storage: *root_storage,
                    path: path.clone(),
                    terms,
                    offset,
                };
                self.pointee_expressions.insert(value, expression);
            }
            BaseOrigin::Global { .. } | BaseOrigin::Frame => {}
        }
    }
}

/// Where an address comes from: one candidate base and the affine displacement from it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AddressBase {
    pub origin: BaseOrigin,
    pub terms: Vec<AffineAddressTerm>,
    pub offset: i64,
}

/// What a candidate base is (shared-analyses.md §3.2, ADDR).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseOrigin {
    /// A formal's entry value: a candidate, never proof it is a pointer.
    Formal {
        index: usize,
        storage: Option<CanonicalStorageId>,
    },
    /// What a chain of loads from a formal read.
    Pointee {
        root: usize,
        root_storage: Option<CanonicalStorageId>,
        path: Vec<PointeeStep>,
    },
    /// A literal outside LOW(12), read as the address it would be.
    Global { address: u64 },
    /// The entry stack pointer, which the convention states is an address (D362).
    Frame,
}

/// Why a value has no one base.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BaseRefusal {
    /// No base ADDR can name: a number, a callee's result, more than two candidates.
    NoBase,
    /// Two candidates and nothing to choose between them (Lemma R2; the audit's S6).
    Ambiguous(Box<[AddressBase; 2]>),
    /// A number in some run and a base in another: `{Num, r}` (engine.md, ADDR).
    Mixed,
    /// Nothing it reads settled: its block is unreached, or a cycle no definition enters.
    Unsettled,
    /// The solve moved a cell past the lattice height (`fixpoint::Exhausted`).
    Exhausted,
}

impl AddressBase {
    const fn at(origin: BaseOrigin) -> Self {
        Self {
            origin,
            terms: Vec::new(),
            offset: 0,
        }
    }

    /// The address one load further along: the value read here, as a pointer, at offset zero
    /// inside what it points to; only a formal's chain, at most `bound` loads long.
    fn dereferenced(&self, size: u32, bound: usize) -> Option<Self> {
        let step = PointeeStep {
            offset: self.offset,
            size,
        };
        let origin = match (&self.origin, self.terms.is_empty()) {
            (BaseOrigin::Formal { index, storage }, true) => BaseOrigin::Pointee {
                root: *index,
                root_storage: *storage,
                path: vec![step],
            },
            (
                BaseOrigin::Pointee {
                    root,
                    root_storage,
                    path,
                },
                true,
            ) if path.len() < bound => BaseOrigin::Pointee {
                root: *root,
                root_storage: *root_storage,
                path: path.iter().copied().chain([step]).collect(),
            },
            (
                BaseOrigin::Formal { .. }
                | BaseOrigin::Pointee { .. }
                | BaseOrigin::Global { .. }
                | BaseOrigin::Frame,
                _,
            ) => return None,
        };
        Some(Self::at(origin))
    }

    /// The same base displaced by `delta`, or `None` where a coefficient leaves `i64`.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "a sparse affine form: a few terms each, where a dense index would cost O(values) per form"
        )
    )]
    fn displaced(&self, delta: &AffineScalar) -> Option<Self> {
        let mut terms = (self.terms.iter())
            .map(|term| (term.value, i128::from(term.coefficient)))
            .collect::<BTreeMap<_, _>>();
        for (value, coefficient) in &delta.terms {
            let current = terms.entry(*value).or_default();
            *current = current.checked_add(*coefficient)?;
        }
        terms.retain(|_, coefficient| *coefficient != 0);
        Some(Self {
            origin: self.origin.clone(),
            terms: affine_terms(terms.into_iter())?,
            offset: displace(self.offset, delta.constant)?,
        })
    }
}

/// An offset moved by a displacement, where it stays an `i64`.
fn displace(offset: i64, delta: i128) -> Option<i64> {
    i64::try_from(i128::from(offset).checked_add(delta)?).ok()
}

fn affine_terms(terms: impl Iterator<Item = (ValueId, i128)>) -> Option<Vec<AffineAddressTerm>> {
    terms
        .map(|(value, coefficient)| {
            Some(AffineAddressTerm {
                value,
                coefficient: i64::try_from(coefficient).ok()?,
            })
        })
        .collect()
}

/// A candidate base's dense id within one function's solve (doc/adr-one-ir.md, F2.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct BaseId(pub(crate) u32);

/// Every candidate base one solve names, each once, numbered densely in the order first seen.
#[derive(Debug, Default)]
struct BaseUniverse {
    bases: Vec<AddressBase>,
    ids: BTreeMap<AddressBase, BaseId>,
}

impl BaseUniverse {
    /// `base`'s id, named on first sight: `O(log B)` comparisons.
    fn intern(&mut self, base: AddressBase) -> BaseId {
        if let Some(id) = self.ids.get(&base) {
            return *id;
        }
        let id = crate::dense::DenseId::from_index(self.bases.len());
        self.bases.push(base.clone());
        self.ids.insert(base, id);
        id
    }

    fn base(&self, id: BaseId) -> &AddressBase {
        &self.bases[crate::dense::DenseId::index(id)]
    }

    /// The base `id` names moved by `step`, named in turn.
    fn moved(
        &mut self,
        id: BaseId,
        step: impl FnOnce(&AddressBase) -> Option<AddressBase>,
    ) -> Option<BaseId> {
        let next = step(self.base(id))?;
        Some(self.intern(next))
    }
}

type Cell = Provenance<BaseId>;

/// A value no stated base reaches, which a sum takes as an index (the parent solve's `Not`).
const NUMBER: Cell = Provenance::number(false);

/// A sum with one candidate side: a difference, or an index scaled past one.
const NO_SIDE: Option<(Cell, Step)> = None;

/// A base moved by an operation, or `None` where it cannot be.
type Step = fn(BaseId) -> Option<BaseId>;

/// Each reached block, and each load's stores where its slot is held on every path.
type SpillReach = (BTreeSet<u64>, crate::dense::IdMap<ValueId, Vec<ValueId>>);

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "a sparse affine form: a few terms each, where a dense index would cost O(values) per form"
    )
)]
struct AffineScalar {
    terms: BTreeMap<ValueId, i128>,
    constant: i128,
}

/// A value's affine form (stratum 1): pending, the form, or none an `i128` holds.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Form {
    Pending,
    Affine(AffineScalar),
    Opaque,
}

/// A spill slot and the width stored there: a read of another width is a lane or more than the
/// stored value, never the address it held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SpillSlotKey {
    root: StackAddressRoot,
    space: SpaceId,
    width: u32,
}

impl Ord for SpillSlotKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.root
            .cmp(&other.root)
            .then_with(|| {
                crate::semantic::memory_space_order(self.space)
                    .cmp(&crate::semantic::memory_space_order(other.space))
            })
            .then_with(|| self.width.cmp(&other.width))
    }
}

impl PartialOrd for SpillSlotKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// The stores each slot may hold on entry: a slot every reached path stores, with every store
/// that reaches it. The join keeps the slots both hold and unites their stores.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "the few stores that reach one slot, sorted for a deterministic join"
    )
)]
struct Spills(BTreeMap<SpillSlotKey, BTreeSet<ValueId>>);

impl crate::fixpoint::Join for Spills {
    fn join(&mut self, other: &Self) -> bool {
        let before = self.clone();
        self.0.retain(|slot, _| other.0.contains_key(slot));
        for (slot, stores) in &mut self.0 {
            stores.extend(other.0.get(slot).into_iter().flatten().copied());
        }
        *self != before
    }
}

impl AffineScalar {
    fn constant(value: i64) -> Self {
        Self {
            terms: BTreeMap::new(),
            constant: i128::from(value),
        }
    }

    fn term(value: ValueId) -> Self {
        Self {
            terms: BTreeMap::from([(value, 1)]),
            constant: 0,
        }
    }

    fn combine(mut self, other: Self, sign: i128) -> Option<Self> {
        self.constant = self
            .constant
            .checked_add(other.constant.checked_mul(sign)?)?;
        for (value, coefficient) in other.terms {
            let delta = coefficient.checked_mul(sign)?;
            let coefficient = self.terms.entry(value).or_default();
            *coefficient = coefficient.checked_add(delta)?;
        }
        self.terms.retain(|_, coefficient| *coefficient != 0);
        Some(self)
    }

    fn scale(mut self, factor: i128) -> Option<Self> {
        self.constant = self.constant.checked_mul(factor)?;
        for coefficient in self.terms.values_mut() {
            *coefficient = coefficient.checked_mul(factor)?;
        }
        self.terms.retain(|_, coefficient| *coefficient != 0);
        Some(self)
    }
}

/// LOW(12): no object is mapped within 4 KiB of address zero (`Premise::LowUnmapped`).
const LOW_UNMAPPED: i64 = 4096;

struct AddressCollector<'a> {
    function: crate::semantic::BuildFacts<'a>,
    prep: Option<&'a crate::DecompilePrepFacts>,
    graph: &'a SsaGraph,
    views: Option<&'a ValueViews<ValueId>>,
    /// The formals' entry values, each its own base.
    seeds: crate::dense::IdMap<ValueId, AddressBase>,
    /// Bounds a pointee path: each step is a distinct load on a definition chain.
    load_count: usize,
    stack_pointer: Option<CanonicalStorageId>,
    frame: Option<&'a crate::semantic::FramePoints>,
    entry_places: BTreeMap<StackAddressRoot, Option<i64>>,
    /// The bases stratum 3 names; a transfer borrows it only for one step.
    universe: std::cell::RefCell<BaseUniverse>,
}

/// What strata 1 and the spill walk settled, which stratum 3 reads.
struct Settled<'a> {
    defs: crate::dense::IdMap<ValueId, Def<'a>>,
    forms: crate::dense::IdMap<ValueId, Form>,
    frames: crate::dense::IdMap<ValueId, AddressBase>,
    reached: BTreeSet<u64>,
    reach: crate::dense::IdMap<ValueId, Vec<ValueId>>,
}

/// One instruction's operation and output, as the strata read it.
struct Def<'a> {
    inst: &'a crate::graph::GraphInst,
    block: u64,
}

impl<'a> AddressCollector<'a> {
    fn new(
        function: crate::semantic::BuildFacts<'a>,
        prep: Option<&'a crate::DecompilePrepFacts>,
        frame: Option<&'a crate::semantic::FramePoints>,
        graph: &'a SsaGraph,
    ) -> Self {
        let mut seeds = crate::dense::IdMap::default();
        // Every formal, a narrow one too: its storage is the value's own (D669).
        for (value, parameter) in prep.into_iter().flat_map(|prep| {
            (prep.formal_parameter_bases.iter()).chain(prep.formal_parameters.iter())
        }) {
            seeds.get_or_insert_with(value, || {
                AddressBase::at(BaseOrigin::Formal {
                    index: *parameter,
                    storage: graph.value(value).and_then(|value| value.canonical_storage),
                })
            });
        }
        let load_count = (graph.insts.iter())
            .filter(|inst| match &inst.payload {
                InstPayload::Op(op) => matches!(
                    op.semantics().memory.placed(),
                    Ok(crate::MemoryEffect::Cell(cell)) if cell.read.happens()
                ),
                InstPayload::Phi { .. } => false,
            })
            .count();
        Self {
            function,
            prep,
            graph,
            views: prep.map(|prep| &prep.views),
            seeds,
            load_count,
            stack_pointer: function.stack_pointer_carrier(),
            entry_places: frame.map_or_else(BTreeMap::new, |_| entry_places(prep, graph)),
            frame,
            universe: std::cell::RefCell::default(),
        }
    }

    /// Strata 1 and 3 of ADDR (shared-analyses.md §3.2): each value's affine form, then its
    /// bases through spills, each on `fixpoint::sparse`; `O((V + E) · height · log V)`.
    fn collect(self) -> AddressProvenanceFacts {
        let defs = self.definitions();
        let order = self.order(&defs);
        let Ok(forms) = self.forms(&order, &defs) else {
            return AddressProvenanceFacts::exhausted(self.graph);
        };
        let Ok((reached, reach)) = self.spill_reach() else {
            return AddressProvenanceFacts::exhausted(self.graph);
        };
        let settled = Settled {
            frames: self.frame_bases(&order, &forms),
            defs,
            forms,
            reached,
            reach,
        };
        let Ok(cells) = self.cells(&order, &settled) else {
            return AddressProvenanceFacts::exhausted(self.graph);
        };
        let universe = self.universe.take();
        let mut facts = AddressProvenanceFacts {
            frame_expressions: self.frame_expressions(&settled.forms),
            escapes: self.escapes(&settled.reached, &cells, &universe),
            ..AddressProvenanceFacts::default()
        };
        for &value in &order {
            let Some(cell) = cells.get(value) else {
                continue;
            };
            if let Cell::Bases {
                set: BaseSet::One(base),
                num: false,
                ..
            } = cell
            {
                facts.project(value, universe.base(*base));
            }
            facts.provenance.insert(value, known(*cell, &universe));
        }
        facts
    }

    /// Each defined value's instruction and block.
    fn definitions(&self) -> crate::dense::IdMap<ValueId, Def<'a>> {
        let mut defs = crate::dense::IdMap::new(self.graph.values.len());
        let insts = (self.function.block_addrs().iter())
            .flat_map(|&block| self.block_insts(block).map(move |inst| (inst, block)));
        for (inst, block) in insts {
            if let Some(output) = inst.output {
                defs.insert(output, Def { inst, block });
            }
        }
        defs
    }

    /// Every value in definition order: the undefined ones (entry values, literals) first.
    fn order(&self, defs: &crate::dense::IdMap<ValueId, Def<'a>>) -> Vec<ValueId> {
        let leaves = (0..self.graph.values.len())
            .map(|index| ValueId(u32::try_from(index).unwrap_or(u32::MAX)))
            .filter(|value| defs.get(*value).is_none());
        let defined = (self.function.block_addrs().iter())
            .flat_map(|block| self.block_insts(*block))
            .filter_map(|inst| inst.output);
        leaves.chain(defined).collect()
    }

    /// Who reads each value: its operands' readers, its view root's, and `extra`'s.
    fn readers(
        &self,
        order: &[ValueId],
        defs: &crate::dense::IdMap<ValueId, Def<'a>>,
        extra: impl Iterator<Item = (ValueId, ValueId)>,
    ) -> crate::dense::Csr<ValueId, ValueId> {
        let pairs = order.iter().flat_map(|&value| {
            let inputs = defs.get(value).map(|def| self.graph.inputs(def.inst.id));
            let root = Some(self.same_integer_root(value)).filter(|root| *root != value);
            (inputs.into_iter().flatten().copied())
                .chain(root)
                .map(move |input| (input, value))
        });
        crate::dense::Csr::from_pairs(self.graph.values.len(), pairs.chain(extra))
    }

    /// Stratum 1: each value's affine form over the values it cannot see through.
    fn forms(
        &self,
        order: &[ValueId],
        defs: &crate::dense::IdMap<ValueId, Def<'a>>,
    ) -> Result<crate::dense::IdMap<ValueId, Form>, crate::fixpoint::Exhausted> {
        let readers = self.readers(order, defs, std::iter::empty());
        crate::fixpoint::sparse(
            "address-forms",
            2,
            order,
            &readers,
            Form::Pending,
            |value, forms| self.form(value, defs, forms),
        )
    }

    fn form(
        &self,
        value: ValueId,
        defs: &crate::dense::IdMap<ValueId, Def<'a>>,
        forms: &crate::dense::IdMap<ValueId, Form>,
    ) -> Form {
        let var = self.graph.var(value);
        if let Some(constant) = signed_constant(var) {
            return Form::Affine(AffineScalar::constant(constant));
        }
        // The same integer as its root: the root's form where the widths agree, and where the
        // root was widened, its unsigned value as one term (the module's note).
        let root = self.same_integer_root(value);
        if root != value {
            return match self.graph.var(root).size == var.size {
                true => forms.get(root).cloned().unwrap_or(Form::Opaque),
                false => Form::Affine(AffineScalar::term(root)),
            };
        }
        let term = Form::Affine(AffineScalar::term(value));
        let Some(InstPayload::Op(op)) = defs.get(value).map(|def| &def.inst.payload) else {
            return term;
        };
        let read = |operand: &ValueId| match forms.get(*operand) {
            Some(Form::Affine(form)) => Ok(form.clone()),
            Some(Form::Pending) => Err(Form::Pending),
            Some(Form::Opaque) | None => Err(Form::Opaque),
        };
        let affine = |form: Option<AffineScalar>| form.map_or(Form::Opaque, Form::Affine);
        let solved = match op.semantics().value {
            ValueFlow::Negation(src) => read(src).map(|src| affine(src.scale(-1))),
            ValueFlow::Sum { a, b, scale } => read(a).and_then(|a| {
                read(b).map(|b| affine(b.scale(i128::from(scale)).and_then(|b| a.combine(b, 1))))
            }),
            ValueFlow::Difference { a, b, scale } => read(a).and_then(|a| {
                read(b).map(|b| affine(b.scale(i128::from(scale)).and_then(|b| a.combine(b, -1))))
            }),
            ValueFlow::Product { a, b } => read(a).and_then(|a| {
                read(b).map(|b| match (a.terms.is_empty(), b.terms.is_empty()) {
                    (true, _) => affine(b.scale(a.constant)),
                    (false, true) => affine(a.scale(b.constant)),
                    (false, false) => Form::Opaque,
                })
            }),
            ValueFlow::Shift { a, b } => read(b).and_then(|shift| {
                let factor = (u32::try_from(shift.constant).ok())
                    .filter(|_| shift.terms.is_empty())
                    .and_then(|shift| 1i128.checked_shl(shift));
                read(a).map(|a| affine(factor.and_then(|factor| a.scale(factor))))
            }),
            ValueFlow::None
            | ValueFlow::Copy(_)
            | ValueFlow::Restored(_)
            | ValueFlow::Resize { .. }
            | ValueFlow::Choice(_)
            | ValueFlow::Either { .. }
            | ValueFlow::Mask { .. }
            | ValueFlow::Arithmetic
            | ValueFlow::Test
            | ValueFlow::Fragment
            | ValueFlow::Loaded
            | ValueFlow::Opaque => Ok(term),
        };
        solved.unwrap_or_else(|form| form)
    }

    /// The frame base stratum 1 states: a form with the entry stack pointer once, at
    /// coefficient one, beside terms an `i64` holds.
    fn frame_base(&self, form: &Form) -> Option<AddressBase> {
        let (Some(stack_pointer), Form::Affine(form)) = (self.stack_pointer, form) else {
            return None;
        };
        let entry = |value: &ValueId| self.graph.entry_storage(*value) == Some(stack_pointer);
        let mut roots = form.terms.iter().filter(|(value, _)| entry(value));
        let (Some((root, &1)), None) = (roots.next(), roots.next()) else {
            return None;
        };
        let rest = (form.terms.iter()).filter(|(value, _)| *value != root);
        Some(AddressBase {
            origin: BaseOrigin::Frame,
            terms: affine_terms(rest.map(|(value, coefficient)| (*value, *coefficient)))?,
            offset: i64::try_from(form.constant).ok()?,
        })
    }

    fn frame_bases(
        &self,
        order: &[ValueId],
        forms: &crate::dense::IdMap<ValueId, Form>,
    ) -> crate::dense::IdMap<ValueId, AddressBase> {
        (order.iter())
            .filter_map(|&value| Some((value, self.frame_base(forms.get(value)?)?)))
            .collect()
    }

    /// Each memory address the entry stack pointer roots in stratum 1 (D362): a spilled
    /// address has none here; its frame base is stratum 3's.
    fn frame_expressions(
        &self,
        forms: &crate::dense::IdMap<ValueId, Form>,
    ) -> crate::dense::IdMap<ValueId, FrameAddressExpression> {
        let mut frames = crate::dense::IdMap::default();
        for inst in self.graph.insts.iter() {
            let InstPayload::Op(op) = &inst.payload else {
                continue;
            };
            let address = match op.semantics().memory.placed() {
                Ok(crate::MemoryEffect::Cell(cell))
                    if cell.space == SpaceId::Ram && cell.is_plain() =>
                {
                    *cell.addr
                }
                Ok(_) | Err(_) => continue,
            };
            if let Some(base) = forms.get(address).and_then(|form| self.frame_base(form)) {
                frames.insert(
                    address,
                    FrameAddressExpression {
                        terms: base.terms,
                        offset: base.offset,
                    },
                );
            }
        }
        frames
    }

    /// Each reached block, on `fixpoint::forward`, and each load's stores where every path stores
    /// its slot; a state only loses slots and gains their own stores: `2 · stores` moves.
    fn spill_reach(&self) -> Result<SpillReach, crate::fixpoint::Exhausted> {
        let stores = (self.graph.insts.iter())
            .filter(|inst| match &inst.payload {
                InstPayload::Op(op) => matches!(
                    op.semantics().memory.placed(),
                    Ok(crate::MemoryEffect::Cell(cell)) if cell.write.happens()
                ),
                InstPayload::Phi { .. } => false,
            })
            .count();
        let solution = crate::fixpoint::forward(
            self.function.function(),
            "address-spills",
            stores.saturating_mul(2).saturating_add(1),
            Spills::default(),
            |block, entry| self.spill_block(block, entry, |_, _| {}),
        )?;
        let mut reach = crate::dense::IdMap::new(self.graph.values.len());
        for (block, entry) in &solution.entry {
            self.spill_block(*block, entry, |load, stores| {
                reach.insert(load, stores.iter().copied().collect());
            });
        }
        Ok((solution.entry.into_keys().collect(), reach))
    }

    /// One block's spill transfer; `held` sees each load whose slot every path stores.
    fn spill_block(
        &self,
        block: u64,
        entry: &Spills,
        mut held: impl FnMut(ValueId, &BTreeSet<ValueId>),
    ) -> Spills {
        let mut state = entry.clone();
        for inst in self.block_insts(block) {
            let InstPayload::Op(op) = &inst.payload else {
                continue;
            };
            let semantics = op.semantics();
            if let Some((dst, slot)) = self.reload(&semantics)
                && let Some(stores) = state.0.get(&slot)
            {
                held(dst, stores);
            }
            self.written(&semantics, &mut state);
        }
        state
    }

    /// The value a plain or linked load reads and the spill slot it reads it from.
    fn reload(
        &self,
        semantics: &crate::OpSemantics<'_, ValueId>,
    ) -> Option<(ValueId, SpillSlotKey)> {
        let Ok(crate::MemoryEffect::Cell(cell)) = semantics.memory.placed() else {
            return None;
        };
        let dst = *cell.read.exactly()?;
        let plain = matches!(cell.discipline, Discipline::Plain | Discipline::Linked(_));
        let root = self.stack_root(*cell.addr).filter(|_| plain)?;
        let width = self.graph.var(dst).size;
        let space = cell.space;
        Some((dst, SpillSlotKey { root, space, width }))
    }

    /// What an operation writes, taken from the slots: a call, user operation or other write keeps
    /// only the slots the frame walk proves it leaves alone (doc/adr-memory-places.md, D738).
    fn written(&self, semantics: &crate::OpSemantics<'_, ValueId>, stack: &mut Spills) {
        match semantics.memory.placed() {
            Ok(crate::MemoryEffect::Cell(cell)) => {
                // A guarded, conditional or computed write states no slot's value, only replaces
                // what it may overlap.
                match (cell.write.exactly(), cell.write.happens()) {
                    (Some(val), true) if cell.is_plain() => {
                        self.store(cell.space, *cell.addr, *val, stack);
                    }
                    (_, true) => {
                        let width = self.graph.var(*cell.width).size;
                        _ = self.overwrite(cell.space, *cell.addr, width, stack);
                    }
                    (_, false) => {}
                }
            }
            // A write its operands bound by no width may reach any slot of its space.
            Ok(crate::MemoryEffect::Block(block)) => {
                if block.kind.writes_memory() {
                    stack.0.retain(|slot, _| slot.space != block.space);
                }
            }
            Ok(crate::MemoryEffect::None | crate::MemoryEffect::Order(_)) => {}
            // An effect the op cannot place keeps only the slots the frame walk proves unwritten.
            Err(_) => stack.0.retain(|slot, _| self.unwritten(slot)),
        }
    }

    /// Whether the frame walk proves no call or escaped address writes `slot`'s bytes. `O(log)`.
    fn unwritten(&self, slot: &SpillSlotKey) -> bool {
        let place = self.entry_places.get(&slot.root).copied().flatten();
        let frame = self.frame.zip(place).filter(|_| slot.space == SpaceId::Ram);
        frame.is_some_and(|(frame, place)| frame.unwritten(place, slot.width))
    }

    /// A definite store replaces what every slot it may overlap held and leaves its slot the
    /// stored value (D731).
    fn store(&self, space: SpaceId, addr: ValueId, val: ValueId, stack: &mut Spills) {
        let width = self.graph.var(val).size;
        if let Some(root) = self.overwrite(space, addr, width, stack) {
            let slot = SpillSlotKey { root, space, width };
            stack.0.insert(slot, BTreeSet::from([val]));
        }
    }

    /// Drop every slot a write of `width` bytes at `addr` may overlap (any, unplaced or from
    /// another base); the root it writes at, where one places it (D731).
    fn overwrite(
        &self,
        space: SpaceId,
        addr: ValueId,
        width: u32,
        stack: &mut Spills,
    ) -> Option<StackAddressRoot> {
        let Some(root) = self.stack_root(addr) else {
            stack.0.retain(|slot, _| slot.space != space);
            return None;
        };
        stack.0.retain(|slot, _| {
            slot.space != space
                || (slot.root.base == root.base
                    && !overlap((slot.root.offset, slot.width), (root.offset, width)))
        });
        Some(root)
    }

    /// Stratum 3: every value's bases, the formals and stratum 1's frame bases fixed, through
    /// arithmetic, merges and spills.
    fn cells(
        &self,
        order: &[ValueId],
        settled: &Settled<'a>,
    ) -> Result<crate::dense::IdMap<ValueId, Cell>, crate::fixpoint::Exhausted> {
        let spilled = (settled.reach.iter())
            .flat_map(|(load, stores)| stores.iter().map(move |store| (*store, load)));
        let readers = self.readers(order, &settled.defs, spilled);
        crate::fixpoint::sparse(
            "address-provenance",
            provenance::HEIGHT,
            order,
            &readers,
            Cell::Pending,
            |value, cells| {
                if let Some(base) = self.seeds.get(value).or_else(|| settled.frames.get(value)) {
                    return Cell::one(self.universe.borrow_mut().intern(base.clone()));
                }
                match settled.defs.get(value) {
                    Some(def) if settled.reached.contains(&def.block) => {
                        self.cell(value, def, settled, cells)
                    }
                    Some(_) => Cell::Pending,
                    None => self.literal(value),
                }
            },
        )
    }

    /// An undefined value: a literal outside LOW(12) is a global candidate and one inside it a
    /// number on that premise; an entry value no formal seeded has no stated base.
    fn literal(&self, value: ValueId) -> Cell {
        match signed_constant(self.graph.var(value)) {
            Some(constant) if constant.unsigned_abs() >= LOW_UNMAPPED.unsigned_abs() => Cell::one(
                self.universe
                    .borrow_mut()
                    .intern(AddressBase::at(BaseOrigin::Global {
                        address: constant.cast_unsigned(),
                    })),
            ),
            Some(_) => Provenance::number(true),
            None => NUMBER,
        }
    }

    fn cell(
        &self,
        value: ValueId,
        def: &Def<'a>,
        settled: &Settled<'a>,
        cells: &crate::dense::IdMap<ValueId, Cell>,
    ) -> Cell {
        let universe = &self.universe;
        let (forms, reach) = (&settled.forms, &settled.reach);
        let read = |operand: &ValueId| cells.get(*operand).copied().unwrap_or(NUMBER);
        let join = |sources: &mut dyn Iterator<Item = &ValueId>| {
            sources.fold(Cell::Pending, |held, source| held.join(read(source)))
        };
        let displaced = |delta| displaced(universe, delta);
        let op = match &def.inst.payload {
            InstPayload::Phi { .. } => return join(&mut self.graph.inputs(def.inst.id).iter()),
            InstPayload::Op(op) => op,
        };
        let semantics = op.semantics();
        match semantics.value {
            // A copy, a same-width cast or a zero extension of a full-width root is its root's
            // address, where the view says so; any other resize is a scalar (the module's note).
            ValueFlow::Resize {
                extend: Extension::Sign,
                ..
            } => NUMBER,
            ValueFlow::Copy(_) | ValueFlow::Restored(_) | ValueFlow::Resize { .. } => {
                let root = self.same_integer_root(value);
                match root != value {
                    true => read(&root),
                    false => NUMBER,
                }
            }
            ValueFlow::Choice(sources) => join(&mut sources.iter()),
            ValueFlow::Either { a, b } => join(&mut [a, b].into_iter()),
            ValueFlow::Sum { a, b, scale: 1 } => {
                let (by_b, by_a) = (affine(forms, *b), affine(forms, *a));
                let (by_b, by_a) = (displaced(by_b.as_ref()), displaced(by_a.as_ref()));
                Cell::sum((read(a), by_b), Some((read(b), by_a)))
            }
            // A scaled addend is an index, never a base.
            ValueFlow::Sum { a, b, scale } => {
                let index = (affine(forms, *b)).and_then(|form| form.scale(i128::from(scale)));
                Cell::sum((read(a), displaced(index.as_ref())), NO_SIDE)
            }
            ValueFlow::Difference { a, b, scale } => {
                let delta = (affine(forms, *b)).and_then(|form| form.scale(-i128::from(scale)));
                // A scaled subtrahend is an index: never a base, so only a number to `a`.
                let b = if scale == 1 { read(b) } else { NUMBER };
                Cell::difference((read(a), displaced(delta.as_ref())), b)
            }
            ValueFlow::Loaded => match semantics.memory.placed() {
                Ok(crate::MemoryEffect::Cell(cell)) => match cell.discipline {
                    Discipline::Plain | Discipline::Linked(_) => {
                        let width = self.graph.var(value).size;
                        match (reach.get(value), cell.space) {
                            (Some(stores), _) => join(&mut stores.iter()),
                            (None, SpaceId::Ram) => read(cell.addr).through(|base| {
                                (universe.borrow_mut())
                                    .moved(base, |base| base.dereferenced(width, self.load_count))
                            }),
                            (None, _) => NUMBER,
                        }
                    }
                    // Where its guard fails it reads nothing; an atomic's result is the
                    // cell's, which no row states.
                    Discipline::Guarded { .. }
                    | Discipline::Conditional { .. }
                    | Discipline::Atomic(_) => NUMBER,
                },
                Ok(_) | Err(_) => NUMBER,
            },
            // X23: a mask, product or shift is a number to ADDR; the kind is VK1b's.
            ValueFlow::None
            | ValueFlow::Mask { .. }
            | ValueFlow::Product { .. }
            | ValueFlow::Shift { .. }
            | ValueFlow::Negation(_)
            | ValueFlow::Arithmetic
            | ValueFlow::Test
            | ValueFlow::Fragment
            | ValueFlow::Opaque => NUMBER,
        }
    }

    /// The values with a frame candidate that leave ADDR's flow (shared-analyses.md, hole (e)):
    /// any operand but one a tracked flow or a placed access's address reads.
    fn escapes(
        &self,
        reached: &BTreeSet<u64>,
        cells: &crate::dense::IdMap<ValueId, Cell>,
        universe: &BaseUniverse,
    ) -> crate::dense::IdSet<ValueId> {
        let framed = |value: &ValueId| match cells.get(*value) {
            Some(Cell::Bases { set, .. }) => match *set {
                BaseSet::Empty => false,
                BaseSet::One(a) => universe.base(a).origin == BaseOrigin::Frame,
                BaseSet::Two(a, b) => [a, b]
                    .into_iter()
                    .any(|base| universe.base(base).origin == BaseOrigin::Frame),
            },
            Some(Cell::Pending | Cell::Not) | None => false,
        };
        let insts = (reached.iter()).flat_map(|&block| self.block_insts(block));
        insts
            .flat_map(|inst| self.leaving(inst))
            .filter(|input| framed(input))
            .collect()
    }

    /// The operands an instruction carries out of ADDR's flow: all but its placed address, unless
    /// ADDR follows the op, it compares, or it is a call reading the stack pointer (its call base).
    fn leaving(&self, inst: &'a crate::graph::GraphInst) -> impl Iterator<Item = ValueId> + 'a {
        let InstPayload::Op(op) = &inst.payload else {
            return None.into_iter().flatten();
        };
        let semantics = op.semantics();
        let followed = match semantics.value {
            ValueFlow::Copy(_)
            | ValueFlow::Resize { .. }
            | ValueFlow::Choice(_)
            | ValueFlow::Either { .. }
            | ValueFlow::Sum { .. }
            | ValueFlow::Difference { .. }
            | ValueFlow::Test => true,
            ValueFlow::None
            | ValueFlow::Restored(_)
            | ValueFlow::Mask { .. }
            | ValueFlow::Product { .. }
            | ValueFlow::Shift { .. }
            | ValueFlow::Negation(_)
            | ValueFlow::Arithmetic
            | ValueFlow::Fragment
            | ValueFlow::Loaded
            | ValueFlow::Opaque => false,
        };
        if followed || matches!(op, SSAOp::CallUse { .. }) && self.reads_stack_pointer(inst) {
            return None.into_iter().flatten();
        }
        let address = match semantics.memory.placed() {
            Ok(crate::MemoryEffect::Cell(cell)) => Some(*cell.addr),
            Ok(_) | Err(_) => None,
        };
        let inputs = self.graph.inputs(inst.id).iter().copied();
        Some(inputs.filter(move |input| Some(*input) != address))
            .into_iter()
            .flatten()
    }

    fn reads_stack_pointer(&self, inst: &crate::graph::GraphInst) -> bool {
        let storage = |value: &ValueId| {
            self.graph
                .value(*value)
                .and_then(|value| value.canonical_storage)
        };
        self.stack_pointer.is_some()
            && self
                .graph
                .inputs(inst.id)
                .iter()
                .all(|input| storage(input) == self.stack_pointer)
    }

    /// The instructions of the block at `addr`, phis first, in order.
    fn block_insts(&self, addr: u64) -> impl Iterator<Item = &'a crate::graph::GraphInst> + 'a {
        let graph = self.graph;
        graph
            .block_id_for_addr(addr)
            .and_then(|block| graph.blocks.get(block.0 as usize))
            .into_iter()
            .flat_map(move |block| block.insts.iter().filter_map(move |inst| graph.inst(*inst)))
    }

    /// The same integer root `value` has, by the view.
    fn same_integer_root(&self, value: ValueId) -> ValueId {
        match self.views {
            Some(views) => views.same_integer_root(value),
            None => value,
        }
    }

    fn stack_root(&self, value: ValueId) -> Option<StackAddressRoot> {
        crate::semantic::resolve_stack_root(self.prep, value)
    }
}

/// A value's settled affine form, where stratum 1 has one.
/// A step that displaces a base by `delta`, naming the base it forms.
fn displaced<'u>(
    universe: &'u std::cell::RefCell<BaseUniverse>,
    delta: Option<&'u AffineScalar>,
) -> impl Fn(BaseId) -> Option<BaseId> + 'u {
    move |base| (universe.borrow_mut()).moved(base, |base| base.displaced(delta?))
}

fn affine(forms: &crate::dense::IdMap<ValueId, Form>, value: ValueId) -> Option<AffineScalar> {
    match forms.get(value) {
        Some(Form::Affine(form)) => Some(form.clone()),
        Some(Form::Pending | Form::Opaque) | None => None,
    }
}

/// The contract a settled cell reads as: one base, stated or resting on LOW(12), or why none.
/// Two candidates are spelled in base order, never in the solve's naming order.
fn known(cell: Cell, universe: &BaseUniverse) -> Known<AddressBase, BaseRefusal> {
    match cell {
        Cell::Bases { set, num, low } => match (set, num, low) {
            (BaseSet::One(base), false, false) => {
                Known::stated(universe.base(base).clone(), Evidenced::DECODED)
            }
            (BaseSet::One(base), false, true) => Known::assumed(
                universe.base(base).clone(),
                Basis::Decoded,
                Premise::LowUnmapped,
            ),
            (BaseSet::Two(a, b), false, _) => {
                let (a, b) = (universe.base(a), universe.base(b));
                let pair = [a.min(b).clone(), a.max(b).clone()];
                Known::Unknown(BaseRefusal::Ambiguous(Box::new(pair)))
            }
            (BaseSet::One(_) | BaseSet::Two(..), true, _) => Known::Unknown(BaseRefusal::Mixed),
            (BaseSet::Empty, _, _) => Known::Unknown(BaseRefusal::NoBase),
        },
        Cell::Pending => Known::Unknown(BaseRefusal::Unsettled),
        Cell::Not => Known::Unknown(BaseRefusal::NoBase),
    }
}

fn signed_constant(var: &SSAVar) -> Option<i64> {
    let value = var.constant_bits()?;
    let bits = var.size.saturating_mul(8).min(64);
    if bits == 0 || bits == 64 {
        return Some(value as i64);
    }
    let sign = 1u64.checked_shl(bits - 1)?;
    let mask = 1u64.checked_shl(bits)?.wrapping_sub(1);
    let value = value & mask;
    Some(if value & sign == 0 {
        value as i64
    } else {
        (value | !mask) as i64
    })
}

pub(crate) fn collect_address_provenance(
    build: crate::semantic::BuildFacts<'_>,
    prep: Option<&crate::DecompilePrepFacts>,
    frame: Option<&crate::semantic::FramePoints>,
    graph: &SsaGraph,
) -> AddressProvenanceFacts {
    AddressCollector::new(build, prep, frame, graph).collect()
}

/// Each RAM store's slot root with the entry-stack place its address has, `None` where two stores
/// at one root disagree or one has none. `O(stores x log roots)`.
fn entry_places(
    prep: Option<&crate::DecompilePrepFacts>,
    graph: &SsaGraph,
) -> BTreeMap<StackAddressRoot, Option<i64>> {
    let mut places = BTreeMap::new();
    for inst in &graph.insts {
        let InstPayload::Op(SSAOp::Store {
            space: SpaceId::Ram,
            addr,
            ..
        }) = inst.payload
        else {
            continue;
        };
        let Some(root) = crate::semantic::resolve_stack_root(prep, addr) else {
            continue;
        };
        let entry = crate::semantic::resolve_entry_stack_root(prep, addr);
        let place = entry.filter(|entry| entry.base == StackAddressBase::StackPointer);
        let place = place.map(|entry| entry.offset);
        places
            .entry(root)
            .and_modify(|held: &mut Option<i64>| *held = held.filter(|held| Some(*held) == place))
            .or_insert(place);
    }
    places
}

/// Whether two `(offset, width)` byte intervals share a byte.
fn overlap((a, a_width): (i64, u32), (b, b_width): (i64, u32)) -> bool {
    let (a, b) = (i128::from(a), i128::from(b));
    a < b + i128::from(b_width) && b < a + i128::from(a_width)
}

#[cfg(kani)]
mod kani_proofs {
    //! ADDR's offset transfers against the machine's arithmetic (`r2il::eval`), one byte wide.
    use r2il::eval::{Operation, Word, apply};

    use super::displace;

    fn word(bits: u8) -> Word {
        Word::new(u128::from(bits), 1).expect("one byte")
    }

    /// T4 and T4': a base at `offset`, displaced by `index · scale` up or down, is the address
    /// the machine computes, modulo the width.
    #[kani::proof]
    fn a_displaced_offset_is_the_machine_sum() {
        let (base, offset) = (kani::any::<u8>(), kani::any::<i8>());
        let (index, scale, up) = (kani::any::<u8>(), kani::any::<u8>(), kani::any::<bool>());
        let address = word(base.wrapping_add(offset.cast_unsigned()));
        let scaled = apply(Operation::Mult, &[word(index), word(scale)], 1).expect("mult");
        let operation = if up { Operation::Add } else { Operation::Sub };
        let machine = apply(operation, &[address, word(scaled as u8)], 1).expect("sum");
        let delta = i128::from(index) * i128::from(scale) * if up { 1 } else { -1 };
        let moved = displace(i64::from(offset), delta).expect("in i64");
        assert_eq!(machine, u128::from(base.wrapping_add(moved as u8)));
    }
}

#[cfg(test)]
mod tests {
    use super::{BaseOrigin, BaseRefusal, overlap};
    use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, SpaceId, Varnode};
    use r2source::Known;

    use crate::{
        CanonicalStorageId, CanonicalStorageSpace, ObjectKind, PointeeStep, RelativeMemoryAddress,
        SSAOp, SourceAbiParameterSpec, SourceFunctionInterface, SourceFunctionReturn,
        SourceStackSlotSpec, SsaArtifact, StackAddressBase,
    };

    fn aarch64_two_arg_arch() -> crate::Arch {
        crate::Arch::new(aarch64_two_arg_arch_spec())
    }

    fn aarch64_two_arg_arch_spec() -> ArchSpec {
        let mut arch = ArchSpec::new("aarch64");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("x0", 0, 8));
        arch.add_register(RegisterDef::new("w0", 0, 4));
        arch.add_register(RegisterDef::new("x1", 8, 8));
        arch.add_register(RegisterDef::new("w1", 8, 4));
        arch.add_register(RegisterDef::new("sp", 16, 8));
        arch
    }

    fn exact_parameter_interface(
        revision: &[u8],
        parameter_count: usize,
    ) -> SourceFunctionInterface {
        SourceFunctionInterface::new_exact(
            revision.to_vec(),
            r2source::ConventionId::Aapcs64,
            (0..parameter_count).map(|index| {
                SourceAbiParameterSpec::new(
                    index as u32,
                    CanonicalStorageId {
                        space: CanonicalStorageSpace::Register,
                        offset: (index as u64) * 8,
                        size: 8,
                    },
                    crate::SourceSlot::integer(index as u32),
                )
            }),
            SourceFunctionReturn::Void,
            [],
        )
        .expect("valid exact parameter interface")
    }

    #[test]
    fn context_free_parameter_spill_does_not_invent_a_stack_root() {
        let arch = aarch64_two_arg_arch();
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntSub {
            dst: Varnode::unique(0x10, 8),
            a: Varnode::register(16, 8),
            b: Varnode::constant(8, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
            val: Varnode::register(0, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x20, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
        });
        block.push(R2ILOp::IntMult {
            dst: Varnode::unique(0x30, 8),
            a: Varnode::register(8, 8),
            b: Varnode::constant(40, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x40, 8),
            a: Varnode::unique(0x20, 8),
            b: Varnode::unique(0x30, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x50, 8),
            a: Varnode::unique(0x40, 8),
            b: Varnode::constant(16, 8),
        });
        let artifact = SsaArtifact::for_symbolic(&[block], Some(&arch)).expect("artifact");
        let value = artifact
            .graph()
            .values
            .iter()
            .find(|value| value.var.name().starts_with("tmp:1000:50"))
            .expect("address value");
        assert!(
            artifact
                .addresses()
                .parameter_expression(value.id)
                .is_none()
        );
    }

    fn value_starting(artifact: &SsaArtifact, name: &str) -> crate::ValueId {
        (artifact.graph().values.iter())
            .find(|value| value.var.name().starts_with(name))
            .map(|value| value.id)
            .expect(name)
    }

    /// `x0 - x1` leaves no base (T4'), and `x0 + x1` is two candidates, neither on the frame, so
    /// storing it to the frame escapes no frame object.
    #[test]
    fn a_formal_minus_a_formal_is_no_base_and_two_formals_are_no_frame() {
        let arch = aarch64_two_arg_arch();
        let interface = exact_parameter_interface(b"formal-difference", 2);
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntSub {
            dst: Varnode::unique(0x10, 8),
            a: Varnode::register(0, 8),
            b: Varnode::register(8, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x20, 8),
            a: Varnode::register(0, 8),
            b: Varnode::register(8, 8),
        });
        block.push(R2ILOp::IntSub {
            dst: Varnode::unique(0x30, 8),
            a: Varnode::register(16, 8),
            b: Varnode::constant(8, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x30, 8),
            val: Varnode::unique(0x20, 8),
        });
        let artifact = SsaArtifact::for_symbolic_with_interface(&[block], Some(&arch), interface)
            .expect("artifact");
        let addresses = artifact.addresses();
        let difference = value_starting(&artifact, "tmp:1000:10");
        assert_eq!(
            addresses.provenance(difference),
            Some(&Known::Unknown(BaseRefusal::NoBase))
        );
        let sum = value_starting(&artifact, "tmp:1000:20");
        assert!(
            matches!(
                addresses.provenance(sum),
                Some(Known::Unknown(BaseRefusal::Ambiguous(_)))
            ),
            "{:?}",
            addresses.provenance(sum)
        );
        assert!(!addresses.escapes(sum), "no candidate is the frame");
    }

    /// The audit's S6 (`int pick(long i) { return g_bytes[i]; }`): a formal plus a literal outside
    /// LOW(12) has two candidate bases and no parameter expression; one near zero rests on LOW.
    #[test]
    fn a_formal_plus_a_placed_literal_picks_no_base() {
        let arch = aarch64_two_arg_arch();
        let interface = exact_parameter_interface(b"address-sum", 1);
        let mut block = R2ILBlock::new(0x1000, 4);
        for (dst, constant) in [(0x10, 0x60_1040), (0x30, 8)] {
            block.push(R2ILOp::IntAdd {
                dst: Varnode::unique(dst, 8),
                a: Varnode::register(0, 8),
                b: Varnode::constant(constant, 8),
            });
            block.push(R2ILOp::Load {
                dst: Varnode::unique(dst + 8, 1),
                space: SpaceId::Ram,
                addr: Varnode::unique(dst, 8),
            });
        }
        let artifact = SsaArtifact::for_symbolic_with_interface(&[block], Some(&arch), interface)
            .expect("artifact");
        let addresses = artifact.addresses();
        let picked = value_starting(&artifact, "tmp:1000:10");
        assert!(addresses.parameter_expression(picked).is_none());
        let Some(Known::Unknown(BaseRefusal::Ambiguous(bases))) = addresses.provenance(picked)
        else {
            panic!("two candidates: {:?}", addresses.provenance(picked));
        };
        let origins = bases.iter().map(|base| &base.origin).collect::<Vec<_>>();
        assert!(
            matches!(origins[0], BaseOrigin::Formal { index: 0, .. }),
            "{origins:?}"
        );
        assert_eq!(origins[1], &BaseOrigin::Global { address: 0x60_1040 });
        assert_eq!((bases[0].offset, bases[1].terms.len()), (0x60_1040, 1));

        let field = value_starting(&artifact, "tmp:1000:30");
        assert_eq!(
            addresses.parameter_expression(field).map(|e| e.offset),
            Some(8)
        );
        let held = addresses.provenance(field).expect("a cell");
        assert_eq!(held.value(), None, "LOW(12) is a premise, not evidence");
        let granted = r2source::Premises::from_iter([r2source::Premise::LowUnmapped]);
        assert_eq!(held.granted(&granted).map(|base| base.offset), Some(8));
    }

    /// Hole (e): a reloaded frame address keeps its frame base in stratum 3 and the spill escapes
    /// it; only the address stored through directly has a stratum-1 frame expression.
    #[test]
    fn a_spilled_frame_address_escapes_and_its_reload_keeps_the_frame_base() {
        let mut arch = aarch64_two_arg_arch_spec();
        arch.add_register(RegisterDef::new("lr", 24, 8));
        let register_storage = |offset| CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let stack_pointer_storage = register_storage(16);
        let local = |offset| {
            SourceStackSlotSpec::new_local(
                StackAddressBase::StackPointer,
                stack_pointer_storage,
                offset,
                8,
            )
        };
        let interface = SourceFunctionInterface::new_exact(
            b"spilled-frame-address".to_vec(),
            r2source::ConventionId::Aapcs64,
            [],
            SourceFunctionReturn::Void,
            [local(-16), local(-8)],
        )
        .and_then(|interface| interface.with_return_address_storage(register_storage(24)))
        .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer_storage))
        .expect("exact source interface");
        let mut block = R2ILBlock::new(0x1100, 4);
        for (dst, offset) in [(0x10, 16), (0x18, 8)] {
            block.push(R2ILOp::IntSub {
                dst: Varnode::unique(dst, 8),
                a: Varnode::register(16, 8),
                b: Varnode::constant(offset, 8),
            });
        }
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x18, 8),
            val: Varnode::unique(0x10, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x20, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x18, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x20, 8),
            val: Varnode::constant(0, 8),
        });
        block.push(R2ILOp::Return {
            target: Varnode::register(24, 8),
        });
        let artifact = SsaArtifact::for_decompile_with_interface(
            &[block],
            Some(&crate::Arch::from(arch)),
            interface,
        )
        .expect("decompile artifact");
        let addresses = artifact.addresses();
        let (spilled, reload) = (
            value_starting(&artifact, "tmp:1100:10"),
            value_starting(&artifact, "tmp:1100:20"),
        );
        assert!(addresses.escapes(spilled));
        assert!(
            !addresses.escapes(reload),
            "a store's address is a placed access"
        );
        let base = addresses.provenance(reload).and_then(Known::value);
        assert_eq!(
            base.map(|base| (&base.origin, base.offset)),
            Some((&BaseOrigin::Frame, -16))
        );
        assert!(addresses.frame_expression(reload).is_none());
        let slot = value_starting(&artifact, "tmp:1100:18");
        assert_eq!(
            addresses
                .frame_expression(slot)
                .map(|e| (e.offset, e.terms.len())),
            Some((-8, 0)),
            "a store's frame address is stratum 1's"
        );
    }

    #[test]
    fn a_pointer_loaded_from_a_parameter_gets_a_pointee_expression() {
        let arch = aarch64_two_arg_arch();
        let interface = exact_parameter_interface(b"pointee-provenance", 1);
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x10, 8),
            a: Varnode::register(0, 8),
            b: Varnode::constant(0x38, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x20, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x30, 8),
            a: Varnode::unique(0x20, 8),
            b: Varnode::constant(0x10, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x40, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x30, 8),
        });
        let artifact = SsaArtifact::for_symbolic_with_interface(&[block], Some(&arch), interface)
            .expect("artifact");
        let value = |name: &str| {
            artifact
                .graph()
                .values
                .iter()
                .find(|value| value.var.name() == name)
                .map(|value| value.id)
                .expect(name)
        };
        // The address x0 + 0x38 is directly parameter-relative, as before.
        let first_address = artifact
            .addresses()
            .parameter_expression(value("tmp:1000:10"))
            .expect("parameter expression");
        assert_eq!((first_address.parameter, first_address.offset), (0, 0x38));
        assert!(
            artifact
                .addresses()
                .pointee_expression(value("tmp:1000:10"))
                .is_none()
        );
        // The value loaded there is a pointer into a pointee object, and is
        // deliberately not a parameter expression: everything reading those
        // keeps its meaning.
        assert!(
            artifact
                .addresses()
                .parameter_expression(value("tmp:1000:20"))
                .is_none()
        );
        let loaded = artifact
            .addresses()
            .pointee_expression(value("tmp:1000:20"))
            .expect("pointee expression for the loaded pointer");
        assert_eq!(loaded.root, 0);
        assert_eq!(
            loaded.path,
            vec![PointeeStep {
                offset: 0x38,
                size: 8
            }]
        );
        assert_eq!(loaded.offset, 0);
        // Arithmetic on it stays inside the same object.
        let inner = artifact
            .addresses()
            .pointee_expression(value("tmp:1000:30"))
            .expect("offset pointee expression");
        assert_eq!(inner.path, loaded.path);
        assert_eq!(inner.offset, 0x10);
        // And a second load is one step further along the chain.
        let second = artifact
            .addresses()
            .pointee_expression(value("tmp:1000:40"))
            .expect("second-level pointee expression");
        assert_eq!(second.path.len(), 2);
        assert_eq!(
            second.path[1],
            PointeeStep {
                offset: 0x10,
                size: 8
            }
        );
        // The object model names the chain.
        let object = artifact
            .objects()
            .object_for_value(value("tmp:1000:30"), SpaceId::Ram)
            .expect("pointee object");
        assert!(matches!(
            artifact.objects().object(object).map(|fact| &fact.kind),
            Some(crate::ObjectKind::Pointee {
                offset: 0x38,
                size: 8,
                ..
            })
        ));
        assert_eq!(artifact.objects().root_parameter(object), Some(0));
    }

    #[test]
    fn parameter_spill_reload_provenance_is_bound_to_exact_memory_space() {
        let mut arch = aarch64_two_arg_arch_spec();
        arch.add_register(RegisterDef::new("lr", 24, 8));
        let register_storage = |offset| CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let parameter_storage = register_storage(0);
        let stack_pointer_storage = register_storage(16);
        let return_address_storage = register_storage(24);
        let interface = SourceFunctionInterface::new_exact(
            b"exact-space-parameter-spill".to_vec(),
            r2source::ConventionId::Aapcs64,
            [SourceAbiParameterSpec::new(
                0,
                parameter_storage,
                r2source::SourceSlot::integer(0),
            )],
            SourceFunctionReturn::Void,
            [SourceStackSlotSpec::new_local(
                StackAddressBase::StackPointer,
                stack_pointer_storage,
                -8,
                8,
            )],
        )
        .and_then(|interface| interface.with_return_address_storage(return_address_storage))
        .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer_storage))
        .expect("exact source interface");

        let mut block = R2ILBlock::new(0x1100, 4);
        block.push(R2ILOp::IntSub {
            dst: Varnode::unique(0x10, 8),
            a: Varnode::register(16, 8),
            b: Varnode::constant(8, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
            val: Varnode::register(0, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x20, 8),
            space: SpaceId::Custom(7),
            addr: Varnode::unique(0x10, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Custom(7),
            addr: Varnode::unique(0x10, 8),
            val: Varnode::register(0, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x28, 8),
            space: SpaceId::Custom(7),
            addr: Varnode::unique(0x10, 8),
        });
        block.push(R2ILOp::Return {
            target: Varnode::register(24, 8),
        });

        let artifact = SsaArtifact::for_decompile_with_interface(
            &[block],
            Some(&crate::Arch::from(arch.clone())),
            interface,
        )
        .expect("decompile artifact");
        let loaded_values = artifact
            .named_block(0x1100)
            .expect("entry block")
            .ops()
            .iter()
            .filter_map(|op| match op {
                SSAOp::Load { dst, space, .. } if *space == SpaceId::Custom(7) => artifact
                    .graph()
                    .value_id_for_var(dst)
                    .map(|value| (dst.name(), value)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(loaded_values.len(), 2);
        let crossed = loaded_values
            .iter()
            .find(|(name, _)| name.starts_with("tmp:1100:20"))
            .expect("cross-space reload")
            .1;
        let exact = loaded_values
            .iter()
            .find(|(name, _)| name.starts_with("tmp:1100:28"))
            .expect("same-space reload")
            .1;
        assert!(artifact.addresses().parameter_expression(crossed).is_none());
        assert_eq!(
            artifact
                .addresses()
                .parameter_expression(exact)
                .map(|expression| expression.parameter),
            Some(0)
        );
    }

    /// A slot a pointer was spilled to, read back at half its width, holds
    /// the pointer's low word, which is not the pointer.
    #[test]
    fn a_narrower_reload_of_a_spilled_parameter_is_not_the_parameter() {
        let arch = aarch64_two_arg_arch();
        let register_storage = |offset| CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let stack_pointer_storage = register_storage(16);
        let interface = SourceFunctionInterface::new_exact(
            b"narrow-spill-reload".to_vec(),
            r2source::ConventionId::Aapcs64,
            [SourceAbiParameterSpec::new(
                0,
                register_storage(0),
                r2source::SourceSlot::integer(0),
            )],
            SourceFunctionReturn::Void,
            [SourceStackSlotSpec::new_local(
                StackAddressBase::StackPointer,
                stack_pointer_storage,
                -8,
                8,
            )],
        )
        .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer_storage))
        .expect("exact source interface");
        let mut block = R2ILBlock::new(0x1100, 4);
        block.push(R2ILOp::IntSub {
            dst: Varnode::unique(0x10, 8),
            a: Varnode::register(16, 8),
            b: Varnode::constant(8, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
            val: Varnode::register(0, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x20, 4),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x28, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
        });
        let artifact = SsaArtifact::for_decompile_with_interface(&[block], Some(&arch), interface)
            .expect("decompile artifact");
        let loaded = |name: &str| {
            artifact
                .graph()
                .values
                .iter()
                .find(|value| value.var.name().starts_with(name))
                .map(|value| value.id)
                .expect(name)
        };
        assert!(
            artifact
                .addresses()
                .parameter_expression(loaded("tmp:1100:20"))
                .is_none()
        );
        assert_eq!(
            artifact
                .addresses()
                .parameter_expression(loaded("tmp:1100:28"))
                .map(|expression| expression.parameter),
            Some(0)
        );
    }

    #[test]
    fn narrow_scalar_formal_is_not_a_parameter_address_base() {
        let arch = aarch64_two_arg_arch();
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x10, 4),
            a: Varnode::register(8, 4),
            b: Varnode::constant(4, 4),
        });
        let artifact = SsaArtifact::for_symbolic(&[block], Some(&arch)).expect("artifact");
        // The body reads four bytes of `x1` and no more, so that read is the
        // value itself; either way it is not the parameter's address base.
        let scalar = artifact
            .graph()
            .values
            .iter()
            .find(|value| {
                value.var.size == 4
                    && (value.var.name().eq_ignore_ascii_case("w1") || value.var.is_lane())
            })
            .expect("narrow formal read");
        assert!(
            artifact
                .addresses()
                .parameter_expression(scalar.id)
                .is_none()
        );
    }

    /// The id of the one value the lift names `name`.
    fn value_named(artifact: &SsaArtifact, name: &str) -> crate::ValueId {
        artifact
            .graph()
            .values
            .iter()
            .find(|value| value.var.name() == name)
            .map(|value| value.id)
            .unwrap_or_else(|| panic!("no value {name}"))
    }

    /// A 32-bit parameter in `w1`, zero-extended, is the parameter's unsigned
    /// value and so its address; sign-extended it is another integer wherever
    /// its top bit is set, and so no address of the parameter at all.
    #[test]
    fn a_sign_extended_parameter_is_not_the_parameter_it_extends() {
        let arch = aarch64_two_arg_arch();
        let register = |offset, size| CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size,
        };
        let interface = SourceFunctionInterface::new_exact(
            b"sign-extended-parameter".to_vec(),
            r2source::ConventionId::Aapcs64,
            [
                SourceAbiParameterSpec::new(0, register(0, 8), r2source::SourceSlot::integer(0)),
                SourceAbiParameterSpec::new(1, register(8, 4), r2source::SourceSlot::integer(1)),
            ],
            SourceFunctionReturn::Void,
            [],
        )
        .expect("valid exact parameter interface");
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntSExt {
            dst: Varnode::unique(0x10, 8),
            src: Varnode::register(8, 4),
        });
        block.push(R2ILOp::IntZExt {
            dst: Varnode::unique(0x18, 8),
            src: Varnode::register(8, 4),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x20, 1),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x28, 1),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x18, 8),
        });
        let artifact = SsaArtifact::for_decompile_with_interface(&[block], Some(&arch), interface)
            .expect("artifact");
        let expression = |name| {
            artifact
                .addresses()
                .parameter_expression(value_named(&artifact, name))
                .map(|expression| (expression.parameter, expression.offset))
        };
        assert_eq!(expression("tmp:1000:10"), None);
        assert_eq!(expression("tmp:1000:18"), Some((1, 0)));
    }

    /// `x0 + 4 * (uint64_t)(uint32_t)(w1 + 1)` is not `x0 + 4 * w1 + 4`: the
    /// addition wraps at 32 bits, so the widened sum is one term.
    #[test]
    fn a_widened_narrow_sum_is_one_term_of_the_address() {
        let arch = aarch64_two_arg_arch();
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x10, 4),
            a: Varnode::register(8, 4),
            b: Varnode::constant(1, 4),
        });
        block.push(R2ILOp::IntZExt {
            dst: Varnode::unique(0x18, 8),
            src: Varnode::unique(0x10, 4),
        });
        block.push(R2ILOp::IntMult {
            dst: Varnode::unique(0x20, 8),
            a: Varnode::unique(0x18, 8),
            b: Varnode::constant(4, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x28, 8),
            a: Varnode::register(0, 8),
            b: Varnode::unique(0x20, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x30, 4),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x28, 8),
        });
        let artifact = SsaArtifact::for_decompile_with_interface(
            &[block],
            Some(&arch),
            exact_parameter_interface(b"widened-sum", 2),
        )
        .expect("artifact");
        let address = artifact
            .addresses()
            .parameter_expression(value_named(&artifact, "tmp:1000:28"))
            .expect("x0 plus an index");
        assert_eq!(address.parameter, 0);
        assert_eq!(address.offset, 0, "{address:?}");
        assert_eq!(
            address.terms,
            vec![crate::AffineAddressTerm {
                value: value_starting(&artifact, "tmp:1000:10"),
                coefficient: 4,
            }]
        );
    }

    /// `x0 + (uint64_t)(uint32_t)x1` adds the low word of `x1`, not `x1`.
    #[test]
    fn a_truncated_index_is_its_own_term() {
        let arch = aarch64_two_arg_arch();
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Subpiece {
            dst: Varnode::unique(0x10, 4),
            src: Varnode::register(8, 8),
            offset: 0,
        });
        block.push(R2ILOp::IntZExt {
            dst: Varnode::unique(0x18, 8),
            src: Varnode::unique(0x10, 4),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x20, 8),
            a: Varnode::register(0, 8),
            b: Varnode::unique(0x18, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x28, 1),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x20, 8),
        });
        let artifact = SsaArtifact::for_decompile_with_interface(
            &[block],
            Some(&arch),
            exact_parameter_interface(b"truncated-index", 2),
        )
        .expect("artifact");
        let address = artifact
            .addresses()
            .parameter_expression(value_named(&artifact, "tmp:1000:20"))
            .expect("x0 plus an index");
        assert_eq!(
            address.terms,
            vec![crate::AffineAddressTerm {
                value: value_named(&artifact, "tmp:1000:18"),
                coefficient: 1,
            }]
        );
    }

    #[test]
    fn adding_two_full_width_parameter_bases_is_not_certified() {
        let arch = aarch64_two_arg_arch();
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x10, 8),
            a: Varnode::register(0, 8),
            b: Varnode::register(8, 8),
        });
        let artifact = SsaArtifact::for_symbolic(&[block], Some(&arch)).expect("artifact");
        let sum = artifact
            .graph()
            .values
            .iter()
            .find(|value| value.var.name().starts_with("tmp:1000:10"))
            .expect("sum");
        assert!(artifact.addresses().parameter_expression(sum.id).is_none());
    }

    #[test]
    fn context_free_pointer_spill_does_not_invent_a_stack_root() {
        let arch = aarch64_two_arg_arch();
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntSub {
            dst: Varnode::register(16, 8),
            a: Varnode::register(16, 8),
            b: Varnode::constant(32, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x20, 8),
            a: Varnode::register(16, 8),
            b: Varnode::constant(16, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x20, 8),
            val: Varnode::register(0, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x30, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x20, 8),
        });
        block.push(R2ILOp::Copy {
            dst: Varnode::unique(0x38, 8),
            src: Varnode::constant(40, 8),
        });
        block.push(R2ILOp::IntMult {
            dst: Varnode::unique(0x40, 8),
            a: Varnode::register(8, 8),
            b: Varnode::unique(0x38, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x50, 8),
            a: Varnode::unique(0x30, 8),
            b: Varnode::unique(0x40, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::register(16, 8),
            val: Varnode::unique(0x50, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x60, 8),
            space: SpaceId::Ram,
            addr: Varnode::register(16, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x70, 8),
            a: Varnode::unique(0x60, 8),
            b: Varnode::constant(16, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x70, 8),
            val: Varnode::constant(1, 4),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x80, 8),
            space: SpaceId::Ram,
            addr: Varnode::register(16, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x90, 8),
            a: Varnode::unique(0x80, 8),
            b: Varnode::constant(4, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0xa0, 2),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x90, 8),
        });

        let artifact = SsaArtifact::for_decompile(&[block], Some(&arch)).expect("artifact");
        let value = artifact
            .graph()
            .values
            .iter()
            .find(|value| value.var.name().starts_with("tmp:1000:90"))
            .expect("field address value");
        assert!(
            artifact
                .addresses()
                .parameter_expression(value.id)
                .is_none()
        );
    }

    #[test]
    fn context_free_loop_spill_does_not_invent_a_stack_root() {
        let arch = aarch64_two_arg_arch();
        let mut entry = R2ILBlock::new(0x1000, 4);
        entry.push(R2ILOp::IntSub {
            dst: Varnode::register(16, 8),
            a: Varnode::register(16, 8),
            b: Varnode::constant(8, 8),
        });
        entry.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::register(16, 8),
            val: Varnode::register(0, 8),
        });
        entry.push(R2ILOp::Branch {
            target: Varnode::constant(0x1004, 8),
        });

        let mut header = R2ILBlock::new(0x1004, 4);
        header.push(R2ILOp::Load {
            dst: Varnode::unique(0x10, 8),
            space: SpaceId::Ram,
            addr: Varnode::register(16, 8),
        });
        header.push(R2ILOp::CBranch {
            target: Varnode::constant(0x100c, 8),
            cond: Varnode::register(8, 8),
        });

        let mut backedge = R2ILBlock::new(0x1008, 4);
        backedge.push(R2ILOp::Branch {
            target: Varnode::constant(0x1004, 8),
        });

        let mut exit = R2ILBlock::new(0x100c, 4);
        exit.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });

        let artifact = SsaArtifact::for_decompile(&[entry, header, backedge, exit], Some(&arch))
            .expect("artifact");
        let loaded = artifact
            .graph()
            .values
            .iter()
            .find(|value| {
                value.var.name() == "tmp:1004:10"
                    && artifact.graph().def_inst(value.id).is_some_and(|inst| {
                        matches!(
                            artifact.graph().inst(inst).map(|inst| &inst.payload),
                            Some(crate::graph::InstPayload::Op(crate::SSAOp::Load { .. }))
                        )
                    })
            })
            .expect("reloaded parameter");
        assert!(
            artifact
                .addresses()
                .parameter_expression(loaded.id)
                .is_none()
        );
    }

    #[test]
    fn affine_field_ranges_keep_independent_memory_versions() {
        let arch = aarch64_two_arg_arch();
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntMult {
            dst: Varnode::unique(0x10, 8),
            a: Varnode::register(8, 8),
            b: Varnode::constant(40, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x20, 8),
            a: Varnode::register(0, 8),
            b: Varnode::unique(0x10, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x30, 8),
            a: Varnode::unique(0x20, 8),
            b: Varnode::constant(16, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x30, 8),
            val: Varnode::constant(0, 4),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x40, 8),
            a: Varnode::unique(0x20, 8),
            b: Varnode::constant(4, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x50, 2),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x40, 8),
        });
        let artifact = SsaArtifact::for_decompile_with_interface(
            &[block],
            Some(&arch),
            exact_parameter_interface(b"affine-field-ranges", 2),
        )
        .expect("source-bound artifact");
        let (load_index, _) = artifact
            .named_block(0x1000)
            .expect("block")
            .ops()
            .iter()
            .enumerate()
            .find(|(_, op)| matches!(op, SSAOp::Load { .. }))
            .expect("load");
        let uses = artifact
            .inst_at(0x1000, load_index)
            .and_then(|inst| artifact.memory_uses_for_inst(inst))
            .expect("memory use");
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].version.version, 0);
        assert!(matches!(
            artifact
                .objects()
                .object(uses[0].location.object)
                .map(|object| &object.kind),
            Some(ObjectKind::Parameter { index: 0, .. })
        ));
        assert!(matches!(
            &uses[0].location.address,
            RelativeMemoryAddress::Affine { terms, offset }
                if *offset == 4 && terms.len() == 1 && terms[0].coefficient == 40
        ));
    }

    #[test]
    fn distinct_parameter_bases_remain_may_alias() {
        let arch = aarch64_two_arg_arch();
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::register(0, 8),
            val: Varnode::constant(0x42, 1),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x10, 1),
            space: SpaceId::Ram,
            addr: Varnode::register(8, 8),
        });
        let artifact = SsaArtifact::for_decompile_with_interface(
            &[block],
            Some(&arch),
            exact_parameter_interface(b"distinct-parameter-bases", 2),
        )
        .expect("source-bound artifact");
        let block = artifact.named_block(0x1000).expect("block");
        let store_index = block
            .ops()
            .iter()
            .position(|op| matches!(op, SSAOp::Store { .. }))
            .expect("store");
        let load_index = block
            .ops()
            .iter()
            .position(|op| matches!(op, SSAOp::Load { .. }))
            .expect("load");
        let written = artifact
            .inst_at(0x1000, store_index)
            .and_then(|inst| artifact.memory_defs_for_inst(inst))
            .and_then(|defs| defs.first())
            .expect("memory def")
            .next_version;
        let uses = artifact
            .inst_at(0x1000, load_index)
            .and_then(|inst| artifact.memory_uses_for_inst(inst))
            .expect("memory use");
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].version, written);
        assert_ne!(uses[0].location.object, written.object);
    }

    /// A one-parameter interface whose frame is addressed from `sp`.
    fn spilled_parameter_interface(revision: &[u8]) -> SourceFunctionInterface {
        let register_storage = |offset| CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let stack_pointer_storage = register_storage(16);
        SourceFunctionInterface::new_exact(
            revision.to_vec(),
            r2source::ConventionId::Aapcs64,
            [SourceAbiParameterSpec::new(
                0,
                register_storage(0),
                r2source::SourceSlot::integer(0),
            )],
            SourceFunctionReturn::Void,
            [SourceStackSlotSpec::new_local(
                StackAddressBase::StackPointer,
                stack_pointer_storage,
                -8,
                8,
            )],
        )
        .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer_storage))
        .expect("exact source interface")
    }

    /// `unique[at] = sp - below`.
    fn frame_address(block: &mut R2ILBlock, at: u64, below: u64) {
        block.push(R2ILOp::IntSub {
            dst: Varnode::unique(at, 8),
            a: Varnode::register(16, 8),
            b: Varnode::constant(below, 8),
        });
    }

    fn reload_parameter(artifact: &SsaArtifact, name: &str) -> Option<usize> {
        let value = (artifact.graph().values.iter())
            .find(|value| value.var.name().starts_with(name))
            .map(|value| value.id)
            .expect(name);
        let expression = artifact.addresses().parameter_expression(value)?;
        Some(expression.parameter)
    }

    /// D731: a store that overlaps a spill slot without starting at it replaces part of what the
    /// slot held, so a reload there is not the spilled parameter; a disjoint store leaves it.
    #[test]
    fn a_store_overlapping_a_spill_slot_kills_what_it_held() {
        let arch = aarch64_two_arg_arch();
        let mut block = R2ILBlock::new(0x1100, 4);
        frame_address(&mut block, 0x10, 8);
        frame_address(&mut block, 0x18, 16);
        frame_address(&mut block, 0x30, 4);
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
            val: Varnode::register(0, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x18, 8),
            val: Varnode::register(8, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x20, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x30, 8),
            val: Varnode::register(8, 4),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x28, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
        });
        let interface = spilled_parameter_interface(b"overlapping-spill-store");
        let artifact = SsaArtifact::for_decompile_with_interface(&[block], Some(&arch), interface)
            .expect("decompile artifact");
        assert_eq!(reload_parameter(&artifact, "tmp:1100:20"), Some(0));
        assert_eq!(reload_parameter(&artifact, "tmp:1100:28"), None);
    }

    /// D731: a call handed the slot's address may write it, so a reload past the call is not the
    /// spilled parameter.
    #[test]
    fn a_call_handed_a_spill_slot_kills_what_it_held() {
        let arch = aarch64_two_arg_arch();
        let mut block = R2ILBlock::new(0x1100, 4);
        frame_address(&mut block, 0x10, 8);
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
            val: Varnode::register(0, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x20, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
        });
        block.push(R2ILOp::Copy {
            dst: Varnode::register(8, 8),
            src: Varnode::unique(0x10, 8),
        });
        block.push(R2ILOp::Call {
            target: Varnode::constant(0x2000, 8),
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x28, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
        });
        let interface = spilled_parameter_interface(b"call-written-spill");
        let artifact = SsaArtifact::for_decompile_with_interface(&[block], Some(&arch), interface)
            .expect("decompile artifact");
        assert_eq!(reload_parameter(&artifact, "tmp:1100:20"), Some(0));
        assert_eq!(reload_parameter(&artifact, "tmp:1100:28"), None);
    }

    /// `x0` spilled to entry `sp - 8` in a 16-byte frame, `extra` run, then reloaded into
    /// `unique[0x28]`.
    fn spill_then(extra: impl FnOnce(&mut R2ILBlock), reload_guarded: bool) -> Option<usize> {
        spill_around(extra, Vec::new(), reload_guarded, 16)
    }

    /// [`spill_then`] with the slot at entry offset `8 - below`, and `after` run past the reload.
    fn spill_around(
        extra: impl FnOnce(&mut R2ILBlock),
        after: Vec<R2ILOp>,
        reload_guarded: bool,
        below: u64,
    ) -> Option<usize> {
        let arch = aarch64_two_arg_arch();
        let mut block = R2ILBlock::new(0x1100, 4);
        frame_address(&mut block, 0x08, below);
        block.push(R2ILOp::Copy {
            dst: Varnode::register(16, 8),
            src: Varnode::unique(0x08, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x10, 8),
            a: Varnode::register(16, 8),
            b: Varnode::constant(8, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
            val: Varnode::register(0, 8),
        });
        extra(&mut block);
        let (dst, addr) = (Varnode::unique(0x28, 8), Varnode::unique(0x10, 8));
        block.push(if reload_guarded {
            R2ILOp::LoadGuarded {
                dst,
                space: SpaceId::Ram,
                addr,
                guard: Varnode::register(8, 1),
                ordering: r2il::MemoryOrdering::Relaxed,
            }
        } else {
            R2ILOp::Load {
                dst,
                space: SpaceId::Ram,
                addr,
            }
        });
        after.into_iter().for_each(|op| block.push(op));
        let interface = spilled_parameter_interface(b"spill-then");
        let artifact = SsaArtifact::for_decompile_with_interface(&[block], Some(&arch), interface)
            .expect("decompile artifact");
        reload_parameter(&artifact, "tmp:1100:28")
    }

    /// `x0 + 8` stored over the spill slot at `unique[0x10]`, by a guarded store if `guarded`.
    fn store_over_spill(block: &mut R2ILBlock, guarded: bool) {
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x50, 8),
            a: Varnode::register(0, 8),
            b: Varnode::constant(8, 8),
        });
        let (addr, val) = (Varnode::unique(0x10, 8), Varnode::unique(0x50, 8));
        block.push(if guarded {
            R2ILOp::StoreGuarded {
                space: SpaceId::Ram,
                addr,
                val,
                guard: Varnode::register(8, 1),
                ordering: r2il::MemoryOrdering::Relaxed,
            }
        } else {
            R2ILOp::Store {
                space: SpaceId::Ram,
                addr,
                val,
            }
        });
    }

    /// D731: a guarded store may not happen, so the slot holds the spill or the new value, and a
    /// guarded load may not happen, so its result is neither the slot's value nor known.
    #[test]
    fn a_guarded_access_states_no_spill_slot_value() {
        let store = |guarded: bool| move |block: &mut R2ILBlock| store_over_spill(block, guarded);
        assert_eq!(spill_then(store(false), false), Some(0));
        assert_eq!(spill_then(store(true), false), None);
        assert_eq!(spill_then(|_| {}, false), Some(0));
        assert_eq!(spill_then(|_| {}, true), None);
    }

    /// A guarded load writes nothing, so the slot keeps the spill; a block from the slot that writes
    /// memory may overwrite it, and one that only compares may not.
    #[test]
    fn only_an_access_that_writes_kills_a_spill_slot() {
        let guarded_load = |block: &mut R2ILBlock| {
            block.push(R2ILOp::LoadGuarded {
                dst: Varnode::unique(0x70, 8),
                space: SpaceId::Ram,
                addr: Varnode::unique(0x10, 8),
                guard: Varnode::register(8, 1),
                ordering: r2il::MemoryOrdering::Relaxed,
            });
        };
        assert_eq!(spill_then(guarded_load, false), Some(0));
        let transfer = |kind| {
            move |block: &mut R2ILBlock| {
                block.push(R2ILOp::BlockTransfer(Box::new(r2il::BlockTransfer {
                    space: SpaceId::Ram,
                    kind,
                    destination: Varnode::unique(0x10, 8),
                    source: Varnode::register(0, 8),
                    count: Varnode::register(8, 8),
                    direction: Varnode::constant(0, 1),
                    element_size: 1,
                    answer: None,
                })));
            }
        };
        assert_eq!(
            spill_then(transfer(r2il::BlockTransferKind::Fill), false),
            None
        );
        let compare = r2il::BlockTransferKind::Compare(r2il::BlockStop::Unequal);
        assert_eq!(spill_then(transfer(compare), false), Some(0));
    }

    /// D731: a store through an address no root places, or placed from another base, may
    /// overlap the slot.
    #[test]
    fn an_unplaced_or_other_base_store_kills_a_spill_slot() {
        let unplaced = |block: &mut R2ILBlock| {
            block.push(R2ILOp::IntAnd {
                dst: Varnode::unique(0x60, 8),
                a: Varnode::unique(0x10, 8),
                b: Varnode::register(8, 8),
            });
            block.push(R2ILOp::Store {
                space: SpaceId::Ram,
                addr: Varnode::unique(0x60, 8),
                val: Varnode::constant(0, 8),
            });
        };
        assert_eq!(spill_then(unplaced, false), None);
        let realigned = |block: &mut R2ILBlock| {
            block.push(R2ILOp::IntAnd {
                dst: Varnode::register(16, 8),
                a: Varnode::register(16, 8),
                b: Varnode::constant(0xffff_ffff_ffff_fff0, 8),
            });
            frame_address(block, 0x60, 8);
            block.push(R2ILOp::Store {
                space: SpaceId::Ram,
                addr: Varnode::unique(0x60, 8),
                val: Varnode::constant(0, 8),
            });
        };
        assert_eq!(spill_then(realigned, false), None);
    }

    /// D738: a narrower read keeps the slot in memory; a user operation handed no frame address keeps
    /// it, but one handed its address, or run while a register holds it (`syscall`), may write it.
    #[test]
    fn a_spill_survives_only_what_the_frame_walk_proves_leaves_it_alone() {
        let narrow = || R2ILOp::Load {
            dst: Varnode::unique(0x70, 4),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
        };
        let user_op = |inputs| R2ILOp::CallOther {
            output: None,
            userop: 0,
            inputs,
        };
        let respill = || R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
            val: Varnode::register(0, 8),
        };
        let then = |ops: Vec<R2ILOp>| {
            spill_then(|block| ops.into_iter().for_each(|op| block.push(op)), false)
        };
        assert_eq!(then(vec![narrow()]), Some(0));
        assert_eq!(then(vec![narrow(), user_op(Vec::new())]), Some(0));
        let respilled = then(vec![respill(), narrow(), user_op(Vec::new())]);
        assert_eq!(respilled, Some(0), "two stores at one place agree on it");
        let handed = user_op(vec![Varnode::unique(0x10, 8)]);
        assert_eq!(then(vec![narrow(), handed]), None);
        let held = R2ILOp::Copy {
            dst: Varnode::register(8, 8),
            src: Varnode::unique(0x10, 8),
        };
        assert_eq!(then(vec![narrow(), held, user_op(Vec::new())]), None);
        let call = R2ILOp::Call {
            target: Varnode::constant(0x2000, 8),
        };
        assert_eq!(then(vec![narrow(), call]), None);
        // Only a call or write drops the slots the walk cannot prove: one handed it past the reload.
        let guarded = R2ILOp::StoreGuarded {
            space: SpaceId::Ram,
            addr: Varnode::register(16, 8),
            val: Varnode::register(0, 8),
            guard: Varnode::register(8, 1),
            ordering: r2il::MemoryOrdering::Relaxed,
        };
        let later = vec![user_op(vec![Varnode::unique(0x10, 8)])];
        let before = |block: &mut R2ILBlock| {
            [narrow(), guarded]
                .into_iter()
                .for_each(|op| block.push(op))
        };
        assert_eq!(
            spill_around(before, later, false, 16),
            Some(0),
            "a disjoint guarded store"
        );
    }

    /// D738: an atomic write through an incoming pointer the frame walk never follows may alias the
    /// slot, so the reload past it keeps no spill; one through a disjoint frame address keeps it.
    #[test]
    fn a_spill_does_not_survive_an_atomic_write_through_an_unplaced_pointer() {
        let swap = |addr| {
            R2ILOp::Atomic(Box::new(r2il::AtomicAccess {
                dst: Varnode::unique(0x78, 8),
                space: SpaceId::Ram,
                addr,
                update: r2il::AtomicUpdate::Fetch {
                    op: r2il::AtomicFetchOp::Swap,
                    operand: Varnode::register(0, 8),
                },
                ordering: r2il::MemoryOrdering::SeqCst,
            }))
        };
        let narrow = || R2ILOp::Load {
            dst: Varnode::unique(0x70, 4),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
        };
        let then = |ops: Vec<R2ILOp>| {
            spill_then(|block| ops.into_iter().for_each(|op| block.push(op)), false)
        };
        let aliasing = swap(Varnode::register(8, 8));
        assert_eq!(then(vec![narrow(), aliasing]), None);
        assert_eq!(
            then(vec![narrow(), swap(Varnode::register(16, 8))]),
            Some(0)
        );
    }

    /// D738: a writing block transfer bounds no width its operands state, so it keeps no spill; a
    /// scan only reads, and keeps it.
    #[test]
    fn a_spill_does_not_survive_a_writing_block_transfer() {
        let transfer = |kind| {
            R2ILOp::BlockTransfer(Box::new(r2il::BlockTransfer {
                space: SpaceId::Ram,
                kind,
                destination: Varnode::register(8, 8),
                source: Varnode::register(0, 8),
                count: Varnode::constant(4, 8),
                direction: Varnode::constant(0, 1),
                element_size: 1,
                answer: None,
            }))
        };
        // A narrower read keeps the slot in memory, where the reload reads it.
        let narrow = || R2ILOp::Load {
            dst: Varnode::unique(0x70, 4),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
        };
        let then = |op: R2ILOp| {
            spill_then(
                |block| [narrow(), op].into_iter().for_each(|op| block.push(op)),
                false,
            )
        };
        assert_eq!(then(transfer(r2il::BlockTransferKind::Fill)), None);
        let scan = r2il::BlockTransferKind::Scan(r2il::BlockStop::Equal);
        assert_eq!(then(transfer(scan)), Some(0));
    }

    /// D738: a slot at or above the entry stack pointer is the caller's, which an address held
    /// before entry may name, so a call or user operation the frame walk clears may still write it.
    #[test]
    fn a_spill_in_the_callers_area_does_not_survive_a_call() {
        let narrow = R2ILOp::Load {
            dst: Varnode::unique(0x70, 4),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
        };
        let user_op = R2ILOp::CallOther {
            output: None,
            userop: 0,
            inputs: Vec::new(),
        };
        let at = |below, op: &R2ILOp| {
            let ops = [narrow.clone(), op.clone()];
            spill_around(
                |block| ops.into_iter().for_each(|op| block.push(op)),
                Vec::new(),
                false,
                below,
            )
        };
        assert_eq!(
            at(16, &user_op),
            Some(0),
            "its own frame, below the entry stack pointer"
        );
        assert_eq!(at(0, &user_op), None);
    }

    /// D731: an interval end past `i64::MAX` overlaps rather than wraps to disjoint.
    #[test]
    fn interval_ends_past_i64_max_overlap() {
        assert!(overlap((i64::MAX - 3, 8), (i64::MAX - 3, 8)));
        assert!(overlap((i64::MAX - 3, 8), (i64::MAX - 1, 4)));
        assert!(overlap((-8, 8), (-4, 4)));
        assert!(!overlap((-8, 8), (0, 8)));
        assert!(!overlap((-16, 8), (-8, 8)));
    }
}
