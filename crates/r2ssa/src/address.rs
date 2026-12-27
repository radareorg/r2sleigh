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

use crate::graph::InstPayload;
use crate::view::ValueViews;
use crate::{
    CanonicalStorageId, SSAOp, SSAVar, SsaGraph, StackAddressBase, StackAddressRoot, ValueId,
};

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
}

/// What an address is relative to, inside the collector.
///
/// One affine mechanism serves both bases; only the public view splits them.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AddressBase {
    Parameter {
        index: usize,
        storage: Option<CanonicalStorageId>,
    },
    Pointee {
        root: usize,
        root_storage: Option<CanonicalStorageId>,
        path: Vec<PointeeStep>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AddressExpression {
    base: AddressBase,
    terms: Vec<AffineAddressTerm>,
    offset: i64,
}

impl AddressExpression {
    /// The address one load further along: the value read at this address,
    /// treated as a pointer, at offset zero inside what it points to.
    fn dereferenced(&self, size: u32) -> Option<Self> {
        if !self.terms.is_empty() {
            return None;
        }
        let step = PointeeStep {
            offset: self.offset,
            size,
        };
        let base = match &self.base {
            AddressBase::Parameter { index, storage } => AddressBase::Pointee {
                root: *index,
                root_storage: *storage,
                path: vec![step],
            },
            AddressBase::Pointee {
                root,
                root_storage,
                path,
            } => {
                let mut path = path.clone();
                path.push(step);
                AddressBase::Pointee {
                    root: *root,
                    root_storage: *root_storage,
                    path,
                }
            }
        };
        Some(Self {
            base,
            terms: Vec::new(),
            offset: 0,
        })
    }

    fn path_len(&self) -> usize {
        match &self.base {
            AddressBase::Parameter { .. } => 0,
            AddressBase::Pointee { path, .. } => path.len(),
        }
    }
}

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

/// A spill slot: where it is, and how wide the value stored there is. A
/// read of the same place at another width is a lane of the stored value, or
/// more than it, and never the address it held.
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

struct AddressCollector<'a> {
    function: crate::semantic::BuildFacts<'a>,
    /// The function's prep facts, where it was prepared.
    prep: Option<&'a crate::DecompilePrepFacts>,
    graph: &'a SsaGraph,
    /// Which values carry the same bits; absent only where no preparation
    /// ran, and then there is no formal to propagate either.
    views: Option<&'a ValueViews<ValueId>>,
    /// Each value's expression as the solve has it: absent while nothing
    /// has ruled one in or out.
    expressions: crate::dense::IdMap<ValueId, Cell>,
    /// The values whose expression is the formal they are, placed before any
    /// block is read and fixed.
    seeded: crate::dense::IdSet<ValueId>,
    scalar_memo: crate::dense::IdMap<ValueId, Option<AffineScalar>>,
    scalar_visiting: crate::dense::IdSet<ValueId>,
    /// What each block's spill slots hold where control leaves it.
    stack_out: BTreeMap<u64, Spills>,
    /// The number of loads in the function: the most dereferences any chain
    /// can take, and so the bound on a pointee path.
    load_count: usize,
    /// The stack pointer's storage, whose entry value roots a frame expression.
    stack_pointer: Option<CanonicalStorageId>,
    /// The frame walk's places no call or escaped address writes, and each stored slot root's entry
    /// place (`None` where two stores disagree): which slots survive a call (D738).
    frame: Option<&'a crate::semantic::FramePoints>,
    entry_places: BTreeMap<StackAddressRoot, Option<i64>>,
}

/// A value's settled expression: one, or none.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Cell {
    Expr(AddressExpression),
    Not,
}

/// A value's expression as derived from its inputs now.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Derived {
    Pending,
    Expr(AddressExpression),
    Not,
}

/// What a spill slot holds: one expression, or one still pending.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Held {
    Pending,
    Expr(AddressExpression),
}

/// Each spill slot's content where control stands.
type Spills = BTreeMap<SpillSlotKey, Held>;

impl<'a> AddressCollector<'a> {
    fn new(
        function: crate::semantic::BuildFacts<'a>,
        prep: Option<&'a crate::DecompilePrepFacts>,
        frame: Option<&'a crate::semantic::FramePoints>,
        graph: &'a SsaGraph,
    ) -> Self {
        let mut expressions = crate::dense::IdMap::default();
        if let Some(prep) = prep {
            // Every formal, not only those that arrived at their ABI storage's
            // full width. A narrow parameter -- an `unsigned` in `w1` where
            // the convention names `x1` -- is a lane projection rather than a
            // base, and seeding only the bases left it unpropagated: its spill
            // and reload carried no parameter expression, so a callee indexing
            // through it stated a reach nothing could scale. The storage kept
            // beside the index is still the value's own, so a consumer that
            // maps storage back to an argument sees what it saw before.
            for (value, parameter) in prep
                .formal_parameter_bases
                .iter()
                .chain(prep.formal_parameters.iter())
            {
                expressions.get_or_insert_with(value, || AddressExpression {
                    base: AddressBase::Parameter {
                        index: *parameter,
                        storage: graph.value(value).and_then(|value| value.canonical_storage),
                    },
                    terms: Vec::new(),
                    offset: 0,
                });
            }
        }
        let load_count = graph
            .insts
            .iter()
            .filter(|inst| {
                matches!(
                    inst.payload,
                    InstPayload::Op(
                        SSAOp::Load { .. } | SSAOp::LoadLinked { .. } | SSAOp::LoadGuarded { .. }
                    )
                )
            })
            .count();
        Self {
            function,
            prep,
            graph,
            views: prep.map(|prep| &prep.views),
            seeded: expressions.keys().collect(),
            expressions: expressions
                .into_iter()
                .map(|(value, expression)| (value, Cell::Expr(expression)))
                .collect(),
            scalar_memo: crate::dense::IdMap::default(),
            scalar_visiting: crate::dense::IdSet::default(),
            stack_out: BTreeMap::new(),
            entry_places: frame.map_or_else(BTreeMap::new, |_| entry_places(prep, graph)),
            frame,
            load_count,
            stack_pointer: function.stack_pointer_carrier(),
        }
    }

    /// Solve every value's expression and every block's spill slots together
    /// (doc/adr-fixpoint.md, K2).
    ///
    /// The two feed each other: a reload's expression is what its slot
    /// holds, and a slot holds the expression of the value stored there. Both
    /// are solved optimistically. A value is pending until something rules
    /// its expression in or out; a merge keeps what its known inputs agree
    /// on; a slot survives a merge where every reached predecessor holds it.
    /// A cell or slot only descends -- pending, one expression, none -- so
    /// each moves at most twice, which bounds the work. A value's change
    /// re-reads every block that reads it, wherever it is, and a block whose
    /// slots change re-reads its successors.
    fn collect(mut self) -> AddressProvenanceFacts {
        let order = self.function.block_addrs().to_vec();
        let rank = order
            .iter()
            .enumerate()
            .map(|(index, addr)| (*addr, index))
            .collect::<BTreeMap<_, _>>();
        let mut readers = crate::dense::IdMap::<ValueId, BTreeSet<usize>>::default();
        let mut slots = 0usize;
        for (index, &addr) in order.iter().enumerate() {
            for inst in self.block_insts(addr) {
                for input in self.graph.inputs(inst.id) {
                    for value in [*input, self.same_integer_root(*input)] {
                        readers
                            .get_or_insert_with(value, BTreeSet::new)
                            .insert(index);
                    }
                }
                slots += usize::from(matches!(
                    inst.payload,
                    InstPayload::Op(SSAOp::Store { .. } | SSAOp::StoreGuarded { .. })
                ));
            }
        }
        let budget = order
            .len()
            .saturating_mul(
                self.graph
                    .values
                    .len()
                    .saturating_add(slots)
                    .saturating_mul(2)
                    .saturating_add(1),
            )
            .max(1);
        let mut work = (0..order.len()).collect::<BTreeSet<_>>();
        let mut visits = 0usize;
        while let Some(index) = work.pop_first() {
            visits += 1;
            if visits > budget {
                r2il::refusal_evidence!(
                    "address-provenance",
                    "{:#x}: did not settle within {budget} block visits",
                    self.function.entry()
                );
                return AddressProvenanceFacts::default();
            }
            let block_addr = order[index];
            if self.graph.block_id_for_addr(block_addr).is_none() {
                continue;
            }
            let Some(mut spills) = self.entering(block_addr) else {
                continue;
            };
            let moved = self.transfer_ops(block_addr, &mut spills);
            for value in moved {
                work.extend(readers.get(value).into_iter().flatten().copied());
            }
            if self.stack_out.get(&block_addr) != Some(&spills) {
                self.stack_out.insert(block_addr, spills);
                work.extend(
                    self.function
                        .successors(block_addr)
                        .into_iter()
                        .filter_map(|succ| rank.get(&succ).copied()),
                );
            }
        }
        let mut facts = AddressProvenanceFacts {
            frame_expressions: self.frame_expressions(),
            ..AddressProvenanceFacts::default()
        };
        for (value, cell) in self.expressions {
            let Cell::Expr(expression) = cell else {
                continue;
            };
            match expression.base {
                AddressBase::Parameter { index, storage } => {
                    facts.parameter_expressions.insert(
                        value,
                        ParameterAddressExpression {
                            parameter: index,
                            parameter_storage: storage,
                            terms: expression.terms,
                            offset: expression.offset,
                        },
                    );
                }
                AddressBase::Pointee {
                    root,
                    root_storage,
                    path,
                } => {
                    facts.pointee_expressions.insert(
                        value,
                        PointeeAddressExpression {
                            root,
                            root_storage,
                            path,
                            terms: expression.terms,
                            offset: expression.offset,
                        },
                    );
                }
            }
        }
        facts
    }

    /// Each RAM address's affine form where the entry stack pointer is one term of coefficient 1.
    /// O(memory ops + values): the scalar forms are memoized.
    fn frame_expressions(&mut self) -> crate::dense::IdMap<ValueId, FrameAddressExpression> {
        let mut frames = crate::dense::IdMap::default();
        let Some(stack_pointer) = self.stack_pointer else {
            return frames;
        };
        let graph = self.graph;
        let addresses =
            graph.insts.iter().filter_map(|inst| match inst.payload {
                InstPayload::Op(
                    SSAOp::Load { space, addr, .. } | SSAOp::Store { space, addr, .. },
                ) if space == SpaceId::Ram => Some(addr),
                _ => None,
            });
        for address in addresses {
            if frames.get(address).is_some() {
                continue;
            }
            let Some(form) = self.scalar_for_value(address) else {
                continue;
            };
            let entry = |value: &ValueId| graph.entry_storage(*value) == Some(stack_pointer);
            let mut roots = form.terms.iter().filter(|(value, _)| entry(value));
            let (Some((root, &1)), None) = (roots.next(), roots.next()) else {
                continue;
            };
            let root = *root;
            let terms = (form.terms.iter())
                .filter(|(value, _)| **value != root)
                .map(|(value, coefficient)| {
                    Some(AffineAddressTerm {
                        value: *value,
                        coefficient: i64::try_from(*coefficient).ok()?,
                    })
                })
                .collect::<Option<Vec<_>>>();
            if let (Some(terms), Ok(offset)) = (terms, i64::try_from(form.constant)) {
                frames.insert(address, FrameAddressExpression { terms, offset });
            }
        }
        frames
    }

    /// The spill slots a block is entered with: what every reached
    /// predecessor agrees on, nothing at the function's root, and `None`
    /// where no predecessor has been reached yet.
    fn entering(&self, block_addr: u64) -> Option<Spills> {
        if block_addr == self.function.root() {
            return Some(Spills::new());
        }
        let mut reached = self
            .function
            .predecessors(block_addr)
            .into_iter()
            .filter_map(|pred| self.stack_out.get(&pred));
        let first = reached.next()?.clone();
        Some(reached.fold(first, |held, other| {
            held.into_iter()
                .filter_map(|(slot, cell)| {
                    let merged = match (cell, other.get(&slot)?) {
                        (Held::Pending, theirs) => theirs.clone(),
                        (mine, Held::Pending) => mine,
                        (Held::Expr(a), Held::Expr(b)) if a == *b => Held::Expr(a),
                        _ => return None,
                    };
                    Some((slot, merged))
                })
                .collect()
        }))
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

    /// What an operation writes, taken from the slots: a call, user operation or other write keeps
    /// only the slots the frame walk proves it leaves alone (doc/adr-memory-places.md, D738).
    fn written(&self, payload: &InstPayload, stack: &mut Spills) {
        let InstPayload::Op(op) = payload else {
            return;
        };
        let semantics = op.semantics();
        match semantics.memory.stated() {
            Some(crate::MemoryEffect::Cell(cell)) if cell.write.happens() => {
                // A guarded, conditional or computed write states no slot's value, only replaces
                // what it may overlap.
                match cell.write.exactly().filter(|_| cell.is_plain()) {
                    Some(val) => self.store(cell.space, *cell.addr, *val, stack),
                    None => {
                        let width = self.graph.var(*cell.width).size;
                        _ = self.overwrite(cell.space, *cell.addr, width, stack);
                    }
                }
            }
            // A write its operands bound by no width may reach any slot of its space.
            Some(crate::MemoryEffect::Block(block)) if block.kind.writes_memory() => {
                stack.retain(|slot, _| slot.space != block.space);
            }
            Some(
                crate::MemoryEffect::Cell(_)
                | crate::MemoryEffect::Block(_)
                | crate::MemoryEffect::None
                | crate::MemoryEffect::Order(_),
            ) => {}
            // An effect the op cannot place keeps only the slots the frame walk proves unwritten.
            None => stack.retain(|slot, _| self.unwritten(slot)),
        }
    }

    /// Derive one block's values and its slots, in program order, from the
    /// slots it is entered with; returns the values whose cell moved.
    fn transfer_ops(&mut self, block_addr: u64, stack: &mut Spills) -> Vec<ValueId> {
        let mut moved = Vec::new();
        for inst in self.block_insts(block_addr) {
            let Some(dst) = inst.output else {
                self.written(&inst.payload, stack);
                continue;
            };
            let derived = match &inst.payload {
                // What the sources known so far agree on.
                InstPayload::Phi { .. } => self
                    .graph
                    .inputs(inst.id)
                    .iter()
                    .map(|source| self.cell(*source))
                    .fold(Derived::Pending, |held, source| match (held, source) {
                        (Derived::Pending, other) | (other, Derived::Pending) => other,
                        (Derived::Expr(a), Derived::Expr(b)) if a == b => Derived::Expr(a),
                        _ => Derived::Not,
                    }),
                InstPayload::Op(
                    SSAOp::Load {
                        dst, space, addr, ..
                    }
                    | SSAOp::LoadLinked {
                        dst, space, addr, ..
                    },
                ) => self.load(*dst, *space, *addr, stack),
                // Where its guard fails it reads nothing and its result is no value we know.
                InstPayload::Op(SSAOp::LoadGuarded { .. }) => Derived::Not,
                InstPayload::Op(op) => self.derive_op_expression(op),
            };
            self.settle(dst, derived, &mut moved);
            self.written(&inst.payload, stack);
        }
        moved
    }

    /// Whether the frame walk proves no call or escaped address writes `slot`'s bytes. `O(log)`.
    fn unwritten(&self, slot: &SpillSlotKey) -> bool {
        let place = self.entry_places.get(&slot.root).copied().flatten();
        let frame = self.frame.zip(place).filter(|_| slot.space == SpaceId::Ram);
        frame.is_some_and(|(frame, place)| frame.unwritten(place, slot.width))
    }

    /// A definite store replaces what every slot it may overlap held and leaves its slot the
    /// stored value's expression (D731).
    fn store(&self, space: SpaceId, addr: ValueId, val: ValueId, stack: &mut Spills) {
        let width = self.graph.var(val).size;
        let Some(root) = self.overwrite(space, addr, width, stack) else {
            return;
        };
        let slot = SpillSlotKey { root, space, width };
        match self.cell(val) {
            Derived::Expr(expression) => {
                stack.insert(slot, Held::Expr(expression));
            }
            Derived::Pending => {
                stack.insert(slot, Held::Pending);
            }
            Derived::Not => {}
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
            stack.retain(|slot, _| slot.space != space);
            return None;
        };
        stack.retain(|slot, _| {
            slot.space != space
                || (slot.root.base == root.base
                    && !overlap((slot.root.offset, slot.width), (root.offset, width)))
        });
        Some(root)
    }

    /// A load reads its slot's expression, or, at a known address in RAM,
    /// one step further along the chain from the parameter.
    fn load(&self, dst: ValueId, space: SpaceId, addr: ValueId, stack: &Spills) -> Derived {
        let width = self.graph.var(dst).size;
        let slot = self
            .stack_root(addr)
            .and_then(|root| stack.get(&SpillSlotKey { root, space, width }));
        match slot {
            Some(Held::Expr(expression)) => Derived::Expr(expression.clone()),
            Some(Held::Pending) => Derived::Pending,
            None if space == SpaceId::Ram => match self.cell(addr) {
                // The value read at a known address, taken as a pointer: its
                // own address is one step further along the chain from the
                // parameter.
                Derived::Expr(expression) if expression.path_len() < self.load_count => expression
                    .dereferenced(width)
                    .map_or(Derived::Not, Derived::Expr),
                Derived::Pending => Derived::Pending,
                _ => Derived::Not,
            },
            None => Derived::Not,
        }
    }

    /// Record what was derived for `var`, never rising: a cell only moves
    /// from pending to one expression to none, and two different
    /// expressions for one value meet to none.
    fn settle(&mut self, value: ValueId, derived: Derived, moved: &mut Vec<ValueId>) {
        if self.seeded.contains(value) {
            return;
        }
        let next = match (self.expressions.get(value), derived) {
            (_, Derived::Pending) => return,
            (None, Derived::Expr(expression)) => Cell::Expr(expression),
            (Some(Cell::Expr(held)), Derived::Expr(expression)) if *held == expression => return,
            (Some(Cell::Not), _) => return,
            _ => Cell::Not,
        };
        self.expressions.insert(value, next);
        moved.push(value);
    }

    fn derive_op_expression(&mut self, op: &SSAOp<ValueId>) -> Derived {
        match *op {
            SSAOp::IntAdd { a, b, .. } => self.derive_additive_expression(a, b, 1, 1),
            SSAOp::PtrAdd {
                base,
                index,
                element_size,
                ..
            } => self.derive_additive_expression(base, index, 1, i128::from(element_size)),
            SSAOp::IntSub { a, b, .. } => self.derive_additive_expression(a, b, -1, 1),
            SSAOp::PtrSub {
                base,
                index,
                element_size,
                ..
            } => self.derive_additive_expression(base, index, -1, i128::from(element_size)),
            // Any other definition is its same-integer root's address, where the view says it has
            // one: a copy or a same-width cast. A value widened from below an address is a scalar.
            ref op => {
                let Some(dst) = op.dst().copied() else {
                    return Derived::Not;
                };
                let root = self.same_integer_root(dst);
                match root != dst && !self.widened_below_address(dst, root) {
                    true => self.cell(root),
                    false => Derived::Not,
                }
            }
        }
    }

    /// Whether `value` widens `root` from below the machine's address width.
    fn widened_below_address(&self, value: ValueId, root: ValueId) -> bool {
        self.graph.var(root).size < self.graph.var(value).size
            && (self.views.zip(self.function.address_bits()))
                .is_some_and(|(views, bits)| views.is_below_address(value, bits))
    }

    /// The same integer root `value` has, by the view.
    fn same_integer_root(&self, value: ValueId) -> ValueId {
        match self.views {
            Some(views) => views.same_integer_root(value),
            None => value,
        }
    }

    /// An address plus a scalar: one operand is an address and the other a
    /// scalar the analysis can state. An operand still pending is taken as
    /// no address for now, which can only take the answer down later; two
    /// addresses are not one.
    fn derive_additive_expression(
        &mut self,
        left: ValueId,
        right: ValueId,
        right_sign: i128,
        right_scale: i128,
    ) -> Derived {
        let (left_cell, right_cell) = (self.cell(left), self.cell(right));
        let derived = match (&left_cell, &right_cell) {
            (Derived::Expr(_), Derived::Expr(_)) => return Derived::Not,
            (Derived::Expr(base), _) => self
                .scalar_for_value(right)
                .and_then(|delta| delta.scale(right_sign.checked_mul(right_scale)?))
                .and_then(|delta| add_delta(base.clone(), delta)),
            (_, Derived::Expr(base)) if right_sign > 0 => self
                .scalar_for_value(left)
                .and_then(|delta| add_delta(base.clone(), delta)),
            (Derived::Pending, _) | (_, Derived::Pending) => return Derived::Pending,
            _ => None,
        };
        derived.map_or(Derived::Not, Derived::Expr)
    }

    /// What the solve has for `value` so far.
    fn cell(&self, value: ValueId) -> Derived {
        match self.expressions.get(value) {
            Some(Cell::Expr(expression)) => Derived::Expr(expression.clone()),
            Some(Cell::Not) => Derived::Not,
            // A value nothing defines -- an entry value no formal seeded --
            // is no address the analysis can state, and never will be.
            None if self.graph.def_inst(value).is_none() => Derived::Not,
            None => Derived::Pending,
        }
    }

    fn stack_root(&self, value: ValueId) -> Option<StackAddressRoot> {
        crate::semantic::resolve_stack_root(self.prep, value)
    }

    fn scalar_for_value(&mut self, value: ValueId) -> Option<AffineScalar> {
        if let Some(cached) = self.scalar_memo.get(value) {
            return cached.clone();
        }
        if !self.scalar_visiting.insert(value) {
            return None;
        }
        let result = self.compute_scalar(value);
        self.scalar_visiting.remove(value);
        self.scalar_memo.insert(value, result.clone());
        result
    }

    fn compute_scalar(&mut self, value: ValueId) -> Option<AffineScalar> {
        let var = self.graph.value(value)?.var.clone();
        if let Some(constant) = signed_constant(&var) {
            return Some(AffineScalar::constant(constant));
        }
        // The same integer as its root: the root's form where the widths
        // agree, and where the root was widened, its unsigned value as one
        // term -- the root's form holds only modulo its own width.
        let root = self.same_integer_root(value);
        if root != value {
            if self.graph.var(root).size == var.size {
                return self.scalar_for_value(root);
            }
            return Some(AffineScalar::term(root));
        }
        let graph = self.graph;
        let Some(InstPayload::Op(op)) = graph
            .def_inst(value)
            .and_then(|inst| graph.inst(inst))
            .map(|inst| &inst.payload)
        else {
            return Some(AffineScalar::term(value));
        };
        match *op {
            SSAOp::IntNegate { src, .. } => self.scalar_for_value(src)?.scale(-1),
            SSAOp::IntAdd { a, b, .. } => self
                .scalar_for_value(a)?
                .combine(self.scalar_for_value(b)?, 1),
            SSAOp::IntSub { a, b, .. } => self
                .scalar_for_value(a)?
                .combine(self.scalar_for_value(b)?, -1),
            SSAOp::IntMult { a, b, .. } => {
                let left = self.scalar_for_value(a)?;
                let right = self.scalar_for_value(b)?;
                if left.terms.is_empty() {
                    right.scale(left.constant)
                } else if right.terms.is_empty() {
                    left.scale(right.constant)
                } else {
                    None
                }
            }
            SSAOp::IntLeft { a, b, .. } => {
                let shift = self.scalar_for_value(b)?;
                if !shift.terms.is_empty() {
                    return None;
                }
                let shift = u32::try_from(shift.constant).ok()?;
                self.scalar_for_value(a)?.scale(1i128.checked_shl(shift)?)
            }
            _ => Some(AffineScalar::term(value)),
        }
    }
}

#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "a sparse affine form: a few terms each, where a dense index would cost O(values) per form"
    )
)]
fn add_delta(mut base: AddressExpression, delta: AffineScalar) -> Option<AddressExpression> {
    let mut terms = base
        .terms
        .drain(..)
        .map(|term| (term.value, i128::from(term.coefficient)))
        .collect::<BTreeMap<_, _>>();
    for (value, coefficient) in delta.terms {
        let current = terms.entry(value).or_default();
        *current = current.checked_add(coefficient)?;
    }
    terms.retain(|_, coefficient| *coefficient != 0);
    base.offset = i64::try_from(i128::from(base.offset).checked_add(delta.constant)?).ok()?;
    base.terms = terms
        .into_iter()
        .map(|(value, coefficient)| {
            Some(AffineAddressTerm {
                value,
                coefficient: i64::try_from(coefficient).ok()?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(base)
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

#[cfg(test)]
mod tests {
    use super::overlap;
    use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, SpaceId, Varnode};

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
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x20, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x20, 8),
            space: SpaceId::Custom(7),
            addr: Varnode::unique(0x10, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Custom(7),
            addr: Varnode::unique(0x10, 8),
            val: Varnode::register(0, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x28, 8),
            space: SpaceId::Custom(7),
            addr: Varnode::unique(0x10, 8),
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x20, 4),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x28, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
            ordering: r2il::AccessOrdering::Plain,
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

    /// A 32-bit parameter in `w1`, zero- or sign-extended to 64 bits, is extended from below the
    /// machine's address width and so no address; a copy at its own width is still the parameter.
    #[test]
    fn an_extended_narrow_parameter_is_no_address() {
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
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x28, 1),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x18, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Copy {
            dst: Varnode::unique(0x30, 4),
            src: Varnode::register(8, 4),
        });
        let roles = r2source::SourceMachineRoles::new(None, Some(register(16, 8)));
        let artifact = SsaArtifact::for_decompile_with_interfaces_and_machine_roles(
            &[block],
            Some(&arch),
            Some(interface),
            roles.expect("roles"),
            Vec::new(),
        )
        .expect("artifact");
        let expression = |name| {
            artifact
                .addresses()
                .parameter_expression(value_named(&artifact, name))
                .map(|expression| (expression.parameter, expression.offset))
        };
        assert_eq!(expression("tmp:1000:10"), None);
        assert_eq!(expression("tmp:1000:18"), None);
        assert_eq!(expression("tmp:1000:30"), Some((1, 0)));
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
            ordering: r2il::AccessOrdering::Plain,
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
                value: value_named(&artifact, "tmp:1000:10"),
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
            ordering: r2il::AccessOrdering::Plain,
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

    /// `base - index * 8` and `base + index * 8` displace the base by opposite coefficients.
    #[test]
    fn a_pointer_difference_scales_its_index_down() {
        let (dst, base, index) = (
            Varnode::unique(0x20, 8),
            Varnode::register(0, 8),
            Varnode::unique(0x18, 8),
        );
        let sum = |down| match down {
            true => R2ILOp::PtrSub {
                dst: dst.clone(),
                base: base.clone(),
                index: index.clone(),
                element_size: 8,
            },
            false => R2ILOp::PtrAdd {
                dst: dst.clone(),
                base: base.clone(),
                index: index.clone(),
                element_size: 8,
            },
        };
        for (down, coefficient) in [(true, -8), (false, 8)] {
            let mut block = R2ILBlock::new(0x1000, 4);
            block.push(R2ILOp::IntZExt {
                dst: index.clone(),
                src: Varnode::register(8, 4),
            });
            block.push(sum(down));
            block.push(R2ILOp::Load {
                dst: Varnode::unique(0x28, 1),
                space: SpaceId::Ram,
                addr: dst.clone(),
                ordering: r2il::AccessOrdering::Plain,
            });
            let artifact = SsaArtifact::for_decompile_with_interface(
                &[block],
                Some(&aarch64_two_arg_arch()),
                exact_parameter_interface(b"pointer-difference", 2),
            )
            .expect("artifact");
            let address = artifact
                .addresses()
                .parameter_expression(value_named(&artifact, "tmp:1000:20"))
                .expect("x0 plus an index");
            let terms = (address.terms.iter()).map(|term| term.coefficient);
            assert_eq!(terms.collect::<Vec<_>>(), [coefficient]);
        }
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
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x30, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x20, 8),
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x60, 8),
            space: SpaceId::Ram,
            addr: Varnode::register(16, 8),
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x80, 8),
            space: SpaceId::Ram,
            addr: Varnode::register(16, 8),
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
        });
        entry.push(R2ILOp::Branch {
            target: Varnode::constant(0x1004, 8),
        });

        let mut header = R2ILBlock::new(0x1004, 4);
        header.push(R2ILOp::Load {
            dst: Varnode::unique(0x10, 8),
            space: SpaceId::Ram,
            addr: Varnode::register(16, 8),
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x10, 1),
            space: SpaceId::Ram,
            addr: Varnode::register(8, 8),
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x18, 8),
            val: Varnode::register(8, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x20, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x30, 8),
            val: Varnode::register(8, 4),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x28, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x20, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
        });
        extra(&mut block);
        let (dst, addr) = (Varnode::unique(0x28, 8), Varnode::unique(0x10, 8));
        block.push(if reload_guarded {
            R2ILOp::LoadGuarded {
                dst,
                space: SpaceId::Ram,
                addr,
                guard: Varnode::register(8, 1),
                ordering: r2il::AccessOrdering::Plain,
            }
        } else {
            R2ILOp::Load {
                dst,
                space: SpaceId::Ram,
                addr,
                ordering: r2il::AccessOrdering::Plain,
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
                ordering: r2il::AccessOrdering::Plain,
            }
        } else {
            R2ILOp::Store {
                space: SpaceId::Ram,
                addr,
                val,
                ordering: r2il::AccessOrdering::Plain,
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
                ordering: r2il::AccessOrdering::Plain,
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
                ordering: r2il::AccessOrdering::Plain,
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
                ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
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
            ordering: r2il::AccessOrdering::Plain,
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
