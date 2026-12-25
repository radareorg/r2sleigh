//! Which values leave a function through its calling convention.
//!
//! A `Return` op names the instruction pointer, because that is what the machine
//! jumps to. That a register also carries the answer is a property of the calling
//! convention, and no operation in the lifted body records it. The consequence is
//! that the value a function returns has no reader anywhere in its own SSA: every
//! merge in an exit block reports zero uses, including the one holding the result.
//!
//! Reading that as deadness is wrong three times over. A carrier is refused
//! because nothing certifies a return. A test for whether a value is worth naming
//! cannot separate one that matters from one that does not. A merge that has to
//! survive looks exactly like one that could be dropped.
//!
//! This says the missing part out loud: at each block that returns, the values
//! sitting in the registers the caller is entitled to read are live, and being
//! read by the caller is a use like any other.

use std::collections::{BTreeMap, BTreeSet};

use crate::CanonicalStorageId;
use crate::function::SSAFunction;
use crate::graph::{BlockId, SsaGraph, ValueId};

/// What reaches the returning blocks in some storages, every return answered by linear passes
/// (D443, doc/adr-result-side.md "D443 as built"): the aggregate interface recovery reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ReturnReach {
    /// Each definition that reaches some return.
    values: crate::dense::IdSet<ValueId>,
    /// Every returning block, resolved or not.
    returns: BTreeSet<u64>,
    /// Return blocks where no definition of a return register could be found.
    unresolved: BTreeSet<u64>,
    /// The unresolved blocks a call or a supervisor call left holding a value nothing states.
    clobbered: BTreeSet<u64>,
    /// The returns a path reaches from the entry writing none of some storage.
    from_entry: BTreeSet<u64>,
}

/// The values a function hands back to its caller, and which return hands back each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "the members of one entity (a certificate, carrier, return or component): a few ids each, where a dense index would cost O(values) per entity"
    )
)]
pub struct FunctionLiveOut {
    reach: ReturnReach,
    /// The values each returning block hands back, by the block's address.
    by_return: BTreeMap<u64, BTreeSet<ValueId>>,
}

/// Whether `last` is a direct tail transfer out of the body to a callee that leaves every one of
/// `storages` as it found it (D212): its block hands back what reaches it, as a return does.
fn passing_tail(
    func: &SSAFunction,
    graph: &SsaGraph,
    last: &crate::op::SSAOp<ValueId>,
    storages: &[CanonicalStorageId],
) -> bool {
    let crate::op::SSAOp::Branch { target, .. } = last else {
        return false;
    };
    let Some(target) = (graph.value(*target)).and_then(|value| value.canonical_storage) else {
        return false;
    };
    target.space == crate::CanonicalStorageSpace::Ram
        && graph.block_id_for_addr(target.offset).is_none()
        && !storages.is_empty()
        && (storages.iter()).all(|storage| func.call_passes(target.offset, *storage))
}
/// Whether `block`, walked back until `return_storage` is covered, covers it, and whether a call
/// ends the walk first; `record` takes each definition read (adr-call-boundary.md). O(ops + phis).
fn reach_in_block(
    func: &SSAFunction,
    graph: &SsaGraph,
    block: BlockId,
    return_storage: CanonicalStorageId,
    record: &mut dyn FnMut(ValueId),
) -> (bool, bool) {
    let storage_of = |id: &ValueId| graph.value(*id)?.canonical_storage;
    let ops = || (graph.op_insts(block).iter()).filter_map(|inst| graph.op(*inst));
    let mut defined_here = false;
    // Whether a call on this path leaves the return register holding a
    // value this function never defines.
    let mut clobbered = false;
    // The last write to the location wins, and one write need not be the whole value: walk back
    // until the location is covered, naming every definition the caller reads.
    for op in ops().rev() {
        // The shared rule, so this walk and the return boundary's cannot drift.
        if crate::reaching_rules::op_ends_reaching_walk(func, graph, op, return_storage) {
            clobbered = true;
            break;
        }
        let Some(dst) = op.dst() else {
            continue;
        };
        let Some(storage) = storage_of(dst) else {
            continue;
        };
        if !contributes_to(storage, return_storage) {
            continue;
        }
        record(*dst);
        if covers_fully(storage, return_storage) {
            defined_here = true;
            break;
        }
    }
    // Only a write covering the whole return storage replaces the merge; a narrower one leaves the
    // rest to the phi. Asked once, of the first phi that contributes: one scan of the ops per block.
    let mut overwritten = None;
    let phis = (graph.phi_insts(block).iter()).filter_map(|inst| graph.inst(*inst)?.output);
    for phi in phis {
        let Some(storage) = storage_of(&phi) else {
            continue;
        };
        if !contributes_to(storage, return_storage) {
            continue;
        }
        let overwritten = *overwritten.get_or_insert_with(|| {
            ops().any(|op| {
                (op.dst().and_then(storage_of))
                    .is_some_and(|written| covers_fully(written, return_storage))
            })
        });
        if overwritten {
            continue;
        }
        defined_here |= covers_fully(storage, return_storage);
        record(phi);
    }
    (defined_here, clobbered)
}

/// Whether a write puts some of the returned bytes in place.
///
/// A `CanonicalLocation` is the register; a `CanonicalStorageId`'s size is only
/// how much of it one access took. `AL` and `RAX` are one place, so a write to
/// either contributes to what the caller reads out of that place.
fn contributes_to(write: CanonicalStorageId, return_storage: CanonicalStorageId) -> bool {
    write.location() == return_storage.location() && write.size > 0
}

/// Whether a write supplies every byte the caller reads.
///
/// Only such a write ends the backward walk: a narrower one leaves the
/// remaining bytes to whatever wrote them earlier.
fn covers_fully(write: CanonicalStorageId, return_storage: CanonicalStorageId) -> bool {
    write.location() == return_storage.location() && write.size >= return_storage.size
}

/// A block the walk reached.
const REACHED: u8 = 1;
/// A block that records a definition of the storage.
const RECORDS: u8 = 2;
/// A block whose write covers the storage or whose call clobbers it: the walk ends there.
const STOPS: u8 = 4;

/// Each block's flags, kept across walks: a walk clears only the blocks it touched, so it costs its
/// region, and the O(B) cells are paid once per body.
struct Marks {
    flags: crate::dense::IdVec<BlockId, u8>,
    touched: Vec<BlockId>,
}

impl Marks {
    fn new(blocks: usize) -> Self {
        Self {
            flags: crate::dense::IdVec::filled(blocks, 0),
            touched: Vec::new(),
        }
    }

    fn get(&self, block: BlockId) -> Option<u8> {
        self.flags.get(block).copied()
    }

    fn set(&mut self, block: BlockId, bits: u8) {
        if self.flags[block] == 0 && bits != 0 {
            self.touched.push(block);
        }
        self.flags[block] |= bits;
    }

    fn len(&self) -> usize {
        self.flags.len()
    }

    /// Every touched block back to no flags. O(blocks touched).
    fn cleared(mut self) -> Self {
        for block in self.touched.drain(..) {
            self.flags[block] = 0;
        }
        self
    }
}

impl std::ops::Index<BlockId> for Marks {
    type Output = u8;

    fn index(&self, block: BlockId) -> &u8 {
        &self.flags[block]
    }
}

/// One storage walked back from `from`, each block read once by `reach_in_block` (D443): what each
/// block answers, and the edges `(predecessor, block)` the walk went on along. O(ops + phis + E).
struct Region {
    flags: Marks,
    /// Each definition a reached block records, with that block; a definition is recorded once.
    recorded: Vec<(BlockId, ValueId)>,
    clobbers: Vec<BlockId>,
    continued: Vec<(BlockId, BlockId)>,
    visits: u64,
}

impl Region {
    /// The walk over the reached blocks alone, given `marks` cleared: their O(B) cells go unpaid.
    fn walk(
        func: &SSAFunction,
        graph: &SsaGraph,
        storage: CanonicalStorageId,
        from: &[BlockId],
        marks: Marks,
    ) -> Self {
        let mut region = Self {
            flags: marks,
            recorded: Vec::new(),
            clobbers: Vec::new(),
            continued: Vec::new(),
            visits: 0,
        };
        let mut pending = Vec::new();
        for block in from {
            region.reach(*block, &mut pending);
        }
        // Each block is pushed once, when first reached, so the walk ends after every block.
        while let Some(block) = pending.pop() {
            if region.read(func, graph, storage, block) {
                region.go_on(func, graph, block, &mut pending);
            }
        }
        region
    }

    /// Read `block` once: what it records, and whether the walk goes on past it.
    fn read(
        &mut self,
        func: &SSAFunction,
        graph: &SsaGraph,
        storage: CanonicalStorageId,
        block: BlockId,
    ) -> bool {
        self.visits += 1;
        let before = self.recorded.len();
        let (defined, clobbered) = reach_in_block(func, graph, block, storage, &mut |value| {
            self.recorded.push((block, value));
        });
        let records = self.recorded.len() > before;
        self.flags.set(block, if records { RECORDS } else { 0 });
        self.flags
            .set(block, if defined || clobbered { STOPS } else { 0 });
        if clobbered {
            self.clobbers.push(block);
        }
        !defined && !clobbered
    }

    /// Reach each predecessor of `block` the walk goes on to, noting the edge.
    fn go_on(
        &mut self,
        func: &SSAFunction,
        graph: &SsaGraph,
        block: BlockId,
        pending: &mut Vec<BlockId>,
    ) {
        let Some(addr) = graph.block(block).map(|block| block.addr) else {
            return;
        };
        for predecessor in func.predecessors(addr) {
            self.visits += 1;
            if let Some(predecessor) = graph.block_id_for_addr(predecessor) {
                self.continued.push((predecessor, block));
                self.reach(predecessor, pending);
            }
        }
    }

    /// Each `returning` block's recorded values, by a walk back from each over the `found` blocks
    /// alone: a block reaching no definition adds none. O(R (B + E)) at worst; the visits.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "the members of one entity (a certificate, carrier, return or component): a few ids each, where a dense index would cost O(values) per entity"
        )
    )]
    fn handed_back(
        &self,
        found: &crate::dense::IdSet<BlockId>,
        returning: &[(BlockId, u64)],
        by_return: &mut BTreeMap<u64, BTreeSet<ValueId>>,
    ) -> u64 {
        let blocks = self.flags.len();
        let back = (self.continued.iter()).map(|(predecessor, block)| (*block, *predecessor));
        let back = crate::dense::Csr::from_pairs(blocks, back);
        let defined = crate::dense::Csr::from_pairs(blocks, self.recorded.iter().copied());
        let (rep, mut walked) = Self::chain_heads(found, &back, &defined);
        let mut stamps = crate::dense::IdVec::filled(blocks, 0u32);
        for (stamp, (block, addr)) in
            (1..).zip(returning.iter().filter(|(b, _)| found.contains(*b)))
        {
            stamps[rep[*block]] = stamp;
            let mut pending = vec![rep[*block]];
            let here = by_return.entry(*addr).or_default();
            // Each block is stamped once per return, so each walk ends.
            while let Some(block) = pending.pop() {
                let (values, next) = (defined.get(block), back.get(block));
                walked += 1 + (values.len() + next.len()) as u64;
                here.extend(values.iter().copied());
                let fresh = (next.iter()).filter(|next| found.contains(**next));
                let fresh = fresh.map(|next| rep[*next]);
                let fresh =
                    fresh.filter(|next| std::mem::replace(&mut stamps[*next], stamp) != stamp);
                pending.extend(fresh);
            }
        }
        walked
    }

    /// Each found block's head: itself, or where it records nothing and goes on to one found
    /// block, that block's head, which hands back the same values. O(B + E).
    fn chain_heads(
        found: &crate::dense::IdSet<BlockId>,
        back: &crate::dense::Csr<BlockId, BlockId>,
        defined: &crate::dense::Csr<BlockId, ValueId>,
    ) -> (crate::dense::IdVec<BlockId, BlockId>, u64) {
        let mut rep = crate::dense::IdVec::from_fn(back.len(), |block: BlockId| block);
        let mut settled = crate::dense::IdSet::new(back.len());
        let (mut visits, mut chain) = (0, Vec::new());
        // Each block is settled once, so each chain ends; it ends at a head or a settled block.
        for start in found.iter() {
            let mut at = start;
            while settled.insert(at) {
                chain.push(at);
                visits += 1 + back.get(at).len() as u64;
                match Self::passes_on(found, back, defined, at) {
                    Some(next) => at = next,
                    None => break,
                }
            }
            let head = rep[at];
            for block in chain.drain(..) {
                rep[block] = head;
            }
        }
        (rep, visits)
    }

    /// The one found block `at` goes on to, where `at` records nothing.
    fn passes_on(
        found: &crate::dense::IdSet<BlockId>,
        back: &crate::dense::Csr<BlockId, BlockId>,
        defined: &crate::dense::Csr<BlockId, ValueId>,
        at: BlockId,
    ) -> Option<BlockId> {
        let mut next = back.get(at).iter().filter(|next| found.contains(**next));
        match (defined.get(at).is_empty(), next.next(), next.next()) {
            (true, Some(only), None) => Some(*only),
            _ => None,
        }
    }

    fn reach(&mut self, block: BlockId, pending: &mut Vec<BlockId>) {
        if (self.flags.get(block)).is_some_and(|flags| flags & REACHED == 0) {
            self.flags.set(block, REACHED);
            pending.push(block);
        }
    }

    /// The blocks whose walk back reaches a seed: one pass forward along the continued edges,
    /// admitting a block where `admits` its flags. Each block is marked once: O(B + E).
    fn spread(
        &mut self,
        forward: &crate::dense::Csr<BlockId, BlockId>,
        seeds: impl IntoIterator<Item = BlockId>,
        admits: impl Fn(u8) -> bool,
    ) -> crate::dense::IdSet<BlockId> {
        let mut marked = crate::dense::IdSet::new(self.flags.len());
        let mut pending = seeds
            .into_iter()
            .filter(|seed| marked.insert(*seed))
            .collect::<Vec<_>>();
        while let Some(block) = pending.pop() {
            let next = forward.get(block);
            self.visits += 1 + next.len() as u64;
            let flags = &self.flags;
            let fresh = (next.iter().copied()).filter(|next| admits(flags[*next]));
            pending.extend(fresh.filter(|next| marked.insert(*next)));
        }
        marked
    }

    /// Per return, whether its walk records a definition, reaches a clobber, and reaches the
    /// entry having written none: the old per-return walk's three answers, in three passes.
    fn answers(&mut self, func: &SSAFunction, graph: &SsaGraph) -> Answers {
        let forward =
            crate::dense::Csr::from_pairs(self.flags.len(), self.continued.iter().copied());
        let records = (self.recorded.iter())
            .map(|(block, _)| *block)
            .collect::<Vec<_>>();
        let clobbers = std::mem::take(&mut self.clobbers);
        let found = self.spread(&forward, records, |_| true);
        let clobbered = self.spread(&forward, clobbers, |_| true);
        // A path holds no write from the entry only through blocks that neither record nor stop.
        let clear = |flags: u8| flags & REACHED != 0 && flags & (RECORDS | STOPS) == 0;
        let entry = (graph.block_id_for_addr(func.entry)).filter(|entry| clear(self.flags[*entry]));
        let from_entry = self.spread(&forward, entry, |flags| flags & RECORDS == 0);
        Answers {
            found,
            clobbered,
            from_entry,
        }
    }
}

/// One storage's answers for every block the walk reached.
struct Answers {
    found: crate::dense::IdSet<BlockId>,
    clobbered: crate::dense::IdSet<BlockId>,
    from_entry: crate::dense::IdSet<BlockId>,
}

/// The returning blocks of `graph`, set aside those in `set_aside`.
fn returning_blocks(
    func: &SSAFunction,
    graph: &SsaGraph,
    storages: &[CanonicalStorageId],
    set_aside: &crate::dense::IdSet<BlockId>,
) -> Vec<(BlockId, u64)> {
    (graph.blocks.iter())
        .filter(|block| returns(func, graph, block, storages))
        .filter(|block| !set_aside.contains(block.id))
        .map(|block| (block.id, block.addr))
        .collect()
}

impl ReturnReach {
    /// What reaches every return in `storages`. O(ops + phis + B + E + R log R) per storage,
    /// where a walk per return costs O(R (B + E)).
    #[cfg_attr(feature = "work-meter", track_caller)]
    pub(crate) fn over(
        func: &SSAFunction,
        graph: &SsaGraph,
        storages: &[CanonicalStorageId],
    ) -> Self {
        Self::beside(func, graph, storages, &BTreeSet::new())
    }

    /// The same over the returns not `set_aside`. Cost as above.
    #[cfg_attr(feature = "work-meter", track_caller)]
    pub(crate) fn beside(
        func: &SSAFunction,
        graph: &SsaGraph,
        storages: &[CanonicalStorageId],
        set_aside: &BTreeSet<u64>,
    ) -> Self {
        let aside = (set_aside.iter()).filter_map(|addr| graph.block_id_for_addr(*addr));
        let aside = aside.collect::<crate::dense::IdSet<_>>();
        let (reach, visits) = Self::regions(func, graph, storages, &aside, |_, _, _| {});
        crate::dense::count_visits(visits);
        reach
    }

    /// The answers, each storage's region handed to `each` (with its `found` blocks) before it goes.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            scan_in_loop,
            reason = "one walk per storage, an interface's one or two result registers"
        )
    )]
    fn regions(
        func: &SSAFunction,
        graph: &SsaGraph,
        storages: &[CanonicalStorageId],
        set_aside: &crate::dense::IdSet<BlockId>,
        mut each: impl FnMut(&Region, &crate::dense::IdSet<BlockId>, &[(BlockId, u64)]),
    ) -> (Self, u64) {
        // Two storages at one location would share definitions, which a per-return union
        // counted once; every interface names distinct registers.
        debug_assert!(
            (storages.iter().map(|storage| storage.location()))
                .collect::<BTreeSet<_>>()
                .len()
                == storages.len(),
            "{storages:?}"
        );
        if storages.is_empty() {
            return (Self::default(), 0);
        }
        let returning = returning_blocks(func, graph, storages, set_aside);
        let mut reach = Self {
            values: crate::dense::IdSet::new(graph.values.len()),
            returns: returning.iter().map(|(_, addr)| *addr).collect(),
            ..Self::default()
        };
        let from = returning
            .iter()
            .map(|(block, _)| *block)
            .collect::<Vec<_>>();
        let mut visits = 0;
        let mut marks = Marks::new(graph.blocks.len());
        for storage in storages {
            let mut region = Region::walk(func, graph, *storage, &from, marks);
            let answers = region.answers(func, graph);
            reach.answer(&answers, &returning);
            (region.recorded.iter()).for_each(|(_, value)| {
                reach.values.insert(*value);
            });
            each(&region, &answers.found, &returning);
            visits += region.visits + (returning.len() + region.recorded.len()) as u64;
            marks = region.flags.cleared();
        }
        (reach, visits)
    }

    /// Each return's answers in one storage: unresolved where its walk records nothing, reaches a
    /// clobber or reaches the entry unwritten. O(R log R).
    fn answer(&mut self, answers: &Answers, returning: &[(BlockId, u64)]) {
        for (block, addr) in returning {
            let found = answers.found.contains(*block);
            let clobbered = answers.clobbered.contains(*block);
            let from_entry = answers.from_entry.contains(*block);
            if !found || clobbered || from_entry {
                self.unresolved.insert(*addr);
            }
            if clobbered {
                self.clobbered.insert(*addr);
            }
            if from_entry {
                self.from_entry.insert(*addr);
            }
        }
    }

    /// `over`; where no storage is stated, every return unresolved as `unstated`. Cost as `over`.
    #[cfg_attr(feature = "work-meter", track_caller)]
    pub(crate) fn stated(
        func: &SSAFunction,
        graph: &SsaGraph,
        storages: &[CanonicalStorageId],
    ) -> Self {
        match storages.is_empty() {
            true => Self::unstated(crate::semantic::BuildFacts::bare(func), graph),
            false => Self::over(func, graph, storages),
        }
    }

    /// Where no interface states a result: every returning block, none resolved, and no callee
    /// read, so a restatement keeps it (D289). `O(blocks)`.
    pub(crate) fn unstated(build: crate::semantic::BuildFacts<'_>, graph: &SsaGraph) -> Self {
        let returning = (graph.blocks.iter())
            .filter(|block| returns_plainly(build.cfg(), graph, block))
            .map(|block| block.addr)
            .collect::<BTreeSet<_>>();
        Self {
            unresolved: returning.clone(),
            returns: returning,
            ..Self::default()
        }
    }

    /// Whether the caller reads this value once the function returns.
    pub(crate) fn contains(&self, value: ValueId) -> bool {
        self.values.contains(value)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = ValueId> + '_ {
        self.values.iter()
    }

    pub(crate) fn len(&self) -> usize {
        self.values.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    pub(crate) fn into_values(self) -> crate::dense::IdSet<ValueId> {
        self.values
    }

    /// Returning blocks whose outgoing register value this pass could not name.
    pub(crate) fn unresolved_blocks(&self) -> impl Iterator<Item = u64> + '_ {
        self.unresolved.iter().copied()
    }

    /// Unresolved returning blocks where a call or a supervisor call, not the entry, holds the register.
    pub(crate) fn clobbered_blocks(&self) -> impl Iterator<Item = u64> + '_ {
        self.clobbered.iter().copied()
    }

    /// Whether any block returns, resolved or not.
    pub(crate) fn has_returns(&self) -> bool {
        !self.returns.is_empty()
    }

    /// No definition reaches a return, or some path reaches one from the entry writing none.
    pub(crate) fn unwritten(&self) -> bool {
        self.values.is_empty() || !self.from_entry.is_empty()
    }
}

impl FunctionLiveOut {
    /// `ReturnReach::stated`, and per return the values it hands back: a walk each over the blocks
    /// reaching a definition, O(R (B + E)) at worst (D443): read by the collection, once per body.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "the members of one entity (a certificate, carrier, return or component): a few ids each, where a dense index would cost O(values) per entity"
        )
    )]
    #[cfg_attr(feature = "work-meter", track_caller)]
    pub fn compute(
        func: &SSAFunction,
        graph: &SsaGraph,
        return_storages: &[CanonicalStorageId],
    ) -> Self {
        if return_storages.is_empty() {
            let reach = ReturnReach::stated(func, graph, return_storages);
            return Self {
                reach,
                by_return: BTreeMap::new(),
            };
        }
        let mut by_return = BTreeMap::<u64, BTreeSet<ValueId>>::new();
        let mut walked = 0;
        let none = crate::dense::IdSet::default();
        let (reach, visits) = ReturnReach::regions(
            func,
            graph,
            return_storages,
            &none,
            |region, found, returning| {
                walked += region.handed_back(found, returning, &mut by_return);
            },
        );
        crate::dense::count_visits(visits + walked);
        Self { reach, by_return }
    }

    /// `ReturnReach::unstated`, with no per-return sets.
    pub(crate) fn unstated(build: crate::semantic::BuildFacts<'_>, graph: &SsaGraph) -> Self {
        Self {
            reach: ReturnReach::unstated(build, graph),
            by_return: BTreeMap::new(),
        }
    }

    /// The same, with the returning `blocks` set aside.
    pub(crate) fn without(&self, blocks: &BTreeSet<u64>) -> Self {
        let mut kept = Self::default();
        for (addr, values) in (self.by_return.iter()).filter(|(addr, _)| !blocks.contains(addr)) {
            values.iter().for_each(|value| {
                kept.reach.values.insert(*value);
            });
            kept.by_return.insert(*addr, values.clone());
        }
        let reach = &self.reach;
        kept.reach.returns = reach.returns.difference(blocks).copied().collect();
        kept.reach.unresolved = reach.unresolved.difference(blocks).copied().collect();
        kept.reach.clobbered = reach.clobbered.difference(blocks).copied().collect();
        kept.reach.from_entry = reach.from_entry.difference(blocks).copied().collect();
        kept
    }

    /// The aggregate facts, without the per-return sets.
    pub(crate) fn reach(&self) -> &ReturnReach {
        &self.reach
    }

    /// Whether the caller reads this value once the function returns.
    pub fn contains(&self, value: ValueId) -> bool {
        self.reach.contains(value)
    }

    pub fn iter(&self) -> impl Iterator<Item = ValueId> + '_ {
        self.reach.iter()
    }

    pub fn len(&self) -> usize {
        self.reach.len()
    }

    pub fn is_empty(&self) -> bool {
        self.reach.is_empty()
    }

    /// What each returning block hands back, by the block's address.
    pub fn by_return(
        &self,
    ) -> impl Iterator<Item = (u64, impl Iterator<Item = ValueId> + '_)> + '_ {
        self.by_return
            .iter()
            .map(|(addr, values)| (*addr, values.iter().copied()))
    }

    /// Returning blocks whose outgoing register value this pass could not name.
    pub fn unresolved_blocks(&self) -> impl Iterator<Item = u64> + '_ {
        self.reach.unresolved_blocks()
    }

    /// Unresolved returning blocks where a call or a supervisor call, not the entry, holds the register.
    pub fn clobbered_blocks(&self) -> impl Iterator<Item = u64> + '_ {
        self.reach.clobbered_blocks()
    }

    /// Whether any block returns, resolved or not.
    pub fn has_returns(&self) -> bool {
        self.reach.has_returns()
    }
}

/// The values a body defines that reach the end of a block, one walk per question over one body's
/// marks: O(B) once, then O(ops + phis + E + k log k) of the walked region, k values found.
pub(crate) struct Reaching<'a> {
    func: &'a SSAFunction,
    graph: &'a SsaGraph,
    marks: Option<Marks>,
}

impl<'a> Reaching<'a> {
    pub(crate) fn new(func: &'a SSAFunction, graph: &'a SsaGraph) -> Self {
        Self {
            func,
            graph,
            marks: None,
        }
    }

    /// What reaches the end of block `from` in `storage`, in id order.
    #[cfg_attr(feature = "work-meter", track_caller)]
    pub(crate) fn from(&mut self, storage: CanonicalStorageId, from: u64) -> Vec<ValueId> {
        let from = self
            .graph
            .block_id_for_addr(from)
            .into_iter()
            .collect::<Vec<_>>();
        let blocks = self.graph.blocks.len();
        let marks = (self.marks.take()).unwrap_or_else(|| Marks::new(blocks));
        let region = Region::walk(self.func, self.graph, storage, &from, marks);
        let mut values = (region.recorded.iter())
            .map(|(_, value)| *value)
            .collect::<Vec<_>>();
        values.sort_unstable();
        crate::dense::count_visits(region.visits + values.len() as u64);
        self.marks = Some(region.flags.cleared());
        values
    }
}

/// Whether `block` returns; a predicated return (`bxeq lr`) is one the terminator does not name.
#[inline]
fn returns(
    func: &SSAFunction,
    graph: &SsaGraph,
    block: &crate::graph::GraphBlock,
    return_storages: &[CanonicalStorageId],
) -> bool {
    let last = graph.op_insts(block.id).last();
    returns_plainly(func.cfg(), graph, block)
        || (last.and_then(|inst| graph.op(*inst)))
            .is_some_and(|last| passing_tail(func, graph, last, return_storages))
}

/// Whether `block` returns by its terminator or a `Return` operation, whatever any callee states.
fn returns_plainly(
    cfg: &crate::cfg::CFG,
    graph: &SsaGraph,
    block: &crate::graph::GraphBlock,
) -> bool {
    let last = graph.op_insts(block.id).last();
    let last = last.and_then(|inst| graph.op(*inst));
    (cfg.get_block(block.addr)).is_some_and(|cfg| cfg.is_return())
        || matches!(last, Some(crate::op::SSAOp::Return { .. }))
}

/// Whether anything at all reads a value: an operation in the body, or the caller.
///
/// Every rule that asks "is this read?" has until now asked the use list alone,
/// which cannot see past the end of the function. Asking both is what makes the
/// question answerable for a value that exists in order to be returned.
pub(crate) fn is_read(graph: &SsaGraph, live_out: &FunctionLiveOut, value: ValueId) -> bool {
    !graph.use_sites(value).is_empty() || live_out.contains(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CanonicalStorageSpace;
    use crate::function::SSAFunction;
    use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, SpaceId, Varnode};

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode::new(SpaceId::Register, offset, size)
    }

    fn x86_64_arch() -> crate::Arch {
        crate::Arch::new(x86_64_arch_spec())
    }

    fn x86_64_arch_spec() -> ArchSpec {
        let mut arch = ArchSpec::new("x86-64");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("RAX", 0, 8));
        arch.add_register(RegisterDef::new("EAX", 0, 4));
        arch.add_register(RegisterDef::new("RCX", 8, 8));
        arch.add_register(RegisterDef::new("RIP", 0x288, 8));
        arch
    }

    /// A block recording nothing with one found successor takes that block's head; a recording
    /// block, a merge and a block outside `found` head themselves; each found block visited once.
    #[test]
    fn chain_heads_skip_the_blocks_that_only_pass_on() {
        let found = [0, 1, 2, 3, 4]
            .map(BlockId)
            .into_iter()
            .collect::<crate::dense::IdSet<_>>();
        let edges = [(1, 0), (2, 1), (3, 1), (3, 2), (4, 3), (5, 4)];
        let back = crate::dense::Csr::from_pairs(6, edges.map(|(b, p)| (BlockId(b), BlockId(p))));
        let defined = crate::dense::Csr::from_pairs(6, [(BlockId(0), ValueId(9))]);
        let (rep, visits) = Region::chain_heads(&found, &back, &defined);
        let heads = (0..6)
            .map(|block| rep[BlockId(block)].0)
            .collect::<Vec<_>>();
        assert_eq!(heads, [0, 0, 0, 3, 3, 5]);
        assert_eq!(visits, 10);
    }

    #[test]
    fn a_predicated_return_hands_back_what_its_register_holds() {
        // `rax = 7; if (rcx == 0) return;` then `rax = 9; return`: both returns hand back a value.
        let predicated = R2ILBlock {
            addr: 0x1000,
            size: 4,
            ops: vec![
                R2ILOp::Copy {
                    dst: reg(0, 8),
                    src: Varnode::constant(7, 8),
                },
                R2ILOp::IntNotEqual {
                    dst: Varnode::unique(0x10, 1),
                    a: reg(8, 8),
                    b: Varnode::constant(0, 8),
                },
                R2ILOp::CBranch {
                    target: Varnode::new(SpaceId::Ram, 0x1004, 8),
                    cond: Varnode::unique(0x10, 1),
                },
                R2ILOp::Return {
                    target: reg(0x288, 8),
                },
            ],
            ..R2ILBlock::default()
        };
        let plain = R2ILBlock {
            addr: 0x1004,
            size: 4,
            ops: vec![
                R2ILOp::Copy {
                    dst: reg(0, 8),
                    src: Varnode::constant(9, 8),
                },
                R2ILOp::Return {
                    target: reg(0x288, 8),
                },
            ],
            ..R2ILBlock::default()
        };
        let func = SSAFunction::from_blocks_with_arch(&[predicated, plain], Some(&x86_64_arch()))
            .expect("ssa");
        let graph = SsaGraph::from_function(&func);
        let live = FunctionLiveOut::compute(&func, &graph, &x86_64_return_storages());
        assert_eq!(
            live.by_return().map(|(block, _)| block).collect::<Vec<_>>(),
            vec![0x1000, 0x1004]
        );
    }

    /// A body that computes into the return register and returns.
    fn returning_function() -> SSAFunction {
        let block = R2ILBlock {
            addr: 0x1000,
            size: 4,
            ops: vec![
                R2ILOp::Copy {
                    dst: reg(0, 8),
                    src: Varnode::constant(7, 8),
                },
                R2ILOp::Return {
                    target: reg(0x288, 8),
                },
            ],
            ..R2ILBlock::default()
        };
        SSAFunction::from_blocks_with_arch(&[block], Some(&x86_64_arch())).expect("ssa")
    }

    #[test]
    fn a_value_put_in_the_return_register_before_a_call_does_not_leave_the_function() {
        // `rax = 7; call rcx; ret` -- the callee owns `rax` when it returns, so
        // the seven is not what this function hands back, and nothing in the
        // function names what does.
        let block = R2ILBlock {
            addr: 0x1000,
            size: 4,
            ops: vec![
                R2ILOp::Copy {
                    dst: reg(0, 8),
                    src: Varnode::constant(7, 8),
                },
                R2ILOp::CallInd { target: reg(8, 8) },
                R2ILOp::Return {
                    target: reg(0x288, 8),
                },
            ],
            ..R2ILBlock::default()
        };
        let func = SSAFunction::from_blocks_with_arch(&[block], Some(&x86_64_arch())).expect("ssa");
        let graph = SsaGraph::from_function(&func);
        let live = FunctionLiveOut::compute(
            &func,
            &graph,
            &[CanonicalStorageId {
                space: CanonicalStorageSpace::Register,
                offset: 0,
                size: 8,
            }],
        );
        assert!(live.is_empty(), "{live:?}");
        assert_eq!(live.unresolved_blocks().collect::<Vec<_>>(), vec![0x1000]);
    }

    #[test]
    fn canonical_return_storage_is_invariant_under_abi_name_collision() {
        let mut renamed = x86_64_arch_spec();
        for register in &mut renamed.registers {
            if register.offset == 0 {
                register.name = if register.size == 8 { "rdi" } else { "edi" }.to_string();
            }
        }
        let block = R2ILBlock {
            addr: 0x1000,
            size: 4,
            ops: vec![
                R2ILOp::Copy {
                    dst: reg(0, 8),
                    src: Varnode::constant(7, 8),
                },
                R2ILOp::Return {
                    target: reg(0x288, 8),
                },
            ],
            ..R2ILBlock::default()
        };
        let function =
            SSAFunction::from_blocks_with_arch(&[block], Some(&crate::Arch::from(renamed.clone())))
                .expect("ssa");
        let graph = SsaGraph::from_function(&function);

        let live = FunctionLiveOut::compute(&function, &graph, &x86_64_return_storages());

        assert_eq!(live.len(), 1);
        assert!(live.unresolved_blocks().next().is_none());
    }

    fn x86_64_return_storages() -> [CanonicalStorageId; 1] {
        [CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset: 0,
            size: 8,
        }]
    }

    #[test]
    fn the_value_a_function_returns_is_read_even_with_no_use_sites() {
        let func = returning_function();
        let graph = SsaGraph::from_function(&func);
        let live = FunctionLiveOut::compute(&func, &graph, &x86_64_return_storages());

        assert_eq!(
            live.len(),
            1,
            "the return register value should be live out"
        );
        let value = live.iter().next().expect("one live value");
        // This is the case the use list alone gets wrong.
        assert!(graph.use_sites(value).is_empty());
        assert!(is_read(&graph, &live, value));
    }

    #[test]
    fn only_the_last_write_to_a_return_storage_is_live_out() {
        let block = R2ILBlock {
            addr: 0x1000,
            size: 4,
            ops: vec![
                R2ILOp::Copy {
                    dst: reg(0, 8),
                    src: Varnode::constant(1, 8),
                },
                R2ILOp::Copy {
                    dst: reg(0, 8),
                    src: Varnode::constant(2, 8),
                },
                R2ILOp::Return {
                    target: reg(0x288, 8),
                },
            ],
            ..R2ILBlock::default()
        };
        let func = SSAFunction::from_blocks_with_arch(&[block], Some(&x86_64_arch())).expect("ssa");
        let graph = SsaGraph::from_function(&func);
        let returned = func.named_blocks().first().expect("one block").ops()[1]
            .dst()
            .and_then(|value| graph.value_id_for_var(value))
            .expect("last return-register definition");

        let live = FunctionLiveOut::compute(&func, &graph, &x86_64_return_storages());

        assert_eq!(live.iter().collect::<Vec<_>>(), vec![returned]);
    }

    #[test]
    fn a_returning_block_that_names_no_return_register_is_reported_not_guessed() {
        let block = R2ILBlock {
            addr: 0x1000,
            size: 4,
            ops: vec![R2ILOp::Return {
                target: reg(0x288, 8),
            }],
            ..R2ILBlock::default()
        };
        let func = SSAFunction::from_blocks_with_arch(&[block], Some(&x86_64_arch())).expect("ssa");
        let graph = SsaGraph::from_function(&func);

        let live = FunctionLiveOut::compute(&func, &graph, &x86_64_return_storages());

        assert!(live.is_empty());
        assert_eq!(live.unresolved_blocks().collect::<Vec<_>>(), vec![0x1000]);
    }

    #[test]
    fn a_value_no_one_reads_and_no_caller_receives_stays_unread() {
        // RCX is written, read by nothing, and is not a register the caller reads.
        let block = R2ILBlock {
            addr: 0x1000,
            size: 4,
            ops: vec![
                R2ILOp::Copy {
                    dst: reg(0, 8),
                    src: Varnode::constant(7, 8),
                },
                R2ILOp::Copy {
                    dst: reg(8, 8),
                    src: Varnode::constant(9, 8),
                },
                R2ILOp::Return {
                    target: reg(0x288, 8),
                },
            ],
            ..R2ILBlock::default()
        };
        let func = SSAFunction::from_blocks_with_arch(&[block], Some(&x86_64_arch())).expect("ssa");
        let graph = SsaGraph::from_function(&func);
        let live = FunctionLiveOut::compute(&func, &graph, &x86_64_return_storages());

        let returned = graph
            .values
            .iter()
            .position(|value| value.var.name().eq_ignore_ascii_case("rax"))
            .map(|index| ValueId(index as u32))
            .expect("a value in the return register");
        let discarded = graph
            .values
            .iter()
            .position(|value| value.var.name().eq_ignore_ascii_case("rcx"))
            .map(|index| ValueId(index as u32))
            .expect("a value in a register the caller does not read");

        assert!(is_read(&graph, &live, returned));
        assert!(
            !is_read(&graph, &live, discarded),
            "live-out must widen what counts as read, not make everything read"
        );
    }
    // The facts below arrived with dead code elimination, which asserted them by
    // running and checking what survived. The pass is gone; the facts are not.
    // Each is a property of the liveness this module computes -- which writes the
    // caller reads out of a return register, and which a later write shadows --
    // so each now asks that question directly instead of through a transformation
    // nobody runs.

    fn storage(offset: u64, size: u32) -> CanonicalStorageId {
        CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size,
        }
    }

    /// A body writing the whole return register and then its low byte.
    fn return_alias_function(whole_name: &str, low_name: &str) -> SSAFunction {
        let mut arch = ArchSpec::new("return-alias-test");
        arch.add_register(RegisterDef::new(whole_name, 0, 8));
        arch.add_register(RegisterDef::sub(low_name, 0, 1, whole_name));
        arch.add_register(RegisterDef::new("pc", 0x80, 8));
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Copy {
            dst: reg(0, 8),
            src: Varnode::constant(0, 8),
        });
        block.push(R2ILOp::Copy {
            dst: reg(0, 1),
            src: Varnode::constant(1, 1),
        });
        block.push(R2ILOp::Return {
            target: reg(0x80, 8),
        });
        SSAFunction::from_blocks_raw(&[block], Some(&crate::Arch::from(arch.clone())))
            .expect("return alias SSA")
    }

    /// A body writing only the low half of the return register.
    fn narrow_return_function() -> SSAFunction {
        let mut arch = ArchSpec::new("narrow-return-test");
        arch.add_register(RegisterDef::new("carrier", 0, 8));
        arch.add_register(RegisterDef::sub("logical_result", 0, 4, "carrier"));
        arch.add_register(RegisterDef::new("pc", 0x80, 8));
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Copy {
            dst: reg(0, 4),
            src: Varnode::constant(7, 4),
        });
        block.push(R2ILOp::Return {
            target: reg(0x80, 8),
        });
        SSAFunction::from_blocks_raw(&[block], Some(&crate::Arch::from(arch.clone())))
            .expect("narrow return SSA")
    }

    /// Two arms writing the whole register, merging, then a low overlay.
    fn return_phi_overlay_function() -> SSAFunction {
        let mut arch = ArchSpec::new("return-phi-overlay-test");
        arch.add_register(RegisterDef::new("carrier", 0, 8));
        arch.add_register(RegisterDef::sub("low_lane", 0, 1, "carrier"));
        arch.add_register(RegisterDef::new("cond", 0x40, 1));
        arch.add_register(RegisterDef::new("pc", 0x80, 8));
        let mut entry = R2ILBlock::new(0x1000, 4);
        entry.push(R2ILOp::CBranch {
            target: Varnode::constant(0x1008, 8),
            cond: reg(0x40, 1),
        });
        let mut left = R2ILBlock::new(0x1004, 4);
        left.push(R2ILOp::Copy {
            dst: reg(0, 8),
            src: Varnode::constant(1, 8),
        });
        left.push(R2ILOp::Branch {
            target: Varnode::constant(0x100c, 8),
        });
        let mut right = R2ILBlock::new(0x1008, 4);
        right.push(R2ILOp::Copy {
            dst: reg(0, 8),
            src: Varnode::constant(2, 8),
        });
        right.push(R2ILOp::Branch {
            target: Varnode::constant(0x100c, 8),
        });
        let mut merge = R2ILBlock::new(0x100c, 4);
        merge.push(R2ILOp::Copy {
            dst: reg(0, 1),
            src: Varnode::constant(3, 1),
        });
        merge.push(R2ILOp::Return {
            target: reg(0x80, 8),
        });
        SSAFunction::from_blocks_raw(
            &[entry, left, right, merge],
            Some(&crate::Arch::from(arch.clone())),
        )
        .expect("return phi overlay SSA")
    }

    /// A body writing the low byte twice, so the first is shadowed.
    fn shadowed_overlay_function(whole_name: &str, low_name: &str) -> SSAFunction {
        let mut arch = ArchSpec::new("shadowed-return-overlay-test");
        arch.add_register(RegisterDef::new(whole_name, 0, 8));
        arch.add_register(RegisterDef::sub(low_name, 0, 1, whole_name));
        arch.add_register(RegisterDef::new("pc", 0x80, 8));
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Copy {
            dst: reg(0, 8),
            src: Varnode::constant(0, 8),
        });
        block.push(R2ILOp::Copy {
            dst: reg(0, 1),
            src: Varnode::constant(1, 1),
        });
        block.push(R2ILOp::Copy {
            dst: reg(0, 1),
            src: Varnode::constant(2, 1),
        });
        block.push(R2ILOp::Return {
            target: reg(0x80, 8),
        });
        SSAFunction::from_blocks_raw(&[block], Some(&crate::Arch::from(arch.clone())))
            .expect("shadowed overlay SSA")
    }

    /// A frame pointer restored from the stack before returning.
    fn frame_pop_function(frame_name: &str, frame_offset: u64) -> SSAFunction {
        let mut arch = ArchSpec::new("frame-pop-test");
        arch.add_register(RegisterDef::new(frame_name, frame_offset, 8));
        arch.add_register(RegisterDef::new("stack_base", 0x40, 8));
        arch.add_register(RegisterDef::new("pc", 0x80, 8));
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Load {
            dst: Varnode::new(SpaceId::Unique, 0x100, 8),
            space: SpaceId::Ram,
            addr: reg(0x40, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(R2ILOp::Copy {
            dst: reg(frame_offset, 8),
            src: Varnode::new(SpaceId::Unique, 0x100, 8),
        });
        // A non-register destination may share the frame pointer's numeric
        // offset, and must not be mistaken for it.
        block.push(R2ILOp::Copy {
            dst: Varnode::new(SpaceId::Unique, frame_offset, 8),
            src: Varnode::constant(0x55, 8),
        });
        block.push(R2ILOp::IntAdd {
            dst: reg(0x40, 8),
            a: reg(0x40, 8),
            b: Varnode::constant(16, 8),
        });
        block.push(R2ILOp::Return {
            target: reg(0x80, 8),
        });
        SSAFunction::from_blocks_raw(&[block], Some(&crate::Arch::from(arch.clone())))
            .expect("frame pop SSA")
    }

    /// A frame pointer restored in a block that then branches to its returns.
    fn predecessor_frame_restore_function(frame_offset: u64, split: bool) -> SSAFunction {
        let mut arch = ArchSpec::new("predecessor-frame-restore-test");
        arch.add_register(RegisterDef::new("frame_carrier", frame_offset, 8));
        arch.add_register(RegisterDef::new("condition", 0x20, 1));
        arch.add_register(RegisterDef::new("stack_base", 0x40, 8));
        arch.add_register(RegisterDef::new("pc", 0x80, 8));
        let mut restore = R2ILBlock::new(0x1000, 4);
        restore.push(R2ILOp::Load {
            dst: Varnode::new(SpaceId::Unique, 0x100, 8),
            space: SpaceId::Ram,
            addr: reg(0x40, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        restore.push(R2ILOp::Copy {
            dst: reg(frame_offset, 8),
            src: Varnode::new(SpaceId::Unique, 0x100, 8),
        });
        if split {
            restore.push(R2ILOp::CBranch {
                target: Varnode::constant(0x1008, 8),
                cond: reg(0x20, 1),
            });
        } else {
            restore.push(R2ILOp::Branch {
                target: Varnode::constant(0x1004, 8),
            });
        }
        let mut first_return = R2ILBlock::new(0x1004, 4);
        first_return.push(R2ILOp::Return {
            target: reg(0x80, 8),
        });
        let mut blocks = vec![restore, first_return];
        if split {
            let mut second_return = R2ILBlock::new(0x1008, 4);
            second_return.push(R2ILOp::Return {
                target: reg(0x80, 8),
            });
            blocks.push(second_return);
        }
        SSAFunction::from_blocks_raw(&blocks, Some(&crate::Arch::from(arch.clone())))
            .expect("predecessor frame restore SSA")
    }

    /// The storages of the values the caller reads, in graph order.
    fn live_storages(func: &SSAFunction, read: &[CanonicalStorageId]) -> Vec<CanonicalStorageId> {
        let graph = SsaGraph::from_function(func);
        let live = FunctionLiveOut::compute(func, &graph, read);
        let mut storages = live
            .iter()
            .filter_map(|value| graph.value(value))
            .filter_map(|value| value.canonical_storage)
            .collect::<Vec<_>>();
        storages.sort_by_key(|s| (s.offset, s.size));
        storages
    }

    #[test]
    fn a_lane_written_into_the_return_root_is_live_as_the_root() {
        // `xor eax, eax; sete al` -- the byte is inserted into the root, and
        // the root the caller reads is the value that insert defines.
        let func = return_alias_function("carrier", "low_lane");
        assert_eq!(live_storages(&func, &[storage(0, 8)]), vec![storage(0, 8)]);
    }

    /// A body that only ever writes the low half of the return register has
    /// that half as its root, and the caller reads exactly what it wrote.
    #[test]
    fn a_narrow_write_of_the_return_register_is_live_as_itself() {
        let func = narrow_return_function();
        assert_eq!(live_storages(&func, &[storage(0, 8)]), vec![storage(0, 4)]);
    }

    #[test]
    fn a_return_merge_beneath_a_later_lane_write_is_read_by_it() {
        // The lane write inserts into the merged value, so the merge is read
        // by the insert, and each arm is read by the merge.
        let func = return_phi_overlay_function();
        assert_eq!(
            live_storages(&func, &[storage(0, 8)]),
            vec![storage(0, 8)],
            "the insert over the merge"
        );
        let graph = SsaGraph::from_function(&func);
        let live = FunctionLiveOut::compute(&func, &graph, &[storage(0, 8)]);
        let merge = func
            .named_block(0x100c)
            .expect("merge block")
            .phis()
            .iter()
            .filter_map(|phi| graph.value_id_for_var(&phi.dst))
            .collect::<Vec<_>>();
        assert_eq!(merge.len(), 1);
        assert!(is_read(&graph, &live, merge[0]));
        assert!(
            !live.contains(merge[0]),
            "the insert, not the merge, reaches the caller"
        );
        for arm in [0x1004, 0x1008] {
            let defined = func
                .named_block(arm)
                .expect("arm block")
                .ops()
                .iter()
                .filter_map(|op| op.dst())
                .filter(|dst| func.canonical_storage_for_var(dst) == Some(storage(0, 8)))
                .filter_map(|dst| graph.value_id_for_var(dst))
                .collect::<Vec<_>>();
            assert_eq!(defined.len(), 1, "arm {arm:#x}");
            assert!(is_read(&graph, &live, defined[0]), "arm {arm:#x}");
        }
    }

    #[test]
    fn an_overwritten_lane_is_read_by_the_write_that_overwrites_it() {
        // Two writes to the low byte. Each inserts into the root the other
        // left, so the first is an operand of the second rather than a value
        // shadowed by it, and only the last root reaches the caller.
        for (whole, low) in [("whole_a", "slice_a"), ("whole_b", "slice_b")] {
            let func = shadowed_overlay_function(whole, low);
            let graph = SsaGraph::from_function(&func);
            let live = FunctionLiveOut::compute(&func, &graph, &[storage(0, 8)]);
            let roots = func
                .named_block(0x1000)
                .expect("return block")
                .ops()
                .iter()
                .filter_map(|op| op.dst())
                .filter(|dst| func.canonical_storage_for_var(dst) == Some(storage(0, 8)))
                .filter_map(|dst| graph.value_id_for_var(dst))
                .collect::<Vec<_>>();
            assert_eq!(roots.len(), 3, "{whole}");
            assert!(live.contains(roots[2]), "the last root, {whole}");
            for earlier in &roots[..2] {
                assert!(!live.contains(*earlier), "{whole}");
                assert!(
                    is_read(&graph, &live, *earlier),
                    "read by the next insert, {whole}"
                );
            }
        }
    }

    #[test]
    fn return_liveness_is_carrier_name_independent() {
        assert_eq!(
            live_storages(
                &return_alias_function("whole_a", "slice_a"),
                &[storage(0, 8)]
            ),
            live_storages(
                &return_alias_function("whole_b", "slice_b"),
                &[storage(0, 8)]
            )
        );
    }

    #[test]
    fn a_register_named_like_a_return_but_outside_it_is_not_live() {
        // `rax` at an offset the source-owned return storage does not name
        // earns nothing from its spelling.
        let mut arch = ArchSpec::new("spoofed-return-name-test");
        arch.add_register(RegisterDef::new("actual_carrier", 0, 8));
        arch.add_register(RegisterDef::new("rax", 0x40, 8));
        arch.add_register(RegisterDef::new("pc", 0x80, 8));
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Copy {
            dst: reg(0, 8),
            src: Varnode::constant(7, 8),
        });
        block.push(R2ILOp::Copy {
            dst: reg(0x40, 8),
            src: Varnode::constant(9, 8),
        });
        block.push(R2ILOp::Return {
            target: reg(0x80, 8),
        });
        let func = SSAFunction::from_blocks_raw(&[block], Some(&crate::Arch::from(arch.clone())))
            .expect("spoofed SSA");
        assert_eq!(live_storages(&func, &[storage(0, 8)]), vec![storage(0, 8)]);
    }

    #[test]
    fn nothing_is_live_out_when_no_storage_is_named() {
        // Without a source-owned return storage there is no register the caller
        // is entitled to read, and no name in the body may stand in for one.
        let func = return_alias_function("rax", "al");
        assert!(live_storages(&func, &[]).is_empty());
    }

    #[test]
    fn a_frame_pointer_restore_reaching_a_return_is_live() {
        // A callee-saved register put back before returning is read by the
        // caller in exactly the sense a return value is, so the same walk
        // answers for it once the frame storage is named as one the caller
        // reads. Whether it may be named is the interface's question, and
        // `SourceFunctionInterface::exact_frame_pointer_storage` answers it --
        // see the tests beside it in `r2source`.
        let func = frame_pop_function("callee_frame_carrier", 0);
        assert_eq!(live_storages(&func, &[storage(0, 8)]), vec![storage(0, 8)]);
    }

    #[test]
    fn a_frame_pointer_restore_is_live_from_each_return_it_reaches() {
        for split in [false, true] {
            let func = predecessor_frame_restore_function(0, split);
            assert_eq!(
                live_storages(&func, &[storage(0, 8)]),
                vec![storage(0, 8)],
                "one restore in a predecessor answers every return below it"
            );
        }
    }

    #[test]
    fn a_frame_pointer_restore_at_another_storage_is_not_live() {
        // The chain exists but writes a different register, so the storage the
        // interface named has no definition and the block is unresolved.
        let func = frame_pop_function("frame_pointer", 0x20);
        let graph = SsaGraph::from_function(&func);
        let live = FunctionLiveOut::compute(&func, &graph, &[storage(0, 8)]);
        assert!(live.is_empty(), "{live:?}");
        assert_eq!(live.unresolved_blocks().collect::<Vec<_>>(), vec![0x1000]);
    }

    #[test]
    fn frame_pointer_liveness_is_carrier_name_independent() {
        assert_eq!(
            live_storages(
                &frame_pop_function("ordinary_saved_base", 0),
                &[storage(0, 8)]
            ),
            live_storages(
                &frame_pop_function("unrelated_display_name", 0),
                &[storage(0, 8)]
            )
        );
    }
}

/// The linear passes against the per-return walk they replaced (D443), and their cost metered.
#[cfg(test)]
mod reach {
    use super::*;
    use crate::CanonicalStorageSpace;
    use proptest::prelude::*;
    use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, SpaceId, Varnode};

    /// The walk `compute` ran per return before D443, kept verbatim as the oracle.
    fn old_walk(
        func: &SSAFunction,
        graph: &SsaGraph,
        storage: CanonicalStorageId,
        from: Vec<u64>,
        values: &mut crate::dense::IdSet<ValueId>,
        mut here: Option<&mut BTreeSet<ValueId>>,
    ) -> (bool, bool) {
        let (mut found, mut clobbered_any, mut reaches_entry) = (false, false, false);
        let mut seen = BTreeSet::new();
        let mut pending =
            (from.into_iter().map(|addr| (addr, false))).collect::<std::collections::VecDeque<_>>();
        while let Some((addr, mut written)) = pending.pop_front() {
            if !seen.insert((addr, written)) {
                continue;
            }
            let Some(block) = graph.block_id_for_addr(addr) else {
                continue;
            };
            let mut record = |value: ValueId| {
                written = true;
                let new = values.insert(value);
                found |= here.as_deref_mut().map_or(new, |here| here.insert(value));
            };
            let (defined_here, clobbered) =
                reach_in_block(func, graph, block, storage, &mut record);
            if clobbered {
                clobbered_any = true;
                continue;
            }
            if defined_here {
                continue;
            }
            reaches_entry |= addr == func.entry && !written;
            for predecessor in func.predecessors(addr) {
                pending.push_back((predecessor, written));
            }
        }
        (found && !reaches_entry, clobbered_any)
    }

    /// What the old `compute` answered: values, per-return sets, unresolved and clobbered returns.
    type Old = (
        Vec<ValueId>,
        BTreeMap<u64, BTreeSet<ValueId>>,
        BTreeSet<u64>,
        BTreeSet<u64>,
    );

    fn old_compute(func: &SSAFunction, graph: &SsaGraph, storages: &[CanonicalStorageId]) -> Old {
        let mut values = crate::dense::IdSet::default();
        let (mut by_return, mut unresolved, mut clobbered) =
            (BTreeMap::new(), BTreeSet::new(), BTreeSet::new());
        for block in &graph.blocks {
            if !returns(func, graph, block, storages) {
                continue;
            }
            let (mut complete, mut clobbered_return) = (true, false);
            let mut here = BTreeSet::new();
            for storage in storages {
                let (found, clobbered_here) = old_walk(
                    func,
                    graph,
                    *storage,
                    vec![block.addr],
                    &mut values,
                    Some(&mut here),
                );
                complete &= found && !clobbered_here;
                clobbered_return |= clobbered_here;
            }
            if !here.is_empty() {
                by_return.insert(block.addr, here);
            }
            if !complete {
                unresolved.insert(block.addr);
            }
            if clobbered_return {
                clobbered.insert(block.addr);
            }
        }
        (values.iter().collect(), by_return, unresolved, clobbered)
    }

    /// The old `over_returns_beside`: values, returns, clobbered, unwritten.
    fn old_lane(
        func: &SSAFunction,
        graph: &SsaGraph,
        lane: CanonicalStorageId,
    ) -> (Vec<ValueId>, bool, bool, bool) {
        let from = (graph.blocks.iter())
            .filter(|block| returns(func, graph, block, &[lane]))
            .map(|block| block.addr)
            .collect::<Vec<_>>();
        let returning = !from.is_empty();
        let mut values = crate::dense::IdSet::default();
        let (written, clobbered) = old_walk(func, graph, lane, from, &mut values, None);
        (values.iter().collect(), returning, clobbered, !written)
    }

    fn storage(offset: u64, size: u32) -> CanonicalStorageId {
        CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size,
        }
    }

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode::new(SpaceId::Register, offset, size)
    }

    fn arch() -> crate::Arch {
        let mut arch = ArchSpec::new("x86-64");
        arch.addr_size = 8;
        for (name, offset, size) in [
            ("RAX", 0, 8),
            ("AL", 0, 1),
            ("RCX", 8, 8),
            ("CL", 8, 1),
            ("RDX", 0x10, 8),
            ("ZF", 0x20, 1),
            ("RIP", 0x288, 8),
        ] {
            arch.add_register(RegisterDef::new(name, offset, size));
        }
        crate::Arch::new(arch)
    }

    /// A body: 0 writes RAX, 1 AL, 2 RCX, 3 CL, 4 calls through RDX, 5 copies RAX to RCX; an exit:
    /// 0 returns, 1 branches to `target`, 2 branches there on ZF or falls through.
    #[derive(Debug, Clone)]
    struct Shape {
        body: Vec<u8>,
        exit: u8,
        target: usize,
    }

    fn build(shapes: &[Shape]) -> Option<SSAFunction> {
        let count = shapes.len();
        let addr = |index: usize| 0x1000 + 4 * index as u64;
        let blocks = shapes.iter().enumerate().map(|(index, shape)| {
            let mut ops = (shape.body.iter())
                .map(|op| match op {
                    0 => R2ILOp::Copy {
                        dst: reg(0, 8),
                        src: Varnode::constant(index as u64, 8),
                    },
                    1 => R2ILOp::Copy {
                        dst: reg(0, 1),
                        src: Varnode::constant(index as u64 & 0xff, 1),
                    },
                    2 => R2ILOp::Copy {
                        dst: reg(8, 8),
                        src: Varnode::constant(index as u64, 8),
                    },
                    3 => R2ILOp::Copy {
                        dst: reg(8, 1),
                        src: Varnode::constant(index as u64 & 0xff, 1),
                    },
                    4 => R2ILOp::CallInd {
                        target: reg(0x10, 8),
                    },
                    _ => R2ILOp::Copy {
                        dst: reg(8, 8),
                        src: reg(0, 8),
                    },
                })
                .collect::<Vec<_>>();
            let target = Varnode::constant(addr(shape.target % count), 8);
            // The last block has nothing to fall into.
            match (shape.exit, index + 1 == count) {
                (0, _) => ops.push(R2ILOp::Return {
                    target: reg(0x288, 8),
                }),
                (1, _) | (2, true) => ops.push(R2ILOp::Branch { target }),
                _ => ops.push(R2ILOp::CBranch {
                    target,
                    cond: reg(0x20, 1),
                }),
            }
            R2ILBlock {
                addr: addr(index),
                size: 4,
                ops,
                ..R2ILBlock::default()
            }
        });
        SSAFunction::from_blocks_with_arch(&blocks.collect::<Vec<_>>(), Some(&arch()))
    }

    fn shapes() -> impl Strategy<Value = Vec<Shape>> {
        let shape = (prop::collection::vec(0u8..5, 0..3), 0u8..3, 0usize..16)
            .prop_map(|(body, exit, target)| Shape { body, exit, target });
        prop::collection::vec(shape, 1..12)
    }

    /// The new answers equal the old walk's on `func`, for each storage list the callers pass.
    fn agrees(func: &SSAFunction) {
        let graph = SsaGraph::from_function(func);
        let lists: [&[CanonicalStorageId]; 3] = [
            &[storage(0, 8)],
            &[storage(8, 8)],
            &[storage(0, 8), storage(8, 8)],
        ];
        for storages in lists {
            let (values, by_return, unresolved, clobbered) = old_compute(func, &graph, storages);
            let has_returns = !by_return.is_empty() || !unresolved.is_empty();
            let live = FunctionLiveOut::compute(func, &graph, storages);
            assert_eq!(live.iter().collect::<Vec<_>>(), values, "{storages:?}");
            let per_return = (live.by_return())
                .map(|(addr, values)| (addr, values.collect::<BTreeSet<_>>()))
                .collect::<BTreeMap<_, _>>();
            assert_eq!(per_return, by_return, "{storages:?}");
            assert_eq!(
                live.unresolved_blocks().collect::<BTreeSet<_>>(),
                unresolved
            );
            assert_eq!(live.clobbered_blocks().collect::<BTreeSet<_>>(), clobbered);
            assert_eq!(live.has_returns(), has_returns);
            let reach = ReturnReach::over(func, &graph, storages);
            assert_eq!(&reach, live.reach());
            // Setting returns aside answers as the old `compute(..).without(..)` did.
            let aside = (by_return.keys().chain(&unresolved))
                .step_by(2)
                .copied()
                .collect();
            let kept = live.without(&aside);
            let beside = ReturnReach::beside(func, &graph, storages, &aside);
            assert_eq!(
                beside.iter().collect::<Vec<_>>(),
                kept.iter().collect::<Vec<_>>()
            );
            assert_eq!(
                (
                    beside.unresolved_blocks().collect::<Vec<_>>(),
                    beside.has_returns()
                ),
                (
                    kept.unresolved_blocks().collect::<Vec<_>>(),
                    kept.has_returns()
                )
            );
            assert_eq!(
                beside.clobbered_blocks().collect::<Vec<_>>(),
                kept.clobbered_blocks().collect::<Vec<_>>()
            );
        }
        // One walker for every question, as a body's tail reads use it: its marks must clear.
        let mut reaching = Reaching::new(func, &graph);
        for lane in [storage(0, 8), storage(8, 8), storage(0, 1)] {
            let (values, returning, clobbered, unwritten) = old_lane(func, &graph, lane);
            let reach = ReturnReach::over(func, &graph, &[lane]);
            assert_eq!(reach.iter().collect::<Vec<_>>(), values, "{lane:?}");
            assert_eq!(reach.has_returns(), returning, "{lane:?}");
            assert_eq!(
                reach.clobbered_blocks().next().is_some(),
                clobbered,
                "{lane:?}"
            );
            assert_eq!(reach.unwritten(), unwritten, "{lane:?}");
            for block in &graph.blocks {
                let mut old = crate::dense::IdSet::default();
                old_walk(func, &graph, lane, vec![block.addr], &mut old, None);
                let new = reaching.from(lane, block.addr);
                assert_eq!(new, old.iter().collect::<Vec<_>>());
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]
        #[test]
        fn the_linear_passes_answer_as_the_walk_per_return(shapes in shapes()) {
            let func = build(&shapes);
            prop_assume!(func.is_some());
            agrees(&func.expect("assumed"));
        }
    }

    /// `n` blocks in a line, each writing AL, the last returning (the adversarial chain).
    fn chain(n: usize) -> SSAFunction {
        let shapes = (0..n).map(|index| Shape {
            body: vec![1],
            exit: if index + 1 == n { 0 } else { 1 },
            target: index + 1,
        });
        build(&shapes.collect::<Vec<_>>()).expect("chain")
    }

    /// `n` tests in a line, each branching to its own return that writes nothing, after an entry
    /// that writes AL: every return's walk reaches the entry through every test before it.
    fn many_returns(n: usize) -> SSAFunction {
        build(&many_shapes(n)).expect("many returns")
    }

    fn many_shapes(n: usize) -> Vec<Shape> {
        let tests = (0..n).map(|index| Shape {
            body: if index == 0 { vec![1] } else { Vec::new() },
            exit: 2,
            target: n + index,
        });
        let arms = (0..n).map(|_| Shape {
            body: Vec::new(),
            exit: 0,
            target: 0,
        });
        tests.chain(arms).collect()
    }

    #[test]
    fn the_shapes_agree_with_the_walk_per_return() {
        agrees(&chain(64));
        agrees(&many_returns(32));
    }

    /// Element visits `work` counts on this thread.
    #[cfg(feature = "work-meter")]
    fn visits(work: impl FnOnce()) -> u64 {
        let before = crate::dense::element_visits_on_this_thread().expect("metered");
        work();
        crate::dense::element_visits_on_this_thread().expect("metered") - before
    }

    /// Visits at `n` and `2n`: a linear pass reads twice the visits, a walk per return four times.
    #[cfg(feature = "work-meter")]
    fn grows_linearly(
        name: &str,
        build: fn(usize) -> SSAFunction,
        ask: fn(&SSAFunction, &SsaGraph),
    ) {
        for n in [500, 1000, 2000] {
            let (small, large) = (build(n), build(2 * n));
            let small_graph = SsaGraph::from_function(&small);
            let large_graph = SsaGraph::from_function(&large);
            let small = visits(|| ask(&small, &small_graph));
            let large = visits(|| ask(&large, &large_graph));
            assert!(small > 0, "{name}: nothing counted");
            assert!(
                large * 100 <= small * 205,
                "{name} at {n}: {small} -> {large}"
            );
        }
    }

    #[cfg(feature = "work-meter")]
    #[test]
    fn return_reach_is_linear_on_a_chain_and_on_many_returns() {
        let over = |func: &SSAFunction, graph: &SsaGraph| {
            ReturnReach::over(func, graph, &[storage(0, 8), storage(8, 8)]);
        };
        grows_linearly("chain", chain, over);
        grows_linearly("many returns", many_returns, over);
        // One return: the per-return sets cost one walk.
        grows_linearly("compute on a chain", chain, |func, graph| {
            FunctionLiveOut::compute(func, graph, &[storage(0, 8)]);
        });
    }

    /// The prepare stage's demand under a `RAX` result: aggregates only, so N returns behind one
    /// lane write (an INSERT into RAX) cost a linear pass, not a walk per return.
    #[cfg(feature = "work-meter")]
    #[test]
    fn the_prepare_stage_demand_is_linear_on_many_returns() {
        let interface = crate::SourceFunctionInterface::new_exact(
            b"many-returns".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [],
            crate::SourceFunctionReturn::Register {
                storage: storage(0, 8),
            },
            [],
        )
        .expect("an exact interface");
        let release = |func: &SSAFunction, graph: &SsaGraph| {
            let context = crate::SourceMachineContext::from_blocks_with_interfaces(
                &[],
                Some(&arch()),
                Some(interface.clone()),
                r2source::SourceMachineRoles::default(),
                None,
                Vec::new(),
            );
            crate::function::release_undemanded_bytes(func, &context, graph);
        };
        // The entry reads all of RAX first, so its AL write is a lane of RAX (an INSERT).
        let many_returns = |n: usize| {
            let mut shapes = many_shapes(n);
            shapes[0].body.insert(0, 5);
            build(&shapes).expect("many returns")
        };
        let func = many_returns(4);
        let blocks = func.named_blocks();
        let inserts = (blocks.iter()).flat_map(|block| block.ops());
        let inserts = inserts.filter(|op| matches!(op, crate::op::SSAOp::Insert(_)));
        assert!(inserts.count() > 0, "the entry's AL write is an INSERT");
        let graph = SsaGraph::from_function(&func);
        assert!(visits(|| release(&func, &graph)) > 0, "the demand ran");
        for n in [500, 1000, 2000] {
            let (small, large) = (many_returns(n), many_returns(2 * n));
            let (small_graph, large_graph) = (
                SsaGraph::from_function(&small),
                SsaGraph::from_function(&large),
            );
            let small = visits(|| release(&small, &small_graph));
            let large = visits(|| release(&large, &large_graph));
            assert!(large * 100 <= small * 205, "at {n}: {small} -> {large}");
        }
    }
}
