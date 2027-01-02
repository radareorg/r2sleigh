//! Loads that reread a word no write has touched since an earlier load, along single-predecessor chains
//! and where chains that hold the word on every edge meet (doc/adr-frame-model.md, "Reloads").

use std::collections::BTreeMap;

use crate::SSAOp;
use crate::StackAddressBase;
use crate::dense::{Csr, IdMap};
use crate::domtree::DomTree;
use crate::function::{DecompilePrepFacts, StackAddressRoot};
use crate::graph::{BlockId, InstPayload, SsaGraph, ValueId};
use crate::semantic::resolve_entry_stack_root;
use crate::strided::StridedInterval;

/// Widest access the held slots are searched for overlap at.
const WIDEST: u32 = 64;

/// Where a frame slot is within its origin, and how wide: the key a held load is found by.
type Slot = (i64, u32);

/// How many origins a frame is addressed from.
const ORIGINS: usize = 3;

const fn origin(base: StackAddressBase) -> usize {
    match base {
        StackAddressBase::FramePointer => 0,
        StackAddressBase::StackPointer => 1,
        StackAddressBase::Realigned => 2,
    }
}

/// What a path holds of a word: the first load of it, or what the join the path began at merges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Word {
    Load(ValueId),
    Join(usize),
}

/// What every edge into `block` brings, which no value names: a word of memory each edge loaded, with
/// nothing written since, or the low bytes of a merged register (`crate::lane_merge`). `O(edges)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Join {
    pub(crate) block: BlockId,
    /// The block each edge comes from and the value it brings, one entry for each edge.
    pub(crate) sources: Vec<(BlockId, ValueId)>,
    /// The values at or below `block` that are what the merge holds.
    pub(crate) readers: Vec<ValueId>,
}

/// The loads that reread a word, by the load they reread and by the join they read.
pub(crate) struct Reloads {
    pub(crate) rereads: IdMap<ValueId, ValueId>,
    pub(crate) joins: Vec<Join>,
}

/// What walking a block did to the held loads, to be undone on leaving it.
enum Undo {
    Added(usize, Slot),
    Removed(usize, Slot, Word),
    Dropped(usize, BTreeMap<Slot, Word>),
    /// A place's first load, and what the place held before.
    Read(usize, (u32, Word)),
    /// A write ended the era the places were read in.
    Forgot(u32),
}

/// A word outside the exact frame: the value its address is built on, the constant added, and the width read.
type Place = (Option<ValueId>, i64, u32);

/// The first load of each exact frame slot on the path being walked. Not `Clone`: a branch is entered by
/// noting the trail's length and left by rewinding it (doc/adr-frame-model.md, "Reloads").
#[derive(Default)]
struct Held {
    by_origin: [BTreeMap<Slot, Word>; ORIGINS],
    /// Per place, the era its first load was read in and that load; held only while the era lasts.
    places: Vec<(u32, Word)>,
    /// The era since the last write, and the next one unused: a write starts a new era in `O(1)`.
    era: u32,
    eras: u32,
    trail: Vec<Undo>,
}

impl Held {
    /// What the path holds of a word since the last write that may reach it.
    fn get(&self, cell: Cell) -> Option<Word> {
        match cell {
            Cell::Slot(root, size) => {
                let slots = &self.by_origin[origin(root.base)];
                slots.get(&(root.offset, size)).copied()
            }
            Cell::Place(place) => {
                let (era, word) = *self.places.get(place)?;
                (era == self.era).then_some(word)
            }
        }
    }

    fn hold(&mut self, cell: Cell, word: Word) {
        self.trail.push(match cell {
            Cell::Slot(root, size) => {
                let (origin, slot) = (origin(root.base), (root.offset, size));
                match self.by_origin[origin].insert(slot, word) {
                    Some(before) => Undo::Removed(origin, slot, before),
                    None => Undo::Added(origin, slot),
                }
            }
            Cell::Place(place) => {
                let before = std::mem::replace(&mut self.places[place], (self.era, word));
                Undo::Read(place, before)
            }
        });
    }

    /// Whatever the operation may have written, or left unstated: nothing is held.
    fn clear(&mut self) {
        (0..ORIGINS).for_each(|origin| self.drop_origin(origin));
        self.forget_places();
    }

    /// A write may reach any word outside the exact frame: no place read before it is held.
    fn forget_places(&mut self) {
        if !self.places.is_empty() {
            self.trail.push(Undo::Forgot(self.era));
            self.eras += 1;
            self.era = self.eras;
        }
    }

    fn drop_origin(&mut self, origin: usize) {
        if !self.by_origin[origin].is_empty() {
            let table = std::mem::take(&mut self.by_origin[origin]);
            self.trail.push(Undo::Dropped(origin, table));
        }
    }

    /// What a store leaves held: an exact frame slot keeps the slots of its origin it misses and drops the
    /// other origins', any other store keeps none.
    fn store(&mut self, stored: Option<(StackAddressRoot, u32)>) {
        let Some((root, size)) = stored else {
            return self.clear();
        };
        self.forget_places();
        let mine = origin(root.base);
        (0..ORIGINS)
            .filter(|origin| *origin != mine)
            .for_each(|origin| self.drop_origin(origin));
        // An older slot reaches `WIDEST` bytes past its offset, so nothing before that overlaps.
        let low = root.offset.saturating_sub(i64::from(WIDEST));
        let high = root.offset.saturating_add(i64::from(size));
        let overlapped = (self.by_origin[mine].range((low, 0)..(high, 0)))
            .filter(|((offset, width), _)| {
                let end = |at: i64, size: u32| at.saturating_add(i64::from(size));
                *offset < end(root.offset, size) && root.offset < end(*offset, *width)
            })
            .map(|(slot, value)| (*slot, *value))
            .collect::<Vec<_>>();
        for (slot, value) in overlapped {
            self.by_origin[mine].remove(&slot);
            self.trail.push(Undo::Removed(mine, slot, value));
        }
    }

    /// Undo everything done since the trail was `mark` long.
    fn rewind(&mut self, mark: usize) {
        while self.trail.len() > mark {
            match self.trail.pop() {
                Some(Undo::Added(origin, slot)) => _ = self.by_origin[origin].remove(&slot),
                Some(Undo::Removed(origin, slot, value)) => {
                    self.by_origin[origin].insert(slot, value);
                }
                Some(Undo::Dropped(origin, table)) => self.by_origin[origin] = table,
                Some(Undo::Read(place, held)) => self.places[place] = held,
                Some(Undo::Forgot(era)) => self.era = era,
                None => return,
            }
        }
    }
}

/// A block to walk, or the point to rewind to when its subtree is done.
enum Visit {
    Enter(BlockId),
    Leave(usize),
}

/// The graph walked, and the rereads found so far.
struct Rereads<'a> {
    graph: &'a SsaGraph,
    prep: Option<&'a DecompilePrepFacts>,
    /// The place each load outside the exact frame reads, where another load or a join reads it.
    places: IdMap<ValueId, usize>,
    found: IdMap<ValueId, ValueId>,
    joins: Joins,
}

/// Which word a load reads, equal for two loads of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Slot(StackAddressRoot, u32),
    Place(Place),
}

/// The words that may be held at a join, and what the walk finds each edge brings.
#[derive(Default)]
struct Joins {
    /// Each join's block and word, and the loads that read it there.
    words: Vec<(BlockId, Cell, Vec<ValueId>)>,
    /// The joins at each block.
    at: Csr<BlockId, usize>,
    /// Each join's edges in one run: the join, the block the edge comes from, the load it brings.
    edges: Vec<(usize, BlockId, Option<ValueId>)>,
    /// What each block's end is asked for: an edge of `edges` and the word.
    asked: Csr<BlockId, (usize, Cell)>,
}

/// Where a path holds a word: an exact frame slot, or a numbered place.
#[derive(Debug, Clone, Copy)]
enum Cell {
    Slot(StackAddressRoot, u32),
    Place(usize),
}

/// How a word is named on the edges into a block: as in the block, or through one of its merges.
#[derive(Debug, Clone, Copy)]
enum Way<'a> {
    Same,
    /// The inputs of the merge the word's address is built on.
    Merged(&'a [ValueId]),
}

/// A word read below a join, and the block and cell of each edge into the join taken so far.
struct Entering<'a> {
    key: Key,
    way: Way<'a>,
    cell: Cell,
    row: Vec<(BlockId, Cell)>,
}

/// The exact frame slot an address is, where it is one.
fn frame_slot(
    prep: Option<&DecompilePrepFacts>,
    addr: ValueId,
    space: r2il::SpaceId,
) -> Option<StackAddressRoot> {
    (space == r2il::SpaceId::Ram)
        .then(|| resolve_entry_stack_root(prep, addr))
        .flatten()
}

/// The place an address names: a constant is itself, a sum with a constant is its other side's copy
/// class and the constant, anything else its own class.
fn place_of(graph: &SsaGraph, prep: &DecompilePrepFacts, addr: ValueId, size: u32) -> Place {
    let literal = |value: ValueId| graph.value(value)?.var.constant_bits();
    let class = |value: ValueId| crate::view::class_value(graph, Some(&prep.views), value);
    let sum = graph.def_inst(addr).and_then(|inst| {
        let SSAOp::IntAdd { a, b, .. } = graph.op(inst)? else {
            return None;
        };
        match (literal(*a), literal(*b)) {
            (None, Some(bits)) => Some((*a, bits as i64)),
            (Some(bits), None) => Some((*b, bits as i64)),
            _ => None,
        }
    });
    let (base, offset) = sum.unwrap_or((addr, 0));
    placed(graph, class(base), offset, size)
}

/// The place `offset` past a copy class: a literal class is its bits.
fn placed(graph: &SsaGraph, class: ValueId, offset: i64, size: u32) -> Place {
    match graph
        .value(class)
        .and_then(|value| value.var.constant_bits())
    {
        Some(bits) => (None, offset.wrapping_add(bits as i64), size),
        None => (Some(class), offset, size),
    }
}

/// The loads of a function by the word each reads.
struct Words<'a> {
    graph: &'a SsaGraph,
    prep: &'a DecompilePrepFacts,
    /// Each plain load of at most `WIDEST` bytes, by its word.
    loads: Vec<(Key, ValueId)>,
    /// Each load outside the exact frame whose place another load or a join reads, by its number.
    places: IdMap<ValueId, usize>,
    count: usize,
}

impl<'a> Words<'a> {
    /// `O(L log L)` over the loads.
    fn of(graph: &'a SsaGraph, prep: &'a DecompilePrepFacts) -> Self {
        let mut loads = Vec::new();
        for inst in &graph.insts {
            let (
                Some(SSAOp::Load {
                    space: r2il::SpaceId::Ram,
                    addr,
                    ordering: r2il::AccessOrdering::Plain,
                    ..
                }),
                Some(out),
            ) = (graph.op(inst.id), inst.output)
            else {
                continue;
            };
            let size = graph.value(out).map_or(0, |value| value.var.size);
            if size > 0 && size <= WIDEST {
                let key = match frame_slot(Some(prep), *addr, r2il::SpaceId::Ram) {
                    Some(root) => Key::Slot(root, size),
                    None => Key::Place(place_of(graph, prep, *addr, size)),
                };
                loads.push((key, out));
            }
        }
        loads.sort_unstable();
        let mut words = Self {
            graph,
            prep,
            loads,
            places: IdMap::new(graph.values.len()),
            count: 0,
        };
        let mut from = 0;
        while from < words.loads.len() {
            let run = words.run(from);
            if run.len() > 1 {
                words.number(run.clone());
            }
            from = run.end;
        }
        words
    }

    /// The loads of the word the load at `from` is the first of.
    fn run(&self, from: usize) -> std::ops::Range<usize> {
        let key = self.loads[from].0;
        from..from + self.loads[from..].partition_point(|(other, _)| *other <= key)
    }

    /// Where a path holds the word these loads read: a place gets its number here.
    fn number(&mut self, run: std::ops::Range<usize>) -> Cell {
        let (key, first) = self.loads[run.start];
        if let Key::Slot(root, size) = key {
            return Cell::Slot(root, size);
        }
        if let Some(place) = self.places.get(first) {
            return Cell::Place(*place);
        }
        let place = self.count;
        self.count += 1;
        for at in run {
            self.places.insert(self.loads[at].1, place);
        }
        Cell::Place(place)
    }

    /// Where a path holds `key`; `None` where no load reads it. `O(log L)`.
    fn cell(&mut self, key: Key) -> Option<Cell> {
        let from = self.loads.partition_point(|(other, _)| *other < key);
        (self.loads.get(from)?.0 == key).then(|| self.number(self.run(from)))
    }

    /// How the edges into `block` name the word that is `key` there; `None` where nothing proves one.
    fn way(&self, key: Key, block: BlockId, domtree: &DomTree) -> Option<Way<'a>> {
        let graph = self.graph;
        let Key::Place((Some(base), ..)) = key else {
            return Some(Way::Same);
        };
        let Some(inst) = graph.def_inst(base).and_then(|inst| graph.inst(inst)) else {
            return Some(Way::Same);
        };
        let addr = |block: BlockId| graph.blocks[block.0 as usize].addr;
        match &inst.payload {
            InstPayload::Phi { predecessors } if inst.block == block => {
                debug_assert_eq!(*predecessors, graph.blocks[block.0 as usize].predecessors);
                Some(Way::Merged(graph.inputs(inst.id)))
            }
            // Defined above every path into the block, so no path between two loads defines it again.
            _ if domtree.strictly_dominates(addr(inst.block), addr(block)) => Some(Way::Same),
            _ => None,
        }
    }

    /// The word edge `edge` of a block must hold for `key` to be held there: the same one, or its address
    /// taken through the merge, whose inputs are in the order of the block's edges.
    fn on_edge(&self, key: Key, way: Way<'_>, edge: usize) -> Option<Key> {
        match (way, key) {
            (Way::Merged(inputs), Key::Place((_, offset, size))) => {
                Some(self.past(*inputs.get(edge)?, offset, size))
            }
            _ => Some(key),
        }
    }

    /// The word `offset` past a value.
    fn past(&self, value: ValueId, offset: i64, size: u32) -> Key {
        match frame_slot(Some(self.prep), value, r2il::SpaceId::Ram) {
            Some(root) => {
                let offset = root.offset.wrapping_add(offset);
                Key::Slot(StackAddressRoot { offset, ..root }, size)
            }
            // An address with nothing added is the value itself, so its own sum is its place.
            None if offset == 0 => Key::Place(place_of(self.graph, self.prep, value, size)),
            None => {
                let class = crate::view::class_value(self.graph, Some(&self.prep.views), value);
                Key::Place(placed(self.graph, class, offset, size))
            }
        }
    }

    /// `key` read below `block`, with none of the block's edges taken yet.
    fn entering(&mut self, key: Key, block: BlockId, domtree: &DomTree) -> Option<Entering<'a>> {
        let way = self.way(key, block, domtree)?;
        let (cell, row) = (self.cell(key)?, Vec::new());
        Some(Entering {
            key,
            way,
            cell,
            row,
        })
    }

    /// One edge of a block: it adds its cell to every word still held, and ends those it has no load of.
    fn enter_by(&mut self, edge: usize, from: BlockId, words: &mut Vec<Entering<'a>>) {
        words.retain_mut(|word| {
            let key = self.on_edge(word.key, word.way, edge);
            let cell = key.and_then(|key| self.cell(key));
            word.row.extend(cell.map(|cell| (from, cell)));
            cell.is_some()
        });
    }

    /// The joins a word read below them may be held at: every edge has a load of its word somewhere.
    /// `O(B + Q log L)` for `Q` edges over the words read below each join.
    fn joins(&mut self, domtree: &DomTree) -> Joins {
        let graph = self.graph;
        let roots = roots(graph);
        let mut wanted = (self.loads.iter())
            .filter(|(key, _)| key.size() <= StridedInterval::MAX_WIDTH_BITS / 8)
            .filter_map(|(key, load)| {
                let inst = graph.inst(graph.def_inst(*load)?)?;
                let root = (*roots.get(inst.block.0 as usize)?)?;
                let joins =
                    root != graph.entry && graph.blocks[root.0 as usize].predecessors.len() > 1;
                joins.then_some((root, *key))
            })
            .collect::<Vec<_>>();
        wanted.sort_unstable();
        wanted.dedup();
        let (mut words, mut edges, mut asked) = (Vec::new(), Vec::new(), Vec::new());
        for wanted in wanted.chunk_by(|left, right| left.0 == right.0) {
            let block = wanted[0].0;
            let mut entering = (wanted.iter())
                .filter_map(|(_, key)| self.entering(*key, block, domtree))
                .collect::<Vec<_>>();
            let preds = graph.blocks[block.0 as usize].predecessors.iter();
            for (edge, from) in preds.enumerate() {
                self.enter_by(edge, *from, &mut entering);
            }
            for Entering { cell, row, .. } in entering {
                let (join, first) = (words.len(), edges.len());
                asked.extend(
                    (row.iter().zip(first..)).map(|(&(from, cell), at)| (from, (at, cell))),
                );
                edges.extend(row.iter().map(|(from, _)| (join, *from, None)));
                words.push((block, cell, Vec::new()));
            }
        }
        let at = words
            .iter()
            .enumerate()
            .map(|(join, (block, ..))| (*block, join));
        Joins {
            at: Csr::from_pairs(graph.blocks.len(), at),
            asked: Csr::from_pairs(graph.blocks.len(), asked),
            words,
            edges,
        }
    }
}

/// The block a walk of single-predecessor chains continues from: none at the entry, which the caller
/// enters too.
fn sole_predecessor(graph: &SsaGraph, block: BlockId) -> Option<BlockId> {
    match graph.blocks[block.0 as usize].predecessors[..] {
        [only] if only != block && block != graph.entry => Some(only),
        _ => None,
    }
}

/// The blocks whose only way in is from `block`, ascending.
fn continued(graph: &SsaGraph, block: BlockId) -> Vec<BlockId> {
    let mut children = (graph.blocks[block.0 as usize].successors.iter())
        .copied()
        .filter(|child| sole_predecessor(graph, *child) == Some(block))
        .collect::<Vec<_>>();
    children.sort_unstable();
    children.dedup();
    children
}

/// The block each block's single-predecessor chain begins at; `None` where it has no beginning. A block
/// is entered from one block at most, so this is `O(B + E)`.
fn roots(graph: &SsaGraph) -> Vec<Option<BlockId>> {
    let mut roots = vec![None; graph.blocks.len()];
    let mut pending = (graph.blocks.iter())
        .filter(|block| sole_predecessor(graph, block.id).is_none())
        .map(|block| (block.id, block.id))
        .collect::<Vec<_>>();
    while let Some((block, root)) = pending.pop() {
        roots[block.0 as usize] = Some(root);
        let below = continued(graph, block).into_iter();
        pending.extend(below.map(|child| (child, root)));
    }
    roots
}

/// For each load that rereads a word unchanged, the load it rereads or the join it reads.
pub(crate) fn reloads(
    graph: &SsaGraph,
    domtree: &DomTree,
    prep: Option<&DecompilePrepFacts>,
) -> Reloads {
    let Some(facts) = prep else {
        return Reloads {
            rereads: IdMap::new(graph.values.len()),
            joins: Vec::new(),
        };
    };
    let mut words = Words::of(graph, facts);
    let joins = words.joins(domtree);
    // A chain's first block starts with what its joins may hold: each block is entered once, and the
    // table is empty again when its tree is left.
    let mut held = Held {
        places: vec![(0, Word::Load(ValueId(0))); words.count],
        era: 1,
        eras: 1,
        ..Held::default()
    };
    let mut rereads = Rereads {
        graph,
        prep,
        places: words.places,
        found: IdMap::new(graph.values.len()),
        joins,
    };
    let mut pending: Vec<Visit> = (graph.blocks.iter())
        .filter(|block| sole_predecessor(graph, block.id).is_none())
        .map(|block| Visit::Enter(block.id))
        .collect();
    while let Some(visit) = pending.pop() {
        let block = match visit {
            Visit::Enter(block) => block,
            Visit::Leave(mark) => {
                held.rewind(mark);
                continue;
            }
        };
        pending.push(Visit::Leave(held.trail.len()));
        rereads.joins.enter(block, &mut held);
        for &inst in graph.op_insts(block) {
            let (Some(op), Some(node)) = (graph.op(inst), graph.inst(inst)) else {
                continue;
            };
            rereads.step(op, node.output, &mut held);
        }
        rereads.joins.leave(block, &held);
        pending.extend(continued(graph, block).into_iter().map(Visit::Enter));
    }
    Reloads {
        rereads: rereads.found,
        joins: rereads.joins.proven(),
    }
}

impl Key {
    const fn size(self) -> u32 {
        match self {
            Self::Slot(_, size) | Self::Place((.., size)) => size,
        }
    }
}

impl Joins {
    /// What the joins at `block` may hold, until something writes or a load reads it.
    fn enter(&self, block: BlockId, held: &mut Held) {
        for join in self.at.get(block) {
            held.hold(self.words[*join].1, Word::Join(*join));
        }
    }

    /// What each edge out of `block` into a join brings: only a load the path itself made.
    fn leave(&mut self, block: BlockId, held: &Held) {
        for (edge, cell) in self.asked.get(block) {
            if let Some(Word::Load(load)) = held.get(*cell) {
                self.edges[*edge].2 = Some(load);
            }
        }
    }

    /// The joins some load reads and every edge brings a load to. `O(edges)`.
    fn proven(self) -> Vec<Join> {
        let runs = self.edges.chunk_by(|left, right| left.0 == right.0);
        (runs.zip(self.words))
            .filter(|(_, (.., loads))| !loads.is_empty())
            .filter_map(|(edges, (block, _, loads))| {
                let sources = (edges.iter())
                    .map(|(_, from, load)| Some((*from, (*load)?)))
                    .collect::<Option<Vec<_>>>()?;
                Some(Join {
                    block,
                    sources,
                    readers: loads,
                })
            })
            .collect()
    }
}

/// Put each reload in the copy class of the load it rereads: the loads of one slot are one value, so a
/// guard on any of them bounds all of them. `O(V)` over the class table, by union-find on its entries.
pub(crate) fn unite_classes(class: &mut [ValueId], reloads: &IdMap<ValueId, ValueId>) {
    fn find(parent: &mut [ValueId], mut at: ValueId) -> ValueId {
        while parent[at.0 as usize] != at {
            let up = parent[parent[at.0 as usize].0 as usize];
            parent[at.0 as usize] = up;
            at = up;
        }
        at
    }
    // Every representative is its own parent, so a chain ends.
    let mut parent = class.to_vec();
    for rep in class.iter() {
        if let Some(own) = parent.get_mut(rep.0 as usize) {
            *own = *rep;
        }
    }
    for (reload, first) in reloads.iter() {
        let (Some(a), Some(b)) = (class.get(reload.0 as usize), class.get(first.0 as usize)) else {
            continue;
        };
        let (a, b) = (find(&mut parent, *a), find(&mut parent, *b));
        if a != b {
            parent[a.max(b).0 as usize] = a.min(b);
        }
    }
    for entry in class.iter_mut() {
        *entry = find(&mut parent, *entry);
    }
}

impl Rereads<'_> {
    /// A load of a word: what the path holds of it, else the load is what the path holds.
    fn load(&mut self, out: ValueId, cell: Cell, held: &mut Held) {
        match held.get(cell) {
            Some(Word::Load(first)) => {
                self.found.insert(out, first);
                return;
            }
            Some(Word::Join(join)) => self.joins.words[join].2.push(out),
            None => {}
        }
        held.hold(cell, Word::Load(out));
    }

    fn step(&mut self, op: &SSAOp<ValueId>, output: Option<ValueId>, held: &mut Held) {
        let (graph, prep) = (self.graph, self.prep);
        let slot = |addr: ValueId, space: r2il::SpaceId| frame_slot(prep, addr, space);
        match op {
            // An ordered load is no reread: it is an ordering action, and `clobbers` (D842).
            SSAOp::Load {
                space,
                addr,
                ordering: r2il::AccessOrdering::Plain,
                ..
            } => {
                let Some(out) = output else {
                    return;
                };
                let size = graph.value(out).map_or(0, |value| value.var.size);
                let cell = match slot(*addr, *space) {
                    Some(root) => (size > 0 && size <= WIDEST).then_some(Cell::Slot(root, size)),
                    None => self.places.get(out).copied().map(Cell::Place),
                };
                if let Some(cell) = cell {
                    self.load(out, cell, held);
                }
            }
            SSAOp::Store {
                space,
                addr,
                val,
                ordering: r2il::AccessOrdering::Plain,
            } => {
                let size = graph.value(*val).map_or(0, |value| value.var.size);
                let wide = size > 0 && size <= WIDEST;
                held.store(
                    slot(*addr, *space)
                        .filter(|_| wide)
                        .map(|root| (root, size)),
                );
            }
            op if clobbers(op) => held.clear(),
            _ => {}
        }
    }
}

/// Whether the operation may write memory the frame holds, or leave what a load reads unstated.
fn clobbers(op: &SSAOp<ValueId>) -> bool {
    !op.memory_effect().keeps_memory()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(base: StackAddressBase, offset: i64) -> StackAddressRoot {
        StackAddressRoot { base, offset }
    }

    fn sp(offset: i64) -> StackAddressRoot {
        root(StackAddressBase::StackPointer, offset)
    }

    #[test]
    fn leaving_a_branch_restores_what_it_cleared_stored_over_and_added() {
        let mut held = Held::default();
        held.hold(Cell::Slot(sp(0x10), 4), Word::Load(ValueId(1)));
        held.hold(Cell::Slot(sp(0x20), 4), Word::Load(ValueId(2)));
        let mark = held.trail.len();
        held.store(Some((sp(0x12), 4)));
        assert_eq!(held.get(Cell::Slot(sp(0x10), 4)), None);
        assert_eq!(
            held.get(Cell::Slot(sp(0x20), 4)),
            Some(Word::Load(ValueId(2)))
        );
        held.clear();
        held.hold(Cell::Slot(sp(0x30), 4), Word::Load(ValueId(3)));
        held.rewind(mark);
        assert_eq!(
            held.get(Cell::Slot(sp(0x10), 4)),
            Some(Word::Load(ValueId(1)))
        );
        assert_eq!(
            held.get(Cell::Slot(sp(0x20), 4)),
            Some(Word::Load(ValueId(2)))
        );
        assert_eq!(held.get(Cell::Slot(sp(0x30), 4)), None);
    }

    #[test]
    fn a_store_drops_exactly_the_slots_it_overlaps_and_the_other_origins() {
        let mut held = Held::default();
        let frame = |offset| root(StackAddressBase::FramePointer, offset);
        held.hold(Cell::Slot(sp(0x0c), 4), Word::Load(ValueId(1)));
        held.hold(Cell::Slot(sp(0x08), 8), Word::Load(ValueId(2)));
        held.hold(Cell::Slot(sp(0x14), 4), Word::Load(ValueId(3)));
        held.hold(Cell::Slot(sp(0x00), 64), Word::Load(ValueId(4)));
        held.hold(Cell::Slot(frame(0x10), 4), Word::Load(ValueId(5)));
        held.store(Some((sp(0x10), 4)));
        let kept = [(0x0c, 4), (0x14, 4), (0x08, 8), (0x00, 64)]
            .map(|(offset, size)| held.get(Cell::Slot(sp(offset), size)));
        // The first is clear of the store; the second and third are adjacent to it or end at it; only the last reaches in.
        assert_eq!(
            kept,
            [
                Some(Word::Load(ValueId(1))),
                Some(Word::Load(ValueId(3))),
                Some(Word::Load(ValueId(2))),
                None
            ]
        );
        assert_eq!(held.get(Cell::Slot(frame(0x10), 4)), None);
    }
}
