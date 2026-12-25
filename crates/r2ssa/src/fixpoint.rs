//! One fixpoint driver for the passes that iterate (doc/adr-fixpoint.md).
//!
//! A forward dataflow over a function's blocks, with a state that says
//! whether a join moved it:
//!
//! - an unreached block is bottom: it has no state, and contributes nothing
//!   to the join at a merge. It never stands for "entry" or "unknown", which
//!   would be a value the program does not have on that path;
//! - work is the set of blocks whose input may have moved, taken in reverse
//!   postorder, so the order is deterministic and a round visits only what
//!   changed;
//! - the caller states the height of its lattice, and no state may move more
//!   times than that: a move past it is a transfer that is not monotone or a
//!   height that is wrong, reported as [`Exhausted`] with evidence, which the
//!   caller refuses on. No result is partial and silent. Work stays within
//!   `blocks + edges × (height + 1)`, or `values + edges × height` over values.

use std::collections::{BTreeMap, BTreeSet};

use crate::SSAFunction;
use crate::dense::{Csr, DenseId, IdMap, IdSet, IdVec};

/// A state that joins: `join` moves `self` up to cover `other` and says
/// whether it moved.
pub trait Join: Clone + PartialEq {
    fn join(&mut self, other: &Self) -> bool;
}

/// A pass that moved one state more times than its stated lattice height allows: a transfer that
/// is not monotone, or a height that is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exhausted {
    pub pass: &'static str,
    pub height: usize,
}

impl std::fmt::Display for Exhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} moved a state more than the {} times its stated lattice height allows",
            self.pass, self.height
        )
    }
}

/// The settled state at entry to and exit from each reached block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Solution<S> {
    pub entry: BTreeMap<u64, S>,
    pub exit: BTreeMap<u64, S>,
}

/// Solve a forward dataflow over `function`'s blocks.
///
/// `initial` is the state control enters the function with; `transfer`
/// takes a block's entry state to its exit state, and must be monotone.
/// `height` bounds how many times any block's entry state can move.
pub fn forward<S: Join>(
    function: &SSAFunction,
    pass: &'static str,
    height: usize,
    initial: S,
    transfer: impl FnMut(u64, &S) -> S,
) -> Result<Solution<S>, Exhausted> {
    forward_on_edges(
        function,
        pass,
        height,
        initial,
        |state: &mut S, other: &S| {
            state.join(other);
        },
        |_, _, state: &S| state.clone(),
        transfer,
    )
}

/// The same, where an edge says something of its own -- the condition a
/// branch holds on it -- and the join needs the pass's context: `edge` takes
/// a predecessor's exit state to what it contributes along one edge, and
/// `join` folds one contribution into another.
pub fn forward_on_edges<S: Clone + PartialEq>(
    function: &SSAFunction,
    pass: &'static str,
    height: usize,
    initial: S,
    join: impl Fn(&mut S, &S),
    mut edge: impl FnMut(u64, u64, &S) -> S,
    mut transfer: impl FnMut(u64, &S) -> S,
) -> Result<Solution<S>, Exhausted> {
    let order = function.block_addrs();
    let rank = order
        .iter()
        .enumerate()
        .map(|(index, addr)| (*addr, index))
        .collect::<BTreeMap<_, _>>();
    let root = function.root();
    // Each entry moves at most `height` times past its first value, so a block is taken at most
    // once more per move of a predecessor's exit: `B + E · (height + 1)` visits, checked per move.
    let mut moves = vec![0usize; order.len()];
    // A transfer moves its exit only when its entry moved, so at most `height + 1` times.
    let mut exits = vec![0usize; order.len()];
    let mut entry = BTreeMap::<u64, S>::new();
    let mut exit = BTreeMap::<u64, S>::new();
    let mut work = rank
        .get(&root)
        .copied()
        .into_iter()
        .collect::<BTreeSet<_>>();
    while let Some(index) = work.pop_first() {
        let block = order[index];
        // The join of what reached it; the function's own entry is reached
        // with the initial state as well as from any edge back to it.
        let mut state = (block == root).then(|| initial.clone());
        for pred in function.predecessors(block) {
            let Some(reached) = exit.get(&pred) else {
                continue;
            };
            let along = edge(pred, block, reached);
            match &mut state {
                Some(state) => join(state, &along),
                None => state = Some(along),
            }
        }
        let Some(state) = state else {
            continue;
        };
        let out = transfer(block, &state);
        if entry
            .insert(block, state.clone())
            .is_some_and(|held| held != state)
        {
            moves[index] += 1;
            if moves[index] > height {
                r2il::refusal_evidence!("fixpoint", "{pass}: block {block:#x} moved past {height}");
                return Err(Exhausted { pass, height });
            }
        }
        if exit.get(&block) == Some(&out) {
            continue;
        }
        exits[index] += 1;
        if exits[index] > height + 1 {
            r2il::refusal_evidence!(
                "fixpoint",
                "{pass}: block {block:#x}'s exit moved past its entry"
            );
            return Err(Exhausted { pass, height });
        }
        exit.insert(block, out);
        work.extend(
            function
                .successors(block)
                .into_iter()
                .filter_map(|succ| rank.get(&succ).copied()),
        );
    }
    Ok(Solution { entry, exit })
}

/// Solve a sparse dataflow over values: each value's cell is computed from
/// the cells of the values it reads, and recomputed only when one of those
/// moves.
///
/// `order` lists every value in definition order, which is the order work
/// is taken in; `readers` names, for each value, the values computed from
/// it. Every cell starts at `start` -- the optimistic top of a descending
/// lattice -- and `eval` must only move a cell down. `height` bounds how
/// many times one cell can move. The cells are a dense map over the values
/// in `order`; a value outside it has no cell.
///
/// Work is a min-heap of definition ranks with a flag per rank, so a value
/// is queued at most once at a time and taken in definition order:
/// `O((V + E) · height · log V)` in all.
pub fn sparse<I: DenseId, L: Clone + PartialEq>(
    pass: &'static str,
    height: usize,
    order: &[I],
    readers: &Csr<I, I>,
    start: L,
    mut eval: impl FnMut(I, &IdMap<I, L>) -> L,
) -> Result<IdMap<I, L>, Exhausted> {
    let bound = order
        .iter()
        .map(|id| id.index() + 1)
        .max()
        .unwrap_or(0)
        .max(readers.len());
    let mut rank = IdMap::new(bound);
    let mut cells = IdMap::new(bound);
    for (index, id) in order.iter().enumerate() {
        rank.insert(*id, index);
        cells.insert(*id, start.clone());
    }
    // A cell moves at most `height` times, so a value is taken at most once more per move of a
    // value it reads: `V + E · height` visits, checked per move.
    let mut moves = vec![0usize; order.len()];
    let mut queued = vec![true; order.len()];
    let mut work = (0..order.len())
        .map(std::cmp::Reverse)
        .collect::<std::collections::BinaryHeap<_>>();
    while let Some(std::cmp::Reverse(index)) = work.pop() {
        queued[index] = false;
        let id = order[index];
        let next = eval(id, &cells);
        if cells.get(id) == Some(&next) {
            continue;
        }
        moves[index] += 1;
        if moves[index] > height {
            r2il::refusal_evidence!("fixpoint", "{pass}: a cell moved past {height}");
            return Err(Exhausted { pass, height });
        }
        cells.insert(id, next);
        for reader in readers.get(id) {
            if let Some(&at) = rank.get(*reader)
                && !std::mem::replace(&mut queued[at], true)
            {
                work.push(std::cmp::Reverse(at));
            }
        }
    }
    Ok(cells)
}

/// What [`forward_growing`] solved: each reached block's entry and exit state, and the edges its
/// transfers added past the stated ones, each row ascending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grown<B: DenseId, S> {
    pub entry: IdMap<B, S>,
    pub exit: IdMap<B, S>,
    pub added: IdVec<B, Vec<B>>,
}

/// Where a [`forward_growing`] run starts: the block control enters and its state there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entered<B, S> {
    pub block: B,
    pub state: S,
}

/// A forward dataflow whose `transfer` may push successors that join `successors` for good; at most
/// `B · (height + 1)` visits, as edges only grow (doc/adr-fixpoint.md, "Growing edges").
pub fn forward_growing<B: DenseId, S: Join>(
    pass: &'static str,
    successors: &Csr<B, B>,
    Entered {
        block: root,
        state: initial,
    }: Entered<B, S>,
    height: usize,
    mut transfer: impl FnMut(B, &S, &mut Vec<B>) -> S,
) -> Result<Grown<B, S>, Exhausted> {
    let count = successors.len();
    let outside = |block: B| {
        let past = block.index() >= count;
        _ = past.then(|| r2il::refusal_evidence!("fixpoint", "{pass}: an edge names no block"));
        past
    };
    if outside(root) {
        return Err(Exhausted { pass, height });
    }
    let mut grown = Grown {
        entry: IdMap::new(count),
        exit: IdMap::new(count),
        added: IdVec::filled(count, Vec::new()),
    };
    let mut moves = IdVec::<B, usize>::filled(count, 0);
    let mut work = crate::dense::IdWorklist::default();
    grown.entry.insert(root, initial);
    work.insert(root);
    let (mut asked, mut along) = (Vec::new(), Vec::new());
    while let Some(block) = work.pop_first() {
        let Some(state) = grown.entry.get(block) else {
            continue;
        };
        let out = transfer(block, state, &mut asked);
        along.clear();
        for to in asked.drain(..) {
            if outside(to) {
                return Err(Exhausted { pass, height });
            }
            let row = &mut grown.added[block];
            if let (false, Err(at)) = (successors.get(block).contains(&to), row.binary_search(&to))
            {
                row.insert(at, to);
                along.push(to);
            }
        }
        // A moved exit reaches every successor; an unmoved one only the edges just added.
        if grown.exit.get(block) != Some(&out) {
            along = (successors.get(block).iter().chain(&grown.added[block]))
                .copied()
                .collect();
            grown.exit.insert(block, out.clone());
        }
        for &to in &along {
            match grown.entry.get_mut(to) {
                Some(held) => match held.join(&out) {
                    true => moves[to] += 1,
                    false => continue,
                },
                None => _ = grown.entry.insert(to, out.clone()),
            }
            if moves[to] > height {
                r2il::refusal_evidence!("fixpoint", "{pass}: a block moved past {height}");
                return Err(Exhausted { pass, height });
            }
            work.insert(to);
        }
    }
    Ok(grown)
}

/// What one [`components`] run spent, and whether every component settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct Components {
    pub components: usize,
    pub largest: usize,
    pub evaluations: u64,
    /// The greatest height a component was given.
    pub height: usize,
    pub settled: Result<(), Exhausted>,
}

/// A least fixpoint over `callees`' SCCs, callees first: `eval` says whether a node moved, each at most
/// `height` times; `members + height · edges` evaluations a component (doc/adr-fixpoint.md, "Components").
pub fn components<N: DenseId, T>(
    pass: &'static str,
    callees: &Csr<N, N>,
    context: &mut T,
    height: impl Fn(&T, &[N]) -> usize,
    mut eval: impl FnMut(&mut T, N) -> bool,
) -> Components {
    let count = callees.len();
    let condensation = crate::dense::Condensation::of(callees, []);
    let callers = Csr::from_pairs(
        count,
        (0..count)
            .map(N::from_index)
            .flat_map(|from| (callees.get(from).iter()).map(move |to| (*to, from))),
    );
    let mut moves = IdVec::<N, usize>::filled(count, 0);
    let mut run = Components {
        components: condensation.len(),
        largest: 0,
        evaluations: 0,
        height: 0,
        settled: Ok(()),
    };
    // One worklist for every component: it drains before the next, so its membership set is sized once.
    let mut work = crate::dense::IdWorklist::<N>::default();
    for (component, members) in condensation.components() {
        run.largest = run.largest.max(members.len());
        let bound = height(context, members);
        run.height = run.height.max(bound);
        work.extend(members.iter().copied());
        while let Some(node) = work.pop_first() {
            run.evaluations += 1;
            if !eval(context, node) {
                continue;
            }
            moves[node] += 1;
            if moves[node] > bound {
                r2il::refusal_evidence!("fixpoint", "{pass}: a component moved past {bound}");
                run.settled = Err(Exhausted {
                    pass,
                    height: bound,
                });
                return run;
            }
            let within = callers.get(node).iter().copied();
            work.extend(within.filter(|caller| condensation.component(*caller) == component));
        }
    }
    run
}

/// Not placed by the order: a node the entry does not reach.
const UNPLACED: u32 = u32::MAX;

/// Bourdoncle's weak topological order of what an entry reaches: each strongly connected component
/// a nested run led by its head (doc/adr-fixpoint.md, "Weak topological order").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wto<I> {
    order: Vec<I>,
    position: IdVec<I, u32>,
    /// One past the last position of the component a head leads; else the node's next position.
    end: IdVec<I, u32>,
    head: IdSet<I>,
    visits: u64,
}

/// One step of building the order.
enum Build<I> {
    /// Order a node set, its search entering at `starts` first.
    Decompose {
        nodes: Vec<I>,
        starts: Vec<I>,
    },
    Place(I),
    /// Close the component a placed node leads.
    Close(I),
}

impl<I: DenseId> Wto<I> {
    /// The order of what `entry` reaches, numbered and searched by ascending `key` alone; one
    /// condensation per nesting level, `O(d · (V + E))` for depth `d`.
    pub fn of(successors: &Csr<I, I>, entry: I, key: impl Fn(I) -> u64) -> Self {
        let count = successors.len();
        let mut wto = Self {
            order: Vec::new(),
            position: IdVec::filled(count, UNPLACED),
            end: IdVec::filled(count, UNPLACED),
            head: IdSet::new(count),
            visits: 0,
        };
        let by_key = |nodes: &mut Vec<I>| nodes.sort_unstable_by_key(|node| (key(*node), *node));
        let mut nodes = wto.reached(successors, entry).iter().collect::<Vec<_>>();
        by_key(&mut nodes);
        // A decomposition places at least one node or removes a head from what it hands on,
        // so the tasks end.
        let mut tasks = vec![Build::Decompose {
            nodes,
            starts: vec![entry],
        }];
        let mut local = IdVec::filled(count, UNPLACED);
        while let Some(task) = tasks.pop() {
            match task {
                Build::Place(node) => {
                    wto.position[node] = wto.order.len() as u32;
                    wto.order.push(node);
                }
                Build::Close(node) => wto.end[node] = wto.order.len() as u32,
                Build::Decompose { nodes, starts } => {
                    let steps = wto.decompose(successors, &mut local, (nodes, starts), &by_key);
                    tasks.extend(steps.into_iter().rev());
                }
            }
        }
        wto
    }

    /// What `entry` reaches, each edge visited once.
    fn reached(&mut self, successors: &Csr<I, I>, entry: I) -> IdSet<I> {
        let mut reached = IdSet::new(successors.len());
        reached.insert(entry);
        let mut pending = vec![entry];
        while let Some(node) = pending.pop() {
            let next = successors.get(node);
            self.visits += next.len() as u64;
            pending.extend(next.iter().filter(|successor| reached.insert(**successor)));
        }
        reached
    }

    /// One nesting level: `nodes`' components, sources first, a cyclic one placed as its head, its
    /// other members decomposed again and its close.
    fn decompose(
        &mut self,
        successors: &Csr<I, I>,
        local: &mut IdVec<I, u32>,
        (nodes, starts): (Vec<I>, Vec<I>),
        by_key: &impl Fn(&mut Vec<I>),
    ) -> Vec<Build<I>> {
        use crate::dense::Node;
        for (at, node) in nodes.iter().enumerate() {
            local[*node] = at as u32;
        }
        let member = |node: I| {
            let at = local[node];
            (nodes.get(at as usize) == Some(&node)).then_some(Node(at))
        };
        let mut rows = Csr::<Node, Node>::with_capacity(nodes.len(), nodes.len());
        for node in &nodes {
            let mut row = (successors.get(*node).iter())
                .filter_map(|successor| member(*successor))
                .collect::<Vec<_>>();
            self.visits += row.len() as u64 + 1;
            row.sort_unstable();
            row.dedup();
            rows.push_row(row);
        }
        let condensation =
            crate::dense::Condensation::of(&rows, starts.iter().filter_map(|s| member(*s)));
        self.visits += condensation.visits();
        let mut steps = Vec::new();
        // Components close sinks first; the order wants sources first.
        let components = condensation.components().collect::<Vec<_>>();
        for (component, members) in components.into_iter().rev() {
            let members = (members.iter())
                .map(|at| nodes[at.index()])
                .collect::<Vec<_>>();
            if !condensation.is_cyclic(component) {
                steps.extend([Build::Place(members[0]), Build::Close(members[0])]);
                continue;
            }
            // The member the search entered first finishes last: the component's head.
            let head = *(members.iter())
                .max_by_key(|member| condensation.finish(Node(local[**member])))
                .expect("a component has a member");
            self.head.insert(head);
            let mut starts = successors.get(head).to_vec();
            by_key(&mut starts);
            let rest = members.into_iter().filter(|other| *other != head).collect();
            steps.extend([
                Build::Place(head),
                Build::Decompose {
                    nodes: rest,
                    starts,
                },
                Build::Close(head),
            ]);
        }
        steps
    }

    /// The reached nodes, in order.
    pub fn order(&self) -> &[I] {
        &self.order
    }

    /// Where `node` stands in the order; `None` for a node the entry does not reach.
    pub fn position(&self, node: I) -> Option<u32> {
        Some(self.position[node]).filter(|at| *at != UNPLACED)
    }

    /// Whether `node` leads a component: a cycle passes through it.
    pub fn is_head(&self, node: I) -> bool {
        self.head.contains(node)
    }

    /// One past the last position of the component `node` leads, or its own next position.
    pub fn end(&self, node: I) -> u32 {
        self.end[node]
    }

    /// Nodes and edges the searches touched: the `O(d · (V + E))` bound, metered.
    pub fn visits(&self) -> u64 {
        self.visits
    }
}

/// How [`wto_sparse`] asks for one cell: in the ascent (join, widen at a head) or the descent
/// (meet, refine at a head), and whether the cell lies in a component's head block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Ascend { head: bool },
    Descend { head: bool },
}

/// What one evaluation did: whether the cell moved, and in the ascent whether it now holds more
/// than its inputs compute, which seeds the descent (doc/adr-fixpoint.md, "Semi-naive descent").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Evaluated {
    pub moved: bool,
    pub above: bool,
}

/// What one [`wto_sparse`] run spent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Meter {
    /// Cells evaluated.
    pub evaluations: u64,
    /// Cells evaluated in the descent: `O(|reach(W')| · repeats)` for the cells `W'` the ascent left above what their inputs compute.
    pub descended: u64,
    /// The most times one head-block cell moved in one phase.
    pub head_moves: usize,
    /// Bitmap words the waiting search read: `O(cells / 64 + evaluations)` per phase.
    pub probes: u64,
}

/// Cells placed in a weak topological order's blocks, and each cell's readers.
#[derive(Clone, Copy)]
pub struct Placed<'a, B, C> {
    pub wto: &'a Wto<B>,
    pub cells: &'a Csr<B, C>,
    pub readers: &'a Csr<C, C>,
}

/// Why a [`wto_sparse`] solve stopped before it settled, naming where.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsettled<B, C> {
    /// The component `head` leads ran `limit` times and a cell of its head block still waited.
    RanPast { head: B, limit: usize },
    /// `cell` still waited once the walk ended: it reads a writer the order puts after it.
    ReadBeforeWriter { cell: C },
    /// The walk past `block` was sent where no open component's head is: it would not terminate.
    Stalled { block: B },
}

/// Solve `placed`'s cells, ascending then descending from the cells the ascent left above their
/// inputs; `height` bounds a head-block cell's moves per phase (doc/adr-fixpoint.md, "Weak topological order").
pub fn wto_sparse<B: DenseId, C: DenseId>(
    pass: &'static str,
    height: (usize, usize),
    placed: Placed<'_, B, C>,
    mut eval: impl FnMut(C, Step) -> Evaluated,
) -> Result<Meter, Unsettled<B, C>> {
    let mut solve = Ranked::of(placed);
    for (descend, height) in [(false, height.0), (true, height.1)] {
        solve
            .phase(descend, height, &mut eval)
            .inspect_err(|why| match why {
                Unsettled::RanPast { head, limit } => {
                    let head = head.index();
                    r2il::refusal_evidence!("fixpoint", "{pass}: block {head} ran past {limit}");
                }
                Unsettled::ReadBeforeWriter { cell } => {
                    let cell = cell.index();
                    r2il::refusal_evidence!(
                        "fixpoint",
                        "{pass}: cell {cell} read before its writer"
                    );
                }
                Unsettled::Stalled { block } => {
                    let block = block.index();
                    r2il::refusal_evidence!(
                        "fixpoint",
                        "{pass}: the walk stalled at block {block}"
                    );
                }
            })?;
    }
    Ok(solve.meter)
}

/// One [`wto_sparse`] run: each cell ranked by block order, then by its block's order.
struct Ranked<'a, B, C> {
    placed: Placed<'a, B, C>,
    rank: IdVec<C, u32>,
    /// The first rank of each position's block, and one past the last.
    first: Vec<u32>,
    ranked: Vec<C>,
    moves: Vec<usize>,
    waiting: Waiting,
    /// The cells whose last ascent evaluation left them above what their inputs compute: `W'`.
    above: Waiting,
    meter: Meter,
}

impl<'a, B: DenseId, C: DenseId> Ranked<'a, B, C> {
    fn of(placed: Placed<'a, B, C>) -> Self {
        let mut rank = IdVec::filled(placed.readers.len(), UNPLACED);
        let mut first = Vec::with_capacity(placed.wto.order().len() + 1);
        let mut ranked = Vec::new();
        for block in placed.wto.order() {
            first.push(ranked.len() as u32);
            for cell in placed.cells.get(*block) {
                rank[*cell] = ranked.len() as u32;
                ranked.push(*cell);
            }
        }
        first.push(ranked.len() as u32);
        Self {
            placed,
            rank,
            first,
            moves: vec![0; ranked.len()],
            waiting: Waiting::none(ranked.len()),
            above: Waiting::none(ranked.len()),
            ranked,
            meter: Meter::default(),
        }
    }

    fn block(&self, at: usize) -> (usize, usize) {
        (self.first[at] as usize, self.first[at + 1] as usize)
    }

    /// One phase in order, each open component run again while a cell of its head block waits.
    fn phase(
        &mut self,
        descend: bool,
        height: usize,
        eval: &mut impl FnMut(C, Step) -> Evaluated,
    ) -> Result<(), Unsettled<B, C>> {
        let wto = self.placed.wto;
        // A cell outside reach(W') would recompute its slot: meet(x, x) = refine(x, x) = x (Kani).
        self.waiting = match descend {
            false => Waiting::all(self.ranked.len()),
            true => std::mem::replace(&mut self.above, Waiting::none(0)),
        };
        self.moves.iter_mut().for_each(|count| *count = 0);
        // The open components: each head's position and how often it has run.
        let mut open = Vec::<(usize, usize)>::new();
        let mut at = 0usize;
        loop {
            let resumed = self.close(&mut open, at, (descend, height), eval)?;
            // The walk moves back only past the head it reran, a run counted against its limit
            // (doc/adr-fixpoint.md, "Weak topological order"); any other move would not terminate.
            if resumed != at && open.last().is_none_or(|(head, _)| resumed != head + 1) {
                return Err(Unsettled::Stalled {
                    block: wto.order()[at.saturating_sub(1)],
                });
            }
            at = resumed;
            let Some(block) = wto.order().get(at) else {
                break;
            };
            let head = wto.is_head(*block);
            if head {
                open.push((at, 1));
            }
            self.evaluate(at, Self::step(descend, head), eval);
            at += 1;
        }
        match self
            .waiting
            .next(0, self.ranked.len(), &mut self.meter.probes)
        {
            Some(at) => Err(Unsettled::ReadBeforeWriter {
                cell: self.ranked[at],
            }),
            None => Ok(()),
        }
    }

    /// Run each open component ending at `at` again while a cell of its head block waits; where
    /// the walk resumes.
    fn close(
        &mut self,
        open: &mut Vec<(usize, usize)>,
        mut at: usize,
        (descend, height): (bool, usize),
        eval: &mut impl FnMut(C, Step) -> Evaluated,
    ) -> Result<usize, Unsettled<B, C>> {
        let wto = self.placed.wto;
        while let Some(&(head, runs)) = open.last()
            && at == wto.end(wto.order()[head]) as usize
        {
            let (lo, hi) = self.block(head);
            if (self.waiting.next(lo, hi, &mut self.meter.probes)).is_none() {
                open.pop();
                continue;
            }
            let limit = 2 + 2 * height * (hi - lo);
            if runs >= limit {
                return Err(Unsettled::RanPast {
                    head: wto.order()[head],
                    limit,
                });
            }
            if let Some(last) = open.last_mut() {
                last.1 += 1;
            }
            self.evaluate(head, Self::step(descend, true), eval);
            at = head + 1;
        }
        Ok(at)
    }

    fn step(descend: bool, head: bool) -> Step {
        match descend {
            false => Step::Ascend { head },
            true => Step::Descend { head },
        }
    }

    /// Evaluate the waiting cells of position `at`'s block. The search resumes past each taken
    /// cell; a reader requeued below it moves it back.
    fn evaluate(&mut self, at: usize, step: Step, eval: &mut impl FnMut(C, Step) -> Evaluated) {
        let head = matches!(
            step,
            Step::Ascend { head: true } | Step::Descend { head: true }
        );
        let (lo, hi) = self.block(at);
        let mut from = lo;
        while let Some(index) = self.waiting.next(from, hi, &mut self.meter.probes) {
            self.waiting.clear(index);
            from = index + 1;
            self.meter.evaluations += 1;
            self.meter.descended += u64::from(matches!(step, Step::Descend { .. }));
            let evaluated = eval(self.ranked[index], step);
            if let Step::Ascend { .. } = step {
                self.above.put(index, evaluated.above);
            }
            if !evaluated.moved {
                continue;
            }
            if head {
                self.moves[index] += 1;
                self.meter.head_moves = self.meter.head_moves.max(self.moves[index]);
            }
            let ranks = (self.placed.readers.get(self.ranked[index]).iter())
                .map(|reader| self.rank[*reader] as usize)
                .filter(|at| *at != UNPLACED as usize);
            ranks.clone().for_each(|at| self.waiting.set(at));
            from = ranks.filter(|at| *at >= lo).fold(from, usize::min);
        }
    }
}

/// The cells waiting to be evaluated, by rank: a bitset searched a word at a time.
struct Waiting {
    words: Vec<u64>,
}

impl Waiting {
    fn none(count: usize) -> Self {
        Self {
            words: vec![0; count.div_ceil(64)],
        }
    }

    fn all(count: usize) -> Self {
        let mut words = vec![u64::MAX; count.div_ceil(64)];
        if let Some(last) = words.last_mut()
            && !count.is_multiple_of(64)
        {
            *last = (1u64 << (count % 64)) - 1;
        }
        Self { words }
    }

    fn set(&mut self, at: usize) {
        self.words[at / 64] |= 1 << (at % 64);
    }

    fn clear(&mut self, at: usize) {
        self.words[at / 64] &= !(1 << (at % 64));
    }

    fn put(&mut self, at: usize, waits: bool) {
        match waits {
            true => self.set(at),
            false => self.clear(at),
        }
    }

    /// The first waiting rank in `lo..hi`, each word read counted in `probes`.
    fn next(&self, lo: usize, hi: usize, probes: &mut u64) -> Option<usize> {
        let mut word = lo / 64;
        let mut bits = self.words.get(word)? & (u64::MAX << (lo % 64));
        loop {
            *probes += 1;
            if bits != 0 {
                let at = word * 64 + bits.trailing_zeros() as usize;
                return (at < hi).then_some(at);
            }
            word += 1;
            if word * 64 >= hi {
                return None;
            }
            bits = *self.words.get(word)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cell read by three that each move twice is taken after each move: 16 visits, more than
    /// `V · (height + 1)` = 12. A visit budget refused this monotone pass; no cell moves past 2.
    #[test]
    fn a_merge_read_by_many_settles() {
        use crate::ValueId;
        let order = [ValueId(0), ValueId(1), ValueId(2), ValueId(3)];
        // 0 merges 1, 2 and 3; each of those reads itself, moving one step per visit up to 2.
        let pairs = (1..4).flat_map(|at| [(ValueId(at), ValueId(0)), (ValueId(at), ValueId(at))]);
        let readers = Csr::from_pairs(4, pairs);
        let mut visits = 0;
        let solved = sparse("fan-in", 2, &order, &readers, 0u8, |id, cells| {
            visits += 1;
            let at = |id: ValueId| cells.get(id).copied().unwrap_or(0);
            match id.0 {
                0 => (1..4).map(|from| at(ValueId(from))).max().unwrap_or(0),
                _ => (at(id) + 1).min(2),
            }
        })
        .expect("a monotone pass settles");
        assert!(
            visits > 12,
            "{visits} visits: the case the old budget refused"
        );
        assert_eq!(solved.get(ValueId(0)), Some(&2));
    }
    use r2il::{R2ILBlock, R2ILOp, Varnode};

    /// The order of `edges` over `count` nodes from node 0, each node keyed by `keys`.
    fn order_of(count: usize, edges: &[(u32, u32)], keys: &[u64]) -> Wto<crate::dense::Node> {
        use crate::dense::Node;
        let pairs = edges.iter().map(|(from, to)| (Node(*from), Node(*to)));
        let successors = Csr::from_pairs(count, pairs);
        Wto::of(&successors, Node(0), |node| keys[node.index()])
    }

    /// The keys in order, a head marked `(` with its component closed by `)`.
    fn spelled(wto: &Wto<crate::dense::Node>, keys: &[u64]) -> String {
        let mut text = String::new();
        let mut open = Vec::new();
        for (at, node) in wto.order().iter().enumerate() {
            while open.last() == Some(&(at as u32)) {
                open.pop();
                text.push(')');
            }
            if wto.is_head(*node) {
                text.push('(');
                open.push(wto.end(*node));
            }
            text.push_str(&format!("{:x} ", keys[node.index()]));
        }
        text + &")".repeat(open.len())
    }

    /// `entry -> A | B`, `A <-> B`: the head is the lower-keyed of the two, whatever the numbering.
    #[test]
    fn an_irreducible_loops_head_is_its_least_key_whatever_the_numbering() {
        let keys = [0x1000, 0x1010, 0x1020];
        let given = order_of(3, &[(0, 1), (0, 2), (1, 2), (2, 1)], &keys);
        let swapped = order_of(3, &[(0, 2), (0, 1), (2, 1), (1, 2)], &keys);
        let renumbered = order_of(
            3,
            &[(0, 2), (0, 1), (1, 2), (2, 1)],
            &[0x1000, 0x1020, 0x1010],
        );
        assert_eq!(spelled(&given, &keys), "1000 (1010 1020 )");
        assert_eq!(spelled(&swapped, &keys), "1000 (1010 1020 )");
        assert_eq!(
            spelled(&renumbered, &[0x1000, 0x1020, 0x1010]),
            "1000 (1010 1020 )"
        );
    }

    /// Two nested loops, a block after them and one nothing reaches.
    #[test]
    fn nested_loops_nest_and_an_unreached_block_is_unplaced() {
        // 0 -> 1 (outer head) -> 2 (inner head) -> 3 -> 2 | 4 -> 1 | 5; 6 unreached.
        let keys = [0, 1, 2, 3, 4, 5, 6];
        let edges = [
            (0, 1),
            (1, 2),
            (2, 3),
            (3, 2),
            (3, 4),
            (4, 1),
            (4, 5),
            (6, 5),
        ];
        let wto = order_of(7, &edges, &keys);
        assert_eq!(spelled(&wto, &keys), "0 (1 (2 3 )4 )5 ");
        assert_eq!(wto.position(crate::dense::Node(6)), None);
        assert!(
            wto.visits() <= 3 * (7 + edges.len() as u64) * 3,
            "{}",
            wto.visits()
        );
    }

    /// One block of `n` cells, each read by the next and moving once: the waiting search reads
    /// `O(n / 64 + evaluations)` words, where restarting at the block's first word read `n² / 128`.
    #[test]
    fn a_straight_block_searches_its_waiting_cells_once() {
        use crate::{ValueId, dense::Node};
        for n in [4096u32, 8192] {
            let wto = order_of(1, &[], &[0]);
            let cells = Csr::from_pairs(1, (0..n).map(|cell| (Node(0), ValueId(cell))));
            let readers =
                Csr::from_pairs(n as usize, (1..n).map(|at| (ValueId(at - 1), ValueId(at))));
            let mut moved = IdSet::new(n as usize);
            let placed = Placed {
                wto: &wto,
                cells: &cells,
                readers: &readers,
            };
            let step = |cell, _| Evaluated {
                moved: moved.insert(cell),
                above: false,
            };
            let meter =
                wto_sparse("straight", (1, 1), placed, step).expect("a straight block settles");
            assert!(
                meter.probes <= 2 * meter.evaluations + 4 * u64::from(n) / 64,
                "{meter:?}"
            );
        }
    }

    /// `close` resumes past the head it reruns, counting the run, and where it was once every
    /// component ending there settled; a head still waiting at its limit refuses.
    #[test]
    fn close_resumes_past_the_head_it_reruns_or_where_it_was() {
        use crate::{ValueId, dense::Node};
        // 0 (1 (2 3 )4 )5: block `i` at position `i`, holding cell `i`.
        let edges = [(0, 1), (1, 2), (2, 3), (3, 2), (3, 4), (4, 1), (4, 5)];
        let wto = order_of(6, &edges, &[0, 1, 2, 3, 4, 5]);
        let cells = Csr::from_pairs(6, (0..6).map(|at| (Node(at), ValueId(at))));
        let readers = Csr::<ValueId, ValueId>::from_pairs(6, std::iter::empty());
        let placed = Placed {
            wto: &wto,
            cells: &cells,
            readers: &readers,
        };
        let mut solve = Ranked::of(placed);
        let mut evaluated = Vec::new();
        let mut eval = |cell: ValueId, _| {
            evaluated.push(cell.0);
            Evaluated::default()
        };
        let mut open = vec![(1, 1), (2, 1)];
        solve.waiting.set(2);
        assert_eq!(solve.close(&mut open, 4, (false, 1), &mut eval), Ok(3));
        assert_eq!(open, [(1, 1), (2, 2)]);
        assert_eq!(solve.close(&mut open, 4, (false, 1), &mut eval), Ok(4));
        assert_eq!(open, [(1, 1)]);
        solve.waiting.set(1);
        assert_eq!(solve.close(&mut open, 5, (false, 1), &mut eval), Ok(2));
        assert_eq!(open, [(1, 2)]);
        assert_eq!(solve.close(&mut open, 5, (false, 1), &mut eval), Ok(5));
        assert!(open.is_empty());
        // A head block of one cell under a height of 1 runs at most 2 + 2 · 1 · 1 = 4 times.
        let mut open = vec![(2, 4)];
        solve.waiting.set(2);
        let refused = solve.close(&mut open, 4, (false, 1), &mut eval);
        assert_eq!(
            refused,
            Err(Unsettled::RanPast {
                head: Node(2),
                limit: 4
            })
        );
        assert_eq!(evaluated, [2, 1]);
    }

    /// A self-loop is its own component.
    #[test]
    fn a_self_loop_heads_a_component_of_one() {
        let keys = [0, 1, 2];
        let wto = order_of(3, &[(0, 1), (1, 1), (1, 2)], &keys);
        assert_eq!(spelled(&wto, &keys), "0 (1 )2 ");
    }

    /// The set of block addresses a path has passed, joined by union.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Passed(BTreeSet<u64>);

    impl Join for Passed {
        fn join(&mut self, other: &Self) -> bool {
            let before = self.0.len();
            self.0.extend(other.0.iter().copied());
            self.0.len() != before
        }
    }

    /// `0x1000` loops on itself until it falls to `0x1004`.
    fn looping() -> SSAFunction {
        let mut head = R2ILBlock::new(0x1000, 4);
        head.push(R2ILOp::CBranch {
            target: Varnode::constant(0x1000, 8),
            cond: Varnode::register(0x200, 1),
        });
        let mut tail = R2ILBlock::new(0x1004, 4);
        tail.push(R2ILOp::Return {
            target: Varnode::register(0x10, 8),
        });
        SSAFunction::from_blocks_raw(&[head, tail], None).expect("a function")
    }

    #[test]
    fn a_loop_settles_and_an_unreached_edge_adds_nothing() {
        let function = looping();
        let solved = forward(
            &function,
            "test",
            2,
            Passed(BTreeSet::new()),
            |block, state| {
                let mut out = state.clone();
                out.0.insert(block);
                out
            },
        )
        .expect("settles");
        // The head is entered from where control enters the function and
        // from itself, and the tail has passed the head but not itself.
        assert!(solved.entry[&0x1000].0.contains(&0x1000));
        assert!(solved.entry[&0x1004].0.contains(&0x1000));
        assert!(!solved.entry[&0x1004].0.contains(&0x1004));
    }

    /// A transfer that never settles is refused at its budget, not stopped
    /// quietly with whatever it had.
    #[test]
    fn a_pass_that_does_not_settle_is_refused() {
        let function = looping();
        let mut count = 0u64;
        let solved = forward(
            &function,
            "runaway",
            1,
            Passed(BTreeSet::new()),
            |_, state| {
                count += 1;
                let mut out = state.clone();
                out.0.insert(count);
                out
            },
        );
        // A height of one allows each entry one move past its first value.
        assert_eq!(
            solved,
            Err(Exhausted {
                pass: "runaway",
                height: 1
            })
        );
    }

    /// A transfer whose exit moves while its entry does not is no function of its entry, refused.
    #[test]
    fn an_exit_that_moves_while_its_entry_holds_is_refused() {
        let function = looping();
        let mut count = 0u64;
        let solved = forward_on_edges(
            &function,
            "churn",
            1,
            Passed(BTreeSet::new()),
            |_, _| {},
            |_, _, state: &Passed| state.clone(),
            |_, _| {
                count += 1;
                Passed(BTreeSet::from([count]))
            },
        );
        assert_eq!(
            solved,
            Err(Exhausted {
                pass: "churn",
                height: 1
            })
        );
    }

    fn graph(count: usize, edges: &[(u32, u32)]) -> Csr<crate::dense::Node, crate::dense::Node> {
        use crate::dense::Node;
        Csr::from_pairs(
            count,
            edges.iter().map(|(from, to)| (Node(*from), Node(*to))),
        )
    }

    /// A loop head that moves exactly its height settles; one more move would be refused.
    #[test]
    fn a_block_may_move_exactly_its_height() {
        use crate::dense::Node;
        let stated = graph(2, &[(0, 1), (1, 1)]);
        let solved = |height| {
            let entered = Entered {
                block: Node(0),
                state: Passed(BTreeSet::new()),
            };
            forward_growing(
                "count",
                &stated,
                entered,
                height,
                |_, state: &Passed, _: &mut Vec<Node>| {
                    let next = state.0.len() as u64;
                    Passed(
                        state
                            .0
                            .iter()
                            .copied()
                            .chain((next < 3).then_some(next))
                            .collect(),
                    )
                },
            )
        };
        // Block 1 enters at {0}, then moves to {0, 1} and {0, 1, 2}: two moves.
        let settled = solved(2).expect("two moves are within a height of two");
        assert_eq!(
            settled.entry.get(Node(1)),
            Some(&Passed(BTreeSet::from([0, 1, 2])))
        );
        assert_eq!(
            solved(1),
            Err(Exhausted {
                pass: "count",
                height: 1
            })
        );
    }

    /// A transfer that adds a fresh fact per visit around a loop is not monotone: refused.
    #[test]
    fn a_non_monotone_transfer_on_growing_edges_is_exhausted() {
        use crate::dense::Node;
        let stated = graph(2, &[(0, 1), (1, 0)]);
        let mut visits = 0u64;
        let solved = forward_growing(
            "runaway",
            &stated,
            Entered {
                block: Node(0),
                state: Passed(BTreeSet::new()),
            },
            3,
            |_, state: &Passed, _: &mut Vec<Node>| {
                // Bounded, so a driver that stops counting moves settles instead of hanging.
                visits = (visits + 1).min(64);
                let mut out = state.clone();
                out.0.insert(visits);
                out
            },
        );
        assert_eq!(
            solved,
            Err(Exhausted {
                pass: "runaway",
                height: 3
            })
        );
    }

    /// An added edge must name a block of the graph; one past it is refused.
    #[test]
    fn an_edge_to_no_block_is_refused() {
        use crate::dense::Node;
        let stated = graph(1, &[]);
        let solved = forward_growing(
            "stray",
            &stated,
            Entered {
                block: Node(0),
                state: Passed(BTreeSet::new()),
            },
            1,
            |_, state: &Passed, added: &mut Vec<Node>| {
                added.push(Node(7));
                state.clone()
            },
        );
        assert_eq!(
            solved,
            Err(Exhausted {
                pass: "stray",
                height: 1
            })
        );
    }

    /// A member whose state moves on every evaluation never settles: the run stops refused.
    #[test]
    fn a_component_that_does_not_settle_is_refused() {
        let callees = graph(2, &[(0, 1), (1, 0)]);
        let run = components(
            "churn",
            &callees,
            &mut 0u64,
            |_, _| 4,
            |count, _| {
                *count += 1;
                *count < 64
            },
        );
        assert_eq!(
            run.settled,
            Err(Exhausted {
                pass: "churn",
                height: 4
            })
        );
        assert_eq!((run.components, run.largest), (1, 2));
    }

    /// A member may move exactly its height: 0 rises to 1, 1 to 2, 0 to 2, and 1 is quiet.
    #[test]
    fn a_component_may_move_exactly_its_height() {
        use crate::dense::{IdVec, Node};
        let callees = graph(2, &[(0, 1), (1, 0)]);
        let solve = |height| {
            let mut level = IdVec::<Node, u32>::filled(2, 0);
            let run = components(
                "rise",
                &callees,
                &mut level,
                |_, _| height,
                |level, node| {
                    let other = Node(1 - node.0);
                    let next = (level[other] + 1).min(2).max(level[node]);
                    std::mem::replace(&mut level[node], next) != next
                },
            );
            (run, level)
        };
        let (run, level) = solve(2);
        assert_eq!(run.settled, Ok(()));
        assert_eq!((level[Node(0)], level[Node(1)]), (2, 2));
        assert_eq!((run.evaluations, run.height), (4, 2));
        let (run, _) = solve(1);
        assert_eq!(
            run.settled,
            Err(Exhausted {
                pass: "rise",
                height: 1
            })
        );
    }

    proptest::proptest! {
        /// Reachability over growing edges equals a round-robin closure over stated and added edges.
        #[test]
        fn growing_edges_reach_what_a_closure_over_them_reaches(
            stated in proptest::collection::vec((0u32..7, 0u32..7), 0..14),
            extra in proptest::collection::vec(proptest::collection::vec(0u32..7, 0..3), 7),
        ) {
            use crate::dense::Node;
            let csr = graph(7, &stated);
            let grown = forward_growing(
                "reach",
                &csr,
                Entered { block: Node(0), state: Passed(BTreeSet::new()) },
                7,
                |block: Node, state: &Passed, added: &mut Vec<Node>| {
                    added.extend(extra[block.0 as usize].iter().map(|to| Node(*to)));
                    let mut out = state.clone();
                    out.0.insert(u64::from(block.0));
                    out
                },
            )
            .expect("a monotone pass settles");
            let mut want = vec![None::<BTreeSet<u64>>; 7];
            want[0] = Some(BTreeSet::new());
            let mut changed = true;
            while changed {
                changed = false;
                for from in 0..7u32 {
                    let Some(held) = want[from as usize].clone() else { continue };
                    let mut out = held;
                    out.insert(u64::from(from));
                    let targets = (stated.iter().filter(|(f, _)| *f == from).map(|(_, to)| *to))
                        .chain(extra[from as usize].iter().copied());
                    for to in targets {
                        let fresh = want[to as usize].is_none();
                        let cell = want[to as usize].get_or_insert_with(BTreeSet::new);
                        let before = cell.len();
                        cell.extend(out.iter().copied());
                        changed |= fresh || cell.len() != before;
                    }
                }
            }
            for at in 0..7u32 {
                proptest::prop_assert_eq!(grown.entry.get(Node(at)).map(|s| s.0.clone()), want[at as usize].clone());
            }
        }

        /// Each node's callees reached, on the component driver, equal the transitive closure.
        #[test]
        fn components_reach_the_transitive_closure(
            edges in proptest::collection::vec((0u32..8, 0u32..8), 0..20),
        ) {
            use crate::dense::{IdVec, Node};
            let callees = graph(8, &edges);
            let mut reach = IdVec::<Node, BTreeSet<u32>>::filled(8, BTreeSet::new());
            let run = components("closure", &callees, &mut reach, |_, members| 8 * members.len() + 1, |reach, node| {
                let mut next = BTreeSet::new();
                for callee in callees.get(node) {
                    next.insert(callee.0);
                    next.extend(reach[*callee].iter().copied());
                }
                let moved = next != reach[node];
                reach[node] = next;
                moved
            });
            proptest::prop_assert_eq!(run.settled, Ok(()));
            for from in 0..8u32 {
                let mut seen = BTreeSet::new();
                let mut stack = vec![from];
                while let Some(at) = stack.pop() {
                    for (_, to) in edges.iter().filter(|(f, _)| *f == at) {
                        if seen.insert(*to) {
                            stack.push(*to);
                        }
                    }
                }
                proptest::prop_assert_eq!(&reach[Node(from)], &seen);
            }
        }
    }
}
