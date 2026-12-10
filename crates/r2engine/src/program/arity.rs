//! Each body's arity: `settle` over its alone skeleton, composed callee first over the hand-on
//! graph's condensation, a component to its joint least fixpoint (doc/adr-cold-closure.md, D694).

use std::any::TypeId;
use std::rc::Rc;
use std::sync::Arc;

use r2ssa::arity::{AritySkeleton, Callee, CalleeArity, Settled, SettledStatement, Uncontained};
use r2ssa::dense::{DenseId, Node, Reached};

use super::analysis::{AloneInterface, CalleeReads, Shared};
use super::snapshot::Ran;
use super::{FunctionKey, ProgramInputs, Source, View};
use crate::native::CalleeRead;
use crate::query::db::{Db, Hold, Query, Retention, Suspended};

/// One body's arity, as its alone skeleton settles against its callees' rows.
pub(super) struct Arity;

/// What a body states to a call once its callees' rows are read: its alone interface restated to
/// its settled arity, a declaration as stated; `None` where neither stands: nothing (D411).
#[derive(Debug)]
pub(super) struct Row {
    pub(super) statement: Option<Arc<r2source::SourceFunctionInterface>>,
    /// An alone read below it met a query cycle, which depends on where it was entered: not held.
    transient: bool,
}

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for Arity {
    type Key = FunctionKey;
    type Value = Shared<Row>;
    const NAME: &'static str = "arity";
    const RETENTION: Retention = Retention::Held;

    /// One condensation of the hand-on graph below `root`, O(V + E), held rows its leaves; each
    /// component solved once, callee first, each member deposited unless an alone read met a cycle.
    fn compute(db: &Db<ProgramInputs<S>>, &root: &FunctionKey) -> Shared<Row> {
        // An arity reads alone reads only: no seal and no register effect waits on one.
        use super::fates::{CallBoundary, RegisterEffects};
        let running = [
            (db.running::<CallBoundary>(), "call-boundary"),
            (db.running::<RegisterEffects>(), "register-effects"),
        ];
        for (_, query) in running.iter().filter(|(running, _)| *running > 0) {
            db.defect(format_args!("{query} reached arity {:#x}", root.0));
        }
        let view = View::new(db, true);
        prepare_alone(db, &view, root);
        let cycled = std::cell::Cell::new(false);
        let alone = |node: FunctionKey| {
            let read = alone(db, node);
            cycled.set(cycled.get() || read.is_err());
            read.ok()
        };
        let edges = |node: FunctionKey| match held(db, node, root) {
            Some(_) => Vec::new(),
            None => callees(&view, node, alone(node)),
        };
        let reached = Reached::from(root, edges);
        let condensation = reached.condensation();
        db.note_condensed(condensation.visits());
        let count = reached.successors().len();
        let keys = (0..count)
            .map(|at| reached.key(Node::from_index(at)))
            .collect::<Vec<_>>();
        let mut rows = vec![None::<Shared<Row>>; count];
        let mut solved = Vec::new();
        let mut broken = Vec::new();
        for (_, members) in condensation.components() {
            if let [only] = members
                && let Some(known) = held(db, keys[only.index()], root)
            {
                rows[only.index()] = Some(known);
                continue;
            }
            let reads = (members.iter())
                .map(|member| alone(keys[member.index()]))
                .collect::<Vec<_>>();
            let component = Component {
                view: &view,
                keys: &keys,
                rows: &rows,
                members,
                reads: &reads,
                callers: callers(&reached, members),
            };
            for (member, (statement, uncontained)) in members.iter().zip(component.solve()) {
                broken.extend(contained(db, keys[member.index()], uncontained));
                let transient = cycled.get();
                let row = Row {
                    statement,
                    transient,
                };
                rows[member.index()] = Some(Shared(Arc::new(row)));
                solved.push(*member);
            }
        }
        // Every row is counted before a broken one fails a debug build.
        debug_assert!(broken.is_empty(), "A1 fails: {broken:x?}");
        let own = reached.root();
        let row = |node: &Node| rows[node.index()].clone().expect("every component solved");
        if !cycled.get() {
            let others = (solved.iter()).filter(|node| **node != own);
            let others = others.map(|node| (keys[node.index()], row(node)));
            db.deposit::<Self>(others.collect::<Vec<_>>());
        }
        let own = row(&own);
        match cycled.get() && !own.0.transient {
            true => Shared(Arc::new(Row {
                statement: own.0.statement.clone(),
                transient: true,
            })),
            false => own,
        }
    }

    fn hold(value: &Shared<Row>) -> Hold {
        match value.0.transient {
            true => Hold::Transient,
            false => Hold::Held,
        }
    }
}

/// What one body of the hand-on closure came to in the batch: a body whose arity row is held (a
/// leaf), a row finished at its gather, or a worker's read whose row waits suspended.
enum Prepared {
    Leaf,
    Read(Option<Arc<CalleeRead>>),
    Alone(Box<super::analysis::AloneOutcome>),
}

/// A row suspended while its read runs, abandoned where its batch ends without its finish.
type Pending<S> = Suspended<CalleeReads, ProgramInputs<S>>;

/// The batch's rows suspended while their reads run, by key, with their places in the queue, and
/// the rows a gather finished before their turn (D695).
struct Waiting<S: Source + Sync + 'static> {
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            cache_outside_query_database,
            reason = "one batch's schedule, no program fact"
        )
    )]
    places: std::cell::RefCell<std::collections::BTreeMap<FunctionKey, (usize, Pending<S>)>>,
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            cache_outside_query_database,
            reason = "rows already held in the database, handed to their finish"
        )
    )]
    early: std::cell::RefCell<std::collections::BTreeMap<FunctionKey, Option<Arc<CalleeRead>>>>,
}

impl<S: Source + Sync + 'static> Default for Waiting<S> {
    fn default() -> Self {
        Self {
            places: Default::default(),
            early: Default::default(),
        }
    }
}

/// The hand-on closure's alone reads on the pool before the condensation asks them, each row what
/// `CalleeReads` computes; `O(V + E)`, at most W walks live, gathers commuting (D695 as built).
fn prepare_alone<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    view: &View<'_, S>,
    root: FunctionKey,
) {
    let inputs = db.inputs();
    let tables = super::snapshot::Tables::of(inputs, view);
    let results = Rc::new(crate::pool::Results::<Prepared>::default());
    let waiting = Rc::new(Waiting::default());
    let waker = batch_waker(&results, &waiting);
    let apart = inputs.pool().apart();
    crate::isolation::Deferred::raised(|| {
        db.waking(waker, || {
            inputs.pool().breadth_first(
                [root],
                &results,
                |place, &node| gather(db, &waiting, place, (node, root)),
                |task| Prepared::Alone(Box::new(super::analysis::run_alone(&tables, apart, *task))),
                |&node, prepared| finish(db, view, &waiting, (node, prepared)),
            );
        });
    });
}

/// The batch's waker: a row a gather asks while its read runs is finished with its worker's read
/// there, a worker's defect deferring to the batch (`Db::waking`, D695).
fn batch_waker<S: Source + Sync + 'static>(
    results: &Rc<crate::pool::Results<Prepared>>,
    waiting: &Rc<Waiting<S>>,
) -> crate::query::db::Waker<ProgramInputs<S>> {
    let (results, waiting) = (Rc::clone(results), Rc::clone(waiting));
    Rc::new(
        move |db: &Db<ProgramInputs<S>>, query, key: &dyn std::any::Any| {
            let node = key
                .downcast_ref::<FunctionKey>()
                .filter(|_| query == TypeId::of::<CalleeReads>());
            let place = node.and_then(|node| waiting.places.borrow_mut().remove(node));
            let (Some(&node), Some((place, row))) = (node, place) else {
                return false;
            };
            let read = match results.take(place) {
                Some(Ok(Prepared::Alone(outcome))) => finished(db, row, *outcome, true),
                // The row is dropped, abandoned, as the defect unwinds.
                Some(Err(payload)) => crate::isolation::Deferred::Payload(payload).throw(),
                _ => unreachable!("a suspended row's place holds its read"),
            };
            waiting.early.borrow_mut().insert(node, read);
            true
        },
    )
}

/// `node`'s gather at `place` in the batch: a held row or read is done here, and a read a worker
/// can take is suspended until its result is finished.
fn gather<'a, S: Source + Sync + 'static>(
    db: &'a Db<ProgramInputs<S>>,
    waiting: &Waiting<S>,
    place: usize,
    (node, root): (FunctionKey, FunctionKey),
) -> crate::pool::Step<Box<super::analysis::AloneTask<'a>>, Prepared> {
    use super::analysis::AloneGather;
    use crate::pool::Step;
    if held(db, node, root).is_some() {
        return Step::Done(Prepared::Leaf);
    }
    // A held read gathers nothing, so the walk asked last stays (a root's, D730), nor does a root
    // read for its interface only (D718).
    let read = db.held::<CalleeReads>(&node).ok().flatten();
    if read.is_some() || interface_only(db, node) {
        let read = read.map(|read| Arc::clone(&read.0));
        return Step::Done(Prepared::Read(read.or_else(|| alone(db, node).ok())));
    }
    // Gathers run in the workers' order: none reuses a walk for being asked last.
    db.drop_newest::<super::analysis::Walked>();
    let gathered = db.suspend::<CalleeReads, _>(&node, || super::analysis::gather_alone(db, node));
    match gathered {
        Some((row, AloneGather::Task(task))) => {
            waiting.places.borrow_mut().insert(node, (place, row));
            Step::Run(task)
        }
        Some((row, AloneGather::Read(read))) => {
            let read = Shared(Arc::new(*read));
            let row = db.resume(row, read, Default::default());
            Step::Done(Prepared::Read(Some(Arc::clone(&row.0))))
        }
        // Only this thread decodes it: abandoned and read here, before anything is gathered past it.
        Some((row, AloneGather::Here)) => {
            drop(row);
            Step::Done(Prepared::Read(alone(db, node).ok()))
        }
        // Held or running: asked as the condensation asks it.
        None => Step::Done(Prepared::Read(alone(db, node).ok())),
    }
}

/// `node`'s finish in the batch: its read, a worker's resumed here unless a gather finished it
/// early; the callees it hands on join the queue.
fn finish<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    view: &View<'_, S>,
    waiting: &Waiting<S>,
    (node, prepared): (FunctionKey, Option<Prepared>),
) -> Vec<FunctionKey> {
    let read = match prepared {
        Some(Prepared::Leaf) => return Vec::new(),
        Some(Prepared::Read(read)) => read,
        Some(Prepared::Alone(outcome)) => {
            let row = waiting.places.borrow_mut().remove(&node);
            let (_, row) = row.expect("a row read on a worker waits for its finish");
            finished(db, row, *outcome, false)
        }
        None => waiting.early.borrow_mut().remove(&node).flatten(),
    };
    callees(view, node, read)
}

/// The suspended row at `node` finished with its worker's read; at its turn or, `early`, where a
/// gather asks it, when a defect defers to the batch rather than to the gather's boundary.
fn finished<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    row: Pending<S>,
    outcome: super::analysis::AloneOutcome,
    early: bool,
) -> Option<Arc<CalleeRead>> {
    let node = *row.key();
    if let Ran::Read(Ok(read), taken) = outcome {
        db.inputs().control.absorb(&taken.control);
        let row = db.resume(row, Shared(Arc::new(*read)), taken.reads);
        return Some(Arc::clone(&row.0));
    }
    drop(row);
    match outcome {
        Ran::Read(Ok(_), _) | Ran::Stopped => crate::Stopped::throw(),
        Ran::Read(Err(panicked), _) if early => {
            crate::isolation::Deferred::Panicked(panicked).throw()
        }
        Ran::Read(Err(panicked), _) => crate::isolation::raise(panicked),
        // What was gathered answers every question a read asks: a miss is a defect.
        Ran::Here { missed } => {
            if missed {
                db.defect(format_args!(
                    "alone read {:#x} not finished on a worker",
                    node.0
                ));
            }
            alone(db, node).ok()
        }
    }
}

/// A body's row where held, never the root's own.
fn held<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    node: FunctionKey,
    root: FunctionKey,
) -> Option<Shared<Row>> {
    (node != root)
        .then(|| db.held::<Arity>(&node).ok().flatten())
        .flatten()
        .map(|row| (*row).clone())
}

/// A body's alone read; `Err` where asking it met a query cycle, which states nothing (D411) and
/// holds nothing.
fn alone<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    node: FunctionKey,
) -> Result<Arc<CalleeRead>, crate::query::db::Cycle> {
    if interface_only(db, node) {
        return Ok(Arc::clone(&db.get::<AloneInterface>(&node)?.0));
    }
    let read = db.get::<CalleeReads>(&node)?;
    Ok(Arc::clone(&read.0))
}

/// Whether only a body's interface was read, which is all an arity reads (OR21, D718).
fn interface_only<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    node: FunctionKey,
) -> bool {
    !db.holds::<CalleeReads>(&node) && db.holds::<AloneInterface>(&node)
}

/// The hand-on graph's edges: each walked body but itself whose statement `settle` reads
/// (`Column::reached`), in its entry's instruction set. O(calls x R + calls log calls).
fn callees<S: Source + Sync + 'static>(
    view: &View<'_, S>,
    node: FunctionKey,
    read: Option<Arc<CalleeRead>>,
) -> Vec<FunctionKey> {
    let Some(read) = read else {
        return Vec::new();
    };
    let Some(skeleton) = read.skeleton.as_ref() else {
        return Vec::new();
    };
    let reached = (skeleton.columns.iter()).filter(|column| column.reached(skeleton));
    let bodies = reached.filter_map(|column| match column.callee {
        Callee::Body(entry) if entry != node.0 => Some(entry),
        _ => None,
    });
    let bodies = bodies.collect::<std::collections::BTreeSet<_>>();
    (bodies.into_iter())
        .map(|entry| (entry, view.thumb_at(entry)))
        .collect()
}

/// Each member's callers within its component, by member index. O(E) over the members' rows.
fn callers(reached: &Reached<FunctionKey>, members: &[Node]) -> Vec<Vec<usize>> {
    let mut callers = vec![Vec::new(); members.len()];
    for (at, member) in members.iter().enumerate() {
        for callee in reached.successors().get(*member).iter() {
            if let Ok(to) = members.binary_search(callee) {
                callers[to].push(at);
            }
        }
    }
    callers
}

/// One component of the hand-on graph, every component it reaches solved.
struct Component<'c, 'v, S: Source + Sync + 'static> {
    view: &'c View<'v, S>,
    keys: &'c [FunctionKey],
    rows: &'c [Option<Shared<Row>>],
    members: &'c [Node],
    reads: &'c [Option<Arc<CalleeRead>>],
    callers: Vec<Vec<usize>>,
}

/// A member's row: its statement, or nothing (D411).
type Statement = Option<Arc<r2source::SourceFunctionInterface>>;

/// One member's iterate: what its skeleton settles to so far and its interface restated to that,
/// which every caller reads; `None` before its first evaluation (the lattice's bottom).
type Iterate = Option<(Settled, Statement)>;

/// A member's iterate at the fixpoint, with what A1 finds its settled arity leaves out.
type Solved = (Iterate, Option<Uncontained>);

impl<S: Source + Sync + 'static> Component<'_, '_, S> {
    /// The members' rows at their joint least fixpoint, each with what A1 finds its settled arity
    /// leaves out (`Members::solve`).
    fn solve(&self) -> Vec<(Statement, Option<Uncontained>)> {
        let stating = |caller: &AritySkeleton, entry| self.stating(caller, entry);
        let members = Members {
            reads: self.reads,
            callers: &self.callers,
            stating: &stating,
        };
        (members.solve().into_iter().enumerate())
            .map(|(at, (iterate, uncontained))| {
                (
                    row(self.reads[at].as_deref(), iterate.as_ref()),
                    uncontained,
                )
            })
            .collect()
    }

    /// Who states the body at `entry` to a caller whose slots `caller` lays out: a member, or any
    /// other body's row, `None` (D411) where it has none.
    fn stating(&self, caller: &AritySkeleton, entry: u64) -> Stating {
        let node = (entry, self.view.thumb_at(entry));
        let Ok(dense) = self.keys.binary_search(&node) else {
            return Stating::Row(None);
        };
        let dense = Node::from_index(dense);
        if let Ok(member) = self.members.binary_search(&dense) {
            return Stating::Member(member);
        }
        let row = self.rows[dense.index()].as_ref();
        let interface = row.and_then(|row| row.0.statement.as_ref());
        Stating::Row(interface.map(|interface| {
            CalleeArity::of(interface, caller.registers.len(), &|storage| {
                caller.slots_of(storage)
            })
        }))
    }
}

/// Who states a callee to a member's call: a member as its iterate does, or a solved row.
enum Stating {
    Member(usize),
    Row(Option<CalleeArity>),
}

/// One component's members as the fixpoint reads them: their alone reads, each one's callers by
/// index, and who states each callee.
struct Members<'m> {
    reads: &'m [Option<Arc<CalleeRead>>],
    callers: &'m [Vec<usize>],
    stating: &'m dyn Fn(&AritySkeleton, u64) -> Stating,
}

impl Members<'_> {
    /// Each member's iterate at the joint least fixpoint, with what A1 finds its settled arity
    /// leaves out where it has one and the witness runs, against that fixpoint (D730, D743).
    fn solve(&self) -> Vec<Solved> {
        let iterates = least_fixpoint(self.callers, &mut |at, iterates| {
            self.evaluate(at, iterates)
        });
        // Every check reads the whole fixpoint, so each runs before any iterate is moved out.
        let uncontained = (0..iterates.len())
            .map(|at| self.uncontained(at, &iterates))
            .collect::<Vec<_>>();
        iterates.into_iter().zip(uncontained).collect()
    }

    /// What A1 finds member `at`'s settled arity leaves out, its callees as `iterates` state them.
    fn uncontained(&self, at: usize, iterates: &[Iterate]) -> Option<Uncontained> {
        let skeleton = (self.reads[at].as_ref()).and_then(|read| read.skeleton.as_ref())?;
        let (settled, _) = iterates[at].as_ref()?;
        let statement_of = |entry| self.statement_of(skeleton, entry, iterates);
        r2ssa::arity::uncontained(skeleton, settled, &statement_of)
    }

    /// `settle` over member `at`'s skeleton against its callees as `statement_of` states them, with
    /// its interface restated to that, once. `None` where the member states no skeleton.
    fn evaluate(&self, at: usize, iterates: &[Iterate]) -> Iterate {
        let read = self.reads[at].as_ref()?;
        let skeleton = read.skeleton.as_ref()?;
        let statement_of = |entry| self.statement_of(skeleton, entry, iterates);
        let settled = r2ssa::arity::settle(skeleton, &statement_of);
        let restated = restate(read, &settled);
        Some((settled, restated))
    }

    /// What the body at `entry` states to a caller whose slots `caller` lays out: a member as
    /// `iterates` state it, every other body as its row does.
    fn statement_of(
        &self,
        caller: &AritySkeleton,
        entry: u64,
        iterates: &[Iterate],
    ) -> Option<CalleeArity> {
        match (self.stating)(caller, entry) {
            Stating::Member(at) => {
                member_statement(self.reads[at].as_deref(), caller, iterates[at].as_ref())
            }
            Stating::Row(statement) => statement,
        }
    }
}

/// Counts A1's check on the body at `node` and names what its settled arity leaves out (D730):
/// the body's entry and that, where A1 fails; a declaration or no read has nothing to check.
fn contained<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    node: FunctionKey,
    uncontained: Option<Uncontained>,
) -> Option<(u64, Uncontained)> {
    // A build without the witness computes no check, so it counts and traces none (D743).
    if !r2ssa::arity::WITNESS {
        return None;
    }
    let Some(uncontained) = uncontained else {
        db.note_arity_unchecked();
        r2il::refusal_evidence!(
            "arity-containment",
            "{:#x}: unchecked, no recovered skeleton",
            node.0
        );
        return None;
    };
    db.note_arity_contained(uncontained.is_empty(), uncontained.is_vacuous());
    let (witnessed, may_read, slots) = uncontained.witnessed;
    r2il::refusal_evidence!(
        "arity-containment",
        "{:#x}: {witnessed} witnessed, {may_read} may be read of {slots}: checked",
        node.0
    );
    if uncontained.is_empty() {
        return None;
    }
    r2il::refusal_evidence!(
        "arity-containment",
        "{:#x}: read raw, not in may-read: slots {:?}, handed on {:?}, argument-area slots {:?}",
        node.0,
        uncontained.registers,
        uncontained.handed,
        uncontained.area
    );
    Some((node.0, uncontained))
}

/// `read`'s interface restated to what its skeleton settles to; `None` where it has no interface
/// or skeleton, or cannot be restated (D411).
fn restate(read: &CalleeRead, settled: &Settled) -> Statement {
    let statement = SettledStatement::of(read.skeleton.as_ref()?, settled)?;
    r2ssa::arity::restated(read.interface.as_ref()?, &statement).map(Arc::new)
}

/// What a member read alone as `read` states to `caller`: the bottom, then its `iterate`'s
/// restated interface; a declaration as stated; else nothing (D411).
fn member_statement(
    read: Option<&CalleeRead>,
    caller: &AritySkeleton,
    iterate: Option<&(Settled, Statement)>,
) -> Option<CalleeArity> {
    let slots = caller.registers.len();
    let interface = read?.interface.as_ref()?;
    let placed = |storage| caller.slots_of(storage);
    if read?.skeleton.is_none() {
        return Some(CalleeArity::of(interface, slots, &placed));
    }
    let Some((_, restated)) = iterate else {
        return Some(CalleeArity::nothing(slots));
    };
    Some(CalleeArity::of(restated.as_ref()?, slots, &placed))
}

/// A member's row: its alone interface restated to its settled arity (`iterate`'s), a declaration
/// as stated; else nothing (D411), never the alone arity unsettled.
fn row(read: Option<&CalleeRead>, iterate: Option<&(Settled, Statement)>) -> Statement {
    let interface = read?.interface.as_ref()?;
    let Some(skeleton) = read?.skeleton.as_ref() else {
        return Some(Arc::new(interface.clone()));
    };
    let restated = iterate?.1.clone();
    if restated.is_none() {
        r2il::refusal_evidence!(
            "arity",
            "{:#x}: the interface cannot be restated to its settled arity, so it states nothing",
            skeleton.entry
        );
    }
    restated
}

/// A component's joint least fixpoint by worklist, a caller rerun when what it reads of a member
/// rises: each slot's `c` facts rise at most twice, A ≤ HOLE_BUDGET: `O(k + c·(R + A)·E)` (D694).
fn least_fixpoint(
    callers: &[Vec<usize>],
    evaluate: &mut dyn FnMut(usize, &[Iterate]) -> Iterate,
) -> Vec<Iterate> {
    let mut iterates: Vec<Iterate> = vec![None; callers.len()];
    let mut pending = (0..callers.len()).collect::<std::collections::BTreeSet<_>>();
    while let Some(at) = pending.pop_first() {
        let Some(settled) = evaluate(at, &iterates) else {
            continue;
        };
        let moved = iterates[at]
            .as_ref()
            .is_none_or(|was| rises(&was.1, &settled.1));
        iterates[at] = Some(settled);
        if moved {
            pending.extend(callers[at].iter().copied());
        }
    }
    iterates
}

/// Whether what a caller reads of an iterate's restated interface moved (`CalleeArity::reads_apart`);
/// a caller reads nothing else of it, so a rerun would repeat.
fn rises(was: &Statement, now: &Statement) -> bool {
    match (was, now) {
        (Some(was), Some(now)) => CalleeArity::reads_apart(was, now),
        (was, now) => was.is_some() != now.is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2source::convention::SlotClass;
    use r2source::{SourceFloorCause, SourceUnprovenCall};
    use r2ssa::arity::{Callee, Column};
    use r2ssa::body_boundary::{Section, SlotId, SlotUse};
    use r2ssa::dense::IdSet;

    const A: u64 = 0x1000;
    const B: u64 = 0x2000;

    fn register(offset: u64) -> r2ssa::CanonicalStorageId {
        r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        }
    }

    /// `rdi`, `rsi` and `rdx`.
    const SLOTS: [u64; 3] = [0x38, 0x30, 0x10];

    fn set(slots: &[usize]) -> IdSet<SlotId> {
        let mut set = IdSet::new(3);
        for at in slots {
            set.insert(SlotId::from_index(*at));
        }
        set
    }

    /// One integer section of three slots, `uses` the body's own, and a call to `callee` at which
    /// the slots `untouched` arrive as the body entered with them.
    fn body(entry: u64, uses: [SlotUse; 3], callee: u64, untouched: &[usize]) -> AritySkeleton {
        AritySkeleton {
            entry,
            sections: Box::new([(Section::Integer, 0..3)]),
            uses: Box::new(uses),
            widths: Box::new([8, 8, 8]),
            registers: SLOTS
                .map(|offset| (SlotClass::Integer, register(offset)))
                .into(),
            aliases: Box::default(),
            observed: Box::new([None; 3]),
            kept: IdSet::new(3),
            opaque: IdSet::new(3),
            raw: Some(IdSet::new(3)),
            columns: Box::new([Column {
                call: r2ssa::CallSiteId(0),
                callee: Callee::Body(callee),
                tail: false,
                may: set(untouched),
                found: set(&[0, 1, 2]),
                written: IdSet::new(3),
                feeds: (0..3)
                    .map(|at| set(&[at][..usize::from(untouched.contains(&at))]))
                    .collect(),
                loaded: IdSet::new(3),
                stack: Box::default(),
                formats: Box::default(),
                constants: Box::default(),
                vectors: None,
                handed: Some(Box::default()),
            }]),
            save_area: None,
            pins: Box::default(),
            by_type: false,
            area: None,
        }
    }

    /// An interface of no parameter, the alone statement the members restate.
    fn alone() -> r2source::SourceFunctionInterface {
        r2source::SourceFunctionInterface::new(
            b"alone".to_vec(),
            r2source::ConventionId::SysVAmd64,
            Vec::<r2source::SourceAbiParameterSpec>::new(),
            r2source::SourceFunctionReturn::Void,
            Vec::<r2source::SourceStackSlotSpec>::new(),
        )
        .expect("an interface")
    }

    fn read() -> SlotUse {
        SlotUse::Read {
            bytes: r2ssa::site_boundary::ByteMask(0xff),
        }
    }

    /// The alone reads of `members`, each its skeleton under the interface `alone` restates.
    fn reads_of(members: &[AritySkeleton]) -> Vec<Option<Arc<CalleeRead>>> {
        (members.iter())
            .map(|skeleton| Some(Arc::new(alone_read(Some(skeleton.clone())))))
            .collect()
    }

    /// Each member's callers among `members` by index.
    fn callers_of(members: &[AritySkeleton]) -> Vec<Vec<usize>> {
        (0..members.len())
            .map(|at| {
                let calls = |caller: &AritySkeleton| {
                    (caller.columns.iter()).any(|c| c.callee == Callee::Body(members[at].entry))
                };
                (0..members.len()).filter(|c| calls(&members[*c])).collect()
            })
            .collect()
    }

    /// The member of `members` whose entry is `entry`; a call to any other states nothing.
    fn by_entry(members: &[AritySkeleton], entry: u64) -> Stating {
        (members.iter().position(|m| m.entry == entry)).map_or(Stating::Row(None), Stating::Member)
    }

    /// The component of `members` solved as the engine solves one.
    fn solved(members: &[AritySkeleton]) -> Vec<Solved> {
        let (reads, callers) = (reads_of(members), callers_of(members));
        let stating = |_: &AritySkeleton, entry| by_entry(members, entry);
        let members = Members {
            reads: &reads,
            callers: &callers,
            stating: &stating,
        };
        members.solve()
    }

    /// The settled arities at the fixpoint of `members` alone (`solved`).
    fn iterates(members: &[AritySkeleton]) -> Vec<Option<Settled>> {
        solved(members)
            .into_iter()
            .map(|(iterate, _)| iterate.map(|(settled, _)| settled))
            .collect()
    }

    #[test]
    fn a_cycles_members_rise_together_to_their_least_fixpoint() {
        // `a` hands `b` its unwritten `rsi`; `b` reads `esi` and calls `a` with `rdi` alone: `a`
        // rises to two only once `b` states its second slot read, and both are exact.
        let a = body(A, [read(), SlotUse::Unread, SlotUse::Unread], B, &[1]);
        let b = body(B, [read(), read(), SlotUse::Unread], A, &[]);
        let solved = iterates(&[a, b]);
        let counts = solved.iter().map(|s| s.as_ref().map(|s| s.counts[0]));
        assert_eq!(counts.collect::<Vec<_>>(), [Some(2), Some(2)]);
        assert!(
            solved
                .iter()
                .all(|s| s.as_ref().is_some_and(|s| s.floor.is_none()))
        );
    }

    #[test]
    fn a_rise_reaches_every_member_that_reads_it_however_late() {
        // `a` hands `rsi` and `rdx` on to `b`, `b` to `c`, which reads all three and calls `a`: `b`
        // rises once `c` is read, after `a` was evaluated twice, so each rise queues its callers.
        const C: u64 = 0x3000;
        let a = body(A, [read(), SlotUse::Unread, SlotUse::Unread], B, &[1, 2]);
        let b = body(B, [read(), SlotUse::Unread, SlotUse::Unread], C, &[1, 2]);
        let c = body(C, [read(), read(), read()], A, &[]);
        let solved = iterates(&[a, b, c]);
        let counts = solved.iter().map(|s| s.as_ref().map(|s| s.counts[0]));
        assert_eq!(counts.collect::<Vec<_>>(), [Some(3), Some(3), Some(3)]);
    }

    #[test]
    fn a_slot_a_member_may_read_floors_each_member_handing_it_through_the_cycle() {
        // `b` hands an indirect call the `rsi` it never wrote, and `a` hands `b` its own: each may
        // read `rsi` and neither is exact. With `rsi` written before the indirect call, both are.
        let a = body(A, [read(), SlotUse::Unread, SlotUse::Unread], B, &[1]);
        let mut b = body(B, [read(), SlotUse::Unread, SlotUse::Unread], A, &[]);
        let mut indirect = b.columns[0].clone();
        indirect.callee = Callee::Fixed(SourceUnprovenCall::Indirect);
        indirect.may = set(&[1]);
        b.columns = Box::new([b.columns[0].clone(), indirect]);
        let causes = |settled: &Settled| {
            (settled.floor.iter())
                .flat_map(|floor| floor.causes().to_vec())
                .collect::<Vec<_>>()
        };
        let both = iterates(&[a.clone(), b.clone()]);
        let [Some(sa), Some(sb)] = &both[..] else {
            panic!("both settle: {both:?}");
        };
        let handed = |call| vec![SourceFloorCause::HandedOn(call)];
        assert_eq!(causes(sa), handed(SourceUnprovenCall::Floor(B)));
        assert_eq!(causes(sb), handed(SourceUnprovenCall::Indirect));
        assert!(sa.may_read.contains(SlotId(1)) && sb.may_read.contains(SlotId(1)));
        b.columns[1].may = IdSet::new(3);
        let solved = iterates(&[a, b]);
        assert!(
            solved
                .iter()
                .all(|s| s.as_ref().is_some_and(|s| s.floor.is_none()))
        );
    }

    #[test]
    fn a1_checks_every_member_against_the_fixpoint_never_the_bottom() {
        // `b`, solved after `a`, hands `a` its untouched `rsi`, which `a` reads: A1 witnesses it.
        let a = body(A, [read(), read(), SlotUse::Unread], B, &[]);
        let b = body(B, [read(), SlotUse::Unread, SlotUse::Unread], A, &[1]);
        let both = solved(&[a.clone(), b]);
        let checked = (both.iter()).map(|(_, uncontained)| uncontained.clone().expect("checked"));
        let witnessed = checked.map(|checked| (checked.is_empty(), checked.witnessed.0));
        assert_eq!(witnessed.collect::<Vec<_>>(), [(true, 0), (true, 1)]);
        // Where `settle` misses that hand-on and the witness sees it, A1 names the call.
        let mut b = body(B, [read(), SlotUse::Unread, SlotUse::Unread], A, &[]);
        let handed = r2ssa::arity::HandedEntry {
            slot: 1,
            entries: set(&[1]),
        };
        b.columns[0].handed = Some(Box::new([handed]));
        let both = solved(&[a, b]);
        let uncontained = both[1].1.as_ref().expect("checked");
        assert_eq!(uncontained.handed, [(r2ssa::CallSiteId(0), vec![1])]);
    }

    #[test]
    fn a_member_with_no_skeleton_states_nothing_and_its_caller_keeps_its_floor() {
        // Missing, refused or stopped, a skeleton is the top (D411): its call may read any slot.
        let a = body(A, [read(), SlotUse::Unread, SlotUse::Unread], B, &[1]);
        let reads = [Some(Arc::new(alone_read(Some(a)))), None];
        let stating = |_: &AritySkeleton, entry| Stating::Member(usize::from(entry == B));
        let members = Members {
            reads: &reads,
            callers: &[vec![], vec![0]],
            stating: &stating,
        };
        let iterates = members.solve();
        let (a, _) = iterates[0].0.as_ref().expect("a settles");
        let unstated = SourceFloorCause::HandedOn(SourceUnprovenCall::Unstated(B));
        let causes = (a.floor.iter()).flat_map(|floor| floor.causes().to_vec());
        assert_eq!(causes.collect::<Vec<_>>(), [unstated]);
        assert!(iterates[1].0.is_none());
    }

    fn alone_read(skeleton: Option<AritySkeleton>) -> CalleeRead {
        CalleeRead {
            interface: Some(alone()),
            facts: Err(crate::native::Unreadable::NotWalked),
            premises: r2source::Premises::new(),
            mapping: r2source::Premises::new(),
            skeleton: skeleton.map(Arc::new),
        }
    }

    #[test]
    fn a_row_states_a_declaration_as_stated_and_nothing_it_cannot_restate() {
        let caller = body(A, [read(), SlotUse::Unread, SlotUse::Unread], B, &[1]);
        // A declaration (no recovery ran): its interface is the statement, exact of nothing here.
        let declared = alone_read(None);
        let stated = member_statement(Some(&declared), &caller, None).expect("declared");
        assert!(stated.exact && stated.reads.is_empty());
        assert!(row(Some(&declared), None).is_some());
        // No interface is the top for callers and rows alike.
        let unread = CalleeRead {
            interface: None,
            ..alone_read(None)
        };
        assert!(member_statement(Some(&unread), &caller, None).is_none());
        assert!(row(Some(&unread), None).is_none());
        // A settled arity the interface cannot be restated to states nothing, never the alone
        // arity: here a skeleton that places no register.
        let mut unplaced = body(B, [read(), SlotUse::Unread, SlotUse::Unread], A, &[]);
        unplaced.registers = Box::default();
        let settled = r2ssa::arity::settle(&unplaced, &|_| None);
        let unrestated = alone_read(Some(unplaced));
        let iterate = (settled.clone(), restate(&unrestated, &settled));
        assert!(row(Some(&unrestated), Some(&iterate)).is_none());
        // Restated where it can be: the settled count, one register parameter.
        let placed = body(B, [read(), SlotUse::Unread, SlotUse::Unread], A, &[]);
        let settled = r2ssa::arity::settle(&placed, &|_| Some(CalleeArity::nothing(3)));
        let read = alone_read(Some(placed));
        let iterate = (settled.clone(), restate(&read, &settled));
        let row = row(Some(&read), Some(&iterate)).expect("restated");
        assert_eq!(row.parameters().len(), 1);
    }

    /// A settled arity its interface cannot be restated to states nothing to every caller: one in
    /// its component reads the iterate, one outside reads the row, and both see nothing (D411).
    #[test]
    fn an_unrestated_member_states_nothing_inside_or_outside_its_component() {
        let slot = |id: u32| r2source::SourceSlot {
            id,
            class: SlotClass::Integer,
            basis: r2source::Basis::Decoded,
        };
        let parameters = (0..2).map(|at: u32| {
            r2source::SourceAbiParameterSpec::new(at, register(SLOTS[at as usize]), slot(at))
        });
        // A tail counted by `rsi`, which the settled arity (`rdi` alone) drops: no restatement.
        let counted = r2source::SourceFunctionInterface::new(
            b"counted".to_vec(),
            r2source::ConventionId::SysVAmd64,
            parameters.collect::<Vec<_>>(),
            r2source::SourceFunctionReturn::Void,
            Vec::<r2source::SourceStackSlotSpec>::new(),
        )
        .expect("an interface")
        .with_variadic_tail()
        .with_tail_count(r2source::SourceTailCount::trips(1, 8, false))
        .expect("a count parameter");
        let member = body(B, [read(), SlotUse::Unread, SlotUse::Unread], A, &[]);
        let caller = body(A, [read(), SlotUse::Unread, SlotUse::Unread], B, &[1]);
        let counted = CalleeRead {
            interface: Some(counted),
            ..alone_read(Some(member.clone()))
        };
        let settled = r2ssa::arity::settle(&member, &|_| Some(CalleeArity::nothing(3)));
        assert_eq!(settled.counts[0], 1, "rdi alone");
        let iterate = (settled.clone(), restate(&counted, &settled));
        assert!(member_statement(Some(&counted), &caller, Some(&iterate)).is_none());
        assert!(row(Some(&counted), Some(&iterate)).is_none());
    }

    #[test]
    fn an_iterate_rises_on_each_fact_a_caller_reads_and_on_no_other() {
        let skeleton = body(A, [read(), SlotUse::Unread, SlotUse::Unread], B, &[1]);
        let was = r2ssa::arity::settle(&skeleton, &|_| Some(CalleeArity::nothing(3)));
        assert_eq!(was.counts[0], 1, "one parameter, slot 0");
        let alone = alone_read(Some(skeleton));
        let stated = |settled: &Settled| restate(&alone, settled);
        assert!(!rises(&stated(&was), &stated(&was)));
        fn floor(cause: SourceFloorCause) -> Option<r2source::SourceArityFloor> {
            r2source::SourceArityFloor::of([cause])
        }
        type Raise = fn(&mut Settled);
        let cases: [(&str, Raise, bool); 6] = [
            ("count", |s| s.counts[0] += 1, true),
            ("a parameter's basis", |s| s.uses[0] = SlotUse::Unread, true),
            // A pin alone: no count or basis moves, the floor lists nothing past.
            (
                "pin",
                |s| s.floor = floor(SourceFloorCause::UnresolvedTransfer),
                true,
            ),
            // `CalleeArity::of` reads none of these: a caller's rerun would repeat itself.
            ("may-read", |s| _ = s.may_read.insert(SlotId(2)), false),
            ("an unread slot's basis", |s| s.uses[1] = read(), false),
            (
                "a cause's name",
                |s| s.floor = floor(SourceFloorCause::SupervisorEntry),
                false,
            ),
        ];
        for (fact, raise, moves) in cases {
            let mut base = was.clone();
            let renamed = fact == "a cause's name";
            base.floor = (floor(SourceFloorCause::UnresolvedTransfer)).filter(|_| renamed);
            let mut now = base.clone();
            raise(&mut now);
            assert_eq!(rises(&stated(&base), &stated(&now)), moves, "{fact}");
        }
    }

    /// What one slot holds at a call, as the oracle reads it.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Held {
        /// The entry value, untouched; `found` where recovery also finds it there.
        Entry {
            found: bool,
        },
        /// A value the body wrote carrying entry slot `j`, moved past merges (`kept`).
        Carried(usize),
        /// A value the body wrote carrying entry slot `j`, found only where it is (`mov rcx, rsi`).
        Moved(usize),
        Const,
        /// A value read back from memory: any opaque slot's entry value.
        Loaded,
        /// A value the body wrote that no found set sees (a merge of written values).
        Hidden,
    }

    /// What a call's first argument-area slot holds, as the oracle reads it.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Stored {
        Nothing,
        /// Entry slot `j`'s value, kept nowhere else (armeb `0x11094`'s `str r2, [sp, 4]`).
        Entry(usize),
        /// A value read back from memory: any opaque slot's entry value.
        Loaded,
    }

    /// xorshift64: a fixed stream, so the oracle's cases are the same every run.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    const ENTRIES: [u64; 3] = [A, B, 0x3000];

    /// One member: its own reads, the slots it writes to memory, and each call (a member's index, or
    /// `None` for an indirect one) with what each slot holds there.
    #[derive(Clone, Debug)]
    struct Model {
        own: u8,
        opaque: u8,
        calls: Vec<(Option<usize>, [Held; 3], Stored)>,
    }

    fn bits(set: &IdSet<SlotId>) -> u8 {
        set.iter().fold(0, |bits, slot| bits | 1 << slot.index())
    }

    fn skeleton_of(at: usize, model: &Model) -> AritySkeleton {
        let mut skeleton = body(ENTRIES[at], [const { SlotUse::Unread }; 3], A, &[]);
        let mut kept = IdSet::new(3);
        for slot in 0..3 {
            if model.own >> slot & 1 == 1 {
                skeleton.uses[slot] = read();
            }
            if (model.own | model.opaque) >> slot & 1 == 1 {
                kept.insert(SlotId::from_index(slot));
            }
            if model.opaque >> slot & 1 == 1 {
                skeleton.opaque.insert(SlotId::from_index(slot));
            }
        }
        let template = skeleton.columns[0].clone();
        let calls = model.calls.iter().enumerate();
        let columns = calls.map(|(n, (callee, held, stored))| {
            let mut column = Column {
                call: r2ssa::CallSiteId(u32::try_from(n).expect("few calls")),
                callee: callee.map_or(Callee::Fixed(SourceUnprovenCall::Indirect), |c| {
                    Callee::Body(ENTRIES[c])
                }),
                may: IdSet::new(3),
                found: IdSet::new(3),
                feeds: (0..3).map(|_| IdSet::new(3)).collect(),
                ..template.clone()
            };
            hold_slots(&mut column, &mut kept, held);
            store_slot(&mut column, *stored);
            column
        });
        skeleton.columns = columns.collect();
        skeleton.kept = kept;
        skeleton
    }

    /// `column` as the call finds what each slot holds (`held`), `kept` holding each carried slot.
    fn hold_slots(column: &mut Column, kept: &mut IdSet<SlotId>, held: &[Held; 3]) {
        for (slot, held) in held.iter().enumerate() {
            let id = SlotId::from_index(slot);
            match *held {
                Held::Entry { found: true } => {
                    column.may.insert(id);
                    column.found.insert(id);
                    column.feeds[slot].insert(id);
                }
                Held::Entry { found: false } => _ = column.may.insert(id),
                Held::Carried(j) | Held::Moved(j) => {
                    column.found.insert(id);
                    column.written.insert(id);
                    column.feeds[slot].insert(SlotId::from_index(j));
                    if matches!(held, Held::Carried(_)) {
                        kept.insert(SlotId::from_index(j));
                    }
                }
                Held::Const => {
                    column.found.insert(id);
                    column.written.insert(id);
                }
                Held::Loaded => {
                    column.found.insert(id);
                    column.written.insert(id);
                    column.loaded.insert(id);
                }
                Held::Hidden => _ = column.written.insert(id),
            }
        }
    }

    /// `column` as the call finds its first argument-area slot (`stored`), stored at offset 0.
    fn store_slot(column: &mut Column, stored: Stored) {
        let fed = match stored {
            Stored::Nothing => return,
            Stored::Entry(j) => set(&[j]),
            Stored::Loaded => IdSet::new(3),
        };
        column.stack = Box::new([r2ssa::arity::StackHome {
            offset: 0,
            widths: Box::new([8]),
            feeds: fed,
            loaded: stored == Stored::Loaded,
        }]);
    }

    /// The entry slots each member truly may read: its own, and each slot whose value sits where a
    /// callee may read it, to the least fixpoint.
    fn truth(models: &[Model]) -> Vec<u8> {
        let mut may = vec![0u8; models.len()];
        loop {
            let mut changed = false;
            for (at, model) in models.iter().enumerate() {
                let reads = may[at] | model.own | handed_reads(model, &may);
                changed |= reads != may[at];
                may[at] = reads;
            }
            if !changed {
                return may;
            }
        }
    }

    /// The entry slots `model` hands a callee in a slot it may read, as far as `may` states.
    fn handed_reads(model: &Model, may: &[u8]) -> u8 {
        let mut reads = 0;
        for (callee, held, stored) in &model.calls {
            // Only an indirect callee reads the argument area: no member reads one.
            reads |= match (callee, *stored) {
                (None, Stored::Entry(j)) => 1 << j,
                (None, Stored::Loaded) => model.opaque,
                _ => 0,
            };
            let callee_may = callee.map_or(0b111, |c| may[c]);
            let read = (held.iter().enumerate()).filter(|(slot, _)| callee_may >> slot & 1 == 1);
            for (slot, held) in read {
                reads |= match *held {
                    Held::Entry { .. } => 1 << slot,
                    Held::Carried(j) | Held::Moved(j) => 1 << j,
                    Held::Loaded => model.opaque,
                    Held::Const | Held::Hidden => 0,
                };
            }
        }
        reads
    }

    /// The fixpoint with `next` choosing the pending member evaluated next, each evaluated as
    /// `Members` evaluates it.
    fn solve_with(
        members: &[AritySkeleton],
        next: &mut dyn FnMut(&std::collections::BTreeSet<usize>) -> usize,
    ) -> Vec<Iterate> {
        let (reads, callers) = (reads_of(members), callers_of(members));
        let stating = |_: &AritySkeleton, entry| by_entry(members, entry);
        let component = Members {
            reads: &reads,
            callers: &callers,
            stating: &stating,
        };
        let mut iterates: Vec<Iterate> = vec![None; members.len()];
        let mut pending = (0..members.len()).collect::<std::collections::BTreeSet<_>>();
        while !pending.is_empty() {
            let at = next(&pending);
            pending.remove(&at);
            let settled = component
                .evaluate(at, &iterates)
                .expect("every member has a skeleton");
            let moved = iterates[at]
                .as_ref()
                .is_none_or(|was| rises(&was.1, &settled.1));
            iterates[at] = Some(settled);
            if moved {
                pending.extend(callers[at].iter().copied());
            }
        }
        iterates
    }

    type Summary = (Vec<usize>, u8, bool, Option<Vec<r2ssa::CanonicalStorageId>>);

    fn summary(iterate: &Iterate) -> Summary {
        let (settled, _) = iterate.as_ref().expect("settled");
        let floor = settled.floor.as_ref();
        (
            settled.counts.to_vec(),
            bits(&settled.may_read),
            floor.is_some_and(r2source::SourceArityFloor::reads_past),
            floor.and_then(|floor| floor.past().map(<[_]>::to_vec)),
        )
    }

    #[test]
    fn a_composed_may_read_set_is_sound_and_the_fixpoint_is_the_same_in_any_order() {
        // Random cyclic systems of up to three members (self calls, indirect calls, carried, loaded
        // and hidden values) against the true may-read fixpoint; first, last and random order agree.
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut bad = Vec::new();
        for _ in 0..20_000 {
            let k = 1 + usize::try_from(rng.below(3)).expect("small");
            let models = (0..k)
                .map(|_| random_model(&mut rng, k))
                .collect::<Vec<_>>();
            let members = (0..k)
                .map(|at| skeleton_of(at, &models[at]))
                .collect::<Vec<_>>();
            let want = truth(&models);
            // The engine's own solve, then two other orders of the same system.
            let first = solved(&members);
            let last = solve_with(&members, &mut |p| *p.last().expect("pending"));
            let mut order = Rng(rng.below(u64::MAX) | 1);
            let random = solve_with(&members, &mut |p| {
                let at = usize::try_from(order.below(p.len() as u64)).expect("small");
                *p.iter().nth(at).expect("pending")
            });
            for (at, want) in want.iter().copied().enumerate() {
                let orders = (&first[..], &last[..], &random[..]);
                let problems = member_problems(&members, at, want, orders);
                let room = 8usize.saturating_sub(bad.len());
                let found = problems.into_iter().take(room);
                bad.extend(found.map(|what| format!("{what}: member {at} of {models:?}")));
            }
        }
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }

    /// A member of a `k`-member system drawn from `rng`: one or two calls (a member, or past
    /// them an indirect one) with what each slot holds there, its own reads and the slot it stores.
    fn random_model(rng: &mut Rng, k: usize) -> Model {
        let mut calls = Vec::new();
        for _ in 0..1 + rng.below(2) {
            let callee = usize::try_from(rng.below(k as u64 + 1)).expect("small");
            let held = std::array::from_fn(|_| match rng.below(11) {
                0 => Held::Entry { found: false },
                1 => Held::Entry { found: true },
                n @ 2..=4 => Held::Carried(usize::try_from(n - 2).expect("small")),
                5 => Held::Const,
                6 => Held::Loaded,
                n @ 7..=9 => Held::Moved(usize::try_from(n - 7).expect("small")),
                _ => Held::Hidden,
            });
            let stored = match rng.below(6) {
                n @ 0..=2 => Stored::Entry(usize::try_from(n).expect("small")),
                3 => Stored::Loaded,
                _ => Stored::Nothing,
            };
            calls.push(((callee < k).then_some(callee), held, stored));
        }
        let own = u8::try_from(rng.below(8) & rng.below(8)).expect("three bits");
        let opaque = match rng.below(3) {
            0 => 1 << rng.below(3),
            _ => 0,
        };
        Model { own, opaque, calls }
    }

    /// Each way member `at`'s row in the `first` order's fixpoint fails: A1, soundness against
    /// `want` (what it truly may read), and agreement with the `last` and `random` orders.
    fn member_problems(
        members: &[AritySkeleton],
        at: usize,
        want: u8,
        (first, last, random): (&[Solved], &[Iterate], &[Iterate]),
    ) -> Vec<&'static str> {
        let (iterate, uncontained) = &first[at];
        let (counts, may, reads_past, _) = summary(iterate);
        let below = u8::try_from((1u16 << counts[0]) - 1).expect("three bits");
        let read = alone_read(Some(members[at].clone()));
        let seen = member_statement(Some(&read), &members[at], iterate.as_ref())
            .and_then(|stated| stated.may_read)
            .map_or(0b111, |may| bits(&may));
        // A1's check, the dual of `settle`'s reach, holds wherever the fixpoint is sound.
        let uncontained = uncontained.as_ref().expect("the members hold A1's witness");
        let problems = [
            (!uncontained.is_empty(), "A1's check fails on the fixpoint"),
            (want & !may != 0, "may_read misses a slot truly read"),
            (
                !reads_past && want & !below != 0,
                "exact, yet may read past",
            ),
            (
                want & !seen != 0,
                "what callers see misses a slot truly read",
            ),
            (summary(iterate) != summary(&last[at]), "last order differs"),
            (
                summary(iterate) != summary(&random[at]),
                "random order differs",
            ),
        ];
        (problems.into_iter())
            .filter_map(|(failed, what)| failed.then_some(what))
            .collect()
    }
}
