//! Each body's arity: `settle` over its alone skeleton at its callees' rows, read only as far as
//! brackets at `nothing` and `top` disagree (doc/adr-cold-closure.md, D694, "D794 as built").

use std::any::TypeId;
use std::rc::Rc;
use std::sync::Arc;

use r2ssa::arity::{AritySkeleton, Callee, CalleeArity, Settled, SettledStatement, Uncontained};
#[cfg(any(test, feature = "oracles"))]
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

    /// The root's row by brackets over the hand-on graph read only as far as they disagree, each
    /// exact row deposited unless a read met a cycle; under the oracles checked whole (D794).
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
        let brackets = Brackets::solve(db, &view, root);
        db.note_condensed(brackets.visits());
        let mut exact = brackets.rows();
        #[cfg(any(test, feature = "oracles"))]
        agree(db, &view, root, &exact);
        let own = take(&mut exact, root);
        if !own.0.transient {
            db.deposit::<Self>(exact);
        }
        own
    }

    fn hold(value: &Shared<Row>) -> Hold {
        match value.0.transient {
            true => Hold::Transient,
            false => Hold::Held,
        }
    }
}

/// The root's row, taken from `rows`.
fn take(rows: &mut Vec<(FunctionKey, Shared<Row>)>, root: FunctionKey) -> Shared<Row> {
    let at = (rows.iter().position(|(key, _)| *key == root)).expect("the root's row is exact");
    rows.remove(at).1
}

/// The oracle (D794): the whole closure below `root`, held rows its leaves, each component solved
/// callee first; every solved row by key, A1 checked on each the brackets' `witnessed` lacks.
#[cfg(any(test, feature = "oracles"))]
fn whole<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    view: &View<'_, S>,
    root: FunctionKey,
    witnessed: &[(FunctionKey, Shared<Row>)],
) -> Vec<(FunctionKey, Shared<Row>)> {
    prepare_alone(db, view, vec![root], root, true);
    let alone = |node: FunctionKey| alone(db, node).ok();
    let edges = |node: FunctionKey| match held(db, node, root) {
        Some(_) => Vec::new(),
        None => callees(view, node, alone(node)),
    };
    let reached = Reached::from(root, edges);
    let condensation = reached.condensation();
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
            view,
            keys: &keys,
            rows: &rows,
            members,
            reads: &reads,
            callers: callers(&reached, members),
        };
        for (member, (statement, uncontained)) in members.iter().zip(component.solve()) {
            let key = keys[member.index()];
            if witnessed
                .binary_search_by_key(&key, |(key, _)| *key)
                .is_err()
            {
                broken.extend(contained(db, key, uncontained));
            }
            let row = Shared(Arc::new(Row {
                statement,
                transient: false,
            }));
            rows[member.index()] = Some(row.clone());
            solved.push((key, row));
        }
    }
    // Every row is counted before a broken one fails a debug build.
    debug_assert!(broken.is_empty(), "A1 fails: {broken:x?}");
    solved.sort_by_key(|(key, _)| *key);
    solved
}

/// Under the oracles, the brackets' `exact` rows against the whole closure's: each one equal, the
/// root's among them, unless a cycled read leaves either transient (D794).
#[cfg(any(test, feature = "oracles"))]
#[cfg_attr(test, mutants::skip)] // An oracle: no engine whose brackets are right tells it from none.
fn agree<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    view: &View<'_, S>,
    root: FunctionKey,
    exact: &[(FunctionKey, Shared<Row>)],
) {
    let whole = whole(db, view, root, exact);
    for (key, row) in exact {
        let at = whole.binary_search_by_key(key, |(key, _)| *key);
        let held = at.map(|at| &whole[at].1);
        let alike = held.is_ok_and(|held| held.0.statement == row.0.statement);
        assert!(
            alike || row.0.transient,
            "brackets moved arity {:#x} under {:#x}",
            key.0,
            root.0
        );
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

/// The alone reads of `from`, and where `descend` the hand-on closure below them, on the pool before
/// they are asked, each what `CalleeReads` computes; `O(V + E)`, at most W walks live (D695).
fn prepare_alone<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    view: &View<'_, S>,
    from: Vec<FunctionKey>,
    root: FunctionKey,
    descend: bool,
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
                from,
                &results,
                |place, &node| gather(db, &waiting, place, (node, root)),
                |task| Prepared::Alone(Box::new(super::analysis::run_alone(&tables, apart, *task))),
                |&node, prepared| match finish(db, view, &waiting, (node, prepared)) {
                    next if descend => next,
                    _ => Vec::new(),
                },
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

#[cfg(any(test, feature = "oracles"))]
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

#[cfg(any(test, feature = "oracles"))]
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

#[cfg(any(test, feature = "oracles"))]
/// A member's iterate at the fixpoint, with what A1 finds its settled arity leaves out.
type Solved = (Iterate, Option<Uncontained>);

#[cfg(any(test, feature = "oracles"))]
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

#[cfg(any(test, feature = "oracles"))]
/// Who states a callee to a member's call: a member as its iterate does, or a solved row.
enum Stating {
    Member(usize),
    Row(Option<CalleeArity>),
}

#[cfg(any(test, feature = "oracles"))]
/// One component's members as the fixpoint reads them: their alone reads, each one's callers by
/// index, and who states each callee.
struct Members<'m> {
    reads: &'m [Option<Arc<CalleeRead>>],
    callers: &'m [Vec<usize>],
    stating: &'m dyn Fn(&AritySkeleton, u64) -> Stating,
}

#[cfg(any(test, feature = "oracles"))]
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

#[cfg(any(test, feature = "oracles"))]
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

/// What the brackets know of one body of the hand-on graph below a root (D794).
enum Known {
    /// Reached but not read: `nothing` below, `top` above.
    Unread,
    /// Its row, held before the root asked: exact in both brackets.
    Held(Shared<Row>),
    /// Its alone read, its iterates in both brackets.
    Read(Option<Arc<CalleeRead>>),
}

/// The hand-on graph below a root read in waves, each body at its least fixpoint with every unread
/// body at `nothing` (low) and at `top` (high); a read body is stable where both state it alike.
struct Brackets<'b, 'v, S: Source + Sync + 'static> {
    db: &'b Db<ProgramInputs<S>>,
    view: &'b View<'v, S>,
    keys: Vec<FunctionKey>,
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            cache_outside_query_database,
            reason = "one compute's dense numbering of the bodies it reached"
        )
    )]
    index: std::collections::BTreeMap<FunctionKey, usize>,
    known: Vec<Known>,
    succ: Vec<Vec<usize>>,
    callers: Vec<Vec<usize>>,
    /// Each read body's iterate in the low bracket; `None` its bottom.
    low: Vec<Iterate>,
    /// In the high bracket; `None` a read body's top.
    high: Vec<Iterate>,
    /// Reached from the root through unstable read bodies, kept across waves (`frontier`).
    explored: Vec<bool>,
    /// Each body's `stable` as `frontier` last saw it.
    steady: Vec<bool>,
    /// The bodies whose iterates `rise` set since `frontier` last ran.
    touched: Vec<usize>,
    /// Whether no read body's brackets straddle an area floor (`straddles_area_floor`): T1 holds
    /// only while `settle` is monotone, so past that no body is stable and the whole reach is read.
    monotone: bool,
    /// Bodies and edges `frontier` stepped over, across waves: its work meter.
    #[cfg(test)]
    walked: u64,
}

impl<'b, 'v, S: Source + Sync + 'static> Brackets<'b, 'v, S> {
    /// Waves from `root` until no body reached through unstable read bodies is unread: each wave one
    /// pool batch, both fixpoints carried on (low rises, high falls). Theorem T1, D794.
    fn solve(db: &'b Db<ProgramInputs<S>>, view: &'b View<'v, S>, root: FunctionKey) -> Self {
        let mut brackets = Self {
            db,
            view,
            keys: Vec::new(),
            index: Default::default(),
            known: Vec::new(),
            succ: Vec::new(),
            callers: Vec::new(),
            low: Vec::new(),
            high: Vec::new(),
            explored: Vec::new(),
            steady: Vec::new(),
            touched: Vec::new(),
            monotone: true,
            #[cfg(test)]
            walked: 0,
        };
        brackets.reach(root, root);
        brackets.explored[0] = true;
        let mut wave = vec![0];
        while !wave.is_empty() {
            brackets.read(&wave, root);
            let mut seeds = wave
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>();
            seeds.extend(
                wave.iter()
                    .flat_map(|at| brackets.callers[*at].iter().copied()),
            );
            brackets.rise(&seeds, false);
            brackets.rise(&seeds, true);
            wave = brackets.frontier(&wave);
            // A wave holds unread bodies only and reads each, so there are at most V waves (D794).
            let unread = |at: &usize| matches!(brackets.known[*at], Known::Unread);
            if let Some(at) = wave.iter().find(|at| !unread(at)) {
                let key = brackets.keys[*at];
                db.defect(format_args!(
                    "arity {:#x}: a wave held read {:#x}",
                    root.0, key.0
                ));
                wave.retain(unread);
            }
        }
        brackets
    }

    /// The bodies numbered and the edges followed, as a condensation counts its visits (D412).
    fn visits(&self) -> u64 {
        let edges = self.succ.iter().map(Vec::len).sum::<usize>();
        u64::try_from(self.keys.len() + edges).unwrap_or(u64::MAX)
    }

    /// The dense id of `key`, numbered as reached: its held row, else unread.
    fn reach(&mut self, key: FunctionKey, root: FunctionKey) -> usize {
        if let Some(at) = self.index.get(&key) {
            return *at;
        }
        let at = self.keys.len();
        self.index.insert(key, at);
        self.keys.push(key);
        self.known
            .push(held(self.db, key, root).map_or(Known::Unread, Known::Held));
        self.succ.push(Vec::new());
        self.callers.push(Vec::new());
        self.low.push(None);
        self.high.push(None);
        self.explored.push(false);
        self.steady.push(self.stable(at));
        at
    }

    /// One wave: `wave`'s alone reads in one pool batch, then each one's callees reached.
    fn read(&mut self, wave: &[usize], root: FunctionKey) {
        let from = wave.iter().map(|at| self.keys[*at]).collect();
        prepare_alone(self.db, self.view, from, root, false);
        for &at in wave {
            let read = alone(self.db, self.keys[at]).ok();
            let callees = callees(self.view, self.keys[at], read.clone());
            self.known[at] = Known::Read(read);
            for callee in callees {
                let to = self.reach(callee, root);
                self.succ[at].push(to);
                self.callers[to].push(at);
            }
        }
    }

    /// One bracket's fixpoint carried on from `seeds`, a caller rerun when what it reads rises
    /// (low) or falls (high); monotone `settle` bounds each by the lattice's height (D694).
    fn rise(&mut self, seeds: &std::collections::BTreeSet<usize>, high: bool) {
        let mut pending = seeds.clone();
        while let Some(at) = pending.pop_first() {
            let Some(next) = self.evaluate(at, high) else {
                continue;
            };
            let iterates = match high {
                true => &mut self.high,
                false => &mut self.low,
            };
            let moved = iterates[at]
                .as_ref()
                .is_none_or(|was| rises(&was.1, &next.1));
            iterates[at] = Some(next);
            self.touched.push(at);
            if moved {
                pending.extend(self.callers[at].iter().copied());
            }
        }
    }

    /// `settle` over read body `at`'s skeleton in one bracket, its interface restated to that.
    fn evaluate(&self, at: usize, high: bool) -> Iterate {
        let Known::Read(Some(read)) = &self.known[at] else {
            return None;
        };
        let skeleton = read.skeleton.as_ref()?;
        let statement_of = |entry| self.statement_of(skeleton, entry, high);
        let settled = r2ssa::arity::settle(skeleton, &statement_of);
        let restated = restate(read, &settled);
        Some((settled, restated))
    }

    /// What the body at `entry` states to `caller` in one bracket; one not reached states nothing.
    fn statement_of(&self, caller: &AritySkeleton, entry: u64, high: bool) -> Option<CalleeArity> {
        let at = *self.index.get(&(entry, self.view.thumb_at(entry)))?;
        let slots = caller.registers.len();
        let placed = |storage| caller.slots_of(storage);
        match &self.known[at] {
            Known::Unread if high => Some(CalleeArity::top(caller, entry)),
            Known::Unread => Some(CalleeArity::nothing(slots)),
            Known::Held(row) => (row.0.statement.as_ref())
                .map(|interface| CalleeArity::of(interface, slots, &placed)),
            Known::Read(read) => {
                let iterate = match high {
                    true => self.high[at].as_ref(),
                    false => self.low[at].as_ref(),
                };
                bracketed(read.as_deref(), caller, entry, iterate, high)
            }
        }
    }

    /// Whether both brackets state body `at` alike to every caller: a held row, or a read body
    /// `alike` in both; an unread one never.
    fn stable(&self, at: usize) -> bool {
        match &self.known[at] {
            Known::Unread => false,
            Known::Held(_) => true,
            Known::Read(read) => {
                self.monotone && alike(read.as_deref(), &self.low[at], &self.high[at])
            }
        }
    }

    /// Whether the brackets of the read body at `at` straddle an area floor (D812).
    fn straddles(&self, at: usize) -> bool {
        let Known::Read(Some(read)) = &self.known[at] else {
            return false;
        };
        match (read.skeleton.as_ref(), &self.low[at], &self.high[at]) {
            (Some(skeleton), Some((low, _)), Some((high, _))) => {
                r2ssa::arity::straddles_area_floor(skeleton, low, high)
            }
            _ => false,
        }
    }

    /// The next wave: the unread bodies the root reaches through unstable read bodies, by dense id,
    /// with `explored` moved only where `wave` or `rise` moved a body (doc/adr-cold-closure.md).
    fn frontier(&mut self, wave: &[usize]) -> Vec<usize> {
        let (mut settled, mut spreading) = (Vec::new(), wave.to_vec());
        let mut moved = std::mem::take(&mut self.touched);
        if self.monotone && (wave.iter().chain(&moved)).any(|at| self.straddles(*at)) {
            // Once, O(V): every steady body is checked again.
            self.monotone = false;
            moved.extend((0..self.keys.len()).filter(|at| self.steady[*at]));
        }
        for at in wave.iter().copied().chain(moved) {
            let stable = self.stable(at);
            if std::mem::replace(&mut self.steady[at], stable) != stable {
                match stable {
                    true => settled.push(at),
                    false => spreading.push(at),
                }
            }
        }
        // Unmark what a settled body reaches through spreading bodies, each at most once; their
        // explored spreading callers spread again below.
        settled.retain(|at| self.explored[*at]);
        while let Some(at) = settled.pop() {
            #[cfg(test)]
            self.meter(at);
            let explored = &mut self.explored;
            let unmarked = (self.succ[at].iter().copied())
                .filter(|to| *to != 0 && std::mem::replace(&mut explored[*to], false))
                .collect::<Vec<_>>();
            for to in unmarked {
                spreading.extend(self.callers[to].iter().copied());
                settled.extend(Some(to).filter(|to| self.spreads(*to)));
            }
        }
        // Each body is marked at most once here, so the walk ends.
        spreading.retain(|at| self.explored[*at]);
        let mut frontier = std::collections::BTreeSet::new();
        while let Some(at) = spreading.pop() {
            if matches!(self.known[at], Known::Unread) {
                frontier.insert(at);
            }
            if !self.spreads(at) {
                continue;
            }
            #[cfg(test)]
            self.meter(at);
            let explored = &mut self.explored;
            let fresh = self.succ[at].iter().copied();
            spreading.extend(fresh.filter(|to| !std::mem::replace(&mut explored[*to], true)));
        }
        let frontier = frontier.into_iter().collect::<Vec<_>>();
        #[cfg(any(test, feature = "oracles"))]
        assert_eq!(
            frontier,
            self.walked_frontier(),
            "the explored reach drifted"
        );
        frontier
    }

    /// One body and its edges stepped over by `frontier`, on its work meter.
    #[cfg(test)]
    fn meter(&mut self, at: usize) {
        self.walked += 1 + self.succ[at].len() as u64;
    }

    /// Whether the root reaches past body `at` when it reaches `at`: the root, or an unstable read.
    fn spreads(&self, at: usize) -> bool {
        at == 0 || (matches!(self.known[at], Known::Read(_)) && !self.stable(at))
    }

    /// `frontier`'s oracle: the same set by a whole walk from the root. O(V + E) per wave.
    #[cfg(any(test, feature = "oracles"))]
    #[cfg_attr(test, mutants::skip)] // An oracle: no engine whose frontier is right tells it from none.
    fn walked_frontier(&self) -> Vec<usize> {
        let mut frontier = std::collections::BTreeSet::new();
        let mut seen = vec![false; self.keys.len()];
        let mut stack = vec![0];
        seen[0] = true;
        while let Some(at) = stack.pop() {
            let (unread, read): (Vec<usize>, Vec<usize>) =
                (self.succ[at].iter()).partition(|to| matches!(self.known[**to], Known::Unread));
            frontier.extend(unread);
            let unstable = read
                .into_iter()
                .filter(|to| !seen[*to] && !self.stable(*to));
            for to in unstable.collect::<Vec<_>>() {
                seen[to] = true;
                stack.push(to);
            }
        }
        frontier.into_iter().collect()
    }

    /// Whether each body's low iterate is what every caller reads of its least fixpoint: held,
    /// stable, or reaching no unread body through unstable read ones (T1). O(V + E).
    fn exact(&self) -> Vec<bool> {
        let mut tainted = vec![false; self.keys.len()];
        let mut stack = (0..self.keys.len())
            .filter(|at| matches!(self.known[*at], Known::Unread))
            .collect::<Vec<_>>();
        for at in &stack {
            tainted[*at] = true;
        }
        while let Some(at) = stack.pop() {
            let callers = self.callers[at].iter().copied();
            let rising = callers.filter(|caller| !tainted[*caller] && !self.stable(*caller));
            for caller in rising.collect::<Vec<_>>() {
                tainted[caller] = true;
                stack.push(caller);
            }
        }
        tainted.into_iter().map(|tainted| !tainted).collect()
    }

    /// Every read body's row whose callees are all exact, the root's among them, by key, each at
    /// its low iterate, A1 checked on each (D730). A cycled read's are transient.
    fn rows(&self) -> Vec<(FunctionKey, Shared<Row>)> {
        let exact = self.exact();
        // `alone` reads `None` only where asking met a query cycle.
        let cycled = (self.known.iter()).any(|known| matches!(known, Known::Read(None)));
        let mut rows = Vec::new();
        let mut broken = Vec::new();
        for (at, known) in self.known.iter().enumerate() {
            let Known::Read(read) = known else {
                continue;
            };
            let closed = self.succ[at].iter().all(|to| exact[*to]);
            debug_assert!(closed || at != 0, "the root's brackets ended open");
            if !closed {
                continue;
            }
            let uncontained = self.uncontained(at, read.as_deref());
            broken.extend(contained(self.db, self.keys[at], uncontained));
            let statement = row(read.as_deref(), self.low[at].as_ref());
            let transient = cycled;
            rows.push((
                self.keys[at],
                Shared(Arc::new(Row {
                    statement,
                    transient,
                })),
            ));
        }
        debug_assert!(broken.is_empty(), "A1 fails: {broken:x?}");
        rows.sort_by_key(|(key, _)| *key);
        rows
    }

    /// What A1 finds body `at`'s low settled arity leaves out, its callees as the low bracket
    /// states them (D730).
    fn uncontained(&self, at: usize, read: Option<&CalleeRead>) -> Option<Uncontained> {
        let skeleton = read?.skeleton.as_ref()?;
        let (settled, _) = self.low[at].as_ref()?;
        let statement_of = |entry| self.statement_of(skeleton, entry, false);
        r2ssa::arity::uncontained(skeleton, settled, &statement_of)
    }
}

/// What a read body states to `caller` in one bracket at `iterate`: above, `top` until its skeleton
/// first settles, else as `member_statement` (D794).
fn bracketed(
    read: Option<&CalleeRead>,
    caller: &AritySkeleton,
    entry: u64,
    iterate: Option<&(Settled, Statement)>,
    high: bool,
) -> Option<CalleeArity> {
    match high && iterate.is_none() && settles(read) {
        true => Some(CalleeArity::top(caller, entry)),
        false => member_statement(read, caller, iterate),
    }
}

/// Whether a read body's `low` and `high` iterates state it alike to every caller (`rises`); one
/// that settles nothing is stated as read in both (D794).
fn alike(read: Option<&CalleeRead>, low: &Iterate, high: &Iterate) -> bool {
    match (settles(read), low, high) {
        (false, _, _) => true,
        (true, Some(low), Some(high)) => !rises(&low.1, &high.1),
        (true, _, _) => false,
    }
}

/// Whether `read` states an interface its skeleton settles, so its iterates start at a bound.
fn settles(read: Option<&CalleeRead>) -> bool {
    read.is_some_and(|read| read.interface.is_some() && read.skeleton.is_some())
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
                above: Box::default(),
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
            entries: std::sync::Arc::new(set(&[1])),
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
    fn a_body_is_topped_above_only_until_its_skeleton_settles() {
        // D794: the high bracket states a read body at `top` before its first evaluation, a body
        // that settles nothing (a declaration, no interface) as read in both brackets.
        let caller = body(A, [read(), SlotUse::Unread, SlotUse::Unread], B, &[1]);
        let callee = body(B, [read(), SlotUse::Unread, SlotUse::Unread], A, &[1]);
        let settling = alone_read(Some(callee.clone()));
        let top = CalleeArity::top(&caller, B);
        let at = |read, iterate, high| bracketed(Some(read), &caller, B, iterate, high);
        assert_eq!(at(&settling, None, true), Some(top));
        assert_eq!(at(&settling, None, false), Some(CalleeArity::nothing(3)));
        let declared = alone_read(None);
        let unstated = CalleeRead {
            interface: None,
            ..alone_read(Some(callee.clone()))
        };
        for read in [&declared, &unstated] {
            let stated = member_statement(Some(read), &caller, None);
            assert_eq!(at(read, None, true), stated);
            assert!(alike(Some(read), &None, &None));
        }
        // A settling body is alike only once both iterates read alike.
        let iterate = |reads: &[usize]| {
            let mut stated = CalleeArity::nothing(3);
            for at in reads {
                stated.reads.insert(SlotId::from_index(*at));
                stated.homes.insert(SlotId::from_index(*at));
            }
            let settled = r2ssa::arity::settle(&callee, &|_| Some(stated.clone()));
            let restated = restate(&settling, &settled);
            Some((settled, restated))
        };
        let (low, high) = (iterate(&[]), iterate(&[0, 1]));
        assert!(alike(Some(&settling), &low, &low));
        assert!(!alike(Some(&settling), &low, &high));
        assert!(!alike(Some(&settling), &low, &None));
        assert!(!alike(Some(&settling), &None, &None));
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

    /// An x86-64 program at 0x1000 whose one executable `.text` is `bytes`, with `functions`
    /// (name, offset, size) defined in it.
    fn text_program(
        bytes: Vec<u8>,
        functions: &[(&str, u64, u64)],
    ) -> crate::program::OpenProgram<crate::program::reads::tests::Image> {
        use crate::program::{Arch, Container, Endian, Section, SectionRole, Segment};
        use crate::program::{Symbol, SymbolKind, reads::tests::Image};
        const BASE: u64 = 0x1000;
        let size = bytes.len() as u64;
        let symbols = functions.iter().map(|(name, at, size)| Symbol {
            name: (*name).into(),
            vaddr: BASE + at,
            size: *size,
            kind: SymbolKind::Function,
            defined: true,
            ..Symbol::default()
        });
        let container = Container {
            arch: Arch {
                name: "x86-64".to_owned(),
                bits: 64,
                endian: Endian::Little,
                instructions: None,
            },
            segments: vec![Segment {
                vaddr: BASE,
                vsize: size,
                file_size: size,
                permissions: crate::program::Permissions {
                    read: true,
                    write: false,
                    execute: true,
                },
                ..Segment::default()
            }],
            sections: vec![Section {
                name: ".text".to_owned(),
                vaddr: BASE,
                vsize: size,
                file_size: size,
                role: SectionRole::Code,
                loaded: true,
                ..Section::default()
            }],
            symbols: symbols.collect(),
            ..Container::default()
        };
        crate::program::OpenProgram::of(Image {
            vaddr: BASE,
            bytes,
            container,
        })
    }

    /// `n` bodies each `call` the next and `ret`, handing every argument register on unchanged,
    /// and the last reads `rsi`: each wave reads one body below an unstable prefix.
    fn forwarding_chain(
        n: u64,
    ) -> crate::program::OpenProgram<crate::program::reads::tests::Image> {
        let mut bytes = Vec::new();
        for at in 0..n {
            let mut body = [0xcc; 0x10];
            body[..6].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]); // call +0x10; ret
            if at + 1 == n {
                body[..3].copy_from_slice(&[0x89, 0xf0, 0xc3]); // mov eax, esi; ret
            }
            bytes.extend_from_slice(&body);
        }
        let names = (0..n).map(|at| format!("f{at}")).collect::<Vec<_>>();
        let functions = (names.iter().zip(0..n))
            .map(|(name, at)| (name.as_str(), 0x10 * at, if at + 1 == n { 3 } else { 6 }))
            .collect::<Vec<_>>();
        text_program(bytes, &functions)
    }

    /// The reach is kept across waves, not walked again from the root each wave: a chain twice
    /// as long costs `frontier` at most twice the work (a whole walk per wave costs four times).
    #[test]
    fn the_frontier_is_kept_across_waves_in_linear_work() {
        let walked = |n| {
            let program = forwarding_chain(n);
            let view = View::new(&program.db, true);
            let brackets = Brackets::solve(&program.db, &view, (0x1000, false));
            let read =
                (brackets.known.iter()).filter(|known| matches!(known, Known::Read(Some(_))));
            assert_eq!(read.count() as u64, n, "every body is read, one per wave");
            brackets.walked
        };
        let (once, twice) = (walked(32), walked(64));
        assert!(twice * 100 <= once * 205, "{once} -> {twice}");
    }

    /// A body that settles in a wave unmarks what the root reached only through it: `f1` settles
    /// as `f2` is read, so `f2`'s unread callee `f3` is no frontier although `f2` is unstable.
    #[test]
    fn a_body_settling_takes_what_it_alone_reached_out_of_the_frontier() {
        let program = forwarding_chain(4);
        let view = View::new(&program.db, true);
        let mut brackets = Brackets::solve(&program.db, &view, (0x1000, false));
        let read = |known: &Known| matches!(known, Known::Read(Some(_)));
        assert!(brackets.known.iter().all(read), "the whole chain is read");
        // The wave before: `f0` and `f1` read and unstable, `f2` the frontier, `f3` unreached.
        brackets.known[3] = Known::Unread;
        for at in [1, 2, 3] {
            (brackets.low[at], brackets.high[at]) = (None, None);
        }
        brackets.explored = vec![true, true, true, false];
        brackets.steady = vec![false; 4];
        assert!(
            !brackets.stable(2),
            "a read body with no iterate is unstable"
        );
        // The wave reads `f2`, and `f1` settles in it.
        let f1 = std::mem::replace(&mut brackets.known[1], Known::Read(None));
        brackets.touched = vec![1];
        assert_eq!(brackets.frontier(&[2]), Vec::<usize>::new());
        assert_eq!(brackets.explored, [true, true, false, false]);
        // Unsettled again, `f1` spreads to `f3` through `f2`.
        brackets.known[1] = f1;
        brackets.touched = vec![1];
        assert_eq!(brackets.frontier(&[]), vec![3]);
    }

    /// `q` calls `p`, which writes every argument slot but `rdi` and calls `x`; `x` stores `edi`
    /// and hands `y`, which reads `esi`, every other slot untouched.
    const STABLE_OVER_AN_OPEN_CALLEE: &[u8] = &[
        0xe8, 0x0b, 0x00, 0x00, 0x00, // 1000 call 0x1010
        0x31, 0xc0, // 1005 xor eax, eax
        0xc3, // 1007 ret
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1008
        0x31, 0xf6, // 1010 xor esi, esi
        0x31, 0xd2, // 1012 xor edx, edx
        0x31, 0xc9, // 1014 xor ecx, ecx
        0x45, 0x31, 0xc0, // 1016 xor r8d, r8d
        0x45, 0x31, 0xc9, // 1019 xor r9d, r9d
        0x66, 0x49, 0x0f, 0x6e, 0xc2, 0x66, 0x49, 0x0f, 0x6e, 0xca, // 101c movq xmm0-1, r10
        0x66, 0x49, 0x0f, 0x6e, 0xd2, 0x66, 0x49, 0x0f, 0x6e, 0xda, // 1026 movq xmm2-3, r10
        0x66, 0x49, 0x0f, 0x6e, 0xe2, 0x66, 0x49, 0x0f, 0x6e, 0xea, // 1030 movq xmm4-5, r10
        0x66, 0x49, 0x0f, 0x6e, 0xf2, 0x66, 0x49, 0x0f, 0x6e, 0xfa, // 103a movq xmm6-7, r10
        0xe8, 0x07, 0x00, 0x00, 0x00, // 1044 call 0x1050
        0x31, 0xc0, // 1049 xor eax, eax
        0xc3, // 104b ret
        0xcc, 0xcc, 0xcc, 0xcc, // 104c
        0x89, 0x3d, 0x9a, 0x01, 0x00, 0x00, // 1050 mov [rip + 0x19a], edi
        0xe8, 0x05, 0x00, 0x00, 0x00, // 1056 call 0x1060
        0x31, 0xc0, // 105b xor eax, eax
        0xc3, // 105d ret
        0xcc, 0xcc, // 105e
        0x89, 0xf0, // 1060 mov eax, esi
        0xc3, // 1062 ret
    ];

    #[test]
    fn the_brackets_answer_and_witness_only_their_exact_rows_without_the_whole_closure() {
        // D794's every-build path, `Brackets` with no `agree`: `x` hands the unread `y` its `rsi`
        // and stays open below the stable `p`, so only `q`'s row returns, the one A1 witnesses.
        const BASE: u64 = 0x1000;
        let functions = [
            ("q", 0, 8),
            ("p", 0x10, 0x3c),
            ("x", 0x50, 0x0e),
            ("y", 0x60, 3),
        ];
        let program = text_program(STABLE_OVER_AN_OPEN_CALLEE.to_vec(), &functions);
        let view = View::new(&program.db, true);
        let brackets = Brackets::solve(&program.db, &view, (BASE, false));
        let read = |known: &Known| matches!(known, Known::Read(Some(_)));
        let state = (brackets.keys.iter().zip(&brackets.known))
            .map(|(key, known)| (key.0 - BASE, read(known)))
            .collect::<Vec<_>>();
        assert_eq!(
            state,
            [(0, true), (0x10, true), (0x50, true), (0x60, false)]
        );
        let rows = brackets.rows();
        let keys = rows.iter().map(|(key, _)| key.0 - BASE).collect::<Vec<_>>();
        assert_eq!(keys, [0]);
        let stats = program.analysis_stats();
        let witnessed = (stats.arity_contained, stats.arity_uncontained);
        assert_eq!(witnessed, (Some(1), Some(0)), "{stats:?}");
        assert_eq!(stats.arity.computed, 0, "no arity query ran: {stats:?}");
    }

    /// bzip2's `compressStream` to `BZ2_bzWriteClose64` at x86-64 -O2, its shape in
    /// doc/adr-cold-closure.md, "D812 as built".
    const AN_AREA_FLOOR_A_CALLEE_WITHDRAWS: &[u8] = &[
        0xe8, 0x03, 0x00, 0x00, 0x00, // 1000 call 0x1008
        0x31, 0xc0, // 1005 xor eax, eax
        0xc3, // 1007 ret
        0xe8, 0x0b, 0x00, 0x00, 0x00, // 1008 call 0x1018
        0xe8, 0xae, 0x00, 0x00, 0x00, // 100d call 0x10c0
        0x31, 0xc0, // 1012 xor eax, eax
        0xc3, // 1014 ret
        0xcc, 0xcc, 0xcc, // 1015 padding
        0x48, 0x83, 0xec, 0x08, // 1018 sub rsp, 0x8
        0x48, 0xc7, 0x04, 0x24, 0x03, 0x00, 0x00, 0x00, // 101c mov qword [rsp], 0x3
        0xbf, 0x01, 0x00, 0x00, 0x00, // 1024 mov edi, 0x1
        0xbe, 0x02, 0x00, 0x00, 0x00, // 1029 mov esi, 0x2
        0xba, 0x03, 0x00, 0x00, 0x00, // 102e mov edx, 0x3
        0xb9, 0x04, 0x00, 0x00, 0x00, // 1033 mov ecx, 0x4
        0x41, 0xb8, 0x05, 0x00, 0x00, 0x00, // 1038 mov r8d, 0x5
        0x41, 0xb9, 0x06, 0x00, 0x00, 0x00, // 103e mov r9d, 0x6
        0x66, 0x48, 0x0f, 0x6e, 0xc7, // 1044 movq xmm0, rdi
        0x66, 0x48, 0x0f, 0x6e, 0xcf, // 1049 movq xmm1, rdi
        0x66, 0x48, 0x0f, 0x6e, 0xd7, // 104e movq xmm2, rdi
        0x66, 0x48, 0x0f, 0x6e, 0xdf, // 1053 movq xmm3, rdi
        0x66, 0x48, 0x0f, 0x6e, 0xe7, // 1058 movq xmm4, rdi
        0xe8, 0x1e, 0x00, 0x00, 0x00, // 105d call 0x1080
        0x48, 0x83, 0xc4, 0x08, // 1062 add rsp, 0x8
        0x31, 0xc0, // 1066 xor eax, eax
        0xc3, // 1068 ret
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1069 padding
        0x48, 0x8b, 0x44, 0x24, 0x08, // 1080 mov rax, [rsp + 8]
        0x48, 0x85, 0xf6, // 1085 test rsi, rsi
        0x74, 0x07, // 1088 je 0x1091
        0x48, 0x89, 0x44, 0x24, 0x08, // 108a mov [rsp + 8], rax
        0xeb, 0x0f, // 108f jmp 0x10a0
        0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, // 1091 mov dword [rdi], 0x0
        0xc3, // 1097 ret
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1098 padding
        0x48, 0x8b, 0x44, 0x24, 0x08, // 10a0 mov rax, [rsp + 8]
        0x48, 0x01, 0xf8, // 10a5 add rax, rdi
        0x48, 0x01, 0xf0, // 10a8 add rax, rsi
        0x48, 0x01, 0xd0, // 10ab add rax, rdx
        0x48, 0x01, 0xc8, // 10ae add rax, rcx
        0x4c, 0x01, 0xc0, // 10b1 add rax, r8
        0x4c, 0x01, 0xc8, // 10b4 add rax, r9
        0x48, 0x89, 0x05, 0x3c, 0x01, 0x00, 0x00, // 10b7 mov [rip + 0x13c], rax
        0xc3, // 10be ret
        0xcc, // 10bf padding
        0xe8, 0x0b, 0x00, 0x00, 0x00, // 10c0 call 0x10d0
        0x31, 0xc0, // 10c5 xor eax, eax
        0xc3, // 10c7 ret
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 10c8 padding
        0x31, 0xf6, // 10d0 xor esi, esi
        0x31, 0xd2, // 10d2 xor edx, edx
        0x31, 0xc9, // 10d4 xor ecx, ecx
        0x45, 0x31, 0xc0, // 10d6 xor r8d, r8d
        0x45, 0x31, 0xc9, // 10d9 xor r9d, r9d
        0x66, 0x49, 0x0f, 0x6e, 0xc2, // 10dc movq xmm0, r10
        0x66, 0x49, 0x0f, 0x6e, 0xca, // 10e1 movq xmm1, r10
        0x66, 0x49, 0x0f, 0x6e, 0xd2, // 10e6 movq xmm2, r10
        0x66, 0x49, 0x0f, 0x6e, 0xda, // 10eb movq xmm3, r10
        0x66, 0x49, 0x0f, 0x6e, 0xe2, // 10f0 movq xmm4, r10
        0x66, 0x49, 0x0f, 0x6e, 0xea, // 10f5 movq xmm5, r10
        0x66, 0x49, 0x0f, 0x6e, 0xf2, // 10fa movq xmm6, r10
        0x66, 0x49, 0x0f, 0x6e, 0xfa, // 10ff movq xmm7, r10
        0xe8, 0x07, 0x00, 0x00, 0x00, // 1104 call 0x1110
        0x31, 0xc0, // 1109 xor eax, eax
        0xc3, // 110b ret
        0xcc, 0xcc, 0xcc, 0xcc, // 110c padding
        0x89, 0x3d, 0x9a, 0x01, 0x00, 0x00, // 1110 mov dword [rip + 0x19a], edi
        0xe8, 0x05, 0x00, 0x00, 0x00, // 1116 call 0x1120
        0x31, 0xc0, // 111b xor eax, eax
        0xc3, // 111d ret
        0xcc, 0xcc, // 111e padding
        0x89, 0xf0, // 1120 mov eax, esi
        0xc3, // 1122 ret
    ];

    #[test]
    fn an_area_floor_a_callee_withdraws_bounds_no_caller() {
        // `a` floors at `nothing` and fills its section at `top`: past that straddle no body is
        // stable and the whole reach is read, `y` included (doc/adr-cold-closure.md, D812).
        const BASE: u64 = 0x1000;
        let functions = [
            ("r", 0, 8),
            ("q", 0x08, 0x0d),
            ("m", 0x18, 0x51),
            ("a", 0x80, 0x18),
            ("b", 0xa0, 0x1f),
            ("w", 0xc0, 8),
            ("p", 0xd0, 0x3c),
            ("x", 0x110, 0x0e),
            ("y", 0x120, 3),
        ];
        let program = text_program(AN_AREA_FLOOR_A_CALLEE_WITHDRAWS.to_vec(), &functions);
        let view = View::new(&program.db, true);
        let brackets = Brackets::solve(&program.db, &view, (BASE, false));
        assert!(!brackets.monotone, "a's brackets straddle its area floor");
        let read = |known: &Known| matches!(known, Known::Read(Some(_)));
        assert!(brackets.known.iter().all(read), "every body is read");
        // Under `oracles`, `Arity` checks each row it returns against `whole` (`agree`).
        for at in [0, 0x18] {
            assert!(program.db.get::<Arity>(&(BASE + at, false)).is_ok());
        }
    }
}
