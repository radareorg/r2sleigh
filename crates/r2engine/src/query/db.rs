//! The query database (doc/adr-query-database.md, Q0).
//!
//! Every fact the engine derives about a program is a query: a pure function
//! of the program's bytes and of other queries, with a typed key and a value.
//! The database keeps each answer with what computing it read, and answers a
//! repeated question by checking those reads rather than by recomputing.
//!
//! **Dependencies are recorded, not declared.** While a query runs, every byte
//! range it says it reads and every query it asks is recorded against it. A
//! query cannot forget a dependency it used through the database, and it has
//! no other way to read the program.
//!
//! **Revalidation is red-green.** An answer is stamped with the byte revision
//! it was last checked at (`verified_at`) and the revision its value last
//! changed at (`changed_at`). Asked again after a write, it is still good when
//! none of the ranges it read was written since `verified_at` and every query
//! it asked, checked the same way first, has not changed since then. Only
//! otherwise is it recomputed, and a recomputed value equal to the old one
//! keeps its `changed_at`, so what depends on it stays good.
//!
//! **Cost.** A good answer costs one check per dependency, each a range test
//! or a recursive check that stops at the first answer already checked at
//! this revision. A write costs nothing until something is asked.
//!
//! **Cycles are values.** A query that asks, through any chain, for itself
//! gets [`Cycle`] rather than recursing; a strongly connected set of facts is
//! solved by one query over the set (P6).

use rustc_hash::FxHashMap;
use std::any::{Any, TypeId};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::marker::PhantomData;
use std::ops::Range;
use std::rc::Rc;

/// What the database reads: bytes, with a revision and a record of where
/// each was written.
pub trait Inputs {
    /// How many times the bytes have been written.
    fn byte_revision(&self) -> u64;

    /// Whether anything in `range` has been written since `revision`.
    fn written_since(&self, revision: u64, range: &Range<u64>) -> bool;

    /// Whether the request running was stopped: sticky until the request ends, `O(1)` (D689).
    fn stopped(&self) -> bool {
        false
    }
}

/// One kind of derived fact.
pub trait Query<I: Inputs>: 'static {
    type Key: Ord + Clone + Debug + 'static;
    /// Compared with the previous value when recomputed, so an unchanged
    /// answer leaves its dependents good.
    type Value: PartialEq + 'static;

    /// Named in a [`Cycle`].
    const NAME: &'static str;

    /// How long an answer is held once computed: every query states it.
    const RETENTION: Retention;

    /// The answer, reading the program only through `db`.
    fn compute(db: &Db<I>, key: &Self::Key) -> Self::Value;

    /// Whether this answer is held; see [`Hold`]. A stop is the database's to see, never the value's.
    fn hold(_value: &Self::Value) -> Hold {
        Hold::Held
    }
}

/// How long a query's answers are held (doc/adr-memory-model.md, "Retention"). Holding is no
/// substitute for a faster algorithm: a function's own analysis is computed again when asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retention {
    /// Until something it read moves: a program-wide fact computed once, such as a callee's summary.
    Held,
    /// Only the newest answer, which the request in flight is reading; a dropped one keeps its
    /// revisions and what it read only while a held answer read it, so that answer stays good.
    Newest,
    /// A deposited row its one reader takes with [`Db::take`], which releases it; no answer reads
    /// its entry, so nothing is computed from it twice (D589).
    Consumed,
}

/// What the database does with a computed answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    /// The program's answer at its key: held until something it read moves.
    Held,
    /// Depends on where a cycle was entered: not held, and its asker reads what it read instead.
    Transient,
}

/// A query asked, through some chain, for itself.
#[derive(Debug, Clone)]
pub struct Cycle {
    pub query: &'static str,
    pub key: Rc<dyn CycleKey>,
}

impl PartialEq for Cycle {
    fn eq(&self, other: &Self) -> bool {
        self.query == other.query && self.key.same_key(other.key.as_ref())
    }
}

impl Eq for Cycle {}

/// The key a cycle went through, kept as the value it is.
pub trait CycleKey: Debug {
    fn same_key(&self, other: &dyn CycleKey) -> bool;
    fn as_any(&self) -> &dyn Any;
}

impl<K: Debug + PartialEq + 'static> CycleKey for K {
    fn same_key(&self, other: &dyn CycleKey) -> bool {
        other.as_any().downcast_ref::<K>() == Some(self)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// What one query's table has done.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueryStats {
    /// Answers computed, a first time or again.
    pub computed: u64,
    /// Answers served without computing.
    pub reused: u64,
    /// Answers computed again because something they read moved.
    pub recomputed: u64,
}

/// What the database has done, for tests and for traces.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DbStats {
    /// Answers served without recomputing.
    pub reused: u64,
    /// Queries run.
    pub computed: u64,
    /// Recomputations whose value equalled the previous one.
    pub backdated: u64,
    /// Dependencies the query graph forbids that a computation reached (`Db::defect`).
    pub defects: u64,
    /// Builds made anew against their owners' statements, where a kept build was refused (D365).
    pub rebuilt: u64,
    /// Frame object models built by requests that have ended (D403).
    pub frames_built: u64,
    /// Static prefixes collected, one per build recovery read (D289).
    pub static_prefixes: u64,
    /// Value visits the frame walks propagated (D365).
    pub frame_walk_steps: u64,
    /// Sink points and candidate places the frame walks' decisions read (D365).
    pub frame_decision_steps: u64,
    /// Dispatch-table convention seals made by requests that have ended (D403).
    pub table_seals: u64,
    /// Captures decoded again by requests that have ended, their walk's lift holding no genuine
    /// block (D716).
    pub relifted: u64,
    /// Captures a walk said it held the lift of and did not, by requests that have ended: a
    /// defect, held at 0 (D716).
    pub unwalked: u64,
    /// Nodes entered plus edges followed by program-graph condensations (D412).
    pub condensed: u64,
    /// Site fates `DirectSites` computed itself: 0 where the callers-first read held `N ⊆ N⁺` (D354).
    pub site_fates_in_direct_sites: u64,
    /// Site fates the callers-first read asked that no `DirectSites` joined: `|A⁺ \ A|` (D354).
    pub site_fates_never_joined: u64,
    /// Site fates the callers-first read asked of a body a deep read had lifted first (D354).
    pub site_fates_relifted: u64,
    /// Resolved answers whose arity is not the one `Arity` settles: the one rule's witness, 0 (D694).
    pub arity_unwitnessed: u64,
    /// Settled bodies A1's containment was checked on (`r2ssa::arity::uncontained`, D730).
    pub arity_contained: u64,
    /// Of those, the bodies whose settled may-read set misses a slot they read raw: 0 (D730).
    pub arity_uncontained: u64,
    /// Of those, the checks that held the row to nothing (`Uncontained::is_vacuous`, D768).
    pub arity_vacuous: u64,
    /// Settled bodies A1 could not check, no skeleton recovered for them (D768).
    pub arity_unchecked: u64,
}

/// A held answer found good, with what it depends on.
type Green<V> = (Rc<V>, Rc<[Dep]>);

/// The `Newest` entries a held frame read, by query and key.
type Pending = Vec<(TypeId, Rc<dyn Any>)>;

/// What one running query has read, and which held answers' dependencies it has already taken.
#[derive(Default)]
struct Frame {
    deps: Vec<Dep>,
    /// Where the last byte range sits in `deps`: a read touching it widens it in place.
    last_bytes: Option<usize>,
    /// The keys already recorded, by query: asking one again adds no dependency.
    asked: BTreeMap<TypeId, Box<dyn Any>>,
    taken: BTreeSet<*const Dep>,
    /// Whether it read a stopped answer, which makes its own answer the request's too.
    stopped: bool,
    /// Whether the query running is held: what it reads of a `Newest` query keeps its entry.
    held: bool,
    /// The `Newest` entries this held frame read, kept until its answer is held or not.
    pending: Pending,
    /// The query this frame runs, by its type.
    query: Option<TypeId>,
    /// Whether a row it deposited beside its answer differs from the row held, or none was held:
    /// its answer then counts as changed though equal (D589).
    deposit_moved: bool,
    /// The rows it deposited beside an answer, which go if it stops (D689).
    beside: Pending,
}

#[derive(Clone)]
enum Dep {
    Bytes(Range<u64>),
    Query {
        table: TypeId,
        key: Rc<dyn Any>,
    },
    /// A held answer's reads past its byte ranges, shared with its entry, never copied (D588).
    Held {
        deps: Rc<[Dep]>,
        from: usize,
    },
}

impl Dep {
    /// Whether what this dependency names has moved since `verified_at`.
    fn moved_since<I: Inputs + 'static>(
        &self,
        db: &Db<I>,
        verified_at: u64,
    ) -> Result<bool, Cycle> {
        Ok(match self {
            Dep::Bytes(range) => db.inputs.written_since(verified_at, range),
            Dep::Query { table, key } => {
                let table = db.tables.erased(table);
                let table = table.expect("a recorded query's table exists");
                table
                    .verify(db, key.as_ref())?
                    .is_none_or(|changed| changed > verified_at)
            }
            // In order, the first that moved or cycled decides, as if spliced in place.
            Dep::Held { deps, from } => (deps[*from..].iter())
                .map(|dep| dep.moved_since(db, verified_at))
                .find(|moved| !matches!(moved, Ok(false)))
                .transpose()?
                .is_some(),
        })
    }
}

struct Entry<V> {
    /// None once dropped past the query's capacity; its dependencies stay, so what read it stays good.
    value: Option<Rc<V>>,
    deps: Rc<[Dep]>,
    verified_at: u64,
    changed_at: u64,
    /// Whether a held answer read it: a dropped value then keeps the entry, so that answer can
    /// still say it is good after a write.
    read_by_held: bool,
    /// Held queries still running that read it: it keeps its entry until each ends.
    pending: u32,
}

/// The answers to one query, by key.
struct Table<Q: Query<I>, I: Inputs> {
    entries: RefCell<BTreeMap<Q::Key, Entry<Q::Value>>>,
    running: RefCell<BTreeSet<Q::Key>>,
    /// The running keys whose frames are set aside while their pure part runs elsewhere (D695).
    suspended: RefCell<BTreeMap<Q::Key, Frame>>,
    /// The key computed last, the one value a `Newest` query holds.
    newest: RefCell<Option<Q::Key>>,
    stats: std::cell::Cell<QueryStats>,
    query: PhantomData<fn(&I) -> Q>,
}

impl<Q: Query<I>, I: Inputs> Default for Table<Q, I> {
    fn default() -> Self {
        Self {
            entries: RefCell::new(BTreeMap::new()),
            running: RefCell::new(BTreeSet::new()),
            suspended: RefCell::new(BTreeMap::new()),
            newest: RefCell::new(None),
            stats: std::cell::Cell::default(),
            query: PhantomData,
        }
    }
}

/// A table seen without its types, so one query's check can reach another's.
trait AnyTable<I: Inputs> {
    /// The revision `key`'s answer last changed at, rechecking or
    /// recomputing it first; `None` where nothing is held for `key`.
    fn verify(&self, db: &Db<I>, key: &dyn Any) -> Result<Option<u64>, Cycle>;
    /// A held query that read `key` ended, its answer `held` or not.
    fn settle(&self, key: &dyn Any, held: bool);
    /// Drop `key`'s entry: an answer, or a row beside one, that stopped.
    fn forget(&self, key: &dyn Any);
    fn into_any(self: Rc<Self>) -> Rc<dyn Any>;
}

/// Each query's table, by its type: shared with every suspended row, which abandons itself.
struct Registry<I: Inputs>(RefCell<FxHashMap<TypeId, Rc<dyn AnyTable<I>>>>);

impl<I: Inputs + 'static> Registry<I> {
    /// `Q`'s table, registered the first time it is asked: the one typed lookup. `O(1)`.
    fn table<Q: Query<I>>(&self) -> Rc<Table<Q, I>> {
        let mut tables = self.0.borrow_mut();
        let table = tables.entry(TypeId::of::<Q>());
        let table = table.or_insert_with(|| Rc::new(Table::<Q, I>::default()));
        let table = Rc::clone(table).into_any().downcast::<Table<Q, I>>();
        table.expect("a table is registered under its own query's type")
    }

    /// `Q`'s table where something asked it; registers nothing.
    fn registered<Q: Query<I>>(&self) -> Option<Rc<Table<Q, I>>> {
        let held = self.0.borrow().contains_key(&TypeId::of::<Q>());
        held.then(|| self.table::<Q>())
    }

    /// The table of the query whose type is `table`, seen without its types.
    fn erased(&self, table: &TypeId) -> Option<Rc<dyn AnyTable<I>>> {
        self.0.borrow().get(table).map(Rc::clone)
    }

    /// Drop the entries a stopped computation left: its own answer's and the rows it deposited
    /// beside one, so none is found unmoved and backdates its owner (D689).
    fn forget(&self, entries: Pending) {
        for (table, key) in entries {
            if let Some(table) = self.erased(&table) {
                table.forget(key.as_ref());
            }
        }
    }

    /// Settle the `Newest` entries a held query read, now that it ended `held` or not.
    fn settle(&self, pending: Pending, held: bool) {
        for (table, key) in pending {
            if let Some(table) = self.erased(&table) {
                table.settle(key.as_ref(), held);
            }
        }
    }
}

/// A row [`Db::suspend`] set aside: [`Db::resume`] or [`Db::resume_asking`] consume it, and
/// dropped unfinished it is abandoned, however its batch ends: nothing held, none running (D695).
#[must_use = "a suspended row dropped is abandoned"]
pub(crate) struct Suspended<Q: Query<I>, I: Inputs + 'static> {
    tables: Rc<Registry<I>>,
    /// `None` once finished.
    key: Option<Q::Key>,
}

impl<Q: Query<I>, I: Inputs + 'static> Suspended<Q, I> {
    pub(crate) fn key(&self) -> &Q::Key {
        self.key.as_ref().expect("a suspended row is finished once")
    }

    /// The row's table, key and frame, taken for its finish; its key still running.
    fn finish(mut self) -> (Rc<Table<Q, I>>, Q::Key, Frame) {
        let key = self.key.take().expect("a suspended row is finished once");
        let typed = self.tables.table::<Q>();
        let frame = typed.suspended.borrow_mut().remove(&key);
        (typed, key, frame.expect("a suspended row holds its frame"))
    }
}

impl<Q: Query<I>, I: Inputs + 'static> Drop for Suspended<Q, I> {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        let typed = self.tables.table::<Q>();
        let Some(frame) = typed.suspended.borrow_mut().remove(&key) else {
            return;
        };
        typed.running.borrow_mut().remove(&key);
        self.tables.forget(frame.beside);
        self.tables.settle(frame.pending, false);
    }
}

/// Finishes the suspended row of a query (its type) at a key, where something asks it before its
/// turn: the row is then held, or the waker says it could not finish it (D695).
pub type Waker<I> = Rc<dyn Fn(&Db<I>, TypeId, &dyn Any) -> bool>;

/// The program's derived facts.
pub struct Db<I: Inputs> {
    inputs: I,
    tables: Rc<Registry<I>>,
    /// The dependencies of each query running, innermost last.
    frames: RefCell<Vec<Frame>>,
    stats: RefCell<DbStats>,
    /// Who finishes a suspended row asked before its turn, while a batch runs (D695).
    waker: RefCell<Option<Waker<I>>>,
}

impl<I: Inputs + 'static> Db<I> {
    pub fn new(inputs: I) -> Self {
        Self {
            inputs,
            tables: Rc::new(Registry(RefCell::new(FxHashMap::default()))),
            frames: RefCell::new(Vec::new()),
            stats: RefCell::new(DbStats::default()),
            waker: RefCell::new(None),
        }
    }

    /// The inputs, to write through and to read from. A query reads bytes
    /// only after saying which with [`Self::reads`].
    pub fn inputs(&self) -> &I {
        &self.inputs
    }

    /// The inputs, to write to. Nothing is invalidated here: what a write
    /// moved is found when something is next asked.
    pub fn inputs_mut(&mut self) -> &mut I {
        &mut self.inputs
    }

    /// The revision `Q`'s answer at `key` last changed at, as last checked;
    /// `None` where nothing has asked.
    pub fn changed_at<Q: Query<I>>(&self, key: &Q::Key) -> Option<u64> {
        let typed = self.tables.registered::<Q>()?;
        typed
            .entries
            .borrow()
            .get(key)
            .map(|entry| entry.changed_at)
    }

    pub fn stats(&self) -> DbStats {
        *self.stats.borrow()
    }

    /// What `Q`'s table has done.
    pub fn query_stats<Q: Query<I>>(&self) -> QueryStats {
        let typed = self.tables.registered::<Q>();
        typed.map_or_else(QueryStats::default, |typed| typed.stats.get())
    }

    /// Record that the query running reads `range`.
    pub fn reads(&self, range: Range<u64>) {
        let mut frames = self.frames.borrow_mut();
        let Some(frame) = frames.last_mut() else {
            return;
        };
        if let Some(Dep::Bytes(last)) = frame.last_bytes.and_then(|at| frame.deps.get_mut(at))
            && range.start <= last.end
            && last.start <= range.end
        {
            last.start = last.start.min(range.start);
            last.end = last.end.max(range.end);
            return;
        }
        frame.last_bytes = Some(frame.deps.len());
        frame.deps.push(Dep::Bytes(range));
    }

    /// Record that the query running reads every range `reads` holds: a pure part's reads, made
    /// on another thread for this frame (D696).
    pub fn reads_all(&self, reads: ByteReads) {
        for range in reads.0.into_inner() {
            self.reads(range);
        }
    }

    /// How many computations of `Q` are running, this one included.
    pub fn running<Q: Query<I>>(&self) -> usize {
        let query = Some(TypeId::of::<Q>());
        (self.frames.borrow().iter())
            .filter(|frame| frame.query == query)
            .count()
    }

    /// Count a dependency the query graph forbids (a defect, never a fallback), with its evidence.
    pub fn defect(&self, what: std::fmt::Arguments<'_>) {
        r2il::refusal_evidence!("query-defect", "{what}");
        self.stats.borrow_mut().defects += 1;
    }

    /// Count a build its owners' statements moved, so it was built anew (D365).
    pub fn note_rebuilt(&self) {
        self.stats.borrow_mut().rebuilt += 1;
    }

    /// Count a resolved answer whose arity is not its settled row's (D694).
    pub fn note_arity_unwitnessed(&self) {
        self.stats.borrow_mut().arity_unwitnessed += 1;
    }

    /// Count a settled body A1's containment was checked on, whether it holds and whether the
    /// check was vacuous (D730, D768).
    pub fn note_arity_contained(&self, holds: bool, vacuous: bool) {
        let mut stats = self.stats.borrow_mut();
        stats.arity_contained += 1;
        stats.arity_uncontained += u64::from(!holds);
        stats.arity_vacuous += u64::from(vacuous);
    }

    /// Count a settled body A1 could not check, having no recovered skeleton (D768).
    pub(crate) fn note_arity_unchecked(&self) {
        self.stats.borrow_mut().arity_unchecked += 1;
    }

    /// Count a program-graph condensation's nodes entered and edges followed (D412).
    pub fn note_condensed(&self, visits: u64) {
        self.stats.borrow_mut().condensed += visits;
    }

    /// Count site fates `DirectSites` computed where the callers-first read had not (D354).
    pub fn note_site_fates_in_direct_sites(&self) {
        self.stats.borrow_mut().site_fates_in_direct_sites += 1;
    }

    /// Count site fates the callers-first read asked that no `DirectSites` joined (D354).
    pub fn note_site_fates_never_joined(&self, count: u64) {
        self.stats.borrow_mut().site_fates_never_joined += count;
    }

    /// Count site fates asked of a body a deep read had lifted first (D354).
    pub fn note_site_fates_relifted(&self) {
        self.stats.borrow_mut().site_fates_relifted += 1;
    }

    /// Add an ended request's frame builds and table seals (D403).
    pub fn note_request(&self, control: &crate::EngineExecutionControl) {
        let mut stats = self.stats.borrow_mut();
        stats.frames_built += control.frames_built();
        stats.static_prefixes += control.static_prefixes();
        stats.frame_walk_steps += control.frame_walk_steps();
        stats.frame_decision_steps += control.frame_decision_steps();
        stats.table_seals += control.table_seals();
        stats.relifted += control.relifts();
        stats.unwalked += control.unwalked();
    }

    /// Leave the request where it was stopped; `O(1)`, one load (D689). Called at every compute
    /// and inside the loops that read many bodies without one.
    pub fn poll(&self) {
        if self.inputs.stopped() {
            crate::Stopped::throw();
        }
    }

    /// The answer to `Q` at `key`, reused where nothing it read has moved.
    pub fn get<Q: Query<I>>(&self, key: &Q::Key) -> Result<Rc<Q::Value>, Cycle> {
        let typed = self.table::<Q>();
        self.wake(&typed, key);
        let held = typed.entries.borrow().contains_key(key);
        let (value, changed_at) = match held {
            true => typed.check(self, key)?,
            false => typed.execute(self, key)?,
        };
        // An answer not held has no entry to depend on: it tainted the asker or handed it its reads.
        if changed_at.is_some()
            && let Some(asked) = self.record_query::<Q>(key)
            && Q::RETENTION == Retention::Newest
            && let Some(frame) = self
                .frames
                .borrow_mut()
                .last_mut()
                .filter(|frame| frame.held)
            && let Some(entry) = typed.entries.borrow_mut().get_mut(key)
        {
            entry.pending += 1;
            frame.pending.push((TypeId::of::<Q>(), asked));
        }
        Ok(value)
    }

    fn forget(&self, entries: Pending) {
        self.tables.forget(entries);
    }

    fn settle(&self, pending: Pending, held: bool) {
        self.tables.settle(pending, held);
    }

    /// Record that the query running asked `Q` at `key`, once per frame: the key where first asked.
    fn record_query<Q: Query<I>>(&self, key: &Q::Key) -> Option<Rc<dyn Any>> {
        let mut frames = self.frames.borrow_mut();
        let frame = frames.last_mut()?;
        let asked = frame
            .asked
            .entry(TypeId::of::<Q>())
            .or_insert_with(|| Box::new(BTreeSet::<Q::Key>::new()))
            .downcast_mut::<BTreeSet<Q::Key>>()
            .expect("a query's asked keys are kept under its own type");
        if !asked.insert(key.clone()) {
            return None;
        }
        let key: Rc<dyn Any> = Rc::new(key.clone());
        frame.deps.push(Dep::Query {
            table: TypeId::of::<Q>(),
            key: Rc::clone(&key),
        });
        Some(key)
    }

    /// Whether `Q` has an entry at `key`, good or not; records nothing.
    pub fn holds<Q: Query<I>>(&self, key: &Q::Key) -> bool {
        let typed = self.table::<Q>();
        self.wake(&typed, key);
        typed.entries.borrow().contains_key(key)
    }

    /// `Q`'s answer at `key` where held and good; never computes, and records the answer's own dependencies, so no cycle closes.
    pub fn held<Q: Query<I>>(&self, key: &Q::Key) -> Result<Option<Rc<Q::Value>>, Cycle> {
        let typed = self.table::<Q>();
        self.wake(&typed, key);
        let Some((value, deps)) = typed.green(self, key)? else {
            return Ok(None);
        };
        // Deposits share one list, so each list is taken once per frame: its byte ranges join this
        // frame's, and its other reads are its own list's (doc/adr-memory-model.md, "D588 as built").
        if let Some(frame) = self.frames.borrow_mut().last_mut()
            && frame.taken.insert(deps.as_ptr())
        {
            let from = deps.partition_point(|dep| matches!(dep, Dep::Bytes(_)));
            frame.deps.extend(deps[..from].iter().cloned());
            if from < deps.len() {
                frame.deps.push(Dep::Held { deps, from });
            }
        }
        Ok(Some(value))
    }

    /// `Q`'s deposited answer at `key` where good, as [`Db::held`] reads it, and its entry released:
    /// a `Consumed` row's one reader takes it once. Never computes.
    pub fn take<Q: Query<I>>(&self, key: &Q::Key) -> Result<Option<Rc<Q::Value>>, Cycle> {
        debug_assert!(Q::RETENTION == Retention::Consumed);
        let taken = self.held::<Q>(key)?;
        let typed = self.table::<Q>();
        let mut entries = typed.entries.borrow_mut();
        let read = |entry: &Entry<Q::Value>| {
            let value = entry.value.as_ref();
            value
                .zip(taken.as_ref())
                .is_some_and(|(held, taken)| Rc::ptr_eq(held, taken))
        };
        if entries.get(key).is_some_and(read) {
            entries.remove(key);
        }
        Ok(taken)
    }

    /// Hold `value` at `key`, a row `P`'s running answer at `owner` derives, good while that answer
    /// is; a row that moves moves that answer too, though equal (D589, doc/adr-result-side.md).
    pub fn deposit_beside<Q: Query<I>, P: Query<I>>(
        &self,
        key: Q::Key,
        value: Q::Value,
        owner: &P::Key,
    ) {
        let typed = self.table::<Q>();
        let held = typed.entries.borrow().get(&key).and_then(|entry| {
            let held = entry.value.as_ref()?;
            Some(**held == value)
        });
        // A row derived once the request stopped may be partial: its owner is not held either.
        match self.frames.borrow_mut().last_mut() {
            Some(frame) if !frame.stopped && !self.inputs.stopped() => {
                frame.deposit_moved |= held != Some(true);
                frame.beside.push((TypeId::of::<Q>(), Rc::new(key.clone())));
            }
            _ => return,
        }
        let deps: Rc<[Dep]> = Rc::new([Dep::Query {
            table: TypeId::of::<P>(),
            key: Rc::new(owner.clone()),
        }]);
        let now = self.inputs.byte_revision();
        let entry = Entry {
            value: Some(Rc::new(value)),
            deps,
            verified_at: now,
            changed_at: now,
            read_by_held: false,
            pending: 0,
        };
        typed.entries.borrow_mut().insert(key, entry);
    }

    /// The dependencies `Q`'s entry at `key` stores in its own list; none where nothing is held.
    #[cfg(test)]
    fn stored<Q: Query<I>>(&self, key: &Q::Key) -> usize {
        let typed = self.table::<Q>();
        let entries = typed.entries.borrow();
        entries.get(key).map_or(0, |entry| entry.deps.len())
    }

    /// Whether the running computation has read some answer of `Q`: what it deposits then depends on it.
    pub fn has_read<Q: Query<I>>(&self) -> bool {
        let table = TypeId::of::<Q>();
        let frames = self.frames.borrow();
        let Some(frame) = frames.last() else {
            return false;
        };
        // Each shared list once: `O(reads reachable)`, never more than the lists spliced flat.
        let mut seen = BTreeSet::new();
        let mut lists = vec![frame.deps.as_slice()];
        while let Some(list) = lists.pop() {
            let read = |dep: &Dep| matches!(dep, Dep::Query { table: read, .. } if *read == table);
            if list.iter().any(read) {
                return true;
            }
            let held = list.iter().filter_map(|dep| match dep {
                Dep::Held { deps, from } => Some((deps, *from)),
                _ => None,
            });
            let unseen = held.filter(|(deps, _)| seen.insert(deps.as_ptr()));
            lists.extend(unseen.map(|(deps, from)| &deps[from..]));
        }
        false
    }

    /// Hold answers a computation found besides its own, depending on what it has read; each must equal a direct computation.
    pub fn deposit<Q: Query<I>>(&self, answers: impl IntoIterator<Item = (Q::Key, Q::Value)>) {
        let deps: Rc<[Dep]> = match self.frames.borrow().last() {
            Some(frame) if !frame.stopped && !self.inputs.stopped() => {
                coalesced(frame.deps.clone()).into()
            }
            _ => return,
        };
        let typed = self.table::<Q>();
        let now = self.inputs.byte_revision();
        let running = typed.running.borrow();
        let mut entries = typed.entries.borrow_mut();
        for (key, value) in answers {
            if running.contains(&key) {
                continue;
            }
            let (changed_at, read_by_held, pending) = match entries.get(&key) {
                Some(held) if held.verified_at == now && held.value.is_some() => continue,
                Some(held) if held.value.as_deref() == Some(&value) => {
                    (held.changed_at, held.read_by_held, held.pending)
                }
                held => (
                    now,
                    held.is_some_and(|held| held.read_by_held),
                    held.map_or(0, |held| held.pending),
                ),
            };
            entries.insert(
                key.clone(),
                Entry {
                    value: Some(Rc::new(value)),
                    deps: Rc::clone(&deps),
                    verified_at: now,
                    changed_at,
                    read_by_held,
                    pending,
                },
            );
            typed.bound(&mut entries, &key);
        }
    }

    /// Begin `Q` at `key` as asking would, run `gather` in its frame and set the row aside (D695)
    /// until it is resumed or dropped; `None` where `key` is held or running: `get` answers it.
    pub(crate) fn suspend<Q: Query<I>, T>(
        &self,
        key: &Q::Key,
        gather: impl FnOnce() -> T,
    ) -> Option<(Suspended<Q, I>, T)> {
        self.poll();
        let typed = self.table::<Q>();
        if typed.entries.borrow().contains_key(key)
            || !typed.running.borrow_mut().insert(key.clone())
        {
            return None;
        }
        self.frames.borrow_mut().push(Frame {
            held: Q::RETENTION != Retention::Newest,
            query: Some(TypeId::of::<Q>()),
            ..Frame::default()
        });
        let running = Running {
            db: self,
            table: TypeId::of::<Q>(),
            running: &typed.running,
            key: Some(key.clone()),
        };
        let gathered = gather();
        let frame = running.set_aside();
        typed.suspended.borrow_mut().insert(key.clone(), frame);
        let row = Suspended {
            tables: Rc::clone(&self.tables),
            key: Some(key.clone()),
        };
        Some((row, gathered))
    }

    /// Finish the suspended row at `key` with its pure part's value and byte ranges, held as
    /// `execute` holds an answer, through the same policy; a row the request stopped is not held.
    pub(crate) fn resume<Q: Query<I>>(
        &self,
        row: Suspended<Q, I>,
        value: Q::Value,
        reads: ByteReads,
    ) -> Rc<Q::Value> {
        let (typed, key, mut frame) = row.finish();
        typed.running.borrow_mut().remove(&key);
        (frame.deps).extend(reads.0.into_inner().into_iter().map(Dep::Bytes));
        typed.hold(self, &key, value, frame).0
    }

    /// [`Db::resume`] where `asked`, run in the row's frame (its asks the row's dependencies), says
    /// the pure part read what the database holds; else it is abandoned. Whether held (D696).
    pub(crate) fn resume_asking<Q: Query<I>>(
        &self,
        row: Suspended<Q, I>,
        value: Q::Value,
        reads: ByteReads,
        asked: impl FnOnce() -> bool,
    ) -> bool {
        let (typed, key, frame) = row.finish();
        self.frames.borrow_mut().push(frame);
        // Popped and its key released however `asked` ends; an unwound row is not held.
        let running = Running {
            db: self,
            table: TypeId::of::<Q>(),
            running: &typed.running,
            key: Some(key.clone()),
        };
        let same = asked();
        let mut frame = running.finish();
        if !same {
            self.forget(frame.beside);
            self.settle(frame.pending, false);
            return false;
        }
        (frame.deps).extend(reads.0.into_inner().into_iter().map(Dep::Bytes));
        typed.hold(self, &key, value, frame);
        true
    }

    /// Release `Q`'s newest answer as computing another would (`Retention::Newest`), so no later
    /// ask reuses it for having been asked last (D695).
    pub fn drop_newest<Q: Query<I>>(&self) {
        let typed = self.table::<Q>();
        let Some(previous) = typed.newest.borrow_mut().take() else {
            return;
        };
        let mut entries = typed.entries.borrow_mut();
        match entries.get_mut(&previous) {
            Some(entry) if entry.read_by_held || entry.pending > 0 => entry.value = None,
            Some(_) => {
                entries.remove(&previous);
            }
            None => {}
        }
    }

    /// Run `work` with `waker` finishing any suspended row asked before its turn, so a row reads
    /// alike whether it was finished or is still running elsewhere (D695).
    pub fn waking<T>(&self, waker: Waker<I>, work: impl FnOnce() -> T) -> T {
        struct Restore<'a, I: Inputs>(&'a Db<I>, Option<Waker<I>>);
        impl<I: Inputs> Drop for Restore<'_, I> {
            fn drop(&mut self) {
                *self.0.waker.borrow_mut() = self.1.take();
            }
        }
        let previous = self.waker.borrow_mut().replace(waker);
        let _restore = Restore(self, previous);
        work()
    }

    /// Finish the suspended row at `key` before anything reads `Q` there; a row no waker finishes
    /// is a defect, and asking it is then a cycle.
    fn wake<Q: Query<I>>(&self, typed: &Table<Q, I>, key: &Q::Key) {
        if !typed.suspended.borrow().contains_key(key) {
            return;
        }
        let waker = self.waker.borrow().clone();
        let woken = waker.is_some_and(|waker| waker(self, TypeId::of::<Q>(), key));
        if !woken || typed.suspended.borrow().contains_key(key) {
            self.defect(format_args!("{} {key:?} asked while suspended", Q::NAME));
        }
    }

    fn table<Q: Query<I>>(&self) -> Rc<Table<Q, I>> {
        self.tables.table::<Q>()
    }
}

/// The frame a running query records into, popped however `compute` ends.
struct Running<'a, I: Inputs + 'static, K: Ord + 'static> {
    db: &'a Db<I>,
    /// The query's table, whose entry at `key` an unwound answer leaves.
    table: TypeId,
    running: &'a RefCell<BTreeSet<K>>,
    key: Option<K>,
}

impl<I: Inputs + 'static, K: Ord + 'static> Running<'_, I, K> {
    /// The frame the query recorded into, popped.
    fn finish(mut self) -> Frame {
        if let Some(key) = self.key.take() {
            self.running.borrow_mut().remove(&key);
        }
        (self.db.frames.borrow_mut().pop()).expect("a running query pushed its frame")
    }

    /// The frame popped and set aside, its key still running until the row is finished (D695).
    fn set_aside(mut self) -> Frame {
        self.key.take();
        (self.db.frames.borrow_mut().pop()).expect("a running query pushed its frame")
    }
}

/// The byte ranges a suspended row's pure part reads, recorded as it reads them: its dependencies
/// at [`Db::resume`], as a frame records a row computed here (D695).
#[derive(Default)]
pub struct ByteReads(RefCell<Vec<Range<u64>>>);

impl ByteReads {
    /// Record `range`, widening the last one where they touch, as a frame does: a walk reads one
    /// window per instruction, mostly adjacent.
    pub fn record(&self, range: Range<u64>) {
        let mut ranges = self.0.borrow_mut();
        match ranges.last_mut() {
            Some(last) if range.start <= last.end && last.start <= range.end => {
                last.start = last.start.min(range.start);
                last.end = last.end.max(range.end);
            }
            _ => ranges.push(range),
        }
    }
}

/// The rows a suspended row's pure part took from a snapshot, by key, in the order it took them:
/// asked again in the row's frame at [`Db::resume_asking`], so they are its dependencies (D696).
pub struct Asks<K>(RefCell<Vec<K>>);

impl<K> Default for Asks<K> {
    fn default() -> Self {
        Self(RefCell::default())
    }
}

impl<K> Asks<K> {
    pub fn record(&self, key: K) {
        self.0.borrow_mut().push(key);
    }

    pub fn into_inner(self) -> Vec<K> {
        self.0.into_inner()
    }
}

impl<I: Inputs + 'static, K: Ord + 'static> Drop for Running<'_, I, K> {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        self.running.borrow_mut().remove(&key);
        // An unwound answer is not held: neither its entry nor a row beside it stays, and the
        // `Newest` entries it read wait on it no more.
        if let Some(mut frame) = self.db.frames.borrow_mut().pop() {
            frame.beside.push((self.table, Rc::new(key)));
            self.db.forget(frame.beside);
            self.db.settle(frame.pending, false);
        }
    }
}

/// The same dependencies with overlapping and adjacent byte ranges merged,
/// so checking an answer costs one test per region it read rather than one
/// per read. The queries asked keep their order.
fn coalesced(deps: Vec<Dep>) -> Vec<Dep> {
    let (mut ranges, queries): (Vec<Dep>, Vec<Dep>) = deps
        .into_iter()
        .partition(|dep| matches!(dep, Dep::Bytes(_)));
    let mut ranges = ranges
        .drain(..)
        .filter_map(|dep| match dep {
            Dep::Bytes(range) if range.start < range.end => Some(range),
            _ => None,
        })
        .collect::<Vec<_>>();
    ranges.sort_unstable_by_key(|range| (range.start, range.end));
    let mut merged: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match merged.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
    }
    merged.into_iter().map(Dep::Bytes).chain(queries).collect()
}

impl<Q: Query<I>, I: Inputs + 'static> Table<Q, I> {
    /// The held answer and its dependencies where none has moved, checked without computing this query.
    fn green(&self, db: &Db<I>, key: &Q::Key) -> Result<Option<Green<Q::Value>>, Cycle> {
        let now = db.inputs.byte_revision();
        let Some((value, deps, verified_at)) = self.entries.borrow().get(key).and_then(|entry| {
            let value = entry.value.as_ref().map(Rc::clone)?;
            Some((value, Rc::clone(&entry.deps), entry.verified_at))
        }) else {
            return Ok(None);
        };
        if verified_at != now {
            // The first dependency that moved or cycled decides; none is checked past it.
            let mut checked = deps.iter().map(|dep| dep.moved_since(db, verified_at));
            if checked
                .find(|moved| !matches!(moved, Ok(false)))
                .transpose()?
                .is_some()
            {
                return Ok(None);
            }
        }
        if let Some(entry) = self.entries.borrow_mut().get_mut(key) {
            entry.verified_at = now;
        }
        self.count(|stats| stats.reused += 1);
        db.stats.borrow_mut().reused += 1;
        Ok(Some((value, deps)))
    }

    fn count(&self, change: impl FnOnce(&mut QueryStats)) {
        let mut stats = self.stats.get();
        change(&mut stats);
        self.stats.set(stats);
    }

    /// `key` is now the newest answer of a query that holds only its newest: the one before loses
    /// its value, and its entry too unless a held answer read it. O(log n) per compute.
    fn bound(&self, entries: &mut BTreeMap<Q::Key, Entry<Q::Value>>, key: &Q::Key) {
        if Q::RETENTION != Retention::Newest {
            return;
        }
        let previous = self.newest.borrow_mut().replace(key.clone());
        let Some(previous) = previous.filter(|previous| previous != key) else {
            return;
        };
        match entries.get_mut(&previous) {
            Some(entry) if entry.read_by_held || entry.pending > 0 => entry.value = None,
            Some(_) => {
                entries.remove(&previous);
            }
            None => {}
        }
    }

    /// The held entry's `changed_at` where nothing it read has moved since it was verified; none where something has.
    fn fresh(&self, db: &Db<I>, key: &Q::Key) -> Result<Option<u64>, Cycle> {
        let now = db.inputs.byte_revision();
        let (verified_at, changed_at, deps) = {
            let entries = self.entries.borrow();
            let entry = entries.get(key).expect("checked only where held");
            (entry.verified_at, entry.changed_at, Rc::clone(&entry.deps))
        };
        if verified_at == now {
            return Ok(Some(changed_at));
        }
        // The first dependency that moved or cycled decides; none is checked past it.
        let mut checked = deps.iter().map(|dep| dep.moved_since(db, verified_at));
        if checked
            .find(|moved| !matches!(moved, Ok(false)))
            .transpose()?
            .is_some()
        {
            return Ok(None);
        }
        if let Some(entry) = self.entries.borrow_mut().get_mut(key) {
            entry.verified_at = now;
        }
        Ok(Some(changed_at))
    }

    /// Recheck the held answer at `key`, recomputing where something it read has moved or its value was dropped; its value and `changed_at`, none where it stopped.
    fn check(&self, db: &Db<I>, key: &Q::Key) -> Result<(Rc<Q::Value>, Option<u64>), Cycle> {
        let Some(changed_at) = self.fresh(db, key)? else {
            self.count(|stats| stats.recomputed += 1);
            return self.execute(db, key);
        };
        let value = self
            .entries
            .borrow()
            .get(key)
            .and_then(|entry| entry.value.clone());
        let Some(value) = value else {
            // Computed again from what it read before, the answer is the one dropped: it has not changed.
            let (value, held) = self.execute(db, key)?;
            let mut entries = self.entries.borrow_mut();
            if let Some(entry) = entries.get_mut(key).filter(|_| held.is_some()) {
                entry.changed_at = changed_at;
            }
            return Ok((value, held.map(|_| changed_at)));
        };
        self.count(|stats| stats.reused += 1);
        db.stats.borrow_mut().reused += 1;
        Ok((value, Some(changed_at)))
    }

    /// Run the query at `key` and hold its answer unless it stopped; its value and `changed_at`.
    fn execute(&self, db: &Db<I>, key: &Q::Key) -> Result<(Rc<Q::Value>, Option<u64>), Cycle> {
        db.poll();
        if !self.running.borrow_mut().insert(key.clone()) {
            return Err(Cycle {
                query: Q::NAME,
                key: Rc::new(key.clone()),
            });
        }
        db.frames.borrow_mut().push(Frame {
            held: Q::RETENTION != Retention::Newest,
            query: Some(TypeId::of::<Q>()),
            ..Frame::default()
        });
        let frame = Running {
            db,
            table: TypeId::of::<Q>(),
            running: &self.running,
            key: Some(key.clone()),
        };
        let value = Q::compute(db, key);
        Ok(self.hold(db, key, value, frame.finish()))
    }

    /// Hold `value`, computed at `key` in `frame`, unless it stopped or is not held: one policy for
    /// an answer computed here and a suspended row finished (D695); its value and `changed_at`.
    fn hold(
        &self,
        db: &Db<I>,
        key: &Q::Key,
        value: Q::Value,
        frame: Frame,
    ) -> (Rc<Q::Value>, Option<u64>) {
        let Frame {
            deps,
            stopped: tainted,
            mut pending,
            deposit_moved,
            beside,
            ..
        } = frame;
        let deps = coalesced(deps);
        self.count(|stats| stats.computed += 1);
        db.stats.borrow_mut().computed += 1;
        let mut entries = self.entries.borrow_mut();
        // The stop is sticky, so an answer that saw it sees it here; one done before it is exact (D689).
        let stopped = tainted || db.inputs.stopped();
        if stopped || Q::hold(&value) != Hold::Held {
            entries.remove(key);
            drop(entries);
            if stopped {
                db.forget(beside);
            }
            // A held asker reads what this read, so the entries wait on it; else none is held.
            if let Some(asker) = db.frames.borrow_mut().last_mut() {
                asker.stopped |= stopped;
                asker.deps.extend(deps);
                if asker.held {
                    asker.pending.append(&mut pending);
                }
            }
            db.settle(pending, false);
            return (Rc::new(value), None);
        }
        let now = db.inputs.byte_revision();
        let old = entries.remove(key);
        let read_by_held = old.as_ref().is_some_and(|old| old.read_by_held);
        let old_pending = old.as_ref().map_or(0, |old| old.pending);
        let (value, changed_at) = match old {
            Some(Entry {
                value: Some(old),
                changed_at,
                ..
            }) if *old == value && !deposit_moved => {
                db.stats.borrow_mut().backdated += 1;
                (old, changed_at)
            }
            _ => (Rc::new(value), now),
        };
        entries.insert(
            key.clone(),
            Entry {
                value: Some(Rc::clone(&value)),
                deps: deps.into(),
                verified_at: now,
                changed_at,
                read_by_held,
                pending: old_pending,
            },
        );
        self.bound(&mut entries, key);
        drop(entries);
        db.settle(pending, true);
        (value, Some(changed_at))
    }
}

impl<Q: Query<I>, I: Inputs + 'static> AnyTable<I> for Table<Q, I> {
    fn verify(&self, db: &Db<I>, key: &dyn Any) -> Result<Option<u64>, Cycle> {
        let key = key
            .downcast_ref::<Q::Key>()
            .expect("a dependency's key is its query's key type");
        if !self.entries.borrow().contains_key(key) {
            return Ok(None);
        }
        // A dropped value need not be recomputed to say its dependents are good.
        match self.fresh(db, key)? {
            Some(changed_at) => Ok(Some(changed_at)),
            None => self.execute(db, key).map(|(_, changed_at)| changed_at),
        }
    }

    fn settle(&self, key: &dyn Any, held: bool) {
        let key = key
            .downcast_ref::<Q::Key>()
            .expect("a pending key is its query's key type");
        let mut entries = self.entries.borrow_mut();
        let Some(entry) = entries.get_mut(key) else {
            return;
        };
        entry.pending = entry.pending.saturating_sub(1);
        entry.read_by_held |= held;
        // A dropped value nothing held read leaves no entry, as `bound` would have left none.
        if entry.pending == 0 && !entry.read_by_held && entry.value.is_none() {
            entries.remove(key);
        }
    }

    fn forget(&self, key: &dyn Any) {
        let key = key
            .downcast_ref::<Q::Key>()
            .expect("a forgotten key is its query's key type");
        self.entries.borrow_mut().remove(key);
    }

    fn into_any(self: Rc<Self>) -> Rc<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes with the revision each was last written at, and the request's stop.
    #[derive(Clone)]
    struct Memory {
        bytes: Vec<u8>,
        written: Vec<u64>,
        revision: u64,
        stop: std::cell::Cell<bool>,
    }

    impl Memory {
        fn new(bytes: Vec<u8>) -> Self {
            let written = vec![0; bytes.len()];
            Self {
                bytes,
                written,
                revision: 0,
                stop: std::cell::Cell::new(false),
            }
        }

        fn write(&mut self, at: usize, value: u8) {
            self.revision += 1;
            self.bytes[at] = value;
            self.written[at] = self.revision;
        }
    }

    impl Inputs for Memory {
        fn byte_revision(&self) -> u64 {
            self.revision
        }

        fn written_since(&self, revision: u64, range: &Range<u64>) -> bool {
            self.written[range.start as usize..range.end as usize]
                .iter()
                .any(|at| *at > revision)
        }

        fn stopped(&self) -> bool {
            self.stop.get()
        }
    }

    fn read(db: &Db<Memory>, range: Range<u64>) -> &[u8] {
        db.reads(range.clone());
        &db.inputs().bytes[range.start as usize..range.end as usize]
    }

    /// The sum of a range of bytes.
    struct Sum;
    impl Query<Memory> for Sum {
        type Key = (u64, u64);
        type Value = u64;
        const NAME: &'static str = "sum";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, &(start, end): &(u64, u64)) -> u64 {
            read(db, start..end).iter().map(|b| u64::from(*b)).sum()
        }
    }

    /// Whether the sum of a range is even: a value that often survives a
    /// write unchanged, so its dependents should not be recomputed.
    struct Even;
    impl Query<Memory> for Even {
        type Key = (u64, u64);
        type Value = bool;
        const NAME: &'static str = "even";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, key: &(u64, u64)) -> bool {
            db.get::<Sum>(key).expect("acyclic").is_multiple_of(2)
        }
    }

    /// The sum of the bytes up to `at`, built on any shorter prefix already held, depositing each prefix it passes.
    struct Prefix;
    impl Query<Memory> for Prefix {
        type Key = u64;
        type Value = u64;
        const NAME: &'static str = "prefix";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, &at: &u64) -> u64 {
            let held = |shorter| db.held::<Prefix>(&shorter).expect("never computes");
            let start = (0..at)
                .rev()
                .find_map(|shorter| Some((shorter + 1, *held(shorter)?)));
            let (from, mut sum) = start.unwrap_or((0, 0));
            let mut found = Vec::new();
            for index in from..=at {
                sum += u64::from(read(db, index..index + 1)[0]);
                found.push((index, sum));
            }
            found.pop();
            db.deposit::<Prefix>(found);
            sum
        }
    }

    /// A prefix sum deposited for one reader: taken once, then gone.
    struct Taken;
    impl Query<Memory> for Taken {
        type Key = u64;
        type Value = u64;
        const NAME: &'static str = "taken";
        const RETENTION: Retention = Retention::Consumed;
        fn compute(db: &Db<Memory>, &at: &u64) -> u64 {
            read(db, 0..at + 1).iter().map(|b| u64::from(*b)).sum()
        }
    }

    /// Deposits the prefix sum below `at` as a `Taken` row, then reads it as its one reader does.
    struct Reader;
    impl Query<Memory> for Reader {
        type Key = u64;
        type Value = Option<u64>;
        const NAME: &'static str = "reader";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, &at: &u64) -> Option<u64> {
            let taken = db.take::<Taken>(&at).expect("never computes");
            taken.map(|sum| *sum + 1)
        }
    }

    /// The sum of the first four bytes, depositing it beside itself as a `Taken` row.
    struct Owner;
    impl Query<Memory> for Owner {
        type Key = u64;
        type Value = u64;
        const NAME: &'static str = "owner";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, &at: &u64) -> u64 {
            let sum = read(db, 0..at + 1).iter().map(|b| u64::from(*b)).sum();
            db.deposit_beside::<Taken, Owner>(at, sum, &at);
            sum
        }
    }

    /// Whether the bytes up to `at` sum to an even number, depositing the sum beside itself.
    struct EvenOwner;
    impl Query<Memory> for EvenOwner {
        type Key = u64;
        type Value = bool;
        const NAME: &'static str = "even owner";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, &at: &u64) -> bool {
            let sum: u64 = read(db, 0..at + 1).iter().map(|b| u64::from(*b)).sum();
            db.deposit_beside::<Taken, EvenOwner>(at, sum, &at);
            sum.is_multiple_of(2)
        }
    }

    /// The row `EvenOwner` deposits, taken through its owner.
    struct EvenReader;
    impl Query<Memory> for EvenReader {
        type Key = u64;
        type Value = Option<u64>;
        const NAME: &'static str = "even reader";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, &at: &u64) -> Option<u64> {
            db.get::<EvenOwner>(&at).expect("acyclic");
            db.take::<Taken>(&at)
                .expect("never computes")
                .map(|sum| *sum)
        }
    }

    #[test]
    fn a_deposit_that_moves_moves_its_owner_though_the_owner_is_equal() {
        let mut db = Db::new(Memory::new((1..=16).collect()));
        assert_eq!(*db.get::<EvenReader>(&3).unwrap(), Some(10));
        // 10 to 12: the owner's answer stays even, the deposited sum moves.
        db.inputs_mut().write(1, 4);
        let fresh = Db::new(db.inputs().clone());
        assert_eq!(*fresh.get::<EvenReader>(&3).unwrap(), Some(12));
        assert_eq!(*db.get::<EvenReader>(&3).unwrap(), Some(12));
    }

    #[test]
    fn a_consumed_row_is_released_once_its_reader_takes_it() {
        let mut db = Db::new(Memory::new((1..=16).collect()));
        assert_eq!(*db.get::<Owner>(&3).unwrap(), 10);
        // The row stores one read, its owner's answer, never a copy of the owner's reads.
        assert_eq!(db.stored::<Taken>(&3), 1);
        assert!(db.holds::<Taken>(&3));
        // The reader takes the row and depends on what it read; the entry is gone.
        assert_eq!(*db.get::<Reader>(&3).unwrap(), Some(11));
        assert!(!db.holds::<Taken>(&3));
        assert_eq!(db.take::<Taken>(&3).unwrap(), None);
        // A write below moves the owner the reader read through, which deposits the row anew.
        db.inputs_mut().write(2, 100);
        assert_eq!(*db.get::<Reader>(&3).unwrap(), Some(1 + 2 + 100 + 4 + 1));
        assert!(!db.holds::<Taken>(&3));
    }

    /// `Sum` at (0, 2) suspended, then asked through `Even` before it resumes: with a waker the
    /// asker reads the finished row, as if held before it asked; without one, `Sum` is asked.
    fn asked_while_suspended(wakes: bool) -> (Result<bool, Cycle>, DbStats) {
        let db = Db::new(Memory::new((1..=16).collect()));
        let gathered = db.suspend::<Sum, _>(&(0, 2), || read(&db, 0..2).to_vec());
        let (row, gathered) = gathered.expect("nothing held");
        let sum = gathered.iter().map(|b| u64::from(*b)).sum::<u64>();
        let row = Rc::new(RefCell::new(Some(row)));
        let waiting = Rc::clone(&row);
        let waker: Waker<Memory> = Rc::new(move |db, query, key| {
            let key = key
                .downcast_ref::<(u64, u64)>()
                .filter(|_| query == TypeId::of::<Sum>());
            let row = key.and_then(|_| waiting.borrow_mut().take());
            row.is_some_and(|row| *db.resume(row, sum, ByteReads::default()) == 3)
        });
        let even = match wakes {
            true => db.waking(waker, || db.get::<Even>(&(0, 2)).map(|even| *even)),
            false => db.get::<Sum>(&(0, 2)).map(|sum| sum.is_multiple_of(2)),
        };
        // Dropped unfinished, the row is abandoned.
        drop(row);
        (even, db.stats())
    }

    /// A row whose pure part read apart is held only where what it read is what the database
    /// holds, asked again in its frame, which makes the asks its dependencies (D696).
    #[test]
    fn a_row_resumed_asking_depends_on_its_asks_and_is_dropped_where_they_differ() {
        let mut db = Db::new(Memory::new((1..=16).collect()));
        let (row, ()) = db.suspend::<Even, _>(&(0, 2), || ()).expect("nothing held");
        let asked = || *db.get::<Sum>(&(0, 2)).expect("acyclic") == 3;
        assert!(db.resume_asking(row, false, ByteReads::default(), asked));
        assert_eq!(
            db.held::<Even>(&(0, 2)).unwrap().map(|even| *even),
            Some(false)
        );
        // The ask is the row's dependency: a write under `Sum` moves `Even`.
        db.inputs_mut().write(1, 3);
        assert!(*db.get::<Even>(&(0, 2)).unwrap());
        // A read that differs is dropped: nothing held, nothing running, and asking computes it.
        let (row, ()) = db.suspend::<Even, _>(&(2, 4), || ()).expect("nothing held");
        assert!(!db.resume_asking(row, true, ByteReads::default(), || false));
        assert!(!db.holds::<Even>(&(2, 4)));
        assert!(!*db.get::<Even>(&(2, 4)).unwrap());
        // A row dropped unfinished, however its batch ends, is abandoned: asking computes it.
        let (row, ()) = db.suspend::<Even, _>(&(4, 6), || ()).expect("nothing held");
        drop(row);
        assert!(!db.holds::<Even>(&(4, 6)));
        assert!(!*db.get::<Even>(&(4, 6)).unwrap());
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _row = db.suspend::<Even, _>(&(6, 8), || ()).expect("nothing held");
            panic!("the batch unwinds");
        }));
        assert!(caught.is_err());
        assert!(!*db.get::<Even>(&(6, 8)).unwrap());
        assert_eq!(db.stats().defects, 0);
    }

    #[test]
    fn a_row_asked_while_suspended_is_finished_first() {
        let (even, stats) = asked_while_suspended(true);
        assert_eq!(even, Ok(false));
        // Computed once (finished, then `Even`), the asker's read a reuse; no defect.
        assert_eq!((stats.computed, stats.reused, stats.defects), (2, 1, 0));
        // With no waker it is a defect, and the ask a cycle.
        let (sum, stats) = asked_while_suspended(false);
        assert!(sum.is_err());
        assert_eq!((stats.computed, stats.defects), (0, 1));
    }

    #[test]
    fn a_held_or_deposited_answer_equals_a_computed_one() {
        let mut db = Db::new(Memory::new((1..=16).collect()));
        assert_eq!(*db.get::<Prefix>(&9).unwrap(), 55);
        // Nothing held at 3 was computed, only deposited, and a miss records nothing.
        assert_eq!(db.held::<Prefix>(&3).unwrap().map(|sum| *sum), Some(10));
        assert_eq!(db.held::<Prefix>(&12).unwrap(), None);
        let computed = db.stats().computed;
        assert_eq!(*db.get::<Prefix>(&12).unwrap(), 91);
        assert_eq!(db.stats().computed, computed + 1);
        // A write below a deposit invalidates it, and the answers stay a fresh open's.
        db.inputs_mut().write(2, 100);
        assert_eq!(db.held::<Prefix>(&3).unwrap(), None);
        let fresh = Db::new(db.inputs().clone());
        for at in [3, 9, 12] {
            assert_eq!(
                *db.get::<Prefix>(&at).unwrap(),
                *fresh.get::<Prefix>(&at).unwrap()
            );
        }
    }

    /// The sum of the bytes up to `at`, read through the held answer just below it, as forwarding
    /// reads each held component below it: the held lists nest one deep per step.
    struct Chain;
    impl Query<Memory> for Chain {
        type Key = u64;
        type Value = u64;
        const NAME: &'static str = "chain";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, &at: &u64) -> u64 {
            let byte = *db.get::<Sum>(&(at, at + 1)).expect("acyclic");
            let below = at.checked_sub(1).map(|below| {
                let held = db.held::<Chain>(&below).expect("never computes");
                held.map_or_else(
                    || *db.get::<Sum>(&(0, below + 1)).expect("acyclic"),
                    |sum| *sum,
                )
            });
            byte + below.unwrap_or(0)
        }
    }

    #[test]
    fn a_held_answer_read_is_shared_not_copied_and_still_moves_its_reader() {
        let mut db = Db::new(Memory::new(vec![1; 64]));
        for at in 0..64 {
            assert_eq!(*db.get::<Chain>(&at).unwrap(), at + 1);
        }
        // Its own sum, and the list below it shared: the 63 sums below are not copied in (D588).
        assert_eq!(db.stored::<Chain>(&63), 2);
        // A write to the first byte reaches the last answer through every nested list.
        db.inputs_mut().write(0, 5);
        let fresh = Db::new(db.inputs().clone());
        assert_eq!(*db.get::<Chain>(&63).unwrap(), 68);
        assert_eq!(
            *db.get::<Chain>(&63).unwrap(),
            *fresh.get::<Chain>(&63).unwrap()
        );
        // A write no list reads leaves every answer good.
        assert_eq!(*db.get::<Chain>(&62).unwrap(), 67);
        let computed = db.stats().computed;
        db.inputs_mut().write(63, 1);
        assert_eq!(*db.get::<Chain>(&62).unwrap(), 67);
        assert_eq!(db.stats().computed, computed);
    }

    /// A byte, where reading 0xff is where the request is stopped, as a signal lands mid-answer.
    struct Halting;
    impl Query<Memory> for Halting {
        type Key = u64;
        type Value = u8;
        const NAME: &'static str = "halting";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, &at: &u64) -> u8 {
            let byte = read(db, at..at + 1)[0];
            if byte == 0xff {
                db.inputs().stop.set(true);
            }
            byte
        }
        fn hold(value: &u8) -> Hold {
            match value {
                0xfe => Hold::Transient,
                _ => Hold::Held,
            }
        }
    }

    /// Twice a halting byte, holding at most one answer.
    struct Doubled;
    impl Query<Memory> for Doubled {
        type Key = u64;
        type Value = u16;
        const NAME: &'static str = "doubled";
        const RETENTION: Retention = Retention::Newest;
        fn compute(db: &Db<Memory>, at: &u64) -> u16 {
            u16::from(*db.get::<Halting>(at).expect("acyclic")) * 2
        }
    }

    #[test]
    fn a_stopped_answer_is_held_by_neither_it_nor_what_read_it() {
        let mut bytes = vec![1; 16];
        bytes[3] = 0xff;
        let db = Db::new(Memory::new(bytes));
        assert_eq!(*db.get::<Doubled>(&3).unwrap(), 0x1fe);
        db.inputs().stop.set(false);
        let computed = db.stats().computed;
        assert_eq!(*db.get::<Doubled>(&3).unwrap(), 0x1fe);
        db.inputs().stop.set(false);
        assert_eq!(db.stats().computed, computed + 2, "both are computed again");
        // Holding the newest, a second key drops the first.
        assert_eq!(*db.get::<Doubled>(&4).unwrap(), 2);
        assert_eq!(*db.get::<Doubled>(&5).unwrap(), 2);
        let computed = db.stats().computed;
        assert_eq!(*db.get::<Doubled>(&4).unwrap(), 2);
        assert_eq!(
            db.stats().computed,
            computed + 1,
            "the dropped answer is computed again"
        );
    }

    /// A sum read before a stop, a byte that stops the request, a sum read after it; depositing a
    /// sum on each side of the stop, both as found rows and as rows beside its own answer.
    struct Interrupted;
    impl Query<Memory> for Interrupted {
        type Key = u64;
        type Value = u64;
        const NAME: &'static str = "interrupted";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, &at: &u64) -> u64 {
            let before = *db.get::<Sum>(&(0, 2)).expect("acyclic");
            db.deposit::<Sum>([((8, 9), 1)]);
            db.deposit_beside::<Sum, Interrupted>((9, 10), 1, &at);
            let byte = *db.get::<Halting>(&at).expect("acyclic");
            db.deposit::<Sum>([((10, 11), 1)]);
            db.deposit_beside::<Sum, Interrupted>((11, 12), 1, &at);
            before + u64::from(byte) + *db.get::<Sum>(&(4, 6)).expect("acyclic")
        }
    }

    #[test]
    fn a_stop_holds_nothing_finished_after_it_and_keeps_what_finished_before() {
        let mut bytes = vec![1; 16];
        bytes[3] = 0xff;
        let db = Db::new(Memory::new(bytes.clone()));
        let interrupted = |at| crate::Stopped::caught(|| db.get::<Interrupted>(&at).map(|v| *v));
        assert!(
            matches!(interrupted(3), Err(crate::Stopped)),
            "the stop unwinds"
        );
        // What finished before the stop is exact and held; nothing after it is, nor what read it.
        assert!(db.holds::<Sum>(&(0, 2)));
        assert!(db.holds::<Sum>(&(8, 9)));
        assert!(
            !db.holds::<Sum>(&(9, 10)),
            "a row beside the unwound answer goes with it"
        );
        assert!(!db.holds::<Sum>(&(4, 6)), "never computed");
        assert!(!db.holds::<Sum>(&(10, 11)), "deposited after the stop");
        assert!(
            !db.holds::<Sum>(&(11, 12)),
            "deposited beside after the stop"
        );
        assert!(!db.holds::<Halting>(&3));
        assert!(!db.holds::<Interrupted>(&3));
        // Asked again, it runs again rather than meeting itself as a cycle.
        db.inputs().stop.set(false);
        assert!(matches!(interrupted(3), Err(crate::Stopped)));
        // The next request reuses what was held, and every answer equals a fresh database's.
        db.inputs().stop.set(false);
        let reused = db.query_stats::<Sum>().reused;
        assert_eq!(interrupted(4).unwrap(), Ok(2 + 1 + 2));
        assert_eq!(
            db.query_stats::<Sum>().reused,
            reused + 1,
            "(0, 2) was reused"
        );
        assert!(db.holds::<Interrupted>(&4) && db.holds::<Sum>(&(10, 11)));
        let fresh = Db::new(Memory::new(bytes));
        assert_eq!(
            *db.get::<Interrupted>(&4).unwrap(),
            *fresh.get::<Interrupted>(&4).unwrap()
        );
        assert_eq!(
            *db.get::<Sum>(&(4, 6)).unwrap(),
            *fresh.get::<Sum>(&(4, 6)).unwrap()
        );
    }

    /// A doubled byte, then a byte that may stop the request, then a sum: held.
    struct Stalled;
    impl Query<Memory> for Stalled {
        type Key = u64;
        type Value = u64;
        const NAME: &'static str = "stalled";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, &at: &u64) -> u64 {
            let doubled = u64::from(*db.get::<Doubled>(&at).expect("acyclic"));
            let byte = u64::from(*db.get::<Halting>(&(at + 1)).expect("acyclic"));
            doubled + byte + *db.get::<Sum>(&(0, 1)).expect("acyclic")
        }
    }

    #[test]
    fn a_newest_answer_an_unwound_answer_read_is_released() {
        let mut bytes = vec![1; 16];
        bytes[10] = 0xff;
        let db = Db::new(Memory::new(bytes));
        let stalled = crate::Stopped::caught(|| db.get::<Stalled>(&9).map(|v| *v));
        assert!(matches!(stalled, Err(crate::Stopped)));
        assert!(db.holds::<Doubled>(&9), "the newest is held");
        db.inputs().stop.set(false);
        // A newer answer drops it, and no reader waits on it: its entry goes too.
        assert_eq!(*db.get::<Doubled>(&2).unwrap(), 2);
        assert!(
            !db.holds::<Doubled>(&9),
            "the unwound reader left it pending"
        );
    }

    /// A byte, with the next byte deposited beside it as a row; then a byte that may stop the
    /// request, read after the deposit.
    struct Haltable;
    impl Query<Memory> for Haltable {
        type Key = u64;
        type Value = u8;
        const NAME: &'static str = "haltable";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, &at: &u64) -> u8 {
            let byte = read(db, at..at + 1)[0];
            let row = read(db, at + 1..at + 2)[0];
            db.deposit_beside::<Row, Haltable>(at, row, &at);
            db.get::<Halting>(&(at + 2)).expect("acyclic");
            db.poll();
            byte
        }
    }

    /// The row `Haltable` deposits beside its answer, taken once.
    struct Row;
    impl Query<Memory> for Row {
        type Key = u64;
        type Value = u8;
        const NAME: &'static str = "row";
        const RETENTION: Retention = Retention::Consumed;
        fn compute(db: &Db<Memory>, &at: &u64) -> u8 {
            read(db, at + 1..at + 2)[0]
        }
    }

    /// The row `Haltable` deposited, read through its owner.
    struct Taker;
    impl Query<Memory> for Taker {
        type Key = u64;
        type Value = u8;
        const NAME: &'static str = "taker";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, &at: &u64) -> u8 {
            db.get::<Haltable>(&at).expect("acyclic");
            db.take::<Row>(&at).expect("acyclic").map_or(0, |row| *row)
        }
    }

    /// A row deposited beside an answer that then unwound goes with it: kept, it made the owner's
    /// next computation find its row unmoved and backdate, so what took the old row stayed good.
    #[test]
    fn a_row_beside_an_unwound_answer_is_not_held() {
        let mut db = Db::new(Memory::new(vec![1; 16]));
        assert_eq!(*db.get::<Taker>(&0).unwrap(), 1);
        db.inputs_mut().write(1, 5);
        db.inputs_mut().write(2, 0xff);
        let stopped = crate::Stopped::caught(|| db.get::<Taker>(&0).map(|v| *v));
        assert!(matches!(stopped, Err(crate::Stopped)));
        assert!(!db.holds::<Row>(&0) && !db.holds::<Haltable>(&0));
        db.inputs_mut().write(2, 1);
        db.inputs().stop.set(false);
        let fresh = Db::new(db.inputs().clone());
        assert_eq!(
            *db.get::<Taker>(&0).unwrap(),
            *fresh.get::<Taker>(&0).unwrap()
        );
    }

    /// Twice a doubled byte, holding every answer though what it reads may be dropped.
    struct Quadrupled;
    impl Query<Memory> for Quadrupled {
        type Key = u64;
        type Value = u16;
        const NAME: &'static str = "quadrupled";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, at: &u64) -> u16 {
            *db.get::<Doubled>(at).expect("acyclic") * 2
        }
    }

    #[test]
    fn a_transient_answer_hands_its_reads_to_a_held_asker() {
        let mut bytes = vec![1; 16];
        bytes[6] = 0xfe;
        let mut db = Db::new(Memory::new(bytes));
        assert_eq!(*db.get::<Doubled>(&6).unwrap(), 0x1fc);
        let computed = db.stats().computed;
        assert_eq!(*db.get::<Doubled>(&6).unwrap(), 0x1fc);
        assert_eq!(db.stats().computed, computed, "the asker is held");
        db.inputs_mut().write(6, 2);
        assert_eq!(*db.get::<Doubled>(&6).unwrap(), 4, "it read the byte");
    }

    #[test]
    fn a_dropped_value_keeps_its_reads_for_what_read_it() {
        let mut db = Db::new(Memory::new(vec![1; 16]));
        assert_eq!(*db.get::<Quadrupled>(&7).unwrap(), 4);
        // Doubled holds one value, so this drops the one Quadrupled read.
        assert_eq!(*db.get::<Doubled>(&8).unwrap(), 2);
        db.inputs_mut().write(12, 3);
        let computed = db.stats().computed;
        assert_eq!(*db.get::<Quadrupled>(&7).unwrap(), 4);
        assert_eq!(
            db.stats().computed,
            computed,
            "a write it never read recomputes nothing"
        );
        // Refilling the dropped value from unmoved reads leaves what read it good.
        assert_eq!(*db.get::<Doubled>(&7).unwrap(), 2);
        let computed = db.stats().computed;
        assert_eq!(*db.get::<Quadrupled>(&7).unwrap(), 4);
        assert_eq!(db.stats().computed, computed);
        db.inputs_mut().write(7, 5);
        assert_eq!(*db.get::<Quadrupled>(&7).unwrap(), 20);
    }

    /// A newest-only answer nothing held read leaves no entry once dropped; one a held answer read
    /// keeps its entry, so the held answer stays good after a write it never read.
    #[test]
    fn a_dropped_value_keeps_an_entry_only_where_a_held_answer_read_it() {
        let db = Db::new(Memory::new(vec![1; 16]));
        assert_eq!(*db.get::<Doubled>(&4).unwrap(), 2);
        assert_eq!(*db.get::<Doubled>(&5).unwrap(), 2);
        assert_eq!(db.changed_at::<Doubled>(&4), None, "nothing held read it");
        assert_eq!(*db.get::<Quadrupled>(&7).unwrap(), 4);
        assert_eq!(*db.get::<Doubled>(&8).unwrap(), 2);
        assert!(db.changed_at::<Doubled>(&7).is_some(), "Quadrupled read it");
    }

    /// A held query whose every answer is transient, reading a doubled byte, and at an odd key a
    /// quadrupled one, which is held, beneath it.
    struct Unheld;
    impl Query<Memory> for Unheld {
        type Key = u64;
        type Value = u16;
        const NAME: &'static str = "unheld";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, at: &u64) -> u16 {
            let doubled = *db.get::<Doubled>(at).expect("acyclic");
            match at % 2 {
                1 => *db.get::<Quadrupled>(at).expect("acyclic"),
                _ => doubled,
            }
        }
        fn hold(_: &u16) -> Hold {
            Hold::Transient
        }
    }

    /// What a held query read keeps its entry only where the answer is held, its own or one beneath.
    #[test]
    fn an_answer_held_by_nothing_keeps_no_entry_it_read() {
        let db = Db::new(Memory::new(vec![1; 16]));
        assert_eq!(*db.get::<Unheld>(&6).unwrap(), 2);
        assert_eq!(*db.get::<Unheld>(&7).unwrap(), 4);
        assert_eq!(*db.get::<Doubled>(&8).unwrap(), 2);
        assert_eq!(db.changed_at::<Doubled>(&6), None, "nothing held read it");
        assert!(db.changed_at::<Doubled>(&7).is_some(), "Quadrupled read it");
    }

    /// A query whose dependencies depend on the bytes: the byte at `at` names
    /// how many of the bytes after it to sum, and whether that sum is even
    /// picks one of two ranges to report.
    struct Pointer;
    impl Query<Memory> for Pointer {
        type Key = u64;
        type Value = u64;
        const NAME: &'static str = "pointer";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, &at: &u64) -> u64 {
            let len = u64::from(read(db, at..at + 1)[0] % 4);
            let end = (at + 1 + len).min(16);
            if *db.get::<Even>(&(at + 1, end)).expect("acyclic") {
                *db.get::<Sum>(&(0, 4)).expect("acyclic")
            } else {
                *db.get::<Sum>(&(12, 16)).expect("acyclic")
            }
        }
    }

    /// A query that asks for itself.
    struct Loop;
    impl Query<Memory> for Loop {
        type Key = u64;
        type Value = Result<u64, Cycle>;
        const NAME: &'static str = "loop";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, key: &u64) -> Result<u64, Cycle> {
            db.get::<Loop>(key).and_then(|inner| inner.as_ref().clone())
        }
    }

    /// A sum read one byte at a time past the half `Sum` answers, which it asks twice.
    struct Bytewise;
    impl Query<Memory> for Bytewise {
        type Key = (u64, u64);
        type Value = u64;
        const NAME: &'static str = "bytewise";
        const RETENTION: Retention = Retention::Held;
        fn compute(db: &Db<Memory>, &(start, end): &(u64, u64)) -> u64 {
            let half = start + (end - start) / 2;
            let first = *db.get::<Sum>(&(start, half)).expect("acyclic");
            assert_eq!(*db.get::<Sum>(&(start, half)).expect("acyclic"), first);
            let rest = (half..end).map(|at| u64::from(read(db, at..at + 1)[0]));
            first + rest.sum::<u64>()
        }
    }

    /// Adjacent reads widen one recorded range and a query asked twice is recorded once;
    /// every byte either covers still invalidates the answer.
    #[test]
    fn merged_reads_and_repeated_asks_still_track_every_byte() {
        let mut db = Db::new(Memory::new((0..16).collect()));
        assert_eq!(*db.get::<Bytewise>(&(0, 8)).unwrap(), 28);
        db.inputs_mut().write(12, 0);
        assert_eq!(*db.get::<Bytewise>(&(0, 8)).unwrap(), 28);
        assert_eq!(
            db.stats().computed,
            2,
            "a write past the range moves nothing"
        );
        db.inputs_mut().write(7, 0);
        assert_eq!(*db.get::<Bytewise>(&(0, 8)).unwrap(), 21);
        db.inputs_mut().write(4, 0);
        assert_eq!(*db.get::<Bytewise>(&(0, 8)).unwrap(), 17);
        db.inputs_mut().write(1, 0);
        assert_eq!(*db.get::<Bytewise>(&(0, 8)).unwrap(), 16);
    }

    #[test]
    fn an_answer_is_reused_until_a_byte_it_read_is_written() {
        let mut db = Db::new(Memory::new((0..16).collect()));
        assert_eq!(*db.get::<Sum>(&(0, 4)).unwrap(), 6);
        assert_eq!(*db.get::<Sum>(&(0, 4)).unwrap(), 6);
        assert_eq!(db.stats().computed, 1);
        db.inputs_mut().write(10, 0);
        assert_eq!(*db.get::<Sum>(&(0, 4)).unwrap(), 6);
        assert_eq!(db.stats().computed, 1, "a write elsewhere moves nothing");
        db.inputs_mut().write(2, 0);
        assert_eq!(*db.get::<Sum>(&(0, 4)).unwrap(), 4);
        assert_eq!(db.stats().computed, 2);
    }

    #[test]
    fn an_unchanged_value_leaves_what_depends_on_it_good() {
        let mut db = Db::new(Memory::new((0..16).collect()));
        assert!(*db.get::<Even>(&(0, 4)).unwrap());
        // 0+1+2+3 = 6, and 0+1+4+3 = 8: the sum changes, its parity does not.
        db.inputs_mut().write(2, 4);
        let before = db.stats();
        assert!(*db.get::<Even>(&(0, 4)).unwrap());
        let after = db.stats();
        assert_eq!(
            after.computed - before.computed,
            2,
            "the sum, then the parity"
        );
        assert_eq!(
            after.backdated - before.backdated,
            1,
            "the parity is unchanged"
        );
        db.inputs_mut().write(2, 5);
        assert!(!*db.get::<Even>(&(0, 4)).unwrap());
    }

    #[test]
    fn a_query_that_asks_for_itself_is_a_cycle() {
        let db = Db::new(Memory::new(vec![0; 16]));
        let answer = db.get::<Loop>(&7).unwrap();
        assert_eq!(
            *answer,
            Err(Cycle {
                query: "loop",
                key: Rc::new(7u64)
            })
        );
        // The failed run left nothing running, so the next question is asked afresh.
        assert!(db.get::<Sum>(&(0, 1)).is_ok());
    }

    /// One step of a session.
    #[derive(Debug, Clone)]
    enum Step {
        Write(usize, u8),
        Ask(u64),
    }

    fn steps() -> impl proptest::strategy::Strategy<Value = Vec<Step>> {
        use proptest::prelude::*;
        proptest::collection::vec(
            prop_oneof![
                (0usize..16, any::<u8>()).prop_map(|(at, value)| Step::Write(at, value)),
                (0u64..12).prop_map(Step::Ask),
            ],
            1..60,
        )
    }

    proptest::proptest! {
        /// The exit the ADR sets for Q: any interleaving of writes and
        /// questions answers exactly as a database opened fresh on the bytes
        /// as they stand.
        #[test]
        fn a_session_answers_as_a_fresh_open(
            start in proptest::collection::vec(proptest::prelude::any::<u8>(), 16),
            steps in steps(),
        ) {
            let mut db = Db::new(Memory::new(start));
            for step in steps {
                match step {
                    Step::Write(at, value) => db.inputs_mut().write(at, value),
                    Step::Ask(at) => {
                        let fresh = Db::new(db.inputs().clone());
                        proptest::prop_assert_eq!(
                            *db.get::<Pointer>(&at).unwrap(),
                            *fresh.get::<Pointer>(&at).unwrap()
                        );
                        // Prefixes peek and deposit, so what each depends on follows the order asked; the value does not.
                        proptest::prop_assert_eq!(
                            *db.get::<Prefix>(&at).unwrap(),
                            *fresh.get::<Prefix>(&at).unwrap()
                        );
                    }
                }
            }
        }
    }
}
