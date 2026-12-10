//! The tables a survey's dispatch round asks, read ahead on the pool or left to the round
//! (doc/adr-cold-closure.md, "D696 and D717 as built").

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::analysis::{DispatchTables, LaterTables, Shared};
use super::returns::{Asks, BodyWalk};
use super::snapshot::{Answers, Gathered, Ran, Read, Snapshot, Tables, Walks};
use super::{HaltingStubs, ProgramInputs, Source, View};
use crate::discovery::Return;
use crate::query::db::{Db, Suspended};

/// A body's key: its entry and whether it is walked in Thumb.
type Node = (u64, bool);

/// One row read ahead: a body's first round of tables, or its later rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    First(Node),
    Later(Node),
}

/// A cold worker's table reads per batch, sized against D696's 0.13 s specification load (one read
/// costs 2 to 4 ms); a worker's decoder now costs about 60 us, the size kept until retuned (D719).
const READS_PER_WORKER: usize = 52;

/// One task of a batch: a run of first reads, by its place, or one later read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Batch {
    Firsts(usize),
    Later(Node),
}

/// What one dispatch round's reads ahead share: the batch's snapshot tables, the walk's facts, the
/// survey's answers by `ComesBack`'s key and the returns the round begins from.
pub(super) struct Ahead<'a, 'p, S> {
    pub(super) tables: &'a Tables<'p, S>,
    pub(super) walks: &'a Walks<'p>,
    pub(super) answers: &'a BTreeMap<Node, Return>,
    pub(super) returning: &'a BTreeSet<u64>,
    pub(super) apart: crate::pool::Apart,
}

/// What the database thread gathered for one row's read, in its frame. `Send`.
struct Task<'a> {
    key: Key,
    parts: crate::native::TargetParts<'a>,
    profile: r2sleigh_lift::TrustedSleighProfile,
    /// The body's first round, for a later read.
    first: Option<Shared<crate::native::Tables>>,
    /// The body's walk, where the round follows its first round's arms before it asks the later
    /// rounds: the read is taken only where that walk reaches a dispatch the first did not see.
    probe: Option<BodyWalk>,
}

/// What a worker's read came to.
enum Taken {
    Tables(Box<(crate::native::Tables, Read)>),
    /// The probe's walk reaches no dispatch its first round did not see: the round asks no later read.
    Unasked,
    /// No decoder on the worker, or a question the snapshot does not answer: the round reads it.
    Here,
    Stopped,
}

/// One row a batch holds suspended while its read runs; dropped unfinished, it is abandoned.
enum Row<S: Source + Sync + 'static> {
    First(Suspended<DispatchTables, ProgramInputs<S>>),
    Later(Suspended<LaterTables, ProgramInputs<S>>),
}

/// The batch's suspended rows by key, each abandoned where the batch ends without its finish.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        cache_outside_query_database,
        reason = "one batch's suspended rows, no program fact"
    )
)]
type Rows<S> = RefCell<BTreeMap<Key, Row<S>>>;

impl<S: Source + Sync + 'static> Ahead<'_, '_, S> {
    /// The round's table reads on the first workers where they repay their loads (`Pool::spread`),
    /// a later read where a probe of the walk reaches a new dispatch; `O(rows)` (D696).
    pub(super) fn read(&self, db: &Db<ProgramInputs<S>>, asked: BTreeMap<Node, (Asks, &BodyWalk)>) {
        use crate::pool::{Results, Step};
        let rows: Rows<S> = RefCell::default();
        let probed = |node: &Node| match asked.get(node) {
            Some((Asks::First, walk)) => Some((*walk).clone()),
            _ => None,
        };
        // Suspend the row at `key`; `None` where the round reads it, a row with nothing for a
        // worker dropped here, abandoned.
        let suspended = |key: Key| {
            let (Key::First(node) | Key::Later(node)) = key;
            let (row, task) = suspend(db, key, || probed(&node))?;
            let task = task?;
            rows.borrow_mut().insert(key, row);
            Some(task)
        };
        // The batch's workers: those its first rounds and known later rounds repay, or none.
        let of = |asks| (asked.iter()).filter(move |(_, (wanted, _))| *wanted == asks);
        let firsts = of(Asks::First).map(|(node, _)| *node).collect::<Vec<_>>();
        let laters = of(Asks::Later).map(|(node, _)| Batch::Later(*node));
        let pool = db.inputs().pool();
        let spread = pool.spread(firsts.len() + laters.clone().count(), READS_PER_WORKER);
        if spread < 2 {
            return;
        }
        let mut runs = crate::pool::parts(firsts, spread);
        let roots = (0..runs.len()).map(Batch::Firsts).chain(laters);
        pool.breadth_first(
            roots.collect::<Vec<_>>(),
            &Results::on_first(spread),
            |_, &batch| {
                let keys = match batch {
                    Batch::Firsts(run) => std::mem::take(&mut runs[run]),
                    Batch::Later(node) => vec![node],
                };
                let key = |node| match batch {
                    Batch::Firsts(_) => Key::First(node),
                    Batch::Later(_) => Key::Later(node),
                };
                let keys = keys.into_iter().map(key);
                Step::Run(keys.filter_map(&suspended).collect())
            },
            |tasks: Vec<Task<'_>>| {
                let read = |task: Task<'_>| (task.key, self.read_apart(task));
                tasks.into_iter().map(read).collect::<Vec<_>>()
            },
            |_, taken| {
                let taken = taken.expect("no table read is taken early").into_iter();
                (taken.filter_map(|(key, taken)| self.taken(db, &rows, key, taken)))
                    .map(Batch::Later)
                    .collect()
            },
        );
    }

    /// One row a worker read: held where the database holds what it read, naming the later read a
    /// held first read leaves open; else abandoned, for the round to read.
    fn taken(
        &self,
        db: &Db<ProgramInputs<S>>,
        rows: &Rows<S>,
        key: Key,
        taken: Taken,
    ) -> Option<Node> {
        let row = rows.borrow_mut().remove(&key);
        let row = row.expect("a row read on a worker is suspended until its finish");
        match taken {
            Taken::Tables(read) => self.finish(db, row, *read),
            Taken::Unasked | Taken::Here => None,
            Taken::Stopped => crate::Stopped::throw(),
        }
    }

    /// Hold `key`'s row with its worker's read where the database holds what it read, and name the
    /// later read a held first read leaves open.
    fn finish(
        &self,
        db: &Db<ProgramInputs<S>>,
        row: Row<S>,
        (value, read): (crate::native::Tables, Read),
    ) -> Option<Node> {
        let Read {
            reads,
            control,
            checks,
            ..
        } = read;
        let same = || checks.same(db, self.answers);
        let value = Shared(Arc::new(value));
        let later = (value.0.leaves_later()).then_some(&row);
        let later = later.and_then(|row| match row {
            Row::First(row) => Some(*row.key()),
            Row::Later(_) => None,
        });
        let held = match row {
            Row::First(row) => db.resume_asking(row, value, reads, same),
            Row::Later(row) => db.resume_asking(row, value, reads, same),
        };
        if !held {
            return None;
        }
        db.inputs().control.absorb(&control);
        later
    }

    /// Whether following `first`'s arms on a worker reaches a dispatch it did not see (D717).
    fn probe(
        &self,
        walk: BodyWalk,
        first: &crate::native::Tables,
        disasm: &r2sleigh_lift::Disassembler,
    ) -> Ran<Option<bool>> {
        let snapshot = Snapshot::walking(self.tables, self.walks);
        self.apart.run(snapshot, |snapshot| {
            let returns =
                |callee, thumb| (self.walks).comes_back(snapshot, self.returning, (callee, thumb));
            walk.reaches_later(first, snapshot, disasm, &returns)
        })
    }

    /// One row's read on a worker, against the snapshot and the survey's answers, decoding with
    /// this thread's own decoder of the specification: pure, it touches no database.
    fn read_apart(&self, task: Task<'_>) -> Taken {
        let Some(disasm) = self.apart.load(task.profile) else {
            return Taken::Here;
        };
        let (Key::First((entry, thumb)) | Key::Later((entry, thumb))) = task.key;
        if let (Some(walk), Some(first)) = (task.probe, &task.first) {
            match self.probe(walk, &first.0, &disasm) {
                Ran::Stopped => return Taken::Stopped,
                Ran::Here { .. } => return Taken::Here,
                Ran::Read(Some(true), _) => {}
                Ran::Read(..) => return Taken::Unasked,
            }
        }
        let target = task.parts.with(&disasm);
        let answers = Answers {
            answers: self.answers,
            thumb,
            both: self.walks.thumb.is_some(),
        };
        let snapshot = Snapshot::reading(self.tables, self.walks, Gathered::default(), answers);
        let read = |snapshot: &Snapshot<'_, S>| {
            crate::isolation::isolated(|| match &task.first {
                None => crate::native::dispatch_tables(&target, snapshot, entry),
                Some(first) => crate::native::later_tables(&target, snapshot, entry, &first.0),
            })
        };
        match self.apart.run(snapshot, read) {
            Ran::Stopped => Taken::Stopped,
            Ran::Here { .. } => Taken::Here,
            Ran::Read(Ok(value), taken) => Taken::Tables(Box::new((value, taken))),
            Ran::Read(Err(panicked), taken) => {
                let value = crate::native::Tables::refused(panicked.into());
                Taken::Tables(Box::new((value, taken)))
            }
        }
    }
}

/// The row at `key` suspended, gathered as its query asks, with its task, `None` where only this
/// thread reads it; `None` where held or running, or a later read over no held first read.
fn suspend<'a, S: Source + Sync + 'static>(
    db: &'a Db<ProgramInputs<S>>,
    key: Key,
    probe: impl FnOnce() -> Option<BodyWalk>,
) -> Option<(Row<S>, Option<Task<'a>>)> {
    match key {
        Key::First(node) => {
            let gathered = || gather(db, key, None, None);
            let (row, task) = db.suspend::<DispatchTables, _>(&node, gathered)?;
            Some((Row::First(row), task))
        }
        Key::Later(node) if db.holds::<DispatchTables>(&node) => {
            let first = || super::analysis::dispatch_tables(db, node);
            let gathered = || gather(db, key, Some(first()), probe());
            let (row, task) = db.suspend::<LaterTables, _>(&node, gathered)?;
            Some((Row::Later(row), task))
        }
        Key::Later(_) => None,
    }
}

/// What a body's table read asks before it walks, asked in its row's frame as its query asks it;
/// `None` where only this thread reads it (no target, or no embedded profile a worker decodes).
fn gather<'a, S: Source + Sync + 'static>(
    db: &'a Db<ProgramInputs<S>>,
    key: Key,
    first: Option<Shared<crate::native::Tables>>,
    probe: Option<BodyWalk>,
) -> Option<Task<'a>> {
    let (Key::First((entry, thumb)) | Key::Later((entry, thumb))) = key;
    let view = View::new(db, false).walking(thumb);
    let target = super::analysis::target(&view, entry, thumb).ok()?;
    let profile = view.machine_in(thumb)?.profile?;
    db.get::<HaltingStubs>(&()).ok()?;
    Some(Task {
        key,
        parts: target.parts(),
        profile,
        first,
        probe,
    })
}
