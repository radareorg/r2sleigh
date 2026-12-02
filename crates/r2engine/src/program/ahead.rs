//! The tables a survey's dispatch round asks, read ahead on the pool: each row the round asks, read
//! as the round would read it, or left for the round to read on the database's thread
//! (doc/adr-cold-closure.md, "D696 as built").

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::analysis::{DispatchTables, LaterTables, Shared};
use super::returns::{Asks, BodyWalk};
use super::snapshot::{Answers, Conventions, Gathered, Read, Snapshot, Tables, Walks};
use super::{HaltingStubs, ProgramInputs, Source, View};
use crate::discovery::{Oracle, Return};
use crate::query::db::Db;

/// A body's key: its entry and whether it is walked in Thumb.
type Node = (u64, bool);

/// One row read ahead: a body's first round of tables, or its later rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    First(Node),
    Later(Node),
}

/// One task of a batch: a run of first reads, by its place, or one later read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Batch {
    Firsts(usize),
    Later(Node),
}

/// The first table reads a worker takes per batch: one costs 2 to 4 ms (vim, pumasim, 0pack), so
/// about this many repay its specification load (D696).
const READS_PER_WORKER: usize = 32;

/// What one dispatch round's reads ahead share: the batch's snapshot tables, the walk's facts, the
/// survey's answers by `ComesBack`'s key and the returns the round begins from.
pub(super) struct Ahead<'a, 'p, S> {
    pub(super) tables: &'a Tables<'p, S>,
    pub(super) walks: &'a Walks<'p>,
    pub(super) answers: &'a BTreeMap<Node, Return>,
    pub(super) returning: &'a BTreeSet<u64>,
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

/// Abandons, however the batch ends, every row it left suspended: nothing held, none running.
struct Abandon<'a, S: Source + Sync + 'static> {
    db: &'a Db<ProgramInputs<S>>,
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            cache_outside_query_database,
            reason = "one batch's suspended rows, no program fact"
        )
    )]
    suspended: RefCell<BTreeSet<Key>>,
}

impl<S: Source + Sync + 'static> Abandon<'_, S> {
    fn abandon(&self, key: Key) {
        match key {
            Key::First(node) => self.db.abandon::<DispatchTables>(&node),
            Key::Later(node) => self.db.abandon::<LaterTables>(&node),
        }
    }
}

impl<S: Source + Sync + 'static> Drop for Abandon<'_, S> {
    fn drop(&mut self) {
        for key in std::mem::take(&mut *self.suspended.borrow_mut()) {
            self.abandon(key);
        }
    }
}

impl<S: Source + Sync + 'static> Ahead<'_, '_, S> {
    /// Each table read the round asks of `asked`, read on the pool: the first reads in runs, as many
    /// as their work repays a worker for (none, where it repays fewer than two: the round reads
    /// them here), each later read apart. A body's first read that leaves later rounds open queues
    /// its later read, taken only where its walk through the first round's arms, against the
    /// returns the round begins from, reaches a dispatch that round did not see: the round reads on
    /// against returns that only grow, so it reaches that dispatch too. A row is held only where
    /// every answer and convention its read took is the one the database holds, asked again in its
    /// frame, so it records and holds what computing it here would; every other row is left to the
    /// round. `O(rows)` scheduling, at most W runs live.
    pub(super) fn read(&self, db: &Db<ProgramInputs<S>>, asked: BTreeMap<Node, (Asks, &BodyWalk)>) {
        use crate::pool::{Results, Step};
        let abandon = Abandon {
            db,
            suspended: RefCell::default(),
        };
        let pool = db.inputs().pool();
        let firsts = (asked.iter())
            .filter(|(_, (asks, _))| *asks == Asks::First)
            .map(|(node, _)| *node);
        let firsts = firsts.collect::<Vec<_>>();
        let spread = pool.spread(firsts.len(), READS_PER_WORKER);
        let mut runs = match spread {
            2.. => crate::pool::parts(firsts, spread),
            _ => Vec::new(),
        };
        let laters = (asked.iter())
            .filter(|(_, (asks, _))| *asks == Asks::Later)
            .map(|(node, _)| Batch::Later(*node));
        let roots = (0..runs.len()).map(Batch::Firsts).chain(laters);
        let roots = roots.collect::<Vec<_>>();
        // No worker is started for nothing to read.
        if roots.is_empty() {
            return;
        }
        let probed = |node: &Node| match asked.get(node) {
            Some((Asks::First, walk)) => Some((*walk).clone()),
            _ => None,
        };
        // Suspend the row at `key`, gathered as its query asks; `None` where the round reads it.
        let suspended = |key: Key| {
            let task = match key {
                Key::First(node) => {
                    db.suspend::<DispatchTables, _>(&node, || gather(db, key, None, None))
                }
                // A later read is gathered only over a first read the database holds.
                Key::Later(node) if db.holds::<DispatchTables>(&node) => db
                    .suspend::<LaterTables, _>(&node, || {
                        let first = super::analysis::dispatch_tables(db, node);
                        gather(db, key, Some(first), probed(&node))
                    }),
                Key::Later(_) => None,
            };
            match task? {
                None => {
                    abandon.abandon(key);
                    None
                }
                Some(task) => {
                    abandon.suspended.borrow_mut().insert(key);
                    Some(task)
                }
            }
        };
        pool.breadth_first(
            roots,
            &Results::default(),
            |_, &batch| {
                let keys = match batch {
                    Batch::Firsts(run) => std::mem::take(&mut runs[run]),
                    Batch::Later(node) => vec![node],
                };
                let key = |node| match batch {
                    Batch::Firsts(_) => Key::First(node),
                    Batch::Later(_) => Key::Later(node),
                };
                Step::Run(
                    keys.into_iter()
                        .filter_map(|node| suspended(key(node)))
                        .collect(),
                )
            },
            |tasks: Vec<Task<'_>>| {
                let read = |task: Task<'_>| (task.key, self.read_apart(task));
                tasks.into_iter().map(read).collect::<Vec<_>>()
            },
            |_, taken| {
                let mut later = Vec::new();
                for (key, taken) in taken.expect("no table read is taken early") {
                    abandon.suspended.borrow_mut().remove(&key);
                    match taken {
                        Taken::Tables(read) => later.extend(self.finish(db, key, *read)),
                        Taken::Unasked | Taken::Here => abandon.abandon(key),
                        Taken::Stopped => {
                            abandon.abandon(key);
                            crate::Stopped::throw()
                        }
                    }
                }
                later
            },
        );
    }

    /// Hold `key`'s row with its worker's read where the database holds what it read, and name the
    /// later read a held first read leaves open.
    fn finish(
        &self,
        db: &Db<ProgramInputs<S>>,
        key: Key,
        (value, read): (crate::native::Tables, Read),
    ) -> Option<Batch> {
        let Read {
            reads,
            control,
            asked,
            ruled,
            ..
        } = read;
        let same = || same_reads(db, self.answers, (&asked, &ruled));
        let later = value.leaves_later();
        let held = match key {
            Key::First(node) => {
                let value = Shared(Arc::new(value));
                db.resume_asking::<DispatchTables>(&node, value, reads, same)
            }
            Key::Later(node) => {
                let value = Shared(Arc::new(value));
                db.resume_asking::<LaterTables>(&node, value, reads, same)
            }
        };
        if !held {
            return None;
        }
        db.inputs().control.absorb(&control);
        match key {
            Key::First(node) if later => Some(Batch::Later(node)),
            _ => None,
        }
    }

    /// One row's read on a worker, against the snapshot and the survey's answers, decoding with
    /// this thread's own load of the specification: pure, it touches no database.
    fn read_apart(&self, task: Task<'_>) -> Taken {
        let load = r2sleigh_lift::Disassembler::shared_profile_for_analysis;
        let Ok(disasm) = load(task.profile) else {
            return Taken::Here;
        };
        let (Key::First((entry, thumb)) | Key::Later((entry, thumb))) = task.key;
        if let (Some(walk), Some(first)) = (task.probe, &task.first) {
            let snapshot = Snapshot::walking(self.tables, self.walks);
            let rows = (self.walks.parts.declarations(), self.walks.parts.imports());
            let declared = |at| crate::native::declared_return(rows, &snapshot, at);
            let oracle = Oracle {
                known: None,
                returning: self.returning,
            };
            let returns = |callee, thumb| oracle.comes_back(declared, callee, thumb);
            let reached = crate::Stopped::caught(|| {
                walk.reaches_later(&first.0, &snapshot, &disasm, &returns)
            });
            match reached {
                Err(crate::Stopped) => return Taken::Stopped,
                Ok(Some(true)) => {}
                Ok(_) => return Taken::Unasked,
            }
        }
        let target = task.parts.with(&disasm);
        let answers = Answers {
            answers: self.answers,
            thumb,
            both: self.walks.thumb.is_some(),
        };
        let snapshot = Snapshot::reading(self.tables, self.walks, Gathered::default(), answers);
        let read = crate::Stopped::caught(|| {
            crate::isolation::isolated(|| match &task.first {
                None => crate::native::dispatch_tables(&target, &snapshot, entry),
                Some(first) => crate::native::later_tables(&target, &snapshot, entry, &first.0),
            })
        });
        let taken = snapshot.into_read();
        match read {
            Err(crate::Stopped) => Taken::Stopped,
            Ok(_) if taken.missed => Taken::Here,
            Ok(Ok(value)) => Taken::Tables(Box::new((value, taken))),
            Ok(Err(panicked)) => {
                let value = crate::native::Tables::refused(panicked.into());
                Taken::Tables(Box::new((value, taken)))
            }
        }
    }
}

/// What a body's table read asks the database before it walks, asked in its row's frame as the
/// row's query asks it (after the first round, for a later read): the view, the target and the
/// halting stubs. `None` where only this thread can read it: no target, or no specification a
/// worker loads.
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

/// Whether each answer and each convention a read took is the one the database holds, asked again
/// in the reading row's frame; a `ComesBack` row nothing holds is never computed here.
fn same_reads<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    answers: &BTreeMap<Node, Return>,
    (asked, ruled): (&[Node], &Conventions),
) -> bool {
    use super::returns::ComesBack;
    let answered = |key: &Node| {
        db.holds::<ComesBack>(key)
            && (db.get::<ComesBack>(key)).is_ok_and(|held| answers.get(key) == Some(&*held))
    };
    let view = View::new(db, false);
    let same_model = |(callee, model): &(u64, Option<Arc<r2ssa::ConventionModel>>)| {
        let held = crate::native::AloneProgram::site_convention_at(&view, *callee);
        match (model, held) {
            (Some(model), Some(held)) => Arc::ptr_eq(model, &held),
            (model, held) => model.is_none() && held.is_none(),
        }
    };
    asked.iter().all(answered) && ruled.iter().all(same_model)
}
