//! Each walked body's lines as the reference index reads them, listed on the pool: pure per-body
//! rows read against a snapshot, each held only where what it read is what the database holds
//! (doc/adr-cold-closure.md, "D717 as built").

use std::collections::BTreeMap;

use super::requests::{ListedLines, Survey};
use super::snapshot::{Answers, Read, Snapshot, Supervisor, Tables, Walks};
use super::{Source, View};

/// The bodies a worker lists per batch: its first pays its specification load, about 0.13 s, the
/// work of about 160 listings of 0.8 ms (0pack's index, 7.25 s over 8,699 bodies) (D717).
const BODIES_PER_WORKER: usize = 160;

/// What the database thread gathered for one body's listing, asked as `listed_walk` asks it.
struct Task<'a> {
    entry: u64,
    parts: crate::native::TargetParts<'a>,
    profile: r2sleigh_lift::TrustedSleighProfile,
    /// The tables the body's walk read, where held.
    held: Option<crate::native::Tables>,
    supervisor: Supervisor,
}

/// What a worker's listing came to: the lines, or why the body is unread, with what the read
/// took; or a question only this thread answers.
enum Listed {
    Read(Box<(ListedLines, Read)>),
    Here,
    Stopped,
}

/// Each walked body of `walked` listed on the pool, in runs as many as their work repays a worker
/// for, against the survey's answers, by entry: only bodies every answer and convention of whose
/// listing the database holds, asked again in the index's frame; every other body, and every body
/// of a program whose calls a mode map enters or whose work repays fewer than two workers, is
/// absent, for the index to list here in address order. `O(bodies)` scheduling, at most W runs live.
pub(super) fn listed<S: Source + Sync + 'static>(
    view: &View<'_, S>,
    survey: &Survey,
    walked: &BTreeMap<u64, Result<bool, crate::native::NativeRefusal>>,
) -> BTreeMap<u64, ListedLines> {
    let db = view.db;
    let pool = db.inputs().pool();
    let bodies = (walked.iter())
        .filter_map(|(entry, thumb)| (thumb.as_ref().ok() == Some(&false)).then_some(*entry))
        .collect::<Vec<_>>();
    let spread = pool.spread(bodies.len(), BODIES_PER_WORKER);
    // A program with a second instruction set enters a call through its mode map: read here.
    if spread < 2 || view.machine_in(true).is_some() {
        return BTreeMap::new();
    }
    let Ok(walker) = super::returns::Walking::new(view.clone(), true) else {
        return BTreeMap::new();
    };
    let Some(walks) = Walks::of(view, walker.target(false)) else {
        return BTreeMap::new();
    };
    let tables = Tables::of(db.inputs(), view);
    let endian = super::view::endian(view.source());
    let mut runs = crate::pool::parts(bodies, spread);
    let mut taken = BTreeMap::new();
    pool.breadth_first(
        0..runs.len(),
        &crate::pool::Results::default(),
        |_, run| {
            let run = std::mem::take(&mut runs[*run]).into_iter();
            crate::pool::Step::Run(
                run.filter_map(|entry| gather(view, survey, entry))
                    .collect(),
            )
        },
        |run: Vec<Task<'_>>| {
            let list = |task: Task<'_>| {
                (
                    task.entry,
                    list_apart((&tables, &walks), survey, endian, task),
                )
            };
            run.into_iter().map(list).collect::<Vec<_>>()
        },
        |_, listed| {
            for (entry, one) in listed.expect("no listing is taken early") {
                match one {
                    Listed::Read(read) => _ = taken.insert(entry, *read),
                    Listed::Here => {}
                    Listed::Stopped => crate::Stopped::throw(),
                }
            }
            Vec::new()
        },
    );
    // Each body's reads, in address order, as the index would record them listing it here.
    let mut lines = BTreeMap::new();
    for (entry, (listed, read)) in taken {
        db.poll();
        if read.checks.same(db, &survey.returns) {
            db.reads_all(read.reads);
            db.inputs().control.absorb(&read.control);
            lines.insert(entry, listed);
        }
    }
    lines
}

/// What listing the body at `entry` asks the database, asked as `listed_walk` asks it: its target,
/// the tables it read and its supervisor seal. `None` where only this thread can list it.
fn gather<'a, S: Source + Sync + 'static>(
    view: &View<'a, S>,
    survey: &Survey,
    entry: u64,
) -> Option<Task<'a>> {
    let target = super::analysis::target(view, entry, false).ok()?;
    let profile = view.machine_in(false)?.profile?;
    let key = (entry, false);
    let later = view.db.held::<super::analysis::LaterTables>(&key).ok();
    let held = (later.flatten())
        .or_else(|| (view.db.held::<super::analysis::DispatchTables>(&key).ok()).flatten());
    let supervisor = match survey.enters_the_supervisor(entry) {
        true => {
            let halts = view.db.get::<super::analysis::SupervisorHalts>(&key).ok()?;
            Supervisor::Sealed(std::sync::Arc::clone(&halts.0))
        }
        false => Supervisor::Ungathered,
    };
    Some(Task {
        entry,
        parts: target.parts(),
        profile,
        held: held.map(|tables| (*tables.0).clone()),
        supervisor,
    })
}

/// One body listed on a worker, against the snapshot and the survey's answers, decoding with this
/// thread's own load of the specification: pure, it touches no database.
fn list_apart<S: Source + Sync>(
    (tables, walks): (&Tables<'_, S>, &Walks<'_>),
    survey: &Survey,
    endian: r2il::Endianness,
    task: Task<'_>,
) -> Listed {
    let load = r2sleigh_lift::Disassembler::shared_profile_for_analysis;
    let Ok(disasm) = load(task.profile) else {
        return Listed::Here;
    };
    let target = task.parts.with(&disasm);
    let answers = Answers {
        answers: &survey.returns,
        thumb: false,
        both: false,
    };
    let snapshot = Snapshot::listing(tables, walks, answers, task.supervisor);
    // Tables no walk held are read on the database thread.
    let first = || {
        snapshot.miss();
        crate::native::Tables::default()
    };
    let later = |first: &crate::native::Tables| {
        snapshot.miss();
        first.clone()
    };
    let rounds = crate::native::TableRounds {
        first: &first,
        later: &later,
    };
    let decoder = crate::machine::Decoder {
        disasm: &disasm,
        arch: disasm.arch_spec(),
        tables: walks.parts.arch(),
    };
    let listed = crate::Stopped::caught(|| {
        let walked = crate::isolation::isolated(|| {
            crate::native::listed_walk(&target, &snapshot, task.entry, task.held, &rounds)
        });
        match walked.unwrap_or_else(|panicked| Err(panicked.into())) {
            Ok(walk) => {
                let reads = (&snapshot as _, &snapshot as _);
                let at = (task.entry, endian);
                super::requests::listed_from(reads, (walks.parts.call(), decoder), at, walk)
            }
            Err(refusal) => Err((crate::query::Unread::Refused(refusal), Vec::new())),
        }
    });
    let read = snapshot.into_read();
    match listed {
        Err(crate::Stopped) => Listed::Stopped,
        Ok(_) if read.missed => Listed::Here,
        Ok(listed) => Listed::Read(Box::new((listed, read))),
    }
}
