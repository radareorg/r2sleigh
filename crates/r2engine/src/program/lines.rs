//! Each walked body's lines as the reference index reads them, listed on the pool and checked
//! against the database (doc/adr-cold-closure.md, "D696 and D717 as built").

use std::collections::BTreeMap;

use super::requests::{ListedClaims, Survey};
use super::snapshot::{Answers, Read, Snapshot, Supervisor, Tables, Walks};
use super::{Source, View};

/// The bodies a cold worker lists per batch, sized against D696's 0.13 s specification load (160
/// listings of 0.8 ms); a decoder now costs about 60 us, the size kept until retuned (D719).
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

/// What a worker's listing came to: what the index keeps of it, or why the body is unread, with
/// what the read took; or a question only this thread answers.
enum Listed {
    Read(Box<(ListedClaims, Read)>),
    Here,
    Stopped,
}

/// The bodies of `walked` listed on pinned workers whose reads the database holds, by entry; the
/// rest are absent, for the index to list here in address order. `O(bodies)` (D717).
pub(super) fn listed<S: Source + Sync + 'static>(
    view: &View<'_, S>,
    survey: &Survey,
    walked: &BTreeMap<u64, Result<bool, crate::native::NativeRefusal>>,
) -> BTreeMap<u64, ListedClaims> {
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
    // Each walked body's answer as `ComesBack` holds it: what a worker's listing is told.
    let returns = (walked.keys())
        .filter_map(|entry| {
            let key = view.returns_key(*entry, false);
            let held = db.held::<super::returns::ComesBack>(&key).ok().flatten()?;
            Some((key, (*held).clone()))
        })
        .collect::<BTreeMap<_, _>>();
    let endian = super::view::endian(view.source());
    let mut runs = crate::pool::parts(bodies, spread);
    let apart = pool.apart();
    let listed = pool.runs(
        runs.len(),
        |run| {
            let run = std::mem::take(&mut runs[run]).into_iter();
            run.filter_map(|entry| gather(view, survey, entry))
                .collect()
        },
        |run: Vec<Task<'_>>| {
            let list = |task: Task<'_>| {
                (
                    task.entry,
                    list_apart((&tables, &walks, apart), &returns, endian, task),
                )
            };
            run.into_iter().map(list).collect::<Vec<_>>()
        },
    );
    let mut taken = BTreeMap::new();
    for (entry, one) in listed.into_iter().flatten() {
        match one {
            Listed::Read(read) => _ = taken.insert(entry, *read),
            Listed::Here => {}
            Listed::Stopped => crate::Stopped::throw(),
        }
    }
    // Each body's reads, in address order, as the index would record them listing it here.
    let mut lines = BTreeMap::new();
    for (entry, (listed, read)) in taken {
        db.poll();
        if read.checks.same(db, &returns) {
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
/// thread's own decoder of the specification: pure, it touches no database.
fn list_apart<S: Source + Sync>(
    (tables, walks, apart): (&Tables<'_, S>, &Walks<'_>, crate::pool::Apart),
    returns: &BTreeMap<(u64, bool), crate::discovery::Return>,
    endian: r2il::Endianness,
    task: Task<'_>,
) -> Listed {
    let Some(disasm) = apart.load(task.profile) else {
        return Listed::Here;
    };
    let target = task.parts.with(&disasm);
    let answers = Answers {
        answers: returns,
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
                let listed =
                    super::requests::listed_from(reads, (walks.parts.call(), decoder), at, walk);
                // Reduced here: the batch holds every body's result until its last (D759).
                super::requests::claimed(task.entry, listed)
            }
            Err(refusal) => Err((crate::query::Unread::Refused(refusal), Vec::new())),
        }
    });
    let read = snapshot.into_read();
    match listed {
        Err(crate::Stopped) => Listed::Stopped,
        Ok(_) if apart.missed(read.missed) => Listed::Here,
        Ok(listed) => Listed::Read(Box::new((listed, read))),
    }
}
