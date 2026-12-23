//! One function's analysis, its callees' reads and its sealing, as queries (doc/adr-query-database.md, Q2).

use std::rc::Rc;
use std::sync::Arc;

use super::{ProgramInputs, Source, View};
use crate::native::{CalleeRead, NativeRefusal, NativeTarget, Prepared, Stated, Unreadable, Walk};
use crate::query::db::{Db, Query, Retention};
use crate::{EngineDecompileResponse, EngineSession, SealedFunctionAnalysis};

/// A shared answer compared by identity: a recomputed analysis is a new one, never backdated.
pub(super) struct Shared<T>(pub(super) Arc<T>);

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T> PartialEq for Shared<T> {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// One function's analysis, sealing and rendering: its entry and whether it is Thumb.
pub(super) type Key = (u64, bool);

/// One function's walk and preparation, by its key; the most recent only.
pub(super) struct Analysed;

/// An analysis, or why there is none; a refusal is never equal to another, so it is never backdated.
#[derive(Clone)]
pub(super) struct Analysis(pub(super) Result<Arc<Prepared>, NativeRefusal>);

impl PartialEq for Analysis {
    fn eq(&self, other: &Self) -> bool {
        matches!((&self.0, &other.0), (Ok(one), Ok(other)) if Arc::ptr_eq(one, other))
    }
}

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for Analysed {
    type Key = Key;
    type Value = Analysis;
    const NAME: &'static str = "analysed";
    /// The function's analysis while its request reads it; asked again, it is computed again
    /// (doc/adr-memory-model.md, "Retention").
    const RETENTION: Retention = Retention::Newest;

    fn compute(db: &Db<ProgramInputs<S>>, &(entry, thumb): &Key) -> Analysis {
        let view = View::new(db, true);
        let target = match target(&view, entry, thumb) {
            Ok(target) => target,
            Err(refusal) => return Analysis(Err(refusal)),
        };
        let walk = db
            .get::<Walked>(&(entry, thumb))
            .expect("a walk asks for no analysis");
        let walk = match walk.resolved() {
            Ok(walk) => walk,
            Err(refusal) => return Analysis(Err(refusal)),
        };
        let analysed = crate::isolation::isolated(|| {
            let analysed = crate::native::analysed_from(&target, &view, (entry, walk));
            // The body's own arity row, which no caller asks of a root, holds A1 too (D730); asked in
            // every build so release and `ci` work counts agree (D743).
            let row = db.get::<super::arity::Arity>(&(entry, thumb));
            if let (Ok(prepared), Ok(row)) = (&analysed, row) {
                let interface = prepared.artifact().artifact().machine_context();
                let node = ((entry, thumb), row.0.statement.clone());
                super::resolved::witness(db, node, interface.function_interface());
            }
            analysed
        });
        Analysis(
            analysed
                .unwrap_or_else(|panicked| Err(panicked.into()))
                .map(Arc::new),
        )
    }
}

/// The machine the function at `entry` runs on, under its language's convention, or why there is none.
pub(super) fn target<'a, S: Source + Sync + 'static>(
    view: &View<'a, S>,
    entry: u64,
    thumb: bool,
) -> Result<crate::native::NativeTarget<'a>, NativeRefusal> {
    let Some(machine) = view.machine_in(thumb) else {
        return Err(view.unloaded().map_or(
            NativeRefusal::Machine("the architecture has no Thumb decoder"),
            NativeRefusal::Unassembled,
        ));
    };
    view.target_of(machine, entry)
}

/// One function's walk through the dispatch tables it reads, by its entry and whether it is Thumb.
pub(super) struct Walked;

/// A walk, or why there is none; compared by identity, as an analysis is.
#[derive(Clone)]
pub(super) struct Walking(pub(super) Result<Arc<crate::native::Walk>, NativeRefusal>);

impl PartialEq for Walking {
    fn eq(&self, other: &Self) -> bool {
        matches!((&self.0, &other.0), (Ok(one), Ok(other)) if Arc::ptr_eq(one, other))
    }
}

impl Walking {
    /// The walk where its dispatch tables were read, for the analyses that need them resolved; the
    /// refusal otherwise. The listing and the index read the body whatever the tables did.
    pub(super) fn resolved(&self) -> Result<&Arc<crate::native::Walk>, NativeRefusal> {
        let walk = self.0.as_ref().map_err(Clone::clone)?;
        walk.refusal()
            .map_or(Ok(walk), |refusal| Err(refusal.clone()))
    }
}

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for Walked {
    type Key = (u64, bool);
    type Value = Walking;
    const NAME: &'static str = "walked";
    /// A walk holds its lifted blocks: the newest is kept for the analysis that reads it.
    const RETENTION: Retention = Retention::Newest;

    fn compute(db: &Db<ProgramInputs<S>>, &(entry, thumb): &(u64, bool)) -> Walking {
        let view = View::new(db, true);
        let target = match target(&view, entry, thumb) {
            Ok(target) => target,
            Err(refusal) => return Walking(Err(refusal)),
        };
        let rounds = crate::native::TableRounds {
            first: &|| (*dispatch_tables(db, (entry, thumb)).0).clone(),
            later: &|_| (*later_tables(db, (entry, thumb)).0).clone(),
        };
        let walked = crate::isolation::isolated(|| {
            crate::native::walk_reading(&target, &view, entry, &rounds)
        });
        Walking(
            walked
                .unwrap_or_else(|panicked| Err(panicked.into()))
                .map(Arc::new),
        )
    }
}

/// The first round of the dispatch tables one function's body reads, by its entry and whether it
/// is Thumb: read once for the survey, the walk and the listings.
pub(super) struct DispatchTables;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for DispatchTables {
    type Key = (u64, bool);
    type Value = Shared<crate::native::Tables>;
    const NAME: &'static str = "dispatch-tables";
    const RETENTION: Retention = Retention::Held;

    fn compute(db: &Db<ProgramInputs<S>>, &(entry, thumb): &(u64, bool)) -> Self::Value {
        // The survey asks while it runs, so no mode is read: the key states the set.
        let view = View::new(db, false).walking(thumb);
        let read = target(&view, entry, thumb).map(|target| {
            crate::isolation::isolated(|| crate::native::dispatch_tables(&target, &view, entry))
        });
        Shared(Arc::new(match read {
            Ok(Ok(tables)) => tables,
            Ok(Err(panicked)) => crate::native::Tables::refused(panicked.into()),
            Err(refusal) => crate::native::Tables::refused(refusal),
        }))
    }
}

/// Every round of one function's dispatch tables, by its entry and whether it is Thumb: asked only
/// where a walk through the first round's arms stops at a dispatch that round did not see (D367).
pub(super) struct LaterTables;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for LaterTables {
    type Key = (u64, bool);
    type Value = Shared<crate::native::Tables>;
    const NAME: &'static str = "later-tables";
    const RETENTION: Retention = Retention::Held;

    fn compute(db: &Db<ProgramInputs<S>>, &(entry, thumb): &(u64, bool)) -> Self::Value {
        let first = dispatch_tables(db, (entry, thumb));
        // Asked by the survey too, so read through `DispatchTables`' view.
        let view = View::new(db, false).walking(thumb);
        let read = target(&view, entry, thumb).map(|target| {
            crate::isolation::isolated(|| {
                crate::native::later_tables(&target, &view, entry, &first.0)
            })
        });
        Shared(Arc::new(match read {
            Ok(Ok(tables)) => tables,
            Ok(Err(panicked)) => crate::native::Tables::refused(panicked.into()),
            Err(refusal) => crate::native::Tables::refused(refusal),
        }))
    }
}

/// One function sealed against the convention and its imports, by entry, Thumb and `SealAsks`
/// (Gb): the format fold reads a spilled format through its promoted slot.
pub(super) struct ConventionSeal;

/// Whether a convention seal states its asked callees from their alone reads (D376). A shallow
/// reading asks it from inside `RegisterEffects`, below an alone read, so it asks none (D812).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum SealAsks {
    None,
    Callees,
}

/// A convention seal, or why there is none; compared by identity, as an analysis is.
#[derive(Clone)]
pub(super) struct ConventionSealing(pub(super) Result<Arc<SealedConvention>, NativeRefusal>);

/// A convention seal, and whether a callee it would ask stays unstated (`SealAsks::None`).
pub(super) struct SealedConvention {
    pub(super) seal: r2ssa::TrustedSeal,
    pub(super) unasked: bool,
}

impl PartialEq for ConventionSealing {
    fn eq(&self, other: &Self) -> bool {
        matches!((&self.0, &other.0), (Ok(one), Ok(other)) if Arc::ptr_eq(one, other))
    }
}

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for ConventionSeal {
    type Key = (u64, bool, SealAsks);
    type Value = ConventionSealing;
    const NAME: &'static str = "convention-seal";
    /// A per-function answer that holds a sealed body: the newest only (RULING 1.8).
    const RETENTION: Retention = Retention::Newest;

    fn compute(
        db: &Db<ProgramInputs<S>>,
        &(entry, thumb, asks): &(u64, bool, SealAsks),
    ) -> ConventionSealing {
        let view = View::new(db, true);
        let target = match target(&view, entry, thumb) {
            Ok(target) => target,
            Err(refusal) => return ConventionSealing(Err(refusal)),
        };
        let walk = db
            .get::<Walked>(&(entry, thumb))
            .expect("a walk asks for no seal");
        let walk = match walk.resolved() {
            Ok(walk) => walk,
            Err(refusal) => return ConventionSealing(Err(refusal)),
        };
        let sealed = crate::isolation::isolated(|| {
            crate::native::convention_seal_of(&target, &view, walk, asks)
        });
        let sealed = sealed.unwrap_or_else(|panicked| Err(panicked.into()));
        ConventionSealing(
            sealed.map(|(seal, unasked)| Arc::new(SealedConvention { seal, unasked })),
        )
    }
}

/// The supervisor calls of one body that never come back, by instruction, and the kernel source for
/// each (D505): sealed only where the body reaches no return and holds one. Discovery decides its own.
pub(super) struct SupervisorHalts;

/// One body's halting supervisor calls; compared by identity, as an analysis is.
#[derive(Clone, Default)]
pub(super) struct Halting(pub(super) Arc<std::collections::BTreeMap<u64, r2source::Citation>>);

impl PartialEq for Halting {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for SupervisorHalts {
    type Key = (u64, bool);
    type Value = Halting;
    const NAME: &'static str = "supervisor-halts";
    const RETENTION: Retention = Retention::Held;

    fn compute(db: &Db<ProgramInputs<S>>, &(entry, thumb): &(u64, bool)) -> Halting {
        // Lifted as discovery reads it, so this body's own walk asks for no halts and no cycle forms.
        let view = View::new(db, false).walking(thumb);
        let comes = crate::body::Program::returns(&view, entry, false);
        let (false, Ok(target)) = (comes, target(&view, entry, thumb)) else {
            return Halting::default();
        };
        let container = view.source().container();
        let arch = (container.arch.name.as_str(), container.arch.bits);
        let kernel = super::kernel(container);
        let read = crate::isolation::isolated(|| {
            let walk = crate::body::Lifting::start(entry, target.decoder().ok()?, &view).ok()?;
            let none = walk.supervisor_calls().is_empty();
            let body = walk.into_body();
            (!none).then(|| crate::native::supervisor_halts(&target, &view, &kernel, arch, body))
        });
        Halting(Arc::new(read.ok().flatten().unwrap_or_default()))
    }
}

/// The tables read for a body; a cycle reads as none, which is a walk following no table.
pub(super) fn dispatch_tables<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    key: (u64, bool),
) -> Shared<crate::native::Tables> {
    db.get::<DispatchTables>(&key).map_or_else(
        |cycle| {
            Shared(Arc::new(crate::native::Tables::refused(
                NativeRefusal::from(cycle),
            )))
        },
        |tables| (*tables).clone(),
    )
}

/// Every round of a body's tables; a cycle reads as none, as `dispatch_tables`'.
pub(super) fn later_tables<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    key: (u64, bool),
) -> Shared<crate::native::Tables> {
    db.get::<LaterTables>(&key).map_or_else(
        |cycle| {
            Shared(Arc::new(crate::native::Tables::refused(
                NativeRefusal::from(cycle),
            )))
        },
        |tables| (*tables).clone(),
    )
}

/// A body's tables as the database holds them, its later rounds before its first; never computed,
/// so a listing reads what its walk read.
pub(super) fn held_tables<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    key: (u64, bool),
) -> Option<crate::native::Tables> {
    let later = db.held::<LaterTables>(&key).ok().flatten();
    let held = later.or_else(|| db.held::<DispatchTables>(&key).ok().flatten());
    held.map(|tables| (*tables.0).clone())
}

/// What one callee's body proves, resolved alone, by its entry and whether it is Thumb.
pub(super) struct CalleeReads;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for CalleeReads {
    type Key = (u64, bool);
    type Value = Shared<CalleeRead>;
    const NAME: &'static str = "callee-reads";
    const RETENTION: Retention = Retention::Held;

    fn compute(db: &Db<ProgramInputs<S>>, &(address, thumb): &(u64, bool)) -> Shared<CalleeRead> {
        Shared(Arc::new(callee_read(
            db,
            (address, thumb),
            Stated::default(),
        )))
    }
}

/// A body's alone read as its closed decision and its arity read them: its held `CalleeReads` row,
/// else the body read for its interface only, which states the same (OR21, D718).
pub(super) struct AloneInterface;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for AloneInterface {
    type Key = (u64, bool);
    type Value = Shared<CalleeRead>;
    const NAME: &'static str = "alone-interface";
    const RETENTION: Retention = Retention::Held;

    /// Work: a held row's `Arc`, or one construction and seal where the seal is the answer.
    fn compute(db: &Db<ProgramInputs<S>>, &(address, thumb): &(u64, bool)) -> Shared<CalleeRead> {
        let held = db.held::<CalleeReads>(&(address, thumb));
        if let Ok(Some(read)) = &held {
            return (**read).clone();
        }
        // No alone read asks a closed decision or an arity, so none runs below this one.
        if held.is_err() {
            db.defect(format_args!(
                "alone-interface {address:#x} inside its own alone read"
            ));
            let premises = r2source::Premises::new();
            return Shared(Arc::new(unread(Unreadable::NotPrepared, premises)));
        }
        let view = View::new(db, true);
        let read = match alone_inputs(db, &view, (address, thumb)) {
            Err(reason) => unread(reason, r2source::Premises::new()),
            Ok((_, target, walk)) => {
                let stated = Stated {
                    resolver: Some(&view),
                    ..Stated::default()
                };
                crate::native::interface_read(&target, &view, address, &walk, stated)
            }
        };
        let read = Shared(Arc::new(read));
        // A read that had to be collected is the `CalleeReads` row itself: held there for its readers.
        if !matches!(read.0.facts, Err(crate::native::Unreadable::InterfaceOnly)) {
            db.deposit::<CalleeReads>([((address, thumb), read.clone())]);
        }
        read
    }
}

/// One callee resolved on its walk against its imports and what else is `stated` of its callees.
pub(super) fn callee_read<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    (address, thumb): (u64, bool),
    stated: Stated<'_>,
) -> CalleeRead {
    let view = View::new(db, true);
    match alone_inputs(db, &view, (address, thumb)) {
        Err(reason) => unread(reason, stated.premises()),
        Ok((_, target, walk)) => {
            // The database thread resolves what the statement asks of other bodies.
            let stated = Stated {
                resolver: Some(&view),
                ..stated
            };
            crate::native::callee_read(&target, &view, address, &walk, stated)
        }
    }
}

/// What reading one body takes from the database, asked in its row's frame: its machine, its
/// target and its walk, or why it has none to read.
fn alone_inputs<'a, S: Source + Sync + 'static>(
    db: &'a Db<ProgramInputs<S>>,
    view: &View<'a, S>,
    (address, thumb): (u64, bool),
) -> Result<(&'a crate::machine::Machine, NativeTarget<'a>, Arc<Walk>), Unreadable> {
    let target =
        (view.machine_in(thumb)).map(|machine| (machine, view.target_of(machine, address)));
    let walked = db
        .get::<Walked>(&(address, thumb))
        .expect("a walk asks for no callee");
    match (target, walked.resolved()) {
        (_, Err(_)) => Err(Unreadable::NotWalked),
        (Some((machine, Ok(target))), Ok(walk)) => Ok((machine, target, Arc::clone(walk))),
        _ => Err(Unreadable::NotPrepared),
    }
}

/// A body that has no read, for `reason`, under what its statement rests on.
fn unread(reason: Unreadable, premises: r2source::Premises) -> CalleeRead {
    let closed = r2source::Premises::from_iter([r2source::Premise::ClosedWorld]);
    CalleeRead {
        interface: None,
        facts: Err(reason),
        premises,
        mapping: if premises.is_empty() {
            closed
        } else {
            premises
        },
        skeleton: None,
    }
}

/// One body's alone read as the database thread gathered it for a worker, `Send`: the target less
/// its decoder, the walk whose lift the read takes, and the rows asked (D695, D716).
pub(super) struct AloneTask<'a> {
    parts: crate::native::TargetParts<'a>,
    walk: Arc<Walk>,
    gathered: super::snapshot::Gathered,
    address: u64,
}

/// What gathering one body's alone read gave: a task for a worker, the read itself where nothing
/// is left to prepare, or neither where only this thread decodes its capture again (D716).
pub(super) enum AloneGather<'a> {
    Task(Box<AloneTask<'a>>),
    Read(Box<CalleeRead>),
    Here,
}

/// Gather the alone read of `key`, in its row's frame: everything it asks the database, asked in
/// the order the read asks it (`CalleeReads`'s own `compute`), so the row records what it would.
pub(super) fn gather_alone<'a, S: Source + Sync + 'static>(
    db: &'a Db<ProgramInputs<S>>,
    (address, thumb): (u64, bool),
) -> AloneGather<'a> {
    let view = View::new(db, true);
    match alone_inputs(db, &view, (address, thumb)) {
        Err(reason) => AloneGather::Read(Box::new(unread(reason, r2source::Premises::new()))),
        Ok((_, target, walk)) if !walk.lifts_capture(&target) => AloneGather::Here,
        Ok((_, target, walk)) => AloneGather::Task(Box::new(AloneTask {
            parts: target.parts(),
            gathered: super::snapshot::Gathered::of(&view, &walk),
            walk,
            address,
        })),
    }
}

/// What a worker's alone read came to: its read, or a defect outside the read's own boundaries,
/// raised again on the database thread at its turn.
pub(super) type AloneOutcome =
    super::snapshot::Ran<Result<Box<CalleeRead>, crate::isolation::Panicked>>;

/// One body read alone on a worker, against `tables` and what was gathered for it, its lift its
/// walk's: pure, it touches no database and decodes nothing (D695, D716, D719).
pub(super) fn run_alone<S: Source + Sync>(
    tables: &super::snapshot::Tables<'_, S>,
    apart: crate::pool::Apart,
    task: AloneTask<'_>,
) -> AloneOutcome {
    let target = task.parts.target();
    let snapshot = super::snapshot::Snapshot::new(tables, task.gathered);
    let read = |snapshot: &super::snapshot::Snapshot<'_, S>| {
        let decodes = r2sleigh_lift::decodes_here();
        let read = crate::isolation::isolated(|| {
            crate::native::alone_read(&target, snapshot, task.address, &task.walk)
        });
        // A read that decoded on this thread is the database thread's.
        if r2sleigh_lift::decodes_here() != decodes {
            crate::native::AloneProgram::needs_decoder(snapshot);
        }
        read.map(Box::new)
    };
    apart.run(snapshot, read)
}

/// The type analysis sealed from one function's analysis.
pub(super) struct Sealed;

/// A sealing, a refusal, or why there is no analysis to seal.
#[derive(Clone)]
pub(super) enum Sealing {
    Sealed(Shared<SealedFunctionAnalysis>),
    Refused {
        response: Rc<EngineDecompileResponse>,
    },
    Unanalysed(NativeRefusal),
}

impl PartialEq for Sealing {
    fn eq(&self, other: &Self) -> bool {
        matches!((self, other), (Self::Sealed(one), Self::Sealed(other)) if one == other)
    }
}

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for Sealed {
    type Key = Key;
    type Value = Sealing;
    const NAME: &'static str = "sealed";
    /// The sealing while its request reads it, as the analysis it seals.
    const RETENTION: Retention = Retention::Newest;

    fn compute(db: &Db<ProgramInputs<S>>, key: &Key) -> Sealing {
        let analysis = db
            .get::<Analysed>(key)
            .expect("an analysis asks for no sealing");
        let prepared = match &analysis.0 {
            Ok(prepared) => prepared,
            Err(refusal) => return Sealing::Unanalysed(refusal.clone()),
        };
        let view = View::new(db, true);
        if let Err(refusal) = target(&view, key.0, key.1) {
            return Sealing::Unanalysed(refusal);
        }
        let control = db.inputs().control.clone();
        let sealed =
            crate::isolation::isolated(|| crate::native::sealed(&view, prepared, &control));
        let response = match sealed {
            Ok(Ok(sealed)) => return Sealing::Sealed(Shared(Arc::new(sealed))),
            Ok(Err(refused)) => Rc::from(refused),
            Err(panicked) => Rc::new(crate::panicked_decompile_response(
                prepared.name(),
                &panicked,
                crate::EnginePhase::Types,
            )),
        };
        Sealing::Refused { response }
    }
}

/// One function rendered: a session redraws what it rendered.
pub(super) struct Rendered;

/// A rendering: the C, or the record of why the function has none (ROADMAP D29).
#[derive(Clone)]
pub(super) struct Render(pub(super) Rc<Drawn>);

/// A rendering.
pub(super) struct Drawn {
    pub(super) rendering: super::Rendering,
}

impl PartialEq for Render {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for Rendered {
    type Key = Key;
    type Value = Render;
    const NAME: &'static str = "rendered";
    /// The newest rendering, which a redraw reads; another function's is drawn again.
    const RETENTION: Retention = Retention::Newest;

    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(name_decides_fact, reason = "printed")
    )]
    fn compute(db: &Db<ProgramInputs<S>>, key: &Key) -> Render {
        let entry = key.0;
        let control = db.inputs().control.clone();
        // A fact the container states, fixed for the program's life: no read to record.
        let language = db.inputs().source.container().languages.at(entry);
        let refused = |refusal: NativeRefusal| {
            let name = crate::native::AloneProgram::name_at(&View::new(db, true), entry);
            let name = name.as_ref().map(|name| name.text());
            let rendering = super::Rendering::of_refusal(name, entry, language, refusal);
            Render(Rc::new(Drawn { rendering }))
        };
        // D32's admission is the container's fact, asked before any analysis is paid for.
        if let Err(unadmitted) = crate::route::admitted(&db.inputs().source.container().arch) {
            return refused(unadmitted);
        }
        let analysis = db
            .get::<Analysed>(key)
            .expect("an analysis asks for no rendering");
        let prepared = match &analysis.0 {
            Ok(prepared) => prepared,
            Err(refusal) => return refused(refusal.clone()),
        };
        let function = prepared.artifact().artifact().function();
        let definition = r2dec::rendered_name_of(function.name.as_deref(), entry);
        let unread = prepared.unread().to_vec();
        let sealing = db
            .get::<Sealed>(key)
            .expect("a sealing asks for no rendering");
        let response = match &*sealing {
            Sealing::Sealed(sealed) => {
                let render = || EngineSession::new().render_sealed(&sealed.0, &control);
                crate::isolation::isolated(render).unwrap_or_else(|panicked| {
                    let phase = crate::EnginePhase::Structuring;
                    crate::panicked_decompile_response(&sealed.0.function_name, &panicked, phase)
                })
            }
            Sealing::Refused { response, .. } => EngineDecompileResponse::clone(response),
            Sealing::Unanalysed(refusal) => return refused(refusal.clone()),
        };
        let rendering = super::Rendering {
            response: response.into(),
            definition,
            unread,
            language,
            member_arities: member_arities(prepared.artifact().artifact()),
        };
        Render(Rc::new(Drawn { rendering }))
    }
}

/// Each proven member call's instruction and its contract's declared parameter count (D272).
/// A floor states no exact callee, so it names no arity. O(member calls x log).
fn member_arities(artifact: &r2ssa::SsaArtifact) -> Vec<(r2ssa::InstId, usize)> {
    let mut arities = (artifact.member_calls().proven())
        .filter_map(|(site, _)| {
            let at = artifact.facts().call_sites.by_id.get(&site)?.at;
            let callee = artifact
                .call_site_interface(site)?
                .exact_callee_interface()?;
            Some((at, callee.parameters().len()))
        })
        .collect::<Vec<_>>();
    arities.sort_unstable();
    arities
}
