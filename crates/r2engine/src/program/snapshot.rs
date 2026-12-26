//! The program as an alone read or a survey walk asks it on a worker: no resolution, so no worker
//! reads another body (doc/adr-cold-closure.md, "D587 and D695 as built", "D696 as built").

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::Arc;

use r2source::{CanonicalStorageId, ConventionModel};

use super::naming::Linkage;
use super::starts::StatedStarts;
use super::{Container, LoaderWrite, Permanence, ProgramInputs, Source};
use crate::names::NameDb;
use crate::query::db::{Asks, ByteReads};

/// What every worker of one batch reads: `Sync` wherever the source is.
pub(super) struct Tables<'a, S> {
    source: &'a S,
    extents: &'a r2types::ProgramExtents,
    static_data: &'a r2types::ProgramExtents,
    code: Option<&'a r2types::ProgramExtents>,
    slots: &'a BTreeMap<u64, String>,
    names: Arc<NameDb>,
    linkage: Arc<Linkage>,
    control: crate::EngineExecutionControl,
}

impl<'a, S: Source + Sync + 'static> Tables<'a, S> {
    /// The tables the view reads, borrowed from the inputs and shared by `Arc`.
    pub(super) fn of(inputs: &'a ProgramInputs<S>, view: &super::View<'a, S>) -> Self {
        Self {
            source: &inputs.source,
            extents: &inputs.extents,
            static_data: &inputs.static_data,
            code: inputs.code.as_ref(),
            slots: &inputs.slots,
            names: view.names(),
            linkage: view.linkage_shared(),
            control: inputs.control.clone(),
        }
    }
}

/// What a walk reads on any thread beside the bytes and the container, and the specifications a
/// worker makes its decoders of (D696, D719): held rows shared by `Arc`, `Sync`.
pub(super) struct Walks<'a> {
    starts: Arc<StatedStarts>,
    halting: Arc<BTreeMap<u64, crate::body::Halting>>,
    link: Option<r2il::Varnode>,
    /// Which convention each function runs under, and each convention's held model.
    rulings: super::Rulings,
    models: Models,
    /// The program's default target less its decoder: what a slot's import row states.
    pub(super) parts: crate::native::TargetParts<'a>,
    pub(super) primary: r2sleigh_lift::TrustedSleighProfile,
    pub(super) thumb: Option<r2sleigh_lift::TrustedSleighProfile>,
}

impl<'a> Walks<'a> {
    /// The walk's facts as the view holds them; `None` where a decoder names no specification a
    /// worker could load, which only the database thread decodes.
    pub(super) fn of<S: Source + Sync + 'static>(
        view: &super::View<'a, S>,
        primary: &crate::native::NativeTarget<'a>,
    ) -> Option<Self> {
        let profile = |thumb| view.machine_in(thumb).map(|machine| machine.profile);
        let thumb = match profile(true) {
            Some(thumb) => Some(thumb?),
            None => None,
        };
        let halting = view.db.get::<super::HaltingStubs>(&()).ok()?;
        let (rulings, models) = view.rulings()?;
        Some(Self {
            starts: view.starts_shared(),
            halting: Arc::new((*halting).clone()),
            link: (view.db.inputs().assembled()).and_then(|held| held.link.clone()),
            rulings,
            models,
            parts: primary.parts(),
            primary: profile(false)??,
            thumb,
        })
    }
}

impl Walks<'_> {
    /// Whether a call to `callee`, entered in Thumb where `thumb`, comes back as a worker's round
    /// reads it: a declaration `snapshot` states, else whether it joined `returning` (D696).
    pub(super) fn comes_back<S: Source>(
        &self,
        snapshot: &Snapshot<'_, S>,
        returning: &BTreeSet<u64>,
        (callee, thumb): (u64, bool),
    ) -> bool {
        let rows = (self.parts.declarations(), self.parts.imports());
        let declared = |at| crate::native::declared_return(rows, snapshot, at);
        let oracle = crate::discovery::Oracle {
            known: None,
            returning,
        };
        oracle.comes_back(declared, callee, thumb)
    }
}

/// What a worker's read came to under [`Apart::run`](crate::pool::Apart).
pub(super) enum Ran<T> {
    /// Its value and what it took beyond what was gathered.
    Read(T, Read),
    /// The database thread's to read: a question the snapshot did not answer (`missed`), or the
    /// `Missed` test mode's refusal.
    Here {
        missed: bool,
    },
    Stopped,
}

impl crate::pool::Apart {
    /// Every worker read's one protocol: `read` against `snapshot`, its stop caught, what it took
    /// kept, and a missed question handed back to the database thread (D763).
    pub(super) fn run<'a, S: Source, T>(
        self,
        snapshot: Snapshot<'a, S>,
        read: impl FnOnce(&Snapshot<'a, S>) -> T,
    ) -> Ran<T> {
        let ran = crate::Stopped::caught(|| read(&snapshot));
        let taken = snapshot.into_read();
        match ran {
            Err(crate::Stopped) => Ran::Stopped,
            Ok(_) if taken.missed || self.misses() => Ran::Here {
                missed: taken.missed,
            },
            Ok(value) => Ran::Read(value, taken),
        }
    }
}

/// Each convention's held model, by id: what a worker's call runs under.
pub(super) type Models = BTreeMap<r2abi::ConventionId, Option<Arc<ConventionModel>>>;

/// Each call target a read asked the model of, and the model it was told.
pub(super) type Conventions = Vec<(u64, Option<Arc<ConventionModel>>)>;

/// A body's supervisor seal as its reader's view says: none (a table read's), its `SupervisorHalts`
/// row, or one nothing gathered, which a read asking it misses.
#[derive(Default)]
pub(super) enum Supervisor {
    #[default]
    Unsealed,
    Sealed(Arc<BTreeMap<u64, r2source::Citation>>),
    Ungathered,
}

/// The rows the database thread asked for one body before a worker reads it alone: what its calls
/// run under and what each body it calls keeps. Gathered in the order the read asks them.
#[derive(Default)]
pub(super) struct Gathered {
    conventions: BTreeMap<u64, Option<Arc<ConventionModel>>>,
    kept: BTreeMap<u64, Option<BTreeSet<CanonicalStorageId>>>,
    /// The root's own restores and its entry, which its recovery reads (D758).
    restored: Option<(u64, Option<BTreeSet<CanonicalStorageId>>)>,
}

/// Whether a call comes back as a body's table read asks it (`View::returns`), from the survey's
/// answers: by its callee and the set it is entered in, the body walked in `thumb` (D696).
pub(super) struct Answers<'a> {
    pub(super) answers: &'a BTreeMap<(u64, bool), crate::discovery::Return>,
    pub(super) thumb: bool,
    /// Whether the program has a Thumb decoder, without which no call is entered in Thumb.
    pub(super) both: bool,
}

impl Gathered {
    /// What an alone read of `walk` asks the database, asked through `view` in the read's order
    /// (`declare_imports`, then `Callees::keep`). `O(targets)` held rows.
    pub(super) fn of<S: Source + Sync + 'static>(
        view: &super::View<'_, S>,
        walk: &crate::native::Walk,
    ) -> Self {
        use crate::native::AloneProgram;
        let mut gathered = Self::conventions(view, crate::native::alone_targets(walk, view));
        for body in crate::native::alone_kept(walk, view) {
            gathered.kept.insert(body, view.kept_at(body));
        }
        let entry = walk.body().entry;
        gathered.restored = Some((entry, view.restored_at(entry)));
        gathered
    }

    /// What each of `targets` runs under, asked through `view` (`declare_imports`' question).
    pub(super) fn conventions<S: Source + Sync + 'static>(
        view: &super::View<'_, S>,
        targets: impl IntoIterator<Item = u64>,
    ) -> Self {
        use crate::native::AloneProgram;
        let mut gathered = Self::default();
        for target in targets {
            let model = view.site_convention_at(target);
            gathered.conventions.insert(target, model);
        }
        gathered
    }
}

/// One body's read on a worker, its byte ranges recorded and its work counted apart; a question
/// nothing gathered answers, or a decode with no decoder, is `missed`: the database thread reads it.
pub(super) struct Snapshot<'a, S> {
    tables: &'a Tables<'a, S>,
    gathered: Gathered,
    /// What a walk reads, where this snapshot walks a body.
    walks: Option<&'a Walks<'a>>,
    /// Whether a call comes back, where this snapshot reads a body's tables.
    answers: Option<Answers<'a>>,
    control: crate::EngineExecutionControl,
    reads: ByteReads,
    /// The answers `answers` gave, by key, in the order read: the row's to read again.
    asked: Asks<(u64, bool)>,
    /// The models the rulings gave, in the order read: the row's to read again.
    ruled: Asks<(u64, Option<Arc<ConventionModel>>)>,
    /// What the body's supervisor calls are sealed to.
    supervisor: Supervisor,
    /// Each callee whose argument registers `pointer_use` read, and the model it read them from.
    targets: Asks<(u64, Option<Arc<ConventionModel>>)>,
    missed: Cell<bool>,
}

/// What one read on a worker took beyond what was gathered: its byte ranges and its work counts.
pub(super) struct Read {
    pub(super) reads: ByteReads,
    pub(super) control: crate::EngineExecutionControl,
    /// What the read took from the snapshot that the database holds a row for.
    pub(super) checks: Checks,
    pub(super) missed: bool,
}

/// What a read took from a snapshot that the database holds a row for: each asked again in the
/// frame of the row the read is for, which makes them its dependencies, and compared (D696).
pub(super) struct Checks {
    /// Each `ComesBack` row the read took from the survey's answers.
    asked: Vec<(u64, bool)>,
    /// Each call target the read ruled the convention of, and the model it ruled.
    ruled: Conventions,
    /// Each callee whose convention's argument registers `pointer_use` read, and its model.
    targets: Conventions,
}

impl Checks {
    /// Whether each answer and each convention the read took is the one the database holds, asked
    /// again in the frame running; a `ComesBack` row nothing holds is never computed here.
    pub(super) fn same<S: Source + Sync + 'static>(
        &self,
        db: &crate::query::db::Db<ProgramInputs<S>>,
        answers: &BTreeMap<(u64, bool), crate::discovery::Return>,
    ) -> bool {
        use super::returns::ComesBack;
        let answered = |key: &(u64, bool)| {
            db.holds::<ComesBack>(key)
                && (db.get::<ComesBack>(key)).is_ok_and(|held| answers.get(key) == Some(&*held))
        };
        let view = super::View::new(db, false);
        let same =
            |model: &Option<Arc<ConventionModel>>, held: Option<&Arc<ConventionModel>>| match (
                model, held,
            ) {
                (Some(model), Some(held)) => Arc::ptr_eq(model, held),
                (model, held) => model.is_none() && held.is_none(),
            };
        let ruled = |(callee, model): &(u64, Option<Arc<ConventionModel>>)| {
            let held = crate::native::AloneProgram::site_convention_at(&view, *callee);
            same(model, held.as_ref())
        };
        let targets = |(callee, model): &(u64, Option<Arc<ConventionModel>>)| {
            let held = view.target(*callee).ok();
            same(model, held.as_ref().map(|target| &target.convention))
        };
        (self.asked.iter().all(answered) && self.ruled.iter().all(ruled))
            && self.targets.iter().all(targets)
    }
}

impl<'a, S: Source> Snapshot<'a, S> {
    pub(super) fn new(tables: &'a Tables<'a, S>, gathered: Gathered) -> Self {
        Self {
            tables,
            gathered,
            walks: None,
            answers: None,
            control: tables.control.apart(),
            reads: ByteReads::default(),
            asked: Asks::default(),
            ruled: Asks::default(),
            supervisor: Supervisor::Unsealed,
            targets: Asks::default(),
            missed: Cell::new(false),
        }
    }

    /// A snapshot one body's listing takes on a worker, as the reference index reads it: the
    /// walk's facts, the survey's answers and the body's supervisor seal (D717).
    pub(super) fn listing(
        tables: &'a Tables<'a, S>,
        walks: &'a Walks<'a>,
        answers: Answers<'a>,
        supervisor: Supervisor,
    ) -> Self {
        Self {
            supervisor,
            ..Self::reading(tables, walks, Gathered::default(), answers)
        }
    }

    /// Count a question this snapshot cannot answer: the database thread reads the body itself.
    pub(super) fn miss(&self) {
        self.missed.set(true);
    }

    /// A snapshot one body's table read takes on a worker: the conventions gathered for its calls,
    /// the walk's facts and the survey's answers (D696).
    pub(super) fn reading(
        tables: &'a Tables<'a, S>,
        walks: &'a Walks<'a>,
        gathered: Gathered,
        answers: Answers<'a>,
    ) -> Self {
        Self {
            walks: Some(walks),
            answers: Some(answers),
            ..Self::new(tables, gathered)
        }
    }

    /// A snapshot a survey walk reads on a worker: no rows gathered, the walk's facts (D696).
    pub(super) fn walking(tables: &'a Tables<'a, S>, walks: &'a Walks<'a>) -> Self {
        Self {
            walks: Some(walks),
            ..Self::new(tables, Gathered::default())
        }
    }

    /// The walk's facts, where this snapshot walks; a walk's question nothing holds is missed.
    fn walks(&self) -> Option<&'a Walks<'a>> {
        self.missed.set(self.missed.get() || self.walks.is_none());
        self.walks
    }

    /// What the read took: its byte ranges, its counts, whether a question went unanswered.
    pub(super) fn into_read(self) -> Read {
        Read {
            reads: self.reads,
            control: self.control,
            checks: Checks {
                asked: self.asked.into_inner(),
                ruled: self.ruled.into_inner(),
                targets: self.targets.into_inner(),
            },
            missed: self.missed.get(),
        }
    }

    /// The survey's answer for a call to `callee`, `foreign` where the transfer states the other
    /// set; a key it does not hold is missed, and the call read as coming back.
    fn answer(&self, callee: u64, foreign: bool) -> Option<&crate::discovery::Return> {
        let Some(reading) = &self.answers else {
            self.missed.set(true);
            return None;
        };
        let key = (callee, reading.both && reading.thumb != foreign);
        let answer = reading.answers.get(&key);
        match answer {
            Some(_) => self.asked.record(key),
            None => self.missed.set(true),
        }
        answer
    }

    fn container(&self) -> &Container {
        self.tables.source.container()
    }
}

impl<S: Source> crate::body::Bytes for Snapshot<'_, S> {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let read = self.tables.source.read(vaddr, max)?;
        // Only what is mapped: no write can land in the unmapped rest.
        let range = vaddr..vaddr.saturating_add(read.len() as u64);
        self.reads.record(range);
        Some(read)
    }

    fn region(&self, vaddr: u64) -> Option<crate::body::Region> {
        super::view::region_in(self.container(), vaddr)
    }

    fn patched(&self, vaddr: u64) -> bool {
        self.tables.source.patched(vaddr)
    }

    fn loader_writes(&self) -> &[LoaderWrite] {
        &self.container().loader_writes
    }

    fn permanence(&self, range: &Range<u64>) -> Permanence {
        self.container().permanence(range)
    }

    fn poll(&self) {
        if self.control.stopped() {
            crate::Stopped::throw();
        }
    }
}

impl<S: Source> crate::native::AloneProgram for Snapshot<'_, S> {
    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        super::view::name_in(&self.tables.names, self.tables.slots, vaddr)
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        super::view::import_in(&self.tables.linkage, self.tables.slots, vaddr)
    }

    fn control(&self) -> crate::EngineExecutionControl {
        self.control.clone()
    }

    fn holds_static_data(&self, vaddr: u64) -> bool {
        self.tables.static_data.holds(vaddr)
    }

    fn static_data(&self) -> &[(u64, u64)] {
        self.tables.static_data.ranges()
    }

    fn holds_code(&self, vaddr: u64) -> bool {
        super::view::holds_code_in(self.tables.code, self.container(), vaddr)
    }

    fn places_function(&self, vaddr: u64) -> bool {
        super::view::places_function_in(self.tables.code, self.container(), vaddr)
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        self.tables.extents
    }

    fn language_at(&self, vaddr: u64) -> r2abi::statement::SourceLanguage {
        self.container().languages.at(vaddr)
    }

    fn load_base(&self) -> r2abi::statement::LoadBase {
        self.container().posture.load
    }

    fn kept_at(&self, entry: u64) -> Option<BTreeSet<CanonicalStorageId>> {
        let kept = self.gathered.kept.get(&entry).cloned();
        self.missed.set(self.missed.get() || kept.is_none());
        kept.flatten()
    }

    fn restored_at(&self, entry: u64) -> Option<BTreeSet<CanonicalStorageId>> {
        let restored = (self.gathered.restored.as_ref()).filter(|(root, _)| *root == entry);
        self.missed.set(self.missed.get() || restored.is_none());
        restored.and_then(|(_, restored)| restored.clone())
    }

    fn site_convention_at(&self, callee: u64) -> Option<Arc<ConventionModel>> {
        if let Some(model) = self.gathered.conventions.get(&callee) {
            return model.clone();
        }
        // A table read rules it as the view does; an alone read asks only what was gathered.
        let Some(walks) = self.walks.filter(|_| self.answers.is_some()) else {
            self.missed.set(true);
            return None;
        };
        let ruled = || walks.rulings.convention_at(self.container(), callee).ok();
        let model = |id| walks.models.get(&id).cloned().flatten();
        let import = crate::native::AloneProgram::import_at(self, callee);
        let imports = walks.parts.imports();
        let model =
            super::view::site_convention_in(import, imports, walks.rulings.default(), ruled, model);
        self.ruled.record((callee, model.clone()));
        model
    }

    fn frame_saves(&self, entry: u64) -> Vec<r2source::SourceFrameSave> {
        super::view::frame_saves_in(self.container(), entry)
    }

    fn needs_decoder(&self) {
        self.missed.set(true);
    }
}

// No worker walk is decompiled, only listed or read for tables, so none asks why a call is
// undecided (`unknown_return`, `unknown_through`): that is the database thread's walk (D797).
impl<S: Source> crate::body::Program for Snapshot<'_, S> {
    fn is_entry(&self, vaddr: u64) -> bool {
        self.walks().is_some_and(|walks| walks.starts.holds(vaddr))
    }

    fn returns(&self, callee: u64, foreign: bool) -> bool {
        self.answer(callee, foreign)
            .is_none_or(crate::discovery::Return::kept_after)
    }

    fn exit(&self, callee: u64, foreign: bool) -> Option<crate::discovery::Never> {
        self.answer(callee, foreign)?.never().cloned()
    }

    fn supervisor_halts(&self, _entry: u64, instruction: u64) -> Option<r2source::Citation> {
        match &self.supervisor {
            Supervisor::Unsealed => None,
            Supervisor::Sealed(halts) => halts.get(&instruction).copied(),
            Supervisor::Ungathered => {
                self.miss();
                None
            }
        }
    }

    fn exit_through(&self, slot: u64) -> Option<crate::discovery::Never> {
        let walks = self.walks()?;
        super::view::return_through_in(self, &walks.parts, slot)?
            .never()
            .cloned()
    }

    fn halts_on_through(&self, slot: u64) -> Option<crate::body::Halting> {
        super::view::halts_on_through_in(self, &self.walks()?.parts, slot)
    }

    fn halts_on(&self, callee: u64) -> Option<crate::body::Halting> {
        self.walks()?.halting.get(&callee).copied()
    }

    fn holds_values(&self) -> bool {
        let halting = self.walks().is_some_and(|walks| !walks.halting.is_empty());
        crate::body::Program::binds_handles(self) || halting
    }

    fn binds_handles(&self) -> bool {
        self.container().format == r2abi::statement::Format::Pe
    }

    fn interrupt_halts(&self, arch: &str, vector: u64) -> Option<r2source::Citation> {
        r2source::Citation::interrupt(&super::kernel(self.container()), arch, vector)
    }

    fn yields_through(&self, slot: u64) -> Option<(CanonicalStorageId, r2abi::Handle)> {
        super::view::yields_through_in(self, &self.walks()?.parts, slot)
    }

    fn return_address_register(&self) -> Option<r2il::Varnode> {
        self.walks()?.link.clone()
    }

    fn landing_pad(&self, last: u64) -> Option<u64> {
        self.container().unwind.unwind(last).pad()
    }
}

impl<S: Source> crate::query::Parameters for Snapshot<'_, S> {
    /// As the view reads it, where the callee's convention places no argument in a held register:
    /// nothing; a held one asks the callee's pointer parameters, which the database thread reads.
    fn pointer_use(
        &self,
        callee: crate::query::Callee,
        held: &dyn Fn(&CanonicalStorageId) -> bool,
    ) -> Option<r2source::confidence::Basis> {
        let (crate::query::Callee::At(address) | crate::query::Callee::ThroughSlot(address)) =
            callee;
        let walks = self.walks()?;
        let ruled = walks.rulings.convention_at(self.container(), address).ok();
        let model = ruled.and_then(|ruled| walks.models.get(&ruled.id).cloned().flatten());
        self.targets.record((address, model.clone()));
        let arguments = model?.arguments(r2abi::SlotClass::Integer).to_vec();
        if arguments.iter().any(held) {
            self.miss();
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::Apart;

    /// What `apart` makes of a read on an empty image that misses a question where `missed`, or
    /// stops where `stops`.
    fn ran(apart: Apart, missed: bool, stops: bool) -> Ran<u8> {
        let image = super::super::reads::tests::Image {
            vaddr: 0,
            bytes: Vec::new(),
            container: Container::default(),
        };
        let extents = r2types::ProgramExtents::default();
        let tables = Tables {
            source: &image,
            extents: &extents,
            static_data: &extents,
            code: None,
            slots: &BTreeMap::new(),
            names: Arc::default(),
            linkage: Arc::default(),
            control: crate::EngineExecutionControl::default(),
        };
        let snapshot = Snapshot::new(&tables, Gathered::default());
        apart.run(snapshot, |snapshot| {
            if missed {
                snapshot.miss();
            }
            if stops {
                crate::Stopped::throw();
            }
            7
        })
    }

    /// A worker reads `__fastfail` against the kernel its container states: a PE's, never an
    /// ELF's (D229, D829).
    #[test]
    fn a_worker_reads_an_interrupt_against_the_containers_kernel() {
        use crate::body::Program;
        let halts = |format| {
            let container = Container {
                format,
                ..Container::default()
            };
            let image = super::super::reads::tests::Image {
                vaddr: 0,
                bytes: Vec::new(),
                container,
            };
            let extents = r2types::ProgramExtents::default();
            let tables = Tables {
                source: &image,
                extents: &extents,
                static_data: &extents,
                code: None,
                slots: &BTreeMap::new(),
                names: Arc::default(),
                linkage: Arc::default(),
                control: crate::EngineExecutionControl::default(),
            };
            Snapshot::new(&tables, Gathered::default()).interrupt_halts("x86-64", 0x29)
        };
        assert!(halts(r2abi::statement::Format::Pe).is_some());
        assert!(halts(r2abi::statement::Format::Elf).is_none());
    }

    /// A snapshot answers static data from the program's sections, whole and by address.
    #[test]
    fn a_snapshot_states_the_static_ranges() {
        use crate::native::AloneProgram;
        let image = super::super::reads::tests::Image {
            vaddr: 0,
            bytes: Vec::new(),
            container: Container::default(),
        };
        let extents = r2types::ProgramExtents::new([(0x40, 0x48)]);
        let tables = Tables {
            source: &image,
            extents: &extents,
            static_data: &extents,
            code: None,
            slots: &BTreeMap::new(),
            names: Arc::default(),
            linkage: Arc::default(),
            control: crate::EngineExecutionControl::default(),
        };
        let snapshot = Snapshot::new(&tables, Gathered::default());
        assert_eq!(snapshot.static_data(), [(0x40, 0x48)]);
        assert!(snapshot.holds_static_data(0x40));
    }

    /// Every worker path's one protocol (D763): a read whole, a missed question or the `Missed`
    /// mode handed back, a forced miss told apart from a real one, a stop as the request's.
    #[test]
    fn a_worker_read_is_kept_unless_it_missed_or_stopped() {
        assert!(matches!(ran(Apart::ByWork, false, false), Ran::Read(7, _)));
        let here = |ran| match ran {
            Ran::Here { missed } => Some(missed),
            _ => None,
        };
        assert_eq!(here(ran(Apart::ByWork, true, false)), Some(true));
        assert!(matches!(ran(Apart::ByWork, false, true), Ran::Stopped));
        #[cfg(feature = "pool_faults")]
        {
            assert_eq!(here(ran(Apart::Missed, false, false)), Some(false));
            assert_eq!(here(ran(Apart::Missed, true, false)), Some(true));
            assert!(matches!(ran(Apart::Missed, false, true), Ran::Stopped));
        }
    }
}
