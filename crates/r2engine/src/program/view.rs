//! The program as a query reads it: every fact through the database, every byte recorded.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::LoaderWrite;
use crate::machine::Machine;

use super::starts::{Stated, StatedStarts};
use super::{Container, Imports, NameDb, Names, ProgramInputs, Source, naming};
use crate::native::{NativeRefusal, NativeTarget};
use crate::query::db::Db;

/// Which instruction set the code the survey found is in.
pub(super) fn modes<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
) -> Arc<super::requests::ModeMap> {
    let modes = db.get::<super::requests::Modes>(&());
    Arc::clone(&modes.expect("the survey reads no modes"))
}

/// How this program spells a word in memory: the container states it, not the decoder (ARM BE8).
pub(super) fn endian<S: Source>(source: &S) -> r2il::Endianness {
    endianness(source.container().arch.endian)
}

/// The lift's spelling of a byte order the container states.
pub(super) fn endianness(endian: super::Endian) -> r2il::Endianness {
    match endian {
        super::Endian::Little => r2il::Endianness::Little,
        super::Endian::Big => r2il::Endianness::Big,
    }
}

/// One open program, read through its database. Its tables are the held ones, shared by `Arc` with
/// a worker's snapshot (D695).
pub(crate) struct View<'a, S: Source + Sync + 'static> {
    pub(super) db: &'a Db<ProgramInputs<S>>,
    names: Arc<NameDb>,
    imports: Arc<naming::Linkage>,
    /// Where the container states a function begins, which bounds every body walk.
    starts: Arc<StatedStarts>,
    /// Which set the code discovery found is in; empty for discovery itself, which decides it.
    modes: Arc<super::requests::ModeMap>,
    /// Whether the body walked through this view is Thumb, where the query's key states it.
    walking: Option<bool>,
    /// Whether a body's supervisor calls are sealed for the ones that halt; discovery decides its own.
    halts: bool,
}

impl<S: Source + Sync + 'static> Clone for View<'_, S> {
    fn clone(&self) -> Self {
        Self {
            db: self.db,
            names: Arc::clone(&self.names),
            imports: Arc::clone(&self.imports),
            starts: Arc::clone(&self.starts),
            modes: Arc::clone(&self.modes),
            walking: self.walking,
            halts: self.halts,
        }
    }
}

impl<'a, S: Source + Sync + 'static> View<'a, S> {
    /// The program's default target less its decoder, which states what a slot's import row says.
    fn slot_rows(&self) -> Option<crate::native::TargetParts<'a>> {
        let walker = super::returns::Walking::new(self.clone(), false).ok()?;
        Some(walker.target(false).parts())
    }

    /// The view a query reads through; the names, the stubs, the stated starts and, where asked, the modes are asked once.
    pub(super) fn new(db: &'a Db<ProgramInputs<S>>, with_modes: bool) -> Self {
        let imports = db.get::<Imports>(&()).expect("the imports ask for nothing");
        let names = db.get::<Names>(&());
        let names = names.expect("the names ask only for the imports");
        let starts = (db.get::<Stated>(&())).expect("the stated starts ask only for the imports");
        let modes = match with_modes {
            true => modes(db),
            false => Arc::default(),
        };
        Self {
            db,
            names: Arc::clone(&names),
            imports: Arc::clone(&imports),
            starts: Arc::clone(&starts),
            modes,
            walking: None,
            halts: with_modes,
        }
    }

    /// The same view walking one body in the set its key states, so a callee's set is the
    /// transfer's and no mode is read.
    pub(super) fn walking(self, thumb: bool) -> Self {
        Self {
            walking: Some(thumb),
            ..self
        }
    }

    /// The set a call enters `callee` in: the walk's unless the transfer states the other one.
    fn entered(&self, callee: u64, foreign: bool) -> bool {
        match self.walking {
            _ if self.machine_in(true).is_none() => false,
            Some(thumb) => thumb != foreign,
            None => self.thumb_at(callee),
        }
    }

    /// Where the container states a function begins.
    pub(super) fn stated_starts(&self) -> &StatedStarts {
        &self.starts
    }

    /// The same starts, shared with a worker's snapshot (D696).
    pub(super) fn starts_shared(&self) -> Arc<StatedStarts> {
        Arc::clone(&self.starts)
    }

    /// Which convention each function runs under, and each one's held model, for a worker's
    /// snapshot (D696): `None` where the program assembled none.
    pub(super) fn rulings(&self) -> Option<(super::Rulings, super::snapshot::Models)> {
        let rulings = self.db.inputs().machines().ok()?.rulings.clone();
        let models = (rulings.ids())
            .map(|id| {
                let model = self.db.get::<super::Convention>(&id).ok();
                (id, model.and_then(|model| (*model).as_ref().ok().cloned()))
            })
            .collect();
        Some((rulings, models))
    }

    /// The program's linkage code: its stubs and the sections that hold only linkage code.
    pub(super) fn linkage(&self) -> &naming::Linkage {
        &self.imports
    }

    /// The same linkage, shared with a worker's snapshot (D695).
    pub(super) fn linkage_shared(&self) -> Arc<naming::Linkage> {
        Arc::clone(&self.imports)
    }

    /// What this binary calls each address it names, shared with a worker's snapshot (D695).
    pub(super) fn names(&self) -> Arc<NameDb> {
        Arc::clone(&self.names)
    }

    pub(super) fn source(&self) -> &'a S {
        &self.db.inputs().source
    }

    /// Why the program's decoders did not load, where they did not.
    pub(super) fn unloaded(&self) -> Option<crate::native::Unassembled> {
        self.db.inputs().machines().err()
    }

    /// The decoder for one instruction set.
    pub(super) fn machine_in(&self, thumb: bool) -> Option<&'a Machine> {
        match thumb {
            true => self.db.inputs().machines().ok()?.thumb.as_ref(),
            false => Some(&self.db.inputs().machines().ok()?.machine),
        }
    }

    /// Whether the code at this address is Thumb: the nearer of the mapping symbol below it and the body
    /// placing it (`ModeMap::at`), the symbol winning a tie; unplaced, the symbol, the code before it, ARM.
    pub(super) fn thumb_at(&self, vaddr: u64) -> bool {
        use super::requests::Mode;
        let inputs = self.db.inputs();
        let stated = inputs.mapped.range(..=vaddr).next_back();
        match (stated, self.modes.at(vaddr)) {
            (Some((at, thumb)), Some(Mode::Placed(placed))) if *at >= placed.from => *thumb,
            (_, Some(Mode::Placed(placed))) => placed.thumb,
            (Some((_, thumb)), _) => *thumb,
            (None, Some(Mode::After(thumb))) => thumb,
            (None, None) => false,
        }
    }

    pub(super) fn machine_at(&self, vaddr: u64) -> Option<&'a Machine> {
        self.machine_in(self.thumb_at(vaddr))
    }

    /// Everything about the machine the function at `entry` is written for: its decoder, and
    /// the convention its language uses.
    pub(super) fn target_of(
        &self,
        machine: &'a Machine,
        entry: u64,
    ) -> Result<NativeTarget<'a>, crate::native::NativeRefusal> {
        let inputs = self.db.inputs();
        let ruled = self
            .convention_at(entry)
            .map_err(NativeRefusal::Unassembled)?;
        let assembled = inputs.assembled_of(ruled.id);
        let mut target =
            self.target_under(machine, assembled.map_err(NativeRefusal::Unassembled)?)?;
        // A function under another convention than the program's places its imports under the program's.
        if let Some(program) = inputs.assembled().filter(|it| it.convention != ruled.id) {
            target.program = Some(self.convention_of(program)?);
        }
        Ok(target)
    }

    /// The convention the function at `entry` runs under: its held `CalleeConvention`.
    pub(super) fn convention_at(
        &self,
        entry: u64,
    ) -> Result<super::Ruled, crate::native::Unassembled> {
        let ruled = self.db.get::<super::CalleeConvention>(&entry);
        (*ruled.expect("the convention asks for nothing")).clone()
    }

    /// A decoder under the program's default convention, for a walk that reads no boundary.
    pub(super) fn decoder_of(
        &self,
        machine: &'a Machine,
    ) -> Result<NativeTarget<'a>, crate::Refusal> {
        let assembled = self.db.inputs().assembled();
        let assembled = assembled.ok_or(crate::Refusal::NoDefaultConvention)?;
        Ok(self.target_under(machine, assembled)?)
    }

    /// One convention's held model and the specification it reads.
    fn convention_of(
        &self,
        assembled: &'a super::Assembled,
    ) -> Result<crate::native::Assembly<'a>, NativeRefusal> {
        let model = self.db.get::<super::Convention>(&assembled.convention);
        let model = model.map_err(NativeRefusal::from)?;
        Ok(crate::native::Assembly {
            convention: (*model).clone()?,
            compiler: &assembled.compiler,
        })
    }

    /// What a call runs under from the program's default convention: its held `AnyCall` model.
    pub(super) fn default_calls(&self) -> Option<std::sync::Arc<r2ssa::ConventionModel>> {
        let assembled = self.db.inputs().assembled()?;
        let model = self.db.get::<super::AnyCall>(&assembled.convention).ok()?;
        (*model).as_ref().ok().cloned()
    }

    /// The machine under one convention, its model the program's held one.
    fn target_under(
        &self,
        machine: &'a Machine,
        assembled: &'a super::Assembled,
    ) -> Result<NativeTarget<'a>, NativeRefusal> {
        let inputs = self.db.inputs();
        let machines = inputs.machines().map_err(NativeRefusal::Unassembled)?;
        let assembly = self.convention_of(assembled)?;
        let call = self.db.get::<super::AnyCall>(&assembled.convention);
        let call = call.map_err(NativeRefusal::from)?;
        Ok(NativeTarget {
            arch: machine.tables(),
            decoder: Some(&machine.disasm),
            program_counter: machine.disasm.program_counter(),
            cpu: machine.cpu,
            convention: assembly.convention,
            call: (*call).clone()?,
            compiler: assembly.compiler,
            program: None,
            dwarf: &machine.dwarf,
            imports: &machines.imports,
            declarations: &inputs.source.container().declarations,
            data_model: machines.data_model,
            premises: crate::native::accepted_premises(),
        })
    }

    pub(super) fn target(&self, addr: u64) -> Result<NativeTarget<'a>, crate::Refusal> {
        let machine = self.machine_at(addr);
        let machine = machine.ok_or(crate::Refusal::NoSpecification)?;
        Ok(self.target_of(machine, addr)?)
    }

    /// `ComesBack`'s key: a callee and whether it is entered in Thumb, which only a machine with
    /// both sets can be.
    pub(super) fn returns_key(&self, callee: u64, thumb: bool) -> (u64, bool) {
        (callee, thumb && self.machine_in(true).is_some())
    }

    /// Whether the code after a call to `callee`, Thumb where `thumb`, is kept: false only where
    /// the program proves it never comes back, or a runtime model says so under a granted premise.
    pub(super) fn comes_back(&self, callee: u64, thumb: bool) -> bool {
        self.db
            .get::<super::returns::ComesBack>(&self.returns_key(callee, thumb))
            .map_or(true, |answer| answer.kept_after())
    }

    /// Why nothing decides whether a call to `callee` comes back, where nothing does (D797).
    pub(super) fn unknown_return(
        &self,
        callee: u64,
        thumb: bool,
    ) -> Option<crate::discovery::ReturnUnknown> {
        let key = self.returns_key(callee, thumb);
        self.db
            .get::<super::returns::ComesBack>(&key)
            .ok()?
            .unknown()
    }

    /// Why a call to `callee` never comes back, where `ComesBack` says it does not.
    pub(super) fn exit(&self, callee: u64, thumb: bool) -> Option<crate::discovery::Never> {
        let key = self.returns_key(callee, thumb);
        self.db
            .get::<super::returns::ComesBack>(&key)
            .ok()?
            .never()
            .cloned()
    }
}

impl<S: Source + Sync + 'static> crate::query::Decoders for View<'_, S> {
    fn at(&self, vaddr: u64) -> Option<crate::machine::Decoder<'_>> {
        self.machine_at(vaddr).map(Machine::decoder)
    }
}

impl<S: Source + Sync + 'static> crate::body::Bytes for View<'_, S> {
    fn loader_writes(&self) -> &[LoaderWrite] {
        &self.source().container().loader_writes
    }

    fn permanence(&self, range: &std::ops::Range<u64>) -> super::Permanence {
        self.source().container().permanence(range)
    }

    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let read = self.source().read(vaddr, max)?;
        // Only what is mapped: no write can land in the unmapped rest.
        self.db
            .reads(vaddr..vaddr.saturating_add(read.len() as u64));
        Some(read)
    }

    /// The segment the container states holds this address; no write moves it.
    fn region(&self, vaddr: u64) -> Option<crate::body::Region> {
        region_in(self.source().container(), vaddr)
    }

    fn patched(&self, vaddr: u64) -> bool {
        self.source().patched(vaddr)
    }

    fn poll(&self) {
        self.db.poll();
    }
}

impl<S: Source + Sync + 'static> crate::body::Program for View<'_, S> {
    fn is_entry(&self, vaddr: u64) -> bool {
        self.starts.holds(vaddr)
    }

    fn returns(&self, callee: u64, foreign: bool) -> bool {
        self.comes_back(callee, self.entered(callee, foreign))
    }

    fn exit(&self, callee: u64, foreign: bool) -> Option<crate::discovery::Never> {
        View::exit(self, callee, self.entered(callee, foreign))
    }

    fn unknown_return(&self, callee: u64, foreign: bool) -> Option<r2source::ReturnUnknown> {
        View::unknown_return(self, callee, self.entered(callee, foreign))
    }

    /// A call through a slot that is not a kept loader binding is opaque, so it comes back.
    fn exit_through(&self, slot: u64) -> Option<crate::discovery::Never> {
        crate::stated::sealed_import(self, slot)?;
        return_through_in(self, &self.slot_rows()?, slot)?
            .never()
            .cloned()
    }

    fn unknown_through(&self, slot: u64) -> Option<r2source::ReturnUnknown> {
        crate::stated::sealed_import(self, slot)?;
        return_through_in(self, &self.slot_rows()?, slot)?.unknown()
    }

    fn halts_on_through(&self, slot: u64) -> Option<crate::body::Halting> {
        crate::stated::sealed_import(self, slot)?;
        halts_on_through_in(self, &self.slot_rows()?, slot)
    }

    fn halts_on(&self, callee: u64) -> Option<crate::body::Halting> {
        let halting = self.db.get::<super::HaltingStubs>(&()).ok()?;
        halting.get(&callee).copied()
    }

    fn holds_values(&self) -> bool {
        let halting = self.db.get::<super::HaltingStubs>(&()).ok();
        self.binds_handles() || halting.is_some_and(|halting| !halting.is_empty())
    }

    fn binds_handles(&self) -> bool {
        self.source().container().format == r2abi::statement::Format::Pe
    }

    fn interrupt_halts(&self, arch: &str, vector: u64) -> Option<r2source::Citation> {
        r2source::Citation::interrupt(&super::kernel(self.source().container()), arch, vector)
    }

    fn supervisor_halts(&self, entry: u64, instruction: u64) -> Option<r2source::Citation> {
        let thumb = self.walking.unwrap_or_else(|| self.thumb_at(entry));
        let halts = self.halts.then(|| {
            self.db
                .get::<super::analysis::SupervisorHalts>(&(entry, thumb))
        });
        halts?.ok()?.0.get(&instruction).copied()
    }

    fn yields_through(&self, slot: u64) -> Option<(r2source::CanonicalStorageId, r2abi::Handle)> {
        crate::stated::sealed_import(self, slot)?;
        yields_through_in(self, &self.slot_rows()?, slot)
    }

    fn return_address_register(&self) -> Option<r2il::Varnode> {
        let assembled = self.db.inputs().assembled();
        assembled.and_then(|held| held.link.clone())
    }

    fn landing_pad(&self, last: u64) -> Option<u64> {
        self.source().container().unwind.unwind(last).pad()
    }
}

impl<S: Source + Sync + 'static> crate::native::AloneProgram for View<'_, S> {
    /// The request's control, which can stop the work but never enters an answer.
    fn control(&self) -> crate::EngineExecutionControl {
        self.db.inputs().control.clone()
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        name_in(&self.names, &self.db.inputs().slots, vaddr)
    }

    fn holds_static_data(&self, vaddr: u64) -> bool {
        self.db.inputs().static_data.holds(vaddr)
    }

    fn static_data(&self) -> &[(u64, u64)] {
        self.db.inputs().static_data.ranges()
    }

    fn holds_code(&self, vaddr: u64) -> bool {
        self.db.inputs().holds_code(vaddr)
    }

    fn places_function(&self, vaddr: u64) -> bool {
        self.db.inputs().places_function(vaddr)
    }

    fn frame_saves(&self, entry: u64) -> Vec<r2source::SourceFrameSave> {
        frame_saves_in(self.source().container(), entry)
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        &self.db.inputs().extents
    }

    fn language_at(&self, vaddr: u64) -> r2abi::statement::SourceLanguage {
        self.source().container().languages.at(vaddr)
    }

    fn load_base(&self) -> r2abi::statement::LoadBase {
        self.source().container().posture.load
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        import_in(&self.imports, &self.db.inputs().slots, vaddr)
    }

    fn kept_at(&self, entry: u64) -> Option<std::collections::BTreeSet<r2ssa::CanonicalStorageId>> {
        let key = (entry, self.thumb_at(entry));
        let summary = self.db.get::<super::fates::Summary>(&key).ok()?;
        (*summary)
            .as_ref()
            .map(|summary| summary.kept.kept_registers().collect())
    }

    fn restored_at(
        &self,
        entry: u64,
    ) -> Option<std::collections::BTreeSet<r2ssa::CanonicalStorageId>> {
        let key = (entry, self.thumb_at(entry));
        let row = self.db.get::<super::fates::RegisterEffects>(&key).ok()?;
        (*row)
            .as_ref()
            .map(|row| row.registers(&row.restored).collect())
    }

    fn site_convention_at(&self, callee: u64) -> Option<std::sync::Arc<r2ssa::ConventionModel>> {
        let machines = self.db.inputs().machines().ok()?;
        let ruled = || self.convention_at(callee).ok();
        let model = |id| {
            let model = self.db.get::<super::Convention>(&id).ok()?;
            (*model).as_ref().ok().cloned()
        };
        let default = machines.rulings.default();
        site_convention_in(
            self.import_at(callee),
            &machines.imports,
            default,
            ruled,
            model,
        )
    }
}

impl<S: Source + Sync + 'static> crate::native::Program for View<'_, S> {
    fn note_rebuilt(&self) {
        self.db.note_rebuilt();
    }

    /// A callee resolved against the owners of its result and its arity.
    fn read_callee(
        &self,
        address: u64,
        _read: &mut dyn FnMut() -> crate::native::CalleeRead,
    ) -> std::sync::Arc<crate::native::CalleeRead> {
        let node = (address, self.thumb_at(address));
        let read = self.db.get::<super::resolved::Resolved>(&node);
        let read = read.expect("a callee's read asks for no other root");
        std::sync::Arc::clone(&read.0)
    }

    fn callee_statement(
        &self,
        address: u64,
        _read: &mut dyn FnMut() -> crate::native::CalleeRead,
    ) -> std::sync::Arc<crate::native::CalleeRead> {
        let key = (address, self.thumb_at(address));
        let read = self.db.get::<super::analysis::CalleeReads>(&key);
        std::sync::Arc::clone(&read.expect("a statement asks for no other root").0)
    }

    fn callee_writes(&self, address: u64) -> Option<r2ssa::call_reads::StackWrites> {
        let key = (address, self.thumb_at(address));
        let composed = self.db.get::<super::writes::IncomingWrites>(&key).ok()?;
        composed.writes.clone()
    }

    /// The result `CallBoundary` decided for the function at `entry` from its open read's supply
    /// (doc/adr-result-side.md, section 3; D317).
    fn closed_result(&self, entry: u64) -> Option<r2source::SourceClosedDecision> {
        use super::fates::{CallBoundary, CalleeKey, World};
        let key = (CalleeKey::Entry(entry), World::Closed);
        let boundary = self.db.get::<CallBoundary>(&key).ok()?;
        match boundary.as_ref() {
            Some(CallBoundary::Sites { result, .. }) => result.decision(),
            _ => None,
        }
    }

    fn target_at(&self, vaddr: u64) -> Option<NativeTarget<'_>> {
        self.target(vaddr).ok()
    }

    fn reads_at(&self, entry: u64) -> Option<r2ssa::site_boundary::LaneReads> {
        let key = (entry, self.thumb_at(entry));
        let summary = self.db.get::<super::fates::Summary>(&key).ok()?;
        (*summary).as_ref().map(|summary| summary.reads.clone())
    }
}

/// The model a call to `callee` runs under where the program states it (`None`: `AnyCall`, RULING
/// 1.6, 2.6); the view and a worker's snapshot both rule it here (D696).
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(name_decides_fact, reason = "table lookup by C identifier")
)]
pub(super) fn site_convention_in(
    import: Option<r2abi::SymbolName>,
    imports: &crate::imports::Imports,
    default: Option<r2abi::ConventionId>,
    ruled: impl FnOnce() -> Option<super::Ruled>,
    model: impl FnOnce(r2abi::ConventionId) -> Option<Arc<r2ssa::ConventionModel>>,
) -> Option<Arc<r2ssa::ConventionModel>> {
    let id = match import {
        Some(name) => {
            imports.bound(name.text()).then_some(())?;
            default?
        }
        // A body takes its own model where it is stated; one under a refused row runs under the join.
        None => ruled().filter(|ruled| ruled.stated)?.id,
    };
    model(id).filter(|model| model.refused.is_none())
}

/// Whether `call [slot]` comes back, as the declaration of the import the loader seals in `slot`
/// states; `None` where the slot seals none, and the call is opaque. Both readers ask it here (D696).
pub(super) fn return_through_in(
    program: &dyn crate::native::AloneProgram,
    rows: &crate::native::TargetParts<'_>,
    slot: u64,
) -> Option<crate::discovery::Return> {
    crate::stated::sealed_import(program, slot)?;
    let declared = (rows.declarations(), rows.imports());
    crate::native::declared_return(declared, program, slot)
}

/// What the row of the import sealed at `slot` states through `pick` (given the import's name), and
/// the convention it is called under; `None` where no row binds it or the row states nothing there.
fn import_through_in<T>(
    program: &dyn crate::body::Bytes,
    rows: &crate::native::TargetParts<'_>,
    slot: u64,
    pick: impl Fn(&str, &r2abi::LibraryRow) -> Option<T>,
) -> Option<(T, Arc<r2source::ConventionModel>)> {
    let name = crate::stated::sealed_import(program, slot)?;
    let picked = (rows.imports().bind(name).ok()).and_then(|row| pick(name, row))?;
    Some((picked, Arc::clone(rows.convention())))
}

/// The argument register whose value halts a transfer through `slot`, as its import's cited row
/// states it.
pub(super) fn halts_on_through_in(
    program: &dyn crate::body::Bytes,
    rows: &crate::native::TargetParts<'_>,
    slot: u64,
) -> Option<crate::body::Halting> {
    let cited = |name: &str, row: &r2abi::LibraryRow| {
        Some((row.halts_on?, rows.imports().citation(name, row)?))
    };
    let (((index, halt), citation), model) = import_through_in(program, rows, slot, cited)?;
    let register = model.argument(r2abi::SlotClass::Integer, index.into());
    register.map(|register| (register, halt, citation))
}

/// The register a call through `slot` leaves holding the handle its import's row yields.
pub(super) fn yields_through_in(
    program: &dyn crate::body::Bytes,
    rows: &crate::native::TargetParts<'_>,
    slot: u64,
) -> Option<(r2source::CanonicalStorageId, r2abi::Handle)> {
    let (handle, model) = import_through_in(program, rows, slot, |_, row| row.yields)?;
    let register = model.result_registers(r2abi::SlotClass::Integer).next();
    register.map(|register| (register, handle))
}

/// The segment the container states holds `vaddr`; no write moves it.
pub(super) fn region_in(container: &Container, vaddr: u64) -> Option<crate::body::Region> {
    let segment = container.segment_at(vaddr)?;
    let (start, end) = segment.range();
    Some(crate::body::Region {
        start,
        end,
        file_end: segment.file_end(),
        execute: segment.permissions.execute,
        write: segment.permissions.write,
    })
}

/// What the program calls `vaddr`: the plain name, which keys the prototype table, else the import
/// the loader fills a slot there with.
pub(super) fn name_in(
    names: &NameDb,
    slots: &BTreeMap<u64, String>,
    vaddr: u64,
) -> Option<r2abi::SymbolName> {
    let slot = || slots.get(&vaddr).map(String::as_str);
    (names.text_at(vaddr).or_else(slot)).map(r2abi::SymbolName::new)
}

/// The import `vaddr` stands for: a stub's, else a loader slot's.
pub(super) fn import_in(
    linkage: &naming::Linkage,
    slots: &BTreeMap<u64, String>,
    vaddr: u64,
) -> Option<r2abi::SymbolName> {
    (linkage.stubs.get(&vaddr).map(|stub| &stub.symbol))
        .or_else(|| slots.get(&vaddr))
        .map(|name| r2abi::SymbolName::new(name.as_str()))
}

/// Whether the container states `vaddr` holds instructions: a section it says holds code, or,
/// where it states no sections, a region it maps executable.
pub(super) fn holds_code_in(
    code: Option<&r2types::ProgramExtents>,
    container: &Container,
    vaddr: u64,
) -> bool {
    match code {
        Some(code) => code.holds(vaddr),
        None => (container.segment_at(vaddr)).is_some_and(|segment| segment.permissions.execute),
    }
}

/// Whether a function can begin at `vaddr`: code the file holds bytes for (audit W29).
pub(super) fn places_function_in(
    code: Option<&r2types::ProgramExtents>,
    container: &Container,
    vaddr: u64,
) -> bool {
    holds_code_in(code, container, vaddr) && container.file_backed(vaddr, 1) > 0
}

/// The register saves the container's call-frame information states for the function at `entry`.
pub(super) fn frame_saves_in(container: &Container, entry: u64) -> Vec<r2source::SourceFrameSave> {
    (container.unwind.at(entry))
        .map(|frame| {
            (frame.saves.iter())
                .map(|(register, entry_offset)| r2source::SourceFrameSave {
                    register: *register,
                    entry_offset: *entry_offset,
                })
                .collect()
        })
        .unwrap_or_default()
}
