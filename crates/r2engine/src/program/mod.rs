//! A program someone opened, and everything the engine derives from it.
//!
//! Whoever opened the binary hands over its bytes and what its container
//! states, through `Source`. The engine derives the rest -- the names, the
//! import stubs decoded out of their bytes, what is defined at each address --
//! and keeps it current as the bytes move. It never opens anything, so the
//! whole derivation runs just as well over a program built from byte literals.

mod ahead;
mod analysis;
mod arity;
mod containing;
mod fates;
pub mod info;
mod lines;
pub mod naming;
mod pointers;
mod ranks;
mod reads;
mod requests;
mod resolved;
mod returns;
mod shared_analyses;
mod slots;
mod snapshot;
pub mod source;
mod starts;
mod view;
mod writes;

use view::View;

/// A function by its entry and whether it is walked in Thumb: the key of each per-body row.
type FunctionKey = (u64, bool);

pub(crate) use analysis::SealAsks;
pub use containing::{Containing, Uncontained};
pub use fates::World;
pub use requests::{
    AnalysisRefused, Block, EdgeKind, FunctionBlocks, FunctionGraph, FunctionListing, GraphBlock,
    GraphEdge, Header, RenderedResponse, Rendering, Syscall, Unfollowed,
};
pub use shared_analyses::SharedAnalyses;

pub use source::*;

use std::collections::BTreeMap;

use crate::machine::Machine;

use crate::names::NameDb;
use crate::native::{NativeRefusal, NativeTarget, Prepared, Unassembled};
use crate::query::Decoders;
use crate::query::db::{Db, Inputs, Query, Retention};

/// Everything a native request needs under one convention that is not the decoder itself.
pub(super) struct Assembled {
    convention: r2abi::ConventionId,
    /// The specification the convention reads, under its prototype.
    compiler: r2sleigh_lift::profile::LanguageProfile,
    /// The register a call returns through, in the coordinates the lift spells.
    link: Option<r2il::Varnode>,
}

/// The convention one function runs under, and whether a declaration or its language states it
/// rather than the program's default standing for nothing stated (doc/adr-call-boundary.md, S20).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Ruled {
    pub(super) id: r2abi::ConventionId,
    pub(super) stated: bool,
}

/// Which convention each function runs under, by the ids of those the program assembled: what
/// `CalleeConvention` reads, `Sync` so a worker's snapshot rules alike (D696).
#[derive(Clone)]
pub(super) struct Rulings {
    assembled: Result<r2abi::ConventionId, Unassembled>,
    go: Option<Result<r2abi::ConventionId, Unassembled>>,
    go_abi0: Option<Result<r2abi::ConventionId, Unassembled>>,
    go_unstated: Option<Result<r2abi::ConventionId, Unassembled>>,
    stated: BTreeMap<r2abi::ConventionId, Result<r2abi::ConventionId, Unassembled>>,
}

impl Rulings {
    /// The ids of the conventions the program assembled: its default, Go's three, each one stated.
    fn of(
        assembled: &Result<Assembled, Unassembled>,
        [go, go_abi0, go_unstated]: [&Option<Result<Assembled, Unassembled>>; 3],
        stated: &BTreeMap<r2abi::ConventionId, Result<Assembled, Unassembled>>,
    ) -> Self {
        let id = |held: &Result<Assembled, Unassembled>| {
            held.as_ref()
                .map(|held| held.convention)
                .map_err(Clone::clone)
        };
        Self {
            assembled: id(assembled),
            go: go.as_ref().map(id),
            go_abi0: go_abi0.as_ref().map(id),
            go_unstated: go_unstated.as_ref().map(id),
            stated: (stated.iter())
                .map(|(key, held)| (*key, id(held)))
                .collect(),
        }
    }

    /// The convention the function at `entry` runs under: the one its declaration states, else its
    /// language's (Go: ABIInternal, ABI0 where pclntab marks assembly, else refused). O(log functions).
    pub(super) fn convention_at(
        &self,
        container: &Container,
        entry: u64,
    ) -> Result<Ruled, Unassembled> {
        let declared = container.declarations.function_at(entry);
        let (arch, bits) = (&container.arch.name, container.arch.bits);
        let stated =
            declared.map_or(Ok(None), |it| stated_convention(arch, bits, it.convention))?;
        let ruled = |held: &Result<r2abi::ConventionId, Unassembled>, stated| match held {
            Ok(id) => Ok(Ruled { id: *id, stated }),
            Err(why) => Err(why.clone()),
        };
        if let Some(id) = stated
            && let Some(held) = self.stated.get(&id)
        {
            return ruled(held, true);
        }
        let languages = &container.languages;
        match (&self.go, &self.go_abi0, languages.at(entry)) {
            (Some(go), None, SourceLanguage::Go) => ruled(go, true),
            (Some(go), Some(abi0), SourceLanguage::Go) => match &languages.go_assembly {
                Some(assembly) if assembly.contains(&entry) => ruled(abi0, true),
                Some(_) => ruled(go, true),
                None => ruled(self.go_unstated.as_ref().unwrap_or(abi0), false),
            },
            // A declaration stating the default is a statement of it; no declaration is none.
            _ => ruled(&self.assembled, stated.is_some()),
        }
    }

    /// Every convention id a function may run under.
    pub(super) fn ids(&self) -> impl Iterator<Item = r2abi::ConventionId> + '_ {
        let go = [&self.go, &self.go_abi0, &self.go_unstated];
        (std::iter::once(&self.assembled).chain(go.into_iter().flatten()))
            .chain(self.stated.values())
            .filter_map(|held| held.as_ref().ok().copied())
    }

    /// The program's default convention, where it assembled one.
    pub(super) fn default(&self) -> Option<r2abi::ConventionId> {
        self.assembled.as_ref().ok().copied()
    }
}

/// The decoders for a program's instruction sets and what a native request needs of them.
struct Machines {
    machine: Machine,
    /// The same instruction set with TMode set, where the architecture has
    /// one. Which functions it decodes is what `modes` says.
    thumb: Option<Machine>,
    assembled: Result<Assembled, Unassembled>,
    /// What a Go function needs, where the container states any: Go's convention by its
    /// toolchain's version (doc/adr-language-profile.md, LP1).
    go: Option<Result<Assembled, Unassembled>>,
    /// ABI0, where the toolchain's own convention is ABIInternal: its assembly functions keep it.
    go_abi0: Option<Result<Assembled, Unassembled>>,
    /// ABIInternal refusing, for a function under it whose ABI pclntab does not state.
    go_unstated: Option<Result<Assembled, Unassembled>>,
    /// Each other convention a function's debug information states (`ms_abi`, `sysv_abi`).
    stated: BTreeMap<r2abi::ConventionId, Result<Assembled, Unassembled>>,
    /// Which of those conventions each function runs under, by id.
    rulings: Rulings,
    /// The rows the program's C library states, and how each import binds one: read once.
    imports: crate::imports::Imports,
    /// The C data model of the architecture under that C library.
    data_model: Option<&'static r2abi::CDataModel>,
}

/// The byte orders the container states, which select the machine's language.
fn byte_order(arch: &Arch) -> r2sleigh_lift::ByteOrder {
    r2sleigh_lift::ByteOrder {
        data: view::endianness(arch.endian),
        instructions: arch.instructions.map(view::endianness),
    }
}

impl Machines {
    fn load(container: &Container) -> Result<Self, Unassembled> {
        let arch = container.arch.name.clone();
        let order = byte_order(&container.arch);
        // A PE runs under the Windows toolchain, whose language may differ.
        let windows = container.format == Format::Pe;
        let machine = r2sleigh_lift::embedded_program_machine(&arch, order, windows)
            .map(Machine::new)
            .map_err(|error| Unassembled::NoSpecification(error.to_string()))?;
        // Whether any function is Thumb is discovery's answer, so the
        // decoder is loaded wherever the architecture has one.
        let thumb = r2sleigh_lift::embedded_thumb_machine(&arch, order)
            .map(|machine| machine.map(Machine::new))
            .transpose()
            .map_err(|error| Unassembled::NoSpecification(error.to_string()))?;
        let psabi = assumed_kernel(container);
        let bits = container.arch.bits;
        let unstated = |go| Unassembled::NoConvention {
            architecture: arch.clone(),
            bits,
            go,
        };
        let assembled = r2abi::ConventionId::default_for(&arch, bits, psabi)
            .ok_or_else(|| unstated(false))
            .and_then(|id| assemble(&machine, container, id));
        let languages = &container.languages;
        let written_in_go = languages.program == SourceLanguage::Go
            || languages
                .ranges
                .iter()
                .any(|(_, language)| *language == SourceLanguage::Go);
        let convention = written_in_go
            .then(|| r2abi::ConventionId::go(&arch, bits, psabi, languages.go_version));
        let abi0 = r2abi::ConventionId::go_abi0(&arch, bits);
        let go = convention.map(|convention| {
            convention
                .ok_or_else(|| unstated(true))
                .and_then(|id| assemble(&machine, container, id))
        });
        let go_abi0 = convention
            .flatten()
            .zip(abi0)
            .filter(|(convention, abi0)| convention != abi0)
            .map(|(_, abi0)| assemble(&machine, container, abi0));
        let go_unstated = (go_abi0.is_some() && languages.go_assembly.is_none())
            .then(|| r2abi::ConventionId::go_unstated(&arch, bits))
            .flatten()
            .map(|id| assemble(&machine, container, id));
        // One pass over the declarations: O(functions).
        let default = assembled.as_ref().ok().map(|it| it.convention);
        let mut stated = BTreeMap::new();
        for (_, prototype) in container.declarations.functions() {
            if let Ok(Some(id)) = stated_convention(&arch, bits, prototype.convention)
                && Some(id) != default
            {
                (stated.entry(id)).or_insert_with(|| assemble(&machine, container, id));
            }
        }
        // The C library the container states picks the rows (`__fgets_chk` is two interfaces
        // under one name); the program's own declarations are read by address beside them.
        let library = c_library(container);
        let mut rows = r2abi::LibraryRows::embedded(library);
        // A mangled import states its parameters in its name (doc/adr-call-boundary.md, S13).
        let imports = container.symbols.iter().filter(|symbol| symbol.import);
        rows.read_mangled(imports.map(|symbol| symbol.name.as_ref()));
        rows.read_releases(crate::imports::needed_releases(container));
        let linkage = crate::imports::Linkage::of(container);
        let rulings = Rulings::of(&assembled, [&go, &go_abi0, &go_unstated], &stated);
        Ok(Self {
            machine,
            thumb,
            assembled,
            go,
            go_abi0,
            go_unstated,
            stated,
            rulings,
            imports: crate::imports::Imports::new(rows, library, linkage).on(&arch, bits),
            data_model: r2abi::CDataModel::of(&arch, bits, library),
        })
    }

    /// The convention the function at `entry` runs under (`Rulings::convention_at`).
    fn convention_at(&self, container: &Container, entry: u64) -> Result<Ruled, Unassembled> {
        self.rulings.convention_at(container, entry)
    }

    /// Every convention the program assembled: its default, Go's three, then each one stated.
    fn conventions(&self) -> impl Iterator<Item = &Result<Assembled, Unassembled>> {
        let go = [&self.go, &self.go_abi0, &self.go_unstated];
        std::iter::once(&self.assembled)
            .chain(go.into_iter().flatten())
            .chain(self.stated.values())
    }

    /// What a native request needs under one convention, where the program assembled it.
    fn of(&self, id: r2abi::ConventionId) -> Option<&Result<Assembled, Unassembled>> {
        (self.conventions())
            .find(|assembled| assembled.as_ref().is_ok_and(|it| it.convention == id))
    }
}

/// The convention a function's debug information states, `None` where it keeps the target's
/// default; a code no model here has refuses the function (doc/adr-call-boundary.md, S20).
fn stated_convention(
    arch: &str,
    bits: u32,
    stated: r2abi::StatedConvention,
) -> Result<Option<r2abi::ConventionId>, Unassembled> {
    use r2abi::{ConventionId, StatedConvention};
    match (stated, r2abi::family(arch), bits) {
        (StatedConvention::Normal | StatedConvention::Program | StatedConvention::NoCall, ..) => {
            Ok(None)
        }
        (StatedConvention::LlvmWin64, Some("x86"), 64) => Ok(Some(ConventionId::Win64)),
        (StatedConvention::LlvmX8664SysV, Some("x86"), 64) => Ok(Some(ConventionId::SysVAmd64)),
        (stated, ..) => Err(Unassembled::StatedConvention(stated)),
    }
}

/// One convention's joined model, built once per program: the container decides it, so no write
/// moves it (doc/adr-call-boundary.md, "The joined model").
pub(super) struct Convention;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for Convention {
    type Key = r2abi::ConventionId;
    type Value = Result<std::sync::Arc<r2source::ConventionModel>, NativeRefusal>;
    const NAME: &'static str = "convention";
    const RETENTION: Retention = Retention::Held;

    fn compute(db: &Db<ProgramInputs<S>>, id: &r2abi::ConventionId) -> Self::Value {
        let inputs = db.inputs();
        let machines = inputs.machines().map_err(NativeRefusal::Unassembled)?;
        let assembled = machines.of(*id).ok_or(NativeRefusal::Machine(
            "the program assembled no such convention",
        ))?;
        let assembled = assembled
            .as_ref()
            .map_err(|why| NativeRefusal::Unassembled(why.clone()))?;
        let container = inputs.source.container();
        let (arch, bits) = (&machines.machine.arch, container.arch.bits);
        let library = c_library(container);
        let guards = crate::native::ContainerGuards {
            cookie: container.security_cookie,
            linked: match r2abi::guard_row(&arch.name, bits, library) {
                Some(r2abi::GuardRow::LinkedGlobal(row)) => {
                    crate::stated::linked_guard(container, row, bits / 8)
                }
                _ => None,
            },
        };
        let model = crate::native::convention_model(
            arch,
            bits,
            (assumed_kernel(container), library, guards),
            &assembled.compiler,
            id.row(),
        );
        model.map(std::sync::Arc::new)
    }
}

/// What a call may run under where no site states its callee's convention: every model the program
/// assembled, Go's among them, joined (D385). O(conventions x registers).
pub(super) struct AnyCall;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for AnyCall {
    type Key = r2abi::ConventionId;
    type Value = Result<std::sync::Arc<r2source::ConventionModel>, NativeRefusal>;
    const NAME: &'static str = "any-call";
    const RETENTION: Retention = Retention::Held;

    fn compute(db: &Db<ProgramInputs<S>>, id: &r2abi::ConventionId) -> Self::Value {
        let held = |id: &r2abi::ConventionId| {
            let model = db.get::<Convention>(id);
            let model = model.map_err(NativeRefusal::from)?;
            (*model).clone()
        };
        let mut joined = held(id)?;
        let machines = db.inputs().machines();
        let machines = machines.map_err(NativeRefusal::Unassembled)?;
        let others = (machines.conventions()).filter_map(|built| built.as_ref().ok());
        let others = others
            .map(|built| built.convention)
            .filter(|other| other != id);
        for other in others.collect::<std::collections::BTreeSet<_>>() {
            let either = joined.either(&*held(&other)?);
            joined = std::sync::Arc::new(either.map_err(|why| NativeRefusal::Machine(why.why()))?);
        }
        Ok(joined)
    }
}

/// The convention the function at `entry` runs under, the one answer `target_of`, the register
/// effect and a call's site model read (D385). Held: the container decides it.
pub(super) struct CalleeConvention;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for CalleeConvention {
    type Key = u64;
    type Value = Result<Ruled, Unassembled>;
    const NAME: &'static str = "callee-convention";
    const RETENTION: Retention = Retention::Held;

    /// Work: one search of the declarations and one of the language ranges, O(log functions).
    fn compute(db: &Db<ProgramInputs<S>>, &entry: &u64) -> Self::Value {
        let inputs = db.inputs();
        inputs
            .machines()?
            .convention_at(inputs.source.container(), entry)
    }
}

/// Assemble what a native request needs of the machine under one convention, once per program:
/// constant while it is open.
fn assemble(
    machine: &Machine,
    container: &Container,
    id: r2abi::ConventionId,
) -> Result<Assembled, Unassembled> {
    let convention = id.row();
    // A convention naming its compiler runs under it; the rest under the toolchain the container
    // names: a PE under Windows', a Mach-O under Apple's where the language has one.
    let specification = match (convention.cspec.toolchain, container.format) {
        (r2abi::Toolchain::Compiler(compiler), _) => machine
            .compiler_spec_of(compiler)
            .ok_or(Unassembled::NoCompiler(compiler))?,
        (r2abi::Toolchain::Container, Format::Pe) => machine
            .compiler_spec_of("windows")
            .unwrap_or(machine.compiler_spec),
        (r2abi::Toolchain::Container, Format::MachO) => machine
            .compiler_spec_of("apple")
            .unwrap_or(machine.compiler_spec),
        (r2abi::Toolchain::Container, _) => machine.compiler_spec,
    };
    let compiler = r2sleigh_lift::profile::LanguageProfile::parse(specification)
        .map_err(|error| Unassembled::UnparsedCompiler(error.0))?;
    let compiler = match convention.cspec.prototype {
        Some(prototype) => compiler
            .under(prototype)
            .ok_or(Unassembled::NoPrototype(prototype))?,
        None => compiler,
    };
    // The specification names the register; the architecture says where it
    // lives, and the lift spells writes to it in those coordinates.
    let link = compiler.return_address.as_ref().and_then(|name| {
        machine
            .arch
            .registers
            .iter()
            .find(|register| register.name.eq_ignore_ascii_case(name))
            .map(|register| r2il::Varnode {
                space: r2il::SpaceId::Register,
                offset: register.offset,
                size: register.size,
            })
    });
    Ok(Assembled {
        convention: id,
        compiler,
        link,
    })
}

/// One open program: its source, its decoders, and the tables read out of both.
pub struct OpenProgram<S: Source + Sync + 'static> {
    /// The source and the decoders, and every fact derived from them that has
    /// moved onto queries (doc/adr-query-database.md).
    db: Db<ProgramInputs<S>>,
    /// The stop every request runs under until the caller replaces it (D689): one r2s
    /// statement's or one r2s-tui request's, never carried past the scope that set it.
    stop: crate::EngineCancellationToken,
    /// Whether a request under `stop` answered [`crate::Stopped`]: the engine saw it.
    stopped: bool,
}

impl<S: Source + Sync + 'static> OpenProgram<S> {
    pub fn of(source: S) -> Self {
        let container = source.container();
        let slots = container
            .import_slots()
            .map(|(slot, symbol)| (slot, symbol.to_owned()))
            .collect();
        Self {
            stop: crate::EngineCancellationToken::default(),
            stopped: false,
            db: Db::new(ProgramInputs {
                extents: r2types::ProgramExtents::new(
                    container
                        .sections
                        .iter()
                        .filter(|section| section.loaded)
                        .map(Section::range),
                ),
                static_data: r2types::ProgramExtents::new(
                    container
                        .sections
                        .iter()
                        .filter(|section| section.holds_static_data())
                        .map(Section::range),
                ),
                code: {
                    let code = container
                        .sections
                        .iter()
                        .filter(|section| section.loaded && section.is_code() && section.vsize > 0)
                        .map(Section::range)
                        .collect::<Vec<_>>();
                    (!code.is_empty()).then(|| r2types::ProgramExtents::new(code))
                },
                mapped: container
                    .symbols
                    .iter()
                    .filter(|symbol| symbol.defined)
                    .filter_map(|symbol| match symbol.kind {
                        SymbolKind::Mapping(Mapping::Arm) => Some((symbol.vaddr, false)),
                        SymbolKind::Mapping(Mapping::Thumb) => Some((symbol.vaddr, true)),
                        _ => None,
                    })
                    .collect(),
                control: crate::EngineExecutionControl::default(),
                source,
                slots,
                machines: std::cell::OnceCell::new(),
                pool: crate::pool::Pool::new(1).expect("one worker is this thread"),
            }),
        }
    }

    /// What was opened.
    pub fn source(&self) -> &S {
        &self.db.inputs().source
    }

    /// What was opened, to be written to. Everything derived from it is
    /// derived again the next time it is asked for.
    pub fn source_mut(&mut self) -> &mut S {
        &mut self.db.inputs_mut().source
    }

    /// Whether the program's machine loads, and why not: loaded on first use, since which instruction set a file is written in no patch changes.
    pub fn loaded(&self) -> Result<(), crate::Refusal> {
        self.db
            .inputs()
            .machines()
            .map(|_| ())
            .map_err(crate::Refusal::Unloaded)
    }

    /// What this binary calls each address it names.
    pub fn names(&self) -> std::sync::Arc<NameDb> {
        let names = self.db.get::<Names>(&());
        std::sync::Arc::clone(&names.expect("the names ask only for the imports"))
    }

    /// Where a session starts: `entry0` (so `s entry0` agrees), the declared entry, any entry,
    /// the first code section (an object declares none), else the first mapped byte.
    pub fn start(&self) -> Option<u64> {
        let container = self.source().container();
        let entries = &container.entries;
        let declared = entries
            .iter()
            .find(|entry| entry.kind == EntryKind::Main)
            .or_else(|| entries.first());
        // `entry0` names an entry the container states, so the stated names answer with no decoder,
        // built and dropped here: `Names` holds the one table.
        naming::of(self.source())
            .address_of("entry0")
            .or_else(|| declared.map(|entry| entry.vaddr))
            .or_else(|| {
                container
                    .sections
                    .iter()
                    .find(|section| section.is_code() && section.vsize > 0)
                    .map(|section| section.vaddr)
            })
            .or_else(|| container.segments.first().map(|segment| segment.vaddr))
    }

    /// The address a flag spelling names, with `entry0` always the declared
    /// entry: Mach-O names that address `main`, and radare2 answers both.
    pub fn address_named(&mut self, spelling: &str) -> Result<Option<u64>, crate::Refusal> {
        let names = self.names();
        if let Some(addr) = names.address_of(spelling) {
            return Ok(Some(addr));
        }
        // Import stubs are named only where there is a decoder to read them with.
        self.loaded()?;
        let declared = || {
            let entries = &self.source().container().entries;
            entries
                .iter()
                .find(|entry| entry.kind == EntryKind::Main)
                .map(|entry| entry.vaddr)
        };
        Ok(names
            .address_of(spelling)
            .or_else(|| (spelling == "entry0").then(declared).flatten()))
    }

    /// Which stub stands for which import.
    pub fn imports(&self) -> std::sync::Arc<naming::Linkage> {
        let imports = self.db.get::<Imports>(&());
        std::sync::Arc::clone(&imports.expect("the imports ask for nothing"))
    }

    /// Whether what a native request needs of the machine was assembled when it loaded.
    fn assembled(&self) -> Result<(), crate::Refusal> {
        let machines = self.db.inputs().machines();
        let machines = machines.map_err(crate::Refusal::Unloaded)?;
        (machines.assembled.as_ref())
            .map(|_| ())
            .map_err(|why| crate::Refusal::Unloaded(why.clone()))
    }

    /// Everything about the machine that does not change between functions.
    ///
    /// Assembled once and handed out, so a caller holds one description of the
    /// program rather than building its own from the parts.
    fn target(&self, addr: u64) -> Result<NativeTarget<'_>, crate::Refusal> {
        self.view().target(addr)
    }

    /// The program as a query reads it, over the tables this request holds.
    fn view(&self) -> View<'_, S> {
        View::new(&self.db, true)
    }

    /// One function's analysis key; the survey is asked first, outside any frame, as `aa` does (D573).
    fn analysis_key(&self, entry: u64) -> analysis::Key {
        // A survey that fails or panics does so again inside the analysis, which refuses saying why.
        let _ = crate::isolation::isolated(|| self.surveyed());
        (entry, self.view().thumb_at(entry))
    }

    /// One function's analysis, done once per state of what it read (the `Analysed` query).
    fn analysed(&self, entry: u64) -> Result<std::sync::Arc<Prepared>, NativeRefusal> {
        let key = self.analysis_key(entry);
        let analysis = self.db.get::<analysis::Analysed>(&key);
        analysis.map_or_else(
            |cycle| Err(NativeRefusal::from(cycle)),
            |analysis| analysis.0.clone(),
        )
    }

    /// One function's sealed type analysis, by the same key as its analysis.
    fn sealing(&self, entry: u64) -> analysis::Sealing {
        let key = self.analysis_key(entry);
        let sealing = self.db.get::<analysis::Sealed>(&key);
        sealing.map_or_else(
            |cycle| analysis::Sealing::Unanalysed(cycle.into()),
            |sealing| (*sealing).clone(),
        )
    }

    /// The control the request in hand runs under, or the last one ran under.
    pub fn control(&self) -> &crate::EngineExecutionControl {
        &self.db.inputs().control
    }

    /// Run every request, and every reader outside one (`names`), under `stop` until replaced.
    ///
    /// The caller scopes it: r2s sets it around one statement and r2s-tui around one request, then
    /// sets a fresh token, so a stop meant for one question never refuses the next (D689).
    pub fn stop_on(&mut self, stop: crate::EngineCancellationToken) {
        self.stop = stop.clone();
        self.stopped = false;
        self.db.inputs_mut().control.replace_cancellation(stop);
    }

    /// Run alone reads on `width` workers, none where it is 1: a resource, never an analysis bound,
    /// so no answer and no work count moves with it (D695).
    pub fn set_threads(&mut self, width: usize) -> Result<(), crate::Refusal> {
        if width != self.threads() {
            let apart = self.db.inputs().pool.apart();
            self.db.inputs_mut().pool = crate::pool::Pool::new(width)?;
            self.db.inputs_mut().pool.set_apart(apart);
        }
        Ok(())
    }

    /// How decoding batches go to workers: a test of the workers' path on a small program (D696).
    #[doc(hidden)]
    pub fn set_apart(&mut self, apart: crate::pool::Apart) {
        self.db.inputs_mut().pool.set_apart(apart);
    }

    /// How many workers alone reads run on.
    pub fn threads(&self) -> usize {
        self.db.inputs().pool.width()
    }

    /// Why the workers did not start, where the system refused them (a thread or address-space
    /// limit): alone reads since ran on this thread, the same rows one at a time (D695).
    pub fn threads_refused(&self) -> Option<&rayon::ThreadPoolBuildError> {
        self.db.inputs().pool.refused()
    }

    /// The stop requests run under now, for a caller that sets its own and then restores it.
    pub fn stopping(&self) -> &crate::EngineCancellationToken {
        &self.stop
    }

    /// Whether a request since the last [`OpenProgram::stop_on`] answered [`crate::Stopped`]: the
    /// stop reached the engine, rather than landing after the work was done.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// Answer one request under its own meters and the caller's stop, with no deadline; a request
    /// stopped before it returned answers [`crate::Stopped`], never what it built after the stop.
    fn request<T>(
        &mut self,
        ask: impl FnOnce(&mut Self) -> Result<T, crate::Refusal>,
    ) -> Result<T, crate::Refusal> {
        self.db.note_request(&self.db.inputs().control);
        let control = crate::EngineExecutionControl::new(self.stop.clone(), None);
        self.db.inputs_mut().control = control;
        let answer = crate::Stopped::caught(|| ask(self));
        match answer {
            Ok(answer) if !self.control().stopped() => answer,
            _ => {
                // Its meters count work whose answers were dropped: none reaches the stats.
                let control = crate::EngineExecutionControl::new(self.stop.clone(), None);
                self.db.inputs_mut().control = control;
                self.stopped = true;
                Err(crate::Refusal::Stopped)
            }
        }
    }

    /// The register a storage names, as this machine spells it.
    ///
    /// The shell prints what the engine proved about a value, and a value is
    /// about a storage; naming it needs the register table, which belongs to
    /// the machine and therefore here.
    pub fn spell_storage(&self, addr: u64, storage: r2ssa::CanonicalStorageId) -> Option<String> {
        let machine = self.machine_at(addr)?;
        machine
            .arch
            .registers
            .iter()
            .find(|register| {
                register.offset == storage.offset
                    && register.size == storage.size
                    && storage.space == r2ssa::CanonicalStorageSpace::Register
            })
            .map(|register| register.name.to_lowercase())
    }

    /// What the analysis queries have computed and served.
    pub fn analysis_stats(&self) -> crate::query::AnalysisStats {
        crate::query::AnalysisStats {
            survey: self.db.query_stats::<requests::SurveyQuery>(),
            analysed: self.db.query_stats::<analysis::Analysed>(),
            sealed: self.db.query_stats::<analysis::Sealed>(),
            callee_reads: self.db.query_stats::<analysis::CalleeReads>(),
            resolved: self.db.query_stats::<resolved::Resolved>(),
            arity: self.db.query_stats::<arity::Arity>(),
            rendered: self.db.query_stats::<analysis::Rendered>(),
            references: self.db.query_stats::<requests::ReferenceIndex>(),
            call_boundaries: self.db.query_stats::<fates::CallBoundary>(),
            direct_sites: self.db.query_stats::<fates::DirectSites>(),
            walked: self.db.query_stats::<analysis::Walked>(),
            owner_takes: self.db.query_stats::<slots::OwnerTakes>(),
            defects: self.db.stats().defects,
            rebuilt: self.db.stats().rebuilt,
            frames_built: self.db.stats().frames_built + self.control().frames_built(),
            static_prefixes: self.db.stats().static_prefixes + self.control().static_prefixes(),
            frame_walk_steps: self.db.stats().frame_walk_steps + self.control().frame_walk_steps(),
            frame_decision_steps: self.db.stats().frame_decision_steps
                + self.control().frame_decision_steps(),
            table_seals: self.db.stats().table_seals + self.control().table_seals(),
            relifted: self.db.stats().relifted + self.control().relifts(),
            unwalked: self.db.stats().unwalked + self.control().unwalked(),
            condensed: self.db.stats().condensed,
            site_fates_in_direct_sites: self.db.stats().site_fates_in_direct_sites,
            site_fates_never_joined: self.db.stats().site_fates_never_joined,
            site_fates_relifted: self.db.stats().site_fates_relifted,
            arity_unwitnessed: self.db.stats().arity_unwitnessed,
            arity_contained: (r2ssa::arity::WITNESS).then(|| self.db.stats().arity_contained),
            arity_uncontained: (r2ssa::arity::WITNESS).then(|| self.db.stats().arity_uncontained),
            arity_vacuous: (r2ssa::arity::WITNESS).then(|| self.db.stats().arity_vacuous),
            arity_unchecked: (r2ssa::arity::WITNESS).then(|| self.db.stats().arity_unchecked),
        }
    }

    /// The decoder the code at this address is written in: whichever is
    /// nearest below it of a mapping symbol and a function discovery placed,
    /// the container's statement winning a tie.
    pub fn machine_at(&self, vaddr: u64) -> Option<&Machine> {
        self.view().machine_at(vaddr)
    }

    /// How this program spells a word in memory.
    ///
    /// The container states it, and the decoder does not: ARM BE8 puts
    /// little-endian instructions in a big-endian program, so asking the
    /// Sleigh specification gives the wrong answer on exactly the binaries
    /// that have literal pools.
    pub fn endian(&self) -> r2il::Endianness {
        view::endian(self.source())
    }
}

impl<S: Source + Sync + 'static> Decoders for OpenProgram<S> {
    fn at(&self, vaddr: u64) -> Option<crate::machine::Decoder<'_>> {
        self.machine_at(vaddr).map(Machine::decoder)
    }
}

impl<S: Source + Sync + 'static> crate::body::Bytes for OpenProgram<S> {
    fn loader_writes(&self) -> &[LoaderWrite] {
        &self.source().container().loader_writes
    }

    fn permanence(&self, range: &std::ops::Range<u64>) -> Permanence {
        self.source().container().permanence(range)
    }

    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        self.view().read(vaddr, max)
    }

    fn region(&self, vaddr: u64) -> Option<crate::body::Region> {
        self.view().region(vaddr)
    }

    fn poll(&self) {
        self.db.poll();
    }
}

impl<S: Source + Sync + 'static> crate::body::Program for OpenProgram<S> {
    fn is_entry(&self, vaddr: u64) -> bool {
        self.view().is_entry(vaddr)
    }

    fn returns(&self, callee: u64, foreign: bool) -> bool {
        crate::body::Program::returns(&self.view(), callee, foreign)
    }

    fn exit(&self, callee: u64, foreign: bool) -> Option<crate::discovery::Never> {
        crate::body::Program::exit(&self.view(), callee, foreign)
    }

    fn unknown_return(&self, callee: u64, foreign: bool) -> Option<r2source::ReturnUnknown> {
        crate::body::Program::unknown_return(&self.view(), callee, foreign)
    }

    fn exit_through(&self, slot: u64) -> Option<crate::discovery::Never> {
        self.view().exit_through(slot)
    }

    fn unknown_through(&self, slot: u64) -> Option<r2source::ReturnUnknown> {
        self.view().unknown_through(slot)
    }

    fn halts_on_through(&self, slot: u64) -> Option<crate::body::Halting> {
        self.view().halts_on_through(slot)
    }

    fn halts_on(&self, callee: u64) -> Option<crate::body::Halting> {
        crate::body::Program::halts_on(&self.view(), callee)
    }

    fn holds_values(&self) -> bool {
        crate::body::Program::holds_values(&self.view())
    }

    fn yields_through(&self, slot: u64) -> Option<(r2source::CanonicalStorageId, r2abi::Handle)> {
        self.view().yields_through(slot)
    }

    fn binds_handles(&self) -> bool {
        self.view().binds_handles()
    }

    fn interrupt_halts(&self, arch: &str, vector: u64) -> Option<r2source::Citation> {
        self.view().interrupt_halts(arch, vector)
    }

    fn supervisor_halts(&self, entry: u64, instruction: u64) -> Option<r2source::Citation> {
        self.view().supervisor_halts(entry, instruction)
    }

    fn return_address_register(&self) -> Option<r2il::Varnode> {
        self.view().return_address_register()
    }

    fn landing_pad(&self, last: u64) -> Option<u64> {
        crate::body::Program::landing_pad(&self.view(), last)
    }
}

impl<S: Source + Sync + 'static> crate::native::AloneProgram for OpenProgram<S> {
    fn control(&self) -> crate::EngineExecutionControl {
        // The token and the meter are shared: the request's own control, not a copy.
        self.db.inputs().control.clone()
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.view().name_at(vaddr)
    }

    fn holds_static_data(&self, vaddr: u64) -> bool {
        self.view().holds_static_data(vaddr)
    }

    fn static_data(&self) -> &[(u64, u64)] {
        self.db.inputs().static_data.ranges()
    }

    fn holds_code(&self, vaddr: u64) -> bool {
        self.view().holds_code(vaddr)
    }

    fn frame_saves(&self, entry: u64) -> Vec<r2source::SourceFrameSave> {
        self.view().frame_saves(entry)
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        &self.db.inputs().extents
    }

    fn language_at(&self, vaddr: u64) -> r2abi::statement::SourceLanguage {
        self.view().language_at(vaddr)
    }

    fn load_base(&self) -> r2abi::statement::LoadBase {
        self.view().load_base()
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.view().import_at(vaddr)
    }

    fn site_convention_at(&self, callee: u64) -> Option<std::sync::Arc<r2ssa::ConventionModel>> {
        crate::native::AloneProgram::site_convention_at(&self.view(), callee)
    }

    fn kept_at(&self, entry: u64) -> Option<std::collections::BTreeSet<r2ssa::CanonicalStorageId>> {
        crate::native::AloneProgram::kept_at(&self.view(), entry)
    }

    fn restored_at(
        &self,
        entry: u64,
    ) -> Option<std::collections::BTreeSet<r2ssa::CanonicalStorageId>> {
        crate::native::AloneProgram::restored_at(&self.view(), entry)
    }
}

impl<S: Source + Sync + 'static> crate::native::Program for OpenProgram<S> {
    fn target_at(&self, vaddr: u64) -> Option<NativeTarget<'_>> {
        self.target(vaddr).ok()
    }

    fn reads_at(&self, entry: u64) -> Option<r2ssa::site_boundary::LaneReads> {
        crate::native::Program::reads_at(&self.view(), entry)
    }
}

/// The C library a program runs against, as its container states it.
///
/// Mach-O is libSystem's and a PE Microsoft's runtime. An ELF is the one library its evidence
/// names (`PT_INTERP`, the start files' notes), or glibc where nothing names one but `DT_NEEDED`
/// names `libc.so.6` with a `GLIBC_*` version need on it (a shared object has no `PT_INTERP`).
/// Two libraries named, or an OS ABI not Linux's, is `Unknown`: only portable rows apply.
fn c_library(container: &Container) -> r2abi::CLibrary {
    use r2abi::CLibrary;
    match container.format {
        Format::MachO => return CLibrary::LibSystem,
        Format::Pe => return CLibrary::Ucrt,
        Format::Elf => {}
        _ => return CLibrary::Unknown,
    }
    let mut named = std::collections::BTreeSet::new();
    for evidence in &container.platform {
        match *evidence {
            PlatformEvidence::Interpreter(libc) | PlatformEvidence::Note(libc) => {
                named.insert(libc);
            }
            // GNU/Linux; zero, which states nothing, is never stated.
            PlatformEvidence::OsAbi(ELFOSABI_GNU) => {}
            PlatformEvidence::OsAbi(_) => return CLibrary::Unknown,
            // The system, not the library: `kernel` reads it.
            PlatformEvidence::OsNote(_) => {}
        }
    }
    let mut named = named.into_iter();
    match (named.next(), named.next()) {
        (Some(Libc::Glibc), None) => CLibrary::Glibc,
        (Some(Libc::Bionic), None) => CLibrary::Bionic,
        (Some(Libc::Musl), None) => CLibrary::Musl,
        (None, _) if needs_glibc(container) => CLibrary::Glibc,
        _ => CLibrary::Unknown,
    }
}

/// `DT_NEEDED libc.so.6` and a `.gnu.version_r` need of a `GLIBC_*` node on it: musl and bionic
/// ship no such soname or node.
fn needs_glibc(container: &Container) -> bool {
    const SONAME: &str = "libc.so.6";
    let needed = container.libraries.iter().any(|library| library == SONAME);
    let versioned = container.version_needs.iter().any(|need| {
        &*need.library == SONAME && need.versions.iter().any(|v| v.starts_with("GLIBC_"))
    });
    needed && versioned
}

/// Which kernel a program's system calls go to: Linux only where the container names it, else
/// unknown or held under [`r2source::Premise::LinuxKernel`] (D829). O(evidence).
pub(crate) fn kernel(container: &Container) -> r2source::Known<r2abi::Kernel, KernelUnstated> {
    use r2abi::Kernel;
    use r2abi::statement::System;
    use r2source::Known;
    let linux = match container.format {
        Format::MachO => return Known::stated(Kernel::Darwin, r2source::Evidenced::STATED),
        Format::Pe => return Known::stated(Kernel::Windows, r2source::Evidenced::STATED),
        Format::Elf => Kernel::Linux,
        _ => return Known::Unknown(KernelUnstated::Format),
    };
    let mut named = false;
    for evidence in &container.platform {
        match *evidence {
            PlatformEvidence::OsAbi(ELFOSABI_GNU) | PlatformEvidence::OsNote(System::Linux) => {
                named = true;
            }
            PlatformEvidence::Interpreter(_) | PlatformEvidence::Note(_) => named = true,
            PlatformEvidence::OsAbi(_) | PlatformEvidence::OsNote(_) => {
                return Known::Unknown(KernelUnstated::OtherSystem);
            }
        }
    }
    match named {
        true => Known::stated(linux, r2source::Evidenced::STATED),
        false => Known::assumed(
            linux,
            r2source::Basis::Stated,
            r2source::Premise::LinuxKernel,
        ),
    }
}

/// The kernel a convention's default and a system call's name are read for: [`kernel`], granting
/// its Linux premise, since neither is a proof (D829); `Unknown` where no kernel is held.
pub(super) fn assumed_kernel(container: &Container) -> r2abi::Kernel {
    let granted = r2source::Premises::from_iter([r2source::Premise::LinuxKernel]);
    let kernel = kernel(container);
    // r2abi spells a kernel no evidence names `Unknown`: no syscall table or default reads it.
    let Some(held) = kernel.granted(&granted) else {
        return r2abi::Kernel::Unknown;
    };
    *held
}

/// Why no kernel is held for a program (D829).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KernelUnstated {
    /// A note or the OS ABI byte names a system no syscall table is read for.
    OtherSystem,
    /// The container format states no kernel.
    Format,
}

/// `EI_OSABI` for GNU/Linux, which glibc and bionic both run on.
const ELFOSABI_GNU: u8 = 3;

/// What the query database reads: the source, and what no write moves -- the
/// decoders and the slots the container states the loader fills.
pub(crate) struct ProgramInputs<S> {
    pub(crate) source: S,
    /// Where the loaded sections lie, indexed once from the container, which no write moves.
    extents: r2types::ProgramExtents,
    /// Where static data can live, by `Section::holds_static_data`, indexed
    /// once the same way: a string is looked for per address a line or a
    /// body names, and scanning every section for each was one pass per
    /// question.
    static_data: r2types::ProgramExtents,
    /// Where the container states instructions lie, indexed once the same
    /// way; `None` where it states no section holds any.
    code: Option<r2types::ProgramExtents>,
    /// Whether the code from each ARM mapping symbol on is Thumb, as the
    /// container states it; this can switch inside one function, as a veneer
    /// does.
    mapped: BTreeMap<u64, bool>,
    /// The control of the request in hand: read by a query's work, never a dependency of its answer.
    pub(crate) control: crate::EngineExecutionControl,
    /// Which import each slot the loader fills stands for. A stub's tail
    /// transfer names the slot it reads rather than any code address, so the
    /// slot has to answer for the import too; only a stub is an entry.
    slots: BTreeMap<u64, String>,
    /// The decoders and their assembly, loaded the first time a question needs them; the container decides them, so no write moves them.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            cache_outside_query_database,
            reason = "the decoders the container decides, loaded once; no program fact"
        )
    )]
    machines: std::cell::OnceCell<Result<Machines, Unassembled>>,
    /// The workers alone reads run on: a resource, never an analysis bound, so no answer reads its
    /// width (`anal.threads`, D695).
    pool: crate::pool::Pool,
}

impl<S: Source> ProgramInputs<S> {
    /// The workers alone reads run on.
    pub(super) const fn pool(&self) -> &crate::pool::Pool {
        &self.pool
    }

    fn machines(&self) -> Result<&Machines, Unassembled> {
        let loaded = self
            .machines
            .get_or_init(|| Machines::load(self.source.container()));
        loaded.as_ref().map_err(Clone::clone)
    }

    /// What a native request needs of the machine, where it loaded and was assembled.
    fn assembled(&self) -> Option<&Assembled> {
        self.machines().ok()?.assembled.as_ref().ok()
    }

    /// What a native request needs under one convention the program assembled.
    fn assembled_of(&self, id: r2abi::ConventionId) -> Result<&Assembled, Unassembled> {
        let machines = self.machines()?;
        let held = machines
            .of(id)
            .expect("a ruled convention is one the program assembled");
        held.as_ref().map_err(Clone::clone)
    }

    /// Whether the code from here on is Thumb, as the nearest mapping symbol at or below it states.
    fn stated_thumb(&self, vaddr: u64) -> bool {
        (self.mapped.range(..=vaddr).next_back()).is_some_and(|(_, thumb)| *thumb)
    }

    /// Whether the container states this address holds instructions: a section it says holds
    /// code, or, where it states no sections, a region it maps executable.
    fn holds_code(&self, vaddr: u64) -> bool {
        view::holds_code_in(self.code.as_ref(), self.source.container(), vaddr)
    }

    /// Whether a function can begin here: code the file holds bytes for (audit W29).
    fn places_function(&self, vaddr: u64) -> bool {
        view::places_function_in(self.code.as_ref(), self.source.container(), vaddr)
    }
}

impl<S: Source + Sync + 'static> Inputs for ProgramInputs<S> {
    fn byte_revision(&self) -> u64 {
        self.source.byte_revision()
    }

    fn written_since(&self, revision: u64, range: &std::ops::Range<u64>) -> bool {
        self.source.written_since(revision, range)
    }

    fn stopped(&self) -> bool {
        self.control.stopped()
    }
}

/// The source as a query reads it: every byte read is recorded against the
/// query running, so no query can read the program without depending on it.
struct Recorded<'a, S: Source + Sync + 'static> {
    db: &'a Db<ProgramInputs<S>>,
}

impl<S: Source + Sync + 'static> Source for Recorded<'_, S> {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let read = self.db.inputs().source.read(vaddr, max)?;
        // Only what is mapped: no write can land in the unmapped rest.
        self.db
            .reads(vaddr..vaddr.saturating_add(read.len() as u64));
        Some(read)
    }

    fn container(&self) -> &Container {
        self.db.inputs().source.container()
    }

    fn identity(&self) -> u64 {
        self.db.inputs().source.identity()
    }

    fn byte_revision(&self) -> u64 {
        self.db.inputs().source.byte_revision()
    }

    fn written_since(&self, revision: u64, range: &std::ops::Range<u64>) -> bool {
        self.db.inputs().source.written_since(revision, range)
    }
}

/// Which stub stands for which import, by the import's own name, and how
/// large each is: stated by a Mach-O stub section, and decoded out of the
/// bytes elsewhere. The stated starts read it, which bound every body
/// walk, so a stale table would be a body that ends in the wrong place.
struct Imports;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for Imports {
    type Key = ();
    /// Shared with a worker's snapshot (D695).
    type Value = std::sync::Arc<naming::Linkage>;
    const NAME: &'static str = "imports";
    const RETENTION: Retention = Retention::Held;

    fn compute(db: &Db<ProgramInputs<S>>, (): &()) -> Self::Value {
        // A stub is named by decoding it, so without a decoder there is none.
        let Ok(machines) = db.inputs().machines() else {
            return std::sync::Arc::default();
        };
        let machine = &machines.machine;
        let linkage = naming::imports(&Recorded { db }, &machine.disasm, machine.arch.alignment);
        std::sync::Arc::new(linkage)
    }
}

/// Each import stub whose cited row halts on a value in an argument register, by stub address: the
/// register, the value and the row's citation (D211). One pass over the stubs, `O(stubs log rows)`.
pub(super) struct HaltingStubs;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for HaltingStubs {
    type Key = ();
    type Value = BTreeMap<u64, crate::body::Halting>;
    const NAME: &'static str = "halting-stubs";
    const RETENTION: Retention = Retention::Held;

    fn compute(db: &Db<ProgramInputs<S>>, (): &()) -> Self::Value {
        let view = View::new(db, false);
        let Ok(walker) = returns::Walking::new(view.clone(), false) else {
            return BTreeMap::new();
        };
        let target = walker.target(false);
        let imports = db.get::<Imports>(&()).expect("the imports ask for nothing");
        let halting = imports.stubs.iter().filter_map(|(at, stub)| {
            // Only a cited row halts a call (D395).
            let row = target.imports.row(&stub.symbol)?;
            let citation = target.imports.citation(&stub.symbol, row)?;
            let (index, halt) = row.halts_on?;
            let register = target
                .convention
                .argument(r2abi::SlotClass::Integer, index.into());
            Some((*at, (register?, halt, citation)))
        });
        halting.collect()
    }
}

/// What this binary calls each address it names.
struct Names;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for Names {
    type Key = ();
    /// Shared with a worker's snapshot (D695).
    type Value = std::sync::Arc<NameDb>;
    const NAME: &'static str = "names";
    const RETENTION: Retention = Retention::Held;

    fn compute(db: &Db<ProgramInputs<S>>, (): &()) -> Self::Value {
        let source = Recorded { db };
        let imports = db.get::<Imports>(&()).expect("the imports ask for nothing");
        let mut names = naming::of(&source);
        naming::name_strings(&mut names, &source);
        naming::name_imports(&mut names, &imports.stubs);
        naming::name_slots(
            &mut names,
            &db.inputs().slots,
            &imports.stubs,
            &source.container().loader_writes,
        );
        std::sync::Arc::new(names)
    }
}

#[cfg(test)]
mod kernel_tests {
    use super::*;
    use r2abi::Kernel;
    use r2abi::statement::System;

    fn of(
        format: Format,
        platform: &[PlatformEvidence],
    ) -> r2source::Known<Kernel, KernelUnstated> {
        let container = Container {
            format,
            platform: platform.iter().copied().collect(),
            ..Container::default()
        };
        kernel(&container)
    }

    /// The container names the kernel; an ELF that names none holds Linux only under its
    /// premise, and one naming another system holds none (D829).
    #[test]
    fn a_kernel_is_what_the_container_names() {
        let linux = r2source::Premises::from_iter([r2source::Premise::LinuxKernel]);
        assert_eq!(of(Format::MachO, &[]).value(), Some(&Kernel::Darwin));
        assert_eq!(of(Format::Pe, &[]).value(), Some(&Kernel::Windows));
        let noted = [PlatformEvidence::OsNote(System::Linux)];
        assert_eq!(of(Format::Elf, &noted).value(), Some(&Kernel::Linux));
        let interpreted = [PlatformEvidence::Interpreter(r2abi::statement::Libc::Musl)];
        assert_eq!(of(Format::Elf, &interpreted).value(), Some(&Kernel::Linux));
        let gnu = [PlatformEvidence::OsAbi(ELFOSABI_GNU)];
        assert_eq!(of(Format::Elf, &gnu).value(), Some(&Kernel::Linux));
        let bare = of(Format::Elf, &[]);
        assert_eq!(
            (bare.value(), bare.granted(&linux)),
            (None, Some(&Kernel::Linux))
        );
        let openbsd = [PlatformEvidence::OsNote(System::OpenBsd)];
        let other = of(Format::Elf, &openbsd);
        assert_eq!(other, r2source::Known::Unknown(KernelUnstated::OtherSystem));
        let netbsd_abi = [PlatformEvidence::OsAbi(2)];
        assert_eq!(
            of(Format::Elf, &netbsd_abi),
            r2source::Known::Unknown(KernelUnstated::OtherSystem)
        );
    }
}
