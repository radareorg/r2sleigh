//! The program as an alone read asks it on a worker: no resolution, so no worker reads another body
//! (doc/adr-cold-closure.md, "D587 and D695 as built").

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::Arc;

use r2source::{CanonicalStorageId, ConventionModel};

use super::naming::Linkage;
use super::{Container, LoaderWrite, Permanence, ProgramInputs, Source};
use crate::names::NameDb;
use crate::query::db::ByteReads;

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

/// The rows the database thread asked for one body before a worker reads it alone: what its calls
/// run under and what each body it calls keeps. Gathered in the order the read asks them.
#[derive(Default)]
pub(super) struct Gathered {
    conventions: BTreeMap<u64, Option<Arc<ConventionModel>>>,
    kept: BTreeMap<u64, Option<BTreeSet<CanonicalStorageId>>>,
}

impl Gathered {
    /// What an alone read of `walk` asks the database, asked through `view` in the read's order
    /// (`declare_imports`, then `Callees::keep`). `O(targets)` held rows.
    pub(super) fn of<S: Source + Sync + 'static>(
        view: &super::View<'_, S>,
        walk: &crate::native::Walk,
    ) -> Self {
        use crate::native::AloneProgram;
        let mut gathered = Self::default();
        for target in crate::native::alone_targets(walk, view) {
            let model = view.site_convention_at(target);
            gathered.conventions.insert(target, model);
        }
        for body in crate::native::alone_kept(walk, view) {
            gathered.kept.insert(body, view.kept_at(body));
        }
        gathered
    }
}

/// One body's alone read on a worker, its byte ranges recorded and its work counted apart; a
/// question nothing gathered answers, or a decode, is `missed`: the database thread reads it.
pub(super) struct Snapshot<'a, S> {
    tables: &'a Tables<'a, S>,
    gathered: Gathered,
    control: crate::EngineExecutionControl,
    reads: ByteReads,
    missed: Cell<bool>,
}

/// What one read on a worker took beyond what was gathered: its byte ranges and its work counts.
pub(super) struct Read {
    pub(super) reads: ByteReads,
    pub(super) control: crate::EngineExecutionControl,
    pub(super) missed: bool,
}

impl<'a, S: Source> Snapshot<'a, S> {
    pub(super) fn new(tables: &'a Tables<'a, S>, gathered: Gathered) -> Self {
        Self {
            tables,
            gathered,
            control: tables.control.apart(),
            reads: ByteReads::default(),
            missed: Cell::new(false),
        }
    }

    /// What the read took: its byte ranges, its counts, whether a question went unanswered.
    pub(super) fn into_read(self) -> Read {
        Read {
            reads: self.reads,
            control: self.control,
            missed: self.missed.get(),
        }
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

    fn site_convention_at(&self, callee: u64) -> Option<Arc<ConventionModel>> {
        let model = self.gathered.conventions.get(&callee).cloned();
        self.missed.set(self.missed.get() || model.is_none());
        model.flatten()
    }

    fn frame_saves(&self, entry: u64) -> Vec<r2source::SourceFrameSave> {
        super::view::frame_saves_in(self.container(), entry)
    }

    fn needs_decoder(&self) {
        self.missed.set(true);
    }
}
