//! The questions a caller asks of an open program, each one call.
//!
//! Every command used to sequence these itself: make the tables current,
//! assemble the machine, describe the target, prepare, render. That order is
//! the engine's to keep, so a caller names what it wants and gets it.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{Containing, OpenProgram, ProgramInputs, Source, Uncontained, View};
use crate::discovery::{Basis, Confidence, Discovered, Evidenced};
use crate::isolation::isolated;
use crate::native::{NativeRefusal, Prepared};
use crate::query::db::{Db, Query, Retention};
use crate::query::references::{Claims, Indexing};
use crate::query::{
    Answer, Answered, Completion, Coverage, Decoders, Instruction, Line, Listing, Memory, Proved,
    References, ReferencesTo, Referring, Stop, Unread, WalkedBody, Work,
};
use crate::{Broken, EngineDecompileResponse, Refusal, SealedFunctionAnalysis, Step};

/// One function listed block by block, and why the analysis its lines would
/// carry was refused, where it was.
pub struct FunctionListing {
    pub lines: Answer<Vec<Line>>,
    /// Where this is `Some`, the lines are the walk's: every block it reaches without the
    /// analysis, claiming only what each line and the walked def-use show.
    pub refused: Option<AnalysisRefused>,
    /// Each jump and taken branch between two listed lines, in `(from, to)` order (D565).
    pub edges: Vec<FlowEdge>,
    /// What `pdf` states above the first line (D566).
    pub header: Header,
    /// Each run of bytes between two listed lines that no line covers, in listing order (D622).
    pub gaps: Vec<crate::query::Gap>,
}

/// A function's header: who reaches it, and the frame answer `afi` reads.
#[derive(Debug, Clone, Default)]
pub struct Header {
    /// Each call of the function among the walked bodies, by caller then site.
    pub calls: Vec<Xref>,
    /// Each branch to its entry from another walked body.
    pub tails: Vec<Xref>,
    /// How many indirect transfers no walk followed, program-wide, where the survey states it; a
    /// list is complete only where this is `Some(0)`.
    pub unresolved: Option<usize>,
    /// The function as `afi` reads it, where the analysis sealed one.
    pub info: Option<super::info::FunctionInfo>,
}

/// One instruction of a caller that reaches a function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Xref {
    /// The caller's entry.
    pub from: u64,
    /// The instruction.
    pub site: u64,
}

/// One transfer a listing draws: from the transferring instruction to its target's line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FlowEdge {
    pub from: u64,
    pub to: u64,
    /// `Jump` or `Taken`: a fall-through needs no line, a dispatch's arms are its case labels.
    pub kind: EdgeKind,
    /// A back edge of a loop the analysis states: its target carries the `Loop` note, and its
    /// source block is one of that note's latches.
    pub latch: bool,
}

/// One function's blocks as its walk states them, `afb`'s answer: every walked block, each dispatch
/// followed where its table was read, the pads beside. It asks no analysis (OR7, D55).
pub struct FunctionBlocks {
    pub entry: u64,
    /// In address order; the entry block is the one starting at `entry`.
    pub blocks: Vec<Block>,
    pub unfollowed: Unfollowed,
}

/// One function as its control-flow graph: [`FunctionBlocks`] with each block's lines, which claim
/// only what each line and the walked def-use show. `agf`, and the visual mode's graph, draw this.
pub struct FunctionGraph {
    pub entry: u64,
    /// In address order; the entry block is the one starting at `entry`.
    pub blocks: Vec<GraphBlock>,
    pub unfollowed: Unfollowed,
}

/// One walked basic block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub address: u64,
    pub size: u64,
    /// In the order the walk found them. Only edges to a block of this body:
    /// a branch to another function's entry is that function's, not an edge.
    pub edges: Vec<GraphEdge>,
}

/// One basic block of a [`FunctionGraph`], with its lines.
pub struct GraphBlock {
    pub block: Block,
    pub lines: Vec<Line>,
}

/// What a walk followed no further: why it read no dispatch table where a dispatch asked for one,
/// and each indirect branch it stopped at, whose targets are in no block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Unfollowed {
    pub tables: Option<NativeRefusal>,
    pub unresolved: Vec<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphEdge {
    pub target: u64,
    pub kind: EdgeKind,
}

/// How control reaches an edge's target, read off the walk's successor kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EdgeKind {
    /// The only way out: an unconditional branch.
    Jump,
    /// Into the next block, with no transfer.
    Fall,
    /// A conditional branch's target.
    Taken,
    /// A conditional branch's fall-through.
    NotTaken,
    /// One case of a dispatch the analysis read.
    Case,
    /// A dispatch's default.
    Default,
    /// A call's unwind to its landing pad, as a cited personality's table states it (D570).
    Unwind,
}

/// A block's start, size, and where control goes from it.
type ShapeBlock = (u64, u64, Vec<(r2source::AdvisorySuccessorKind, u64)>);

/// A walk's blocks and pads, each dispatch whose table it read, and each call's pad: the one source
/// of every block view's edges (`afb`, `agf`, `afi`, the listing's flow).
struct Shape {
    /// In address order.
    blocks: Vec<ShapeBlock>,
    dispatches: std::collections::BTreeSet<u64>,
    /// Each call and its landing pad, sorted.
    unwinds: Vec<(u64, u64)>,
}

/// The shape of `blocks` and of the pad blocks of `pads`, with its unwind edges.
fn shape_of(
    blocks: impl Iterator<Item = (u64, u64, Vec<(r2source::AdvisorySuccessorKind, u64)>)>,
    dispatches: impl Iterator<Item = u64>,
    pads: Option<&crate::body::Pads>,
) -> Shape {
    let pad_blocks = (pads.into_iter())
        .flat_map(|pads| &pads.blocks)
        .map(|block| {
            let successors = block.successors.clone();
            (
                block.lifted().addr,
                u64::from(block.lifted().size),
                successors,
            )
        });
    let mut blocks = blocks.chain(pad_blocks).collect::<Vec<_>>();
    blocks.sort_by_key(|(start, _, _)| *start);
    Shape {
        blocks,
        dispatches: dispatches.collect(),
        unwinds: pads.map(|pads| pads.unwinds.clone()).unwrap_or_default(),
    }
}

/// The shape of a walk: its blocks, the dispatches whose tables it read and its pads. `O(B)`.
fn walked_shape(walk: &crate::native::Walk, pads: Option<&crate::body::Pads>) -> Shape {
    let blocks = (walk.body().blocks.iter()).map(|block| {
        let successors = block.successors.clone();
        (
            block.lifted().addr,
            u64::from(block.lifted().size),
            successors,
        )
    });
    shape_of(blocks, walk.dispatches(), pads)
}

/// One function's walk as the block views read it: its shape, its lift and its pads', in address
/// order, the pads, and what it followed no further.
struct WalkView {
    shape: Shape,
    lifted: Vec<r2il::R2ILBlock>,
    pads: crate::body::Pads,
    unfollowed: Unfollowed,
}

impl WalkView {
    /// O(body): the pads are walked beside the body once.
    fn of(
        disasm: &r2sleigh_lift::Disassembler,
        program: &dyn crate::body::Program,
        walk: &crate::native::Walk,
    ) -> Self {
        let pads = walk.pads(disasm, program);
        let shape = walked_shape(walk, Some(&pads));
        let mut lifted = walk.lifted();
        lifted.extend(pads.blocks.iter().map(|block| block.lifted().clone()));
        lifted.sort_by_key(|block| block.addr);
        let unresolved = (walk.body().unresolved.iter())
            .filter(|stop| stop.reason == crate::body::UnresolvedReason::IndirectBranch)
            .map(|stop| stop.addr)
            .collect();
        let tables = walk.refusal().cloned();
        Self {
            shape,
            lifted,
            pads,
            unfollowed: Unfollowed { tables, unresolved },
        }
    }
}

/// Whether a walk's refusal is the body's own, which the block views state as their answer, rather
/// than no function at all or a defect, which refuse the request.
fn refuses_the_body(error: &NativeRefusal) -> bool {
    !error.names_no_function() && !matches!(error, NativeRefusal::Panicked { .. })
}

/// Why nothing is listed at `entry`, where no function is named there or its walk panicked;
/// `after` is the analysis refusal the walk was answering.
fn unwalked(entry: u64, error: NativeRefusal, after: Option<NativeRefusal>) -> Refusal {
    match error {
        NativeRefusal::Panicked { location, message } => Refusal::Defect {
            step: Step::Walk(entry),
            panicked: crate::isolation::Panicked { location, message },
            after: after.map(Box::new),
        },
        error => Refusal::Function(error),
    }
}

/// The edges of one block. A direct successor beside a fall-through is a
/// conditional branch; either alone is a jump or a fall. A block ending in a
/// dispatch whose table was read goes to its arms, which are its cases.
fn edges_of(
    successors: &[(r2source::AdvisorySuccessorKind, u64)],
    dispatch: bool,
    inside: impl Fn(u64) -> bool,
) -> Vec<GraphEdge> {
    use r2source::AdvisorySuccessorKind as Kind;
    let conditional = successors.iter().any(|(kind, _)| *kind == Kind::Direct)
        && successors
            .iter()
            .any(|(kind, _)| *kind == Kind::Fallthrough);
    let mut edges = Vec::with_capacity(successors.len());
    for &(kind, target) in successors {
        let kind = match (kind, conditional) {
            (Kind::Direct, _) if dispatch => EdgeKind::Case,
            (Kind::Direct, false) => EdgeKind::Jump,
            (Kind::Direct, true) => EdgeKind::Taken,
            (Kind::Fallthrough, false) => EdgeKind::Fall,
            (Kind::Fallthrough, true) => EdgeKind::NotTaken,
            (Kind::SwitchCase, _) => EdgeKind::Case,
            (Kind::SwitchDefault, _) => EdgeKind::Default,
        };
        let edge = GraphEdge { target, kind };
        if inside(target) && !edges.contains(&edge) {
            edges.push(edge);
        }
    }
    edges
}

/// `edges` with each of `more` it does not hold yet, in order.
fn add_new(edges: &mut Vec<GraphEdge>, more: impl Iterator<Item = GraphEdge>) {
    for edge in more {
        if !edges.contains(&edge) {
            edges.push(edge);
        }
    }
}

impl Shape {
    /// Whether a block starts at `address`. `O(log B)`.
    fn starts(&self, address: u64) -> bool {
        (self.blocks)
            .binary_search_by_key(&address, |(start, _, _)| *start)
            .is_ok()
    }

    /// Whether the block over `start..end` holds a dispatch whose table was read. `O(log D)`.
    fn dispatches_in(&self, start: u64, end: u64) -> bool {
        self.dispatches.range(start..end).next().is_some()
    }

    /// Each block in address order with its typed edges, each edge to a block of the shape: what
    /// `afb` lists. `O(B + S log B)` over S successors, with the pads' unwind edges.
    fn blocks(&self) -> impl Iterator<Item = Block> + '_ {
        self.blocks.iter().map(|&(start, size, ref successors)| {
            let end = start.saturating_add(size);
            let dispatch = self.dispatches_in(start, end);
            let mut edges = edges_of(successors, dispatch, |target| self.starts(target));
            let calls = self.unwinds.partition_point(|(call, _)| *call < start)
                ..self.unwinds.partition_point(|(call, _)| *call < end);
            let pads = self.unwinds[calls].iter().map(|&(_, target)| GraphEdge {
                target,
                kind: EdgeKind::Unwind,
            });
            add_new(&mut edges, pads.filter(|edge| self.starts(edge.target)));
            Block {
                address: start,
                size,
                edges,
            }
        })
    }

    /// [`Self::blocks`], each with the items, sorted by `address`, whose address it holds, each
    /// placed once: what `agf` draws and `afi` counts. `O(B + S log B + I)`.
    fn placed<T>(
        &self,
        items: impl IntoIterator<Item = T>,
        address: impl Fn(&T) -> u64,
    ) -> Vec<(Block, Vec<T>)> {
        let mut items = items.into_iter().peekable();
        let mut placed = Vec::with_capacity(self.blocks.len());
        for block in self.blocks() {
            while items
                .next_if(|item| address(item) < block.address)
                .is_some()
            {}
            let end = block.address.saturating_add(block.size);
            let mut held = Vec::new();
            while let Some(item) = items.next_if(|item| address(item) < end) {
                held.push(item);
            }
            placed.push((block, held));
        }
        placed
    }

    /// The walked blocks as `afi` counts them, from the instructions the analysis owes and the
    /// pads' own, so `afi` and `afb` count one graph. `O(B log B + I log I)`.
    fn info_blocks(
        &self,
        artifact: &r2ssa::SsaArtifact,
        pads: Option<&crate::body::Pads>,
    ) -> Vec<super::info::Block> {
        let spans =
            (artifact.obligations().native_spans().values()).map(|span| span.instruction_addr());
        let pads = (pads.into_iter()).flat_map(|pads| &pads.blocks);
        let runs = pads.flat_map(|block| block.lifted().instructions.iter().map(|run| run.addr));
        let starts = spans.chain(runs).collect::<std::collections::BTreeSet<_>>();
        (self.placed(starts, |start| *start).into_iter())
            .map(|(block, held)| super::info::Block {
                addr: block.address,
                size: block.size,
                instructions: held.len(),
                successors: block.edges.len(),
            })
            .collect()
    }
}

/// Each block's jump or taken branch as a [`FlowEdge`]: from the block's last listed line to the
/// line its target starts. `O(B log L)` over the shape's blocks and the listing's sorted lines.
fn flow_edges(lines: &[Line], shape: &Shape) -> Vec<FlowEdge> {
    // A target is any listed line: a pad's jump may land inside a block of the body's outline.
    let at = |address: u64| {
        lines
            .binary_search_by_key(&address, |line| line.address)
            .ok()
    };
    let mut edges = Vec::new();
    for (address, size, successors) in &shape.blocks {
        let end = lines.partition_point(|line| line.address < address + size);
        let Some(last) = end
            .checked_sub(1)
            .filter(|last| lines[*last].address >= *address)
        else {
            continue;
        };
        let dispatch = shape.dispatches_in(*address, address.saturating_add(*size));
        for edge in edges_of(successors, dispatch, |target| at(target).is_some()) {
            if !matches!(edge.kind, EdgeKind::Jump | EdgeKind::Taken) {
                continue;
            }
            let Some(target) = at(edge.target) else {
                continue;
            };
            let latch = lines[target].annotations.iter().any(|annotation| {
                matches!(&annotation.kind, crate::query::AnnotationKind::Loop { latches, .. }
                    if latches.contains(address))
            });
            edges.push(FlowEdge {
                from: lines[last].address,
                to: edge.target,
                kind: edge.kind,
                latch,
            });
        }
    }
    edges.sort_unstable();
    edges.dedup();
    edges
}

/// Why a function's listing carries no analysis, and what its walk could not follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisRefused {
    pub reason: NativeRefusal,
    /// Each indirect transfer the walk stopped at; what these reach is not listed.
    pub unresolved: Vec<u64>,
}

/// A held rendering's text, ledger and premises; the facts behind them stay with the analysis,
/// which the session drops by its budget (doc/adr-memory-model.md).
#[derive(Clone)]
pub struct RenderedResponse {
    pub output: crate::EngineRendering,
    pub obligation_ledger: Option<r2dec::ledger::ObligationLedger>,
    pub premises: std::collections::BTreeSet<r2source::Premise>,
    /// Where effect accounting refused, each undecided obligation named (D174).
    pub undecided: Vec<r2ssa::NamedObligation>,
    /// Where the request's stop landed inside rendering, so the body is what it reached.
    pub stopped: Option<crate::ExecutionStop>,
}

impl From<EngineDecompileResponse> for RenderedResponse {
    fn from(response: EngineDecompileResponse) -> Self {
        Self {
            output: response.output,
            obligation_ledger: response.obligation_ledger,
            premises: response.premises,
            undecided: response.undecided,
            stopped: response.stopped,
        }
    }
}

/// A function rendered, with what of its analysis the rendering is shown with.
#[derive(Clone)]
pub struct Rendering {
    pub response: RenderedResponse,
    /// The name the C defines the function under.
    pub definition: String,
    /// The callees the analysis could not read.
    pub unread: Vec<crate::native::Unread>,
    /// The function's source language, as the container states it (LP0).
    pub language: r2abi::statement::SourceLanguage,
    /// Each member call's instruction and the parameter count its contract's exact callee
    /// declares, sorted by instruction (D272).
    pub member_arities: Vec<(r2ssa::InstId, usize)>,
}

impl Rendering {
    /// The record of a function the engine refused to analyse or render, under its name; an
    /// unnamed one is commented as a listing names it and defined as C names it.
    pub(super) fn of_refusal(
        name: Option<&str>,
        entry: u64,
        language: r2abi::statement::SourceLanguage,
        refusal: NativeRefusal,
    ) -> Self {
        let shown = name.map_or_else(|| r2source::unnamed_function(entry), str::to_owned);
        let text = crate::artifact_guard_fallback_comment(&shown, &refusal.to_string());
        let reason = crate::Unrendered::Analysis(refusal);
        Self {
            response: RenderedResponse {
                output: crate::EngineRendering::Listing { text, reason },
                obligation_ledger: None,
                premises: std::collections::BTreeSet::new(),
                undecided: Vec::new(),
                stopped: None,
            },
            definition: r2dec::rendered_name_of(name, entry),
            unread: Vec::new(),
            language,
            member_arities: Vec::new(),
        }
    }

    /// Why nothing was analysed to render, where nothing was: the response is then that record's
    /// comment alone (ROADMAP D29).
    pub fn refused(&self) -> Option<&NativeRefusal> {
        match &self.response.output {
            crate::EngineRendering::Listing {
                reason: crate::Unrendered::Analysis(refusal),
                ..
            } => Some(refusal),
            _ => None,
        }
    }

    /// The rendering as one object a tool reads: `pddj`.
    ///
    /// `name` is the program's name for the function at `entry`.
    pub fn answer(&self, name: &str, entry: u64) -> crate::RenderedFunctionJson {
        crate::RenderedFunctionJson::of(self, name, entry)
    }
}

/// Every function discovery found, and whether each body was walked as Thumb or why it could not be walked.
#[derive(Debug)]
pub(super) struct Survey {
    functions: Vec<Discovered>,
    /// Addresses stated or reached as functions that hold no code the file backs (audit W29).
    placeless: BTreeMap<u64, Confidence>,
    walked: BTreeMap<u64, Result<bool, NativeRefusal>>,
    /// Each walked body's blocks and their bytes, as the walk traced them.
    extents: BTreeMap<u64, crate::body::TraceExtent>,
    /// Each walked body's instructions that enter the supervisor, where it has any.
    supervisor: BTreeMap<u64, std::collections::BTreeSet<u64>>,
    /// Which walked bodies hold each address.
    holders: crate::discovery::Holders,
    /// Each function's direct callers among the walked bodies, in address order, with their sites.
    callers: BTreeMap<u64, Callers>,
    /// The walked bodies that leave for each function by a direct branch, with their sites.
    tail_callers: BTreeMap<u64, Callers>,
    /// The address after each call a walk ended at because its callee never comes back, ascending.
    after_exits: Vec<u64>,
    /// How many walked bodies hold a call that unwinds to a landing pad (D570).
    pub(super) unwinding: usize,
    /// The indirect transfers no walk followed, program-wide; `None` where a body is unwalked (D619).
    pub(super) unresolved: Option<usize>,
}

impl Survey {
    /// The walked bodies that call `callee` directly, in address order.
    pub(super) fn callers_of(&self, callee: u64) -> &[u64] {
        self.callers
            .get(&callee)
            .map_or(&[], |callers| &callers.entries)
    }

    /// The walked bodies that leave for `callee` by a direct branch, in address order.
    pub(super) fn tail_callers_of(&self, callee: u64) -> &[u64] {
        self.tail_callers
            .get(&callee)
            .map_or(&[], |callers| &callers.entries)
    }

    /// Each call of `callee` and each branch to it, as caller and instruction, ascending: `O(log F + k)`.
    pub(super) fn xrefs_of(&self, callee: u64) -> (Vec<Xref>, Vec<Xref>) {
        let of =
            |map: &BTreeMap<u64, Callers>| map.get(&callee).map(Callers::xrefs).unwrap_or_default();
        (of(&self.callers), of(&self.tail_callers))
    }

    /// Every direct call and tail branch between walked bodies, as caller and callee.
    pub(super) fn call_edges(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        let edges = self.callers.iter().chain(&self.tail_callers);
        edges.flat_map(|(callee, callers)| {
            (callers.entries.iter()).map(move |caller| (*caller, *callee))
        })
    }

    /// Every range a walked body holds, in address order.
    pub(super) fn held(&self) -> impl Iterator<Item = std::ops::Range<u64>> + '_ {
        self.holders.ranges()
    }

    /// Whether `at` follows a call a walk ended at because its callee never comes back: `O(log n)`.
    pub(super) fn after_exit(&self, at: u64) -> bool {
        self.after_exits.binary_search(&at).is_ok()
    }

    /// Every function discovery found, by entry, ascending.
    pub(super) fn entries(&self) -> Vec<u64> {
        let mut entries = self
            .functions
            .iter()
            .map(|found| found.address)
            .collect::<Vec<_>>();
        entries.sort_unstable();
        entries.dedup();
        entries
    }

    /// Whether the walk of the body at `entry` reached an instruction that enters the supervisor.
    pub(super) fn enters_the_supervisor(&self, entry: u64) -> bool {
        self.supervisor.contains_key(&entry)
    }

    /// Whether the body at `entry` was walked as Thumb, or why it was not walked.
    pub(super) fn walked_in(&self, entry: u64) -> Option<Result<bool, &NativeRefusal>> {
        self.walked
            .get(&entry)
            .map(|walked| walked.as_ref().copied())
    }
}

/// One instruction that enters the kernel, with the call it makes where the
/// body proves which.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Syscall {
    pub address: u64,
    /// The number, where every path to the instruction leaves the platform's
    /// number register holding one proven value.
    pub number: Option<u64>,
    /// The kernel's name for the number, where its table gives one.
    pub name: Option<String>,
}

/// The one decoder a body was walked with, whatever the address.
struct Walked<'m>(crate::machine::Decoder<'m>);

impl Decoders for Walked<'_> {
    fn at(&self, _vaddr: u64) -> Option<crate::machine::Decoder<'_>> {
        Some(self.0)
    }
}

/// A body's blocks listed in address order, each one run folded across its instructions.
fn listed_by_block(answered: &Answered<'_>, blocks: &[r2il::R2ILBlock]) -> Answer<Vec<Line>> {
    let mut extents = blocks
        .iter()
        .filter(|block| block.size > 0)
        .map(|block| (block.addr, block.addr + u64::from(block.size)))
        .collect::<Vec<_>>();
    extents.sort_unstable();
    extents.dedup();
    let mut whole = Answer::complete(Vec::new());
    for (start, end) in extents {
        let listing = Listing {
            start,
            stop: Stop::At(end),
        };
        let answer = crate::query::listing(answered, listing, Work::Function);
        whole.value.extend(answer.value);
        if whole.completion == Completion::Complete {
            whole.completion = answer.completion;
        }
    }
    whole
}

/// The bytes between consecutive lines no line covers, each with whether a walked body holds any
/// of it: one pass, `O(L + G log S)` for G gaps.
fn gaps(lines: &[Line], holders: Option<&crate::discovery::Holders>) -> Vec<crate::query::Gap> {
    let mut gaps = Vec::new();
    let mut end = None;
    for line in lines {
        if let Some(end) = end.filter(|end| *end < line.address) {
            let range = end..line.address;
            let held = holders.is_some_and(|holders| holders.holds_any(range.clone()));
            gaps.push(crate::query::Gap { range, held });
        }
        end = Some(line.address + line.bytes.len().max(1) as u64);
    }
    gaps
}

impl<S: Source + Sync + 'static> OpenProgram<S> {
    /// One function's analysis, done once per state of this program.
    pub fn prepared(&mut self, entry: u64) -> Result<Arc<Prepared>, Refusal> {
        self.request(|this| this.prepare(entry))
    }

    /// One function's walk, dispatches followed, walked again where it was dropped.
    pub fn walk(&mut self, entry: u64) -> Result<Arc<crate::native::Walk>, Refusal> {
        self.request(|this| {
            this.loaded()?;
            this.assembled()?;
            let key = (entry, this.view().thumb_at(entry));
            let walking = this.db.get::<super::analysis::Walked>(&key)?;
            Ok(walking.resolved().cloned()?)
        })
    }

    /// The body of the function at `entry` for a reader that lists it: dispatches followed where
    /// their tables were read, the walk that follows none where they were not.
    fn body_of(&self, entry: u64) -> Result<Arc<crate::native::Walk>, NativeRefusal> {
        let key = (entry, self.view().thumb_at(entry));
        let walking =
            (self.db.get::<super::analysis::Walked>(&key)).map_err(NativeRefusal::from)?;
        walking.0.clone()
    }

    /// The analysis, within a request already started.
    fn prepare(&self, entry: u64) -> Result<Arc<Prepared>, Refusal> {
        self.loaded()?;
        self.assembled()?;
        Ok(self.analysed(entry)?)
    }

    /// Read one prepared function's sealed type analysis; a refusal may be this request's stop, so it is not held.
    ///
    /// Reading is an isolation boundary: a panic in it is this function's refusal at the structuring phase.
    fn read_sealed<R>(
        &self,
        entry: u64,
        prepared: &Arc<Prepared>,
        read: impl FnOnce(&SealedFunctionAnalysis) -> R,
    ) -> Result<Result<R, Box<EngineDecompileResponse>>, Refusal> {
        let sealed = match self.sealing(entry) {
            super::analysis::Sealing::Sealed(sealed) => sealed.0,
            super::analysis::Sealing::Refused { response, .. } => {
                return Ok(Err(Box::new((*response).clone())));
            }
            super::analysis::Sealing::Unanalysed(refusal) => return Err(refusal.into()),
        };
        let refused = |panicked: crate::isolation::Panicked| {
            let name = prepared.name();
            let phase = crate::EnginePhase::Structuring;
            Box::new(crate::panicked_decompile_response(name, &panicked, phase))
        };
        Ok(isolated(|| read(&sealed)).map_err(refused))
    }

    /// One function rendered, or the record of why it was not; an address nothing maps names no
    /// function, so it is the request's error.
    pub fn rendered(&mut self, entry: u64) -> Result<Rendering, Refusal> {
        self.request(|this| {
            let key = this.analysis_key(entry);
            let render = this.db.get::<super::analysis::Rendered>(&key)?;
            let rendering = &render.0.rendering;
            match rendering.refused() {
                Some(refusal) if refusal.names_no_function() => Err(refusal.clone().into()),
                _ => Ok(Rendering::clone(rendering)),
            }
        })
    }

    /// What one function is, read off the sealed analysis every rendering draws from; where the
    /// analysis refused, what the walk shows and the record (ROADMAP D29).
    pub fn function_info(&mut self, entry: u64) -> Result<super::info::FunctionInfo, Refusal> {
        self.request(|this| {
            let view = this.view();
            let noreturn = view.exit(entry, view.thumb_at(entry));
            let prepared = match this.analysed(entry) {
                Ok(prepared) => prepared,
                // An address nothing maps names no function.
                Err(refusal) if refusal.names_no_function() => return Err(refusal.into()),
                Err(refusal) => {
                    let graph = this.graph_of(entry).ok();
                    let blocks = graph.as_ref().map_or(&[][..], |graph| &graph.blocks);
                    let info = super::info::FunctionInfo::refused(entry, blocks, noreturn, refusal);
                    return Ok(info);
                }
            };
            let artifact = prepared.artifact().artifact();
            // The analysis read this walk, so it stands; its shape is the one `afb` lists.
            let walk = this.body_of(entry)?;
            let pads = (this.target(entry).ok())
                // A pad walk that panics leaves the description without pads, as a listing's does.
                .and_then(|target| target.decoder().ok())
                .and_then(|disasm| isolated(|| walk.pads(disasm, &view)).ok());
            let shape = walked_shape(&walk, pads.as_ref());
            let blocks = shape.info_blocks(artifact, pads.as_ref());
            let read = |sealed: &SealedFunctionAnalysis| {
                let facts = sealed.facts();
                super::info::FunctionInfo::read(entry, artifact, facts, noreturn, blocks.clone())
                    .with_frame(artifact, facts)
            };
            // The frame's locals are the frame model's, whichever pipeline renders (ADR frame-model).
            let refused = |response: Box<EngineDecompileResponse>| match response.output {
                crate::EngineRendering::Listing { reason, .. } => Refusal::Sealing(reason),
                crate::EngineRendering::Function(_) => unreachable!("a sealing refusal renders"),
            };
            this.read_sealed(entry, &prepared, read)?.map_err(refused)
        })
    }

    /// The operations Sleigh produced for one function, before any analysis.
    pub fn lifted(&mut self, entry: u64) -> Result<String, Refusal> {
        self.request(|this| {
            this.loaded()?;
            this.assembled()?;
            let walk = this.body_of(entry)?;
            Ok(crate::native::lifted(&this.target(entry)?, &walk))
        })
    }

    /// A run of instructions, each carrying what its own run of neighbours
    /// shows. Nothing is walked or prepared.
    pub fn listing(&mut self, request: Listing) -> Result<Answer<Vec<Line>>, Refusal> {
        self.request(|this| {
            this.loaded()?;
            // A machine it cannot assemble still lists, with no callee parameters and nothing saying what a call clobbers.
            if let Err(reason) = this.assembled() {
                r2il::refusal_evidence!("call-effect", "{:#x}: {reason}", request.start);
            }
            Ok(crate::query::listing(
                &this.answered(None),
                request,
                Work::BlockLocal,
            ))
        })
    }

    /// A run of instructions, each lifted alone with the registers it reads and writes and its operations.
    pub fn instructions(&mut self, request: Listing) -> Result<Answer<Vec<Instruction>>, Refusal> {
        self.request(|this| {
            this.loaded()?;
            if let Err(reason) = this.assembled() {
                r2il::refusal_evidence!("call-effect", "{:#x}: {reason}", request.start);
            }
            Ok(crate::query::instructions(
                &this.answered(None),
                request,
                Work::BlockLocal,
            ))
        })
    }

    /// One function listed block by block, each line carrying what the
    /// analysis proved about the values it defines.
    ///
    /// By each block's own extent: sweeping from the lowest block to the
    /// highest ran through whatever lay between -- another function's bytes,
    /// or the whole gap to a cold partition placed far away. The blocks and the
    /// def-use are the walked body's, which is what the reference index reads.
    ///
    /// **The bytes never depend on the analysis succeeding.** Where the
    /// analysis refuses -- or panics, which is a refusal too -- the listing is
    /// the walk `Walked` holds and says why, naming each dispatch it could not
    /// follow. Only a body that cannot be walked at all lists nothing, and
    /// that includes a walk that panics: every step past the tables is inside
    /// an isolation boundary, so no defect in one function's listing unwinds
    /// through the caller.
    pub fn function_listing(&mut self, entry: u64) -> Result<FunctionListing, Refusal> {
        self.request(|this| this.listed_body(entry))
    }

    /// [`FunctionBlocks`], `Ok(Err)` where the body cannot be walked; asking no analysis, it notes no
    /// block dead (OR7). O(body + B log B).
    pub fn function_blocks(
        &mut self,
        entry: u64,
    ) -> Result<Result<FunctionBlocks, NativeRefusal>, Refusal> {
        self.request(|this| {
            let (_, walked) = match this.walked_view(entry)? {
                Ok(walked) => walked,
                Err(refusal) => return Ok(Err(refusal)),
            };
            Ok(Ok(FunctionBlocks {
                entry,
                blocks: walked.shape.blocks().collect(),
                unfollowed: walked.unfollowed,
            }))
        })
    }

    /// [`FunctionGraph`]; a body that cannot be walked is refused. O(body + lines): one walk, each
    /// line placed once.
    pub fn function_graph(&mut self, entry: u64) -> Result<FunctionGraph, Refusal> {
        self.request(|this| this.graph_of(entry))
    }

    /// One function's graph, within a request already started.
    fn graph_of(&self, entry: u64) -> Result<FunctionGraph, Refusal> {
        let (target, walked) = self.walked_view(entry)??;
        let lines = isolated(|| self.walked_lines(&target, entry, &walked.lifted).value);
        let lines = lines.map_err(|panicked| Refusal::Defect {
            step: Step::GraphLines(entry),
            panicked,
            after: None,
        })?;
        // Both are in address order, so each line is placed once.
        let placed = walked.shape.placed(lines, |line| line.address);
        let blocks = (placed.into_iter())
            .map(|(block, lines)| GraphBlock { block, lines })
            .collect();
        Ok(FunctionGraph {
            entry,
            blocks,
            unfollowed: walked.unfollowed,
        })
    }

    /// The function at `entry` and its walk's view, within a request already started: `Ok(Err)`
    /// where its body cannot be walked. Asks `Walked` alone. O(body).
    fn walked_view(
        &self,
        entry: u64,
    ) -> Result<Result<(crate::native::NativeTarget<'_>, WalkView), NativeRefusal>, Refusal> {
        self.loaded()?;
        self.assembled()?;
        let target = self.target(entry)?;
        let walk = match self.body_of(entry) {
            Ok(walk) => walk,
            Err(error) if refuses_the_body(&error) => return Ok(Err(error)),
            Err(error) => return Err(unwalked(entry, error, None)),
        };
        let disasm = match target.decoder() {
            Ok(disasm) => disasm,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let view = isolated(|| WalkView::of(disasm, &self.view(), &walk)).map_err(|panicked| {
            Refusal::Defect {
                step: Step::Pads(entry),
                panicked,
                after: None,
            }
        })?;
        Ok(Ok((target, view)))
    }

    /// A walked body's lines, claiming only what each line and the walked def-use show. O(lines).
    fn walked_lines(
        &self,
        target: &crate::native::NativeTarget<'_>,
        entry: u64,
        lifted: &[r2il::R2ILBlock],
    ) -> Answer<Vec<Line>> {
        let body = WalkedBody::new(entry, lifted, target.arch);
        let answered = Answered {
            body: Some(&body),
            ..self.answered(None)
        };
        listed_by_block(&answered, lifted)
    }

    /// The listing, within a request already started; its edges are read off the shape of the body
    /// it lists once, `O(B log L)`.
    fn listed_body(&self, entry: u64) -> Result<FunctionListing, Refusal> {
        let (mut listing, shape) = self.listed_shape(entry)?;
        listing.edges = flow_edges(&listing.lines.value, &shape);
        // The survey every request reads: its caller sets, never the reference index (D566). A survey
        // that fails lists no xref, and the `?` line stands: the listing does not depend on it.
        let survey = self.surveyed().ok();
        if let Some(survey) = &survey {
            (listing.header.calls, listing.header.tails) = survey.xrefs_of(entry);
            listing.header.unresolved = survey.unresolved;
        }
        // Default-deny: with no survey, no byte is known held.
        let holders = survey.as_ref().map(|survey| &survey.holders);
        listing.gaps = gaps(&listing.lines.value, holders);
        Ok(listing)
    }

    /// [`Self::listed_body`] before its edges are read.
    fn listed_shape(&self, entry: u64) -> Result<(FunctionListing, Shape), Refusal> {
        self.loaded()?;
        self.assembled()?;
        let target = self.target(entry)?;
        let reason = match self.analysed(entry) {
            // A defect reading what the analysis proved is an analysis defect like any other.
            Ok(prepared) => match isolated(|| self.proved_listing(&target, entry, &prepared)) {
                Ok(Err(reason)) => reason,
                Ok(Ok(listed)) => return Ok(listed),
                Err(panicked) => NativeRefusal::from(panicked),
            },
            Err(reason) => reason,
        };
        let after = Some(Box::new(reason.clone()));
        isolated(|| self.walked_listing(&target, entry, reason)).unwrap_or_else(|panicked| {
            Err(Refusal::Defect {
                step: Step::WalkListing(entry),
                panicked,
                after,
            })
        })
    }

    /// The listing of a function whose analysis stands, each line carrying what it proved. The lift
    /// is the walk's, asked again: the analysis keeps only the walk's outline.
    fn proved_listing(
        &self,
        target: &crate::native::NativeTarget<'_>,
        entry: u64,
        prepared: &Prepared,
    ) -> Result<(FunctionListing, Shape), NativeRefusal> {
        let key = (entry, self.view().thumb_at(entry));
        let walking = self.db.get::<super::analysis::Walked>(&key)?;
        let walk = walking.0.as_ref().map_err(Clone::clone)?;
        let WalkView {
            shape,
            lifted,
            pads,
            ..
        } = WalkView::of(target.decoder()?, &self.view(), walk);
        let body = WalkedBody::new(entry, &lifted, target.arch);
        // The `ret` notes read the sealed fact `afi` reads; a refused seal states none (D584).
        let sealed = match self.sealing(entry) {
            super::analysis::Sealing::Sealed(sealed) => Some(sealed.0),
            _ => None,
        };
        let result = sealed
            .as_ref()
            .and_then(|sealed| sealed.facts().return_type());
        // The header reads the frame answer `afi` reads, off the seal the `ret` notes read.
        let noreturn = self.view().exit(entry, key.1);
        // Isolated on its own: a defect reading the header drops the header, never the lines.
        let info = sealed.as_ref().and_then(|sealed| {
            let artifact = prepared.artifact().artifact();
            let read = || {
                let blocks = shape.info_blocks(artifact, Some(&pads));
                super::info::FunctionInfo::read(entry, artifact, sealed.facts(), noreturn, blocks)
            };
            isolated(read).ok()
        });
        let proved = Proved::new(prepared, result);
        let answered = Answered {
            body: Some(&body),
            ..self.answered(Some(&proved))
        };
        let listing = FunctionListing {
            lines: listed_by_block(&answered, &lifted),
            refused: None,
            edges: Vec::new(),
            header: Header {
                info,
                ..Header::default()
            },
            gaps: Vec::new(),
        };
        Ok((listing, shape))
    }

    /// The listing of the body of a function whose analysis was refused: the walk `Walked` holds,
    /// dispatches followed where their tables were read.
    ///
    /// O(body): its lines, which the analysis would have annotated further.
    fn walked_listing(
        &self,
        target: &crate::native::NativeTarget<'_>,
        entry: u64,
        reason: NativeRefusal,
    ) -> Result<(FunctionListing, Shape), Refusal> {
        let walk = match self.body_of(entry) {
            Ok(walk) => walk,
            Err(error @ NativeRefusal::Panicked { .. }) => {
                return Err(unwalked(entry, error, Some(reason)));
            }
            Err(error) if error.names_no_function() => return Err(error.into()),
            Err(error) => {
                let listing = FunctionListing {
                    lines: Answer::complete(Vec::new()),
                    refused: Some(AnalysisRefused {
                        reason: error,
                        unresolved: Vec::new(),
                    }),
                    edges: Vec::new(),
                    header: Header::default(),
                    gaps: Vec::new(),
                };
                let shape = shape_of(std::iter::empty(), std::iter::empty(), None);
                return Ok((listing, shape));
            }
        };
        let disasm = target.decoder()?;
        let walked = WalkView::of(disasm, &self.view(), &walk);
        let listing = FunctionListing {
            lines: self.walked_lines(target, entry, &walked.lifted),
            refused: Some(AnalysisRefused {
                reason,
                unresolved: walked.unfollowed.unresolved,
            }),
            edges: Vec::new(),
            header: Header::default(),
            gaps: Vec::new(),
        };
        Ok((listing, walked.shape))
    }

    /// Survey the program once, radare2's `aa`: later answers are faster, never different (D573).
    pub fn analyse_program(&mut self) -> Result<(), Refusal> {
        self.request(|this| this.surveyed().map(|_| ()))
    }

    /// Every function the program has, from what the container states and
    /// what the bodies reach.
    pub fn functions(&mut self) -> Result<Vec<Discovered>, Refusal> {
        self.request(|this| Ok(this.surveyed()?.functions.clone()))
    }

    /// Every address the container states or a body reaches as a function that holds no code
    /// the file backs, with the strongest reason given, in address order; none is a function.
    pub fn placeless_starts(&mut self) -> Result<BTreeMap<u64, Confidence>, Refusal> {
        self.request(|this| Ok(this.surveyed()?.placeless.clone()))
    }

    /// The entries of every believed body whose walk decoded this address as
    /// one of its instructions, in address order: more than one where bodies
    /// share a tail, none outside every body. O(log n) once discovery has
    /// walked the program at this state of its bytes.
    pub fn functions_holding(&mut self, vaddr: u64) -> Result<Vec<u64>, Refusal> {
        self.request(|this| Ok(this.surveyed()?.holders.at(vaddr).to_vec()))
    }

    /// The function holding `vaddr` (D576, D749); a `hint` breaks a tie or is walked where no body
    /// holds it. O(log S) at a stated start, unsurveyed; else O(log n) surveyed, plus that walk.
    pub fn function_at(&mut self, vaddr: u64, hint: Option<u64>) -> Result<Containing, Refusal> {
        self.request(|this| {
            // The survey lists every stated start (asserted in `SurveyQuery`), so one asks none.
            this.loaded()?;
            let stated = this.db.get::<super::starts::Stated>(&());
            if stated
                .expect("the stated starts ask only for the imports")
                .holds(vaddr)
            {
                return Ok(Containing::Listed(vaddr));
            }
            // The first survey read of a view: a defect in it is the request's refusal, not an unwind.
            let survey = crate::isolation::isolated(|| this.surveyed()).map_err(|panicked| {
                Refusal::Defect {
                    step: Step::Survey,
                    panicked,
                    after: None,
                }
            })??;
            if (survey.functions)
                .binary_search_by_key(&vaddr, |found| found.address)
                .is_ok()
            {
                return Ok(Containing::Listed(vaddr));
            }
            let holders = survey.holders.at(vaddr);
            let below = holders.iter().rev().find(|entry| **entry <= vaddr);
            let hinted = hint.filter(|hint| holders.contains(hint));
            if let Some(entry) = hinted.or(below.copied()).or(holders.first().copied()) {
                return Ok(Containing::Held(entry));
            }
            if this.source().read(vaddr, 1).is_none() {
                return Ok(Containing::None(Uncontained::Unmapped(vaddr)));
            }
            let Some(hint) = hint else {
                return Ok(Containing::None(Uncontained::Unheld(vaddr)));
            };
            this.loaded()?;
            this.assembled()?;
            Ok(match this.body_of(hint) {
                Ok(walk) if walk.holds(vaddr) => Containing::Hinted(hint),
                Ok(_) => Containing::None(Uncontained::Unreached {
                    address: vaddr,
                    hint,
                }),
                Err(refusal) => Containing::None(Uncontained::Unwalked {
                    address: vaddr,
                    hint,
                    refusal,
                }),
            })
        })
    }

    /// The address a spelling a listing prints names: a name the table holds, else an unnamed
    /// function's `fcn.%08x` where the survey lists that entry. O(log n) once surveyed.
    pub fn address_spelled(&mut self, spelling: &str) -> Result<Option<u64>, Refusal> {
        if let Some(named) = self.address_named(spelling)? {
            return Ok(Some(named));
        }
        let hex = spelling.strip_prefix("fcn.");
        let Some(entry) = hex.and_then(|hex| u64::from_str_radix(hex, 16).ok()) else {
            return Ok(None);
        };
        // Only the form a listing prints seeks: `fcn.1e1d0` is no name of 0x1e1d0.
        if r2source::unnamed_function(entry) != spelling {
            return Ok(None);
        }
        self.request(|this| {
            let survey = this.surveyed()?;
            let listed = (survey.functions).binary_search_by_key(&entry, |found| found.address);
            Ok(listed.is_ok().then_some(entry))
        })
    }

    /// Every function's basic blocks and their bytes, from the walk discovery
    /// already made, keyed by entry. A body the walk refused has none.
    ///
    /// The walk follows no dispatch table, so a jump table's arms are not
    /// counted; one resolved body for every consumer is P6.
    pub fn function_extents(&mut self) -> Result<BTreeMap<u64, crate::body::TraceExtent>, Refusal> {
        self.request(|this| Ok(this.surveyed()?.extents.clone()))
    }

    /// Every instruction in a believed body that enters the kernel, with the
    /// call it makes: radare2's `/as`.
    ///
    /// The sites are the ones the survey's walk decoded, so an instruction is
    /// one Sleigh says enters the supervisor and lies in a body control
    /// reaches. Only a body holding one is prepared, and the number is the
    /// value the platform's number register holds there, proven or not given.
    /// A site two bodies share takes their number where they agree.
    pub fn syscalls(&mut self) -> Result<Vec<Syscall>, Refusal> {
        self.request(|this| {
            let sites = this.surveyed()?.supervisor.clone();
            let container = this.source().container();
            let table = r2abi::Syscalls::for_kernel(
                super::assumed_kernel(container),
                &container.arch.name,
                container.arch.bits,
            );
            let mut found = BTreeMap::<u64, Option<u64>>::new();
            for (entry, calls) in sites {
                let numbers = match &table {
                    Some(table) => this.syscall_numbers(entry, table)?,
                    None => BTreeMap::new(),
                };
                agreed(&mut found, calls, &numbers);
            }
            Ok(found
                .into_iter()
                .map(|(address, number)| Syscall {
                    address,
                    number,
                    name: number
                        .zip(table.as_ref())
                        .and_then(|(number, table)| table.name(number).map(str::to_owned)),
                })
                .collect())
        })
    }

    /// Each owner's lines of the addresses `asked` of it, walking each owner once, in address
    /// order; none where nothing is asked.
    fn asked_lines(
        &self,
        view: &View<'_, S>,
        survey: &Survey,
        asked: BTreeMap<u64, Vec<u64>>,
    ) -> Result<Vec<Line>, Refusal> {
        let mut lines = Vec::new();
        if asked.is_empty() {
            return Ok(lines);
        }
        let walker = super::returns::Walking::new(view.clone(), true)?;
        for (owner, addresses) in asked {
            self.db.poll();
            let thumb = match survey.walked_in(owner) {
                Some(Ok(thumb)) => thumb,
                _ => return Err(Broken::Unwalked { owner }.into()),
            };
            lines.extend(claimed_lines(view, &walker, (owner, thumb), addresses)?);
        }
        lines.sort_by_key(|line| line.address);
        Ok(lines)
    }

    /// The number each supervisor call in one body proves, by instruction; a
    /// body that does not prepare proves none.
    fn syscall_numbers(
        &mut self,
        entry: u64,
        table: &r2abi::Syscalls,
    ) -> Result<BTreeMap<u64, Option<u64>>, Refusal> {
        let Ok(prepared) = self.prepare(entry) else {
            return Ok(BTreeMap::new());
        };
        let arch = self.target(entry)?.arch;
        let Some(storage) = r2sleigh_lift::lifted_register_storage(arch, table.number_register())
        else {
            return Ok(BTreeMap::new());
        };
        Ok(prepared
            .artifact()
            .shared_artifact()
            .supervisor_calls(storage)
            .into_iter()
            .map(|call| (call.address, call.number))
            .collect())
    }

    /// Every reference the program makes, from every function discovery
    /// believes, with the coverage it was read over; read once per state of the program.
    ///
    /// Each body's blocks are listed as `pdf` lists them and the index is what
    /// those lines claim, in the instruction set discovery walked the body in.
    pub fn references(&mut self) -> Result<Answer<Arc<References>>, Refusal> {
        self.request(|this| {
            // A callee's body is read in the instruction set discovery settled, so that is settled first.
            this.loaded()?;
            let index = this.db.get::<ReferenceIndex>(&())?;
            let index = index.as_ref().clone()?;
            Ok(Answer::complete(index.0))
        })
    }

    /// Every reference to `wanted` with its line, each first owner listed again once (D612):
    /// `O(log R + k)` into the index, then `O(sum of the first owners' bodies)`.
    pub fn references_to(&mut self, wanted: u64) -> Result<ReferencesTo, Refusal> {
        let index = self.references()?.value;
        // The lines are a request of their own, under the same stop.
        self.request(|this| {
            let survey = this.surveyed()?;
            let view = this.view();
            // Each owner's wanted addresses: the line of a claim is its first owner's (`Indexing::read`).
            let mut asked = BTreeMap::<u64, Vec<u64>>::new();
            for (_, claim) in index.to(wanted).filter(|(_, claim)| !claim.word) {
                let owner = *claim.owners.first().ok_or(Broken::Ownerless)?;
                asked.entry(owner).or_default().push(claim.address);
            }
            let lines = this.asked_lines(&view, &survey, asked)?;
            let mut referring = Vec::new();
            for (fact, claim) in index.to(wanted) {
                let line = match claim.word {
                    true => None,
                    false => Some(line_at(&lines, claim.address)?),
                };
                referring.push(Referring {
                    fact,
                    owners: claim.owners.to_vec(),
                    line,
                });
            }
            Ok(ReferencesTo { referring, index })
        })
    }

    /// Discovery over the whole program, which settles each function's instruction set and whether it returns.
    pub(super) fn surveyed(&self) -> Result<Arc<Survey>, Refusal> {
        self.loaded()?;
        let answer = self.db.get::<SurveyQuery>(&())?;
        answer.as_ref().clone().map(|surveyed| surveyed.0)
    }

    fn answered<'a>(&'a self, proved: Option<&'a Proved<'a>>) -> Answered<'a> {
        Answered {
            decoders: self,
            memory: Memory {
                program: self,
                endian: self.endian(),
            },
            calls: self.view().default_calls(),
            proved,
            body: None,
            holdings: true,
            parameters: Some(self),
        }
    }
}

/// Every reference the program makes, from every function discovery believes, with the coverage it was read over.
pub(super) struct ReferenceIndex;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for ReferenceIndex {
    type Key = ();
    type Value = Result<super::analysis::Shared<References>, Refusal>;
    const NAME: &'static str = "reference-index";
    const RETENTION: Retention = Retention::Held;

    fn compute(db: &Db<ProgramInputs<S>>, (): &()) -> Self::Value {
        indexed(&View::new(db, true)).map(|index| super::analysis::Shared(Arc::new(index)))
    }
}

/// Read every believed body's references, each from the walk `pdf` and `afb` read.
fn indexed<S: Source + Sync + 'static>(view: &View<'_, S>) -> Result<References, Refusal> {
    let survey = view.db.get::<SurveyQuery>(&())?;
    let survey = survey.as_ref().clone()?.0;
    let walked = &survey.walked;
    let mut index = Indexing::default();
    let mut coverage = Coverage {
        indirect: survey.unresolved,
        ..Coverage::default()
    };
    let writes = &view.source().container().loader_writes;
    index.read_words(
        writes,
        |at| crate::native::AloneProgram::holds_code(view, at),
        &mut coverage,
    );
    // A program that states no function is never assembled, and has nothing to index.
    if walked.is_empty() {
        return Ok(index.finish(coverage));
    }
    let walker = super::returns::Walking::new(view.clone(), true)?;
    // Each body listed on the pool where it reads apart; the rest here, in address order (D717).
    let mut listed = super::lines::listed(view, &survey, walked);
    for (&entry, thumb) in walked {
        view.db.poll();
        let thumb = match thumb {
            Ok(thumb) => *thumb,
            Err(refusal) => {
                coverage
                    .unread
                    .insert(entry, Unread::Refused(refusal.clone()));
                continue;
            }
        };
        let claimed = match listed.remove(&entry) {
            Some(claimed) => claimed,
            None => claimed(entry, listed_lines(view, &walker, entry, thumb)?),
        };
        match claimed {
            Ok((claims, unresolved)) => {
                if !unresolved.is_empty() {
                    coverage.unresolved.insert(entry, unresolved);
                }
                coverage.read.push(entry);
                index.read(claims);
            }
            Err((unread, unresolved)) => {
                if !unresolved.is_empty() {
                    coverage.unresolved.insert(entry, unresolved);
                }
                coverage.unread.insert(entry, unread);
            }
        }
    }
    Ok(index.finish(coverage))
}

/// One body's listing, or why it is unread, each beside where its walk stopped.
pub(super) type ListedAs<T> =
    Result<(T, Vec<crate::body::Unresolved>), (Unread, Vec<crate::body::Unresolved>)>;

/// One body's lines, or why it is unread.
pub(super) type ListedLines = ListedAs<Vec<Line>>;

/// One body's listing as the index keeps it: its claims, no line (D759).
pub(super) type ListedClaims = ListedAs<Claims>;

/// What `entry`'s listing leaves in the index, its lines dropped: `O(lines)`.
pub(super) fn claimed(entry: u64, listed: ListedLines) -> ListedClaims {
    listed.map(|(lines, unresolved)| (Claims::of(entry, &lines), unresolved))
}

/// One walked body listed as the index reads it, with where its walk stopped: `O(body)`.
fn listed_lines<S: Source + Sync + 'static>(
    view: &View<'_, S>,
    walker: &super::returns::Walking<'_, S>,
    entry: u64,
    thumb: bool,
) -> Result<ListedLines, Refusal> {
    // `Walked`'s body, its decodes kept: the listing lifts nothing again (D162).
    let walk = match listed_walk(view, entry, thumb) {
        Ok(walk) => walk,
        Err(refusal) => return Ok(Err((Unread::Refused(refusal), Vec::new()))),
    };
    let machine = walker.machine(thumb).ok_or(Refusal::NoPrimaryMachine)?;
    let decoder = (&walker.target(thumb).call, machine.decoder());
    let endian = super::view::endian(view.source());
    Ok(listed_from((view, view), decoder, (entry, endian), walk))
}

/// One body's lines from its listed walk, with where the walk stopped, or why it is unread.
pub(super) fn listed_from(
    reads: (&dyn crate::native::Walkable, &dyn crate::query::Parameters),
    decoder: (&Arc<r2ssa::ConventionModel>, crate::machine::Decoder<'_>),
    at: (u64, r2il::Endianness),
    walk: crate::native::ListedWalk,
) -> ListedLines {
    let unresolved = walk.body.unresolved.clone();
    match claimed_by(reads, decoder, at, walk) {
        Ok(lines) => Ok((lines, unresolved)),
        Err(unread) => Err((unread, unresolved)),
    }
}

/// `owner`'s lines at `addresses`, each once: a body lists an instruction once per block holding
/// it and the index read the first that claims. `O(body + k log k)`.
fn claimed_lines<S: Source + Sync + 'static>(
    view: &View<'_, S>,
    walker: &super::returns::Walking<'_, S>,
    (owner, thumb): (u64, bool),
    mut addresses: Vec<u64>,
) -> Result<Vec<Line>, Refusal> {
    addresses.sort_unstable();
    addresses.dedup();
    let (listed, _) = listed_lines(view, walker, owner, thumb)?
        .map_err(|(unread, _)| Broken::Unread { owner, unread })?;
    let mut taken = vec![false; addresses.len()];
    let mut lines = Vec::new();
    for line in listed {
        let Ok(at) = addresses.binary_search(&line.address) else {
            continue;
        };
        if !taken[at] && crate::query::references::claims(&line) {
            taken[at] = true;
            lines.push(line);
        }
    }
    Ok(lines)
}

/// Each of `calls`' numbers joined into `found`: two bodies that disagree prove neither number.
fn agreed(
    found: &mut BTreeMap<u64, Option<u64>>,
    calls: std::collections::BTreeSet<u64>,
    numbers: &BTreeMap<u64, Option<u64>>,
) {
    for site in calls {
        let number = numbers.get(&site).copied().flatten();
        let held = found.entry(site).or_insert(number);
        *held = held.filter(|_| *held == number);
    }
}

/// The line at `address` in `lines`, sorted by address: `O(log n)`.
fn line_at(lines: &[Line], address: u64) -> Result<Line, Refusal> {
    let at = lines.binary_search_by_key(&address, |line| line.address);
    let at = at.map_err(|_| Broken::Unlined { address })?;
    Ok(lines[at].clone())
}

/// The body `Walked` holds for `entry`, its decodes kept: the same walk, refusals and tables.
fn listed_walk<S: Source + Sync + 'static>(
    view: &View<'_, S>,
    entry: u64,
    thumb: bool,
) -> Result<crate::native::ListedWalk, NativeRefusal> {
    let target = super::analysis::target(view, entry, thumb)?;
    let key = (entry, thumb);
    let held = super::analysis::held_tables(view.db, key);
    let rounds = crate::native::TableRounds {
        first: &|| (*super::analysis::dispatch_tables(view.db, key).0).clone(),
        later: &|_| (*super::analysis::later_tables(view.db, key).0).clone(),
    };
    let walked = crate::isolation::isolated(|| {
        crate::native::listed_walk(&target, view, entry, held, &rounds)
    });
    walked.unwrap_or_else(|panicked| Err(panicked.into()))
}

/// One body listed as the reference index reads it, through `program` and `parameters`, decoded
/// with `decoder` under the program's call model `call`, or why it is unread.
fn claimed_by(
    (program, parameters): (&dyn crate::native::Walkable, &dyn crate::query::Parameters),
    (call, decoder): (&Arc<r2ssa::ConventionModel>, crate::machine::Decoder<'_>),
    (entry, endian): (u64, r2il::Endianness),
    walk: crate::native::ListedWalk,
) -> Result<Vec<Line>, Unread> {
    let lifted = &walk.lifted;
    let body = WalkedBody::new(entry, lifted, decoder.tables);
    let answered = Answered {
        decoders: &Walked(decoder),
        memory: Memory { program, endian },
        calls: Some(Arc::clone(call)),
        proved: None,
        body: Some(&body),
        holdings: false,
        parameters: Some(parameters),
    };
    let lines = crate::query::decode::walked_by_block(&answered, lifted, walk.decodes);
    // A line that needed the def-use graph, and it did not build, leaves the body unread.
    if let Some(failure) = body.failure() {
        return Err(Unread::NoSsa(failure));
    }
    Ok(lines)
}

/// Every function discovery finds, compared by identity: a new survey is a new answer.
#[derive(Clone)]
pub(super) struct Surveyed(pub(super) Arc<Survey>);

impl PartialEq for Surveyed {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// Discovery over the whole program from what it states; its returns are deposited for `ComesBack`.
pub(super) struct SurveyQuery;

/// Each body's pads, walked once every return is known, so a call only a pad makes is answered
/// (D570); a defect reading one refuses that body's walk only (D587).
fn pads_walked<S: Source + Sync + 'static>(
    view: &View<'_, S>,
    walker: &super::returns::Walking<'_, S>,
    walks: &mut BTreeMap<u64, Result<super::returns::BodyWalk, NativeRefusal>>,
) {
    let db = view.db;
    let returns = |callee: u64, thumb: bool| {
        let answer = db.get::<super::returns::ComesBack>(&view.returns_key(callee, thumb));
        answer.map_or(true, |answer| answer.kept_after())
    };
    for walk in walks.values_mut() {
        db.poll();
        if let Ok(body) = walk
            && let Err(refusal) = walker.walk_pads(body, &returns)
        {
            *walk = Err(refusal);
        }
    }
}

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for SurveyQuery {
    type Key = ();
    type Value = Result<Surveyed, Refusal>;
    const NAME: &'static str = "survey";
    const RETENTION: Retention = Retention::Held;

    fn compute(db: &Db<ProgramInputs<S>>, (): &()) -> Self::Value {
        // Discovery decides each body's instruction set itself, so it reads no modes.
        let view = View::new(db, false);
        let seeds = stated_functions(&view);
        let stated = Confidence::of(Basis::Stated);
        let mut placeless = (view.stated_starts().placeless())
            .map(|vaddr| (vaddr, stated.clone()))
            .collect::<BTreeMap<_, _>>();
        if seeds.is_empty() {
            return Ok(Surveyed(Arc::new(empty_survey(placeless))));
        }
        let walker = super::returns::Walking::new(view.clone(), true)?;
        let walker = walker.recording_unwinds().pooled();
        let mut found = crate::discovery::functions(&view, seeds, &walker);
        let returns = (std::mem::take(&mut found.returns).into_iter())
            .map(|((address, thumb), answer)| (view.returns_key(address, thumb), answer))
            .collect::<BTreeMap<_, _>>();
        let keyed = returns.iter().map(|(key, answer)| (*key, answer.clone()));
        db.deposit::<super::returns::ComesBack>(keyed);
        pads_walked(&view, &walker, &mut found.walks);
        for (vaddr, confidence) in found.placeless {
            placeless.entry(vaddr).or_insert(confidence);
        }
        let extents = found
            .walks
            .iter()
            .filter_map(|(entry, walk)| Some((*entry, walk.as_ref().ok()?.extent())))
            .collect();
        let supervisor = found
            .walks
            .iter()
            .filter_map(|(entry, walk)| {
                let calls = walk.as_ref().ok()?.supervisor_calls();
                (!calls.is_empty()).then(|| (*entry, calls.clone()))
            })
            .collect();
        let (callers, tail_callers) = inverted(&found.walks);
        let mut after_exits = (found.walks.values())
            .filter_map(|walk| walk.as_ref().ok())
            .flat_map(|walk| walk.exits_after())
            .collect::<Vec<_>>();
        after_exits.sort_unstable();
        after_exits.dedup();
        let unwinding = (found.walks.values())
            .filter(|walk| walk.as_ref().is_ok_and(super::returns::BodyWalk::unwinds))
            .count();
        // Default-deny: a body no walk read may transfer anywhere, so no count is stated.
        let unresolved = (found.walks.values())
            .map(|walk| {
                walk.as_ref()
                    .ok()
                    .map(super::returns::BodyWalk::unresolved_transfers)
            })
            .sum::<Option<usize>>();
        let holders =
            crate::discovery::Holders::of(found.walks.iter().flat_map(|(entry, walk)| {
                let spans = walk.as_ref().map(|walk| walk.spans()).unwrap_or_default();
                spans.into_iter().map(move |span| (*entry, span))
            }));
        let walked = found
            .walks
            .into_iter()
            .map(|(entry, walk)| (entry, walk.map(|walk| walk.thumb)))
            .collect();
        unlisted_stated_start(view.stated_starts(), &found.functions)?;
        Ok(Surveyed(Arc::new(Survey {
            functions: found.functions,
            placeless,
            walked,
            extents,
            supervisor,
            holders,
            callers,
            tail_callers,
            after_exits,
            unwinding,
            unresolved,
        })))
    }
}

/// `function_at` answers a stated start as listed unsurveyed, so the survey must list each one;
/// the seedless return has none. O(S log n).
fn unlisted_stated_start(
    stated: &super::starts::StatedStarts,
    functions: &[Discovered],
) -> Result<(), Refusal> {
    let unlisted = stated
        .iter()
        .find(|(start, _)| (functions.binary_search_by_key(start, |found| found.address)).is_err());
    match unlisted {
        Some((start, _)) => Err(Broken::Unlisted { start }.into()),
        None => Ok(()),
    }
}

/// The survey of a program that states no function: nothing walked, so no transfer is unresolved.
fn empty_survey(placeless: BTreeMap<u64, Confidence>) -> Survey {
    Survey {
        functions: Vec::new(),
        placeless,
        walked: BTreeMap::new(),
        extents: BTreeMap::new(),
        supervisor: BTreeMap::new(),
        holders: crate::discovery::Holders::default(),
        callers: BTreeMap::new(),
        tail_callers: BTreeMap::new(),
        after_exits: Vec::new(),
        unwinding: 0,
        unresolved: Some(0),
    }
}

/// Each callee's callers.
type Inverted = BTreeMap<u64, Callers>;

/// One callee's callers in address order, each with its sites: a compressed row, so the callers are
/// one slice and each site is one word (`sites[start[i]..start[i + 1]]` are `entries[i]`'s).
#[derive(Debug, Default)]
pub(super) struct Callers {
    entries: Vec<u64>,
    start: Vec<u32>,
    sites: Vec<u64>,
}

impl Callers {
    /// Sorted `(caller, site)` pairs, deduplicated, as one row.
    fn of(pairs: &[(u64, u64)]) -> Self {
        let mut row = Self::default();
        for &(caller, site) in pairs {
            if row.entries.last() != Some(&caller) {
                row.entries.push(caller);
                row.start
                    .push(u32::try_from(row.sites.len()).unwrap_or(u32::MAX));
            }
            row.sites.push(site);
        }
        row.start
            .push(u32::try_from(row.sites.len()).unwrap_or(u32::MAX));
        row
    }

    fn xrefs(&self) -> Vec<Xref> {
        let mut out = Vec::with_capacity(self.sites.len());
        for (at, &from) in self.entries.iter().enumerate() {
            let (low, high) = (self.start[at] as usize, self.start[at + 1] as usize);
            out.extend(
                self.sites[low..high]
                    .iter()
                    .map(|&site| Xref { from, site }),
            );
        }
        out
    }
}

/// O(S log S) over the call sites: each walked body's direct calls and tail branches, inverted.
fn inverted(
    walks: &BTreeMap<u64, Result<super::returns::BodyWalk, NativeRefusal>>,
) -> (Inverted, Inverted) {
    let mut calls = Vec::new();
    let mut tails = Vec::new();
    for (entry, walk) in walks {
        let Ok(walk) = walk else { continue };
        calls.extend((walk.call_sites().iter()).map(|&(callee, site)| (callee, *entry, site)));
        tails.extend((walk.tail_sites().iter()).map(|&(callee, site)| (callee, *entry, site)));
    }
    let rows = |mut triples: Vec<(u64, u64, u64)>| {
        triples.sort_unstable();
        triples.dedup();
        let mut map = Inverted::new();
        for group in triples.chunk_by(|a, b| a.0 == b.0) {
            let pairs = group
                .iter()
                .map(|&(_, caller, site)| (caller, site))
                .collect::<Vec<_>>();
            map.insert(group[0].0, Callers::of(&pairs));
        }
        map
    };
    (rows(calls), rows(tails))
}

/// Which instruction set the discovered code at each address is in; empty where the machine has one.
pub(super) struct Modes;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for Modes {
    type Key = ();
    /// Shared with a worker's snapshot (D695).
    type Value = Arc<ModeMap>;
    const NAME: &'static str = "modes";
    const RETENTION: Retention = Retention::Held;

    fn compute(db: &Db<ProgramInputs<S>>, (): &()) -> Self::Value {
        if db
            .inputs()
            .machines()
            .map_or(true, |machines| machines.thumb.is_none())
        {
            return Arc::default();
        }
        match db
            .get::<SurveyQuery>(&())
            .expect("the survey reads no modes")
            .as_ref()
        {
            Ok(surveyed) => Arc::new(ModeMap::of(&surveyed.0)),
            Err(_) => Arc::default(),
        }
    }
}

/// An instruction set, and the function entry whose body states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Placed {
    pub(super) from: u64,
    pub(super) thumb: bool,
}

/// What the discovered code says of an address: a body places it, or only the code before it is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Placed(Placed),
    After(bool),
}

/// One stretch the walked bodies hold, and its strongest holder's set: a container-stated function's
/// before a derived one's, then the innermost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Piece {
    end: u64,
    held: Placed,
}

/// Each discovered function's set at its entry and each held stretch's, so a derived set reaches only
/// as far as its body.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ModeMap {
    starts: BTreeMap<u64, bool>,
    stated: BTreeMap<u64, bool>,
    pieces: BTreeMap<u64, Piece>,
}

impl ModeMap {
    /// One pass over the survey's held pieces: O(P h log F) for P pieces of h holders among F functions.
    fn of(survey: &Survey) -> Self {
        let starts = (survey.functions.iter())
            .map(|one| (one.address, one.thumb))
            .collect::<BTreeMap<_, _>>();
        let stated = (survey.functions.iter())
            .filter(|one| matches!(one.confidence.basis, Basis::Stated | Basis::DebugInfo))
            .map(|one| (one.address, one.thumb))
            .collect::<BTreeMap<_, _>>();
        let mut pieces = BTreeMap::new();
        for (range, holders) in survey.holders.pieces() {
            let strongest = (holders.iter().copied())
                .filter_map(|entry| Some((entry, *starts.get(&entry)?)))
                .max_by_key(|(entry, _)| (stated.contains_key(entry), *entry));
            if let Some((from, thumb)) = strongest {
                let end = range.end;
                pieces.insert(
                    range.start,
                    Piece {
                        end,
                        held: Placed { from, thumb },
                    },
                );
            }
        }
        Self {
            starts,
            stated,
            pieces,
        }
    }

    /// A function's own set at its entry, else its body's strongest holder's; where no body holds
    /// `vaddr`, the set of the nearer below of a held stretch and a container-stated function.
    pub(super) fn at(&self, vaddr: u64) -> Option<Mode> {
        if let Some(&thumb) = self.starts.get(&vaddr) {
            return Some(Mode::Placed(Placed { from: vaddr, thumb }));
        }
        let piece = self.pieces.range(..=vaddr).next_back();
        if let Some((_, piece)) = piece.filter(|(_, piece)| vaddr < piece.end) {
            return Some(Mode::Placed(piece.held));
        }
        let piece = piece.map(|(&start, piece)| (start, piece.held.thumb));
        let stated = self.stated.range(..=vaddr).next_back();
        let before = piece
            .into_iter()
            .chain(stated.map(|(&at, &thumb)| (at, thumb)));
        before
            .max_by_key(|(at, _)| *at)
            .map(|(_, thumb)| Mode::After(thumb))
    }
}

/// Where the program states a function begins, and whether it states the code there is Thumb.
fn stated_functions<S: Source + Sync + 'static>(view: &View<'_, S>) -> Vec<(u64, Evidenced, bool)> {
    let stated = view.stated_starts().iter();
    stated
        .map(|(vaddr, thumb)| (vaddr, Evidenced::STATED, thumb))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stated start the survey does not list breaks the survey's invariant, named (D777).
    #[test]
    fn a_stated_start_the_survey_does_not_list_is_broken() {
        let stated = super::super::starts::StatedStarts::stating(&[0x1000, 0x2000]);
        let listed = |address| Discovered {
            address,
            confidence: Confidence::of(Basis::Stated),
            thumb: false,
            name: None,
        };
        assert_eq!(
            unlisted_stated_start(&stated, &[listed(0x1000), listed(0x2000)]),
            Ok(())
        );
        let unlisted = unlisted_stated_start(&stated, &[listed(0x1000)]);
        assert_eq!(unlisted, Err(Broken::Unlisted { start: 0x2000 }.into()));
    }
}
