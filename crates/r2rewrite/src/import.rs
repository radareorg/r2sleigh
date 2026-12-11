//! Import of the base machine arena into terms.
//!
//! Every value-producing instruction has one root in the base arena, and that
//! root reads its operands as `Source` leaves: the base arena is one node deep
//! per instruction. A rule that wants to see `(a - b) == 0` therefore has to
//! see through the leaf that names `a - b`. The importer does that once. A
//! leaf is replaced by its producer's term when the producer is modelled and
//! its dispositions are exact -- import establishes that -- and the
//! [`ExpansionPolicy`] says the reader may absorb it; the default policy is
//! [`default_expansion_policy`], one named function so that the binding plan,
//! which asks a neighbouring question, can share or replace it rather than
//! state it a second time. Which producers were expanded is recorded, because
//! rendering the resulting term renders those instructions here, and the
//! accounting has to know.

use rustc_hash::FxHashSet;
use std::collections::{BTreeMap, BTreeSet};

use r2ssa::{
    CanonicalInstructionId, InductionStep, InstId, MachineArithmeticMode, MachineBitVector,
    MachineCastKind, MachineExprId, MachineExprKind, MachineOvershiftBehavior, MachineProjection,
    MachineSignedness, MachineType, MachineUseDisposition, MachineWriteDisposition, ObjectId,
    ObjectKind, SsaArtifact, StackAddressRoot, StructuredAccessId, UseSite, ValueId,
};

use crate::driver::Rewrite;
use crate::term::{MAX_TERM_WIDTH_BITS, ObjectPlacement, PointerWalk, TermArena, TermId, TermKind};

/// Rule id recorded for a `Copy` root elided at import.
pub const COPY_ELIDE: &str = "copy.elide";

/// Rule id recorded for a root whose value is a frame object's exact address.
pub const OBJECT_ADDRESS: &str = "address.object";

#[derive(Debug, Clone)]
pub struct ImportedValue {
    pub value: ValueId,
    pub base_root: MachineExprId,
    /// The value's own instruction as a term, with expanded producers inside.
    pub term: TermId,
}

/// A producer whose term a read absorbed: the root it was imported as, and its instruction; or
/// one whose value a read spelled as the frame object it addresses (`addressed`, D254).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Substitution {
    pub root: MachineExprId,
    pub producer: CanonicalInstructionId,
    pub addressed: Option<ObjectId>,
}

/// The producers a closure walk collects; both walks descend only through absorbed producers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closure {
    /// Those a read absorbed (`substituted`).
    Absorbed,
    /// Those a read spelled as the frame object each addresses (`addressed`).
    Addressed,
}

impl Closure {
    fn collects(self, at: &Substitution) -> bool {
        (self == Self::Addressed) == at.addressed.is_some()
    }
}

/// A bitmap a closure walk ORs producers into; bits are never cleared.
pub trait MarkSink {
    /// Whether `producer`'s bit is set, or nothing in the sink stands for it.
    fn holds(&self, producer: &CanonicalInstructionId) -> bool;
    fn mark(&mut self, producer: &CanonicalInstructionId);
}

/// One sink's saturating marker: `done[root]` holds once every producer the root's closure
/// collects holds in that sink (D787), so a marker must serve exactly one sink.
#[derive(Debug, Clone)]
pub struct Marker {
    closure: Closure,
    done: Vec<bool>,
    /// The walk that last visited each root.
    seen: Vec<u32>,
    epoch: u32,
}

impl Marker {
    fn done(&self, root: MachineExprId) -> bool {
        self.done.get(root.index()).copied().unwrap_or(false)
    }

    fn finish(&mut self, root: Option<MachineExprId>) {
        if let Some(done) = root.and_then(|root| self.done.get_mut(root.index())) {
            *done = true;
        }
    }

    fn visit(&mut self, root: Option<MachineExprId>, epoch: u32) {
        if let Some(seen) = root.and_then(|root| self.seen.get_mut(root.index())) {
            *seen = epoch;
        }
    }

    /// A walk leaves `frame`: its root is `done` if it stayed clean, else its parent is not clean.
    fn leave(&mut self, frame: &Frame<'_>, parent: Option<&mut Frame<'_>>) {
        match parent {
            _ if frame.clean => self.finish(frame.root),
            Some(parent) => parent.clean = false,
            None => {}
        }
    }

    fn next_epoch(&mut self) -> u32 {
        if self.epoch == u32::MAX {
            self.seen.fill(0);
            self.epoch = 0;
        }
        self.epoch += 1;
        self.epoch
    }
}

/// One root a marker's walk is below: its step, the next substitution, and whether every
/// producer met so far holds.
struct Frame<'a> {
    root: Option<MachineExprId>,
    step: StepView<'a>,
    next: usize,
    clean: bool,
}

impl<'a> Frame<'a> {
    fn new(root: Option<MachineExprId>, step: StepView<'a>) -> Self {
        Self {
            root,
            step,
            next: 0,
            clean: true,
        }
    }
}

/// One import step: its own rewrites, after those of the producers it absorbed directly, in
/// operand order; a value's whole trace and producer set are walked from these on demand.
#[derive(Debug, Clone, Default)]
pub struct ImportStep {
    own: Box<[Rewrite]>,
    substitutions: Box<[Substitution]>,
}

impl ImportStep {
    fn view(&self) -> StepView<'_> {
        StepView {
            own: &self.own,
            substitutions: &self.substitutions,
        }
    }
}

/// One step as its readers walk it, wherever it is held.
#[derive(Debug, Clone, Copy)]
struct StepView<'a> {
    own: &'a [Rewrite],
    substitutions: &'a [Substitution],
}

/// Every imported root's step, by root, as two runs over two arrays: a root no import reached
/// has empty runs, which every walk reads as no step.
#[derive(Debug, Clone, Default)]
struct Steps {
    own_at: Vec<u32>,
    own: Vec<Rewrite>,
    substitutions_at: Vec<u32>,
    substitutions: Vec<Substitution>,
}

impl Steps {
    /// The completed roots' steps in root order: one pass, `O(R + rewrites + substitutions)`.
    fn of(done: Completed) -> Self {
        let len = done
            .roots
            .iter()
            .rposition(Option::is_some)
            .map_or(0, |at| at + 1);
        let mut steps = Self {
            own_at: Vec::with_capacity(len + 1),
            own: Vec::with_capacity(done.own.len()),
            substitutions_at: Vec::with_capacity(len + 1),
            substitutions: Vec::with_capacity(done.substitutions.len()),
        };
        steps.own_at.push(0);
        steps.substitutions_at.push(0);
        for at in done.roots.iter().take(len) {
            if let Some(at) = at {
                steps.own.extend_from_slice(at.own(&done.own));
                (steps.substitutions).extend_from_slice(at.substitutions(&done.substitutions));
            }
            steps.own_at.push(steps.own.len() as u32);
            steps
                .substitutions_at
                .push(steps.substitutions.len() as u32);
        }
        steps
    }

    fn get(&self, root: MachineExprId) -> Option<StepView<'_>> {
        let at = root.index();
        let run =
            |offsets: &[u32]| Some(*offsets.get(at)? as usize..*offsets.get(at + 1)? as usize);
        Some(StepView {
            own: &self.own[run(&self.own_at)?],
            substitutions: &self.substitutions[run(&self.substitutions_at)?],
        })
    }
}

/// The roots imported so far, by base node, while the import runs: each completed root's term
/// and its step's runs, appended as it completes; `Steps::of` puts them in root order.
#[derive(Debug, Default)]
struct Completed {
    roots: Vec<Option<StepAt>>,
    own: Vec<Rewrite>,
    substitutions: Vec<Substitution>,
}

/// One completed root: its term, and where its step's runs lie.
#[derive(Debug, Clone, Copy)]
struct StepAt {
    term: TermId,
    opaque: bool,
    own: (u32, u32),
    substitutions: (u32, u32),
}

impl StepAt {
    fn own(self, own: &[Rewrite]) -> &[Rewrite] {
        &own[self.own.0 as usize..self.own.1 as usize]
    }

    fn substitutions(self, substitutions: &[Substitution]) -> &[Substitution] {
        &substitutions[self.substitutions.0 as usize..self.substitutions.1 as usize]
    }
}

impl Completed {
    fn with_roots(roots: usize) -> Self {
        Self {
            roots: vec![None; roots],
            ..Self::default()
        }
    }

    fn record(&mut self, root: MachineExprId, imported: RootImport) {
        let own = (
            self.own.len() as u32,
            (self.own.len() + imported.own.len()) as u32,
        );
        self.own.extend(imported.own);
        let start = self.substitutions.len();
        let substitutions = (start as u32, (start + imported.substitutions.len()) as u32);
        self.substitutions.extend(imported.substitutions);
        if self.roots.len() <= root.index() {
            self.roots.resize(root.index() + 1, None);
        }
        self.roots[root.index()] = Some(StepAt {
            term: imported.term,
            opaque: imported.opaque,
            own,
            substitutions,
        });
    }

    fn done(&self, root: MachineExprId) -> Option<RootTerm> {
        let at = (*self.roots.get(root.index())?)?;
        Some(RootTerm {
            term: at.term,
            opaque: at.opaque,
        })
    }

    fn step(&self, root: MachineExprId) -> Option<StepView<'_>> {
        let at = (*self.roots.get(root.index())?)?;
        Some(StepView {
            own: at.own(&self.own),
            substitutions: at.substitutions(&self.substitutions),
        })
    }
}

/// The cell one structured memory access reads or writes, as a term.
///
/// A load's cell is its value's own term. A store has no value, so its cell
/// is imported from the typed address leaf the projection interns for it:
/// the `Load` that would read the cell back, which the subscript rules
/// rewrite exactly as they rewrite a read.
#[derive(Debug, Clone)]
pub struct ImportedAccess {
    pub access: StructuredAccessId,
    pub term: TermId,
    step: ImportStep,
}

#[derive(Debug, Clone, Default)]
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub struct Import {
    values: Vec<Option<ImportedValue>>,
    accesses: BTreeMap<StructuredAccessId, ImportedAccess>,
    /// Each imported root's step, by root.
    roots: Steps,
    /// Entry values whose storage no instruction of the function writes.
    entry_never_redefined: BTreeSet<ValueId>,
}

impl Import {
    pub fn value(&self, value: ValueId) -> Option<&ImportedValue> {
        self.values.get(value.0 as usize)?.as_ref()
    }

    pub fn values(&self) -> impl Iterator<Item = &ImportedValue> {
        self.values.iter().flatten()
    }

    pub fn access(&self, access: StructuredAccessId) -> Option<&ImportedAccess> {
        self.accesses.get(&access)
    }

    pub fn accesses(&self) -> impl Iterator<Item = &ImportedAccess> {
        self.accesses.values()
    }

    /// Every rewrite import applied to build a value's term, in application order.
    pub fn trace(&self, value: ValueId) -> Vec<Rewrite> {
        self.value(value)
            .and_then(|imported| self.step(imported.base_root))
            .map_or_else(Vec::new, |step| self.flattened(step))
    }

    /// Every rewrite import applied to build an access's cell, in application order.
    pub fn access_trace(&self, access: StructuredAccessId) -> Vec<Rewrite> {
        self.access(access)
            .map_or_else(Vec::new, |imported| self.flattened(imported.step.view()))
    }

    /// The producers expanded into a value's term, transitively: rendering the term renders
    /// these instructions at the value's site.
    pub fn substituted(&self, value: ValueId) -> BTreeSet<CanonicalInstructionId> {
        self.value(value)
            .and_then(|imported| self.step(imported.base_root))
            .map_or_else(BTreeSet::new, |step| self.producers(step))
    }

    /// The producers expanded into an access's cell, transitively.
    pub fn access_substituted(
        &self,
        access: StructuredAccessId,
    ) -> BTreeSet<CanonicalInstructionId> {
        self.access(access).map_or_else(BTreeSet::new, |imported| {
            self.producers(imported.step.view())
        })
    }

    fn step(&self, root: MachineExprId) -> Option<StepView<'_>> {
        self.roots.get(root)
    }

    /// A step's substitutions' rewrites, each flattened in order, then its own: a post-order walk
    /// on an explicit stack, as a substitution chain may be as deep as the function is long.
    fn flattened(&self, step: StepView<'_>) -> Vec<Rewrite> {
        let mut out = Vec::new();
        let mut stack = vec![(step, 0)];
        while let Some((step, next)) = stack.pop() {
            let Some(substitution) = step.substitutions.get(next) else {
                out.extend_from_slice(step.own);
                continue;
            };
            stack.push((step, next + 1));
            // An addressed read rewrote nothing of its producer: it holds no step to flatten.
            let absorbed = substitution.addressed.is_none();
            let child = absorbed.then(|| self.step(substitution.root)).flatten();
            stack.extend(child.map(|child| (child, 0)));
        }
        out
    }

    /// Every producer a step absorbed, directly or through what those absorbed. A producer
    /// has one root, so a producer already collected is a root already walked.
    fn producers(&self, step: StepView<'_>) -> BTreeSet<CanonicalInstructionId> {
        let mut producers = BTreeSet::new();
        let mut stack = vec![step];
        while let Some(step) = stack.pop() {
            let fresh = (step.substitutions.iter())
                .filter(|substitution| substitution.addressed.is_none())
                .filter(|substitution| producers.insert(substitution.producer));
            let children = fresh.filter_map(|substitution| self.step(substitution.root));
            stack.extend(children);
        }
        producers
    }

    /// The producers whose values a value's term spells as the frame object each addresses, through
    /// every producer it absorbed: the same walk as `substituted`.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
        )
    )]
    pub fn addressed(&self, value: ValueId) -> BTreeSet<(CanonicalInstructionId, ObjectId)> {
        let Some(step) = (self.value(value)).and_then(|imported| self.step(imported.base_root))
        else {
            return BTreeSet::new();
        };
        let (mut walked, mut addressed) = (BTreeSet::new(), BTreeSet::new());
        let mut stack = vec![step];
        while let Some(step) = stack.pop() {
            let substitutions = step.substitutions.iter();
            addressed.extend(
                substitutions
                    .clone()
                    .filter_map(|at| Some((at.producer, at.addressed?))),
            );
            let absorbed = substitutions.filter(|at| at.addressed.is_none());
            let fresh = absorbed.filter(|at| walked.insert(at.producer));
            stack.extend(fresh.filter_map(|at| self.step(at.root)));
        }
        addressed
    }

    /// A marker for one sink over this import's roots, saturating `closure`.
    pub(crate) fn marker(&self, closure: Closure) -> Marker {
        let roots = self.roots.own_at.len().saturating_sub(1);
        Marker {
            closure,
            done: vec![false; roots],
            seen: vec![0; roots],
            epoch: 0,
        }
    }

    /// ORs into `sink` what `substituted(value)` holds but `exceptions` drops.
    pub(crate) fn mark_substituted<K: Fn(&Substitution) -> bool>(
        &self,
        marker: &mut Marker,
        value: ValueId,
        exceptions: impl FnOnce() -> K,
        sink: &mut impl MarkSink,
    ) {
        assert_eq!(marker.closure, Closure::Absorbed, "one marker per closure");
        self.mark_value(marker, value, exceptions, sink);
    }

    /// ORs into `sink` what `access_substituted(access)` holds but `exceptions` drops.
    pub(crate) fn mark_access_substituted<K: Fn(&Substitution) -> bool>(
        &self,
        marker: &mut Marker,
        access: StructuredAccessId,
        exceptions: impl FnOnce() -> K,
        sink: &mut impl MarkSink,
    ) {
        assert_eq!(marker.closure, Closure::Absorbed, "one marker per closure");
        if let Some(imported) = self.access(access) {
            self.mark(marker, (None, imported.step.view()), exceptions(), sink);
        }
    }

    /// ORs into `sink` the producers of `addressed(value)` whose object `exceptions` keeps.
    pub(crate) fn mark_addressed<K: Fn(&Substitution) -> bool>(
        &self,
        marker: &mut Marker,
        value: ValueId,
        exceptions: impl FnOnce() -> K,
        sink: &mut impl MarkSink,
    ) {
        assert_eq!(marker.closure, Closure::Addressed, "one marker per closure");
        self.mark_value(marker, value, exceptions, sink);
    }

    fn mark_value<K: Fn(&Substitution) -> bool>(
        &self,
        marker: &mut Marker,
        value: ValueId,
        exceptions: impl FnOnce() -> K,
        sink: &mut impl MarkSink,
    ) {
        let Some(root) = self.value(value).map(|imported| imported.base_root) else {
            return;
        };
        if marker.done(root) {
            return;
        }
        if let Some(step) = self.step(root) {
            self.mark(marker, (Some(root), step), exceptions(), sink);
        }
    }

    /// The closure walk below every root not yet `done`, post-order on an explicit stack: a root is
    /// `done` once its whole closure holds in the sink (doc/adr-decompiler-rewrite.md, D787).
    fn mark(
        &self,
        marker: &mut Marker,
        start: (Option<MachineExprId>, StepView<'_>),
        keep: impl Fn(&Substitution) -> bool,
        sink: &mut impl MarkSink,
    ) {
        let (root, step) = start;
        let epoch = marker.next_epoch();
        marker.visit(root, epoch);
        let mut stack = vec![Frame::new(root, step)];
        while let Some(frame) = stack.last_mut() {
            let substitutions = frame.step.substitutions;
            let Some(at) = substitutions.get(frame.next) else {
                let left = stack.pop().expect("a frame on the stack");
                marker.leave(&left, stack.last_mut());
                continue;
            };
            frame.next += 1;
            let collected = marker.closure.collects(at);
            if collected && keep(at) {
                sink.mark(&at.producer);
            } else if collected && !sink.holds(&at.producer) {
                frame.clean = false;
            }
            let child = (at.addressed.is_none() && !marker.done(at.root))
                .then(|| self.step(at.root))
                .flatten();
            let Some(child) = child else {
                continue;
            };
            // Substitutions form a DAG, so a root seen in this walk and not `done` was left dirty.
            if marker.seen[at.root.index()] == epoch {
                frame.clean = false;
                continue;
            }
            marker.visit(Some(at.root), epoch);
            stack.push(Frame::new(Some(at.root), child));
        }
    }

    /// Whether every read `term` makes is of a literal or of an entry value
    /// the function never redefines, so the term can be rendered at any
    /// number of sites without observing anything twice.
    pub fn is_duplicable(
        &self,
        projection: &MachineProjection,
        arena: &TermArena,
        term: TermId,
    ) -> bool {
        term_is_duplicable(projection, arena, &self.entry_never_redefined, term)
    }
}

/// What the expansion policy is asked about: one read of `value` inside a
/// reader's term, with the producer's own imported term already built.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub struct ExpansionQuery<'a> {
    pub artifact: &'a SsaArtifact,
    pub projection: &'a MachineProjection,
    pub arena: &'a TermArena,
    /// The value being read.
    pub value: ValueId,
    /// The producer's term, not opaque, with exact write and read
    /// dispositions -- import has already established that, so the policy
    /// answers only whether this reader may absorb it.
    pub producer_term: TermId,
    /// Entry values whose storage no instruction of the function writes.
    pub entry_never_redefined: &'a BTreeSet<ValueId>,
}

/// Whether a read of a value may be replaced by its producer's term inside
/// the reader's term.
///
/// This answers "may this producer's term be expanded into its reader". It is
/// a neighbour of the binding plan's question, "may this value be rendered
/// without a local", and the two coincide today: a value with one reader is
/// expanded here and inlined there, and a term over literals and never
/// redefined entry values is expanded at every reader here and would need
/// [`crate::Multiplicity::Any`] there. It is one named function so that
/// integration can pass the plan's rule in place of this one, or adopt this
/// one, and either way there is one place the answer lives.
pub type ExpansionPolicy<'p> = dyn Fn(&ExpansionQuery<'_>) -> bool + 'p;

/// The default policy: the value has exactly one reader, or the producer's
/// term reads nothing but literals and entry values the function never
/// redefines, so rendering it at every reader computes the same value each
/// time and observes nothing twice.
pub fn default_expansion_policy(query: &ExpansionQuery<'_>) -> bool {
    let single_reader = query.artifact.graph().use_sites(query.value).len() == 1;
    single_reader
        || term_is_duplicable(
            query.projection,
            query.arena,
            query.entry_never_redefined,
            query.producer_term,
        )
}

/// The largest tree a term copied to every reader may be: R readers spell at most R times this,
/// so text stays linear; a larger term is one local, assigned once and read by name.
pub const DUPLICABLE_TREE_BUDGET: u64 = 64;

/// Whether every read `term` makes is of a literal or of an entry value the
/// function never redefines, the term is not opaque, it reads no memory
/// -- a cell read twice is observed twice, and nothing here proves the two
/// reads see the same store -- and it is within [`DUPLICABLE_TREE_BUDGET`].
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub fn term_is_duplicable(
    projection: &MachineProjection,
    arena: &TermArena,
    entry_never_redefined: &BTreeSet<ValueId>,
    term: TermId,
) -> bool {
    arena.tree_measure(term) <= DUPLICABLE_TREE_BUDGET
        && !matches!(arena.term(term).kind, TermKind::Opaque(_))
        && !arena.reads_memory(term)
        && arena
            .leaves(term)
            .into_iter()
            .all(|leaf| leaf_is_duplicable(projection, entry_never_redefined, leaf))
}

/// Whether one base-arena leaf may be read at any number of sites.
///
/// The single statement of the rule. A literal is the same at every site by
/// definition, and an entry value the function never writes is the same at
/// every site because nothing between the sites can change it. Everything else
/// is read once.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
fn leaf_is_duplicable(
    projection: &MachineProjection,
    entry_never_redefined: &BTreeSet<ValueId>,
    leaf: MachineExprId,
) -> bool {
    match projection.expr(leaf).map(|expr| expr.kind()) {
        Some(MachineExprKind::Constant { .. }) => true,
        Some(MachineExprKind::Source { binding, .. }) => {
            entry_never_redefined.contains(&binding.value())
        }
        _ => false,
    }
}

/// Whether a base-arena expression reads nothing but literals.
///
/// A neighbour of [`term_is_duplicable`] and deliberately stricter, because it
/// answers a different question. That one asks whether rendering a term twice
/// would observe anything twice, which an entry value the function never
/// writes also satisfies. This one asks whether a value is cheap enough that a
/// reader should spell it instead of naming it, and only a literal is: an
/// expression over two parameters observes nothing twice either, and copying
/// it to three readers is three copies of a real computation rather than a
/// local removed.
pub fn machine_expr_is_literal(projection: &MachineProjection, root: MachineExprId) -> bool {
    let mut pending = vec![root];
    let mut seen = BTreeSet::new();
    while let Some(node) = pending.pop() {
        if !seen.insert(node) {
            continue;
        }
        let Some(expr) = projection.expr(node) else {
            return false;
        };
        let children = expr.kind().children();
        if children.is_empty() {
            if !matches!(expr.kind(), MachineExprKind::Constant { .. }) {
                return false;
            }
        } else {
            pending.extend(children);
        }
    }
    true
}

/// The declarable stack object whose exact base address `value` is.
///
/// Not an element inside it and not a member at an interior offset: those keep
/// their leaf, and the subscript and member rules read the root. An object with
/// no stated extent is not declarable and has no name for `&` to take.
pub fn exact_stack_object_address(artifact: &SsaArtifact, value: ValueId) -> Option<ObjectId> {
    let objects = artifact.objects();
    let object = objects.object_for_value(value, r2il::SpaceId::Ram)?;
    if objects.address_is_indexed(value) || objects.interior_offset(value).is_some() {
        return None;
    }
    if !matches!(
        objects.object(object)?.kind,
        ObjectKind::StackSlot { .. } | ObjectKind::FrameObject { .. }
    ) {
        return None;
    }
    artifact.declarable_stack_object(object).then_some(object)
}

/// The declarable frame object `value` addresses a place inside, at the
/// constant offset the object model states, where it is one.
pub fn interior_stack_object_address(
    artifact: &SsaArtifact,
    value: ValueId,
) -> Option<(ObjectId, i64)> {
    let objects = artifact.objects();
    // A copy of the address -- the argument register it is handed in -- has
    // the address's bits, and the value view names the value they are.
    let value = if objects.interior_offset(value).is_some() {
        value
    } else {
        artifact.graph().value(value)?;
        artifact
            .decompile_prep_facts()
            .canonical_root(value)
            .value()?
    };
    let offset = objects.interior_offset(value)?;
    if objects.address_is_indexed(value) || offset < 0 {
        return None;
    }
    let object = objects.object_for_value(value, r2il::SpaceId::Ram)?;
    if !matches!(
        objects.object(object)?.kind,
        ObjectKind::StackSlot { .. } | ObjectKind::FrameObject { .. }
    ) {
        return None;
    }
    artifact
        .declarable_stack_object(object)
        .then_some((object, offset))
}

/// Entry values whose storage no instruction of the function writes.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
fn entry_values_never_redefined(graph: &r2ssa::SsaGraph) -> BTreeSet<ValueId> {
    graph.entry_values_unwritten().into_iter().collect()
}

#[derive(Debug, Clone)]
struct RootImport {
    term: TermId,
    own: Vec<Rewrite>,
    substitutions: Vec<Substitution>,
    opaque: bool,
}

/// What a reader of a root needs of it; its step stays in the importer's table.
#[derive(Debug, Clone, Copy)]
struct RootTerm {
    term: TermId,
    opaque: bool,
}

#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
struct Importer<'a> {
    artifact: &'a SsaArtifact,
    projection: &'a MachineProjection,
    arena: &'a mut TermArena,
    policy: &'a ExpansionPolicy<'a>,
    roots: Completed,
    in_progress: FxHashSet<MachineExprId>,
    entry_never_redefined: BTreeSet<ValueId>,
    /// Values the machine arena types as an address at some use.
    address_typed: BTreeSet<ValueId>,
    /// Parameters some address reaches memory through, so a pointer rather
    /// than an integer that happens to be a parameter.
    pointer_parameters: BTreeSet<usize>,
    /// What the caller's declarations say, where they say anything.
    declared_pointers: &'a DeclaredPointers<'a>,
    /// One integer-typed source node per value the arena reads, so a
    /// certificate that names a value can be stated over a leaf.
    source_nodes: BTreeMap<ValueId, MachineExprId>,
    /// Walk certificates derived so far; `None` records a value asked about
    /// and found not to walk, and a value being asked about, so that a
    /// counter that is somehow its own pointer does not recurse.
    walks: BTreeMap<ValueId, Option<PointerWalk>>,
    /// The instruction whose expression is being imported, so every leaf
    /// minted under it can name the site it was read at.
    reading_for: Option<InstId>,
    /// How many reads have been minted under `reading_for` so far.
    reads_so_far: u32,
}

/// Import under [`default_expansion_policy`].
pub fn import(
    artifact: &SsaArtifact,
    projection: &MachineProjection,
    arena: &mut TermArena,
) -> Import {
    import_with(
        artifact,
        projection,
        arena,
        &default_expansion_policy,
        &no_declared_pointers,
    )
}

/// What the caller's types say about a value, where they say anything.
///
/// This crate has no type system, and which operand of `p + n` is the base is a
/// question about types: `buf + len` came out spelled `len[buf]` because address
/// provenance alone cannot tell a pointer from a size when both arrive with a
/// unit coefficient and only one of them is a parameter. The caller that owns
/// the declarations answers here, and says nothing where it has nothing.
pub type DeclaredPointers<'a> = dyn Fn(ValueId) -> Option<bool> + 'a;

/// The answer when no caller has declarations to offer.
pub fn no_declared_pointers(_: ValueId) -> Option<bool> {
    None
}

/// Import, asking `policy` whether each read may absorb its producer's term.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub fn import_with(
    artifact: &SsaArtifact,
    projection: &MachineProjection,
    arena: &mut TermArena,
    policy: &ExpansionPolicy<'_>,
    declared_pointers: &DeclaredPointers<'_>,
) -> Import {
    let graph = artifact.graph();
    let entry_never_redefined = entry_values_never_redefined(graph);
    let mut address_typed = BTreeSet::new();
    let mut source_nodes = BTreeMap::new();
    for (id, expr) in projection.arena().iter() {
        let MachineExprKind::Source { binding, .. } = expr.kind() else {
            continue;
        };
        match expr.ty() {
            MachineType::Address { .. } => {
                address_typed.insert(binding.value());
            }
            MachineType::Integer { .. } | MachineType::Bool { .. } | MachineType::Float { .. } => {
                // A truth value is read by name like any other. Leaving the
                // boolean carriers out meant a condition code was embedded in
                // its reader's term instead of named there, so nothing could
                // say which values a rewritten term still reads.
                source_nodes.entry(binding.value()).or_insert(id);
            }
        }
    }
    // A parameter is a pointer because some certified access reads or writes
    // through an address derived from it. Being a parameter proves nothing on
    // its own: `arr_sum(const uint32_t *a, size_t n)` has parameter address
    // provenance for `n` as well as for `a`, and calling both pointers leaves
    // every one-byte access with two candidate bases and no way to choose.
    // Neither does having an object: one is made for every parameter that
    // appears in any address expression, `n` included.
    let pointer_parameters = artifact
        .structured()
        .memory_accesses
        .values()
        .filter_map(|access| artifact.addresses().parameter_expression(access.address))
        .map(|expression| expression.parameter)
        .collect();
    let mut importer = Importer {
        artifact,
        projection,
        arena,
        policy,
        roots: Completed::with_roots(projection.arena().len()),
        in_progress: FxHashSet::default(),
        entry_never_redefined,
        address_typed,
        pointer_parameters,
        declared_pointers,
        source_nodes,
        walks: BTreeMap::new(),
        reading_for: None,
        reads_so_far: 0,
    };
    let mut values: Vec<Option<ImportedValue>> = vec![None; graph.values.len()];
    let mut accesses = BTreeMap::new();
    for entity in projection.entities(graph) {
        let value = entity.output().value();
        let inst = entity.inst();
        let root = importer.import_root(entity.root(), inst);
        if let Some(MachineExprKind::MemoryRead { access, .. }) =
            projection.expr(entity.root()).map(|expr| expr.kind())
        {
            accesses.insert(
                *access,
                ImportedAccess {
                    access: *access,
                    term: root.term,
                    step: importer.step(entity.root()),
                },
            );
        }
        if let Some(cell) = values.get_mut(value.0 as usize) {
            *cell = Some(ImportedValue {
                value,
                base_root: entity.root(),
                term: root.term,
            });
        }
    }
    for (access, fact) in &artifact.structured().memory_accesses {
        if !fact.is_write {
            continue;
        }
        if let Some(imported) = importer.import_store_cell(*access, fact) {
            accesses.insert(*access, imported);
        }
    }
    let roots = Steps::of(importer.roots);
    Import {
        values,
        accesses,
        roots,
        entry_never_redefined: importer.entry_never_redefined,
    }
}

impl Importer<'_> {
    /// A root's step as imported so far: what a load's cell shares with its value.
    fn step(&self, root: MachineExprId) -> ImportStep {
        self.roots
            .step(root)
            .map(|step| ImportStep {
                own: step.own.into(),
                substitutions: step.substitutions.into(),
            })
            .unwrap_or_default()
    }

    fn import_root(&mut self, root: MachineExprId, inst: InstId) -> RootTerm {
        if let Some(done) = self.roots.done(root) {
            return done;
        }
        // Every leaf minted below belongs to this instruction's expression,
        // and the descent is in operand order, so the ordinal plus the graph's
        // operand list names the read.
        let outer = (self.reading_for.replace(inst), self.reads_so_far);
        self.reads_so_far = 0;
        let done = self.import_root_inner(root, inst);
        self.reading_for = outer.0;
        self.reads_so_far = outer.1;
        done
    }

    fn import_root_inner(&mut self, root: MachineExprId, inst: InstId) -> RootTerm {
        let ty = self
            .projection
            .expr(root)
            .map(|expr| *expr.ty())
            .expect("entity root is in the arena");
        let opaque_term = |arena: &mut TermArena| RootImport {
            term: arena.intern(ty, TermKind::Opaque(root)),
            own: Vec::new(),
            substitutions: Vec::new(),
            opaque: true,
        };
        if !self.in_progress.insert(root) {
            // A root reached through its own operands: a call's definition
            // reads the location it defines. Not a term.
            return RootTerm {
                term: opaque_term(self.arena).term,
                opaque: true,
            };
        }
        let output = self
            .artifact
            .graph()
            .inst(inst)
            .and_then(|instruction| instruction.output);
        let done = if self.dispositions_exact(inst) {
            let kind = self
                .projection
                .expr(root)
                .map(|expr| expr.kind().clone())
                .expect("entity root is in the arena");
            let imported = match kind {
                MachineExprKind::Copy { input } => match self.import_expr(input) {
                    Some((term, substitutions)) => {
                        let from = self.arena.intern(ty, TermKind::Opaque(root));
                        RootImport {
                            term,
                            own: vec![Rewrite {
                                rule: COPY_ELIDE,
                                from,
                                to: term,
                            }],
                            substitutions,
                            opaque: false,
                        }
                    }
                    None => opaque_term(self.arena),
                },
                _ => match self.import_expr(root) {
                    Some((term, substitutions)) => RootImport {
                        term,
                        own: Vec::new(),
                        substitutions,
                        opaque: false,
                    },
                    None => opaque_term(self.arena),
                },
            };
            // Whatever arithmetic computed it, the value is the object's
            // address, a constant of the frame. The producers the import
            // absorbed stay absorbed: the spelling changes, not the discharge.
            match output.and_then(|value| self.object_address_of(value)) {
                Some(object) if !imported.opaque => {
                    let term = self.arena.intern(ty, TermKind::ObjectAddress(object));
                    self.place_object(object);
                    if let Some(value) = output {
                        self.declare_leaf_facts(term, value);
                    }
                    let mut own = imported.own;
                    own.push(Rewrite {
                        rule: OBJECT_ADDRESS,
                        from: imported.term,
                        to: term,
                    });
                    let mut substitutions = imported.substitutions;
                    substitutions.extend(self.addressed_leaves(imported.term, object));
                    RootImport {
                        term,
                        own,
                        substitutions,
                        opaque: false,
                    }
                }
                _ => match output
                    .and_then(|value| self.interior_object_address_of(value))
                    .and_then(|(object, offset)| {
                        let offset = u64::try_from(offset).ok()?;
                        Some((
                            object,
                            r2ssa::MachineBitVector::new(ty.width_bits(), offset)?,
                        ))
                    }) {
                    // A place inside a frame object at an offset the object
                    // model states: `&buf[2]`, `&s.next`. It is the object's
                    // address plus that offset, never the stack pointer the
                    // machine measured it from -- which no C object names.
                    Some((object, offset)) if !imported.opaque => {
                        let base = self.arena.intern(ty, TermKind::ObjectAddress(object));
                        self.place_object(object);
                        let offset = self.arena.intern(ty, TermKind::Literal(offset));
                        let term = self.arena.intern(
                            ty,
                            TermKind::Arithmetic {
                                op: r2ssa::MachineArithmeticOp::Add,
                                left: base,
                                right: offset,
                            },
                        );
                        let mut own = imported.own;
                        own.push(Rewrite {
                            rule: OBJECT_ADDRESS,
                            from: imported.term,
                            to: term,
                        });
                        let mut substitutions = imported.substitutions;
                        substitutions.extend(self.addressed_leaves(imported.term, object));
                        RootImport {
                            term,
                            own,
                            substitutions,
                            opaque: false,
                        }
                    }
                    _ => imported,
                },
            }
        } else {
            opaque_term(self.arena)
        };
        self.in_progress.remove(&root);
        let term = RootTerm {
            term: done.term,
            opaque: done.opaque,
        };
        self.roots.record(root, done);
        term
    }

    /// Whether the plan could render this instruction at all: its write and
    /// every one of its reads have an exact projection. A refused
    /// disposition is a value the renderer refuses, and moving it into an
    /// expression would turn a decline into a generation failure.
    fn dispositions_exact(&self, inst: InstId) -> bool {
        let graph = self.artifact.graph();
        let Some(graph_inst) = graph.inst(inst) else {
            return false;
        };
        if !matches!(
            self.projection.write_disposition(inst),
            Some(MachineWriteDisposition::Exact(_))
        ) {
            return false;
        }
        (0..graph.inputs(graph_inst.id).len()).all(|input_idx| {
            matches!(
                self.projection.use_disposition(UseSite { inst, input_idx }),
                Some(MachineUseDisposition::Exact(_) | MachineUseDisposition::MemoryAddress(_))
            )
        })
    }

    #[allow(
        clippy::type_complexity,
        reason = "one result tuple, read once by its caller"
    )]
    fn import_expr(&mut self, id: MachineExprId) -> Option<(TermId, Vec<Substitution>)> {
        let expr = self.projection.expr(id)?;
        let ty = *expr.ty();
        let width = ty.width_bits();
        if width == 0 || width > MAX_TERM_WIDTH_BITS {
            return None;
        }
        let kind = expr.kind().clone();
        // The ordinal counts reads, not visits, so it is taken only where a
        // leaf is actually minted.
        let origin = self.reading_for.map(|inst| crate::term::LeafOrigin {
            inst,
            ordinal: self.reads_so_far,
        });
        let leaf = |arena: &mut TermArena| Some((arena.leaf_from(ty, id, origin), Vec::new()));
        match kind {
            MachineExprKind::Source { binding, .. } => match self
                .try_substitute(binding.value())
                .and_then(|substitution| self.in_readers_class(substitution, ty))
            {
                Some(substituted) => Some(substituted),
                None => {
                    // The exact base address of a declarable stack object is
                    // that object's address, a constant of the frame, the way
                    // a constant leaf is a literal.
                    if let Some(object) = self.object_address_of(binding.value()) {
                        let term = self.arena.intern(ty, TermKind::ObjectAddress(object));
                        self.place_object(object);
                        self.declare_leaf_facts(term, binding.value());
                        let addressed = self.addressed(id, binding.value(), object);
                        return Some((term, addressed.into_iter().collect()));
                    }
                    let leaf = leaf(self.arena);
                    self.reads_so_far += 1;
                    if let Some((leaf_id, _)) = &leaf {
                        if let Some(definition) = self.definition_of(binding.value()) {
                            self.arena.define(*leaf_id, definition);
                        }
                        self.declare_leaf_facts(*leaf_id, binding.value());
                    }
                    leaf
                }
            },
            MachineExprKind::Constant { value, .. } => {
                match MachineBitVector::new(value.width_bits(), value.bits()) {
                    Some(bits) if value.width_bits() == width => Some((
                        self.arena.intern(ty, TermKind::Literal(bits)),
                        Vec::new(),
                    )),
                    _ => {
                        let minted = leaf(self.arena);
                        self.reads_so_far += 1;
                        minted
                    }
                }
            }
            MachineExprKind::Copy { input } => self.import_expr(input),
            MachineExprKind::MemoryRead {
                access,
                object,
                address,
                width_bits,
                ..
            } => {
                if width_bits != width {
                    return None;
                }
                let (a, substituted) = self.import_expr(address)?;
                self.place_object(object);
                if let Some(term) =
                    self.certified_bound_stack_array_cell(access, object, a, width_bits, ty)
                {
                    return Some((term, substituted));
                }
                Some((
                    self.arena.intern(ty, TermKind::Load { object, address: a }),
                    substituted,
                ))
            }
            MachineExprKind::Phi { .. }
            | MachineExprKind::PopulationCount { .. }
            | MachineExprKind::LeadingZeros { .. }
            | MachineExprKind::Divide { .. }
            | MachineExprKind::Remainder { .. }
            // Whether a conditional store took is not a term the rewriter can
            // say anything about: it is not a function of the operands, so
            // nothing it could be rewritten into would mean the same.
            | MachineExprKind::ExclusiveStoreSucceeded { .. }
            // How far a block operation reached depends on what it read.
            | MachineExprKind::BlockAnswer { .. }
            // A read that happens only under a condition is not a term over
            // its address: rewriting it would move a read the program makes
            // conditionally to somewhere it is made always.
            | MachineExprKind::GuardedRead { .. } => None,
            // A lane insert is the root with one window replaced, which is what
            // joining the parts either side of that window says.
            MachineExprKind::InsertLane {
                root,
                lane,
                lsb_bits,
                width_bits: lane_bits,
                ..
            } => {
                let (r, l, substituted) = self.import_pair(root, lane)?;
                let end = lsb_bits.checked_add(lane_bits)?;
                if self.width_of(r) != width || self.width_of(l) != lane_bits || end > width {
                    return None;
                }
                let unsigned = |bits: u32| MachineType::Integer {
                    width_bits: bits,
                    signedness: MachineSignedness::Unsigned,
                };
                // A part C has no scalar for cannot be spelled, and joining it
                // would render a cast to an aggregate. The machine renderer's
                // mask arithmetic still spells those.
                let spellable = |bits: u32| matches!(bits, 8 | 16 | 32 | 64);
                // Zeroes above the lane are a literal the rules turn into a widening (`cast.concat_zero_high`).
                let root_bits = crate::canon::literal_bits(self.arena, r);
                let zero_above = end < width && root_bits.is_some_and(|bits| bits.checked_shr(end).unwrap_or(0) == 0);
                if !spellable(lane_bits)
                    || (lsb_bits > 0 && !spellable(lsb_bits))
                    || (end < width && !zero_above && !spellable(width - end))
                {
                    return None;
                }
                let mut term = l;
                let mut joined = lane_bits;
                if lsb_bits > 0 {
                    let low = self.arena.intern(
                        unsigned(lsb_bits),
                        TermKind::Extract {
                            input: r,
                            lsb_bits: 0,
                        },
                    );
                    joined += lsb_bits;
                    let joined_ty = if joined == width {
                        ty
                    } else {
                        unsigned(joined)
                    };
                    term = self
                        .arena
                        .intern(joined_ty, TermKind::Concat { high: term, low });
                }
                let zero_high = match zero_above {
                    true => Some(MachineBitVector::new(width - end, 0)?),
                    false => None,
                };
                if end < width {
                    let high = match zero_high {
                        Some(zero) => self.arena.intern(unsigned(width - end), TermKind::Literal(zero)),
                        None => self.arena.intern(
                            unsigned(width - end),
                            TermKind::Extract {
                                input: r,
                                lsb_bits: end,
                            },
                        ),
                    };
                    joined = width;
                    term = self.arena.intern(ty, TermKind::Concat { high, low: term });
                }
                if joined != width {
                    return None;
                }
                Some((term, substituted))
            }
            MachineExprKind::Arithmetic {
                op,
                mode,
                left,
                right,
            } => {
                if mode != MachineArithmeticMode::Wrapping {
                    return None;
                }
                let (l, r, substituted) = self.import_pair(left, right)?;
                if self.width_of(l) != width || self.width_of(r) != width {
                    return None;
                }
                Some((
                    self.arena.intern(
                        ty,
                        TermKind::Arithmetic {
                            op,
                            left: l,
                            right: r,
                        },
                    ),
                    substituted,
                ))
            }
            MachineExprKind::Negate { mode, input } => {
                if mode != MachineArithmeticMode::Wrapping {
                    return None;
                }
                let (x, substituted) = self.import_expr(input)?;
                if self.width_of(x) != width {
                    return None;
                }
                Some((
                    self.arena.intern(ty, TermKind::Negate(x)),
                    substituted,
                ))
            }
            MachineExprKind::ArithmeticFlag { op, left, right } => {
                let (l, r, substituted) = self.import_pair(left, right)?;
                if self.width_of(l) != self.width_of(r) {
                    return None;
                }
                Some((
                    self.arena.intern(
                        ty,
                        TermKind::Flag {
                            op,
                            left: l,
                            right: r,
                        },
                    ),
                    substituted,
                ))
            }
            MachineExprKind::Bitwise { op, left, right } => {
                let (l, r, substituted) = self.import_pair(left, right)?;
                if self.width_of(l) != width || self.width_of(r) != width {
                    return None;
                }
                Some((
                    self.arena.intern(
                        ty,
                        TermKind::Bitwise {
                            op,
                            left: l,
                            right: r,
                        },
                    ),
                    substituted,
                ))
            }
            MachineExprKind::BitwiseNot { input } => {
                let (x, substituted) = self.import_expr(input)?;
                if self.width_of(x) != width {
                    return None;
                }
                Some((
                    self.arena.intern(ty, TermKind::BitwiseNot(x)),
                    substituted,
                ))
            }
            MachineExprKind::BooleanNot { input } => {
                let (x, substituted) = self.import_expr(input)?;
                if self.width_of(x) != width {
                    return None;
                }
                Some((
                    self.arena.intern(ty, TermKind::BooleanNot(x)),
                    substituted,
                ))
            }
            MachineExprKind::Boolean { op, left, right } => {
                let (l, r, substituted) = self.import_pair(left, right)?;
                if self.width_of(l) != width || self.width_of(r) != width {
                    return None;
                }
                Some((
                    self.arena.intern(
                        ty,
                        TermKind::Boolean {
                            op,
                            left: l,
                            right: r,
                        },
                    ),
                    substituted,
                ))
            }
            MachineExprKind::Shift {
                kind,
                overshift,
                value,
                count,
            } => {
                if !matches!(
                    overshift,
                    MachineOvershiftBehavior::Zero | MachineOvershiftBehavior::SignFill
                ) {
                    return None;
                }
                let (v, c, substituted) = self.import_pair(value, count)?;
                if self.width_of(v) != width {
                    return None;
                }
                Some((
                    self.arena.intern(
                        ty,
                        TermKind::Shift {
                            kind,
                            overshift,
                            value: v,
                            count: c,
                        },
                    ),
                    substituted,
                ))
            }
            MachineExprKind::Compare {
                op,
                interpretation,
                left,
                right,
            } => {
                let (l, r, substituted) = self.import_pair(left, right)?;
                if self.width_of(l) != self.width_of(r) {
                    return None;
                }
                Some((
                    self.arena.intern(
                        ty,
                        TermKind::Compare {
                            op,
                            interpretation,
                            left: l,
                            right: r,
                        },
                    ),
                    substituted,
                ))
            }
            MachineExprKind::Cast { kind, input } => {
                let (x, substituted) = self.import_expr(input)?;
                let from = self.width_of(x);
                let floating = matches!(
                    kind,
                    MachineCastKind::IntegerToFloat
                        | MachineCastKind::FloatToInteger
                        | MachineCastKind::FloatToFloat
                );
                let valid = match kind {
                    MachineCastKind::ZeroExtend | MachineCastKind::SignExtend => from < width,
                    MachineCastKind::BitReinterpret => from == width,
                    MachineCastKind::IntegerToAddress | MachineCastKind::AddressToInteger => false,
                    MachineCastKind::IntegerToFloat | MachineCastKind::FloatToInteger => true,
                    MachineCastKind::FloatToFloat => from != width,
                };
                if !valid {
                    return None;
                }
                let kind = if floating {
                    TermKind::FloatCast { kind, input: x }
                } else {
                    TermKind::Cast { kind, input: x }
                };
                Some((self.arena.intern(ty, kind), substituted))
            }
            MachineExprKind::FloatArithmetic { op, left, right } => {
                let (l, r, substituted) = self.import_pair(left, right)?;
                if self.width_of(l) != width || self.width_of(r) != width {
                    return None;
                }
                Some((
                    self.arena.intern(
                        ty,
                        TermKind::FloatArithmetic {
                            op,
                            left: l,
                            right: r,
                        },
                    ),
                    substituted,
                ))
            }
            MachineExprKind::FloatUnary { op, input } => {
                let (x, substituted) = self.import_expr(input)?;
                if op != r2ssa::MachineFloatUnaryOp::IsNan && self.width_of(x) != width {
                    return None;
                }
                Some((
                    self.arena.intern(ty, TermKind::FloatUnary { op, input: x }),
                    substituted,
                ))
            }
            MachineExprKind::FloatCompare { op, left, right } => {
                let (l, r, substituted) = self.import_pair(left, right)?;
                if self.width_of(l) != self.width_of(r) {
                    return None;
                }
                Some((
                    self.arena.intern(
                        ty,
                        TermKind::FloatCompare {
                            op,
                            left: l,
                            right: r,
                        },
                    ),
                    substituted,
                ))
            }
            MachineExprKind::Extract { input, lsb_bits } => {
                let (x, substituted) = self.import_expr(input)?;
                let from = self.width_of(x);
                if lsb_bits.checked_add(width).is_none_or(|end| end > from) {
                    return None;
                }
                Some((
                    self.arena
                        .intern(ty, TermKind::Extract { input: x, lsb_bits }),
                    substituted,
                ))
            }
            MachineExprKind::Concat { high, low } => {
                let (h, l, substituted) = self.import_pair(high, low)?;
                if self.width_of(h).checked_add(self.width_of(l)) != Some(width) {
                    return None;
                }
                Some((
                    self.arena.intern(ty, TermKind::Concat { high: h, low: l }),
                    substituted,
                ))
            }
            MachineExprKind::Select {
                condition,
                if_true,
                if_false,
            } => {
                let (c, mut substituted) = self.import_expr(condition)?;
                let (t, substituted_t) = self.import_expr(if_true)?;
                let (f, substituted_f) = self.import_expr(if_false)?;
                if self.width_of(t) != width || self.width_of(f) != width {
                    return None;
                }
                substituted.extend(substituted_t);
                substituted.extend(substituted_f);
                Some((
                    self.arena.intern(
                        ty,
                        TermKind::Select {
                            condition: c,
                            if_true: t,
                            if_false: f,
                        },
                    ),
                    substituted,
                ))
            }
        }
    }

    #[allow(
        clippy::type_complexity,
        reason = "one result tuple, read once by its caller"
    )]
    fn import_pair(
        &mut self,
        left: MachineExprId,
        right: MachineExprId,
    ) -> Option<(TermId, TermId, Vec<Substitution>)> {
        let (l, mut substituted) = self.import_expr(left)?;
        let (r, substituted_r) = self.import_expr(right)?;
        substituted.extend(substituted_r);
        Some((l, r, substituted))
    }

    fn width_of(&self, id: TermId) -> u32 {
        self.arena.term(id).width_bits()
    }

    /// The cell a store writes, as the load that would read it back.
    fn import_store_cell(
        &mut self,
        access: StructuredAccessId,
        fact: &r2ssa::StructuredMemoryAccessFact,
    ) -> Option<ImportedAccess> {
        let node = self.projection.store_address(access)?;
        let site = UseSite {
            inst: access.inst,
            input_idx: 0,
        };
        if !matches!(
            self.projection.use_disposition(site),
            Some(MachineUseDisposition::MemoryAddress(_))
        ) {
            return None;
        }
        let width_bits = fact.width.checked_mul(8)?;
        if width_bits == 0 || width_bits > MAX_TERM_WIDTH_BITS {
            return None;
        }
        let (address, substituted) = self.import_expr(node)?;
        self.place_object(fact.object);
        let ty = MachineType::Integer {
            width_bits,
            signedness: MachineSignedness::Unsigned,
        };
        let term = self
            .certified_bound_stack_array_cell(access, fact.object, address, width_bits, ty)
            .unwrap_or_else(|| {
                self.arena.intern(
                    ty,
                    TermKind::Load {
                        object: fact.object,
                        address,
                    },
                )
            });
        Some(ImportedAccess {
            access,
            term,
            step: ImportStep {
                own: Box::new([]),
                substitutions: substituted.into(),
            },
        })
    }

    /// A bound indexed address cannot be expanded without deleting a producer
    /// that another SSA reader still needs. The stack-object certificate has a
    /// stronger, access-local answer: it names the exact element index, so the
    /// cell can enter the ordinary canonical subscript/render path while the
    /// address producer remains a statement of its own.
    fn certified_bound_stack_array_cell(
        &mut self,
        access: StructuredAccessId,
        object: ObjectId,
        imported_address: TermId,
        width_bits: u32,
        cell_ty: MachineType,
    ) -> Option<TermId> {
        let address_value = match self.arena.term(imported_address).kind {
            TermKind::Leaf(address_read) => {
                let MachineExprKind::Source { binding, .. } =
                    self.projection.expr(address_read.expr)?.kind()
                else {
                    return None;
                };
                Some(binding.value())
            }
            // The object's own address names the access's address by identity.
            TermKind::ObjectAddress(addressed) if addressed == object => None,
            // An expanded address already carries its producer and discharge
            // set. Let the algebraic subscript rules decide that path.
            _ => return None,
        };
        let fact = self.artifact.structured().memory_accesses.get(&access)?;
        if fact.object != object
            || address_value.is_some_and(|value| fact.address != value)
            || fact.width.checked_mul(8) != Some(width_bits)
            || !fact.provenance_complete
        {
            return None;
        }
        let slot = self.artifact.certificates().stack_slots.get(&object)?;
        let r2ssa::StackArrayLayoutDisposition::Proven(layout) = &slot.array_layout else {
            return None;
        };
        if layout.object != object
            || layout.element_width != layout.stride
            || layout.element_width.checked_mul(8) != Some(width_bits)
        {
            return None;
        }
        let element = layout
            .indexed_elements
            .iter()
            .find(|element| element.address == fact.address)?;
        let index = match element.element_index? {
            r2ssa::StackArrayElementIndex::Value(value) => {
                self.leaf_for_value_at_own_width(value)?
            }
            r2ssa::StackArrayElementIndex::Constant(value) => {
                let address_width = self.arena.term(imported_address).width_bits();
                let bits = MachineBitVector::new(address_width, value)?;
                self.arena.intern(
                    MachineType::Integer {
                        width_bits: address_width,
                        signedness: MachineSignedness::Unsigned,
                    },
                    TermKind::Literal(bits),
                )
            }
        };
        let base = self.arena.intern(
            self.arena.term(imported_address).ty,
            TermKind::ObjectAddress(object),
        );
        Some(
            self.arena
                .intern(cell_ty, TermKind::Subscript { base, index }),
        )
    }

    /// Record where the object a load reaches is placed, when it is.
    fn place_object(&mut self, object: ObjectId) {
        let Some(fact) = self.artifact.objects().object(object) else {
            return;
        };
        let placement = match fact.kind {
            ObjectKind::StackSlot { base, offset, .. }
            | ObjectKind::FrameObject { base, offset, .. } => {
                ObjectPlacement::Stack(StackAddressRoot { base, offset })
            }
            ObjectKind::Global { address, .. } => ObjectPlacement::Global(address),
            ObjectKind::Parameter { .. }
            | ObjectKind::HeapAlloc { .. }
            | ObjectKind::EscapedUnknown { .. }
            | ObjectKind::Pointee { .. } => return,
        };
        self.arena.place_object(object, placement);
    }

    /// Everything the certificates say about the value a leaf reads, put on
    /// the leaf, because a rule sees the leaf and not the value.
    fn declare_leaf_facts(&mut self, leaf: TermId, value: ValueId) {
        if self.value_is_pointer(value) {
            self.arena.declare_pointer(leaf);
        }
        if let Some(root) = self.stack_root_of(value) {
            self.arena.declare_stack_root(leaf, root);
        }
        if let Some(walk) = self.walk_of(value) {
            self.arena.declare_walk(leaf, walk);
        }
    }

    /// Whether the certificates prove this value is a pointer.
    ///
    /// Two proofs, and each is a use rather than a declaration. The machine
    /// arena types a value as an address exactly where a certified access
    /// reads or writes through it. And the address provenance pass propagates
    /// a parameter base through arithmetic and proven stack spills, so a
    /// value that is a pointer parameter with no index added to it is that
    /// pointer however many stack homes it passed through -- which is what a
    /// `-O0` build does to every parameter before its first use.
    ///
    /// A value with terms added is a pointer too, and is not a *base*: it is
    /// the whole address, and an address that is its own base leaves no index.
    fn value_is_pointer(&self, value: ValueId) -> bool {
        // A declaration outranks every inference below it, in both directions:
        // saying a value is not a pointer is what keeps a declared size out of
        // the base position of an address it happens to be a parameter of.
        if let Some(declared) = (self.declared_pointers)(value) {
            return declared;
        }
        if self.address_typed.contains(&value) {
            return true;
        }
        self.artifact
            .addresses()
            .parameter_expression(value)
            .is_some_and(|expression| {
                expression.terms.is_empty()
                    && self.pointer_parameters.contains(&expression.parameter)
            })
    }

    /// Each read in `term` of a value addressing `object`, which the term spelling `object`'s
    /// address in its place now spells so.
    fn addressed_leaves(&self, term: TermId, object: ObjectId) -> Vec<Substitution> {
        let objects = self.artifact.objects();
        let reads = (self.arena.leaves(term).into_iter()).filter_map(|leaf| {
            match self.projection.expr(leaf)?.kind() {
                MachineExprKind::Source { binding, .. } => Some((leaf, binding.value())),
                _ => None,
            }
        });
        reads
            .filter(|(_, value)| {
                objects.object_for_value(*value, r2il::SpaceId::Ram) == Some(object)
            })
            .filter_map(|(leaf, value)| self.addressed(leaf, value, object))
            .collect()
    }

    /// The read of `value` at `at` spelled as `object`'s address: its producer, where it has one.
    fn addressed(
        &self,
        at: MachineExprId,
        value: ValueId,
        object: ObjectId,
    ) -> Option<Substitution> {
        let graph = self.artifact.graph();
        let inst = graph.def_inst(value)?;
        let producer = (self
            .artifact
            .obligations()
            .instruction_for_inst(graph, inst)?)
        .id;
        Some(Substitution {
            root: at,
            producer,
            addressed: Some(object),
        })
    }

    fn object_address_of(&self, value: ValueId) -> Option<ObjectId> {
        exact_stack_object_address(self.artifact, value)
    }

    /// The frame object a place inside lies in, and how far into it.
    fn interior_object_address_of(&self, value: ValueId) -> Option<(ObjectId, i64)> {
        interior_stack_object_address(self.artifact, value)
    }

    /// The frame position `value` holds, through the copies that carried it.
    fn stack_root_of(&self, value: ValueId) -> Option<StackAddressRoot> {
        let facts = self.artifact.decompile_prep_facts();
        self.artifact.graph().value(value)?;
        if let Some(root) = facts.stack_address_root_of(value) {
            return Some(*root);
        }
        facts
            .stack_address_root_of(facts.canonical_root(value).value()?)
            .copied()
    }

    /// The walk certificate of `value`, if it is a pointer carried round a
    /// loop beside a unit counter that starts at zero.
    ///
    /// The pointer's induction fact says it advances by a constant on the
    /// one latch; the counter's says it advances by one on the same latch
    /// from the same header; and the counter starts at zero, so at the header
    /// the pointer is its entry value plus the counter times the stride.
    /// Where several counters qualify the lowest value is the one, so the
    /// answer does not depend on iteration order. A pointer with no counter
    /// beside it has no walk: an index is never invented.
    fn walk_of(&mut self, value: ValueId) -> Option<PointerWalk> {
        if let Some(known) = self.walks.get(&value) {
            return *known;
        }
        self.walks.insert(value, None);
        let derived = self.derive_walk(value);
        self.walks.insert(value, derived);
        derived
    }

    fn derive_walk(&mut self, value: ValueId) -> Option<PointerWalk> {
        let inductions = &self.artifact.structured().inductions;
        let fact = inductions.get(value)?;
        let InductionStep::AddConst(stride) = fact.step else {
            return None;
        };
        if stride == 0 {
            return None;
        }
        if !self.value_is_pointer(fact.init) {
            return None;
        }
        let graph = self.artifact.graph();
        let starts_at_zero = |init: ValueId| {
            graph
                .value(init)
                .is_some_and(|value| value.var.constant_bits() == Some(0))
        };
        let counter = inductions
            .values()
            .filter(|counter| {
                counter.phi != value
                    && counter.loop_id == fact.loop_id
                    && counter.header == fact.header
                    && counter.latch == fact.latch
                    && counter.width_bits == fact.width_bits
                    && counter.step == InductionStep::AddConst(1)
                    && starts_at_zero(counter.init)
            })
            .map(|counter| counter.phi)
            .min()?;
        let (init, counter_value) = (fact.init, counter);
        let width_bits = fact.width_bits;
        let init = self.leaf_for_value(init, width_bits)?;
        let counter = self.leaf_for_value(counter_value, width_bits)?;
        Some(PointerWalk {
            init,
            counter,
            stride,
        })
    }

    /// A leaf reading `value` by name, with its facts, for a certificate to
    /// be stated over.
    fn leaf_for_value(&mut self, value: ValueId, width_bits: u32) -> Option<TermId> {
        let node = *self.source_nodes.get(&value)?;
        let ty = *self.projection.expr(node)?.ty();
        if ty.width_bits() != width_bits {
            return None;
        }
        let leaf = self.arena.leaf(ty, node);
        if let Some(definition) = self.definition_of(value) {
            self.arena.define(leaf, definition);
        }
        self.declare_leaf_facts(leaf, value);
        Some(leaf)
    }

    fn leaf_for_value_at_own_width(&mut self, value: ValueId) -> Option<TermId> {
        let node = *self.source_nodes.get(&value)?;
        let width_bits = self.projection.expr(node)?.ty().width_bits();
        self.leaf_for_value(value, width_bits)
    }

    /// The producer's term, when it is modelled, for a leaf that keeps
    /// reading the value by name.
    fn definition_of(&mut self, value: ValueId) -> Option<TermId> {
        let inst = self.artifact.graph().def_inst(value)?;
        let root = self.projection.root_of(inst)?;
        if self.in_progress.contains(&root) {
            return None;
        }
        let imported = self.import_root(root, inst);
        (!imported.opaque).then_some(imported.term)
    }

    /// A producer's term stands in for a read only in the class the reader
    /// reads: a floating reader over an integer term is a reinterpretation,
    /// not a substitution. A literal is bits and takes the reader's type.
    #[allow(
        clippy::type_complexity,
        reason = "one result tuple, read once by its caller"
    )]
    fn in_readers_class(
        &mut self,
        substitution: (TermId, Vec<Substitution>),
        ty: MachineType,
    ) -> Option<(TermId, Vec<Substitution>)> {
        let (term, substituted) = substitution;
        let produced = self.arena.term(term);
        if produced.ty.is_float() == ty.is_float() {
            return Some((term, substituted));
        }
        match produced.kind {
            TermKind::Literal(bits) => {
                Some((self.arena.intern(ty, TermKind::Literal(bits)), substituted))
            }
            _ => None,
        }
    }

    /// The producer's term in place of a read of `value`, under the policy in
    /// the module doc; `None` keeps the read as a leaf.
    #[allow(
        clippy::type_complexity,
        reason = "one result tuple, read once by its caller"
    )]
    fn try_substitute(&mut self, value: ValueId) -> Option<(TermId, Vec<Substitution>)> {
        let inst = self.artifact.graph().def_inst(value)?;
        let root = self.projection.root_of(inst)?;
        let producer = (self.artifact.obligations())
            .instruction_for_inst(self.artifact.graph(), inst)?
            .id;
        if self.in_progress.contains(&root) {
            return None;
        }
        let imported = self.import_root(root, inst);
        if imported.opaque {
            return None;
        }
        // A load moved into its reader would be read past every store between
        // the two, and nothing here proves none of them writes the cell. The
        // load keeps its own statement and the reader keeps naming it.
        if self.arena.reads_memory(imported.term) {
            return None;
        }
        let query = ExpansionQuery {
            artifact: self.artifact,
            projection: self.projection,
            arena: self.arena,
            value,
            producer_term: imported.term,
            entry_never_redefined: &self.entry_never_redefined,
        };
        if !(self.policy)(&query) {
            return None;
        }
        let addressed = None;
        Some((
            imported.term,
            vec![Substitution {
                root,
                producer,
                addressed,
            }],
        ))
    }
}

#[cfg(test)]
#[path = "../tests/fixture/mod.rs"]
mod fixture;

#[cfg(test)]
mod marker_tests {
    //! The saturating marker against the walks it replaces, on random substitution DAGs (D787).

    use super::fixture;
    use super::*;

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % bound as u64) as usize
        }
    }

    /// `n` distinct roots of a real projection, in instruction order.
    fn roots(n: usize) -> Vec<MachineExprId> {
        let ops = (0..n as u64).map(|at| r2il::R2ILOp::IntAdd {
            dst: fixture::tmp(0x100 + 8 * at, 8),
            a: fixture::reg(fixture::RDI, 8),
            b: fixture::konst(at + 1, 8),
        });
        let artifact = fixture::artifact(ops.collect());
        let projection = fixture::projection(&artifact);
        let roots = (artifact.graph().insts.iter()).filter_map(|inst| projection.root_of(inst.id));
        let roots: Vec<_> = roots.collect();
        assert!(roots.len() >= n, "one root per operation");
        roots[..n].to_vec()
    }

    fn producer(at: usize) -> CanonicalInstructionId {
        let instruction_addr = at as u64;
        CanonicalInstructionId {
            block_addr: instruction_addr,
            site: r2ssa::CanonicalInstructionSite::NativeSpan {
                instruction_addr,
                size: 1,
            },
        }
    }

    /// Value `i` imported at root `i`, each step's substitutions given by `i`.
    fn import(roots: &[MachineExprId], substitutions: Vec<Vec<Substitution>>) -> Import {
        let len = roots.iter().map(|root| root.index() + 1).max().unwrap_or(0);
        let mut by_root = vec![Vec::new(); len];
        for (root, run) in roots.iter().zip(substitutions) {
            by_root[root.index()] = run;
        }
        let mut steps = Steps {
            own_at: vec![0; len + 1],
            substitutions_at: vec![0],
            ..Steps::default()
        };
        for run in by_root {
            steps.substitutions.extend(run);
            (steps.substitutions_at).push(steps.substitutions.len() as u32);
        }
        let values = roots.iter().enumerate().map(|(at, base_root)| {
            Some(ImportedValue {
                value: ValueId(at as u32),
                base_root: *base_root,
                term: TermId::from_index(0),
            })
        });
        Import {
            values: values.collect(),
            roots: steps,
            ..Import::default()
        }
    }

    /// A bitmap by producer, where `absent` producers stand for nothing.
    struct Bitmap {
        bits: Vec<bool>,
        absent: Vec<bool>,
        marks: usize,
    }

    impl MarkSink for Bitmap {
        fn holds(&self, producer: &CanonicalInstructionId) -> bool {
            let at = producer.block_addr as usize;
            self.absent[at] || self.bits[at]
        }

        fn mark(&mut self, producer: &CanonicalInstructionId) {
            let at = producer.block_addr as usize;
            self.marks += 1;
            self.bits[at] |= !self.absent[at];
        }
    }

    /// One random substitution: mostly an absorbed root below `at`, sometimes an addressed read.
    fn substitution(rng: &mut Rng, roots: &[MachineExprId], at: usize) -> Substitution {
        let n = roots.len();
        let (below, addressed) = match rng.below(6) {
            0 => (rng.below(n), Some(ObjectId(rng.below(3) as u32))),
            _ if at > 0 => (rng.below(at), None),
            _ => (0, Some(ObjectId(0))),
        };
        Substitution {
            root: roots[below],
            producer: producer(if addressed.is_some() {
                rng.below(n)
            } else {
                below
            }),
            addressed,
        }
    }

    /// What the walk `closure` names collects from `value`, `dropped` by producer or object.
    fn walked(import: &Import, closure: Closure, value: ValueId, dropped: &[bool]) -> Vec<usize> {
        let at = |id: CanonicalInstructionId| id.block_addr as usize;
        match closure {
            Closure::Absorbed => (import.substituted(value).into_iter().map(at))
                .filter(|at| !dropped[*at])
                .collect(),
            Closure::Addressed => (import.addressed(value).into_iter())
                .filter(|(_, object)| !dropped[object.0 as usize])
                .map(|(producer, _)| at(producer))
                .collect(),
        }
    }

    /// `3n` random queries of `import` under `closure`, with marks set beside them, each checked.
    fn queries(rng: &mut Rng, import: &Import, closure: Closure, absent: &[bool]) {
        let n = absent.len();
        let mut marker = import.marker(closure);
        let mut sink = Bitmap {
            bits: vec![false; n],
            absent: absent.to_vec(),
            marks: 0,
        };
        let mut oracle = vec![false; n];
        for _ in 0..3 * n {
            if rng.below(8) == 0 {
                let at = rng.below(n);
                sink.mark(&producer(at));
                oracle[at] |= !absent[at];
            }
            let value = ValueId(rng.below(n) as u32);
            let dropped: Vec<bool> = (0..n.max(3)).map(|_| rng.below(4) == 0).collect();
            for at in walked(import, closure, value, &dropped) {
                oracle[at] |= !absent[at];
            }
            let keep = || {
                let dropped = dropped.clone();
                move |at: &Substitution| match at.addressed {
                    Some(object) => !dropped[object.0 as usize],
                    None => !dropped[at.producer.block_addr as usize],
                }
            };
            match closure {
                Closure::Absorbed => import.mark_substituted(&mut marker, value, keep, &mut sink),
                Closure::Addressed => import.mark_addressed(&mut marker, value, keep, &mut sink),
            }
            assert_eq!(sink.bits, oracle, "{closure:?} after value {value:?}");
        }
    }

    #[test]
    fn the_marked_set_is_the_walked_union_after_every_query() {
        let all = roots(48);
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..400 {
            let roots = &all[..2 + rng.below(all.len() - 1)];
            let substitutions = (0..roots.len())
                .map(|at| {
                    let count = rng.below(5);
                    (0..count)
                        .map(|_| substitution(&mut rng, roots, at))
                        .collect()
                })
                .collect();
            let import = import(roots, substitutions);
            let absent: Vec<bool> = roots.iter().map(|_| rng.below(6) == 0).collect();
            for closure in [Closure::Absorbed, Closure::Addressed] {
                queries(&mut rng, &import, closure, &absent);
            }
        }
    }

    #[test]
    fn a_chain_is_walked_once_and_a_done_root_computes_no_exceptions() {
        let n = 512;
        let roots = roots(n);
        let chain = (0..n)
            .map(|at| match at {
                0 => Vec::new(),
                _ => vec![Substitution {
                    root: roots[at - 1],
                    producer: producer(at - 1),
                    addressed: None,
                }],
            })
            .collect();
        let import = import(&roots, chain);
        let mut marker = import.marker(Closure::Absorbed);
        let mut sink = Bitmap {
            bits: vec![false; n],
            absent: vec![false; n],
            marks: 0,
        };
        let none = || |_: &Substitution| true;
        import.mark_substituted(&mut marker, ValueId(n as u32 - 1), none, &mut sink);
        assert_eq!(sink.marks, n - 1, "the top's closure is the whole chain");
        for at in 0..n as u32 {
            let unreachable = || -> fn(&Substitution) -> bool { unreachable!("done") };
            import.mark_substituted(&mut marker, ValueId(at), unreachable, &mut sink);
        }
        assert_eq!(sink.marks, n - 1, "every step below a done root is done");
        assert!(sink.bits[..n - 1].iter().all(|bit| *bit) && !sink.bits[n - 1]);
    }

    #[test]
    fn an_unheld_exception_keeps_its_spine_open() {
        let roots = roots(3);
        let step = |at: usize| Substitution {
            root: roots[at],
            producer: producer(at),
            addressed: None,
        };
        let import = import(&roots, vec![Vec::new(), vec![step(0)], vec![step(1)]]);
        let mut marker = import.marker(Closure::Absorbed);
        let mut sink = Bitmap {
            bits: vec![false; 3],
            absent: vec![false; 3],
            marks: 0,
        };
        let without_0 = || |at: &Substitution| at.producer != producer(0);
        import.mark_substituted(&mut marker, ValueId(2), without_0, &mut sink);
        assert_eq!(sink.bits, [false, true, false]);
        let all = || |_: &Substitution| true;
        import.mark_substituted(&mut marker, ValueId(2), all, &mut sink);
        assert_eq!(
            sink.bits,
            [true, true, false],
            "a dirty root is walked again"
        );
    }

    /// An addressed read's root is not walked: the producers below it were not absorbed here.
    #[test]
    fn an_addressed_read_is_not_walked_into() {
        let roots = roots(3);
        let absorbed = Substitution {
            root: roots[0],
            producer: producer(0),
            addressed: None,
        };
        let addressed = Substitution {
            root: roots[1],
            producer: producer(1),
            addressed: Some(ObjectId(0)),
        };
        let import = import(&roots, vec![Vec::new(), vec![absorbed], vec![addressed]]);
        let all = || |_: &Substitution| true;
        for (closure, marked) in [
            (Closure::Absorbed, [false, false, false]),
            (Closure::Addressed, [false, true, false]),
        ] {
            let mut marker = import.marker(closure);
            let mut sink = Bitmap {
                bits: vec![false; 3],
                absent: vec![false; 3],
                marks: 0,
            };
            match closure {
                Closure::Absorbed => {
                    import.mark_substituted(&mut marker, ValueId(2), all, &mut sink)
                }
                Closure::Addressed => {
                    import.mark_addressed(&mut marker, ValueId(2), all, &mut sink)
                }
            }
            assert_eq!(sink.bits, marked, "{closure:?}");
            // A substitution the closure does not collect leaves its step clean, whatever it holds.
            let unreachable = || -> fn(&Substitution) -> bool { unreachable!("done") };
            match closure {
                Closure::Absorbed => {
                    import.mark_substituted(&mut marker, ValueId(2), unreachable, &mut sink)
                }
                Closure::Addressed => {
                    import.mark_addressed(&mut marker, ValueId(2), unreachable, &mut sink)
                }
            }
        }
    }

    /// A root left dirty is walked once per query, however many paths reach it.
    #[test]
    fn a_dirty_root_two_paths_reach_is_walked_once() {
        let roots = roots(6);
        let on = |at: usize| Substitution {
            root: roots[at],
            producer: producer(at),
            addressed: None,
        };
        // 5 reads 3 and 4, both read 2, and 2 reads 1 and 0, an exception nothing holds.
        let steps = vec![
            Vec::new(),
            Vec::new(),
            vec![on(0), on(1)],
            vec![on(2)],
            vec![on(2)],
            vec![on(3), on(4)],
        ];
        let import = import(&roots, steps);
        let mut marker = import.marker(Closure::Absorbed);
        let mut sink = Bitmap {
            bits: vec![false; 6],
            absent: vec![false; 6],
            marks: 0,
        };
        let without_0 = || |at: &Substitution| at.producer != producer(0);
        import.mark_substituted(&mut marker, ValueId(5), without_0, &mut sink);
        assert_eq!(sink.bits, [false, true, true, true, true, false]);
        assert_eq!(
            sink.marks, 5,
            "3, 2, 1 below it, then 4, 2; 2 is not walked twice"
        );
    }

    #[test]
    fn each_walk_has_its_own_epoch_and_the_last_one_starts_over() {
        let roots = roots(2);
        let import = import(&roots, vec![Vec::new(), Vec::new()]);
        let mut marker = import.marker(Closure::Absorbed);
        assert_eq!((marker.next_epoch(), marker.next_epoch()), (1, 2));
        marker.visit(Some(roots[1]), 2);
        marker.epoch = u32::MAX;
        assert_eq!(marker.next_epoch(), 1);
        assert!(
            marker.seen.iter().all(|seen| *seen == 0),
            "a wrapped epoch forgets every visit"
        );
    }
}
