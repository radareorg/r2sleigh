//! C code generation with pretty printing.
//!
//! This module generates readable C source code from the AST.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use crate::ast::RenderObservationId;
#[cfg(test)]
use crate::ast::stmt_has_render_observations;
use crate::ast::{BinaryOp, CExpr, CFunction, CStmt, CType, has_render_observations};

/// Threshold for detecting 64-bit negative values stored as unsigned.
/// Values above this are likely negative offsets (within ~65536 of u64::MAX).
/// This handles cases like stack offsets: 0xffffffffffffffb8 represents -72.
pub(crate) const LIKELY_NEGATIVE_THRESHOLD: u64 = 0xffffffffffff0000;

/// Above this, an integer literal reads better in hexadecimal.
///
/// Small numbers are counts, indices and sizes, and a reader wants those in
/// decimal. Anything larger is almost always a mask, a flag word, an address
/// or a magic value that was written in hex in the source and is only
/// recognisable that way: `0xdead` says what `57005` hides.
const HEX_LITERAL_THRESHOLD: u64 = 0x100;

/// What a whole expression is, where its kind says: a literal, a name
/// outside the function, or the function a call calls.
fn expr_role(expr: &CExpr, callee: bool) -> Option<CRole> {
    match expr {
        CExpr::IntLit(_) | CExpr::UIntLit(_) | CExpr::FloatLit(..) => Some(CRole::Number),
        CExpr::StringLit(_) | CExpr::CharLit(_) => Some(CRole::String),
        CExpr::Var(_) | CExpr::External { .. } if callee => Some(CRole::Function),
        CExpr::External { .. } | CExpr::DataObject { .. } => Some(CRole::External),
        _ => None,
    }
}

/// How a non-negative integer literal is spelled.
pub(crate) fn format_unsigned_literal(value: u64) -> String {
    if value >= HEX_LITERAL_THRESHOLD {
        format!("0x{value:x}")
    } else {
        value.to_string()
    }
}

/// Code generator configuration.
#[derive(Debug, Clone)]
pub struct CodeGenConfig {
    /// Indentation string (e.g., "    " or "\t").
    pub indent: String,
    /// Maximum line width before wrapping.
    pub max_line_width: usize,
    /// Whether to emit comments.
    pub emit_comments: bool,
    /// Whether to use C99 types (uint32_t vs unsigned int).
    pub use_c99_types: bool,
}

impl Default for CodeGenConfig {
    fn default() -> Self {
        Self {
            indent: "    ".to_string(),
            max_line_width: 100,
            emit_comments: true,
            use_c99_types: true,
        }
    }
}

/// Capability required to seal a marked emission tree: only the renderer, whose
/// writer states the instruction each marker was written for, constructs it.
pub(crate) struct ObservationSealAuthority(());

impl ObservationSealAuthority {
    pub(crate) fn staged() -> Self {
        Self(())
    }
}

/// Owned AST after every semantics-preserving emission rewrite has run.
///
/// Observation sealing must inspect this exact function. The emitter accepts
/// no raw `CFunction`, which prevents a private clone from being rewritten
/// after the seal has named a different tree's markers.
pub(crate) struct EmissionReadyFunction {
    function: CFunction,
    /// The instruction each observation marker stands for, once this tree is
    /// sealed.
    ///
    /// A sealed tree keeps its markers: they are where each statement came
    /// from, and the emitter reads them to say which instructions each line
    /// accounts for. Before the seal there is no table and a marker must not
    /// reach the emitter; after it, nothing may change what a marker names.
    locations: Option<Rc<ObservationLocations>>,
}

/// The instruction address each observation marker of one sealed tree names,
/// by the marker's dense index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ObservationLocations {
    at: Box<[Option<u64>]>,
    /// By marker: the frame extents its statement's accesses assume (D799); empty if none do.
    assumed: Box<[crate::ledger::AssumedExtents]>,
}

impl ObservationLocations {
    /// One entry per marker, by the marker's dense index.
    pub(crate) fn new(at: Vec<Option<u64>>) -> Self {
        Self {
            at: at.into_boxed_slice(),
            assumed: Box::default(),
        }
    }

    /// These markers, each with the frame extents its statement assumes.
    pub(crate) fn assuming(mut self, assumed: Vec<crate::ledger::AssumedExtents>) -> Self {
        self.assumed = assumed.into_boxed_slice();
        self
    }

    fn at(&self, id: RenderObservationId) -> Option<u64> {
        self.at.get(id.index() as usize).copied().flatten()
    }

    fn assumed(&self, id: RenderObservationId) -> crate::ledger::AssumedExtents {
        self.assumed
            .get(id.index() as usize)
            .copied()
            .unwrap_or_default()
    }
}

impl EmissionReadyFunction {
    pub(crate) fn set_aggregate_definitions(&mut self, aggregates: Vec<crate::ast::CAggregateDef>) {
        self.function.aggregates = aggregates;
    }

    pub(crate) fn set_bitvector_helpers(
        &mut self,
        helpers: Vec<crate::bitvector::BitVectorHelper>,
    ) {
        self.function.bitvector_helpers = helpers;
    }

    pub(crate) fn function(&self) -> &CFunction {
        assert!(
            self.locations.is_some() || !has_render_observations(&self.function),
            "marked C AST reached an emission/public boundary unsealed"
        );
        &self.function
    }

    /// Seal the markers, with the instruction each one names.
    pub(crate) fn seal_observation_markers(
        &mut self,
        _authority: &mut ObservationSealAuthority,
        locations: ObservationLocations,
    ) {
        self.locations = Some(Rc::new(locations));
    }

    /// The function as it leaves the decompiler, with no marker left in it.
    pub(crate) fn into_function(mut self) -> CFunction {
        assert!(
            self.locations.is_some() || !has_render_observations(&self.function),
            "marked C AST reached a public boundary unsealed"
        );
        crate::ast::discard_render_observations(&mut self.function);
        self.function
    }
}

/// Run all AST rewrites required solely by textual C emission.
/// Prepare one function for emission, consuming it.
///
/// The preparation rebuilds every statement it touches, so taking the tree by
/// reference meant cloning all of it and throwing the original away. Every
/// caller owns the function it hands over, so the tree is moved through instead
/// and the expressions inside it are never copied.
pub(crate) fn prepare_function_for_emission(mut func: CFunction) -> EmissionReadyFunction {
    // The unproven result's carrier keeps its name: the prelude declares it (D201).
    let ret = std::mem::replace(&mut func.ret_type, CType::Unknown);
    func.visit_types_mut(&mut spell_scalar_names);
    func.ret_type = ret;
    if crate::prelude::result_typedef(&func.ret_type).is_none() {
        spell_scalar_names(&mut func.ret_type);
    }
    for object in &mut func.extern_objects {
        if let Some(fact) = object.type_fact.as_mut() {
            spell_scalar_names(&mut fact.ty);
        }
    }
    EmissionReadyFunction {
        function: CFunction {
            body: prepare_stmt_sequence_for_emission(func.body),
            proof: func.proof,
            symbols: func.symbols,
            name: func.name,
            ret_type: func.ret_type,
            params: func.params,
            locals: func.locals,
            params_known: func.params_known,
            variadic: func.variadic,
            externs: func.externs,
            typedefs: func.typedefs,
            aggregates: func.aggregates,
            bitvector_helpers: func.bitvector_helpers,
            extern_objects: func.extern_objects,
            declaration_only: func.declaration_only,
        },
        locations: None,
    }
}

/// A name over an arithmetic type (`size_t`) as its target, since the unit declares no such
/// typedef; plain `char` is C's own and stays (D168).
fn spell_scalar_names(ty: &mut CType) {
    // An unproven result's carrier keeps its name wherever it is spelled: the prelude declares it.
    if crate::prelude::result_typedef(ty).is_some() {
        return;
    }
    match ty {
        CType::Typedef {
            name, ty: inner, ..
        } if name != "char"
            && matches!(
                inner.unaliased(),
                CType::Int { .. } | CType::Float(_) | CType::Bool
            ) =>
        {
            *ty = std::mem::replace(inner.as_mut(), CType::Unknown);
            spell_scalar_names(ty);
        }
        CType::Typedef { ty: inner, .. }
        | CType::Pointer(inner)
        | CType::Array(inner, _)
        | CType::Const(inner)
        | CType::UnprototypedFunction(inner) => spell_scalar_names(inner),
        CType::Function { ret, params } => {
            spell_scalar_names(ret);
            params.iter_mut().for_each(spell_scalar_names);
        }
        _ => {}
    }
}

/// What the emitter wrote for one function.
///
/// One emission, read two ways. The definition is what a reader is shown: the
/// function and the declarations it needs. The translation unit is that same
/// text below its prelude -- the headers and the helper definitions -- and is
/// what a compiler is handed. Lines and residual sites are counted in the unit,
/// so they name the text a consumer compiles.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Emission {
    definition: String,
    unit: String,
    lines: Vec<SourceLine>,
    residuals: Vec<ResidualSite>,
    signature: Option<String>,
    variables: Vec<crate::report::RenderedVariable>,
    links: Vec<crate::report::RenderedLink>,
    calls: Vec<crate::report::RenderedCall>,
    /// What each span of the definition is.
    roles: CRoles,
    /// What each span of the definition refers to in the program (D751).
    references: CReferences,
    /// Each line of the definition's nesting depth, as its indentation writes it (D568).
    depths: Vec<u8>,
    /// The definition's line, from 0, that holds the proof comment, where one is written.
    proof_line: Option<usize>,
    /// The bytes one level of indentation takes.
    indent: usize,
    /// The proof line's typed clauses, which its text was spelled from (D621).
    clauses: Option<crate::render::proof::ProofClauses>,
    /// Each break point of the definition, by line then offset, as it was written (D620).
    breaks: Vec<BreakPoint>,
}

/// A point a definition's line may break at without changing its bytes: after a binary operator,
/// after an argument comma, before `?` and `:`, after a comment's space, after a cast (D620).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakPoint {
    /// The definition's line, from 0.
    pub line: u32,
    /// The byte of that line the continuation starts at.
    pub offset: u32,
    /// The parentheses open at the point.
    pub depth: u16,
    /// After a cast, its place in a run of casts from 1; 0 at an operator or a space.
    pub cast: u16,
}

impl Emission {
    /// Each line of the definition's nesting depth: the indentation units it opens with.
    pub fn depths(&self) -> &[u8] {
        &self.depths
    }

    /// The bytes one level of [`Emission::depths`] indents a line by.
    pub const fn indent(&self) -> usize {
        self.indent
    }

    /// The definition's line, from 0, holding `/* r2dec proof: ... */`.
    pub const fn proof_line(&self) -> Option<usize> {
        self.proof_line
    }

    /// The proof line's typed clauses: what a typed reader counts where the text is not read; none
    /// where no body was rendered, such as an import stub's declaration (D833).
    pub const fn proof_clauses(&self) -> Option<&crate::render::proof::ProofClauses> {
        self.clauses.as_ref()
    }

    pub(crate) fn with_clauses(self, clauses: crate::render::proof::ProofClauses) -> Self {
        Self {
            clauses: Some(clauses),
            ..self
        }
    }

    /// Each line of the definition's instructions, ascending, past the unit's prelude: `O(lines)`.
    pub fn definition_addresses(&self) -> Vec<Vec<u64>> {
        let prelude = self.unit[..self.unit.len() - self.definition.len()]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count();
        let mut addresses = vec![Vec::new(); self.depths.len()];
        for line in &self.lines {
            let at = line.line.checked_sub(prelude + 1);
            if let Some(slot) = at.and_then(|at| addresses.get_mut(at)) {
                slot.clone_from(&line.addrs);
            }
        }
        addresses
    }

    /// Each line of the definition's lowest instruction, where it accounts for any: `O(lines)`.
    pub fn lowest_addresses(&self) -> Vec<Option<u64>> {
        (self.definition_addresses().iter())
            .map(|addresses| addresses.first().copied())
            .collect()
    }

    /// What each span of [`Emission::definition`] is.
    pub fn roles(&self) -> &[(std::ops::Range<usize>, CRole)] {
        &self.roles
    }

    /// Where each span of [`Emission::definition`] refers to, as the tree states it.
    pub fn references(&self) -> &[(std::ops::Range<usize>, CReference)] {
        &self.references
    }

    /// What each span of [`Emission::unit`] is: the definition's roles, past
    /// the prelude.
    pub fn unit_roles(&self) -> CRoles {
        let prelude = self.unit.len() - self.definition.len();
        self.roles
            .iter()
            .map(|(range, role)| (range.start + prelude..range.end + prelude, *role))
            .collect()
    }

    /// The function and what it declares, as a reader is shown it.
    pub fn definition(&self) -> &str {
        &self.definition
    }

    /// The definition as its own translation unit.
    pub fn unit(&self) -> &str {
        &self.unit
    }

    /// Each line of the unit that accounts for an instruction, in line order.
    pub fn lines(&self) -> &[SourceLine] {
        &self.lines
    }

    /// Every residual in the unit, in the order its site numbers run.
    pub fn residuals(&self) -> &[ResidualSite] {
        &self.residuals
    }

    /// The definition's header, as it is written, when the unit defines the
    /// function rather than stating why it does not.
    pub fn signature(&self) -> Option<&str> {
        self.signature.as_deref()
    }

    /// Every name the unit declares, as the text declares it.
    pub fn variables(&self) -> &[crate::report::RenderedVariable] {
        &self.variables
    }

    /// Every name outside the function the unit refers to, with where it
    /// resolves in the program.
    pub fn links(&self) -> &[crate::report::RenderedLink] {
        &self.links
    }

    /// Every call the unit spells, in the order the text writes them.
    pub fn calls(&self) -> &[crate::report::RenderedCall] {
        &self.calls
    }

    pub(crate) fn into_definition(self) -> String {
        self.definition
    }
}

/// What a span of the written C is, recorded where the emitter writes it:
/// the emitter knows it wrote a keyword or a literal, so nothing reads the
/// text back to guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CRole {
    Keyword,
    Type,
    Number,
    String,
    Comment,
    /// The function a call calls.
    Function,
    /// A name outside the function: a global, a data object, an import.
    External,
    /// A residual: a construct the rendering could not prove, which traps.
    Residual,
}

/// Spans of a text in a role, in the order they were written.
pub type CRoles = Vec<(std::ops::Range<usize>, CRole)>;

/// Where a name the body writes refers to in the program, as the tree states it (D751).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CReference {
    /// A function's entry, as the declaration of the resolved callee states it: an import's stub.
    Function(u64),
    /// The function being written, whose entry is the caller's to say.
    Itself,
    /// A program-scope data object, whose address is its identity.
    Object(u64),
    /// An import the program reaches only through the sealed slot binding it.
    Import { slot: u64 },
}

/// Spans of a text and what each refers to, in the order they were written.
pub type CReferences = Vec<(std::ops::Range<usize>, CReference)>;

/// One line of a translation unit and the instructions it accounts for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLine {
    /// One-based, in the unit.
    pub line: usize,
    /// Instruction start addresses, ascending.
    pub addrs: Vec<u64>,
}

/// One residual: a construct the rendering could not prove, written as a
/// call that traps, numbered where it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidualSite {
    /// The argument the call passes, counted from one in text order.
    pub site: u32,
    /// What the construct would have produced.
    pub ty: crate::prelude::ResidualType,
    /// Why the construct is unproven.
    pub cause: crate::prelude::ResidualCause,
    /// For a marked gap, the kind its marker names.
    pub gap: Option<crate::ast::GapKind>,
    /// One-based, in the unit.
    pub line: usize,
}

/// C code generator.
pub(crate) struct CodeGenerator<'c> {
    config: CodeGenConfig,
    output: String,
    indent_level: usize,
    /// What each marker in the tree being written names, when it was sealed.
    locations: Option<Rc<ObservationLocations>>,
    /// Instructions each line accounts for, by one-based line of `output`.
    lines: BTreeMap<usize, BTreeSet<u64>>,
    /// The line the next character of `output` goes on, as of `counted` bytes.
    line: usize,
    counted: usize,
    /// Residuals written so far, whose count numbers the next one.
    residuals: Vec<ResidualSite>,
    /// The header of the definition last written, as bytes of `output`.
    signature: Option<std::ops::Range<usize>>,
    /// The names of the function being written, so a reference can be spelled.
    symbols: crate::symbol::SymbolTable,
    /// Where emission is counted. Writing the C out is the largest phase of a
    /// decompile by measured time -- two thirds of it over dpkg-divert -- and
    /// before this it charged two units for the whole of it, so the meter said
    /// nothing about the phase it most needed to bound.
    work: Option<&'c dyn r2ssa::SsaWorkControl>,
    /// Set once the work control stops the run; emission then unwinds without
    /// writing more, and the caller's poll reports the stop with the partial.
    stopped: bool,
    /// What each span of `output` is, as it was written.
    roles: CRoles,
    /// What each span of `output` refers to, as it was written.
    references: CReferences,
    /// The entry each function the definition declares is reached at, where its calls enter one:
    /// C's scope for the names it calls.
    declared: BTreeMap<String, Option<CReference>>,
    /// Set while a call's callee is written, so its name is the function.
    callee: bool,
    /// Set while a literal is written under a cast wider than 64 bits, where a negative spelling
    /// would sign-extend past the literal's own 64 bits.
    wide_literal: bool,
    /// Each line's depth, by one-based line of `output`, as `emit_indent` writes it.
    depths: Vec<u8>,
    /// The one-based line of `output` the proof comment is written on.
    proof_line: Option<usize>,
    /// Each break point as a byte of `output`, the parentheses open there and its cast index.
    breaks: Vec<(usize, u16, u16)>,
    /// The parentheses open where the next byte is written.
    nesting: u16,
    /// The casts written just before the next one, which continues their run.
    casts: u16,
    /// By the byte a statement's text begins at: the frame extents its line's marker names (D799).
    assumed: BTreeMap<usize, crate::ledger::AssumedExtents>,
}

impl<'c> CodeGenerator<'c> {
    /// Create a new code generator.
    pub(crate) fn new(config: CodeGenConfig) -> Self {
        Self {
            config,
            output: String::new(),
            indent_level: 0,
            locations: None,
            lines: BTreeMap::new(),
            line: 1,
            counted: 0,
            residuals: Vec::new(),
            signature: None,
            symbols: crate::symbol::SymbolTable::new(),
            work: None,
            stopped: false,
            roles: Vec::new(),
            references: Vec::new(),
            declared: BTreeMap::new(),
            callee: false,
            wide_literal: false,
            depths: Vec::new(),
            proof_line: None,
            breaks: Vec::new(),
            nesting: 0,
            casts: 0,
            assumed: BTreeMap::new(),
        }
    }

    /// A line may break at the next byte written.
    fn may_break(&mut self) {
        self.breaks.push((self.output.len(), self.nesting, 0));
    }

    /// A comment's text, breaking after each space: C17 6.4.9 lexes the comment as one token, and
    /// a line break inside it is white space. `O(text)`.
    fn emit_comment_breaking(&mut self, text: &str) {
        for word in escape_comment_text(text).split_inclusive(' ') {
            self.output.push_str(word);
            if word.ends_with(' ') {
                self.may_break();
            }
        }
    }

    /// `(`, which a break inside sits one level under.
    fn open(&mut self, paren: char) {
        self.output.push(paren);
        self.nesting = self.nesting.saturating_add(1);
    }

    fn close(&mut self, paren: char) {
        self.output.push(paren);
        self.nesting = self.nesting.saturating_sub(1);
    }

    /// Write `text` in `role`.
    fn token(&mut self, role: CRole, text: &str) {
        let start = self.output.len();
        self.output.push_str(text);
        self.roles.push((start..self.output.len(), role));
    }

    /// Write `name`, which refers to `reference` where the tree states one.
    fn name(&mut self, name: &str, reference: Option<CReference>) {
        let start = self.output.len();
        self.output.push_str(name);
        if let Some(reference) = reference {
            self.references.push((start..self.output.len(), reference));
        }
    }

    /// What an external name refers to: the function itself where the tree says so, else its
    /// declaration's entry or sealed import slot.
    fn function_reference(
        &self,
        name: &str,
        kind: crate::symbol::ExternalKind,
    ) -> Option<CReference> {
        match kind {
            crate::symbol::ExternalKind::Itself => Some(CReference::Itself),
            _ => self.declared.get(name).copied().flatten(),
        }
    }

    /// Say that what was written since `start` is in `role`.
    fn mark(&mut self, role: CRole, start: usize) {
        if self.output.len() > start {
            self.roles.push((start..self.output.len(), role));
        }
    }

    /// The line the next character written goes on.
    ///
    /// Counted forward from where the last question left off, so asking once
    /// per node costs one pass over the text in all.
    fn current_line(&mut self) -> usize {
        let fresh = &self.output.as_bytes()[self.counted.min(self.output.len())..];
        self.line += fresh.iter().filter(|byte| **byte == b'\n').count();
        self.counted = self.output.len();
        self.line
    }

    /// Say that the line being written accounts for these markers' instructions.
    fn note_observations(&mut self, ids: &[RenderObservationId]) {
        let Some(locations) = self.locations.clone() else {
            return;
        };
        let assumed = (ids.iter().map(|id| locations.assumed(*id)))
            .fold(crate::ledger::AssumedExtents::default(), |all, one| {
                all.union(one)
            });
        if !assumed.is_empty() {
            // A node and its first child are noted before either writes: both stand at one offset.
            let at = self.assumed.entry(self.output.len()).or_default();
            *at = at.union(assumed);
        }
        let addrs = ids
            .iter()
            .filter_map(|id| locations.at(*id))
            .collect::<Vec<_>>();
        if addrs.is_empty() {
            return;
        }
        let line = self.current_line();
        self.lines.entry(line).or_default().extend(addrs);
    }

    /// End each line holding a statement that assumes a frame extent with its marker, and move
    /// every recorded offset past what went in before it: one pass, `O(bytes + spans)`.
    fn settle_assumed(&mut self) {
        let mut lines = BTreeMap::<usize, crate::ledger::AssumedExtents>::new();
        let assumed = std::mem::take(&mut self.assumed);
        let (ends, _) = line_ends(&self.output, assumed.keys().copied());
        for (end, (_, assumed)) in ends.into_iter().zip(assumed) {
            let line = lines.entry(end).or_default();
            *line = line.union(assumed);
        }
        let (mut marked, mut from) = (String::with_capacity(self.output.len()), 0);
        let (mut ends, mut before) = (Vec::new(), vec![0]);
        let (mut comments, mut breaks) = (Vec::new(), Vec::new());
        for (end, assumed) in lines {
            let text = format!(" /* {} */", escape_comment_text(&assumed.to_string()));
            marked.push_str(&self.output[from..end]);
            let start = marked.len();
            marked.push_str(&text);
            comments.push((start + 1..marked.len(), CRole::Comment));
            // A break after each space, as `emit_comment_breaking` writes a comment's (D620).
            breaks.extend(text.match_indices(' ').map(|(n, _)| (start + n + 1, 0, 0)));
            ends.push(end);
            from = end;
            before.push(marked.len() - end);
        }
        marked.push_str(&self.output[from..]);
        self.output = marked;
        let shift = |byte: usize| byte + before[ends.partition_point(|end| *end < byte)];
        for span in (self.roles.iter_mut().map(|(span, _)| span))
            .chain(self.references.iter_mut().map(|(span, _)| span))
        {
            *span = shift(span.start)..shift(span.end);
        }
        for (byte, _, _) in &mut self.breaks {
            *byte = shift(*byte);
        }
        self.counted = shift(self.counted);
        self.roles = merged(std::mem::take(&mut self.roles), comments, |(span, _)| {
            span.end
        });
        self.breaks = merged(std::mem::take(&mut self.breaks), breaks, |(byte, _, _)| {
            *byte
        });
    }

    /// Write a residual call: its helper, the next site number, then what a refused call passes.
    fn emit_residual(
        &mut self,
        ty: crate::prelude::ResidualType,
        cause: crate::prelude::ResidualCause,
        gap: Option<&crate::ast::GapKind>,
        passed: &[CExpr],
    ) {
        let site = u32::try_from(self.residuals.len() + 1).unwrap_or(u32::MAX);
        let line = self.current_line();
        self.residuals.push(ResidualSite {
            site,
            ty,
            cause,
            gap: gap.cloned(),
            line,
        });
        let start = self.output.len();
        self.output
            .push_str(&crate::prelude::Helper::Residual(ty).name());
        self.output.push_str(&format!("({site}"));
        if passed.is_empty() {
            self.output.push(')');
            self.mark(CRole::Residual, start);
            return;
        }
        self.mark(CRole::Residual, start);
        for argument in passed {
            self.output.push_str(", ");
            self.may_break();
            self.emit_expr(argument, 0);
        }
        self.output.push(')');
    }

    /// Emit a function as a translation unit, with where each line came from.
    pub(crate) fn emit(&mut self, ready: &EmissionReadyFunction, pointer_bits: u32) -> Emission {
        self.locations.clone_from(&ready.locations);
        let definition = self.generate_function(ready);
        let signature = self
            .signature
            .take()
            .and_then(|range| definition.get(range))
            .map(str::to_owned);
        let func = ready.function();
        let defines = func.declaration_only.is_none();
        let mut prelude = String::new();
        for include in crate::prelude::INCLUDES {
            prelude.push_str(include);
            prelude.push('\n');
        }
        prelude.push('\n');
        // Each unproven result's carrier typedef the header, the externs and the helpers spell (D201).
        let mut typedefs = std::collections::BTreeSet::new();
        func.visit_types(&mut |ty| crate::prelude::typedefs_within(ty, &mut typedefs));
        for typedef in typedefs {
            prelude.push_str(&typedef);
            prelude.push('\n');
        }
        if defines {
            for helper in crate::prelude::helpers_called(func) {
                prelude.push_str(&helper.definition());
                prelude.push('\n');
            }
        }
        let offset = prelude.bytes().filter(|byte| *byte == b'\n').count();
        let lines = std::mem::take(&mut self.lines)
            .into_iter()
            .map(|(line, addrs)| SourceLine {
                line: line + offset,
                addrs: addrs.into_iter().collect(),
            })
            .collect();
        let residuals = std::mem::take(&mut self.residuals)
            .into_iter()
            .map(|residual| ResidualSite {
                line: residual.line + offset,
                ..residual
            })
            .collect();
        prelude.push_str(&definition);
        let mut depths = std::mem::take(&mut self.depths);
        depths.resize(definition.lines().count(), 0);
        Emission {
            depths,
            proof_line: self.proof_line.take().map(|line| line - 1),
            indent: self.config.indent.len(),
            unit: prelude,
            lines,
            residuals,
            signature,
            variables: crate::report::variables(func),
            links: crate::report::links(func, pointer_bits),
            calls: crate::report::calls(func),
            roles: std::mem::take(&mut self.roles),
            references: std::mem::take(&mut self.references),
            breaks: break_points(&definition, &std::mem::take(&mut self.breaks)),
            definition,
            clauses: None,
        }
    }

    /// One unit for one emitted node, and false once the run is stopped.
    fn charge(&mut self) -> bool {
        if self.stopped {
            return false;
        }
        if let Some(work) = self.work
            && work.poll().is_err()
        {
            self.stopped = true;
            return false;
        }
        true
    }

    /// Declare the named types this rendering spells.
    ///
    /// A pointer to an undeclared tag is legal C; a pointer to an undeclared
    /// typedef name is not, so a rendering that writes `UInt16 *p` has to say
    /// what `UInt16` is. These precede the aggregates: a typedef may name a tag
    /// defined below it, and a member may be declared at a typedef name.
    fn emit_typedef_declarations(&mut self, func: &CFunction) {
        for typedef in &func.typedefs {
            self.output.push_str("typedef ");
            match &typedef.spelling {
                Some(spelling) => {
                    self.output.push_str(spelling);
                    self.output.push(' ');
                    self.output.push_str(&typedef.name);
                }
                None => self.output.push_str(&r2types::c_object_declaration(
                    &typedef.target,
                    &typedef.name,
                )),
            }
            self.output.push_str(";\n");
        }
        if !func.typedefs.is_empty() {
            self.output.push('\n');
        }
    }

    /// Each struct and union the rendering spells, laid out or incomplete, in the order given.
    fn emit_aggregate_definitions(&mut self, func: &CFunction) {
        for aggregate in &func.aggregates {
            let keyword = ["struct", "union"][usize::from(aggregate.is_union)];
            let laid_out = !aggregate.members.is_empty();
            let (head, alias) = match &aggregate.name {
                name @ r2ssa::AggregateName::Tag(_) => (name.spelled(keyword), String::new()),
                r2ssa::AggregateName::Typedef(name) if laid_out => {
                    (format!("typedef {keyword}"), format!(" {name}"))
                }
                r2ssa::AggregateName::Typedef(name) => {
                    let tag = crate::prelude::incomplete_tag(name);
                    (format!("typedef {keyword} {tag}"), format!(" {name}"))
                }
            };
            self.output.push_str(&head);
            if laid_out {
                self.emit_members(&aggregate.members);
            }
            self.output.push_str(&alias);
            self.output.push_str(";\n");
        }
        if !func.aggregates.is_empty() {
            self.output.push('\n');
        }
    }

    fn emit_members(&mut self, members: &[(CType, String)]) {
        self.output.push_str(" {\n");
        for (ty, name) in members {
            self.output.push_str(&self.config.indent);
            self.output
                .push_str(&r2types::c_object_declaration(ty, name));
            self.output.push_str(";\n");
        }
        self.output.push('}');
    }

    /// Generate code for a function.
    pub(crate) fn generate_function(&mut self, ready: &EmissionReadyFunction) -> String {
        let func = ready.function();
        self.symbols = func.symbols.borrow().clone();
        self.output.clear();
        self.line = 1;
        self.counted = 0;
        self.lines.clear();
        self.residuals.clear();
        self.signature = None;
        self.roles.clear();
        self.references.clear();
        self.declared = (func.externs.iter())
            .map(|declaration| {
                let reference = match declaration.address {
                    Some(crate::ast::CalleeAddress::Entry(entry)) => {
                        Some(CReference::Function(entry))
                    }
                    Some(crate::ast::CalleeAddress::Slot(slot)) => {
                        Some(CReference::Import { slot })
                    }
                    Some(crate::ast::CalleeAddress::Indirect(_)) | None => None,
                };
                (declaration.name.clone(), reference)
            })
            .collect();
        self.depths.clear();
        self.proof_line = None;
        self.breaks.clear();
        self.nesting = 0;

        // A declared address defines nothing: the reason stands where the body
        // would, and the declarations say what the address resolves to.
        if let Some(reason) = &func.declaration_only {
            self.output.push_str("/* ");
            self.output.push_str(reason);
            self.output.push_str(" */\n");
            // What the proof note says about a function nothing defines still
            // stands, and a comment is all it can be.
            if let Some(proof) = &func.proof {
                self.output.push_str("/* ");
                self.emit_comment_text(proof);
                self.output.push_str(" */\n");
            }
            for stmt in &func.body {
                if let CStmt::Comment(text) = stmt.unobserved() {
                    self.output.push_str("/* ");
                    self.emit_comment_text(text);
                    self.output.push_str(" */\n");
                }
            }
            self.emit_typedef_declarations(func);
            self.emit_extern_declarations(func, true);
            return self.output.clone();
        }

        self.emit_typedef_declarations(func);

        // A value of an aggregate needs that aggregate defined; a pointer to one
        // does not. Only what the rendering actually declares is defined here.
        self.emit_aggregate_definitions(func);

        // What the body calls on a carrier wider than any C integer, so the
        // rendering compiles on its own.
        for helper in &func.bitvector_helpers {
            self.output.push_str(&helper.definition());
            self.output.push('\n');
        }

        // Function signature
        let header = self.output.len();
        self.emit_type(&func.ret_type);
        self.output.push(' ');
        self.output.push_str(&func.name);
        self.output.push('(');

        for (i, param) in func.params.iter().enumerate() {
            if i > 0 {
                self.output.push_str(", ");
            }
            self.emit_named_declaration(&param.ty, param.name);
        }

        if func.params.is_empty() {
            // `void` only where the empty list was recovered and no tail follows: else unspecified,
            // never a claim the function takes no arguments.
            if func.params_known && !func.variadic {
                self.output.push_str("void");
            }
        } else if func.variadic {
            self.output.push_str(", ...");
        }

        self.output.push(')');
        self.signature = Some(header..self.output.len());
        self.output.push_str("\n{\n");
        self.indent_level += 1;

        // Declarations for what this function calls.
        //
        // Inside the body rather than above it. A block-scope declaration of an
        // external function is ordinary C and still has external linkage, and
        // it keeps the rendering self-contained: the text of one function is
        // the whole translation unit anything needs to compile it, which is not
        // true of a prototype the reader has to be handed separately.
        self.emit_extern_declarations(func, false);

        // Local variable declarations
        for local in &func.locals {
            self.emit_indent();
            if let Some(align) = local.align {
                self.output.push_str(&format!("_Alignas({align}) "));
            }
            let name = self.symbols.name(local.name).to_owned();
            self.emit_object_declaration(&local.ty, &name);
            self.output.push_str(";\n");
        }

        if !func.locals.is_empty() {
            self.output.push('\n');
        }

        // Function body
        if let Some(proof) = &func.proof {
            self.emit_proof(proof);
        }
        self.emit_stmt_sequence(&func.body);
        self.settle_assumed();

        self.indent_level -= 1;
        self.output.push_str("}\n");

        self.output.clone()
    }

    /// The prototypes and data objects this rendering needs to stand alone.
    ///
    /// At file scope the storage class is spelled, because there is no
    /// definition beside it to say what the name is.
    fn emit_extern_declarations(&mut self, func: &CFunction, file_scope: bool) {
        for declaration in &func.externs {
            self.emit_indent();
            if file_scope {
                self.output.push_str("extern ");
            }
            if declaration.noreturn {
                self.output.push_str("__attribute__((noreturn)) ");
            }
            self.emit_type(&declaration.ret_type);
            self.output.push(' ');
            self.output.push_str(&declaration.name);
            self.output.push('(');
            match &declaration.params {
                // C has no spelling for a function whose whole parameter list
                // is an ellipsis, so a variadic callee with no named
                // parameters is declared with an unspecified list instead: it
                // accepts the arguments the call passes, which is the point,
                // and asserts nothing else.
                Some(params) if params.is_empty() => {
                    self.output
                        .push_str(if declaration.variadic { "" } else { "void" });
                }
                Some(params) => {
                    for (index, param) in params.iter().enumerate() {
                        if index > 0 {
                            self.output.push_str(", ");
                        }
                        self.emit_type(param);
                    }
                    if declaration.variadic {
                        self.output.push_str(", ...");
                    }
                }
                None => {}
            }
            self.output.push_str(");\n");
        }
        // A name already declared as a function is not also a data object. The
        // two declarations are a redefinition and the translation unit is
        // rejected: `__cxa_finalize` arrives as both a callee this function
        // calls and an address the relocation names.
        let declared_functions: std::collections::BTreeSet<&str> = func
            .externs
            .iter()
            .map(|declaration| declaration.name.as_str())
            .collect();
        for object in &func.extern_objects {
            if declared_functions.contains(object.name.as_str()) {
                continue;
            }
            // The address the name stands for is the link map's to carry,
            // beside the text: a tool resolving the object reads it there.
            self.emit_indent();
            self.output.push_str("extern ");
            if let Some(type_fact) = &object.type_fact {
                self.emit_object_declaration(&type_fact.ty, &object.name);
            } else {
                self.output.push_str("char ");
                self.output.push_str(&object.name);
                self.output.push_str("[]");
            }
            self.output.push_str(";\n");
        }
        // The blank line separates the declarations from the definition that follows; a declaration alone has nothing after it.
        if !file_scope && (!func.externs.is_empty() || !func.extern_objects.is_empty()) {
            self.output.push('\n');
        }
    }

    /// Emit a statement.
    fn emit_stmt(&mut self, stmt: &CStmt) {
        if !self.charge() {
            return;
        }
        // An empty statement writes no line, so it accounts for none.
        if !matches!(stmt.unobserved(), CStmt::Empty) {
            self.note_observations(&stmt.observation_ids());
        }
        let stmt = stmt.unobserved();
        match stmt {
            CStmt::Empty => {}
            CStmt::Expr(expr) => {
                self.emit_indent();
                self.emit_expr(expr, 0);
                self.output.push_str(";\n");
            }
            CStmt::Decl { ty, name, init } => {
                self.emit_indent();
                self.emit_named_declaration(ty, *name);
                if let Some(init_expr) = init {
                    self.output.push_str(" = ");
                    self.emit_expr(init_expr, 0);
                }
                self.output.push_str(";\n");
            }
            CStmt::Block(stmts) => {
                self.emit_indent();
                self.output.push_str("{\n");
                self.indent_level += 1;
                self.emit_stmt_sequence(stmts);
                self.indent_level -= 1;
                self.emit_indent();
                self.output.push_str("}\n");
            }
            CStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                self.emit_indent();
                self.token(CRole::Keyword, "if");
                self.output.push_str(" (");
                self.emit_expr(cond, 0);
                self.output.push_str(") ");
                self.emit_stmt_body(then_body);

                if let Some(else_stmt) = else_body {
                    // Check if else body is another if (else-if chain)
                    if matches!(else_stmt.unobserved(), CStmt::If { .. }) {
                        self.output.push(' ');
                        self.token(CRole::Keyword, "else");
                        self.output.push(' ');
                        self.emit_stmt_inline(else_stmt);
                    } else {
                        self.output.push(' ');
                        self.token(CRole::Keyword, "else");
                        self.output.push(' ');
                        self.emit_stmt_body(else_stmt);
                    }
                }
                self.output.push('\n');
            }
            CStmt::While { cond, body } => {
                self.emit_indent();
                self.token(CRole::Keyword, "while");
                self.output.push_str(" (");
                self.emit_expr(cond, 0);
                self.output.push_str(") ");
                self.emit_stmt_body(body);
                self.output.push('\n');
            }
            CStmt::DoWhile { body, cond } => {
                self.emit_indent();
                self.token(CRole::Keyword, "do");
                self.output.push(' ');
                self.emit_stmt_body(body);
                self.output.push(' ');
                self.token(CRole::Keyword, "while");
                self.output.push_str(" (");
                self.emit_expr(cond, 0);
                self.output.push_str(");\n");
            }
            CStmt::For {
                init,
                cond,
                update,
                body,
            } => {
                self.emit_indent();
                self.token(CRole::Keyword, "for");
                self.output.push_str(" (");

                if let Some(init_stmt) = init {
                    self.emit_stmt_inline(init_stmt);
                }
                self.output.push_str("; ");

                if let Some(cond_expr) = cond {
                    self.emit_expr(cond_expr, 0);
                }
                self.output.push_str("; ");

                if let Some(update_expr) = update {
                    self.emit_expr(update_expr, 0);
                }
                self.output.push_str(") ");
                self.emit_stmt_body(body);
                self.output.push('\n');
            }
            CStmt::Switch {
                expr,
                cases,
                default,
            } => {
                self.emit_indent();
                self.token(CRole::Keyword, "switch");
                self.output.push_str(" (");
                self.emit_expr(expr, 0);
                self.output.push_str(") {\n");

                for case in cases {
                    self.emit_indent();
                    self.token(CRole::Keyword, "case");
                    self.output.push(' ');
                    self.emit_expr(&case.value, 0);
                    // A chained case's line stands for its test's branch (D474).
                    let test = case.test.as_ref().map(CExpr::observation_ids);
                    self.note_observations(&test.unwrap_or_default());
                    self.output.push_str(":\n");
                    self.indent_level += 1;
                    self.emit_stmt_sequence(&case.body);
                    self.indent_level -= 1;
                }

                if let Some(default_stmts) = default {
                    self.emit_indent();
                    self.token(CRole::Keyword, "default");
                    self.output.push_str(":\n");
                    self.indent_level += 1;
                    self.emit_stmt_sequence(default_stmts);
                    self.indent_level -= 1;
                }
                // C has no label at the end of a compound statement, so an
                // arm that renders nothing leaves the switch explicitly.
                if self.output.ends_with(":\n") {
                    self.indent_level += 1;
                    self.emit_indent();
                    self.token(CRole::Keyword, "break");
                    self.output.push_str(";\n");
                    self.indent_level -= 1;
                }

                self.emit_indent();
                self.output.push_str("}\n");
            }
            CStmt::Return(val) => {
                self.emit_indent();
                self.token(CRole::Keyword, "return");
                if let Some(expr) = val {
                    self.output.push(' ');
                    self.emit_expr(expr, 0);
                }
                self.output.push_str(";\n");
            }
            CStmt::Break => {
                self.emit_indent();
                self.token(CRole::Keyword, "break");
                self.output.push_str(";\n");
            }
            CStmt::Continue => {
                self.emit_indent();
                self.token(CRole::Keyword, "continue");
                self.output.push_str(";\n");
            }
            CStmt::Goto(label) => {
                self.emit_indent();
                self.token(CRole::Keyword, "goto");
                self.output.push(' ');
                self.output.push_str(label);
                self.output.push_str(";\n");
            }
            CStmt::Label(label) => {
                // Labels are not indented.
                //
                // The empty statement is written down rather than left to what
                // follows. A label labels a statement, and a declaration is not
                // one before C23, so a label landing on a declaration is
                // rejected by a strict compile. Saying `;` makes the label's
                // statement explicit wherever it lands.
                self.output.push_str(label);
                self.output.push_str(": ;\n");
            }
            CStmt::Comment(text) => {
                if self.config.emit_comments {
                    self.emit_indent();
                    let start = self.output.len();
                    self.output.push_str("/* ");
                    self.emit_comment_breaking(text);
                    self.output.push_str(" */");
                    self.mark(CRole::Comment, start);
                    self.output.push('\n');
                }
            }
            CStmt::Gap(marker) => {
                // A gap is always written, whatever the comment configuration
                // says: it is the record that this cell is unproven, and a
                // rendering that dropped it would claim more than was proven.
                // What it stands for is not computed, so running it traps
                // rather than going on as if the work were done.
                self.emit_indent();
                self.emit_residual(
                    crate::prelude::ResidualType::Void,
                    crate::prelude::ResidualCause::Gap,
                    Some(&marker.kind),
                    &marker.passed,
                );
                self.output.push_str("; ");
                let start = self.output.len();
                self.output.push_str("/* ");
                self.emit_comment_breaking(&marker.to_string());
                self.output.push_str(" */");
                self.mark(CRole::Comment, start);
                self.output.push('\n');
            }
            CStmt::Observed { .. } => unreachable!("unobserved statement expected"),
        }
    }

    /// Emit a straight-line sequence, coalescing adjacent scalar self-updates.
    /// The proof line, written as the body's first comment and recorded as the proof's line.
    fn emit_proof(&mut self, proof: &str) {
        let (line, before) = (self.current_line(), self.output.len());
        self.emit_stmt(&CStmt::comment(proof));
        if self.output.len() > before {
            self.proof_line = Some(line);
        }
    }

    fn emit_stmt_sequence(&mut self, stmts: &[CStmt]) {
        for stmt in stmts {
            self.emit_stmt(stmt);
        }
    }

    /// Emit a statement body (handles braces for single statements).
    fn emit_stmt_body(&mut self, stmt: &CStmt) {
        match stmt.unobserved() {
            CStmt::Block(stmts) => {
                self.note_observations(&stmt.observation_ids());
                self.output.push_str("{\n");
                self.indent_level += 1;
                self.emit_stmt_sequence(stmts);
                self.indent_level -= 1;
                self.emit_indent();
                self.output.push('}');
            }
            // A lone arm keeps its markers: its line accounts for them, as any statement's does.
            _ => {
                self.output.push_str("{\n");
                self.indent_level += 1;
                self.emit_stmt(stmt);
                self.indent_level -= 1;
                self.emit_indent();
                self.output.push('}');
            }
        }
    }

    /// Emit a statement inline (no newline, for for-loop init).
    fn emit_stmt_inline(&mut self, stmt: &CStmt) {
        self.note_observations(&stmt.observation_ids());
        let stmt = stmt.unobserved();
        match stmt {
            CStmt::Expr(expr) => {
                self.emit_expr(expr, 0);
            }
            CStmt::Decl { ty, name, init } => {
                self.emit_named_declaration(ty, *name);
                if let Some(init_expr) = init {
                    self.output.push_str(" = ");
                    self.emit_expr(init_expr, 0);
                }
            }
            CStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                self.output.push_str("if (");
                self.emit_expr(cond, 0);
                self.output.push_str(") ");
                self.emit_stmt_body(then_body);
                if let Some(else_stmt) = else_body {
                    self.output.push(' ');
                    self.token(CRole::Keyword, "else");
                    self.output.push(' ');
                    if matches!(else_stmt.unobserved(), CStmt::If { .. }) {
                        self.emit_stmt_inline(else_stmt);
                    } else {
                        self.emit_stmt_body(else_stmt);
                    }
                }
            }
            _ => {}
        }
    }

    /// An unsigned literal: one near the top of its 64 bits reads as the negative offset it is,
    /// except under a cast wider than 64 bits, where a negative spelling would sign-extend.
    fn emit_unsigned(&mut self, val: u64) {
        let wide = std::mem::take(&mut self.wide_literal);
        if val > LIKELY_NEGATIVE_THRESHOLD && wide {
            self.output.push_str(&format!("0x{val:x}ULL"));
        } else if val > LIKELY_NEGATIVE_THRESHOLD {
            let neg = (!val).wrapping_add(1);
            self.output.push_str(&format!("-0x{:x}", neg));
        } else {
            self.output
                .push_str(&format!("{}U", format_unsigned_literal(val)));
        }
    }

    /// `(ty)inner`; a literal under a cast wider than 64 bits keeps its unsigned spelling.
    fn emit_cast(&mut self, ty: &CType, inner: &CExpr, my_prec: u8) {
        self.output.push('(');
        self.emit_type(ty);
        self.output.push(')');
        // After a cast the line may break, ranked after every operator (D620).
        let index = self.casts.saturating_add(1);
        self.breaks.push((self.output.len(), self.nesting, index));
        self.casts = match inner.unobserved() {
            CExpr::Cast { .. } => index,
            _ => 0,
        };
        self.wide_literal = matches!(ty, CType::Int { bits, .. } if *bits > 64)
            && matches!(inner.unobserved(), CExpr::UIntLit(_));
        self.emit_expr(inner, my_prec);
        self.wide_literal = false;
    }

    /// Emit an expression with parent precedence for parenthesization.
    fn emit_expr(&mut self, expr: &CExpr, parent_prec: u8) {
        if !self.charge() {
            return;
        }
        self.note_observations(&expr.observation_ids());
        let expr = expr.unobserved();
        let my_prec = expr.precedence();
        let need_parens = my_prec < parent_prec;

        if need_parens {
            self.open('(');
        }
        let role = expr_role(expr, std::mem::take(&mut self.callee));
        let start = self.output.len();

        match expr {
            CExpr::IntLit(val) => {
                let rendered = match u64::try_from(*val) {
                    Ok(magnitude) => format_unsigned_literal(magnitude),
                    Err(_) => val.to_string(),
                };
                self.output.push_str(&rendered);
            }
            CExpr::UIntLit(val) => self.emit_unsigned(*val),
            // The shortest spelling that reads back to the same value; a
            // `float` literal carries its suffix so it is not a double.
            CExpr::FloatLit(val, 32) => {
                self.output.push_str(&format!("{:?}f", *val as f32));
            }
            CExpr::FloatLit(val, _) => {
                self.output.push_str(&format!("{:?}", val));
            }
            CExpr::StringLit(s) => {
                self.output.push('"');
                for c in s.chars() {
                    match c {
                        '\n' => self.output.push_str("\\n"),
                        '\r' => self.output.push_str("\\r"),
                        '\t' => self.output.push_str("\\t"),
                        '\\' => self.output.push_str("\\\\"),
                        '"' => self.output.push_str("\\\""),
                        c if c.is_ascii_graphic() || c == ' ' => self.output.push(c),
                        c => self.output.push_str(&format!("\\x{:02x}", c as u32)),
                    }
                }
                self.output.push('"');
            }
            CExpr::CharLit(c) => {
                self.output.push('\'');
                match c {
                    '\n' => self.output.push_str("\\n"),
                    '\r' => self.output.push_str("\\r"),
                    '\t' => self.output.push_str("\\t"),
                    '\\' => self.output.push_str("\\\\"),
                    '\'' => self.output.push_str("\\'"),
                    c if c.is_ascii_graphic() || *c == ' ' => self.output.push(*c),
                    c => self.output.push_str(&format!("\\x{:02x}", *c as u32)),
                }
                self.output.push('\'');
            }
            CExpr::Var(id) => {
                self.output.push_str(self.symbols.name(*id));
            }
            // The kind is what makes the name allowed, not how it prints.
            CExpr::External { name, kind } => {
                let reference = self.function_reference(name, *kind);
                self.name(name, reference);
            }
            CExpr::DataObject { name, address } => {
                self.name(name, Some(CReference::Object(*address)));
            }
            CExpr::Unary { op, operand } => {
                if op.is_postfix() {
                    self.emit_expr(operand, my_prec);
                    self.output.push_str(op.as_str());
                } else {
                    self.output.push_str(op.as_str());
                    self.emit_expr(operand, my_prec);
                }
            }
            CExpr::Binary { op, left, right } => {
                if let Some((render_op, magnitude)) = additive_negative_rhs_rewrite(*op, right) {
                    self.emit_expr(left, my_prec);
                    self.output.push(' ');
                    self.output.push_str(render_op.as_str());
                    self.output.push(' ');
                    self.may_break();
                    self.emit_positive_literal_magnitude(magnitude);
                } else if let Some((render_op, positive_rhs)) =
                    additive_negative_product_rhs_rewrite(*op, right)
                {
                    self.emit_expr(left, my_prec);
                    self.output.push(' ');
                    self.output.push_str(render_op.as_str());
                    self.output.push(' ');
                    self.may_break();
                    self.emit_expr(&positive_rhs, my_prec + 1);
                } else {
                    self.emit_expr(left, operand_precedence_floor(*op, left, my_prec));
                    self.output.push(' ');
                    self.output.push_str(op.as_str());
                    self.output.push(' ');
                    self.may_break();
                    // Right associativity for assignment operators
                    let right_prec = if matches!(
                        op,
                        BinaryOp::Assign
                            | BinaryOp::AddAssign
                            | BinaryOp::SubAssign
                            | BinaryOp::MulAssign
                            | BinaryOp::DivAssign
                            | BinaryOp::ModAssign
                            | BinaryOp::BitAndAssign
                            | BinaryOp::BitOrAssign
                            | BinaryOp::BitXorAssign
                            | BinaryOp::ShlAssign
                            | BinaryOp::ShrAssign
                    ) {
                        my_prec
                    } else {
                        my_prec + 1
                    };
                    self.emit_expr(right, operand_precedence_floor(*op, right, right_prec));
                }
            }
            CExpr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                self.emit_expr(cond, my_prec + 1);
                self.output.push(' ');
                self.may_break();
                self.output.push_str("? ");
                self.emit_expr(then_expr, 0);
                self.output.push(' ');
                self.may_break();
                self.output.push_str(": ");
                self.emit_expr(else_expr, my_prec);
            }
            CExpr::Cast {
                ty, expr: inner, ..
            } => self.emit_cast(ty, inner, my_prec),
            CExpr::Call { func, args, .. } => self.emit_call(func, args, my_prec),
            CExpr::Subscript { base, index } => {
                self.emit_expr(base, my_prec);
                self.open('[');
                self.emit_expr(index, 0);
                self.close(']');
            }
            CExpr::Member { base, member } => {
                self.emit_expr(base, my_prec);
                self.output.push('.');
                self.output.push_str(member);
            }
            CExpr::PtrMember { base, member } => {
                self.emit_expr(base, my_prec);
                self.output.push_str("->");
                self.output.push_str(member);
            }
            CExpr::Sizeof(inner) => {
                self.token(CRole::Keyword, "sizeof");
                self.output.push('(');
                self.emit_expr(inner, 0);
                self.output.push(')');
            }
            CExpr::SizeofType(ty) => {
                self.token(CRole::Keyword, "sizeof");
                self.output.push('(');
                self.emit_type(ty);
                self.output.push(')');
            }
            CExpr::AddrOf(inner) => {
                self.output.push('&');
                self.emit_expr(inner, my_prec);
            }
            CExpr::Deref(inner) => {
                self.output.push('*');
                self.emit_expr(inner, my_prec);
            }
            CExpr::Comma(exprs) => {
                for (i, e) in exprs.iter().enumerate() {
                    if i > 0 {
                        self.output.push_str(", ");
                        self.may_break();
                    }
                    self.emit_expr(e, my_prec + 1);
                }
            }
            CExpr::Noted { expr, note } => {
                self.emit_expr(expr, my_prec);
                self.output.push(' ');
                let text = format!("/* {} */", escape_comment_text(note));
                self.token(CRole::Comment, &text);
            }
            CExpr::Paren(inner) => {
                self.open('(');
                self.emit_expr(inner, 0);
                self.close(')');
            }
            CExpr::Observed { .. } => unreachable!("unobserved expression expected"),
        }
        if let Some(role) = role {
            self.mark(role, start);
        }

        if need_parens {
            self.close(')');
        }
    }

    /// Emit a call. A residual's argument is its site, which is where it
    /// stands in the text, so the emitter numbers it.
    fn emit_call(&mut self, func: &CExpr, args: &[CExpr], my_prec: u8) {
        if let Some((ty, cause)) = crate::prelude::residual_callee(func) {
            self.emit_residual(ty, cause, None, &[]);
            return;
        }
        self.callee = true;
        self.emit_expr(func, my_prec);
        self.callee = false;
        self.open('(');
        for (i, arg) in args.iter().enumerate() {
            if i > 0 {
                self.output.push_str(", ");
                self.may_break();
            }
            self.emit_expr(arg, 0);
        }
        self.close(')');
    }

    /// Emit a type.
    fn emit_type(&mut self, ty: &CType) {
        self.token(CRole::Type, &ty.to_string());
    }

    /// Emit the declarator for a data object.
    ///
    /// C puts the identifier inside the declarator, which only a scalar makes
    /// look like a type followed by a name.
    fn emit_object_declaration(&mut self, ty: &CType, name: &str) {
        self.output
            .push_str(&r2types::c_object_declaration(ty, name));
    }

    /// Emit a type together with the identifier it declares.
    fn emit_named_declaration(&mut self, ty: &CType, name: crate::symbol::SymbolId) {
        let name = self.symbols.name(name).to_owned();
        self.emit_object_declaration(ty, &name);
    }

    /// Emit indentation, and record the line's depth.
    fn emit_indent(&mut self) {
        let line = self.current_line();
        if self.depths.len() < line {
            self.depths.resize(line, 0);
        }
        self.depths[line - 1] = u8::try_from(self.indent_level).unwrap_or(u8::MAX);
        for _ in 0..self.indent_level {
            self.output.push_str(&self.config.indent);
        }
    }

    fn emit_comment_text(&mut self, text: &str) {
        self.output.push_str(&escape_comment_text(text));
    }

    fn emit_positive_literal_magnitude(&mut self, literal: PositiveLiteralMagnitude) {
        if let Some((value, bits)) = literal.floating {
            self.emit_expr(&CExpr::FloatLit(value, bits), 0);
        } else if literal.prefer_hex {
            self.output.push_str(&format!("0x{:x}", literal.value));
        } else {
            self.output
                .push_str(&format_unsigned_literal(literal.value));
        }
    }
}

#[cfg(test)]
fn generate(func: &CFunction) -> String {
    let mut codegen = CodeGenerator::new(CodeGenConfig::default());
    let ready = prepare_function_for_emission(func.clone());
    codegen.generate_function(&ready)
}

fn prepare_stmt_sequence_for_emission(stmts: Vec<CStmt>) -> Vec<CStmt> {
    stmts.into_iter().map(prepare_stmt_for_emission).collect()
}

fn prepare_stmt_for_emission(stmt: CStmt) -> CStmt {
    match stmt {
        CStmt::Observed { ids, stmt } => CStmt::observe_all(ids, prepare_stmt_for_emission(*stmt)),
        CStmt::Block(stmts) => CStmt::Block(prepare_stmt_sequence_for_emission(stmts)),
        CStmt::If {
            cond,
            then_body,
            else_body,
        } => CStmt::If {
            cond,
            then_body: Box::new(prepare_stmt_for_emission(*then_body)),
            else_body: else_body.map(|body| Box::new(prepare_stmt_for_emission(*body))),
        },
        CStmt::While { cond, body } => CStmt::While {
            cond,
            body: Box::new(prepare_stmt_for_emission(*body)),
        },
        CStmt::DoWhile { body, cond } => CStmt::DoWhile {
            body: Box::new(prepare_stmt_for_emission(*body)),
            cond,
        },
        CStmt::For {
            init,
            cond,
            update,
            body,
        } => CStmt::For {
            init: init.map(|init| Box::new(prepare_stmt_for_emission(*init))),
            cond,
            update,
            body: Box::new(prepare_stmt_for_emission(*body)),
        },
        CStmt::Switch {
            expr,
            cases,
            default,
        } => CStmt::Switch {
            expr,
            cases: cases
                .into_iter()
                .map(|case| crate::ast::SwitchCase {
                    value: case.value,
                    body: prepare_stmt_sequence_for_emission(case.body),
                    test: case.test,
                })
                .collect(),
            default: default.map(prepare_stmt_sequence_for_emission),
        },
        other => other,
    }
}

#[derive(Debug, Clone, Copy)]
struct PositiveLiteralMagnitude {
    value: u64,
    prefer_hex: bool,
    /// A floating literal's magnitude and width, spelled as the literal is.
    floating: Option<(f64, u32)>,
}

fn additive_negative_rhs_rewrite(
    op: BinaryOp,
    rhs: &CExpr,
) -> Option<(BinaryOp, PositiveLiteralMagnitude)> {
    let magnitude = negative_literal_magnitude(rhs)?;
    match op {
        BinaryOp::Add => Some((BinaryOp::Sub, magnitude)),
        BinaryOp::Sub => Some((BinaryOp::Add, magnitude)),
        _ => None,
    }
}

fn negative_literal_magnitude(expr: &CExpr) -> Option<PositiveLiteralMagnitude> {
    let expr = expr.unobserved();
    match expr {
        CExpr::FloatLit(value, bits) if value.is_sign_negative() && value.is_finite() => {
            Some(PositiveLiteralMagnitude {
                value: 0,
                prefer_hex: false,
                floating: Some((-value, *bits)),
            })
        }
        CExpr::IntLit(value) if *value < 0 => Some(PositiveLiteralMagnitude {
            value: value.unsigned_abs(),
            prefer_hex: false,
            floating: None,
        }),
        CExpr::UIntLit(value) if *value > LIKELY_NEGATIVE_THRESHOLD => {
            Some(PositiveLiteralMagnitude {
                value: (!*value).wrapping_add(1),
                prefer_hex: true,
                floating: None,
            })
        }
        _ => None,
    }
}

fn additive_negative_product_rhs_rewrite(op: BinaryOp, rhs: &CExpr) -> Option<(BinaryOp, CExpr)> {
    let positive_rhs = negative_product_positive_rhs(rhs)?;
    match op {
        BinaryOp::Add => Some((BinaryOp::Sub, positive_rhs)),
        BinaryOp::Sub => Some((BinaryOp::Add, positive_rhs)),
        _ => None,
    }
}

fn negative_product_positive_rhs(expr: &CExpr) -> Option<CExpr> {
    let expr = expr.unobserved();
    match expr {
        CExpr::Binary {
            op: BinaryOp::Mul,
            left,
            right,
        } => {
            if let Some(magnitude) = negative_literal_magnitude(right) {
                return positive_product_expr((**left).clone(), magnitude);
            }
            if let Some(magnitude) = negative_literal_magnitude(left) {
                return positive_product_expr((**right).clone(), magnitude);
            }
            None
        }
        CExpr::Paren(inner) => negative_product_positive_rhs(inner),
        _ => None,
    }
}

fn positive_product_expr(term: CExpr, magnitude: PositiveLiteralMagnitude) -> Option<CExpr> {
    if magnitude.floating.is_some() {
        return None;
    }
    if magnitude.value == 1 {
        return Some(term);
    }
    let literal = if magnitude.prefer_hex {
        CExpr::UIntLit(magnitude.value)
    } else {
        CExpr::IntLit(i64::try_from(magnitude.value).ok()?)
    };
    Some(CExpr::binary(BinaryOp::Mul, term, literal))
}

/// Whether C's own precedence would regroup this operand away from the reader.
///
/// `a | b & c` parses exactly as the model means it -- `&` binds tighter --
/// but a strict compile rejects the line, because the standard's grouping here
/// is not the one a reader arrives at unaided. The same holds for a shift
/// alongside an addition and for `&&` inside `||`.
///
/// Where that is the case the printer states the grouping rather than relying
/// on it. This never changes what the expression means; it removes the reader's
/// obligation to have memorised the table.
fn grouping_must_be_explicit(parent: BinaryOp, operand: &CExpr) -> bool {
    let CExpr::Binary { op: inner, .. } = operand.unobserved() else {
        return false;
    };
    let bitwise = |op| matches!(op, BinaryOp::BitAnd | BinaryOp::BitOr | BinaryOp::BitXor);
    let shift = |op| matches!(op, BinaryOp::Shl | BinaryOp::Shr);
    let additive = |op| matches!(op, BinaryOp::Add | BinaryOp::Sub);

    (bitwise(parent) && bitwise(*inner) && parent != *inner)
        || (shift(parent) && additive(*inner))
        || (parent == BinaryOp::Or && *inner == BinaryOp::And)
}

/// The precedence floor an operand is emitted under.
///
/// Normally the parent's own precedence, raised just past the operand's when
/// the pairing is one C reads differently than a person does.
fn operand_precedence_floor(parent: BinaryOp, operand: &CExpr, default: u8) -> u8 {
    if grouping_must_be_explicit(parent, operand) {
        operand.precedence().saturating_add(1)
    } else {
        default
    }
}

/// Two lists each ordered by `key`, as one: `O(a + b)`, `a` first among equal keys.
fn merged<T>(a: Vec<T>, b: Vec<T>, key: impl Fn(&T) -> usize) -> Vec<T> {
    let mut b = b.into_iter().peekable();
    let mut out = Vec::with_capacity(a.len() + b.len());
    for item in a {
        while b.peek().is_some_and(|next| key(next) < key(&item)) {
            out.extend(b.next());
        }
        out.push(item);
    }
    out.extend(b);
    out
}

/// Each break point as its line and byte in `definition`, in print order: one pass, `O(bytes)`.
fn break_points(definition: &str, breaks: &[(usize, u16, u16)]) -> Vec<BreakPoint> {
    let mut points = Vec::with_capacity(breaks.len());
    let (mut line, mut start, mut scanned) = (0u32, 0usize, 0usize);
    for &(at, depth, cast) in breaks {
        for (index, byte) in definition.as_bytes()[scanned..at].iter().enumerate() {
            if *byte == b'\n' {
                line += 1;
                start = scanned + index + 1;
            }
        }
        scanned = at;
        let offset = u32::try_from(at - start).unwrap_or(u32::MAX);
        points.push(BreakPoint {
            line,
            offset,
            depth,
            cast,
        });
    }
    points
}

/// A comment's text on one line, a `*/` in it as `*\/`: a quoted string's own escape for `/`.
pub(crate) fn escape_comment_text(text: &str) -> String {
    text.replace("*/", r"*\/").replace(['\r', '\n'], " ")
}

/// A rendering and the tree it was rendered from.
///
/// The emitter accepts no raw `CFunction`, so the only way to hold both is to
/// take them from the one run that produced them. A consumer that wants to
/// walk the C and a consumer that wants to read it are then looking at the
/// same function, and the two cannot drift apart.
#[derive(Debug, Clone, PartialEq)]
pub struct RenderedFunction {
    emission: Emission,
    function: CFunction,
}

impl RenderedFunction {
    pub(crate) const fn new(emission: Emission, function: CFunction) -> Self {
        Self { emission, function }
    }

    /// The C, as the certified emitter wrote it.
    pub fn text(&self) -> &str {
        self.emission.definition()
    }

    pub fn into_text(self) -> String {
        self.emission.into_definition()
    }

    /// The same C as its own translation unit, with where each line came from.
    pub const fn emission(&self) -> &Emission {
        &self.emission
    }

    /// The tree that C was written from, for a consumer that walks rather than parses.
    pub const fn function(&self) -> &CFunction {
        &self.function
    }

    /// Each break point of the definition, by line then offset, as it was written: the tree alone
    /// no longer holds the text, whose markers name the ledger's verdicts (D799). doc/adr-display.md, D620.
    pub fn break_points(&self) -> Vec<BreakPoint> {
        self.emission.breaks.clone()
    }
}

#[cfg(test)]
impl<'c> CodeGenerator<'c> {
    /// Generate code for a statement.
    pub(crate) fn generate_stmt(&mut self, stmt: &CStmt) -> String {
        #[cfg(test)]
        assert!(
            !stmt_has_render_observations(stmt),
            "marked C statement reached codegen unsealed"
        );
        self.output.clear();
        self.roles.clear();
        self.emit_stmt(stmt);
        self.output.clone()
    }

    /// Generate code for an expression.
    pub(crate) fn generate_expr(&mut self, expr: &CExpr) -> String {
        self.roles.clear();
        self.output.clear();
        self.emit_expr(expr, 0);
        self.output.clone()
    }
}

/// The end of the line holding each of `offsets`, ascending: its `\n`, or the text's end. One
/// forward scan, so the bytes read (the second result) never pass the text's length.
fn line_ends(text: &str, offsets: impl IntoIterator<Item = usize>) -> (Vec<usize>, usize) {
    // `next` is where the line after the last one found starts.
    let (mut ends, mut scanned, mut next) = (Vec::new(), 0, 0);
    for at in offsets {
        if at >= next {
            let line = text[at..].find('\n').unwrap_or(text.len() - at);
            scanned += line;
            next = at + line + 1;
        }
        ends.push(next - 1);
    }
    (ends, scanned)
}

#[cfg(test)]
mod tests {
    /// A comment ends where it is closed, and a quoted path in it reads as the program spells it.
    #[test]
    fn a_comment_keeps_its_text_and_closes_once() {
        let escaped = super::escape_comment_text("\"/usr/*/bin\"\n");
        assert_eq!(escaped, "\"/usr/*\\/bin\" ");
        assert_eq!(super::escape_comment_text(&escaped), escaped);
    }

    use super::*;
    use crate::ast::{CLocal, CParam};

    /// The names a fixture in this module declares.
    fn test_table() -> std::cell::RefCell<crate::symbol::SymbolTable> {
        std::cell::RefCell::new(crate::symbol::SymbolTable::new())
    }

    /// A record is declared by its tag or by its typedef, laid out where its members are given; an
    /// incomplete typedef needs a tag, and its prefix says the tag is r2s's own.
    #[test]
    fn a_record_is_declared_by_its_own_name_laid_out_or_not() {
        let mut func = CFunction::new("f", CType::Void);
        let member = || vec![(CType::int(32), "x".to_owned())];
        let tag = |name| r2ssa::AggregateName::tag(name);
        let typedef = |name: &str| r2ssa::AggregateName::Typedef(name.to_owned());
        func.aggregates = [
            (false, tag("a"), member()),
            (true, tag("b"), Vec::new()),
            (true, typedef("c"), member()),
            (false, typedef("d"), Vec::new()),
        ]
        .map(|(is_union, name, members)| crate::ast::CAggregateDef {
            is_union,
            name,
            members,
        })
        .into();
        let mut codegen = CodeGenerator::new(CodeGenConfig::default());
        let text = codegen.generate_function(&prepare_function_for_emission(func));
        let declared = [
            "struct a {\n    int32_t x;\n};",
            "union b;",
            "typedef union {\n    int32_t x;\n} c;",
            "typedef struct r2sleigh_incomplete_d d;",
        ];
        assert!(text.contains(&declared.join("\n")), "{text}");
    }

    /// Two ordered lists merge in key order, and on an equal key the first list's item comes first.
    #[test]
    fn a_merge_keeps_key_order_and_puts_the_first_list_first_on_a_tie() {
        let merged = super::merged(vec![(1, 'a'), (3, 'a')], vec![(0, 'b'), (3, 'b')], |x| x.0);
        assert_eq!(merged, [(0, 'b'), (1, 'a'), (3, 'a'), (3, 'b')]);
    }

    /// The proof line is the function's stated proof, never a comment that reads like one; with
    /// comments off it is not written, so no line is named.
    #[test]
    fn the_proof_line_is_the_stated_proof_not_a_comment_spelled_like_one() {
        let lookalike = || {
            let mut func = CFunction::new("f", CType::Void);
            func.body = vec![CStmt::comment("r2dec proof: lookalike")];
            func
        };
        let mut codegen = CodeGenerator::new(CodeGenConfig::default());
        let emission = codegen.emit(&prepare_function_for_emission(lookalike()), 64);
        assert_eq!(emission.proof_line(), None, "{}", emission.definition());
        let mut stated = lookalike();
        stated.proof = Some("r2dec proof: stated".to_owned());
        let emission = codegen.emit(&prepare_function_for_emission(stated.clone()), 64);
        let text = emission.definition();
        let line = emission.proof_line().expect("the stated proof is written");
        assert!(
            text.lines().nth(line).expect("a line").contains("stated"),
            "{text}"
        );
        let mut quiet = CodeGenerator::new(CodeGenConfig {
            emit_comments: false,
            ..CodeGenConfig::default()
        });
        let emission = quiet.emit(&prepare_function_for_emission(stated.clone()), 64);
        assert_eq!(emission.proof_line(), None, "{}", emission.definition());
        let declared = stated.as_declaration_only("declared only");
        let text = codegen.generate_function(&prepare_function_for_emission(declared));
        assert!(text.contains("/* r2dec proof: stated */"), "{text}");
    }

    /// An observed subscript and its observed base are noted at one offset, before `[`: the
    /// line's marker counts both, not the last noted (D799).
    #[test]
    fn assumptions_noted_at_one_offset_are_united() {
        let symbols = test_table();
        let id = RenderObservationId::from_dense_index;
        let base = CExpr::observe_one(id(1), CExpr::var(crate::symbol::declare(&symbols, "a")));
        let read = CExpr::observe_one(id(0), CExpr::subscript(base, CExpr::int(2)));
        let mut func = CFunction::new("f", CType::Void);
        func.body = vec![CStmt::Expr(read)];
        func.symbols = func_symbols(&symbols);
        let with = |why| crate::ledger::AssumedExtents::default().with(why);
        let mut ready = prepare_function_for_emission(func);
        let locations = ObservationLocations {
            at: vec![Some(0x10), Some(0x10)].into_boxed_slice(),
            assumed: vec![
                with(r2ssa::ExtentAssumption::EscapedAddress),
                with(r2ssa::ExtentAssumption::UnboundedIndex),
            ]
            .into_boxed_slice(),
        };
        ready.seal_observation_markers(&mut ObservationSealAuthority::staged(), locations);
        let text = CodeGenerator::new(CodeGenConfig::default())
            .emit(&ready, 64)
            .definition()
            .to_owned();
        let marker = " /* r2dec assumed: 2 frame extents (escaped address, unbounded index) */";
        assert!(
            (text.lines()).any(|line| line.ends_with(&format!("a[2];{marker}"))),
            "{text}"
        );
    }

    /// Every offset on one long line finds its end, the line read once (D799).
    #[test]
    fn line_ends_read_each_byte_at_most_once() {
        let text = format!("{}\n{}", "x".repeat(4096), "y".repeat(16));
        let (ends, scanned) = line_ends(&text, [0, 5, 4096, 4097, 4100, text.len()]);
        assert_eq!(ends, [4096, 4096, 4096, 4113, 4113, 4113]);
        assert_eq!(
            scanned,
            4096 + 16,
            "each line read once, from its first offset"
        );
        let (ends, scanned) = line_ends(&text, (0..=text.len()).step_by(3));
        assert!((ends.iter()).all(|&end| end == 4096 || end == text.len()));
        assert!(
            scanned <= text.len(),
            "{scanned} bytes read of {}",
            text.len()
        );
    }

    /// A statement whose accesses assume a frame extent ends its line with one marker naming why
    /// (D799); stripped of its markers, the emission is the unmarked one, span for span.
    #[test]
    fn an_assumed_extent_is_marked_at_the_end_of_its_statements_line() {
        let symbols = test_table();
        let x = crate::symbol::declare(&symbols, "x");
        let id = RenderObservationId::from_dense_index;
        let call = |name: &str| {
            let callee = CExpr::Var(crate::symbol::declare(&symbols, name));
            CExpr::call(callee, vec![CExpr::int(1), CExpr::var(x)])
        };
        let mut func = CFunction::new("f", CType::Void);
        func.body = vec![
            CStmt::observe_one(id(0), CStmt::Expr(CExpr::assign(CExpr::var(x), call("g")))),
            CStmt::observe_one(id(1), CStmt::Expr(call("h"))),
            CStmt::observe_one(id(2), CStmt::Expr(CExpr::assign(CExpr::var(x), call("k")))),
            // A gap's comment ends its line: the span ending where a marker goes stays before it.
            CStmt::observe_one(
                id(3),
                CStmt::Gap(crate::ast::GapMarker {
                    kind: crate::ast::GapKind::EffectNotRendered,
                    origin: "test".to_owned(),
                    block_addr: 0x40,
                    op_idx: 0,
                    ops: 1,
                    passed: Vec::new(),
                }),
            ),
        ];
        func.symbols = func_symbols(&symbols);
        let both = crate::ledger::AssumedExtents::default()
            .with(r2ssa::ExtentAssumption::UnboundedIndex)
            .with(r2ssa::ExtentAssumption::EscapedAddress);
        let one =
            crate::ledger::AssumedExtents::default().with(r2ssa::ExtentAssumption::EscapedAddress);
        let emit = |assumed: Vec<crate::ledger::AssumedExtents>| {
            let mut ready = prepare_function_for_emission(func.clone());
            let at = vec![Some(0x10), Some(0x20), Some(0x30), Some(0x40)];
            let locations = ObservationLocations {
                at: at.into_boxed_slice(),
                assumed: assumed.into_boxed_slice(),
            };
            ready.seal_observation_markers(&mut ObservationSealAuthority::staged(), locations);
            CodeGenerator::new(CodeGenConfig::default()).emit(&ready, 64)
        };
        let marked = emit(vec![both, Default::default(), one, one]);
        let plain = emit(Vec::new());
        let text = marked.definition();
        let markers = [
            " /* r2dec assumed: 2 frame extents (escaped address, unbounded index) */",
            " /* r2dec assumed: frame extent (escaped address) */",
        ];
        let line = |callee: &str| {
            text.lines()
                .find(|line| line.contains(callee))
                .expect("line")
        };
        assert!(line("g(").ends_with(&format!(";{}", markers[0])), "{text}");
        assert!(line("h(").ends_with(';'), "{text}");
        assert!(line("k(").ends_with(&format!(";{}", markers[1])), "{text}");
        assert!(
            line("r2dec gap").ends_with(&format!("*/{}", markers[1])),
            "{text}"
        );
        assert_eq!(
            text.replace(markers[0], "").replace(markers[1], ""),
            plain.definition()
        );
        // A byte of a marker, its leading space included.
        let inside = |byte: usize| {
            let comment = marked.roles().iter().filter(|(span, role)| {
                *role == CRole::Comment && text[span.clone()].starts_with("/* r2dec assumed:")
            });
            comment
                .into_iter()
                .any(|(span, _)| (span.start - 1..span.end).contains(&byte))
        };
        let comments = marked.roles().iter().filter(|(span, _)| inside(span.start));
        let comments = comments
            .map(|(span, _)| &text[span.clone()])
            .collect::<Vec<_>>();
        assert_eq!(
            comments,
            [markers[0], markers[1], markers[1]].map(|marker| &marker[1..]),
            "{text}"
        );
        type Spans<T> = Vec<(String, T)>;
        fn spelled(
            emission: &Emission,
            kept: &dyn Fn(usize) -> bool,
        ) -> (Spans<CRole>, Spans<CReference>) {
            let text =
                |span: &std::ops::Range<usize>| emission.definition()[span.clone()].to_owned();
            let roles = emission.roles().iter().filter(|(span, _)| kept(span.start));
            let roles = roles.map(|(span, role)| (text(span), *role)).collect();
            let refs = emission
                .references()
                .iter()
                .map(|(span, r)| (text(span), *r))
                .collect();
            (roles, refs)
        }
        assert_eq!(
            spelled(&marked, &|byte| !inside(byte)),
            spelled(&plain, &|_| true)
        );
        let starts = text.lines().scan(0, |at, line| {
            Some(std::mem::replace(at, *at + line.len() + 1))
        });
        let starts = starts.collect::<Vec<_>>();
        let outside = marked
            .breaks
            .iter()
            .filter(|point| !inside(starts[point.line as usize] + point.offset as usize));
        assert_eq!(outside.copied().collect::<Vec<_>>(), plain.breaks, "{text}");
        // Inside a marker, a break follows each of its spaces, as a comment's does.
        let byte = |point: &BreakPoint| starts[point.line as usize] + point.offset as usize;
        let within = marked.breaks.iter().filter(|point| inside(byte(point)));
        let after = within
            .map(|point| &text[byte(point) - 1..byte(point)])
            .collect::<Vec<_>>();
        let spaces = markers.map(|marker| marker.matches(' ').count());
        assert_eq!(after.len(), spaces[0] + 2 * spaces[1], "{text}");
        assert!(after.iter().all(|before| *before == " "), "{text}");
        let rendered = RenderedFunction::new(marked.clone(), CFunction::new("f", CType::Void));
        assert_eq!(rendered.break_points(), marked.breaks);
    }

    /// A conditional's lone arm is a statement like any other: its line carries its instruction
    /// and the marker of the frame extent its access assumes (D799).
    #[test]
    fn a_lone_arm_keeps_its_instruction_and_its_assumed_extent_marker() {
        let symbols = test_table();
        let x = crate::symbol::declare(&symbols, "x");
        let id = RenderObservationId::from_dense_index;
        let mut func = CFunction::new("f", CType::u32());
        let arm = |n: usize| CStmt::observe_one(id(n), CStmt::Return(Some(CExpr::var(x))));
        func.body = vec![CStmt::if_stmt(CExpr::var(x), arm(0), Some(arm(1)))];
        func.symbols = func_symbols(&symbols);
        let one =
            crate::ledger::AssumedExtents::default().with(r2ssa::ExtentAssumption::EscapedAddress);
        let mut ready = prepare_function_for_emission(func);
        let locations = ObservationLocations::new(vec![Some(0x10), Some(0x20)]);
        ready.seal_observation_markers(
            &mut ObservationSealAuthority::staged(),
            locations.assuming(vec![one, Default::default()]),
        );
        let emission = CodeGenerator::new(CodeGenConfig::default()).emit(&ready, 64);
        let text = emission.definition();
        let returns = text.lines().filter(|line| line.contains("return x;"));
        let returns = returns.map(str::trim).collect::<Vec<_>>();
        let marker = "/* r2dec assumed: frame extent (escaped address) */";
        assert_eq!(
            returns,
            [format!("return x; {marker}").as_str(), "return x;"]
        );
    }

    /// An arm that is already a block is written as that block, one pair of braces, its statements
    /// one level in.
    #[test]
    fn a_block_arm_is_written_inside_one_pair_of_braces() {
        let symbols = test_table();
        let x = crate::symbol::declare(&symbols, "x");
        let mut func = CFunction::new("f", CType::u32());
        let ret = || CStmt::Return(Some(CExpr::var(x)));
        let arm = CStmt::Block(vec![CStmt::Expr(CExpr::var(x)), ret()]);
        func.body = vec![CStmt::if_stmt(CExpr::var(x), arm, None)];
        func.symbols = func_symbols(&symbols);
        let ready = prepare_function_for_emission(func);
        let emission = CodeGenerator::new(CodeGenConfig::default()).emit(&ready, 64);
        let text = emission.definition();
        let arm = "if (x) {\n        x;\n        return x;\n    }\n";
        assert!(text.contains(arm), "{text}");
    }

    /// A name over an arithmetic type is spelled as its target, through pointers; `char` and a
    /// prelude typedef keep their names, and so does an unproven result's carrier.
    #[test]
    fn scalar_names_are_spelled_as_their_targets_but_char_and_the_prelude_keep_theirs() {
        let symbols = test_table();
        let local = |name: &str, ty: CType| CLocal {
            ty,
            name: crate::symbol::declare(&symbols, name),
            stack_offset: None,
            align: None,
        };
        let size = CType::named("size_t", CType::u64());
        let mut func = CFunction::new("f", r2types::unproven_result(64));
        func.locals = vec![
            local("a", CType::ptr(size.clone())),
            local("b", CType::named("char", CType::i8())),
            local("c", r2types::unproven_parameter(32)),
            local("d", CType::named("flag", CType::Bool)),
            local("e", CType::named("handle", CType::ptr(CType::Void))),
        ];
        let ready = prepare_function_for_emission(func);
        let types = (ready.function.locals.iter()).map(|local| local.ty.to_string());
        assert_eq!(
            types.collect::<Vec<_>>(),
            [
                "uint64_t*",
                "char",
                "r2sleigh_unproven_u32",
                "_Bool",
                "handle"
            ]
        );
        assert_eq!(ready.function.ret_type.to_string(), "r2sleigh_result_u64");
        let mut plain = CFunction::new("g", size);
        plain.locals = Vec::new();
        assert_eq!(
            prepare_function_for_emission(plain)
                .function
                .ret_type
                .to_string(),
            "uint64_t"
        );
    }

    /// A name refers where the tree states it: a declared entry or sealed import slot, the function
    /// itself, an object; an unproven slot, an unplaced callee, a local or a look-alike, nowhere.
    #[test]
    fn each_reference_names_exactly_the_name_its_tree_states() {
        use crate::symbol::ExternalKind;
        let mut func = CFunction::new("walk", CType::Void);
        let local = crate::symbol::declare(&func.symbols, "n");
        let declared = |name: &str, address| crate::ast::CExternDecl {
            name: name.to_owned(),
            ret_type: CType::Void,
            params: Some(Vec::new()),
            variadic: false,
            noreturn: false,
            address,
        };
        func.externs = vec![
            declared("puts", Some(crate::ast::CalleeAddress::Entry(0x1030))),
            declared("nowhere", None),
            declared("bound", Some(crate::ast::CalleeAddress::Slot(0x3fd8))),
            declared("through", Some(crate::ast::CalleeAddress::Indirect(0x3fe0))),
        ];
        let external = |name: &str, kind| CExpr::External {
            name: name.to_owned(),
            kind,
        };
        let object = CExpr::DataObject {
            address: 0x4018,
            name: "g_msg".to_owned(),
        };
        func.body = vec![
            CStmt::expr(CExpr::call(
                external("puts", ExternalKind::Import),
                vec![object],
            )),
            CStmt::expr(CExpr::call(
                external("nowhere", ExternalKind::Function),
                vec![CExpr::Var(local)],
            )),
            CStmt::expr(CExpr::call(external("bound", ExternalKind::Import), vec![])),
            CStmt::expr(CExpr::call(
                external("through", ExternalKind::Import),
                vec![],
            )),
            CStmt::expr(CExpr::call(external("walk", ExternalKind::Itself), vec![])),
            // Spelled like the function, but nothing says it is the function: no reference.
            CStmt::expr(CExpr::call(
                external("walk", ExternalKind::Function),
                vec![],
            )),
        ];
        let mut generator = CodeGenerator::new(CodeGenConfig::default());
        let emission = generator.emit(&prepare_function_for_emission(func), 64);
        let text = emission.definition();
        let spans = (emission.references().iter())
            .map(|(range, reference)| (&text[range.clone()], *reference))
            .collect::<Vec<_>>();
        assert_eq!(
            spans,
            [
                ("puts", CReference::Function(0x1030)),
                ("g_msg", CReference::Object(0x4018)),
                ("bound", CReference::Import { slot: 0x3fd8 }),
                ("walk", CReference::Itself),
            ],
            "{text}"
        );
    }

    /// The emitter says what each part of the C is where it writes it: the
    /// keywords, the literals and the type it spelled, and nothing else.
    #[test]
    fn each_role_names_exactly_the_text_written_in_it() {
        let stmt = CStmt::If {
            cond: CExpr::IntLit(7),
            then_body: Box::new(CStmt::Return(Some(CExpr::binary(
                BinaryOp::Add,
                CExpr::SizeofType(CType::u32()),
                CExpr::StringLit("x".to_owned()),
            )))),
            else_body: None,
        };
        let mut generator = CodeGenerator::new(CodeGenConfig::default());
        let text = generator.generate_stmt(&stmt);
        let spans = generator
            .roles
            .iter()
            .map(|(range, role)| (&text[range.clone()], *role))
            .collect::<Vec<_>>();
        assert_eq!(
            spans,
            [
                ("if", CRole::Keyword),
                ("7", CRole::Number),
                ("return", CRole::Keyword),
                ("sizeof", CRole::Keyword),
                ("uint32_t", CRole::Type),
                ("\"x\"", CRole::String),
            ],
            "{text}"
        );
    }

    /// A gap runs as the void residual call, whose helper traps: what a gap stands for is not
    /// computed, so control cannot go on past it as if it were (ADR D58, Merges).
    #[test]
    fn a_gap_is_written_as_the_residual_call_whose_helper_traps() {
        let gap = CStmt::Gap(crate::ast::GapMarker {
            kind: crate::ast::GapKind::ValuesNotRendered,
            origin: "render::control".to_owned(),
            block_addr: 0x1000,
            op_idx: 0,
            ops: 1,
            passed: Vec::new(),
        });
        let text = CodeGenerator::new(CodeGenConfig::default()).generate_stmt(&gap);
        let residual = crate::prelude::Helper::Residual(crate::prelude::ResidualType::Void);
        assert!(text.contains(&format!("{}(", residual.name())), "{text}");
        assert!(residual.definition().contains("__builtin_trap();"));
    }

    /// A declared address defines nothing, and its declaration stands alone.
    ///
    /// The storage class is spelled because there is no definition beside it,
    /// and the body, its braces and the return type of the stub itself are all
    /// absent: none of them is a thing this rendering knows.
    #[test]
    fn declaration_only_function_emits_no_definition() {
        let symbols = test_table();
        let func = CFunction {
            proof: None,
            declaration_only: Some(
                "r2sleigh: PLT stub at 0x22c0; this symbol resolves to the import `snprintf`"
                    .to_string(),
            ),
            externs: vec![crate::ast::CExternDecl {
                name: "snprintf".to_string(),
                ret_type: CType::i32(),
                params: Some(vec![CType::ptr(CType::u8()), CType::u64()]),
                variadic: true,
                noreturn: false,
                address: None,
            }],
            typedefs: Vec::new(),
            aggregates: Vec::new(),
            bitvector_helpers: Vec::new(),
            extern_objects: Vec::new(),
            name: "snprintf".to_string(),
            ret_type: CType::i32(),
            params: Vec::new(),
            locals: Vec::new(),
            body: Vec::new(),
            params_known: false,
            variadic: false,
            symbols: std::rc::Rc::new(symbols),
        };

        let code = generate(&func);
        assert!(code.contains("/* r2sleigh: PLT stub at 0x22c0"), "{code}");
        assert!(
            code.contains("extern int32_t snprintf(uint8_t*, uint64_t, ...);"),
            "{code}"
        );
        assert!(!code.contains('{'), "{code}");
        assert!(!code.contains('}'), "{code}");
    }

    /// A pointer to an undeclared tag is legal C; a pointer to an undeclared
    /// typedef name is not, so the name has to be declared above the function
    /// that spells it.
    #[test]
    fn a_spelled_name_is_declared_above_the_function() {
        let symbols = test_table();
        let func = CFunction {
            proof: None,
            declaration_only: None,
            externs: Vec::new(),
            typedefs: vec![
                crate::ast::CTypedefDef {
                    name: "UInt16".to_string(),
                    target: CType::u16(),
                    spelling: None,
                },
                crate::ast::CTypedefDef {
                    name: "BZFILE".to_string(),
                    target: CType::Void,
                    spelling: None,
                },
            ],
            aggregates: Vec::new(),
            bitvector_helpers: Vec::new(),
            extern_objects: Vec::new(),
            name: "f".to_string(),
            ret_type: CType::Void,
            params: vec![CParam {
                ty: CType::ptr(CType::typedef("UInt16")),
                name: crate::symbol::declare(&symbols, "q"),
            }],
            locals: Vec::new(),
            body: Vec::new(),
            params_known: true,
            variadic: false,
            symbols: std::rc::Rc::new(symbols),
        };
        let code = generate(&func);
        assert!(code.contains("typedef uint16_t UInt16;"), "{code}");
        assert!(code.contains("typedef void BZFILE;"), "{code}");
        assert!(
            code.find("typedef uint16_t UInt16;") < code.find("void f("),
            "{code}"
        );
    }

    #[test]
    fn test_generate_simple_function() {
        let symbols = test_table();
        let func = CFunction {
            proof: None,
            declaration_only: None,
            externs: Vec::new(),
            typedefs: Vec::new(),
            aggregates: Vec::new(),
            bitvector_helpers: Vec::new(),
            extern_objects: Vec::new(),
            name: "add".to_string(),
            ret_type: CType::i32(),
            params: vec![
                CParam {
                    ty: CType::i32(),
                    name: crate::symbol::declare(&symbols, "a"),
                },
                CParam {
                    ty: CType::i32(),
                    name: crate::symbol::declare(&symbols, "b"),
                },
            ],
            locals: vec![],
            body: vec![CStmt::Return(Some(CExpr::binary(
                BinaryOp::Add,
                CExpr::var(crate::symbol::declare(&symbols, "a")),
                CExpr::var(crate::symbol::declare(&symbols, "b")),
            )))],
            params_known: true,
            variadic: false,
            symbols: std::rc::Rc::new(symbols),
        };

        let code = generate(&func);
        assert!(code.contains("int32_t add(int32_t a, int32_t b)"));
        assert!(code.contains("return a + b;"));
    }

    #[test]
    fn named_array_declaration_places_extent_after_identifier() {
        let symbols = test_table();
        let buffer = crate::symbol::declare(&symbols, "stack_m32");
        let func = CFunction {
            proof: None,
            declaration_only: None,
            externs: Vec::new(),
            typedefs: Vec::new(),
            aggregates: Vec::new(),
            bitvector_helpers: Vec::new(),
            extern_objects: Vec::new(),
            name: "uses_stack_buffer".to_string(),
            ret_type: CType::Void,
            params: Vec::new(),
            locals: Vec::new(),
            body: vec![CStmt::Decl {
                ty: CType::Array(Box::new(CType::u8()), Some(16)),
                name: buffer,
                init: None,
            }],
            params_known: true,
            variadic: false,
            symbols: std::rc::Rc::new(symbols),
        };

        let code = generate(&func);
        assert!(code.contains("uint8_t stack_m32[16];"), "{code}");
        assert!(!code.contains("uint8_t[16] stack_m32"), "{code}");
    }

    /// One declaration has to serve every call to the callee, and two calls to
    /// a variadic callee legitimately pass different numbers of arguments. The
    /// ellipsis is what makes both of them legal C; a fixed list would
    /// contradict one of them.
    #[test]
    fn a_variadic_callee_is_declared_with_an_ellipsis() {
        let symbols = test_table();
        let declaration = |params: Option<Vec<CType>>, variadic: bool| {
            let func = CFunction {
                proof: None,
                declaration_only: None,
                externs: vec![crate::ast::CExternDecl {
                    name: "sym_imp_fprintf".to_string(),
                    ret_type: CType::uint(64),
                    params,
                    variadic,
                    noreturn: false,
                    address: None,
                }],
                typedefs: Vec::new(),
                aggregates: Vec::new(),
                bitvector_helpers: Vec::new(),
                extern_objects: Vec::new(),
                name: "caller".to_string(),
                ret_type: CType::Void,
                params: Vec::new(),
                locals: Vec::new(),
                body: Vec::new(),
                params_known: true,
                variadic: false,
                symbols: std::rc::Rc::clone(&func_symbols(&symbols)),
            };
            generate(&func)
        };

        let named = vec![CType::uint(64), CType::uint(64)];
        assert!(
            declaration(Some(named.clone()), true)
                .contains("uint64_t sym_imp_fprintf(uint64_t, uint64_t, ...);"),
            "a variadic callee keeps its named parameters and gains the ellipsis"
        );
        assert!(
            declaration(Some(named), false)
                .contains("uint64_t sym_imp_fprintf(uint64_t, uint64_t);"),
            "a callee that is not variadic is declared with exactly its parameters"
        );
        // C has no spelling for a parameter list that is only an ellipsis, so
        // an unspecified list stands in: it accepts what the call passes and
        // asserts nothing, where `void` would say the callee takes nothing.
        assert!(
            declaration(Some(Vec::new()), true).contains("uint64_t sym_imp_fprintf();"),
            "a variadic callee with no named parameters asserts no parameter list"
        );
        assert!(
            declaration(Some(Vec::new()), false).contains("uint64_t sym_imp_fprintf(void);"),
            "an empty recovered list means the callee takes nothing"
        );
    }

    fn func_symbols(
        symbols: &std::cell::RefCell<crate::symbol::SymbolTable>,
    ) -> std::rc::Rc<std::cell::RefCell<crate::symbol::SymbolTable>> {
        std::rc::Rc::new(std::cell::RefCell::new(symbols.borrow().clone()))
    }

    #[test]
    fn unsealed_observation_wrappers_cannot_reach_codegen() {
        let symbols = test_table();
        let value = crate::symbol::declare(&symbols, "value");
        let plain = CFunction {
            proof: None,
            declaration_only: None,
            externs: Vec::new(),
            typedefs: Vec::new(),
            aggregates: Vec::new(),
            bitvector_helpers: Vec::new(),
            extern_objects: Vec::new(),
            name: "observed".to_string(),
            ret_type: CType::i32(),
            params: vec![],
            locals: vec![],
            body: vec![CStmt::If {
                cond: CExpr::binary(BinaryOp::Gt, CExpr::var(value), CExpr::int(0)),
                then_body: Box::new(CStmt::Return(Some(CExpr::binary(
                    BinaryOp::Add,
                    CExpr::var(value),
                    CExpr::int(1),
                )))),
                else_body: Some(Box::new(CStmt::Return(Some(CExpr::int(0))))),
            }],
            params_known: true,
            variadic: false,
            symbols: std::rc::Rc::new(symbols),
        };
        let mut observed = plain.clone();
        let mut observation_owner = crate::ast::RenderObservationOwner::new();
        let (_, observed_value) = observation_owner
            .observe_expr(CExpr::var(value))
            .expect("allocate value observation");
        let (_, observed_cond) = observation_owner
            .observe_expr(CExpr::binary(
                BinaryOp::Gt,
                CExpr::var(value),
                CExpr::int(0),
            ))
            .expect("allocate condition observation");
        let (_, observed_stmt) = observation_owner
            .observe_stmt(CStmt::If {
                cond: observed_cond,
                then_body: Box::new(CStmt::Return(Some(CExpr::binary(
                    BinaryOp::Add,
                    observed_value,
                    CExpr::int(1),
                )))),
                else_body: Some(Box::new(CStmt::Return(Some(CExpr::int(0))))),
            })
            .expect("allocate statement observation");
        observed.body = vec![observed_stmt];

        let statement_refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            CodeGenerator::new(CodeGenConfig::default()).generate_stmt(&observed.body[0])
        }));
        assert!(
            statement_refused.is_err(),
            "marked statement bypassed journal sealing"
        );
        let ready = prepare_function_for_emission(observed.clone());
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            CodeGenerator::new(CodeGenConfig::default()).generate_function(&ready)
        }));
        assert!(refused.is_err(), "marked AST bypassed journal sealing");
        assert!(!generate(&plain).is_empty());
    }

    #[test]
    fn test_generate_if_else() {
        let symbols = test_table();
        let sym_x = crate::symbol::declare(&symbols, "x");
        let stmt = CStmt::if_stmt(
            CExpr::binary(BinaryOp::Gt, CExpr::var(sym_x), CExpr::int(0)),
            CStmt::ret(Some(CExpr::int(1))),
            Some(CStmt::ret(Some(CExpr::int(0)))),
        );

        let mut codegen = CodeGenerator::new(CodeGenConfig::default());
        // The generator renders from the table the fixture declared into.
        codegen.symbols = symbols.borrow().clone();
        let code = codegen.generate_stmt(&stmt);

        assert!(code.contains("if (x > 0)"));
        assert!(code.contains("return 1;"));
        assert!(code.contains("else"));
        assert!(code.contains("return 0;"));
    }

    #[test]
    fn test_generate_while_loop() {
        let symbols = test_table();
        let sym_i = crate::symbol::declare(&symbols, "i");
        let stmt = CStmt::while_loop(
            CExpr::binary(BinaryOp::Lt, CExpr::var(sym_i), CExpr::int(10)),
            CStmt::expr(CExpr::binary(
                BinaryOp::AddAssign,
                CExpr::var(sym_i),
                CExpr::int(1),
            )),
        );

        let mut codegen = CodeGenerator::new(CodeGenConfig::default());
        // The generator renders from the table the fixture declared into.
        codegen.symbols = symbols.borrow().clone();
        let code = codegen.generate_stmt(&stmt);

        assert!(code.contains("while (i < 10)"));
        assert!(code.contains("i += 1"));
    }

    #[test]
    fn test_generate_prints_the_update_node_it_is_given() {
        let symbols = test_table();
        let sym_i = crate::symbol::declare(&symbols, "i");
        let i = sym_i;
        let mut codegen = CodeGenerator::new(CodeGenConfig::default());
        // The generator renders from the table the fixture declared into.
        codegen.symbols = symbols.borrow().clone();
        assert_eq!(
            codegen.generate_expr(&CExpr::binary(
                BinaryOp::AddAssign,
                CExpr::var(i),
                CExpr::int(1),
            )),
            "i += 1"
        );
        // `i += 1` is shortened to `i++` by the structure rewriter, which
        // owns the markers that move with it; the printer prints the node.
        assert!(
            codegen
                .generate_stmt(&CStmt::expr(CExpr::Unary {
                    op: crate::ast::UnaryOp::PostInc,
                    operand: Box::new(CExpr::var(i)),
                }))
                .contains("i++;")
        );
    }

    #[test]
    fn test_emit_types() {
        let mut codegen = CodeGenerator::new(CodeGenConfig::default());

        codegen.output.clear();
        codegen.emit_type(&CType::i32());
        assert_eq!(codegen.output, "int32_t");

        codegen.output.clear();
        codegen.emit_type(&CType::ptr(CType::u8()));
        assert_eq!(codegen.output, "uint8_t*");

        codegen.output.clear();
        codegen.emit_type(&CType::Void);
        assert_eq!(codegen.output, "void");
    }

    #[test]
    fn test_expression_precedence() {
        let symbols = test_table();
        let sym_a = crate::symbol::declare(&symbols, "a");
        let sym_b = crate::symbol::declare(&symbols, "b");
        let sym_c = crate::symbol::declare(&symbols, "c");
        let mut codegen = CodeGenerator::new(CodeGenConfig::default());
        // The generator renders from the table the fixture declared into.
        codegen.symbols = symbols.borrow().clone();

        // a + b * c should not need parens around b * c
        let expr = CExpr::binary(
            BinaryOp::Add,
            CExpr::var(sym_a),
            CExpr::binary(BinaryOp::Mul, CExpr::var(sym_b), CExpr::var(sym_c)),
        );
        let code = codegen.generate_expr(&expr);
        assert_eq!(code, "a + b * c");

        // (a + b) * c needs parens
        codegen.output.clear();
        let expr = CExpr::binary(
            BinaryOp::Mul,
            CExpr::binary(BinaryOp::Add, CExpr::var(sym_a), CExpr::var(sym_b)),
            CExpr::var(sym_c),
        );
        let code = codegen.generate_expr(&expr);
        assert_eq!(code, "(a + b) * c");
    }

    #[test]
    fn test_additive_negative_literals_render_without_stack_placeholder_noise() {
        let symbols = test_table();
        let sym_stack_8 = crate::symbol::declare(&symbols, "stack_8");
        let sym_rsp = crate::symbol::declare(&symbols, "rsp");
        let mut codegen = CodeGenerator::new(CodeGenConfig::default());
        // The generator renders from the table the fixture declared into.
        codegen.symbols = symbols.borrow().clone();

        let expr = CExpr::binary(BinaryOp::Add, CExpr::var(sym_stack_8), CExpr::int(-8));
        assert_eq!(codegen.generate_expr(&expr), "stack_8 - 8");

        let expr = CExpr::binary(
            BinaryOp::Sub,
            CExpr::var(sym_rsp),
            CExpr::uint(0xffffffffffffffb8),
        );
        assert_eq!(codegen.generate_expr(&expr), "rsp + 0x48");
    }

    /// `(uint64_t)-0x1` is all 64 bits set, but `(__uint128_t)-0x1` is all 128: under a wider cast
    /// the literal keeps its unsigned spelling, or a 128-bit mask's low half clears nothing.
    #[test]
    fn a_literal_under_a_cast_wider_than_64_bits_is_never_spelled_negative() {
        let mut codegen = CodeGenerator::new(CodeGenConfig::default());
        let under = |bits| CExpr::Cast {
            ty: CType::Int {
                bits,
                signedness: r2types::Signedness::Unsigned,
            },
            expr: Box::new(CExpr::uint(u64::MAX)),
            role: crate::ast::CastRole::Conversion,
        };
        assert_eq!(
            codegen.generate_expr(&under(128)),
            "(__uint128_t)0xffffffffffffffffULL"
        );
        assert_eq!(codegen.generate_expr(&under(64)), "(uint64_t)-0x1");
    }

    #[test]
    fn test_additive_negative_linear_terms_render_as_subtraction() {
        let symbols = test_table();
        let sym_a = crate::symbol::declare(&symbols, "a");
        let sym_b = crate::symbol::declare(&symbols, "b");
        let mut codegen = CodeGenerator::new(CodeGenConfig::default());
        // The generator renders from the table the fixture declared into.
        codegen.symbols = symbols.borrow().clone();

        let expr = CExpr::binary(
            BinaryOp::Add,
            CExpr::var(sym_a),
            CExpr::binary(BinaryOp::Mul, CExpr::var(sym_b), CExpr::int(-1)),
        );
        assert_eq!(codegen.generate_expr(&expr), "a - b");

        let expr = CExpr::binary(
            BinaryOp::Add,
            CExpr::var(sym_a),
            CExpr::binary(BinaryOp::Mul, CExpr::var(sym_b), CExpr::int(-4)),
        );
        assert_eq!(codegen.generate_expr(&expr), "a - b * 4");
    }

    #[test]
    fn test_string_literal_escaping() {
        let mut codegen = CodeGenerator::new(CodeGenConfig::default());
        let expr = CExpr::StringLit("line1\n\t\"quote\"\\slash\u{0001}".to_string());
        let code = codegen.generate_expr(&expr);
        assert_eq!(code, "\"line1\\n\\t\\\"quote\\\"\\\\slash\\x01\"");
    }

    #[test]
    fn test_comment_text_is_sanitized_at_render_boundary() {
        let mut codegen = CodeGenerator::new(CodeGenConfig::default());
        let code = codegen.generate_stmt(&CStmt::comment("bad */\nnext"));

        assert!(code.contains(r"bad *\/ next"));
        assert!(!code.contains("bad */"));
    }

    #[test]
    fn emission_preserves_placement_owned_local_declarations() {
        let symbols = test_table();
        let x = crate::symbol::declare(&symbols, "x");
        let func = CFunction {
            proof: None,
            declaration_only: None,
            externs: Vec::new(),
            typedefs: Vec::new(),
            aggregates: Vec::new(),
            bitvector_helpers: Vec::new(),
            extern_objects: Vec::new(),
            name: "test".to_string(),
            ret_type: CType::Void,
            params: vec![],
            locals: vec![
                CLocal {
                    ty: CType::i32(),
                    name: x,
                    stack_offset: Some(-8),
                    align: None,
                },
                CLocal {
                    ty: CType::ptr(CType::i8()),
                    name: crate::symbol::declare(&symbols, "p"),
                    stack_offset: Some(-16),
                    align: None,
                },
            ],
            body: vec![
                CStmt::expr(CExpr::assign(CExpr::var(x), CExpr::int(1))),
                CStmt::Return(None),
            ],
            params_known: true,
            variadic: false,
            symbols: std::rc::Rc::new(symbols),
        };

        let code = generate(&func);
        assert!(code.contains("int32_t x;"));
        assert!(code.contains("int8_t* p;"));
        assert!(code.contains("x = 1;"));
        assert!(!code.contains("int32_t x = 1;"));
    }

    /// Each line's depth is the brace nesting it stands in, a closing brace one less; the proof
    /// comment's line is stated (D568).
    #[test]
    fn depths_are_the_brace_nesting_and_the_proof_line_is_stated() {
        let symbols = test_table();
        let x = crate::symbol::declare(&symbols, "x");
        let assign = |value| CStmt::expr(CExpr::assign(CExpr::var(x), CExpr::int(value)));
        let inner = CStmt::If {
            cond: CExpr::var(x),
            then_body: Box::new(CStmt::Block(vec![assign(2), CStmt::Return(None)])),
            else_body: Some(Box::new(CStmt::Block(vec![assign(3)]))),
        };
        let outer = CStmt::If {
            cond: CExpr::var(x),
            then_body: Box::new(CStmt::Block(vec![inner, assign(4)])),
            else_body: None,
        };
        let func = CFunction {
            proof: Some("r2dec proof: test".to_owned()),
            declaration_only: None,
            externs: Vec::new(),
            typedefs: Vec::new(),
            aggregates: Vec::new(),
            bitvector_helpers: Vec::new(),
            extern_objects: Vec::new(),
            name: "nested".to_string(),
            ret_type: CType::Void,
            params: vec![],
            locals: vec![CLocal {
                ty: CType::i32(),
                name: x,
                stack_offset: None,
                align: None,
            }],
            body: vec![outer, assign(1)],
            params_known: true,
            variadic: false,
            symbols: std::rc::Rc::new(symbols),
        };
        let mut codegen = CodeGenerator::new(CodeGenConfig::default());
        let emission = codegen.emit(&prepare_function_for_emission(func), 64);
        let text = emission.definition();
        assert_eq!(emission.depths().len(), text.lines().count());
        let mut open = 0usize;
        for (line, depth) in text.lines().zip(emission.depths()) {
            let closes = line.trim_start().starts_with('}');
            let expected = open - usize::from(closes);
            let indented = (line.len() - line.trim_start().len()) / 4;
            assert_eq!(usize::from(*depth), indented, "{line:?}\n{text}");
            if !line.trim().is_empty() && !line.trim_start().starts_with("int32_t") {
                assert_eq!(usize::from(*depth), expected, "{line:?}\n{text}");
            }
            open = open + line.matches('{').count() - line.matches('}').count();
        }
        let proof = emission.proof_line().expect("the proof comment is written");
        assert!(
            text.lines()
                .nth(proof)
                .expect("a line")
                .contains("r2dec proof: test")
        );
    }
}
