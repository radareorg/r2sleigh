#![feature(rustc_private)]
#![warn(unused_extern_crates)]

extern crate rustc_ast;
extern crate rustc_hir;
extern crate rustc_hir_analysis;
extern crate rustc_lint;
extern crate rustc_middle;
extern crate rustc_session;
extern crate rustc_span;

use clippy_utils::diagnostics::span_lint;
use rustc_ast::LitKind;
use rustc_hir::{Expr, ExprKind, Item, QPath};
use rustc_lint::{LateContext, LateLintPass, LintContext};

dylint_linting::dylint_library!();

mod function_scale;
mod unproven_negative;

rustc_lint::declare_lint!(
    /// A call or field read whose value is a `DisplayNames` outside a rendering path: a spelling
    /// says how to print a thing, not what it does (doc/rewrite_quality_gates.md, "Lints").
    pub DISPLAY_NAMES_OUTSIDE_RENDERING,
    Warn,
    "display spellings may only be read where output is rendered"
);

rustc_lint::declare_lint!(
    /// ### What it does
    ///
    /// Warns when semantic storage/address classification is encoded as
    /// `starts_with` checks against string prefixes such as `tmp:`, `const:`,
    /// `ram:`, `sym.`, or `obj.`.
    ///
    /// ### Why is this bad?
    ///
    /// In r2sleigh those prefixes identify canonical IL/storage/address facts.
    /// Repeating prefix checks across crates creates parallel ownership and lets
    /// render/type/plugin code infer semantics that should arrive through typed
    /// contracts.
    ///
    /// ### Example
    ///
    /// ```rust
    /// if name.starts_with("tmp:") {
    ///     // stringly semantic classification
    /// }
    /// ```
    ///
    /// Use instead:
    ///
    /// ```rust
    /// match storage_kind {
    ///     StorageKind::Temporary => {}
    ///     _ => {}
    /// }
    /// ```
    pub STRING_PREFIX_SEMANTIC_CLASSIFICATION,
    Warn,
    "semantic classification should use typed contracts, not string prefixes"
);

rustc_lint::declare_lint!(
    /// ### What it does
    ///
    /// Warns when internal Rust code embeds radare2 JSON command strings that
    /// are banned as plugin data sources, such as `afcfj`, `afvj`, or `tsj`.
    ///
    /// ### Why is this bad?
    ///
    /// The plugin may expose user-visible commands, but internal analysis must
    /// use typed collector APIs. Re-parsing radare2 command JSON creates a
    /// second source of truth and hides missing typed fields.
    ///
    /// ### Example
    ///
    /// ```rust
    /// let facts = r2.cmd_str("afcfj");
    /// ```
    ///
    /// Use instead a typed collector payload owned by the radare2 seam.
    pub R2_JSON_COMMAND_INTERNAL_SEAM,
    Warn,
    "internal radare2 data seams should use typed collectors, not command JSON"
);

rustc_lint::declare_lint!(
    /// r2dec stripping `ram:` or `const:` off a string: a call target is the identity
    /// `CalleeResolutionFacts` states (AGENTS.md gotcha 7), not an address read from a name.
    pub R2DEC_RAW_CALL_TARGET_ADDRESS_PARSER,
    Warn,
    "r2dec should resolve call targets through CalleeResolutionFacts, not parse names"
);

rustc_lint::declare_lint!(
    /// r2dec calling an r2types builder of callee identity or import/model policy, asking for a
    /// direct-target identity, or reading a resolution request's raw callee map (gotcha 7).
    pub R2DEC_CALL_TARGET_POLICY_OWNERSHIP,
    Warn,
    "r2dec should consume typed callee target policy instead of recomputing it"
);

rustc_lint::declare_lint!(
    /// r2dec building `CalleeResolutionFacts` from raw call targets: r2engine owns callee
    /// resolution and `FunctionFacts` carries it.
    pub R2DEC_CALLEE_RESOLUTION_FALLBACK_OWNERSHIP,
    Warn,
    "r2dec must not synthesize CalleeResolutionFacts; r2engine owns callee resolution"
);

rustc_lint::declare_lint!(
    /// r2dec building a `DecompileRouteFacts`, using a `DecompileRouteKind` as a value or writing
    /// one: r2engine chooses the route and `FunctionFacts` carries it. Reading one is not choosing.
    pub R2DEC_ROUTE_POLICY_OWNERSHIP,
    Warn,
    "r2dec must consume engine route decisions, not own route/refusal policy"
);

rustc_lint::declare_lint!(
    /// r2dec reading a loop, switch or predicate map of `PreparedFunctionCertificates` or
    /// `PredicateFacts`: control proof reaches rendering through `FunctionFacts`.
    pub R2DEC_DIRECT_PREPARED_CONTROL_FACTS,
    Warn,
    "r2dec analysis must consume FunctionFacts control facts instead of prepared predicate maps"
);

rustc_lint::declare_lint!(
    /// r2dec defaulting a missing expression to `CExpr::IntLit(1)` (`unwrap_or`, `unwrap_or_else`):
    /// an unresolved condition rendered `if (1)` is fabricated control; residualize it.
    pub R2DEC_DEFAULT_TRUE_BRANCH_CONDITION,
    Warn,
    "r2dec must not default missing branch predicates to true"
);

rustc_lint::declare_lint!(
    /// ### What it does
    ///
    /// Warns when a facts type answers a rendering decision rather than a fact.
    ///
    /// ### Why is this bad?
    ///
    /// A facts type says what is true about a function. A renderer decides what
    /// to do about it. A method named `should_inline`, `prefers_...` or
    /// `emit_...` moves that decision into the facts, and once it is there every
    /// consumer inherits one renderer's taste as though it were evidence, with
    /// no way to disagree and nothing to check the answer against.
    ///
    /// The names are the tell, so the names are what this checks. A fact is
    /// stated -- `is_`, `has_`, `for_`, `count_of_` -- and reads the same to
    /// every caller. A decision is imperative and reads as advice.
    ///
    /// ### Example
    ///
    /// ```rust
    /// impl FunctionRenderFacts {
    ///     pub fn should_inline_carrier(&self, value: ValueId) -> bool { .. }
    /// }
    /// ```
    ///
    /// Use instead:
    ///
    /// ```rust
    /// impl FunctionRenderFacts {
    ///     pub fn reader_count_for_carrier(&self, value: ValueId) -> usize { .. }
    /// }
    /// ```
    pub FACTS_METHOD_SHAPED_LIKE_A_RENDERING_DECISION,
    Warn,
    "a facts type states what is true; deciding what to render belongs to a renderer"
);

rustc_lint::declare_lint!(
    /// ### What it does
    ///
    /// Warns when a `CStmt::Observed` or `CExpr::Observed` render-observation
    /// node is built as a struct literal anywhere but `r2dec::ast`.
    ///
    /// ### Why is this bad?
    ///
    /// An occurrence carries every observation id it has on one node, and an
    /// observed node never directly wraps another. The constructors in
    /// `r2dec::ast` keep that true by fusing: attaching ids to a node that
    /// already carries some adds them to its set. A literal skips the fusion,
    /// and wrapping an observed node in another rebuilds the old
    /// one-wrapper-per-id chain, whose depth grows with how many cells the
    /// occurrence accounts for. That chain is what overflowed the stack on a
    /// gap that claimed 38,726 cells: every recursive pass over the tree
    /// recursed once per id.
    ///
    /// The seal refuses a nested node with `nested_observation`, which is the
    /// runtime half of this check. The lint is the half that names the line.
    ///
    /// ### Example
    ///
    /// ```rust
    /// CStmt::Observed { ids, stmt: Box::new(rewrite(*stmt)) }
    /// ```
    ///
    /// Use instead:
    ///
    /// ```rust
    /// CStmt::observe_all(ids, rewrite(*stmt))
    /// ```
    pub R2DEC_OBSERVED_LITERAL_CONSTRUCTION,
    Warn,
    "an observation node is built only by the fusing constructors in r2dec::ast"
);

rustc_lint::declare_lint!(
    /// ### What it does
    ///
    /// Warns when a `BTreeMap`, `HashMap`, `BTreeSet` or `HashSet` is keyed
    /// by a function's own entity (`SSAVar`, `VarId`, `ValueId`, `InstId`,
    /// `BlockId`, `OpId`, r2rewrite's `TermId`), or
    /// by a tuple holding one, in any crate of the workspace.
    ///
    /// ### Why is this bad?
    ///
    /// A sealed function numbers its values, instructions and blocks densely
    /// from zero (doc/adr-one-ir.md, ROADMAP D11 and D12). A fact about them
    /// is an index over those ids, built once and shared: a lookup is one
    /// array index and iteration is in id order. A map keyed by an entity is
    /// the side table the IR replaces. Each costs a tree walk or a hash per
    /// lookup, each pass builds its own, and two copies of one relation are
    /// two places for it to disagree.
    ///
    /// The check reads the types written in signatures, fields and aliases,
    /// through any alias, and the type of every `let`. A map built and
    /// consumed inside one expression is not seen.
    ///
    /// ### Example
    ///
    /// ```rust
    /// let mut defs: BTreeMap<ValueId, InstId> = BTreeMap::new();
    /// ```
    ///
    /// Use instead:
    ///
    /// ```rust
    /// let defs = index.definitions(); // an IdVec<ValueId, InstId>
    /// ```
    pub ENTITY_KEYED_MAP,
    Warn,
    "a fact about a function's entities is an index over their dense ids, not a map keyed by them"
);

rustc_lint::declare_lint!(
    /// A cell in an r2engine field, static or signature outside `query::db` is a memo invalidated by hand;
    /// a computed fact is a `Query` (doc/adr-query-database.md, ROADMAP D11). A cell that is no cache says so with `allow`.
    pub CACHE_OUTSIDE_QUERY_DATABASE,
    Warn,
    "a computed program fact lives only in the query database"
);

rustc_lint::declare_lint!(
    /// A `match` on `R2ILOp` outside r2il that names two or more operations, answers in an op property's
    /// type and lets a wildcard that does not ask r2il drop the rest restates a property r2il owns (D41).
    pub R2IL_OP_PROPERTY_OUTSIDE_R2IL,
    Deny,
    "a property of an R2ILOp has one owner in r2il, stated as an exhaustive list"
);

rustc_lint::declare_lint!(
    /// A pattern outside `r2ssa`'s `op.rs` that names `SSAOp::Call` or `SSAOp::CallInd` restates the call
    /// class that `SSAOp::transfer` and `is_call` own (D41).
    pub SSA_CALL_CLASS_OUTSIDE_OP,
    Deny,
    "an SSAOp's call class has one owner in r2ssa, stated as an exhaustive list"
);

rustc_lint::declare_lint!(
    /// A read of the `exhausted` flag through a sealed stage re-checks what `Prepared::seal` and
    /// `Sealed::into_artifact` refused, which makes it a second owner (doc/adr-stable-identity.md, D42).
    pub EXHAUSTED_READ_THROUGH_SEALED_STAGE,
    Deny,
    "a refusal is a property of the stage type; no reader re-checks it"
);

rustc_lint::declare_lint!(
    /// A read of a build's function or context past `BuildFacts`' shape and call-site accessors lets
    /// a callee's statement reach a static phase a kept build does not run again (D289).
    pub BUILD_FACTS_READS_A_CALLEE_FACT,
    Deny,
    "a static phase reads a build's shape and its source's call sites, nothing a callee states"
);

rustc_lint::declare_lint!(
    /// A symbol name is a hint (AGENTS.md, Non-Negotiable 6; D460): its `text` is read only in an
    /// item allowing this lint with a reason from `NAME_READ_REASONS`.
    pub NAME_DECIDES_FACT,
    Deny,
    "a symbol name decides no fact; read its text only in an item that states why"
);

/// Why an item may read a symbol name's text (D460): each allow states one.
pub const NAME_READ_REASONS: [&str; 3] = [
    "printed",
    "handed to an output contract",
    "table lookup by C identifier",
];

rustc_lint::declare_lint_pass!(R2sleighLintPass => [
    DISPLAY_NAMES_OUTSIDE_RENDERING,
    STRING_PREFIX_SEMANTIC_CLASSIFICATION,
    R2_JSON_COMMAND_INTERNAL_SEAM,
    R2DEC_RAW_CALL_TARGET_ADDRESS_PARSER,
    R2DEC_CALL_TARGET_POLICY_OWNERSHIP,
    R2DEC_CALLEE_RESOLUTION_FALLBACK_OWNERSHIP,
    R2DEC_ROUTE_POLICY_OWNERSHIP,
    R2DEC_DIRECT_PREPARED_CONTROL_FACTS,
    R2DEC_DEFAULT_TRUE_BRANCH_CONDITION,
    FACTS_METHOD_SHAPED_LIKE_A_RENDERING_DECISION,
    R2DEC_OBSERVED_LITERAL_CONSTRUCTION,
    ENTITY_KEYED_MAP,
    R2IL_OP_PROPERTY_OUTSIDE_R2IL,
    SSA_CALL_CLASS_OUTSIDE_OP,
    EXHAUSTED_READ_THROUGH_SEALED_STAGE,
    BUILD_FACTS_READS_A_CALLEE_FACT,
    NAME_DECIDES_FACT
]);

#[unsafe(no_mangle)]
pub fn register_lints(sess: &rustc_session::Session, lint_store: &mut rustc_lint::LintStore) {
    dylint_linting::init_config(sess);
    lint_store.register_lints(&[
        DISPLAY_NAMES_OUTSIDE_RENDERING,
        STRING_PREFIX_SEMANTIC_CLASSIFICATION,
        R2_JSON_COMMAND_INTERNAL_SEAM,
        R2DEC_RAW_CALL_TARGET_ADDRESS_PARSER,
        R2DEC_CALL_TARGET_POLICY_OWNERSHIP,
        R2DEC_CALLEE_RESOLUTION_FALLBACK_OWNERSHIP,
        R2DEC_ROUTE_POLICY_OWNERSHIP,
        R2DEC_DIRECT_PREPARED_CONTROL_FACTS,
        R2DEC_DEFAULT_TRUE_BRANCH_CONDITION,
        FACTS_METHOD_SHAPED_LIKE_A_RENDERING_DECISION,
        R2DEC_OBSERVED_LITERAL_CONSTRUCTION,
        ENTITY_KEYED_MAP,
        CACHE_OUTSIDE_QUERY_DATABASE,
        R2IL_OP_PROPERTY_OUTSIDE_R2IL,
        SSA_CALL_CLASS_OUTSIDE_OP,
        EXHAUSTED_READ_THROUGH_SEALED_STAGE,
        function_scale::SCAN_IN_LOOP,
        unproven_negative::UNPROVEN_NEGATIVE,
        BUILD_FACTS_READS_A_CALLEE_FACT,
        NAME_DECIDES_FACT,
    ]);
    lint_store.register_late_lint_pass(Box::new(|_| Box::new(R2sleighLintPass)));
    lint_store.register_late_lint_pass(Box::new(|_| {
        Box::<function_scale::FunctionScale>::default()
    }));
    lint_store.register_late_lint_pass(Box::new(|_| {
        Box::<unproven_negative::UnprovenNegative>::default()
    }));
}

impl<'tcx> LateLintPass<'tcx> for R2sleighLintPass {
    fn check_ty(
        &mut self,
        cx: &LateContext<'tcx>,
        ty: &'tcx rustc_hir::Ty<'tcx, rustc_hir::AmbigArg>,
    ) {
        // A type written inside an expression or a `let` is the `let`
        // check's, which reads the type rustc settled on, written or not;
        // here only signatures, fields and aliases.
        let ty = ty.as_unambig_ty();
        if !written_inside_a_body(cx, ty.hir_id)
            && is_cache_owner_span(cx, ty.span)
            && !clippy_utils::is_in_test(cx.tcx, ty.hir_id)
            && let Some(cell) = written_interior_cell(cx, ty)
        {
            span_lint(
                cx,
                CACHE_OUTSIDE_QUERY_DATABASE,
                ty.span,
                format!("`{cell}` outside the query database; hold a computed fact as a `Query`"),
            );
        }
        if !written_inside_a_body(cx, ty.hir_id)
            && is_entity_index_owner_span(cx, ty.span)
            && !clippy_utils::is_in_test(cx.tcx, ty.hir_id)
            && let Some(collection) = written_entity_keyed_collection(cx, ty)
        {
            span_lint(
                cx,
                ENTITY_KEYED_MAP,
                ty.span,
                format!(
                    "`{collection}` keyed by a function's entity; use an index over dense ids (r2ssa::dense)"
                ),
            );
        }
    }

    fn check_local(&mut self, cx: &LateContext<'tcx>, local: &'tcx rustc_hir::LetStmt<'tcx>) {
        ssa_call_class_pattern(cx, local.pat, local.hir_id);
        // `let _ = ...` binds nothing: the map it reads is someone else's.
        if !matches!(local.pat.kind, rustc_hir::PatKind::Wild)
            && is_entity_index_owner_span(cx, local.pat.span)
            && !clippy_utils::is_in_test(cx.tcx, local.hir_id)
            && let Some(collection) = inferred_entity_keyed_collection(
                cx,
                cx.typeck_results().node_type(local.pat.hir_id),
            )
        {
            span_lint(
                cx,
                ENTITY_KEYED_MAP,
                local.pat.span,
                format!(
                    "`{collection}` keyed by a function's entity; use an index over dense ids (r2ssa::dense)"
                ),
            );
        }
    }

    fn check_item(&mut self, cx: &LateContext<'tcx>, item: &'tcx Item<'tcx>) {
        for span in build_facts_handing_out_its_source(cx, item) {
            span_lint(
                cx,
                BUILD_FACTS_READS_A_CALLEE_FACT,
                span,
                "this hands out the function or its context, whose callee statements a kept build does not read again; expose the one fact a static phase needs",
            );
        }

        if facts_impl_self_name(item).is_some() && !clippy_utils::is_in_test(cx.tcx, item.hir_id())
        {
            for span in rendering_decision_method_names(cx, item) {
                span_lint(
                    cx,
                    FACTS_METHOD_SHAPED_LIKE_A_RENDERING_DECISION,
                    span,
                    "a facts type states what is true; name this for the fact it reports, not for what a renderer should do with it",
                );
            }
        }
    }

    fn check_expr(&mut self, cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) {
        if reads_a_symbol_name(cx, expr) {
            span_lint(
                cx,
                NAME_DECIDES_FACT,
                expr.span,
                "a symbol name's text is read here; allow `name_decides_fact` on the item with one of its reasons, or decide from a fact",
            );
        }
        match expr.kind {
            ExprKind::Let(condition) => ssa_call_class_pattern(cx, condition.pat, expr.hir_id),
            ExprKind::Match(_, arms, _)
                if arms.iter().any(|arm| defaults_the_rest(cx, arm, is_ssa_op)) =>
            {
                for arm in arms {
                    ssa_call_class_pattern(cx, arm.pat, arm.hir_id);
                }
            }
            _ => {}
        }

        if let Some(method) = build_facts_disallowed_read(cx, expr) {
            span_lint(
                cx,
                BUILD_FACTS_READS_A_CALLEE_FACT,
                expr.span,
                format!(
                    "`BuildFacts` reads `{method}`, which no build's shape or source call site states; a callee's statement would reach a static phase (D289)"
                ),
            );
        }

        if let Some(stage) = exhausted_read_through_sealed_stage(cx, expr) {
            span_lint(
                cx,
                EXHAUSTED_READ_THROUGH_SEALED_STAGE,
                expr.span.source_callsite(),
                format!(
                    "this reads `exhausted` through a `{stage}`, which no exhausted pass can build; the seal refuses it, so a reader does not re-check"
                ),
            );
        }

        if let Some(answer) = r2il_op_property_match(cx, expr) {
            span_lint(
                cx,
                R2IL_OP_PROPERTY_OUTSIDE_R2IL,
                expr.span.source_callsite(),
                format!(
                    "this `match` on `R2ILOp` answers `{answer}` and its wildcard drops every other operation; read the property from r2il or add it there as an exhaustive list"
                ),
            );
        }

        if let ExprKind::Struct(qpath, ..) = expr.kind
            && constructs_observation_node(cx, qpath, expr.hir_id)
            && !is_r2dec_ast_span(cx, expr.span)
        {
            span_lint(
                cx,
                R2DEC_OBSERVED_LITERAL_CONSTRUCTION,
                expr.span,
                "build an observation node with `observe_one` or `observe_all`, which fuse its ids into one set",
            );
        }

        if is_canonical_ssa_var_classifier(cx, expr) {
            return;
        }

        if reads_display_names(cx, expr)
            && !is_display_name_rendering_span(cx, expr.span)
            && !clippy_utils::is_in_test(cx.tcx, expr.hir_id)
        {
            span_lint(
                cx,
                DISPLAY_NAMES_OUTSIDE_RENDERING,
                expr.span,
                "display spellings are for rendering; classify behaviour from typed evidence instead",
            );
        }

        if let ExprKind::MethodCall(method, _receiver, [arg], _) = expr.kind
            && method.ident.as_str() == "starts_with"
            && semantic_prefix_literal(arg)
        {
            span_lint(
                cx,
                STRING_PREFIX_SEMANTIC_CLASSIFICATION,
                expr.span,
                "semantic storage/address classification by string prefix; use a typed classifier owned by the canonical fact producer",
            );
        }

        if is_r2dec_path(cx, expr) && raw_call_target_address_parser_expr(cx, expr) {
            span_lint(
                cx,
                R2DEC_RAW_CALL_TARGET_ADDRESS_PARSER,
                expr.span,
                "r2dec must resolve call targets through CalleeResolutionFacts, not parse addresses from `ram:`/`const:` names",
            );
        }

        if is_r2dec_path(cx, expr) && call_target_policy_ownership_expr(cx, expr) {
            span_lint(
                cx,
                R2DEC_CALL_TARGET_POLICY_OWNERSHIP,
                expr.span,
                "r2dec must consume the typed callee target policy contract instead of recomputing imported/modeled policy",
            );
        }

        if is_r2dec_path(cx, expr)
            && called_builder(cx, expr)
                .is_some_and(|called| CALLEE_RESOLUTION_BUILDERS.contains(&called))
        {
            span_lint(
                cx,
                R2DEC_CALLEE_RESOLUTION_FALLBACK_OWNERSHIP,
                expr.span,
                "r2dec must not synthesize CalleeResolutionFacts from raw call targets; pass the r2engine-owned resolution contract",
            );
        }

        if is_r2dec_path(cx, expr)
            && !clippy_utils::is_in_test(cx.tcx, expr.hir_id)
            && selects_a_route(cx, expr)
        {
            span_lint(
                cx,
                R2DEC_ROUTE_POLICY_OWNERSHIP,
                expr.span,
                "r2dec selects a route here; r2engine chooses the route and FunctionFacts carries it",
            );
        }

        if is_r2dec_path(cx, expr)
            && !clippy_utils::is_in_test(cx.tcx, expr.hir_id)
            && reads_prepared_control_facts(cx, expr)
        {
            span_lint(
                cx,
                R2DEC_DIRECT_PREPARED_CONTROL_FACTS,
                expr.span,
                "r2dec must read branch/switch proof from FunctionFacts, not prepared SSA predicate maps or local selector inference",
            );
        }

        if is_r2dec_path(cx, expr) && defaults_a_condition_to_true(cx, expr) {
            span_lint(
                cx,
                R2DEC_DEFAULT_TRUE_BRANCH_CONDITION,
                expr.span,
                "r2dec must residualize unresolved branch predicates instead of rendering if (1)",
            );
        }

        if forbidden_r2_json_command_literal(expr) {
            span_lint(
                cx,
                R2_JSON_COMMAND_INTERNAL_SEAM,
                expr.span,
                "internal analysis must use typed radare2 collector APIs instead of JSON command strings",
            );
        }
    }
}

fn semantic_prefix_literal(expr: &Expr<'_>) -> bool {
    let ExprKind::Lit(lit) = expr.kind else {
        return false;
    };
    let LitKind::Str(symbol, _) = lit.node else {
        return false;
    };
    matches!(
        symbol.as_str(),
        "tmp:" | "const:" | "ram:" | "reg:" | "space" | "sym." | "obj." | "reloc."
    )
}

fn forbidden_r2_json_command_literal(expr: &Expr<'_>) -> bool {
    let ExprKind::Lit(lit) = expr.kind else {
        return false;
    };
    let LitKind::Str(symbol, _) = lit.node else {
        return false;
    };
    let text = symbol.as_str();
    let command = text.split_whitespace().next().unwrap_or(text.as_ref());
    matches!(command, "afcfj" | "afvj" | "tsj")
}

/// The route types r2engine chooses and `FunctionFacts` carries (`r2types`).
const ROUTE_TYPES: [&str; 2] = ["DecompileRouteFacts", "DecompileRouteKind"];

fn is_route_type(cx: &LateContext<'_>, def_id: rustc_span::def_id::DefId) -> bool {
    ROUTE_TYPES.contains(&cx.tcx.item_name(def_id).as_str())
}

/// The name of the struct or enum `ty` is, behind references.
fn adt_name(cx: &LateContext<'_>, ty: rustc_middle::ty::Ty<'_>) -> Option<rustc_span::Symbol> {
    match ty.peel_refs().kind() {
        rustc_middle::ty::Adt(adt, _) => Some(cx.tcx.item_name(adt.did())),
        _ => None,
    }
}

/// Whether `expr` builds a route: a route struct literal, a route kind used as a value rather
/// than compared, or a write through a route-typed place. Reading one is not selecting it.
fn selects_a_route(cx: &LateContext<'_>, expr: &Expr<'_>) -> bool {
    use rustc_hir::def::{CtorOf, DefKind, Res};
    let typeck = cx.typeck_results();
    let is_route = |ty| adt_name(cx, ty).is_some_and(|name| ROUTE_TYPES.contains(&name.as_str()));
    match expr.kind {
        ExprKind::Struct(..) => is_route(typeck.expr_ty(expr)),
        ExprKind::Assign(place, ..) | ExprKind::AssignOp(_, place, _) => {
            is_route(typeck.expr_ty(place))
        }
        ExprKind::Path(ref qpath) => {
            let Res::Def(DefKind::Ctor(CtorOf::Variant, _), ctor) =
                cx.qpath_res(qpath, expr.hir_id)
            else {
                return false;
            };
            // A comparison reads the kind; an assignment is reported once, at the write.
            let read_or_written = clippy_utils::get_parent_expr(cx, expr).is_some_and(|parent| {
                matches!(
                    parent.kind,
                    ExprKind::Binary(op, ..)
                        if matches!(op.node, rustc_hir::BinOpKind::Eq | rustc_hir::BinOpKind::Ne)
                ) || matches!(parent.kind, ExprKind::Assign(..) | ExprKind::AssignOp(..))
            });
            !read_or_written && is_route_type(cx, cx.tcx.parent(cx.tcx.parent(ctor)))
        }
        _ => false,
    }
}

/// The prepared control maps a renderer reads only through `FunctionFacts`: each type with its
/// control fields (`r2ssa`).
const PREPARED_CONTROL_FIELDS: [(&str, &[&str]); 2] = [
    ("PreparedFunctionCertificates", &["loops", "switches"]),
    ("PredicateFacts", &["predicates", "switches"]),
];

/// Whether `expr` reads a loop, switch or predicate map of the prepared SSA artifact.
fn reads_prepared_control_facts(cx: &LateContext<'_>, expr: &Expr<'_>) -> bool {
    let ExprKind::Field(base, field) = expr.kind else {
        return false;
    };
    let Some(owner) = adt_name(cx, cx.typeck_results().expr_ty(base)) else {
        return false;
    };
    PREPARED_CONTROL_FIELDS
        .iter()
        .any(|(ty, fields)| owner.as_str() == *ty && fields.contains(&field.as_str()))
}

/// Whether `expr` is `.unwrap_or(CExpr::IntLit(1))` or `.unwrap_or_else(|| CExpr::IntLit(1))`:
/// a missing expression rendered as true.
fn defaults_a_condition_to_true(cx: &LateContext<'_>, expr: &Expr<'_>) -> bool {
    let ExprKind::MethodCall(method, _, [default], _) = expr.kind else {
        return false;
    };
    let default = match (method.ident.as_str(), default.kind) {
        ("unwrap_or", _) => default,
        ("unwrap_or_else", ExprKind::Closure(closure)) => cx.tcx.hir_body(closure.body).value,
        _ => return false,
    };
    is_int_lit_one(cx, default)
}

/// `CExpr::IntLit(1)`, by what the constructor resolves to.
fn is_int_lit_one(cx: &LateContext<'_>, expr: &Expr<'_>) -> bool {
    use rustc_hir::def::{CtorOf, DefKind, Res};
    let ExprKind::Call(ctor, [value]) = expr.kind else {
        return false;
    };
    let ExprKind::Path(ref qpath) = ctor.kind else {
        return false;
    };
    let Res::Def(DefKind::Ctor(CtorOf::Variant, _), ctor) = cx.qpath_res(qpath, ctor.hir_id) else {
        return false;
    };
    let variant = cx.tcx.parent(ctor);
    let ExprKind::Lit(lit) = value.kind else {
        return false;
    };
    matches!(lit.node, LitKind::Int(n, _) if n.get() == 1)
        && cx.tcx.item_name(variant).as_str() == "IntLit"
        && cx.tcx.item_name(cx.tcx.parent(variant)).as_str() == "CExpr"
}

/// Whether `expr` strips `ram:` or `const:` off a string: an address read from a name.
fn raw_call_target_address_parser_expr(cx: &LateContext<'_>, expr: &Expr<'_>) -> bool {
    let ExprKind::MethodCall(method, receiver, [prefix], _) = expr.kind else {
        return false;
    };
    let on_a_string = (cx.typeck_results().expr_ty_adjusted(receiver))
        .peel_refs()
        .is_str();
    let address_prefix = matches!(prefix.kind, ExprKind::Lit(lit)
        if matches!(lit.node, LitKind::Str(symbol, _) if matches!(symbol.as_str(), "ram:" | "const:")));
    on_a_string
        && address_prefix
        && matches!(method.ident.as_str(), "strip_prefix" | "trim_start_matches")
}

/// What builds a callee's identity or import/model policy, which `CalleeResolutionFacts` states
/// (AGENTS.md gotcha 7): each `(type, method)` of `r2types`.
const CALLEE_POLICY_BUILDERS: [(&str, &str); 3] = [
    ("CalleeIdentity", "from_direct_target"),
    ("CalleeIdentity", "is_import_policy_authorized"),
    ("InterprocSummaryView", "helper_view_for_name"),
];

/// What builds callee resolution from raw call targets, which r2engine owns.
const CALLEE_RESOLUTION_BUILDERS: [(&str, &str); 1] =
    [("CalleeResolutionFacts", "from_direct_call_targets")];

/// Whether `expr` builds a callee policy: a builder call, a direct-target identity request, or a
/// read of the raw callee map a resolution request carries.
fn call_target_policy_ownership_expr(cx: &LateContext<'_>, expr: &Expr<'_>) -> bool {
    let typeck = cx.typeck_results();
    let named = |ty, name: &str| adt_name(cx, ty).is_some_and(|ty| ty.as_str() == name);
    match expr.kind {
        ExprKind::Call(..) | ExprKind::MethodCall(..) => {
            called_builder(cx, expr).is_some_and(|called| CALLEE_POLICY_BUILDERS.contains(&called))
        }
        ExprKind::Struct(_, fields, _) => named(
            typeck.expr_ty(expr),
            "CalleeTargetIdentityRequest",
        ) && fields.iter().any(|field| {
            field.ident.as_str() == "direct_target_context"
                && matches!(field.expr.kind, ExprKind::Call(ctor, _) if is_some_ctor(cx, ctor))
        }),
        ExprKind::Field(base, field) => {
            field.as_str() == "callee_facts"
                && named(typeck.expr_ty(base), "CalleeTargetResolutionRequest")
        }
        _ => false,
    }
}

/// What a path expression names.
fn resolved(cx: &LateContext<'_>, expr: &Expr<'_>) -> Option<rustc_span::def_id::DefId> {
    let ExprKind::Path(ref qpath) = expr.kind else {
        return None;
    };
    cx.qpath_res(qpath, expr.hir_id).opt_def_id()
}

/// Whether `ctor` is `Option::Some`.
fn is_some_ctor(cx: &LateContext<'_>, ctor: &Expr<'_>) -> bool {
    resolved(cx, ctor).is_some_and(|ctor| {
        let enumeration = cx.tcx.parent(cx.tcx.parent(ctor));
        cx.tcx
            .is_diagnostic_item(rustc_span::sym::Option, enumeration)
            && cx.tcx.item_name(ctor).as_str() == "Some"
    })
}

/// The builder `expr` calls, as its `(type, method)` entry in the callee builder tables.
fn called_builder(cx: &LateContext<'_>, expr: &Expr<'_>) -> Option<(&'static str, &'static str)> {
    let def_id = match expr.kind {
        ExprKind::Call(callee, _) => resolved(cx, callee)?,
        ExprKind::MethodCall(..) => cx.typeck_results().type_dependent_def_id(expr.hir_id)?,
        _ => return None,
    };
    let owner = cx.tcx.parent(def_id);
    if !matches!(
        cx.tcx.def_kind(owner),
        rustc_hir::def::DefKind::Impl { of_trait: false }
    ) {
        return None;
    }
    let ty = cx
        .tcx
        .type_of(owner)
        .instantiate_identity()
        .skip_normalization();
    let rustc_middle::ty::Adt(adt, _) = ty.kind() else {
        return None;
    };
    let (ty, method) = (cx.tcx.item_name(adt.did()), cx.tcx.item_name(def_id));
    CALLEE_POLICY_BUILDERS
        .iter()
        .chain(&CALLEE_RESOLUTION_BUILDERS)
        .find(|(known_ty, known)| ty.as_str() == *known_ty && method.as_str() == *known)
        .copied()
}

fn is_r2dec_path(cx: &LateContext<'_>, expr: &Expr<'_>) -> bool {
    let filename = cx.sess().source_map().span_to_filename(expr.span);
    format!("{filename:?}").contains("crates/r2dec/src/")
}

/// Whether `expr` reaches the display-name carrier: a call or field read whose value is one.
fn reads_display_names(cx: &LateContext<'_>, expr: &Expr<'_>) -> bool {
    let reaches = matches!(
        expr.kind,
        ExprKind::MethodCall(..) | ExprKind::Call(..) | ExprKind::Field(..)
    );
    reaches
        && adt_name(cx, cx.typeck_results().expr_ty(expr))
            .is_some_and(|name| name.as_str() == "DisplayNames")
}

/// The files allowed to read a display spelling.
///
/// `r2source` owns the carrier, and `r2dec` renders. `r2ssa` fills it from the
/// snapshot, which is a copy rather than a reading, and is allowed for that.
fn is_display_name_rendering_span(cx: &LateContext<'_>, span: rustc_span::Span) -> bool {
    let filename = cx.sess().source_map().span_to_filename(span);
    let filename = format!("{filename:?}");
    filename.contains("crates/r2source/src/display_names.rs")
        || filename.contains("crates/r2dec/src/")
        || filename.contains("crates/r2ssa/src/function/")
        || filename.contains("crates/r2types/src/function_facts/")
}

/// Whether a struct expression builds the `Observed` variant of `CStmt` or
/// `CExpr`, by what the path resolves to rather than how it is spelled, so
/// `Self::Observed { .. }` and a renamed import are caught too.
fn constructs_observation_node(
    cx: &LateContext<'_>,
    qpath: &QPath<'_>,
    hir_id: rustc_hir::HirId,
) -> bool {
    let rustc_hir::def::Res::Def(rustc_hir::def::DefKind::Variant, variant) =
        cx.qpath_res(qpath, hir_id)
    else {
        return false;
    };
    cx.tcx.item_name(variant).as_str() == "Observed"
        && matches!(
            cx.tcx.item_name(cx.tcx.parent(variant)).as_str(),
            "CStmt" | "CExpr"
        )
}

/// The one module that owns the observation node's canonical form.
fn is_r2dec_ast_span(cx: &LateContext<'_>, span: rustc_span::Span) -> bool {
    let filename = cx.sess().source_map().span_to_filename(span);
    format!("{filename:?}").contains("crates/r2dec/src/ast.rs")
}

/// The crates whose facts about a function become indexes over its dense ids.
fn is_entity_index_owner_span(cx: &LateContext<'_>, span: rustc_span::Span) -> bool {
    let filename = format!("{:?}", cx.sess().source_map().span_to_filename(span));
    filename.contains("crates/") && filename.contains("/src/")
}

/// Whether `span` is r2engine's, outside the query database and the panic plumbing.
fn is_cache_owner_span(cx: &LateContext<'_>, span: rustc_span::Span) -> bool {
    let filename = format!("{:?}", cx.sess().source_map().span_to_filename(span));
    filename.contains("crates/r2engine/src/")
        && !filename.contains("crates/r2engine/src/query/db.rs")
        && !filename.contains("crates/r2engine/src/isolation.rs")
}

const INTERIOR_CELLS: &[&str] = &[
    "Mutex", "RwLock", "RefCell", "OnceCell", "OnceLock", "LazyLock",
];

/// The cell's name, when `ty` is written as one that can hold a value computed after construction.
fn written_interior_cell(cx: &LateContext<'_>, ty: &rustc_hir::Ty<'_>) -> Option<&'static str> {
    let rustc_hir::TyKind::Path(QPath::Resolved(None, path)) = ty.kind else {
        return None;
    };
    let rustc_hir::def::Res::Def(_, cell) = path.res else {
        return None;
    };
    let name = cx.tcx.item_name(cell);
    INTERIOR_CELLS
        .iter()
        .copied()
        .find(|known| name.as_str() == *known)
}

/// Whether a written type sits in an expression or a `let` of the item that
/// holds it, rather than in its signature or fields.
fn written_inside_a_body(cx: &LateContext<'_>, ty: rustc_hir::HirId) -> bool {
    use rustc_hir::Node;
    cx.tcx
        .hir_parent_iter(ty)
        .map(|(_, node)| node)
        .take_while(|node| {
            !matches!(
                node,
                Node::Item(_) | Node::ImplItem(_) | Node::TraitItem(_) | Node::ForeignItem(_)
            )
        })
        .any(|node| matches!(node, Node::Expr(_) | Node::LetStmt(_)))
}

/// The identities a sealed function numbers densely.
const FUNCTION_ENTITIES: &[&str] = &[
    "SSAVar", "VarId", "ValueId", "InstId", "BlockId", "OpId", "TermId",
];

const KEYED_COLLECTIONS: &[&str] = &["BTreeMap", "HashMap", "BTreeSet", "HashSet"];

/// The collection's name, when `ty` is written as an ordered or hashed map or
/// set whose key is a function entity, read through any alias.
fn written_entity_keyed_collection<'tcx>(
    cx: &LateContext<'tcx>,
    ty: &rustc_hir::Ty<'tcx>,
) -> Option<&'static str> {
    // Only a path can name a collection; lowering anything else is wasted work.
    let rustc_hir::TyKind::Path(_) = ty.kind else {
        return None;
    };
    inferred_entity_keyed_collection(cx, rustc_hir_analysis::lower_ty(cx.tcx, ty))
}

/// The same, for a type rustc inferred.
fn inferred_entity_keyed_collection(
    cx: &LateContext<'_>,
    ty: rustc_middle::ty::Ty<'_>,
) -> Option<&'static str> {
    let rustc_middle::ty::Adt(collection, args) = ty.kind() else {
        return None;
    };
    let name = cx.tcx.get_diagnostic_name(collection.did())?;
    let collection = KEYED_COLLECTIONS
        .iter()
        .find(|keyed| name.as_str() == **keyed)?;
    is_entity_key(cx, args.types().next()?).then_some(*collection)
}

/// Whether a key is a function entity, a reference to one, or a tuple holding one.
fn is_entity_key(cx: &LateContext<'_>, key: rustc_middle::ty::Ty<'_>) -> bool {
    match key.kind() {
        rustc_middle::ty::Adt(key, _) => {
            FUNCTION_ENTITIES.contains(&cx.tcx.item_name(key.did()).as_str())
        }
        rustc_middle::ty::Ref(_, key, _) => is_entity_key(cx, *key),
        rustc_middle::ty::Tuple(keys) => keys.iter().any(|key| is_entity_key(cx, key)),
        _ => false,
    }
}

/// Verb forms that ask what to do rather than state what is so.
const RENDERING_DECISION_PREFIXES: [&str; 8] = [
    "should_",
    "prefers_",
    "prefer_",
    "wants_",
    "emit_",
    "suppress_",
    "elide_",
    "inline_",
];

/// Whether this item declares methods on a type whose job is stating facts.
fn facts_impl_self_name(item: &Item<'_>) -> Option<String> {
    let rustc_hir::ItemKind::Impl(impl_item) = item.kind else {
        return None;
    };
    if impl_item.of_trait.is_some() {
        return None;
    }
    let rustc_hir::TyKind::Path(rustc_hir::QPath::Resolved(_, path)) = impl_item.self_ty.kind
    else {
        return None;
    };
    let name = path.segments.last()?.ident.name.to_string();
    name.ends_with("Facts").then_some(name)
}

/// Method names on a facts type that read as advice to a renderer.
fn rendering_decision_method_names(cx: &LateContext<'_>, item: &Item<'_>) -> Vec<rustc_span::Span> {
    let rustc_hir::ItemKind::Impl(impl_item) = item.kind else {
        return Vec::new();
    };
    impl_item
        .items
        .iter()
        .filter_map(|entry| {
            let def_id = entry.owner_id.to_def_id();
            let name = cx.tcx.item_name(def_id).to_string();
            RENDERING_DECISION_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix))
                .then(|| cx.tcx.def_span(def_id))
        })
        .collect()
}

fn is_canonical_ssa_var_classifier(cx: &LateContext<'_>, expr: &Expr<'_>) -> bool {
    let filename = cx.sess().source_map().span_to_filename(expr.span);
    format!("{filename:?}").contains("crates/r2ssa/src/var.rs")
}

/// What a `match` on `R2ILOp` outside r2il answers, when it restates an op property (D41).
fn r2il_op_property_match<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) -> Option<String> {
    let ExprKind::Match(scrutinee, arms, _) = expr.kind else {
        return None;
    };
    let site = expr.span.source_callsite();
    let filename = format!("{:?}", cx.sess().source_map().span_to_filename(site));
    if !filename.contains("crates/") || filename.contains("crates/r2il/") {
        return None;
    }
    let typeck = cx.typeck_results();
    if !is_r2il_op_or_option(cx, typeck.expr_ty(scrutinee)) {
        return None;
    }
    let answer = typeck.expr_ty(expr);
    if !answers_an_op_property(cx, answer) || clippy_utils::is_in_test(cx.tcx, expr.hir_id) {
        return None;
    }
    // One operation named is "is it this one", not a class of them.
    let mut named = arms
        .iter()
        .flat_map(|arm| named_r2il_variants(cx, arm.pat))
        .collect::<Vec<_>>();
    named.sort_unstable_by_key(|variant| variant.index);
    named.dedup();
    let drops = arms
        .iter()
        .any(|arm| defaults_the_rest(cx, arm, is_r2il_op) && !asks_r2il(cx, arm.body));
    (named.len() >= 2 && drops).then(|| answer.to_string())
}

/// Lints a pattern outside `r2ssa`'s `op.rs` that names `SSAOp::Call` or `SSAOp::CallInd` where a
/// default arm takes every other operation: a `matches!`, a wildcard `match`, an `if let` (D41).
fn ssa_call_class_pattern(cx: &LateContext<'_>, pat: &rustc_hir::Pat<'_>, at: rustc_hir::HirId) {
    let site = pat.span.source_callsite();
    let filename = format!("{:?}", cx.sess().source_map().span_to_filename(site));
    if !filename.contains("crates/") || filename.contains("crates/r2ssa/src/op.rs") {
        return;
    }
    let Some(name) = named_ssa_call_variant(cx, pat) else {
        return;
    };
    if clippy_utils::is_in_test(cx.tcx, at) {
        return;
    }
    span_lint(
        cx,
        SSA_CALL_CLASS_OUTSIDE_OP,
        site,
        format!(
            "this pattern names `SSAOp::{name}`; read the call class from `SSAOp::transfer` or `is_call`, which r2ssa states as an exhaustive list"
        ),
    );
}

/// The first `SSAOp` call variant a pattern names, at any depth.
fn named_ssa_call_variant(cx: &LateContext<'_>, pat: &rustc_hir::Pat<'_>) -> Option<String> {
    use rustc_hir::def::{CtorOf, DefKind, Res};
    let mut named = None;
    pat.walk_always(|pat| {
        let qpath = match &pat.kind {
            rustc_hir::PatKind::Struct(qpath, ..) | rustc_hir::PatKind::TupleStruct(qpath, ..) => {
                qpath
            }
            rustc_hir::PatKind::Expr(rustc_hir::PatExpr {
                kind: rustc_hir::PatExprKind::Path(qpath),
                ..
            }) => qpath,
            _ => return,
        };
        let variant = match cx.qpath_res(qpath, pat.hir_id) {
            Res::Def(DefKind::Variant, variant) => variant,
            Res::Def(DefKind::Ctor(CtorOf::Variant, _), ctor) => cx.tcx.parent(ctor),
            _ => return,
        };
        let name = cx.tcx.item_name(variant);
        if named.is_none()
            && matches!(name.as_str(), "Call" | "CallInd")
            && cx.tcx.item_name(cx.tcx.parent(variant)).as_str() == "SSAOp"
        {
            named = Some(name.to_string());
        }
    });
    named
}

/// An `R2ILOp`, or an `Option` of one, behind references.
fn is_r2il_op_or_option(cx: &LateContext<'_>, ty: rustc_middle::ty::Ty<'_>) -> bool {
    match ty.peel_refs().kind() {
        rustc_middle::ty::Adt(holder, args)
            if cx.tcx.item_name(holder.did()).as_str() == "Option" =>
        {
            args.types()
                .next()
                .is_some_and(|inner| is_r2il_op(cx, inner))
        }
        _ => is_r2il_op(cx, ty),
    }
}

fn is_r2il_op(cx: &LateContext<'_>, ty: rustc_middle::ty::Ty<'_>) -> bool {
    matches!(ty.peel_refs().kind(), rustc_middle::ty::Adt(op, _) if cx.tcx.item_name(op.did()).as_str() == "R2ILOp")
}

/// `bool`, or a type an `R2ILOp` property answers in, bare or in an `Option`, `Vec`, slice or
/// array, or references to them.
fn answers_an_op_property(cx: &LateContext<'_>, ty: rustc_middle::ty::Ty<'_>) -> bool {
    use rustc_middle::ty::{Adt, Array, Bool, Slice};
    let named = |ty: rustc_middle::ty::Ty<'_>| match ty.peel_refs().kind() {
        Adt(item, _) => Some(cx.tcx.item_name(item.did())),
        _ => None,
    };
    let is_property = |ty: rustc_middle::ty::Ty<'_>| {
        named(ty).is_some_and(|name| R2IL_OP_PROPERTY_TYPES.contains(&name.as_str()))
    };
    match ty.peel_refs().kind() {
        Bool => true,
        Slice(element) | Array(element, _) => is_property(*element),
        Adt(holder, args)
            if matches!(cx.tcx.item_name(holder.did()).as_str(), "Option" | "Vec") =>
        {
            args.types().next().is_some_and(is_property)
        }
        _ => is_property(ty),
    }
}

/// The types `R2ILOp`'s own property methods answer in (`output`, `value_use`, `transfer`, `memory_accesses`).
const R2IL_OP_PROPERTY_TYPES: [&str; 4] =
    ["Varnode", "ValueUse", "ControlTransfer", "MemoryAccess"];

/// The `R2ILOp` variants a pattern names, at any depth.
fn named_r2il_variants(
    cx: &LateContext<'_>,
    pat: &rustc_hir::Pat<'_>,
) -> Vec<rustc_span::def_id::DefId> {
    use rustc_hir::def::{CtorOf, DefKind, Res};
    let mut named = Vec::new();
    pat.walk_always(|pat| {
        let qpath = match &pat.kind {
            rustc_hir::PatKind::Struct(qpath, ..) | rustc_hir::PatKind::TupleStruct(qpath, ..) => {
                qpath
            }
            rustc_hir::PatKind::Expr(rustc_hir::PatExpr {
                kind: rustc_hir::PatExprKind::Path(qpath),
                ..
            }) => qpath,
            _ => return,
        };
        let variant = match cx.qpath_res(qpath, pat.hir_id) {
            Res::Def(DefKind::Variant, variant) => variant,
            Res::Def(DefKind::Ctor(CtorOf::Variant, _), ctor) => cx.tcx.parent(ctor),
            _ => return,
        };
        if cx.tcx.item_name(cx.tcx.parent(variant)).as_str() == "R2ILOp" {
            named.push(variant);
        }
    });
    named
}

/// An unguarded `_` or bare binding: the arm every operation not named above falls into.
fn is_catch_all(arm: &rustc_hir::Arm<'_>) -> bool {
    arm.guard.is_none()
        && matches!(
            arm.pat.kind,
            rustc_hir::PatKind::Wild | rustc_hir::PatKind::Binding(_, _, _, None)
        )
}

/// Whether an arm takes every operation the others do not name: a top-level catch-all, or an
/// unguarded `_` or binding of the operation inside a wrapper, as in `Some(_)`.
fn defaults_the_rest<'tcx>(
    cx: &LateContext<'tcx>,
    arm: &rustc_hir::Arm<'tcx>,
    is_op: fn(&LateContext<'tcx>, rustc_middle::ty::Ty<'tcx>) -> bool,
) -> bool {
    if is_catch_all(arm) {
        return true;
    }
    let typeck = cx.typeck_results();
    let mut found = false;
    arm.guard.is_none().then(|| {
        arm.pat.walk_always(|pat| {
            found |= matches!(
                pat.kind,
                rustc_hir::PatKind::Wild | rustc_hir::PatKind::Binding(_, _, _, None)
            ) && is_op(cx, typeck.pat_ty(pat));
        });
    });
    found
}

fn is_ssa_op(cx: &LateContext<'_>, ty: rustc_middle::ty::Ty<'_>) -> bool {
    matches!(ty.peel_refs().kind(), rustc_middle::ty::Adt(op, _) if cx.tcx.item_name(op.did()).as_str() == "SSAOp")
}

/// Whether an arm defers to r2il: it calls a method on an `R2ILOp`.
fn asks_r2il<'tcx>(cx: &LateContext<'tcx>, body: &'tcx Expr<'tcx>) -> bool {
    let typeck = cx.typeck_results();
    clippy_utils::visitors::for_each_expr(cx.tcx, body, |expr| match expr.kind {
        ExprKind::MethodCall(_, receiver, ..) if is_r2il_op(cx, typeck.expr_ty(receiver)) => {
            std::ops::ControlFlow::Break(())
        }
        _ => std::ops::ControlFlow::Continue(()),
    })
    .is_some()
}

/// What `BuildFacts` may read of the function and its context: the shape, and the call sites the
/// source names (D289). Every other read is denied.
const BUILD_FACTS_READS: [&str; 15] = [
    "entry",
    "root",
    "block_addrs",
    "cfg",
    "domtree",
    "predecessors",
    "successors",
    "dominates",
    "stack_pointer_carrier",
    "register_projection",
    "raw_call_site_at",
    "raw_call_slot_at",
    "is_tail_call_site",
    "slot_target",
    "callee_linkage",
];

/// The types `BuildFacts` wraps: a static phase reaches them only through its allowed reads.
const BUILD_FACTS_SOURCES: [&str; 2] = ["SSAFunction", "SourceMachineContext"];

fn is_build_facts_span(cx: &LateContext<'_>, span: rustc_span::Span) -> bool {
    let filename = format!("{:?}", cx.sess().source_map().span_to_filename(span));
    filename.contains("crates/r2ssa/src/") && filename.contains("build_facts.rs")
}

fn is_build_facts_source(cx: &LateContext<'_>, ty: rustc_middle::ty::Ty<'_>) -> bool {
    matches!(ty.peel_refs().kind(), rustc_middle::ty::Adt(adt, _)
        if BUILD_FACTS_SOURCES.contains(&cx.tcx.item_name(adt.did()).as_str()))
}

/// A method `BuildFacts`' module calls on the function or its context that no allowed read names.
fn build_facts_disallowed_read<'tcx>(
    cx: &LateContext<'tcx>,
    expr: &'tcx Expr<'tcx>,
) -> Option<String> {
    if !is_build_facts_span(cx, expr.span) {
        return None;
    }
    let read = match expr.kind {
        ExprKind::MethodCall(segment, receiver, ..)
            if is_build_facts_source(cx, cx.typeck_results().expr_ty(receiver)) =>
        {
            segment.ident.name
        }
        ExprKind::Field(base, field)
            if is_build_facts_source(cx, cx.typeck_results().expr_ty(base)) =>
        {
            field.name
        }
        // A method named by path, `.and_then(SourceMachineContext::read)`.
        ExprKind::Path(ref qpath) => match cx.qpath_res(qpath, expr.hir_id) {
            rustc_hir::def::Res::Def(rustc_hir::def::DefKind::AssocFn, def_id) => {
                let owner = cx.tcx.parent(def_id);
                // A trait's method has no self type to read; only an inherent impl's names one.
                if !matches!(
                    cx.tcx.def_kind(owner),
                    rustc_hir::def::DefKind::Impl { of_trait: false }
                ) {
                    return None;
                }
                let ty = cx
                    .tcx
                    .type_of(owner)
                    .instantiate_identity()
                    .skip_normalization();
                if !is_build_facts_source(cx, ty) {
                    return None;
                }
                cx.tcx.item_name(def_id)
            }
            _ => return None,
        },
        _ => return None,
    };
    (!BUILD_FACTS_READS.contains(&read.as_str())).then(|| read.to_string())
}

/// The methods of `BuildFacts` whose result holds the function or its context.
fn build_facts_handing_out_its_source(
    cx: &LateContext<'_>,
    item: &Item<'_>,
) -> Vec<rustc_span::Span> {
    let rustc_hir::ItemKind::Impl(impl_item) = item.kind else {
        return Vec::new();
    };
    let rustc_hir::TyKind::Path(rustc_hir::QPath::Resolved(_, path)) = impl_item.self_ty.kind
    else {
        return Vec::new();
    };
    if path
        .segments
        .last()
        .map(|segment| segment.ident.name.as_str())
        != Some("BuildFacts")
    {
        return Vec::new();
    }
    let holds = |ty: rustc_middle::ty::Ty<'_>| {
        ty.walk().any(|part| {
            part.as_type()
                .is_some_and(|part| is_build_facts_source(cx, part))
        })
    };
    (impl_item.items.iter())
        .map(|entry| entry.owner_id.to_def_id())
        .filter(|def_id| matches!(cx.tcx.def_kind(*def_id), rustc_hir::def::DefKind::AssocFn))
        .filter(|def_id| holds(cx.tcx.fn_sig(*def_id).skip_binder().output().skip_binder()))
        .map(|def_id| cx.tcx.def_span(def_id))
        .collect()
}

/// The stages a pass cannot exhaust: `Prepared::seal` and `Sealed::into_artifact` refuse it (D42).
const SEALED_STAGES: [&str; 4] = ["Sealed", "TrustedSeal", "SsaArtifact", "TrustedSsaArtifact"];

/// The sealed stage an `.exhausted()` call or `.exhausted` field read passes through, following
/// method receivers, fields, derefs and the initialiser of an immutable `let`.
fn exhausted_read_through_sealed_stage<'tcx>(
    cx: &LateContext<'tcx>,
    expr: &'tcx Expr<'tcx>,
) -> Option<String> {
    let mut at = match expr.kind {
        ExprKind::MethodCall(segment, receiver, [], _)
            if segment.ident.name.as_str() == "exhausted" =>
        {
            receiver
        }
        ExprKind::Field(base, field) if field.name.as_str() == "exhausted" => base,
        _ => return None,
    };
    if clippy_utils::is_in_test(cx.tcx, expr.hir_id) {
        return None;
    }
    loop {
        at = clippy_utils::expr_or_init(cx, at);
        if let rustc_middle::ty::Adt(item, _) = cx.typeck_results().expr_ty(at).peel_refs().kind() {
            let name = cx.tcx.item_name(item.did());
            if SEALED_STAGES.contains(&name.as_str()) {
                return Some(name.to_string());
            }
        }
        at = match at.kind {
            ExprKind::MethodCall(_, receiver, ..) => receiver,
            ExprKind::Field(base, _)
            | ExprKind::AddrOf(_, _, base)
            | ExprKind::Unary(rustc_hir::UnOp::Deref, base) => base,
            _ => return None,
        };
    }
}

/// Whether `expr` reads `SymbolName::text` in a crate the lint covers (D460): a method call, or the
/// method named by path. A file under no `crates/` directory is a lint test's own.
fn reads_a_symbol_name(cx: &LateContext<'_>, expr: &Expr<'_>) -> bool {
    let filename = cx.sess().source_map().span_to_filename(expr.span);
    let filename = format!("{filename:?}");
    let covered = [
        "crates/r2engine/src/",
        "crates/r2ssa/src/",
        "crates/r2types/src/",
        "crates/r2dec/src/",
    ];
    if filename.contains("crates/") && !covered.iter().any(|path| filename.contains(path)) {
        return false;
    }
    let symbol = |ty: rustc_middle::ty::Ty<'_>| {
        matches!(ty.peel_refs().kind(), rustc_middle::ty::Adt(adt, _)
            if cx.tcx.item_name(adt.did()).as_str() == "SymbolName")
    };
    match expr.kind {
        ExprKind::MethodCall(segment, receiver, ..) => {
            segment.ident.as_str() == "text" && symbol(cx.typeck_results().expr_ty(receiver))
        }
        ExprKind::Path(ref qpath) => match cx.qpath_res(qpath, expr.hir_id) {
            rustc_hir::def::Res::Def(rustc_hir::def::DefKind::AssocFn, def_id) => {
                let owner = cx.tcx.parent(def_id);
                cx.tcx.item_name(def_id).as_str() == "text"
                    && matches!(
                        cx.tcx.def_kind(owner),
                        rustc_hir::def::DefKind::Impl { of_trait: false }
                    )
                    && symbol(
                        cx.tcx
                            .type_of(owner)
                            .instantiate_identity()
                            .skip_normalization(),
                    )
            }
            _ => false,
        },
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::NAME_READ_REASONS;

    /// The items allowed to read a symbol name's text, by reason (D460). The count only falls.
    const NAME_READS_ALLOWED: usize = 17;

    #[test]
    fn name_decides_fact_allows_state_a_reason_and_only_fall() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let mut pending = ["r2engine", "r2ssa", "r2types", "r2dec"]
            .map(|krate| root.join("crates").join(krate).join("src"))
            .to_vec();
        let mut allowed = 0;
        while let Some(path) = pending.pop() {
            if path.is_dir() {
                let entries = std::fs::read_dir(&path).expect("a source directory");
                pending.extend(entries.map(|entry| entry.expect("an entry").path()));
                continue;
            }
            if path.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a source file");
            const ALLOW: &str = "allow(name_decides_fact, reason = \"";
            for (index, _) in text.match_indices(ALLOW) {
                let rest = &text[index + ALLOW.len()..];
                let reason = &rest[..rest.find('"').expect("a closed reason")];
                assert!(
                    NAME_READ_REASONS.contains(&reason),
                    "{}: `{reason}` is no reason D460 states",
                    path.display()
                );
                allowed += 1;
            }
            // An allow with no reason, or any other mention, is no counted allow.
            let mentions = text.matches("name_decides_fact").count();
            let counted = text.matches(ALLOW).count();
            assert_eq!(
                mentions,
                counted,
                "{}: an allow without a reason",
                path.display()
            );
        }
        assert_eq!(allowed, NAME_READS_ALLOWED, "the allowed reads only fall");
    }

    #[test]
    fn ui() {
        dylint_testing::ui_test(env!("CARGO_PKG_NAME"), "ui");
    }
}
