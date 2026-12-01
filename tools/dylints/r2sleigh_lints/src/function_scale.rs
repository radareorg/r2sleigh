//! Per-item passes over function-scale sets (ROADMAP D416): `SCAN_IN_LOOP`, and the block-address
//! half of `ENTITY_KEYED_MAP`. Both read types and loop shape; neither sees a cross-crate callee.

use std::collections::BTreeMap;

use clippy_utils::diagnostics::{span_lint, span_lint_hir};
use clippy_utils::higher::{ForLoop, Range};
use rustc_hir::def::Res;
use rustc_hir::{Expr, ExprKind, HirId, Node, QPath};
use rustc_lint::{LateContext, LateLintPass, LintContext};
use rustc_middle::ty::{self, Ty, TypeckResults};
use rustc_span::Span;
use rustc_span::def_id::LocalDefId;

use crate::named::{Known, Named, diagnostic_name};

rustc_lint::declare_lint!(
    /// A whole pass over a function-scale set inside a per-item loop or closure is `O(|X| x |Y|)`
    /// (doc/rewrite_quality_gates.md, "Round 5 lints"); a bounded scan states its bound in `allow`.
    pub SCAN_IN_LOOP,
    Warn,
    "a whole pass over a function-scale set inside a per-item loop"
);

/// Dense tables, each indexed by one function's ids (`r2ssa::dense`).
fn is_dense(item: Option<Known>) -> bool {
    matches!(
        item,
        Some(
            Known::Metered
                | Known::IdVec
                | Known::IdMap
                | Known::IdSet
                | Known::SparseMap
                | Known::Csr
        )
    )
}

/// The std collections, by diagnostic item: one of a function's rows is the function's size.
const COLLECTIONS: &[&str] = &[
    "Vec", "VecDeque", "BTreeMap", "BTreeSet", "HashMap", "HashSet",
];

/// A function's entities and registry rows: a collection of them is the function's size.
fn is_row(item: Option<Known>) -> bool {
    matches!(
        item,
        Some(
            Known::SSAVar
                | Known::VarId
                | Known::ValueId
                | Known::InstId
                | Known::BlockId
                | Known::OpId
                | Known::TermId
                | Known::GraphInst
                | Known::GraphBlock
                | Known::GraphValue
                | Known::StructuredAccessId
                | Known::StructuredMemoryAccessFact
                | Known::CallBase
                | Known::OpaqueAccess
                | Known::ObjectId
                | Known::CallSiteId
                | Known::UseSite
                | Known::SSABlock
        )
    )
}

/// Types that hold a whole function: a table reached through one is the function's size.
fn is_owner(named: &Named, ty: Ty<'_>) -> bool {
    matches!(
        named.adt(ty),
        Some(
            Known::SsaGraph
                | Known::SSAFunction
                | Known::SsaArtifact
                | Known::DecompilePrepFacts
                | Known::PreparedFunctionFacts
        )
    )
}

const SCANS: &[&str] = &[
    "iter",
    "iter_mut",
    "into_iter",
    "values",
    "values_mut",
    "keys",
    "clone",
    "to_vec",
    "to_owned",
    "retain",
];
/// Linear only on a sequence; a tree or hash answers in `O(log n)` or `O(1)`.
const SEQUENCE_SCANS: &[&str] = &["contains", "position", "rposition"];
const ALLOCATORS: &[&str] = &["with_capacity", "filled", "from_fn", "from_elem", "new"];
const BLOCK_EDGES: &[&str] = &["successors", "predecessors", "block_addrs"];
/// A `u64` binding of one of these names holds a block's address.
const BLOCK_NAMES: &[&str] = &[
    "block",
    "successor",
    "predecessor",
    "dominator",
    "succ",
    "pred",
];
const KEY_METHODS: &[&str] = &[
    "insert",
    "entry",
    "get",
    "get_mut",
    "contains_key",
    "contains",
    "remove",
];

/// The scans standing when D416 landed, unaudited: a new one or one more fires, and a count that
/// falls fails until it is lowered (doc/rewrite_quality_gates.md, "Round 5 lints").
const STANDING_SCANS: &[(&str, &str, usize)] = &[
    (
        "r2dec::render::values::Values::<'a>::copies",
        ".contains()",
        1,
    ),
    ("r2dec::render::values::Values::<'a>::copies", ".iter()", 1),
    ("r2ssa::edge_fold::narrows", "block_fold", 1),
    (
        "r2ssa::function::body_proven_format_parameter",
        "forwarded_parameter_index",
        1,
    ),
    (
        "r2ssa::function::caller_stack_slots::caller_stack_slots",
        ".iter()",
        1,
    ),
    ("r2ssa::function::forward::resolve_chains", ".iter()", 1),
    (
        "r2ssa::function::forwarded_parameter_index",
        "forwarded_parameter_index",
        1,
    ),
    (
        "r2ssa::graph::SsaGraph::from_function_with_storage",
        ".iter()",
        2,
    ),
    ("r2ssa::interproc::address_candidates", ".contains()", 1),
    (
        "r2ssa::interproc::dependence::FormalDependence::of",
        ".values()",
        1,
    ),
    (
        "r2ssa::interproc::dependence::FormalDependence::passed_to_call",
        "entry_bits",
        3,
    ),
    (
        "r2ssa::interproc::dependence::FrameTraffic::of",
        ".clone()",
        1,
    ),
    (
        "r2ssa::interproc::solve_prepared_interproc_summary_set",
        "derive",
        1,
    ),
    (
        "r2ssa::liveness::ValueLiveness::compute_with_relocations",
        "for",
        1,
    ),
    ("r2ssa::obligation::ValueReaders::of", ".iter()", 1),
    ("r2ssa::recover_interface::body_proven_result", "compute", 1),
    (
        "r2ssa::recover_interface::body_proven_result",
        "restored_from_its_save",
        1,
    ),
    (
        "r2ssa::recover_interface::homed_in_its_home",
        ".contains()",
        1,
    ),
    (
        "r2ssa::recover_interface::homed_in_its_home",
        "read_only_by",
        1,
    ),
    (
        "r2ssa::recover_interface::left_by_calls",
        "returned_by_call",
        1,
    ),
    (
        "r2ssa::recover_interface::observed_entry_read_storages",
        "lane",
        1,
    ),
    (
        "r2ssa::recover_interface::passed_through_entry_storages",
        ".contains()",
        1,
    ),
    (
        "r2ssa::recover_interface::recover_interface_inner",
        "unproven_calls_reached",
        2,
    ),
    (
        "r2ssa::recover_interface::recovered_result_over",
        "returned_by_call",
        1,
    ),
    (
        "r2ssa::recover_interface::recovered_result_over",
        "written_bytes",
        1,
    ),
    (
        "r2ssa::recover_interface::restored_from_its_save",
        ".values()",
        2,
    ),
    ("r2ssa::recover_interface::result_calls", "compute", 1),
    (
        "r2ssa::recover_interface::result_calls",
        "returned_by_call",
        1,
    ),
    (
        "r2ssa::recover_interface::written_bytes",
        "written_bytes",
        2,
    ),
    ("r2ssa::save_area::homed_tail", "read_only_by", 1),
    ("r2ssa::save_area::register_save_area", "new", 2),
    ("r2ssa::save_area::register_save_area", "offset_stored", 1),
    ("r2ssa::save_area::register_save_area", "read_only_by", 1),
    (
        "r2ssa::security_cookie::Context::<'_>::computed_bytes",
        ".contains()",
        1,
    ),
    (
        "r2ssa::semantic::assumptions::collect_prepared_assumption_usage",
        ".iter()",
        2,
    ),
    (
        "r2ssa::semantic::boundaries::collect_source_boundary_facts",
        ".contains()",
        2,
    ),
    (
        "r2ssa::semantic::boundaries::collect_source_boundary_facts",
        "of",
        1,
    ),
    (
        "r2ssa::semantic::boundaries::convention_call_boundary",
        "body_writes",
        1,
    ),
    (
        "r2ssa::semantic::certificates::collect_prepared_function_certificates",
        "dispatch_operations",
        1,
    ),
    (
        "r2ssa::semantic::certificates::stack::accessed_object_storage",
        ".iter()",
        1,
    ),
    (
        "r2ssa::semantic::certificates::stack::collect_callee_stack_allocation_certificates",
        ".values()",
        2,
    ),
    (
        "r2ssa::semantic::certificates::stack::collect_stack_frame_round_trip_certificates",
        ".values()",
        3,
    ),
    (
        "r2ssa::semantic::frame_reach::walk::Walker::<'a>::read",
        ".contains()",
        1,
    ),
    (
        "r2ssa::semantic::loops::collect_structured_loop_facts",
        "loop_carrier_facts",
        1,
    ),
    ("r2ssa::tail_count::Prover::<'_>::bound", "stepped", 2),
    (
        "r2types::evidence::EvidenceBuilder::<'a>::scalar_memory_cells",
        "object_has_single_address_identity",
        1,
    ),
    (
        "r2types::function_facts::prepared::prepared_guarded_phi_render_fact",
        "for",
        1,
    ),
    (
        "r2types::prepare::recover_signature_params_from_prepared_ssa",
        "source_parameter_has_certified_memory_use",
        1,
    ),
    (
        "r2types::signature_infer::certified_parameter_home_aliases",
        ".values()",
        1,
    ),
];
/// The block-address maps standing when D416 landed, by item and count (owner: F2.1's dense
/// block numbering).
const STANDING_BLOCK_KEYS: &[(&str, usize)] = &[
    (
        "r2dec::<structure::certify::CfgMachine<'_> as structure::condition::Machine>::entered_from_outside",
        1,
    ),
    ("r2dec::structure::certify::certify", 2),
    ("r2dec::structure::certify::statement_violations", 1),
    ("r2dec::structure::place::Placement::<'f>::compute", 2),
    ("r2dec::structure::place::Placement::labelled", 1),
    ("r2dec::structure::place::Placement::loops_of", 1),
    ("r2dec::structure::place::Placement::merge", 1),
    ("r2dec::structure::place::closed_subtrees", 1),
    ("r2sleigh_lift::disasm::validate_genuine_function_cfg", 3),
    ("r2ssa::address::AddressCollector::<'a>::collect", 1),
    ("r2ssa::address::AddressCollector::stack_out", 1),
    ("r2ssa::cfg::CFG::addr_to_node", 1),
    ("r2ssa::cfg::CFG::dfs_back_edges", 2),
    ("r2ssa::cfg::DeclaredSuccessors::by_block", 1),
    ("r2ssa::cfg::DeclaredSuccessors::unresolved", 1),
    ("r2ssa::demand::exits_are_named_beside", 1),
    ("r2ssa::domtree::DomTree::frontier", 1),
    ("r2ssa::domtree::DomTree::iterated_frontier_with_control", 2),
    ("r2ssa::domtree::DomTree::number", 1),
    ("r2ssa::domtree::DomTree::of_graph", 1),
    ("r2ssa::domtree::frontiers", 2),
    ("r2ssa::fixpoint::Solution::entry", 1),
    ("r2ssa::fixpoint::Solution::exit", 1),
    ("r2ssa::fixpoint::forward_on_edges", 3),
    ("r2ssa::frame_address::Definitions::reach_of", 2),
    ("r2ssa::frame_address::Reach::above", 1),
    ("r2ssa::frame_address::Reach::last", 1),
    ("r2ssa::function::blocks::Blocks::<V>::reorder", 1),
    ("r2ssa::function::blocks::Blocks::apply", 1),
    ("r2ssa::function::edit::EditPlan::by_block", 1),
    ("r2ssa::integrity::validate_ssa_function", 3),
    ("r2ssa::natural_loops::NaturalLoop::body", 1),
    ("r2ssa::natural_loops::NaturalLoops::compute", 1),
    ("r2ssa::optimize::apply_sccp_results", 2),
    ("r2ssa::optimize::fuse_compare_chains_in_function", 1),
    ("r2ssa::phi::LiveIn::position", 1),
    ("r2ssa::phi::PhiPlacement::phis", 1),
    ("r2ssa::phi::live_in_by_block", 1),
    ("r2ssa::recover_interface::direct_return_result", 1),
    (
        "r2ssa::semantic::control_domains::collect_control_domain_facts",
        4,
    ),
    (
        "r2ssa::semantic::facts::PredicateFacts::block_assumptions",
        1,
    ),
    ("r2ssa::semantic::loops::LoopExits::of", 1),
    ("r2ssa::semantic::loops::header_carriers", 1),
    ("r2ssa::semantic::predicates::collect_predicate_facts", 1),
    ("r2ssa::semantic::reaching::ReachingStorage::<'a>::entry", 3),
    ("r2ssa::semantic::reaching::ReachingStorage::entries", 1),
    ("r2ssa::semantic::reaching::ReachingStorage::scanned", 1),
    ("r2ssa::semantic::shared::loop_carrier_peer_candidates", 1),
    (
        "r2ssa::semantic::structured::collect_unstructured_cycle_blocks",
        1,
    ),
    ("r2ssa::semantic::trips::TripCounter::<'a>::defined_in", 1),
    ("r2ssa::slot_promotion::index_accesses", 1),
    ("r2ssa::slot_promotion::live_in", 2),
    ("r2ssa::slot_promotion::merge_blocks", 1),
    ("r2ssa::slot_promotion::walk_versions", 3),
    ("r2ssa::stack_bound::remove_failing_blocks", 1),
    ("r2ssa::stack_protector::decide", 1),
];

/// One finding, held until the crate's end compares its count with the standing list.
type Hit = (HirId, Span, String);

/// Reports an entry's hits when they outnumber its standing count, or the count when they fall.
fn report_against_standing(
    cx: &LateContext<'_>,
    lint: &'static rustc_lint::Lint,
    entry: &str,
    hits: &[Hit],
    listed: usize,
) {
    if hits.len() > listed {
        for (hir_id, at, message) in hits {
            span_lint_hir(cx, lint, *hir_id, *at, message.clone());
        }
    } else if hits.len() < listed {
        let fell = format!(
            "{entry} fires {} times where {listed} stand; lower its entry",
            hits.len()
        );
        let crate_span = cx.tcx.def_span(rustc_span::def_id::CRATE_DEF_ID);
        span_lint(cx, lint, crate_span, fell);
    }
}

#[derive(Default)]
pub struct FunctionScale {
    /// The workspace items the tables above name, resolved for this crate.
    named: Named,
    /// Whether each function of the crate makes a whole pass over a function-owned table.
    scanning: BTreeMap<rustc_span::def_id::DefIndex, bool>,
    /// Each scan in a loop, by item and scan.
    scans: BTreeMap<(String, String), Vec<Hit>>,
    /// Each block-address map, by the item that declares it.
    keyed: BTreeMap<String, Vec<Hit>>,
}

rustc_lint::impl_lint_pass!(FunctionScale => [SCAN_IN_LOOP]);

impl<'tcx> LateLintPass<'tcx> for FunctionScale {
    fn check_crate(&mut self, cx: &LateContext<'tcx>) {
        // `R2sleighLintPass` reports what fails to resolve; this pass only needs what did.
        self.named = Named::resolve(cx).0;
    }

    fn check_crate_post(&mut self, cx: &LateContext<'tcx>) {
        let krate = cx.tcx.crate_name(rustc_span::def_id::LOCAL_CRATE);
        let prefix = format!("{krate}::");
        let found = self.scans.iter().map(|((item, scan), hits)| {
            let listed = STANDING_SCANS
                .iter()
                .find(|(i, s, _)| i == item && s == scan);
            (
                format!("`{item}` `{scan}`"),
                hits,
                listed.map_or(0, |entry| entry.2),
            )
        });
        let keyed = self.keyed.iter().map(|(item, hits)| {
            let listed = STANDING_BLOCK_KEYS.iter().find(|(i, _)| i == item);
            (format!("`{item}`"), hits, listed.map_or(0, |entry| entry.1))
        });
        let stale_scans = (STANDING_SCANS.iter())
            .filter(|(item, scan, _)| {
                item.starts_with(&prefix)
                    && !self
                        .scans
                        .contains_key(&((*item).to_owned(), (*scan).to_owned()))
            })
            .map(|(item, scan, listed)| (format!("`{item}` `{scan}`"), *listed));
        let stale_keys = (STANDING_BLOCK_KEYS.iter())
            .filter(|(item, _)| item.starts_with(&prefix) && !self.keyed.contains_key(*item))
            .map(|(item, listed)| (format!("`{item}`"), *listed));
        let span = cx.tcx.def_span(rustc_span::def_id::CRATE_DEF_ID);
        for (lint, counted, stale) in [
            (
                SCAN_IN_LOOP,
                found.collect::<Vec<_>>(),
                stale_scans.collect::<Vec<_>>(),
            ),
            (
                crate::ENTITY_KEYED_MAP,
                keyed.collect(),
                stale_keys.collect(),
            ),
        ] {
            for (entry, hits, listed) in counted {
                report_against_standing(cx, lint, &entry, hits, listed);
            }
            for (entry, listed) in stale {
                span_lint(
                    cx,
                    lint,
                    span,
                    format!("{entry} no longer fires where {listed} stand; delete its entry"),
                );
            }
        }
    }

    fn check_expr(&mut self, cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) {
        let file = format!(
            "{:?}",
            cx.sess()
                .source_map()
                .span_to_filename(expr.span.source_callsite())
        );
        if !file.contains("crates/") || !file.contains("/src/") {
            return;
        }
        if clippy_utils::is_in_test(cx.tcx, expr.hir_id) {
            return;
        }
        self.block_keyed(cx, expr);
        let typeck = cx.typeck_results();
        let found = match scan_of(cx, &self.named, typeck, expr) {
            Some((what, receiver)) => Some((what, Some(receiver))),
            None => self.scanning_call(cx, expr).map(|name| (name, None)),
        };
        if let Some((what, receiver)) = found
            && let Some(per) = enclosing_loop(cx, expr, receiver)
        {
            let item = item_path(
                cx,
                cx.tcx.hir_get_parent_item(expr.hir_id).def_id.to_def_id(),
            );
            let scan = what.split('`').nth(1).unwrap_or_default().to_owned();
            let message = format!(
                "{what} once per item of the loop at {per}, in `{item}`; index it once outside"
            );
            let hits = self.scans.entry((item, scan)).or_default();
            hits.push((expr.hir_id, expr.span.source_callsite(), message));
        }
    }
}

/// The whole pass `expr` makes and its receiver, when it makes one over a function-scale set.
fn scan_of<'tcx>(
    cx: &LateContext<'tcx>,
    named: &Named,
    typeck: &TypeckResults<'tcx>,
    expr: &'tcx Expr<'tcx>,
) -> Option<(String, &'tcx Expr<'tcx>)> {
    if let Some(for_loop) = ForLoop::hir(expr)
        && !partial(cx, for_loop.arg)
        && function_scale(cx, named, typeck.expr_ty(for_loop.arg))
    {
        return Some(("a `for` over a function-scale set".to_owned(), for_loop.arg));
    }
    match expr.kind {
        ExprKind::MethodCall(segment, receiver, args, _) => {
            let name = segment.ident.name.as_str();
            let ty = typeck.expr_ty(receiver).peel_refs();
            let scans = SCANS.contains(&name) && function_scale(cx, named, ty)
                || SEQUENCE_SCANS.contains(&name)
                    && sequence(cx, named, ty)
                    && function_scale(cx, named, ty);
            let whole =
                args.is_empty() && is_owner(named, ty) && iterator(cx, typeck.expr_ty(expr));
            ((scans || whole) && !partial(cx, receiver))
                .then(|| (format!("`.{name}()` over a function-scale set"), receiver))
        }
        ExprKind::Call(callee, args) => {
            let name = callee_name(callee)?;
            if !ALLOCATORS.contains(&name.as_str()) {
                return None;
            }
            args.iter().find_map(|arg| match arg.kind {
                ExprKind::MethodCall(segment, receiver, [], _)
                    if segment.ident.name.as_str() == "len"
                        && function_scale(cx, named, typeck.expr_ty(receiver)) =>
                {
                    Some((
                        format!("`{name}` sized by a function-scale `len()`"),
                        receiver,
                    ))
                }
                _ => None,
            })
        }
        _ => None,
    }
}

fn callee_name(callee: &Expr<'_>) -> Option<String> {
    match callee.kind {
        ExprKind::Path(QPath::Resolved(_, path)) => {
            path.segments.last().map(|s| s.ident.to_string())
        }
        ExprKind::Path(QPath::TypeRelative(_, segment)) => Some(segment.ident.to_string()),
        _ => None,
    }
}

/// A slice of a range (`insts[..at]`) is not the whole set.
fn partial(cx: &LateContext<'_>, receiver: &Expr<'_>) -> bool {
    match receiver.kind {
        ExprKind::Index(_, index, _) => Range::hir(cx, index).is_some(),
        ExprKind::AddrOf(_, _, inner) => partial(cx, inner),
        _ => false,
    }
}

fn sequence(cx: &LateContext<'_>, named: &Named, ty: Ty<'_>) -> bool {
    matches!(ty.peel_refs().kind(), ty::Slice(_))
        || diagnostic_name(cx, ty).is_some_and(|name| matches!(name.as_str(), "Vec" | "VecDeque"))
        || named.adt(ty) == Some(Known::Metered)
}

fn iterator<'tcx>(cx: &LateContext<'tcx>, ty: Ty<'tcx>) -> bool {
    cx.tcx
        .get_diagnostic_item(rustc_span::sym::Iterator)
        .is_some_and(|iterator| clippy_utils::ty::implements_trait(cx, ty, iterator, &[]))
}

/// A row of a function: an entity, a registry row, or a tuple or reference holding one.
fn row(named: &Named, ty: Ty<'_>) -> bool {
    match ty.peel_refs().kind() {
        ty::Adt(def, _) => is_row(named.item(def.did())),
        ty::Tuple(items) => items.iter().any(|item| row(named, item)),
        _ => false,
    }
}

/// A set the size of one function: a dense table, or a collection of the function's rows.
fn function_scale(cx: &LateContext<'_>, named: &Named, ty: Ty<'_>) -> bool {
    match ty.peel_refs().kind() {
        ty::Adt(def, args) => {
            is_dense(named.item(def.did()))
                || diagnostic_name(cx, ty).is_some_and(|name| COLLECTIONS.contains(&name.as_str()))
                    && args.types().any(|item| row(named, item))
        }
        _ => false,
    }
}

/// The loop that runs `expr` once per item, when `receiver` does not depend on that item.
fn enclosing_loop<'tcx>(
    cx: &LateContext<'tcx>,
    expr: &Expr<'_>,
    receiver: Option<&'tcx Expr<'tcx>>,
) -> Option<String> {
    let mut below = vec![expr.hir_id];
    for (id, node) in cx.tcx.hir_parent_iter(expr.hir_id) {
        match node {
            Node::Item(_) | Node::ImplItem(_) | Node::TraitItem(_) => return None,
            Node::Expr(parent) => {
                let scope = if let Some(for_loop) = ForLoop::hir(parent)
                    && below.contains(&for_loop.body.hir_id)
                {
                    Some((for_loop.pat.span.to(for_loop.body.span), for_loop.span))
                } else if let ExprKind::Closure(closure) = parent.kind
                    && iterated_closure(cx, parent)
                {
                    let body = cx.tcx.hir_body(closure.body);
                    Some((parent.span, body.value.span))
                } else {
                    None
                };
                if let Some((bindings, at)) = scope
                    && receiver.is_none_or(|receiver| !bound_in(cx, receiver, bindings))
                {
                    let place = cx.sess().source_map().lookup_char_pos(at.lo());
                    return Some(format!("line {}", place.line));
                }
            }
            _ => {}
        }
        below.push(id);
    }
    None
}

/// A closure handed to an `Iterator` method: it runs once per item.
fn iterated_closure(cx: &LateContext<'_>, closure: &Expr<'_>) -> bool {
    let Some(parent) = clippy_utils::get_parent_expr(cx, closure) else {
        return false;
    };
    let ExprKind::MethodCall(_, _, args, _) = parent.kind else {
        return false;
    };
    let iterator = cx.tcx.get_diagnostic_item(rustc_span::sym::Iterator);
    let adapter = (cx.typeck_results().type_dependent_def_id(parent.hir_id))
        .is_some_and(|method| iterator.is_some() && cx.tcx.trait_of_assoc(method) == iterator);
    adapter && args.iter().any(|arg| arg.hir_id == closure.hir_id)
}

/// Whether `expr` reads a local bound inside `bindings`.
fn bound_in<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>, bindings: Span) -> bool {
    clippy_utils::visitors::for_each_expr(cx.tcx, expr, |inner| {
        if let ExprKind::Path(QPath::Resolved(None, path)) = inner.kind
            && let Res::Local(binding) = path.res
            && bindings.contains(cx.tcx.hir_span(binding))
        {
            return std::ops::ControlFlow::Break(());
        }
        std::ops::ControlFlow::Continue(())
    })
    .is_some()
}

impl FunctionScale {
    /// The callee's name when `expr` calls a function of this crate that scans a function-owned table.
    fn scanning_call(&mut self, cx: &LateContext<'_>, expr: &Expr<'_>) -> Option<String> {
        let def_id = match expr.kind {
            ExprKind::MethodCall(..) => cx.typeck_results().type_dependent_def_id(expr.hir_id)?,
            ExprKind::Call(callee, _) => match callee.kind {
                ExprKind::Path(ref qpath) => cx.qpath_res(qpath, callee.hir_id).opt_def_id()?,
                _ => return None,
            },
            _ => return None,
        };
        let local = def_id.as_local()?;
        let scans = *self
            .scanning
            .entry(local.local_def_index)
            .or_insert_with(|| owned_scan(cx, &self.named, local));
        scans.then(|| {
            format!(
                "`{}` scans a function-owned table",
                cx.tcx.item_name(def_id)
            )
        })
    }

    /// Reports a `u64`-keyed map or set whose keys are block addresses, once, at its declaration.
    fn block_keyed(&mut self, cx: &LateContext<'_>, expr: &Expr<'_>) {
        let ExprKind::MethodCall(segment, receiver, [key, ..], _) = expr.kind else {
            return;
        };
        let typeck = cx.typeck_results();
        let ty::Adt(collection, args) = typeck.expr_ty(receiver).peel_refs().kind() else {
            return;
        };
        let keyed_by_u64 = args.types().next().is_some_and(|key| is_u64(key));
        let keyed = (cx.tcx.get_diagnostic_name(collection.did())).is_some_and(|name| {
            matches!(
                name.as_str(),
                "BTreeMap" | "BTreeSet" | "HashMap" | "HashSet"
            )
        });
        if !KEY_METHODS.contains(&segment.ident.name.as_str())
            || !keyed_by_u64
            || !keyed
            || !block_address(cx, &self.named, key, 4)
        {
            return;
        }
        let Some((declared, span, item)) = declaration(cx, receiver) else {
            return;
        };
        let message = format!(
            "`{item}` is keyed by a block address; use an index over dense block ids (r2ssa::dense)"
        );
        let hits = self.keyed.entry(item).or_default();
        if !hits.iter().any(|(at, ..)| *at == declared) {
            hits.push((declared, span, message));
        }
    }
}

/// Whether `function`'s body makes a whole pass over a table reached through a function owner.
fn owned_scan(cx: &LateContext<'_>, named: &Named, function: LocalDefId) -> bool {
    if !matches!(
        cx.tcx.def_kind(function),
        rustc_hir::def::DefKind::Fn | rustc_hir::def::DefKind::AssocFn
    ) {
        return false;
    }
    let Some(body) = cx.tcx.hir_maybe_body_owned_by(function) else {
        return false;
    };
    let typeck = cx.tcx.typeck(function);
    clippy_utils::visitors::for_each_expr(cx.tcx, body.value, |expr| {
        match scan_of(cx, named, typeck, expr) {
            Some((_, receiver)) if owned(cx, named, typeck, receiver, 8) => {
                std::ops::ControlFlow::Break(())
            }
            _ => std::ops::ControlFlow::Continue(()),
        }
    })
    .is_some()
}

/// Whether `expr` is reached through a whole-function owner: a field, method or local chain.
fn owned<'tcx>(
    cx: &LateContext<'tcx>,
    named: &Named,
    typeck: &TypeckResults<'tcx>,
    expr: &'tcx Expr<'tcx>,
    depth: u8,
) -> bool {
    if depth == 0 {
        return false;
    }
    if is_owner(named, typeck.expr_ty(expr)) {
        return true;
    }
    match expr.kind {
        ExprKind::Field(base, _)
        | ExprKind::MethodCall(_, base, _, _)
        | ExprKind::AddrOf(_, _, base)
        | ExprKind::Unary(_, base)
        | ExprKind::Index(base, _, _) => owned(cx, named, typeck, base, depth - 1),
        ExprKind::Path(QPath::Resolved(None, path)) => {
            let Res::Local(binding) = path.res else {
                return false;
            };
            let_init(cx, binding).is_some_and(|init| owned(cx, named, typeck, init, depth - 1))
        }
        _ => false,
    }
}

/// Whether `expr` is a block's address: a block's `addr`, a `u64` field or binding named as a
/// block, an edge of the CFG API, or a local bound to one. The names are the code's, not the binary's.
fn block_address(cx: &LateContext<'_>, named: &Named, expr: &Expr<'_>, depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    let typeck = cx.typeck_results();
    match expr.kind {
        ExprKind::AddrOf(_, _, inner) | ExprKind::Unary(_, inner) => {
            block_address(cx, named, inner, depth - 1)
        }
        ExprKind::Field(base, field) => {
            let name = field.name.as_str();
            let block = matches!(
                named.adt(typeck.expr_ty(base)),
                Some(Known::GraphBlock | Known::SSABlock | Known::BasicBlock)
            );
            name == "addr" && block || name == "block" && is_u64(typeck.expr_ty(expr))
        }
        ExprKind::Path(QPath::Resolved(None, path)) => {
            let Res::Local(binding) = path.res else {
                return false;
            };
            let name = cx.tcx.hir_name(binding);
            let named_block =
                BLOCK_NAMES.contains(&name.as_str()) || name.as_str().ends_with("_block");
            if named_block && typeck.node_type_opt(binding).is_some_and(is_u64) {
                return true;
            }
            match let_init(cx, binding) {
                Some(init) => block_address(cx, named, init, depth - 1),
                None => edge_binding(cx, binding),
            }
        }
        _ => false,
    }
}

/// Whether `binding` is a `for` pattern over a CFG edge list (`successors(block)`).
fn edge_binding(cx: &LateContext<'_>, binding: HirId) -> bool {
    cx.tcx.hir_parent_iter(binding).any(|(_, node)| {
        let Node::Expr(expr) = node else {
            return false;
        };
        let Some(for_loop) = ForLoop::hir(expr) else {
            return false;
        };
        for_loop.pat.span.contains(cx.tcx.hir_span(binding))
            && matches!(for_loop.arg.kind, ExprKind::MethodCall(segment, ..)
                if BLOCK_EDGES.contains(&segment.ident.name.as_str()))
    })
}

/// The crate-qualified path of `item` (`r2ssa::frame_address::Reach::last`).
fn item_path(cx: &LateContext<'_>, item: rustc_span::def_id::DefId) -> String {
    let krate = cx.tcx.crate_name(item.krate);
    format!("{krate}::{}", cx.tcx.def_path_str(item))
}

/// Where the map `receiver` names is declared, with the item that holds it: a local's binding
/// (its function) or a struct field.
fn declaration(cx: &LateContext<'_>, receiver: &Expr<'_>) -> Option<(HirId, Span, String)> {
    match receiver.kind {
        ExprKind::AddrOf(_, _, inner) | ExprKind::Unary(_, inner) => declaration(cx, inner),
        ExprKind::Path(QPath::Resolved(None, path)) => match path.res {
            Res::Local(binding) => {
                let item = cx.tcx.hir_get_parent_item(binding).def_id.to_def_id();
                Some((binding, cx.tcx.hir_span(binding), item_path(cx, item)))
            }
            _ => None,
        },
        ExprKind::Field(base, field) => {
            let ty::Adt(owner, _) = cx.typeck_results().expr_ty(base).peel_refs().kind() else {
                return None;
            };
            if !owner.is_struct() {
                return None;
            }
            let field = owner
                .non_enum_variant()
                .fields
                .iter()
                .find(|f| f.name == field.name)?;
            let local = field.did.as_local()?;
            let hir_id = cx.tcx.local_def_id_to_hir_id(local);
            Some((hir_id, cx.tcx.hir_span(hir_id), item_path(cx, field.did)))
        }
        _ => None,
    }
}

fn is_u64(ty: Ty<'_>) -> bool {
    matches!(ty.peel_refs().kind(), ty::Uint(ty::UintTy::U64))
}

/// The initializer of the `let` (or `let ... else`) whose pattern binds `binding`.
fn let_init<'tcx>(cx: &LateContext<'tcx>, binding: HirId) -> Option<&'tcx Expr<'tcx>> {
    for (_, node) in cx.tcx.hir_parent_iter(binding) {
        match node {
            Node::Pat(_) | Node::PatField(_) => {}
            Node::LetStmt(local) => return local.init,
            _ => return None,
        }
    }
    None
}
