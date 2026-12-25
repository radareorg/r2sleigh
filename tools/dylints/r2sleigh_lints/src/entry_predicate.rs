//! `ENTRY_PREDICATE_OUTSIDE_GRAPH` (ROADMAP D774): whether the caller supplied a value, and in
//! which lane, is `SsaGraph::entry_storage`'s answer (doc/rewrite_quality_gates.md, "Round 19c").

use clippy_utils::diagnostics::span_lint;
use rustc_ast::LitKind;
use rustc_data_structures::fx::FxHashMap;
use rustc_hir::{BinOpKind, Expr, ExprKind};
use rustc_lint::{LateContext, LintContext};
use rustc_span::def_id::LocalDefId;

use crate::named::{Known, Named, read_field};

rustc_lint::declare_lint!(
    /// Outside r2ssa's `graph.rs`, a `formal_projection_storage` call, or an `SSAVar::version` compared
    /// with 0 in a body calling `SsaGraph::def_inst`, restates the entry predicate (D693, D774).
    pub ENTRY_PREDICATE_OUTSIDE_GRAPH,
    Deny,
    "whether the caller supplied a value, and in which lane, has one owner: SsaGraph::entry_storage"
);

/// Per function: whether its body, closures included, calls `SsaGraph::def_inst`.
#[derive(Default)]
pub struct EntryPredicate {
    asks_definition: FxHashMap<LocalDefId, bool>,
}

impl EntryPredicate {
    pub fn check_expr<'tcx>(&mut self, cx: &LateContext<'tcx>, named: &Named, expr: &Expr<'tcx>) {
        let site = expr.span.source_callsite();
        let filename = format!("{:?}", cx.sess().source_map().span_to_filename(site));
        if filename.contains("crates/r2ssa/src/graph.rs")
            || clippy_utils::is_in_test(cx.tcx, expr.hir_id)
        {
            return;
        }
        if crate::called(cx, expr).and_then(|called| named.item(called))
            == Some(Known::SsaGraphFormalProjectionStorage)
        {
            span_lint(
                cx,
                ENTRY_PREDICATE_OUTSIDE_GRAPH,
                site,
                "this spells a formal lane's projection; ask `SsaGraph::entry_storage`, the one entry predicate",
            );
        }
        if compares_version_with_zero(cx, named, expr) && self.asks_definition(cx, named, expr) {
            span_lint(
                cx,
                ENTRY_PREDICATE_OUTSIDE_GRAPH,
                site,
                "version 0 with no definition restates the entry predicate; ask `SsaGraph::entry_storage`",
            );
        }
    }

    /// Whether the function holding `expr` calls `SsaGraph::def_inst`: one walk per function.
    fn asks_definition<'tcx>(
        &mut self,
        cx: &LateContext<'tcx>,
        named: &Named,
        expr: &Expr<'tcx>,
    ) -> bool {
        let owner = cx.tcx.hir_enclosing_body_owner(expr.hir_id);
        let root = cx.tcx.typeck_root_def_id(owner.to_def_id()).expect_local();
        *self.asks_definition.entry(root).or_insert_with(|| {
            let body = cx.tcx.hir_body_owned_by(root);
            clippy_utils::visitors::for_each_expr(cx.tcx, body.value, |inner| {
                if crate::called(cx, inner).and_then(|called| named.item(called))
                    == Some(Known::SsaGraphDefInst)
                {
                    std::ops::ControlFlow::Break(())
                } else {
                    std::ops::ControlFlow::Continue(())
                }
            })
            .is_some()
        })
    }
}

/// Whether `expr` is `var.version == 0` or `!= 0` on an `SSAVar`, either side.
fn compares_version_with_zero(cx: &LateContext<'_>, named: &Named, expr: &Expr<'_>) -> bool {
    let ExprKind::Binary(op, left, right) = expr.kind else {
        return false;
    };
    let zero = |side: &Expr<'_>| {
        matches!(side.kind, ExprKind::Lit(lit) if matches!(lit.node, LitKind::Int(value, _) if value.get() == 0))
    };
    let version =
        |side: &Expr<'_>| read_field(cx, side).and_then(|field| named.item(field)) == Some(Known::SSAVarVersion);
    matches!(op.node, BinOpKind::Eq | BinOpKind::Ne)
        && ((version(left) && zero(right)) || (zero(left) && version(right)))
}
