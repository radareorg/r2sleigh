//! `FACT_DEFAULT` (ROADMAP D836): a fact is `Stated`, `Assumed` under a premise or `Unknown`, so
//! no `Default` mints one and no `unwrap_or` turns an unknown into a value (confident-default audit).

use clippy_utils::diagnostics::span_lint;
use rustc_hir::{Expr, ExprKind, Item, ItemKind};
use rustc_lint::LateContext;

use crate::named::{Known, Named};

rustc_lint::declare_lint!(
    /// A `Default` for an evidence type, or an `unwrap_or`, `map_or`, `or` or kin whose value is
    /// one or is read out of a `Known`, states a fact no evidence holds (D836).
    pub FACT_DEFAULT,
    Deny,
    "a missing fact is Unknown with its reason or Assumed under a premise, never a default value"
);

/// The evidence types: each states what holds a fact, so a default of one is a forged basis.
const EVIDENCE: [Known; 3] = [Known::FactKnown, Known::FactAccount, Known::FactAbsence];

/// Every `Option` or `Result` combinator that answers a missing value with one the caller supplies.
const DEFAULTING: [Known; 15] = [
    Known::OptionUnwrapOr,
    Known::OptionUnwrapOrElse,
    Known::OptionUnwrapOrDefault,
    Known::OptionMapOr,
    Known::OptionMapOrElse,
    Known::OptionOr,
    Known::OptionOrElse,
    Known::OptionIsNoneOr,
    Known::ResultUnwrapOr,
    Known::ResultUnwrapOrElse,
    Known::ResultUnwrapOrDefault,
    Known::ResultMapOr,
    Known::ResultMapOrElse,
    Known::ResultOr,
    Known::ResultOrElse,
];

/// An `impl Default` (derived or written) for an evidence type.
pub fn check_item(cx: &LateContext<'_>, named: &Named, item: &Item<'_>) {
    let ItemKind::Impl(imp) = item.kind else {
        return;
    };
    let Some(of_trait) = imp.of_trait else {
        return;
    };
    let default = cx.tcx.get_diagnostic_item(rustc_span::sym::Default);
    if default.is_none() || of_trait.trait_ref.trait_def_id() != default {
        return;
    }
    let self_ty = cx.tcx.type_of(item.owner_id).instantiate_identity().skip_normalization();
    if named.adt(self_ty).is_some_and(|known| EVIDENCE.contains(&known)) {
        span_lint(
            cx,
            FACT_DEFAULT,
            item.span.source_callsite(),
            "a default evidence value claims a basis nothing states; mint it from its evidence",
        );
    }
}

/// A [`DEFAULTING`] combinator, in method or path-call form, that yields an evidence value or
/// whose receiver reads a value out of a `Known` (`value`, `granted`).
pub fn check_expr<'tcx>(cx: &LateContext<'tcx>, named: &Named, expr: &'tcx Expr<'tcx>) {
    let Some(receiver) = receiver(expr) else {
        return;
    };
    let defaults = crate::called(cx, expr).and_then(|called| named.item(called));
    if !defaults.is_some_and(|called| DEFAULTING.contains(&called))
        || clippy_utils::is_in_test(cx.tcx, expr.hir_id)
    {
        return;
    }
    let yields = named.adt(cx.typeck_results().expr_ty(expr));
    if yields.is_some_and(|known| EVIDENCE.contains(&known)) || reads_a_known(cx, named, receiver) {
        span_lint(
            cx,
            FACT_DEFAULT,
            expr.span,
            "this default turns a missing fact into a value; keep the `Known` and let its consumer refuse",
        );
    }
}

/// The receiver of `expr.m(..)`, or the first argument of `Type::m(receiver, ..)`.
fn receiver<'tcx>(expr: &'tcx Expr<'tcx>) -> Option<&'tcx Expr<'tcx>> {
    match expr.kind {
        ExprKind::MethodCall(_, receiver, ..) => Some(receiver),
        ExprKind::Call(_, [receiver, ..]) => Some(receiver),
        _ => None,
    }
}

/// Whether the call chain ending at `expr`, through immutable `let` bindings, starts from
/// `Known::value` or `Known::granted`.
fn reads_a_known<'tcx>(cx: &LateContext<'tcx>, named: &Named, mut expr: &'tcx Expr<'tcx>) -> bool {
    loop {
        expr = clippy_utils::expr_or_init(cx, expr);
        if matches!(
            crate::called(cx, expr).and_then(|called| named.item(called)),
            Some(Known::KnownValue | Known::KnownGranted)
        ) {
            return true;
        }
        match receiver(expr) {
            Some(receiver) => expr = receiver,
            None => return false,
        }
    }
}
