//! `FACT_DEFAULT` (ROADMAP D836): a fact is `Stated`, `Assumed` under a premise or `Unknown`, so
//! no `Default` mints one and no `unwrap_or` or `is_some_and` turns an unknown into a value.

use clippy_utils::diagnostics::span_lint;
use rustc_data_structures::fx::FxHashSet;
use rustc_hir::{Expr, ExprKind, Item, ItemKind};
use rustc_lint::LateContext;
use rustc_middle::ty::{self, Ty};

use crate::named::{Known, Named};

rustc_lint::declare_lint!(
    /// A `Default` for a type holding an evidence type, or an `unwrap_or`, `is_some_and` or kin
    /// whose value is one or is read out of a `Known`, states a fact no evidence holds (D836).
    pub FACT_DEFAULT,
    Deny,
    "a missing fact is Unknown with its reason or Assumed under a premise, never a default value"
);

/// The evidence types: each states what holds a fact, so a default of one is a forged basis.
const EVIDENCE: [Known; 5] = [
    Known::FactKnown,
    Known::FactHeld,
    Known::FactAccount,
    Known::FactAbsence,
    Known::FactProvenAbsent,
];

/// Every `Option` or `Result` combinator that answers a missing value with one the caller supplies,
/// a decision (`is_some_and` is `false`, `is_none_or` is `true`) included.
const DEFAULTING: [Known; 17] = [
    Known::OptionUnwrapOr,
    Known::OptionUnwrapOrElse,
    Known::OptionUnwrapOrDefault,
    Known::OptionMapOr,
    Known::OptionMapOrElse,
    Known::OptionOr,
    Known::OptionOrElse,
    Known::OptionIsNoneOr,
    Known::OptionIsSomeAnd,
    Known::ResultUnwrapOr,
    Known::ResultUnwrapOrElse,
    Known::ResultUnwrapOrDefault,
    Known::ResultMapOr,
    Known::ResultMapOrElse,
    Known::ResultOr,
    Known::ResultOrElse,
    Known::ResultIsOkAnd,
];

/// An `impl Default` (derived or written) for a type an evidence type is reachable from.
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
    let self_ty = cx
        .tcx
        .type_of(item.owner_id)
        .instantiate_identity()
        .skip_normalization();
    if holds_evidence(cx, named, self_ty) {
        span_lint(
            cx,
            FACT_DEFAULT,
            item.span.source_callsite(),
            "a default evidence value claims a basis nothing states; mint it from its evidence",
        );
    }
}

/// Whether an evidence type is reachable from `ty` through generic arguments and the fields of
/// the crate's own ADTs: spec rule (e), the `ProofClauses` shape (formal-evidence-opsem.md B3).
fn holds_evidence<'tcx>(cx: &LateContext<'tcx>, named: &Named, ty: Ty<'tcx>) -> bool {
    let mut expanded = FxHashSet::default();
    let mut work = vec![ty];
    // Terminates: each local ADT's fields are pushed once (`expanded`), and a type walks finitely.
    while let Some(ty) = work.pop() {
        for part in ty.walk().filter_map(|part| part.as_type()) {
            let ty::Adt(adt, args) = part.kind() else {
                continue;
            };
            if named
                .item(adt.did())
                .is_some_and(|known| EVIDENCE.contains(&known))
            {
                return true;
            }
            if adt.did().is_local() && expanded.insert(adt.did()) {
                let fields = adt.all_fields().map(|field| field.ty(cx.tcx, args));
                work.extend(fields.map(|field| field.skip_normalization()));
            }
        }
    }
    false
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
