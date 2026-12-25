//! `WILDCARD_OVER_OP` (ROADMAP D823, D835): a catch-all over an operation or an evidence enum
//! answers every variant it does not name, so a variant added later gets a confident answer.

use crate::named::{Known, Named};
use clippy_utils::diagnostics::span_lint;
use rustc_hir::{Arm, Expr, ExprKind, LetStmt, MatchSource, Pat, PatKind};
use rustc_lint::{LateContext, LintContext};

rustc_lint::declare_lint!(
    /// A catch-all over `SSAOp`, `R2ILOp`, `Known` or `Absence` outside its owner file; it warns
    /// so `scripts/dylint_ratchet.py` holds its sites to `class-baseline.txt` (D835).
    pub WILDCARD_OVER_OP,
    Warn,
    "an op or evidence variant has one classification, its owner's exhaustive list"
);

/// The start of every message, which `scripts/dylint_ratchet.py` counts the class by.
pub const MESSAGE: &str = "this catch-all answers every";

/// The graded enums, each with the files that own its classification.
const GRADED: [(Known, &str, &[&str]); 4] = [
    (Known::SSAOp, "SSAOp", &["crates/r2ssa/src/op.rs"]),
    (Known::R2ILOp, "R2ILOp", &["crates/r2il/src/opcode.rs"]),
    (
        Known::FactKnown,
        "Known",
        &["crates/r2source/src/confidence.rs"],
    ),
    (
        Known::FactAbsence,
        "Absence",
        &["crates/r2source/src/confidence.rs"],
    ),
];

/// A `match` (`matches!` included) one of whose arms takes every graded variant the others do
/// not name and answers without asking the owner, or an `if let` whose pattern names one.
pub fn check_expr<'tcx>(cx: &LateContext<'tcx>, named: &Named, expr: &'tcx Expr<'tcx>) {
    let graded = match expr.kind {
        ExprKind::Match(_, arms, MatchSource::Normal) => arms
            .iter()
            .find_map(|arm| graded_of(cx, named, arm.pat))
            .filter(|enumeration| {
                arms.iter().any(|arm| {
                    defaults_the_rest(cx, named, arm, *enumeration)
                        && !asks_the_owner(cx, named, arm.body, *enumeration)
                })
            }),
        ExprKind::Let(condition) => graded_of(cx, named, condition.pat),
        _ => None,
    };
    if let Some(enumeration) = graded {
        lint(cx, enumeration, expr.span.source_callsite(), expr.hir_id);
    }
}

/// A `let PATTERN = .. else { .. }` whose pattern names a graded variant.
pub fn check_local<'tcx>(cx: &LateContext<'tcx>, named: &Named, local: &'tcx LetStmt<'tcx>) {
    if local.els.is_some()
        && let Some(enumeration) = graded_of(cx, named, local.pat)
    {
        lint(cx, enumeration, local.span, local.hir_id);
    }
}

fn lint(cx: &LateContext<'_>, enumeration: Known, site: rustc_span::Span, at: rustc_hir::HirId) {
    let Some((_, name, owners)) = GRADED.iter().find(|(known, ..)| *known == enumeration) else {
        return;
    };
    let filename = format!("{:?}", cx.sess().source_map().span_to_filename(site));
    if !filename.contains("crates/")
        || owners.iter().any(|owner| filename.contains(owner))
        || clippy_utils::is_in_test(cx.tcx, at)
    {
        return;
    }
    span_lint(
        cx,
        WILDCARD_OVER_OP,
        site,
        format!(
            "{MESSAGE} `{name}` variant it does not name; read the class from its owner's exhaustive list"
        ),
    );
}

/// The first graded enum a variant in `pat` belongs to.
fn graded_of(cx: &LateContext<'_>, named: &Named, pat: &Pat<'_>) -> Option<Known> {
    crate::named_variants(cx, pat)
        .into_iter()
        .find_map(|variant| {
            let enumeration = named.item(cx.tcx.parent(variant))?;
            GRADED
                .iter()
                .any(|(known, ..)| *known == enumeration)
                .then_some(enumeration)
        })
}

/// An unguarded arm that is a catch-all, or holds a `_` or bare binding of `enumeration`'s type.
fn defaults_the_rest<'tcx>(
    cx: &LateContext<'tcx>,
    named: &Named,
    arm: &Arm<'tcx>,
    enumeration: Known,
) -> bool {
    if arm.guard.is_some() {
        return false;
    }
    let catch_all =
        |pat: &Pat<'_>| matches!(pat.kind, PatKind::Wild | PatKind::Binding(_, _, _, None));
    if catch_all(arm.pat) {
        return true;
    }
    let typeck = cx.typeck_results();
    let mut found = false;
    arm.pat.walk_always(|pat| {
        found |= catch_all(pat) && named.adt(typeck.pat_ty(pat)) == Some(enumeration);
    });
    found
}

/// Whether `body` defers to the owner: it calls a method on a value of `enumeration`'s type.
fn asks_the_owner<'tcx>(
    cx: &LateContext<'tcx>,
    named: &Named,
    body: &'tcx Expr<'tcx>,
    enumeration: Known,
) -> bool {
    let typeck = cx.typeck_results();
    clippy_utils::visitors::for_each_expr(cx.tcx, body, |expr| match expr.kind {
        ExprKind::MethodCall(_, receiver, ..)
            if named.adt(typeck.expr_ty(receiver)) == Some(enumeration) =>
        {
            std::ops::ControlFlow::Break(())
        }
        _ => std::ops::ControlFlow::Continue(()),
    })
    .is_some()
}
