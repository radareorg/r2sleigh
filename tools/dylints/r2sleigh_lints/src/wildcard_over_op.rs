//! `WILDCARD_OVER_OP` (ROADMAP D823, D835): a catch-all over an operation answers every variant it
//! does not name, so one added later gets a confident answer (doc/rewrite_quality_gates.md).

use std::collections::BTreeMap;

use clippy_utils::diagnostics::span_lint;
use rustc_data_structures::fx::{FxHashMap, FxHashSet};
use rustc_hir::def::Res;
use rustc_hir::{
    Arm, BinOpKind, DotDotPos, Expr, ExprKind, HirId, LetStmt, MatchSource, Pat, PatExpr,
    PatExprKind, PatKind, QPath, UnOp,
};
use rustc_lint::{LateContext, LateLintPass, LintContext};
use rustc_middle::ty;
use rustc_span::def_id::DefId;
use rustc_span::hygiene::{ExpnKind, MacroKind};
use rustc_span::{Symbol, sym};

use crate::function_scale::{Hit, report_against_standing};
use crate::named::{Known, Named, OPERATION_VIEWS};

rustc_lint::declare_lint!(
    /// A catch-all over an op, an enum it carries or a view whose other arms or chain links
    /// name two or more variants and whose default does not panic, outside `STANDING` (D835).
    pub WILDCARD_OVER_OP,
    Deny,
    "an op or evidence variant has one classification, its owner's exhaustive list"
);

rustc_lint::declare_lint!(
    /// The same catch-all naming one variant: a projection or a one-variant scan, which no
    /// syntactic rule tells apart, held by the warning ratchet (D698).
    pub WILDCARD_OVER_ONE_OP,
    Warn,
    "a catch-all over an op or evidence enum that names one variant"
);

/// The graded enums (rule 1); `Known` and `Absence` are `FACT_DEFAULT`'s. The enums their
/// variants carry as fields (`BlockTransferKind`, `AtomicUpdate`) are graded with them.
const GRADED: [Known; 2] = [Known::SSAOp, Known::R2ILOp];

/// The functions whose catch-alls stood when the lint landed, by enum, each held exactly; a row
/// that ports a function deletes its entry, and an entry that no longer fires is an error.
const STANDING: &[(&str, &str, usize)] = &[
    (
        "r2dec::render::terms::Spell::<'_>::machine_count",
        "MachineExprKind",
        1,
    ),
    (
        "r2dec::render::terms::Spell::<'_>::machine_integer",
        "MachineExprKind",
        1,
    ),
    ("r2dec::render::values::Demand::<'d>::statement", "SSAOp", 1),
    ("r2dec::render::values::Values::<'a>::selector", "SSAOp", 1),
    ("r2dec::render::values::Values::<'a>::statement", "SSAOp", 1),
    (
        "r2dec::render::values::machine_effectful",
        "MachineExprKind",
        1,
    ),
    ("r2dec::render::values::writes_value", "SSAOp", 1),
    ("r2engine::body::Handles::step", "R2ILOp", 1),
    ("r2engine::native::literal_accesses", "SpaceId", 1),
    ("r2engine::native::referenced", "SpaceId", 1),
    ("r2engine::program::naming::chooses", "R2ILOp", 1),
    ("r2engine::program::naming::stub_start", "SpaceId", 1),
    ("r2engine::program::reads::named", "SpaceId", 1),
    ("r2il::eval::Operation::of", "R2ILOp", 1),
    ("r2il::eval::encoded", "SpaceId", 1),
    ("r2il::eval::exclusive", "R2ILOp", 1),
    ("r2il::eval::executed", "R2ILOp", 1),
    ("r2il::eval::floating", "R2ILOp", 1),
    ("r2il::eval::independence::Numbers::of", "SpaceId", 1),
    ("r2il::eval::independence::Numbers::step", "R2ILOp", 1),
    ("r2il::eval::independence::Numbers::write", "SpaceId", 1),
    ("r2il::eval::independence::leaves_zero", "R2ILOp", 1),
    ("r2il::eval::independence::leaves_zero", "SpaceId", 1),
    ("r2il::eval::independence::operands_of", "SpaceId", 1),
    ("r2il::eval::transfer", "R2ILOp", 1),
    ("r2il::opcode::R2ILOp::data_inputs", "R2ILOp", 1),
    ("r2il::opcode::R2ILOp::float_op", "R2ILOp", 1),
    ("r2il::opcode::R2ILOp::is_integer_division", "R2ILOp", 1),
    ("r2il::opcode::R2ILOp::is_speculatable_value", "R2ILOp", 1),
    ("r2il::opcode::R2ILOp::local_offset", "R2ILOp", 1),
    ("r2il::opcode::R2ILOp::reads_unstated", "R2ILOp", 1),
    ("r2il::opcode::R2ILOp::set_local_offset", "R2ILOp", 1),
    ("r2il::opcode::R2ILOp::value_movement", "R2ILOp", 1),
    ("r2il::opcode::R2ILOp::writes_only_temporaries", "R2ILOp", 1),
    ("r2il::opcode::R2ILOp::writes_unstated", "R2ILOp", 1),
    ("r2il::opcode::guarded_transfer", "R2ILOp", 1),
    ("r2il::opcode::predicated", "SpaceId", 1),
    ("r2il::opcode::return_addresses", "R2ILOp", 1),
    ("r2il::validate::semantic_op_name", "R2ILOp", 1),
    ("r2il::validate::validate_op", "R2ILOp", 1),
    ("r2il::validate::validate_op_semantic", "R2ILOp", 1),
    (
        "r2rewrite::import::leaf_is_duplicable",
        "MachineExprKind",
        1,
    ),
    (
        "r2sleigh_lift::disasm::constant_control_target",
        "SpaceId",
        1,
    ),
    (
        "r2sleigh_lift::disasm::control_op_is_intra_instruction",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::disasm::genuine_block_successors",
        "R2ILOp",
        2,
    ),
    ("r2sleigh_lift::flow::of", "R2ILOp", 1),
    (
        "r2sleigh_lift::internal_control::absorb_ordering",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::atomic::Region::<'_>::comparison",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::atomic::Region::<'_>::expected_within",
        "R2ILOp",
        2,
    ),
    (
        "r2sleigh_lift::internal_control::atomic::Region::<'_>::extension",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::atomic::Region::<'_>::fetch",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::atomic::Region::<'_>::view",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::atomic::shape",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::block_transfer_from_repeat",
        "R2ILOp",
        1,
    ),
    ("r2sleigh_lift::internal_control::compared", "R2ILOp", 1),
    ("r2sleigh_lift::internal_control::local_branch", "R2ILOp", 1),
    (
        "r2sleigh_lift::internal_control::local_branch",
        "SpaceId",
        1,
    ),
    ("r2sleigh_lift::internal_control::pointer_step", "R2ILOp", 1),
    (
        "r2sleigh_lift::internal_control::repeat_prologue",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::scan::destination_write",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::scan::index_pass",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::scan::shifting_walk",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::skips::Predicated::<'_>::guard_operand",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::skips::Predicated::<'_>::op",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::skips::is_access",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::transfer_from_repeat",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::transfer_target_size",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::internal_control::unroll::Walk::<'_>::finish",
        "R2ILOp",
        1,
    ),
    (
        "r2sleigh_lift::translate::forward_repeated_loads",
        "R2ILOp",
        1,
    ),
    (
        "r2ssa::address::AddressCollector::<'a>::compute_scalar",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::address::AddressCollector::<'a>::derive_op_expression",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::address::AddressCollector::<'a>::written",
        "SSAOp",
        1,
    ),
    ("r2ssa::bytes::rule", "SSAOp", 1),
    ("r2ssa::cfg::BasicBlock::analyze_terminator", "R2ILOp", 2),
    ("r2ssa::demand::has_effect", "SSAOp", 1),
    ("r2ssa::division::linear_multiple", "SSAOp", 1),
    ("r2ssa::frame_address::Definitions::of", "SSAOp", 1),
    ("r2ssa::frame_address::Definitions::step", "SSAOp", 1),
    ("r2ssa::frame_address::accessed_address", "SSAOp", 1),
    (
        "r2ssa::function::forward::<impl function::SSAFunction>::forward_proven_call_return_addresses",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::function::rewrite::<impl function::SSAFunction>::collect_decompile_prep_facts_with_control",
        "SSAOp",
        2,
    ),
    ("r2ssa::function::stack_roots::Flow::of", "SSAOp", 1),
    ("r2ssa::function::unique_call_site_identity", "R2ILOp", 1),
    ("r2ssa::graph::WalkStops::hold", "SSAOp", 1),
    ("r2ssa::indirect::index_operand", "SSAOp", 1),
    ("r2ssa::indirect::walk_index", "SSAOp", 1),
    ("r2ssa::integrity::scalar_width_violation", "SSAOp", 1),
    (
        "r2ssa::interproc::collect_local_summary_facts_with_obligation_authority",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::interproc::dependence::FormalDependence::op_bits",
        "SSAOp",
        1,
    ),
    ("r2ssa::interproc::dependence::FrameTraffic::of", "SSAOp", 1),
    ("r2ssa::interproc::displacement_step", "SSAOp", 1),
    (
        "r2ssa::interproc::has_volatile_or_unknown_effect",
        "SSAOp",
        1,
    ),
    ("r2ssa::interproc::is_an_index", "SSAOp", 1),
    ("r2ssa::lanes::Writes::of", "SSAOp", 1),
    (
        "r2ssa::machine::MachineFunction::validate_arena",
        "MachineExprKind",
        2,
    ),
    (
        "r2ssa::machine::MachineFunction::validate_memory_read",
        "MachineExprKind",
        1,
    ),
    (
        "r2ssa::machine::MachineFunction::validate_store_addresses",
        "MachineExprKind",
        1,
    ),
    (
        "r2ssa::machine::lowering::<impl machine::MachineBuilder>::lower_op",
        "SSAOp",
        5,
    ),
    (
        "r2ssa::machine::machine_kind_matches_op",
        "MachineExprKind",
        1,
    ),
    ("r2ssa::machine::machine_kind_matches_op", "SSAOp", 1),
    ("r2ssa::machine::machine_type_matches_op", "SSAOp", 1),
    (
        "r2ssa::machine::memory_access_authorities_match",
        "SSAOp",
        1,
    ),
    ("r2ssa::machine::operand_leaf_binding", "MachineExprKind", 1),
    (
        "r2ssa::machine_context::collect_raw_call_site_identities",
        "R2ILOp",
        1,
    ),
    ("r2ssa::machine_context::loaded_target_slot", "R2ILOp", 1),
    ("r2ssa::memory_places::Roots::<'a>::operands", "SSAOp", 1),
    ("r2ssa::memory_places::Roots::<'a>::resolve", "SSAOp", 1),
    ("r2ssa::memory_places::plain", "SSAOp", 1),
    ("r2ssa::obligation::seed_direct_obligations", "SSAOp", 1),
    ("r2ssa::op::SSAOp::<V>::float_op", "SSAOp", 1),
    ("r2ssa::op::SSAOp::<V>::has_observable_effects", "SSAOp", 2),
    ("r2ssa::op::SSAOp::<V>::is_memory_read", "SSAOp", 1),
    ("r2ssa::op::SSAOp::<V>::is_memory_write", "SSAOp", 1),
    ("r2ssa::op::SSAOp::<V>::memory_space", "SSAOp", 1),
    ("r2ssa::op::SSAOp::<V>::operation", "SSAOp", 1),
    ("r2ssa::op::SSAOp::<V>::writes_unstated", "SSAOp", 1),
    ("r2ssa::optimize::after_unmodelled_effects", "SSAOp", 1),
    ("r2ssa::optimize::cut::cut", "SSAOp", 1),
    ("r2ssa::optimize::cut::opaque", "SSAOp", 1),
    ("r2ssa::optimize::eval_const_op", "SSAOp", 1),
    ("r2ssa::optimize::evaluate_op_sccp", "SSAOp", 1),
    ("r2ssa::optimize::fold_condition_codes", "SSAOp", 4),
    (
        "r2ssa::optimize::fold_condition_codes_in_function",
        "SSAOp",
        2,
    ),
    ("r2ssa::optimize::fold_through_definition", "SSAOp", 1),
    ("r2ssa::optimize::folds_over_constants", "SSAOp", 1),
    (
        "r2ssa::optimize::fuse_compare_chains_in_function",
        "SSAOp",
        3,
    ),
    ("r2ssa::optimize::identity", "SSAOp", 2),
    ("r2ssa::optimize::is_boolean_valued", "SSAOp", 1),
    ("r2ssa::origin::BlockOrigins::after", "R2ILOp", 1),
    ("r2ssa::origin::BlockOrigins::of", "SpaceId", 1),
    ("r2ssa::origin::encoded_target", "SpaceId", 1),
    ("r2ssa::phi::IdentityNumbers::<'_>::effect", "SpaceId", 1),
    (
        "r2ssa::recover_interface::ReadLanes::<'a>::read_at",
        "SSAOp",
        1,
    ),
    ("r2ssa::recover_interface::folds_to_constant", "SSAOp", 1),
    ("r2ssa::reload::Rereads::<'_>::step", "SSAOp", 1),
    ("r2ssa::reload::clobbers", "SSAOp", 1),
    ("r2ssa::security_cookie::Context::<'_>::elided", "SSAOp", 1),
    ("r2ssa::security_cookie::inert", "SSAOp", 1),
    ("r2ssa::security_cookie::lane_read", "SSAOp", 1),
    ("r2ssa::security_cookie::reads", "SSAOp", 1),
    (
        "r2ssa::semantic::boundaries::reaching_stack_slot_value",
        "SSAOp",
        1,
    ),
    ("r2ssa::semantic::boundaries::scrubs_the_guard", "SSAOp", 1),
    (
        "r2ssa::semantic::certificates::call_results::process_call_result_flow_block",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::semantic::certificates::expressions::expression_op_is_pure",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::semantic::certificates::movable_for_clause_value",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::semantic::certificates::shared::ram_memory_access_matches_source",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::semantic::certificates::stack_array_element_index",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::semantic::facts::ObjectModelBuilder::<'a>::build",
        "SSAOp",
        1,
    ),
    ("r2ssa::semantic::frame_reach::access_addresses", "SSAOp", 1),
    ("r2ssa::semantic::frame_reach::escape_spans", "SSAOp", 1),
    (
        "r2ssa::semantic::frame_reach::walk::Site::<'_>::call",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::semantic::frame_reach::walk::Walker::<'a>::read",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::semantic::frame_reach::walk::clear_top_bits",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::semantic::frame_reach::walk::memory_addresses",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::semantic::objects::collect_access_summaries",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::semantic::predicates::compare_components",
        "SSAOp",
        1,
    ),
    ("r2ssa::semantic::predicates::converted_sources", "SSAOp", 1),
    (
        "r2ssa::semantic::predicates::propagate_compare_definitions",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::semantic::predicates::propagate_compare_source_aliases",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::semantic::predicates::signed_flag_compare_components",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::semantic::shared::call_entering_stack_pointer_offset",
        "SSAOp",
        1,
    ),
    ("r2ssa::semantic::shared::evidenced_stack_roots", "SSAOp", 3),
    (
        "r2ssa::semantic::shared::induction_affine_parts_of_definition",
        "SSAOp",
        1,
    ),
    ("r2ssa::semantic::shared::read_width", "SSAOp", 1),
    (
        "r2ssa::semantic::structured::collect_structured_memory_access_facts",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::semantic::trips::TripCounter::<'a>::affine",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::site_boundary::FrameSlots::<'a>::classify",
        "R2ILOp",
        1,
    ),
    (
        "r2ssa::site_boundary::FrameSlots::<'a>::classify",
        "SpaceId",
        1,
    ),
    ("r2ssa::slot_promotion::Versions::rewrite", "SSAOp", 1),
    ("r2ssa::stack_bound::is_value", "SSAOp", 1),
    ("r2ssa::stack_bound::only_read_by", "SSAOp", 1),
    ("r2ssa::stack_bound::reenters", "SSAOp", 1),
    ("r2ssa::stack_bound::strictly_below", "SSAOp", 1),
    ("r2ssa::stack_bound::unsigned_at_most", "SSAOp", 1),
    ("r2ssa::stack_protector::equality", "SSAOp", 1),
    ("r2ssa::stack_protector::guard_use", "SSAOp", 1),
    ("r2ssa::stack_protector::inserted_addresses", "SSAOp", 1),
    (
        "r2ssa::tail_cursors::<impl tail_count::Prover<'_>>::is_step",
        "SSAOp",
        1,
    ),
    ("r2ssa::tail_cursors::is_comparison", "SSAOp", 1),
    ("r2ssa::tail_cursors::is_low_copy", "SSAOp", 1),
    (
        "r2ssa::tail_offsets::<impl tail_count::Prover<'_>>::holds",
        "SSAOp",
        1,
    ),
    (
        "r2ssa::tail_offsets::<impl tail_count::Prover<'_>>::num",
        "SSAOp",
        1,
    ),
    ("r2ssa::values::bounds_unknown_as_known", "SSAOp", 1),
    ("r2ssa::values::comparison_kind", "SSAOp", 1),
    ("r2ssa::values::exact", "SSAOp", 1),
    ("r2ssa::values::is_flag", "SSAOp", 1),
    ("r2ssa::values::transfer", "SSAOp", 1),
    ("r2ssa::view::preserves_integer", "SSAOp", 1),
    ("r2ssa::view::record_offset", "SSAOp", 1),
    ("r2ssa::view::step_of", "SSAOp", 1),
    (
        "r2types::signature_infer::transparent_same_width_source",
        "SSAOp",
        1,
    ),
    ("r2types::signedness::condition_carrier_op", "SSAOp", 1),
    ("r2types::signedness::infer_scalar_signedness", "SSAOp", 1),
];

/// Each site outside tests, by enclosing function and enum, for `check_crate_post`.
#[derive(Default)]
pub struct WildcardOverOp {
    named: Named,
    /// The graded enums this crate loads, with their names: `O(variants × fields)` once a crate.
    graded: FxHashMap<DefId, String>,
    sites: BTreeMap<(String, String), Vec<Hit>>,
    /// The links of a chain graded at its root.
    chained: FxHashSet<HirId>,
}

rustc_lint::impl_lint_pass!(WildcardOverOp => [WILDCARD_OVER_OP, WILDCARD_OVER_ONE_OP]);

impl<'tcx> LateLintPass<'tcx> for WildcardOverOp {
    fn check_crate(&mut self, cx: &LateContext<'tcx>) {
        // `R2sleighLintPass` reports what fails to resolve; this pass only needs what did.
        self.named = Named::resolve(cx).0;
        self.graded = graded(cx, &self.named);
    }

    fn check_expr(&mut self, cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) {
        // A chain's root is visited before its links, so a link it graded is skipped here.
        if self.chained.contains(&expr.hir_id) {
            return;
        }
        match expr.kind {
            ExprKind::Match(_, arms, MatchSource::Normal) => {
                let site = expr.span.source_callsite();
                for graded in self.grade(cx, &[Arms::Match(arms)], expr) {
                    self.report(cx, graded, site, expr);
                }
            }
            ExprKind::Let(condition) => {
                let arms = Arms::Else(condition.pat, else_of(cx, expr));
                for graded in self.grade(cx, &[arms], expr) {
                    self.report(cx, graded, expr.span, expr);
                }
            }
            ExprKind::If(..) | ExprKind::Binary(..) if is_chain_root(cx, expr) => {
                self.check_chain(cx, expr);
            }
            _ => {}
        }
    }

    fn check_local(&mut self, cx: &LateContext<'tcx>, local: &'tcx LetStmt<'tcx>) {
        if let (Some(init), Some(els)) = (local.init, local.els) {
            let arms = Arms::Else(local.pat, els.expr.or(last_statement(els)));
            for graded in self.grade(cx, &[arms], init) {
                self.report(cx, graded, local.span, init);
            }
        }
    }

    fn check_crate_post(&mut self, cx: &LateContext<'tcx>) {
        let prefix = format!("{}::", crate_key(cx));
        for ((item, name), hits) in &self.sites {
            let listed = STANDING
                .iter()
                .find(|(i, n, _)| i == item && n == name)
                .map_or(0, |entry| entry.2);
            report_against_standing(
                cx,
                WILDCARD_OVER_OP,
                &format!("`{item}` `{name}`"),
                hits,
                listed,
            );
        }
        let span = cx.tcx.def_span(rustc_span::def_id::CRATE_DEF_ID);
        for (item, name, listed) in STANDING {
            let key = ((*item).to_owned(), (*name).to_owned());
            if item.starts_with(&prefix) && !self.sites.contains_key(&key) {
                let gone = format!(
                    "`{item}` `{name}` no longer fires where {listed} stand; delete its entry"
                );
                span_lint(cx, WILDCARD_OVER_OP, span, gone);
            }
        }
    }
}

/// A `match`'s arms, or the two arms an `if let` or a `let … else` is: its pattern, and the
/// `else` whose body is the default (`None` when there is none, as `while let` and a bare `if let`).
enum Arms<'tcx> {
    Match(&'tcx [Arm<'tcx>]),
    Else(&'tcx Pat<'tcx>, Option<&'tcx Expr<'tcx>>),
}

/// The `else` of the `if` whose condition holds `condition`, through `&&` chains.
fn else_of<'tcx>(cx: &LateContext<'tcx>, condition: &'tcx Expr<'tcx>) -> Option<&'tcx Expr<'tcx>> {
    let mut child = condition.hir_id;
    for (id, node) in cx.tcx.hir_parent_iter(condition.hir_id) {
        let rustc_hir::Node::Expr(parent) = node else {
            return None;
        };
        match parent.kind {
            ExprKind::Binary(op, ..) if op.node == rustc_hir::BinOpKind::And => {}
            ExprKind::DropTemps(_) => {}
            ExprKind::If(cond, _, els) if cond.hir_id == child => return els,
            _ => return None,
        }
        child = id;
    }
    None
}

/// Whether `expr` heads a chain: an `if` that is no `else if`, or a `||`/`&&` tree that is no
/// operand of another and no `if`'s condition (that `if` heads it).
fn is_chain_root(cx: &LateContext<'_>, expr: &Expr<'_>) -> bool {
    let mut child = expr.hir_id;
    for (id, node) in cx.tcx.hir_parent_iter(expr.hir_id) {
        let rustc_hir::Node::Expr(parent) = node else {
            return true;
        };
        match parent.kind {
            ExprKind::If(cond, _, els) => {
                let is_else = els.is_some_and(|els| els.hir_id == child);
                return !(is_else || cond.hir_id == child && is_logical(expr));
            }
            ExprKind::Block(block, None)
                if block.stmts.is_empty() && matches!(expr.kind, ExprKind::If(..)) => {}
            ExprKind::DropTemps(_) | ExprKind::Unary(UnOp::Not, _) if is_logical(expr) => {}
            ExprKind::Binary(..) if is_logical(parent) && is_logical(expr) => return false,
            _ => return true,
        }
        child = id;
    }
    true
}

fn is_logical(expr: &Expr<'_>) -> bool {
    matches!(expr.kind, ExprKind::Binary(op, ..) if matches!(op.node, BinOpKind::And | BinOpKind::Or))
}

/// The `Let` and `match` (a `matches!` expanded) links of a condition, through `||`, `&&` and `!`.
fn links<'tcx>(expr: &'tcx Expr<'tcx>, out: &mut Vec<&'tcx Expr<'tcx>>) {
    match expr.kind {
        ExprKind::DropTemps(inner) | ExprKind::Unary(UnOp::Not, inner) => links(inner, out),
        ExprKind::Binary(op, left, right) if matches!(op.node, BinOpKind::And | BinOpKind::Or) => {
            links(left, out);
            links(right, out);
        }
        ExprKind::Let(_) | ExprKind::Match(_, _, MatchSource::Normal) => out.push(expr),
        _ => {}
    }
}

/// The `if` an `else` is, written `else if` or as a block holding only it.
fn else_if<'tcx>(els: &'tcx Expr<'tcx>) -> Option<&'tcx Expr<'tcx>> {
    match els.kind {
        ExprKind::If(..) => Some(els),
        ExprKind::Block(block, None) if block.stmts.is_empty() => block
            .expr
            .filter(|inner| matches!(inner.kind, ExprKind::If(..))),
        _ => None,
    }
}

/// A local and what is projected from it: fields, shared-receiver method calls and indexing,
/// each argument itself a place or a literal.
type Place = (HirId, Vec<Projection>);

#[derive(PartialEq, Eq)]
enum Projection {
    Field(Symbol),
    Call(DefId, Vec<Argument>),
    Index(Argument),
}

#[derive(PartialEq, Eq)]
enum Argument {
    Place(Place),
    Literal(String),
}

/// The place a scrutinee reads: a local, through `&`, `*`, fields, indexing and calls of a
/// method that takes its receiver by shared reference, the same call reading the same place.
fn place(cx: &LateContext<'_>, mut expr: &Expr<'_>) -> Option<Place> {
    let mut projections = Vec::new();
    loop {
        match expr.kind {
            ExprKind::AddrOf(_, _, inner)
            | ExprKind::Unary(UnOp::Deref, inner)
            | ExprKind::DropTemps(inner) => expr = inner,
            ExprKind::Field(base, field) => {
                projections.push(Projection::Field(field.name));
                expr = base;
            }
            ExprKind::Index(base, index, _) => {
                projections.push(Projection::Index(argument(cx, index)?));
                expr = base;
            }
            ExprKind::MethodCall(_, receiver, arguments, _) => {
                let method = cx.typeck_results().type_dependent_def_id(expr.hir_id)?;
                let inputs = cx.tcx.fn_sig(method).skip_binder().inputs().skip_binder();
                let shared = matches!(
                    inputs.first().map(|ty| ty.kind()),
                    Some(ty::Ref(_, _, rustc_hir::Mutability::Not))
                );
                if !shared {
                    return None;
                }
                let arguments = arguments.iter().map(|expr| argument(cx, expr));
                projections.push(Projection::Call(method, arguments.collect::<Option<_>>()?));
                expr = receiver;
            }
            ExprKind::Path(QPath::Resolved(None, path)) => {
                let Res::Local(local) = path.res else {
                    return None;
                };
                projections.reverse();
                return Some((local, projections));
            }
            _ => return None,
        }
    }
}

fn argument(cx: &LateContext<'_>, expr: &Expr<'_>) -> Option<Argument> {
    match expr.kind {
        ExprKind::Lit(literal) => Some(Argument::Literal(format!("{:?}", literal.node))),
        _ => place(cx, expr).map(Argument::Place),
    }
}

fn scrutinee_of<'tcx>(link: &'tcx Expr<'tcx>) -> &'tcx Expr<'tcx> {
    match link.kind {
        ExprKind::Let(condition) => condition.init,
        ExprKind::Match(scrutinee, ..) => scrutinee,
        _ => link,
    }
}

/// A graded enum a catch-all answers, by name, and how many of its variants the arms name.
struct Graded {
    name: String,
    named: usize,
}

impl WildcardOverOp {
    /// Each graded enum the patterns name a variant of whose catch-all answers, with the
    /// variants the links name together (rules 1 to 4); none outside `crates/` or in tests.
    fn grade<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        arms: &[Arms<'tcx>],
        at: &'tcx Expr<'tcx>,
    ) -> Vec<Graded> {
        let filename = format!(
            "{:?}",
            cx.sess()
                .source_map()
                .span_to_filename(at.span.source_callsite())
        );
        // A derive's `match (self, other)` is the compiler's, total by construction.
        let derived = matches!(
            at.span.ctxt().outer_expn_data().kind,
            ExpnKind::Macro(MacroKind::Derive, _)
        );
        if derived || !filename.contains("crates/") || clippy_utils::is_in_test(cx.tcx, at.hir_id) {
            return Vec::new();
        }
        let read = arms.iter().map(|arms| Read::of(cx, arms)).collect::<Vec<_>>();
        let mut enums = Vec::new();
        for reading in read.iter().flat_map(Read::readings) {
            for (_, variant) in &reading.named {
                let enumeration = cx.tcx.parent(*variant);
                if self.graded.contains_key(&enumeration) && !enums.contains(&enumeration) {
                    enums.push(enumeration);
                }
            }
        }
        let graded = enums.into_iter().filter_map(|enumeration| {
            // A link whose default does not answer is no catch-all; its variants stay out.
            let mut variants = (read.iter())
                .flat_map(|read| read.answered(cx, enumeration))
                .collect::<Vec<DefId>>();
            variants.sort_unstable_by_key(|variant| (variant.krate, variant.index));
            variants.dedup();
            (!variants.is_empty()).then(|| Graded {
                name: self.graded[&enumeration].clone(),
                named: variants.len(),
            })
        });
        graded.collect()
    }

    /// Rule 3: two named variants make a classification; one is the warned sibling.
    fn report<'tcx>(
        &mut self,
        cx: &LateContext<'tcx>,
        Graded { name, named }: Graded,
        site: rustc_span::Span,
        at: &'tcx Expr<'tcx>,
    ) {
        let body = cx.tcx.hir_enclosing_body_owner(at.hir_id);
        let root = cx.tcx.typeck_root_def_id(body.to_def_id());
        let item = format!("{}::{}", crate_key(cx), cx.tcx.def_path_str(root));
        if named == 1 {
            let message = format!(
                "this catch-all names one `{name}` variant and answers the rest; a scan reads the class from its owner"
            );
            span_lint(cx, WILDCARD_OVER_ONE_OP, site, message);
        } else {
            let message = format!(
                "this catch-all answers every `{name}` variant it does not name (in `{item}`); read the class from its owner's exhaustive list"
            );
            let hits = self.sites.entry((item, name)).or_default();
            hits.push((at.hir_id, site, message));
        }
    }

    /// The chains extension: the links of one `||`/`&&` tree or one `else if` chain on the same
    /// place (`place`) are one catch-all; one naming two variants is graded once, at the chain. `O(links)`.
    fn check_chain<'tcx>(&mut self, cx: &LateContext<'tcx>, root: &'tcx Expr<'tcx>) {
        let mut found = Vec::new();
        // An `if let`'s default is the chain's last `else`, `{}` where there is none.
        let mut default = None;
        let mut next = Some(root);
        while let Some(link) = next.take() {
            match link.kind {
                ExprKind::If(condition, _, els) => {
                    links(condition, &mut found);
                    default = els;
                    next = els.and_then(else_if);
                }
                _ => links(link, &mut found),
            }
        }
        let mut groups: Vec<(Place, Vec<&'tcx Expr<'tcx>>)> = Vec::new();
        for link in found {
            let Some(at) = place(cx, scrutinee_of(link)) else {
                continue;
            };
            match groups.iter_mut().find(|(place, _)| *place == at) {
                Some((_, group)) => group.push(link),
                None => groups.push((at, vec![link])),
            }
        }
        for (_, group) in groups.into_iter().filter(|(_, group)| group.len() > 1) {
            let arms = (group.iter())
                .map(|link| match link.kind {
                    ExprKind::Let(condition) => Arms::Else(condition.pat, default),
                    ExprKind::Match(_, arms, _) => Arms::Match(arms),
                    _ => unreachable!("`links` keeps only `Let` and `match`"),
                })
                .collect::<Vec<_>>();
            let site = root.span.source_callsite();
            let graded = self.grade(cx, &arms, root);
            let classifications = graded.into_iter().filter(|graded| graded.named > 1);
            let mut classified = false;
            for graded in classifications {
                classified = true;
                self.report(cx, graded, site, root);
            }
            if classified {
                self.chained.extend(group.iter().map(|link| link.hir_id));
            }
        }
    }
}

/// The crate a `STANDING` path starts with; a binary named as its library is told apart.
fn crate_key(cx: &LateContext<'_>) -> String {
    let krate = cx.tcx.crate_name(rustc_span::def_id::LOCAL_CRATE);
    if cx.tcx.entry_fn(()).is_some() {
        format!("{krate}[bin]")
    } else {
        krate.to_string()
    }
}

/// `SSAOp`, `R2ILOp`, every enum a field of one of their variants holds (through references,
/// `Box`, `Option` and `Vec`) and the `OPERATION_VIEWS`, by `DefId`, each with its name.
fn graded(cx: &LateContext<'_>, named: &Named) -> FxHashMap<DefId, String> {
    let mut graded = FxHashMap::default();
    for known in GRADED {
        for op in named.def_ids(known) {
            graded.insert(op, cx.tcx.item_name(op).to_string());
            for field in cx.tcx.adt_def(op).all_fields() {
                let mut ty = cx
                    .tcx
                    .type_of(field.did)
                    .instantiate_identity()
                    .skip_normalization()
                    .peel_refs();
                while let ty::Adt(holder, args) = ty.kind()
                    && (holder.is_box()
                        || [sym::Option, sym::Vec]
                            .into_iter()
                            .any(|name| cx.tcx.is_diagnostic_item(name, holder.did())))
                {
                    ty = args.type_at(0).peel_refs();
                }
                if let ty::Adt(carried, _) = ty.kind()
                    && carried.is_enum()
                    && carried.did().krate == op.krate
                {
                    let name = cx.tcx.item_name(carried.did()).to_string();
                    graded.insert(carried.did(), name);
                }
            }
        }
    }
    // The views extension: an enum built from operations, listed since no rule finds it.
    for view in OPERATION_VIEWS
        .into_iter()
        .flat_map(|view| named.def_ids(view))
    {
        graded.insert(view, cx.tcx.item_name(view).to_string());
    }
    graded
}

/// A projection from a scrutinee to a sub-pattern: a field of a tuple (`None`), struct or
/// variant (its `DefId`), or a slice element counted from either end. `&`, `Box` and deref
/// patterns are transparent; a slice's `..` takes no element whole.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Field(Option<DefId>, usize),
    Element(usize),
    ElementFromEnd(usize),
}

/// What a pattern says at each position: the variants it names, and the positions a
/// wildcard, a binding or a `..` takes whole.
#[derive(Default)]
struct Reading {
    named: Vec<(Vec<Step>, DefId)>,
    whole: Vec<Vec<Step>>,
}

impl Reading {
    /// The pattern walk (rule 1 and its extensions): every sub-pattern, through `Option`,
    /// `Result`, tuples, structs, references, `Box`, slices and any enum, is read where it
    /// stands. `O(pattern nodes)`, structural recursion on the HIR tree.
    fn of(cx: &LateContext<'_>, pat: &Pat<'_>) -> Reading {
        let mut reading = Reading::default();
        reading.read(cx, pat, &mut Vec::new());
        reading
    }

    fn read(&mut self, cx: &LateContext<'_>, pat: &Pat<'_>, at: &mut Vec<Step>) {
        match pat.kind {
            PatKind::Wild | PatKind::Binding(_, _, _, None) => self.whole.push(at.clone()),
            PatKind::Binding(_, _, _, Some(inner))
            | PatKind::Deref(inner)
            | PatKind::Ref(inner, ..) => self.read(cx, inner, at),
            PatKind::Or(alternatives) => {
                for alternative in alternatives {
                    self.read(cx, alternative, at);
                }
            }
            // A guarded sub-pattern names what it names but takes nothing whole.
            PatKind::Guard(inner, _) => {
                let guarded = Reading::of_at(cx, inner, at);
                self.named.extend(guarded.named);
            }
            PatKind::Struct(ref qpath, fields, rest) => {
                let Some(variant) = self.variant(cx, pat, qpath, at) else {
                    return;
                };
                let listed = (fields.iter())
                    .map(|field| (cx.typeck_results().field_index(field.hir_id).as_usize(), field.pat));
                let listed = listed.collect::<Vec<_>>();
                let omitted = (0..variant.fields.len())
                    .filter(|index| rest.is_some() && listed.iter().all(|(at, _)| at != index));
                self.fields(cx, Some(variant.def_id), listed.iter().copied(), omitted, at);
            }
            PatKind::TupleStruct(ref qpath, pats, dotdot) => {
                let Some(variant) = self.variant(cx, pat, qpath, at) else {
                    return;
                };
                let (listed, omitted) = positioned(pats, dotdot, variant.fields.len());
                self.fields(cx, Some(variant.def_id), listed, omitted, at);
            }
            PatKind::Tuple(pats, dotdot) => {
                let arity = match cx.typeck_results().pat_ty(pat).peel_refs().kind() {
                    ty::Tuple(positions) => positions.len(),
                    _ => pats.len(),
                };
                let (listed, omitted) = positioned(pats, dotdot, arity);
                self.fields(cx, None, listed, omitted, at);
            }
            PatKind::Slice(before, _, after) => {
                let from_end = after.iter().rev().enumerate();
                let elements = (before.iter().enumerate())
                    .map(|(index, element)| (Step::Element(index), element))
                    .chain(from_end.map(|(index, element)| (Step::ElementFromEnd(index), element)));
                for (step, element) in elements {
                    at.push(step);
                    self.read(cx, element, at);
                    at.pop();
                }
            }
            PatKind::Expr(PatExpr {
                kind: PatExprKind::Path(_),
                ..
            }) => {
                if let Some(variant) = crate::named_variants(cx, pat).first() {
                    self.named.push((at.clone(), *variant));
                }
            }
            PatKind::Missing
            | PatKind::Never
            | PatKind::Expr(_)
            | PatKind::Range(..)
            | PatKind::Err(_) => {}
        }
    }

    fn of_at(cx: &LateContext<'_>, pat: &Pat<'_>, at: &mut Vec<Step>) -> Reading {
        let mut reading = Reading::default();
        reading.read(cx, pat, at);
        reading
    }

    /// The variant a struct or tuple-struct pattern names, recorded at `at` when an enum's.
    fn variant<'tcx>(
        &mut self,
        cx: &LateContext<'tcx>,
        pat: &Pat<'_>,
        qpath: &QPath<'_>,
        at: &[Step],
    ) -> Option<&'tcx ty::VariantDef> {
        let ty::Adt(adt, _) = cx.typeck_results().pat_ty(pat).peel_refs().kind() else {
            return None;
        };
        let res = cx.qpath_res(qpath, pat.hir_id);
        if matches!(res, Res::Err) {
            return None;
        }
        let variant = adt.variant_of_res(res);
        if adt.is_enum() {
            self.named.push((at.to_vec(), variant.def_id));
        }
        Some(variant)
    }

    /// Reads each listed field at its index under `holder`; each omitted one is taken whole.
    fn fields<'p>(
        &mut self,
        cx: &LateContext<'_>,
        holder: Option<DefId>,
        listed: impl IntoIterator<Item = (usize, &'p Pat<'p>)>,
        omitted: impl IntoIterator<Item = usize>,
        at: &mut Vec<Step>,
    ) {
        for (index, field) in listed {
            at.push(Step::Field(holder, index));
            self.read(cx, field, at);
            at.pop();
        }
        for index in omitted {
            at.push(Step::Field(holder, index));
            self.whole.push(at.clone());
            at.pop();
        }
    }

    /// The variants of `enumeration` this pattern names.
    fn names<'a>(&'a self, cx: &'a LateContext<'_>, enumeration: DefId) -> impl Iterator<Item = &'a (Vec<Step>, DefId)> {
        (self.named.iter()).filter(move |(_, variant)| cx.tcx.parent(*variant) == enumeration)
    }
}

/// The index each of a tuple's or tuple struct's `pats` stands at around a `..`, and the
/// indices the `..` takes.
fn positioned<'p>(
    pats: &'p [Pat<'p>],
    dotdot: DotDotPos,
    arity: usize,
) -> (Vec<(usize, &'p Pat<'p>)>, std::ops::Range<usize>) {
    let gap = dotdot.as_opt_usize().unwrap_or(pats.len());
    let skipped = arity.saturating_sub(pats.len());
    let listed = (pats.iter().enumerate())
        .map(|(index, pat)| (if index < gap { index } else { index + skipped }, pat))
        .collect();
    let omitted = match dotdot.as_opt_usize() {
        Some(gap) => gap..gap + skipped,
        None => 0..0,
    };
    (listed, omitted)
}

/// One link's patterns as read: a `match`'s arms with their guards and bodies, or an `if let`'s
/// or `let … else`'s pattern and whether its `else` answers.
enum Read<'tcx> {
    Match(Vec<(Reading, bool, &'tcx Expr<'tcx>)>),
    Else(Reading, bool),
}

impl<'tcx> Read<'tcx> {
    fn of(cx: &LateContext<'tcx>, arms: &Arms<'tcx>) -> Read<'tcx> {
        match *arms {
            Arms::Match(arms) => Read::Match(
                (arms.iter())
                    .map(|arm| (Reading::of(cx, arm.pat), arm.guard.is_some(), arm.body))
                    .collect(),
            ),
            Arms::Else(pat, default) => Read::Else(
                Reading::of(cx, pat),
                default.is_none_or(|body| !panics(cx, body)),
            ),
        }
    }

    /// The variants of `enumeration` the arms name when a default answers the rest without a
    /// panic (rules 2 and 4): an unguarded arm taking whole a position at or above a named one.
    fn answered(&self, cx: &LateContext<'tcx>, enumeration: DefId) -> Vec<DefId> {
        match self {
            Read::Match(arms) => {
                let named = (arms.iter())
                    .flat_map(|(reading, ..)| reading.names(cx, enumeration))
                    .collect::<Vec<_>>();
                let answers = arms.iter().any(|(reading, guarded, body)| {
                    !guarded
                        && (reading.whole.iter())
                            .any(|whole| named.iter().any(|(at, _)| at.starts_with(whole)))
                        && !panics(cx, body)
                });
                if !answers {
                    return Vec::new();
                }
                named.into_iter().map(|(_, variant)| *variant).collect()
            }
            Read::Else(reading, answers) if *answers => {
                reading.names(cx, enumeration).map(|(_, v)| *v).collect()
            }
            Read::Else(..) => Vec::new(),
        }
    }

    fn readings(&self) -> Vec<&Reading> {
        match self {
            Read::Match(arms) => arms.iter().map(|(reading, ..)| reading).collect(),
            Read::Else(reading, _) => vec![reading],
        }
    }
}

/// Whether `body` ends in `panic!`, `unreachable!`, `unimplemented!` or `todo!` (rule 4).
fn panics(cx: &LateContext<'_>, body: &Expr<'_>) -> bool {
    let mut tail = body;
    while let ExprKind::Block(block, _) = tail.kind {
        match block.expr.or(last_statement(block)) {
            Some(inner) => tail = inner,
            None => return false,
        }
    }
    cx.typeck_results().expr_ty(tail).is_never()
        && clippy_utils::macros::macro_backtrace(tail.span).any(|call| {
            clippy_utils::macros::is_panic(cx, call.def_id)
                || [
                    sym::unreachable_macro,
                    sym::unimplemented_macro,
                    sym::todo_macro,
                ]
                .into_iter()
                .any(|name| cx.tcx.is_diagnostic_item(name, call.def_id))
        })
}

/// The expression of a block's last statement, when it is one (`{ unreachable!(); }`).
fn last_statement<'tcx>(block: &'tcx rustc_hir::Block<'tcx>) -> Option<&'tcx Expr<'tcx>> {
    match block.stmts.last()?.kind {
        rustc_hir::StmtKind::Semi(expr) | rustc_hir::StmtKind::Expr(expr) => Some(expr),
        _ => None,
    }
}
