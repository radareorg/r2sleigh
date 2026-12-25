//! The workspace items the lints name, by def path (D699; doc/rewrite_quality_gates.md, "Lints").
//! Each crate resolves the table once and a predicate compares `DefId`s, so a name means one item.

use clippy_utils::diagnostics::span_lint;
use clippy_utils::paths::{PathNS, find_crates, lookup_path_str};
use rustc_data_structures::fx::FxHashMap;
use rustc_lint::LateContext;
use rustc_span::Symbol;
use rustc_span::def_id::{CRATE_DEF_ID, DefId, LOCAL_CRATE};

rustc_lint::declare_lint!(
    /// A path in the lints' table that resolves to nothing in a crate that loads the path's
    /// crate: every predicate keyed on it has stopped matching anything (D699).
    pub LINT_NAMES_NOTHING,
    Deny,
    "every item a lint names exists in the crate that owns it"
);

/// How a path's last segment resolves: an item of the type namespace (a type or variant), of
/// the value namespace (a function or method), or a field of the struct the rest names.
#[derive(Clone, Copy)]
enum Kind {
    Type,
    Value,
    Field,
}

macro_rules! items {
    ($($item:ident: $kind:ident $path:literal,)*) => {
        /// An item a lint names.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum Known {
            $($item,)*
        }

        const ITEMS: &[(Known, Kind, &str)] = &[$((Known::$item, Kind::$kind, $path),)*];
    };
}

items! {
    DisplayNames: Type "r2source::display_names::DisplayNames",
    CertificateLoops: Field "r2ssa::semantic::certificates::PreparedFunctionCertificates::loops",
    CertificateSwitches: Field "r2ssa::semantic::certificates::PreparedFunctionCertificates::switches",
    PredicateMap: Field "r2ssa::semantic::facts::PredicateFacts::predicates",
    PredicateSwitches: Field "r2ssa::semantic::facts::PredicateFacts::switches",
    CExprIntLit: Type "r2dec::ast::CExpr::IntLit",
    CExprObserved: Type "r2dec::ast::CExpr::Observed",
    CStmtObserved: Type "r2dec::ast::CStmt::Observed",
    IdentityFromDirectTarget: Value "r2types::callee::CalleeIdentity::from_direct_target",
    IdentityImportPolicy: Value "r2types::callee::CalleeIdentity::is_import_policy_authorized",
    HelperViewForName: Value "r2types::function_facts::prepared::InterprocSummaryView::helper_view_for_name",
    ResolutionFromDirectTargets: Value "r2types::callee::CalleeResolutionFacts::from_direct_call_targets",
    IdentityRequestDirectContext: Field "r2types::callee::CalleeTargetIdentityRequest::direct_target_context",
    ResolutionRequestCalleeFacts: Field "r2types::callee::CalleeTargetResolutionRequest::callee_facts",
    SymbolNameText: Value "r2abi::symbol::SymbolName::text",
    R2ILOp: Type "r2il::opcode::R2ILOp",
    Varnode: Type "r2il::varnode::Varnode",
    ValueUse: Type "r2il::opcode::ValueUse",
    ControlTransfer: Type "r2il::opcode::ControlTransfer",
    MemoryAccess: Type "r2il::opcode::MemoryAccess",
    SSAOp: Type "r2ssa::op::SSAOp",
    SSAOpCall: Type "r2ssa::op::SSAOp::Call",
    SSAOpCallInd: Type "r2ssa::op::SSAOp::CallInd",
    MachineExprKind: Type "r2ssa::machine::MachineExprKind",
    SSAVar: Type "r2ssa::var::SSAVar",
    SSAVarVersion: Field "r2ssa::var::SSAVar::version",
    VarId: Type "r2ssa::value_table::VarId",
    ValueId: Type "r2ssa::graph::ValueId",
    InstId: Type "r2ssa::graph::InstId",
    BlockId: Type "r2ssa::graph::BlockId",
    OpId: Type "r2ssa::arena::OpId",
    TermId: Type "r2rewrite::term::TermId",
    GraphInst: Type "r2ssa::graph::GraphInst",
    GraphBlock: Type "r2ssa::graph::GraphBlock",
    GraphValue: Type "r2ssa::graph::GraphValue",
    UseSite: Type "r2ssa::graph::UseSite",
    SsaGraph: Type "r2ssa::graph::SsaGraph",
    SsaGraphDefInst: Value "r2ssa::graph::SsaGraph::def_inst",
    SsaGraphFormalProjectionStorage: Value "r2ssa::graph::SsaGraph::formal_projection_storage",
    StructuredAccessId: Type "r2ssa::semantic::facts::StructuredAccessId",
    StructuredMemoryAccessFact: Type "r2ssa::semantic::facts::StructuredMemoryAccessFact",
    ObjectId: Type "r2ssa::semantic::facts::ObjectId",
    CallSiteId: Type "r2ssa::semantic::facts::CallSiteId",
    CallBase: Type "r2ssa::semantic::frame_reach::walk::CallBase",
    OpaqueAccess: Type "r2ssa::semantic::frame_reach::walk::OpaqueAccess",
    SSABlock: Type "r2ssa::block::SSABlock",
    BasicBlock: Type "r2ssa::cfg::BasicBlock",
    Metered: Type "r2ssa::dense::Metered",
    IdVec: Type "r2ssa::dense::IdVec",
    IdMap: Type "r2ssa::dense::IdMap",
    IdSet: Type "r2ssa::dense::IdSet",
    SparseMap: Type "r2ssa::dense::SparseMap",
    Csr: Type "r2ssa::dense::Csr",
    SSAFunction: Type "r2ssa::function::SSAFunction",
    DecompilePrepFacts: Type "r2ssa::function::DecompilePrepFacts",
    PreparedFunctionFacts: Type "r2ssa::semantic::PreparedFunctionFacts",
    Sealed: Type "r2ssa::function::stage::Sealed",
    TrustedSeal: Type "r2ssa::function::TrustedSeal",
    SsaArtifact: Type "r2ssa::function::SsaArtifact",
    TrustedSsaArtifact: Type "r2ssa::function::TrustedSsaArtifact",
    SourceMachineContext: Type "r2ssa::machine_context::SourceMachineContext",
    BuildFacts: Type "r2ssa::semantic::build_facts::BuildFacts",
    FunctionEntry: Field "r2ssa::function::SSAFunction::entry",
    FunctionRoot: Value "r2ssa::function::SSAFunction::root",
    FunctionBlockAddrs: Value "r2ssa::function::SSAFunction::block_addrs",
    FunctionCfg: Value "r2ssa::function::SSAFunction::cfg",
    FunctionDomtree: Value "r2ssa::function::SSAFunction::domtree",
    FunctionPredecessors: Value "r2ssa::function::SSAFunction::predecessors",
    FunctionSuccessors: Value "r2ssa::function::SSAFunction::successors",
    FunctionDominates: Value "r2ssa::function::SSAFunction::dominates",
    ContextStackPointer: Value "r2ssa::machine_context::SourceMachineContext::stack_pointer_carrier",
    ContextRegisterProjection: Value "r2ssa::machine_context::SourceMachineContext::register_projection",
    ContextRawCallSite: Value "r2ssa::machine_context::SourceMachineContext::raw_call_site_at",
    ContextRawCallSlot: Value "r2ssa::machine_context::SourceMachineContext::raw_call_slot_at",
    ContextTailCallSite: Value "r2ssa::machine_context::SourceMachineContext::is_tail_call_site",
    ContextSlotTarget: Value "r2ssa::machine_context::SourceMachineContext::slot_target",
    ContextCalleeLinkage: Value "r2ssa::machine_context::SourceMachineContext::callee_linkage",
    StrStartsWith: Value "str::starts_with",
    StrStripPrefix: Value "str::strip_prefix",
    StrTrimStartMatches: Value "str::trim_start_matches",
    OptionUnwrapOr: Value "core::option::Option::unwrap_or",
    OptionUnwrapOrElse: Value "core::option::Option::unwrap_or_else",
    OptionUnwrapOrDefault: Value "core::option::Option::unwrap_or_default",
    OptionMapOr: Value "core::option::Option::map_or",
    OptionMapOrElse: Value "core::option::Option::map_or_else",
    OptionOr: Value "core::option::Option::or",
    OptionOrElse: Value "core::option::Option::or_else",
    OptionIsNoneOr: Value "core::option::Option::is_none_or",
    OptionIsSomeAnd: Value "core::option::Option::is_some_and",
    ResultUnwrapOr: Value "core::result::Result::unwrap_or",
    ResultUnwrapOrElse: Value "core::result::Result::unwrap_or_else",
    ResultUnwrapOrDefault: Value "core::result::Result::unwrap_or_default",
    ResultMapOr: Value "core::result::Result::map_or",
    ResultMapOrElse: Value "core::result::Result::map_or_else",
    ResultOr: Value "core::result::Result::or",
    ResultOrElse: Value "core::result::Result::or_else",
    ResultIsOkAnd: Value "core::result::Result::is_ok_and",
    FactKnown: Type "r2source::confidence::Known",
    FactHeld: Type "r2source::confidence::Held",
    FactAccount: Type "r2source::confidence::Account",
    FactAbsence: Type "r2source::confidence::Absence",
    FactProvenAbsent: Type "r2source::confidence::ProvenAbsent",
    KnownValue: Value "r2source::confidence::Known::value",
    KnownGranted: Value "r2source::confidence::Known::granted",
    OnceCell: Type "core::cell::OnceCell",
    OnceLock: Type "std::sync::OnceLock",
    LazyLock: Type "std::sync::LazyLock",
}

/// The enums built from operations and matched in their place (`WILDCARD_OVER_OP`'s views): no
/// structural rule finds one, so a new view is unguarded until it is listed here.
pub const OPERATION_VIEWS: [Known; 1] = [Known::MachineExprKind];

/// The std items the lints name, by diagnostic item: rustc's own name for them.
pub const DIAGNOSTIC_ITEMS: [&str; 10] = [
    "Mutex", "RwLock", "RefCell", "Option", "Vec", "VecDeque", "BTreeMap", "BTreeSet", "HashMap",
    "HashSet",
];

/// The table resolved in one crate: each item of a crate this compilation loads, by `DefId`.
#[derive(Default)]
pub struct Named {
    items: FxHashMap<DefId, Known>,
}

impl Named {
    /// Resolves every path whose crate this compilation loads: `O(paths)` lookups, once a crate.
    pub fn resolve(cx: &LateContext<'_>) -> (Self, Vec<&'static str>) {
        let mut named = Self::default();
        let mut gone = Vec::new();
        for &(item, kind, path) in ITEMS {
            // `str`'s methods are core's, which every crate loads.
            let root = path.split("::").next().unwrap_or(path);
            if root != "str" && find_crates(cx.tcx, Symbol::intern(root)).is_empty() {
                continue;
            }
            let found = match kind {
                Kind::Type => lookup_path_str(cx.tcx, PathNS::Type, path),
                Kind::Value => lookup_path_str(cx.tcx, PathNS::Value, path),
                Kind::Field => field(cx, path).into_iter().collect(),
            };
            if found.is_empty() {
                gone.push(path);
            }
            named
                .items
                .extend(found.into_iter().map(|def_id| (def_id, item)));
        }
        gone.extend(
            (DIAGNOSTIC_ITEMS.iter())
                .filter(|name| cx.tcx.get_diagnostic_item(Symbol::intern(name)).is_none()),
        );
        (named, gone)
    }

    /// Resolves the table and denies each path its crate no longer has.
    pub fn resolve_and_check(cx: &LateContext<'_>) -> Self {
        let (named, gone) = Self::resolve(cx);
        let krate = cx.tcx.crate_name(LOCAL_CRATE);
        for path in gone {
            span_lint(
                cx,
                LINT_NAMES_NOTHING,
                cx.tcx.def_span(CRATE_DEF_ID),
                format!(
                    "a lint names `{path}`, which `{krate}` cannot resolve; restate the lint against what replaced it"
                ),
            );
        }
        named
    }

    /// Every `DefId` that resolved to `known`, in `DefId` order.
    pub fn def_ids(&self, known: Known) -> Vec<DefId> {
        let mut ids = (self.items.iter())
            .filter(|(_, item)| **item == known)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        ids.sort_unstable_by_key(|id| (id.krate, id.index));
        ids
    }

    /// The item `def_id` is, if the lints name it.
    pub fn item(&self, def_id: DefId) -> Option<Known> {
        self.items.get(&def_id).copied()
    }

    /// The item the struct or enum `ty` is, behind references.
    pub fn adt(&self, ty: rustc_middle::ty::Ty<'_>) -> Option<Known> {
        match ty.peel_refs().kind() {
            rustc_middle::ty::Adt(adt, _) => self.item(adt.did()),
            _ => None,
        }
    }
}

/// The diagnostic item `ty` is, behind references: rustc's own name for a std type.
pub fn diagnostic_name(cx: &LateContext<'_>, ty: rustc_middle::ty::Ty<'_>) -> Option<Symbol> {
    match ty.peel_refs().kind() {
        rustc_middle::ty::Adt(adt, _) => cx.tcx.get_diagnostic_name(adt.did()),
        _ => None,
    }
}

/// The field `Type::field` names: the struct's path resolved, then its field by name.
fn field(cx: &LateContext<'_>, path: &str) -> Option<DefId> {
    let (owner, name) = path.rsplit_once("::")?;
    lookup_path_str(cx.tcx, PathNS::Type, owner)
        .into_iter()
        .filter(|owner| matches!(cx.tcx.def_kind(*owner), rustc_hir::def::DefKind::Struct))
        .find_map(|owner| {
            let adt = cx.tcx.adt_def(owner);
            let field = adt.all_fields().find(|field| field.name.as_str() == name)?;
            Some(field.did)
        })
}

/// The field definition `expr` reads, when it is a field access on a struct.
pub fn read_field(cx: &LateContext<'_>, expr: &rustc_hir::Expr<'_>) -> Option<DefId> {
    let rustc_hir::ExprKind::Field(base, _) = expr.kind else {
        return None;
    };
    let typeck = cx.typeck_results();
    let index = typeck.opt_field_index(expr.hir_id)?;
    match typeck.expr_ty_adjusted(base).peel_refs().kind() {
        rustc_middle::ty::Adt(adt, _) if adt.is_struct() => {
            Some(adt.non_enum_variant().fields[index].did)
        }
        _ => None,
    }
}
