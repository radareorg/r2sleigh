//! JSON payloads the engine hands to its callers.
//!
//! These are a presentation layer: every type here exists to be serialized,
//! and none of them decides anything. They lived in `lib.rs` among the policy
//! and the planning, which is most of why that file reached eleven thousand
//! lines.

use serde::{Deserialize, Serialize};

use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnginePhaseTimingJson {
    pub phase: EnginePhase,
    pub status: EnginePhaseStatus,
    pub elapsed_us: u64,
}

/// One function rendered for a consumer that reads rather than parses.
///
/// Everything here comes from the one rendering `pdd` prints: the translation
/// unit is its text below the prelude, the lines and the residuals are what the
/// emitter counted writing it, the variables and links are its declarations,
/// and the proof is its obligation ledger. Nothing is rendered twice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RenderedFunctionJson {
    /// The program's name for the function.
    pub name: String,
    pub addr: u64,
    /// The function's source language, as the container states it (`c`, `c++`, `rust`, `go`).
    pub language: &'static str,
    /// The C identifier the unit defines the function under.
    pub definition: String,
    /// The definition's header, or empty where nothing is defined.
    pub signature: String,
    /// Why the unit defines nothing, where it does not.
    pub refused: Option<RenderRefusalJson>,
    /// A translation unit that compiles on its own.
    pub code: String,
    pub proof: RenderProofJson,
    /// The interface verdict the proof line is spelled from (D621, D724); absent where nothing
    /// was rendered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) verdict: Option<VerdictJson>,
    /// The premises the rendering assumed (`Premise::spelled`); empty where it assumed none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub premises: Vec<&'static str>,
    pub variables: Vec<RenderedVariableJson>,
    /// One-based lines of `code`, each with the instructions it accounts for.
    pub lines: Vec<RenderedLineJson>,
    /// Every name outside the function `code` refers to.
    pub links: Vec<RenderedLinkJson>,
    /// Every residual in `code`, in site order.
    pub residuals: Vec<RenderedResidualJson>,
    /// Every call to a function `code` spells, in text order.
    pub calls: Vec<RenderedCallJson>,
}

/// The interface verdict `pdd`'s proof line spells, `asm.rails` counts and `pd:sj` carries: one
/// value, `r2dec::ProofClauses` (D621, D724).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerdictJson {
    /// The constructs the body marks as residuals.
    marked: usize,
    /// The function's own subjects printed unproven because no applied declaration types them (D884).
    #[serde(skip_serializing_if = "Option::is_none")]
    unproven_types: Option<UnprovenTypesJson>,
    /// Each of them whose declaration the type graph holds incompletely, and what it lacks (D890).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unheld_types: Vec<UnheldTypeJson>,
    arity: ArityJson,
    result: ResultJson,
    /// The data objects whose type was refused.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    refused_types: Vec<String>,
    /// Each read left unassigned, by cause and name.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unassigned: Vec<UnassignedJson>,
    /// Where the value-range solve stopped without settling (D798).
    #[serde(skip_serializing_if = "Option::is_none")]
    unsolved_ranges: Option<UnsolvedRangesJson>,
    /// Whether some local in `variables` is not one the source declares, so their number is not
    /// the source's (D886).
    source_local_count_unknown: bool,
    /// Whether `goto` writes a cycle with more than one entry, so the code holds more loops than
    /// its loop statements (D910).
    loop_count_incomplete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UnheldTypeJson {
    subject: String,
    /// `r2source::SourceTypeLoss::name`.
    lacks: &'static str,
}

/// `r2dec::UnprovenTypes`: the result, the parameters by index, the locals and members by count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UnprovenTypesJson {
    result: bool,
    parameters: Vec<usize>,
    locals: usize,
    members: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UnsolvedRangesJson {
    /// `r2dec::UnsolvedRanges::kind`.
    pub kind: &'static str,
    pub addr: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ArityJson {
    /// The parameters the header lists.
    parameters: usize,
    /// Where they are a floor: at least how many, and every cause.
    floor: Option<FloorJson>,
    /// The first formal whose C class is unknown, refusing the signature (D661).
    unclassed: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct FloorJson {
    at_least: usize,
    causes: Vec<r2source::SourceFloorCause>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ResultJson {
    /// `void`, `decided`, `unproven`, `refused` or `unstated` (`r2dec::ResultState`).
    state: &'static str,
    /// Why an unproven result is (`UnprovenCause::name`), or why a refused one is; `None` where no
    /// return is reached.
    cause: Option<&'static str>,
    /// `ResultState::grade`: a decided result's grade with no premise granted, else `unknown`.
    grade: &'static str,
    /// What a decided result rests on, and what it takes for granted (D833).
    #[serde(skip_serializing_if = "Option::is_none")]
    basis: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    premises: Vec<&'static str>,
    second_open: bool,
    integer_lane_unread: bool,
    /// The lanes whose body contradicts the kept declaration (D331).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    disputed: Vec<r2dec::Disputed>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UnassignedJson {
    /// `r2dec::UnassignedCause::kind`.
    cause: &'static str,
    name: String,
    /// What a never-assigned read is owed to (`r2dec::OwedCause::kind`).
    #[serde(skip_serializing_if = "Option::is_none")]
    owed: Option<&'static str>,
    /// The certificate that elided the definition, for an `elided` one.
    #[serde(skip_serializing_if = "Option::is_none")]
    elision: Option<r2dec::ledger::ElisionReason>,
    /// A merge stands between the read and what it is owed to.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    merge: bool,
}

impl VerdictJson {
    pub(crate) fn of(clauses: &r2dec::ProofClauses) -> Self {
        Self {
            marked: clauses.marked(),
            unproven_types: Some(clauses.unproven_types())
                .filter(|types| types.count() > 0)
                .map(|types| UnprovenTypesJson {
                    result: types.result,
                    parameters: types.parameters.clone(),
                    locals: types.locals,
                    members: types.members,
                }),
            unheld_types: (clauses.unheld_types().iter())
                .map(|(subject, loss)| UnheldTypeJson {
                    subject: subject.clone(),
                    lacks: loss.name(),
                })
                .collect(),
            arity: ArityJson::of(clauses.arity()),
            result: ResultJson::of(clauses.result()),
            refused_types: clauses.refused_object_types().to_vec(),
            unassigned: (clauses.unassigned().iter())
                .flat_map(|(_, reads)| reads)
                .map(UnassignedJson::of)
                .collect(),
            unsolved_ranges: clauses
                .unsolved_ranges()
                .map(|unsolved| UnsolvedRangesJson {
                    kind: unsolved.kind(),
                    addr: unsolved.at,
                    value: unsolved.value.clone(),
                }),
            source_local_count_unknown: clauses.source_local_count_unknown(),
            loop_count_incomplete: clauses.loop_count_incomplete(),
        }
    }
}

impl ArityJson {
    fn of(arity: &r2dec::Arity) -> Self {
        Self {
            parameters: arity.parameters,
            floor: (arity.floor.as_ref()).map(|(at_least, causes)| FloorJson {
                at_least: *at_least,
                causes: causes.clone(),
            }),
            unclassed: arity.unclassed,
        }
    }
}

impl ResultJson {
    fn of(result: &r2dec::ResultVerdict) -> Self {
        use r2dec::ResultState as State;
        let (state, cause) = match &result.state {
            State::Void(_) => ("void", None),
            State::Decided(_) => ("decided", None),
            State::Unproven(cause) => ("unproven", cause.map(r2types::UnprovenCause::name)),
            State::Refused(refusal) => (
                "refused",
                Some(r2types::ResultStanding::refusal_name(*refusal)),
            ),
            State::Unstated => ("unstated", None),
        };
        let confidence = result.state.confidence();
        Self {
            state,
            cause,
            grade: result.state.grade().spelled(),
            basis: confidence.map(|confidence| confidence.basis.spelled()),
            premises: (confidence.iter())
                .flat_map(|confidence| confidence.premises.iter())
                .map(r2source::Premise::spelled)
                .collect(),
            second_open: result.second_open,
            integer_lane_unread: result.integer_lane_unread,
            disputed: result.disputed.clone(),
        }
    }
}

impl UnassignedJson {
    fn of(read: &r2dec::UnassignedRead) -> Self {
        Self {
            cause: read.cause.kind(),
            name: read.name.clone(),
            owed: read.owed.map(|owed| owed.cause.kind()),
            elision: read.owed.and_then(|owed| owed.cause.elision()),
            merge: read.owed.is_some_and(|owed| owed.merge),
        }
    }
}

/// One call `code` spells: whom it calls and how many arguments it hands on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RenderedCallJson {
    /// `function`, `import`, `self`, or `pointer` for a computed target.
    pub kind: &'static str,
    pub callee: Option<String>,
    pub addr: Option<u64>,
    pub arguments: usize,
    /// Arguments that are slots the callee ignores (D165), counted apart from invented ones.
    pub ignored: usize,
    pub variadic: bool,
    /// A member call's declared parameter count, from its contract's exact callee (D272).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared: Option<usize>,
}

/// Why a unit defines nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RenderRefusalJson {
    /// What refused: a listing's record kind (`Unrendered::kind`), or `rendering` where the
    /// renderer wrote no definition.
    pub kind: &'static str,
    pub reason: String,
}

impl RenderRefusalJson {
    /// Why `rendering` is a listing, not a function: the listing's reason, of its analysis
    /// record's kind where it has one; `None` for a rendered function.
    pub fn of(rendering: &crate::program::Rendering) -> Option<Self> {
        let EngineRendering::Listing { reason, .. } = &rendering.response.output else {
            return None;
        };
        Some(Self {
            kind: reason.kind(),
            reason: reason.to_string(),
        })
    }

    /// A refusal the renderer wrote, not an analysis record.
    fn rendering(reason: String) -> Self {
        Self {
            kind: "rendering",
            reason,
        }
    }
}

/// What became of every obligation the function's source imposes.
///
/// The columns partition `total`: every obligation is in exactly one, so they
/// sum to it. `residual` counts the obligations a residual in the text stands
/// in for. `split` counts the obligations rendered through a variable the
/// reaching-values check split out of a shared one, so that every read sees
/// the value it stands for; they are not also counted as `rendered`.
/// `compiler_inserted` counts a decided compiler-inserted check's operations; `assumed` counts
/// accesses to frame objects whose extent is assumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct RenderProofJson {
    pub total: usize,
    pub rendered: usize,
    pub elided: usize,
    pub refused: usize,
    pub residual: usize,
    pub split: usize,
    pub compiler_inserted: usize,
    pub assumed: usize,
    pub unaccounted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RenderedVariableJson {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    /// `param`, `local` or `global`.
    pub kind: &'static str,
    /// A local's `r2dec::report::LocalOrigin`: `temporary`, `frame-region` or `declared`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<&'static str>,
    /// `arg:<slot>`, `stack:<offset>`, `addr:<address>` or `carrier`.
    pub location: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RenderedLineJson {
    pub line: usize,
    pub addrs: Vec<u64>,
}

/// One name outside the function the code refers to.
///
/// Where the contract and the rendering part, the link map says what the
/// rendering does rather than what the contract hoped for:
/// - `addr` is `null` for `machine`: an operation the specification names is
///   held at no program address.
/// - A function the code takes the address of rather than calls is spelled as
///   a data object (`extern char main[];`), and linked as the `object` it is
///   spelled as, at the function's address.
/// - A machine operation the code calls without declaring it (the atomic and
///   guarded-access intrinsics) is not linked, and a unit that calls one does
///   not compile with implicit declarations refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RenderedLinkJson {
    pub ident: String,
    /// `function`, `import`, `object`, or `machine` for an operation the
    /// specification names and no address in the program holds.
    pub kind: &'static str,
    pub addr: Option<u64>,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RenderedResidualJson {
    pub site: u32,
    /// The residual helper's type tag: `void`, `u64`, `ptr`, ...
    #[serde(rename = "type")]
    pub ty: String,
    /// Why the construct is unproven: a `ResidualCause` tag, such as `never-assigned` or `gap`.
    pub cause: &'static str,
    /// For a gap, the kind its marker names.
    pub gap: Option<String>,
    /// For a call gap, who the call reaches: a name, a hex address, or `indirect`.
    pub callee: Option<String>,
    /// For a call gap, why no statement states it: a `CallRefusal` tag, such as `arity-floor`.
    pub reason: Option<&'static str>,
    pub line: usize,
}

impl RenderProofJson {
    fn of(ledger: Option<&r2dec::ledger::ObligationLedger>) -> Self {
        let Some(ledger) = ledger else {
            return Self::default();
        };
        let closure = ledger.close();
        let split = ledger.split_rendered();
        Self {
            total: closure.total,
            rendered: closure.rendered - split,
            split,
            elided: closure.elided,
            compiler_inserted: closure.compiler_inserted,
            assumed: closure.assumed,
            refused: closure.refused,
            residual: closure.gapped,
            unaccounted: closure.unattributed,
        }
    }
}

impl RenderedFunctionJson {
    /// The rendering a response carries, under the program's name for it.
    ///
    /// `definition` is the C name the renderer gives the function, which is
    /// what a unit that defines nothing still names.
    pub(crate) fn of(rendering: &crate::program::Rendering, name: &str, addr: u64) -> Self {
        let response = &rendering.response;
        let definition = rendering.definition.clone();
        let language = rendering.language;
        let proof = RenderProofJson::of(response.obligation_ledger.as_ref());
        // What the function and each decided check rest on, as the ledger states it.
        let premises = response
            .premises
            .iter()
            .copied()
            .chain(
                (response.obligation_ledger.iter())
                    .flat_map(|ledger| ledger.premises().iter().copied()),
            )
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(r2source::Premise::spelled)
            .collect::<Vec<_>>();
        let rendered = match &response.output {
            EngineRendering::Function(rendered) => rendered,
            // A listing is what the engine answers with when nothing was
            // rendered: it is the reason, and the unit is only that.
            EngineRendering::Listing { text, .. } => {
                return Self {
                    name: name.to_owned(),
                    addr,
                    language: language.spelled(),
                    definition,
                    signature: String::new(),
                    refused: RenderRefusalJson::of(rendering),
                    code: text.clone(),
                    proof,
                    verdict: None,
                    premises,
                    variables: Vec::new(),
                    lines: Vec::new(),
                    links: Vec::new(),
                    residuals: Vec::new(),
                    calls: Vec::new(),
                };
            }
        };
        let emission = rendered.emission();
        let function = rendered.function();
        let refused = match (emission.signature(), &function.declaration_only) {
            (Some(_), _) => None,
            (None, Some(reason)) => Some(reason.clone()),
            (None, None) => Some("no definition was written".to_owned()),
        };
        Self {
            name: name.to_owned(),
            addr,
            language: language.spelled(),
            definition: function.name.clone(),
            signature: emission.signature().unwrap_or_default().to_owned(),
            refused: refused.map(RenderRefusalJson::rendering),
            code: emission.unit().to_owned(),
            proof,
            verdict: emission.proof_clauses().map(VerdictJson::of),
            premises,
            variables: emission.variables().iter().map(variable_json).collect(),
            lines: emission
                .lines()
                .iter()
                .map(|line| RenderedLineJson {
                    line: line.line,
                    addrs: line.addrs.clone(),
                })
                .collect(),
            links: emission.links().iter().map(link_json).collect(),
            residuals: emission
                .residuals()
                .iter()
                .map(|residual| RenderedResidualJson {
                    site: residual.site,
                    ty: residual.ty.tag(),
                    cause: residual.cause.tag(),
                    gap: residual.gap.as_ref().map(ToString::to_string),
                    callee: call_gap(residual).map(|call| match &call.callee {
                        r2dec::ast::GapCallee::Named(name) => name.clone(),
                        r2dec::ast::GapCallee::Address(addr) => format!("{addr:#x}"),
                        callee @ r2dec::ast::GapCallee::OneOf(_) => callee.to_string(),
                        r2dec::ast::GapCallee::Through(None) => "indirect".to_owned(),
                        r2dec::ast::GapCallee::Through(Some(slot)) => format!("[{slot:#x}]"),
                    }),
                    reason: call_gap(residual).map(|call| call.reason.tag()),
                    line: residual.line,
                })
                .collect(),
            calls: (emission.calls().iter())
                .map(|call| call_json(call, &rendering.member_arities))
                .collect(),
        }
    }
}

/// The call a residual's gap stands for.
fn call_gap(residual: &r2dec::ResidualSite) -> Option<&r2dec::ast::CallGap> {
    residual.gap.as_ref()?.call()
}

/// One rendered call, as `pddj` spells it.
fn call_json(
    call: &r2dec::report::RenderedCall,
    member_arities: &[(r2ssa::InstId, usize)],
) -> RenderedCallJson {
    use r2dec::report::CallKind;
    let declared = (call.kind == CallKind::Pointer)
        .then_some(call.site)
        .flatten()
        .and_then(|site| {
            let found = member_arities.binary_search_by_key(&site, |(at, _)| *at);
            found.ok().map(|index| member_arities[index].1)
        });
    RenderedCallJson {
        kind: match call.kind {
            CallKind::Function => "function",
            CallKind::Import => "import",
            CallKind::Itself => "self",
            CallKind::Pointer => "pointer",
        },
        callee: call.callee.clone(),
        addr: call.addr,
        arguments: call.arguments,
        ignored: call.ignored,
        variadic: call.variadic,
        declared,
    }
}

/// One declared name, as `pddj` spells it.
fn variable_json(variable: &r2dec::report::RenderedVariable) -> RenderedVariableJson {
    use r2dec::report::{VariableKind, VariableLocation};
    RenderedVariableJson {
        name: variable.name.clone(),
        ty: variable.ty.clone(),
        kind: match variable.kind {
            VariableKind::Param => "param",
            VariableKind::Local(_) => "local",
            VariableKind::Global => "global",
        },
        origin: match variable.kind {
            VariableKind::Local(origin) => Some(origin.spelled()),
            VariableKind::Param | VariableKind::Global => None,
        },
        location: match variable.location {
            VariableLocation::Argument { slot } => format!("arg:{slot}"),
            VariableLocation::Frame { offset } if offset < 0 => {
                format!("stack:-{:#x}", offset.unsigned_abs())
            }
            VariableLocation::Frame { offset } => format!("stack:+{offset:#x}"),
            VariableLocation::Address(address) => format!("addr:{address:#x}"),
            VariableLocation::Carrier => "carrier".to_owned(),
        },
    }
}

/// One outside name, as `pddj` spells it.
fn link_json(link: &r2dec::report::RenderedLink) -> RenderedLinkJson {
    use r2dec::report::LinkKind;
    RenderedLinkJson {
        ident: link.ident.clone(),
        kind: match link.kind {
            LinkKind::Function => "function",
            LinkKind::Import => "import",
            LinkKind::Object => "object",
            LinkKind::Machine => "machine",
        },
        addr: link.addr,
        size: link.size,
    }
}

/// One note of a listing line, as `pdfj` carries it (D582, doc/adr-display.md): the text
/// `pdf` prints and the fact's standing as typed fields. A refusal or an unknown has no basis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NoteJson {
    pub kind: &'static str,
    pub text: String,
    /// The cell `pdf` writes after `;`.
    pub mark: String,
    pub basis: Option<&'static str>,
    pub grade: Option<&'static str>,
    pub premises: Vec<&'static str>,
    pub refusal: Option<NoteRefusalJson>,
    /// The cited row or document the fact stands on, where it carries one.
    pub citation: Option<String>,
}

/// Why a note refuses its fact: the refusal's kind and its words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NoteRefusalJson {
    pub kind: &'static str,
    pub reason: String,
}

impl NoteJson {
    /// One annotation as a note whose text the shell spelled.
    pub fn of(annotation: &query::Annotation, text: String) -> Self {
        let refusal = refusal_of(&annotation.kind);
        Self::with(
            kind_of(&annotation.kind),
            annotation.mark(),
            &annotation.confidence,
            text,
        )
        .refused(annotation.kind.standing(), refusal)
    }

    /// A note no annotation is, as the callee's `noreturn` beside its call: a fact on `confidence`.
    pub fn fact(
        kind: &'static str,
        confidence: &r2source::confidence::Confidence,
        text: String,
    ) -> Self {
        Self::with(kind, confidence.mark(), confidence, text)
    }

    fn with(
        kind: &'static str,
        mark: query::Mark,
        confidence: &r2source::confidence::Confidence,
        text: String,
    ) -> Self {
        Self {
            kind,
            text,
            mark: mark.cell().to_string(),
            basis: Some(confidence.basis.spelled()),
            grade: Some(confidence.basis.grade().spelled()),
            premises: confidence
                .premises
                .iter()
                .map(r2source::Premise::spelled)
                .collect(),
            refusal: None,
            citation: None,
        }
    }

    /// A refusal or an unknown stands on no basis, so none is stated.
    fn refused(mut self, standing: query::Standing, refusal: Option<NoteRefusalJson>) -> Self {
        if standing != query::Standing::Fact {
            (self.basis, self.grade) = (None, None);
            self.premises.clear();
            self.refusal = refusal;
        }
        self
    }
}

/// Each kind's name, one exhaustive match, so a kind added elsewhere is spelled before it compiles.
fn kind_of(kind: &query::AnnotationKind) -> &'static str {
    use query::AnnotationKind as K;
    match kind {
        K::Target { .. } => "target",
        K::Reads { .. } => "reads",
        K::Writes { .. } => "writes",
        K::Computes { .. } => "computes",
        K::Bounds { .. } => "bounds",
        K::Holds { .. } => "holds",
        K::Loaded { .. } => "loaded",
        K::Points { .. } => "points",
        K::Text { .. } => "text",
        K::TextIfAddress { .. } => "text-if-address",
        K::Call { .. } => "call",
        K::ArgumentOf { .. } => "argument",
        K::Switch { .. } => "switch",
        K::Case { .. } => "case",
        K::Default { .. } => "default",
        K::Unresolved => "unresolved",
        K::Loop { .. } => "loop",
        K::Induction { .. } => "induction",
        K::Trips(_) => "trips",
        K::Returns { .. } => "returns",
    }
}

/// A refusal kind's reason in the words its owner spells; none for a fact or an unknown.
fn refusal_of(kind: &query::AnnotationKind) -> Option<NoteRefusalJson> {
    use query::{AnnotationKind as K, ResultStanding as R};
    match kind {
        K::Call {
            arguments: Err(refusal),
            ..
        } => Some(NoteRefusalJson {
            kind: "call-boundary",
            reason: refusal.to_string(),
        }),
        K::Returns {
            standing: R::Unproven(cause),
            ..
        } => Some(NoteRefusalJson {
            kind: "result-unproven",
            reason: R::cause_name(*cause).to_owned(),
        }),
        K::Returns {
            standing: R::Refused(refusal),
            ..
        } => Some(NoteRefusalJson {
            kind: "result-refused",
            reason: R::refusal_name(*refusal).to_owned(),
        }),
        _ => None,
    }
}

/// `ij`: what the binary is, under radare2 6.2.4's keys (`core` and `bin`,
/// cmd_info.inc.c:951-956; `bin_info`, cbin.c:963-1049). Only what the container states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InfoJson {
    pub core: InfoCoreJson,
    pub bin: InfoBinJson,
}

/// `ij`'s `core`: the file opened and the format read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InfoCoreJson {
    pub file: String,
    pub format: String,
}

/// `ij`'s `bin`; a key the format does not state is absent, as `i` prints no row for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InfoBinJson {
    pub arch: String,
    pub baddr: u64,
    pub bits: u32,
    /// The separate debug file read with the program.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dbg_file: Option<String>,
    pub endian: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intrp: Option<String>,
    pub lang: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nx: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pic: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relro: Option<&'static str>,
    #[serde(rename = "static", skip_serializing_if = "Option::is_none")]
    pub statically_linked: Option<bool>,
}

/// One `izj` string under radare2 6.2.4's keys (cbin.c:475-482); `paddr` is absent where no
/// file byte backs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StringJson {
    pub vaddr: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paddr: Option<u64>,
    pub ordinal: usize,
    pub size: usize,
    pub length: usize,
    pub section: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub string: String,
}
