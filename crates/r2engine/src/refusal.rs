//! Why a request answered nothing ([`Refusal`]) or a response rendered no C ([`Unrendered`]):
//! each variant names its owner and carries its typed evidence; r2s spells it (ROADMAP D777).

use crate::EnginePhase;
use crate::isolation::Panicked;
use crate::native::{NativeRefusal, Unassembled};
use crate::query::Unread;
use crate::query::db::Cycle;

/// Why a request to an open program answered nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The request's stop reached the engine before it answered (D689): no answer, no record.
    Stopped,
    /// The program's machine did not load or assemble (owner: the program's `Machines`).
    Unloaded(Unassembled),
    /// No Sleigh specification decodes the function's address (owner: the program's view).
    NoSpecification,
    /// The program has no machine for its primary instruction set.
    NoPrimaryMachine,
    /// The program's default convention was not assembled.
    NoDefaultConvention,
    /// The function asked of refused: its walk, its machine, its preparation, or no function at
    /// the address at all (owner: the native pipeline's record, ROADMAP D29).
    Function(NativeRefusal),
    /// The function's analysis stands and its sealing refused (owner: the sealed analysis).
    Sealing(Unrendered),
    /// A query asked for itself, at `key` as spelled: a defect in the query graph.
    Cycle { query: &'static str, key: String },
    /// A panic kept to this request at an isolation boundary: a defect, with where it was raised.
    Defect {
        step: Step,
        panicked: Panicked,
        /// The analysis refusal the step was answering, where it answered one.
        after: Option<Box<NativeRefusal>>,
    },
    /// An invariant the survey or the reference index states did not hold: a defect, named.
    Broken(Broken),
    /// A pool of no workers, which runs nothing.
    NoWorkers,
}

/// The step of a request a panic was kept to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The function's walk.
    Walk(u64),
    /// The pads walked beside the function's body.
    Pads(u64),
    /// The listing of the walk, where the analysis was refused.
    WalkListing(u64),
    /// The lines of the function's graph.
    GraphLines(u64),
    /// The program's survey.
    Survey,
}

/// An invariant of the survey or the reference index that did not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Broken {
    /// A reference's owner the survey did not walk.
    Unwalked { owner: u64 },
    /// A claimed instruction with no owner.
    Ownerless,
    /// An owner the index read whose listing is now unread.
    Unread { owner: u64, unread: Unread },
    /// A claimed address whose line its owner's listing does not hold.
    Unlined { address: u64 },
    /// A stated start the survey does not list (`function_at` answers it unsurveyed).
    Unlisted { start: u64 },
}

/// A [`Cycle`] as a record a refusal holds across threads: its query, and its key as spelled.
pub(crate) fn cycled(cycle: &Cycle) -> (&'static str, String) {
    (cycle.query, format!("{:?}", cycle.key))
}

/// A cycle as `Cycle`'s `Debug` spelled it, which the refusal printed before it was typed.
pub(crate) fn spell_cycle(
    f: &mut std::fmt::Formatter<'_>,
    query: &'static str,
    key: &str,
) -> std::fmt::Result {
    write!(f, "Cycle {{ query: {query:?}, key: {key} }}")
}

/// Why a decompile response renders no C: the record its listing comment states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unrendered {
    /// The analysis refused, as its record says (owner: the native pipeline).
    Analysis(NativeRefusal),
    /// The request's stop, at a phase boundary or inside one.
    Stopped(ExecutionStop),
    /// No source snapshot and no trusted artifact: nothing to analyse.
    NoSnapshot,
    /// SSA preparation refused (owner: r2ssa).
    Prepare(r2ssa::SsaPrepareError),
    /// The interprocedural summary did not build (owner: r2ssa).
    Interproc(r2ssa::PreparedInterprocSummaryError),
    /// The type analysis request rejected the source (owner: r2types).
    SourceRejected(r2types::TypeAnalysisError),
    /// The type analysis request rejected the captured callees (owner: r2types).
    CalleesRejected(r2types::TypeAnalysisError),
    /// The type analysis request rejected the interprocedural summary (owner: r2types).
    InterprocRejected(r2types::TypeAnalysisError),
    /// The type analysis failed (owner: r2types).
    Types(r2types::TypeAnalysisError),
    /// The stop, seen inside the type analysis's own boundary.
    TypesStopped(ExecutionStop),
    /// The stop, seen before certification inside the type analysis's own boundary.
    CertificationStopped(ExecutionStop),
    /// Trusted capture authority that does not accompany its own type analysis source.
    Untrusted,
    /// Trusted SSA that is not the one the source-owned facts were built from.
    TrustedMismatch,
    /// The source-owned machine context defines no exact render target.
    NoRenderTarget,
    /// The requested render target is not the source-owned machine context's.
    RenderTargetMismatch,
    /// The source-owned facts do not match the analysis they were sealed from.
    FactsMismatch,
    /// The control certificate refused the written control, as r2dec spells its first violation.
    Certificate(String),
    /// Effect accounting refused, with the frame model's refusal where the frame is dynamic (D355).
    Effects {
        audit: Box<r2dec::EffectObligationAudit>,
        frame: Option<r2ssa::DynamicFrame>,
    },
    /// The type analysis or rendering panicked.
    Panicked(Panicked),
}

/// Where and why a request's stop landed: before `phase` began, or during it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionStop {
    pub cause: r2ssa::SsaExecutionStopReason,
    pub phase: EnginePhase,
    pub during: bool,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stopped => write!(f, "{}", crate::Stopped),
            Self::Unloaded(why) => write!(f, "{why}"),
            Self::NoSpecification => f.write_str("no Sleigh specification for this architecture"),
            Self::NoPrimaryMachine => f.write_str("no machine"),
            Self::NoDefaultConvention => f.write_str("the program was not assembled"),
            Self::Function(refusal) => write!(f, "{refusal}"),
            Self::Sealing(why) => write!(f, "{why}"),
            Self::Cycle { query, key } => spell_cycle(f, query, key),
            Self::Defect {
                step,
                panicked,
                after,
            } => {
                match step {
                    Step::Walk(entry) => write!(f, "nothing is listed at {entry:#x}: the walk"),
                    Step::Pads(entry) => write!(f, "nothing is listed at {entry:#x}: its pads"),
                    Step::WalkListing(entry) => {
                        write!(
                            f,
                            "nothing is listed at {entry:#x}: the listing of the walk"
                        )
                    }
                    Step::GraphLines(entry) => write!(f, "no graph at {entry:#x}: its lines"),
                    Step::Survey => write!(f, "the survey"),
                }?;
                write!(f, " {panicked}")?;
                match after {
                    Some(after) => write!(f, ", after the analysis was refused: {after}"),
                    None => Ok(()),
                }
            }
            Self::Broken(broken) => match broken {
                Broken::Unwalked { owner } => {
                    write!(f, "{owner:#x} holds a reference and was not walked")
                }
                Broken::Ownerless => write!(f, "a claimed instruction with no owner"),
                Broken::Unread { owner, unread } => {
                    write!(f, "{owner:#x} was read and is now unread: {unread:?}")
                }
                Broken::Unlined { address } => {
                    write!(f, "{address:#x}'s line is not in its owner's listing")
                }
                Broken::Unlisted { start } => {
                    write!(f, "the survey does not list the stated start {start:#x}")
                }
            },
            Self::NoWorkers => write!(f, "a pool needs at least one worker"),
        }
    }
}

impl std::error::Error for Refusal {}

impl From<NativeRefusal> for Refusal {
    fn from(refusal: NativeRefusal) -> Self {
        Self::Function(refusal)
    }
}

impl From<Cycle> for Refusal {
    fn from(cycle: Cycle) -> Self {
        let (query, key) = cycled(&cycle);
        Self::Cycle { query, key }
    }
}

impl From<Broken> for Refusal {
    fn from(broken: Broken) -> Self {
        Self::Broken(broken)
    }
}

impl std::fmt::Display for ExecutionStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cause = match self.cause {
            r2ssa::SsaExecutionStopReason::Cancelled => "cancelled",
            r2ssa::SsaExecutionStopReason::DeadlineExceeded => "deadline exceeded",
        };
        let at = if self.during { "during" } else { "before" };
        let phase = self.phase.as_str();
        write!(f, "engine request {cause} {at} {phase} phase")
    }
}

impl std::fmt::Display for Unrendered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Analysis(refusal) => write!(f, "{refusal}"),
            Self::Stopped(stop) => write!(f, "{stop}"),
            Self::NoSnapshot => {
                f.write_str("engine analysis requires an immutable source snapshot")
            }
            Self::Prepare(r2ssa::SsaPrepareError::MalformedInput) => {
                f.write_str("malformed SSA source input during ssa phase")
            }
            Self::Prepare(error) => write!(f, "{error}"),
            Self::Interproc(error) => {
                write!(f, "interprocedural summary construction failed: {error:?}")
            }
            Self::SourceRejected(error) => {
                write!(f, "type analysis request rejected the source: {error:?}")
            }
            Self::CalleesRejected(error) => {
                write!(
                    f,
                    "type analysis request rejected the captured callees: {error:?}"
                )
            }
            Self::InterprocRejected(error) => write!(
                f,
                "type analysis request rejected the interprocedural summary: {error:?}"
            ),
            Self::Types(error) => write!(f, "type analysis failed: {error:?}"),
            Self::TypesStopped(stop) => write!(f, "type analysis stopped: {stop}"),
            Self::CertificationStopped(stop) => write!(f, "certification stopped: {stop}"),
            Self::Untrusted => {
                f.write_str("trusted SSA authority does not accompany its own type analysis source")
            }
            Self::TrustedMismatch => {
                f.write_str("trusted SSA does not match the source-owned function facts")
            }
            Self::NoRenderTarget => {
                f.write_str("source-owned machine context cannot define an exact render target")
            }
            Self::RenderTargetMismatch => f.write_str(
                "requested render target does not match the source-owned machine context",
            ),
            Self::FactsMismatch => {
                f.write_str("source-owned facts do not match the analysis they were sealed from")
            }
            Self::Certificate(spelled) => f.write_str(spelled),
            Self::Effects { audit, frame } => {
                if let Some(frame) = frame {
                    write!(f, "{frame}; ")?;
                }
                crate::spell_effect_obligations(f, audit)
            }
            Self::Panicked(panicked) => write!(f, "the analysis {panicked}"),
        }
    }
}

impl std::error::Error for Unrendered {}

impl Unrendered {
    /// The record's stable name in a typed response: an analysis record's own kind
    /// (`NativeRefusal::kind`), else the stage that refused (D724).
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Analysis(refusal) => refusal.kind(),
            Self::Stopped(_) | Self::TypesStopped(_) | Self::CertificationStopped(_) => "stopped",
            Self::NoSnapshot => "snapshot",
            Self::Prepare(_) => "preparation",
            Self::Interproc(_) => "interprocedural",
            Self::SourceRejected(_)
            | Self::CalleesRejected(_)
            | Self::InterprocRejected(_)
            | Self::Types(_) => "types",
            Self::Untrusted | Self::TrustedMismatch | Self::FactsMismatch => "authority",
            Self::NoRenderTarget | Self::RenderTargetMismatch => "render-target",
            Self::Certificate(_) => "certificate",
            Self::Effects { .. } => "effects",
            Self::Panicked(_) => "panicked",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A listing's kind names the stage that sealed it, never `rendering`, and an analysis record
    /// keeps its own kind (D724).
    #[test]
    fn a_sealing_refusal_is_kinded_by_its_stage() {
        assert_eq!(Unrendered::Certificate("x".into()).kind(), "certificate");
        assert_eq!(Unrendered::NoSnapshot.kind(), "snapshot");
        let cycle = Cycle {
            query: "survey",
            key: std::rc::Rc::new(0x1000_u64),
        };
        assert_eq!(
            Unrendered::Analysis(NativeRefusal::from(cycle)).kind(),
            "cycle"
        );
    }

    /// A typed cycle is spelled as its `Debug` was before it was typed, query and key both.
    #[test]
    fn a_cycle_is_spelled_as_its_debug_was() {
        let cycle = Cycle {
            query: "survey",
            key: std::rc::Rc::new(0x1000_u64),
        };
        let debug = format!("{cycle:?}");
        let refusal = NativeRefusal::from(cycle);
        assert_eq!(refusal.to_string(), debug);
        assert_eq!(debug, r#"Cycle { query: "survey", key: 4096 }"#);
        assert_eq!(refusal.kind(), "cycle");
    }
}
