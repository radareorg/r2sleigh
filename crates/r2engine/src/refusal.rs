//! Why a response rendered no C ([`Unrendered`]): each variant names its owner and carries its
//! typed evidence (ROADMAP D777).

use crate::EnginePhase;
use crate::isolation::Panicked;
use crate::native::NativeRefusal;
use crate::query::db::Cycle;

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

#[cfg(test)]
mod tests {
    use super::*;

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
