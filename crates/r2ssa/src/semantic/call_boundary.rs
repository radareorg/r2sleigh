//! BOUNDARY's output contract (shared-analyses.md 3.4): each call's arguments, result and
//! clobbers, or the refusal; the stub refuses every call (sound).

use r2source::{Known, SourceCallArgumentSpec, SourceCallResult};

use super::CallBoundaryRefusal;
use crate::InstId;
use crate::cfg::account::OpenEdges;
use crate::slot_set::SlotSet;

/// A call proven exact: its positional arguments, its result and the storages it clobbers. A stack
/// argument or clobber carries both bases, the call's and the callee's (a tail call's agree).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallBoundary {
    pub arguments: Vec<SourceCallArgumentSpec>,
    pub result: SourceCallResult,
    pub clobbers: SlotSet,
}

/// Why a call is not proven exact; `MayHandOn` stays a refusal (ruling).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundaryRefusal {
    Call(CallBoundaryRefusal),
    /// CONTROL's account is open on a path into the call.
    OpenEdges(OpenEdges),
    /// No producer yet (the CONTRACT stub); the BOUNDARY item deletes this.
    Unbuilt,
}

/// One function's BOUNDARY answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallBoundaries {
    _unbuilt: (),
}

impl CallBoundaries {
    /// The stub provider: it proves no call, so every query below refuses.
    pub fn unbuilt() -> Self {
        Self { _unbuilt: () }
    }

    /// The boundary of the call `call`.
    pub fn at(&self, call: InstId) -> Known<CallBoundary, BoundaryRefusal> {
        let _ = call;
        Known::Unknown(BoundaryRefusal::Unbuilt)
    }
}
