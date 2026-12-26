//! MEMORY's EFFECTS projection (adr-perf-design.md 3.1): what a caller reads of a callee, as one
//! value-equal row; the stub refuses every field (sound).

use r2source::{Account, Known};

use crate::cfg::account::{CallContinuation, OpenEdge, OpenEdges};
use crate::slot_set::SlotSet;
use crate::value_flow::{EntryReads, ReadRefusal};

/// Why a callee's may-write set is not held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EffectRefusal {
    /// No producer yet (the CONTRACT stub); the EFFECTS item deletes this.
    Unbuilt,
}

/// Why the summary may miss an effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SummaryGap {
    /// No producer yet (the CONTRACT stub); the EFFECTS item deletes this.
    Unbuilt,
}

/// The cross-function row: no block list, no copied library rows, so equal rows stop recomputation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CalleeSummary {
    pub reads: Known<EntryReads, ReadRefusal>,
    /// Every slot the callee may write; a clobber is proven only by a held set (hole c).
    pub may_write: Known<SlotSet, EffectRefusal>,
    pub continuation: Known<CallContinuation, OpenEdges>,
    pub account: Account<SummaryGap>,
}

impl CalleeSummary {
    /// The stub provider: every field refuses.
    pub fn unbuilt() -> Self {
        Self {
            reads: Known::Unknown(ReadRefusal::Unbuilt),
            may_write: Known::Unknown(EffectRefusal::Unbuilt),
            continuation: Known::Unknown(OpenEdges([OpenEdge::Unbuilt].into())),
            account: Account::open(SummaryGap::Unbuilt),
        }
    }
}
