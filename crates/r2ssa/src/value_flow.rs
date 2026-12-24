//! VALUE's output contract (shared-analyses.md 3.1): origin per (value, lane), entry reads with
//! their account, and whether the return address escapes; the stub refuses every query (sound).

use std::collections::BTreeSet;

use r2source::{Account, Known};

use crate::ValueId;
use crate::slot_set::SlotSet;

/// A byte-lane class of a value (D254 register classes, shared-analyses.md Q5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValueLane(pub u8);

/// Where a lane's bytes may come from. Value kinds: `Local`, `EntryArg`, `CallResult`; garbage
/// kinds: `CallLeftover`, `EntryForeign`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Origin {
    Local,
    EntryArg,
    EntryForeign,
    /// The lane of a call's stated result.
    CallResult {
        lane: u8,
    },
    /// A convention clobber, only where the clobber is proven (hole c).
    CallLeftover,
    Unstated,
}

/// Every origin a lane may have, ordered by subset; empty is an unreached value. A held set is the
/// answer, `Unstated` and mixed kinds included; [`OriginSet::kind`] is the one readout over it.
#[doc = "```compile_fail,E0599\nlet _ = r2ssa::OriginSet::default();\n```"]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OriginSet(pub BTreeSet<Origin>);

/// What a lane's origins make it at a call (shared-analyses.md 3.4): BOUNDARY refuses `Mixed`
/// and `Unstated`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OriginKind {
    Unreached,
    Value,
    Garbage,
    /// Value and garbage kinds together, as `{CallLeftover} ∪ Origin(src)` can be (hole c).
    Mixed,
    /// The set holds `Unstated`, whatever else it holds.
    Unstated,
}

impl OriginSet {
    /// The kind of a lane with these origins: `Unstated` wins, then a value or garbage kind alone.
    pub fn kind(&self) -> OriginKind {
        if self.0.contains(&Origin::Unstated) {
            return OriginKind::Unstated;
        }
        let value = self.0.iter().any(|origin| {
            matches!(
                origin,
                Origin::Local | Origin::EntryArg | Origin::CallResult { .. }
            )
        });
        let garbage = self
            .0
            .iter()
            .any(|origin| matches!(origin, Origin::CallLeftover | Origin::EntryForeign));
        match (value, garbage) {
            (false, false) => OriginKind::Unreached,
            (true, false) => OriginKind::Value,
            (false, true) => OriginKind::Garbage,
            (true, true) => OriginKind::Mixed,
        }
    }
}

/// Why a lane's origin set is not held; never because of what a held set contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueRefusal {
    /// No producer yet (the CONTRACT stub); L10 VALUE deletes this.
    Unbuilt,
}

/// The entry storages the function reads: `may` on some path, `must` on every path. No `Default`:
/// empty reads state arity 0.
#[doc = "```compile_fail,E0599\nlet _ = r2ssa::EntryReads::default();\n```"]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EntryReads {
    pub must: SlotSet,
    pub may: SlotSet,
}

/// Why the entry reads are not held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadRefusal {
    /// A reached read the language profile does not state (CallOther, Unimplemented).
    UnstatedRead,
    /// CONTROL's account is open.
    ControlOpen,
    /// An inner call's may-read set is unknown.
    CalleeReadsUnknown,
    /// The convention assigns arguments by type.
    AssignedByType,
    /// No producer yet (the CONTRACT stub); L10 VALUE deletes this.
    Unbuilt,
}

/// Why the entry-read index may miss a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadGap {
    UnstatedRead,
    /// No producer yet (the CONTRACT stub); L10 VALUE deletes this.
    Unbuilt,
}

/// Why whether the entry return address escapes is not held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EscapeRefusal {
    /// No producer yet (the CONTRACT stub); L10 VALUE deletes this.
    Unbuilt,
}

/// One function's VALUE answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueFlowFacts {
    _unbuilt: (),
}

impl ValueFlowFacts {
    /// The stub provider: it solves nothing, so every query below refuses.
    pub fn unbuilt() -> Self {
        Self { _unbuilt: () }
    }

    /// The origins `lane` of `value` may hold.
    pub fn origin(&self, value: ValueId, lane: ValueLane) -> Known<OriginSet, ValueRefusal> {
        let _ = (value, lane);
        Known::Unknown(ValueRefusal::Unbuilt)
    }

    /// The entry storages the function reads.
    pub fn entry_reads(&self) -> Known<EntryReads, ReadRefusal> {
        Known::Unknown(ReadRefusal::Unbuilt)
    }

    /// Whether [`ValueFlowFacts::entry_reads`] lists every read.
    pub fn read_account(&self) -> Account<ReadGap> {
        Account::open(ReadGap::Unbuilt)
    }

    /// Whether the entry return address reaches a store, a call operand or a CallOther input
    /// (hole f, `RaEscapes`).
    pub fn ra_escapes(&self) -> Known<bool, EscapeRefusal> {
        Known::Unknown(EscapeRefusal::Unbuilt)
    }
}
