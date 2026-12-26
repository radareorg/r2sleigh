//! CONTROL's output contract (shared-analyses.md 3.3): the function's control account, each
//! call's continuation and each block's edge completeness; the stub refuses every query (sound).

use std::collections::BTreeSet;

use r2source::{Account, Known};

use crate::{BlockId, InstId};

/// One reason a function's edges may be incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OpenEdge {
    Indirect,
    Continuation,
    ReturnTarget,
    Unlisted,
    UnwindGap,
    Fragment,
    ReturnAddressEscapes,
    /// No producer yet (the CONTRACT stub); the CONTROL items delete this.
    Unbuilt,
}

/// The causes an account is open for, ordered by subset.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OpenEdges(pub BTreeSet<OpenEdge>);

impl OpenEdges {
    /// The one cause the stub states.
    fn unbuilt() -> Self {
        Self(BTreeSet::from([OpenEdge::Unbuilt]))
    }
}

/// Whether control comes back from one call (adr-perf-design.md 2.1). The library row is r2abi's
/// `Continuation` (D844); a by-argument row CONTROL cannot resolve is `Unknown({Continuation})`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallContinuation {
    Returns,
    NoReturn,
    ReturnsTwice,
}

/// Whether the function's reached edges are every edge it has: an open account is never read
/// as Ordinary.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ControlAccount(pub Account<OpenEdges>);

/// One function's CONTROL answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlFacts {
    _unbuilt: (),
}

impl ControlFacts {
    /// The stub provider: it reaches nothing, so every query below refuses.
    pub fn unbuilt() -> Self {
        Self { _unbuilt: () }
    }

    /// Whether the function's edges are all listed.
    pub fn account(&self) -> ControlAccount {
        ControlAccount(Account::open(OpenEdges::unbuilt()))
    }

    /// How control continues after the call `call`.
    pub fn continuation(&self, call: InstId) -> Known<CallContinuation, OpenEdges> {
        let _ = call;
        Known::Unknown(OpenEdges::unbuilt())
    }

    /// Whether `block`'s successors are all listed.
    pub fn edges_from(&self, block: BlockId) -> Account<OpenEdges> {
        let _ = block;
        Account::open(OpenEdges::unbuilt())
    }
}
