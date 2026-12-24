//! The four shared analyses' answers as queries (shared-analyses.md, CONTRACT): each owner's
//! stub provider refuses every query until its item replaces it; nothing reads them yet.

use r2ssa::{CallBoundaries, CalleeSummary, ControlFacts, MemoryVersionFacts, ValueFlowFacts};

use super::{FunctionKey, OpenProgram, ProgramInputs, Source};
use crate::Refusal;
use crate::query::db::{Db, Query, Retention};

/// VALUE: origins, entry reads, return-address escape.
pub(super) struct ValueFlow;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for ValueFlow {
    type Key = FunctionKey;
    type Value = ValueFlowFacts;
    const NAME: &'static str = "value-flow";
    const RETENTION: Retention = Retention::Held;

    fn compute(_: &Db<ProgramInputs<S>>, _: &FunctionKey) -> ValueFlowFacts {
        ValueFlowFacts::unbuilt()
    }
}

/// MEMORY's MEMVER stratum: location versions with their account.
pub(super) struct MemoryVersions;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for MemoryVersions {
    type Key = FunctionKey;
    type Value = MemoryVersionFacts;
    const NAME: &'static str = "memory-versions";
    const RETENTION: Retention = Retention::Held;

    fn compute(_: &Db<ProgramInputs<S>>, _: &FunctionKey) -> MemoryVersionFacts {
        MemoryVersionFacts::unbuilt()
    }
}

/// MEMORY's EFFECTS projection: the row a caller reads of this function.
pub(super) struct Effects;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for Effects {
    type Key = FunctionKey;
    type Value = CalleeSummary;
    const NAME: &'static str = "effects";
    const RETENTION: Retention = Retention::Held;

    fn compute(_: &Db<ProgramInputs<S>>, _: &FunctionKey) -> CalleeSummary {
        CalleeSummary::unbuilt()
    }
}

/// CONTROL: the account, continuations and edge completeness.
pub(super) struct Control;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for Control {
    type Key = FunctionKey;
    type Value = ControlFacts;
    const NAME: &'static str = "control";
    const RETENTION: Retention = Retention::Held;

    fn compute(_: &Db<ProgramInputs<S>>, _: &FunctionKey) -> ControlFacts {
        ControlFacts::unbuilt()
    }
}

/// BOUNDARY: each call's arguments, result and clobbers.
pub(super) struct Boundaries;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for Boundaries {
    type Key = FunctionKey;
    type Value = CallBoundaries;
    const NAME: &'static str = "boundaries";
    const RETENTION: Retention = Retention::Held;

    fn compute(_: &Db<ProgramInputs<S>>, _: &FunctionKey) -> CallBoundaries {
        CallBoundaries::unbuilt()
    }
}

/// One function's answers from the four shared analyses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedAnalyses {
    pub value: ValueFlowFacts,
    pub memory: MemoryVersionFacts,
    pub effects: CalleeSummary,
    pub control: ControlFacts,
    pub boundaries: CallBoundaries,
}

impl<S: Source + Sync + 'static> OpenProgram<S> {
    /// The shared analyses of the function at `entry`; an address that walks to no body is the
    /// request's error, as every function request's is.
    pub fn shared_analyses(&mut self, entry: u64) -> Result<SharedAnalyses, Refusal> {
        self.request(|this| {
            this.loaded()?;
            this.assembled()?;
            let key = (entry, this.view().thumb_at(entry));
            this.db.get::<super::analysis::Walked>(&key)?.resolved()?;
            Ok(SharedAnalyses {
                value: this.db.get::<ValueFlow>(&key)?.as_ref().clone(),
                memory: this.db.get::<MemoryVersions>(&key)?.as_ref().clone(),
                effects: this.db.get::<Effects>(&key)?.as_ref().clone(),
                control: this.db.get::<Control>(&key)?.as_ref().clone(),
                boundaries: this.db.get::<Boundaries>(&key)?.as_ref().clone(),
            })
        })
    }
}
