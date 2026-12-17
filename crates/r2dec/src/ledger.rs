//! What became of every obligation the source inventory recorded.
//!
//! The inventory says what a function owes. Rendering discharges some of it,
//! proves some of it needs no output, and fails at the rest. Until now those
//! three answers were counted by walking the inventory at the end and asking
//! whether anything had been proven about each entry, which meant an obligation
//! nothing had an opinion about simply did not appear in any total: a body could
//! report "34 of 43 owned, 0 unsupported" with nine effects missing and no word
//! for them.
//!
//! A ledger cannot lose one. It opens holding every obligation the inventory
//! recorded, each undecided, and the only way an entry leaves that state is for
//! a layer to say what happened to it. Closing the ledger reports all four
//! counts and they sum to the total by construction, so the gap that used to be
//! silent is now a number with a name on it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use r2ssa::{
    SemanticObligationId, SemanticObligationInventory, SemanticObligationKind, SpelledObligation,
    SsaGraph,
};

/// Why an obligation needed no output for the rendering to be complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ElisionReason {
    /// Frame setup and teardown the rendered function does not model.
    StackFrame,
    /// A check the compiler inserted that r2ssa decided passes, under the premises it recorded.
    CompilerInserted,
    /// The exact machine control target consumed by a source-certified return.
    ///
    /// This is not the program value returned by the function. The lifted
    /// `Return` operand transports the return address, while source boundary
    /// facts separately certify any semantic return value.
    ReturnControl,
    /// A direct branch target already represented by the sealed CFG topology.
    ///
    /// The target operand is machine control, not a C expression. Conditional
    /// predicates remain ordinary exact uses and are never covered by this
    /// disposition.
    DirectControlTarget,
    /// A direct call's target operand, which the call expression renders by
    /// naming the callee.
    ///
    /// The address of a called function is not an object the program holds. It
    /// is spelled once, in the call itself, so the operand's occurrences are
    /// ordinary rendered uses while the value they name denotes nothing the
    /// function could declare. An indirect call is not covered: there the
    /// target really is a value the program computed and reads.
    DirectCallTarget,
    /// The push that carries a call's return address.
    ///
    /// The structured form spells the call, and the transfer is the call. The
    /// stack write the machine performs to record where to come back to is
    /// bookkeeping the C has no statement for, in the same way a return's own
    /// transfer is.
    CallReturnAddress,
    /// A store into a frame slot this function owns and never reads.
    ///
    /// Writing memory is an effect, but observable means observable from
    /// outside. Where the object is certified to lie wholly inside storage this
    /// function allocated, and every access to it is a write, nothing can read
    /// what was stored and no C statement has to carry it.
    DeadFrameSlotStore,
    /// A store that puts back into its object exactly what the object held.
    ///
    /// A stack probe is the case: `or qword [rsp], 0` reads the slot, leaves
    /// the value alone and writes it back, so the page is touched and memory
    /// ends as it began. The write is an assignment only when it changes what
    /// the variable holds; this one does not, and spelling `x = x` for an
    /// object nothing ever assigned would read an uninitialised variable. The
    /// read it puts back goes with it, since nothing else consumes it.
    MemoryRoundTrip,
    /// A native instruction the lifter decoded to no semantics at all.
    ///
    /// There is nothing for the rendering to emit because the instruction does
    /// nothing. A failed decode produces an `Unimplemented` operation instead,
    /// so this is a positive fact about the instruction and not a way of
    /// saying the effect is unknown.
    NoNativeSemantics,
    /// A write to the stack base that frame handling accounts for instead.
    DeadStackBase,
    /// The content an object already held when the function started.
    ///
    /// A value with no defining instruction was put there by the caller, so no
    /// statement in this function assigns it and none can be expected to. Where
    /// something reads it the read is its occurrence and this does not apply;
    /// this accounts for the entry content nothing in the function observes,
    /// which is what a register the caller happened to leave behind looks like
    /// once the merges that carried it are found to be unobserved.
    CallerSuppliedEntryValue,
    /// The register content an unknown callee left behind, that nothing reads.
    ///
    /// The convention lets the call clobber the carrier and no result
    /// certificate claims it, so no statement here assigns it; where every read
    /// of it is itself elided there is no occurrence to render.
    UnclaimedCallClobber,
    /// A value r2ssa proves is one own-frame object's address on every path, which the text spells
    /// as `&object` where it is read (D254).
    FrameAddress,
}

impl std::fmt::Display for ElisionReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::StackFrame => "stack-frame",
            Self::CompilerInserted => "compiler-inserted",
            Self::ReturnControl => "return-control",
            Self::DirectControlTarget => "direct-control-target",
            Self::DirectCallTarget => "direct-call-target",
            Self::CallReturnAddress => "call-return-address",
            Self::DeadFrameSlotStore => "dead-frame-slot-store",
            Self::MemoryRoundTrip => "memory-round-trip",
            Self::NoNativeSemantics => "no-native-semantics",
            Self::DeadStackBase => "dead-stack-base",
            Self::CallerSuppliedEntryValue => "caller-supplied-entry-value",
            Self::UnclaimedCallClobber => "unclaimed-call-clobber",
            Self::FrameAddress => "frame-address",
        })
    }
}

/// What became of one obligation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    /// Discharged by output at the obligation's own instruction.
    Rendered,
    /// Proven to need no output.
    Elided(ElisionReason),
    /// Could not be discharged. The obligation's own kind says what it was.
    Refused,
    /// Rendered as an access to a frame object whose extent is assumed (`r2ssa::ExtentAssumption`).
    Assumed,
    /// Covered by a marked gap in the output at this operation site.
    ///
    /// A gap is not a discharge and not a refusal. The renderer could not
    /// prove this cell, said so in the output where a reader and a compiler
    /// both see it, and accounted for the obligations the marker covers. The
    /// closure equation therefore still balances, while
    /// [`LedgerClosure::is_fully_proven`] is false: a gapped function is
    /// rendered, not proven.
    Gapped,
    /// No layer recorded a fate, which is a decompiler defect rather than a property of the input.
    Unattributed,
}

/// The instructions one statement rendered first whose accesses r2ssa may render under an assumed
/// frame extent, as a range of the renderer's list; the closed ledger says which are (D799).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AssumedSite {
    pub(crate) start: u32,
    pub(crate) end: u32,
}

/// The frame-extent assumptions one statement's accesses rest on: the marker that statement
/// carries in the C, one per statement, counting the obligations the proof line counts (D799).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AssumedExtents {
    accesses: u32,
    escaped_address: bool,
    unbounded_index: bool,
}

impl AssumedExtents {
    /// These, and one more access assumed for `why`.
    #[must_use]
    pub(crate) const fn with(mut self, why: r2ssa::ExtentAssumption) -> Self {
        self.accesses = self.accesses.saturating_add(1);
        match why {
            r2ssa::ExtentAssumption::EscapedAddress => self.escaped_address = true,
            r2ssa::ExtentAssumption::UnboundedIndex => self.unbounded_index = true,
        }
        self
    }

    /// The accesses of both.
    #[must_use]
    pub(crate) const fn union(self, other: Self) -> Self {
        Self {
            accesses: self.accesses.saturating_add(other.accesses),
            escaped_address: self.escaped_address || other.escaped_address,
            unbounded_index: self.unbounded_index || other.unbounded_index,
        }
    }

    pub(crate) const fn is_empty(self) -> bool {
        self.accesses == 0
    }
}

impl std::fmt::Display for AssumedExtents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let why = [
            (self.escaped_address, "escaped address"),
            (self.unbounded_index, "unbounded index"),
        ];
        let why = why.iter().filter(|(held, _)| *held).map(|(_, why)| *why);
        let why = why.collect::<Vec<_>>().join(", ");
        match self.accesses {
            1 => write!(f, "r2dec assumed: frame extent ({why})"),
            n => write!(f, "r2dec assumed: {n} frame extents ({why})"),
        }
    }
}

impl Outcome {
    /// Whether a layer has spoken about this obligation.
    pub fn is_decided(self) -> bool {
        !matches!(self, Self::Unattributed)
    }
}

/// What happened when a layer tried to record an outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record {
    /// The obligation was undecided and now holds this outcome.
    Accepted,
    /// The obligation already held exactly this outcome.
    Redundant,
    /// The obligation already held a different outcome, which is kept.
    Conflict(Outcome),
    /// No such obligation exists in the inventory this ledger was opened over.
    Unknown,
}

/// How the ledger stands, with every obligation in exactly one column.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerClosure {
    pub total: usize,
    pub rendered: usize,
    pub elided: usize,
    /// Elided as compiler-inserted, under the premise the rendering states.
    pub compiler_inserted: usize,
    /// Rendered as accesses to frame objects whose extent is assumed.
    pub assumed: usize,
    pub refused: usize,
    pub gapped: usize,
    pub unattributed: usize,
    pub conflicts: usize,
}

impl LedgerClosure {
    /// Whether every obligation has an outcome and the columns account for the total.
    pub fn is_closed(&self) -> bool {
        self.unattributed == 0 && self.accounted() == self.total
    }

    /// Whether every obligation was discharged or proven unnecessary.
    ///
    /// A closed ledger with gaps is an honest account of a function the
    /// renderer could not fully prove, which is a weaker statement than this
    /// one and must never be reported as the same thing.
    pub fn is_fully_proven(&self) -> bool {
        self.is_closed()
            && self.gapped == 0
            && self.refused == 0
            && self.assumed == 0
            && self.conflicts == 0
    }

    /// How many obligations the five columns name between them.
    pub fn accounted(&self) -> usize {
        self.rendered
            + self.elided
            + self.compiler_inserted
            + self.assumed
            + self.refused
            + self.gapped
            + self.unattributed
    }
}

/// Every obligation the inventory recorded, and what became of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "LedgerColumns")]
pub struct ObligationLedger {
    /// Every obligation as it is spelled, in the order the spelling reads:
    /// by block, then by an operation's place in it, each identity once. An
    /// obligation names its operation by identity, so this order is taken
    /// from the sealed function once, when the ledger opens; every other
    /// column here is by place in it.
    reading_order: Vec<SpelledObligation>,
    /// Each obligation's outcome, by place.
    outcomes: Vec<Outcome>,
    /// The places in identity order: how an identity finds its obligation.
    by_id: Vec<u32>,
    /// Incompatible answers, by place.
    conflicts: BTreeMap<u32, usize>,
    /// Obligations of definitions whose values were split out of a shared
    /// variable, so that every rendered read sees the value it stands for.
    split: BTreeSet<u32>,
    /// The premises the function and its result rest on.
    premises: BTreeSet<r2source::Premise>,
    /// The premises its decided compiler-inserted checks rest on: none for a proven canary (D800).
    #[serde(default)]
    inserted_premises: BTreeSet<r2source::Premise>,
    /// The calls the body ends at on a model's word that the callee never returns, and what that
    /// takes for granted.
    #[serde(default)]
    exits: usize,
    #[serde(default)]
    exit_premises: BTreeSet<r2source::Premise>,
    /// Calls the body ends at where only a walk found the callee reaching no return.
    #[serde(default)]
    unproven_exits: usize,
    /// The closed world's decision of the result, which the proof line spells with its premises.
    #[serde(default)]
    closed_decision: Option<r2source::SourceClosedDecision>,
}

/// A ledger as read back, before its columns are checked against one another.
#[derive(Deserialize)]
struct LedgerColumns {
    reading_order: Vec<SpelledObligation>,
    outcomes: Vec<Outcome>,
    by_id: Vec<u32>,
    conflicts: BTreeMap<u32, usize>,
    split: BTreeSet<u32>,
    premises: BTreeSet<r2source::Premise>,
    #[serde(default)]
    inserted_premises: BTreeSet<r2source::Premise>,
    #[serde(default)]
    exits: usize,
    #[serde(default)]
    exit_premises: BTreeSet<r2source::Premise>,
    /// Calls the body ends at where only a walk found the callee reaching no return.
    #[serde(default)]
    unproven_exits: usize,
    #[serde(default)]
    closed_decision: Option<r2source::SourceClosedDecision>,
}

impl TryFrom<LedgerColumns> for ObligationLedger {
    type Error = String;

    /// Every column is by place: one length, places in range, and `by_id` the places in identity
    /// order, so no lookup or count reads past or around them.
    fn try_from(columns: LedgerColumns) -> Result<Self, String> {
        let places = columns.reading_order.len();
        if columns.outcomes.len() != places || columns.by_id.len() != places {
            return Err(format!("columns of {places} places disagree in length"));
        }
        // Places read in order: `over` sorts the reading order, and lookups search it.
        if columns
            .reading_order
            .windows(2)
            .any(|pair| pair[0] > pair[1])
        {
            return Err("`reading_order` is out of order".to_owned());
        }
        let mut sorted = columns.by_id.clone();
        sorted.sort_unstable();
        if sorted
            .iter()
            .enumerate()
            .any(|(at, place)| *place as usize != at)
        {
            return Err("`by_id` is no permutation of the places".to_owned());
        }
        let id = |place: &u32| columns.reading_order[*place as usize].id();
        if columns
            .by_id
            .windows(2)
            .any(|pair| id(&pair[0]) >= id(&pair[1]))
        {
            return Err("`by_id` is not in identity order".to_owned());
        }
        let outside = |place: &u32| *place as usize >= places;
        if columns.conflicts.keys().any(outside) || columns.split.iter().any(outside) {
            return Err("a conflict or split names no place".to_owned());
        }
        Ok(Self {
            reading_order: columns.reading_order,
            outcomes: columns.outcomes,
            by_id: columns.by_id,
            conflicts: columns.conflicts,
            split: columns.split,
            premises: columns.premises,
            inserted_premises: columns.inserted_premises,
            exits: columns.exits,
            exit_premises: columns.exit_premises,
            unproven_exits: columns.unproven_exits,
            closed_decision: columns.closed_decision,
        })
    }
}

impl ObligationLedger {
    /// Open a ledger over an inventory, with every obligation present and
    /// undecided, spelled against the graph of the function it is about.
    pub fn open(inventory: &SemanticObligationInventory, graph: &SsaGraph) -> Self {
        Self::over(inventory.obligations().keys().copied(), graph)
    }

    /// Open a ledger over a set of obligations, each undecided.
    pub fn over(ids: impl IntoIterator<Item = SemanticObligationId>, graph: &SsaGraph) -> Self {
        let ids = ids.into_iter().collect::<BTreeSet<_>>();
        let mut reading_order = (ids.into_iter())
            .map(|id| id.spelled(graph))
            .collect::<Vec<_>>();
        reading_order.sort();
        let mut by_id = (0..reading_order.len())
            .map(|place| u32::try_from(place).expect("fewer than 2^32 obligations"))
            .collect::<Vec<_>>();
        by_id.sort_unstable_by_key(|place| reading_order[*place as usize].id());
        Self {
            outcomes: vec![Outcome::Unattributed; reading_order.len()],
            reading_order,
            by_id,
            conflicts: BTreeMap::new(),
            split: BTreeSet::new(),
            premises: BTreeSet::new(),
            inserted_premises: BTreeSet::new(),
            exits: 0,
            exit_premises: BTreeSet::new(),
            unproven_exits: 0,
            closed_decision: None,
        }
    }

    /// Where an obligation sits in the reading order, by binary search over the identity order.
    fn place(&self, id: &SemanticObligationId) -> Option<u32> {
        let at = (self.by_id)
            .binary_search_by(|place| self.reading_order[*place as usize].identity().cmp(id))
            .ok()?;
        Some(self.by_id[at])
    }

    /// The same ledger, stating the premises the function and its result rest on.
    pub fn with_premises(self, premises: BTreeSet<r2source::Premise>) -> Self {
        Self { premises, ..self }
    }

    /// The same ledger, stating the premises its decided compiler-inserted checks rest on.
    pub(crate) fn with_inserted_premises(
        self,
        inserted_premises: BTreeSet<r2source::Premise>,
    ) -> Self {
        Self {
            inserted_premises,
            ..self
        }
    }

    pub(crate) const fn inserted_premises(&self) -> &BTreeSet<r2source::Premise> {
        &self.inserted_premises
    }

    pub const fn premises(&self) -> &BTreeSet<r2source::Premise> {
        &self.premises
    }

    /// The same ledger, stating what the closed world decided of the result.
    pub(crate) fn with_closed_decision(
        self,
        decided: Option<r2source::SourceClosedDecision>,
    ) -> Self {
        Self {
            closed_decision: decided,
            ..self
        }
    }

    pub const fn closed_decision(&self) -> Option<r2source::SourceClosedDecision> {
        self.closed_decision
    }

    /// The same ledger, stating the calls the body ends at on a model's word.
    pub fn with_exits(self, exits: &r2ssa::AssumedExits) -> Self {
        Self {
            exits: exits.assumed(),
            exit_premises: exits.premises(),
            unproven_exits: exits.bounded_by(r2source::NeverProof::NoReturnReached),
            ..self
        }
    }

    /// How many calls the body ends at on a model's word, and what that takes for granted.
    pub const fn exits(&self) -> (usize, &BTreeSet<r2source::Premise>) {
        (self.exits, &self.exit_premises)
    }

    /// How many calls the body ends at where only a walk found no return.
    pub const fn unproven_exits(&self) -> usize {
        self.unproven_exits
    }

    /// Every obligation, spelled, in the order the spelling reads.
    pub fn spelled(&self) -> impl Iterator<Item = &SpelledObligation> {
        self.reading_order.iter()
    }

    /// Say what became of one obligation, keeping the first answer if two disagree.
    pub fn record(&mut self, id: SemanticObligationId, outcome: Outcome) -> Record {
        let Some(place) = self.place(&id) else {
            return Record::Unknown;
        };
        let slot = &mut self.outcomes[place as usize];
        match *slot {
            Outcome::Unattributed => {
                *slot = outcome;
                Record::Accepted
            }
            existing if existing == outcome => Record::Redundant,
            existing => {
                *self.conflicts.entry(place).or_insert(0) += 1;
                Record::Conflict(existing)
            }
        }
    }

    /// Record that several incompatible occurrences answer one obligation.
    ///
    /// The obligation keeps its first outcome so the closure equation still
    /// has one owner for every source cell. The conflict is an independent
    /// admission failure, keyed by that same canonical source identity so a
    /// refusal can name where the incompatible answers occurred.
    /// Name the obligations of definitions split out of a shared variable.
    pub fn mark_split(&mut self, ids: impl IntoIterator<Item = SemanticObligationId>) {
        let places = (ids.into_iter())
            .filter_map(|id| self.place(&id))
            .collect::<Vec<_>>();
        self.split.extend(places);
    }

    /// How many rendered obligations the text discharges through a variable
    /// split out of a shared one: rendered, and rendered only because the
    /// reaching-values check split them.
    pub fn split_rendered(&self) -> usize {
        (self.split.iter())
            .filter(|place| self.outcomes[**place as usize] == Outcome::Rendered)
            .count()
    }

    pub fn record_conflict(&mut self, id: SemanticObligationId) -> Record {
        let Some(place) = self.place(&id) else {
            return Record::Unknown;
        };
        *self.conflicts.entry(place).or_insert(0) += 1;
        Record::Conflict(self.outcomes[place as usize])
    }

    /// Replace an outcome a later layer disproved, without counting it as a conflict.
    pub fn overwrite(&mut self, id: SemanticObligationId, outcome: Outcome) -> Record {
        match self.place(&id) {
            Some(place) => {
                self.outcomes[place as usize] = outcome;
                Record::Accepted
            }
            None => Record::Unknown,
        }
    }

    /// What became of one obligation, or `Unattributed` for anything this ledger does not hold.
    pub fn outcome(&self, id: &SemanticObligationId) -> Outcome {
        self.place(id)
            .map_or(Outcome::Unattributed, |place| self.outcomes[place as usize])
    }

    /// Every obligation, in the order the spelling reads.
    pub fn entries(&self) -> impl Iterator<Item = (&SemanticObligationId, Outcome)> {
        (self.reading_order.iter())
            .zip(self.outcomes.iter().copied())
            .map(|(spelled, outcome)| (spelled.identity(), outcome))
    }

    /// The obligations no layer spoke about, which is the list of decompiler
    /// defects, in the order the spelling reads.
    pub fn unattributed(&self) -> impl Iterator<Item = &SemanticObligationId> {
        self.entries()
            .filter(|(_, outcome)| !outcome.is_decided())
            .map(|(id, _)| id)
    }

    /// How many undecided obligations there are of each kind.
    pub fn unattributed_by_kind(&self) -> BTreeMap<SemanticObligationKind, usize> {
        let mut counts = BTreeMap::new();
        for id in self.unattributed() {
            *counts.entry(id.kind).or_insert(0usize) += 1;
        }
        counts
    }

    /// Obligations with incompatible answers, in the order the spelling
    /// reads.
    pub fn conflicts(&self) -> impl Iterator<Item = (&SemanticObligationId, usize)> {
        (self.conflicts.iter())
            .map(|(place, count)| (self.reading_order[*place as usize].identity(), *count))
    }

    /// The first obligation, in the order the spelling reads, that `wanted`
    /// accepts, spelled.
    pub fn first_spelled(
        &self,
        mut wanted: impl FnMut(&SemanticObligationId, Outcome) -> bool,
    ) -> Option<SpelledObligation> {
        (self.reading_order.iter())
            .zip(self.outcomes.iter().copied())
            .find(|(spelled, outcome)| wanted(spelled.identity(), *outcome))
            .map(|(spelled, _)| *spelled)
    }

    /// The first conflicting obligation in the order the spelling reads.
    pub fn first_conflict_spelled(&self) -> Option<SpelledObligation> {
        (self.conflicts.keys().next()).map(|place| self.reading_order[*place as usize])
    }

    /// How many refusals there are, by the kind of obligation refused.
    pub fn refusals_by_kind(&self) -> BTreeMap<SemanticObligationKind, usize> {
        let mut counts = BTreeMap::new();
        for (id, outcome) in self.entries() {
            if outcome == Outcome::Refused {
                *counts.entry(id.kind).or_insert(0usize) += 1;
            }
        }
        counts
    }

    /// How many elisions there are, by the reason given for each.
    pub fn elisions_by_reason(&self) -> BTreeMap<ElisionReason, usize> {
        let mut counts = BTreeMap::new();
        for (_, outcome) in self.entries() {
            if let Outcome::Elided(reason) = outcome {
                *counts.entry(reason).or_insert(0usize) += 1;
            }
        }
        counts
    }

    /// The whole ledger in one line: the columns, then what is behind each.
    ///
    /// One formatter, so the debug log and whatever asks the engine read the
    /// same breakdown rather than each inventing its own spelling.
    pub fn report(&self) -> String {
        fn ranked<K: std::fmt::Display>(counts: BTreeMap<K, usize>) -> String {
            let mut entries = counts.into_iter().collect::<Vec<_>>();
            // Largest first, and by name where two tie, so the same binary
            // reports the same way twice.
            entries.sort_by(|(left_key, left), (right_key, right)| {
                right
                    .cmp(left)
                    .then_with(|| left_key.to_string().cmp(&right_key.to_string()))
            });
            entries
                .into_iter()
                .map(|(key, count)| format!("{key}={count}"))
                .collect::<Vec<_>>()
                .join(" ")
        }
        let closure = self.close();
        let mut line = format!(
            "total={} rendered={} elided={} refused={} residual={} unaccounted={} conflicts={}",
            closure.total,
            closure.rendered,
            closure.elided,
            closure.refused,
            closure.gapped,
            closure.unattributed,
            closure.conflicts,
        );
        // Only the columns that have something behind them, so a fully proven
        // function reads as one line rather than as a row of empty headings.
        let mut section = |name: &str, body: String| {
            if !body.is_empty() {
                line.push_str(&format!(" | {name}: {body}"));
            }
        };
        section("elided", ranked(self.elisions_by_reason()));
        section(
            "unaccounted-kinds",
            ranked(
                self.unattributed_by_kind()
                    .into_iter()
                    .map(|(kind, count)| (format!("{kind:?}"), count))
                    .collect(),
            ),
        );
        section(
            "refused-kinds",
            ranked(
                self.refusals_by_kind()
                    .into_iter()
                    .map(|(kind, count)| (format!("{kind:?}"), count))
                    .collect(),
            ),
        );
        section(
            "refused-ids",
            (self.reading_order.iter())
                .zip(self.outcomes.iter())
                .filter(|(_, outcome)| **outcome == Outcome::Refused)
                .map(|(spelled, _)| spelled)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" "),
        );
        line
    }

    /// Count the ledger into its columns.
    pub fn close(&self) -> LedgerClosure {
        let mut closure = LedgerClosure {
            total: self.outcomes.len(),
            conflicts: self.conflicts.values().sum(),
            ..LedgerClosure::default()
        };
        let trace = r2il::refusal_evidence::traces("obligation-outcome");
        for (id, outcome) in self.entries() {
            match outcome {
                Outcome::Rendered => closure.rendered += 1,
                Outcome::Assumed => closure.assumed += 1,
                Outcome::Elided(ElisionReason::CompilerInserted) => {
                    closure.compiler_inserted += 1;
                }
                Outcome::Elided(_) => closure.elided += 1,
                Outcome::Refused => {
                    closure.refused += 1;
                    if trace {
                        eprintln!("obligation refused {id:?} {outcome:?}");
                    }
                }
                Outcome::Gapped => {
                    closure.gapped += 1;
                    if trace {
                        eprintln!("obligation gapped {id:?} {outcome:?}");
                    }
                }
                Outcome::Unattributed => {
                    closure.unattributed += 1;
                    if trace {
                        eprintln!("obligation unattributed {id:?}");
                    }
                }
            }
        }
        closure
    }
}

/// Whether the final emission tree satisfied the source effect inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectObligationDisposition {
    Admitted,
    /// Admitted with marked gaps: every obligation is accounted, and the ones
    /// a gap covers were not discharged. The body is rendered, not proven.
    Gapped,
    Refused,
    /// The selected route never entered the native Standard renderer.
    NotRun,
}

/// Stable source-effect tuple exposed independently of binding quality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectObligationAudit {
    pub disposition: EffectObligationDisposition,
    pub total: usize,
    pub rendered: usize,
    pub justified_elision: usize,
    pub refused: usize,
    /// Obligations a marked gap accounts for.
    pub gapped: usize,
    pub unaccounted: usize,
    pub conflicts: usize,
    /// First refused obligation in the order the spelling reads, for
    /// diagnostics.
    pub refused_obligation: Option<r2ssa::SpelledObligation>,
    /// First obligation with no occurrence or certificate, for diagnostics.
    pub unaccounted_obligation: Option<r2ssa::SpelledObligation>,
    /// First obligation with incompatible occurrences, for diagnostics.
    pub conflicting_obligation: Option<r2ssa::SpelledObligation>,
}

impl EffectObligationAudit {
    pub const NOT_RUN: Self = Self {
        disposition: EffectObligationDisposition::NotRun,
        total: 0,
        rendered: 0,
        justified_elision: 0,
        refused: 0,
        gapped: 0,
        unaccounted: 0,
        conflicts: 0,
        refused_obligation: None,
        unaccounted_obligation: None,
        conflicting_obligation: None,
    };

    pub fn from_ledger(ledger: &crate::ledger::ObligationLedger) -> Self {
        let closure = ledger.close();
        let admitted = closure.refused == 0
            && closure.unattributed == 0
            && closure.conflicts == 0
            && closure.is_closed();
        Self {
            disposition: match (admitted, closure.gapped) {
                (true, 0) => EffectObligationDisposition::Admitted,
                (true, _) => EffectObligationDisposition::Gapped,
                (false, _) => EffectObligationDisposition::Refused,
            },
            total: closure.total,
            rendered: closure.rendered,
            justified_elision: closure.elided + closure.compiler_inserted,
            refused: closure.refused,
            gapped: closure.gapped,
            unaccounted: closure.unattributed,
            conflicts: closure.conflicts,
            refused_obligation: ledger
                .first_spelled(|_, outcome| matches!(outcome, crate::ledger::Outcome::Refused)),
            unaccounted_obligation: ledger.first_spelled(|_, outcome| !outcome.is_decided()),
            conflicting_obligation: ledger.first_conflict_spelled(),
        }
    }

    /// Whether the body may be emitted: every obligation is accounted for,
    /// with the ones a gap covers marked in the output rather than dropped.
    pub const fn is_admitted(self) -> bool {
        matches!(
            self.disposition,
            EffectObligationDisposition::Admitted | EffectObligationDisposition::Gapped
        )
    }

    /// Whether every obligation was discharged or proven unnecessary.
    pub const fn is_fully_proven(self) -> bool {
        matches!(self.disposition, EffectObligationDisposition::Admitted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2ssa::{CanonicalInstructionId, CanonicalInstructionSite, SemanticObligationComponent};

    /// A distinct obligation per `index`: the ledger reads identities, not
    /// what they stand for.
    fn obligation(index: u64, kind: SemanticObligationKind) -> SemanticObligationId {
        SemanticObligationId {
            instruction: CanonicalInstructionId {
                block_addr: 0x1000,
                site: CanonicalInstructionSite::NativeSpan {
                    instruction_addr: 0x1000 + index,
                    size: 1,
                },
            },
            kind,
            component: SemanticObligationComponent::Whole,
        }
    }

    fn ledger_of(ids: &[SemanticObligationId]) -> ObligationLedger {
        // The ids name no operation, so any function spells them the same.
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(r2il::R2ILOp::Return {
            target: r2il::Varnode::register(0, 8),
        });
        let artifact =
            r2ssa::SsaArtifact::raw(&[block], None).expect("an artifact to spell against");
        ObligationLedger::over(ids.iter().copied(), artifact.graph())
    }

    /// A ledger read back without its reading order is rejected: defaulted to empty, its
    /// entries would list no obligation while its outcomes hold some.
    #[test]
    fn a_serialized_ledger_without_its_reading_order_is_rejected() {
        let without = r#"{"outcomes":[],"by_id":[],"conflicts":{},"split":[],"premises":[]}"#;
        assert!(serde_json::from_str::<ObligationLedger>(without).is_err());
        let with = r#"{"reading_order":[],"outcomes":[],"by_id":[],"conflicts":{},"split":[],"premises":[]}"#;
        assert!(serde_json::from_str::<ObligationLedger>(with).is_ok());
    }

    /// Columns read back must agree: a ledger whose outcomes are shorter than its reading order, or
    /// whose conflicts name no place, is rejected where it would close as fully proven or panic.
    #[test]
    fn a_ledger_whose_columns_disagree_is_rejected() {
        let ledger = ledger_of(&[obligation(0, SemanticObligationKind::LiveValueProducer)]);
        let text = serde_json::to_string(&ledger).expect("it serializes");
        assert_eq!(
            serde_json::from_str::<ObligationLedger>(&text).ok(),
            Some(ledger)
        );
        let mut value: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        value["outcomes"] = serde_json::json!([]);
        assert!(serde_json::from_value::<ObligationLedger>(value.clone()).is_err());
        let mut value: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        value["conflicts"] = serde_json::json!({"7": 1});
        assert!(serde_json::from_value::<ObligationLedger>(value).is_err());
    }

    /// A reading order read back out of order is rejected: its places would no longer be found.
    #[test]
    fn a_ledger_read_back_out_of_order_is_rejected() {
        let ledger = ledger_of(&[
            obligation(0, SemanticObligationKind::LiveValueProducer),
            obligation(1, SemanticObligationKind::ObservableMemoryRead),
        ]);
        let text = serde_json::to_string(&ledger).expect("it serializes");
        let mut value: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        let order = value["reading_order"].as_array().expect("an array").clone();
        let reversed = order.into_iter().rev().collect::<Vec<_>>();
        value["reading_order"] = serde_json::Value::Array(reversed);
        value["by_id"] = serde_json::json!([1, 0]);
        assert!(serde_json::from_value::<ObligationLedger>(value).is_err());
    }

    #[test]
    fn an_obligation_nothing_speaks_about_stays_visible() {
        let spoken = obligation(0, SemanticObligationKind::ObservableMemoryRead);
        let silent = obligation(1, SemanticObligationKind::LiveValueProducer);
        let mut ledger = ledger_of(&[spoken, silent]);

        ledger.record(spoken, Outcome::Rendered);

        let closure = ledger.close();
        assert_eq!(closure.total, 2);
        assert_eq!(closure.rendered, 1);
        assert_eq!(closure.unattributed, 1);
        assert!(!closure.is_closed());
        assert_eq!(ledger.unattributed().count(), 1);
    }

    #[test]
    fn the_columns_always_account_for_the_total() {
        let ids = [
            obligation(0, SemanticObligationKind::ObservableMemoryRead),
            obligation(1, SemanticObligationKind::ObservableMemoryWrite),
            obligation(2, SemanticObligationKind::Trap),
            obligation(3, SemanticObligationKind::LiveValueProducer),
        ];
        let mut ledger = ledger_of(&ids);

        ledger.record(ids[0], Outcome::Rendered);
        ledger.record(ids[1], Outcome::Elided(ElisionReason::StackFrame));
        ledger.record(ids[2], Outcome::Refused);

        let closure = ledger.close();
        assert_eq!(closure.accounted(), closure.total);
        assert_eq!(
            (closure.rendered, closure.elided, closure.refused),
            (1, 1, 1)
        );
        assert_eq!(closure.unattributed, 1);
    }

    #[test]
    fn a_gapped_obligation_closes_the_ledger_without_proving_it() {
        // A marked gap accounts for its cell: the closure equation balances
        // and nothing is left unattributed, but the function is not proven.
        let ids = [
            obligation(0, SemanticObligationKind::ObservableMemoryRead),
            obligation(1, SemanticObligationKind::Trap),
        ];
        let mut ledger = ledger_of(&ids);
        ledger.record(ids[0], Outcome::Rendered);
        ledger.record(ids[1], Outcome::Gapped);

        let closure = ledger.close();
        assert_eq!(closure.gapped, 1);
        assert_eq!(closure.accounted(), closure.total);
        assert!(closure.is_closed());
        assert!(!closure.is_fully_proven());
        assert_eq!(closure.refused, 0);
    }

    #[test]
    fn a_ledger_with_no_gaps_and_no_refusals_is_fully_proven() {
        let ids = [obligation(0, SemanticObligationKind::LiveValueProducer)];
        let mut ledger = ledger_of(&ids);
        ledger.record(ids[0], Outcome::Elided(ElisionReason::StackFrame));
        assert!(ledger.close().is_fully_proven());
    }

    #[test]
    fn a_second_answer_that_disagrees_is_reported_rather_than_applied() {
        let id = obligation(0, SemanticObligationKind::LiveValueProducer);
        let mut ledger = ledger_of(&[id]);
        let rendered = Outcome::Rendered;

        assert_eq!(ledger.record(id, rendered), Record::Accepted);
        assert_eq!(ledger.record(id, rendered), Record::Redundant);
        assert_eq!(
            ledger.record(id, Outcome::Elided(ElisionReason::StackFrame)),
            Record::Conflict(rendered)
        );

        assert_eq!(ledger.outcome(&id), rendered);
        assert_eq!(ledger.close().conflicts, 1);
    }

    #[test]
    fn taking_back_a_disproven_claim_is_not_a_conflict() {
        let id = obligation(0, SemanticObligationKind::LiveValueProducer);
        let mut ledger = ledger_of(&[id]);
        ledger.record(id, Outcome::Rendered);

        let refused = Outcome::Refused;
        assert_eq!(ledger.overwrite(id, refused), Record::Accepted);

        assert_eq!(ledger.outcome(&id), refused);
        let closure = ledger.close();
        assert_eq!((closure.refused, closure.conflicts), (1, 0));
    }

    #[test]
    fn an_obligation_the_inventory_never_held_is_not_invented() {
        let held = obligation(0, SemanticObligationKind::LiveValueProducer);
        let foreign = obligation(9, SemanticObligationKind::Call);
        let mut ledger = ledger_of(&[held]);

        assert_eq!(ledger.record(foreign, Outcome::Rendered,), Record::Unknown);
        assert_eq!(ledger.close().total, 1);
    }
}
