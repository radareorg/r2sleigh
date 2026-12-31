//! The proof line: what the rendering did and did not show, and the reads it left as residuals.

use std::fmt::Write as _;

use r2source::Premise;

use crate::ast::{CFunction, CStmt};
use crate::codegen::escape_comment_text;

/// The proof line's columns that appear only when they are not zero, in reading order.
fn proof_columns(
    closure: &crate::ledger::LedgerClosure,
    ledger: &crate::ledger::ObligationLedger,
) -> String {
    let split = ledger.split_rendered();
    let mut line = String::new();
    if closure.compiler_inserted > 0 {
        // A decided check names its own premise: `/GS` the UB-free source, Go's stack check the
        // runtime's contract; a canary no store reaches names none (D800).
        let _ = write!(
            &mut line,
            ", {} compiler-inserted",
            closure.compiler_inserted
        );
        let premises = ledger
            .inserted_premises()
            .iter()
            .map(|premise| premise.spelled());
        let premises = premises.collect::<Vec<_>>();
        if !premises.is_empty() {
            let _ = write!(&mut line, " (assuming {})", premises.join(", "));
        }
    }
    let (exits, premises) = ledger.exits();
    if exits > 0 {
        let premises = premises.iter().map(|premise| premise.spelled());
        let _ = write!(
            &mut line,
            ", {exits} {} never {} (assuming {})",
            if exits == 1 { "call" } else { "calls" },
            if exits == 1 { "returns" } else { "return" },
            premises.collect::<Vec<_>>().join(", ")
        );
    }
    let unproven = ledger.unproven_exits();
    if unproven > 0 {
        let calls = if unproven == 1 {
            "call ends"
        } else {
            "calls end"
        };
        let _ = write!(
            &mut line,
            ", {unproven} {calls} where no return was reached (unproven)"
        );
    }
    if closure.assumed > 0 {
        let _ = write!(
            &mut line,
            ", {} assumed (frame extent unproven)",
            closure.assumed
        );
    }
    // A function with a residual is rendered, not proven: the count is how many obligations residuals stand in for.
    if closure.gapped > 0 {
        let _ = write!(&mut line, ", {} residual", closure.gapped);
    }
    // Rendered, through a variable split out of a shared one so every read sees its value.
    if split > 0 {
        let _ = write!(&mut line, " ({split} through a split variable)");
    }
    // Spelled whenever not zero: saying nothing here let a gutted body report as clean.
    if closure.unattributed > 0 {
        let _ = write!(&mut line, ", {} unaccounted", closure.unattributed);
    }
    if closure.conflicts > 0 {
        let _ = write!(&mut line, ", {} conflicting", closure.conflicts);
    }
    line
}

/// The clauses the proof line adds: the verdict, the structures laid out, the tags stated as two
/// kinds and the parameters spelled at their carrier.
type Clauses<'a> = (
    &'a ProofClauses,
    (usize, usize, usize),
    &'a [String],
    &'a [(usize, r2types::PointerRefusal)],
);

/// The frame-isolation clause, where an indirect call's promotion rests on it (D471).
fn note_frame_isolation(detail: &mut String, ledger: Option<&crate::ledger::ObligationLedger>) {
    if ledger.is_some_and(|ledger| ledger.premises().contains(&Premise::FrameIsolation)) {
        detail.push_str("; an indirect call writes no frame slot this function did not expose (assuming frame-isolation)");
    }
}

/// The header-linkage clause, where an unversioned import binds the one needed library whose
/// cited headers declare it (D701).
fn note_header_linkage(detail: &mut String, ledger: Option<&crate::ledger::ObligationLedger>) {
    if ledger.is_some_and(|ledger| ledger.premises().contains(&Premise::HeaderLinkage)) {
        detail.push_str("; an unversioned import binds the one needed library whose cited headers declare it (assuming header-linkage)");
    }
}

/// The pads the walk held apart: their flow enters no analysis until D598.
fn note_landing_pads(detail: &mut String, landing_pads: u32) {
    let noun = if landing_pads == 1 {
        "landing pad"
    } else {
        "landing pads"
    };
    if landing_pads > 0 {
        let _ = write!(
            detail,
            "; {landing_pads} {noun} not rendered: exceptional flow, a store read only there may be elided"
        );
    }
}

/// How many data object types C library rows and the source supplied, and how many were refused.
fn note_object_types(detail: &mut String, func: &CFunction, clauses: &ProofClauses) {
    let source_typed_objects =
        func.extern_objects
            .iter()
            .filter(|object| {
                object.type_fact.as_ref().is_some_and(|fact| {
                    fact.provenance == r2types::DataObjectTypeProvenance::Source
                })
            })
            .count();
    let library_typed_objects = (func.extern_objects.iter())
        .filter(|object| {
            object.type_fact.as_ref().is_some_and(|fact| {
                matches!(
                    fact.provenance,
                    r2types::DataObjectTypeProvenance::Library { .. }
                )
            })
        })
        .count();
    let refused_object_types = clauses.refused_object_types.len();
    if library_typed_objects > 0 {
        let noun = if library_typed_objects == 1 {
            "data object type"
        } else {
            "data object types"
        };
        let _ = write!(
            detail,
            "; {library_typed_objects} {noun} from C library rows the loader's copy binds"
        );
    }
    if source_typed_objects > 0 {
        let noun = if source_typed_objects == 1 {
            "data object type"
        } else {
            "data object types"
        };
        let _ = write!(
            detail,
            "; {source_typed_objects} {noun} supplied by the source"
        );
    }
    if refused_object_types > 0 {
        let noun = if refused_object_types == 1 {
            "data object type"
        } else {
            "data object types"
        };
        let _ = write!(detail, "; {refused_object_types} {noun} refused");
    }
}

/// The structures laid out from accesses, the records refused as recursive, and the tags stated two ways.
fn note_layouts(detail: &mut String, conflicting: &[String], laid_out: (usize, usize, usize)) {
    // A layout the accesses prove, spelled as a structure no declaration states (doc/adr-aggregates.md).
    // A tag two graphs state as different kinds has no one declaration: its pointers are words.
    for tag in conflicting {
        let _ = write!(
            detail,
            "; tag `{tag}` is stated as both a struct and a union, so a pointer to it is spelled at its class"
        );
    }
    let (laid_out, through_loaded, recursive) = laid_out;
    match through_loaded {
        0 => {}
        1 => detail.push_str("; 1 structure laid out from a loaded pointer's accesses"),
        n => {
            let _ = write!(
                detail,
                "; {n} structures laid out from loaded pointers' accesses"
            );
        }
    }
    match recursive {
        0 => {}
        1 => detail.push_str("; 1 record refused: a pointer field leads back to it (Recursive)"),
        n => {
            let _ = write!(
                detail,
                "; {n} records refused: a pointer field leads back to each (Recursive)"
            );
        }
    }
    match laid_out {
        0 => {}
        1 => detail.push_str("; 1 structure laid out from a parameter's accesses"),
        n => {
            let _ = write!(
                detail,
                "; {n} structures laid out from parameters' accesses"
            );
        }
    }
}

fn counted(n: usize, noun: &str) -> String {
    format!("{n} {noun}{}", if n == 1 { "" } else { "s" })
}

/// What the text leaves open, as one statement: residuals, types no applied declaration states (one
/// may exist unapplied, D884), the unknown local count (D886), the incomplete loop count (D910).
fn marked(
    residuals: usize,
    types: &UnprovenTypes,
    local_count_unknown: bool,
    loop_count_incomplete: bool,
) -> String {
    let constructs = (residuals > 0).then(|| {
        let verb = if residuals == 1 { "is" } else { "are" };
        format!("{} {verb} marked below", counted(residuals, "construct"))
    });
    let types = (types.spelled()).map(|types| format!("no applied declaration states the {types}"));
    let count = local_count_unknown.then(|| "the source local count is unknown".to_owned());
    let loops = loop_count_incomplete.then(|| {
        "the loop count is incomplete because goto writes a cycle with more than one entry"
            .to_owned()
    });
    let open = [constructs, types, count, loops];
    let mut open: Vec<_> = open.into_iter().flatten().collect();
    match open.pop() {
        None => "no individual construct is marked".to_owned(),
        Some(only) if open.is_empty() => only,
        Some(last) => format!("{}, and {last}", open.join(", ")),
    }
}

/// State what the rendering did and did not show; always emitted, since silence would claim
/// everything was proven (doc/adr-decompiler-rewrite.md, "The proof line").
pub(crate) fn note_unproven_constructs(
    func: &mut CFunction,
    ledger: Option<&crate::ledger::ObligationLedger>,
    radare2_variadic_format_counts: usize,
    radare2_prototypes: usize,
    radare2_local_names: usize,
    (clauses, laid_out, conflicting, parameters): Clauses<'_>,
    landing_pads: u32,
) {
    let rendered_nothing = func.body.is_empty();
    let (unproven, result) = (clauses.result.unproven(), &clauses.result);
    let detail = if rendered_nothing {
        "rendering produced no statements".to_string()
    } else {
        marked(
            clauses.marked,
            &clauses.unproven_types,
            clauses.source_local_count_unknown,
            clauses.loop_count_incomplete,
        )
    };
    let mut detail = match ledger.map(|ledger| (ledger, ledger.close())) {
        Some((ledger, closure)) if closure.total > 0 => {
            let mut line = format!(
                "{detail}; {} source obligations: {} rendered, {} elided, {} refused",
                closure.total, closure.rendered, closure.elided, closure.refused
            );
            line.push_str(&proof_columns(&closure, ledger));
            let _ = write!(
                &mut line,
                "; {} statements rendered",
                count_body_statements(&func.body)
            );
            line
        }
        _ => detail,
    };
    note_unassigned_reads(&mut detail, clauses);
    if !clauses.unheld_types.is_empty() {
        let each = (clauses.unheld_types.iter())
            .map(|(subject, loss)| format!("{subject} ({})", loss.name()))
            .collect::<Vec<_>>();
        let _ = write!(
            &mut detail,
            "; declared, but not held whole: {}",
            each.join(", ")
        );
    }
    note_object_types(&mut detail, func, clauses);
    if radare2_variadic_format_counts > 0 {
        let noun = if radare2_variadic_format_counts == 1 {
            "variadic callsite argument count"
        } else {
            "variadic callsite argument counts"
        };
        let _ = write!(
            &mut detail,
            "; {radare2_variadic_format_counts} {noun} supplied by the source's format literals"
        );
    }
    if radare2_prototypes > 0 {
        let noun = if radare2_prototypes == 1 {
            "callee prototype"
        } else {
            "callee prototypes"
        };
        let _ = write!(
            &mut detail,
            "; {radare2_prototypes} {noun} supplied by the source"
        );
    }
    note_arity(&mut detail, &clauses.arity);
    if let Some(unsolved) = &clauses.unsolved_ranges {
        detail.push_str(&unsolved.spelled());
    }
    note_frame_isolation(&mut detail, ledger);
    note_header_linkage(&mut detail, ledger);
    note_landing_pads(&mut detail, landing_pads);
    if let Some(decision) = ledger.and_then(crate::ledger::ObligationLedger::closed_decision) {
        note_closed_world(&mut detail, decision, result.integer_lane_unread);
    }
    if result.second_open {
        detail.push_str("; the result's second register is open: no call read decides it");
    }
    if let Some(cause) = unproven {
        note_unproven(&mut detail, func, cause);
    }
    note_unclaimed_result(&mut detail, &result.state);
    note_unproven_parameters(&mut detail, parameters);
    note_disputed(&mut detail, &result.disputed);
    note_layouts(&mut detail, conflicting, laid_out);
    if radare2_local_names > 0 {
        let noun = if radare2_local_names == 1 {
            "local name"
        } else {
            "local names"
        };
        let _ = write!(
            &mut detail,
            "; {radare2_local_names} {noun} supplied by the source"
        );
    }
    let text = escape_comment_text(&format!("r2dec proof: {detail}"));
    func.proof = Some(text);
}

/// The closed world's decision and what it takes for granted, one clause (D166, D234); every
/// decision assumes at least one premise, listed in `Premise` order.
fn note_closed_world(
    detail: &mut String,
    decision: r2source::SourceClosedDecision,
    integer_lane: bool,
) {
    let assumed = decision.premises().iter().map(|premise| premise.spelled());
    let assumed = assumed.collect::<Vec<_>>().join(", ");
    let clause = closed_world(decision.result, integer_lane);
    let _ = write!(detail, "{clause} (assuming {assumed})");
}

/// The clause spells the decision, never the unproven cause (D721); the integer register alone
/// decided says nothing of the result (D440).
fn closed_world(result: Option<r2source::SourceClosedResult>, integer_lane: bool) -> String {
    use r2source::SourceClosedResult as Closed;
    let result = match result {
        Some(Closed::Read(_)) => Some("; a call reads the result"),
        Some(Closed::ForwardCycle) => Some("; a call returns the result on through a cycle"),
        Some(Closed::Void | Closed::Unread | Closed::DeclaredVoid(_)) => {
            Some("; no call reads the result")
        }
        None => None,
    };
    let lane = integer_lane.then_some("; no call reads the integer result register");
    result.into_iter().chain(lane).collect()
}

/// A result lane where the body's returns contradict the declaration, and what they leave there.
pub type Disputed = (r2source::SourceTypedLane, r2source::SourceBodyLane);

/// The declaration stays, and each lane its body disputes is named (D331): refusal evidence.
fn note_disputed(detail: &mut String, disputed: &[Disputed]) {
    use r2source::{SourceBodyLane as Body, SourceTypedLane as Lane};
    for (lane, body) in disputed {
        let lane = match lane {
            Lane::Integer => "integer",
            Lane::Float => "float",
        };
        let found = match body {
            Body::None => "no return defines",
            Body::Written => "a return defines",
            Body::Open => continue,
        };
        let _ = write!(
            detail,
            "; the declared result is kept against the body: {found} the {lane} result register"
        );
    }
}

/// A parameter spelled at its carrier names why no type is proven (D610).
fn note_unproven_parameters(detail: &mut String, parameters: &[(usize, r2types::PointerRefusal)]) {
    for (index, cause) in parameters {
        let _ = write!(detail, "; parameter {index} is unproven ({})", cause.name());
    }
}

/// Every return of the unproven result, counted once: carried, or a residual (D233).
fn note_unproven(detail: &mut String, func: &CFunction, cause: Option<r2types::UnprovenCause>) {
    let (carried, residual) = crate::prelude::unproven_returns(func);
    let cause = cause.map_or("no return reached", r2types::UnprovenCause::name);
    let _ = write!(
        detail,
        "; the result is unproven ({cause}): {carried} unproven-return carried"
    );
    if residual > 0 {
        let _ = write!(detail, ", {residual} unproven-return residual");
    }
}

/// A result no type may be claimed for, or no return fact states, is named, never read as proven
/// (D833).
fn note_unclaimed_result(detail: &mut String, state: &ResultState) {
    match state {
        ResultState::Refused(refusal) => {
            let refusal = r2types::ResultStanding::refusal_name(*refusal);
            let _ = write!(
                detail,
                "; the result is refused ({refusal}): no type is claimed"
            );
        }
        ResultState::Unstated => detail.push_str("; no return fact states the result"),
        ResultState::Void(_) | ResultState::Decided(_) | ResultState::Unproven(_) => {}
    }
}

/// The header lists what is proven; a floor says more may be passed (D100).
fn note_arity(detail: &mut String, arity: &Arity) {
    if let Some((count, causes)) = &arity.floor {
        let causes = causes.iter().map(floor_cause).collect::<Vec<_>>();
        let _ = write!(
            detail,
            "; the parameters are a floor: at least {count} ({})",
            causes.join(", ")
        );
    }
    if let Some(index) = arity.unclassed {
        let _ = write!(
            detail,
            "; the signature is refused: parameter {index}'s C class is unknown, so the parameters listed are a floor"
        );
    }
}

/// Why the parameters are only a floor, as the proof line words it (D37).
fn floor_cause(cause: &r2source::SourceFloorCause) -> String {
    use r2source::{SourceFloorCause as C, SourceUnprovenCall as U};
    match cause {
        C::UnresolvedTransfer => "a transfer is unresolved".into(),
        C::SupervisorEntry => "a supervisor entry".into(),
        C::ArgumentAreaUnplaced => "the argument area is unplaced".into(),
        C::ArgumentAreaRead => "the argument area is read past the parameters".into(),
        C::ArgumentAreaPastBudget => {
            "the argument area is read past the slots recovery holds".into()
        }
        C::ArgumentAreaEscapes => "an address of the argument area escapes".into(),
        C::RegisterRead => "a register past them is read".into(),
        C::Homed => "a register past them is only homed".into(),
        C::HandedOn(U::Indirect) => "a register past them reaches an indirect call".into(),
        C::HandedOn(U::Unstated(at) | U::Floor(at) | U::Stated(at)) => {
            format!("a register past them reaches the call to {at:#x}")
        }
        C::HandedAbove(U::Indirect) => {
            "a register past them stands above an argument of an indirect call".into()
        }
        C::HandedAbove(U::Unstated(at) | U::Floor(at) | U::Stated(at)) => {
            format!("a register past them stands above an argument of the call to {at:#x}")
        }
        C::Unplaced(_) => "a declared parameter has no location".into(),
        C::AssignedByType => "the convention assigns registers by each argument's type".into(),
    }
}

/// Why a read the rendering spells as a residual has no value C can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnassignedCause {
    /// Held from entry, in storage no convention argument slot delivers.
    Held,
    /// Delivered in an argument slot no recovered parameter admits.
    UnadmittedArgument,
    /// A variadic body's tail register, or the vector count handed with it (`al`).
    VariadicTail,
    /// Declared and never assigned, with no value from entry behind it: a
    /// result a call left in a register nothing claimed, for one.
    Unassigned,
    /// Assigned, but where the block that reads it is not behind its definition: some path to the
    /// read leaves it unassigned.
    NotDominated,
}

impl UnassignedCause {
    /// The cause's stable name in a typed response.
    pub const fn kind(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::UnadmittedArgument => "unadmitted-argument",
            Self::VariadicTail => "variadic-tail",
            Self::Unassigned => "never-assigned",
            Self::NotDominated => "not-dominated",
        }
    }

    /// The proof line's words for `count` reads of this cause.
    pub const fn spelled(self, count: usize) -> &'static str {
        let one = count == 1;
        match self {
            Self::Held => "held from entry",
            Self::UnadmittedArgument if one => "argument slot read with no parameter",
            Self::UnadmittedArgument => "argument slots read with no parameter",
            Self::VariadicTail if one => "variadic tail register",
            Self::VariadicTail => "variadic tail registers",
            Self::Unassigned => "never assigned",
            Self::NotDominated if one => "assigned on only some paths to its read",
            Self::NotDominated => "assigned on only some paths to their reads",
        }
    }
}

/// What a read the rendering left never assigned is owed to, from its SSA definition (D724).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OwedCause {
    /// A certificate says the definition renders no statement, yet a read needs its value.
    Elided(crate::ledger::ElisionReason),
    /// A call's result where no statement assigns it: the call is a gap.
    CallGap,
    /// The definition's statement was not written: a gap stands for it.
    Unwritten,
    /// No instruction defines it: the content at entry, which no parameter admits.
    EntryValue,
    /// A merge each of whose inputs is assigned, owed a copy an edge into it did not write.
    MergeCopy,
    /// Assigned, but not where the read stands: later in the text, or off its dominating path.
    Unordered,
}

impl OwedCause {
    /// The cause's stable name in a typed response.
    pub const fn kind(self) -> &'static str {
        match self {
            Self::Elided(_) => "elided",
            Self::CallGap => "call-gap",
            Self::Unwritten => "unwritten",
            Self::EntryValue => "entry-value",
            Self::MergeCopy => "merge-copy",
            Self::Unordered => "unordered",
        }
    }

    /// The certificate that elided the definition, where one did.
    pub const fn elision(self) -> Option<crate::ledger::ElisionReason> {
        match self {
            Self::Elided(reason) => Some(reason),
            _ => None,
        }
    }

    fn spelled(self) -> String {
        match self {
            Self::Elided(reason) => format!("an elided {reason}"),
            Self::CallGap => "a call gap".into(),
            Self::Unwritten => "an unwritten definition".into(),
            Self::EntryValue => "the entry value".into(),
            Self::MergeCopy => "a merge copy".into(),
            Self::Unordered => "a definition out of order".into(),
        }
    }
}

/// What the owed walk reads of a value's definition (D724).
pub(crate) enum Definition<'a> {
    /// No instruction defines it: the content at entry.
    Entry,
    /// A merge of these inputs, in operand order.
    Merge(&'a [r2ssa::ValueId]),
    /// An operation: why no statement assigns it, where none does, and whether a name holds it.
    Op {
        unassigned: Option<OwedCause>,
        named: bool,
    },
}

/// What each never-assigned read of `reads` is owed to, in order, in `O(values + merge web)`: one
/// condensation of the merges they reach (doc/adr-decompiler-rewrite.md, "The verdict as typed data").
pub(crate) fn owed_to<'a>(
    reads: &[r2ssa::ValueId],
    values: usize,
    written: &dyn Fn(r2ssa::ValueId) -> bool,
    definition: &dyn Fn(r2ssa::ValueId) -> Definition<'a>,
) -> Vec<Owed> {
    use r2ssa::dense::{Condensation, Csr, DenseId, IdMap, IdVec, Node};
    let own = |cause| Owed {
        cause,
        merge: false,
    };
    // An unwritten merge is a node; its row is each input's step in operand order.
    let mut node = IdMap::<r2ssa::ValueId, Node>::new(values);
    let mut pending: Vec<&'a [r2ssa::ValueId]> = Vec::new();
    let mut enter = |value, inputs, pending: &mut Vec<_>| {
        *node.get_or_insert_with(value, || {
            pending.push(inputs);
            Node::from_index(pending.len() - 1)
        })
    };
    let roots: Vec<_> = (reads.iter())
        .map(|&value| match definition(value) {
            Definition::Entry => Err(own(OwedCause::EntryValue)),
            _ if written(value) => Err(own(OwedCause::Unordered)),
            Definition::Op { unassigned, .. } => {
                Err(own(unassigned.unwrap_or(OwedCause::Unwritten)))
            }
            Definition::Merge(inputs) => Ok(enter(value, inputs, &mut pending)),
        })
        .collect();
    let mut steps = Csr::<Node, Result<Node, OwedCause>>::with_capacity(0, 0);
    // Rows are pushed in node order: a node is numbered when it is first reached, after every row before it.
    while steps.len() < pending.len() {
        let inputs = pending[steps.len()];
        let row: Vec<_> = (inputs.iter())
            .filter_map(
                |&input| match merge_input(definition(input), written(input)) {
                    Err(cause) => Some(Err(cause)),
                    Ok([]) => None,
                    Ok(inputs) => Some(Ok(enter(input, inputs, &mut pending))),
                },
            )
            .collect();
        steps.push_row(row);
    }
    let successors = Csr::from_pairs(
        steps.len(),
        (0..steps.len()).map(Node::from_index).flat_map(|from| {
            (steps.get(from).iter()).filter_map(move |step| step.ok().map(|to| (from, to)))
        }),
    );
    let web = Condensation::of(&successors, []);
    // Components close after every component they reach: an input elsewhere is answered, one in
    // this component is not yet (`None`).
    let mut answer = IdVec::filled(web.len(), None);
    for (component, members) in web.components() {
        answer[component] = (members.iter())
            .flat_map(|&member| steps.get(member))
            .find_map(|step| step.map_or_else(Some, |input| answer[web.component(input)]));
    }
    (roots.into_iter())
        .map(|root| match root {
            Err(owed) => owed,
            Ok(node) => answer[web.component(node)].map_or(own(OwedCause::MergeCopy), |cause| {
                Owed { cause, merge: true }
            }),
        })
        .collect()
}

/// What a merge's input owes (`Err`), else the inputs of a merge still owed a copy it stands for.
fn merge_input(definition: Definition<'_>, written: bool) -> Result<&[r2ssa::ValueId], OwedCause> {
    match definition {
        Definition::Entry => Err(OwedCause::EntryValue),
        Definition::Merge(inputs) if !written => Ok(inputs),
        Definition::Op {
            unassigned: Some(cause),
            ..
        } => Err(cause),
        Definition::Op { named: true, .. } if !written => Err(OwedCause::Unwritten),
        Definition::Merge(_) | Definition::Op { .. } => Ok(&[]),
    }
}

/// What one never-assigned read is owed to, and whether a merge stands between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Owed {
    pub cause: OwedCause,
    /// The read is of a merge, and `cause` is one of its inputs'.
    pub merge: bool,
}

/// One object whose every read is now a residual, why, and for a never-assigned one what it is owed to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnassignedRead {
    pub cause: UnassignedCause,
    pub name: String,
    pub owed: Option<Owed>,
}

impl UnassignedRead {
    fn spelled(&self) -> String {
        match self.owed {
            None => self.name.clone(),
            Some(Owed { cause, merge }) => {
                let through = if merge { " through a merge" } else { "" };
                format!("{} owed to {}{through}", self.name, cause.spelled())
            }
        }
    }
}

/// Name the objects whose reads became residuals, by why each had no value.
///
/// A count cannot say which reads it excuses, so each is named.
fn note_unassigned_reads(detail: &mut String, clauses: &ProofClauses) {
    for (cause, reads) in clauses.unassigned() {
        let names = reads.iter().map(UnassignedRead::spelled);
        let _ = write!(
            detail,
            "; {} {}, read as residuals ({})",
            reads.len(),
            cause.spelled(reads.len()),
            names.collect::<Vec<_>>().join(", ")
        );
    }
}

/// The parameters as the header lists them: how many, a floor's count and causes, the first
/// formal no C class is known for (D661); no `Default`, a count is only what a rendering states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arity {
    pub parameters: usize,
    pub floor: Option<(usize, Vec<r2source::SourceFloorCause>)>,
    pub unclassed: Option<u32>,
}

/// What the function returns, as r2types' sealed return fact stands (`r2types::ResultStanding`).
/// No `Default`: a result nothing stated is `Unstated`, never `void` or decided (D833).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultState {
    /// `void` is decided, on this confidence.
    Void(r2source::Confidence),
    /// A type is decided, on this confidence.
    Decided(r2source::Confidence),
    /// Unproven, for the cause given; `None` where no return is reached.
    Unproven(Option<r2types::UnprovenCause>),
    /// No type may be claimed (`r2types::ReturnTypeFact::Refused`).
    Refused(r2types::ReturnTypeRefusal),
    /// No sealed return fact answers, or a decided one states no basis.
    Unstated,
}

impl ResultState {
    /// The state of the sealed return `fact`, read through its one standing.
    pub(crate) fn of(
        fact: Option<&r2types::ReturnTypeFact>,
        artifact: &r2ssa::SsaArtifact,
    ) -> Self {
        let Some(fact) = fact else {
            return Self::Unstated;
        };
        match fact.standing(artifact) {
            Some(r2types::ResultStanding::Decided(confidence))
                if fact.decided() == Some(&r2types::CTypeLike::Void) =>
            {
                Self::Void(confidence)
            }
            Some(r2types::ResultStanding::Decided(confidence)) => Self::Decided(confidence),
            Some(r2types::ResultStanding::Unproven(cause)) => Self::Unproven(cause),
            Some(r2types::ResultStanding::Refused(refusal)) => Self::Refused(refusal),
            None => Self::Unstated,
        }
    }

    /// The confidence a decided result rests on; none where nothing is decided.
    pub const fn confidence(&self) -> Option<&r2source::Confidence> {
        match self {
            Self::Void(confidence) | Self::Decided(confidence) => Some(confidence),
            Self::Unproven(_) | Self::Refused(_) | Self::Unstated => None,
        }
    }

    /// How strongly the result is known: a decided one's grade with no premise granted, else
    /// unknown (D833).
    pub fn grade(&self) -> r2source::Grade {
        self.confidence().map_or(
            r2source::Grade::Unknown,
            r2source::Confidence::ungranted_grade,
        )
    }
}

/// The result's verdict: its state, the second register left open, the integer register alone
/// decided unread (D440) and the lanes the body disputes (D331).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultVerdict {
    pub state: ResultState,
    pub second_open: bool,
    pub integer_lane_unread: bool,
    pub disputed: Vec<Disputed>,
}

impl ResultVerdict {
    const fn unproven(&self) -> Option<Option<r2types::UnprovenCause>> {
        match &self.state {
            ResultState::Unproven(cause) => Some(*cause),
            ResultState::Void(_)
            | ResultState::Decided(_)
            | ResultState::Refused(_)
            | ResultState::Unstated => None,
        }
    }
}

/// The function's own subjects printed at a width or as a pointer because no applied declaration types them
/// (ROADMAP D884), by formal index and by count.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnprovenTypes {
    pub result: bool,
    pub parameters: Vec<usize>,
    pub locals: usize,
    pub members: usize,
}

impl UnprovenTypes {
    /// What `func` prints so, once its declarations are final. `O(declarations)`.
    fn of(func: &CFunction) -> Self {
        let unproven = r2types::holds_unproven;
        let members = func.aggregates.iter().flat_map(|tag| &tag.members);
        Self {
            result: unproven(&func.ret_type),
            parameters: (func.params.iter().enumerate())
                .filter_map(|(index, param)| unproven(&param.ty).then_some(index))
                .collect(),
            locals: (func.locals.iter())
                .filter(|local| unproven(&local.ty))
                .count(),
            members: members.filter(|(ty, _)| unproven(ty)).count(),
        }
    }

    pub const fn count(&self) -> usize {
        self.result as usize + self.parameters.len() + self.locals + self.members
    }

    /// `types of parameter 0 and 3 locals`, in the order the text prints them; none where all are stated.
    fn spelled(&self) -> Option<String> {
        let some = |n: usize, noun: &str| (n > 0).then(|| counted(n, noun));
        let indexes: Vec<_> = self.parameters.iter().map(usize::to_string).collect();
        let parameters = match indexes.len() {
            0 => None,
            1 => Some(format!("parameter {}", indexes[0])),
            _ => Some(format!("parameters {}", indexes.join(" "))),
        };
        let subjects = [
            some(self.members, "member"),
            self.result.then(|| "the result".to_owned()),
            parameters,
            some(self.locals, "local"),
        ];
        let mut subjects: Vec<_> = subjects.into_iter().flatten().collect();
        let last = subjects.pop()?;
        let noun = if self.count() == 1 { "type" } else { "types" };
        Some(match subjects.is_empty() {
            true => format!("{noun} of {last}"),
            false => format!("{noun} of {} and {last}", subjects.join(", ")),
        })
    }
}

/// The interface verdict the proof line and a typed response read, `O(clauses)`; no `Default`, a
/// unit with no body has none (doc/adr-decompiler-rewrite.md, "The verdict as typed data"; D833).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofClauses {
    marked: usize,
    unproven_types: UnprovenTypes,
    /// The printed subjects whose declaration the type graph holds incompletely, with what it lacks.
    unheld_types: Vec<(String, r2source::SourceTypeLoss)>,
    arity: Arity,
    result: ResultVerdict,
    refused_object_types: Vec<String>,
    unassigned: Vec<(UnassignedCause, Vec<UnassignedRead>)>,
    /// The value-range solve that did not settle, so no range past a literal is known (D798).
    unsolved_ranges: Option<UnsolvedRanges>,
    /// `report::source_local_count_unknown` of the body (D886).
    source_local_count_unknown: bool,
    /// `goto` writes a cycle with more than one entry, so the loops printed are not all (D910).
    loop_count_incomplete: bool,
}

/// Where the value-range solve stopped (`r2ssa::RangeRefusal`), by address and SSA name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsolvedRanges {
    pub refusal: r2ssa::RangeRefusal,
    /// The address of the block the refusal names.
    pub at: u64,
    /// The value it names, as SSA spells it; `None` for a loop head or a guard environment.
    pub value: Option<String>,
}

impl UnsolvedRanges {
    /// The artifact's refusal, located: `O(1)`.
    pub(crate) fn of(artifact: &r2ssa::SsaArtifact) -> Option<Self> {
        let graph = artifact.graph();
        let refusal = artifact.values().refusal()?;
        let (block, value) = match refusal {
            r2ssa::RangeRefusal::BoundBroken { head, .. } => (head, None),
            r2ssa::RangeRefusal::ReadBeforeWriter { block, value } => (block, value),
            r2ssa::RangeRefusal::Stalled { block } => (block, None),
        };
        Some(Self {
            refusal,
            at: graph.blocks.get(block.0 as usize)?.addr,
            value: value
                .and_then(|value| Some(graph.values.get(value.0 as usize)?.var.display_name())),
        })
    }

    /// The kind `pddj` states.
    pub const fn kind(&self) -> &'static str {
        match self.refusal {
            r2ssa::RangeRefusal::BoundBroken { .. } => "bound-broken",
            r2ssa::RangeRefusal::ReadBeforeWriter { .. } => "read-before-writer",
            r2ssa::RangeRefusal::Stalled { .. } => "stalled",
        }
    }

    fn spelled(&self) -> String {
        let at = self.at;
        let why = match (self.refusal, &self.value) {
            (r2ssa::RangeRefusal::BoundBroken { limit, .. }, _) => {
                format!("the loop at {at:#x} still moved after {limit} runs")
            }
            (r2ssa::RangeRefusal::ReadBeforeWriter { .. }, Some(value)) => {
                format!("{value} at {at:#x} is read before its writer")
            }
            (r2ssa::RangeRefusal::ReadBeforeWriter { .. }, None) => {
                format!("a guard at {at:#x} is read before its writer")
            }
            (r2ssa::RangeRefusal::Stalled { .. }, _) => {
                format!("the walk past {at:#x} stalled")
            }
        };
        format!("; value ranges unsolved: {why}, so no range past a literal is known")
    }
}

/// What `r2ssa` leaves open of a function, as its verdict states it.
#[derive(Debug, Clone, Default)]
pub(crate) struct OpenAnalysis {
    unsolved_ranges: Option<UnsolvedRanges>,
    /// A cycle has more than one entry, so `goto` writes it (D910).
    unstructured_cycle: bool,
}

impl OpenAnalysis {
    pub(crate) fn of(artifact: &r2ssa::SsaArtifact) -> Self {
        Self {
            unsolved_ranges: UnsolvedRanges::of(artifact),
            unstructured_cycle: !(artifact.structured().unstructured_cycle_blocks).is_empty(),
        }
    }
}

impl ProofClauses {
    /// The verdict of `func`, whose body and declarations are final, with the reads left unassigned
    /// and what `r2ssa` leaves open in it.
    pub(crate) fn of(
        func: &CFunction,
        unassigned: &[UnassignedRead],
        arity: Arity,
        result: ResultVerdict,
        open: OpenAnalysis,
    ) -> Self {
        let refused_object_types = (func.extern_objects.iter())
            .filter(|object| object.type_fact.is_none() && object.type_refusal.is_some())
            .map(|object| object.name.clone())
            .collect();
        let mut by_cause: Vec<(UnassignedCause, Vec<UnassignedRead>)> = Vec::new();
        let mut reads = unassigned.to_vec();
        reads.sort();
        for read in reads {
            match by_cause.last_mut() {
                Some((cause, names)) if *cause == read.cause => names.push(read),
                _ => by_cause.push((read.cause, vec![read])),
            }
        }
        Self {
            // Each residual is a construct the rendering says it did not prove, and it traps where
            // it stands: a residual call, or a marked gap.
            marked: crate::prelude::count_residuals(func),
            unproven_types: UnprovenTypes::of(func),
            unheld_types: Vec::new(),
            arity,
            result,
            refused_object_types,
            unassigned: by_cause,
            unsolved_ranges: open.unsolved_ranges,
            source_local_count_unknown: crate::report::source_local_count_unknown(func),
            loop_count_incomplete: open.unstructured_cycle,
        }
    }

    /// The same verdict, naming each declaration of `unheld` whose subject prints unproven (D890).
    pub(crate) fn with_unheld(mut self, unheld: &r2types::UnheldTypes) -> Self {
        let printed = &self.unproven_types;
        let result =
            (unheld.result.filter(|_| printed.result)).map(|loss| ("the result".to_owned(), loss));
        let parameters = (unheld.parameters.iter())
            .filter(|(index, _)| printed.parameters.contains(index))
            .map(|(index, loss)| (format!("parameter {index}"), *loss));
        self.unheld_types = result.into_iter().chain(parameters).collect();
        self
    }

    /// Each printed subject whose declaration the type graph holds incompletely, and what it lacks.
    pub fn unheld_types(&self) -> &[(String, r2source::SourceTypeLoss)] {
        &self.unheld_types
    }

    /// The constructs marked as residuals in the body.
    pub const fn marked(&self) -> usize {
        self.marked
    }

    /// The function's own subjects no applied declaration types.
    pub const fn unproven_types(&self) -> &UnprovenTypes {
        &self.unproven_types
    }

    pub const fn arity(&self) -> &Arity {
        &self.arity
    }

    pub const fn result(&self) -> &ResultVerdict {
        &self.result
    }

    /// Where the value-range solve stopped, if it did not settle.
    pub const fn unsolved_ranges(&self) -> Option<&UnsolvedRanges> {
        self.unsolved_ranges.as_ref()
    }

    /// Whether the source's local count is unknown, as the declarations' origins state (D886).
    pub const fn source_local_count_unknown(&self) -> bool {
        self.source_local_count_unknown
    }

    /// Whether some cycle is written with `goto`, which counts as no loop (D910).
    pub const fn loop_count_incomplete(&self) -> bool {
        self.loop_count_incomplete
    }

    /// The data objects whose type was refused, by name, in declaration order.
    pub fn refused_object_types(&self) -> &[String] {
        &self.refused_object_types
    }

    /// Each cause a read was left unassigned for, with the reads, in cause order.
    pub fn unassigned(&self) -> &[(UnassignedCause, Vec<UnassignedRead>)] {
        &self.unassigned
    }
}

/// Statements the body holds, counting the ones nested inside control flow.
fn count_body_statements(stmts: &[CStmt]) -> usize {
    fn visit(stmt: &CStmt) -> usize {
        match stmt.unobserved() {
            // A gap marks a cell that was not rendered; it is not one of
            // the statements the proof line counts as body.
            CStmt::Comment(_) | CStmt::Empty | CStmt::Gap(_) => 0,
            CStmt::Block(inner) => inner.iter().map(visit).sum(),
            CStmt::If {
                then_body,
                else_body,
                ..
            } => 1 + visit(then_body) + else_body.as_deref().map(visit).unwrap_or(0),
            CStmt::While { body, .. } | CStmt::DoWhile { body, .. } => 1 + visit(body),
            CStmt::For { init, body, .. } => {
                1 + init.as_deref().map(visit).unwrap_or(0) + visit(body)
            }
            CStmt::Switch { cases, default, .. } => {
                1 + cases
                    .iter()
                    .map(|case| case.body.iter().map(visit).sum::<usize>())
                    .sum::<usize>()
                    + default
                        .as_ref()
                        .map(|body| body.iter().map(visit).sum::<usize>())
                        .unwrap_or(0)
            }
            _ => 1,
        }
    }
    stmts.iter().map(visit).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A floor says whether a register reaches a call or stands above one of its arguments.
    #[test]
    fn a_floor_cause_names_its_call() {
        use r2source::{SourceFloorCause as C, SourceUnprovenCall as U};
        let causes = [
            C::HandedOn(U::Stated(0x40)),
            C::HandedAbove(U::Stated(0x40)),
            C::HandedAbove(U::Indirect),
        ];
        assert_eq!(
            causes.each_ref().map(floor_cause),
            [
                "a register past them reaches the call to 0x40",
                "a register past them stands above an argument of the call to 0x40",
                "a register past them stands above an argument of an indirect call",
            ]
        );
    }

    /// The lead clause counts the residuals and names what no applied declaration states.
    #[test]
    fn the_lead_clause_names_what_is_unproven() {
        let none = UnprovenTypes::default();
        assert_eq!(
            marked(0, &none, false, false),
            "no individual construct is marked"
        );
        assert_eq!(
            marked(2, &none, false, false),
            "2 constructs are marked below"
        );
        let count = "the source local count is unknown";
        assert_eq!(marked(0, &none, true, false), count);
        let both = format!("1 construct is marked below, and {count}");
        assert_eq!(marked(1, &none, true, false), both);
        let loops =
            "the loop count is incomplete because goto writes a cycle with more than one entry";
        assert_eq!(marked(0, &none, false, true), loops);
        let both = format!("{count}, and {loops}");
        assert_eq!(marked(0, &none, true, true), both);
        let types = |result, parameters, locals, members| UnprovenTypes {
            result,
            parameters,
            locals,
            members,
        };
        let stated = |types: UnprovenTypes| marked(0, &types, false, false);
        let cases = [
            (types(true, vec![], 0, 0), "type of the result"),
            (types(false, vec![1], 0, 0), "type of parameter 1"),
            (types(false, vec![], 1, 0), "type of 1 local"),
            (types(false, vec![], 0, 1), "type of 1 member"),
            (types(false, vec![], 2, 0), "types of 2 locals"),
            (
                types(false, vec![0], 1, 0),
                "types of parameter 0 and 1 local",
            ),
        ];
        for (types, spelled) in cases {
            assert_eq!(
                stated(types),
                format!("no applied declaration states the {spelled}")
            );
        }
        assert_eq!(
            marked(2, &types(true, vec![0, 2], 1, 3), true, false),
            "2 constructs are marked below, no applied declaration states the types of 3 members, \
             the result, parameters 0 2 and 1 local, and the source local count is unknown"
        );
    }
    use r2ssa::ValueId;

    fn v(id: u32) -> ValueId {
        ValueId(id)
    }

    /// The owed walk over a table of definitions: values 0..=9, `written` those listed.
    fn walk(read: u32, table: &[(u32, Definition<'_>)], written: &[u32]) -> Owed {
        let definition = |value: ValueId| match table.iter().find(|(id, _)| v(*id) == value) {
            Some((_, Definition::Entry)) | None => Definition::Entry,
            Some((_, Definition::Merge(inputs))) => Definition::Merge(inputs),
            Some((_, Definition::Op { unassigned, named })) => Definition::Op {
                unassigned: *unassigned,
                named: *named,
            },
        };
        let written = |value: ValueId| written.contains(&value.0);
        let owed = owed_to(&[v(read)], 10, &written, &definition);
        assert_eq!(owed.len(), 1);
        owed[0]
    }

    const fn op(unassigned: Option<OwedCause>, named: bool) -> Definition<'static> {
        Definition::Op { unassigned, named }
    }

    /// A read of each merge of a chain of `n`, the last owed a call gap: one condensation answers
    /// every read, `O(n)` definitions read in all where a walk per read read `O(n²)` (D724).
    #[test]
    fn reads_over_one_merge_chain_read_each_definition_a_bounded_number_of_times() {
        let n = 256u32;
        let next: Vec<[ValueId; 1]> = (0..n).map(|id| [v(id + 1)]).collect();
        let reads = std::cell::Cell::new(0usize);
        let definition = |value: ValueId| {
            reads.set(reads.get() + 1);
            match value.0 {
                id if id < n => Definition::Merge(&next[id as usize]),
                _ => op(Some(OwedCause::CallGap), false),
            }
        };
        let chain: Vec<_> = (0..n).map(v).collect();
        let owed = owed_to(&chain, n as usize + 1, &|_| false, &definition);
        let gap = Owed {
            cause: OwedCause::CallGap,
            merge: true,
        };
        assert!(owed.iter().all(|owed| *owed == gap));
        assert!(
            reads.get() <= 2 * n as usize + 1,
            "{} definitions read for {n} reads over {n} merges",
            reads.get()
        );
    }

    /// Each definition answers for a read of it directly, and a merge for its first input in
    /// operand order that no statement assigns, through merges and around a cycle (D724).
    #[test]
    fn a_read_is_owed_to_its_definition_or_a_merges_first_unassigned_input() {
        let own = |cause| Owed {
            cause,
            merge: false,
        };
        let merged = |cause| Owed { cause, merge: true };
        let clobber = OwedCause::Elided(crate::ledger::ElisionReason::UnclaimedCallClobber);
        assert_eq!(walk(0, &[], &[]), own(OwedCause::EntryValue));
        assert_eq!(
            walk(0, &[(0, op(None, true))], &[]),
            own(OwedCause::Unwritten)
        );
        assert_eq!(
            walk(0, &[(0, op(Some(OwedCause::CallGap), true))], &[]),
            own(OwedCause::CallGap)
        );
        assert_eq!(
            walk(0, &[(0, op(None, true))], &[0]),
            own(OwedCause::Unordered)
        );
        let inputs = [v(1), v(2)];
        let table = |first, second| [(0, Definition::Merge(&inputs)), (1, first), (2, second)];
        assert_eq!(
            walk(0, &table(op(None, true), op(Some(clobber), false)), &[1]),
            merged(clobber)
        );
        assert_eq!(
            walk(0, &table(op(None, true), op(None, true)), &[1]),
            merged(OwedCause::Unwritten)
        );
        assert_eq!(
            walk(0, &table(op(None, false), op(None, true)), &[2]),
            own(OwedCause::MergeCopy)
        );
        assert_eq!(
            walk(0, &table(op(None, true), op(None, true)), &[1, 2]),
            own(OwedCause::MergeCopy)
        );
        assert_eq!(
            walk(0, &table(op(None, true), op(None, true)), &[0, 1]),
            own(OwedCause::Unordered)
        );
        assert_eq!(
            walk(
                0,
                &[(0, Definition::Merge(&inputs)), (2, op(None, true))],
                &[2]
            ),
            merged(OwedCause::EntryValue)
        );
        // A merge of a merge still owed a copy answers for that merge's inputs; a written one does not.
        let inner = [v(3), v(0)];
        let nested = |written: &[u32]| {
            let table = [
                (0, Definition::Merge(&inputs)),
                (1, Definition::Merge(&inner)),
                (2, op(None, true)),
                (3, op(Some(OwedCause::CallGap), true)),
            ];
            walk(0, &table, written)
        };
        assert_eq!(nested(&[2]), merged(OwedCause::CallGap));
        assert_eq!(nested(&[1, 2]), own(OwedCause::MergeCopy));
    }

    /// A cause's typed name, its elision, and its words on the proof line.
    #[test]
    fn an_owed_cause_names_itself_and_its_elision() {
        let base = crate::ledger::ElisionReason::DeadStackBase;
        let causes = [
            (
                OwedCause::Elided(base),
                "elided",
                "an elided dead-stack-base",
            ),
            (OwedCause::CallGap, "call-gap", "a call gap"),
            (OwedCause::Unwritten, "unwritten", "an unwritten definition"),
            (OwedCause::EntryValue, "entry-value", "the entry value"),
            (OwedCause::MergeCopy, "merge-copy", "a merge copy"),
            (
                OwedCause::Unordered,
                "unordered",
                "a definition out of order",
            ),
        ];
        for (cause, kind, spelled) in causes {
            assert_eq!((cause.kind(), cause.spelled()), (kind, spelled.to_owned()));
            assert_eq!(cause.elision(), (kind == "elided").then_some(base));
        }
    }

    /// The verdict groups its reads by cause, counts the residuals the body marks, and the proof
    /// line is spelled from it: each read with what it is owed to, the floor and its causes.
    #[test]
    fn the_proof_line_is_spelled_from_the_verdict() {
        let mut func = CFunction::new("f", crate::ast::CType::Void);
        let residual = crate::prelude::residual(
            &crate::ast::CType::Int {
                bits: 64,
                signedness: r2types::Signedness::Unsigned,
            },
            crate::prelude::ResidualCause::NeverAssigned,
        );
        func.body = vec![CStmt::Expr(residual.expect("a residual"))];
        let read = |cause, name: &str, owed| UnassignedRead {
            cause,
            name: name.to_owned(),
            owed,
        };
        let gap = Some(Owed {
            cause: OwedCause::CallGap,
            merge: false,
        });
        let base = Some(Owed {
            cause: OwedCause::Elided(crate::ledger::ElisionReason::DeadStackBase),
            merge: true,
        });
        let reads = [
            read(UnassignedCause::Unassigned, "RAX_2", gap),
            read(UnassignedCause::Held, "RCX_0", None),
            read(UnassignedCause::Unassigned, "RDX_1", base),
        ];
        let arity = Arity {
            parameters: 2,
            floor: Some((2, vec![r2source::SourceFloorCause::UnresolvedTransfer])),
            unclassed: None,
        };
        let clauses =
            ProofClauses::of(&func, &reads, arity, void_result(), OpenAnalysis::default());
        assert_eq!(clauses.marked(), 1);
        let groups = (clauses.unassigned().iter()).map(|(cause, reads)| (*cause, reads.len()));
        let groups = groups.collect::<Vec<_>>();
        assert_eq!(
            groups,
            [(UnassignedCause::Held, 1), (UnassignedCause::Unassigned, 2)]
        );
        note_unproven_constructs(
            &mut func,
            None,
            0,
            0,
            0,
            (&clauses, (0, 0, 0), &[][..], &[][..]),
            0,
        );
        let proof = func.proof.expect("a proof line");
        let said = [
            "r2dec proof: 1 construct is marked below",
            "; 1 held from entry, read as residuals (RCX_0)",
            "; 2 never assigned, read as residuals (RAX_2 owed to a call gap, RDX_1 owed to an elided dead-stack-base through a merge)",
            "; the parameters are a floor: at least 2 (a transfer is unresolved)",
        ];
        for said in said {
            assert!(proof.contains(said), "{said}: {proof}");
        }
    }

    /// A test's verdict stating no parameters.
    const fn no_parameters() -> Arity {
        Arity {
            parameters: 0,
            floor: None,
            unclassed: None,
        }
    }

    /// A test's verdict of a `void` the boundary certified.
    fn void_result() -> ResultVerdict {
        ResultVerdict {
            state: ResultState::Void(r2source::Basis::Certified.into()),
            second_open: false,
            integer_lane_unread: false,
            disputed: Vec::new(),
        }
    }

    /// The result state reads the sealed fact's standing: none sealed is unstated, never `void`; a
    /// refusal and an unproven result grade unknown, never proven (D724, D833).
    #[test]
    fn the_result_state_reads_the_return_fact() {
        let mut block = r2il::R2ILBlock::new(0x1000, 1);
        block.push(r2il::R2ILOp::Return {
            target: r2il::Varnode::register(0x40, 8),
        });
        let artifact = r2ssa::SsaArtifact::raw(&[block], None).expect("an artifact");
        assert_eq!(ResultState::of(None, &artifact), ResultState::Unstated);
        let unproven = r2types::ReturnTypeFact::Unproven {
            carrier: None,
            cause: None,
            spelled: false,
        };
        let state = ResultState::of(Some(&unproven), &artifact);
        assert_eq!(state, ResultState::Unproven(None));
        let refusal = r2types::ReturnTypeRefusal::UntypedReturn;
        let refused = r2types::ReturnTypeFact::Refused {
            refusal,
            carrier: Some(r2types::CTypeLike::uint(64)),
        };
        let refused = ResultState::of(Some(&refused), &artifact);
        assert_eq!(refused, ResultState::Refused(refusal));
        for state in [ResultState::Unstated, state, refused] {
            assert_eq!(state.grade(), r2source::Grade::Unknown, "{state:?}");
        }
        let void = r2types::ReturnTypeFact::Decided {
            ty: r2types::PrintedType::undeclared(&r2types::CTypeLike::Void),
            by: r2types::ReturnTypeEvidence::VoidBoundary,
        };
        let void = ResultState::of(Some(&void), &artifact);
        assert_eq!(void, ResultState::Void(r2source::Basis::Certified.into()));
        assert_eq!(void.grade(), r2source::Grade::Proven);
        let solved = r2types::ReturnTypeFact::Decided {
            ty: r2types::PrintedType::undeclared(&r2types::CTypeLike::uint(64)),
            by: r2types::ReturnTypeEvidence::Exits,
        };
        let solved = ResultState::of(Some(&solved), &artifact);
        assert_eq!(solved, ResultState::Decided(r2source::Basis::Solved.into()));
    }

    /// The clause follows the decision: every Read is read whatever leaves the result unproven, a
    /// forwarding cycle is named, and the integer lane alone says nothing of the result (D440, D721).
    #[test]
    fn the_closed_world_clause_names_what_the_calls_decided() {
        use r2source::{SourceClosedResult as Closed, SourceReadLanes};
        let reads = "; a call reads the result";
        let unread = "; no call reads the result";
        let lane = "; no call reads the integer result register";
        let read = Some(Closed::Read(SourceReadLanes::Integer));
        assert_eq!(closed_world(read, false), reads);
        let float = Some(Closed::Read(SourceReadLanes::Float { bytes: 8 }));
        assert_eq!(closed_world(float, true), format!("{reads}{lane}"));
        assert_eq!(closed_world(None, true), lane);
        assert_eq!(closed_world(Some(Closed::Unread), false), unread);
        assert_eq!(closed_world(Some(Closed::Void), false), unread);
        let cycle = closed_world(Some(Closed::ForwardCycle), false);
        assert_eq!(cycle, "; a call returns the result on through a cycle");
    }

    /// The proof line reads the decision the ledger carries: a Read rests on the ub-free source
    /// alone, and an Unread on the closed world (ruling 2026-12-02).
    #[test]
    fn the_proof_line_spells_the_ledgers_closed_decision() {
        use r2source::{SourceClosedDecision, SourceClosedResult as Closed, SourceReadLanes};
        let ledger = |result| {
            let mut block = r2il::R2ILBlock::new(0x1000, 4);
            block.push(r2il::R2ILOp::Return {
                target: r2il::Varnode::register(0, 8),
            });
            let artifact = r2ssa::SsaArtifact::raw(&[block], None).expect("an artifact");
            let decided = SourceClosedDecision {
                result: Some(result),
                integer_unread: false,
                through_slot: false,
            };
            crate::ledger::ObligationLedger::over([], artifact.graph())
                .with_closed_decision(Some(decided))
        };
        let line = |result| {
            let mut func = CFunction::new("f", crate::ast::CType::uint(32));
            func.body.push(CStmt::Break);
            let clauses = ProofClauses::of(
                &func,
                &[],
                no_parameters(),
                void_result(),
                OpenAnalysis::default(),
            );
            let parameters = (&clauses, (0, 0, 0), &[][..], &[][..]);
            let ledger = ledger(result);
            note_unproven_constructs(&mut func, Some(&ledger), 0, 0, 0, parameters, 0);
            func.proof.expect("the proof line")
        };
        let read = line(Closed::Read(SourceReadLanes::Integer));
        assert!(
            read.contains("; a call reads the result (assuming ub-free)"),
            "{read}"
        );
        let unread = line(Closed::Unread);
        let closed = "; no call reads the result (assuming closed-world)";
        assert!(unread.contains(closed), "{unread}");
    }

    /// A formal whose C class is unknown refuses the signature: the header lists the formals before
    /// it as a floor and never spells `(void)`, which states no parameters (C17 6.7.6.3p10, D661).
    #[test]
    fn an_unclassed_formal_refuses_the_signature_and_never_spells_void() {
        let mut func = CFunction::new("f", crate::ast::CType::Void);
        func.params_known = false;
        let arity = Arity {
            unclassed: Some(0),
            ..no_parameters()
        };
        let clauses = ProofClauses::of(&func, &[], arity, void_result(), OpenAnalysis::default());
        let parameters = (&clauses, (0, 0, 0), &[][..], &[][..]);
        note_unproven_constructs(&mut func, None, 0, 0, 0, parameters, 0);
        let mut codegen =
            crate::codegen::CodeGenerator::new(crate::codegen::CodeGenConfig::default());
        let ready = crate::codegen::prepare_function_for_emission(func);
        let code = codegen.generate_function(&ready);
        assert!(code.contains("void f()"), "{code}");
        assert!(code.contains("parameter 0's C class is unknown"), "{code}");
    }

    /// A range solve that did not settle is named on the proof line by where it stopped (D798).
    #[test]
    fn an_unsolved_range_solve_is_named_on_the_proof_line() {
        let mut func = CFunction::new("f", crate::ast::CType::Void);
        func.body.push(CStmt::Return(None));
        let unsolved = |refusal, value: Option<&str>| UnsolvedRanges {
            refusal,
            at: 0x1010,
            value: value.map(str::to_owned),
        };
        let head = r2ssa::graph::BlockId(1);
        let cases = [
            (
                unsolved(r2ssa::RangeRefusal::BoundBroken { head, limit: 6 }, None),
                "value ranges unsolved: the loop at 0x1010 still moved after 6 runs",
            ),
            (
                unsolved(
                    r2ssa::RangeRefusal::ReadBeforeWriter {
                        block: head,
                        value: Some(r2ssa::ValueId(3)),
                    },
                    Some("rax_2"),
                ),
                "value ranges unsolved: rax_2 at 0x1010 is read before its writer",
            ),
            (
                unsolved(r2ssa::RangeRefusal::Stalled { block: head }, None),
                "value ranges unsolved: the walk past 0x1010 stalled",
            ),
        ];
        for ((unsolved, spelled), kind) in
            cases
                .into_iter()
                .zip(["bound-broken", "read-before-writer", "stalled"])
        {
            assert_eq!(unsolved.kind(), kind);
            let mut func = func.clone();
            let verdict = void_result();
            let open = OpenAnalysis {
                unsolved_ranges: Some(unsolved.clone()),
                ..OpenAnalysis::default()
            };
            let clauses = ProofClauses::of(&func, &[], no_parameters(), verdict, open);
            assert_eq!(clauses.unsolved_ranges(), Some(&unsolved));
            assert!(
                !clauses.source_local_count_unknown(),
                "no local is declared"
            );
            let parameters = (&clauses, (0, 0, 0), &[][..], &[][..]);
            note_unproven_constructs(&mut func, None, 0, 0, 0, parameters, 0);
            let proof = func.proof.expect("a proof line");
            assert!(proof.contains(spelled), "{proof}");
        }
    }

    /// The verdict carries the local count's doubt: none without a local, one where r2dec made it (D886).
    #[test]
    fn the_verdict_states_whether_the_local_count_is_known() {
        let unknown = |func: &crate::ast::CFunction| {
            ProofClauses::of(
                func,
                &[],
                no_parameters(),
                void_result(),
                OpenAnalysis::default(),
            )
            .source_local_count_unknown()
        };
        let mut func = crate::ast::CFunction::new("f", crate::ast::CType::Void);
        assert!(!unknown(&func));
        let role = crate::symbol::SymbolRole::Carrier;
        let name = (func.symbols.borrow_mut()).declare("rax_1", crate::ast::CType::uint(32), role);
        let ty = crate::ast::CType::uint(32);
        func.body.push(crate::ast::CStmt::Decl {
            ty,
            name,
            init: None,
        });
        assert!(unknown(&func));
    }

    /// The verdict states the loop count incomplete where a cycle has more than one entry, and only
    /// there; the line says it once, after the other clauses (D910).
    #[test]
    fn the_verdict_states_whether_the_loop_count_is_complete() {
        for cycle in [false, true] {
            let mut func = CFunction::new("f", crate::ast::CType::Void);
            func.body.push(CStmt::Break);
            let open = OpenAnalysis {
                unstructured_cycle: cycle,
                ..OpenAnalysis::default()
            };
            let clauses = ProofClauses::of(&func, &[], no_parameters(), void_result(), open);
            assert_eq!(clauses.loop_count_incomplete(), cycle);
            let parameters = (&clauses, (0, 0, 0), &[][..], &[][..]);
            note_unproven_constructs(&mut func, None, 0, 0, 0, parameters, 0);
            let proof = func.proof.expect("a proof line");
            let stated = proof.matches("the loop count is incomplete").count();
            assert_eq!(stated, usize::from(cycle), "{proof}");
        }
    }

    /// Each premise in its own clause: a check's own among the compiler-inserted columns, header
    /// linkage apart (D701), a premise of the function alone no check's (D800).
    #[test]
    fn header_linkage_is_its_own_clause_and_no_compiler_inserted_premise() {
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(r2il::R2ILOp::Return {
            target: r2il::Varnode::register(0, 8),
        });
        let artifact = r2ssa::SsaArtifact::raw(&[block], None).expect("an artifact");
        let premises = [Premise::UbFreeSource, Premise::HeaderLinkage]
            .into_iter()
            .collect();
        let ledger =
            crate::ledger::ObligationLedger::over([], artifact.graph()).with_premises(premises);
        let closure = crate::ledger::LedgerClosure {
            compiler_inserted: 1,
            ..Default::default()
        };
        assert_eq!(proof_columns(&closure, &ledger), ", 1 compiler-inserted");
        let ledger = ledger.with_inserted_premises([Premise::UbFreeSource].into_iter().collect());
        let columns = proof_columns(&closure, &ledger);
        assert_eq!(columns, ", 1 compiler-inserted (assuming ub-free)");
        let mut detail = String::new();
        note_header_linkage(&mut detail, Some(&ledger));
        assert!(
            detail.ends_with("declare it (assuming header-linkage)"),
            "{detail}"
        );
        let mut none = String::new();
        note_header_linkage(&mut none, None);
        assert!(none.is_empty());
    }
}
