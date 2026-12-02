//! One resolved body per function, as queries (doc/adr-resolved-bodies.md, P6 and P7): resolved
//! against its result owners, a cycle's results their least fixpoint; its arity `Arity`'s (D694).

use std::collections::BTreeSet;
use std::sync::Arc;

use r2source::{
    SourceFunctionInterface, SourceParameterLocation, SourceResultCause, SourceResultSeed,
    SourceUnprovenResult, SourceUnstatedCall,
};

use super::analysis::{CalleeReads, Shared, callee_read};
use super::arity::Arity;
use super::{ProgramInputs, Source, View};
use crate::native::{CalleeRead, Stated};
use crate::query::db::{Db, Query, Retention};
use r2ssa::call_reads::StackWrites;
use r2ssa::dense::Reached;

/// A function by its entry and whether it is Thumb.
type Node = (u64, bool);

/// The strongly connected component a function is in, over the edges to its result owners. SM's
/// summaries reuse it (ROADMAP P7, SM).
pub(super) struct Component;

/// A component's members in address order, shared by every member's answer: O(k) for k members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Members {
    pub(super) members: std::rc::Rc<[Node]>,
}

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for Component {
    type Key = Node;
    type Value = Members;
    const NAME: &'static str = "component";
    const RETENTION: Retention = Retention::Held;

    /// r2ssa's one condensation of what `root` reaches over owner edges, O(V + E); every
    /// component it closes is deposited.
    fn compute(db: &Db<ProgramInputs<S>>, &root: &Node) -> Members {
        let view = View::new(db, true);
        let reached = Reached::from(root, |node| owners(db, &view, node));
        let condensation = reached.condensation();
        db.note_condensed(condensation.visits());
        let own = condensation.component(reached.root());
        let mut answers = Vec::new();
        let mut held = None;
        for (component, members) in condensation.components() {
            let members = Members {
                members: members.iter().map(|node| reached.key(*node)).collect(),
            };
            if component == own {
                held = Some(members);
                continue;
            }
            let each = members.members.iter();
            answers.extend(each.map(|node| (*node, members.clone())));
        }
        db.deposit::<Component>(answers);
        held.expect("the root is in a component")
    }
}

/// The bodies whose statement could prove this function's result, resolved alone; an import's is
/// its declaration's.
fn owners<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    view: &View<'_, S>,
    node: Node,
) -> Vec<Node> {
    let read = db
        .get::<CalleeReads>(&node)
        .expect("a read asks for no resolution");
    bodies(view, &read.0)
}

/// The bodies among a read's result owners, in address order, each in the instruction set it is
/// entered in.
fn bodies<S: Source + Sync + 'static>(view: &View<'_, S>, read: &CalleeRead) -> Vec<Node> {
    owned_bodies(view, result_owners(read.interface.as_ref()))
}

/// The bodies among `owners`, in address order, each in the instruction set it is entered in.
fn owned_bodies<S: Source + Sync + 'static>(
    view: &View<'_, S>,
    owners: BTreeSet<u64>,
) -> Vec<Node> {
    let owners = owners.into_iter();
    let bodies =
        owners.filter(|owner| crate::native::AloneProgram::import_at(view, *owner).is_none());
    bodies.map(|owner| (owner, view.thumb_at(owner))).collect()
}

/// The callees whose stated result could prove an interface's: none where any cause is not a
/// call to a named callee (D37). O(causes).
fn result_owners(interface: Option<&SourceFunctionInterface>) -> BTreeSet<u64> {
    let unproven = interface.and_then(SourceFunctionInterface::unproven_result);
    let owners = unproven.into_iter().flat_map(SourceUnprovenResult::causes);
    let owners = owners.map(|cause| match cause {
        SourceResultCause::Returned(SourceUnstatedCall::Direct(callee))
        | SourceResultCause::Tailed(SourceUnstatedCall::Direct(callee)) => Some(*callee),
        SourceResultCause::Returned(SourceUnstatedCall::Indirect)
        | SourceResultCause::Tailed(SourceUnstatedCall::Indirect)
        | SourceResultCause::TailsDisagree
        | SourceResultCause::NoReturn
        | SourceResultCause::Clobbered
        | SourceResultCause::HandedBack
        | SourceResultCause::Ambiguous
        | SourceResultCause::Undefined
        | SourceResultCause::Written
        | SourceResultCause::Unread
        | SourceResultCause::ForwardCycle
        | SourceResultCause::LanesUnbounded
        | SourceResultCause::Unstated => None,
    });
    owners.collect::<Option<_>>().unwrap_or_default()
}

/// One function resolved against the resolved callees its result waits on, at its settled arity.
pub(super) struct Resolved;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for Resolved {
    type Key = Node;
    type Value = Shared<CalleeRead>;
    const NAME: &'static str = "resolved";
    const RETENTION: Retention = Retention::Held;

    /// Work: one preparation per function whose result an owner outside its component could prove
    /// or the closed world decides, and a cycle's result fixpoint (`least_fixpoint`).
    fn compute(db: &Db<ProgramInputs<S>>, &node: &Node) -> Shared<CalleeRead> {
        // A closed seal may read a held decision; a decision never reads a closed seal.
        if db.running("call-boundary") > 0 {
            db.defect(format_args!(
                "call-boundary reached resolved {:#x} at arity",
                node.0
            ));
        }
        // A register effect reads its body's lift alone (doc/adr-result-side.md, section 5).
        if db.running("register-effects") > 0 {
            db.defect(format_args!(
                "register-effects reached resolved {:#x}",
                node.0
            ));
        }
        let alone = db
            .get::<CalleeReads>(&node)
            .expect("a read asks for no resolution");
        let view = View::new(db, true);
        let owners = bodies(&view, &alone.0);
        if owners.is_empty() {
            return closed_alone(db, &view, node, &alone);
        }
        let cycle = db
            .get::<Component>(&node)
            .expect("a component asks for no resolution");
        if result_open(&alone.0, &cycle.members) {
            return least_fixpoint(db, &view, &cycle.members, node);
        }
        outside_resolved(db, node, &alone, &cycle.members)
    }
}

/// Whether an owner's read states its result: what resolving again against it could prove.
fn proves(read: &CalleeRead) -> bool {
    let Some(interface) = read.interface.as_ref() else {
        return false;
    };
    read.facts.is_ok() && interface.return_kind() != r2source::SourceFunctionReturn::Unproven
}

/// A function resolved against its owners outside its component, or alone where none of them
/// states its result.
fn outside_resolved<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    node: Node,
    alone: &Shared<CalleeRead>,
    members: &[Node],
) -> Shared<CalleeRead> {
    let outside = bodies(&View::new(db, true), &alone.0).into_iter();
    let outside = outside.filter(|owner| members.binary_search(owner).is_err());
    let mut resolved = Vec::new();
    for owner in outside {
        let read = db
            .get::<Resolved>(&owner)
            .expect("components below a cycle close");
        resolved.push((owner.0, Arc::clone(&read.0)));
    }
    // Resolving again pays only where some owner now states its result, the closed world decides
    // it, or its settled arity moves it.
    if !resolved.iter().any(|(_, read)| proves(read)) {
        return closed_alone(db, &View::new(db, true), node, alone);
    }
    let decided = (alone.0.interface.is_some())
        .then(|| crate::native::Program::closed_result(&View::new(db, true), node.0));
    resolved_again(db, node, alone, (&resolved, &[]), decided)
}

/// A function read alone, again in the closed world where its `CallBoundary` decides its result or
/// its settled arity moves it.
fn closed_alone<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    view: &View<'_, S>,
    node: Node,
    alone: &Shared<CalleeRead>,
) -> Shared<CalleeRead> {
    let decided = (alone.0.interface.is_some())
        .then(|| crate::native::Program::closed_result(view, node.0))
        .flatten();
    if decided.is_none() && !arity_moves(db, node, &alone.0) {
        return alone.clone();
    }
    resolved_again(db, node, alone, (&[], &[]), Some(decided))
}

/// A body prepared again against its result owners resolved and the members a cycle assumes, each
/// walked callee its arity waits on at its settled arity (D694), and the closed decision asked.
fn resolved_again<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    node: Node,
    alone: &Shared<CalleeRead>,
    (owners, assumed): (&[(u64, Arc<CalleeRead>)], &[crate::native::AssumedMember]),
    decided: Option<Option<r2source::SourceClosedDecision>>,
) -> Shared<CalleeRead> {
    let settled = settled_callees(db, node, &alone.0);
    let stated = Stated {
        owners,
        assumed,
        settled: &settled,
        waited: arity_moves(db, node, &alone.0),
        world: super::World::Closed,
        asks: true,
        decided,
        resolver: None,
    };
    let read = at_row(db, node, alone, callee_read(db, node, stated));
    Shared(Arc::new(resealed(alone, read)))
}

/// A body prepared again at its row's arity (D694). Its recovery reads its own resolved result, so
/// a slot it hands back only where the result is unproven is no read; callers read the row, so the
/// read is restated to it, its result and facts its own. The witness: no answer differs from it.
fn at_row<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    node: Node,
    alone: &Shared<CalleeRead>,
    read: CalleeRead,
) -> CalleeRead {
    let (Some(recovered), Some(row)) = (read.interface.as_ref(), statement(db, node)) else {
        return read;
    };
    if arity(recovered) == arity(&row) {
        return read;
    }
    r2il::refusal_evidence!(
        "arity-witness",
        "{:#x}: prepared again {:?}, settled {:?}: restated to the row",
        node.0,
        recovered.arity(),
        row.arity()
    );
    db.note_arity_restated();
    let bits = |location: SourceParameterLocation| match location {
        SourceParameterLocation::Register(storage) => storage.size * 8,
        SourceParameterLocation::Stack { size_bytes, .. } => size_bytes * 8,
    };
    let parameters = (row.parameters().iter())
        .map(|parameter| r2source::SourceSettledParameter {
            location: parameter.location(),
            slot: parameter.slot(),
            bits: bits(parameter.location()),
        })
        .collect::<Vec<_>>();
    // Where its own interface cannot be restated, the row itself: its alone read at that arity.
    let restated = (recovered.with_settled_parameters(&parameters, row.arity_floor().cloned()))
        .unwrap_or_else(|_| row.as_ref().clone());
    if arity(&restated) != arity(&row) {
        db.note_arity_unwitnessed();
    }
    let facts = (read.facts).map(|facts| facts.stated_by(restated.clone()));
    let mapping = crate::native::mapping_premises(
        (alone.0.interface.as_ref(), alone.0.premises),
        (Some(&restated), read.premises),
    );
    CalleeRead {
        interface: Some(restated),
        facts,
        mapping,
        ..read
    }
}

/// Each parameter's slot, class and argument-area offset, and whether and where the floor reads
/// past them: what the witness compares of an arity, widths and bases free.
type Places = (
    Vec<(u32, r2source::convention::SlotClass, Option<i64>)>,
    Option<(bool, Option<Vec<r2ssa::CanonicalStorageId>>)>,
);

/// An interface's arity as the witness compares it (`Places`).
fn arity(interface: &SourceFunctionInterface) -> Places {
    let places = interface.parameters().iter().map(|parameter| {
        let stacked = match parameter.location() {
            SourceParameterLocation::Stack { offset, .. } => Some(offset),
            SourceParameterLocation::Register(_) => None,
        };
        (parameter.slot().id, parameter.class(), stacked)
    });
    let floor = interface.arity_floor();
    let past = floor.map(|floor| (floor.reads_past(), floor.past().map(<[_]>::to_vec)));
    (places.collect(), past)
}

/// A body's statement as `Arity` settles it; `None` where its read states none.
fn statement<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    node: Node,
) -> Option<Arc<SourceFunctionInterface>> {
    let row = db
        .get::<Arity>(&node)
        .expect("an arity asks for no resolution");
    row.0.statement.clone()
}

/// Whether the arity `Arity` settles is not the one a body's alone read states.
fn arity_moves<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    node: Node,
    alone: &CalleeRead,
) -> bool {
    let (Some(interface), Some(settled)) = (alone.interface.as_ref(), statement(db, node)) else {
        return false;
    };
    interface.parameters() != settled.parameters()
        || interface.arity_floor() != settled.arity_floor()
}

/// A body's alone read at its settled arity, its facts the alone read's: what a resolution reads of
/// a callee its arity waits on (D694), resting on the closed world where the arity moves (D592).
fn at_settled_arity<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    node: Node,
    alone: &Arc<CalleeRead>,
) -> Arc<CalleeRead> {
    let (Some(interface), Some(settled)) = (alone.interface.as_ref(), statement(db, node)) else {
        return Arc::clone(alone);
    };
    if !arity_moves(db, node, alone) {
        return Arc::clone(alone);
    }
    let mut premises = alone.premises;
    premises.insert(r2source::Premise::ClosedWorld);
    let restated = settled.as_ref().clone();
    let facts = (alone.facts.as_ref())
        .map(|facts| facts.stated_by(restated.clone()))
        .map_err(Clone::clone);
    Arc::new(CalleeRead {
        mapping: crate::native::mapping_premises(
            (Some(interface), alone.premises),
            (Some(&restated), premises),
        ),
        interface: Some(restated),
        facts,
        premises,
        skeleton: alone.skeleton.clone(),
    })
}

/// Each walked callee but itself whose statement `settle` reads (`Column::reached`), by its alone
/// read at its settled arity (D694). O(calls log calls) held rows.
fn settled_callees<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    node: Node,
    alone: &CalleeRead,
) -> Vec<(u64, Arc<CalleeRead>)> {
    let Some(skeleton) = alone.skeleton.as_ref() else {
        return Vec::new();
    };
    // The body's own row composes every callee's below it, each then held.
    let _ = statement(db, node);
    let view = View::new(db, true);
    let reached = (skeleton.columns.iter()).filter(|column| column.reached(skeleton));
    let callees = reached.filter_map(|column| match column.callee {
        r2ssa::arity::Callee::Body(entry) if entry != node.0 => Some(entry),
        _ => None,
    });
    let callees = callees.collect::<BTreeSet<_>>();
    let read = |entry: u64| {
        let node = (entry, view.thumb_at(entry));
        let alone = db
            .get::<CalleeReads>(&node)
            .expect("a read asks for no resolution");
        Some((entry, at_settled_arity(db, node, &alone.0)))
    };
    callees.into_iter().filter_map(read).collect()
}

/// A read made again against what is stated of it: its mapping is the alone read's witness (D592).
fn resealed(alone: &Shared<CalleeRead>, mut read: CalleeRead) -> CalleeRead {
    let alone = (alone.0.interface.as_ref(), alone.0.premises);
    read.mapping = crate::native::mapping_premises(alone, (read.interface.as_ref(), read.premises));
    read
}

/// Whether a read's result is unproven on calls some member of its component owns.
fn result_open(read: &CalleeRead, members: &[Node]) -> bool {
    result_owners(read.interface.as_ref())
        .iter()
        .any(|owner| is_member(members, *owner))
}

fn is_member(members: &[Node], owner: u64) -> bool {
    members.binary_search_by_key(&owner, |(at, _)| *at).is_ok()
}

/// What a read states that a cycle's fixpoint moves: where the member's result is open, the result
/// it states, and what it writes of its caller's stack.
type State = (Option<Option<SourceResultSeed>>, Option<Vec<(i64, i64)>>);

/// The result and writes a cycle's fixpoint assumes of a member, and the interface its callers are
/// handed: its statement at its settled arity, the assumed result its result (D694).
struct Assumed {
    /// Where the member's result is open: the result assumed, `None` inside being unstated, the top.
    result: Option<Option<SourceResultSeed>>,
    /// The result an untracked member states in its own right, which no member can move.
    kept: Option<SourceResultSeed>,
    interface: SourceFunctionInterface,
    /// What the member writes of its caller's stack: none at first, `None` the top (D377).
    writes: Option<StackWrites>,
    /// Whether the writes rose once already: a second move is the top.
    writes_rose: bool,
}

impl Assumed {
    /// What a member states at its settled arity (`settled`, else its read's), the seed as the
    /// result where `track`, else the result the read states of its own (nothing waits on it).
    fn of(
        read: &CalleeRead,
        settled: Option<&SourceFunctionInterface>,
        track: bool,
    ) -> Option<Self> {
        let interface = settled.or(read.interface.as_ref())?;
        let result = track.then(|| interface.unproven_result().and_then(|r| r.seed()));
        let kept = interface.stated_result().filter(|_| !track);
        let floor = interface.arity_floor().cloned();
        Some(Self {
            result,
            kept,
            writes: Some(StackWrites::cycle_seed()),
            writes_rose: false,
            interface: interface.clone().assumed(floor, result.flatten().or(kept)),
        })
    }

    /// A member stated as resolved: what its read states, its writes included.
    fn resolved(read: &CalleeRead) -> Option<Self> {
        let held = Self::of(read, None, false)?;
        let writes = Self::writes_of(read);
        Some(Self { writes, ..held })
    }

    fn state(assumed: &Option<Self>) -> Option<State> {
        let held = assumed.as_ref()?;
        Some((held.result, spans(held.writes.as_ref())))
    }

    /// What a read states its body writes of its caller's stack.
    fn writes_of(read: &CalleeRead) -> Option<StackWrites> {
        let facts = read.facts.as_ref().ok()?;
        facts.summary().incoming_writes().cloned()
    }

    /// What a read of a member states, as far as the member's assumption tracks it.
    fn read_state(read: &CalleeRead) -> Option<State> {
        let interface = read.interface.as_ref()?;
        let writes = Self::writes_of(read);
        Some((Some(interface.stated_result()), spans(writes.as_ref())))
    }

    /// Raise an assumption to what a read of its member states; whether it moved.
    fn raise(assumed: &mut Option<Self>, read: &CalleeRead) -> bool {
        let Some(held) = assumed else {
            return false;
        };
        let Some(interface) = &read.interface else {
            *assumed = None;
            return true;
        };
        let result = held
            .result
            .map(|seed| join(seed, interface.stated_result()));
        // The writes rise once from none to what a read states; any later move bounds nothing.
        let read_writes = Self::writes_of(read);
        let held_spans = spans(held.writes.as_ref());
        let writes = match held_spans.as_deref() {
            _ if held_spans == spans(read_writes.as_ref()) => held.writes.clone(),
            Some([]) if !held.writes_rose => read_writes,
            _ => None,
        };
        let moved = spans(writes.as_ref()) != held_spans;
        let writes_rose = held.writes_rose || moved;
        if (result, moved) == (held.result, false) {
            return false;
        }
        let seed = result.flatten().or(held.kept);
        let floor = held.interface.arity_floor().cloned();
        let interface = held.interface.clone().assumed(floor, seed);
        *held = Self {
            result,
            kept: held.kept,
            interface,
            writes,
            writes_rose,
        };
        true
    }
}

/// The spans a statement of a caller's stack writes holds; `None` for the top.
fn spans(writes: Option<&StackWrites>) -> Option<Vec<(i64, i64)>> {
    writes
        .and_then(StackWrites::spans)
        .map(<[(i64, i64)]>::to_vec)
}

/// The result both states: the wider of two integers in one carrier, and none where either is
/// unstated or they are not one carrier.
fn join(
    held: Option<SourceResultSeed>,
    read: Option<SourceResultSeed>,
) -> Option<SourceResultSeed> {
    let (held, read) = (held?, read?);
    (held.slot == read.slot).then(|| SourceResultSeed {
        slot: held.slot,
        bits: held.bits.max(read.bits),
        above: match held.bits == read.bits && held.above == read.above {
            true => held.above,
            false => r2source::SourceAbove::Undefined,
        },
    })
}

/// A cycle's results as their least fixpoint (doc/adr-resolved-bodies.md, "A cycle's results"),
/// each member at its settled arity; the answer for `node`, the other open members' deposited.
fn least_fixpoint<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    view: &View<'_, S>,
    members: &[Node],
    node: Node,
) -> Shared<CalleeRead> {
    let mut cycle = Cycle::new(db, members);
    let mut pending = (0..members.len())
        .filter(|at| cycle.open[*at])
        .collect::<BTreeSet<_>>();
    // Terminates: an assumption only rises (result width, none; writes twice), and each rise
    // queues its callers once: O(k + 8·E) preparations.
    while let Some(at) = pending.pop_first() {
        if cycle.resolve(db, view, at) {
            pending.extend(cycle.callers[at].iter().copied());
        }
    }
    let open = (0..members.len()).filter(|at| cycle.open[*at]);
    let mut answers = open.map(|at| (at, cycle.settled(at)));
    let mut answers = answers.by_ref().collect::<Vec<_>>();
    // A read below its assumption is no fixpoint: every open member keeps what it had.
    if answers.iter().any(|(_, read)| read.is_none()) {
        r2il::refusal_evidence!(
            "cycle-fixpoint",
            "a member of {:#x}'s cycle read below its assumption",
            node.0
        );
        for (at, read) in &mut answers {
            *read = Some(outside_resolved(
                db,
                members[*at],
                &cycle.alone[*at],
                members,
            ));
        }
    }
    let mut own = None;
    let mut deposited = Vec::new();
    for (at, read) in answers {
        let read = read.expect("every open member is answered");
        let read = Shared(Arc::new(at_row(
            db,
            members[at],
            &cycle.alone[at],
            owned(&read.0),
        )));
        match members[at] == node {
            true => own = Some(read),
            false => deposited.push((members[at], read)),
        }
    }
    db.deposit::<Resolved>(deposited);
    own.expect("the member asked for is open")
}

/// One component's least fixpoint in progress: an open member (its result a member's) is seeded
/// alone at its settled arity; any other member an open one calls is stated resolved.
struct Cycle<'m> {
    members: &'m [Node],
    alone: Vec<Shared<CalleeRead>>,
    open: Vec<bool>,
    assumed: Vec<Option<Assumed>>,
    /// Whether a member is stated yet: an open one from its seed, another once an open one calls it.
    stated: Vec<bool>,
    outside: Vec<Vec<(u64, Arc<CalleeRead>)>>,
    callees: Vec<Vec<usize>>,
    callers: Vec<Vec<usize>>,
    answers: Vec<Option<Shared<CalleeRead>>>,
}

impl<'m> Cycle<'m> {
    fn new<S: Source + Sync + 'static>(db: &Db<ProgramInputs<S>>, members: &'m [Node]) -> Self {
        let alone = members.iter().map(|member| {
            db.get::<CalleeReads>(member)
                .expect("a read asks for no resolution")
                .as_ref()
                .clone()
        });
        let alone = alone.collect::<Vec<_>>();
        let open = (alone.iter()).map(|read| result_open(&read.0, members));
        let open = open.collect::<Vec<_>>();
        let assumed = members.iter().zip(&alone).zip(&open);
        let assumed = assumed.map(|((member, read), open)| {
            let settled = open.then(|| statement(db, *member)).flatten();
            open.then(|| Assumed::of(&read.0, settled.as_deref(), true))
                .flatten()
        });
        let k = members.len();
        Self {
            members,
            assumed: assumed.collect(),
            stated: open.clone(),
            alone,
            open,
            outside: vec![Vec::new(); k],
            callees: vec![Vec::new(); k],
            callers: vec![Vec::new(); k],
            answers: vec![None; k],
        }
    }

    /// Resolve an open member against what is assumed of the members it calls: whether its
    /// assumption rose.
    fn resolve<S: Source + Sync + 'static>(
        &mut self,
        db: &Db<ProgramInputs<S>>,
        view: &View<'_, S>,
        at: usize,
    ) -> bool {
        // A member's owners and callees are read at its first resolution: until then it is pending.
        if self.answers[at].is_none() {
            self.index(db, view, at);
        }
        let stated = self.callees[at].iter().filter_map(|callee| {
            let held = self.assumed[*callee].as_ref()?;
            Some((
                self.members[*callee].0,
                held.interface.clone(),
                held.writes.clone(),
            ))
        });
        let stated = stated.collect::<Vec<_>>();
        // A member is read in the world of the seal that consumes it, as one read alone is.
        let decided = (self.alone[at].0.interface.is_some())
            .then(|| crate::native::Program::closed_result(view, self.members[at].0));
        let member = self.members[at];
        let settled = settled_callees(db, member, &self.alone[at].0);
        let stated = Stated {
            owners: &self.outside[at],
            assumed: &stated,
            settled: &settled,
            waited: arity_moves(db, member, &self.alone[at].0),
            world: super::World::Closed,
            asks: true,
            decided,
            resolver: None,
        };
        let read = callee_read(db, member, stated);
        let rose = Assumed::raise(&mut self.assumed[at], &read);
        self.answers[at] = Some(Shared(Arc::new(read)));
        rose
    }

    /// An open member's owners outside the component, and the members it calls, each stated.
    fn index<S: Source + Sync + 'static>(
        &mut self,
        db: &Db<ProgramInputs<S>>,
        view: &View<'_, S>,
        at: usize,
    ) {
        let owners = bodies(view, &self.alone[at].0).into_iter();
        for owner in owners.filter(|owner| self.members.binary_search(owner).is_err()) {
            let read = resolved(db, owner);
            self.outside[at].push((owner.0, read.0));
        }
        // The members it calls are the callees its causes name, so no walk finds them.
        let members = self.members;
        let named = result_owners(self.alone[at].0.interface.as_ref()).into_iter();
        let calls =
            named.filter_map(|callee| members.binary_search_by_key(&callee, |(at, _)| *at).ok());
        for callee in calls {
            self.callees[at].push(callee);
            self.callers[callee].push(at);
            if !self.stated[callee] {
                let read = resolved(db, members[callee]);
                self.assumed[callee] = Assumed::resolved(&read.0);
                self.stated[callee] = true;
            }
        }
    }

    /// An open member's last read where it states what was assumed of it, or `None`.
    fn settled(&self, at: usize) -> Option<Shared<CalleeRead>> {
        let read = self.answers[at]
            .clone()
            .expect("every open member is resolved");
        let state = Assumed::read_state(&read.0);
        (state == Assumed::state(&self.assumed[at])).then_some(read)
    }
}

/// A read's own copy.
fn owned(read: &CalleeRead) -> CalleeRead {
    CalleeRead {
        interface: read.interface.clone(),
        facts: read.facts.clone(),
        premises: read.premises,
        mapping: read.mapping,
        skeleton: read.skeleton.clone(),
    }
}

/// A function as `Resolved` answers it.
fn resolved<S: Source + Sync + 'static>(
    db: &Db<ProgramInputs<S>>,
    node: Node,
) -> Shared<CalleeRead> {
    let read = db
        .get::<Resolved>(&node)
        .expect("components below a cycle close");
    (*read).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn components(edges: &[(u64, u64)], root: u64) -> Vec<Vec<u64>> {
        let callees = |(at, _): Node| {
            let out = edges.iter().filter(|(from, _)| *from == at);
            out.map(|(_, to)| (*to, false)).collect()
        };
        let reached = Reached::from((root, false), callees);
        let condensation = reached.condensation();
        (condensation.components())
            .map(|(_, members)| members.iter().map(|at| reached.key(*at).0).collect())
            .collect()
    }

    #[test]
    fn a_component_closes_after_every_component_it_calls() {
        // 1 demands 2 and 3; 2 and 4 demand each other; 3 demands itself; 4 demands 5.
        let edges = [(1, 2), (1, 3), (2, 4), (4, 2), (3, 3), (4, 5)];
        assert_eq!(
            components(&edges, 1),
            [vec![5], vec![2, 4], vec![3], vec![1]]
        );
    }
}
