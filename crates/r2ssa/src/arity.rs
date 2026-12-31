//! The one arity rule (doc/adr-cold-closure.md §1): recovery states a body's skeleton, [`settle`]
//! decides its arity from it and its callees' statements, monotone in them; pure, total, no cap.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use r2source::convention::SlotClass;
use r2source::{SourceArityFloor, SourceFloorCause, SourceUnprovenCall};

use crate::body_boundary::{Section, SlotId, SlotUse};
use crate::dense::{DenseId, IdSet, Node};
use crate::recover_interface::{RecoveredStackParameter, StackSlotRead};
use crate::site_boundary::ByteMask;
use crate::{CallSiteId, CanonicalStorageId};

/// Whether A1's containment witness (D730) runs: where debug assertions do, the `ci` profile and
/// the dev and test builds; a release build skips it (D743).
pub const WITNESS: bool = cfg!(debug_assertions);

/// A call's slot and the entry slots no operation of the body reads whose value reaches it (D730).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandedEntry {
    pub slot: usize,
    /// One set for every slot a single register read fills.
    pub entries: std::sync::Arc<IdSet<SlotId>>,
}

/// The hand-on marks of one call, each slot a `CallUse` of it fills.
pub type HandedOn = Box<[HandedEntry]>;

/// One argument-area slot a body call stores before it: found only at its offset and a width
/// stored, with the entry slots its value carries and whether it may be read back from memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackHome {
    pub offset: i64,
    pub widths: Box<[u32]>,
    /// As `Column::feeds`.
    pub feeds: IdSet<SlotId>,
    /// As `Column::loaded`.
    pub loaded: bool,
}

/// Who one call reaches: a walked body, whose statement decides what the call reads (the one call
/// model, ruling OR5), or a callee whose reads are fixed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Callee {
    Body(u64),
    /// An import, an indirect target or an unwalked body that may read past what it lists.
    Fixed(SourceUnprovenCall),
}

/// One call as the skeleton holds it: what each register slot's entry value does there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub call: CallSiteId,
    pub callee: Callee,
    /// A tail transfer: its callee reads the body's own argument area.
    pub tail: bool,
    /// The slots whose entry value may arrive: unseen there, or no value the body wrote (D37).
    pub may: IdSet<SlotId>,
    /// A body call's slots in which a callee finds a value: no merge hides it from the count.
    pub found: IdSet<SlotId>,
    /// A body call's integer slots the convention's count reads off the registers before it: a
    /// value the body wrote, no merge with the arrival nor an earlier call's clobber (W7).
    pub written: IdSet<SlotId>,
    /// A body call's slots, each with the entry slots the value found there carries.
    pub feeds: Box<[IdSet<SlotId>]>,
    /// A body call's slots, each with the entry slots whose bytes stand in its register above it:
    /// the callee's row states no read there, so none is proven or ruled out (D971). Empty where none.
    pub above: Box<[IdSet<SlotId>]>,
    /// A body call's found slots whose value may be read back from memory, so may carry any opaque
    /// slot's entry value (D694).
    pub loaded: IdSet<SlotId>,
    /// A body call's argument-area slots stored before it, by offset at the call.
    pub stack: Box<[StackHome]>,
    /// A body call's integer slots holding a printf literal with no floating operand, each with the
    /// operands it consumes: a variadic callee's tail where its format parameter sits there.
    pub formats: Box<[(SlotId, usize)]>,
    /// A body call's integer slots holding a constant: a counted tail's bound where its count
    /// parameter sits there.
    pub constants: Box<[(SlotId, u64)]>,
    /// At a fixed callee cited variadic with no float parameter, the most vectors its count passes:
    /// the call reads only the first `vectors` float slots (psABI 3.2.3, D715); else `None`.
    pub vectors: Option<u8>,
    /// Each slot a `CallUse` of the call fills, with the entry slots no operation of the body reads
    /// whose value reaches a byte of it: A1's witness of a hand-on (D730), `None` without `WITNESS`.
    pub handed: Option<HandedOn>,
}

/// How the body on its own holds one read of the argument area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AreaHeld {
    /// Its value reaches an observation of the body's own.
    Observed,
    /// Neither observed nor proven unread: an operation no rule proves may read it (D434).
    Unproven,
    /// Read by nothing of the body's own: only what a walked call is handed of it may be.
    Unread,
}

/// One read of the argument area at its exact place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AreaSlotRead {
    /// The slot it reads, from the area's first.
    pub slot: u64,
    /// The bytes of the slot it reaches through; past the slot's width it crosses into the next.
    pub end: u32,
    pub held: AreaHeld,
    /// Its feed past the register slots (`AritySkeleton::uses`), where the body does not observe it.
    pub fed: Option<usize>,
    /// An operation of the body reads a byte of its value: A1's witness (D730), `None` without
    /// `WITNESS`.
    pub raw: Option<bool>,
}

/// The argument area as the body reads it on its own (rule 4), and what a walked call is handed of
/// it: feed `R + j` is `fed[j]`'s value for `R` register slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AreaSkeleton {
    pub first_offset: i64,
    pub slot_bytes: u32,
    pub reads: Box<[AreaSlotRead]>,
    /// A read that may be of the area has no proven place, and the body may read it on its own.
    pub unplaced: bool,
    /// The feeds of reads with no proven place that the body does not read: unknown where a callee
    /// reads one or a call of unproven arity is handed it.
    pub unplaced_fed: Box<[usize]>,
}

/// What one body states toward its arity before any callee's statement is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AritySkeleton {
    /// The body's entry: a call to it reads what this settles to.
    pub entry: u64,
    /// Each register section, its slots a range of the slot order (integer, float; or shared).
    pub sections: Box<[(Section, Range<usize>)]>,
    /// The body's own use of each register slot: c0 is rule 1 over it.
    pub uses: Box<[SlotUse]>,
    /// The width of each register slot, the bytes a slot proven through a callee is read at.
    pub widths: Box<[u32]>,
    /// Each register slot's class and register, so another body's statement is placed by storage.
    pub registers: Box<[(SlotClass, CanonicalStorageId)]>,
    /// The registers that name a slot beside its own: under shared positions (Microsoft x64), the
    /// position's register of the other class.
    pub aliases: Box<[(CanonicalStorageId, usize)]>,
    /// Each register slot's widest entry read the body observes or hands on, a parameter's width.
    pub observed: Box<[Option<CanonicalStorageId>]>,
    /// The slots whose entry value is moved past merges (gcc's `mov rbp, rsi`): each may reach
    /// every call, in any slot no value is found in.
    pub kept: IdSet<SlotId>,
    /// The slots whose entry value may be written to memory: each may come back in any slot a
    /// column's `loaded` names (D694).
    pub opaque: IdSet<SlotId>,
    /// The slots whose entry value an operation of the body reads a byte of: A1's witness, which no
    /// observation decides and `uncontained` holds `settle` to (D730); `None` without `WITNESS`.
    pub raw: Option<IdSet<SlotId>>,
    pub columns: Box<[Column]>,
    /// The named slots below a variadic save area, which proves the tail and probes no slot.
    pub save_area: Option<usize>,
    /// The floor causes no slot position decides: an unseen transfer, a supervisor entry, an area
    /// read past the budget or one whose address escapes.
    pub pins: Box<[SourceFloorCause]>,
    /// The argument area, `None` where the exits do not agree on where it is.
    pub area: Option<AreaSkeleton>,
    /// The convention assigns registers by each argument's type (Go ABIInternal), so no run of
    /// slots counts parameters: the body settles to none, every slot readable (D744).
    pub by_type: bool,
}

impl Column {
    /// The home the call stores at `offset` in `width` bytes, if any. `O(stack)`.
    pub fn home(&self, offset: i64, width: u32) -> Option<&StackHome> {
        (self.stack.iter()).find(|home| home.offset == offset && home.widths.contains(&width))
    }

    /// Whether the callee's statement can move what `skeleton` settles to (D694): an unread entry
    /// slot or an area read may reach the call, or it is a tail transfer. O(R + feeds).
    pub fn reached(&self, skeleton: &AritySkeleton) -> bool {
        let fed = self
            .feeds
            .iter()
            .chain(self.stack.iter().map(|home| &home.feeds));
        let area = fed
            .flat_map(IdSet::iter)
            .any(|fed| fed.index() >= skeleton.uses.len());
        self.reached_by((&skeleton.kept, &skeleton.uses), area)
    }

    /// `reached` before the feeds are found, `area` where an argument-area read may be fed to the
    /// call: recovery finds them only where this holds, which every reached call satisfies. O(R).
    pub fn reached_by(&self, (kept, uses): (&IdSet<SlotId>, &[SlotUse]), area: bool) -> bool {
        let mut unread = (uses.iter().enumerate()).filter(|(_, used)| !used.proves());
        let entry = unread.any(|(at, _)| {
            let slot = SlotId::from_index(at);
            kept.contains(slot) || self.may.contains(slot)
        });
        self.tail || area || entry
    }
}

impl AritySkeleton {
    /// The slot a callee's parameter in `storage` takes here: its register's, or the position an
    /// alias names. O(R).
    pub fn slot_of(&self, storage: CanonicalStorageId) -> Option<usize> {
        let own =
            (self.registers.iter()).position(|(_, slot)| slot.location() == storage.location());
        own.or_else(|| {
            let alias = self.aliases.iter().find(|(alias, _)| *alias == storage);
            alias
                .map(|(_, at)| *at)
                .filter(|at| *at < self.registers.len())
        })
    }

    /// The slots a callee's parameter in `storage` takes here: `slot_of`'s, with the narrower
    /// slots beside it it covers, s0 and s1 for d0 (OR30). O(R).
    pub fn slots_of(&self, storage: CanonicalStorageId) -> Option<Range<usize>> {
        let at = self.slot_of(storage)?;
        let covered = |at: &usize| {
            (self.registers.get(*at))
                .is_some_and(|(_, slot)| slot.size < storage.size && storage.overlaps(*slot))
        };
        let start = (0..at).rev().take_while(covered).last().unwrap_or(at);
        let end = (at + 1..self.registers.len()).take_while(covered).last();
        Some(start..end.unwrap_or(at) + 1)
    }
}

/// What `settle` reads of one callee's statement, in its caller's slot order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalleeArity {
    /// The statement bounds what a call reads (`bounds_call_reads`, as `CalleeStatement::of` reads it).
    pub exact: bool,
    /// The slots the callee surely reads: its register parameters that are no holes.
    pub reads: IdSet<SlotId>,
    /// The slots its register parameters take, holes included: an exact statement bounds a call
    /// only where a value is found in each.
    pub homes: IdSet<SlotId>,
    /// Its argument-area parameters, by offset at the call and width, and whether each is read.
    pub stack: Box<[(i64, u32, bool)]>,
    /// The slot of the format parameter a variadic statement names, its tail's count read there.
    pub format: Option<SlotId>,
    /// The slot of the parameter that counts a variadic statement's tail, and how it counts it.
    pub tail_count: Option<(SlotId, r2source::SourceTailCount)>,
    /// A variadic statement whose tail is its only read past its parameters: a call that fixes the
    /// tail's count (a literal format, a constant count) reads exactly those.
    pub tail_bounds: bool,
    /// A register parameter lies outside the caller's slots: no column finds it.
    pub unplaced: bool,
    /// The caller's slots a call may read at most: its read parameters and the registers past them
    /// its floor lists (D694); `None` where any may be.
    pub may_read: Option<IdSet<SlotId>>,
}

impl CalleeArity {
    /// What `interface` states of its own arity, each register parameter at the slot `placed` puts
    /// its register in among the caller's `slots`. `O(parameters)` calls of `placed`.
    pub fn of(
        interface: &r2source::SourceFunctionInterface,
        slots: usize,
        placed: &dyn Fn(crate::CanonicalStorageId) -> Option<Range<usize>>,
    ) -> Self {
        let parameters = read_parameters(interface);
        Self::over(
            interface,
            (&parameters, interface.arity_floor()),
            slots,
            placed,
        )
    }

    /// Whether a caller reads `now`, a restatement of the interface `was` restates, apart from
    /// `was` (`of`): a parameter's place or read, or the floor's reach; never a cause's name.
    pub fn reads_apart(
        was: &r2source::SourceFunctionInterface,
        now: &r2source::SourceFunctionInterface,
    ) -> bool {
        let reach = |interface| r2source::SourceFunctionInterface::arity_floor(interface);
        read_parameters(was) != read_parameters(now)
            || reach(was).map(SourceArityFloor::reach) != reach(now).map(SourceArityFloor::reach)
    }

    /// One statement: `parameters`, each where it is and whether it is read, with `floor`, and the
    /// tail, row and return facts `interface` states. O(parameters) calls of `placed`.
    fn over(
        interface: &r2source::SourceFunctionInterface,
        (parameters, floor): (
            &[(r2source::SourceParameterLocation, bool)],
            Option<&SourceArityFloor>,
        ),
        slots: usize,
        placed: &dyn Fn(crate::CanonicalStorageId) -> Option<Range<usize>>,
    ) -> Self {
        let variadic = interface.is_variadic();
        // `bounds_call_reads` is `!variadic && bounds_all_but_a_tail`, here over `floor`.
        let bounded = interface.bounds_all_but_a_tail_with(floor);
        let mut arity = Self {
            exact: !variadic && bounded,
            tail_bounds: variadic && bounded,
            reads: IdSet::new(slots),
            homes: IdSet::new(slots),
            stack: Box::default(),
            format: None,
            tail_count: None,
            unplaced: false,
            may_read: None,
        };
        // The format and counting parameters, by where the interface puts them.
        let at = |index: u32| {
            let parameter = interface.parameters().get(usize::try_from(index).ok()?)?;
            Some(parameter.location())
        };
        let counted = (interface.tail_count()).filter(|_| variadic);
        let counting = counted.and_then(|count| at(count.parameter_index));
        let format = variadic
            .then(|| interface.format_parameter().map(|fact| fact.value))
            .flatten()
            .and_then(at);
        let mut stack = Vec::new();
        for (location, read) in parameters {
            let home = interface.at_call_site(*location);
            if let Some(r2source::SourceParameterLocation::Stack {
                offset, size_bytes, ..
            }) = home
            {
                stack.push((offset, size_bytes, *read));
                continue;
            }
            let Some(taken) = location.register().and_then(placed) else {
                arity.unplaced = true;
                continue;
            };
            let slot = SlotId::from_index(taken.start);
            if format == Some(*location) {
                arity.format = Some(slot);
            }
            if let Some(count) = counted.filter(|_| counting == Some(*location)) {
                arity.tail_count = Some((slot, count));
            }
            for slot in taken.map(SlotId::from_index) {
                arity.homes.insert(slot);
                _ = read.then(|| arity.reads.insert(slot));
            }
        }
        arity.stack = stack.into_boxed_slice();
        arity.may_read = arity.may_read_of((interface, floor), placed);
        arity
    }

    /// The caller's slots a call may read: its read parameters, past them `floor`'s listed
    /// registers; `None` (any) for a tail, an uncited row, no list or an unplaced one. O(listed).
    fn may_read_of(
        &self,
        (interface, floor): (
            &r2source::SourceFunctionInterface,
            Option<&SourceArityFloor>,
        ),
        placed: &dyn Fn(crate::CanonicalStorageId) -> Option<Range<usize>>,
    ) -> Option<IdSet<SlotId>> {
        if self.unplaced {
            return None;
        }
        let past = interface.may_read_past_with(floor)?;
        let mut may = self.reads.clone();
        for storage in past {
            for at in placed(*storage)? {
                may.insert(SlotId::from_index(at));
            }
        }
        Some(may)
    }
}

impl CalleeArity {
    /// An exact statement of no parameter over `slots` slots: the least a body may state.
    pub fn nothing(slots: usize) -> Self {
        Self {
            exact: true,
            tail_bounds: false,
            reads: IdSet::new(slots),
            homes: IdSet::new(slots),
            stack: Box::default(),
            format: None,
            tail_count: None,
            unplaced: false,
            may_read: Some(IdSet::new(slots)),
        }
    }

    /// The greatest statement the body at `entry` may make to `caller`'s calls, every field at its
    /// greatest: each slot read, a floor, unplaced, each stored home read, any slot (D794). O(calls).
    pub fn top(caller: &AritySkeleton, entry: u64) -> Self {
        let slots = caller.registers.len();
        let mut all = IdSet::new(slots);
        for at in 0..slots {
            all.insert(SlotId::from_index(at));
        }
        let calls = (caller.columns.iter()).filter(|column| column.callee == Callee::Body(entry));
        let homes = calls.flat_map(|column| column.stack.iter());
        let mut stack = (homes
            .flat_map(|home| home.widths.iter().map(|width| (home.offset, *width))))
        .map(|(offset, width)| (offset, width, true))
        .collect::<Vec<_>>();
        stack.sort_unstable();
        stack.dedup();
        Self {
            exact: false,
            tail_bounds: false,
            reads: all.clone(),
            homes: all,
            stack: stack.into_boxed_slice(),
            format: None,
            tail_count: None,
            unplaced: true,
            may_read: None,
        }
    }

    /// What `settled` states of the body to a call, at least `stated` (tested): its parameters and
    /// reads, exact with none past them, area parameter or save area; any slot where `stated` does.
    fn settled(skeleton: &AritySkeleton, settled: &Settled) -> Self {
        let mut arity = Self::nothing(settled.uses.len());
        let parameters = (skeleton.sections.iter().zip(&settled.counts))
            .flat_map(|((_, range), count)| range.start..range.start + count);
        for at in parameters {
            arity.homes.insert(SlotId::from_index(at));
            if settled.uses[at].proves() {
                arity.reads.insert(SlotId::from_index(at));
            }
        }
        let stacked = settled.full && (settled.area.iter()).any(|area| !area.slots.is_empty());
        // A variadic body reads past what it names, as `over` states it of a variadic interface.
        let variadic = skeleton.save_area.is_some();
        arity.exact = !stacked
            && !variadic
            && !(settled.floor.as_ref()).is_some_and(SourceArityFloor::reads_past);
        // As a floor reads to a caller: its slots where it lists those past its count.
        let listed = (settled.floor.as_ref()).is_none_or(|floor| floor.past().is_some());
        arity.may_read =
            (!stacked && !variadic && (arity.exact || listed)).then(|| settled.may_read.clone());
        arity
    }
}

/// A body's arity as `settle` decides it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    /// Each section's count, in the skeleton's section order.
    pub counts: Box<[usize]>,
    /// Each register slot's use: a slot a callee proves is handed on, and a hole or the probe that a
    /// call of unproven arity may be handed names it.
    pub uses: Box<[SlotUse]>,
    /// Whether some register section is full (or there is none), so the argument area holds
    /// parameters (rule 4).
    pub full: bool,
    /// The argument area's slots below its highest read, `None` where no exit places it.
    pub area: Option<SettledArea>,
    pub floor: Option<SourceArityFloor>,
    /// The entry slots the body, or a call it hands one to, may read (D694): a sound upper bound,
    /// every slot where a pin may read a register no slot names.
    pub may_read: IdSet<SlotId>,
}

/// Whether an arity between `low` and `high` may withdraw the floor an area read behind an unfull
/// register section gives (rule 4): `settle` is not monotone there, so D794's T1 bounds nothing.
pub fn straddles_area_floor(skeleton: &AritySkeleton, low: &Settled, high: &Settled) -> bool {
    let placed = (high.area.as_ref()).is_some_and(|area| !area.slots.is_empty());
    skeleton.save_area.is_none() && !low.full && high.full && placed
}

/// The argument-area slots as the body and its callees read them, and whether they stop at
/// [`HOLE_BUDGET`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettledArea {
    pub slots: Vec<crate::recover_interface::RecoveredStackParameter>,
    pub past_budget: bool,
    /// A read crosses two slots, or may be of the area with no proven place or observation.
    pub unknown: bool,
}

/// The arity `skeleton` settles to when each callee states what `statement_of` returns, a self call
/// what it settles to; pure, total, `O(calls × R² + callees log callees)` per self-call round.
pub fn settle(
    skeleton: &AritySkeleton,
    statement_of: &dyn Fn(u64) -> Option<CalleeArity>,
) -> Settled {
    if skeleton.by_type {
        return by_type(skeleton);
    }
    let entry = skeleton.entry;
    let recurses = (skeleton.columns.iter()).any(|column| column.callee == Callee::Body(entry));
    if !recurses {
        return settle_against(skeleton, statement_of);
    }
    let self_call = crate::dense::Csr::from_pairs(1, [(Node(0), Node(0))]);
    let height = self_call_height(skeleton.uses.len());
    let against = |own: Option<&CalleeArity>| {
        settle_against(skeleton, &|callee| match callee == entry {
            true => own.cloned(),
            false => statement_of(callee),
        })
    };
    let mut iterate = (CalleeArity::nothing(skeleton.uses.len()), None);
    let run = crate::fixpoint::components(
        "arity-self-call",
        &self_call,
        &mut iterate,
        |_, _| height,
        |(own, settled), _| {
            let next = against(Some(own));
            let restated = CalleeArity::settled(skeleton, &next);
            *settled = Some(next);
            std::mem::replace(own, restated) != *own
        },
    );
    match (run.settled, iterate.1) {
        (Ok(()), Some(settled)) => settled,
        // Past its height the iterate is no proof: the self call is unstated (D37).
        _ => against(None),
    }
}

/// The self call reads the iterate from exact-nothing: counts rise at most `slots` times and
/// exactness falls once per count, so it moves at most `2(slots + 1)` times.
#[cfg_attr(test, mutants::skip)] // No monotone body climbs near the bound; the driver tests refusal past one.
const fn self_call_height(slots: usize) -> usize {
    2 * (slots + 1)
}

/// A body under a convention that assigns by type: no parameter and no argument-area one, a floor
/// of its pins and that cause listing no register, so a call may read any slot (D744). O(R).
fn by_type(skeleton: &AritySkeleton) -> Settled {
    let slots = skeleton.uses.len();
    let mut may_read = IdSet::new(slots);
    for at in 0..slots {
        may_read.insert(SlotId::from_index(at));
    }
    let causes = (skeleton.pins.iter().copied()).chain([SourceFloorCause::AssignedByType]);
    Settled {
        counts: vec![0; skeleton.sections.len()].into_boxed_slice(),
        uses: skeleton.uses.clone(),
        full: false,
        area: None,
        floor: SourceArityFloor::of(causes),
        may_read,
    }
}

/// `settle` with every body's statement, its own among them, read from `statement_of`.
fn settle_against(
    skeleton: &AritySkeleton,
    statement_of: &dyn Fn(u64) -> Option<CalleeArity>,
) -> Settled {
    let calls = Calls::of(skeleton, statement_of);
    let stated = |entry: u64| calls.stated(entry);
    let mut uses = skeleton.uses.to_vec();
    let credited = credit(skeleton, stated, &calls.integer, &mut uses);
    let mays = calls.mays(skeleton);
    let handed = handed_area(skeleton, &mays);
    let reached = reached_by_calls(skeleton, &calls.unproven, &mays);
    let causes = unreached_calls(skeleton, stated, &calls.unproven);
    let mut sections = Sections {
        may_read: IdSet::new(uses.len()),
        counts: Vec::with_capacity(skeleton.sections.len()),
        pinned: !causes.is_empty() || !skeleton.pins.is_empty(),
        uses,
        causes,
    };
    for section in &skeleton.sections {
        settle_section(skeleton, section, &mut sections, &reached);
    }
    let full = sections.uses.is_empty()
        || (skeleton.sections.iter().zip(&sections.counts))
            .any(|((_, range), count)| !range.is_empty() && *count == range.len());
    let area = (skeleton.area.as_ref()).map(|area| settled_area(area, (&credited, &handed)));
    let floor = floor_of(skeleton, &sections, full, area.as_ref());
    Settled {
        counts: sections.counts.into_boxed_slice(),
        uses: sections.uses.into_boxed_slice(),
        full,
        area,
        floor,
        may_read: sections.may_read,
    }
}

/// Each call as `settle` reads it, which `settle_against` and `uncontained` share: its callee's
/// statement, the integer and float sections, and its reason to read past what it lists.
struct Calls {
    statements: BTreeMap<u64, Option<CalleeArity>>,
    integer: Range<usize>,
    float: Range<usize>,
    unproven: Vec<Option<SourceUnprovenCall>>,
}

impl Calls {
    /// O(calls log callees) statements, each call's `unproven` reason once.
    fn of(skeleton: &AritySkeleton, statement_of: &dyn Fn(u64) -> Option<CalleeArity>) -> Self {
        let statements = (skeleton.columns.iter())
            .filter_map(|column| match column.callee {
                Callee::Body(entry) => Some(entry),
                Callee::Fixed(_) => None,
            })
            .map(|entry| (entry, statement_of(entry)))
            .collect::<BTreeMap<_, _>>();
        let integer = section_of(skeleton, |section| {
            matches!(section, Section::Integer | Section::Shared)
        });
        let float = section_of(skeleton, |section| matches!(section, Section::Float));
        let stated = |entry: u64| statements.get(&entry).and_then(Option::as_ref);
        let unproven = (skeleton.columns.iter())
            .map(|column| unproven(column, stated, integer.clone()))
            .collect();
        Self {
            statements,
            integer,
            float,
            unproven,
        }
    }

    fn stated(&self, entry: u64) -> Option<&CalleeArity> {
        self.statements.get(&entry).and_then(Option::as_ref)
    }

    /// What each call may read, whatever its callee's exactness (D694).
    fn mays(&self, skeleton: &AritySkeleton) -> Vec<MayRead<'_>> {
        let sections = || (self.integer.clone(), self.float.clone());
        let stated = |entry: u64| self.stated(entry);
        (skeleton.columns.iter().zip(&self.unproven))
            .map(|(column, call)| call_may(column, stated, *call, sections()))
            .collect()
    }
}

/// What `settle_section` builds over the sections in order: each slot's use, the floor's causes,
/// the slots the body may read and each section's count.
struct Sections {
    uses: Vec<SlotUse>,
    causes: Vec<SourceFloorCause>,
    may_read: IdSet<SlotId>,
    counts: Vec<usize>,
    /// A pin may read registers no slot names, so the body may read every slot.
    pinned: bool,
}

/// Each slot's calls that may read it, sorted, and whether one is a walked body's (D694).
struct Reached {
    calls: Vec<Vec<SourceFloorCause>>,
    to_a_body: Vec<bool>,
}

/// Rule 1: a slot a callee surely reads carries each entry slot its value does, so each is read,
/// handed on to that call; the argument-area feeds it reads are credited, as returned.
fn credit<'s>(
    skeleton: &AritySkeleton,
    stated: impl Fn(u64) -> Option<&'s CalleeArity>,
    integer: &Range<usize>,
    uses: &mut [SlotUse],
) -> BTreeSet<usize> {
    let mut credited = BTreeSet::new();
    for column in &skeleton.columns {
        let Callee::Body(entry) = column.callee else {
            continue;
        };
        let reads = match stated(entry) {
            // The convention's count with no statement: the registers written before the call (W7).
            None => (integer.clone())
                .take_while(|at| column.written.contains(SlotId::from_index(*at)))
                .map(SlotId::from_index)
                .collect(),
            // Its listed slots whatever it states (ruling R2), and a variadic tail its call fixes.
            Some(statement) => {
                let mut reads = statement.reads.iter().collect::<Vec<_>>();
                reads.extend(tail_of(column, statement, integer.clone()).unwrap_or_default());
                reads
            }
        };
        // An argument-area parameter it reads where the call stores one at its offset and width.
        let stacked = (stated(entry).into_iter())
            .flat_map(|statement| statement.stack.iter())
            .filter(|(_, _, read)| *read)
            .filter_map(|(offset, width, _)| Some(&column.home(*offset, *width)?.feeds));
        let registers = reads
            .iter()
            .filter_map(|read| column.feeds.get(read.index()));
        let fed = registers.chain(stacked).flat_map(IdSet::iter);
        for fed in fed.map(DenseId::index) {
            match uses.get(fed) {
                Some(used) if !used.proves() => {
                    uses[fed] = SlotUse::HandedOn {
                        bytes: ByteMask::low(skeleton.widths[fed]),
                        to: Box::new([column.call]),
                    };
                }
                Some(_) => {}
                None => _ = credited.insert(fed - uses.len()),
            }
        }
    }
    credited
}

/// What a call may read of the argument area: each area read whose value it may find (D434).
fn handed_area(skeleton: &AritySkeleton, mays: &[MayRead<'_>]) -> BTreeSet<usize> {
    let slots = skeleton.uses.len();
    let mut handed = BTreeSet::new();
    for (column, may) in skeleton.columns.iter().zip(mays) {
        let fed = column
            .feeds
            .iter()
            .chain(column.stack.iter().map(|home| &home.feeds));
        let fed = fed.flat_map(IdSet::iter).map(DenseId::index);
        for area in fed.filter(|fed| *fed >= slots) {
            if reaches(skeleton, column, area, may) {
                handed.insert(area - slots);
            }
        }
    }
    handed
}

/// Each slot's calls that may read it, sorted, and whether one is a walked body's (D694):
/// bounded or not, a call reaches a slot whose entry value may sit where it reads: O(calls R²).
fn reached_by_calls(
    skeleton: &AritySkeleton,
    unproven: &[Option<SourceUnprovenCall>],
    mays: &[MayRead<'_>],
) -> Reached {
    let mut reached = vec![Vec::new(); skeleton.uses.len()];
    let mut to_a_body = vec![false; skeleton.uses.len()];
    for ((column, call), may) in skeleton.columns.iter().zip(unproven).zip(mays) {
        let named = match (column.callee, call) {
            (_, Some(call)) => *call,
            (Callee::Body(entry), None) => SourceUnprovenCall::Stated(entry),
            (Callee::Fixed(fixed), None) => fixed,
        };
        for (at, calls) in reached.iter_mut().enumerate() {
            if reaches(skeleton, column, at, may) {
                calls.push(SourceFloorCause::HandedOn(named));
                to_a_body[at] |= matches!(column.callee, Callee::Body(_));
            }
            let slot = SlotId::from_index(at);
            let mut above = column.above.iter().enumerate();
            if above.any(|(read, entries)| entries.contains(slot) && may.reads(read)) {
                calls.push(SourceFloorCause::HandedAbove(named));
            }
        }
    }
    for calls in &mut reached {
        calls.sort_unstable();
        calls.dedup();
    }
    Reached {
        calls: reached,
        to_a_body,
    }
}

/// A call that does not hand its callee a parameter outside the register slots (one it reads
/// of the argument area, or one no slot places) is a pin: no slot's reach covers it.
fn unreached_calls<'s>(
    skeleton: &AritySkeleton,
    stated: impl Fn(u64) -> Option<&'s CalleeArity>,
    unproven: &[Option<SourceUnprovenCall>],
) -> Vec<SourceFloorCause> {
    (skeleton.columns.iter().zip(unproven))
        .filter(|(column, _)| column.reached(skeleton))
        .filter_map(|(column, call)| {
            let Callee::Body(entry) = column.callee else {
                return None;
            };
            let statement = stated(entry)?;
            let unstored = |(offset, width, read): &(i64, u32, bool)| {
                *read && column.home(*offset, *width).is_none()
            };
            let unreached = statement.unplaced || statement.stack.iter().any(unstored);
            unreached
                .then_some((*call)?)
                .map(SourceFloorCause::HandedOn)
        })
        .collect::<Vec<_>>()
}

/// One section's count: rule 1 over `uses`, a variadic body's named slots at least; its holes and
/// probed slots name the calls they may be handed (D37), with its causes and may-read slots.
fn settle_section(
    skeleton: &AritySkeleton,
    (section, range): &(Section, Range<usize>),
    sections: &mut Sections,
    reached: &Reached,
) {
    let Sections {
        uses,
        causes,
        may_read,
        counts,
        pinned,
    } = sections;
    let Reached {
        calls: reached,
        to_a_body,
    } = reached;
    let (count, _) = crate::body_boundary::section_rule(&uses[range.clone()]);
    // Every section is probed, the float one with no parameter too (D694, no premise); a
    // variadic one's tail past its named slots is the save area's.
    let probed = skeleton.save_area.is_none();
    // Why a slot past the count may still be read: a home no walked call may be handed (that
    // call names it below), or a cause the body states.
    let past = (range.start + count..range.end).filter_map(|at| match &uses[at] {
        SlotUse::Homed { .. } if !(probed && to_a_body[at]) => Some(SourceFloorCause::Homed),
        SlotUse::Unknown(cause) => Some(*cause),
        _ => None,
    });
    causes.extend(past);
    let named = skeleton.save_area.unwrap_or(0);
    let count = match section {
        Section::Float => count,
        _ => count.max(named.min(range.len())),
    };
    // A hole a call of unproven arity may be handed is a parameter the caller must pass.
    let parameters = uses[range.start..range.start + count].iter_mut();
    for (at, used) in (range.start..).zip(parameters) {
        if matches!(used, SlotUse::Unread | SlotUse::Homed { .. })
            && let Some(first) = reached[at].first()
        {
            *used = SlotUse::Unknown(*first);
        }
    }
    // Every slot past the count names each call of unproven arity it may be handed (D37):
    // exact only where none is.
    if probed {
        for at in range.start + count..range.end {
            if let Some(first) = reached[at].first() {
                uses[at] = SlotUse::Unknown(*first);
            }
            causes.extend(reached[at].iter().copied());
        }
    }
    // What the body, or a call it hands one to, may read of the section: each slot a use may
    // read or a call may be handed, probed or not (a save area's tail), D694.
    for at in range.clone() {
        if *pinned || readable(&uses[at]) || !reached[at].is_empty() {
            may_read.insert(SlotId::from_index(at));
        }
    }
    counts.push(count);
}

/// The floor of `causes`, the pins and the argument area (read, or unplaced past full registers),
/// listing the registers a call may read past the counts where nothing else may be read.
fn floor_of(
    skeleton: &AritySkeleton,
    sections: &Sections,
    full: bool,
    area: Option<&SettledArea>,
) -> Option<SourceArityFloor> {
    let read = match (skeleton.save_area.is_none(), full, area) {
        (true, true, None) => Some(SourceFloorCause::ArgumentAreaUnplaced),
        (true, false, Some(area)) if !area.slots.is_empty() => {
            Some(SourceFloorCause::ArgumentAreaRead)
        }
        (true, _, Some(area)) if area.unknown => Some(SourceFloorCause::ArgumentAreaRead),
        _ => None,
    };
    let past_budget = area
        .filter(|area| area.past_budget)
        .map(|_| SourceFloorCause::ArgumentAreaPastBudget);
    // Listed only with no pin and no argument-area read past the registers.
    let listed = !sections.pinned && read.is_none() && past_budget.is_none();
    let listed = listed && skeleton.registers.len() == skeleton.uses.len();
    let causes = (sections.causes.iter().chain(&skeleton.pins).copied())
        .chain(read)
        .chain(past_budget);
    let past = (skeleton.sections.iter().zip(&sections.counts))
        .flat_map(|((_, range), count)| range.start + count..range.end)
        .filter(|at| sections.may_read.contains(SlotId::from_index(*at)))
        .filter_map(|at| skeleton.registers.get(at).map(|(_, register)| *register));
    let past = past.collect::<Vec<_>>();
    SourceArityFloor::of(causes).map(|floor| match listed {
        true => floor.reading_past(past),
        false => floor,
    })
}

/// The slots of `skeleton`'s first section `which` holds, empty where none does.
fn section_of(skeleton: &AritySkeleton, which: impl Fn(&Section) -> bool) -> Range<usize> {
    (skeleton.sections.iter())
        .find(|(section, _)| which(section))
        .map(|(_, range)| range.clone())
        .unwrap_or_default()
}

/// Whether a use may read its slot's entry value: anything but no read or a home nothing loads
/// (D165).
const fn readable(used: &SlotUse) -> bool {
    matches!(
        used,
        SlotUse::Read { .. } | SlotUse::HandedOn { .. } | SlotUse::Unknown(_) | SlotUse::SaveArea
    )
}

/// What one call may read of its caller's slots and argument area, whatever its callee's
/// exactness (D694).
enum MayRead<'s> {
    /// Any slot and any argument-area slot but the float slots in this range, those past the
    /// vectors a cited variadic import's count passes (D715): no statement bounds the call.
    Any(Option<Range<usize>>),
    /// At most these slots, and the argument-area parameters the statement lists as read.
    Slots(IdSet<SlotId>, &'s [(i64, u32, bool)]),
}

/// What `column`'s call may read, `call` its `unproven` reason: its statement's may-read slots, a
/// bounded call's listed reads, else anything; a cited variadic import's floats to its count, D715.
fn call_may<'s>(
    column: &Column,
    stated: impl Fn(u64) -> Option<&'s CalleeArity>,
    call: Option<SourceUnprovenCall>,
    (integer, float): (Range<usize>, Range<usize>),
) -> MayRead<'s> {
    let entry = match column.callee {
        Callee::Fixed(_) => {
            let passed = column.vectors.map(usize::from);
            let uncounted = passed.map(|passed| float.start.saturating_add(passed));
            return MayRead::Any(uncounted.map(|from| from..float.end));
        }
        Callee::Body(entry) => entry,
    };
    match (stated(entry), call) {
        (Some(statement), call) => match (&statement.may_read, call) {
            (Some(reads), _) => MayRead::Slots(reads.clone(), &statement.stack),
            (None, None) => {
                MayRead::Slots(bounded_reads(column, statement, integer), &statement.stack)
            }
            (None, Some(_)) => MayRead::Any(None),
        },
        (None, _) => MayRead::Any(None),
    }
}

impl MayRead<'_> {
    /// Whether the call may read register slot `at`.
    fn reads(&self, at: usize) -> bool {
        match self {
            Self::Any(uncounted) => uncounted.as_ref().is_none_or(|out| !out.contains(&at)),
            Self::Slots(reads, _) => reads.contains(SlotId::from_index(at)),
        }
    }
}

/// Whether `column`'s call may read feed `at` (an entry slot's or an area read's: kept, opaque) as
/// `may` bounds it: carried, untouched, kept or reloaded (D694). O(reads), O(R) if it may read any.
fn reaches(skeleton: &AritySkeleton, column: &Column, at: usize, may: &MayRead<'_>) -> bool {
    let slot = SlotId::from_index(at);
    let area = at >= skeleton.uses.len();
    let kept = area || skeleton.kept.contains(slot);
    let opaque = area || skeleton.opaque.contains(slot);
    let untouched = column.may.contains(slot);
    let carried = |fed: Option<&IdSet<SlotId>>| fed.is_some_and(|fed| fed.contains(slot));
    // Where a value is found in a slot the call may read, what it carries says whether the entry
    // arrives there; `may` answers only for one no value is found in (a merge `found` reads through).
    let in_register = |read: SlotId| {
        let found = column.found.contains(read);
        (found && carried(column.feeds.get(read.index())))
            || (kept && !found)
            || (opaque && column.loaded.contains(read))
    };
    let (reads, stack) = match may {
        MayRead::Any(uncounted) => {
            // An untouched slot the call does not pass sits where no read reaches; a kept one may
            // sit in any slot; any other where a passed or stored argument slot carries it (A1).
            let passed = |at: usize| uncounted.as_ref().is_none_or(|out| !out.contains(&at));
            let stored = (column.stack.iter())
                .any(|home| home.feeds.contains(slot) || (opaque && home.loaded));
            return kept
                || (untouched && (area || passed(at)))
                || stored
                || (0..skeleton.uses.len())
                    .filter(|read| passed(*read))
                    .any(|read| in_register(SlotId::from_index(read)));
        }
        MayRead::Slots(reads, stack) => (reads, *stack),
    };
    let positional = untouched && !column.found.contains(slot) && reads.contains(slot);
    let in_register = positional || reads.iter().any(in_register);
    let in_area =
        (stack.iter())
            .filter(|(_, _, read)| *read)
            .any(|(offset, width, _)| match column.home(*offset, *width) {
                Some(home) => carried(Some(&home.feeds)) || (opaque && home.loaded),
                None => opaque,
            });
    in_register || in_area
}

/// One register parameter a settled arity states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettledRegister {
    /// Its slot among the skeleton's, the boundary's slot id.
    pub at: usize,
    pub class: SlotClass,
    /// The convention's register.
    pub slot: CanonicalStorageId,
    /// The read that types it, never wider than the slot but for a float spanning the next (OR30):
    /// a hole's is the slot's, a float hole's a double's.
    pub observed: CanonicalStorageId,
    pub basis: r2source::Basis,
}

/// The register parameters `settled` states of `skeleton`'s body, section by section up to each
/// count; `None` where the skeleton places no register. O(R).
pub fn register_parameters(
    skeleton: &AritySkeleton,
    settled: &Settled,
) -> Option<Vec<SettledRegister>> {
    if skeleton.registers.len() != settled.uses.len() {
        return None;
    }
    let slots = (skeleton.sections.iter().zip(&settled.counts))
        .flat_map(|((_, range), count)| range.start..range.start + count);
    // A float read wider than its slot is one parameter over the slots it spans (OR30, D760).
    let mut spanned = 0;
    let slots = slots.filter(|at| {
        if *at < spanned {
            return false;
        }
        let (class, slot) = skeleton.registers[*at];
        let read = skeleton.observed.get(*at).copied().flatten();
        let wide = read.filter(|read| class == SlotClass::Float && read.size > slot.size);
        if let Some(read) = wide {
            spanned = *at + usize::try_from(read.size / slot.size.max(1)).unwrap_or(1);
        }
        true
    });
    let parameters = slots.map(|at| {
        let (class, slot) = skeleton.registers[at];
        let read = skeleton.observed.get(at).copied().flatten();
        let observed = match (read, class) {
            (Some(read), _) => read,
            (None, SlotClass::Float) => CanonicalStorageId {
                size: slot.size.min(8),
                ..slot
            },
            (None, _) => slot,
        };
        SettledRegister {
            at,
            class,
            slot,
            observed,
            basis: settled.uses[at].basis(),
        }
    });
    Some(parameters.collect())
}

/// Every parameter `settled` states of `skeleton`'s body: its register parameters, then the
/// argument area's behind a full section (rule 4). `None` where the skeleton places no register.
fn settled_parameters(
    skeleton: &AritySkeleton,
    settled: &Settled,
) -> Option<Vec<r2source::SourceSettledParameter>> {
    use r2source::{SourceParameterLocation, SourceSettledParameter, SourceSlot};
    let registers = register_parameters(skeleton, settled)?;
    let mut parameters = (registers.iter())
        .map(|parameter| {
            let location = match parameter.class {
                SlotClass::Float => parameter.observed,
                _ => parameter.slot,
            };
            Some(SourceSettledParameter {
                location: SourceParameterLocation::Register(location),
                slot: SourceSlot {
                    id: u32::try_from(parameter.at).ok()?,
                    class: parameter.class,
                    basis: parameter.basis,
                },
                bits: parameter.observed.size.checked_mul(8)?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let area = (settled.area.as_ref()).filter(|_| settled.full);
    for (position, parameter) in area
        .into_iter()
        .flat_map(|area| area.slots.iter())
        .enumerate()
    {
        parameters.push(SourceSettledParameter {
            location: SourceParameterLocation::Stack {
                offset: parameter.offset(),
                size_bytes: parameter.slot_bytes(),
                callee_offset: parameter.offset(),
            },
            slot: SourceSlot {
                id: u32::try_from(settled.uses.len() + position).ok()?,
                class: SlotClass::Stack,
                basis: parameter.basis(),
            },
            bits: parameter.observed_bytes().checked_mul(8)?,
        });
    }
    Some(parameters)
}

/// Each of `interface`'s parameters where it is and whether it is read: what `CalleeArity::of`
/// reads of them.
fn read_parameters(
    interface: &r2source::SourceFunctionInterface,
) -> Vec<(r2source::SourceParameterLocation, bool)> {
    (interface.parameters().iter())
        .map(|parameter| (parameter.location(), !parameter.is_hole()))
        .collect()
}

/// What a settled body states to its callers (D694), borrowing `Settled`'s floor: [`restated`]
/// turns it into the interface every caller reads (`CalleeArity::of`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettledStatement<'s> {
    /// Its register parameters, then the argument area's behind a full section (rule 4).
    pub parameters: Vec<r2source::SourceSettledParameter>,
    pub floor: Option<&'s SourceArityFloor>,
}

impl<'s> SettledStatement<'s> {
    /// What `settled` states of `skeleton`'s body; `None` where the skeleton places no register.
    /// O(R + A).
    pub fn of(skeleton: &AritySkeleton, settled: &'s Settled) -> Option<Self> {
        Some(Self {
            parameters: settled_parameters(skeleton, settled)?,
            floor: settled.floor.as_ref(),
        })
    }
}

/// `interface`, a body's alone statement, restated to `statement` (D694): what every caller of
/// the settled body reads; `None` where it cannot restate, and then a caller reads nothing (D411).
pub fn restated(
    interface: &r2source::SourceFunctionInterface,
    statement: &SettledStatement<'_>,
) -> Option<r2source::SourceFunctionInterface> {
    let floor = statement.floor.cloned();
    (interface.with_settled_parameters(&statement.parameters, floor)).ok()
}

/// What a call `statement` bounds reads: its listed slots and the tail the call fixes.
fn bounded_reads(
    column: &Column,
    statement: &CalleeArity,
    integer: std::ops::Range<usize>,
) -> IdSet<SlotId> {
    let mut reads = statement.reads.clone();
    for at in tail_of(column, statement, integer).unwrap_or_default() {
        reads.insert(at);
    }
    reads
}

/// The area as the body and each `credited` callee read it; one only `handed` to a call of unproven
/// arity may be read (D434), one no call is handed is none. `O(reads log reads + HOLE_BUDGET)`.
fn settled_area(
    area: &AreaSkeleton,
    (credited, handed): (
        &std::collections::BTreeSet<usize>,
        &std::collections::BTreeSet<usize>,
    ),
) -> SettledArea {
    if area.slot_bytes == 0 {
        return SettledArea::default();
    }
    let mut observed: BTreeMap<u64, Option<u32>> = BTreeMap::new();
    let mut unproven: BTreeMap<u64, Option<u32>> = BTreeMap::new();
    let mut unknown = area.unplaced
        || (area.unplaced_fed.iter()).any(|fed| credited.contains(fed) || handed.contains(fed));
    for read in &area.reads {
        let fed =
            |of: &std::collections::BTreeSet<usize>| read.fed.is_some_and(|fed| of.contains(&fed));
        let reads = match read.held {
            AreaHeld::Observed => &mut observed,
            _ if fed(credited) => &mut observed,
            AreaHeld::Unproven => &mut unproven,
            AreaHeld::Unread if fed(handed) => &mut unproven,
            AreaHeld::Unread => continue,
        };
        let entry = reads.entry(read.slot).or_insert(Some(0));
        match entry {
            Some(bytes) if read.end <= area.slot_bytes => *bytes = (*bytes).max(read.end),
            _ => *entry = None,
        }
    }
    // An unproven read places a slot only below an observed one; above, or across two, it bounds
    // nothing, as an unplaced read.
    let highest = observed.keys().next_back().copied();
    let mut below = BTreeMap::new();
    for (slot, bytes) in unproven {
        match bytes {
            Some(bytes) if highest.is_some_and(|highest| slot < highest) => {
                below.insert(slot, bytes);
            }
            _ => unknown = true,
        }
    }
    let mut settled = area_slots((&observed, &below), area.first_offset, area.slot_bytes);
    settled.unknown |= unknown;
    settled
}

/// Unread slots the argument area may hold below its highest read; past them its slots are a floor.
pub(crate) const HOLE_BUDGET: usize = 64;

/// The slots below the highest read are parameters (rule 4), each `observed` its widest read, an
/// `unproven` read no hole. Work: `O(reads + HOLE_BUDGET)`, whatever offset a read names.
pub(crate) fn area_slots(
    (observed, unproven): (&BTreeMap<u64, Option<u32>>, &BTreeMap<u64, u32>),
    first_offset: i64,
    slot_bytes: u32,
) -> SettledArea {
    let highest = observed.keys().next_back().copied();
    let mut area = SettledArea::default();
    let parameters = &mut area.slots;
    let mut holes = 0;
    for slot in (0..).take_while(|slot| highest.is_some_and(|highest| *slot <= highest)) {
        if !observed.contains_key(&slot) {
            if holes == HOLE_BUDGET {
                r2il::refusal_evidence!(
                    "interface-recovery",
                    "argument-area slot {slot} is past {HOLE_BUDGET} holes below the read at slot {highest:?}"
                );
                area.past_budget = true;
                break;
            }
            holes += 1;
        }
        let rounded = |bytes: u32| bytes.next_power_of_two().min(slot_bytes);
        let Some(observed_bytes) = (observed.get(&slot))
            .map_or(Some(None), |bytes| bytes.map(|bytes| Some(rounded(bytes))))
        else {
            // A read crossing into the next slot places no parameter: the slots below stand.
            r2il::refusal_evidence!(
                "interface-recovery",
                "argument-area slot {slot} is read across its end, so the slots stop below it"
            );
            area.unknown = true;
            break;
        };
        let Some(offset) = i64::try_from(slot)
            .ok()
            .and_then(|slot| slot.checked_mul(i64::from(slot_bytes)))
            .and_then(|displacement| first_offset.checked_add(displacement))
        else {
            break;
        };
        // An unproven read past the observed bytes leaves those bytes' use unknown (default deny).
        let (observed_bytes, read) = match (observed_bytes, unproven.get(&slot)) {
            (Some(bytes), Some(wider)) if rounded(*wider) > bytes => {
                (rounded(*wider), StackSlotRead::Unproven)
            }
            (Some(bytes), _) => (bytes, StackSlotRead::Observed),
            (None, Some(bytes)) => (rounded(*bytes), StackSlotRead::Unproven),
            (None, None) => (slot_bytes, StackSlotRead::Unread),
        };
        parameters.push(RecoveredStackParameter::new(
            offset,
            slot_bytes,
            observed_bytes,
            read,
        ));
    }
    area
}

/// Why `column`'s call may read past what it lists, `None` where its callee's statement bounds it:
/// a body stating nothing, a floor, or an exact statement whose homes it does not find (D37).
fn unproven<'s>(
    column: &Column,
    stated: impl Fn(u64) -> Option<&'s CalleeArity>,
    integer: std::ops::Range<usize>,
) -> Option<SourceUnprovenCall> {
    let entry = match column.callee {
        Callee::Fixed(call) => return Some(call),
        Callee::Body(entry) => entry,
    };
    let Some(statement) = stated(entry) else {
        return Some(SourceUnprovenCall::Unstated(entry));
    };
    let fixed = statement.tail_bounds && tail_of(column, statement, integer).is_some();
    if !statement.exact && !fixed {
        return Some(SourceUnprovenCall::Floor(entry));
    }
    let stored = |(offset, width, _): &(i64, u32, bool)| column.home(*offset, *width).is_some();
    let found = !statement.unplaced
        && (statement.homes.iter()).all(|home| column.found.contains(home))
        && statement.stack.iter().all(stored);
    match (found, statement.exact) {
        (true, _) => None,
        (false, true) => Some(SourceUnprovenCall::Stated(entry)),
        (false, false) => Some(SourceUnprovenCall::Floor(entry)),
    }
}

/// The integer slots past its last home a variadic `statement`'s tail takes where `column`'s call
/// fixes its count (a printf literal at its format, a constant at its count parameter), else None.
fn tail_of(
    column: &Column,
    statement: &CalleeArity,
    integer: std::ops::Range<usize>,
) -> Option<Vec<SlotId>> {
    let literal = (statement.format)
        .and_then(|at| column.formats.iter().find(|(held, _)| *held == at))
        .map(|(_, count)| *count);
    let counted = || {
        let (at, count) = statement.tail_count?;
        let (_, value) = column.constants.iter().find(|(held, _)| *held == at)?;
        count.bound(*value)
    };
    let tail = literal.or_else(counted)?;
    let past = (statement.homes.iter().map(DenseId::index))
        .filter(|at| integer.contains(at))
        .map(|at| at + 1)
        .max()
        .unwrap_or(integer.start);
    Some(
        (past..integer.end)
            .take(tail)
            .map(SlotId::from_index)
            .collect(),
    )
}

/// The raw reads of a body its settled arity does not hold: A1 broken (doc/adr-cold-closure.md,
/// "D730 as built").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Uncontained {
    /// The register slots the body's own operations read raw that `Settled::may_read` lacks.
    pub registers: Vec<usize>,
    /// Each call that may read a slot it is handed an entry value in, with the entry slots
    /// `Settled::may_read` lacks.
    pub handed: Vec<(CallSiteId, Vec<usize>)>,
    /// The argument-area slots read raw that no settled slot, unknown area or open floor covers.
    pub area: Vec<u64>,
    /// How many register slots the witness holds the row to, how many it may read, of how many:
    /// a check with none witnessed, or every slot readable, is vacuous.
    pub witnessed: (usize, usize, usize),
}

impl Uncontained {
    pub fn is_empty(&self) -> bool {
        self.registers.is_empty() && self.handed.is_empty() && self.area.is_empty()
    }

    /// Whether the check held the row to nothing: no slot witnessed, or every slot readable.
    pub fn is_vacuous(&self) -> bool {
        let (witnessed, may_read, slots) = self.witnessed;
        witnessed == 0 || may_read == slots
    }
}

/// A1 apart from recovery (D730): each slot read raw, or a call may find where its callee may read,
/// is one `settled` may read; `None` unwitnessed (D743). O(calls × (R + stored) × R/64 + area).
pub fn uncontained(
    skeleton: &AritySkeleton,
    settled: &Settled,
    statement_of: &dyn Fn(u64) -> Option<CalleeArity>,
) -> Option<Uncontained> {
    let raw = skeleton.raw.as_ref()?;
    let lacks = |at: &usize| !settled.may_read.contains(SlotId::from_index(*at));
    let registers = (raw.iter().map(DenseId::index)).filter(lacks).collect();
    // Each call's callee read as `settle` reads it: a self call reads the row itself.
    let own = CalleeArity::settled(skeleton, settled);
    let calls = Calls::of(skeleton, &|entry| match entry == skeleton.entry {
        true => Some(own.clone()),
        false => statement_of(entry),
    });
    let mut witnessed = raw.clone();
    let mut handed = Vec::new();
    for (column, may) in skeleton.columns.iter().zip(&calls.mays(skeleton)) {
        let found = handed_in(skeleton, (column, column.handed.as_deref()?), may);
        witnessed.union_with(&found);
        let fed = found.iter().map(DenseId::index).filter(lacks);
        let fed = fed.collect::<Vec<_>>();
        if !fed.is_empty() {
            handed.push((column.call, fed));
        }
    }
    // A floor listing no register past its count may read any slot past it, as a caller reads it.
    let unlisted =
        (settled.floor.as_ref()).is_some_and(|floor| floor.reads_past() && floor.past().is_none());
    let any = |area: &SettledArea| area.unknown || area.past_budget;
    let reads = skeleton.area.iter().flat_map(|area| area.reads.iter());
    let read_raw = reads
        .map(|read| Some((read.slot, read.raw?)))
        .collect::<Option<Vec<_>>>()?;
    let area = (read_raw.into_iter())
        .filter(|(_, raw)| *raw && !unlisted)
        .filter(|(slot, _)| {
            settled.area.as_ref().is_none_or(|area| {
                !any(area) && usize::try_from(*slot).is_ok_and(|slot| slot >= area.slots.len())
            })
        })
        .map(|(slot, _)| slot)
        .collect::<std::collections::BTreeSet<_>>();
    Some(Uncontained {
        registers,
        handed,
        area: area.into_iter().collect(),
        witnessed: (
            witnessed.iter().count(),
            settled.may_read.iter().count(),
            skeleton.uses.len(),
        ),
    })
}

/// The entry slots `column`'s call may find where `may` lets it read, the exact dual of `reaches`
/// (D730): its `CallUse` witness, arrivals, carried, kept, stored and opaque ones. O(R²/64 + stack).
fn handed_in(
    skeleton: &AritySkeleton,
    (column, handed): (&Column, &[HandedEntry]),
    may: &MayRead<'_>,
) -> IdSet<SlotId> {
    let slots = skeleton.uses.len();
    let mut fed = IdSet::new(slots);
    let carries = |fed: &mut IdSet<SlotId>, carried: Option<&IdSet<SlotId>>| {
        let carried = carried.into_iter().flat_map(IdSet::iter);
        for entry in carried.filter(|entry| entry.index() < slots) {
            fed.insert(entry);
        }
    };
    for handed in handed.iter().filter(|handed| may.reads(handed.slot)) {
        debug_assert!(handed.slot < slots);
        fed.union_with(&handed.entries);
    }
    // An unbounded call finds a kept entry anywhere and an untouched one in any slot it is passed.
    let any = matches!(may, MayRead::Any(_));
    if any {
        fed.union_with(&skeleton.kept);
    }
    for at in (0..slots).filter(|at| may.reads(*at)) {
        let slot = SlotId::from_index(at);
        let found = column.found.contains(slot);
        if found {
            carries(&mut fed, column.feeds.get(at));
        } else {
            fed.union_with(&skeleton.kept);
        }
        if column.may.contains(slot) && (any || !found) {
            fed.insert(slot);
        }
        if column.loaded.contains(slot) {
            fed.union_with(&skeleton.opaque);
        }
    }
    // The argument area: every stored slot for an unbounded call, else each listed read parameter
    // where the call stores one at its offset and width, any opaque entry where it stores none.
    let read = match may {
        MayRead::Any(_) => (column.stack.iter())
            .map(|home| (Some(&home.feeds), home.loaded))
            .collect::<Vec<_>>(),
        MayRead::Slots(_, stack) => (stack.iter())
            .filter(|(_, _, read)| *read)
            .map(|(offset, width, _)| {
                let home = column.home(*offset, *width);
                (
                    home.map(|home| &home.feeds),
                    home.is_none_or(|home| home.loaded),
                )
            })
            .collect(),
    };
    for (carried, loaded) in read {
        carries(&mut fed, carried);
        if loaded {
            fed.union_with(&skeleton.opaque);
        }
    }
    fed
}

/// The values the body's own operations read a byte of, from roots of its own, never recovery's:
/// A1's raw witness (doc/adr-cold-closure.md, "D730 as built").
pub(crate) struct RawReads {
    read: crate::dense::IdMap<crate::ValueId, crate::bytes::ByteMask>,
}

impl RawReads {
    /// O(K × (V + E) + lanes × (B + E)) for K framed objects a read reaches: a round adds the
    /// stores of objects first read, so the rounds end within K + 1.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            scan_in_loop,
            reason = "one backward walk per result lane, the convention's few (four on System V x86-64)"
        )
    )]
    pub(crate) fn of(
        (func, graph, homes): (&crate::SSAFunction, &crate::graph::SsaGraph, Homes),
        (facts, kept): (
            &crate::semantic::PreparedFunctionFacts,
            &dyn Fn(CanonicalStorageId) -> bool,
        ),
        lanes: impl IntoIterator<Item = CanonicalStorageId>,
        read_by_call: impl Fn(crate::InstId) -> Option<crate::bytes::ByteMask>,
    ) -> Self {
        use crate::SSAOp;
        use crate::graph::InstPayload;
        use crate::semantic::ObjectKind::{FrameObject, StackSlot};
        let framed = |object: crate::ObjectId| {
            let kind = facts.objects.object(object).map(|object| &object.kind);
            matches!(kind, Some(StackSlot { base, .. } | FrameObject { base, .. })
                if *base == crate::function::StackAddressBase::StackPointer)
                && !facts.objects.frame_reach.escaped(object)
        };
        // Each framed store's value by its object, and the object each framed load reads.
        let mut stored = IdSet::new(graph.insts.len());
        let mut stores = crate::dense::IdVec::from_fn(facts.objects.objects.len(), |_| Vec::new());
        let mut loaded = crate::dense::IdVec::from_fn(graph.values.len(), |_| None);
        let accesses = facts.structured.memory_accesses.values();
        for access in accesses.filter(|access| framed(access.object)) {
            match (access.is_write, access.value) {
                (true, Some(value)) => {
                    stored.insert(access.id.inst);
                    stores[access.object].push(value);
                }
                (false, Some(value)) => loaded[value] = Some(access.object),
                (_, None) => {}
            }
        }
        let mut roots = Vec::new();
        let mut listed = Vec::new();
        let effects = (graph.insts.iter()).filter(|inst| crate::demand::has_effect(inst));
        for inst in effects {
            // A call whose reads a callee's statement decides is read at `Arity` (`Column::handed`);
            // another reads the bytes its listed arguments cover, never the rest of the register.
            let saved = match &inst.payload {
                InstPayload::Op(SSAOp::CallUse { .. }) => {
                    let bytes = read_by_call(inst.id).into_iter();
                    let read = bytes.flat_map(|bytes| {
                        graph
                            .inputs(inst.id)
                            .iter()
                            .map(move |input| (*input, bytes))
                    });
                    listed.extend(read);
                    continue;
                }
                InstPayload::Op(SSAOp::Store { val, .. }) if stored.contains(inst.id) => Some(*val),
                _ => None,
            };
            let inputs = graph.inputs(inst.id).iter();
            roots.extend(inputs.filter(|input| Some(**input) != saved));
        }
        // Every result lane, whatever is decided (D694, D734).
        let mut back = Vec::new();
        for lane in lanes {
            let returned = crate::liveout::ReturnReach::over(func, graph, &[lane]);
            back.extend((returned.iter()).map(|value| (value, crate::bytes::ByteMask::All)));
        }
        listed.extend(handed_back_roots(graph, back, homes, kept));
        let roots = (roots
            .into_iter()
            .map(|root| (root, crate::bytes::ByteMask::All)))
        .chain(listed);
        Self {
            read: read_through_stores(graph, roots.collect(), &loaded, &stores),
        }
    }

    /// Whether an operation of the body reads a byte of `value`.
    pub(crate) fn reads(&self, value: crate::ValueId) -> bool {
        self.read.get(value).is_some()
    }
}

/// What operations read of the bytes `returned` hands back: never an entry byte back at its home, a
/// copied one only into a register `kept` (OR22, D758; adr-cold-closure "OR22 as built").
pub(crate) fn handed_back_roots(
    graph: &crate::graph::SsaGraph,
    returned: impl IntoIterator<Item = (crate::ValueId, crate::bytes::ByteMask)>,
    homes: Homes,
    kept: &dyn Fn(CanonicalStorageId) -> bool,
) -> Vec<(crate::ValueId, crate::bytes::ByteMask)> {
    walk_back(graph, returned, (homes, kept), &mut |_| {})
}

/// Whether every byte `returned` hands back is its register's entry at its home, through moves
/// alone: no operation, no other entry and no constant reaches it (D758's restore, OR22's walk).
pub(crate) fn restores_its_entry(
    graph: &crate::graph::SsaGraph,
    returned: impl IntoIterator<Item = crate::ValueId>,
    homes: Homes,
) -> bool {
    let returned = (returned.into_iter()).map(|value| (value, crate::bytes::ByteMask::All));
    let mut constant = false;
    let roots = walk_back(graph, returned, (homes, &|_| true), &mut |passed| {
        constant |= passed == Passed::Constant;
    });
    roots.is_empty() && !constant
}

/// Which `candidates` every return hands back restored, in the lift's own SSA under no callee's
/// statement (D758): one construction and promotion under `control`, then one walk each.
pub(crate) fn restored_registers(
    blocks: &[r2il::R2ILBlock],
    declared: &crate::cfg::DeclaredSuccessors,
    (arch, frame, control): (
        &crate::Arch,
        &crate::site_boundary::LiftFrame,
        &dyn crate::SsaWorkControl,
    ),
    candidates: &[CanonicalStorageId],
) -> Result<Vec<CanonicalStorageId>, crate::SsaPrepareError> {
    let context = crate::SourceMachineContext::from_blocks_with_interfaces(
        blocks,
        Some(arch),
        None,
        frame.roles,
        Some(frame.conventions.clone()),
        Vec::new(),
    );
    let func = crate::SSAFunction::promoted_alone(blocks, arch, (&context, declared), control)?;
    let graph = crate::graph::SsaGraph::try_from_function(&func)
        .map_err(|error| crate::SsaPrepareError::Integrity(error.rule()))?;
    let homes = Homes::of_registers(Some(&context));
    let restored = candidates.iter().filter(|register| {
        let lane = crate::liveout::ReturnReach::over(&func, &graph, &[**register]);
        lane.has_returns()
            && lane.clobbered_blocks().next().is_none()
            && restores_its_entry(&graph, lane.iter(), homes)
    });
    Ok(restored.copied().collect())
}

/// Whether the returns hand back every byte of `slot`'s entry at its home, through copies, merges and
/// views placed by `homes`: the result side's "returns the caller's value", OR22's walk (D758).
pub(crate) fn hands_back_the_callers(
    graph: &crate::graph::SsaGraph,
    returned: impl IntoIterator<Item = crate::ValueId>,
    (slot, homes): (CanonicalStorageId, Homes),
) -> bool {
    use crate::bytes::ByteMask;
    let returned = (returned.into_iter()).map(|value| (value, ByteMask::All));
    // An entry's bytes reach home a view at a time, so each entry's are joined before judged whole.
    let mut home = crate::dense::IdMap::<crate::ValueId, ByteMask>::new(graph.values.len());
    let mut found = false;
    walk_back(graph, returned, (homes, &|_| true), &mut |passed| {
        let Passed::Home(entry, mask) = passed else {
            return;
        };
        let storage = graph.value(entry).and_then(|value| value.canonical_storage);
        if storage.is_some_and(|storage| storage.location() == slot.location()) {
            let whole = ByteMask::whole(graph.var(entry).size);
            let known = home.get_or_insert_with(entry, || ByteMask::NONE);
            *known = known.union(mask.intersection(whole));
            found |= *known == whole;
        }
    });
    found
}

/// Whether a register's storage offset places its lanes: only on a little-endian register file,
/// where a lane's low byte is at its own offset (liveness `ValueContent` maps the others).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Homes {
    ByOffset,
    Refused,
}

impl Homes {
    /// By the register file's byte order the machine context carries; an unknown order places nothing.
    pub(crate) fn of_registers(machine_context: Option<&crate::SourceMachineContext>) -> Self {
        let little = machine_context.is_some_and(|context| {
            let order = context.memory_model().register_endianness();
            order == crate::MachineMemoryEndianness::Little
        });
        match little {
            true => Self::ByOffset,
            false => Self::Refused,
        }
    }
}

/// What OR22's walk passes without rooting it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Passed {
    /// An entry, or an entry lane, back where its register holds it, with the bytes that reach.
    Home(crate::ValueId, crate::bytes::ByteMask),
    /// A constant, which has no home.
    Constant,
}

/// OR22's one walk: the roots of what `returned` hands back, each entry left unrooted at its home
/// told to `passed`, a copy's only where `kept` keeps its register. O(V × 68) (adr-cold-closure).
fn walk_back(
    graph: &crate::graph::SsaGraph,
    returned: impl IntoIterator<Item = (crate::ValueId, crate::bytes::ByteMask)>,
    (homes, kept): (Homes, &dyn Fn(CanonicalStorageId) -> bool),
    passed: &mut dyn FnMut(Passed),
) -> Vec<(crate::ValueId, crate::bytes::ByteMask)> {
    use crate::SSAOp;
    use crate::bytes::ByteMask;
    use crate::graph::InstPayload;
    let width = |value: crate::ValueId| ByteMask::whole(graph.var(value).size);
    let mut handed =
        crate::dense::IdMap::<crate::ValueId, (ByteMask, Home, bool)>::new(graph.values.len());
    let mut roots = crate::dense::IdMap::<crate::ValueId, ByteMask>::new(graph.values.len());
    let mut back = (returned.into_iter())
        .map(|(value, mask)| {
            let storage = graph.value(value).and_then(|value| value.canonical_storage);
            (value, mask, Home::of(storage), false)
        })
        .collect::<Vec<_>>();
    while let Some((value, mask, home, written)) = back.pop() {
        let before = handed.get(value).copied();
        let mask = (before.map_or(ByteMask::NONE, |(mask, ..)| mask))
            .union(mask.intersection(width(value)));
        let home = before.map_or(home, |(_, known, _)| known.join(home));
        let written = before.is_some_and(|(.., known)| known) || written;
        if before == Some((mask, home, written)) || mask.is_empty() {
            continue;
        }
        handed.insert(value, (mask, home, written));
        let mut root = |value, mask: ByteMask| {
            let known = roots.get_or_insert_with(value, || ByteMask::NONE);
            *known = known.union(mask);
        };
        let inst = graph.def_inst(value).and_then(|inst| graph.inst(inst));
        // A constant has no definition and no home: the walk passes it by below.
        if graph.var(value).is_const() {
            passed(Passed::Constant);
            continue;
        }
        // An entry, or a projection of one, is no read where it lands where its register holds it.
        if let Some(storage) = graph.entry_storage(value) {
            let homed = home != Home::Mixed && Home::of(Some(storage)) == home;
            match homed && (!written || kept(storage)) {
                false => root(value, mask),
                true => passed(Passed::Home(value, mask)),
            }
            continue;
        }
        // A value no operation defines that is no entry is held as it is: a root.
        let Some(inst) = inst else {
            root(value, mask);
            continue;
        };
        let inputs = crate::bytes::observed_input_bytes(graph, inst, mask);
        let at = |offset: i128| home.moved(offset, homes);
        match &inst.payload {
            InstPayload::Phi { .. } | InstPayload::Op(SSAOp::Copy { .. }) => {
                let written = written || matches!(inst.payload, InstPayload::Op(_));
                back.extend(inputs.map(|(_, input, mask)| (input, mask, home, written)));
            }
            InstPayload::Op(SSAOp::Subpiece { offset, .. }) => {
                let home = at(-i128::from(*offset));
                back.extend(inputs.map(|(_, input, mask)| (input, mask, home, written)));
            }
            InstPayload::Op(SSAOp::Piece { lo, .. }) => {
                let lo = i128::from(graph.var(*lo).size);
                for (index, input, mask) in inputs {
                    back.push((input, mask, at(if index == 0 { lo } else { 0 }), written));
                }
            }
            InstPayload::Op(SSAOp::Insert(_)) => {
                for (index, input, mask) in inputs {
                    match index {
                        0 => back.push((input, mask, home, written)),
                        _ => root(input, mask),
                    }
                }
            }
            InstPayload::Op(_) => root(value, mask),
        }
    }
    (roots.iter())
        .map(|(value, mask)| (value, mask.intersection(width(value))))
        .filter(|(_, mask)| !mask.is_empty())
        .collect()
}

/// Where a handed-back value's byte 0 lands in register space: one offset, or more than one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Home {
    At(i128),
    Mixed,
}

impl Home {
    /// Where a register's byte 0 is, by its offset: a byte view alone needs the file's byte order.
    fn of(storage: Option<CanonicalStorageId>) -> Self {
        let storage =
            storage.filter(|storage| storage.space == crate::CanonicalStorageSpace::Register);
        storage.map_or(Self::Mixed, |storage| Self::At(i128::from(storage.offset)))
    }

    fn join(self, other: Self) -> Self {
        match self == other {
            true => self,
            false => Self::Mixed,
        }
    }

    /// Where a byte view `by` bytes up lands: placed by offset only on a little-endian file.
    fn moved(self, by: i128, homes: Homes) -> Self {
        match (self, homes) {
            (Self::At(at), Homes::ByOffset) => Self::At(at + by),
            _ => Self::Mixed,
        }
    }
}

/// The values the closure of `roots` reaches a byte of, a read value's framed object adding its
/// `stores` as roots once: a round adds the stores of objects first read, so K + 1 rounds at most.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        scan_in_loop,
        reason = "one closure per round, the rounds bounded by the framed objects first read"
    )
)]
fn read_through_stores(
    graph: &crate::graph::SsaGraph,
    mut roots: Vec<(crate::ValueId, crate::bytes::ByteMask)>,
    loaded: &crate::dense::IdVec<crate::ValueId, Option<crate::ObjectId>>,
    stores: &crate::dense::IdVec<crate::ObjectId, Vec<crate::ValueId>>,
) -> crate::dense::IdMap<crate::ValueId, crate::bytes::ByteMask> {
    let mut read = crate::dense::IdMap::new(graph.values.len());
    let mut drawn = IdSet::new(stores.len());
    while !roots.is_empty() {
        let round = (roots.drain(..)).map(|(value, bytes)| (value, bytes, crate::edge_fold::ALL));
        let closure = crate::bytes::closure_under(graph, round.collect::<Vec<_>>());
        for (value, bytes) in closure.bytes.iter() {
            if bytes.is_empty() {
                continue;
            }
            let held = read.get_or_insert_with(value, || crate::bytes::ByteMask::NONE);
            let first = held.is_empty();
            *held = held.union(*bytes);
            if !first {
                continue;
            }
            if let Some(object) = loaded[value].filter(|object| drawn.insert(*object)) {
                let stored = stores[object].iter();
                roots.extend(stored.map(|value| (*value, crate::bytes::ByteMask::All)));
            }
        }
    }
    read
}

/// The bytes of a `CallUse` of `storage` that a call listing `listed` there reads: placed by offset
/// where `homes` places lanes so, else every byte, as a witness over-reads what it cannot place.
pub(crate) fn listed_bytes(
    storage: CanonicalStorageId,
    listed: CanonicalStorageId,
    homes: Homes,
) -> crate::bytes::ByteMask {
    use crate::bytes::ByteMask;
    let end = |storage: CanonicalStorageId| storage.offset.saturating_add(u64::from(storage.size));
    let start = listed.offset.saturating_sub(storage.offset);
    let stop = end(listed).min(end(storage)).saturating_sub(storage.offset);
    match (homes, u32::try_from(start), u32::try_from(stop)) {
        (Homes::ByOffset, Ok(start), Ok(stop)) => {
            ByteMask::whole(stop).without(ByteMask::whole(start))
        }
        _ => ByteMask::whole(storage.size),
    }
}

/// The register slots `bytes` of an entry value (or an entry lane of one) cover, placed as recovery
/// credits them (OR30, `slot_bytes_read`); none for another value.
fn entry_slots<'r>(
    graph: &crate::graph::SsaGraph,
    machine_context: Option<&'r crate::SourceMachineContext>,
    value: crate::ValueId,
    bytes: crate::bytes::ByteMask,
    registers: &'r [(SlotClass, CanonicalStorageId)],
) -> impl Iterator<Item = usize> + 'r {
    let storage = graph.entry_storage(value);
    let covers = move |slot| {
        storage.is_some_and(|root| {
            !crate::machine_context::slot_bytes_read(machine_context, root, bytes, slot).is_empty()
        })
    };
    (registers.iter().enumerate())
        .filter(move |(_, (_, slot))| covers(*slot))
        .map(|(at, _)| at)
}

/// The register slots a byte of whose entry value (or an entry lane of it) an operation of the
/// body reads (`RawReads`, D730). O(entry values × R).
pub(crate) fn raw_entry_reads(
    (graph, raw): (&crate::graph::SsaGraph, &RawReads),
    registers: &[(SlotClass, CanonicalStorageId)],
    machine_context: Option<&crate::SourceMachineContext>,
) -> IdSet<SlotId> {
    let mut reads = IdSet::new(registers.len());
    for (value, bytes) in raw.read.iter() {
        for at in entry_slots(graph, machine_context, value, *bytes, registers) {
            reads.insert(SlotId::from_index(at));
        }
    }
    reads
}

/// Where the entry values of the slots no operation of the body reads flow, for `Column::handed`
/// (D730): a forward mark of each value with those slots, through every operation.
pub(crate) struct Handing {
    /// Each unread slot's entry values, with the slots each overlaps.
    entries: crate::dense::IdMap<crate::ValueId, IdSet<SlotId>>,
    marks: crate::dense::IdMap<crate::ValueId, IdSet<SlotId>>,
}

/// Each `pending` value's mark carried forward to every output it feeds, to a fixpoint: a mark
/// only grows, at most `slots` times per value, so this ends in O(slots × (V + E)).
fn spread_marks(
    graph: &crate::graph::SsaGraph,
    marks: &mut crate::dense::IdMap<crate::ValueId, IdSet<SlotId>>,
    mut pending: Vec<crate::ValueId>,
    slots: usize,
) {
    while let Some(value) = pending.pop() {
        let Some(mark) = marks.get(value).cloned() else {
            continue;
        };
        for site in graph.use_sites(value) {
            let Some(out) = graph.inst(site.inst).and_then(|inst| inst.output) else {
                continue;
            };
            let held = marks.get_or_insert_with(out, || IdSet::new(slots));
            if held.union_with(&mark) {
                pending.push(out);
            }
        }
    }
}

impl Handing {
    /// The marks of the slots outside `raw`. A value's mark only grows, at most R times, so the
    /// walk is O(R × (V + E)).
    pub(crate) fn of(
        graph: &crate::graph::SsaGraph,
        machine_context: Option<&crate::SourceMachineContext>,
        registers: &[(SlotClass, CanonicalStorageId)],
        raw: &IdSet<SlotId>,
    ) -> Self {
        let mut entries = crate::dense::IdMap::new(graph.values.len());
        let mut pending = Vec::new();
        for value in &graph.values {
            let mut slots = IdSet::new(registers.len());
            let whole = crate::bytes::ByteMask::All;
            let unread = entry_slots(graph, machine_context, value.id, whole, registers);
            let unread = unread.map(SlotId::from_index);
            for at in unread.filter(|at| !raw.contains(*at)) {
                slots.insert(at);
            }
            if !slots.is_empty() {
                entries.insert(value.id, slots);
                pending.push(value.id);
            }
        }
        let mut marks = entries.clone();
        spread_marks(graph, &mut marks, pending, registers.len());
        Self { entries, marks }
    }

    /// Each `CallUse` in `reads` by the slots it fills, with the unread entry slots reaching a byte of
    /// it: the mark, confirmed by a closure where the body wrote it. O(reads × R × (V + E)).
    pub(crate) fn at(
        &self,
        graph: &crate::graph::SsaGraph,
        registers: &[(SlotClass, CanonicalStorageId)],
        reads: &[crate::InstId],
    ) -> HandedOn {
        let mut handed = Vec::new();
        for read in reads {
            let Some(crate::SSAOp::CallUse { src, storage }) = graph.op(*read) else {
                continue;
            };
            let Some(mark) = self.marks.get(*src).filter(|mark| !mark.is_empty()) else {
                continue;
            };
            let filled = (registers.iter().enumerate())
                .filter(|(_, (_, slot))| storage.overlaps(*slot))
                .map(|(at, (_, slot))| (at, *slot));
            // An entry handed as it came fills each slot it covers with that slot's (OR30).
            let own = |(at, _): (usize, CanonicalStorageId)| {
                let mut fed = IdSet::new(registers.len());
                let slot = SlotId::from_index(at);
                _ = mark.contains(slot).then(|| fed.insert(slot));
                HandedEntry {
                    slot: at,
                    entries: std::sync::Arc::new(fed),
                }
            };
            match graph.def_inst(*src) {
                None => handed.extend(filled.map(own)),
                // Every byte the call is handed: one above the slot is the floor's (`Column::above`).
                Some(_) => {
                    let entries = self.reached_from(graph, registers.len(), *src);
                    let entries = std::sync::Arc::new(entries);
                    handed.extend(filled.map(|(at, _)| HandedEntry {
                        slot: at,
                        entries: std::sync::Arc::clone(&entries),
                    }));
                }
            }
        }
        handed.retain(|handed| !handed.entries.is_empty());
        handed.into_boxed_slice()
    }

    /// The unread entry slots whose values one closure from `root` reaches a byte of. O(V + E).
    fn reached_from(
        &self,
        graph: &crate::graph::SsaGraph,
        slots: usize,
        root: crate::ValueId,
    ) -> IdSet<SlotId> {
        let root = (root, crate::bytes::ByteMask::All, crate::edge_fold::ALL);
        let closure = crate::bytes::closure_under(graph, [root]);
        let mut fed = IdSet::new(slots);
        let reached = (closure.bytes.iter()).filter(|(_, bytes)| !bytes.is_empty());
        for entries in reached.filter_map(|(value, _)| self.entries.get(value)) {
            fed.union_with(entries);
        }
        fed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const F: u64 = 0x1000;
    const G: u64 = 0x2000;

    fn read() -> SlotUse {
        SlotUse::Read {
            bytes: ByteMask(0xff),
        }
    }

    fn unread() -> [SlotUse; 4] {
        [const { SlotUse::Unread }; 4]
    }

    fn set(slots: &[usize]) -> IdSet<SlotId> {
        let mut set = IdSet::new(4);
        for at in slots {
            set.insert(SlotId::from_index(*at));
        }
        set
    }

    /// The register at `offset`, `size` bytes wide.
    fn register(offset: u64, size: u32) -> CanonicalStorageId {
        CanonicalStorageId {
            space: crate::CanonicalStorageSpace::Register,
            offset,
            size,
        }
    }

    /// Asserts what `handed_back_roots` roots of x0 at the returns of `blocks`, x0 kept by the body:
    /// each root's defining op (`entry` where none) and bytes.
    fn assert_handed_back(case: &str, blocks: &[r2il::R2ILBlock], expected: &[(&str, u64)]) {
        assert_handed_back_by(case, blocks, (Homes::ByOffset, true), expected);
    }

    /// `assert_handed_back` with the register file placing lanes as `homes` says, and x0 `kept`.
    fn assert_handed_back_by(
        case: &str,
        blocks: &[r2il::R2ILBlock],
        (homes, kept): (Homes, bool),
        expected: &[(&str, u64)],
    ) {
        let mut spec = r2il::ArchSpec::new("aarch64");
        spec.addr_size = 8;
        for (name, offset) in [("x0", 0), ("x1", 8), ("x2", 16)] {
            spec.add_register(r2il::RegisterDef::new(name, offset, 8));
        }
        let arch = crate::Arch::new(spec);
        let func = crate::SSAFunction::from_blocks_with_arch(blocks, Some(&arch)).expect("ssa");
        let graph = crate::graph::SsaGraph::from_function(&func);
        let lane = crate::liveout::ReturnReach::over(&func, &graph, &[register(0, 8)]);
        let returned = (lane.iter()).map(|value| (value, crate::bytes::ByteMask::All));
        let name = |value| match graph.def_inst(value).and_then(|inst| graph.op(inst)) {
            Some(op) => format!("{op:?}")
                .split([' ', '{'])
                .next()
                .unwrap_or("op")
                .to_string(),
            None => "entry".to_string(),
        };
        let kept = |storage: CanonicalStorageId| kept && storage.offset < 8;
        let found = (handed_back_roots(&graph, returned, homes, &kept).into_iter())
            .map(|(value, mask)| (name(value), mask))
            .collect::<Vec<_>>();
        let expected = (expected.iter())
            .map(|(name, bytes)| (name.to_string(), crate::bytes::ByteMask::Bytes(*bytes)))
            .collect::<Vec<_>>();
        assert_eq!(found, expected, "{case}");
    }

    fn block(at: u64, ops: Vec<r2il::R2ILOp>) -> r2il::R2ILBlock {
        let mut block = r2il::R2ILBlock::new(at, 8);
        ops.into_iter().for_each(|op| block.push(op));
        block.push(r2il::R2ILOp::Return {
            target: r2il::Varnode::constant(0, 8),
        });
        block
    }

    fn add(dst: r2il::Varnode, a: r2il::Varnode) -> r2il::R2ILOp {
        let b = r2il::Varnode::constant(1, a.size);
        r2il::R2ILOp::IntAdd { dst, a, b }
    }

    /// A1's and recovery's one return-root rule (D730, D734): any op is a root, and so is another
    /// register's entry handed back; the lane's own entry handed back unchanged is not (OR22).
    #[test]
    fn handed_back_roots_root_what_wrote_the_lane() {
        use r2il::{R2ILOp::Copy, Varnode};
        let reg = Varnode::register;
        let copy = |dst, src| Copy { dst, src };
        assert_handed_back("entry", &[block(F, vec![])], &[]);
        let other = vec![copy(reg(0, 8), reg(8, 8))];
        assert_handed_back(
            "another register's entry",
            &[block(F, other)],
            &[("entry", 0xff)],
        );
        // `push x0; pop x0` once the slot is promoted, and a save to a slot and back.
        let saved = vec![copy(reg(16, 8), reg(0, 8)), copy(reg(0, 8), reg(16, 8))];
        assert_handed_back("its own entry through a save", &[block(F, saved)], &[]);
        let moved = vec![copy(reg(16, 8), reg(8, 8)), copy(reg(0, 8), reg(16, 8))];
        assert_handed_back(
            "another entry through a save",
            &[block(F, moved)],
            &[("entry", 0xff)],
        );
        let op = vec![add(reg(0, 8), reg(8, 8))];
        assert_handed_back("an op", &[block(F, op)], &[("IntAdd", 0xff)]);
        let used = vec![copy(reg(16, 8), reg(0, 8)), add(reg(0, 8), reg(16, 8))];
        assert_handed_back("its own entry used", &[block(F, used)], &[("IntAdd", 0xff)]);
        // A copy back into a register the body's kept set lacks is a read: callers define it (D758).
        let saved = vec![copy(reg(16, 8), reg(0, 8)), copy(reg(0, 8), reg(16, 8))];
        let unkept = (Homes::ByOffset, false);
        let read = [("entry", 0xff)];
        assert_handed_back_by("not kept", &[block(F, saved.clone())], unkept, &read);
        assert_handed_back_by("not kept, untouched", &[block(F, vec![])], unkept, &[]);
        // A big-endian file's offsets place no lane, but a whole copy moves none: only views root.
        let refused = (Homes::Refused, true);
        assert_handed_back_by("no home, copied", &[block(F, saved)], refused, &[]);
        let halves = vec![
            r2il::R2ILOp::Subpiece {
                dst: Varnode::unique(0x10, 4),
                src: reg(0, 8),
                offset: 4,
            },
            r2il::R2ILOp::Subpiece {
                dst: Varnode::unique(0x20, 4),
                src: reg(0, 8),
                offset: 0,
            },
            r2il::R2ILOp::Piece {
                dst: reg(0, 8),
                hi: Varnode::unique(0x10, 4),
                lo: Varnode::unique(0x20, 4),
            },
        ];
        assert_handed_back_by("no home, viewed", &[block(F, halves)], refused, &read);
    }

    /// A byte restored through an insert is the insert's operand: a read, as the ADR states.
    #[test]
    fn a_byte_restored_by_an_insert_is_read() {
        use r2il::{R2ILOp, Varnode};
        let (reg, unique) = (Varnode::register, Varnode::unique);
        let byte = vec![
            R2ILOp::Copy {
                dst: unique(0x10, 8),
                src: reg(0, 8),
            },
            R2ILOp::Insert {
                dst: reg(0, 8),
                src: reg(0, 8),
                value: Varnode::constant(9, 1),
                position: Varnode::constant(0, 8),
            },
            R2ILOp::Subpiece {
                dst: unique(0x20, 1),
                src: unique(0x10, 8),
                offset: 0,
            },
            R2ILOp::Insert {
                dst: reg(0, 8),
                src: reg(0, 8),
                value: unique(0x20, 1),
                position: Varnode::constant(0, 8),
            },
        ];
        let lanes = [("entry", 0xff), ("Subpiece", 0x1)];
        assert_handed_back("a byte restored by insert", &[block(F, byte)], &lanes);
    }

    /// The SSA of `blocks` over x0, x1 and x2 and what x0 holds at its returns.
    fn returned_x0(
        blocks: &[r2il::R2ILBlock],
    ) -> (crate::graph::SsaGraph, crate::dense::IdSet<crate::ValueId>) {
        let mut spec = r2il::ArchSpec::new("aarch64");
        spec.addr_size = 8;
        for (name, offset) in [("x0", 0), ("x1", 8), ("x2", 16)] {
            spec.add_register(r2il::RegisterDef::new(name, offset, 8));
        }
        let arch = crate::Arch::new(spec);
        let func = crate::SSAFunction::from_blocks_with_arch(blocks, Some(&arch)).expect("ssa");
        let graph = crate::graph::SsaGraph::from_function(&func);
        let lane = crate::liveout::ReturnReach::over(&func, &graph, &[register(0, 8)]);
        (graph, lane.into_values())
    }

    /// Whether every return hands x0's entry back into x0 (D758's restore).
    fn restores(blocks: &[r2il::R2ILBlock]) -> bool {
        let (graph, returned) = returned_x0(blocks);
        restores_its_entry(&graph, returned.iter(), Homes::ByOffset)
    }

    /// A restore hands every byte back on every path, on one arm too; an op, a constant on an arm,
    /// another register's entry, or a low byte written is none.
    #[test]
    fn a_restore_hands_back_every_byte_on_every_path() {
        use r2il::{R2ILOp, Varnode};
        let reg = Varnode::register;
        let copy = |dst, src| R2ILOp::Copy { dst, src };
        assert!(restores(&[block(F, vec![])]), "untouched");
        let saved = vec![copy(reg(16, 8), reg(0, 8)), copy(reg(0, 8), reg(16, 8))];
        assert!(restores(&[block(F, saved.clone())]), "saved and restored");
        let arms = |wrote: Vec<R2ILOp>| {
            let mut test = r2il::R2ILBlock::new(F, 8);
            test.push(R2ILOp::CBranch {
                target: Varnode::constant(F + 0x10, 8),
                cond: reg(8, 1),
            });
            let mut arm = r2il::R2ILBlock::new(F + 8, 8);
            wrote.into_iter().for_each(|op| arm.push(op));
            [test, arm, block(F + 0x10, vec![])]
        };
        assert!(restores(&arms(saved)), "restored on one arm");
        assert!(
            !restores(&arms(vec![add(reg(0, 8), reg(8, 8))])),
            "an op on one arm"
        );
        let constant = vec![copy(reg(0, 8), Varnode::constant(5, 8))];
        assert!(!restores(&arms(constant)), "a constant on one arm");
        let moved = vec![copy(reg(16, 8), reg(8, 8)), copy(reg(0, 8), reg(16, 8))];
        assert!(!restores(&[block(F, moved)]), "another register's entry");
        let partial = vec![R2ILOp::Insert {
            dst: reg(0, 8),
            src: reg(0, 8),
            value: Varnode::constant(9, 1),
            position: Varnode::constant(0, 8),
        }];
        assert!(!restores(&[block(F, partial)]), "its low byte written");
    }

    /// The result side's "returns the caller's value" is the same walk: through a copy back and a
    /// merge, whole, never a partial write's untouched bytes (D758).
    #[test]
    fn the_callers_value_comes_back_through_copies_and_merges_whole() {
        use r2il::{R2ILOp, Varnode};
        let reg = Varnode::register;
        let copy = |dst, src| R2ILOp::Copy { dst, src };
        let back_by = |blocks: &[r2il::R2ILBlock], homes| {
            let mut spec = r2il::ArchSpec::new("aarch64");
            spec.addr_size = 8;
            for (name, offset) in [("x0", 0), ("x1", 8), ("x2", 16)] {
                spec.add_register(r2il::RegisterDef::new(name, offset, 8));
            }
            let arch = crate::Arch::new(spec);
            let func = crate::SSAFunction::from_blocks_with_arch(blocks, Some(&arch)).expect("ssa");
            let graph = crate::graph::SsaGraph::from_function(&func);
            let live_out =
                crate::liveout::FunctionLiveOut::compute(&func, &graph, &[register(0, 8)]);
            hands_back_the_callers(&graph, live_out.iter(), (register(0, 8), homes))
        };
        let back = |blocks: &[r2il::R2ILBlock]| back_by(blocks, Homes::ByOffset);
        let saved = vec![copy(reg(16, 8), reg(0, 8)), copy(reg(0, 8), reg(16, 8))];
        assert!(back(&[block(F, saved)]), "through a slot's copies");
        assert!(
            !back(&[block(F, vec![add(reg(0, 8), reg(8, 8))])]),
            "written"
        );
        let partial = vec![R2ILOp::Insert {
            dst: reg(0, 8),
            src: reg(0, 8),
            value: Varnode::constant(9, 1),
            position: Varnode::constant(0, 8),
        }];
        assert!(!back(&[block(F, partial)]), "its low byte written");
        // Reassembled from its own halves it comes back whole, as the parameter side reads it; a file
        // whose byte order places no view, or halves swapped, hands back no entry.
        let unique = Varnode::unique;
        let halves = |hi, lo| {
            vec![
                R2ILOp::Subpiece {
                    dst: unique(0x10, 4),
                    src: reg(0, 8),
                    offset: 4,
                },
                R2ILOp::Subpiece {
                    dst: unique(0x20, 4),
                    src: reg(0, 8),
                    offset: 0,
                },
                R2ILOp::Piece {
                    dst: reg(0, 8),
                    hi: unique(hi, 4),
                    lo: unique(lo, 4),
                },
            ]
        };
        assert!(back(&[block(F, halves(0x10, 0x20))]), "its own halves");
        assert!(
            !back_by(&[block(F, halves(0x10, 0x20))], Homes::Refused),
            "views on a refused file"
        );
        assert!(!back(&[block(F, halves(0x20, 0x10))]), "its halves swapped");
    }

    /// The rule walks merges, byte views and an insert's base by the byte rule: only the bytes that
    /// reach the lane, never an arm or half that hands the lane's own entry back where it was.
    #[test]
    fn handed_back_roots_walk_views_and_merges() {
        use r2il::{R2ILOp, Varnode};
        let (reg, unique) = (Varnode::register, Varnode::unique);
        let piece = vec![
            add(unique(0x10, 4), reg(8, 4)),
            R2ILOp::Piece {
                dst: reg(0, 8),
                hi: unique(0x10, 4),
                lo: reg(16, 4),
            },
        ];
        let lanes = [("IntAdd", 0xf), ("entry", 0xf)];
        assert_handed_back(
            "piece: another register's entry low",
            &[block(F, piece)],
            &lanes,
        );
        let halves = vec![
            R2ILOp::Subpiece {
                dst: unique(0x10, 4),
                src: reg(0, 8),
                offset: 4,
            },
            R2ILOp::Subpiece {
                dst: unique(0x20, 4),
                src: reg(0, 8),
                offset: 0,
            },
            R2ILOp::Piece {
                dst: reg(0, 8),
                hi: unique(0x10, 4),
                lo: unique(0x20, 4),
            },
        ];
        assert_handed_back("its own entry reassembled", &[block(F, halves)], &[]);
        let swapped = vec![
            R2ILOp::Subpiece {
                dst: unique(0x10, 4),
                src: reg(0, 8),
                offset: 4,
            },
            R2ILOp::Subpiece {
                dst: unique(0x20, 4),
                src: reg(0, 8),
                offset: 0,
            },
            R2ILOp::Piece {
                dst: reg(0, 8),
                hi: unique(0x20, 4),
                lo: unique(0x10, 4),
            },
        ];
        assert_handed_back(
            "its own halves swapped",
            &[block(F, swapped)],
            &[("entry", 0xff)],
        );
        let view = vec![
            add(unique(0x10, 8), reg(8, 8)),
            add(unique(0x20, 8), reg(16, 8)),
            R2ILOp::Piece {
                dst: unique(0x30, 16),
                hi: unique(0x20, 8),
                lo: unique(0x10, 8),
            },
            R2ILOp::Subpiece {
                dst: reg(0, 8),
                src: unique(0x30, 16),
                offset: 8,
            },
        ];
        assert_handed_back("subpiece", &[block(F, view)], &[("IntAdd", 0xff)]);
        let insert = vec![
            add(unique(0x10, 8), reg(8, 8)),
            add(unique(0x20, 4), reg(16, 4)),
            R2ILOp::Insert {
                dst: reg(0, 8),
                src: unique(0x10, 8),
                value: unique(0x20, 4),
                position: Varnode::constant(0, 8),
            },
        ];
        let lanes = [("IntAdd", 0xf0), ("IntAdd", 0xf), ("entry", 0xff)];
        assert_handed_back(
            "insert: base past its lane, lane, position",
            &[block(F, insert)],
            &lanes,
        );
        let mut test = r2il::R2ILBlock::new(F, 8);
        test.push(R2ILOp::CBranch {
            target: Varnode::constant(F + 0x10, 8),
            cond: reg(16, 1),
        });
        let mut wrote = r2il::R2ILBlock::new(F + 8, 8);
        wrote.push(add(reg(0, 8), reg(8, 8)));
        let merge = [test, wrote, block(F + 0x10, vec![])];
        assert_handed_back("merge", &merge, &[("IntAdd", 0xff)]);
    }

    /// `rdi`, `rsi`, `rdx` and `rcx`'s offsets, then `xmm0` to `xmm3`'s.
    const INTEGER: [u64; 4] = [0x38, 0x30, 0x10, 0x08];
    const FLOAT: [u64; 4] = [0x1200, 0x1220, 0x1240, 0x1260];

    /// Two integer slots then two float ones; `uses` the body's own, no call, no pin.
    fn skeleton(uses: [SlotUse; 4]) -> AritySkeleton {
        AritySkeleton {
            entry: F,
            sections: Box::new([(Section::Integer, 0..2), (Section::Float, 2..4)]),
            uses: Box::new(uses),
            widths: Box::new([8, 8, 16, 16]),
            registers: Box::new([
                (SlotClass::Integer, register(INTEGER[0], 8)),
                (SlotClass::Integer, register(INTEGER[1], 8)),
                (SlotClass::Float, register(FLOAT[0], 16)),
                (SlotClass::Float, register(FLOAT[1], 16)),
            ]),
            aliases: Box::default(),
            observed: Box::new([None; 4]),
            kept: IdSet::new(4),
            opaque: IdSet::new(4),
            raw: Some(IdSet::new(4)),
            columns: Box::default(),
            save_area: None,
            pins: Box::default(),
            by_type: false,
            area: Some(area(&[])),
        }
    }

    /// An argument area of eight-byte slots from offset 8, read by `reads`.
    fn area(reads: &[AreaSlotRead]) -> AreaSkeleton {
        AreaSkeleton {
            first_offset: 8,
            slot_bytes: 8,
            reads: reads.into(),
            unplaced: false,
            unplaced_fed: Box::default(),
        }
    }

    /// A call to `callee` whose entry slots in `untouched` arrive there as they entered.
    fn call(callee: Callee, untouched: &[usize]) -> Column {
        Column {
            call: CallSiteId(0),
            callee,
            tail: false,
            may: set(untouched),
            found: set(&[0, 1, 2, 3]),
            written: IdSet::new(4),
            feeds: (0..4)
                .map(|at| set(&[at][..usize::from(untouched.contains(&at))]))
                .collect(),
            above: Box::default(),
            loaded: IdSet::new(4),
            stack: Box::new([StackHome {
                offset: 0,
                widths: Box::new([8]),
                feeds: IdSet::new(4),
                loaded: false,
            }]),
            formats: Box::default(),
            constants: Box::default(),
            vectors: None,
            handed: Some(Box::default()),
        }
    }

    /// A statement taking `homes`, reading every one but the holes, exact or a floor that may read
    /// any slot past them.
    fn stated(homes: &[usize], holes: &[usize], exact: bool) -> CalleeArity {
        let reads = set(&(homes.iter().copied())
            .filter(|at| !holes.contains(at))
            .collect::<Vec<_>>());
        CalleeArity {
            exact,
            may_read: exact.then(|| reads.clone()),
            reads,
            homes: set(homes),
            stack: Box::default(),
            format: None,
            tail_count: None,
            tail_bounds: false,
            unplaced: false,
        }
    }

    fn causes(settled: &Settled) -> Vec<SourceFloorCause> {
        (settled.floor.iter())
            .flat_map(|floor| floor.causes().to_vec())
            .collect()
    }

    fn none(_: u64) -> Option<CalleeArity> {
        None
    }

    #[test]
    fn the_count_is_rule_one_over_the_bodys_own_uses_with_no_callee() {
        let settled = settle(
            &skeleton([SlotUse::Unread, read(), read(), SlotUse::Unread]),
            &none,
        );
        assert_eq!(&*settled.counts, &[2, 1]);
        assert_eq!(settled.floor, None);
        assert!(settled.full);
    }

    /// A skeleton built without A1's witness checks nothing, not vacuously everything (D743).
    #[test]
    fn a_skeleton_with_no_witness_is_unchecked_not_contained() {
        let mut body = skeleton([read(), SlotUse::Unread, SlotUse::Unread, SlotUse::Unread]);
        body.columns = Box::new([call(Callee::Body(G), &[1])]);
        let settled = settle(&body, &none);
        assert!(uncontained(&body, &settled, &none).is_some_and(|found| found.is_empty()));
        let mut unwitnessed = body.clone();
        unwitnessed.raw = None;
        assert_eq!(uncontained(&unwitnessed, &settled, &none), None);
        let mut unhanded = body;
        unhanded.columns[0].handed = None;
        assert_eq!(uncontained(&unhanded, &settled, &none), None);
    }

    /// A check is vacuous where it witnesses no slot or the row may read every slot (D768).
    #[test]
    fn a_check_witnessing_nothing_or_bounding_nothing_is_vacuous() {
        let check = |witnessed| Uncontained {
            witnessed,
            ..Uncontained::default()
        };
        assert!(check((0, 1, 4)).is_vacuous());
        assert!(check((2, 4, 4)).is_vacuous());
        assert!(!check((2, 3, 4)).is_vacuous());
    }

    /// D744: under a convention that assigns by type, a body reading every slot and handing two
    /// to an exact callee settles to no parameter, a floor listing nothing, every slot readable.
    #[test]
    fn a_convention_that_assigns_by_type_settles_to_no_parameter() {
        let mut body = skeleton([read(), read(), read(), read()]);
        body.columns = Box::new([call(Callee::Body(G), &[0, 1])]);
        body.pins = Box::new([SourceFloorCause::UnresolvedTransfer]);
        let callee = |_| Some(stated(&[0, 1], &[], true));
        assert_eq!(&*settle(&body, &callee).counts, &[2, 2]);
        body.by_type = true;
        let settled = settle(&body, &callee);
        assert_eq!(&*settled.counts, &[0, 0]);
        assert!(!settled.full);
        let by_type = SourceFloorCause::AssignedByType;
        assert_eq!(
            causes(&settled),
            [SourceFloorCause::UnresolvedTransfer, by_type]
        );
        let floor = settled.floor.as_ref().expect("a floor");
        assert!(floor.reads_past() && floor.past().is_none());
        assert_eq!(settled.may_read, set(&[0, 1, 2, 3]));
        assert!(
            register_parameters(&body, &settled)
                .expect("placed")
                .is_empty()
        );
        assert!(uncontained(&body, &settled, &callee).is_some_and(|found| found.is_empty()));
        // Its caller reads a floor past which any slot may be read.
        let to_caller = CalleeArity::settled(&body, &settled);
        assert!(!to_caller.exact && to_caller.may_read.is_none());
        assert!(to_caller.homes.is_empty() && to_caller.reads.is_empty());
    }

    #[test]
    fn a_slot_past_the_count_handed_to_an_unstated_body_is_the_probe() {
        let mut body = skeleton([read(), SlotUse::Unread, SlotUse::Unread, SlotUse::Unread]);
        body.columns = Box::new([call(Callee::Body(G), &[1])]);
        let settled = settle(&body, &none);
        assert_eq!(&*settled.counts, &[1, 0]);
        let handed = SourceFloorCause::HandedOn(SourceUnprovenCall::Unstated(G));
        assert_eq!(causes(&settled), [handed]);
        assert_eq!(settled.uses[1], SlotUse::Unknown(handed));
    }

    #[test]
    fn an_exact_callee_reading_the_slot_proves_it_and_bounds_the_probe() {
        let mut body = skeleton([read(), SlotUse::Unread, SlotUse::Unread, SlotUse::Unread]);
        body.columns = Box::new([call(Callee::Body(G), &[1])]);
        let two = |_: u64| Some(stated(&[0, 1], &[], true));
        let settled = settle(&body, &two);
        assert_eq!(&*settled.counts, &[2, 0]);
        assert_eq!(settled.floor, None);
        assert!(matches!(settled.uses[1], SlotUse::HandedOn { .. }));
        // One that reads only the first slot leaves the second unread: exact at one.
        let one = |_: u64| Some(stated(&[0], &[], true));
        let settled = settle(&body, &one);
        assert_eq!((&*settled.counts, settled.floor), (&[1, 0][..], None));
    }

    #[test]
    fn a_callees_hole_proves_nothing_of_the_slot_it_is_handed() {
        let mut body = skeleton([read(), SlotUse::Unread, SlotUse::Unread, SlotUse::Unread]);
        body.columns = Box::new([call(Callee::Body(G), &[1])]);
        let holed = |_: u64| Some(stated(&[0, 1], &[1], true));
        let settled = settle(&body, &holed);
        assert_eq!((&*settled.counts, settled.floor), (&[1, 0][..], None));
    }

    #[test]
    fn a_floor_callees_read_slot_proves_the_parameter_and_its_unlisted_ones_floor() {
        // Ruling R2: the slot a floor callee lists as read is surely read.
        let mut body = skeleton(unread());
        body.columns = Box::new([call(Callee::Body(G), &[0, 1])]);
        let floor = |_: u64| Some(stated(&[0], &[], false));
        let settled = settle(&body, &floor);
        assert_eq!(&*settled.counts, &[1, 0]);
        let floored = SourceFloorCause::HandedOn(SourceUnprovenCall::Floor(G));
        assert_eq!(causes(&settled), [floored]);
    }

    #[test]
    fn an_exact_callee_whose_homes_are_not_found_is_a_stated_pin() {
        // `g(rdi, xmm0)` exact, the call finding neither: the untouched `rsi` is in no slot `g`
        // reads, but one the body copied may sit in either (D694).
        let mut body = skeleton([read(), SlotUse::Unread, SlotUse::Unread, SlotUse::Unread]);
        let mut column = call(Callee::Body(G), &[1]);
        column.found = set(&[1]);
        body.columns = Box::new([column]);
        let settled = settle(&body, &|_| Some(stated(&[0, 2], &[], true)));
        assert_eq!((&*settled.counts, settled.floor), (&[1, 0][..], None));
        body.kept = set(&[1]);
        let settled = settle(&body, &|_| Some(stated(&[0, 2], &[], true)));
        let pinned = SourceFloorCause::HandedOn(SourceUnprovenCall::Stated(G));
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[1, 0][..], vec![pinned])
        );
        body.kept = IdSet::new(4);
        // An argument-area home is found only at the offset and width the call stores there.
        let mut stacked = stated(&[0], &[], true);
        stacked.stack = Box::new([(0, 8, true)]);
        let bounded = stacked.clone();
        let column = &mut body.columns[0];
        column.found = set(&[0, 1, 2, 3]);
        assert_eq!(settle(&body, &move |_| Some(bounded.clone())).floor, None);
        stacked.stack = Box::new([(0, 4, true)]);
        let settled = settle(&body, &move |_| Some(stacked.clone()));
        assert_eq!(causes(&settled), [pinned]);
    }

    #[test]
    fn a_kept_slot_reaches_every_call_that_may_read_past_its_list() {
        let mut body = skeleton([read(), SlotUse::Unread, SlotUse::Unread, SlotUse::Unread]);
        body.columns = Box::new([
            call(Callee::Body(G), &[]),
            call(Callee::Fixed(SourceUnprovenCall::Indirect), &[]),
        ]);
        assert_eq!(settle(&body, &none).floor, None);
        body.kept = set(&[1]);
        let settled = settle(&body, &none);
        assert_eq!(
            causes(&settled),
            [
                SourceFloorCause::HandedOn(SourceUnprovenCall::Indirect),
                SourceFloorCause::HandedOn(SourceUnprovenCall::Unstated(G)),
            ]
        );
        // An exact callee whose homes are found bounds its call; the indirect one still floors.
        let settled = settle(&body, &|_| Some(stated(&[0], &[], true)));
        let indirect = SourceFloorCause::HandedOn(SourceUnprovenCall::Indirect);
        assert_eq!(causes(&settled), [indirect]);
    }

    #[test]
    fn a_hole_an_unproven_call_may_be_handed_is_named_by_it() {
        let mut body = skeleton([SlotUse::Unread, read(), SlotUse::Unread, SlotUse::Unread]);
        body.columns = Box::new([call(Callee::Body(G), &[0])]);
        let handed = SourceFloorCause::HandedOn(SourceUnprovenCall::Unstated(G));
        let settled = settle(&body, &none);
        assert_eq!(settled.uses[0], SlotUse::Unknown(handed));
        assert_eq!(settled.uses[0].basis(), r2source::Basis::Decoded);
        // A callee whose statement bounds the call leaves the hole the convention's.
        let settled = settle(&body, &|_| Some(stated(&[0], &[0], true)));
        assert_eq!(settled.uses[0], SlotUse::Unread);
        assert_eq!(settled.floor, None);
    }

    #[test]
    fn a_pinned_body_still_rises_through_its_callees_and_stays_a_floor() {
        // Ruling R1: a pin only floors the count a callee's statement raises.
        let mut body = skeleton(unread());
        body.pins = Box::new([SourceFloorCause::UnresolvedTransfer]);
        body.columns = Box::new([call(Callee::Body(G), &[0, 1])]);
        let settled = settle(&body, &|_| Some(stated(&[0, 1], &[], true)));
        assert_eq!(&*settled.counts, &[2, 0]);
        assert_eq!(causes(&settled), [SourceFloorCause::UnresolvedTransfer]);
    }

    #[test]
    fn a_home_is_a_floor_only_past_the_settled_count() {
        let homed = SlotUse::Homed {
            loaded: false,
            escapes: false,
        };
        let mut body = skeleton([homed.clone(), homed, SlotUse::Unread, SlotUse::Unread]);
        assert_eq!(causes(&settle(&body, &none)), [SourceFloorCause::Homed]);
        body.columns = Box::new([call(Callee::Body(G), &[0, 1])]);
        let settled = settle(&body, &|_| Some(stated(&[0, 1], &[], true)));
        assert_eq!((&*settled.counts, settled.floor), (&[2, 0][..], None));
    }

    #[test]
    fn a_float_slot_a_call_may_read_floors_a_section_with_no_parameter() {
        // gcc -O2 `long k2(double x) { return fpi(0, 0, 0, 0, 0, 0, x) + 1; }`: every integer slot
        // is written, `xmm0` reaches the call untouched; no premise makes `k2` exact (D694).
        let mut body = skeleton([read(), read(), SlotUse::Unread, SlotUse::Unread]);
        body.columns = Box::new([call(Callee::Fixed(SourceUnprovenCall::Indirect), &[2, 3])]);
        let settled = settle(&body, &none);
        let indirect = SourceFloorCause::HandedOn(SourceUnprovenCall::Indirect);
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[2, 0][..], vec![indirect])
        );
        assert_eq!(settled.may_read, set(&[0, 1, 2, 3]));
        body.columns = Box::new([call(Callee::Body(G), &[2, 3])]);
        let unstated = SourceFloorCause::HandedOn(SourceUnprovenCall::Unstated(G));
        assert_eq!(causes(&settle(&body, &none)), [unstated]);
        // A float the callee reads raises the section; the next float slot is then the probe.
        let settled = settle(&body, &|_| Some(stated(&[2], &[], false)));
        assert_eq!(&*settled.counts, &[2, 1]);
        let floored = SourceFloorCause::HandedOn(SourceUnprovenCall::Floor(G));
        assert_eq!(causes(&settled), [floored]);
    }

    /// A variadic statement naming `homes`, its tail unbounded: what a walked body with a register
    /// save area states (`CalleeArity::settled`), may read any slot.
    fn variadic(homes: &[usize]) -> CalleeArity {
        CalleeArity {
            tail_bounds: true,
            ..stated(homes, &[], false)
        }
    }

    #[test]
    fn a_cited_variadic_imports_count_bounds_the_vector_registers_its_call_may_read() {
        // gcc -O2 `void f(char *s) { printf(s, 0, ...); }` with both floats untouched at the call:
        // `mov eax, 1` passes `xmm0` alone, `xor eax, eax` neither (psABI 3.2.3, D715).
        let mut body = skeleton([read(), read(), SlotUse::Unread, SlotUse::Unread]);
        let printf = SourceUnprovenCall::Stated(G);
        let mut column = call(Callee::Fixed(printf), &[2, 3]);
        column.vectors = Some(1);
        body.columns = Box::new([column]);
        let settled = settle(&body, &none);
        let floor = SourceFloorCause::HandedOn(printf);
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[2, 0][..], vec![floor])
        );
        assert_eq!(settled.may_read, set(&[0, 1, 2]));
        body.columns[0].vectors = Some(0);
        let settled = settle(&body, &none);
        assert_eq!((&*settled.counts, &settled.floor), (&[2, 0][..], &None));
        assert_eq!(settled.may_read, set(&[0, 1]));
        // A kept float may sit in any slot, an integer one the tail reads among them.
        body.kept = set(&[3]);
        assert_eq!(settle(&body, &none).may_read, set(&[0, 1, 3]));
    }

    #[test]
    fn a_count_bounds_no_walked_body_and_no_call_without_one() {
        // A walked body states nothing of floats past its homes its calls are handed (no save-area
        // probe): `vlog(fmt, ...) { hook(); ... }` may read every `xmm` whatever `al` says (D715).
        let mut body = skeleton([read(), read(), SlotUse::Unread, SlotUse::Unread]);
        let mut column = call(Callee::Body(G), &[2, 3]);
        column.vectors = Some(0);
        body.columns = Box::new([column.clone()]);
        let all = set(&[0, 1, 2, 3]);
        for statement in [variadic(&[0]), stated(&[0], &[], false)] {
            assert_eq!(settle(&body, &|_| Some(statement.clone())).may_read, all);
        }
        assert_eq!(settle(&body, &none).may_read, all);
        // A fixed callee with no count stated for it: an indirect call, an undeclared import.
        column.vectors = None;
        for fixed in [SourceUnprovenCall::Indirect, SourceUnprovenCall::Stated(G)] {
            column.callee = Callee::Fixed(fixed);
            body.columns = Box::new([column.clone()]);
            assert_eq!(settle(&body, &none).may_read, all);
        }
    }

    #[test]
    fn a_value_carrying_another_entry_slot_proves_that_slot() {
        // `mov rdi, rsi; call g`: what g reads in its first slot is the body's second.
        let mut body = skeleton(unread());
        let mut column = call(Callee::Body(G), &[]);
        column.feeds[0] = set(&[1]);
        body.columns = Box::new([column]);
        let settled = settle(&body, &|_| Some(stated(&[0], &[], true)));
        assert_eq!((&*settled.counts, settled.floor), (&[2, 0][..], None));
        assert_eq!(settled.uses[0].basis(), r2source::Basis::Convention);
    }

    /// ld-2.31.so `print_missing_version`: `mov rcx, rsi; lea rsi, ...; jmp _dl_dprintf`, a floor
    /// that may read any slot, reads the entry rsi in rcx; so does a stored or reloaded one (A1).
    #[test]
    fn a_call_that_may_read_any_slot_reads_each_entry_a_slot_or_store_carries() {
        let mut body = skeleton(unread());
        let column = call(Callee::Body(G), &[]);
        let unbounded = [None, Some(variadic(&[0])), Some(stated(&[0], &[], false))];
        let mut carried = column.clone();
        carried.feeds[1] = set(&[0]);
        let mut stored = column.clone();
        stored.stack[0].feeds = set(&[0]);
        let mut loaded = column;
        loaded.loaded = set(&[1]);
        body.opaque = set(&[0]);
        for (case, column) in [("carried", carried), ("stored", stored), ("loaded", loaded)] {
            body.columns = Box::new([column]);
            for statement in &unbounded {
                let statement_of = |_| statement.clone();
                let settled = settle(&body, &statement_of);
                assert!(settled.may_read.contains(SlotId::from_index(0)), "{case}");
                let found = uncontained(&body, &settled, &statement_of);
                assert!(found.is_some_and(|found| found.is_empty()), "{case}");
            }
        }
    }

    /// `ceilf(float)` listing xmm0's low four bytes reads those of a 16-byte `CallUse`, and every
    /// byte where the register file's order does not place them (ts3server `0x5d1450`, A1).
    #[test]
    fn a_call_reads_the_bytes_its_listed_argument_covers() {
        use crate::bytes::ByteMask;
        let xmm0 = register(FLOAT[0], 16);
        let float = register(FLOAT[0], 4);
        assert_eq!(
            listed_bytes(xmm0, float, Homes::ByOffset),
            ByteMask::whole(4)
        );
        let second = register(FLOAT[0] + 4, 4);
        assert_eq!(
            listed_bytes(xmm0, second, Homes::ByOffset),
            ByteMask::Bytes(0xf0)
        );
        assert_eq!(
            listed_bytes(xmm0, float, Homes::Refused),
            ByteMask::whole(16)
        );
    }

    #[test]
    fn a_variadic_save_area_names_its_slots_and_probes_none() {
        let mut body = skeleton([
            SlotUse::Unread,
            SlotUse::SaveArea,
            SlotUse::SaveArea,
            SlotUse::SaveArea,
        ]);
        body.save_area = Some(1);
        body.columns = Box::new([call(Callee::Body(G), &[1, 2])]);
        let settled = settle(&body, &none);
        assert_eq!((&*settled.counts, settled.floor), (&[1, 0][..], None));
    }

    #[test]
    fn the_argument_area_floors_by_whether_a_register_section_is_full() {
        let mut body = skeleton([read(), SlotUse::Unread, SlotUse::Unread, SlotUse::Unread]);
        body.area = Some(area(&[AreaSlotRead {
            slot: 0,
            end: 8,
            held: AreaHeld::Observed,
            fed: None,
            raw: Some(false),
        }]));
        assert_eq!(
            causes(&settle(&body, &none)),
            [SourceFloorCause::ArgumentAreaRead]
        );
        body.uses[1] = read();
        body.area = None;
        assert_eq!(
            causes(&settle(&body, &none)),
            [SourceFloorCause::ArgumentAreaUnplaced]
        );
    }

    #[test]
    fn a_floor_an_unfull_section_gives_is_withdrawn_where_a_callee_fills_it() {
        // bzip2's `BZ2_bzWriteClose64` at -O2 (D812): the callee rising from `nothing` to read
        // both registers fills the section and withdraws the floor, so the caller falls.
        let mut body = skeleton([read(), SlotUse::Unread, SlotUse::Unread, SlotUse::Unread]);
        body.columns = Box::new([call(Callee::Body(G), &[1])]);
        body.area = Some(area(&[AreaSlotRead {
            slot: 0,
            end: 8,
            held: AreaHeld::Observed,
            fed: None,
            raw: Some(false),
        }]));
        let low = settle(&body, &|_| Some(CalleeArity::nothing(4)));
        assert_eq!(causes(&low), [SourceFloorCause::ArgumentAreaRead]);
        let high = settle(&body, &|_| Some(stated(&[0, 1], &[], true)));
        assert_eq!(high.floor, None);
        let read = |settled: &Settled| {
            let statement = SettledStatement::of(&body, settled).expect("a statement");
            let restated = restated(&one_parameter(), &statement).expect("restated");
            CalleeArity::of(&restated, 4, &|storage| body.slots_of(storage)).may_read
        };
        assert_eq!((read(&low), read(&high)), (None, Some(set(&[0, 1]))));
        assert!(straddles_area_floor(&body, &low, &high));
        assert!(
            !straddles_area_floor(&body, &high, &high) && !straddles_area_floor(&body, &low, &low)
        );
    }

    #[test]
    fn a_callees_rising_count_never_lowers_its_callers() {
        // Monotone: each count of the callee, floor or exact, gives a caller count at least the last.
        let mut body = skeleton(unread());
        body.columns = Box::new([call(Callee::Body(G), &[0, 1, 2, 3])]);
        let mut last = [0, 0];
        for count in 0..=2 {
            for exact in [false, true] {
                let homes = (0..count).collect::<Vec<_>>();
                let statement = stated(&homes, &[], exact);
                let settled = settle(&body, &move |_| Some(statement.clone()));
                assert!(
                    settled
                        .counts
                        .iter()
                        .zip(&last)
                        .all(|(now, was)| now >= was)
                );
                last = [settled.counts[0], settled.counts[1]];
                // An exact callee proves unread every slot past its count; a floor may read the
                // float slots past a full integer section (D694).
                assert_eq!(settled.floor.is_none(), exact, "{count} {exact}");
            }
        }
        assert_eq!(
            settle(&body, &|entry| (entry == F).then(|| stated(
                &[0],
                &[],
                true
            )))
            .counts[0],
            0
        );
    }

    /// `mov [rbp-4], edi; mov eax, [rbp-4]; mov edi, eax; call g`: what the body wrote into `rdi`
    /// carries its own first slot.
    fn reloaded(callee: Callee) -> AritySkeleton {
        let mut body = skeleton(unread());
        let mut column = call(callee, &[1]);
        column.written = set(&[0]);
        column.feeds[0] = set(&[0]);
        body.columns = Box::new([column]);
        body
    }

    #[test]
    fn a_callee_stating_nothing_reads_the_registers_written_before_the_call() {
        // The convention's count with no statement (W7): the written `rdi` is read, and the slot
        // past it may be handed on.
        let settled = settle(&reloaded(Callee::Body(G)), &none);
        let handed = SourceFloorCause::HandedOn(SourceUnprovenCall::Unstated(G));
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[1, 0][..], vec![handed])
        );
    }

    #[test]
    fn an_exact_callee_reads_only_its_own_slots_whatever_the_body_wrote() {
        // gcc -O0's `zero_of(int)` homes its argument and reads nothing: the caller's reload is no read.
        let zero = |_: u64| Some(stated(&[], &[], true));
        let settled = settle(&reloaded(Callee::Body(G)), &zero);
        assert_eq!((&*settled.counts, settled.floor), (&[0, 0][..], None));
        // Reading it, the callee proves the slot the reload carries.
        let one = |_: u64| Some(stated(&[0], &[], true));
        let settled = settle(&reloaded(Callee::Body(G)), &one);
        assert_eq!((&*settled.counts, settled.floor), (&[1, 0][..], None));
    }

    #[test]
    fn a_floor_callee_proves_only_the_slots_it_lists() {
        // `mov rsi, rdi; call g` with `g` a floor of one: `rsi` is written past its home and carries
        // the body's first slot, which `g` may read but is not shown to (ruling R2, W7).
        let mut body = skeleton(unread());
        let mut column = call(Callee::Body(G), &[]);
        column.written = set(&[1]);
        column.feeds[1] = set(&[0]);
        body.columns = Box::new([column]);
        body.kept = set(&[0]);
        let floor = |_: u64| Some(stated(&[0], &[], false));
        let settled = settle(&body, &floor);
        let floored = SourceFloorCause::HandedOn(SourceUnprovenCall::Floor(G));
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[0, 0][..], vec![floored])
        );
        // Listing it, the floor proves it.
        let two = |_: u64| Some(stated(&[0, 1], &[], false));
        assert_eq!(&*settle(&body, &two).counts, &[1, 0]);
        // An exact callee of one reads no slot past its own, and bounds the call.
        let exact = |_: u64| Some(stated(&[0], &[], true));
        let settled = settle(&body, &exact);
        assert_eq!((&*settled.counts, settled.floor), (&[0, 0][..], None));
    }

    #[test]
    fn a_fixed_call_floors_the_probe_whatever_the_bodies_state() {
        let mut body = skeleton([read(), SlotUse::Unread, SlotUse::Unread, SlotUse::Unread]);
        let fixed = SourceUnprovenCall::Unstated(F);
        body.columns = Box::new([call(Callee::Fixed(fixed), &[1])]);
        let any = |_: u64| Some(stated(&[0, 1], &[], true));
        let settled = settle(&body, &any);
        let handed = SourceFloorCause::HandedOn(fixed);
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[1, 0][..], vec![handed])
        );
    }

    #[test]
    fn a_slot_a_callee_proves_is_handed_on_at_its_registers_width() {
        let mut body = skeleton([read(), SlotUse::Unread, SlotUse::Unread, SlotUse::Unread]);
        body.columns = Box::new([call(Callee::Body(G), &[1])]);
        body.columns[0].feeds[0] = set(&[0]);
        let settled = settle(&body, &|_| Some(stated(&[0, 1], &[], true)));
        let handed = SlotUse::HandedOn {
            bytes: ByteMask(0xff),
            to: Box::new([CallSiteId(0)]),
        };
        assert_eq!(settled.uses[1], handed);
        // A slot the body reads itself stays its own read, whatever a callee also reads of it.
        assert_eq!(settled.uses[0], read());
        assert_eq!(ByteMask::low(16), ByteMask(0xffff));
    }

    #[test]
    fn a_float_section_names_the_causes_past_it_whatever_its_count() {
        let homed = SlotUse::Homed {
            loaded: false,
            escapes: false,
        };
        let mut body = skeleton([read(), read(), SlotUse::Unread, homed]);
        let settled = settle(&body, &none);
        assert_eq!(causes(&settled), [SourceFloorCause::Homed]);
        body.uses[2] = read();
        let settled = settle(&body, &none);
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[2, 1][..], vec![SourceFloorCause::Homed])
        );
    }

    #[test]
    fn an_area_read_no_slot_places_floors_even_a_full_section() {
        let mut body = skeleton([read(), read(), SlotUse::Unread, SlotUse::Unread]);
        body.area = Some(AreaSkeleton {
            unplaced: true,
            ..area(&[])
        });
        let settled = settle(&body, &none);
        assert_eq!(causes(&settled), [SourceFloorCause::ArgumentAreaRead]);
    }

    #[test]
    fn a_callee_states_its_register_and_stack_homes_in_the_callers_slots() {
        use r2source::convention::SlotClass;
        let register = |offset| crate::CanonicalStorageId {
            space: crate::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let slots = [
            register(0x38),
            register(0x30),
            register(0x10),
            register(0x08),
        ];
        let parameter = |index: u32, offset, basis| {
            let slot = r2source::SourceSlot {
                id: index,
                class: SlotClass::Integer,
                basis,
            };
            r2source::SourceAbiParameterSpec::new(index, register(offset), slot)
        };
        let parameters = [
            parameter(0, 0x38, r2source::Basis::Convention),
            parameter(1, 0x30, r2source::Basis::Decoded),
            parameter(2, 0x99, r2source::Basis::Decoded),
        ];
        let interface = r2source::SourceFunctionInterface::new(
            b"callee".to_vec(),
            r2source::ConventionId::SysVAmd64,
            parameters,
            r2source::SourceFunctionReturn::Void,
            Vec::<r2source::SourceStackSlotSpec>::new(),
        )
        .expect("an interface");
        let placed = |storage: crate::CanonicalStorageId| {
            let at = slots.iter().position(|s| *s == storage)?;
            Some(at..at + 1)
        };
        let arity = CalleeArity::of(&interface, slots.len(), &placed);
        assert!(arity.exact);
        assert_eq!((arity.homes, arity.reads), (set(&[0, 1]), set(&[1])));
        assert!(arity.unplaced && arity.stack.is_empty());
        // A variadic tail, or a floor that may read past its parameters, bounds no call.
        let variadic = interface.clone().with_variadic_tail();
        assert!(!CalleeArity::of(&variadic, slots.len(), &placed).exact);
        // A declared format parameter is the slot its home takes.
        let printf = interface.clone().with_declared_variadic(Some(1));
        let printf = CalleeArity::of(&printf.expect("a format parameter"), slots.len(), &placed);
        assert_eq!(printf.format, Some(SlotId(1)));
        let homed = SourceArityFloor::of([SourceFloorCause::Homed]).expect("a floor");
        let homed = interface.clone().with_arity_floor(homed);
        assert!(CalleeArity::of(&homed, slots.len(), &placed).exact);
        let read = SourceArityFloor::of([SourceFloorCause::RegisterRead]).expect("a floor");
        let read = interface.with_arity_floor(read);
        assert!(!CalleeArity::of(&read, slots.len(), &placed).exact);
        // A variadic tail is the only read past the parameters unless a floor or the row says more.
        assert!(CalleeArity::of(&variadic, slots.len(), &placed).tail_bounds);
        let floored = read.with_variadic_tail();
        assert!(!CalleeArity::of(&floored, slots.len(), &placed).tail_bounds);
        let uncited =
            (variadic.clone()).with_unbounded_reads(r2source::SourceUnboundedReads::UncitedRow);
        let uncited = CalleeArity::of(&uncited, slots.len(), &placed);
        assert!(!uncited.exact && !uncited.tail_bounds);
        // The counting parameter is the slot its home takes.
        let count = r2source::SourceTailCount::trips(1, 4, false);
        let counted = variadic.with_tail_count(count).expect("a count parameter");
        let counted = CalleeArity::of(&counted, slots.len(), &placed);
        assert_eq!(counted.tail_count, Some((SlotId(1), count)));
        // An argument-area parameter is read unless it is a hole.
        let stack = CalleeArity::of(&stacked_interface(), slots.len(), &placed).stack;
        assert_eq!(
            stack.iter().map(|(_, _, read)| *read).collect::<Vec<_>>(),
            [true, false]
        );
    }

    /// Two argument-area parameters at 8 and 16, the first decoded, the second the convention's.
    fn stacked_interface() -> r2source::SourceFunctionInterface {
        let parameter = |index: u32, offset, basis| {
            let slot = r2source::SourceSlot {
                id: index,
                class: SlotClass::Integer,
                basis,
            };
            r2source::SourceAbiParameterSpec::on_stack(index, offset, 8, slot)
        };
        r2source::SourceFunctionInterface::new(
            b"stacked".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [
                parameter(0, 8, r2source::Basis::Decoded),
                parameter(1, 16, r2source::Basis::Convention),
            ],
            r2source::SourceFunctionReturn::Void,
            Vec::<r2source::SourceStackSlotSpec>::new(),
        )
        .expect("an interface")
    }

    #[test]
    fn a_body_with_argument_area_parameters_states_no_exact_arity_to_its_self_call() {
        // A self call that hands on no stack argument may read the body's own: not exact.
        let mut body = handed_area(AreaHeld::Observed, false);
        body.columns[0].callee = Callee::Body(F);
        let settled = settle_against(&body, &none);
        assert!(settled.full);
        assert!(!CalleeArity::settled(&body, &settled).exact);
        body.area = Some(area(&[]));
        let settled = settle_against(&body, &none);
        assert!(CalleeArity::settled(&body, &settled).exact);
    }

    #[test]
    fn a_home_a_body_call_may_read_is_handed_on_until_its_callee_states_otherwise() {
        // gcc -O0's `main` homes `x1` and calls `guarded(x0)`: unstated, the call may read `x1`.
        let homed = SlotUse::Homed {
            loaded: false,
            escapes: false,
        };
        let mut body = skeleton([read(), homed, SlotUse::Unread, SlotUse::Unread]);
        body.kept = set(&[1]);
        body.columns = Box::new([call(Callee::Body(G), &[])]);
        let unstated = SourceFloorCause::HandedOn(SourceUnprovenCall::Unstated(G));
        assert_eq!(causes(&settle(&body, &none)), [unstated]);
        // Stating that it reads `x0` alone leaves `x1` a home only.
        let one = |_: u64| Some(stated(&[0], &[], true));
        assert_eq!(causes(&settle(&body, &one)), [SourceFloorCause::Homed]);
    }

    #[test]
    fn a_variadic_callees_literal_format_reads_its_tail_untouched_or_not() {
        // `lea rdi, "%s %d"; call qWarning` with `rsi` and `rdx` as the body entered with them.
        let mut body = skeleton(unread());
        body.sections = Box::new([(Section::Integer, 0..4)]);
        body.widths = Box::new([8, 8, 8, 8]);
        let mut column = call(Callee::Body(G), &[1, 2, 3]);
        column.feeds[0] = IdSet::new(4);
        column.formats = Box::new([(SlotId(0), 2)]);
        body.columns = Box::new([column]);
        let mut variadic = stated(&[0], &[], false);
        variadic.format = Some(SlotId(0));
        let settled = settle(&body, &move |_| Some(variadic.clone()));
        let floor = SourceFloorCause::HandedOn(SourceUnprovenCall::Floor(G));
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[3][..], vec![floor])
        );
        // With no literal at the format parameter the tail proves nothing.
        let named = stated(&[0], &[], false);
        assert_eq!(&*settle(&body, &move |_| Some(named.clone())).counts, &[0]);
    }

    #[test]
    fn every_slot_past_each_sections_count_names_its_causes() {
        let fixed = SourceFloorCause::HandedOn(SourceUnprovenCall::Indirect);
        let homed = SlotUse::Homed {
            loaded: false,
            escapes: false,
        };
        // Integer 0..2, float 2..6: the float slot past three read ones is a home only.
        let mut body = skeleton(unread());
        body.sections = Box::new([(Section::Integer, 0..2), (Section::Float, 2..6)]);
        body.uses = Box::new([
            SlotUse::Unread,
            SlotUse::Unknown(fixed),
            read(),
            read(),
            read(),
            homed,
        ]);
        body.widths = Box::new([8, 8, 16, 16, 16, 16]);
        body.kept = IdSet::new(6);
        // The second integer slot, past the first, still names the call it is handed.
        let settled = settle(&body, &none);
        assert_eq!(&*settled.counts, &[0, 3]);
        assert_eq!(causes(&settled), [SourceFloorCause::Homed, fixed]);
        body.uses[1] = SlotUse::Unknown(SourceFloorCause::RegisterRead);
        let causes_now = causes(&settle(&body, &none));
        let expected = [SourceFloorCause::RegisterRead, SourceFloorCause::Homed];
        assert_eq!(causes_now, expected);
    }

    /// Three integer slots used as `uses`, one call to `G` where slots `may` arrive untouched (a
    /// found one carrying itself), values are `found` and `written` hold what the body wrote.
    fn three(
        uses: [SlotUse; 3],
        (may, found, written): (&[usize], &[usize], &[usize]),
    ) -> AritySkeleton {
        let set3 = |slots: &[usize]| {
            let mut set = IdSet::new(3);
            for at in slots {
                set.insert(SlotId::from_index(*at));
            }
            set
        };
        AritySkeleton {
            entry: F,
            sections: Box::new([(Section::Integer, 0..3)]),
            uses: Box::new(uses),
            widths: Box::new([8, 8, 8]),
            registers: (0..3)
                .map(|at| (SlotClass::Integer, register(INTEGER[at], 8)))
                .collect(),
            aliases: Box::default(),
            observed: Box::new([None; 3]),
            kept: IdSet::new(3),
            opaque: IdSet::new(3),
            raw: Some(IdSet::new(3)),
            columns: Box::new([Column {
                call: CallSiteId(0),
                callee: Callee::Body(G),
                tail: false,
                may: set3(may),
                found: set3(found),
                written: set3(written),
                feeds: (0..3)
                    .map(|at| match may.contains(&at) && found.contains(&at) {
                        true => set3(&[at]),
                        false => IdSet::new(3),
                    })
                    .collect(),
                above: Box::default(),
                loaded: IdSet::new(3),
                stack: Box::default(),
                formats: Box::default(),
                constants: Box::default(),
                vectors: None,
                handed: Some(Box::default()),
            }]),
            save_area: None,
            pins: Box::default(),
            by_type: false,
            area: Some(area(&[])),
        }
    }

    /// A statement over three slots: `homes`, the holes among them, exact or a floor that may read
    /// any slot past them.
    fn stated3(homes: &[usize], holes: &[usize], exact: bool) -> CalleeArity {
        let mut arity = CalleeArity {
            exact,
            reads: IdSet::new(3),
            homes: IdSet::new(3),
            stack: Box::default(),
            format: None,
            tail_count: None,
            tail_bounds: false,
            unplaced: false,
            may_read: None,
        };
        for at in homes {
            arity.homes.insert(SlotId::from_index(*at));
            if !holes.contains(at) {
                arity.reads.insert(SlotId::from_index(*at));
            }
        }
        arity.may_read = exact.then(|| arity.reads.clone());
        arity
    }

    #[test]
    fn every_slot_past_the_count_handed_to_an_unbounded_call_floors() {
        // `f(a, b, c) { use(a); g(a + 1, 5, c); }`: `rdx` arrives at `g` untouched past the probe.
        let mut body = three(
            [read(), SlotUse::Unread, SlotUse::Unread],
            (&[2], &[0, 1, 2], &[0, 1]),
        );
        body.columns[0].feeds[0] = {
            let mut fed = IdSet::new(3);
            fed.insert(SlotId(0));
            fed
        };
        let unstated = SourceFloorCause::HandedOn(SourceUnprovenCall::Unstated(G));
        let settled = settle(&body, &none);
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[1][..], vec![unstated])
        );
        let floored = SourceFloorCause::HandedOn(SourceUnprovenCall::Floor(G));
        let settled = settle(&body, &|_| Some(stated3(&[0], &[], false)));
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[1][..], vec![floored])
        );
        // An exact `g(int, int)` bounds the call; one reading `c` makes it a parameter.
        let settled = settle(&body, &|_| Some(stated3(&[0, 1], &[], true)));
        assert_eq!((&*settled.counts, settled.floor), (&[1][..], None));
        let settled = settle(&body, &|_| Some(stated3(&[0, 1, 2], &[], true)));
        assert_eq!((&*settled.counts, settled.floor), (&[3][..], None));
    }

    #[test]
    fn a_home_a_walked_call_may_be_handed_floors_by_naming_it() {
        // `[Unread, Homed, Unread]`, `rsi` reaching `g`: exact of none, `g` keeps the home; a
        // floor, or exact with an unheld home the kept one may sit in, names `g`; else it keeps it.
        let homed = SlotUse::Homed {
            loaded: false,
            escapes: false,
        };
        let mut body = three([SlotUse::Unread, homed, SlotUse::Unread], (&[1], &[1], &[]));
        let exact = settle(&body, &|_| Some(stated3(&[], &[], true)));
        assert_eq!(causes(&exact), [SourceFloorCause::Homed]);
        let floor = settle(&body, &|_| Some(stated3(&[], &[], false)));
        let floored = SourceFloorCause::HandedOn(SourceUnprovenCall::Floor(G));
        assert_eq!(causes(&floor), [floored]);
        let hole = settle(&body, &|_| Some(stated3(&[0], &[0], true)));
        assert_eq!(causes(&hole), [SourceFloorCause::Homed]);
        body.kept.insert(SlotId(1));
        let pinned = settle(&body, &|_| Some(stated3(&[0], &[], true)));
        let stated = SourceFloorCause::HandedOn(SourceUnprovenCall::Stated(G));
        assert_eq!(causes(&pinned), [stated]);
    }

    #[test]
    fn an_exact_callee_whose_home_is_not_held_still_proves_what_it_reads() {
        // `g(a, b)` exact, the call holding `rdi` only: `a` is surely read, and `rsi` arriving
        // untouched names the pin.
        let body = three([const { SlotUse::Unread }; 3], (&[0, 1], &[0], &[]));
        let settled = settle(&body, &|_| Some(stated3(&[0], &[], true)));
        assert_eq!((&*settled.counts, settled.floor), (&[1][..], None));
        let settled = settle(&body, &|_| Some(stated3(&[0, 1], &[], true)));
        let stated = SourceFloorCause::HandedOn(SourceUnprovenCall::Stated(G));
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[1][..], vec![stated])
        );
    }

    /// Both integer slots read and an area read at slot 0 held as `held`, fed (feed 4, past the
    /// four register slots) to `g`'s second register slot or its first stack home.
    fn handed_area(held: AreaHeld, in_stack: bool) -> AritySkeleton {
        let mut body = skeleton([read(), read(), SlotUse::Unread, SlotUse::Unread]);
        body.area = Some(area(&[AreaSlotRead {
            slot: 0,
            end: 8,
            held,
            fed: Some(0),
            raw: Some(false),
        }]));
        let mut column = call(Callee::Body(G), &[]);
        let mut fed = IdSet::new(5);
        fed.insert(SlotId(4));
        match in_stack {
            true => column.stack[0].feeds = fed,
            false => column.feeds[1] = fed,
        }
        body.columns = Box::new([column]);
        body
    }

    #[test]
    fn an_area_read_a_walked_call_is_handed_is_its_statements_to_settle() {
        // `mov r8, [rsp+8]; call QLayout(..., name)` with QGridLayout's six registers read.
        let body = handed_area(AreaHeld::Unread, false);
        let slots = |settled: &Settled| {
            (settled.area.iter())
                .flat_map(|area| area.slots.iter().map(|slot| slot.read()))
                .collect::<Vec<_>>()
        };
        // A callee reading the slot proves the area's first slot, exact or a floor (R2).
        for exact in [true, false] {
            let settled = settle(&body, &|_| Some(stated(&[0, 1], &[], exact)));
            assert_eq!(slots(&settled), [StackSlotRead::Observed]);
            assert_eq!(settled.floor, None, "{exact}");
        }
        // One that does not read it, bounding the call, leaves it no read.
        let settled = settle(&body, &|_| Some(stated(&[0], &[], true)));
        assert_eq!((slots(&settled), settled.floor), (vec![], None));
        // A callee stating nothing may read it: past every observed slot, the area is unknown.
        let settled = settle(&body, &none);
        assert_eq!(causes(&settled), [SourceFloorCause::ArgumentAreaRead]);
        // What the body itself may read stays unproven whatever the callee states.
        let body = handed_area(AreaHeld::Unproven, false);
        let settled = settle(&body, &|_| Some(stated(&[0], &[], true)));
        assert_eq!(causes(&settled), [SourceFloorCause::ArgumentAreaRead]);
    }

    #[test]
    fn a_stack_home_a_callee_reads_proves_what_it_carries() {
        let body = handed_area(AreaHeld::Unread, true);
        let mut stacked = stated(&[0], &[], true);
        stacked.stack = Box::new([(0, 8, true)]);
        let read = stacked.clone();
        let settled = settle(&body, &move |_| Some(read.clone()));
        let observed = settled.area.as_ref().map(|area| area.slots.len());
        assert_eq!((observed, settled.floor), (Some(1), None));
        // A stack home at another offset is not this store's, though its width matches.
        let mut elsewhere = stacked.clone();
        elsewhere.stack = Box::new([(8, 8, true)]);
        let settled = settle(&body, &move |_| Some(elsewhere.clone()));
        let observed = settled.area.as_ref().map(|area| area.slots.len());
        assert_eq!(observed, Some(0));
        // A stack home that is a hole proves nothing.
        stacked.stack = Box::new([(0, 8, false)]);
        let settled = settle(&body, &move |_| Some(stacked.clone()));
        let observed = settled.area.as_ref().map(|area| area.slots.len());
        assert_eq!((observed, settled.floor), (Some(0), None));
    }

    #[test]
    fn an_unplaced_area_read_a_call_may_read_is_unknown() {
        let mut body = handed_area(AreaHeld::Unread, false);
        body.area = Some(AreaSkeleton {
            unplaced_fed: Box::new([0]),
            ..area(&[])
        });
        let settled = settle(&body, &|_| Some(stated(&[0], &[], true)));
        assert_eq!(settled.floor, None);
        let settled = settle(&body, &|_| Some(stated(&[0, 1], &[], true)));
        assert_eq!(causes(&settled), [SourceFloorCause::ArgumentAreaRead]);
    }

    #[test]
    fn a_call_to_the_body_itself_reads_what_it_settles_to() {
        // `f(a, b) { use(a); f(b, a); }` with `rdx` arriving at the self call untouched: the least
        // counts and the greatest exactness, never a floor handed to itself.
        let mut body = three(
            [read(), SlotUse::Unread, SlotUse::Unread],
            (&[2], &[0, 1, 2], &[]),
        );
        let column = &mut body.columns[0];
        column.callee = Callee::Body(F);
        let swapped = |at: usize| {
            let mut fed = IdSet::new(3);
            fed.insert(SlotId::from_index(at));
            fed
        };
        column.feeds = Box::new([swapped(1), swapped(0), swapped(2)]);
        let settled = settle(&body, &none);
        assert_eq!((&*settled.counts, settled.floor), (&[2][..], None));
        // A statement of itself from elsewhere does not decide the self call.
        let settled = settle(&body, &|_| Some(stated3(&[], &[], false)));
        assert_eq!((&*settled.counts, settled.floor), (&[2][..], None));
    }

    #[test]
    fn a_counted_tail_reads_the_operands_its_constant_count_passes() {
        // `two(a, b) { return vfold(2, a, b); }`: `mov edx, esi; mov esi, edi; mov edi, 2`.
        let mut body = three(
            [const { SlotUse::Unread }; 3],
            (&[], &[0, 1, 2], &[0, 1, 2]),
        );
        let carried = |at: usize| {
            let mut fed = IdSet::new(3);
            fed.insert(SlotId::from_index(at));
            fed
        };
        body.columns[0].feeds = Box::new([IdSet::new(3), carried(0), carried(1)]);
        body.columns[0].constants = Box::new([(SlotId(0), 2)]);
        let mut vfold = stated3(&[0], &[], false);
        vfold.tail_count = Some((SlotId(0), r2source::SourceTailCount::trips(0, 4, false)));
        let counted = vfold.clone();
        let settled = settle(&body, &move |_| Some(counted.clone()));
        assert_eq!(&*settled.counts, &[2]);
        // With no constant at the count the tail proves nothing.
        body.columns[0].constants = Box::default();
        assert_eq!(&*settle(&body, &move |_| Some(vfold.clone())).counts, &[0]);
    }

    #[test]
    fn a_variadic_call_that_fixes_its_tail_reads_exactly_it() {
        // `vfold(1, a)` with `rdx` and `rcx` as the body entered with them: the count bounds the
        // call, so neither is handed on; with no constant count it may read them.
        let mut body = three(
            [read(), SlotUse::Unread, SlotUse::Unread],
            (&[2], &[0, 1, 2], &[0, 1]),
        );
        body.columns[0].constants = Box::new([(SlotId(0), 1)]);
        body.columns[0].feeds[1] = {
            let mut fed = IdSet::new(3);
            fed.insert(SlotId(0));
            fed
        };
        let mut vfold = stated3(&[0], &[], false);
        vfold.tail_count = Some((SlotId(0), r2source::SourceTailCount::trips(0, 4, false)));
        vfold.tail_bounds = true;
        let bounded = vfold.clone();
        let settled = settle(&body, &move |_| Some(bounded.clone()));
        assert_eq!((&*settled.counts, settled.floor), (&[1][..], None));
        // A tail the statement does not say is its only read past its parameters bounds nothing.
        vfold.tail_bounds = false;
        let settled = settle(&body, &move |_| Some(vfold.clone()));
        let floored = SourceFloorCause::HandedOn(SourceUnprovenCall::Floor(G));
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[1][..], vec![floored])
        );
    }

    #[test]
    fn a_stack_parameter_the_call_does_not_store_pins_even_a_full_section() {
        // The call is handed the untouched `xmm0`, so its statement can move the body (D694).
        let mut body = skeleton([read(), read(), SlotUse::Unread, SlotUse::Unread]);
        body.columns = Box::new([call(Callee::Body(G), &[2])]);
        let mut stacked = stated(&[0, 1], &[], true);
        stacked.stack = Box::new([(8, 8, true)]);
        let unread = stacked.clone();
        let settled = settle(&body, &move |_| Some(stacked.clone()));
        let pinned = SourceFloorCause::HandedOn(SourceUnprovenCall::Stated(G));
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[2, 0][..], vec![pinned])
        );
        // One it does not read, a hole of the area, pins nothing.
        let mut hole = unread;
        hole.stack = Box::new([(8, 8, false)]);
        let settled = settle(&body, &move |_| Some(hole.clone()));
        assert_eq!(settled.floor, None);
    }

    /// An area read of `held` at `slot`, through byte `end`.
    fn area_read(slot: u64, end: u32, held: AreaHeld) -> AreaSlotRead {
        AreaSlotRead {
            slot,
            end,
            held,
            fed: None,
            raw: Some(false),
        }
    }

    #[test]
    fn the_area_places_an_unproven_read_only_below_an_observed_one() {
        let settled = |reads: &[AreaSlotRead]| {
            let mut body = skeleton([read(), read(), SlotUse::Unread, SlotUse::Unread]);
            body.area = Some(area(reads));
            settle(&body, &none).area.expect("an area")
        };
        let below = settled(&[
            area_read(1, 8, AreaHeld::Observed),
            area_read(0, 8, AreaHeld::Unproven),
        ]);
        let kinds = below
            .slots
            .iter()
            .map(|slot| slot.read())
            .collect::<Vec<_>>();
        assert_eq!(kinds, [StackSlotRead::Unproven, StackSlotRead::Observed]);
        assert!(!below.unknown);
        // At or above the highest observed slot an unproven read bounds nothing.
        for at in [1, 2] {
            let above = settled(&[
                area_read(1, 8, AreaHeld::Observed),
                area_read(at, 8, AreaHeld::Unproven),
            ]);
            assert!(above.unknown, "{at}");
        }
        // A read across its slot's end places no parameter there.
        let across = settled(&[area_read(0, 12, AreaHeld::Observed)]);
        assert!(across.unknown && across.slots.is_empty());
    }

    #[test]
    fn the_area_holds_holes_up_to_its_budget_below_the_highest_read() {
        let observed = BTreeMap::from([(0, Some(8)), (70, Some(8))]);
        let area = area_slots((&observed, &BTreeMap::new()), 8, 8);
        assert!(area.past_budget);
        assert_eq!(area.slots.len(), HOLE_BUDGET + 1);
        let holes = area.slots.iter().filter(|slot| slot.is_hole()).count();
        assert_eq!(holes, HOLE_BUDGET);
        let near = BTreeMap::from([(0, Some(8)), (3, Some(4))]);
        let area = area_slots((&near, &BTreeMap::new()), 8, 8);
        assert!(!area.past_budget);
        assert_eq!(area.slots.len(), 4);
        // An unproven read wider than the observed one keeps the slot unproven at its width.
        let wider = BTreeMap::from([(0, 8)]);
        let area = area_slots(
            (&BTreeMap::from([(0, Some(1)), (1, Some(8))]), &wider),
            8,
            8,
        );
        assert_eq!(
            (area.slots[0].read(), area.slots[0].observed_bytes()),
            (StackSlotRead::Unproven, 8)
        );
        let narrow = BTreeMap::from([(0, 1)]);
        let area = area_slots(
            (&BTreeMap::from([(0, Some(4)), (1, Some(8))]), &narrow),
            8,
            8,
        );
        assert_eq!(
            (area.slots[0].read(), area.slots[0].observed_bytes()),
            (StackSlotRead::Observed, 4)
        );
        // One no wider than the observed read leaves the slot observed.
        let equal = BTreeMap::from([(0, 4)]);
        let observed = BTreeMap::from([(0, Some(4)), (1, Some(8))]);
        let area = area_slots((&observed, &equal), 8, 8);
        assert_eq!(area.slots[0].read(), StackSlotRead::Observed);
    }

    /// Every statement over three slots with no format: each home set, each hole set within it,
    /// exact or a floor.
    fn statements3() -> Vec<CalleeArity> {
        let mut all = Vec::new();
        for (homes, holes) in shapes3() {
            for exact in [true, false] {
                all.push(stated3(&bits3(homes), &bits3(holes), exact));
            }
        }
        all
    }

    /// Each home set over three slots with each hole set within it, as bits.
    fn shapes3() -> impl Iterator<Item = (u8, u8)> {
        let holes = |homes: u8| subsets3(homes).map(move |holes| (homes, holes));
        (0..8u8).flat_map(holes)
    }

    /// Each subset of the slots `of` holds, as bits.
    fn subsets3(of: u8) -> impl Iterator<Item = u8> {
        (0..8u8).filter(move |bits| bits & !of == 0)
    }

    /// The slots `bits` holds, of three.
    fn bits3(bits: u8) -> Vec<usize> {
        (0..3).filter(|at| bits >> at & 1 == 1).collect()
    }

    /// `s'` rises from `s`: it lists more homes and reads and is exact only where `s` is.
    fn rises(s: &CalleeArity, risen: &CalleeArity) -> bool {
        let within = |a: &IdSet<SlotId>, b: &IdSet<SlotId>| a.iter().all(|at| b.contains(at));
        within(&s.homes, &risen.homes)
            && within(&s.reads, &risen.reads)
            && (s.exact || !risen.exact)
    }

    #[test]
    fn a_rising_callee_never_lowers_a_count_and_with_counts_equal_never_raises_exactness() {
        // The order D694's composition iterates over (doc/adr-cold-closure.md, §1, the lattice).
        let statements = statements3();
        let mut checked = 0usize;
        for uses in uses3() {
            for (may, found, written, kept) in cases3() {
                let mut body = three(uses.clone(), (&bits3(may), &bits3(found), &bits3(written)));
                body.kept = set3(&bits3(kept));
                checked += rising_counts(&body, &statements);
            }
        }
        assert!(checked > 1_000_000);
    }

    /// Each of the 27 ways three slots are used: unread, homed or read.
    fn uses3() -> impl Iterator<Item = [SlotUse; 3]> {
        let homed = SlotUse::Homed {
            loaded: false,
            escapes: false,
        };
        let kinds = [SlotUse::Unread, homed, read()];
        (0..27).map(move |code| {
            std::array::from_fn(|at| kinds[code / 3usize.pow(at as u32) % 3].clone())
        })
    }

    /// Each `may` and `found` set over three slots, `written` none or the first two, and `kept`
    /// none or the second, as bits.
    fn cases3() -> impl Iterator<Item = (u8, u8, u8, u8)> {
        let found = |may| (0..8u8).map(move |found| (may, found));
        let written =
            |(may, found): (u8, u8)| [0u8, 0b011].map(move |written| (may, found, written));
        let kept = |(may, found, written): (u8, u8, u8)| {
            [0u8, 0b010].map(move |kept| (may, found, written, kept))
        };
        (0..8u8).flat_map(found).flat_map(written).flat_map(kept)
    }

    /// Each pair of `statements` with what each settles to, the second rising from the first.
    fn risen_pairs<'a>(
        statements: &'a [CalleeArity],
        settled: &'a [Settled],
        rises: fn(&CalleeArity, &CalleeArity) -> bool,
    ) -> impl Iterator<
        Item = (
            (&'a CalleeArity, &'a Settled),
            (&'a CalleeArity, &'a Settled),
        ),
    > {
        let each = move || statements.iter().zip(settled);
        (each().flat_map(move |low| each().map(move |high| (low, high))))
            .filter(move |((s, _), (risen, _))| rises(s, risen))
    }

    /// `body` settled against each of `statements`: as one rises, its count never falls, nor at an
    /// equal count does exactness rise. The pairs checked.
    fn rising_counts(body: &AritySkeleton, statements: &[CalleeArity]) -> usize {
        let settled = (statements.iter())
            .map(|statement| settle(body, &|_| Some(statement.clone())))
            .collect::<Vec<_>>();
        let mut checked = 0;
        for ((s, low), (risen, high)) in risen_pairs(statements, &settled, rises) {
            checked += 1;
            assert!(high.counts[0] >= low.counts[0], "{body:?} {s:?} {risen:?}");
            if high.counts == low.counts {
                assert!(
                    high.floor.is_some() || low.floor.is_none(),
                    "{body:?} {s:?} {risen:?}"
                );
            }
        }
        checked
    }

    /// A floor over three slots that may read `may` (`None`: any) beside the `homes` it reads.
    fn floor3(homes: &[usize], may: Option<&[usize]>) -> CalleeArity {
        let mut arity = stated3(homes, &[], false);
        arity.may_read = may.map(|may| {
            let mut set = arity.reads.clone();
            for at in may {
                set.insert(SlotId::from_index(*at));
            }
            set
        });
        arity
    }

    #[test]
    fn a_floor_that_lists_no_slot_past_its_count_leaves_the_slot_it_is_handed_unread() {
        // c_cleanup `main(argc, argv)`: `argv` arrives at `guarded(x0)` untouched, and `guarded`,
        // a floor, may read nothing past `x0` (D694).
        let body = three(
            [read(), SlotUse::Unread, SlotUse::Unread],
            (&[1, 2], &[0, 1, 2], &[]),
        );
        let settled = settle(&body, &|_| Some(floor3(&[0], Some(&[]))));
        assert_eq!((&*settled.counts, settled.floor), (&[1][..], None));
        assert_eq!(settled.may_read, set3(&[0]));
        // Listing `x2` past its count, it may read the `x2` the body hands it.
        let settled = settle(&body, &|_| Some(floor3(&[0], Some(&[2]))));
        let floored = SourceFloorCause::HandedOn(SourceUnprovenCall::Floor(G));
        assert_eq!(causes(&settled), [floored]);
        assert_eq!(settled.may_read, set3(&[0, 2]));
        // Listing nothing, it may read any.
        let settled = settle(&body, &|_| Some(floor3(&[0], None)));
        assert_eq!(settled.may_read, set3(&[0, 1, 2]));
    }

    /// A set over three slots.
    fn set3(slots: &[usize]) -> IdSet<SlotId> {
        let mut set = IdSet::new(3);
        for at in slots {
            set.insert(SlotId::from_index(*at));
        }
        set
    }

    #[test]
    fn a_slot_is_read_past_the_count_where_its_value_may_sit_in_a_slot_the_callee_may_read() {
        // `mov rdx, rsi; call g`, `g` a floor reading `rdi` that may read `rdx`: `rsi` is carried
        // where `g` may read it; elsewhere it is not.
        let mut body = three(
            [read(), SlotUse::Unread, SlotUse::Unread],
            (&[], &[0, 1, 2], &[]),
        );
        body.kept = set3(&[1]);
        body.columns[0].feeds = Box::new([set3(&[0]), IdSet::new(3), set3(&[1])]);
        let floored = SourceFloorCause::HandedOn(SourceUnprovenCall::Floor(G));
        let settled = settle(&body, &|_| Some(floor3(&[0], Some(&[2]))));
        assert_eq!(causes(&settled), [floored]);
        assert!(settled.may_read.contains(SlotId(1)));
        let settled = settle(&body, &|_| Some(floor3(&[0], Some(&[1]))));
        assert_eq!(settled.floor, None);
        // A value no slot is found in may be the one the body moved.
        body.columns[0].found = set3(&[0, 1]);
        let settled = settle(&body, &|_| Some(floor3(&[0], Some(&[2]))));
        assert_eq!(causes(&settled), [floored]);
        // A value memory gives back may be one the body wrote there, bounded call or not.
        body.columns[0].found = set3(&[0, 1, 2]);
        body.columns[0].feeds = Box::new([set3(&[0]), IdSet::new(3), IdSet::new(3)]);
        body.opaque = set3(&[1]);
        body.columns[0].loaded = set3(&[2]);
        let settled = settle(&body, &|_| Some(floor3(&[0], Some(&[2]))));
        assert_eq!(causes(&settled), [floored]);
        let settled = settle(&body, &|_| Some(stated3(&[0, 1, 2], &[1], true)));
        let stated = SourceFloorCause::HandedOn(SourceUnprovenCall::Stated(G));
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[1][..], vec![stated])
        );
        body.columns[0].loaded = IdSet::new(3);
        let settled = settle(&body, &|_| Some(stated3(&[0, 1, 2], &[1], true)));
        assert_eq!(settled.floor, None);
    }

    #[test]
    fn a_value_found_in_the_slot_says_whether_the_entry_arrives_there() {
        // vim `leftcol_changed`: `rdi` merges two loads of `curwin` (`may` holds it), carrying no
        // entry slot: exact `getvvcol(rdi, ...)` reads no entry `rdi`, a carrying merge does.
        let mut body = three([const { SlotUse::Unread }; 3], (&[0], &[0, 1, 2], &[]));
        body.columns[0].feeds = Box::new([IdSet::new(3), IdSet::new(3), IdSet::new(3)]);
        let settled = settle(&body, &|_| Some(stated3(&[0], &[], true)));
        assert_eq!((&*settled.counts, settled.floor), (&[0][..], None));
        assert!(!settled.may_read.contains(SlotId(0)));
        body.columns[0].feeds[0] = set3(&[0]);
        let settled = settle(&body, &|_| Some(stated3(&[0], &[], true)));
        assert_eq!((&*settled.counts, settled.floor), (&[1][..], None));
        // Where no value is found, the merge may hand the entry on.
        body.columns[0].found = set3(&[1, 2]);
        let settled = settle(&body, &|_| Some(floor3(&[1], Some(&[0]))));
        let floored = SourceFloorCause::HandedOn(SourceUnprovenCall::Floor(G));
        assert_eq!(causes(&settled), [floored]);
    }

    #[test]
    fn a_floor_lists_the_registers_past_its_count_it_may_read_unless_a_pin_may_read_any() {
        let body = three(
            [read(), SlotUse::Unread, SlotUse::Unread],
            (&[1, 2], &[0, 1, 2], &[]),
        );
        let settled = settle(&body, &|_| Some(floor3(&[0], Some(&[2]))));
        let past = (settled.floor.as_ref()).and_then(SourceArityFloor::past);
        assert_eq!(past, Some(&[register(INTEGER[2], 8)][..]));
        // A pin may read any register: the body may read every slot and lists none.
        let mut pinned = body;
        pinned.pins = Box::new([SourceFloorCause::UnresolvedTransfer]);
        let settled = settle(&pinned, &|_| Some(floor3(&[0], Some(&[]))));
        assert_eq!(settled.may_read, set3(&[0, 1, 2]));
        let past = (settled.floor.as_ref()).and_then(SourceArityFloor::past);
        assert_eq!(past, None);
        // A float slot a call may read is one whether or not the section holds a parameter.
        let mut floats = skeleton([read(), SlotUse::Unread, SlotUse::Unread, SlotUse::Unread]);
        floats.columns = Box::new([call(Callee::Body(G), &[1, 2, 3])]);
        let settled = settle(&floats, &|_| Some(stated(&[0], &[], false)));
        assert_eq!(settled.may_read, set(&[0, 1, 2, 3]));
    }

    #[test]
    fn a_callee_reads_its_floors_listed_registers_in_the_callers_slots() {
        use r2source::convention::SlotClass;
        let parameter = |index: u32, offset| {
            let slot = r2source::SourceSlot {
                id: index,
                class: SlotClass::Integer,
                basis: r2source::Basis::Decoded,
            };
            r2source::SourceAbiParameterSpec::new(index, register(offset, 8), slot)
        };
        let interface = r2source::SourceFunctionInterface::new(
            b"callee".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [parameter(0, INTEGER[0])],
            r2source::SourceFunctionReturn::Void,
            Vec::<r2source::SourceStackSlotSpec>::new(),
        )
        .expect("an interface");
        let slots = INTEGER.map(|offset| register(offset, 8));
        let placed = |storage: CanonicalStorageId| {
            let at = slots.iter().position(|s| *s == storage)?;
            Some(at..at + 1)
        };
        let floor =
            SourceArityFloor::of([SourceFloorCause::HandedOn(SourceUnprovenCall::Indirect)])
                .expect("a floor");
        // A floor that lists none past its count may read any slot.
        let any = interface.clone().with_arity_floor(floor.clone());
        assert_eq!(CalleeArity::of(&any, 4, &placed).may_read, None);
        let listed = floor.clone().reading_past([register(INTEGER[2], 8)]);
        let listed = interface.clone().with_arity_floor(listed);
        let arity = CalleeArity::of(&listed, 4, &placed);
        assert_eq!(arity.may_read, Some(set(&[0, 2])));
        assert!(!arity.exact);
        // One it lists that no slot of the caller places may sit anywhere.
        let elsewhere = floor.reading_past([register(0x99, 8)]);
        let elsewhere = interface.clone().with_arity_floor(elsewhere);
        assert_eq!(CalleeArity::of(&elsewhere, 4, &placed).may_read, None);
        // An exact interface reads its parameters.
        assert_eq!(
            CalleeArity::of(&interface, 4, &placed).may_read,
            Some(set(&[0]))
        );
    }

    #[test]
    fn an_interface_restates_to_its_settled_count_and_floor() {
        use r2source::convention::SlotClass;
        let slot = |id: u32| r2source::SourceSlot {
            id,
            class: SlotClass::Integer,
            basis: r2source::Basis::Decoded,
        };
        let interface = r2source::SourceFunctionInterface::new(
            b"alone".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [r2source::SourceAbiParameterSpec::new(
                0,
                register(INTEGER[0], 8),
                slot(0),
            )],
            r2source::SourceFunctionReturn::Void,
            Vec::<r2source::SourceStackSlotSpec>::new(),
        )
        .expect("an interface");
        let mut body = three(
            [read(), SlotUse::Unread, SlotUse::Unread],
            (&[1, 2], &[0, 1, 2], &[]),
        );
        for statement in [
            stated3(&[0, 1], &[], true),
            floor3(&[0], Some(&[2])),
            floor3(&[0, 1], None),
        ] {
            let settled = settle(&body, &|_| Some(statement.clone()));
            let statement = SettledStatement::of(&body, &settled).expect("it places");
            let restated = restated(&interface, &statement).expect("it restates");
            let integers = restated.parameters().len();
            assert_eq!(integers, settled.counts[0]);
            assert_eq!(restated.arity_floor(), settled.floor.as_ref());
        }
        body.registers = Box::default();
        let settled = settle(&body, &none);
        assert_eq!(SettledStatement::of(&body, &settled), None);
    }

    #[test]
    fn a_call_no_unread_slot_reaches_is_no_edge_and_pins_nothing() {
        // Every entry slot the body's own read or the call's clobbers: no statement moves it.
        let mut body = three([read(), read(), read()], (&[], &[0, 1, 2], &[]));
        let mut stacked = stated3(&[0], &[], true);
        stacked.stack = Box::new([(8, 8, true)]);
        assert!(!body.columns[0].reached(&body));
        assert_eq!(settle(&body, &|_| Some(stacked.clone())).floor, None);
        // A tail transfer hands on the argument area itself.
        body.columns[0].tail = true;
        assert!(body.columns[0].reached(&body));
        let settled = settle(&body, &|_| Some(stacked.clone()));
        let pinned = SourceFloorCause::HandedOn(SourceUnprovenCall::Stated(G));
        assert_eq!(causes(&settled), [pinned]);
    }

    /// Every statement over three slots with no format: each home set, each hole set within it,
    /// exact, or a floor that may read any slot or its reads and any set past them.
    fn statements3_may() -> Vec<CalleeArity> {
        let mut all = Vec::new();
        for (homes, holes) in shapes3() {
            all.push(stated3(&bits3(homes), &bits3(holes), true));
            let mut floor = stated3(&bits3(homes), &bits3(holes), false);
            all.push(floor.clone());
            let reads = homes & !holes;
            for past in subsets3(0b111 & !reads) {
                let mut may = floor.reads.clone();
                may.union_with(&set3(&bits3(past)));
                floor.may_read = Some(may);
                all.push(floor.clone());
            }
        }
        all
    }

    /// `s'` rises from `s`: it lists more homes and reads, may read more (`None` the most), and is
    /// exact only where `s` is.
    fn rises_may(s: &CalleeArity, risen: &CalleeArity) -> bool {
        let within = |a: &IdSet<SlotId>, b: &IdSet<SlotId>| a.iter().all(|at| b.contains(at));
        let may = match (&s.may_read, &risen.may_read) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(a), Some(b)) => within(a, b),
        };
        rises(s, risen) && may
    }

    #[test]
    fn a_rising_callee_never_lowers_a_count_or_a_may_read_set_and_exactness_is_the_may_read_set() {
        // D694's order: counts and may-read sets only rise, exactness never at equal counts, and a
        // body is exact iff it may read nothing past its count, with no pin or area read.
        let statements = statements3_may();
        let mut checked = 0usize;
        for uses in uses3() {
            for (may, found, kept) in cases3_may() {
                let body = held3(&uses, (may, found), kept);
                checked += rising_may_reads(&body, &statements);
            }
        }
        assert!(checked > 1_000_000);
    }

    /// Each `may` set over three slots, `found` all, the first two or the outer two, and `kept`
    /// none or the second, read back from memory or not, as bits.
    fn cases3_may() -> impl Iterator<Item = (u8, u8, (u8, bool))> {
        let found = |may| [0b111u8, 0b011, 0b101].map(move |found| (may, found));
        let kept = |(may, found): (u8, u8)| {
            [(0u8, false), (0b010, false), (0b010, true)].map(move |kept| (may, found, kept))
        };
        (0..8u8).flat_map(found).flat_map(kept)
    }

    /// `three` over `uses` with the `may` and `found` sets, `kept` slots kept, and where `memory`,
    /// slot 1 opaque and slot 2 loaded at the call.
    fn held3(
        uses: &[SlotUse; 3],
        (may, found): (u8, u8),
        (kept, memory): (u8, bool),
    ) -> AritySkeleton {
        let mut body = three(uses.clone(), (&bits3(may), &bits3(found), &[]));
        body.kept = set3(&bits3(kept));
        if memory {
            body.opaque = set3(&[1]);
            body.columns[0].loaded = set3(&[2]);
        }
        body
    }

    /// `body` settled against each of `statements`: a floor reads past its count iff it may, and as
    /// one rises its count and may-read set never fall, nor at an equal count exactness rise.
    fn rising_may_reads(body: &AritySkeleton, statements: &[CalleeArity]) -> usize {
        let settled = (statements.iter())
            .map(|statement| settle(body, &|_| Some(statement.clone())))
            .collect::<Vec<_>>();
        for result in &settled {
            let past =
                (result.counts[0]..3).any(|at| result.may_read.contains(SlotId::from_index(at)));
            let reads_past = (result.floor.as_ref()).is_some_and(SourceArityFloor::reads_past);
            assert_eq!(reads_past, past, "{body:?} {result:?}");
        }
        let mut checked = 0;
        for ((s, low), (risen, high)) in risen_pairs(statements, &settled, rises_may) {
            checked += 1;
            assert!(high.counts[0] >= low.counts[0], "{s:?} {risen:?}");
            let within = low.may_read.iter().all(|at| high.may_read.contains(at));
            assert!(within, "{body:?} {s:?} {risen:?}");
            if high.counts == low.counts {
                assert!(
                    high.floor.is_some() || low.floor.is_none(),
                    "{body:?} {s:?} {risen:?}"
                );
            }
        }
        checked
    }

    /// What one slot holds at a call, as the oracle reads it.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Held {
        /// The entry value, untouched; `found` where recovery also finds it there.
        Entry {
            found: bool,
        },
        /// A value the body wrote carrying entry slot `j`.
        Carried(usize),
        Const,
        /// A value read back from memory: any opaque slot's entry value.
        Loaded,
        /// A value the body wrote that no found set sees (a merge of written values).
        Hidden,
        /// Nothing stored there (the argument-area slot only).
        Unstored,
    }

    /// xorshift64: a fixed stream, so the oracle's cases are the same every run.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }

        fn bits(&mut self, of: u8) -> u8 {
            u8::try_from(self.below(1 << of)).expect("a few bits")
        }

        fn held(&mut self, slots: u64, stored: bool) -> Held {
            match self.below(6 + u64::from(!stored)) {
                0 => Held::Entry { found: false },
                1 => Held::Entry { found: true },
                2 => Held::Carried(usize::try_from(self.below(slots)).expect("small")),
                3 => Held::Const,
                4 => Held::Loaded,
                5 => Held::Hidden,
                _ => Held::Unstored,
            }
        }
    }

    /// What a cited variadic import may read of two integer and two float slots under the psABI's
    /// premise (3.2.3): every integer slot and the first `count` floats (D715).
    fn counted_reads(count: u8) -> u8 {
        0b0011 | (0b1100 & ((1u8 << count) - 1) << 2)
    }

    fn bits_of(set: &IdSet<SlotId>) -> u8 {
        set.iter().fold(0, |bits, slot| bits | 1 << slot.index())
    }

    fn set_of(bits: u8) -> IdSet<SlotId> {
        set(&(0..4).filter(|at| bits >> at & 1 == 1).collect::<Vec<_>>())
    }

    #[test]
    fn may_read_is_a_sound_upper_bound_over_both_sections_and_the_argument_area() {
        // Random single calls over two integer, two float and one area slot against what the callee
        // truly may read; a variadic import's truth is the psABI premise (D715), unchecked here.
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let interface = r2source::SourceFunctionInterface::new(
            b"alone".to_vec(),
            r2source::ConventionId::SysVAmd64,
            Vec::<r2source::SourceAbiParameterSpec>::new(),
            r2source::SourceFunctionReturn::Void,
            Vec::<r2source::SourceStackSlotSpec>::new(),
        )
        .expect("an interface");
        let mut bad = Vec::new();
        for _ in 0..200_000 {
            let own = rng.bits(4) & rng.bits(4);
            let opaque = match rng.below(3) {
                0 => 1 << rng.below(4),
                _ => 0,
            };
            let held: [Held; 4] = std::array::from_fn(|_| rng.held(4, true));
            let stacked = rng.held(4, false);
            // The count a call passes; a walked body's column carries one only to show it unread.
            let vectors = match rng.below(4) {
                0 => None,
                n => Some(u8::try_from(n - 1).expect("small")),
            };
            // The callee: an indirect call, a body stating nothing, or a statement.
            let statement = random_statement(&mut rng);
            let callee = match rng.below(4) {
                0 => Callee::Fixed(SourceUnprovenCall::Indirect),
                _ => Callee::Body(G),
            };
            let statement = statement.filter(|_| callee == Callee::Body(G));
            let mut body = skeleton(std::array::from_fn(|at| match own >> at & 1 {
                1 => read(),
                _ => SlotUse::Unread,
            }));
            body.opaque = set_of(opaque);
            body.kept = set_of(own | opaque);
            let mut column = call(callee, &[]);
            column.vectors = vectors;
            column.found = IdSet::new(4);
            column.feeds = (0..4).map(|_| IdSet::new(4)).collect();
            hold(&mut column, &mut body.kept, (&held, stacked));
            if stacked == Held::Unstored {
                column.stack = Box::default();
            }
            body.columns = Box::new([column]);
            let read = truly_read(statement.as_ref(), callee, vectors);
            let truth = truth_of((own, opaque), (&held, stacked), read);
            let settled = settle(&body, &|_| statement.clone());
            let room = 8usize.saturating_sub(bad.len());
            for what in unsound(&body, &settled, truth, &interface)
                .into_iter()
                .take(room)
            {
                bad.push(format!(
                    "{what}: own {own:04b} opaque {opaque:04b} {held:?} {stacked:?} \
                     {callee:?} {statement:?}: truth {truth:04b} {settled:?}"
                ));
            }
        }
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }

    /// A walked callee's random statement over four slots, or none (`rng`'s first draw 0).
    fn random_statement(rng: &mut Rng) -> Option<CalleeArity> {
        if rng.below(4) == 0 {
            return None;
        }
        let homes = rng.bits(4);
        let reads = homes & rng.bits(4);
        let exact = rng.below(2) == 0;
        let past = rng.bits(4) & !homes;
        let may_read = match (exact, rng.below(3)) {
            (true, _) => Some(set_of(reads)),
            (false, 0) => None,
            (false, _) => Some(set_of(reads | past)),
        };
        let stack: Box<[(i64, u32, bool)]> = match rng.below(3) {
            0 => Box::default(),
            n => Box::new([(0, 8, n == 1)]),
        };
        Some(CalleeArity {
            exact,
            reads: set_of(reads),
            homes: set_of(homes),
            stack,
            format: None,
            tail_count: None,
            tail_bounds: false,
            unplaced: false,
            may_read,
        })
    }

    /// `column` as the call finds what each slot and the argument area hold (`held`, `stacked`):
    /// arrivals, found values and what they carry, `kept` holding each carried slot.
    fn hold(column: &mut Column, kept: &mut IdSet<SlotId>, (held, stacked): (&[Held; 4], Held)) {
        for (at, held) in held.iter().chain([&stacked]).enumerate() {
            let feeds = match at {
                4 => &mut column.stack[0].feeds,
                _ => &mut column.feeds[at],
            };
            let slot = SlotId::from_index(at);
            match *held {
                Held::Entry { found: true } => {
                    column.may.insert(slot);
                    column.found.insert(slot);
                    feeds.insert(slot);
                }
                Held::Entry { found: false } => _ = column.may.insert(slot),
                Held::Carried(j) => {
                    feeds.insert(SlotId::from_index(j));
                    kept.insert(SlotId::from_index(j));
                }
                Held::Loaded if at == 4 => column.stack[0].loaded = true,
                Held::Loaded => _ = column.loaded.insert(slot),
                Held::Const | Held::Hidden | Held::Unstored => {}
            }
            if at < 4 && !matches!(held, Held::Entry { .. } | Held::Hidden) {
                column.found.insert(slot);
                column.written.insert(slot);
            }
        }
    }

    /// What the callee truly may read, as bits, and whether it may read the area: its statement's
    /// may-read set, a fixed callee's psABI count (a cited variadic import, D715), else anything.
    fn truly_read(
        statement: Option<&CalleeArity>,
        callee: Callee,
        vectors: Option<u8>,
    ) -> (u8, bool) {
        match statement {
            Some(statement) => match &statement.may_read {
                Some(may) => {
                    let area = statement.stack.iter().any(|(_, _, read)| *read);
                    (bits_of(may), area)
                }
                None => (0b1111, true),
            },
            None => match (callee, vectors) {
                (Callee::Fixed(_), Some(count)) => (counted_reads(count), true),
                _ => (0b1111, true),
            },
        }
    }

    /// The entry slots the callee truly may read: the body's `own` reads, and what each slot it
    /// `read`s hands it (`held`, the area's `stacked`), a loaded value any `opaque` slot.
    fn truth_of(
        (own, opaque): (u8, u8),
        (held, stacked): (&[Held; 4], Held),
        (registers, area): (u8, bool),
    ) -> u8 {
        let carried = |held: Held| match held {
            Held::Entry { .. } => None,
            Held::Carried(j) => Some(1 << j),
            Held::Loaded | Held::Unstored => Some(opaque),
            Held::Const | Held::Hidden => Some(0),
        };
        let mut truth = own;
        for (at, held) in held.iter().enumerate() {
            if registers >> at & 1 == 1 {
                truth |= carried(*held).unwrap_or(1 << at);
            }
        }
        if area {
            truth |= carried(stacked).unwrap_or(0);
        }
        truth
    }

    /// Each way `settled` (the body's, and its self call's and callers' statements of it) fails
    /// `truth`, the slots its callee truly may read.
    fn unsound(
        body: &AritySkeleton,
        settled: &Settled,
        truth: u8,
        interface: &r2source::SourceFunctionInterface,
    ) -> Vec<&'static str> {
        let may = bits_of(&settled.may_read);
        let reads_past = (settled.floor.as_ref()).is_some_and(SourceArityFloor::reads_past);
        let below = (body.sections.iter().zip(&settled.counts))
            .flat_map(|((_, range), count)| range.start..range.start + count)
            .fold(0u8, |bits, at| bits | 1 << at);
        let own_call = CalleeArity::settled(body, settled);
        let own_may = own_call.may_read.as_ref().map_or(0b1111, bits_of);
        let placed = |storage: CanonicalStorageId| body.slots_of(storage);
        let statement = SettledStatement::of(body, settled).expect("every slot is placed");
        let restated = restated(interface, &statement).expect("it restates");
        let stated = CalleeArity::of(&restated, 4, &placed);
        let stated_may = stated.may_read.as_ref().map_or(0b1111, bits_of);
        let problems = [
            (truth & !may != 0, "may_read misses a slot truly read"),
            (
                !reads_past && truth & !below != 0,
                "exact, yet may read past",
            ),
            (
                truth & !own_may != 0,
                "the self call misses a slot truly read",
            ),
            (
                stated_may & !own_may != 0,
                "the self call reads less than callers",
            ),
            (
                own_call.exact && !stated.exact,
                "the self call is exact, callers' not",
            ),
        ];
        (problems.into_iter())
            .filter_map(|(failed, what)| failed.then_some(what))
            .collect()
    }

    /// A statement in the bracket order (D794) as bits over three slots: homes, reads, may-read
    /// (`None` all and greatest), unplaced and the read argument-area parameters, by `places`' index.
    #[derive(Clone, Copy)]
    struct Bracketed {
        homes: u8,
        reads: u8,
        may: Option<u8>,
        unplaced: bool,
        stack: u64,
    }

    impl Bracketed {
        /// `arity` at `call`, where a read parameter the call does not store is unplaced.
        fn of(
            call: Option<&Column>,
            arity: &CalleeArity,
            places: &mut BTreeMap<(i64, u32), usize>,
        ) -> Self {
            let bits =
                |set: &IdSet<SlotId>| set.iter().fold(0u8, |bits, at| bits | 1 << at.index());
            let read = (arity.stack.iter()).filter(|(_, _, read)| *read);
            let read = read.map(|(offset, width, _)| (*offset, *width));
            let (stored, unstored): (Vec<_>, Vec<_>) = read.partition(|(offset, width)| {
                call.is_none_or(|call| call.home(*offset, *width).is_some())
            });
            let unplaced = arity.unplaced || !unstored.is_empty();
            let stack = stored.into_iter().fold(0u64, |stack, place| {
                let next = places.len();
                stack | 1 << *places.entry(place).or_insert(next)
            });
            Self {
                homes: bits(&arity.homes),
                reads: bits(&arity.reads),
                may: arity.may_read.as_ref().map(bits),
                unplaced,
                stack,
            }
        }

        /// Every field of `self` at or below `high`'s; exactness is not in the order.
        fn below(self, high: Self) -> bool {
            let within = |a: u8, b: u8| a & !b == 0;
            let may = match (self.may, high.may) {
                (_, None) => true,
                (None, Some(_)) => false,
                (Some(a), Some(b)) => within(a, b),
            };
            within(self.homes, high.homes)
                && within(self.reads, high.reads)
                && may
                && (!self.unplaced || high.unplaced)
                && self.stack & !high.stack == 0
        }
    }

    /// An interface of one register parameter, the alone statement `projected` restates.
    fn one_parameter() -> r2source::SourceFunctionInterface {
        let slot = r2source::SourceSlot {
            id: 0,
            class: r2source::convention::SlotClass::Integer,
            basis: r2source::Basis::Decoded,
        };
        r2source::SourceFunctionInterface::new(
            b"alone".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [r2source::SourceAbiParameterSpec::new(
                0,
                register(INTEGER[0], 8),
                slot,
            )],
            r2source::SourceFunctionReturn::Void,
            Vec::<r2source::SourceStackSlotSpec>::new(),
        )
        .expect("an interface")
    }

    /// What a caller reads of `body` settled against `callee`: `interface` restated, then `of`.
    fn projected(
        interface: &r2source::SourceFunctionInterface,
        body: &AritySkeleton,
        callee: &Option<CalleeArity>,
    ) -> CalleeArity {
        let settled = settle(body, &|_| callee.clone());
        let statement = SettledStatement::of(body, &settled).expect("a statement");
        let restated = restated(interface, &statement).expect("restated");
        CalleeArity::of(&restated, 3, &|storage| body.slots_of(storage))
    }

    /// Each three-slot body, and where nothing is kept one storing slot 2 at argument-area
    /// offset 8, which only a read argument-area parameter credits.
    fn bracket_bodies() -> Vec<AritySkeleton> {
        let held = |uses: [SlotUse; 3]| {
            cases3_may().map(move |(may, found, kept)| (held3(&uses, (may, found), kept), kept))
        };
        let mut bodies = Vec::new();
        for (body, kept) in uses3().flat_map(held) {
            if kept == (0, false) {
                let mut stored = body.clone();
                stored.columns[0].stack = Box::new([StackHome {
                    offset: 8,
                    widths: Box::new([8]),
                    feeds: set3(&[2]),
                    loaded: false,
                }]);
                bodies.push(stored);
            }
            bodies.push(body);
        }
        bodies
    }

    /// Every statement over three slots, each also unplaced, reading an argument-area parameter
    /// (exact or a floor) and variadic with a format, as `None` may read any.
    fn bracket_statements() -> Vec<CalleeArity> {
        let mut all = Vec::new();
        // Unplaced or read past, the may-read sets collapse to `None`: each once.
        for statement in statements3_may().into_iter().flat_map(bracket_variants) {
            if !all.contains(&statement) {
                all.push(statement);
            }
        }
        all
    }

    /// `base`, unplaced, reading an argument-area parameter (exact or a floor), and variadic.
    fn bracket_variants(base: CalleeArity) -> Vec<CalleeArity> {
        let mut unplaced = base.clone();
        (unplaced.unplaced, unplaced.may_read) = (true, None);
        let mut stacked = base.clone();
        stacked.stack = Box::new([(8, 8, true)]);
        let mut floor = stacked.clone();
        (floor.exact, floor.may_read) = (false, None);
        let mut variadic = base.clone();
        variadic.may_read = None;
        variadic.tail_bounds = true;
        variadic.format = variadic.reads.iter().next();
        let variadic = (!base.exact && variadic.format.is_some()).then_some(variadic);
        [base, unplaced, stacked, floor]
            .into_iter()
            .chain(variadic)
            .collect()
    }

    #[test]
    fn brackets_hold_every_statement_between_nothing_and_top() {
        // T1's premises (D794): `settle` then restate is monotone in the bracket order, `nothing`
        // and `top` bound every statement, D411's `None` among them, so brackets that agree are exact.
        let statements = bracket_statements();
        let mut places = BTreeMap::new();
        let (mut pairs, mut bounded) = (0usize, 0usize);
        let interface = one_parameter();
        for body in bracket_bodies() {
            let call = Some(&body.columns[0]);
            // Where the call stores no home, a read argument-area parameter is unplaced.
            let stored = !body.columns[0].stack.is_empty();
            let statements = (statements.iter())
                .filter(|s| stored || s.stack.is_empty())
                .collect::<Vec<_>>();
            let top = CalleeArity::top(&body, G);
            let at = |s: &CalleeArity, places: &mut _| Bracketed::of(call, s, places);
            let stated = (statements.iter().map(|s| at(s, &mut places))).collect::<Vec<_>>();
            let highest = at(&top, &mut places);
            assert!(stated.iter().all(|s| s.below(highest)), "{body:?}");
            let mut out = |s: Option<CalleeArity>| {
                Bracketed::of(None, &projected(&interface, &body, &s), &mut places)
            };
            let settled = (statements.iter())
                .map(|s| out(Some((*s).clone())))
                .collect::<Vec<_>>();
            let (low, high) = (out(Some(CalleeArity::nothing(3))), out(Some(top)));
            for (s, o) in
                (statements.iter().map(Some).chain([None])).zip(settled.iter().chain([&out(None)]))
            {
                bounded += 1;
                assert!(low.below(*o) && o.below(high), "{body:?} {s:?}");
            }
            let each = || 0..statements.len();
            let rising = each().flat_map(|i| each().map(move |j| (i, j)));
            for (i, j) in rising.filter(|(i, j)| stated[*i].below(stated[*j])) {
                pairs += 1;
                let (a, b) = (statements[i], statements[j]);
                assert!(settled[i].below(settled[j]), "{body:?} {a:?} {b:?}");
            }
        }
        assert!(pairs > 1_000_000 && bounded > 100_000, "{pairs} {bounded}");
    }
}
