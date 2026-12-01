//! The one arity rule (doc/adr-cold-closure.md, §1): recovery states a body's skeleton, and
//! [`settle`] decides its arity from it and the statements of the bodies it calls.
//!
//! Per section, `count = max(c0, j + 1 for each entry slot j that a slot a callee surely reads
//! carries)`, monotone in the callees' statements; exact where no pin stands and no slot past the
//! count may be handed a call its callee's statement leaves unbounded. Pure and total, no cap.

use std::collections::BTreeMap;
use std::ops::Range;

use r2source::{SourceArityFloor, SourceFloorCause, SourceUnprovenCall};

use crate::CallSiteId;
use crate::body_boundary::{Section, SlotId, SlotUse};
use crate::dense::{DenseId, IdSet};
use crate::recover_interface::{RecoveredStackParameter, StackSlotRead};
use crate::site_boundary::ByteMask;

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
    /// The slots whose entry value may arrive: unseen there, or no value the body wrote (D37).
    pub may: IdSet<SlotId>,
    /// A body call's slots in which a callee finds a value: no merge hides it from the count.
    pub found: IdSet<SlotId>,
    /// A body call's integer slots the convention's count reads off the registers before it: a
    /// value the body wrote, no merge with the arrival nor an earlier call's clobber (W7).
    pub written: IdSet<SlotId>,
    /// A body call's slots, each with the entry slots the value found there carries.
    pub feeds: Box<[IdSet<SlotId>]>,
    /// A body call's argument-area slots stored before it, by offset at the call, with the widths
    /// stored: a stack home is found only at its offset and width.
    pub stack: Box<[(i64, Box<[u32]>)]>,
    /// Each stored slot's feeds, as `feeds` (parallel to `stack`).
    pub stack_feeds: Box<[IdSet<SlotId>]>,
    /// A body call's integer slots holding a printf literal with no floating operand, each with the
    /// operands it consumes: a variadic callee's tail where its format parameter sits there.
    pub formats: Box<[(SlotId, usize)]>,
    /// A body call's integer slots holding a constant: a counted tail's bound where its count
    /// parameter sits there.
    pub constants: Box<[(SlotId, u64)]>,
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
    /// The slots whose entry value is read past merges (gcc's `mov rbp, rsi`): each may reach every call.
    pub kept: IdSet<SlotId>,
    pub columns: Box<[Column]>,
    /// The named slots below a variadic save area, which proves the tail and probes no slot.
    pub save_area: Option<usize>,
    /// The floor causes no slot position decides: an unseen transfer, a supervisor entry, an area
    /// read past the budget or one whose address escapes.
    pub pins: Box<[SourceFloorCause]>,
    /// The argument area, `None` where the exits do not agree on where it is.
    pub area: Option<AreaSkeleton>,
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
}

impl CalleeArity {
    /// What `interface` states of its own arity, each register parameter at the slot `placed` puts
    /// its register in among the caller's `slots`. `O(parameters)` calls of `placed`.
    pub fn of(
        interface: &r2source::SourceFunctionInterface,
        slots: usize,
        placed: &dyn Fn(crate::CanonicalStorageId) -> Option<usize>,
    ) -> Self {
        let mut arity = Self {
            exact: interface.bounds_call_reads(),
            tail_bounds: interface.is_variadic() && interface.bounds_all_but_a_tail(),
            reads: IdSet::new(slots),
            homes: IdSet::new(slots),
            stack: Box::default(),
            format: None,
            tail_count: None,
            unplaced: false,
        };
        let counted = (interface.tail_count()).filter(|_| interface.is_variadic());
        let format = (interface.is_variadic())
            .then(|| interface.format_parameter().map(|fact| fact.value))
            .flatten();
        let mut stack = Vec::new();
        for parameter in interface.parameters() {
            let home = interface.at_call_site(parameter.location());
            if let Some(r2source::SourceParameterLocation::Stack {
                offset, size_bytes, ..
            }) = home
            {
                stack.push((offset, size_bytes, !parameter.is_hole()));
                continue;
            }
            match (parameter.register_storage()).and_then(placed) {
                Some(at) => {
                    if format == Some(parameter.index()) {
                        arity.format = Some(SlotId::from_index(at));
                    }
                    if let Some(count) =
                        counted.filter(|count| count.parameter_index == parameter.index())
                    {
                        arity.tail_count = Some((SlotId::from_index(at), count));
                    }
                    arity.homes.insert(SlotId::from_index(at));
                    if !parameter.is_hole() {
                        arity.reads.insert(SlotId::from_index(at));
                    }
                }
                None => arity.unplaced = true,
            }
        }
        arity.stack = stack.into_boxed_slice();
        arity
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
        }
    }

    /// What `settled` states of `skeleton`'s body to a call of it: its parameters, those it reads,
    /// exact where its floor reads nothing past them and the argument area holds no parameter.
    fn settled(skeleton: &AritySkeleton, settled: &Settled) -> Self {
        let mut arity = Self::nothing(settled.uses.len());
        for ((_, range), count) in skeleton.sections.iter().zip(&settled.counts) {
            for at in range.start..range.start + count {
                arity.homes.insert(SlotId::from_index(at));
                if settled.uses[at].proves() {
                    arity.reads.insert(SlotId::from_index(at));
                }
            }
        }
        let stacked = settled.full && (settled.area.iter()).any(|area| !area.slots.is_empty());
        arity.exact =
            !stacked && !(settled.floor.as_ref()).is_some_and(SourceArityFloor::reads_past);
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

/// The arity `skeleton` settles to when each body it calls states what `statement_of` returns
/// (`None`: no statement), a call to the body itself reading what it settles to. Pure and total;
/// `O(calls × R² + callees log callees)` for R register slots, the square the entry slots each read
/// slot carries, once per round of the self call's fixpoint.
pub fn settle(
    skeleton: &AritySkeleton,
    statement_of: &dyn Fn(u64) -> Option<CalleeArity>,
) -> Settled {
    let entry = skeleton.entry;
    let recurses = (skeleton.columns.iter()).any(|column| column.callee == Callee::Body(entry));
    if !recurses {
        return settle_against(skeleton, statement_of);
    }
    // The self call reads the iterate, from an exact statement of nothing: the counts only rise
    // (credited reads only grow, at most R) and at equal counts exactness falls at most once, so
    // this ends within 2(R + 1) rounds at the least counts and the greatest exactness.
    let mut own = CalleeArity::nothing(skeleton.uses.len());
    loop {
        let settled = settle_against(skeleton, &|callee| match callee == entry {
            true => Some(own.clone()),
            false => statement_of(callee),
        });
        let next = CalleeArity::settled(skeleton, &settled);
        if next == own {
            return settled;
        }
        own = next;
    }
}

/// `settle` with every body's statement, its own among them, read from `statement_of`.
fn settle_against(
    skeleton: &AritySkeleton,
    statement_of: &dyn Fn(u64) -> Option<CalleeArity>,
) -> Settled {
    let statements = (skeleton.columns.iter())
        .filter_map(|column| match column.callee {
            Callee::Body(entry) => Some(entry),
            Callee::Fixed(_) => None,
        })
        .map(|entry| (entry, statement_of(entry)))
        .collect::<BTreeMap<_, _>>();
    let stated = |entry: u64| statements.get(&entry).and_then(Option::as_ref);
    let mut uses = skeleton.uses.to_vec();
    // The argument-area feeds a callee surely reads, and those a call of unproven arity is handed.
    let (mut credited, mut handed) = (
        std::collections::BTreeSet::new(),
        std::collections::BTreeSet::new(),
    );
    let integer = (skeleton.sections.iter())
        .find(|(section, _)| matches!(section, Section::Integer | Section::Shared))
        .map(|(_, range)| range.clone())
        .unwrap_or_default();
    // Each call's reason to read past what it lists, once.
    let unproven = (skeleton.columns.iter())
        .map(|column| unproven(column, stated, integer.clone()))
        .collect::<Vec<_>>();
    // A slot a callee surely reads carries each entry slot its value does: those are read (rule 1).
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
            .filter_map(|(offset, width, _)| {
                let at = (column.stack.iter())
                    .position(|(at, widths)| at == offset && widths.contains(width))?;
                column.stack_feeds.get(at)
            });
        let registers = reads
            .iter()
            .filter_map(|read| column.feeds.get(read.index()));
        for feeds in registers.chain(stacked) {
            for fed in feeds.iter().map(DenseId::index) {
                match uses.get(fed) {
                    Some(used) if !used.proves() => {
                        uses[fed] = SlotUse::HandedOn {
                            bytes: low_bytes(skeleton.widths[fed]),
                            to: Box::new([column.call]),
                        };
                    }
                    Some(_) => {}
                    None => _ = credited.insert(fed - uses.len()),
                }
            }
        }
    }
    // What a call of unproven arity is handed of the argument area, any slot it finds a value in.
    for (column, call) in skeleton.columns.iter().zip(&unproven) {
        if call.is_some() {
            let fed = column.feeds.iter().chain(&column.stack_feeds);
            for fed in fed.flat_map(IdSet::iter).map(DenseId::index) {
                if let Some(area) = fed.checked_sub(uses.len()) {
                    handed.insert(area);
                }
            }
        }
    }
    // Each slot's calls of unproven arity it may be handed, sorted, and whether one is a walked
    // body's: all where the body keeps a read of it. `O(calls × R)`, then a sort per slot.
    let mut reached = vec![Vec::new(); uses.len()];
    let mut to_a_body = vec![false; uses.len()];
    for (column, call) in skeleton.columns.iter().zip(&unproven) {
        let Some(call) = call else {
            continue;
        };
        for (at, calls) in reached.iter_mut().enumerate() {
            let slot = SlotId::from_index(at);
            if skeleton.kept.contains(slot) || column.may.contains(slot) {
                calls.push(*call);
                to_a_body[at] |= matches!(column.callee, Callee::Body(_));
            }
        }
    }
    for calls in &mut reached {
        calls.sort_unstable();
        calls.dedup();
    }
    let named = skeleton.save_area.unwrap_or(0);
    let mut counts = Vec::with_capacity(skeleton.sections.len());
    // A call that does not hand its callee a parameter outside the register slots (one it reads
    // of the argument area, or one no slot places) is a pin: no slot's reach covers it.
    let mut causes = (skeleton.columns.iter().zip(&unproven))
        .filter_map(|(column, call)| {
            let Callee::Body(entry) = column.callee else {
                return None;
            };
            let statement = stated(entry)?;
            let unstored = |(offset, width, read): &(i64, u32, bool)| {
                *read
                    && !(column.stack.iter())
                        .any(|(at, widths)| at == offset && widths.contains(width))
            };
            let unreached = statement.unplaced || statement.stack.iter().any(unstored);
            unreached
                .then_some((*call)?)
                .map(SourceFloorCause::HandedOn)
        })
        .collect::<Vec<_>>();
    for (section, range) in &skeleton.sections {
        let (count, _) = crate::body_boundary::section_rule(&uses[range.clone()]);
        // A float section nothing reads names no cause and probes no slot; a variadic one's tail
        // past its named slots is the save area's.
        let named_any = *section != Section::Float || count > 0;
        let probed = named_any && skeleton.save_area.is_none();
        // Why a slot past the count may still be read: a home no walked call may be handed (that
        // call names it below), or a cause the body states.
        if named_any {
            let past = (range.start + count..range.end).filter_map(|at| match &uses[at] {
                SlotUse::Homed { .. } if !(probed && to_a_body[at]) => {
                    Some(SourceFloorCause::Homed)
                }
                SlotUse::Unknown(cause) => Some(*cause),
                _ => None,
            });
            causes.extend(past);
        }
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
                *used = SlotUse::Unknown(SourceFloorCause::HandedOn(*first));
            }
        }
        // Every slot past the count names each call of unproven arity it may be handed (D37):
        // exact only where none is.
        if probed {
            for at in range.start + count..range.end {
                if let Some(first) = reached[at].first() {
                    uses[at] = SlotUse::Unknown(SourceFloorCause::HandedOn(*first));
                }
                causes.extend(reached[at].iter().copied().map(SourceFloorCause::HandedOn));
            }
        }
        counts.push(count);
    }
    let full = uses.is_empty()
        || (skeleton.sections.iter().zip(&counts))
            .any(|((_, range), count)| !range.is_empty() && *count == range.len());
    let area = (skeleton.area.as_ref()).map(|area| settled_area(area, (&credited, &handed)));
    // Past the registers, a read of the argument area, or an area no exit places, is a floor.
    let read = match (skeleton.save_area.is_none(), full, &area) {
        (true, true, None) => Some(SourceFloorCause::ArgumentAreaUnplaced),
        (true, false, Some(area)) if !area.slots.is_empty() => {
            Some(SourceFloorCause::ArgumentAreaRead)
        }
        (true, _, Some(area)) if area.unknown => Some(SourceFloorCause::ArgumentAreaRead),
        _ => None,
    };
    let past_budget = (area.as_ref())
        .filter(|area| area.past_budget)
        .map(|_| SourceFloorCause::ArgumentAreaPastBudget);
    causes.extend(skeleton.pins.iter().copied().chain(read).chain(past_budget));
    Settled {
        counts: counts.into_boxed_slice(),
        uses: uses.into_boxed_slice(),
        full,
        area,
        floor: SourceArityFloor::of(causes),
    }
}

/// The area as the body reads it on its own and as each callee whose statement `credited` names
/// reads it; a read only `handed` to a call of unproven arity may be read (D434), and one no call
/// is handed is no read. `O(reads log reads + HOLE_BUDGET)`.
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
    let stored = |(offset, width, _): &(i64, u32, bool)| {
        (column.stack.iter()).any(|(at, widths)| at == offset && widths.contains(width))
    };
    let found = !statement.unplaced
        && (statement.homes.iter()).all(|home| column.found.contains(home))
        && statement.stack.iter().all(stored);
    match (found, statement.exact) {
        (true, _) => None,
        (false, true) => Some(SourceUnprovenCall::Stated(entry)),
        (false, false) => Some(SourceUnprovenCall::Floor(entry)),
    }
}

/// The integer slots a variadic `statement`'s tail takes at `column`'s call where the call fixes
/// its count: a printf literal at its format parameter, or a constant at its count parameter;
/// from the slot past its last integer home. `None` where the call fixes none.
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

/// The low `bytes` bytes of a register, one bit each.
fn low_bytes(bytes: u32) -> ByteMask {
    ByteMask(match bytes {
        0 => 0,
        128.. => u128::MAX,
        bytes => (1u128 << bytes) - 1,
    })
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

    /// Two integer slots then two float ones; `uses` the body's own, no call, no pin.
    fn skeleton(uses: [SlotUse; 4]) -> AritySkeleton {
        AritySkeleton {
            entry: F,
            sections: Box::new([(Section::Integer, 0..2), (Section::Float, 2..4)]),
            uses: Box::new(uses),
            widths: Box::new([8, 8, 16, 16]),
            kept: IdSet::new(4),
            columns: Box::default(),
            save_area: None,
            pins: Box::default(),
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
            may: set(untouched),
            found: set(&[0, 1, 2, 3]),
            written: IdSet::new(4),
            feeds: (0..4)
                .map(|at| set(&[at][..usize::from(untouched.contains(&at))]))
                .collect(),
            stack: Box::new([(0, Box::new([8]))]),
            stack_feeds: Box::new([IdSet::new(4)]),
            formats: Box::default(),
            constants: Box::default(),
        }
    }

    /// A statement taking `homes`, reading every one but the holes, exact or a floor.
    fn stated(homes: &[usize], holes: &[usize], exact: bool) -> CalleeArity {
        let reads = (homes.iter().copied()).filter(|at| !holes.contains(at));
        CalleeArity {
            exact,
            reads: set(&reads.collect::<Vec<_>>()),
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
        let mut body = skeleton([read(), SlotUse::Unread, SlotUse::Unread, SlotUse::Unread]);
        let mut column = call(Callee::Body(G), &[1]);
        column.found = set(&[1]);
        body.columns = Box::new([column]);
        let settled = settle(&body, &|_| Some(stated(&[0, 2], &[], true)));
        let pinned = SourceFloorCause::HandedOn(SourceUnprovenCall::Stated(G));
        assert_eq!(
            (&*settled.counts, causes(&settled)),
            (&[1, 0][..], vec![pinned])
        );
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
    fn the_float_section_names_no_cause_until_it_holds_a_parameter() {
        let mut body = skeleton([read(), read(), SlotUse::Unread, SlotUse::Unread]);
        body.columns = Box::new([call(Callee::Body(G), &[2, 3])]);
        assert_eq!(settle(&body, &none).floor, None);
        // A float the callee reads raises the section; the next float slot is then the probe.
        let settled = settle(&body, &|_| Some(stated(&[2], &[], false)));
        assert_eq!(&*settled.counts, &[2, 1]);
        let floored = SourceFloorCause::HandedOn(SourceUnprovenCall::Floor(G));
        assert_eq!(causes(&settled), [floored]);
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
                // An exact callee proves unread every slot past its count, and a full integer section
                // beside a float one nothing reads leaves no slot to probe.
                assert_eq!(
                    settled.floor.is_none(),
                    exact || count == 2,
                    "{count} {exact}"
                );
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
        assert_eq!(low_bytes(16), ByteMask(0xffff));
    }

    #[test]
    fn a_float_section_with_a_parameter_keeps_the_causes_past_it() {
        let homed = SlotUse::Homed {
            loaded: false,
            escapes: false,
        };
        let mut body = skeleton([read(), read(), SlotUse::Unread, homed.clone()]);
        assert_eq!(settle(&body, &none).floor, None);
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
        let placed = |storage: crate::CanonicalStorageId| slots.iter().position(|s| *s == storage);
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
        let read = interface.clone().with_arity_floor(read);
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
        let stacked = r2source::SourceFunctionInterface::new(
            b"stacked".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [
                r2source::SourceAbiParameterSpec::on_stack(
                    0,
                    8,
                    8,
                    r2source::SourceSlot {
                        id: 0,
                        class: SlotClass::Integer,
                        basis: r2source::Basis::Decoded,
                    },
                ),
                r2source::SourceAbiParameterSpec::on_stack(
                    1,
                    16,
                    8,
                    r2source::SourceSlot {
                        id: 1,
                        class: SlotClass::Integer,
                        basis: r2source::Basis::Convention,
                    },
                ),
            ],
            r2source::SourceFunctionReturn::Void,
            Vec::<r2source::SourceStackSlotSpec>::new(),
        )
        .expect("an interface");
        let stack = CalleeArity::of(&stacked, slots.len(), &placed).stack;
        assert_eq!(
            stack.iter().map(|(_, _, read)| *read).collect::<Vec<_>>(),
            [true, false]
        );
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

    /// One integer section of three slots, `uses` the body's own, and one call to `G` at which the
    /// entry slots `may` arrive as they entered, a value is found in `found`, and `written` hold
    /// what the body wrote; each found slot carries itself where it arrives untouched.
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
            kept: IdSet::new(3),
            columns: Box::new([Column {
                call: CallSiteId(0),
                callee: Callee::Body(G),
                may: set3(may),
                found: set3(found),
                written: set3(written),
                feeds: (0..3)
                    .map(|at| match may.contains(&at) && found.contains(&at) {
                        true => set3(&[at]),
                        false => IdSet::new(3),
                    })
                    .collect(),
                stack: Box::default(),
                stack_feeds: Box::default(),
                formats: Box::default(),
                constants: Box::default(),
            }]),
            save_area: None,
            pins: Box::default(),
            area: Some(area(&[])),
        }
    }

    /// A statement over three slots: `homes`, the holes among them, exact or a floor.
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
        };
        for at in homes {
            arity.homes.insert(SlotId::from_index(*at));
            if !holes.contains(at) {
                arity.reads.insert(SlotId::from_index(*at));
            }
        }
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
        // `uses = [Unread, Homed, Unread]` with `rsi` arriving at `g`: `g` exact of none leaves the
        // home; `g` a floor of none names itself; `g` exact with a home the call does not hold pins.
        let homed = SlotUse::Homed {
            loaded: false,
            escapes: false,
        };
        let body = three([SlotUse::Unread, homed, SlotUse::Unread], (&[1], &[1], &[]));
        let exact = settle(&body, &|_| Some(stated3(&[], &[], true)));
        assert_eq!(causes(&exact), [SourceFloorCause::Homed]);
        let floor = settle(&body, &|_| Some(stated3(&[], &[], false)));
        let floored = SourceFloorCause::HandedOn(SourceUnprovenCall::Floor(G));
        assert_eq!(causes(&floor), [floored]);
        let pinned = settle(&body, &|_| Some(stated3(&[0], &[0], true)));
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

    /// Both integer slots read, and an argument-area read at slot 0 the body holds as `held`, fed
    /// (feed 4, past the four register slots) to `g`'s second register slot or its first stack
    /// home.
    fn handed_area(held: AreaHeld, in_stack: bool) -> AritySkeleton {
        let mut body = skeleton([read(), read(), SlotUse::Unread, SlotUse::Unread]);
        body.area = Some(area(&[AreaSlotRead {
            slot: 0,
            end: 8,
            held,
            fed: Some(0),
        }]));
        let mut column = call(Callee::Body(G), &[]);
        let mut fed = IdSet::new(5);
        fed.insert(SlotId(4));
        match in_stack {
            true => column.stack_feeds[0] = fed,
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
        let mut body = skeleton([read(), read(), SlotUse::Unread, SlotUse::Unread]);
        body.columns = Box::new([call(Callee::Body(G), &[])]);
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
        let subsets = |of: u8| (0..8u8).filter(move |bits| bits & !of == 0);
        let slots = |bits: u8| (0..3).filter(|at| bits >> at & 1 == 1).collect::<Vec<_>>();
        let mut all = Vec::new();
        for homes in 0..8u8 {
            for holes in subsets(homes) {
                for exact in [true, false] {
                    all.push(stated3(&slots(homes), &slots(holes), exact));
                }
            }
        }
        all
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
        let slots = |bits: u8| (0..3).filter(|at| bits >> at & 1 == 1).collect::<Vec<_>>();
        let homed = SlotUse::Homed {
            loaded: false,
            escapes: false,
        };
        let kinds = [SlotUse::Unread, homed, read()];
        let mut checked = 0usize;
        for code in 0..27 {
            let uses: [SlotUse; 3] =
                std::array::from_fn(|at| kinds[code / 3usize.pow(at as u32) % 3].clone());
            for (may, found, written) in (0..8u8).flat_map(|may| {
                (0..8u8)
                    .flat_map(move |found| [0u8, 0b011].map(move |written| (may, found, written)))
            }) {
                for kept in [0u8, 0b010] {
                    let mut body =
                        three(uses.clone(), (&slots(may), &slots(found), &slots(written)));
                    for at in slots(kept) {
                        body.kept.insert(SlotId::from_index(at));
                    }
                    let settled = statements
                        .iter()
                        .map(|statement| settle(&body, &|_| Some(statement.clone())))
                        .collect::<Vec<_>>();
                    for (s, low) in statements.iter().zip(&settled) {
                        for (risen, high) in statements.iter().zip(&settled) {
                            if !rises(s, risen) {
                                continue;
                            }
                            checked += 1;
                            assert!(high.counts[0] >= low.counts[0], "{body:?} {s:?} {risen:?}");
                            if high.counts == low.counts {
                                assert!(
                                    high.floor.is_some() || low.floor.is_none(),
                                    "{body:?} {s:?} {risen:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
        assert!(checked > 1_000_000);
    }
}
