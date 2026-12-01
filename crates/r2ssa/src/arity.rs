//! The one arity rule (doc/adr-cold-closure.md, §1): recovery states a body's skeleton, and
//! [`settle`] decides its arity from it and the statements of the bodies it calls.
//!
//! Per section, `count = max(c0, j + 1 for each entry slot j that a slot a callee surely reads
//! carries)`, monotone in the callees' counts; the arity is exact where no pin stands and no slot past
//! the count reaches a call that may read it. `settle` is pure and total, `O(calls × R)`.

use std::collections::BTreeMap;
use std::ops::Range;

use r2source::{SourceArityFloor, SourceFloorCause, SourceUnprovenCall};

use crate::CallSiteId;
use crate::body_boundary::{Section, SlotId, SlotUse};
use crate::dense::{DenseId, IdSet};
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
    /// A body call's integer slots holding a printf literal with no floating operand, each with the
    /// operands it consumes: a variadic callee's tail where its format parameter sits there.
    pub formats: Box<[(SlotId, usize)]>,
}

/// The argument area as the body reads it (rule 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AreaRead {
    /// Some slot of the area is read.
    pub slots: bool,
    /// A read crosses two slots, or has no proven place.
    pub unknown: bool,
}

/// What one body states toward its arity before any callee's statement is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AritySkeleton {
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
    pub area: Option<AreaRead>,
}

/// What `settle` reads of one callee's statement, in its caller's slot order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalleeArity {
    /// The statement bounds what a call reads: no floor that reads past it, no variadic tail.
    pub exact: bool,
    /// The slots the callee surely reads: its register parameters that are no holes.
    pub reads: IdSet<SlotId>,
    /// The slots its register parameters take, holes included: an exact statement bounds a call
    /// only where a value is found in each.
    pub homes: IdSet<SlotId>,
    /// Its argument-area parameters, by offset at the call and width.
    pub stack: Box<[(i64, u32)]>,
    /// The slot of the format parameter a variadic statement names, its tail's count read there.
    pub format: Option<SlotId>,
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
            exact: !interface.is_variadic()
                && interface
                    .arity_floor()
                    .is_none_or(|floor| !floor.reads_past()),
            reads: IdSet::new(slots),
            homes: IdSet::new(slots),
            stack: Box::default(),
            format: None,
            unplaced: false,
        };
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
                stack.push((offset, size_bytes));
                continue;
            }
            match (parameter.register_storage()).and_then(placed) {
                Some(at) => {
                    if format == Some(parameter.index()) {
                        arity.format = Some(SlotId::from_index(at));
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
    pub floor: Option<SourceArityFloor>,
}

/// The arity `skeleton` settles to when each body it calls states what `statement_of` returns
/// (`None`: no statement). Pure and total; `O(calls × R + callees)` for R register slots.
pub fn settle(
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
    let unproven = |column: &Column| unproven(column, stated);
    let mut uses = skeleton.uses.to_vec();
    // The integer slots from position `from` on that a call reads off the registers written
    // before it: what a callee reads past the count it states, or all it reads stating none.
    let integer = (skeleton.sections.iter())
        .find(|(section, _)| matches!(section, Section::Integer | Section::Shared))
        .map(|(_, range)| range.clone())
        .unwrap_or_default();
    let listed = |column: &Column, from: usize| {
        let past = from.max(integer.start)..integer.end;
        past.take_while(|at| column.written.contains(SlotId::from_index(*at)))
            .map(SlotId::from_index)
            .collect::<Vec<_>>()
    };
    // A slot a call reads carries each entry slot its value does: those are read (rule 1). An
    // exact statement whose homes the call does not all hold states nothing of this call.
    for column in &skeleton.columns {
        let Callee::Body(entry) = column.callee else {
            continue;
        };
        let reads = match stated(entry) {
            None => listed(column, integer.start),
            Some(statement) if statement.exact => match unproven(column) {
                Some(_) => continue,
                None => statement.reads.iter().collect(),
            },
            Some(statement) => {
                let homes = statement.homes.iter().map(DenseId::index);
                let past = (homes.filter(|at| integer.contains(at)))
                    .map(|at| at + 1)
                    .max()
                    .unwrap_or(integer.start);
                let mut reads = statement.reads.iter().collect::<Vec<_>>();
                reads.extend(listed(column, past));
                // A literal at the format parameter states the tail: the slots past the homes.
                let tail = (statement.format)
                    .and_then(|at| column.formats.iter().find(|(held, _)| *held == at))
                    .map_or(0, |(_, count)| *count);
                reads.extend((past..integer.end).take(tail).map(SlotId::from_index));
                reads
            }
        };
        for read in reads {
            let Some(feeds) = column.feeds.get(read.index()) else {
                continue;
            };
            for fed in feeds.iter().map(DenseId::index) {
                if !uses[fed].proves() {
                    uses[fed] = SlotUse::HandedOn {
                        bytes: low_bytes(skeleton.widths[fed]),
                        to: Box::new([column.call]),
                    };
                }
            }
        }
    }
    // The calls of unproven arity a slot may be handed, sorted: all where the body keeps a read of it.
    let reached = |at: usize| {
        let kept = skeleton.kept.contains(SlotId::from_index(at));
        let reaching = (skeleton.columns.iter())
            .filter(|column| kept || column.may.contains(SlotId::from_index(at)));
        let mut calls = reaching.filter_map(unproven).collect::<Vec<_>>();
        calls.sort_unstable();
        calls.dedup();
        calls
    };
    // A slot a walked body's call of unproven arity may be handed is that call's, no home only.
    let handed_to_a_body = |at: usize| {
        let kept = skeleton.kept.contains(SlotId::from_index(at));
        (skeleton.columns.iter()).any(|column| {
            matches!(column.callee, Callee::Body(_))
                && (kept || column.may.contains(SlotId::from_index(at)))
                && unproven(column).is_some()
        })
    };
    let named = skeleton.save_area.unwrap_or(0);
    let mut counts = Vec::with_capacity(skeleton.sections.len());
    let mut causes = Vec::new();
    for (section, range) in &skeleton.sections {
        let (count, _) = crate::body_boundary::section_rule(&uses[range.clone()]);
        // Why a slot past the count may still be read; the probe below names the calls it reaches.
        let past = (range.start + count..range.end).filter_map(|at| match &uses[at] {
            SlotUse::Homed { .. } if !handed_to_a_body(at) => Some(SourceFloorCause::Homed),
            SlotUse::Unknown(cause) if !matches!(cause, SourceFloorCause::HandedOn(_)) => {
                Some(*cause)
            }
            _ => None,
        });
        let mut past = past.collect::<Vec<_>>();
        if *section == Section::Float && count == 0 {
            past.clear();
        }
        let count = match section {
            Section::Float => count,
            _ => count.max(named.min(range.len())),
        };
        causes.extend(past);
        // A hole a call of unproven arity may be handed is a parameter the caller must pass.
        let parameters = uses[range.start..range.start + count].iter_mut();
        for (at, used) in (range.start..).zip(parameters) {
            if matches!(used, SlotUse::Unread | SlotUse::Homed { .. })
                && let Some(first) = reached(at).first()
            {
                *used = SlotUse::Unknown(SourceFloorCause::HandedOn(*first));
            }
        }
        let probed = *section != Section::Float || count > 0;
        if probed && count < range.len() && skeleton.save_area.is_none() {
            let at = range.start + count;
            let calls = reached(at);
            if let Some(first) = calls.first() {
                uses[at] = SlotUse::Unknown(SourceFloorCause::HandedOn(*first));
            }
            causes.extend(calls.into_iter().map(SourceFloorCause::HandedOn));
        }
        counts.push(count);
    }
    let full = uses.is_empty()
        || (skeleton.sections.iter().zip(&counts))
            .any(|((_, range), count)| !range.is_empty() && *count == range.len());
    // Past the registers, a read of the argument area, or an area no exit places, is a floor.
    let area = match (skeleton.save_area.is_none(), full, skeleton.area) {
        (true, true, None) => Some(SourceFloorCause::ArgumentAreaUnplaced),
        (true, false, Some(area)) if area.slots => Some(SourceFloorCause::ArgumentAreaRead),
        (true, _, Some(area)) if area.unknown => Some(SourceFloorCause::ArgumentAreaRead),
        _ => None,
    };
    causes.extend(skeleton.pins.iter().copied().chain(area));
    Settled {
        counts: counts.into_boxed_slice(),
        uses: uses.into_boxed_slice(),
        full,
        floor: SourceArityFloor::of(causes),
    }
}

/// Why `column`'s call may read past what it lists, `None` where its callee's statement bounds it:
/// a body stating nothing, a floor, or an exact statement whose homes it does not find (D37).
fn unproven<'s>(
    column: &Column,
    stated: impl Fn(u64) -> Option<&'s CalleeArity>,
) -> Option<SourceUnprovenCall> {
    let entry = match column.callee {
        Callee::Fixed(call) => return Some(call),
        Callee::Body(entry) => entry,
    };
    let Some(statement) = stated(entry) else {
        return Some(SourceUnprovenCall::Unstated(entry));
    };
    if !statement.exact {
        return Some(SourceUnprovenCall::Floor(entry));
    }
    let stored = |(offset, width): &(i64, u32)| {
        (column.stack.iter()).any(|(at, widths)| at == offset && widths.contains(width))
    };
    let found = !statement.unplaced
        && (statement.homes.iter()).all(|home| column.found.contains(home))
        && statement.stack.iter().all(stored);
    (!found).then_some(SourceUnprovenCall::Stated(entry))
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
            sections: Box::new([(Section::Integer, 0..2), (Section::Float, 2..4)]),
            uses: Box::new(uses),
            widths: Box::new([8, 8, 16, 16]),
            kept: IdSet::new(4),
            columns: Box::default(),
            save_area: None,
            pins: Box::default(),
            area: Some(AreaRead {
                slots: false,
                unknown: false,
            }),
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
            formats: Box::default(),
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
        stacked.stack = Box::new([(0, 8)]);
        let bounded = stacked.clone();
        let column = &mut body.columns[0];
        column.found = set(&[0, 1, 2, 3]);
        assert_eq!(settle(&body, &move |_| Some(bounded.clone())).floor, None);
        stacked.stack = Box::new([(0, 4)]);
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
        body.area = Some(AreaRead {
            slots: true,
            unknown: false,
        });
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
    fn a_floor_callee_reads_the_registers_written_past_its_homes() {
        // `mov rsi, rbx; call g` with `g` a floor of one: `rsi` was written past its home and
        // carries the body's first slot (a variadic callee's tail reads the same way).
        let mut body = skeleton(unread());
        let mut column = call(Callee::Body(G), &[]);
        column.written = set(&[1]);
        column.feeds[1] = set(&[0]);
        body.columns = Box::new([column]);
        let floor = |_: u64| Some(stated(&[0], &[], false));
        let settled = settle(&body, &floor);
        assert_eq!(&*settled.counts, &[1, 0]);
        // An exact callee of one reads no slot past its own.
        let exact = |_: u64| Some(stated(&[0], &[], true));
        assert_eq!(&*settle(&body, &exact).counts, &[0, 0]);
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
        let settled = settle(&body, &|_| Some(stated(&[0, 1], &[], true)));
        let handed = SlotUse::HandedOn {
            bytes: ByteMask(0xff),
            to: Box::new([CallSiteId(0)]),
        };
        assert_eq!(settled.uses[1], handed);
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
        body.area = Some(AreaRead {
            slots: false,
            unknown: true,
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
        let read = interface.with_arity_floor(read);
        assert!(!CalleeArity::of(&read, slots.len(), &placed).exact);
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
    fn only_the_probe_names_a_call_and_causes_start_at_each_sections_count() {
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
        // A slot past the probe handed to a call no probe reaches names no cause of its own.
        let settled = settle(&body, &none);
        assert_eq!(&*settled.counts, &[0, 3]);
        assert_eq!(causes(&settled), [SourceFloorCause::Homed]);
        body.uses[1] = SlotUse::Unknown(SourceFloorCause::RegisterRead);
        let causes_now = causes(&settle(&body, &none));
        let expected = [SourceFloorCause::RegisterRead, SourceFloorCause::Homed];
        assert_eq!(causes_now, expected);
    }
}
