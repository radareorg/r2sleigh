//! The frame's one escape walk, default deny, before slot promotion (doc/adr-frame-model.md,
//! "Escape spans"; doc/adr-callee-builds.md, "D365 as built"): `O(rounds x 65 x (V + E))`.

use std::collections::{BTreeMap, BTreeSet};

use crate::arena::OpId;
use crate::call_reads::StackArea;
use crate::control::SsaWorkControl;
use crate::dense::{Csr, DenseId, IdMap, IdSet, IdVec, Node};
use crate::frame_address::Definitions;
use crate::function::SSAFunction;
use crate::machine_context::SourceMachineContext;
use crate::op::SSAOp;
use crate::value_table::VarId;

mod slots;

/// How far an address may move from where it points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Extent {
    /// Only upward: a non-negative index, or a callee proven to reach only upward.
    Upward,
    /// Either way.
    Either,
    /// Computed from the address by more than offset arithmetic (a mask, a mix, a merge that moves
    /// again): the seal keeps it in its object; promotion and the canary place it nowhere.
    Derived,
}

/// An entry offset an address points at, and which way it may move from there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct FramePoint {
    pub at: i64,
    pub extent: Extent,
}

/// Where an access the walk does not take as one exact load or store points.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Origin {
    Points(Vec<FramePoint>),
    /// A frame address no offset places.
    Unplaced,
}

/// An access through a frame address no exact load or store of one place states: it stays in
/// memory, and the seal asks the object model whether it lands in a frame object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpaqueAccess {
    pub(crate) op: OpId,
    pub(crate) origin: Origin,
    /// Whether it may write: only a load is known not to.
    pub(crate) writes: bool,
}

impl OpaqueAccess {
    /// One operation's two accesses as one: every point either names, writing where either may.
    fn join(&self, other: &Self) -> Self {
        let origin = match (&self.origin, &other.origin) {
            (Origin::Points(mine), Origin::Points(theirs)) => {
                let points = mine.iter().chain(theirs).copied().collect::<BTreeSet<_>>();
                Origin::Points(points.into_iter().collect())
            }
            _ => Origin::Unplaced,
        };
        Self {
            op: self.op,
            origin,
            writes: self.writes || other.writes,
        }
    }
}

/// Two rounds' opaque accesses, each by operation order, joined per operation. O(n + m).
fn merged_opaque(mine: Vec<OpaqueAccess>, theirs: Vec<OpaqueAccess>) -> Vec<OpaqueAccess> {
    let mut out: Vec<OpaqueAccess> = Vec::with_capacity(mine.len().max(theirs.len()));
    let mut all = mine.into_iter().chain(theirs).collect::<Vec<_>>();
    all.sort_by_key(|access| access.op);
    for access in all {
        match out.last_mut() {
            Some(last) if last.op == access.op => *last = last.join(&access),
            _ => out.push(access),
        }
    }
    out
}

/// What the frame's addresses do, by entry offset (D290). `None` on a function means `whole`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FramePoints {
    /// An address no offset places leaves the function.
    pub(crate) whole: bool,
    /// `whole`, an unplaced opaque access or a derived point: no place is fixed. It only turns on
    /// as the walk adds them (D397).
    pub(crate) unplaced: bool,
    /// The addresses that leave the function.
    pub(crate) escaped: BTreeSet<FramePoint>,
    /// Accesses no exact load or store states, in operation order.
    pub(crate) opaque: Vec<OpaqueAccess>,
    /// Places holding an address a call reads as a stack argument: the store stays.
    pub(crate) handed: BTreeSet<i64>,
    /// Places a call's argument area covers that a load reads after a call: they stay (D369).
    pub(crate) rewritten: BTreeSet<i64>,
    /// The entry offset each call's or tail transfer's area is measured from, by instruction then
    /// operation; `None` where no offset places the stack pointer (D351, D398: the one table).
    pub(crate) call_bases: Vec<CallBase>,
    /// The walk that found `call_bases` classified every operation's transfer (D411).
    pub(crate) transfers: Option<crate::call_reads::Transfers>,
    /// Whether the walk placed every stack pointer of the body (D355).
    pub(crate) stack_pointer: StackPointerPlaces,
    /// The entry-relative spans at or above the entry pointer its exact stores write (D377).
    pub(crate) incoming_stores: Vec<(i64, i64)>,
    /// The calls of the body to itself, by instruction.
    pub(crate) own_calls: BTreeSet<u64>,
    /// The places slot promotion took out of memory, by entry offset (D389).
    pub(crate) promoted: BTreeSet<i64>,
    /// Each cited printf whose format register a reload of a clean place gives, by instruction:
    /// the literal every store there writes (D432).
    pub(crate) formats: BTreeMap<u64, u64>,
    /// [`r2source::Premise::FrameIsolation`] bounded an indirect call's write over a loaded place.
    pub(crate) isolated: bool,
    /// Each accessed place, with its widest access, no call's write reaches a load of and no
    /// escaped or opaque address reaches: a spill there survives every call (D738).
    pub(crate) unwritten: BTreeMap<i64, u32>,
    /// The points registers hold where a user operation may write through any register: their
    /// objects escape, but no call is handed them, so they open no escape run (D738).
    pub(crate) unstated: BTreeSet<FramePoint>,
}

/// One call's or tail transfer's area base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CallBase {
    pub(crate) instruction: Option<u64>,
    pub(crate) op: OpId,
    pub(crate) base: Option<i64>,
    /// A transfer leaving the body: nothing after it in the body loads what it writes (D381).
    pub(crate) tail: bool,
}

/// A frame no offset places past one instruction: `sub rsp, rax` after `__chkstk`, an `alloca`
/// (D355). The frame model's typed refusal; the route prints it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct DynamicFrame {
    pub instruction: u64,
}

/// Where the walk found the body's stack pointers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum StackPointerPlaces {
    /// Each holds exactly one entry offset.
    #[default]
    Placed,
    /// One holds none or several, or the walk decided nothing. The first instruction that moved one
    /// by an unstated amount, if any did.
    Unplaced(Option<DynamicFrame>),
}

impl StackPointerPlaces {
    /// What either states: one unplaced is unplaced, at the first stated instruction.
    fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Placed, places) | (places, Self::Placed) => places,
            (Self::Unplaced(one), Self::Unplaced(two)) => {
                Self::Unplaced(one.into_iter().chain(two).min())
            }
        }
    }
}

impl std::fmt::Display for DynamicFrame {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "dynamic frame: the stack pointer at {:#x} moves by an amount no constant states",
            self.instruction
        )
    }
}

impl FramePoints {
    /// Every place may be reached: an escape or an access no offset places.
    pub(crate) fn whole_frame() -> Self {
        Self {
            whole: true,
            unplaced: true,
            stack_pointer: StackPointerPlaces::Unplaced(None),
            ..Self::default()
        }
    }

    /// One escaped point at `at`, upward only or either way: a test's frame walk.
    #[cfg(test)]
    pub(crate) fn escaping(at: i64, upward: bool) -> Self {
        let extent = if upward {
            Extent::Upward
        } else {
            Extent::Either
        };
        Self {
            escaped: BTreeSet::from([FramePoint { at, extent }]),
            ..Self::default()
        }
    }

    fn set_whole(&mut self) {
        self.whole = true;
        self.unplaced = true;
    }

    /// An address leaving at `point`.
    fn leave(&mut self, point: FramePoint) {
        self.unplaced |= point.extent == Extent::Derived;
        self.escaped.insert(point);
    }

    /// An address handed on: it may be indexed either way.
    fn escape(&mut self, value: &Value) {
        match value {
            Value::Points(points) => {
                for point in points {
                    self.leave(match point {
                        Point::Derived(_) => point.frame_point(),
                        _ => FramePoint {
                            at: point.frame_point().at,
                            extent: Extent::Either,
                        },
                    });
                }
            }
            Value::Top => self.set_whole(),
        }
    }

    /// An address a register holds where `syscall` may write through it: its object escapes, but
    /// no call is handed it, so it opens no escape run.
    fn unstated_reach(&mut self, value: &Value) {
        match value {
            Value::Points(points) => {
                for point in points {
                    let reach = match point {
                        Point::Derived(_) => point.frame_point(),
                        _ => FramePoint {
                            at: point.frame_point().at,
                            extent: Extent::Either,
                        },
                    };
                    self.unplaced |= reach.extent == Extent::Derived;
                    self.unstated.insert(reach);
                }
            }
            // An address no point places is reached as an escaped one: every place may be.
            Value::Top => self.set_whole(),
        }
    }

    /// An address handed to a callee that reaches only upward through it.
    fn escape_up(&mut self, value: &Value) {
        match value {
            Value::Points(points) => {
                for point in points {
                    self.leave(match point {
                        Point::Exact(at) => FramePoint {
                            at: *at,
                            extent: Extent::Upward,
                        },
                        indexed => indexed.frame_point(),
                    });
                }
            }
            Value::Top => self.set_whole(),
        }
    }

    /// Both rounds' points: what either states leaves or is accessed.
    fn absorb(&mut self, other: Self) {
        self.whole |= other.whole;
        self.unplaced |= other.unplaced;
        self.escaped.extend(other.escaped);
        self.opaque = merged_opaque(std::mem::take(&mut self.opaque), other.opaque);
        self.handed.extend(other.handed);
        self.rewritten.extend(other.rewritten);
        self.isolated |= other.isolated;
        self.unstated.extend(other.unstated);
        self.stack_pointer = self.stack_pointer.join(other.stack_pointer);
        self.incoming_stores = merged(
            self.incoming_stores
                .iter()
                .chain(&other.incoming_stores)
                .copied(),
        );
        self.own_calls.extend(other.own_calls);
        // Both rounds walk the same calls: a base the two disagree on is none.
        for (mine, theirs) in self.call_bases.iter_mut().zip(other.call_bases) {
            debug_assert_eq!(mine.op, theirs.op);
            mine.base = mine.base.filter(|base| theirs.base == Some(*base));
        }
    }

    /// What a call to this body may write of its caller's stack before its blocking calls (direct
    /// calls and correlated tails nothing states) are stated (D377, D381, D441). `O(calls x spans)`.
    pub fn incoming_bound(
        &self,
        context: &SourceMachineContext,
    ) -> Option<crate::call_reads::WritesBound> {
        let transfers = self.transfers?;
        // A tail transfer writes what its source-correlated callee states; any other, all.
        let correlated = |call: &CallBase, instruction: u64| {
            (!call.tail)
                || (context.raw_call_site_at(instruction))
                    .is_some_and(|identity| context.is_tail_call_site(identity))
        };
        let stated = |_: usize, call: &CallBase, instruction: u64| {
            correlated(call, instruction)
                .then(|| context.call_reads(Some(instruction)))
                .flatten()?
                .writes
                .clone()
        };
        let blocking = |call: &CallBase, instruction: u64| {
            let site = correlated(call, instruction)
                .then(|| context.raw_call_site_at(instruction))
                .flatten()?;
            let target = site.target();
            (target.space == r2source::CanonicalStorageSpace::Ram).then_some(target.offset)
        };
        let (fixed, own_bases, blocking) = self.writes_bound(spent(context), stated, blocking)?;
        Some(crate::call_reads::WritesBound {
            spent: spent(context),
            fixed,
            own_bases,
            blocking,
            transfers,
        })
    }

    /// Each call's statement from `stated`, else its target from `blocking`: the fixed spans, the
    /// self calls' bases and the blocking calls'. `None` where neither answers.
    #[allow(
        clippy::type_complexity,
        reason = "one result tuple, read once by its caller"
    )]
    fn writes_bound(
        &self,
        (least, _): (i64, i64),
        stated: impl Fn(usize, &CallBase, u64) -> Option<Vec<(i64, i64)>>,
        blocking: impl Fn(&CallBase, u64) -> Option<u64>,
    ) -> Option<(Vec<(i64, i64)>, Vec<i64>, Vec<(i64, u64)>)> {
        let writing = self.opaque.iter().any(|access| access.writes);
        if self.whole || !self.escaped.is_empty() || writing {
            return None;
        }
        let mut fixed = self.incoming_stores.clone();
        let (mut own_bases, mut blocked) = (Vec::new(), Vec::new());
        for (index, call) in self.call_bases.iter().enumerate() {
            // A call above what its transfer spends could move a cycle's spans up each round.
            let base = call.base.filter(|base| *base <= least)?;
            let instruction = call.instruction?;
            if self.own_calls.contains(&instruction) {
                own_bases.push(base);
                continue;
            }
            match stated(index, call, instruction) {
                Some(writes) => {
                    fixed.extend(writes.iter().map(|(low, high)| (base + low, base + high)));
                }
                None => blocked.push((base, blocking(call, instruction)?)),
            }
        }
        Some((fixed, own_bases, blocked))
    }

    /// Whether slot promotion took the place at entry offset `place` out of memory. O(log).
    pub fn promoted(&self, place: i64) -> bool {
        self.promoted.contains(&place)
    }

    /// The frame's typed refusal, where the stack pointer moves by an unstated amount (D355).
    pub const fn dynamic_frame(&self) -> Option<DynamicFrame> {
        match self.stack_pointer {
            StackPointerPlaces::Placed => None,
            StackPointerPlaces::Unplaced(frame) => frame,
        }
    }

    /// Whether each stack pointer has one place: false too where the walk decided nothing (D996).
    pub(crate) const fn stack_pointer_placed(&self) -> bool {
        matches!(self.stack_pointer, StackPointerPlaces::Placed)
    }

    /// Whether no call or escaped address may write `width` bytes at entry offset `place` (D738).
    pub(crate) fn unwritten(&self, place: i64, width: u32) -> bool {
        self.unwritten
            .get(&place)
            .is_some_and(|widest| width <= *widest)
    }

    /// Whether an address no offset places escapes or is accessed. O(1).
    pub(crate) const fn unplaced(&self) -> bool {
        self.unplaced
    }

    /// The points that escape or are accessed opaquely.
    fn reaching(&self) -> impl Iterator<Item = FramePoint> + '_ {
        let opaque = self.opaque.iter().flat_map(|access| match &access.origin {
            Origin::Points(points) => points.as_slice(),
            Origin::Unplaced => &[],
        });
        (self.escaped.iter())
            .chain(&self.unstated)
            .chain(opaque)
            .copied()
    }

    /// Whether an escaped or opaque address may reach `place`, crossing no save of `saves`.
    /// `O(points x log saves)`.
    pub(crate) fn reaches(&self, place: i64, saves: &BTreeSet<i64>) -> bool {
        let separated = |from: i64| {
            let (low, high) = (from.min(place), from.max(place));
            high > low.saturating_add(1) && saves.range(low + 1..high).next().is_some()
        };
        self.unplaced()
            || self.reaching().any(|point| {
                (point.extent == Extent::Either || point.at <= place) && !separated(point.at)
            })
    }

    /// Whether an escaped or opaque address may reach a byte below `hi`, no object bound or save
    /// between: what proves a canary unwritten (doc/adr-frame-model.md, "D800 as built"). `O(points)`.
    pub(crate) fn may_reach_below(&self, hi: i64) -> bool {
        self.reach_floor().is_none_or(|floor| floor < hi)
    }

    /// The lowest byte a writing point may reach, `None` for any: `i64::MAX` where none writes.
    fn reach_floor(&self) -> Option<i64> {
        if self.unplaced() {
            return None;
        }
        let upward = |floor: i64, point: FramePoint| {
            (point.extent == Extent::Upward).then(|| floor.min(point.at))
        };
        (self.writing()).try_fold(i64::MAX, upward)
    }

    /// The points an escaped address or an opaque access that may write holds: a load writes none.
    fn writing(&self) -> impl Iterator<Item = FramePoint> + '_ {
        let opaque = (self.opaque.iter())
            .filter(|access| access.writes)
            .flat_map(|access| match &access.origin {
                Origin::Points(points) => points.as_slice(),
                Origin::Unplaced => &[],
            });
        (self.escaped.iter())
            .chain(&self.unstated)
            .chain(opaque)
            .copied()
    }

    pub(crate) const fn handed(&self) -> &BTreeSet<i64> {
        &self.handed
    }

    /// Places a call may write that a load reads after it (D369).
    pub(crate) const fn rewritten(&self) -> &BTreeSet<i64> {
        &self.rewritten
    }

    /// Whether a decision rests on [`r2source::Premise::FrameIsolation`] (D471).
    pub(crate) const fn isolated(&self) -> bool {
        self.isolated
    }

    /// The literal each reloaded printf format holds, by the call's instruction (D432).
    pub const fn reloaded_formats(&self) -> &BTreeMap<u64, u64> {
        &self.formats
    }

    /// What a restatement keeps the canary's decision on: all `may_reach_below` reads.
    fn named(&self) -> Option<i64> {
        self.reach_floor()
    }
    /// The places a call's write area covers that a load reads after it (D369), with each call's
    /// base by instruction: what asks a call nothing states to state itself (D376).
    pub fn rewriting_calls(&self) -> impl Iterator<Item = (u64, i64)> + '_ {
        let bases = (self.call_bases.iter())
            .filter(|call| !call.tail)
            .filter_map(|call| Some((call.instruction?, call.base?)));
        bases.filter(|(_, base)| *base < 0 && self.rewritten.range(*base..0).next().is_some())
    }
}

/// A self call in two rounds: one whose writes move the spans again bounds nothing (D377).
/// `O(own x spans log spans)`.
fn own_rounds(
    (least, most): (i64, i64),
    fixed: &[(i64, i64)],
    own_bases: &[i64],
) -> Option<Vec<(i64, i64)>> {
    let round = |own: &[(i64, i64)]| {
        let shifted = own_bases
            .iter()
            .flat_map(|base| own.iter().map(move |(low, high)| (base + low, base + high)));
        let incoming = fixed
            .iter()
            .copied()
            .chain(shifted)
            .filter(|(_, high)| *high > 0);
        merged(incoming.map(|(low, high)| ((low.max(0) - most).max(0), high - least)))
    };
    let first = round(&[]);
    let second = round(&first);
    (own_bases.is_empty() || second == first).then_some(first)
}

impl crate::call_reads::WritesBound {
    /// The direct targets whose statements this bound waits on, ascending, each once.
    pub fn blocking(&self) -> BTreeSet<u64> {
        self.blocking.iter().map(|(_, target)| *target).collect()
    }

    /// The writes with each blocking call's `stated` spans at its base; `None` where one states none
    /// or reaches the entry pointer, past the area the points assumed (D441). `O(calls x spans)`.
    pub fn solve<'s>(
        &self,
        stated: impl Fn(u64) -> Option<&'s [(i64, i64)]>,
    ) -> Option<crate::call_reads::StackWrites> {
        let mut fixed = self.fixed.clone();
        for (base, target) in &self.blocking {
            let writes = stated(*target)?;
            if writes.iter().any(|(_, high)| base + high > 0) {
                return None;
            }
            fixed.extend(writes.iter().map(|(low, high)| (base + low, base + high)));
        }
        let spans = own_rounds(self.spent, &fixed, &self.own_bases)?;
        Some(crate::call_reads::StackWrites::within(
            spans,
            self.transfers,
        ))
    }

    /// The writes where no call blocks them: the bound alone, as every caller build reads it.
    pub fn closed(&self) -> Option<crate::call_reads::StackWrites> {
        self.solve(|_| None)
    }
}

/// What a transfer spends at least and at most: an unstated mechanism spends nothing or one
/// address (D386).
fn spent(context: &SourceMachineContext) -> (i64, i64) {
    let address = i64::from(context.memory_model().default_address_bits() / 8);
    context
        .return_mechanism()
        .map_or((0, address), |mechanism| {
            let spent = r2source::SourceReturnMechanism::spent(Some(mechanism));
            (spent, spent)
        })
}

/// One exact access at a place, for promotion's rewrite.
#[derive(Debug)]
pub(crate) struct Access {
    pub(crate) op: OpId,
    pub(crate) block: u64,
    pub(crate) index: usize,
    pub(crate) width: u32,
    pub(crate) store: bool,
}

pub(crate) type Accesses = BTreeMap<i64, Vec<Access>>;

/// Where a value derived from the entry stack pointer points, inside the walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Point {
    Exact(i64),
    /// This offset plus an index: upward only where the index is non-negative.
    Indexed {
        from: i64,
        up: bool,
    },
    /// Computed from the address at this offset by more than offset arithmetic.
    Derived(i64),
}

impl Point {
    const fn frame_point(self) -> FramePoint {
        match self {
            Self::Exact(at)
            | Self::Indexed {
                from: at,
                up: false,
            } => FramePoint {
                at,
                extent: Extent::Either,
            },
            Self::Indexed { from, up: true } => FramePoint {
                at: from,
                extent: Extent::Upward,
            },
            Self::Derived(at) => FramePoint {
                at,
                extent: Extent::Derived,
            },
        }
    }
}

/// A value's points, or `Top` for a frame address no offset places.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Points(BTreeSet<Point>),
    Top,
}

/// More distinct points than this on one value refuse as `Top`.
const POINTS: usize = 64;

impl Value {
    fn one(point: Point) -> Self {
        Self::Points(BTreeSet::from([point]))
    }

    /// Every point is an exact place.
    fn placed(&self) -> bool {
        match self {
            Self::Points(points) => (points.iter()).all(|point| matches!(point, Point::Exact(_))),
            Self::Top => false,
        }
    }

    fn exact(&self) -> Option<i64> {
        match self {
            Self::Points(points) if points.len() == 1 => match points.first() {
                Some(Point::Exact(at)) => Some(*at),
                _ => None,
            },
            _ => None,
        }
    }

    /// The same places, computed from by more than offset arithmetic.
    fn degraded(&self) -> Self {
        match self {
            Self::Points(points) => Self::Points(
                (points.iter())
                    .map(|point| Point::Derived(point.frame_point().at))
                    .collect(),
            ),
            Self::Top => Self::Top,
        }
    }

    fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Points(a), Self::Points(b)) => {
                let joined = a.union(b).copied().collect::<BTreeSet<_>>();
                if joined.len() > POINTS {
                    r2il::refusal_evidence!(
                        "frame-reach",
                        "a value may point at {} places, past {POINTS}: no offset places it",
                        joined.len()
                    );
                    Self::Top
                } else {
                    Self::Points(joined)
                }
            }
            _ => Self::Top,
        }
    }
}

/// What the decision reads of the callees: each (callee, position)'s upward reach and each call's
/// read and written areas (D365). Nothing else of the context reaches it.
pub(crate) struct Evidence<'a> {
    context: &'a SourceMachineContext,
}

impl<'a> Evidence<'a> {
    pub(crate) fn of(context: &'a SourceMachineContext) -> Self {
        debug_assert!(!context.reloads_settled(), "a walk reads settled rows");
        Self { context }
    }

    /// What the call at `instruction` writes were its format the literal at `literal` (D432).
    fn reloaded_writes(&self, instruction: u64, literal: u64) -> Option<Vec<(i64, i64)>> {
        self.context
            .reloaded_call_reads(instruction, literal)?
            .writes
    }

    fn upward(&self, (target, position): (u64, usize)) -> bool {
        (self.context.callee_reach_at(target, position))
            .is_some_and(crate::interproc::ArgumentReach::is_upward)
    }

    /// The stack a call may read and write, from its pointer; none where nothing bounds it.
    fn areas(&self, instruction: Option<u64>) -> (StackArea, StackArea) {
        let reads = self.context.call_reads(instruction);
        reads.map_or((None, None), |reads| {
            (reads.stack.clone(), reads.writes.clone())
        })
    }
}

/// What promotion reads of one round's accessed places, none of it a callee's: `slot_promotion`
/// states it from the body, the decision reads it (D365).
#[derive(Debug, Default)]
pub(crate) struct PlaceFacts {
    /// The places a preserved register's entry value is saved into: they bound an escape.
    pub(crate) saves: BTreeSet<i64>,
    /// Each place the function owns that every access reads or writes at one width.
    pub(crate) candidates: BTreeMap<i64, PlaceBits>,
}

/// One candidate place: its width, and what keeps it in memory whatever a callee states.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PlaceBits {
    pub(crate) width: u32,
    pub(crate) overlaps: bool,
    /// A save slot read back: the frame round-trip certificate answers for it.
    pub(crate) save: bool,
    pub(crate) declared: bool,
}

/// One round's propagation: everything the round found that no callee states (D365).
#[derive(Debug)]
struct RoundTable {
    /// The escapes, opaque accesses, dynamic frame, incoming stores and call bases.
    points: FramePoints,
    /// Each `CallUse` handing a frame address to a callee's position, with the address.
    sinks: Vec<((u64, usize), Value)>,
    /// Each exact place a frame address is stored into: the address and the widest access there.
    stored: BTreeMap<i64, (Value, u32)>,
    /// Each call's area base, by `WalkSite::calls`.
    bases: Vec<Option<i64>>,
    accesses: Accesses,
    carriers: BTreeSet<i64>,
    places: PlaceFacts,
    /// The cited printf sites whose format a load of one place gives (D432).
    reloads: Vec<Reload>,
}

/// A cited printf whose format register a load of `place` in the call's own block gives, every
/// store to `place` writing `literal` at its one width (D432).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reload {
    /// The call's index in `WalkSite::calls`.
    call: usize,
    /// The load's index in the call's block.
    load: usize,
    place: i64,
    width: u32,
    literal: u64,
}

/// A reload the gate passed, with the area its call writes were its format the stored literal.
type Gated = (Reload, Vec<(i64, i64)>);

/// What every round of one walk shares, none of it a callee's.
#[derive(Debug)]
struct WalkSite {
    entry: u64,
    calls: Vec<CallArguments>,
    transfers: crate::call_reads::Transfers,
    /// An entry edge runs the prologue again: an offset names a place per pass.
    reentered: bool,
    /// What a transfer spends at least and at most.
    spent: (i64, i64),
    /// The lifted graph's blocks ascending, a [`Node`] indexing them, each one's successors and
    /// predecessors, and the nodes in reverse postorder: read by the writes reaching each load.
    blocks: Vec<u64>,
    successors: Csr<Node, Node>,
    predecessors: Csr<Node, Node>,
    order: Vec<Node>,
    /// The entry block's node: where no store has yet reached a place.
    root: Option<Node>,
    /// The request grants [`r2source::Premise::FrameIsolation`] (D471).
    isolated: bool,
}

impl WalkSite {
    /// Whether frame isolation bounds this call's writes: it is indirect and the request grants it.
    const fn isolates(&self, call: &CallArguments) -> bool {
        self.isolated && call.indirect
    }

    /// The site of `func`'s walk; each edge placed by binary search, `O(E log B)`, and an edge out
    /// of the lifted blocks dropped.
    fn of(func: &SSAFunction, machine: &SourceMachineContext, arguments: StackArguments) -> Self {
        let mut blocks = func.block_addrs().to_vec();
        blocks.sort_unstable();
        let edges = (blocks.iter().enumerate()).flat_map(|(at, block)| {
            let from = Node::from_index(at);
            let next = func.successors(*block).into_iter();
            next.filter_map(|next| node_of(&blocks, next).map(|to| (from, to)))
                .collect::<Vec<_>>()
        });
        let edges = edges.collect::<Vec<_>>();
        let successors = Csr::from_pairs(blocks.len(), edges.iter().copied());
        let predecessors =
            Csr::from_pairs(blocks.len(), edges.iter().map(|(from, to)| (*to, *from)));
        // `block_addrs` is the reverse postorder of the blocks the entry reaches.
        let order = (func.block_addrs().iter())
            .filter_map(|block| node_of(&blocks, *block))
            .collect();
        let root = node_of(&blocks, func.root());
        Self {
            entry: func.entry,
            root,
            reentered: func.cfg().has_entry_edge(),
            spent: spent(machine),
            blocks,
            successors,
            predecessors,
            order,
            calls: arguments.calls,
            transfers: arguments.transfers,
            isolated: machine.accepts(r2source::Premise::FrameIsolation),
        }
    }

    /// The node of the block at `addr`, by binary search: `O(log B)`.
    fn node(&self, addr: u64) -> Option<Node> {
        node_of(&self.blocks, addr)
    }
}

fn node_of(blocks: &[u64], addr: u64) -> Option<Node> {
    blocks.binary_search(&addr).ok().map(Node::from_index)
}

/// One round as walked and decided: what a restatement decides again and compares.
#[derive(Debug)]
struct HeldRound {
    table: RoundTable,
    promoted: BTreeMap<i64, u32>,
    unplaced: bool,
}

#[derive(Debug)]
enum Decided {
    /// No stack pointer carrier or no settled definitions: the whole frame, whatever a callee states.
    Whole,
    Rounds(Box<HeldRounds>),
}

/// Every round a walk held, and the site they share.
#[derive(Debug)]
struct HeldRounds {
    site: WalkSite,
    rounds: Vec<HeldRound>,
    /// The round where no place carries, where the last round was unplaced.
    no_carrier: Option<RoundTable>,
}

/// A build's frame walk: its rounds' tables and decisions, held beside a recovered build so a
/// restatement decides them again (doc/adr-callee-builds.md, "D365 as built").
#[derive(Debug)]
pub(crate) struct FrameWalk {
    decided: Decided,
    /// The canary's projection of the decided points (`FramePoints::named`).
    named: Option<i64>,
    /// The reloaded formats decided, which the context settles (D432).
    formats: BTreeMap<u64, u64>,
    /// The places calls leave alone, which a kept build's address pass read (D738).
    unwritten: BTreeMap<i64, u32>,
}

impl FrameWalk {
    /// The walk that decided `points`: what a restatement compares against.
    fn of(points: &FramePoints, decided: Decided) -> Self {
        Self {
            decided,
            named: points.named(),
            formats: points.formats.clone(),
            unwritten: points.unwritten.clone(),
        }
    }

    /// The last round's exact accesses, by place, for promotion's rewrite.
    pub(crate) fn accesses(&self) -> Option<&Accesses> {
        match &self.decided {
            Decided::Whole => None,
            Decided::Rounds(held) => (held.rounds.last()).map(|round| &round.table.accesses),
        }
    }

    /// The points every round decides against `evidence` where each round promotes and places as it
    /// did and the canary's projection is equal; `None` where a decision moved. `O(rounds x |D|)`.
    pub(crate) fn restate<C: SsaWorkControl + ?Sized>(
        &self,
        evidence: &Evidence<'_>,
        control: &C,
    ) -> Option<FramePoints> {
        let Decided::Rounds(held) = &self.decided else {
            return Some(FramePoints::whole_frame());
        };
        let HeldRounds {
            site,
            rounds,
            no_carrier,
        } = held.as_ref();
        let mut steps = 0;
        let mut last = None;
        for round in rounds {
            let (points, promoted) = decide(&round.table, site, evidence, &mut steps);
            if promoted != round.promoted || points.unplaced() != round.unplaced {
                control.frame_decided(steps);
                return None;
            }
            last = Some((points, promoted));
        }
        let (points, _) = last?;
        let points = settle(
            points,
            rounds,
            no_carrier.as_ref(),
            site,
            (evidence, &mut steps),
        );
        control.frame_decided(steps);
        let decided = (points.named(), &points.formats, &points.unwritten);
        (decided == (self.named, &self.formats, &self.unwritten)).then_some(points)
    }
}

/// One round decided: its points and the places it promotes. `O(sinks x 64 + calls x places +
/// (B + E) K log K + places x points log saves)`; `steps` counts sink points and candidates.
fn decide(
    table: &RoundTable,
    site: &WalkSite,
    evidence: &Evidence<'_>,
    steps: &mut u64,
) -> (FramePoints, BTreeMap<i64, u32>) {
    let points = decide_points(table, site, (evidence, steps));
    *steps += table.places.candidates.len() as u64;
    let promoted = eligible(&points, &table.places, site);
    (points, promoted)
}

/// A round's points against the callees: each sink escapes upward or either way, a stored address
/// a call reads escapes, and the calls' writes decide `rewritten`.
fn decide_points(
    table: &RoundTable,
    site: &WalkSite,
    (evidence, steps): (&Evidence<'_>, &mut u64),
) -> FramePoints {
    let mut points = table.points.clone();
    for (pair, value) in &table.sinks {
        *steps += match value {
            Value::Points(set) => set.len() as u64,
            Value::Top => 1,
        };
        let whole_before = points.unplaced;
        if evidence.upward(*pair) {
            points.escape_up(value);
        } else {
            points.escape(value);
        }
        if points.unplaced && !whole_before {
            r2il::refusal_evidence!(
                "frame-reach",
                "the call to {:#x} takes a frame address no offset places at argument {}",
                pair.0,
                pair.1
            );
        }
    }
    let areas = (site.calls.iter())
        .map(|call| match call.reads_stated {
            true => evidence.areas(call.instruction),
            false => (None, None),
        })
        .collect::<Vec<_>>();
    let handed = read((&site.calls, &table.bases), &areas, &table.stored);
    for place in &handed {
        if let Some((address, _)) = table.stored.get(place) {
            points.escape(address);
        }
    }
    points.handed = handed;
    let own = |(call, (_, writes)): (&CallArguments, &(StackArea, StackArea))| {
        call.targets_entry && writes.is_none()
    };
    let calls = || site.calls.iter().zip(&areas);
    points.own_calls = calls()
        .filter(|pair| own(*pair))
        .filter_map(|(call, _)| call.instruction)
        .collect();
    // A call to itself writes what the body does, as far as the rest states (D377).
    // `call_bases` lists the calls by instruction then operation, as `by_call` sorts them.
    let mut order = (0..site.calls.len()).collect::<Vec<_>>();
    order.sort_by_key(|index| (site.calls[*index].instruction, site.calls[*index].op));
    let stated = |index: usize, call: &CallBase, _: u64| {
        debug_assert_eq!(site.calls[order[index]].op, call.op);
        areas[order[index]].1.clone()
    };
    let own_writes = (!points.own_calls.is_empty())
        .then(|| points.writes_bound(site.spent, stated, |_, _| None))
        .flatten()
        .and_then(|(fixed, own, _)| own_rounds(site.spent, &fixed, &own));
    let writes = calls()
        .map(|pair| match own(pair) {
            true => own_writes.as_deref(),
            false => pair.1.1.as_deref(),
        })
        .collect::<Vec<_>>();
    let reloads = conditional(table, site, &points, evidence);
    let (rewritten, formats) = rewritten(site, (&table.bases, &writes), &table.accesses, &reloads);
    (points.rewritten, points.formats) = (rewritten, formats);
    points.isolated = isolated(site, (&table.bases, &writes), &table.accesses);
    points
}

/// Whether the premise bounded an indirect call's write over a place a load reads: the span the
/// call would write without it, `[base, 0)`, holds one. `O(calls + places in the widest span)`.
fn isolated(
    site: &WalkSite,
    (bases, writes): (&[Option<i64>], &[Area<'_>]),
    accesses: &Accesses,
) -> bool {
    let calls = (site.calls.iter()).zip(bases).zip(writes);
    let lowest = calls
        .filter(|((call, _), area)| !call.tail && area.is_none() && site.isolates(call))
        .filter_map(|((_, base), _)| *base)
        .min();
    // The lowest base's span holds every other's, so one range query decides; a base at or above
    // the entry's stack pointer spans nothing.
    lowest.filter(|base| *base < 0).is_some_and(|base| {
        (accesses.range(base..0)).any(|(_, list)| list.iter().any(|access| !access.store))
    })
}

/// The reloads whose place nothing but a call's write keeps in memory, each with the area its call
/// writes were its format the stored literal (D432). `O(R x reads)`.
fn conditional(
    table: &RoundTable,
    site: &WalkSite,
    points: &FramePoints,
    evidence: &Evidence<'_>,
) -> Vec<Gated> {
    let clean = |reload: &Reload| {
        let kept = kept(points, &table.places, reload.place);
        let entered = site.root.is_some() && !site.reentered;
        entered && kept.is_some_and(|(width, kept)| width == reload.width && !kept)
    };
    crate::machine_context::meter::reloads_allowed(table.reloads.len());
    (table.reloads.iter().filter(|reload| clean(reload)))
        .filter_map(|reload| {
            let instruction = site.calls[reload.call].instruction?;
            Some((
                *reload,
                evidence.reloaded_writes(instruction, reload.literal)?,
            ))
        })
        .collect()
}

/// A candidate place's width, and whether anything but a call's write keeps it in memory: an
/// overlap, a save, a declaration, a handed address or an escape; none for no candidate.
fn kept(points: &FramePoints, places: &PlaceFacts, offset: i64) -> Option<(u32, bool)> {
    let bits = places.candidates.get(&offset)?;
    let handed = points.handed().contains(&offset);
    let reached = points.reaches(offset, &places.saves);
    let kept = bits.overlaps || bits.save || bits.declared || handed || reached;
    Some((bits.width, kept))
}

/// Each cited printf whose format register its own block loads from one place, every store to
/// which writes one constant at the place's one width (D432). `O(C x u + A log C)`.
fn reloads(
    (func, defs): (&SSAFunction, &Definitions),
    machine: &SourceMachineContext,
    site: &WalkSite,
    accesses: &Accesses,
) -> Vec<Reload> {
    let format_load = |call: &CallArguments| {
        let register = machine.reloaded_format_register(call.instruction?)?;
        let ops = func.get_block(call.at.0)?.ops();
        let uses = (ops.get(..call.at.1)?.iter().rev()).map_while(|op| match op {
            SSAOp::CallUse { src, storage } => Some((*src, *storage)),
            _ => None,
        });
        let (src, _) = uses.into_iter().find(|(_, storage)| *storage == register)?;
        let (load, _, width) = defs.load(func, src)?;
        (width == register.size).then_some(load)
    };
    let mut wanted = (site.calls.iter().enumerate())
        .filter(|(_, call)| !call.tail)
        .filter_map(|(index, call)| Some((format_load(call)?, index)))
        .collect::<Vec<_>>();
    wanted.sort_unstable();
    let stored = |access: &Access| match func.get_block(access.block)?.ops().get(access.index)? {
        SSAOp::Store { val, .. } => defs.constant(func, *val),
        _ => None,
    };
    let mut found = Vec::new();
    for (place, list) in accesses.iter().filter(|_| !wanted.is_empty()) {
        let width = list.first().map_or(0, |access| access.width);
        let literals = (list.iter().filter(|access| access.store))
            .map(stored)
            .collect::<Option<BTreeSet<_>>>();
        let one = list.iter().all(|access| access.width == width);
        let Some(&literal) = literals
            .filter(|set| set.len() == 1 && one)
            .as_ref()
            .and_then(BTreeSet::first)
        else {
            continue;
        };
        for access in list.iter().filter(|access| !access.store) {
            let from = wanted.partition_point(|(op, _)| *op < access.op);
            for (_, call) in wanted[from..].iter().take_while(|(op, _)| *op == access.op) {
                let (block, at) = site.calls[*call].at;
                found.extend(
                    (access.block == block && access.index < at).then_some(Reload {
                        call: *call,
                        load: access.index,
                        place: *place,
                        width,
                        literal: literal.cast_unsigned(),
                    }),
                );
            }
        }
    }
    found.sort_unstable_by_key(|reload| reload.call);
    found
}

/// The last round's points settled: the no-carrier round's absorbed, a reentered frame whole, and
/// the promoted and unwritten places recorded where a place is fixed.
fn settle(
    mut points: FramePoints,
    rounds: &[HeldRound],
    no_carrier: Option<&RoundTable>,
    site: &WalkSite,
    (evidence, steps): (&Evidence<'_>, &mut u64),
) -> FramePoints {
    // An unplaced round promotes nothing: its places keep their stores, so each stored address
    // also leaves, as the round where no place carries states.
    if let Some(table) = no_carrier {
        points.absorb(decide_points(table, site, (evidence, steps)));
    }
    let reached = [
        points.escaped.is_empty(),
        points.unstated.is_empty(),
        points.opaque.is_empty(),
    ];
    if site.reentered && !reached.iter().all(|empty| *empty) {
        points.set_whole();
    }
    let Some(last) = rounds.last() else {
        return points;
    };
    if !points.unplaced() {
        points.promoted = last.promoted.keys().copied().collect();
    }
    points.unwritten = unwritten(&points, &last.table, site);
    points
}

/// Accessed places below the entry pointer no call writes before a load and no escaped or opaque
/// point reaches (doc/adr-memory-places.md, D738). `O(places x width x points x log saves)`.
fn unwritten(points: &FramePoints, last: &RoundTable, site: &WalkSite) -> BTreeMap<i64, u32> {
    // A reentered entry runs its prologue again: no place is fixed (as `eligible`).
    if site.reentered {
        return BTreeMap::new();
    }
    let saves = &last.places.saves;
    let clear = |(place, list): (&i64, &Vec<Access>)| {
        let widest = list.iter().map(|access| access.width).max()?;
        let end = place
            .checked_add(i64::from(widest))
            .filter(|end| *end <= 0)?;
        let reached = (*place..end).any(|byte| points.reaches(byte, saves));
        (!points.rewritten.contains(place) && !reached).then_some((*place, widest))
    };
    last.accesses.iter().filter_map(clear).collect()
}

/// Each place a variable may stand for, with its one width: no escape reaches it, no call reads
/// or rewrites it, and nothing else keeps it (doc/adr-frame-model.md, P4.3).
fn eligible(points: &FramePoints, places: &PlaceFacts, site: &WalkSite) -> BTreeMap<i64, u32> {
    // An entry block something branches back to runs its prologue again: no place is fixed.
    if points.unplaced() || site.reentered {
        return BTreeMap::new();
    }
    let mut promotable = BTreeMap::new();
    for (offset, bits) in &places.candidates {
        let handed = points.handed().contains(offset);
        // A call may rewrite its own argument area, so a load after it reads memory (D369).
        let rewritten = points.rewritten().contains(offset);
        let reached = points.reaches(*offset, &places.saves);
        let PlaceBits {
            width,
            overlaps,
            save,
            declared,
        } = *bits;
        if kept(points, places, *offset).is_none_or(|(_, kept)| kept) || rewritten {
            r2il::refusal_evidence!(
                "promote-stack-slot",
                "{:#x}: slot at {offset} stays in memory: overlap {overlaps}, save {save}, declared {declared}, handed {handed}, rewritten {rewritten}, reached {reached}",
                site.entry,
            );
            continue;
        }
        promotable.insert(*offset, width);
    }
    promotable
}

/// The one round of a body with no entry stack pointer value: every transfer is at entry (D381).
fn walk_at_entry<C: SsaWorkControl + ?Sized>(
    func: &SSAFunction,
    site: WalkSite,
    evidence: &Evidence<'_>,
    control: &C,
) -> (FrameWalk, FramePoints, BTreeMap<i64, u32>) {
    let mut steps = 0;
    let values = IdMap::new(func.values().len());
    let table = RoundTable::empty(&site, &values);
    let (points, promoted) = decide(&table, &site, evidence, &mut steps);
    let unplaced = points.unplaced();
    let rounds = vec![HeldRound {
        table,
        promoted: promoted.clone(),
        unplaced,
    }];
    let points = settle(points, &rounds, None, &site, (evidence, &mut steps));
    control.frame_decided(steps);
    let held = HeldRounds {
        site,
        rounds,
        no_carrier: None,
    };
    let walk = FrameWalk::of(&points, Decided::Rounds(Box::new(held)));
    (walk, points, promoted)
}

/// Walk `func`'s frame addresses, round by round: propagate, then decide against the callees'
/// statements. The promoted set only shrinks, so at most one round per place.
pub(crate) fn walk<C: SsaWorkControl + ?Sized>(
    func: &SSAFunction,
    (defs, machine): (&Definitions, &SourceMachineContext),
    calls_refund_stack: bool,
    places: impl Fn(&Accesses) -> PlaceFacts,
    control: &C,
) -> (FrameWalk, FramePoints, BTreeMap<i64, u32>) {
    let whole = || {
        let walk = FrameWalk::of(&FramePoints::whole_frame(), Decided::Whole);
        (walk, FramePoints::whole_frame(), BTreeMap::new())
    };
    let Some(stack_pointer) = machine.stack_pointer_carrier() else {
        return whole();
    };
    let entry_sp = (0..func.values().len())
        .map(VarId::from_index)
        .find(|id| func.var(*id).version == 0 && func.storage_of(*id) == Some(stack_pointer));
    if entry_sp.is_some() && defs.exhausted().is_some() {
        return whole();
    }
    let evidence = Evidence::of(machine);
    let (mut walk_steps, mut steps) = (0, 0);
    let arguments = StackArguments::of((func, defs), machine, stack_pointer, entry_sp);
    let site = WalkSite::of(func, machine, arguments);
    // No entry stack pointer value: no frame address exists, and every transfer is at entry (D381).
    let Some(entry_sp) = entry_sp else {
        return walk_at_entry(func, site, &evidence, control);
    };
    let sinks = Sinks::of(func, defs, machine, entry_sp, calls_refund_stack);
    let uses = Uses::of(func);
    let body = (func, defs, &uses);
    let mut carried: Option<BTreeSet<i64>> = None;
    let mut rounds = Vec::new();
    loop {
        let walker = Walker::new(body, entry_sp, (&sinks, &site), carried.as_ref());
        let mut table = walker.run(&mut walk_steps);
        table.places = places(&table.accesses);
        table.reloads = reloads((func, defs), machine, &site, &table.accesses);
        let (points, promoted) = decide(&table, &site, &evidence, &mut steps);
        let unplaced = points.unplaced();
        let no_carrier = (unplaced && carried.as_ref().is_none_or(|carried| !carried.is_empty()))
            .then(|| {
                let kept = BTreeSet::new();
                Walker::new(body, entry_sp, (&sinks, &site), Some(&kept)).run(&mut walk_steps)
            });
        let settled = unplaced || (table.carriers.iter()).all(|place| promoted.contains_key(place));
        rounds.push(HeldRound {
            table,
            promoted: promoted.clone(),
            unplaced,
        });
        if !settled {
            carried = Some(promoted.keys().copied().collect());
            continue;
        }
        let points = settle(
            points,
            &rounds,
            no_carrier.as_ref(),
            &site,
            (&evidence, &mut steps),
        );
        control.frame_walked(walk_steps);
        control.frame_decided(steps);
        let origins = (points.opaque.iter()).map(|access| &access.origin);
        let (escaped, opaque) = (&points.escaped, origins.collect::<BTreeSet<_>>());
        let unplaced = points.unplaced();
        r2il::refusal_evidence!(
            "frame-reach",
            "{:#x}: escaped {escaped:?}, opaque {opaque:?}, unplaced {unplaced}, stack pointer {:?}",
            func.cfg().entered_at(),
            points.stack_pointer,
        );
        let promotable = match points.unplaced() {
            true => BTreeMap::new(),
            false => promoted,
        };
        let held = HeldRounds {
            site,
            rounds,
            no_carrier,
        };
        let walk = FrameWalk::of(&points, Decided::Rounds(Box::new(held)));
        return (walk, points, promotable);
    }
}

impl RoundTable {
    /// A round over a body with no frame address: only its calls' bases.
    fn empty(site: &WalkSite, values: &IdMap<VarId, Value>) -> Self {
        Self {
            points: FramePoints {
                call_bases: by_call(&site.calls, values),
                transfers: Some(site.transfers),
                stack_pointer: StackPointerPlaces::Unplaced(None),
                ..FramePoints::default()
            },
            sinks: Vec::new(),
            stored: BTreeMap::new(),
            bases: (site.calls.iter()).map(|call| call.base(values)).collect(),
            accesses: Accesses::new(),
            carriers: BTreeSet::new(),
            places: PlaceFacts::default(),
            reloads: Vec::new(),
        }
    }
}

/// The (callee, position) a `CallUse` at a block and index hands its register to.
type CalleeAt<'a> = Box<dyn Fn(u64, usize, crate::CanonicalStorageId) -> Option<(u64, usize)> + 'a>;

/// Where a frame address leaves through a call.
struct Sinks<'a> {
    calls_refund_stack: bool,
    /// The registers a call may read where no `CallUse` says which, none under a convention, or a
    /// user operation such as `syscall` may write through.
    read_by_calls: Box<dyn Fn(crate::CanonicalStorageId) -> bool + 'a>,
    /// Whether a call is handed what `read_by_calls` names, or only `syscall` writes through it.
    handed: bool,
    /// The (callee, position) the `CallUse` at this block and index hands its register to, by the
    /// site's model; the decision reads the callee's reach there.
    callee_at: CalleeAt<'a>,
    /// The stack and frame pointers: the frame's own bases, not addresses handed on.
    bases: [Option<crate::CanonicalStorageId>; 2],
    /// The stack pointers the body defines, found once for every round.
    stack_pointers: Vec<VarId>,
    /// The stack pointers that two edges bring to one block: one place there only if equal.
    stack_pointer_joins: Vec<(VarId, VarId)>,
}

/// Each pair of stack pointers two edges bring to one block. Read from the edges, because a merge
/// nothing reads has no phi (D996). O(blocks + edges + operations).
fn stack_pointer_joins(func: &SSAFunction, entry_sp: VarId) -> Vec<(VarId, VarId)> {
    let (cfg, stack_pointer) = (func.cfg(), func.storage_of(entry_sp));
    let holds = |var: &&VarId| func.storage_of(**var) == stack_pointer;
    let mut entering = vec![None; cfg.num_blocks()];
    let mut joins = Vec::new();
    for addr in cfg.reverse_postorder() {
        let Some(node) = cfg.number(addr) else {
            continue;
        };
        if addr == func.entry {
            entering[node.index()] = Some(entry_sp);
        }
        let Some(entered) = entering[node.index()] else {
            continue;
        };
        let leaving = func.get_block(addr).and_then(|block| {
            let written = block.ops().iter().rev().filter_map(SSAOp::dst);
            let merged = block.phis().iter().map(|phi| &phi.dst);
            written.chain(merged).find(holds).copied()
        });
        let leaving = leaving.unwrap_or(entered);
        for next in cfg.successors(addr) {
            let Some(next) = cfg.number(next) else {
                continue;
            };
            let first = *entering[next.index()].get_or_insert(leaving);
            if first != leaving {
                joins.push((first, leaving));
            }
        }
    }
    joins
}

impl<'a> Sinks<'a> {
    fn of(
        func: &'a SSAFunction,
        defs: &Definitions,
        machine: &'a SourceMachineContext,
        entry_sp: VarId,
        calls_refund_stack: bool,
    ) -> Self {
        let stack_pointer = func.storage_of(entry_sp);
        let calls = func
            .blocks()
            .iter()
            .any(|block| block.ops().iter().any(SSAOp::is_call));
        let convention = machine.convention().is_some();
        // `syscall` writes through any address a register holds, whatever the convention says.
        let unstated = func.all_ops().any(SSAOp::writes_unstated);
        // The stack and frame pointers are the frame's own bases, not addresses handed on.
        let bases = [
            stack_pointer,
            machine.machine_roles().frame_pointer_storage(),
        ];
        let handed = calls && !convention;
        let read_by_calls = move |storage: crate::CanonicalStorageId| {
            (handed || unstated)
                && storage.space == crate::CanonicalStorageSpace::Register
                && !bases.contains(&Some(storage))
        };
        // The callee is the call's raw identity's target, its position by the site's model.
        let callee_at = move |block: u64, index: usize, storage: crate::CanonicalStorageId| {
            let ops = func.get_block(block).map(|block| block.ops())?;
            let call = ops[index + 1..].iter().find_map(|op| match op {
                SSAOp::CallUse { .. } => None,
                op => Some(op.call().filter(|call| call.direct)),
            });
            let instruction = call.flatten().and_then(|call| call.instruction);
            let target = (instruction
                .and_then(|instruction| machine.raw_call_site_at(instruction)))
            .and_then(crate::semantic::direct_target_from_raw_identity)?;
            let position = (machine
                .site_integer_arguments(instruction, Some(target))
                .iter())
            .position(|slot| slot.space == storage.space && slot.offset == storage.offset)?;
            Some((target, position))
        };
        let defined = |var: &VarId| defs.op(*var).is_some() || defs.phi_block(*var).is_some();
        let stack_pointers = (0..func.values().len())
            .map(VarId::from_index)
            .filter(|var| func.storage_of(*var) == stack_pointer && defined(var))
            .collect();
        Self {
            calls_refund_stack,
            bases,
            stack_pointers,
            stack_pointer_joins: stack_pointer_joins(func, entry_sp),
            read_by_calls: Box::new(read_by_calls),
            handed,
            callee_at: Box::new(callee_at),
        }
    }
}

/// The stack each call may read: a frame address stored there leaves the body
/// (doc/adr-call-boundary.md, "D217 as built").
struct StackArguments {
    calls: Vec<CallArguments>,
    transfers: crate::call_reads::Transfers,
}

/// One call or tail transfer, from the stack pointer its area is measured at; its areas are the
/// decision's to read (D365).
#[derive(Debug)]
struct CallArguments {
    op: OpId,
    /// The block the call is in and its index there.
    at: (u64, usize),
    /// The stack pointer reaching it; none where the body never reads one, the entry pointer.
    pointer: Option<VarId>,
    /// What the transfer spends where no restore records the pointer entering it.
    shift: i64,
    /// A direct call to the body itself: it writes what the body does where nothing else states.
    targets_entry: bool,
    /// The site's target is no address: no body can state what it writes (D471).
    indirect: bool,
    /// Whether a statement may bound its areas: any call, and a tail the source correlates.
    reads_stated: bool,
    /// A transfer that leaves the body: its callee's writes above the entry pointer are the
    /// body's, and nothing after it in the body sees them (D381).
    tail: bool,
    instruction: Option<u64>,
}

impl StackArguments {
    /// One dominator-tree walk carries the stack pointer to every call: `O(B + ops)`. A call in a
    /// block a decided branch cuts off reads and writes nothing (D447).
    fn of(
        (func, defs): (&SSAFunction, &Definitions),
        machine: &SourceMachineContext,
        stack_pointer: crate::CanonicalStorageId,
        entry_sp: Option<VarId>,
    ) -> Self {
        let site = Site {
            func,
            machine,
            spent: r2source::SourceReturnMechanism::spent(machine.return_mechanism()),
            stack_pointer,
        };
        let mut calls = Vec::new();
        let mut steps = vec![(func.root(), entry_sp)];
        let mut seen = BTreeSet::new();
        while let Some((address, mut pointer)) = steps.pop() {
            let Some(block) = func.get_block(address).filter(|_| seen.insert(address)) else {
                continue;
            };
            if let Some((_, phi)) = block.sited_phis().find(|(_, phi)| site.is_pointer(phi.dst)) {
                pointer = Some(phi.dst);
            }
            pointer = site.calls((address, block), pointer, &mut calls);
            let children = func.domtree().children(address);
            steps.extend(children.iter().rev().map(|child| (*child, pointer)));
        }
        let blocks = calls.iter().map(|call| call.at.0).collect::<Vec<_>>();
        let mut cut =
            crate::optimize::cut::cut(func, defs, machine.load_base(), &blocks).into_iter();
        calls.retain(|_| !cut.next().unwrap_or(false));
        // Each operation of each block the walk reached went through `SSAOp::transfer`.
        let transfers = crate::call_reads::Transfers::classified();
        Self { calls, transfers }
    }
}

/// Each call's area base, by instruction then operation.
fn by_call(calls: &[CallArguments], values: &IdMap<VarId, Value>) -> Vec<CallBase> {
    let mut bases = (calls.iter())
        .map(|call| CallBase {
            instruction: call.instruction,
            op: call.op,
            base: call.base(values),
            tail: call.tail,
        })
        .collect::<Vec<_>>();
    bases.sort_by_key(|call| (call.instruction, call.op));
    bases
}

/// A call's written area as spans from its pointer; `None` where nothing bounds it.
type Area<'a> = Option<&'a [(i64, i64)]>;

/// The loaded keys, then one unset key per reloaded place (D432), and what a span covers of them.
struct Keys {
    /// One per loaded `(place, width)`, sorted: a load's bit is its key's.
    loaded: Vec<(i64, u32)>,
    /// One per reloaded `(place, width)`, sorted, numbered after `loaded`.
    unset: Vec<(i64, u32)>,
    /// Each unset key with its place's loaded key.
    paired: Vec<(usize, usize)>,
    widest: i64,
}

impl Keys {
    fn of(accesses: &Accesses, reloads: &[Gated]) -> Self {
        let mut loaded = (accesses.iter())
            .flat_map(|(place, list)| list.iter().map(move |access| (*place, access)))
            .filter(|(_, access)| !access.store)
            .map(|(place, access)| (place, access.width))
            .collect::<Vec<_>>();
        loaded.sort_unstable();
        loaded.dedup();
        let mut unset = (reloads.iter())
            .map(|(reload, _)| (reload.place, reload.width))
            .collect::<Vec<_>>();
        unset.sort_unstable();
        unset.dedup();
        let paired = (unset.iter().enumerate())
            .filter_map(|(at, key)| Some((loaded.binary_search(key).ok()?, loaded.len() + at)))
            .collect();
        let widest = (loaded.iter().map(|(_, width)| i64::from(*width)).max()).unwrap_or(0);
        Self {
            loaded,
            unset,
            paired,
            widest,
        }
    }

    fn bits(&self) -> usize {
        self.loaded.len() + self.unset.len()
    }

    fn loaded(&self, place: i64, width: u32) -> Option<usize> {
        self.loaded.binary_search(&(place, width)).ok()
    }

    fn unset(&self, place: i64, width: u32) -> Option<usize> {
        let at = self.unset.binary_search(&(place, width)).ok()?;
        Some(self.loaded.len() + at)
    }

    /// The keys `spans` cover: a loaded key's unset key with it.
    fn covered(&self, spans: &[(i64, i64)]) -> Vec<u64> {
        let mut words = covered(&self.loaded, self.widest, spans, self.bits());
        for (loaded, unset) in &self.paired {
            if bit(&words, *loaded) {
                words[unset / 64] |= 1 << (unset % 64);
            }
        }
        words
    }
}

/// Places a call's write reaches with no exact store of theirs between (D369, D427), and each
/// reload's literal where its place holds it (D432); doc/adr-one-ir.md, "Reaching frame writes".
fn rewritten(
    site: &WalkSite,
    (bases, writes): (&[Option<i64>], &[Area<'_>]),
    accesses: &Accesses,
    reloads: &[Gated],
) -> (BTreeSet<i64>, BTreeMap<u64, u64>) {
    let every = || (accesses.keys().copied().collect(), BTreeMap::new());
    let keys = Keys::of(accesses, reloads);
    let mut events = IdVec::from_fn(site.blocks.len(), |_: Node| Vec::<(usize, Event)>::new());
    if !call_events(site, (bases, writes), (&keys, reloads), &mut events) {
        return every();
    }
    let mut loads = Vec::new();
    let mut rewritten = BTreeSet::new();
    // Only a place of one width has a store that covers every load of it.
    let each = accesses.iter().flat_map(|(place, list)| {
        let one = list.iter().all(|access| access.width == list[0].width);
        list.iter().map(move |access| (*place, one, access))
    });
    for (place, one, access) in each {
        let Some(at) = keys.loaded(place, access.width) else {
            continue;
        };
        let Some(node) = site.node(access.block) else {
            // Default deny: a load outside the numbered blocks may read a rewritten place.
            if !access.store {
                rewritten.insert(place);
            }
            continue;
        };
        let event = match access.store {
            true if one => Event::Kill(at),
            true => continue,
            false => {
                loads.push(place);
                Event::Load(at, loads.len() - 1)
            }
        };
        if let (Event::Kill(_), Some(unset)) = (&event, keys.unset(place, access.width)) {
            events[node].push((access.index, Event::Kill(unset)));
        }
        events[node].push((access.index, event));
    }
    let mut seed = vec![0u64; keys.bits().div_ceil(64)];
    fill(&mut seed, keys.loaded.len(), keys.bits());
    let solve = (site.order.as_slice(), &site.successors, &site.predecessors);
    let entry = (keys.bits(), (site.root, seed.as_slice()));
    let Some(solved) = reaching_rewrites(solve, &mut events, entry, reloads.len()) else {
        return every();
    };
    let reached = (loads.iter()).zip(solved.reached);
    rewritten.extend(reached.filter_map(|(place, hit)| hit.then_some(*place)));
    let held = (reloads.iter()).zip(solved.held).filter(|(_, held)| *held);
    let formats = held.filter_map(|((reload, _), _)| {
        let instruction = site.calls[reload.call].instruction?;
        Some((instruction, reload.literal))
    });
    (rewritten, formats.collect())
}

/// Each non-tail call's write, a reload's as its format load and its conditional write (D432);
/// false where a call lies outside the numbered blocks, which may rewrite every loaded place.
fn call_events(
    site: &WalkSite,
    (bases, writes): (&[Option<i64>], &[Area<'_>]),
    (keys, reloads): (&Keys, &[Gated]),
    events: &mut IdVec<Node, Vec<(usize, Event)>>,
) -> bool {
    let calls = (site.calls.iter()).zip(bases).zip(writes).enumerate();
    for (index, ((call, base), area)) in calls.filter(|(_, ((call, _), _))| !call.tail) {
        let spans = |area: Area<'_>| match (base, area) {
            (None, _) => vec![(i64::MIN, i64::MAX)],
            // The call's own push and its callee's frame lie below its pointer.
            (Some(base), Some(area)) => merged(
                (area.iter())
                    .map(|(low, high)| (base.wrapping_add(*low), base.wrapping_add(*high)))
                    .chain([(i64::MIN, *base)]),
            ),
            // An indirect call writes no frame byte above its pointer but an exposed object's (D471).
            (Some(base), None) if site.isolates(call) => vec![(i64::MIN, *base)],
            // Unbounded, it is still this frame's: it ends at the entry pointer.
            (Some(base), None) => merged([(i64::MIN, *base), (*base, 0)].into_iter()),
        };
        let Some(node) = site.node(call.at.0) else {
            return false;
        };
        let slot = (reloads
            .binary_search_by_key(&index, |(reload, _)| reload.call)
            .ok())
        .filter(|_| base.is_some());
        let unset = slot.and_then(|slot| {
            let (reload, bounded) = &reloads[slot];
            Some((
                slot,
                reload.load,
                bounded,
                keys.unset(reload.place, reload.width)?,
            ))
        });
        let event = match unset {
            Some((slot, load, bounded, unset)) => {
                let (bounded, whole) = (
                    keys.covered(&spans(Some(bounded))),
                    keys.covered(&spans(*area)),
                );
                let extra = (whole.iter().zip(&bounded))
                    .map(|(whole, bounded)| whole & !bounded)
                    .collect();
                events[node].push((load, Event::Format(slot, unset)));
                Event::Reloaded {
                    slot,
                    bounded,
                    extra,
                }
            }
            None => Event::Write(keys.covered(&spans(*area))),
        };
        events[node].push((call.at.1, event));
    }
    true
}

/// One event of a block, by its index there.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    /// A call writes the keys set in these words.
    Write(Vec<u64>),
    /// An exact store of the key's place at its one width.
    Kill(usize),
    /// A load of the key, numbered.
    Load(usize, usize),
    /// Reload `slot`'s format load: its unset key, read for the call after it (D432).
    Format(usize, usize),
    /// Reload `slot`'s call: it writes `bounded`, and `extra` too where its load read the place unset.
    Reloaded {
        slot: usize,
        bounded: Vec<u64>,
        extra: Vec<u64>,
    },
}

/// The keys `spans` overlap, as words over `bits` keys: each span's keys found by binary search and
/// filled by word. `O(S (log P + P / 64 + W))` for `W` keys starting below a span's low end.
fn covered(keys: &[(i64, u32)], widest: i64, spans: &[(i64, i64)], bits: usize) -> Vec<u64> {
    let mut words = vec![0u64; bits.div_ceil(64)];
    for (low, high) in spans {
        let from = keys.partition_point(|(place, _)| *place <= low.saturating_sub(widest));
        let inside = keys.partition_point(|(place, _)| place < low);
        let end = keys.partition_point(|(place, _)| place < high);
        for at in from..inside {
            let (place, width) = keys[at];
            if place.saturating_add(i64::from(width)) > *low {
                words[at / 64] |= 1 << (at % 64);
            }
        }
        fill(&mut words, inside, end.max(inside));
    }
    words
}

/// Set bits `[from, to)`. `O((to - from) / 64 + 1)`.
fn fill(words: &mut [u64], from: usize, to: usize) {
    let mut at = from;
    while at < to {
        let bit = at % 64;
        let take = (64 - bit).min(to - at);
        let mask = match take {
            64 => u64::MAX,
            _ => ((1u64 << take) - 1) << bit,
        };
        words[at / 64] |= mask;
        at += take;
    }
}

/// The values a tail transfer may hand on, and the registers that hold them.
struct Wanted {
    registers: BTreeSet<crate::CanonicalStorageId>,
    vars: IdSet<VarId>,
}

/// Each register's definition on the dominator-tree path a walk is at, with the log that restores
/// what a subtree's definitions replaced.
#[derive(Default)]
struct Holding {
    current: BTreeMap<crate::CanonicalStorageId, VarId>,
    undo: Vec<(crate::CanonicalStorageId, Option<VarId>)>,
}

impl Holding {
    fn define(&mut self, storage: Option<crate::CanonicalStorageId>, var: VarId) {
        if let Some(storage) = storage {
            self.undo.push((storage, self.current.insert(storage, var)));
        }
    }

    /// The definitions held now that are `wanted` versions; each is held under its own storage.
    fn wanted<'a>(&'a self, wanted: &'a IdSet<VarId>) -> impl Iterator<Item = VarId> + 'a {
        (self.current.values())
            .filter(|var| wanted.contains(**var))
            .copied()
    }

    /// Back to the state the log had at `mark`.
    fn rewind(&mut self, mark: usize) {
        for (storage, previous) in self.undo.drain(mark..).rev() {
            match previous {
                Some(var) => self.current.insert(storage, var),
                None => self.current.remove(&storage),
            };
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Blocks `reaching_rewrites` evaluated.
    pub(crate) static REWRITE_EVALUATIONS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// What [`reaching_rewrites`] solves: whether a write reaches each numbered load, and whether each
/// reload's place held its literal at its load.
#[derive(Debug, PartialEq, Eq)]
struct Solved {
    reached: Vec<bool>,
    held: Vec<bool>,
}

/// The least solution of each block's events on `fixpoint::sparse` in reverse postorder, the root
/// entered with `seed`; `None` where the driver refuses (doc/adr-one-ir.md, "D432 as built").
fn reaching_rewrites(
    (order, successors, predecessors): (&[Node], &Csr<Node, Node>, &Csr<Node, Node>),
    events: &mut IdVec<Node, Vec<(usize, Event)>>,
    (keys, (root, seed)): (usize, (Option<Node>, &[u64])),
    slots: usize,
) -> Option<Solved> {
    let words = keys.div_ceil(64);
    let mut loads = 0;
    let transfer = IdVec::from_fn(events.len(), |node: Node| {
        let list = &mut events[node];
        list.sort_by_key(|(index, _)| *index);
        let numbered = list.iter().filter_map(|(_, event)| match event {
            Event::Load(_, number) => Some(number + 1),
            _ => None,
        });
        loads = numbered.fold(loads, usize::max);
        let conditional = (list.iter()).any(|(_, event)| matches!(event, Event::Reloaded { .. }));
        (!conditional).then(|| block_transfer(list, words))
    });
    let entering = |node: Node, cells: &IdMap<Node, Vec<u64>>| {
        let mut state = vec![0u64; words];
        if root == Some(node) {
            or_into(&mut state, seed);
        }
        for out in (predecessors.get(node).iter()).filter_map(|pred| cells.get(*pred)) {
            or_into(&mut state, out);
        }
        state
    };
    let start = vec![0u64; words];
    // Each reload's load verdict, written at its format load and taken at its call.
    let mut unset = vec![None; slots];
    let cells = crate::fixpoint::sparse(
        "rewritten",
        keys,
        order,
        successors,
        start,
        |node, cells| {
            #[cfg(test)]
            REWRITE_EVALUATIONS.with(|count| count.set(count.get() + 1));
            let mut state = entering(node, cells);
            match &transfer[node] {
                Some((generated, killed)) => {
                    for ((word, generated), killed) in state.iter_mut().zip(generated).zip(killed) {
                        *word = (*word & !killed) | generated;
                    }
                }
                None => step(&mut state, &events[node], &mut unset, None),
            }
            state
        },
    )
    .ok()?;
    let mut solved = Solved {
        reached: vec![false; loads],
        held: vec![false; slots],
    };
    for (node, list) in events.iter() {
        let mut state = entering(node, &cells);
        step(&mut state, list, &mut unset, Some(&mut solved));
    }
    Some(solved)
}

/// Run a block's events over `state` in index order, recording loads and reloads into `solved`.
/// `unset` is by slot; a call whose load went unread is unset. Monotone. `O(events x words)`.
fn step(
    state: &mut [u64],
    list: &[(usize, Event)],
    unset: &mut [Option<bool>],
    mut solved: Option<&mut Solved>,
) {
    for (_, event) in list {
        match event {
            Event::Write(set) => or_into(state, set),
            Event::Kill(key) => state[key / 64] &= !(1 << (key % 64)),
            Event::Load(key, number) => {
                if let Some(solved) = solved.as_deref_mut() {
                    solved.reached[*number] = bit(state, *key);
                }
            }
            Event::Format(slot, key) => {
                let held = !bit(state, *key);
                unset[*slot] = Some(!held);
                if let Some(solved) = solved.as_deref_mut() {
                    solved.held[*slot] = held;
                }
            }
            Event::Reloaded {
                slot,
                bounded,
                extra,
            } => {
                or_into(state, bounded);
                if unset[*slot].take().unwrap_or(true) {
                    or_into(state, extra);
                }
            }
        }
    }
}

/// One block's `(gen, kill)` from its events in index order: the last write or kill of a key
/// decides it. `O(events x words)`.
fn block_transfer(list: &[(usize, Event)], words: usize) -> (Vec<u64>, Vec<u64>) {
    let (mut generated, mut killed) = (vec![0u64; words], vec![0u64; words]);
    for (_, event) in list {
        match event {
            Event::Write(set) => {
                or_into(&mut generated, set);
                (killed.iter_mut().zip(set)).for_each(|(word, set)| *word &= !set);
            }
            Event::Kill(key) => {
                generated[key / 64] &= !(1 << (key % 64));
                killed[key / 64] |= 1 << (key % 64);
            }
            Event::Load(..) | Event::Format(..) | Event::Reloaded { .. } => {}
        }
    }
    (generated, killed)
}

fn or_into(words: &mut [u64], set: &[u64]) {
    (words.iter_mut().zip(set)).for_each(|(word, set)| *word |= set);
}

fn bit(words: &[u64], key: usize) -> bool {
    words[key / 64] >> (key % 64) & 1 == 1
}

/// The places of `stored` some call may read, given each place's widest access and each call's
/// read area by `calls`.
fn read(
    (calls, bases): (&[CallArguments], &[Option<i64>]),
    areas: &[(StackArea, StackArea)],
    stored: &BTreeMap<i64, (Value, u32)>,
) -> BTreeSet<i64> {
    let mut read = BTreeSet::new();
    for ((call, base), (area, _)) in calls.iter().zip(bases).zip(areas) {
        // A call at a pointer no offset places may read any place.
        let Some(base) = *base else {
            return stored.keys().copied().collect();
        };
        let within = |place: i64, width: u32| match area {
            Some(area) => area.iter().any(|(low, high)| {
                base.wrapping_add(*low) < place.saturating_add(i64::from(width))
                    && place < base.wrapping_add(*high)
            }),
            // Unbounded, a call's still ends at the entry pointer; a tail transfer's does not.
            None => place.saturating_add(i64::from(width)) > base && (call.tail || place < 0),
        };
        read.extend(
            (stored.iter())
                .filter(|(place, (_, width))| within(**place, *width))
                .map(|(place, _)| *place),
        );
    }
    read
}

impl CallArguments {
    /// The entry offset the call's area is measured from, where an offset places its pointer.
    fn base(&self, values: &IdMap<VarId, Value>) -> Option<i64> {
        let base = match self.pointer {
            Some(pointer) => values.get(pointer)?.exact()?,
            None => 0,
        };
        Some(base.wrapping_add(self.shift))
    }
}

/// What every call of one function shares: the machine, and what a transfer spends.
struct Site<'a> {
    func: &'a SSAFunction,
    machine: &'a SourceMachineContext,
    spent: i64,
    stack_pointer: crate::CanonicalStorageId,
}

impl Site<'_> {
    fn is_pointer(&self, var: VarId) -> bool {
        self.func.storage_of(var) == Some(self.stack_pointer)
    }

    /// Each call and tail transfer of a block, entered at the stack `pointer`; the pointer leaving it.
    fn calls(
        &self,
        (address, block): (u64, &crate::block::SSABlock<VarId>),
        mut pointer: Option<VarId>,
        out: &mut Vec<CallArguments>,
    ) -> Option<VarId> {
        let ops = block.ops();
        for (index, (id, op)) in block.sited().enumerate() {
            let at = (id, (address, index));
            let call = self.call(at, &ops[index..], pointer);
            out.extend(call.or_else(|| self.tail(at, op, pointer)));
            pointer = op
                .dst()
                .copied()
                .filter(|dst| self.is_pointer(*dst))
                .or(pointer);
        }
        pointer
    }

    /// A transfer leaving the body at `pointer`, as a returning call: a source-correlated tail takes
    /// its callee's statement; any other tail reads and writes all (D381).
    fn tail(
        &self,
        (op, at): (OpId, (u64, usize)),
        ssa: &SSAOp<VarId>,
        pointer: Option<VarId>,
    ) -> Option<CallArguments> {
        let transfer = ssa.transfer().filter(|transfer| !transfer.call)?;
        let identified = (transfer.instruction)
            .and_then(|instruction| self.machine.raw_call_site_at(instruction))
            .filter(|identity| self.machine.is_tail_call_site(*identity));
        let leaves = identified.is_some()
            || match transfer.direct {
                true => self
                    .func
                    .storage_of(*transfer.target)
                    .is_some_and(|target| {
                        target.space == crate::CanonicalStorageSpace::Ram
                            && self.func.get_block(target.offset).is_none()
                    }),
                false => {
                    self.func.successors(at.0).is_empty()
                        || (self.func.cfg().get_block(at.0)).is_some_and(|block| {
                            matches!(
                                block.terminator,
                                crate::cfg::BlockTerminator::ConditionalExit { .. }
                            )
                        })
                }
            };
        if !leaves {
            return None;
        }
        Some(CallArguments {
            op,
            at,
            pointer,
            shift: self.spent,
            targets_entry: false,
            indirect: false,
            reads_stated: identified.is_some(),
            tail: true,
            instruction: transfer.instruction,
        })
    }

    /// The call `ops` starts with, in the boundary's coordinates: the pointer a restore records
    /// entering the transfer, else the one reaching it past what the transfer spends.
    fn call(
        &self,
        (op, at): (OpId, (u64, usize)),
        ops: &[SSAOp<VarId>],
        pointer: Option<VarId>,
    ) -> Option<CallArguments> {
        let call = ops.first()?.call()?;
        let entering = (ops[1..].iter())
            .take_while(|op| matches!(op, SSAOp::CallDefine { .. } | SSAOp::CallRestore { .. }))
            .find_map(|op| match op {
                SSAOp::CallRestore { dst, src } if self.is_pointer(*dst) => Some(*src),
                _ => None,
            });
        let (pointer, shift) = entering.map_or((pointer, self.spent), |src| (Some(src), 0));
        let target = (call
            .instruction
            .and_then(|at| self.machine.raw_call_site_at(at)))
        .map(r2source::SourceCallSiteIdentity::target);
        let targets_entry = target.is_some_and(|target| {
            target.space == crate::CanonicalStorageSpace::Ram && target.offset == self.func.entry
        });
        let indirect =
            target.is_some_and(|target| target.space != crate::CanonicalStorageSpace::Ram);
        Some(CallArguments {
            targets_entry,
            indirect,
            reads_stated: true,
            tail: false,
            op,
            at,
            pointer,
            shift,
            instruction: call.instruction,
        })
    }
}

/// One round's worklist over the frame's addresses, and what it has found.
struct Walker<'a> {
    func: &'a SSAFunction,
    defs: &'a Definitions,
    entry_sp: VarId,
    sinks: &'a Sinks<'a>,
    site: &'a WalkSite,
    /// Each `CallUse` handing a frame address to a callee's position, and the value it reads.
    handed_on: IdMap<OpId, ((u64, usize), VarId)>,
    /// The places an address stored into flows to the loads of; every place when `None`.
    carried: Option<&'a BTreeSet<i64>>,
    uses: &'a Uses,
    values: IdMap<VarId, Value>,
    /// Each opaque access by its operation, its origins joined (D397).
    opaque: IdMap<OpId, OpaqueAccess>,
    /// Merges a source reached that have no value yet: the partial merges to check (D398).
    merge_candidates: Vec<VarId>,
    pending: Vec<VarId>,
    accesses: Accesses,
    points: FramePoints,
    /// What each carrying place holds of the frame's addresses, and the values loaded from it.
    held: BTreeMap<i64, Value>,
    /// The places accessed, or stored an address into, since their loads were last given one.
    moved: BTreeSet<i64>,
    /// Each carrying place's loads that an address reaches and something else reaches too.
    mixed: BTreeMap<i64, Vec<VarId>>,
    carriers: BTreeSet<i64>,
    /// Stores of an address whose place is not yet known: they escape if it never is.
    deferred: Vec<(VarId, VarId)>,
    /// Each exact place a frame address is stored into, with the address.
    stored: BTreeMap<i64, Value>,
}

/// Each value's readers: the operations and the merges. Built once per walk, read every round.
struct Uses {
    ops: IdMap<VarId, Vec<(OpId, u64, usize)>>,
    phis: IdMap<VarId, Vec<VarId>>,
    /// Each select's two data operands: a select is a merge of them, as a phi is (D260).
    selects: IdMap<VarId, [VarId; 2]>,
}

impl Uses {
    /// O(ops + phi sources).
    fn of(func: &SSAFunction) -> Self {
        let mut ops = IdMap::<VarId, Vec<(OpId, u64, usize)>>::new(func.values().len());
        let mut phis = IdMap::<VarId, Vec<VarId>>::new(func.values().len());
        let mut selects = IdMap::<VarId, [VarId; 2]>::new(func.values().len());
        for addr in func.block_addrs() {
            let Some(block) = func.get_block(*addr) else {
                continue;
            };
            for (_, phi) in block.sited_phis() {
                for (_, source) in &phi.sources {
                    phis.get_or_insert_with(*source, Vec::new).push(phi.dst);
                }
            }
            let block_selects = block.sited().filter_map(|(_, op)| match op {
                SSAOp::Select(select) => Some(select),
                _ => None,
            });
            for select in block_selects {
                selects.insert(select.dst, [select.if_true, select.if_false]);
                phis.get_or_insert_with(select.if_true, Vec::new)
                    .push(select.dst);
                phis.get_or_insert_with(select.if_false, Vec::new)
                    .push(select.dst);
            }
            for (index, (id, op)) in block.sited().enumerate() {
                for source in op.sources() {
                    ops.get_or_insert_with(*source, Vec::new)
                        .push((id, *addr, index));
                }
            }
        }
        Self { ops, phis, selects }
    }
}

impl<'a> Walker<'a> {
    fn new(
        (func, defs, uses): (&'a SSAFunction, &'a Definitions, &'a Uses),
        entry_sp: VarId,
        (sinks, site): (&'a Sinks<'a>, &'a WalkSite),
        carried: Option<&'a BTreeSet<i64>>,
    ) -> Self {
        let mut values = IdMap::<VarId, Value>::new(func.values().len());
        values.insert(entry_sp, Value::one(Point::Exact(0)));
        Self {
            func,
            defs,
            entry_sp,
            sinks,
            site,
            handed_on: IdMap::new(func.id_limit()),
            carried,
            uses,
            values,
            opaque: IdMap::new(func.id_limit()),
            merge_candidates: Vec::new(),
            pending: vec![entry_sp],
            accesses: Accesses::new(),
            points: FramePoints::default(),
            held: BTreeMap::new(),
            moved: BTreeSet::new(),
            mixed: BTreeMap::new(),
            carriers: BTreeSet::new(),
            deferred: Vec::new(),
            stored: BTreeMap::new(),
        }
    }

    /// The round's propagation; `steps` counts each value visit. Each pass past the first follows
    /// a value that rose, so the passes end (doc/adr-frame-model.md, "Sources of a load").
    fn run(mut self, steps: &mut u64) -> RoundTable {
        loop {
            while let Some(var) = self.pending.pop() {
                *steps += 1;
                self.visit(var);
            }
            self.flow_slots();
            if self.pending.is_empty() {
                self.degrade_mixed();
            }
            if self.pending.is_empty() {
                break;
            }
        }
        self.finish()
    }

    /// A merge or a load some of whose sources are frame addresses and some not reads another
    /// place on some path: its points, at no exact place.
    fn degrade_mixed(&mut self) {
        for dst in self.partial_merges() {
            let known = self.known_sources(dst);
            self.set(dst, known.degraded());
        }
        for (place, loads) in std::mem::take(&mut self.mixed) {
            let Some(address) = self.held.get(&place).map(Value::degraded) else {
                continue;
            };
            loads.iter().for_each(|dst| self.set(*dst, address.clone()));
        }
    }

    /// Give each load of a moved slot the address the slot holds, where a store of one reaches it;
    /// `mixed` keeps the loads something else reaches too.
    fn flow_slots(&mut self) {
        let site = self.site;
        let flow = slots::Flow {
            order: &site.order,
            successors: &site.successors,
            predecessors: &site.predecessors,
            root: site.root,
        };
        for place in std::mem::take(&mut self.moved) {
            let Some(address) = self.held.get(&place).cloned() else {
                continue;
            };
            let steps = (self.accesses.get(&place).into_iter().flatten())
                .filter_map(|access| self.slot_step(access));
            let mut reached = slots::sources(flow, steps.collect());
            reached.retain(|(_, sources)| sources.address);
            reached
                .iter()
                .for_each(|(dst, _)| self.set(*dst, address.clone()));
            let mixed = reached.iter().filter(|(_, sources)| sources.other);
            self.mixed
                .insert(place, mixed.map(|(dst, _)| *dst).collect());
        }
    }

    /// One exact access of a slot as the flow reads it; none outside the lifted blocks.
    fn slot_step(&self, access: &Access) -> Option<(Node, usize, slots::Step)> {
        let op = self.func.get_block(access.block)?.ops().get(access.index)?;
        let step = match op {
            SSAOp::Load { dst, .. } => slots::Step::Load(*dst),
            SSAOp::Store { val, .. } => slots::Step::Store(match self.values.get(*val) {
                Some(_) => slots::Sources::ADDRESS,
                None => slots::Sources::OTHER,
            }),
            _ => return None,
        };
        Some((self.site.node(access.block)?, access.index, step))
    }

    fn set(&mut self, var: VarId, value: Value) {
        let mut joined = self
            .values
            .get(var)
            .map_or_else(|| value.clone(), |known| known.join(&value));
        // A stack pointer no offset places points below its last place by an unstated amount: at
        // no place, so nothing derived from it opens a run over the fixed frame (D755).
        if self.is_stack_pointer(var) && !joined.placed() {
            joined = Value::Top;
        }
        if self.values.get(var) != Some(&joined) {
            if joined == Value::Top && self.is_stack_pointer(var) {
                self.dynamic_at(var);
            }
            self.values.insert(var, joined);
            self.pending.push(var);
        }
    }

    fn escape(&mut self, value: &Value) {
        self.points.escape(value);
    }

    fn is_stack_pointer(&self, var: VarId) -> bool {
        let pointer = self.func.storage_of(self.entry_sp);
        pointer.is_some() && self.func.storage_of(var) == pointer
    }

    /// The stack pointer `var` holds `Top`, no place: the frame is dynamic (D355), and what is
    /// reached through it is bounded by no place, so every place may be (D755).
    fn dynamic_at(&mut self, var: VarId) {
        let instruction = match self.defs.op(var) {
            Some((id, _)) => self.func.instruction_of(*id),
            None => self.defs.phi_block(var),
        };
        let frame = instruction.map(|instruction| DynamicFrame { instruction });
        let moved = StackPointerPlaces::Unplaced(frame);
        self.points.stack_pointer = self.points.stack_pointer.join(moved);
        self.points.set_whole();
    }

    /// An access at `op` no exact load or store states, joined with what `op` was found to do.
    fn opaque(&mut self, op: OpId, value: &Value, writes: bool) {
        let origin = match value {
            Value::Points(points) => {
                let points = points.iter().map(|point| point.frame_point());
                Origin::Points(points.collect::<BTreeSet<_>>().into_iter().collect())
            }
            Value::Top => Origin::Unplaced,
        };
        self.points.unplaced |= match &origin {
            Origin::Unplaced => true,
            Origin::Points(points) => points.iter().any(|point| point.extent == Extent::Derived),
        };
        let access = OpaqueAccess { op, origin, writes };
        let joined = match self.opaque.get(op) {
            Some(known) => known.join(&access),
            None => access,
        };
        self.opaque.insert(op, joined);
    }

    /// Everything `var`'s value reaches: the merges it feeds and each operation reading it.
    fn visit(&mut self, var: VarId) {
        let Some(value) = self.values.get(var).cloned() else {
            return;
        };
        if var != self.entry_sp
            && (self.func.storage_of(var))
                .is_some_and(|storage| (self.sinks.read_by_calls)(storage))
        {
            match self.sinks.handed {
                true => self.escape(&value),
                false => self.points.unstated_reach(&value),
            }
        }
        for dst in self.uses.phis.get(var).cloned().unwrap_or_default() {
            let (root, offset) = self.defs.affine(self.func, dst);
            let merged = if root == self.entry_sp {
                Some(Value::one(Point::Exact(offset)))
            } else if self.values.get(dst).is_some() {
                // A merge that moves again is carried round a loop or past a partial source: its
                // places at no exact offset, so a stepped pointer settles (the widening).
                Some(self.known_sources(dst).degraded())
            } else {
                self.merged_sources(dst)
            };
            match merged {
                Some(merged) => self.set(dst, merged),
                None => self.merge_candidates.push(dst),
            }
        }
        for (id, block, index) in self.uses.ops.get(var).cloned().unwrap_or_default() {
            let Some(op) = (self.func.get_block(block)).and_then(|block| block.ops().get(index))
            else {
                continue;
            };
            let whole_before = self.points.unplaced;
            self.read(var, &value, op, (id, block, index));
            if self.points.unplaced && !whole_before {
                r2il::refusal_evidence!(
                    "frame-reach",
                    "{block:#x}:{index} {op:?} takes a frame address no offset places"
                );
            }
        }
    }

    /// A merge's sources: a phi's, or a select's two data operands.
    fn merge_sources(&self, merge: VarId) -> &[VarId] {
        match self.uses.selects.get(merge) {
            Some(sources) => sources,
            None => self.defs.phi_sources(merge),
        }
    }

    /// The join of a merge's sources, once every one is a frame address.
    fn merged_sources(&self, phi: VarId) -> Option<Value> {
        let mut joined = None::<Value>;
        for source in self.merge_sources(phi) {
            let value = self.values.get(*source)?;
            joined = Some(joined.map_or_else(|| value.clone(), |known| known.join(value)));
        }
        joined
    }

    /// The join of a merge's sources that are frame addresses.
    fn known_sources(&self, phi: VarId) -> Value {
        (self.merge_sources(phi).iter())
            .filter_map(|source| self.values.get(*source))
            .fold(Value::Points(BTreeSet::new()), |joined, value| {
                joined.join(value)
            })
    }

    /// One operation reading `var`, which holds `value`.
    fn read(&mut self, var: VarId, value: &Value, op: &SSAOp<VarId>, site: (OpId, u64, usize)) {
        let (id, block, index) = site;
        match op {
            // An ordered access is no exact load or store: it is opaque below (D842). A load reads
            // only its address, so `var` is it.
            SSAOp::Load {
                dst,
                ordering: r2il::AccessOrdering::Plain,
                ..
            } => {
                let width = self.func.var(*dst).size;
                match value.exact() {
                    Some(place) => self.access(place, id, block, index, width, false),
                    None => self.opaque(id, value, false),
                }
            }
            SSAOp::Store {
                addr,
                val,
                ordering: r2il::AccessOrdering::Plain,
                ..
            } => {
                self.store(*addr, *val);
                let refunded =
                    || call_push(self.func, block, index, *val, self.sinks.calls_refund_stack);
                if *addr == var && !refunded() {
                    let width = self.func.var(*val).size;
                    match value.exact() {
                        Some(place) => self.access(place, id, block, index, width, true),
                        None => self.opaque(id, value, true),
                    }
                }
            }
            SSAOp::Copy { dst, .. } | SSAOp::CallRestore { dst, .. } => {
                self.set(*dst, value.clone());
            }
            SSAOp::IntAdd { dst, a, b } | SSAOp::IntSub { dst, a, b } => {
                let subtract = matches!(op, SSAOp::IntSub { .. });
                let next = self.displaced(var, value, (*a, *b), subtract);
                self.set(*dst, next);
            }
            // Handed to a callee's position, it leaves by the callee's reach, the decision's to read.
            SSAOp::CallUse { storage, .. } => {
                match (self.sinks.callee_at)(block, index, *storage) {
                    Some(pair) => {
                        self.handed_on.insert(id, (pair, var));
                    }
                    None => self.escape(value),
                }
            }
            SSAOp::CallOther { .. } => self.escape(value),
            // An access no exact load or store states: through its address it stays in memory;
            // any other operand it reads is handed on.
            _ if memory_addresses(op).is_some() => {
                let addresses = memory_addresses(op).unwrap_or_default();
                if addresses.contains(&var) {
                    self.opaque(id, value, true);
                }
                let handed = op
                    .sources()
                    .any(|source| *source == var && !addresses.contains(source));
                if handed {
                    self.escape(value);
                }
            }
            // A truth value or a count: the address is only tested, and nothing of it is carried.
            SSAOp::CBranch { target, .. } if *target != var => {}
            // Only a select's condition is read here (its arms are a merge, `Uses`): it is tested.
            SSAOp::Select(_) => {}
            _ if op.value_use() == r2il::ValueUse::Tests => {}
            // Masked, mixed or narrowed, it points into what the address did, at no exact place
            // (the seal's provenance rule): its own uses decide what it reaches.
            _ if op.value_use() != r2il::ValueUse::Consumes => {
                if let Some(dst) = op.dst() {
                    self.set(*dst, value.degraded());
                }
            }
            // Default deny: a target, a return or an unmodelled use reaches every place.
            _ => self.points.set_whole(),
        }
    }

    fn access(&mut self, place: i64, op: OpId, block: u64, index: usize, width: u32, store: bool) {
        self.moved.insert(place);
        self.accesses.entry(place).or_default().push(Access {
            op,
            block,
            index,
            width,
            store,
        });
    }

    /// A frame address stored: carried by a place that may be promoted, else handed on.
    fn store(&mut self, addr: VarId, val: VarId) {
        let Some(address) = self.values.get(val).cloned() else {
            return;
        };
        let carries = |place: i64| self.carried.is_none_or(|carried| carried.contains(&place));
        let place = self.values.get(addr).map(Value::exact);
        // A place stored again holds what it held and the new address at no exact offset, so a
        // cursor stepped through memory settles (the widening).
        let widened = |known: Option<&Value>| match known {
            Some(known) if known.join(&address) != *known => known.join(&address.degraded()),
            Some(known) => known.clone(),
            None => address.clone(),
        };
        if let Some(Some(place)) = place {
            let joined = widened(self.stored.get(&place));
            self.stored.insert(place, joined);
        }
        match place {
            Some(Some(place)) if carries(place) => {
                self.carriers.insert(place);
                let joined = widened(self.held.get(&place));
                self.held.insert(place, joined);
                self.moved.insert(place);
            }
            Some(_) => self.escape(&address),
            None => self.deferred.push((val, addr)),
        }
    }

    /// Where `var`, holding `value`, is moved by the other operand of an add or subtract.
    fn displaced(
        &self,
        var: VarId,
        value: &Value,
        (a, b): (VarId, VarId),
        subtract: bool,
    ) -> Value {
        let other = if a == var { b } else { a };
        let Value::Points(points) = value else {
            return Value::Top;
        };
        if subtract && b == var {
            return value.degraded();
        }
        let amount = self.defs.constant(self.func, other);
        let up = !subtract && non_negative(self.func, self.defs, other);
        // Machine addresses are modular, as in the lifted arithmetic.
        let shift = |offset: i64, amount: i64| {
            if subtract {
                offset.wrapping_sub(amount)
            } else {
                offset.wrapping_add(amount)
            }
        };
        // An index's start moves with every constant, and one index that may be negative keeps
        // the sum `Either` (D731).
        let moved = points.iter().map(|point| match (*point, amount) {
            (Point::Exact(offset), Some(amount)) => Point::Exact(shift(offset, amount)),
            (Point::Indexed { from, up }, Some(amount)) => Point::Indexed {
                from: shift(from, amount),
                up,
            },
            (derived @ Point::Derived(_), _) => derived,
            (Point::Exact(from), None) => Point::Indexed { from, up },
            (Point::Indexed { from, up: prior }, None) => Point::Indexed {
                from,
                up: prior && up,
            },
        });
        Value::Points(moved.collect())
    }

    /// The merges with no value yet some of whose sources are frame addresses, in id order: the
    /// candidates a visit left, each source visit adding one, so O(candidates log) per call.
    fn partial_merges(&mut self) -> Vec<VarId> {
        let mut partial = std::mem::take(&mut self.merge_candidates);
        partial.retain(|dst| self.values.get(*dst).is_none());
        partial.sort_unstable();
        partial.dedup();
        partial
    }

    /// A tail transfer hands on what each register holds where it runs: the nearest definition up
    /// its dominator chain (D381), where SSA keeps the merge (D757).
    fn hand_to_tails(&mut self) {
        // A tail is an operation `defs` places in a lifted block.
        let mut tails = IdSet::<OpId>::new(self.func.id_limit());
        let calls = (self.site.calls.iter()).filter(|call| call.tail);
        tails.extend(
            calls
                .filter(|call| self.defs.position(call.op).is_some())
                .map(|call| call.op),
        );
        if tails.is_empty() {
            return;
        }
        let mut wanted = Wanted {
            registers: BTreeSet::new(),
            vars: IdSet::new(self.func.values().len()),
        };
        for (var, _) in self.values.iter().filter(|(var, _)| *var != self.entry_sp) {
            let storage = self.func.storage_of(var).filter(|storage| {
                storage.space == crate::CanonicalStorageSpace::Register
                    && !self.sinks.bases.contains(&Some(*storage))
            });
            if let Some(storage) = storage {
                wanted.registers.insert(storage);
                wanted.vars.insert(var);
            }
        }
        if wanted.vars.is_empty() {
            return;
        }
        let handed = (self.held_at_tails(&tails, &wanted).iter())
            .filter_map(|var| self.values.get(var).cloned())
            .collect::<Vec<_>>();
        for value in &handed {
            self.escape(value);
        }
    }

    /// The `wanted` values their registers hold before each tail operation: SSA renaming's preorder
    /// walk of the dominator tree. `O(blocks + ops + tails x registers + (values + ops) / 64)`.
    fn held_at_tails(&self, tails: &IdSet<OpId>, wanted: &Wanted) -> IdSet<VarId> {
        let mut held = IdSet::new(self.func.values().len());
        let mut holding = Holding::default();
        let mut path = Vec::<(u64, usize)>::new();
        let tree = self.func.domtree();
        for addr in tree.preorder() {
            while let Some(&(top, mark)) = path.last()
                && Some(top) != tree.idom(addr)
            {
                path.pop();
                holding.rewind(mark);
            }
            path.push((addr, holding.undo.len()));
            self.held_in_block(addr, (tails, wanted), &mut holding, &mut held);
        }
        held
    }

    /// One block of [`Self::held_at_tails`]: its merges, then its operations in order, each tail
    /// reading what `holding` states before it runs.
    fn held_in_block(
        &self,
        addr: u64,
        (tails, wanted): (&IdSet<OpId>, &Wanted),
        holding: &mut Holding,
        held: &mut IdSet<VarId>,
    ) {
        let Some(block) = self.func.get_block(addr) else {
            return;
        };
        let storage =
            |var: VarId| (self.func.storage_of(var)).filter(|at| wanted.registers.contains(at));
        for phi in block.phis() {
            holding.define(storage(phi.dst), phi.dst);
        }
        for (id, op) in block.sited() {
            if tails.contains(id) {
                held.extend(holding.wanted(&wanted.vars));
            }
            if let Some(var) = op.dst() {
                holding.define(storage(*var), *var);
            }
        }
    }

    /// The round's table: every escape no callee decides, and what the decision reads.
    fn finish(mut self) -> RoundTable {
        let opaque = std::mem::replace(&mut self.opaque, IdMap::new(0));
        self.points.opaque = opaque.into_iter().map(|(_, access)| access).collect();
        // The flag the walk kept is what its points state (D397).
        debug_assert_eq!(
            self.points.unplaced,
            self.points.whole
                || (self.points.opaque.iter())
                    .any(|access| matches!(access.origin, Origin::Unplaced))
                || self
                    .points
                    .reaching()
                    .any(|point| point.extent == Extent::Derived)
        );
        for (val, addr) in std::mem::take(&mut self.deferred) {
            if self.values.get(addr).is_none()
                && let Some(address) = self.values.get(val).cloned()
            {
                self.escape(&address);
            }
        }
        self.hand_to_tails();
        // A value only grows, so its last is every point a sink was handed.
        let handed_on = std::mem::replace(&mut self.handed_on, IdMap::new(0));
        let sinks = (handed_on.into_iter())
            .filter_map(|(_, (pair, var))| Some((pair, self.values.get(var)?.clone())))
            .collect();
        let stored = (std::mem::take(&mut self.stored).into_iter())
            .map(|(place, address)| {
                let widest =
                    (self.accesses.get(&place).into_iter().flatten()).map(|access| access.width);
                (place, (address, widest.max().unwrap_or(1)))
            })
            .collect();
        let stores = (self.accesses.iter()).flat_map(|(place, list)| {
            let stored = list.iter().filter(|access| access.store);
            stored.map(|access| (*place, place.saturating_add(i64::from(access.width))))
        });
        let above = stores
            .filter(|(_, high)| *high > 0)
            .map(|(low, high)| (low.max(0), high));
        self.points.incoming_stores = merged(above);
        self.points.call_bases = by_call(&self.site.calls, &self.values);
        // One set from no frame address was never visited; one merged from two paths may hold two.
        let place = |var: &VarId| self.values.get(*var).and_then(Value::exact);
        let placed = |var: &VarId| place(var).is_some();
        let same_place = |(one, other): &(VarId, VarId)| place(one) == place(other);
        if !self.sinks.stack_pointers.iter().all(placed)
            || !self.sinks.stack_pointer_joins.iter().all(same_place)
        {
            let moved = StackPointerPlaces::Unplaced(None);
            self.points.stack_pointer = self.points.stack_pointer.join(moved);
        }
        self.points.transfers = Some(self.site.transfers);
        RoundTable {
            points: self.points,
            sinks,
            stored,
            bases: (self.site.calls.iter())
                .map(|call| call.base(&self.values))
                .collect(),
            accesses: self.accesses,
            carriers: self.carriers,
            places: PlaceFacts::default(),
            reloads: Vec::new(),
        }
    }
}

/// The addresses an access other than a plain load or store reads (`r2ssa::OpSemantics`).
fn memory_addresses(op: &SSAOp<VarId>) -> Option<Vec<VarId>> {
    let semantics = op.semantics();
    let addresses = (semantics.memory.stated().into_iter())
        .flat_map(|effect| effect.addresses())
        .map(|(addr, _)| *addr)
        .collect::<Vec<_>>();
    (!addresses.is_empty()).then_some(addresses)
}

/// Whether a store is a call pushing its return address, which the callee refunds.
fn call_push(func: &SSAFunction, block: u64, index: usize, val: VarId, refunds: bool) -> bool {
    refunds
        && func.var(val).constant_bits().is_some()
        && func.get_block(block).is_some_and(|block| {
            block.ops()[index + 1..]
                .iter()
                .find(|op| !matches!(op, SSAOp::CallUse { .. }))
                .is_some_and(SSAOp::is_call)
        })
}

/// Whether a value is never negative: its top bit is proven clear (D731).
fn non_negative(func: &SSAFunction, defs: &Definitions, var: VarId) -> bool {
    let mut visits = CLEAR_TOP_VISITS;
    clear_top_bits(func, defs, var, &mut visits) >= 1
}

/// Values [`clear_top_bits`] visits for one question before it refuses, proving nothing.
const CLEAR_TOP_VISITS: u32 = 32;

/// How many of a value's most significant bits are proven zero, `O(visits)`; the rules are in
/// doc/adr-frame-model.md, "Upward indices".
fn clear_top_bits(func: &SSAFunction, defs: &Definitions, var: VarId, visits: &mut u32) -> u32 {
    let width = func.var(var).size * 8;
    if let Some(bits) = func.var(var).constant_bits() {
        return match width {
            1..64 => (bits & ((1 << width) - 1)).leading_zeros() - (64 - width),
            64 => bits.leading_zeros(),
            _ => 0,
        };
    }
    let Some(left) = visits.checked_sub(1) else {
        return 0;
    };
    *visits = left;
    let mut of = |var: &VarId| clear_top_bits(func, defs, *var, visits);
    let count = |var: &VarId| func.var(*var).constant_bits();
    let zeros = match defs.op(defs.copied(var)).map(|(_, op)| op) {
        Some(SSAOp::IntZExt { src, .. }) => width
            .checked_sub(func.var(*src).size * 8)
            .map_or(0, |fill| fill + of(src)),
        Some(SSAOp::IntAnd { a, b, .. }) => of(a).max(of(b)),
        Some(SSAOp::IntRight { a, b, .. }) => {
            let shift = count(b).map_or(0, |bits| bits.min(u64::from(width)) as u32);
            of(a) + shift
        }
        Some(SSAOp::IntLeft { a, b, .. }) => match count(b) {
            Some(shift) if shift < u64::from(width) => of(a).saturating_sub(shift as u32),
            _ => 0,
        },
        Some(SSAOp::IntMult { a, b, .. }) => (of(a) + of(b)).saturating_sub(width),
        _ => 0,
    };
    zeros.min(width)
}

/// Spans sorted with overlapping and touching ones joined. O(n log n).
fn merged(spans: impl Iterator<Item = (i64, i64)>) -> Vec<(i64, i64)> {
    let mut spans = spans.filter(|(low, high)| low < high).collect::<Vec<_>>();
    spans.sort_unstable();
    let mut out: Vec<(i64, i64)> = Vec::with_capacity(spans.len());
    for (low, high) in spans {
        match out.last_mut() {
            Some(last) if low <= last.1 => last.1 = last.1.max(high),
            _ => out.push((low, high)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn escaped(points: &[(i64, Extent)]) -> FramePoints {
        FramePoints {
            escaped: (points.iter())
                .map(|(at, extent)| FramePoint {
                    at: *at,
                    extent: *extent,
                })
                .collect(),
            ..FramePoints::default()
        }
    }

    /// `n` blocks in id order, each edge `(from, to)`: successors and predecessors.
    fn graph(n: usize, edges: &[(usize, usize)]) -> (Vec<Node>, Csr<Node, Node>, Csr<Node, Node>) {
        let pairs =
            (edges.iter()).map(|(from, to)| (Node::from_index(*from), Node::from_index(*to)));
        let successors = Csr::from_pairs(n, pairs.clone().collect::<Vec<_>>());
        let predecessors =
            Csr::from_pairs(n, pairs.map(|(from, to)| (to, from)).collect::<Vec<_>>());
        (
            (0..n).map(Node::from_index).collect(),
            successors,
            predecessors,
        )
    }

    /// An event's block, its position there and its key.
    type At = (Node, usize, usize);

    fn one_key(key: usize, keys: usize) -> Vec<u64> {
        let mut words = vec![0; keys.div_ceil(64)];
        words[key / 64] |= 1 << (key % 64);
        words
    }

    /// Whether a write of `key` reaches the event at `(block, at)` with no kill of it between, by
    /// the definition: a search over the blocks every path crosses whole.
    fn reached_by_paths(
        successors: &Csr<Node, Node>,
        events: &IdVec<Node, Vec<(usize, Event)>>,
        (block, at, key): At,
    ) -> bool {
        let kills = |event: &Event| matches!(event, Event::Kill(killed) if *killed == key);
        let writes = |event: &Event| matches!(event, Event::Write(set) if set[key / 64] >> (key % 64) & 1 == 1);
        let mut seen = vec![false; events.len()];
        let mut pending = Vec::new();
        for (node, list) in events.iter() {
            // The last write or kill of the key in a block decides what leaves it.
            let last = list
                .iter()
                .rev()
                .map(|(_, event)| event)
                .find(|event| kills(event) || writes(event));
            if last.is_some_and(writes) {
                pending.extend(successors.get(node).iter().copied());
            }
            // A write before the event in its own block, with no kill between.
            let before = list.iter().take(at).rev().map(|(_, event)| event);
            if node == block && before.take_while(|event| !kills(event)).any(writes) {
                return true;
            }
        }
        while let Some(node) = pending.pop() {
            let list = &events[node];
            if node == block && !list.iter().take(at).any(|(_, event)| kills(event)) {
                return true;
            }
            if !std::mem::replace(&mut seen[node.index()], true)
                && !list.iter().any(|(_, event)| kills(event))
            {
                pending.extend(successors.get(node).iter().copied());
            }
        }
        false
    }

    /// `key` and random others below `keys`.
    fn random_set(next: &mut impl FnMut(u64) -> u64, key: usize, keys: usize) -> Vec<u64> {
        let mut set = one_key(key, keys);
        set.iter_mut().for_each(|word| *word |= next(u64::MAX));
        let spare = keys % 64;
        if let (Some(last), true) = (set.last_mut(), spare > 0) {
            *last &= (1 << spare) - 1;
        }
        set
    }

    /// The fixpoint gives the kill-aware path union on graphs with cycles, self edges, blocks no
    /// edge reaches and keys across a word boundary (D427).
    #[test]
    fn reaching_rewrites_is_the_kill_aware_union_over_every_path() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move |bound: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % bound
        };
        for _ in 0..200 {
            let n = 1 + next(12) as usize;
            let keys = 1 + next(80) as usize;
            let edges = (0..next(24))
                .map(|_| (next(n as u64) as usize, next(n as u64) as usize))
                .collect::<Vec<_>>();
            let (order, successors, predecessors) = graph(n, &edges);
            let mut events = IdVec::from_fn(n, |_: Node| Vec::<(usize, Event)>::new());
            let mut loads = Vec::new();
            for _ in 0..next(16) {
                let node = Node::from_index(next(n as u64) as usize);
                let key = next(keys as u64) as usize;
                let at = events[node].len();
                let event = match next(3) {
                    0 => Event::Write(random_set(&mut next, key, keys)),
                    1 => Event::Kill(key),
                    _ => Event::Load(key, loads.len()),
                };
                loads.extend(matches!(event, Event::Load(..)).then_some((node, at, key)));
                events[node].push((at, event));
            }
            let expected = (loads.iter())
                .map(|load| reached_by_paths(&successors, &events, *load))
                .collect::<Vec<_>>();
            let none = vec![0u64; keys.div_ceil(64)];
            let solved = reaching_rewrites(
                (order.as_slice(), &successors, &predecessors),
                &mut events,
                (keys, (None, &none)),
                0,
            );
            let solved = solved.map(|solved| solved.reached);
            assert_eq!(solved, Some(expected), "{edges:?} {events:?}");
        }
    }

    /// One random event at the end of `node`: a write, a kill, a load, or a reload's format load
    /// and its call. Loads and format loads are recorded as `(node, at, key)`.
    fn push_random(
        next: &mut impl FnMut(u64) -> u64,
        (list, keys): (&mut Vec<(usize, Event)>, usize),
        (node, loads, formats): (Node, &mut Vec<At>, &mut Vec<At>),
    ) {
        let key = next(keys as u64) as usize;
        let at = list.len();
        match next(4) {
            0 => list.push((at, Event::Write(random_set(next, key, keys)))),
            1 => list.push((at, Event::Kill(key))),
            2 => {
                loads.push((node, at, key));
                list.push((at, Event::Load(key, loads.len() - 1)));
            }
            _ => {
                let slot = formats.len();
                formats.push((node, at, key));
                list.push((at, Event::Format(slot, key)));
                let (bounded, extra) = (random_set(next, key, keys), random_set(next, key, keys));
                let reloaded = Event::Reloaded {
                    slot,
                    bounded,
                    extra,
                };
                list.push((at + 1, reloaded));
            }
        }
    }

    /// `events` with each reload's call a plain write: `extra` included where `unset` says.
    fn as_writes(
        events: &IdVec<Node, Vec<(usize, Event)>>,
        unset: &[bool],
    ) -> IdVec<Node, Vec<(usize, Event)>> {
        let write = |event: &Event| match event {
            Event::Reloaded {
                slot,
                bounded,
                extra,
            } => {
                let mut set = bounded.clone();
                (unset[*slot]).then(|| or_into(&mut set, extra));
                Event::Write(set)
            }
            other => other.clone(),
        };
        IdVec::from_fn(events.len(), |node: Node| {
            (events[node].iter())
                .map(|(at, event)| (*at, write(event)))
                .collect()
        })
    }

    /// The least solution by the definition: the path search, each reload unset where its format
    /// load is reached, iterated from none unset to its fixpoint.
    fn least_by_paths(
        successors: &Csr<Node, Node>,
        events: &IdVec<Node, Vec<(usize, Event)>>,
        (loads, formats): (&[At], &[At]),
    ) -> Solved {
        let mut unset = vec![false; formats.len()];
        loop {
            let plain = as_writes(events, &unset);
            let reached = |at: &At| reached_by_paths(successors, &plain, *at);
            let next = formats.iter().map(reached).collect::<Vec<_>>();
            if next == unset {
                let held = unset.iter().map(|unset| !unset).collect();
                return Solved {
                    reached: loads.iter().map(reached).collect(),
                    held,
                };
            }
            unset = next;
        }
    }

    /// The least solution with reloads and an entry seed (D432), against [`least_by_paths`].
    #[test]
    fn reaching_rewrites_with_reloads_is_their_least_path_solution() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move |bound: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % bound
        };
        for _ in 0..300 {
            let n = 1 + next(10) as usize;
            let keys = 1 + next(70) as usize;
            let edges = (0..next(20))
                .map(|_| (next(n as u64) as usize, next(n as u64) as usize))
                .collect::<Vec<_>>();
            let (order, successors, predecessors) = graph(n, &edges);
            let first = next(keys as u64) as usize;
            let entry = random_set(&mut next, first, keys);
            // For the path search the root's seed is a write before its first event.
            let root = Node::from_index(0);
            let mut events = IdVec::from_fn(n, |_: Node| Vec::<(usize, Event)>::new());
            events[root].push((0, Event::Write(entry.clone())));
            let (mut loads, mut formats) = (Vec::new(), Vec::new());
            for _ in 0..next(16) {
                let node = Node::from_index(next(n as u64) as usize);
                let at = (node, &mut loads, &mut formats);
                push_random(&mut next, (&mut events[node], keys), at);
            }
            let expected = least_by_paths(&successors, &events, (&loads, &formats));
            events[root].remove(0);
            let solved = reaching_rewrites(
                (order.as_slice(), &successors, &predecessors),
                &mut events,
                (keys, (Some(root), &entry)),
                formats.len(),
            );
            assert_eq!(solved, Some(expected), "{edges:?} {events:?}");
        }
    }

    /// A write and a load of one key in each of four blocks, then a chain or a cycle of `n`
    /// blocks: the evaluations grow linearly in `n`.
    fn rewrite_evaluations(n: usize, cyclic: bool) -> usize {
        let mut edges = (0..n - 1).map(|at| (at, at + 1)).collect::<Vec<_>>();
        if cyclic {
            edges.push((n - 1, 0));
        }
        let (order, successors, predecessors) = graph(n, &edges);
        let mut events = IdVec::from_fn(n, |_: Node| Vec::<(usize, Event)>::new());
        for at in 0..4 {
            let node = Node::from_index(at * n / 4);
            events[node].push((0, Event::Load(at, at)));
            events[node].push((1, Event::Write(one_key(at, 4))));
        }
        REWRITE_EVALUATIONS.with(|count| count.set(0));
        let solved = reaching_rewrites(
            (order.as_slice(), &successors, &predecessors),
            &mut events,
            (4, (None, &[0])),
            0,
        );
        assert!(solved.is_some());
        REWRITE_EVALUATIONS.with(std::cell::Cell::get)
    }

    #[test]
    fn reaching_rewrites_grows_linearly_in_the_blocks() {
        for cyclic in [false, true] {
            let (one, two) = (
                rewrite_evaluations(256, cyclic),
                rewrite_evaluations(512, cyclic),
            );
            assert!(two < 3 * one, "cyclic {cyclic}: {one} then {two}");
        }
    }
    /// No object bound proves a canary unwritten: an index below the slot may reach it (D800); only
    /// an upward point at or above its end does not.
    #[test]
    fn an_indexed_point_below_a_slot_may_reach_it() {
        let points = escaped(&[(-64, Extent::Upward)]);
        assert!(points.may_reach_below(-8) && points.may_reach_below(-56));
        assert!(!points.may_reach_below(-72) && !points.may_reach_below(-64));
        assert!(escaped(&[(-4, Extent::Either)]).may_reach_below(-8));
        let opaque = |writes| FramePoints {
            opaque: vec![OpaqueAccess {
                op: OpId::from_index(0),
                origin: Origin::Points(vec![FramePoint {
                    at: -64,
                    extent: Extent::Either,
                }]),
                writes,
            }],
            ..FramePoints::default()
        };
        assert!(opaque(true).may_reach_below(-8) && !opaque(false).may_reach_below(-8));
    }

    /// A restatement keeps the canary's decision only on an equal projection (`FrameWalk::restate`):
    /// the lowest byte a writing or unplaced point reaches moves it; a load or a higher point does not.
    #[test]
    fn the_canary_projection_moves_with_a_writing_point_only() {
        let none = FramePoints::default().named();
        assert_ne!(escaped(&[(-64, Extent::Upward)]).named(), none);
        let unplaced = FramePoints {
            unplaced: true,
            ..FramePoints::default()
        };
        assert_ne!(unplaced.named(), none);
        let load = FramePoints {
            opaque: vec![OpaqueAccess {
                op: OpId::from_index(0),
                origin: Origin::Points(vec![FramePoint {
                    at: -64,
                    extent: Extent::Either,
                }]),
                writes: false,
            }],
            ..FramePoints::default()
        };
        assert_eq!(load.named(), none);
        let lowest = escaped(&[(-64, Extent::Upward), (-32, Extent::Upward)]).named();
        assert_eq!(lowest, escaped(&[(-64, Extent::Upward)]).named());
        assert_ne!(lowest, escaped(&[(-64, Extent::Either)]).named());
        assert_ne!(lowest, escaped(&[(-56, Extent::Upward)]).named());
    }

    /// An escape reaches out to a save on either side, and upward only from an upward point.
    #[test]
    fn a_save_bounds_what_an_escape_reaches() {
        let saves = BTreeSet::from([-24]);
        let either = escaped(&[(-40, Extent::Either)]);
        assert!(either.reaches(-48, &saves) && either.reaches(-32, &saves));
        assert!(!either.reaches(-16, &saves));
        let upward = escaped(&[(-40, Extent::Upward)]);
        assert!(!upward.reaches(-48, &saves) && upward.reaches(-32, &saves));
    }

    /// Default deny: a derived point, an unplaced access or the whole frame reach every place.
    #[test]
    fn a_derived_or_unplaced_point_reaches_every_place() {
        let none = BTreeSet::new();
        let mut derived = FramePoints::default();
        derived.leave(FramePoint {
            at: -40,
            extent: Extent::Derived,
        });
        assert!(derived.reaches(-200, &none));
        assert!(FramePoints::whole_frame().may_reach_below(i64::MIN));
        assert!(!FramePoints::whole_frame().stack_pointer_placed());
        let opaque = FramePoints {
            opaque: vec![OpaqueAccess {
                op: OpId::from_index(0),
                origin: Origin::Unplaced,
                writes: true,
            }],
            unplaced: true,
            ..FramePoints::default()
        };
        assert!(opaque.unplaced() && opaque.reaches(-8, &none));
        assert!(!FramePoints::default().reaches(-8, &none));
    }

    /// D738: a place is unwritten up to its widest access while no escaped point reaches it and no
    /// call's write reaches its load; a user operation handed nothing, no register holding it, keeps it.
    #[test]
    fn a_place_is_unwritten_only_where_no_call_or_escape_reaches_it() {
        use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};
        let points = |between: Vec<R2ILOp>| {
            let mut block = R2ILBlock::new(0x1100, 4);
            for (at, below) in [(0x10, 16), (0x18, 32)] {
                block.push(R2ILOp::IntSub {
                    dst: Varnode::unique(at, 8),
                    a: Varnode::register(16, 8),
                    b: Varnode::constant(below, 8),
                });
            }
            block.push(R2ILOp::Store {
                space: SpaceId::Ram,
                addr: Varnode::unique(0x10, 8),
                val: Varnode::register(0, 8),
                ordering: r2il::AccessOrdering::Plain,
            });
            for op in between {
                block.push(op);
            }
            block.push(R2ILOp::Load {
                dst: Varnode::register(0, 8),
                space: SpaceId::Ram,
                addr: Varnode::unique(0x10, 8),
                ordering: r2il::AccessOrdering::Plain,
            });
            block.push(R2ILOp::Return {
                target: Varnode::register(8, 8),
            });
            points_of(&[block])
        };
        let alone = points(Vec::new());
        assert!(alone.unwritten(-16, 8) && !alone.unwritten(-16, 16) && !alone.unwritten(-8, 8));
        let escape = R2ILOp::CallOther {
            output: None,
            userop: 0,
            inputs: vec![Varnode::unique(0x18, 8)],
        };
        assert!(!points(vec![escape]).unwritten(-16, 8));
        let unstated = R2ILOp::CallOther {
            output: None,
            userop: 0,
            inputs: Vec::new(),
        };
        assert!(
            points(vec![unstated]).unwritten(-16, 8),
            "no register holds it"
        );
        let call = R2ILOp::Call {
            target: Varnode::constant(0x2000, 8),
        };
        assert!(!points(vec![call]).unwritten(-16, 8));
    }

    /// D738: under a convention a call reads its arguments alone, so a frame address another register
    /// holds escapes to no call; `syscall` may write through every register, yet no call is handed it.
    #[test]
    fn a_register_holding_a_frame_address_hands_it_to_a_call_only_where_one_may_read_it() {
        use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};
        let points = |conventions: Option<crate::Conventions>, user_op: bool| {
            let mut block = R2ILBlock::new(0x1100, 4);
            block.push(R2ILOp::IntSub {
                dst: Varnode::unique(0x10, 8),
                a: Varnode::register(16, 8),
                b: Varnode::constant(16, 8),
            });
            block.push(R2ILOp::Store {
                space: SpaceId::Ram,
                addr: Varnode::unique(0x10, 8),
                val: Varnode::register(0, 8),
                ordering: r2il::AccessOrdering::Plain,
            });
            block.push(R2ILOp::Copy {
                dst: Varnode::register(0x80, 8),
                src: Varnode::unique(0x10, 8),
            });
            block.push(R2ILOp::Load {
                dst: Varnode::register(0, 8),
                space: SpaceId::Ram,
                addr: Varnode::unique(0x10, 8),
                ordering: r2il::AccessOrdering::Plain,
            });
            block.push(if user_op {
                R2ILOp::CallOther {
                    output: None,
                    userop: 0,
                    inputs: Vec::new(),
                }
            } else {
                R2ILOp::Call {
                    target: Varnode::constant(0x2000, 8),
                }
            });
            block.push(R2ILOp::Return {
                target: Varnode::register(8, 8),
            });
            let points = points_under(&[block], conventions);
            (points.unwritten(-16, 8), points.escaped.is_empty())
        };
        let register = |offset| crate::CanonicalStorageId {
            space: crate::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let under = || crate::testing::conventions_reading([], [], [register(0), register(8)]);
        assert_eq!(points(under(), false), (true, true), "no call reads it");
        assert_eq!(
            points(None, false),
            (false, false),
            "with no convention a call reads every register"
        );
        assert_eq!(points(under(), true), (false, true), "syscall");
    }

    /// D738: a frame address a register holds, derived by more than offset arithmetic, places
    /// nothing `syscall` may write through: the frame is unplaced, as an escaped one leaves it.
    #[test]
    fn a_derived_frame_address_syscall_may_write_through_unplaces_the_frame() {
        use r2il::{R2ILBlock, R2ILOp, Varnode};
        let mut block = R2ILBlock::new(0x1100, 4);
        block.push(R2ILOp::IntSub {
            dst: Varnode::unique(0x10, 8),
            a: Varnode::register(16, 8),
            b: Varnode::constant(16, 8),
        });
        block.push(R2ILOp::IntAnd {
            dst: Varnode::register(0x80, 8),
            a: Varnode::unique(0x10, 8),
            b: Varnode::constant(!0xf, 8),
        });
        block.push(R2ILOp::CallOther {
            output: None,
            userop: 0,
            inputs: Vec::new(),
        });
        block.push(R2ILOp::Return {
            target: Varnode::register(8, 8),
        });
        let points = points_under(&[block], None);
        assert!(points.escaped.is_empty(), "no call is handed it");
        assert!(!points.unstated.is_empty());
        assert!(points.unplaced());
    }

    /// D738: an entry something branches back to fixes no place, so a frame address `syscall` may
    /// write through there reaches the whole frame, as an escaped one does.
    #[test]
    fn a_reentered_entry_syscall_may_write_through_is_the_whole_frame() {
        use r2il::{R2ILBlock, R2ILOp, Varnode};
        let points = |reentered: bool| {
            let mut entry = R2ILBlock::new(0x1100, 4);
            entry.push(R2ILOp::IntSub {
                dst: Varnode::register(0x80, 8),
                a: Varnode::register(16, 8),
                b: Varnode::constant(16, 8),
            });
            entry.push(R2ILOp::CallOther {
                output: None,
                userop: 0,
                inputs: Vec::new(),
            });
            entry.push(R2ILOp::CBranch {
                target: Varnode::ram(if reentered { 0x1100 } else { 0x1104 }, 8),
                cond: Varnode::register(0, 1),
            });
            let mut exit = R2ILBlock::new(0x1104, 4);
            exit.push(R2ILOp::Return {
                target: Varnode::register(8, 8),
            });
            points_under(&[entry, exit], None)
        };
        assert!(!points(false).whole);
        let reentered = points(true);
        assert!(reentered.escaped.is_empty() && reentered.whole);
    }

    /// The extent each frame point an access or escape states has, by entry offset.
    fn extents_of(blocks: &[r2il::R2ILBlock]) -> BTreeMap<i64, BTreeSet<Extent>> {
        let points = points_of(blocks);
        let mut extents = BTreeMap::<i64, BTreeSet<Extent>>::new();
        for point in points.reaching() {
            extents.entry(point.at).or_default().insert(point.extent);
        }
        extents
    }

    fn points_of(blocks: &[r2il::R2ILBlock]) -> FramePoints {
        points_under(blocks, None)
    }

    /// [`points_of`] under `conventions`.
    fn points_under(
        blocks: &[r2il::R2ILBlock],
        conventions: Option<crate::Conventions>,
    ) -> FramePoints {
        let artifact = artifact_under(blocks, conventions).expect("artifact");
        let function = artifact.function();
        function.frame_points().expect("walked frame").clone()
    }

    /// The artifact of `blocks` under `conventions`, or none where the body is refused.
    fn artifact_under(
        blocks: &[r2il::R2ILBlock],
        conventions: Option<crate::Conventions>,
    ) -> Option<crate::SsaArtifact> {
        use r2il::{ArchSpec, RegisterDef};
        let mut arch = ArchSpec::new("aarch64");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("x0", 0, 8));
        arch.add_register(RegisterDef::new("x1", 8, 8));
        arch.add_register(RegisterDef::new("w1", 8, 4));
        arch.add_register(RegisterDef::new("sp", 16, 8));
        let register = |offset| crate::CanonicalStorageId {
            space: crate::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let parameters = [0, 1].map(|index: u32| {
            crate::SourceAbiParameterSpec::new(
                index,
                register(u64::from(index) * 8),
                r2source::SourceSlot::integer(index),
            )
        });
        let interface = crate::SourceFunctionInterface::new_exact(
            b"non-negative-index".to_vec(),
            r2source::ConventionId::Aapcs64,
            parameters,
            crate::SourceFunctionReturn::Void,
            [],
        )
        .and_then(|interface| interface.with_stack_pointer_storage(register(16)))
        .expect("exact interface");
        let arch = crate::Arch::from(arch);
        crate::testing::prepared_under(blocks, &arch, Some(interface), Vec::new(), conventions)
    }

    /// One step over a local at `sp - 16` and the slot of a pointer at `sp - 8`.
    #[derive(Clone, Copy)]
    enum Pointer {
        /// The slot takes the local's address, or what `x0` holds at entry.
        Local,
        Other,
        /// `x1` takes the slot's value, or the local's address.
        Load,
        Direct,
        /// A store through `x1`.
        Write,
    }

    /// One block of those steps at `at`; its temporaries are its own.
    fn pointer_block(at: u64, steps: &[Pointer]) -> r2il::R2ILBlock {
        use r2il::{R2ILOp, SpaceId, Varnode};
        let ordering = r2il::AccessOrdering::Plain;
        let space = SpaceId::Ram;
        let (local, slot) = (Varnode::unique(0x100, 8), Varnode::unique(0x200, 8));
        let pointer = Varnode::register(8, 8);
        let mut block = r2il::R2ILBlock::new(at, 4);
        for (dst, below) in [(&local, 16), (&slot, 8)] {
            block.push(R2ILOp::IntSub {
                dst: dst.clone(),
                a: Varnode::register(16, 8),
                b: Varnode::constant(below, 8),
            });
        }
        let store = |addr: &Varnode, val: Varnode| R2ILOp::Store {
            space,
            addr: addr.clone(),
            val,
            ordering,
        };
        for step in steps {
            block.push(match step {
                Pointer::Local => store(&slot, local.clone()),
                Pointer::Other => store(&slot, Varnode::register(0, 8)),
                Pointer::Load => R2ILOp::Load {
                    dst: pointer.clone(),
                    space,
                    addr: slot.clone(),
                    ordering,
                },
                Pointer::Direct => R2ILOp::Copy {
                    dst: pointer.clone(),
                    src: local.clone(),
                },
                Pointer::Write => store(&pointer, Varnode::constant(7, 8)),
            });
        }
        block
    }

    /// D986: a load from a slot is an address at no exact place where a store of something else, or
    /// no store, reaches it too; a store another one hides is no source.
    #[test]
    fn a_load_from_a_slot_has_the_stores_that_reach_it_as_its_sources() {
        use Pointer::{Direct, Load, Local, Other, Write};
        type Blocks = [&'static [Pointer]; 3];
        let cases: [(&str, Blocks, &[i64]); 6] = [
            ("two arms", [&[Local], &[Other], &[Load, Write]], &[]),
            ("no store on a path", [&[], &[Local], &[Load, Write]], &[]),
            (
                "the other last",
                [&[Local, Other], &[], &[Load, Write]],
                &[-8],
            ),
            (
                "the local last",
                [&[Other, Local], &[], &[Load, Write]],
                &[-16, -8],
            ),
            (
                "both arms the local",
                [&[Local], &[Local], &[Load, Write]],
                &[-16, -8],
            ),
            (
                "a loaded and a direct address",
                [&[Local, Load], &[Direct], &[Write]],
                &[-16, -8],
            ),
        ];
        for (name, [head, arm, join], promoted) in cases {
            let mut head = pointer_block(0x1000, head);
            head.push(r2il::R2ILOp::CBranch {
                target: r2il::Varnode::constant(0x1008, 8),
                cond: r2il::Varnode::register(0, 1),
            });
            let mut join = pointer_block(0x1008, join);
            join.push(r2il::R2ILOp::Return {
                target: r2il::Varnode::constant(0, 8),
            });
            let points = points_of(&[head, pointer_block(0x1004, arm), join]);
            let found = points.promoted.iter().copied().collect::<Vec<_>>();
            assert_eq!(found, promoted, "{name}: {points:?}");
            assert_eq!(points.unplaced(), promoted.is_empty(), "{name}: {points:?}");
        }
    }

    /// Each way to change the slot, or a part of it, that no plain store of its whole width states.
    fn other_writes() -> Vec<(&'static str, Vec<r2il::R2ILOp>)> {
        use r2il::{AtomicAccess, AtomicFetchOp, AtomicUpdate, BlockTransfer, BlockTransferKind};
        use r2il::{MemoryOrdering, R2ILOp, SpaceId, Varnode};
        let space = SpaceId::Ram;
        let (local, slot) = (Varnode::unique(0x100, 8), Varnode::unique(0x200, 8));
        let (between, other) = (Varnode::unique(0x300, 8), Varnode::register(0, 8));
        let ordering = MemoryOrdering::SeqCst;
        let store = |addr: &Varnode, size| R2ILOp::Store {
            space,
            addr: addr.clone(),
            val: Varnode::register(0, size),
            ordering: r2il::AccessOrdering::Plain,
        };
        let fill = |from: &Varnode, count| {
            R2ILOp::BlockTransfer(Box::new(BlockTransfer {
                space,
                kind: BlockTransferKind::Fill,
                destination: from.clone(),
                source: other.clone(),
                count: Varnode::constant(count, 8),
                direction: Varnode::constant(0, 1),
                element_size: 8,
                answer: None,
            }))
        };
        let below = R2ILOp::IntSub {
            dst: between.clone(),
            a: Varnode::register(16, 8),
            b: Varnode::constant(12, 8),
        };
        let swap = R2ILOp::Atomic(Box::new(AtomicAccess {
            dst: Varnode::unique(0x400, 8),
            space,
            addr: slot.clone(),
            ordering,
            update: AtomicUpdate::Fetch {
                op: AtomicFetchOp::Swap,
                operand: other.clone(),
            },
        }));
        let conditional = R2ILOp::StoreConditional {
            result: None,
            space,
            addr: slot.clone(),
            val: other.clone(),
            ordering,
        };
        let handed = R2ILOp::Copy {
            dst: other.clone(),
            src: slot.clone(),
        };
        let call = R2ILOp::Call {
            target: Varnode::constant(0x2000, 8),
        };
        vec![
            ("one byte", vec![store(&slot, 1)]),
            ("two bytes", vec![store(&slot, 2)]),
            ("four bytes", vec![store(&slot, 4)]),
            ("across its start", vec![below, store(&between, 8)]),
            ("both places at once", vec![store(&local, 16)]),
            ("a fill of it", vec![fill(&slot, 1)]),
            ("a fill from below it", vec![fill(&local, 2)]),
            ("an atomic swap", vec![swap]),
            ("a conditional store", vec![conditional]),
            ("a callee handed it", vec![handed, call]),
        ]
    }

    /// The flow takes a narrow store for a whole one and sees no block transfer, atomic or call: a
    /// slot changed by one is refused by its widths or its reach, and the local stays with it.
    #[test]
    fn a_slot_written_in_another_way_is_not_promoted() {
        use Pointer::{Load, Local, Write};
        let promoted = |on_every_path: bool, change: &[r2il::R2ILOp]| {
            let mut head = pointer_block(0x1000, &[Local]);
            let (mut arm, mut join) = (pointer_block(0x1004, &[]), pointer_block(0x1008, &[]));
            head.push(r2il::R2ILOp::CBranch {
                target: r2il::Varnode::constant(0x1008, 8),
                cond: r2il::Varnode::register(0, 1),
            });
            let changed = if on_every_path { &mut join } else { &mut arm };
            change.iter().for_each(|op| changed.push(op.clone()));
            for op in pointer_block(0x1008, &[Load, Write]).ops {
                join.push(op);
            }
            join.push(r2il::R2ILOp::Return {
                target: r2il::Varnode::constant(0, 8),
            });
            points_of(&[head, arm, join]).promoted
        };
        for on_every_path in [false, true] {
            let whole = promoted(on_every_path, &[]);
            assert_eq!(whole, BTreeSet::from([-16, -8]), "no other write");
            for (name, change) in other_writes() {
                let found = promoted(on_every_path, &change);
                assert!(found.is_empty(), "{name}, {on_every_path}: {found:?}");
            }
        }
    }

    /// A drawn graph whose blocks store the slot, load it and write through what was loaded.
    #[derive(Default)]
    struct DrawnSlot {
        edges: Vec<(usize, usize)>,
        steps: Vec<(crate::dense::Node, usize, super::slots::Step)>,
        blocks: Vec<r2il::R2ILBlock>,
    }

    /// Each block falls to the next and may branch to any but the entry.
    fn drawn_slot(draw: &mut impl FnMut(usize) -> usize) -> DrawnSlot {
        use super::slots::{Sources, Step};
        let load = Step::Load(VarId::from_index(0));
        let choices: [(&[Pointer], Step); 4] = [
            (&[Pointer::Local], Step::Store(Sources::ADDRESS)),
            (&[Pointer::Other], Step::Store(Sources::OTHER)),
            (&[Pointer::Load, Pointer::Write], load),
            (&[Pointer::Load, Pointer::Write], load),
        ];
        let mut slot = DrawnSlot::default();
        let count = 2 + draw(5);
        for at in 0..count {
            let node = crate::dense::Node::from_index(at);
            let drawn = (0..draw(4)).map(|_| choices[draw(4)]).collect::<Vec<_>>();
            let steps = drawn.iter().enumerate();
            (slot.steps).extend(steps.map(|(index, (_, step))| (node, index, *step)));
            let mut list = vec![Pointer::Direct];
            list.extend(drawn.iter().flat_map(|(pointers, _)| *pointers));
            let mut block = pointer_block(0x1000 + 4 * at as u64, &list);
            let to = 1 + draw(count - 1);
            let last = at + 1 == count;
            block.push(match last {
                true => r2il::R2ILOp::Return {
                    target: r2il::Varnode::constant(0, 8),
                },
                false => r2il::R2ILOp::CBranch {
                    target: r2il::Varnode::constant(0x1000 + 4 * to as u64, 8),
                    cond: r2il::Varnode::register(0, 1),
                },
            });
            let edges = [(at, at + 1), (at, to)];
            slot.edges.extend(edges.iter().filter(|_| !last));
            slot.blocks.push(block);
        }
        slot
    }

    /// D986 on 600 drawn graphs: the slots are promoted unless a load of the slot is reached by the
    /// local's address on one path and by something else, a store or the entry, on another.
    #[test]
    fn a_slot_is_promoted_unless_a_path_to_a_load_brings_something_else() {
        use super::slots::{Step, tests::by_paths};
        let mut draw = super::slots::tests::drawn();
        let mut seen = [0usize; 2];
        for _ in 0..600 {
            let DrawnSlot {
                edges,
                steps,
                blocks,
            } = drawn_slot(&mut draw);
            let mut loads = (steps.iter()).filter(|(.., step)| matches!(step, Step::Load(_)));
            let mixed = loads.any(|(node, index, _)| {
                let found = by_paths(&edges, &steps, (node.index(), *index));
                found.address && found.other
            });
            let points = points_of(&blocks);
            let case = format!("{steps:?} over {edges:?}: {points:?}");
            assert_eq!(points.unplaced(), mixed, "{case}");
            let promoted = !mixed && !steps.is_empty();
            assert_eq!(points.promoted.contains(&-8), promoted, "{case}");
            seen[usize::from(mixed)] += 1;
        }
        assert!(seen.iter().all(|seen| *seen > 50), "{seen:?}");
    }

    /// D731: `zext32(w1) << 32` and `(x1 & INT64_MAX) * 2` may set the top bit, so are no upward
    /// index; `zext32(w1) << 3` and `zext32(w1) * 24` cannot, and stay upward.
    #[test]
    fn a_shift_or_multiple_that_may_set_the_top_bit_is_no_upward_index() {
        use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntZExt {
            dst: Varnode::unique(0x08, 8),
            src: Varnode::register(8, 4),
        });
        block.push(R2ILOp::IntAnd {
            dst: Varnode::unique(0x10, 8),
            a: Varnode::register(8, 8),
            b: Varnode::constant(0x7fff_ffff_ffff_ffff, 8),
        });
        let indices = [
            (0x40, 0x08, true, 32),
            (0x80, 0x10, false, 2),
            (0xc0, 0x08, true, 3),
            (0x100, 0x08, false, 24),
        ];
        for (below, operand, shift, by) in indices {
            let (a, b) = (Varnode::unique(operand, 8), Varnode::constant(by, 8));
            let scaled = Varnode::unique(0x1000 + below, 8);
            block.push(if shift {
                R2ILOp::IntLeft {
                    dst: scaled.clone(),
                    a,
                    b,
                }
            } else {
                R2ILOp::IntMult {
                    dst: scaled.clone(),
                    a,
                    b,
                }
            });
            let base = Varnode::unique(0x2000 + below, 8);
            block.push(R2ILOp::IntSub {
                dst: base.clone(),
                a: Varnode::register(16, 8),
                b: Varnode::constant(below, 8),
            });
            let address = Varnode::unique(0x3000 + below, 8);
            block.push(R2ILOp::IntAdd {
                dst: address.clone(),
                a: base,
                b: scaled,
            });
            block.push(R2ILOp::Store {
                space: SpaceId::Ram,
                addr: address,
                val: Varnode::constant(0, 8),
                ordering: r2il::AccessOrdering::Plain,
            });
        }
        let extents = extents_of(&[block]);
        let at = |below: i64| extents.get(&-below).cloned().unwrap_or_default();
        assert_eq!(at(0x40), BTreeSet::from([Extent::Either]), "{extents:?}");
        assert_eq!(at(0x80), BTreeSet::from([Extent::Either]), "{extents:?}");
        assert_eq!(at(0xc0), BTreeSet::from([Extent::Upward]), "{extents:?}");
        assert_eq!(at(0x100), BTreeSet::from([Extent::Upward]), "{extents:?}");
    }

    /// The extents of one store through `sp - 0x40` moved by each step; `unique[0x10]` is
    /// `zext32(w1) << 3`.
    fn stored_through(steps: &[(bool, r2il::Varnode)]) -> BTreeMap<i64, BTreeSet<Extent>> {
        use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntZExt {
            dst: Varnode::unique(0x08, 8),
            src: Varnode::register(8, 4),
        });
        block.push(R2ILOp::IntLeft {
            dst: Varnode::unique(0x10, 8),
            a: Varnode::unique(0x08, 8),
            b: Varnode::constant(3, 8),
        });
        let mut address = Varnode::unique(0x100, 8);
        block.push(R2ILOp::IntSub {
            dst: address.clone(),
            a: Varnode::register(16, 8),
            b: Varnode::constant(0x40, 8),
        });
        for (at, (subtract, by)) in (0x108..).step_by(8).zip(steps) {
            let (dst, a, b) = (Varnode::unique(at, 8), address, by.clone());
            block.push(if *subtract {
                R2ILOp::IntSub {
                    dst: dst.clone(),
                    a,
                    b,
                }
            } else {
                R2ILOp::IntAdd {
                    dst: dst.clone(),
                    a,
                    b,
                }
            });
            address = dst;
        }
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: address,
            val: Varnode::constant(0, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        extents_of(&[block])
    }

    /// D731: an index that may be negative stays `Either` when a non-negative one follows it.
    #[test]
    fn a_signed_index_is_not_made_upward_by_a_later_one() {
        use r2il::Varnode;
        let scaled = Varnode::unique(0x10, 8);
        let signed = stored_through(&[(false, Varnode::register(0, 8)), (false, scaled.clone())]);
        assert_eq!(
            signed,
            BTreeMap::from([(-0x40, BTreeSet::from([Extent::Either]))])
        );
        let upward = stored_through(&[(false, scaled.clone()), (false, scaled)]);
        assert_eq!(
            upward,
            BTreeMap::from([(-0x40, BTreeSet::from([Extent::Upward]))])
        );
    }

    /// D731: a constant after an upward index moves where the index starts, either way.
    #[test]
    fn a_constant_after_an_upward_index_moves_its_start() {
        use r2il::Varnode;
        let scaled = Varnode::unique(0x10, 8);
        let eight = Varnode::constant(8, 8);
        let below = stored_through(&[(false, scaled.clone()), (true, eight.clone())]);
        assert_eq!(
            below,
            BTreeMap::from([(-0x48, BTreeSet::from([Extent::Upward]))])
        );
        let above = stored_through(&[(false, scaled), (false, eight)]);
        assert_eq!(
            above,
            BTreeMap::from([(-0x38, BTreeSet::from([Extent::Upward]))])
        );
    }

    /// D755: `sp - (1 << 12) - 0xd70` is the exact place -0x1d70, no index from -0xd70, so the
    /// address stored away leaves there.
    #[test]
    fn a_shifted_immediate_is_no_index() {
        use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntLeft {
            dst: Varnode::unique(0, 8),
            a: Varnode::constant(1, 8),
            b: Varnode::constant(0xc, 4),
        });
        block.push(R2ILOp::IntSub {
            dst: Varnode::unique(0x100, 8),
            a: Varnode::register(16, 8),
            b: Varnode::unique(0, 8),
        });
        block.push(R2ILOp::IntSub {
            dst: Varnode::unique(0x108, 8),
            a: Varnode::unique(0x100, 8),
            b: Varnode::constant(0xd70, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::register(0, 8),
            val: Varnode::unique(0x108, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        assert_eq!(
            extents_of(&[block]),
            BTreeMap::from([(-0x1d70, BTreeSet::from([Extent::Either]))])
        );
    }

    /// D755: a stack pointer stepped down in a loop (`alloca` in a loop) holds no exact place: the
    /// frame is dynamic at the loop's head and every place may be reached.
    #[test]
    fn a_stack_pointer_moved_in_a_loop_is_a_dynamic_frame() {
        use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};
        let sp = Varnode::register(16, 8);
        let step = R2ILOp::IntSub {
            dst: sp.clone(),
            a: sp.clone(),
            b: Varnode::constant(0x10, 8),
        };
        let mut entry = R2ILBlock::new(0x1000, 4);
        entry.push(step.clone());
        let mut body = R2ILBlock::new(0x1004, 4);
        body.push(step);
        body.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: sp,
            val: Varnode::constant(0, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        body.push(R2ILOp::IntNotEqual {
            dst: Varnode::unique(0x200, 1),
            a: Varnode::register(8, 8),
            b: Varnode::constant(0, 8),
        });
        body.push(R2ILOp::CBranch {
            target: Varnode::ram(0x1004, 8),
            cond: Varnode::unique(0x200, 1),
        });
        let mut exit = R2ILBlock::new(0x1008, 4);
        exit.push(R2ILOp::Return {
            target: Varnode::register(8, 8),
        });
        let points = points_of(&[entry, body, exit]);
        assert_eq!(
            points.dynamic_frame(),
            Some(DynamicFrame {
                instruction: 0x1004
            })
        );
        assert!(points.whole);
    }

    /// `if (c) alloca(16)`: after the merge the stack pointer has two known places. No amount is
    /// unstated, so the frame is not dynamic, and still no one place holds (D996).
    #[test]
    fn a_stack_pointer_merged_from_two_places_has_no_one_place() {
        use r2il::{R2ILBlock, R2ILOp, Varnode};
        let sp = Varnode::register(16, 8);
        let moved_on_one_path = |amount| {
            let mut entry = R2ILBlock::new(0x1000, 4);
            entry.push(R2ILOp::IntNotEqual {
                dst: Varnode::unique(0x200, 1),
                a: Varnode::register(8, 8),
                b: Varnode::constant(0, 8),
            });
            entry.push(R2ILOp::CBranch {
                target: Varnode::ram(0x1008, 8),
                cond: Varnode::unique(0x200, 1),
            });
            let mut block = R2ILBlock::new(0x1004, 4);
            block.push(R2ILOp::IntSub {
                dst: sp.clone(),
                a: sp.clone(),
                b: Varnode::constant(amount, 8),
            });
            let mut exit = R2ILBlock::new(0x1008, 4);
            exit.push(R2ILOp::Store {
                space: r2il::SpaceId::Ram,
                addr: sp.clone(),
                val: Varnode::constant(0, 8),
                ordering: r2il::AccessOrdering::Plain,
            });
            exit.push(R2ILOp::Return {
                target: Varnode::register(8, 8),
            });
            points_of(&[entry, block, exit])
        };
        assert!(moved_on_one_path(0).stack_pointer_placed());
        let points = moved_on_one_path(16);
        assert!(!points.stack_pointer_placed(), "{points:?}");
        assert_eq!(points.dynamic_frame(), None);
    }

    /// The stack pointer copied from a register that holds two places has two, with no two edges
    /// that bring it different stack pointers (D996).
    #[test]
    fn a_stack_pointer_copied_from_a_merge_of_two_places_has_no_one_place() {
        let copied = |amount| {
            let moved = vec![r2il::R2ILOp::IntSub {
                dst: r2il::Varnode::register(0, 8),
                a: r2il::Varnode::register(0, 8),
                b: r2il::Varnode::constant(amount, 8),
            }];
            placed_after(0x1008, [moved, leaves(), leaves()])
        };
        assert!(copied(0));
        assert!(!copied(16));
    }

    /// `first` branches to `target`; each later block holds `ops`, 4 bytes apart (D996).
    fn placed_after(target: u64, blocks: [Vec<r2il::R2ILOp>; 3]) -> bool {
        points_of(&body_after(target, blocks)).stack_pointer_placed()
    }

    fn body_after(target: u64, blocks: [Vec<r2il::R2ILOp>; 3]) -> Vec<r2il::R2ILBlock> {
        use r2il::{R2ILBlock, R2ILOp, Varnode};
        let mut first = R2ILBlock::new(0x1000, 4);
        first.push(R2ILOp::Copy {
            dst: Varnode::register(0, 8),
            src: Varnode::register(16, 8),
        });
        first.push(taken_to(target));
        let mut body = vec![first];
        for (addr, ops) in (0x1004..).step_by(4).zip(blocks) {
            let mut block = R2ILBlock::new(addr, 4);
            ops.into_iter().for_each(|op| block.push(op));
            body.push(block);
        }
        body
    }

    /// A branch to `target` on a condition nothing decides.
    fn taken_to(target: u64) -> r2il::R2ILOp {
        r2il::R2ILOp::CBranch {
            target: r2il::Varnode::ram(target, 8),
            cond: r2il::Varnode::register(8, 1),
        }
    }

    /// `sp = x0 - amount`, where `x0` holds the entry stack pointer: reads no stack pointer.
    fn set_below(amount: u64) -> r2il::R2ILOp {
        r2il::R2ILOp::IntSub {
            dst: r2il::Varnode::register(16, 8),
            a: r2il::Varnode::register(0, 8),
            b: r2il::Varnode::constant(amount, 8),
        }
    }

    fn returns() -> r2il::R2ILOp {
        r2il::R2ILOp::Return {
            target: r2il::Varnode::register(8, 8),
        }
    }

    /// Sets the stack pointer anew and returns: reads none that enters the block.
    fn leaves() -> Vec<r2il::R2ILOp> {
        vec![set_below(0), returns()]
    }

    /// A block that never returns is entered as any other: one edge gives one place, two edges
    /// from two places give two (D996).
    #[test]
    fn a_block_that_never_returns_is_entered_at_one_place_or_refused() {
        // The last block has no successor. The one at 0x1004 moves the stack pointer.
        let aborting = |moved| {
            let fork = vec![set_below(moved), taken_to(0x100c)];
            placed_after(0x100c, [fork, leaves(), vec![set_below(0)]])
        };
        assert!(aborting(0));
        assert!(!aborting(16));
        let alone = [vec![taken_to(0x100c)], vec![returns()], vec![set_below(16)]];
        assert!(placed_after(0x1008, alone));
    }

    /// Where a convention states what a return reads, a merge of the stack pointer before a block
    /// that sets it anew has no phi: only the edges show its two places (D996).
    #[test]
    fn two_places_that_meet_where_nothing_reads_the_merge_are_no_one_place() {
        use crate::{CanonicalStorageId, CanonicalStorageSpace::Register};
        let register = |offset| CanonicalStorageId {
            space: Register,
            offset,
            size: 8,
        };
        let placed = |target, blocks| {
            let model = r2source::convention::testing::model(r2source::ConventionId::Aapcs64)
                .result(r2source::convention::SlotClass::Integer, register(0));
            points_under(&body_after(target, blocks), Some(model.conventions()))
                .stack_pointer_placed()
        };
        // One edge brings the entry's stack pointer to 0x1008, the other one from 0x1004.
        let on_one_path = |moved| placed(0x1008, [vec![set_below(moved)], leaves(), leaves()]);
        assert!(on_one_path(0));
        assert!(!on_one_path(16));
        // The loop at 0x1008 is entered with the stack pointer at -32 and left for its next round
        // with it at `-last`.
        let looping = |last| {
            let round = vec![set_below(32), set_below(last), taken_to(0x1008)];
            placed(0x1004, [vec![set_below(32)], round, leaves()])
        };
        assert!(looping(32));
        assert!(!looping(48));
    }

    /// No path from the entry reaches the block at 0x1008. Alone it places nothing; an edge from
    /// it into a reached block refuses the body, so no text misses that edge (D996).
    #[test]
    fn an_edge_from_an_unreachable_block_refuses_the_body() {
        let jump = r2il::R2ILOp::Branch {
            target: r2il::Varnode::ram(0x100c, 8),
        };
        let blocks = |moving| [vec![jump.clone()], moving, vec![returns()]];
        let into_the_return = || vec![set_below(16)];
        let alone = vec![set_below(16), returns()];
        assert!(placed_after(0x100c, blocks(alone)));
        assert!(artifact_under(&body_after(0x100c, blocks(into_the_return())), None).is_none());
        assert!(!placed_after(0x1008, blocks(into_the_return())));
    }

    /// A body with no entry stack pointer: the walk placed none, and says so (D996).
    #[test]
    fn a_body_without_a_stack_pointer_places_none() {
        use r2il::{R2ILBlock, R2ILOp, Varnode};
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Return {
            target: Varnode::register(8, 8),
        });
        let points = points_of(&[block]);
        assert!(!points.stack_pointer_placed(), "{points:?}");
        assert_eq!(points.dynamic_frame(), None);
    }

    /// D755: `x1 = sp - 0x20; sp = sp - x0` (alloca), then `x1` stored through the moved `sp`: the
    /// store is at no place, and the one point is the frame pointer's, placed before the move.
    #[test]
    fn an_unplaced_stack_pointer_reaches_no_place_the_frame_pointer_states() {
        use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};
        let (sp, fp) = (Varnode::register(16, 8), Varnode::register(8, 8));
        let ops = [
            R2ILOp::IntSub {
                dst: fp.clone(),
                a: sp.clone(),
                b: Varnode::constant(0x20, 8),
            },
            R2ILOp::IntSub {
                dst: sp.clone(),
                a: sp.clone(),
                b: Varnode::register(0, 8),
            },
            R2ILOp::Store {
                space: SpaceId::Ram,
                addr: sp,
                val: fp,
                ordering: r2il::AccessOrdering::Plain,
            },
        ];
        let mut block = R2ILBlock::new(0x1000, 12);
        for (at, op) in (0x1000..).step_by(4).zip(ops) {
            block.push_from(op, at);
        }
        let points = points_of(&[block.clone()]);
        assert_eq!(
            points.dynamic_frame(),
            Some(DynamicFrame {
                instruction: 0x1004
            })
        );
        assert_eq!(
            extents_of(&[block]),
            BTreeMap::from([(-0x20, BTreeSet::from([Extent::Either]))])
        );
    }

    /// A frame address an access stores as a value leaves the function; one it only addresses
    /// stays, an access no exact place states.
    #[test]
    fn an_address_handed_as_an_operand_escapes_and_one_addressed_through_does_not() {
        use r2il::{MemoryOrdering, R2ILBlock, R2ILOp, SpaceId, Varnode};
        let escaped = |address_is_the_value: bool| {
            let mut block = R2ILBlock::new(0x1000, 4);
            let slot = Varnode::unique(0x100, 8);
            block.push(R2ILOp::IntSub {
                dst: slot.clone(),
                a: Varnode::register(16, 8),
                b: Varnode::constant(0x40, 8),
            });
            let (addr, val) = match address_is_the_value {
                true => (Varnode::register(0, 8), slot),
                false => (slot, Varnode::register(8, 8)),
            };
            block.push(R2ILOp::StoreConditional {
                result: None,
                space: SpaceId::Ram,
                addr,
                val,
                ordering: MemoryOrdering::SeqCst,
            });
            points_of(&[block]).escaped
        };
        assert!(
            (escaped(true).iter()).any(|point| point.at == -0x40),
            "{:?}",
            escaped(true)
        );
        assert!(escaped(false).is_empty(), "{:?}", escaped(false));
    }
}
