//! What a container's call-frame information states about each function.
//!
//! The statement types: r2image reads them out of `.eh_frame` and
//! `.debug_frame`, and the engine reads them without copying them into a
//! shape of its own.

use std::collections::BTreeMap;

pub use crate::statement::unwind::{LandingPadRow, LsdaRead, LsdaRefusal, Unwind, UnwindGap};

/// One function the call-frame information describes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindFrame {
    /// The first address the entry covers.
    pub start: u64,
    /// One past the last address it covers.
    pub end: u64,
    /// Where each register the function preserves is saved, as a DWARF
    /// register number and an offset from the stack pointer on entry. Empty
    /// when the CFA on entry is not stated from the stack pointer.
    pub saves: BTreeMap<u16, i64>,
    /// How control enters the frame's first address, as its first row states it.
    pub entry: FrameEntry,
    /// The frame's call-site table as read, or why not.
    pub lsda: LsdaRead,
}

/// The state the call-frame information states at a frame's first address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FrameEntry {
    /// The state a call leaves: the CFA the return address alone sets, no other register saved.
    Called,
    /// Any other state: a part of a function that its own code jumps to, as GCC's `.cold` is.
    MidFunction,
    /// Not stated: no call state is known for the architecture, or the first row did not read.
    #[default]
    Unstated,
}

/// Every frame the call-frame information states, by start address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnwindFrames {
    /// One frame per start; a runtime frame wins its start over a `.debug_frame` one.
    by_start: BTreeMap<u64, UnwindFrame>,
    /// The extent of each `.eh_frame` frame by start: only these state unwinding.
    runtime: BTreeMap<u64, u64>,
    /// The disjoint extents of runtime frames whose extents conflict, start to end; `seal` fills it.
    overlaps: BTreeMap<u64, u64>,
    /// Whether an entry that may describe a frame did not read, so an uncovered address is unknown.
    entry_unread: bool,
}

impl UnwindFrames {
    pub fn frames(&self) -> impl Iterator<Item = &UnwindFrame> {
        self.by_start.values()
    }

    /// The frame that starts at this address.
    pub fn at(&self, start: u64) -> Option<&UnwindFrame> {
        self.by_start.get(&start)
    }

    /// The runtime frame that alone covers this address: none in an overlap. O(log F).
    fn covering(&self, address: u64) -> Option<&UnwindFrame> {
        if Self::within(&self.overlaps, address) {
            return None;
        }
        // Outside every overlap at most one runtime frame covers it: the nearest start below.
        let (start, _) =
            (self.runtime.range(..=address).next_back()).filter(|(_, end)| address < **end)?;
        self.by_start.get(start)
    }

    /// Whether a disjoint extent map covers the address. O(log n).
    fn within(extents: &BTreeMap<u64, u64>, address: u64) -> bool {
        (extents.range(..=address).next_back()).is_some_and(|(_, end)| address < *end)
    }

    /// Where an exception in a call whose last byte is `last` goes, as the unwinder looks it up
    /// from the return address less one (GCC `eh_personality.cc`: `--ip`). Only an `.eh_frame`
    /// frame states it; where frames conflict, which the unwinder reads is unstated. O(log F + log R).
    pub fn unwind(&self, last: u64) -> Unwind<'_> {
        if Self::within(&self.overlaps, last) {
            return Unwind::Unread(UnwindGap::Overlap);
        }
        match self.covering(last) {
            Some(frame) => frame.lsda.unwind(last),
            None if self.entry_unread => Unwind::Unread(UnwindGap::EntryUnread),
            None => Unwind::Unframed,
        }
    }

    /// Record that an entry did not read: its frame, if any, is unknown.
    pub fn entry_unread(&mut self) {
        self.entry_unread = true;
    }

    pub fn is_empty(&self) -> bool {
        self.by_start.is_empty()
    }

    /// Record where runtime frames conflict, then refuse each frame's table where a landing pad
    /// lies outside every runtime frame; call once every frame is inserted. O(F + R log F).
    pub fn seal(&mut self) {
        // One sweep in start order: a frame starting below the cluster's end conflicts with it.
        let mut cluster: Option<(u64, u64, bool)> = None;
        let mut clusters = Vec::new();
        for (&start, &end) in &self.runtime {
            match &mut cluster {
                Some((_, last, shared)) if start < *last => {
                    *last = (*last).max(end);
                    *shared = true;
                }
                _ => clusters.extend(cluster.replace((start, end, false))),
            }
        }
        clusters.extend(cluster);
        for (start, end, _) in clusters.into_iter().filter(|(_, _, shared)| *shared) {
            self.overlap(start, end);
        }
        let stray = (self.by_start.values())
            .filter(|frame| {
                (frame.lsda.rows().iter().filter_map(|row| row.landing_pad))
                    .any(|pad| !self.runtime_covers(pad))
            })
            .map(|frame| frame.start)
            .collect::<Vec<_>>();
        for start in stray {
            if let Some(frame) = self.by_start.get_mut(&start) {
                frame.lsda = LsdaRead::Refused(LsdaRefusal::PadOutsideFrames);
            }
        }
    }

    /// Whether some runtime frame covers the address, one or several. O(log F).
    fn runtime_covers(&self, address: u64) -> bool {
        Self::within(&self.overlaps, address) || Self::within(&self.runtime, address)
    }

    /// Mark `start..end` as held by conflicting runtime frames, joining the marks it touches.
    fn overlap(&mut self, mut start: u64, mut end: u64) {
        let touched = (self.overlaps.range(..=end))
            .rev()
            .take_while(|(_, last)| **last >= start)
            .map(|(&from, &to)| (from, to))
            .collect::<Vec<_>>();
        for (from, to) in touched {
            self.overlaps.remove(&from);
            start = start.min(from);
            end = end.max(to);
        }
        self.overlaps.insert(start, end);
    }

    /// Every frame with each address `at` moves it to, as a loader places the image (`placement`);
    /// `at` must keep their order. `O(F log F + R)`.
    pub fn moved(self, at: impl Fn(u64) -> u64) -> Self {
        let Self {
            by_start,
            runtime,
            overlaps,
            entry_unread,
        } = self;
        let extents = |extents: BTreeMap<u64, u64>| {
            (extents.into_iter())
                .map(|(start, end)| (at(start), at(end)))
                .collect()
        };
        let row = |row: LandingPadRow| {
            let LandingPadRow {
                call_site,
                landing_pad,
                action,
            } = row;
            LandingPadRow {
                call_site: at(call_site.start)..at(call_site.end),
                landing_pad: landing_pad.map(&at),
                action,
            }
        };
        let lsda = |lsda: LsdaRead| match lsda {
            LsdaRead::Read { personality, rows } => LsdaRead::Read {
                personality,
                rows: rows.into_vec().into_iter().map(row).collect(),
            },
            unread @ (LsdaRead::None
            | LsdaRead::Refused(_)
            | LsdaRead::PersonalityUnstated
            | LsdaRead::DebugFrame) => unread,
        };
        let frame = |frame: UnwindFrame| {
            let UnwindFrame {
                start,
                end,
                saves,
                entry,
                lsda: read,
            } = frame;
            UnwindFrame {
                start: at(start),
                end: at(end),
                saves,
                entry,
                lsda: lsda(read),
            }
        };
        Self {
            by_start: (by_start.into_values())
                .map(frame)
                .map(|frame| (frame.start, frame))
                .collect(),
            runtime: extents(runtime),
            overlaps: extents(overlaps),
            entry_unread,
        }
    }

    /// Record a frame. Two runtime frames at one start overlap; a `.debug_frame` frame at a
    /// runtime frame's start describes the same function, and the runtime one is kept.
    pub fn insert(&mut self, frame: UnwindFrame) {
        let (start, end) = (frame.start, frame.end);
        if matches!(frame.lsda, LsdaRead::DebugFrame) {
            self.by_start.entry(start).or_insert(frame);
            return;
        }
        match self.runtime.insert(start, end) {
            Some(first) => {
                self.runtime.insert(start, first.max(end));
                self.overlap(start, first.max(end));
            }
            None => {
                self.by_start.insert(start, frame);
            }
        }
    }
}
