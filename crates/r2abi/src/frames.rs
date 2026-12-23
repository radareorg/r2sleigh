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
    by_start: BTreeMap<u64, UnwindFrame>,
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

    /// The frame that covers this address. Frames do not overlap, so the
    /// nearest start at or below the address is the only candidate.
    pub fn covering(&self, address: u64) -> Option<&UnwindFrame> {
        self.by_start
            .range(..=address)
            .next_back()
            .map(|(_, frame)| frame)
            .filter(|frame| address < frame.end)
    }

    /// Where an exception in a call whose last byte is `last` goes, as the unwinder looks it up
    /// from the return address less one (GCC `eh_personality.cc`: `--ip`). O(log F + log R).
    pub fn unwind(&self, last: u64) -> Unwind<'_> {
        // Only a frame the runtime unwinder reads states where an exception goes.
        match self
            .covering(last)
            .filter(|frame| !matches!(frame.lsda, LsdaRead::DebugFrame))
        {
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

    /// Refuse each frame's table where a landing pad lies outside every frame; call once every
    /// frame is inserted. O(R log F).
    pub fn seal_pads(&mut self) {
        let stray = (self.frames())
            .filter(|frame| {
                (frame.lsda.rows().iter().filter_map(|row| row.landing_pad))
                    .any(|pad| self.covering(pad).is_none())
            })
            .map(|frame| frame.start)
            .collect::<Vec<_>>();
        for start in stray {
            if let Some(frame) = self.by_start.get_mut(&start) {
                frame.lsda = LsdaRead::Refused(LsdaRefusal::PadOutsideFrames);
            }
        }
    }

    /// Every frame with each address `at` moves it to, as a loader places the image (`placement`);
    /// `at` must keep their order. `O(F log F + R)`.
    pub fn moved(self, at: impl Fn(u64) -> u64) -> Self {
        let Self {
            by_start,
            entry_unread,
        } = self;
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
            entry_unread,
        }
    }

    /// Record a frame, keeping the first one stated at its start.
    pub fn insert(&mut self, frame: UnwindFrame) {
        // `.eh_frame` and `.debug_frame` may both describe a function. They
        // describe one frame; the first read is kept.
        self.by_start.entry(frame.start).or_insert(frame);
    }
}
