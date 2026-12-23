//! What a frame's LSDA states (D845): r2image parses the call-site table under its personality's
//! cited row and infers nothing (doc/adr-radare2-function-walk.md, "Unwind edges as built").

use std::ops::Range;

use crate::runtime::{Outside, Personality};

/// One record of a call-site table: a call whose last byte lies in `call_site` unwinds to
/// `landing_pad`, with `action` the record's raw `cs_action` (0: a cleanup only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandingPadRow {
    pub call_site: Range<u64>,
    /// `None` where the record states 0: no cleanup and no handler.
    pub landing_pad: Option<u64>,
    pub action: u64,
}

/// What a frame's language-specific data area states, as read. Rows exist only on a table read
/// whole, so a refused table never reads as one with no pads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LsdaRead {
    /// The frame names no LSDA, or its CIE states no personality.
    None,
    /// Read under the personality row named, a declaration of the import the CIE's pointer
    /// resolves to: every record, absolute, sorted and disjoint as the personality scans them.
    Read {
        personality: &'static Personality,
        rows: Box<[LandingPadRow]>,
    },
    /// The personality has a row but the table does not read.
    Refused(LsdaRefusal),
    /// The CIE's personality resolves to no cited row: the table's format is unstated.
    PersonalityUnstated,
    /// Read from `.debug_frame`, which no runtime unwinder reads: it states no unwinding.
    DebugFrame,
}

/// Why a table under a cited personality was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LsdaRefusal {
    /// The LSDA pointer is not mapped, or names no byte the file holds.
    Unmapped,
    /// An encoding outside `unwind-pe.h`'s formats, or a value past the table's bytes.
    Malformed,
    /// The call-site table's length disagrees with the records it holds.
    Length,
    /// A call-site range outside its frame.
    RangeOutsideFrame,
    /// A record that starts before the end of the one above it: the personality's scan stops at
    /// the first record past the call, so it would not read the table as a lookup does.
    Unordered,
    /// A landing pad outside every frame of the image.
    PadOutsideFrames,
}

/// Where an exception raised in one call goes, as the container states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unwind<'a> {
    /// No frame covers the call: nothing is stated about its unwinding.
    Unframed,
    /// It leaves the function: no LSDA, a record with no pad, or a personality that resumes
    /// outside its records.
    Resumes,
    /// It enters this record's landing pad.
    Pad(&'a LandingPadRow),
    /// The personality calls `std::terminate`: the call is outside every record.
    Terminates,
    /// What would state it was not read.
    Unread(UnwindGap),
}

/// Why a call's unwinding is not stated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnwindGap {
    /// The frame's personality has no cited row, so its table's format is unstated.
    PersonalityUnstated,
    /// The table under a cited personality was refused.
    Refused(LsdaRefusal),
    /// No frame read covers the call, but an entry of the image's call-frame information did not
    /// read, and it may be the one that does.
    EntryUnread,
}

impl Unwind<'_> {
    /// The landing pad entered, where one is.
    pub fn pad(&self) -> Option<u64> {
        match self {
            Self::Pad(row) => row.landing_pad,
            Self::Unframed | Self::Resumes | Self::Terminates | Self::Unread(_) => None,
        }
    }
}

impl LsdaRead {
    /// What the table states for a call whose last byte is `last`, in a frame that covers it.
    /// O(log R) by binary search, which the rows' order makes the personality's linear scan.
    pub fn unwind(&self, last: u64) -> Unwind<'_> {
        let (personality, rows) = match self {
            Self::None => return Unwind::Resumes,
            Self::Refused(refusal) => return Unwind::Unread(UnwindGap::Refused(*refusal)),
            Self::PersonalityUnstated => return Unwind::Unread(UnwindGap::PersonalityUnstated),
            Self::DebugFrame => return Unwind::Unframed,
            Self::Read { personality, rows } => (personality, rows),
        };
        let at = rows.partition_point(|row| row.call_site.start <= last);
        match at.checked_sub(1).map(|at| &rows[at]) {
            Some(row) if row.call_site.contains(&last) => match row.landing_pad {
                Some(_) => Unwind::Pad(row),
                None => Unwind::Resumes,
            },
            _ => match personality.outside {
                Outside::Resumes => Unwind::Resumes,
                Outside::Terminates => Unwind::Terminates,
            },
        }
    }

    /// Each record of a table read whole; none otherwise.
    pub fn rows(&self) -> &[LandingPadRow] {
        match self {
            Self::Read { rows, .. } => rows,
            Self::None | Self::Refused(_) | Self::PersonalityUnstated | Self::DebugFrame => &[],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{LandingPadRow, LsdaRead, LsdaRefusal, Unwind, UnwindGap};
    use crate::runtime::PERSONALITIES;

    fn table(personality: usize) -> LsdaRead {
        let row = |start, end, landing_pad| LandingPadRow {
            call_site: start..end,
            landing_pad,
            action: 0,
        };
        LsdaRead::Read {
            personality: &PERSONALITIES[personality],
            rows: Box::new([row(0x10, 0x15, Some(0x40)), row(0x20, 0x25, None)]),
        }
    }

    #[test]
    fn a_call_unwinds_as_its_record_and_personality_state() {
        let gxx = table(1);
        assert!(matches!(gxx.unwind(0x14), Unwind::Pad(row) if row.landing_pad == Some(0x40)));
        assert_eq!(gxx.unwind(0x15), Unwind::Terminates);
        assert_eq!(gxx.unwind(0x22), Unwind::Resumes);
        assert_eq!(gxx.unwind(0x0f), Unwind::Terminates);
        assert_eq!(table(0).unwind(0x30), Unwind::Resumes);
        assert_eq!(LsdaRead::None.unwind(0x14), Unwind::Resumes);
        let truncated = LsdaRead::Refused(LsdaRefusal::Length);
        let gap = UnwindGap::Refused(LsdaRefusal::Length);
        assert_eq!(truncated.unwind(0x14), Unwind::Unread(gap));
        assert!(truncated.rows().is_empty());
        let unstated = LsdaRead::PersonalityUnstated.unwind(0x14);
        assert_eq!(unstated, Unwind::Unread(UnwindGap::PersonalityUnstated));
    }

    /// Only a record with a pad names one; only a read table has rows.
    #[test]
    fn a_pad_is_named_only_by_a_record_with_one() {
        let read = table(1);
        assert_eq!(read.unwind(0x14).pad(), Some(0x40));
        assert_eq!(read.unwind(0x30).pad(), None);
        assert_eq!(read.rows().len(), 2);
        assert!(LsdaRead::Refused(LsdaRefusal::Length).rows().is_empty());
    }

    /// A pad outside every frame refuses its table; one inside keeps it, and placing the image
    /// moves every row and keeps an unread entry's gap.
    #[test]
    fn a_stray_pad_refuses_its_table_and_placement_moves_every_row() {
        use crate::frames::{FrameEntry, UnwindFrame, UnwindFrames};
        let frame = |start, lsda| UnwindFrame {
            start,
            end: start + 0x100,
            saves: Default::default(),
            entry: FrameEntry::Called,
            lsda,
        };
        let mut frames = UnwindFrames::default();
        frames.insert(frame(0, table(1)));
        let mut stray = table(1);
        if let LsdaRead::Read { rows, .. } = &mut stray {
            rows[1].landing_pad = Some(0x9000);
        }
        frames.insert(frame(0x1000, stray));
        frames.entry_unread();
        frames.seal_pads();
        assert_eq!(frames.at(0).map(|frame| frame.lsda.rows().len()), Some(2));
        let refused = LsdaRead::Refused(LsdaRefusal::PadOutsideFrames);
        assert_eq!(frames.at(0x1000).map(|frame| &frame.lsda), Some(&refused));
        let moved = frames.moved(|address| address + 0x40_0000);
        assert_eq!(moved.unwind(0x40_0014).pad(), Some(0x40_0040));
        let gap = Unwind::Unread(UnwindGap::EntryUnread);
        assert_eq!(moved.unwind(0x50_0000), gap);
    }

    /// A `.debug_frame` frame states no unwinding: unframed, or unread once an entry did not read.
    #[test]
    fn a_debug_frame_frame_is_no_runtime_frame() {
        use crate::frames::{FrameEntry, UnwindFrame, UnwindFrames};
        let mut frames = UnwindFrames::default();
        frames.insert(UnwindFrame {
            start: 0x10,
            end: 0x20,
            saves: Default::default(),
            entry: FrameEntry::Called,
            lsda: LsdaRead::DebugFrame,
        });
        assert_eq!(LsdaRead::DebugFrame.unwind(0x14), Unwind::Unframed);
        assert!(LsdaRead::DebugFrame.rows().is_empty());
        assert_eq!(frames.unwind(0x14), Unwind::Unframed);
        frames.entry_unread();
        assert_eq!(frames.unwind(0x14), Unwind::Unread(UnwindGap::EntryUnread));
        let moved = frames.moved(|address| address + 0x1000);
        assert_eq!(
            moved.at(0x1010).map(|frame| &frame.lsda),
            Some(&LsdaRead::DebugFrame)
        );
    }

    /// An address no frame covers is unframed only while every entry of the CFI read.
    #[test]
    fn an_unread_entry_opens_every_uncovered_address() {
        let mut frames = crate::frames::UnwindFrames::default();
        assert_eq!(frames.unwind(0x14), Unwind::Unframed);
        frames.entry_unread();
        assert_eq!(frames.unwind(0x14), Unwind::Unread(UnwindGap::EntryUnread));
    }
}
