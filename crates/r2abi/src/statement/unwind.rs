//! What a frame's language-specific data area states (ROADMAP D845): r2image parses the call-site
//! table under its personality's cited row and infers nothing (doc/adr-radare2-function-walk.md,
//! "Unwind edges as built").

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
            Self::None | Self::Refused(_) | Self::PersonalityUnstated => &[],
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

    /// An address no frame covers is unframed only while every entry of the CFI read.
    #[test]
    fn an_unread_entry_opens_every_uncovered_address() {
        let mut frames = crate::frames::UnwindFrames::default();
        assert_eq!(frames.unwind(0x14), Unwind::Unframed);
        frames.entry_unread();
        assert_eq!(frames.unwind(0x14), Unwind::Unread(UnwindGap::EntryUnread));
    }
}
