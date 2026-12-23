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
    /// A landing pad outside every `.eh_frame` frame of the image.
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
    /// The call lies where `.eh_frame` frames' extents conflict: which one the unwinder reads
    /// is unstated.
    Overlap,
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
        frames.seal();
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

    /// A `.debug_frame` frame starting inside an `.eh_frame` one hides neither its unwinding nor
    /// its pad, in either insertion order.
    #[test]
    fn a_debug_frame_inside_a_runtime_frame_keeps_its_pad() {
        use crate::frames::{FrameEntry, UnwindFrame, UnwindFrames};
        let frame = |start, end, lsda| UnwindFrame {
            start,
            end,
            saves: Default::default(),
            entry: FrameEntry::Called,
            lsda,
        };
        let row = LandingPadRow {
            call_site: 0x1088..0x1098,
            landing_pad: Some(0x10f0),
            action: 0,
        };
        let gxx = LsdaRead::Read {
            personality: &PERSONALITIES[1],
            rows: Box::new([row]),
        };
        let runtime = frame(0x1000, 0x1100, gxx);
        let debug = frame(0x1080, 0x10a0, LsdaRead::DebugFrame);
        for order in [[&runtime, &debug], [&debug, &runtime]] {
            let mut frames = UnwindFrames::default();
            order
                .into_iter()
                .for_each(|frame| frames.insert(frame.clone()));
            frames.seal();
            assert_eq!(frames.unwind(0x1090).pad(), Some(0x10f0));
            assert_eq!(frames.at(0x1000), Some(&runtime));
            assert_eq!(frames.at(0x1080), Some(&debug));
        }
    }

    /// Where `.eh_frame` frames conflict, a call's unwinding is unread, never the nearest start's.
    #[test]
    fn conflicting_runtime_frames_leave_their_extent_unread() {
        use crate::frames::{FrameEntry, UnwindFrame, UnwindFrames};
        let frame = |start, end| UnwindFrame {
            start,
            end,
            saves: Default::default(),
            entry: FrameEntry::Called,
            lsda: LsdaRead::None,
        };
        let mut frames = UnwindFrames::default();
        [frame(0, 0x100), frame(0x10, 0x20), frame(0x200, 0x300)]
            .into_iter()
            .for_each(|f| frames.insert(f));
        frames.insert(frame(0x400, 0x410));
        frames.insert(frame(0x400, 0x420));
        frames.seal();
        let overlap = Unwind::Unread(UnwindGap::Overlap);
        assert_eq!(frames.unwind(0x50), overlap);
        assert_eq!(frames.unwind(0x15), overlap);
        assert_eq!(frames.unwind(0x418), overlap);
        assert_eq!(frames.unwind(0x250), Unwind::Resumes);
        assert_eq!(frames.unwind(0x100), Unwind::Unframed);
        let moved = frames.moved(|address| address + 0x1000);
        assert_eq!(moved.unwind(0x1050), overlap);
        assert_eq!(moved.unwind(0x1250), Unwind::Resumes);
    }

    /// Every set of up to three `.eh_frame` frames and one `.debug_frame` frame on a small grid
    /// answers as a direct reading does: a frame meeting another leaves its extent unread; else
    /// the one covering frame states it; else unframed.
    #[test]
    fn unwind_agrees_with_a_direct_reading_on_every_small_layout() {
        use crate::frames::{FrameEntry, UnwindFrame, UnwindFrames};
        let frame = |(start, end): (u64, u64), lsda| UnwindFrame {
            start,
            end,
            saves: Default::default(),
            entry: FrameEntry::Called,
            lsda,
        };
        let extents = (0..6u64)
            .flat_map(|start| (1..4).map(move |len| (start, start + len)))
            .collect::<Vec<_>>();
        let meets = |a: (u64, u64), b: (u64, u64)| a.0 < b.1 && b.0 < a.1;
        let mut layouts = vec![vec![]];
        for _ in 0..3 {
            let longer = (layouts.iter())
                .flat_map(|layout: &Vec<(u64, u64)>| {
                    extents
                        .iter()
                        .map(move |&e| [layout.clone(), vec![e]].concat())
                })
                .collect::<Vec<_>>();
            layouts.extend(longer);
        }
        layouts.sort();
        layouts.dedup();
        for layout in &layouts {
            for debug in [None, Some((2, 5))] {
                let mut frames = UnwindFrames::default();
                for &extent in layout {
                    frames.insert(frame(extent, LsdaRead::None));
                }
                if let Some(extent) = debug {
                    frames.insert(frame(extent, LsdaRead::DebugFrame));
                }
                frames.seal();
                // A connected set of intersecting frames covers its union, so a frame conflicts
                // exactly when it meets another.
                let conflicted = (0..layout.len())
                    .map(|i| (0..layout.len()).any(|j| i != j && meets(layout[i], layout[j])))
                    .collect::<Vec<_>>();
                for address in 0..10 {
                    let holds = |e: &(u64, u64)| e.0 <= address && address < e.1;
                    let expected = if (layout.iter().zip(&conflicted)).any(|(e, c)| *c && holds(e))
                    {
                        Unwind::Unread(UnwindGap::Overlap)
                    } else if layout.iter().any(holds) {
                        Unwind::Resumes
                    } else {
                        Unwind::Unframed
                    };
                    assert_eq!(
                        frames.unwind(address),
                        expected,
                        "{layout:?} {debug:?} {address}"
                    );
                }
            }
        }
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
