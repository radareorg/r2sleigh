//! The DWARF sections every reader of debug information shares: read once, decompressed under one
//! budget, from the program or from its proved debug file (doc/adr-debug-files.md, "Sections").

use std::borrow::Cow;

use object::{CompressionFormat, Object as _, ObjectSection as _};

/// The most bytes compressed sections may state together, whatever the file holds.
const BUDGET: u64 = 1 << 30;
/// What they may state together before [`RATIO`] counts.
const FLOOR: u64 = 4 << 20;
/// How many times their compressed bytes they may state past [`FLOOR`]: memory stays linear in the
/// file, where zlib alone reaches 1032 to 1. Real DWARF compresses 2 to 8 times.
const RATIO: u64 = 32;

/// The sections the DWARF readers use, by their uncompressed names. `gimli` lists four more
/// (`.debug_aranges`, `.debug_macinfo`, `.debug_macro`, `.debug_names`), which nothing reads.
const DWARF: [&str; 12] = [
    ".debug_abbrev",
    ".debug_addr",
    ".debug_info",
    ".debug_line",
    ".debug_line_str",
    ".debug_loc",
    ".debug_loclists",
    ".debug_ranges",
    ".debug_rnglists",
    ".debug_str",
    ".debug_str_offsets",
    ".debug_types",
];
const FRAME: &str = ".debug_frame";
const ALTERNATE: &str = ".gnu_debugaltlink";

/// A debug section that did not read, by its uncompressed name, and why.
pub(crate) type SectionRefusal = (&'static str, String);

/// The debug sections of one program. DWARF states nothing unless every section it uses reads:
/// a missing `.debug_str` would leave records without names, and nothing would say so.
pub(crate) struct DebugSections<'a> {
    endian: gimli::RunTimeEndian,
    dwarf: Vec<(&'static str, Cow<'a, [u8]>)>,
    frame: Option<Cow<'a, [u8]>>,
    refused: Vec<SectionRefusal>,
}

impl<'a> DebugSections<'a> {
    /// The sections of `companion` where there is one, which the program then lacks; the program's
    /// own otherwise. O(section bytes), decompressed bytes included.
    pub(crate) fn read(program: &object::File<'a>, companion: Option<&object::File<'a>>) -> Self {
        let from = companion.unwrap_or(program);
        let mut budget = Budget::default();
        let mut refused = Vec::new();
        let mut dwarf = Vec::new();
        for name in DWARF {
            match budget.section(from, name) {
                Ok(bytes) => dwarf.extend(bytes.map(|bytes| (name, bytes))),
                Err(why) => refused.push((name, why)),
            }
        }
        // Entries another file completes would read as `void` and nameless (DWZ, not read yet).
        if !dwarf.is_empty() && from.section_by_name(ALTERNATE).is_some() {
            refused.push((
                ALTERNATE,
                "the debug information is completed by a DWZ file, which is not read".into(),
            ));
        }
        if !refused.is_empty() {
            dwarf.clear();
        }
        // Frames stand alone, so the program's own are read where only its DWARF is elsewhere.
        let framed = match program.section_by_name(FRAME) {
            Some(_) => program,
            None => from,
        };
        let frame = budget.section(framed, FRAME).unwrap_or_else(|why| {
            refused.push((FRAME, why));
            None
        });
        Self {
            endian: match program.endianness() {
                object::Endianness::Little => gimli::RunTimeEndian::Little,
                object::Endianness::Big => gimli::RunTimeEndian::Big,
            },
            dwarf,
            frame,
            refused,
        }
    }

    pub(crate) const fn endian(&self) -> gimli::RunTimeEndian {
        self.endian
    }

    /// The DWARF these sections hold; one with no unit where there are none.
    pub(crate) fn dwarf(&self) -> gimli::Dwarf<super::Slice<'_>> {
        let bytes = |id: gimli::SectionId| {
            let held = self.dwarf.iter().find(|(name, _)| *name == id.name());
            held.map_or(&[][..], |(_, bytes)| bytes)
        };
        gimli::Dwarf::load(|id| {
            Ok::<_, std::convert::Infallible>(gimli::EndianSlice::new(bytes(id), self.endian))
        })
        .unwrap_or_else(|never| match never {})
    }

    /// `.debug_frame`'s bytes.
    pub(crate) fn frame(&self) -> Option<&[u8]> {
        self.frame.as_deref()
    }

    pub(crate) fn into_refused(self) -> Vec<SectionRefusal> {
        self.refused
    }
}

/// What the compressed sections read so far state and hold together.
#[derive(Default)]
struct Budget {
    stated: u64,
    held: u64,
}

impl Budget {
    /// The bytes of the section named `name`, `.zdebug_` spelling included; `None` where there is
    /// none. The stated size is judged before it is allocated.
    fn section<'a>(
        &mut self,
        file: &object::File<'a>,
        name: &str,
    ) -> Result<Option<Cow<'a, [u8]>>, String> {
        let Some(section) = file.section_by_name(name) else {
            return Ok(None);
        };
        let data = section.compressed_data().map_err(|e| e.to_string())?;
        if data.format != CompressionFormat::None {
            let (stated, held) = (data.uncompressed_size, data.data.len() as u64);
            self.admit(stated, held)?;
        }
        match data.format {
            CompressionFormat::Zlib => inflated(data.data, data.uncompressed_size).map(Cow::Owned),
            _ => data.decompress().map_err(|error| error.to_string()),
        }
        .map(Some)
    }

    fn admit(&mut self, stated: u64, held: u64) -> Result<(), String> {
        let total = self.stated.saturating_add(stated);
        let compressed = self.held.saturating_add(held);
        let budget = compressed.saturating_mul(RATIO).clamp(FLOOR, BUDGET);
        if total > budget {
            return Err(format!(
                "states {stated} bytes uncompressed, over the {budget}-byte budget"
            ));
        }
        (self.stated, self.held) = (total, compressed);
        Ok(())
    }
}

/// The zlib stream decoded to the `stated` bytes, its end and its checksum included.
fn inflated(stream: &[u8], stated: u64) -> Result<Vec<u8>, String> {
    let size = usize::try_from(stated).map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    (bytes.try_reserve_exact(size)).map_err(|error| error.to_string())?;
    let mut decoder = flate2::Decompress::new(true);
    let status = decoder
        .decompress_vec(stream, &mut bytes, flate2::FlushDecompress::Finish)
        .map_err(|error| format!("invalid zlib data: {error}"))?;
    if status != flate2::Status::StreamEnd || bytes.len() != size {
        return Err(format!(
            "the zlib stream does not end at its {size} stated bytes"
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "abc", stored: any other stated size and any other checksum is refused.
    #[test]
    fn a_zlib_stream_ends_at_its_size_with_its_checksum() {
        let mut stream = b"\x78\x01\x01\x03\x00\xfc\xffabc\x02\x4d\x01\x27".to_vec();
        assert_eq!(inflated(&stream, 3), Ok(b"abc".to_vec()));
        assert!(inflated(&stream, 2).is_err());
        assert!(inflated(&stream, 4).is_err());
        assert!(inflated(&stream[..13], 3).is_err());
        *stream.last_mut().expect("a checksum") ^= 1;
        assert!(inflated(&stream, 3).is_err());
    }

    #[test]
    fn the_budget_is_a_floor_then_a_ratio_then_a_ceiling() {
        let mut small = Budget::default();
        assert_eq!(small.admit(FLOOR, 1), Ok(()));
        assert!(small.admit(1, 1).is_err(), "the sections count together");
        let held = 2 * FLOOR / RATIO;
        let mut linear = Budget::default();
        assert!(linear.admit(2 * FLOOR + 1, held).is_err());
        assert_eq!(linear.admit(2 * FLOOR, held), Ok(()));
        assert_eq!(linear.admit(RATIO, 1), Ok(()));
        assert!(Budget::default().admit(BUDGET + 1, BUDGET).is_err());
        assert_eq!(Budget::default().admit(BUDGET, BUDGET), Ok(()));
        assert!(linear.admit(u64::MAX, u64::MAX).is_err());
    }
}
