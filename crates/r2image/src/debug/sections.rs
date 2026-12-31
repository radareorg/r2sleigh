//! The DWARF sections every reader of debug information shares: read once, decompressed under one
//! budget, from the program or from its proved debug file (doc/adr-debug-files.md, "Sections").

use std::borrow::Cow;

use object::{CompressionFormat, Object as _, ObjectSection as _};

/// The most bytes compressed sections may state together. With the reader's own memory it stays
/// under the 512 MB scripts/hostile_sweep.py allows.
const CEILING: u64 = 256 << 20;
/// What they may state together before the ratios count.
const FLOOR: u64 = 4 << 20;
/// How many times their compressed bytes all sections, and the sections of entries alone, may
/// state: an entry costs its reader many times its bytes, a string its bytes.
const RATIO: u64 = 32;
const ENTRIES_RATIO: u64 = 8;
/// The sections that hold no entries.
const TEXT: [&str; 3] = [".debug_line", ".debug_line_str", ".debug_str"];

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

/// A decompressed section, by its uncompressed name.
pub(crate) type Decoded = (&'static str, Vec<u8>);

/// The debug sections of one program. DWARF states nothing unless every section it uses reads:
/// a missing `.debug_str` would leave records without names, and nothing would say so.
pub(crate) struct DebugSections<'a> {
    endian: gimli::RunTimeEndian,
    dwarf: Vec<(&'static str, Cow<'a, [u8]>)>,
    frame: Option<Cow<'a, [u8]>>,
    refused: Vec<SectionRefusal>,
}

impl<'a> DebugSections<'a> {
    /// `companion`'s sections where there is one, else the program's own. O(decompressed bytes).
    /// `decoded` is what [`Self::into_decoded`] kept of an earlier read, the proof's.
    pub(crate) fn read(
        program: &object::File<'a>,
        companion: Option<&object::File<'a>>,
        decoded: Option<Vec<Decoded>>,
    ) -> Self {
        let from = companion.unwrap_or(program);
        // Nothing reads the other sections without the entries, and the proof has judged them.
        let entries = decoded.is_none() || from.section_by_name(".debug_info").is_some();
        let mut budget = Budget {
            decoded: decoded.unwrap_or_default(),
            ..Budget::default()
        };
        let mut refused = Vec::new();
        let mut dwarf = Vec::new();
        for name in DWARF.into_iter().filter(|_| entries) {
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

    /// The first section that does not read. A DWZ file's absence is no damage.
    pub(crate) fn damaged(&self) -> Option<&SectionRefusal> {
        (self.refused.iter()).find(|(section, _)| *section != ALTERNATE)
    }

    /// Whether it holds DWARF, or why that does not read: every unit header is walked and the first
    /// unit's root entry read. O(units), and one abbreviation table.
    pub(crate) fn states_dwarf(&self) -> Result<bool, String> {
        let dwarf = self.dwarf();
        let mut units = dwarf.units();
        let read = |error: gimli::Error| format!(".debug_info: {error}");
        let Some(first) = units.next().map_err(read)? else {
            return Ok(false);
        };
        dwarf.unit(first).map_err(read)?;
        while units.next().map_err(read)?.is_some() {}
        Ok(true)
    }

    pub(crate) fn into_decoded(self) -> Vec<Decoded> {
        let frame = self.frame.map(|bytes| (FRAME, bytes));
        (self.dwarf.into_iter().chain(frame))
            .filter_map(|(name, bytes)| match bytes {
                Cow::Owned(bytes) => Some((name, bytes)),
                Cow::Borrowed(_) => None,
            })
            .collect()
    }
}

/// What compressed sections read so far state and hold.
#[derive(Default, Clone, Copy)]
struct Account {
    stated: u64,
    held: u64,
}

impl Account {
    /// This account with one more section, or the budget it would pass.
    fn with(self, stated: u64, held: u64, ratio: u64) -> Result<Self, u64> {
        let stated = self.stated.saturating_add(stated);
        let held = self.held.saturating_add(held);
        let budget = held.saturating_mul(ratio).clamp(FLOOR, CEILING);
        (stated <= budget)
            .then_some(Self { stated, held })
            .ok_or(budget)
    }
}

#[derive(Default)]
struct Budget {
    all: Account,
    entries: Account,
    decoded: Vec<Decoded>,
}

impl Budget {
    /// The bytes of the section named `name`, `.zdebug_` spelling included; `None` where there is
    /// none. The stated size is judged first; zeroed pages cost memory only once decoded into.
    fn section<'a>(
        &mut self,
        file: &object::File<'a>,
        name: &'static str,
    ) -> Result<Option<Cow<'a, [u8]>>, String> {
        if let Some(at) = self.decoded.iter().position(|(known, _)| *known == name) {
            return Ok(Some(Cow::Owned(self.decoded.swap_remove(at).1)));
        }
        let Some(section) = file.section_by_name(name) else {
            return Ok(None);
        };
        let data = section.compressed_data().map_err(|e| e.to_string())?;
        let decode = match data.format {
            CompressionFormat::None => return Ok(Some(Cow::Borrowed(data.data))),
            CompressionFormat::Zlib => inflated,
            CompressionFormat::Zstandard => unpacked,
            _ => return Err("an unknown compression".to_owned()),
        };
        self.admit(name, data.uncompressed_size, data.data.len() as u64)?;
        let size = usize::try_from(data.uncompressed_size).map_err(|error| error.to_string())?;
        Ok(Some(Cow::Owned(decode(data.data, size)?)))
    }

    fn admit(&mut self, name: &str, stated: u64, held: u64) -> Result<(), String> {
        let over =
            |budget| format!("states {stated} bytes uncompressed, over the {budget}-byte budget");
        let all = self.all.with(stated, held, RATIO).map_err(over)?;
        if !TEXT.contains(&name) {
            let entries = self.entries.with(stated, held, ENTRIES_RATIO);
            self.entries = entries.map_err(over)?;
        }
        self.all = all;
        Ok(())
    }
}

/// The zlib stream decoded to exactly `size` bytes, its end and its checksum included.
fn inflated(stream: &[u8], size: usize) -> Result<Vec<u8>, String> {
    let mut bytes = vec![0; size];
    let mut decoder = flate2::Decompress::new(true);
    let status = decoder
        .decompress(stream, &mut bytes, flate2::FlushDecompress::Finish)
        .map_err(|error| format!("invalid zlib data: {error}"))?;
    let whole = status == flate2::Status::StreamEnd && decoder.total_out() == size as u64;
    whole.then_some(bytes).ok_or_else(|| misses(size))
}

fn misses(size: usize) -> String {
    format!("the stream does not end at its {size} stated bytes")
}

/// Every zstd frame of `stream` decoded to exactly `size` bytes together, each checked where it
/// has a checksum. mold writes one frame a shard, so there may be many.
fn unpacked(mut stream: &[u8], size: usize) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let invalid = |error: String| format!("invalid zstd data: {error}");
    let mut bytes = vec![0; size];
    let mut filled = 0;
    while !stream.is_empty() {
        let mut frame = ruzstd::decoding::StreamingDecoder::new(&mut stream)
            .map_err(|error| invalid(error.to_string()))?;
        loop {
            match frame.read(&mut bytes[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(error) => return Err(invalid(error.to_string())),
            }
        }
        let decoder = &frame.decoder;
        if !decoder.is_finished() || decoder.can_collect() > 0 {
            return Err(misses(size));
        }
        let stated = decoder.get_checksum_from_data();
        if stated.is_some() && stated != decoder.get_calculated_checksum() {
            return Err(invalid("its checksum differs".to_owned()));
        }
    }
    (filled == size)
        .then_some(bytes)
        .ok_or_else(|| misses(size))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "abc", stored: any other stated size, a cut stream and any other checksum are refused.
    #[test]
    fn a_zlib_stream_ends_with_its_checksum() {
        let mut stream = b"\x78\x01\x01\x03\x00\xfc\xffabc\x02\x4d\x01\x27".to_vec();
        assert_eq!(inflated(&stream, 3), Ok(b"abc".to_vec()));
        assert_eq!(inflated(&stream, 2), Err(misses(2)));
        let short = "the stream does not end at its 4 stated bytes".to_owned();
        assert_eq!(inflated(&stream, 4), Err(short));
        assert!(inflated(&stream[..13], 3).is_err());
        assert!(inflated(b"", 0).is_err());
        *stream.last_mut().expect("a checksum") ^= 1;
        assert!(inflated(&stream, 3).is_err());
    }

    /// Two frames, "abc" and "de", neither with a checksum; the raw blocks are their last.
    #[test]
    fn every_zstd_frame_of_a_section_is_decoded() {
        let frame = |text: &[u8]| {
            let mut frame = b"\x28\xb5\x2f\xfd\x20".to_vec();
            frame.extend([text.len() as u8, (text.len() << 3 | 1) as u8, 0, 0]);
            frame.extend(text);
            frame
        };
        let both = [frame(b"abc"), frame(b"de")].concat();
        assert_eq!(unpacked(&both, 5), Ok(b"abcde".to_vec()));
        assert_eq!(unpacked(b"", 0), Ok(Vec::new()));
        for size in [1, 3, 4, 6] {
            assert_eq!(unpacked(&both, size), Err(misses(size)));
        }
        assert!(unpacked(&both[..both.len() - 1], 5).is_err());
    }

    /// `printf abc | zstd --check`.
    #[test]
    fn a_zstd_checksum_is_compared() {
        let mut stream = b"\x28\xb5\x2f\xfd\x04\x58\x19\0\0abc\x99\x09\x77\xad".to_vec();
        assert_eq!(unpacked(&stream, 3), Ok(b"abc".to_vec()));
        *stream.last_mut().expect("a checksum") ^= 1;
        let differs = "invalid zstd data: its checksum differs".to_owned();
        assert_eq!(unpacked(&stream, 3), Err(differs));
    }

    #[test]
    fn the_budget_is_a_floor_then_a_ratio_then_a_ceiling() {
        let with = |held, stated, ratio| Account::default().with(stated, held, ratio).is_ok();
        for ratio in [RATIO, ENTRIES_RATIO] {
            assert!(with(1, FLOOR, ratio) && !with(1, FLOOR + 1, ratio));
            assert!(with(FLOOR, FLOOR * ratio, ratio) && !with(FLOOR, FLOOR * ratio + 1, ratio));
            assert!(with(CEILING, CEILING, ratio) && !with(CEILING, CEILING + 1, ratio));
            assert!(!with(u64::MAX, u64::MAX, ratio));
        }
    }

    #[test]
    fn sections_count_together_and_entries_apart() {
        let mut budget = Budget::default();
        assert_eq!(budget.admit(".debug_info", FLOOR, FLOOR), Ok(()));
        // Text may use the 32 times, entries the 8.
        assert!(budget.admit(".debug_types", 8 * FLOOR, 1).is_err());
        assert_eq!(budget.admit(".debug_str", 31 * FLOOR, 1), Ok(()));
        assert!(budget.admit(".debug_str", FLOOR, 1).is_err());
    }
}
