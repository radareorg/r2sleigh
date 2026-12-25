//! One call-site table of an LSDA, as GCC's `parse_lsda_header` and `PERSONALITY_FUNCTION` read it
//! (doc/adr-radare2-function-walk.md, "Unwind edges as built"); it fails closed per table.

use std::ops::Range;

use r2abi::statement::unwind::{LandingPadRow, LsdaRefusal};

/// `DW_EH_PE_omit` (GCC `libgcc/unwind-pe.h`).
const OMIT: u8 = 0xff;

/// The table at `at` (bytes `bytes`) of the frame `frame`, `pointer`-byte pointers: its records,
/// absolute, in table order, which must be sorted and disjoint. O(table bytes).
pub(crate) fn call_sites(
    bytes: &[u8],
    at: u64,
    frame: Range<u64>,
    little: bool,
    pointer: usize,
) -> Result<Box<[LandingPadRow]>, LsdaRefusal> {
    let mut read = Reader {
        bytes,
        at: 0,
        base: at,
        little,
        pointer,
    };
    // `info->Start` is `_Unwind_GetRegionStart`, the frame's first address; LPStart defaults to it.
    let lpstart = match read.byte()? {
        OMIT => frame.start,
        encoding => read.pointer(encoding)?,
    };
    if read.byte()? != OMIT {
        read.uleb()?;
    }
    let encoding = read.byte()?;
    let length = usize::try_from(read.uleb()?).map_err(|_| LsdaRefusal::Malformed)?;
    let end = read.at.checked_add(length).ok_or(LsdaRefusal::Length)?;
    if end > bytes.len() {
        return Err(LsdaRefusal::Length);
    }
    let mut rows = Vec::<LandingPadRow>::new();
    while read.at < end {
        // "all call-site encodings are \"absolute\" displacements": the format bits alone.
        let start = read.offset(encoding)?;
        let len = read.offset(encoding)?;
        let pad = read.offset(encoding)?;
        let action = read.uleb()?;
        let start = frame
            .start
            .checked_add(start)
            .ok_or(LsdaRefusal::Malformed)?;
        let stop = start.checked_add(len).ok_or(LsdaRefusal::Malformed)?;
        if start < frame.start || stop > frame.end {
            return Err(LsdaRefusal::RangeOutsideFrame);
        }
        // The personality stops at the first record past the call ("The table is sorted").
        if rows.last().is_some_and(|above| start < above.call_site.end) {
            return Err(LsdaRefusal::Unordered);
        }
        let landing_pad = match pad {
            0 => None,
            pad => Some(lpstart.checked_add(pad).ok_or(LsdaRefusal::Malformed)?),
        };
        rows.push(LandingPadRow {
            call_site: start..stop,
            landing_pad,
            action,
        });
    }
    if read.at != end {
        return Err(LsdaRefusal::Length);
    }
    Ok(rows.into())
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    /// The address of `bytes[0]`, which a pc-relative LPStart is measured from.
    base: u64,
    little: bool,
    /// The image's pointer size, which `DW_EH_PE_absptr` reads (GCC `unwind-pe.h`, `sizeof (void *)`).
    pointer: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, LsdaRefusal> {
        let byte = *self.bytes.get(self.at).ok_or(LsdaRefusal::Malformed)?;
        self.at += 1;
        Ok(byte)
    }

    fn uleb(&mut self) -> Result<u64, LsdaRefusal> {
        let (mut value, mut shift) = (0u64, 0u32);
        loop {
            let byte = self.byte()?;
            if shift >= 64 {
                return Err(LsdaRefusal::Malformed);
            }
            value |= u64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
    }

    fn sleb(&mut self) -> Result<u64, LsdaRefusal> {
        let (mut value, mut shift) = (0i64, 0u32);
        loop {
            let byte = self.byte()?;
            if shift >= 64 {
                return Err(LsdaRefusal::Malformed);
            }
            value |= i64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                let sign = match shift < 64 && byte & 0x40 != 0 {
                    true => -1i64 << shift,
                    false => 0,
                };
                return Ok((value | sign) as u64);
            }
        }
    }

    fn fixed(&mut self, width: usize, signed: bool) -> Result<u64, LsdaRefusal> {
        let end = self.at.checked_add(width).ok_or(LsdaRefusal::Malformed)?;
        let field = self.bytes.get(self.at..end).ok_or(LsdaRefusal::Malformed)?;
        self.at = end;
        let mut word = [0u8; 8];
        let value = match self.little {
            true => {
                word[..width].copy_from_slice(field);
                u64::from_le_bytes(word)
            }
            false => {
                word[8 - width..].copy_from_slice(field);
                u64::from_be_bytes(word)
            }
        };
        let unused = 64 - 8 * width as u32;
        Ok(match signed && unused > 0 {
            true => (((value << unused) as i64) >> unused) as u64,
            false => value,
        })
    }

    /// A value in the format bits of `encoding` (`DW_EH_PE_uleb128` to `DW_EH_PE_sdata8`); an
    /// application or `DW_EH_PE_indirect` bit is refused, as GCC would apply it to base 0.
    fn offset(&mut self, encoding: u8) -> Result<u64, LsdaRefusal> {
        if encoding & 0xf0 != 0 {
            return Err(LsdaRefusal::Malformed);
        }
        self.value(encoding & 0x0f)
    }

    fn value(&mut self, format: u8) -> Result<u64, LsdaRefusal> {
        match format {
            0x01 => self.uleb(),
            0x02 => self.fixed(2, false),
            0x03 => self.fixed(4, false),
            0x00 => self.fixed(self.pointer, false),
            0x04 => self.fixed(8, false),
            0x09 => self.sleb(),
            0x0a => self.fixed(2, true),
            0x0b => self.fixed(4, true),
            0x0c => self.fixed(8, true),
            _ => Err(LsdaRefusal::Malformed),
        }
    }

    /// An LPStart: absolute or pc-relative, never indirect.
    fn pointer(&mut self, encoding: u8) -> Result<u64, LsdaRefusal> {
        let place = self.base.wrapping_add(self.at as u64);
        let value = self.value(encoding & 0x0f)?;
        match encoding & 0xf0 {
            0x00 => Ok(value),
            0x10 => Ok(place.wrapping_add(value)),
            _ => Err(LsdaRefusal::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn row(start: u64, end: u64, landing_pad: Option<u64>, action: u64) -> LandingPadRow {
        LandingPadRow {
            call_site: start..end,
            landing_pad,
            action,
        }
    }

    /// pumasim `main`'s first two records (`.gcc_except_table` at 0x7684d5): uleb128 offsets, LPStart omitted.
    #[test]
    fn a_record_s_pad_is_measured_from_the_frame_start() {
        let table = [
            0xff, 0xff, 0x01, 0x09, 0x2f, 0x0f, 0x00, 0x00, 0x44, 0x05, 0x90, 0x0b, 0x00,
        ];
        let rows = call_sites(&table, 0x7684d5, 0x1dc0a0..0x1dc690, true, 8).unwrap();
        let stated = [
            row(0x1dc0cf, 0x1dc0de, None, 0),
            row(0x1dc0e4, 0x1dc0e9, Some(0x1dc630), 0),
        ];
        assert_eq!(*rows, stated);
    }

    #[test]
    fn a_table_whose_records_overrun_its_length_is_refused() {
        let table = [
            0xff, 0xff, 0x01, 0x05, 0x2f, 0x0f, 0x00, 0x00, 0x44, 0x05, 0x90, 0x0b, 0x00,
        ];
        let read = call_sites(&table, 0, 0x1dc0a0..0x1dc690, true, 8);
        assert_eq!(read, Err(LsdaRefusal::Length));
        let outside = [0xff, 0xff, 0x01, 0x04, 0x2f, 0x0f, 0x00, 0x00];
        let read = call_sites(&outside, 0, 0x1dc0a0..0x1dc0b0, true, 8);
        assert_eq!(read, Err(LsdaRefusal::RangeOutsideFrame));
    }

    /// A 32-bit image's absolute LPStart is four bytes: `absptr` is the image's pointer size.
    #[test]
    fn an_absolute_lpstart_is_the_images_pointer_size() {
        let table = [
            0x00, 0x00, 0x10, 0x00, 0x00, 0xff, 0x01, 0x04, 0x02, 0x05, 0x10, 0x00,
        ];
        let rows = call_sites(&table, 0x2000, 0x1000..0x1100, true, 4).unwrap();
        assert_eq!(*rows, [row(0x1002, 0x1007, Some(0x1010), 0)]);
    }

    /// The personality scans in table order and stops past the call, so a table out of order or
    /// overlapping is refused, never sorted into one the runtime does not read.
    #[test]
    fn a_table_out_of_order_is_refused() {
        let swapped = [
            0xff, 0xff, 0x01, 0x08, 0x20, 0x05, 0x30, 0x00, 0x10, 0x05, 0x40, 0x00,
        ];
        let read = call_sites(&swapped, 0, 0x1000..0x1100, true, 8);
        assert_eq!(read, Err(LsdaRefusal::Unordered));
        let overlapping = [
            0xff, 0xff, 0x01, 0x08, 0x10, 0x05, 0x30, 0x00, 0x12, 0x05, 0x40, 0x00,
        ];
        let read = call_sites(&overlapping, 0, 0x1000..0x1100, true, 8);
        assert_eq!(read, Err(LsdaRefusal::Unordered));
        // A record starting where the last one ends is in order.
        let adjacent = [
            0xff, 0xff, 0x01, 0x08, 0x10, 0x05, 0x30, 0x00, 0x15, 0x05, 0x40, 0x00,
        ];
        let rows = call_sites(&adjacent, 0, 0x1000..0x1100, true, 8).unwrap();
        let stated = [
            row(0x1010, 0x1015, Some(0x1030), 0),
            row(0x1015, 0x101a, Some(0x1040), 0),
        ];
        assert_eq!(*rows, stated);
    }

    /// A record keeps its action; an indirect call-site encoding is refused, not read as direct.
    #[test]
    fn a_record_states_its_action_and_an_indirect_encoding_is_refused() {
        let table = [0xff, 0xff, 0x01, 0x04, 0x10, 0x05, 0x30, 0x03];
        let rows = call_sites(&table, 0, 0x1000..0x1100, true, 8).unwrap();
        assert_eq!(*rows, [row(0x1010, 0x1015, Some(0x1030), 3)]);
        let indirect = [0xff, 0xff, 0x81, 0x04, 0x10, 0x05, 0x30, 0x03];
        let read = call_sites(&indirect, 0, 0x1000..0x1100, true, 8);
        assert_eq!(read, Err(LsdaRefusal::Malformed));
    }

    /// One record to encode: the gap after the record above, its length, its pad and its action.
    type Record = (u64, u64, Option<u64>, u64);

    /// The `unwind-pe.h` formats a call-site field may take, with the largest value each holds here.
    const FORMATS: [(u8, u64); 9] = [
        (0x00, 0x7fff_ffff),
        (0x01, u64::MAX >> 2),
        (0x02, 0x7fff),
        (0x03, 0x7fff_ffff),
        (0x04, u64::MAX >> 2),
        (0x09, u64::MAX >> 2),
        (0x0a, 0x7fff),
        (0x0b, 0x7fff_ffff),
        (0x0c, u64::MAX >> 2),
    ];

    fn uleb(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                return out.push(byte);
            }
            out.push(byte | 0x80);
        }
    }

    fn sleb(out: &mut Vec<u8>, value: u64) {
        let mut value = value as i64;
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0) {
                return out.push(byte);
            }
            out.push(byte | 0x80);
        }
    }

    fn field(out: &mut Vec<u8>, format: u8, value: u64, little: bool, pointer: usize) {
        let width = match format {
            0x01 => return uleb(out, value),
            0x09 => return sleb(out, value),
            0x00 => pointer,
            0x02 | 0x0a => 2,
            0x03 | 0x0b => 4,
            _ => 8,
        };
        match little {
            true => out.extend_from_slice(&value.to_le_bytes()[..width]),
            false => out.extend_from_slice(&value.to_be_bytes()[8 - width..]),
        }
    }

    /// A table of `records` in `format` with LPStart omitted, and the rows it states for a frame at
    /// `start`, records laid out from the frame's start in order.
    fn encode(
        format: u8,
        records: &[Record],
        start: u64,
        little: bool,
        pointer: usize,
    ) -> (Vec<u8>, Vec<LandingPadRow>, u64) {
        let (mut body, mut rows, mut at) = (Vec::new(), Vec::new(), 0u64);
        for &(gap, len, pad, action) in records {
            at += gap;
            field(&mut body, format, at, little, pointer);
            field(&mut body, format, len, little, pointer);
            field(&mut body, format, pad.unwrap_or(0), little, pointer);
            uleb(&mut body, action);
            let landing_pad = pad.map(|pad| start + pad);
            rows.push(row(start + at, start + at + len, landing_pad, action));
            at += len;
        }
        let mut table = vec![OMIT, OMIT, format];
        uleb(&mut table, body.len() as u64);
        table.extend(body);
        (table, rows, at)
    }

    /// Up to 12 records, each field small enough that every start fits the format's width.
    fn records(bound: u64) -> impl Strategy<Value = Vec<Record>> {
        let bound = (bound / 32).min(0x1000);
        let pad = proptest::option::of(1..bound);
        prop::collection::vec((0..bound, 0..bound, pad, 0..0x200u64), 0..12)
    }

    fn table() -> impl Strategy<Value = (u8, Vec<Record>, bool, usize)> {
        (
            0..FORMATS.len(),
            any::<bool>(),
            prop_oneof![Just(4usize), Just(8)],
        )
            .prop_flat_map(|(format, little, pointer)| {
                let (format, bound) = FORMATS[format];
                (Just(format), records(bound), Just(little), Just(pointer))
            })
    }

    proptest! {
        /// The parser's fuzz target (D845): any bytes read or refuse without a panic, and a table
        /// read states only sorted, disjoint records inside the frame.
        #[test]
        fn any_bytes_read_whole_or_refuse(
            bytes in prop::collection::vec(any::<u8>(), 0..96),
            little in any::<bool>(),
            pointer in prop_oneof![Just(4usize), Just(8)],
        ) {
            let frame = 0x1000..0x1100;
            if let Ok(rows) = call_sites(&bytes, 0x4000, frame.clone(), little, pointer) {
                for row in rows.iter() {
                    prop_assert!(frame.start <= row.call_site.start);
                    prop_assert!(row.call_site.end <= frame.end);
                }
                for pair in rows.windows(2) {
                    prop_assert!(pair[0].call_site.end <= pair[1].call_site.start);
                }
            }
        }

        /// Every encoding states the records it was written from, and every truncation of the
        /// table is refused: a short table is never read as one with fewer pads.
        #[test]
        fn a_table_reads_as_written_and_no_prefix_reads(
            written in table(),
        ) {
            let (format, records, little, pointer) = written;
            let start = 0x40_0000;
            let (bytes, rows, span) = encode(format, &records, start, little, pointer);
            let frame = start..start + span + 1;
            let read = call_sites(&bytes, 0x9000, frame.clone(), little, pointer);
            prop_assert_eq!(read.as_deref(), Ok(&rows[..]));
            for cut in 0..bytes.len() {
                let short = call_sites(&bytes[..cut], 0x9000, frame.clone(), little, pointer);
                prop_assert!(short.is_err(), "a {cut}-byte prefix read: {short:?}");
            }
        }
    }
}
