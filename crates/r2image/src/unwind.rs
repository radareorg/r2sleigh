//! What the binary's call-frame information says about each function's frame.
//!
//! `.eh_frame` survives `strip --strip-all`: every unwinder needs it, so a stripped binary still
//! states, for each function it covers, where it starts and ends and where it saves each register
//! it preserves. That is a container fact, and the frame partition takes its save slots as
//! boundaries no local may cross.
//!
//! Each save is placed from the stack pointer on entry: the CFA at the function's first address is
//! that plus a constant the CIE states (`rsp + 8` on x86-64, `sp + 0` on AArch64). A frame whose
//! entry CFA is not stated so has its extent read and its saves refused, as a slot placed from a
//! guessed CFA is a guessed boundary. The first row also states how control enters the frame: as a
//! call leaves it, or, for a split-off part, with its parent's frame.
//!
//! It fails closed per entry: an FDE that does not parse is skipped, the rest still read. A
//! relocatable object's frames are read at the placed section base, each FDE starting where the
//! record at its `pc_begin` field resolves (zero until a static link fills it), or refused.
//! With no `.eh_frame` section, each FDE `PT_GNU_EH_FRAME`'s search table names is read from the
//! segment holding `eh_frame_ptr`, as the unwinder does; without a table, none (no end is stated).

use std::collections::BTreeMap;

pub use r2abi::frames::{FrameEntry, UnwindFrame, UnwindFrames};
pub use r2abi::statement::unwind::{LandingPadRow, LsdaRead, LsdaRefusal, Unwind, UnwindGap};
use r2abi::statement::{LoaderWrite, WriteKind};

/// What a call leaves for the architectures whose CFI this reads, in DWARF register numbers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CallState {
    stack_pointer: u16,
    /// The CFA's offset from the stack pointer just after a call.
    cfa: i64,
    /// Where the call stored the return address, as a column and a CFA offset; `None` where it stays in a register.
    return_slot: Option<(u16, i64)>,
}

/// The state a call leaves; `None` for an architecture not stated here, which reads every
/// frame's extent, no saves and no entry state.
pub(crate) fn call_state(architecture: object::Architecture) -> Option<CallState> {
    use object::Architecture as A;
    let (stack_pointer, cfa, return_slot) = match architecture {
        A::X86_64 | A::X86_64_X32 => (7, 8, Some((16, -8))),
        A::I386 => (4, 4, Some((8, -4))),
        A::Aarch64 | A::Aarch64_Ilp32 => (31, 0, None),
        A::Arm => (13, 0, None),
        A::Riscv32 | A::Riscv64 => (2, 0, None),
        _ => return None,
    };
    Some(CallState {
        stack_pointer,
        cfa,
        return_slot,
    })
}

/// The `PT_GNU_EH_FRAME` segment: `.eh_frame_hdr`'s bytes at the address the loader maps them.
#[derive(Clone, Copy)]
pub(crate) struct Header<'data> {
    pub address: u64,
    pub bytes: &'data [u8],
}

impl<'data> Header<'data> {
    fn parse(
        &self,
        endian: gimli::RunTimeEndian,
        address_size: u8,
    ) -> Option<gimli::ParsedEhFrameHdr<gimli::EndianSlice<'data, gimli::RunTimeEndian>>> {
        let bases = gimli::BaseAddresses::default().set_eh_frame_hdr(self.address);
        let header = gimli::EhFrameHdr::new(self.bytes, endian);
        header.parse(&bases, address_size).ok()
    }

    /// The address the header's `eh_frame_ptr` names: where `.eh_frame` begins.
    pub(crate) fn eh_frame(&self, little: bool, is_64: bool) -> Option<u64> {
        let endian = match little {
            true => gimli::RunTimeEndian::Little,
            false => gimli::RunTimeEndian::Big,
        };
        let parsed = self.parse(endian, if is_64 { 8 } else { 4 })?;
        parsed.eh_frame_ptr().direct().ok()
    }
}

/// What relocates a relocatable object's frames: where each section is placed, and where each record resolves, by its place, sorted.
pub(crate) struct Relocated<'a> {
    pub placed: &'a dyn Fn(&object::read::Section<'_, '_>) -> u64,
    pub targets: &'a [(u64, u64)],
}

/// What an FDE's LSDA is read against (D570): the loader's writes, which name the personality an
/// indirect pointer reaches; a relocatable object states none, so its frames read no table.
struct Tables<'a> {
    writes: &'a [LoaderWrite],
    /// Each section with an address, then each loaded segment: a region no section names.
    sections: Vec<(u64, &'a [u8])>,
    little: bool,
    /// The image's pointer size, an `absptr` field's width.
    pointer: usize,
}

impl Tables<'_> {
    /// The cited row of the import the personality pointer resolves to: a direct pointer, or a
    /// word no write names as an import, states none.
    fn personality(&self, pointer: gimli::Pointer) -> Option<&'static r2abi::runtime::Personality> {
        let gimli::Pointer::Indirect(place) = pointer else {
            return None;
        };
        let at = self.writes.partition_point(|write| write.place <= place);
        let write = self.writes.get(at.checked_sub(1)?)?;
        match &write.kind {
            WriteKind::Import { symbol, .. } if write.place == place => {
                r2abi::runtime::personality(symbol)
            }
            _ => None,
        }
    }

    /// The bytes from `at` to the end of the section holding it, or of the segment where none does.
    fn bytes(&self, at: u64) -> Option<&[u8]> {
        let (start, data) = (self.sections.iter())
            .find(|(start, data)| *start <= at && at - *start < data.len() as u64)?;
        data.get(usize::try_from(at - start).ok()?..)
    }

    fn read(
        &self,
        personality: Option<gimli::Pointer>,
        lsda: Option<gimli::Pointer>,
        frame: std::ops::Range<u64>,
    ) -> LsdaRead {
        let Some(personality) = personality else {
            return LsdaRead::None;
        };
        // A personality with no row is code whose effect nothing states, LSDA or none.
        let Some(personality) = self.personality(personality) else {
            return LsdaRead::PersonalityUnstated;
        };
        let Some(lsda) = lsda else {
            return LsdaRead::None;
        };
        let gimli::Pointer::Direct(at) = lsda else {
            return LsdaRead::Refused(LsdaRefusal::Malformed);
        };
        let Some(bytes) = self.bytes(at) else {
            return LsdaRead::Refused(LsdaRefusal::Unmapped);
        };
        match crate::lsda::call_sites(bytes, at, frame, self.little, self.pointer) {
            Ok(rows) => LsdaRead::Read { personality, rows },
            Err(refusal) => LsdaRead::Refused(refusal),
        }
    }
}

/// Read every frame `.eh_frame` and `.debug_frame` describe.
pub(crate) fn read(
    file: &object::File<'_>,
    debug_frame: Option<&[u8]>,
    header: Option<Header<'_>>,
    relocated: Option<&Relocated<'_>>,
    writes: &[LoaderWrite],
) -> UnwindFrames {
    use object::{Object as _, ObjectSection as _, ObjectSegment as _};
    let endian = match file.endianness() {
        object::Endianness::Little => gimli::RunTimeEndian::Little,
        object::Endianness::Big => gimli::RunTimeEndian::Big,
    };
    let call = call_state(file.architecture());
    let address_size = if file.is_64() { 8 } else { 4 };
    let section = |name: &str| {
        file.section_by_name(name).and_then(|section| {
            let address = match relocated {
                Some(relocated) => (relocated.placed)(&section),
                None => section.address(),
            };
            Some((address, section.data().ok()?))
        })
    };
    let targets = relocated.map(|relocated| relocated.targets);
    let mut bases = gimli::BaseAddresses::default();
    let header_address = section(".eh_frame_hdr").map(|(address, _)| address);
    if let Some(address) = header_address.or(header.map(|header| header.address)) {
        bases = bases.set_eh_frame_hdr(address);
    }
    if let Some((address, _)) = section(".text") {
        bases = bases.set_text(address);
    }
    if let Some((address, _)) = section(".got") {
        bases = bases.set_got(address);
    }
    let tables = Tables {
        writes: if relocated.is_some() { &[] } else { writes },
        sections: (file.sections())
            .filter(|section| section.address() != 0)
            .filter_map(|section| Some((section.address(), section.data().ok()?)))
            .chain(
                (file.segments())
                    .filter_map(|segment| Some((segment.address(), segment.data().ok()?))),
            )
            .collect(),
        little: endian == gimli::RunTimeEndian::Little,
        pointer: usize::from(address_size),
    };
    let mut reading = Reading {
        call,
        tables,
        endian,
        address_size,
        context: gimli::UnwindContext::new(),
        frames: UnwindFrames::default(),
    };
    if let Some((address, data)) = section(".eh_frame") {
        let mut eh_frame = gimli::EhFrame::new(data, endian);
        eh_frame.set_address_size(address_size);
        let bases = bases.clone().set_eh_frame(address);
        let at = targets.map(|targets| Placed {
            base: address,
            data,
            targets,
        });
        reading.section(&eh_frame, &bases, at, Unwinder::Runtime);
    } else if let Some(header) = header
        && reading.indexed(file, header, &bases).is_none()
    {
        reading.frames.entry_unread();
    }
    if let Some(data) = debug_frame {
        // A debug file's section is not in the program; neither copy is mapped, so its address is 0.
        let address = section(".debug_frame").map_or(0, |(address, _)| address);
        let mut debug_frame = gimli::DebugFrame::new(data, endian);
        debug_frame.set_address_size(address_size);
        let at = targets.map(|targets| Placed {
            base: address,
            data,
            targets,
        });
        reading.section(&debug_frame, &bases, at, Unwinder::Debugger);
    }
    let mut frames = reading.frames;
    frames.seal();
    frames
}

/// Who reads a section's frames: `.eh_frame` is the runtime unwinder's, `.debug_frame` only a
/// debugger's, so it states no unwinding.
#[derive(Clone, Copy)]
enum Unwinder {
    Runtime,
    Debugger,
}

/// One section's walk: the section, the bases its pointers read against, and whose frames they are.
struct Walk<'w, S> {
    section: &'w S,
    bases: &'w gimli::BaseAddresses,
    unwinder: Unwinder,
}

/// What every FDE of either section is read with: the call state its rows read, the tables its
/// LSDA reads; and the frames read so far.
struct Reading<'a> {
    call: Option<CallState>,
    tables: Tables<'a>,
    endian: gimli::RunTimeEndian,
    address_size: u8,
    context: gimli::UnwindContext<usize>,
    frames: UnwindFrames,
}

impl Reading<'_> {
    fn section<'a, S>(
        &mut self,
        section: &S,
        bases: &gimli::BaseAddresses,
        relocated: Option<Placed<'_>>,
        unwinder: Unwinder,
    ) where
        S: gimli::UnwindSection<gimli::EndianSlice<'a, gimli::RunTimeEndian>>,
        S::Offset: gimli::UnwindOffset<usize>,
    {
        let walk = Walk {
            section,
            bases,
            unwinder,
        };
        let mut entries = section.entries(bases);
        loop {
            let entry = match entries.next() {
                Ok(Some(entry)) => entry,
                Ok(None) => break,
                // A malformed length stops the walk: nothing after it can be found.
                Err(_) => {
                    self.unread(unwinder);
                    break;
                }
            };
            let gimli::CieOrFde::Fde(partial) = entry else {
                continue;
            };
            let Ok(fde) =
                partial.parse(|section, bases, offset| section.cie_from_offset(bases, offset))
            else {
                self.unread(unwinder);
                continue;
            };
            let start = match relocated {
                Some(placed) => placed.start(fde.offset()),
                None => Some(fde.initial_address()),
            };
            match start {
                Some(start) => self.insert(&walk, &fde, start),
                None => self.unread(unwinder),
            }
        }
    }

    /// An entry that does not read leaves uncovered addresses unread only where the runtime
    /// unwinder reads it: `.debug_frame` answers no unwinding.
    fn unread(&mut self, unwinder: Unwinder) {
        match unwinder {
            Unwinder::Runtime => self.frames.entry_unread(),
            Unwinder::Debugger => {}
        }
    }

    /// Each FDE `header`'s search table names, read from the loaded segment holding `.eh_frame`;
    /// `None` where the table itself does not read.
    fn indexed(
        &mut self,
        file: &object::File<'_>,
        header: Header<'_>,
        bases: &gimli::BaseAddresses,
    ) -> Option<()> {
        use gimli::{EhFrame, UnwindSection as _};
        use object::{Object as _, ObjectSegment as _};
        let parsed = header.parse(self.endian, self.address_size)?;
        let at = parsed.eh_frame_ptr().direct().ok()?;
        let data = file.segments().find_map(|segment| {
            let data = segment.data().ok()?;
            let offset = usize::try_from(at.checked_sub(segment.address())?).ok()?;
            (offset < data.len()).then(|| &data[offset..])
        })?;
        let mut eh_frame = EhFrame::new(data, self.endian);
        eh_frame.set_address_size(self.address_size);
        let bases = bases.clone().set_eh_frame(at);
        let table = parsed.table()?;
        let mut entries = table.iter(&bases);
        // A malformed entry stops the walk: the rows after it are read at its width.
        loop {
            let pointer = match entries.next() {
                Ok(Some((_, pointer))) => pointer,
                Ok(None) => return Some(()),
                Err(_) => return None,
            };
            let Ok(fde) = (table.pointer_to_offset(pointer)).and_then(|offset| {
                eh_frame.fde_from_offset(&bases, offset, EhFrame::cie_from_offset)
            }) else {
                self.frames.entry_unread();
                continue;
            };
            let walk = Walk {
                section: &eh_frame,
                bases: &bases,
                unwinder: Unwinder::Runtime,
            };
            self.insert(&walk, &fde, fde.initial_address());
        }
    }

    /// One FDE's frame, from `start`; an empty extent states none, an overflowing one is unread.
    fn insert<'a, S>(
        &mut self,
        walk: &Walk<'_, S>,
        fde: &gimli::FrameDescriptionEntry<gimli::EndianSlice<'a, gimli::RunTimeEndian>>,
        start: u64,
    ) where
        S: gimli::UnwindSection<gimli::EndianSlice<'a, gimli::RunTimeEndian>>,
        S::Offset: gimli::UnwindOffset<usize>,
    {
        if fde.len() == 0 {
            return;
        }
        let Some(end) = start.checked_add(fde.len()) else {
            return self.unread(walk.unwinder);
        };
        let (entry, saves) = (self.call)
            .and_then(|call| rows(walk.section, walk.bases, &mut self.context, fde, call))
            .unwrap_or_default();
        let lsda = match walk.unwinder {
            Unwinder::Runtime => {
                (self.tables).read(fde.cie().personality(), fde.lsda(), start..end)
            }
            Unwinder::Debugger => LsdaRead::DebugFrame,
        };
        self.frames.insert(UnwindFrame {
            start,
            end,
            saves,
            entry,
            lsda,
        });
    }
}

/// One section of a relocatable object's frames, at its placed address, with where each record resolves.
#[derive(Clone, Copy)]
struct Placed<'a> {
    base: u64,
    data: &'a [u8],
    targets: &'a [(u64, u64)],
}

impl Placed<'_> {
    /// Where the record at the `pc_begin` field of the FDE at `offset` resolves, or `None` where no record does.
    ///
    /// The field follows the entry's length and its CIE pointer, each four bytes
    /// in the 32-bit format and eight past a length of `0xffffffff`.
    fn start(&self, offset: usize) -> Option<u64> {
        let length = self.data.get(offset..offset.checked_add(4)?)?;
        let field = match length {
            [0xff, 0xff, 0xff, 0xff] => offset + 12 + 8,
            _ => offset + 4 + 4,
        };
        let place = self.base.checked_add(field as u64)?;
        let at = (self.targets)
            .binary_search_by_key(&place, |(place, _)| *place)
            .ok()?;
        Some(self.targets[at].1)
    }
}

/// How control enters the frame, and where the function saves each register from the stack
/// pointer on entry.
///
/// A save keeps its place for the rest of the function, so the union over every row is the set
/// of save slots; there are none when the first row's CFA is not the stack pointer plus a
/// constant, since the entry stack pointer is then not what the offsets are measured from.
fn rows<'a, S>(
    section: &S,
    bases: &gimli::BaseAddresses,
    context: &mut gimli::UnwindContext<usize>,
    fde: &gimli::FrameDescriptionEntry<gimli::EndianSlice<'a, gimli::RunTimeEndian>>,
    call: CallState,
) -> Option<(FrameEntry, BTreeMap<u16, i64>)>
where
    S: gimli::UnwindSection<gimli::EndianSlice<'a, gimli::RunTimeEndian>>,
    S::Offset: gimli::UnwindOffset<usize>,
{
    let mut table = fde.rows(section, bases, context).ok()?;
    // The first row is the state at the frame's first address.
    let first = table.next_row().ok()??;
    let entry = entered(first, call);
    let cfa = match first.cfa() {
        gimli::CfaRule::RegisterAndOffset { register, offset }
            if register.0 == call.stack_pointer =>
        {
            *offset
        }
        _ => return Some((entry, BTreeMap::new())),
    };
    let mut saves = BTreeMap::new();
    let mut save = |row: &gimli::UnwindTableRow<usize>| {
        for (register, rule) in row.registers() {
            if let gimli::RegisterRule::Offset(offset) = rule {
                // Saved at CFA + offset, and the CFA is the entry stack
                // pointer plus the constant the first row states.
                saves.insert(register.0, cfa.checked_add(*offset)?);
            }
        }
        Some(())
    };
    save(first)?;
    while let Some(row) = table.next_row().ok()? {
        save(row)?;
    }
    Some((entry, saves))
}

/// Whether a frame's first row is the state `call` leaves: a fragment is entered with its parent's frame.
fn entered(first: &gimli::UnwindTableRow<usize>, call: CallState) -> FrameEntry {
    entry_of(
        first.cfa(),
        first.registers().map(|(r, rule)| (r.0, rule)),
        call,
    )
}

/// A call's state where the CFA and every rule say so, a mid-function state only where they
/// positively state one, and unstated where a rule is an expression this does not evaluate.
fn entry_of<'r>(
    cfa: &gimli::CfaRule<usize>,
    mut rules: impl Iterator<Item = (u16, &'r gimli::RegisterRule<usize>)>,
    call: CallState,
) -> FrameEntry {
    use gimli::RegisterRule as R;
    let called_cfa = match cfa {
        gimli::CfaRule::RegisterAndOffset { register, offset } => {
            register.0 == call.stack_pointer && *offset == call.cfa
        }
        gimli::CfaRule::Expression(_) => return FrameEntry::Unstated,
    };
    let mut saved = false;
    let read = rules.try_for_each(|(register, rule)| {
        match rule {
            R::Undefined | R::SameValue => {}
            R::Offset(offset) if call.return_slot == Some((register, *offset)) => {}
            R::Offset(_) | R::ValOffset(_) | R::Register(_) => saved = true,
            _ => return Err(()),
        }
        Ok(())
    });
    match (read, called_cfa && !saved) {
        (Err(()), _) => FrameEntry::Unstated,
        (Ok(()), true) => FrameEntry::Called,
        (Ok(()), false) => FrameEntry::MidFunction,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const X86_64: CallState = CallState {
        stack_pointer: 7,
        cfa: 8,
        return_slot: Some((16, -8)),
    };

    #[test]
    fn an_entry_rule_this_does_not_evaluate_leaves_the_entry_unstated() {
        let at_call = gimli::CfaRule::RegisterAndOffset {
            register: gimli::Register(7),
            offset: 8,
        };
        let expression = gimli::UnwindExpression {
            offset: 0,
            length: 1,
        };
        let returned = gimli::RegisterRule::Offset(-8);
        let pushed = gimli::RegisterRule::Offset(-16);
        let opaque = gimli::RegisterRule::Expression(expression);
        let entry = |cfa: &gimli::CfaRule<usize>, rules: &[(u16, &gimli::RegisterRule<usize>)]| {
            entry_of(cfa, rules.iter().copied(), X86_64)
        };
        assert_eq!(entry(&at_call, &[(16, &returned)]), FrameEntry::Called);
        assert_eq!(
            entry(&at_call, &[(16, &returned), (6, &pushed)]),
            FrameEntry::MidFunction
        );
        assert_eq!(
            entry(&at_call, &[(16, &returned), (6, &opaque)]),
            FrameEntry::Unstated
        );
        let by_expression = gimli::CfaRule::Expression(expression);
        assert_eq!(
            entry(&by_expression, &[(16, &returned)]),
            FrameEntry::Unstated
        );
        let moved = gimli::CfaRule::RegisterAndOffset {
            register: gimli::Register(7),
            offset: 16,
        };
        assert_eq!(entry(&moved, &[(16, &returned)]), FrameEntry::MidFunction);
    }

    fn frames_of(bytes: &[u8]) -> UnwindFrames {
        let file = object::File::parse(bytes).expect("an object");
        let located = crate::roles::Located::of(&file);
        read(
            &file,
            crate::debug::sections::DebugSections::read(&file, None, Vec::new()).frame(),
            located.header(),
            None,
            &[],
        )
    }

    /// The DWARF fixture is a clang x86-64 ELF; its `.eh_frame` describes every
    /// function. Each frame's first save is the return address (column 16) at
    /// the entry stack pointer itself, and a frame-pointer prologue saves rbp
    /// (column 6) in the eight bytes below it.
    #[test]
    fn every_frame_states_its_extent_and_where_the_return_address_is() {
        let frames = frames_of(include_bytes!("../tests/data/dwarf_prototypes.elf"));
        assert!(!frames.is_empty());
        for frame in frames.frames() {
            assert!(frame.start < frame.end, "{frame:?}");
            assert_eq!(frame.saves.get(&16), Some(&0), "{frame:?}");
            if let Some(rbp) = frame.saves.get(&6) {
                assert_eq!(*rbp, -8, "{frame:?}");
            }
        }
        let first = frames.frames().next().expect("a frame");
        assert_eq!(frames.unwind(first.start), first.lsda.unwind(first.start));
        assert!(
            frames
                .frames()
                .any(|frame| frame.saves.get(&6) == Some(&-8)),
            "a frame-pointer prologue saves rbp: {frames:?}"
        );
        assert!(
            frames
                .frames()
                .all(|frame| frame.entry == FrameEntry::Called),
            "every frame begins a function: {frames:?}"
        );
    }

    /// GCC's `.cold` part has an FDE of its own whose first row is its parent's state at the
    /// jump; the parent and a leaf begin in the state a call leaves (`cold_fragment.py`).
    #[test]
    fn a_frame_entered_with_its_parent_s_state_is_a_fragment() {
        let frames = frames_of(include_bytes!("../tests/data/cold_fragment.elf"));
        let entry = |start| frames.at(start).map(|frame| frame.entry);
        assert_eq!(entry(0x401000), Some(FrameEntry::Called));
        assert_eq!(entry(0x401010), Some(FrameEntry::MidFunction));
        assert_eq!(entry(0x401020), Some(FrameEntry::Called));
        // The fragment's saves are measured from the stack pointer at its own first address.
        let cold = frames.at(0x401010).expect("the fragment's frame");
        assert_eq!(cold.saves.get(&3), Some(&0));
    }

    /// `f`'s `.eh_frame` FDE does not read and `.debug_frame` covers it: the runtime unwinder never
    /// reads that, so `f`'s unwinding is unread, never "resumes" (`debug_frame_twin.py`).
    #[test]
    fn a_debug_frame_states_no_unwinding() {
        let frames = frames_of(include_bytes!("../tests/data/debug_frame_twin.elf"));
        let f = frames.at(0x401000).expect("f's `.debug_frame` frame");
        assert_eq!(f.lsda, LsdaRead::DebugFrame);
        assert_eq!(
            frames.unwind(0x401004),
            Unwind::Unread(UnwindGap::EntryUnread)
        );
        let g = frames.at(0x401010).expect("g's `.eh_frame` frame");
        assert_eq!(g.lsda, LsdaRead::None);
        assert_eq!(frames.unwind(0x401010), Unwind::Resumes);
    }

    /// Every `.eh_frame` FDE reads and a `.debug_frame` one does not: no runtime unwinder reads that,
    /// so an address no frame covers stays unframed (`debug_frame_twin.py`).
    #[test]
    fn an_unread_debug_frame_entry_leaves_runtime_unwinding_stated() {
        let frames = frames_of(include_bytes!("../tests/data/debug_frame_unread.elf"));
        assert_eq!(frames.unwind(0x401018), Unwind::Unframed);
        assert_eq!(frames.unwind(0x401004), Unwind::Resumes);
    }

    /// `strip --strip-all` keeps `.eh_frame`: the stripped twin states the
    /// same frames.
    #[test]
    fn a_stripped_binary_states_the_same_frames() {
        let full = frames_of(include_bytes!("../tests/data/dwarf_prototypes.elf"));
        let stripped = frames_of(include_bytes!(
            "../tests/data/dwarf_prototypes_stripped.elf"
        ));
        assert_eq!(full, stripped);
    }
}
