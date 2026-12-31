//! Program image: what the engine needs from a binary before any analysis runs.
//!
//! An `Image` answers three questions without radare2: which architecture the
//! bytes are for, where execution can start, and what byte lives at a virtual
//! address. Everything is extracted into owned values at open time, so an
//! `Image` borrows nothing, is `Send + Sync`, and can be shared across analysis
//! threads behind an `Arc`.
#![cfg_attr(dylint_lib = "r2sleigh_lints", deny(entity_keyed_map))]

use object::read::{Object, ObjectSection, ObjectSegment, ObjectSymbol};
mod companion;
mod debug;
mod held;
mod language;
mod loader;
mod lsda;
mod pe;
mod platform;
mod posture;
mod roles;
pub mod unwind;
mod versions;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{path} is a directory, not a binary")]
    Directory { path: String },
    #[error("unrecognised binary: {0}")]
    Parse(String),
    #[error("this build decodes no {} code", architecture_name(*.0))]
    UnsupportedArchitecture(object::Architecture),
    #[error("this build decodes no code for e_machine {0:#x}")]
    UnknownMachine(u16),
    #[error(
        "unrecognised binary: a universal binary with {slices} slices, none of an architecture this build decodes"
    )]
    NoSupportedSlice { slices: usize },
    #[error("unrecognised binary: its universal slice runs past the file")]
    SliceOutOfFile,
    #[error("a write at {0:#x} runs past the end of the address space")]
    WriteOverflows(u64),
    #[error("nothing mapped at {start:#x}..{end:#x} to write over")]
    WriteUnmapped { start: u64, end: u64 },
    #[error("an object's sections need more address space than there is")]
    Unplaceable,
    #[error("{size} raw bytes at {vaddr:#x} run past the end of the address space")]
    RawOverflows { vaddr: u64, size: u64 },
    #[error("the image cannot be placed at {base:#x}: {why}")]
    Unplaced {
        base: u64,
        why: r2abi::placement::Unplaceable,
    },
    #[error("a patched image cannot be placed: its patches are at the old addresses")]
    PlacedPatched,
}

/// What an architecture the object reader names is called, where this build has no decoder for it.
fn architecture_name(architecture: object::Architecture) -> &'static str {
    use object::Architecture as A;
    match architecture {
        A::Mips | A::Mips64 | A::Mips64_N32 => "MIPS",
        A::PowerPc | A::PowerPc64 => "PowerPC",
        A::Riscv32 => "RISC-V 32",
        A::Sparc | A::Sparc32Plus | A::Sparc64 => "SPARC",
        A::S390x => "s390x",
        A::LoongArch64 => "LoongArch",
        A::Avr => "AVR",
        A::Msp430 => "MSP430",
        A::Bpf | A::Sbf => "BPF",
        A::Hexagon => "Hexagon",
        A::Xtensa => "Xtensa",
        A::Wasm32 | A::Wasm64 => "WebAssembly",
        A::Csky => "C-SKY",
        A::E2K32 | A::E2K64 => "Elbrus",
        A::M68k => "68k",
        _ => "such",
    }
}

pub use companion::{Companion, CompanionProof, CompanionRefusal, DebugLink, Wanted};
pub use loader::minidebug::{BUDGET as MINIDEBUG_BUDGET, MiniDebugRefusal};
pub use r2abi::statement::*;

/// The mapping a symbol name states, per the ARM ELF ABI: `$a`, `$t` or `$d`,
/// optionally followed by `.` and anything.
fn mapping(name: &str) -> Option<Mapping> {
    let (tag, rest) = name.split_at_checked(2)?;
    if !(rest.is_empty() || rest.starts_with('.')) {
        return None;
    }
    match tag {
        "$a" => Some(Mapping::Arm),
        "$t" => Some(Mapping::Thumb),
        "$d" => Some(Mapping::Data),
        _ => None,
    }
}

/// The address a code pointer names, with the mode bit taken off.
///
/// On 32-bit ARM the low bit of a function's address selects Thumb rather than
/// forming part of the address: the ELF ABI says so, and no instruction begins
/// at an odd address on a machine whose instructions are two- or four-byte
/// aligned. Keeping the bit made an entry point decode from one byte into
/// itself and every instruction after it read from the wrong place.
///
/// The mode the bit selected is kept beside the address, as `Symbol::thumb`.
fn code_address(arch: &Arch, value: u64) -> u64 {
    match is_arm32(arch) {
        true => value & !1,
        false => value,
    }
}

/// Whether the low bit of a function's address selects Thumb on this machine.
fn is_arm32(arch: &Arch) -> bool {
    arch.name == "ARM" && arch.bits == 32
}

/// Where a Mach-O starts and the file offset of the field stating it: `LC_MAIN`'s `entryoff` is
/// an offset from the segment mapping the header, `LC_UNIXTHREAD`'s pc an address (audit W33).
struct MachEntry {
    /// The address, with ARM's mode bit still on it.
    raw: u64,
    field: Option<u64>,
    main: bool,
}

fn macho_entry(file: &object::File<'_>, data: &[u8]) -> Option<MachEntry> {
    match file {
        object::File::MachO64(macho) => mach_entry(macho, data),
        object::File::MachO32(macho) => mach_entry(macho, data),
        _ => None,
    }
}

fn mach_entry<'data, Mach, R>(
    file: &object::read::macho::MachOFile<'data, Mach, R>,
    data: &'data [u8],
) -> Option<MachEntry>
where
    Mach: object::read::macho::MachHeader<Endian = object::Endianness>,
    R: object::ReadRef<'data>,
{
    use object::macho;
    use object::read::macho::LoadCommandVariant as Variant;
    use object::read::macho::Segment as _;

    let endian = file.macho_header().endian().ok()?;
    let mut commands = file.macho_header().load_commands(endian, data, 0).ok()?;
    let mut header = None;
    let mut entryoff = None;
    // Load commands follow the header back to back, so each starts where the last one's size ends.
    let mut at = std::mem::size_of::<Mach>() as u64;
    while let Ok(Some(command)) = commands.next() {
        if command.cmd() == macho::LC_MAIN
            && let Ok(main) = command.data::<macho::EntryPointCommand<Mach::Endian>>()
        {
            // `entryoff` follows `cmd` and `cmdsize`.
            entryoff = Some((main.entryoff.get(endian), at + 8));
        }
        at += u64::from(command.cmdsize());
        let segment = match command.variant() {
            Ok(Variant::Segment32(segment, _)) => Some((
                u64::from(segment.vmaddr.get(endian)),
                segment.file_range(endian),
            )),
            Ok(Variant::Segment64(segment, _)) => {
                Some((segment.vmaddr.get(endian), segment.file_range(endian)))
            }
            _ => None,
        };
        if header.is_none()
            && let Some((vmaddr, (0, 1..))) = segment
        {
            header = Some(vmaddr);
        }
    }
    match entryoff {
        Some((entryoff, field)) => Some(MachEntry {
            raw: header?.checked_add(entryoff)?,
            field: Some(field),
            main: true,
        }),
        // No `LC_MAIN`: `object` reads `LC_UNIXTHREAD`'s pc, which is an address.
        None => Some(MachEntry {
            raw: Some(file.entry()).filter(|pc| *pc != 0)?,
            field: None,
            main: false,
        }),
    }
}

/// Whether a Mach-O symbol is `N_INDR`: an alias whose `n_value` is the string-table index of the
/// name it stands for, so it states no address of its own. One record read, by index.
fn macho_indirect(file: &object::File<'_>, index: object::SymbolIndex) -> bool {
    use object::read::macho::Nlist as _;
    let n_type = match file {
        object::File::MachO32(macho) => macho
            .macho_symbol_table()
            .symbol(index)
            .map(|nlist| nlist.n_type()),
        object::File::MachO64(macho) => macho
            .macho_symbol_table()
            .symbol(index)
            .map(|nlist| nlist.n_type()),
        _ => return false,
    };
    n_type.is_ok_and(|n_type| !n_type.is_stab() && n_type.typ() == object::macho::N_INDR)
}

/// The dylibs a two-level namespace image loads, in load-command order: a library ordinal `n` is
/// entry `n - 1` (`<mach-o/nlist.h>`, `GET_LIBRARY_ORDINAL`). `None` for a flat namespace.
fn macho_dylibs(file: &object::File<'_>) -> Option<Vec<Option<Arc<str>>>> {
    match file {
        object::File::MachO32(macho) => two_level_dylibs(macho),
        object::File::MachO64(macho) => two_level_dylibs(macho),
        _ => None,
    }
}

fn two_level_dylibs<Mach: object::read::macho::MachHeader>(
    macho: &object::read::macho::MachOFile<'_, Mach>,
) -> Option<Vec<Option<Arc<str>>>> {
    let endian = macho.endian();
    if !(macho.macho_header().flags(endian)).contains(object::macho::MH_TWOLEVEL) {
        return None;
    }
    let mut commands = macho.macho_load_commands().ok()?;
    let mut dylibs = Vec::new();
    while let Ok(Some(command)) = commands.next() {
        if let Ok(Some(dylib)) = command.dylib() {
            let name = command.string(endian, dylib.dylib.name).ok();
            dylibs.push(name.map(|name| String::from_utf8_lossy(name).into()));
        }
    }
    Some(dylibs)
}

/// The dylib an undefined symbol's `n_desc` names by ordinal; 0 (this image), `0xfe` (dynamic
/// lookup) and `0xff` (the executable) name none.
fn ordinal_dylib(
    dylibs: &[Option<Arc<str>>],
    n_desc: object::macho::SymbolDesc,
) -> Option<Arc<str>> {
    let ordinal = usize::from(n_desc.library().index()?);
    dylibs.get(ordinal.checked_sub(1)?)?.clone()
}

/// Where ELF's header states the entry point: `e_entry`, after the sixteen
/// identification bytes and the type, machine and version fields.
const ELF_ENTRY_FIELD: u64 = 0x18;

/// Every function an initialiser array names, by section type or `DT_*_ARRAY` tag (never by name),
/// each slot read as the loader leaves it (ROADMAP D662). `O(n log n)` in slots.
fn initialisers(
    sections: &[Section],
    dynamic: Vec<loader::DynamicArray>,
    writes: &[LoaderWrite],
    data: &[u8],
    arch: &Arch,
) -> Vec<Entry> {
    const S_MOD_INIT_FUNC_POINTERS: u32 = 0x9;
    const S_MOD_TERM_FUNC_POINTERS: u32 = 0xa;
    let pointer = u64::from(arch.bits / 8);
    let sectioned = sections.iter().filter_map(|section| {
        let kind = match section.stated {
            SectionStatement::Elf { sh_type: 14, .. } => EntryKind::Init,
            SectionStatement::Elf { sh_type: 15, .. } => EntryKind::Fini,
            SectionStatement::Elf { sh_type: 16, .. } => EntryKind::Preinit,
            SectionStatement::MachO { flags } if flags & 0xff == S_MOD_INIT_FUNC_POINTERS => {
                EntryKind::Init
            }
            SectionStatement::MachO { flags } if flags & 0xff == S_MOD_TERM_FUNC_POINTERS => {
                EntryKind::Fini
            }
            _ => return None,
        };
        Some(loader::DynamicArray {
            kind,
            vaddr: section.vaddr,
            offset: section.file_offset,
            size: section.file_size.min(section.vsize),
        })
    });
    let mut slots = (dynamic.into_iter().chain(sectioned))
        .flat_map(|array| {
            (0..array.size / pointer).map(move |slot| {
                let at = slot * pointer;
                (array.vaddr + at, array.offset + at, array.kind)
            })
        })
        .collect::<Vec<_>>();
    // A slot the dynamic table and a section both state is one entry, the loader's (stable sort).
    slots.sort_by_key(|(place, ..)| *place);
    slots.dedup_by_key(|(place, ..)| *place);
    let mut found = Vec::new();
    for (place, offset, kind) in slots {
        let raw = match r2abi::statement::write_at(writes, place) {
            Some(write) if write.place == place && write.width == pointer => write.value(),
            // Written with a value the container does not state, or only in part.
            Some(_) => None,
            None => usize::try_from(offset)
                .ok()
                .and_then(|at| data.get(at..at.checked_add(pointer as usize)?))
                .map(|bytes| read_pointer(bytes, arch.endian)),
        };
        let Some(raw) = raw else {
            continue;
        };
        let vaddr = code_address(arch, raw);
        // Zero is an empty slot, and all ones the terminator an old `.ctors` ends with.
        if vaddr == 0 || raw == u64::MAX >> (64 - arch.bits) {
            continue;
        }
        found.push(Entry {
            vaddr,
            kind,
            thumb: is_arm32(arch) && raw & 1 == 1,
            stated_at: Some(StatedAt {
                offset,
                vaddr: Some(place),
            }),
        });
    }
    found
}

/// Every function start the Mach-O linker recorded.
///
/// `LC_FUNCTION_STARTS` is a ULEB128 delta chain from the first text address,
/// written by the linker from what it actually laid out. Nothing has to be
/// inferred from it: a body nothing calls and no symbol names is still stated
/// here, which is the only thing that finds it once a walk correctly stops at
/// a call that never returns.
fn macho_function_starts(file: &object::File<'_>, data: &[u8]) -> Vec<u64> {
    match file {
        object::File::MachO64(macho) => function_starts(macho, data),
        object::File::MachO32(macho) => function_starts(macho, data),
        _ => Vec::new(),
    }
}

fn function_starts<'data, Mach, R>(
    file: &object::read::macho::MachOFile<'data, Mach, R>,
    data: &'data [u8],
) -> Vec<u64>
where
    Mach: object::read::macho::MachHeader<Endian = object::Endianness>,
    R: object::ReadRef<'data>,
{
    use object::macho;
    use object::read::macho::Segment as _;

    let Ok(endian) = file.macho_header().endian() else {
        return Vec::new();
    };
    let Ok(mut commands) = file.macho_header().load_commands(endian, data, 0) else {
        return Vec::new();
    };
    let mut span = None;
    let mut base = None;
    while let Ok(Some(command)) = commands.next() {
        if command.cmd() == macho::LC_FUNCTION_STARTS
            && let Ok(linkedit) = command.data::<macho::LinkeditDataCommand<Mach::Endian>>()
        {
            span = Some((
                linkedit.dataoff.get(endian) as usize,
                linkedit.datasize.get(endian) as usize,
            ));
        }
        if base.is_none()
            && let Ok(variant) = command.variant()
        {
            base = match variant {
                object::read::macho::LoadCommandVariant::Segment32(segment, _)
                    if segment.name() == b"__TEXT" =>
                {
                    Some(u64::from(segment.vmaddr.get(endian)))
                }
                object::read::macho::LoadCommandVariant::Segment64(segment, _)
                    if segment.name() == b"__TEXT" =>
                {
                    Some(segment.vmaddr.get(endian))
                }
                _ => None,
            };
        }
    }
    let (Some((offset, size)), Some(base)) = (span, base) else {
        return Vec::new();
    };
    let Some(end) = offset.checked_add(size) else {
        return Vec::new();
    };
    let Some(bytes) = data.get(offset..end) else {
        return Vec::new();
    };
    let mut starts = Vec::new();
    let mut address = base;
    let mut cursor = bytes.iter().copied();
    loop {
        let mut delta = 0u64;
        let mut shift = 0u32;
        loop {
            let Some(byte) = cursor.next() else {
                return starts;
            };
            if shift >= 64 {
                return starts;
            }
            delta |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        // A zero delta terminates the chain; the table is padded with them.
        if delta == 0 {
            return starts;
        }
        let Some(next) = address.checked_add(delta) else {
            return starts;
        };
        address = next;
        starts.push(address);
    }
}

/// Whether the loader maps this section, asked of the format rather than
/// guessed from the address.
///
/// ELF says so outright with `SHF_ALLOC`. The other formats have no section a
/// loader ignores in the same way, so a section they declare is mapped.
/// Where each section of the image is: the address a linked image states, or the place this reader gives a relocatable object's.
///
/// An object states no addresses, so each section the file holds is put at
/// its own file offset above one base, as radare2 puts it; one it holds no
/// bytes for (`.bss`) is put after the file's end, at its alignment, so no two
/// sections share an address. What a static link adds for the object's
/// references -- a stub per import it branches to, a slot per symbol it reads
/// through the global offset table -- begins at `linkage`, past them all.
struct Placement {
    relocatable: bool,
    /// Each unbacked section, by index.
    unbacked: BTreeMap<usize, u64>,
    /// Each common symbol, by its index in the symbol table: the static linker allocates it.
    common: BTreeMap<usize, u64>,
    linkage: u64,
}

impl Placement {
    const BASE: u64 = 0x0800_0000;

    /// Fails where the sections, placed one after another, run past the address space.
    fn of(file: &object::File<'_>, length: u64) -> Result<Self, ImageError> {
        // A Mach-O object states each section's address (`addr`, laid out from 0) and each symbol's
        // (`n_value`), so only ELF and COFF objects are placed.
        let relocatable = file.kind() == object::ObjectKind::Relocatable
            && file.format() != object::BinaryFormat::MachO;
        let mut unbacked = BTreeMap::new();
        let mut end = Self::BASE
            .checked_add(length)
            .ok_or(ImageError::Unplaceable)?;
        if relocatable {
            for section in file.sections() {
                if section.file_range().is_some() || section.size() == 0 {
                    continue;
                }
                let align = section.align().clamp(1, 1 << 16);
                let at = end.checked_next_multiple_of(align);
                let at = at.ok_or(ImageError::Unplaceable)?;
                unbacked.insert(section.index().0, at);
                end = at
                    .checked_add(section.size())
                    .ok_or(ImageError::Unplaceable)?;
            }
        }
        let mut common = BTreeMap::new();
        let commons = file.symbols().filter(|_| relocatable);
        for symbol in commons.filter(|symbol| loader::common(file, symbol)) {
            // A common symbol's value is its alignment.
            let align = symbol.address().clamp(1, 1 << 16);
            let at = end.checked_next_multiple_of(align);
            let at = at.ok_or(ImageError::Unplaceable)?;
            common.insert(symbol.index().0, at);
            end = at
                .checked_add(symbol.size())
                .ok_or(ImageError::Unplaceable)?;
        }
        let linkage = end.checked_next_multiple_of(0x1000);
        Ok(Self {
            relocatable,
            unbacked,
            common,
            linkage: linkage.ok_or(ImageError::Unplaceable)?,
        })
    }

    fn at(&self, section: &object::read::Section<'_, '_>) -> u64 {
        if !self.relocatable {
            return section.address();
        }
        match section.file_range() {
            Some((offset, _)) => Self::BASE + offset,
            None => self
                .unbacked
                .get(&section.index().0)
                .copied()
                .unwrap_or(Self::BASE),
        }
    }
}

fn section_is_loaded<'a>(section: &impl object::read::ObjectSection<'a>) -> bool {
    match section.flags() {
        object::SectionFlags::Elf { sh_flags, .. } => sh_flags.contains(object::elf::SHF_ALLOC),
        _ => true,
    }
}

/// Whether the container states this section holds instructions.
///
/// `object` reads a Mach-O section's kind off its segment and section names
/// and knows only `__TEXT,__text` as code, so every stub section read as data;
/// the section's own attributes say which hold instructions. For ELF and COFF
/// `object` derives the kind from the flags that state it -- `SHF_EXECINSTR`
/// on an allocated section, `IMAGE_SCN_CNT_CODE` or `IMAGE_SCN_MEM_EXECUTE` --
/// so its answer there is the container's.
fn states_instructions<'a>(section: &impl object::read::ObjectSection<'a>) -> bool {
    use object::macho::{S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS};
    match section.flags() {
        object::SectionFlags::MachO { flags, .. } => {
            flags.intersects(S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)
        }
        _ => section.kind() == object::SectionKind::Text,
    }
}

/// A parsed binary, with its bytes retained for address reads.
#[derive(Debug, Clone)]
pub struct Image {
    data: held::Held,
    /// Where these bytes begin in the file: a fat Mach-O's slice, zero for any other.
    file_base: u64,
    /// What the container states, read once: nothing after the parse changes
    /// which sections, symbols or relocations exist.
    container: Container,
    /// Bytes written over the file's own, by address.
    ///
    /// A patch is a layer rather than an edit: the file on disk is untouched
    /// until someone asks for it to be written, and every read sees through.
    /// One byte per entry, because that is what makes a patch reversible at
    /// any granularity and a listing of them a grouping rather than a record.
    patches: BTreeMap<u64, u8>,
    /// Which state of the image's bytes this is.
    ///
    /// A patched byte is a different key to whatever caches a prepared body, so
    /// analysis keyed on bytes is already correct across a patch. What is not
    /// keyed on bytes is everything *derived* from them and held beside the
    /// image -- the import table decoded out of the stub section, the names, the
    /// relocation slots. This counter is what those are keyed on, so a holder
    /// can tell that what it derived is no longer about this image.
    ///
    /// Only the bytes. Which addresses exist does not move: `write` refuses a
    /// range the file does not map, so a patch can neither create an address
    /// nor destroy one, and nothing mutates the segments or sections after the
    /// file is parsed.
    byte_revision: u64,
    /// Which addresses each write covered, and the revision it made.
    ///
    /// A holder that recorded which bytes it read can ask whether anything it
    /// read has been written since, which is what lets an answer about one
    /// function survive a patch to another. Bounded by the number of writes a
    /// session makes, which is the number of times someone typed one.
    written: Vec<(u64, std::ops::Range<u64>)>,
    /// Which open program this is, among those this process has opened.
    ///
    /// Two images of one file are still two programs: one may be patched and
    /// the other not, and nothing in the bytes tells them apart. Anything that
    /// keeps an answer beside the image it was computed from records this too,
    /// so one program's answer is never served for another's.
    identity: u64,
    /// Why `.gnu_debugdata` is refused, where the container holds one that does not read.
    minidebug: Option<MiniDebugRefusal>,
    /// The debug sections that did not read, the program's or its debug file's.
    debug_refused: Vec<debug::sections::SectionRefusal>,
    /// Why the section header table was not read, where `object` refused it: the image then states
    /// its segments and dynamic table alone (D577).
    sections_refused: Option<String>,
    /// The header's entry where no code backs it: `ie` lists it, and nothing walks from it (D577).
    unbacked_entry: Option<Entry>,
}

/// How many programs this process has opened.
static OPENED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_identity() -> u64 {
    OPENED.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// A binary mapped but not read, so its debug file can be offered first (doc/adr-debug-files.md).
pub struct Opening {
    data: held::Held,
    debug: Option<DebugFile>,
}

/// A debug file's bytes, and its sections that were decompressed to judge it.
type DebugBytes = (held::Held, Vec<debug::sections::Decoded>);

/// The debug file taken, and its stamp from before the proof. One with symbols alone may give way
/// to another, so its bytes are not held until the image is built.
struct DebugFile {
    file: std::fs::File,
    before: companion::Stamp,
    dwarf: Option<DebugBytes>,
}

impl DebugFile {
    /// Its bytes for the image, or the refusal where it changed since the proof began.
    fn bytes(self) -> Result<DebugBytes, CompanionRefusal> {
        companion::unchanged(&self.file, self.before)?;
        match self.dwarf {
            Some(bytes) => Ok(bytes),
            None => held::Held::map(&self.file)
                .map(|held| (held, Vec::new()))
                .map_err(|error| CompanionRefusal::Unread(error.to_string())),
        }
    }
}

impl Opening {
    /// The binary at `path`, its bytes mapped from the file rather than copied into the heap.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ImageError> {
        let path = path.as_ref();
        let io = |source| ImageError::Io {
            path: path.display().to_string(),
            source,
        };
        if path.is_dir() {
            let path = path.display().to_string();
            return Err(ImageError::Directory { path });
        }
        let file = std::fs::File::open(path).map_err(io)?;
        Ok(Self::of(held::Held::map(&file).map_err(io)?))
    }

    const fn of(data: held::Held) -> Self {
        Self { data, debug: None }
    }

    /// What the program states about a separate debug file; `None` where it takes none.
    pub fn wanted(&self) -> Option<Wanted> {
        companion::wanted(&object::File::parse(&*self.data).ok()?)
    }

    /// Take `file`, found under `name`, as the program's debug file where it is proved to be and
    /// adds something. One with DWARF replaces the one taken before; one without is then refused.
    pub fn offer(
        &mut self,
        name: &str,
        file: &std::fs::File,
    ) -> Result<Companion, CompanionRefusal> {
        let unread = |error: String| CompanionRefusal::Unread(error);
        let program = object::File::parse(&*self.data).map_err(|e| unread(e.to_string()))?;
        let (before, (held, proof, dwarf, decoded)) = companion::judged(file, |before| {
            let held = held::Held::map(file).map_err(|error| unread(error.to_string()))?;
            let debug = object::File::parse(&*held).map_err(|e| unread(e.to_string()))?;
            let crc = || companion::crc_of(file, before.size);
            let proof = companion::prove(&program, name, &debug, crc)?;
            let (dwarf, decoded) = companion::added(&program, &debug)?;
            drop(debug);
            Ok((held, proof, dwarf, decoded))
        })?;
        if self.debug.is_some() && !dwarf {
            return Err(CompanionRefusal::Another);
        }
        self.debug = Some(DebugFile {
            file: file.try_clone().map_err(|e| unread(e.to_string()))?,
            before,
            dwarf: dwarf.then_some((held, decoded)),
        });
        Ok(Companion { proof, dwarf })
    }

    /// The program read, with what the debug file taken states as its own; without it, and with
    /// the refusal, where that file changed since.
    pub fn image(self) -> Result<(Image, Option<CompanionRefusal>), ImageError> {
        let (debug, refused) = match self.debug.map(DebugFile::bytes) {
            None => (None, None),
            Some(Ok(bytes)) => (Some(bytes), None),
            Some(Err(why)) => (None, Some(why)),
        };
        Ok((Image::held(self.data, debug)?, refused))
    }
}

impl Image {
    /// The binary at `path` alone: no debug file is looked for ([`Opening`]).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ImageError> {
        Opening::open(path)?.image().map(|(image, _)| image)
    }

    /// The file at `path` as raw bytes of `arch`, mapped read-execute at address 0, as radare2's
    /// `-a -b` open it. No container states anything: no entry, symbol or section (D577).
    pub fn open_raw(path: impl AsRef<Path>, arch: Arch) -> Result<Self, ImageError> {
        let path = path.as_ref();
        let io = |source| ImageError::Io {
            path: path.display().to_string(),
            source,
        };
        let file = std::fs::File::open(path).map_err(io)?;
        Self::raw_held(
            held::Held::map(&file).map_err(io)?,
            arch,
            0,
            Permissions::RX,
        )
    }

    /// `data` as raw bytes of `arch`, mapped whole at `vaddr` with `permissions`: what a host maps
    /// with no container, which states nothing else (D577, D750).
    pub fn raw(
        data: Vec<u8>,
        arch: Arch,
        vaddr: u64,
        permissions: Permissions,
    ) -> Result<Self, ImageError> {
        Self::raw_held(held::Held::Owned(data), arch, vaddr, permissions)
    }

    fn raw_held(
        data: held::Held,
        arch: Arch,
        vaddr: u64,
        permissions: Permissions,
    ) -> Result<Self, ImageError> {
        let size = data.len() as u64;
        if size > 0 && vaddr.checked_add(size - 1).is_none() {
            return Err(ImageError::RawOverflows { vaddr, size });
        }
        let segments = (size > 0)
            .then_some(Segment {
                vaddr,
                vsize: size,
                file_offset: 0,
                file_size: size,
                permissions,
                name: None,
            })
            .into_iter()
            .collect();
        Ok(Self {
            data,
            file_base: 0,
            container: Container {
                format: Format::Other,
                arch,
                segments,
                ..Container::default()
            },
            patches: BTreeMap::new(),
            byte_revision: 0,
            written: Vec::new(),
            identity: next_identity(),
            minidebug: None,
            debug_refused: Vec::new(),
            sections_refused: None,
            unbacked_entry: None,
        })
    }

    pub fn parse(data: Vec<u8>) -> Result<Self, ImageError> {
        Self::held(held::Held::Owned(data), None)
    }

    /// `debug` is the program's proved debug file ([`Opening::offer`]).
    fn held(data: held::Held, debug: Option<DebugBytes>) -> Result<Self, ImageError> {
        let (data, file_base) = match select_fat_slice(&data)? {
            Some(range) => (data.narrowed(range.clone()), range.start as u64),
            None => (data, 0),
        };
        // An ELF whose section table `object` refuses is read without it, and says so (D577).
        let blind;
        let (file, sections_refused) = match object::File::parse(&*data) {
            Ok(file) => (file, None),
            Err(error) => {
                // Only the table's three header fields differ, so a copy that parses was refused for its table.
                let refused = ImageError::Parse(error.to_string());
                let Some(copy) = loader::without_section_table(&data) else {
                    return Err(refused);
                };
                blind = copy;
                match object::File::parse(&*blind) {
                    Ok(file) => (file, Some(error.to_string())),
                    Err(_) => return Err(refused),
                }
            }
        };

        if file.architecture() == object::Architecture::Unknown
            && let Some(machine) = loader::machine(&file)
        {
            return Err(ImageError::UnknownMachine(machine));
        }
        let mut arch = map_architecture(file.architecture(), file.is_64(), file.endianness())?;
        arch.instructions = instruction_order(&file);
        let format = map_format(file.format());
        // A header may state bytes past the file's end; only the bytes the file holds are its.
        let held = |(offset, size): (u64, u64)| {
            let len = data.len() as u64;
            (offset, size.min(len.saturating_sub(offset)))
        };

        // A dSYM keeps the image's load commands but only its debug sections' bytes: a section at
        // offset 0 holds none, and a segment's file range is whatever was kept (audit W39).
        let dsym = macho_filetype(&file) == Some(object::macho::MH_DSYM);
        let section_bytes = |section: &object::read::Section<'_, '_>| {
            (section.file_range())
                .filter(|(offset, _)| !dsym || *offset != 0)
                .map_or((0, 0), held)
        };

        let placement = Placement::of(&file, data.len() as u64)?;
        let relocatable = placement.relocatable;
        let placed = |section: &object::read::Section<'_, '_>| placement.at(section);

        // A PE image is read once, as its loader maps it; its directories are read through that mapping.
        let pe = pe::read(&file, &data);
        let mut segments: Vec<Segment> = file
            .segments()
            .filter(|_| pe.is_none())
            .map(|segment| {
                let (file_offset, file_size) = held(segment.file_range());
                Segment {
                    vaddr: segment.address(),
                    vsize: segment.size(),
                    file_offset,
                    file_size,
                    permissions: map_permissions(segment.flags()),
                    name: segment.name().ok().flatten().map(str::to_owned),
                }
            })
            .filter(|segment| segment.vsize > 0)
            .collect();
        if let Some(pe) = &pe {
            segments.clone_from(&pe.segments);
        }
        segments = layered(segments);

        // A format whose segments do not map (an object file) still has sections.
        // Only those a load would occupy: `.symtab` in an object is file data, not memory.
        if segments.is_empty() {
            segments = file
                .sections()
                .filter(|section| placed(section) != 0 || section.size() != 0)
                .filter(section_is_loaded)
                .map(|section| {
                    let (file_offset, file_size) = section_bytes(&section);
                    Segment {
                        vaddr: placed(&section),
                        vsize: section.size(),
                        file_offset,
                        file_size,
                        permissions: section_permissions(section.flags()),
                        name: section.name().ok().map(str::to_owned),
                    }
                })
                .collect();
            segments = layered(segments);
        }

        let base_address = pe
            .as_ref()
            .map_or_else(|| base_address(&file, &segments), |pe| pe.base);
        let located = roles::Located::of(&file);
        let sections: Vec<Section> = file
            .sections()
            .map(|section| {
                let (mut file_offset, mut file_size) = section_bytes(&section);
                let mut vaddr = placed(&section);
                let mut vsize = section.size();
                // A PE section header as its loader reads it; `object` reads the raw fields.
                if let Some(read) =
                    (pe.as_ref()).and_then(|pe| pe.sections.get(section.index().0.wrapping_sub(1)))
                {
                    (vaddr, vsize, file_offset, file_size) =
                        (read.vaddr, read.vsize, read.file_offset, read.file_size);
                }
                let loaded = section_is_loaded(&section);
                let stated = section_statement(&section);
                Section {
                    index: section.index().0,
                    name: section.name().unwrap_or_default().to_owned(),
                    segment: section.segment_name().ok().flatten().map(str::to_owned),
                    permissions: match (loaded, stated) {
                        (false, _) => Permissions::default(),
                        (true, SectionStatement::MachO { .. } | SectionStatement::Unstated) => {
                            segments
                                .iter()
                                .find(|segment| segment.contains(vaddr))
                                .map(|segment| segment.permissions)
                                .unwrap_or_default()
                        }
                        (true, _) => section_permissions(section.flags()),
                    },
                    stated,
                    vaddr,
                    vsize,
                    file_offset,
                    file_size,
                    align: section.align(),
                    role: located.role(&section, states_instructions(&section)),
                    loaded,
                }
            })
            .collect();

        // Nothing is mapped in a dSYM but the sections whose bytes it holds, each at its address.
        if dsym {
            let mut held_sections: Vec<Segment> = (sections.iter())
                .filter(|section| section.file_size > 0)
                .map(|section| Segment {
                    vaddr: section.vaddr,
                    vsize: section.file_size,
                    file_offset: section.file_offset,
                    file_size: section.file_size,
                    permissions: section.permissions,
                    name: Some(section.name.clone()),
                })
                .collect();
            held_sections.sort_by_key(|segment| segment.vaddr);
            segments = layered(held_sections);
        }

        // Code lives in code sections, not merely in executable segments: Mach-O
        // puts __cstring and __const inside __TEXT, and the header itself starts it.
        let code_ranges: Vec<(u64, u64)> = sections
            .iter()
            .filter(|section| section.is_code() && section.vsize > 0)
            .map(|section| (section.vaddr, section.vsize))
            .collect();
        let executable = |vaddr: u64| {
            if code_ranges.is_empty() {
                return segments
                    .iter()
                    .any(|segment| segment.contains(vaddr) && segment.permissions.execute);
            }
            code_ranges
                .iter()
                .any(|(address, size)| vaddr >= *address && vaddr - *address < *size)
        };

        let os_abi = match &file {
            object::File::Elf32(elf) => elf.elf_header().e_ident.os_abi,
            object::File::Elf64(elf) => elf.elf_header().e_ident.os_abi,
            _ => object::elf::ELFOSABI_NONE,
        };
        // Both tables, because a stripped shared library has no `.symtab` and
        // every name it still carries is in `.dynsym`. Reading only the first
        // is why such a library listed no functions at all.
        let static_image = loader::is_static_image(&file);
        let versions = versions::read(&file);
        let dylibs = macho_dylibs(&file);
        let read_symbol = |symbol: TableSymbol<'_>, dynamic: bool| {
            let name = symbol.name;
            if name.is_empty() {
                return None;
            }
            // An unplaced section's symbols are offsets into it, so they move with it.
            let common = (relocatable && !dynamic)
                .then(|| placement.common.get(&symbol.index))
                .flatten();
            let address = match common {
                Some(address) => *address,
                None if symbol.section == object::SymbolSection::Absolute
                    && matches!(format, Format::Pe | Format::Coff) =>
                {
                    pe::coff_value(&file, &data, symbol.index).unwrap_or_default()
                }
                None => {
                    symbol.value
                        + symbol
                            .section
                            .index()
                            .filter(|_| relocatable)
                            .and_then(|index| file.section_by_index(index).ok())
                            .map_or(0, |section| placed(&section))
                }
            };
            let mapped = is_arm32(&arch).then(|| mapping(name)).flatten();
            // A weak reference no definition met is left null; with no loader to bind it, it is no import.
            let import = symbol.section == object::SymbolSection::Undefined
                && !(symbol.weak && static_image);
            Some(Symbol {
                // An import is named by the C identifier it binds.
                name: match (format, import) {
                    (Format::MachO, true) => macho_identifier(name).into(),
                    _ => name.into(),
                },
                vaddr: match symbol.kind {
                    object::SymbolKind::Text => code_address(&arch, address),
                    _ => address,
                },
                size: symbol.size,
                kind: match (mapped, symbol.kind) {
                    (Some(mapped), _) => SymbolKind::Mapping(mapped),
                    // A name in code is a function; `__mh_execute_header` is
                    // typed as code and sits at the Mach-O header, where no
                    // instruction begins, so discovery walked the header.
                    // An import's own type is the statement: nothing here is at its address.
                    (None, object::SymbolKind::Text)
                        if executable(address)
                            || symbol.section == object::SymbolSection::Undefined =>
                    {
                        SymbolKind::Function
                    }
                    (None, object::SymbolKind::Data) => SymbolKind::Data,
                    (None, object::SymbolKind::Section) => SymbolKind::Section,
                    (None, object::SymbolKind::File) => SymbolKind::File,
                    (None, object::SymbolKind::Tls) => SymbolKind::Tls,
                    (None, _) => SymbolKind::Other,
                },
                // Defined where it sits in a section (`object` counts only STT_FUNC and STT_OBJECT); an absolute value is an address only
                // for a function inside a linked image's code (gABI SHN_ABS), and a thread-local one is an offset into its block.
                defined: (matches!(symbol.section, object::SymbolSection::Section(_))
                    || common.is_some()
                    || (symbol.section == object::SymbolSection::Absolute
                        && symbol.kind == object::SymbolKind::Text
                        && !relocatable
                        && executable(address)))
                    && symbol.kind != object::SymbolKind::Tls,
                import,
                // ELF sets the address's low bit; Mach-O states `N_ARM_THUMB_DEF` in `n_desc`.
                thumb: is_arm32(&arch)
                    && symbol.kind == object::SymbolKind::Text
                    && (address & 1 == 1
                        || symbol
                            .n_desc
                            .is_some_and(|n_desc| n_desc.contains(object::macho::N_ARM_THUMB_DEF))),
                binding: symbol.binding,
                visibility: symbol.visibility,
                section: symbol.section.index().map(|index| index.0),
                origin: match dynamic {
                    true => SymbolOrigin {
                        dynamic: u32::try_from(symbol.index).ok(),
                        ..SymbolOrigin::default()
                    },
                    false => SymbolOrigin {
                        table: u32::try_from(symbol.index).ok(),
                        ..SymbolOrigin::default()
                    },
                },
                library: match (import, &dylibs, symbol.n_desc) {
                    (true, Some(dylibs), Some(n_desc)) => ordinal_dylib(dylibs, n_desc),
                    _ => None,
                },
                version: dynamic.then(|| versions.of_symbol(symbol.index)).flatten(),
            })
        };
        // The debug file's `.symtab` is the program's own before `strip`: its rows join those left,
        // and each section index, which is that file's, is said again in the program's.
        let (debug_file, decoded) = debug.unzip();
        let debug = (debug_file.as_deref()).and_then(|bytes| object::File::parse(bytes).ok());
        let sections_there = (debug.as_ref())
            .map(|debug| companion::section_indices(&file, debug))
            .unwrap_or_default();
        // An ELF whose section headers list no `.dynsym` states it through the dynamic table (D542).
        let unsectioned = loader::unsectioned_dynamic_symbols(&file);
        let mut symbols: Vec<Symbol> = file
            .symbols()
            .map(|symbol| (symbol, false))
            .chain(file.dynamic_symbols().map(|symbol| (symbol, true)))
            .filter(|(symbol, _)| !macho_indirect(&file, symbol.index()))
            .filter_map(|(symbol, dynamic)| read_symbol(TableSymbol::of(&symbol, os_abi)?, dynamic))
            .chain(
                (debug.iter().flat_map(|debug| debug.symbols())).filter_map(|symbol| {
                    let mut read = read_symbol(TableSymbol::of(&symbol, os_abi)?, false)?;
                    read.section =
                        (read.section).and_then(|index| sections_there.get(&index).copied());
                    Some(read)
                }),
            )
            .chain(
                unsectioned
                    .iter()
                    .filter_map(|symbol| read_symbol(TableSymbol::dynamic(symbol), true)),
            )
            .collect();
        // GDB's MiniDebugInfo: the `.symtab` of the ELF `.gnu_debugdata` holds names what no table
        // here names; an address `.symtab` or `.dynsym` names keeps that name (adr-minidebuginfo.md).
        let (minidebug, minidebug_refusal) = match loader::minidebug::decoded_section(&file) {
            None => (None, None),
            Some(Ok(inner)) => (Some(inner), None),
            Some(Err(refusal)) => (None, Some(refusal)),
        };
        let inner = minidebug.as_deref().map(object::File::parse);
        let minidebug_refusal = match inner {
            Some(Err(error)) => Some(loader::minidebug::MiniDebugRefusal::Inner(
                error.to_string(),
            )),
            _ => minidebug_refusal,
        };
        if let Some(Ok(inner)) = &inner {
            let mut named = (symbols.iter())
                .filter(|symbol| symbol.defined)
                .map(|symbol| symbol.vaddr)
                .collect::<Vec<_>>();
            named.sort_unstable();
            let outer = |index: object::SectionIndex| {
                let name = inner.section_by_index(index).ok()?.name().ok()?;
                Some(file.section_by_name(name)?.index().0)
            };
            let stated = inner.symbols().filter_map(|symbol| {
                let mut read = read_symbol(TableSymbol::of(&symbol, os_abi)?, false)?;
                if named.binary_search(&read.vaddr).is_ok() || !read.defined {
                    return None;
                }
                read.section = symbol.section_index().and_then(outer);
                read.origin = SymbolOrigin {
                    minidebug: u32::try_from(symbol.index().0).ok(),
                    ..SymbolOrigin::default()
                };
                Some(read)
            });
            symbols.extend(stated.collect::<Vec<_>>());
        }
        // A PE image states its imports by slot and its exports in directories, not a symbol table.
        let (imports, exports) = match &pe {
            Some(pe) => (&pe.imports[..], &pe.exports[..]),
            None => (&[][..], &[][..]),
        };
        symbols.extend(imports.iter().map(|import| Symbol {
            name: Arc::clone(&import.name),
            vaddr: import.slot,
            // The import directory states no type: code or data, as the exporting image defines it.
            kind: SymbolKind::Other,
            import: true,
            binding: Binding::Unstated,
            origin: SymbolOrigin {
                directory: u32::try_from(import.nth).ok(),
                ..SymbolOrigin::default()
            },
            library: Some(Arc::clone(&import.library)),
            ..Symbol::default()
        }));
        symbols.extend(exports.iter().map(|export| Symbol {
            name: Arc::clone(&export.name),
            vaddr: export.vaddr,
            // The export directory states no type; discovery decides what begins a function.
            kind: SymbolKind::Other,
            defined: true,
            binding: Binding::Global,
            origin: SymbolOrigin {
                directory: u32::try_from(export.nth).ok(),
                ..SymbolOrigin::default()
            },
            library: export.library.clone(),
            ..Symbol::default()
        }));
        // One name at one address is one symbol, whichever table held it.
        symbols.sort_by(|left, right| {
            left.vaddr
                .cmp(&right.vaddr)
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| right.defined.cmp(&left.defined))
        });
        symbols.dedup_by(|later, kept| {
            let same = later.vaddr == kept.vaddr && later.name == kept.name;
            if same {
                kept.origin.table = kept.origin.table.or(later.origin.table);
                kept.origin.dynamic = kept.origin.dynamic.or(later.origin.dynamic);
                kept.origin.directory = kept.origin.directory.or(later.origin.directory);
                kept.origin.minidebug = kept.origin.minidebug.or(later.origin.minidebug);
                kept.library = kept.library.take().or_else(|| later.library.take());
                kept.version = kept.version.take().or_else(|| later.version.take());
            }
            same
        });

        // Every record the loader applies, once each, and what it writes.
        let loader::Loaded {
            relocations,
            writes: loader_writes,
            import_stubs,
            targets,
        } = loader::read(
            &file,
            &data[..],
            &placed,
            placement.linkage,
            &|index| placement.common.get(&(index as usize)).copied(),
            u64::from(arch.bits / 8),
            pe.as_ref(),
        );

        let sealed = loader::sealed(&file);
        let loader_tables = loader::tables(&file, &segments, &sections);
        let security_cookie = pe.as_ref().and_then(|pe| pe.security_cookie);
        let posture = posture::read(&file);
        let libraries = language::libraries(&file);
        let platform = platform::evidence(&file);

        // Read while the parsed view is alive; the bytes it borrows move into
        // the image below.
        let sections_of_debug =
            debug::sections::DebugSections::read(&file, debug.as_ref(), decoded);
        let (declarations, functions_refused) = debug::read(&sections_of_debug);
        let relocated = unwind::Relocated {
            placed: &placed,
            targets: &targets,
        };
        let unwind = unwind::read(
            &file,
            sections_of_debug.frame(),
            located.header(),
            relocatable.then_some(&relocated),
            &loader_writes,
        );
        let languages = language::read(&file, &symbols, &sections_of_debug);
        let mut debug_refused = sections_of_debug.into_refused();
        debug_refused.extend(functions_refused);

        let mut entries = Vec::new();
        let mach_entry = macho_entry(&file, &data[..]);
        // Where the header states the entry: ELF's `e_entry`, Mach-O's `LC_MAIN` or `LC_UNIXTHREAD`.
        let (declared_entry, entry_field) = match (format, &mach_entry, &pe) {
            (_, _, Some(pe)) => (pe.entry, None),
            (Format::MachO, Some(entry), _) => (Some(entry.raw), entry.field),
            (Format::MachO, None, _) => (None, None),
            (Format::Elf, ..) => (Some(file.entry()), Some(ELF_ENTRY_FIELD)),
            _ => (Some(file.entry()), None),
        };
        let entry_field = entry_field.map(|offset| StatedAt {
            offset,
            vaddr: file_offset_to_vaddr(&segments, offset),
        });
        let entry = declared_entry.map(|raw| code_address(&arch, raw));
        let thumb = is_arm32(&arch) && declared_entry.is_some_and(|raw| raw & 1 == 1);
        // Windows starts an image wherever AddressOfEntryPoint is mapped, the headers or a section
        // without execute included; elsewhere an entry is where the container states code.
        let runs = |vaddr: u64| match pe {
            Some(_) => segments
                .iter()
                .any(|segment| segment.contains(vaddr) && segment.permissions.mapped()),
            None => vaddr != 0 && executable(vaddr),
        };
        // An entry no code backs is stated for `ie` and seeds nothing (D577).
        // An ELF `e_entry` no code backs (0 states none, gABI); a PE's unmapped one is pe-entry-fallback's.
        let elf = format == Format::Elf;
        let unbacked_entry =
            (entry.filter(|entry| elf && *entry != 0 && !runs(*entry))).map(|vaddr| Entry {
                vaddr,
                kind: EntryKind::Main,
                thumb,
                stated_at: entry_field,
            });
        if let Some(entry) = entry.filter(|entry| runs(*entry)) {
            entries.push(Entry {
                vaddr: entry,
                kind: EntryKind::Main,
                thumb,
                stated_at: entry_field,
            });
            // `LC_MAIN` names `main` itself: dyld calls it.
            if mach_entry.as_ref().is_some_and(|entry| entry.main) {
                entries.push(Entry {
                    vaddr: entry,
                    kind: EntryKind::CMain,
                    thumb,
                    stated_at: entry_field,
                });
            }
        }
        for symbol in &symbols {
            if symbol.kind == SymbolKind::Function && symbol.defined && executable(symbol.vaddr) {
                entries.push(Entry {
                    vaddr: symbol.vaddr,
                    kind: EntryKind::Symbol,
                    thumb: symbol.thumb,
                    stated_at: None,
                });
            }
        }
        let dynamic = loader::dynamic_arrays(&file);
        entries.extend(initialisers(
            &sections,
            dynamic,
            &loader_writes,
            &data[..],
            &arch,
        ));
        for (kind, raw, stated) in loader::hooks(&file) {
            let vaddr = code_address(&arch, raw);
            if vaddr != 0 && executable(vaddr) {
                entries.push(Entry {
                    vaddr,
                    kind,
                    thumb: is_arm32(&arch) && raw & 1 == 1,
                    stated_at: Some(stated),
                });
            }
        }
        // The linker wrote one entry per function it laid out, so a body no
        // symbol names and nothing calls is still stated here.
        // ld64 sets a Thumb start's low bit, as an ARM code pointer carries it.
        for raw in macho_function_starts(&file, &data[..]) {
            let vaddr = code_address(&arch, raw);
            if executable(vaddr) {
                entries.push(Entry {
                    vaddr,
                    kind: EntryKind::Declared,
                    thumb: is_arm32(&arch) && raw & 1 == 1,
                    stated_at: None,
                });
            }
        }
        entries.sort_by_key(|entry| (entry.vaddr, entry.kind as u8));
        entries.dedup_by_key(|entry| (entry.vaddr, entry.kind as u8));

        Ok(Self {
            data,
            file_base,
            container: Container {
                format,
                arch,
                base_address,
                relocatable,
                segments,
                sections,
                symbols,
                relocations,
                import_stubs,
                loader_writes,
                entries,
                sealed,
                loader_tables,
                security_cookie,
                posture,
                libraries,
                version_needs: versions.needs,
                declarations,
                platform,
                unwind,
                languages,
            },
            patches: BTreeMap::new(),
            byte_revision: 0,
            written: Vec::new(),
            identity: next_identity(),
            minidebug: minidebug_refusal,
            debug_refused,
            sections_refused,
            unbacked_entry,
        })
    }

    /// The image as its loader maps it with the first file byte at `base`, the host's placement
    /// (doc/adr-radare2-host.md, "Placement"); itself at its own base. Before any write.
    pub fn placed(self, base: u64) -> Result<Self, ImageError> {
        let placement =
            (self.container.placement(base)).map_err(|why| ImageError::Unplaced { base, why })?;
        let Some(placement) = placement else {
            return Ok(self);
        };
        if !self.patches.is_empty() || !self.written.is_empty() {
            return Err(ImageError::PlacedPatched);
        }
        Ok(Self {
            container: placement.container(self.container),
            unbacked_entry: self.unbacked_entry.map(|entry| placement.entry(entry)),
            ..self
        })
    }

    /// The entry the header states where no code backs it, which seeds no walk (D577).
    pub const fn unbacked_entry(&self) -> Option<&Entry> {
        self.unbacked_entry.as_ref()
    }

    /// Why the section header table states nothing, where the reader refused it (D577).
    pub fn sections_refused(&self) -> Option<&str> {
        self.sections_refused.as_deref()
    }

    /// The debug sections that did not read, each with why, and `.debug_info` where Go units declare
    /// no function; no declaration comes from DWARF where a section it uses did not read.
    pub fn debug_refused(&self) -> &[(&'static str, String)] {
        &self.debug_refused
    }

    /// Why the `.gnu_debugdata` section states no symbols, where it is present and refused whole.
    pub const fn minidebug_refusal(&self) -> Option<&MiniDebugRefusal> {
        self.minidebug.as_ref()
    }

    /// Everything the container states, in the shape every reader shares.
    pub const fn container(&self) -> &Container {
        &self.container
    }

    pub fn format(&self) -> Format {
        self.container.format
    }

    pub fn arch(&self) -> &Arch {
        &self.container.arch
    }

    pub fn base_address(&self) -> u64 {
        self.container.base_address
    }

    /// Whether this reader placed the sections, the image being an object that states no addresses.
    pub fn relocatable(&self) -> bool {
        self.container.relocatable
    }

    pub fn segments(&self) -> &[Segment] {
        &self.container.segments
    }

    pub fn sections(&self) -> &[Section] {
        &self.container.sections
    }

    pub fn symbols(&self) -> &[Symbol] {
        &self.container.symbols
    }

    /// Every relocation record the loader applies, each once, in the order it applies them.
    pub fn relocations(&self) -> &[Relocation] {
        &self.container.relocations
    }

    /// The stubs the format declares stand for imports.
    pub fn import_stubs(&self) -> &[ImportStub] {
        &self.container.import_stubs
    }

    /// What the loader writes before the program runs, sorted by place and disjoint: what the file holds there is not what the program reads.
    pub fn loader_writes(&self) -> &[LoaderWrite] {
        &self.container.loader_writes
    }

    pub fn entry_points(&self) -> &[Entry] {
        &self.container.entries
    }

    pub fn segment_at(&self, vaddr: u64) -> Option<&Segment> {
        self.container.segment_at(vaddr)
    }

    /// Where the image's bytes begin in the file it was read from: a fat Mach-O's slice is
    /// one range of it, and a file offset the image states is from the slice's start.
    pub const fn file_base(&self) -> u64 {
        self.file_base
    }

    /// The file's own bytes at a file offset, whether or not the loader maps them.
    pub fn file_bytes(&self, offset: u64, len: u64) -> Option<&[u8]> {
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        self.data.get(start..end)
    }

    /// Bytes at a virtual address, or `None` when the range is not all mapped.
    ///
    /// A range reaching past a segment's file extent reads as zero, which is how
    /// `.bss` and any other zero-filled tail answers. The borrowed case is the
    /// common one; only a read crossing into a zero-filled tail or another segment allocates.
    pub fn read(&self, vaddr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        if len == 0 {
            return Some(Cow::Borrowed(&[]));
        }
        let segment = self.segment_at(vaddr)?;
        // A reservation is not zeroes; Mach-O __PAGEZERO is the whole low 4GiB.
        if !segment.permissions.mapped() {
            return None;
        }
        let here = segment.vsize - (vaddr - segment.vaddr);
        if (len as u64) > here {
            // Memory runs on into a segment that begins where this one ends.
            let mut bytes = self.read(vaddr, here as usize)?.into_owned();
            let rest = self.read(segment.vaddr + segment.vsize, len - here as usize)?;
            bytes.extend_from_slice(&rest);
            return Some(Cow::Owned(bytes));
        }

        // A patched range is answered from the layer, which means an owned
        // copy; an unpatched one keeps the borrow it always had.
        let end = vaddr.checked_add(len as u64)?;
        if self.patches.range(vaddr..end).next().is_some() {
            let mut bytes = self.read_unpatched(vaddr, len)?.into_owned();
            for (at, byte) in self.patches.range(vaddr..end) {
                bytes[(at - vaddr) as usize] = *byte;
            }
            return Some(Cow::Owned(bytes));
        }
        self.read_unpatched(vaddr, len)
    }

    /// The file's own bytes, with no patch layer over them.
    fn read_unpatched(&self, vaddr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        let segment = self.segment_at(vaddr)?;
        if !segment.permissions.mapped() {
            return None;
        }
        let offset_in_segment = vaddr - segment.vaddr;
        if (len as u64) > segment.vsize - offset_in_segment {
            return None;
        }
        let backed = segment
            .file_size
            .saturating_sub(offset_in_segment)
            .min(len as u64) as usize;
        // A range starting past the file extent has no file offset to index.
        let backed_bytes: &[u8] = if backed == 0 {
            &[]
        } else {
            let start = (segment.file_offset + offset_in_segment) as usize;
            self.data.get(start..start.checked_add(backed)?)?
        };
        if backed == len {
            return Some(Cow::Borrowed(backed_bytes));
        }

        let mut bytes = Vec::with_capacity(len);
        bytes.extend_from_slice(backed_bytes);
        bytes.resize(len, 0);
        Some(Cow::Owned(bytes))
    }

    /// As much of `max` bytes at `vaddr` as is mapped without a gap.
    ///
    /// A decoder wants a window rather than an exact length, since it does not
    /// know an instruction's size until it has read it, and a window at the end
    /// of mapped memory is short rather than absent.
    pub fn read_upto(&self, vaddr: u64, max: usize) -> Option<Cow<'_, [u8]>> {
        let segment = self.segment_at(vaddr)?;
        let wanted = vaddr.saturating_add(max as u64);
        let mut end = segment.vaddr + segment.vsize;
        // The window runs on through mapped segments that each begin where the last ends.
        while end < wanted {
            match self.segment_at(end) {
                Some(next) if next.vaddr == end && next.permissions.mapped() => end += next.vsize,
                _ => break,
            }
        }
        self.read(vaddr, (end.min(wanted) - vaddr) as usize)
    }

    /// Write bytes over what the file holds, in a layer.
    ///
    /// Nothing reaches the file on disk. Every read after this sees the new
    /// bytes, which is what makes the analysis of a patched program the
    /// analysis of the program as patched: the engine keys a prepared function
    /// by the bytes it captured, so a patched byte is a different key and the
    /// work is done again rather than answered from before.
    pub fn write(&mut self, vaddr: u64, bytes: &[u8]) -> Result<(), ImageError> {
        let end = vaddr
            .checked_add(bytes.len() as u64)
            .ok_or(ImageError::WriteOverflows(vaddr))?;
        // Every byte must land somewhere the program maps, or the write is a
        // claim about memory the program does not have.
        if self.read_unpatched(vaddr, bytes.len()).is_none() && !bytes.is_empty() {
            return Err(ImageError::WriteUnmapped { start: vaddr, end });
        }
        for (offset, byte) in bytes.iter().enumerate() {
            self.patches.insert(vaddr + offset as u64, *byte);
        }
        self.byte_revision += 1;
        self.written.push((self.byte_revision, vaddr..end));
        Ok(())
    }

    /// Every byte written over the file's own, in address order.
    pub fn patches(&self) -> impl Iterator<Item = (u64, u8)> + '_ {
        self.patches.iter().map(|(at, byte)| (*at, *byte))
    }

    /// Drop every patch, so the image reads as the file does.
    ///
    /// A revert that drops nothing changed nothing, so the revision only moves
    /// where a patch was actually there to drop. Where one was, this does not
    /// return to the revision the image opened at: what was derived in between
    /// was derived about a different image, and saying otherwise would let it
    /// be reused.
    pub fn revert(&mut self) {
        if self.patches.is_empty() {
            return;
        }
        let dropped = self
            .patches
            .keys()
            .fold(None::<std::ops::Range<u64>>, |range, at| {
                Some(match range {
                    Some(range) => range.start.min(*at)..range.end.max(at + 1),
                    None => *at..at + 1,
                })
            });
        self.patches.clear();
        self.byte_revision += 1;
        self.written
            .extend(dropped.map(|range| (self.byte_revision, range)));
    }

    /// Which state of the image's bytes this is.
    ///
    /// Two reads at one revision see the same bytes the image itself wrote; a write to the file from
    /// outside it is seen as the mapped file shows it (`held.rs`). Derived facts record the revision.
    pub const fn byte_revision(&self) -> u64 {
        self.byte_revision
    }

    /// Whether anything in this range has been written since that revision.
    ///
    /// The question an answer asks to find out whether it is still about this
    /// program: it recorded what it read, and this says whether any of it has
    /// moved underneath.
    pub fn written_since(&self, revision: u64, range: &std::ops::Range<u64>) -> bool {
        self.written.iter().any(|(at, written)| {
            *at > revision && written.start < range.end && range.start < written.end
        })
    }

    /// Whether a patch now holds the byte at `vaddr`.
    pub fn patched(&self, vaddr: u64) -> bool {
        self.patches.contains_key(&vaddr)
    }

    /// How many bytes a patch holds, each held as its own entry.
    pub fn patched_bytes(&self) -> usize {
        self.patches.len()
    }

    /// Which open program this is.
    pub const fn identity(&self) -> u64 {
        self.identity
    }
}

#[cfg(test)]
mod patch_tests {
    use super::*;

    fn image() -> Image {
        Image::open(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/coverage/pinned/hashes_gcc_x64_O2"
        ))
        .expect("the pinned fixture opens")
    }

    #[test]
    fn a_write_is_seen_by_every_read_after_it() {
        let mut image = image();
        let before = image.read(0x401330, 4).expect("mapped").into_owned();
        image.write(0x401330, &[0x90, 0x90]).expect("mapped");
        let after = image.read(0x401330, 4).expect("mapped").into_owned();
        assert_eq!(&after[..2], &[0x90, 0x90]);
        assert_eq!(&after[2..], &before[2..]);
    }

    #[test]
    fn a_write_reaches_a_window_that_only_overlaps_it() {
        let mut image = image();
        image.write(0x401332, &[0xcc]).expect("mapped");
        let window = image.read_upto(0x401330, 8).expect("mapped");
        assert_eq!(window[2], 0xcc);
    }

    #[test]
    fn the_file_is_not_touched() {
        let mut patched = image();
        patched.write(0x401330, &[0x90]).expect("mapped");
        assert_eq!(image().read(0x401330, 1).expect("mapped")[0], 0xf3);
        assert_eq!(patched.read(0x401330, 1).expect("mapped")[0], 0x90);
    }

    #[test]
    fn reverting_gives_the_file_back() {
        let mut image = image();
        let before = image.read(0x401330, 4).expect("mapped").into_owned();
        image.write(0x401330, &[0x90, 0x90]).expect("mapped");
        image.revert();
        assert_eq!(
            image.read(0x401330, 4).expect("mapped").as_ref(),
            &before[..]
        );
        assert_eq!(image.patches().count(), 0);
    }

    #[test]
    fn a_write_where_nothing_is_mapped_is_refused() {
        // A patch claims something about memory the program has. Where it has
        // none, the claim is refused rather than recorded and never read.
        let mut image = image();
        assert!(image.write(0x9999_0000, &[0x90]).is_err());
        assert_eq!(image.patches().count(), 0);
    }
}

/// Byte range of the slice to analyse in a universal Mach-O, or `None` if thin.
///
/// The choice is by fixed preference rather than by host architecture, so the
/// same binary yields the same analysis on every machine.
fn select_fat_slice(data: &[u8]) -> Result<Option<std::ops::Range<usize>>, ImageError> {
    use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};

    let kind = object::FileKind::parse(data).map_err(|e| ImageError::Parse(e.to_string()))?;
    let arches: Vec<(object::Architecture, (u64, u64))> = match kind {
        object::FileKind::MachOFat32 => MachOFatFile32::parse(data)
            .map_err(|e| ImageError::Parse(e.to_string()))?
            .arches()
            .iter()
            .map(|arch| (arch.architecture(), arch.file_range()))
            .collect(),
        object::FileKind::MachOFat64 => MachOFatFile64::parse(data)
            .map_err(|e| ImageError::Parse(e.to_string()))?
            .arches()
            .iter()
            .map(|arch| (arch.architecture(), arch.file_range()))
            .collect(),
        _ => return Ok(None),
    };

    let preference = [object::Architecture::Aarch64, object::Architecture::X86_64];
    let chosen = preference
        .iter()
        .find_map(|wanted| arches.iter().find(|(arch, _)| arch == wanted))
        .or_else(|| {
            arches
                .iter()
                .find(|(arch, _)| map_architecture(*arch, true, object::Endianness::Little).is_ok())
        })
        .ok_or(ImageError::NoSupportedSlice {
            slices: arches.len(),
        })?;

    let (offset, size) = chosen.1;
    let start = offset as usize;
    let end = start
        .checked_add(size as usize)
        .filter(|end| *end <= data.len())
        .ok_or(ImageError::SliceOutOfFile)?;
    Ok(Some(start..end))
}

/// The C identifier a Mach-O import binds: its linked name less the one
/// leading underscore Mach-O writes every C name with.
///
/// Dropped exactly once, and only here, where the loader states the import:
/// `___memcpy_chk` binds `__memcpy_chk`, which is another function from
/// `memcpy_chk` or `memcpy`. A name with no leading underscore is an
/// assembler symbol with no C name, and is stated as it is.
pub(crate) fn macho_identifier(linked: &str) -> &str {
    linked.strip_prefix('_').unwrap_or(linked)
}

/// A Mach-O image's file type (`MH_EXECUTE`, `MH_OBJECT`, `MH_DSYM`, ...).
fn macho_filetype(file: &object::File<'_>) -> Option<object::macho::FileType> {
    use object::read::macho::MachHeader as _;
    match file {
        object::File::MachO32(macho) => Some(macho.macho_header().filetype(macho.endian())),
        object::File::MachO64(macho) => Some(macho.macho_header().filetype(macho.endian())),
        _ => None,
    }
}

/// The segments as a loader lays them out: in the order given a later one maps over an earlier,
/// which keeps what lies outside it, so an address has one segment. Sorted; `O(n log n)`.
fn layered(in_order: Vec<Segment>) -> Vec<Segment> {
    let end = |segment: &Segment| segment.vaddr.saturating_add(segment.vsize);
    let mut laid: BTreeMap<u64, Segment> = BTreeMap::new();
    for segment in in_order.into_iter().filter(|segment| segment.vsize > 0) {
        // Disjoint pieces end in the order they start, so the covered ones are the last before `end`.
        let covered: Vec<u64> = (laid.range(..end(&segment)).rev())
            .take_while(|(_, old)| end(old) > segment.vaddr)
            .map(|(start, _)| *start)
            .collect();
        for start in covered {
            let old = laid.remove(&start).expect("a piece just listed");
            if old.vaddr < segment.vaddr {
                laid.insert(old.vaddr, part(&old, old.vaddr, segment.vaddr));
            }
            if end(&segment) < end(&old) {
                laid.insert(end(&segment), part(&old, end(&segment), end(&old)));
            }
        }
        laid.insert(segment.vaddr, segment);
    }
    laid.into_values().collect()
}

/// `from..to` of `segment`, its file bytes those that still back that range.
fn part(segment: &Segment, from: u64, to: u64) -> Segment {
    let skip = from - segment.vaddr;
    Segment {
        vaddr: from,
        vsize: to - from,
        file_offset: segment.file_offset.saturating_add(skip),
        file_size: segment.file_size.saturating_sub(skip).min(to - from),
        ..segment.clone()
    }
}

/// Virtual address a file offset maps to, for a format that states one.
fn file_offset_to_vaddr(segments: &[Segment], offset: u64) -> Option<u64> {
    segments
        .iter()
        .filter(|segment| segment.file_size > 0)
        .find(|segment| {
            offset >= segment.file_offset && offset - segment.file_offset < segment.file_size
        })
        .and_then(|segment| segment.vaddr.checked_add(offset - segment.file_offset))
}

fn read_pointer(slot: &[u8], endian: Endian) -> u64 {
    let mut value: u64 = 0;
    match endian {
        Endian::Little => {
            for (index, byte) in slot.iter().enumerate() {
                value |= (*byte as u64) << (8 * index);
            }
        }
        Endian::Big => {
            for byte in slot {
                value = (value << 8) | *byte as u64;
            }
        }
    }
    value
}

fn map_format(format: object::BinaryFormat) -> Format {
    match format {
        object::BinaryFormat::Elf => Format::Elf,
        object::BinaryFormat::MachO => Format::MachO,
        object::BinaryFormat::Pe => Format::Pe,
        object::BinaryFormat::Coff => Format::Coff,
        object::BinaryFormat::Wasm => Format::Wasm,
        object::BinaryFormat::Xcoff => Format::Xcoff,
        _ => Format::Other,
    }
}

/// The address the image's first file byte is mapped at, which radare2 presents as `baddr`.
///
/// The lowest segment the file backs maps its file offset at its address, so
/// the first byte is that address less that offset: the `PT_LOAD` at offset
/// zero where there is one, Mach-O's `__TEXT`, and an object file's base above
/// which its sections are placed. PE states its own image base. `Image::placed` moves it.
fn base_address(file: &object::File<'_>, segments: &[Segment]) -> u64 {
    if matches!(
        file.format(),
        object::BinaryFormat::Pe | object::BinaryFormat::Coff
    ) {
        return file.relative_address_base();
    }
    segments
        .iter()
        .filter(|segment| segment.file_size > 0)
        .min_by_key(|segment| segment.file_offset)
        .map_or(0, |segment| segment.vaddr.wrapping_sub(segment.file_offset))
}

/// A section's type and flags as its format numbers them.
fn section_statement(section: &object::read::Section<'_, '_>) -> SectionStatement {
    match section.flags() {
        object::SectionFlags::Elf { sh_type, sh_flags } => SectionStatement::Elf {
            sh_type: sh_type.0,
            sh_flags: sh_flags.0,
        },
        object::SectionFlags::MachO { flags, .. } => SectionStatement::MachO { flags: flags.0 },
        object::SectionFlags::Coff { characteristics } => SectionStatement::Coff {
            characteristics: characteristics.0,
        },
        _ => SectionStatement::Unstated,
    }
}

/// One symbol as its table states it, whichever reader found it: `object`'s over a section, or
/// the dynamic table's where no section header lists `.dynsym` (D542).
struct TableSymbol<'a> {
    name: &'a str,
    index: usize,
    value: u64,
    size: u64,
    kind: object::SymbolKind,
    section: object::SymbolSection,
    weak: bool,
    binding: Binding,
    visibility: Visibility,
    /// Mach-O's `n_desc`.
    n_desc: Option<object::macho::SymbolDesc>,
}

impl<'a> TableSymbol<'a> {
    fn of(symbol: &object::read::Symbol<'_, 'a>, os_abi: object::elf::OsAbi) -> Option<Self> {
        Some(Self {
            name: symbol.name().ok()?,
            index: symbol.index().0,
            value: symbol.address(),
            size: symbol.size(),
            kind: symbol.kind(),
            section: symbol.section(),
            weak: symbol.is_weak(),
            binding: symbol_binding(symbol, os_abi),
            visibility: match symbol.flags() {
                object::SymbolFlags::Elf { st_other, .. } => match st_other.visibility() {
                    object::elf::STV_INTERNAL => Visibility::Internal,
                    object::elf::STV_HIDDEN => Visibility::Hidden,
                    object::elf::STV_PROTECTED => Visibility::Protected,
                    _ => Visibility::Default,
                },
                _ => Visibility::Default,
            },
            n_desc: match symbol.flags() {
                object::SymbolFlags::MachO { n_desc, .. } => Some(n_desc),
                _ => None,
            },
        })
    }

    fn dynamic(symbol: &'a loader::DynamicSymbol) -> Self {
        Self {
            name: &symbol.name,
            index: symbol.index,
            value: symbol.value,
            size: symbol.size,
            kind: symbol.kind,
            section: symbol.section,
            weak: symbol.weak,
            binding: symbol.binding,
            visibility: symbol.visibility,
            n_desc: None,
        }
    }
}

/// A symbol's binding, as its table states it.
fn symbol_binding(symbol: &object::read::Symbol<'_, '_>, os_abi: object::elf::OsAbi) -> Binding {
    match symbol.flags() {
        object::SymbolFlags::Elf { st_info, .. } => loader::binding(st_info.st_bind(), os_abi),
        _ if symbol.is_weak() => Binding::Weak,
        _ if symbol.is_local() => Binding::Local,
        _ => Binding::Global,
    }
}

/// What a loaded section permits, as its own flags state it.
fn section_permissions(flags: object::SectionFlags) -> Permissions {
    match flags {
        object::SectionFlags::Elf { sh_flags, .. } => Permissions {
            read: true,
            write: sh_flags.contains(object::elf::SHF_WRITE),
            execute: sh_flags.contains(object::elf::SHF_EXECINSTR),
        },
        object::SectionFlags::Coff { characteristics } => Permissions {
            read: characteristics.contains(object::pe::IMAGE_SCN_MEM_READ),
            write: characteristics.contains(object::pe::IMAGE_SCN_MEM_WRITE),
            execute: characteristics.contains(object::pe::IMAGE_SCN_MEM_EXECUTE),
        },
        _ => Permissions::RX,
    }
}

fn map_permissions(flags: object::SegmentFlags) -> Permissions {
    match flags {
        object::SegmentFlags::Elf { p_flags, .. } => Permissions {
            read: p_flags.contains(object::elf::PF_R),
            write: p_flags.contains(object::elf::PF_W),
            execute: p_flags.contains(object::elf::PF_X),
        },
        object::SegmentFlags::MachO { initprot, .. } => Permissions {
            read: initprot.contains(object::macho::VM_PROT_READ),
            write: initprot.contains(object::macho::VM_PROT_WRITE),
            execute: initprot.contains(object::macho::VM_PROT_EXECUTE),
        },
        object::SegmentFlags::Coff {
            characteristics, ..
        } => Permissions {
            read: characteristics.contains(object::pe::IMAGE_SCN_MEM_READ),
            write: characteristics.contains(object::pe::IMAGE_SCN_MEM_WRITE),
            execute: characteristics.contains(object::pe::IMAGE_SCN_MEM_EXECUTE),
        },
        _ => Permissions::RX,
    }
}

/// The order an instruction reads in where the header states it apart from the data's:
/// ARM's `EF_ARM_BE8`, little-endian code in a big-endian program.
fn instruction_order(file: &object::File<'_>) -> Option<Endian> {
    match (file.architecture(), file.flags()) {
        (object::Architecture::Arm, object::FileFlags::Elf { e_flags, .. })
            if e_flags.contains(object::elf::EF_ARM_BE8) =>
        {
            Some(Endian::Little)
        }
        _ => None,
    }
}

fn map_architecture(
    arch: object::Architecture,
    is_64: bool,
    endianness: object::Endianness,
) -> Result<Arch, ImageError> {
    let endian = match endianness {
        object::Endianness::Little => Endian::Little,
        object::Endianness::Big => Endian::Big,
    };
    // Names are the lifter's spelling, not the object crate's.
    let name = match arch {
        object::Architecture::X86_64 | object::Architecture::X86_64_X32 => "x86-64",
        object::Architecture::I386 => "x86",
        object::Architecture::Aarch64 | object::Architecture::Aarch64_Ilp32 => "AArch64",
        object::Architecture::Arm => "ARM",
        object::Architecture::Riscv64 => "riscv64",
        other => return Err(ImageError::UnsupportedArchitecture(other)),
    };
    Ok(Arch {
        name: name.to_owned(),
        bits: if is_64 { 64 } else { 32 },
        endian,
        instructions: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mapping_symbol_is_read_by_its_abi_name() {
        let read = ["$a", "$t.f", "$d", "$ta", "$x", "main"].map(mapping);
        assert_eq!(
            read,
            [
                Some(Mapping::Arm),
                Some(Mapping::Thumb),
                Some(Mapping::Data),
                None,
                None,
                None
            ]
        );
    }

    #[test]
    fn a_file_offset_maps_where_its_segment_puts_it_and_past_the_top_nowhere() {
        let segment = |vaddr, file_offset, file_size| Segment {
            vaddr,
            vsize: 0x1000,
            file_offset,
            file_size,
            permissions: Permissions::RX,
            name: None,
        };
        let segments = [
            segment(0x40_0000, 0x1000, 0),
            segment(0x40_1000, 0x1000, 0x100),
            segment(0xffff_ffff_ffff_ff00, 0x2000, 0x200),
        ];
        // The empty segment holds no file bytes, so the next one states where 0x1010 lands.
        assert_eq!(file_offset_to_vaddr(&segments, 0x1010), Some(0x40_1010));
        assert_eq!(file_offset_to_vaddr(&segments, 0x1100), None);
        assert_eq!(file_offset_to_vaddr(&segments, 0x20ff), Some(u64::MAX));
        assert_eq!(file_offset_to_vaddr(&segments, 0x2100), None);
    }

    fn image_with(segments: Vec<Segment>, data: Vec<u8>) -> Image {
        Image {
            data: held::Held::Owned(data),
            file_base: 0,
            container: Container {
                format: Format::Elf,
                arch: Arch {
                    name: "x86-64".to_owned(),
                    bits: 64,
                    endian: Endian::Little,
                    instructions: None,
                },
                segments,
                ..Container::default()
            },
            patches: BTreeMap::new(),
            byte_revision: 0,
            written: Vec::new(),
            identity: next_identity(),
            minidebug: None,
            debug_refused: Vec::new(),
            sections_refused: None,
            unbacked_entry: None,
        }
    }

    fn segment(vaddr: u64, vsize: u64, file_offset: u64, file_size: u64) -> Segment {
        Segment {
            vaddr,
            vsize,
            file_offset,
            file_size,
            permissions: Permissions::RX,
            name: None,
        }
    }

    #[test]
    fn reads_a_file_backed_range_without_copying() {
        let image = image_with(vec![segment(0x1000, 4, 0, 4)], vec![1, 2, 3, 4]);
        assert!(matches!(
            image.read(0x1000, 4),
            Some(Cow::Borrowed([1, 2, 3, 4]))
        ));
        assert!(matches!(image.read(0x1002, 2), Some(Cow::Borrowed([3, 4]))));
    }

    #[test]
    fn reads_a_zero_filled_tail_as_zero() {
        let image = image_with(vec![segment(0x1000, 8, 0, 2)], vec![0xaa, 0xbb]);
        assert_eq!(image.read(0x1000, 4).unwrap().as_ref(), &[0xaa, 0xbb, 0, 0]);
        assert_eq!(image.read(0x1004, 2).unwrap().as_ref(), &[0, 0]);
    }

    #[test]
    fn reads_on_into_a_segment_that_begins_where_its_own_ends() {
        let segments = vec![segment(0x1000, 4, 0, 4), segment(0x1004, 4, 4, 4)];
        let image = image_with(segments, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(image.read(0x1002, 4).unwrap().as_ref(), &[3, 4, 5, 6]);
        assert_eq!(
            image.read_upto(0x1002, 64).unwrap().as_ref(),
            &[3, 4, 5, 6, 7, 8]
        );
        let gapped = image_with(
            vec![segment(0x1000, 4, 0, 4), segment(0x1008, 4, 4, 4)],
            vec![1, 2, 3, 4, 5, 6, 7, 8],
        );
        assert!(gapped.read(0x1002, 4).is_none());
        assert_eq!(gapped.read_upto(0x1002, 64).unwrap().as_ref(), &[3, 4]);
    }

    #[test]
    fn refuses_a_range_leaving_its_segment() {
        let image = image_with(vec![segment(0x1000, 4, 0, 4)], vec![1, 2, 3, 4]);
        assert!(image.read(0x1000, 5).is_none());
        assert!(image.read(0x0fff, 1).is_none());
        assert!(image.read(0x2000, 1).is_none());
    }

    #[test]
    fn does_not_read_across_a_gap_between_segments() {
        let image = image_with(
            vec![segment(0x1000, 4, 0, 4), segment(0x3000, 4, 4, 4)],
            vec![1, 2, 3, 4, 5, 6, 7, 8],
        );
        assert!(image.read(0x1002, 4).is_none());
        assert!(matches!(
            image.read(0x3000, 4),
            Some(Cow::Borrowed([5, 6, 7, 8]))
        ));
    }

    #[test]
    fn reads_a_pointer_in_both_orders() {
        assert_eq!(
            read_pointer(&[0x78, 0x56, 0x34, 0x12], Endian::Little),
            0x1234_5678
        );
        assert_eq!(
            read_pointer(&[0x12, 0x34, 0x56, 0x78], Endian::Big),
            0x1234_5678
        );
    }
}

#[cfg(test)]
mod dynamic_symbol_tests {
    use super::*;

    /// A shared object with a `.dynsym` and no `.symtab`, which is what a
    /// stripped library is.
    fn stripped_library() -> Vec<u8> {
        const TEXT: u64 = 0x1000;
        let names = b"\0pick\0";
        let sections = b"\0.text\0.dynstr\0.dynsym\0.shstrtab\0";
        let mut out = vec![0u8; TEXT as usize];
        out.extend_from_slice(&[0x31, 0xc0, 0xc3]); // xor eax, eax; ret
        let dynstr = out.len() as u64;
        out.extend_from_slice(names);
        let dynsym = out.len() as u64;
        out.extend_from_slice(&[0u8; 24]); // the null symbol
        out.extend_from_slice(&1u32.to_le_bytes()); // st_name -> "pick"
        out.push(0x12); // global function
        out.push(0); // st_other
        out.extend_from_slice(&1u16.to_le_bytes()); // st_shndx -> .text
        out.extend_from_slice(&TEXT.to_le_bytes());
        out.extend_from_slice(&3u64.to_le_bytes()); // st_size
        let shstrtab = out.len() as u64;
        out.extend_from_slice(sections);
        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
        let shoff = out.len() as u64;

        // `sh_flags`: SHF_ALLOC marks what the loader maps, and only that.
        const ALLOC: u64 = 0x2;
        const EXEC: u64 = 0x4;
        let mut section =
            |name: u32, kind: u32, flags: u64, addr: u64, offset: u64, size: u64, link: u32| {
                out.extend_from_slice(&name.to_le_bytes());
                out.extend_from_slice(&kind.to_le_bytes());
                out.extend_from_slice(&flags.to_le_bytes());
                out.extend_from_slice(&addr.to_le_bytes());
                out.extend_from_slice(&offset.to_le_bytes());
                out.extend_from_slice(&size.to_le_bytes());
                out.extend_from_slice(&link.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes()); // sh_info
                out.extend_from_slice(&1u64.to_le_bytes()); // sh_addralign
                out.extend_from_slice(&if kind == 11 { 24u64 } else { 0 }.to_le_bytes());
            };
        section(0, 0, 0, 0, 0, 0, 0); // the null section
        section(1, 1, ALLOC | EXEC, TEXT, TEXT, 3, 0); // .text
        section(7, 3, ALLOC, 0, dynstr, names.len() as u64, 0); // .dynstr
        section(15, 11, ALLOC, 0, dynsym, 48, 2); // .dynsym, linked to .dynstr
        // The section-header string table is not mapped, and so has no address.
        section(23, 3, 0, 0, shstrtab, sections.len() as u64, 0); // .shstrtab

        let mut header = Vec::new();
        header.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        header.extend_from_slice(&[0u8; 8]);
        header.extend_from_slice(&3u16.to_le_bytes()); // ET_DYN
        header.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        header.extend_from_slice(&1u32.to_le_bytes());
        header.extend_from_slice(&TEXT.to_le_bytes()); // e_entry
        header.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
        header.extend_from_slice(&shoff.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        header.extend_from_slice(&64u16.to_le_bytes());
        header.extend_from_slice(&56u16.to_le_bytes());
        header.extend_from_slice(&1u16.to_le_bytes()); // one program header
        header.extend_from_slice(&64u16.to_le_bytes());
        header.extend_from_slice(&5u16.to_le_bytes()); // five sections
        header.extend_from_slice(&4u16.to_le_bytes()); // .shstrtab

        let mut program = Vec::new();
        program.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        program.extend_from_slice(&5u32.to_le_bytes()); // read and execute
        program.extend_from_slice(&0u64.to_le_bytes()); // p_offset
        program.extend_from_slice(&0u64.to_le_bytes()); // p_vaddr
        program.extend_from_slice(&0u64.to_le_bytes()); // p_paddr
        program.extend_from_slice(&shoff.to_le_bytes()); // p_filesz
        program.extend_from_slice(&shoff.to_le_bytes()); // p_memsz
        program.extend_from_slice(&1u64.to_le_bytes()); // p_align

        out[..64].copy_from_slice(&header);
        out[64..120].copy_from_slice(&program);
        out
    }

    #[test]
    fn a_section_the_loader_ignores_is_not_a_place_data_lives() {
        // `.shstrtab` has no virtual address, so it is reported at zero and
        // appears to cover the start of the image. A consumer asking what
        // lives at an address got it for everything below its size, which is
        // how a structure offset of eighty came to be rendered as the string
        // at address eighty.
        let image = Image::parse(stripped_library()).expect("the fixture parses");
        let named = |name: &str| {
            image
                .sections()
                .iter()
                .find(|section| section.name == name)
                .unwrap_or_else(|| panic!("{name} is in the fixture"))
                .loaded
        };
        assert!(named(".text"));
        assert!(!named(".shstrtab"));
    }

    #[test]
    fn a_stripped_library_still_lists_the_functions_its_dynamic_table_names() {
        // Every name such a library carries is in `.dynsym`; reading only
        // `.symtab` left one listing no functions at all.
        let image = Image::parse(stripped_library()).expect("the fixture parses");
        let named = image
            .symbols()
            .iter()
            .find(|symbol| &*symbol.name == "pick")
            .expect("the dynamic table names it");
        assert_eq!(named.vaddr, 0x1000);
        assert_eq!(named.kind, SymbolKind::Function);
        assert!(named.defined);
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    fn segment(vaddr: u64, vsize: u64, file_offset: u64, file_size: u64) -> Segment {
        Segment {
            vaddr,
            vsize,
            file_offset,
            file_size,
            permissions: Permissions::RX,
            name: None,
        }
    }

    /// A later segment maps over what it covers; an earlier one keeps what lies on either side, its
    /// file bytes moved with it, and a zero fill stays a zero fill.
    #[test]
    fn a_later_segment_maps_over_an_earlier_which_keeps_either_side() {
        let laid = layered(vec![
            segment(0x1000, 0x100, 0x10, 0x80),
            segment(0x1040, 0x10, 0x400, 0x10),
            segment(0x10f0, 0x20, 0x500, 0),
        ]);
        assert_eq!(
            laid,
            vec![
                segment(0x1000, 0x40, 0x10, 0x40),
                segment(0x1040, 0x10, 0x400, 0x10),
                segment(0x1050, 0xa0, 0x60, 0x30),
                segment(0x10f0, 0x20, 0x500, 0),
            ]
        );
        let covered = layered(vec![
            segment(0x1040, 0x10, 0, 0x10),
            segment(0x1000, 0x100, 0, 0),
        ]);
        assert_eq!(covered, vec![segment(0x1000, 0x100, 0, 0)]);
    }
}
