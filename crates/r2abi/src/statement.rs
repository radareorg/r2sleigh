//! What a container states about a program, in the one shape every reader shares.
//!
//! The image loader produces these and nothing else restates them: the engine
//! reads them through its `Source`, and the shell spells them. They were three
//! copies once -- the loader's, the engine's, and a field-by-field projection
//! between the two in the shell -- and every fact added to one had to be added
//! to all three, where the middle one narrowed whatever it did not know about.
//!
//! Nothing here is inferred. Each field is what the file says, in the file's
//! own terms, so a consumer that disagrees with one is disagreeing with the
//! container and not with a reading of it.

use std::collections::BTreeSet;
use std::ops::Range;

pub mod unwind;

/// Everything the container states that the engine reads.
///
/// Fixed for the program's life: a write to the bytes changes what they hold,
/// never which sections, symbols or relocations exist.
#[derive(Debug, Clone, Default)]
pub struct Container {
    pub format: Format,
    pub arch: Arch,
    /// The address the image's first file byte is mapped at, radare2's `baddr`: the link
    /// address, unless its Source placed it elsewhere (`Container::placed`).
    pub base_address: u64,
    /// An object which states no addresses (ELF, COFF): each section is where this reader placed it.
    pub relocatable: bool,
    /// Where the loader maps the program and what it permits there, sorted by
    /// address and disjoint.
    pub segments: Vec<Segment>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    /// Every relocation record the loader or the program's start-up applies,
    /// each once, in the order they are applied.
    pub relocations: Vec<Relocation>,
    /// The stubs the format declares stand for imports.
    pub import_stubs: Vec<ImportStub>,
    /// What the loader writes before the program runs, and what the container
    /// states it writes, sorted by place and disjoint: several records
    /// writing one place are composed in the order the loader applies them.
    /// What the file holds at any of these bytes is not what the program reads.
    pub loader_writes: Vec<LoaderWrite>,
    /// Each table the container states the loader applies that could not be read, by its name
    /// (`DT_RELA`), in the order read: while one is listed, `loader_writes` is open (I8, D840).
    pub unread_loader_tables: Vec<&'static str>,
    pub entries: Vec<Entry>,
    /// Ranges of writable segments the loader makes read-only once it is
    /// done, sorted and disjoint: ELF's `PT_GNU_RELRO`, and a Mach-O segment
    /// flagged `SG_READ_ONLY`, whose fixups dyld applies before sealing it.
    pub sealed: Vec<Range<u64>>,
    /// Where the image maps what only the loader reads, sorted and disjoint: ELF's file header and
    /// program header table, and every loaded `SectionRole::LoaderMetadata` section.
    pub loader_tables: Vec<Range<u64>>,
    /// The `/GS` cookie's address, as a PE's load configuration names it (`SecurityCookie`).
    pub security_cookie: Option<u64>,
    /// How the container says the program is linked and protected.
    pub posture: Posture,
    /// The libraries the program states it needs, in the order it states them, once each.
    pub libraries: Vec<String>,
    /// The versions the program needs of each library (ELF `.gnu.version_r`), in file order.
    pub version_needs: Vec<VersionNeed>,
    /// What the program's own debug information declares: its functions by
    /// the address each body begins, its objects by address.
    pub declarations: crate::Declarations,
    /// What the container states about the C library the program runs
    /// against. Evidence only: which platform's declarations apply is decided
    /// by the engine from it, and none of it is a guess from a symbol's name.
    pub platform: BTreeSet<PlatformEvidence>,
    /// The frames the call-frame information states, which survive strip.
    pub unwind: crate::frames::UnwindFrames,
    /// Which language each function's source was written in, as the container states it.
    pub languages: Languages,
}

/// How an image is linked and protected, as its headers state it (radare2's `i` names). Nothing
/// is a guess: a field the format does not state stays unstated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Posture {
    /// Whether the stack is non-executable: ELF's `PT_GNU_STACK` flags; none without the header.
    pub nx: Option<bool>,
    /// Whether the image runs at the addresses its file states; unstated unless an ELF type says.
    pub load: LoadBase,
    /// ELF's `PT_GNU_RELRO` and whether the dynamic section binds at load; none for other formats.
    pub relro: Option<Relro>,
    /// The dynamic linker `PT_INTERP` names (empty where the header holds no readable path).
    pub interpreter: Option<String>,
    /// `Some(true)`: no `PT_INTERP`, and no `PT_DYNAMIC` or no `DT_NEEDED` with `DF_1_PIE`; `Some(false)`:
    /// `PT_INTERP`, `DT_NEEDED` or `DT_SONAME`; otherwise unstated. Read only by `i`.
    pub statically_linked: Option<bool>,
}

/// Where the loader places an image, as its header states it (gABI chapter 5, "Base Address").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LoadBase {
    /// ELF `ET_EXEC` with no text relocation: "the segments must reside at the virtual addresses
    /// used to build the executable file".
    Linked,
    /// ELF `ET_DYN`: one base address, the same difference for every segment.
    Slid,
    /// Nothing the header states: `ET_REL`, a text-relocated `ET_EXEC`, Mach-O, PE.
    #[default]
    Unstated,
}

/// How much of the relocation table is bound and sealed before the program runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relro {
    No,
    Partial,
    Full,
}

impl Relro {
    /// radare2's spelling.
    pub const fn spelled(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::Partial => "partial",
            Self::Full => "full",
        }
    }
}

/// A function's source language (doc/adr-language-profile.md): read from what the container
/// states, never guessed from a name's spelling beyond the mangling its symbol table records.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceLanguage {
    /// Nothing the container holds states one (I4, D837): C only under `Premise::SourceLanguageC`.
    #[default]
    Unknown,
    C,
    Cpp,
    Rust,
    Go,
    /// Stated so its functions are not read under C's convention; no profile renders it yet.
    Swift,
    ObjectiveC,
    /// .NET's intermediate language: the native code is only the loader's stub.
    Cil,
}

impl SourceLanguage {
    /// As radare2's `i` spells it; `unknown` where nothing states one, which radare2 spells `c`.
    pub const fn spelled(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::C => "c",
            Self::Cpp => "c++",
            Self::Rust => "rust",
            Self::Go => "go",
            Self::Swift => "swift",
            Self::ObjectiveC => "objc",
            Self::Cil => "cil",
        }
    }
}

/// The Go toolchain releases, `(major, minor)`, that the container's evidence admits, inclusive:
/// one where build information states it, a span where a pclntab's layout or a `devel` build does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GoVersions {
    pub from: (u32, u32),
    /// `None` where nothing bounds it above.
    pub through: Option<(u32, u32)>,
}

impl GoVersions {
    /// The one release build information names.
    pub const fn exactly(version: (u32, u32)) -> Self {
        Self {
            from: version,
            through: Some(version),
        }
    }

    /// The releases both admit; `None` where they contradict each other.
    pub fn meet(self, other: Self) -> Option<Self> {
        let from = self.from.max(other.from);
        let through = match (self.through, other.through) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (one, None) | (None, one) => one,
        };
        through
            .is_none_or(|through| from <= through)
            .then_some(Self { from, through })
    }
}

/// The program's language, and the ranges whose own language a compile unit or a symbol states.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Languages {
    /// What the program is written in, as radare2's `lang` says: the language of every
    /// function no range below states.
    pub program: SourceLanguage,
    /// Sorted by start and disjoint.
    pub ranges: Vec<(Range<u64>, SourceLanguage)>,
    /// The Go releases whose ABI the container decides (D838): `.go.buildinfo`'s met with the
    /// pclntab layout's; `None` where neither states one or a `GOEXPERIMENT` sets the ABI.
    pub go_versions: Option<GoVersions>,
    /// The entries of the functions Go's pclntab marks as assembly (`funcFlag_ASM`, from Go 1.18),
    /// which keep ABI0 beside ABIInternal; `None` where no table states it per function.
    pub go_assembly: Option<BTreeSet<u64>>,
}

impl Languages {
    /// The language of the function at `vaddr`: one search over the ranges, else the program's.
    pub fn at(&self, vaddr: u64) -> SourceLanguage {
        let after = self
            .ranges
            .partition_point(|(range, _)| range.start <= vaddr);
        after
            .checked_sub(1)
            .and_then(|index| self.ranges.get(index))
            .filter(|(range, _)| range.contains(&vaddr))
            .map_or(self.program, |(_, language)| *language)
    }
}

impl Container {
    /// The segment holding `vaddr`: one search over the sorted, disjoint segments.
    pub fn segment_at(&self, vaddr: u64) -> Option<&Segment> {
        let after = self
            .segments
            .partition_point(|segment| segment.vaddr <= vaddr);
        let segment = self.segments.get(after.checked_sub(1)?)?;
        segment.contains(vaddr).then_some(segment)
    }

    /// How many bytes from `vaddr` on, at most `max`, the file holds; the
    /// rest of a segment is the loader's zeros.
    pub fn file_backed(&self, vaddr: u64, max: u64) -> u64 {
        self.segment_at(vaddr).map_or(0, |segment| {
            (segment.vaddr + segment.file_size)
                .saturating_sub(vaddr)
                .min(max)
        })
    }

    /// Each slot the loader fills with the address of an import, and the
    /// import's name as the record states it.
    ///
    /// A call to an import reaches a stub that reads one of these, or reads
    /// one itself; a word bound to a symbol this image defines, a copy, or a
    /// thread-local offset is no such slot.
    pub fn import_slots(&self) -> impl Iterator<Item = (u64, &str)> {
        self.loader_writes
            .iter()
            .filter_map(|write| match &write.kind {
                WriteKind::Import { symbol, .. }
                    if !symbol.is_empty() && write.encoding == Encoding::Word =>
                {
                    Some((write.place, symbol.as_str()))
                }
                _ => None,
            })
    }

    /// Whether the loader writes any byte of this range: one search over the sorted, disjoint writes.
    pub fn loader_writes_any(&self, range: &Range<u64>) -> bool {
        writes_any(&self.loader_writes, range)
    }

    /// The loader's write covering `place`, where it makes one: one search.
    pub fn loader_write_at(&self, place: u64) -> Option<&LoaderWrite> {
        write_at(&self.loader_writes, place)
    }

    /// How long the bytes of `range` keep what the loader leaves there; a word no stated write
    /// reaches is the file's only while every stated table was read (D840). `O(log S)`.
    pub fn permanence(&self, range: &Range<u64>) -> Permanence {
        if range.start >= range.end {
            return Permanence::ReadOnly;
        }
        let read_only = self
            .segment_at(range.start)
            .is_some_and(|segment| !segment.permissions.write && range.end <= segment.range().1);
        let after = self
            .sealed
            .partition_point(|sealed| sealed.start <= range.start);
        let sealed = after
            .checked_sub(1)
            .and_then(|at| self.sealed.get(at))
            .is_some_and(|sealed| range.end <= sealed.end);
        match (read_only, sealed) {
            (true, _) => Permanence::ReadOnly,
            (false, true)
                if self
                    .posture
                    .interpreter
                    .as_deref()
                    .is_some_and(|path| !path.is_empty())
                    && self.unread_loader_tables.is_empty() =>
            {
                Permanence::SealedByInterpreter
            }
            (false, true) => Permanence::Sealed,
            (false, false) => Permanence::Writable,
        }
    }

    /// The bytes the loader writes, as sorted, disjoint ranges with touching ones made one.
    pub fn written_ranges(&self) -> Vec<Range<u64>> {
        let mut ranges: Vec<Range<u64>> = Vec::with_capacity(self.loader_writes.len());
        for write in &self.loader_writes {
            match ranges.last_mut() {
                Some(last) if write.place <= last.end => last.end = last.end.max(write.end()),
                _ => ranges.push(write.place..write.end()),
            }
        }
        ranges
    }
}

/// Whether any of the sorted, disjoint `writes` touches `range`: one binary search.
pub fn writes_any(writes: &[LoaderWrite], range: &Range<u64>) -> bool {
    let first = writes.partition_point(|written| written.end() <= range.start);
    writes
        .get(first)
        .is_some_and(|written| written.place < range.end)
}

/// The one of the sorted, disjoint `writes` covering `place`: one binary search.
pub fn write_at(writes: &[LoaderWrite], place: u64) -> Option<&LoaderWrite> {
    let first = writes.partition_point(|written| written.end() <= place);
    writes.get(first).filter(|written| written.place <= place)
}

/// A C library a container can name, by the files only it ships.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Libc {
    /// The GNU C library: its dynamic linker is `ld-linux*.so.*` (`ld64.so.*`
    /// on the 64-bit POWER and s390 ABIs), and its start files leave a `GNU`
    /// ABI-tag note naming Linux.
    Glibc,
    /// Android's: its dynamic linker is `/system/bin/linker` or `linker64`, and
    /// its start files leave an `Android` identification note.
    Bionic,
    /// musl: its dynamic linker is `ld-musl-<arch>.so.1`.
    Musl,
}

/// One thing a container states that names the platform its program runs on.
///
/// ELF says it in three places, none of them a name the program chose: the
/// dynamic linker `PT_INTERP` asks for, the notes a C library's start files
/// put in every program linked against it, and the OS ABI byte of the header.
/// Mach-O is Apple's format and says it by being one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformEvidence {
    /// `PT_INTERP` names this library's dynamic linker.
    Interpreter(Libc),
    /// A note only this library's start files leave in a program.
    Note(Libc),
    /// `e_ident[EI_OSABI]`, where it is not zero, which states nothing.
    OsAbi(u8),
}

/// The container format the bytes were parsed as.
///
/// Mach-O decorates a C name with a leading underscore and names its stubs
/// rather than the slots they read; the loader states each import by the C
/// identifier it binds, the decoration dropped once.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Format {
    Elf,
    MachO,
    Pe,
    Coff,
    Wasm,
    Xcoff,
    #[default]
    Other,
}

/// How a word in memory reads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Endian {
    #[default]
    Little,
    Big,
}

/// The machine the container says the code is for, in the terms a Sleigh
/// specification is selected by.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Arch {
    /// As the lifter spells it, such as `x86-64` or `AArch64`.
    pub name: String,
    pub bits: u32,
    /// How a word in memory reads, which on ARM BE8 is not how an instruction
    /// does.
    pub endian: Endian,
    /// How an instruction reads where the container states it apart from `endian`
    /// (ARM's `EF_ARM_BE8`); `None` is the language's own order for `endian`.
    pub instructions: Option<Endian>,
}

/// What a segment permits, as the container states it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Permissions {
    pub const RX: Self = Self {
        read: true,
        write: false,
        execute: true,
    };

    /// Whether the loader backs the range at all: any access maps it; none (Mach-O `__PAGEZERO`)
    /// is a reservation. An execute-only section's bytes are still the program's code.
    pub const fn mapped(self) -> bool {
        self.read || self.write || self.execute
    }
}

/// How long a range keeps what the loader leaves there, as the container states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permanence {
    /// Mapped without write permission: the bytes are the program's for its whole run.
    ReadOnly,
    /// Writable until start-up seals it (`PT_GNU_RELRO`, `SG_READ_ONLY`). The loader writes it
    /// first, and so may an image's own start-up code (ld.so, a static binary), which the
    /// container does not state: only the loader's stated writes are known to stay.
    Sealed,
    /// Sealed, and the interpreter (`PT_INTERP`) relocates and seals it before this image's code
    /// runs, so a word no record writes is the file's for the whole run (ROADMAP M18).
    SealedByInterpreter,
    /// The program may write it for its whole run.
    Writable,
}

/// One run of addresses the loader maps, and what the program may do there.
///
/// The loader's statement, not the linker's: a section says what the bytes
/// were for, and a segment says whether an instruction there can run at all
/// and whether the program can write the bytes once it does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Segment {
    pub vaddr: u64,
    /// Virtual size, which exceeds `file_size` wherever the range is zero-filled.
    pub vsize: u64,
    pub file_offset: u64,
    /// How many of its bytes, from its start, the file holds. The loader
    /// fills the rest of `vsize` with zeros.
    pub file_size: u64,
    pub permissions: Permissions,
    pub name: Option<String>,
}

impl Segment {
    pub const fn contains(&self, vaddr: u64) -> bool {
        vaddr >= self.vaddr && vaddr - self.vaddr < self.vsize
    }

    /// The half-open range of addresses the segment occupies.
    pub const fn range(&self) -> (u64, u64) {
        (self.vaddr, self.vaddr.saturating_add(self.vsize))
    }

    /// The address after the last byte the file holds; never past the segment's end.
    pub const fn file_end(&self) -> u64 {
        let held = if self.file_size < self.vsize {
            self.file_size
        } else {
            self.vsize
        };
        self.vaddr.saturating_add(held)
    }
}

/// One named range the format declares, finer-grained than a segment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Section {
    /// The format's own number for it: ELF's section header index, which a
    /// symbol's `st_shndx` names, or Mach-O's section ordinal, which `n_sect`
    /// names, counting from one.
    pub index: usize,
    pub name: String,
    /// The segment a Mach-O section belongs to, which is half its identity:
    /// two sections of one name in different segments are two sections.
    pub segment: Option<String>,
    /// What the section permits once loaded, as the format states it: an ELF
    /// section's own flags, a Mach-O section's segment's initial protection.
    /// Nothing, where the loader does not map it.
    pub permissions: Permissions,
    /// The type and flags the format states, as it numbers them.
    pub stated: SectionStatement,
    pub vaddr: u64,
    pub vsize: u64,
    pub file_offset: u64,
    pub file_size: u64,
    /// The alignment the format states for the section's start: ELF's
    /// `sh_addralign`, Mach-O's `align` as a power, COFF's from its
    /// characteristics. Zero or one, where nothing is stated.
    pub align: u64,
    /// What the container states the section holds.
    pub role: SectionRole,
    /// Whether the loader maps this section, so `vaddr` is an address at all.
    ///
    /// A section the loader ignores -- `.shstrtab`, `.symtab`, the debug
    /// sections -- is reported at address zero, which makes it appear to cover
    /// the start of the image. A consumer asking what lives at an address got
    /// `.shstrtab` for everything below its size, which is how a structure
    /// offset of eighty came to be rendered as the string at address eighty.
    pub loaded: bool,
}

impl Section {
    /// Whether the container states this section holds instructions.
    pub fn is_code(&self) -> bool {
        self.role == SectionRole::Code
    }

    /// Whether the program's static data can live here: a section the loader
    /// maps that the container states holds the program's own data.
    ///
    /// The one answer to where static data can be, which the name table, a
    /// listing's text and the decompiler's literals all read. What makes a
    /// constant the address of a string is where it points, and "the bytes
    /// there read as text" is far too weak a test -- almost any pair of bytes
    /// does. A structure offset of eighty was rendered as the string at
    /// address eighty, which is two bytes of the ELF header and in no section
    /// at all; the stub a Mach-O call lands on read as the string `"1"` while
    /// the container stated it held instructions; and the loader's own tables
    /// -- the interpreter's path, a build note, the dynamic string table, the
    /// unwind tables -- were listed as the program's strings.
    pub fn holds_static_data(&self) -> bool {
        self.loaded && self.vsize > 0 && self.role.is_program_data()
    }

    /// The half-open range of addresses the section occupies.
    pub const fn range(&self) -> (u64, u64) {
        (self.vaddr, self.vaddr.saturating_add(self.vsize))
    }
}

/// A section's type and flags, as the format itself numbers them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SectionStatement {
    Elf {
        sh_type: u32,
        sh_flags: u64,
    },
    /// The section's `flags` word: its type in the low byte, its attributes above.
    MachO {
        flags: u32,
    },
    Coff {
        characteristics: u32,
    },
    #[default]
    Unstated,
}

/// What a section holds, as the container states it: its type and flags,
/// and the program headers that name it, never its name.
///
/// ELF states it with `sh_type` and `sh_flags` -- `SHT_NOBITS`,
/// `SHF_MERGE|SHF_STRINGS`, the loader's own table types -- and with the
/// program headers that locate the interpreter's path (`PT_INTERP`) and the
/// unwind tables (`PT_GNU_EH_FRAME`, whose `eh_frame_ptr` names `.eh_frame`).
/// Mach-O states it with the section type (`S_ZEROFILL`,
/// `S_CSTRING_LITERALS`) and its attributes; its unwind sections are the ones
/// the runtime finds by their segment and section name, which is how the
/// format identifies them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SectionRole {
    /// Instructions: `SHF_EXECINSTR`, `IMAGE_SCN_CNT_CODE`, or a Mach-O
    /// instructions attribute. Mach-O's `__stubs` and `__auth_stubs` state it
    /// too, so the stub a call lands on is never data a string is read from.
    Code,
    /// The program's data, which it may write once it runs.
    Data,
    /// The program's data, which nothing writes once the loader is done.
    ReadOnlyData,
    /// C strings, as the container states: `SHF_STRINGS`, `S_CSTRING_LITERALS`.
    Strings,
    /// The program's data, which the loader fills with zeros.
    ZeroFill,
    /// The loader's own tables: symbols, strings, relocations, hashes,
    /// versions, notes, the dynamic table and the interpreter's path.
    LoaderMetadata,
    /// The unwinder's tables.
    Unwind,
    /// A kind the container states that no role here names.
    #[default]
    Other,
}

impl SectionRole {
    /// Whether this holds data of the program's own, where a string or an
    /// object can be.
    pub const fn is_program_data(self) -> bool {
        matches!(
            self,
            Self::Data | Self::ReadOnlyData | Self::Strings | Self::ZeroFill
        )
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SymbolKind {
    Function,
    Data,
    Section,
    /// The source file an object came from, which names no address.
    File,
    /// A thread-local variable; ELF states its value as an offset into each thread's block.
    Tls,
    #[default]
    Other,
    /// An ARM mapping symbol: where the bytes become code of one instruction
    /// set, or data.
    Mapping(Mapping),
}

/// What an ARM mapping symbol (`$a`, `$t`, `$d`) says the bytes from it are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mapping {
    Arm,
    Thumb,
    Data,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Symbol {
    /// What the symbol table calls it. An import is named by the C identifier
    /// it binds: Mach-O's one leading underscore of decoration is dropped
    /// there, which is the name its declaration and radare2 know it by.
    pub name: std::sync::Arc<str>,
    pub vaddr: u64,
    pub size: u64,
    pub kind: SymbolKind,
    /// Whether the symbol names a place in this program rather than an import.
    pub defined: bool,
    /// Whether the symbol is undefined here: an import another image defines.
    /// An absolute or a file symbol is neither defined in a section nor this.
    pub import: bool,
    /// Whether the function it names is Thumb, which ARM states in the low bit
    /// of the symbol's value. False on every other machine.
    pub thumb: bool,
    pub binding: Binding,
    pub visibility: Visibility,
    /// The section it is defined in, by the section's own index.
    pub section: Option<usize>,
    /// Where each symbol table states it: one name at one address is one
    /// symbol, whichever of the two tables states it.
    pub origin: SymbolOrigin,
    /// The module the container names beside it: a PE import's DLL, or the
    /// module name a PE export directory states for itself.
    pub library: Option<std::sync::Arc<str>>,
    /// The version `.gnu.version` gives a dynamic symbol; `None` where it gives none.
    pub version: Option<SymbolVersion>,
}

/// The versions a program needs of one library: one `.gnu.version_r` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionNeed {
    /// `vn_file`: the library's soname, as `DT_NEEDED` names it.
    pub library: std::sync::Arc<str>,
    /// Each `vna_name`, in file order.
    pub versions: Vec<std::sync::Arc<str>>,
}

/// One dynamic symbol's version, as `.gnu.version` indexes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymbolVersion {
    /// An import bound to a version another library defines: `memcpy@GLIBC_2.14` in `libc.so.6`.
    Needed {
        library: std::sync::Arc<str>,
        version: std::sync::Arc<str>,
    },
    /// A version this image defines (`.gnu.version_d`), for a symbol it exports.
    Defined { version: std::sync::Arc<str> },
    /// The version tables are stated but cannot be read, so nothing says what it binds (I9, D840).
    Unreadable,
}

/// Where each symbol table states a symbol, by its index there; 32 bits each keep `Symbol` at
/// 144 bytes, one copy per symbol in every table the engine holds (D572).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SymbolOrigin {
    /// The static table: ELF's `.symtab`, Mach-O's `LC_SYMTAB`.
    pub table: Option<u32>,
    /// The dynamic table the loader reads: ELF's `.dynsym`.
    pub dynamic: Option<u32>,
    /// A PE import or export directory, by position within its library's list, from one.
    pub directory: Option<u32>,
    /// The `.symtab` of the ELF `.gnu_debugdata` holds (GDB's MiniDebugInfo).
    pub minidebug: Option<u32>,
}

/// One relocation record the loader, or the program's own start-up, applies.
///
/// A record, not a place: two records writing one slot are two records, and
/// one record reached through two views of the same table -- the dynamic
/// table's and a section header's -- is one. Where it writes is `vaddr`; which
/// record it is, is `record`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Relocation {
    /// Where it writes, in the coordinates the image is placed at.
    pub vaddr: u64,
    /// Which record this is.
    pub record: Record,
    /// The format's own number for what it computes: ELF's `r_type`, or the
    /// Mach-O rebase or bind type. Zero where the format numbers nothing.
    pub ntype: u32,
    /// How many bytes it writes.
    pub width: u64,
    /// The stated addend as the file holds it, in link addresses whatever the placement; `None`
    /// where the word at `vaddr` is the addend (ELF `REL`, `RELR`, a Mach-O rebase).
    pub addend: Option<i64>,
    /// Where the record's addend is one word of its own: an ELF `RELA` entry's
    /// `r_addend`. `None` where the place holds it or a stream encodes it.
    pub addend_at: Option<StatedAt>,
    /// The symbol it is computed against, where it names one.
    pub symbol: Option<Box<RelocationSymbol>>,
    /// What the loader computes for it.
    pub applies: Applies,
    /// How the bytes at `vaddr` hold what it computes.
    pub encoding: Encoding,
}

/// Where a relocation record is stated in the file.
///
/// `table` is a file offset and `index` a position there: an ELF `REL` or
/// `RELA` entry is at its own offset with index zero, a `RELR` bitmap word
/// states one record per bit, and a record decoded out of a stream (Android's
/// packed tables, a Mach-O opcode stream or chain) is the stream's offset and
/// its position in it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Record {
    pub table: u64,
    pub index: u64,
}

/// The symbol a relocation is computed against, as the table it names states it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelocationSymbol {
    /// The C identifier the record binds, Mach-O's decoration dropped once.
    pub name: std::sync::Arc<str>,
    /// The address this image defines it at; `None` where it is an import, or an object's common symbol the static linker places.
    pub defined: Option<u64>,
    pub size: u64,
    pub binding: Binding,
    pub visibility: Visibility,
}

/// What the loader computes for one relocation, by its type.
///
/// The psABI of each machine says it per type number; this is the part of it
/// the value of the word depends on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Applies {
    /// The image's own address, moved with it: the addend, or the word the file holds.
    Relative,
    /// The symbol's address, whatever the record's addend (`GLOB_DAT`, `JUMP_SLOT`).
    Symbol,
    /// The symbol's address plus the addend (`R_X86_64_64`, `R_AARCH64_ABS64`).
    SymbolPlusAddend,
    /// The symbol plus the addend, less the place (`R_X86_64_PC32`, `R_AARCH64_PREL32`).
    PcRelative,
    /// The symbol's linkage entry plus the addend, less the place; a static link of a defined symbol makes it the symbol (`R_X86_64_PLT32`).
    PltRelative,
    /// A global offset table slot for the symbol, which the static linker creates, plus the addend (`R_X86_64_GOTPCREL`).
    GotRelative,
    /// The global offset table slot the static linker creates for the symbol plus the addend: GDAT(S+A) (`R_AARCH64_ADR_GOT_PAGE`).
    GotEntry,
    /// The symbol plus the addend, or less the place, in an instruction's immediate (`R_AARCH64_CALL26`, `R_ARM_MOVW_ABS_NC`).
    Field,
    /// The address a resolver function returns; the addend is the resolver.
    Resolver,
    /// A thread-local module number or offset, which is no address.
    ThreadLocal,
    /// The bytes of an object another image defines, copied in.
    Copy,
    /// A type whose computation this reader does not state.
    #[default]
    Unknown,
}

/// A symbol's binding, as the table states it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Binding {
    Local,
    #[default]
    Global,
    Weak,
    /// GNU's `STB_GNU_UNIQUE`: one definition across the process, whatever loaded it.
    Unique,
    /// A binding the format numbers but this reader does not name.
    Other(u8),
    /// The container states none: a PE import or export has no binding.
    Unstated,
}

/// A symbol's visibility, as ELF's `st_other` states it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Visibility {
    #[default]
    Default,
    Internal,
    Hidden,
    Protected,
}

/// Bytes the loader writes before the program runs, and what the container states it writes there.
///
/// Values are in the coordinates the image is placed at: its link address unless its Source placed
/// it (`Container::placed`), which moves a relative value with every other address of the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoaderWrite {
    pub place: u64,
    pub width: u64,
    pub kind: WriteKind,
    /// How the bytes hold `kind`'s value: a `call rel32` field is written, but holds no pointer.
    pub encoding: Encoding,
}

/// How the bytes at a loader write hold the value its kind states.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Encoding {
    /// The bytes are the value: a pointer word.
    #[default]
    Word,
    /// The bytes are the value less the write's place: a PC-relative field.
    FromPlace,
    /// An AArch64 instruction's immediate, which [`InstructionField::patch`] writes.
    Field(InstructionField),
    /// As the psABI states for the record's type: an instruction's immediate, or a type this reader does not decode.
    Typed,
}

/// The immediate of a little-endian AArch64 instruction word a relocation fills, as the AArch64
/// ELF psABI's static relocation table states it (ELF for the Arm 64-bit Architecture, 5.7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstructionField {
    /// `b`, `bl`: imm26 = (target - place) >> 2.
    Branch26,
    /// `b.cond`, `cbz`, `ldr` literal: imm19 at bit 5 = (target - place) >> 2.
    Branch19,
    /// `tbz`, `tbnz`: imm14 at bit 5 = (target - place) >> 2.
    Branch14,
    /// `adr`: immlo:immhi = target - place.
    Adr21,
    /// `adrp`: immlo:immhi = (Page(target) - Page(place)) >> 12; the `_NC` type is unchecked.
    Page21 { checked: bool },
    /// `add`, `ldr`, `str`: imm12 at bit 10 = target's low 12 bits >> `shift`, the access's scale.
    Lo12 { shift: u8 },
    /// `movz`, `movk`: imm16 at bit 5 = target >> 16 * `group`; the `_NC` types are unchecked.
    MovW { group: u8, checked: bool },
}

impl InstructionField {
    /// `insn` with this field holding `target` as written at `place`, or `None` where the value
    /// does not fit the field or breaks its alignment. `O(1)`.
    pub const fn patch(self, insn: u32, place: u64, target: u64) -> Option<u32> {
        let delta = target.wrapping_sub(place) as i64;
        let (value, mask) = match self {
            Self::Branch26 => match scaled(delta, 26) {
                Some(imm) => (imm, 0x03ff_ffff),
                None => return None,
            },
            Self::Branch19 => match scaled(delta, 19) {
                Some(imm) => (imm << 5, 0x00ff_ffe0),
                None => return None,
            },
            Self::Branch14 => match scaled(delta, 14) {
                Some(imm) => (imm << 5, 0x0007_ffe0),
                None => return None,
            },
            Self::Adr21 => match signed(delta, 21) {
                Some(imm) => (adr(imm), 0x60ff_ffe0),
                None => return None,
            },
            Self::Page21 { checked } => {
                let pages = ((target & !0xfff).wrapping_sub(place & !0xfff) as i64) >> 12;
                match (signed(pages, 21), checked) {
                    (Some(imm), _) => (adr(imm), 0x60ff_ffe0),
                    (None, false) => (adr(pages as u32), 0x60ff_ffe0),
                    (None, true) => return None,
                }
            }
            Self::Lo12 { shift } => {
                let low = target & 0xfff;
                if low & ((1 << shift) - 1) != 0 {
                    return None;
                }
                (((low >> shift) as u32) << 10, 0x003f_fc00)
            }
            Self::MovW { group, checked } => {
                let shift = 16 * group as u32;
                if checked && group < 3 && target >> (shift + 16) != 0 {
                    return None;
                }
                ((((target >> shift) & 0xffff) as u32) << 5, 0x001f_ffe0)
            }
        };
        Some((insn & !mask) | (value & mask))
    }
}

/// `value`'s low `bits` bits, where it fits a signed field of that width.
const fn signed(value: i64, bits: u32) -> Option<u32> {
    let bound = 1i64 << (bits - 1);
    match -bound <= value && value < bound {
        true => Some(value as u32 & ((1 << bits) - 1)),
        false => None,
    }
}

/// A word-aligned branch distance in words, where it fits a signed field of `bits`.
const fn scaled(delta: i64, bits: u32) -> Option<u32> {
    match delta & 3 {
        0 => signed(delta >> 2, bits),
        _ => None,
    }
}

/// `adr`'s and `adrp`'s split immediate: immlo at bit 29, immhi at bit 5.
const fn adr(imm: u32) -> u32 {
    ((imm & 3) << 29) | (((imm >> 2) & 0x7ffff) << 5)
}

impl LoaderWrite {
    /// The address after its last byte.
    pub const fn end(&self) -> u64 {
        self.place.saturating_add(self.width)
    }

    /// The address the word holds once the program runs, where the container
    /// states it outright: an address of this image, or a definition in it
    /// no other image can replace.
    pub const fn value(&self) -> Option<u64> {
        match (self.encoding, &self.kind) {
            (Encoding::Word, WriteKind::Relative(value) | WriteKind::Absolute(value)) => {
                Some(*value)
            }
            _ => None,
        }
    }

    /// The address of this image the container states the word holds when the
    /// program starts, which is a reference from the word whether or not
    /// another image may replace it later.
    pub const fn stated_address(&self) -> Option<u64> {
        match (self.encoding, &self.kind) {
            (
                Encoding::Word,
                WriteKind::Relative(value)
                | WriteKind::Absolute(value)
                | WriteKind::Preemptible { default: value, .. },
            ) => Some(*value),
            _ => None,
        }
    }

    /// The address the written bytes resolve to when nothing replaces the definition, however they encode it: a pointer word's value, or a PC-relative field's target.
    pub const fn target(&self) -> Option<u64> {
        match self.kind {
            WriteKind::Relative(value)
            | WriteKind::Absolute(value)
            | WriteKind::Preemptible { default: value, .. } => Some(value),
            _ => None,
        }
    }
}

/// What the loader writes into one place.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum WriteKind {
    /// An address of this image, moved with it.
    Relative(u64),
    /// The address of a definition in this image that no other image can
    /// replace: the executable's own, a hidden or protected one, or any under
    /// `DT_SYMBOLIC`.
    Absolute(u64),
    /// The address of an import, which another image defines; `library` where
    /// the container names that image (a PE import's DLL).
    Import {
        symbol: String,
        library: Option<String>,
    },
    /// This image's own definition, which an image loaded ahead of it may
    /// replace; `default` is what the word holds when none does.
    Preemptible { symbol: String, default: u64 },
    /// What a resolver function returns. The resolver is at the address this
    /// states; what it returns is chosen when the program runs.
    Resolver(u64),
    /// A thread-local module number or offset, which is no address.
    NotAnAddress,
    /// A word the psABI reserves for the dynamic loader's link map or lazy
    /// resolver (x86-64 psABI 5.2, AAELF64 GOT[1..2]): never an address of this image.
    Reserved,
    /// Another image's object copied here (`R_*_COPY`), naming this image only through its exports;
    /// `symbol` is the object's where its symbol states a size, the write's width (D653).
    Copy { symbol: Option<String> },
    /// Written, with no value the container states: a whole table a psABI
    /// reserves, a signed pointer, or a format this reader does not decode.
    #[default]
    Unknown,
}

/// One stub the format itself declares stands for an import.
///
/// Mach-O states it outright: a section of type `S_SYMBOL_STUBS` holds one
/// stub per entry, `reserved2` bytes each, and the indirect symbol table says
/// which import each stands for. The stub is code a call lands on, so it is
/// never a relocation. `symbol` is the C identifier the import binds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportStub {
    pub vaddr: u64,
    pub size: u64,
    pub symbol: String,
}

/// Why an address is a place execution can begin.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EntryKind {
    /// The format's declared entry point.
    #[default]
    Main,
    /// Listed in an initialiser or finaliser array, or a Mach-O section of
    /// initialiser or terminator pointers.
    Init,
    Fini,
    /// Listed in the array run before any shared object's initialisers.
    Preinit,
    /// Named by ELF's `DT_INIT`: the loader calls it itself, before the initialiser arrays.
    InitHook,
    /// Named by ELF's `DT_FINI`: the loader calls it itself, after the terminator arrays.
    FiniHook,
    /// Named by a symbol typed as a function.
    Symbol,
    /// The C `main` the format names outright.
    ///
    /// Mach-O's `LC_MAIN` carries the offset of `main` itself, not of the
    /// runtime's start routine, so the language's own declaration applies:
    /// `main` returns `int`. An ELF entry is `_start`, which is a different
    /// function and returns nothing, so this kind is never used for one.
    CMain,
    /// Listed in the Mach-O function-starts table.
    ///
    /// The linker writes one entry per function it laid out, so this is the
    /// binary's own statement of where its functions begin -- including the
    /// ones no symbol names and nothing calls directly.
    Declared,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Entry {
    pub vaddr: u64,
    pub kind: EntryKind,
    /// Whether the address selected Thumb, on a machine where bit 0 does.
    ///
    /// The bit is not part of the address and is masked out of `vaddr`; what
    /// it said about the instruction set is kept here, exactly as it is for a
    /// symbol. A static ARM binary whose `e_entry` is odd starts in Thumb, and
    /// decoding it as ARM produces plausible instructions that are not there.
    pub thumb: bool,
    /// Where the container states it: the header field or the array slot that
    /// holds it.
    pub stated_at: Option<StatedAt>,
}

/// Where in the file, and where in memory, a container states a value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StatedAt {
    pub offset: u64,
    /// Where the loader maps it, where it maps it at all.
    pub vaddr: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(vaddr: u64, vsize: u64) -> Segment {
        Segment {
            vaddr,
            vsize,
            file_size: vsize,
            ..Segment::default()
        }
    }

    #[test]
    fn the_segment_holding_an_address_is_one_search_and_gaps_hold_nothing() {
        let container = Container {
            segments: vec![segment(0x1000, 0x10), segment(0x3000, 0x10)],
            ..Container::default()
        };
        let at = |vaddr| container.segment_at(vaddr).map(|segment| segment.vaddr);
        assert_eq!(at(0x1008), Some(0x1000));
        assert_eq!(at(0x2000), None);
        assert_eq!(at(0x300f), Some(0x3000));
        assert_eq!(at(0x3010), None);
    }

    #[test]
    fn a_range_touching_a_loader_write_is_written_and_one_beside_it_is_not() {
        let write = |place, width| LoaderWrite {
            place,
            width,
            kind: WriteKind::Unknown,
            encoding: Encoding::Word,
        };
        let container = Container {
            loader_writes: vec![write(0x10, 8), write(0x18, 8), write(0x40, 8)],
            ..Container::default()
        };
        assert!(container.loader_writes_any(&(0x14..0x15)));
        assert!(container.loader_writes_any(&(0x08..0x11)));
        assert!(!container.loader_writes_any(&(0x20..0x40)));
        assert_eq!(
            container.loader_write_at(0x1f).map(|write| write.place),
            Some(0x18)
        );
        assert_eq!(container.loader_write_at(0x20), None);
        assert_eq!(container.written_ranges(), [0x10..0x20, 0x40..0x48]);
    }

    /// D838: two sources of Go releases meet to what both admit; a contradiction is no answer.
    #[test]
    fn go_versions_meet_to_what_both_admit() {
        let span = |from, through| GoVersions { from, through };
        let exactly = GoVersions::exactly((1, 18));
        assert_eq!(exactly, span((1, 18), Some((1, 18))));
        assert_eq!(exactly.meet(span((1, 18), Some((1, 19)))), Some(exactly));
        assert_eq!(
            span((1, 20), None).meet(span((1, 2), Some((1, 22)))),
            Some(span((1, 20), Some((1, 22))))
        );
        assert_eq!(span((1, 16), Some((1, 17))).meet(span((1, 20), None)), None);
        assert_eq!(
            span((1, 23), None).meet(span((1, 20), None)),
            Some(span((1, 23), None))
        );
    }

    /// D837: a language nothing states is spelled apart from C; radare2's `c` is its spelling of C.
    #[test]
    fn an_unknown_language_is_not_spelled_c() {
        assert_eq!(SourceLanguage::default(), SourceLanguage::Unknown);
        assert_eq!(SourceLanguage::Unknown.spelled(), "unknown");
        assert_eq!(SourceLanguage::C.spelled(), "c");
    }

    /// D840 (I8): while a stated loader table went unread, RELRO is not the interpreter's to seal.
    #[test]
    fn an_unread_loader_table_leaves_relro_unsealed() {
        let relro = 0x2000..0x2010;
        let container = |unread: Vec<&'static str>| Container {
            sealed: vec![relro.clone()],
            unread_loader_tables: unread,
            posture: Posture {
                interpreter: Some("/lib/ld.so".to_owned()),
                ..Posture::default()
            },
            ..Container::default()
        };
        let of = |unread| container(unread).permanence(&(0x2000..0x2008));
        assert_eq!(of(vec![]), Permanence::SealedByInterpreter);
        assert_eq!(of(vec!["DT_RELA"]), Permanence::Sealed);
    }

    #[test]
    fn an_interpreter_whose_path_is_unreadable_does_not_seal_a_range() {
        let relro = 0x2000..0x2010;
        let container = |interpreter: Option<&str>| Container {
            sealed: vec![relro.clone()],
            posture: Posture {
                interpreter: interpreter.map(str::to_owned),
                ..Posture::default()
            },
            ..Container::default()
        };
        let of = |interpreter| container(interpreter).permanence(&(0x2000..0x2008));
        assert_eq!(of(Some("/lib/ld.so")), Permanence::SealedByInterpreter);
        assert_eq!(of(Some("")), Permanence::Sealed);
        assert_eq!(of(None), Permanence::Sealed);
    }
}
