//! A separate ELF debug file, and the proof that it belongs to the program
//! (doc/adr-debug-files.md, "Proof"). Bytes only: the caller finds and opens the files.

use std::collections::BTreeMap;
use std::fmt;

use object::{Object as _, ObjectSection as _, ObjectSymbol as _};

use crate::debug::sections::{DebugSections, Decoded};

/// What the program states about the debug file that completes it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wanted {
    /// The build ID in lower-case hexadecimal, two digits a byte.
    pub build_id: Option<String>,
    /// `.gnu_debuglink`: the file's name, or why the section states none.
    pub link: Option<Result<DebugLink, String>>,
    /// Whether the program is a relocatable file, for which no file is taken.
    pub relocatable: bool,
}

/// `.gnu_debuglink`: one path component, and the CRC-32 of the whole file it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugLink {
    pub name: String,
    pub crc: u32,
}

/// A debug file taken: what proved it, and whether it holds DWARF. Without, another may add more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Companion {
    pub proof: CompanionProof,
    pub dwarf: bool,
}

/// What proves that a debug file belongs to the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompanionProof {
    BuildId,
    DebugLink,
    SameBytes,
}

impl CompanionProof {
    pub const fn spelled(self) -> &'static str {
        match self {
            Self::BuildId => "build-id",
            Self::DebugLink => "debuglink crc",
            Self::SameBytes => "same bytes",
        }
    }
}

/// Why a file is not the program's debug file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompanionRefusal {
    /// The file does not map or read as an ELF with a section table.
    Unread(String),
    /// It is not as it was when its proof began.
    Changed,
    /// Another machine, word size or byte order.
    Machine,
    /// Another build ID.
    BuildId { program: String, file: String },
    /// Another CRC than `.gnu_debuglink` states, though what `despite` names is equal.
    DebugLink {
        stated: u32,
        found: u32,
        despite: Option<CompanionProof>,
    },
    /// The section is not at one address and size in both files.
    Layout {
        section: String,
        despite: Option<CompanionProof>,
    },
    /// The section holds other bytes.
    Bytes {
        section: String,
        despite: Option<CompanionProof>,
    },
    /// Nothing contradicts and nothing proves: only the name matches.
    NameOnly,
    /// It holds no DWARF and no symbol the program lacks, as a second copy of the program.
    Nothing,
    /// It holds no DWARF, and another proved file is used.
    Another,
    /// The program is a relocatable file, whose DWARF needs relocations applied.
    Relocatable,
}

impl fmt::Display for CompanionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let despite = match self {
            Self::Unread(why) => return write!(f, "it does not read: {why}"),
            Self::Changed => return f.write_str("it changed while the program was opened"),
            Self::Machine => return f.write_str("it is for another machine"),
            Self::NameOnly => return f.write_str("only its name matches"),
            Self::Nothing => {
                return f.write_str("it holds no DWARF and no symbol the program lacks");
            }
            Self::Another => return f.write_str("it holds no DWARF, and another file is used"),
            Self::Relocatable => {
                return f.write_str("the debug file of a relocatable file is not read");
            }
            Self::BuildId { program, file } => {
                return write!(f, "its build ID is {file}, the program's {program}");
            }
            Self::DebugLink {
                stated,
                found,
                despite,
            } => {
                write!(
                    f,
                    "its CRC-32 is {found:#010x}, .gnu_debuglink states {stated:#010x}"
                )?;
                despite
            }
            Self::Layout { section, despite } => {
                write!(f, "{section} is not at one address and size in both")?;
                despite
            }
            Self::Bytes { section, despite } => {
                write!(f, "{section} holds other bytes")?;
                despite
            }
        };
        despite.map_or(Ok(()), |proof| {
            write!(f, ", though the {} is equal", proof.spelled())
        })
    }
}

/// What `program` states about its debug file; `None` where it needs none (it holds DWARF), is of
/// another format, or is a relocatable file that states nothing.
pub(crate) fn wanted(program: &object::File<'_>) -> Option<Wanted> {
    if program.format() != object::BinaryFormat::Elf || holds(program, ".debug_info") {
        return None;
    }
    let link = match program.gnu_debuglink() {
        Ok(link) => link.map(|(name, crc)| debug_link(name, crc)),
        Err(error) => Some(Err(error.to_string())),
    };
    let relocatable = program.kind() == object::ObjectKind::Relocatable;
    let build_id = build_id(program);
    let stated = !relocatable || build_id.is_some() || link.is_some();
    stated.then_some(Wanted {
        build_id,
        link,
        relocatable,
    })
}

/// Whether the section named `name` has bytes in the file.
fn holds(file: &object::File<'_>, name: &str) -> bool {
    let range = (file.section_by_name(name)).and_then(|section| section.file_range());
    range.is_some_and(|(_, size)| size > 0)
}

/// The link as one path component: a program's bytes never name a directory to read from.
fn debug_link(name: &[u8], crc: u32) -> Result<DebugLink, String> {
    let name = std::str::from_utf8(name).map_err(|_| "the name is no UTF-8".to_owned())?;
    if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
        return Err(format!("{name:?} is no file name"));
    }
    // It is printed as it stands, and a terminal acts on control characters.
    if name.chars().any(char::is_control) {
        return Err(format!("{name:?} holds a control character"));
    }
    let name = name.to_owned();
    Ok(DebugLink { name, crc })
}

/// The build ID, where the file states one that can tell builds apart: at least 8 bytes, the
/// shortest a linker computes (lld's `fast`), and not one byte repeated.
fn build_id(file: &object::File<'_>) -> Option<String> {
    use fmt::Write as _;
    let id = file.build_id().ok()??;
    if id.len() < 8 || id.iter().all(|byte| *byte == id[0]) {
        return None;
    }
    let mut spelled = String::new();
    for byte in id {
        let _ = write!(spelled, "{byte:02x}");
    }
    Some(spelled)
}

/// What proves that `file`, found under `name`, is `program`'s debug file. Every statement both
/// make must agree; one that differs refuses it (doc/adr-debug-files.md, "Proof" and "Costs").
pub(crate) fn prove(
    program: &object::File<'_>,
    name: &str,
    file: &object::File<'_>,
    crc: impl FnOnce() -> std::io::Result<u32>,
) -> Result<CompanionProof, CompanionRefusal> {
    let machine = |of: &object::File<'_>| {
        let shape = (of.format(), of.architecture());
        (shape, of.is_64(), of.endianness())
    };
    if machine(file) != machine(program) {
        return Err(CompanionRefusal::Machine);
    }
    let by_id = match (build_id(program), build_id(file)) {
        (Some(program), Some(file)) if program != file => {
            return Err(CompanionRefusal::BuildId { program, file });
        }
        (Some(_), Some(_)) => Some(CompanionProof::BuildId),
        _ => None,
    };
    let same = same_sections(program, file, by_id)?.then_some(CompanionProof::SameBytes);
    // The CRC is of the file the link names; a twin found under another name is not spoken of.
    let linked = wanted(program).and_then(|wanted| wanted.link?.ok());
    let by_link = match linked.filter(|link| link.name == name) {
        None => None,
        Some(DebugLink { crc: stated, .. }) => {
            let found = crc().map_err(|error| CompanionRefusal::Unread(error.to_string()))?;
            if stated != found {
                let despite = by_id.or(same);
                return Err(CompanionRefusal::DebugLink {
                    stated,
                    found,
                    despite,
                });
            }
            Some(CompanionProof::DebugLink)
        }
    };
    (by_id.or(by_link).or(same)).ok_or(CompanionRefusal::NameOnly)
}

/// The largest debug file read. Its CRC takes about 2 s; a sparse file states any size for free.
const LARGEST: u64 = 1 << 30;

/// What the file system states of a file; a write moves one of these, at the clock's step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub size: u64,
    modified: Option<std::time::SystemTime>,
    /// Seconds and nanoseconds; no program sets it, as `touch` sets the one above.
    changed: Option<(i64, i64)>,
}

impl Stamp {
    fn of(stated: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let changed = {
            use std::os::unix::fs::MetadataExt as _;
            Some((stated.ctime(), stated.ctime_nsec()))
        };
        #[cfg(not(unix))]
        let changed = None;
        Self {
            size: stated.len(),
            modified: stated.modified().ok(),
            changed,
        }
    }
}

/// The stamp of `file` where it is one to read at all, by its type and size alone.
pub(crate) fn readable(file: &std::fs::File) -> Result<Stamp, CompanionRefusal> {
    let unread = |why: String| Err(CompanionRefusal::Unread(why));
    match file.metadata() {
        Err(error) => unread(error.to_string()),
        Ok(stated) if !stated.is_file() => unread("it is no regular file".to_owned()),
        Ok(stated) if stated.len() > LARGEST => unread(format!(
            "it is {} bytes, over the {LARGEST}-byte limit",
            stated.len()
        )),
        Ok(stated) => Ok(Stamp::of(&stated)),
    }
}

/// What `judge` finds of `file`, and the stamp from before it; refused where the file changed since.
pub(crate) fn judged<T>(
    file: &std::fs::File,
    judge: impl FnOnce(Stamp) -> Result<T, CompanionRefusal>,
) -> Result<(Stamp, T), CompanionRefusal> {
    let before = readable(file)?;
    let found = judge(before)?;
    unchanged(file, before)?;
    Ok((before, found))
}

/// Refuses `file` where it is no longer as it was `before`.
pub(crate) fn unchanged(file: &std::fs::File, before: Stamp) -> Result<(), CompanionRefusal> {
    (readable(file)? == before)
        .then_some(())
        .ok_or(CompanionRefusal::Changed)
}

/// The CRC-32 of the first `size` bytes, read in chunks so that it holds no memory.
pub(crate) fn crc_of(mut file: &std::fs::File, size: u64) -> std::io::Result<u32> {
    use std::io::{Read as _, Seek as _};
    file.rewind()?;
    let mut file = file.take(size);
    let mut crc = crc32fast::Hasher::new();
    let mut chunk = vec![0; 64 << 10];
    loop {
        match file.read(&mut chunk)? {
            0 => return Ok(crc.finalize()),
            read => crc.update(&chunk[..read]),
        }
    }
}

/// What a proved debug file adds: whether it holds DWARF, and its sections. Refused where one does
/// not read or it adds nothing. DWZ-completed DWARF states nothing, and symbols still count.
pub(crate) fn added(
    program: &object::File<'_>,
    file: &object::File<'_>,
) -> Result<(bool, Vec<Decoded>), CompanionRefusal> {
    let sections = DebugSections::read(program, Some(file), None);
    if let Some((section, why)) = sections.damaged()
        && file.section_by_name(section).is_some()
    {
        return Err(CompanionRefusal::Unread(format!("{section}: {why}")));
    }
    let dwarf = (sections.states_dwarf()).map_err(CompanionRefusal::Unread)?;
    if !dwarf && !adds_symbols(program, file) {
        return Err(CompanionRefusal::Nothing);
    }
    Ok((dwarf, sections.into_decoded()))
}

/// Whether `file`'s `.symtab` names an address as no table of `program` does; the name of a source
/// file or of an import is no address. O(n log n).
fn adds_symbols(program: &object::File<'_>, file: &object::File<'_>) -> bool {
    fn row<'a>(symbol: object::Symbol<'a, '_>) -> Option<(u64, &'a [u8])> {
        Some((symbol.address(), symbol.name_bytes().ok()?))
    }
    let tables = program.symbols().chain(program.dynamic_symbols());
    let known: std::collections::BTreeSet<_> = tables.filter_map(row).collect();
    let defined = |symbol: &object::Symbol<'_, '_>| {
        !symbol.is_undefined() && symbol.kind() != object::SymbolKind::File
    };
    let mut stated = file.symbols().filter(defined).filter_map(row);
    stated.any(|(address, name)| !name.is_empty() && !known.contains(&(address, name)))
}

/// An allocated section as both files must state it, and its bytes where the file holds them.
struct Allocated<'a> {
    index: usize,
    address: u64,
    name: &'a [u8],
    size: u64,
    bytes: Option<&'a [u8]>,
}

/// `file`'s allocated sections, sorted by address, name and size.
fn allocated<'a>(file: &object::File<'a>) -> Vec<Allocated<'a>> {
    let mut sections: Vec<_> = (file.sections())
        .filter(crate::section_is_loaded)
        .map(|section| Allocated {
            index: section.index().0,
            address: section.address(),
            name: section.name_bytes().unwrap_or_default(),
            size: section.size(),
            // `SHT_NOBITS` and a range past the file's end hold no bytes to compare.
            bytes: (section.file_range()).and_then(|_| section.data().ok()),
        })
        .collect();
    sections.sort_by_key(|section| (section.address, section.name, section.size));
    sections
}

/// The program's index of each section `file` allocates, by `file`'s own: a proved file states the
/// same sections. Empty where the program has no section table.
pub(crate) fn section_indices(
    program: &object::File<'_>,
    file: &object::File<'_>,
) -> BTreeMap<usize, usize> {
    (allocated(file).iter().zip(&allocated(program)))
        .map(|(theirs, ours)| (theirs.index, ours.index))
        .collect()
}

/// Whether every allocated section's bytes are in both files and equal; an error where a section
/// lies elsewhere or holds other bytes. A program without a section table states nothing to compare.
fn same_sections(
    program: &object::File<'_>,
    file: &object::File<'_>,
    despite: Option<CompanionProof>,
) -> Result<bool, CompanionRefusal> {
    let (program, file) = (allocated(program), allocated(file));
    if program.is_empty() {
        return Ok(false);
    }
    let spelled = |section: &Allocated<'_>| String::from_utf8_lossy(section.name).into_owned();
    let key = |section: &Allocated<'_>| (section.address, section.name.to_vec(), section.size);
    let mut same = true;
    let mut held = false;
    for at in 0..program.len().max(file.len()) {
        let (ours, theirs) = match (program.get(at), file.get(at)) {
            (Some(ours), Some(theirs)) if key(ours) == key(theirs) => (ours, theirs),
            (Some(section), _) | (None, Some(section)) => {
                let section = spelled(section);
                return Err(CompanionRefusal::Layout { section, despite });
            }
            (None, None) => break,
        };
        match (ours.bytes, theirs.bytes) {
            (Some(ours), Some(theirs)) if ours == theirs => held |= !ours.is_empty(),
            (Some(_), Some(_)) => {
                let section = spelled(ours);
                return Err(CompanionRefusal::Bytes { section, despite });
            }
            (None, None) => {}
            _ => same = false,
        }
    }
    Ok(same && held)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `tests/fixtures/debug_files`: stripped, its `--only-keep-debug` file, and the build itself.
    const STRIPPED: &[u8] =
        include_bytes!("../../../tests/fixtures/debug_files/struct_pointers_x64");
    const DEBUG: &[u8] =
        include_bytes!("../../../tests/fixtures/debug_files/struct_pointers_x64.debug");
    const TWIN: &[u8] = include_bytes!("../../../tests/fixtures/struct_pointers_O0g");
    const LINK: &str = "struct_pointers_x64.debug";

    fn proved(program: &[u8], name: &str, file: &[u8]) -> Result<CompanionProof, CompanionRefusal> {
        let program = object::File::parse(program).expect("the program parses");
        let unread = |error: object::Error| CompanionRefusal::Unread(error.to_string());
        let parsed = object::File::parse(file).map_err(unread)?;
        prove(&program, name, &parsed, || Ok(crc32fast::hash(file)))
    }

    /// `bytes` with one bit of the byte `offset` into `of` flipped.
    fn flipped(bytes: &[u8], of: &[u8], offset: usize) -> Vec<u8> {
        let at = bytes.windows(of.len()).position(|window| window == of);
        let mut bytes = bytes.to_vec();
        bytes[at.expect("the bytes are there") + offset] ^= 1;
        bytes
    }

    /// The note's header, so that flipping its type leaves a file without a build ID.
    fn no_id(bytes: &[u8]) -> Vec<u8> {
        flipped(bytes, b"\x14\0\0\0\x03\0\0\0GNU\0", 4)
    }

    fn id(bytes: &[u8]) -> Vec<u8> {
        let file = object::File::parse(bytes).expect("parses");
        file.build_id().expect("reads").expect("stated").to_vec()
    }

    #[test]
    fn a_program_states_its_build_id_and_link() {
        let of = |bytes: &[u8]| wanted(&object::File::parse(bytes).expect("parses"));
        let stated = of(STRIPPED).expect("no DWARF of its own");
        assert_eq!(stated.build_id.map(|id| id.len()), Some(40));
        let link = stated.link.expect("a link").expect("a file name");
        assert_eq!((&*link.name, link.crc), (LINK, crc32fast::hash(DEBUG)));
        assert_eq!(of(TWIN), None, "it holds DWARF");
        assert_eq!(of(&no_id(STRIPPED)).expect("wants").build_id, None);
        let thumb = include_bytes!("../../../tests/fixtures/arm_thumb_movw_be.o");
        assert_eq!(of(thumb), None, "a relocatable file that states nothing");
    }

    #[test]
    fn a_link_that_is_no_file_name_names_nothing() {
        for name in ["", ".", "..", "/etc/passwd", "../x.debug", "a/b"] {
            assert!(debug_link(name.as_bytes(), 0).is_err(), "{name}");
        }
        assert!(debug_link(b"\xff", 0).is_err());
        let escape = debug_link(b"\x1b[31mX", 0).expect_err("an escape");
        assert_eq!(escape, "\"\\u{1b}[31mX\" holds a control character");
        assert_eq!(debug_link(b"..x", 7).map(|link| link.crc), Ok(7));
    }

    /// Size and each time are compared, and no more is hashed than was judged.
    #[test]
    fn a_file_that_changed_is_refused() {
        let path = std::env::temp_dir().join(format!("r2image_{}_changed", std::process::id()));
        std::fs::write(&path, b"abcdef").expect("written");
        let file = std::fs::File::open(&path).expect("opened");
        let before = readable(&file).expect("a regular file");
        assert_eq!(before.size, 6);
        let modified = file.metadata().and_then(|stated| stated.modified());
        assert_eq!(before.modified, modified.ok());
        assert_eq!(crc_of(&file, 3).ok(), Some(crc32fast::hash(b"abc")));
        assert_eq!(unchanged(&file, before), Ok(()));
        let epoch = Some(std::time::SystemTime::UNIX_EPOCH);
        for other in [
            Stamp { size: 5, ..before },
            Stamp {
                modified: epoch,
                ..before
            },
            Stamp {
                changed: Some((0, 0)),
                ..before
            },
        ] {
            assert_eq!(unchanged(&file, other), Err(CompanionRefusal::Changed));
        }
        assert_eq!(judged(&file, |_| Ok(7)), Ok((before, 7)));
        // Written in place, and its modification time put back: the change time tells.
        let put_back = judged(&file, |before| {
            std::thread::sleep(std::time::Duration::from_millis(50));
            std::fs::write(&path, b"ABCDEF").expect("written");
            let to = before.modified.expect("a time");
            let writable = std::fs::File::options().write(true).open(&path);
            writable.expect("opened").set_modified(to).expect("set");
            assert_eq!(readable(&file).map(|now| now.modified), Ok(Some(to)));
            Ok(())
        });
        assert_eq!(put_back, Err(CompanionRefusal::Changed));
        let grown = judged(&file, |_| {
            std::fs::write(&path, b"abcdefg").expect("written");
            Ok(())
        });
        assert_eq!(grown, Err(CompanionRefusal::Changed));
        std::fs::remove_file(&path).expect("removed");
    }

    /// Every definition renamed in place is an addition, an import or a source file is none.
    #[test]
    fn only_a_defined_symbol_is_an_addition() {
        let twin = include_bytes!("../../../tests/fixtures/struct_pointers_O0g");
        let adds = |file: &[u8]| {
            let program = object::File::parse(&twin[..]).expect("the program parses");
            adds_symbols(
                &program,
                &object::File::parse(file).expect("the file parses"),
            )
        };
        let renamed = |name: &[u8]| {
            let mut bytes = twin.to_vec();
            let at = bytes.windows(name.len()).rposition(|window| window == name);
            bytes[at.expect("the name") + 1] = b'_';
            bytes
        };
        assert!(!adds(twin));
        assert!(!adds(&renamed(b"\0crtstuff.c\0")));
        assert!(!adds(&renamed(b"\0__stack_chk_fail@")));
        assert!(adds(&renamed(b"\0free_pool\0")));
    }

    #[test]
    fn each_proof_holds_alone() {
        assert_eq!(
            proved(STRIPPED, "other", DEBUG),
            Ok(CompanionProof::BuildId)
        );
        assert_eq!(proved(STRIPPED, LINK, DEBUG), Ok(CompanionProof::BuildId));
        // Neither file states a build ID, and the link states the CRC of the file without it.
        let (mut linked, file) = (no_id(STRIPPED), no_id(DEBUG));
        let stated = crc32fast::hash(DEBUG).to_le_bytes();
        let at = linked.windows(4).position(|window| window == stated);
        let at = at.expect("the link's CRC");
        linked[at..at + 4].copy_from_slice(&crc32fast::hash(&file).to_le_bytes());
        assert_eq!(proved(&linked, LINK, &file), Ok(CompanionProof::DebugLink));
        // A twin of the build under a name the link does not state, neither with a build ID.
        let twin = no_id(TWIN);
        assert_eq!(
            proved(&no_id(STRIPPED), "t", &twin),
            Ok(CompanionProof::SameBytes)
        );
    }

    /// The same sections at the same places and no bytes to compare: another build may share them.
    #[test]
    fn a_name_alone_proves_nothing() {
        let nameless = no_id(DEBUG);
        let refused = proved(&no_id(STRIPPED), "struct_pointers_x64", &nameless);
        assert_eq!(refused, Err(CompanionRefusal::NameOnly));
    }

    /// An ID a linker did not compute is no statement: it neither proves nor contradicts.
    #[test]
    fn a_short_or_repeated_build_id_is_none() {
        let with = |bytes: &[u8], id: &dyn Fn(usize) -> u8, size: u8| {
            let old = self::id(bytes);
            let at = bytes.windows(20).position(|window| window == old);
            let at = at.expect("the ID");
            let mut bytes = bytes.to_vec();
            for (offset, byte) in bytes[at..at + 20].iter_mut().enumerate() {
                *byte = id(offset);
            }
            // `n_descsz` is the second word of the note, 12 bytes before the ID.
            bytes[at - 12] = size;
            bytes
        };
        let count = |offset: usize| offset as u8;
        for (id, size, proof) in [
            (&(|_| 0_u8) as &dyn Fn(usize) -> u8, 20, None),
            (&(|_| 0xab_u8), 20, None),
            (&count, 7, None),
            (&count, 8, Some(CompanionProof::BuildId)),
        ] {
            let (program, file) = (with(STRIPPED, id, size), with(DEBUG, id, size));
            let answer = proved(&program, "t", &file);
            assert_eq!(answer, proof.ok_or(CompanionRefusal::NameOnly), "{size}");
        }
        // The note is loaded, so its bytes still tell two builds apart.
        let refused = proved(&with(STRIPPED, &|_| 0_u8, 20), "t", DEBUG);
        assert!(matches!(refused, Err(CompanionRefusal::Bytes { .. })));
    }

    #[test]
    fn another_build_id_refuses_whatever_the_link_says() {
        let refused = proved(&flipped(STRIPPED, &id(STRIPPED), 0), LINK, DEBUG);
        let refused = refused.expect_err("another build");
        assert!(matches!(refused, CompanionRefusal::BuildId { .. }));
        let said = "its build ID is 682a21504813afb8517b28dbc2bccbc454eed9b4, \
                    the program's 692a21504813afb8517b28dbc2bccbc454eed9b4";
        assert_eq!(refused.to_string(), said);
    }

    #[test]
    fn another_crc_refuses_an_equal_build_id() {
        let found = crc32fast::hash(DEBUG);
        let other = flipped(STRIPPED, &found.to_le_bytes(), 0);
        let refused = CompanionRefusal::DebugLink {
            stated: found ^ 1,
            found,
            despite: Some(CompanionProof::BuildId),
        };
        let said = refused.to_string();
        assert!(said.ends_with(", though the build-id is equal"), "{said}");
        assert_eq!(proved(&other, LINK, DEBUG), Err(refused));
        // Under another name the link says nothing of the file.
        assert_eq!(proved(&other, "other", DEBUG), Ok(CompanionProof::BuildId));
    }

    #[test]
    fn other_bytes_refuse_an_equal_build_id() {
        let file = object::File::parse(TWIN).expect("parses");
        let text = file.section_by_name(".text").expect("code");
        let other = flipped(TWIN, text.data().expect("held"), 9);
        let refused = |despite| CompanionRefusal::Bytes {
            section: ".text".to_owned(),
            despite,
        };
        let by_id = refused(Some(CompanionProof::BuildId));
        assert_eq!(proved(STRIPPED, "t", &other), Err(by_id));
        let unproved = proved(&no_id(STRIPPED), "t", &no_id(&other));
        assert_eq!(unproved, Err(refused(None)));
        assert_eq!(refused(None).to_string(), ".text holds other bytes");
        assert_eq!(proved(STRIPPED, "t", TWIN), Ok(CompanionProof::BuildId));
    }

    /// `.text`'s header with another address, then with another size.
    #[test]
    fn a_section_elsewhere_refuses() {
        let file = object::File::parse(STRIPPED).expect("parses");
        let text = file.section_by_name(".text").expect("code");
        // `sh_addr`, `sh_offset`, `sh_size` as the section header holds them.
        let held = text.file_range().expect("held");
        let header = [text.address(), held.0, held.1].map(u64::to_le_bytes);
        for at in [0, 16] {
            let moved = flipped(STRIPPED, &header.concat(), at);
            let refused = CompanionRefusal::Layout {
                section: ".text".to_owned(),
                despite: Some(CompanionProof::BuildId),
            };
            assert_eq!(proved(&moved, "t", DEBUG), Err(refused));
        }
    }

    #[test]
    fn another_machine_and_a_damaged_file_refuse() {
        let arm = include_bytes!(
            "../../../tests/fixtures/debug_files/root/.build-id/24/3e3859d2227a2552f372bcfb637ff59941faf8.debug"
        );
        assert_eq!(proved(STRIPPED, LINK, arm), Err(CompanionRefusal::Machine));
        for cut in [0, 3, 63, 64, DEBUG.len() / 2, DEBUG.len() - 1] {
            let refused = proved(STRIPPED, LINK, &DEBUG[..cut]);
            assert!(refused.is_err(), "{cut}: {refused:?}");
        }
    }

    proptest::proptest! {
        /// Any damage to a debug file is refused or read, under each name, and never a panic.
        #[test]
        fn a_damaged_debug_file_never_panics(
            at in proptest::collection::vec((0..DEBUG.len(), proptest::prelude::any::<u8>()), 1..12),
            cut in 0..DEBUG.len() * 2,
        ) {
            let mut damaged = DEBUG.to_vec();
            for (at, byte) in at {
                damaged[at] = byte;
            }
            damaged.truncate(cut);
            let _ = proved(STRIPPED, LINK, &damaged);
            let debug = crate::held::Held::Owned(damaged);
            let _ = crate::Image::held(crate::held::Held::Owned(STRIPPED.to_vec()), Some((debug, Vec::new())));
        }
    }
}
