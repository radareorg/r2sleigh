//! A separate ELF debug file, and the proof that it belongs to the program
//! (doc/adr-debug-files.md, "Proof"). Bytes only: the caller finds and opens the files.

use std::collections::BTreeMap;
use std::fmt;

use object::{Object as _, ObjectSection as _};

/// What the program states about the debug file that completes it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wanted {
    /// The build ID in lower-case hexadecimal, two digits a byte.
    pub build_id: Option<String>,
    /// `.gnu_debuglink`: the file's name, or why the section states none.
    pub link: Option<Result<DebugLink, String>>,
}

/// `.gnu_debuglink`: one path component, and the CRC-32 of the whole file it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugLink {
    pub name: String,
    pub crc: u32,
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
}

impl fmt::Display for CompanionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let despite = match self {
            Self::Unread(why) => return write!(f, "it does not read: {why}"),
            Self::Machine => return f.write_str("it is for another machine"),
            Self::NameOnly => return f.write_str("only its name matches"),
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

/// What `program` states about its debug file; `None` where it needs none (it holds DWARF) or
/// can have none here: another format, or an object file, whose DWARF needs relocations applied.
pub(crate) fn wanted(program: &object::File<'_>) -> Option<Wanted> {
    if program.format() != object::BinaryFormat::Elf
        || program.kind() == object::ObjectKind::Relocatable
        || program.section_by_name(".debug_info").is_some()
    {
        return None;
    }
    let link = match program.gnu_debuglink() {
        Ok(link) => link.map(|(name, crc)| debug_link(name, crc)),
        Err(error) => Some(Err(error.to_string())),
    };
    Some(Wanted {
        build_id: build_id(program),
        link,
    })
}

/// The link as one path component: a program's bytes never name a directory to read from.
fn debug_link(name: &[u8], crc: u32) -> Result<DebugLink, String> {
    let name = std::str::from_utf8(name).map_err(|_| "the name is no UTF-8".to_owned())?;
    if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
        return Err(format!("{name:?} is no file name"));
    }
    let name = name.to_owned();
    Ok(DebugLink { name, crc })
}

/// The build ID, where the file states one of at least one byte.
fn build_id(file: &object::File<'_>) -> Option<String> {
    use fmt::Write as _;
    let id = file.build_id().ok()??;
    let mut spelled = String::new();
    for byte in id {
        let _ = write!(spelled, "{byte:02x}");
    }
    (!spelled.is_empty()).then_some(spelled)
}

/// Whether the file `bytes`, found under `name`, is `program`'s debug file, and what proves it.
/// Every statement that can be compared must agree. O(file) where the link names it, since the CRC
/// covers the whole file; O(sections log sections + shared section bytes) otherwise.
pub(crate) fn prove(
    program: &object::File<'_>,
    name: &str,
    bytes: &[u8],
) -> Result<CompanionProof, CompanionRefusal> {
    let file = object::File::parse(bytes).map_err(|e| CompanionRefusal::Unread(e.to_string()))?;
    let machine = |of: &object::File<'_>| {
        let shape = (of.format(), of.architecture());
        (shape, of.is_64(), of.endianness())
    };
    if machine(&file) != machine(program) {
        return Err(CompanionRefusal::Machine);
    }
    let mut proof = None;
    if let (Some(program), Some(file)) = (build_id(program), build_id(&file)) {
        if program != file {
            return Err(CompanionRefusal::BuildId { program, file });
        }
        proof = Some(CompanionProof::BuildId);
    }
    // The CRC is of the file the link names; a twin found under another name is not spoken of.
    if let Some(Ok(link)) = wanted(program).and_then(|wanted| wanted.link)
        && link.name == name
    {
        let (stated, found) = (link.crc, crc32fast::hash(bytes));
        if stated != found {
            return Err(CompanionRefusal::DebugLink {
                stated,
                found,
                despite: proof,
            });
        }
        proof = proof.or(Some(CompanionProof::DebugLink));
    }
    let same = same_sections(program, &file, proof)?;
    proof
        .or(same.then_some(CompanionProof::SameBytes))
        .ok_or(CompanionRefusal::NameOnly)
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
        prove(&program, name, file)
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
        assert_eq!(of(thumb), None, "an object file");
    }

    #[test]
    fn a_link_that_is_no_file_name_names_nothing() {
        for name in ["", ".", "..", "/etc/passwd", "../x.debug", "a/b"] {
            assert!(debug_link(name.as_bytes(), 0).is_err(), "{name}");
        }
        assert!(debug_link(b"\xff", 0).is_err());
        assert_eq!(debug_link(b"..x", 7).map(|link| link.crc), Ok(7));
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
            let _ = crate::Image::held(crate::held::Held::Owned(STRIPPED.to_vec()), Some(&damaged));
        }
    }
}
