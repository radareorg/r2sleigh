//! What each section holds, as the container states it.
//!
//! From the section's own type and flags, and from the program headers that
//! locate the loader's and the unwinder's tables; never from a name, with the
//! one exception Mach-O itself makes: its runtime finds the unwind tables by
//! segment and section name, so that name is the format's statement of them.

use object::read::{Object, ObjectSection, ObjectSegment};
use object::{SectionKind, elf, macho};

use r2abi::statement::SectionRole;

use crate::unwind::Header;

/// The program headers and segments a section's role is read against.
pub(crate) struct Located<'data> {
    /// `PT_INTERP`: the interpreter's path, which is the loader's.
    interpreter: Vec<(u64, u64)>,
    /// `PT_GNU_EH_FRAME`, the last one's bytes, and the address its `eh_frame_ptr` names.
    unwind: Vec<(u64, u64)>,
    header: Option<Header<'data>>,
    eh_frame: Option<u64>,
    /// Each Mach-O segment by name: whether the program may write it once dyld is done.
    writable: Vec<(Vec<u8>, bool)>,
}

impl<'data> Located<'data> {
    pub(crate) fn of(file: &object::File<'data>) -> Self {
        let mut located = Self {
            interpreter: Vec::new(),
            unwind: Vec::new(),
            header: None,
            eh_frame: None,
            writable: Vec::new(),
        };
        match file {
            object::File::Elf32(elf) => located.elf(elf),
            object::File::Elf64(elf) => located.elf(elf),
            _ => {}
        }
        for segment in file.segments() {
            if let object::SegmentFlags::MachO {
                flags, initprot, ..
            } = segment.flags()
            {
                let name = segment.name_bytes().ok().flatten().unwrap_or_default();
                let writable =
                    initprot.contains(macho::VM_PROT_WRITE) && !flags.contains(macho::SG_READ_ONLY);
                located.writable.push((name.to_vec(), writable));
            }
        }
        located
    }

    /// `.eh_frame_hdr` where `PT_GNU_EH_FRAME` maps it.
    pub(crate) fn header(&self) -> Option<Header<'data>> {
        self.header
    }

    fn elf<E: object::read::elf::FileHeader, R: object::ReadRef<'data>>(
        &mut self,
        file: &object::read::elf::ElfFile<'data, E, R>,
    ) {
        use object::read::elf::ProgramHeader as _;
        let endian = file.endian();
        for header in file.elf_program_headers() {
            let range: (u64, u64) = (header.p_vaddr(endian).into(), header.p_memsz(endian).into());
            match header.p_type(endian) {
                elf::PT_INTERP => self.interpreter.push(range),
                elf::PT_GNU_EH_FRAME => {
                    self.unwind.push(range);
                    let bytes = header.data(endian, file.data()).unwrap_or_default();
                    let located = Header {
                        address: range.0,
                        bytes,
                    };
                    self.header = Some(located);
                    self.eh_frame = located.eh_frame(file.is_little_endian(), file.is_64());
                }
                _ => {}
            }
        }
    }

    /// What one section holds.
    pub(crate) fn role(&self, section: &object::read::Section<'_, '_>, code: bool) -> SectionRole {
        if code {
            return SectionRole::Code;
        }
        let start = section.address();
        let end = start.saturating_add(section.size());
        let within = |ranges: &[(u64, u64)]| {
            ranges.iter().any(|(at, size)| {
                start >= *at && end <= at.saturating_add(*size) && section.size() > 0
            })
        };
        match section.flags() {
            object::SectionFlags::Elf { sh_type, .. } => {
                let unwind =
                    within(&self.unwind) || self.eh_frame.is_some_and(|at| at >= start && at < end);
                match section.kind() {
                    SectionKind::UninitializedData => SectionRole::ZeroFill,
                    SectionKind::Note | SectionKind::Metadata => SectionRole::LoaderMetadata,
                    SectionKind::Unknown => elf_kind(sh_type),
                    SectionKind::ReadOnlyString => SectionRole::Strings,
                    SectionKind::Data => SectionRole::Data,
                    SectionKind::ReadOnlyData if within(&self.interpreter) => {
                        SectionRole::LoaderMetadata
                    }
                    SectionKind::ReadOnlyData if unwind => SectionRole::Unwind,
                    SectionKind::ReadOnlyData => SectionRole::ReadOnlyData,
                    _ => SectionRole::Other,
                }
            }
            object::SectionFlags::MachO { flags, .. } => {
                let segment = section
                    .segment_name_bytes()
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let name = section.name_bytes().unwrap_or_default();
                match flags.typ() {
                    macho::S_ZEROFILL | macho::S_GB_ZEROFILL => SectionRole::ZeroFill,
                    macho::S_CSTRING_LITERALS => SectionRole::Strings,
                    macho::S_THREAD_LOCAL_REGULAR
                    | macho::S_THREAD_LOCAL_ZEROFILL
                    | macho::S_THREAD_LOCAL_VARIABLES
                    | macho::S_THREAD_LOCAL_VARIABLE_POINTERS
                    | macho::S_THREAD_LOCAL_INIT_FUNCTION_POINTERS => SectionRole::Other,
                    // libunwind and dyld find these by segment and section name.
                    _ if segment == b"__TEXT"
                        && matches!(name, b"__eh_frame" | b"__unwind_info") =>
                    {
                        SectionRole::Unwind
                    }
                    _ => {
                        let writable = self
                            .writable
                            .iter()
                            .find(|(named, _)| named.as_slice() == segment)
                            .is_some_and(|(_, writable)| *writable);
                        match writable {
                            true => SectionRole::Data,
                            false => SectionRole::ReadOnlyData,
                        }
                    }
                }
            }
            object::SectionFlags::Coff { characteristics } => {
                use object::pe;
                if characteristics.contains(pe::IMAGE_SCN_CNT_UNINITIALIZED_DATA) {
                    SectionRole::ZeroFill
                } else if characteristics.contains(pe::IMAGE_SCN_MEM_WRITE) {
                    SectionRole::Data
                } else {
                    SectionRole::ReadOnlyData
                }
            }
            _ => match section.kind() {
                SectionKind::UninitializedData => SectionRole::ZeroFill,
                SectionKind::ReadOnlyString => SectionRole::Strings,
                SectionKind::Data => SectionRole::Data,
                SectionKind::ReadOnlyData => SectionRole::ReadOnlyData,
                _ => SectionRole::Other,
            },
        }
    }
}

/// What an ELF section type the `object` crate leaves unnamed holds.
fn elf_kind(kind: elf::SectionType) -> SectionRole {
    const SHT_GNU_ATTRIBUTES: elf::SectionType = elf::SectionType(0x6fff_fff5);
    const SHT_GNU_HASH: elf::SectionType = elf::SectionType(0x6fff_fff6);
    const SHT_GNU_LIBLIST: elf::SectionType = elf::SectionType(0x6fff_fff7);
    const SHT_GNU_VERDEF: elf::SectionType = elf::SectionType(0x6fff_fffd);
    const SHT_GNU_VERNEED: elf::SectionType = elf::SectionType(0x6fff_fffe);
    const SHT_GNU_VERSYM: elf::SectionType = elf::SectionType(0x6fff_ffff);
    const SHT_ANDROID_REL: elf::SectionType = elf::SectionType(0x6000_0001);
    const SHT_ANDROID_RELA: elf::SectionType = elf::SectionType(0x6000_0002);
    const SHT_ANDROID_RELR: elf::SectionType = elf::SectionType(0x6fff_ff00);
    match kind {
        // Pointers to functions the loader or start-up calls: the program's data, which the loader writes.
        elf::SHT_INIT_ARRAY | elf::SHT_FINI_ARRAY | elf::SHT_PREINIT_ARRAY => SectionRole::Data,
        SHT_GNU_ATTRIBUTES | SHT_GNU_HASH | SHT_GNU_LIBLIST | SHT_GNU_VERDEF | SHT_GNU_VERNEED
        | SHT_GNU_VERSYM | SHT_ANDROID_REL | SHT_ANDROID_RELA | SHT_ANDROID_RELR => {
            SectionRole::LoaderMetadata
        }
        _ => SectionRole::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_eh_frame_ptr_is_read_relative_to_its_own_field() {
        // version 1, pcrel|sdata4, then -0x10 from the field at 0x2004; no table.
        let bytes = [1, 0x1b, 0xff, 0xff, 0xf0, 0xff, 0xff, 0xff];
        let header = Header {
            address: 0x2000,
            bytes: &bytes,
        };
        assert_eq!(header.eh_frame(true, true), Some(0x1ff4));
    }
}
