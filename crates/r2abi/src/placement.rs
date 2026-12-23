//! A container's statements placed at another load address, as a loader slides an image: an
//! address moves iff it names a place in the image (doc/adr-radare2-host.md, "Placement").

use std::collections::BTreeMap;
use std::fmt;

use crate::declarations::Declarations;
use crate::statement::{
    Container, Encoding, Entry, ImportStub, Languages, LoadBase, LoaderWrite, Relocation,
    RelocationSymbol, Section, Segment, StatedAt, Symbol, SymbolKind, WriteKind,
};

/// Why a container cannot be placed where it was asked to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unplaceable {
    /// The header states the image runs only at its link address (ELF `ET_EXEC`).
    Linked { link: u64 },
    /// The header states no other address it may run at: a relocatable object, a text-relocated
    /// `ET_EXEC`, and Mach-O and PE, whose placement no reader states yet.
    Unstated,
    /// A loader moves an image by whole pages, which an `adrp` reads its own address in.
    Unaligned,
    /// A segment would run outside the machine's address space, or end past 2^64.
    Overflows { bits: u32 },
    /// The machine states no address width between 1 and 64 bits.
    Unsized { bits: u32 },
    /// The loader writes the code at `place` with a value the container does not state, so its
    /// file bytes hold only the link address's.
    UnstatedCode { place: u64 },
}

impl fmt::Display for Unplaceable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Linked { link } => write!(
                f,
                "its header states it runs only where it is linked, at {link:#x}"
            ),
            Self::Unstated => f.write_str("its header states no other address it may run at"),
            Self::Unaligned => f.write_str("a loader moves an image by whole pages"),
            Self::Overflows { bits } => {
                write!(
                    f,
                    "a segment would run outside the {bits}-bit address space"
                )
            }
            Self::Unsized { bits } => write!(f, "its machine states a {bits}-bit address space"),
            Self::UnstatedCode { place } => write!(
                f,
                "the loader writes the code at {place:#x} with a value the container does not state"
            ),
        }
    }
}

/// The page every supported loader slides an image by a multiple of.
const PAGE: i128 = 0x1000;

impl Container {
    /// What the container states once its loader maps the first file byte at `base`: itself where
    /// `base` is its own. `O(S log S + W + R + E + F + D log D)` over its records, once per load.
    pub fn placed(self, base: u64) -> Result<Self, Unplaceable> {
        match self.placement(base)? {
            Some(placement) => Ok(placement.container(self)),
            None => Ok(self),
        }
    }

    /// How the loader moves this image's addresses to map its first file byte at `base`; `None`
    /// at its own base. `O(S + W log S)`.
    pub fn placement(&self, base: u64) -> Result<Option<Placement>, Unplaceable> {
        let delta = i128::from(base) - i128::from(self.base_address);
        if delta == 0 {
            return Ok(None);
        }
        match self.posture.load {
            LoadBase::Slid => {}
            LoadBase::Linked => {
                return Err(Unplaceable::Linked {
                    link: self.base_address,
                });
            }
            LoadBase::Unstated => return Err(Unplaceable::Unstated),
        }
        if delta % PAGE != 0 {
            return Err(Unplaceable::Unaligned);
        }
        let bits = self.arch.bits;
        let top = (1..=64)
            .contains(&bits)
            .then(|| 1i128 << bits)
            .ok_or(Unplaceable::Unsized { bits })?;
        // A segment may end at 2^bits, but its end must stay a `u64`.
        let end = top.min(i128::from(u64::MAX));
        let fits = |segment: &Segment| {
            let start = i128::from(segment.vaddr) + delta;
            start >= 0 && start + i128::from(segment.vsize) <= end
        };
        if !self.segments.iter().all(fits) {
            return Err(Unplaceable::Overflows { bits });
        }
        // The words whose file bytes the code view keeps (`r2engine::stated::code`).
        let unstated_code = self.loader_writes.iter().find(|write| {
            write.encoding == Encoding::Word
                && matches!(
                    write.kind,
                    WriteKind::Unknown | WriteKind::Reserved | WriteKind::Copy { .. }
                )
                && (self.segment_at(write.place)).is_some_and(|segment| segment.permissions.execute)
        });
        if let Some(write) = unstated_code {
            return Err(Unplaceable::UnstatedCode { place: write.place });
        }
        let mapped = self.segments.iter().filter(|s| s.permissions.mapped());
        let span = mapped.fold(None, |span: Option<(u64, u64)>, segment| {
            let (start, end) = segment.range();
            Some(span.map_or((start, end), |(lo, hi)| (lo.min(start), hi.max(end))))
        });
        let mask = u64::MAX >> (64 - bits);
        Ok(Some(Placement {
            delta: delta as u64,
            mask,
            span: span.unwrap_or((1, 0)),
        }))
    }
}

/// One placement's arithmetic: a shift modulo the address space, and which values are the image's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placement {
    /// The bias modulo 2^64; every shift is masked to the machine's width.
    delta: u64,
    mask: u64,
    /// The lowest mapped address and the end of the highest, inclusive of that end.
    span: (u64, u64),
}

impl Placement {
    /// A place in the image.
    pub const fn at(&self, address: u64) -> u64 {
        address.wrapping_add(self.delta) & self.mask
    }

    /// A value the container states, moved where it names a place in the image; 0 never does.
    const fn value(&self, value: u64) -> u64 {
        match value != 0 && self.span.0 <= value && value <= self.span.1 {
            true => self.at(value),
            false => value,
        }
    }

    /// Every statement of `container`, placed.
    pub fn container(&self, container: Container) -> Container {
        let Container {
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
            unread_loader_tables,
            entries,
            sealed,
            loader_tables,
            security_cookie,
            posture,
            libraries,
            version_needs,
            declarations,
            platform,
            unwind,
            languages,
        } = container;
        let loaded: BTreeMap<usize, bool> = (sections.iter())
            .map(|section| (section.index, section.loaded))
            .collect();
        let mut loader_writes: Vec<_> = (loader_writes.into_iter())
            .map(|write| self.write(write))
            .collect();
        loader_writes.sort_by_key(|write| write.place);
        Container {
            format,
            arch,
            base_address: self.at(base_address),
            relocatable,
            segments: segments.into_iter().map(|s| self.segment(s)).collect(),
            sections: sections.into_iter().map(|s| self.section(s)).collect(),
            symbols: (symbols.into_iter())
                .map(|symbol| self.symbol(symbol, &loaded))
                .collect(),
            relocations: (relocations.into_iter())
                .map(|relocation| self.relocation(relocation))
                .collect(),
            import_stubs: (import_stubs.into_iter())
                .map(|stub| self.stub(stub))
                .collect(),
            loader_writes,
            unread_loader_tables,
            entries: entries.into_iter().map(|entry| self.entry(entry)).collect(),
            sealed: (sealed.into_iter())
                .map(|range| self.at(range.start)..self.at(range.end))
                .collect(),
            loader_tables: (loader_tables.into_iter())
                .map(|range| self.at(range.start)..self.at(range.end))
                .collect(),
            security_cookie: security_cookie.map(|cookie| self.at(cookie)),
            posture,
            libraries,
            version_needs,
            declarations: self.declarations(declarations),
            platform,
            unwind: unwind.moved(|address| self.at(address)),
            languages: self.languages(languages),
        }
    }

    fn segment(&self, segment: Segment) -> Segment {
        let Segment {
            vaddr,
            vsize,
            file_offset,
            file_size,
            permissions,
            name,
        } = segment;
        Segment {
            vaddr: self.at(vaddr),
            vsize,
            file_offset,
            file_size,
            permissions,
            name,
        }
    }

    /// A section the loader does not map is at no address, so it stays where it is reported.
    fn section(&self, section: Section) -> Section {
        let Section {
            index,
            name,
            segment,
            permissions,
            stated,
            vaddr,
            vsize,
            file_offset,
            file_size,
            align,
            role,
            loaded,
        } = section;
        Section {
            index,
            name,
            segment,
            permissions,
            stated,
            vaddr: if loaded { self.at(vaddr) } else { vaddr },
            vsize,
            file_offset,
            file_size,
            align,
            role,
            loaded,
        }
    }

    /// In a stated section where that section is loaded; with no section, or an index the image
    /// states no section for (an unsectioned dynamic table), where the value is the image's.
    fn symbol(&self, symbol: Symbol, loaded: &BTreeMap<usize, bool>) -> Symbol {
        let Symbol {
            name,
            vaddr,
            size,
            kind,
            defined,
            import,
            thumb,
            binding,
            visibility,
            section,
            origin,
            library,
            version,
        } = symbol;
        let vaddr = match (kind, section) {
            (SymbolKind::Tls | SymbolKind::File, _) => vaddr,
            (_, Some(index)) => match loaded.get(&index) {
                Some(true) => self.at(vaddr),
                Some(false) => vaddr,
                None if defined => self.value(vaddr),
                None => vaddr,
            },
            (_, None) if defined || import => self.value(vaddr),
            (_, None) => vaddr,
        };
        Symbol {
            name,
            vaddr,
            size,
            kind,
            defined,
            import,
            thumb,
            binding,
            visibility,
            section,
            origin,
            library,
            version,
        }
    }

    /// The record's place and its symbol's definition move; its addend stays the file's (link).
    fn relocation(&self, relocation: Relocation) -> Relocation {
        let Relocation {
            vaddr,
            record,
            ntype,
            width,
            addend,
            addend_at,
            symbol,
            applies,
            encoding,
        } = relocation;
        let symbol = symbol.map(|symbol| {
            let RelocationSymbol {
                name,
                defined,
                size,
                binding,
                visibility,
            } = *symbol;
            Box::new(RelocationSymbol {
                name,
                defined: defined.map(|defined| self.value(defined)),
                size,
                binding,
                visibility,
            })
        });
        Relocation {
            vaddr: self.at(vaddr),
            record,
            ntype,
            width,
            addend,
            addend_at: addend_at.map(|stated| self.stated(stated)),
            symbol,
            applies,
            encoding,
        }
    }

    fn stated(&self, stated: StatedAt) -> StatedAt {
        let StatedAt { offset, vaddr } = stated;
        StatedAt {
            offset,
            vaddr: vaddr.map(|vaddr| self.at(vaddr)),
        }
    }

    fn stub(&self, stub: ImportStub) -> ImportStub {
        let ImportStub {
            vaddr,
            size,
            symbol,
        } = stub;
        ImportStub {
            vaddr: self.at(vaddr),
            size,
            symbol,
        }
    }

    /// A relative or resolver word is the base plus its addend; an absolute or preemptible value
    /// moves where it lies in the mapped span, as nothing states it a constant; the rest stay.
    fn write(&self, write: LoaderWrite) -> LoaderWrite {
        let LoaderWrite {
            place,
            width,
            kind,
            encoding,
        } = write;
        let kind = match kind {
            WriteKind::Relative(value) => WriteKind::Relative(self.at(value)),
            WriteKind::Resolver(value) => WriteKind::Resolver(self.at(value)),
            WriteKind::Absolute(value) => WriteKind::Absolute(self.value(value)),
            WriteKind::Preemptible { symbol, default } => WriteKind::Preemptible {
                symbol,
                default: self.value(default),
            },
            kind @ (WriteKind::Import { .. }
            | WriteKind::NotAnAddress
            | WriteKind::Reserved
            | WriteKind::Copy { .. }
            | WriteKind::Unknown) => kind,
        };
        LoaderWrite {
            place: self.at(place),
            width,
            kind,
            encoding,
        }
    }

    /// An entry the header states, moved with its stated place.
    pub fn entry(&self, entry: Entry) -> Entry {
        let Entry {
            vaddr,
            kind,
            thumb,
            stated_at,
        } = entry;
        Entry {
            vaddr: self.at(vaddr),
            kind,
            thumb,
            stated_at: stated_at.map(|stated| self.stated(stated)),
        }
    }

    fn declarations(&self, declarations: Declarations) -> Declarations {
        declarations.moved(|address| self.at(address))
    }

    fn languages(&self, languages: Languages) -> Languages {
        let Languages {
            program,
            ranges,
            go_versions,
            go_assembly,
        } = languages;
        let mut ranges: Vec<_> = (ranges.into_iter())
            .map(|(range, language)| (self.at(range.start)..self.at(range.end), language))
            .collect();
        ranges.sort_by_key(|(range, _)| range.start);
        Languages {
            program,
            ranges,
            go_versions,
            go_assembly: go_assembly
                .map(|entries| entries.into_iter().map(|e| self.at(e)).collect()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statement::{Arch, Permissions, Posture};

    const BIAS: u64 = 0x1000_0000;

    fn slid(bits: u32) -> Container {
        let segment = |vaddr, execute: bool| Segment {
            vaddr,
            vsize: 0x1000,
            file_offset: vaddr,
            file_size: 0x1000,
            permissions: Permissions {
                read: true,
                write: !execute,
                execute,
            },
            name: None,
        };
        let write = |place, kind| LoaderWrite {
            place,
            width: 8,
            kind,
            encoding: Encoding::Word,
        };
        let section = |index, vaddr, loaded| Section {
            index,
            vaddr,
            vsize: 0x10,
            loaded,
            ..Section::default()
        };
        let symbol = |vaddr, kind, section: Option<usize>, defined, import| Symbol {
            vaddr,
            kind,
            section,
            defined,
            import,
            ..Symbol::default()
        };
        Container {
            arch: Arch {
                bits,
                ..Arch::default()
            },
            posture: Posture {
                load: LoadBase::Slid,
                ..Posture::default()
            },
            segments: vec![segment(0, true), segment(0x1000, false)],
            sections: vec![section(1, 0x100, true), section(2, 0, false)],
            symbols: vec![
                symbol(0x100, SymbolKind::Function, Some(1), true, false),
                symbol(0, SymbolKind::Section, Some(2), true, false),
                symbol(0x10, SymbolKind::Tls, Some(1), false, false),
                symbol(0, SymbolKind::Function, None, false, true),
                symbol(0x180, SymbolKind::Function, None, false, true),
                symbol(0x1800, SymbolKind::Other, None, false, false),
                symbol(0x110, SymbolKind::Function, Some(7), true, false),
                symbol(0x9000, SymbolKind::Data, Some(7), true, false),
            ],
            loader_writes: vec![
                write(0x1000, WriteKind::Relative(0x5000)),
                write(0x1008, WriteKind::Absolute(0x1100)),
                write(0x1010, WriteKind::Absolute(0)),
                write(0x1018, WriteKind::Absolute(0x9000)),
                write(
                    0x1020,
                    WriteKind::Import {
                        symbol: "puts".into(),
                        library: None,
                    },
                ),
            ],
            loader_tables: vec![0..0x40, 0x1000..0x1100],
            unread_loader_tables: vec!["DT_RELA"],
            languages: Languages {
                program: crate::statement::SourceLanguage::Go,
                go_versions: Some(crate::statement::GoVersions::exactly((1, 21))),
                ..Languages::default()
            },
            ..Container::default()
        }
    }

    /// What the loader maps where: places and image values move, constants, 0, a thread offset
    /// and an unloaded section stay.
    #[test]
    fn a_slid_image_moves_its_places_and_its_own_values_only() {
        let placed = slid(64).placed(BIAS).expect("a slid image");
        assert_eq!(placed.base_address, BIAS);
        let segments: Vec<_> = placed.segments.iter().map(|s| s.vaddr).collect();
        assert_eq!(segments, [BIAS, BIAS + 0x1000]);
        let sections: Vec<_> = placed.sections.iter().map(|s| s.vaddr).collect();
        assert_eq!(sections, [BIAS + 0x100, 0]);
        let tables = [BIAS..BIAS + 0x40, BIAS + 0x1000..BIAS + 0x1100];
        assert_eq!(placed.loader_tables, tables);
        // What the container states it could not read, and the Go releases, are not places.
        assert_eq!(placed.unread_loader_tables, ["DT_RELA"]);
        let go_1_21 = Some(crate::statement::GoVersions::exactly((1, 21)));
        assert_eq!(placed.languages.go_versions, go_1_21);
        let symbols: Vec<_> = placed.symbols.iter().map(|s| s.vaddr).collect();
        let unlisted = [BIAS + 0x110, 0x9000];
        assert_eq!(
            symbols,
            [
                [BIAS + 0x100, 0, 0x10, 0, BIAS + 0x180, 0x1800].as_slice(),
                &unlisted
            ]
            .concat()
        );
        let writes: Vec<_> = (placed.loader_writes.iter())
            .map(|w| (w.place, w.kind.clone()))
            .collect();
        let import = WriteKind::Import {
            symbol: "puts".into(),
            library: None,
        };
        assert_eq!(
            writes,
            [
                (BIAS + 0x1000, WriteKind::Relative(BIAS + 0x5000)),
                (BIAS + 0x1008, WriteKind::Absolute(BIAS + 0x1100)),
                (BIAS + 0x1010, WriteKind::Absolute(0)),
                (BIAS + 0x1018, WriteKind::Absolute(0x9000)),
                (BIAS + 0x1020, import),
            ]
        );
        assert_eq!(
            slid(64).placed(0).expect("its own base").segments,
            slid(64).segments
        );
    }

    #[test]
    fn a_placement_the_container_does_not_state_is_refused() {
        let with = |load| Container {
            posture: Posture {
                load,
                ..Posture::default()
            },
            base_address: 0x40_0000,
            ..slid(64)
        };
        assert_eq!(
            with(LoadBase::Linked).placed(BIAS).map(|_| ()),
            Err(Unplaceable::Linked { link: 0x40_0000 })
        );
        assert_eq!(
            with(LoadBase::Unstated).placed(BIAS).map(|_| ()),
            Err(Unplaceable::Unstated)
        );
        assert_eq!(
            slid(64).placed(0x800).map(|_| ()),
            Err(Unplaceable::Unaligned)
        );
        // A 32-bit image whose last segment ends at 4 GiB fits; one page more does not.
        assert!(slid(32).placed(0xffff_e000).is_ok());
        let top = slid(32).placed(0xffff_f000).map(|_| ());
        assert_eq!(top, Err(Unplaceable::Overflows { bits: 32 }));
        let top = slid(64).placed(0u64.wrapping_sub(0x2000)).map(|_| ());
        assert_eq!(top, Err(Unplaceable::Overflows { bits: 64 }));
        let width = slid(0).placed(BIAS).map(|_| ());
        assert_eq!(width, Err(Unplaceable::Unsized { bits: 0 }));
        for kind in [
            WriteKind::Unknown,
            WriteKind::Reserved,
            WriteKind::Copy { symbol: None },
        ] {
            let mut code = slid(64);
            code.loader_writes.insert(
                0,
                LoaderWrite {
                    place: 0x10,
                    width: 8,
                    kind,
                    encoding: Encoding::Word,
                },
            );
            assert_eq!(
                code.placed(BIAS).map(|_| ()),
                Err(Unplaceable::UnstatedCode { place: 0x10 })
            );
        }
    }
}
