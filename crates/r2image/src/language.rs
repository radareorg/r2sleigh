//! Each function's source language as the container states it (doc/adr-language-profile.md, LP0):
//! compile units, then a mangling only toward a language the container states apart from names.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::ops::Range;

use object::{Object as _, ObjectSection as _};
use r2abi::statement::{Binding, GoVersions, Languages, SourceLanguage, Symbol, SymbolKind};

type Slice<'a> = gimli::EndianSlice<'a, gimli::RunTimeEndian>;

/// Every language the container states, by range, and the program's.
pub(crate) fn read(file: &object::File<'_>, symbols: &[Symbol]) -> Languages {
    // Mach-O and 32-bit PE (cdecl) decorate every name they define with one leading underscore.
    let decorated = file.format() == object::BinaryFormat::MachO
        || file.format() == object::BinaryFormat::Pe && !file.is_64();
    let units = compile_units(file);
    let buildinfo = go_buildinfo(file);
    let built =
        buildinfo.and_then(|info| buildinfo_version(info, &|at, len| read_at(file, at, len)));
    let little = file.endianness() == object::Endianness::Little;
    let pclntab = go_pclntab(file, symbols);
    let laid_out = pclntab.and_then(|(_, table)| pclntab_versions(table, little));
    let go_versions = abi_versions(built, laid_out);
    // A pclntab is Go's only where its header is one `debug/gosym` reads.
    let go_assembly = (laid_out.and(pclntab)).and_then(|(at, table)| go_assembly(file, at, table));
    // Build information or a pclntab found where Go's own readers look states Go, named or not,
    // whether or not its version parses.
    let go_found = buildinfo.is_some() || laid_out.is_some();
    let stated = Stated::read(file, symbols, &units, go_found);
    let mangled = mangled(symbols, decorated, &|language| stated.states(language));
    let program = stated.program();
    Languages {
        program,
        ranges: disjoint(units, mangled),
        go_versions,
        go_assembly,
    }
}

/// `funcFlag_ASM`: the function was written in assembly (Go's `internal/abi.FuncFlagAsm`).
const FUNC_FLAG_ASM: u8 = 1 << 2;

/// Go's pclntab, from its section or `runtime.pclntab`, and the address it is at.
fn go_pclntab<'d>(file: &object::File<'d>, symbols: &[Symbol]) -> Option<(u64, &'d [u8])> {
    let named = ["__gopclntab", ".gopclntab"].iter().find_map(|name| {
        let section = file.section_by_name(name)?;
        Some((section.address(), section.data().ok()?))
    });
    named.or_else(|| {
        let symbol = symbols
            .iter()
            .find(|symbol| symbol.defined && &*symbol.name == "runtime.pclntab")?;
        let table = read_at(file, symbol.vaddr, usize::try_from(symbol.size).ok()?)?;
        Some((symbol.vaddr, table))
    })
}

/// The releases that wrote a pclntab of this magic (Go's `debug/gosym`, `go12magic` to
/// `go120magic`); a later layout gets a new magic, so only the newest is open above.
fn pclntab_versions(table: &[u8], little: bool) -> Option<GoVersions> {
    let span = |from, through| GoVersions { from, through };
    // The header `debug/gosym` checks: two zero bytes, the pc quantum and the pointer size.
    let [_, _, _, _, 0, 0, quantum, pointer, ..] = *table else {
        return None;
    };
    if !matches!(quantum, 1 | 2 | 4) || !matches!(pointer, 4 | 8) {
        return None;
    }
    Some(match read_word(table.get(..4)?, little) {
        0xffff_fffb => span((1, 2), Some((1, 15))),
        0xffff_fffa => span((1, 16), Some((1, 17))),
        0xffff_fff0 => span((1, 18), Some((1, 19))),
        0xffff_fff1 => span((1, 20), None),
        _ => return None,
    })
}

/// The assembly functions the pclntab at `at` states.
fn go_assembly(file: &object::File<'_>, at: u64, table: &[u8]) -> Option<BTreeSet<u64>> {
    let little = file.endianness() == object::Endianness::Little;
    pclntab_assembly(table, little, |module| {
        file.sections()
            .filter(|section| section.kind() == object::SectionKind::Data)
            .find_map(|section| module_text(section.data().ok()?, little, at, module))
    })
}

/// What finds a pclntab's module record: its word size, function count and `functab` offset.
#[derive(Clone, Copy)]
struct Module {
    pointer: usize,
    functions: u64,
    table: u64,
}

/// `moduledata.text` from the record in `data` whose `pcHeader` is the pclntab at `pclntab` and
/// whose `ftab` slice is its `functab`, `functions + 1` entries long.
fn module_text(data: &[u8], little: bool, pclntab: u64, module: Module) -> Option<u64> {
    // `text` follows `pcHeader`, six slices of three words, `findfunctab`, `minpc` and `maxpc`.
    const FTAB: usize = 16;
    const TEXT: usize = 22;
    let pointer = module.pointer;
    let word = |at: usize| Some(read_word(data.get(at..at.checked_add(pointer)?)?, little));
    let ftab = pclntab.checked_add(module.table)?;
    let record = (0..data.len()).step_by(pointer).find(|at| {
        word(*at) == Some(pclntab)
            && word(at + FTAB * pointer) == Some(ftab)
            && word(at + (FTAB + 1) * pointer) == module.functions.checked_add(1)
    })?;
    word(record + TEXT * pointer)
}

/// The entries `funcFlag_ASM` marks in a pclntab of Go 1.18's or Go 1.20's layout (the only ones
/// that state it); `None` for any other layout, or one that does not fit its bytes. Entries count
/// from `textStart`, or where Go no longer stores it (Go 1.27 writes 0), from the module's `text`.
fn pclntab_assembly(
    data: &[u8],
    little: bool,
    module_text: impl FnOnce(Module) -> Option<u64>,
) -> Option<BTreeSet<u64>> {
    let word = |at: usize, size: usize| {
        let bytes = data.get(at..at.checked_add(size)?)?;
        Some(read_word(bytes, little))
    };
    // `_func.flag`'s offset: Go 1.20 added `startLine` before it.
    let flag_at = match word(0, 4)? {
        0xffff_fff0 => 37,
        0xffff_fff1 => 41,
        _ => return None,
    };
    let pointer = usize::from(*data.get(7)?);
    if pointer != 4 && pointer != 8 {
        return None;
    }
    let functions = usize::try_from(word(8, pointer)?).ok()?;
    let table = usize::try_from(word(8 + 7 * pointer, pointer)?).ok()?;
    // `functab`: one `(entryoff, funcoff)` pair per function, so a count past the bytes is a lie.
    if functions.checked_mul(8)? > data.len().checked_sub(table)? {
        return None;
    }
    let text = match word(8 + 2 * pointer, pointer)? {
        0 => module_text(Module {
            pointer,
            functions: u64::try_from(functions).ok()?,
            table: u64::try_from(table).ok()?,
        })?,
        text => text,
    };
    let mut assembly = BTreeSet::new();
    for index in 0..functions {
        let pair = table + index * 8;
        let (entry, function) = (word(pair, 4)?, word(pair + 4, 4)?);
        let flag = table
            .checked_add(usize::try_from(function).ok()?)?
            .checked_add(flag_at)?;
        if data.get(flag)? & FUNC_FLAG_ASM != 0 {
            assembly.insert(text.checked_add(entry)?);
        }
    }
    Some(assembly)
}

/// The build information blob, headed by its magic. ELF and Mach-O name its section; a PE holds
/// it in `.data` at a 16-byte boundary, where Go's own `debug/buildinfo` looks.
fn go_buildinfo<'d>(file: &'d object::File<'_>) -> Option<&'d [u8]> {
    const MAGIC: &[u8] = b"\xff Go buildinf:";
    let named = ["__go_buildinfo", ".go.buildinfo"]
        .iter()
        .find_map(|name| file.section_by_name(name)?.data().ok());
    let info = named.or_else(|| {
        let data = file.section_by_name(".data")?.data().ok()?;
        let at = (0..data.len())
            .step_by(16)
            .find(|at| data[*at..].starts_with(MAGIC))?;
        Some(&data[at..])
    })?;
    info.starts_with(MAGIC).then_some(info)
}

/// What build information says of the toolchain's ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Built {
    /// The releases the version admits.
    Release(GoVersions),
    /// A `GOEXPERIMENT` that sets a register-ABI experiment, or a version too long to read: the
    /// release does not decide the ABI (`cmd/link` appends ` X:` and the experiments it sets).
    AbiUndecided,
}

/// The releases whose ABI the container's evidence decides (D838): each source bounds them, and
/// where they contradict, or build information sets a register-ABI experiment, none decides.
fn abi_versions(built: Option<Built>, laid_out: Option<GoVersions>) -> Option<GoVersions> {
    match (built, laid_out) {
        (Some(Built::AbiUndecided), _) => None,
        (Some(Built::Release(built)), Some(laid_out)) => built.meet(laid_out),
        (Some(Built::Release(one)), None) => Some(one),
        (None, laid_out) => laid_out,
    }
}

/// The longest `runtime.buildVersion` read through memory; a longer one is `AbiUndecided`.
const VERSION_BYTES: usize = 1024;

/// What a build information blob states, inline from Go 1.18 (flag 2), else through
/// `runtime.buildVersion`; a `devel goX.Y-…` toolchain precedes X.Y, so is at least X.(Y-1).
fn buildinfo_version<'m>(
    info: &[u8],
    read: &dyn Fn(u64, usize) -> Option<&'m [u8]>,
) -> Option<Built> {
    let header = info.get(..32)?;
    if !header.starts_with(b"\xff Go buildinf:") {
        return None;
    }
    let (word, flags) = (usize::from(header[14]), header[15]);
    if word != 4 && word != 8 {
        return None;
    }
    let little = flags & 1 == 0;
    let text: &[u8] = if flags & 2 != 0 {
        let (length, at) = uvarint(info.get(32..)?)?;
        let start = 32 + at;
        info.get(start..start.checked_add(usize::try_from(length).ok()?)?)?
    } else {
        let string = read(read_word(&header[16..16 + word], little), 2 * word)?;
        let (start, length) = (
            read_word(&string[..word], little),
            read_word(&string[word..], little),
        );
        let length = usize::try_from(length).ok()?;
        if length > VERSION_BYTES {
            return Some(Built::AbiUndecided);
        }
        read(start, length)?
    };
    let text = std::str::from_utf8(text).ok()?;
    let (text, experiments) = match text.split_once(" X:") {
        Some((text, experiments)) => (text, experiments),
        None => (text, ""),
    };
    let register_abi = |name: &str| {
        name.strip_prefix("no")
            .unwrap_or(name)
            .starts_with("regabi")
    };
    if experiments.split(',').any(register_abi) {
        return Some(Built::AbiUndecided);
    }
    let (devel, text) = match text.strip_prefix("devel ") {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let mut parts = text.strip_prefix("go")?.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?;
    let digits = minor
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(minor.len());
    let minor: u32 = minor[..digits].parse().ok()?;
    Some(Built::Release(match devel {
        false => GoVersions::exactly((major, minor)),
        true => GoVersions {
            from: (major, minor.checked_sub(1)?),
            through: None,
        },
    }))
}

/// A uvarint (Go's `encoding/binary`) and the bytes it took; `None` past ten bytes, the end, or
/// past 64 bits (a tenth byte above 1, as `binary.Uvarint` refuses).
fn uvarint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (index, &byte) in bytes.iter().take(10).enumerate() {
        if index == 9 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
    }
    None
}

/// A word of 4 or 8 bytes in the stated byte order.
fn read_word(bytes: &[u8], little: bool) -> u64 {
    let mut buffer = [0u8; 8];
    match little {
        true => {
            buffer[..bytes.len()].copy_from_slice(bytes);
            u64::from_le_bytes(buffer)
        }
        false => {
            buffer[8 - bytes.len()..].copy_from_slice(bytes);
            u64::from_be_bytes(buffer)
        }
    }
}

/// `len` file bytes at an address a section maps.
fn read_at<'d>(file: &object::File<'d>, vaddr: u64, len: usize) -> Option<&'d [u8]> {
    file.sections().find_map(|section| {
        let offset = usize::try_from(vaddr.checked_sub(section.address())?).ok()?;
        section.data().ok()?.get(offset..offset.checked_add(len)?)
    })
}

/// Each defined function's range in the language its mangling records, where the container states
/// that language: a C function may carry an Itanium spelling, and a name is no proof.
fn mangled(
    symbols: &[Symbol],
    decorated: bool,
    stated: &dyn Fn(SourceLanguage) -> bool,
) -> Vec<(Range<u64>, SourceLanguage)> {
    symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Function && symbol.defined && symbol.size > 0)
        .filter_map(|symbol| {
            let language =
                symbol_mangling(symbol, decorated).filter(|language| stated(*language))?;
            Some((
                symbol.vaddr..symbol.vaddr.saturating_add(symbol.size),
                language,
            ))
        })
        .collect()
}

/// The languages the container states apart from names: Go's tables, rustc's note, compile units,
/// Swift's and Objective-C's sections, a CLR header, a C++ runtime it links.
struct Stated {
    go: bool,
    rust: bool,
    swift: bool,
    objc: bool,
    cil: bool,
    cpp: bool,
    c: bool,
}

impl Stated {
    fn read(
        file: &object::File<'_>,
        symbols: &[Symbol],
        units: &[(Range<u64>, SourceLanguage)],
        go_found: bool,
    ) -> Self {
        let section = |name: &str| file.section_by_name(name).is_some();
        let unit = |language: SourceLanguage| units.iter().any(|(_, stated)| *stated == language);
        let named = |prefix: &str| {
            file.sections()
                .any(|section| section.name().is_ok_and(|name| name.starts_with(prefix)))
        };
        let libraries = libraries(file);
        let links = |stem: &str| libraries.iter().any(|library| library.contains(stem));
        // An import is a statement of what the program links against, unlike a name it defines;
        // libgcc's unwinder refers to some of the C++ ABI weakly in C programs too.
        let cpp_import = symbols.iter().any(|symbol| {
            symbol.import && symbol.binding != Binding::Weak && cpp_abi(&symbol.name)
        });
        Self {
            go: [
                "__gopclntab",
                ".gopclntab",
                "__go_buildinfo",
                ".go.buildinfo",
            ]
            .iter()
            .any(|name| section(name))
                || go_found
                || unit(SourceLanguage::Go),
            rust: file
                .section_by_name(".comment")
                .and_then(|section| section.data().ok())
                .is_some_and(|data| data.windows(5).any(|window| window == b"rustc"))
                || unit(SourceLanguage::Rust),
            swift: named("__swift5")
                || named("swift5_")
                || links("libswiftCore")
                || unit(SourceLanguage::Swift),
            // Classes, categories or protocols: Xcode leaves `__objc_imageinfo` in C programs too.
            objc: ["__objc_classlist", "__objc_catlist", "__objc_protolist"]
                .iter()
                .any(|name| named(name))
                || unit(SourceLanguage::ObjectiveC),
            cil: clr_header(file),
            cpp: cpp_import
                || libraries.iter().any(|library| cpp_runtime(library))
                || unit(SourceLanguage::Cpp),
            c: unit(SourceLanguage::C),
        }
    }

    fn states(&self, language: SourceLanguage) -> bool {
        match language {
            SourceLanguage::Go => self.go,
            SourceLanguage::Rust => self.rust,
            SourceLanguage::Swift => self.swift,
            SourceLanguage::ObjectiveC => self.objc,
            SourceLanguage::Cil => self.cil,
            SourceLanguage::Cpp => self.cpp,
            SourceLanguage::C => self.c,
            SourceLanguage::Unknown => false,
        }
    }

    /// The program's language as radare2 reads it: Go, then Rust, Swift, Objective-C, CIL, C++,
    /// then C where a compile unit states it, else unknown (I4, D837).
    fn program(&self) -> SourceLanguage {
        [
            SourceLanguage::Go,
            SourceLanguage::Rust,
            SourceLanguage::Swift,
            SourceLanguage::ObjectiveC,
            SourceLanguage::Cil,
            SourceLanguage::Cpp,
            SourceLanguage::C,
        ]
        .into_iter()
        .find(|language| self.states(*language))
        .unwrap_or(SourceLanguage::Unknown)
    }
}

/// Whether a name is the C++ ABI's own: exceptions, RTTI, pure virtuals and guards, not the
/// `__cxa_atexit` and `__cxa_finalize` every C runtime imports as well.
fn cpp_abi(name: &str) -> bool {
    // A static table spells an undefined symbol with its version: `__cxa_finalize@@GLIBC_2.2.5`.
    let name = name
        .split('@')
        .next()
        .unwrap_or(name)
        .trim_start_matches('_');
    name.starts_with("gxx_personality")
        || name.starts_with("cxa_")
            && !matches!(
                name,
                "cxa_atexit" | "cxa_finalize" | "cxa_thread_atexit_impl"
            )
}

/// Whether a PE states a CLR runtime header: its code is .NET's intermediate language.
fn clr_header(file: &object::File<'_>) -> bool {
    let directory = object::pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR;
    // `IMAGE_COR20_HEADER`'s 72 bytes inside a section: a folded header's stray words are not one.
    let base = file.relative_address_base();
    let stated = |entry: Option<&object::pe::ImageDataDirectory>| {
        entry.is_some_and(|entry| {
            let start = u64::from(entry.virtual_address.get(object::LittleEndian));
            let size = u64::from(entry.size.get(object::LittleEndian));
            size >= 72
                && file.sections().any(|section| {
                    let from = section.address().saturating_sub(base);
                    from <= start && start + size <= from + section.size()
                })
        })
    };
    match file {
        object::File::Pe32(pe) => stated(pe.data_directory(directory)),
        object::File::Pe64(pe) => stated(pe.data_directory(directory)),
        _ => false,
    }
}

/// Whether a library is a C++ runtime: GNU's, LLVM's, or Microsoft's.
fn cpp_runtime(library: &str) -> bool {
    let library = library.rsplit('/').next().unwrap_or(library);
    library.starts_with("libstdc++")
        || library.starts_with("libc++")
        || library.to_ascii_lowercase().starts_with("msvcp")
}

/// The libraries the program states it needs (ELF `DT_NEEDED`, PE imports, Mach-O dylibs), once
/// each in stated order, at most `LIBRARIES`.
pub(crate) fn libraries(file: &object::File<'_>) -> Vec<String> {
    let mut libraries = match file {
        object::File::Pe32(pe) => pe_needed(pe),
        object::File::Pe64(pe) => pe_needed(pe),
        object::File::MachO32(macho) => macho_needed(macho),
        object::File::MachO64(macho) => macho_needed(macho),
        _ => elf_needed(file),
    };
    let mut seen = rustc_hash::FxHashSet::default();
    libraries.retain(|library| seen.insert(library.clone()));
    libraries
}

/// More libraries than any program links: the reading stops there.
const LIBRARIES: usize = 4096;

fn pe_needed<Pe: object::read::pe::ImageNtHeaders>(
    pe: &object::read::pe::PeFile<'_, Pe>,
) -> Vec<String> {
    let Ok(Some(table)) = pe.import_table() else {
        return Vec::new();
    };
    let Ok(mut descriptors) = table.descriptors() else {
        return Vec::new();
    };
    let mut names = Vec::new();
    while let (true, Ok(Some(descriptor))) = (names.len() < LIBRARIES, descriptors.next()) {
        if let Ok(name) = table.name(descriptor.name.get(object::LittleEndian)) {
            names.push(String::from_utf8_lossy(name).into_owned());
        }
    }
    names
}

fn macho_needed<Mach: object::read::macho::MachHeader>(
    macho: &object::read::macho::MachOFile<'_, Mach>,
) -> Vec<String> {
    let endian = macho.endian();
    let Ok(mut commands) = macho.macho_load_commands() else {
        return Vec::new();
    };
    let mut names = Vec::new();
    while let (true, Ok(Some(command))) = (names.len() < LIBRARIES, commands.next()) {
        if let Ok(Some(dylib)) = command.dylib()
            && let Ok(name) = command.string(endian, dylib.dylib.name)
        {
            names.push(String::from_utf8_lossy(name).into_owned());
        }
    }
    names
}

/// ELF's `DT_NEEDED` names, read as the loader reads them: through `PT_DYNAMIC`, the string
/// table found by `DT_STRTAB`'s address in a `PT_LOAD`, so a dump with no section headers answers.
fn elf_needed(file: &object::File<'_>) -> Vec<String> {
    match file {
        object::File::Elf32(elf) => needed_through_dynamic(elf),
        object::File::Elf64(elf) => needed_through_dynamic(elf),
        _ => Vec::new(),
    }
}

fn needed_through_dynamic<Elf: object::read::elf::FileHeader>(
    elf: &object::read::elf::ElfFile<'_, Elf>,
) -> Vec<String> {
    use object::read::elf::{Dyn as _, ProgramHeader as _};
    let (endian, data) = (elf.endian(), elf.data());
    let headers = elf.elf_program_headers();
    let Some(entries) = headers
        .iter()
        .find_map(|header| header.dynamic(endian, data).ok().flatten())
    else {
        return Vec::new();
    };
    let tagged = |tag: object::elf::DynamicTag| {
        entries
            .iter()
            .filter(move |entry| entry.d_tag(endian) == tag)
            .map(move |entry| entry.d_val(endian).into())
    };
    // Where `DT_STRTAB`'s address lies in the file: the `PT_LOAD` that maps it, which also bounds
    // the table where `DT_STRSZ` does not.
    let Some((strings, mapped)) = tagged(object::elf::DT_STRTAB).next().and_then(|vaddr| {
        headers.iter().find_map(|header| {
            let start: u64 = header.p_vaddr(endian).into();
            let held: u64 = header.p_filesz(endian).into();
            let offset: u64 = header.p_offset(endian).into();
            (header.p_type(endian) == object::elf::PT_LOAD
                && (start..start.saturating_add(held)).contains(&vaddr))
            .then(|| {
                let into = vaddr - start;
                Some((offset.checked_add(into)?, held - into))
            })
            .flatten()
        })
    }) else {
        return Vec::new();
    };
    let size = tagged(object::elf::DT_STRSZ)
        .next()
        .unwrap_or(mapped)
        .min(mapped);
    let Some(table) = usize::try_from(strings)
        .ok()
        .zip(usize::try_from(size).ok())
        .and_then(|(start, size)| data.get(start..start.checked_add(size)?))
    else {
        return Vec::new();
    };
    // The budget is spent while reading, so a crafted table costs no more than `LIBRARIES` names.
    tagged(object::elf::DT_NEEDED)
        .filter_map(|name| {
            let tail = table.get(usize::try_from(name).ok()?..)?;
            let end = tail.iter().position(|byte| *byte == 0)?;
            Some(String::from_utf8_lossy(&tail[..end]).into_owned())
        })
        .take(LIBRARIES)
        .collect()
}

/// A symbol's mangling, its name read as the source spelled it: a decorating format adds one
/// leading underscore to every name it defines (its imports are stored without it).
fn symbol_mangling(symbol: &Symbol, decorated: bool) -> Option<SourceLanguage> {
    match decorated && symbol.defined {
        true => mangling(symbol.name.strip_prefix('_')?),
        false => mangling(&symbol.name),
    }
}

/// The language a name's mangling records: Rust's v0 or legacy scheme, else Itanium C++.
fn mangling(name: &str) -> Option<SourceLanguage> {
    let name = name.split('@').next().unwrap_or(name);
    // Swift 5's `$s`, and an Objective-C method, which its symbol spells as the message.
    if ["$s", "_$s", "$S", "_$S"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        return Some(SourceLanguage::Swift);
    }
    if name.starts_with("-[") || name.starts_with("+[") {
        return Some(SourceLanguage::ObjectiveC);
    }
    if let Some(rest) = name.strip_prefix("_R") {
        // v0: an optional decimal vendor tag, then a path tag.
        let path = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        return path
            .starts_with(['N', 'C', 'M', 'X', 'Y', 'I', 'B'])
            .then_some(SourceLanguage::Rust);
    }
    let rest = name.strip_prefix("_Z")?;
    // Rust's legacy scheme is Itanium's nested name ending in a 16-digit hash: `17h<hash>E`. Read
    // as bytes, since an identifier before the hash may be any UTF-8.
    let bytes = name.as_bytes();
    let hashed = rest.starts_with('N')
        && bytes.len() > 20
        && bytes.ends_with(b"E")
        && bytes[bytes.len() - 20..bytes.len() - 1].starts_with(b"17h")
        && bytes[bytes.len() - 17..bytes.len() - 1]
            .iter()
            .all(|byte| byte.is_ascii_hexdigit());
    Some(match hashed {
        true => SourceLanguage::Rust,
        false => SourceLanguage::Cpp,
    })
}

/// Each compile unit's ranges and the language it states.
fn compile_units(file: &object::File<'_>) -> Vec<(Range<u64>, SourceLanguage)> {
    let endian = match file.endianness() {
        object::Endianness::Little => gimli::RunTimeEndian::Little,
        object::Endianness::Big => gimli::RunTimeEndian::Big,
    };
    // A compressed section (`SHF_COMPRESSED`, or a `.zdebug_` one) is read as its bytes inflated.
    let load = |id: gimli::SectionId| -> Result<Cow<'_, [u8]>, ()> {
        Ok(file
            .section_by_name(id.name())
            .and_then(|section| section.uncompressed_data().ok())
            .unwrap_or(Cow::Borrowed(&[])))
    };
    let Ok(sections) = gimli::DwarfSections::load(load) else {
        return Vec::new();
    };
    let dwarf = sections.borrow(|section| gimli::EndianSlice::new(section, endian));
    let mut found = Vec::new();
    let mut headers = dwarf.units();
    while let Ok(Some(header)) = headers.next() {
        let Ok(unit) = dwarf.unit(header) else {
            continue;
        };
        if let Some(language) = unit_language(&unit) {
            found.extend(unit_ranges(&dwarf, &unit).map(|range| (range, language)));
        }
    }
    found
}

/// What a compile unit's `DW_AT_language` says, where it is a language with a profile.
fn unit_language(unit: &gimli::Unit<Slice<'_>>) -> Option<SourceLanguage> {
    let mut entries = unit.entries();
    let root = entries.next_dfs().ok()??;
    let gimli::AttributeValue::Language(language) = root.attr_value(gimli::DW_AT_language)? else {
        return None;
    };
    Some(match language {
        gimli::DW_LANG_C89
        | gimli::DW_LANG_C
        | gimli::DW_LANG_C99
        | gimli::DW_LANG_C11
        | gimli::DW_LANG_C17 => SourceLanguage::C,
        gimli::DW_LANG_C_plus_plus
        | gimli::DW_LANG_C_plus_plus_03
        | gimli::DW_LANG_C_plus_plus_11
        | gimli::DW_LANG_C_plus_plus_14
        | gimli::DW_LANG_C_plus_plus_17
        | gimli::DW_LANG_C_plus_plus_20 => SourceLanguage::Cpp,
        gimli::DW_LANG_Rust => SourceLanguage::Rust,
        gimli::DW_LANG_Go => SourceLanguage::Go,
        gimli::DW_LANG_Swift => SourceLanguage::Swift,
        gimli::DW_LANG_ObjC | gimli::DW_LANG_ObjC_plus_plus => SourceLanguage::ObjectiveC,
        _ => return None,
    })
}

/// The address ranges a unit covers.
fn unit_ranges<'a>(
    dwarf: &gimli::Dwarf<Slice<'a>>,
    unit: &gimli::Unit<Slice<'a>>,
) -> impl Iterator<Item = Range<u64>> {
    let mut found = Vec::new();
    if let Ok(mut ranges) = dwarf.unit_ranges(unit) {
        while let Ok(Some(range)) = ranges.next() {
            if range.begin < range.end {
                found.push(range.begin..range.end);
            }
        }
    }
    found.into_iter()
}

/// Units first, then mangled symbols outside them; sorted by start, the later of two overlapping
/// ranges dropped.
fn disjoint(
    units: Vec<(Range<u64>, SourceLanguage)>,
    mangled: Vec<(Range<u64>, SourceLanguage)>,
) -> Vec<(Range<u64>, SourceLanguage)> {
    let mut ranges = units;
    let mut units_sorted = ranges
        .iter()
        .map(|(range, _)| range.clone())
        .collect::<Vec<_>>();
    units_sorted.sort_unstable_by_key(|range| range.start);
    // The furthest end among the units starting at or before each: one search answers an overlap.
    let reach = units_sorted
        .iter()
        .scan(0, |furthest, unit| {
            *furthest = unit.end.max(*furthest);
            Some(*furthest)
        })
        .collect::<Vec<_>>();
    let inside_unit = |range: &Range<u64>| {
        let after = units_sorted.partition_point(|unit| unit.start < range.end);
        after > 0 && reach[after - 1] > range.start
    };
    ranges.extend(mangled.into_iter().filter(|(range, _)| !inside_unit(range)));
    ranges.sort_by_key(|(range, _)| (range.start, range.end));
    let mut kept: Vec<(Range<u64>, SourceLanguage)> = Vec::with_capacity(ranges.len());
    for (range, language) in ranges {
        if kept.last().is_none_or(|(last, _)| last.end <= range.start) {
            kept.push((range, language));
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_symbol_s_mangling_states_its_language() {
        let cases = [
            (
                "_ZN4core3fmt5write17h0123456789abcdefE",
                Some(SourceLanguage::Rust),
            ),
            ("_RNvCs1234_7mycrate4main", Some(SourceLanguage::Rust)),
            ("_ZN3foo3barEv", Some(SourceLanguage::Cpp)),
            ("_Z3addii", Some(SourceLanguage::Cpp)),
            ("main", None),
            ("_main", None),
            ("_Runtime", None),
            ("$s4main3fooyyF", Some(SourceLanguage::Swift)),
            // A multibyte identifier across the hash's byte offsets is read without panicking.
            ("_ZN6résumé3fooE", Some(SourceLanguage::Cpp)),
            ("_ZN3fooé17h0123456789abcdeéE", Some(SourceLanguage::Cpp)),
            (
                "-[AppDelegate application:didFinishLaunchingWithOptions:]",
                Some(SourceLanguage::ObjectiveC),
            ),
        ];
        for (name, expected) in cases {
            assert_eq!(mangling(name), expected, "{name}");
        }
    }

    #[test]
    fn a_mangled_name_places_a_function_only_in_a_language_the_container_states() {
        let symbols = [Symbol {
            name: "_ZN3foo3barEv".into(),
            kind: SymbolKind::Function,
            defined: true,
            vaddr: 0x1000,
            size: 0x10,
            ..Symbol::default()
        }];
        assert_eq!(mangled(&symbols, false, &|_| false), []);
        assert_eq!(
            mangled(&symbols, false, &|language| language == SourceLanguage::Cpp),
            [(0x1000..0x1010, SourceLanguage::Cpp)]
        );
    }

    #[test]
    fn the_cxx_abi_is_cxx_s_and_not_what_c_runtimes_import() {
        for name in [
            "__cxa_pure_virtual",
            "__cxa_begin_catch",
            "__gxx_personality_v0",
        ] {
            assert!(cpp_abi(name), "{name}");
        }
        for name in [
            "__cxa_atexit",
            "__cxa_finalize",
            "__cxa_finalize@@GLIBC_2.2.5",
            "__cxa_thread_atexit_impl",
            "printf",
        ] {
            assert!(!cpp_abi(name), "{name}");
        }
    }

    /// Mach-O's `_RIM_2608` is C's `RIM_2608`; its `__ZN3foo3barEv` is C++'s `_ZN3foo3barEv`.
    #[test]
    fn a_macho_name_is_read_without_its_decoration() {
        let defined = |name: &str| Symbol {
            name: name.into(),
            defined: true,
            ..Symbol::default()
        };
        assert_eq!(symbol_mangling(&defined("_RIM_2608"), true), None);
        assert_eq!(
            symbol_mangling(&defined("__ZN3foo3barEv"), true),
            Some(SourceLanguage::Cpp)
        );
        assert_eq!(
            symbol_mangling(&defined("_ZN3foo3barEv"), false),
            Some(SourceLanguage::Cpp)
        );
    }

    /// Go 1.20's layout, little-endian, 8-byte words: two functions, the second assembly.
    #[test]
    fn pclntab_states_which_go_functions_are_assembly() {
        let mut table = vec![0u8; 0x100];
        table[..4].copy_from_slice(&0xffff_fff1u32.to_le_bytes());
        table[7] = 8;
        table[8..16].copy_from_slice(&2u64.to_le_bytes());
        table[8 + 16..8 + 24].copy_from_slice(&0x40_1000u64.to_le_bytes());
        table[8 + 56..8 + 64].copy_from_slice(&0x60u64.to_le_bytes());
        for (index, (entry, function)) in [(0x0u32, 0x20u32), (0x40, 0x50)].iter().enumerate() {
            let pair = 0x60 + index * 8;
            table[pair..pair + 4].copy_from_slice(&entry.to_le_bytes());
            table[pair + 4..pair + 8].copy_from_slice(&function.to_le_bytes());
        }
        table[0x60 + 0x50 + 41] = FUNC_FLAG_ASM;
        let unread = |_: Module| -> Option<u64> { panic!("textStart is stated") };
        assert_eq!(
            pclntab_assembly(&table, true, unread),
            Some(BTreeSet::from([0x40_1040]))
        );
        // Go 1.27 writes no `textStart`: entries count from the module's `text`, or state nothing.
        table[8 + 16..8 + 24].fill(0);
        assert_eq!(
            pclntab_assembly(&table, true, |module| {
                assert_eq!(
                    (module.pointer, module.functions, module.table),
                    (8, 2, 0x60)
                );
                Some(0x1_1000)
            }),
            Some(BTreeSet::from([0x1_1040]))
        );
        assert_eq!(pclntab_assembly(&table, true, |_| None), None);
        // Go 1.16's layout states no flag of the kind, and a count past the bytes is refused.
        table[..4].copy_from_slice(&0xffff_fffau32.to_le_bytes());
        assert_eq!(pclntab_assembly(&table, true, unread), None);
        table[..4].copy_from_slice(&0xffff_fff1u32.to_le_bytes());
        table[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(pclntab_assembly(&table, true, unread), None);
    }

    /// The module record a Go 1.27 binary's `.noptrdata` holds: found by its `pcHeader` and
    /// `ftab`, read for `text`; a record whose `ftab` does not match is another.
    #[test]
    fn the_module_record_states_where_text_begins() {
        let module = Module {
            pointer: 8,
            functions: 2,
            table: 0x60,
        };
        let record = |ftab: u64| {
            let mut words = [0u64; 24];
            words[0] = 0xbc248;
            words[16] = ftab;
            words[17] = 3;
            words[22] = 0x1_1000;
            let mut data = vec![0u8; 0x20];
            data.extend(words.iter().flat_map(|word| word.to_le_bytes()));
            data
        };
        assert_eq!(
            module_text(&record(0xbc248 + 0x60), true, 0xbc248, module),
            Some(0x1_1000)
        );
        assert_eq!(module_text(&record(0xbc300), true, 0xbc248, module), None);
    }

    /// go-cdetect's header (Go 1.18.1, inline) and dwarf_go_tree's (Go 1.14.7, through
    /// `runtime.buildVersion`'s string header at 0x55e830).
    #[test]
    fn the_build_information_states_the_go_version() {
        let mut inline = b"\xff Go buildinf:\x08\x02".to_vec();
        inline.resize(32, 0);
        inline.extend(b"\x08go1.18.1");
        let none = |_: u64, _: usize| None;
        assert_eq!(
            buildinfo_version(&inline, &none),
            Some(Built::Release(GoVersions::exactly((1, 18))))
        );

        let mut pointed = b"\xff Go buildinf:\x08\x00".to_vec();
        pointed.extend(0x55_e830u64.to_le_bytes());
        pointed.resize(32, 0);
        let memory = |vaddr: u64, len: usize| -> Option<&'static [u8]> {
            let bytes: &'static [u8] = match vaddr {
                0x55_e830 => b"\x00\x10\x4c\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00",
                0x4c_1000 => b"go1.14.7",
                _ => return None,
            };
            bytes.get(..len)
        };
        assert_eq!(
            buildinfo_version(&pointed, &memory),
            Some(Built::Release(GoVersions::exactly((1, 14))))
        );

        // A word size the format never states is refused, not read past the header.
        let mut wide = b"\xff Go buildinf:\x10\x00".to_vec();
        wide.resize(32, 0);
        assert_eq!(buildinfo_version(&wide, &memory), None);
    }

    /// D838 (I6): a `GOEXPERIMENT` that sets a register-ABI experiment leaves the ABI undecided,
    /// whatever the release or the pclntab's layout; any other experiment keeps the release's.
    #[test]
    fn a_register_abi_experiment_leaves_the_go_abi_unstated() {
        use r2abi::{ConventionId, Kernel};
        let inline = |version: &str| {
            let mut info = b"\xff Go buildinf:\x08\x02".to_vec();
            info.resize(32, 0);
            info.push(u8::try_from(version.len()).expect("short"));
            info.extend(version.as_bytes());
            buildinfo_version(&info, &|_, _| None)
        };
        let go = |built, laid_out| {
            ConventionId::go("x86", 64, Kernel::Linux, abi_versions(built, laid_out))
        };
        let noregabi = inline("go1.17 X:noregabiwrappers,noregabiargs");
        assert_eq!(noregabi, Some(Built::AbiUndecided));
        assert_eq!(go(noregabi, None), Some(ConventionId::GoAmd64Unstated));
        let layout = pclntab_versions(&[0xf0, 0xff, 0xff, 0xff, 0, 0, 1, 8], true);
        assert_eq!(go(noregabi, layout), Some(ConventionId::GoAmd64Unstated));
        let boring = inline("go1.17 X:boringcrypto");
        assert_eq!(boring, Some(Built::Release(GoVersions::exactly((1, 17)))));
        assert_eq!(go(boring, None), Some(ConventionId::GoAmd64));
        // A version past one uvarint byte is read whole, not refused.
        let mut long = b"\xff Go buildinf:\x08\x02".to_vec();
        long.resize(32, 0);
        let version = format!("go1.17 X:{}noregabiargs", "fieldtrack,".repeat(12));
        long.extend([
            0x80 | u8::try_from(version.len() & 0x7f).expect("seven bits"),
            u8::try_from(version.len() >> 7).expect("short"),
        ]);
        long.extend(version.as_bytes());
        assert_eq!(
            buildinfo_version(&long, &|_, _| None),
            Some(Built::AbiUndecided)
        );
        // A length past 64 bits is malformed and states no version.
        let mut overflow = b"\xff Go buildinf:\x08\x02".to_vec();
        overflow.resize(32, 0);
        overflow.extend([0x88, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]);
        overflow.extend(b"go1.18.1");
        assert_eq!(buildinfo_version(&overflow, &|_, _| None), None);
        assert_eq!(
            uvarint(&[0xff; 9].iter().chain(&[1]).copied().collect::<Vec<_>>()),
            Some((u64::MAX, 10))
        );
        // A pointed version is read whole up to 1 KiB; a longer one decides no ABI.
        let mut pointed = b"\xff Go buildinf:\x08\x00".to_vec();
        pointed.extend(0x1000u64.to_le_bytes());
        pointed.resize(32, 0);
        let padded = format!("go1.17{}", " ".repeat(VERSION_BYTES - 6));
        let at = |length: u64| {
            let string = [0x2000u64.to_le_bytes(), length.to_le_bytes()].concat();
            let memory = |vaddr: u64, len: usize| match vaddr {
                0x1000 => string.get(..len),
                _ => padded.as_bytes().get(..len),
            };
            buildinfo_version(&pointed, &memory)
        };
        assert_eq!(at(1024), Some(Built::Release(GoVersions::exactly((1, 17)))));
        assert_eq!(at(1025), Some(Built::AbiUndecided));
    }

    /// D838 (I6): a Go ABI comes only from a stated version or a floor. A `devel` toolchain and a
    /// pclntab's magic each bound the release; with neither, the ABI is unstated, not ABI0.
    #[test]
    fn a_go_abi_comes_only_from_a_stated_version_or_floor() {
        use r2abi::{ConventionId, Kernel};
        let go = |versions| ConventionId::go("x86", 64, Kernel::Linux, versions);
        let mut devel = b"\xff Go buildinf:\x08\x02".to_vec();
        devel.resize(32, 0);
        devel.push(22);
        devel.extend(b"devel go1.23-abc012345");
        let devel = abi_versions(buildinfo_version(&devel, &|_, _| None), None);
        assert_eq!(go(devel), Some(ConventionId::GoAmd64));
        let header = |magic: [u8; 4]| [magic.as_slice(), &[0, 0, 1, 8]].concat();
        let magic = header(0xffff_fff1u32.to_le_bytes());
        assert_eq!(
            go(pclntab_versions(&magic, true)),
            Some(ConventionId::GoAmd64)
        );
        assert_eq!(
            pclntab_versions(&magic[..4], true),
            None,
            "no header past the magic"
        );
        assert_eq!(go(None), Some(ConventionId::GoAmd64Unstated));
        // A Go 1.16 or 1.17 layout on amd64 Linux admits both ABIs, so it states neither.
        let both = header(0xffff_fffau32.to_le_bytes());
        assert_eq!(
            go(pclntab_versions(&both, true)),
            Some(ConventionId::GoAmd64Unstated)
        );
        let old = header(0xffff_fffbu32.to_be_bytes());
        assert_eq!(
            go(pclntab_versions(&old, false)),
            Some(ConventionId::GoAmd64Abi0)
        );
        // Each magic states its layout's releases (`debug/gosym`), and only beside a sound header.
        let span = |from, through| Some(GoVersions { from, through });
        let spans = [
            (0xffff_fffbu32, span((1, 2), Some((1, 15)))),
            (0xffff_fffa, span((1, 16), Some((1, 17)))),
            (0xffff_fff0, span((1, 18), Some((1, 19)))),
            (0xffff_fff1, span((1, 20), None)),
            (0xffff_fff2, None),
        ];
        for (magic, releases) in spans {
            assert_eq!(
                pclntab_versions(&header(magic.to_le_bytes()), true),
                releases
            );
        }
        let magic = 0xffff_fff1u32.to_le_bytes();
        let headed = |rest: [u8; 4]| pclntab_versions(&[magic.as_slice(), &rest].concat(), true);
        assert_eq!(headed([0, 0, 4, 4]), span((1, 20), None));
        assert_eq!(headed([0, 0, 1, 2]), None, "a pointer size Go never writes");
        assert_eq!(headed([0, 0, 3, 8]), None, "a pc quantum Go never writes");
        assert_eq!(
            headed([0, 1, 1, 8]),
            None,
            "the two bytes after the magic are zero"
        );
    }

    #[test]
    fn a_cxx_runtime_is_named_by_its_library() {
        for library in [
            "libstdc++.so.6",
            "/usr/lib/libc++.1.dylib",
            "libc++_shared.so",
            "MSVCP140.dll",
        ] {
            assert!(cpp_runtime(library), "{library}");
        }
        for library in ["libc.so.6", "libm.so.6", "libgcc_s.so.1", "libcrypto.so"] {
            assert!(!cpp_runtime(library), "{library}");
        }
    }

    #[test]
    fn a_unit_s_range_outranks_a_symbol_s_mangling() {
        let kept = disjoint(
            vec![(0x1000..0x2000, SourceLanguage::C)],
            vec![
                (0x1100..0x1200, SourceLanguage::Cpp),
                (0x3000..0x3100, SourceLanguage::Rust),
            ],
        );
        assert_eq!(
            kept,
            [
                (0x1000..0x2000, SourceLanguage::C),
                (0x3000..0x3100, SourceLanguage::Rust)
            ]
        );
        let languages = Languages {
            program: SourceLanguage::Go,
            ranges: kept,
            go_versions: None,
            go_assembly: None,
        };
        assert_eq!(languages.at(0x1150), SourceLanguage::C);
        assert_eq!(languages.at(0x3050), SourceLanguage::Rust);
        assert_eq!(languages.at(0x5000), SourceLanguage::Go);
    }
}
