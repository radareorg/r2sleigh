//! Which library row an import binds: what its DLL, dylib ordinal or version need states, or the one
//! needed library whose cited headers declare it (doc/adr-call-boundary.md, S20 and D701 as built).

use std::collections::BTreeMap;

use r2abi::statement::{Container, Format, Symbol, SymbolVersion};
use r2abi::{CLibrary, LibraryId, LibraryRow, LibraryRows};

/// The rows one program's C library states, and how its container says each import binds.
#[derive(Debug, Clone)]
pub struct Imports {
    rows: LibraryRows,
    library: CLibrary,
    linkage: Linkage,
    /// The architecture and address width a row's flag test reads its bits for; none reads none.
    target: Option<(Box<str>, u32)>,
}

/// What the container states about how its imports bind, read once per program.
#[derive(Debug, Clone)]
pub struct Linkage {
    /// Each import by linked name: what its identity binds, or why it binds nothing.
    bindings: BTreeMap<Box<str>, Binding>,
    /// What a name no import symbol states binds: an ELF slot's unversioned import, or nothing.
    unlisted: Binding,
    /// Whose cited headers each `DT_NEEDED` soname is, in `DT_NEEDED` order.
    needed: Box<[Needed]>,
}

/// Whose cited headers one `DT_NEEDED` soname is, by the soname its release ships.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Needed {
    /// A soname only a C library ships: the program's C library's headers.
    CLibrary,
    /// glibc's `libdl.so.2`, which glibc's `<dlfcn.h>` declares: the C library's where it is glibc.
    GlibcDl,
    /// A soname a cited release ships: that release's headers (D701, D667).
    Release(r2abi::Release),
    /// A library no cited headers state.
    Uncited,
}

impl Needed {
    fn of(soname: &str) -> Self {
        match soname {
            "libdl.so.2" => Self::GlibcDl,
            _ if is_c_library(soname) => Self::CLibrary,
            _ => r2abi::Release::of_soname(soname).map_or(Self::Uncited, Self::Release),
        }
    }
}

/// A needed library's headers, resolved against the program's C library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Headers {
    CLibrary,
    Release(r2abi::Release),
}

/// The rows an import binds, and what the binding rests on beyond the container's statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Scoped {
    tables: &'static [LibraryId],
    premises: r2source::Premises,
}

impl Scoped {
    fn stated(tables: &'static [LibraryId]) -> Self {
        Self {
            tables,
            premises: r2source::Premises::new(),
        }
    }
}

/// The library one import's identity names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Binding {
    /// These tables' rows, the stated library's own first.
    Scope(&'static [LibraryId]),
    /// A C library's own version node: its rows where the program runs on it.
    Versioned(CLibrary),
    /// The program's C library, the one library `DT_NEEDED` names.
    CLibrary,
    /// An unversioned ELF import beside other needed libraries: the one whose headers declare it.
    Unversioned,
    /// Why the container states no library whose rows apply.
    Unstated(&'static str),
}

impl Linkage {
    /// What `container` states: O(imports × (log imports + needed libraries)).
    pub fn of(container: &Container) -> Self {
        let mut bindings: BTreeMap<Box<str>, Binding> = BTreeMap::new();
        // An ELF import the loader binds is a dynamic symbol; `.symtab` repeats it unversioned.
        let elf = container.format == Format::Elf;
        let imports = (container.symbols.iter())
            .filter(|symbol| symbol.import && (!elf || symbol.origin.dynamic.is_some()));
        for symbol in imports {
            let binding = binding(container, symbol);
            let held = bindings.entry(symbol.name.as_ref().into());
            let held = held.or_insert_with(|| binding.clone());
            if *held != binding {
                *held = Binding::Unstated("two imports of this name bind two libraries");
            }
        }
        let unlisted = match elf {
            true => unversioned(container),
            false => Binding::Unstated("the container states no import of this name"),
        };
        let needed = container.libraries.iter().map(|soname| Needed::of(soname));
        Self {
            bindings,
            unlisted,
            needed: needed.collect(),
        }
    }

    /// Every import binds the program's C library at `Declared`: a test's linkage.
    pub fn one_c_library() -> Self {
        Self {
            bindings: BTreeMap::new(),
            unlisted: Binding::CLibrary,
            needed: Box::default(),
        }
    }
}

/// What one import's identity binds.
fn binding(container: &Container, symbol: &Symbol) -> Binding {
    let library = symbol.library.as_deref();
    match container.format {
        Format::Elf => match &symbol.version {
            Some(SymbolVersion::Needed { library, version }) => {
                versioned(container, library, version)
            }
            Some(SymbolVersion::Defined { .. }) | None => unversioned(container),
            Some(SymbolVersion::Unreadable) => {
                Binding::Unstated("its version tables are stated and cannot be read")
            }
        },
        // A PE import names its DLL (doc/adr-call-boundary.md, S13).
        Format::Pe => match library.and_then(r2abi::Dll::of) {
            Some(r2abi::Dll::Kernel32) => Binding::Scope(KERNEL32),
            Some(r2abi::Dll::Ucrt) => Binding::Scope(UCRT),
            None => Binding::Unstated("it names a DLL no cited table states"),
        },
        // A two-level namespace names the dylib; a flat one names none.
        Format::MachO => match library.map(dylib) {
            Some(Dylib::LibSystem) => Binding::Scope(CLibrary::LibSystem.scope()),
            Some(Dylib::CxxRuntime) => Binding::Scope(CXX_RUNTIME),
            Some(Dylib::Objc) => Binding::Scope(OBJC),
            Some(Dylib::Other) => Binding::Unstated("it names a dylib no table states"),
            None => Binding::Unstated("no two-level namespace names its dylib"),
        },
        _ => Binding::Unstated("the format states no import binding"),
    }
}

/// An ELF import bound to a version node of a library `DT_NEEDED` names.
fn versioned(container: &Container, library: &str, version: &str) -> Binding {
    if !container.libraries.iter().any(|needed| needed == library) {
        return Binding::Unstated("its version need names a file DT_NEEDED does not");
    }
    if versioned_runtime(version) {
        return Binding::Scope(CXX_RUNTIME);
    }
    if let Some(release) = r2abi::Release::of_soname(library) {
        return Binding::Scope(release.scope());
    }
    match versioned_library(library, version) {
        Some(named) => Binding::Versioned(named),
        None => Binding::Unstated("its version names a library no table states"),
    }
}

/// An unversioned ELF import binds the C library `DT_NEEDED` names alone; beside other libraries,
/// the one whose cited headers declare it (`Imports::unversioned`). Two C libraries bind nothing.
fn unversioned(container: &Container) -> Binding {
    let libraries = container.libraries.as_slice();
    match libraries {
        [only] if is_c_library(only) => Binding::CLibrary,
        _ if (libraries.iter())
            .filter(|soname| is_c_library(soname))
            .count()
            > 1 =>
        {
            Binding::Unstated("it is unversioned and DT_NEEDED names two C libraries")
        }
        _ => Binding::Unversioned,
    }
}

/// The releases whose sonames `DT_NEEDED` names, whose rows are read only then (D701, D667).
pub(crate) fn needed_releases(container: &Container) -> impl Iterator<Item = r2abi::Release> + '_ {
    (container.libraries.iter()).filter_map(|soname| r2abi::Release::of_soname(soname))
}

/// The dylibs a table states, by install name.
enum Dylib {
    LibSystem,
    CxxRuntime,
    Objc,
    Other,
}

/// libSystem's umbrella, the C++ runtime's two dylibs and objc4's runtime, by the whole install
/// name dyld loads: a same-named file elsewhere is another library.
fn dylib(install: &str) -> Dylib {
    match install {
        "/usr/lib/libSystem.B.dylib" => Dylib::LibSystem,
        "/usr/lib/libc++.1.dylib" | "/usr/lib/libc++abi.dylib" => Dylib::CxxRuntime,
        "/usr/lib/libobjc.A.dylib" => Dylib::Objc,
        _ => Dylib::Other,
    }
}

/// A soname only a C library ships: glibc's `libc.so.6`, bionic's and musl's `libc.so`, Alpine's
/// `libc.musl-<arch>.so.1`.
fn is_c_library(soname: &str) -> bool {
    matches!(soname, "libc.so.6" | "libc.so")
        || soname.starts_with("libc.musl-") && soname.ends_with(".so.1")
}

/// The C library a version node names, by the node: glibc's are `GLIBC_*`, bionic's `LIBC` and
/// `LIBC_*` (bionic `libc.map.txt`) on its `libc.so`, `libm.so` or `libdl.so`.
fn versioned_library(library: &str, version: &str) -> Option<CLibrary> {
    let bionic_file = matches!(library, "libc.so" | "libm.so" | "libdl.so");
    if version.starts_with("GLIBC_") {
        Some(CLibrary::Glibc)
    } else if bionic_file && (version == "LIBC" || version.starts_with("LIBC_")) {
        Some(CLibrary::Bionic)
    } else {
        None
    }
}

/// The C++ runtime's version nodes: libstdc++'s `GLIBCXX_*` and `CXXABI_*`, libgcc_s's `GCC_*`.
fn versioned_runtime(version: &str) -> bool {
    ["GLIBCXX_", "CXXABI_", "GCC_"]
        .iter()
        .any(|prefix| version.starts_with(prefix))
}

const CXX_RUNTIME: &[LibraryId] = &[LibraryId::CxxRuntime];
/// objc4's own table: `objc_msgSend` and its kin.
const OBJC: &[LibraryId] = &[LibraryId::Objc];
const KERNEL32: &[LibraryId] = &[LibraryId::Dll(r2abi::Dll::Kernel32)];
/// UCRT's own rows first, then the rows a PE import read before S13.
const UCRT: &[LibraryId] = &[
    LibraryId::Dll(r2abi::Dll::Ucrt),
    LibraryId::CxxRuntime,
    LibraryId::Portable,
];

impl Imports {
    pub fn new(rows: LibraryRows, library: CLibrary, linkage: Linkage) -> Self {
        Self {
            rows,
            library,
            linkage,
            target: None,
        }
    }

    /// The same rows, on this architecture and address width.
    #[must_use]
    pub fn on(mut self, arch: &str, bits: u32) -> Self {
        self.target = Some((arch.into(), bits));
        self
    }

    /// The bits a row's flag test reads on this target, where a cited header states them. O(1).
    pub fn flag_bits(&self, test: r2abi::FlagTest) -> Option<r2abi::FlagBits> {
        let (arch, bits) = self.target.as_ref()?;
        test.bits(self.library, arch, *bits)
    }

    /// The program's C library.
    pub fn library(&self) -> CLibrary {
        self.library
    }

    pub fn rows(&self) -> &LibraryRows {
        &self.rows
    }

    /// The row the import `name` (`Program::import_at`, never a body's) binds, or why none:
    /// O(log imports + log rows). A mangled name's own row applies whatever defines it (S13).
    pub fn bind(&self, name: &str) -> Result<&LibraryRow, &'static str> {
        let mangled = || self.rows.row(LibraryId::Itanium, name);
        match self.scope(name) {
            Ok(scope) => (self.rows.find(scope.tables, name).or_else(mangled))
                .ok_or("no row of the library it binds states this name"),
            Err(why) => mangled().ok_or(why),
        }
    }

    /// What the binding of the import `name` rests on beyond the container's statement: none, or
    /// [`r2source::Premise::HeaderLinkage`] where another needed library could define it (D701).
    pub fn premises(&self, name: &str) -> r2source::Premises {
        (self.scope(name)).map_or_else(|_| r2source::Premises::new(), |scope| scope.premises)
    }

    /// The citation of `row`, the row the import `name` binds, carrying what the binding rests on:
    /// a row bound under `HeaderLinkage` mints [`r2source::Citation::linked`] (D701).
    pub fn citation(&self, name: &str, row: &LibraryRow) -> Option<r2source::Citation> {
        match self
            .premises(name)
            .contains(&r2source::Premise::HeaderLinkage)
        {
            true => r2source::Citation::linked(row),
            false => r2source::Citation::of(row),
        }
    }

    /// Whether the container binds the import `name` to a library it states (S20).
    pub fn bound(&self, name: &str) -> bool {
        self.scope(name).is_ok()
    }

    /// The row the import binds, with the refusal stated as evidence.
    pub fn row(&self, name: &str) -> Option<&LibraryRow> {
        self.bind(name)
            .inspect_err(|why| r2il::refusal_evidence!("library-row", "{name}: {why}"))
            .ok()
    }

    fn scope(&self, name: &str) -> Result<Scoped, &'static str> {
        let linkage = &self.linkage;
        match linkage.bindings.get(name).unwrap_or(&linkage.unlisted) {
            Binding::Scope(scope) => Ok(Scoped::stated(scope)),
            Binding::Versioned(named) if *named == self.library => {
                Ok(Scoped::stated(named.scope()))
            }
            Binding::Versioned(_) => {
                Err("its version names a C library the program does not run on")
            }
            Binding::CLibrary => Ok(Scoped::stated(self.library.scope())),
            Binding::Unversioned => self.unversioned(name),
            Binding::Unstated(why) => Err(why),
        }
    }

    /// The one needed library whose cited row declares `name` (an uncited row declares nothing), under
    /// `HeaderLinkage` where another needed library's are not these (D701). O(needed x log rows).
    fn unversioned(&self, name: &str) -> Result<Scoped, &'static str> {
        let headers = |needed: Needed| match needed {
            Needed::CLibrary => Some(Headers::CLibrary),
            Needed::GlibcDl if self.library == CLibrary::Glibc => Some(Headers::CLibrary),
            Needed::Release(release) => Some(Headers::Release(release)),
            Needed::GlibcDl | Needed::Uncited => None,
        };
        let tables = |headers: Headers| match headers {
            Headers::CLibrary => self.library.headers(),
            Headers::Release(release) => release.scope(),
        };
        let mut declaring = None;
        for headers in self
            .linkage
            .needed
            .iter()
            .filter_map(|needed| headers(*needed))
        {
            let cited = self
                .rows
                .find(tables(headers), name)
                .is_some_and(LibraryRow::cited);
            if !cited || declaring == Some(headers) {
                continue;
            }
            if declaring.is_some() {
                return Err("two DT_NEEDED libraries' cited headers declare it");
            }
            declaring = Some(headers);
        }
        let declaring = declaring
            .ok_or("it is unversioned and no DT_NEEDED library's cited headers declare it")?;
        let mut premises = r2source::Premises::new();
        let needed = self.linkage.needed.iter();
        if needed
            .map(|needed| headers(*needed))
            .any(|other| other != Some(declaring))
        {
            premises.insert(r2source::Premise::HeaderLinkage);
        }
        Ok(Scoped {
            tables: tables(declaring),
            premises,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2abi::statement::{Symbol, SymbolOrigin};

    fn import(name: &str, version: Option<(&str, &str)>) -> Symbol {
        Symbol {
            name: name.into(),
            import: true,
            origin: SymbolOrigin {
                dynamic: Some(1),
                ..SymbolOrigin::default()
            },
            version: version.map(|(library, version)| SymbolVersion::Needed {
                library: library.into(),
                version: version.into(),
            }),
            ..Symbol::default()
        }
    }

    fn elf(needed: &[&str], symbols: Vec<Symbol>) -> Container {
        Container {
            format: Format::Elf,
            libraries: needed.iter().map(|name| (*name).to_owned()).collect(),
            symbols,
            ..Container::default()
        }
    }

    fn imports(container: &Container, library: CLibrary) -> Imports {
        Imports::new(
            LibraryRows::embedded(library),
            library,
            Linkage::of(container),
        )
    }

    /// A versioned import binds to the library its version names, whatever else is linked; a
    /// release's version node binds that release's rows, read only where its soname is needed.
    #[test]
    fn a_versioned_import_binds_to_the_library_its_version_names() {
        let container = elf(
            &["libz.so.1", "libc.so.6", "libstdc++.so.6"],
            vec![
                import("__assert_fail", Some(("libc.so.6", "GLIBC_2.2.5"))),
                import("printf", Some(("libc.so.6", "GLIBC_2.2.5"))),
                import("__cxa_throw", Some(("libstdc++.so.6", "CXXABI_1.3"))),
                import("deflate", Some(("libz.so.1", "ZLIB_1.2.0"))),
                import("compress", None),
                import("gzbogus", Some(("libz.so.1", "ZLIB_1.2.0"))),
            ],
        );
        let mut rows = LibraryRows::embedded(CLibrary::Glibc);
        rows.read_releases(needed_releases(&container));
        let imports = Imports::new(rows, CLibrary::Glibc, Linkage::of(&container));
        let library = |name| imports.bind(name).map(|row| row.library);
        let zlib = LibraryId::Release(r2abi::Release::Zlib);
        assert_eq!(library("__assert_fail"), Ok(LibraryId::Glibc));
        assert_eq!(library("printf"), Ok(LibraryId::Portable));
        assert_eq!(library("__cxa_throw"), Ok(LibraryId::CxxRuntime));
        assert_eq!(library("deflate"), Ok(zlib));
        assert!(imports.premises("deflate").is_empty());
        // Unversioned: the one needed library whose cited headers declare it, under HeaderLinkage.
        assert_eq!(library("compress"), Ok(zlib));
        let linked = r2source::Premises::from_iter([r2source::Premise::HeaderLinkage]);
        assert_eq!(imports.premises("compress"), linked);
        // A release's version on a name its headers do not declare binds nothing.
        assert!(library("gzbogus").is_err());
        // A version need on a file DT_NEEDED does not name states no library the loader binds.
        let unneeded = elf(
            &["libc.so.6"],
            vec![import("printf", Some(("libc.so.7", "GLIBC_2.2.5")))],
        );
        assert!(
            super::tests::imports(&unneeded, CLibrary::Glibc)
                .bind("printf")
                .is_err()
        );
    }

    /// D840 (I9): an import whose version tables cannot be read binds nothing, even beside the
    /// lone C library `DT_NEEDED` names, where an unversioned one binds it.
    #[test]
    fn an_import_whose_versions_cannot_be_read_binds_nothing() {
        let unversioned = elf(&["libc.so.6"], vec![import("puts", None)]);
        assert!(imports(&unversioned, CLibrary::Glibc).bind("puts").is_ok());
        let unreadable = Symbol {
            version: Some(SymbolVersion::Unreadable),
            ..import("puts", None)
        };
        let unreadable = elf(&["libc.so.6"], vec![unreadable]);
        assert!(imports(&unreadable, CLibrary::Glibc).bind("puts").is_err());
    }

    /// A PE import binds the table of the DLL it names; a DLL no cited table states binds nothing.
    #[test]
    fn a_pe_import_binds_the_dll_it_names() {
        let pe = |dll: &str, name: &str| Symbol {
            library: Some(dll.into()),
            ..import(name, None)
        };
        let container = Container {
            format: Format::Pe,
            symbols: vec![
                pe("KERNEL32.dll", "GetLastError"),
                pe("KERNEL32.dll", "puts"),
                pe("api-ms-win-crt-stdio-l1-1-0.dll", "__stdio_common_vfprintf"),
                pe("api-ms-win-crt-stdio-l1-1-0.dll", "fputs"),
                pe("msvcrt.dll", "strlen"),
                pe("KERNEL32.dll", "Ordinal_123"),
                pe("KERNEL32.dll", "GetTickCount"),
                pe("msvcrt.dll", "GetTickCount"),
                pe("ucrtbased.dll", "exit"),
            ],
            ..Container::default()
        };
        let imports = imports(&container, CLibrary::Ucrt);
        let library = |name| imports.bind(name).map(|row| row.library);
        let dll = LibraryId::Dll;
        assert_eq!(library("GetLastError"), Ok(dll(r2abi::Dll::Kernel32)));
        assert!(library("puts").is_err(), "KERNEL32 exports no puts");
        let vfprintf = library("__stdio_common_vfprintf");
        assert_eq!(vfprintf, Ok(dll(r2abi::Dll::Ucrt)));
        assert_eq!(library("fputs"), Ok(LibraryId::Portable));
        assert!(library("exit").is_ok(), "the debug UCRT is the UCRT");
        // msvcrt.dll is no DLL a cited table states, whatever its exports are named.
        assert!(library("strlen").is_err());
        // By ordinal, the import states no name a row is keyed by.
        assert!(library("Ordinal_123").is_err());
        // One name from two DLLs: no one library is stated for it.
        assert!(library("GetTickCount").is_err());
    }

    /// A Mach-O import binds the dylib its two-level namespace ordinal names; a flat namespace
    /// names none, and a mangled name states its own parameters whatever defines it.
    #[test]
    fn a_mach_o_import_binds_the_dylib_its_ordinal_names() {
        let macho = |dylib: Option<&str>, name: &str| Symbol {
            library: dylib.map(Into::into),
            ..import(name, None)
        };
        let container = Container {
            format: Format::MachO,
            symbols: vec![
                macho(Some("/usr/lib/libSystem.B.dylib"), "puts"),
                macho(Some("/usr/lib/libz.1.dylib"), "strlen"),
                macho(None, "fputs"),
                macho(Some("/usr/lib/libc++.1.dylib"), "__cxa_throw"),
                macho(Some("/opt/lib/libfoo.dylib"), "_Z3bari"),
                macho(Some("/opt/lib/libSystem.B.dylib"), "fgets"),
                macho(Some("/usr/lib/libobjc.A.dylib"), "objc_msgSend"),
                macho(Some("/usr/lib/libobjc.A.dylib"), "strcpy"),
                macho(Some("/usr/lib/libSystem.B.dylib"), "objc_retain"),
            ],
            ..Container::default()
        };
        let mut rows = LibraryRows::embedded(CLibrary::LibSystem);
        rows.read_mangled(["_Z3bari"]);
        let imports = Imports::new(rows, CLibrary::LibSystem, Linkage::of(&container));
        let library = |name| imports.bind(name).map(|row| row.library);
        assert_eq!(library("puts"), Ok(LibraryId::Portable));
        assert!(library("strlen").is_err(), "libz is no table's");
        assert!(library("fputs").is_err(), "a flat namespace names no dylib");
        assert_eq!(library("__cxa_throw"), Ok(LibraryId::CxxRuntime));
        assert_eq!(library("_Z3bari"), Ok(LibraryId::Itanium));
        assert!(
            library("fgets").is_err(),
            "another file of libSystem's name"
        );
        assert_eq!(library("objc_msgSend"), Ok(LibraryId::Objc));
        assert!(library("strcpy").is_err(), "libobjc exports no strcpy");
        assert!(library("objc_retain").is_err(), "libSystem exports none");
    }

    /// With no C library named, or two, an unversioned import binds to nothing; beside other
    /// libraries it binds the one whose cited headers declare it, under `HeaderLinkage` (D701).
    #[test]
    fn an_unversioned_import_binds_the_one_library_whose_headers_declare_it() {
        let linked = r2source::Premises::from_iter([r2source::Premise::HeaderLinkage]);
        let none = elf(&["libfoo.so"], vec![import("puts", None)]);
        assert!(imports(&none, CLibrary::Glibc).bind("puts").is_err());
        let beside = elf(&["libz.so.1", "libc.so.6"], vec![import("puts", None)]);
        let beside = imports(&beside, CLibrary::Glibc);
        assert_eq!(
            beside.bind("puts").map(|row| row.library),
            Ok(LibraryId::Portable)
        );
        assert_eq!(beside.premises("puts"), linked, "libz could define puts");
        assert!(
            beside.bind("deflate").is_err(),
            "no cited header declares it"
        );
        let only = elf(&["libc.so.6"], vec![import("puts", None)]);
        assert!(imports(&only, CLibrary::Glibc).bind("puts").is_ok());
        assert!(imports(&only, CLibrary::Glibc).premises("puts").is_empty());
        let two = elf(&["libc.so.6", "libc.so"], vec![import("puts", None)]);
        assert!(imports(&two, CLibrary::Glibc).bind("puts").is_err());
        let musl = elf(&["libc.musl-x86_64.so.1"], vec![import("puts", None)]);
        assert!(imports(&musl, CLibrary::Musl).bind("puts").is_ok());
        // A glibc version on a program another library's evidence names binds nothing.
        let crossed = elf(
            &["libc.so.6"],
            vec![import("printf", Some(("libc.so.6", "GLIBC_2.2.5")))],
        );
        assert!(imports(&crossed, CLibrary::Bionic).bind("printf").is_err());
    }

    /// bash's linkage: readline's imports bind readline 7.0's rows and the C library's its own,
    /// each under `HeaderLinkage`; a name both declare binds neither.
    #[test]
    fn readline_s_imports_bind_through_its_soname() {
        let needed = ["libreadline.so.7", "libdl.so.2", "libc.so.6"];
        let container = elf(&needed, vec![import("using_history", None)]);
        let mut rows = LibraryRows::embedded(CLibrary::Glibc);
        let readline = LibraryId::Release(r2abi::Release::Readline);
        rows.read_releases(needed_releases(&container));
        let imports = Imports::new(rows.clone(), CLibrary::Glibc, Linkage::of(&container));
        let library = |name| imports.bind(name).map(|row| row.library);
        assert_eq!(library("using_history"), Ok(readline));
        assert_eq!(library("rl_add_defun"), Ok(readline));
        assert_eq!(library("strlen"), Ok(LibraryId::Portable));
        let linked = r2source::Premises::from_iter([r2source::Premise::HeaderLinkage]);
        assert_eq!(imports.premises("using_history"), linked);
        // `libdl.so.2` and `libc.so.6` are glibc's headers alike: one library declares `dlopen`.
        let glibc = elf(&["libdl.so.2", "libc.so.6"], vec![]);
        let glibc = Imports::new(rows.clone(), CLibrary::Glibc, Linkage::of(&glibc));
        assert!(glibc.bind("dlopen").is_ok());
        assert!(glibc.premises("dlopen").is_empty());
        // `libdl.so.2` is glibc's: beside musl it is a library whose headers no table states.
        let musl = elf(&["libdl.so.2", "libc.musl-x86_64.so.1"], vec![]);
        let musl = Imports::new(
            LibraryRows::embedded(CLibrary::Musl),
            CLibrary::Musl,
            Linkage::of(&musl),
        );
        assert!(musl.bind("puts").is_ok());
        assert_eq!(musl.premises("puts"), linked);
        // Without its soname, readline's rows bind nothing.
        let unlinked = elf(&["libedit.so.2", "libc.so.6"], vec![]);
        assert_eq!(needed_releases(&unlinked).count(), 0);
        let unlinked = Imports::new(rows, CLibrary::Glibc, Linkage::of(&unlinked));
        assert!(unlinked.bind("using_history").is_err());
        // Two needed libraries' headers declaring one name: neither binds it.
        let puts =
            "puts=func\nfunc.puts.args=1\nfunc.puts.arg.0=const char *,s\nfunc.puts.ret=int\n";
        let rows = LibraryRows::parse(LibraryId::Portable, puts).with(readline, puts);
        let both = Imports::new(rows, CLibrary::Glibc, Linkage::of(&container));
        assert!(both.bind("puts").is_err());
        assert!(both.premises("puts").is_empty());
    }

    /// An uncited row is no header's declaration: `ctype_b_loc` is only radare2's, so beside another
    /// library it binds nothing, while the cited `__ctype_b_loc` binds under `HeaderLinkage` (D701).
    #[test]
    fn only_a_cited_row_declares_an_unversioned_import() {
        let rows = LibraryRows::embedded(CLibrary::Glibc);
        let uncited = rows.find(CLibrary::Glibc.headers(), "ctype_b_loc");
        assert!(
            uncited.is_some_and(|row| !row.cited()),
            "the premise of this test"
        );
        let beside = elf(&["libfoo.so", "libc.so.6"], vec![]);
        let beside = Imports::new(rows.clone(), CLibrary::Glibc, Linkage::of(&beside));
        assert!(beside.bind("ctype_b_loc").is_err());
        assert!(beside.premises("ctype_b_loc").is_empty());
        let cited = beside.bind("__ctype_b_loc").expect("a cited glibc row");
        let linked = r2source::Premises::from_iter([r2source::Premise::HeaderLinkage]);
        assert_eq!(beside.premises("__ctype_b_loc"), linked);
        // Its citation carries the binding's premise; with the C library alone it carries none.
        let never = |citation| r2source::Never::cited(citation).premises().clone();
        let citation = beside.citation("__ctype_b_loc", cited).expect("cited");
        assert_eq!(never(citation), linked.iter().collect());
        let alone = elf(&["libc.so.6"], vec![]);
        let alone = Imports::new(rows.clone(), CLibrary::Glibc, Linkage::of(&alone));
        assert!(
            alone.bind("ctype_b_loc").is_ok(),
            "the C library alone binds as before"
        );
        let citation = alone.citation("__ctype_b_loc", cited).expect("cited");
        assert!(never(citation).is_empty());
    }
}
