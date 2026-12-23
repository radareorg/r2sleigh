//! Each cited row names its header on `.include=`, sits under a comment naming its standard, and
//! states its tail where it spells `...` (doc/adr-call-boundary.md, S8).

use r2abi::{CLibrary, Dll, Halt, Handle, LibraryId, LibraryRows, Release, RowNoreturn, Tail};

/// Each cited table and the fewest rows it holds.
const CITED: [(&str, usize); 13] = [
    ("types-posix.sdb.txt", 525),
    ("types-glibc.sdb.txt", 154),
    ("types-bionic.sdb.txt", 143),
    ("types-musl.sdb.txt", 8),
    ("types-kernel32.sdb.txt", 53),
    ("types-ucrt.sdb.txt", 1),
    ("types-cxx-cited.sdb.txt", 32),
    ("types-darwin-cited.sdb.txt", 40),
    ("types-readline.sdb.txt", 84),
    ("types-zlib.sdb.txt", 28),
    ("types-expat.sdb.txt", 36),
    ("types-pcre2.sdb.txt", 19),
    ("types-selinux.sdb.txt", 7),
];
const UNCITED: [&str; 6] = [
    "types.sdb.txt",
    "types-cxx.sdb.txt",
    "types-linux.sdb.txt",
    "types-android.sdb.txt",
    "types-darwin.sdb.txt",
    "types-objc.sdb.txt",
];

fn table(file: &str) -> String {
    let path = format!("{}/data/{file}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// Each row's name with the comment block above it and the header it includes, or for a
/// binary-only interface the section it cites.
fn rows(text: &str) -> Vec<(String, String, Option<String>)> {
    let mut rows: Vec<(String, String, Option<String>)> = Vec::new();
    let mut comment = String::new();
    let mut after_comment = false;
    for line in text.lines().map(str::trim) {
        if let Some(words) = line.strip_prefix('#') {
            if !after_comment {
                comment.clear();
            }
            comment.push_str(words);
            comment.push(' ');
            after_comment = true;
            continue;
        }
        after_comment = false;
        if let Some(name) = line.strip_suffix("=func") {
            rows.push((name.to_owned(), comment.clone(), None));
        } else if let Some((key, header)) = line.split_once('=')
            && let Some(name) = key
                .strip_prefix("func.")
                .and_then(|rest| rest.strip_suffix(".include"))
            && let Some(row) = rows.iter_mut().find(|row| row.0 == name)
        {
            row.2 = Some(header.trim().to_owned());
        } else if let Some((key, page)) = line.split_once('=')
            && let Some(name) = key
                .strip_prefix("func.")
                .and_then(|rest| rest.strip_suffix(".cite"))
            && let Some(row) = rows.iter_mut().find(|row| row.0 == name && row.2.is_none())
            && row.1.contains("LSB 5.0")
            && row.1.contains("binary standard only")
        {
            row.2 = Some(format!("LSB: {}", page.trim()));
        } else if let Some((key, page)) = line.split_once('=')
            && let Some(name) = key
                .strip_prefix("func.")
                .and_then(|rest| rest.strip_suffix(".cite"))
            && let Some(row) = rows.iter_mut().find(|row| row.0 == name && row.2.is_none())
            && (row.1.contains("no header declares it")
                || row.1.contains("no installed header declares it"))
        {
            // An interface no installed header declares cites the source file that declares it.
            row.2 = Some(format!("source: {}", page.trim()));
        }
    }
    rows
}

#[test]
fn every_row_cites_its_header() {
    for (file, fewest) in CITED {
        let rows = rows(&table(file));
        assert!(rows.len() >= fewest, "{file}: {} rows", rows.len());
        for (name, comment, header) in rows {
            let header = header.unwrap_or_else(|| panic!("{file}: `{name}` names no header"));
            assert!(
                header.ends_with(".h")
                    // libstdc++ declares `std::terminate` in <exception>, a header with no suffix.
                    || (file == "types-cxx-cited.sdb.txt" && header == "exception")
                    || header.starts_with("LSB: LSB-Core-generic 5.0, ")
                    || header
                        .strip_prefix("source: ")
                        .and_then(|page| page.split_once(':'))
                        .is_some_and(|(path, _)| comment.contains(path)),
                "{file}: `{name}` includes `{header}`"
            );
            assert!(
                r2abi::library::SOURCES
                    .iter()
                    .any(|source| comment.contains(source)),
                "{file}: `{name}` sits under a comment that names no source: {comment}"
            );
        }
    }
}

/// Each uncited table's rows, with the most `uncited-rows.txt` may list for it: each only falls
/// (ROADMAP D242, D395).
const UNCITED_CAPS: [(&str, usize); 6] = [
    ("types.sdb.txt", 55),
    ("types-linux.sdb.txt", 3),
    ("types-cxx.sdb.txt", 42),
    ("types-darwin.sdb.txt", 37),
    ("types-android.sdb.txt", 2),
    ("types-objc.sdb.txt", 7),
];

/// Every row of an uncited table names why it is still uncited, under its table's heading; no
/// line names a row its table lacks, and no table's list rises (ROADMAP D242, D395).
#[test]
fn every_uncited_row_names_why() {
    let mut listed =
        std::collections::BTreeMap::<String, std::collections::BTreeSet<String>>::new();
    let mut section = None;
    for line in table("uncited-rows.txt").lines() {
        if let Some(heading) = line.strip_prefix("# ")
            && let Some((file, _)) = heading.split_once(", ")
            && file.ends_with(".sdb.txt")
        {
            section = Some(file.to_owned());
            continue;
        }
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, why) = line.split_once(" | ").expect("`name | why`");
        assert!(!why.trim().is_empty(), "`{name}` states no reason");
        let file = section
            .clone()
            .unwrap_or_else(|| panic!("`{name}` sits under no table"));
        listed
            .entry(file)
            .or_default()
            .insert(name.trim().to_owned());
    }
    assert_eq!(
        listed.keys().map(String::as_str).collect::<Vec<_>>(),
        UNCITED
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>(),
        "each uncited table has its own list"
    );
    for (file, cap) in UNCITED_CAPS {
        let names = &listed[file];
        let rows = (rows(&table(file)).into_iter())
            .map(|row| row.0)
            .collect::<std::collections::BTreeSet<_>>();
        let unnamed = rows.difference(names).collect::<Vec<_>>();
        assert!(
            unnamed.is_empty(),
            "{file}: uncited with no reason: {unnamed:?}"
        );
        let stale = names.difference(&rows).collect::<Vec<_>>();
        assert!(stale.is_empty(), "{file}: listed, but no row: {stale:?}");
        assert!(names.len() <= cap, "{file}: {} uncited rows", names.len());
    }
}

/// No uncited row states noreturn: only a cited source proves a "never" (D395, D406).
#[test]
fn no_uncited_row_states_noreturn() {
    let stated = UNCITED.into_iter().flat_map(|file| {
        let text = table(file);
        let lines = text.lines().filter(|line| line.contains(".noreturn="));
        lines
            .map(|line| format!("{file}: {line}"))
            .collect::<Vec<_>>()
    });
    assert_eq!(stated.collect::<Vec<_>>(), Vec::<String>::new());
    for (library, named) in [
        (CLibrary::Glibc, ["__longjmp_chk", "__cxa_call_unexpected"]),
        (
            CLibrary::LibSystem,
            ["__stack_chk_fail", "__cxa_call_unexpected"],
        ),
        (CLibrary::Bionic, ["__stack_chk_fail", "_Unwind_Resume"]),
    ] {
        let rows = LibraryRows::embedded(library);
        // An uncited row states nothing either way: not "never", and not "comes back" (D831).
        let uncited =
            (rows.rows()).filter(|row| !row.cited() && row.noreturn != RowNoreturn::Unstated);
        let names = uncited.map(|row| &*row.linked_name).collect::<Vec<_>>();
        assert_eq!(names, Vec::<&str>::new(), "{library:?}");
        let cited = |name: &str| rows.rows().find(|row| &*row.linked_name == name);
        // glibc's bits/setjmp2.h, GCC's cxxabi.h, unwind-cxx.h and bits/functexcept.h, Apple
        // Libc's stack_protector.c and bionic's __stack_chk_fail.cpp state these never return.
        let always = ["exit", "__cxa_throw", "_ZSt9terminatev", "_Unwind_Resume"];
        for name in always.into_iter().chain(named) {
            assert!(
                cited(name).is_some_and(|row| row.noreturn.never() && row.cited()),
                "{library:?} {name}"
            );
        }
    }
}

/// An uncited table states no tail: its rows are radare2's, `Unstated` until cited.
#[test]
fn an_uncited_table_states_no_tail() {
    for file in UNCITED {
        for line in table(file).lines() {
            assert!(!line.contains(".tail="), "{file}: {line}");
        }
    }
}

/// A row moved to a cited table leaves its old declaration: one fact has one owner.
#[test]
fn a_cited_row_is_declared_in_no_other_table() {
    let names = |file: &str| {
        rows(&table(file))
            .into_iter()
            .map(|row| row.0)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let posix = names("types-posix.sdb.txt");
    let glibc = names("types-glibc.sdb.txt");
    for other in ["types.sdb.txt", "types-cxx.sdb.txt", "types-linux.sdb.txt"] {
        let declared = names(other);
        for name in posix.iter().chain(&glibc) {
            assert!(
                !declared.contains(name),
                "`{name}` is also declared in {other}"
            );
        }
    }
    let both = posix.intersection(&glibc).collect::<Vec<_>>();
    assert!(both.is_empty(), "declared by both cited tables: {both:?}");
    let musl = names("types-musl.sdb.txt");
    let both = musl.intersection(&posix).collect::<Vec<_>>();
    assert!(both.is_empty(), "musl's cited rows also portable: {both:?}");
    for (cited, own) in [
        ("types-cxx-cited.sdb.txt", "types-cxx.sdb.txt"),
        ("types-darwin-cited.sdb.txt", "types-darwin.sdb.txt"),
        ("types-darwin-cited.sdb.txt", "types.sdb.txt"),
    ] {
        let (cited, own) = (names(cited), names(own));
        let both = cited.intersection(&own).collect::<Vec<_>>();
        assert!(both.is_empty(), "declared cited and uncited: {both:?}");
    }
    let bionic = names("types-bionic.sdb.txt");
    let android = names("types-android.sdb.txt");
    for table in [&android, &posix] {
        let both = bionic.intersection(table).collect::<Vec<_>>();
        assert!(
            both.is_empty(),
            "bionic's cited rows also declared: {both:?}"
        );
    }
}

/// A Microsoft row cites the reference page it is read from and the minimum version it states.
#[test]
fn a_microsoft_row_cites_its_page() {
    let rows = LibraryRows::embedded(CLibrary::Ucrt);
    let kernel32 = rows
        .rows()
        .filter(|row| row.library == LibraryId::Dll(Dll::Kernel32));
    let mut count = 0;
    for row in kernel32 {
        count += 1;
        let cited = &row.citation;
        assert!(
            cited.starts_with("Microsoft, <"),
            "{}: {cited}",
            row.linked_name
        );
        assert!(cited.contains("https://learn.microsoft.com/"), "{cited}");
        assert!(
            cited.ends_with(')'),
            "{}: no minimum version: {cited}",
            row.linked_name
        );
    }
    assert!(count >= 50, "{count} KERNEL32 rows");
    let exit = rows.row(LibraryId::Dll(Dll::Kernel32), "ExitProcess");
    assert!(exit.is_some_and(|row| row.noreturn.never()));
    // TerminateProcess returns unless its handle is the caller's own, which GetCurrentProcess yields.
    let kernel32 = |name| rows.row(LibraryId::Dll(Dll::Kernel32), name).expect(name);
    let terminate = kernel32("TerminateProcess");
    assert_eq!(terminate.noreturn, RowNoreturn::Stated(false));
    assert_eq!(
        terminate.halts_on,
        Some((0, Halt::Handle(Handle::CurrentProcess)))
    );
    assert_eq!(
        kernel32("GetCurrentProcess").yields,
        Some(Handle::CurrentProcess)
    );
    assert_eq!(kernel32("GetCurrentProcessId").yields, None);
    let printf = rows.row(LibraryId::Dll(Dll::Ucrt), "__stdio_common_vfprintf");
    let printf = printf.expect("UCRT's printf");
    assert_eq!(printf.tail.printf_format(), Some(2));
    // A glibc program reads no Windows row.
    let glibc = LibraryRows::embedded(CLibrary::Glibc);
    assert!(
        glibc
            .rows()
            .all(|row| !matches!(row.library, LibraryId::Dll(_)))
    );
}

/// The Windows type names read as Microsoft defines them: `DWORD` is 32 bits on x64, where
/// `long` is, and a handle is a pointer.
#[test]
fn a_windows_type_name_has_its_defined_width() {
    let rows = LibraryRows::embedded(CLibrary::Ucrt);
    let model = r2abi::CDataModel::of("x86", 64, CLibrary::Ucrt).expect("Microsoft x64");
    let heap_alloc = rows.find(&[LibraryId::Dll(Dll::Kernel32)], "HeapAlloc");
    let prototype = rows.prototype(heap_alloc.expect("HeapAlloc"));
    let bits = |index: usize| {
        let ty = prototype.parameters[index].ty;
        rows.graph().size_bits(ty, model)
    };
    assert_eq!((bits(0), bits(1), bits(2)), (Some(64), Some(32), Some(64)));
}

/// A pointer's own qualifier is no part of a prototype's type here, and a spelling that states one
/// would print as a `const` on the pointee: the rows leave it out.
#[test]
fn no_cited_row_spells_a_qualifier_on_a_pointer() {
    for (file, _) in CITED {
        for line in table(file).lines().filter(|line| line.contains(".arg.")) {
            let spelling = line.split_once('=').map_or("", |(_, spelling)| spelling);
            let spelling = spelling.split(',').next().unwrap_or_default();
            assert!(
                !spelling.contains("* const") && !spelling.contains("restrict"),
                "{file}: {line}"
            );
        }
    }
}

/// Every cited row reads whole on every C library, states a tail that fits its prototype, and
/// carries its citation; a format names a fixed `char` or `wchar_t` pointer.
#[test]
fn every_cited_row_states_a_tail_its_prototype_has() {
    for library in [
        CLibrary::Glibc,
        CLibrary::Bionic,
        CLibrary::LibSystem,
        CLibrary::Musl,
        CLibrary::Ucrt,
        CLibrary::Unknown,
    ] {
        let rows = LibraryRows::embedded(library);
        let graph = rows.graph();
        let cited = rows.rows().filter(|row| !row.citation.is_empty());
        let mut count = 0;
        for row in cited {
            count += 1;
            let prototype = rows.prototype(row);
            let name = &row.linked_name;
            let types = prototype.parameters.iter().map(|parameter| parameter.ty);
            for ty in types.chain([prototype.return_type]) {
                let refused = matches!(graph.get(ty), Some(r2abi::Type::Refused(_)));
                assert!(!refused, "{name} on {library:?}: {:?}", graph.get(ty));
            }
            let fixed = prototype.parameters.len();
            let spelling = |index: u8| {
                let parameter = prototype.parameters.get(usize::from(index));
                parameter.map(|parameter| parameter.spelling.as_written().to_owned())
            };
            match row.tail {
                Tail::None => assert!(!prototype.variadic, "{name}"),
                Tail::Unstated => panic!("{name}: a cited row states its tail"),
                Tail::Variadic => assert!(prototype.variadic, "{name}"),
                Tail::Format { index, .. } => {
                    assert!(prototype.variadic && usize::from(index) < fixed, "{name}");
                    let format = spelling(index).unwrap_or_default();
                    let narrow = format.ends_with(" char *");
                    assert!(narrow || format.ends_with("wchar_t *"), "{name}: {format}");
                }
                Tail::Flagged { index, then, .. } => {
                    assert!(prototype.variadic && usize::from(index) < fixed, "{name}");
                    assert_eq!(spelling(index).as_deref(), Some("int"), "{name}");
                    assert!(then > 0, "{name}");
                }
                Tail::VaList { index, format } => {
                    assert!(!prototype.variadic, "{name}");
                    assert_eq!(spelling(index).as_deref(), Some("va_list"), "{name}");
                    let format = format.map(|(at, _)| spelling(at).unwrap_or_default());
                    let names =
                        |format: &str| format.ends_with(" char *") || format.ends_with("wchar_t *");
                    assert!(format.is_none_or(|format| names(&format)), "{name}");
                }
            }
        }
        assert!(count > 80, "{library:?}: {count} cited rows");
    }
}

/// radare2 keys a row by the name with its underscores dropped, which no program links: those
/// keys are gone, and the linked names glibc exports are cited rows.
#[test]
fn a_row_is_keyed_by_the_name_a_program_links() {
    let glibc = LibraryRows::embedded(CLibrary::Glibc);
    for key in [
        "assert_fail",
        "errno_location",
        "libc_start_main",
        "cxa_throw",
        "cxa_finalize",
        "libc_init",
        "libc_init_array",
        "uClibc_main",
    ] {
        assert!(glibc.rows().all(|row| &*row.linked_name != key), "{key}");
    }
    let assert_fail = glibc.row(LibraryId::Glibc, "__assert_fail").expect("cited");
    assert!(assert_fail.noreturn.never());
    assert_eq!(assert_fail.tail, Tail::None);
    assert!(glibc.row(LibraryId::Glibc, "__errno_location").is_some());
    // error(3) exits on a nonzero status and returns on zero, so neither row is noreturn (D211).
    for name in ["error", "error_at_line"] {
        let row = glibc.row(LibraryId::Glibc, name).expect(name);
        assert_eq!(row.noreturn, RowNoreturn::Stated(false), "{name}");
        assert_eq!(row.halts_on, Some((0, Halt::NonZero)), "{name}");
    }
    // D151's last two: libio's `__overflow` and glibc's `wcwidth` are cited, fixed prototypes.
    for (name, parameters) in [("__overflow", 2), ("wcwidth", 1)] {
        let row = glibc.row(LibraryId::Glibc, name).expect(name);
        assert_eq!(row.tail, Tail::None, "{name}");
        assert_eq!(glibc.prototype(row).parameters.len(), parameters, "{name}");
    }
    let libsystem = LibraryRows::embedded(CLibrary::LibSystem);
    assert!(
        libsystem
            .rows()
            .all(|row| &*row.linked_name != "assert_fail")
    );
}

/// glibc's `open` family reads its mode where `__OPEN_NEEDS_MODE` holds, its bits per architecture;
/// another library states only `...`, and `prctl` is `...` (RULING 2.2, 2.3).
#[test]
fn only_glibc_counts_the_mode_open_reads() {
    use r2abi::{FlagBits, FlagTest};
    let glibc = LibraryRows::embedded(CLibrary::Glibc);
    for (name, index) in [("open", 1), ("open64", 1), ("openat", 2)] {
        let row = glibc.row(LibraryId::Glibc, name).expect(name);
        assert_eq!(
            row.tail,
            Tail::Flagged {
                index,
                test: FlagTest::OpenNeedsMode,
                then: 1
            },
            "{name}"
        );
    }
    let prctl = glibc.row(LibraryId::Glibc, "prctl").expect("prctl");
    assert_eq!(prctl.tail, Tail::Variadic);
    let bionic = LibraryRows::embedded(CLibrary::Bionic);
    let open = bionic
        .find(CLibrary::Bionic.scope(), "open")
        .expect("bionic open");
    assert_eq!(open.tail, Tail::Variadic);
    let musl = LibraryRows::embedded(CLibrary::Musl);
    let open = musl
        .find(CLibrary::Musl.scope(), "open")
        .expect("musl open");
    assert_eq!(open.tail, Tail::Variadic);
    let test = FlagTest::OpenNeedsMode;
    let bits = |library, arch, width| test.bits(library, arch, width);
    let x86 = FlagBits {
        any: 0o100,
        all: 0o20200000,
    };
    let arm = FlagBits {
        any: 0o100,
        all: 0o20040000,
    };
    assert_eq!(bits(CLibrary::Glibc, "x86", 64), Some(x86));
    assert_eq!(bits(CLibrary::Glibc, "arm", 64), Some(arm));
    assert_eq!(bits(CLibrary::Glibc, "x86", 32), None);
    assert_eq!(bits(CLibrary::Bionic, "arm", 64), None);
}

/// A callback slot a cited row spells returns `void` (S30); radare2's `func` states no return, so
/// its code returns a refused node, never `void`.
#[test]
fn a_cited_callback_slot_returns_void_and_func_states_no_return() {
    let rows = LibraryRows::embedded(CLibrary::Glibc);
    let graph = rows.graph();
    let slot = |library: r2abi::LibraryId, name: &str, index: usize| {
        let row = rows.row(library, name).unwrap_or_else(|| panic!("{name}"));
        let prototype = rows.prototype(row);
        prototype.parameters[index].code_returns(graph)
    };
    let portable = r2abi::LibraryId::Portable;
    for (name, index) in [("atexit", 0), ("at_quick_exit", 0), ("signal", 1)] {
        assert_eq!(
            slot(portable, name, index),
            Some(r2abi::TypeId::VOID),
            "{name}"
        );
    }
    let on_exit = slot(r2abi::LibraryId::Glibc, "on_exit", 0);
    assert_eq!(on_exit, Some(r2abi::TypeId::VOID));
    let cxa = slot(r2abi::LibraryId::CxxRuntime, "__cxa_atexit", 0);
    assert_eq!(cxa, Some(r2abi::TypeId::VOID));
    let init = slot(r2abi::LibraryId::Glibc, "__libc_start_main", 3).expect("a code pointer");
    assert!(matches!(graph.get(init), Some(r2abi::Type::Refused(_))));
}

/// LSB's `__libc_start_main` passes `main`'s `int` to `exit`: its slot reads four integer bytes
/// (D227's ELF half); `func` and a data pointer read nothing a slot states.
#[test]
fn a_cited_slot_returning_int_reads_its_integer_bytes() {
    let rows = LibraryRows::embedded(CLibrary::Glibc);
    let graph = rows.graph();
    let row = rows
        .row(LibraryId::Glibc, "__libc_start_main")
        .expect("cited");
    assert!(
        row.citation.contains("LSB-Core-generic 5.0"),
        "{}",
        row.citation
    );
    let parameters = &rows.prototype(row).parameters;
    let read = |index: usize| parameters[index].code_result(graph);
    assert_eq!(read(0), Some(r2abi::ResultRead::Integer { bytes: 4 }));
    assert_eq!(read(3), None);
    assert_eq!(read(6), None);
    let atexit = rows.row(LibraryId::Portable, "atexit").expect("cited");
    let handler = rows.prototype(atexit).parameters[0].code_result(graph);
    assert_eq!(handler, Some(r2abi::ResultRead::Nothing));
    // musl's `libc_start_main_stage2` runs `exit(main(argc, argv, envp))` (D227).
    let musl = LibraryRows::embedded(CLibrary::Musl);
    let row = musl
        .row(LibraryId::Musl, "__libc_start_main")
        .expect("cited");
    assert!(row.citation.contains("musl"), "{}", row.citation);
    let main = musl.prototype(row).parameters[0].code_result(musl.graph());
    assert_eq!(main, Some(r2abi::ResultRead::Integer { bytes: 4 }));
}

/// D448, D449: a row a header states is cited where it binds; `ioctl` and `ptrace` stay variadic,
/// `objc_msgSend` unstated, and each uncited list stays at the count the moves leave.
#[test]
fn the_rows_a_header_states_are_cited_where_they_bind() {
    let glibc = LibraryRows::embedded(CLibrary::Glibc);
    let cited = |rows: &LibraryRows, library, name: &str| {
        let row = rows.row(library, name).unwrap_or_else(|| panic!("{name}"));
        assert!(row.cited(), "{name}");
        row.tail
    };
    assert_eq!(cited(&glibc, LibraryId::Glibc, "dcgettext"), Tail::None);
    assert!(glibc.row(LibraryId::Portable, "dcgettext").is_none());
    for name in ["ioctl", "ptrace"] {
        assert_eq!(
            cited(&glibc, LibraryId::Glibc, name),
            Tail::Variadic,
            "{name}"
        );
    }
    assert_eq!(
        cited(&glibc, LibraryId::CxxRuntime, "__cxa_finalize"),
        Tail::None
    );
    let libsystem = LibraryRows::embedded(CLibrary::LibSystem);
    assert_eq!(cited(&libsystem, LibraryId::LibSystem, "qsort"), Tail::None);
    assert_eq!(
        cited(&libsystem, LibraryId::LibSystem, "ioctl"),
        Tail::Variadic
    );
    let msg_send = libsystem.row(LibraryId::Objc, "objc_msgSend");
    assert_ne!(msg_send.map(|row| row.tail), Some(Tail::None));
    let listed = table("uncited-rows.txt");
    let count = |heading: &str| {
        let section = listed.split("\n# ").find(|s| s.starts_with(heading));
        let lines = section.unwrap_or_default().lines().skip(1);
        lines.filter(|line| line.contains(" | ")).count()
    };
    assert!(count("types.sdb.txt,") <= 55, "{}", count("types.sdb.txt,"));
    assert!(count("types-linux.sdb.txt,") <= 3);
    assert!(count("types-cxx.sdb.txt,") <= 42);
}

/// Each data object row cites the header line that declares it, and binds only in its library.
#[test]
fn every_object_row_cites_its_header_line() {
    let text = table("objects.txt");
    let rows = (text.lines().map(str::trim))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect::<Vec<_>>();
    assert!(rows.len() >= 5, "{rows:?}");
    for row in &rows {
        let fields = row.split('|').map(str::trim).collect::<Vec<_>>();
        assert_eq!(fields.len(), 4, "{row}");
        assert!(fields[3].contains(".h:"), "{row}");
    }
    let glibc = LibraryRows::embedded(CLibrary::Glibc);
    assert!(
        glibc
            .object("stderr")
            .is_some_and(|row| row.citation.contains("stdio.h:151"))
    );
    assert!(
        LibraryRows::embedded(CLibrary::Musl)
            .object("stderr")
            .is_none()
    );
}

/// A C library's own headers are its scope less the C++ runtime's, which another library ships.
#[test]
fn a_c_library_s_headers_are_its_scope_without_the_cxx_runtime() {
    for library in [
        CLibrary::Glibc,
        CLibrary::Bionic,
        CLibrary::Musl,
        CLibrary::LibSystem,
        CLibrary::Ucrt,
        CLibrary::Unknown,
    ] {
        let scope = library
            .scope()
            .iter()
            .filter(|id| **id != LibraryId::CxxRuntime);
        assert_eq!(
            library.headers(),
            scope.copied().collect::<Vec<_>>(),
            "{library:?}"
        );
    }
    assert_eq!(
        CLibrary::Glibc.headers(),
        [LibraryId::Glibc, LibraryId::Portable]
    );
}

/// Each release's rows are read only for a program that needs its soname, cite a header line at
/// the release's tag and read every type they spell (D701, D667).
#[test]
fn a_release_row_cites_its_header_line_at_the_tag() {
    let releases = [
        (
            Release::Readline,
            "readline, <readline/",
            "@readline-7.0",
            84,
        ),
        (Release::Zlib, "zlib, <zlib.h>", "@v1.2.13", 28),
        (Release::Expat, "Expat, <expat.h>", "@R_2_5_0", 36),
        (Release::Pcre2, "PCRE2, <pcre2.h>", "@pcre2-10.42", 19),
        (
            Release::Selinux,
            "libselinux, <selinux/selinux.h>",
            "@3.5",
            7,
        ),
    ];
    for (release, source, tag, rows_stated) in releases {
        let mut rows = LibraryRows::embedded(CLibrary::Glibc);
        let id = LibraryId::Release(release);
        let read = |rows: &LibraryRows| rows.rows().filter(|row| row.library == id).count();
        assert_eq!(
            read(&rows),
            0,
            "{release:?} is read only for a program that needs it"
        );
        rows.read_releases([release, release]);
        assert_eq!(read(&rows), rows_stated, "{release:?}");
        assert_eq!(Release::of_soname(release_soname(release)), Some(release));
        assert_eq!(
            release.scope(),
            [id],
            "{release:?} binds its own table alone"
        );
        for row in rows.rows().filter(|row| row.library == id) {
            let (name, cited) = (&row.linked_name, &row.citation);
            assert!(cited.starts_with(source), "{name}: {cited}");
            assert!(cited.ends_with(tag), "{name}: {cited}");
            let variadic = matches!(&**name, "gzprintf");
            let tail = if variadic { Tail::Variadic } else { Tail::None };
            assert_eq!(row.tail, tail, "{name}");
            let prototype = rows.prototype(row);
            let types = (prototype.parameters.iter().map(|parameter| parameter.ty))
                .chain([prototype.return_type]);
            for ty in types {
                let read = rows.graph().get(ty);
                assert!(
                    !matches!(read, Some(r2abi::Type::Refused(_))),
                    "{name}: {read:?}"
                );
            }
        }
    }
    let mut rows = LibraryRows::embedded(CLibrary::Glibc);
    rows.read_releases([Release::Readline]);
    let using_history = rows.row(LibraryId::Release(Release::Readline), "using_history");
    assert!(using_history.is_some_and(|row| row.citation.contains("history.h:71@")));
    // The 8-bit PCRE2 library links each name with its code-unit suffix.
    rows.read_releases([Release::Pcre2]);
    let pcre2 = rows.row(LibraryId::Release(Release::Pcre2), "pcre2_match_8");
    let pcre2 = pcre2.map(|row| rows.prototype(row).parameters.len());
    assert_eq!(pcre2, Some(7));
}

fn release_soname(release: Release) -> &'static str {
    match release {
        Release::Readline => "libreadline.so.7",
        Release::Zlib => "libz.so.1",
        Release::Expat => "libexpat.so.1",
        Release::Pcre2 => "libpcre2-8.so.0",
        Release::Selinux => "libselinux.so.1",
    }
}

/// The function a quoted declaration declares: the first lower-case identifier followed by `(`
/// or by a parameter macro's `((` (`compress OF((`, `readline PARAMS((`).
fn declared_name(declaration: &str) -> Option<&str> {
    let mut tokens = Vec::new();
    let mut rest = declaration;
    while let Some(first) = rest.chars().next() {
        let length = if first.is_ascii_alphabetic() || first == '_' {
            rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len())
        } else {
            first.len_utf8()
        };
        let (token, after) = rest.split_at(length);
        if !token.trim().is_empty() {
            tokens.push(token);
        }
        rest = after;
    }
    let macro_name = |token: &str| token.bytes().all(|b| b.is_ascii_uppercase() || b == b'_');
    (0..tokens.len())
        .map(|at| (tokens[at], &tokens[at + 1..]))
        .find_map(|(token, next)| {
            let named = token.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && token.bytes().any(|b| b.is_ascii_lowercase());
            let called = next.first() == Some(&"(")
                || (next.len() >= 3 && macro_name(next[0]) && next[1..3] == ["(", "("]);
            (named && called).then_some(token)
        })
}

/// Each release row's comment quotes the header line its `.cite=` names, and that line declares
/// the row's function (or, for a suffixed linked name, the name its comment says it links) (D667).
#[test]
fn a_release_row_quotes_the_declaration_it_cites() {
    for file in [
        "types-readline.sdb.txt",
        "types-zlib.sdb.txt",
        "types-expat.sdb.txt",
        "types-pcre2.sdb.txt",
        "types-selinux.sdb.txt",
    ] {
        let text = table(file);
        for (name, comment, _) in rows(&text) {
            let key = format!("func.{name}.cite=");
            let cite = (text.lines().map(str::trim))
                .find_map(|line| line.strip_prefix(key.as_str()))
                .unwrap_or_else(|| panic!("{file}: `{name}` cites no line"));
            let line = cite.split('@').next().unwrap_or(cite);
            let quoted = comment
                .split_once(&format!("{line}: `"))
                .and_then(|(_, after)| after.split_once('`'))
                .map(|(declaration, _)| declaration)
                .unwrap_or_else(|| panic!("{file}: `{name}` quotes no `{line}`: {comment}"));
            let declared = declared_name(quoted)
                .unwrap_or_else(|| panic!("{file}: `{name}` quotes no declaration: {quoted}"));
            let linked =
                comment.contains(&format!("(linked `{name}`")) && name.starts_with(declared);
            assert!(
                declared == name || linked,
                "{file}: `{name}` cites {line}, which declares `{declared}`"
            );
        }
    }
}

/// DecBench's glibc imports that had no row cite their header line at glibc-2.39 (D667).
#[test]
fn decbench_s_glibc_imports_cite_their_header_line() {
    let rows = LibraryRows::embedded(CLibrary::Glibc);
    for (name, arity, line) in [
        ("re_set_syntax", 1, "posix/regex.h:552@glibc-2.39"),
        ("re_compile_pattern", 3, "posix/regex.h:562@glibc-2.39"),
        ("re_search", 6, "posix/regex.h:578@glibc-2.39"),
        ("re_match", 5, "posix/regex.h:599@glibc-2.39"),
        ("clock_gettime", 2, "time/time.h:289@glibc-2.39"),
    ] {
        let row = rows.row(LibraryId::Glibc, name).expect(name);
        assert!(row.citation.ends_with(line), "{name}: {}", row.citation);
        assert_eq!(rows.prototype(row).parameters.len(), arity, "{name}");
        assert_eq!(row.tail, Tail::None, "{name}");
        // Each parameter is passed by value as a scalar or a pointer: none is an opaque tag.
        for parameter in &rows.prototype(row).parameters {
            let read = rows.graph().resolved(parameter.ty);
            let scalar = matches!(
                read,
                Some(r2abi::Type::Scalar(_) | r2abi::Type::Pointer { .. })
            );
            assert!(scalar, "{name}: {read:?}");
        }
    }
}

/// A typedef whose width a build option the soname does not state decides is stated only where
/// `long` is 64 bits (data/README.md, "Configured typedefs").
#[test]
fn a_configured_typedef_is_stated_only_where_every_configuration_agrees() {
    use r2abi::CDataModel;
    let mut rows = LibraryRows::embedded(CLibrary::Glibc);
    rows.read_releases([Release::Expat, Release::Readline]);
    let returned = |release, name: &str, model: &CDataModel| {
        let row = rows.row(LibraryId::Release(release), name).expect(name);
        let prototype = rows.prototype(row);
        let spelled = rows.graph().spelled(prototype.return_type).expect(name);
        let bits = rows.graph().size_bits(prototype.return_type, model);
        (spelled.as_type().to_owned(), bits)
    };
    let i386 = CDataModel::of("x86", 32, CLibrary::Glibc).expect("SysV i386");
    let arm = CDataModel::of("arm", 32, CLibrary::Glibc).expect("AAPCS32");
    let x86_64 = CDataModel::of("x86-64", 64, CLibrary::Glibc).expect("SysV x86-64");
    let aarch64 = CDataModel::of("arm", 64, CLibrary::Glibc).expect("AAPCS64");
    let configured = [
        (Release::Expat, "XML_GetCurrentLineNumber", "XML_Size"),
        (Release::Expat, "XML_GetCurrentColumnNumber", "XML_Size"),
        (Release::Expat, "XML_GetCurrentByteIndex", "XML_Index"),
        (Release::Readline, "history_get_time", "time_t"),
    ];
    for (release, name, typedef) in configured {
        for model in [i386, arm] {
            assert_eq!(returned(release, name, model), (typedef.to_owned(), None));
        }
        for model in [x86_64, aarch64] {
            assert_eq!(
                returned(release, name, model),
                (typedef.to_owned(), Some(64))
            );
        }
    }
    // A row spelling no configured typedef keeps its width on every data model.
    let count = returned(Release::Expat, "XML_GetSpecifiedAttributeCount", i386);
    assert_eq!(count, ("int".to_owned(), Some(32)));
}
