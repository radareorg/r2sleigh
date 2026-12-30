//! What a declaration states about a slot reaches the rendering: declared pointers, a counted tail,
//! a stripped parameter's structure (ROADMAP D261 to D264, S28).

use crate::common;

use common::{Literal, PLT_CALLER, plt_then};
use r2engine::program::{Libc, OpenProgram, PlatformEvidence};

fn rendered(literal: Literal, at: u64) -> String {
    OpenProgram::of(literal)
        .rendered(at)
        .expect("it renders")
        .response
        .output
        .into_text()
}

/// `f(path) { return open(path, 0); }` after `.plt`.
const OPEN_READING: [u8; 0x32] = plt_then(&[
    0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
    0x31, 0xf6, // 1024 xor esi, esi
    0x31, 0xc0, // 1026 xor eax, eax
    0xe8, 0xe3, 0xff, 0xff, 0xff, // 1028 call stub
    0x48, 0x83, 0xc4, 0x08, // 102d add rsp, 8
    0xc3, // 1031 ret
]);

/// `f(path) { return open(path, O_CREAT | O_WRONLY, 0644); }` after `.plt`.
const OPEN_CREATING: [u8; 0x3a] = plt_then(&[
    0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
    0xbe, 0x41, 0x00, 0x00, 0x00, // 1024 mov esi, 0x41
    0xba, 0xa4, 0x01, 0x00, 0x00, // 1029 mov edx, 0644
    0x31, 0xc0, // 102e xor eax, eax
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1030 call stub
    0x48, 0x83, 0xc4, 0x08, // 1035 add rsp, 8
    0xc3, // 1039 ret
]);

/// `f(path, flags) { return open(path, flags); }` after `.plt`: the flag is the caller's own.
const OPEN_FORWARDING: [u8; 0x30] = plt_then(&[
    0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
    0x31, 0xc0, // 1024 xor eax, eax
    0xe8, 0xe5, 0xff, 0xff, 0xff, // 1026 call stub
    0x48, 0x83, 0xc4, 0x08, // 102b add rsp, 8
    0xc3, // 102f ret
]);

/// `f(name) { return prctl(PR_SET_NAME, name); }` after `.plt`.
const PRCTL_NAMING: [u8; 0x38] = plt_then(&[
    0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
    0x48, 0x89, 0xfe, // 1024 mov rsi, rdi
    0xbf, 0x0f, 0x00, 0x00, 0x00, // 1027 mov edi, 15
    0x31, 0xc0, // 102c xor eax, eax
    0xe8, 0xdd, 0xff, 0xff, 0xff, // 102e call stub
    0x48, 0x83, 0xc4, 0x08, // 1033 add rsp, 8
    0xc3, // 1037 ret
]);

fn on(libc: Libc, import: &str, code: &'static [u8]) -> String {
    let literal = Literal::plt_wrapped(import, code);
    rendered(
        literal.running_on(&[PlatformEvidence::Interpreter(libc)]),
        PLT_CALLER,
    )
}

/// glibc's `open` reads its mode only under `__OPEN_NEEDS_MODE` (glibc 2.39 `<fcntl.h>`,
/// `open64.c`): a constant flag without `O_CREAT` passes two arguments, one with it three.
#[test]
fn a_constant_flag_counts_the_mode_open_reads() {
    let reading = on(Libc::Glibc, "open", &OPEN_READING);
    let arguments = common::call_arguments(&reading, "open");
    assert_eq!(arguments.map(|a| a.len()), Some(2), "{reading}");
    // `open` declares its slot, not the caller's variable (D884).
    assert!(
        reading.contains("(r2sleigh_unproven_u64 arg0)"),
        "{reading}"
    );
    let creating = on(Libc::Glibc, "open", &OPEN_CREATING);
    let arguments = common::call_arguments(&creating, "open").unwrap_or_default();
    assert_eq!(arguments.len(), 3, "{creating}");
    assert!(
        arguments[2].contains("0x1a4") || arguments[2].contains("420"),
        "{creating}"
    );
}

/// A flag the call does not fix counts nothing, and bionic and musl, whose bodies nobody cited,
/// state only `...`: each call stays residual (RULING 2.3).
#[test]
fn an_uncounted_open_tail_stays_residual() {
    let forwarding = on(Libc::Glibc, "open", &OPEN_FORWARDING);
    assert_eq!(
        common::call_arguments(&forwarding, "open"),
        None,
        "{forwarding}"
    );
    for libc in [Libc::Bionic, Libc::Musl] {
        let other = on(libc, "open", &OPEN_CREATING);
        assert_eq!(common::call_arguments(&other, "open"), None, "{other}");
        assert!(
            other.contains("variadic, its argument count unproven"),
            "{other}"
        );
    }
}

/// glibc declares `int prctl(int, ...)` and its body reads by option, which no row counts: the
/// call is residual (RULING 2.2), where radare2's five fixed parameters rendered it.
#[test]
fn prctl_states_only_its_ellipsis() {
    let naming = on(Libc::Glibc, "prctl", &PRCTL_NAMING);
    assert_eq!(common::call_arguments(&naming, "prctl"), None, "{naming}");
}

/// pigz `free_pool` stripped, cut down: `free(pool->head->link); return pool->made;`. The field at
/// 8 was a pointer to a word of no stated sign, so the structure stayed undefined (D74).
const POOL: [u8; 0x3f] = plt_then(&[
    0x55, // 1020 push rbp
    0x53, // 1021 push rbx
    0x48, 0x83, 0xec, 0x08, // 1022 sub rsp, 8
    0x48, 0x89, 0xfd, // 1026 mov rbp, rdi
    0x48, 0x8b, 0x5f, 0x08, // 1029 mov rbx, [rdi + 8]
    0x48, 0x8b, 0x3b, // 102d mov rdi, [rbx]
    0xe8, 0xdb, 0xff, 0xff, 0xff, // 1030 call stub (free)
    0x8b, 0x45, 0x1c, // 1035 mov eax, [rbp + 0x1c]
    0x48, 0x83, 0xc4, 0x08, // 1038 add rsp, 8
    0x5b, // 103c pop rbx
    0x5d, // 103d pop rbp
    0xc3, // 103e ret
]);

#[test]
fn a_stripped_parameter_whose_accesses_lay_out_a_structure_points_to_it() {
    let text = rendered(Literal::plt_wrapped("free", &POOL), PLT_CALLER);
    let at = format!("fcn_{PLT_CALLER:x}(");
    let header = text
        .lines()
        .find(|line| line.contains(&at))
        .unwrap_or_default();
    assert!(header.contains("(struct "), "{text}");
    assert!(text.contains("->f_1c"), "{text}");
}

/// `f(stream) { return fclose(stream); }` after `.plt`, stripped.
const CLOSING: [u8; 0x2e] = plt_then(&[
    0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
    0xe8, 0xe7, 0xff, 0xff, 0xff, // 1024 call stub
    0x48, 0x83, 0xc4, 0x08, // 1029 add rsp, 8
    0xc3, // 102d ret
]);

/// A stripped caller's parameter handed unchanged to `fclose(FILE *)` stays its width: the call
/// states `fclose`'s own variable (D71 A2, D884).
#[test]
fn a_parameter_handed_to_a_declared_pointer_stays_its_width() {
    let text = on(Libc::Glibc, "fclose", &CLOSING);
    let at = format!("fcn_{PLT_CALLER:x}(");
    let header = text
        .lines()
        .find(|line| line.contains(&at))
        .unwrap_or_default();
    let parameters = common::parameters(header);
    assert_eq!(parameters.len(), 1, "{text}");
    assert_eq!(parameters[0].0, "r2sleigh_unproven_u64", "{text}");
}

/// `f(p) { return memset(p, 0, (size_t)p); }` after `.plt`: one value at a declared pointer and a
/// declared `size_t`.
const MEMSET_SELF: [u8; 0x33] = plt_then(&[
    0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
    0x48, 0x89, 0xfa, // 1024 mov rdx, rdi
    0x31, 0xf6, // 1027 xor esi, esi
    0xe8, 0xe2, 0xff, 0xff, 0xff, // 1029 call stub
    0x48, 0x83, 0xc4, 0x08, // 102e add rsp, 8
    0xc3, // 1032 ret
]);

/// `f(p) { return fputs((const char *)p, (FILE *)p); }` after `.plt`: two declared pointees.
const FPUTS_SELF: [u8; 0x31] = plt_then(&[
    0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
    0x48, 0x89, 0xfe, // 1024 mov rsi, rdi
    0xe8, 0xe4, 0xff, 0xff, 0xff, // 1027 call stub
    0x48, 0x83, 0xc4, 0x08, // 102c add rsp, 8
    0xc3, // 1030 ret
]);

/// `f(x) { return g(x); }` and `g(x) { return x + 1; }`: `g`'s slot is a recovered width.
const RECOVERED_CALLEE: [u8; 0x18] = [
    0x48, 0x83, 0xec, 0x08, // 1000 sub rsp, 8
    0xe8, 0x07, 0x00, 0x00, 0x00, // 1004 call g
    0x48, 0x83, 0xc4, 0x08, // 1009 add rsp, 8
    0xc3, // 100d ret
    0xcc, 0xcc, // 100e
    0x48, 0x89, 0xf8, // 1010 g: mov rax, rdi
    0x48, 0x83, 0xc0, 0x01, // 1013 add rax, 1
    0xc3, // 1017 ret
];

fn header_parameters(text: &str, name: &str) -> Vec<(String, String)> {
    let at = format!("{name}(");
    let header = text
        .lines()
        .find(|line| line.contains(&at))
        .unwrap_or_default();
    common::parameters(header)
}

/// Default deny (D262): a value a declaration also types as no pointer is unproven (D862); two
/// declared pointees meet at no type; a slot only a recovered width bounds stays that width.
#[test]
fn a_declared_pointer_types_a_parameter_only_where_no_declaration_disputes_it() {
    let memset = on(Libc::Glibc, "memset", &MEMSET_SELF);
    let parameters = header_parameters(&memset, &format!("fcn_{PLT_CALLER:x}"));
    assert_eq!(
        parameters.first().map(|p| p.0.as_str()),
        Some("r2sleigh_unproven_u64"),
        "{memset}"
    );
    assert!(
        memset.contains("parameter 0 is unproven (ClassConflict)"),
        "{memset}"
    );
    let fputs = on(Libc::Glibc, "fputs", &FPUTS_SELF);
    let parameters = header_parameters(&fputs, &format!("fcn_{PLT_CALLER:x}"));
    assert_eq!(
        parameters.first().map(|p| p.0.as_str()),
        Some("r2sleigh_unproven_u64"),
        "{fputs}"
    );
    let functions = [("f", 0x1000, 14), ("g", 0x1010, 8)];
    let recovered = rendered(Literal::of_code(&RECOVERED_CALLEE, &functions), 0x1000);
    let parameters = header_parameters(&recovered, "f");
    assert_eq!(
        parameters.first().map(|p| p.0.as_str()),
        Some("r2sleigh_unproven_u64"),
        "{recovered}"
    );
}

/// `f(path) { struct stat buf; return stat(path, &buf); }` after `.plt`.
const STATTING: [u8; 0x37] = plt_then(&[
    0x48, 0x81, 0xec, 0x98, 0x00, 0x00, 0x00, // 1020 sub rsp, 0x98
    0x48, 0x89, 0xe6, // 1027 mov rsi, rsp
    0xe8, 0xe1, 0xff, 0xff, 0xff, // 102a call stub
    0x48, 0x81, 0xc4, 0x98, 0x00, 0x00, 0x00, // 102f add rsp, 0x98
    0xc3, // 1036 ret
]);

/// POSIX `int stat(const char *, struct stat *)` (D263): the record is declared incomplete, the
/// path is cast to the declared slot, and the buffer is the frame's address.
#[test]
fn a_cited_record_pointer_is_declared_and_passed() {
    let text = on(Libc::Glibc, "stat", &STATTING);
    assert!(text.contains("struct stat;"), "{text}");
    assert!(
        text.contains("int32_t stat(const char*, struct stat*);"),
        "{text}"
    );
    let arguments = common::call_arguments(&text, "stat").unwrap_or_default();
    assert_eq!(arguments.len(), 2, "{text}");
    assert!(arguments[0].starts_with("(const char*)"), "{text}");
    assert!(arguments[0].contains("arg0"), "{text}");
    assert!(arguments[1].contains("frame"), "{text}");
}

/// find `check_option_combinations`, cut down: `while (p) p = p->next; strlen((char *)p);`. The
/// argument merges the entry value and a load, so no declared slot types the parameter (D262).
const NULL_HANDED_ON: [u8; 0x3c] = plt_then(&[
    0x48, 0x83, 0xec, 0x08, // 1020 sub rsp, 8
    0x48, 0x85, 0xff, // 1024 test rdi, rdi
    0x74, 0x09, // 1027 je 0x1032
    0x48, 0x8b, 0x7f, 0x08, // 1029 mov rdi, [rdi + 8]
    0x48, 0x85, 0xff, // 102d test rdi, rdi
    0x75, 0xf7, // 1030 jne 0x1029
    0xe8, 0xd9, 0xff, 0xff, 0xff, // 1032 call stub
    0x48, 0x83, 0xc4, 0x08, // 1037 add rsp, 8
    0xc3, // 103b ret
]);

#[test]
fn a_declared_pointer_types_only_the_entry_value_itself() {
    let text = on(Libc::Glibc, "strlen", &NULL_HANDED_ON);
    let parameters = header_parameters(&text, &format!("fcn_{PLT_CALLER:x}"));
    assert_eq!(parameters.len(), 1, "{text}");
    assert!(!parameters[0].0.contains("char"), "{text}");
}

/// `fputs((const char *)p, (FILE *)p); fputs((const char *)p, 0);`: `const char *`, `FILE *`,
/// then `const char *` again; the conflict states no pointee whatever bound follows (D262).
const FPUTS_TWICE: [u8; 0x38] = plt_then(&[
    0x53, // 1020 push rbx
    0x48, 0x89, 0xfb, // 1021 mov rbx, rdi
    0x48, 0x89, 0xfe, // 1024 mov rsi, rdi
    0xe8, 0xe4, 0xff, 0xff, 0xff, // 1027 call stub
    0x48, 0x89, 0xdf, // 102c mov rdi, rbx
    0x31, 0xf6, // 102f xor esi, esi
    0xe8, 0xda, 0xff, 0xff, 0xff, // 1031 call stub
    0x5b, // 1036 pop rbx
    0xc3, // 1037 ret
]);

#[test]
fn a_conflict_between_declared_pointees_stays_one() {
    let text = on(Libc::Glibc, "fputs", &FPUTS_TWICE);
    let parameters = header_parameters(&text, &format!("fcn_{PLT_CALLER:x}"));
    assert_eq!(
        parameters.first().map(|p| p.0.as_str()),
        Some("r2sleigh_unproven_u64"),
        "{text}"
    );
}

/// `int i_call(int x) { return isalpha(x) + 1; }` after `.plt`: `x` moves through `rbx` and is
/// handed on whole, never read.
const I_CALL: [u8; 0x32] = plt_then(&[
    0x53, // 1020 push rbx
    0x48, 0x89, 0xfb, // 1021 mov rbx, rdi
    0x48, 0x89, 0xdf, // 1024 mov rdi, rbx
    0xe8, 0xe4, 0xff, 0xff, 0xff, // 1027 call stub
    0x83, 0xc0, 0x01, // 102c add eax, 1
    0x5b, // 102f pop rbx
    0xc3, // 1030 ret
    0xcc, // 1031
]);

/// D266 rule 2: a value handed to a declared `int` slot is read at that slot's width, so the
/// formal is 32 bits, never the register's 64.
#[test]
fn a_value_handed_to_a_declared_int_is_as_wide_as_the_int() {
    let text = on(Libc::Glibc, "isalpha", &I_CALL);
    let parameters = header_parameters(&text, &format!("fcn_{PLT_CALLER:x}"));
    assert_eq!(parameters.len(), 1, "{text}");
    assert!(parameters[0].0.contains("32"), "{text}");
}

/// `I_CALL`, then `g(x)` where `g` reads all of `rdi`: the second call reads the whole register.
const I_CALL_THEN_WHOLE: [u8; 0x3c] = plt_then(&[
    0x53, // 1020 push rbx
    0x48, 0x89, 0xfb, // 1021 mov rbx, rdi
    0x48, 0x89, 0xdf, // 1024 mov rdi, rbx
    0xe8, 0xe4, 0xff, 0xff, 0xff, // 1027 call stub
    0x48, 0x89, 0xdf, // 102c mov rdi, rbx
    0xe8, 0x04, 0x00, 0x00, 0x00, // 102f call g
    0x5b, // 1034 pop rbx
    0xc3, // 1035 ret
    0xcc, 0xcc, // 1036
    0x48, 0x89, 0xf8, // 1038 g: mov rax, rdi
    0xc3, // 103b ret
]);

/// D266 rule 2 is default-deny: a call that takes the same value whole keeps the formal 64 bits.
#[test]
fn a_value_also_handed_whole_keeps_its_register_width() {
    let text = on(Libc::Glibc, "isalpha", &I_CALL_THEN_WHOLE);
    let parameters = header_parameters(&text, &format!("fcn_{PLT_CALLER:x}"));
    assert_eq!(parameters.len(), 1, "{text}");
    assert!(parameters[0].0.contains("64"), "{text}");
}

/// `I_CALL`, then `(*g)(x)` through `rsi`: nothing states what the indirect callee reads.
const I_CALL_THEN_INDIRECT: [u8; 0x33] = plt_then(&[
    0x53, // 1020 push rbx
    0x48, 0x89, 0xfb, // 1021 mov rbx, rdi
    0x48, 0x89, 0xdf, // 1024 mov rdi, rbx
    0xe8, 0xe4, 0xff, 0xff, 0xff, // 1027 call stub
    0x48, 0x89, 0xdf, // 102c mov rdi, rbx
    0xff, 0xd6, // 102f call rsi
    0x5b, // 1031 pop rbx
    0xc3, // 1032 ret
]);

/// D366 default-deny: a call no interface states reads its argument register whole
/// (`HeldArgumentLanes`' `All`), so the value it is handed keeps its 64 bits.
#[test]
fn a_value_also_handed_to_an_unstated_callee_keeps_its_register_width() {
    let text = on(Libc::Glibc, "isalpha", &I_CALL_THEN_INDIRECT);
    let parameters = header_parameters(&text, &format!("fcn_{PLT_CALLER:x}"));
    assert!(
        parameters.first().is_some_and(|p| p.0.contains("64")),
        "{text}"
    );
}

/// `int main(char *argc, char **argv) { return 0; }`, as its declaration states it.
const MAIN_RETURNING_ZERO: &[u8] = &[
    0x31, 0xc0, // 1000 xor eax, eax
    0xc3, // 1002 ret
];

/// D396: a function named `main` keeps the signature its declaration states: the name retypes no
/// parameter and adds no `envp` (AGENTS 6).
#[test]
fn main_keeps_its_declared_signature() {
    use r2abi::{Parameter, Prototype, Scalar, ScalarKind, Type, TypeGraph, Width};
    let mut graph = TypeGraph::new();
    let int = graph.add(Type::Scalar(Scalar {
        kind: ScalarKind::Signed,
        width: Width::Bits(32),
        name: Some("int".to_owned()),
    }));
    let char = graph.add(Type::Scalar(Scalar {
        kind: ScalarKind::Signed,
        width: Width::Bits(8),
        name: Some("char".to_owned()),
    }));
    let char_pointer = graph.add(Type::Pointer { target: char });
    let char_pointers = graph.add(Type::Pointer {
        target: char_pointer,
    });
    let prototype = Prototype {
        name: "main".to_owned(),
        parameters: vec![
            Parameter::new(char_pointer, "char *", Some("argc")),
            Parameter::new(char_pointers, "char **", Some("argv")),
        ],
        returns: "int".into(),
        return_type: int,
        ..Prototype::default()
    };
    let mut declarations = r2abi::Declarations::new(graph);
    declarations.declare_function(common::BASE, prototype);
    let functions = [("main", common::BASE, MAIN_RETURNING_ZERO.len() as u64)];
    let literal = Literal::of_code(MAIN_RETURNING_ZERO, &functions).with_declarations(declarations);
    let text = rendered(literal, common::BASE);
    assert!(text.contains("(char* argc, char** argv)"), "{text}");
    assert!(!text.contains("envp"), "{text}");
}

/// `T last(const T *s, int n) { return s[n]; }` as clang writes it: `movsxd rax, esi;
/// movzx eax, byte [rdi+rax]; ret`. A `char` result is the loaded byte, as a `signed char` one is.
#[test]
fn a_char_result_renders_as_a_signed_char_one() {
    use r2abi::{Parameter, Prototype, Scalar, ScalarKind, Type, TypeGraph, Width};
    const LAST: &[u8] = &[0x48, 0x63, 0xc6, 0x0f, 0xb6, 0x04, 0x07, 0xc3];
    let last = |kind, bits, name: &str| {
        let mut graph = TypeGraph::new();
        let mut scalar = |kind, width, name: &str| {
            graph.add(Type::Scalar(Scalar {
                kind,
                width: Width::Bits(width),
                name: Some(name.to_owned()),
            }))
        };
        let (byte, int) = (
            scalar(kind, bits, name),
            scalar(ScalarKind::Signed, 32, "int"),
        );
        let bytes = graph.add(Type::Pointer { target: byte });
        let prototype = Prototype {
            name: "last".to_owned(),
            parameters: vec![
                Parameter::new(bytes, "s", Some("s")),
                Parameter::new(int, "int", Some("n")),
            ],
            returns: name.into(),
            return_type: byte,
            ..Prototype::default()
        };
        let mut declarations = r2abi::Declarations::new(graph);
        declarations.declare_function(common::BASE, prototype);
        let functions = [("last", common::BASE, LAST.len() as u64)];
        let literal = Literal::of_code(LAST, &functions).with_declarations(declarations);
        rendered(literal, common::BASE)
    };
    let signed = last(ScalarKind::Signed, 8, "signed char");
    assert!(
        signed.contains("return (int8_t)r2sleigh_load_u8("),
        "{signed}"
    );
    let plain = last(ScalarKind::PlainChar, 8, "char");
    assert!(
        plain.starts_with("char last(char* s, int32_t n)"),
        "{plain}"
    );
    assert_eq!(plain.replace("char", "int8_t"), signed);
}

/// `T` as `int` and as `char *` in one interface: a name bound to two structures names neither, so
/// each parameter renders its own structure in either order (D487).
#[test]
fn a_name_bound_to_two_structures_names_neither() {
    use r2abi::{Parameter, Prototype, Scalar, ScalarKind, Type, TypeGraph, Width};
    let header = |swapped: bool| {
        let mut graph = TypeGraph::new();
        let int = graph.add(Type::Scalar(Scalar {
            kind: ScalarKind::Signed,
            width: Width::Bits(32),
            name: Some("int".to_owned()),
        }));
        let char = graph.add(Type::Scalar(Scalar {
            kind: ScalarKind::Signed,
            width: Width::Bits(8),
            name: Some("char".to_owned()),
        }));
        let char_pointer = graph.add(Type::Pointer { target: char });
        let int_t = graph.add(Type::Typedef {
            name: "T".to_owned(),
            target: int,
        });
        let pointer_t = graph.add(Type::Typedef {
            name: "T".to_owned(),
            target: char_pointer,
        });
        let mut parameters = vec![
            Parameter::new(int_t, "T", Some("count")),
            Parameter::new(pointer_t, "T", Some("text")),
        ];
        if swapped {
            parameters.reverse();
        }
        let prototype = Prototype {
            name: "pair".to_owned(),
            parameters,
            returns: "int".into(),
            return_type: int,
            ..Prototype::default()
        };
        let mut declarations = r2abi::Declarations::new(graph);
        declarations.declare_function(common::BASE, prototype);
        let functions = [("pair", common::BASE, MAIN_RETURNING_ZERO.len() as u64)];
        let literal =
            Literal::of_code(MAIN_RETURNING_ZERO, &functions).with_declarations(declarations);
        let text = rendered(literal, common::BASE);
        let header = text.lines().next().expect("a header").to_owned();
        (header, text)
    };
    let (declared, text) = header(false);
    assert!(declared.contains("(int32_t count, char* text)"), "{text}");
    assert!(!declared.contains("T "), "{text}");
    let (swapped, text) = header(true);
    assert!(swapped.contains("(char* text, int32_t count)"), "{text}");
}

/// An unversioned import beside other needed libraries binds the one whose cited headers declare
/// it, and the rendering states the premise; without its soname the call stays undeclared (D701).
#[test]
fn an_unversioned_import_binds_the_one_library_whose_headers_declare_it() {
    let premise = "(assuming header-linkage)";
    let readline = ["libreadline.so.7", "libc.so.6"];
    let linked = Literal::plt_wrapped("using_history", &CLOSING).needing(&readline);
    let text = rendered(linked, PLT_CALLER);
    assert!(text.contains("using_history();"), "{text}");
    assert!(text.contains(premise), "{text}");
    let unlinked = Literal::plt_wrapped("using_history", &CLOSING);
    let unlinked = rendered(unlinked.needing(&["libedit.so.2", "libc.so.6"]), PLT_CALLER);
    assert!(!unlinked.contains("using_history();"), "{unlinked}");
    assert!(!unlinked.contains(premise), "{unlinked}");
    // The C library alone binds as it did, with no premise.
    let alone = Literal::plt_wrapped("fclose", &CLOSING).needing(&["libc.so.6"]);
    assert!(!rendered(alone, PLT_CALLER).contains(premise));
    // A cited "never" bound beside a library no header states holds under the premise: bionic's
    // `__stack_chk_fail` beside `libselinux.so` (mtk-su `0x7258`).
    let canary = Literal::plt_wrapped("__stack_chk_fail", &CLOSING)
        .running_on(&[PlatformEvidence::Interpreter(Libc::Bionic)])
        .needing(&["libselinux.so", "libc.so"]);
    let text = rendered(canary, PLT_CALLER);
    assert!(
        text.contains("1 call never returns (assuming header-linkage)"),
        "{text}"
    );
}
