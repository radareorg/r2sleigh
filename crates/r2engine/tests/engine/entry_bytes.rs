//! A call's read is a read of an entry register only where a byte of what it reads can still come
//! from that register (ROADMAP D971, doc/adr-cold-closure.md "D971 as built").

use crate::common;

use common::{BASE, Literal};
use r2engine::program::OpenProgram;

/// `f` adds two doubles, `g` two floats and `h` reads ESI; every other function calls one of them.
const X86: &[u8] = &[
    0xf2, 0x0f, 0x58, 0xc1, // 1000 addsd xmm0, xmm1
    0xc3, // 1004 ret
    0x90, // 1005 nop
    0x90, // 1006 nop
    0x90, // 1007 nop
    0x90, // 1008 nop
    0x90, // 1009 nop
    0x90, // 100a nop
    0x90, // 100b nop
    0x90, // 100c nop
    0x90, // 100d nop
    0x90, // 100e nop
    0x90, // 100f nop
    0x48, 0x83, 0xec, 0x08, // 1010 sub rsp, 0x8
    0xf2, 0x0f, 0x10, 0x07, // 1014 movsd xmm0, qword ptr [rdi]
    0xf2, 0x0f, 0x10, 0x4f, 0x08, // 1018 movsd xmm1, qword ptr [rdi + 0x8]
    0xe8, 0xde, 0xff, 0xff, 0xff, // 101d call 0x1000
    0x48, 0x83, 0xc4, 0x08, // 1022 add rsp, 0x8
    0xc3, // 1026 ret
    0x90, // 1027 nop
    0x90, // 1028 nop
    0x90, // 1029 nop
    0x90, // 102a nop
    0x90, // 102b nop
    0x90, // 102c nop
    0x90, // 102d nop
    0x90, // 102e nop
    0x90, // 102f nop
    0xf3, 0x0f, 0x58, 0xc1, // 1030 addss xmm0, xmm1
    0xc3, // 1034 ret
    0x90, // 1035 nop
    0x90, // 1036 nop
    0x90, // 1037 nop
    0x90, // 1038 nop
    0x90, // 1039 nop
    0x90, // 103a nop
    0x90, // 103b nop
    0x90, // 103c nop
    0x90, // 103d nop
    0x90, // 103e nop
    0x90, // 103f nop
    0x48, 0x83, 0xec, 0x08, // 1040 sub rsp, 0x8
    0xf3, 0x0f, 0x10, 0x07, // 1044 movss xmm0, dword ptr [rdi]
    0xf3, 0x0f, 0x10, 0x4f, 0x04, // 1048 movss xmm1, dword ptr [rdi + 0x4]
    0xe8, 0xde, 0xff, 0xff, 0xff, // 104d call 0x1030
    0x48, 0x83, 0xc4, 0x08, // 1052 add rsp, 0x8
    0xc3, // 1056 ret
    0x90, // 1057 nop
    0x90, // 1058 nop
    0x90, // 1059 nop
    0x90, // 105a nop
    0x90, // 105b nop
    0x90, // 105c nop
    0x90, // 105d nop
    0x90, // 105e nop
    0x90, // 105f nop
    0x8d, 0x46, 0x01, // 1060 lea eax, [rsi + 0x1]
    0xc3, // 1063 ret
    0x90, // 1064 nop
    0x90, // 1065 nop
    0x90, // 1066 nop
    0x90, // 1067 nop
    0x90, // 1068 nop
    0x90, // 1069 nop
    0x90, // 106a nop
    0x90, // 106b nop
    0x90, // 106c nop
    0x90, // 106d nop
    0x90, // 106e nop
    0x90, // 106f nop
    0x48, 0x83, 0xec, 0x08, // 1070 sub rsp, 0x8
    0x8b, 0x37, // 1074 mov esi, dword ptr [rdi]
    0xe8, 0xe5, 0xff, 0xff, 0xff, // 1076 call 0x1060
    0x48, 0x83, 0xc4, 0x08, // 107b add rsp, 0x8
    0xc3, // 107f ret
    0x48, 0x83, 0xec, 0x08, // 1080 sub rsp, 0x8
    0x40, 0xb6, 0x01, // 1084 mov sil, 0x1
    0xe8, 0xd4, 0xff, 0xff, 0xff, // 1087 call 0x1060
    0x48, 0x83, 0xc4, 0x08, // 108c add rsp, 0x8
    0xc3, // 1090 ret
    0x90, // 1091 nop
    0x90, // 1092 nop
    0x90, // 1093 nop
    0x90, // 1094 nop
    0x90, // 1095 nop
    0x90, // 1096 nop
    0x90, // 1097 nop
    0x90, // 1098 nop
    0x90, // 1099 nop
    0x90, // 109a nop
    0x90, // 109b nop
    0x90, // 109c nop
    0x90, // 109d nop
    0x90, // 109e nop
    0x90, // 109f nop
    0x48, 0x83, 0xec, 0x08, // 10a0 sub rsp, 0x8
    0x85, 0xff, // 10a4 test edi, edi
    0x74, 0x04, // 10a6 je 0x10ac
    0xf2, 0x0f, 0x10, 0x0a, // 10a8 movsd xmm1, qword ptr [rdx]
    0xf2, 0x0f, 0x10, 0x02, // 10ac movsd xmm0, qword ptr [rdx]
    0xe8, 0x4b, 0xff, 0xff, 0xff, // 10b0 call 0x1000
    0x48, 0x83, 0xc4, 0x08, // 10b5 add rsp, 0x8
    0xc3, // 10b9 ret
    0x90, // 10ba nop
    0x90, // 10bb nop
    0x90, // 10bc nop
    0x90, // 10bd nop
    0x90, // 10be nop
    0x90, // 10bf nop
    0x48, 0x83, 0xec, 0x08, // 10c0 sub rsp, 0x8
    0x85, 0xff, // 10c4 test edi, edi
    0x74, 0x06, // 10c6 je 0x10ce
    0xf2, 0x0f, 0x10, 0x0a, // 10c8 movsd xmm1, qword ptr [rdx]
    0xeb, 0x05, // 10cc jmp 0x10d3
    0xf2, 0x0f, 0x10, 0x4a, 0x08, // 10ce movsd xmm1, qword ptr [rdx + 0x8]
    0xf2, 0x0f, 0x10, 0x02, // 10d3 movsd xmm0, qword ptr [rdx]
    0xe8, 0x24, 0xff, 0xff, 0xff, // 10d7 call 0x1000
    0x48, 0x83, 0xc4, 0x08, // 10dc add rsp, 0x8
    0xc3, // 10e0 ret
    0x90, // 10e1 nop
    0x90, // 10e2 nop
    0x90, // 10e3 nop
    0x90, // 10e4 nop
    0x90, // 10e5 nop
    0x90, // 10e6 nop
    0x90, // 10e7 nop
    0x90, // 10e8 nop
    0x90, // 10e9 nop
    0x90, // 10ea nop
    0x90, // 10eb nop
    0x90, // 10ec nop
    0x90, // 10ed nop
    0x90, // 10ee nop
    0x90, // 10ef nop
    0x53, // 10f0 push rbx
    0x48, 0x89, 0xfb, // 10f1 mov rbx, rdi
    0xf2, 0x0f, 0x10, 0x03, // 10f4 movsd xmm0, qword ptr [rbx]
    0xf2, 0x0f, 0x10, 0x4b, 0x08, // 10f8 movsd xmm1, qword ptr [rbx + 0x8]
    0xe8, 0xfe, 0xfe, 0xff, 0xff, // 10fd call 0x1000
    0x48, 0x83, 0xeb, 0x08, // 1102 sub rbx, 0x8
    0x75, 0xec, // 1106 jne 0x10f4
    0x5b, // 1108 pop rbx
    0xc3, // 1109 ret
    0x90, // 110a nop
    0x90, // 110b nop
    0x90, // 110c nop
    0x90, // 110d nop
    0x90, // 110e nop
    0x90, // 110f nop
    0x48, 0x83, 0xec, 0x08, // 1110 sub rsp, 0x8
    0x0f, 0x16, 0x07, // 1114 movhps xmm0, qword ptr [rdi] # xmm0 = xmm0[0,1],mem[0,1]
    0xf2, 0x0f, 0x10, 0x0f, // 1117 movsd xmm1, qword ptr [rdi]
    0xe8, 0xe0, 0xfe, 0xff, 0xff, // 111b call 0x1000
    0x48, 0x83, 0xc4, 0x08, // 1120 add rsp, 0x8
    0xc3, // 1124 ret
    0x90, // 1125 nop
    0x90, // 1126 nop
    0x90, // 1127 nop
    0x90, // 1128 nop
    0x90, // 1129 nop
    0x90, // 112a nop
    0x90, // 112b nop
    0x90, // 112c nop
    0x90, // 112d nop
    0x90, // 112e nop
    0x90, // 112f nop
    0x48, 0x83, 0xec, 0x08, // 1130 sub rsp, 0x8
    0x85, 0xf6, // 1134 test esi, esi
    0x74, 0x06, // 1136 je 0x113e
    0xf2, 0x0f, 0x10, 0x07, // 1138 movsd xmm0, qword ptr [rdi]
    0xeb, 0x09, // 113c jmp 0x1147
    0x66, 0x0f, 0xef, 0xc0, // 113e pxor xmm0, xmm0
    0xf2, 0x48, 0x0f, 0x2a, 0x07, // 1142 cvtsi2sd xmm0, qword ptr [rdi]
    0xf2, 0x0f, 0x10, 0x0f, // 1147 movsd xmm1, qword ptr [rdi]
    0xe8, 0xb0, 0xfe, 0xff, 0xff, // 114b call 0x1000
    0x48, 0x83, 0xc4, 0x08, // 1150 add rsp, 0x8
    0xc3, // 1154 ret
    0x90, // 1155 nop
    0x90, // 1156 nop
    0x90, // 1157 nop
    0x90, // 1158 nop
    0x90, // 1159 nop
    0x90, // 115a nop
    0x90, // 115b nop
    0x90, // 115c nop
    0x90, // 115d nop
    0x90, // 115e nop
    0x90, // 115f nop
    0x48, 0x83, 0xec, 0x08, // 1160 sub rsp, 0x8
    0xf2, 0x0f, 0x10, 0x1f, // 1164 movsd xmm3, qword ptr [rdi]
    0x66, 0x0f, 0x14, 0xd8, // 1168 unpcklpd xmm3, xmm0
    0x0f, 0x28, 0xc3, // 116c movaps xmm0, xmm3
    0xf2, 0x0f, 0x10, 0x0f, // 116f movsd xmm1, qword ptr [rdi]
    0xe8, 0x88, 0xfe, 0xff, 0xff, // 1173 call 0x1000
    0x48, 0x83, 0xc4, 0x08, // 1178 add rsp, 0x8
    0xc3, // 117c ret
];

const X86_FUNCTIONS: &[(&str, u64, u64)] = &[
    ("f", BASE, 0x10),
    ("load", BASE + 0x10, 0x20),
    ("g", BASE + 0x30, 0x10),
    ("single", BASE + 0x40, 0x20),
    ("h", BASE + 0x60, 0x10),
    ("word", BASE + 0x70, 0x10),
    ("low", BASE + 0x80, 0x20),
    ("join", BASE + 0xa0, 0x20),
    ("both", BASE + 0xc0, 0x30),
    ("loop", BASE + 0xf0, 0x20),
    ("high", BASE + 0x110, 0x15),
    ("convert", BASE + 0x130, 0x25),
    ("upper", BASE + 0x160, 0x1d),
];

/// `f` adds two doubles; every other function calls it.
const A64: &[u8] = &[
    0x00, 0x28, 0x61, 0x1e, // 1000 fadd d0, d0, d1
    0xc0, 0x03, 0x5f, 0xd6, // 1004 ret
    0x1f, 0x20, 0x03, 0xd5, // 1008 nop
    0x1f, 0x20, 0x03, 0xd5, // 100c nop
    0xfd, 0x7b, 0xbf, 0xa9, // 1010 stp x29, x30, [sp, #-0x10]!
    0x00, 0x00, 0x40, 0xfd, // 1014 ldr d0, [x0]
    0x01, 0x04, 0x40, 0xfd, // 1018 ldr d1, [x0, #0x8]
    0xf9, 0xff, 0xff, 0x97, // 101c bl 0x1000
    0xfd, 0x7b, 0xc1, 0xa8, // 1020 ldp x29, x30, [sp], #0x10
    0xc0, 0x03, 0x5f, 0xd6, // 1024 ret
    0xfd, 0x7b, 0xbf, 0xa9, // 1028 stp x29, x30, [sp, #-0x10]!
    0xf5, 0xff, 0xff, 0x97, // 102c bl 0x1000
    0xfd, 0x7b, 0xc1, 0xa8, // 1030 ldp x29, x30, [sp], #0x10
    0xc0, 0x03, 0x5f, 0xd6, // 1034 ret
];

const A64_FUNCTIONS: &[(&str, u64, u64)] = &[
    ("f", BASE, 0x10),
    ("load", BASE + 0x10, 0x18),
    ("pass", BASE + 0x28, 0x10),
];

/// The parameter list `name` prints.
fn parameters(program: Literal, functions: &[(&str, u64, u64)], name: &str) -> String {
    let at = (functions.iter().find(|(held, ..)| *held == name)).map(|(_, at, _)| *at);
    let mut open = OpenProgram::of(program);
    open.analyse_program().expect("it surveys");
    let text = open.rendered(at.expect("a function")).expect("it renders");
    let text = text.response.output.into_text();
    let start = format!(" {name}(");
    let header = (text.lines()).find(|line| line.contains(&start) && !line.ends_with(';'));
    let header = header.unwrap_or_else(|| panic!("no {name} in {text}"));
    header
        .split_once(&start)
        .expect("found above")
        .1
        .to_string()
}

fn x86(name: &str) -> String {
    parameters(Literal::of_code(X86, X86_FUNCTIONS), X86_FUNCTIONS, name)
}

fn a64(name: &str) -> String {
    let program = Literal::of_code(A64, A64_FUNCTIONS).in_aarch64();
    parameters(program, A64_FUNCTIONS, name)
}

/// A load that writes the whole register leaves no byte of the entry value, however many writes
/// the lift makes of it, at a join of two such writes and in a loop.
#[test]
fn a_register_written_whole_hands_on_no_entry_value() {
    for name in ["load", "both", "loop", "convert"] {
        let list = x86(name);
        assert!(!list.contains("double"), "{name}: {list}");
    }
    assert!(!x86("single").contains("float"), "{}", x86("single"));
    let list = a64("load");
    assert!(!list.contains("double"), "{list}");
}

/// UNPCKLPD puts the caller's double in the upper half of XMM0; the callee reads the lower one.
#[test]
fn an_entry_value_outside_the_bytes_read_is_no_parameter() {
    let list = x86("upper");
    assert!(!list.contains("double"), "{list}");
}

/// The arity skeleton of the function `name` of `X86`.
fn skeleton(name: &str) -> std::sync::Arc<r2ssa::arity::AritySkeleton> {
    let at = (X86_FUNCTIONS.iter().find(|(held, ..)| *held == name)).map(|(_, at, _)| *at);
    let mut open = OpenProgram::of(Literal::of_code(X86, X86_FUNCTIONS));
    let prepared = open.prepared(at.expect("a function")).expect("it prepares");
    let artifact = prepared.artifact().shared_artifact();
    let boundary = artifact.facts().body_boundary.as_ref();
    (boundary.and_then(|boundary| boundary.skeleton.clone())).expect("a skeleton")
}

/// Without XMM0 in its row a body is broken where MOVHPS keeps the caller's lower half, which the
/// callee's slot holds, and where UNPCKLPD leaves the caller's double above that slot: a floor.
#[test]
fn a1_names_a_lost_slot_whose_bytes_the_callee_reads() {
    use r2ssa::arity::{CalleeArity, WITNESS, settle, uncontained};
    use r2ssa::body_boundary::SlotId;
    use r2ssa::dense::DenseId;
    for (name, read) in [("high", true), ("upper", false)] {
        let body = skeleton(name);
        let float = (body.registers.iter())
            .position(|(class, _)| *class == r2source::convention::SlotClass::Float)
            .expect("a float slot");
        let [xmm0, xmm1] = [0, 1].map(|at| SlotId::from_index(float + at));
        // What `f` states: it reads XMM0 and XMM1 and nothing else.
        let mut stated = CalleeArity::nothing(body.registers.len());
        for slot in [xmm0, xmm1] {
            stated.reads.insert(slot);
            stated.homes.insert(slot);
            stated.may_read.as_mut().expect("bounded").insert(slot);
        }
        let states = |entry| (entry == BASE).then(|| stated.clone());
        let mut settled = settle(&body, &states);
        assert!(settled.may_read.contains(xmm0), "{name}");
        assert_eq!(settled.uses[float].proves(), read, "{name}");
        let above = (settled.floor.iter().flat_map(|floor| floor.causes()))
            .any(|cause| matches!(cause, r2source::SourceFloorCause::HandedAbove(_)));
        assert_eq!(above, !read, "{name}");
        let silent = uncontained(&body, &settled, &states);
        assert!(silent.is_none_or(|found| found.is_empty()), "{name}");
        settled.may_read.remove(xmm0);
        let found = uncontained(&body, &settled, &states);
        assert_eq!(found.is_some(), WITNESS);
        if let Some(found) = found {
            let lost = [(r2ssa::CallSiteId(0), vec![float])];
            assert_eq!(found.handed, lost, "{name}");
        }
    }
}

/// A 32-bit write clears the upper half of its register.
#[test]
fn a_write_that_clears_the_rest_hands_on_no_entry_value() {
    let list = x86("word");
    assert!(list.contains("arg0") && !list.contains("arg1"), "{list}");
}

/// The bytes a write leaves, and the path that writes nothing, are still the caller's.
#[test]
fn a_register_written_in_part_or_on_one_path_hands_on_its_entry_value() {
    assert!(x86("low").contains("arg1"), "{}", x86("low"));
    // XMM0 is loaded on both paths; only XMM1 may still hold the caller's value.
    let list = x86("join");
    assert!(list.contains("unread_f64 arg3, double arg4"), "{list}");
    // MOVHPS writes the upper half of XMM0 and leaves the double below it.
    assert_eq!(x86("high").matches("double").count(), 1, "{}", x86("high"));
    assert_eq!(a64("pass").matches("double").count(), 2, "{}", a64("pass"));
}
