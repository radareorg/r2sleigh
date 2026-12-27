//! Records laid out from each access's place, span by span (doc/adr-memory-places.md, D643).

use crate::common;

use common::{BASE, Literal};
use r2engine::program::OpenProgram;

/// `f` at `BASE`, `len` bytes, rendered after `aa`.
fn rendered(code: &'static [u8], len: u64) -> String {
    let program = Literal::of_code(code, &[("f", BASE, len)]);
    let mut open = OpenProgram::of(program);
    open.analyse_program().expect("it surveys");
    let rendering = open.rendered(BASE).expect("it renders");
    rendering.response.output.into_text()
}

/// `int f(struct s *p, long i) { return p->a + p->b + p->c[i]; }`, `a` 4 bytes at 0, `b` 1 at 8.
const INDEXED_BESIDE_FIELDS: &[u8] = &[
    0x8b, 0x07, // 1000 mov eax, [rdi]
    0x0f, 0xb6, 0x57, 0x08, // 1002 movzx edx, byte [rdi + 8]
    0x01, 0xd0, // 1006 add eax, edx
    0x03, 0x44, 0xb7, 0x10, // 1008 add eax, [rdi + rsi*4 + 0x10]
    0xc3, // 100c ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, // 100d padding
];

/// `{4@0, 8@8}` read, and the 16 bytes at 0 copied to `rsi`: the copy is a span over both.
const SPAN: &[u8] = &[
    0x8b, 0x07, // 1000 mov eax, [rdi]
    0x48, 0x03, 0x47, 0x08, // 1002 add rax, [rdi + 8]
    0x0f, 0x10, 0x0f, // 1006 movups xmm1, [rdi]
    0x0f, 0x11, 0x0e, // 1009 movups [rsi], xmm1
    0xc3, // 100c ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, // 100d padding
];

/// `{8@0, 4@4}`: the 8-byte read starts inside no member but before `f_4`; it alone is refused.
const INTERIOR: &[u8] = &[
    0x48, 0x8b, 0x07, // 1000 mov rax, [rdi]
    0x03, 0x47, 0x04, // 1003 add eax, [rdi + 4]
    0xc3, // 1006 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1007 padding
];

/// `argv[1] + argv[2] + argv[3]`: one width, as much an array as a record.
const ARGV: &[u8] = &[
    0x48, 0x8b, 0x47, 0x08, // 1000 mov rax, [rdi + 8]
    0x48, 0x03, 0x47, 0x10, // 1004 add rax, [rdi + 0x10]
    0x48, 0x03, 0x47, 0x18, // 1008 add rax, [rdi + 0x18]
    0xc3, // 100c ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, // 100d padding
];

/// ADR test 1: one indexed access no longer refuses the parameter's constant fields.
#[test]
fn an_indexed_access_leaves_the_constant_fields_members() {
    let text = rendered(INDEXED_BESIDE_FIELDS, 0xd);
    assert!(text.contains("&arg0->f_0"), "{text}");
    assert!(text.contains("&arg0->f_8"), "{text}");
}

/// ADR test 2: a wide copy over members leaves both members standing; the record states it a
/// span at `f_0` (r2types `records::tests`), spelled at the member's address by D671.
#[test]
fn a_copy_over_members_leaves_the_members() {
    let text = rendered(SPAN, 0xd);
    assert!(text.contains("&arg0->f_0"), "{text}");
    assert!(text.contains("&arg0->f_8"), "{text}");
    assert!(
        text.contains("    r2sleigh_unproven_u8 _pad_4[4];"),
        "{text}"
    );
}

/// ADR test 2: an access that starts before a member is refused alone; the member stands.
#[test]
fn an_interior_access_refuses_only_itself() {
    let text = rendered(INTERIOR, 0x7);
    assert!(text.contains("&arg0->f_4"), "{text}");
    assert!(!text.contains("&arg0->f_0"), "{text}");
}

/// ADR test 7: `argv[1..3]` is one width and lays out no record.
#[test]
fn argv_lays_out_no_record() {
    let text = rendered(ARGV, 0xd);
    assert!(!text.contains("struct fcn_"), "{text}");
}

/// `q = p->f_38; q->f_1, q->f_8 read, q->f_10 written`: `q`'s record (ADR test 4, D644).
const LOADED: &[u8] = &[
    0x48, 0x8b, 0x47, 0x38, // 1000 mov rax, [rdi + 0x38]
    0x8b, 0x48, 0x08, // 1004 mov ecx, [rax + 8]
    0x0f, 0xb6, 0x50, 0x01, // 1007 movzx edx, byte [rax + 1]
    0x48, 0x89, 0x48, 0x10, // 100b mov [rax + 0x10], rcx
    0x01, 0xd0, // 100f add eax, edx
    0xc3, // 1011 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1012 padding
];

/// The same reads through a pointer the caller left on the stack: no store proven to reach it.
const RELOADED: &[u8] = &[
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1000 mov rax, [rsp + 8]
    0x8b, 0x48, 0x08, // 1005 mov ecx, [rax + 8]
    0x0f, 0xb6, 0x50, 0x01, // 1008 movzx edx, byte [rax + 1]
    0x01, 0xd1, // 100c add ecx, edx
    0x89, 0xc8, // 100e mov eax, ecx
    0xc3, // 1010 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1011 padding
];

/// `p = c ? p->next : p; return p->a`: the parameter and the pointer its field holds merge, so
/// the record's pointer field leads back to it (ADR test 6, refusing half).
const LIST_STEP: &[u8] = &[
    0x48, 0x8b, 0x47, 0x08, // 1000 mov rax, [rdi + 8]
    0x8b, 0x08, // 1004 mov ecx, [rax]
    0x85, 0xf6, // 1006 test esi, esi
    0x74, 0x03, // 1008 je 0x100d
    0x48, 0x89, 0xc7, // 100a mov rdi, rax
    0x0f, 0xb6, 0x07, // 100d movzx eax, byte [rdi]
    0x01, 0xc8, // 1010 add eax, ecx
    0xc3, // 1012 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1013 padding
];

/// ADR test 4: a pointer loaded from a parameter's field has a record; its accesses are members.
#[test]
fn a_pointer_loaded_from_a_field_has_a_record() {
    let text = rendered(LOADED, 0x12);
    for member in ["f_1;", "f_8;", "f_10;"] {
        assert!(text.contains(member), "{member}: {text}");
    }
    assert!(text.contains("->f_8)"), "{text}");
}

/// ADR test 5: a pointer reloaded from a slot no proven store reaches has no record.
#[test]
fn a_reloaded_pointer_with_no_proven_store_has_no_record() {
    let text = rendered(RELOADED, 0x11);
    assert!(!text.contains("->f_"), "{text}");
}

/// ADR test 6: a record whose pointer field leads back to it is refused, with the reason.
#[test]
fn a_record_its_pointer_field_leads_back_to_is_refused() {
    let text = rendered(LIST_STEP, 0x13);
    assert!(!text.contains("->f_"), "{text}");
    assert!(text.contains("(Recursive)"), "{text}");
}

/// `s = p->f_8; d = p->f_10; movsb; s->f_4, d->f_8 read`: two loaded records whose first access is
/// one instruction, each with its own layout.
const ONE_FIRST_ACCESS: &[u8] = &[
    0x48, 0x89, 0xf8, // 1000 mov rax, rdi
    0x48, 0x8b, 0x70, 0x08, // 1003 mov rsi, [rax + 8]
    0x48, 0x8b, 0x78, 0x10, // 1007 mov rdi, [rax + 0x10]
    0x49, 0x89, 0xf0, // 100b mov r8, rsi
    0x49, 0x89, 0xf9, // 100e mov r9, rdi
    0xa4, // 1011 movsb
    0x41, 0x8b, 0x40, 0x04, // 1012 mov eax, [r8 + 4]
    0x49, 0x03, 0x41, 0x08, // 1016 add rax, [r9 + 8]
    0xc3, // 101a ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 101b padding
];

/// Two loaded records first accessed by one instruction get two tags, and each keeps its layout.
#[test]
fn two_records_first_accessed_by_one_instruction_keep_their_own_layouts() {
    let text = rendered(ONE_FIRST_ACCESS, 0x1b);
    assert!(text.contains("struct fcn_1000_at_1011 {"), "{text}");
    assert!(text.contains("struct fcn_1000_at_1011_1 {"), "{text}");
    assert!(text.contains("tmp_1003_8_1)->f_4"), "{text}");
    assert!(text.contains("tmp_1007_8_1)->f_8"), "{text}");
    assert!(!text.contains("tmp_1003_8_1)->f_8"), "{text}");
}

/// `g` returns; `f` spills `p` to `[rsp + 8]`, calls `g`, reloads `p` and reads `p->f_8`
/// (a byte) and `p->f_10` (a dword).
const SPILLED_ACROSS_A_CALL: &[u8] = &[
    0xc3, // 1000 g: ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x48,
    0x83, 0xec, 0x18, // 1010 f: sub rsp, 0x18
    0x48, 0x89, 0x7c, 0x24, 0x08, // 1014 mov [rsp + 8], rdi
    0xe8, 0xe2, 0xff, 0xff, 0xff, // 1019 call g
    0x48, 0x8b, 0x44, 0x24, 0x08, // 101e mov rax, [rsp + 8]
    0x0f, 0xb6, 0x48, 0x08, // 1023 movzx ecx, byte [rax + 8]
    0x03, 0x48, 0x10, // 1027 add ecx, [rax + 0x10]
    0x89, 0xc8, // 102a mov eax, ecx
    0x48, 0x83, 0xc4, 0x18, // 102c add rsp, 0x18
    0xc3, // 1030 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1031 padding
];

/// D731: the address pass reads no callee, so a spill survives a call only by promotion: `g`
/// is handed no frame address, its slot is promoted and the reload stays the parameter.
#[test]
fn a_spill_a_call_leaves_alone_stays_the_parameter() {
    let program = Literal::of_code(
        SPILLED_ACROSS_A_CALL,
        &[("g", BASE, 1), ("f", BASE + 0x10, 0x21)],
    );
    let mut open = OpenProgram::of(program);
    open.analyse_program().expect("it surveys");
    let text = open
        .rendered(BASE + 0x10)
        .expect("it renders")
        .response
        .output
        .into_text();
    assert!(text.contains("&arg0->f_8"), "{text}");
    assert!(text.contains("&arg0->f_10"), "{text}");
}

/// `f` of [`SPILLED_ACROSS_A_CALL`] reading the slot at two widths, so it stays in memory.
const MIXED_SPILL_ACROSS_A_CALL: &[u8] = &[
    0xc3, // 1000 g: ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x48,
    0x83, 0xec, 0x18, // 1010 f: sub rsp, 0x18
    0x48, 0x89, 0x7c, 0x24, 0x08, // 1014 mov [rsp + 8], rdi
    0xe8, 0xe2, 0xff, 0xff, 0xff, // 1019 call g
    0x8b, 0x54, 0x24, 0x08, // 101e mov edx, [rsp + 8]
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1022 mov rax, [rsp + 8]
    0x0f, 0xb6, 0x48, 0x08, // 1027 movzx ecx, byte [rax + 8]
    0x03, 0x48, 0x10, // 102b add ecx, [rax + 0x10]
    0x01, 0xd1, // 102e add ecx, edx
    0x89, 0xc8, // 1030 mov eax, ecx
    0x48, 0x83, 0xc4, 0x18, // 1032 add rsp, 0x18
    0xc3, // 1036 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1037 padding
];

/// [`MIXED_SPILL_ACROSS_A_CALL`] holding the slot's address in `r10`, which no argument names.
const MIXED_SPILL_HELD_ACROSS_A_CALL: &[u8] = &[
    0xc3, // 1000 g: ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x48,
    0x83, 0xec, 0x18, // 1010 f: sub rsp, 0x18
    0x48, 0x89, 0x7c, 0x24, 0x08, // 1014 mov [rsp + 8], rdi
    0x4c, 0x8d, 0x54, 0x24, 0x08, // 1019 lea r10, [rsp + 8]
    0xe8, 0xdd, 0xff, 0xff, 0xff, // 101e call g
    0x8b, 0x54, 0x24, 0x08, // 1023 mov edx, [rsp + 8]
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1027 mov rax, [rsp + 8]
    0x0f, 0xb6, 0x48, 0x08, // 102c movzx ecx, byte [rax + 8]
    0x03, 0x48, 0x10, // 1030 add ecx, [rax + 0x10]
    0x01, 0xd1, // 1033 add ecx, edx
    0x89, 0xc8, // 1035 mov eax, ecx
    0x48, 0x83, 0xc4, 0x18, // 1037 add rsp, 0x18
    0xc3, // 103b ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 103c padding
];

/// [`MIXED_SPILL_ACROSS_A_CALL`] handing `g` the address `rsp`, so `g` may write the slot above it.
const MIXED_SPILL_A_CALL_MAY_WRITE: &[u8] = &[
    0xc3, // 1000 g: ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x48,
    0x83, 0xec, 0x18, // 1010 f: sub rsp, 0x18
    0x48, 0x89, 0x7c, 0x24, 0x08, // 1014 mov [rsp + 8], rdi
    0x48, 0x89, 0xe7, // 1019 mov rdi, rsp
    0xe8, 0xdf, 0xff, 0xff, 0xff, // 101c call g
    0x8b, 0x54, 0x24, 0x08, // 1021 mov edx, [rsp + 8]
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1025 mov rax, [rsp + 8]
    0x0f, 0xb6, 0x48, 0x08, // 102a movzx ecx, byte [rax + 8]
    0x03, 0x48, 0x10, // 102e add ecx, [rax + 0x10]
    0x01, 0xd1, // 1031 add ecx, edx
    0x89, 0xc8, // 1033 mov eax, ecx
    0x48, 0x83, 0xc4, 0x18, // 1035 add rsp, 0x18
    0xc3, // 1039 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 103a padding
];

/// `f` of `code` at `BASE + 0x10`, `len` bytes, with `g` at `BASE`, rendered after `aa`.
fn rendered_after_g(code: &'static [u8], len: u64) -> String {
    let program = Literal::of_code(code, &[("g", BASE, 1), ("f", BASE + 0x10, len)]);
    let mut open = OpenProgram::of(program);
    open.analyse_program().expect("it surveys");
    let rendering = open.rendered(BASE + 0x10).expect("it renders");
    rendering.response.output.into_text()
}

/// D738: a slot left in memory keeps its spill across a call the frame walk proves leaves it alone.
#[test]
fn a_spill_left_in_memory_survives_a_call_that_cannot_write_it() {
    let text = rendered_after_g(MIXED_SPILL_ACROSS_A_CALL, 0x27);
    assert!(text.contains("&arg0->f_8"), "{text}");
    assert!(text.contains("&arg0->f_10"), "{text}");
}

/// D738: under a convention a call reads its arguments alone; with no syscall, a register holding
/// the slot's address hands it to nothing.
#[test]
fn a_spill_whose_address_a_register_holds_survives_a_call() {
    let text = rendered_after_g(MIXED_SPILL_HELD_ACROSS_A_CALL, 0x2c);
    assert!(text.contains("&arg0->f_8"), "{text}");
    assert!(text.contains("&arg0->f_10"), "{text}");
}

/// D738: a call handed a frame address below the slot may write it, so the reload keeps no fact.
#[test]
fn a_spill_a_call_may_write_keeps_no_fact() {
    let text = rendered_after_g(MIXED_SPILL_A_CALL_MAY_WRITE, 0x2a);
    assert!(!text.contains("->f_"), "{text}");
}

/// [`MIXED_SPILL_ACROSS_A_CALL`] with `read(0, &slot, ..)` in place of the call: `syscall` names no
/// operand, so only its unstated write says it may overwrite the slot.
const MIXED_SPILL_ACROSS_A_SYSCALL: &[u8] = &[
    0xc3, // 1000 g: ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x48,
    0x83, 0xec, 0x18, // 1010 f: sub rsp, 0x18
    0x48, 0x89, 0x7c, 0x24, 0x08, // 1014 mov [rsp + 8], rdi
    0x48, 0x8d, 0x74, 0x24, 0x08, // 1019 lea rsi, [rsp + 8]
    0x31, 0xff, // 101e xor edi, edi
    0x31, 0xc0, // 1020 xor eax, eax
    0x0f, 0x05, // 1022 syscall
    0x8b, 0x54, 0x24, 0x08, // 1024 mov edx, [rsp + 8]
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1028 mov rax, [rsp + 8]
    0x0f, 0xb6, 0x48, 0x08, // 102d movzx ecx, byte [rax + 8]
    0x03, 0x48, 0x10, // 1031 add ecx, [rax + 0x10]
    0x01, 0xd1, // 1034 add ecx, edx
    0x89, 0xc8, // 1036 mov eax, ecx
    0x48, 0x83, 0xc4, 0x18, // 1038 add rsp, 0x18
    0xc3, // 103c ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 103d padding
];

/// D738: a user operation writing memory it was not handed may write any slot: no fact survives it.
#[test]
fn a_spill_across_a_syscall_keeps_no_fact() {
    let text = rendered_after_g(MIXED_SPILL_ACROSS_A_SYSCALL, 0x2d);
    assert!(!text.contains("->f_"), "{text}");
}

/// [`MIXED_SPILL_ACROSS_A_SYSCALL`] reloading the slot at one width, so it would be a variable.
const SPILL_ACROSS_A_SYSCALL: &[u8] = &[
    0xc3, // 1000 g: ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x48,
    0x83, 0xec, 0x18, // 1010 sub rsp, 0x18
    0x48, 0x89, 0x7c, 0x24, 0x08, // 1014 mov [rsp + 8], rdi
    0x48, 0x8d, 0x74, 0x24, 0x08, // 1019 lea rsi, [rsp + 8]
    0x31, 0xff, 0x31, 0xc0, 0x0f, 0x05, // 101e xor edi, edi; xor eax, eax; syscall
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1024 mov rax, [rsp + 8]
    0x0f, 0xb6, 0x48, 0x08, // 1029 movzx ecx, byte [rax + 8]
    0x03, 0x48, 0x10, // 102d add ecx, [rax + 0x10]
    0x89, 0xc8, 0x48, 0x83, 0xc4, 0x18, 0xc3, // 1030 mov eax, ecx; add rsp, 0x18; ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1037 padding
];

/// P4.3: a slot a syscall may overwrite is no variable, so the reload keeps no parameter fact.
#[test]
fn a_slot_across_a_syscall_is_no_variable() {
    let text = rendered_after_g(SPILL_ACROSS_A_SYSCALL, 0x27);
    assert!(!text.contains("->f_"), "{text}");
}

/// `p = a & 1 ? &buf : &total; return p[i & 7];`: `cmovne` selects one of two frame addresses.
const SELECTED_FRAME_ADDRESS: &[u8] = &[
    0x48, 0xc7, 0x44, 0x24, 0xb0, 0x00, 0x00, 0x00, 0x00, // 1000 mov qword [rsp - 0x50], 0
    0x0f, 0x1f, 0x44, 0x00, 0x00, // 1009 nop: `buf` is accessed only through `p`
    0x48, 0x8d, 0x44, 0x24, 0xb0, // 100e lea rax, [rsp - 0x50]
    0x48, 0x8d, 0x4c, 0x24, 0xb8, // 1013 lea rcx, [rsp - 0x48]
    0x40, 0xf6, 0xc7, 0x01, // 1018 test dil, 1
    0x48, 0x0f, 0x45, 0xc1, // 101c cmovne rax, rcx
    0x83, 0xe6, 0x07, // 1020 and esi, 7
    0x0f, 0xb6, 0x04, 0x30, // 1023 movzx eax, byte [rax + rsi]
    0xc3, // 1027 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

/// D260: a select of two frame addresses is a merge of both places, one frame object over them,
/// so the byte read through it is spelled (it was `TermNotSpelled`, the address in no object).
#[test]
fn a_read_through_a_select_of_two_frame_addresses_is_spelled() {
    let text = rendered(SELECTED_FRAME_ADDRESS, 0x28);
    assert!(!text.contains("r2dec gap"), "{text}");
    let read = (text.lines())
        .find(|line| line.contains("r2sleigh_load_u8("))
        .unwrap_or_else(|| panic!("no byte read: {text}"));
    assert!(read.contains(" ? ") && read.contains("frame"), "{text}");
}
