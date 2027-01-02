//! A dispatch's index loaded where paths meet: bounded when every path into the join loaded and
//! guarded the same word, and nothing wrote since (doc/adr-frame-model.md, "Reloads").

use crate::common::{BASE, Literal};
use r2engine::program::OpenProgram;

/// Where the table lies, and how many cases have code of their own: `case k` returns `10 + k`.
const TABLE: u64 = BASE + 0x100;
const CASES: u64 = 10;

/// As gcc -O2 compiles mujs `js_typeof`: two guards, each on the byte of its own path's `rax`, meet at
/// 0x1015, where the dispatch loads the byte again. The `nop`s are what a test overwrites.
const JOINED: &[u8] = &[
    0xb8, 0x00, 0x30, 0x00, 0x00, // 1000 mov eax, 0x3000
    0x85, 0xf6, // 1005 test esi, esi
    0x78, 0x1d, // 1007 js 0x1026
    0x80, 0x78, 0x0f, 0x07, // 1009 cmp byte [rax + 0xf], 7
    0x77, 0x70, // 100d ja 0x107f
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 100f nop
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1015 nop
    0x0f, 0xb6, 0x50, 0x0f, // 101b movzx edx, byte [rax + 0xf]
    0xff, 0x24, 0xd5, 0x00, 0x11, 0x00, 0x00, // 101f jmp qword [8*rdx + 0x1100]
    0x48, 0x63, 0xc6, // 1026 movsxd rax, esi
    0x48, 0xc1, 0xe0, 0x04, // 1029 shl rax, 0x4
    0x48, 0x03, 0x87, 0x48, 0x01, 0x00, 0x00, // 102d add rax, qword [rdi + 0x148]
    0x90, // 1034 nop
    0x80, 0x78, 0x0f, 0x07, // 1035 cmp byte [rax + 0xf], 7
    0x77, 0x44, // 1039 ja 0x107f
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 103b nop
    0xeb, 0xd2, // 1041 jmp 0x1015
    0xb8, 0x0a, 0x00, 0x00, 0x00, // 1043 mov eax, 0xa
    0xc3, // 1048 ret
    0xb8, 0x0b, 0x00, 0x00, 0x00, // 1049 mov eax, 0xb
    0xc3, // 104e ret
    0xb8, 0x0c, 0x00, 0x00, 0x00, // 104f mov eax, 0xc
    0xc3, // 1054 ret
    0xb8, 0x0d, 0x00, 0x00, 0x00, // 1055 mov eax, 0xd
    0xc3, // 105a ret
    0xb8, 0x0e, 0x00, 0x00, 0x00, // 105b mov eax, 0xe
    0xc3, // 1060 ret
    0xb8, 0x0f, 0x00, 0x00, 0x00, // 1061 mov eax, 0xf
    0xc3, // 1066 ret
    0xb8, 0x10, 0x00, 0x00, 0x00, // 1067 mov eax, 0x10
    0xc3, // 106c ret
    0xb8, 0x11, 0x00, 0x00, 0x00, // 106d mov eax, 0x11
    0xc3, // 1072 ret
    0xb8, 0x12, 0x00, 0x00, 0x00, // 1073 mov eax, 0x12
    0xc3, // 1078 ret
    0xb8, 0x13, 0x00, 0x00, 0x00, // 1079 mov eax, 0x13
    0xc3, // 107e ret
    0xb8, 0x63, 0x00, 0x00, 0x00, // 107f mov eax, 0x63
    0xc3, // 1084 ret
    0xc3, // 1085 ret
];

/// The pads: after the guard of each path, at the join, and before the second path's compare.
const FIRST: usize = 0x0f;
const JOIN: usize = 0x15;
const SECOND: usize = 0x3b;
const BEFORE_COMPARE: usize = 0x34;
/// The second path's own address.
const SECOND_ADDRESS: usize = 0x26;

/// Each of the three loads reads `[rax]` in place of `[rax + 0xf]`.
const AT_RAX: &[(usize, &[u8])] = &[
    (0x09, &[0x80, 0x38, 0x07, 0x90]), // cmp byte [rax], 7
    (0x35, &[0x80, 0x38, 0x07, 0x90]), // cmp byte [rax], 7
    (0x1b, &[0x0f, 0xb6, 0x10, 0x90]), // movzx edx, byte [rax]
];

const STORE: &[u8] = &[0x89, 0x16]; // mov [rsi], edx

/// `JOINED` with each patch written over it, and a table of `entries` words: the cases, then the default.
fn program(patches: &[(usize, &[u8])], entries: u64) -> Literal {
    let mut code = JOINED.to_vec();
    let end = code.len() as u64;
    code.resize((TABLE - BASE) as usize, 0xcc);
    for (at, bytes) in patches {
        code[*at..*at + bytes.len()].copy_from_slice(bytes);
    }
    for entry in 0..entries {
        let target = if entry < CASES {
            0x1043 + entry * 6
        } else {
            0x107f
        };
        code.extend(target.to_le_bytes());
    }
    Literal::of_code(Box::leak(code.into_boxed_slice()), &[("pick", BASE, end)])
        .data_mapped_after(TABLE)
}

fn rendered(patches: &[(usize, &[u8])], entries: u64) -> String {
    let mut open = OpenProgram::of(program(patches, entries));
    let rendering = open.rendered(BASE).expect("it renders");
    rendering.response.output.into_text()
}

/// The dispatch reads exactly `count` entries, though the 256 words of the table are all code.
fn assert_cases(patches: &[(usize, &[u8])], count: u64) {
    let text = rendered(patches, 256);
    assert!(text.contains("switch ("), "{text}");
    for case in 0..count {
        assert!(text.contains(&format!("case {case}:")), "{case}: {text}");
    }
    assert!(!text.contains(&format!("case {count}:")), "{text}");
    assert!(!text.contains("UnresolvedIndirectBranch"), "{text}");
}

/// The index has no bound: its 256 entries run past the table's ten, so the dispatch is a marked gap.
fn assert_unbounded(patches: &[(usize, &[u8])]) {
    let text = rendered(patches, CASES);
    assert!(text.contains("UnresolvedIndirectBranch"), "{text}");
    assert!(!text.contains("switch ("), "{text}");
}

#[test]
fn a_byte_guarded_on_each_path_bounds_the_dispatch_that_reloads_it_at_the_join() {
    assert_cases(&[], 8);
}

/// Seven on one path and nine on the other: the join holds what either path lets through.
#[test]
fn the_wider_guard_of_two_paths_bounds_the_join() {
    assert_cases(&[(SECOND - 3, &[0x09])], 10);
    assert_cases(&[(0x0c, &[0x09])], 10);
}

/// Both paths guard the byte at the parameter: one address, so the join merges no value.
#[test]
fn one_address_guarded_on_both_paths_bounds_the_join() {
    let parameter = (0, &[0x48, 0x89, 0xf8, 0x90, 0x90][..]); // mov rax, rdi
    assert_cases(&[parameter, (SECOND_ADDRESS, &[0x90; 14])], 8);
}

/// The guard stands above the block that enters the join, which reaches it by one edge and by two.
#[test]
fn a_guard_above_the_last_block_of_a_path_bounds_the_join() {
    let skips_two = &[0x85, 0xf6, 0x78, 0x02, 0x90, 0x90]; // test esi, esi; js 0x1015
    let to_the_next = &[0x90, 0x90, 0x85, 0xf6, 0x78, 0x00]; // test esi, esi; js 0x1015
    assert_cases(&[(FIRST, skips_two)], 8);
    assert_cases(&[(FIRST, to_the_next)], 8);
}

/// `JOINED` with a loop: below the join `js` goes to `back` at 0x1086, which ends in `jmp 0x1015`.
fn looped(back: &[u8]) -> Vec<(usize, &[u8])> {
    let to_back: &[u8] = &[0x90, 0x90, 0x85, 0xf6, 0x78, 0x6b]; // test esi, esi; js 0x1086
    vec![(JOIN, to_back), (0x86, back)]
}

/// The loop guards the byte again and writes nothing.
#[test]
fn a_back_edge_that_loads_the_byte_again_keeps_the_bound() {
    let guards_again = [
        0x80, 0x78, 0x0f, 0x07, // 1086 cmp byte [rax + 0xf], 7
        0x77, 0xf3, // 108a ja 0x107f
        0xeb, 0x87, // 108c jmp 0x1015
    ];
    assert_cases(&looped(&guards_again), 8);
}

#[test]
fn a_back_edge_past_a_store_has_no_bound() {
    let stores = [
        0x80, 0x78, 0x0f, 0x07, // 1086 cmp byte [rax + 0xf], 7
        0x77, 0xf3, // 108a ja 0x107f
        0x89, 0x16, // 108c mov [rsi], edx
        0xeb, 0x85, // 108e jmp 0x1015
    ];
    assert_unbounded(&looped(&stores));
}

/// The loop steps to the next byte and guards it against nine: its address is the merge plus one.
#[test]
fn a_back_edge_that_steps_the_address_brings_its_own_guard() {
    let steps = [
        0x48, 0xff, 0xc0, // 1086 inc rax
        0x80, 0x38, 0x09, // 1089 cmp byte [rax], 9
        0x77, 0xf1, // 108c ja 0x107f
        0xeb, 0x85, // 108e jmp 0x1015
    ];
    assert_cases(&[AT_RAX, &looped(&steps)].concat(), 10);
}

/// The loop guards the byte and then steps past it: the byte it brings is not the one it tested.
#[test]
fn a_back_edge_that_steps_the_address_after_its_guard_has_no_bound() {
    let steps_after = [
        0x80, 0x38, 0x07, // 1086 cmp byte [rax], 7
        0x77, 0xf4, // 1089 ja 0x107f
        0x48, 0xff, 0xc0, // 108b inc rax
        0xeb, 0x85, // 108e jmp 0x1015
    ];
    assert_unbounded(&[AT_RAX, &looped(&steps_after)].concat());
}

/// The join loops on itself: its own load is what that edge brings, until something writes.
#[test]
fn a_join_that_is_its_own_predecessor_keeps_the_bound_until_it_writes() {
    let on_itself = |between: [u8; 2]| {
        let mut code = vec![0x0f, 0xb6, 0x50, 0x0f]; // 1015 movzx edx, byte [rax + 0xf]
        code.extend(between); // 1019
        code.extend([0xff, 0xc9, 0x79, 0xf6]); // 101b dec ecx; jns 0x1015
        code
    };
    assert_cases(&[(JOIN, &on_itself([0x90, 0x90]))], 8);
    assert_unbounded(&[(JOIN, &on_itself([0x88, 0x16]))]); // mov [rsi], dl
}

/// bzip2's option loop: each path tests the low byte of its own `eax`, and the merge is `eax`.
#[test]
fn a_low_byte_tested_on_each_way_into_a_merge_bounds_its_low_byte() {
    let low: [(usize, &[u8]); 5] = [
        (0x00, &[0x89, 0xd0, 0x90, 0x90, 0x90]), // mov eax, edx
        (0x09, &[0x3c, 0x07, 0x90, 0x90]),       // cmp al, 7
        (0x1b, &[0x0f, 0xb6, 0xd0, 0x90]),       // movzx edx, al
        (SECOND_ADDRESS, &[0x8b, 0x07, 0x90, 0x90, 0x90, 0x90, 0x90]), // mov eax, [rdi]
        (
            0x2d,
            &[
                0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x3c, 0x07, 0x90, 0x90,
            ],
        ), // cmp al, 7
    ];
    assert_cases(&low, 8);
    let untested = (0x39, &[0x90, 0x90][..]); // no ja on the second path
    assert_unbounded(&[&low[..], &[untested]].concat());
}

#[test]
fn a_store_after_a_guard_or_at_the_join_ends_the_bound() {
    for at in [FIRST, JOIN, SECOND] {
        assert_unbounded(&[(at, STORE)]);
    }
}

/// The callee is `ret` at 0x1085; `rbx` holds the address, so the call keeps it.
#[test]
fn a_call_after_a_guard_or_at_the_join_ends_the_bound() {
    let in_rbx: [(usize, &[u8]); 7] = [
        (0x00, &[0xbb]), // mov ebx, 0x3000
        (0x0a, &[0x7b]), // cmp byte [rbx + 0xf], 7
        (0x1d, &[0x53]), // movzx edx, byte [rbx + 0xf]
        (0x28, &[0xde]), // movsxd rbx, esi
        (0x2b, &[0xe3]), // shl rbx, 4
        (0x2f, &[0x9f]), // add rbx, [rdi + 0x148]
        (0x36, &[0x7b]), // cmp byte [rbx + 0xf], 7
    ];
    assert_cases(&in_rbx, 8);
    for at in [FIRST, JOIN, SECOND] {
        let to = 0x85 - (at as i32 + 5);
        let call = [&[0xe8], &to.to_le_bytes()[..]].concat();
        assert_unbounded(&[&in_rbx[..], &[(at, &call)]].concat());
    }
}

/// The second path compares its index with seven, never the byte.
#[test]
fn a_path_that_never_loaded_the_byte_has_no_bound() {
    assert_unbounded(&[(BEFORE_COMPARE, &[0x90, 0x90, 0x83, 0xfe, 0x07])]); // cmp esi, 7
}

/// The second path guards the two bytes there, and a byte of them is another word.
#[test]
fn a_guard_at_another_width_has_no_bound() {
    assert_unbounded(&[(BEFORE_COMPARE, &[0x66, 0x83, 0x78, 0x0f, 0x07])]); // cmp word [rax + 0xf], 7
}

/// The second path guards the byte beside it.
#[test]
fn a_guard_on_another_byte_has_no_bound() {
    assert_unbounded(&[(0x37, &[0x0e])]); // cmp byte [rax + 0xe], 7
}
