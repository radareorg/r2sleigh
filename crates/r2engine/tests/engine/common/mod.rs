//! A program built from byte literals, for the tests that need an open one.
//!
//! Seven x86-64 functions in one run of bytes, a container that says where they
//! are, and a patch layer, which is everything `Source` asks for. No binary on
//! disk: the engine never knows what a file is, so its tests need not either.

#![allow(
    dead_code,
    reason = "shared by several test binaries, each using a subset"
)]

use std::collections::BTreeMap;
use std::ops::Range;

use r2engine::program::{
    Applies, Arch, Container, Endian, Entry, EntryKind, Format, LoaderWrite, Mapping, OpenProgram,
    Permissions, PlatformEvidence, Relocation, RelocationSymbol, Section, SectionRole, Segment,
    Source, Symbol, SymbolKind, WriteKind,
};

/// What a program linked against the GNU C library states of its platform:
/// glibc's dynamic linker in `PT_INTERP`.
pub(crate) const GLIBC: &[PlatformEvidence] = &[PlatformEvidence::Interpreter(
    r2engine::program::Libc::Glibc,
)];

pub(crate) const BASE: u64 = 0x1000;
/// `mov eax, 1; ret`
pub(crate) const ONE: u64 = BASE;
/// `call one; ret`
pub(crate) const CALLER: u64 = BASE + 0x10;
/// `mov eax, 2; ret`
pub(crate) const TWO: u64 = BASE + 0x20;
/// `lea rax, [one]; test edi, edi; je L; mov eax, 5; L: add rax, 8; ret`
pub(crate) const FORKED: u64 = BASE + 0x30;
/// `test edi, edi; je L; lea rax, [one]; L: add rax, 8; ret`
pub(crate) const JOINED: u64 = BASE + 0x50;
/// `lea rdi, [one]; call one; ret`
pub(crate) const PASSES: u64 = BASE + 0x70;
/// `lea rax, [one]; add rax, 8; ret`
pub(crate) const STEPPED: u64 = BASE + 0x80;
/// `jmp qword [rip + 2]`, the linkage stub for an import where the program has one.
pub(crate) const STUB: u64 = BASE + 0x90;
/// The slot that stub reads, which the loader fills with the import.
pub(crate) const SLOT: u64 = BASE + 0x98;
/// Where the program keeps a string, where it has one.
pub(crate) const TEXT: u64 = BASE + 0xa0;
/// Where a second import's stub is, in the room `TEXT` takes when the program has no string: `JUMP_STUB` bytes
/// are written there by the test, and the slot is the last eight bytes of the code.
pub(crate) const STUB2: u64 = BASE + 0xa0;
/// The slot [`STUB2`] reads.
pub(crate) const SLOT2: u64 = BASE + 0xa8;
/// `jmp qword [rip + 2]`, the linkage stub at [`STUB`] and at [`STUB2`].
pub(crate) const JUMP_STUB: [u8; 6] = [0xff, 0x25, 0x02, 0x00, 0x00, 0x00];

/// Copy `bytes` into `code` at `at`.
const fn place<const N: usize>(mut code: [u8; 0xb0], at: usize, bytes: [u8; N]) -> [u8; 0xb0] {
    let mut offset = 0;
    while offset < N {
        code[at + offset] = bytes[offset];
        offset += 1;
    }
    code
}

const CODE: [u8; 0xb0] = {
    let code = [0xcc; 0xb0];
    // one: mov eax, 1; ret
    let code = place(code, 0x00, [0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
    // caller: call one (rel32 = 0x1000 - 0x1015); ret
    let code = place(code, 0x10, [0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3]);
    // two: mov eax, 2; ret
    let code = place(code, 0x20, [0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3]);
    // forked: the address is built on only on the path that skips the overwrite
    let code = place(
        code,
        0x30,
        [
            0x48, 0x8d, 0x05, 0xc9, 0xff, 0xff, 0xff, // lea rax, [rip - 0x37]
            0x85, 0xff, // test edi, edi
            0x74, 0x05, // je 0x1040
            0xb8, 0x05, 0x00, 0x00, 0x00, // mov eax, 5
            0x48, 0x83, 0xc0, 0x08, // add rax, 8
            0xc3, // ret
        ],
    );
    // joined: the address falls through into a block another path also enters
    let code = place(
        code,
        0x50,
        [
            0x85, 0xff, // test edi, edi
            0x74, 0x07, // je 0x105b
            0x48, 0x8d, 0x05, 0xa5, 0xff, 0xff, 0xff, // lea rax, [rip - 0x5b]
            0x48, 0x83, 0xc0, 0x08, // add rax, 8
            0xc3, // ret
        ],
    );
    // passes: the address is an argument, which uses it as it stands
    let code = place(
        code,
        0x70,
        [
            0x48, 0x8d, 0x3d, 0x89, 0xff, 0xff, 0xff, // lea rdi, [rip - 0x77]
            0xe8, 0x84, 0xff, 0xff, 0xff, // call one
            0xc3, // ret
        ],
    );
    // stub: jmp qword [rip + 2], which is the slot at 0x98
    let code = place(code, 0x90, [0xff, 0x25, 0x02, 0x00, 0x00, 0x00]);
    // stepped: the address is a base the next instruction moves past
    place(
        code,
        0x80,
        [
            0x48, 0x8d, 0x05, 0x79, 0xff, 0xff, 0xff, // lea rax, [rip - 0x87]
            0x48, 0x83, 0xc0, 0x08, // add rax, 8
            0xc3, // ret
        ],
    )
};

/// An ARM function the container states: `blx thumb; bx lr`.
pub(crate) const ARM_ENTRY: u64 = BASE;
/// A Thumb function nothing states, reached only by that `blx`:
/// `push {r4, lr}; bl leaf; pop {r4, pc}`.
pub(crate) const THUMB_CALLED: u64 = BASE + 0x10;
/// A Thumb function reached only by the Thumb `bl`: `movs r0, 1; bx lr`.
pub(crate) const THUMB_LEAF: u64 = BASE + 0x20;
/// A stated Thumb veneer whose mapping symbols switch it to ARM halfway:
/// `bx pc; mov r8, r8` then `bx lr`.
pub(crate) const VENEER: u64 = BASE + 0x24;

const ARM_THUMB: [u8; 0x30] = {
    let mut code = [0; 0x30];
    let runs: [(usize, &[u8]); 7] = [
        (0x00, &[0x02, 0x00, 0x00, 0xfa]), // blx 0x1010
        (0x04, &[0x1e, 0xff, 0x2f, 0xe1]), // bx lr
        (0x10, &[0x10, 0xb5, 0x00, 0xf0]), // push {r4, lr}; bl 0x1020 (first half)
        (0x14, &[0x05, 0xf8, 0x10, 0xbd]), // bl (second half); pop {r4, pc}
        (0x20, &[0x01, 0x20, 0x70, 0x47]), // movs r0, 1; bx lr
        (0x24, &[0x78, 0x47, 0xc0, 0x46]), // bx pc; mov r8, r8
        (0x28, &[0x1e, 0xff, 0x2f, 0xe1]), // bx lr
    ];
    let mut index = 0;
    while index < runs.len() {
        let (at, run) = runs[index];
        let mut offset = 0;
        while offset < run.len() {
            code[at + offset] = run[offset];
            offset += 1;
        }
        index += 1;
    }
    code
};

/// The one import stub in `Literal::plt`, after PLT0 and four zero bytes.
pub(crate) const PLT_STUB: u64 = BASE + 0x10;
/// `call stub; ret`
pub(crate) const PLT_CALLER: u64 = BASE + 0x20;
/// The slot the stub jumps through, which the loader fills with `_Exit`.
pub(crate) const PLT_SLOT: u64 = BASE + 0x1000;

const PLT: [u8; 0x26] = [
    0xff, 0x35, 0xea, 0x0f, 0x00, 0x00, // push qword [rip + 0xfea]
    0xff, 0x25, 0xec, 0x0f, 0x00, 0x00, // jmp qword [rip + 0xfec]
    0x00, 0x00, 0x00, 0x00, // the pad, which decodes as add byte [rax], al
    0xff, 0x25, 0xea, 0x0f, 0x00, 0x00, // jmp qword [rip + 0xfea], the slot
    0x68, 0x00, 0x00, 0x00, 0x00, // push 0
    0xe9, 0xe0, 0xff, 0xff, 0xff, // jmp PLT0
    0xe8, 0xeb, 0xff, 0xff, 0xff, // call stub
    0xc3, // ret
];

/// [`PLT`] as i386 links it without PIC, its jumps through absolute words: the same addresses.
const PLT_I386: [u8; 0x26] = [
    0xff, 0x35, 0xf8, 0x1f, 0x00, 0x00, // push dword [0x1ff8]
    0xff, 0x25, 0xfc, 0x1f, 0x00, 0x00, // jmp dword [0x1ffc]
    0x00, 0x00, 0x00, 0x00, // the pad
    0xff, 0x25, 0x00, 0x20, 0x00, 0x00, // jmp dword [0x2000], the slot
    0x68, 0x00, 0x00, 0x00, 0x00, // push 0
    0xe9, 0xe0, 0xff, 0xff, 0xff, // jmp PLT0
    0xe8, 0xeb, 0xff, 0xff, 0xff, // call stub
    0xc3, // ret
];

/// [`PLT`] with a caller that passes one register: `mov edi, 16; call stub; ret`.
const PLT_PASSING: [u8; 0x2b] = [
    0xff, 0x35, 0xea, 0x0f, 0x00, 0x00, // push qword [rip + 0xfea]
    0xff, 0x25, 0xec, 0x0f, 0x00, 0x00, // jmp qword [rip + 0xfec]
    0x00, 0x00, 0x00, 0x00, // the pad
    0xff, 0x25, 0xea, 0x0f, 0x00, 0x00, // jmp qword [rip + 0xfea], the slot
    0x68, 0x00, 0x00, 0x00, 0x00, // push 0
    0xe9, 0xe0, 0xff, 0xff, 0xff, // jmp PLT0
    0xbf, 0x10, 0x00, 0x00, 0x00, // mov edi, 16
    0xe8, 0xe6, 0xff, 0xff, 0xff, // call stub
    0xc3, // ret
];

/// [`PLT`]'s `.plt` and then `text`, a function of the program's own that reaches the stub at [`PLT_STUB`].
pub(crate) const fn plt_then<const N: usize>(text: &[u8]) -> [u8; N] {
    let mut bytes = [0; N];
    let mut at = 0;
    while at < 0x20 {
        bytes[at] = PLT[at];
        at += 1;
    }
    while at - 0x20 < text.len() {
        bytes[at] = text[at - 0x20];
        at += 1;
    }
    bytes
}

/// `test rsi, rsi; je L; mov rdi, rsi; jmp stub; L: ret`: `free` only where the pointer is set.
const PLT_GUARDED_WRAPPER: [u8; 0x2e] = plt_then(&[
    0x48, 0x85, 0xf6, // test rsi, rsi
    0x74, 0x08, // je L
    0x48, 0x89, 0xf7, // mov rdi, rsi
    0xe9, 0xe3, 0xff, 0xff, 0xff, // jmp stub
    0xc3, // L: ret
]);

/// `jmp stub`: a function of the program's own that is one jump, to the stub and not through its slot.
const PLT_FORWARDING_WRAPPER: [u8; 0x25] = plt_then(&[0xe9, 0xeb, 0xff, 0xff, 0xff]);

/// `imul esi, edx; movsxd rdi, esi; jmp stub`: the stub's one argument is computed from two.
const PLT_COMPUTING_WRAPPER: [u8; 0x2b] = plt_then(&[
    0x0f, 0xaf, 0xf2, // imul esi, edx
    0x48, 0x63, 0xfe, // movsxd rdi, esi
    0xe9, 0xe5, 0xff, 0xff, 0xff, // jmp stub
]);

/// A CET `.plt` of PLT0 and one lazy entry, which names no stub, then `.plt.sec`'s stub and a caller.
const PLT_CET: [u8; 0x36] = [
    0xff, 0x35, 0xea, 0x0f, 0x00, 0x00, // push qword [rip + 0xfea]
    0xf2, 0xff, 0x25, 0xeb, 0x0f, 0x00, 0x00, // bnd jmp qword [rip + 0xfeb]
    0x0f, 0x1f, 0x00, // nop dword [rax]
    0xf3, 0x0f, 0x1e, 0xfa, // endbr64, the lazy entry
    0x68, 0x00, 0x00, 0x00, 0x00, // push 0
    0xf2, 0xe9, 0xe1, 0xff, 0xff, 0xff, // bnd jmp PLT0
    0x90, // nop
    0xf3, 0x0f, 0x1e, 0xfa, // endbr64, `.plt.sec`'s stub
    0xf2, 0xff, 0x25, 0xd5, 0x0f, 0x00, 0x00, // bnd jmp qword [rip + 0xfd5], the slot
    0x0f, 0x1f, 0x44, 0x00, 0x00, // nop dword [rax + rax]
    0xe8, 0xeb, 0xff, 0xff, 0xff, // call the stub
    0xc3, // ret
];

/// A Mach-O `__stub_helper`: a header jumping through the binder's bound slot, and two lazy
/// entries jumping to the header.
const STUB_HELPER: [u8; 0x24] = [
    0x4c, 0x8d, 0x1d, 0x01, 0x10, 0x00, 0x00, // lea r11, [rip + 0x1001]
    0x41, 0x53, // push r11
    0xff, 0x25, 0xf1, 0x0f, 0x00, 0x00, // jmp qword [rip + 0xff1], the binder's slot
    0x90, // nop
    0x68, 0x00, 0x00, 0x00, 0x00, // push 0
    0xe9, 0xe6, 0xff, 0xff, 0xff, // jmp the header
    0x68, 0x01, 0x00, 0x00, 0x00, // push 1
    0xe9, 0xdc, 0xff, 0xff, 0xff, // jmp the header
];

/// Where [`PLT_CET`]'s `.plt.sec` stub begins.
pub(crate) const PLT_SEC_STUB: u64 = BASE + 0x20;

/// The same `.plt` with a cache-line flush before the stub's jump through the slot: an effect the
/// jump does not carry, so the body is no import stub.
const PLT_FENCED: [u8; 0x26] = {
    let mut bytes = PLT;
    // clflush [rax]; jmp qword [rip + 0xfe7], the slot again from 0x13.
    let stub = [0x0f, 0xae, 0x38, 0xff, 0x25, 0xe7, 0x0f, 0x00, 0x00];
    let mut at = 0;
    while at < stub.len() {
        bytes[0x10 + at] = stub[at];
        at += 1;
    }
    bytes
};

/// The same `.plt` as ld lays it out: PLT0 padded to its sixteen bytes with
/// `nopl 0x0(%rax)`, which lifts to no operation at all, as `endbr64` does.
const PLT_NOP_PADDED: [u8; 0x26] = {
    let mut bytes = PLT;
    bytes[12] = 0x0f;
    bytes[13] = 0x1f;
    bytes[14] = 0x40;
    bytes[15] = 0x00;
    bytes
};

/// `cmp rdi, 10; jae L; mov esi, 0; L: mov rax, rdi; ret`: L is entered with rdi below ten and above.
pub(crate) const GUARDED_JOIN: &[u8] = &[
    0x48, 0x83, 0xff, 0x0a, // cmp rdi, 10
    0x73, 0x05, // jae L
    0xbe, 0x00, 0x00, 0x00, 0x00, // mov esi, 0
    0x48, 0x89, 0xf8, // L: mov rax, rdi
    0xc3, // ret
];

/// `eax` is one, eleven or twenty-one where `shr eax, 2` reads it, so the shift leaves nought, two or five.
pub(crate) const SHIFT_MERGE: &[u8] = &[
    0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
    0x83, 0xff, 0x01, // cmp edi, 1
    0x74, 0x07, // je 0x1011
    0x83, 0xff, 0x02, // cmp edi, 2
    0x74, 0x09, // je 0x1018
    0xeb, 0x0c, // jmp 0x101d
    0xb8, 0x0b, 0x00, 0x00, 0x00, // 0x1011 mov eax, 11
    0xeb, 0x05, // jmp 0x101d
    0xb8, 0x15, 0x00, 0x00, 0x00, // 0x1018 mov eax, 21
    0xc1, 0xe8, 0x02, // 0x101d shr eax, 2
    0xc3, // ret
];

/// `mov rax, 0x1010; mov rcx, [rax]; mov al, 5; mov rdx, [rax]; ret`, then the word at 0x1010: `mov al` leaves rax 0x1005.
pub(crate) const OVERWRITTEN: &[u8] = &[
    0x48, 0xc7, 0xc0, 0x10, 0x10, 0x00, 0x00, // mov rax, 0x1010
    0x48, 0x8b, 0x08, // mov rcx, qword [rax]
    0xb0, 0x05, // mov al, 5
    0x48, 0x8b, 0x10, // mov rdx, qword [rax]
    0xc3, // ret
    0x0d, 0xf0, 0xad, 0x0b, 0x00, 0x00, 0x00, 0x00, // 0x1010, the word
];

/// An ARM import stub that builds its slot's address in two halves: `movw ip, #0x2000; movt ip, #0; ldr pc, [ip]`.
pub(crate) const MOVED_STUB: &[u8] = &[
    0x00, 0xc0, 0x02, 0xe3, // movw ip, #0x2000
    0x00, 0xc0, 0x40, 0xe3, // movt ip, #0
    0x00, 0xf0, 0x9c, 0xe5, // ldr pc, [ip]
];

/// ARM's lazy `.plt`, as GNU ld and gold lay it out: PLT0, whose literal word
/// is the distance to the GOT and decodes as a conditional `andeq`, then two
/// stubs. The GOT is at 0x2010: PLT0 jumps through its third word, the
/// resolver's, and the stubs through the fourth and fifth, the imports' slots.
pub(crate) const ARM_PLT: &[u8] = &[
    0x04, 0xe0, 0x2d, 0xe5, // 0x1000 str lr, [sp, #-4]!
    0x04, 0xe0, 0x9f, 0xe5, // 0x1004 ldr lr, [pc, #4], the word at 0x1010
    0x0e, 0xe0, 0x8f, 0xe0, // 0x1008 add lr, pc, lr: the GOT
    0x08, 0xf0, 0xbe, 0xe5, // 0x100c ldr pc, [lr, #8]!: the resolver
    0x00, 0x10, 0x00, 0x00, // 0x1010 .word 0x1000, which decodes as `andeq r1, r0, r0`
    0x00, 0xc6, 0x8f, 0xe2, // 0x1014 add ip, pc, #0, 12
    0x01, 0xca, 0x8c, 0xe2, // 0x1018 add ip, ip, #0x1000
    0x00, 0xf0, 0xbc, 0xe5, // 0x101c ldr pc, [ip, #0]!: the slot at 0x201c
    0x00, 0xc6, 0x8f, 0xe2, // 0x1020 add ip, pc, #0, 12
    0x01, 0xca, 0x8c, 0xe2, // 0x1024 add ip, ip, #0x1000
    0x08, 0xf0, 0x3c, 0xe5, // 0x1028 ldr pc, [ip, #-8]!: the slot at 0x2020
];

/// The import slots `ARM_PLT`'s two stubs read.
pub(crate) const ARM_PLT_SLOTS: [u64; 2] = [0x201c, 0x2020];

/// ARM `movw r0, #0x1010; movt r0, #0; ldr r1, [r0]; bx lr`, then the word at 0x1010: the pair builds one address.
pub(crate) const MOVED: &[u8] = &[
    0x10, 0x00, 0x01, 0xe3, // movw r0, #0x1010
    0x00, 0x00, 0x40, 0xe3, // movt r0, #0
    0x00, 0x10, 0x90, 0xe5, // ldr r1, [r0]
    0x1e, 0xff, 0x2f, 0xe1, // bx lr
    0x0d, 0xf0, 0xad, 0x0b, // 0x1010, the word
];

/// `ident: mov rax, rdi; ret` at `BASE`, `hands: lea rdi, [text]; call ident; ret` at `HANDS`, and `"hi"` at `HANDED`.
pub(crate) const HANDING: &[u8] = &[
    0x48, 0x89, 0xf8, 0xc3, // ident: mov rax, rdi; ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // to 0x1010
    0x48, 0x8d, 0x3d, 0x29, 0x00, 0x00, 0x00, // 0x1010 lea rdi, [rip + 0x29]
    0xe8, 0xe4, 0xff, 0xff, 0xff, // 0x1017 call ident
    0xc3, // 0x101c ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // to 0x1034
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // to 0x1040
    b'h', b'i', 0x00, 0x00, // 0x1040, the text
];
/// Where `HANDING` places `hands`, and the text it hands on.
pub(crate) const HANDS: u64 = BASE + 0x10;
pub(crate) const HANDED: u64 = BASE + 0x40;

/// `HANDING` opened: its code up to the text, and the text a data section.
pub(crate) fn handing() -> Literal {
    let functions = [("ident", BASE, 4), ("hands", HANDS, 0xd)];
    Literal::of_code(HANDING, &functions).with_data_after(HANDED)
}

/// `f: call t; ret`, `g: jmp t`, `h: lea rdi, [t]; call one; ret` and
/// `one: mov eax, 1; ret`, then `"1"` at `t`: two transfers to one address
/// and one use of it as a value.
pub(crate) const TRANSFERRING: [u8; 0x102] = {
    let mut bytes = [0xcc; 0x102];
    let runs: [(usize, &[u8]); 5] = [
        (0x00, &[0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3]), // f: call 0x1100; ret
        (0x10, &[0xe9, 0xeb, 0x00, 0x00, 0x00]),       // g: jmp 0x1100
        (
            0x20,
            &[
                0x48, 0x8d, 0x3d, 0xd9, 0x00, 0x00, 0x00, // h: lea rdi, [rip + 0xd9]
                0xe8, 0x04, 0x00, 0x00, 0x00, // call one
                0xc3, // ret
            ],
        ),
        (0x30, &[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]), // one: mov eax, 1; ret
        (0x100, b"1\0"),                               // t, the text
    ];
    let mut index = 0;
    while index < runs.len() {
        let (at, run) = runs[index];
        let mut offset = 0;
        while offset < run.len() {
            bytes[at + offset] = run[offset];
            offset += 1;
        }
        index += 1;
    }
    bytes
};
/// Where `TRANSFERRING` keeps `"1"`, which is also where its calls and jumps go.
pub(crate) const TRANSFERRED: u64 = BASE + 0x100;

/// `TRANSFERRING` as one run of code, stating `t` a function where its text is; the caller says what the section after its code is.
pub(crate) fn transferring() -> Literal {
    let functions = [
        ("f", BASE, 6),
        ("g", BASE + 0x10, 5),
        ("h", BASE + 0x20, 0xd),
        ("one", BASE + 0x30, 6),
        ("t", TRANSFERRED, 2),
    ];
    Literal::of_code(&TRANSFERRING, &functions)
}

/// A jump table of absolute addresses, the form x86-64 uses:
///
/// ```text
///   1000  cmp  edi, 3              ; the bound the guard proves
///   1003  ja   0x1020              ; out of range takes the default
///   1005  mov  edi, edi            ; the index, zero-extended
///   1007  jmp  [rdi*8 + 0x1030]    ; read one entry of the table
///   100e  mov  eax, 10  ; ret      ; case 0
///   1014  mov  eax, 20  ; ret      ; case 1
///   101a  mov  eax, 30  ; ret      ; case 2
///   1020  mov  eax, -1  ; ret      ; default
///   1026  mov  eax, 40  ; ret      ; case 3
///   1030  the four entries
/// ```
pub(crate) const TABLE_SWITCH: &[u8] = &[
    0x83, 0xff, 0x03, // 1000 cmp edi, 3
    0x77, 0x1b, // 1003 ja 0x1020
    0x89, 0xff, // 1005 mov edi, edi
    0xff, 0x24, 0xfd, 0x30, 0x10, 0x00, 0x00, // 1007 jmp [rdi*8 + 0x1030]
    0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3, // 100e case 0
    0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3, // 1014 case 1
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3, // 101a case 2
    0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3, // 1020 default
    0xb8, 0x28, 0x00, 0x00, 0x00, 0xc3, // 1026 case 3
    0x00, 0x00, 0x00, 0x00, // 102c padding
    0x0e, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1030 -> 0x100e
    0x14, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1038 -> 0x1014
    0x1a, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1040 -> 0x101a
    0x26, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1048 -> 0x1026
];

/// A switch in an arm of a switch (gnulib `quotearg_buffer_restyled`): the inner dispatch is first
/// reached through the outer's arm, so only a second round reads its table (D285).
pub(crate) const NESTED_SWITCH: &[u8] = &[
    0x83, 0xff, 0x01, // 1000 cmp edi, 1
    0x77, 0x29, // 1003 ja 0x102e
    0x89, 0xff, // 1005 mov edi, edi
    0xff, 0x24, 0xfd, 0x40, 0x10, 0x00, 0x00, // 1007 jmp [rdi*8 + 0x1040]
    0x83, 0xfe, 0x01, // 100e cmp esi, 1
    0x77, 0x1b, // 1011 ja 0x102e
    0x89, 0xf6, // 1013 mov esi, esi
    0xff, 0x24, 0xf5, 0x50, 0x10, 0x00, 0x00, // 1015 jmp [rsi*8 + 0x1050]
    0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3, // 101c inner case 0
    0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3, // 1022 inner case 1
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3, // 1028 outer case 1
    0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3, // 102e default
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1034 padding
    0x0e, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1040 -> 0x100e
    0x28, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1048 -> 0x1028
    0x1c, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1050 -> 0x101c
    0x22, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1058 -> 0x1022
];

/// `TABLE_SWITCH` opened as one function, `pick`.
pub(crate) fn table_switch() -> Literal {
    Literal::of_code(TABLE_SWITCH, &[("pick", BASE, 0x2c)])
}

/// A slot the loader binds to an import, as a `JUMP_SLOT` record states it.
pub(crate) fn import_slot(vaddr: u64, import: &str) -> Relocation {
    Relocation {
        vaddr,
        ntype: 7,
        width: 8,
        symbol: Some(Box::new(RelocationSymbol {
            name: import.into(),
            ..RelocationSymbol::default()
        })),
        applies: Applies::Symbol,
        ..Relocation::default()
    }
}

/// What the loader writes into an import's slot: the import's address, which another image defines.
pub(crate) fn import_write(place: u64, width: u64, import: &str) -> LoaderWrite {
    LoaderWrite {
        place,
        width,
        kind: WriteKind::Import {
            symbol: import.to_owned(),
            library: None,
        },
        encoding: r2engine::program::Encoding::Word,
    }
}

/// One run of code the loader maps readable and executable.
pub(crate) fn code_segment(vaddr: u64, vsize: u64) -> Segment {
    Segment {
        vaddr,
        vsize,
        file_size: vsize,
        permissions: Permissions {
            read: true,
            write: false,
            execute: true,
        },
        ..Segment::default()
    }
}

/// The bytes, the container's statement about them, and what has been written.
pub(crate) struct Literal {
    code: &'static [u8],
    patches: BTreeMap<u64, u8>,
    written: Vec<(u64, Range<u64>)>,
    revision: u64,
    header: u64,
    container: Container,
}

impl Literal {
    pub(crate) fn new() -> Self {
        let function = |name: &str, vaddr, size| Symbol {
            name: name.into(),
            vaddr,
            size,
            kind: SymbolKind::Function,
            defined: true,
            thumb: false,
            ..Symbol::default()
        };
        Self {
            code: &CODE,
            patches: BTreeMap::new(),
            written: Vec::new(),
            revision: 0,
            header: 0,
            container: Container {
                format: Format::Elf,
                arch: Arch {
                    name: "x86-64".to_owned(),
                    bits: 64,
                    endian: Endian::Little,
                    instructions: None,
                },
                segments: vec![code_segment(BASE, CODE.len() as u64)],
                sections: vec![Section {
                    name: ".text".to_owned(),
                    vaddr: BASE,
                    vsize: STUB - BASE,
                    role: SectionRole::Code,
                    loaded: true,
                    ..Section::default()
                }],
                symbols: vec![
                    function("one", ONE, 6),
                    function("caller", CALLER, 6),
                    function("two", TWO, 6),
                    function("forked", FORKED, 0x15),
                    function("joined", JOINED, 0x10),
                    function("passes", PASSES, 0xd),
                    function("stepped", STEPPED, 0xc),
                ],
                // The one C library an unversioned import binds to (doc/adr-call-boundary.md, S8).
                libraries: vec!["libc.so.6".to_owned()],
                // Each program stands for a C one, as its compile units would state (D837).
                languages: r2engine::program::Languages {
                    program: r2engine::program::SourceLanguage::C,
                    ..r2engine::program::Languages::default()
                },
                ..Container::default()
            },
        }
    }

    /// An x86-64 program of one run of code at `BASE`, stating each `(name, vaddr, size)` as a function.
    pub(crate) fn of_code(code: &'static [u8], functions: &[(&str, u64, u64)]) -> Self {
        let mut program = Self::new();
        program.code = code;
        program.container.segments = vec![code_segment(BASE, code.len() as u64)];
        program.container.sections[0].vsize = code.len() as u64;
        program.container.sections[0].file_size = code.len() as u64;
        program.container.symbols = functions
            .iter()
            .map(|(name, vaddr, size)| Symbol {
                name: (*name).into(),
                vaddr: *vaddr,
                size: *size,
                kind: SymbolKind::Function,
                defined: true,
                thumb: false,
                ..Symbol::default()
            })
            .collect();
        program
    }

    /// The same bytes, the container stating where the loader places them.
    pub(crate) fn loaded(mut self, load: r2abi::statement::LoadBase) -> Self {
        self.container.posture.load = load;
        self
    }

    /// A little-endian ARM program: a stated ARM function that calls into
    /// Thumb code nothing states, and a stated veneer that switches to ARM.
    pub(crate) fn arm_thumb() -> Self {
        let mut program = Self::new().in_arm();
        program.code = &ARM_THUMB;
        program.container.segments = vec![code_segment(BASE, ARM_THUMB.len() as u64)];
        program.container.sections[0].vsize = ARM_THUMB.len() as u64;
        let symbol = |name: &str, vaddr, kind, thumb| Symbol {
            name: name.into(),
            vaddr,
            size: 0,
            kind,
            defined: true,
            thumb,
            ..Symbol::default()
        };
        program.container.symbols = vec![
            symbol("entry", ARM_ENTRY, SymbolKind::Function, false),
            symbol("veneer", VENEER, SymbolKind::Function, true),
            symbol("$t", VENEER, SymbolKind::Mapping(Mapping::Thumb), false),
            symbol("$a", VENEER + 4, SymbolKind::Mapping(Mapping::Arm), false),
        ];
        program
    }

    /// The same bytes as little-endian AArch64.
    pub(crate) fn in_aarch64(mut self) -> Self {
        self.container.arch = Arch {
            name: "aarch64".to_owned(),
            bits: 64,
            endian: Endian::Little,
            instructions: None,
        };
        self
    }

    /// The same bytes, the container stating `name` at `bits`.
    pub(crate) fn in_machine(mut self, name: &str, bits: u32) -> Self {
        self.container.arch = Arch {
            name: name.to_owned(),
            bits,
            endian: Endian::Little,
            instructions: None,
        };
        self
    }

    /// The same bytes as 32-bit x86.
    pub(crate) fn in_i386(mut self) -> Self {
        self.container.arch = Arch {
            name: "x86".to_owned(),
            bits: 32,
            endian: Endian::Little,
            instructions: None,
        };
        self
    }

    /// The same bytes as little-endian 32-bit ARM.
    pub(crate) fn in_arm(mut self) -> Self {
        self.container.arch = Arch {
            name: "arm".to_owned(),
            bits: 32,
            endian: Endian::Little,
            instructions: None,
        };
        self
    }

    /// The same bytes as little-endian Thumb: each function symbol Thumb, `$t` at `BASE`.
    pub(crate) fn in_thumb(mut self) -> Self {
        for symbol in &mut self.container.symbols {
            symbol.thumb = true;
        }
        self.container.symbols.push(Symbol {
            name: "$t".into(),
            vaddr: BASE,
            kind: SymbolKind::Mapping(Mapping::Thumb),
            defined: true,
            ..Symbol::default()
        });
        self.in_arm()
    }

    /// A `.plt` holding PLT0, the zero pad after it, and one stub for `_Exit`, then a caller.
    pub(crate) fn plt() -> Self {
        Self::plt_importing("_Exit")
    }

    /// [`Self::plt`] with its one slot filled by an `IRELATIVE` resolver: no import is bound anywhere.
    pub(crate) fn plt_resolved() -> Self {
        let mut program = Self::plt();
        program.container.relocations.clear();
        for write in &mut program.container.loader_writes {
            if matches!(write.kind, WriteKind::Import { .. }) {
                write.kind = WriteKind::Resolver(BASE + 0x40);
            }
        }
        program
    }

    /// The same `.plt` padded as ld pads it, its sections aligned as ld
    /// states them.
    pub(crate) fn plt_nop_padded() -> Self {
        let mut program = Self::plt();
        program.code = &PLT_NOP_PADDED;
        for section in &mut program.container.sections {
            section.align = 16;
        }
        program
    }

    /// The same `.plt`, its stub flushing a cache line before it jumps.
    pub(crate) fn plt_fenced() -> Self {
        let mut program = Self::plt();
        program.code = &PLT_FENCED;
        program
    }

    /// The same `.plt`, its one stub standing for `import`.
    pub(crate) fn plt_importing(import: &str) -> Self {
        let mut program = Self::new();
        program.code = &PLT;
        program.container.segments = vec![code_segment(BASE, PLT.len() as u64)];
        program.container.sections = vec![
            Section {
                name: ".plt".to_owned(),
                vaddr: BASE,
                vsize: 0x20,
                role: SectionRole::Code,
                loaded: true,
                ..Section::default()
            },
            Section {
                name: ".text".to_owned(),
                vaddr: PLT_CALLER,
                vsize: 6,
                role: SectionRole::Code,
                loaded: true,
                ..Section::default()
            },
        ];
        program.container.symbols.clear();
        program.container.relocations = vec![import_slot(PLT_SLOT, import)];
        // The two words before the slot are the ones the x86-64 psABI reserves
        // for the lazy resolver, which the loader writes with no relocation
        // naming them, and which the first entry reads.
        program.container.loader_writes = vec![
            LoaderWrite {
                place: PLT_SLOT - 0x10,
                width: 0x10,
                kind: WriteKind::Unknown,
                encoding: r2engine::program::Encoding::Word,
            },
            import_write(PLT_SLOT, 8, import),
        ];
        program
    }

    /// [`Self::plt_importing`] as 32-bit x86: four-byte words, the resolver's two below the slot.
    pub(crate) fn plt_importing_i386(import: &str) -> Self {
        let mut program = Self::plt_importing(import).in_i386();
        program.code = &PLT_I386;
        let mut slot = import_slot(PLT_SLOT, import);
        slot.width = 4;
        program.container.relocations = vec![slot];
        program.container.loader_writes = vec![
            LoaderWrite {
                place: PLT_SLOT - 8,
                width: 8,
                kind: WriteKind::Unknown,
                encoding: r2engine::program::Encoding::Word,
            },
            import_write(PLT_SLOT, 4, import),
        ];
        program
    }

    /// A `.plt` whose stub is for `import`, then `code`: a function of the program's own that reaches it.
    pub(crate) fn plt_wrapped(import: &str, code: &'static [u8]) -> Self {
        let mut program = Self::plt_importing(import).running_on(GLIBC);
        program.code = code;
        program.container.segments = vec![code_segment(BASE, code.len() as u64)];
        program.container.sections[1].vsize = code.len() as u64 - 0x20;
        program
    }

    /// [`Self::plt_wrapped`] with a wrapper that frees only a pointer that is set.
    pub(crate) fn plt_guarded_wrapper() -> Self {
        Self::plt_wrapped("free", &PLT_GUARDED_WRAPPER)
    }

    /// [`Self::plt_wrapped`] with a function that is one jump to the stub for `import`.
    pub(crate) fn plt_forwarding_to(import: &str) -> Self {
        Self::plt_wrapped(import, &PLT_FORWARDING_WRAPPER)
    }

    /// [`Self::plt_wrapped`] with a wrapper that computes the stub's argument.
    pub(crate) fn plt_computing_wrapper() -> Self {
        Self::plt_wrapped("malloc", &PLT_COMPUTING_WRAPPER)
    }

    /// [`Self::plt_importing`] with the container stating the stub at [`PLT_STUB`] stands for `stated`, as
    /// Mach-O's indirect symbol table does, while its jump goes through the slot bound to `bound`.
    pub(crate) fn plt_declaring(stated: &str, bound: &str) -> Self {
        let mut program = Self::plt_importing(bound);
        program.container.import_stubs = vec![r2engine::program::ImportStub {
            vaddr: PLT_STUB,
            size: 0x10,
            symbol: stated.to_owned(),
        }];
        program
    }

    /// [`Self::plt_importing`], its caller writing `edi` before the call.
    pub(crate) fn plt_passing(import: &str) -> Self {
        let mut program = Self::plt_importing(import);
        program.code = &PLT_PASSING;
        program.container.segments = vec![code_segment(BASE, PLT_PASSING.len() as u64)];
        program.container.sections[1].vsize = 0x0b;
        program
    }

    /// [`Self::plt`]'s import slot, and one code section holding only `jmp rax`: a tail transfer
    /// through no word the loader writes.
    pub(crate) fn tail_section() -> Self {
        let mut program = Self::plt();
        program.code = &TAIL_THROUGH_A_REGISTER;
        program.container.segments = vec![code_segment(BASE, 2)];
        program.container.sections.truncate(1);
        ".text.tail".clone_into(&mut program.container.sections[0].name);
        program.container.sections[0].vsize = 2;
        program
    }

    /// A Mach-O stub helper whose header reads `dyld_stub_binder`'s slot.
    pub(crate) fn stub_helper() -> Self {
        let mut program = Self::plt_importing("dyld_stub_binder");
        program.code = &STUB_HELPER;
        program.container.segments = vec![code_segment(BASE, STUB_HELPER.len() as u64)];
        program.container.sections.truncate(1);
        "__stub_helper".clone_into(&mut program.container.sections[0].name);
        program.container.sections[0].vsize = STUB_HELPER.len() as u64;
        program
    }

    /// [`Self::plt`] as ld lays it out for CET: the stub in `.plt.sec`, PLT0 and the lazy entry in `.plt`.
    pub(crate) fn plt_cet() -> Self {
        let mut program = Self::plt();
        program.code = &PLT_CET;
        program.container.segments = vec![code_segment(BASE, PLT_CET.len() as u64)];
        let section = |name: &str, vaddr, vsize| Section {
            name: name.to_owned(),
            vaddr,
            vsize,
            role: SectionRole::Code,
            loaded: true,
            ..Section::default()
        };
        program.container.sections = vec![
            section(".plt", BASE, 0x20),
            section(".plt.sec", PLT_SEC_STUB, 0x10),
            section(".text", BASE + 0x30, 6),
        ];
        program
    }

    /// The same program, stated as Go built by the toolchain of `version`, where one is stated,
    /// its pclntab marking the functions at `assembly` as written in assembly.
    pub(crate) fn in_go(mut self, version: Option<(u32, u32)>, assembly: Option<&[u64]>) -> Self {
        self.container.languages = r2engine::program::Languages {
            program: r2engine::program::SourceLanguage::Go,
            ranges: Vec::new(),
            go_versions: version.map(r2abi::statement::GoVersions::exactly),
            go_assembly: assembly.map(|entries| entries.iter().copied().collect()),
        };
        self
    }

    /// The same program, the function at `range` stated as written in `language`.
    pub(crate) fn with_language_at(
        mut self,
        range: Range<u64>,
        language: r2engine::program::SourceLanguage,
    ) -> Self {
        self.container.languages.ranges = vec![(range, language)];
        self
    }

    /// The same program, stated as written in `language`.
    pub(crate) fn in_language(mut self, language: r2engine::program::SourceLanguage) -> Self {
        self.container.languages.program = language;
        self
    }

    /// The same program as a Mach-O, which states Darwin by its format.
    pub(crate) fn mach_o(mut self) -> Self {
        self.container.format = Format::MachO;
        self
    }

    /// The same program as a PE, which states Windows and Microsoft x64 by its format.
    pub(crate) fn pe(mut self) -> Self {
        self.container.format = Format::Pe;
        self.container.libraries.clear();
        self
    }

    /// The same program, its `DT_NEEDED` naming these libraries.
    pub(crate) fn needing(mut self, libraries: &[&str]) -> Self {
        self.container.libraries = libraries.iter().map(|name| (*name).to_owned()).collect();
        self
    }

    /// The same program, its `.gnu.version_r` needing these versions of `library`.
    pub(crate) fn needing_versions(mut self, library: &str, versions: &[&str]) -> Self {
        self.container
            .version_needs
            .push(r2engine::program::VersionNeed {
                library: library.into(),
                versions: versions.iter().map(|version| (*version).into()).collect(),
            });
        self
    }

    /// The same program, its container stating this of the platform it runs on.
    pub(crate) fn running_on(mut self, evidence: &[PlatformEvidence]) -> Self {
        self.container.platform = evidence.iter().copied().collect();
        self
    }

    /// The same code as a `.plt`, stating a 32-bit slot at `slot` the loader fills with `import`.
    pub(crate) fn in_plt(mut self, slot: u64, import: &str) -> Self {
        ".plt".clone_into(&mut self.container.sections[0].name);
        self.container.symbols.clear();
        self.container.relocations.push(import_slot(slot, import));
        self.container
            .loader_writes
            .push(import_write(slot, 4, import));
        self
    }

    /// The same program with one symbol stripped from the container.
    pub(crate) fn stripped_of(mut self, name: &str) -> Self {
        self.container
            .symbols
            .retain(|symbol| &*symbol.name != name);
        self
    }

    /// The same program with one more function stated, wherever it points.
    pub(crate) fn stating(mut self, name: &str, vaddr: u64) -> Self {
        self.container.symbols.push(Symbol {
            name: name.into(),
            vaddr,
            size: 0,
            kind: SymbolKind::Function,
            defined: true,
            thumb: false,
            ..Symbol::default()
        });
        self
    }

    /// The same program with `size` zero bytes mapped at address 0, as an ELF header is in a shared object.
    pub(crate) fn with_header(mut self, size: u64) -> Self {
        self.header = size;
        self.preceded_by(Section {
            name: ".header".to_owned(),
            vaddr: 0,
            vsize: size,
            role: SectionRole::Data,
            loaded: true,
            ..Section::default()
        })
    }

    /// The same program with a section listed ahead of its code.
    pub(crate) fn preceded_by(mut self, section: Section) -> Self {
        self.container.sections.insert(0, section);
        self
    }

    /// The same program with one more frame its call-frame information states, covering `range`
    /// and entered as `entry` says.
    pub(crate) fn unwinding(mut self, range: Range<u64>, entry: r2abi::frames::FrameEntry) -> Self {
        self.container.unwind.insert(r2abi::frames::UnwindFrame {
            start: range.start,
            end: range.end,
            saves: BTreeMap::new(),
            entry,
            pads: Box::default(),
            lsda: r2abi::frames::LsdaRead::None,
        });
        self
    }

    /// The same program with one more frame entered as a call leaves it, whose LSDA, read as
    /// `lsda` says, states `pads` as `(start, end, pad)` call-site ranges (D570).
    pub(crate) fn unwinding_to(
        mut self,
        range: Range<u64>,
        pads: &[(u64, u64, Option<u64>)],
        lsda: r2abi::frames::LsdaRead,
    ) -> Self {
        let pads = (pads.iter())
            .map(|&(start, end, pad)| r2abi::frames::CallSiteRange { start, end, pad })
            .collect();
        self.container.unwind.insert(r2abi::frames::UnwindFrame {
            start: range.start,
            end: range.end,
            saves: BTreeMap::new(),
            entry: r2abi::frames::FrameEntry::Called,
            pads,
            lsda,
        });
        self.container.unwind.seal_pads();
        self
    }

    /// The same program with one more entry point in the container.
    pub(crate) fn entering(mut self, vaddr: u64, kind: EntryKind) -> Self {
        self.container.entries.push(Entry {
            vaddr,
            kind,
            thumb: false,
            ..Entry::default()
        });
        self
    }

    /// The same program entering `vaddr` as `kind`, from the word the container states at `slot`.
    pub(crate) fn entering_from(mut self, vaddr: u64, kind: EntryKind, slot: u64) -> Self {
        self.container.entries.push(Entry {
            vaddr,
            kind,
            thumb: false,
            stated_at: Some(r2abi::statement::StatedAt {
                offset: slot - BASE,
                vaddr: Some(slot),
            }),
        });
        self
    }

    /// The same program, its code section ending at `end`: what follows is no code.
    pub(crate) fn text_ending(mut self, end: u64) -> Self {
        self.container.sections[0].vsize = end - BASE;
        self.container.sections[0].file_size = end - BASE;
        self
    }

    /// The same program with one more symbol in the container.
    pub(crate) fn declaring(mut self, symbol: Symbol) -> Self {
        self.container.symbols.push(symbol);
        self
    }

    /// The same program with what its debug information would declare.
    pub(crate) fn with_declarations(mut self, declarations: r2abi::Declarations) -> Self {
        self.container.declarations = declarations;
        self
    }

    /// The same program with an import: a linkage stub, and the slot it reads.
    pub(crate) fn importing(self, import: &str) -> Self {
        self.importing_through(STUB..STUB + 6, SLOT, import)
    }

    /// [`Self::importing`] with the stub over `stub` and the slot at `slot`.
    pub(crate) fn importing_through(mut self, stub: Range<u64>, slot: u64, import: &str) -> Self {
        let section = |name: &str, vaddr, vsize, is_code| Section {
            name: name.to_owned(),
            vaddr,
            vsize,
            role: if is_code {
                SectionRole::Code
            } else {
                SectionRole::Data
            },
            loaded: true,
            ..Section::default()
        };
        // The code before the stub is the program's own; the stub and its slot are the loader's.
        let code = &mut self.container.sections[0];
        code.vsize = code.vsize.min(stub.start - code.vaddr);
        self.container.sections.extend([
            section(".plt", stub.start, stub.end - stub.start, true),
            section(".got", slot, 8, false),
        ]);
        self.container.relocations.push(import_slot(slot, import));
        // The loader writes the import's address into the slot, as the container states for every relocation.
        self.container
            .loader_writes
            .push(import_write(slot, 8, import));
        self
    }

    /// [`Self::importing`], the container naming the DLL that defines the import, as a PE's
    /// import directory does.
    pub(crate) fn importing_from(self, dll: &str, import: &str) -> Self {
        let mut program = self.importing(import);
        program.container.symbols.push(Symbol {
            name: import.into(),
            vaddr: SLOT,
            import: true,
            library: Some(dll.into()),
            ..Symbol::default()
        });
        program
    }

    /// The same program, its PE load configuration naming the `/GS` cookie at `address`.
    pub(crate) fn with_security_cookie(mut self, address: u64) -> Self {
        self.container.security_cookie = Some(address);
        self
    }

    /// The same program stating `import` from `dylib`, as a two-level namespace's ordinal names it.
    pub(crate) fn with_dylib(mut self, import: &str, dylib: &str) -> Self {
        self.container.symbols.push(Symbol {
            name: import.into(),
            import: true,
            library: Some(dylib.into()),
            ..Symbol::default()
        });
        self
    }

    /// The same program with a data section, where a write can put a string.
    pub(crate) fn with_data(mut self) -> Self {
        self.container.sections.push(Section {
            name: ".data".to_owned(),
            vaddr: TEXT,
            vsize: 8,
            role: SectionRole::Data,
            loaded: true,
            ..Section::default()
        });
        self
    }

    /// The same program with its code ending at `end` and the rest of its bytes a data section.
    pub(crate) fn with_data_after(self, end: u64) -> Self {
        self.split_at(end, ".rodata", false)
    }

    /// The same program with its code ending at `end` and the rest of its bytes a second section the container states holds instructions.
    pub(crate) fn with_code_after(self, end: u64) -> Self {
        self.split_at(end, ".init", true)
    }

    /// The same program with its first section ending at `end` and the rest of its bytes this one.
    fn split_at(mut self, end: u64, name: &str, is_code: bool) -> Self {
        let code = &mut self.container.sections[0];
        let stop = code.vaddr + code.vsize;
        code.vsize = end - code.vaddr;
        self.container.sections.push(Section {
            name: name.to_owned(),
            vaddr: end,
            vsize: stop - end,
            role: if is_code {
                SectionRole::Code
            } else {
                SectionRole::Data
            },
            loaded: true,
            ..Section::default()
        });
        self
    }

    /// The same program with its bytes from `end` on mapped as data: readable, and no instruction there can run.
    pub(crate) fn data_mapped_after(self, end: u64) -> Self {
        self.data_after(end, false)
    }

    /// The same program with its bytes from `end` on mapped as data the program may write once it runs.
    pub(crate) fn writable_data_after(self, end: u64) -> Self {
        self.data_after(end, true)
    }

    fn data_after(mut self, end: u64, write: bool) -> Self {
        let code = &mut self.container.segments[0];
        let stop = code.vaddr + code.vsize;
        code.vsize = end - code.vaddr;
        code.file_size = code.vsize;
        self.container.segments.push(Segment {
            vaddr: end,
            vsize: stop - end,
            file_size: stop - end,
            permissions: Permissions {
                read: true,
                write,
                execute: false,
            },
            ..Segment::default()
        });
        self
    }

    /// The same program, stating that the loader makes this range read-only once it is done.
    pub(crate) fn sealed(mut self, range: Range<u64>) -> Self {
        self.container.sealed.push(range);
        self
    }

    /// The same program, stating that only the loader reads this range: a header or one of its tables.
    pub(crate) fn loader_tables(mut self, range: Range<u64>) -> Self {
        self.container.loader_tables.push(range);
        self
    }

    /// The same program, its container stating the dynamic linker that loads it (`PT_INTERP`).
    pub(crate) fn interpreted(mut self) -> Self {
        self.container.posture.interpreter = Some("/lib64/ld-linux-x86-64.so.2".to_owned());
        self
    }

    /// The same program, with the container naming its `index`th section `name`.
    pub(crate) fn renamed(mut self, index: usize, name: &str) -> Self {
        name.clone_into(&mut self.container.sections[index].name);
        self
    }

    /// The same program, with one more relocation record the container states.
    pub(crate) fn relocated(mut self, relocation: Relocation) -> Self {
        self.container.relocations.push(relocation);
        self
    }

    /// The same program, stating that the loader writes this before it runs.
    pub(crate) fn loader_written(mut self, write: LoaderWrite) -> Self {
        self.container.loader_writes.push(write);
        self.container
            .loader_writes
            .sort_by_key(|write| write.place);
        self
    }

    /// Write bytes over the program's own, as a patch would.
    pub(crate) fn write(&mut self, vaddr: u64, bytes: &[u8]) {
        for (offset, byte) in bytes.iter().enumerate() {
            self.patches.insert(vaddr + offset as u64, *byte);
        }
        self.revision += 1;
        self.written
            .push((self.revision, vaddr..vaddr + bytes.len() as u64));
    }
}

impl Source for Literal {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        if vaddr < self.header {
            let left = usize::try_from(self.header - vaddr).unwrap_or(usize::MAX);
            return Some(vec![0; max.min(left)]);
        }
        let offset = usize::try_from(vaddr.checked_sub(BASE)?).ok()?;
        let rest = self.code.get(offset..).filter(|rest| !rest.is_empty())?;
        Some(
            rest.iter()
                .take(max)
                .enumerate()
                .map(|(at, byte)| *self.patches.get(&(vaddr + at as u64)).unwrap_or(byte))
                .collect(),
        )
    }

    fn container(&self) -> &Container {
        &self.container
    }

    fn identity(&self) -> u64 {
        0
    }

    fn byte_revision(&self) -> u64 {
        self.revision
    }

    fn written_since(&self, revision: u64, range: &Range<u64>) -> bool {
        self.written.iter().any(|(at, written)| {
            *at > revision && written.start < range.end && range.start < written.end
        })
    }

    fn patched(&self, vaddr: u64) -> bool {
        self.patches.contains_key(&vaddr)
    }
}

/// A literal program whose instruction at `at` cannot be read without a defect.
pub(crate) struct Faulting {
    pub literal: Literal,
    pub at: u64,
}

impl Source for Faulting {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        assert_ne!(vaddr, self.at, "a defect reading {vaddr:#x}");
        self.literal.read(vaddr, max)
    }

    fn container(&self) -> &Container {
        self.literal.container()
    }

    fn identity(&self) -> u64 {
        self.literal.identity()
    }

    fn byte_revision(&self) -> u64 {
        self.literal.byte_revision()
    }

    fn written_since(&self, revision: u64, range: &Range<u64>) -> bool {
        self.literal.written_since(revision, range)
    }
}

/// The literal program, opened.
pub(crate) fn opened() -> OpenProgram<Literal> {
    OpenProgram::of(Literal::new())
}

/// `text` split at its commas outside parentheses, each piece trimmed.
fn top_level(text: &str) -> Vec<String> {
    let mut pieces = vec![String::new()];
    let mut depth = 0usize;
    for c in text.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                pieces.push(String::new());
                continue;
            }
            _ => {}
        }
        pieces.last_mut().expect("one piece").push(c);
    }
    pieces
        .into_iter()
        .map(|piece| piece.trim().to_owned())
        .filter(|piece| !piece.is_empty() && piece != "void")
        .collect()
}

/// The text between `open`'s parenthesis and the one that closes it.
fn parenthesized(text: &str, open: usize) -> Option<&str> {
    let mut depth = 0usize;
    for (at, c) in text[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' if depth == 1 => return Some(&text[open + 1..open + at]),
            ')' => depth -= 1,
            _ => {}
        }
    }
    None
}

/// A line with an unproven result's carrier identity taken off its returned value (D201):
/// `return r2sleigh_carrier_u32(x);` reads `return x;`.
pub(crate) fn uncarried(line: &str) -> String {
    let Some(at) = line.find("r2sleigh_carrier_u") else {
        return line.to_owned();
    };
    let Some(open) = line[at..].find('(').map(|open| at + open) else {
        return line.to_owned();
    };
    let Some(inner) = parenthesized(line, open) else {
        return line.to_owned();
    };
    let close = open + 1 + inner.len();
    format!("{}{inner}{}", &line[..at], &line[close + 1..])
}

/// The rendered function's parameters, as `(type, name)`, read off its signature line.
///
/// Each pipeline spells a parameter its own way, so a test compares the
/// parameters' count, types and uses, never one pipeline's spelling of a name.
pub(crate) fn parameters(c: &str) -> Vec<(String, String)> {
    let signature = c.lines().next().unwrap_or_default();
    let Some(open) = signature.find('(') else {
        return Vec::new();
    };
    top_level(parenthesized(signature, open).unwrap_or_default())
        .into_iter()
        .map(|parameter| {
            let split = parameter.rfind([' ', '*']).map_or(0, |at| at + 1);
            let (ty, name) = parameter.split_at(split);
            (ty.trim().to_owned(), name.to_owned())
        })
        .collect()
}

/// `caller` stores 5 into `local` before its call to `store_through` and reads `local` after it: the
/// callee's write through the stack argument is not folded away as 5 (D217).
pub(crate) fn assert_local_stays_in_memory(caller: &str) {
    let call = caller.find("call to store_through").expect(caller);
    let stored = caller.find("(uint32_t)5U);").expect(caller);
    let read = caller.rfind("r2sleigh_load_u32(").expect(caller);
    assert!(stored < call && call < read, "{caller}");
    assert!(!caller.contains("r2sleigh_carrier_u32(5)"), "{caller}");
}

/// The arguments of the first call to `callee` in the body (past the signature
/// and any declaration of it), split at their top-level commas.
pub(crate) fn call_arguments(c: &str, callee: &str) -> Option<Vec<String>> {
    let call = format!("{callee}(");
    c.lines().skip(1).find_map(|line| {
        let at = line.find(&call)?;
        let before = line[..at].trim_end();
        // `T callee(T, T);` declares it: a type, never `return` or an assignment, before the name.
        let declares = !before.is_empty()
            && !before.contains('=')
            && !before.ends_with("return")
            && before.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '*');
        if declares {
            return None;
        }
        let open = at + callee.len();
        parenthesized(line, open).map(top_level)
    })
}

/// `expression` without its leading casts and enclosing parentheses: what it
/// converts, whichever pipeline spelled the conversion.
pub(crate) fn bare(expression: &str) -> &str {
    let mut expression = expression.trim();
    while expression.starts_with('(') {
        let Some(inner) = parenthesized(expression, 0) else {
            break;
        };
        let rest = expression[inner.len() + 2..].trim_start();
        let cast = inner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ' ' || c == '*');
        if rest.is_empty() {
            expression = inner.trim();
        } else if cast {
            expression = rest;
        } else {
            break;
        }
    }
    expression
}

/// `jmp rax`, padded to the decoder's window.
const TAIL_THROUGH_A_REGISTER: [u8; 16] = [
    0xff, 0xe0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

thread_local! {
    static RAISED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many panics `work` raised on this thread, caught by isolation or not: a caught panic
/// is still a defect (`r2engine::isolation`), though the C its fallback renders may not move.
pub(crate) fn panics_raised(work: impl FnOnce()) -> usize {
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            RAISED.with(|raised| raised.set(raised.get() + 1));
            previous(info);
        }));
    });
    let before = RAISED.with(std::cell::Cell::get);
    work();
    RAISED.with(std::cell::Cell::get) - before
}
