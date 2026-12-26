//! Every pair of a pointer and an integer use, on one value and across a merge (B4,
//! doc/adr-call-boundary.md, "Class (B4)").

use crate::common;

use common::{BASE, Literal};
use r2abi::statement::LoadBase;
use r2engine::program::OpenProgram;

/// A value of `probe(a, b, c)`: `a` in RBX, `b` in R12, `c ? b : a` in R13.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum On {
    A,
    B,
    Merge,
}

/// One use of a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    /// `signal(10, v)`: a slot declared a pointer to code.
    Signal,
    /// `free(v)`: a slot declared `void *`.
    Free,
    /// `mov eax, [v]`
    Load,
    /// `movups xmm0, [v]`: an access no C integer is as wide as.
    WideLoad,
    /// `reads(v)`, whose body loads four bytes through it.
    Dereferenced,
    /// `call v`
    CallThrough,
    /// `mov dword [v + 8], 5`
    StoreAhead,
    /// `mov dword [v - 8], 5`
    StoreBehind,
    /// `lock xadd [v + 8], ecx`
    Exchange,
    /// `call [v + 16]`
    CallSlot,
    /// `mov dword [v + rcx * 4 + 8], 5`
    StoreIndexed,
    /// `and v, -8` and then `mov dword [v], 5`
    StoreRounded,
    /// `signal(10, v + 8)`
    SignalAhead,
    /// `rep stosq` through `v`
    Fill,
    /// `rep movsq` from `v`
    Copy,
    /// `malloc(v)`: a slot declared an integer.
    Malloc,
    /// `sar v, 3`
    Shift,
    /// `div v, 7`
    Divide,
    /// `v < 5`, which a branch reads.
    Branch,
    /// `v < 5`, only stored.
    Compare,
    /// `(double)v`
    ToFloat,
    /// `v` itself stored to a global, which states nothing.
    Stored,
}

use On::{A, B, Merge};
use Use::*;

const POINTERS: [Use; 15] = [
    Signal,
    Free,
    Load,
    WideLoad,
    Dereferenced,
    CallThrough,
    StoreAhead,
    StoreBehind,
    Exchange,
    CallSlot,
    StoreIndexed,
    StoreRounded,
    SignalAhead,
    Fill,
    Copy,
];
/// The integer uses no declaration states.
const OPERATIONS: [Use; 5] = [Shift, Divide, Branch, Compare, ToFloat];

const READS: u64 = BASE + 0x200;
const SIGNAL: u64 = BASE + 0x280;
const FREE: u64 = BASE + 0x290;
const MALLOC: u64 = BASE + 0x2a0;
const GLOBAL: u64 = BASE + 0x1000;

/// The bytes of `probe`, appended an instruction at a time.
struct Text(Vec<u8>);

impl Text {
    fn push(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// `op` and the displacement from its end, `after` bytes past it, to `target`.
    fn relative(&mut self, op: &[u8], target: u64, after: u64) {
        self.push(op);
        let end = BASE + self.0.len() as u64 + 4 + after;
        let displacement = i32::try_from(target as i64 - end as i64).expect("within reach");
        self.push(&displacement.to_le_bytes());
    }

    /// `mov to, on`, `to` numbered as the instruction set does.
    fn read(&mut self, on: On, to: u8) {
        let (rex, from) = match on {
            A => (0x48, 3),
            B => (0x4c, 4),
            Merge => (0x4c, 5),
        };
        self.push(&[rex, 0x89, 0xc0 | from << 3 | to]);
    }

    fn uses(&mut self, on: On, what: Use) {
        const RAX: u8 = 0;
        const RSI: u8 = 6;
        const RDI: u8 = 7;
        const STORE_RAX: &[u8] = &[0x48, 0x89, 0x05];
        let call = |text: &mut Self, to, target| {
            text.read(on, to);
            text.relative(&[0xe8], target, 0);
        };
        match what {
            Signal => {
                self.push(&[0xbf, 0x0a, 0x00, 0x00, 0x00]); // mov edi, 10
                call(self, RSI, SIGNAL);
            }
            Free => call(self, RDI, FREE),
            Malloc => call(self, RDI, MALLOC),
            Dereferenced => call(self, RDI, READS),
            SignalAhead => {
                self.push(&[0xbf, 0x0a, 0x00, 0x00, 0x00]); // mov edi, 10
                self.read(on, RSI);
                self.push(&[0x48, 0x83, 0xc6, 0x08]); // add rsi, 8
                self.relative(&[0xe8], SIGNAL, 0);
            }
            Fill => {
                self.read(on, RDI);
                self.push(&[0xb9, 0x04, 0x00, 0x00, 0x00, 0x31, 0xc0]); // mov ecx, 4; xor eax, eax
                self.push(&[0xf3, 0x48, 0xab]); // rep stosq
            }
            Copy => {
                self.read(on, RSI);
                self.relative(&[0x48, 0x8d, 0x3d], GLOBAL, 0); // lea rdi, [global]
                self.push(&[0xb9, 0x04, 0x00, 0x00, 0x00]); // mov ecx, 4
                self.push(&[0xf3, 0x48, 0xa5]); // rep movsq
            }
            _ => {
                self.read(on, RAX);
                match what {
                    StoreAhead => self.push(&[0xc7, 0x40, 0x08, 0x05, 0, 0, 0]),
                    StoreBehind => self.push(&[0xc7, 0x40, 0xf8, 0x05, 0, 0, 0]),
                    Exchange => {
                        self.push(&[0xb9, 0x01, 0x00, 0x00, 0x00]); // mov ecx, 1
                        self.push(&[0xf0, 0x0f, 0xc1, 0x48, 0x08]);
                    }
                    CallSlot => self.push(&[0xff, 0x50, 0x10]),
                    StoreIndexed => {
                        self.relative(&[0x48, 0x63, 0x0d], GLOBAL, 0); // movsxd rcx, [global]
                        self.push(&[0xc7, 0x44, 0x88, 0x08, 0x05, 0, 0, 0]);
                    }
                    StoreRounded => {
                        self.push(&[0x48, 0x83, 0xe0, 0xf8]);
                        self.push(&[0xc7, 0x00, 0x05, 0, 0, 0]);
                    }
                    Load => {
                        self.push(&[0x8b, 0x00]); // mov eax, [rax]
                        self.relative(&[0x89, 0x05], GLOBAL, 0);
                    }
                    WideLoad => {
                        self.push(&[0x0f, 0x10, 0x00]); // movups xmm0, [rax]
                        self.relative(&[0x0f, 0x11, 0x05], GLOBAL, 0);
                    }
                    CallThrough => self.push(&[0xff, 0xd0]), // call rax
                    Shift => {
                        self.push(&[0x48, 0xc1, 0xf8, 0x03]); // sar rax, 3
                        self.relative(STORE_RAX, GLOBAL, 0);
                    }
                    Divide => {
                        self.push(&[0x31, 0xd2]); // xor edx, edx
                        self.push(&[0xb9, 0x07, 0x00, 0x00, 0x00]); // mov ecx, 7
                        self.push(&[0x48, 0xf7, 0xf1]); // div rcx
                        self.relative(STORE_RAX, GLOBAL, 0);
                    }
                    Branch => {
                        self.push(&[0x48, 0x83, 0xf8, 0x05]); // cmp rax, 5
                        self.push(&[0x7d, 0x07]); // jge +7
                        self.relative(&[0xc6, 0x05], GLOBAL, 1); // mov byte [global], 1
                        self.push(&[0x01]);
                    }
                    Compare => {
                        self.push(&[0x48, 0x83, 0xf8, 0x05]); // cmp rax, 5
                        self.push(&[0x0f, 0x9c, 0xc0]); // setl al
                        self.relative(&[0x88, 0x05], GLOBAL, 0);
                    }
                    ToFloat => {
                        self.push(&[0xf2, 0x48, 0x0f, 0x2a, 0xc0]); // cvtsi2sd xmm0, rax
                        self.relative(&[0xf2, 0x0f, 0x11, 0x05], GLOBAL, 0);
                    }
                    _ => self.relative(STORE_RAX, GLOBAL, 0),
                }
            }
        }
    }
}

/// How `c` chooses `b`: a branch around a move, or a conditional move.
#[derive(Debug, Clone, Copy)]
enum Choice {
    Branched,
    Moved,
}

const CHOICES: [Choice; 2] = [Choice::Branched, Choice::Moved];

/// What the header and the proof line say of parameters `a` and `b`: a spelling, and a cause.
type Rows = [(String, Option<String>); 2];

fn rows(choice: Choice, uses: &[(On, Use)]) -> Rows {
    let mut text = Text(Vec::new());
    text.push(&[0x53, 0x41, 0x54, 0x41, 0x55]); // push rbx, r12, r13
    text.push(&[0x48, 0x89, 0xfb, 0x49, 0x89, 0xf4]); // mov rbx, rdi; mov r12, rsi
    text.push(&[0x49, 0x89, 0xfd, 0x85, 0xd2]); // mov r13, rdi; test edx, edx
    match choice {
        Choice::Branched => text.push(&[0x74, 0x03, 0x49, 0x89, 0xf5]), // je +3; mov r13, rsi
        Choice::Moved => text.push(&[0x4c, 0x0f, 0x45, 0xee]),          // cmovne r13, rsi
    }
    for (on, what) in uses {
        text.uses(*on, *what);
    }
    text.push(&[0x41, 0x5d, 0x41, 0x5c, 0x5b, 0xc3]); // pop r13, r12, rbx; ret
    let size = text.0.len() as u64;
    let mut code = text.0;
    assert!(code.len() <= 0x200, "probe ends before `reads`");
    code.resize(0x300, 0xcc);
    code[0x200..0x203].copy_from_slice(&[0x8b, 0x07, 0xc3]); // reads: mov eax, [rdi]; ret
    for (at, slot) in [(0x280, 0x2c0_u32), (0x290, 0x2c8), (0x2a0, 0x2d0)] {
        code[at..at + 2].copy_from_slice(&[0xff, 0x25]); // jmp [slot]
        code[at + 2..at + 6].copy_from_slice(&(slot - at as u32 - 6).to_le_bytes());
    }
    code[0x2c0..0x2d8].fill(0);
    let functions = [("probe", BASE, size), ("reads", READS, 3)];
    let mut literal = Literal::of_code(Box::leak(code.into_boxed_slice()), &functions);
    for (at, slot, import) in [
        (SIGNAL, 0x2c0, "signal"),
        (FREE, 0x2c8, "free"),
        (MALLOC, 0x2d0, "malloc"),
    ] {
        literal = literal.importing_through(at..at + 6, BASE + slot, import);
    }
    let mut open = OpenProgram::of(literal.running_on(common::GLIBC));
    open.analyse_program().expect("it surveys");
    let rendering = open.rendered(BASE).expect("it renders");
    let text = rendering.response.output.into_text();
    [0, 1].map(|index| row_of(&text, "probe", index))
}

/// What `function`'s header and proof line in `text` say of parameter `index`.
fn row_of(text: &str, function: &str, index: usize) -> (String, Option<String>) {
    let open = format!("{function}(");
    let header = &text[text.find(&open).expect("a header") + open.len()..];
    let name = format!("arg{index}");
    let end = (header.find(&format!("{name},")))
        .or_else(|| header.find(&format!("{name})")))
        .unwrap_or_else(|| panic!("{name} in {text}"));
    let start = header[..end].rfind(", ").map_or(0, |at| at + 2);
    let cause = text
        .split_once(&format!("parameter {index} is unproven ("))
        .and_then(|(_, after)| after.split_once(')'))
        .map(|(cause, _)| cause.to_owned());
    (header[start..end].trim().to_owned(), cause)
}

/// The rows of `uses`, which no order of theirs may change.
fn either_order(choice: Choice, uses: [(On, Use); 2]) -> Rows {
    let forward = rows(choice, &uses);
    let [first, second] = uses;
    assert_eq!(
        forward,
        rows(choice, &[second, first]),
        "{choice:?} {uses:?}"
    );
    forward
}

const UNPROVEN: &str = "r2sleigh_unproven_u64";

fn unproven(row: &(String, Option<String>), cause: &str, at: &dyn std::fmt::Debug) {
    assert_eq!(
        (row.0.as_str(), row.1.as_deref()),
        (UNPROVEN, Some(cause)),
        "{at:?}"
    );
}

fn integer(row: &(String, Option<String>), at: &dyn std::fmt::Debug) {
    let spelled = ["int64_t", "uint64_t", "r2sleigh_word_u64", "size_t"];
    assert!(
        spelled.contains(&row.0.as_str()) && row.1.is_none(),
        "{at:?}: {row:?}"
    );
}

fn pointer(row: &(String, Option<String>), at: &dyn std::fmt::Debug) {
    assert!(row.0.contains('*') && row.1.is_none(), "{at:?}: {row:?}");
}

/// What a pointer use alone gives the value it reads through a merge, where no type is spelled.
const fn uncertified(what: Use) -> &'static str {
    match what {
        Signal | Load | Dereferenced | Fill | Copy => "PointerUncertified",
        _ => "PointeeUnstated",
    }
}

/// Whether the use types the parameter it reads directly, beside `other`. A callee's one access
/// width states the pointee only while no value computed from the parameter is stored (D610).
const fn witnesses(what: Use, other: Option<Use>) -> bool {
    match what {
        CallThrough | StoreRounded | SignalAhead | Fill | Copy => false,
        Dereferenced => matches!(other, None | Some(Branch)),
        _ => true,
    }
}

/// `signal(10, c ? b : a)` with `a >> 3`, `a / 7` or `malloc(a)`: `a` is no integer, and `b`,
/// whose one use is the code pointer slot, is a pointer and no integer.
#[test]
fn a_merged_code_pointer_contradicts_the_arm_an_integer_reads() {
    for choice in CHOICES {
        for (what, cause) in [
            (Shift, "ClassConflict"),
            (Divide, "ClassConflict"),
            (Malloc, "IntegerBound"),
        ] {
            let [a, b] = either_order(choice, [(Merge, Signal), (A, what)]);
            unproven(&a, cause, &(choice, what));
            unproven(&b, "PointerUncertified", &(choice, what));
        }
    }
}

/// Every pointer use of the merge against every integer use of one arm.
#[test]
fn a_pointer_use_of_a_merge_meets_each_integer_use_of_an_arm() {
    for choice in CHOICES {
        for pointer in POINTERS {
            for what in OPERATIONS {
                let [a, b] = rows(choice, &[(Merge, pointer), (A, what)]);
                unproven(&a, "ClassConflict", &(choice, pointer, what));
                unproven(&b, uncertified(pointer), &(choice, pointer, what));
            }
            let [a, b] = rows(choice, &[(Merge, pointer), (A, Malloc)]);
            unproven(&a, "IntegerBound", &(choice, pointer, Malloc));
            unproven(&b, uncertified(pointer), &(choice, pointer, Malloc));
        }
    }
}

/// The mirror: an integer use of the merge proves the arm no pointer use reads, and the pointer
/// use of the other arm types it only where it witnesses the entry value itself.
#[test]
fn an_integer_use_of_a_merge_meets_each_pointer_use_of_an_arm() {
    for choice in CHOICES {
        for what in POINTERS {
            let [a, b] = rows(choice, &[(Merge, Shift), (A, what)]);
            integer(&b, &(choice, what));
            match witnesses(what, Some(Shift)) {
                true => pointer(&a, &(choice, what)),
                false => unproven(&a, "ClassConflict", &(choice, what)),
            }
        }
    }
}

/// Both uses read the merge: each arm is read as both.
#[test]
fn two_classes_read_of_one_merge_prove_neither_arm() {
    for choice in CHOICES {
        for what in POINTERS {
            for row in either_order(choice, [(Merge, what), (Merge, Shift)]) {
                unproven(&row, "ClassConflict", &(choice, what));
            }
        }
    }
}

/// Evidence travels from a merge to what it is chosen from, and never between two arms.
#[test]
fn an_arm_states_nothing_of_its_sibling() {
    for choice in CHOICES {
        let [a, b] = rows(choice, &[(Merge, Shift)]);
        integer(&a, &choice);
        integer(&b, &choice);
        let [a, b] = rows(choice, &[(Merge, Stored), (A, Shift)]);
        integer(&a, &choice);
        unproven(&b, "NoClassEvidence", &choice);
        let [a, b] = rows(choice, &[(Merge, Stored), (A, Signal)]);
        pointer(&a, &choice);
        unproven(&b, "NoClassEvidence", &choice);
        let [a, b] = rows(choice, &[(Merge, Stored), (A, Signal), (B, Shift)]);
        pointer(&a, &choice);
        integer(&b, &choice);
        let [a, b] = rows(choice, &[(Merge, Stored), (A, Free), (B, Malloc)]);
        pointer(&a, &choice);
        integer(&b, &choice);
    }
}

/// Both uses read the parameter itself: a witnessed pointer stands beside an integer operation,
/// and a declared integer slot beats every pointer but the one the body dereferences.
#[test]
fn a_parameter_used_directly_as_both_keeps_only_a_witnessed_pointer() {
    let choice = Choice::Branched;
    for what in POINTERS {
        for operation in OPERATIONS {
            let [a, _] = rows(choice, &[(A, what), (A, operation)]);
            match witnesses(what, Some(operation)) {
                true => pointer(&a, &(what, operation)),
                false => unproven(&a, "ClassConflict", &(what, operation)),
            }
        }
        let [a, _] = rows(choice, &[(A, what), (A, Malloc)]);
        assert_eq!(a, rows(choice, &[(A, Malloc), (A, what)])[0], "{what:?}");
        match what {
            Load | WideLoad | StoreAhead | StoreBehind | Exchange | CallSlot | StoreIndexed => {
                pointer(&a, &(what, Malloc));
            }
            _ => unproven(&a, "IntegerBound", &(what, Malloc)),
        }
    }
}

/// One kind of use alone.
#[test]
fn one_class_of_use_is_that_class() {
    let choice = Choice::Branched;
    for what in OPERATIONS.into_iter().chain([Malloc]) {
        integer(&rows(choice, &[(A, what)])[0], &what);
    }
    for what in POINTERS {
        let [a, _] = rows(choice, &[(A, what)]);
        match witnesses(what, None) {
            true => pointer(&a, &what),
            false => unproven(&a, uncertified(what), &what),
        }
    }
    unproven(&rows(choice, &[(A, Stored)])[0], "NoClassEvidence", &Stored);
}

/// Parameter 6 of a function whose text reads its stack home into RAX and goes on with `uses`.
fn stack_row(uses: &[u8]) -> (String, Option<String>) {
    // add rdi, rsi; add rdi, rdx; add rdi, rcx; add rdi, r8; add rdi, r9; mov [rip + d], rdi
    let mut code = vec![0x48, 0x01, 0xf7, 0x48, 0x01, 0xd7, 0x48, 0x01, 0xcf];
    code.extend([0x4c, 0x01, 0xc7, 0x4c, 0x01, 0xcf]);
    code.extend([0x48, 0x89, 0x3d, 0xea, 0x0f, 0x00, 0x00]);
    code.extend([0x48, 0x8b, 0x44, 0x24, 0x08]); // mov rax, [rsp + 8]
    code.extend(uses);
    code.push(0xc3);
    let size = code.len() as u64;
    code.resize(0x60, 0xcc);
    let code: &'static [u8] = Box::leak(code.into_boxed_slice());
    let mut open = OpenProgram::of(Literal::of_code(code, &[("probe", BASE, size)]));
    open.analyse_program().expect("it surveys");
    let rendering = open.rendered(BASE).expect("it renders");
    row_of(&rendering.response.output.into_text(), "probe", 6)
}

/// A parameter the caller passes on the stack has no entry value; the loads of its home and the
/// accesses based on it state its class.
#[test]
fn a_stack_passed_parameter_reads_its_class_from_its_home() {
    let load: &[u8] = &[0x8b, 0x48, 0x08, 0x89, 0x0f]; // mov ecx, [rax + 8]; mov [rdi], ecx
    let whole: &[u8] = &[0x8b, 0x08, 0x89, 0x0f]; // mov ecx, [rax]; mov [rdi], ecx
    unproven(&stack_row(whole), "PointerUncertified", &"load at 0");
    let shift: &[u8] = &[0x48, 0xc1, 0xf8, 0x03, 0x48, 0x89, 0x07]; // sar rax, 3; mov [rdi], rax
    integer(&stack_row(shift), &"shift");
    let both = [load, shift].concat();
    unproven(&stack_row(load), "PointeeUnstated", &"load");
    unproven(&stack_row(&both), "ClassConflict", &"load and shift");
    unproven(
        &stack_row(&[0x48, 0x89, 0x07]),
        "NoClassEvidence",
        &"stored",
    );
}

/// A home the body writes, or reads at part of its width, holds no caller's word to state.
#[test]
fn a_stack_home_written_or_partly_read_proves_nothing() {
    let shift: &[u8] = &[0x48, 0xc1, 0xf8, 0x03, 0x48, 0x89, 0x07]; // sar rax, 3; mov [rdi], rax
    // mov [rsp + 8], rdx; mov rax, [rsp + 8]
    let written: &[u8] = &[0x48, 0x89, 0x54, 0x24, 0x08, 0x48, 0x8b, 0x44, 0x24, 0x08];
    let narrow: &[u8] = &[
        0x8b, 0x4c, 0x24, 0x08, // mov ecx, [rsp + 8]
        0xc1, 0xf9, 0x03, // sar ecx, 3
        0x89, 0x0f, // mov [rdi], ecx
    ];
    unproven(
        &stack_row(&[written, shift].concat()),
        "NoClassEvidence",
        &"written",
    );
    unproven(&stack_row(narrow), "NoClassEvidence", &"narrow");
}

/// AArch64 `csel` twins of the merge: `signal(10, c ? b : a)`, then `a >> 3`, `a / 7`, `malloc(a)`.
#[test]
fn an_aarch64_select_carries_its_use_to_both_arms() {
    const NOP: u32 = 0xd503_201f;
    let uses = [
        ([0x9343_fe60, NOP], "ClassConflict"),         // asr x0, x19, 3
        ([0xd280_00e9, 0x9ac9_0a60], "ClassConflict"), // mov x9, 7; udiv x0, x19, x9
        ([0xaa13_03e0, 0x9400_001b], "IntegerBound"),  // mov x0, x19; bl malloc
    ];
    for (integer, cause) in uses {
        let mut words = vec![
            0xa9be_7bfd, // stp x29, x30, [sp, -0x20]!
            0xa901_53f3, // stp x19, x20, [sp, 0x10]
            0xaa00_03f3, // mov x19, x0
            0x7100_005f, // cmp w2, 0
            0x9a80_1034, // csel x20, x1, x0, ne
            0xaa14_03e1, // mov x1, x20
            0x5280_0140, // mov w0, 10
            0x9400_0019, // bl signal
        ];
        words.extend(integer);
        words.extend([0xa941_53f3, 0xa8c2_7bfd, 0xd65f_03c0]); // ldp; ldp; ret
        let size = words.len() as u64 * 4;
        words.resize(0x20, NOP);
        for load in [0xf940_6211, 0xf940_6611] {
            words.extend([0x9000_0010, load, 0xd61f_0220, NOP]); // adrp x16; ldr x17; br x17
        }
        words.resize(0x40, 0);
        let code = words
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        let literal =
            Literal::of_code(Box::leak(code.into_boxed_slice()), &[("probe", BASE, size)])
                .in_aarch64()
                .importing_through(BASE + 0x80..BASE + 0x8c, BASE + 0xc0, "signal")
                .importing_through(BASE + 0x90..BASE + 0x9c, BASE + 0xc8, "malloc")
                .running_on(common::GLIBC);
        let mut open = OpenProgram::of(literal);
        open.analyse_program().expect("it surveys");
        let text = (open.rendered(BASE).expect("it renders").response.output).into_text();
        unproven(&row_of(&text, "probe", 0), cause, &text);
        unproven(&row_of(&text, "probe", 1), "PointerUncertified", &text);
    }
}

/// The proof rows of `code`, one x86-64 function stating what `load` says of its address.
fn alone(code: &[u8], load: LoadBase) -> String {
    let size = code.len() as u64;
    let mut code = code.to_vec();
    code.resize(0x100, 0xcc);
    code.resize(0x200, 0);
    let literal = Literal::of_code(Box::leak(code.into_boxed_slice()), &[("probe", BASE, size)]);
    let mut open = OpenProgram::of(literal.with_data_after(BASE + 0x100).loaded(load));
    let ranges = r2engine::native::AloneProgram::static_data(&open);
    assert_eq!(ranges, [(BASE + 0x100, BASE + 0x200)]);
    open.analyse_program().expect("it surveys");
    let rendering = open.rendered(BASE).expect("it renders");
    rendering.response.output.into_text()
}

/// The low half of a parameter keeps its evidence through a copy of the whole and through a merge.
#[test]
fn a_lane_carries_its_evidence_through_copies_and_merges() {
    const SHIFT: &[u8] = &[0xc1, 0xf8, 0x03, 0xc3]; // sar eax, 3; ret
    let merged: &[u8] = &[0x89, 0xf8, 0x85, 0xd2, 0x74, 0x02, 0x89, 0xf0]; // eax = edx ? esi : edi
    let wide: &[u8] = &[0x48, 0x89, 0xf8, 0x85, 0xd2, 0x74, 0x03, 0x48, 0x89, 0xf0]; // rax = ...
    let copied: &[u8] = &[0x48, 0x89, 0xf9, 0x89, 0xc8]; // mov rcx, rdi; mov eax, ecx
    let signed = ("int32_t".to_owned(), None);
    for (body, formals) in [(merged, 2), (wide, 2), (copied, 1)] {
        let text = alone(&[body, SHIFT].concat(), LoadBase::Slid);
        for index in 0..formals {
            assert_eq!(row_of(&text, "probe", index), signed, "{text}");
        }
    }
}

/// A pointer read at 32 bits is one its row cannot hold, and no integer.
#[test]
fn an_address_extended_from_a_lane_is_too_narrow() {
    // mov eax, edi; mov dword [rax + 8], 5; mov eax, edi; sar eax, 3; ret
    let code = [
        0x89, 0xf8, 0xc7, 0x40, 0x08, 0x05, 0, 0, 0, 0x89, 0xf8, 0xc1, 0xf8, 0x03, 0xc3,
    ];
    let text = alone(&code, LoadBase::Slid);
    let cause = Some("NotPointerWide".to_owned());
    let row = ("r2sleigh_unproven_u32".to_owned(), cause);
    assert_eq!(row_of(&text, "probe", 0), row, "{text}");
}

/// What is added to an address of static data is an index where the loader does not move the image.
/// Elsewhere a constant may be an offset, so a direct access keeps its pointer and a merge states none.
#[test]
fn an_index_into_static_data_is_no_pointer() {
    const SHIFT: &[u8] = &[0x48, 0x89, 0xf8, 0x48, 0xc1, 0xf8, 0x03, 0xc3]; // rax = rdi >> 3
    let [low, high] = ((BASE + 0x140) as u16).to_le_bytes();
    // lea rcx, [rip + 0x139]; mov byte [rcx + rdi], 5, and the same at [rcx + rdi + 4]
    let table: &[u8] = &[0x48, 0x8d, 0x0d, 0x39, 0x01, 0, 0, 0xc6, 0x04, 0x39, 0x05];
    let ahead: &[u8] = &[
        0x48, 0x8d, 0x0d, 0x39, 0x01, 0, 0, 0xc6, 0x44, 0x39, 0x04, 0x05,
    ];
    // mov ecx, BASE + 0x140; mov byte [rcx + rdi], 5
    let held: &[u8] = &[0xb9, low, high, 0, 0, 0xc6, 0x04, 0x39, 0x05];
    // mov byte [rdi + BASE + 0x140], 5
    let inline: &[u8] = &[0xc6, 0x87, low, high, 0, 0, 0x05];
    // rcx = edx ? rsi : rdi; lea r8, [rip + 0x139]; mov byte [r8 + rcx], 5
    let merged: &[u8] = &[
        0x48, 0x89, 0xf9, 0x85, 0xd2, 0x48, 0x0f, 0x45, 0xce, 0x4c, 0x8d, 0x05, 0x39, 0x01, 0, 0,
        0x41, 0xc6, 0x04, 0x08, 0x05,
    ];
    let row = |body: &[u8], load| {
        let text = alone(&[body, SHIFT].concat(), load);
        row_of(&text, "probe", 0)
    };
    for body in [table, ahead, held, inline] {
        integer(&row(body, LoadBase::Linked), &body);
        pointer(&row(body, LoadBase::Slid), &body);
        pointer(&row(body, LoadBase::Unstated), &body);
    }
    for load in [LoadBase::Linked, LoadBase::Slid, LoadBase::Unstated] {
        integer(&row(merged, load), &("merged", load));
    }
}
