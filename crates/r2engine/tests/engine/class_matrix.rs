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
    let end = ([",", ")"].iter())
        .filter_map(|after| header.find(&format!("{name}{after}")))
        .min()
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
    // mov rax, [rsp + 8]
    stack_read(&[&[0x48, 0x8b, 0x44, 0x24, 0x08], uses].concat())
}

/// The row of a seventh parameter `uses` reads in the caller's frame.
fn stack_read(uses: &[u8]) -> (String, Option<String>) {
    // add rdi, rsi; add rdi, rdx; add rdi, rcx; add rdi, r8; add rdi, r9; mov [rip + d], rdi
    let mut code = vec![0x48, 0x01, 0xf7, 0x48, 0x01, 0xd7, 0x48, 0x01, 0xcf];
    code.extend([0x4c, 0x01, 0xc7, 0x4c, 0x01, 0xcf]);
    code.extend([0x48, 0x89, 0x3d, 0xea, 0x0f, 0x00, 0x00]);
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
    // cmp dword [rsp + 8], 9; ja +2: the caller's frame holds it, so the compare states no type.
    let ranged = [0x83, 0x7c, 0x24, 0x08, 0x09, 0x77, 0x02, 0x31, 0xc0];
    assert_eq!(stack_read(&ranged).0, WORD.0, "ranged");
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

/// The low half of a parameter keeps its evidence through a copy of the whole, and all but the sign
/// through a merge.
#[test]
fn a_lane_carries_its_evidence_through_copies_and_merges() {
    const SHIFT: &[u8] = &[0xc1, 0xf8, 0x03, 0xc3]; // sar eax, 3; ret
    let merged: &[u8] = &[0x89, 0xf8, 0x85, 0xd2, 0x74, 0x02, 0x89, 0xf0]; // eax = edx ? esi : edi
    let wide: &[u8] = &[0x48, 0x89, 0xf8, 0x85, 0xd2, 0x74, 0x03, 0x48, 0x89, 0xf0]; // rax = ...
    let copied: &[u8] = &[0x48, 0x89, 0xf9, 0x89, 0xc8]; // mov rcx, rdi; mov eax, ecx
    let signed = ("int32_t".to_owned(), None);
    let word = (WORD.0.to_owned(), None);
    for (body, formals, row) in [(merged, 2, &word), (wide, 2, &word), (copied, 1, &signed)] {
        let text = alone(&[body, SHIFT].concat(), LoadBase::Slid);
        for index in 0..formals {
            assert_eq!(row_of(&text, "probe", index), *row, "{text}");
        }
    }
}

/// What a value extended from 32 bits displaces is no address based on it, so the shift types it.
#[test]
fn a_lane_an_address_is_extended_from_keeps_its_integer() {
    // mov eax, edi; mov dword [rax + 8], 5; mov eax, edi; sar eax, 3; ret
    let code = [
        0x89, 0xf8, 0xc7, 0x40, 0x08, 0x05, 0, 0, 0, 0x89, 0xf8, 0xc1, 0xf8, 0x03, 0xc3,
    ];
    let text = alone(&code, LoadBase::Slid);
    assert_eq!(
        row_of(&text, "probe", 0),
        ("int32_t".to_owned(), None),
        "{text}"
    );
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

/// A body as x86-64 bytes and as aarch64 words, assembled from one source.
type Body = (&'static str, &'static [u8], &'static [u32]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Machine {
    X86,
    Arm,
}

fn bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// `u > 9 ? 0 : t[u]`, `t[(uint8_t)c]`, `t[u] + u / 7`, `t[i] + (i >> 3)` and `t[i]`, with `t` 0x140 past the start.
const TABLE: &[Body] = &[
    (
        "bounded unsigned int",
        &[
            0x31, 0xc0, 0x83, 0xff, 0x09, 0x77, 0x0d, 0x48, 0x8d, 0x0d, 0x32, 0x01, 0x00, 0x00,
            0x89, 0xff, 0x0f, 0xb6, 0x04, 0x39, 0xc3,
        ],
        &[
            0x7100_241f,
            0x5400_0088,
            0x1000_09c8,
            0x3860_4900,
            0xd65f_03c0,
            0x2a1f_03e0,
            0xd65f_03c0,
        ],
    ),
    (
        "unsigned char",
        &[
            0x48, 0x8d, 0x0d, 0x39, 0x01, 0x00, 0x00, 0x40, 0x0f, 0xb6, 0xc7, 0x0f, 0xb6, 0x04,
            0x01, 0xc3,
        ],
        &[0x1000_0a08, 0x9240_1c09, 0x3869_6900, 0xd65f_03c0],
    ),
    (
        "divided unsigned int",
        &[
            0x48, 0x8d, 0x0d, 0x39, 0x01, 0x00, 0x00, 0x89, 0xf8, 0x44, 0x0f, 0xb6, 0x04, 0x01,
            0x31, 0xd2, 0xb9, 0x07, 0x00, 0x00, 0x00, 0xf7, 0xf1, 0x44, 0x01, 0xc0, 0xc3,
        ],
        &[
            0x1000_0a08,
            0x3860_4909,
            0x5280_00ea,
            0x1aca_080a,
            0x0b09_0140,
            0xd65f_03c0,
        ],
    ),
    (
        "shifted int",
        &[
            0x48, 0x8d, 0x0d, 0x39, 0x01, 0x00, 0x00, 0x89, 0xf8, 0x44, 0x0f, 0xb6, 0x04, 0x01,
            0x89, 0xf8, 0xc1, 0xf8, 0x03, 0x44, 0x01, 0xc0, 0xc3,
        ],
        &[0x1000_0a08, 0x3860_4909, 0x0b80_0d20, 0xd65f_03c0],
    ),
    (
        "signed int",
        &[
            0x48, 0x8d, 0x0d, 0x39, 0x01, 0x00, 0x00, 0x48, 0x63, 0xff, 0x0f, 0xb6, 0x04, 0x39,
            0xc3,
        ],
        &[0x1000_0a08, 0x3860_c900, 0xd65f_03c0],
    ),
];

/// `t[i - 97]` and its like, the bias folded into the displacement 0x10e0, below the data at 0x1100.
const BIASED: &[Body] = &[
    (
        "signed int",
        &[
            0x48, 0x63, 0xff, 0x0f, 0xb6, 0x87, 0xe0, 0x10, 0x00, 0x00, 0xc3,
        ],
        &[0x5282_1c08, 0x3860_c900, 0xd65f_03c0],
    ),
    (
        "bounded unsigned int",
        &[
            0x31, 0xc0, 0x83, 0xff, 0x7a, 0x77, 0x09, 0x89, 0xff, 0x0f, 0xb6, 0x87, 0xe0, 0x10,
            0x00, 0x00, 0xc3,
        ],
        &[
            0x7101_e81f,
            0x5400_0088,
            0x5282_1c08,
            0x3860_4900,
            0xd65f_03c0,
            0x2a1f_03e0,
            0xd65f_03c0,
        ],
    ),
    (
        "unsigned char",
        &[
            0x40, 0x0f, 0xb6, 0xff, 0x0f, 0xb6, 0x87, 0xe0, 0x10, 0x00, 0x00, 0xc3,
        ],
        &[0x9240_1c09, 0x5282_1c08, 0x3869_6900, 0xd65f_03c0],
    ),
    (
        "long",
        &[
            0x0f, 0xb6, 0x87, 0xe0, 0x10, 0x00, 0x00, 0x48, 0xc1, 0xff, 0x03, 0x48, 0x01, 0xf8,
            0xc3,
        ],
        &[0x5282_1c08, 0x3860_6909, 0x8b80_0d20, 0xd65f_03c0],
    ),
];

/// clang -O2 of `p[f(n)]` over bytes: neither operand is scaled, and no operation below says which is `p`.
const INDEXED: &[Body] = &[
    (
        "p[n >> 3]",
        &[0x48, 0xc1, 0xee, 0x03, 0x0f, 0xb6, 0x04, 0x37, 0xc3],
        &[0xd343_fc28, 0x3868_6800, 0xd65f_03c0],
    ),
    (
        "p[n & 15]",
        &[0x83, 0xe6, 0x0f, 0x0f, 0xb6, 0x04, 0x37, 0xc3],
        &[0x9240_0c28, 0x3868_6800, 0xd65f_03c0],
    ),
    (
        "p[n % 7]",
        &[
            0x48, 0xb9, 0x93, 0x24, 0x49, 0x92, 0x24, 0x49, 0x92, 0x24, 0x48, 0x89, 0xf0, 0x48,
            0xf7, 0xe1, 0x48, 0x89, 0xf0, 0x48, 0x29, 0xd0, 0x48, 0xd1, 0xe8, 0x48, 0x01, 0xd0,
            0x48, 0xc1, 0xe8, 0x02, 0x48, 0x8d, 0x0c, 0xc5, 0x00, 0x00, 0x00, 0x00, 0x48, 0x29,
            0xc8, 0x48, 0x01, 0xf0, 0x0f, 0xb6, 0x04, 0x07, 0xc3,
        ],
        &[
            0xd284_9268,
            0xf2b2_4928,
            0xf2c9_2488,
            0xf2e4_9248,
            0x9bc8_7c28,
            0xcb08_0029,
            0x8b49_0508,
            0xd342_fd08,
            0xcb08_0d08,
            0x8b08_0028,
            0x3868_6800,
            0xd65f_03c0,
        ],
    ),
    (
        "p[n / 10]",
        &[
            0x48, 0x89, 0xf0, 0x48, 0xb9, 0xcd, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x48,
            0xf7, 0xe1, 0x48, 0xc1, 0xea, 0x03, 0x0f, 0xb6, 0x04, 0x17, 0xc3,
        ],
        &[
            0xb202_e7e8,
            0xf299_99a8,
            0x9bc8_7c28,
            0xd343_fd08,
            0x3868_6800,
            0xd65f_03c0,
        ],
    ),
    (
        "p[q - r]",
        &[0x48, 0x29, 0xd6, 0x0f, 0xb6, 0x04, 0x37, 0xc3],
        &[0xcb02_0028, 0x3868_6800, 0xd65f_03c0],
    ),
    (
        "p[n + m]",
        &[0x48, 0x01, 0xf7, 0x0f, 0xb6, 0x04, 0x3a, 0xc3],
        &[0x8b01_0008, 0x3862_6900, 0xd65f_03c0],
    ),
    (
        "p[n ^ (n >> 7) & 255]",
        &[
            0x89, 0xf0, 0xc1, 0xe8, 0x07, 0x0f, 0xb6, 0xc0, 0x48, 0x31, 0xf0, 0x0f, 0xb6, 0x04,
            0x07, 0xc3,
        ],
        &[0xd347_3828, 0xca01_0108, 0x3868_6800, 0xd65f_03c0],
    ),
    (
        "p[-n]",
        &[0x48, 0x29, 0xf7, 0x0f, 0xb6, 0x07, 0xc3],
        &[0xcb01_0008, 0x3940_0100, 0xd65f_03c0],
    ),
    (
        "p[n * 24]",
        &[0x48, 0x8d, 0x04, 0x76, 0x0f, 0xb6, 0x04, 0xc7, 0xc3],
        &[0x5280_0308, 0x9b08_7c28, 0x3868_6800, 0xd65f_03c0],
    ),
    (
        "for (i = 0; i < n; i += s) t += p[i]",
        &[
            0x48, 0x85, 0xf6, 0x74, 0x1c, 0x31, 0xc9, 0x31, 0xc0, 0x0f, 0x1f, 0x80, 0x00, 0x00,
            0x00, 0x00, 0x44, 0x0f, 0xb6, 0x04, 0x0f, 0x44, 0x01, 0xc0, 0x48, 0x01, 0xd1, 0x48,
            0x39, 0xf1, 0x72, 0xf0, 0xc3, 0x31, 0xc0, 0xc3,
        ],
        &[
            0xb400_0141,
            0xaa1f_03e9,
            0x2a1f_03e8,
            0x3869_680a,
            0x8b02_0129,
            0xeb01_013f,
            0x0b0a_0108,
            0x54ff_ff83,
            0x2a08_03e0,
            0xd65f_03c0,
            0x2a1f_03e8,
            0x2a08_03e0,
            0xd65f_03c0,
        ],
    ),
    (
        "p[ctz(n)]",
        &[0xf3, 0x48, 0x0f, 0xbc, 0xc6, 0x0f, 0xb6, 0x04, 0x07, 0xc3],
        &[0xdac0_0028, 0xdac0_1108, 0x3868_6800, 0xd65f_03c0],
    ),
    (
        "p[n > 9 ? 9 : n]",
        &[
            0x48, 0x83, 0xfe, 0x09, 0xb8, 0x09, 0x00, 0x00, 0x00, 0x48, 0x0f, 0x42, 0xc6, 0x0f,
            0xb6, 0x04, 0x07, 0xc3,
        ],
        &[
            0x5280_0128,
            0xf100_243f,
            0x9a88_3028,
            0x3868_6800,
            0xd65f_03c0,
        ],
    ),
];

/// `*d = a >> 3; return a[b];` over bytes.
const SHIFTED: &[Body] = &[(
    "a shift beside the sum",
    &[
        0x48, 0x89, 0xf8, 0x48, 0xc1, 0xf8, 0x03, 0x48, 0x89, 0x01, 0x0f, 0xb6, 0x04, 0x37, 0xc3,
    ],
    &[0x9343_fc08, 0xf900_0068, 0x3861_6800, 0xd65f_03c0],
)];

/// `a` and `b` with a call of `callee(d, b)` at 0x80: `b` stored; `c ? b : a` handed to `signal` or `free`; `a >> 3` stored beside `callee(c ? b : a)`.
const CALLERS: &[Body] = &[
    (
        "stored",
        &[
            0x53, 0x41, 0x54, 0x41, 0x55, 0x48, 0x89, 0xcb, 0x49, 0x89, 0xf4, 0x48, 0x89, 0xcf,
            0xe8, 0x6d, 0x00, 0x00, 0x00, 0x4c, 0x89, 0x23, 0x41, 0x5d, 0x41, 0x5c, 0x5b, 0xc3,
        ],
        &[
            0xa9be_7bfd,
            0xa901_53f3,
            0xaa03_03f3,
            0xaa01_03f4,
            0xaa03_03e0,
            0x9400_001b,
            0xf900_0274,
            0xa941_53f3,
            0xa8c2_7bfd,
            0xd65f_03c0,
        ],
    ),
    (
        "signalled",
        &[
            0x53, 0x41, 0x54, 0x41, 0x55, 0x48, 0x89, 0xfb, 0x49, 0x89, 0xf4, 0x49, 0x89, 0xfd,
            0x85, 0xd2, 0x74, 0x03, 0x49, 0x89, 0xf5, 0x48, 0x89, 0xcf, 0xe8, 0x63, 0x00, 0x00,
            0x00, 0x4c, 0x89, 0xee, 0xbf, 0x0a, 0x00, 0x00, 0x00, 0xe8, 0x96, 0x00, 0x00, 0x00,
            0x41, 0x5d, 0x41, 0x5c, 0x5b, 0xc3,
        ],
        &[
            0xa9bd_7bfd,
            0xa901_53f3,
            0xf900_13f5,
            0xaa00_03f3,
            0xaa01_03f4,
            0x7100_005f,
            0x9a80_1035,
            0xaa03_03e0,
            0x9400_0018,
            0xaa15_03e1,
            0x5280_0140,
            0x9400_0025,
            0xf940_13f5,
            0xa941_53f3,
            0xa8c3_7bfd,
            0xd65f_03c0,
        ],
    ),
    (
        "freed",
        &[
            0x53, 0x41, 0x54, 0x41, 0x55, 0x48, 0x89, 0xfb, 0x49, 0x89, 0xf4, 0x49, 0x89, 0xfd,
            0x85, 0xd2, 0x74, 0x03, 0x49, 0x89, 0xf5, 0x48, 0x89, 0xcf, 0xe8, 0x63, 0x00, 0x00,
            0x00, 0x4c, 0x89, 0xef, 0xe8, 0xab, 0x00, 0x00, 0x00, 0x41, 0x5d, 0x41, 0x5c, 0x5b,
            0xc3,
        ],
        &[
            0xa9bd_7bfd,
            0xa901_53f3,
            0xf900_13f5,
            0xaa00_03f3,
            0xaa01_03f4,
            0x7100_005f,
            0x9a80_1035,
            0xaa03_03e0,
            0x9400_0018,
            0xaa15_03e0,
            0x9400_002a,
            0xf940_13f5,
            0xa941_53f3,
            0xa8c3_7bfd,
            0xd65f_03c0,
        ],
    ),
    (
        "shifted",
        &[
            0x53, 0x41, 0x54, 0x41, 0x55, 0x48, 0x89, 0xfb, 0x49, 0x89, 0xf4, 0x49, 0x89, 0xfd,
            0x85, 0xd2, 0x74, 0x03, 0x49, 0x89, 0xf5, 0x48, 0xc1, 0xfb, 0x03, 0x48, 0x89, 0x19,
            0x4c, 0x89, 0xef, 0xe8, 0x5c, 0x00, 0x00, 0x00, 0x41, 0x5d, 0x41, 0x5c, 0x5b, 0xc3,
        ],
        &[
            0xa9bd_7bfd,
            0xa901_53f3,
            0xf900_13f5,
            0xaa00_03f3,
            0xaa01_03f4,
            0x7100_005f,
            0x9a80_1035,
            0x9343_fe73,
            0xf900_0073,
            0xaa15_03e0,
            0x9400_0016,
            0xf940_13f5,
            0xa941_53f3,
            0xa8c3_7bfd,
            0xd65f_03c0,
        ],
    ),
];

/// What each callee does: `*a = 0`; `*a = e`; `*(e ? a : f) = 5`; `memset(a, 0, 32)`; `strlen`-like sum of bytes.
const CALLEES: &[Body] = &[
    (
        "stores a zero",
        &[0x48, 0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, 0xc3],
        &[0xf900_001f, 0xd65f_03c0],
    ),
    (
        "stores the fifth",
        &[0x4c, 0x89, 0x07, 0xc3],
        &[0xf900_0004, 0xd65f_03c0],
    ),
    (
        "stores through a merge",
        &[
            0x4d, 0x85, 0xc0, 0x49, 0x0f, 0x44, 0xf9, 0xc7, 0x07, 0x05, 0x00, 0x00, 0x00, 0xc3,
        ],
        &[
            0xf100_009f,
            0x9a80_00a0,
            0x5280_00a8,
            0xb900_0008,
            0xd65f_03c0,
        ],
    ),
    (
        "fills by a string operation",
        &[
            0xb9, 0x04, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xf3, 0x48, 0xab, 0xc3,
        ],
        &[
            0xd280_0088,
            0xf800_841f,
            0xf100_0508,
            0x54ff_ffc1,
            0xd65f_03c0,
        ],
    ),
    (
        "walks by a loop pointer",
        &[
            0x31, 0xc0, 0x0f, 0xb6, 0x0f, 0x01, 0xc8, 0x48, 0xff, 0xc7, 0x84, 0xc9, 0x75, 0xf4,
            0xc3,
        ],
        &[
            0x2a1f_03e8,
            0x3840_1409,
            0x0b09_0108,
            0x35ff_ffc9,
            0x2a08_03e0,
            0xd65f_03c0,
        ],
    ),
];

/// The rows of `caller` beside `callee`, as `signal` and `free` are imported at 0xc0 and 0xd0.
fn paired(caller: &[u8], callee: Option<&[u8]>, machine: Machine, load: LoadBase) -> String {
    let mut code = vec![0; 0x200];
    code[..caller.len()].copy_from_slice(caller);
    let mut functions = vec![("probe", BASE, caller.len() as u64)];
    if let Some(callee) = callee {
        code[0x80..0x80 + callee.len()].copy_from_slice(callee);
        functions.push(("callee", BASE + 0x80, callee.len() as u64));
    }
    for (at, x86, load) in [(0xc0, 0x4a_u8, 0xf940_8a11_u32), (0xd0, 0x42, 0xf940_8e11)] {
        let stub = match machine {
            Machine::X86 => vec![0xff, 0x25, x86, 0, 0, 0], // jmp [slot]
            Machine::Arm => bytes(&[0x9000_0010, load, 0xd61f_0220]), // adrp x16; ldr x17; br x17
        };
        code[at..at + stub.len()].copy_from_slice(&stub);
    }
    let literal = Literal::of_code(Box::leak(code.into_boxed_slice()), &functions);
    let literal = match machine {
        Machine::X86 => literal,
        Machine::Arm => literal.in_aarch64(),
    };
    let stub = |at: u64| BASE + at..BASE + at + if machine == Machine::X86 { 6 } else { 12 };
    let literal = match callee {
        None => literal.with_data_after(BASE + 0x100),
        Some(_) => literal
            .importing_through(stub(0xc0), BASE + 0x110, "signal")
            .importing_through(stub(0xd0), BASE + 0x118, "free"),
    };
    let mut open = OpenProgram::of(literal.running_on(common::GLIBC).loaded(load));
    open.analyse_program().expect("it surveys");
    let rendering = open.rendered(BASE).expect("it renders");
    rendering.response.output.into_text()
}

const LOADS: [LoadBase; 3] = [LoadBase::Linked, LoadBase::Slid, LoadBase::Unstated];

/// Each body on each machine.
fn on_both(bodies: &[Body]) -> impl Iterator<Item = (&'static str, Machine, Vec<u8>)> + '_ {
    bodies.iter().flat_map(|(name, x86, arm)| {
        [
            (*name, Machine::X86, x86.to_vec()),
            (*name, Machine::Arm, bytes(arm)),
        ]
    })
}

/// Asserts what the header and the proof line say of parameter `index`.
fn says(text: &str, index: usize, row: (&str, Option<&str>), at: &dyn std::fmt::Debug) {
    let (spelled, cause) = row_of(text, "probe", index);
    assert_eq!(
        (spelled.as_str(), cause.as_deref()),
        row,
        "{at:?} {index}: {text}"
    );
}

const NO_CLASS: (&str, Option<&str>) = (UNPROVEN, Some("NoClassEvidence"));

/// A value extended from below the address width is no base, so an index keeps the integer its own
/// uses prove, whatever the image says of the constant beside it.
#[test]
fn a_narrow_index_keeps_its_integer() {
    use Machine::{Arm, X86};
    for (name, machine, code) in on_both(TABLE).chain(on_both(BIASED)) {
        let row = match (name, machine) {
            ("signed int", _) | ("shifted int", X86) => ("int32_t", None),
            ("shifted int", Arm) => ("r2sleigh_word_u32", None), // uxtw and asr read it with two signs
            ("unsigned char", X86) => ("uint8_t", None),
            ("unsigned char", Arm) => NO_CLASS, // a mask of the whole register
            ("long", _) => continue,
            _ => ("uint32_t", None),
        };
        for load in LOADS {
            says(
                &paired(&code, None, machine, load),
                0,
                row,
                &(name, machine, load),
            );
        }
    }
}

/// A pointer-wide index beside a biased table address is still taken for the base (D878).
#[test]
fn a_wide_index_beside_a_biased_table_reads_as_a_pointer() {
    for (name, machine, code) in on_both(BIASED).filter(|(name, ..)| *name == "long") {
        for load in LOADS {
            let text = paired(&code, None, machine, load);
            says(
                &text,
                0,
                ("r2sleigh_word_u8*", None),
                &(name, machine, load),
            );
        }
    }
}

/// The operand that is a whole parameter is the base beside one computed from another, and a sum
/// of two that may each be the address states neither.
#[test]
fn a_byte_array_keeps_its_pointer_beside_any_computed_index() {
    for (name, machine, code) in on_both(INDEXED) {
        let row = match name {
            "p[n % 7]" | "p[n + m]" => NO_CLASS,
            "p[-n]" => (UNPROVEN, Some("PointeeUnstated")),
            _ => ("r2sleigh_word_u8*", None),
        };
        for load in LOADS {
            says(
                &paired(&code, None, machine, load),
                0,
                row,
                &(name, machine, load),
            );
        }
    }
}

/// A sum of two whole parameters names no base, so the shift alone types `a` (D877, D879).
#[test]
fn a_shift_beside_a_sum_of_two_operands_reads_as_an_integer() {
    for (_, machine, code) in on_both(SHIFTED) {
        for load in LOADS {
            let text = paired(&code, None, machine, load);
            says(&text, 0, ("int64_t", None), &(machine, load));
            says(&text, 1, NO_CLASS, &(machine, load));
        }
    }
}

/// Rows of `a` and `b` in `caller` beside `callee`.
fn handed(caller: &str, callee: &str, machine: Machine) -> [(String, Option<String>); 2] {
    let of = |bodies: &[Body], name| {
        let found = on_both(bodies).find(|(body, on, _)| *body == name && *on == machine);
        found.expect("a body").2
    };
    let (code, called) = (of(CALLERS, caller), of(CALLEES, callee));
    let text = paired(&code, Some(&called), machine, LoadBase::Slid);
    [0, 1].map(|index| row_of(&text, "probe", index))
}

/// A slot the callee does not read, or reads at no proven type, is evidence of no class: the rows
/// are those of a callee without the slot (D835's monotonicity, over the unread and unproven slots).
#[test]
fn a_slot_of_no_stated_type_adds_no_class() {
    for machine in [Machine::X86, Machine::Arm] {
        for (caller, ..) in CALLERS {
            let whole = handed(caller, "stores a zero", machine);
            let hole = handed(caller, "stores the fifth", machine);
            assert_eq!(hole, whole, "{caller} {machine:?}");
        }
        let row = |cause: &str| (UNPROVEN.to_owned(), Some(cause.to_owned()));
        for callee in ["stores the fifth", "stores through a merge"] {
            let [_, b] = handed("stored", callee, machine);
            assert_eq!(b, row("NoClassEvidence"), "{callee} {machine:?}");
            let both = handed("signalled", callee, machine);
            assert_eq!(
                both,
                ["PointerUncertified"; 2].map(row),
                "{callee} {machine:?}"
            );
            let both = handed("freed", callee, machine);
            assert_eq!(
                both,
                ["PointeeUnstated"; 2].map(row),
                "{callee} {machine:?}"
            );
        }
        let [_, b] = handed("shifted", "stores through a merge", machine);
        assert_eq!(b, row("HandedUnproven"), "{machine:?}");
    }
}

/// A callee's string operation and its loop pointer do not reach the caller's merge, so the shift
/// alone types `a` (D880).
#[test]
fn a_callee_s_string_operation_is_not_seen_through_a_merge() {
    for machine in [Machine::X86, Machine::Arm] {
        for callee in ["fills by a string operation", "walks by a loop pointer"] {
            let [a, b] = handed("shifted", callee, machine);
            assert_eq!(a, ("int64_t".to_owned(), None), "{callee} {machine:?}");
            let doubted = (UNPROVEN.to_owned(), Some("HandedUnproven".to_owned()));
            assert_eq!(b, doubted, "{callee} {machine:?}");
        }
    }
}

/// `if (level == -1) level = 6;`, then `level < 0 || level > 9` as one unsigned compare of the
/// merged value: selected, branched, of the second parameter, and divided signed afterwards.
const DEFAULTED: &[Body] = &[
    (
        "selected",
        &[
            0x83, 0xff, 0xff, 0xb8, 0x06, 0x00, 0x00, 0x00, 0x0f, 0x45, 0xc7, 0x83, 0xf8, 0x09,
            0x77, 0x06, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x31, 0xc0, 0xc3,
        ],
        &[
            0x5280_00c8,
            0x3100_041f,
            0x1a80_0108,
            0x7100_251f,
            0x5400_0068,
            0x5280_0020,
            0xd65f_03c0,
            0x5280_0000,
            0xd65f_03c0,
        ],
    ),
    (
        "branched",
        &[
            0x83, 0xff, 0xff, 0x75, 0x05, 0xbf, 0x06, 0x00, 0x00, 0x00, 0x83, 0xff, 0x09, 0x77,
            0x06, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x31, 0xc0, 0xc3,
        ],
        &[
            0x3100_041f,
            0x5400_0041,
            0x5280_00c0,
            0x7100_241f,
            0x5400_0068,
            0x5280_0020,
            0xd65f_03c0,
            0x5280_0000,
            0xd65f_03c0,
        ],
    ),
    (
        "second",
        &[
            0x83, 0xfe, 0xff, 0xb8, 0x06, 0x00, 0x00, 0x00, 0x0f, 0x45, 0xc6, 0x83, 0xf8, 0x09,
            0x77, 0x03, 0x8b, 0x07, 0xc3, 0xb8, 0xfe, 0xff, 0xff, 0xff, 0xc3,
        ],
        &[
            0x5280_00c8,
            0x3100_043f,
            0x1a81_0108,
            0x7100_251f,
            0x5400_0068,
            0xb940_0000,
            0xd65f_03c0,
            0x1280_0020,
            0xd65f_03c0,
        ],
    ),
    (
        "divided",
        &[
            0x83, 0xff, 0xff, 0xb9, 0x06, 0x00, 0x00, 0x00, 0x0f, 0x45, 0xcf, 0x83, 0xf9, 0x09,
            0x77, 0x0b, 0x89, 0xc8, 0x99, 0xbe, 0x03, 0x00, 0x00, 0x00, 0xf7, 0xfe, 0xc3, 0xb8,
            0xfe, 0xff, 0xff, 0xff, 0xc3,
        ],
        &[
            0x5280_00c8,
            0x3100_041f,
            0x1a80_0108,
            0x7100_251f,
            0x5400_0088,
            0x5280_0069,
            0x1ac9_0d00,
            0xd65f_03c0,
            0x1280_0020,
            0xd65f_03c0,
        ],
    ),
];

/// `malloc(c ? b : a)` types the merged value `size_t`, and `(double)a` proves `a` an integer: the
/// solve's name for them both is not `a`'s.
#[test]
fn a_merged_value_s_name_types_no_parameter() {
    for choice in CHOICES {
        let [a, _] = rows(choice, &[(Merge, Malloc), (A, ToFloat)]);
        assert_eq!(a, ("r2sleigh_word_u64".to_owned(), None), "{choice:?}");
    }
}

/// Compares of `n` itself: `n > 5` as the loop counts it down, `(unsigned)n > 9`, `n <= 0`, both,
/// `(unsigned)n > 16` beside the signed compare of a selected minimum, and `n > 9` of a copy's lane.
const OWN: &[Body] = &[
    (
        "counted",
        &[
            0x31, 0xc0, 0x83, 0xff, 0x05, 0x7e, 0x06, 0x01, 0xf8, 0xff, 0xcf, 0xeb, 0xf5, 0xc3,
        ],
        &[
            0x5280_0008,
            0x7100_141f,
            0x5400_008d,
            0x0b00_0108,
            0x5100_0400,
            0x17ff_fffc,
            0x2a08_03e0,
            0xd65f_03c0,
        ],
    ),
    (
        "direct",
        &[
            0x83, 0xff, 0x09, 0x77, 0x06, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x31, 0xc0, 0xc3,
        ],
        &[
            0x7100_241f,
            0x5400_0068,
            0x5280_0020,
            0xd65f_03c0,
            0x5280_0000,
            0xd65f_03c0,
        ],
    ),
    (
        "tested",
        &[
            0x85, 0xff, 0x7e, 0x06, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x31, 0xc0, 0xc3,
        ],
        &[
            0x7100_001f,
            0x5400_006d,
            0x5280_0020,
            0xd65f_03c0,
            0x5280_0000,
            0xd65f_03c0,
        ],
    ),
    (
        "both",
        &[
            0x85, 0xff, 0x78, 0x0b, 0x83, 0xff, 0x09, 0x77, 0x06, 0xb8, 0x01, 0x00, 0x00, 0x00,
            0xc3, 0x31, 0xc0, 0xc3,
        ],
        &[
            0x37f8_00e0,
            0x7100_001f,
            0x5400_00ab,
            0x7100_241f,
            0x5400_0068,
            0x5280_0020,
            0xd65f_03c0,
            0x5280_0000,
            0xd65f_03c0,
        ],
    ),
    (
        "against",
        &[
            0x83, 0xff, 0x10, 0x77, 0x08, 0x89, 0xf0, 0x39, 0xfe, 0x0f, 0x4d, 0xc7, 0xc3, 0x31,
            0xc0, 0xc3,
        ],
        &[
            0x7100_401f,
            0x5400_0088,
            0x6b00_003f,
            0x1a80_b020,
            0xd65f_03c0,
            0x5280_0000,
            0xd65f_03c0,
        ],
    ),
    (
        "lane",
        &[
            0x89, 0xf8, 0x48, 0x89, 0xc1, 0x83, 0xf9, 0x09, 0x77, 0x06, 0xb8, 0x01, 0x00, 0x00,
            0x00, 0xc3, 0x31, 0xc0, 0xc3,
        ],
        &[
            0xaa00_03e8,
            0x7100_251f,
            0x5400_0068,
            0x5280_0020,
            0xd65f_03c0,
            0x5280_0000,
            0xd65f_03c0,
        ],
    ),
];

const WORD: (&str, Option<&str>) = ("r2sleigh_word_u32", None);

/// A merged value is another variable, so the sign its uses state is not the parameter's.
#[test]
fn a_sign_read_of_a_merged_value_types_no_parameter() {
    for (name, machine, code) in on_both(DEFAULTED) {
        let text = paired(&code, None, machine, LoadBase::Unstated);
        let index = usize::from(name == "second");
        says(&text, index, WORD, &(name, machine));
    }
}

/// A loop's counter is the parameter on its first pass; a selected value's sign and a lane's unsigned
/// one only contradict. One unsigned compare of `n` itself is still taken for proof (D882).
#[test]
fn a_compare_of_the_parameter_itself_states_its_sign() {
    for (name, machine, code) in on_both(OWN) {
        let text = paired(&code, None, machine, LoadBase::Unstated);
        let row = match name {
            "counted" => ("int32_t", None),
            "direct" => ("uint32_t", None),
            "tested" if machine == Machine::Arm => ("int32_t", None), // `cmp w0, 0` reads `w0`
            "tested" => ("r2sleigh_unproven_u32", Some("NoClassEvidence")),
            "both" if machine == Machine::X86 => ("uint32_t", None),
            _ => WORD,
        };
        says(&text, 0, row, &(name, machine));
    }
}

/// `(double)n` of an unsigned 64-bit `n`, as gcc converts it: `js` tests its top bit.
#[test]
fn a_test_of_the_top_bit_proves_no_signed_parameter() {
    const CONVERTED: &[u8] = &[
        0x48, 0x85, 0xff, 0x78, 0x06, 0xf2, 0x48, 0x0f, 0x2a, 0xc7, 0xc3, 0x48, 0x89, 0xf8, 0x83,
        0xe7, 0x01, 0x48, 0xd1, 0xe8, 0x48, 0x09, 0xf8, 0xf2, 0x48, 0x0f, 0x2a, 0xc0, 0xf2, 0x0f,
        0x58, 0xc0, 0xc3,
    ];
    let text = paired(CONVERTED, None, Machine::X86, LoadBase::Unstated);
    says(&text, 0, ("r2sleigh_word_u64", None), &"converted");
}
