//! The default-deny matrix (ROADMAP D405): each unknown input against each negative fact. A callee
//! nothing states may read, clobber, return and come back; no cell may state otherwise.

use crate::common;

use common::{BASE, Literal, PLT_CALLER};
use r2engine::program::OpenProgram;
use r2engine::program::info::Fate;
use r2source::{Negative, NegativeFact};

/// Each type that states a negative fact, by the facts it states (D411): every column is some
/// type's, so a fact no type carries has no column.
const CARRIERS: &[&[NegativeFact]] = &[
    <r2ssa::call_reads::ReadBound as Negative>::FACTS,
    <r2ssa::call_reads::StackWrites as Negative>::FACTS,
    <r2ssa::call_reads::ImportCall as Negative>::FACTS,
    <r2ssa::site_boundary::LaneReads as Negative>::FACTS,
    <r2ssa::site_boundary::CallEffect as Negative>::FACTS,
    <r2ssa::SummaryArgEffect as Negative>::FACTS,
    <r2source::Never as Negative>::FACTS,
    <r2source::SourceFunctionReturn as Negative>::FACTS,
    <r2il::eval::independence::Cancelled as Negative>::FACTS,
];

/// A cell another row owns and that fails today, held exactly: it fails until its row lands, then
/// this entry goes in the same change.
const OPEN: &[(&str, NegativeFact, &str)] = &[];

/// The unknown inputs: a call through a register nothing sets, a call to an import no row states,
/// and one to an import only an uncited row states ([`UNCITED`]; D395: a bound, never a proof).
#[derive(Clone, Copy, Debug)]
enum Unknown {
    IndirectCall,
    UnboundImport,
    UncitedRow,
}

/// An import whose library row no header cites (`r2abi/data/uncited-rows.txt`).
const UNCITED: &str = "xmalloc";

impl Unknown {
    const ALL: [Self; 3] = [Self::IndirectCall, Self::UnboundImport, Self::UncitedRow];

    const fn name(self) -> &'static str {
        match self {
            Self::IndirectCall => "indirect_call",
            Self::UnboundImport => "unbound_import",
            Self::UncitedRow => "uncited_row",
        }
    }

    /// The import the call goes to, where it goes to one.
    const fn import(self) -> &'static str {
        match self {
            Self::IndirectCall | Self::UnboundImport => "r2s_default_deny_unstated",
            Self::UncitedRow => UNCITED,
        }
    }

    /// `before`, the call, then `after`, as a program with its function at the returned entry.
    fn around(self, before: &[u8], after: &[u8]) -> (Literal, u64) {
        match self {
            Self::IndirectCall => {
                let code = [before, &[0x41, 0xff, 0xd3], after].concat(); // call r11
                let functions = [("f", BASE, code.len() as u64)];
                (Literal::of_code(Box::leak(code.into()), &functions), BASE)
            }
            Self::UnboundImport | Self::UncitedRow => {
                let plt = common::plt_then::<0x20>(&[]);
                let after_call = PLT_CALLER + (before.len() + 5) as u64;
                let rel = (common::PLT_STUB as i64 - after_call as i64) as i32;
                let call = [&[0xe8][..], &rel.to_le_bytes()].concat(); // call stub
                let code = [&plt[..], before, &call, after].concat();
                let literal = Literal::plt_wrapped(self.import(), Box::leak(code.into()));
                (literal, PLT_CALLER)
            }
        }
    }
}

fn rendered((literal, entry): (Literal, u64)) -> String {
    let rendered = OpenProgram::of(literal).rendered(entry);
    rendered.expect("it renders").response.output.into_text()
}

/// The `return` lines of a rendering.
fn returns(text: &str) -> Vec<&str> {
    (text.lines())
        .filter(|line| line.trim_start().starts_with("return"))
        .collect()
}

/// Each row's cell of `column`, `Err` with the evidence where the negative fact was stated.
fn cell(
    row: &str,
    fact: NegativeFact,
    check: impl FnOnce() -> Result<(), String>,
) -> Option<String> {
    let column = fact.column();
    let open = OPEN.iter().find(|(r, c, _)| *r == row && *c == fact);
    match (check(), open) {
        (Ok(()), None) => None,
        (Err(evidence), Some((_, _, owner))) => {
            println!("{row} x {column} open ({owner}):\n{evidence}");
            None
        }
        (Err(evidence), None) => Some(format!("{row} x {column}: {evidence}")),
        (Ok(()), Some((_, _, owner))) => Some(format!(
            "{row} x {column} holds now: delete its OPEN entry ({owner})"
        )),
    }
}

fn hold(failures: Vec<Option<String>>) {
    let failures = failures.into_iter().flatten().collect::<Vec<_>>();
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// `mov rdi, rsi; call`: no read at a call to an unknown callee is ignored (D283's flip).
#[test]
fn an_unknown_callee_performs_every_read_it_names() {
    let failures = Unknown::ALL.map(|row| {
        cell(row.name(), NegativeFact::IgnoredReads, || {
            let (literal, entry) = row.around(&[0x48, 0x89, 0xf7], &[0xc3]);
            let prepared = OpenProgram::of(literal)
                .prepared(entry)
                .expect("it prepares");
            let artifact = prepared.artifact().shared_artifact();
            let graph = artifact.graph();
            let call = (artifact.facts().boundaries.calls.values().next()).ok_or("no call")?;
            let reads = graph.call_boundary_reads(call.at);
            let ignored = (reads.iter())
                .filter(|read| {
                    let site = r2ssa::UseSite {
                        inst: **read,
                        input_idx: 0,
                    };
                    artifact.ignored_reads().contains(&site)
                })
                .map(|read| format!("{:?}", graph.op(*read)))
                .collect::<Vec<_>>();
            match (reads.is_empty(), ignored.is_empty()) {
                (true, _) => Err(format!("the call names no read\n{}", artifact.dump())),
                (false, true) => Ok(()),
                (false, false) => Err(format!("ignored: {ignored:?}")),
            }
        })
    });
    hold(failures.into());
}

/// `cmp rdi, rsi; sbb eax, eax; ret`: the instruction cancels EAX against itself, and still reads
/// the carry the compare left, so the result is the parameters' (D393): a cancel ignores one register.
#[test]
fn a_cancelling_instruction_ignores_only_the_register_it_cancels() {
    let failure = cell("cancelling_instruction", NegativeFact::IgnoredReads, || {
        const CODE: &[u8] = &[0x48, 0x39, 0xf7, 0x19, 0xc0, 0xc3];
        let text = rendered((Literal::of_code(CODE, &[("f", BASE, 6)]), BASE));
        match returns(&text).iter().any(|line| line.contains("arg")) {
            true => Ok(()),
            false => Err(text),
        }
    });
    hold(vec![failure]);
}

/// `mov esi, 7; call; mov eax, esi; ret`: an unknown callee keeps nothing, so 7 is not returned.
#[test]
fn an_unknown_callee_keeps_no_register() {
    let failures = Unknown::ALL.map(|row| {
        cell(row.name(), NegativeFact::Kept, || {
            let text = rendered(row.around(&[0xbe, 0x07, 0, 0, 0], &[0x89, 0xf0, 0xc3]));
            match returns(&text).iter().any(|line| line.contains('7')) {
                true => Err(text),
                false => Ok(()),
            }
        })
    });
    hold(failures.into());
}

/// `mov edx, 5; call; ret`: an unknown callee may read RDX, so the 5 reaches a read the call performs.
#[test]
fn an_unknown_callee_reads_each_argument_register() {
    let failures = Unknown::ALL.map(|row| {
        cell(row.name(), NegativeFact::CallReadBytes, || {
            let (literal, entry) = row.around(&[0xba, 0x05, 0, 0, 0], &[0xc3]);
            let prepared = OpenProgram::of(literal).prepared(entry).expect("it prepares");
            let artifact = prepared.artifact().shared_artifact();
            let graph = artifact.graph();
            let call = (artifact.facts().boundaries.calls.values().next()).ok_or("no call")?;
            let performed = (graph.call_boundary_reads(call.at).iter()).any(|read| {
                let site = r2ssa::UseSite {
                    inst: *read,
                    input_idx: 0,
                };
                let rdx = matches!(graph.op(*read), Some(r2ssa::SSAOp::CallUse { storage, .. })
                    if storage.space == r2ssa::CanonicalStorageSpace::Register && storage.offset == 0x10);
                rdx && !artifact.ignored_reads().contains(&site)
            });
            match performed {
                true => Ok(()),
                false => Err(artifact.dump()),
            }
        })
    });
    hold(failures.into());
}

/// `mov eax, 7; call; ret`: an unknown callee's result is unproven, never void and never the 7.
#[test]
fn an_unknown_callee_returns_an_unproven_result() {
    let failures = Unknown::ALL.map(|row| {
        cell(row.name(), NegativeFact::Void, || {
            let text = rendered(row.around(&[0xb8, 0x07, 0, 0, 0], &[0xc3]));
            let seven = returns(&text).iter().any(|line| line.contains('7'));
            match text.trim_start().starts_with("void ") || seven {
                true => Err(text),
                false => Ok(()),
            }
        })
    });
    hold(failures.into());
}

/// `call; mov eax, 1; ret`: an unknown callee comes back, so the 1 is returned and nothing is noreturn.
#[test]
fn an_unknown_callee_comes_back() {
    let failures = Unknown::ALL.map(|row| {
        cell(row.name(), NegativeFact::Never, || {
            let text = rendered(row.around(&[], &[0xb8, 0x01, 0, 0, 0, 0xc3]));
            let one = returns(&text).iter().any(|line| line.contains('1'));
            match one && !text.contains("noreturn") {
                true => Ok(()),
                false => Err(text),
            }
        })
    });
    let walk = cell("walk_without_return", NegativeFact::Never, || {
        // `f: call g; mov eax, 1; ret`, `g: ud2`: only the walk finds g never returning (RULING 1.4).
        const CODE: &[u8] = &[
            0xe8, 0x0b, 0x00, 0x00, 0x00, // 1000 call 0x1010
            0xb8, 0x01, 0x00, 0x00, 0x00, // 1005 mov eax, 1
            0xc3, // 100a ret
            0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // padding to 0x1010
            0x0f, 0x0b, // 1010 ud2
        ];
        let functions = [("f", BASE, 0x0b), ("g", BASE + 0x10, 2)];
        let text = rendered((Literal::of_code(CODE, &functions), BASE));
        match text.contains("noreturn") {
            true => Err(text),
            false => Ok(()),
        }
    });
    hold([failures.as_slice(), &[walk]].concat());
}

/// `push rbx; mov rbx, rdi; call; mov rax, rbx; pop rbx; ret`: the stated `arg0` handed to an
/// unknown callee is returned, and the callee's may-effects are no evidence that it is a pointer.
#[test]
fn an_unknown_callee_types_no_argument_a_pointer() {
    let failures = Unknown::ALL.map(|row| {
        cell(row.name(), NegativeFact::Pointer, || {
            let before = [0x53, 0x48, 0x89, 0xfb]; // push rbx; mov rbx, rdi
            let text = rendered(row.around(&before, &[0x48, 0x89, 0xd8, 0x5b, 0xc3]));
            // The function's own parameters, not a callee's declaration (`void* xmalloc(...)`).
            let signature = text.lines().next().unwrap_or_default();
            let parameters = (signature.split_once('(')).map_or("", |(_, rest)| rest);
            match parameters.contains("arg0") && !parameters.contains('*') {
                true => Ok(()),
                false => Err(text),
            }
        })
    });
    hold(failures.into());
}

/// `main: sub rsp, 0x18; mov qword [rsp+8], 5; call f; mov rax, [rsp+8]; add rsp, 0x18; ret`,
/// `f: jmp clear`, `clear: mov qword [rsp+0x10], 0; ret`: the tail writes main's slot (D381).
const TAIL_WRITES: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0x48, 0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov qword [rsp+8], 5
    0xe8, 0x0e, 0x00, 0x00, 0x00, // 100d call 0x1020
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1012 mov rax, [rsp+8]
    0x48, 0x83, 0xc4, 0x18, // 1017 add rsp, 0x18
    0xc3, // 101b ret
    0xcc, 0xcc, 0xcc, 0xcc, // padding to 0x1020
    0xeb, 0x0e, // 1020 jmp 0x1030
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // padding to 0x1030
    0x48, 0xc7, 0x44, 0x24, 0x10, 0x00, 0x00, 0x00, 0x00, // 1030 mov qword [rsp+0x10], 0
    0xc3, // 1039 ret
];

/// A tail transfer's writes are the callee's: the slot read back is not the 5 stored before the call.
#[test]
fn a_tail_transfer_writes_what_its_target_writes() {
    let failure = cell("tail_transfer", NegativeFact::IncomingWrites, || {
        let functions = [
            ("main", BASE, 0x1c),
            ("f", BASE + 0x20, 2),
            ("clear", BASE + 0x30, 0xa),
        ];
        let text = rendered((Literal::of_code(TAIL_WRITES, &functions), BASE));
        match returns(&text).iter().any(|line| line.contains('5')) {
            true => Err(text),
            false => Ok(()),
        }
    });
    hold(vec![failure]);
}

/// `TAIL_WRITES` with `f: lea rdi, [rsp + 0x10]; jmp g`, where `g: mov qword [rdi], 0` states no
/// stack write: only the register handed to the tail reaches the caller's slot.
const TAIL_HANDED: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0x48, 0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov qword [rsp+8], 5
    0xe8, 0x0e, 0x00, 0x00, 0x00, // 100d call 0x1020
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1012 mov rax, [rsp+8]
    0x48, 0x83, 0xc4, 0x18, // 1017 add rsp, 0x18
    0xc3, // 101b ret
    0xcc, 0xcc, 0xcc, 0xcc, // padding to 0x1020
    0x48, 0x8d, 0x7c, 0x24, 0x10, // 1020 lea rdi, [rsp+0x10]
    0xeb, 0x09, // 1025 jmp 0x1030
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // padding to 0x1030
    0x48, 0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, // 1030 mov qword [rdi], 0
    0xc3, // 1037 ret
];

/// A frame address a register holds at a tail transfer escapes to the tail's callee (D381).
#[test]
fn a_frame_address_handed_to_a_tail_is_written_through() {
    let failure = cell("tail_handed", NegativeFact::IncomingWrites, || {
        let functions = [
            ("main", BASE, 0x1c),
            ("f", BASE + 0x20, 7),
            ("g", BASE + 0x30, 8),
        ];
        let text = rendered((Literal::of_code(TAIL_HANDED, &functions), BASE));
        match returns(&text).iter().any(|line| line.contains('5')) {
            true => Err(text),
            false => Ok(()),
        }
    });
    hold(vec![failure]);
}

/// `f: sub rsp, 0x28`, two arguments kept at `[rsp + 8]` and `[rsp + 0x10]`, `lea rax, [rsp + 8]`
/// overwritten by their sum, then `add rsp, 0x28; jmp g`.
const TAIL_AFTER_A_DEAD_ADDRESS: &[u8] = &[
    0x48, 0x83, 0xec, 0x28, // 1000 sub rsp, 0x28
    0x48, 0x89, 0x7c, 0x24, 0x08, // 1004 mov [rsp + 8], rdi
    0x48, 0x89, 0x74, 0x24, 0x10, // 1009 mov [rsp + 0x10], rsi
    0x48, 0x8d, 0x44, 0x24, 0x08, // 100e lea rax, [rsp + 8]
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1013 mov rax, [rsp + 8]
    0x48, 0x03, 0x44, 0x24, 0x10, // 1018 add rax, [rsp + 0x10]
    0x48, 0x83, 0xc4, 0x28, // 101d add rsp, 0x28
    0xeb, 0x0d, // 1021 jmp 0x1030
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // to 0x1030
    0x48, 0x89, 0xf8, // 1030 mov rax, rdi
    0xc3, // 1033 ret
];

/// Only the address a register holds where the tail runs is handed on: `rax`'s dead
/// `rsp + 8` opens no escape run, so the two slots stay two objects (D381, D755).
#[test]
fn an_address_overwritten_before_a_tail_is_not_handed_on() {
    let functions = [("f", BASE, 0x23), ("g", BASE + 0x30, 4)];
    let mut open = OpenProgram::of(Literal::of_code(TAIL_AFTER_A_DEAD_ADDRESS, &functions));
    let info = open.function_info(BASE).expect("it is described");
    let offsets = (info.locals().iter())
        .map(|local| local.offset)
        .collect::<Vec<_>>();
    assert!(
        offsets.contains(&-0x20) && offsets.contains(&-0x18),
        "{:?}",
        info.locals()
    );
}

/// `f: sub rsp, 0x28; mov [rsp + 8], rdi`, then `lea rsi, [rsp + 8]` on one arm only, then
/// `add rsp, 0x28; jmp rax`; `STRAIGHT` takes the address on every path.
const ADDRESS_ON_ONE_ARM_BEFORE_A_TAIL: &[u8] = &[
    0x48, 0x83, 0xec, 0x28, // 1000 sub rsp, 0x28
    0x48, 0x89, 0x7c, 0x24, 0x08, // 1004 mov [rsp + 8], rdi
    0x85, 0xd2, // 1009 test edx, edx
    0x74, 0x05, // 100b je 0x1012
    0x48, 0x8d, 0x74, 0x24, 0x08, // 100d lea rsi, [rsp + 8]
    0x48, 0x83, 0xc4, 0x28, // 1012 add rsp, 0x28
    0xff, 0xe0, // 1016 jmp rax
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // padding
];

/// The tail may be handed `rsi`'s address on one path, so the slot stays in memory as on a
/// straight path. Nothing reads `rsi` at a tail, so SSA keeps no merge for it there.
#[test]
#[ignore = "red until D757: the slot is promoted, as no merge states the address the tail holds"]
fn an_address_one_arm_takes_before_a_tail_is_handed_on() {
    let mut straight = ADDRESS_ON_ONE_ARM_BEFORE_A_TAIL.to_vec();
    straight[0x0b..0x0d].copy_from_slice(&[0x90, 0x90]);
    let straight: &'static [u8] = Box::leak(straight.into_boxed_slice());
    for code in [straight, ADDRESS_ON_ONE_ARM_BEFORE_A_TAIL] {
        let mut open = OpenProgram::of(Literal::of_code(code, &[("f", BASE, 0x18)]));
        let info = open.function_info(BASE).expect("it is described");
        let slot = (info.locals().iter()).find(|local| local.offset == -0x20);
        assert!(
            slot.is_some_and(|local| !matches!(local.fate, Some(Fate::Promoted { .. }))),
            "{:?}",
            info.locals()
        );
    }
}

/// `TAIL_WRITES` with `f: mov eax, K; cmp rax, K; je out; jmp clear; out: ret`: the compare decides
/// the tail away only in an image linked at its addresses, and no header states this one (D447).
const DECIDED_TAIL: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0x48, 0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov qword [rsp+8], 5
    0xe8, 0x0e, 0x00, 0x00, 0x00, // 100d call 0x1020
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1012 mov rax, [rsp+8]
    0x48, 0x83, 0xc4, 0x18, // 1017 add rsp, 0x18
    0xc3, // 101b ret
    0xcc, 0xcc, 0xcc, 0xcc, // padding to 0x1020
    0xb8, 0x78, 0x56, 0x34, 0x12, // 1020 mov eax, 0x12345678
    0x48, 0x3d, 0x78, 0x56, 0x34, 0x12, // 1025 cmp rax, 0x12345678
    0x74, 0x02, // 102b je 0x102f
    0xeb, 0x01, // 102d jmp 0x1030
    0xc3, // 102f ret
    0x48, 0xc7, 0x44, 0x24, 0x10, 0x00, 0x00, 0x00, 0x00, // 1030 mov qword [rsp+0x10], 0
    0xc3, // 1039 ret
];

/// An unknown load base cuts no call: the tail a compare of constants decides away still writes.
#[test]
fn an_unknown_load_base_cuts_no_tail() {
    let failure = cell("unknown_load_base", NegativeFact::IncomingWrites, || {
        let functions = [
            ("main", BASE, 0x1c),
            ("f", BASE + 0x20, 0x10),
            ("clear", BASE + 0x30, 0xa),
        ];
        let text = rendered((Literal::of_code(DECIDED_TAIL, &functions), BASE));
        match returns(&text).iter().any(|line| line.contains('5')) {
            true => Err(text),
            false => Ok(()),
        }
    });
    hold(vec![failure]);
}

/// The bound of the call `before` and a call to `import` make, by the boundary fact.
fn import_bound(import: &str, before: &[u8]) -> bool {
    let plt = common::plt_then::<0x20>(&[]);
    let after_call = PLT_CALLER + (before.len() + 5) as u64;
    let rel = (common::PLT_STUB as i64 - after_call as i64) as i32;
    let call = [&[0xe8][..], &rel.to_le_bytes()].concat();
    let code = [&plt[..], before, &call, &[0xc3]].concat();
    let literal = Literal::plt_wrapped(import, Box::leak(code.into()));
    let prepared = OpenProgram::of(literal)
        .prepared(PLT_CALLER)
        .expect("it prepares");
    let artifact = prepared.artifact().shared_artifact();
    let call = artifact
        .facts()
        .boundaries
        .calls
        .values()
        .next()
        .expect("a call");
    call.reads_bound.is_some()
}

/// The positive side of the read bound (D411): a cited fixed row bounds its call's reads, and an
/// uncited one does not.
#[test]
fn a_cited_row_bounds_its_reads_and_an_uncited_one_does_not() {
    assert!(import_bound("puts", &[0x48, 0x89, 0xf7]));
    assert!(!import_bound(UNCITED, &[0x48, 0x89, 0xf7]));
}

/// `main` stores 5 to a slot, calls `f: mov eax, edi; ret` and reloads it: the walked callee writes
/// none of main's stack and reads only RDI, so the slot keeps the 5 (D411's witnesses).
#[test]
fn a_walked_callee_bounds_its_reads_and_its_stack_writes() {
    const CODE: &[u8] = &[
        0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
        0x48, 0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov qword [rsp+8], 5
        0xbf, 0x01, 0x00, 0x00, 0x00, // 100d mov edi, 1
        0xbe, 0x07, 0x00, 0x00, 0x00, // 1012 mov esi, 7
        0xe8, 0x0f, 0x00, 0x00, 0x00, // 1017 call 0x102b
        0x48, 0x8b, 0x44, 0x24, 0x08, // 101c mov rax, [rsp+8]
        0x48, 0x83, 0xc4, 0x18, // 1021 add rsp, 0x18
        0xc3, // 1025 ret
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // padding to 0x102b
        0x89, 0xf8, // 102b mov eax, edi
        0xc3, // 102d ret
    ];
    let functions = [("main", BASE, 0x26), ("f", BASE + 0x2b, 3)];
    let text = rendered((Literal::of_code(CODE, &functions), BASE));
    assert!(
        returns(&text).iter().any(|line| line.contains('5')),
        "{text}"
    );
    let prepared = OpenProgram::of(Literal::of_code(CODE, &functions))
        .prepared(BASE)
        .expect("it prepares");
    let artifact = prepared.artifact().shared_artifact();
    let call = artifact
        .facts()
        .boundaries
        .calls
        .values()
        .next()
        .expect("a call");
    assert!(call.reads_bound.is_some(), "{}", artifact.dump());
}

/// Each column's test, by a match with no wildcard arm: a new [`NegativeFact`] does not compile
/// until it has one (D411).
fn column(fact: NegativeFact) -> fn() {
    match fact {
        NegativeFact::IgnoredReads => an_unknown_callee_performs_every_read_it_names,
        NegativeFact::Kept => an_unknown_callee_keeps_no_register,
        NegativeFact::CallReadBytes => an_unknown_callee_reads_each_argument_register,
        NegativeFact::Void => an_unknown_callee_returns_an_unproven_result,
        NegativeFact::Never => an_unknown_callee_comes_back,
        NegativeFact::Pointer => an_unknown_callee_types_no_argument_a_pointer,
        NegativeFact::IncomingWrites => a_tail_transfer_writes_what_its_target_writes,
    }
}

/// Every negative fact has a column and a type that carries it.
#[test]
fn every_negative_fact_has_a_column_and_a_carrier() {
    for fact in NegativeFact::ALL {
        let _ = column(fact);
        assert!(
            CARRIERS.iter().any(|facts| facts.contains(&fact)),
            "no type carries {}",
            fact.column()
        );
    }
}

/// The uncited row's cells test an uncited row: [`UNCITED`] stays in `uncited-rows.txt` and its row
/// binds, so the call is declared. A citation of it fails here, and the row moves to another import.
#[test]
fn the_uncited_row_binds_an_uncited_declaration() {
    let uncited =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../r2abi/data/uncited-rows.txt");
    let uncited = std::fs::read_to_string(uncited).expect("it reads");
    assert!(
        (uncited.lines()).any(|line| line.split('|').next().map(str::trim) == Some(UNCITED)),
        "{UNCITED} is cited now; pick an import uncited-rows.txt lists"
    );
    let text = rendered(Unknown::UncitedRow.around(&[], &[0xc3]));
    assert!(
        text.contains(&format!("{UNCITED}(uint64_t);")),
        "the row does not bind:\n{text}"
    );
}

/// `f: sub rsp, 0x28`, both arguments kept at `[rsp + 8]` and `[rsp + 0x10]`, then
/// `rep stosb` from `rsp + 8` for `rdx` bytes before the second is read back.
const FILL_BELOW_A_SLOT: &[u8] = &[
    0x48, 0x83, 0xec, 0x28, // 1000 sub rsp, 0x28
    0x48, 0x89, 0x7c, 0x24, 0x08, // 1004 mov [rsp + 8], rdi
    0x48, 0x89, 0x74, 0x24, 0x10, // 1009 mov [rsp + 0x10], rsi
    0x48, 0x8d, 0x7c, 0x24, 0x08, // 100e lea rdi, [rsp + 8]
    0x48, 0x89, 0xd1, // 1013 mov rcx, rdx
    0x31, 0xc0, // 1016 xor eax, eax
    0xf3, 0xaa, // 1018 rep stosb
    0x48, 0x8b, 0x44, 0x24, 0x10, // 101a mov rax, [rsp + 0x10]
    0x48, 0x83, 0xc4, 0x28, // 101f add rsp, 0x28
    0xc3, // 1023 ret
];

/// The fill's extent is `rdx`, so from where it starts it may reach the slot above: the two
/// slots are one object, never two locals the fill leaves apart (S27, OPSEM).
#[test]
fn a_fill_from_below_a_slot_joins_it_to_the_filled_object() {
    let mut open = OpenProgram::of(Literal::of_code(FILL_BELOW_A_SLOT, &[("f", BASE, 0x24)]));
    let info = open.function_info(BASE).expect("it is described");
    let offsets = (info.locals().iter())
        .map(|local| local.offset)
        .collect::<Vec<_>>();
    assert!(!offsets.contains(&-0x18), "{:?}", info.locals());
}

/// `f: sub rsp, 0x28`, `access` at `[rsp + 0x10]`, `lea rdi, [rsp + 0x14]; call r11`, then
/// `mov eax, [rsp + 0x10]; add rsp, 0x28; ret`: the call is handed an address inside the place.
fn interior_address_after(access: &[u8]) -> (Literal, u64) {
    let code = [
        &[0x48, 0x83, 0xec, 0x28][..],
        access,
        &[0x48, 0x8d, 0x7c, 0x24, 0x14, 0x41, 0xff, 0xd3],
        &[0x8b, 0x44, 0x24, 0x10, 0x48, 0x83, 0xc4, 0x28, 0xc3],
    ]
    .concat();
    let functions = [("f", BASE, code.len() as u64)];
    (Literal::of_code(Box::leak(code.into()), &functions), BASE)
}

/// An atomic access names where its place starts as a plain store does, so the run an interior
/// address opens starts at the place and its extent is proven, not assumed (WIP-1, D841).
#[test]
fn an_atomic_access_starts_its_place_as_a_plain_one_does() {
    let plain = rendered(interior_address_after(&[0x48, 0x89, 0x74, 0x24, 0x10]));
    assert!(!plain.contains("frame extent"), "{plain}");
    for access in [
        &[0x48, 0x87, 0x74, 0x24, 0x10][..], // xchg [rsp + 0x10], rsi
        &[0xf0, 0x48, 0x0f, 0xc1, 0x74, 0x24, 0x10][..], // lock xadd [rsp + 0x10], rsi
    ] {
        let atomic = rendered(interior_address_after(access));
        assert!(atomic.contains("r2sleigh_atomic_"), "{atomic}");
        assert!(!atomic.contains("frame extent"), "{atomic}");
        assert_eq!(returns(&atomic), returns(&plain), "{atomic}");
    }
}
