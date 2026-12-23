//! Whether a listed number is a result or a step, as `pd` and `pdf` each answer it,
//! and what a function listing says was proved.

use crate::common;

use common::{
    ARM_ENTRY, BASE, CALLER, FORKED, Faulting, GUARDED_JOIN, HANDED, HANDS, JOINED, Literal, MOVED,
    ONE, OVERWRITTEN, PASSES, PLT_CALLER, PLT_STUB, SHIFT_MERGE, SLOT, STEPPED, STUB, THUMB_CALLED,
    THUMB_LEAF, TRANSFERRED, TWO, VENEER, handing, opened, table_switch, transferring,
};
use r2engine::discovery::Basis;
use r2engine::program::{LoaderWrite, OpenProgram, WriteKind};
use r2engine::query::{
    AnnotationKind, ArgumentSlot, CallArgument, CallBoundaryRefusal, Confidence, Line, Listing,
    Stop, UnstatedImport,
};
use r2source::Premise;

/// The result each line claims, by address.
fn computes(lines: &[Line]) -> Vec<(u64, Option<u64>)> {
    lines
        .iter()
        .map(|line| {
            let value = line
                .annotations
                .iter()
                .find_map(|annotation| match annotation.kind {
                    AnnotationKind::Computes { value } => Some(value),
                    _ => None,
                });
            (line.address, value)
        })
        .collect()
}

fn pd(entry: u64, count: usize) -> Vec<(u64, Option<u64>)> {
    let answer = opened()
        .listing(Listing {
            start: entry,
            stop: Stop::After(count),
        })
        .expect("it lists");
    computes(&answer.value)
}

fn pdf(entry: u64) -> Vec<(u64, Option<u64>)> {
    computes(
        &opened()
            .function_listing(entry)
            .expect("it lists")
            .lines
            .value,
    )
}

/// `.word 0xffffffff` (no AArch64 instruction), `nop`, `ret`.
const A64_UNDECODABLE: &[u8] = &[
    0xff, 0xff, 0xff, 0xff, 0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6,
];

/// An undecodable word is stepped over by the specification's instruction alignment (audit W25),
/// so the listing resumes on the next word, where it used to resume one byte in.
#[test]
fn a_listing_steps_an_undecodable_aarch64_word_whole() {
    let mut program =
        OpenProgram::of(Literal::of_code(A64_UNDECODABLE, &[("f", BASE, 12)]).in_aarch64());
    let lines = program
        .listing(Listing {
            start: BASE,
            stop: Stop::After(3),
        })
        .expect("it lists")
        .value;
    let listed: Vec<_> = lines
        .iter()
        .map(|line| {
            let text = line.syntax.as_ref().map(|syntax| syntax.text());
            (line.address, line.bytes.len(), text)
        })
        .collect();
    assert_eq!(
        listed,
        [
            (BASE, 4, None),
            (BASE + 4, 4, Some("nop".to_owned())),
            (BASE + 8, 4, Some("ret".to_owned())),
        ]
    );
}

#[test]
fn an_address_built_on_past_a_branch_is_claimed_where_it_is_formed() {
    // The overwrite is skipped on the taken path and the add at L builds on the address; the lea forms it either way.
    assert_eq!(pd(FORKED, 6)[0], (FORKED, Some(ONE)));
    assert_eq!(pdf(FORKED)[0], (FORKED, Some(ONE)));
}

#[test]
fn the_function_listing_refines_the_run_and_never_contradicts_it() {
    // lea rax, [one] falls through into L, which the branch also enters, and L adds to it: the lea forms the address.
    let lea = JOINED + 4;
    assert_eq!(pd(JOINED, 5)[2], (lea, Some(ONE)));
    assert_eq!(pdf(JOINED)[2], (lea, Some(ONE)));
    // mov eax, 1; ret -- nothing reads it, but lifted a page on it is still 1, so it is no address.
    assert_eq!(pd(ONE, 2)[0], (ONE, None));
    assert_eq!(pdf(ONE)[0], (ONE, None));
    // lea rax, [one]; add rax, 8; ret -- the block carries the lea into the add, whose sum is returned.
    assert_eq!(pd(STEPPED, 3)[1], (STEPPED + 7, None));
    assert_eq!(pdf(STEPPED)[1], (STEPPED + 7, Some(ONE + 8)));
}

/// Every function these tests list, each in the program it is in.
fn listed_functions() -> Vec<(fn() -> Literal, u64)> {
    let common = [ONE, CALLER, TWO, FORKED, JOINED, PASSES, STEPPED];
    let common = common.map(|entry| (Literal::new as fn() -> Literal, entry));
    let own: [(fn() -> Literal, u64); 4] = [
        (
            || Literal::of_code(GUARDED_JOIN, &[("f", BASE, GUARDED_JOIN.len() as u64)]),
            BASE,
        ),
        (
            || Literal::of_code(SHIFT_MERGE, &[("f", BASE, SHIFT_MERGE.len() as u64)]),
            BASE,
        ),
        (|| Literal::of_code(OVERWRITTEN, &[("f", BASE, 0x10)]), BASE),
        (
            || Literal::of_code(MOVED, &[("f", BASE, 0x10)]).in_arm(),
            BASE,
        ),
    ];
    let arm = [ARM_ENTRY, THUMB_CALLED, THUMB_LEAF, VENEER]
        .map(|entry| (Literal::arm_thumb as fn() -> Literal, entry));
    let plt = [PLT_STUB, PLT_CALLER].map(|entry| (Literal::plt as fn() -> Literal, entry));
    let stub: (fn() -> Literal, u64) = (|| Literal::new().importing("_Exit"), STUB);
    common
        .into_iter()
        .chain(own)
        .chain(arm)
        .chain(plt)
        .chain([stub])
        .collect()
}

#[test]
fn every_claim_the_run_makes_the_function_listing_makes_on_the_same_line() {
    for (literal, entry) in listed_functions() {
        let mut program = OpenProgram::of(literal());
        let whole = program.function_listing(entry);
        let whole = whole
            .unwrap_or_else(|refused| panic!("{entry:#x} lists: {refused}"))
            .lines
            .value;
        let stop = Stop::After(whole.len());
        let run = program.listing(Listing { start: entry, stop });
        for line in &run.expect("it lists").value {
            let Some(function) = whole.iter().find(|one| one.address == line.address) else {
                continue;
            };
            // The rung may differ: what the run folds, the function may settle by its def-use.
            let claimed = function.annotations.iter().map(|one| &one.kind);
            let claimed = claimed.collect::<Vec<_>>();
            for annotation in &line.annotations {
                assert!(
                    claimed.contains(&&annotation.kind),
                    "{entry:#x}: pd claims {:?} at {:#x}, pdf {claimed:?}",
                    annotation.kind,
                    line.address
                );
            }
        }
    }
}

#[test]
fn a_slot_the_loader_writes_is_read_but_never_said_to_hold_what_the_file_does() {
    // jmp qword [rip + 2] reads the slot the loader fills with the import, whatever the file's bytes there are.
    let mut program = OpenProgram::of(Literal::new().importing("_Exit"));
    let listing = Listing {
        start: STUB,
        stop: Stop::After(1),
    };
    let read = AnnotationKind::Reads {
        address: SLOT,
        width: 8,
    };
    let run = program.listing(listing).expect("it lists").value;
    assert_eq!(supported(&run[0]), [(read.clone(), Basis::Decoded)]);
    let whole = program
        .function_listing(STUB)
        .expect("it lists")
        .lines
        .value;
    // The jump is a tail call through the slot, and nothing declares or proves what it hands on.
    let call = AnnotationKind::Call {
        callee: Some(SLOT),
        arguments: Err(CallBoundaryRefusal::ImportUnstated(
            UnstatedImport::Undeclared,
        )),
        noreturn: None,
    };
    assert_eq!(
        supported(&whole[0]),
        [(read, Basis::Decoded), (call, Basis::Certified)]
    );
}

#[test]
fn a_function_listing_reads_through_an_address_until_a_byte_of_its_register_is_written() {
    let literal = Literal::of_code(OVERWRITTEN, &[("f", BASE, 0x10)]);
    let lines = OpenProgram::of(literal).function_listing(BASE);
    let lines = lines.expect("it lists").lines.value;
    let reads = |at: u64| {
        let line = lines.iter().find(|line| line.address == at);
        let annotations = line.into_iter().flat_map(|line| &line.annotations);
        let reads = annotations.filter_map(|annotation| match annotation.kind {
            AnnotationKind::Reads { address, width } => {
                Some((address, width, annotation.confidence.basis))
            }
            _ => None,
        });
        reads.collect::<Vec<_>>()
    };
    // `mov rcx, [rax]` reads the word the line before put in rax, which only the block's fold sees.
    assert_eq!(reads(BASE + 7), [(BASE + 0x10, 8, Basis::Folded)]);
    // `mov al, 5` wrote a byte of rax, so the load after it names no address.
    assert_eq!(reads(BASE + 0xc), []);
}

#[test]
fn a_movw_and_movt_pair_is_one_address_the_load_after_them_reads() {
    let listed = |program: &mut OpenProgram<Literal>, whole: bool| {
        let lines = match whole {
            true => program.function_listing(BASE).map(|listing| listing.lines),
            false => program.listing(Listing {
                start: BASE,
                stop: Stop::After(4),
            }),
        };
        let lines = lines.expect("it lists").value;
        lines.iter().map(supported).collect::<Vec<_>>()
    };
    let mut program = OpenProgram::of(Literal::of_code(MOVED, &[("f", BASE, 0x10)]).in_arm());
    let (address, width) = (BASE + 0x10, 4);
    let read = [
        (AnnotationKind::Reads { address, width }, Basis::Folded),
        (
            AnnotationKind::Holds {
                address,
                width,
                value: 0x0bad_f00d,
            },
            Basis::Folded,
        ),
    ];
    // The block folds `movw` into `movt`, so the load reads the word the pair addresses.
    assert_eq!(listed(&mut program, true)[2], read);
    // Each line alone knows nothing of r0 at the load.
    assert_eq!(listed(&mut program, false)[2], []);
}

#[test]
fn an_address_passed_to_a_call_is_a_result() {
    // lea rdi, [one]; call one -- the callee is handed the address, and the call leaves rdi undefined.
    assert_eq!(pd(PASSES, 3)[0], (PASSES, Some(ONE)));
    assert_eq!(pdf(PASSES)[0], (PASSES, Some(ONE)));
}

#[test]
fn an_address_the_next_instruction_adds_to_is_still_formed() {
    assert_eq!(pd(STEPPED, 3)[0], (STEPPED, Some(ONE)));
    assert_eq!(pdf(STEPPED)[0], (STEPPED, Some(ONE)));
}

/// Each claim a line carries, with the rung it stands on; none of these assumes a premise.
fn supported(line: &Line) -> Vec<(AnnotationKind, Basis)> {
    let rung = |confidence: &Confidence| {
        assert!(confidence.premises.is_empty(), "{confidence}");
        confidence.basis
    };
    line.annotations
        .iter()
        .map(|annotation| (annotation.kind.clone(), rung(&annotation.confidence)))
        .collect()
}

#[test]
fn each_claim_carries_the_smallest_evidence_that_establishes_it() {
    let rax = r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset: 0,
        size: 8,
    };
    // lea rax, [one]; add rax, 8; ret -- the block folds the lea into the add, which forms the sum.
    let stepped = opened()
        .function_listing(STEPPED)
        .expect("it lists")
        .lines
        .value;
    let sum = ONE + 8;
    assert_eq!(
        supported(&stepped[1]),
        [
            (AnnotationKind::Computes { value: sum }, Basis::Folded),
            // The block folds the lea into the add, so the one value the range holds needs no more than the run.
            (
                AnnotationKind::Bounds {
                    storage: rax,
                    low: sum,
                    high: sum,
                    stride: 0,
                },
                Basis::Folded,
            ),
        ]
    );
    // lea rdi, [one]; call one -- the lea forms the address in either listing, from the instruction alone.
    let computes = [(AnnotationKind::Computes { value: ONE }, Basis::Decoded)];
    let plain = opened()
        .listing(Listing {
            start: PASSES,
            stop: Stop::After(3),
        })
        .expect("it lists");
    assert_eq!(supported(&plain.value[0]), computes);
    let whole = opened()
        .function_listing(PASSES)
        .expect("it lists")
        .lines
        .value;
    assert_eq!(supported(&whole[0]), computes);
    // mov eax, 1 fixes its value, and a number that stays put is no address, so the line claims nothing.
    let one = opened()
        .function_listing(ONE)
        .expect("it lists")
        .lines
        .value;
    assert_eq!(supported(&one[0]), []);
    // The lea's range would only restate the address its operand fixes, so FORKED's first line claims no range.
    let forked = opened()
        .function_listing(FORKED)
        .expect("it lists")
        .lines
        .value;
    assert!(bounds(&forked[..1]).is_empty(), "{:?}", forked[0]);
    // A constant copied in a later block is exact through the def-use, which the block's own run cannot see.
    let mut program = opened();
    program.source_mut().write(TWO, &CARRIED);
    let carried = program.function_listing(TWO).expect("it lists").lines.value;
    let copy = carried.iter().find(|line| line.address == TWO + 0xa);
    let rcx = r2ssa::CanonicalStorageId { offset: 8, ..rax };
    let bound = AnnotationKind::Bounds {
        storage: rcx,
        low: 5,
        high: 5,
        stride: 0,
    };
    assert_eq!(copy.map(supported), Some(vec![(bound, Basis::Certified)]));
}

/// `mov eax, 5; test edi, edi; je L; nop; L: mov ecx, eax; ret`
const CARRIED: [u8; 13] = [
    0xb8, 0x05, 0x00, 0x00, 0x00, 0x85, 0xff, 0x74, 0x01, 0x90, 0x89, 0xc1, 0xc3,
];

/// `one: mov eax, 1; ret`, `caller: lea rdi, [rip + 0x1e9]; call one; ret` and
/// `reader: mov rax, qword [rip + 0x1e9]; mov rcx, qword [rip + 0x1f2]; ret`,
/// with `"x"`, the word `0x402041` and `"hello world"` in the data after them.
const TEXTUAL: [u8; 0x400] = {
    let mut bytes = [0; 0x400];
    let runs: [(usize, &[u8]); 6] = [
        (0x00, &[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]),
        (
            0x10,
            &[
                0x48, 0x8d, 0x3d, 0xe9, 0x01, 0x00, 0x00, // lea rdi, [rip + 0x1e9]
                0xe8, 0xe4, 0xff, 0xff, 0xff, // call one
                0xc3, // ret
            ],
        ),
        (
            0x20,
            &[
                0x48, 0x8b, 0x05, 0xe9, 0x01, 0x00, 0x00, // mov rax, qword [rip + 0x1e9]
                0x48, 0x8b, 0x0d, 0xf2, 0x01, 0x00, 0x00, // mov rcx, qword [rip + 0x1f2]
                0xc3, // ret
            ],
        ),
        (0x200, b"x\0"),
        (0x210, &[0x41, 0x20, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00]),
        (0x220, b"hello world\0"),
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

/// Where `TEXTUAL` keeps its one-character string.
const TEXT_AT: u64 = BASE + 0x200;

/// `TEXTUAL` opened, its code the first page and the rest a data section.
fn textual() -> OpenProgram<Literal> {
    let functions = [
        ("one", ONE, 6),
        ("caller", BASE + 0x10, 0xd),
        ("reader", BASE + 0x20, 0xf),
    ];
    OpenProgram::of(Literal::of_code(&TEXTUAL, &functions).with_data_after(BASE + 0x100))
}

#[test]
fn a_word_read_claims_only_the_text_that_runs_past_it() {
    let mut program = textual();
    let lines = program
        .listing(Listing {
            start: BASE + 0x20,
            stop: Stop::After(3),
        })
        .expect("it lists")
        .value;
    // The word is an address whose bytes spell `"A @"` then stop inside the read, so the read claims what it holds and no text.
    let (pointer, width) = (BASE + 0x210, 8);
    assert_eq!(
        supported(&lines[0]),
        [
            (
                AnnotationKind::Reads {
                    address: pointer,
                    width
                },
                Basis::Decoded
            ),
            (
                AnnotationKind::Holds {
                    address: pointer,
                    width,
                    value: 0x40_2041,
                },
                Basis::Decoded,
            ),
        ]
    );
    // Eight bytes of `"hello world"` are text running past the read, so the line says it.
    let hello = BASE + 0x220;
    let text = AnnotationKind::Text {
        address: hello,
        text: "hello world".to_owned(),
    };
    let said = supported(&lines[1]);
    assert!(said.contains(&(text, Basis::Decoded)), "{said:?}");
}

#[test]
fn a_line_says_the_text_at_an_address_it_uses() {
    let caller = BASE + 0x10;
    let mut program = textual();
    let lines = program
        .listing(Listing {
            start: caller,
            stop: Stop::After(3),
        })
        .expect("it lists")
        .value;
    // The text is claimed on the rung of the claim that the line uses its address.
    let text = AnnotationKind::Text {
        address: TEXT_AT,
        text: "x".to_owned(),
    };
    assert_eq!(
        supported(&lines[0]),
        [
            (AnnotationKind::Computes { value: TEXT_AT }, Basis::Decoded),
            (text, Basis::Decoded),
        ]
    );
    // One character is text by chance too often to name it from a scan, so the name table has no string there.
    assert!(
        program.names().all_at(TEXT_AT).is_empty(),
        "{:?}",
        program.names().all_at(TEXT_AT)
    );
}

/// The address and text of every text claim a line makes.
fn texts(line: &Line) -> Vec<(u64, String)> {
    let texts = line
        .annotations
        .iter()
        .filter_map(|annotation| match &annotation.kind {
            AnnotationKind::Text { address, text } => Some((*address, text.clone())),
            _ => None,
        });
    texts.collect()
}

#[test]
fn a_transfer_target_holds_no_text_and_a_value_does() {
    let t = TRANSFERRED;
    let mut program = OpenProgram::of(transferring().with_data_after(t));
    let first = |program: &mut OpenProgram<Literal>, start: u64| {
        let listed = program.listing(Listing {
            start,
            stop: Stop::After(1),
        });
        listed.expect("it lists").value.remove(0)
    };
    // `call t` and `jmp t` execute the bytes at t, so the `"1"` they spell is no string there.
    for (at, call) in [(BASE, true), (BASE + 0x10, false)] {
        let line = first(&mut program, at);
        let target = AnnotationKind::Target { address: t, call };
        assert!(
            line.annotations.iter().any(|one| one.kind == target),
            "{line:?}"
        );
        assert_eq!(texts(&line), [], "{line:?}");
    }
    // `lea rdi, [t]` computes the address as a value, so the text there is said beside it.
    let lea = first(&mut program, BASE + 0x20);
    let computes = AnnotationKind::Computes { value: t };
    assert!(
        lea.annotations.iter().any(|one| one.kind == computes),
        "{lea:?}"
    );
    assert_eq!(texts(&lea), [(t, "1".to_owned())]);
    // The function listing reads the same rule: the call line names t and no text.
    let whole = program
        .function_listing(BASE)
        .expect("it lists")
        .lines
        .value;
    let call = whole.iter().find(|line| line.address == BASE);
    let call = call.expect("the call is listed");
    let target = AnnotationKind::Target {
        address: t,
        call: true,
    };
    assert!(
        call.annotations.iter().any(|one| one.kind == target),
        "{call:?}"
    );
    assert_eq!(texts(call), [], "{call:?}");
    // Where the container states the bytes hold instructions, no use of them reads a string.
    let mut stated = OpenProgram::of(transferring().with_code_after(t));
    let lea = first(&mut stated, BASE + 0x20);
    assert!(
        lea.annotations.iter().any(|one| one.kind == computes),
        "{lea:?}"
    );
    assert_eq!(texts(&lea), [], "{lea:?}");
}

/// `mov eax, edi; and eax, 7; ret`
const MASKED: [u8; 8] = [0x89, 0xf8, 0x83, 0xe0, 0x07, 0xc3, 0xcc, 0xcc];

/// Each proved range, with the line it is on.
fn bounds(lines: &[Line]) -> Vec<(u64, u64, u64)> {
    lines
        .iter()
        .flat_map(|line| line.annotations.iter().map(move |one| (line.address, one)))
        .filter_map(|(at, annotation)| match annotation.kind {
            AnnotationKind::Bounds { low, high, .. } => Some((at, low, high)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_function_listing_says_what_was_proved_about_each_value() {
    let mut program = opened();
    program.source_mut().write(TWO, &MASKED);
    let function = program.function_listing(TWO).expect("it lists").lines;
    let proved = bounds(&function.value);
    assert!(proved.contains(&(TWO + 2, 0, 7)), "{proved:?}");
    // The mask is the and's own bound, which evaluating the instruction alone establishes.
    let masked = function.value.iter().find(|line| line.address == TWO + 2);
    let rung = masked
        .into_iter()
        .flat_map(|line| &line.annotations)
        .find(|annotation| matches!(annotation.kind, AnnotationKind::Bounds { .. }))
        .map(|annotation| annotation.confidence.clone());
    assert_eq!(rung, Some(Confidence::of(Basis::Decoded)));
    // Writing eax only restates the width a 32-bit write clears, which says nothing.
    assert!(!proved.contains(&(TWO, 0, 0xffff_ffff)), "{proved:?}");
    let plain = program
        .listing(Listing {
            start: TWO,
            stop: Stop::After(3),
        })
        .expect("it lists");
    assert!(bounds(&plain.value).is_empty(), "{:?}", plain.value);
}

/// What the certificates anchor at each line, by address, in the order the line lists them.
fn certified(lines: &[Line]) -> Vec<(u64, AnnotationKind, Confidence)> {
    let certified = |kind: &AnnotationKind| {
        matches!(
            kind,
            AnnotationKind::Call { .. }
                | AnnotationKind::ArgumentOf { .. }
                | AnnotationKind::Switch { .. }
                | AnnotationKind::Case { .. }
                | AnnotationKind::Default { .. }
                | AnnotationKind::Unresolved
                | AnnotationKind::Loop { .. }
                | AnnotationKind::Induction { .. }
                | AnnotationKind::Trips(_)
                | AnnotationKind::Returns { .. }
        )
    };
    let on = |line: &Line| {
        let claims = line.annotations.iter().filter(|one| certified(&one.kind));
        let at = line.address;
        let claims = claims.map(move |one| (at, one.kind.clone(), one.confidence.clone()));
        claims.collect::<Vec<_>>()
    };
    lines.iter().flat_map(on).collect()
}

fn register(offset: u64) -> r2ssa::CanonicalStorageId {
    r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    }
}

#[test]
fn a_call_line_says_what_its_boundary_hands_on_and_the_line_that_set_it_says_so() {
    let (rax, rdi) = (register(0), register(0x38));
    let mut program = OpenProgram::of(handing());
    let hands = program
        .function_listing(HANDS)
        .expect("it lists")
        .lines
        .value;
    let call = HANDS + 7;
    let argument = CallArgument {
        index: 0,
        slot: ArgumentSlot::Register(rdi),
        value: Some(HANDED),
    };
    // No call reads `hands`' written result: the `ret` note is `afi`'s unproven result (D584).
    let standing = r2engine::query::ResultStanding::Unproven(Some(r2types::UnprovenCause::Written));
    let returns = AnnotationKind::Returns {
        storage: Some(rax),
        standing,
    };
    // `ident`'s alone read states its one parameter exactly, so the mapping rests on nothing (D592).
    let closed = Confidence::of(Basis::Certified);
    assert_eq!(
        certified(&hands),
        [
            // The lea's own lift folds the address, so the def-use certifies the one value the call is handed.
            (
                HANDS,
                AnnotationKind::ArgumentOf { call, index: 0 },
                closed.clone(),
            ),
            (
                call,
                AnnotationKind::Call {
                    callee: Some(BASE),
                    arguments: Ok(vec![argument]),
                    noreturn: None,
                },
                closed,
            ),
            (call + 5, returns, Confidence::of(Basis::Convention)),
        ]
    );
    let ident = program
        .function_listing(BASE)
        .expect("it lists")
        .lines
        .value;
    // `hands` reads none of `ident`'s result: unproven, `Unread`.
    let unread = r2engine::query::ResultStanding::Unproven(Some(r2types::UnprovenCause::Unread));
    let returns = AnnotationKind::Returns {
        storage: Some(rax),
        standing: unread,
    };
    // The closed answer names its premise on `ident`'s own result (D573).
    let convention = Confidence::of(Basis::Convention).assuming(Premise::ClosedWorld);
    assert_eq!(certified(&ident), [(BASE + 3, returns, convention)]);
}

#[test]
fn a_dispatch_says_where_its_table_is_and_each_arm_which_cases_reach_it() {
    let lines = OpenProgram::of(table_switch()).function_listing(BASE);
    let lines = lines.expect("it lists").lines.value;
    let dispatch = BASE + 7;
    let arms = [(0, 0x100e), (1, 0x1014), (2, 0x101a), (3, 0x1026)];
    // The table lies in the code, which nothing writes once the program runs.
    let table = r2engine::native::DispatchTable {
        address: BASE + 0x30,
        entry_size: 8,
        entries: 4,
        stated: r2engine::native::TableBytes::ReadOnly,
    };
    let case = |value: u64| AnnotationKind::Case {
        values: vec![value],
        dispatch,
    };
    // The guard's `ja` sends every index past three to the default, and only its other edge reaches the dispatch.
    let default = AnnotationKind::Default {
        dispatch,
        guard: BASE + 3,
    };
    let switch = AnnotationKind::Switch {
        arms: arms.to_vec(),
        default: Some(BASE + 0x20),
        table: Some(table),
    };
    let said = certified(&lines);
    let switched = |at: u64, kind: AnnotationKind| (at, kind, Confidence::of(Basis::Solved));
    for expected in [
        switched(dispatch, switch),
        switched(0x100e, case(0)),
        switched(0x1014, case(1)),
        switched(0x101a, case(2)),
        switched(0x1026, case(3)),
        switched(0x1020, default),
    ] {
        assert!(said.contains(&expected), "{expected:?} not in {said:?}");
    }
    // A dispatch whose table the walk read is no unresolved branch.
    let unresolved = said
        .iter()
        .any(|(_, kind, _)| *kind == AnnotationKind::Unresolved);
    assert!(!unresolved, "{said:?}");
}

#[test]
fn the_low_tier_is_the_body_the_listing_lists_arms_included() {
    let text = OpenProgram::of(table_switch())
        .lifted(BASE)
        .expect("it lifts");
    assert!(text.contains("\nBlock 0x100e "), "{text}");
    assert!(!text.contains("stopped at"), "{text}");
}

/// Each dispatch table a function listing reads: where, how many entries, and what the container states of its bytes.
fn tables_of(lines: &[Line]) -> Vec<(u64, usize, r2engine::native::TableBytes)> {
    lines
        .iter()
        .flat_map(|line| &line.annotations)
        .filter_map(|annotation| match &annotation.kind {
            AnnotationKind::Switch { table, .. } => *table,
            _ => None,
        })
        .map(|table| (table.address, table.entries, table.stated))
        .collect()
}

#[test]
fn a_table_the_loader_writes_is_read_as_the_values_the_container_states() {
    // A PIE linked without applying its dynamic relocations leaves each
    // relocated word zero in the file; the relative records state the
    // addresses. Reading the file's words read four entries at address zero,
    // and refusing every loader-written table left the dispatch unresolved.
    let table = BASE + 0x30;
    let mut literal = table_switch();
    literal.write(table, &[0; 32]);
    for (k, target) in [0x100e, 0x1014, 0x101a, 0x1026].into_iter().enumerate() {
        literal = literal.loader_written(LoaderWrite {
            place: table + 8 * k as u64,
            width: 8,
            kind: WriteKind::Relative(target),
            encoding: r2engine::program::Encoding::Word,
        });
    }
    let lines = OpenProgram::of(literal).function_listing(BASE);
    let lines = lines.expect("it lists").lines.value;
    let loaded = r2engine::native::TableBytes::LoaderWritten;
    assert_eq!(tables_of(&lines), [(table, 4, loaded)]);
    let arms = lines
        .iter()
        .flat_map(|line| &line.annotations)
        .find_map(|annotation| match &annotation.kind {
            AnnotationKind::Switch { arms, .. } => Some(arms.clone()),
            _ => None,
        });
    assert_eq!(
        arms,
        Some(vec![(0, 0x100e), (1, 0x1014), (2, 0x101a), (3, 0x1026)])
    );

    // One entry the loader binds to an import states no address, so the table is refused whole.
    let mut literal = table_switch().loader_written(LoaderWrite {
        place: table + 8,
        width: 8,
        kind: WriteKind::Import {
            symbol: "elsewhere".to_owned(),
            library: None,
        },
        encoding: r2engine::program::Encoding::Word,
    });
    literal.write(table + 8, &[0; 8]);
    let lines = OpenProgram::of(literal).function_listing(BASE);
    let lines = lines.expect("it lists").lines.value;
    assert_eq!(tables_of(&lines), []);
}

/// A writable table's file entries need not be the ones it holds when the dispatch runs. A
/// sealed one (RELRO, `SG_READ_ONLY`) is read only through the words the loader states it writes:
/// start-up code may write the rest before the seal, as ld.so writes its own RELRO.
#[test]
fn a_dispatch_table_in_memory_the_program_may_write_is_read_only_through_the_loaders_writes() {
    let table = BASE + 0x30;
    let writable = table_switch().writable_data_after(table);
    let lines = OpenProgram::of(writable).function_listing(BASE);
    let lines = lines.expect("it lists").lines.value;
    assert_eq!(tables_of(&lines), []);
    let unresolved = lines
        .iter()
        .flat_map(|line| &line.annotations)
        .any(|annotation| annotation.kind == AnnotationKind::Unresolved);
    assert!(unresolved, "the dispatch is said to be unresolved");

    let sealed = || {
        table_switch()
            .writable_data_after(table)
            .sealed(table..table + 0x20)
    };
    let lines = OpenProgram::of(sealed()).function_listing(BASE);
    let lines = lines.expect("it lists").lines.value;
    assert_eq!(tables_of(&lines), [], "the loader writes no entry");

    // The first `n` entries relocated over zeros, the rest the file's arms.
    let relocated = |n: usize| {
        let mut literal = sealed();
        literal.write(table, &vec![0; 8 * n]);
        for (k, target) in [0x100e, 0x1014, 0x101a, 0x1026]
            .into_iter()
            .enumerate()
            .take(n)
        {
            literal = literal.loader_written(LoaderWrite {
                place: table + 8 * k as u64,
                width: 8,
                kind: WriteKind::Relative(target),
                encoding: r2engine::program::Encoding::Word,
            });
        }
        let lines = OpenProgram::of(literal).function_listing(BASE);
        tables_of(&lines.expect("it lists").lines.value)
    };
    assert_eq!(relocated(3), [], "the last entry is the file's");
    let sealed = r2engine::native::TableBytes::Sealed;
    assert_eq!(relocated(4), [(table, 4, sealed)]);
}

/// An interpreted executable is relocated by its interpreter first, so an unwritten RELRO entry is
/// the file's arm; a static image keeps the refusal above (ROADMAP M18).
#[test]
fn a_sealed_table_of_an_interpreted_executable_reads_the_words_no_record_writes() {
    use r2engine::native::TableBytes;
    let table = BASE + 0x30;
    let sealed = || {
        table_switch()
            .writable_data_after(table)
            .sealed(table..table + 0x20)
    };
    let tables = |literal| {
        let lines = OpenProgram::of(literal).function_listing(BASE);
        tables_of(&lines.expect("it lists").lines.value)
    };
    assert_eq!(
        tables(sealed()),
        [],
        "no interpreter: start-up may write it"
    );
    assert_eq!(
        tables(sealed().interpreted()),
        [(table, 4, TableBytes::ReadOnly)]
    );
    let mut relocated = sealed().interpreted();
    relocated.write(table, &[0; 8]);
    let relocated = relocated.loader_written(LoaderWrite {
        place: table,
        width: 8,
        kind: WriteKind::Relative(0x100e),
        encoding: r2engine::program::Encoding::Word,
    });
    assert_eq!(tables(relocated), [(table, 4, TableBytes::LoaderWritten)]);
}

#[test]
fn a_dispatch_table_whose_entry_leaves_what_the_container_states_is_code_is_refused() {
    // The segment is executable throughout, so every entry decodes; but from
    // 0x101a on the container states a data section, and a word that decodes
    // there is not an arm the program was built to jump to.
    let program = table_switch().with_data_after(BASE + 0x1a);
    let lines = OpenProgram::of(program).function_listing(BASE);
    let lines = lines.expect("it lists").lines.value;
    assert_eq!(tables_of(&lines), []);
    let unresolved = lines
        .iter()
        .flat_map(|line| &line.annotations)
        .any(|annotation| annotation.kind == AnnotationKind::Unresolved);
    assert!(unresolved, "the dispatch is said to be unresolved");
}

#[test]
fn a_function_whose_analysis_is_refused_is_still_listed_and_says_why() {
    // The listing never depends on the analysis: the plain walk is listed, the unfollowed dispatch
    // named. A stop lists nothing (D689), so here a defect reading the table refuses the analysis.
    let mut program = OpenProgram::of(Faulting {
        literal: table_switch(),
        at: BASE + 0x30,
    });
    let listing = program
        .function_listing(BASE)
        .expect("the refusal is the analysis's, not the listing's");
    let listed = |lines: &[Line]| lines.iter().map(|line| line.address).collect::<Vec<_>>();
    let refused = listing.refused.expect("it says the analysis was refused");
    assert!(
        matches!(
            &refused.reason,
            r2engine::native::NativeRefusal::Panicked { message, .. }
                if message.contains("a defect reading 0x1030")
        ),
        "{:?}",
        refused.reason
    );
    let dispatch = BASE + 7;
    assert_eq!(refused.unresolved, vec![dispatch]);
    // The guard, the dispatch and the default the guard reaches, its move and
    // its return; no arm, since reading the table is the analysis's.
    assert_eq!(
        listed(&listing.lines.value),
        vec![BASE, BASE + 3, BASE + 5, dispatch, BASE + 0x20, BASE + 0x25]
    );
    // The same bytes read with no defect: the arms are there and nothing is refused.
    let analysed = OpenProgram::of(table_switch()).function_listing(BASE);
    let analysed = analysed.expect("it lists");
    assert!(analysed.refused.is_none());
    assert!(listed(&analysed.lines.value).contains(&0x100e));
}

#[test]
fn a_walk_that_panics_is_the_listings_refusal_and_the_session_goes_on() {
    // The listing it falls back to reads the body the walk holds, and the walk is
    // isolated: the same defect in it never unwinds through the caller. Where
    // not even the walk can be read, nothing is listed and the error says where
    // the defect was raised.
    let ret = TWO + 5;
    let mut program = OpenProgram::of(Faulting {
        literal: Literal::new(),
        at: ret,
    });
    let refused = match program.function_listing(TWO) {
        Ok(listing) => panic!(
            "a body read through a defect is listed: {:?}",
            computes(&listing.lines.value)
        ),
        Err(refused) => refused,
    };
    // The refusal is typed: the walk's defect, after the analysis's (D777).
    assert!(
        matches!(
            &refused,
            r2engine::Refusal::Defect {
                step: r2engine::Step::Walk(TWO),
                after: Some(after),
                ..
            } if matches!(**after, r2engine::native::NativeRefusal::Panicked { .. })
        ),
        "{refused:?}"
    );
    let refused = refused.to_string();
    assert!(refused.contains("the walk panicked at "), "{refused}");
    assert!(refused.contains("common/mod.rs"), "{refused}");
    let defect = format!("a defect reading {ret:#x}");
    assert!(refused.contains(&defect), "{refused}");
    // The same defect refused the analysis first, and that is said too.
    assert!(refused.contains("the analysis panicked at "), "{refused}");
    // The next function is untouched by it: the survey refuses that one body's walk (D587).
    let one = program.function_listing(ONE).expect("the session goes on");
    assert!(one.refused.is_none());
    assert_eq!(one.lines.value.first().map(|line| line.address), Some(ONE));
}

/// `f` is `ret`; `caller` is `call f; mov [rsi], eax; mov [rdi], rdx; xorps xmm0, xmm0; xorps xmm1,
/// xmm1; ret`: every call leaves `f`'s one held lane dead.
const CALLS_THEN_READS: &[u8] = &[
    0xc3, // 1000 ret
    0xf4, // 1001 hlt
    0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00, // 1002 nop word [rax + rax]
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1008 padding
    0xe8, 0xeb, 0xff, 0xff, 0xff, // 1010 call 0x1000
    0x89, 0x06, // 1015 mov [rsi], eax
    0x48, 0x89, 0x17, // 1017 mov [rdi], rdx
    0x0f, 0x57, 0xc0, // 101a xorps xmm0, xmm0
    0x0f, 0x57, 0xc9, // 101d xorps xmm1, xmm1
    0xc3, // 1020 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1021 padding
];

/// `caller`'s walk resumed past `call f` meets a defect: that walk is refused, not the survey, and
/// an unwalked body states no call, so the closed world proves nothing of `f` (D587).
#[test]
fn a_resumed_walk_that_panics_refuses_that_walk_only() {
    let functions = [("f", BASE, 0x01), ("caller", BASE + 0x10, 0x11)];
    let opened = |at| {
        let literal = Literal::of_code(CALLS_THEN_READS, &functions);
        OpenProgram::of(Faulting { literal, at })
    };
    let header = |open: &mut OpenProgram<Faulting>| {
        open.analyse_program().expect("the survey goes on");
        let rendering = open.rendered(BASE).expect("f renders");
        let closed = (rendering.response.premises).contains(&Premise::ClosedWorld);
        (rendering.response.output.into_text(), closed)
    };
    // No defect where nothing reads: every call `f` has is read.
    let (whole, closed) = header(&mut opened(u64::MAX));
    assert!(whole.starts_with("void f(") && closed, "{whole}");
    let read_on = BASE + 0x15;
    let mut open = opened(read_on);
    let (text, closed) = header(&mut open);
    assert!(!text.starts_with("void f(") && !closed, "{text}");
    let index = open.references().expect("the index is read").value;
    let defect = format!("a defect reading {read_on:#x}");
    assert!(
        matches!(
            index.coverage.unread.get(&(BASE + 0x10)),
            Some(r2engine::query::references::Unread::Refused(
                r2engine::native::NativeRefusal::Panicked { message, .. }
            )) if message.contains(&defect)
        ),
        "{:?}",
        index.coverage.unread
    );
    assert_eq!(index.coverage.indirect, None);
}

/// An address nothing maps names no function: `afb` and `pdf` answer the request's refusal. A
/// stated function whose body is not code is a record instead, each request answering it (D777).
#[test]
fn no_function_is_the_request_s_refusal_and_a_body_not_code_is_a_record() {
    use r2engine::Refusal;
    use r2engine::body::BodyError;
    use r2engine::native::NativeRefusal;
    let mut program = opened();
    let unmapped = 0x0dea_d000;
    let blocks = (program.function_blocks(unmapped).map(|_| ())).expect_err("no function");
    let unmapped = NativeRefusal::Body(BodyError::EntryUnmapped(unmapped));
    assert_eq!(blocks, Refusal::Function(unmapped));
    let listing = (program.function_listing(0x0dea_d000).map(|_| ())).expect_err("no function");
    assert_eq!(listing, blocks);
    // `0x06` encodes nothing in long mode: the body cannot be walked.
    program.source_mut().write(ONE, &[0x06]);
    let Err(refused) = program.function_blocks(ONE).expect("a record") else {
        panic!("a body that is not code was walked");
    };
    assert!(!refused.names_no_function(), "{refused}");
    let listed = program.function_listing(ONE).expect("a record");
    assert!(listed.lines.value.is_empty(), "{:?}", listed.lines.value);
    assert!(listed.refused.is_some());
}

/// `syscall` reads and writes registers its operands do not name, so `ao`'s lists for it are
/// unlisted on both sides; an ordinary `ret` names everything it touches (ROADMAP D834).
#[test]
fn an_instruction_with_unstated_operands_leaves_its_register_lists_unlisted() {
    // 0x1000 syscall; 0x1002 ret.
    let code: &'static [u8] = &[0x0f, 0x05, 0xc3];
    let mut program = OpenProgram::of(Literal::of_code(code, &[("f", BASE, 3)]));
    let listed = program.instructions(Listing {
        start: BASE,
        stop: Stop::After(2),
    });
    let unlisted: Vec<Vec<&str>> = (listed.expect("it lists").value.iter())
        .map(|one| {
            let semantics = one.semantics.as_ref().expect("it lifts");
            let registers = semantics
                .registers
                .as_ref()
                .expect("it states its registers");
            registers.unlisted().collect()
        })
        .collect();
    assert_eq!(unlisted, [vec!["reads", "writes"], vec![]]);
}
