//! An ARM program is read as its container states: per-function instruction
//! set, and the word order of its data.

use std::ops::Range;

use r2engine::discovery::Basis;
use r2engine::program::{
    Arch, Container, Endian, Entry, EntryKind, Format, Libc, Mapping, OpenProgram, Permissions,
    PlatformEvidence, Section, SectionRole, Segment, Source, Symbol, SymbolKind,
};
use r2engine::query::{AnnotationKind, Listing, Stop};

const ARM: u64 = 0x1000;
/// Stated only by the entry point, whose low bit is all that says Thumb.
const THUMB: u64 = 0x1008;
/// A pool after the Thumb code, which a `$a` mapping symbol states is ARM again.
const DATA: u64 = 0x100c;

const CODE: [u8; 0x14] = [
    // arm: ldr r0, [pc, #4], which reads the pool word; bx lr
    0x04, 0x00, 0x9f, 0xe5, 0x1e, 0xff, 0x2f, 0xe1, //
    // thumb: movs r0, #0; bx lr
    0x00, 0x20, 0x70, 0x47, //
    // data, which ARM decodes as `mov r0, #0` twice
    0x00, 0x00, 0xa0, 0xe3, 0x00, 0x00, 0xa0, 0xe3,
];

/// mvn r3, 0xf000; mov lr, pc; sub pc, r3, 0x3f; bx lr
///
/// ARM's pre-`blx` indirect call: the link register is loaded with the address
/// after the transfer, and `0xFFFF0FFF - 0x3F` is the kernel helper page.
const LINK_REGISTER_CALL: [u8; 16] = [
    0x0f, 0x3a, 0xe0, 0xe3, 0x0f, 0xe0, 0xa0, 0xe1, 0x3f, 0xf0, 0x43, 0xe2, 0x1e, 0xff, 0x2f, 0xe1,
];

struct Mixed {
    code: &'static [u8],
    container: Container,
}

impl Source for Mixed {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let offset = usize::try_from(vaddr.checked_sub(ARM)?).ok()?;
        let rest = self.code.get(offset..).filter(|rest| !rest.is_empty())?;
        Some(rest[..max.min(rest.len())].to_vec())
    }

    fn container(&self) -> &Container {
        &self.container
    }

    fn identity(&self) -> u64 {
        0
    }

    fn byte_revision(&self) -> u64 {
        0
    }

    fn written_since(&self, _revision: u64, _range: &Range<u64>) -> bool {
        false
    }
}

fn opened() -> OpenProgram<Mixed> {
    opened_as(Endian::Little, None)
}

/// ARM code, a Thumb function stated only by the entry point, and an ARM pool.
fn opened_as(endian: Endian, instructions: Option<Endian>) -> OpenProgram<Mixed> {
    let mut mixed = arm_only(&CODE, endian);
    mixed.container.arch.instructions = instructions;
    // `$a` at the ARM code too, which the Thumb function after it outranks.
    for vaddr in [ARM, DATA] {
        mixed.container.symbols.push(Symbol {
            name: "$a".into(),
            vaddr,
            size: 0,
            kind: SymbolKind::Mapping(Mapping::Arm),
            defined: true,
            thumb: false,
            ..Symbol::default()
        });
    }
    mixed.container.entries.push(Entry {
        vaddr: THUMB,
        kind: EntryKind::Main,
        thumb: true,
        ..Entry::default()
    });
    OpenProgram::of(mixed)
}

fn opened_over(code: &'static [u8], endian: Endian) -> OpenProgram<Mixed> {
    OpenProgram::of(arm_only(code, endian))
}

/// One ARM function spanning the whole of `code`.
fn arm_only(code: &'static [u8], endian: Endian) -> Mixed {
    Mixed {
        code,
        container: Container {
            format: Format::Elf,
            arch: Arch {
                name: "arm".to_owned(),
                bits: 32,
                endian,
                instructions: None,
            },
            segments: vec![Segment {
                vaddr: ARM,
                vsize: code.len() as u64,
                file_size: code.len() as u64,
                permissions: Permissions {
                    read: true,
                    write: false,
                    execute: true,
                },
                ..Segment::default()
            }],
            sections: vec![Section {
                name: ".text".to_owned(),
                vaddr: ARM,
                vsize: code.len() as u64,
                role: SectionRole::Code,
                loaded: true,
                ..Section::default()
            }],
            symbols: vec![Symbol {
                name: "arm".into(),
                vaddr: ARM,
                size: code.len() as u64,
                kind: SymbolKind::Function,
                defined: true,
                thumb: false,
                ..Symbol::default()
            }],
            ..Container::default()
        },
    }
}

fn widths(program: &mut OpenProgram<Mixed>, start: u64) -> Vec<usize> {
    program
        .listing(Listing {
            start,
            stop: Stop::After(2),
        })
        .expect("it lists")
        .value
        .iter()
        .map(|line| line.bytes.len())
        .collect()
}

#[test]
fn arm_and_thumb_functions_in_one_program_each_decode_as_stated() {
    let mut program = opened();
    assert_eq!(widths(&mut program, ARM), [4, 4], "ARM decoded as Thumb");
    assert_eq!(widths(&mut program, THUMB), [2, 2], "Thumb decoded as ARM");
    assert_eq!(
        widths(&mut program, DATA),
        [4, 4],
        "a mapping symbol after a Thumb function did not switch back to ARM"
    );
}

#[test]
fn a_thumb_mapping_symbol_switches_one_arm_function_to_thumb() {
    // No entry and no symbol says Thumb here; only the `$t` does.
    let mapping = |name: &str, vaddr, mapping| Symbol {
        name: name.into(),
        vaddr,
        size: 0,
        kind: SymbolKind::Mapping(mapping),
        defined: true,
        thumb: false,
        ..Symbol::default()
    };
    let mut mixed = arm_only(&CODE, Endian::Little);
    mixed.container.symbols.extend([
        mapping("$t", THUMB, Mapping::Thumb),
        mapping("$a", DATA, Mapping::Arm),
    ]);
    let mut program = OpenProgram::of(mixed);
    assert_eq!(widths(&mut program, ARM), [4, 4]);
    assert_eq!(widths(&mut program, THUMB), [2, 2]);
    assert_eq!(widths(&mut program, DATA), [4, 4]);
}

#[test]
fn a_pool_word_reads_in_the_container_s_order_not_the_decoder_s() {
    // BE8: little-endian instructions in a big-endian program.
    let holds = |endian, instructions| {
        let mut program = opened_as(endian, instructions);
        let answer = program
            .listing(Listing {
                start: ARM,
                stop: Stop::After(1),
            })
            .expect("it lists");
        answer.value[0]
            .annotations
            .iter()
            .find_map(|annotation| match annotation.kind {
                AnnotationKind::Holds { address, value, .. } => Some((address, value)),
                _ => None,
            })
    };
    assert_eq!(holds(Endian::Little, None), Some((DATA, 0xe3a0_0000)));
    let be8 = Some(Endian::Little);
    assert_eq!(holds(Endian::Big, be8), Some((DATA, 0x0000_a0e3)));
}

#[test]
fn a_be32_program_reads_its_instructions_in_its_data_order() {
    // BE32, no `EF_ARM_BE8`: `bx lr` most significant byte first (audit W26).
    let mut program = opened_over(&[0xe1, 0x2f, 0xff, 0x1e], Endian::Big);
    let listed = program
        .listing(Listing {
            start: ARM,
            stop: Stop::After(1),
        })
        .expect("it lists");
    let line = &listed.value[0];
    let text = line.syntax.as_ref().map(|syntax| syntax.text());
    assert_eq!(text.as_deref(), Some("bx lr"));
    assert_eq!(line.flow, Some(r2engine::Flow::Return));
}

#[test]
fn a_branch_that_leaves_a_return_address_is_a_call() {
    // Sleigh lifts `sub pc, r3, 0x3f` as a branch, because that is the opcode;
    // the link register the specification names holding `0x100c` is what says
    // control comes back, so the analysis certifies the transfer as a call.
    let mut program = opened_over(&LINK_REGISTER_CALL, Endian::Little);
    let prepared = program.prepared(ARM).expect("it is analysed");
    let calls = (prepared
        .artifact()
        .artifact()
        .certificates()
        .callsites
        .values())
    .map(|site| site.direct_target)
    .collect::<Vec<_>>();
    assert_eq!(calls, [Some(0xffff_0fc0)], "the helper call is missing");
    // No equivalence target grades ARM32, so its C is a refusal record (ROADMAP D32).
    let rendering = program.rendered(ARM).expect("a refusal is a record");
    let refused = rendering.refused().expect("ARM32 is rendered");
    assert_eq!(refused.kind(), "architecture", "{refused}");
    assert!(rendering.response.output.function().is_none());
    // Control comes back, so the `bx lr` after the transfer is this body's.
    let listed = program
        .function_listing(ARM)
        .expect("it lists")
        .lines
        .value
        .iter()
        .map(|line| line.address - ARM)
        .collect::<Vec<_>>();
    assert_eq!(listed, [0x0, 0x4, 0x8, 0xc]);
}

#[test]
fn the_low_tier_spells_the_machine_registers() {
    let mut program = opened_over(&LINK_REGISTER_CALL, Endian::Little);
    let lifted = program.lifted(ARM).expect("lifted");
    assert!(lifted.contains("Block 0x1000"), "{lifted}");
    // The link register is spelled, not offset-numbered, and the write to it
    // is what the call recovery reads.
    assert!(lifted.contains("lr"), "{lifted}");
    assert!(
        !lifted.contains("reg:0x58"),
        "unspelled register:\n{lifted}"
    );
}

/// `movw r0, thumb+1; bl atexit; bx lr`, a word nothing reads, `atexit: bx lr`,
/// and a Thumb `bx lr` whose word ARM cannot decode.
const HANDS_THUMB: [u8; 0x1c] = [
    0x15, 0x00, 0x01, 0xe3, 0x01, 0x00, 0x00, 0xeb, 0x1e, 0xff, 0x2f, 0xe1, //
    0x00, 0x00, 0x00, 0x00, //
    0x1e, 0xff, 0x2f, 0xe1, //
    0x70, 0x47, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
];

#[test]
fn a_thumb_pointer_handed_to_a_declared_handler_is_a_thumb_function() {
    // The pointer's low bit says Thumb, so the function is at the even
    // address and decodes as Thumb; the ARM decoder rejects its bytes.
    let mut mixed = arm_only(&HANDS_THUMB, Endian::Little);
    // `atexit` is glibc's import, through the stub the format declares at 0x1010: a row applies
    // to an import only (doc/adr-call-boundary.md, S8).
    mixed.container.platform = [PlatformEvidence::Interpreter(Libc::Glibc)].into();
    mixed.container.libraries = vec!["libc.so.6".to_owned()];
    mixed
        .container
        .import_stubs
        .push(r2engine::program::ImportStub {
            vaddr: ARM + 0x10,
            size: 4,
            symbol: "atexit".to_owned(),
        });
    let found = OpenProgram::of(mixed)
        .functions()
        .expect("discovery runs")
        .iter()
        .map(|one| (one.address, one.confidence.basis, one.thumb))
        .collect::<Vec<_>>();
    assert_eq!(
        found,
        [
            (ARM, Basis::Stated, false),
            (ARM + 0x10, Basis::Stated, false),
            (ARM + 0x14, Basis::Handed, true),
        ]
    );
}

/// The same call to a body the program defines and names `atexit`: no row applies to a body by its
/// name (AGENTS rule 6), so nothing is handed and the Thumb word is no function.
#[test]
fn a_body_named_as_a_library_function_hands_nothing() {
    let mut mixed = arm_only(&HANDS_THUMB, Endian::Little);
    mixed.container.platform = [PlatformEvidence::Interpreter(Libc::Glibc)].into();
    mixed.container.libraries = vec!["libc.so.6".to_owned()];
    mixed.container.symbols.push(Symbol {
        name: "atexit".into(),
        vaddr: ARM + 0x10,
        size: 4,
        kind: SymbolKind::Function,
        defined: true,
        thumb: false,
        ..Symbol::default()
    });
    let found = OpenProgram::of(mixed).functions().expect("discovery runs");
    let handed = found
        .iter()
        .filter(|one| one.confidence.basis == Basis::Handed);
    assert_eq!(handed.count(), 0, "{found:?}");
}

/// A Thumb switch whose case 0 alone calls 0x1014.
const SWITCH_CALLS: [u8; 0x1c] = [
    0x01, 0x28, // 1000 cmp r0, #1
    0x06, 0xd8, // 1002 bhi 0x1012
    0xdf, 0xe8, 0x00, 0xf0, // 1004 tbb [pc, r0]
    0x01, 0x04, // 1008 cases: 0x100a, 0x1010
    0x00, 0xf0, 0x03, 0xf8, // 100a bl 0x1014
    0x70, 0x47, // 100e bx lr
    0x01, 0x20, // 1010 movs r0, #1
    0x70, 0x47, // 1012 bx lr
    0x07, 0x20, // 1014 movs r0, #7
    0x70, 0x47, // 1016 bx lr
    0x00, 0x00, 0x00, 0x00, // 1018 padding
];

/// A callee only a dispatch arm reaches is asked whether it comes back in the set its call enters
/// it in, while the survey reads the tables: reading the survey's modes there was a cycle.
#[test]
fn a_call_in_a_dispatch_arm_is_discovered_on_a_machine_with_two_sets() {
    let found = thumb_entry(&SWITCH_CALLS, false).functions();
    let found = found.expect("discovery runs");
    let found = found.iter().map(|one| (one.address, one.thumb));
    assert_eq!(found.collect::<Vec<_>>(), [(ARM, true), (ARM + 0x14, true)]);
}

/// Thumb: `cmp r0, #0; it eq; moveq r0, #1; bx lr`.
const IT_BLOCK: [u8; 8] = [0x00, 0x28, 0x08, 0xbf, 0x01, 0x20, 0x70, 0x47];

/// The bytes of one function and nothing else, as the body walk reads them.
struct Walked(&'static [u8]);

impl r2engine::body::Bytes for Walked {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let offset = usize::try_from(vaddr.checked_sub(ARM)?).ok()?;
        let rest = self.0.get(offset..).filter(|rest| !rest.is_empty())?;
        Some(rest[..max.min(rest.len())].to_vec())
    }

    /// The function's bytes are one run of code.
    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        let end = ARM + self.0.len() as u64;
        (ARM..end)
            .contains(&vaddr)
            .then_some(r2engine::body::Region {
                start: ARM,
                end,
                file_end: end,
                execute: true,
                write: false,
            })
    }
}

impl r2engine::body::Program for Walked {
    fn is_entry(&self, _vaddr: u64) -> bool {
        false
    }
}

/// Sleigh's decode window, zero past the function's bytes.
fn window(at: u64) -> Vec<u8> {
    let mut fetch = IT_BLOCK[usize::try_from(at - ARM).expect("inside")..].to_vec();
    fetch.resize(16, 0);
    fetch
}

#[test]
fn an_instruction_an_it_predicates_is_listed_as_the_walk_decodes_it() {
    let thumb = r2sleigh_lift::embedded_machine("arm-thumb").expect("Thumb is compiled in");
    let guarded = ARM + 4;
    // The run the walk decodes: the entry afresh, each instruction after it continuing.
    let mut after = None;
    for at in [ARM, ARM + 2] {
        after = thumb
            .disasm
            .decode(&window(at), at, after.as_ref())
            .expect("each decodes")
            .continuation;
    }
    let continuing = thumb
        .disasm
        .decode(&window(guarded), guarded, after.as_ref())
        .expect("decodes");
    let fresh = thumb
        .disasm
        .decode(&window(guarded), guarded, None)
        .expect("decodes afresh");
    assert_ne!(
        continuing.syntax.text(),
        fresh.syntax.text(),
        "the `it` changed nothing, so this program proves nothing"
    );

    // The walk's lift of the guarded instruction is the continuing decode's.
    let body = r2engine::body::lift_body(
        ARM,
        &thumb.disasm,
        &Walked(&IT_BLOCK),
        &std::collections::BTreeMap::new(),
    )
    .expect("the body walks");
    let walked: Vec<_> = body
        .blocks
        .iter()
        .flat_map(|block| {
            block
                .lifted()
                .ops
                .iter()
                .enumerate()
                .filter_map(|(index, op)| {
                    (block.lifted().instruction_of(index) == Some(guarded)).then_some(op.clone())
                })
        })
        .collect();
    let lifted = continuing.lifted.as_ref().expect("it lifts");
    assert_eq!(walked, lifted.ops);

    // pd and pdf spell it as that decode does, not as a decoder starting at it.
    let mut mixed = arm_only(&IT_BLOCK, Endian::Little);
    mixed.container.symbols[0].thumb = true;
    let mut program = OpenProgram::of(mixed);
    let spelled = |lines: &[r2engine::query::Line]| {
        lines
            .iter()
            .find(|line| line.address == guarded)
            .and_then(|line| line.syntax.as_ref())
            .map(r2sleigh_lift::Syntax::text)
    };
    let pd = program
        .listing(Listing {
            start: ARM,
            stop: Stop::After(4),
        })
        .expect("it lists");
    assert_eq!(spelled(&pd.value), Some(continuing.syntax.text()), "pd");
    let pdf = program.function_listing(ARM).expect("it lists").lines;
    assert_eq!(spelled(&pdf.value), Some(continuing.syntax.text()), "pdf");
}

/// `it eq` commits the next instruction's condition, so the walk's lift of the body is no block
/// lift of its bytes: its capture is decoded again on the database thread, and counted (D716).
#[test]
fn a_capture_of_a_walk_an_it_committed_context_in_is_decoded_again() {
    let mut program = thumb_over(&IT_BLOCK);
    program.prepared(ARM).expect("it is analysed");
    let stats = program.analysis_stats();
    assert!(stats.relifted > 0, "{stats:?}");
    assert_eq!(stats.defects, 0);
}

/// One Thumb function spanning the whole of `code`.
fn thumb_over(code: &'static [u8]) -> OpenProgram<Mixed> {
    let mut mixed = arm_only(code, Endian::Little);
    mixed.container.symbols[0].thumb = true;
    OpenProgram::of(mixed)
}

/// What `pd` lists from the start of the program.
fn listed(program: &mut OpenProgram<Mixed>, count: usize) -> Vec<r2engine::query::Line> {
    program
        .listing(Listing {
            start: ARM,
            stop: Stop::After(count),
        })
        .expect("it lists")
        .value
}

/// Each line's offset, width and spelling.
fn shapes(lines: &[r2engine::query::Line]) -> Vec<(u64, usize, Option<String>)> {
    lines
        .iter()
        .map(|line| {
            let spelled = line.syntax.as_ref().map(r2sleigh_lift::Syntax::text);
            (line.address - ARM, line.bytes.len(), spelled)
        })
        .collect()
}

/// Thumb single-lane `vld2.8 {d0[0],d1[0]},[r0]`, which ARMneon.sinc leaves `unimpl`, then `bx lr`.
const UNBUILT: [u8; 6] = [0xa0, 0xf9, 0x0f, 0x01, 0x70, 0x47];

#[test]
fn an_instruction_sleigh_spells_but_cannot_build_is_listed_whole() {
    let lines = shapes(&listed(&mut thumb_over(&UNBUILT), 2));
    let spelled = lines[0].2.as_deref().unwrap_or_default();
    assert!(spelled.starts_with("vld2.8 "), "{lines:?}");
    assert_eq!(
        lines
            .iter()
            .map(|line| (line.0, line.1))
            .collect::<Vec<_>>(),
        [(0, 4), (4, 2)],
        "{lines:?}"
    );
    assert_eq!(lines[1].2.as_deref(), Some("bx lr"), "{lines:?}");
}

/// Thumb `cmp r0, #0; it eq; ldreq r0, [pc, #4]; bx lr`, a word, and the pool word the load reads.
const PREDICATED_POOL: [u8; 16] = [
    0x00, 0x28, 0x08, 0xbf, 0x01, 0x48, 0x70, 0x47, //
    0x00, 0x00, 0x00, 0x00, 0x78, 0x56, 0x34, 0x12,
];

#[test]
fn a_pool_load_an_it_predicates_still_reads_its_pool_word() {
    let lines = listed(&mut thumb_over(&PREDICATED_POOL), 4);
    let spelled = shapes(&lines)[2].2.clone().unwrap_or_default();
    assert!(
        spelled.starts_with("ldreq"),
        "the `it` changed nothing, so this program proves nothing: {spelled}"
    );
    let pool = ARM + 0xc;
    let kinds: Vec<_> = lines[2]
        .annotations
        .iter()
        .map(|one| one.kind.clone())
        .collect();
    let reads = AnnotationKind::Reads {
        address: pool,
        width: 4,
    };
    let holds = AnnotationKind::Holds {
        address: pool,
        width: 4,
        value: 0x1234_5678,
    };
    assert!(kinds.contains(&reads), "{spelled}: {kinds:?}");
    assert!(kinds.contains(&holds), "{spelled}: {kinds:?}");
}

/// A Thumb function at the start of `code`, stated by the entry alone, and `$t` there where `mapped`.
fn thumb_entry(code: &'static [u8], mapped: bool) -> OpenProgram<Mixed> {
    let mut mixed = arm_only(code, Endian::Little);
    mixed.container.symbols.clear();
    mixed.container.entries.push(Entry {
        vaddr: ARM,
        kind: EntryKind::Main,
        thumb: true,
        ..Entry::default()
    });
    if mapped {
        mixed.container.symbols.push(Symbol {
            name: "$t".into(),
            vaddr: ARM,
            kind: SymbolKind::Mapping(Mapping::Thumb),
            defined: true,
            ..Symbol::default()
        });
    }
    OpenProgram::of(mixed)
}

/// Each line `pd` lists from `start`: its width and spelling.
fn listed_at(program: &mut OpenProgram<Mixed>, start: u64, count: usize) -> Vec<(usize, String)> {
    let listing = Listing {
        start,
        stop: Stop::After(count),
    };
    let lines = program.listing(listing).expect("it lists").value;
    lines
        .iter()
        .map(|line| {
            let spelled = line.syntax.as_ref().map(r2sleigh_lift::Syntax::text);
            (line.bytes.len(), spelled.unwrap_or_default())
        })
        .collect()
}

/// Thumb `blx 0x1008; bx lr; nop`, the ARM `mov r0, 1; bx lr` it calls, then Thumb no body reaches.
const BLX_FORWARD: [u8; 0x18] = [
    0x00, 0xf0, 0x02, 0xe8, 0x70, 0x47, 0x00, 0xbf, //
    0x01, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1, //
    0x00, 0x20, 0x70, 0x47, 0x00, 0x20, 0x70, 0x47,
];

#[test]
fn a_blx_target_is_arm_only_as_far_as_its_body_reaches() {
    let mut program = thumb_entry(&BLX_FORWARD, true);
    let callee = listed_at(&mut program, ARM + 8, 2);
    assert_eq!(callee[0], (4, "mov r0, 0x1".to_owned()), "{callee:?}");
    // `$t` states the code below; the ARM body ends at 0x1010 and says nothing past it.
    let past = listed_at(&mut program, ARM + 0x10, 2);
    assert_eq!(past[0], (2, "movs r0, 0x0".to_owned()), "{past:?}");
    // Stripped of `$t`, bytes no body holds read the code just before them: here the ARM body.
    let mut stripped = thumb_entry(&BLX_FORWARD, false);
    let past = listed_at(&mut stripped, ARM + 0x10, 1);
    assert_eq!(past[0].0, 4, "{past:?}");
}

/// Thumb `movs r0..r3, 0`, then `blx 0x1004` back into its own body, as audit W3's patched libarm.so has it.
const BLX_INTO_ITSELF: [u8; 0x10] = [
    0x00, 0x20, 0x00, 0x21, 0x00, 0x22, 0x00, 0x23, //
    0xff, 0xf7, 0xfc, 0xef, 0x70, 0x47, 0x00, 0xbf,
];

#[test]
fn a_function_the_container_states_keeps_its_set_where_a_derived_body_overlaps_it() {
    let mut program = thumb_entry(&BLX_INTO_ITSELF, false);
    // The function the `blx` derives is ARM at its own entry ...
    let derived = listed_at(&mut program, ARM + 4, 1);
    assert_eq!(derived[0].0, 4, "{derived:?}");
    // ... but the bytes the stated Thumb body holds stay Thumb.
    let held = listed_at(&mut program, ARM + 6, 3);
    let widths: Vec<_> = held.iter().map(|line| line.0).collect();
    assert_eq!(widths, [2, 4, 2], "{held:?}");
    assert!(held[1].1.starts_with("blx"), "{held:?}");
}

/// Thumb `cmp r0, #0; itt eq; ldreq r0, [r1]; moveq r0, #1; bx lr`, and the lines after its `cmp`
/// as the run's own context spells them.
const ITT_BLOCK: [u8; 10] = [0x00, 0x28, 0x04, 0xbf, 0x08, 0x68, 0x01, 0x20, 0x70, 0x47];
const ITT_LINES: [&str; 4] = ["itt eq", "ldreq r0, [r1]", "moveq r0, 0x1", "bx lr"];
/// Thumb `cmp r0, #0; ite eq; moveq r0, #1; movne r0, #0; bx lr`, and its lines after the `cmp`.
const ITE_BLOCK: [u8; 10] = [0x00, 0x28, 0x0c, 0xbf, 0x01, 0x20, 0x00, 0x20, 0x70, 0x47];
const ITE_LINES: [&str; 4] = ["ite eq", "moveq r0, 0x1", "movne r0, 0x0", "bx lr"];

fn spelled_after_cmp(lines: &[r2engine::query::Line]) -> Vec<String> {
    let text = |line: &r2engine::query::Line| line.syntax.as_ref().map(|syntax| syntax.text());
    lines
        .iter()
        .skip(1)
        .map(|line| text(line).unwrap_or_default())
        .collect()
}

/// The operations each of the two lines after the `it` of `code` lifts to, in `program`.
fn predicated_ops(program: &mut OpenProgram<Mixed>, start: u64, count: usize) -> Vec<usize> {
    let lifted = program.instructions(Listing {
        start,
        stop: Stop::After(count),
    });
    let lifted = lifted.expect("it lifts").value;
    let ops = |one: &r2engine::query::Instruction| {
        one.semantics.as_ref().expect("lifted").operations.len()
    };
    lifted[lifted.len() - 2..].iter().map(ops).collect()
}

/// An IT block's conditions are the decoder context its `it` leaves: every listing reads each
/// line under its own, and each predicated instruction lifts conditionally (B2).
#[test]
fn every_listing_of_an_it_block_reads_each_line_under_its_condition() {
    for (code, lines) in [(&ITT_BLOCK, ITT_LINES), (&ITE_BLOCK, ITE_LINES)] {
        let mut program = thumb_over(code);
        let listed = program.listing(Listing {
            start: ARM,
            stop: Stop::After(5),
        });
        assert_eq!(
            spelled_after_cmp(&listed.expect("it lists").value),
            lines,
            "pd"
        );
        let walked = program.function_listing(ARM).expect("it lists");
        assert_eq!(spelled_after_cmp(&walked.lines.value), lines, "pdf");
        // Each predicated instruction branches over its effect where it is listed in its run;
        // a listing starting at it has no `it` before it, and lifts it unconditionally.
        let predicated = predicated_ops(&mut program, ARM, 4);
        let alone = predicated_ops(&mut thumb_over(code), ARM + 4, 2);
        assert!(
            predicated
                .iter()
                .zip(&alone)
                .all(|(run, alone)| run > alone),
            "{lines:?}: {predicated:?} in the run, {alone:?} alone"
        );
    }
}
