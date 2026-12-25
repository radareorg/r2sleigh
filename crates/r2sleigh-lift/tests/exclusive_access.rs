//! ARM's exclusive-access pair, lifted to the operations it performs.

#![cfg(all(feature = "arm", feature = "sleigh-config"))]

use r2il::R2ILOp;

/// `ldrex r2, [r1, 0]` then `adds r2, 1` then `strex r3, r2, [r1, 0]`, which
/// is what an atomic increment compiles to on ARM.
const EXCLUSIVE_INCREMENT: &[u8] = &[
    0x51, 0xe8, 0x00, 0x2f, // ldrex r2, [r1, 0]
    0x01, 0x32, // adds r2, 1
    0x41, 0xe8, 0x00, 0x23, // strex r3, r2, [r1, 0]
];

#[test]
fn an_exclusive_pair_lifts_to_a_linked_load_and_a_conditional_store() {
    // Sleigh writes each half as a user operation with no semantics beside
    // the ordinary load or store it guards, and the store is skipped by a
    // branch inside the instruction. Left alone the branch became
    // `Unimplemented` and the whole function refused.
    let machine = r2sleigh_lift::embedded_machine("thumb").expect("thumb machine");
    let ops = |at: u64, len: usize| {
        let mut bytes = EXCLUSIVE_INCREMENT[at as usize..].to_vec();
        bytes.resize(16, 0);
        let block = machine
            .disasm
            .lift(&bytes, 0x1000 + at)
            .expect("the instruction lifts");
        assert_eq!(block.size as usize, len, "{:?}", block.ops);
        block.ops
    };

    let linked = ops(0, 4);
    assert!(
        linked
            .iter()
            .any(|op| matches!(op, R2ILOp::LoadLinked { .. })),
        "{linked:?}"
    );
    assert!(
        !linked
            .iter()
            .any(|op| matches!(op, R2ILOp::CallOther { .. } | R2ILOp::Load { .. })),
        "the marking and the load are one operation: {linked:?}"
    );

    let conditional = ops(6, 4);
    assert!(
        conditional
            .iter()
            .any(|op| matches!(op, R2ILOp::StoreConditional { .. })),
        "{conditional:?}"
    );
    assert!(
        !conditional
            .iter()
            .any(|op| matches!(op, R2ILOp::Unimplemented | R2ILOp::Store { .. })),
        "the store happens only where the monitor held: {conditional:?}"
    );
}

/// The lift of one AArch64 instruction word.
fn aarch64(word: u32) -> Vec<R2ILOp> {
    let disassembler = r2sleigh_lift::Disassembler::from_trusted_profile(
        r2sleigh_lift::TrustedSleighProfile::Aarch64Le,
    )
    .expect("trusted AArch64 specification");
    let mut bytes = word.to_le_bytes().to_vec();
    bytes.resize(16, 0);
    disassembler
        .lift_genuine_block(&bytes, 0x1000, 4)
        .expect("the instruction lifts")
        .block()
        .ops
        .clone()
}

/// Each AArch64 load-exclusive is one linked load of its access width at `[Xn]`, the monitor
/// mark folded in; a pair's second register is a plain load beside it.
#[test]
fn an_aarch64_load_exclusive_is_one_linked_load() {
    for (name, word, width, plain) in [
        ("ldxr w8, [x0]", 0x885f_7c08, 4, 0),
        ("ldaxr x0, [x8]", 0xc85f_fd00, 8, 0),
        ("ldxrb w0, [x8]", 0x085f_7d00, 1, 0),
        ("ldxp x0, x1, [x8]", 0xc87f_0500, 8, 1),
    ] {
        let ops = aarch64(word);
        let linked: Vec<_> = ops
            .iter()
            .filter_map(|op| match op {
                R2ILOp::LoadLinked { dst, addr, .. } => Some((dst.size, addr.space)),
                _ => None,
            })
            .collect();
        assert_eq!(
            linked,
            vec![(width, r2il::SpaceId::Register)],
            "{name}: {ops:?}"
        );
        let loads = ops
            .iter()
            .filter(|op| matches!(op, R2ILOp::Load { .. }))
            .count();
        assert_eq!(loads, plain, "{name}: {ops:?}");
        assert!(
            !ops.iter()
                .any(|op| matches!(op, R2ILOp::CallOther { .. } | R2ILOp::Unimplemented)),
            "{name}: {ops:?}"
        );
    }
}

/// AArch64 `clrex`, with or without its ignored immediate, is the one clear of the monitor.
#[test]
fn an_aarch64_clrex_clears_the_monitor() {
    for word in [0xd503_3f5f, 0xd503_305f] {
        assert_eq!(aarch64(word), vec![R2ILOp::ClearExclusive], "{word:#x}");
    }
}

/// Each AArch64 store-exclusive is one conditional store at `[Xn]`, a pair's second under its
/// success, and the status its negation: no branch, user operation or unconditional store.
#[test]
fn an_aarch64_store_exclusive_is_one_conditional_store() {
    for (name, word, width, guarded) in [
        ("stxr w10, w9, [x0]", 0x880a_7c09, 4, 0),
        ("stlxr w10, x9, [x8]", 0xc80a_fd09, 8, 0),
        ("stxrb w9, w1, [x8]", 0x0809_7d01, 1, 0),
        ("stxp w9, x0, x1, [x8]", 0xc829_0500, 8, 1),
    ] {
        let ops = aarch64(word);
        let conditional: Vec<_> = ops
            .iter()
            .filter_map(|op| match op {
                R2ILOp::StoreConditional {
                    result: Some(ok),
                    val,
                    addr,
                    ..
                } => Some((ok.clone(), val.size, addr.space)),
                _ => None,
            })
            .collect();
        let [(ok, size, space)] = conditional.as_slice() else {
            panic!("{name}: one conditional store with a result: {ops:?}");
        };
        assert_eq!(
            (*size, *space),
            (width, r2il::SpaceId::Register),
            "{name}: {ops:?}"
        );
        let under_success = ops
            .iter()
            .filter(|op| matches!(op, R2ILOp::StoreGuarded { guard, .. } if guard == ok))
            .count();
        assert_eq!(under_success, guarded, "{name}: {ops:?}");
        assert!(
            ops.iter()
                .any(|op| matches!(op, R2ILOp::BoolNot { src, .. } if src == ok)),
            "{name}: the status is the negated success: {ops:?}"
        );
        assert!(
            !ops.iter().any(|op| matches!(
                op,
                R2ILOp::Store { .. }
                    | R2ILOp::CallOther { .. }
                    | R2ILOp::CBranch { .. }
                    | R2ILOp::Unimplemented
            )),
            "{name}: {ops:?}"
        );
    }
}

/// An instruction's accesses in program order, each with its ordering (D842): the instruction's
/// acquire is every load's and its release every store's, a pair's halves share the monitor's.
fn ordered_accesses(word: u32) -> Vec<String> {
    spelled_accesses(&aarch64(word))
}

fn spelled_accesses(ops: &[R2ILOp]) -> Vec<String> {
    let access = |kind: &str, ordering: &r2il::AccessOrdering| match ordering {
        r2il::AccessOrdering::Plain => kind.to_string(),
        ordering => format!("{kind} {ordering:?}"),
    };
    ops.iter()
        .filter_map(|op| match op {
            R2ILOp::Load { ordering, .. } => Some(access("load", ordering)),
            R2ILOp::Store { ordering, .. } => Some(access("store", ordering)),
            R2ILOp::LoadGuarded { ordering, .. } => Some(access("guarded load", ordering)),
            R2ILOp::StoreGuarded { ordering, .. } => Some(access("guarded", ordering)),
            R2ILOp::LoadLinked { ordering, .. } => Some(format!("linked {ordering:?}")),
            R2ILOp::StoreConditional { ordering, .. } => Some(format!("conditional {ordering:?}")),
            R2ILOp::Fence { ordering } => Some(format!("fence {ordering:?}")),
            R2ILOp::Atomic(access) => Some(match &access.update {
                r2il::AtomicUpdate::Fetch { op, .. } => format!("{op:?} {:?}", access.ordering),
                r2il::AtomicUpdate::CompareExchange { .. } => format!("cas {:?}", access.ordering),
            }),
            R2ILOp::IndivisibleAccess => Some("indivisible".to_string()),
            R2ILOp::CallOther { .. } | R2ILOp::Unimplemented => Some("unmodelled".to_string()),
            _ => None,
        })
        .collect()
}

/// Each instruction with what [`ordered_accesses`] reads of its lift.
type Ordered = (&'static str, u32, &'static [&'static str]);

/// V5' for AArch64 (Arm ARM C3.2.6-C3.2.12): each access with its own ordering and no fence
/// beside it; only LDLAR's and STLLR's LORegion orderings stay unmodelled, a listed gap.
const ORDERED: [Ordered; 34] = [
    ("ldxr w8, [x0]", 0x885f_7c08, &["linked Relaxed"]),
    ("ldaxr x0, [x8]", 0xc85f_fd00, &["linked Acquire"]),
    ("ldaxr w0, [x8]", 0x885f_fd00, &["linked Acquire"]),
    ("ldaxrb w0, [x8]", 0x085f_fd00, &["linked Acquire"]),
    ("ldaxrh w0, [x8]", 0x485f_fd00, &["linked Acquire"]),
    // Both halves of a pair are the monitor's: the second load is never a plain one.
    (
        "ldxp x0, x1, [x8]",
        0xc87f_0500,
        &["linked Relaxed", "load Exclusive(Relaxed)"],
    ),
    (
        "ldaxp x0, x1, [x8]",
        0xc87f_8500,
        &["linked Acquire", "load Exclusive(Acquire)"],
    ),
    ("stxr w10, w9, [x0]", 0x880a_7c09, &["conditional Relaxed"]),
    ("stlxr w10, x9, [x8]", 0xc80a_fd09, &["conditional Release"]),
    ("stlxrb w9, w1, [x8]", 0x0809_fd01, &["conditional Release"]),
    ("stlxrh w9, w1, [x8]", 0x4809_fd01, &["conditional Release"]),
    (
        "stxp w9, x0, x1, [x8]",
        0xc829_0500,
        &["conditional Relaxed", "guarded Exclusive(Relaxed)"],
    ),
    (
        "stlxp w9, x0, x1, [x8]",
        0xc829_8500,
        &["conditional Release", "guarded Exclusive(Release)"],
    ),
    ("ldar x0, [x8]", 0xc8df_fd00, &["load Acquire"]),
    ("ldarb w0, [x8]", 0x08df_fd00, &["load Acquire"]),
    ("stlr x0, [x8]", 0xc89f_fd00, &["store Release"]),
    ("stlrh w0, [x8]", 0x489f_fd00, &["store Release"]),
    ("ldapr x0, [x8]", 0xf8bf_c100, &["load Acquire"]),
    ("ldapurb w0, [x8, #3]", 0x1940_3100, &["load Acquire"]),
    ("stlur w0, [x8, #-4]", 0x991f_c100, &["store Release"]),
    // A limited-ordering acquire orders only within its LORegion, so no ordering is stated.
    ("ldlar x0, [x8]", 0xc8df_7d00, &["unmodelled", "load"]),
    ("stllr w0, [x8]", 0x889f_7d00, &["store", "unmodelled"]),
    // An atomic read-modify-write takes its release before and its acquire after as its own.
    ("ldadd w1, w0, [x8]", 0xb821_0100, &["Add Relaxed"]),
    ("ldadda w1, w0, [x8]", 0xb8a1_0100, &["Add Acquire"]),
    ("ldaddl x1, x0, [x8]", 0xf861_0100, &["Add Release"]),
    ("ldaddal w1, w0, [x8]", 0xb8e1_0100, &["Add AcqRel"]),
    ("staddl w1, [x8]", 0xb861_011f, &["Add Release"]),
    ("swpal x1, x0, [x8]", 0xf8e1_8100, &["Swap AcqRel"]),
    ("ldsmaxal w1, w0, [x8]", 0xb8e1_4100, &["SignedMax AcqRel"]),
    ("cas x0, x1, [x8]", 0xc8a0_7d01, &["cas Relaxed"]),
    ("casa w0, w1, [x8]", 0x88e0_7d01, &["cas Acquire"]),
    ("casl w0, w1, [x8]", 0x88a0_fd01, &["cas Release"]),
    ("casalb w0, w1, [x8]", 0x08e0_fd01, &["cas AcqRel"]),
    // Two cells compared and written as one access have no typed statement: each access is ordered.
    (
        "caspal x0, x1, x2, x3, [x8]",
        0x4860_fd02,
        &[
            "indivisible",
            "load Acquire",
            "load Acquire",
            "guarded Release",
            "guarded Release",
        ],
    ),
];

#[test]
fn every_aarch64_acquire_and_release_is_stated_on_the_access_it_orders() {
    for (name, word, expected) in ORDERED {
        assert_eq!(ordered_accesses(word), expected, "{name}");
    }
}

/// What a lift reads of its halfwords in stream order: an A32 word low half first, a T32 pair's
/// first halfword first, each little-endian.
fn arm(machine: &str, encoding: &[u16]) -> Vec<String> {
    let machine = r2sleigh_lift::embedded_machine(machine).expect("arm machine");
    let mut bytes: Vec<u8> = encoding
        .iter()
        .flat_map(|half| half.to_le_bytes())
        .collect();
    bytes.resize(16, 0);
    let block = (machine.disasm.lift(&bytes, 0x1000)).expect("the instruction lifts");
    spelled_accesses(&block.ops)
}

/// One V5' row's instruction: the machine, its spelling, its encoding and what its lift reads.
type Listed = (
    &'static str,
    &'static str,
    &'static [u16],
    &'static [&'static str],
);

/// V5' for A32 and T32 (Arm ARM A8.8, F5.1): every listed instruction, each access it lifts stated
/// with its row's ordering and none `Plain`; T32's `ldrex*` and both `strex` carry Sleigh's monitor.
const LISTED: [Listed; 45] = [
    ("arm", "lda r1, [r0]", &[0x1c9f, 0xe190], &["load Acquire"]),
    ("arm", "ldab r1, [r0]", &[0x1c9f, 0xe1d0], &["load Acquire"]),
    ("arm", "ldah r1, [r0]", &[0x1c9f, 0xe1f0], &["load Acquire"]),
    (
        "arm",
        "ldaeq r1, [r0]",
        &[0x1c9f, 0x0190],
        &["guarded load Acquire"],
    ),
    (
        "arm",
        "ldaex r1, [r0]",
        &[0x1e9f, 0xe190],
        &["load Exclusive(Acquire)"],
    ),
    (
        "arm",
        "ldaexb r1, [r0]",
        &[0x1e9f, 0xe1d0],
        &["load Exclusive(Acquire)"],
    ),
    (
        "arm",
        "ldaexh r1, [r0]",
        &[0x1e9f, 0xe1f0],
        &["load Exclusive(Acquire)"],
    ),
    (
        "arm",
        "ldaexd r2, r3, [r0]",
        &[0x2e9f, 0xe1b0],
        &["load Exclusive(Acquire)"; 2],
    ),
    (
        "arm",
        "ldrex r2, [r1]",
        &[0x2f9f, 0xe191],
        &["load Exclusive(Relaxed)"],
    ),
    (
        "arm",
        "ldrexb r2, [r1]",
        &[0x2f9f, 0xe1d1],
        &["load Exclusive(Relaxed)"],
    ),
    (
        "arm",
        "ldrexh r2, [r1]",
        &[0x2f9f, 0xe1f1],
        &["load Exclusive(Relaxed)"],
    ),
    (
        "arm",
        "ldrexd r2, r3, [r1]",
        &[0x2f9f, 0xe1b1],
        &["load Exclusive(Relaxed)"; 2],
    ),
    ("arm", "stl r1, [r0]", &[0xfc91, 0xe180], &["store Release"]),
    (
        "arm",
        "stlb r1, [r0]",
        &[0xfc91, 0xe1c0],
        &["store Release"],
    ),
    (
        "arm",
        "stlh r1, [r0]",
        &[0xfc91, 0xe1e0],
        &["store Release"],
    ),
    (
        "arm",
        "stlex r2, r1, [r0]",
        &[0x2e91, 0xe180],
        &["store Exclusive(Release)"],
    ),
    (
        "arm",
        "stlexb r2, r1, [r0]",
        &[0x2e91, 0xe1c0],
        &["store Exclusive(Release)"],
    ),
    (
        "arm",
        "stlexh r2, r1, [r0]",
        &[0x2e91, 0xe1e0],
        &["store Exclusive(Release)"],
    ),
    (
        "arm",
        "stlexd r1, r2, r3, [r0]",
        &[0x1e92, 0xe1a0],
        &["store Exclusive(Release)"; 2],
    ),
    (
        "arm",
        "strex r2, r1, [r0]",
        &[0x2f91, 0xe180],
        &["conditional Relaxed"],
    ),
    (
        "arm",
        "strexb r2, r1, [r0]",
        &[0x2f91, 0xe1c0],
        &["unmodelled", "guarded Exclusive(Relaxed)"],
    ),
    (
        "arm",
        "strexh r2, r1, [r0]",
        &[0x2f91, 0xe1e0],
        &["unmodelled", "guarded Exclusive(Relaxed)"],
    ),
    (
        "arm",
        "strexd r1, r2, r3, [r0]",
        &[0x1f92, 0xe1a0],
        &["conditional Relaxed", "store Exclusive(Relaxed)"],
    ),
    (
        "arm",
        "swp r2, r1, [r0]",
        &[0x2091, 0xe100],
        &["load Exclusive(Relaxed)", "store Exclusive(Relaxed)"],
    ),
    (
        "arm",
        "swpb r2, r1, [r0]",
        &[0x2091, 0xe140],
        &["load Exclusive(Relaxed)", "store Exclusive(Relaxed)"],
    ),
    (
        "thumb",
        "lda r1, [r0]",
        &[0xe8d0, 0x1faf],
        &["load Acquire"],
    ),
    (
        "thumb",
        "ldab r1, [r0]",
        &[0xe8d0, 0x1f8f],
        &["load Acquire"],
    ),
    (
        "thumb",
        "ldah r1, [r0]",
        &[0xe8d0, 0x1f9f],
        &["load Acquire"],
    ),
    (
        "thumb",
        "ldaex r1, [r0]",
        &[0xe8d0, 0x1fef],
        &["load Exclusive(Acquire)"],
    ),
    (
        "thumb",
        "ldaexb r1, [r0]",
        &[0xe8d0, 0x1fcf],
        &["load Exclusive(Acquire)"],
    ),
    (
        "thumb",
        "ldaexh r1, [r0]",
        &[0xe8d0, 0x1fdf],
        &["load Exclusive(Acquire)"],
    ),
    (
        "thumb",
        "ldaexd r2, r3, [r0]",
        &[0xe8d0, 0x23ff],
        &["load Exclusive(Acquire)"; 2],
    ),
    (
        "thumb",
        "ldrex r1, [r0]",
        &[0xe850, 0x1f00],
        &["linked Relaxed"],
    ),
    (
        "thumb",
        "ldrexb r1, [r0]",
        &[0xe8d0, 0x1f4f],
        &["linked Relaxed"],
    ),
    (
        "thumb",
        "ldrexd r2, r3, [r0]",
        &[0xe8d0, 0x237f],
        &["linked Relaxed", "load Exclusive(Relaxed)"],
    ),
    (
        "thumb",
        "stl r1, [r0]",
        &[0xe8c0, 0x1faf],
        &["store Release"],
    ),
    (
        "thumb",
        "stlb r1, [r0]",
        &[0xe8c0, 0x1f8f],
        &["store Release"],
    ),
    (
        "thumb",
        "stlh r1, [r0]",
        &[0xe8c0, 0x1f9f],
        &["store Release"],
    ),
    (
        "thumb",
        "stlex r2, r1, [r0]",
        &[0xe8c0, 0x1fe2],
        &["store Exclusive(Release)"],
    ),
    (
        "thumb",
        "stlexd r4, r2, r3, [r0]",
        &[0xe8c0, 0x23f4],
        &["store Exclusive(Release)"; 2],
    ),
    (
        "thumb",
        "strex r2, r1, [r0]",
        &[0xe840, 0x1200],
        &["conditional Relaxed"],
    ),
    (
        "thumb",
        "strexb r2, r1, [r0]",
        &[0xe8c0, 0x1f42],
        &["unmodelled", "guarded Exclusive(Relaxed)"],
    ),
    (
        "thumb",
        "strexh r2, r1, [r0]",
        &[0xe8c0, 0x1f52],
        &["unmodelled", "guarded Exclusive(Relaxed)"],
    ),
    (
        "thumb",
        "strexd r4, r2, r3, [r0]",
        &[0xe8c0, 0x2374],
        &["conditional Relaxed", "store Exclusive(Relaxed)"],
    ),
    ("arm", "ldr r2, [r1]", &[0x2000, 0xe591], &["load"]),
];

#[test]
fn no_a32_or_t32_instruction_on_the_v5_list_lifts_a_plain_access() {
    for (machine, name, encoding, expected) in LISTED {
        assert_eq!(arm(machine, encoding), expected, "{machine} {name}");
    }
    let tested = |mnemonic: &str| {
        let spelled = |(_, name, ..): &&Listed| name.split(' ').next() == Some(mnemonic);
        LISTED.iter().filter(spelled).count()
    };
    for row in r2sleigh_lift::ordering::LISTED {
        for mnemonic in row.mnemonics {
            assert!(
                tested(mnemonic) > 0,
                "{mnemonic} is listed with no lift test"
            );
        }
    }
}

/// The text a listing prints of an access names its ordering, plain or not (D842).
#[test]
fn an_access_formatted_as_text_names_its_ordering() {
    let machine = r2sleigh_lift::embedded_machine("aarch64").expect("aarch64 machine");
    let text = |word: u32| {
        let mut bytes = word.to_le_bytes().to_vec();
        bytes.resize(16, 0);
        let block = machine.disasm.lift(&bytes, 0x1000).expect("lifts");
        let access = |op: &&R2ILOp| matches!(op, R2ILOp::Load { .. } | R2ILOp::Store { .. });
        let op = block.ops.iter().find(access).expect("an access");
        r2sleigh_lift::format_op(&machine.disasm, op)
    };
    let [ldar, stlr, ldr] = [0xc8df_fc01, 0xc89f_fc01, 0xf940_0001].map(text);
    assert!(ldar.ends_with(", ordering: Acquire }"), "{ldar}");
    assert!(stlr.ends_with(", ordering: Release }"), "{stlr}");
    assert!(
        ldr.starts_with("Load { dst: x1, space: Ram, addr: "),
        "{ldr}"
    );
    assert!(ldr.ends_with(", ordering: Plain }"), "{ldr}");
}
