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

/// What the lift of the last instruction of `code` reads, decoded as one run from `0x1000` so an
/// IT block's state reaches it; a refused lift's run of `unmodelled` is spelled once.
fn arm(machine: &str, code: &str) -> Vec<String> {
    let profile = match machine {
        "arm" => r2sleigh_lift::TrustedSleighProfile::ArmCortexLe,
        _ => r2sleigh_lift::TrustedSleighProfile::ArmThumbLe,
    };
    let disasm = r2sleigh_lift::Disassembler::shared_trusted_profile(profile).expect("arm");
    let code = (0..code.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&code[at..at + 2], 16).expect("hex"))
        .collect::<Vec<_>>();
    let (base, mut at, mut after, mut last) = (0x1000, 0x1000, None, Vec::new());
    while at < base + code.len() as u64 {
        let mut window = code[usize::try_from(at - base).expect("inside")..].to_vec();
        window.resize(16, 0);
        let one = disasm.decode(&window, at, after.as_ref()).expect("decodes");
        at += one.syntax.size as u64;
        after = one.continuation;
        last = spelled_accesses(&one.lifted.expect("lifts").ops);
    }
    last.dedup_by(|a, b| a == b && a == "unmodelled");
    last
}

/// One instruction's row: the machine, its spelling, its bytes in stream order and what its lift reads.
type Listed = (
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
);

/// V5' for A32 and T32 as the vendored Sleigh states it (D842, `vendor/README.md`): none `Plain` but
/// `ldr` and `str`; a predicated exclusive or `swp` refuses, having no guarded form to state it.
const LISTED: [Listed; 100] = [
    ("arm", "lda r1, [r0]", "9f1c90e1", &["load Acquire"]),
    ("arm", "ldab r1, [r0]", "9f1cd0e1", &["load Acquire"]),
    ("arm", "ldah r1, [r0]", "9f1cf0e1", &["load Acquire"]),
    ("arm", "ldaex r1, [r0]", "9f1e90e1", &["linked Acquire"]),
    ("arm", "ldaexb r1, [r0]", "9f1ed0e1", &["linked Acquire"]),
    ("arm", "ldaexh r1, [r0]", "9f1ef0e1", &["linked Acquire"]),
    (
        "arm",
        "ldaexd r2, r3, [r0]",
        "9f2eb0e1",
        &["linked Acquire", "load Exclusive(Acquire)"],
    ),
    ("arm", "ldrex r2, [r1]", "9f2f91e1", &["linked Relaxed"]),
    ("arm", "ldrexb r2, [r1]", "9f2fd1e1", &["linked Relaxed"]),
    ("arm", "ldrexh r2, [r1]", "9f2ff1e1", &["linked Relaxed"]),
    (
        "arm",
        "ldrexd r2, r3, [r1]",
        "9f2fb1e1",
        &["linked Relaxed", "load Exclusive(Relaxed)"],
    ),
    ("arm", "stl r1, [r0]", "91fc80e1", &["store Release"]),
    ("arm", "stlb r1, [r0]", "91fcc0e1", &["store Release"]),
    ("arm", "stlh r1, [r0]", "91fce0e1", &["store Release"]),
    (
        "arm",
        "stlex r2, r1, [r0]",
        "912e80e1",
        &["conditional Release"],
    ),
    (
        "arm",
        "stlexb r2, r1, [r0]",
        "912ec0e1",
        &["conditional Release"],
    ),
    (
        "arm",
        "stlexh r2, r1, [r0]",
        "912ee0e1",
        &["conditional Release"],
    ),
    (
        "arm",
        "stlexd r1, r2, r3, [r0]",
        "921ea0e1",
        &["conditional Release", "guarded Exclusive(Release)"],
    ),
    (
        "arm",
        "strex r2, r1, [r0]",
        "912f80e1",
        &["conditional Relaxed"],
    ),
    (
        "arm",
        "strexb r2, r1, [r0]",
        "912fc0e1",
        &["conditional Relaxed"],
    ),
    (
        "arm",
        "strexh r2, r1, [r0]",
        "912fe0e1",
        &["conditional Relaxed"],
    ),
    (
        "arm",
        "strexd r1, r2, r3, [r0]",
        "921fa0e1",
        &["conditional Relaxed", "guarded Exclusive(Relaxed)"],
    ),
    ("arm", "ldr r2, [r1]", "002091e5", &["load"]),
    ("arm", "str r2, [r1]", "002081e5", &["store"]),
    (
        "arm",
        "ldaeq r1, [r0]",
        "9f1c9001",
        &["guarded load Acquire"],
    ),
    (
        "arm",
        "ldabeq r1, [r0]",
        "9f1cd001",
        &["guarded load Acquire"],
    ),
    (
        "arm",
        "ldaheq r1, [r0]",
        "9f1cf001",
        &["guarded load Acquire"],
    ),
    ("arm", "ldaexeq r1, [r0]", "9f1e9001", &["unmodelled"]),
    ("arm", "ldaexbeq r1, [r0]", "9f1ed001", &["unmodelled"]),
    ("arm", "ldaexheq r1, [r0]", "9f1ef001", &["unmodelled"]),
    ("arm", "ldaexdeq r2, r3, [r0]", "9f2eb001", &["unmodelled"]),
    ("arm", "ldrexeq r2, [r1]", "9f2f9101", &["unmodelled"]),
    ("arm", "ldrexbeq r2, [r1]", "9f2fd101", &["unmodelled"]),
    ("arm", "ldrexheq r2, [r1]", "9f2ff101", &["unmodelled"]),
    ("arm", "ldrexdeq r2, r3, [r1]", "9f2fb101", &["unmodelled"]),
    ("arm", "stleq r1, [r0]", "91fc8001", &["guarded Release"]),
    ("arm", "stlbeq r1, [r0]", "91fcc001", &["guarded Release"]),
    ("arm", "stlheq r1, [r0]", "91fce001", &["guarded Release"]),
    ("arm", "stlexeq r2, r1, [r0]", "912e8001", &["unmodelled"]),
    ("arm", "stlexbeq r2, r1, [r0]", "912ec001", &["unmodelled"]),
    ("arm", "stlexheq r2, r1, [r0]", "912ee001", &["unmodelled"]),
    (
        "arm",
        "stlexdeq r1, r2, r3, [r0]",
        "921ea001",
        &["unmodelled"],
    ),
    ("arm", "strexeq r2, r1, [r0]", "912f8001", &["unmodelled"]),
    ("arm", "strexbeq r2, r1, [r0]", "912fc001", &["unmodelled"]),
    ("arm", "strexheq r2, r1, [r0]", "912fe001", &["unmodelled"]),
    (
        "arm",
        "strexdeq r1, r2, r3, [r0]",
        "921fa001",
        &["unmodelled"],
    ),
    ("arm", "ldreq r2, [r1]", "00209105", &["guarded load"]),
    ("arm", "streq r2, [r1]", "00208105", &["guarded"]),
    ("arm", "swp r2, r1, [r0]", "912000e1", &["Swap Relaxed"]),
    ("arm", "swpb r2, r1, [r0]", "912040e1", &["Swap Relaxed"]),
    ("arm", "swpeq r2, r1, [r0]", "91200001", &["unmodelled"]),
    ("arm", "swpbeq r2, r1, [r0]", "91204001", &["unmodelled"]),
    ("thumb", "lda r1, [r0]", "d0e8af1f", &["load Acquire"]),
    ("thumb", "ldab r1, [r0]", "d0e88f1f", &["load Acquire"]),
    ("thumb", "ldah r1, [r0]", "d0e89f1f", &["load Acquire"]),
    ("thumb", "ldaex r1, [r0]", "d0e8ef1f", &["linked Acquire"]),
    ("thumb", "ldaexb r1, [r0]", "d0e8cf1f", &["linked Acquire"]),
    ("thumb", "ldaexh r1, [r0]", "d0e8df1f", &["linked Acquire"]),
    (
        "thumb",
        "ldaexd r2, r3, [r0]",
        "d0e8ff23",
        &["linked Acquire", "load Exclusive(Acquire)"],
    ),
    ("thumb", "ldrex r2, [r1]", "51e8002f", &["linked Relaxed"]),
    ("thumb", "ldrexb r2, [r1]", "d1e84f2f", &["linked Relaxed"]),
    ("thumb", "ldrexh r2, [r1]", "d1e85f2f", &["linked Relaxed"]),
    (
        "thumb",
        "ldrexd r2, r3, [r1]",
        "d1e87f23",
        &["linked Relaxed", "load Exclusive(Relaxed)"],
    ),
    ("thumb", "stl r1, [r0]", "c0e8af1f", &["store Release"]),
    ("thumb", "stlb r1, [r0]", "c0e88f1f", &["store Release"]),
    ("thumb", "stlh r1, [r0]", "c0e89f1f", &["store Release"]),
    (
        "thumb",
        "stlex r2, r1, [r0]",
        "c0e8e21f",
        &["conditional Release"],
    ),
    (
        "thumb",
        "stlexb r2, r1, [r0]",
        "c0e8c21f",
        &["conditional Release"],
    ),
    (
        "thumb",
        "stlexh r2, r1, [r0]",
        "c0e8d21f",
        &["conditional Release"],
    ),
    (
        "thumb",
        "stlexd r4, r2, r3, [r0]",
        "c0e8f423",
        &["conditional Release", "guarded Exclusive(Release)"],
    ),
    (
        "thumb",
        "strex r2, r1, [r0]",
        "40e80012",
        &["conditional Relaxed"],
    ),
    (
        "thumb",
        "strexb r2, r1, [r0]",
        "c0e8421f",
        &["conditional Relaxed"],
    ),
    (
        "thumb",
        "strexh r2, r1, [r0]",
        "c0e8521f",
        &["conditional Relaxed"],
    ),
    (
        "thumb",
        "strexd r4, r2, r3, [r0]",
        "c0e87423",
        &["conditional Relaxed", "guarded Exclusive(Relaxed)"],
    ),
    ("thumb", "ldr r2, [r1]", "0a68", &["load"]),
    ("thumb", "str r2, [r1]", "0a60", &["store"]),
    (
        "thumb",
        "cmp r0, #0; it eq; ldaeq r1, [r0]",
        "002808bfd0e8af1f",
        &["guarded load Acquire"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; ldabeq r1, [r0]",
        "002808bfd0e88f1f",
        &["guarded load Acquire"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; ldaheq r1, [r0]",
        "002808bfd0e89f1f",
        &["guarded load Acquire"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; ldaexeq r1, [r0]",
        "002808bfd0e8ef1f",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; ldaexbeq r1, [r0]",
        "002808bfd0e8cf1f",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; ldaexheq r1, [r0]",
        "002808bfd0e8df1f",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; ldaexdeq r2, r3, [r0]",
        "002808bfd0e8ff23",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; ldrexeq r2, [r1]",
        "002808bf51e8002f",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; ldrexbeq r2, [r1]",
        "002808bfd1e84f2f",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; ldrexheq r2, [r1]",
        "002808bfd1e85f2f",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; ldrexdeq r2, r3, [r1]",
        "002808bfd1e87f23",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; stleq r1, [r0]",
        "002808bfc0e8af1f",
        &["guarded Release"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; stlbeq r1, [r0]",
        "002808bfc0e88f1f",
        &["guarded Release"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; stlheq r1, [r0]",
        "002808bfc0e89f1f",
        &["guarded Release"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; stlexeq r2, r1, [r0]",
        "002808bfc0e8e21f",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; stlexbeq r2, r1, [r0]",
        "002808bfc0e8c21f",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; stlexheq r2, r1, [r0]",
        "002808bfc0e8d21f",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; stlexdeq r4, r2, r3, [r0]",
        "002808bfc0e8f423",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; strexeq r2, r1, [r0]",
        "002808bf40e80012",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; strexbeq r2, r1, [r0]",
        "002808bfc0e8421f",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; strexheq r2, r1, [r0]",
        "002808bfc0e8521f",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; strexdeq r4, r2, r3, [r0]",
        "002808bfc0e87423",
        &["unmodelled"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; ldreq r2, [r1]",
        "002808bf0a68",
        &["guarded load"],
    ),
    (
        "thumb",
        "cmp r0, #0; it eq; streq r2, [r1]",
        "002808bf0a60",
        &["guarded"],
    ),
];

#[test]
fn every_a32_and_t32_synchronising_access_is_stated_by_its_sleigh() {
    for (machine, name, code, expected) in LISTED {
        assert_eq!(arm(machine, code), expected, "{machine} {name}");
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

/// What A32 instructions leave, run in order through eval from `registers`, `[r0]` holding
/// `0x1111_1111_2222_2222` little-endian; each word of the cell and each register asked for.
fn a32_run(words: &[u32], registers: &[(&str, u128)], read: &[&str]) -> (u128, u128, Vec<u128>) {
    a32_run_on("arm", words, registers, read)
}

/// [`a32_run`] on `name`, `arm` or `arm-be`, whose code and data are both of its byte order.
fn a32_run_on(
    name: &str,
    words: &[u32],
    registers: &[(&str, u128)],
    read: &[&str],
) -> (u128, u128, Vec<u128>) {
    use r2il::Endianness;
    use r2il::eval::{Flow, State, step};
    const CELL: u64 = 0x5000;
    let big = name == "arm-be";
    let machine = r2sleigh_lift::embedded_machine(name).expect(name);
    let disasm = &machine.disasm;
    let register = |name: &str| {
        let found = (disasm.arch_spec().registers.iter())
            .find(|register| register.name.eq_ignore_ascii_case(name))
            .unwrap_or_else(|| panic!("ARM declares {name}"));
        (found.offset, found.size)
    };
    let cell = 0x1111_1111_2222_2222u64;
    let (held, order) = match big {
        true => (cell.to_be_bytes(), Endianness::Big),
        false => (cell.to_le_bytes(), Endianness::Little),
    };
    let memory = move |address: u64| {
        held.get(usize::try_from(address.checked_sub(CELL)?).ok()?)
            .copied()
    };
    let mut state = State::new(order, memory, 1 << 12).expect("state");
    for (name, value) in registers.iter().chain(&[("r0", u128::from(CELL))]) {
        let (offset, size) = register(name);
        state.set_register(offset, size, *value).expect(name);
    }
    for (at, word) in words.iter().enumerate() {
        let word_bytes = if big {
            word.to_be_bytes()
        } else {
            word.to_le_bytes()
        };
        let mut bytes = word_bytes.to_vec();
        bytes.resize(16, 0);
        let block = disasm.lift(&bytes, 0x1000 + 4 * at as u64).expect("lifts");
        for op in &block.ops {
            assert_eq!(step(op, &mut state), Flow::Next, "{word:#x}: {op:?}");
        }
    }
    let low = state.load(CELL, 4).expect("low word");
    let high = state.load(CELL + 4, 4).expect("high word");
    let read = read.iter().map(|name| {
        let (offset, size) = register(name);
        state.register(offset, size).expect(name)
    });
    (low, high, read.collect())
}

/// A32's exclusives and `swp` run as the Arm ARM states (F5.1.61, F5.1.219, F5.1.221, A8.8.214,
/// A8.8.229): a store only under the monitor, status 0 there and 1 elsewhere, R[t] at the address.
#[test]
fn eval_runs_an_a32_exclusive_and_swap_as_the_arm_arm_states() {
    let [stlex, ldaex, ldaexd, stlexd, strexd, swp] = [
        0xe180_2e91,
        0xe190_3e9f,
        0xe1b0_4e9f,
        0xe1a0_2e96,
        0xe1a0_1f92,
        0xe100_2091,
    ];
    let alone = a32_run(&[stlex], &[("r1", 7), ("r2", 9)], &["r2"]);
    assert_eq!(alone, (0x2222_2222, 0x1111_1111, vec![1]));
    let paired = a32_run(&[ldaex, stlex], &[("r1", 7)], &["r2", "r3"]);
    assert_eq!(paired, (7, 0x1111_1111, vec![0, 0x2222_2222]));
    let pair = a32_run(
        &[ldaexd, stlexd],
        &[("r6", 6), ("r7", 7)],
        &["r2", "r4", "r5"],
    );
    assert_eq!(pair, (6, 7, vec![0, 0x2222_2222, 0x1111_1111]));
    let failed = a32_run(&[strexd], &[("r2", 2), ("r3", 3)], &["r1"]);
    assert_eq!(failed, (0x2222_2222, 0x1111_1111, vec![1]));
    let swapped = a32_run(&[swp], &[("r1", 7)], &["r2"]);
    assert_eq!(swapped, (7, 0x1111_1111, vec![0x2222_2222]));
}

/// Under big-endian data too, `ldaexd` and `stlexd` hold R[t] at the address and R[t2] four bytes
/// up (F5.1.61, F5.1.221).
#[test]
fn eval_runs_a_big_endian_exclusive_pair_with_its_first_register_at_the_address() {
    let [ldaexd, stlexd] = [0xe1b0_4e9f, 0xe1a0_2e96];
    let registers = [("r6", 6), ("r7", 7)];
    let pair = a32_run_on("arm-be", &[ldaexd, stlexd], &registers, &["r2", "r4", "r5"]);
    assert_eq!(pair, (6, 7, vec![0, 0x1111_1111, 0x2222_2222]));
}
