//! A synchronising access is an ordering action: it never anchors a memory round trip, and what
//! it orders is a gap beside the value it reads or writes (ROADMAP D842, ruling R1).

use crate::common;

use common::{BASE, Literal};
use r2engine::program::OpenProgram;

fn rendered(literal: Literal) -> String {
    OpenProgram::of(literal)
        .rendered(BASE)
        .expect("it renders")
        .response
        .output
        .into_text()
}

/// `void ack(void) { atomic_store(&status, atomic_load(&status)); }` on x86-64: a `mov` reads
/// `status`, an `xchg` writes it back, sequentially consistent; `status` is at 0x1020.
const ACK: [u8; 0x28] = {
    let code = [
        0x48, 0x8b, 0x05, 0x19, 0x00, 0x00, 0x00, // 1000 mov rax, [rip + 0x19]: status
        0x48, 0x87, 0x05, 0x12, 0x00, 0x00, 0x00, // 1007 xchg [rip + 0x12], rax: status
        0xc3, // 100e ret
    ];
    let mut bytes = [0xcc; 0x28];
    let mut at = 0;
    while at < code.len() {
        bytes[at] = code[at];
        at += 1;
    }
    bytes
};

/// The exchange writes what the load read, but it is an ordering action, so another thread's
/// write between the two is not ruled out: the exchange stays, never an elided round trip.
#[test]
fn an_x86_64_exchange_storing_back_what_was_read_keeps_its_store() {
    let program = Literal::of_code(&ACK, &[("ack", BASE, 0x0f)]).writable_data_after(BASE + 0x20);
    let text = rendered(program);
    assert!(
        text.contains("r2sleigh_atomic_exchange_u64_seq_cst("),
        "{text}"
    );
    assert!(!text.contains("memory-round-trip"), "{text}");
}

/// `stlr x1, [x0]; ldar x0, [x0]; ret`: another agent may write `[x0]` between the release and
/// the acquire, so the load is never the stored `x1`; each ordering is a gap beside its access.
const RELEASE_THEN_ACQUIRE: [u32; 3] = [0xc89f_fc01, 0xc8df_fc00, 0xd65f_03c0];

/// `ldxp_stp` (`ldxp x1, x2, [x0]; stp x1, x2, [x0]; ret`): both halves are the monitor's.
const PAIR_STORED_BACK: [u32; 3] = [0xc87f_0801, 0xa900_0801, 0xd65f_03c0];

fn aarch64(words: &[u32]) -> String {
    let code = words
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect::<Vec<_>>();
    let code: &'static [u8] = Box::leak(code.into_boxed_slice());
    let size = code.len() as u64;
    rendered(Literal::of_code(code, &[("f", BASE, size)]).in_aarch64())
}

#[test]
fn a_release_store_is_not_forwarded_into_an_acquire_load() {
    let text = aarch64(&RELEASE_THEN_ACQUIRE);
    assert!(
        text.contains("r2sleigh_store_u64((void*)(uint64_t)arg0, (uint64_t)arg1);"),
        "{text}"
    );
    assert!(
        text.contains("r2sleigh_load_u64((void*)(uint64_t)arg0)"),
        "{text}"
    );
    assert!(
        !text.contains("return r2sleigh_carrier_u64((uint64_t)arg1)"),
        "{text}"
    );
    assert_eq!(text.matches("EffectNotRendered").count(), 2, "{text}");
}

/// The store pair writes back what the exclusive pair read: neither half is a plain anchor, so
/// both stores and both loads stay.
#[test]
fn a_load_exclusive_pair_stored_back_keeps_both_halves() {
    let text = aarch64(&PAIR_STORED_BACK);
    for access in [
        "r2sleigh_load_u64((void*)(uint64_t)arg0)",
        "r2sleigh_load_u64((void*)((uint64_t)arg0 + (uint64_t)1U * 8U))",
    ] {
        assert!(text.contains(access), "{access}: {text}");
    }
    assert_eq!(text.matches("r2sleigh_store_u64(").count(), 2, "{text}");
    assert!(!text.contains("memory-round-trip"), "{text}");
}

/// `bar_xchg` (`mov rax, [rdi]; xchg [rdi], rax; ret`): the locked exchange writes back what the
/// load read, and it stays an exchange, never a residual owed to an elided round trip.
const BAR_XCHG: [u8; 0x10] = [
    0x48, 0x8b, 0x07, 0x48, 0x87, 0x07, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

#[test]
fn an_x86_64_exchange_through_an_argument_keeps_the_exchange() {
    let text = rendered(Literal::of_code(&BAR_XCHG, &[("f", BASE, 7)]));
    assert!(
        text.contains("r2sleigh_atomic_exchange_u64_seq_cst((void*)(uint64_t)arg0, "),
        "{text}"
    );
    assert!(!text.contains("memory-round-trip"), "{text}");
}

/// `sub sp, sp, #16; mov x2, sp; stlr x1, [x2]; ldar x0, [x2]; add sp, sp, #16; ret`: the slot
/// is the frame's, but the release and the acquire still order it, so `x1` is not forwarded.
const FRAME_RELEASE_THEN_ACQUIRE: [u32; 6] = [
    0xd100_43ff,
    0x9100_03e2,
    0xc89f_fc41,
    0xc8df_fc40,
    0x9100_43ff,
    0xd65f_03c0,
];

#[test]
fn a_release_to_a_frame_slot_is_not_forwarded_into_an_acquire_of_it() {
    let text = aarch64(&FRAME_RELEASE_THEN_ACQUIRE);
    assert!(text.contains("r2sleigh_store_u64("), "{text}");
    assert!(text.contains("r2sleigh_load_u64("), "{text}");
    assert!(
        !text.contains("return r2sleigh_carrier_u64((uint64_t)arg1)"),
        "{text}"
    );
}

/// `acqrel_rt` (`ldar x1, [x0]; stlr x1, [x0]; ret`): the release stores back what the acquire
/// read, and neither is a plain anchor, so the store stays.
const ACQUIRE_THEN_RELEASE: [u32; 3] = [0xc8df_fc01, 0xc89f_fc01, 0xd65f_03c0];

#[test]
fn a_release_storing_back_an_acquired_value_keeps_its_store() {
    let text = aarch64(&ACQUIRE_THEN_RELEASE);
    assert!(
        text.contains("r2sleigh_store_u64((void*)(uint64_t)arg0, "),
        "{text}"
    );
    assert!(!text.contains("memory-round-trip"), "{text}");
}

/// `ldaxp_stp` (`ldaxp x1, x2, [x0]; stp x1, x2, [x0]; ret`) and `pair_rt` (the same with `clrex`
/// between): each half of the acquire pair is the monitor's, so both halves are stored back.
#[test]
fn an_acquire_exclusive_pair_stored_back_keeps_both_halves() {
    let pair = [0xc87f_8801, 0xa900_0801, 0xd65f_03c0];
    let cleared = [0xc87f_8801, 0xd503_3f5f, 0xa900_0801, 0xd65f_03c0];
    for text in [aarch64(&pair), aarch64(&cleared)] {
        assert_eq!(text.matches("r2sleigh_store_u64(").count(), 2, "{text}");
        assert!(
            text.contains("r2sleigh_load_u64((void*)((uint64_t)arg0 + (uint64_t)1U * 8U))"),
            "{text}"
        );
        assert!(!text.contains("memory-round-trip"), "{text}");
    }
}

/// `ldr x1, [x0]; ldar x2, [x3]; str x1, [x0]; ret`: the acquire between the read and the store
/// back is an ordering action the round trip may not span, so the store stays.
const ACQUIRE_BETWEEN: [u32; 4] = [0xf940_0001, 0xc8df_fc62, 0xf900_0001, 0xd65f_03c0];

#[test]
fn a_round_trip_never_spans_an_acquire() {
    let text = aarch64(&ACQUIRE_BETWEEN);
    assert!(
        text.contains("r2sleigh_store_u64((void*)(uint64_t)arg0, "),
        "{text}"
    );
    assert!(!text.contains("memory-round-trip"), "{text}");
}

/// `sub sp, sp, #16; add x9, sp, #8; stlr x19, [x9]; mov x19, x0; ldr x0, [x19]; ldar x19, [x9];
/// add sp, sp, #16; ret`: `x19` saved by a release and restored by an acquire.
const ORDERED_SAVE: [u32; 8] = [
    0xd100_43ff,
    0x9100_23e9,
    0xc89f_fd33,
    0xaa00_03f3,
    0xf940_0260,
    0xc8df_fd33,
    0x9100_43ff,
    0xd65f_03c0,
];

/// `sub sp, sp, #16; add x9, sp, #8; stlr x30, [x9]; bl g; add x9, sp, #8; ldar x30, [x9];
/// add sp, sp, #16; ret`, then `g: ret`: the return address saved and restored the same way.
const ORDERED_LINK_SAVE: [u32; 9] = [
    0xd100_43ff,
    0x9100_23e9,
    0xc89f_fd3e,
    0x9400_0005,
    0x9100_23e9,
    0xc8df_fd3e,
    0x9100_43ff,
    0xd65f_03c0,
    0xd65f_03c0,
];

/// A certificate may elide a saved register's store and reload, or the return address's, but never
/// their ordering: a release and an acquire each keep their gap.
#[test]
fn a_release_save_and_an_acquire_restore_keep_their_gaps() {
    for ordered in [&ORDERED_SAVE[..], &ORDERED_LINK_SAVE] {
        let text = aarch64(ordered);
        assert_eq!(text.matches("EffectNotRendered").count(), 2, "{text}");
        let plain = (ordered.iter())
            .map(|word| match word & 0xffff_fc00 {
                0xc89f_fc00 => 0xf900_0000 | (word & 0x3ff),
                0xc8df_fc00 => 0xf940_0000 | (word & 0x3ff),
                _ => *word,
            })
            .collect::<Vec<_>>();
        let text = aarch64(&plain);
        assert!(!text.contains("r2dec gap"), "{text}");
    }
}
