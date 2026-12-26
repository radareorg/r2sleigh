//! One parsed specification per profile serves every thread's own decoder: the same bytes lift,
//! spell and set context alike on any thread, in any order, as an independent load does (D719).

#![cfg(all(feature = "x86", feature = "arm", feature = "mips"))]

use r2sleigh_lift::{Disassembler, TrustedSleighProfile as Profile};

const THREADS: usize = 64;

/// x86-64; Thumb, whose `it` commits context; both AArch64 profiles; MIPS, whose branches decode a
/// delay slot through the decoder's parse cache.
const PROFILES: [Profile; 5] = [
    Profile::X86_64,
    Profile::ArmThumbLe,
    Profile::Aarch64Le,
    Profile::Aarch64AppleSilicon,
    Profile::Mips32Be,
];

/// `b 0x10; addiu v0, zero, 1`: the branch's lift reads its delay slot.
const MIPS_DELAY_SLOT: [u8; 8] = [0x10, 0x00, 0x00, 0x03, 0x24, 0x02, 0x00, 0x01];

/// xorshift64*: the windows are a function of the seed alone.
fn words(seed: u64, count: usize) -> Vec<u64> {
    let mut state = seed;
    (0..count)
        .map(|_| {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        })
        .collect()
}

/// The bytes a window holds and a run's fetch reads: a MIPS branch reads 16 past its delay slot.
const WINDOW: usize = 32;

/// Windows of [`WINDOW`] bytes, two encodings at one address so a stale parse shows; every fourth
/// opens Thumb's `cmp r0, #0; it <cond>` (context rebuilt at reset) or MIPS's `b` and delay slot.
fn windows(profile: Profile) -> Vec<(u64, Vec<u8>)> {
    let (count, reused): (usize, [&[u8]; 2]) = match profile {
        Profile::X86_64 => (768, [&[0x88, 0xd8], &[0x88, 0xdc]]),
        Profile::ArmThumbLe => (
            384,
            [
                &[0x00, 0x28, 0x08, 0xbf, 0x01, 0x20],
                &[0x00, 0x28, 0x18, 0xbf, 0x01, 0x20],
            ],
        ),
        Profile::Mips32Be => (384, [&[0x24, 0x02, 0x00, 0x01], &[0x24, 0x02, 0x00, 0x02]]),
        // mov x0, #0 and mov x0, #1.
        _ => (384, [&[0x00, 0x00, 0x80, 0xd2], &[0x20, 0x00, 0x80, 0xd2]]),
    };
    let seed = 0x9e37_79b9_7f4a_7c15 ^ count as u64 ^ reused[0][0] as u64;
    let mut all: Vec<(u64, Vec<u8>)> = words(seed, count * WINDOW / 8)
        .chunks(WINDOW / 8)
        .enumerate()
        .map(|(index, pair)| {
            let mut bytes: Vec<u8> = pair.iter().flat_map(|word| word.to_le_bytes()).collect();
            if index % 4 == 0 && profile == Profile::ArmThumbLe {
                // A first condition of 0 to 13 (not `al`, not the reserved 15), one slot.
                let condition = bytes[2] % 14;
                bytes[..4].copy_from_slice(&[0x00, 0x28, condition << 4 | 0x08, 0xbf]);
            }
            if index % 4 == 0 && profile == Profile::Mips32Be {
                bytes[..8].copy_from_slice(&MIPS_DELAY_SLOT);
            }
            (0x10_000 + 0x40 * index as u64, bytes)
        })
        .collect();
    for (round, code) in [reused, reused].concat().into_iter().enumerate() {
        let mut bytes = code.to_vec();
        bytes.resize(WINDOW, 0);
        all.insert(round * 97, (0x2000, bytes));
    }
    all
}

/// What decoding `window` states, with each thread-local stamp left out: a fresh lift, Sleigh's
/// spelling, and a run of up to four instructions that keeps the context each one leaves.
fn decoded(disasm: &Disassembler, (address, bytes): &(u64, Vec<u8>)) -> String {
    let fresh = disasm.lift(bytes, *address);
    let spelled = disasm.disasm_native(bytes, *address);
    let mut run = Vec::new();
    let (mut offset, mut after) = (0usize, None);
    while offset < bytes.len() && run.len() < 4 {
        let mut fetch = bytes[offset..].to_vec();
        fetch.resize(WINDOW, 0);
        match disasm.lift_after(&fetch, address + offset as u64, after.as_ref()) {
            Ok(lifted) => {
                offset += lifted.block.size.max(1) as usize;
                after = Some(lifted.continuation);
                run.push(format!("{:?} {:?}", lifted.block, lifted.targets));
            }
            Err(error) => {
                run.push(format!("{error:?}"));
                break;
            }
        }
    }
    format!("{fresh:?}\n{spelled:?}\n{}", run.join("\n"))
}

/// Every window decoded with `disasm` in `order`, reported in window order.
fn decode_all(disasm: &Disassembler, windows: &[(u64, Vec<u8>)], order: &[usize]) -> Vec<String> {
    let mut out = vec![String::new(); windows.len()];
    for &index in order {
        out[index] = decoded(disasm, &windows[index]);
    }
    out
}

/// Thread `thread`'s order: rotated by its index, and reversed on odd threads.
fn order(thread: usize, len: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..len).map(|at| (at + thread * 37) % len).collect();
    if thread % 2 == 1 {
        order.reverse();
    }
    order
}

/// The address of a view's architecture, which names its load.
fn load_of(disasm: &Disassembler) -> usize {
    std::ptr::from_ref(disasm.arch_spec()) as usize
}

/// `push rbp`, `mov rbp, rsp`, `ret` as a genuine x86-64 block.
fn genuine(disasm: &Disassembler) -> r2sleigh_lift::GenuineLiftedBlock {
    let bytes = [0x55, 0x48, 0x89, 0xe5, 0xc3];
    (disasm.lift_genuine_block(&bytes, 0x1000, bytes.len())).expect("a genuine block")
}

/// Each profile's windows and the load that decoded them, per profile.
type Decoded = Vec<(Vec<String>, usize)>;

/// Each profile's windows as its own load decoded them.
type Reference = Vec<Vec<String>>;

/// The reference, on its own thread so no shared load exists yet: an independent load of each
/// profile decoding in window order, and the genuine block's operations.
fn reference(inputs: &[Vec<(u64, Vec<u8>)>]) -> (Reference, Vec<r2il::R2ILOp>) {
    let independent = || {
        let decoded = (PROFILES.iter().zip(inputs))
            .map(|(profile, windows)| {
                let own = Disassembler::from_trusted_profile(*profile).expect("a load");
                decode_all(&own, windows, &order(0, windows.len()))
            })
            .collect();
        let mips = Disassembler::from_trusted_profile(Profile::Mips32Be).expect("MIPS");
        let mut branch = MIPS_DELAY_SLOT.to_vec();
        branch.resize(WINDOW, 0);
        let lifted = (mips.lift(&branch, 0x10_000)).expect("a branch and its delay slot");
        assert_eq!(lifted.size, 8, "the delay slot is the branch's");
        let own = Disassembler::from_trusted_profile(Profile::X86_64).expect("x86-64");
        (decoded, genuine(&own).block().ops.clone())
    };
    std::thread::scope(|scope| {
        scope
            .spawn(independent)
            .join()
            .expect("the reference thread")
    })
}

/// Thread `thread`'s decode of every window through the shared loads, in its own rotation so first
/// loads race; whether it held no decoder before and each profile's after; its genuine block.
fn shared(
    thread: usize,
    inputs: &[Vec<(u64, Vec<u8>)>],
    start: &std::sync::Barrier,
) -> (Decoded, bool, r2sleigh_lift::GenuineLiftedBlock) {
    let holds = |profile: &Profile| Disassembler::holds_decoder_here(*profile);
    let fresh = !PROFILES.iter().any(holds);
    start.wait();
    let mut decoded = vec![(Vec::new(), 0); PROFILES.len()];
    for step in 0..PROFILES.len() {
        let (at, windows) = (
            (step + thread) % PROFILES.len(),
            &inputs[(step + thread) % PROFILES.len()],
        );
        let shared =
            Disassembler::shared_trusted_profile(PROFILES[at]).expect("an embedded profile");
        decoded[at] = (
            decode_all(&shared, windows, &order(thread + 1, windows.len())),
            load_of(&shared),
        );
    }
    let x86 = Disassembler::shared_trusted_profile(Profile::X86_64).expect("x86-64");
    (decoded, fresh && PROFILES.iter().all(holds), genuine(&x86))
}

#[test]
fn sixty_four_threads_decode_one_specification_as_an_independent_load_does() {
    let inputs: Vec<_> = PROFILES.iter().map(|profile| windows(*profile)).collect();
    let (reference, reference_block) = reference(&inputs);
    let start = std::sync::Barrier::new(THREADS);
    let results: Vec<_> = std::thread::scope(|scope| {
        let (inputs, start) = (&inputs, &start);
        let handles: Vec<_> = (0..THREADS)
            .map(|thread| scope.spawn(move || shared(thread, inputs, start)))
            .collect();
        (handles.into_iter())
            .map(|handle| handle.join().expect("a decoding thread"))
            .collect()
    });

    let (first_loads, first_block) = (&results[0].0, &results[0].2);
    for (thread, (decoded, kept, block)) in results.iter().enumerate() {
        let profiles = decoded.iter().zip(&reference).zip(first_loads).enumerate();
        for (profile, (((ours, load), theirs), (_, first))) in profiles {
            assert_eq!(load, first, "thread {thread} decodes another load");
            let windows = ours.iter().zip(theirs).enumerate();
            let differs = windows
                .filter(|(_, (one, other))| one != other)
                .map(|(index, _)| index);
            let differs: Vec<_> = differs.collect();
            assert!(
                differs.is_empty(),
                "thread {thread}, {:?}: windows {differs:?} differ",
                PROFILES[profile]
            );
        }
        assert!(*kept, "thread {thread}: its decoder of each profile kept");
        assert!(block.authority().same_session(first_block.authority()));
        assert_eq!(block.block().ops, reference_block);
    }
    // Both views are alive here: an address compared after its load is freed may be reused.
    for profile in PROFILES {
        let own = Disassembler::from_trusted_profile(profile).expect("a load");
        let shared = Disassembler::shared_trusted_profile(profile).expect("the shared load");
        assert!(
            !own.shares_loaded_specification(&shared),
            "{profile:?}: the reference is an independent load"
        );
    }
}
