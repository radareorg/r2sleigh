//! One parsed specification per profile serves every thread, each decoding through its own decoder:
//! the same bytes decode to the same lift, spelling and context on any thread, in any order (D719).

#![cfg(all(feature = "x86", feature = "arm"))]

use r2sleigh_lift::{Disassembler, TrustedSleighProfile};

const THREADS: usize = 64;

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

/// Sixteen-byte fetch windows at distinct addresses, with two encodings that share one address
/// (`mov al, bl` and `mov ah, bl` on x86-64, `it eq` and `it ne` runs on Thumb) so a stale parse
/// or context would show. Every fourth Thumb window opens `cmp r0, #0; it <cond>`, whose commit
/// makes the next reset rebuild the decoder's context from the shared processor specification.
fn windows(profile: TrustedSleighProfile) -> Vec<(u64, Vec<u8>)> {
    let (count, reused): (usize, [&[u8]; 2]) = match profile {
        TrustedSleighProfile::X86_64 => (768, [&[0x88, 0xd8], &[0x88, 0xdc]]),
        _ => (
            384,
            [
                &[0x00, 0x28, 0x08, 0xbf, 0x01, 0x20],
                &[0x00, 0x28, 0x18, 0xbf, 0x01, 0x20],
            ],
        ),
    };
    let mut all: Vec<(u64, Vec<u8>)> = words(0x9e37_79b9_7f4a_7c15, count * 2)
        .chunks(2)
        .enumerate()
        .map(|(index, pair)| {
            let mut bytes: Vec<u8> = pair.iter().flat_map(|word| word.to_le_bytes()).collect();
            if profile == TrustedSleighProfile::ArmThumbLe && index % 4 == 0 {
                // A first condition of 0 to 13 (not `al`, not the reserved 15), one slot.
                let condition = bytes[2] % 14;
                bytes[..4].copy_from_slice(&[0x00, 0x28, condition << 4 | 0x08, 0xbf]);
            }
            (0x10_000 + 0x40 * index as u64, bytes)
        })
        .collect();
    for (round, code) in [reused, reused].concat().into_iter().enumerate() {
        let mut bytes = code.to_vec();
        bytes.resize(16, 0);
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
        fetch.resize(16, 0);
        match disasm.lift_after(&fetch, address + offset as u64, after) {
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

/// Every window decoded on this thread in `order`, reported in window order, beside the address of
/// the specification's architecture, which names the load.
fn decode_all(
    profile: TrustedSleighProfile,
    windows: &[(u64, Vec<u8>)],
    order: &[usize],
) -> (Vec<String>, usize) {
    let disasm = Disassembler::shared_trusted_profile(profile).expect("an embedded profile");
    let mut out = vec![String::new(); windows.len()];
    for &index in order {
        out[index] = decoded(&disasm, &windows[index]);
    }
    (out, std::ptr::from_ref(disasm.arch_spec()) as usize)
}

/// Thread `thread`'s order: rotated by its index, and reversed on odd threads.
fn order(thread: usize, len: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..len).map(|at| (at + thread * 37) % len).collect();
    if thread % 2 == 1 {
        order.reverse();
    }
    order
}

#[test]
fn sixty_four_threads_decode_one_specification_as_one_thread_does() {
    let profiles = [
        TrustedSleighProfile::X86_64,
        TrustedSleighProfile::ArmThumbLe,
    ];
    let inputs: Vec<_> = profiles.iter().map(|profile| windows(*profile)).collect();
    // The reference: this thread alone, in window order, which loads each specification once.
    let reference: Vec<_> = (profiles.iter().zip(&inputs))
        .map(|(profile, windows)| decode_all(*profile, windows, &order(0, windows.len())))
        .collect();
    let loads = r2sleigh_lift::specification_loads();
    assert_eq!(loads, 2, "one parse per profile");
    let genuine = Disassembler::shared_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("x86-64")
        .lift_genuine_block(&[0x48, 0x89, 0xe5, 0xc3], 0x1000, 4)
        .expect("a genuine block");

    let start = std::sync::Barrier::new(THREADS);
    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|thread| {
                let (inputs, start) = (&inputs, &start);
                scope.spawn(move || {
                    let made = r2sleigh_lift::decoders_made_here();
                    start.wait();
                    let decoded: Vec<_> = (profiles.iter().zip(inputs))
                        .map(|(profile, windows)| {
                            decode_all(*profile, windows, &order(thread + 1, windows.len()))
                        })
                        .collect();
                    let block = Disassembler::shared_trusted_profile(TrustedSleighProfile::X86_64)
                        .expect("x86-64")
                        .lift_genuine_block(&[0x48, 0x89, 0xe5, 0xc3], 0x1000, 4)
                        .expect("a genuine block");
                    (decoded, r2sleigh_lift::decoders_made_here() - made, block)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("a decoding thread"))
            .collect()
    });

    for (thread, (decoded, made, block)) in results.iter().enumerate() {
        for (profile, (ours, reference)) in decoded.iter().zip(&reference).enumerate() {
            assert_eq!(ours.1, reference.1, "thread {thread} decodes another load");
            for (index, (one, other)) in ours.0.iter().zip(&reference.0).enumerate() {
                assert_eq!(
                    one, other,
                    "thread {thread}, profile {profile}, window {index} decodes otherwise"
                );
            }
        }
        assert_eq!(*made, 2, "thread {thread} makes one decoder per profile");
        assert!(block.authority().same_session(genuine.authority()));
        assert_eq!(block.block().ops, genuine.block().ops);
    }
    assert_eq!(
        r2sleigh_lift::specification_loads(),
        loads,
        "no thread parses"
    );
}
