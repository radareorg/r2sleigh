use super::*;

const PINNED_ARM64_O2_LOAD_BLOCK_ADDR: u64 = 0x1_0000_05b4;
const PINNED_ARM64_O2_LOAD_BLOCK: &[u8] = &[
    0x0a, 0x15, 0x40, 0x38, 0x4b, 0x05, 0x01, 0x51, 0x4c, 0x01, 0x1b, 0x32, 0x7f, 0x69, 0x00, 0x71,
    0x8a, 0x31, 0x8a, 0x1a, 0x0a, 0x00, 0x0a, 0xca, 0x40, 0x7d, 0x09, 0x9b, 0x21, 0x04, 0x00, 0xf1,
    0x01, 0xff, 0xff, 0x54,
];
const PINNED_X86_CONDITIONAL_RETURN_ADDR: u64 = 0x1_0000_0650;
const PINNED_X86_CONDITIONAL_RETURN_BYTES: &[u8] = &[
    0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x81, 0xff, 0xad, 0xde, 0x00, 0x00, 0x0f, 0x94, 0xc0, 0x5d,
    0xc3,
];

fn declared_register_storage(arch: &r2il::ArchSpec, name: &str) -> r2il::RegisterStorage {
    arch.get_register(name)
        .unwrap_or_else(|| panic!("embedded specification is missing {name}"))
        .storage()
}

fn register_varnode(storage: r2il::RegisterStorage) -> Varnode {
    Varnode::register(storage.offset, storage.size)
}

fn padded_instruction<const N: usize>(instruction: [u8; N]) -> [u8; 16] {
    let mut bytes = [0_u8; 16];
    bytes[..N].copy_from_slice(&instruction);
    bytes
}

#[cfg(feature = "x86")]
#[test]
fn x86_32_bit_register_write_explicitly_zero_extends_its_declared_carrier() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 specification");
    let bytes = padded_instruction([0x89, 0xd8]);
    let lifted = disassembler
        .lift_genuine_block(&bytes, 0x1000, 2)
        .expect("mov eax, ebx lift");
    let arch = lifted.authority().arch_spec();
    let eax = declared_register_storage(arch, "EAX");
    let ebx = declared_register_storage(arch, "EBX");
    let rax = declared_register_storage(arch, "RAX");

    assert_eq!(
        lifted.block().ops,
        vec![
            R2ILOp::Copy {
                dst: register_varnode(eax),
                src: register_varnode(ebx),
            },
            R2ILOp::IntZExt {
                dst: register_varnode(rax),
                src: register_varnode(eax),
            },
        ]
    );
}

/// `stlxp`/`stxp w0, x1, x2, [x3]` store Rt2 at [Xn + 8] in the p-code (Arm ARM: one 16-byte
/// access), and the lift keeps it: conditional at [Xn], guarded by its success at [Xn + 8].
#[cfg(feature = "arm")]
#[test]
fn aarch64_store_exclusive_pair_stores_eight_bytes_up_under_the_conditional_store() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::Aarch64Le)
        .expect("trusted AArch64 specification");
    let added = |ops: &[R2ILOp], address: &Varnode| {
        ops.iter().find_map(|op| match op {
            R2ILOp::IntAdd { dst, b, .. } if dst == address => b.const_value(),
            _ => None,
        })
    };
    for (name, word) in [("stlxp", 0xc820_8861u32), ("stxp", 0xc820_0861)] {
        let bytes = padded_instruction(word.to_le_bytes());
        let pcode = disassembler
            .pcode(&bytes, 0x1000, &DecodeContext::SPECIFICATION)
            .expect("p-code");
        let raw = disassembler
            .translate_pcode(pcode, 0x1000)
            .expect("translation");
        let offsets: Vec<u64> = raw
            .ops
            .iter()
            .filter_map(|op| match op {
                R2ILOp::Store { addr, .. } => Some(added(&raw.ops, addr).unwrap_or(0)),
                _ => None,
            })
            .collect();
        assert_eq!(offsets, vec![0, 8], "{name}");

        let lifted = disassembler
            .lift_genuine_block(&bytes, 0x1000, 4)
            .expect("lift");
        let ops = &lifted.block().ops;
        let stores: Vec<(&str, u64)> = ops
            .iter()
            .filter_map(|op| match op {
                R2ILOp::StoreConditional { addr, .. } => {
                    Some(("conditional", added(ops, addr).unwrap_or(0)))
                }
                R2ILOp::StoreGuarded { addr, .. } => {
                    Some(("guarded", added(ops, addr).unwrap_or(0)))
                }
                R2ILOp::Store { .. } => Some(("plain", 0)),
                _ => None,
            })
            .collect();
        assert_eq!(
            stores,
            vec![("conditional", 0), ("guarded", 8)],
            "{name}: {ops:?}"
        );
        assert!(
            !ops.iter()
                .any(|op| matches!(op, R2ILOp::Unimplemented | R2ILOp::CallOther { .. })),
            "{name}: {ops:?}"
        );
    }
}

/// `casp x0, x1, x2, x3, [x9]` compares x0 with [x9] and x1 with [x9 + 8], then stores x2 and x3
/// there: the Arm ARM's comparevalue is s2:s1 little-endian, s1:s2 big, so Xs is at [Xn] in both.
#[cfg(feature = "arm")]
#[test]
fn aarch64_casp_compares_and_stores_its_first_register_at_the_address() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::Aarch64Le)
        .expect("trusted AArch64 specification");
    let arch = disassembler.arch_spec();
    let x = |n: u32| register_varnode(declared_register_storage(arch, &format!("x{n}")));
    let bytes = padded_instruction(0x4820_7d22u32.to_le_bytes());
    let pcode = disassembler
        .pcode(&bytes, 0x1000, &DecodeContext::SPECIFICATION)
        .expect("p-code");
    let raw = disassembler
        .translate_pcode(pcode, 0x1000)
        .expect("translation");
    // The register a temporary last copied before operation `at`.
    let copied = |at: usize, value: &Varnode| {
        raw.ops[..at].iter().rev().find_map(|op| match op {
            R2ILOp::Copy { dst, src } if dst == value => Some(src.clone()),
            _ => None,
        })
    };
    let compared: Vec<_> = (0..raw.ops.len())
        .filter_map(|at| match &raw.ops[at] {
            R2ILOp::IntNotEqual { b, .. } => copied(at, b),
            _ => None,
        })
        .collect();
    let stored: Vec<_> = (0..raw.ops.len())
        .filter_map(|at| match &raw.ops[at] {
            R2ILOp::Store { val, .. } => copied(at, val),
            _ => None,
        })
        .collect();
    assert_eq!(compared, vec![x(0), x(1)], "{:?}", raw.ops);
    assert_eq!(stored, vec![x(2), x(3)], "{:?}", raw.ops);
}

/// Scalar fixed-point `fcvtzu` reads its fraction bits at its element size, as `fcvtzs` does.
#[cfg(feature = "arm")]
#[test]
fn aarch64_fcvtzu_fixed_point_reads_fbits_at_its_element_size() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::Aarch64Le)
        .expect("trusted AArch64 specification");
    // fcvtzu d0, d1, #8; fcvtzu h0, h1, #8; fcvtzu s0, s1, #8 (immh:immb 120, 24, 56).
    let text = |word: u32| {
        let bytes = padded_instruction(word.to_le_bytes());
        disassembler
            .disasm_native(&bytes, 0x1000)
            .expect("decode")
            .0
    };
    let single = text(0x7f38_fc20);
    assert!(single.ends_with("#0x8"), "{single}");
    assert_eq!(text(0x7f78_fc20), single.replace('s', "d"));
    assert_eq!(text(0x7f18_fc20), single.replace('s', "h"));
}

#[cfg(feature = "arm")]
#[test]
fn aarch64_w_register_write_explicitly_zero_extends_its_declared_carrier() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::Aarch64Le)
        .expect("trusted AArch64 specification");
    // mov w0, w1 (alias of orr w0, wzr, w1), little-endian encoding.
    let bytes = padded_instruction([0xe0, 0x03, 0x01, 0x2a]);
    let lifted = disassembler
        .lift_genuine_block(&bytes, 0x1000, 4)
        .expect("mov w0, w1 lift");
    let arch = lifted.authority().arch_spec();
    let w0 = declared_register_storage(arch, "w0");
    let w1 = declared_register_storage(arch, "w1");
    let x0 = declared_register_storage(arch, "x0");

    assert_eq!(
        lifted.block().ops,
        vec![R2ILOp::IntZExt {
            dst: register_varnode(x0),
            src: register_varnode(w1),
        }]
    );
    assert!(matches!(
        arch.register_projection(w0).map(|projection| projection.disposition),
        Some(r2il::RegisterProjectionDisposition::Bound { carrier, .. })
            if carrier == x0
    ));
}

#[cfg(feature = "arm")]
#[test]
fn aarch64_conditional_compare_normalizes_instruction_local_control() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::Aarch64Le)
        .expect("trusted AArch64 specification");
    // ccmp w1, #14, #0, eq, little-endian encoding.
    let bytes = padded_instruction([0x20, 0x08, 0x4e, 0x7a]);
    let lifted = disassembler
        .lift_genuine_block(&bytes, 0x1000, 4)
        .expect("ccmp w1, #14, #0, eq lift");

    assert!(
        !lifted
            .block()
            .ops
            .iter()
            .any(|op| matches!(op, R2ILOp::CBranch { .. })),
        "instruction-local CBranch must not escape the canonical lift: {:?}",
        lifted.block().ops
    );
    assert!(
        lifted
            .block()
            .ops
            .iter()
            .any(|op| matches!(op, R2ILOp::Select { .. })),
        "the conditional flag updates must retain their exact Select semantics"
    );
    assert!(
        lifted.block().ops.iter().all(|op| {
            !matches!(op, R2ILOp::Select { dst, .. } if dst.space == SpaceId::Unique)
        }),
        "instruction-local temporaries must feed the selected register candidates instead of preserving an undefined temporary: {:?}",
        lifted.block().ops
    );
}

#[cfg(feature = "arm")]
#[test]
fn a_branch_to_the_next_instruction_of_its_own_block_is_not_a_terminator() {
    // `b .+4; bl target`, which is what arm64 -O0 emits before a
    // `__stack_chk_fail` call and radare2 keeps in one block. The branch
    // goes where the block was going, so the block still ends at the call.
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::Aarch64Le)
        .expect("trusted AArch64 specification");
    let mut bytes = [0_u8; 16];
    bytes[..4].copy_from_slice(&[0x01, 0x00, 0x00, 0x14]);
    bytes[4..8].copy_from_slice(&[0x02, 0x00, 0x00, 0x94]);
    let lifted = disassembler
        .lift_genuine_block(&bytes, 0x1000, 8)
        .expect("the block lifts");
    // The call returns, so the block's one successor is its fallthrough;
    // taking the branch as the terminator would name `0x1004` instead.
    let successors = genuine_block_successors(&lifted).expect("the block names successors");
    assert_eq!(successors, vec![0x1008], "{successors:?}");
}

#[cfg(feature = "x86")]
#[test]
fn x86_imul_overflow_chain_retains_its_exact_128_bit_product_geometry() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 specification");
    let bytes = padded_instruction([0x4c, 0x0f, 0xaf, 0xca]);
    let lifted = disassembler
        .lift_genuine_block(&bytes, 0x1000, 4)
        .expect("imul r9, rdx genuine lift");
    let arch = lifted.authority().arch_spec();

    r2il::validate_block_semantic(lifted.block(), arch)
        .expect("genuine IMUL P-code is width coherent");
    let product = lifted.block().ops.iter().find_map(|op| match op {
        R2ILOp::IntMult { dst, a, b } if dst.size == 16 && a.size == 16 && b.size == 16 => {
            Some(dst)
        }
        _ => None,
    });
    let product = product.expect("exact signed 128-bit product");
    assert!(lifted.block().ops.iter().any(|op| matches!(
        op,
        R2ILOp::IntSExt { dst, src } if dst.size == 16 && src.size == 8
    )));
    assert!(lifted.block().ops.iter().any(|op| matches!(
        op,
        R2ILOp::IntNotEqual { a, b, .. }
            if a.size == 16 && b == product
    )));
}

#[cfg(feature = "arm")]
#[test]
fn aarch64_dup_and_sbfx_retain_proven_width_changes() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::Aarch64Le)
        .expect("trusted AArch64 specification");

    let dup = disassembler
        .lift_genuine_block(&padded_instruction([0x40, 0x0c, 0x04, 0x4e]), 0x1000, 4)
        .expect("dup v0.4s, w2 genuine lift");
    r2il::validate_block_semantic(dup.block(), dup.authority().arch_spec())
        .expect("genuine DUP P-code is width coherent");
    assert!(dup.block().ops.iter().all(|op| match op {
        R2ILOp::Copy { dst, src } => dst.size == src.size,
        _ => true,
    }));

    let sbfx = disassembler
        .lift_genuine_block(&padded_instruction([0x4b, 0x01, 0x00, 0x13]), 0x2000, 4)
        .expect("sbfx w11, w10, 0, 1 genuine lift");
    r2il::validate_block_semantic(sbfx.block(), sbfx.authority().arch_spec())
        .expect("genuine SBFX P-code is width coherent");
    assert!(sbfx.block().ops.iter().any(|op| matches!(
        op,
        R2ILOp::IntZExt { dst, src } if dst.size == 8 && src.size == 4
    )));
}

/// Each word is spelled as the Arm ARM prefers it; the pairs at a precondition's edge are the ones that differ.
#[cfg(feature = "arm")]
#[test]
fn aarch64_listing_spells_the_preferred_alias_at_each_precondition_boundary() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::Aarch64Le)
        .expect("trusted AArch64 specification");
    let bitfield = |sf: u32, opc: u32, immr: u32, imms: u32, rn: u32| {
        (sf << 31)
            | (opc << 29)
            | (0x26 << 23)
            | (sf << 22)
            | (immr << 16)
            | (imms << 10)
            | (rn << 5)
            | 1
    };
    let words = [
        // BFM: imms < immr is BFI, or BFC from the zero register; imms >= immr is BFXIL, never BFC.
        (0x331a_65cc, "bfi w12, w14, 0x6, 0x1a"),
        (bitfield(0, 1, 1, 0, 2), "bfi w1, w2, 0x1f, 0x1"),
        (bitfield(1, 1, 1, 0, 2), "bfi x1, x2, 0x3f, 0x1"),
        (bitfield(0, 1, 1, 1, 2), "bfxil w1, w2, 0x1, 0x1"),
        (bitfield(0, 1, 1, 0, 31), "bfc w1, 0x1f, 0x1"),
        (bitfield(0, 1, 0, 0, 31), "bfxil w1, wzr, 0x0, 0x1"),
        (bitfield(0, 2, 2, 0, 2), "ubfiz w1, w2, 0x1e, 0x1"),
        // UBFM and SBFM: the extract, insert, shift and lsl/lsr forms Sleigh already spells (boundary: imms + 1 == immr is lsl, imms == 31 is lsr).
        (bitfield(0, 2, 1, 3, 2), "ubfx w1, w2, 0x1, 0x3"),
        (bitfield(0, 0, 1, 3, 2), "sbfx w1, w2, 0x1, 0x3"),
        (bitfield(0, 0, 2, 0, 2), "sbfiz w1, w2, 0x1e, 0x1"),
        (bitfield(0, 2, 3, 2, 2), "lsl w1, w2, 0x1d"),
        (bitfield(0, 2, 1, 31, 2), "lsr w1, w2, 0x1"),
        (bitfield(0, 0, 1, 31, 2), "asr w1, w2, 0x1"),
        // ADDS, ANDS and ORN with a zero register are CMN, TST and MVN; a live register keeps the base mnemonic.
        (0x2b02_003f, "cmn w1, w2"),
        (0x2b02_0021, "adds w1, w1, w2"),
        (0x6a02_003f, "tst w1, w2"),
        (0x6a02_0020, "ands w0, w1, w2"),
        (0x2a22_03e1, "mvn w1, w2"),
        (0x2a22_0021, "orn w1, w1, w2"),
        (0x6b02_003f, "cmp w1, w2"),
        // SUBS with both Rd and Rn the zero register is CMP; NEGS needs a live Rd.
        (0xeb13_0fff, "cmp xzr, x19, lsl 0x3"),
        (0x6b01_03e1, "negs w1, w1"),
        (0x4b01_03e1, "neg w1, w1"),
        // MOV (register) is ORR with no shift.
        (0x2a02_03e1, "mov w1, w2"),
        (0x2a02_0fe1, "orr w1, wzr, w2, lsl 0x3"),
        // MOV (bitmask immediate) is ORR unless a single MOVZ or MOVN writes the value.
        (0x3200_07e1, "orr w1, wzr, 0x3"),
        (0x3200_03e1, "orr w1, wzr, 0x1"),
        (0x3203_1fe1, "mov w1, 0xe000001f"),
        // MOV (wide immediate) is MOVZ or MOVN unless it would assemble to another encoding.
        (0x5280_0001, "mov w1, 0x0"),
        (0x52a0_0001, "movz w1, 0x0, lsl 0x10"),
        (0x1280_0001, "mov w1, 0xffffffff"),
        (0x12a0_0001, "movn w1, 0x0, lsl 0x10"),
        (0x129f_ffe1, "movn w1, 0xffff"),
        (0x92a0_0001, "movn x1, 0x0, lsl 0x10"),
        // USHLL and SSHLL by zero are Sleigh's UXTL and SXTL already; any other shift stays.
        (0x0f08_a441, "sxtl v1.8h, v2.8b"),
        (0x2f09_a441, "ushll v1.8h, v2.8b, 0x1"),
        // The carry conditions are HS and LO, where Sleigh writes CS and CC.
        (0x5400_0022, "b.hs 0x1004"),
        (0x5400_0023, "b.lo 0x1004"),
        (0x5400_0021, "b.ne 0x1004"),
        (0x1a81_2021, "csel w1, w1, w1, hs"),
        (0x1a9f_27e1, "cset w1, lo"),
    ];
    for (word, expected) in words {
        let decoded = disassembler
            .decode(&padded_instruction(u32::to_le_bytes(word)), 0x1000, None)
            .unwrap_or_else(|error| panic!("{word:#010x}: {error}"));
        assert_eq!(decoded.syntax.text(), expected, "{word:#010x}");
    }
}

/// A logical immediate whose `imms` fills its element is UNDEFINED (Arm ARM `DecodeBitMasks`, `immediate` TRUE).
#[cfg(feature = "arm")]
#[test]
fn aarch64_logical_immediate_filling_its_element_decodes_to_nothing() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::Aarch64Le)
        .expect("trusted AArch64 specification");
    // sf:opc:100100:N:immr:imms:Rn:Rd; the all ones imms per element: 32 011111, 16 101111, 8 110111, 4 111011, 2 111101, 64 N=1 111111.
    let logical = |sf: u32, opc: u32, n: u32, imms: u32, rn: u32, rd: u32| {
        (sf << 31) | (opc << 29) | (0x24 << 23) | (n << 22) | (imms << 10) | (rn << 5) | rd
    };
    let mut undefined = vec![0x3200_7fe0, 0xb240_ffe0, 0x1200_7c00];
    for (sf, n, imms) in [
        (0, 0, 0x1f),
        (0, 0, 0x2f),
        (0, 0, 0x37),
        (0, 0, 0x3b),
        (0, 0, 0x3d),
        (1, 1, 0x3f),
        (1, 0, 0x1f),
        (1, 0, 0x2f),
        (1, 0, 0x37),
        (1, 0, 0x3b),
        (1, 0, 0x3d),
    ] {
        // and, orr, eor, ands; orr from the zero register (the mov alias) and ands into it (tst).
        for opc in 0..4 {
            undefined.push(logical(sf, opc, n, imms, 1, 0));
        }
        undefined.push(logical(sf, 1, n, imms, 31, 0));
        undefined.push(logical(sf, 3, n, imms, 1, 31));
    }
    for word in undefined {
        let bytes = padded_instruction(u32::to_le_bytes(word));
        let decoded = disassembler.decode(&bytes, 0x1000, None);
        assert!(
            decoded.is_err(),
            "{word:#010x} decoded as {:?}",
            decoded.map(|d| d.syntax.text())
        );
        assert!(
            disassembler.lift(&bytes, 0x1000).is_err(),
            "{word:#010x} lifted"
        );
    }
    for (word, expected) in [
        (0x3200_03e0, "orr w0, wzr, 0x1"),
        (0x3200_f3e0, "mov w0, 0x55555555"),
        (0x5301_7c00, "lsr w0, w0, 0x1"),
        (0x9340_7c00, "sxtw x0, w0"),
        (0xb240_fbe0, "orr x0, xzr, 0x7fffffffffffffff"),
    ] {
        let bytes = padded_instruction(u32::to_le_bytes(word));
        let decoded = disassembler
            .decode(&bytes, 0x1000, None)
            .unwrap_or_else(|error| panic!("{word:#010x}: {error}"));
        assert_eq!(decoded.syntax.text(), expected, "{word:#010x}");
        assert!(decoded.lifted.is_ok(), "{word:#010x}");
    }
}

#[cfg(feature = "x86")]
#[test]
fn x86_byte_register_writes_do_not_invent_full_carrier_zero_extensions() {
    for (instruction, destination_name) in [([0x88, 0xd8], "AL"), ([0x88, 0xdc], "AH")] {
        let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
            .expect("trusted x86-64 specification");
        let bytes = padded_instruction(instruction);
        let lifted = disassembler
            .lift_genuine_block(&bytes, 0x1000, 2)
            .unwrap_or_else(|error| panic!("mov {destination_name}, bl lift: {error}"));
        let arch = lifted.authority().arch_spec();
        let destination = declared_register_storage(arch, destination_name);
        let bl = declared_register_storage(arch, "BL");
        let rax = declared_register_storage(arch, "RAX");

        assert_eq!(
            lifted.block().ops,
            vec![R2ILOp::Copy {
                dst: register_varnode(destination),
                src: register_varnode(bl),
            }]
        );
        assert!(!lifted.block().ops.iter().any(|op| matches!(
            op,
            R2ILOp::IntZExt { dst, src }
                if dst == &register_varnode(rax)
                    && src == &register_varnode(destination)
        )));
    }
}

#[cfg(feature = "arm")]
#[test]
fn pinned_arm64_memory_space_is_ram_and_instance_stable() {
    let first = Disassembler::from_sla(
        sleigh_config::processor_aarch64::SLA_AARCH64_APPLESILICON,
        sleigh_config::processor_aarch64::PSPEC_AARCH64,
        "aarch64",
    )
    .expect("first AARCH64 AppleSilicon disassembler");
    let second = Disassembler::from_sla(
        sleigh_config::processor_aarch64::SLA_AARCH64_APPLESILICON,
        sleigh_config::processor_aarch64::PSPEC_AARCH64,
        "aarch64",
    )
    .expect("second AARCH64 AppleSilicon disassembler");

    let first_block = first
        .lift_block(
            PINNED_ARM64_O2_LOAD_BLOCK,
            PINNED_ARM64_O2_LOAD_BLOCK_ADDR,
            PINNED_ARM64_O2_LOAD_BLOCK.len(),
        )
        .expect("first real ARM64 O2 FNV lift");
    let second_block = second
        .lift_block(
            PINNED_ARM64_O2_LOAD_BLOCK,
            PINNED_ARM64_O2_LOAD_BLOCK_ADDR,
            PINNED_ARM64_O2_LOAD_BLOCK.len(),
        )
        .expect("second real ARM64 O2 FNV lift");

    for block in [&first_block, &second_block] {
        let memory_spaces = block
            .ops
            .iter()
            .filter_map(|op| match op {
                R2ILOp::Load { space, .. } | R2ILOp::Store { space, .. } => Some(*space),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(
            !memory_spaces.is_empty(),
            "real block must contain memory IO"
        );
        assert!(
            memory_spaces.iter().all(|space| *space == SpaceId::Ram),
            "real ARM64 LOAD/STORE spaces must translate to Ram: {memory_spaces:?}"
        );
    }

    assert_eq!(first_block.addr, second_block.addr);
    assert_eq!(first_block.size as usize, PINNED_ARM64_O2_LOAD_BLOCK.len());
    assert_eq!(second_block.size as usize, PINNED_ARM64_O2_LOAD_BLOCK.len());
    assert_eq!(first_block.size, second_block.size);
    assert_eq!(first_block.ops, second_block.ops);
    assert_eq!(first_block.op_metadata, second_block.op_metadata);
    assert!(first_block.switch_info.is_none());
    assert!(second_block.switch_info.is_none());
}

#[test]
#[cfg(feature = "arm")]
fn trusted_arm64_radare_tuple_selects_generic_aarch64() {
    assert_eq!(
        TrustedSleighProfile::from_tuple("arm", "arm", 64, SourceEndianness::Little)
            .expect("verified radare ARM64 tuple"),
        TrustedSleighProfile::Aarch64Le
    );
}

#[test]
#[cfg(feature = "arm")]
fn trusted_arm32_tuples_select_the_instruction_set_the_symbol_named() {
    assert_eq!(
        TrustedSleighProfile::from_tuple("arm", "arm", 32, SourceEndianness::Little).unwrap(),
        TrustedSleighProfile::ArmCortexLe
    );
    assert_eq!(
        TrustedSleighProfile::from_tuple("arm", "thumb", 32, SourceEndianness::Little).unwrap(),
        TrustedSleighProfile::ArmThumbLe
    );
    // BE32; a BE8 lift reads the little-endian language, so its tuple is little-endian.
    assert_eq!(
        TrustedSleighProfile::from_tuple("arm", "arm", 32, SourceEndianness::Big).unwrap(),
        TrustedSleighProfile::ArmCortexBe
    );
    assert_eq!(
        TrustedSleighProfile::from_tuple("arm", "thumb", 32, SourceEndianness::Big).unwrap(),
        TrustedSleighProfile::ArmThumbBe
    );
}

#[test]
#[cfg(feature = "arm")]
fn trusted_arm64_radare_tuple_refuses_unverified_neighbors() {
    for (arch_id, cpu_id, bits, endianness) in [
        ("arm", "arm", 64, SourceEndianness::Big),
        ("aarch64", "arm", 64, SourceEndianness::Little),
        ("arm", "arm64", 64, SourceEndianness::Little),
        ("arm", "all", 64, SourceEndianness::Little),
    ] {
        assert!(matches!(
            TrustedSleighProfile::from_tuple(arch_id, cpu_id, bits, endianness),
            Err(LiftError::Unsupported(_))
        ));
    }
}

#[test]
#[cfg(not(feature = "arm"))]
fn trusted_arm64_radare_tuple_requires_arm_feature() {
    assert!(matches!(
        TrustedSleighProfile::from_tuple("arm", "arm", 64, SourceEndianness::Little),
        Err(LiftError::Unsupported(_))
    ));
}

#[test]
#[cfg(feature = "arm")]
fn trusted_generic_aarch64_profile_lifts_pinned_real_bytes() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::Aarch64Le)
        .expect("trusted generic AArch64 disassembler");
    let block = disassembler
        .lift_genuine_block(
            PINNED_ARM64_O2_LOAD_BLOCK,
            PINNED_ARM64_O2_LOAD_BLOCK_ADDR,
            PINNED_ARM64_O2_LOAD_BLOCK.len(),
        )
        .expect("genuine lift of pinned real ARM64 bytes");

    assert_eq!(block.source_bytes(), PINNED_ARM64_O2_LOAD_BLOCK);
    assert_eq!(block.block().addr, PINNED_ARM64_O2_LOAD_BLOCK_ADDR);
    assert_eq!(
        block.block().size as usize,
        PINNED_ARM64_O2_LOAD_BLOCK.len()
    );
    assert_eq!(block.authority().arch_name(), "aarch64");
    assert!(!block.block().ops.is_empty());
}

#[test]
fn genuine_lift_binds_full_bytes_to_one_opaque_session() {
    let first = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("first trusted x86-64 disassembler");
    let second = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("independent trusted x86-64 disassembler");

    let mut first_bytes = PINNED_X86_CONDITIONAL_RETURN_BYTES.to_vec();
    let first_entry = first
        .lift_genuine_block(
            &first_bytes,
            PINNED_X86_CONDITIONAL_RETURN_ADDR,
            first_bytes.len(),
        )
        .expect("complete genuine entry lift");
    first_bytes.fill(0);
    assert_eq!(
        first_entry.source_bytes(),
        PINNED_X86_CONDITIONAL_RETURN_BYTES
    );
    let first_blocks = vec![first_entry];
    let layout = GenuineFunctionLayout::new(
        b"pinned-check-secret-o2-complete-function".to_vec(),
        PINNED_X86_CONDITIONAL_RETURN_ADDR,
        [GenuineFunctionBlockRange::new(
            PINNED_X86_CONDITIONAL_RETURN_ADDR,
            u32::try_from(PINNED_X86_CONDITIONAL_RETURN_BYTES.len()).expect("block size"),
        )],
        [],
    )
    .expect("exact complete function layout");
    let function = GenuineLiftedFunction::try_from_layout(layout.clone(), first_blocks.clone())
        .expect("closed single-session genuine function");
    let function_alias = function.clone();
    assert!(
        function.authority().same_lift(function_alias.authority()),
        "clones must preserve the same opaque function-lift identity"
    );
    assert!(
        function
            .authority()
            .lift_authority()
            .same_session(first_blocks[0].authority())
    );
    assert_eq!(function.blocks().len(), 1);
    let pinned_block = &function.blocks()[0];
    assert_eq!(
        pinned_block
            .instruction_spans()
            .iter()
            .map(|span| (span.addr(), span.size()))
            .collect::<Vec<_>>(),
        vec![
            (PINNED_X86_CONDITIONAL_RETURN_ADDR, 1),
            (PINNED_X86_CONDITIONAL_RETURN_ADDR + 1, 3),
            (PINNED_X86_CONDITIONAL_RETURN_ADDR + 4, 2),
            (PINNED_X86_CONDITIONAL_RETURN_ADDR + 6, 6),
            (PINNED_X86_CONDITIONAL_RETURN_ADDR + 12, 3),
            (PINNED_X86_CONDITIONAL_RETURN_ADDR + 15, 1),
            (PINNED_X86_CONDITIONAL_RETURN_ADDR + 16, 1),
        ],
        "native instruction coverage must match the manually reversed function"
    );
    let memory_spaces = pinned_block
        .block()
        .ops
        .iter()
        .filter_map(|op| match op {
            R2ILOp::Load { space, .. } | R2ILOp::Store { space, .. } => Some(*space),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(memory_spaces, vec![SpaceId::Ram; 3]);
    assert!(pinned_block.block().ops.iter().any(|op| matches!(
        op,
        R2ILOp::Copy { dst, src }
            if dst.space == SpaceId::Unique
                && dst.size == 4
                && src == &Varnode::register(56, 4)
    )));
    assert!(pinned_block.block().ops.iter().any(|op| matches!(
        op,
        R2ILOp::IntSub { b, .. }
            if b.space == SpaceId::Const && b.offset == 0xdead && b.size == 4
    )));
    assert!(pinned_block.block().ops.iter().any(|op| matches!(
        op,
        R2ILOp::Copy { dst, src }
            if dst == &Varnode::register(0, 1)
                && src == &Varnode::register(518, 1)
    )));
    assert!(matches!(
        pinned_block.block().ops.last(),
        Some(R2ILOp::Return { target }) if target == &Varnode::register(648, 8)
    ));
    let block = function.blocks()[0].block();
    assert!(
        block.op_metadata.is_empty(),
        "certifying lift must not retain inferred semantic metadata"
    );
    assert!((0..block.ops.len()).all(|op| block.instruction_of(op).is_some()));

    let second_blocks = vec![
        second
            .lift_genuine_block(
                PINNED_X86_CONDITIONAL_RETURN_BYTES,
                PINNED_X86_CONDITIONAL_RETURN_ADDR,
                PINNED_X86_CONDITIONAL_RETURN_BYTES.len(),
            )
            .expect("independent genuine function block"),
    ];
    assert!(
        !first_blocks[0]
            .authority()
            .same_session(second_blocks[0].authority())
    );
    assert!(
        GenuineLiftedFunction::try_from_layout(layout.clone(), Vec::new()).is_err(),
        "omitting a declared genuine block must fail closed"
    );
    let independent = GenuineLiftedFunction::try_from_layout(layout, second_blocks)
        .expect("an independently complete session is genuine in its own right");
    assert_eq!(
        function.authority().source_manifest_hash(),
        independent.authority().source_manifest_hash(),
        "identical immutable inputs should retain the same diagnostic manifest"
    );
    assert!(
        !function.authority().same_lift(independent.authority()),
        "a matching diagnostic manifest must not replay function-lift authority"
    );
    let authorities = FxHashSet::from_iter([
        function.authority().clone(),
        independent.authority().clone(),
    ]);
    assert_eq!(
        authorities.len(),
        2,
        "authority hashing must use opaque event identity"
    );
}

#[test]
fn genuine_zero_op_instructions_preserve_exact_native_spans_without_changing_pcode() {
    const ADDR: u64 = 0x401000;
    const BYTES: &[u8] = &[0x90, 0x31, 0xc0, 0x90];

    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 disassembler");
    let lifted = disassembler
        .lift_genuine_block(BYTES, ADDR, BYTES.len())
        .expect("genuine NOP/XOR/NOP block");
    let canonical_ops = lifted.block().ops.clone();
    let canonical_instructions = lifted.block().instructions.clone();
    let spans = lifted
        .instruction_spans()
        .iter()
        .map(|span| {
            (
                span.addr(),
                span.size(),
                span.first_canonical_op(),
                span.canonical_op_count(),
            )
        })
        .collect::<Vec<_>>();

    let xor_op_count = u64::try_from(canonical_ops.len()).expect("canonical op count fits u64");
    assert_eq!(
        spans,
        vec![
            (ADDR, 1, 0, 0),
            (ADDR + 1, 2, 0, xor_op_count),
            (ADDR + 3, 1, xor_op_count, 0),
        ]
    );
    assert!(
        !canonical_ops.is_empty(),
        "XOR must retain canonical P-code"
    );
    assert!(
        !canonical_ops
            .iter()
            .any(|op| matches!(op, R2ILOp::Unimplemented))
    );
    assert!((0..canonical_ops.len()).all(|op| canonical_instructions.of(op) == Some(ADDR + 1)));

    assert_eq!(lifted.source_bytes(), BYTES);
    assert_eq!(lifted.block().ops, canonical_ops);
    assert_eq!(lifted.block().instructions, canonical_instructions);
    assert!(lifted.block().op_metadata.is_empty());
}

#[test]
fn genuine_consecutive_all_zero_op_spans_remain_first_class_native_evidence() {
    const ADDR: u64 = 0x402000;
    const BYTES: &[u8] = &[0x90, 0x90, 0x90];

    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 disassembler");
    let lifted = disassembler
        .lift_genuine_block(BYTES, ADDR, BYTES.len())
        .expect("genuine consecutive NOP block");

    assert!(lifted.block().ops.is_empty());
    assert!(lifted.block().op_metadata.is_empty());
    assert_eq!(lifted.source_bytes(), BYTES);
    assert_eq!(
        lifted
            .instruction_spans()
            .iter()
            .map(|span| {
                (
                    span.addr(),
                    span.size(),
                    span.first_canonical_op(),
                    span.canonical_op_count(),
                )
            })
            .collect::<Vec<_>>(),
        vec![(ADDR, 1, 0, 0), (ADDR + 1, 1, 0, 0), (ADDR + 2, 1, 0, 0),]
    );
}

#[cfg(any(feature = "arm", feature = "riscv"))]
fn assert_public_lifts_preserve_canonical_ops(
    disassembler: &Disassembler,
    bytes: &[u8],
    addr: u64,
) -> R2ILBlock {
    let mut padded = bytes.to_vec();
    padded.resize(Disassembler::MIN_BYTES, 0);
    let canonical = disassembler
        .lift_canonical(&padded, addr, &DecodeContext::SPECIFICATION)
        .expect("canonical Sleigh lift")
        .0;
    let default = disassembler
        .lift(&padded, addr)
        .expect("default public lift");

    assert_eq!(default.ops, canonical.ops);
    canonical
}

#[cfg(any(feature = "arm", feature = "riscv"))]
fn assert_native_instruction(
    disassembler: &Disassembler,
    bytes: &[u8],
    addr: u64,
    expected_token: &str,
) {
    let mut padded = bytes.to_vec();
    padded.resize(Disassembler::MIN_BYTES, 0);
    let (instruction, size) = disassembler
        .disasm_native(&padded, addr)
        .expect("native instruction decode");
    assert_eq!(size, bytes.len());
    assert_eq!(
        instruction
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase(),
        expected_token
    );
}

#[cfg(feature = "arm")]
#[test]
fn aarch64_pauth_and_barrier_retain_only_canonical_sleigh_semantics() {
    const PACIBSP: &[u8] = &[0x7f, 0x23, 0x03, 0xd5];
    const DMB_ISH: &[u8] = &[0xbf, 0x3b, 0x03, 0xd5];
    const ADDR: u64 = 0x410000;

    let disassembler =
        Disassembler::from_trusted_profile(TrustedSleighProfile::Aarch64AppleSilicon)
            .expect("trusted Apple AArch64 disassembler");
    assert_native_instruction(&disassembler, PACIBSP, ADDR, "pacibsp");
    assert_native_instruction(&disassembler, DMB_ISH, ADDR + PACIBSP.len() as u64, "dmb");
    let pacibsp = assert_public_lifts_preserve_canonical_ops(&disassembler, PACIBSP, ADDR);
    assert!(
        pacibsp.ops.is_empty(),
        "zero-P-code PACIBSP must not acquire fabricated CallOther semantics"
    );

    let genuine = disassembler
        .lift_genuine_block(PACIBSP, ADDR, PACIBSP.len())
        .expect("genuine PACIBSP lift");
    assert!(genuine.block().ops.is_empty());
    assert_eq!(genuine.source_bytes(), PACIBSP);
    assert_eq!(
        genuine
            .instruction_spans()
            .iter()
            .map(|span| {
                (
                    span.addr(),
                    span.size(),
                    span.first_canonical_op(),
                    span.canonical_op_count(),
                )
            })
            .collect::<Vec<_>>(),
        vec![(ADDR, 4, 0, 0)]
    );

    let barrier = assert_public_lifts_preserve_canonical_ops(
        &disassembler,
        DMB_ISH,
        ADDR + PACIBSP.len() as u64,
    );
    let numeric_userops = barrier
        .ops
        .iter()
        .filter_map(|op| match op {
            R2ILOp::CallOther { userop, .. } => Some(*userop),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(
        !numeric_userops.is_empty(),
        "DMB must retain the translator's numeric CallOther evidence"
    );
    assert!(
        !barrier
            .ops
            .iter()
            .any(|op| matches!(op, R2ILOp::Fence { .. }))
    );

    let independent = Disassembler::from_trusted_profile(TrustedSleighProfile::Aarch64AppleSilicon)
        .expect("independent trusted Apple AArch64 disassembler");
    let repeated = assert_public_lifts_preserve_canonical_ops(
        &independent,
        DMB_ISH,
        ADDR + PACIBSP.len() as u64,
    );
    assert_eq!(repeated.ops, barrier.ops);
}

#[cfg(feature = "riscv")]
#[test]
fn riscv_atomic_bytes_retain_only_canonical_sleigh_semantics() {
    const FENCE_IORW_IORW: &[u8] = &[0x0f, 0x00, 0xf0, 0x0f];
    const LR_W_A0_A1: &[u8] = &[0x2f, 0xa5, 0x05, 0x10];
    const SC_W_A0_A1_A2: &[u8] = &[0x2f, 0x25, 0xb6, 0x18];
    const AMOADD_W_AQRL_A0_A1_A2: &[u8] = &[0x2f, 0x25, 0xb6, 0x06];
    const ADDR: u64 = 0x420000;

    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::RiscV64Gc)
        .expect("trusted RV64 disassembler");
    for (index, (bytes, expected_token)) in [
        (FENCE_IORW_IORW, "fence"),
        (LR_W_A0_A1, "lr.w"),
        (SC_W_A0_A1_A2, "sc.w"),
        (AMOADD_W_AQRL_A0_A1_A2, "amoadd.w.aqrl"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_native_instruction(
            &disassembler,
            bytes,
            ADDR + (index as u64 * 4),
            expected_token,
        );
        let canonical = assert_public_lifts_preserve_canonical_ops(
            &disassembler,
            bytes,
            ADDR + (index as u64 * 4),
        );
        assert!(
            !canonical.ops.iter().any(|op| matches!(
                op,
                R2ILOp::Fence { .. } | R2ILOp::LoadLinked { .. } | R2ILOp::StoreConditional { .. }
            )),
            "mnemonic-derived atomic operations must not be synthesized"
        );
    }
}

#[test]
fn genuine_instruction_span_address_overflow_fails_closed() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 disassembler");

    assert!(
        disassembler
            .lift_genuine_block(&[0x90, 0x90], u64::MAX, 2)
            .is_err()
    );
}

#[test]
fn genuine_lift_rejects_partial_or_empty_source_ranges() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 disassembler");

    assert!(
        disassembler
            .lift_genuine_block(
                PINNED_X86_CONDITIONAL_RETURN_BYTES,
                PINNED_X86_CONDITIONAL_RETURN_ADDR,
                0,
            )
            .is_err()
    );
    assert!(
        disassembler
            .lift_genuine_block(
                PINNED_X86_CONDITIONAL_RETURN_BYTES,
                PINNED_X86_CONDITIONAL_RETURN_ADDR,
                PINNED_X86_CONDITIONAL_RETURN_BYTES.len() + 1,
            )
            .is_err()
    );
}

#[test]
fn arbitrary_specs_cannot_mint_genuine_lifts() {
    let arbitrary = Disassembler::from_sla(
        sleigh_config::processor_x86::SLA_X86_64,
        sleigh_config::processor_x86::PSPEC_X86_64,
        "x86-64",
    )
    .expect("analysis-only disassembler");
    assert!(
        arbitrary
            .lift_genuine_block(
                PINNED_X86_CONDITIONAL_RETURN_BYTES,
                PINNED_X86_CONDITIONAL_RETURN_ADDR,
                PINNED_X86_CONDITIONAL_RETURN_BYTES.len(),
            )
            .is_err(),
        "even byte-identical caller-supplied specs remain analysis-only"
    );
}

#[test]
fn callother_translation_preserves_numeric_id_and_operands() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 disassembler");
    let address_spaces = disassembler.address_spaces();
    let constant_space = address_spaces
        .iter()
        .find(|space| space.space_type == libsla::AddressSpaceType::Constant)
        .expect("constant space")
        .clone();
    let register_space = address_spaces
        .iter()
        .find(|space| space.name == "register")
        .expect("register space")
        .clone();
    let instruction = PcodeInstruction {
        address: Address::new(
            disassembler.default_code_space(),
            PINNED_X86_CONDITIONAL_RETURN_ADDR,
        ),
        op_code: OpCode::Pseudo(PseudoOp::CallOther),
        inputs: vec![
            VarnodeData::new(Address::new(constant_space.clone(), u32::MAX.into()), 4),
            VarnodeData::new(Address::new(constant_space, 0xfeed_face), 8),
        ],
        output: Some(VarnodeData::new(Address::new(register_space, 0), 8)),
    };

    assert_eq!(
        disassembler
            .translate_pcode_op(&instruction)
            .expect("CallOther translation"),
        Some(R2ILOp::CallOther {
            userop: u32::MAX,
            output: Some(Varnode::register(0, 8)),
            inputs: vec![Varnode::constant(0xfeed_face, 8)],
        })
    );
}

/// A packed extension whose operands are not its encoding's exact shape keeps
/// its `CallOther`, and so still refuses downstream.
///
/// The legacy form drops its first operand only because that operand is the
/// destination itself; an operand of the same size that is some other
/// register is read, and dropping it would lose a real input. A source too
/// short for the lanes, a result the encoding does not produce, and an operand
/// count the encoding does not pass are each not the operation modelled.
#[cfg(feature = "x86")]
#[test]
fn a_packed_extension_of_any_other_shape_keeps_its_call_other() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 disassembler");
    let index = |name: &str| {
        let index = disassembler
            .arch_spec()
            .user_ops
            .iter()
            .position(|declared| declared == name)
            .unwrap_or_else(|| panic!("x86-64 declares {name}"));
        u32::try_from(index).expect("user-operation index")
    };
    let xmm0 = register_varnode(declared_register_storage(disassembler.arch_spec(), "XMM0"));
    let xmm1 = register_varnode(declared_register_storage(disassembler.arch_spec(), "XMM1"));
    let four = Varnode::unique(0x40, 4);
    let expanded = |userop: u32, output: &Varnode, inputs: &[Varnode]| {
        let op = R2ILOp::CallOther {
            userop,
            output: Some(output.clone()),
            inputs: inputs.to_vec(),
        };
        disassembler
            .expand_user_operation(&op, 0x1000)
            .unwrap_or_else(|| vec![op])
    };
    let keeps_call_other =
        |ops: &[R2ILOp]| ops.len() == 1 && matches!(ops[0], R2ILOp::CallOther { .. });

    let legacy = index("pmovsxbd");
    let vex = index("vpmovsxbd_avx");
    // The exact shapes expand.
    assert!(!keeps_call_other(&expanded(
        legacy,
        &xmm1,
        &[xmm1.clone(), four.clone()]
    )));
    assert!(!keeps_call_other(&expanded(
        vex,
        &Varnode::unique(0x80, 16),
        std::slice::from_ref(&xmm0)
    )));

    for (userop, output, inputs, why) in [
        (
            legacy,
            xmm1.clone(),
            vec![xmm1.clone(), Varnode::unique(0x40, 3)],
            "a three-byte source for four byte lanes",
        ),
        (
            legacy,
            xmm1.clone(),
            vec![xmm0.clone(), four.clone()],
            "a first operand that is not the destination",
        ),
        (
            legacy,
            xmm1.clone(),
            vec![four.clone()],
            "a legacy form without its old destination",
        ),
        (
            vex,
            Varnode::unique(0x80, 16),
            vec![xmm1, four],
            "a VEX form passed an old destination",
        ),
        (
            vex,
            Varnode::unique(0x80, 32),
            vec![xmm0],
            "a 256-bit result from the 128-bit encoding",
        ),
    ] {
        assert!(
            keeps_call_other(&expanded(userop, &output, &inputs)),
            "{why} must keep the CallOther"
        );
    }
}

#[test]
fn unsupported_pcode_is_explicitly_refused() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 disassembler");
    let address = Address::new(
        disassembler.default_code_space(),
        PINNED_X86_CONDITIONAL_RETURN_ADDR,
    );

    for op_code in [
        OpCode::Pseudo(PseudoOp::ConstantPoolRef),
        OpCode::Pseudo(PseudoOp::New),
        OpCode::Unknown(i32::MAX),
    ] {
        let instruction = PcodeInstruction {
            address: address.clone(),
            op_code,
            inputs: Vec::new(),
            output: None,
        };
        assert!(
            matches!(
                disassembler.translate_pcode_op(&instruction),
                Err(LiftError::Unsupported(_))
            ),
            "unsupported {op_code:?} must never disappear from a canonical lift"
        );
    }
}

fn controlled_space(
    id: usize,
    name: &'static str,
    space_type: libsla::AddressSpaceType,
) -> AddressSpace {
    AddressSpace {
        id: AddressSpaceId::new(id),
        name: name.into(),
        word_size: 1,
        address_size: 8,
        space_type,
        big_endian: false,
    }
}

#[test]
fn trusted_return_mechanism_validation_uses_only_exact_machine_facts() {
    let stack_pointer = CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset: 64,
        size: 8,
    };
    let return_address = CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset: 80,
        size: 8,
    };
    let without_mechanism = SourceFunctionInterface::new_exact(
        b"trusted-return-mechanism".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [],
        r2source::SourceFunctionReturn::Void,
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(return_address))
    .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
    .expect("exact machine roles");
    let exact = without_mechanism
        .clone()
        .with_exact_stacked_return(0, 8, 8, 8)
        .expect("canonical stacked return");
    let mut arch = r2il::ArchSpec::new("controlled-return-mechanism");
    arch.addr_size = 8;
    arch.add_register(r2il::RegisterDef::new("opaque-a", return_address.offset, 8));
    arch.add_register(r2il::RegisterDef::new("opaque-b", stack_pointer.offset, 8));
    arch.add_space(r2il::AddressSpace::ram(8));

    assert!(captured_return_mechanism_matches_arch(&exact, &arch));
    assert!(captured_return_mechanism_matches_arch(
        &without_mechanism,
        &arch
    ));

    arch.spaces[0].word_size = 2;
    assert!(!captured_return_mechanism_matches_arch(&exact, &arch));
    assert!(captured_return_mechanism_matches_arch(
        &without_mechanism,
        &arch
    ));
}

#[test]
fn trusted_frame_pointer_validation_uses_only_exact_machine_facts() {
    let stack_pointer = CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset: 64,
        size: 8,
    };
    let frame_pointer = CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset: 72,
        size: 8,
    };
    let return_address = CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset: 80,
        size: 8,
    };
    let absent = SourceFunctionInterface::new_exact(
        b"trusted-frame-pointer".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [],
        r2source::SourceFunctionReturn::Void,
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(return_address))
    .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
    .expect("exact machine roles");
    let exact = absent
        .clone()
        .with_frame_pointer_storage(frame_pointer)
        .expect("explicit frame-pointer role");
    let mut arch = r2il::ArchSpec::new("controlled-frame-pointer");
    arch.addr_size = 8;
    arch.add_register(r2il::RegisterDef::new("opaque-a", return_address.offset, 8));
    arch.add_register(r2il::RegisterDef::new("opaque-b", stack_pointer.offset, 8));
    arch.add_register(r2il::RegisterDef::new("opaque-c", frame_pointer.offset, 8));

    assert!(captured_frame_pointer_storage_matches_arch(&exact, &arch));
    assert!(captured_frame_pointer_storage_matches_arch(&absent, &arch));
    assert!(!is_exact_top_level_address_register(
        &arch,
        CanonicalStorageId {
            space: CanonicalStorageSpace::Ram,
            ..frame_pointer
        },
        8,
    ));

    arch.registers[2].parent = Some("missing-parent".to_string());
    assert!(!captured_frame_pointer_storage_matches_arch(&exact, &arch));
    assert!(captured_frame_pointer_storage_matches_arch(&absent, &arch));
    arch.registers[2].parent = None;
    arch.addr_size = 4;
    assert!(!captured_frame_pointer_storage_matches_arch(&exact, &arch));
    assert!(captured_frame_pointer_storage_matches_arch(&absent, &arch));
}

#[test]
fn address_space_mapping_is_exact_and_collision_free() {
    use libsla::AddressSpaceType;

    let spaces = vec![
        controlled_space(1, "const", AddressSpaceType::Constant),
        controlled_space(2, "ram", AddressSpaceType::Processor),
        controlled_space(3, "register", AddressSpaceType::Processor),
        controlled_space(4, "unique", AddressSpaceType::Internal),
        controlled_space(5, "ab", AddressSpaceType::Processor),
        controlled_space(6, "ba", AddressSpaceType::Processor),
    ];
    let mut ctx = crate::context::LiftContext::new("controlled");
    let mapping =
        crate::sleigh::extract_address_space_map(&mut ctx, &spaces, AddressSpaceId::new(2))
            .expect("representable controlled address-space inventory");

    assert_eq!(mapping[&AddressSpaceId::new(1)], SpaceId::Const);
    assert_eq!(mapping[&AddressSpaceId::new(2)], SpaceId::Ram);
    assert_eq!(mapping[&AddressSpaceId::new(3)], SpaceId::Register);
    assert_eq!(mapping[&AddressSpaceId::new(4)], SpaceId::Unique);
    assert_eq!(mapping[&AddressSpaceId::new(5)], SpaceId::Custom(0));
    assert_eq!(mapping[&AddressSpaceId::new(6)], SpaceId::Custom(1));
    assert_ne!(
        mapping[&AddressSpaceId::new(5)],
        mapping[&AddressSpaceId::new(6)],
        "equal byte-sum names must not collide"
    );

    let ambiguous = vec![
        controlled_space(10, "ram", AddressSpaceType::Processor),
        controlled_space(11, "ram", AddressSpaceType::Processor),
    ];
    let mut ambiguous_ctx = crate::context::LiftContext::new("ambiguous");
    assert!(
        crate::sleigh::extract_address_space_map(
            &mut ambiguous_ctx,
            &ambiguous,
            AddressSpaceId::new(10),
        )
        .is_err(),
        "distinct Sleigh spaces that collapse to one r2il id are unrepresentable"
    );
}

#[test]
fn trusted_space_map_matches_exported_architecture() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 disassembler");
    let authority = disassembler
        .genuine_authority
        .as_ref()
        .expect("trusted profile authority");
    let spaces = disassembler.address_spaces();

    assert_eq!(spaces.len(), disassembler.spec().space_map.len());
    for space in spaces {
        let mapped = disassembler
            .translate_space(&space)
            .expect("every trusted source space is mapped");
        let exported = authority
            .arch_spec()
            .spaces
            .iter()
            .find(|candidate| candidate.name.as_str() == space.name.as_ref())
            .expect("mapped space must be exported in the ArchSpec");
        assert_eq!(mapped, exported.id);
    }
}

#[test]
fn function_layout_rejects_external_exits_inside_declared_ranges() {
    let range = GenuineFunctionBlockRange::new(0x1000, 0x20);
    assert!(GenuineFunctionLayout::new(b"revision".to_vec(), 0x1000, [range], [0x1010]).is_err());
}

#[test]
fn analysis_pcode_is_invalid_at_the_machine_lift_boundary() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 disassembler");
    let address = Address::new(
        disassembler.default_code_space(),
        PINNED_X86_CONDITIONAL_RETURN_ADDR,
    );

    for operation in [
        libsla::AnalysisOp::MultiEqual,
        libsla::AnalysisOp::CopyIndirect,
        libsla::AnalysisOp::PointerAdd,
        libsla::AnalysisOp::PointerSubcomponent,
        libsla::AnalysisOp::Cast,
        libsla::AnalysisOp::Insert,
        libsla::AnalysisOp::Extract,
        libsla::AnalysisOp::SignedExtract,
        libsla::AnalysisOp::SegmentOp,
    ] {
        let instruction = PcodeInstruction {
            address: address.clone(),
            op_code: OpCode::Analysis(operation),
            inputs: Vec::new(),
            output: None,
        };
        assert!(
            matches!(
                disassembler.translate_pcode_op(&instruction),
                Err(LiftError::Unsupported(_))
            ),
            "analysis operation {operation:?} must be refused at the machine lift boundary"
        );
    }
}

#[test]
fn callother_translation_rejects_ids_that_do_not_fit_r2il() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 disassembler");
    let constant_space = disassembler
        .address_spaces()
        .into_iter()
        .find(|space| space.space_type == libsla::AddressSpaceType::Constant)
        .expect("constant space");
    let invalid_userop = u64::from(u32::MAX) + 1;
    let instruction = PcodeInstruction {
        address: Address::new(
            disassembler.default_code_space(),
            PINNED_X86_CONDITIONAL_RETURN_ADDR,
        ),
        op_code: OpCode::Pseudo(PseudoOp::CallOther),
        inputs: vec![VarnodeData::new(
            Address::new(constant_space, invalid_userop),
            8,
        )],
        output: None,
    };

    let error = disassembler
        .translate_pcode_op(&instruction)
        .expect_err("oversized CallOther id must be refused");
    assert_eq!(
        error.to_string(),
        format!("Unsupported feature: Sleigh CALLOTHER id does not fit r2il: {invalid_userop}")
    );
}

#[test]
fn fixed_ram_copy_is_canonical_memory_io() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 disassembler");
    let ram_space = disassembler.default_code_space();
    let register_space = disassembler
        .address_spaces()
        .into_iter()
        .find(|space| space.name == "register")
        .expect("register space");
    let address_size = u32::try_from(ram_space.address_size).expect("r2il address size");
    let address = Address::new(ram_space.clone(), PINNED_X86_CONDITIONAL_RETURN_ADDR);
    let write = PcodeInstruction {
        address: address.clone(),
        op_code: OpCode::Copy,
        inputs: vec![VarnodeData::new(Address::new(register_space.clone(), 0), 4)],
        output: Some(VarnodeData::new(Address::new(ram_space.clone(), 0x4000), 4)),
    };
    let read = PcodeInstruction {
        address,
        op_code: OpCode::Copy,
        inputs: vec![VarnodeData::new(Address::new(ram_space, 0x4000), 4)],
        output: Some(VarnodeData::new(Address::new(register_space, 0), 4)),
    };

    let ops = [write, read]
        .iter()
        .map(|op| {
            disassembler
                .translate_pcode_op(op)
                .expect("fixed RAM copy translation")
                .expect("a copy translates to one operation")
        })
        .collect::<Vec<_>>();
    let mut next_temp = 0;
    assert_eq!(
        translate::canonicalize_memory_operands(ops, address_size, &mut next_temp),
        vec![
            R2ILOp::Store {
                space: SpaceId::Ram,
                addr: Varnode::constant(0x4000, address_size),
                val: Varnode::register(0, 4),
                ordering: r2il::AccessOrdering::Plain,
            },
            R2ILOp::Load {
                dst: Varnode::register(0, 4),
                space: SpaceId::Ram,
                addr: Varnode::constant(0x4000, address_size),
                ordering: r2il::AccessOrdering::Plain,
            },
        ]
    );
    assert_eq!(next_temp, 0);
}

#[test]
fn fixed_value_pcode_uses_the_typed_sleigh_translation() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 disassembler");
    let address_spaces = disassembler.address_spaces();
    let constant_space = address_spaces
        .iter()
        .find(|space| space.space_type == libsla::AddressSpaceType::Constant)
        .expect("constant space")
        .clone();
    let register_space = address_spaces
        .iter()
        .find(|space| space.name == "register")
        .expect("register space")
        .clone();
    let address = Address::new(
        disassembler.default_code_space(),
        PINNED_X86_CONDITIONAL_RETURN_ADDR,
    );
    let copy = PcodeInstruction {
        address: address.clone(),
        op_code: OpCode::Copy,
        inputs: vec![VarnodeData::new(
            Address::new(constant_space.clone(), 42),
            8,
        )],
        output: Some(VarnodeData::new(Address::new(register_space.clone(), 0), 8)),
    };
    let add = PcodeInstruction {
        address,
        op_code: OpCode::Int(IntOp::Add),
        inputs: vec![
            VarnodeData::new(Address::new(register_space.clone(), 0), 4),
            VarnodeData::new(Address::new(constant_space, 1), 4),
        ],
        output: Some(VarnodeData::new(Address::new(register_space, 0), 4)),
    };

    assert_eq!(
        disassembler
            .translate_pcode_op(&copy)
            .expect("COPY translation"),
        Some(R2ILOp::Copy {
            dst: Varnode::register(0, 8),
            src: Varnode::constant(42, 8),
        })
    );
    assert_eq!(
        disassembler
            .translate_pcode_op(&add)
            .expect("INT_ADD translation"),
        Some(R2ILOp::IntAdd {
            dst: Varnode::register(0, 4),
            a: Varnode::register(0, 4),
            b: Varnode::constant(1, 4),
        })
    );
}

/// A Windows AArch64 program runs under the v8A language, the one whose definition names a Windows compiler.
#[cfg(feature = "arm")]
#[test]
fn a_windows_aarch64_machine_carries_the_windows_compiler_specification() {
    let windows = embedded_program_machine("aarch64", ByteOrder::LITTLE, true).expect("v8A");
    assert_eq!(
        windows.compiler_spec_of("windows"),
        Some(sleigh_config::processor_aarch64::CSPEC_AARCH64_WIN)
    );
    // Both languages name Go's toolchain.
    assert!(windows.compiler_spec_of("golang").is_some());
}

/// The AppleSilicon decoder runs under v8A's compilers: since GP-3139 its own default is Apple's
/// variadic convention (AARCH64_apple.cspec), which an ELF's toolchain does not follow.
#[cfg(feature = "arm")]
#[test]
fn an_aarch64_machine_carries_the_v8a_compiler_specifications() {
    let usual = embedded_machine("aarch64").expect("AppleSilicon");
    assert_eq!(
        usual.compiler_spec,
        sleigh_config::processor_aarch64::CSPEC_AARCH64
    );
    assert_ne!(
        usual.compiler_spec,
        sleigh_config::processor_aarch64::CSPEC_AARCH64_APPLE
    );
    assert!(usual.compiler_spec_of("golang").is_some());
    // Apple's is there for a Mach-O to choose; v8A, a PE's language, names none.
    assert_eq!(
        usual.compiler_spec_of("apple"),
        Some(sleigh_config::processor_aarch64::CSPEC_AARCH64_APPLE)
    );
    let v8a = embedded_program_machine("aarch64", ByteOrder::LITTLE, true).expect("v8A");
    assert_eq!(v8a.compiler_spec_of("apple"), None);
}

/// The walk's machine and the trusted lift read one parse of the specification on a thread.
#[cfg(feature = "x86")]
#[test]
fn an_embedded_machine_shares_the_trusted_profile_s_parse() {
    let machine = embedded_machine("x86-64").expect("x86-64");
    let trusted =
        Disassembler::shared_trusted_profile(TrustedSleighProfile::X86_64).expect("trusted");
    assert!(machine.disasm.shares_loaded_specification(&trusted));
}

/// The x86-64 processor spec marks Ghidra's SIMD scratch `hidden`; machine registers stay unmarked.
#[cfg(feature = "x86")]
#[test]
fn the_processor_spec_marks_hidden_registers() {
    let disassembler = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64)
        .expect("trusted x86-64 specification");
    let arch = disassembler.arch_spec();
    let hidden = |name: &str| arch.get_register(name).expect(name).hidden;
    assert!(hidden("xmmTmp1") && hidden("xmmTmp2_Qa"));
    assert!(!hidden("RAX") && !hidden("AF"));
    let scratch = register_varnode(declared_register_storage(arch, "xmmTmp1"));
    assert!(disassembler.hides_register(&scratch));
    assert!(
        !disassembler.hides_register(&register_varnode(declared_register_storage(arch, "RAX")))
    );
}

/// Each instruction of `bytes` at `addr` lifted one after another, as a walk lifts a run: the
/// window past the run's bytes is the zero fill a block lift reads there too.
fn walked_run(disassembler: &Disassembler, bytes: &[u8], addr: u64) -> Vec<LiftedInstruction> {
    walked_run_before(disassembler, bytes, addr, &[])
}

/// [`walked_run`] in an image holding `tail` past the run, which the walk's window reads.
fn walked_run_before(
    disassembler: &Disassembler,
    bytes: &[u8],
    addr: u64,
    tail: &[u8],
) -> Vec<LiftedInstruction> {
    let image = [bytes, tail].concat();
    let (mut parts, mut at, mut after) = (Vec::new(), 0, None);
    while at < bytes.len() {
        let mut window = image[at..].to_vec();
        window.resize(16, 0);
        let one = (disassembler.lift_instruction(&window, addr + at as u64, after.as_ref()))
            .expect("the run decodes");
        let size = one.instruction.block().size as usize;
        assert!(size > 0, "a lift at {at:#x} consumes no bytes");
        at += size;
        after = Some(one.continuation);
        parts.push(one.instruction);
    }
    parts
}

/// A run a walk lifts instruction by instruction joins into the block lift of its bytes, under that
/// block lift's own session: a capture of the bytes takes it and decodes nothing (D716).
#[cfg(feature = "x86")]
#[test]
fn a_walked_run_joins_into_the_block_lift_of_its_bytes() {
    let (bytes, addr) = (
        PINNED_X86_CONDITIONAL_RETURN_BYTES,
        PINNED_X86_CONDITIONAL_RETURN_ADDR,
    );
    let machine = embedded_machine("x86-64").expect("x86-64");
    let walked = WalkedBlock::join(walked_run(&machine.disasm, bytes, addr));
    let walked = walked.genuine_block().expect("a genuine run");
    let block =
        (machine.disasm.lift_genuine_block(bytes, addr, bytes.len())).expect("a block lift");
    assert!(walked.authority().same_session(block.authority()));
    assert_eq!(walked.block().ops, block.block().ops);
    assert_eq!(walked.block().instructions, block.block().instructions);
    assert_eq!(walked.instruction_spans(), block.instruction_spans());
    assert_eq!(walked.source_bytes(), block.source_bytes());
}

/// A walk decodes a block's end with the image's next bytes, a block lift with zeros: whatever
/// follows, the walked run is the block lift of the bytes it decoded (D716).
#[cfg(feature = "x86")]
#[test]
fn a_walked_run_is_the_block_lift_whatever_bytes_follow_it() {
    // push rbp; mov rbp, rsp; nop; fwait
    const RUN: [u8; 6] = [0x55, 0x48, 0x89, 0xe5, 0x90, 0x9b];
    let tails: [&[u8]; 5] = [
        &[0xd9, 0x38],
        &[0xff; 16],
        &[0x0f; 16],
        &[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
        &[0xdb, 0xe3],
    ];
    let machine = embedded_machine("x86-64").expect("x86-64");
    let mut sizes = Vec::new();
    for tail in tails {
        let walked = WalkedBlock::join(walked_run_before(&machine.disasm, &RUN, 0x1000, tail));
        let bytes = walked.bytes().to_vec();
        sizes.push(bytes.len());
        let walked = walked.genuine_block().expect("a genuine run");
        let block = (machine
            .disasm
            .lift_genuine_block(&bytes, 0x1000, bytes.len()))
        .expect("a block lift");
        assert_eq!(walked.block().ops, block.block().ops, "tail {tail:02x?}");
        assert_eq!(walked.block().instructions, block.block().instructions);
        assert_eq!(walked.instruction_spans(), block.instruction_spans());
    }
    // `9b d9 38` is `fstcw [rax]` and `9b db e3` is `finit`: those tails are decoded into the run.
    assert_eq!(sizes, [8, 6, 6, 6, 8]);
}

/// A walked block lifts a capture only as one certifying session's run of that profile with no gap:
/// a missing instruction, another session's or an unattested lift mint none (D716).
#[cfg(feature = "x86")]
#[test]
fn a_walked_block_is_genuine_only_as_one_session_s_unbroken_run() {
    let (bytes, addr) = (
        PINNED_X86_CONDITIONAL_RETURN_BYTES,
        PINNED_X86_CONDITIONAL_RETURN_ADDR,
    );
    let one = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64).expect("one");
    let other = Disassembler::from_trusted_profile(TrustedSleighProfile::X86_64).expect("other");
    let parts = walked_run(&one, bytes, addr);
    let lifts = |parts| WalkedBlock::join(parts).lifts_capture(TrustedSleighProfile::X86_64);
    assert!(lifts(parts.clone()));
    let joined = WalkedBlock::join(parts.clone());
    assert!(
        !joined.lifts_capture(TrustedSleighProfile::X86),
        "another profile"
    );
    let mut gapped = parts.clone();
    gapped.remove(1);
    assert!(!lifts(gapped), "a gap");
    let mut mixed = parts.clone();
    let last = mixed.pop().expect("an instruction");
    let tail = walked_run(&other, last.bytes(), last.block().addr);
    mixed.extend(tail);
    assert!(!lifts(mixed), "two sessions");
    let mut unattested = parts;
    let last = unattested.pop().expect("an instruction");
    let bare = LiftedInstruction::unattested(last.block().clone(), last.bytes().to_vec());
    unattested.push(bare);
    assert!(!lifts(unattested), "an unattested lift");
}

/// Thumb's `it eq` commits the next instruction's condition, which a lift of those bytes alone lacks:
/// that run is no genuine block (D716). `bx lr` past it is back in the specification's context (B2).
#[cfg(feature = "arm")]
#[test]
fn an_instruction_after_committed_context_joins_no_genuine_block() {
    // cmp r0, #0; it eq; moveq r0, #1; bx lr
    const IT_BLOCK: [u8; 8] = [0x00, 0x28, 0x08, 0xbf, 0x01, 0x20, 0x70, 0x47];
    let thumb =
        Disassembler::shared_trusted_profile(TrustedSleighProfile::ArmThumbLe).expect("Thumb");
    let parts = walked_run(&thumb, &IT_BLOCK, 0x1000);
    let attested = parts.iter().map(|part| part.authority.is_some());
    assert_eq!(attested.collect::<Vec<_>>(), [true, false, false, true]);
    let thumb_lifts =
        |parts| WalkedBlock::join(parts).lifts_capture(TrustedSleighProfile::ArmThumbLe);
    assert!(!thumb_lifts(parts));
    // Decoded from a fresh context, the instruction before the commit is genuine on its own.
    let first = walked_run(&thumb, &IT_BLOCK[..2], 0x1000);
    assert!(thumb_lifts(first));
}

/// One function's blocks walked on two threads, one whose decoder first committed an `it`, are the
/// blocks one thread walks: one session, the same lift, which `walked_lifts` joins (D716, D719).
#[cfg(feature = "arm")]
#[test]
fn blocks_walked_on_two_threads_are_one_thread_s_walk() {
    // cmp r0, #0; it eq; moveq r0, #1; bx lr
    const IT_BLOCK: [u8; 8] = [0x00, 0x28, 0x08, 0xbf, 0x01, 0x20, 0x70, 0x47];
    // push {r7, lr}; mov r7, sp | movs r0, #1; pop {r7, pc}
    const BLOCKS: [(u64, [u8; 4]); 2] = [
        (0x1000, [0x80, 0xb5, 0x6f, 0x46]),
        (0x1004, [0x01, 0x20, 0x80, 0xbd]),
    ];
    let walk = |(addr, bytes): (u64, [u8; 4]), committed_first: bool| {
        let thumb =
            Disassembler::shared_trusted_profile(TrustedSleighProfile::ArmThumbLe).expect("Thumb");
        if committed_first {
            // The `it` at the block's own address commits context in this thread's decoder.
            let committed = walked_run(&thumb, &IT_BLOCK, addr);
            assert!(committed.iter().any(|part| part.authority.is_none()));
        }
        let walked = WalkedBlock::join(walked_run(&thumb, &bytes, addr));
        let genuine = walked.genuine_block().expect("a genuine block");
        let block = (thumb.lift_genuine_block(&bytes, addr, bytes.len())).expect("a block lift");
        assert_eq!(genuine.block().ops, block.block().ops);
        genuine
    };
    let one: Vec<_> = BLOCKS.iter().map(|block| walk(*block, false)).collect();
    let two: Vec<_> = std::thread::scope(|scope| {
        let threads = [
            scope.spawn(|| walk(BLOCKS[0], false)),
            scope.spawn(|| walk(BLOCKS[1], true)),
        ];
        threads
            .map(|thread| thread.join().expect("a walking thread"))
            .into()
    });
    assert!(
        two[0].authority().same_session(two[1].authority()),
        "one session"
    );
    for (ours, theirs) in two.iter().zip(&one) {
        assert!(ours.authority().same_session(theirs.authority()));
        assert_eq!(ours.block().ops, theirs.block().ops);
        assert_eq!(ours.block().instructions, theirs.block().instructions);
        assert_eq!(ours.instruction_spans(), theirs.instruction_spans());
        assert_eq!(ours.source_bytes(), theirs.source_bytes());
    }
}

/// `profile as usize` indexes the per-profile specification cells: each embedded profile, in order.
#[test]
fn each_embedded_profile_indexes_its_own_specification_cell() {
    let embedded = TrustedSleighProfile::embedded();
    assert_eq!(embedded.len(), TrustedSleighProfile::COUNT);
    for (index, profile) in embedded.into_iter().enumerate() {
        assert_eq!(profile as usize, index, "{profile:?}");
    }
}

/// Each of the three decode paths counts one decode: a query that decodes nothing is told by it.
#[test]
fn each_decode_path_counts_one_decode() {
    let x86 = Disassembler::shared_trusted_profile(TrustedSleighProfile::X86_64).expect("x86-64");
    let mut bytes = vec![0x88, 0xd8];
    bytes.resize(Disassembler::MIN_BYTES, 0x90);
    let counted = |run: &dyn Fn()| {
        let before = super::decodes_here();
        run();
        super::decodes_here() - before
    };
    let lift = || drop(x86.lift(&bytes, 0x1000).expect("a lift"));
    let decode = || drop(x86.decode(&bytes, 0x1000, None).expect("a decode"));
    let native = || drop(x86.disasm_native(&bytes, 0x1000).expect("a spelling"));
    assert_eq!([counted(&lift), counted(&decode), counted(&native)], [1; 3]);
}
