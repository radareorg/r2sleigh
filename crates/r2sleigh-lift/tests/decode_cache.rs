//! A decode reads the bytes it is handed, even where Sleigh parsed other bytes at the same address.

#![cfg(all(feature = "x86", feature = "sleigh-config"))]

fn lifted(disasm: &r2sleigh_lift::Disassembler, code: &[u8], at: u64) -> u32 {
    let mut window = code.to_vec();
    window.resize(16, 0);
    disasm.lift(&window, at).expect("lift").size
}

#[test]
fn a_patched_instruction_is_parsed_again() {
    let machine = r2sleigh_lift::embedded_machine("x86-64").expect("x86-64 machine");
    let at = 0x1000;
    // xor eax, eax; then nop and mov eax, 1 written over it.
    assert_eq!(lifted(&machine.disasm, &[0x31, 0xc0], at), 2);
    assert_eq!(lifted(&machine.disasm, &[0x90], at), 1);
    assert_eq!(lifted(&machine.disasm, &[0xb8, 0x01, 0, 0, 0], at), 5);
    assert_eq!(lifted(&machine.disasm, &[0x31, 0xc0], at), 2);
}

/// A spelling between two lifts of one MIPS branch leaves the second whole: its delay slot is parsed
/// in a slot of its own, however far the parse cache has turned.
#[cfg(feature = "mips")]
#[test]
fn a_query_between_two_lifts_of_a_branch_keeps_its_transfer() {
    let profile = r2sleigh_lift::TrustedSleighProfile::Mips32Be;
    let mips = r2sleigh_lift::Disassembler::shared_trusted_profile(profile).expect("mips");
    let nop = [0u8; 32];
    let nops = |from: u64, count: u64| {
        for index in 0..count {
            mips.lift(&nop, from + 4 * index).expect("a nop lifts");
        }
    };
    let transfers = [
        ("jal", [0x0c, 0x00, 0x10, 0x00]),
        ("jr ra", [0x03, 0xe0, 0x00, 0x08]),
        ("b", [0x10, 0x00, 0x00, 0x03]),
    ];
    for (name, word) in transfers {
        let mut code = [word, [0x24, 0x02, 0x00, 0x01]].concat();
        code.resize(32, 0);
        for turned in 0..16 {
            let first = mips.lift(&code, 0x1000).expect(name).ops;
            nops(0x1100, 9);
            mips.disasm_native(&code, 0x1000).expect(name);
            nops(0x1010, turned);
            let second = mips.lift(&code, 0x1000).expect(name).ops;
            assert_eq!(first, second, "{name} after {turned} other decodes");
        }
    }
}
