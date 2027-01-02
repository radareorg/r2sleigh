//! An `and` reads no byte the other operand is known to hold zero in (ROADMAP D1012,
//! doc/adr-byte-relation.md).

use crate::common;

use common::{BASE, Literal};
use r2engine::program::OpenProgram;

/// Each writes the low word of XMM1, and keeps of it what ESI holds: `word` its low word, so
/// nothing the caller left in XMM1 is read, and `wide` all four bytes.
const CODE: &[u8] = &[
    0x66, 0x0f, 0xc4, 0xcf, 0x00, // 1000 pinsrw xmm1, edi, 0
    0x0f, 0xb7, 0xf6, // 1005 movzx esi, si
    0x66, 0x0f, 0x6e, 0xd6, // 1008 movd xmm2, esi
    0x66, 0x0f, 0xdb, 0xca, // 100c pand xmm1, xmm2
    0x66, 0x0f, 0x7e, 0xc8, // 1010 movd eax, xmm1
    0xc3, // 1014 ret
    0x90, 0x90, 0x90, // 1015 nop
    0x66, 0x0f, 0xc4, 0xcf, 0x00, // 1018 pinsrw xmm1, edi, 0
    0x66, 0x0f, 0x6e, 0xd6, // 101d movd xmm2, esi
    0x66, 0x0f, 0xdb, 0xca, // 1021 pand xmm1, xmm2
    0x66, 0x0f, 0x7e, 0xc8, // 1025 movd eax, xmm1
    0xc3, // 1029 ret
];

const FUNCTIONS: &[(&str, u64, u64)] = &[("word", BASE, 0x15), ("wide", BASE + 0x18, 0x12)];

#[test]
fn a_register_read_only_where_the_other_operand_is_zero_is_no_parameter() {
    let mut open = OpenProgram::of(Literal::of_code(CODE, FUNCTIONS));
    open.analyse_program().expect("it surveys");
    for (name, at, parameters) in [("word", BASE, 2), ("wide", BASE + 0x18, 4)] {
        let text = open.rendered(at).expect("it renders");
        let text = text.response.output.into_text();
        let header = (text.lines()).find(|line| line.contains(&format!(" {name}(")));
        let header = header.unwrap_or_else(|| panic!("no {name} in {text}"));
        assert_eq!(header.matches(',').count() + 1, parameters, "{header}");
    }
}
