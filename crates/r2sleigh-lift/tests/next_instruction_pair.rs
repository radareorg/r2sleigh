//! `inst_next2` decodes the following instruction through the decoder asking, never through the
//! shared specification, which refuses to decode: no vendored language uses it (D719).

use libsla::{Address, GhidraSleigh, GhidraSpecification, InstructionBytes, Sleigh, VarnodeData};
use std::sync::Arc;

/// One-byte instructions: `0x01` writes the address after the next instruction to `r0`.
const LANGUAGE: &str = r#"
define endian=little;
define alignment=1;
define space ram type=ram_space size=4 default;
define space register type=register_space size=4;
define register offset=0 size=4 [ r0 r1 ];
define token instr(8) op = (0,7);
:skip is op=0x01 { r0 = inst_next2; }
:wide is op=0x02; op { r1 = 0; }
:nop is op=0x00 { r1 = 0; }
"#;

fn specification() -> Arc<GhidraSpecification> {
    let directory = std::env::temp_dir().join(format!("r2sleigh-next2-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("a scratch directory");
    let (source, compiled) = (directory.join("next2.slaspec"), directory.join("next2.sla"));
    std::fs::write(&source, LANGUAGE).expect("the language is written");
    sleigh_compiler::SleighCompiler::default()
        .compile(&source, &compiled)
        .expect("the language compiles");
    let sla = std::fs::read(&compiled).expect("the compiled language");
    std::fs::remove_dir_all(&directory).expect("the scratch directory is removed");
    let specification = GhidraSleigh::builder()
        .processor_spec("<processor_spec></processor_spec>")
        .expect("a processor specification")
        .specification(sla)
        .expect("the specification loads");
    Arc::new(specification)
}

/// The constant `skip` at `address` writes to `r0`, decoded with `next` following it.
fn next2(specification: &Arc<GhidraSpecification>, address: u64, next: u8) -> u64 {
    let mut sleigh = GhidraSleigh::new(Arc::clone(specification)).expect("a decoder");
    let bytes = InstructionBytes::new([vec![0; address as usize], vec![0x01, next, 0, 0]].concat());
    let space = sleigh.default_code_space();
    let pcode = sleigh
        .disassemble_pcode(
            &bytes,
            Address {
                offset: address,
                address_space: space,
            },
            &libsla::DecodeContext::SPECIFICATION,
        )
        .expect("`skip` decodes");
    let [copy] = pcode.instructions.as_slice() else {
        panic!("one operation: {:?}", pcode.instructions);
    };
    let [VarnodeData { address, .. }] = copy.inputs.as_slice() else {
        panic!("one input: {copy:?}");
    };
    address.offset
}

#[test]
fn the_next_instruction_pair_is_decoded_by_the_asking_decoder() {
    let specification = specification();
    assert_eq!(next2(&specification, 0x10, 0x00), 0x12, "skip; nop");
    assert_eq!(next2(&specification, 0x10, 0x02), 0x13, "skip; wide");
    // Two threads' decoders of the one specification, each at its own address.
    std::thread::scope(|scope| {
        let wide = scope.spawn(|| next2(&specification, 0x20, 0x02));
        assert_eq!(next2(&specification, 0x30, 0x00), 0x32);
        assert_eq!(wide.join().expect("a decoding thread"), 0x23);
    });
}
