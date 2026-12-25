//! What only a certified return's control or a direct call's spelled target reads (D780).

use super::super::*;
use super::*;

/// The instruction `artifact` spells `index`th at `addr`.
fn at(artifact: &SsaArtifact, addr: u64, index: usize) -> InstId {
    (artifact.graph().inst_spelled_at(addr, index)).expect("an instruction")
}

/// `r16 = rdi + 8; [0x5000] = r16 where `stored`; return r16`: a computed return address.
fn returned_through_a_copy(stored: bool) -> SsaArtifact {
    let mut block = R2ILBlock::new(0x6150, 4);
    block.push(R2ILOp::IntAdd {
        dst: Varnode::register(16, 8),
        a: Varnode::register(8, 8),
        b: Varnode::constant(8, 8),
    });
    if stored {
        block.push(R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: SpaceId::Ram,
            addr: Varnode::constant(0x5000, 8),
            val: Varnode::register(16, 8),
        });
    }
    block.push(R2ILOp::Return {
        target: Varnode::register(16, 8),
    });
    SsaArtifact::for_decompile_with_interface(
        &[block],
        Some(&return_boundary_arch()),
        preserved_stack_interface(),
    )
    .expect("return-address artifact")
}

/// The definition of a return address the return alone reads is a carrier; the return is not.
#[test]
fn a_return_address_only_the_return_reads_is_control_only() {
    let artifact = returned_through_a_copy(false);
    let carriers = &artifact.certificates().return_control_carriers;
    let boundary = (artifact.facts().boundaries.returns.values().next()).expect("a return");
    let address = boundary
        .return_address
        .expect("the declared return address");
    let def = artifact
        .graph()
        .def_inst(address.value)
        .expect("its definition");
    assert_eq!(carriers.iter().collect::<Vec<_>>(), [def]);
    let machine = &artifact.certificates().machine_return_control_by_inst;
    assert!(
        !machine.contains(def),
        "only the transfer site makes it a carrier"
    );
    assert!(
        !carriers.contains(at(&artifact, 0x6150, 1)),
        "the return is no carrier"
    );
    assert!(
        artifact
            .certificates()
            .direct_call_target_carriers
            .is_empty()
    );
}

/// A return address a store also reads is no carrier: the store renders it.
#[test]
fn a_return_address_read_elsewhere_carries_more_than_control() {
    let artifact = returned_through_a_copy(true);
    assert!(artifact.certificates().return_control_carriers.is_empty());
}

/// A machine return control's absorbed reload is a carrier, as its certificate states.
#[test]
fn a_machine_return_controls_reload_is_a_carrier() {
    let sp = Varnode::register(32, 8);
    let ra = Varnode::register(16, 8);
    let mut block = R2ILBlock::new(0x60c0, 4);
    block.push(R2ILOp::Load {
        ordering: r2il::AccessOrdering::Plain,
        dst: ra.clone(),
        space: SpaceId::Ram,
        addr: sp.clone(),
    });
    block.push(R2ILOp::IntAdd {
        dst: sp.clone(),
        a: sp,
        b: Varnode::constant(8, 8),
    });
    block.push(R2ILOp::Return { target: ra });
    let artifact = SsaArtifact::for_decompile_with_interface(
        &[block],
        Some(&return_boundary_arch()),
        preserved_stack_interface(),
    )
    .expect("stack return-control artifact");
    let carriers = &artifact.certificates().return_control_carriers;
    assert!(carriers.contains(at(&artifact, 0x60c0, 0)), "the reload");
    assert!(
        !carriers.contains(at(&artifact, 0x60c0, 1)),
        "the stack adjustment"
    );
}

/// `r40 = 0x401000 + 0x239 (r8 + 0x239 where `indirect`); call r40; return`.
fn called_through_a_sum(indirect: bool) -> SsaArtifact {
    let mut call = R2ILBlock::new(0x1300, 4);
    call.push(R2ILOp::IntAdd {
        dst: Varnode::register(40, 8),
        a: match indirect {
            true => Varnode::register(8, 8),
            false => Varnode::constant(0x401000, 8),
        },
        b: Varnode::constant(0x239, 8),
    });
    call.push(R2ILOp::Call {
        target: Varnode::register(40, 8),
    });
    let mut exit = R2ILBlock::new(0x1304, 4);
    exit.push(R2ILOp::Return {
        target: Varnode::constant(0, 8),
    });
    SsaArtifact::for_decompile(&[call, exit], None).expect("call artifact")
}

/// A direct call's target computed only for the call: its producer renders nothing.
#[test]
fn a_direct_call_targets_producer_is_a_carrier() {
    let artifact = called_through_a_sum(false);
    let certificate = (artifact.certificates().callsites.values().next()).expect("a callsite");
    assert_eq!(certificate.direct_target, Some(0x401239));
    let carriers = &artifact.certificates().direct_call_target_carriers;
    assert_eq!(
        carriers.iter().collect::<Vec<_>>(),
        artifact
            .graph()
            .def_inst(certificate.target)
            .into_iter()
            .collect::<Vec<_>>()
    );
    assert!(!carriers.is_empty() && !carriers.contains(certificate.at));
    assert!(artifact.certificates().return_control_carriers.is_empty());
}

/// An indirect call's target is a value the program computed: no carrier.
#[test]
fn an_indirect_call_target_is_no_carrier() {
    let artifact = called_through_a_sum(true);
    let certificate = (artifact.certificates().callsites.values().next()).expect("a callsite");
    assert_eq!(certificate.direct_target, None);
    assert!(
        artifact
            .certificates()
            .direct_call_target_carriers
            .is_empty()
    );
}
