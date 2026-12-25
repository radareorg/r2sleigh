//! The caller's stack slots a body only reads (doc/adr-frame-model.md, "Caller slots").

use super::super::*;
use super::*;
use crate::semantic::{CallerSlotSupply, CallerStackSlotCertificate};
use std::collections::BTreeMap;

const SP: u64 = 32;
const RA: u64 = 16;

fn storage(offset: u64) -> CanonicalStorageId {
    CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset,
        size: 8,
    }
}

/// `dst = [sp + offset]`, the address in its own temporary.
fn load(ops: &mut Vec<R2ILOp>, offset: u64, dst: Varnode) {
    let address = make_unique(0x100 + offset, 8);
    ops.push(R2ILOp::IntAdd {
        dst: address.clone(),
        a: make_reg(SP, 8),
        b: make_const(offset, 8),
    });
    ops.push(R2ILOp::Load {
        dst,
        space: SpaceId::Ram,
        addr: address,
        ordering: r2il::AccessOrdering::Plain,
    });
}

/// A stacked-return body that reads [sp+8], [sp+16] and [sp+24] after writing [sp+24], then
/// returns through [sp]; the interface admits a stack parameter at +16.
fn caller_slots() -> BTreeMap<i64, CallerSlotSupply> {
    let artifact = caller_slots_artifact();
    (artifact.certificates().caller_stack_slots.values())
        .map(
            |CallerStackSlotCertificate {
                 entry_offset,
                 supply,
             }| (*entry_offset, *supply),
        )
        .collect()
}

/// `caller_slots`' body, its stack formal checked.
fn caller_slots_artifact() -> SsaArtifact {
    let mut arch = ArchSpec::new("x86-64");
    arch.addr_size = 8;
    arch.add_register(RegisterDef::new("rax", 0, 8));
    arch.add_register(RegisterDef::new("rdi", 8, 8));
    arch.add_register(RegisterDef::new("rip", RA, 8));
    arch.add_register(RegisterDef::new("rsp", SP, 8));
    let mut ops = Vec::new();
    let written = make_unique(0x300, 8);
    ops.push(R2ILOp::IntAdd {
        dst: written.clone(),
        a: make_reg(SP, 8),
        b: make_const(24, 8),
    });
    ops.push(R2ILOp::Store {
        space: SpaceId::Ram,
        addr: written,
        val: make_reg(8, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    load(&mut ops, 8, make_unique(0x400, 8));
    load(&mut ops, 16, make_unique(0x408, 8));
    load(&mut ops, 24, make_unique(0x410, 8));
    let sum = make_unique(0x418, 8);
    ops.push(R2ILOp::IntAdd {
        dst: sum.clone(),
        a: make_unique(0x400, 8),
        b: make_unique(0x408, 8),
    });
    ops.push(R2ILOp::IntAdd {
        dst: make_reg(0, 8),
        a: sum,
        b: make_unique(0x410, 8),
    });
    let body = ops.len();
    load(&mut ops, 0, make_reg(RA, 8));
    ops.push(R2ILOp::IntAdd {
        dst: make_reg(SP, 8),
        a: make_reg(SP, 8),
        b: make_const(8, 8),
    });
    ops.push(R2ILOp::Return {
        target: make_reg(RA, 8),
    });
    let mut block = R2ILBlock::new(0x1000, 16);
    let count = ops.len();
    block.ops = ops;
    // The body is one instruction and each load another, as the temporaries they pass require.
    for index in 0..count {
        let instruction = match index {
            _ if index < body => 0x1000,
            _ if index < body + 2 => 0x1004,
            _ => 0x1008 + 4 * (index - body - 2) as u64,
        };
        block.stamp_instruction(index, instruction);
    }
    let interface = SourceFunctionInterface::new_exact(
        b"caller-slots".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [SourceAbiParameterSpec::on_stack(
            0,
            16,
            8,
            crate::SourceSlot::stack(0),
        )],
        SourceFunctionReturn::Register {
            storage: storage(0),
        },
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(storage(RA)))
    .and_then(|interface| interface.with_stack_pointer_storage(storage(SP)))
    .and_then(|interface| interface.with_exact_stacked_return(0, 8, 8, 8))
    .expect("stacked-return interface");
    let convention = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
        .result(r2source::convention::SlotClass::Integer, storage(0))
        .stack(8, 8)
        .preserved([storage(SP)])
        .conventions();
    let artifact = SsaArtifact::for_decompile_with(
        &[block],
        DecompileInputs {
            arch: Some(&crate::Arch::from(arch.clone())),
            function_interface: Some(interface),
            machine_roles: SourceMachineRoles::new(Some(storage(RA)), Some(storage(SP)))
                .expect("machine roles"),
            conventions: Some(convention),
            ..Default::default()
        },
    )
    .expect("artifact");
    let formal = artifact
        .facts()
        .boundaries
        .parameters
        .get(&0)
        .expect("the stack formal");
    assert!(
        matches!(
            formal.home,
            crate::semantic::FormalHome::Frame {
                offset: 16,
                bytes: 8,
                ..
            }
        ),
        "{formal:?}"
    );
    artifact
}

#[test]
fn caller_slots_name_the_unadmitted_argument_the_formal_and_the_return_address() {
    let slots = caller_slots();
    // +8: the argument area, at no parameter the interface admits.
    assert_eq!(
        slots.get(&8),
        Some(&CallerSlotSupply::UnadmittedArgument),
        "{slots:?}"
    );
    // +0: the slot the call pushed the return address into.
    assert_eq!(
        slots.get(&0),
        Some(&CallerSlotSupply::HeldFromEntry),
        "{slots:?}"
    );
    // +16: the admitted stack parameter, its formal read whole; +24: written before it is read.
    assert_eq!(
        slots.get(&16),
        Some(&CallerSlotSupply::Formal(0)),
        "{slots:?}"
    );
    assert!(!slots.contains_key(&24), "{slots:?}");
}

/// The return-address slot the body reads and never writes is the one a return's address comes from.
#[test]
fn the_read_only_return_address_slot_is_the_one_at_entry_offset_zero() {
    let artifact = caller_slots_artifact();
    let slot = artifact.read_only_return_address_slot().expect("the slot");
    assert_eq!(artifact.entry_stack_offset(slot), Some(0));
    assert!(artifact.return_address_stack_object(slot));
}

/// A body that writes the return-address slot has no read-only one.
#[test]
fn a_written_return_address_slot_is_not_read_only() {
    let mut block = R2ILBlock::new(0x1000, 4);
    block.push(R2ILOp::Store {
        space: SpaceId::Ram,
        addr: make_reg(SP, 8),
        val: make_const(0x1234, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::Load {
        dst: make_reg(RA, 8),
        space: SpaceId::Ram,
        addr: make_reg(SP, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::Return {
        target: make_reg(RA, 8),
    });
    let artifact = stacked_return(block, []);
    assert_eq!(artifact.read_only_return_address_slot(), None);
}

const RDI: u64 = 8;
const RSI: u64 = 24;
const SCRATCH: u64 = 48;
const COUNT: u64 = 56;

/// `block` under a stacked return, the integer argument registers `rdi, rsi`, `al`'s stand-in as
/// the vector count, and an interface admitting `parameters` from `rdi`.
fn stacked_return(
    block: R2ILBlock,
    parameters: impl IntoIterator<Item = SourceAbiParameterSpec>,
) -> SsaArtifact {
    stacked_return_with(block, parameters, false)
}

fn stacked_return_with(
    block: R2ILBlock,
    parameters: impl IntoIterator<Item = SourceAbiParameterSpec>,
    variadic: bool,
) -> SsaArtifact {
    let mut arch = ArchSpec::new("x86-64");
    arch.addr_size = 8;
    for (name, offset) in [
        ("rax", 0),
        ("rdi", RDI),
        ("rip", RA),
        ("rsi", RSI),
        ("rsp", SP),
        ("r10", SCRATCH),
        ("count", COUNT),
    ] {
        arch.add_register(RegisterDef::new(name, offset, 8));
    }
    let interface = SourceFunctionInterface::new_exact(
        b"entry-registers".to_vec(),
        r2source::ConventionId::SysVAmd64,
        parameters,
        SourceFunctionReturn::Register {
            storage: storage(0),
        },
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(storage(RA)))
    .and_then(|interface| interface.with_stack_pointer_storage(storage(SP)))
    .and_then(|interface| interface.with_exact_stacked_return(0, 8, 8, 8))
    .map(|interface| match variadic {
        true => interface.with_variadic_tail(),
        false => interface,
    })
    .expect("stacked-return interface");
    let convention = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
        .arguments(
            r2source::convention::SlotClass::Integer,
            [storage(RDI), storage(RSI)],
        )
        .result(r2source::convention::SlotClass::Integer, storage(0))
        .stack(8, 8)
        .preserved([storage(SP)])
        .forms(|forms| forms.count_register = Some(storage(COUNT)))
        .conventions();
    SsaArtifact::for_decompile_with(
        &[block],
        DecompileInputs {
            arch: Some(&crate::Arch::from(arch)),
            function_interface: Some(interface),
            machine_roles: SourceMachineRoles::new(Some(storage(RA)), Some(storage(SP)))
                .expect("machine roles"),
            conventions: Some(convention),
            ..Default::default()
        },
    )
    .expect("artifact")
}

/// `rax = rdi + rsi + r10 + count`, then a stacked return: each read is an entry register.
fn entry_reads(variadic: bool) -> SsaArtifact {
    let mut block = R2ILBlock::new(0x1000, 4);
    let mut sum = make_reg(RDI, 8);
    for (index, read) in [RSI, SCRATCH, COUNT].into_iter().enumerate() {
        let dst = make_unique(0x100 + 8 * index as u64, 8);
        block.push(R2ILOp::IntAdd {
            dst: dst.clone(),
            a: sum,
            b: make_reg(read, 8),
        });
        sum = dst;
    }
    block.push(R2ILOp::Copy {
        dst: make_reg(0, 8),
        src: sum,
    });
    block.push(R2ILOp::Load {
        dst: make_reg(RA, 8),
        space: SpaceId::Ram,
        addr: make_reg(SP, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::IntAdd {
        dst: make_reg(SP, 8),
        a: make_reg(SP, 8),
        b: make_const(8, 8),
    });
    block.push(R2ILOp::Return {
        target: make_reg(RA, 8),
    });
    let rdi = SourceAbiParameterSpec::new(0, storage(RDI), crate::SourceSlot::integer(0));
    stacked_return_with(block, [rdi], variadic)
}

/// What the caller left in each entry register the body reads, by register.
fn supplies(artifact: &SsaArtifact) -> BTreeMap<u64, crate::EntryRegisterSupply> {
    let graph = artifact.graph();
    (0..graph.values.len() as u32)
        .map(crate::ValueId)
        .filter_map(|value| {
            let storage = graph.entry_storage(value)?;
            let supply = artifact.entry_register_supply(value)?;
            (storage.space == CanonicalStorageSpace::Register).then_some((storage.offset, supply))
        })
        .collect()
}

#[test]
fn an_entry_register_is_an_unadmitted_argument_or_held() {
    use crate::EntryRegisterSupply::{HeldFromEntry, UnadmittedArgument};
    let artifact = entry_reads(false);
    let supplies = supplies(&artifact);
    assert_eq!(
        supplies.get(&RSI),
        Some(&UnadmittedArgument),
        "{supplies:?}"
    );
    assert_eq!(
        supplies.get(&RDI),
        Some(&UnadmittedArgument),
        "{supplies:?}"
    );
    assert_eq!(supplies.get(&SCRATCH), Some(&HeldFromEntry), "{supplies:?}");
    assert_eq!(supplies.get(&COUNT), Some(&HeldFromEntry), "{supplies:?}");
    let defined = (artifact.graph().insts.iter()).find_map(|inst| inst.output);
    assert_eq!(
        artifact.entry_register_supply(defined.expect("a definition")),
        None
    );
}

#[test]
fn a_variadic_bodys_tail_is_its_registers_past_the_parameters_and_the_count() {
    use crate::EntryRegisterSupply::{HeldFromEntry, UnadmittedArgument, VariadicTail};
    let supplies = supplies(&entry_reads(true));
    assert_eq!(
        supplies.get(&RDI),
        Some(&UnadmittedArgument),
        "{supplies:?}"
    );
    assert_eq!(
        supplies.get(&RSI),
        Some(&VariadicTail { argument: true }),
        "{supplies:?}"
    );
    assert_eq!(
        supplies.get(&COUNT),
        Some(&VariadicTail { argument: false }),
        "{supplies:?}"
    );
    assert_eq!(supplies.get(&SCRATCH), Some(&HeldFromEntry), "{supplies:?}");
}
