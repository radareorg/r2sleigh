//! A prepared SSA artifact built from a list of R2IL operations, the way the
//! decompiler's own tests build one, so import and canonicalisation can be
//! exercised without radare2.

#![allow(
    dead_code,
    reason = "shared by several test binaries, each using a subset"
)]

use r2il::{
    ArchSpec, R2ILBlock, R2ILOp, RegisterBitSlice, RegisterDef, RegisterProjection,
    RegisterProjectionDisposition, RegisterStorage, Varnode,
};
use r2ssa::{MachineProjection, SsaArtifact, ValueId};

pub(crate) const RAX: u64 = 0x00;
pub(crate) const RDI: u64 = 0x10;
pub(crate) const RSI: u64 = 0x18;
pub(crate) const RBP: u64 = 0x20;
pub(crate) const RSP: u64 = 0x28;
pub(crate) const RIP: u64 = 0x30;

pub(crate) fn arch() -> ArchSpec {
    let mut arch = ArchSpec::new("x86-64");
    let registers = [
        ("RAX", RAX),
        ("RDI", RDI),
        ("RSI", RSI),
        ("RBP", RBP),
        ("RSP", RSP),
        ("RIP", RIP),
    ];
    for (name, offset) in registers {
        let storage = RegisterStorage { offset, size: 8 };
        arch.add_register(RegisterDef::new(name, offset, 8));
        arch.register_projections.push(RegisterProjection {
            written: storage,
            disposition: RegisterProjectionDisposition::Bound {
                carrier: storage,
                slice: RegisterBitSlice {
                    lsb_bit_offset: 0,
                    size_bits: 64,
                },
            },
        });
    }
    arch
}

pub(crate) fn reg(offset: u64, size: u32) -> Varnode {
    Varnode::register(offset, size)
}

pub(crate) fn tmp(offset: u64, size: u32) -> Varnode {
    Varnode::unique(offset, size)
}

pub(crate) fn konst(value: u64, size: u32) -> Varnode {
    Varnode::constant(value, size)
}

pub(crate) fn artifact(ops: Vec<R2ILOp>) -> SsaArtifact {
    artifact_with_parameters(ops, &[])
}

/// An artifact whose interface declares the registers in `parameters`, in
/// order, as the function's parameters: a value read from one of them has
/// parameter address provenance, which is what makes it a pointer the
/// subscript rules can call a base.
pub(crate) fn artifact_with_parameters(ops: Vec<R2ILOp>, parameters: &[u64]) -> SsaArtifact {
    let mut block = R2ILBlock::new(0x1000, 4);
    for op in ops {
        block.push(op);
    }
    let storage = |offset| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    let interface = r2ssa::SourceFunctionInterface::new_exact(
        b"r2rewrite-fixture".to_vec(),
        r2ssa::ConventionId::SysVAmd64,
        parameters.iter().enumerate().map(|(index, offset)| {
            r2ssa::SourceAbiParameterSpec::new(
                index as u32,
                storage(*offset),
                r2ssa::SourceSlot::integer(index as u32),
            )
        }),
        r2ssa::SourceFunctionReturn::Register {
            storage: storage(RAX),
        },
        std::iter::empty::<r2ssa::SourceStackSlotSpec>(),
    )
    .and_then(|interface| interface.with_return_address_storage(storage(RIP)))
    .and_then(|interface| interface.with_stack_pointer_storage(storage(RSP)))
    .expect("exact fixture interface");
    let arch = arch();
    SsaArtifact::for_decompile_with_interface(&[block], Some(&r2ssa::Arch::from(arch)), interface)
        .expect("prepared SSA should build")
        .with_name("r2rewrite_fixture")
}

pub(crate) fn projection(artifact: &SsaArtifact) -> MachineProjection {
    MachineProjection::from_artifact(artifact).expect("machine projection")
}

/// The value id of the SSA variable spelled `name` (`RAX_1`, `tmp:1000:100_1`).
pub(crate) fn value_named(artifact: &SsaArtifact, name: &str) -> ValueId {
    let graph = artifact.graph();
    graph
        .values
        .iter()
        .find(|value| value.var.to_string() == name)
        .map(|value| value.id)
        .unwrap_or_else(|| {
            let names: Vec<String> = graph.values.iter().map(|v| v.var.to_string()).collect();
            panic!("no value named {name}; have {names:?}")
        })
}
