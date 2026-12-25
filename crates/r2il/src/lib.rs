//! r2il - Intermediate Language for r2sleigh
//!
//! This crate provides the core types for the r2il intermediate language,
//! which represents processor instruction semantics in a strongly-typed format.
//!
//! # Architecture
//!
//! r2il is based on Ghidra's P-code, with the following components:
//!
//! - [`Varnode`]: A sized piece of data at a specific location (register, memory, constant, or temporary)
//! - [`SpaceId`]: Identifies the address space (RAM, register, unique, const)
//! - [`R2ILOp`]: A single semantic operation (copy, add, load, store, branch, etc.)
//! - [`R2ILBlock`]: A sequence of operations for a single instruction
//! - [`ArchSpec`]: Full architecture specification with registers and instruction semantics
//! - [`eval`]: What each operation computes, run on a concrete machine state
//!
//! # Example
//!
//! ```rust
//! use r2il::{Varnode, R2ILOp, R2ILBlock};
//!
//! // Represent: MOV EAX, 42
//! let eax = Varnode::register(0, 4);  // EAX at offset 0, size 4
//! let imm = Varnode::constant(42, 4); // Immediate value 42, size 4
//!
//! let mut block = R2ILBlock::new(0x1000, 5);
//! block.push(R2ILOp::Copy { dst: eax, src: imm });
//! ```
#![cfg_attr(dylint_lib = "r2sleigh_lints", deny(entity_keyed_map))]

pub mod access;
pub mod allocation;
pub mod endianness;
pub mod eval;
pub mod memory;
pub mod metadata;
pub mod opcode;
pub mod operands;
pub mod refusal_evidence;
pub mod regname;
pub mod serialize;
pub mod space;
pub mod temporary;
pub mod validate;
pub mod varnode;

// Re-export main types at crate root
pub use access::{Listed, RegisterAccesses, join_tiles, register_accesses};
pub use endianness::Endianness;
pub use memory::{AccessOrdering, AtomicKind, MemoryOrdering, MemoryPermissions, MemoryRange};
pub use metadata::{
    FloatEncodingHint, InstructionRun, InstructionRuns, MemoryClass, OpMetadata, PointerHint,
    ScalarKind, StorageClass,
};
pub use opcode::{
    AtomicAccess, AtomicFetchOp, AtomicUpdate, BlockStop, BlockTransfer, BlockTransferKind,
    ControlTransfer, MemoryAccess, R2ILBlock, R2ILOp, SwitchCase, SwitchInfo, ValueUse,
    guarded_transfer, predicated_call, predicated_transfer, return_addresses, returns_to,
};
pub use opcode::{FloatOp, ValueMovement};
pub use operands::Operands;
pub use regname::select_register_name;
pub use serialize::{
    ArchSpec, RegisterBitSlice, RegisterDef, RegisterProjection, RegisterProjectionDisposition,
    RegisterProjectionQuery, RegisterProjectionRefusal, RegisterStorage, TrackedRegisterValue,
};
pub use space::{AddressSpace, SpaceId};
pub use temporary::{InstructionMap, TemporariesOverlap, number_temporaries};
pub use validate::{
    ValidationError, ValidationIssue, effective_arch_address_size, validate_archspec,
    validate_block, validate_block_full, validate_block_semantic, validate_op,
    validate_op_semantic, validate_register_geometry,
};
pub use varnode::Varnode;

/// Exact discriminator for the sole supported postcard representation.
pub const MAGIC: &[u8; 8] = b"R2PSTC08";
