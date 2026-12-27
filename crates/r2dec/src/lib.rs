//! r2dec: the C renderer of r2sleigh (doc/adr-decompiler-rewrite.md).
//!
//! `render::render` writes one function from its sealed facts: the control
//! (`structure`), the values and terms (`render`), and the certified emitter
//! (`codegen`); every obligation is answered in a `ledger`.
#![cfg_attr(dylint_lib = "r2sleigh_lints", deny(entity_keyed_map))]
#![cfg_attr(dylint_lib = "r2sleigh_lints", deny(scan_in_loop))]

pub mod ast;
pub mod bitvector;
pub(crate) mod certified;
pub(crate) mod codegen;
pub mod control;
pub(crate) mod debug;
pub mod ledger;
pub mod prelude;
pub mod render;
pub mod report;
pub mod structure;
pub mod symbol;

/// The knob the write-order gate turns; absent from every build that does not ask for it.
#[cfg(feature = "placement_mutants")]
pub mod placement_mutants;

pub use crate::codegen::RenderedFunction;
pub use crate::codegen::{
    BreakPoint, CReference, CReferences, CRole, CRoles, Emission, ResidualSite, SourceLine,
};
pub use crate::ledger::{EffectObligationAudit, EffectObligationDisposition};
pub use crate::render::proof::{
    Arity, Disputed, Owed, OwedCause, ProofClauses, ResultState, ResultVerdict, UnassignedCause,
    UnassignedRead, UnprovenTypes, UnsolvedRanges,
};
pub use crate::render::rendered_name_of;
pub use ast::{BinaryOp, CExpr, CFunction, CStmt, CType, UnaryOp};
pub use codegen::CodeGenConfig;
pub use control::{DecompileExecutionStop, DecompileWorkControl, DecompileWorkPhase};
