#![allow(lint_names_nothing)]
// A partial mirror of r2il: its operation, at r2il's own path.

pub mod opcode {
    pub enum R2ILOp {
        Copy,
        Store,
        BlockTransfer,
        Nop,
    }
}
