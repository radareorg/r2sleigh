#![allow(lint_names_nothing, wildcard_over_op)]
// A partial mirror of r2il: its operation, at r2il's own path.

pub mod opcode {
    pub enum R2ILOp {
        Copy,
        Store,
        BlockTransfer { kind: BlockTransferKind },
        Nop,
    }

    // An enum an operation carries is graded with it.
    pub enum BlockTransferKind {
        Copy,
        Fill,
        Compare,
    }
}
