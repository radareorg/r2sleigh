#![crate_name = "r2ssa"]
#![allow(dead_code, lint_names_nothing, scan_in_loop, entity_keyed_map, unproven_negative, wildcard_over_op, wildcard_over_one_op)]
// A partial mirror of r2ssa: its operation, at r2ssa's own path.

mod op {
    pub struct Var(pub u64);

    pub enum SSAOp {
        Call { target: Var },
        CallInd { target: Var },
        Nop,
    }
}

use op::SSAOp;

// r2ssa's `op.rs` owns the call class; its own list is not a restatement.
impl SSAOp {
    fn is_call(&self) -> bool {
        matches!(self, SSAOp::Call { .. } | SSAOp::CallInd { .. })
    }
}

fn main() {
    let _ = SSAOp::Nop.is_call();
}
