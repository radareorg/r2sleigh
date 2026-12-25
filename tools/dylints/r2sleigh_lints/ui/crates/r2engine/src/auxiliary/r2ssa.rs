#![allow(lint_names_nothing, scan_in_loop, entity_keyed_map, unproven_negative)]
// An owner's own list, though this mirror sits outside op.rs.
#![allow(ssa_call_class_outside_op, wildcard_over_op)]
// A partial mirror of r2ssa: its operation, at r2ssa's own path.

pub mod op {
    #[derive(Clone)]
    pub struct Var(pub u64);

    #[derive(Clone)]
    pub enum SSAOp {
        Copy { dst: Var, src: Var },
        Store { addr: Var, val: Var },
        Call { target: Var },
        CallOther { inputs: Vec<Var> },
        Nop,
    }

    impl SSAOp {
        pub fn writes_memory(&self) -> bool {
            matches!(self, SSAOp::Store { .. } | SSAOp::CallOther { .. } | SSAOp::Call { .. })
        }
    }
}
