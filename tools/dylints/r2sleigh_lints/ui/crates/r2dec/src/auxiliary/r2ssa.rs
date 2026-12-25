#![allow(lint_names_nothing, scan_in_loop, entity_keyed_map, unproven_negative, wildcard_over_op)]
// A partial mirror of r2ssa: the prepared control maps, at r2ssa's own paths.

pub mod semantic {
    pub mod certificates {
        pub struct PreparedFunctionCertificates {
            pub loops: (),
            pub switches: (),
            pub renderable_expressions: (),
        }
    }

    pub mod facts {
        pub struct PredicateFacts {
            pub predicates: (),
            pub switches: (),
            pub block_assumptions: (),
        }
    }
}

pub mod machine {
    pub struct MachineExprId(pub u32);

    // A view built from operations.
    pub enum MachineExprKind {
        Source,
        Constant,
        MemoryRead { address: MachineExprId },
        Arithmetic { left: MachineExprId, right: MachineExprId },
        Call,
    }
}
