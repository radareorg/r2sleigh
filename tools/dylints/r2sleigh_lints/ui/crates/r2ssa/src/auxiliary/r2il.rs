// Every item the lints name in r2il, at r2il's own paths.
#![allow(wildcard_over_op)]

pub mod varnode {
    #[derive(Clone, PartialEq)]
    pub struct Varnode(pub u64);
}

pub mod opcode {
    use varnode::Varnode;

    pub enum ValueUse {
        Carries,
        Consumes,
    }

    pub struct ControlTransfer;
    pub struct MemoryAccess;

    pub enum R2ILOp {
        Copy { dst: Varnode, src: Varnode },
        Select { dst: Varnode, cond: Varnode },
        Store { addr: Varnode, val: Varnode },
        Call { target: Varnode },
        CallInd { target: Varnode },
        Nop,
    }

    impl R2ILOp {
        pub fn inputs(&self) -> Vec<&Varnode> {
            Vec::new()
        }

        pub fn is_call(&self) -> bool {
            false
        }
    }
}
