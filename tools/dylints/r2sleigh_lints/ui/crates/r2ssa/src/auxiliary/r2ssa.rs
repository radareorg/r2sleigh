#![allow(lint_names_nothing, scan_in_loop, entity_keyed_map, unproven_negative, wildcard_over_op)]
// A partial mirror of r2ssa: its dense ids and graph, at r2ssa's own paths.

pub mod graph {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct ValueId(pub u32);

    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct InstId(pub u32);

    pub struct GraphInst {
        pub id: InstId,
    }

    pub struct GraphBlock {
        pub addr: u64,
        pub insts: Vec<InstId>,
    }

    pub struct SsaGraph {
        pub blocks: Vec<GraphBlock>,
        pub insts: Vec<GraphInst>,
    }
}

pub mod semantic {
    pub mod facts {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct ObjectId(pub u32);

        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct CallSiteId(pub u32);
    }
}
