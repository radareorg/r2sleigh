#![crate_name = "r2ssa"]
#![allow(dead_code, lint_names_nothing, scan_in_loop, entity_keyed_map, unproven_negative)]
// A partial mirror of r2ssa: the graph's entry predicate and a variable's version, at their paths.

mod var {
    pub struct SSAVar {
        pub version: u32,
        pub size: u32,
    }
}

mod graph {
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct ValueId(pub u32);

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct Storage(pub u64);

    pub struct GraphValue {
        pub id: ValueId,
        pub var: super::var::SSAVar,
        pub canonical_storage: Option<Storage>,
    }

    pub struct SsaGraph {
        pub values: Vec<GraphValue>,
    }

    impl SsaGraph {
        pub fn def_inst(&self, _: ValueId) -> Option<u32> {
            None
        }

        pub fn formal_projection_storage(&self, _: ValueId) -> Option<Storage> {
            None
        }

        pub fn entry_storage(&self, value: ValueId) -> Option<Storage> {
            self.values.get(value.0 as usize)?.canonical_storage
        }
    }
}

use graph::{GraphValue, SsaGraph, Storage, ValueId};
use var::SSAVar;

// Each restates the entry predicate beside its owner.
fn undefined_version_zero(graph: &SsaGraph, value: &GraphValue) -> bool {
    graph.def_inst(value.id).is_none() && value.var.version == 0
}

fn in_a_closure(graph: &SsaGraph) -> usize {
    let entry = |value: &&GraphValue| 0 == value.var.version && graph.def_inst(value.id).is_none();
    graph.values.iter().filter(entry).count()
}

fn through_let_else(graph: &SsaGraph, value: &GraphValue) -> Option<Storage> {
    let Some(_) = graph.def_inst(value.id) else {
        return (value.var.version != 0).then_some(value.canonical_storage).flatten();
    };
    None
}

fn a_projection(graph: &SsaGraph, value: ValueId) -> Option<Storage> {
    graph.formal_projection_storage(value).or(graph.entry_storage(value))
}

fn a_projection_by_path(graph: &SsaGraph, value: ValueId) -> bool {
    SsaGraph::formal_projection_storage(graph, value).is_some()
}

// These ask the owner, or another question.
fn asks_the_owner(graph: &SsaGraph, value: ValueId) -> bool {
    graph.entry_storage(value).is_some()
}

fn before_the_seal(var: &SSAVar) -> bool {
    var.version == 0
}

fn has_no_definition(graph: &SsaGraph, value: ValueId) -> bool {
    graph.def_inst(value).is_none()
}

#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(entry_predicate_outside_graph, reason = "a probe of the lint itself")
)]
fn allowed(graph: &SsaGraph, value: ValueId) -> bool {
    graph.formal_projection_storage(value).is_some()
}

fn main() {
    let graph = SsaGraph { values: Vec::new() };
    let var = SSAVar { version: 0, size: 8 };
    let value = GraphValue { id: ValueId(0), var, canonical_storage: None };
    let _ = (undefined_version_zero(&graph, &value), in_a_closure(&graph));
    let _ = (through_let_else(&graph, &value), a_projection(&graph, value.id));
    let _ = (a_projection_by_path(&graph, value.id), asks_the_owner(&graph, value.id));
    let _ = (before_the_seal(&value.var), has_no_definition(&graph, value.id));
    let _ = allowed(&graph, value.id);
}
