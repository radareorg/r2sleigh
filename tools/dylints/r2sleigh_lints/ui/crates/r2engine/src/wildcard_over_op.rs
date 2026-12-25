// aux-build:r2il.rs
// aux-build:r2source.rs
// aux-build:r2ssa.rs
#![allow(dead_code, lint_names_nothing, scan_in_loop, entity_keyed_map, unproven_negative)]
#![allow(ssa_call_class_outside_op)]

extern crate r2il;
extern crate r2source;
extern crate r2ssa;

use r2il::opcode::R2ILOp;
use r2source::confidence::{Absence, Known};
use r2ssa::op::SSAOp;

// The deny-list that classed `CallOther` and `BlockTransfer` as inert (S1, S4).
fn inert(op: &SSAOp) -> bool {
    match op {
        SSAOp::Store { .. } | SSAOp::Call { .. } => false,
        _ => true,
    }
}

fn is_copy(op: &SSAOp) -> bool {
    matches!(op, SSAOp::Copy { .. })
}

fn store_address(op: &SSAOp) -> Option<&r2ssa::op::Var> {
    if let SSAOp::Store { addr, .. } = op { Some(addr) } else { None }
}

fn lifted_store(op: &R2ILOp) -> bool {
    let R2ILOp::Store = op else {
        return false;
    };
    true
}

// A catch-all nested in a tuple still takes every variant the arm does not name.
fn pair(op: &R2ILOp, flag: bool) -> u8 {
    match (op, flag) {
        (R2ILOp::Copy, _) => 1,
        (_, true) => 2,
        (_, false) => 3,
    }
}

// A `Known` read whose catch-all states the unknown case's answer.
fn width(fact: &Known<u8, ()>) -> u8 {
    match fact {
        Known::Stated { value } => *value,
        _ => 8,
    }
}

fn proven(absence: &Absence<()>) -> bool {
    matches!(absence, Absence::Proven)
}

// Every variant named: a new one fails to compile here instead of taking a default.
fn listed(op: &R2ILOp) -> bool {
    match op {
        R2ILOp::Copy | R2ILOp::Nop => false,
        R2ILOp::Store | R2ILOp::BlockTransfer => true,
    }
}

// A catch-all that asks the owner restates nothing.
fn writes(op: &SSAOp) -> bool {
    match op {
        SSAOp::Copy { .. } => false,
        other => other.writes_memory(),
    }
}

// A guarded catch-all decides nothing alone: the next arm takes what the guard refuses.
fn guarded(op: &SSAOp, deep: bool) -> u8 {
    match op {
        SSAOp::Nop => 0,
        _ if deep => 1,
        SSAOp::Copy { .. } | SSAOp::Store { .. } | SSAOp::Call { .. } | SSAOp::CallOther { .. } => 2,
    }
}

// A match on something else is not graded, even when an arm reads an op.
fn other(n: u8) -> u8 {
    match n {
        0 => 1,
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_test_may_pick_a_variant() {
        assert!(super::is_copy(&r2ssa::op::SSAOp::Nop) == matches!(r2ssa::op::SSAOp::Nop, r2ssa::op::SSAOp::Copy { .. }));
    }
}

fn main() {}
