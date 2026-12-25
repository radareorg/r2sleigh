// aux-build:r2il.rs
// aux-build:r2ssa.rs
#![allow(dead_code, lint_names_nothing, scan_in_loop, entity_keyed_map, unproven_negative)]
#![allow(ssa_call_class_outside_op, r2il_op_property_outside_r2il)]

extern crate r2il;
extern crate r2ssa;

use r2il::opcode::R2ILOp;
use r2ssa::op::SSAOp;

// The deny-list that classed `CallOther` and `BlockTransfer` as inert (S1, S4).
fn inert(op: &SSAOp) -> bool {
    match op {
        SSAOp::Store { .. } | SSAOp::Call { .. } => false,
        _ => true,
    }
}

fn effectful(op: &SSAOp) -> bool {
    matches!(op, SSAOp::Store { .. } | SSAOp::Call { .. })
}

// A pass-through whose default is a derived or trait method still answers every other variant.
fn renamed(op: &SSAOp) -> SSAOp {
    match op {
        SSAOp::Copy { .. } | SSAOp::Nop => SSAOp::Nop,
        _ => op.clone(),
    }
}

// So does one that asks the owner: the owner's own catch-all is graded where it is written.
fn writes(op: &SSAOp) -> bool {
    match op {
        SSAOp::Copy { .. } | SSAOp::Nop => false,
        other => other.writes_memory(),
    }
}

// Behind a `Box` and one `Option`.
fn boxed(op: Option<&Box<R2ILOp>>) -> bool {
    match op.map(|op| &**op) {
        Some(R2ILOp::Store | R2ILOp::BlockTransfer { .. }) => true,
        _ => false,
    }
}

fn lifted_store(op: &R2ILOp) -> bool {
    if let R2ILOp::Store | R2ILOp::BlockTransfer { .. } = op { true } else { false }
}

fn block(op: &R2ILOp) -> bool {
    let (R2ILOp::Copy | R2ILOp::BlockTransfer { .. }) = op else {
        return false;
    };
    true
}

// The kind a block transfer carries.
fn moves(kind: &r2il::opcode::BlockTransferKind) -> bool {
    use r2il::opcode::BlockTransferKind;
    match kind {
        BlockTransferKind::Copy | BlockTransferKind::Fill => true,
        _ => false,
    }
}

// A chain on one place is the classification the `match` it avoids would be (chains extension).
fn chained(op: &SSAOp) -> bool {
    matches!(op, SSAOp::Store { .. }) || matches!(op, SSAOp::Call { .. })
}

fn else_if_chain(op: &R2ILOp) -> u8 {
    if let R2ILOp::Store = op {
        1
    } else if let R2ILOp::Copy = op {
        2
    } else {
        0
    }
}

struct Lifted {
    op: R2ILOp,
}

// Through `&`, `*` and fields, and through `!`.
fn chained_field(lifted: &Lifted) -> bool {
    !matches!(&lifted.op, R2ILOp::Store) && !matches!(lifted.op, R2ILOp::Copy)
}

// Two places are two scans, each the warned sibling.
fn two_places(op: &SSAOp, other: &SSAOp) -> bool {
    matches!(op, SSAOp::Store { .. }) || matches!(other, SSAOp::Call { .. })
}

// A tuple position is graded where it is matched (tuple extension).
fn stepped(op: &R2ILOp, down: bool) -> bool {
    match (op, down) {
        (R2ILOp::Store, true) | (R2ILOp::Copy, false) => true,
        _ => false,
    }
}

fn wrapped(op: &SSAOp, deep: bool) -> bool {
    match (op, deep) {
        (SSAOp::Store { .. } | SSAOp::Call { .. }, _) => true,
        _ => false,
    }
}

// So is a slice element.
fn pair_of(ops: &[R2ILOp]) -> bool {
    match ops {
        [R2ILOp::Store, R2ILOp::Copy, ..] => true,
        _ => false,
    }
}

// One named variant is a projection or a one-variant scan: the warned sibling.
fn is_copy(op: &SSAOp) -> bool {
    matches!(op, SSAOp::Copy { .. })
}

fn store_address(op: &SSAOp) -> Option<&r2ssa::op::Var> {
    if let SSAOp::Store { addr, .. } = op { Some(addr) } else { None }
}

fn only_store(op: &R2ILOp) -> bool {
    match op {
        R2ILOp::Store => true,
        _ => false,
    }
}

// A default that panics asserts the rest away; it answers nothing.
fn asserted(op: &R2ILOp) -> u8 {
    match op {
        R2ILOp::Copy => 0,
        R2ILOp::Store => 1,
        _ => unreachable!("lowered before here"),
    }
}

fn asserted_else(op: &R2ILOp) -> u8 {
    let (R2ILOp::Copy | R2ILOp::Store) = op else {
        panic!("lowered before here");
    };
    0
}

// Every variant named: a new one fails to compile here instead of taking a default.
fn listed(op: &R2ILOp) -> bool {
    match op {
        R2ILOp::Copy | R2ILOp::Nop => false,
        R2ILOp::Store | R2ILOp::BlockTransfer { .. } => true,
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

// A match on something else is not graded.
fn other(n: u8) -> u8 {
    match n {
        0 => 1,
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_test_may_pick_variants() {
        let op = r2ssa::op::SSAOp::Nop;
        assert!(!matches!(op, r2ssa::op::SSAOp::Copy { .. } | r2ssa::op::SSAOp::Store { .. }));
    }
}

fn main() {}
