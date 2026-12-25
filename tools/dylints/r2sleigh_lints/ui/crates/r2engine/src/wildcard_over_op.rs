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

struct Ops {
    ops: Vec<R2ILOp>,
}

impl Ops {
    fn get(&self) -> &R2ILOp {
        &self.ops[0]
    }
}

// A shared-receiver call or an index on one place, with the same arguments, is one place.
fn chained_call(h: &Ops) -> bool {
    matches!(h.get(), R2ILOp::Store) || matches!(h.get(), R2ILOp::Copy)
}

fn chained_index(ops: &[R2ILOp]) -> bool {
    matches!(ops[0], R2ILOp::Store) || matches!(ops[0], R2ILOp::Copy)
}

// Different indices are two places.
fn two_indices(ops: &[R2ILOp]) -> bool {
    matches!(ops[0], R2ILOp::Store) || matches!(ops[1], R2ILOp::Copy)
}

// Aliases and sequential statements are no chain: each is graded as a one-variant warning.
fn aliased(op: &R2ILOp) -> bool {
    let a = op;
    let b = op;
    matches!(a, R2ILOp::Store) || matches!(b, R2ILOp::Copy)
}

fn sequential(op: &R2ILOp) -> u8 {
    if let R2ILOp::Store = op {
        return 1;
    }
    if let R2ILOp::Copy = op {
        return 2;
    }
    0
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

// The pattern is walked, not the scrutinee's type: an op inside a tuple inside an `Option`.
fn optional_pair(t: Option<(u8, &R2ILOp)>) -> bool {
    match t {
        Some((_, R2ILOp::Store | R2ILOp::Copy)) => true,
        _ => false,
    }
}

fn optional_pair_ref(t: Option<&(u8, R2ILOp)>) -> bool {
    match t {
        Some((_, R2ILOp::Store | R2ILOp::Copy)) => true,
        _ => false,
    }
}

// A struct field, a nested tuple, a `Result`, two `Option`s and an enum that is not graded.
struct Holder {
    op: R2ILOp,
}

fn held(h: &Holder) -> bool {
    match h {
        Holder { op: R2ILOp::Store } | Holder { op: R2ILOp::Copy } => true,
        _ => false,
    }
}

fn nested_tuple(op: &R2ILOp) -> bool {
    match ((op, 1u8), 2u8) {
        ((R2ILOp::Store, _), _) | ((R2ILOp::Copy, _), _) => true,
        _ => false,
    }
}

fn result(op: &R2ILOp) -> bool {
    match Ok::<&R2ILOp, ()>(op) {
        Ok(R2ILOp::Store | R2ILOp::Copy) => true,
        _ => false,
    }
}

fn optional_twice(op: Option<Option<&R2ILOp>>) -> bool {
    match op {
        Some(Some(R2ILOp::Store | R2ILOp::Copy)) => true,
        _ => false,
    }
}

enum Payload<'a> {
    Op(&'a SSAOp),
    Phi,
}

fn payload(p: Option<(Payload<'_>, u8)>) -> bool {
    let mut other = false;
    match p {
        Some((Payload::Op(SSAOp::Copy { .. }), _)) => {}
        Some((Payload::Op(SSAOp::Store { .. }), _)) => {}
        _ => other = true,
    }
    other
}

// Every position the other arms leave open is named: no default answers, nothing is graded.
fn covered(t: Option<(u8, &R2ILOp)>) -> bool {
    match t {
        Some((_, R2ILOp::Store | R2ILOp::Copy)) => true,
        Some((_, R2ILOp::Nop | R2ILOp::BlockTransfer { .. })) => false,
        None => false,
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
