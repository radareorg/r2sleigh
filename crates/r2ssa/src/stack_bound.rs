//! A stack check a runtime decides, under `Premise::GoRuntime`: Go's prologue compares the stack
//! pointer with `stackguard0` and calls a routine that re-enters the function
//! (doc/adr-language-profile.md, item 3).

use std::collections::{BTreeMap, BTreeSet};

use crate::arena::OpId;
use crate::cfg::BlockTerminator;
use crate::dense::IdSet;
use crate::frame_address::{Affine, Definitions};
use crate::function::{EditPlan, SSAFunction, ShapeEdit};
use crate::machine_context::SourceMachineContext;
use crate::op::SSAOp;
use crate::value_table::VarId;
use r2source::{CanonicalStorageId, SourceStackGuard};

/// One recognised check: the branch that decides it, its two edges and the operations it is.
struct Check {
    block: u64,
    branch: OpId,
    target: VarId,
    pass: u64,
    pass_is_target: bool,
    fail: u64,
    inserted: IdSet<OpId>,
}

/// Decide every stack check whose failing edge re-enters the function: under the runtime's
/// contract for the routine the container names, the failing edge composes to the passing one.
pub(crate) fn decide(func: &mut SSAFunction, machine: &SourceMachineContext) {
    if !machine.accepts(r2source::Premise::GoRuntime) {
        return;
    }
    let Some(bound) = machine
        .calls()
        .and_then(r2source::ConventionModel::stack_bound)
    else {
        return;
    };
    let Some(stack_pointer) = machine.stack_pointer_carrier() else {
        return;
    };
    let defs = Definitions::of(func);
    if let Some(exhausted) = defs.exhausted() {
        func.note_exhausted(exhausted);
    }
    let checks = func
        .block_addrs()
        .iter()
        .filter_map(|addr| check(func, &defs, machine, &bound, stack_pointer, *addr))
        .collect::<Vec<_>>();
    if checks.is_empty() {
        return;
    }
    let mut decided = EditPlan::new();
    let mut inserted = IdSet::default();
    for check in &checks {
        let op = if check.pass_is_target {
            SSAOp::Branch {
                target: check.target,
                instruction: None,
            }
        } else {
            SSAOp::Nop
        };
        decided.replace(check.branch, op);
        decided.reshape(ShapeEdit::RemoveEdge {
            from: check.block,
            to: check.fail,
        });
        decided.reshape(ShapeEdit::SetTerminator {
            block: check.block,
            terminator: BlockTerminator::Branch { target: check.pass },
        });
        decided.reshape(ShapeEdit::DropPhiSources {
            block: check.fail,
            pred: check.block,
        });
        inserted.extend(check.inserted.iter());
    }
    let removed = remove_failing_blocks(func, &checks, &mut decided);
    decided.reorder();
    func.apply_edits(decided);
    let addresses = crate::stack_protector::inserted_addresses(func, &inserted, &[]);
    inserted.extend(addresses.iter());
    func.record_compiler_inserted(inserted, removed, Some(r2source::Premise::GoRuntime));
}

/// Remove each failing block only the decided checks reach, with its edge back to the entry.
fn remove_failing_blocks(
    func: &SSAFunction,
    checks: &[Check],
    decided: &mut EditPlan,
) -> BTreeMap<u64, u32> {
    let deciding = checks
        .iter()
        .map(|check| check.block)
        .collect::<BTreeSet<_>>();
    let mut removed = BTreeMap::new();
    for fail in checks
        .iter()
        .map(|check| check.fail)
        .collect::<BTreeSet<_>>()
    {
        if !func
            .predecessors(fail)
            .iter()
            .all(|pred| deciding.contains(pred))
        {
            continue;
        }
        // A growth path that jumps back to the entry leaves it a source the entry's merges drop.
        for next in func.successors(fail) {
            decided.reshape(ShapeEdit::RemoveEdge {
                from: fail,
                to: next,
            });
            decided.reshape(ShapeEdit::DropPhiSources {
                block: next,
                pred: fail,
            });
        }
        decided.reshape(ShapeEdit::RemoveBlock(fail));
        removed.insert(fail, func.get_block(fail).map_or(0, |block| block.size));
    }
    removed
}

/// The check ending one block: an unsigned `sp - k <= stackguard0` whose true edge re-enters.
fn check(
    func: &SSAFunction,
    defs: &Definitions,
    machine: &SourceMachineContext,
    bound: &SourceStackGuard,
    stack_pointer: CanonicalStorageId,
    addr: u64,
) -> Option<Check> {
    let BlockTerminator::ConditionalBranch {
        true_target,
        false_target,
    } = func.cfg().get_block(addr)?.terminator
    else {
        return None;
    };
    let block = func.get_block(addr)?;
    let (branch, target, cond) = block.sited().rev().find_map(|(id, op)| match op {
        SSAOp::CBranch { target, cond } => Some((id, *target, *cond)),
        _ => None,
    })?;
    let (low, guard, mut inserted) = unsigned_at_most(func, defs, cond)?;
    let (root, _) = defs.affine(func, low);
    if func.var(root).version != 0 || func.storage_of(root) != Some(stack_pointer) {
        return None;
    }
    let (load, address, width) = defs.load(func, guard)?;
    if !is_bound(func, bound, address, width) {
        return None;
    }
    // A compare against the bound whose failing edge no runtime model re-enters stays a branch.
    if !reenters(func, defs, machine, stack_pointer, true_target) {
        r2il::refusal_evidence!(
            "stack-bound",
            "{addr:#x}: compares against the stack bound, but {true_target:#x} re-enters by no model"
        );
        return None;
    }
    inserted.insert(load);
    inserted.insert(branch);
    inserted.extend(only_read_by(func, defs, low, &inserted).iter());
    Some(Check {
        block: addr,
        branch,
        target,
        pass: false_target,
        pass_is_target: false_target == true_target,
        fail: true_target,
        inserted,
    })
}

/// The operations defining `value` through copies and constant offsets, while the check's own
/// operations are all that read what each defines: the stack pointer arithmetic it compares.
fn only_read_by(
    func: &SSAFunction,
    defs: &Definitions,
    value: VarId,
    check: &IdSet<OpId>,
) -> IdSet<OpId> {
    let mut taken = IdSet::default();
    let mut current = value;
    loop {
        let Some((id, op)) = defs.op(current) else {
            return taken;
        };
        let read_elsewhere = func.blocks().iter().any(|block| {
            block
                .sited_phis()
                .any(|(_, phi)| phi.sources.iter().any(|(_, s)| *s == current))
                || block.sited().any(|(at, op)| {
                    !check.contains(at)
                        && !taken.contains(at)
                        && op.sources().any(|source| *source == current)
                })
        });
        if read_elsewhere {
            return taken;
        }
        taken.insert(*id);
        current = match op {
            SSAOp::Copy { src, .. } => *src,
            SSAOp::IntAdd { a, b, .. } | SSAOp::IntSub { a, b, .. } if func.var(*b).is_const() => {
                *a
            }
            _ => return taken,
        };
        if func.var(current).version == 0 {
            return taken;
        }
    }
}

/// `cond` as unsigned `a <= b`, with the operations that compute it: an `INT_LESSEQUAL`, or the
/// carry-or-zero of a compare (`a < b`, as x86's borrow or AArch64's `!(b <= a)`, or'd with
/// `a - b == 0` or `a == b`).
fn unsigned_at_most(
    func: &SSAFunction,
    defs: &Definitions,
    cond: VarId,
) -> Option<(VarId, VarId, IdSet<OpId>)> {
    let (id, op) = defs.op(defs.copied(cond))?;
    let mut ops = IdSet::default();
    ops.insert(*id);
    match op {
        SSAOp::IntLessEqual { a, b, .. } => Some((*a, *b, ops)),
        SSAOp::BoolOr { a, b, .. } => {
            let (less, equal) = [(*a, *b), (*b, *a)]
                .into_iter()
                .find_map(|(less, equal)| Some((strictly_below(defs, less)?, equal)))?;
            let (less_ids, left, right) = less;
            let (equal_id, equal_op) = defs.op(defs.copied(equal))?;
            let SSAOp::IntEqual { a, b, .. } = equal_op else {
                return None;
            };
            let zero = |var: VarId| func.var(var).constant_bits() == Some(0);
            let same = (*a == left && *b == right) || (*a == right && *b == left);
            let difference = [(*a, *b), (*b, *a)]
                .into_iter()
                .find_map(|(value, other)| zero(other).then_some(value))
                .and_then(|value| defs.op(defs.copied(value)))
                .filter(
                    |(_, op)| matches!(op, SSAOp::IntSub { a, b, .. } if *a == left && *b == right),
                );
            if !same && difference.is_none() {
                return None;
            }
            ops.extend(less_ids.iter());
            ops.insert(*equal_id);
            if let Some((sub, _)) = difference {
                ops.insert(*sub);
            }
            Some((left, right, ops))
        }
        _ => None,
    }
}

/// `value` as unsigned `a < b`, with the operations that compute it: an `INT_LESS`, or the
/// negation of `b <= a`.
fn strictly_below(defs: &Definitions, value: VarId) -> Option<(IdSet<OpId>, VarId, VarId)> {
    let (id, op) = defs.op(defs.copied(value))?;
    let mut ops = IdSet::default();
    ops.insert(*id);
    match op {
        SSAOp::IntLess { a, b, .. } => Some((ops, *a, *b)),
        SSAOp::BoolNot { src, .. } => {
            let (at_most, op) = defs.op(defs.copied(*src))?;
            let SSAOp::IntLessEqual { a, b, .. } = op else {
                return None;
            };
            ops.insert(*at_most);
            Some((ops, *b, *a))
        }
        _ => None,
    }
}

/// Whether a read of `width` bytes at `address` is a read of the convention's stack bound.
fn is_bound(
    func: &SSAFunction,
    bound: &SourceStackGuard,
    (root, offset): Affine,
    width: u32,
) -> bool {
    func.var(root).version == 0
        && func.storage_of(root) == Some(bound.base)
        && u64::try_from(offset).ok() == Some(bound.offset)
        && width == bound.width
}

/// Whether a block only calls a routine that re-enters the function, writing nothing but the
/// stack below and around its entry pointer (Go spills argument registers there, and the call
/// pushes its return address).
fn reenters(
    func: &SSAFunction,
    defs: &Definitions,
    machine: &SourceMachineContext,
    stack_pointer: CanonicalStorageId,
    block: u64,
) -> bool {
    // The function's own address: the root is a synthetic block when a branch also enters it.
    let entry = func.entry;
    let leaves = func.successors(block);
    if !(leaves.is_empty() || leaves == [entry]) {
        return false;
    }
    let Some(block) = func.get_block(block) else {
        return false;
    };
    let mut calls = (block.ops().iter())
        .filter_map(|op| op.call().filter(|call| call.direct))
        .map(|call| *call.target);
    let (Some(target), None) = (calls.next(), calls.next()) else {
        return false;
    };
    // A direct call names its target as the RAM it transfers to, or as a constant.
    let address = func
        .storage_of(target)
        .filter(|storage| storage.space == crate::CanonicalStorageSpace::Ram)
        .map(|storage| storage.offset)
        .or_else(|| func.var(target).constant_bits());
    address.is_some_and(|target| machine.reenters_caller(target))
        && block.ops().iter().all(|op| match op {
            SSAOp::Store { addr, .. } => {
                let (root, _) = defs.affine(func, *addr);
                func.var(root).version == 0 && func.storage_of(root) == Some(stack_pointer)
            }
            // The one modelled call and the boundary it states, the jump back, and values.
            op if op.call().is_some_and(|call| call.direct) => true,
            SSAOp::CallDefine { .. }
            | SSAOp::CallUse { .. }
            | SSAOp::CallRestore { .. }
            | SSAOp::Branch { .. }
            | SSAOp::Nop => true,
            op => is_value(op),
        })
}

/// Whether an operation only computes a value: no memory, no control, no trap.
fn is_value(op: &SSAOp<VarId>) -> bool {
    matches!(
        op,
        SSAOp::Copy { .. }
            | SSAOp::IntAdd { .. }
            | SSAOp::IntSub { .. }
            | SSAOp::IntMult { .. }
            | SSAOp::IntNegate { .. }
            | SSAOp::IntCarry { .. }
            | SSAOp::IntSCarry { .. }
            | SSAOp::IntSBorrow { .. }
            | SSAOp::IntAnd { .. }
            | SSAOp::IntOr { .. }
            | SSAOp::IntXor { .. }
            | SSAOp::IntNot { .. }
            | SSAOp::IntLeft { .. }
            | SSAOp::IntRight { .. }
            | SSAOp::IntSRight { .. }
            | SSAOp::IntEqual { .. }
            | SSAOp::IntNotEqual { .. }
            | SSAOp::IntLess { .. }
            | SSAOp::IntSLess { .. }
            | SSAOp::IntLessEqual { .. }
            | SSAOp::IntSLessEqual { .. }
            | SSAOp::IntZExt { .. }
            | SSAOp::IntSExt { .. }
            | SSAOp::BoolNot { .. }
            | SSAOp::BoolAnd { .. }
            | SSAOp::BoolOr { .. }
            | SSAOp::BoolXor { .. }
            | SSAOp::Piece { .. }
            | SSAOp::Subpiece { .. }
            | SSAOp::Trunc { .. }
            | SSAOp::PtrAdd { .. }
            | SSAOp::PtrSub { .. }
            | SSAOp::Cast { .. }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stack_protector::tests::{RSP, arch, function, ops, storage};
    use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};

    /// `rsp <= [rbx + 0x10]` branching to a call of 0x2000 that jumps back to the entry, decided
    /// with the runtime's premise accepted or not.
    fn decided(accepted: bool) -> SSAFunction {
        let mut entry = R2ILBlock::new(0x1000, 0x10);
        entry.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x10, 8),
            a: Varnode::register(0x18, 8),
            b: Varnode::constant(0x10, 8),
        });
        entry.push(R2ILOp::Load {
            dst: Varnode::unique(0x20, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
        });
        entry.push(R2ILOp::IntLessEqual {
            dst: Varnode::unique(0x30, 1),
            a: Varnode::register(RSP, 8),
            b: Varnode::unique(0x20, 8),
        });
        entry.push(R2ILOp::CBranch {
            target: Varnode::ram(0x1020, 8),
            cond: Varnode::unique(0x30, 1),
        });
        let mut pass = R2ILBlock::new(0x1010, 1);
        pass.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let mut grow = R2ILBlock::new(0x1020, 10);
        grow.push(R2ILOp::Call {
            target: Varnode::ram(0x2000, 8),
        });
        grow.push(R2ILOp::Branch {
            target: Varnode::ram(0x1000, 8),
        });
        let blocks = [entry, pass, grow];
        let mut declared = crate::cfg::DeclaredSuccessors::entered_at(0x1000);
        declared.insert(0x1000, [0x1010, 0x1020]);
        declared.insert(0x1020, [0x1000]);
        let cfg = crate::cfg::CFG::from_blocks_with_declared_successors(&blocks, Some(&declared));
        let arch = arch();
        let mut func = SSAFunction::from_blocks_raw_with_policy_and_control(
            cfg.expect("cfg"),
            Some(&arch),
            None,
            &[],
            &crate::control::UncheckedSsaWorkControl,
        )
        .expect("ssa");
        let bound = SourceStackGuard {
            base: storage(0x18),
            offset: 0x10,
            width: 8,
        };
        let conventions = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
            .reserved([storage(0x18)])
            .forms(|forms| forms.stack_bound = Some(bound))
            .conventions();
        let roles = r2source::SourceMachineRoles::new(None, Some(storage(RSP))).expect("roles");
        let mut machine = SourceMachineContext::from_blocks_with_interfaces(
            &blocks,
            Some(&arch),
            None,
            roles,
            Some(conventions),
            Vec::new(),
        );
        machine.set_reentering_callees(BTreeSet::from([0x2000]));
        if accepted {
            machine.set_accepted_premises(BTreeSet::from([r2source::Premise::GoRuntime]));
        }
        decide(&mut func, &machine);
        func
    }

    /// A check whose failing edge re-enters is decided only under `GoRuntime`, and records it.
    #[test]
    fn a_reentering_stack_check_is_decided_under_its_premise() {
        let proven = decided(true);
        assert_eq!(proven.successors(0x1000), [0x1010]);
        assert!(!proven.compiler_inserted().is_empty());
        let premises = proven.compiler_inserted_premises();
        assert_eq!(*premises, BTreeSet::from([r2source::Premise::GoRuntime]));
        let kept = decided(false);
        assert_eq!(kept.successors(0x1000).len(), 2);
        assert!(kept.compiler_inserted().is_empty());
        assert!(kept.compiler_inserted_premises().is_empty());
    }

    /// `cmp (rsp + 0x10), r14`'s address, through a copy; with `extra`, another reader of the sum.
    fn taken_by_check(extra: bool) -> (Vec<OpId>, Vec<OpId>) {
        let mut block = R2ILBlock::new(0x1000, 0x10);
        block.push(R2ILOp::IntAdd {
            dst: Varnode::unique(0x10, 8),
            a: Varnode::register(RSP, 8),
            b: Varnode::constant(0x10, 8),
        });
        block.push(R2ILOp::Copy {
            dst: Varnode::unique(0x20, 8),
            src: Varnode::unique(0x10, 8),
        });
        block.push(R2ILOp::IntLess {
            dst: Varnode::unique(0x30, 1),
            a: Varnode::unique(0x20, 8),
            b: Varnode::register(0x38, 8),
        });
        if extra {
            block.push(R2ILOp::Copy {
                dst: Varnode::register(0, 8),
                src: Varnode::unique(0x10, 8),
            });
        }
        let func = function(&[block]);
        let defs = Definitions::of(&func);
        let ops = ops(&func);
        let mut check = IdSet::default();
        check.insert(ops[2].0);
        let compared = *ops[1].1.dst().expect("the copy");
        let taken = only_read_by(&func, &defs, compared, &check);
        (
            taken.iter().collect(),
            ops.iter().map(|(id, _)| *id).collect(),
        )
    }

    /// The copy and the sum are the check's while it alone reads them; a second reader of the
    /// sum keeps it.
    #[test]
    fn only_the_checks_own_arithmetic_is_taken() {
        let (taken, ops) = taken_by_check(false);
        assert_eq!(taken, [ops[0], ops[1]]);
        let (taken, ops) = taken_by_check(true);
        assert_eq!(taken, [ops[1]]);
    }
}
