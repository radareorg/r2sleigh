//! Which registers one instruction reads on entry and writes, as `ao` states
//! them (doc/command-gap.md, rank 2). O(n · r): operations by distinct ranges.

use crate::opcode::R2ILOp;
use crate::space::SpaceId;
use crate::varnode::Varnode;

/// The registers an instruction reads on entry and the registers it writes,
/// each a register-space range in the order the operations first touch it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterAccesses {
    pub reads: Vec<Varnode>,
    pub writes: Vec<Varnode>,
    /// Whether `reads` is every register read, or an operation reads ones it does not name.
    pub reads_listed: Listed,
    /// Whether `writes` is every register written, or an operation writes ones it does not name.
    pub writes_listed: Listed,
}

/// Whether one side's list is every register the operations touch on that side (D834):
/// [`R2ILOp::reads_unstated`] and [`R2ILOp::writes_unstated`] state it per operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listed {
    /// Every operation names what it touches in its operands, so the list holds all of it.
    Operands,
    /// An operation touches registers its operands do not name (`syscall`, `cpuid`).
    Unlisted,
}

impl Listed {
    fn of(unstated: bool) -> Self {
        match unstated {
            true => Self::Unlisted,
            false => Self::Operands,
        }
    }
}

/// What `ops`, one instruction's operations in order, read on entry and write (`None` if one is `Unimplemented`),
/// each side [`Listed`]; past a local branch nothing is killed, and a `hidden` register is scratch, never a write.
pub fn register_accesses(
    ops: &[R2ILOp],
    hidden: impl Fn(&Varnode) -> bool,
) -> Option<RegisterAccesses> {
    if ops.iter().any(|op| matches!(op, R2ILOp::Unimplemented)) {
        return None;
    }
    let scratch =
        |vn: &Varnode| vn.space == SpaceId::Unique || (vn.space == SpaceId::Register && hidden(vn));
    let straight_line = !ops.iter().any(R2ILOp::is_local_branch);
    let used = match straight_line {
        true => effective(ops, scratch),
        false => vec![true; ops.len()],
    };
    let mut accesses = RegisterAccesses {
        reads: Vec::new(),
        writes: Vec::new(),
        reads_listed: Listed::of(ops.iter().any(R2ILOp::reads_unstated)),
        writes_listed: Listed::of(ops.iter().any(R2ILOp::writes_unstated)),
    };
    let mut killed: Vec<(u64, u64)> = Vec::new();
    for op in ops
        .iter()
        .zip(used)
        .filter_map(|(op, used)| used.then_some(op))
    {
        for input in op.inputs() {
            if input.space == SpaceId::Register && !covered(&killed, range(input)) {
                merge(&mut accesses.reads, input);
            }
        }
        if let Some(output) = op.output().filter(|vn| vn.space == SpaceId::Register) {
            if !hidden(output) {
                merge(&mut accesses.writes, output);
            }
            if straight_line {
                killed.push(range(output));
            }
        }
    }
    Some(accesses)
}

/// Whether each operation reaches an effect: one backward pass, a value into
/// `scratch` dropped where nothing after it reads that storage.
fn effective(ops: &[R2ILOp], scratch: impl Fn(&Varnode) -> bool) -> Vec<bool> {
    let mut needed: Vec<(SpaceId, u64, u64)> = Vec::new();
    let mut used = vec![true; ops.len()];
    let read_later = |needed: &[(SpaceId, u64, u64)], vn: &Varnode| {
        let (start, end) = range(vn);
        needed
            .iter()
            .any(|&(space, from, to)| space == vn.space && from < end && start < to)
    };
    for (index, op) in ops.iter().enumerate().rev() {
        let dead = op.is_speculatable_value()
            && op
                .output()
                .is_some_and(|out| scratch(out) && !read_later(&needed, out));
        if dead {
            used[index] = false;
            continue;
        }
        if let Some(out) = op.output().filter(|out| scratch(out)) {
            kill(&mut needed, out);
        }
        let scratches = op.inputs().filter(|vn| scratch(vn));
        needed.extend(scratches.map(|vn| {
            let (from, to) = range(vn);
            (vn.space, from, to)
        }));
    }
    used
}

/// Remove the bytes `out` defines from `needed`: no earlier write of them reaches a read after it.
fn kill(needed: &mut Vec<(SpaceId, u64, u64)>, out: &Varnode) {
    let (start, end) = range(out);
    let mut kept = Vec::with_capacity(needed.len() + 1);
    for &(space, from, to) in needed.iter() {
        if space != out.space || to <= start || end <= from {
            kept.push((space, from, to));
            continue;
        }
        kept.extend((from < start).then_some((space, from, start)));
        kept.extend((end < to).then_some((space, end, to)));
    }
    *needed = kept;
}

/// Disjoint `ranges` with each longest run of adjacent ones that exactly fills a `declared` register
/// joined into it at its first member's place (four lanes of `xmm6` are `xmm6`). O(r log r + k²).
pub fn join_tiles(ranges: Vec<Varnode>, declared: impl Fn(&Varnode) -> bool) -> Vec<Varnode> {
    let mut order: Vec<usize> = (0..ranges.len()).collect();
    order.sort_by_key(|&index| ranges[index].offset);
    let mut joined: Vec<Option<Varnode>> = ranges.into_iter().map(Some).collect();
    let mut start = 0;
    while start < order.len() {
        let Some((members, whole)) = declared_prefix(&order[start..], &joined, &declared) else {
            start += 1;
            continue;
        };
        let run = &order[start..start + members];
        let first = run.iter().copied().min().unwrap_or(order[start]);
        for &index in run {
            joined[index] = None;
        }
        joined[first] = Some(whole);
        start += members;
    }
    joined.into_iter().flatten().collect()
}

/// The longest run of two or more adjacent tiles from `order[0]` that fills a `declared` register:
/// its length and that register (`ldp d0, d1` zero-fills z0 then z1, not one 64-byte register).
fn declared_prefix(
    order: &[usize],
    joined: &[Option<Varnode>],
    declared: &impl Fn(&Varnode) -> bool,
) -> Option<(usize, Varnode)> {
    let first = joined[*order.first()?].as_ref()?;
    let mut reach = range(first).1;
    let mut longest = None;
    for (members, &index) in (2..).zip(&order[1..]) {
        let Some(next) = joined[index].as_ref().filter(|next| next.offset == reach) else {
            break;
        };
        reach = range(next).1;
        let size = u32::try_from(reach - first.offset).unwrap_or(u32::MAX);
        let whole = Varnode::new(SpaceId::Register, first.offset, size);
        if declared(&whole) {
            longest = Some((members, whole));
        }
    }
    longest
}

fn range(vn: &Varnode) -> (u64, u64) {
    (vn.offset, vn.offset.saturating_add(u64::from(vn.size)))
}

/// Whether the written ranges cover every byte of `wanted`.
fn covered(written: &[(u64, u64)], wanted: (u64, u64)) -> bool {
    let (mut from, end) = wanted;
    // Each pass moves `from` past one range, so at most `written.len()` passes.
    while from < end {
        match written
            .iter()
            .find(|(start, stop)| *start <= from && from < *stop)
        {
            Some((_, stop)) => from = *stop,
            None => return false,
        }
    }
    true
}

/// Add `vn` to `found`, joined with every entry it overlaps at the first one's place: the
/// entries are disjoint, so those and `vn` cover one interval.
fn merge(found: &mut Vec<Varnode>, vn: &Varnode) {
    let (mut start, mut end) = range(vn);
    let overlapping: Vec<usize> = (0..found.len())
        .filter(|&index| {
            let (from, to) = range(&found[index]);
            from < end && start < to
        })
        .collect();
    let Some(&first) = overlapping.first() else {
        found.push(vn.clone());
        return;
    };
    for &index in &overlapping {
        let (from, to) = range(&found[index]);
        (start, end) = (start.min(from), end.max(to));
    }
    let size = u32::try_from(end - start).unwrap_or(u32::MAX);
    found[first] = Varnode::new(SpaceId::Register, start, size);
    for &index in overlapping[1..].iter().rev() {
        found.remove(index);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode::new(SpaceId::Register, offset, size)
    }

    fn unique(offset: u64, size: u32) -> Varnode {
        Varnode::new(SpaceId::Unique, offset, size)
    }

    #[test]
    fn a_register_written_before_it_is_read_is_not_read() {
        // movzx edx, byte [rdi]: EDX = ZEXT(load); RDX = ZEXT(EDX).
        let ops = [
            R2ILOp::Load {
                dst: unique(0x100, 1),
                space: SpaceId::Ram,
                addr: reg(0x38, 8),
                ordering: crate::AccessOrdering::Plain,
            },
            R2ILOp::IntZExt {
                dst: reg(0x10, 4),
                src: unique(0x100, 1),
            },
            R2ILOp::IntZExt {
                dst: reg(0x10, 8),
                src: reg(0x10, 4),
            },
        ];
        let accesses = register_accesses(&ops, |_| false).unwrap();
        assert_eq!(accesses.reads, vec![reg(0x38, 8)]);
        assert_eq!(accesses.writes, vec![reg(0x10, 8)]);
    }

    #[test]
    fn a_read_and_write_of_one_register_is_both() {
        // add rsi, rdi: RSI = RSI + RDI.
        let ops = [R2ILOp::IntAdd {
            dst: reg(0x30, 8),
            a: reg(0x30, 8),
            b: reg(0x38, 8),
        }];
        let accesses = register_accesses(&ops, |_| false).unwrap();
        assert_eq!(accesses.reads, vec![reg(0x30, 8), reg(0x38, 8)]);
        assert_eq!(accesses.writes, vec![reg(0x30, 8)]);
    }

    #[test]
    fn neighbouring_flags_stay_apart_and_overlaps_join() {
        // Two one-byte flags side by side, then AL and AH joined by AX.
        let ops = [
            R2ILOp::Copy {
                dst: reg(0x200, 1),
                src: reg(0x1, 1),
            },
            R2ILOp::Copy {
                dst: reg(0x201, 1),
                src: reg(0x0, 1),
            },
            R2ILOp::Copy {
                dst: reg(0x202, 1),
                src: reg(0x0, 2),
            },
        ];
        let accesses = register_accesses(&ops, |_| false).unwrap();
        assert_eq!(accesses.reads, vec![reg(0x0, 2)]);
        assert_eq!(
            accesses.writes,
            vec![reg(0x200, 1), reg(0x201, 1), reg(0x202, 1)]
        );
    }

    #[test]
    fn a_write_a_local_branch_can_skip_kills_no_later_read() {
        let ops = [
            R2ILOp::CBranch {
                target: Varnode::new(SpaceId::Const, 2, 4),
                cond: reg(0x206, 1),
            },
            R2ILOp::Copy {
                dst: reg(0x0, 8),
                src: Varnode::new(SpaceId::Const, 0, 8),
            },
            R2ILOp::Copy {
                dst: reg(0x10, 8),
                src: reg(0x0, 8),
            },
        ];
        let accesses = register_accesses(&ops, |_| false).unwrap();
        assert_eq!(accesses.reads, vec![reg(0x206, 1), reg(0x0, 8)]);
        assert_eq!(accesses.writes, vec![reg(0x0, 8), reg(0x10, 8)]);
    }

    #[test]
    fn a_hidden_register_is_scratch_never_a_write() {
        // ARM `add r0, r1, r2` without S: Sleigh computes tmpCY (0x66) from CY (0x62), unused.
        let hidden = |vn: &Varnode| vn.offset == 0x66;
        let dead = [
            R2ILOp::IntCarry {
                dst: reg(0x66, 1),
                a: reg(0x24, 4),
                b: reg(0x28, 4),
            },
            R2ILOp::IntAdd {
                dst: reg(0x20, 4),
                a: reg(0x24, 4),
                b: reg(0x28, 4),
            },
        ];
        let accesses = register_accesses(&dead, hidden).unwrap();
        assert_eq!(accesses.reads, vec![reg(0x24, 4), reg(0x28, 4)]);
        assert_eq!(accesses.writes, vec![reg(0x20, 4)]);
        // With S, the scratch is committed to CY: its inputs are read, it is not written.
        let committed = [
            R2ILOp::BoolXor {
                dst: reg(0x66, 1),
                a: reg(0x62, 1),
                b: reg(0x63, 1),
            },
            R2ILOp::Copy {
                dst: reg(0x62, 1),
                src: reg(0x66, 1),
            },
        ];
        let accesses = register_accesses(&committed, hidden).unwrap();
        assert_eq!(accesses.reads, vec![reg(0x62, 1), reg(0x63, 1)]);
        assert_eq!(accesses.writes, vec![reg(0x62, 1)]);
        // Unmarked, the same scratch is a register the instruction writes.
        let unmarked = register_accesses(&dead, |_| false).unwrap();
        assert_eq!(unmarked.writes, vec![reg(0x66, 1), reg(0x20, 4)]);
    }

    #[test]
    fn an_overwritten_scratch_value_reaches_no_read() {
        // u = RAX; u = RBX; RCX = u: only RBX reaches the write, for a temporary or a hidden register.
        for scratch in [unique(0x100, 8), reg(0x400, 8)] {
            let ops = [
                R2ILOp::Copy {
                    dst: scratch.clone(),
                    src: reg(0x0, 8),
                },
                R2ILOp::Copy {
                    dst: scratch.clone(),
                    src: reg(0x18, 8),
                },
                R2ILOp::Copy {
                    dst: reg(0x8, 8),
                    src: scratch.clone(),
                },
            ];
            let accesses = register_accesses(&ops, |vn| vn.offset == 0x400).unwrap();
            assert_eq!(accesses.reads, vec![reg(0x18, 8)], "{scratch:?}");
            assert_eq!(accesses.writes, vec![reg(0x8, 8)], "{scratch:?}");
        }
    }

    #[test]
    fn lanes_that_fill_a_register_are_that_register() {
        let lanes = vec![
            reg(0x1208, 4),
            reg(0x1200, 4),
            reg(0x1204, 4),
            reg(0x120c, 4),
            reg(0x200, 1),
        ];
        let joined = join_tiles(lanes, |vn| *vn == reg(0x1200, 16));
        assert_eq!(joined, vec![reg(0x1200, 16), reg(0x200, 1)]);
        // Neighbouring flags fill no register, so stay apart.
        let flags = vec![reg(0x200, 1), reg(0x201, 1)];
        assert_eq!(
            join_tiles(flags.clone(), |vn| *vn == reg(0x1200, 16)),
            flags
        );
    }

    #[test]
    fn adjacent_registers_split_at_their_declared_boundary() {
        // ldp d0, d1: eight 8-byte tiles over z0 and z1, each declared as d, q and z.
        let tiles = (0..8).map(|at| reg(0x5000 + 8 * at, 8)).collect();
        let declared =
            |vn: &Varnode| [0x5000, 0x5020].contains(&vn.offset) && [8, 16, 32].contains(&vn.size);
        assert_eq!(
            join_tiles(tiles, declared),
            vec![reg(0x5000, 32), reg(0x5020, 32)]
        );
    }

    #[test]
    fn an_address_nothing_uses_is_not_read() {
        // nop dword [rax + rax]: the operand's address is computed and dropped.
        let ops = [R2ILOp::IntAdd {
            dst: unique(0x200, 8),
            a: reg(0x0, 8),
            b: reg(0x0, 8),
        }];
        let accesses = register_accesses(&ops, |_| false).unwrap();
        assert_eq!((accesses.reads, accesses.writes), (vec![], vec![]));
        assert_eq!(accesses.reads_listed, Listed::Operands);
    }

    #[test]
    fn a_user_operation_leaves_both_lists_unlisted() {
        // syscall: one CallOther whose operands name only the code; it reads RAX and writes RCX/R11.
        let ops = [
            R2ILOp::Copy {
                dst: reg(0x80, 8),
                src: reg(0x10, 8),
            },
            R2ILOp::CallOther {
                output: None,
                userop: 5,
                inputs: vec![Varnode::new(SpaceId::Const, 5, 4)],
            },
        ];
        let accesses = register_accesses(&ops, |_| false).unwrap();
        assert_eq!(accesses.reads, vec![reg(0x10, 8)]);
        assert_eq!(accesses.writes, vec![reg(0x80, 8)]);
        assert_eq!(accesses.reads_listed, Listed::Unlisted);
        assert_eq!(accesses.writes_listed, Listed::Unlisted);
    }

    #[test]
    fn cpuid_reads_what_it_does_not_name_and_writes_only_its_output() {
        let ops = [R2ILOp::CpuId {
            dst: unique(0x200, 8),
        }];
        let accesses = register_accesses(&ops, |_| false).unwrap();
        assert_eq!(accesses.reads_listed, Listed::Unlisted);
        assert_eq!(accesses.writes_listed, Listed::Operands);
    }

    #[test]
    fn an_unimplemented_operation_states_no_accesses() {
        let ops = [
            R2ILOp::Unimplemented,
            R2ILOp::Copy {
                dst: reg(0x0, 4),
                src: reg(0x4, 4),
            },
        ];
        assert_eq!(register_accesses(&ops, |_| false), None);
    }

    #[test]
    fn a_load_nothing_uses_still_reads_its_address() {
        let ops = [R2ILOp::Load {
            dst: unique(0x200, 8),
            space: SpaceId::Ram,
            addr: reg(0x0, 8),
            ordering: crate::AccessOrdering::Plain,
        }];
        assert_eq!(
            register_accesses(&ops, |_| false).unwrap().reads,
            vec![reg(0x0, 8)]
        );
    }

    #[test]
    fn a_partly_written_register_is_still_read() {
        // AL written, then EAX read: its upper bytes are the entry value's.
        let ops = [
            R2ILOp::Copy {
                dst: reg(0x0, 1),
                src: Varnode::new(SpaceId::Const, 1, 1),
            },
            R2ILOp::Copy {
                dst: reg(0x10, 4),
                src: reg(0x0, 4),
            },
        ];
        assert_eq!(
            register_accesses(&ops, |_| false).unwrap().reads,
            vec![reg(0x0, 4)]
        );
    }
}
