//! The renamed form checked against the machine's own order: every register read names the one
//! definition that reaches it, so a merge that was not placed is found here (ROADMAP D970).

use std::collections::VecDeque;

use rustc_hash::FxHashMap;

use crate::cfg::CFG;
use crate::op::SSAOp;
use crate::phi::{DefinitionSitesByIdentity, PhiPlacement};
use crate::rename::RenamedFunction;
use crate::var::{CanonicalStorageSpace, SSAVar};

/// The version of each register that reaches a point; `MANY` where two do and no merge joins them.
type Reaching = Vec<u32>;
const MANY: u32 = u32::MAX;

/// A cell for each register spelling and width that names one storage; versions under a spelling
/// two storages share do not compare, so it has none.
struct Cells<'a>(FxHashMap<(&'a str, u32), Option<usize>>);

impl<'a> Cells<'a> {
    fn of(definitions: &'a DefinitionSitesByIdentity) -> Self {
        let registers = (definitions.keys())
            .filter(|identity| identity.storage.space == CanonicalStorageSpace::Register);
        let mut cells = FxHashMap::default();
        for (at, identity) in registers.enumerate() {
            cells
                .entry((identity.name.as_str(), identity.size))
                .and_modify(|cell| *cell = None)
                .or_insert(Some(at));
        }
        Self(cells)
    }

    fn cell(&self, var: &SSAVar) -> Option<usize> {
        *self.0.get(&(var.name(), var.size))?
    }

    /// Whether `read` names a version other than the one `state` holds.
    fn misnames(&self, state: &Reaching, read: &SSAVar) -> bool {
        (self.cell(read)).is_some_and(|cell| state[cell] != read.version)
    }

    fn define(&self, state: &mut Reaching, op: &SSAOp) {
        if let Some((cell, dst)) = op.dst().and_then(|dst| Some((self.cell(dst)?, dst))) {
            state[cell] = dst.version;
        }
    }
}

/// The first read, in block order, of a version other than the one that reaches it.
/// Forward over the blocks; a cell only climbs from one version to `MANY`, so it ends.
pub(crate) fn misnamed_read(
    cfg: &CFG,
    definitions: &DefinitionSitesByIdentity,
    phis: &PhiPlacement,
    renamed: &RenamedFunction,
) -> Option<String> {
    let cells = Cells::of(definitions);
    let ops = |addr: u64| renamed.blocks.get(&addr).map_or(&[][..], Vec::as_slice);
    let mut entering: FxHashMap<u64, Reaching> = FxHashMap::default();
    entering.insert(cfg.entry, vec![0; definitions.len()]);
    let mut worklist = VecDeque::from([cfg.entry]);
    while let Some(addr) = worklist.pop_front() {
        let mut state = entering[&addr].clone();
        (ops(addr).iter()).for_each(|op| cells.define(&mut state, op));
        for successor in cfg.successors(addr) {
            if joined(&mut entering, successor, &state) {
                worklist.push_back(successor);
            }
        }
    }
    let mut stale = Stale::default();
    renamed.block_order.iter().find_map(|&addr| {
        let mut state = entering.get(&addr)?.clone();
        for op in ops(addr) {
            let misnamed = |read: &SSAVar| cells.misnames(&state, read);
            if let Some(read) = stale.read_by(op, misnamed) {
                return Some(format!("{read:?} in {op:?} of block {addr:#x}"));
            }
            cells.define(&mut state, op);
        }
        (cfg.successors(addr).into_iter()).find_map(|successor| {
            let merges = phis.get_phis(successor).iter().zip(ops(successor));
            merges.into_iter().find_map(|(phi, op)| {
                let from = phi.predecessors.iter().position(|from| *from == addr)?;
                let SSAOp::Phi { sources, .. } = op else {
                    return None;
                };
                let read = (sources.get(from)).filter(|read| cells.misnames(&state, read))?;
                Some(format!("{read:?} from {addr:#x} in {op:?}"))
            })
        })
    })
}

/// The bytes of a value that an insert took from a misnamed root: dead where later inserts cover
/// them, as `movsd` from memory does. A merge ends the walk: its own source was checked.
#[derive(Default)]
struct Stale(FxHashMap<SSAVar, u128>);

impl Stale {
    /// The source of `op` that reads a byte no reaching definition wrote.
    fn read_by<'o>(
        &mut self,
        op: &'o SSAOp,
        misnamed: impl Fn(&SSAVar) -> bool,
    ) -> Option<&'o SSAVar> {
        let bytes = |at: u64, size: u32| {
            (at..at + u64::from(size)).fold(0, |mask, byte| {
                mask | u32::try_from(byte).map_or(0, |byte| 1u128.checked_shl(byte).unwrap_or(0))
            })
        };
        let known = &mut self.0;
        let held = |known: &FxHashMap<SSAVar, u128>, read: &SSAVar| {
            if misnamed(read) {
                u128::MAX
            } else {
                known.get(read).copied().unwrap_or(0)
            }
        };
        match op {
            // A merge reads on its edges; a restore names the value from before the call.
            SSAOp::Phi { .. } | SSAOp::CallRestore { .. } => None,
            SSAOp::Insert(insert) => {
                let at = insert.position.constant_bits()? / 8;
                let left = held(known, &insert.src)
                    & bytes(0, insert.dst.size)
                    & !bytes(at, insert.value.size);
                if left != 0 {
                    known.insert(insert.dst.clone(), left);
                }
                (held(known, &insert.value) != 0).then_some(&insert.value)
            }
            SSAOp::Subpiece { dst, src, offset } => {
                (held(known, src) & bytes(u64::from(*offset), dst.size) != 0).then_some(src)
            }
            _ => (op.sources().into_iter()).find(|read| held(known, read) != 0),
        }
    }
}

/// Join `state` into what enters `block`; whether that changed.
fn joined(entering: &mut FxHashMap<u64, Reaching>, block: u64, state: &Reaching) -> bool {
    let Some(before) = entering.get_mut(&block) else {
        entering.insert(block, state.clone());
        return true;
    };
    let mut changed = false;
    for (held, new) in before.iter_mut().zip(state) {
        if *held != MANY && held != new {
            *held = MANY;
            changed = true;
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};

    use super::*;
    use crate::control::UncheckedSsaWorkControl;
    use crate::domtree::DomTree;
    use crate::rename::{RenameInputs, rename_function};

    const JOINS: [u64; 2] = [0x1008, 0x1010];

    /// Renames `r8 = 1; if (r9) r8 = 2; if (r9) r8 = 3; r9 = r8` without the merges at `dropped`.
    fn renamed_without(dropped: Option<u64>) {
        let register = |offset| Varnode::new(SpaceId::Register, offset, 8);
        let set = |value| R2ILOp::Copy {
            dst: register(8),
            src: Varnode::constant(value, 8),
        };
        let past = |target| R2ILOp::CBranch {
            target: Varnode::constant(target, 8),
            cond: register(16),
        };
        let read = R2ILOp::Copy {
            dst: register(16),
            src: register(8),
        };
        let end = R2ILOp::Return {
            target: Varnode::constant(0, 8),
        };
        let block = |addr, ops: Vec<R2ILOp>| {
            let mut block = R2ILBlock::new(addr, 4);
            ops.into_iter().for_each(|op| block.push(op));
            block
        };
        let cfg = CFG::from_blocks(&[
            block(0x1000, vec![set(1), past(JOINS[0])]),
            block(0x1004, vec![set(2)]),
            block(JOINS[0], vec![past(JOINS[1])]),
            block(0x100c, vec![set(3)]),
            block(JOINS[1], vec![read, end]),
        ])
        .expect("a graph");
        let domtree = DomTree::compute(&cfg);
        let control = &UncheckedSsaWorkControl;
        let definitions = crate::phi::collect_defs_from_cfg_with_names_storage_and_control(
            &cfg, None, None, control,
        )
        .expect("no limit");
        let mut phis =
            PhiPlacement::compute_with_storage_and_control(&cfg, &domtree, &definitions, control)
                .expect("no limit");
        if let Some(dropped) = dropped {
            assert!(
                phis.phis.remove(&dropped).is_some(),
                "a merge at {dropped:#x}"
            );
        }
        let inputs = RenameInputs {
            cfg: &cfg,
            domtree: &domtree,
            phi_placement: &phis,
            reg_names: None,
            calls: None,
        };
        rename_function(inputs, &definitions, None, control).expect("no limit");
    }

    #[test]
    fn reads_with_every_merge_placed_name_what_reaches() {
        renamed_without(None);
    }

    #[test]
    #[should_panic(expected = "names a definition that does not reach it")]
    fn a_read_past_a_dropped_merge_is_misnamed() {
        renamed_without(Some(JOINS[1]));
    }

    /// Nothing but the later merge's edge reads what the dropped one joined.
    #[test]
    #[should_panic(expected = "names a definition that does not reach it")]
    fn a_merge_source_past_a_dropped_merge_is_misnamed() {
        renamed_without(Some(JOINS[0]));
    }

    /// An insert into a misnamed root leaves the bytes it does not write misnamed, and no more.
    #[test]
    fn a_misnamed_root_is_read_only_where_no_insert_covers_it() {
        let root = |version| SSAVar::new("r8", version, 16);
        let half = |name| SSAVar::new(name, 1, 8);
        let insert = |version, at| {
            SSAOp::Insert(Box::new(crate::op::InsertOp {
                dst: root(version),
                src: root(version - 1),
                value: half("half"),
                position: SSAVar::constant(at, 8),
            }))
        };
        let read = |version, offset| SSAOp::Subpiece {
            dst: half("read"),
            src: root(version),
            offset,
        };
        let copy = |version| SSAOp::Copy {
            dst: SSAVar::new("copy", 1, 16),
            src: root(version),
        };
        let mut stale = Stale::default();
        let mut misnames = |op: SSAOp| stale.read_by(&op, |read| *read == root(1)).is_some();
        assert!(misnames(copy(1)));
        assert!(!misnames(insert(2, 0)));
        assert!(!misnames(read(2, 0)));
        assert!(misnames(read(2, 8)));
        assert!(misnames(copy(2)));
        assert!(!misnames(insert(3, 64)));
        assert!(!misnames(copy(3)));
    }
}
