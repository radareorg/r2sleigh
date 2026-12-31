//! Renaming checked while it runs, in builds with debug assertions (ROADMAP D970).
//! The rule and what it trusts: doc/adr-call-boundary.md, "D970 as built".

use std::ops::Range;

use crate::phi::DefinitionSitesByIdentity;
use crate::var::SSAVar;

/// One entry for each definition and dropped merge open on the dominator path, so the check adds
/// O(1) to each of renaming's own steps. Empty where the build has no debug assertions.
#[derive(Debug, Default)]
pub(crate) struct ReadCheck {
    cells: Vec<Cell>,
    /// The blocks phi placement was told define each identity, one ascending run per cell.
    sites: Vec<u64>,
}

#[derive(Debug, Default)]
struct Cell {
    sites: Range<usize>,
    /// The bytes of each open value that some path to it wrote and its version does not name.
    misnamed: Vec<u64>,
}

/// The bits of `size` bytes at `at`; a root is at most 64 bytes wide.
pub(crate) const fn bytes(at: u64, size: u32) -> u64 {
    const fn below(byte: u64) -> u64 {
        if byte < 64 { (1 << byte) - 1 } else { u64::MAX }
    }
    below(at + size as u64) & !below(at)
}

impl ReadCheck {
    /// A cell for each identity, in the definitions' order.
    pub(crate) fn of(definitions: &DefinitionSitesByIdentity) -> Self {
        if !cfg!(debug_assertions) {
            return Self::default();
        }
        let mut check = Self::default();
        for sites in definitions.values() {
            let start = check.sites.len();
            check.sites.extend_from_slice(sites);
            check.cells.push(Cell {
                sites: start..check.sites.len(),
                misnamed: Vec::new(),
            });
        }
        check
    }

    /// A block whose merges of `pruned` were dropped: their identities hold no one definition.
    pub(crate) fn enter_pruned(&mut self, pruned: &[usize]) {
        for cell in pruned {
            self.cells[*cell].misnamed.push(u64::MAX);
        }
    }

    pub(crate) fn leave_pruned(&mut self, pruned: &[usize]) {
        for cell in pruned {
            self.cells[*cell].misnamed.pop();
        }
    }

    /// A definition of every byte.
    pub(crate) fn define(&mut self, cell: usize) {
        if let Some(cell) = self.cells.get_mut(cell) {
            cell.misnamed.push(0);
        }
    }

    /// The definition just made is a merge whose `dead` bytes nothing reads, so no source of it
    /// was checked for them.
    pub(crate) fn merge(&mut self, cell: usize, dead: u64) {
        if let Some(misnamed) = (self.cells.get_mut(cell)).and_then(|cell| cell.misnamed.last_mut())
        {
            *misnamed = dead;
        }
    }

    /// The definition just made wrote these bytes and kept the rest of the value before it.
    pub(crate) fn keep_outside(&mut self, cell: usize, at: u64, size: u32) {
        if let Some([.., before, after]) =
            (self.cells.get_mut(cell)).map(|cell| cell.misnamed.as_mut_slice())
        {
            *after = *before & !bytes(at, size);
        }
    }

    /// The scope of a definition ends; `site` is the block that made it, none for a merge.
    pub(crate) fn leave_definition(&mut self, cell: usize, site: Option<u64>) {
        let Some(cell) = self.cells.get_mut(cell) else {
            return;
        };
        cell.misnamed.pop();
        let sites = &self.sites[cell.sites.clone()];
        assert!(
            site.is_none_or(|site| sites.binary_search(&site).is_ok()),
            "block {site:x?} defines a register phi placement was not told it defines"
        );
    }

    /// `read` is read in `bytes`.
    pub(crate) fn read(&self, cell: usize, bytes: u64, read: &SSAVar) {
        let misnamed = (self.cells.get(cell)).and_then(|cell| cell.misnamed.last());
        assert!(
            misnamed.is_none_or(|misnamed| misnamed & bytes == 0),
            "a register read names a definition that does not reach it: {read:?}"
        );
    }
}

#[cfg(test)]
mod tests {
    use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};

    use super::*;
    use crate::cfg::CFG;
    use crate::control::UncheckedSsaWorkControl;
    use crate::domtree::DomTree;
    use crate::function::RegisterFamilyInfo;
    use crate::phi::PhiPlacement;
    use crate::rename::{RenameInputs, rename_function};

    const JOINS: [u64; 2] = [0x1008, 0x1010];

    /// Renames `r8 = 1; if (r9) r8 = 2; if (r9) r8 = 3; r9 = r8` without the merges at `dropped`.
    fn renamed_without(dropped: Option<u64>, forget: fn(&mut DefinitionSitesByIdentity)) {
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
        let mut definitions = crate::phi::collect_defs_from_cfg_with_names_storage_and_control(
            &cfg, None, None, control,
        )
        .expect("no limit");
        let mut phis =
            PhiPlacement::compute_with_storage_and_control(&cfg, &domtree, &definitions, control)
                .expect("no limit");
        if let Some(dropped) = dropped {
            let merges = phis.at_mut(&cfg, dropped);
            merges.pruned = merges.placed.drain(..).map(|phi| phi.cell).collect();
            assert!(!merges.pruned.is_empty(), "a merge at {dropped:#x}");
        }
        forget(&mut definitions);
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
        renamed_without(None, |_| ());
    }

    #[test]
    #[should_panic(expected = "names a definition that does not reach it")]
    fn a_read_past_a_dropped_merge_is_misnamed() {
        renamed_without(Some(JOINS[1]), |_| ());
    }

    /// Nothing but the later merge's edge reads what the dropped one joined.
    #[test]
    #[should_panic(expected = "names a definition that does not reach it")]
    fn a_merge_source_past_a_dropped_merge_is_misnamed() {
        renamed_without(Some(JOINS[0]), |_| ());
    }

    #[test]
    #[should_panic(expected = "phi placement was not told it defines")]
    fn a_definition_in_a_block_that_is_no_site_is_found() {
        renamed_without(None, |definitions| {
            (definitions.values_mut()).for_each(|sites| sites.retain(|site| *site != 0x100c));
        });
    }

    /// A write (`true`) or read of the bytes from the first to before the second.
    type Access = (bool, (u32, u32));

    const ROOT: u64 = 0x100;

    /// Renames `r = 0` and then `blocks`, each its accesses to `r` and its branch target,
    /// `width` bytes wide; `forced` drops every merge liveness kept.
    fn renamed(blocks: &[(&[Access], Option<u64>)], width: u32, big_endian: bool, forced: bool) {
        let families = RegisterFamilyInfo::from_register_storages([("r", ROOT, width)])
            .with_big_endian(big_endian);
        let block = |(at, (accesses, target)): (usize, &(&[Access], Option<u64>))| {
            let mut block = R2ILBlock::new(at as u64 * 4, 4);
            for (write, (from, to)) in *accesses {
                let lane = Varnode::new(SpaceId::Register, ROOT + u64::from(*from), to - from);
                block.push(match write {
                    true => R2ILOp::Copy {
                        dst: lane,
                        src: Varnode::constant(1, to - from),
                    },
                    false => R2ILOp::Store {
                        space: SpaceId::Ram,
                        addr: Varnode::constant(0x9000, 8),
                        val: lane,
                        ordering: r2il::AccessOrdering::Plain,
                    },
                });
            }
            block.push(match target {
                Some(target) => R2ILOp::CBranch {
                    target: Varnode::constant(*target, 8),
                    cond: Varnode::new(SpaceId::Register, 0x200, 1),
                },
                None if at + 1 == blocks.len() => R2ILOp::Return {
                    target: Varnode::constant(0, 8),
                },
                None => return block,
            });
            block
        };
        let blocks = blocks.iter().enumerate().map(block).collect::<Vec<_>>();
        let cfg = CFG::from_blocks(&blocks).expect("a graph");
        let domtree = DomTree::compute(&cfg);
        let control = &UncheckedSsaWorkControl;
        let naming = crate::phi::IdentityNaming {
            reg_names: None,
            families: Some(&families),
        };
        let definitions = crate::phi::collect_defs_from_cfg_with_names_storage_and_control(
            &cfg,
            None,
            Some(&families),
            control,
        )
        .expect("no limit");
        let calls = crate::call_writes::CallWrites::default();
        let live_in = crate::phi::live_in_by_block(&cfg, &calls, &[], naming, &definitions);
        let mut phis =
            PhiPlacement::compute_with_storage_and_control(&cfg, &domtree, &definitions, control)
                .expect("no limit")
                .retain_live(&cfg, &live_in, Some(&families));
        for block in cfg.block_addrs().filter(|_| forced) {
            let merges = phis.at_mut(&cfg, block);
            (merges.pruned).extend(merges.placed.drain(..).map(|phi| phi.cell));
        }
        let inputs = RenameInputs {
            cfg: &cfg,
            domtree: &domtree,
            phi_placement: &phis,
            reg_names: None,
            calls: None,
        };
        let families = Some(std::sync::Arc::new(families.clone()));
        rename_function(inputs, &definitions, families, control).expect("no limit");
    }

    /// Every lane of a register `width` bytes wide.
    fn lanes(width: u32) -> Vec<(u32, u32)> {
        (0..width)
            .flat_map(|from| (from + 1..=width).map(move |to| (from, to)))
            .collect()
    }

    /// Every choice of three lanes of such a register, in both byte orders.
    fn layouts(width: u32) -> impl Iterator<Item = ([(u32, u32); 3], bool)> {
        let lanes = lanes(width);
        let count = lanes.len();
        (0..count * count * count * 2).map(move |at| {
            let at_lane = |nth: usize| lanes[at / 2 / count.pow(nth as u32) % count];
            ([at_lane(2), at_lane(1), at_lane(0)], at % 2 == 1)
        })
    }

    /// One arm writes `a`, the join writes `b` and reads `c`; or a loop reads `c`, writes `a` and
    /// is left for a read of `b`. With the merges liveness kept, no layout is misnamed.
    #[test]
    fn no_layout_of_lanes_is_misnamed_where_liveness_drops_the_merges() {
        for width in 1..=8 {
            let whole: &[Access] = &[(true, (0, width))];
            for ([a, b, c], big_endian) in layouts(width) {
                let join: &[Access] = &[(true, b), (false, c)];
                let arm: &[Access] = &[(true, a)];
                renamed(
                    &[(whole, Some(8)), (arm, None), (join, None)],
                    width,
                    big_endian,
                    false,
                );
                let body: &[Access] = &[(false, c), (true, a)];
                let left: &[Access] = &[(false, b)];
                renamed(
                    &[(whole, None), (body, Some(4)), (left, None)],
                    width,
                    big_endian,
                    false,
                );
            }
        }
    }

    /// Without the join's merge a read is found exactly where it reads a byte the join itself did
    /// not write, so wherever a byte read has two definitions.
    #[test]
    fn a_dropped_merge_is_found_by_the_bytes_read() {
        for width in 1..=4 {
            let whole: &[Access] = &[(true, (0, width))];
            for ([a, b, c], big_endian) in layouts(width) {
                let join: &[Access] = &[(true, b), (false, c)];
                let arm: &[Access] = &[(true, a)];
                let blocks = [(whole, Some(8)), (arm, None), (join, None)];
                let found =
                    std::panic::catch_unwind(|| renamed(&blocks, width, big_endian, true)).is_err();
                let holds = |(from, to): (u32, u32), byte: &u32| (from..to).contains(byte);
                let unwritten = |byte: &u32| holds(c, byte) && !holds(b, byte);
                let two = (0..width).any(|byte| unwritten(&byte) && holds(a, &byte));
                assert!(found || !two, "{width}: {a:?} {b:?} {c:?}");
                assert_eq!(found, (0..width).any(|byte| unwritten(&byte)));
            }
        }
    }

    /// A write into a misnamed root leaves the bytes it does not write misnamed, and no more.
    #[test]
    fn a_misnamed_root_is_read_only_where_no_write_covers_it() {
        let mut check = ReadCheck {
            cells: vec![Cell::default()],
            sites: Vec::new(),
        };
        let misnames = |check: &ReadCheck, at, size| {
            let read = SSAVar::new("r8", 1, 16);
            std::panic::catch_unwind(|| check.read(0, bytes(at, size), &read)).is_err()
        };
        assert!(!misnames(&check, 0, 16));
        check.enter_pruned(&[0]);
        assert!(misnames(&check, 0, 16));
        check.define(0);
        check.keep_outside(0, 0, 8);
        assert!(!misnames(&check, 0, 8));
        assert!(misnames(&check, 8, 8));
        assert!(misnames(&check, 0, 16));
        check.define(0);
        check.keep_outside(0, 8, 56);
        assert!(!misnames(&check, 0, 64));
        check.leave_definition(0, None);
        check.leave_definition(0, None);
        // A merge live in its low half alone names nothing above it.
        check.define(0);
        check.merge(0, bytes(8, 8));
        assert!(!misnames(&check, 0, 8));
        assert!(misnames(&check, 8, 8));
        // Past the merge the dropped one still stands; past its block nothing is misnamed.
        check.leave_definition(0, None);
        assert!(misnames(&check, 0, 8));
        check.leave_pruned(&[0]);
        assert!(!misnames(&check, 0, 64));
    }
}
