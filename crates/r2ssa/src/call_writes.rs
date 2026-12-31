//! What each call of one body defines, stated once; phi placement, liveness and renaming read
//! this and nothing else (doc/adr-call-boundary.md, "One statement of a call's writes").

use std::collections::{BTreeMap, BTreeSet};

use rustc_hash::FxHashMap;

use crate::cfg::CFG;
use crate::function::RegisterFamilyInfo;
use crate::phi::{
    DefinitionSitesByIdentity, IdentityNaming, RenameIdentity, call_boundary_identities,
    clobber_identity,
};
use crate::rename::{CallBoundaryConfig, CalleeBoundary};
use crate::var::CanonicalStorageId;

/// A lane of a root: its byte offset in register space, its width, its least significant bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WrittenLane {
    pub size: u32,
    pub lsb: u64,
}

/// One root some call of the body may write.
#[derive(Debug)]
struct Root {
    identity: RenameIdentity,
    /// The lanes a call writes, where the convention keeps the rest of the root.
    lanes: Option<Box<[WrittenLane]>>,
}

/// One root one call writes.
#[derive(Debug, Clone, Copy)]
struct Write {
    root: u32,
    /// The callee's own result: defined whole, whatever part the convention keeps.
    result: bool,
}

/// How a call writes a root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RootWrite<'a> {
    /// Every byte; no earlier value of the root is read after the call.
    Whole,
    /// These lanes, inserted into the value the root held.
    Lanes(&'a [WrittenLane]),
}

/// A row of `CallWrites`: calls whose callee states the same share one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CallRow(u32);

impl CallRow {
    pub(crate) const fn index(self) -> usize {
        self.0 as usize
    }
}

/// What every call of one body reads and writes, by operation.
#[derive(Debug, Default)]
pub(crate) struct CallWrites {
    arguments: BTreeSet<RenameIdentity>,
    /// Every root a row names, in identity order.
    roots: Vec<Root>,
    rows: Vec<Box<[Write]>>,
    calls: FxHashMap<(u64, usize), CallRow>,
    stack_pointer: Option<CanonicalStorageId>,
}

impl CallWrites {
    /// O(calls x log callees + distinct callees x clobbered registers).
    pub(crate) fn of(
        cfg: &CFG,
        boundary: &CallBoundaryConfig,
        naming: IdentityNaming<'_>,
        defs: &DefinitionSitesByIdentity,
    ) -> Self {
        let IdentityNaming {
            reg_names,
            families,
        } = naming;
        let named = |storages: &[CanonicalStorageId]| {
            (storages.iter())
                .map(|storage| clobber_identity(*storage, reg_names, families))
                .collect::<BTreeSet<_>>()
        };
        let clobbered = named(&boundary.clobbered);
        let results = (boundary.result_by_target.iter())
            .map(|(target, reg)| {
                let named = call_boundary_identities(defs, reg, reg_names, families);
                (*target, named)
            })
            .collect::<BTreeMap<_, _>>();
        let all = (clobbered.iter().chain(results.values().flatten())).collect::<BTreeSet<_>>();
        let roots = all
            .into_iter()
            .map(|identity| Root {
                lanes: written_lanes(boundary, families, identity.storage),
                identity: identity.clone(),
            })
            .collect::<Vec<_>>();
        let mut written = Self {
            arguments: named(&boundary.argument_regs),
            roots,
            rows: Vec::new(),
            calls: FxHashMap::default(),
            stack_pointer: boundary.stack_pointer_restored_by_callee,
        };
        let mut row_of = BTreeMap::new();
        for addr in cfg.block_addrs() {
            let Some(block) = cfg.get_block(addr) else {
                continue;
            };
            for (at, op) in block.ops.iter().enumerate().filter(|(_, op)| op.is_call()) {
                let callee = boundary.callee_boundary(op, block.op_instruction_addr(at));
                let result = callee.target.and_then(|target| results.get(&target));
                let row = *row_of
                    .entry((callee.target, callee.sited))
                    .or_insert_with(|| written.add_row(&callee, &clobbered, result));
                written.calls.insert((addr, at), row);
            }
        }
        written
    }

    fn add_row(
        &mut self,
        callee: &CalleeBoundary<'_>,
        clobbered: &BTreeSet<RenameIdentity>,
        results: Option<&BTreeSet<RenameIdentity>>,
    ) -> CallRow {
        let row = (0u32..).zip(&self.roots).filter_map(|(at, root)| {
            let result = results.is_some_and(|results| results.contains(&root.identity));
            let written = result || clobbered.contains(&root.identity);
            (written && !callee.leaves(root.identity.storage, result))
                .then_some(Write { root: at, result })
        });
        let row = row.collect();
        self.rows.push(row);
        CallRow(u32::try_from(self.rows.len() - 1).expect("fewer callees than operations"))
    }

    /// The row of the call at `op` of `block`; none where the operation is no call.
    pub(crate) fn row(&self, block: u64, op: usize) -> Option<CallRow> {
        self.calls.get(&(block, op)).copied()
    }

    /// Every row, by index.
    pub(crate) fn rows(&self) -> impl Iterator<Item = CallRow> + use<> {
        (0..u32::try_from(self.rows.len()).expect("rows are numbered in u32")).map(CallRow)
    }

    /// Each root the calls of `row` write and how, in identity order.
    pub(crate) fn written(
        &self,
        row: CallRow,
    ) -> impl Iterator<Item = (&RenameIdentity, RootWrite<'_>)> {
        self.rows[row.index()].iter().map(|write| {
            let root = &self.roots[write.root as usize];
            let how = match &root.lanes {
                Some(lanes) if !write.result => RootWrite::Lanes(lanes),
                _ => RootWrite::Whole,
            };
            (&root.identity, how)
        })
    }

    /// The registers a call reads without naming them in an operand.
    pub(crate) const fn arguments(&self) -> &BTreeSet<RenameIdentity> {
        &self.arguments
    }

    /// The stack pointer, where the convention says a callee puts it back.
    pub(crate) const fn stack_pointer(&self) -> Option<CanonicalStorageId> {
        self.stack_pointer
    }
}

/// The lanes of `root` a call writes where the convention keeps the rest; none where it keeps no
/// byte, or where the root is no whole family slot and is written whole.
fn written_lanes(
    boundary: &CallBoundaryConfig,
    families: Option<&RegisterFamilyInfo>,
    root: CanonicalStorageId,
) -> Option<Box<[WrittenLane]>> {
    let families = families?;
    let slot = families
        .root_slot_containing(root.offset, root.size)
        .filter(|slot| slot.offset == root.offset && slot.width == root.size)?;
    let written = boundary.written_within(root);
    if written == [(root.offset, root.offset + u64::from(root.size))] {
        return None;
    }
    let lane = |(start, end): (u64, u64)| {
        let size = u32::try_from(end - start).expect("a lane inside its root");
        WrittenLane {
            size,
            lsb: families.lane_lsb_byte(slot, start, size) * 8,
        }
    };
    Some(written.into_iter().map(lane).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rename::CallBoundaryDef;

    const ROOT: u64 = 0x100;

    const fn register(offset: u64, size: u32) -> CanonicalStorageId {
        CanonicalStorageId {
            space: crate::CanonicalStorageSpace::Register,
            offset,
            size,
        }
    }

    /// Calls through one slot, through none, and to an address equal to the slot share no row:
    /// the slot's convention keeps the register, the other two calls write it.
    #[test]
    fn calls_that_differ_in_target_or_slot_share_no_row() {
        const SLOT: u64 = 0x9000;
        let carrier = register(ROOT, 8);
        let convention = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
            .preserved([carrier])
            .build();
        let through = r2il::Varnode::register(0x10, 8);
        let mut block = r2il::R2ILBlock::new(0x1000, 12);
        for (at, op) in [
            r2il::R2ILOp::CallInd {
                target: through.clone(),
            },
            r2il::R2ILOp::CallInd { target: through },
            r2il::R2ILOp::Call {
                target: r2il::Varnode::ram(SLOT, 8),
            },
        ]
        .into_iter()
        .enumerate()
        {
            block.push_from(op, 0x1000 + 4 * at as u64);
        }
        let cfg = CFG::from_blocks(&[block]).expect("a graph");
        let slots = BTreeMap::from([(
            crate::SourceCallSiteIdentity::new(0x1000, register(0x10, 8)),
            SLOT,
        )]);
        let models = BTreeMap::from([(SLOT, convention)]);
        let mut boundary = CallBoundaryConfig {
            clobbered: vec![carrier],
            sites: std::sync::Arc::new(crate::function::SiteModels::new(models, &slots)),
            ..CallBoundaryConfig::default()
        };
        // The callee at that address returns its result in the register.
        let result = CallBoundaryDef {
            name: "r".to_owned(),
            size: 8,
        };
        boundary.result_by_target.insert(SLOT, result);
        let families = RegisterFamilyInfo::from_register_storages([("r", ROOT, 8)]);
        let naming = IdentityNaming {
            reg_names: None,
            families: Some(&families),
        };
        let calls = CallWrites::of(&cfg, &boundary, naming, &BTreeMap::new());
        let written = |op| {
            calls
                .written(calls.row(0x1000, op).expect("a call"))
                .count()
        };
        assert_eq!([written(0), written(1), written(2)], [0, 1, 1]);
    }

    /// Every way to keep some bytes of an 8-byte register, against the bytes themselves, in both
    /// byte orders: a lane starts, counted from the least significant byte, where the run does.
    #[test]
    fn written_lanes_are_the_runs_of_bytes_the_convention_does_not_keep() {
        for (big_endian, kept) in [false, true]
            .into_iter()
            .flat_map(|big| (0..=0xff_u32).map(move |kept| (big, kept)))
        {
            let families = RegisterFamilyInfo::from_register_storages([("r", ROOT, 8)])
                .with_big_endian(big_endian);
            let boundary = CallBoundaryConfig {
                preserved: (0..8)
                    .filter(|byte| kept >> byte & 1 == 1)
                    .map(|byte| register(ROOT + byte, 1))
                    .collect(),
                ..CallBoundaryConfig::default()
            };
            for (offset, size) in [(ROOT, 4), (ROOT + 4, 4)] {
                let lanes = written_lanes(&boundary, Some(&families), register(offset, size));
                assert!(lanes.is_none(), "{offset:#x} is no root");
            }
            let lanes = written_lanes(&boundary, Some(&families), register(ROOT, 8));
            assert_eq!(
                lanes.is_none(),
                kept == 0,
                "a register written whole has no lanes"
            );
            let lanes = lanes.unwrap_or_default();
            let mut written = 0_u32;
            for lane in &lanes {
                assert_eq!(lane.lsb % 8, 0);
                let run = ((1 << lane.size) - 1) << (lane.lsb / 8);
                assert_eq!(written & run, 0, "{kept:08b}: {lanes:?}");
                written |= run;
            }
            let bytes = if kept == 0 { 0 } else { !kept as u8 };
            let expected = u32::from(if big_endian {
                bytes.reverse_bits()
            } else {
                bytes
            });
            assert_eq!(written, expected, "{kept:08b}: {lanes:?}");
            let runs = (expected & !(expected << 1)).count_ones();
            assert_eq!(lanes.len(), runs as usize, "{kept:08b}: {lanes:?}");
        }
    }
}
