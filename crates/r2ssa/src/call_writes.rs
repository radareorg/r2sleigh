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
                let row = *row_of
                    .entry((callee.target, callee.sited))
                    .or_insert_with(|| {
                        let result = callee.target.and_then(|target| results.get(&target));
                        written.add_row(&callee, &clobbered, result)
                    });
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
