//! Phi-node placement for SSA construction.
//!
//! This module implements the phi-node placement algorithm using the
//! iterated dominance frontier, as described by Cytron et al.

use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};

use crate::call_writes::{CallRow, CallWrites, RootWrite};
use crate::cfg::CFG;
use crate::control::{SsaExecutionStopReason, SsaWorkControl};
use crate::dense::{IdVec, Node};
use crate::domtree::DomTree;
use crate::function::{RegisterFamilyInfo, RegisterFamilySlot};
use crate::naming::{RegisterNameMap, varnode_to_name};
use crate::var::{CanonicalStorageId, CanonicalStorageSpace, SSAVar};

/// Exact identity used by phi placement and SSA renaming.
///
/// The semantic name remains presentation advice. Width is part of the
/// identity because Sleigh may reuse one Unique offset for unrelated scratch
/// values of different widths, and register-name maps may expose multiple
/// slices under one spelling. Canonical storage completes the identity; the
/// name remains a separate presentation projection.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct RenameIdentity {
    pub name: String,
    pub size: u32,
    pub storage: CanonicalStorageId,
}

impl RenameIdentity {
    pub(crate) fn new(name: impl Into<String>, storage: CanonicalStorageId) -> Self {
        Self {
            name: name.into(),
            size: storage.size,
            storage,
        }
    }

    /// `instruction` reads or writes the varnode; a temporary is that instruction's own.
    pub(crate) fn from_varnode(
        varnode: &r2il::Varnode,
        reg_names: Option<&RegisterNameMap>,
        instruction: u64,
    ) -> Self {
        Self::new(
            varnode_to_name(varnode, reg_names, instruction),
            CanonicalStorageId::from_varnode(varnode),
        )
    }

    /// The identity a varnode is renamed under: its register family's root
    /// when the architecture's geometry puts it inside a wider register, and
    /// the exact varnode otherwise (doc/adr-register-identity.md §2).
    pub(crate) fn for_varnode(
        varnode: &r2il::Varnode,
        reg_names: Option<&RegisterNameMap>,
        families: Option<&RegisterFamilyInfo>,
        instruction: u64,
    ) -> Self {
        match register_root_slot(varnode, families) {
            Some(root) => Self::for_root_slot(root, reg_names),
            None => Self::from_varnode(varnode, reg_names, instruction),
        }
    }

    /// The root's identity is the one its own varnode would get, so a whole
    /// read of the register and a lane read of it name one value.
    pub(crate) fn for_root_slot(
        root: RegisterFamilySlot,
        reg_names: Option<&RegisterNameMap>,
    ) -> Self {
        let varnode = r2il::Varnode {
            space: r2il::SpaceId::Register,
            offset: root.offset,
            size: root.width,
        };
        Self::from_varnode(&varnode, reg_names, NO_TEMPORARY)
    }

    pub(crate) fn synthetic(name: impl Into<String>, size: u32) -> Self {
        Self::new(name, CanonicalStorageId::unknown(0, size))
    }

    pub(crate) fn as_var(&self, version: u32, disambiguator: u32) -> SSAVar {
        SSAVar::new(&self.name, version, self.size).with_rename_disambiguator(disambiguator)
    }
}

/// The instruction a varnode that cannot be a temporary is read at: none is asked.
const NO_TEMPORARY: u64 = 0;

/// A temporary belongs to one instruction, which lies in one block, so no merge carries one.
fn is_temporary(identity: &RenameIdentity) -> bool {
    identity.storage.space == CanonicalStorageSpace::Unique
}

pub(crate) type DefinitionSitesByIdentity = BTreeMap<RenameIdentity, Vec<u64>>;

/// Information about phi nodes to be placed in the CFG.
#[derive(Debug, Clone)]
pub(crate) struct PhiPlacement {
    /// The merges at each block, by its number in the graph (`CFG::number`).
    merges: IdVec<Node, BlockMerges>,
}

/// The merges of one block.
#[derive(Debug, Clone, Default)]
pub(crate) struct BlockMerges {
    /// Phi nodes to place, in identity order.
    pub placed: Vec<PhiInfo>,
    /// The places, among the definitions, of the identities whose merge was dropped as dead.
    /// Only renaming's debug check reads them, so only a build with debug assertions fills them.
    pub pruned: Vec<usize>,
}

/// Information about a single phi node.
#[derive(Debug, Clone)]
pub(crate) struct PhiInfo {
    /// The identity's place among the definitions.
    pub cell: usize,
    /// The bytes no path on from the merge reads, counted from the least significant; `pruned`'s
    /// fellow, empty without debug assertions.
    pub dead: u64,
    /// Typed rename identity. The name inside it is retained for presentation.
    pub identity: RenameIdentity,
    /// The predecessor blocks that contribute values.
    pub predecessors: Vec<u64>,
}

impl PhiPlacement {
    /// Compute phi placement while polling dominance-frontier worklists.
    pub(crate) fn compute_with_storage_and_control<C: SsaWorkControl + ?Sized>(
        cfg: &CFG,
        domtree: &DomTree,
        defs: &DefinitionSitesByIdentity,
        control: &C,
    ) -> Result<Self, SsaExecutionStopReason> {
        control.poll()?;
        let blocks = cfg.graph().node_count();
        let mut merges = IdVec::from_fn(blocks, |_| BlockMerges::default());

        for (cell, (identity, def_blocks)) in defs.iter().enumerate() {
            control.poll()?;
            if is_temporary(identity) {
                continue;
            }
            let mut phi_blocks: Vec<u64> = domtree
                .iterated_frontier_with_control(def_blocks, control)?
                .into_iter()
                .collect();
            phi_blocks.sort_unstable();

            for phi_block in phi_blocks {
                control.poll()?;
                // A merge has two or more ways in, the entry included: where
                // the body branches back to it, the entry edge is one of them.
                let preds = cfg.predecessors(phi_block);
                if preds.len() >= 2 {
                    let phi_info = PhiInfo {
                        cell,
                        dead: 0,
                        identity: identity.clone(),
                        predecessors: preds,
                    };
                    let block = cfg.number(phi_block).expect("a frontier block");
                    merges[block].placed.push(phi_info);
                }
            }
        }

        for block in cfg.block_addrs().filter_map(|addr| cfg.number(addr)) {
            control.poll()?;
            merges[block].placed.sort_unstable_by(|lhs, rhs| {
                lhs.identity
                    .cmp(&rhs.identity)
                    .then(lhs.predecessors.cmp(&rhs.predecessors))
            });
        }

        control.poll()?;
        Ok(Self { merges })
    }

    /// Keep only the merges whose identity is live on entry to their block.
    pub(crate) fn retain_live(
        mut self,
        cfg: &CFG,
        live_in: &LiveIn,
        families: Option<&crate::function::RegisterFamilyInfo>,
    ) -> Self {
        for block in cfg.block_addrs() {
            let BlockMerges { placed, pruned } = self.at_mut(cfg, block);
            placed.retain(|phi| {
                let live = live_in.is_live(block, &phi.identity);
                pruned.extend((cfg!(debug_assertions) && !live).then_some(phi.cell));
                live
            });
            for phi in placed.iter_mut().filter(|_| cfg!(debug_assertions)) {
                phi.dead = live_in.dead_bytes(block, &phi.identity, families);
            }
        }
        self
    }

    /// The merges of the block at `block`, which the graph holds.
    pub(crate) fn at_mut(&mut self, cfg: &CFG, block: u64) -> &mut BlockMerges {
        &mut self.merges[cfg.number(block).expect("a block of the graph")]
    }

    fn at(&self, cfg: &CFG, block: u64) -> Option<&BlockMerges> {
        self.merges.get(cfg.number(block)?)
    }

    /// Get phi nodes for a specific block.
    pub(crate) fn get_phis(&self, cfg: &CFG, block: u64) -> &[PhiInfo] {
        self.at(cfg, block)
            .map_or(&[], |merges| merges.placed.as_slice())
    }

    /// The identities whose merge at `block` was dropped as dead, by place among the definitions.
    pub(crate) fn pruned(&self, cfg: &CFG, block: u64) -> &[usize] {
        self.at(cfg, block)
            .map_or(&[], |merges| merges.pruned.as_slice())
    }
}

/// The root slot a register varnode lies inside, when it is a lane of a wider
/// register the architecture declares.
pub(crate) fn register_root_slot(
    varnode: &r2il::Varnode,
    families: Option<&RegisterFamilyInfo>,
) -> Option<RegisterFamilySlot> {
    if !matches!(varnode.space, r2il::SpaceId::Register) {
        return None;
    }
    families?.root_slot_over(varnode.offset, varnode.size)
}

/// Collect definitions and storage while polling the block/operation scan.
pub(crate) fn collect_defs_from_cfg_with_names_storage_and_control<C: SsaWorkControl + ?Sized>(
    cfg: &CFG,
    reg_names: Option<&RegisterNameMap>,
    families: Option<&RegisterFamilyInfo>,
    control: &C,
) -> Result<DefinitionSitesByIdentity, SsaExecutionStopReason> {
    control.poll()?;
    let mut defs = DefinitionSitesByIdentity::new();

    for addr in cfg.block_addrs() {
        control.poll()?;
        let Some(block) = cfg.get_block(addr) else {
            continue;
        };
        for (index, op) in block.ops.iter().enumerate() {
            control.poll()?;
            let instruction = block.op_instruction_addr(index).unwrap_or(block.addr);
            for varnode in op.inputs() {
                if !matches!(varnode.space, r2il::SpaceId::Const) {
                    let identity =
                        RenameIdentity::for_varnode(varnode, reg_names, families, instruction);
                    defs.entry(identity).or_default();
                }
            }
            if let Some(varnode) = op.output() {
                let identity =
                    RenameIdentity::for_varnode(varnode, reg_names, families, instruction);
                let sites = defs.entry(identity).or_default();
                let first = sites.last() != Some(&addr);
                sites.extend(first.then_some(addr));
            }
        }
    }

    control.poll()?;
    Ok(defs)
}

/// The identity a call's clobber of one register defines: the root its reads are renamed under.
pub(crate) fn clobber_identity(
    storage: CanonicalStorageId,
    reg_names: Option<&RegisterNameMap>,
    families: Option<&RegisterFamilyInfo>,
) -> RenameIdentity {
    let varnode = r2il::Varnode {
        space: r2il::SpaceId::Register,
        offset: storage.offset,
        size: storage.size,
    };
    RenameIdentity::for_varnode(&varnode, reg_names, families, NO_TEMPORARY)
}

/// The rename identities one call-boundary register names.
///
/// Renaming resolves these itself and, doing so per call site, could see an
/// identity a previous site had just created. Resolving once against the
/// definitions the body already has removes that order dependency.
pub(crate) fn call_boundary_identities(
    defs: &DefinitionSitesByIdentity,
    reg: &crate::rename::CallBoundaryDef,
    reg_names: Option<&RegisterNameMap>,
    families: Option<&RegisterFamilyInfo>,
) -> BTreeSet<RenameIdentity> {
    // A convention register is one family: whatever width it is named at,
    // the identity it defines or reads is the family's root.
    if let Some(root) = families.and_then(|families| families.root_slot_for_name(&reg.name)) {
        return BTreeSet::from([RenameIdentity::for_root_slot(root, reg_names)]);
    }
    let needle = reg.name.to_ascii_lowercase();
    let mut identities = defs
        .keys()
        .filter(|candidate| {
            candidate.size == reg.size && candidate.name.to_ascii_lowercase() == needle
        })
        .cloned()
        .collect::<BTreeSet<_>>();
    if identities.is_empty()
        && let Some(reg_names) = reg_names
    {
        for ((offset, size), candidate) in reg_names {
            if *size == reg.size && candidate.eq_ignore_ascii_case(&reg.name) {
                identities.insert(RenameIdentity::new(
                    candidate,
                    CanonicalStorageId {
                        space: crate::CanonicalStorageSpace::Register,
                        offset: *offset,
                        size: *size,
                    },
                ));
            }
        }
    }
    if identities.is_empty() {
        identities.insert(RenameIdentity::synthetic(&reg.name, reg.size));
    }
    identities
}

/// Record the definitions renaming will add at every call, so a join of a call's definition and
/// an instruction's has its merge. A register the body never mentions is read by no statement.
pub(crate) fn add_call_boundary_def_sites(
    cfg: &CFG,
    calls: &CallWrites,
    defs: &mut DefinitionSitesByIdentity,
) {
    for block in cfg.blocks() {
        let rows = (0..block.ops.len()).filter_map(|at| calls.row(block.addr, at));
        for (identity, _) in rows.flat_map(|row| calls.written(row)) {
            if let Some(sites) = defs.get_mut(identity) {
                sites.push(block.addr);
            }
        }
    }
    for sites in defs.values_mut() {
        sites.sort_unstable();
        sites.dedup();
    }
}

/// Where each identity is live, so a phi is placed only where a read can see
/// it.
///
/// A call reads its arguments and a return its value through the convention
/// rather than through an operand, so both are added to the reads a block
/// makes; without them the carrier a return hands back looks dead everywhere.
pub(crate) fn live_in_by_block(
    cfg: &CFG,
    calls: &CallWrites,
    return_regs: &[CanonicalStorageId],
    naming: IdentityNaming<'_>,
    defs: &DefinitionSitesByIdentity,
) -> LiveIn {
    let IdentityNaming {
        reg_names,
        families,
    } = naming;
    let arguments = (calls.arguments().iter())
        .filter(|identity| defs.contains_key(*identity))
        .collect::<Vec<_>>();
    let returned = (return_regs.iter())
        .map(|storage| clobber_identity(*storage, reg_names, families))
        .filter(|identity| defs.contains_key(identity))
        .collect::<BTreeSet<_>>();

    // Number every identity the walk can name, then answer in words.
    //
    // Liveness used to be an ordered set of identities per block, rebuilt from
    // the successors on every visit, with the identity of each operand
    // constructed -- name and all -- each time an operation was looked at. The
    // question asked of the result is only whether one identity is live at one
    // block, one identity's liveness does not depend on another's, and the set
    // of identities a function can name is fixed before the walk starts. So
    // the identities are numbered once, each operation's effect on them is
    // recorded once, and the fixed point is bitwise.
    let mut numbering = IdentityNumbers {
        naming,
        identities: Vec::new(),
        numbers: FxHashMap::default(),
        bases: Vec::new(),
        bits: 0,
    };

    let addrs = cfg.block_addrs().collect::<Vec<_>>();
    let mut effects: Vec<Vec<LivenessOpEffect>> = Vec::with_capacity(addrs.len());
    let mut present = Vec::with_capacity(addrs.len());
    for addr in &addrs {
        let Some(block) = cfg.get_block(*addr) else {
            effects.push(Vec::new());
            present.push(false);
            continue;
        };
        present.push(true);
        let rows = (block.ops.iter().enumerate())
            .map(|(index, op)| {
                let instruction = block.op_instruction_addr(index).unwrap_or(block.addr);
                numbering.effect(op, instruction, calls.row(*addr, index))
            })
            .collect();
        effects.push(rows);
    }
    // A call or a return reads or writes the whole of each register the
    // convention names.
    let argument_bytes = (arguments.into_iter())
        .filter_map(|identity| numbering.whole(identity))
        .collect::<Vec<_>>();
    let returned_bytes = (returned.iter())
        .filter_map(|identity| numbering.whole(identity))
        .collect::<Vec<_>>();
    // Only a root the call defines whole dies there: a lane is inserted into the value before.
    let killed_bytes = (calls.rows())
        .map(|row| {
            let whole = calls
                .written(row)
                .filter(|(_, how)| *how == RootWrite::Whole);
            whole
                .filter_map(|(identity, _)| numbering.whole(identity))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let IdentityNumbers {
        numbers,
        bases,
        bits,
        ..
    } = numbering;

    let words = (bits as usize).div_ceil(64).max(1);
    let mut live = vec![0u64; addrs.len() * words];
    let mut position = FxHashMap::with_capacity_and_hasher(addrs.len(), Default::default());
    for (index, addr) in addrs.iter().enumerate() {
        position.insert(*addr, index);
    }
    let mut worklist = addrs
        .iter()
        .enumerate()
        .rev()
        .filter(|(index, _)| present[*index])
        .map(|(index, _)| index)
        .collect::<std::collections::VecDeque<_>>();
    let mut queued = vec![true; addrs.len()];
    let mut scratch = vec![0u64; words];
    while let Some(index) = worklist.pop_front() {
        queued[index] = false;
        let addr = addrs[index];
        scratch.iter_mut().for_each(|word| *word = 0);
        for successor in cfg.successors(addr) {
            let Some(successor) = position.get(&successor).copied() else {
                continue;
            };
            let base = successor * words;
            for (word, value) in scratch.iter_mut().zip(&live[base..base + words]) {
                *word |= value;
            }
        }
        for effect in effects[index].iter().rev() {
            match effect.boundary {
                LivenessBoundary::Call(row) => {
                    for bytes in &killed_bytes[row.index()] {
                        set_bits(&mut scratch, bytes, false);
                    }
                    for bytes in &argument_bytes {
                        set_bits(&mut scratch, bytes, true);
                    }
                }
                LivenessBoundary::Return => {
                    for bytes in &returned_bytes {
                        set_bits(&mut scratch, bytes, true);
                    }
                }
                LivenessBoundary::None => {}
            }
            if let Some(bytes) = &effect.kill {
                set_bits(&mut scratch, bytes, false);
            }
            for bytes in &effect.reads {
                set_bits(&mut scratch, bytes, true);
            }
        }
        let base = index * words;
        if live[base..base + words] == scratch[..] {
            continue;
        }
        live[base..base + words].copy_from_slice(&scratch);
        for predecessor in cfg.predecessors(addr) {
            let Some(predecessor) = position.get(&predecessor).copied() else {
                continue;
            };
            if present[predecessor] && !queued[predecessor] {
                queued[predecessor] = true;
                worklist.push_back(predecessor);
            }
        }
    }

    LiveIn {
        live,
        words,
        position,
        numbers,
        bases,
    }
}

/// Which bytes of each numbered identity are live on entry to each block: the fixpoint's own
/// bit matrix, asked one identity at one block, rather than a set built for every block.
pub(crate) struct LiveIn {
    live: Vec<u64>,
    words: usize,
    position: FxHashMap<u64, usize>,
    numbers: FxHashMap<RenameIdentity, u32>,
    bases: Vec<std::ops::Range<u32>>,
}

impl LiveIn {
    /// Whether any byte of `identity` is live on entry to `block`; an identity no operation
    /// names, or a block the walk never reached, is not.
    pub(crate) fn is_live(&self, block: u64, identity: &RenameIdentity) -> bool {
        let (Some(index), Some(number)) = (self.position.get(&block), self.numbers.get(identity))
        else {
            return false;
        };
        let base = index * self.words;
        any_bit(
            &self.live[base..base + self.words],
            &self.bases[*number as usize],
        )
    }

    /// The bytes of a live `identity` no path on from `block`'s entry reads, counted from the
    /// least significant.
    fn dead_bytes(
        &self,
        block: u64,
        identity: &RenameIdentity,
        families: Option<&crate::function::RegisterFamilyInfo>,
    ) -> u64 {
        let (Some(index), Some(number)) = (self.position.get(&block), self.numbers.get(identity))
        else {
            return 0;
        };
        let live = &self.live[index * self.words..];
        let bits = self.bases[*number as usize].clone();
        let root = crate::function::RegisterFamilySlot {
            family_id: 0,
            offset: identity.storage.offset,
            width: identity.size,
        };
        (bits.enumerate())
            .filter(|(_, bit)| live[*bit as usize / 64] & (1 << (bit % 64)) == 0)
            .map(|(byte, _)| match families {
                Some(families) => families.lane_lsb_byte(root, root.offset + byte as u64, 1),
                None => byte as u64,
            })
            .map(|byte| 1u64.checked_shl(byte as u32).unwrap_or(0))
            .sum()
    }
}

/// How a varnode is named as a rename identity: the register names and the
/// register families that put a lane inside its root.
#[derive(Debug, Clone, Copy)]
pub(crate) struct IdentityNaming<'a> {
    pub reg_names: Option<&'a RegisterNameMap>,
    pub families: Option<&'a RegisterFamilyInfo>,
}

/// Every identity a walk names, numbered in the order first met, with one
/// liveness bit per byte of it.
///
/// Liveness is by byte rather than by identity because a lane is renamed as
/// its root: writing `edx` defines `rdx`'s low four bytes and keeps the rest,
/// and reading `edx` reads only those four. Counted by identity, a lane write
/// ends nothing and a lane read keeps the whole root live, so the root merges
/// wherever any of it was ever written. Counted by byte, a lane write ends
/// the bytes it writes, and the root merges only where some byte is read
/// before it is written again.
struct IdentityNumbers<'a> {
    naming: IdentityNaming<'a>,
    identities: Vec<RenameIdentity>,
    numbers: FxHashMap<RenameIdentity, u32>,
    /// Each identity's bytes, as a range of bits.
    bases: Vec<std::ops::Range<u32>>,
    bits: u32,
}

impl IdentityNumbers<'_> {
    fn number_identity(&mut self, identity: RenameIdentity) -> u32 {
        if let Some(number) = self.numbers.get(&identity) {
            return *number;
        }
        let number = self.identities.len() as u32;
        let width = identity.storage.size.max(1);
        self.bases.push(self.bits..self.bits + width);
        self.bits += width;
        self.identities.push(identity.clone());
        self.numbers.insert(identity, number);
        number
    }

    /// The bits of the bytes `varnode` covers in the identity it is renamed
    /// as: a lane's own bytes of its root, or the whole of anything else.
    fn bytes(&mut self, varnode: &r2il::Varnode, instruction: u64) -> std::ops::Range<u32> {
        let identity = RenameIdentity::for_varnode(
            varnode,
            self.naming.reg_names,
            self.naming.families,
            instruction,
        );
        let root = identity.storage;
        let number = self.number_identity(identity);
        let whole = self.bases[number as usize].clone();
        let lane = varnode
            .offset
            .checked_sub(root.offset)
            .and_then(|start| u32::try_from(start).ok())
            .filter(|start| start + varnode.size <= root.size);
        match lane {
            Some(start) if register_root_slot(varnode, self.naming.families).is_some() => {
                whole.start + start..whole.start + start + varnode.size
            }
            _ => whole,
        }
    }

    /// All the bytes of an identity the walk has met; `None` for one it
    /// never met, which no operation reads or writes.
    fn whole(&self, identity: &RenameIdentity) -> Option<std::ops::Range<u32>> {
        let number = self.numbers.get(identity)?;
        Some(self.bases[*number as usize].clone())
    }

    /// What one operation reads and defines, as renaming writes it.
    /// A temporary is never live where a block begins (`is_temporary`), so it has no bits.
    fn effect(
        &mut self,
        op: &r2il::R2ILOp,
        instruction: u64,
        call: Option<CallRow>,
    ) -> LivenessOpEffect {
        let tracked = |varnode: &&r2il::Varnode| {
            !matches!(varnode.space, r2il::SpaceId::Const | r2il::SpaceId::Unique)
        };
        let kill = op
            .output()
            .filter(tracked)
            .map(|varnode| self.bytes(varnode, instruction));
        let reads = op
            .inputs()
            .filter(tracked)
            .map(|varnode| self.bytes(varnode, instruction))
            .collect();
        LivenessOpEffect {
            boundary: match (call, op) {
                (Some(row), _) => LivenessBoundary::Call(row),
                (None, r2il::R2ILOp::Return { .. }) => LivenessBoundary::Return,
                (None, _) => LivenessBoundary::None,
            },
            kill,
            reads,
        }
    }
}

/// What one operation does to the liveness of the numbered identities.
struct LivenessOpEffect {
    boundary: LivenessBoundary,
    kill: Option<std::ops::Range<u32>>,
    reads: Vec<std::ops::Range<u32>>,
}

/// Set or clear a range of bits.
fn set_bits(words: &mut [u64], bits: &std::ops::Range<u32>, on: bool) {
    for bit in bits.clone() {
        let (word, mask) = (bit as usize / 64, 1u64 << (bit % 64));
        if on {
            words[word] |= mask;
        } else {
            words[word] &= !mask;
        }
    }
}

/// Whether any bit of a range is set.
fn any_bit(words: &[u64], bits: &std::ops::Range<u32>) -> bool {
    bits.clone()
        .any(|bit| words[bit as usize / 64] & (1u64 << (bit % 64)) != 0)
}

/// The convention's own reads and writes at a call or a return.
enum LivenessBoundary {
    None,
    Call(CallRow),
    Return,
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2il::{MemoryOrdering, R2ILBlock, R2ILOp, SpaceId, Varnode};

    fn varnode(space: SpaceId, offset: u64, size: u32) -> Varnode {
        Varnode {
            space,
            offset,
            size,
        }
    }

    /// Each operation that writes a register without an arithmetic opcode: the
    /// loop below defines `r0` only through it.
    fn conditional_writers() -> Vec<(&'static str, R2ILOp)> {
        let r0 = || varnode(SpaceId::Register, 0, 8);
        let r8 = || varnode(SpaceId::Register, 8, 8);
        let flag = || varnode(SpaceId::Unique, 0x100, 1);
        let ordering = MemoryOrdering::Relaxed;
        vec![
            (
                "select",
                R2ILOp::Select {
                    dst: r0(),
                    cond: flag(),
                    if_true: r0(),
                    if_false: r8(),
                },
            ),
            (
                "load linked",
                R2ILOp::LoadLinked {
                    dst: r0(),
                    space: SpaceId::Ram,
                    addr: r8(),
                    ordering,
                },
            ),
            (
                "guarded load",
                R2ILOp::LoadGuarded {
                    dst: r0(),
                    space: SpaceId::Ram,
                    addr: r8(),
                    guard: flag(),
                    ordering: r2il::AccessOrdering::Plain,
                },
            ),
            (
                "store conditional",
                R2ILOp::StoreConditional {
                    result: Some(r0()),
                    space: SpaceId::Ram,
                    addr: r8(),
                    val: r8(),
                    ordering,
                },
            ),
            (
                "compare and swap",
                R2ILOp::Atomic(Box::new(r2il::AtomicAccess {
                    dst: r0(),
                    space: SpaceId::Ram,
                    addr: r8(),
                    update: r2il::AtomicUpdate::CompareExchange {
                        expected: r0(),
                        replacement: r8(),
                    },
                    ordering,
                })),
            ),
            (
                "atomic fetch",
                R2ILOp::Atomic(Box::new(r2il::AtomicAccess {
                    dst: r0(),
                    space: SpaceId::Ram,
                    addr: r8(),
                    update: r2il::AtomicUpdate::Fetch {
                        op: r2il::AtomicFetchOp::Add,
                        operand: r8(),
                    },
                    ordering,
                })),
            ),
        ]
    }

    /// One arm writes two registers and the join reads bytes 8 to 15 of the wide one alone: its merge
    /// stays, dead in every other byte, and the merge of the register nothing reads is dropped.
    #[test]
    fn a_kept_merge_is_dead_in_the_bytes_nothing_reads_and_a_dead_merge_is_dropped() {
        const WIDE: u64 = 0x100;
        const UNREAD: u64 = 0x200;
        const JOIN: u64 = 0x1008;
        let register = |offset, size| varnode(SpaceId::Register, offset, size);
        let set = |dst: Varnode| R2ILOp::Copy {
            src: varnode(SpaceId::Const, 1, dst.size),
            dst,
        };
        let block = |addr, ops| R2ILBlock {
            addr,
            size: 4,
            ops,
            ..Default::default()
        };
        let past = R2ILOp::CBranch {
            target: varnode(SpaceId::Ram, JOIN, 8),
            cond: register(0x300, 1),
        };
        let both = || vec![set(register(WIDE, 64)), set(register(UNREAD, 8))];
        let read = R2ILOp::Store {
            space: SpaceId::Ram,
            addr: varnode(SpaceId::Const, 0x9000, 8),
            val: register(WIDE + 8, 8),
            ordering: r2il::AccessOrdering::Plain,
        };
        let end = R2ILOp::Return {
            target: varnode(SpaceId::Const, 0, 8),
        };
        let cfg = CFG::from_blocks(&[
            block(0x1000, [both(), vec![past]].concat()),
            block(0x1004, both()),
            block(JOIN, vec![read, end]),
        ])
        .expect("a graph");
        let families =
            RegisterFamilyInfo::from_register_storages([("wide", WIDE, 64), ("unread", UNREAD, 8)]);
        let naming = IdentityNaming {
            reg_names: None,
            families: Some(&families),
        };
        let control = &crate::control::UncheckedSsaWorkControl;
        let definitions = collect_defs_from_cfg_with_names_storage_and_control(
            &cfg,
            None,
            Some(&families),
            control,
        )
        .expect("no limit");
        let live_in = live_in_by_block(&cfg, &CallWrites::default(), &[], naming, &definitions);
        let domtree = DomTree::compute(&cfg);
        let phis =
            PhiPlacement::compute_with_storage_and_control(&cfg, &domtree, &definitions, control)
                .expect("no limit")
                .retain_live(&cfg, &live_in, Some(&families));
        let cell = |offset| {
            (definitions.keys())
                .position(|identity| identity.storage.offset == offset)
                .expect("a defined register")
        };
        let kept = (phis.get_phis(&cfg, JOIN).iter())
            .map(|phi| (phi.cell, phi.dead))
            .collect::<Vec<_>>();
        assert_eq!(kept, [(cell(WIDE), !0xff00)]);
        assert_eq!(phis.pruned(&cfg, JOIN), [cell(UNREAD)]);
    }

    /// A register a loop reads on entry and writes only through a conditional
    /// write merges at the header: the back edge carries the written value.
    #[test]
    fn a_register_only_a_conditional_write_defines_merges_at_the_loop_header() {
        for (name, writer) in conditional_writers() {
            let r0 = || varnode(SpaceId::Register, 0, 8);
            let flag = || varnode(SpaceId::Unique, 0x100, 1);
            let blocks = vec![
                R2ILBlock {
                    addr: 0x1000,
                    size: 4,
                    ops: vec![R2ILOp::Copy {
                        dst: r0(),
                        src: varnode(SpaceId::Const, 0, 8),
                    }],
                    ..Default::default()
                },
                R2ILBlock {
                    addr: 0x1004,
                    size: 8,
                    ops: vec![
                        R2ILOp::IntEqual {
                            dst: flag(),
                            a: r0(),
                            b: varnode(SpaceId::Const, 7, 8),
                        },
                        writer,
                        R2ILOp::CBranch {
                            target: varnode(SpaceId::Ram, 0x1004, 8),
                            cond: flag(),
                        },
                    ],
                    ..Default::default()
                },
                R2ILBlock {
                    addr: 0x100c,
                    size: 4,
                    ops: vec![R2ILOp::Return {
                        target: varnode(SpaceId::Const, 0, 8),
                    }],
                    ..Default::default()
                },
            ];
            let function =
                crate::function::SSAFunction::from_blocks_raw(&blocks, None).expect("raw SSA");
            let header = function.named_block(0x1004).expect("loop header");
            let merged = header
                .phis()
                .iter()
                .find(|phi| phi.dst.name() == r0_name(&function));
            let phi =
                merged.unwrap_or_else(|| panic!("{name}: no merge of r0:\n{}", function.dump()));
            let defined = header
                .ops()
                .iter()
                .find_map(|op| op.dst().filter(|dst| dst.name() == phi.dst.name()).cloned());
            let carried = phi
                .sources
                .iter()
                .find(|(pred, _)| *pred == 0x1004)
                .map(|(_, var)| var.clone());
            assert_eq!(
                carried,
                defined,
                "{name}: the back edge carries the write:\n{}",
                function.dump()
            );
        }
    }

    fn r0_name(function: &crate::function::SSAFunction) -> String {
        let entry = function.named_block(0x1000).expect("entry");
        entry.ops()[0].dst().expect("r0 written").name().to_owned()
    }
}
