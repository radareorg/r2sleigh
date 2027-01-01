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
    for addr in &addrs {
        let Some(block) = cfg.get_block(*addr) else {
            effects.push(Vec::new());
            continue;
        };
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
    let live = LiveBlocks::solve(cfg, addrs, words, |index, scratch| {
        for effect in effects[index].iter().rev() {
            match effect.boundary {
                LivenessBoundary::Call(row) => {
                    for bytes in &killed_bytes[row.index()] {
                        set_bits(scratch, bytes, false);
                    }
                    for bytes in &argument_bytes {
                        set_bits(scratch, bytes, true);
                    }
                }
                LivenessBoundary::Return => {
                    for bytes in &returned_bytes {
                        set_bits(scratch, bytes, true);
                    }
                }
                LivenessBoundary::None => {}
            }
            if let Some(bytes) = &effect.kill {
                set_bits(scratch, bytes, false);
            }
            for bytes in &effect.reads {
                set_bits(scratch, bytes, true);
            }
        }
    });

    LiveIn {
        live,
        numbers,
        bases,
    }
}

/// Add the bits of `from` to `into`.
fn add_bits(into: &mut [u64], from: &[u64]) {
    (into.iter_mut().zip(from)).for_each(|(word, from)| *word |= from);
}

/// What a backward liveness fixpoint found live on entry to each block: `words` words for each of
/// `blocks`, which ascend.
struct LiveBlocks {
    blocks: Vec<u64>,
    words: usize,
    live: Vec<u64>,
}

impl LiveBlocks {
    /// `enter` turns what leaves the n-th of `blocks` into what enters it. Bits only rise, so a
    /// block is queued again at most once per bit.
    fn solve(cfg: &CFG, blocks: Vec<u64>, words: usize, enter: impl Fn(usize, &mut [u64])) -> Self {
        let mut worklist = (0..blocks.len())
            .rev()
            .collect::<std::collections::VecDeque<_>>();
        let mut queued = vec![true; blocks.len()];
        let mut scratch = vec![0u64; words];
        let mut solved = Self {
            live: vec![0u64; blocks.len() * words],
            blocks,
            words,
        };
        while let Some(index) = worklist.pop_front() {
            queued[index] = false;
            let addr = solved.blocks[index];
            scratch.fill(0);
            (cfg.successors(addr).iter())
                .filter_map(|successor| solved.at(*successor))
                .for_each(|live| add_bits(&mut scratch, live));
            enter(index, &mut scratch);
            let live = &mut solved.live[index * words..(index + 1) * words];
            if live == scratch {
                continue;
            }
            live.copy_from_slice(&scratch);
            let risen = (cfg.predecessors(addr).into_iter())
                .filter_map(|predecessor| solved.blocks.binary_search(&predecessor).ok());
            worklist.extend(risen.filter(|index| !std::mem::replace(&mut queued[*index], true)));
        }
        solved
    }

    /// The words of `block`, one of the walk's.
    fn at(&self, block: u64) -> Option<&[u64]> {
        let index = self.blocks.binary_search(&block).ok()?;
        self.live.get(index * self.words..(index + 1) * self.words)
    }
}

/// What a lookup by storage and place asks for where no operand names it; the optimizer's choice.
/// Phi placement leaves it out: a merge without a phi answers such a lookup `Conflict`, not a value.
pub(crate) struct PlaceReads<'a> {
    /// What a call reads, under every convention a call of the program may have: the context's
    /// `calls` joins them, and one site's own model would be too few.
    pub(crate) call: Vec<CanonicalStorageId>,
    /// What the function hands back where it returns.
    pub(crate) leave: Vec<CanonicalStorageId>,
    /// Read at every place: a memory access and a call both ask where the stack is.
    pub(crate) stack_pointer: Option<CanonicalStorageId>,
    /// The calls the walk ended at: past one proven never to come back nothing is read.
    pub(crate) exits: Option<&'a crate::AssumedExits>,
}

impl<'a> PlaceReads<'a> {
    /// As the conventions state them; `None` where one does not: any register may be read anywhere.
    pub(crate) fn of(
        context: &crate::SourceMachineContext,
        return_carriers: &[CanonicalStorageId],
        exits: Option<&'a crate::AssumedExits>,
    ) -> Option<Self> {
        let own = context.convention()?;
        let leave = (own.result_reads()?.iter())
            .chain(own.preserved_registers())
            .chain(own.system_reserved())
            .chain(return_carriers);
        Some(Self {
            call: context.calls()?.call_reads()?.to_vec(),
            leave: leave.copied().collect(),
            stack_pointer: context.stack_pointer_carrier(),
            exits,
        })
    }
}

/// [`PlaceReads`] over the asked bytes, a bit each.
struct PlaceMasks<'a> {
    /// Each asked register byte, ascending: its place here is its bit.
    bytes: Vec<u64>,
    call: Vec<u64>,
    leave: Vec<u64>,
    every: Vec<u64>,
    exits: Option<&'a crate::AssumedExits>,
}

impl PlaceMasks<'_> {
    /// One block backwards: the bytes `read` before it writes them, and the bytes `written` in it.
    fn block(&self, func: &crate::SSAFunction, addr: u64, read: &mut [u64], written: &mut [u64]) {
        let ops = func.get_block(addr).map_or(&[][..], |block| block.ops());
        match exit_of(func, self.exits, addr, ops) {
            PlaceExit::Within => {}
            // A tail jump hands over the arguments and what its caller is owed. So does a call that
            // may come back to code the walk did not read: what survives a call is no more.
            PlaceExit::Open => {
                add_bits(read, &self.call);
                add_bits(read, &self.leave);
            }
            PlaceExit::Unresolved => add_bits(read, &self.every),
        }
        for op in ops.iter().rev() {
            if let Some(storage) = op.dst().and_then(|dst| func.storage_of(*dst)) {
                let bits = bits_of(&self.bytes, storage);
                set_bits(read, &bits, false);
                set_bits(written, &bits, true);
            }
            // The kernel's argument registers are no convention's.
            if func.enters_supervisor(op) {
                add_bits(read, &self.every);
            } else if op.is_call() {
                add_bits(read, &self.call);
            } else if matches!(op, crate::SSAOp::Return { .. }) {
                add_bits(read, &self.leave);
            }
        }
    }
}

/// Which bytes of the asked storages a lookup by place can still read from each block's entry on.
pub(crate) struct LiveByPlace {
    /// The asked bytes, as in [`PlaceMasks`].
    bytes: Vec<u64>,
    live: LiveBlocks,
}

impl LiveByPlace {
    /// Over the function as it stands; operands are no reads, since a value keeps its name.
    /// O(operations + asked bytes x edges / 64) a round over the blocks.
    pub(crate) fn of(
        func: &crate::SSAFunction,
        reads: &PlaceReads<'_>,
        asked: impl Iterator<Item = CanonicalStorageId>,
    ) -> Self {
        let mut bytes = asked
            .filter(|storage| storage.space == CanonicalStorageSpace::Register)
            .flat_map(|storage| storage.offset..storage.offset + u64::from(storage.size))
            .collect::<Vec<_>>();
        bytes.sort_unstable();
        bytes.dedup();
        let words = bytes.len().div_ceil(64).max(1);
        let mask = |storages: &[CanonicalStorageId]| {
            let mut mask = vec![0; words];
            (storages.iter())
                .for_each(|storage| set_bits(&mut mask, &bits_of(&bytes, *storage), true));
            mask
        };
        let always = mask(reads.stack_pointer.as_slice());
        let masks = PlaceMasks {
            call: mask(&reads.call),
            leave: mask(&reads.leave),
            every: vec![u64::MAX; words],
            exits: reads.exits,
            bytes,
        };
        let blocks = func.cfg().block_addrs().collect::<Vec<_>>();
        let mut read = vec![0u64; blocks.len() * words];
        let mut written = read.clone();
        for ((addr, read), written) in (blocks.iter())
            .zip(read.chunks_mut(words))
            .zip(written.chunks_mut(words))
        {
            masks.block(func, *addr, read, written);
        }
        let live = LiveBlocks::solve(func.cfg(), blocks, words, |index, scratch| {
            let span = index * words..(index + 1) * words;
            (scratch.iter_mut().zip(&written[span.clone()]))
                .for_each(|(word, written)| *word &= !written);
            add_bits(scratch, &read[span]);
            add_bits(scratch, &always);
        });
        Self {
            bytes: masks.bytes,
            live,
        }
    }

    /// Add what can be read from `block`'s entry on to `reached`, a set that starts empty.
    pub(crate) fn reach(&self, reached: &mut Vec<u64>, block: u64) {
        reached.resize(self.live.words, 0);
        match self.live.at(block) {
            Some(live) => add_bits(reached, live),
            None => reached.fill(u64::MAX),
        }
    }

    /// Whether `reached` holds a byte of `storage`, one of the asked.
    pub(crate) fn holds(&self, reached: &[u64], storage: CanonicalStorageId) -> bool {
        any_bit(reached, &bits_of(&self.bytes, storage))
    }
}

/// The places in `bytes`, ascending, of the bytes `storage` covers.
fn bits_of(bytes: &[u64], storage: CanonicalStorageId) -> std::ops::Range<u32> {
    if storage.space != CanonicalStorageSpace::Register {
        return 0..0;
    }
    let end = storage.offset.saturating_add(u64::from(storage.size));
    let at = |offset: u64| bytes.partition_point(|byte| *byte < offset) as u32;
    at(storage.offset)..at(end)
}

/// How control leaves the function at a block's end, a return aside: its operation says what it reads.
enum PlaceExit {
    Within,
    Open,
    Unresolved,
}

fn exit_of(
    func: &crate::SSAFunction,
    exits: Option<&crate::AssumedExits>,
    addr: u64,
    ops: &[crate::SSAOp<crate::value_table::VarId>],
) -> PlaceExit {
    use crate::cfg::BlockTerminator;
    let Some(block) = func.cfg().get_block(addr) else {
        return PlaceExit::Unresolved;
    };
    let unresolved =
        (func.unresolved_transfers()).is_some_and(|unresolved| unresolved.contains(&addr));
    let successors = block.successors();
    let indirect = matches!(ops.last(), Some(crate::SSAOp::BranchInd { .. }));
    if unresolved || indirect && !matches!(block.terminator, BlockTerminator::Switch { .. }) {
        return PlaceExit::Unresolved;
    }
    if exits.is_some_and(|exits| exits.proves_closed(block)) {
        return PlaceExit::Within;
    }
    let outside = successors
        .iter()
        .any(|successor| func.cfg().get_block(*successor).is_none());
    let returns = matches!(ops.last(), Some(crate::SSAOp::Return { .. }));
    match outside || successors.is_empty() && !returns {
        true => PlaceExit::Open,
        false => PlaceExit::Within,
    }
}

/// Which bytes of each numbered identity are live on entry to each block: the fixpoint's own
/// bit matrix, asked one identity at one block, rather than a set built for every block.
pub(crate) struct LiveIn {
    live: LiveBlocks,
    numbers: FxHashMap<RenameIdentity, u32>,
    bases: Vec<std::ops::Range<u32>>,
}

impl LiveIn {
    /// Whether any byte of `identity` is live on entry to `block`; an identity no operation
    /// names, or a block the walk never reached, is not.
    pub(crate) fn is_live(&self, block: u64, identity: &RenameIdentity) -> bool {
        let (Some(live), Some(number)) = (self.live.at(block), self.numbers.get(identity)) else {
            return false;
        };
        any_bit(live, &self.bases[*number as usize])
    }

    /// The bytes of a live `identity` no path on from `block`'s entry reads, counted from the
    /// least significant.
    fn dead_bytes(
        &self,
        block: u64,
        identity: &RenameIdentity,
        families: Option<&crate::function::RegisterFamilyInfo>,
    ) -> u64 {
        let (Some(live), Some(number)) = (self.live.at(block), self.numbers.get(identity)) else {
            return 0;
        };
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

    /// The body is solved before the head it jumps back to, so what the head reads reaches it only
    /// if the body is queued again.
    #[test]
    fn what_a_loop_head_reads_is_live_in_the_body_solved_before_it() {
        let block = |addr, op| R2ILBlock {
            addr,
            size: 4,
            ops: vec![op],
            ..Default::default()
        };
        let target = |addr| varnode(SpaceId::Ram, addr, 8);
        let cfg = CFG::from_blocks(&[
            block(0x1000, R2ILOp::Nop),
            block(
                0x1004,
                R2ILOp::CBranch {
                    target: target(0x100c),
                    cond: varnode(SpaceId::Register, 0, 1),
                },
            ),
            block(
                0x1008,
                R2ILOp::Branch {
                    target: target(0x1004),
                },
            ),
            block(0x100c, R2ILOp::Return { target: target(0) }),
        ])
        .expect("graph");
        let blocks = vec![0x1000, 0x1004, 0x1008, 0x100c];
        let solved = LiveBlocks::solve(&cfg, blocks, 1, |index, live| {
            if index == 1 {
                live[0] |= 1;
            }
        });
        assert_eq!(solved.live, [1, 1, 1, 0]);
    }

    /// The call reads R72, the 73rd asked byte, and the return what the function hands back and
    /// what it keeps for its caller.
    #[test]
    fn a_lookup_by_place_reads_what_the_conventions_state_past_one_word_of_bytes() {
        let whole = |offset| CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let block = |addr, op| R2ILBlock {
            addr,
            size: 4,
            ops: vec![op],
            ..Default::default()
        };
        let target = |addr| varnode(SpaceId::Ram, addr, 8);
        let arm = R2ILOp::CBranch {
            target: target(0x1008),
            cond: varnode(SpaceId::Register, 200, 1),
        };
        let blocks = [
            block(0x1000, arm),
            block(
                0x1004,
                R2ILOp::Call {
                    target: target(0x5000),
                },
            ),
            block(
                0x1008,
                R2ILOp::Return {
                    target: varnode(SpaceId::Register, 200, 8),
                },
            ),
        ];
        let conventions = crate::testing::conventions_reading([], [whole(24)], [whole(72)]);
        let roles = r2source::SourceMachineRoles::new(None, Some(whole(56))).expect("roles");
        let context = crate::SourceMachineContext::from_blocks_with_interfaces(
            &blocks,
            None,
            None,
            roles,
            conventions,
            Vec::new(),
        );
        let reads = PlaceReads::of(&context, &[whole(0)], None).expect("stated conventions");
        let func = crate::SSAFunction::from_blocks_raw_no_arch(&blocks).expect("raw SSA");
        let asked = || (0..10).map(|register| whole(register * 8));
        let live = LiveByPlace::of(&func, &reads, asked());
        let read_from = |block| {
            let mut reached = Vec::new();
            live.reach(&mut reached, block);
            let held = asked().filter(|storage| live.holds(&reached, *storage));
            held.map(|storage| storage.offset).collect::<Vec<_>>()
        };
        assert_eq!(read_from(0x1000), [0, 24, 56, 72]);
        assert_eq!(read_from(0x1004), [0, 24, 56, 72]);
        assert_eq!(read_from(0x1008), [0, 24, 56]);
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
