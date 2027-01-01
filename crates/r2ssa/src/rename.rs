//! SSA renaming algorithm.
//!
//! This module implements the SSA renaming pass that assigns version numbers
//! to variables, following the algorithm from Cytron et al.

use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};

use std::sync::Arc;

use crate::call_writes::{CallRow, CallWrites, RootWrite};
use crate::cfg::CFG;
use crate::control::{SsaExecutionStopReason, SsaWorkControl};
use crate::domtree::DomTree;
use crate::function::{RegisterFamilyInfo, RegisterFamilySlot};
use crate::naming::RegisterNameMap;
use crate::op::SSAOp;
use crate::phi::{DefinitionSitesByIdentity, PhiPlacement, RenameIdentity, register_root_slot};
use crate::rename_check::{ReadCheck, bytes};
use crate::value_table::ValueTable;
use crate::var::{CanonicalStorageId, CanonicalStorageSpace, SSAVar};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RenameProjection {
    name: String,
    size: u32,
}

impl From<&RenameIdentity> for RenameProjection {
    fn from(identity: &RenameIdentity) -> Self {
        Self {
            name: identity.name.clone(),
            size: identity.size,
        }
    }
}

/// One identity's renaming state.
#[derive(Debug)]
struct Versions {
    /// The top of the stack is the current version.
    stack: Vec<u32>,
    /// Dense deterministic discriminator among exact identities whose public name/width
    /// projection is otherwise identical; none until the identity is initialized.
    disambiguator: Option<u32>,
    /// Which of `RenameContext::counters` numbers its versions.
    counter: usize,
    /// The identity's place among the initialized ones, the definitions first.
    cell: usize,
}

/// Context for SSA renaming.
#[derive(Debug)]
pub(crate) struct RenameContext {
    /// Each exact semantic-name/width/storage identity's versions: one lookup serves a read or
    /// a write.
    states: FxHashMap<RenameIdentity, Versions>,
    /// Collision-free version namespace for the user-facing SSAVar projection, by `counter_of`.
    counters: Vec<u32>,
    counter_of: FxHashMap<RenameProjection, usize>,
    next_disambiguator: FxHashMap<RenameProjection, u32>,
    /// The register geometry: a lane renames as a projection of its family's
    /// root (doc/adr-register-identity.md). `None` keeps exact-varnode identities.
    families: Option<Arc<RegisterFamilyInfo>>,
    lanes: LaneState,
    /// The instruction the operation being renamed belongs to, whose temporaries it names.
    instruction: u64,
    check: ReadCheck,
}

/// The lane temporaries of the instruction being renamed, and the operations
/// they add around the one the lift wrote.
#[derive(Debug, Default)]
struct LaneState {
    /// (root offset, lane offset, lane width, the temporary holding it).
    temps: Vec<(u64, u64, u32, SSAVar)>,
    /// `Subpiece` reads to place before the operation.
    prefix: Vec<SSAOp>,
    /// `Insert` writes to place after it.
    suffix: Vec<SSAOp>,
    /// Storage for the root values those operations read and write.
    storage: Vec<(SSAVar, CanonicalStorageId)>,
    /// The instruction and the operation's index in it, for the temporaries' names (ROADMAP D36).
    site: (u64, usize),
    serial: u32,
    /// The lane this operation writes is widened into its root later in the
    /// same instruction, so the temporary alone defines it.
    defer_lane_write: bool,
}

/// Decompiler-safe call boundary policy.
#[derive(Debug, Clone, Default)]
pub(crate) struct CallBoundaryConfig {
    /// Registers a call leaves changed in this body, which it defines afresh; empty in a body that never calls.
    pub clobbered: Vec<CanonicalStorageId>,
    /// Registers a call leaves as it found them, sorted: the ones the
    /// convention preserves and the ones the platform reserves to the system.
    pub preserved: Vec<CanonicalStorageId>,
    /// The carrier the callee puts back where it found it.
    ///
    /// A call instruction's own p-code carries the whole architectural cost of
    /// transferring control: on x86-64 that is `RSP = RSP - 8` and the store of
    /// the return address, on AArch64 a write to the link register and nothing
    /// on the stack. Whatever it spends, the callee's return refunds -- but the
    /// callee is not part of this function, so nothing in the lifted body
    /// refunds it, and the caller's stack pointer drifts by one return-address
    /// slot at every call it makes. Two calls, sixteen bytes; three,
    /// twenty-four. Every stack offset taken after the first call then names
    /// the wrong slot, which is worse than naming none.
    ///
    /// The convention is what states the refund, so this carries a storage only
    /// where the source stated it. `None` leaves the drift visible rather than
    /// correcting it on a guess.
    pub stack_pointer_restored_by_callee: Option<CanonicalStorageId>,
    /// Registers a direct callee's own body proves it leaves untouched, by
    /// callee entry address. A call to such a callee defines none of these:
    /// the value the caller held going in is the value it holds coming out,
    /// which is exactly what a compiler that has seen the callee relies on.
    pub preserved_by_target: BTreeMap<u64, BTreeSet<CanonicalStorageId>>,
    /// The convention each call runs under (RULING 1.6, D390): what it keeps, the call does not
    /// define.
    pub sites: std::sync::Arc<crate::function::SiteModels>,
    /// The carrier a direct callee's own interface names as its result, by
    /// callee entry address. A convention's unaffected list describes a callee
    /// nothing is known about, and this callee's boundary has said it hands
    /// that register back changed, which outranks the list.
    pub result_by_target: BTreeMap<u64, CallBoundaryDef>,
    /// The carriers a call reads without naming them in an operand.
    pub argument_regs: Vec<CanonicalStorageId>,
    /// The carriers a return reads without naming them in an operand.
    pub return_regs: Vec<CanonicalStorageId>,
}

impl CallBoundaryConfig {
    /// The byte ranges of `root` a call writes, in offset order; empty where it keeps every byte.
    pub(crate) fn written_within(&self, root: CanonicalStorageId) -> Vec<(u64, u64)> {
        let end = root.offset + u64::from(root.size);
        let mut written = Vec::new();
        let mut start = root.offset;
        // One sweep over the sorted preserved ranges, emitting the gaps between them.
        for kept in self
            .preserved
            .iter()
            .filter(|kept| kept.space == root.space)
        {
            let kept_end = kept.offset + u64::from(kept.size);
            if kept_end <= start || kept.offset >= end {
                continue;
            }
            if kept.offset > start {
                written.push((start, kept.offset));
            }
            start = start.max(kept_end);
        }
        if start < end {
            written.push((start, end));
        }
        written
    }

    /// What the call at `instruction` says of its callee, asked by `CallWrites` alone: a
    /// direct call names a callee whose boundary may have been read; a slot call states only its model.
    pub(crate) fn callee_boundary(
        &self,
        op: &r2il::R2ILOp,
        instruction: Option<u64>,
    ) -> CalleeBoundary<'_> {
        let target = match op {
            r2il::R2ILOp::Call { target } if target.is_ram() => Some(target.offset),
            _ => None,
        };
        let sited = self.sites.callee(instruction, target);
        CalleeBoundary {
            target,
            sited,
            preserved: target.and_then(|target| self.preserved_by_target.get(&target)),
            convention: sited.and_then(|callee| self.sites.model(callee)),
        }
    }
}

/// What one callee's own boundary says about the convention's registers.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct CalleeBoundary<'a> {
    /// The callee's entry address, where this call names one.
    pub target: Option<u64>,
    /// The address its stated convention is found by: the target, else the import slot.
    pub sited: Option<u64>,
    /// Carriers its body proves it leaves exactly as it found them.
    pub preserved: Option<&'a BTreeSet<CanonicalStorageId>>,
    /// The convention the program states the call runs under, where it states one.
    pub convention: Option<&'a r2source::ConventionModel>,
}

impl CalleeBoundary<'_> {
    /// Whether `storage` holds after the call what it held before: the callee's body proves every
    /// byte of it kept, or the convention stated for the call keeps it and it is no `result`.
    pub(crate) fn leaves(&self, storage: CanonicalStorageId, result: bool) -> bool {
        (self.preserved).is_some_and(|kept| crate::semantic::covers(kept, storage))
            || !result && (self.convention).is_some_and(|model| !model.clobbers(storage))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallBoundaryDef {
    pub name: String,
    pub size: u32,
}

impl RenameContext {
    /// Create a new rename context.
    pub(crate) fn new() -> Self {
        Self::with_families(None)
    }

    pub(crate) fn with_families(families: Option<Arc<RegisterFamilyInfo>>) -> Self {
        Self {
            states: FxHashMap::default(),
            counters: Vec::new(),
            counter_of: FxHashMap::default(),
            next_disambiguator: FxHashMap::default(),
            families,
            lanes: LaneState::default(),
            instruction: 0,
            check: ReadCheck::default(),
        }
    }

    fn root_storage(root: RegisterFamilySlot) -> CanonicalStorageId {
        CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset: root.offset,
            size: root.width,
        }
    }

    fn lane_lsb_byte(&self, root: RegisterFamilySlot, varnode: &r2il::Varnode) -> u64 {
        self.families
            .as_ref()
            .expect("a lane is found only through its families")
            .lane_lsb_byte(root, varnode.offset, varnode.size)
    }

    fn fresh_lane_temp(&mut self, size: u32) -> SSAVar {
        let (instruction, op_idx) = self.lanes.site;
        let serial = self.lanes.serial;
        self.lanes.serial += 1;
        SSAVar::lane_temp(instruction, op_idx, serial, size)
    }

    /// Start renaming the operation at `(block, index)`, lifted from `instruction`; a new
    /// instruction forgets the lane temporaries of the last one.
    fn begin_op(
        &mut self,
        (block, index): (u64, usize),
        instruction: Option<u64>,
        new_instruction: bool,
        defer_lane_write: bool,
    ) {
        let within = if new_instruction {
            0
        } else {
            self.lanes.site.1 + 1
        };
        // An operation no instruction claims is named by its place in the block.
        self.lanes.site = instruction.map_or((block, index), |at| (at, within));
        self.instruction = instruction.unwrap_or(block);
        self.lanes.serial = 0;
        self.lanes.defer_lane_write = defer_lane_write;
        if new_instruction {
            self.lanes.temps.clear();
        }
    }

    /// A read of a lane is a `Subpiece` of its root's current value, shared by
    /// every read of that lane in the instruction.
    fn read_lane(
        &mut self,
        varnode: &r2il::Varnode,
        root: RegisterFamilySlot,
        reg_names: Option<&RegisterNameMap>,
    ) -> SSAVar {
        if let Some((_, _, _, temp)) =
            self.lanes
                .temps
                .iter()
                .find(|(root_offset, offset, width, _)| {
                    *root_offset == root.offset
                        && *offset == varnode.offset
                        && *width == varnode.size
                })
        {
            return temp.clone();
        }
        let identity = RenameIdentity::for_root_slot(root, reg_names);
        let offset = self.lane_lsb_byte(root, varnode);
        let root_value = self.read_bytes(&identity, offset, varnode.size);
        let temp = self.fresh_lane_temp(varnode.size);
        self.lanes.prefix.push(SSAOp::Subpiece {
            dst: temp.clone(),
            src: root_value.clone(),
            offset: u32::try_from(offset).expect("lane inside its root"),
        });
        self.lanes
            .storage
            .push((root_value, Self::root_storage(root)));
        self.lanes
            .temps
            .push((root.offset, varnode.offset, varnode.size, temp.clone()));
        temp
    }

    /// A write of a lane defines a temporary and, unless the lift widens that
    /// lane into the root later in the instruction, inserts it into the root.
    fn write_lane(
        &mut self,
        varnode: &r2il::Varnode,
        root: RegisterFamilySlot,
        defined_vars: &mut Vec<RenameIdentity>,
        reg_names: Option<&RegisterNameMap>,
    ) -> SSAVar {
        let temp = self.fresh_lane_temp(varnode.size);
        let written_end = varnode.offset + u64::from(varnode.size);
        self.lanes.temps.retain(|(root_offset, offset, width, _)| {
            *root_offset != root.offset
                || *offset >= written_end
                || offset + u64::from(*width) <= varnode.offset
        });
        self.lanes
            .temps
            .push((root.offset, varnode.offset, varnode.size, temp.clone()));
        if self.lanes.defer_lane_write {
            return temp;
        }
        let identity = RenameIdentity::for_root_slot(root, reg_names);
        let lsb_byte = self.lane_lsb_byte(root, varnode);
        let (before, after) = self.write_bytes(&identity, lsb_byte, varnode.size);
        defined_vars.push(identity);
        let position = u32::try_from(lsb_byte * 8).expect("lane inside its root");
        self.lanes
            .suffix
            .push(SSAOp::Insert(Box::new(crate::op::InsertOp {
                dst: after.clone(),
                src: before.clone(),
                value: temp.clone(),
                position: SSAVar::constant(u64::from(position), 4),
            })));
        let storage = Self::root_storage(root);
        self.lanes.storage.push((before, storage));
        self.lanes.storage.push((after, storage));
        temp
    }

    /// A write of a whole root ends what its lanes' temporaries stood for.
    fn forget_lanes_of(&mut self, varnode: &r2il::Varnode) {
        if matches!(varnode.space, r2il::SpaceId::Register) {
            self.lanes
                .temps
                .retain(|(root_offset, ..)| *root_offset != varnode.offset);
        }
    }

    /// The counter that numbers the versions of one name and width.
    fn counter_index(&mut self, projection: RenameProjection) -> usize {
        let next = self.counters.len();
        let index = *self.counter_of.entry(projection).or_insert(next);
        if index == next {
            self.counters.push(0);
        }
        index
    }

    /// Initialize one exact rename identity.
    pub(crate) fn init_identity(&mut self, identity: RenameIdentity) {
        if self.initialized(&identity) {
            return;
        }
        let projection = RenameProjection::from(&identity);
        let counter = self.counter_index(projection.clone());
        let cell = self.states.len();
        let next = self.next_disambiguator.entry(projection).or_insert(0);
        let disambiguator = Some(*next);
        *next = next.checked_add(1).expect("rename discriminator exhausted");
        match self.states.get_mut(&identity) {
            Some(state) => state.disambiguator = disambiguator,
            None => {
                // Start with version 0 on the stack (representing "undefined" or function entry)
                let state = Versions {
                    stack: vec![0],
                    disambiguator,
                    counter,
                    cell,
                };
                self.states.insert(identity, state);
            }
        }
    }

    fn initialized(&self, identity: &RenameIdentity) -> bool {
        (self.states.get(identity)).is_some_and(|state| state.disambiguator.is_some())
    }

    /// Initialize an identity a call defines: one lookup where an earlier call already did.
    fn init_call_identity(&mut self, identity: &RenameIdentity) {
        if !self.initialized(identity) {
            self.init_identity(identity.clone());
        }
    }

    /// A new version of a variable pushed, and its disambiguator: one lookup where it is known.
    fn push_version(&mut self, identity: &RenameIdentity) -> (u32, u32) {
        if !self.states.contains_key(identity) {
            let state = Versions {
                stack: Vec::new(),
                disambiguator: None,
                counter: self.counter_index(RenameProjection::from(identity)),
                cell: self.states.len(),
            };
            self.states.insert(identity.clone(), state);
        }
        let state = (self.states.get_mut(identity)).expect("the state just ensured");
        let counter = &mut self.counters[state.counter];
        *counter += 1;
        state.stack.push(*counter);
        self.check.define(state.cell);
        (*counter, state.disambiguator.unwrap_or(0))
    }

    /// Pop a version from a variable's stack (when leaving a block's scope), made in `site`
    /// where it is no merge's.
    pub(crate) fn pop_version(&mut self, identity: &RenameIdentity, site: Option<u64>) {
        if let Some(state) = self.states.get_mut(identity) {
            state.stack.pop();
            self.check.leave_definition(state.cell, site);
        }
    }

    /// Create an SSAVar for reading one exact rename identity.
    pub(crate) fn read_var(&self, identity: &RenameIdentity) -> SSAVar {
        self.read_bytes(identity, 0, identity.size)
    }

    /// The value of `identity` for a read of the `size` bytes at `lsb_byte` alone.
    fn read_bytes(&self, identity: &RenameIdentity, lsb_byte: u64, size: u32) -> SSAVar {
        let read = self.current(identity);
        if cfg!(debug_assertions)
            && let Some(state) = self.states.get(identity)
        {
            self.check.read(state.cell, bytes(lsb_byte, size), &read);
        }
        read
    }

    /// The value of `identity` before and after a write of the `size` bytes at `lsb_byte` alone.
    fn write_bytes(
        &mut self,
        identity: &RenameIdentity,
        lsb_byte: u64,
        size: u32,
    ) -> (SSAVar, SSAVar) {
        let before = self.current(identity);
        let after = self.write_var(identity);
        if cfg!(debug_assertions)
            && let Some(state) = self.states.get(identity)
        {
            self.check.keep_outside(state.cell, lsb_byte, size);
        }
        (before, after)
    }

    /// The version standing for `identity`, which nothing reads yet.
    fn current(&self, identity: &RenameIdentity) -> SSAVar {
        let state = self.states.get(identity);
        let version = state.and_then(|state| state.stack.last().copied());
        let disambiguator = state.and_then(|state| state.disambiguator);
        identity.as_var(version.unwrap_or(0), disambiguator.unwrap_or(0))
    }

    fn var_at(&self, identity: &RenameIdentity, version: u32) -> SSAVar {
        let state = self.states.get(identity);
        let disambiguator = state.and_then(|state| state.disambiguator);
        identity.as_var(version, disambiguator.unwrap_or(0))
    }

    /// Create an SSAVar for writing one exact rename identity.
    pub(crate) fn write_var(&mut self, identity: &RenameIdentity) -> SSAVar {
        let (version, disambiguator) = self.push_version(identity);
        identity.as_var(version, disambiguator)
    }

    /// Whether this identity has a version stack, meaning the body defines it.
    pub(crate) fn knows_identity(&self, identity: &RenameIdentity) -> bool {
        self.states.contains_key(identity)
    }
}

impl Default for RenameContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of renaming a function.
#[derive(Debug, Clone)]
pub(crate) struct RenamedFunction {
    /// SSA operations for each block (block addr -> ops).
    pub blocks: FxHashMap<u64, Vec<SSAOp>>,
    /// Where each of those operations came from, one entry per operation
    /// and in the same order.
    ///
    /// Renaming is the only place both index spaces are known at once. It
    /// inserts operations the lift never had -- a lane projection before a
    /// read, a lane insert after a write, the carrier reads and clobbers
    /// around a call -- so an index into these operations stops agreeing with
    /// an index into the lifted ones at the first insertion in a block. The
    /// function mints each operation's id from this
    /// (doc/adr-stable-identity.md).
    pub origins: FxHashMap<u64, Vec<RenamedOrigin>>,
    /// Block addresses in order.
    pub block_order: Vec<u64>,
    /// The lifted storage of each variable renaming recorded, from source
    /// varnodes, in record order; a name is never parsed for it.
    pub(crate) storage: ValueTable,
}

/// Where one renamed operation came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RenamedOrigin {
    /// A merge of edges rather than anything the machine executes.
    Phi,
    /// The renaming of lifted operation `index` of the block, executed for
    /// the machine instruction at `instruction`.
    Lifted {
        index: usize,
        instruction: Option<u64>,
    },
    /// An operation renaming added around lifted operation `index`.
    Derived { index: usize },
}

impl RenamedFunction {
    /// Create a new empty renamed function.
    pub(crate) fn new() -> Self {
        Self {
            blocks: FxHashMap::default(),
            origins: FxHashMap::default(),
            block_order: Vec::new(),
            storage: ValueTable::default(),
        }
    }
}

/// Perform SSA renaming while polling its block and operation worklists.
/// What the renamer reads about the function it is renaming.
///
/// The six travel together from the entry point down into the block walk, and
/// the entry point's name used to list three of them -- it was
/// `rename_function_with_names_and_call_boundaries_and_control`, which is what
/// a name becomes when its parameters have none.
#[derive(Clone, Copy)]
pub(crate) struct RenameInputs<'a> {
    pub cfg: &'a CFG,
    pub domtree: &'a DomTree,
    pub phi_placement: &'a PhiPlacement,
    pub reg_names: Option<&'a RegisterNameMap>,
    pub calls: Option<&'a CallWrites>,
}

pub(crate) fn rename_function<C: SsaWorkControl + ?Sized>(
    inputs: RenameInputs<'_>,
    definitions: &DefinitionSitesByIdentity,
    families: Option<Arc<RegisterFamilyInfo>>,
    control: &C,
) -> Result<RenamedFunction, SsaExecutionStopReason> {
    let RenameInputs {
        cfg,
        phi_placement,
        calls,
        ..
    } = inputs;
    control.poll()?;
    let mut ctx = RenameContext::with_families(families);
    let mut result = RenamedFunction::new();

    // Initialize all variables
    for identity in definitions.keys() {
        control.poll()?;
        ctx.init_identity(identity.clone());
    }

    // Also initialize variables from phi nodes
    for block_addr in cfg.block_addrs() {
        control.poll()?;
        for phi in phi_placement.get_phis(cfg, block_addr) {
            control.poll()?;
            ctx.init_identity(phi.identity.clone());
        }
    }
    ctx.check = ReadCheck::of(definitions);

    // The convention names the carrier a call leaves alone; renaming needs the
    // identity that carrier was lifted as.
    let stack_pointer_identity = calls
        .and_then(CallWrites::stack_pointer)
        .and_then(|storage| sole_identity_on_storage(definitions, storage));

    // Get block order (reverse postorder for dominator tree traversal)
    result.block_order = cfg.reverse_postorder();

    // Initialize empty blocks
    for &addr in &result.block_order {
        control.poll()?;
        result.blocks.insert(addr, Vec::new());
        result.origins.insert(addr, Vec::new());
    }

    // Prepopulate phi placeholders so predecessor-edge source propagation can update them
    // even if the merge block is renamed later in dominator traversal.
    for &addr in &result.block_order {
        control.poll()?;
        let block_ops = result.blocks.get_mut(&addr).expect("preinitialized block");
        let block_origins = result.origins.get_mut(&addr).expect("preinitialized block");
        for phi in phi_placement.get_phis(cfg, addr) {
            control.poll()?;
            let sources: Vec<SSAVar> = phi
                .predecessors
                .iter()
                .map(|_| ctx.var_at(&phi.identity, 0))
                .collect();
            block_origins.push(RenamedOrigin::Phi);
            block_ops.push(SSAOp::Phi {
                dst: ctx.var_at(&phi.identity, 0),
                sources,
            });
        }
    }

    // Rename starting from entry block using dominator tree traversal.
    rename_block(
        cfg.entry,
        inputs,
        &mut ctx,
        &mut result,
        stack_pointer_identity.as_ref(),
        control,
    )?;

    control.poll()?;
    Ok(result)
}

/// The one identity lifted onto this exact storage, when there is exactly one.
///
/// Storage is the structural identity and the name beside it is presentation.
/// Two identities sharing a storage means the lift disagreed with itself about
/// what that location is; restoring one of them would assert the callee wrote
/// through a location it may not have, so this declines instead.
fn sole_identity_on_storage(
    definitions: &DefinitionSitesByIdentity,
    storage: CanonicalStorageId,
) -> Option<RenameIdentity> {
    let mut matches = definitions
        .keys()
        .filter(|identity| identity.storage == storage);
    let identity = matches.next()?;
    matches.next().is_none().then(|| identity.clone())
}

/// Rename a block and its dominated descendants.
fn rename_block<C: SsaWorkControl + ?Sized>(
    block_addr: u64,
    inputs: RenameInputs<'_>,
    ctx: &mut RenameContext,
    result: &mut RenamedFunction,
    stack_pointer_identity: Option<&RenameIdentity>,
    control: &C,
) -> Result<(), SsaExecutionStopReason> {
    let RenameInputs {
        cfg,
        domtree,
        phi_placement,
        reg_names,
        calls,
    } = inputs;
    // An exit frame keeps each block's definitions live until all dominated
    // children have been renamed, matching the recursive traversal's scope.
    let mut stack: Vec<(u64, Option<Vec<RenameIdentity>>)> = vec![(block_addr, None)];
    while let Some((block_addr, exit_defs)) = stack.pop() {
        control.poll()?;
        if let Some(defined_vars) = exit_defs {
            // The merges come first; every other definition is one of the block's own.
            let merges = phi_placement.get_phis(cfg, block_addr).len();
            for (at, var) in defined_vars.iter().enumerate() {
                ctx.pop_version(var, (at >= merges).then_some(block_addr));
            }
            ctx.check
                .leave_pruned(phi_placement.pruned(cfg, block_addr));
            continue;
        }
        ctx.check
            .enter_pruned(phi_placement.pruned(cfg, block_addr));

        // Track variables defined in this block for cleanup.
        let mut defined_vars: Vec<RenameIdentity> = Vec::new();

        // 1. Rename phi node destinations.
        let phis = phi_placement.get_phis(cfg, block_addr);
        let block_ops = result
            .blocks
            .get_mut(&block_addr)
            .expect("preinitialized block");
        for (phi_idx, phi) in phis.iter().enumerate() {
            control.poll()?;
            let dst = ctx.write_var(&phi.identity);
            ctx.check.merge(phi.cell, phi.dead);
            result.storage.record_storage(&dst, phi.identity.storage);
            defined_vars.push(phi.identity.clone());

            // Update the precreated placeholder so predecessor-edge propagation can land
            // before or after the merge block is renamed.
            match block_ops.get_mut(phi_idx) {
                Some(SSAOp::Phi {
                    dst: existing_dst,
                    sources,
                }) => {
                    *existing_dst = dst;
                    if sources.len() != phi.predecessors.len() {
                        *sources = phi
                            .predecessors
                            .iter()
                            .map(|_| ctx.var_at(&phi.identity, 0))
                            .collect();
                    }
                }
                _ => {
                    let sources: Vec<SSAVar> = phi
                        .predecessors
                        .iter()
                        .map(|_| ctx.var_at(&phi.identity, 0))
                        .collect();
                    block_ops.insert(phi_idx, SSAOp::Phi { dst, sources });
                    result
                        .origins
                        .get_mut(&block_addr)
                        .expect("preinitialized block")
                        .insert(phi_idx, RenamedOrigin::Phi);
                }
            }
        }

        // 2. Rename operations in the block.
        if let Some(block) = cfg.get_block(block_addr) {
            // The carrier as the call instruction found it, before that
            // instruction's own p-code spent anything transferring control.
            // Restoring to this needs no per-architecture quantity: whatever
            // the machine moved is exactly what the callee brings back.
            let mut instruction_addr: Option<u64> = None;
            let mut carrier_entering_instruction: Option<SSAVar> = None;
            let mut lane_instruction: Option<Option<u64>> = None;
            for (op_idx, op) in block.ops.iter().enumerate() {
                control.poll()?;
                let op_addr = block.op_instruction_addr(op_idx);
                if let Some(identity) = stack_pointer_identity
                    && op_addr.is_some()
                    && op_addr != instruction_addr
                {
                    instruction_addr = op_addr;
                    carrier_entering_instruction = Some(ctx.current(identity));
                }
                // An op without an instruction address is an instruction of
                // its own for the lane temporaries.
                let new_instruction = op_addr.is_none() || lane_instruction != Some(op_addr);
                lane_instruction = Some(op_addr);
                ctx.begin_op(
                    (block_addr, op_idx),
                    op_addr,
                    new_instruction,
                    lane_write_widened_later(block, op_idx, ctx.families.as_deref()),
                );
                let renamed_op = rename_op(op, op_addr, ctx, &mut defined_vars, reg_names);
                let block_ops = result.blocks.get_mut(&block_addr).unwrap();
                block_ops.append(&mut ctx.lanes.prefix);
                let call = calls.and_then(|calls| Some((calls, calls.row(block_addr, op_idx)?)));
                let boundary_reads = call.map_or_else(Vec::new, |(calls, _)| {
                    append_call_boundary_reads(block_ops, ctx, calls)
                });
                record_renamed_op_storage(op, &renamed_op, result);
                for (var, storage) in boundary_reads {
                    result.storage.record_storage(&var, storage);
                }
                let block_ops = result.blocks.get_mut(&block_addr).unwrap();
                let lifted_at = block_ops.len();
                block_ops.push(renamed_op);
                block_ops.append(&mut ctx.lanes.suffix);
                for (var, storage) in ctx.lanes.storage.drain(..) {
                    result.storage.record_storage(&var, storage);
                }

                let mut written_lanes = Vec::new();
                if let Some((calls, row)) = call {
                    let block_ops = result.blocks.get_mut(&block_addr).unwrap();
                    let boundary_defs =
                        append_call_boundary_defs(block_ops, ctx, &mut defined_vars, calls, row);
                    for (dst, storage) in boundary_defs.retained {
                        result.storage.record_storage(&dst, storage);
                    }
                    written_lanes = boundary_defs.written_lanes;
                }

                // After the clobbers, not before them: the run of `CallDefine`
                // directly following a call is how a result is found, and an
                // operation in the middle of it ends that run early.
                if op.is_call()
                    && let (Some(identity), Some(entering)) = (
                        stack_pointer_identity,
                        carrier_entering_instruction.as_ref(),
                    )
                    && ctx.current(identity) != *entering
                {
                    // Only where this instruction moved the carrier. An
                    // AArch64 `bl` writes the link register and leaves the
                    // stack alone, so there is nothing to bring back; defining
                    // the carrier anyway would add a definition to a block that
                    // has none, which phi placement was computed without.
                    let dst = ctx.write_var(identity);
                    defined_vars.push(identity.clone());
                    result
                        .blocks
                        .get_mut(&block_addr)
                        .unwrap()
                        .push(SSAOp::CallRestore {
                            dst: dst.clone(),
                            src: entering.clone(),
                        });
                    result.storage.record_storage(&dst, identity.storage);
                }
                let block_ops = result.blocks.get_mut(&block_addr).unwrap();
                for (var, storage) in
                    append_written_lane_inserts(block_ops, ctx, &mut defined_vars, written_lanes)
                {
                    result.storage.record_storage(&var, storage);
                }
                // Everything else this iteration appended -- the lane
                // projections, the carrier reads and clobbers around a call --
                // was emitted for the lifted operation, so one alignment at the
                // end of the iteration covers them all.
                let renamed = result.blocks[&block_addr].len();
                let origins = result
                    .origins
                    .get_mut(&block_addr)
                    .expect("preinitialized block");
                origins.resize(renamed, RenamedOrigin::Derived { index: op_idx });
                origins[lifted_at] = RenamedOrigin::Lifted {
                    index: op_idx,
                    instruction: op_addr,
                };
            }
        }

        // 3. Fill in phi sources in successor blocks.
        for succ_addr in cfg.successors(block_addr) {
            control.poll()?;
            let phis = phi_placement.get_phis(cfg, succ_addr);
            fill_phi_sources(block_addr, succ_addr, phis, ctx, result);
        }

        // 4. Rename dominated children before leaving this block's scope.
        stack.push((block_addr, Some(defined_vars)));
        for &child in domtree.children(block_addr).iter().rev() {
            stack.push((child, None));
        }
    }
    Ok(())
}

/// Whether a value is a lane temporary: a projection of a register root with
/// no storage of its own.
pub(crate) fn is_lane_temp(var: &SSAVar) -> bool {
    var.is_lane()
}

/// The lane this operation writes is superseded within the instruction: a
/// later operation writes the whole root -- the lift's own `IntZExt`, or the
/// select a guarded write became -- before anything reads the root, so the
/// root's definition is that operation's and the lane needs no insert.
fn lane_write_widened_later(
    block: &crate::cfg::BasicBlock,
    op_idx: usize,
    families: Option<&RegisterFamilyInfo>,
) -> bool {
    let Some(lane) = block.ops[op_idx].output() else {
        return false;
    };
    let Some(root) = register_root_slot(lane, families) else {
        return false;
    };
    let Some(instruction) = block.op_instruction_addr(op_idx) else {
        return false;
    };
    let root_end = root.offset + u64::from(root.width);
    let overlaps_root = |varnode: &r2il::Varnode| {
        matches!(varnode.space, r2il::SpaceId::Register)
            && varnode.offset < root_end
            && varnode.offset + u64::from(varnode.size) > root.offset
    };
    let is_lane = |varnode: &r2il::Varnode| {
        varnode.space == lane.space && varnode.offset == lane.offset && varnode.size == lane.size
    };
    for later_idx in op_idx + 1..block.ops.len() {
        if block.op_instruction_addr(later_idx) != Some(instruction) {
            return false;
        }
        let later = &block.ops[later_idx];
        // A read of the root, or of any other lane of it, needs the insert.
        if later
            .inputs()
            .any(|input| overlaps_root(input) && !is_lane(input))
        {
            return false;
        }
        if later.output().is_some_and(|out| {
            matches!(out.space, r2il::SpaceId::Register)
                && out.offset == root.offset
                && out.size == root.width
        }) {
            return true;
        }
    }
    false
}

fn record_renamed_op_storage(source: &r2il::R2ILOp, renamed: &SSAOp, result: &mut RenamedFunction) {
    if let (Some(varnode), Some(var)) = (source.output(), renamed.dst())
        && !is_lane_temp(var)
    {
        result
            .storage
            .record_storage(var, CanonicalStorageId::from_varnode(varnode));
    }

    let source_inputs = source.inputs();
    let renamed_inputs = renamed.sources();
    if source_inputs.len() != renamed_inputs.len() {
        // A mismatched operation contract cannot safely attach positional
        // provenance. Leaving these values unbound makes proof consumers fail
        // closed rather than assigning the wrong storage identity.
        return;
    }
    for (varnode, var) in source_inputs.into_iter().zip(renamed_inputs) {
        if is_lane_temp(var) {
            continue;
        }
        result
            .storage
            .record_storage(var, CanonicalStorageId::from_varnode(varnode));
    }
}

/// Define what the call's row says it writes, and nothing else.
fn append_call_boundary_defs(
    block_ops: &mut Vec<SSAOp>,
    ctx: &mut RenameContext,
    defined_vars: &mut Vec<RenameIdentity>,
    calls: &CallWrites,
    row: CallRow,
) -> CallBoundaryDefs {
    let mut defs = CallBoundaryDefs::default();
    for (identity, how) in calls.written(row) {
        ctx.init_call_identity(identity);
        if let RootWrite::Lanes(lanes) = how {
            let lanes = lanes.iter().map(|lane| {
                let dst = ctx.fresh_lane_temp(lane.size);
                block_ops.push(SSAOp::CallDefine { dst: dst.clone() });
                (dst, lane.lsb)
            });
            defs.written_lanes.push((identity.clone(), lanes.collect()));
            continue;
        }
        let dst = ctx.write_var(identity);
        defined_vars.push(identity.clone());
        if matches!(
            identity.storage.space,
            crate::CanonicalStorageSpace::Register
        ) {
            defs.retained.push((dst.clone(), identity.storage));
        }
        block_ops.push(SSAOp::CallDefine { dst });
    }
    defs
}

/// What a call boundary defined: whole roots, and the written lanes of roots it keeps part of.
#[derive(Default)]
struct CallBoundaryDefs {
    retained: Vec<(SSAVar, CanonicalStorageId)>,
    written_lanes: Vec<(RenameIdentity, Vec<(SSAVar, u64)>)>,
}

/// Insert each lane a call wrote into its root, after the run of `CallDefine` and `CallRestore`.
fn append_written_lane_inserts(
    block_ops: &mut Vec<SSAOp>,
    ctx: &mut RenameContext,
    defined_vars: &mut Vec<RenameIdentity>,
    written_lanes: Vec<(RenameIdentity, Vec<(SSAVar, u64)>)>,
) -> Vec<(SSAVar, CanonicalStorageId)> {
    let mut retained = Vec::new();
    for (identity, lanes) in written_lanes {
        retained.push((ctx.current(&identity), identity.storage));
        for (lane, position) in lanes {
            let (before, after) = ctx.write_bytes(&identity, position / 8, lane.size);
            defined_vars.push(identity.clone());
            block_ops.push(SSAOp::Insert(Box::new(crate::op::InsertOp {
                dst: after.clone(),
                src: before,
                value: lane,
                position: SSAVar::constant(position, 4),
            })));
            retained.push((after, identity.storage));
        }
    }
    retained
}

/// Emit the reads a call boundary makes, before the call itself.
///
/// Before, because the reaching definition of an argument carrier is the one
/// standing at the call, and because the run of `CallDefine` that follows a
/// call is how a result is found -- anything inserted into that run ends it
/// early for the five scans that read it.
///
/// Only carriers the body already defines are read. A call in a function that
/// never writes the carrier would otherwise read an entry value with no
/// producer, which is one step from a parameter the function does not have.
fn append_call_boundary_reads(
    block_ops: &mut Vec<SSAOp>,
    ctx: &RenameContext,
    calls: &CallWrites,
) -> Vec<(SSAVar, CanonicalStorageId)> {
    let read = calls.arguments().iter();
    let mut retained = Vec::new();
    for identity in read.filter(|identity| ctx.knows_identity(identity)) {
        let src = ctx.read_var(identity);
        if matches!(
            identity.storage.space,
            crate::CanonicalStorageSpace::Register
        ) {
            retained.push((src.clone(), identity.storage));
        }
        block_ops.push(SSAOp::CallUse {
            src,
            storage: identity.storage,
        });
    }
    retained
}

/// Fill in phi sources for a successor block.
fn fill_phi_sources(
    pred_addr: u64,
    succ_addr: u64,
    phis: &[crate::phi::PhiInfo],
    ctx: &RenameContext,
    result: &mut RenamedFunction,
) {
    if phis.is_empty() {
        return;
    }

    // Find the index of this predecessor
    let pred_idx = phis
        .first()
        .and_then(|phi| phi.predecessors.iter().position(|&p| p == pred_addr));

    let Some(pred_idx) = pred_idx else {
        return;
    };

    let incoming = phis
        .iter()
        .map(|phi| {
            let source = ctx.current(&phi.identity);
            let live = bytes(0, phi.identity.size) & !phi.dead;
            ctx.check.read(phi.cell, live, &source);
            let storage = phi.identity.storage;
            if storage.size == source.size {
                result.storage.record_storage(&source, storage);
            }
            source
        })
        .collect::<Vec<_>>();

    // Update phi sources in the result
    let block_ops = result.blocks.get_mut(&succ_addr).unwrap();
    let mut phi_idx = 0;

    for op in block_ops.iter_mut() {
        if let SSAOp::Phi { sources, .. } = op
            && phi_idx < phis.len()
        {
            if pred_idx < sources.len() {
                sources[pred_idx] = incoming[phi_idx].clone();
            }
            phi_idx += 1;
        }
    }
}

/// Rename a single r2il operation to an SSA operation.
fn write_varnode(
    varnode: &r2il::Varnode,
    ctx: &mut RenameContext,
    defined_vars: &mut Vec<RenameIdentity>,
    reg_names: Option<&RegisterNameMap>,
) -> SSAVar {
    if let Some(root) = register_root_slot(varnode, ctx.families.as_deref()) {
        return ctx.write_lane(varnode, root, defined_vars, reg_names);
    }
    ctx.forget_lanes_of(varnode);
    let identity = RenameIdentity::from_varnode(varnode, reg_names, ctx.instruction);
    let renamed = ctx.write_var(&identity);
    defined_vars.push(identity);
    renamed
}

fn rename_op(
    op: &r2il::R2ILOp,
    instruction: Option<u64>,
    ctx: &mut RenameContext,
    defined_vars: &mut Vec<RenameIdentity>,
    reg_names: Option<&RegisterNameMap>,
) -> SSAOp {
    use r2il::R2ILOp::*;

    match op {
        Copy { dst, src } => {
            let src_ssa = read_varnode(src, ctx, reg_names);
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::Copy {
                dst: dst_ssa,
                src: src_ssa,
            }
        }

        Load {
            dst,
            addr,
            space,
            ordering,
        } => {
            let addr_ssa = read_varnode(addr, ctx, reg_names);
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::Load {
                dst: dst_ssa,
                addr: addr_ssa,
                space: *space,
                ordering: *ordering,
            }
        }

        Store {
            addr,
            val,
            space,
            ordering,
        } => {
            let addr_ssa = read_varnode(addr, ctx, reg_names);
            let val_ssa = read_varnode(val, ctx, reg_names);
            SSAOp::Store {
                addr: addr_ssa,
                val: val_ssa,
                space: *space,
                ordering: *ordering,
            }
        }
        BlockTransfer(transfer) => SSAOp::BlockTransfer(Box::new(crate::op::BlockTransferOp {
            space: transfer.space,
            kind: transfer.kind,
            destination: read_varnode(&transfer.destination, ctx, reg_names),
            source: read_varnode(&transfer.source, ctx, reg_names),
            count: read_varnode(&transfer.count, ctx, reg_names),
            direction: read_varnode(&transfer.direction, ctx, reg_names),
            element_size: transfer.element_size,
            // Written after every read, as the fields are evaluated in order.
            answer: transfer
                .answer
                .as_ref()
                .map(|v| write_varnode(v, ctx, defined_vars, reg_names)),
        })),
        Fence { ordering } => SSAOp::Fence {
            ordering: *ordering,
        },
        ClearExclusive => SSAOp::ClearExclusive,
        LoadLinked {
            dst,
            addr,
            space,
            ordering,
        } => {
            let addr_ssa = read_varnode(addr, ctx, reg_names);
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::LoadLinked {
                dst: dst_ssa,
                addr: addr_ssa,
                space: *space,
                ordering: *ordering,
            }
        }
        StoreConditional {
            result,
            addr,
            val,
            space,
            ordering,
        } => {
            let addr_ssa = read_varnode(addr, ctx, reg_names);
            let val_ssa = read_varnode(val, ctx, reg_names);
            let result_ssa = result
                .as_ref()
                .map(|r| write_varnode(r, ctx, defined_vars, reg_names));
            SSAOp::StoreConditional {
                result: result_ssa,
                addr: addr_ssa,
                val: val_ssa,
                space: *space,
                ordering: *ordering,
            }
        }
        Atomic(access) => {
            SSAOp::Atomic(Box::new(crate::op::AtomicOp::of(
                access,
                |v, written| match written {
                    true => write_varnode(v, ctx, defined_vars, reg_names),
                    false => read_varnode(v, ctx, reg_names),
                },
            )))
        }
        IndivisibleAccess => SSAOp::IndivisibleAccess,
        LoadGuarded {
            dst,
            addr,
            guard,
            space,
            ordering,
        } => {
            let addr_ssa = read_varnode(addr, ctx, reg_names);
            let guard_ssa = read_varnode(guard, ctx, reg_names);
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::LoadGuarded {
                dst: dst_ssa,
                addr: addr_ssa,
                guard: guard_ssa,
                space: *space,
                ordering: *ordering,
            }
        }
        StoreGuarded {
            addr,
            val,
            guard,
            space,
            ordering,
        } => {
            let addr_ssa = read_varnode(addr, ctx, reg_names);
            let val_ssa = read_varnode(val, ctx, reg_names);
            let guard_ssa = read_varnode(guard, ctx, reg_names);
            SSAOp::StoreGuarded {
                space: *space,
                addr: addr_ssa,
                val: val_ssa,
                guard: guard_ssa,
                ordering: *ordering,
            }
        }

        Branch { target } => {
            let target_ssa = read_varnode(target, ctx, reg_names);
            SSAOp::Branch {
                target: target_ssa,
                instruction,
            }
        }

        CBranch { target, cond } => {
            let target_ssa = read_varnode(target, ctx, reg_names);
            let cond_ssa = read_varnode(cond, ctx, reg_names);
            SSAOp::CBranch {
                target: target_ssa,
                cond: cond_ssa,
            }
        }

        BranchInd { target } => {
            let target_ssa = read_varnode(target, ctx, reg_names);
            SSAOp::BranchInd {
                target: target_ssa,
                instruction,
            }
        }

        Call { target } => {
            let target_ssa = read_varnode(target, ctx, reg_names);
            SSAOp::Call {
                target: target_ssa,
                instruction,
            }
        }

        CallInd { target } => {
            let target_ssa = read_varnode(target, ctx, reg_names);
            SSAOp::CallInd {
                target: target_ssa,
                instruction,
            }
        }

        Return { target } => {
            let target_ssa = read_varnode(target, ctx, reg_names);
            SSAOp::Return { target: target_ssa }
        }

        IntAdd { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntAdd {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntSub { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntSub {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntMult { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntMult {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntDiv { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntDiv {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntSDiv { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntSDiv {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntRem { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntRem {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntSRem { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntSRem {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntAnd { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntAnd {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntOr { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntOr {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntXor { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntXor {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntLeft { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntLeft {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntRight { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntRight {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntSRight { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntSRight {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntEqual { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntEqual {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntNotEqual { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntNotEqual {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntLess { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntLess {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntSLess { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntSLess {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntLessEqual { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntLessEqual {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntSLessEqual { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntSLessEqual {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntCarry { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntCarry {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntSCarry { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntSCarry {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntSBorrow { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::IntSBorrow {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        IntNegate { dst, src } => {
            rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
                SSAOp::IntNegate { dst: d, src: s }
            })
        }

        IntNot { dst, src } => rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
            SSAOp::IntNot { dst: d, src: s }
        }),

        IntZExt { dst, src } => rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
            SSAOp::IntZExt { dst: d, src: s }
        }),

        IntSExt { dst, src } => rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
            SSAOp::IntSExt { dst: d, src: s }
        }),

        BoolNot { dst, src } => rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
            SSAOp::BoolNot { dst: d, src: s }
        }),

        BoolAnd { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::BoolAnd {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        BoolOr { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::BoolOr {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        BoolXor { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::BoolXor {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        Piece { dst, hi, lo } => {
            let hi_ssa = read_varnode(hi, ctx, reg_names);
            let lo_ssa = read_varnode(lo, ctx, reg_names);
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::Piece {
                dst: dst_ssa,
                hi: hi_ssa,
                lo: lo_ssa,
            }
        }

        Subpiece { dst, src, offset } => {
            let src_ssa = read_varnode(src, ctx, reg_names);
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::Subpiece {
                dst: dst_ssa,
                src: src_ssa,
                offset: *offset,
            }
        }

        PopCount { dst, src } => rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
            SSAOp::PopCount { dst: d, src: s }
        }),

        Lzcount { dst, src } => rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
            SSAOp::Lzcount { dst: d, src: s }
        }),

        // Floating point operations
        FloatAdd { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::FloatAdd {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        FloatSub { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::FloatSub {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        FloatMult { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::FloatMult {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        FloatDiv { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::FloatDiv {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        FloatNeg { dst, src } => rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
            SSAOp::FloatNeg { dst: d, src: s }
        }),

        FloatAbs { dst, src } => rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
            SSAOp::FloatAbs { dst: d, src: s }
        }),

        FloatSqrt { dst, src } => {
            rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
                SSAOp::FloatSqrt { dst: d, src: s }
            })
        }

        FloatCeil { dst, src } => {
            rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
                SSAOp::FloatCeil { dst: d, src: s }
            })
        }

        FloatFloor { dst, src } => {
            rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
                SSAOp::FloatFloor { dst: d, src: s }
            })
        }

        FloatRound { dst, src } => {
            rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
                SSAOp::FloatRound { dst: d, src: s }
            })
        }

        FloatNaN { dst, src } => rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
            SSAOp::FloatNaN { dst: d, src: s }
        }),

        FloatEqual { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::FloatEqual {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        FloatNotEqual { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::FloatNotEqual {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        FloatLess { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::FloatLess {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        FloatLessEqual { dst, a, b } => {
            rename_binary_op(dst, a, b, ctx, defined_vars, reg_names, |d, s1, s2| {
                SSAOp::FloatLessEqual {
                    dst: d,
                    a: s1,
                    b: s2,
                }
            })
        }

        Int2Float { dst, src } => {
            rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
                SSAOp::Int2Float { dst: d, src: s }
            })
        }

        Float2Int { dst, src } => {
            rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
                SSAOp::Float2Int { dst: d, src: s }
            })
        }

        FloatFloat { dst, src } => {
            rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
                SSAOp::FloatFloat { dst: d, src: s }
            })
        }

        Trunc { dst, src } => rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
            SSAOp::Trunc { dst: d, src: s }
        }),

        Nop => SSAOp::Nop,

        Unimplemented => SSAOp::Unimplemented,

        Breakpoint => SSAOp::Breakpoint,

        CpuId { dst } => {
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::CpuId { dst: dst_ssa }
        }

        CallOther {
            output,
            userop,
            inputs,
        } => {
            let inputs_ssa: Vec<SSAVar> = inputs
                .iter()
                .map(|v| read_varnode(v, ctx, reg_names))
                .collect();
            let output_ssa = output
                .as_ref()
                .map(|v| write_varnode(v, ctx, defined_vars, reg_names));
            SSAOp::CallOther {
                output: output_ssa,
                userop: *userop,
                inputs: inputs_ssa,
            }
        }

        Multiequal { dst, inputs } => {
            let inputs_ssa: Vec<SSAVar> = inputs
                .iter()
                .map(|v| read_varnode(v, ctx, reg_names))
                .collect();
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::Phi {
                dst: dst_ssa,
                sources: inputs_ssa,
            }
        }

        Indirect {
            dst,
            src,
            indirect: _,
        } => {
            // Indirect is used for aliasing - treat as a copy for SSA purposes
            let src_ssa = read_varnode(src, ctx, reg_names);
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::Copy {
                dst: dst_ssa,
                src: src_ssa,
            }
        }

        PtrAdd {
            dst,
            base,
            index,
            element_size,
        } => {
            let base_ssa = read_varnode(base, ctx, reg_names);
            let index_ssa = read_varnode(index, ctx, reg_names);
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::PtrAdd {
                dst: dst_ssa,
                base: base_ssa,
                index: index_ssa,
                element_size: *element_size,
            }
        }

        PtrSub {
            dst,
            base,
            index,
            element_size,
        } => {
            let base_ssa = read_varnode(base, ctx, reg_names);
            let index_ssa = read_varnode(index, ctx, reg_names);
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::PtrSub {
                dst: dst_ssa,
                base: base_ssa,
                index: index_ssa,
                element_size: *element_size,
            }
        }

        SegmentOp {
            dst,
            segment,
            offset,
        } => {
            let seg_ssa = read_varnode(segment, ctx, reg_names);
            let off_ssa = read_varnode(offset, ctx, reg_names);
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::SegmentOp {
                dst: dst_ssa,
                segment: seg_ssa,
                offset: off_ssa,
            }
        }

        New { dst, src } => {
            let src_ssa = read_varnode(src, ctx, reg_names);
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::New {
                dst: dst_ssa,
                src: src_ssa,
            }
        }

        Cast { dst, src } => rename_unary_op(dst, src, ctx, defined_vars, reg_names, |d, s| {
            SSAOp::Cast { dst: d, src: s }
        }),

        Extract { dst, src, position } => {
            let src_ssa = read_varnode(src, ctx, reg_names);
            let pos_ssa = read_varnode(position, ctx, reg_names);
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::Extract {
                dst: dst_ssa,
                src: src_ssa,
                position: pos_ssa,
            }
        }

        Insert {
            dst,
            src,
            value,
            position,
        } => {
            let src_ssa = read_varnode(src, ctx, reg_names);
            let val_ssa = read_varnode(value, ctx, reg_names);
            let pos_ssa = read_varnode(position, ctx, reg_names);
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::Insert(Box::new(crate::op::InsertOp {
                dst: dst_ssa,
                src: src_ssa,
                value: val_ssa,
                position: pos_ssa,
            }))
        }

        Select {
            dst,
            cond,
            if_true,
            if_false,
        } => {
            let cond_ssa = read_varnode(cond, ctx, reg_names);
            let true_ssa = read_varnode(if_true, ctx, reg_names);
            let false_ssa = read_varnode(if_false, ctx, reg_names);
            let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
            SSAOp::Select(Box::new(crate::op::SelectOp {
                dst: dst_ssa,
                cond: cond_ssa,
                if_true: true_ssa,
                if_false: false_ssa,
            }))
        }
    }
}

/// Helper for renaming binary operations.
fn rename_binary_op<F>(
    dst: &r2il::Varnode,
    src1: &r2il::Varnode,
    src2: &r2il::Varnode,
    ctx: &mut RenameContext,
    defined_vars: &mut Vec<RenameIdentity>,
    reg_names: Option<&RegisterNameMap>,
    f: F,
) -> SSAOp
where
    F: FnOnce(SSAVar, SSAVar, SSAVar) -> SSAOp,
{
    let src1_ssa = read_varnode(src1, ctx, reg_names);
    let src2_ssa = read_varnode(src2, ctx, reg_names);
    let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
    f(dst_ssa, src1_ssa, src2_ssa)
}

/// Helper for renaming unary operations.
fn rename_unary_op<F>(
    dst: &r2il::Varnode,
    src: &r2il::Varnode,
    ctx: &mut RenameContext,
    defined_vars: &mut Vec<RenameIdentity>,
    reg_names: Option<&RegisterNameMap>,
    f: F,
) -> SSAOp
where
    F: FnOnce(SSAVar, SSAVar) -> SSAOp,
{
    let src_ssa = read_varnode(src, ctx, reg_names);
    let dst_ssa = write_varnode(dst, ctx, defined_vars, reg_names);
    f(dst_ssa, src_ssa)
}

/// Read a varnode and return an SSAVar.
fn read_varnode(
    vn: &r2il::Varnode,
    ctx: &mut RenameContext,
    reg_names: Option<&RegisterNameMap>,
) -> SSAVar {
    use r2il::SpaceId;

    match vn.space {
        SpaceId::Const => {
            // Constants don't need versioning
            SSAVar::constant(vn.offset, vn.size)
        }
        _ => {
            if let Some(root) = register_root_slot(vn, ctx.families.as_deref()) {
                return ctx.read_lane(vn, root, reg_names);
            }
            let identity = RenameIdentity::from_varnode(vn, reg_names, ctx.instruction);
            ctx.read_var(&identity)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, SpaceId, Varnode};

    fn make_const(val: u64, size: u32) -> Varnode {
        Varnode {
            space: SpaceId::Const,
            offset: val,
            size,
        }
    }

    fn make_reg(offset: u64, size: u32) -> Varnode {
        Varnode {
            space: SpaceId::Register,
            offset,
            size,
        }
    }

    fn make_unique(offset: u64, size: u32) -> Varnode {
        Varnode {
            space: SpaceId::Unique,
            offset,
            size,
        }
    }

    /// A convention that keeps a register says so of a callee nothing is known about, and this
    /// one returns its result in it; a body that proves it kept says so of the value itself.
    #[test]
    fn a_result_register_is_kept_by_the_callees_body_alone() {
        let carrier = CanonicalStorageId::from_varnode(&make_reg(0, 8));
        let convention = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
            .preserved([carrier])
            .build();
        let stated = CalleeBoundary {
            convention: Some(&convention),
            ..CalleeBoundary::default()
        };
        assert!(stated.leaves(carrier, false));
        assert!(!stated.leaves(carrier, true));
        let kept = BTreeSet::from([carrier]);
        let proven = CalleeBoundary {
            preserved: Some(&kept),
            ..CalleeBoundary::default()
        };
        assert!(proven.leaves(carrier, true));
    }

    /// A call's upper half put into a register whose version names no byte rightly: the check then
    /// takes a read of that half, and still refuses one of the lower.
    #[test]
    #[cfg(debug_assertions)]
    fn a_lane_a_call_wrote_clears_the_read_check_in_its_own_bytes_alone() {
        let identity = RenameIdentity::synthetic("v", 16);
        let mut ctx = RenameContext::with_families(None);
        ctx.init_identity(identity.clone());
        ctx.check = ReadCheck::of(&[(identity.clone(), vec![0x1000])].into_iter().collect());
        ctx.write_var(&identity);
        ctx.check.merge(0, bytes(0, 16));
        let lane = (SSAVar::new("lane", 1, 8), 64);
        let lanes = vec![(identity.clone(), vec![lane])];
        append_written_lane_inserts(&mut Vec::new(), &mut ctx, &mut Vec::new(), lanes);
        let refused = |at| {
            let read = || ctx.read_bytes(&identity, at, 8);
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(read)).is_err()
        };
        assert_eq!([refused(0), refused(8)], [true, false]);
    }

    /// One arm writes the upper half of `v`, and then a call does, which keeps the lower: past the
    /// call the lower half is the one from before it and the upper half the call's own.
    #[test]
    fn a_call_that_writes_the_upper_half_of_a_register_keeps_the_lower() {
        let mut arch = ArchSpec::new("half-kept");
        arch.add_register(RegisterDef::new("v", 0x100, 16));
        let arch = crate::Arch::from(arch);
        let set = |offset, size| R2ILOp::Copy {
            dst: make_reg(offset, size),
            src: make_const(1, size),
        };
        let store = |offset| R2ILOp::Store {
            space: SpaceId::Ram,
            addr: make_const(0x9000, 8),
            val: make_reg(offset, 8),
            ordering: r2il::AccessOrdering::Plain,
        };
        let past = R2ILOp::CBranch {
            target: make_const(0x1008, 8),
            cond: make_reg(0x200, 1),
        };
        let call = R2ILOp::Call {
            target: Varnode::ram(0x5000, 8),
        };
        let end = R2ILOp::Return {
            target: make_const(0, 8),
        };
        let blocks = [
            (0x1000, vec![set(0x100, 16), past]),
            (0x1004, vec![set(0x108, 8)]),
            (0x1008, vec![call, store(0x100), store(0x108), end]),
        ]
        .map(|(at, ops)| {
            let mut block = R2ILBlock::new(at, 4);
            ops.into_iter().for_each(|op| block.push(op));
            block
        });
        let boundary = CallBoundaryConfig {
            clobbered: vec![CanonicalStorageId::from_varnode(&make_reg(0x100, 16))],
            preserved: vec![CanonicalStorageId::from_varnode(&make_reg(0x100, 8))],
            ..CallBoundaryConfig::default()
        };
        let function = crate::function::SSAFunction::from_blocks_raw_with_policy_and_control(
            CFG::from_blocks(&blocks).expect("a graph"),
            Some(&arch),
            Some(&boundary),
            &[],
            &crate::control::UncheckedSsaWorkControl,
        )
        .expect("raw SSA");
        let block = function.named_block(0x1008).expect("the join");
        let merges = block.phis();
        let [merge] = merges else {
            panic!("one merge: {merges:?}");
        };
        let ops = block.ops();
        let written = ops.iter().find_map(|op| match op {
            SSAOp::CallDefine { dst } => Some(dst),
            _ => None,
        });
        let written = written.expect("the call's own half");
        assert_eq!(written.size, 8);
        let inserted = ops.iter().find_map(|op| match op {
            SSAOp::Insert(insert) => Some(insert),
            _ => None,
        });
        let inserted = inserted.expect("the half in its register");
        assert_eq!((&inserted.src, &inserted.value), (&merge.dst, written));
        assert_eq!(inserted.position, SSAVar::constant(64, 4));
        let read = ops.iter().filter_map(|op| match op {
            SSAOp::Subpiece { src, offset, .. } => Some((src, *offset)),
            _ => None,
        });
        let after = &inserted.dst;
        assert_eq!(read.collect::<Vec<_>>(), [(after, 0), (after, 8)]);
    }

    /// D477: a variable the lift recorded with two storages states none, and a later record of
    /// either does not revive it; the table lists only variables with one stated storage.
    #[test]
    fn a_variable_recorded_with_two_storages_states_none() {
        let rax = CanonicalStorageId::from_varnode(&make_reg(0, 8));
        let rcx = CanonicalStorageId::from_varnode(&make_reg(8, 8));
        let (one, two) = (SSAVar::new("rax", 0, 8), SSAVar::new("rcx", 0, 8));
        let mut table = ValueTable::default();
        table.record_storage(&one, rax);
        table.record_storage(&one, rax);
        table.record_storage(&two, rcx);
        assert_eq!(table.storage_of_var(&one), Some(rax));
        table.record_storage(&one, rcx);
        table.record_storage(&one, rax);
        assert_eq!(table.storage_of_var(&one), None);
        let stored = (table.stored()).map(|(_, var, storage)| (var.clone(), storage));
        assert_eq!(stored.collect::<Vec<_>>(), vec![(two, rcx)]);
    }

    /// Sleigh scopes a temporary to its instruction (ROADMAP D36): one instruction's read of an
    /// offset another wrote names its own undefined value, never the other's.
    #[test]
    fn a_temporary_is_named_by_its_instruction_and_never_crosses_one() {
        let mut block = R2ILBlock::new(0x2000, 8);
        block.push_from(
            R2ILOp::Copy {
                dst: make_unique(0x10, 8),
                src: make_reg(0, 8),
            },
            0x2000,
        );
        block.push_from(
            R2ILOp::Copy {
                dst: make_reg(8, 8),
                src: make_unique(0x10, 8),
            },
            0x2000,
        );
        block.push_from(
            R2ILOp::Copy {
                dst: make_reg(16, 8),
                src: make_unique(0x10, 8),
            },
            0x2004,
        );
        block.push_from(
            R2ILOp::Return {
                target: make_const(0, 8),
            },
            0x2004,
        );
        let function =
            crate::function::SSAFunction::from_blocks_raw_no_arch(&[block]).expect("raw SSA");
        let ops = function.named_block(0x2000).expect("block").ops().to_vec();
        let written = ops[0].dst().expect("the write");
        assert_eq!((written.name(), written.version), ("tmp:2000:10", 1));
        let SSAOp::Copy { src: same, .. } = &ops[1] else {
            panic!("a copy");
        };
        assert_eq!(same, written);
        let SSAOp::Copy { src: other, .. } = &ops[2] else {
            panic!("a copy");
        };
        assert_eq!((other.name(), other.version), ("tmp:2004:10", 0));
    }

    #[test]
    fn same_named_same_width_storages_keep_distinct_live_ins_and_graph_values() {
        let mut arch = ArchSpec::new("rename-storage-collision");
        arch.add_register(RegisterDef::new("alias", 0, 8));
        arch.add_register(RegisterDef::new("alias", 8, 8));
        let blocks = vec![R2ILBlock {
            addr: 0x2000,
            size: 4,
            ops: vec![
                R2ILOp::Copy {
                    dst: make_unique(0x100, 8),
                    src: make_reg(0, 8),
                },
                R2ILOp::Copy {
                    dst: make_unique(0x108, 8),
                    src: make_reg(8, 8),
                },
                R2ILOp::Copy {
                    dst: make_reg(0, 8),
                    src: make_const(1, 8),
                },
                R2ILOp::Copy {
                    dst: make_reg(8, 8),
                    src: make_const(2, 8),
                },
                R2ILOp::Return {
                    target: make_const(0, 8),
                },
            ],
            ..Default::default()
        }];

        let function = crate::function::SSAFunction::from_blocks_raw(
            &blocks,
            Some(&crate::Arch::from(arch.clone())),
        )
        .expect("raw SSA with colliding register spellings");
        let ops = function
            .named_block(0x2000)
            .expect("entry block")
            .ops()
            .to_vec();
        let (
            SSAOp::Copy {
                src: first_live_in, ..
            },
            SSAOp::Copy {
                src: second_live_in,
                ..
            },
        ) = (&ops[0], &ops[1])
        else {
            panic!("expected two live-in copies");
        };
        assert_eq!(first_live_in.name(), second_live_in.name());
        assert_eq!(first_live_in.size, second_live_in.size);
        assert_eq!(first_live_in.version, 0);
        assert_eq!(second_live_in.version, 0);
        assert_ne!(
            first_live_in, second_live_in,
            "exact storage must survive the shared display projection"
        );

        let first_def = ops[2].dst().expect("first alias definition");
        let second_def = ops[3].dst().expect("second alias definition");
        assert_ne!(first_def, second_def);
        assert_eq!((first_def.version, second_def.version), (1, 2));

        let graph = crate::graph::SsaGraph::from_function(&function);
        let first_value = graph
            .value_id_for_var(first_live_in)
            .expect("first live-in graph value");
        let second_value = graph
            .value_id_for_var(second_live_in)
            .expect("second live-in graph value");
        assert_ne!(first_value, second_value);
        assert_eq!(
            graph.canonical_storage_for_var(first_live_in),
            Some(CanonicalStorageId::from_varnode(&make_reg(0, 8)))
        );
        assert_eq!(
            graph.canonical_storage_for_var(second_live_in),
            Some(CanonicalStorageId::from_varnode(&make_reg(8, 8)))
        );
    }
}
