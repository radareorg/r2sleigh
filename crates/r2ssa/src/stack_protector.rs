//! The stack-protector check, decided where the frame walk proves the canary unwritten
//! (doc/adr-frame-model.md, "D800 as built"); elsewhere it renders as code, under no premise.
//!
//! The guard is the memory the platform states it at (`r2abi::guard_row`): a word addressed from
//! the entry value of a register the platform reserves, or a global the container binds. A
//! check compares two reads of it, each direct or through a frame slot written once from one, and
//! a mismatch leaves for a block that only calls a function that does not return.

use std::collections::{BTreeMap, BTreeSet};

use crate::arena::OpId;
use crate::cfg::BlockTerminator;
use crate::dense::{IdMap, IdSet};
use crate::frame_address::{Affine, Definitions};
use crate::function::{EditPlan, SSAFunction, ShapeEdit};
use crate::machine_context::SourceMachineContext;
use crate::op::SSAOp;
use crate::value_table::VarId;

/// One recognised check: what decides it and which operations the compiler inserted for it.
struct Check {
    block: u64,
    branch: OpId,
    target: VarId,
    /// The edge a passing check takes, and whether it is the branch's own target.
    pass: u64,
    pass_is_target: bool,
    fail: u64,
    inserted: IdSet<OpId>,
    /// The guard read every other read of the check equals, and those rereads.
    first: VarId,
    rereads: IdMap<OpId, VarId>,
    /// The `reload - guard` (or `^`) the condition tests.
    difference: Option<VarId>,
    /// The frame slots the first read reaches the compare through: none where both are direct.
    canary: Vec<(Affine, u32)>,
}

/// Decide every stack-protector check the function holds; the operations each one inserted are
/// recorded on the function for the certificate that elides them.
pub(crate) fn decide(func: &mut SSAFunction, machine: &SourceMachineContext) {
    // Only the word the platform states: a thread-local variable read twice is no guard.
    let Some(guard) = Guard::of(machine) else {
        return;
    };
    let defs = Definitions::of(func);
    if let Some(exhausted) = defs.exhausted() {
        func.note_exhausted(exhausted);
    }
    let slots = SlotStores::of(func, &defs);
    let stack_pointer = machine.stack_pointer_carrier();
    let recognised = (func.block_addrs().iter())
        .filter_map(|addr| check(func, &defs, &slots, guard, *addr))
        .collect::<Vec<_>>();
    // Past a check's passing edge its difference is 0, decided or not: the branch states it.
    let passing = (recognised.iter())
        .filter_map(|check| {
            let difference = check.difference?;
            (func.predecessors(check.pass) == [check.block]).then_some((difference, check.pass))
        })
        .collect::<Vec<_>>();
    let differences = recognised.iter().filter_map(|check| check.difference);
    let differences = differences.collect::<Vec<_>>();
    // A check is decided only on the proof (doc/adr-frame-model.md, "D800 as built").
    let (checks, kept) = if guard_written(func, &defs, guard) {
        (Vec::new(), recognised)
    } else {
        (recognised.into_iter())
            .partition::<Vec<_>, _>(|check| canary_unwritten(func, stack_pointer, &check.canary))
    };
    // A kept check still renders as code, and what it writes is still no C expression's (case 3).
    let residue = residue(func, &defs, guard, &kept);
    let mut checked = IdSet::default();
    checked.extend(checks.iter().flat_map(|check| check.inserted.iter()));
    let unchecked = unchecked(func, &defs, guard, stack_pointer, &checked);
    func.record_passing_differences(passing);
    func.record_checked_differences(differences.into_iter().chain(residue));
    if checks.is_empty() && unchecked.is_empty() {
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
        // Only the runtime writes the guard, so every reread holds the first read: `reload - guard` is 0.
        for (op, dst) in check.rereads.iter() {
            decided.replace(
                op,
                SSAOp::Copy {
                    dst: *dst,
                    src: check.first,
                },
            );
        }
    }
    inserted.extend(unchecked.iter());
    let words = guard_words(func, &defs, guard, &inserted);
    // The rereads become copies below; their addresses are still the compiler's.
    let reread_addresses = (checks.iter())
        .flat_map(|check| check.rereads.iter())
        .filter_map(|(_, dst)| match defs.op(*dst) {
            Some((_, SSAOp::Load { addr, .. })) => Some(*addr),
            _ => None,
        })
        .collect::<Vec<_>>();
    // A failure block no other edge reaches goes with the edges into it.
    let failed = checks
        .iter()
        .map(|check| check.fail)
        .collect::<BTreeSet<_>>();
    let deciding = checks
        .iter()
        .map(|check| check.block)
        .collect::<BTreeSet<_>>();
    let mut removed = BTreeMap::new();
    for fail in failed {
        if func
            .predecessors(fail)
            .iter()
            .all(|pred| deciding.contains(pred))
        {
            decided.reshape(ShapeEdit::RemoveBlock(fail));
            removed.insert(fail, func.get_block(fail).map_or(0, |block| block.size));
        }
    }
    decided.reorder();
    func.apply_edits(decided);
    own_addresses(func, &mut inserted, &words, &reread_addresses);
    func.record_compiler_inserted(inserted, removed, None);
}

/// The values the kept checks' own operations define: their guard reads, the word loads only they
/// and their failure blocks read, and the address arithmetic only those read. O(ops).
fn residue(func: &SSAFunction, defs: &Definitions, guard: Guard<'_>, kept: &[Check]) -> Vec<VarId> {
    if kept.is_empty() {
        return Vec::new();
    }
    let mut own = IdSet::default();
    own.extend(kept.iter().flat_map(|check| check.inserted.iter()));
    // A failure block only checks enter never returns: what its call reads reaches no return.
    let checking = |pred: &u64| kept.iter().any(|check| check.block == *pred);
    let failing = (kept.iter())
        .filter(|check| func.predecessors(check.fail).iter().all(checking))
        .filter_map(|check| func.get_block(check.fail));
    own.extend(failing.flat_map(|block| block.sited().map(|(id, _)| id)));
    let words = guard_words(func, defs, guard, &own);
    own_addresses(func, &mut own, &words, &[]);
    (func.block_addrs().iter())
        .filter_map(|addr| func.get_block(*addr))
        .flat_map(|block| block.sited())
        .filter(|(id, _)| own.contains(*id))
        .filter_map(|(_, op)| op.dst().copied())
        .collect()
}

/// Add to `inserted` the address arithmetic only it reads (from its loads and `from`), and each of
/// `words` whose value only it reads, with that word's own arithmetic. O(ops).
fn own_addresses(func: &SSAFunction, inserted: &mut IdSet<OpId>, words: &[OpId], from: &[VarId]) {
    let addresses = inserted_addresses(func, inserted, from);
    inserted.extend(addresses.iter());
    // A word load is the compiler's once its readers are: the guard reads and their addresses.
    let words = unread_words(func, inserted, words);
    if !words.is_empty() {
        inserted.extend(words);
        let addresses = inserted_addresses(func, inserted, &[]);
        inserted.extend(addresses.iter());
    }
}

/// Whether no write of the function reaches the canary: each slot is one exact store's, at an entry
/// offset no escaped or opaque frame address may reach from below. O(slots x points).
fn canary_unwritten(
    func: &SSAFunction,
    stack_pointer: Option<crate::CanonicalStorageId>,
    canary: &[(Affine, u32)],
) -> bool {
    canary.iter().all(|((root, offset), width)| {
        stack_pointer.is_some()
            && func.var(*root).version == 0
            && func.storage_of(*root) == stack_pointer
            && (func.frame_points())
                .is_some_and(|points| !points.may_reach_below(offset + i64::from(*width)))
    })
}

/// Whether the function may write any byte of the guard, which only the runtime does (a callee
/// counts as the runtime): a cell written over it, a block write or an unplaced effect. O(ops).
fn guard_written(func: &SSAFunction, defs: &Definitions, guard: Guard<'_>) -> bool {
    use crate::{MemoryEffect, UnplacedEffect};
    (func.block_addrs().iter())
        .filter_map(|addr| func.get_block(*addr))
        .flat_map(|block| block.sited())
        .any(|(_, op)| match op.memory_effect().placed() {
            Ok(effect) => match *effect {
                MemoryEffect::Cell(cell) if cell.write.happens() => {
                    let address = defs.affine(func, *cell.addr);
                    guard.overlaps(func, defs, address, func.var(*cell.width).size)
                }
                MemoryEffect::Block(block) => block.kind.writes_memory(),
                MemoryEffect::Cell(_) | MemoryEffect::None | MemoryEffect::Order(_) => false,
            },
            Err(Some(UnplacedEffect::Callee | UnplacedEffect::Allocation)) => false,
            Err(
                Some(UnplacedEffect::UserOperation { .. } | UnplacedEffect::Unimplemented) | None,
            ) => true,
        })
}

/// gcc's prologue in a body that never returns: guard reads only unread frame slots hold, and those
/// stores (doc/adr-call-boundary.md, S11 as built). One other reader keeps them all. O(ops).
fn unchecked(
    func: &SSAFunction,
    defs: &Definitions,
    guard: Guard<'_>,
    stack_pointer: Option<crate::CanonicalStorageId>,
    checked: &IdSet<OpId>,
) -> IdSet<OpId> {
    // Only a body with no way out but a call that does not come back: one that returns checks.
    let leaves = (func.block_addrs().iter())
        .filter_map(|addr| func.cfg().get_block(*addr))
        .any(|block| {
            matches!(
                block.terminator,
                BlockTerminator::Return
                    | BlockTerminator::ConditionalExit { .. }
                    | BlockTerminator::IndirectBranch
                    | BlockTerminator::None
            )
        });
    let Some(stack_pointer) = stack_pointer.filter(|_| !leaves) else {
        return IdSet::default();
    };
    let mut read = IdMap::<VarId, Vec<(i64, i64)>>::new(func.values().len());
    let mut uses = Uses::new(func.values().len());
    let mut loads = Vec::new();
    // A merge is a reader the guard rule does not follow.
    let mut merged = IdSet::new(func.values().len());
    let entry =
        |var: VarId| func.var(var).version == 0 && func.storage_of(var) == Some(stack_pointer);
    for block in (func.block_addrs().iter()).filter_map(|addr| func.get_block(*addr)) {
        for (_, phi) in block.sited_phis() {
            merged.extend(phi.sources.iter().map(|(_, source)| *source));
        }
        for (id, op) in block.sited() {
            op.sources().for_each(|source| {
                uses.get_or_insert_with(*source, Vec::new).push((id, op));
            });
            if let SSAOp::Load { dst, addr, .. } = op {
                let (root, offset) = defs.affine(func, *addr);
                let width = func.var(*dst).size;
                let read_of_guard = !checked.contains(id)
                    && guard.read(func, defs, (root, offset), width).is_some();
                loads.extend(read_of_guard.then_some((id, *dst)));
                read.get_or_insert_with(root, Vec::new)
                    .push((offset, offset + i64::from(width)));
            }
        }
    }
    // The frame's one escape walk may reach the slot or not (D800); no walk reaches every slot.
    let reached = |end: i64| {
        func.frame_points()
            .is_none_or(|points| points.may_reach_below(end))
    };
    let unread_frame_slot = |addr: VarId, width: u32| {
        let (root, offset) = defs.affine(func, addr);
        let end = offset + i64::from(width);
        entry(root)
            && !reached(end)
            && (read.get(root).into_iter().flatten()).all(|(lo, hi)| *hi <= offset || end <= *lo)
    };
    let mut inserted = IdSet::default();
    for found in loads {
        let Some(taken) = guard_stores(func, found, (&uses, &merged), &unread_frame_slot) else {
            return IdSet::default();
        };
        inserted.extend(taken);
    }
    inserted
}

/// What one reader of the guard's value does with it.
enum GuardUse {
    /// A copy or a narrowing hands it on.
    Follow(VarId),
    /// `xor eax, eax` reads the guard's lane and computes 0 whatever it holds.
    Cancel,
    /// A store to a frame slot nothing reads.
    Store,
}

/// The guard read at `load` and the stores it reaches, or `None` where any other reader sees it.
fn guard_stores(
    func: &SSAFunction,
    (load, loaded): (OpId, VarId),
    (uses, merged): (&Uses<'_>, &IdSet<VarId>),
    unread_frame_slot: &impl Fn(VarId, u32) -> bool,
) -> Option<Vec<OpId>> {
    let (mut taken, mut work) = (vec![load], vec![loaded]);
    while let Some(var) = work.pop() {
        if merged.contains(var) {
            return None;
        }
        for (id, op) in uses.get(var).into_iter().flatten() {
            let size = func.var(var).size;
            let Some(step) = guard_use(op, var, |addr| unread_frame_slot(addr, size)) else {
                r2il::refusal_evidence!(
                    "unchecked-guard",
                    "{:#x}: guard read {load:?} reaches {op:?}, so no read is the prologue's",
                    func.entry
                );
                return None;
            };
            match step {
                GuardUse::Follow(dst) => work.push(dst),
                GuardUse::Cancel => {}
                GuardUse::Store => taken.push(*id),
            }
        }
    }
    Some(taken)
}

fn guard_use(
    op: &SSAOp<VarId>,
    var: VarId,
    unread_frame_slot: impl Fn(VarId) -> bool,
) -> Option<GuardUse> {
    match op {
        SSAOp::Copy { dst, .. } | SSAOp::Subpiece { dst, .. } => Some(GuardUse::Follow(*dst)),
        SSAOp::IntXor { a, b, .. } | SSAOp::IntSub { a, b, .. } if a == b => Some(GuardUse::Cancel),
        SSAOp::Store { addr, val, .. } if *val == var && unread_frame_slot(*addr) => {
            Some(GuardUse::Store)
        }
        _ => None,
    }
}

/// Each variable's readers.
type Uses<'f> = IdMap<VarId, Vec<(OpId, &'f SSAOp<VarId>)>>;

/// The temporary address arithmetic only inserted operations read, from their loads and `from`
/// (the addresses of rewritten reads). One pass counts reads; each operation is taken once.
pub(crate) fn inserted_addresses(
    func: &SSAFunction,
    inserted: &IdSet<OpId>,
    from: &[VarId],
) -> IdSet<OpId> {
    let values = func.values().len();
    let mut reads = IdMap::<VarId, usize>::new(values);
    let mut arithmetic = IdMap::<VarId, (OpId, Vec<VarId>)>::new(values);
    let mut work = from.to_vec();
    for block in (func.block_addrs().iter()).filter_map(|addr| func.get_block(*addr)) {
        for (_, phi) in block.sited_phis() {
            for (_, source) in &phi.sources {
                *reads.get_or_insert_with(*source, || 0) += 1;
            }
        }
        for (id, op) in block.sited() {
            match op {
                SSAOp::Load { addr, .. } if inserted.contains(id) => work.push(*addr),
                _ if inserted.contains(id) => {}
                _ => op
                    .sources()
                    .for_each(|source| *reads.get_or_insert_with(*source, || 0) += 1),
            }
            if let SSAOp::IntAdd { dst, .. } | SSAOp::IntSub { dst, .. } | SSAOp::Copy { dst, .. } =
                op
                && crate::var::is_lifted_temporary(func.var(*dst), func.storage_of(*dst))
            {
                arithmetic.insert(*dst, (id, op.sources().copied().collect()));
            }
        }
    }
    let mut taken = IdSet::new(func.id_limit());
    while let Some(var) = work.pop() {
        match arithmetic.get(var) {
            Some((id, sources))
                if reads.get(var).is_none_or(|n| *n == 0)
                    && !inserted.contains(*id)
                    && taken.insert(*id) =>
            {
                work.extend(sources.iter().copied());
            }
            _ => {}
        }
    }
    taken
}

/// Every store whose address is a root plus a constant, by root; written once, by the walk below.
pub(crate) struct SlotStores {
    by_root: IdMap<VarId, Vec<(i64, i64, OpId, VarId)>>,
}

impl SlotStores {
    pub(crate) fn of(func: &SSAFunction, defs: &Definitions) -> Self {
        let mut by_root = IdMap::<VarId, Vec<_>>::new(func.values().len());
        for block in func
            .block_addrs()
            .iter()
            .filter_map(|addr| func.get_block(*addr))
        {
            for (id, op) in block.sited() {
                if let SSAOp::Store { addr, val, .. } = op {
                    let (root, offset) = defs.affine(func, *addr);
                    let width = i64::from(func.var(*val).size);
                    by_root
                        .get_or_insert_with(root, Vec::new)
                        .push((offset, width, id, *val));
                }
            }
        }
        Self { by_root }
    }

    /// The one store that writes any byte of `[offset, offset + width)` from `root`, if exactly one does.
    pub(crate) fn sole_writer(&self, (root, offset): Affine, width: u32) -> Option<(OpId, VarId)> {
        let end = offset + i64::from(width);
        let mut writers = self
            .by_root
            .get(root)?
            .iter()
            .filter(|(start, size, ..)| *start < end && offset < start + size);
        let (start, size, id, val) = writers.next()?;
        (writers.next().is_none() && (*start, *size) == (offset, i64::from(width)))
            .then_some((*id, *val))
    }
}

/// One side of a check: the first read of the guard, the operations it took, the rereads that
/// equal the first read, and the frame slot it went through.
struct GuardRead {
    first: (OpId, VarId),
    ops: Vec<OpId>,
    rereads: Vec<(OpId, VarId)>,
    slot: Option<(Affine, u32)>,
}

fn guard_read(
    func: &SSAFunction,
    defs: &Definitions,
    slots: &SlotStores,
    guard: Guard<'_>,
    var: VarId,
) -> Option<GuardRead> {
    let (load, address, width) = defs.load(func, var)?;
    let loaded = defs.op(defs.copied(var))?.1.dst().copied()?;
    if guard.read(func, defs, address, width).is_some() {
        return Some(GuardRead {
            first: (load, loaded),
            ops: vec![load],
            rereads: Vec::new(),
            slot: None,
        });
    }
    // A reload of a frame slot whose only writer, run before it, stored a direct read of the guard.
    let (store, stored) = slots.sole_writer(address, width)?;
    let (guard_load, stored_address, stored_width) = defs.load(func, stored)?;
    let direct = guard
        .read(func, defs, stored_address, stored_width)
        .is_some();
    if !direct || !defs.precedes(func, store, load) {
        return None;
    }
    let first = defs.op(defs.copied(stored))?.1.dst().copied()?;
    Some(GuardRead {
        first: (guard_load, first),
        ops: vec![load, store, guard_load],
        rereads: vec![(load, loaded)],
        slot: Some((address, width)),
    })
}

/// The one guard a function's checks read: the platform's slot, or the global the container binds.
#[derive(Clone, Copy)]
enum Guard<'m> {
    Slot(&'m r2source::SourceStackGuard),
    Linked(&'m r2source::SourceLinkedGuard),
}

/// A read of the guard: direct, or through the load of a sealed word holding its address.
type Through = Option<OpId>;

impl<'m> Guard<'m> {
    /// The model's guard: the platform's slot, else the library's global the container binds.
    fn of(machine: &'m SourceMachineContext) -> Option<Self> {
        let forms = &machine.convention()?.forms;
        (forms.guard.as_ref().map(Self::Slot))
            .or_else(|| forms.linked_guard.as_ref().map(Self::Linked))
    }

    /// Whether a read of `width` bytes at `address` reads the guard, and how. Every load of one
    /// sealed word holds one address, so two loads of it reach one guard.
    fn read(
        self,
        func: &SSAFunction,
        defs: &Definitions,
        (root, offset): Affine,
        width: u32,
    ) -> Option<Through> {
        match self {
            Self::Slot(guard) => (func.var(root).version == 0
                && func.storage_of(root) == Some(guard.base)
                && u64::try_from(offset).ok() == Some(guard.offset)
                && width == guard.width)
                .then_some(None),
            Self::Linked(guard) if width != guard.width => None,
            Self::Linked(guard) => {
                if guard.copy.is_some() && defs.absolute(func, (root, offset)) == guard.copy {
                    return Some(None);
                }
                let (word, slot, slot_width) = defs.load(func, root)?;
                let slot = defs.absolute(func, slot)?;
                (offset == 0
                    && slot_width == guard.slot_width
                    && guard.slots.binary_search(&slot).is_ok())
                .then_some(Some(word))
            }
        }
    }

    /// Whether `width` bytes at `address` share a byte with the guard, by the base `read` reads it
    /// from: a partial store is no read of the guard, yet it writes it (D800).
    fn overlaps(self, func: &SSAFunction, defs: &Definitions, address: Affine, width: u32) -> bool {
        let (root, offset) = address;
        let end = offset.saturating_add(i64::from(width));
        let shares =
            |start: i64, guard: u32| offset < start.saturating_add(i64::from(guard)) && start < end;
        match self {
            Self::Slot(guard) => {
                func.var(root).version == 0
                    && func.storage_of(root) == Some(guard.base)
                    && i64::try_from(guard.offset).is_ok_and(|start| shares(start, guard.width))
            }
            Self::Linked(guard) => {
                let at = defs.absolute(func, address);
                let copy = guard.copy.zip(at).is_some_and(|(copy, at)| {
                    at < copy.saturating_add(u64::from(guard.width))
                        && copy < at.saturating_add(u64::from(width))
                });
                copy || (defs.load(func, root)).is_some_and(|(_, slot, slot_width)| {
                    slot_width == guard.slot_width
                        && (defs.absolute(func, slot))
                            .is_some_and(|slot| guard.slots.binary_search(&slot).is_ok())
                        && shares(0, guard.width)
                })
            }
        }
    }
}

/// The sealed-word loads the guard's inserted reads went through. O(ops).
fn guard_words(
    func: &SSAFunction,
    defs: &Definitions,
    guard: Guard<'_>,
    inserted: &IdSet<OpId>,
) -> Vec<OpId> {
    if matches!(guard, Guard::Slot(_)) {
        return Vec::new();
    }
    let mut words = (func.block_addrs().iter())
        .filter_map(|addr| func.get_block(*addr))
        .flat_map(|block| block.sited())
        .filter(|(id, _)| inserted.contains(*id))
        .filter_map(|(_, op)| match op {
            SSAOp::Load { dst, addr, .. } => {
                let address = defs.affine(func, *addr);
                guard.read(func, defs, address, func.var(*dst).size)?
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    words.sort_unstable();
    words.dedup();
    words
}

/// The word loads whose value only inserted operations read: the compiler's own address of the
/// guard. A word another reader sees stays. O(ops).
fn unread_words(func: &SSAFunction, inserted: &IdSet<OpId>, words: &[OpId]) -> Vec<OpId> {
    if words.is_empty() {
        return Vec::new();
    }
    let mut read = IdSet::new(func.values().len());
    let mut loaded = Vec::new();
    let blocks = || (func.block_addrs().iter()).filter_map(|addr| func.get_block(*addr));
    for (_, phi) in blocks().flat_map(|block| block.sited_phis()) {
        read.extend(phi.sources.iter().map(|(_, source)| *source));
    }
    for (id, op) in blocks().flat_map(|block| block.sited()) {
        if words.binary_search(&id).is_ok() {
            loaded.extend(op.dst().map(|dst| (id, *dst)));
        }
        if !inserted.contains(id) {
            op.sources().for_each(|source| {
                read.insert(*source);
            });
        }
    }
    (loaded.into_iter())
        .filter(|(_, dst)| !read.contains(*dst))
        .map(|(id, _)| id)
        .collect()
}

/// The check that ends one block, when it compares two reads of one guard.
fn check(
    func: &SSAFunction,
    defs: &Definitions,
    slots: &SlotStores,
    guard: Guard<'_>,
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
    let (left, right, equal_when_true, difference) = equality(func, defs, cond)?;
    let left = guard_read(func, defs, slots, guard, left)?;
    let right = guard_read(func, defs, slots, guard, right)?;
    let (pass, fail) = if equal_when_true {
        (true_target, false_target)
    } else {
        (false_target, true_target)
    };
    if !fails_without_return(func, fail) {
        return None;
    }
    // The first read of the two runs before the other; the other and every reread equal it.
    let (first, second) = if defs.precedes(func, left.first.0, right.first.0) {
        (left.first, right.first)
    } else if defs.precedes(func, right.first.0, left.first.0) {
        (right.first, left.first)
    } else if left.first == right.first {
        (left.first, right.first)
    } else {
        return None;
    };
    let mut rereads = IdMap::default();
    rereads.extend(left.rereads.iter().chain(&right.rereads).copied());
    if second != first {
        rereads.insert(second.0, second.1);
    }
    // Every other read of the guard in the checking block is the check's: a compare may read it once per flag.
    rereads.extend(block.sited().filter_map(|(id, op)| {
        match op {
            SSAOp::Load { dst, addr, .. }
                if id != first.0
                    && (guard.read(func, defs, defs.affine(func, *addr), func.var(*dst).size))
                        .is_some() =>
            {
                Some((id, *dst))
            }
            _ => None,
        }
    }));
    if !rereads
        .iter()
        .all(|(op, _)| defs.precedes(func, first.0, op))
    {
        return None;
    }
    let mut inserted = left
        .ops
        .iter()
        .chain(&right.ops)
        .copied()
        .collect::<IdSet<_>>();
    inserted.extend(rereads.iter().map(|(op, _)| op));
    Some(Check {
        block: addr,
        branch,
        target,
        pass,
        pass_is_target: pass == true_target,
        fail,
        inserted,
        first: first.1,
        rereads,
        difference,
        canary: left.slot.into_iter().chain(right.slot).collect(),
    })
}

/// A condition that is true exactly when two values are equal (or exactly when they differ), the
/// two values, and the difference the condition tests where it tests one.
pub(crate) fn equality(
    func: &SSAFunction,
    defs: &Definitions,
    cond: VarId,
) -> Option<(VarId, VarId, bool, Option<VarId>)> {
    let zero = |var: VarId| func.var(var).constant_bits() == Some(0);
    let (left, right, equal) = match &defs.op(defs.copied(cond))?.1 {
        SSAOp::IntEqual { a, b, .. } => (*a, *b, true),
        SSAOp::IntNotEqual { a, b, .. } => (*a, *b, false),
        SSAOp::BoolNot { src, .. } => {
            let (left, right, equal, difference) = equality(func, defs, *src)?;
            return Some((left, right, !equal, difference));
        }
        _ => return None,
    };
    // `a - b == 0` and `a ^ b == 0` hold exactly when `a == b`.
    let difference = if zero(right) {
        Some(left)
    } else if zero(left) {
        Some(right)
    } else {
        None
    };
    if let Some(difference) = difference
        && let Some((_, SSAOp::IntSub { dst, a, b } | SSAOp::IntXor { dst, a, b })) =
            defs.op(defs.copied(difference))
    {
        return Some((*a, *b, equal, Some(*dst)));
    }
    Some((left, right, equal, None))
}

/// Whether the block ends in a call that does not come back, by the CFG terminator.
fn fails_without_return(func: &SSAFunction, block: u64) -> bool {
    matches!(
        func.cfg().get_block(block).map(|block| &block.terminator),
        Some(
            BlockTerminator::Call {
                fallthrough: None,
                ..
            } | BlockTerminator::IndirectCall { fallthrough: None }
        )
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, SpaceId, Varnode};

    pub(crate) const RSP: u64 = 0x20;
    const FS: u64 = 0x110;

    /// Raw SSA over x86-64's integer registers: RAX, RCX, RDX, RSP, RSI, RDI at their offsets.
    pub(crate) fn function(blocks: &[R2ILBlock]) -> SSAFunction {
        let mut arch = ArchSpec::new("x86-64");
        arch.addr_size = 8;
        for (name, offset) in [
            ("RAX", 0),
            ("RCX", 8),
            ("RDX", 0x10),
            ("RSP", RSP),
            ("RSI", 0x30),
            ("RDI", 0x38),
            ("FS_OFFSET", FS),
        ] {
            arch.add_register(RegisterDef::new(name, offset, 8));
        }
        SSAFunction::from_blocks_raw(blocks, Some(&crate::Arch::from(arch))).expect("ssa")
    }

    /// Every operation of the function, in block order.
    pub(crate) fn ops(func: &SSAFunction) -> Vec<(OpId, SSAOp<VarId>)> {
        (func.blocks().iter())
            .flat_map(|block| block.sited())
            .map(|(id, op)| (id, op.clone()))
            .collect()
    }

    fn ids(set: &IdSet<OpId>) -> Vec<OpId> {
        set.iter().collect()
    }

    fn add(dst: Varnode, a: Varnode, by: u64) -> R2ILOp {
        R2ILOp::IntAdd {
            dst,
            a,
            b: Varnode::constant(by, 8),
        }
    }

    fn load(dst: Varnode, addr: Varnode) -> R2ILOp {
        R2ILOp::Load {
            dst,
            space: SpaceId::Ram,
            addr,
            ordering: r2il::AccessOrdering::Plain,
        }
    }

    /// The canary at `rsp - 8` written once from the guard at `fs:[0x28]`, the guard written too when
    /// `overwrite`: the function, its canary slot and the guard.
    fn canary(overwrite: bool) -> (SSAFunction, Vec<(Affine, u32)>, r2source::SourceStackGuard) {
        let mut entry = R2ILBlock::new(0x1000, 0x10);
        entry.push(add(
            Varnode::unique(0x10, 8),
            Varnode::register(FS, 8),
            0x28,
        ));
        entry.push(load(Varnode::register(0, 8), Varnode::unique(0x10, 8)));
        entry.push(R2ILOp::IntSub {
            dst: Varnode::unique(0x20, 8),
            a: Varnode::register(RSP, 8),
            b: Varnode::constant(8, 8),
        });
        entry.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x20, 8),
            val: Varnode::register(0, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        if overwrite {
            entry.push(R2ILOp::Store {
                space: SpaceId::Ram,
                addr: Varnode::unique(0x10, 8),
                val: Varnode::register(0x38, 8),
                ordering: r2il::AccessOrdering::Plain,
            });
        }
        entry.push(R2ILOp::Return {
            target: Varnode::register(0, 8),
        });
        let func = function(&[entry]);
        let defs = Definitions::of(&func);
        let slot = (ops(&func).into_iter()).find_map(|(_, op)| match op {
            SSAOp::Store { addr, .. } => Some(defs.affine(&func, addr)),
            _ => None,
        });
        let guard = r2source::SourceStackGuard {
            base: storage(FS),
            offset: 0x28,
            width: 8,
        };
        (func, vec![(slot.expect("the canary store"), 8)], guard)
    }

    pub(crate) fn storage(offset: u64) -> crate::CanonicalStorageId {
        crate::CanonicalStorageId {
            space: crate::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        }
    }

    /// D800: a canary is unwritten only where no frame address that may write reaches below its
    /// end; a function that stores over the guard proves no check.
    #[test]
    fn a_store_that_may_reach_the_canary_keeps_the_check() {
        let (mut func, slot, guard) = canary(false);
        let rsp = Some(storage(RSP));
        assert!(
            !canary_unwritten(&func, rsp, &slot),
            "no frame walk proves nothing"
        );
        func.restate_frame_points(crate::semantic::FramePoints::default());
        assert!(canary_unwritten(&func, rsp, &slot));
        assert!(!canary_unwritten(&func, None, &slot));
        assert!(!canary_unwritten(&func, Some(storage(0x38)), &slot));
        for (at, upward, unwritten) in [
            (-64, false, false),
            (-64, true, false),
            (-4, true, false),
            (0, true, true),
        ] {
            func.restate_frame_points(crate::semantic::FramePoints::escaping(at, upward));
            assert_eq!(
                canary_unwritten(&func, rsp, &slot),
                unwritten,
                "{at} {upward}"
            );
        }
        let defs = Definitions::of(&func);
        assert!(!guard_written(&func, &defs, Guard::Slot(&guard)));
        let (written, _, _) = canary(true);
        let defs = Definitions::of(&written);
        assert!(guard_written(&written, &defs, Guard::Slot(&guard)));
    }

    /// A store of any byte of the guard writes it, though no read of the guard is that narrow: a
    /// byte at `fs:[0x29]` inside the word at `fs:[0x28]` keeps every check (Codex, #495).
    #[test]
    fn a_store_over_part_of_the_guard_writes_it() {
        let guard = r2source::SourceStackGuard {
            base: storage(FS),
            offset: 0x28,
            width: 8,
        };
        let written = |(base, at, width): (u64, u64, u32)| {
            let mut entry = R2ILBlock::new(0x1000, 0x10);
            entry.push(add(
                Varnode::unique(0x10, 8),
                Varnode::register(base, 8),
                at,
            ));
            entry.push(R2ILOp::Store {
                space: SpaceId::Ram,
                addr: Varnode::unique(0x10, 8),
                val: Varnode::register(0x38, width),
                ordering: r2il::AccessOrdering::Plain,
            });
            let func = function(&[entry]);
            guard_written(&func, &Definitions::of(&func), Guard::Slot(&guard))
        };
        for (store, writes) in [
            ((FS, 0x29, 1), true),
            ((FS, 0x2f, 1), true),
            ((FS, 0x24, 8), true),
            ((FS, 0x20, 8), false),
            ((FS, 0x30, 4), false),
            ((RSP, 0x29, 1), false),
        ] {
            assert_eq!(written(store), writes, "{store:x?}");
        }
        let copy = r2source::SourceLinkedGuard {
            copy: Some(0x4028),
            slots: Box::new([0x4000]),
            slot_width: 8,
            width: 8,
        };
        let linked = |at: u64, width: u32, through: bool| {
            let mut entry = R2ILBlock::new(0x1000, 0x10);
            let base = match through {
                true => {
                    entry.push(load(Varnode::register(0, 8), Varnode::constant(0x4000, 8)));
                    Varnode::register(0, 8)
                }
                false => Varnode::constant(0, 8),
            };
            entry.push(add(Varnode::unique(0x10, 8), base, at));
            entry.push(R2ILOp::Store {
                space: SpaceId::Ram,
                addr: Varnode::unique(0x10, 8),
                val: Varnode::register(0x38, width),
                ordering: r2il::AccessOrdering::Plain,
            });
            let func = function(&[entry]);
            guard_written(&func, &Definitions::of(&func), Guard::Linked(&copy))
        };
        for (at, width, through, writes) in [
            (0x4029, 1, false, true),
            (0x4020, 8, false, false),
            (0x4030, 1, false, false),
            (3, 1, true, true),
            (8, 1, true, false),
        ] {
            assert_eq!(
                linked(at, width, through),
                writes,
                "{at:x} {width} {through}"
            );
        }
    }

    /// The address arithmetic only inserted loads read is taken; arithmetic another reader sees,
    /// or a load not inserted reads, stays.
    #[test]
    fn inserted_addresses_take_arithmetic_only_inserted_loads_read() {
        let rsp = Varnode::register(RSP, 8);
        let mut block = R2ILBlock::new(0x1000, 0x10);
        block.push(add(Varnode::unique(0x10, 8), rsp.clone(), 8));
        block.push(load(Varnode::register(0, 8), Varnode::unique(0x10, 8)));
        block.push(add(Varnode::unique(0x20, 8), rsp.clone(), 16));
        block.push(load(Varnode::register(8, 8), Varnode::unique(0x20, 8)));
        block.push(add(Varnode::unique(0x30, 8), rsp.clone(), 24));
        block.push(load(Varnode::register(0x10, 8), Varnode::unique(0x30, 8)));
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x30, 8),
            val: Varnode::register(0x38, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        // Read by an inserted load and an inserted store: only inserted operations read it.
        block.push(add(Varnode::unique(0x40, 8), rsp, 32));
        block.push(load(Varnode::register(0x30, 8), Varnode::unique(0x40, 8)));
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x40, 8),
            val: Varnode::register(0x38, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        let func = function(&[block]);
        let ops = ops(&func);
        assert_eq!(ops.len(), 10, "{ops:?}");
        let mut inserted = IdSet::default();
        for at in [1, 5, 8, 9] {
            inserted.insert(ops[at].0);
        }
        let taken = inserted_addresses(&func, &inserted, &[]);
        assert_eq!(ids(&taken), [ops[0].0, ops[7].0], "{ops:?}");
    }

    /// A word load is unread when only inserted operations read its value.
    #[test]
    fn a_word_another_operation_reads_stays() {
        let mut block = R2ILBlock::new(0x1000, 0x10);
        block.push(load(Varnode::register(0, 8), Varnode::constant(0x4000, 8)));
        block.push(load(Varnode::register(8, 8), Varnode::register(0, 8)));
        block.push(load(
            Varnode::register(0x10, 8),
            Varnode::constant(0x4008, 8),
        ));
        block.push(load(Varnode::register(0x30, 8), Varnode::register(0x10, 8)));
        block.push(R2ILOp::Copy {
            dst: Varnode::register(0x38, 8),
            src: Varnode::register(0x10, 8),
        });
        let func = function(&[block]);
        let ops = ops(&func);
        assert_eq!(ops.len(), 5, "{ops:?}");
        let mut inserted = IdSet::default();
        inserted.insert(ops[1].0);
        inserted.insert(ops[3].0);
        let words = [ops[0].0, ops[2].0];
        assert_eq!(unread_words(&func, &inserted, &words), [ops[0].0]);
    }

    /// gcc's prologue in a body that never returns: the guard read and its store to an unread
    /// frame slot are the compiler's.
    #[test]
    fn an_unchecked_prologue_in_a_body_that_never_returns_is_inserted() {
        let mut entry = R2ILBlock::new(0x1000, 0x10);
        entry.push(add(
            Varnode::unique(0x10, 8),
            Varnode::register(FS, 8),
            0x28,
        ));
        entry.push(load(Varnode::register(0, 8), Varnode::unique(0x10, 8)));
        entry.push(R2ILOp::IntSub {
            dst: Varnode::unique(0x20, 8),
            a: Varnode::register(RSP, 8),
            b: Varnode::constant(8, 8),
        });
        entry.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x20, 8),
            val: Varnode::register(0, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        entry.push(R2ILOp::Branch {
            target: Varnode::ram(0x1010, 8),
        });
        let mut spin = R2ILBlock::new(0x1010, 2);
        spin.push(R2ILOp::Branch {
            target: Varnode::ram(0x1010, 8),
        });
        let mut func = function(&[entry, spin]);
        func.restate_frame_points(crate::semantic::FramePoints::default());
        let ops = ops(&func);
        let at = |find: fn(&SSAOp<VarId>) -> bool| {
            (ops.iter())
                .find(|(_, op)| find(op))
                .map(|(id, _)| *id)
                .expect("the operation")
        };
        let (read, store) = (
            at(|op| matches!(op, SSAOp::Load { .. })),
            at(|op| matches!(op, SSAOp::Store { .. })),
        );
        let guard = r2source::SourceStackGuard {
            base: storage(FS),
            offset: 0x28,
            width: 8,
        };
        let defs = Definitions::of(&func);
        let inserted = unchecked(
            &func,
            &defs,
            Guard::Slot(&guard),
            Some(storage(RSP)),
            &IdSet::default(),
        );
        assert_eq!(ids(&inserted), [read, store], "{ops:?}");
        // A frame address that may write below the slot leaves the store a reader may see.
        func.restate_frame_points(crate::semantic::FramePoints::escaping(-16, true));
        let reached = unchecked(
            &func,
            &defs,
            Guard::Slot(&guard),
            Some(storage(RSP)),
            &IdSet::default(),
        );
        assert!(reached.is_empty(), "{ops:?}");
    }

    /// A canary at `rsp - 8` checked against a call the CFG states never returns, decided with or
    /// without a frame address escaping below it (D800).
    fn decided(escaped_below: bool) -> SSAFunction {
        let mut entry = R2ILBlock::new(0x1000, 0x10);
        entry.push(add(
            Varnode::unique(0x10, 8),
            Varnode::register(FS, 8),
            0x28,
        ));
        entry.push(load(Varnode::register(0, 8), Varnode::unique(0x10, 8)));
        entry.push(R2ILOp::IntSub {
            dst: Varnode::unique(0x20, 8),
            a: Varnode::register(RSP, 8),
            b: Varnode::constant(8, 8),
        });
        entry.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x20, 8),
            val: Varnode::register(0, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        entry.push(load(Varnode::register(0x10, 8), Varnode::unique(0x20, 8)));
        entry.push(add(
            Varnode::unique(0x30, 8),
            Varnode::register(FS, 8),
            0x28,
        ));
        entry.push(load(Varnode::register(8, 8), Varnode::unique(0x30, 8)));
        entry.push(R2ILOp::IntSub {
            dst: Varnode::unique(0x40, 8),
            a: Varnode::register(0x10, 8),
            b: Varnode::register(8, 8),
        });
        entry.push(R2ILOp::IntNotEqual {
            dst: Varnode::unique(0x50, 1),
            a: Varnode::unique(0x40, 8),
            b: Varnode::constant(0, 8),
        });
        entry.push(R2ILOp::CBranch {
            target: Varnode::ram(0x1020, 8),
            cond: Varnode::unique(0x50, 1),
        });
        let mut pass = R2ILBlock::new(0x1010, 1);
        pass.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let mut fail = R2ILBlock::new(0x1020, 5);
        fail.push(R2ILOp::Copy {
            dst: Varnode::register(0x18, 8),
            src: Varnode::constant(0, 8),
        });
        fail.push(R2ILOp::Call {
            target: Varnode::ram(0x2000, 8),
        });
        let blocks = [entry, pass, fail];
        let mut declared = crate::cfg::DeclaredSuccessors::entered_at(0x1000);
        declared.insert(0x1000, [0x1010, 0x1020]);
        declared.insert(0x1020, []);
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
        let points = if escaped_below {
            crate::semantic::FramePoints::escaping(-16, true)
        } else {
            crate::semantic::FramePoints::default()
        };
        func.restate_frame_points(points);
        let machine = guarded_machine(&blocks, &arch);
        decide(&mut func, &machine);
        func
    }

    /// SysV with the guard at `fs:0x28` and `rsp` as the stack pointer.
    fn guarded_machine(blocks: &[R2ILBlock], arch: &crate::Arch) -> SourceMachineContext {
        let guard = r2source::SourceStackGuard {
            base: storage(FS),
            offset: 0x28,
            width: 8,
        };
        let conventions = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
            .forms(|forms| forms.guard = Some(guard))
            .conventions();
        let roles = r2source::SourceMachineRoles::new(None, Some(storage(RSP))).expect("roles");
        SourceMachineContext::from_blocks_with_interfaces(
            blocks,
            Some(arch),
            None,
            roles,
            Some(conventions),
            Vec::new(),
        )
    }

    pub(crate) fn arch() -> crate::Arch {
        let mut arch = ArchSpec::new("x86-64");
        arch.addr_size = 8;
        for (name, offset) in [
            ("RAX", 0),
            ("RCX", 8),
            ("RDX", 0x10),
            ("RBX", 0x18),
            ("RSP", RSP),
            ("FS_OFFSET", FS),
        ] {
            arch.add_register(RegisterDef::new(name, offset, 8));
        }
        crate::Arch::from(arch)
    }

    /// D800 through `decide`: a proven canary's check is inserted and its failing edge removed; a
    /// frame address escaping below the canary keeps the check, its passing difference still 0.
    #[test]
    fn decide_elides_only_a_check_whose_canary_nothing_reaches() {
        let proven = decided(false);
        let memory = (ops(&proven).into_iter())
            .filter(|(_, op)| matches!(op, SSAOp::Load { .. } | SSAOp::Store { .. }))
            .map(|(id, _)| id)
            .collect::<Vec<_>>();
        assert_eq!(memory.len(), 2, "{:?}", ops(&proven));
        assert!(
            memory
                .iter()
                .all(|id| proven.compiler_inserted().contains(*id))
        );
        assert_eq!(proven.successors(0x1000), [0x1010]);
        let kept = decided(true);
        assert!(kept.compiler_inserted().is_empty());
        assert_eq!(kept.successors(0x1000).len(), 2);
        assert_eq!(kept.passing_differences().len(), 1);
        assert_eq!(kept.passing_differences()[0].1, 0x1010);
        // A kept check's guard reads, their addresses and its failure block are its residue (case 3).
        let own = (ops(&kept).into_iter()).filter_map(|(_, op)| match op {
            SSAOp::Load { dst, .. } | SSAOp::IntAdd { dst, .. } | SSAOp::Copy { dst, .. } => {
                Some(dst)
            }
            _ => None,
        });
        let own = own.collect::<Vec<_>>();
        assert_eq!(own.len(), 6, "{:?}", ops(&kept));
        assert!(
            own.iter().all(|var| kept.is_checked_difference(*var)),
            "{:?}",
            ops(&kept)
        );
    }
}
