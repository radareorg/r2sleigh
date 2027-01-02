//! Which bytes of each value the function's meaning reads (doc/adr-byte-relation.md),
//! and the one rewrite it licenses: an INSERT read only in its lane does not read its base.

use std::collections::BTreeSet;

use crate::SSAFunction;
use crate::bytes::ByteMask;
use crate::cfg::BlockTerminator;
use crate::dense::{DenseId, IdSet, IdVec};
use crate::function::EditPlan;
use crate::graph::{BlockId, GraphInst, InstPayload, SsaGraph, UseSite, ValueId};
use crate::liveout::ReturnReach;
use crate::op::SSAOp;
use crate::var::{CanonicalStorageId, SSAVar};

/// Every byte of a value `size` bytes wide.
const fn whole(size: u32) -> u64 {
    if size >= 64 {
        u64::MAX
    } else {
        (1u64 << size) - 1
    }
}

/// The bytes an INSERT's value occupies in its result, where its position is
/// a byte-aligned constant.
fn inserted_lane(value: &SSAVar, position: &SSAVar) -> Option<(u32, u64)> {
    let bits = position.constant_bits()?;
    if bits % 8 != 0 || bits / 8 >= 64 {
        return None;
    }
    let first = u32::try_from(bits / 8).ok()?;
    Some((first, whole(value.size).checked_shl(first).unwrap_or(0)))
}

/// Whether an operation reads its inputs whatever becomes of its result: anything but a pure,
/// non-faulting operation (memory, control, a call, a trap, a user operation, a division).
pub(crate) fn has_effect(inst: &GraphInst) -> bool {
    match &inst.payload {
        InstPayload::Phi { .. } => false,
        InstPayload::Op(op) => !op.semantics().is_pure(),
    }
}

/// Whether every way control leaves the function reads registers this
/// module sees: a return whose outgoing values were named, or a call that
/// does not come back, whose arguments its `CallUse`s read. A block in `tails`
/// leaves by a tail transfer whose reads are named.
pub(crate) fn exits_are_named_beside(
    function: &SSAFunction,
    live_out: &ReturnReach,
    tails: &BTreeSet<u64>,
) -> bool {
    // Both are asked, so the evidence lists each cause (O(blocks)).
    let returns = returns_are_named(function, live_out);
    returns & open_exits(function, |block| tails.contains(&block)).is_empty()
}

/// Whether the outgoing values of every return were named.
pub(crate) fn returns_are_named(function: &SSAFunction, live_out: &ReturnReach) -> bool {
    let mut named = true;
    for block in live_out.unresolved_blocks() {
        r2il::refusal_evidence!(
            "exits-unnamed",
            "{:#x}: return {block:#x} is unresolved",
            function.entry
        );
        named = false;
    }
    named
}

/// The blocks that hand the registers to code whose reads are not in the graph, and that `known`
/// does not name: a conditional exit, an indirect branch, a jump out, a block the walk left open.
pub(crate) fn open_exits(function: &SSAFunction, known: impl Fn(u64) -> bool) -> Vec<u64> {
    let cfg = function.cfg();
    let open = cfg.blocks().filter(|block| {
        let successors = block.successors();
        let leaves =
            successors.is_empty() || successors.iter().any(|next| cfg.get_block(*next).is_none());
        if known(block.addr) {
            return false;
        }
        let named = match &block.terminator {
            BlockTerminator::Return => true,
            BlockTerminator::ConditionalExit { .. } => false,
            BlockTerminator::Call { .. } | BlockTerminator::IndirectCall { .. } => {
                !leaves || function.assumed_exits().proves_closed(block)
            }
            _ => !leaves,
        };
        if !named {
            r2il::refusal_evidence!(
                "exits-unnamed",
                "{:#x}: block {:#x} leaves by {:?} to {successors:x?}",
                function.entry,
                block.addr,
                block.terminator
            );
        }
        !named
    });
    open.map(|block| block.addr).collect()
}

/// A register's whole extent among a graph's values: the widest storage over its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Extent(u32);

impl DenseId for Extent {
    fn index(self) -> usize {
        self.0 as usize
    }
    fn from_index(index: usize) -> Self {
        Self(u32::try_from(index).expect("fewer than 2^32 registers"))
    }
}

/// The disjoint extents of the registers `graph` holds values of, by offset. O(V log S).
fn register_extents(graph: &SsaGraph) -> Vec<CanonicalStorageId> {
    let storages = (graph.values.iter())
        .filter_map(|value| value.canonical_storage)
        .filter(|storage| storage.space == crate::CanonicalStorageSpace::Register)
        .collect::<BTreeSet<_>>();
    let mut extents = Vec::<CanonicalStorageId>::new();
    for storage in storages {
        match extents.last_mut().filter(|last| last.overlaps(storage)) {
            Some(last) => {
                let end = (last.offset + u64::from(last.size))
                    .max(storage.offset + u64::from(storage.size));
                last.size = u32::try_from(end - last.offset).unwrap_or(u32::MAX);
            }
            None => extents.push(storage),
        }
    }
    extents
}

/// The extent `value` is written to and whether it fills it, `Some(None)` where it is in no register
/// (memory, a constant, a temporary); `None` where nothing says, as an exit may then read it.
fn written_extent(
    value: &crate::graph::GraphValue,
    extents: &[CanonicalStorageId],
) -> Option<Option<(Extent, bool)>> {
    use crate::CanonicalStorageSpace::{Constant, Custom, Ram};
    let storage = value.canonical_storage;
    if crate::var::is_lifted_temporary(&value.var, storage) {
        return Some(None);
    }
    let storage = storage?;
    if matches!(storage.space, Ram | Constant | Custom(_)) {
        return Some(None);
    }
    let after = extents.partition_point(|extent| extent.offset <= storage.offset);
    let index = after.checked_sub(1)?;
    let extent = Extent::from_index(index);
    (extents[index].overlaps(storage)).then(|| Some((extent, extents[index] == storage)))
}

/// Every value a register may hold, whole, where control leaves by one of `exits` (D998); `None` if an
/// exit is no block or a value has no place. Last block first: O(V log R + E x R x R / 64).
pub(crate) fn held_at_exits(graph: &SsaGraph, exits: &[u64]) -> Option<Vec<(ValueId, ByteMask)>> {
    if exits.is_empty() {
        return Some(Vec::new());
    }
    let extents = register_extents(graph);
    let blocks = graph.blocks.len();
    let mut overwritten =
        IdVec::<BlockId, IdSet<Extent>>::filled(blocks, IdSet::new(extents.len()));
    // Each block's register writes, in order: the value, its extent and whether it fills that.
    let mut defined = crate::dense::Csr::<BlockId, _>::with_capacity(blocks, graph.insts.len());
    let mut writes = Vec::new();
    for block in graph.blocks.iter() {
        for inst in &block.insts {
            let Some(output) = graph.inst(*inst)?.output else {
                continue;
            };
            let value = graph.value(output)?;
            let Some(written) = written_extent(value, &extents) else {
                r2il::refusal_evidence!("held-unplaced", "{:#x}: {}", block.addr, value.var);
                return None;
            };
            writes.extend(written.map(|(extent, whole)| (value.id, extent, whole)));
        }
        for (_, extent, _) in writes.iter().filter(|(_, _, all)| *all) {
            overwritten[block.id].insert(*extent);
        }
        let row = defined.push_row(writes.drain(..));
        debug_assert_eq!(row, block.id, "blocks are held in id order");
    }
    // The registers an exit past the block's end may read the block's last value of.
    let mut read = IdVec::<BlockId, IdSet<Extent>>::filled(blocks, IdSet::new(extents.len()));
    // The list hands back its least id, so a block waits there under its index from the end.
    let from_end = |block: BlockId| BlockId::from_index(blocks - block.index());
    let mut pending = crate::dense::IdWorklist::default();
    for exit in exits {
        let block = graph.block_id_for_addr(*exit)?;
        for extent in 0..extents.len() {
            read[block].insert(Extent::from_index(extent));
        }
        pending.insert(from_end(block));
    }
    while let Some(block) = pending.pop_first().map(from_end) {
        let mut arriving = read[block].clone();
        for extent in overwritten[block].iter() {
            arriving.remove(extent);
        }
        for predecessor in &graph.block(block)?.predecessors {
            if read[*predecessor].union_with(&arriving) {
                pending.insert(from_end(*predecessor));
            }
        }
    }
    let mut held = Vec::new();
    for block in graph.blocks.iter() {
        let open = &mut read[block.id];
        for (value, extent, all) in defined.get(block.id).iter().rev() {
            let reaches = match *all {
                true => open.remove(*extent),
                false => open.contains(*extent),
            };
            if reaches {
                held.push((*value, ByteMask::whole(graph.var(*value).size)));
            }
        }
    }
    Some(held)
}

/// The bytes of each value something reads: the one byte closure
/// (`crate::bytes::closure`) from the return values and every input of an
/// operation with an effect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DemandedBytes {
    /// Per value, bit `b` for byte `b`; `u64::MAX` for every byte however wide.
    bytes: Vec<u64>,
    /// Values only a printed return reads, where `bytes` rests on no call reading the result.
    printed: crate::dense::IdSet<ValueId>,
}

/// What the exits of a function read beside the values `ReturnReach` names.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ExitReads<'a> {
    /// The bytes of its register a return hands back.
    pub(crate) result: Option<CanonicalStorageId>,
    /// Whether no call reads `result`, an assumption: only the text's own returns then read it.
    pub(crate) unread: bool,
    /// What the callees of tails read.
    pub(crate) tails: &'a [(ValueId, ByteMask)],
    /// What a tail whose callee may leave `result` alone hands back.
    pub(crate) passed: &'a [(ValueId, ByteMask)],
}

/// Each INSERT over a base that is no constant, whose demand a release asks.
fn asked_inserts(
    graph: &SsaGraph,
) -> impl Iterator<Item = (&GraphInst, &crate::op::InsertOp<ValueId>)> {
    (graph.insts.iter()).filter_map(|inst| match &inst.payload {
        InstPayload::Op(SSAOp::Insert(insert)) => {
            let asked = graph.var(insert.src).constant_bits().is_none();
            asked.then_some((inst, &**insert))
        }
        _ => None,
    })
}

/// Each result of an INSERT over a base that is no constant, and every value computed from one: a
/// reader with an effect reads its inputs whatever becomes of its result, so none is followed
/// past it but a call's. O(reads).
fn reached_from_inserts(graph: &SsaGraph) -> IdSet<ValueId> {
    let mut reached = IdSet::new(graph.values.len());
    let results = asked_inserts(graph).filter_map(|(inst, _)| inst.output);
    let mut pending = results.collect::<Vec<_>>();
    while let Some(value) = pending.pop() {
        if !reached.insert(value) {
            continue;
        }
        for site in graph.use_sites(value) {
            let Some(reader) = graph.inst(site.inst) else {
                continue;
            };
            let takes_part = matches!(reader.payload, InstPayload::Op(SSAOp::CallUse { .. }));
            if takes_part || !has_effect(reader) {
                pending.extend(reader.output);
            }
        }
    }
    reached
}

impl DemandedBytes {
    /// The demand of `live_out` and of the `held` bytes the exits beside the returns read.
    pub(crate) fn of(
        graph: &SsaGraph,
        live_out: &ReturnReach,
        held: &[(ValueId, ByteMask)],
        context: Option<&crate::SourceMachineContext>,
    ) -> Self {
        let exits = ExitReads {
            tails: held,
            ..ExitReads::default()
        };
        Self::of_returning(graph, live_out, exits, (&BTreeSet::new(), context))
    }

    /// `of`, measured only at each result of an INSERT over a base that is no constant and what such a
    /// result reaches, which alone decides its demand; any other value is stated whole.
    pub(crate) fn of_inserts(
        graph: &SsaGraph,
        live_out: &ReturnReach,
        held: &[(ValueId, ByteMask)],
        context: Option<&crate::SourceMachineContext>,
    ) -> Self {
        let exits = ExitReads {
            tails: held,
            ..ExitReads::default()
        };
        let reached = reached_from_inserts(graph);
        let asked = (&BTreeSet::new(), context);
        let demand = Self::measured(graph, live_out, exits, asked, Some(&reached));
        debug_assert!(
            {
                let whole = Self::of(graph, live_out, held, context);
                let asked = asked_inserts(graph).filter_map(|(inst, _)| inst.output);
                (reached.iter().chain(asked)).all(|value| demand.bytes(value) == whole.bytes(value))
            },
            "an INSERT's demand is not the whole closure's"
        );
        demand
    }

    /// The same, where the exits read `exits`, no `ignored` read counts, and a call reads an argument
    /// at its callee's held lane (D366). One walk: the printed returns grow it last.
    pub(crate) fn of_returning(
        graph: &SsaGraph,
        live_out: &ReturnReach,
        exits: ExitReads<'_>,
        asked: (&BTreeSet<UseSite>, Option<&crate::SourceMachineContext>),
    ) -> Self {
        Self::measured(graph, live_out, exits, asked, None)
    }

    /// `of_returning`, walked only through `among`, which holds every reader's result of each value
    /// it holds.
    fn measured(
        graph: &SsaGraph,
        live_out: &ReturnReach,
        exits: ExitReads<'_>,
        (ignored, context): (&BTreeSet<UseSite>, Option<&crate::SourceMachineContext>),
        among: Option<&IdSet<ValueId>>,
    ) -> Self {
        let within = |value: ValueId| among.is_none_or(|among| among.contains(value));
        let hands_back = |value: ValueId| {
            let storage = graph.value(value)?.canonical_storage?;
            let result = exits.result?;
            (storage.location() == result.location())
                .then(|| ByteMask::whole(result.size.min(storage.size)))
        };
        let returned = live_out.iter().filter_map(|value| match hands_back(value) {
            Some(_) if exits.unread => None,
            mask => Some((value, mask.unwrap_or(ByteMask::All))),
        });
        let effects = graph
            .insts
            .iter()
            .filter(|inst| graph.inputs(inst.id).iter().any(|input| within(*input)))
            .filter(|inst| has_effect(inst))
            .flat_map(|inst| {
                let read = |(input_idx, _): &(usize, &ValueId)| {
                    !ignored.contains(&UseSite {
                        inst: inst.id,
                        input_idx: *input_idx,
                    })
                };
                let held = match inst.payload {
                    InstPayload::Op(SSAOp::CallUse { .. }) => context.and_then(|context| {
                        crate::semantic::call_read_bytes(graph, context, inst.id)
                    }),
                    _ => None,
                };
                let mask = held.map_or(ByteMask::All, ByteMask::whole);
                (graph.inputs(inst.id).iter().enumerate())
                    .filter(read)
                    .map(move |(_, input)| (*input, mask))
            });
        let whole = |(value, mask)| (value, mask, crate::edge_fold::ALL);
        let passed = exits.passed.iter().copied();
        let mut walk = crate::bytes::Walk::new(graph, None).among(among);
        let roots = (returned.chain(exits.tails.iter().copied()))
            .chain(passed.clone().filter(|_| !exits.unread))
            .chain(effects);
        walk.grow(roots.map(whole));
        let unmeasured = among.map_or(0, |_| u64::MAX);
        let mut bytes = vec![unmeasured; graph.values.len()];
        for value in among.into_iter().flat_map(IdSet::iter) {
            bytes[value.0 as usize] = 0;
        }
        for (value, mask) in walk.bytes().iter() {
            if let Some(slot) = bytes.get_mut(value.0 as usize) {
                *slot = match mask {
                    ByteMask::Bytes(bytes) => *bytes,
                    ByteMask::All => u64::MAX,
                };
            }
        }
        let mut printed = crate::dense::IdSet::default();
        if exits.unread {
            let returned = live_out
                .iter()
                .filter_map(|value| Some((value, hands_back(value)?)));
            walk.grow(returned.chain(passed).map(whole));
            let unread = |value: &ValueId| bytes.get(value.0 as usize) == Some(&0);
            printed.extend(walk.bytes().keys().filter(unread));
        }
        Self { bytes, printed }
    }

    /// The bytes of `value` something reads, bit `b` for byte `b`.
    pub fn bytes(&self, value: ValueId) -> u64 {
        self.bytes.get(value.0 as usize).copied().unwrap_or(0)
    }

    /// Whether `value` was measured and nothing reads a byte of it, a printed return included.
    pub fn is_unread(&self, value: ValueId) -> bool {
        self.bytes.get(value.0 as usize) == Some(&0) && !self.printed.contains(value)
    }
}

impl SSAFunction {
    /// The plan that replaces by zero the base of every INSERT whose demanded
    /// bytes all lie in its inserted lane, computed over `graph`, a graph of
    /// this function as it stands. Empty where nothing is released.
    pub(crate) fn release_undemanded_insert_bases(
        &self,
        graph: &SsaGraph,
        demand: &DemandedBytes,
    ) -> EditPlan {
        let mut plan = EditPlan::new();
        let mut minting = crate::value_table::Minting::new(self.values());
        for (inst, insert) in asked_inserts(graph) {
            let base = graph.var(insert.src);
            let (Some(output), Some((_, lane))) = (
                inst.output,
                inserted_lane(graph.var(insert.value), graph.var(insert.position)),
            ) else {
                continue;
            };
            if demand.bytes(output) & !lane & whole(base.size) != 0 {
                r2il::refusal_evidence!(
                    "demanded-bytes",
                    "{} keeps its base {}: bytes {:#x} are read, the lane is {lane:#x}",
                    graph.var(insert.dst),
                    base,
                    demand.bytes(output)
                );
                continue;
            }
            // The operation as the function holds it, which the graph's
            // payload restates.
            let Some((id, SSAOp::Insert(insert))) = graph.op_for_inst(inst.id).and_then(|id| {
                let block = self.get_block(graph.block_addr_of(inst.id)?)?;
                Some((id, block.ops().get(block.position(id)?)?))
            }) else {
                continue;
            };
            r2il::refusal_evidence!(
                "demanded-bytes",
                "{} reads no byte of its base {} outside the inserted lane",
                self.var(insert.dst),
                self.var(insert.src)
            );
            let mut released = insert.clone();
            released.src = minting.constant(0, self.var(insert.src).size);
            plan.replace(id, SSAOp::Insert(released));
        }
        plan.adopt(minting.finish());
        plan
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, SpaceId, Varnode};

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode::new(SpaceId::Register, offset, size)
    }

    fn register(offset: u64, size: u32) -> CanonicalStorageId {
        CanonicalStorageId {
            space: crate::CanonicalStorageSpace::Register,
            offset,
            size,
        }
    }

    fn x86_64_arch() -> crate::Arch {
        crate::Arch::new(x86_64_arch_spec())
    }

    fn x86_64_arch_spec() -> ArchSpec {
        let mut arch = ArchSpec::new("x86-64");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("RAX", 0, 8));
        arch.add_register(RegisterDef::new("EAX", 0, 4));
        arch.add_register(RegisterDef::new("RCX", 0x8, 8));
        arch.add_register(RegisterDef::new("RDX", 0x10, 8));
        arch.add_register(RegisterDef::new("DL", 0x10, 1));
        arch.add_register(RegisterDef::new("RIP", 0x288, 8));
        arch
    }

    /// `rcx = rdx; dl = 1; eax = zext(dl)`, then `rest`. (The copy is there
    /// so the function touches all of RDX, which makes `dl` a lane of it.)
    /// Answers whether the INSERT that put `dl` into RDX was released from
    /// its base.
    fn released(exit: R2ILOp) -> bool {
        released_before(vec![exit], None)
    }

    fn released_before(rest: Vec<R2ILOp>, next: Option<Vec<R2ILOp>>) -> bool {
        let (function, graph) = lane_write(rest, next);
        releases(&function, &graph, 0)
    }

    fn lane_write(rest: Vec<R2ILOp>, next: Option<Vec<R2ILOp>>) -> (SSAFunction, SsaGraph) {
        let mut ops = vec![
            R2ILOp::Copy {
                dst: reg(0x8, 8),
                src: reg(0x10, 8),
            },
            R2ILOp::Copy {
                dst: reg(0x10, 1),
                src: Varnode::constant(1, 1),
            },
            R2ILOp::IntZExt {
                dst: reg(0, 4),
                src: reg(0x10, 1),
            },
        ];
        ops.extend(rest);
        built(ops, next, &x86_64_arch())
    }

    fn built(
        ops: Vec<R2ILOp>,
        next: Option<Vec<R2ILOp>>,
        arch: &crate::Arch,
    ) -> (SSAFunction, SsaGraph) {
        let block = |addr, ops| R2ILBlock {
            addr,
            size: 8,
            ops,
            ..R2ILBlock::default()
        };
        let mut blocks = vec![block(0x1000, ops)];
        blocks.extend(next.map(|ops| block(0x1008, ops)));
        built_with(&blocks, arch, None)
    }

    fn built_with(
        blocks: &[R2ILBlock],
        arch: &crate::Arch,
        calls: Option<&crate::rename::CallBoundaryConfig>,
    ) -> (SSAFunction, SsaGraph) {
        let function = SSAFunction::from_blocks_raw_with_policy_and_control(
            crate::cfg::CFG::from_blocks(blocks).expect("cfg"),
            Some(arch),
            calls,
            &[],
            &crate::control::UncheckedSsaWorkControl,
        )
        .expect("ssa");
        assert!(
            function
                .named_blocks()
                .iter()
                .flat_map(|block| block.ops())
                .any(|op| matches!(op, SSAOp::Insert(_))),
            "the lane write is an INSERT into its register"
        );
        let graph = SsaGraph::from_function(&function);
        (function, graph)
    }

    /// Whether an INSERT gives up its base where a return hands back the 8 bytes at `result`.
    fn releases(function: &SSAFunction, graph: &SsaGraph, result: u64) -> bool {
        let live_out = ReturnReach::over(function, graph, &[register(result, 8)]);
        if !returns_are_named(function, &live_out) {
            return false;
        }
        let Some(held) = held_at_exits(graph, &open_exits(function, |_| false)) else {
            return false;
        };
        let demand = DemandedBytes::of_inserts(graph, &live_out, &held, None);
        !(function.release_undemanded_insert_bases(graph, &demand)).is_empty()
    }

    #[test]
    fn a_returning_function_does_not_read_the_bytes_a_lane_write_left() {
        assert!(released(R2ILOp::Return {
            target: reg(0x288, 8),
        }));
    }

    /// `movzx rax, cl; mov rsi, rdx; ret`: under the assumption that no call reads RAX both RCX and RDX
    /// are unread; with the printed return a read, RDX alone still is.
    #[test]
    fn a_printed_return_is_a_read_beside_an_assumed_unread_result() {
        let block = R2ILBlock {
            addr: 0x1000,
            size: 4,
            ops: vec![
                R2ILOp::IntZExt {
                    dst: reg(0, 8),
                    src: reg(0x8, 1),
                },
                R2ILOp::Copy {
                    dst: reg(0x30, 8),
                    src: reg(0x10, 8),
                },
                R2ILOp::Return {
                    target: reg(0x288, 8),
                },
            ],
            ..R2ILBlock::default()
        };
        let function = SSAFunction::from_blocks_raw(&[block], Some(&x86_64_arch())).expect("ssa");
        let graph = SsaGraph::from_function(&function);
        let rax = |size| crate::CanonicalStorageId {
            space: crate::CanonicalStorageSpace::Register,
            offset: 0,
            size,
        };
        let live_out = ReturnReach::over(&function, &graph, &[rax(8)]);
        let none = BTreeSet::new();
        let demand = |unread, passed| {
            let exits = ExitReads {
                result: Some(rax(8)),
                unread,
                passed,
                ..ExitReads::default()
            };
            DemandedBytes::of_returning(&graph, &live_out, exits, (&none, None))
        };
        let inputs = |index: usize| graph.inputs(graph.insts[index].id)[0];
        let ops = (graph.insts.iter())
            .enumerate()
            .filter_map(|(at, inst)| match graph.op(inst.id) {
                Some(SSAOp::IntZExt { .. } | SSAOp::Copy { .. }) => Some(inputs(at)),
                _ => None,
            })
            .collect::<Vec<_>>();
        let [returned, kept] = ops[..] else {
            panic!("two operations: {ops:?}")
        };
        let assumed = demand(true, &[]);
        assert!(!assumed.is_unread(returned) && assumed.is_unread(kept));
        assert_eq!(assumed.bytes(returned), 0, "no call reads it");
        let read = demand(false, &[]);
        assert!(!read.is_unread(returned) && read.is_unread(kept));
        assert_eq!(read.bytes(returned), 1, "a call may read it");
        // What a tail hands back is read as a returned value is: by a call, or by the text alone.
        let passed = [(kept, ByteMask::whole(4))];
        for (unread, bytes) in [(false, 0xf), (true, 0)] {
            let demand = demand(unread, &passed);
            assert_eq!((demand.bytes(kept), demand.is_unread(kept)), (bytes, false));
        }
    }

    /// A walk grown by one root after another reaches what one walk of both does.
    #[test]
    fn a_walk_grown_twice_reads_what_one_walk_of_both_reads() {
        let block = R2ILBlock {
            addr: 0x1000,
            size: 4,
            ops: vec![
                R2ILOp::IntAdd {
                    dst: reg(0, 8),
                    a: reg(0x8, 8),
                    b: reg(0x10, 8),
                },
                R2ILOp::Return {
                    target: reg(0x288, 8),
                },
            ],
            ..R2ILBlock::default()
        };
        let function = SSAFunction::from_blocks_raw(&[block], Some(&x86_64_arch())).expect("ssa");
        let graph = SsaGraph::from_function(&function);
        let add = (graph.insts.iter())
            .find(|inst| matches!(graph.op(inst.id), Some(SSAOp::IntAdd { .. })))
            .expect("the sum");
        let (sum, term) = (add.output.expect("a value"), graph.inputs(add.id)[0]);
        let root = |mask| [(sum, ByteMask::Bytes(mask), crate::edge_fold::ALL)];
        let read = |walk: &crate::bytes::Walk<'_, '_>| {
            (
                walk.bytes().get(sum).copied(),
                walk.bytes().get(term).copied(),
            )
        };
        let mut grown = crate::bytes::Walk::new(&graph, None);
        grown.grow(root(0x1));
        let low = Some(ByteMask::Bytes(0x1));
        assert_eq!(read(&grown), (low, low));
        grown.grow(root(0x8));
        let mut once = crate::bytes::Walk::new(&graph, None);
        once.grow(root(0x9));
        assert_eq!(read(&grown), read(&once));
        assert_eq!(
            read(&grown).1,
            Some(ByteMask::Bytes(0xf)),
            "a carry reads every byte below"
        );
    }

    /// A merge read again under one more in-edge, none of its bytes new, reads that edge's input too.
    #[test]
    fn a_walk_grown_by_an_in_edge_alone_reads_that_edge_s_input() {
        let arm = |addr, from| {
            let mut block = R2ILBlock::new(addr, 4);
            block.push(R2ILOp::Copy {
                dst: reg(0, 8),
                src: reg(from, 8),
            });
            block.push(R2ILOp::Branch {
                target: Varnode::constant(0x100c, 8),
            });
            block
        };
        let mut entry = R2ILBlock::new(0x1000, 4);
        entry.push(R2ILOp::CBranch {
            target: Varnode::constant(0x1008, 8),
            cond: reg(0x200, 1),
        });
        let mut merge = R2ILBlock::new(0x100c, 4);
        merge.push(R2ILOp::Return {
            target: reg(0x288, 8),
        });
        let blocks = [entry, arm(0x1004, 0x8), arm(0x1008, 0x10), merge];
        let function = SSAFunction::from_blocks_raw(&blocks, Some(&x86_64_arch())).expect("ssa");
        let graph = SsaGraph::from_function(&function);
        let phi = (graph.insts.iter())
            .find(|inst| {
                matches!(inst.payload, crate::graph::InstPayload::Phi { .. })
                    && inst.output.is_some_and(|value| graph.var(value).size == 8)
            })
            .expect("rax merges");
        let (merged, inputs) = (phi.output.expect("a value"), graph.inputs(phi.id));
        let mut folds = crate::edge_fold::EdgeFolds::new(&graph);
        let mut walk = crate::bytes::Walk::new(&graph, Some(&mut folds));
        // A root of no byte, or read under no in-edge, is no read.
        walk.grow([(merged, ByteMask::NONE, 0b01), (merged, ByteMask::All, 0)]);
        assert!(walk.bytes().get(merged).is_none());
        walk.grow([(merged, ByteMask::All, 0b01)]);
        let read = |walk: &crate::bytes::Walk<'_, '_>| {
            [inputs[0], inputs[1]].map(|input| walk.bytes().get(input).is_some())
        };
        assert_eq!(read(&walk), [true, false]);
        walk.grow([(merged, ByteMask::All, 0b11)]);
        assert_eq!(read(&walk), [true, true]);
        assert_eq!(walk.closure().under.get(merged), Some(&0b11));
    }

    /// `mov [rsi], rax; mov al, cl; mov rdx, rax; mov [rsi], rdx; ret`: what the INSERT's result
    /// reaches is measured as the whole closure measures it, and every other value is stated whole.
    #[test]
    fn a_demand_asked_at_the_inserts_is_the_whole_demand_there() {
        let copy = |dst, src| R2ILOp::Copy { dst, src };
        let store = |val| R2ILOp::Store {
            space: SpaceId::Ram,
            addr: reg(0x30, 8),
            val,
            ordering: r2il::AccessOrdering::Plain,
        };
        let block = R2ILBlock {
            addr: 0x1000,
            size: 4,
            ops: vec![
                store(reg(0, 8)),
                copy(reg(0, 1), reg(0x8, 1)),
                copy(reg(0x10, 8), reg(0, 8)),
                store(reg(0x10, 8)),
                R2ILOp::Return {
                    target: reg(0x288, 8),
                },
            ],
            ..R2ILBlock::default()
        };
        let function = SSAFunction::from_blocks_raw(&[block], Some(&x86_64_arch())).expect("ssa");
        let graph = SsaGraph::from_function(&function);
        let live_out = ReturnReach::over(&function, &graph, &[]);
        let asked = DemandedBytes::of_inserts(&graph, &live_out, &[], None);
        let every = DemandedBytes::of(&graph, &live_out, &[], None);
        let (reached, outside): (Vec<_>, Vec<_>) = (graph.values.iter().map(|value| value.id))
            .partition(|value| {
                let inst = graph.def_inst(*value).and_then(|inst| graph.op(inst));
                matches!(inst, Some(SSAOp::Insert(_)))
                    || inst.is_some_and(|op| {
                        matches!(op, SSAOp::Copy { .. }) && graph.var(*value).size == 8
                    })
            });
        assert_eq!(reached.len(), 2, "the INSERT and the copy of its result");
        for value in reached {
            assert_eq!(every.bytes(value), 0xff, "{}", graph.var(value));
            assert_eq!(asked.bytes(value), 0xff, "{}", graph.var(value));
        }
        assert!(!outside.is_empty());
        for value in outside {
            assert_eq!(asked.bytes(value), u64::MAX, "{}", graph.var(value));
        }
    }

    /// A call that ends the body names its exit only where a statement proves its "never": none,
    /// or one only a walk derived, names none (D255, D384).
    #[test]
    fn a_call_ending_on_an_unproven_never_names_no_exit() {
        let block = R2ILBlock {
            addr: 0x1000,
            size: 5,
            ops: vec![R2ILOp::Call {
                target: Varnode::new(SpaceId::Ram, 0x2000, 8),
            }],
            ..R2ILBlock::default()
        };
        let mut declared = crate::cfg::DeclaredSuccessors::entered_at(0x1000);
        declared.insert(0x1000, []);
        let cfg = crate::cfg::CFG::from_blocks_with_declared_successors(&[block], Some(&declared));
        let control = crate::control::UncheckedSsaWorkControl;
        let built = SSAFunction::from_blocks_raw_with_policy_and_control(
            cfg.expect("cfg"),
            Some(&x86_64_arch()),
            None,
            &[],
            &control,
        );
        let mut function = built.expect("ssa");
        let graph = SsaGraph::from_function(&function);
        let live_out = ReturnReach::stated(&function, &graph, &[]);
        assert!(!exits_are_named_beside(
            &function,
            &live_out,
            &BTreeSet::new()
        ));
        let closed = |never: &r2source::Never| crate::AssumedExits {
            sites: vec![crate::ExitSite {
                block: 0x1000,
                never: never.clone(),
                callee: true,
            }],
            unknown: Vec::new(),
        };
        let cited =
            r2source::Citation::runtime("runtime.gopanic").expect("the model names gopanic");
        function.record_assumed_exits(&closed(&r2source::Never::cited(cited)));
        assert!(exits_are_named_beside(
            &function,
            &live_out,
            &BTreeSet::new()
        ));
        function.record_assumed_exits(&closed(&r2source::Never::unreached()));
        assert!(!exits_are_named_beside(
            &function,
            &live_out,
            &BTreeSet::new()
        ));
    }

    /// A predicated indirect jump leaves on one arm, whatever the block it continues to does: here
    /// that block ends at a call proven never to come back.
    #[test]
    fn a_conditional_exit_names_no_exit() {
        let next = Varnode::constant(0x1004, 8);
        let exit = vec![
            R2ILOp::CBranch {
                target: next,
                cond: reg(0x10, 1),
            },
            R2ILOp::BranchInd { target: reg(0, 8) },
        ];
        let call = R2ILOp::Call {
            target: Varnode::new(SpaceId::Ram, 0x2000, 8),
        };
        let named = |ops: Vec<R2ILOp>| {
            let block = |addr, ops| R2ILBlock {
                addr,
                size: 4,
                ops,
                ..R2ILBlock::default()
            };
            let blocks = [block(0x1000, ops), block(0x1004, vec![call.clone()])];
            let mut declared = crate::cfg::DeclaredSuccessors::entered_at(0x1000);
            declared.insert(0x1000, [0x1004]);
            declared.insert(0x1004, []);
            let cfg =
                crate::cfg::CFG::from_blocks_with_declared_successors(&blocks, Some(&declared));
            let mut function = SSAFunction::from_blocks_raw_with_policy_and_control(
                cfg.expect("cfg"),
                Some(&x86_64_arch()),
                None,
                &[],
                &crate::control::UncheckedSsaWorkControl,
            )
            .expect("ssa");
            let cited = r2source::Citation::runtime("runtime.gopanic").expect("a model's row");
            function.record_assumed_exits(&crate::AssumedExits {
                sites: vec![crate::ExitSite {
                    block: 0x1004,
                    never: r2source::Never::cited(cited),
                    callee: true,
                }],
                unknown: Vec::new(),
            });
            let terminator = function
                .cfg()
                .get_block(0x1000)
                .map(|block| block.terminator.clone());
            let live_out = ReturnReach::stated(&function, &SsaGraph::from_function(&function), &[]);
            (
                terminator,
                exits_are_named_beside(&function, &live_out, &BTreeSet::new()),
            )
        };
        let exits = BlockTerminator::ConditionalExit { next: 0x1004 };
        assert_eq!(named(exit), (Some(exits), false));
        let falls = BlockTerminator::Fallthrough { next: 0x1004 };
        assert_eq!(named(vec![R2ILOp::Nop]), (Some(falls), true));
    }

    /// A return register the body never writes has no stated value, so no base is released.
    #[test]
    fn a_return_whose_value_is_not_named_releases_nothing() {
        let returns = R2ILOp::Return {
            target: reg(0x288, 8),
        };
        let (function, graph) = lane_write(vec![returns], None);
        assert!(releases(&function, &graph, 0));
        assert!(!releases(&function, &graph, 0x40));
    }

    /// The prepare stage's own step plans the release its demand allows.
    #[test]
    fn the_prepare_stage_releases_a_base_nothing_reads() {
        let returns = R2ILOp::Return {
            target: reg(0x288, 8),
        };
        let (function, graph) = lane_write(vec![returns], None);
        let interface = crate::SourceFunctionInterface::new_exact(
            b"lane-write".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [],
            crate::SourceFunctionReturn::Register {
                storage: register(0, 8),
            },
            [],
        )
        .expect("an exact interface");
        let context = crate::SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&x86_64_arch()),
            Some(interface),
            r2source::SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(!crate::function::release_undemanded_bytes(&function, &context, &graph).is_empty());
    }

    /// A lane written inside a wider register belongs to that register's extent.
    #[test]
    fn a_register_extent_covers_every_lane_of_it() {
        let copy = |dst: Varnode, src: Varnode| R2ILOp::Copy { dst, src };
        let (_, graph) = lane_write(
            vec![
                copy(reg(0x100, 16), reg(0x200, 16)),
                copy(reg(0x104, 4), reg(0x204, 4)),
                R2ILOp::Return {
                    target: reg(0x288, 8),
                },
            ],
            None,
        );
        let extents = register_extents(&graph);
        for offset in [0x100, 0x200] {
            let over = (extents.iter()).filter(|extent| extent.overlaps(register(offset + 4, 4)));
            assert_eq!(over.collect::<Vec<_>>(), [&register(offset, 16)]);
        }
    }

    /// The target of a jump out of the body may take RDX as an argument, and
    /// what it reads there is no use in this graph.
    #[test]
    fn a_jump_out_of_the_function_releases_nothing() {
        assert!(!released(R2ILOp::Branch {
            target: Varnode::new(SpaceId::Ram, 0x2000, 8),
        }));
    }

    fn overwrite() -> R2ILOp {
        R2ILOp::Copy {
            dst: reg(0x10, 8),
            src: reg(0x8, 8),
        }
    }

    /// The target of a jump finds only what each register holds there (D998).
    #[test]
    fn a_register_overwritten_before_a_jump_out_releases_its_lane_write() {
        let jump = R2ILOp::Branch {
            target: Varnode::new(SpaceId::Ram, 0x2000, 8),
        };
        assert!(released_before(vec![overwrite(), jump.clone()], None));
        assert!(released_before(
            vec![],
            Some(vec![overwrite(), jump.clone()])
        ));
        assert!(!released_before(vec![], Some(vec![jump])));
    }

    /// A conditional exit finds the lane write its other path overwrites.
    #[test]
    fn a_register_overwritten_on_one_path_only_keeps_its_lane_write() {
        let leave = R2ILOp::CBranch {
            target: Varnode::new(SpaceId::Ram, 0x2000, 8),
            cond: reg(0x8, 1),
        };
        let back = R2ILOp::Return {
            target: reg(0x288, 8),
        };
        assert!(!released_before(vec![leave], Some(vec![overwrite(), back])));
    }

    /// A register's value whose place is not stated may be what the jump's target reads.
    #[test]
    fn a_value_without_a_place_releases_nothing_at_a_jump_out() {
        let jump = R2ILOp::Branch {
            target: Varnode::new(SpaceId::Ram, 0x2000, 8),
        };
        let (function, mut graph) = lane_write(vec![overwrite(), jump], None);
        assert!(releases(&function, &graph, 0));
        let insert = insert_value(&graph);
        graph.values[insert.0 as usize].canonical_storage = None;
        assert!(held_at_exits(&graph, &[0x1000]).is_none());
        assert!(!releases(&function, &graph, 0));
    }

    /// A temporary is in no register, so the jump's target cannot read it.
    #[test]
    fn a_temporary_is_no_value_a_jump_out_hands_on() {
        let temporary = R2ILOp::IntZExt {
            dst: Varnode::new(SpaceId::Unique, 0x100, 4),
            src: reg(0x10, 1),
        };
        let jump = R2ILOp::Branch {
            target: Varnode::new(SpaceId::Ram, 0x2000, 8),
        };
        assert!(released_before(vec![temporary, overwrite(), jump], None));
    }

    /// `v<n>.d[lane] = x1`, then `rest`, in AArch64's register file; V0 takes an argument and a
    /// callee keeps the low half of V8, and the jump's target reads either.
    fn released_vector(n: u64, lane: u64, rest: Vec<R2ILOp>) -> bool {
        let mut arch = ArchSpec::new("aarch64");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("x0", 0x4000, 8));
        arch.add_register(RegisterDef::new("x1", 0x4008, 8));
        arch.add_register(RegisterDef::new("x30", 0x40f0, 8));
        for (q, d, n) in [("q0", "d0", 0), ("q1", "d1", 1), ("q8", "d8", 8)] {
            arch.add_register(RegisterDef::new(q, 0x5000 + 32 * n, 16));
            arch.add_register(RegisterDef::new(d, 0x5000 + 32 * n, 8));
        }
        let at = 0x5000 + 32 * n;
        let mut ops = vec![
            R2ILOp::Copy {
                dst: reg(0x5020, 16),
                src: reg(at, 16),
            },
            R2ILOp::Copy {
                dst: reg(at + 8 * lane, 8),
                src: reg(0x4008, 8),
            },
        ];
        ops.extend(rest);
        let (function, graph) = built(ops, None, &crate::Arch::new(arch));
        releases(&function, &graph, 0x4000)
    }

    #[test]
    fn a_vector_lane_write_keeps_its_base_at_a_tail_jump() {
        let jump = R2ILOp::Branch {
            target: Varnode::new(SpaceId::Ram, 0x2000, 8),
        };
        for (n, lane) in [(0, 0), (0, 1), (8, 0), (8, 1)] {
            let whole = |size| R2ILOp::Copy {
                dst: reg(0x5000 + 32 * n, size),
                src: reg(0x5020, size),
            };
            assert!(!released_vector(n, lane, vec![jump.clone()]));
            assert!(released_vector(n, lane, vec![whole(16), jump.clone()]));
            // With both halves written nothing of the old register is left.
            assert!(released_vector(n, 1, vec![whole(8), jump.clone()]));
        }
    }

    fn jump_out() -> R2ILOp {
        R2ILOp::Branch {
            target: Varnode::new(SpaceId::Ram, 0x2000, 8),
        }
    }

    fn insert_value(graph: &SsaGraph) -> ValueId {
        (graph.insts.iter())
            .find(|inst| matches!(&inst.payload, InstPayload::Op(SSAOp::Insert(_))))
            .and_then(|inst| inst.output)
            .expect("the lane write's value")
    }

    /// A write of some of a register's bytes leaves the others for the jump's target.
    #[test]
    fn a_partial_overwrite_before_a_jump_out_keeps_the_lane_write() {
        let other = R2ILOp::Copy {
            dst: reg(0x11, 1),
            src: reg(0x8, 1),
        };
        assert!(!released_before(vec![other, jump_out()], None));
        // The same where the later write is a value of its own, narrower than the register.
        let (function, mut graph) = lane_write(vec![overwrite(), jump_out()], None);
        assert!(releases(&function, &graph, 0));
        let value = (graph.values.iter_mut())
            .filter(|value| {
                let at = value.canonical_storage;
                at.is_some_and(|at| (at.offset, at.size) == (0x10, 8))
            })
            .max_by_key(|value| value.id)
            .expect("the overwrite's value");
        value.canonical_storage = Some(crate::CanonicalStorageId::from_varnode(&reg(0x10, 1)));
        assert!(!releases(&function, &graph, 0));
    }

    /// A loop whose header may jump out, whose body writes a lane of RDX, and whose other exit
    /// overwrites RDX first. A convention prunes the header's merge of RDX, which nothing reads.
    fn lane_write_in_a_loop(
        calls: Option<&crate::rename::CallBoundaryConfig>,
    ) -> (SSAFunction, SsaGraph) {
        let branch = |target| R2ILOp::CBranch {
            target: Varnode::new(SpaceId::Ram, target, 8),
            cond: reg(0x8, 1),
        };
        let lane = R2ILOp::Copy {
            dst: reg(0x10, 1),
            src: Varnode::constant(1, 1),
        };
        let start = R2ILOp::Copy {
            dst: reg(0, 8),
            src: reg(0x8, 8),
        };
        let blocks = [
            (0x1000, vec![start]),
            (0x1008, vec![branch(0x2000)]),
            (0x1010, vec![overwrite(), lane]),
            (0x1018, vec![branch(0x1008)]),
            (0x1020, vec![overwrite(), jump_out()]),
        ]
        .map(|(addr, ops)| R2ILBlock {
            addr,
            size: 8,
            ops,
            ..R2ILBlock::default()
        });
        built_with(&blocks, &x86_64_arch(), calls)
    }

    /// The latch is first walked for the exit that overwrites RDX, then again for the header's.
    #[test]
    fn a_lane_write_in_a_loop_keeps_its_base_for_the_exit_round_the_back_edge() {
        let calls = crate::rename::CallBoundaryConfig::default();
        let (function, graph) = lane_write_in_a_loop(Some(&calls));
        let held = held_at_exits(&graph, &[0x1008, 0x1020]).expect("every value has a place");
        let insert = insert_value(&graph);
        assert!(held.iter().any(|(value, _)| *value == insert));
        assert!(!releases(&function, &graph, 0));
    }

    /// Where the header merges RDX, the exit holds the merge, which reads the lane write.
    #[test]
    fn a_lane_write_in_a_loop_keeps_its_base_through_the_merge_an_exit_holds() {
        let (function, graph) = lane_write_in_a_loop(None);
        let held = held_at_exits(&graph, &[0x1008, 0x1020]).expect("every value has a place");
        let insert = insert_value(&graph);
        let merge = (graph.insts.iter())
            .filter(|inst| matches!(inst.payload, InstPayload::Phi { .. }))
            .filter_map(|inst| inst.output)
            .find(|value| {
                let at = graph
                    .value(*value)
                    .and_then(|value| value.canonical_storage);
                at.is_some_and(|at| at.offset == 0x10)
            })
            .expect("the header's merge of RDX");
        assert!(held.iter().any(|(value, _)| *value == merge));
        assert!(held.iter().all(|(value, _)| *value != insert));
        assert!(!releases(&function, &graph, 0));
    }

    /// A register a call leaves changed holds the call's value at the jump, not the lane write.
    #[test]
    fn a_register_a_call_writes_before_a_jump_out_releases_its_lane_write() {
        let released = |clobbered| {
            let call = R2ILOp::Call {
                target: Varnode::new(SpaceId::Ram, 0x3000, 8),
            };
            let block = R2ILBlock {
                addr: 0x1000,
                size: 8,
                ops: vec![
                    R2ILOp::Copy {
                        dst: reg(0x8, 8),
                        src: reg(0x10, 8),
                    },
                    R2ILOp::Copy {
                        dst: reg(0x10, 1),
                        src: Varnode::constant(1, 1),
                    },
                    call,
                    jump_out(),
                ],
                ..R2ILBlock::default()
            };
            let calls = crate::rename::CallBoundaryConfig {
                clobbered,
                ..Default::default()
            };
            let (function, graph) = built_with(&[block], &x86_64_arch(), Some(&calls));
            releases(&function, &graph, 0)
        };
        let rdx = crate::CanonicalStorageId::from_varnode(&reg(0x10, 8));
        assert!(released(vec![rdx]));
        assert!(!released(Vec::new()));
    }
}
