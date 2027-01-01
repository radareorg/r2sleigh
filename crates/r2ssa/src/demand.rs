//! Which bytes of each value the function's meaning reads (doc/adr-byte-relation.md),
//! and the one rewrite it licenses: an INSERT read only in its lane does not read its base.

use std::collections::BTreeSet;

use crate::SSAFunction;
use crate::bytes::ByteMask;
use crate::cfg::BlockTerminator;
use crate::function::EditPlan;
use crate::graph::{GraphInst, InstPayload, SsaGraph, UseSite, ValueId};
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
/// does not come back, whose arguments its `CallUse`s read.
///
/// A conditional exit, an indirect branch, a jump out of the body, or a block
/// the walk could not end hands the registers to code whose reads are not in
/// the graph, so none of their bytes may be called free.
pub(crate) fn exits_are_named(function: &SSAFunction, live_out: &ReturnReach) -> bool {
    exits_are_named_beside(function, live_out, &BTreeSet::new())
}

/// The same, where a block in `tails` leaves by a tail transfer whose reads are named.
pub(crate) fn exits_are_named_beside(
    function: &SSAFunction,
    live_out: &ReturnReach,
    tails: &BTreeSet<u64>,
) -> bool {
    // Every unnamed exit is reported, so the evidence lists each cause (O(blocks)).
    let mut named = true;
    for block in live_out.unresolved_blocks() {
        r2il::refusal_evidence!(
            "exits-unnamed",
            "{:#x}: return {block:#x} is unresolved",
            function.entry
        );
        named = false;
    }
    let cfg = function.cfg();
    cfg.blocks().fold(named, |all, block| {
        let successors = block.successors();
        let leaves =
            successors.is_empty() || successors.iter().any(|next| cfg.get_block(*next).is_none());
        if tails.contains(&block.addr) {
            return all;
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
        all && named
    })
}

/// The bytes of each value something reads: the one byte closure
/// (`crate::bytes::closure`) from the return values and every input of an
/// operation with an effect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DemandedBytes {
    /// Per value, bit `b` for byte `b`; `u64::MAX` for every byte however wide.
    bytes: Vec<u64>,
}

impl DemandedBytes {
    pub(crate) fn of(
        graph: &SsaGraph,
        live_out: &ReturnReach,
        context: Option<&crate::SourceMachineContext>,
    ) -> Self {
        Self::of_returning(graph, live_out, (None, &[]), (&BTreeSet::new(), context))
    }

    /// The same, where a return reads its interface's `result` bytes, a tail exit the `tails` bytes,
    /// no `ignored` read counts, and a call an argument at its callee's held lane (D366).
    pub(crate) fn of_returning(
        graph: &SsaGraph,
        live_out: &ReturnReach,
        (result, tails): (Option<CanonicalStorageId>, &[(ValueId, ByteMask)]),
        (ignored, context): (&BTreeSet<UseSite>, Option<&crate::SourceMachineContext>),
    ) -> Self {
        let returned = live_out.iter().map(|value| {
            let storage = graph.value(value).and_then(|value| value.canonical_storage);
            let mask = match (storage, result) {
                (Some(storage), Some(result)) if storage.location() == result.location() => {
                    ByteMask::whole(result.size.min(storage.size))
                }
                _ => ByteMask::All,
            };
            (value, mask)
        });
        let effects = graph
            .insts
            .iter()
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
        let roots = returned.chain(tails.iter().copied()).chain(effects);
        let closure = crate::bytes::closure_of(graph, roots).bytes;
        let mut bytes = vec![0; graph.values.len()];
        for (value, mask) in closure.iter() {
            if let Some(slot) = bytes.get_mut(value.0 as usize) {
                *slot = match mask {
                    ByteMask::Bytes(bytes) => *bytes,
                    ByteMask::All => u64::MAX,
                };
            }
        }
        Self { bytes }
    }

    /// The bytes of `value` something reads, bit `b` for byte `b`.
    pub fn bytes(&self, value: ValueId) -> u64 {
        self.bytes.get(value.0 as usize).copied().unwrap_or(0)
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
        for inst in &graph.insts {
            let InstPayload::Op(SSAOp::Insert(insert)) = &inst.payload else {
                continue;
            };
            let base = graph.var(insert.src);
            if base.constant_bits().is_some() {
                continue;
            }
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

    /// `rcx = rdx; dl = 1; eax = zext(dl)`, then `exit`. (The copy is there
    /// so the function touches all of RDX, which makes `dl` a lane of it.)
    /// Answers whether the INSERT that put `dl` into RDX was released from
    /// its base.
    fn released(exit: R2ILOp) -> bool {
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
                R2ILOp::IntZExt {
                    dst: reg(0, 4),
                    src: reg(0x10, 1),
                },
                exit,
            ],
            ..R2ILBlock::default()
        };
        let function = SSAFunction::from_blocks_raw(&[block], Some(&x86_64_arch())).expect("ssa");
        assert!(
            function
                .named_blocks()
                .iter()
                .flat_map(|block| block.ops())
                .any(|op| matches!(op, SSAOp::Insert(_))),
            "the byte write is an INSERT into RDX"
        );
        let graph = SsaGraph::from_function(&function);
        let rax = crate::CanonicalStorageId {
            space: crate::CanonicalStorageSpace::Register,
            offset: 0,
            size: 8,
        };
        let live_out = ReturnReach::over(&function, &graph, &[rax]);
        if !exits_are_named(&function, &live_out) {
            return false;
        }
        let demand = DemandedBytes::of(&graph, &live_out, None);
        !function
            .release_undemanded_insert_bases(&graph, &demand)
            .is_empty()
    }

    #[test]
    fn a_returning_function_does_not_read_the_bytes_a_lane_write_left() {
        assert!(released(R2ILOp::Return {
            target: reg(0x288, 8),
        }));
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
        assert!(!exits_are_named(&function, &live_out));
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
        assert!(exits_are_named(&function, &live_out));
        function.record_assumed_exits(&closed(&r2source::Never::unreached()));
        assert!(!exits_are_named(&function, &live_out));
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
            (terminator, exits_are_named(&function, &live_out))
        };
        let exits = BlockTerminator::ConditionalExit { next: 0x1004 };
        assert_eq!(named(exit), (Some(exits), false));
        let falls = BlockTerminator::Fallthrough { next: 0x1004 };
        assert_eq!(named(vec![R2ILOp::Nop]), (Some(falls), true));
    }

    /// The target of a jump out of the body may take RDX as an argument, and
    /// what it reads there is no use in this graph.
    #[test]
    fn a_jump_out_of_the_function_releases_nothing() {
        assert!(!released(R2ILOp::Branch {
            target: Varnode::new(SpaceId::Ram, 0x2000, 8),
        }));
    }
}
