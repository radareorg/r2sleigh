//! What one operation does to memory, registers and control, decoded from it alone (ROADMAP
//! OPSEM): the one exhaustive classification every consumer derives from, so a new op fails here.

use r2il::{AtomicFetchOp, MemoryOrdering, SpaceId};
use r2source::{Basis, Known};

use super::{AtomicOp, AtomicUpdateOp, BlockTransferOp, OpTransfer, SSAOp};

/// One operation's effects. Purity and observability are derived from these, never stored.
#[derive(Debug, Clone)]
pub struct OpSemantics<'a, V> {
    /// What it does to memory; an effect the op cannot place is `Unknown`, never `None`.
    pub(crate) memory: Known<MemoryEffect<'a, V>, UnplacedEffect<'a, V>>,
    pub registers: RegisterEffect,
    pub control: ControlEffect<'a, V>,
    /// Whether computing its value may fault, as a division by zero does.
    pub faults: Faults,
}

/// Whether an operation's computation may fault on its operands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Faults {
    Never,
    OnZeroDivisor,
}

/// A memory effect the operation itself states.
#[derive(Debug)]
pub(crate) enum MemoryEffect<'a, V> {
    None,
    /// One cell at one address, the width of [`CellAccess::width`].
    Cell(CellAccess<'a, V>),
    /// A repeated string operation: its extent is data dependent.
    Block(&'a BlockTransferOp<V>),
    /// An ordering of other accesses, with no address of its own.
    Order(OrderEffect),
}

/// Why an operation's memory effect has no place: it is someone else's to state.
#[derive(Debug)]
pub(crate) enum UnplacedEffect<'a, V> {
    /// A call: the callee's summary states it.
    Callee,
    /// A user operation (CALLOTHER), which may use memory through any of `inputs`.
    UserOperation { inputs: &'a [V] },
    /// A P-code `NEW`: an allocation the op does not describe.
    Allocation,
    /// An instruction the lifter has no semantics for.
    Unimplemented,
}

/// One access of one cell: what it reads, what it writes, under which discipline.
#[derive(Debug)]
pub(crate) struct CellAccess<'a, V> {
    pub space: SpaceId,
    pub addr: &'a V,
    /// The operand whose width is the cell's.
    pub width: &'a V,
    pub read: CellValue<'a, V>,
    pub write: CellValue<'a, V>,
    pub discipline: Discipline<'a, V>,
}

/// What an access does with the cell's value in one direction.
#[derive(Debug)]
pub(crate) enum CellValue<'a, V> {
    /// It does not read (or write) the cell.
    No,
    /// This operand is the value read into, or written from.
    Exactly(&'a V),
    /// The value written is computed from this operand and the cell: a fetch-op or a compare-exchange.
    From(&'a V),
}

/// How the access is ordered or conditioned beyond a plain load or store.
#[derive(Debug)]
pub(crate) enum Discipline<'a, V> {
    Plain,
    /// A load-linked: it opens the exclusive monitor.
    Linked(MemoryOrdering),
    /// A store-conditional: it may not write, and its output says whether it did.
    Conditional {
        ordering: MemoryOrdering,
    },
    Guarded {
        guard: &'a V,
        ordering: MemoryOrdering,
    },
    /// One indivisible read-modify-write.
    Atomic(&'a AtomicOp<V>),
}

/// An effect on the order of memory accesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OrderEffect {
    Fence(MemoryOrdering),
    ClearExclusive,
    /// The instruction's accesses are one indivisible access with no typed statement.
    Indivisible,
}

/// Which registers an operation reads and writes beyond what its operands name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterEffect {
    pub reads: RegisterReads,
    pub(crate) writes: RegisterWrites,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterReads {
    /// Exactly its operands.
    Operands,
    /// The one operand of the edge control came in on: a phi.
    Merge,
    /// A call boundary's read of a carrier, which keeps the carrier's producer live.
    Boundary,
    /// Registers no operand names: `syscall` reads RAX, `cpuid` EAX (`r2il::R2ILOp::reads_unstated`).
    Unstated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegisterWrites {
    /// Its named output, if any, computed from its operands and the memory it reads.
    Output,
    /// Its output is what the call before it left in a carrier, unknowable here.
    CallResult,
    /// Its output is the value the call boundary put back in a carrier.
    Restored,
    /// A user operation's named output. Whether it writes others is the language profile's to
    /// state (formal-evidence O3, open); every consumer today reads only the output.
    UserOutput,
    /// Registers no operand names.
    Unstated,
}

/// Where an operation sends control.
#[derive(Debug)]
pub enum ControlEffect<'a, V> {
    Falls,
    Transfer(OpTransfer<'a, V>),
    Switch { selector: &'a V },
    Return { target: &'a V },
    Trap,
}

macro_rules! copy_by_reference {
    ($($ty:ident),*) => {$(
        impl<V> Clone for $ty<'_, V> {
            fn clone(&self) -> Self {
                *self
            }
        }
        impl<V> Copy for $ty<'_, V> {}
    )*};
}

copy_by_reference!(
    MemoryEffect,
    UnplacedEffect,
    CellAccess,
    CellValue,
    Discipline,
    ControlEffect
);

const OPERANDS: RegisterEffect = RegisterEffect {
    reads: RegisterReads::Operands,
    writes: RegisterWrites::Output,
};

impl<'a, V> CellValue<'a, V> {
    pub(crate) const fn happens(&self) -> bool {
        !matches!(self, Self::No)
    }

    /// The operand the value is, or is computed from.
    pub(crate) const fn operand(&self) -> Option<&'a V> {
        match self {
            Self::No => None,
            Self::Exactly(value) | Self::From(value) => Some(value),
        }
    }

    /// The operand that is exactly the value.
    pub(crate) const fn exactly(&self) -> Option<&'a V> {
        match self {
            Self::Exactly(value) => Some(value),
            Self::No | Self::From(_) => None,
        }
    }
}

impl<'a, V> CellAccess<'a, V> {
    /// A load: it reads the cell into `dst`, as wide as `dst`, and writes nothing.
    const fn load(space: SpaceId, addr: &'a V, dst: &'a V, discipline: Discipline<'a, V>) -> Self {
        let (read, write) = (CellValue::Exactly(dst), CellValue::No);
        Self {
            space,
            addr,
            width: dst,
            read,
            write,
            discipline,
        }
    }

    /// A store: it writes `val`, as wide as `val`, and reads nothing.
    const fn store(space: SpaceId, addr: &'a V, val: &'a V, discipline: Discipline<'a, V>) -> Self {
        let (read, write) = (CellValue::No, CellValue::Exactly(val));
        Self {
            space,
            addr,
            width: val,
            read,
            write,
            discipline,
        }
    }
}

impl<'a, V> Discipline<'a, V> {
    const fn conditional(ordering: MemoryOrdering) -> Self {
        Self::Conditional { ordering }
    }
}

impl<V> AtomicOp<V> {
    /// Its cell: it reads into `dst`, and only a swap writes a value it names; a fetch-op or a
    /// compare-exchange computes it from the cell.
    fn cell(&self) -> CellAccess<'_, V> {
        let write = match &self.update {
            AtomicUpdateOp::Fetch {
                op: AtomicFetchOp::Swap,
                operand,
            } => CellValue::Exactly(operand),
            AtomicUpdateOp::Fetch { .. } | AtomicUpdateOp::CompareExchange { .. } => {
                CellValue::From(self.stored())
            }
        };
        CellAccess {
            write,
            discipline: Discipline::Atomic(self),
            ..CellAccess::load(self.space, &self.addr, &self.dst, Discipline::Plain)
        }
    }
}

impl<V> CellAccess<'_, V> {
    /// Whether the cell's old content reaches past the access: it is read, or a conditional
    /// write may leave it, as memory SSA's may-definition of it does.
    pub(crate) const fn uses_old(&self) -> bool {
        self.read.happens() || matches!(self.discipline, Discipline::Conditional { .. })
    }

    pub(crate) const fn is_plain(&self) -> bool {
        matches!(self.discipline, Discipline::Plain)
    }
}

impl<'a, V> MemoryEffect<'a, V> {
    /// Each address the effect reads or writes through, with its space.
    pub(crate) fn addresses(&self) -> impl Iterator<Item = (&'a V, SpaceId)> {
        let (first, second) = match *self {
            Self::Cell(cell) => (Some((cell.addr, cell.space)), None),
            Self::Block(block) => (
                Some((&block.destination, block.space)),
                (block.kind.source_is_address()).then_some((&block.source, block.space)),
            ),
            Self::None | Self::Order(_) => (None, None),
        };
        first.into_iter().chain(second)
    }

    pub(crate) fn cell(&self) -> Option<CellAccess<'a, V>> {
        match *self {
            Self::Cell(cell) => Some(cell),
            Self::None | Self::Block(_) | Self::Order(_) => None,
        }
    }
}

impl<'a, V> OpSemantics<'a, V> {
    /// The memory effect the op states, or `None` where it cannot place one.
    pub(crate) fn stated_memory(&self) -> Option<&MemoryEffect<'a, V>> {
        match &self.memory {
            Known::Held(fact) => Some(&fact.value),
            Known::Unknown(_) => None,
        }
    }

    /// Whether it may write memory no operand names: a user operation or an unknown instruction.
    pub(crate) const fn writes_unstated(&self) -> bool {
        match self.memory {
            Known::Unknown(UnplacedEffect::UserOperation { .. } | UnplacedEffect::Unimplemented) => {
                true
            }
            Known::Unknown(UnplacedEffect::Callee | UnplacedEffect::Allocation) | Known::Held(_) => {
                false
            }
        }
    }

    /// Whether it has an effect no one describes, neither a callee's summary nor a user operation's
    /// named output: an allocation, an unknown instruction, or unnamed registers (`cpuid`).
    pub(crate) fn is_undescribed(&self) -> bool {
        match self.memory {
            Known::Unknown(UnplacedEffect::Allocation | UnplacedEffect::Unimplemented) => true,
            Known::Unknown(UnplacedEffect::Callee | UnplacedEffect::UserOperation { .. }) => false,
            Known::Held(_) => {
                self.registers.reads == RegisterReads::Unstated
                    || self.registers.writes == RegisterWrites::Unstated
            }
        }
    }

    /// Whether memory it cannot place may take or give back its own operands. A callee's are its
    /// arguments, which its call boundary states; an allocation's operand is a size.
    pub(crate) fn unplaced_over_operands(&self) -> bool {
        match self.memory {
            Known::Unknown(
                UnplacedEffect::UserOperation { .. } | UnplacedEffect::Unimplemented,
            ) => true,
            Known::Unknown(UnplacedEffect::Callee | UnplacedEffect::Allocation)
            | Known::Held(_) => false,
        }
    }

    /// Whether memory holds after it what it held before: no write, no ordering, nothing unplaced.
    pub(crate) fn keeps_memory(&self) -> bool {
        match self.stated_memory() {
            Some(MemoryEffect::None) => true,
            Some(MemoryEffect::Cell(cell)) => cell.is_plain() && !cell.write.happens(),
            Some(MemoryEffect::Block(_) | MemoryEffect::Order(_)) | None => false,
        }
    }

    /// Whether it reads memory into a register or reads a block's extent.
    pub fn reads_memory(&self) -> bool {
        match self.stated_memory() {
            Some(MemoryEffect::Cell(cell)) => cell.read.happens(),
            Some(MemoryEffect::Block(block)) => block.kind.reads_memory(),
            Some(MemoryEffect::None | MemoryEffect::Order(_)) | None => false,
        }
    }

    /// Whether it states a write of memory.
    pub fn writes_memory(&self) -> bool {
        match self.stated_memory() {
            Some(MemoryEffect::Cell(cell)) => cell.write.happens(),
            Some(MemoryEffect::Block(block)) => block.kind.writes_memory(),
            Some(MemoryEffect::None | MemoryEffect::Order(_)) | None => false,
        }
    }

    /// Whether its only effect is its output, computed from its operands alone.
    pub(crate) fn is_pure(&self) -> bool {
        self.output_is_effect()
            && self.registers == OPERANDS
            && matches!(self.stated_memory(), Some(MemoryEffect::None))
    }

    /// Whether its only effect is its output: pure, a phi, a restored carrier or a plain load.
    pub fn output_is_effect(&self) -> bool {
        let reads = matches!(
            self.registers.reads,
            RegisterReads::Operands | RegisterReads::Merge
        );
        let writes = matches!(
            self.registers.writes,
            RegisterWrites::Output | RegisterWrites::Restored
        );
        self.keeps_memory() && reads && writes && matches!(self.control, ControlEffect::Falls)
    }

    /// Whether removing it can change observable behaviour; a plain load counts only when
    /// `preserve_memory_reads`, since a consumer may prove it reads compiler-owned plumbing.
    pub fn is_observable(&self, preserve_memory_reads: bool) -> bool {
        let memory = match self.stated_memory() {
            Some(MemoryEffect::None) => false,
            Some(MemoryEffect::Cell(cell)) => {
                cell.write.happens() || !cell.is_plain() || preserve_memory_reads
            }
            Some(MemoryEffect::Block(_) | MemoryEffect::Order(_)) | None => true,
        };
        // A call boundary's read is the only statement keeping an argument's producer live.
        let registers = matches!(
            self.registers.reads,
            RegisterReads::Boundary | RegisterReads::Unstated
        ) || self.registers.writes == RegisterWrites::Unstated;
        memory || registers || !matches!(self.control, ControlEffect::Falls)
    }
}

impl<V> SSAOp<V> {
    /// What this operation does, from its variant alone. `O(1)`.
    pub fn semantics(&self) -> OpSemantics<'_, V> {
        OpSemantics {
            memory: self.memory_effect(),
            registers: self.register_effect(),
            control: self.control_effect(),
            faults: match self {
                dividing_operation!() => Faults::OnZeroDivisor,
                Self::Phi { .. }
                | call_boundary_operation!()
                | value_operation!()
                | memory_operation!()
                | control_operation!()
                | state_operation!() => Faults::Never,
            },
        }
    }

    /// The memory column: one cell, a block, an ordering, none, or why no place is stated.
    fn memory_effect(&self) -> Known<MemoryEffect<'_, V>, UnplacedEffect<'_, V>> {
        let stated = |effect| Known::stated(effect, Basis::Decoded);
        let cell = |access| stated(MemoryEffect::Cell(access));
        let (load, store) = (CellAccess::load, CellAccess::store);
        let guarded = |guard, ordering: &MemoryOrdering| Discipline::Guarded {
            guard,
            ordering: *ordering,
        };
        match self {
            Self::Load { dst, space, addr } => cell(load(*space, addr, dst, Discipline::Plain)),
            Self::Store { space, addr, val } => cell(store(*space, addr, val, Discipline::Plain)),
            Self::LoadLinked {
                dst,
                space,
                addr,
                ordering,
            } => cell(load(*space, addr, dst, Discipline::Linked(*ordering))),
            Self::StoreConditional {
                space,
                addr,
                val,
                ordering,
                ..
            } => cell(store(*space, addr, val, Discipline::conditional(*ordering))),
            Self::LoadGuarded {
                dst,
                space,
                addr,
                guard,
                ordering,
            } => cell(load(*space, addr, dst, guarded(guard, ordering))),
            Self::StoreGuarded {
                space,
                addr,
                val,
                guard,
                ordering,
            } => cell(store(*space, addr, val, guarded(guard, ordering))),
            Self::Atomic(access) => cell(access.cell()),
            Self::BlockTransfer(block) => stated(MemoryEffect::Block(block)),
            Self::Fence { ordering } => stated(MemoryEffect::Order(OrderEffect::Fence(*ordering))),
            Self::ClearExclusive => stated(MemoryEffect::Order(OrderEffect::ClearExclusive)),
            Self::IndivisibleAccess => stated(MemoryEffect::Order(OrderEffect::Indivisible)),
            Self::Call { .. } | Self::CallInd { .. } => Known::Unknown(UnplacedEffect::Callee),
            Self::CallOther { inputs, .. } => {
                Known::Unknown(UnplacedEffect::UserOperation { inputs })
            }
            Self::Unimplemented => Known::Unknown(UnplacedEffect::Unimplemented),
            Self::New { .. } => Known::Unknown(UnplacedEffect::Allocation),
            branch_operation!()
            | call_boundary_operation!()
            | Self::Phi { .. }
            | Self::CpuId { .. }
            | Self::Nop
            | value_operation!()
            | dividing_operation!() => stated(MemoryEffect::None),
        }
    }

    /// The register column: what it reads and writes beyond, or instead of, its named operands.
    fn register_effect(&self) -> RegisterEffect {
        let (reads, writes) = match self {
            Self::CallDefine { .. } => (RegisterReads::Operands, RegisterWrites::CallResult),
            Self::CallRestore { .. } => (RegisterReads::Operands, RegisterWrites::Restored),
            Self::Phi { .. } => (RegisterReads::Merge, RegisterWrites::Output),
            Self::CallUse { .. } => (RegisterReads::Boundary, RegisterWrites::Output),
            // With no output, what it writes no operand names: `syscall` writes RAX.
            Self::CallOther { output: None, .. } => {
                (RegisterReads::Unstated, RegisterWrites::Unstated)
            }
            Self::CallOther {
                output: Some(_), ..
            } => (RegisterReads::Unstated, RegisterWrites::UserOutput),
            Self::Unimplemented => (RegisterReads::Unstated, RegisterWrites::Unstated),
            // `cpuid` writes its output alone (`r2il::R2ILOp::writes_unstated`).
            Self::CpuId { .. } => (RegisterReads::Unstated, RegisterWrites::Output),
            Self::New { .. }
            | Self::Nop
            | value_operation!()
            | dividing_operation!()
            | memory_operation!()
            | control_operation!() => return OPERANDS,
        };
        RegisterEffect { reads, writes }
    }

    /// The control column: where control goes after it.
    fn control_effect(&self) -> ControlEffect<'_, V> {
        let transfer = |target, direct, call, conditional, instruction| {
            ControlEffect::Transfer(OpTransfer {
                target,
                direct,
                call,
                conditional,
                instruction,
            })
        };
        match self {
            Self::Branch {
                target,
                instruction,
            } => transfer(target, true, false, false, *instruction),
            Self::CBranch { target, .. } => transfer(target, true, false, true, None),
            Self::BranchInd {
                target,
                instruction,
            } => transfer(target, false, false, false, *instruction),
            Self::Call {
                target,
                instruction,
            } => transfer(target, true, true, false, *instruction),
            Self::CallInd {
                target,
                instruction,
            } => transfer(target, false, true, false, *instruction),
            Self::Switch { selector } => ControlEffect::Switch { selector },
            Self::Return { target } => ControlEffect::Return { target },
            Self::Breakpoint => ControlEffect::Trap,
            Self::Phi { .. }
            | call_boundary_operation!()
            | value_operation!()
            | dividing_operation!()
            | memory_operation!()
            | state_operation!() => ControlEffect::Falls,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2il::{BlockTransferKind, R2ILOp, Varnode};

    fn ssa_of(op: R2ILOp) -> SSAOp<crate::SSAVar> {
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(op);
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let function = crate::SSAFunction::from_blocks_raw(&[block], None).expect("it builds");
        (function.named_blocks().into_iter())
            .flat_map(|block| block.ops().to_vec())
            .find(|op| !matches!(op, SSAOp::Return { .. } | SSAOp::Phi { .. }))
            .expect("the operation lowers")
    }

    /// A block fill writes memory its extent decides, and a user operation's effect has no place:
    /// neither is "no effect", which is what a wildcard arm read them as (audit S1, S4, S5).
    #[test]
    fn a_block_or_user_operation_is_no_effect_free_operation() {
        let fill = ssa_of(R2ILOp::BlockTransfer(Box::new(r2il::BlockTransfer {
            space: SpaceId::Ram,
            kind: BlockTransferKind::Fill,
            destination: Varnode::register(0x38, 8),
            source: Varnode::register(0, 1),
            count: Varnode::register(8, 8),
            direction: Varnode::constant(0, 1),
            element_size: 1,
            answer: None,
        })));
        let semantics = fill.semantics();
        assert!(semantics.writes_memory() && !semantics.keeps_memory());
        assert!(!semantics.is_pure() && semantics.is_observable(false));
        let user = ssa_of(R2ILOp::CallOther {
            output: None,
            userop: 7,
            inputs: vec![Varnode::register(0x38, 8)],
        });
        let semantics = user.semantics();
        assert!(semantics.stated_memory().is_none() && !semantics.keeps_memory());
        // With no output, what it writes no operand names (`syscall` writes RAX).
        assert_eq!(semantics.registers.writes, RegisterWrites::Unstated);
        assert_eq!(semantics.memory.grade(), r2source::Grade::Unknown);
    }

    /// Which ops keep memory, are pure, and may reach memory through their own operands.
    #[test]
    fn each_op_keeps_memory_is_pure_or_reaches_through_its_operands_as_stated() {
        let (dst, addr, val) = (
            Varnode::register(0, 8),
            Varnode::register(8, 8),
            Varnode::register(16, 8),
        );
        let ops = [
            (
                R2ILOp::IntAdd {
                    dst: dst.clone(),
                    a: addr.clone(),
                    b: val.clone(),
                },
                true,
                true,
                false,
            ),
            (
                R2ILOp::Load {
                    dst: dst.clone(),
                    space: SpaceId::Ram,
                    addr: addr.clone(),
                },
                true,
                false,
                false,
            ),
            (
                R2ILOp::Store {
                    space: SpaceId::Ram,
                    addr: addr.clone(),
                    val: val.clone(),
                },
                false,
                false,
                false,
            ),
            (
                R2ILOp::LoadLinked {
                    dst: dst.clone(),
                    space: SpaceId::Ram,
                    addr: addr.clone(),
                    ordering: MemoryOrdering::Acquire,
                },
                false,
                false,
                false,
            ),
            (
                R2ILOp::CallOther {
                    output: None,
                    userop: 7,
                    inputs: vec![addr],
                },
                false,
                false,
                true,
            ),
            (R2ILOp::Unimplemented, false, false, true),
            (
                R2ILOp::Call {
                    target: Varnode::constant(0x2000, 8),
                },
                false,
                false,
                false,
            ),
            (R2ILOp::New { dst, src: val }, false, false, false),
        ];
        for (op, keeps, pure, unplaced) in ops {
            let ssa = ssa_of(op.clone());
            let semantics = ssa.semantics();
            let stated = (semantics.keeps_memory(), semantics.is_pure());
            assert_eq!(stated, (keeps, pure), "{op:?}");
            assert_eq!(semantics.unplaced_over_operands(), unplaced, "{op:?}");
        }
    }

    /// An output is an op's whole effect for a sum, a restore and a plain load; not for a call's
    /// result, `cpuid`'s unnamed reads, a branch or a store.
    #[test]
    fn an_output_is_the_whole_effect_only_of_a_pure_op_a_restore_or_a_plain_load() {
        use crate::ValueId as V;
        let (a, b, dst) = (V(0), V(1), V(2));
        let cases = [
            (SSAOp::IntAdd { dst, a, b }, true),
            (SSAOp::CallRestore { dst, src: a }, true),
            (
                SSAOp::Load {
                    dst,
                    space: SpaceId::Ram,
                    addr: a,
                },
                true,
            ),
            (SSAOp::CallDefine { dst }, false),
            (SSAOp::CpuId { dst }, false),
            (
                SSAOp::Branch {
                    target: a,
                    instruction: None,
                },
                false,
            ),
            (
                SSAOp::Store {
                    space: SpaceId::Ram,
                    addr: a,
                    val: b,
                },
                false,
            ),
        ];
        for (op, expected) in cases {
            assert_eq!(op.semantics().output_is_effect(), expected, "{op:?}");
        }
    }

    /// A plain load is observable only where memory reads are kept; a store or a linked load is.
    #[test]
    fn a_plain_load_alone_is_observable_only_where_reads_are_kept() {
        let (dst, addr) = (Varnode::register(0, 8), Varnode::register(8, 8));
        let load = ssa_of(R2ILOp::Load {
            dst: dst.clone(),
            space: SpaceId::Ram,
            addr: addr.clone(),
        });
        let observable = |op: &SSAOp<crate::SSAVar>| {
            let semantics = op.semantics();
            (
                semantics.is_observable(false),
                semantics.is_observable(true),
            )
        };
        assert_eq!(observable(&load), (false, true));
        let linked = ssa_of(R2ILOp::LoadLinked {
            dst,
            space: SpaceId::Ram,
            addr: addr.clone(),
            ordering: MemoryOrdering::Acquire,
        });
        assert_eq!(observable(&linked), (true, true));
        let store = ssa_of(R2ILOp::Store {
            space: SpaceId::Ram,
            addr,
            val: Varnode::register(16, 8),
        });
        assert_eq!(observable(&store), (true, true));
        // A call boundary's read alone keeps it, as a transfer alone does.
        let boundary = SSAOp::CallUse {
            src: crate::ValueId(0),
            storage: r2source::CanonicalStorageId::from_varnode(&Varnode::register(8, 8)),
        };
        assert!(boundary.semantics().is_observable(false));
        let branch = SSAOp::Branch {
            target: crate::ValueId(0),
            instruction: None,
        };
        assert!(branch.semantics().is_observable(false));
    }

    /// The table names the memory r2il states for every access: same kind, space and address.
    #[test]
    fn the_table_states_each_access_r2il_states() {
        let (dst, addr, val) = (
            Varnode::register(0, 8),
            Varnode::register(8, 8),
            Varnode::register(16, 8),
        );
        let ordering = MemoryOrdering::SeqCst;
        let ops = [
            R2ILOp::Load {
                dst: dst.clone(),
                space: SpaceId::Ram,
                addr: addr.clone(),
            },
            R2ILOp::Store {
                space: SpaceId::Ram,
                addr: addr.clone(),
                val: val.clone(),
            },
            R2ILOp::LoadLinked {
                dst: dst.clone(),
                space: SpaceId::Ram,
                addr: addr.clone(),
                ordering,
            },
            R2ILOp::StoreConditional {
                result: Some(Varnode::register(24, 1)),
                space: SpaceId::Ram,
                addr,
                val,
                ordering,
            },
            R2ILOp::Fence { ordering },
            R2ILOp::CpuId { dst },
        ];
        for op in ops {
            let ssa = ssa_of(op.clone());
            let semantics = ssa.semantics();
            let reads = op.memory_accesses().any(|access| {
                access.kind == r2il::eval::AccessKind::Read && access.space == SpaceId::Ram
            });
            let writes = op.memory_accesses().any(|access| {
                access.kind == r2il::eval::AccessKind::Write && access.space == SpaceId::Ram
            });
            assert_eq!(semantics.reads_memory(), reads, "{op:?}");
            assert_eq!(semantics.writes_memory(), writes, "{op:?}");
            assert_eq!(
                semantics.registers.reads == RegisterReads::Unstated,
                op.reads_unstated(),
                "{op:?}"
            );
            let addresses = (semantics.stated_memory().into_iter())
                .flat_map(MemoryEffect::addresses)
                .count();
            assert_eq!(addresses, op.memory_accesses().count(), "{op:?}");
            let space = op.memory_accesses().next().map(|access| access.space);
            assert_eq!(ssa.memory_space(), space, "{op:?}");
        }
    }
}
