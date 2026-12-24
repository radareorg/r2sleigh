//! What one operation does to memory, registers and control, decoded from it alone (ROADMAP
//! OPSEM): the one exhaustive classification every consumer derives from, so a new op fails here.

use r2il::{AtomicFetchOp, MemoryOrdering, SpaceId};
use r2source::{Evidenced, Known};

use super::{AtomicOp, AtomicUpdateOp, BlockTransferOp, OpTransfer, SSAOp};

/// One operation's effects. Purity and observability are derived from these, never stored.
#[derive(Debug, Clone)]
pub struct OpSemantics<'a, V> {
    pub(crate) memory: MemoryColumn<'a, V>,
    pub registers: RegisterEffect,
    pub control: ControlEffect<'a, V>,
    /// Whether executing it may fault; a consumer moving or dropping it refuses on all but `Never`.
    pub faults: Faults,
    /// How its output is made from its operands: the one column ADDR and KIND read (D863).
    pub(crate) value: ValueFlow<'a, V>,
}

/// How an operation's output value is made from its operands, from its variant alone
/// (valuekind.md, "Transfers"; formal-type-solver.md section 3.3, rows T1-T7).
#[derive(Debug, Clone, Copy)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "ADDR reads a copy through the value view and a mask as a number; VK1b's kind \
                  transfers read these operands (valuekind.md, Rulings 2026-12-24)"
    )
)]
pub(crate) enum ValueFlow<'a, V> {
    /// It defines no value.
    None,
    /// The operand's value, unchanged.
    Copy(&'a V),
    /// A carrier the call boundary gives back, the same only where the callee keeps it (B4).
    Restored(&'a V),
    /// The operand's bits at another width or view: an extension, a slice or a cast.
    Resize {
        src: &'a V,
        extend: Extension,
    },
    /// One of its sources: a phi, or a select between two.
    Choice(&'a [V]),
    Either {
        a: &'a V,
        b: &'a V,
    },
    /// `a + b * scale` (T4); `scale` is 1 but for a `PtrAdd`'s element size.
    Sum {
        a: &'a V,
        b: &'a V,
        scale: u32,
    },
    /// `a - b * scale` (T4').
    Difference {
        a: &'a V,
        b: &'a V,
        scale: u32,
    },
    /// `a & b` or `a | b` (T5): a tag may survive a mask.
    Mask {
        a: &'a V,
        b: &'a V,
    },
    /// `a * b`, `a << b` and `-a`: a number, which ADDR reads as an affine term (T6).
    Product {
        a: &'a V,
        b: &'a V,
    },
    Shift {
        a: &'a V,
        b: &'a V,
    },
    Negation(&'a V),
    /// A number computed from numbers (T6): each operand is used as an integer.
    Arithmetic,
    /// A flag or count testing its operands (T6), which says nothing of what they are (X22).
    Test,
    /// Bits gathered from fragments, a piece or an insert: a fragment move (formal 1.3), not a sum.
    Fragment,
    /// What memory held at an access, which no row of the table can state (T7 until MEMVER).
    Loaded,
    /// A value no operand determines: a callee's or user operation's output, an allocation (T7).
    Opaque,
}

/// How a resize moves an operand's bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Extension {
    Zero,
    Sign,
    /// A slice, a cast or a lane: the bits move without an extension.
    View,
}

/// Whether executing an operation may fault (D841, principles-review-1 OPSEM-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Faults {
    Never,
    OnZeroDivisor,
    /// A memory access: its address may be unmapped or misaligned for it.
    OnAccess,
    /// A call, a user operation, an allocation or an unknown instruction: not the op's to state.
    Unstated,
}

/// What an op does to memory: an effect it cannot place is `Unknown`, never `None`; read only
/// through its gates (OPSEM-6), alone where a reader needs no other column.
#[derive(Debug, Clone)]
pub(crate) struct MemoryColumn<'a, V>(Known<MemoryEffect<'a, V>, UnplacedEffect<'a, V>>);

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
    /// A user operation or an unknown instruction: no row states where control goes (ruling R3).
    Unlisted,
    Transfer(OpTransfer<'a, V>),
    Switch {
        selector: &'a V,
    },
    Return {
        target: &'a V,
    },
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

impl<'a, V> MemoryColumn<'a, V> {
    /// The memory effect the op states, or `None` where it cannot place one.
    pub(crate) fn stated(&self) -> Option<&MemoryEffect<'a, V>> {
        self.0.value()
    }

    /// Through its gate: the stated effect, or why none is placed. `Err(None)`
    /// is a fact held only on a premise, which a reader treats as an unknown instruction.
    pub(crate) fn placed(&self) -> Result<&MemoryEffect<'a, V>, Option<&UnplacedEffect<'a, V>>> {
        match &self.0 {
            Known::Unknown(reason) => Err(Some(reason)),
            held @ Known::Held(_) => held.value().ok_or(None),
        }
    }

    /// Whether it may write memory no operand names: a user operation or an unknown instruction.
    pub(crate) const fn writes_unstated(&self) -> bool {
        match self.0 {
            Known::Unknown(
                UnplacedEffect::UserOperation { .. } | UnplacedEffect::Unimplemented,
            ) => true,
            Known::Unknown(UnplacedEffect::Callee | UnplacedEffect::Allocation)
            | Known::Held(_) => false,
        }
    }

    /// Whether memory it cannot place may take or give back its own operands. A callee's are its
    /// arguments, which its call boundary states; an allocation's operand is a size.
    pub(crate) fn unplaced_over_operands(&self) -> bool {
        match self.0 {
            Known::Unknown(
                UnplacedEffect::UserOperation { .. } | UnplacedEffect::Unimplemented,
            ) => true,
            Known::Unknown(UnplacedEffect::Callee | UnplacedEffect::Allocation)
            | Known::Held(_) => false,
        }
    }

    /// Whether memory holds after it what it held before: no write, no ordering, nothing unplaced.
    pub(crate) fn keeps_memory(&self) -> bool {
        match self.stated() {
            Some(MemoryEffect::None) => true,
            Some(MemoryEffect::Cell(cell)) => cell.is_plain() && !cell.write.happens(),
            Some(MemoryEffect::Block(_) | MemoryEffect::Order(_)) | None => false,
        }
    }

    /// Whether it states a read of memory into a register or of a block's extent; `false` also
    /// where no effect is placed, so a caller asks [`Self::stated`] first (OPSEM-5).
    pub(crate) fn states_read(&self) -> bool {
        match self.stated() {
            Some(MemoryEffect::Cell(cell)) => cell.read.happens(),
            Some(MemoryEffect::Block(block)) => block.kind.reads_memory(),
            Some(MemoryEffect::None | MemoryEffect::Order(_)) | None => false,
        }
    }

    /// Whether it states a write of memory; `false` also where no effect is placed (OPSEM-5).
    pub(crate) fn states_write(&self) -> bool {
        match self.stated() {
            Some(MemoryEffect::Cell(cell)) => cell.write.happens(),
            Some(MemoryEffect::Block(block)) => block.kind.writes_memory(),
            Some(MemoryEffect::None | MemoryEffect::Order(_)) | None => false,
        }
    }
}

impl<'a, V> OpSemantics<'a, V> {
    /// Whether it has an effect no one describes, neither a callee's summary nor a user operation's
    /// named output: an allocation, an unknown instruction, or unnamed registers (`cpuid`).
    pub(crate) fn is_undescribed(&self) -> bool {
        match self.memory.0 {
            Known::Unknown(UnplacedEffect::Allocation | UnplacedEffect::Unimplemented) => true,
            Known::Unknown(UnplacedEffect::Callee | UnplacedEffect::UserOperation { .. }) => false,
            Known::Held(_) => {
                self.registers.reads == RegisterReads::Unstated
                    || self.registers.writes == RegisterWrites::Unstated
            }
        }
    }

    /// Whether its output is computed from its operands alone, touching nothing else; it may
    /// still fault, as a division does (`faults`).
    pub(crate) fn computes_from_operands(&self) -> bool {
        self.output_is_effect()
            && self.registers == OPERANDS
            && matches!(self.memory.stated(), Some(MemoryEffect::None))
    }

    /// Whether its only effect is its output and it cannot fault: it may move or go (OPSEM-4).
    pub(crate) fn is_pure(&self) -> bool {
        self.computes_from_operands() && self.faults == Faults::Never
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
        self.memory.keeps_memory()
            && reads
            && writes
            && matches!(self.control, ControlEffect::Falls)
    }

    /// Whether removing it can change observable behaviour; a plain load counts only when
    /// `preserve_memory_reads`, since a consumer may prove it reads compiler-owned plumbing.
    pub fn is_observable(&self, preserve_memory_reads: bool) -> bool {
        let memory = match self.memory.stated() {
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

/// The value ops whose output is a number made from numbers (T6): every operand is an integer.
macro_rules! arithmetic_operation {
    () => {
        dividing_operation!()
            | SSAOp::IntXor { .. }
            | SSAOp::IntNot { .. }
            | SSAOp::IntRight { .. }
            | SSAOp::IntSRight { .. }
            | SSAOp::FloatAdd { .. }
            | SSAOp::FloatSub { .. }
            | SSAOp::FloatMult { .. }
            | SSAOp::FloatDiv { .. }
            | SSAOp::FloatNeg { .. }
            | SSAOp::FloatAbs { .. }
            | SSAOp::FloatSqrt { .. }
            | SSAOp::FloatCeil { .. }
            | SSAOp::FloatFloor { .. }
            | SSAOp::FloatRound { .. }
            | SSAOp::Int2Float { .. }
            | SSAOp::Float2Int { .. }
            | SSAOp::FloatFloat { .. }
            | SSAOp::Trunc { .. }
    };
}

/// The value ops whose output is a flag or a count of their operands (T6, X22).
macro_rules! testing_operation {
    () => {
        SSAOp::IntEqual { .. }
            | SSAOp::IntNotEqual { .. }
            | SSAOp::IntLess { .. }
            | SSAOp::IntSLess { .. }
            | SSAOp::IntLessEqual { .. }
            | SSAOp::IntSLessEqual { .. }
            | SSAOp::IntCarry { .. }
            | SSAOp::IntSCarry { .. }
            | SSAOp::IntSBorrow { .. }
            | SSAOp::BoolNot { .. }
            | SSAOp::BoolAnd { .. }
            | SSAOp::BoolOr { .. }
            | SSAOp::BoolXor { .. }
            | SSAOp::PopCount { .. }
            | SSAOp::Lzcount { .. }
            | SSAOp::FloatNaN { .. }
            | SSAOp::FloatEqual { .. }
            | SSAOp::FloatNotEqual { .. }
            | SSAOp::FloatLess { .. }
            | SSAOp::FloatLessEqual { .. }
    };
}

impl<V> SSAOp<V> {
    /// What this operation does, from its variant alone. `O(1)`.
    #[inline(always)]
    pub fn semantics(&self) -> OpSemantics<'_, V> {
        OpSemantics {
            memory: self.memory_effect(),
            registers: self.register_effect(),
            control: self.control_effect(),
            faults: self.faults(),
            value: self.value_flow(),
        }
    }

    /// The value column (D863): how the output is made, never defaulted, so a new op fails here.
    fn value_flow(&self) -> ValueFlow<'_, V> {
        let resize = |src, extend| ValueFlow::Resize { src, extend };
        match self {
            Self::Copy { src, .. } => ValueFlow::Copy(src),
            Self::CallRestore { src, .. } => ValueFlow::Restored(src),
            Self::Piece { .. } | Self::Insert(_) => ValueFlow::Fragment,
            Self::IntZExt { src, .. } => resize(src, Extension::Zero),
            Self::IntSExt { src, .. } => resize(src, Extension::Sign),
            Self::Subpiece { src, .. } | Self::Cast { src, .. } | Self::Extract { src, .. } => {
                resize(src, Extension::View)
            }
            Self::Phi { sources, .. } => ValueFlow::Choice(sources),
            Self::Select(select) => ValueFlow::Either {
                a: &select.if_true,
                b: &select.if_false,
            },
            Self::IntAdd { a, b, .. } => ValueFlow::Sum { a, b, scale: 1 },
            Self::PtrAdd {
                base,
                index,
                element_size,
                ..
            } => ValueFlow::Sum {
                a: base,
                b: index,
                scale: *element_size,
            },
            Self::IntSub { a, b, .. } => ValueFlow::Difference { a, b, scale: 1 },
            Self::PtrSub {
                base,
                index,
                element_size,
                ..
            } => ValueFlow::Difference {
                a: base,
                b: index,
                scale: *element_size,
            },
            Self::IntAnd { a, b, .. } | Self::IntOr { a, b, .. } => ValueFlow::Mask { a, b },
            Self::IntMult { a, b, .. } => ValueFlow::Product { a, b },
            Self::IntLeft { a, b, .. } => ValueFlow::Shift { a, b },
            Self::IntNegate { src, .. } => ValueFlow::Negation(src),
            arithmetic_operation!() => ValueFlow::Arithmetic,
            testing_operation!()
            | Self::StoreConditional {
                result: Some(_), ..
            } => ValueFlow::Test,
            Self::Load { .. }
            | Self::LoadLinked { .. }
            | Self::LoadGuarded { .. }
            | Self::Atomic(_) => ValueFlow::Loaded,
            Self::CallDefine { .. }
            | Self::CallOther {
                output: Some(_), ..
            }
            | Self::CpuId { .. }
            | Self::New { .. }
            | Self::SegmentOp { .. } => ValueFlow::Opaque,
            Self::BlockTransfer(block) => match block.answer {
                Some(_) => ValueFlow::Opaque,
                None => ValueFlow::None,
            },
            Self::Store { .. }
            | Self::StoreGuarded { .. }
            | Self::StoreConditional { result: None, .. }
            | Self::CallOther { output: None, .. }
            | Self::Fence { .. }
            | Self::ClearExclusive
            | Self::IndivisibleAccess
            | Self::CallUse { .. }
            | Self::Nop
            | Self::Unimplemented
            | branch_operation!()
            | Self::Call { .. }
            | Self::CallInd { .. } => ValueFlow::None,
        }
    }

    /// The memory column: one cell, a block, an ordering, none, or why no place is stated.
    #[inline(always)]
    pub(crate) fn memory_effect(&self) -> MemoryColumn<'_, V> {
        MemoryColumn(self.memory_known())
    }

    #[inline(always)]
    fn memory_known(&self) -> Known<MemoryEffect<'_, V>, UnplacedEffect<'_, V>> {
        let stated = |effect| Known::stated(effect, Evidenced::DECODED);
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
    #[inline(always)]
    pub(crate) fn register_effect(&self) -> RegisterEffect {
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

    /// The faults column. A cell or block access may fault at its address; a callee, a user
    /// operation, an allocation or an unknown instruction is not its own op's to state.
    #[inline(always)]
    pub(crate) fn faults(&self) -> Faults {
        match self {
            dividing_operation!() => Faults::OnZeroDivisor,
            Self::Load { .. }
            | Self::Store { .. }
            | Self::LoadLinked { .. }
            | Self::StoreConditional { .. }
            | Self::LoadGuarded { .. }
            | Self::StoreGuarded { .. }
            | Self::Atomic(_)
            | Self::BlockTransfer(_) => Faults::OnAccess,
            Self::Call { .. }
            | Self::CallInd { .. }
            | Self::CallOther { .. }
            | Self::Unimplemented
            | Self::New { .. } => Faults::Unstated,
            Self::Fence { .. } | Self::ClearExclusive | Self::IndivisibleAccess => Faults::Never,
            branch_operation!()
            | call_boundary_operation!()
            | value_operation!()
            | Self::Phi { .. }
            | Self::CpuId { .. }
            | Self::Nop => Faults::Never,
        }
    }

    /// The control column: where control goes after it.
    #[inline(always)]
    pub(crate) fn control_effect(&self) -> ControlEffect<'_, V> {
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
            Self::CallOther { .. } | Self::Unimplemented => ControlEffect::Unlisted,
            Self::Phi { .. }
            | call_boundary_operation!()
            | value_operation!()
            | dividing_operation!()
            | memory_operation!()
            | Self::CpuId { .. }
            | Self::New { .. }
            | Self::Nop => ControlEffect::Falls,
        }
    }
}

#[cfg(test)]
mod every_op;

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
        assert!(semantics.memory.states_write() && !semantics.memory.keeps_memory());
        assert!(!semantics.is_pure() && semantics.is_observable(false));
        let user = ssa_of(R2ILOp::CallOther {
            output: None,
            userop: 7,
            inputs: vec![Varnode::register(0x38, 8)],
        });
        let semantics = user.semantics();
        assert!(semantics.memory.stated().is_none() && !semantics.memory.keeps_memory());
        // With no output, what it writes no operand names (`syscall` writes RAX).
        assert_eq!(semantics.registers.writes, RegisterWrites::Unstated);
        assert_eq!(semantics.memory.0.grade(), r2source::Grade::Unknown);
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
            let stated = (semantics.memory.keeps_memory(), semantics.is_pure());
            assert_eq!(stated, (keeps, pure), "{op:?}");
            assert_eq!(
                semantics.memory.unplaced_over_operands(),
                unplaced,
                "{op:?}"
            );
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
}
