//! Which bytes of each value an operation wrote as data
//! (doc/adr-written-lanes.md).
//!
//! A machine writes registers by lanes. `xor eax, eax` computes four bytes
//! and the 32-bit write zeroes the other four by convention; `setg al` computes
//! one byte and leaves seven as the caller left them; `movzx eax, byte` computes
//! one and zero-fills three. How wide a function's result is depends on which
//! bytes it *computed*, against which it filled or never touched, and that is
//! a fact about each operation's output, lost when an optimisation folds the
//! operation: `ZEXT(EAX ^ EAX)` becomes the constant `0:8`, whose bytes are
//! all literal.
//!
//! So the fact is recorded before any rewrite, in [`Lifted`](crate::Lifted),
//! for every operation and phi by [`OpId`]. Rewriting an operation in place
//! keeps its id, so the record of what the instruction wrote survives the
//! fold.
//!
//! Each byte is [`Data`](Byte::Data), or the set of the ways it was *not*
//! computed on the paths that reach it: zero-filled, sign-filled, or still
//! the byte some register was entered with. Joining paths unions the sets,
//! and `Data` absorbs. A literal's bytes are data, so `return 1` is as wide
//! as the instruction that wrote the one; widths never come from values.
//!
//! The record is one forward pass over the operations, repeated until the
//! phis settle: each byte only moves up a lattice of height
//! [`MOST_WAYS`] + 1, so the passes are bounded by that height times the loop
//! nesting, O(ops × W) each for width W in bytes.

use r2source::{
    CanonicalStorageId, CanonicalStorageSpace, SourceAbove, SourceCallResult, SourceResultWidth,
};

use crate::SSAFunction;
use crate::arena::OpId;
use crate::bytes::Rule;
use crate::dense::{IdMap, IdSet};
use crate::op::SSAOp;
use crate::value_table::VarId;

/// One byte of a register, by where it lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegisterByte {
    pub space: CanonicalStorageSpace,
    pub address: u64,
}

/// A way a byte came to hold what it holds without an operation computing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Fill {
    /// The zero the architecture writes above a narrower write of the same
    /// register: the upper half of `RAX` after a write of `EAX`.
    Zero,
    /// The sign the architecture copies above a narrower write.
    Sign,
    /// The byte this register byte held when the function was entered.
    Entry(RegisterByte),
    /// A byte no C expression of the function defines: above a callee's stated width, or written by a
    /// compiler-inserted operation (doc/adr-scratch-result.md, Decision).
    Undefined,
}

/// More ways than this and a byte is taken as data: it is computed on some
/// path in every case that matters, and the bound keeps the lattice short.
pub const MOST_WAYS: usize = 4;

/// How many times a byte can rise: to each way it is filled, then to data.
pub(crate) const HEIGHT: usize = MOST_WAYS + 1;

/// One byte of a value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Byte {
    /// Computed by an operation from its inputs or a literal, on some path.
    Data,
    /// Written by an instruction that states the extension -- `movzx eax,
    /// al`, `movsx eax, al` -- as part of its destination: the zero or the
    /// sign above its source. A caller reads these bytes as the value.
    Widened { sign: bool },
    /// Not computed on any path that reaches it; the ways, sorted. Empty
    /// only before the pass has reached it, which a settled record never is.
    Filled(Vec<Fill>),
}

impl Byte {
    const NONE: Self = Self::Filled(Vec::new());

    fn fill(fill: Fill) -> Self {
        Self::Filled(vec![fill])
    }

    /// The byte on either of two paths.
    fn join(&self, other: &Self) -> Self {
        match (self, other) {
            // A byte no path has reached yet is the join's identity, not a way of filling it.
            (Self::Filled(none), reached) | (reached, Self::Filled(none)) if none.is_empty() => {
                reached.clone()
            }
            (Self::Data, _) | (_, Self::Data) => Self::Data,
            (Self::Widened { sign: a }, Self::Widened { sign: b }) if a == b => self.clone(),
            (Self::Widened { .. }, _) | (_, Self::Widened { .. }) => Self::Data,
            (Self::Filled(a), Self::Filled(b)) => {
                let mut ways = a.iter().chain(b).copied().collect::<Vec<_>>();
                ways.sort_unstable();
                ways.dedup();
                match ways.len() > MOST_WAYS {
                    true => Self::Data,
                    false => Self::Filled(ways),
                }
            }
        }
    }

    /// Whether the byte holds something the function put there: data, or a
    /// byte it moved from anywhere but `home`, the place it now sits.
    pub fn written_at(&self, home: Option<RegisterByte>) -> bool {
        match self {
            Self::Data | Self::Widened { .. } => true,
            Self::Filled(ways) => ways.iter().any(|way| match way {
                Fill::Entry(from) => Some(*from) != home,
                Fill::Zero | Fill::Sign | Fill::Undefined => false,
            }),
        }
    }
}

/// Each byte of one operation's or phi's output, low byte first.
pub type Bytes = Vec<Byte>;

/// One output's bytes as held: data throughout, as nearly every output is (0pack's largest
/// function, 73,988 of 74,097), or byte by byte.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Record {
    Data(u32),
    Each(Box<[Byte]>),
}

impl Record {
    fn of(bytes: Bytes) -> Self {
        match bytes.iter().all(|byte| *byte == Byte::Data) {
            true => Self::Data(u32::try_from(bytes.len()).expect("a value under 4 GiB")),
            false => Self::Each(bytes.into_boxed_slice()),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Data(size) => *size as usize,
            Self::Each(bytes) => bytes.len(),
        }
    }

    fn bytes(&self) -> Bytes {
        match self {
            Self::Data(size) => vec![Byte::Data; *size as usize],
            Self::Each(bytes) => bytes.to_vec(),
        }
    }
}

/// Two values' bytes on either of two paths, byte by byte.
pub fn join(a: &[Byte], b: &[Byte]) -> Bytes {
    a.iter().zip(b).map(|(a, b)| a.join(b)).collect()
}

/// The bytes of a value no path has reached yet: the join's identity.
pub(crate) fn unreached(size: usize) -> Bytes {
    vec![Byte::NONE; size]
}

/// `bytes` once the solve has ended, at `size`: one no path reached is undefined, so never filled.
pub(crate) fn reached(mut bytes: Bytes, size: usize) -> Bytes {
    bytes.resize(size, Byte::NONE);
    for byte in bytes.iter_mut().filter(|byte| **byte == Byte::NONE) {
        *byte = Byte::fill(Fill::Undefined);
    }
    bytes
}

/// What every operation and phi of a function wrote, by id, as lifted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Written {
    by_op: IdMap<OpId, Record>,
    /// The zero extensions that are the architecture's convention rather
    /// than the program's (`by_convention`), as lifted.
    conventional: IdSet<OpId>,
}

impl Written {
    /// What the operation or phi `id` wrote, where it was lifted.
    pub fn of(&self, id: OpId) -> Option<Bytes> {
        self.by_op.get(id).map(Record::bytes)
    }

    /// Whether `id` is a zero extension the architecture performs on a write
    /// of a register's lower half, which says nothing about the signedness
    /// of the value written.
    pub fn is_conventional_extension(&self, id: OpId) -> bool {
        self.conventional.contains(id)
    }

    /// Whether nothing was recorded: the function was never prepared.
    pub fn is_empty(&self) -> bool {
        self.by_op.is_empty()
    }

    /// What a sealed function keeps: which extensions are the convention's. What each operation
    /// wrote is read by interface recovery alone, before the seal, and is a vector per operation.
    pub(crate) fn sealed(self) -> Self {
        Self {
            by_op: IdMap::default(),
            conventional: self.conventional,
        }
    }

    /// Take the record of a function before anything rewrites it, each call's result at the width
    /// `calls` states.
    pub fn capture(function: &SSAFunction, calls: &CallResults) -> Self {
        let mut records = Records::default();
        let writes = Writes::of(function);
        // Until nothing changes: a loop's phi reads a value defined below it.
        while function.blocks().iter().fold(false, |changed, block| {
            changed | capture_block(function, (&writes, calls), block, &mut records)
        }) {}
        let conventional = function
            .blocks()
            .iter()
            .flat_map(|block| block.sited())
            .filter(|(_, op)| by_convention(function, &writes, op))
            .map(|(id, _)| id)
            .collect();
        Self {
            by_op: records.by_op,
            conventional,
        }
    }
}

/// The record as the pass builds it: each output's bytes by its definition, and each
/// variable's definition, which SSA makes one.
#[derive(Default)]
struct Records {
    by_op: IdMap<OpId, Record>,
    defs: IdMap<VarId, OpId>,
}

/// The result register and width each call states, by the instruction the call was lifted from;
/// a call that states its register whole is not held.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallResults(Box<[(u64, CanonicalStorageId, SourceResultWidth)]>);

impl CallResults {
    /// The narrower results the call sites of `context` state.
    pub fn of(context: &crate::SourceMachineContext) -> Self {
        let narrower = (context.call_site_interfaces().iter()).filter_map(|(identity, call)| {
            match call.result() {
                SourceCallResult::Register { storage, width } if !width.fills(storage) => {
                    Some((identity.instruction(), storage, width))
                }
                _ => None,
            }
        });
        let held: Vec<_> = narrower.collect();
        // One instruction is one call; two identities at it state nothing for either.
        let single = held
            .chunk_by(|a, b| a.0 == b.0)
            .filter(|run| run.len() == 1);
        Self(single.map(|run| run[0]).collect())
    }

    /// What the call lifted from `instruction` states of its result, in O(log calls).
    fn at(&self, instruction: u64) -> Option<(CanonicalStorageId, SourceResultWidth)> {
        let index = (self.0)
            .binary_search_by_key(&instruction, |held| held.0)
            .ok()?;
        let (_, storage, width) = self.0[index];
        Some((storage, width))
    }
}

/// The bytes of a `CallDefine` of `storage` after a call that states `stated`: the callee's
/// `logical` bytes as data, its stated fill above them; data throughout where it states nothing.
fn call_defined(
    storage: Option<CanonicalStorageId>,
    size: u32,
    stated: Option<(CanonicalStorageId, SourceResultWidth)>,
) -> Bytes {
    let Some((result, width)) = stated.filter(|(result, _)| Some(*result) == storage) else {
        return vec![Byte::Data; size as usize];
    };
    let above = match width.above {
        SourceAbove::Zero => Byte::fill(Fill::Zero),
        SourceAbove::Sign => Byte::fill(Fill::Sign),
        SourceAbove::Undefined => Byte::fill(Fill::Undefined),
    };
    let mut bytes = vec![Byte::Data; usize::from(width.logical).min(result.size as usize)];
    bytes.resize(size as usize, above);
    bytes
}

/// One pass over a block's phis and operations; whether any record moved.
fn capture_block(
    function: &SSAFunction,
    (writes, calls): (&Writes, &CallResults),
    block: &crate::block::SSABlock<VarId>,
    records: &mut Records,
) -> bool {
    let mut changed = false;
    for (id, phi) in block.sited_phis() {
        let size = function.var(phi.dst).size as usize;
        let bytes = phi
            .sources
            .iter()
            .map(|(_, source)| read(function, records, *source))
            .fold(vec![Byte::NONE; size], |held, source| join(&held, &source));
        changed |= settle(records, id, phi.dst, bytes);
    }
    // The call a `CallDefine` follows is the last one above it in its block.
    let mut stated = None;
    let inserted = function.compiler_inserted();
    for (id, op) in block.sited() {
        if op.is_call() {
            stated = (function.instruction_of(id)).and_then(|instruction| calls.at(instruction));
        }
        if let Some(dst) = op.dst() {
            let bytes = match op {
                // The stack protector's write is no C expression's (doc/adr-scratch-result.md, case 3).
                _ if inserted.contains(id) || function.is_checked_difference(*dst) => {
                    vec![Byte::fill(Fill::Undefined); function.var(*dst).size as usize]
                }
                SSAOp::CallDefine { dst } => {
                    call_defined(function.storage_of(*dst), function.var(*dst).size, stated)
                }
                _ => {
                    let convention = by_convention(function, writes, op);
                    let facts = |var: &VarId| crate::op::var_facts(function.var(*var));
                    transfer(op, convention, facts, |var| read(function, records, *var))
                }
            };
            changed |= settle(records, id, *dst, bytes);
        }
    }
    changed
}

/// Whether a zero extension is the architecture's rather than the
/// program's: it doubles a lane into the register that lane is the low half
/// of, and nothing later in the same instruction extends what it wrote.
///
/// The 64-bit machines this engine reads zero the upper half of a register
/// on a write of its lower half. `xor eax, eax` lifts to
/// `EAX = EAX ^ EAX; RAX = zext(EAX)`, a `cmovle eax, ecx` to
/// `RAX = zext(EAX); EAX = SELECT(..)`, and an arm64 `add w0, w0, #1` to
/// `tmp = W0 + 1; X0 = zext(tmp)`: each widening by half is the convention.
/// `movzx eax, al` lifts to `EAX = zext(AL); RAX = zext(EAX)` and
/// `movzx eax, word [m]` to `EAX = zext(tmp); RAX = zext(EAX)`: the first
/// extension of each is followed by the convention's, so it is the
/// instruction's own, writing its whole destination operand. Where one
/// operation does both -- arm64's `cset w0` is `X0 = zext(ZR)`, `ldrb` is
/// `X0 = zext(tmp)` -- the P-code cannot tell the stated part from the
/// conventional one, and the whole is taken as written: too wide is a
/// claim the caller can still check, too narrow drops bytes it reads. A
/// sign extension is always the program's.
fn by_convention(function: &SSAFunction, writes: &Writes, op: &SSAOp<VarId>) -> bool {
    let SSAOp::IntZExt { dst, src } = op else {
        return false;
    };
    let register = function
        .storage_of(*dst)
        .is_some_and(|storage| storage.space == CanonicalStorageSpace::Register);
    let halves = function.var(*src).size.checked_mul(2) == Some(function.var(*dst).size);
    let outermost = !writes.extended.contains(*dst);
    register && halves && outermost
}

/// Every value an extension in the same instruction as its definition
/// widens again, as lifted.
struct Writes {
    extended: IdSet<VarId>,
}

impl Writes {
    fn of(function: &SSAFunction) -> Self {
        let arena = function.arena();
        let mut definers = IdMap::<VarId, OpId>::default();
        let mut extended = IdSet::default();
        for (id, op) in function.blocks().iter().flat_map(|block| block.sited()) {
            if let SSAOp::IntZExt { src, .. } | SSAOp::IntSExt { src, .. } = op
                && let Some(definer) = definers.get(*src)
                && arena.instruction(*definer).is_some()
                && arena.instruction(*definer) == arena.instruction(id)
            {
                extended.insert(*src);
            }
            if let Some(dst) = op.dst() {
                definers.insert(*dst, id);
            }
        }
        Self { extended }
    }
}

/// Record what `id` wrote to `dst`, joined with what it was recorded as
/// writing before; whether that moved anything.
fn settle(records: &mut Records, id: OpId, dst: VarId, bytes: Bytes) -> bool {
    // A second definition of `dst` is the validator's typed refusal, which runs after capture.
    records.defs.insert(dst, id);
    let joined = match records.by_op.get(id) {
        // Data joined with anything is data.
        Some(Record::Data(size)) if *size as usize == bytes.len() => return false,
        Some(Record::Each(held)) if held.len() == bytes.len() => {
            held.iter().zip(&bytes).map(|(a, b)| a.join(b)).collect()
        }
        _ => bytes,
    };
    let joined = Record::of(joined);
    let unchanged = (records.by_op.get(id)).map_or(joined.len() == 0, |held| *held == joined);
    if !unchanged {
        records.by_op.insert(id, joined);
    }
    !unchanged
}

/// The bytes of a variable an operation reads: a literal's are data, an entry
/// value's are the register bytes it was entered with, and anything else is
/// what its definition wrote, so far as the pass has reached it.
fn read(function: &SSAFunction, records: &Records, id: VarId) -> Bytes {
    let var = function.var(id);
    if var.constant_bits().is_some() {
        return vec![Byte::Data; var.size as usize];
    }
    if let Some(record) = (records.defs.get(id)).and_then(|op| records.by_op.get(*op)) {
        return record.bytes();
    }
    if var.version == 0 {
        return entry_bytes(function.storage_of(id), var.size);
    }
    vec![Byte::NONE; var.size as usize]
}

/// The bytes of a value as the function was entered with it.
pub(crate) fn entry_bytes(storage: Option<CanonicalStorageId>, size: u32) -> Bytes {
    (0..u64::from(size))
        .map(|byte| match home(storage, byte) {
            Some(at) => Byte::fill(Fill::Entry(at)),
            None => Byte::Data,
        })
        .collect()
}

/// Where byte `byte` of a value in `storage` lives, where it is a register.
pub fn home(storage: Option<CanonicalStorageId>, byte: u64) -> Option<RegisterByte> {
    let storage = storage?;
    (storage.space == CanonicalStorageSpace::Register).then_some(RegisterByte {
        space: storage.space,
        address: storage.offset + byte,
    })
}

/// What an operation writes to each byte of its output, given what each of
/// its inputs holds. Only operations that move bytes without computing them
/// are modelled; every other result is data.
///
/// `facts` gives an operand's width and constant bits (`op::var_facts` for a
/// function's operations); `input` gives the bytes of a source.
pub(crate) fn transfer<V>(
    op: &SSAOp<V>,
    convention: bool,
    facts: impl Fn(&V) -> (u32, Option<u64>),
    input: impl Fn(&V) -> Bytes,
) -> Bytes {
    let size = op.dst().map_or(0, |dst| facts(dst).0 as usize);
    let fill = |sign| match (convention, sign) {
        (true, false) => Byte::fill(Fill::Zero),
        (true, true) => Byte::fill(Fill::Sign),
        (false, sign) => Byte::Widened { sign },
    };
    // The one byte relation (`crate::bytes`), read forward.
    let source = |at: usize| {
        op.sources()
            .nth(at)
            .expect("the byte rule names this operand")
    };
    // What an `and` clears is data here, as what it computes is.
    let zero = |value: &V| {
        let (size, bits) = facts(value);
        crate::bytes::zero_bytes(size, bits)
    };
    let mut out = match crate::bytes::rule(op, &facts, zero) {
        Rule::Copy => input(source(0)),
        Rule::Extend { sign, .. } => extended(input(source(0)), size, fill(sign)),
        Rule::Slice { offset } => input(source(0)).into_iter().skip(offset as usize).collect(),
        Rule::Concat { .. } => {
            let mut bytes = input(source(1));
            bytes.extend(input(source(0)));
            bytes
        }
        Rule::Insert { first, .. } => {
            let mut bytes = input(source(0));
            for (at, byte) in input(source(1)).into_iter().enumerate() {
                if let Some(slot) = bytes.get_mut(first as usize + at) {
                    *slot = byte;
                }
            }
            bytes
        }
        // A shift moves bytes, but this relation keeps it data, as it was before shifts had rules.
        Rule::Lanewise { .. }
        | Rule::LowClosed
        | Rule::ShiftUp { .. }
        | Rule::ShiftDown { .. }
        | Rule::Whole => Vec::new(),
    };
    out.resize(size, Byte::Data);
    out
}

/// A value's bytes, with `fill` above them up to `size`.
fn extended(mut bytes: Bytes, size: usize, fill: Byte) -> Bytes {
    if bytes.len() < size {
        bytes.resize(size, fill);
    }
    bytes
}

/// How many bytes of a result carrier hold what the function put there: one
/// past the highest written byte, rounded up to a power of two no wider than
/// the carrier. `None` where the function wrote no byte of it.
pub fn written_width(bytes: &[Byte], storage: CanonicalStorageId) -> Option<u32> {
    let highest = (0..bytes.len())
        .rev()
        .find(|&at| bytes[at].written_at(home(Some(storage), at as u64)))?;
    let width = u32::try_from(highest + 1).ok()?.next_power_of_two();
    Some(width.min(storage.size))
}

/// How many low bytes of `storage` every way fills: written, or cleared by the instruction. A byte
/// left from entry is not filled (doc/adr-result-side.md, "The place of a result"). O(bytes).
pub(crate) fn filled_run(bytes: &[Byte], storage: CanonicalStorageId) -> u32 {
    let own = |at: usize| home(Some(storage), at as u64);
    let filled = (bytes.iter().enumerate()).take_while(|(at, byte)| match byte {
        Byte::Data | Byte::Widened { .. } => true,
        Byte::Filled(ways) => ways.iter().all(|way| match way {
            Fill::Zero | Fill::Sign => true,
            Fill::Undefined => false,
            Fill::Entry(from) => Some(*from) != own(*at),
        }),
    });
    u32::try_from(filled.count()).unwrap_or(storage.size)
}

/// Whether no byte holds what a C expression of the function defines: each is undefined, a machine
/// fill, or, where `entry` is set, `storage`'s own entry byte (doc/adr-scratch-result.md, case 1).
pub fn defines_nothing(bytes: &[Byte], storage: CanonicalStorageId, entry: bool) -> bool {
    let own =
        |at: usize, from: &RegisterByte| entry && Some(*from) == home(Some(storage), at as u64);
    (bytes.iter().enumerate()).all(|(at, byte)| match byte {
        Byte::Data | Byte::Widened { .. } => false,
        Byte::Filled(ways) => ways.iter().all(|way| match way {
            Fill::Zero | Fill::Sign | Fill::Undefined => true,
            Fill::Entry(from) => own(at, from),
        }),
    })
}

/// Whether a byte of `storage` holds what the caller left in that byte, on some path.
pub fn keeps_callers(bytes: &[Byte], storage: CanonicalStorageId) -> bool {
    let callers = |at: usize, way: &Fill| matches!(way, Fill::Entry(from) if Some(*from) == home(Some(storage), at as u64));
    (bytes.iter().enumerate()).any(
        |(at, byte)| matches!(byte, Byte::Filled(ways) if ways.iter().any(|way| callers(at, way))),
    )
}

/// What every path's bytes hold above a result of `width` bytes: the machine's zero or sign fill
/// where each byte above is that fill alone on every path, else nothing stated. O(paths × bytes).
pub fn above(paths: &[Bytes], width: u32) -> SourceAbove {
    let filled = |fill: Fill| {
        let fill = Byte::fill(fill);
        (paths.iter()).all(|bytes| {
            let over = bytes.get(width as usize..).unwrap_or_default();
            !over.is_empty() && over.iter().all(|byte| *byte == fill)
        })
    };
    match (paths.is_empty(), filled(Fill::Zero), filled(Fill::Sign)) {
        (false, true, _) => SourceAbove::Zero,
        (false, _, true) => SourceAbove::Sign,
        _ => SourceAbove::Undefined,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rax() -> CanonicalStorageId {
        CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset: 0,
            size: 8,
        }
    }

    fn at(address: u64) -> Fill {
        Fill::Entry(RegisterByte {
            space: CanonicalStorageSpace::Register,
            address,
        })
    }

    /// The cases of doc/adr-written-lanes.md, as bytes.
    #[test]
    fn a_result_is_as_wide_as_the_bytes_the_function_computed() {
        let data = || Byte::Data;
        let zero = || Byte::fill(Fill::Zero);
        // `xor eax, eax`: four computed, four zero-filled.
        let xor = [
            data(),
            data(),
            data(),
            data(),
            zero(),
            zero(),
            zero(),
            zero(),
        ];
        assert_eq!(written_width(&xor, rax()), Some(4));
        // `setg al` over it: still the four bytes the xor computed.
        assert_eq!(written_width(&xor, rax()), Some(4));
        // `setg al` alone: seven bytes as the caller left them.
        let setg: Vec<Byte> = std::iter::once(data())
            .chain((1..8).map(|byte| Byte::fill(at(byte))))
            .collect();
        assert_eq!(written_width(&setg, rax()), Some(1));
        // `movzx eax, byte`: one computed, the rest zero.
        let movzx: Vec<Byte> = std::iter::once(data())
            .chain((1..8).map(|_| zero()))
            .collect();
        assert_eq!(written_width(&movzx, rax()), Some(1));
        // `mov eax, edi` moves another register's bytes, which is a write.
        let moved: Vec<Byte> = (0..4)
            .map(|byte| Byte::fill(at(0x38 + byte)))
            .chain((4..8).map(|_| zero()))
            .collect();
        assert_eq!(written_width(&moved, rax()), Some(4));
        // Three computed bytes are read as the four-byte lane holding them.
        let three = [
            data(),
            data(),
            data(),
            zero(),
            zero(),
            zero(),
            zero(),
            zero(),
        ];
        assert_eq!(written_width(&three, rax()), Some(4));
        // Nothing written: no width at all, rather than the carrier's.
        let untouched: Vec<Byte> = (0..8).map(|byte| Byte::fill(at(byte))).collect();
        assert_eq!(written_width(&untouched, rax()), None);
    }

    /// An extension the instruction states writes its destination whole; a
    /// sign extension it states makes the value signed.
    #[test]
    fn a_stated_extension_writes_its_destination() {
        let zero = || Byte::fill(Fill::Zero);
        let widened = |sign| Byte::Widened { sign };
        // `movzx eax, al` then the 32-bit write's convention.
        let movzx = [
            Byte::Data,
            widened(false),
            widened(false),
            widened(false),
            zero(),
            zero(),
            zero(),
            zero(),
        ];
        assert_eq!(written_width(&movzx, rax()), Some(4));
        // `movsx eax, al`: four bytes.
        let movsx = [
            Byte::Data,
            widened(true),
            widened(true),
            widened(true),
            zero(),
            zero(),
            zero(),
            zero(),
        ];
        assert_eq!(written_width(&movsx, rax()), Some(4));
        // A stated extension joined with data on another path is data.
        assert_eq!(widened(true).join(&Byte::Data), Byte::Data);
        assert_eq!(widened(true).join(&widened(false)), Byte::Data);
    }

    /// The filled bytes run up to the first byte a way leaves undefined or as the caller left it.
    #[test]
    fn a_run_of_filled_bytes_ends_at_one_left_from_entry() {
        let run = |last: Byte| {
            let low = [
                Byte::Data,
                Byte::Widened { sign: false },
                Byte::fill(Fill::Zero),
                Byte::fill(at(0x3b)),
            ];
            let bytes = (low.into_iter().chain([last])).chain(vec![Byte::Data; 3]);
            filled_run(&bytes.collect::<Vec<_>>(), rax())
        };
        assert_eq!(run(Byte::Data), 8);
        assert_eq!(run(Byte::fill(at(4))), 4, "its own entry byte");
        assert_eq!(run(Byte::fill(Fill::Undefined)), 4);
        let one_way = Byte::fill(Fill::Zero).join(&Byte::fill(at(4)));
        assert_eq!(run(one_way), 4, "left from entry on one path");
    }

    #[test]
    fn a_byte_no_path_has_reached_joins_as_the_identity() {
        let widened = Byte::Widened { sign: true };
        assert_eq!(Byte::NONE.join(&widened), widened);
        assert_eq!(widened.join(&Byte::NONE), widened);
        assert_eq!(Byte::NONE.join(&Byte::Data), Byte::Data);
    }

    #[test]
    fn paths_join_by_the_ways_a_byte_was_not_computed() {
        let zero = Byte::fill(Fill::Zero);
        let kept = Byte::fill(at(5));
        // Zero-filled on one path and untouched on another: computed on none.
        let both = zero.join(&kept);
        assert_eq!(both, Byte::Filled(vec![Fill::Zero, at(5)]));
        assert!(!both.written_at(Some(RegisterByte {
            space: CanonicalStorageSpace::Register,
            address: 5
        })));
        assert_eq!(both.join(&Byte::Data), Byte::Data);
        assert_eq!(both.join(&both), both);
        let many = (0..=MOST_WAYS as u64)
            .map(|byte| Byte::fill(at(byte)))
            .fold(Byte::NONE, |held, byte| held.join(&byte));
        assert_eq!(many, Byte::Data);
    }

    /// `above` is the machine's fill only where every byte above the width is that fill alone on
    /// every path: a path with data, a mixed fill or no byte above states nothing.
    #[test]
    fn the_fill_above_a_result_is_stated_only_where_every_path_agrees() {
        let low = |fill: Fill| -> Bytes {
            (0..4)
                .map(|_| Byte::Data)
                .chain((4..8).map(|_| Byte::fill(fill)))
                .collect()
        };
        let (zero, sign) = (low(Fill::Zero), low(Fill::Sign));
        assert_eq!(above(std::slice::from_ref(&zero), 4), SourceAbove::Zero);
        assert_eq!(above(&[zero.clone(), zero.clone()], 4), SourceAbove::Zero);
        assert_eq!(above(std::slice::from_ref(&sign), 4), SourceAbove::Sign);
        assert_eq!(above(&[zero.clone(), sign], 4), SourceAbove::Undefined);
        // A narrower path whose fill starts lower still fills the bytes above the joined width.
        let byte: Bytes = std::iter::once(Byte::Data)
            .chain((1..8).map(|_| Byte::fill(Fill::Zero)))
            .collect();
        assert_eq!(above(&[zero.clone(), byte], 4), SourceAbove::Zero);
        // Data above on one path, a stated extension, an undefined fill, a joined fill: nothing.
        assert_eq!(
            above(&[zero.clone(), vec![Byte::Data; 8]], 4),
            SourceAbove::Undefined
        );
        let widened: Bytes = (0..4)
            .map(|_| Byte::Data)
            .chain((4..8).map(|_| Byte::Widened { sign: false }))
            .collect();
        assert_eq!(above(&[widened], 4), SourceAbove::Undefined);
        assert_eq!(above(&[low(Fill::Undefined)], 4), SourceAbove::Undefined);
        let joined = join(&zero, &low(Fill::Undefined));
        assert_eq!(above(&[joined], 4), SourceAbove::Undefined);
        // No path, or no byte above the width: nothing.
        assert_eq!(above(&[], 4), SourceAbove::Undefined);
        assert_eq!(above(&[zero], 8), SourceAbove::Undefined);
    }

    /// A call to a callee that states a four-byte result defines four bytes of RAX and nothing
    /// above them: the result is four bytes wide, and a path that computes the rest makes it data.
    #[test]
    fn a_call_result_is_as_wide_as_its_callee_states() {
        let width = SourceResultWidth {
            logical: 4,
            above: SourceAbove::Undefined,
        };
        let bytes = call_defined(Some(rax()), 8, Some((rax(), width)));
        assert_eq!(
            &bytes[..4],
            &[Byte::Data, Byte::Data, Byte::Data, Byte::Data]
        );
        assert!((bytes[4..].iter()).all(|byte| *byte == Byte::fill(Fill::Undefined)));
        assert_eq!(written_width(&bytes, rax()), Some(4));
        assert_eq!(bytes[4].join(&Byte::Data), Byte::Data);
        // Another register the call clobbers, or a call that states nothing, is data throughout.
        let rcx = CanonicalStorageId { offset: 8, ..rax() };
        assert_eq!(
            call_defined(Some(rcx), 8, Some((rax(), width))),
            vec![Byte::Data; 8]
        );
        assert_eq!(call_defined(Some(rax()), 8, None), vec![Byte::Data; 8]);
    }
}
