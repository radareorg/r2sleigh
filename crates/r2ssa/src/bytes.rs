//! Which bytes of its inputs each output byte of an operation depends on
//! (doc/adr-byte-relation.md): one rule per operation, read backward by demand
//! and observation and forward by written lanes.

use std::collections::VecDeque;

use crate::graph::{SsaGraph, ValueId};
use crate::op::SSAOp;

/// A set of a value's bytes, bit `b` for byte `b`; `All` saturates past 64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ByteMask {
    /// Exactly these bytes.
    Bytes(u64),
    /// Every byte of the value, however wide.
    All,
}

impl ByteMask {
    /// No byte.
    pub(crate) const NONE: Self = Self::Bytes(0);

    /// Every byte of a value `size_bytes` wide.
    pub(crate) const fn whole(size_bytes: u32) -> Self {
        match size_bytes {
            0..64 => Self::Bytes((1u64 << size_bytes) - 1),
            64 => Self::Bytes(u64::MAX),
            _ => Self::All,
        }
    }

    /// Whether the mask names no byte at all.
    pub(crate) const fn is_empty(self) -> bool {
        matches!(self, Self::Bytes(0))
    }

    /// The bytes in either mask.
    #[must_use]
    pub(crate) const fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bytes(a), Self::Bytes(b)) => Self::Bytes(a | b),
            _ => Self::All,
        }
    }

    /// The bytes in both masks.
    #[must_use]
    pub(crate) const fn intersection(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bytes(a), Self::Bytes(b)) => Self::Bytes(a & b),
            (Self::All, other) | (other, Self::All) => other,
        }
    }

    /// The bytes not in `other`; `All` less anything stays `All`.
    #[must_use]
    pub(crate) const fn without(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bytes(a), Self::Bytes(b)) => Self::Bytes(a & !b),
            (_, Self::All) => Self::NONE,
            (Self::All, Self::Bytes(_)) => Self::All,
        }
    }

    /// The same bytes `bytes` places more significant; a carry past 64 saturates.
    #[must_use]
    pub(crate) const fn shifted_up(self, bytes: u32) -> Self {
        match self {
            Self::Bytes(0) => Self::NONE,
            Self::Bytes(mask) if bytes < 64 && mask.leading_zeros() >= bytes => {
                Self::Bytes(mask << bytes)
            }
            _ => Self::All,
        }
    }

    /// The same bytes `bytes` places less significant; bytes below fall off.
    #[must_use]
    pub(crate) const fn shifted_down(self, bytes: u32) -> Self {
        match self {
            Self::Bytes(mask) => Self::Bytes(if bytes < 64 { mask >> bytes } else { 0 }),
            Self::All => Self::All,
        }
    }

    /// The least significant bytes covering every byte named; `None` when
    /// there is none or the mask saturated.
    pub(crate) const fn extent_bytes(self) -> Option<u32> {
        match self {
            Self::Bytes(0) | Self::All => None,
            Self::Bytes(mask) => Some(64 - mask.leading_zeros()),
        }
    }

    /// Whether byte `byte` is named.
    #[cfg(test)]
    pub(crate) const fn contains(self, byte: u32) -> bool {
        match self {
            Self::All => true,
            Self::Bytes(mask) => byte < 64 && mask & (1 << byte) != 0,
        }
    }
}

impl std::fmt::Display for ByteMask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bytes(mask) => write!(f, "{mask:#x}"),
            Self::All => f.write_str("all"),
        }
    }
}

/// How an operation's output bytes come from its inputs, in the order
/// `SSAOp::inputs` and the sealed graph list them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// Byte `i` is input 0's byte `i` (a copy, and every input of a merge).
    Copy,
    /// Input 0's bytes, then a zero or sign fill above them; the sign fill
    /// reads input 0's top byte.
    Extend { sign: bool, from: u32 },
    /// Input 0's bytes from `offset` up.
    Slice { offset: u32 },
    /// Inputs `[hi, lo]`: `lo` below byte `lo_bytes`, `hi` above.
    Concat { lo_bytes: u32 },
    /// Inputs `[base, lane, position]`: the lane's bytes from byte `first`,
    /// the base's elsewhere; the position is read whole.
    Insert { first: u32, lane_bytes: u32 },
    /// Byte `i` reads byte `i` of each input, except the bytes a constant
    /// operand of an `and` clears in the other (`cleared[j]` for input `j`).
    Lanewise { cleared: [u64; 2] },
    /// Output byte `i` reads bytes `0..=i` of each input: an add, subtract or multiply modulo
    /// 2^(8(i+1)), whose carries, borrows and partial products move only upward.
    LowClosed,
    /// Inputs `[value, count]`, a left shift by a constant whole number of bytes: byte `i` is the
    /// value's byte `i - bytes`, zero below; the count is read whole.
    ShiftUp { bytes: u32 },
    /// Inputs `[value, count]`, a right shift by a constant whole number of bytes: byte `i` is the
    /// value's byte `i + bytes`; above it zeros, or for `sign` the top byte of a `width`-byte value.
    ShiftDown { bytes: u32, sign: bool, width: u32 },
    /// Every output byte reads every input whole.
    Whole,
}

/// A constant shift count of `size` bytes, read at that width as the machine does, in whole bytes.
fn whole_bytes((size, bits): (u32, Option<u64>)) -> Option<u32> {
    let bits = match size {
        0 => return None,
        1..8 => bits? & ((1u64 << (8 * size)) - 1),
        _ => bits?,
    };
    (bits % 8 == 0 && bits / 8 < 64).then_some((bits / 8) as u32)
}

/// The bytes of a constant at most eight bytes wide that are zero; a wider
/// constant is taken to clear nothing.
fn zero_bytes(size: u32, bits: Option<u64>) -> u64 {
    match bits.filter(|_| size <= 8) {
        Some(bits) => (0..size).fold(0, |mask, byte| match (bits >> (8 * byte)) & 0xff {
            0 => mask | (1 << byte),
            _ => mask,
        }),
        None => 0,
    }
}

/// The rule of `op`, given each operand's width in bytes and constant bits.
pub(crate) fn rule<V>(op: &SSAOp<V>, facts: impl Fn(&V) -> (u32, Option<u64>)) -> Rule {
    match op {
        SSAOp::Copy { .. } => Rule::Copy,
        SSAOp::IntZExt { src, .. } => Rule::Extend {
            sign: false,
            from: facts(src).0,
        },
        SSAOp::IntSExt { src, .. } => Rule::Extend {
            sign: true,
            from: facts(src).0,
        },
        SSAOp::Subpiece { offset, .. } => Rule::Slice { offset: *offset },
        SSAOp::Piece { lo, .. } => Rule::Concat {
            lo_bytes: facts(lo).0,
        },
        SSAOp::Insert(insert) => match facts(&insert.position).1 {
            Some(bits) if bits % 8 == 0 && bits / 8 < 64 => Rule::Insert {
                first: (bits / 8) as u32,
                lane_bytes: facts(&insert.value).0,
            },
            _ => Rule::Whole,
        },
        SSAOp::IntAnd { a, b, .. } => {
            let (a, b) = (facts(a), facts(b));
            Rule::Lanewise {
                cleared: [zero_bytes(b.0, b.1), zero_bytes(a.0, a.1)],
            }
        }
        SSAOp::IntOr { .. } | SSAOp::IntXor { .. } => Rule::Lanewise { cleared: [0; 2] },
        SSAOp::IntAdd { .. } | SSAOp::IntSub { .. } | SSAOp::IntMult { .. } => Rule::LowClosed,
        SSAOp::IntLeft { b, .. } => match whole_bytes(facts(b)) {
            Some(bytes) => Rule::ShiftUp { bytes },
            None => Rule::Whole,
        },
        SSAOp::IntRight { a, b, .. } | SSAOp::IntSRight { a, b, .. } => {
            match whole_bytes(facts(b)) {
                Some(bytes) => Rule::ShiftDown {
                    bytes,
                    sign: matches!(op, SSAOp::IntSRight { .. }),
                    width: facts(a).0,
                },
                None => Rule::Whole,
            }
        }
        _ => Rule::Whole,
    }
}

impl Rule {
    /// The bytes of input `index` that `out` of the output reads, before
    /// trimming to the input's width; `None` when the rule names no such input.
    pub(crate) fn backward(self, index: usize, out: ByteMask) -> Option<ByteMask> {
        Some(match (self, index) {
            (Self::Copy, 0) | (Self::Concat { .. }, 1) => out,
            (Self::Extend { sign, from }, 0) => {
                let within = ByteMask::whole(from);
                let fill = out.without(within);
                match sign && !fill.is_empty() && from > 0 {
                    true => out
                        .intersection(within)
                        .union(ByteMask::Bytes(1).shifted_up(from - 1)),
                    false => out.intersection(within),
                }
            }
            (Self::Slice { offset }, 0) => out.shifted_up(offset),
            (Self::Concat { lo_bytes }, 0) => out.shifted_down(lo_bytes),
            (Self::Insert { first, lane_bytes }, 0) => {
                out.without(ByteMask::whole(lane_bytes).shifted_up(first))
            }
            (Self::Insert { first, lane_bytes }, 1) => out
                .intersection(ByteMask::whole(lane_bytes).shifted_up(first))
                .shifted_down(first),
            (Self::Insert { .. }, 2) => ByteMask::All,
            (Self::Lanewise { cleared }, 0 | 1) => out.without(ByteMask::Bytes(cleared[index])),
            (Self::LowClosed, 0 | 1) => match out {
                ByteMask::Bytes(0) => ByteMask::NONE,
                ByteMask::Bytes(_) => ByteMask::whole(out.extent_bytes().unwrap_or(64)),
                ByteMask::All => ByteMask::All,
            },
            (Self::ShiftUp { bytes }, 0) => out.shifted_down(bytes),
            (Self::ShiftDown { bytes, sign, width }, 0) => {
                let filled = out.without(ByteMask::whole(width.saturating_sub(bytes)));
                match sign && !filled.is_empty() && width > 0 {
                    true => out
                        .shifted_up(bytes)
                        .union(ByteMask::Bytes(1).shifted_up(width - 1)),
                    false => out.shifted_up(bytes),
                }
            }
            (Self::ShiftUp { .. } | Self::ShiftDown { .. }, 1) => ByteMask::All,
            (Self::Whole, _) => ByteMask::All,
            _ => return None,
        })
    }

    /// The bytes of an output `width` bytes wide that read any of `read`, bytes of input `index`,
    /// `size` bytes wide: `backward` turned round.
    pub(crate) fn forward(self, index: usize, read: ByteMask, size: u32, width: u32) -> ByteMask {
        // `All` less a lane stays `All`, so the input's own width bounds it first.
        let read = read.intersection(ByteMask::whole(size));
        if read.is_empty() {
            return ByteMask::NONE;
        }
        let above = |from: u32| ByteMask::whole(width).without(ByteMask::whole(from));
        let has = |byte: u32| {
            !read
                .intersection(ByteMask::Bytes(1).shifted_up(byte))
                .is_empty()
        };
        let moved = match (self, index) {
            (Self::Copy, 0) | (Self::Concat { .. }, 1) => read,
            (Self::Extend { sign, from }, 0) => {
                let kept = read.intersection(ByteMask::whole(from));
                match sign && from.checked_sub(1).is_some_and(has) {
                    true => kept.union(above(from)),
                    false => kept,
                }
            }
            (Self::Slice { offset }, 0) => read.shifted_down(offset),
            (Self::Concat { lo_bytes }, 0) => read.shifted_up(lo_bytes),
            (Self::Insert { first, lane_bytes }, 0) => {
                read.without(ByteMask::whole(lane_bytes).shifted_up(first))
            }
            (Self::Insert { first, lane_bytes }, 1) => read
                .intersection(ByteMask::whole(lane_bytes))
                .shifted_up(first),
            (Self::Lanewise { cleared }, 0 | 1) => read.without(ByteMask::Bytes(cleared[index])),
            (Self::LowClosed, 0 | 1) => match read {
                ByteMask::Bytes(mask) => above(mask.trailing_zeros()),
                ByteMask::All => ByteMask::All,
            },
            (Self::ShiftUp { bytes }, 0) => read.shifted_up(bytes),
            (
                Self::ShiftDown {
                    bytes,
                    sign,
                    width: of,
                },
                0,
            ) => {
                let kept = read.shifted_down(bytes);
                match sign && of.checked_sub(1).is_some_and(has) {
                    true => kept.union(above(of.saturating_sub(bytes))),
                    false => kept,
                }
            }
            _ => ByteMask::All,
        };
        moved.intersection(ByteMask::whole(width))
    }
}

/// What a closure found: each value some root depends on, the bytes reached,
/// and the value through which each was first reached.
pub(crate) struct Closure {
    pub(crate) values: crate::dense::IdSet<ValueId>,
    pub(crate) bytes: crate::dense::IdMap<ValueId, ByteMask>,
    pub(crate) parents: crate::dense::IdMap<ValueId, ValueId>,
    /// The in-edges of its own block each value is read under (`crate::edge_fold`).
    pub(crate) under: crate::dense::IdMap<ValueId, crate::edge_fold::Edges>,
}

impl Closure {
    /// Each merge arm no root reads: the merge is read, never on that in-edge (ROADMAP D214).
    pub(crate) fn unread_arms<'a>(
        &'a self,
        graph: &'a SsaGraph,
    ) -> impl Iterator<Item = crate::graph::UseSite> + 'a {
        let merges = graph.insts.iter().filter_map(|inst| match &inst.payload {
            crate::graph::InstPayload::Phi { predecessors } => {
                let under = *self.under.get(inst.output?)?;
                let arms = predecessors
                    .len()
                    .min(crate::edge_fold::Edges::BITS as usize);
                Some((inst.id, under, arms))
            }
            crate::graph::InstPayload::Op(_) => None,
        });
        merges.flat_map(|(inst, under, arms)| {
            (0..arms)
                .filter(move |arm| under & (1 << arm) == 0)
                .map(move |input_idx| crate::graph::UseSite { inst, input_idx })
        })
    }
}

/// What an observation of `observed` bytes of a value asks of each input, by
/// the one byte relation (`crate::bytes`); the closure trims each mask to its
/// input's width.
pub(crate) fn observed_input_bytes(
    graph: &SsaGraph,
    inst: &crate::graph::GraphInst,
    observed: ByteMask,
) -> impl Iterator<Item = (usize, ValueId, ByteMask)> {
    let rule = match &inst.payload {
        crate::graph::InstPayload::Phi { .. } => None,
        crate::graph::InstPayload::Op(op) => Some(crate::bytes::rule(op, |value| {
            let var = graph.var(*value);
            (var.size, var.constant_bits())
        })),
    };
    graph
        .inputs(inst.id)
        .iter()
        .enumerate()
        .map(move |(index, input)| {
            let read = match rule {
                None => observed,
                Some(rule) => rule.backward(index, observed).unwrap_or(ByteMask::All),
            };
            (index, *input, read)
        })
}

/// Every value some root depends on, with the bytes of it that dependence
/// reaches: one closure, which demand and observation run from their roots.
///
/// A mask only grows, by union, and is trimmed to its value's width, so a
/// value is queued again only when it gains a byte or saturates -- at most 65
/// times -- and the walk stays linear in the graph's edges; its in-edge set grows as often.
pub(crate) fn closure(graph: &SsaGraph, roots: impl IntoIterator<Item = ValueId>) -> Closure {
    closure_of(graph, roots.into_iter().map(|value| (value, ByteMask::All)))
}

/// `closure`, from only the given bytes of each root.
pub(crate) fn closure_of(
    graph: &SsaGraph,
    roots: impl IntoIterator<Item = (ValueId, ByteMask)>,
) -> Closure {
    let whole = |(value, mask)| (value, mask, crate::edge_fold::ALL);
    walk(graph, roots.into_iter().map(whole), None)
}

/// `closure_of`, each root read only under the given in-edges of its own block.
pub(crate) fn closure_under(
    graph: &SsaGraph,
    roots: impl IntoIterator<Item = (ValueId, ByteMask, crate::edge_fold::Edges)>,
) -> Closure {
    let mut folds = crate::edge_fold::EdgeFolds::new(graph);
    walk(graph, roots, Some(&mut folds))
}

/// The closure's walk; with no `folds` every input is read however its block is entered, which
/// over-reads and never under-reads.
fn walk<'g>(
    graph: &'g SsaGraph,
    roots: impl IntoIterator<Item = (ValueId, ByteMask, crate::edge_fold::Edges)>,
    folds: Option<&mut crate::edge_fold::EdgeFolds<'g>>,
) -> Closure {
    let mut walk = Walk::new(graph, folds);
    walk.grow(roots);
    walk.closure()
}

/// A closure being walked: more roots grow it from where it stands, so one reached twice costs
/// only the bytes it gains.
pub(crate) struct Walk<'f, 'g> {
    graph: &'g SsaGraph,
    folds: Option<&'f mut crate::edge_fold::EdgeFolds<'g>>,
    bytes: crate::dense::IdMap<ValueId, ByteMask>,
    under: crate::dense::IdMap<ValueId, crate::edge_fold::Edges>,
    parents: crate::dense::IdMap<ValueId, ValueId>,
    /// The only values walked, where stated.
    among: Option<&'f crate::dense::IdSet<ValueId>>,
}

impl<'f, 'g> Walk<'f, 'g> {
    pub(crate) fn new(
        graph: &'g SsaGraph,
        folds: Option<&'f mut crate::edge_fold::EdgeFolds<'g>>,
    ) -> Self {
        Self {
            graph,
            folds,
            bytes: crate::dense::IdMap::default(),
            under: crate::dense::IdMap::default(),
            parents: crate::dense::IdMap::default(),
            among: None,
        }
    }

    /// The same walk, never entering a value outside `among`.
    pub(crate) const fn among(mut self, among: Option<&'f crate::dense::IdSet<ValueId>>) -> Self {
        self.among = among;
        self
    }

    /// The bytes reached so far.
    pub(crate) const fn bytes(&self) -> &crate::dense::IdMap<ValueId, ByteMask> {
        &self.bytes
    }

    pub(crate) fn closure(self) -> Closure {
        Closure {
            values: self.bytes.keys().collect(),
            bytes: self.bytes,
            parents: self.parents,
            under: self.under,
        }
    }

    /// `mask` without the bytes `value` is too narrow to hold; none of a value outside `among`.
    fn held(&self, value: ValueId, mask: ByteMask) -> ByteMask {
        if (self.among).is_some_and(|among| !among.contains(value)) {
            return ByteMask::NONE;
        }
        (self.graph.value(value)).map_or(mask, |value| {
            mask.intersection(ByteMask::whole(value.var.size))
        })
    }

    /// Joins `mask` of `value`, and the in-edges it is read under where they are held, `from` being
    /// the value that reads it first; whether either grew.
    fn join(
        &mut self,
        value: ValueId,
        mask: ByteMask,
        edges: Option<crate::edge_fold::Edges>,
        from: Option<ValueId>,
    ) -> bool {
        let entry = self.bytes.get_or_insert_with(value, || ByteMask::NONE);
        let before = *entry;
        *entry = before.union(mask);
        let grew = *entry != before;
        if let Some(from) = from.filter(|_| before.is_empty()) {
            self.parents.insert(value, from);
        }
        let rose = edges.is_some_and(|read| {
            let edges = self.under.get_or_insert_with(value, || 0);
            let grown = *edges | read;
            std::mem::replace(edges, grown) != grown
        });
        grew || rose
    }

    /// Reads each root and what it depends on.
    pub(crate) fn grow(
        &mut self,
        roots: impl IntoIterator<Item = (ValueId, ByteMask, crate::edge_fold::Edges)>,
    ) {
        let mut pending = VecDeque::new();
        for (value, mask, read) in roots {
            let mask = self.held(value, mask);
            if !mask.is_empty() && read != 0 && self.join(value, mask, Some(read), None) {
                pending.push_back(value);
            }
        }
        while let Some(value) = pending.pop_front() {
            self.read_inputs(value, &mut pending);
        }
    }

    /// Joins what `value`'s definition reads of each input; an input that grew is pending again.
    fn read_inputs(&mut self, value: ValueId, pending: &mut VecDeque<ValueId>) {
        let graph = self.graph;
        let observed = self.bytes.get(value).copied().unwrap_or(ByteMask::NONE);
        let under = (self.under.get(value).copied()).unwrap_or(crate::edge_fold::ALL);
        let Some(inst) = graph.def_inst(value).and_then(|inst| graph.inst(inst)) else {
            return;
        };
        for (index, input, mask) in observed_input_bytes(graph, inst, observed) {
            let mask = self.held(input, mask);
            if mask.is_empty() {
                continue;
            }
            // With no folds every read is under every in-edge: no set is held.
            let read = (self.folds.as_deref_mut())
                .map(|folds| folds.read_under(inst, index, input, under));
            if read != Some(0) && self.join(input, mask, read, Some(value)) {
                pending.push_back(input);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2il::eval::{Operation, Word, apply};

    fn byte(value: u128, at: u32) -> u8 {
        (value >> (8 * at)) as u8
    }

    fn words(values: &[u128], widths: &[u32]) -> Vec<Word> {
        values
            .iter()
            .zip(widths)
            .map(|(value, width)| Word::new(*value, *width).expect("a width"))
            .collect()
    }

    /// Perturbing any input byte outside `reads` leaves every byte of `out` as it was.
    fn unchanged_outside(
        (operation, widths, out_width): (Operation, &[u32], u32),
        out: ByteMask,
        reads: &[ByteMask],
        case: &[u128],
    ) {
        let base = apply(operation, &words(case, widths), out_width).expect("defined");
        let outside = (0..widths.len())
            .flat_map(|index| (0..widths[index]).map(move |at| (index, at)))
            .filter(|(index, at)| !reads[*index].contains(*at));
        for (index, at) in outside {
            let mut moved = case.to_vec();
            moved[index] ^= 0xa5 << (8 * at);
            let value = apply(operation, &words(&moved, widths), out_width).expect("defined");
            let changed = (0..out_width)
                .find(|check| out.contains(*check) && byte(value, *check) != byte(base, *check));
            assert_eq!(
                changed, None,
                "{operation:?}: output byte moved with input {index} byte {at}"
            );
        }
    }

    /// For one operation and rule over the cases: a demanded output byte
    /// depends on no input byte the rule's backward reading leaves out.
    fn holds(
        rule: Rule,
        operation: Operation,
        widths: &[u32],
        out_width: u32,
        cases: &[[u128; 2]],
    ) {
        for demanded in 1..(1u64 << out_width) {
            let out = ByteMask::Bytes(demanded);
            let reads = (0..widths.len())
                .map(|index| rule.backward(index, out).expect("an input the rule names"))
                .collect::<Vec<_>>();
            for case in cases {
                unchanged_outside(
                    (operation, widths, out_width),
                    out,
                    &reads,
                    &case[..widths.len()],
                );
            }
        }
    }

    /// Each rule against the machine (`r2il::eval`): a demanded output byte
    /// depends on no input byte the rule's backward reading leaves out.
    #[test]
    fn every_rule_reads_what_the_machine_computes_from() {
        let pairs = (0u128..=0xffff)
            .step_by(0x3d)
            .map(|v| [v, v.rotate_left(7) & 0xffff])
            .collect::<Vec<_>>();
        holds(Rule::Copy, Operation::Copy, &[2], 2, &pairs);
        holds(
            Rule::Extend {
                sign: false,
                from: 1,
            },
            Operation::ZExt,
            &[1],
            2,
            &pairs,
        );
        holds(
            Rule::Extend {
                sign: true,
                from: 1,
            },
            Operation::SExt,
            &[1],
            2,
            &pairs,
        );
        holds(
            Rule::Slice { offset: 1 },
            Operation::Subpiece { offset: 1 },
            &[2],
            1,
            &pairs,
        );
        holds(
            Rule::Concat { lo_bytes: 1 },
            Operation::Piece,
            &[1, 1],
            2,
            &pairs,
        );
        holds(
            Rule::Lanewise { cleared: [0; 2] },
            Operation::Or,
            &[2, 2],
            2,
            &pairs,
        );
        holds(
            Rule::Lanewise { cleared: [0; 2] },
            Operation::Xor,
            &[2, 2],
            2,
            &pairs,
        );
        holds(
            Rule::Lanewise { cleared: [0; 2] },
            Operation::And,
            &[2, 2],
            2,
            &pairs,
        );
        for operation in [Operation::Add, Operation::Sub, Operation::Mult] {
            holds(Rule::LowClosed, operation, &[2, 2], 2, &pairs);
        }
        // `x & 0x00ff`: the constant clears x's high byte.
        let masked = pairs.iter().map(|[v, _]| [*v, 0x00ff]).collect::<Vec<_>>();
        holds(
            Rule::Lanewise { cleared: [0b10, 0] },
            Operation::And,
            &[2, 2],
            2,
            &masked,
        );
    }

    /// `forward` names an output byte exactly where `backward` of that byte reads one of the bytes.
    #[test]
    fn a_rule_read_forward_is_the_rule_read_backward_turned_round() {
        let shift = |bytes, sign| Rule::ShiftDown {
            bytes,
            sign,
            width: 4,
        };
        let rules: &[(Rule, &[u32], u32)] = &[
            (Rule::Copy, &[4], 4),
            (
                Rule::Extend {
                    sign: false,
                    from: 2,
                },
                &[2],
                4,
            ),
            (
                Rule::Extend {
                    sign: true,
                    from: 2,
                },
                &[2],
                4,
            ),
            (Rule::Slice { offset: 1 }, &[4], 2),
            (Rule::Concat { lo_bytes: 1 }, &[3, 1], 4),
            (
                Rule::Insert {
                    first: 1,
                    lane_bytes: 2,
                },
                &[4, 2, 1],
                4,
            ),
            (
                Rule::Lanewise {
                    cleared: [0b10, 0b100],
                },
                &[4, 4],
                4,
            ),
            (Rule::LowClosed, &[4, 4], 4),
            (Rule::ShiftUp { bytes: 1 }, &[4, 1], 4),
            (shift(1, false), &[4, 1], 4),
            (shift(1, true), &[4, 1], 4),
            (Rule::Whole, &[4, 4], 4),
        ];
        let each = (rules.iter()).flat_map(|(rule, inputs, width)| {
            (inputs.iter().enumerate()).map(move |(index, size)| (rule, index, *size, *width))
        });
        for (rule, index, size, width) in each {
            for mask in 0..1u64 << size {
                let read = ByteMask::Bytes(mask);
                let expected = turned_round(rule, index, read, width);
                let found = rule.forward(index, read, size, width);
                assert_eq!(found, expected, "{rule:?} {index} {mask:b}");
            }
            assert_eq!(
                rule.forward(index, ByteMask::All, size, width),
                rule.forward(index, ByteMask::whole(size), size, width),
                "{rule:?} {index}"
            );
        }
    }

    /// The output bytes whose backward reading of input `index` meets `read`.
    fn turned_round(rule: &Rule, index: usize, read: ByteMask, width: u32) -> ByteMask {
        let reads = |byte: &u32| {
            let of = rule.backward(index, ByteMask::Bytes(1 << byte));
            !of.expect("an input").intersection(read).is_empty()
        };
        let bytes = (0..width).filter(reads);
        ByteMask::Bytes(bytes.fold(0, |all, byte| all | 1 << byte))
    }

    /// A shift by a constant whole number of bytes (one, and none, of a two-byte value) reads only
    /// the bytes it moves into the demanded ones, against the machine (`r2il::eval`).
    #[test]
    fn a_constant_byte_shift_reads_only_the_bytes_it_moves() {
        let values = (0u128..=0xffff).step_by(0x3d);
        for (bytes, count) in [(1, 8), (0, 0)] {
            let shifted = values.clone().map(|v| [v, count]).collect::<Vec<_>>();
            holds(
                Rule::ShiftUp { bytes },
                Operation::Left,
                &[2, 1],
                2,
                &shifted,
            );
            for (sign, operation) in [(false, Operation::Right), (true, Operation::SRight)] {
                let rule = Rule::ShiftDown {
                    bytes,
                    sign,
                    width: 2,
                };
                holds(rule, operation, &[2, 1], 2, &shifted);
            }
        }
    }

    /// A count is read at its own width, as the machine reads it: a one-byte `0x108` shifts by one
    /// byte, and a one-byte `0x10c` by twelve bits, which no byte rule describes.
    #[test]
    fn a_shift_count_is_read_at_its_width() {
        let shift = |count: u64, size: u32| {
            let op = SSAOp::IntLeft {
                dst: (8, None),
                a: (8, None),
                b: (size, Some(count)),
            };
            rule(&op, |&fact| fact)
        };
        assert_eq!(shift(0x108, 1), Rule::ShiftUp { bytes: 1 });
        assert_eq!(shift(0x10c, 1), Rule::Whole);
        assert_eq!(shift(0x100, 1), Rule::ShiftUp { bytes: 0 });
    }

    /// An add read in its low byte reads only the inputs' low bytes; read in byte 1, bytes 0 and 1.
    #[test]
    fn a_low_closed_operation_reads_no_byte_above_the_highest_read() {
        assert_eq!(
            Rule::LowClosed.backward(0, ByteMask::Bytes(0b1)),
            Some(ByteMask::Bytes(0b1))
        );
        assert_eq!(
            Rule::LowClosed.backward(1, ByteMask::Bytes(0b10)),
            Some(ByteMask::Bytes(0b11))
        );
        assert_eq!(
            Rule::LowClosed.backward(0, ByteMask::All),
            Some(ByteMask::All)
        );
    }
}
