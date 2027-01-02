//! The low bytes of a register where paths meet: a path tests the low byte of its own value, and the
//! merge names only the whole register (doc/adr-frame-model.md, "Low bytes at a merge").

use crate::dense::IdMap;
use crate::domtree::DomTree;
use crate::graph::{BlockId, SsaGraph};
use crate::op::SSAOp;
use crate::reload::Join;
use crate::{InstPayload, ValueId};

/// A low part of a value, ordered by size, then by the value it is the low bytes of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Lane {
    size: u32,
    /// The value with every copy, extension and low part taken off.
    whole: ValueId,
    part: ValueId,
}

/// The low parts of a function's values, by size, then by the value each is the low bytes of.
pub(crate) struct Lanes {
    /// Ascending.
    lanes: Vec<Lane>,
}

/// What each value was last found to be the low bytes of, and the size it was found for.
type Seen = [Option<(u32, ValueId)>];

/// What `value` is a copy, an extension or the low bytes of, as far as its low `size` bytes go: O(1)
/// amortised over the values asked for one size, since a definition chain with no phi never returns.
fn whole_of(graph: &SsaGraph, seen: &mut Seen, value: ValueId, size: u32) -> ValueId {
    let (mut at, mut path) = (value, Vec::new());
    let whole = loop {
        if let Some((_, whole)) = seen[at.0 as usize].filter(|(known, _)| *known == size) {
            break whole;
        }
        path.push(at);
        let inner = (graph.def_inst(at)).and_then(|inst| match graph.op(inst)? {
            SSAOp::Copy { src, .. } | SSAOp::Subpiece { src, offset: 0, .. } => Some(*src),
            SSAOp::IntZExt { src, .. } | SSAOp::IntSExt { src, .. } => {
                (graph.var(*src).size >= size).then_some(*src)
            }
            _ => None,
        });
        match inner {
            Some(inner) => at = inner,
            None => break at,
        }
    };
    for passed in path {
        seen[passed.0 as usize] = Some((size, whole));
    }
    whole
}

impl Lanes {
    /// The low 1, 2 and 4 bytes read of each value, and each merge's that an edge brings a part for:
    /// O(V for each size + L log L + edges into the merges read, each with the lanes of what it brings).
    pub(crate) fn of(graph: &SsaGraph, domtree: &DomTree) -> (Self, Vec<Join>) {
        let low = |inst: &crate::graph::GraphInst| match &inst.payload {
            InstPayload::Op(SSAOp::Subpiece { src, offset: 0, .. })
                if graph.var(*src).size <= 8 =>
            {
                let part = inst.output?;
                let (size, whole) = (graph.var(part).size, *src);
                Some(Lane { size, whole, part })
            }
            _ => None,
        };
        let mut lanes = graph.insts.iter().filter_map(low).collect::<Vec<_>>();
        lanes.sort_unstable();
        let mut joins = Vec::new();
        let mut all = Vec::with_capacity(lanes.len());
        let mut seen = vec![None; graph.values.len()];
        for sized in lanes.chunk_by_mut(|left, right| left.size == right.size) {
            let size = sized[0].size;
            for lane in sized.iter_mut() {
                lane.whole = whole_of(graph, &mut seen, lane.whole, size);
            }
            sized.sort_unstable();
            for read in sized.chunk_by(|left, right| left.whole == right.whole) {
                joins.extend(merged(graph, domtree, sized, &mut seen, read));
            }
            all.extend_from_slice(sized);
        }
        (Self { lanes: all }, joins)
    }

    /// Each lane by the first of the same bytes, or by the value itself where that is as narrow: one
    /// value, so what a branch proves of one it proves of all.
    pub(crate) fn same(&self, graph: &SsaGraph) -> IdMap<ValueId, ValueId> {
        let mut same = IdMap::new(graph.values.len());
        for equal in (self.lanes)
            .chunk_by(|left, right| (left.size, left.whole) == (right.size, right.whole))
        {
            let Lane { size, whole, part } = equal[0];
            let (first, rest) = match graph.var(whole).size == size {
                true => (whole, equal),
                false => (part, &equal[1..]),
            };
            for lane in rest {
                same.insert(lane.part, first);
            }
        }
        same
    }
}

/// The join at the merge the lanes `read` are the low bytes of: each edge brings its own lane where one is
/// computed on every way to it, what it extends where that is as narrow, else its whole value.
fn merged(
    graph: &SsaGraph,
    domtree: &DomTree,
    sized: &[Lane],
    seen: &mut Seen,
    read: &[Lane],
) -> Option<Join> {
    let Lane { size, whole, .. } = read[0];
    let inst = graph.inst(graph.def_inst(whole)?)?;
    let InstPayload::Phi { predecessors } = &inst.payload else {
        return None;
    };
    let addr = |block: BlockId| graph.blocks[block.0 as usize].addr;
    let mut parted = false;
    let sources = (graph.inputs(inst.id).iter().zip(predecessors))
        .map(|(value, from)| {
            let whole = whole_of(graph, seen, *value, size);
            let first = sized.partition_point(|lane| lane.whole < whole);
            let own = sized[first..].iter().take_while(|lane| lane.whole == whole);
            let computed = |lane: &&Lane| {
                let inst = graph.def_inst(lane.part).and_then(|inst| graph.inst(inst));
                inst.is_some_and(|inst| domtree.dominates(addr(inst.block), addr(*from)))
            };
            // An extension of a value this narrow has that value as its low bytes.
            let narrow = (graph.var(whole).size == size).then_some(whole);
            let lane = narrow.or_else(|| own.into_iter().find(computed).map(|lane| lane.part));
            parted |= lane.is_some();
            (*from, lane.unwrap_or(*value))
        })
        .collect();
    parted.then(|| Join {
        block: inst.block,
        sources,
        readers: read.iter().map(|lane| lane.part).collect(),
    })
}
