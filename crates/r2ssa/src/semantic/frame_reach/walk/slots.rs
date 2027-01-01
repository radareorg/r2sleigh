//! The stores of a frame slot that reach each of its loads, as a merge has its operands
//! (doc/adr-frame-model.md, "Sources of a load").

use crate::dense::{Csr, DenseId, IdMap, Node};
use crate::value_table::VarId;

/// What reaches a load: a store of a frame address, and a store of anything else or the slot's
/// value at entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Sources {
    pub(super) address: bool,
    pub(super) other: bool,
}

impl Sources {
    pub(super) const ADDRESS: Self = Self {
        address: true,
        other: false,
    };
    pub(super) const OTHER: Self = Self {
        address: false,
        other: true,
    };
    const BOTH: Self = Self {
        address: true,
        other: true,
    };

    const fn join(self, other: Self) -> Self {
        Self {
            address: self.address || other.address,
            other: self.other || other.other,
        }
    }
}

/// One access of the slot, by its block and its index there: a store writes the whole slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    Store(Sources),
    Load(VarId),
}

/// The blocks in reverse postorder, each one's successors and predecessors, and the entry block.
#[derive(Clone, Copy)]
pub(super) struct Flow<'a> {
    pub(super) order: &'a [Node],
    pub(super) successors: &'a Csr<Node, Node>,
    pub(super) predecessors: &'a Csr<Node, Node>,
    pub(super) root: Option<Node>,
}

/// Each load's sources: the last store before it on some path, or the entry where a path has none.
/// Two bits per block that only rise: `O(blocks + edges + steps log steps)`.
pub(super) fn sources(
    flow: Flow<'_>,
    mut steps: Vec<(Node, usize, Step)>,
) -> Vec<(VarId, Sources)> {
    let Flow {
        order,
        successors,
        predecessors,
        root,
    } = flow;
    steps.sort_by_key(|(node, index, _)| (node.index(), *index));
    let mut leaves = IdMap::<Node, Sources>::new(successors.len());
    for (node, _, step) in &steps {
        if let Step::Store(stored) = step {
            leaves.insert(*node, *stored);
        }
    }
    let entering = |node: Node, cells: &IdMap<Node, Sources>| {
        let entry = match root {
            Some(root) if root != node => Sources::default(),
            _ => Sources::OTHER,
        };
        (predecessors.get(node).iter())
            .filter_map(|from| cells.get(*from))
            .fold(entry, |joined, from| joined.join(*from))
    };
    let start = Sources::default();
    let solved = crate::fixpoint::sparse(
        "slot-sources",
        2,
        order,
        successors,
        start,
        |node, cells| (leaves.get(node).copied()).unwrap_or_else(|| entering(node, cells)),
    );
    let mut found = Vec::new();
    let mut held = (None, Sources::BOTH);
    for (node, _, step) in &steps {
        if held.0 != Some(*node) {
            let entered = (solved.as_ref()).map_or(Sources::BOTH, |cells| entering(*node, cells));
            held = (Some(*node), entered);
        }
        match step {
            Step::Store(stored) => held.1 = *stored,
            Step::Load(dst) => found.push((*dst, held.1)),
        }
    }
    found
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// What the definition says reaches the step at `at`: every path back from it, block by block,
    /// to the nearest store or past the entry.
    pub(in super::super) fn by_paths(
        edges: &[(usize, usize)],
        steps: &[(Node, usize, Step)],
        load: (usize, usize),
    ) -> Sources {
        let last = |node: usize, before: usize| {
            let here = steps.iter().filter(|(at, index, step)| {
                at.index() == node && *index < before && matches!(step, Step::Store(_))
            });
            here.max_by_key(|(_, index, _)| *index)
        };
        let mut found = Sources::default();
        let mut seen = std::collections::BTreeSet::new();
        let mut pending = vec![load];
        while let Some((node, before)) = pending.pop() {
            if let Some((_, _, Step::Store(stored))) = last(node, before) {
                found = found.join(*stored);
                continue;
            }
            if node == 0 {
                found = found.join(Sources::OTHER);
            }
            let from = edges.iter().filter(|(_, to)| *to == node);
            let new = from.filter(|(from, _)| seen.insert(*from));
            pending.extend(new.map(|(from, _)| (*from, usize::MAX)));
        }
        found
    }

    /// A repeatable draw of a number below its argument.
    pub(in super::super) fn drawn() -> impl FnMut(usize) -> usize {
        let mut state = 1u64;
        move |below| {
            state = (state.wrapping_mul(6_364_136_223_846_793_005))
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) as usize % below
        }
    }

    /// The flow names what the definition names, on 400 drawn graphs of one to eight blocks with
    /// loops, joins and entry edges, a slot stored and loaded up to sixteen times.
    #[test]
    fn a_loads_sources_are_the_last_stores_on_every_path_to_it() {
        let mut draw = drawn();
        let mut seen = [0usize; 3];
        for _ in 0..400 {
            let count = 1 + draw(8);
            // A chain reaches every block; the drawn edges add joins and loops.
            let mut edges = (1..count).map(|to| (to - 1, to)).collect::<Vec<_>>();
            edges.extend((0..draw(8)).map(|_| (draw(count), draw(count))));
            edges.sort_unstable();
            edges.dedup();
            let steps = (0..draw(17)).map(|index| {
                let step = match draw(4) {
                    0 => Step::Store(Sources::ADDRESS),
                    1 => Step::Store(Sources::OTHER),
                    _ => Step::Load(VarId::from_index(index)),
                };
                (Node::from_index(draw(count)), index, step)
            });
            let steps = steps.collect::<Vec<_>>();
            let pairs = (edges.iter()).map(|(a, b)| (Node::from_index(*a), Node::from_index(*b)));
            let pairs = pairs.collect::<Vec<_>>();
            let successors = Csr::from_pairs(count, pairs.iter().copied());
            let predecessors = Csr::from_pairs(count, pairs.iter().map(|(a, b)| (*b, *a)));
            let order = (0..count).map(Node::from_index).collect::<Vec<_>>();
            let flow = Flow {
                order: &order,
                successors: &successors,
                predecessors: &predecessors,
                root: order.first().copied(),
            };
            let found = sources(flow, steps.clone());
            let loads = (steps.iter()).filter(|(.., step)| matches!(step, Step::Load(_)));
            assert_eq!(found.len(), loads.count());
            for (dst, held) in found {
                let (node, index, _) = steps[dst.index()];
                let named = by_paths(&edges, &steps, (node.index(), index));
                assert_eq!(held, named, "{dst:?} of {steps:?} over {edges:?}");
                seen[usize::from(held.address) + usize::from(held.other) * 2 - 1] += 1;
            }
        }
        assert!(seen.iter().all(|seen| *seen > 100), "{seen:?}");
    }
}
