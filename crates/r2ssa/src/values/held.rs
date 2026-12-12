//! What a guard environment holds, as a persistent treap: an environment starts from its parent's
//! set and changes a few classes, so it shares the rest (doc/ssa.md, "Branch assumptions").

use std::sync::Arc;

use crate::ValueId;
use crate::strided::StridedInterval;

/// A narrowed range per copy class; a class absent is not narrowed. Each class's priority is a
/// fixed hash of it, so one set has one shape, and an operation copies only what it changes.
#[derive(Clone, Default)]
pub(super) struct Held(Tree);

type Tree = Option<Arc<Node>>;

struct Node {
    class: ValueId,
    range: StridedInterval,
    left: Tree,
    right: Tree,
}

/// A class's place in the heap order: a bijection of its id, so no two classes tie.
#[cfg_attr(test, mutants::skip)] // Any injective order is a treap's; a shift's direction moves only the shape.
fn priority(class: ValueId) -> u64 {
    let mut z = u64::from(class.0).wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Whether `a` sits above `b` in the heap order.
#[cfg_attr(test, mutants::skip)] // Two classes never tie (`priorities_never_tie`), so `>` and `>=` agree.
fn outranks(a: ValueId, b: ValueId) -> bool {
    priority(a) > priority(b)
}

fn same(left: &Tree, right: &Tree) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => Arc::ptr_eq(left, right),
        (None, None) => true,
        _ => false,
    }
}

/// `node` with these children and range, or `node` itself where nothing changed.
fn rebuilt(node: &Arc<Node>, range: StridedInterval, left: Tree, right: Tree) -> Tree {
    if range == node.range && same(&left, &node.left) && same(&right, &node.right) {
        return Some(Arc::clone(node));
    }
    Some(Arc::new(Node {
        class: node.class,
        range,
        left,
        right,
    }))
}

/// The classes below `class`, its range if held, and the classes above.
fn split(tree: &Tree, class: ValueId) -> (Tree, Option<StridedInterval>, Tree) {
    let Some(node) = tree else {
        return (None, None, None);
    };
    match class.cmp(&node.class) {
        std::cmp::Ordering::Equal => (node.left.clone(), Some(node.range), node.right.clone()),
        std::cmp::Ordering::Less => {
            let (below, found, above) = split(&node.left, class);
            let right = node.right.clone();
            (below, found, rebuilt(node, node.range, above, right))
        }
        std::cmp::Ordering::Greater => {
            let (below, found, above) = split(&node.right, class);
            let left = node.left.clone();
            (rebuilt(node, node.range, left, below), found, above)
        }
    }
}

/// Two trees, every class of `below` less than every class of `above`, as one.
fn merge(below: Tree, above: Tree) -> Tree {
    match (below, above) {
        (None, tree) | (tree, None) => tree,
        (Some(low), Some(high)) => match outranks(low.class, high.class) {
            true => {
                let right = merge(low.right.clone(), Some(Arc::clone(&high)));
                rebuilt(&low, low.range, low.left.clone(), right)
            }
            false => {
                let left = merge(Some(Arc::clone(&low)), high.left.clone());
                rebuilt(&high, high.range, left, high.right.clone())
            }
        },
    }
}

/// What both hold of a class each holds, joined; equal widths only. `join(x, x)` is `x` for every
/// canonical interval, so a shared subtree is its own join.
fn join(ours: &Tree, theirs: &Tree) -> Tree {
    let (Some(a), Some(b)) = (ours, theirs) else {
        return None;
    };
    if Arc::ptr_eq(a, b) {
        return ours.clone();
    }
    // The root is the class of highest priority, so split the other side by it.
    let (top, other) = match priority(a.class) >= priority(b.class) {
        true => (a, theirs),
        false => (b, ours),
    };
    let (below, found, above) = split(other, top.class);
    let left = join(&top.left, &below);
    let right = join(&top.right, &above);
    match found.filter(|range| range.width_bits() == top.range.width_bits()) {
        Some(range) => rebuilt(top, top.range.join(&range), left, right),
        None => merge(left, right),
    }
}

/// What either holds, met where both hold one of a width; `ours` where the widths differ.
/// `meet(x, x)` is `x` (Kani: `eight_bit_meet_with_itself_is_itself`).
fn meet(ours: &Tree, theirs: &Tree) -> Tree {
    let (Some(a), Some(b)) = (ours, theirs) else {
        return ours.clone().or_else(|| theirs.clone());
    };
    if Arc::ptr_eq(a, b) {
        return ours.clone();
    }
    match priority(a.class) >= priority(b.class) {
        true => {
            let (below, found, above) = split(theirs, a.class);
            let range = match found {
                Some(range) if range.width_bits() == a.range.width_bits() => a.range.meet(&range),
                _ => a.range,
            };
            rebuilt(a, range, meet(&a.left, &below), meet(&a.right, &above))
        }
        // `b`'s class outranks every class of `ours`, so `ours` does not hold it.
        false => {
            let (below, _, above) = split(ours, b.class);
            rebuilt(b, b.range, meet(&below, &b.left), meet(&above, &b.right))
        }
    }
}

fn equal(left: &Tree, right: &Tree) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            Arc::ptr_eq(a, b)
                || (a.class == b.class
                    && a.range == b.range
                    && equal(&a.left, &b.left)
                    && equal(&a.right, &b.right))
        }
        _ => false,
    }
}

impl Held {
    pub(super) fn get(&self, class: ValueId) -> Option<&StridedInterval> {
        let mut at = &self.0;
        while let Some(node) = at {
            at = match class.cmp(&node.class) {
                std::cmp::Ordering::Equal => return Some(&node.range),
                std::cmp::Ordering::Less => &node.left,
                std::cmp::Ordering::Greater => &node.right,
            };
        }
        None
    }

    /// `O(log n)`, copying one path.
    pub(super) fn insert(&mut self, class: ValueId, range: StridedInterval) {
        let (below, _, above) = split(&self.0, class);
        let node = Some(Arc::new(Node {
            class,
            range,
            left: None,
            right: None,
        }));
        self.0 = merge(merge(below, node), above);
    }

    /// What both hold of a class each holds; a class one leaves unnarrowed is unnarrowed.
    /// `O(d log n)` for `d` classes the two do not share a subtree over.
    pub(super) fn join(&self, other: &Self) -> Self {
        Self(join(&self.0, &other.0))
    }

    /// What either holds, met where both do. Cost as `join`.
    pub(super) fn meet(&self, other: &Self) -> Self {
        Self(meet(&self.0, &other.0))
    }

    /// Every class held and its range, ascending.
    fn entries(&self) -> Vec<(ValueId, StridedInterval)> {
        let (mut entries, mut pending, mut at) = (Vec::new(), Vec::new(), self.0.as_ref());
        while at.is_some() || !pending.is_empty() {
            while let Some(node) = at {
                pending.push(node);
                at = node.left.as_ref();
            }
            if let Some(node) = pending.pop() {
                entries.push((node.class, node.range));
                at = node.right.as_ref();
            }
        }
        entries
    }
}

impl PartialEq for Held {
    fn eq(&self, other: &Self) -> bool {
        equal(&self.0, &other.0)
    }
}

impl Eq for Held {}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map().entries(self.entries()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The old sorted-vector environment, the oracle.
    #[derive(Clone, Default, Debug, PartialEq)]
    struct Flat(Vec<(ValueId, StridedInterval)>);

    impl Flat {
        fn get(&self, class: ValueId) -> Option<&StridedInterval> {
            let at = self
                .0
                .binary_search_by_key(&class, |(class, _)| *class)
                .ok()?;
            Some(&self.0[at].1)
        }

        fn insert(&mut self, class: ValueId, range: StridedInterval) {
            match self.0.binary_search_by_key(&class, |(class, _)| *class) {
                Ok(at) => self.0[at].1 = range,
                Err(at) => self.0.insert(at, (class, range)),
            }
        }

        fn join(&self, other: &Self) -> Self {
            let both = self.0.iter().filter_map(|(class, range)| {
                let theirs = other.get(*class)?;
                (theirs.width_bits() == range.width_bits()).then(|| (*class, range.join(theirs)))
            });
            Self(both.collect())
        }

        fn meet(&self, other: &Self) -> Self {
            let mut met = self.clone();
            for (class, theirs) in &other.0 {
                let range = match met.get(*class) {
                    Some(ours) if ours.width_bits() == theirs.width_bits() => ours.meet(theirs),
                    Some(ours) => *ours,
                    None => *theirs,
                };
                met.insert(*class, range);
            }
            met
        }
    }

    /// An environment prints as the map it holds, in class order.
    #[test]
    fn an_environment_prints_its_classes() {
        let mut held = Held::default();
        held.insert(ValueId(3), StridedInterval::constant(8, 3));
        held.insert(ValueId(1), StridedInterval::constant(8, 1));
        let map = held
            .entries()
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(format!("{held:?}"), format!("{map:?}"));
        assert_eq!(map.len(), 2);
    }

    /// No two classes share a priority, so a set has one shape.
    #[test]
    fn priorities_never_tie() {
        let drawn = (0..1u32 << 16).map(|class| priority(ValueId(class)));
        assert_eq!(
            drawn.collect::<std::collections::BTreeSet<_>>().len(),
            1 << 16
        );
    }

    /// A join or meet with a copy holding the same ranges hands back the original nodes, so later
    /// operations on the two still meet shared subtrees.
    #[test]
    fn an_unchanged_operation_keeps_the_nodes() {
        let mut held = Held::default();
        for class in 0..64 {
            held.insert(
                ValueId(class),
                StridedInterval::constant(8, u64::from(class)),
            );
        }
        let mut copy = held.clone();
        copy.insert(ValueId(17), StridedInterval::constant(8, 17));
        let root = |held: &Held| held.0.clone().expect("a held class");
        for result in [held.join(&copy), held.meet(&copy), copy.join(&held)] {
            assert!(
                Arc::ptr_eq(&root(&result), &root(&held))
                    || Arc::ptr_eq(&root(&result), &root(&copy))
            );
            assert_eq!(result, held);
        }
        assert!(
            !Arc::ptr_eq(&root(&copy), &root(&held)),
            "the insert copied its path"
        );
    }

    /// The solver's next pseudo-random draw below a bound.
    fn draw(seed: &mut u64, bound: u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed % bound
    }

    /// One drawn range of a drawn width.
    fn range(seed: &mut u64) -> StridedInterval {
        let width = [8, 16][draw(seed, 2) as usize];
        let low = draw(seed, 40);
        match draw(seed, 3) {
            0 => StridedInterval::constant(width, low),
            1 => StridedInterval::strided(width, 1 + draw(seed, 4), low, low + draw(seed, 60)),
            _ => StridedInterval::bottom(width),
        }
    }

    /// Environments built by the solver's moves -- copy a parent, insert, join, meet -- hold
    /// what the sorted vectors held, compare as they compared, and keep one shape per set.
    #[test]
    fn the_treap_answers_as_the_sorted_environment() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        for _ in 0..300 {
            let mut pool = vec![(Held::default(), Flat::default())];
            for _ in 0..40 {
                let (mut held, mut flat) =
                    pool[draw(&mut seed, pool.len() as u64) as usize].clone();
                let pick = draw(&mut seed, 4);
                let (other, other_flat) = pool[draw(&mut seed, pool.len() as u64) as usize].clone();
                (held, flat) = match pick {
                    0 => (held.join(&other), flat.join(&other_flat)),
                    1 => (held.meet(&other), flat.meet(&other_flat)),
                    _ => (held, flat),
                };
                for _ in 0..u64::from(pick >= 2) * (1 + draw(&mut seed, 4)) {
                    let (class, range) = (ValueId(draw(&mut seed, 12) as u32), range(&mut seed));
                    held.insert(class, range);
                    flat.insert(class, range);
                }
                assert_eq!(held.entries(), flat.0);
                let equal = pool
                    .iter()
                    .map(|(other, other_flat)| ((held == *other), (flat == *other_flat)));
                assert!(equal.into_iter().all(|(treap, sorted)| treap == sorted));
                pool.push((held, flat));
            }
        }
    }
}
