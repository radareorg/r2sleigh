//! An instruction's temporaries at offsets its own operations decide (ROADMAP D36).

use crate::{R2ILOp, SpaceId, Varnode};

/// A sorted map over one instruction's temporaries: inline up to `INLINE` entries, a `Vec` past
/// them. Sleigh instructions hold about two, where a `BTreeMap` allocates and chases a node (D788).
#[derive(Debug, Clone)]
pub struct InstructionMap<K, V> {
    inline: [(K, V); INLINE],
    len: usize,
    spilled: Vec<(K, V)>,
}

/// The entries an [`InstructionMap`] holds without allocating.
const INLINE: usize = 16;

impl<K: Ord + Copy + Default, V: Copy + Default> Default for InstructionMap<K, V> {
    fn default() -> Self {
        Self {
            inline: [(K::default(), V::default()); INLINE],
            len: 0,
            spilled: Vec::new(),
        }
    }
}

impl<K: Ord + Copy + Default, V: Copy + Default> InstructionMap<K, V> {
    /// The entries in key order.
    pub fn entries(&self) -> &[(K, V)] {
        if self.spilled.is_empty() {
            &self.inline[..self.len]
        } else {
            &self.spilled
        }
    }

    /// How many entries have a key below `key`: `O(log n)`.
    pub fn rank(&self, key: &K) -> usize {
        self.entries().partition_point(|(at, _)| at < key)
    }

    pub fn get(&self, key: &K) -> Option<V> {
        let entries = self.entries();
        let found = entries.get(self.rank(key))?;
        (found.0 == *key).then_some(found.1)
    }

    /// Set `key` to `value`, or keep the value it holds and return it.
    pub fn get_or_insert(&mut self, key: K, value: impl FnOnce() -> V) -> V {
        let at = self.rank(&key);
        if let Some(&(held, existing)) = self.entries().get(at)
            && held == key
        {
            return existing;
        }
        let value = value();
        self.insert_at(at, (key, value));
        value
    }

    /// Set `key` to `value`, replacing what it held.
    pub fn insert(&mut self, key: K, value: V) {
        let at = self.rank(&key);
        match self.entries().get(at) {
            Some(&(held, _)) if held == key => self.entries_mut()[at].1 = value,
            _ => self.insert_at(at, (key, value)),
        }
    }

    fn entries_mut(&mut self) -> &mut [(K, V)] {
        if self.spilled.is_empty() {
            &mut self.inline[..self.len]
        } else {
            &mut self.spilled
        }
    }

    fn insert_at(&mut self, at: usize, entry: (K, V)) {
        if !self.spilled.is_empty() {
            self.spilled.insert(at, entry);
        } else if self.len < INLINE {
            self.inline.copy_within(at..self.len, at + 1);
            self.inline[at] = entry;
            self.len += 1;
        } else {
            self.spilled.extend_from_slice(&self.inline);
            self.spilled.insert(at, entry);
        }
    }
}

/// Lay out one instruction's temporaries by first appearance, each after the last, or refuse overlapping ones
/// untouched: the offset depends on the operations, never on Sleigh's allocator, which a spec edit renumbers. `O(n log t + t²)`, t small.
pub fn number_temporaries(ops: &mut [R2ILOp]) -> Result<(), TemporariesOverlap> {
    let mut placed: InstructionMap<(u64, u32), u64> = InstructionMap::default();
    let mut next = 0u64;
    let temporaries = ops
        .iter()
        .flat_map(|op| op.inputs().chain(op.output()))
        .filter(|varnode| varnode.space == SpaceId::Unique);
    for varnode in temporaries {
        placed.get_or_insert((varnode.offset, varnode.size), || {
            let at = next;
            next += u64::from(varnode.size.max(1));
            at
        });
    }
    disjoint(placed.entries().iter().map(|(key, _)| key))?;
    let place = |varnode: &mut Varnode| {
        if varnode.space == SpaceId::Unique {
            varnode.offset = placed
                .get(&(varnode.offset, varnode.size))
                .expect("every temporary was placed");
        }
    };
    for op in ops {
        op.inputs_mut().for_each(place);
        op.output_mut().into_iter().for_each(place);
    }
    Ok(())
}

/// Two of one instruction's temporaries that share a byte, which no layout keeps apart and together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemporariesOverlap {
    pub first: Varnode,
    pub second: Varnode,
}

impl std::fmt::Display for TemporariesOverlap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (first, second) = (&self.first, &self.second);
        write!(
            f,
            "temporaries {:#x}:{} and {:#x}:{} overlap",
            first.offset, first.size, second.offset, second.size
        )
    }
}

impl std::error::Error for TemporariesOverlap {}

/// Whether no two temporaries share a byte, which makes the layout a renaming (`whole_unique_reads`).
fn disjoint<'a>(sorted: impl Iterator<Item = &'a (u64, u32)>) -> Result<(), TemporariesOverlap> {
    let mut furthest: Option<(u64, u32)> = None;
    let end = |(offset, size): (u64, u32)| offset + u64::from(size.max(1));
    for &(offset, size) in sorted {
        if let Some(reach) = furthest.filter(|&reach| offset < end(reach)) {
            return Err(TemporariesOverlap {
                first: Varnode::unique(reach.0, reach.1),
                second: Varnode::unique(offset, size),
            });
        }
        if furthest.is_none_or(|reach| end((offset, size)) > end(reach)) {
            furthest = Some((offset, size));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_instruction_map_keeps_key_order_inline_and_past_it() {
        let mut map = InstructionMap::<u64, u32>::default();
        for key in (0..2 * INLINE as u64).rev() {
            map.insert(key, 1);
            map.insert(key, key as u32);
            assert_eq!(map.get(&key), Some(key as u32));
        }
        let keys = map
            .entries()
            .iter()
            .map(|(key, _)| *key)
            .collect::<Vec<_>>();
        assert_eq!(keys, (0..2 * INLINE as u64).collect::<Vec<_>>());
        assert!(
            map.entries()
                .iter()
                .all(|(key, value)| *key == u64::from(*value))
        );
        assert_eq!(map.get_or_insert(3, || 99), 3);
        assert_eq!(map.get(&(2 * INLINE as u64)), None);
    }

    fn ops(base: u64) -> Vec<R2ILOp> {
        vec![
            R2ILOp::IntAnd {
                dst: Varnode::unique(base + 0x300, 8),
                a: Varnode::register(0, 8),
                b: Varnode::register(0, 8),
            },
            R2ILOp::IntAnd {
                dst: Varnode::unique(base, 1),
                a: Varnode::unique(base + 0x300, 8),
                b: Varnode::constant(1, 8),
            },
            R2ILOp::Copy {
                dst: Varnode::register(8, 1),
                src: Varnode::unique(base, 1),
            },
        ]
    }

    #[test]
    fn offsets_follow_first_appearance_not_the_allocator() {
        let mut low = ops(0x1000);
        let mut high = ops(0xe1100);
        number_temporaries(&mut low).expect("disjoint");
        number_temporaries(&mut high).expect("disjoint");
        assert_eq!(format!("{low:?}"), format!("{high:?}"));
        assert_eq!(low[0].output(), Some(&Varnode::unique(0, 8)));
        assert_eq!(low[1].output(), Some(&Varnode::unique(8, 1)));
        assert_eq!(
            low[2].inputs().collect::<Vec<_>>(),
            [&Varnode::unique(8, 1)]
        );
    }

    #[test]
    fn overlapping_temporaries_refuse_and_stay_as_they_are() {
        // A local loop reads bytes 4..8 of the eight-byte write that follows it in op order.
        let lifted = vec![
            R2ILOp::Copy {
                dst: Varnode::register(0, 4),
                src: Varnode::unique(0x104, 4),
            },
            R2ILOp::Copy {
                dst: Varnode::unique(0x100, 8),
                src: Varnode::register(8, 8),
            },
            R2ILOp::CBranch {
                target: Varnode::constant(-2i64 as u64, 8),
                cond: Varnode::register(16, 1),
            },
        ];
        let mut ops = lifted.clone();
        let overlap = TemporariesOverlap {
            first: Varnode::unique(0x100, 8),
            second: Varnode::unique(0x104, 4),
        };
        assert_eq!(number_temporaries(&mut ops), Err(overlap));
        assert_eq!(ops, lifted);
    }
}
