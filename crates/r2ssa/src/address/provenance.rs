//! ADDR's lattice (shared-analyses.md §3.2): `Pending` above `Number` (no candidate) and
//! `Bases(S)`, `1 <= |S| <= 2`, both above `Not`; `Bases(S1) <= Bases(S2)` iff `S1 ⊇ S2`.
//! `Number` and `Bases` do not compare, so a candidate never appears or vanishes as cells descend.

/// The most candidate bases one value keeps before it is no address ADDR can name.
pub(crate) const MAX_BASES: usize = 2;

/// The longest strictly descending chain: Pending, each set size stated then assumed, then Not.
pub(crate) const HEIGHT: usize = 2 * MAX_BASES + 1;

/// What a value's address is derived from so far, over candidate bases `B`. `low` marks a fact
/// that rests on nothing being mapped near zero (LOW(12), `Premise::LowUnmapped`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Provenance<B> {
    /// No definition it reads has settled: the optimistic top.
    Pending,
    /// A value no stated base reaches: a number to ADDR, an index in a sum.
    Number { low: bool },
    /// One of these bases, sorted and distinct, `1..=MAX_BASES` of them.
    Bases { set: Vec<B>, low: bool },
    /// Too many candidates, or a merge of a number and an address: no base ADDR can name.
    Not,
}

impl<B: Ord + Clone> Provenance<B> {
    pub(crate) fn one(base: B) -> Self {
        Self::Bases {
            set: vec![base],
            low: false,
        }
    }

    /// The candidates `set` names: `Number` for none, `Not` past [`MAX_BASES`].
    pub(crate) fn of(set: impl IntoIterator<Item = B>, low: bool) -> Self {
        let set = set
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        match set.len() {
            0 => Self::Number { low },
            1..=MAX_BASES => Self::Bases { set, low },
            _ => Self::Not,
        }
    }

    /// The greatest lower bound: the candidates either may be, for a phi or a select.
    pub(crate) fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Pending, held) | (held, Self::Pending) => held.clone(),
            (Self::Not, _) | (_, Self::Not) => Self::Not,
            (Self::Number { low: a }, Self::Number { low: b }) => Self::Number { low: *a || *b },
            (Self::Number { .. }, Self::Bases { .. })
            | (Self::Bases { .. }, Self::Number { .. }) => Self::Not,
            (Self::Bases { set: a, low: p }, Self::Bases { set: b, low: q }) => {
                Self::of(a.iter().chain(b).cloned(), *p || *q)
            }
        }
    }

    /// The value a load reads through this address (T7): one base moves by `step`, a number or
    /// a base `step` refuses reads a number, and an ambiguous address reads no base at all.
    pub(crate) fn through(&self, step: impl FnOnce(&B) -> Option<B>) -> Self {
        match self {
            Self::Pending => Self::Pending,
            Self::Number { low } => Self::Number { low: *low },
            Self::Bases { set, low } => match set.as_slice() {
                [base] => step(base).map_or(Self::Number { low: *low }, |base| Self::Bases {
                    set: vec![base],
                    low: *low,
                }),
                _ => Self::Not,
            },
            Self::Not => Self::Not,
        }
    }

    /// An address sum (T4, Lemma R2): each side's bases displaced by its `step`; `low` where an
    /// operand was ruled out as a base by LOW(12). Pending while no side has a candidate.
    pub(crate) fn sum(
        a: (&Self, impl FnMut(&B) -> Option<B>),
        b: Option<(&Self, impl FnMut(&B) -> Option<B>)>,
        low: bool,
    ) -> Self {
        let mut sum = Sum {
            set: Vec::new(),
            pending: false,
            low,
        };
        let placed = sum.side(a.0, a.1).and_then(|()| match b {
            Some((cell, step)) => sum.side(cell, step),
            None => Some(()),
        });
        match (placed, sum.set.is_empty(), sum.pending) {
            (None, _, _) => Self::Not,
            (Some(()), true, true) => Self::Pending,
            (Some(()), _, _) => Self::of(sum.set, sum.low),
        }
    }

    /// `a - b` (T4'): `a`'s bases displaced by `step` where `b` is a number; two addresses
    /// subtract to a number, and anything else to no base.
    pub(crate) fn difference(a: (&Self, impl FnMut(&B) -> Option<B>), b: &Self) -> Self {
        match (a.0, b) {
            (Self::Pending, _) | (_, Self::Pending) => Self::Pending,
            (_, Self::Number { low }) => Self::sum(a, None::<(&Self, fn(&B) -> Option<B>)>, *low),
            (Self::Bases { low, .. }, Self::Bases { low: other, .. }) => Self::Number {
                low: *low || *other,
            },
            (Self::Number { .. } | Self::Not, Self::Bases { .. }) | (_, Self::Not) => Self::Not,
        }
    }

    /// The lattice order: `self` says no more than `other`.
    #[cfg(any(test, kani))]
    pub(crate) fn below(&self, other: &Self) -> bool {
        match (self, other) {
            (_, Self::Pending) | (Self::Not, _) => true,
            (Self::Number { low: p }, Self::Number { low: q }) => *p || !*q,
            (Self::Bases { set: a, low: p }, Self::Bases { set: b, low: q }) => {
                b.iter().all(|base| a.contains(base)) && (*p || !*q)
            }
            _ => false,
        }
    }
}

/// The candidates a sum has gathered so far.
struct Sum<B> {
    set: Vec<B>,
    pending: bool,
    low: bool,
}

impl<B: Ord + Clone> Sum<B> {
    /// Add one side's bases displaced by `step`; `None` where the side or a step is `Not`.
    fn side(&mut self, cell: &Provenance<B>, mut step: impl FnMut(&B) -> Option<B>) -> Option<()> {
        match cell {
            Provenance::Pending => self.pending = true,
            Provenance::Number { low } => self.low |= *low,
            Provenance::Bases { set, low } => {
                self.low |= *low;
                for base in set {
                    self.set.push(step(base)?);
                }
            }
            Provenance::Not => return None,
        }
        Some(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    //! Lattice laws and monotone transfers over one-byte bases (doc/ssa.md, "Kani").
    use super::Provenance;

    fn any_provenance() -> Provenance<u8> {
        match kani::any::<u8>() % 5 {
            0 => Provenance::Pending,
            1 => Provenance::Not,
            2 => Provenance::Number { low: kani::any() },
            3 => Provenance::of([kani::any::<u8>()], kani::any()),
            _ => Provenance::of([kani::any::<u8>(), kani::any::<u8>()], kani::any()),
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn join_is_commutative_and_idempotent() {
        let (a, b) = (any_provenance(), any_provenance());
        assert_eq!(a.join(&b), b.join(&a));
        assert_eq!(a.join(&a), a);
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn join_is_associative() {
        let (a, b, c) = (any_provenance(), any_provenance(), any_provenance());
        assert_eq!(a.join(&b).join(&c), a.join(&b.join(&c)));
    }

    /// The order is the join's: `a <= b` exactly when `a ∧ b = a`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn join_is_the_greatest_lower_bound() {
        let (a, b, c) = (any_provenance(), any_provenance(), any_provenance());
        let joined = a.join(&b);
        assert!(joined.below(&a) && joined.below(&b));
        if c.below(&a) && c.below(&b) {
            assert!(c.below(&joined));
        }
        assert_eq!(a.below(&b), a.join(&b) == a);
    }

    /// Every transfer the solve iterates is monotone, so `fixpoint::sparse`'s cells only descend
    /// and each moves at most `HEIGHT` times.
    #[kani::proof]
    #[kani::unwind(8)]
    fn join_through_and_sum_are_monotone() {
        let (a, b, c) = (any_provenance(), any_provenance(), any_provenance());
        kani::assume(a.below(&b));
        assert!(a.join(&c).below(&b.join(&c)));
        let (by, low, split) = (kani::any::<u8>(), kani::any::<bool>(), kani::any::<bool>());
        let f = |base: &u8| base.checked_add(by);
        let g = |base: &u8| base.checked_sub(by);
        assert!(a.through(f).below(&b.through(f)));
        let side = |x: &Provenance<u8>| Provenance::sum((x, f), split.then_some((&c, g)), low);
        assert!(side(&a).below(&side(&b)));
        let other = |x: &Provenance<u8>| Provenance::sum((&c, f), Some((x, g)), low);
        assert!(other(&a).below(&other(&b)));
        assert!(Provenance::difference((&a, f), &c).below(&Provenance::difference((&b, f), &c)));
        assert!(Provenance::difference((&c, f), &a).below(&Provenance::difference((&c, f), &b)));
    }
}

#[cfg(test)]
mod tests {
    use super::Provenance;

    const NUMBER: Provenance<u8> = Provenance::Number { low: false };

    #[test]
    fn a_third_candidate_or_a_number_beside_an_address_is_no_base() {
        let two = Provenance::of([1u8, 2], false);
        assert_eq!(two.join(&Provenance::one(3)), Provenance::Not);
        assert_eq!(Provenance::one(1u8).join(&NUMBER), Provenance::Not);
        assert_eq!(
            Provenance::<u8>::of([], true),
            Provenance::Number { low: true }
        );
        let low = Provenance::of([1u8], true);
        assert!(low.below(&Provenance::one(1)) && !Provenance::one(1).below(&low));
        assert!(!NUMBER.below(&Provenance::one(1)) && !Provenance::one(1).below(&NUMBER));
    }

    #[test]
    fn a_load_reads_through_one_base_only() {
        let step = |base: &u8| base.checked_add(1);
        assert_eq!(Provenance::one(4u8).through(step), Provenance::one(5));
        assert_eq!(Provenance::one(255u8).through(step), NUMBER);
        assert_eq!(
            Provenance::of([1u8, 2], false).through(step),
            Provenance::Not
        );
        assert_eq!(NUMBER.through(step), NUMBER);
    }

    #[test]
    fn a_sum_waits_only_while_no_side_has_a_base() {
        let step = |base: &u8| base.checked_add(1);
        let pending = Provenance::<u8>::Pending;
        assert_eq!(
            Provenance::sum((&pending, step), Some((&NUMBER, step)), false),
            pending
        );
        assert_eq!(
            Provenance::sum((&NUMBER, step), Some((&NUMBER, step)), true),
            Provenance::Number { low: true }
        );
        let one = Provenance::one(4u8);
        assert_eq!(
            Provenance::sum((&one, step), Some((&pending, step)), true),
            Provenance::of([5], true)
        );
        assert_eq!(
            Provenance::sum((&one, step), Some((&Provenance::one(9), step)), false),
            Provenance::of([5, 10], false)
        );
        assert_eq!(
            Provenance::sum((&one, step), Some((&Provenance::Not, step)), false),
            Provenance::Not
        );
        let fails = |base: &u8| base.checked_add(255);
        let alone = None::<(&Provenance<u8>, fn(&u8) -> Option<u8>)>;
        assert_eq!(
            Provenance::sum((&one, fails), alone, false),
            Provenance::Not
        );
    }

    #[test]
    fn two_addresses_subtract_to_a_number() {
        let step = |base: &u8| base.checked_sub(1);
        let one = Provenance::one(4u8);
        assert_eq!(
            Provenance::difference((&one, step), &NUMBER),
            Provenance::one(3)
        );
        assert_eq!(
            Provenance::difference((&one, step), &Provenance::one(2)),
            NUMBER
        );
        assert_eq!(
            Provenance::difference((&NUMBER, step), &one),
            Provenance::Not
        );
    }

    proptest::proptest! {
        /// The join is order independent: any order of a phi's sources settles one cell.
        #[test]
        fn joining_sources_in_any_order_settles_one_cell(
            cells in proptest::collection::vec((0u8..5, 0u8..6, 0u8..6, proptest::bool::ANY), 0..6),
            seed in proptest::prelude::any::<u64>(),
        ) {
            let cells = cells.into_iter().map(|(shape, a, b, low)| match shape {
                0 => Provenance::Pending,
                1 => Provenance::Not,
                2 => Provenance::Number { low },
                3 => Provenance::of([a], low),
                _ => Provenance::of([a, b], low),
            }).collect::<Vec<_>>();
            let mut shuffled = cells.clone();
            let mut state = seed;
            for i in (1..shuffled.len()).rev() {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                shuffled.swap(i, usize::try_from(state >> 33).unwrap_or(0) % (i + 1));
            }
            let fold = |cells: &[Provenance<u8>]| {
                cells.iter().fold(Provenance::Pending, |held, cell| held.join(cell))
            };
            proptest::prop_assert_eq!(fold(&cells), fold(&shuffled));
        }
    }
}
