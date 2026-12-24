//! ADDR's lattice (shared-analyses.md §3.2): `Pending > Bases(S) > Not`, `|S| <= 2`, with
//! `Bases(S1) <= Bases(S2)` iff `S1 ⊇ S2`; `Bases(∅)` is a value no stated base reaches.

/// The most candidate bases one value keeps before it is no address ADDR can name.
pub(crate) const MAX_BASES: usize = 2;

/// The longest strictly descending chain: Pending, each set size stated then assumed, then Not.
pub(crate) const HEIGHT: usize = 2 * (MAX_BASES + 1) + 1;

/// What a value's address is derived from so far, over candidate bases `B`. `low` marks a fact
/// that rests on nothing being mapped near zero (LOW(12), `Premise::LowUnmapped`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Provenance<B> {
    /// No definition it reads has settled: the optimistic top.
    Pending,
    /// One of these bases, sorted and distinct, at most `MAX_BASES`; none for a number.
    Bases { set: Vec<B>, low: bool },
    /// More candidates than ADDR keeps, or one it cannot name: no base.
    Not,
}

impl<B: Ord + Clone> Provenance<B> {
    pub(crate) fn one(base: B) -> Self {
        Self::Bases {
            set: vec![base],
            low: false,
        }
    }

    /// A value no stated base reaches; `low` where that rests on LOW(12).
    pub(crate) const fn number(low: bool) -> Self {
        Self::Bases {
            set: Vec::new(),
            low,
        }
    }

    /// The candidates `set` names, or `Not` past [`MAX_BASES`].
    pub(crate) fn of(set: impl IntoIterator<Item = B>, low: bool) -> Self {
        let set = set
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        match set.len() {
            0..=MAX_BASES => Self::Bases { set, low },
            _ => Self::Not,
        }
    }

    /// The greatest lower bound: the candidates either may be, for a phi or a select.
    pub(crate) fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Pending, held) | (held, Self::Pending) => held.clone(),
            (Self::Not, _) | (_, Self::Not) => Self::Not,
            (Self::Bases { set: a, low: p }, Self::Bases { set: b, low: q }) => {
                Self::of(a.iter().chain(b).cloned(), *p || *q)
            }
        }
    }

    /// The value a load reads through this address (T7): each base one step further, where
    /// `step` names it; a base it cannot name gives no candidate.
    pub(crate) fn through(&self, mut step: impl FnMut(&B) -> Option<B>) -> Self {
        match self {
            Self::Pending => Self::Pending,
            Self::Bases { set, low } => Self::of(set.iter().filter_map(&mut step), *low),
            Self::Not => Self::Not,
        }
    }

    /// An address sum (T4, Lemma R2): each side's bases displaced by its `step`, all of them
    /// candidates; `Not` where a side is, or a step cannot displace a base.
    pub(crate) fn sum(
        a: (&Self, impl FnMut(&B) -> Option<B>),
        b: Option<(&Self, impl FnMut(&B) -> Option<B>)>,
    ) -> Self {
        let mut sum = Sum {
            set: Vec::new(),
            pending: false,
            low: false,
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

    /// `a - b` (T4'): `a`'s bases displaced by `step` where `b` has none; a base subtracted
    /// leaves no base ADDR can name, so `Not`.
    pub(crate) fn difference(a: (&Self, impl FnMut(&B) -> Option<B>), b: &Self) -> Self {
        match b {
            Self::Pending => Self::Pending,
            Self::Bases { set, low } if set.is_empty() => {
                match Self::sum(a, None::<(&Self, fn(&B) -> Option<B>)>) {
                    Self::Bases { set, low: held } => Self::Bases {
                        set,
                        low: held || *low,
                    },
                    other => other,
                }
            }
            Self::Bases { .. } | Self::Not => match a.0 {
                Self::Pending => Self::Pending,
                Self::Bases { .. } | Self::Not => Self::Not,
            },
        }
    }

    /// The lattice order: `self` says no more than `other`.
    #[cfg(any(test, kani))]
    pub(crate) fn below(&self, other: &Self) -> bool {
        match (self, other) {
            (_, Self::Pending) | (Self::Not, _) => true,
            (Self::Bases { set: a, low: p }, Self::Bases { set: b, low: q }) => {
                b.iter().all(|base| a.contains(base)) && (*p || !*q)
            }
            (Self::Pending, _) | (Self::Bases { .. }, Self::Not) => false,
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
            2 => Provenance::number(kani::any()),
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

    /// Two cells with `a <= b`: every transfer below is monotone, so `fixpoint::sparse`'s cells
    /// only descend and each moves at most `HEIGHT` times.
    fn ordered() -> (Provenance<u8>, Provenance<u8>) {
        let (a, b) = (any_provenance(), any_provenance());
        kani::assume(a.below(&b));
        (a, b)
    }

    fn step(by: u8) -> impl Fn(&u8) -> Option<u8> {
        move |base| base.checked_add(by)
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn join_is_monotone() {
        let ((a, b), c) = (ordered(), any_provenance());
        assert!(a.join(&c).below(&b.join(&c)));
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn a_load_through_is_monotone() {
        let ((a, b), f) = (ordered(), step(kani::any()));
        assert!(a.through(&f).below(&b.through(&f)));
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn a_sum_is_monotone_in_each_side() {
        let ((a, b), c) = (ordered(), any_provenance());
        let (f, g) = (step(kani::any()), step(kani::any()));
        let sum = |x: &Provenance<u8>, y: &Provenance<u8>| Provenance::sum((x, &f), Some((y, &g)));
        assert!(sum(&a, &c).below(&sum(&b, &c)));
        assert!(sum(&c, &a).below(&sum(&c, &b)));
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn a_difference_is_monotone_in_each_side() {
        let ((a, b), c, f) = (ordered(), any_provenance(), step(kani::any()));
        assert!(Provenance::difference((&a, &f), &c).below(&Provenance::difference((&b, &f), &c)));
        assert!(Provenance::difference((&c, &f), &a).below(&Provenance::difference((&c, &f), &b)));
    }
}

#[cfg(test)]
mod tests {
    use super::Provenance;

    const NUMBER: Provenance<u8> = Provenance::number(false);

    #[test]
    fn a_third_candidate_is_no_base_and_a_number_keeps_a_merged_candidate() {
        let two = Provenance::of([1u8, 2], false);
        assert_eq!(two.join(&Provenance::one(3)), Provenance::Not);
        assert_eq!(Provenance::one(1u8).join(&NUMBER), Provenance::one(1));
        let low = Provenance::of([1u8], true);
        assert!(low.below(&Provenance::one(1)) && !Provenance::one(1).below(&low));
        assert!(Provenance::one(1).below(&NUMBER) && !NUMBER.below(&Provenance::one(1)));
    }

    #[test]
    fn a_load_reads_each_base_one_step_further() {
        let step = |base: &u8| base.checked_add(1);
        assert_eq!(Provenance::one(4u8).through(step), Provenance::one(5));
        assert_eq!(Provenance::one(255u8).through(step), NUMBER);
        assert_eq!(
            Provenance::of([1u8, 2], false).through(step),
            Provenance::of([2, 3], false)
        );
        assert_eq!(NUMBER.through(step), NUMBER);
    }

    #[test]
    fn a_sum_keeps_every_candidate_and_waits_only_while_none_has_settled() {
        let step = |base: &u8| base.checked_add(1);
        let pending = Provenance::<u8>::Pending;
        assert_eq!(
            Provenance::sum((&pending, step), Some((&NUMBER, step))),
            pending
        );
        let one = Provenance::one(4u8);
        assert_eq!(
            Provenance::sum((&one, step), Some((&pending, step))),
            Provenance::one(5)
        );
        assert_eq!(
            Provenance::sum((&one, step), Some((&Provenance::one(9), step))),
            Provenance::of([5, 10], false)
        );
        assert_eq!(
            Provenance::sum((&one, step), Some((&Provenance::Not, step))),
            Provenance::Not
        );
        let fails = |base: &u8| base.checked_add(255);
        let alone = None::<(&Provenance<u8>, fn(&u8) -> Option<u8>)>;
        assert_eq!(Provenance::sum((&one, fails), alone), Provenance::Not);
    }

    #[test]
    fn a_base_subtracted_leaves_no_base() {
        let step = |base: &u8| base.checked_sub(1);
        let one = Provenance::one(4u8);
        assert_eq!(
            Provenance::difference((&one, step), &NUMBER),
            Provenance::one(3)
        );
        assert_eq!(
            Provenance::difference((&one, step), &Provenance::number(true)),
            Provenance::of([3], true)
        );
        assert_eq!(
            Provenance::difference((&one, step), &Provenance::one(2)),
            Provenance::Not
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
                2 => Provenance::number(low),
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
