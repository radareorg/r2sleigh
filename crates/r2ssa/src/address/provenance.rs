//! ADDR's lattice (engine.md, ADDR): `S ⊆ Roots ∪ {Num}`, `|S| <= 2` then `Not`, ordered by `⊇`
//! and joined by `∪`; `Pending` is `S = ∅`, so `{Num, r}` is a merge, never `{r}`.

/// The most candidate bases one value keeps before it is no address ADDR can name.
pub(crate) const MAX_BASES: usize = 2;

/// The longest strictly descending chain from `Pending`: one root per step up to `MAX_BASES`,
/// then the LOW(12) premise, then `Not` (the `rank` harness proves no chain is longer).
pub(crate) const HEIGHT: usize = MAX_BASES + 1 + 1;

/// What a value's address is derived from so far, over candidate bases `B`. `low` marks a fact
/// that rests on nothing being mapped near zero (LOW(12), `Premise::LowUnmapped`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Provenance<B> {
    /// No definition it reads has settled: the optimistic top.
    Pending,
    /// These bases, sorted and distinct, and `Num` where `num`; never empty, at most `MAX_BASES`.
    Bases { set: Vec<B>, num: bool, low: bool },
    /// More candidates than ADDR keeps, or one it cannot name: no base.
    Not,
}

impl<B: Ord + Clone> Provenance<B> {
    pub(crate) fn one(base: B) -> Self {
        Self::Bases {
            set: vec![base],
            num: false,
            low: false,
        }
    }

    /// A value no stated base reaches; `low` where that rests on LOW(12).
    pub(crate) const fn number(low: bool) -> Self {
        Self::Bases {
            set: Vec::new(),
            num: true,
            low,
        }
    }

    /// The roots `set` and `num` name: `Pending` for none, `Not` past [`MAX_BASES`].
    pub(crate) fn of(set: impl IntoIterator<Item = B>, num: bool, low: bool) -> Self {
        let mut set = set.into_iter().collect::<Vec<_>>();
        set.sort_unstable();
        set.dedup();
        match set.len() + usize::from(num) {
            0 => Self::Pending,
            1..=MAX_BASES => Self::Bases { set, num, low },
            _ => Self::Not,
        }
    }

    /// The greatest lower bound: the candidates either may be, for a phi or a select.
    pub(crate) fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Pending, held) | (held, Self::Pending) => held.clone(),
            (Self::Not, _) | (_, Self::Not) => Self::Not,
            (
                Self::Bases {
                    set: a,
                    num: m,
                    low: p,
                },
                Self::Bases {
                    set: b,
                    num: n,
                    low: q,
                },
            ) => Self::of(a.iter().chain(b).cloned(), *m || *n, *p || *q),
        }
    }

    /// The value a load reads through this address (T7): each base one step further, where
    /// `step` names it; a base it cannot name, or a number, reads a number.
    pub(crate) fn through(&self, mut step: impl FnMut(&B) -> Option<B>) -> Self {
        match self {
            Self::Pending => Self::Pending,
            Self::Bases { set, num, low } => {
                let stepped = set.iter().map(&mut step).collect::<Vec<_>>();
                let unnamed = stepped.iter().any(Option::is_none);
                Self::of(stepped.into_iter().flatten(), *num || unnamed, *low)
            }
            Self::Not => Self::Not,
        }
    }

    /// An address sum (T4, Lemma R2): each side's bases displaced by its `step`, `Num` where
    /// every side may be one; `Not` where a side is, or a step cannot displace a base.
    pub(crate) fn sum(
        a: (&Self, impl FnMut(&B) -> Option<B>),
        b: Option<(&Self, impl FnMut(&B) -> Option<B>)>,
    ) -> Self {
        let mut sum = Sum {
            set: Vec::new(),
            num: true,
            low: false,
        };
        let placed = sum.side(a.0, a.1).and_then(|()| match b {
            Some((cell, step)) => sum.side(cell, step),
            None => Some(()),
        });
        match placed {
            None => Self::Not,
            Some(()) => Self::of(sum.set, sum.num, sum.low),
        }
    }

    /// `a - b` (T4'): `a`'s bases displaced by `step` where `b` is only a number; a base
    /// subtracted leaves no base ADDR can name, so `Not`.
    pub(crate) fn difference(a: (&Self, impl FnMut(&B) -> Option<B>), b: &Self) -> Self {
        match b {
            Self::Pending => Self::Pending,
            Self::Bases { set, low, .. } if set.is_empty() => {
                match Self::sum(a, None::<(&Self, fn(&B) -> Option<B>)>) {
                    Self::Bases {
                        set,
                        num,
                        low: held,
                    } => Self::Bases {
                        set,
                        num,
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
            (
                Self::Bases {
                    set: a,
                    num: m,
                    low: p,
                },
                Self::Bases {
                    set: b,
                    num: n,
                    low: q,
                },
            ) => b.iter().all(|base| a.contains(base)) && (*m || !*n) && (*p || !*q),
            (Self::Pending, _) | (Self::Bases { .. }, Self::Not) => false,
        }
    }
}

/// The candidates a sum has gathered so far; `num` while every side so far may be a number.
struct Sum<B> {
    set: Vec<B>,
    num: bool,
    low: bool,
}

impl<B: Ord + Clone> Sum<B> {
    /// Add one side's bases displaced by `step`; `None` where the side or a step is `Not`.
    fn side(&mut self, cell: &Provenance<B>, mut step: impl FnMut(&B) -> Option<B>) -> Option<()> {
        match cell {
            Provenance::Pending => self.num = false,
            Provenance::Bases { set, num, low } => {
                self.num &= *num;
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
#[cfg_attr(test, mutants::skip)] // Kani proves it; no `cargo test` build compiles it.
mod kani_proofs {
    //! Lattice laws and monotone transfers over one-byte bases (doc/ssa.md, "Kani").
    use super::{HEIGHT, Provenance};

    fn any_provenance() -> Provenance<u8> {
        match kani::any::<u8>() % 5 {
            0 => Provenance::Pending,
            1 => Provenance::Not,
            2 => Provenance::number(kani::any()),
            3 => Provenance::of([kani::any::<u8>()], kani::any(), kani::any()),
            _ => Provenance::of([kani::any::<u8>(), kani::any::<u8>()], false, kani::any()),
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

    /// How far below `Pending` a cell sits; a strict descent raises it, and it never passes HEIGHT.
    fn rank(cell: &Provenance<u8>) -> usize {
        match cell {
            Provenance::Pending => 0,
            Provenance::Bases { set, num, low } => {
                set.len() + usize::from(*num) + usize::from(*low)
            }
            Provenance::Not => HEIGHT,
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn a_strict_descent_raises_the_rank_and_height_bounds_it() {
        let (a, b) = (any_provenance(), any_provenance());
        assert!(rank(&a) <= HEIGHT);
        if a.below(&b) && a != b {
            assert!(rank(&a) > rank(&b));
        }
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
    use super::{HEIGHT, Provenance};

    const NUMBER: Provenance<u8> = Provenance::number(false);

    #[test]
    fn the_longest_descending_chain_is_height_steps() {
        let chain = [
            Provenance::Pending,
            Provenance::one(1u8),
            Provenance::of([1], false, true),
            Provenance::of([1], true, true),
            Provenance::Not,
        ];
        for pair in chain.windows(2) {
            assert!(pair[1].below(&pair[0]) && pair[1] != pair[0], "{pair:?}");
        }
        assert_eq!(chain.len() - 1, HEIGHT);
    }

    #[test]
    fn a_third_candidate_is_no_base_and_a_merged_number_is_a_root() {
        let two = Provenance::of([1u8, 2], false, false);
        assert_eq!(two.join(&Provenance::one(3)), Provenance::Not);
        let mixed = Provenance::one(1u8).join(&NUMBER);
        assert_eq!(mixed, Provenance::of([1], true, false));
        assert!(mixed.below(&Provenance::one(1)) && mixed.below(&NUMBER));
        assert_eq!(two.join(&NUMBER), Provenance::Not);
        let low = Provenance::of([1u8], false, true);
        assert!(low.below(&Provenance::one(1)) && !Provenance::one(1).below(&low));
        assert_eq!(Provenance::one(1).join(&low), low);
        assert!(!Provenance::one(1).below(&NUMBER) && !NUMBER.below(&Provenance::one(1)));
    }

    #[test]
    fn a_load_reads_each_base_one_step_further() {
        let step = |base: &u8| base.checked_add(1);
        assert_eq!(Provenance::one(4u8).through(step), Provenance::one(5));
        assert_eq!(Provenance::one(255u8).through(step), NUMBER);
        assert_eq!(
            Provenance::of([1u8, 2], false, false).through(step),
            Provenance::of([2, 3], false, false)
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
            Provenance::of([5, 10], false, false)
        );
        assert_eq!(
            Provenance::sum((&one, step), Some((&Provenance::Not, step))),
            Provenance::Not
        );
        assert_eq!(
            Provenance::sum((&one, step), Some((&NUMBER, step))),
            Provenance::one(5)
        );
        let mixed = Provenance::of([4u8], true, false);
        assert_eq!(
            Provenance::sum((&mixed, step), Some((&NUMBER, step))),
            Provenance::of([5], true, false)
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
            Provenance::of([3], false, true)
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
                3 => Provenance::of([a], a % 2 == 0, low),
                _ => Provenance::of([a, b], false, low),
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
