//! ADDR's lattice (engine.md, ADDR): `S ⊆ Roots ∪ {Num}`, `|S| <= 2` then `Not`, ordered by `⊇`
//! and joined by `∪`; `Pending` is `S = ∅`. `S` is two inline base ids: every operation is `O(1)`.

/// The most candidate bases one value keeps before it is no address ADDR can name.
pub(crate) const MAX_BASES: usize = 2;

/// The longest strictly descending chain from `Pending`: one root per step up to `MAX_BASES`,
/// then the LOW(12) premise, then `Not` (the `rank` harness proves no chain is longer).
pub(crate) const HEIGHT: usize = MAX_BASES + 1 + 1;

/// At most [`MAX_BASES`] distinct bases, the smaller first: a subset of the function's base
/// universe whose size the lattice bounds, so it needs no bitmask over the whole universe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BaseSet<B> {
    Empty,
    One(B),
    /// Two distinct bases, `.0 < .1`.
    Two(B, B),
}

impl<B: Copy + Ord> BaseSet<B> {
    pub(crate) const fn len(self) -> usize {
        match self {
            Self::Empty => 0,
            Self::One(_) => 1,
            Self::Two(..) => 2,
        }
    }

    #[cfg(any(test, kani))]
    pub(crate) fn contains(self, base: B) -> bool {
        match self {
            Self::Empty => false,
            Self::One(a) => a == base,
            Self::Two(a, b) => a == base || b == base,
        }
    }

    /// `self ∪ {base}`, or `None` past [`MAX_BASES`].
    pub(crate) fn with(self, base: B) -> Option<Self> {
        match self {
            Self::Empty => Some(Self::One(base)),
            Self::One(a) if a == base => Some(self),
            Self::One(a) => Some(Self::Two(a.min(base), a.max(base))),
            Self::Two(a, b) if a == base || b == base => Some(self),
            Self::Two(..) => None,
        }
    }

    /// `self ∪ other`, or `None` past [`MAX_BASES`].
    pub(crate) fn union(self, other: Self) -> Option<Self> {
        match other {
            Self::Empty => Some(self),
            Self::One(a) => self.with(a),
            Self::Two(a, b) => self.with(a)?.with(b),
        }
    }

    /// `other ⊆ self`.
    #[cfg(any(test, kani))]
    pub(crate) fn holds(self, other: Self) -> bool {
        match other {
            Self::Empty => true,
            Self::One(a) => self.contains(a),
            Self::Two(a, b) => self.contains(a) && self.contains(b),
        }
    }

    /// Each base stepped: `None` where the image passes [`MAX_BASES`]; a base `step` cannot
    /// name is dropped and reported in the flag.
    fn stepped(self, mut step: impl FnMut(B) -> Option<B>) -> (Option<Self>, bool) {
        let mut add = |set: Self, base: B| match step(base) {
            Some(next) => (set.with(next), false),
            None => (Some(set), true),
        };
        match self {
            Self::Empty => (Some(Self::Empty), false),
            Self::One(a) => add(Self::Empty, a),
            Self::Two(a, b) => match add(Self::Empty, a) {
                (Some(set), first) => {
                    let (set, second) = add(set, b);
                    (set, first || second)
                }
                (None, first) => (None, first),
            },
        }
    }
}

/// What a value's address is derived from so far, over candidate bases `B`. `low` marks a fact
/// that rests on nothing being mapped near zero (LOW(12), `Premise::LowUnmapped`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Provenance<B> {
    /// No definition it reads has settled: the optimistic top.
    Pending,
    /// These bases and `Num` where `num`; never empty, at most `MAX_BASES` in all.
    Bases {
        set: BaseSet<B>,
        num: bool,
        low: bool,
    },
    /// More candidates than ADDR keeps, or one it cannot name: no base.
    Not,
}

impl<B: Copy + Ord> Provenance<B> {
    pub(crate) const fn one(base: B) -> Self {
        Self::Bases {
            set: BaseSet::One(base),
            num: false,
            low: false,
        }
    }

    /// A value no stated base reaches; `low` where that rests on LOW(12).
    pub(crate) const fn number(low: bool) -> Self {
        Self::Bases {
            set: BaseSet::Empty,
            num: true,
            low,
        }
    }

    /// The roots `set` and `num` name: `Pending` for none, `Not` past [`MAX_BASES`].
    pub(crate) fn of(set: Option<BaseSet<B>>, num: bool, low: bool) -> Self {
        match set.map(|set| set.len() + usize::from(num)) {
            Some(0) => Self::Pending,
            Some(1..=MAX_BASES) => Self::Bases {
                set: set.unwrap_or(BaseSet::Empty),
                num,
                low,
            },
            Some(_) | None => Self::Not,
        }
    }

    /// The greatest lower bound: the candidates either may be, for a phi or a select.
    pub(crate) fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Pending, held) | (held, Self::Pending) => held,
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
            ) => Self::of(a.union(b), m || n, p || q),
        }
    }

    /// The value a load reads through this address (T7): each base one step further, where
    /// `step` names it; a base it cannot name, or a number, reads a number.
    pub(crate) fn through(self, step: impl FnMut(B) -> Option<B>) -> Self {
        match self {
            Self::Pending => Self::Pending,
            Self::Bases { set, num, low } => {
                let (stepped, unnamed) = set.stepped(step);
                Self::of(stepped, num || unnamed, low)
            }
            Self::Not => Self::Not,
        }
    }

    /// An address sum (T4, Lemma R2): each side's bases displaced by its `step`, `Num` where
    /// every side may be one; `Not` where a side is, or a step cannot displace a base.
    pub(crate) fn sum(
        a: (Self, impl FnMut(B) -> Option<B>),
        b: Option<(Self, impl FnMut(B) -> Option<B>)>,
    ) -> Self {
        let first = Sum::side(a.0, a.1);
        let placed = match b {
            Some((cell, step)) => first.and_then(|first| first.add(Sum::side(cell, step)?)),
            None => first,
        };
        match placed {
            None => Self::Not,
            Some(sum) => Self::of(Some(sum.set), sum.num, sum.low),
        }
    }

    /// `a - b` (T4'): `a`'s bases displaced by `step` where `b` is only a number; a base
    /// subtracted leaves no base ADDR can name, so `Not`.
    pub(crate) fn difference(a: (Self, impl FnMut(B) -> Option<B>), b: Self) -> Self {
        match b {
            Self::Pending => Self::Pending,
            Self::Bases {
                set: BaseSet::Empty,
                low,
                ..
            } => match Self::sum(a, None::<(Self, fn(B) -> Option<B>)>) {
                Self::Bases {
                    set,
                    num,
                    low: held,
                } => Self::Bases {
                    set,
                    num,
                    low: held || low,
                },
                other => other,
            },
            Self::Bases { .. } | Self::Not => match a.0 {
                Self::Pending => Self::Pending,
                Self::Bases { .. } | Self::Not => Self::Not,
            },
        }
    }

    /// The lattice order: `self` says no more than `other`.
    #[cfg(any(test, kani))]
    pub(crate) fn below(self, other: Self) -> bool {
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
            ) => a.holds(b) && (m || !n) && (p || !q),
            (Self::Pending, _) | (Self::Bases { .. }, Self::Not) => false,
        }
    }
}

/// The candidates a sum has gathered so far; `num` while every side so far may be a number.
#[derive(Clone, Copy)]
struct Sum<B> {
    set: BaseSet<B>,
    num: bool,
    low: bool,
}

impl<B: Copy + Ord> Sum<B> {
    /// One side's bases displaced by `step`; `None` where the side or a step is `Not`.
    fn side(cell: Provenance<B>, step: impl FnMut(B) -> Option<B>) -> Option<Self> {
        match cell {
            Provenance::Pending => Some(Self {
                set: BaseSet::Empty,
                num: false,
                low: false,
            }),
            Provenance::Bases { set, num, low } => match set.stepped(step) {
                (Some(set), false) => Some(Self { set, num, low }),
                (None, _) | (Some(_), true) => None,
            },
            Provenance::Not => None,
        }
    }

    /// Both sides' candidates; `None` past [`MAX_BASES`].
    fn add(self, other: Self) -> Option<Self> {
        Some(Self {
            set: self.set.union(other.set)?,
            num: self.num && other.num,
            low: self.low || other.low,
        })
    }
}

#[cfg(kani)]
#[cfg_attr(test, mutants::skip)] // Kani proves it; no `cargo test` build compiles it.
mod kani_proofs {
    //! Lattice laws and monotone transfers over every pair of `u32` bases, loop-free (doc/ssa.md,
    //! "Kani"): no harness takes an unwind bound.
    use super::{BaseSet, HEIGHT, Provenance};

    fn any_set() -> BaseSet<u32> {
        let (a, b) = (kani::any::<u32>(), kani::any::<u32>());
        match kani::any::<u8>() % 3 {
            0 => BaseSet::Empty,
            1 => BaseSet::One(a),
            _ => {
                kani::assume(a < b);
                BaseSet::Two(a, b)
            }
        }
    }

    /// Every lattice element: `Pending`, `Not`, or a set and flags within `MAX_BASES`.
    fn any_provenance() -> Provenance<u32> {
        match kani::any::<u8>() % 3 {
            0 => Provenance::Pending,
            1 => Provenance::Not,
            _ => {
                let (set, num) = (any_set(), kani::any::<bool>());
                kani::assume((1..=super::MAX_BASES).contains(&(set.len() + usize::from(num))));
                Provenance::Bases {
                    set,
                    num,
                    low: kani::any(),
                }
            }
        }
    }

    #[kani::proof]
    fn join_is_commutative_and_idempotent() {
        let (a, b) = (any_provenance(), any_provenance());
        assert_eq!(a.join(b), b.join(a));
        assert_eq!(a.join(a), a);
    }

    #[kani::proof]
    fn join_is_associative() {
        let (a, b, c) = (any_provenance(), any_provenance(), any_provenance());
        assert_eq!(a.join(b).join(c), a.join(b.join(c)));
    }

    /// The order is the join's: `a <= b` exactly when `a ∧ b = a`.
    #[kani::proof]
    fn join_is_the_greatest_lower_bound() {
        let (a, b, c) = (any_provenance(), any_provenance(), any_provenance());
        let joined = a.join(b);
        assert!(joined.below(a) && joined.below(b));
        if c.below(a) && c.below(b) {
            assert!(c.below(joined));
        }
        assert_eq!(a.below(b), a.join(b) == a);
    }

    /// How far below `Pending` a cell sits; a strict descent raises it, and it never passes HEIGHT.
    fn rank(cell: Provenance<u32>) -> usize {
        match cell {
            Provenance::Pending => 0,
            Provenance::Bases { set, num, low } => set.len() + usize::from(num) + usize::from(low),
            Provenance::Not => HEIGHT,
        }
    }

    #[kani::proof]
    fn a_strict_descent_raises_the_rank_and_height_bounds_it() {
        let (a, b) = (any_provenance(), any_provenance());
        assert!(rank(a) <= HEIGHT);
        if a.below(b) && a != b {
            assert!(rank(a) > rank(b));
        }
    }

    /// Every transfer keeps a cell a lattice element: sorted, distinct, within `MAX_BASES`.
    fn well_formed(cell: Provenance<u32>) -> bool {
        match cell {
            Provenance::Pending | Provenance::Not => true,
            Provenance::Bases { set, num, .. } => {
                let sorted = match set {
                    BaseSet::Two(a, b) => a < b,
                    BaseSet::Empty | BaseSet::One(_) => true,
                };
                sorted && (1..=super::MAX_BASES).contains(&(set.len() + usize::from(num)))
            }
        }
    }

    /// Two cells with `a <= b`: every transfer below is monotone, so `fixpoint::sparse`'s cells
    /// only descend and each moves at most `HEIGHT` times.
    fn ordered() -> (Provenance<u32>, Provenance<u32>) {
        let (a, b) = (any_provenance(), any_provenance());
        kani::assume(a.below(b));
        (a, b)
    }

    /// A step that displaces a base or cannot, and may send two bases to one.
    fn step(by: u32) -> impl Fn(u32) -> Option<u32> {
        move |base| base.checked_add(by).map(|next| next / 2)
    }

    #[kani::proof]
    fn join_is_monotone() {
        let ((a, b), c) = (ordered(), any_provenance());
        assert!(well_formed(a.join(c)));
        assert!(a.join(c).below(b.join(c)));
    }

    #[kani::proof]
    fn a_load_through_is_monotone() {
        let ((a, b), f) = (ordered(), step(kani::any()));
        assert!(well_formed(a.through(&f)));
        assert!(a.through(&f).below(b.through(&f)));
    }

    #[kani::proof]
    fn a_sum_is_monotone_in_each_side() {
        let ((a, b), c) = (ordered(), any_provenance());
        let (f, g) = (step(kani::any()), step(kani::any()));
        let sum = |x, y| Provenance::sum((x, &f), Some((y, &g)));
        assert!(well_formed(sum(a, c)));
        assert!(sum(a, c).below(sum(b, c)));
        assert!(sum(c, a).below(sum(c, b)));
    }

    #[kani::proof]
    fn a_difference_is_monotone_in_each_side() {
        let ((a, b), c, f) = (ordered(), any_provenance(), step(kani::any()));
        assert!(well_formed(Provenance::difference((a, &f), c)));
        assert!(Provenance::difference((a, &f), c).below(Provenance::difference((b, &f), c)));
        assert!(Provenance::difference((c, &f), a).below(Provenance::difference((c, &f), b)));
    }
}

#[cfg(test)]
mod tests {
    use super::{BaseSet, HEIGHT, Provenance};

    const NUMBER: Provenance<u8> = Provenance::number(false);

    /// The set of `bases`, `None` past two.
    fn set(bases: &[u8]) -> Option<BaseSet<u8>> {
        (bases.iter()).try_fold(BaseSet::Empty, |set, base| set.with(*base))
    }

    fn of(bases: &[u8], num: bool, low: bool) -> Provenance<u8> {
        Provenance::of(set(bases), num, low)
    }

    #[test]
    fn the_longest_descending_chain_is_height_steps() {
        let chain = [
            Provenance::Pending,
            Provenance::one(1u8),
            of(&[1], false, true),
            of(&[1], true, true),
            Provenance::Not,
        ];
        for pair in chain.windows(2) {
            assert!(pair[1].below(pair[0]) && pair[1] != pair[0], "{pair:?}");
        }
        assert_eq!(chain.len() - 1, HEIGHT);
    }

    #[test]
    fn a_set_is_sorted_distinct_and_at_most_two() {
        assert_eq!(set(&[2, 1, 2]), Some(BaseSet::Two(1, 2)));
        assert_eq!(set(&[3, 1, 2]), None);
        assert_eq!(of(&[1, 2], true, false), Provenance::Not);
        assert_eq!(of(&[], false, true), Provenance::Pending);
    }

    #[test]
    fn two_candidates_sit_below_each_one_of_them_and_no_other() {
        let two = of(&[1, 2], false, false);
        assert!(two.below(Provenance::one(1)) && two.below(Provenance::one(2)));
        assert!(!two.below(Provenance::one(3)) && !Provenance::one(1).below(two));
        assert!(!two.below(of(&[1, 3], false, false)) && two.below(two));
    }

    #[test]
    fn a_third_candidate_is_no_base_and_a_merged_number_is_a_root() {
        let two = of(&[1, 2], false, false);
        assert_eq!(two.join(Provenance::one(3)), Provenance::Not);
        let mixed = Provenance::one(1u8).join(NUMBER);
        assert_eq!(mixed, of(&[1], true, false));
        assert!(mixed.below(Provenance::one(1)) && mixed.below(NUMBER));
        assert_eq!(two.join(NUMBER), Provenance::Not);
        let low = of(&[1], false, true);
        assert!(low.below(Provenance::one(1)) && !Provenance::one(1).below(low));
        assert_eq!(Provenance::one(1).join(low), low);
        assert!(!Provenance::one(1).below(NUMBER) && !NUMBER.below(Provenance::one(1)));
    }

    #[test]
    fn a_load_reads_each_base_one_step_further() {
        let step = |base: u8| base.checked_add(1);
        assert_eq!(Provenance::one(4u8).through(step), Provenance::one(5));
        assert_eq!(Provenance::one(255u8).through(step), NUMBER);
        assert_eq!(
            of(&[1, 2], false, false).through(step),
            of(&[2, 3], false, false)
        );
        assert_eq!(
            of(&[1, 2], false, false).through(|_| Some(7)),
            Provenance::one(7)
        );
        assert_eq!(
            of(&[1, 255], false, false).through(step),
            of(&[2], true, false)
        );
        assert_eq!(NUMBER.through(step), NUMBER);
    }

    #[test]
    fn a_sum_keeps_every_candidate_and_waits_only_while_none_has_settled() {
        let step = |base: u8| base.checked_add(1);
        let pending = Provenance::<u8>::Pending;
        assert_eq!(
            Provenance::sum((pending, step), Some((NUMBER, step))),
            pending
        );
        let one = Provenance::one(4u8);
        assert_eq!(
            Provenance::sum((one, step), Some((pending, step))),
            Provenance::one(5)
        );
        assert_eq!(
            Provenance::sum((one, step), Some((Provenance::one(9), step))),
            of(&[5, 10], false, false)
        );
        assert_eq!(
            Provenance::sum((one, step), Some((of(&[1, 2], false, false), step))),
            Provenance::Not
        );
        assert_eq!(
            Provenance::sum((one, step), Some((Provenance::Not, step))),
            Provenance::Not
        );
        assert_eq!(
            Provenance::sum((one, step), Some((NUMBER, step))),
            Provenance::one(5)
        );
        let mixed = of(&[4], true, false);
        assert_eq!(
            Provenance::sum((mixed, step), Some((NUMBER, step))),
            of(&[5], true, false)
        );
        let fails = |base: u8| base.checked_add(255);
        let alone = None::<(Provenance<u8>, fn(u8) -> Option<u8>)>;
        assert_eq!(Provenance::sum((one, fails), alone), Provenance::Not);
    }

    #[test]
    fn a_base_subtracted_leaves_no_base() {
        let step = |base: u8| base.checked_sub(1);
        let one = Provenance::one(4u8);
        assert_eq!(
            Provenance::difference((one, step), NUMBER),
            Provenance::one(3)
        );
        assert_eq!(
            Provenance::difference((one, step), Provenance::number(true)),
            of(&[3], false, true)
        );
        assert_eq!(
            Provenance::difference((one, step), Provenance::one(2)),
            Provenance::Not
        );
        assert_eq!(Provenance::difference((NUMBER, step), one), Provenance::Not);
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
                3 => of(&[a], a % 2 == 0, low),
                _ => of(&[a, b], false, low),
            }).collect::<Vec<_>>();
            let mut shuffled = cells.clone();
            let mut state = seed;
            for i in (1..shuffled.len()).rev() {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                shuffled.swap(i, usize::try_from(state >> 33).unwrap_or(0) % (i + 1));
            }
            let fold = |cells: &[Provenance<u8>]| {
                cells.iter().fold(Provenance::Pending, |held, cell| held.join(*cell))
            };
            proptest::prop_assert_eq!(fold(&cells), fold(&shuffled));
        }
    }
}
