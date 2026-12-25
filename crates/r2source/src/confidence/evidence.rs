//! Independent sources of one fact, one slot per class that bears on it (spec §1.7, Rule F).

use super::{Evidenced, Known, Premises, Reason};

/// The classes of record bearing on one kind of fact, one [`Evidence`] slot each (a kind's own in
/// `r2ssa`, ruling Q1; a basis, [`Evidenced`]). `slot` indexes `Slots`, distinct per class.
pub trait EvidenceClass: Copy {
    /// One `X` per class, inline: the slot vector's shape is the kind's, fixed at compile time.
    type Slots<X>: AsRef<[X]> + AsMut<[X]>;
    fn slots<X>(each: impl FnMut() -> X) -> Self::Slots<X>;
    fn slot(self) -> usize;
}

/// The empty class set: a kind of fact no assumption bears on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NoClass {}

impl EvidenceClass for NoClass {
    type Slots<X> = [X; 0];
    fn slots<X>(_: impl FnMut() -> X) -> [X; 0] {
        []
    }
    #[cfg_attr(test, mutants::skip)] // `NoClass` is uninhabited: no call reaches this body.
    fn slot(self) -> usize {
        match self {}
    }
}

/// What a statement class says: a value on an evidenced basis, assuming nothing, or why it
/// says nothing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Statement<T, R> {
    Holds(T, Evidenced),
    Unknown(R),
}

/// Every source of one fact, a statement or assumption slot per class, each unread until its own
/// source overwrites it: forgetting weakens in place, nothing is removed (Rule F, Theorem 5‴).
#[doc = "```compile_fail,E0599\nlet _ = r2source::Evidence::<r2source::NoClass, r2source::NoClass, u8, ()>::default();\n```"]
#[must_use]
pub struct Evidence<S: EvidenceClass, A: EvidenceClass, T, R> {
    stated: S::Slots<Statement<T, R>>,
    assumed: A::Slots<Known<T, R>>,
}

/// What the statement slots say together.
enum Stated<'a, T, R> {
    Holds(&'a T, Evidenced),
    Conflict,
    Silent(Option<R>),
}

impl<S: EvidenceClass, A: EvidenceClass, T: Eq + Clone, R: Reason> Evidence<S, A, T, R> {
    /// Every slot of the fact's kind, none read.
    pub fn of_classes() -> Self {
        Self {
            stated: S::slots(|| Statement::Unknown(R::unread())),
            assumed: A::slots(|| Known::Unknown(R::unread())),
        }
    }

    /// What statement class `class` says, in place of what it said before.
    pub fn state(&mut self, class: S, statement: Statement<T, R>) {
        if let Some(slot) = self.stated.as_mut().get_mut(class.slot()) {
            *slot = statement;
        }
    }

    /// What assumption class `class` says, in place of what it said before.
    pub fn assume(&mut self, class: A, source: Known<T, R>) {
        if let Some(slot) = self.assumed.as_mut().get_mut(class.slot()) {
            *slot = source;
        }
    }

    /// Agreeing statements (a premise-free held assumption is one) on their strongest basis, else
    /// the strict meet of the assumption slots (law LU), else why; differing statements conflict.
    pub fn known(&self) -> Known<T, R> {
        match self.stated() {
            Stated::Holds(value, basis) => Known::stated(value.clone(), basis),
            Stated::Conflict => Known::Unknown(R::conflict()),
            Stated::Silent(why) => match (
                self.assumed.as_ref().iter().cloned().reduce(Known::meet),
                why,
            ) {
                (Some(assumed), _) => assumed,
                (None, Some(why)) => Known::Unknown(why),
                (None, None) => Known::Unknown(R::unread()),
            },
        }
    }

    /// The premises of every assumption a held statement contradicts: nogoods the readout
    /// outranks, which r2engine strips from that fact's grant (Proposition L).
    pub fn refuted(&self) -> Premises {
        let Stated::Holds(value, _) = self.stated() else {
            return Premises::new();
        };
        (self.assumed.as_ref().iter())
            .filter_map(|slot| match slot {
                Known::Held(held) if held.value != *value => Some(held.confidence.premises),
                Known::Held(_) | Known::Unknown(_) => None,
            })
            .fold(Premises::new(), Premises::union)
    }

    /// The statement tier `known` and `refuted` share: the statement slots and every held
    /// assumption on no premise, whose basis is evidence (no held fact is the bare convention).
    fn stated(&self) -> Stated<'_, T, R> {
        let mut held: Option<(&T, Evidenced)> = None;
        let mut why: Option<R> = None;
        for slot in self.stated.as_ref() {
            match slot {
                Statement::Holds(value, basis) if !agree(&mut held, value, *basis) => {
                    return Stated::Conflict;
                }
                Statement::Holds(..) => {}
                Statement::Unknown(reason) => {
                    let reason = reason.clone();
                    why = Some(why.map_or(reason.clone(), |why| why.combine(reason)));
                }
            }
        }
        for slot in self.assumed.as_ref() {
            if let Known::Held(free) = slot
                && free.confidence.premises.is_empty()
                && let Some(basis) = Evidenced::of(free.confidence.basis)
                && !agree(&mut held, &free.value, basis)
            {
                return Stated::Conflict;
            }
        }
        held.map_or(Stated::Silent(why), |(value, basis)| {
            Stated::Holds(value, basis)
        })
    }
}

/// Hear one statement of `value` into `held`, on the strongest basis yet; false if it differs.
fn agree<'a, T: Eq>(held: &mut Option<(&'a T, Evidenced)>, value: &'a T, basis: Evidenced) -> bool {
    match held {
        Some((seen, _)) if *seen != value => false,
        Some((_, strongest)) => {
            *strongest = (*strongest).min(basis);
            true
        }
        None => {
            *held = Some((value, basis));
            true
        }
    }
}
#[cfg(kani)]
#[cfg_attr(test, mutants::skip)] // Kani proves it; no `cargo test` build compiles it.
mod kani_proofs {
    use super::super::kani_proofs::{
        Why, any_basis, any_known, any_premises, below, view, view_le,
    };
    use super::{Evidence, EvidenceClass, Stated, Statement};
    use crate::confidence::{Evidenced, Known, Premises};

    /// `N` slots, one per index.
    #[derive(Debug, Clone, Copy)]
    struct Slots<const N: usize>(usize);

    impl<const N: usize> EvidenceClass for Slots<N> {
        type Slots<X> = [X; N];
        fn slots<X>(mut each: impl FnMut() -> X) -> [X; N] {
            std::array::from_fn(|_| each())
        }
        fn slot(self) -> usize {
            self.0
        }
    }

    #[derive(Debug, Clone)]
    enum Source {
        Stated(Statement<bool, Why>),
        Assumed(Known<bool, Why>),
    }

    fn any_statement() -> Statement<bool, Why> {
        match Evidenced::of(any_basis()) {
            Some(basis) if kani::any() => Statement::Holds(kani::any(), basis),
            _ => Statement::Unknown(any_known_reason()),
        }
    }

    fn any_known_reason() -> Why {
        match any_known() {
            Known::Unknown(why) => why,
            Known::Held(_) => Why::Unread,
        }
    }

    fn any_source() -> Source {
        if kani::any() {
            Source::Stated(any_statement())
        } else {
            Source::Assumed(any_known())
        }
    }

    /// One slot weakened in the claim order, in place: its tier is its class's.
    fn weaken(source: &Source) -> Source {
        match source {
            Source::Stated(statement) => {
                let weaker = any_statement();
                let ok = match (&weaker, statement) {
                    (Statement::Unknown(_), _) => true,
                    (Statement::Holds(..), Statement::Unknown(_)) => false,
                    (Statement::Holds(v, b), Statement::Holds(u, c)) => v == u && c <= b,
                };
                kani::assume(ok);
                Source::Stated(weaker)
            }
            Source::Assumed(known) => {
                let weaker = any_known();
                kani::assume(below(&weaker, known));
                Source::Assumed(weaker)
            }
        }
    }

    fn evidence<const S: usize, const A: usize>(
        sources: &[Source],
    ) -> Evidence<Slots<S>, Slots<A>, bool, Why> {
        let mut evidence = Evidence::of_classes();
        let (mut stated, mut assumed) = (0, 0);
        for source in sources {
            match source {
                Source::Stated(statement) => {
                    evidence.state(Slots(stated), statement.clone());
                    stated += 1;
                }
                Source::Assumed(known) => {
                    evidence.assume(Slots(assumed), known.clone());
                    assumed += 1;
                }
            }
        }
        evidence
    }

    /// The seeded fault: an assumption tier that skips an unknown slot (spec §1.7, "Why strict").
    fn lenient<S: EvidenceClass, A: EvidenceClass>(
        evidence: &Evidence<S, A, bool, Why>,
    ) -> Known<bool, Why> {
        let Stated::Silent(why) = evidence.stated() else {
            return evidence.known();
        };
        let held = evidence
            .assumed
            .as_ref()
            .iter()
            .filter(|k| matches!(k, Known::Held(_)));
        match (held.cloned().reduce(Known::meet), why) {
            (Some(known), _) => known,
            (None, Some(why)) => Known::Unknown(why),
            (None, None) => Known::Unknown(Why::Unread),
        }
    }

    fn read<const S: usize, const A: usize>(
        sources: &[Source],
        strict: bool,
    ) -> (Known<bool, Why>, Premises) {
        let evidence = evidence::<S, A>(sources);
        let known = if strict {
            evidence.known()
        } else {
            lenient(&evidence)
        };
        (known, evidence.refuted())
    }

    /// The readout and the refuted premises of `N` sources, over a kind with exactly their slots;
    /// `N` is a constant, so only its own splits are encoded.
    fn readout<const N: usize>(
        sources: &[Source; N],
        strict: bool,
    ) -> (Known<bool, Why>, Premises) {
        let stated = sources
            .iter()
            .filter(|s| matches!(s, Source::Stated(_)))
            .count();
        match (N, stated) {
            (1, 0) => read::<0, 1>(sources, strict),
            (1, _) => read::<1, 0>(sources, strict),
            (2, 0) => read::<0, 2>(sources, strict),
            (2, 1) => read::<1, 1>(sources, strict),
            (2, _) => read::<2, 0>(sources, strict),
            (3, 0) => read::<0, 3>(sources, strict),
            (3, 1) => read::<1, 2>(sources, strict),
            (3, 2) => read::<2, 1>(sources, strict),
            _ => read::<3, 0>(sources, strict),
        }
    }

    fn known<const N: usize>(sources: &[Source; N]) -> Known<bool, Why> {
        readout(sources, true).0
    }

    fn value(source: &Source) -> Option<bool> {
        match source {
            Source::Stated(Statement::Holds(value, _)) => Some(*value),
            Source::Assumed(Known::Held(held)) => Some(held.value),
            Source::Stated(Statement::Unknown(_)) | Source::Assumed(Known::Unknown(_)) => None,
        }
    }

    /// A held assumption on no premise is a statement (`Evidence::known`).
    fn no_conflicting_statements(sources: &[Source]) -> bool {
        let stated = sources.iter().filter_map(|s| match s {
            Source::Stated(Statement::Holds(value, _)) => Some(*value),
            Source::Assumed(Known::Held(held)) if held.confidence.premises.is_empty() => {
                Some(held.value)
            }
            _ => None,
        });
        let mut seen = None;
        stated.into_iter().all(|v| *seen.get_or_insert(v) == v)
    }

    /// Theorem 5″: weakening one of three consistent sources never raises the readout in any view.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn evidence_is_monotone_in_every_granted_view_on_consistent_sources() {
        let hi = [any_source(), any_source(), any_source()];
        let v0: bool = kani::any();
        kani::assume(hi.iter().all(|s| value(s).is_none_or(|v| v == v0)));
        let i: usize = kani::any();
        kani::assume(i < 3);
        let mut lo = hi.clone();
        lo[i] = weaken(&hi[i]);
        let g = any_premises();
        assert!(view_le(view(&known(&lo), g), view(&known(&hi), g)));
    }

    /// Theorem 5‴ (Rule F): weakening one slot in place never raises a view granting no refuted premise.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn forgetting_a_slot_is_weakening_in_place() {
        let hi = [any_source(), any_source(), any_source()];
        kani::assume(no_conflicting_statements(&hi));
        let (high, refuted) = readout(&hi, true);
        let g = any_premises();
        kani::assume(g.0 & refuted.0 == 0);
        let i: usize = kani::any();
        kani::assume(i < 3);
        let mut lo = hi.clone();
        lo[i] = weaken(&hi[i]);
        assert!(view_le(view(&known(&lo), g), view(&high, g)));
    }

    /// The same property over the lenient join, seeded as a fault on two sources: it must fail.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    #[kani::should_panic]
    fn a_lenient_join_is_caught() {
        let hi = [any_source(), any_source()];
        kani::assume(no_conflicting_statements(&hi));
        let (high, refuted) = readout(&hi, false);
        let g = any_premises();
        kani::assume(g.0 & refuted.0 == 0);
        let i: usize = kani::any();
        kani::assume(i < 2);
        let mut lo = hi.clone();
        lo[i] = weaken(&hi[i]);
        assert!(view_le(view(&readout(&lo, false).0, g), view(&high, g)));
    }

    /// Adversary B10 (1): removing a source (a shorter list) is no weakening and is not monotone.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    #[kani::should_panic]
    fn removing_a_source_is_not_monotone() {
        let hi = [any_source(), any_source()];
        kani::assume(no_conflicting_statements(&hi));
        let (high, refuted) = readout(&hi, true);
        let g = any_premises();
        kani::assume(g.0 & refuted.0 == 0);
        assert!(view_le(view(&known(&[hi[0].clone()]), g), view(&high, g)));
    }

    /// A held assumption on no premise reads as a statement: beside any two sources that do not
    /// contradict it, the readout is its value granting nothing, and it refutes every other value.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn a_premise_free_assumption_always_reads_as_stated() {
        let free = any_known();
        let Known::Held(held) = &free else {
            return;
        };
        kani::assume(held.confidence.premises.is_empty());
        let sources = [Source::Assumed(free.clone()), any_source(), any_source()];
        kani::assume(no_conflicting_statements(&sources));
        let (known, refuted) = readout(&sources, true);
        assert!(known.value() == Some(&held.value));
        for source in &sources {
            if let Source::Assumed(Known::Held(other)) = source
                && other.value != held.value
            {
                assert!(other.confidence.premises.is_subset(&refuted));
            }
        }
    }

    /// Proposition L: a view that grants a refuted premise is not monotone (adversary B10 (2)).
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    #[kani::should_panic]
    fn a_view_granting_a_refuted_premise_is_not_monotone() {
        let hi = [any_source(), any_source()];
        kani::assume(no_conflicting_statements(&hi));
        let g = any_premises();
        let i: usize = kani::any();
        kani::assume(i < 2);
        let mut lo = hi.clone();
        lo[i] = weaken(&hi[i]);
        assert!(view_le(view(&known(&lo), g), view(&known(&hi), g)));
    }
}

#[cfg(test)]
mod tests {
    use super::{Evidence, EvidenceClass, NoClass, Statement};
    use crate::confidence::{Basis, Confidence, Evidenced, Known, Premise, Premises, Reason};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Why {
        Budget,
        Unread,
        Conflict,
    }

    impl Reason for Why {
        fn conflict() -> Self {
            Self::Conflict
        }
        fn unread() -> Self {
            Self::Unread
        }
        fn combine(self, other: Self) -> Self {
            self.min(other)
        }
    }

    #[derive(Debug, Clone, Copy)]
    enum Table {
        Symbols,
        Dwarf,
    }

    impl EvidenceClass for Table {
        type Slots<X> = [X; 2];
        fn slots<X>(mut each: impl FnMut() -> X) -> [X; 2] {
            [each(), each()]
        }
        fn slot(self) -> usize {
            self as usize
        }
    }

    #[derive(Debug, Clone, Copy)]
    enum Convention {
        Lp64,
        Linux,
    }

    impl EvidenceClass for Convention {
        type Slots<X> = [X; 2];
        fn slots<X>(mut each: impl FnMut() -> X) -> [X; 2] {
            [each(), each()]
        }
        fn slot(self) -> usize {
            self as usize
        }
    }

    type Width = Evidence<Table, Convention, u8, Why>;

    #[derive(Debug, Clone)]
    enum Source {
        Stated(Statement<u8, Why>),
        Assumed(Known<u8, Why>),
    }

    /// Every source over two values, two bases and every set of two premises.
    fn every_source() -> Vec<Source> {
        let (p, q) = (Premise::LP64DataModel, Premise::LinuxKernel);
        let sets: [&[Premise]; 4] = [&[], &[p], &[q], &[p, q]];
        let bases = [Basis::Stated, Basis::Called, Basis::Convention];
        let assumed = (bases.iter()).flat_map(|basis| sets.iter().map(move |set| (*basis, *set)));
        let assumed = assumed.filter(|(basis, set)| *basis != Basis::Convention || !set.is_empty());
        let assumed: Vec<_> = assumed.collect();
        let mut every = vec![Source::Stated(Statement::Unknown(Why::Budget))];
        every.push(Source::Assumed(Known::Unknown(Why::Budget)));
        for value in [0, 1] {
            let stated = [Evidenced::STATED, Evidenced::CALLED];
            every.extend(stated.map(|basis| Source::Stated(Statement::Holds(value, basis))));
            every.extend(assumed.iter().map(|(basis, set)| {
                let held = Known::held(value, Confidence::of(*basis));
                Source::Assumed(set.iter().fold(held, |held, p| held.assuming(*p)))
            }));
        }
        every
    }

    /// Whether `lo` is `hi` weakened in the claim order, in the same tier.
    fn below(lo: &Source, hi: &Source) -> bool {
        match (lo, hi) {
            (Source::Stated(Statement::Unknown(_)), Source::Stated(_)) => true,
            (Source::Stated(Statement::Holds(v, b)), Source::Stated(Statement::Holds(u, c))) => {
                v == u && c <= b
            }
            (Source::Assumed(Known::Unknown(_)), Source::Assumed(_)) => true,
            (Source::Assumed(Known::Held(lo)), Source::Assumed(Known::Held(hi))) => {
                lo.value == hi.value
                    && lo.confidence.basis >= hi.confidence.basis
                    && hi
                        .confidence
                        .premises
                        .iter()
                        .all(|p| lo.confidence.premises.contains(&p))
            }
            _ => false,
        }
    }

    fn statement(source: &Source) -> Option<u8> {
        match source {
            Source::Stated(Statement::Holds(value, _)) => Some(*value),
            Source::Assumed(Known::Held(held)) if held.confidence.premises.is_empty() => {
                Some(held.value)
            }
            Source::Stated(Statement::Unknown(_)) | Source::Assumed(_) => None,
        }
    }

    #[derive(Debug, Clone, Copy)]
    struct Slots<const N: usize>(usize);

    impl<const N: usize> EvidenceClass for Slots<N> {
        type Slots<X> = [X; N];
        fn slots<X>(mut each: impl FnMut() -> X) -> [X; N] {
            std::array::from_fn(|_| each())
        }
        fn slot(self) -> usize {
            self.0
        }
    }

    fn read<const S: usize, const A: usize>(sources: &[Source]) -> (Known<u8, Why>, Premises) {
        let mut evidence = Evidence::<Slots<S>, Slots<A>, u8, Why>::of_classes();
        let (mut stated, mut assumed) = (0, 0);
        for source in sources {
            match source {
                Source::Stated(statement) => {
                    evidence.state(Slots(stated), statement.clone());
                    stated += 1;
                }
                Source::Assumed(known) => {
                    evidence.assume(Slots(assumed), known.clone());
                    assumed += 1;
                }
            }
        }
        (evidence.known(), evidence.refuted())
    }

    /// Three sources over a kind with exactly their slots, as the Kani model reads them.
    fn readout(sources: &[Source; 3]) -> (Known<u8, Why>, Premises) {
        match sources
            .iter()
            .filter(|s| matches!(s, Source::Stated(_)))
            .count()
        {
            0 => read::<0, 3>(sources),
            1 => read::<1, 2>(sources),
            2 => read::<2, 1>(sources),
            _ => read::<3, 0>(sources),
        }
    }

    /// Whether `low` answers under `g` where `high` answers otherwise or not at all.
    fn rises(low: &Known<u8, Why>, high: &Known<u8, Why>, g: &Premises) -> bool {
        let lo_view = low.granted(g);
        lo_view.is_some() && lo_view != high.granted(g)
    }

    /// Theorem 5‴ exhaustively (as `ev_limits.py`): over every three consistent sources, every
    /// weakening of one slot in place and every grant refuting nothing, no view rises.
    #[test]
    fn weakening_a_slot_in_place_never_raises_a_view_that_grants_no_refuted_premise() {
        let every = every_source();
        let (p, q) = (Premise::LP64DataModel, Premise::LinuxKernel);
        let grants: [Premises; 4] = [
            Premises::new(),
            Premises::from_iter([p]),
            Premises::from_iter([q]),
            Premises::from_iter([p, q]),
        ];
        let triples = (every.iter()).flat_map(|a| every.iter().map(move |b| (a, b)));
        let triples =
            triples.flat_map(|(a, b)| every.iter().map(move |c| [a.clone(), b.clone(), c.clone()]));
        let consistent = triples.filter(|hi| {
            let mut stated = hi.iter().filter_map(statement);
            let first = stated.next();
            stated.all(|v| Some(v) == first)
        });
        let mut checked = 0usize;
        for hi in consistent {
            let (high, refuted) = readout(&hi);
            let unrefuted: Vec<_> = (grants.iter())
                .filter(|g| !g.iter().any(|p| refuted.contains(&p)))
                .collect();
            let weakenings = (0..3).flat_map(|i| {
                let hi = &hi;
                every
                    .iter()
                    .filter(move |w| below(w, &hi[i]))
                    .map(move |w| (i, w))
            });
            for (i, weaker) in weakenings {
                let mut lo = hi.clone();
                lo[i] = weaker.clone();
                let (low, _) = readout(&lo);
                let risen = unrefuted.iter().find(|g| rises(&low, &high, g));
                assert!(
                    risen.is_none(),
                    "{hi:?} -> {lo:?} under {risen:?}: {low:?} above {high:?}"
                );
                checked += unrefuted.len();
            }
        }
        assert!(checked > 0);
    }

    fn assumed(value: u8, premise: Premise) -> Known<u8, Why> {
        Known::assumed(value, Basis::Convention, premise)
    }

    /// Rule F: agreeing assumptions rest on the union of their premises, and a slot no record
    /// filled leaves the tier unknown; skipping it would let a gain of evidence lose a value.
    #[test]
    fn assumptions_meet_strictly_on_the_union_of_their_premises() {
        let mut width = Width::of_classes();
        width.assume(Convention::Lp64, assumed(8, Premise::LP64DataModel));
        assert_eq!(width.known(), Known::Unknown(Why::Unread));
        width.assume(Convention::Linux, assumed(8, Premise::LinuxKernel));
        let both = Premises::from_iter([Premise::LP64DataModel, Premise::LinuxKernel]);
        let lp64 = Premises::from_iter([Premise::LP64DataModel]);
        assert_eq!(width.known().granted(&both), Some(&8));
        assert_eq!(width.known().granted(&lp64), None);
        assert_eq!(width.refuted(), Premises::new());
        width.assume(Convention::Linux, Known::Unknown(Why::Budget));
        assert_eq!(width.known(), Known::Unknown(Why::Budget));
    }

    /// Two statements of different values are a conflict, never either value; agreeing ones
    /// hold on the strongest basis, whatever order they arrive in.
    #[test]
    fn statements_agree_on_the_strongest_basis_or_conflict() {
        for order in [
            [Table::Symbols, Table::Dwarf],
            [Table::Dwarf, Table::Symbols],
        ] {
            let mut width = Evidence::<Table, NoClass, u8, Why>::of_classes();
            width.state(order[0], Statement::Holds(4, Evidenced::STATED));
            width.state(order[1], Statement::Holds(4, Evidenced::CALLED));
            assert_eq!(width.known(), Known::stated(4, Evidenced::STATED));
        }
        let mut width = Evidence::<Table, NoClass, u8, Why>::of_classes();
        width.state(Table::Symbols, Statement::Holds(4, Evidenced::STATED));
        width.state(Table::Dwarf, Statement::Holds(8, Evidenced::STATED));
        assert_eq!(width.known(), Known::Unknown(Why::Conflict));
        width.state(Table::Dwarf, Statement::Unknown(Why::Budget));
        assert_eq!(width.known(), Known::stated(4, Evidenced::STATED));
    }

    /// A held assumption on no premise is a statement: it outranks and refutes an assumption of
    /// another value, an unread slot beside it does not silence it, and a statement can conflict it.
    #[test]
    fn a_premise_free_assumption_is_a_statement() {
        let mut width = Width::of_classes();
        width.assume(Convention::Lp64, Known::stated(4, Evidenced::STATED));
        assert_eq!(width.known(), Known::stated(4, Evidenced::STATED));
        assert_eq!(width.refuted(), Premises::new());
        width.assume(Convention::Linux, assumed(8, Premise::LinuxKernel));
        assert_eq!(width.known(), Known::stated(4, Evidenced::STATED));
        assert_eq!(width.refuted(), Premises::from_iter([Premise::LinuxKernel]));
        width.state(Table::Dwarf, Statement::Holds(4, Evidenced::CALLED));
        assert_eq!(width.known(), Known::stated(4, Evidenced::STATED));
        width.state(Table::Symbols, Statement::Holds(8, Evidenced::STATED));
        assert_eq!(width.known(), Known::Unknown(Why::Conflict));
        assert_eq!(width.refuted(), Premises::new());
    }
}
