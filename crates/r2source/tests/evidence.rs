//! The evidence contract as another crate sees it (ROADMAP D836, D843): gated reads, no convention
//! as evidence, no absence from an open index, and premises unioned over what was read.

use r2source::{
    Absence, Account, Basis, Evidence, EvidenceClass, Evidenced, Known, Premise, Premises, Reason,
    Statement,
};

#[test]
fn a_fact_answers_outside_its_crate_only_through_its_gates() {
    let decoded = Evidenced::of(Basis::Decoded).expect("decoding is evidence");
    assert_eq!(Evidenced::of(Basis::Convention), None);
    let stated = Known::<u8, &str>::stated(8, decoded);
    let assumed = Known::<u8, &str>::assumed(8, Basis::Convention, Premise::LP64DataModel);
    assert_eq!(stated.value(), Some(&8));
    assert_eq!(assumed.value(), None);
    assert_eq!(
        assumed.granted(&Premises::from_iter([Premise::LP64DataModel])),
        Some(&8)
    );
    assert_eq!(
        assumed.granted(&Premises::from_iter([Premise::DataRaceFree])),
        None
    );
    let Known::Held(held) = &assumed else {
        panic!("an assumed fact is held");
    };
    assert_eq!(held.confidence().to_string(), "convention+lp64");
    let account = Account::open("rep stos");
    assert_eq!(account.absent(), Absence::Unknown(&"rep stos"));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
        if self == other { self } else { Self::Budget }
    }
}

/// A guard decides alone where it can, and what it guards is read under both warrants (D843).
#[test]
fn a_sequential_connective_reads_only_what_it_needs() {
    let never = || -> Known<bool, Why> { Known::Unknown(Why::Budget) };
    let falsity = Known::<bool, Why>::stated(false, Evidenced::STATED);
    assert_eq!(falsity.clone().and_seq(never), falsity);
    let truth = Known::<bool, Why>::stated(true, Evidenced::STATED);
    assert_eq!(truth.clone().or_seq(never), truth);
    let guarded = truth.and_seq(|| Known::assumed(true, Basis::Stated, Premise::LinuxKernel));
    assert_eq!(guarded.value(), None);
    let linux = Premises::from_iter([Premise::LinuxKernel]);
    assert_eq!(guarded.granted(&linux), Some(&true));
    assert_eq!(falsity.or_seq(never), Known::Unknown(Why::Budget));
}

/// The tables that state a width, and the conventions that assume one.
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

/// A statement outranks an assumption of another value, whose premises it refutes; an
/// assumption on no premise is a statement, so disagreeing it is a conflict (D843).
#[test]
fn a_statement_reads_over_a_disagreeing_assumption_and_names_its_premise_refuted() {
    let mut width = Evidence::<Table, Convention, u8, Why>::of_classes();
    assert_eq!(width.known(), Known::Unknown(Why::Unread));
    width.state(Table::Dwarf, Statement::Holds(4, Evidenced::STATED));
    width.state(Table::Symbols, Statement::Unknown(Why::Budget));
    let lp64 = Known::assumed(8, Basis::Convention, Premise::LP64DataModel);
    width.assume(Convention::Lp64, lp64);
    let linux = Known::assumed(8, Basis::Convention, Premise::LinuxKernel);
    width.assume(Convention::Linux, linux);
    assert_eq!(width.known().value(), Some(&4));
    let refuted = Premises::from_iter([Premise::LP64DataModel, Premise::LinuxKernel]);
    assert_eq!(width.refuted(), refuted);
    width.assume(
        Convention::Linux,
        Known::assumed(4, Basis::Stated, Premise::LinuxKernel),
    );
    let lp64 = Premises::from_iter([Premise::LP64DataModel]);
    assert_eq!(
        width.refuted(),
        lp64,
        "an agreeing assumption is refuted by nothing"
    );
    width.assume(Convention::Linux, Known::stated(8, Evidenced::CALLED));
    assert_eq!(width.known(), Known::Unknown(Why::Conflict));
    assert_eq!(width.refuted(), Premises::new());
}

/// Each evidenced basis has its own statement slot, so a weaker record never overwrites a
/// stronger one, whatever order they arrive in (Rule F).
#[test]
fn each_evidenced_basis_states_in_its_own_slot() {
    let evidenced: Vec<_> = Basis::ALL.into_iter().filter_map(Evidenced::of).collect();
    assert_eq!(
        <Evidenced as EvidenceClass>::slots(|| ()).len(),
        evidenced.len()
    );
    for (strong, weak) in evidenced.iter().zip(&evidenced[1..]) {
        for order in [[strong, weak], [weak, strong]] {
            let mut offers = Evidence::<Evidenced, Convention, (), Why>::of_classes();
            for basis in order {
                offers.state(*basis, Statement::Holds((), *basis));
            }
            assert_eq!(offers.known(), Known::stated((), *strong), "{order:?}");
        }
    }
}
