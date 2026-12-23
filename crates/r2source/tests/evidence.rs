//! The evidence contract as another crate sees it (ROADMAP D836): a held value is read only
//! through its gates, a convention is no evidence, and an open index proves no absence.

use r2source::{Absence, Account, Basis, Evidenced, Known, Premise, Premises};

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
