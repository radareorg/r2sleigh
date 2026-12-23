// aux-build:r2source.rs
#![allow(dead_code)]

extern crate r2source;

use r2source::confidence::{Account, Known};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Language {
    C,
    Rust,
}

struct Cause;

// A type that holds no evidence may default: it is not the contract.
#[derive(Default)]
struct Settings {
    width: u8,
}

// A type that holds a fact, however deep, may not: its default mints the fact's answer.
#[derive(Default)]
struct ProofClauses {
    arity: Option<Known<u8, Cause>>,
}

#[derive(Default)]
struct Clauses {
    each: Vec<(u8, Proofs)>,
}

struct Proofs {
    accounts: Box<[Account<Cause>]>,
}

impl Default for Proofs {
    fn default() -> Self {
        Self { accounts: Box::new([]) }
    }
}

fn defaults(
    fact: Known<Language, Cause>,
    maybe: Option<Account<Cause>>,
    also: Option<Account<Cause>>,
    width: Option<u8>,
) {
    // A value read out of a `Known` and defaulted is a fact no evidence holds.
    let _ = fact.value().copied().unwrap_or(Language::C);
    let _ = fact.granted().copied().unwrap_or_else(|| Language::Rust);
    // The same default spelled with another combinator is the same forged fact.
    let _ = fact.value().map_or(Language::C, |l| *l);
    let _ = fact.value().copied().map_or_else(|| Language::C, |l| l);
    let _ = fact.value().or(Some(&Language::Rust));
    let _ = fact.value().is_none_or(|l| *l == Language::C);
    let _ = fact.value().ok_or(Cause).unwrap_or(&Language::C);
    // Binding the read to a local first is the same forged fact.
    let lang = fact.value();
    let _ = lang.copied().unwrap_or(Language::C);
    let read = fact.granted();
    let copied = read.copied();
    let _ = copied.map_or(Language::Rust, |l| l);
    // The path-call form of a combinator is the same forged fact.
    let _ = Option::unwrap_or(fact.value().copied(), Language::C);
    let _ = Option::unwrap_or(Option::map(Known::value(&fact), |l| *l), Language::Rust);
    // A defaulted index account claims completeness nothing states.
    let _ = maybe.unwrap_or(Account::Complete);
    let _ = also.map_or(Account::Complete, |account| account);
    let _ = Option::unwrap_or(None::<Account<Cause>>, Account::Complete);
    // A decision over an unknown is a default too: `is_some_and` answers `false` for it.
    let _ = fact.value().is_some_and(|l| *l == Language::C);
    let _ = fact.value().ok_or(Cause).is_ok_and(|l| *l == Language::C);
    // A plain option that never was a fact may default.
    let _ = width.unwrap_or(8);
    let _ = width.map_or(8, |width| width);
    let plain = width;
    let _ = plain.unwrap_or(8);
    let _ = Option::unwrap_or(width, 8);
    let _ = width.is_some_and(|width| width == 8);
    let _ = Settings::default().width;
}

fn main() {
    defaults(Known::Unknown(Cause), None, None, None);
}
