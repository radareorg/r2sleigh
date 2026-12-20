// aux-build:r2source.rs

extern crate r2source;

use r2source::confidence::{Account, Known};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Language {
    C,
    Rust,
}

struct Cause;

// A wrapper of the contract may default: it is not the contract.
#[derive(Default)]
struct Settings {
    width: u8,
}

fn defaults(fact: Known<Language, Cause>, maybe: Option<Account<Cause>>, width: Option<u8>) {
    // A value read out of a `Known` and defaulted is a fact no evidence holds.
    let _ = fact.value().copied().unwrap_or(Language::C);
    let _ = fact.granted().copied().unwrap_or_else(|| Language::Rust);
    // A defaulted index account claims completeness nothing states.
    let _ = maybe.unwrap_or(Account::Complete);
    // A plain option that never was a fact may default.
    let _ = width.unwrap_or(8);
    let _ = Settings::default().width;
}

fn main() {
    defaults(Known::Unknown(Cause), None, None);
}
