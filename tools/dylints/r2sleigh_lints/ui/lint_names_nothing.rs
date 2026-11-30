#![crate_name = "r2source"]
// r2source without the display-name carrier the lints name: each lint keyed on it would match
// nothing, so the crate that should hold it says so.

pub mod display_names {
    pub struct Spellings;
}

fn main() {}
