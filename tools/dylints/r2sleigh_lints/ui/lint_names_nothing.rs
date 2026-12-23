#![crate_name = "r2source"]
// r2source without the display-name carrier the lints name: each lint keyed on it would match
// nothing, so the crate that should hold it says so.

pub mod display_names {
    pub struct Spellings;
}

pub mod confidence {
    pub enum Known<T, R> {
        Stated { value: T },
        Unknown(R),
    }

    impl<T, R> Known<T, R> {
        pub fn value(&self) -> Option<&T> {
            match self {
                Self::Stated { value } => Some(value),
                Self::Unknown(_) => None,
            }
        }

        pub fn granted(&self) -> Option<&T> {
            self.value()
        }
    }

    pub enum Account<C> {
        Complete,
        Open(C),
    }

    pub struct Held<T>(T);

    pub struct ProvenAbsent;

    pub enum Absence<C> {
        Proven,
        Unknown(C),
    }
}

fn main() {}
