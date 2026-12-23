#![crate_name = "r2source"]
// The owner of the evidence contract may not default it: an index default claims completeness.

pub mod display_names {
    pub struct DisplayNames;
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

    #[derive(Default)]
    pub enum Account<C> {
        #[default]
        Complete,
        Open(C),
    }

    pub struct Held<T>(T);

    pub struct ProvenAbsent;

    pub enum Absence<C> {
        Proven,
        Unknown(C),
    }

    impl<C> Default for Absence<C> {
        fn default() -> Self {
            Self::Proven
        }
    }
}

fn main() {}
