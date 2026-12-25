// Every item the lints name in r2source, at r2source's own paths.
#![allow(wildcard_over_op)]

pub mod display_names {
    pub struct DisplayNames;

    impl DisplayNames {
        pub fn name_for(&self, _addr: u64) -> Option<&str> {
            None
        }
    }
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
