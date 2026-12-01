// Every item the lints name in r2source, at r2source's own paths.

pub mod display_names {
    pub struct DisplayNames;

    impl DisplayNames {
        pub fn name_for(&self, _addr: u64) -> Option<&str> {
            None
        }
    }
}
