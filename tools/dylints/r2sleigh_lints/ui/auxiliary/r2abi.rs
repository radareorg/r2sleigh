// Every item the lints name in r2abi, at r2abi's own paths.

pub mod symbol {
    pub struct SymbolName(pub Box<str>);

    impl SymbolName {
        pub fn text(&self) -> &str {
            &self.0
        }
    }
}
