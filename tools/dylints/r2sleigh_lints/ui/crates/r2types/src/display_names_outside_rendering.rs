struct DisplayNames;

impl DisplayNames {
    fn name_for(&self, _addr: u64) -> Option<&str> {
        None
    }
}

struct Source {
    names: DisplayNames,
}

impl Source {
    fn display_names(&self) -> &DisplayNames {
        &self.names
    }

    fn spellings(&self) -> &DisplayNames {
        &self.names
    }
}

struct Interface;

impl Interface {
    fn display_names(&self) -> usize {
        0
    }
}

fn main() {
    let source = Source {
        names: DisplayNames,
    };
    let _ = source.display_names().name_for(0x401000);
    let _ = source.spellings();
    let _ = &source.names;
    let _ = Interface.display_names();
}
