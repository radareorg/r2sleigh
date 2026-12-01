// aux-build:r2source.rs

extern crate r2source;

use r2source::display_names::DisplayNames;

// A type of the same name that is not r2source's is not the carrier.
mod local {
    pub struct DisplayNames;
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

    fn local_names(&self) -> local::DisplayNames {
        local::DisplayNames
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
    let _ = Interface.local_names();
}
