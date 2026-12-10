// aux-build:r2ssa.rs
#![allow(lint_names_nothing)]

extern crate r2ssa;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use r2ssa::graph::{InstId, ValueId};
use r2ssa::semantic::facts::{CallSiteId, ObjectId};

// A key of the same name that is not r2ssa's id is not an entity.
mod local {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct ValueId(pub u32);
}

struct Facts {
    definitions: BTreeMap<ValueId, InstId>,
    by_address: BTreeMap<u64, InstId>,
    local: BTreeMap<local::ValueId, InstId>,
    // An object and a call site are function entities too (D766).
    stores: BTreeMap<ObjectId, Vec<ValueId>>,
    calls: BTreeMap<CallSiteId, u64>,
}

fn readers(values: &[ValueId]) -> HashMap<InstId, usize> {
    let mut seen = BTreeSet::<ValueId>::new();
    let mut counts = BTreeMap::new();
    for value in values {
        seen.insert(*value);
        counts.insert(*value, InstId(value.0));
    }
    let _ = counts;
    HashMap::new()
}

fn drawn(objects: &[ObjectId]) -> usize {
    let mut drawn = BTreeSet::new();
    objects.iter().filter(|object| drawn.insert(**object)).count()
}

fn main() {
    let facts = Facts {
        definitions: BTreeMap::new(),
        by_address: BTreeMap::new(),
        local: BTreeMap::new(),
        stores: BTreeMap::new(),
        calls: BTreeMap::new(),
    };
    let _ = (facts.definitions.len(), facts.by_address.len(), facts.local.len());
    let _ = (facts.stores.len(), facts.calls.len());
    let _ = readers(&[ValueId(0)]);
    let _ = drawn(&[ObjectId(0)]);
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_test_may_key_by_entity() {
        let _: std::collections::BTreeMap<super::ValueId, u8> = Default::default();
    }
}
