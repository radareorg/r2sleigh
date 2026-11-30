// aux-build:r2ssa.rs
#![allow(lint_names_nothing)]

extern crate r2ssa;

use r2ssa::semantic::certificates::PreparedFunctionCertificates;
use r2ssa::semantic::facts::PredicateFacts;

// Fields of the same names on r2dec's own type are not the prepared maps.
struct LocalStructure {
    loops: (),
    switches: (),
}

struct Prepared;

impl Prepared {
    fn certificates(&self) -> PreparedFunctionCertificates {
        PreparedFunctionCertificates {
            loops: (),
            switches: (),
            renderable_expressions: (),
        }
    }

    fn predicates(&self) -> PredicateFacts {
        PredicateFacts {
            predicates: (),
            switches: (),
            block_assumptions: (),
        }
    }
}

fn main() {
    let prepared = Prepared;
    let _ = &prepared.certificates().loops;
    let _ = &prepared.certificates().switches;
    let _ = &prepared.predicates().predicates;
    let _ = &prepared.predicates().switches;
    let _ = &prepared.certificates().renderable_expressions;
    let _ = &prepared.predicates().block_assumptions;
    let local = LocalStructure {
        loops: (),
        switches: (),
    };
    let _ = (&local.loops, &local.switches);
}
