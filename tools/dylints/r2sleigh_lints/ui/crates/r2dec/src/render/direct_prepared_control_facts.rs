struct PreparedFunctionCertificates {
    loops: (),
    switches: (),
    renderable_expressions: (),
}

struct PredicateFacts {
    predicates: (),
    switches: (),
    block_assumptions: (),
}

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
