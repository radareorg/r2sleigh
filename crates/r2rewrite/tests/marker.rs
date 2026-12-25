//! The saturating discharge marker (D787) through the real pipeline: on random programs, the
//! bitmap it marks equals the union of the walked sets after every query.

mod fixture;

use std::collections::BTreeSet;

use fixture::{RAX, RDI, RSI, RSP, artifact_with_parameters, konst, projection, reg, tmp};
use r2il::{R2ILOp, SpaceId, Varnode};
use r2rewrite::{CanonicalRoots, Closure, MarkSink, canonicalize, canonicalize_with};
use r2ssa::{CanonicalInstructionId, MachineProjection, SsaArtifact, StructuredAccessId, ValueId};

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

/// Straight-line arithmetic over earlier temporaries, frame addresses stored through and read
/// again, and stores through a pointer.
fn program(rng: &mut Rng) -> Vec<R2ILOp> {
    let mut written: Vec<Varnode> = vec![reg(RDI, 8), reg(RSI, 8)];
    let mut ops = vec![R2ILOp::IntSub {
        dst: reg(RSP, 8),
        a: reg(RSP, 8),
        b: konst(0x40, 8),
    }];
    for at in 0..4 + rng.below(28) as u64 {
        let dst = tmp(0x100 + 8 * at, 8);
        let operand = |rng: &mut Rng| match rng.below(5) {
            0 => konst(rng.below(64) as u64, 8),
            _ => written[written.len() - 1 - rng.below(written.len().min(4))].clone(),
        };
        let (a, b) = (operand(rng), operand(rng));
        let kind = rng.below(4);
        let op = |dst, a, b| match kind {
            0 => R2ILOp::IntSub { dst, a, b },
            1 => R2ILOp::IntXor { dst, a, b },
            2 => R2ILOp::IntMult { dst, a, b },
            _ => R2ILOp::IntAdd { dst, a, b },
        };
        match rng.below(6) {
            0 => {
                let slot = konst(8 * rng.below(4) as u64, 8);
                ops.push(R2ILOp::IntAdd {
                    dst: dst.clone(),
                    a: reg(RSP, 8),
                    b: slot,
                });
                ops.push(R2ILOp::Store {
                    ordering: r2il::AccessOrdering::Plain,
                    space: SpaceId::Ram,
                    addr: dst.clone(),
                    val: a,
                });
                // A copy of the address reads it as a leaf the copy spells as the object (D254).
                ops.push(R2ILOp::Copy {
                    dst: tmp(0x800 + 8 * at, 8),
                    src: dst.clone(),
                });
                written.push(tmp(0x800 + 8 * at, 8));
            }
            1 => ops.push(R2ILOp::Store {
                ordering: r2il::AccessOrdering::Plain,
                space: SpaceId::Ram,
                addr: reg(RDI, 8),
                val: a,
            }),
            _ => ops.push(op(dst.clone(), a, b)),
        }
        if !matches!(ops.last(), Some(R2ILOp::Store { addr, .. }) if *addr == reg(RDI, 8)) {
            written.push(dst);
        }
    }
    let last = written.last().expect("an operand").clone();
    ops.push(R2ILOp::Copy {
        dst: reg(RAX, 8),
        src: last,
    });
    ops.push(R2ILOp::Return {
        target: konst(0, 8),
    });
    ops
}

/// A bitmap of producers where every fourth (by hash) stands for nothing, as an instruction-less site does.
#[derive(Default)]
struct Bitmap(BTreeSet<CanonicalInstructionId>);

fn absent(producer: &CanonicalInstructionId) -> bool {
    (producer.block_addr ^ format!("{:?}", producer.site).len() as u64).is_multiple_of(4)
}

impl MarkSink for Bitmap {
    fn holds(&self, producer: &CanonicalInstructionId) -> bool {
        absent(producer) || self.0.contains(producer)
    }

    fn mark(&mut self, producer: &CanonicalInstructionId) {
        if !absent(producer) {
            self.0.insert(*producer);
        }
    }
}

enum Query {
    Value(ValueId),
    Access(StructuredAccessId),
}

/// The discharged and addressed producers marked, checked against the walks after each query.
fn check(
    artifact: &SsaArtifact,
    projection: &MachineProjection,
    roots: &CanonicalRoots,
    rng: &mut Rng,
) -> (usize, usize) {
    let values: Vec<ValueId> = roots.values().map(|value| value.value).collect();
    let accesses: Vec<StructuredAccessId> = (artifact.structured().memory_accesses.values())
        .map(|fact| fact.id)
        .filter(|access| roots.access(*access).is_some())
        .collect();
    let over = (artifact, projection);
    let (mut discharged, mut addressed) = (Bitmap::default(), Bitmap::default());
    let (mut walked, mut walked_addressed) = (Bitmap::default(), Bitmap::default());
    let mut markers = (
        roots.marker(Closure::Absorbed),
        roots.marker(Closure::Addressed),
    );
    for _ in 0..2 * (values.len() + accesses.len()) {
        let query = match rng.below(4) {
            0 if !accesses.is_empty() => Query::Access(accesses[rng.below(accesses.len())]),
            _ if values.is_empty() => break,
            _ => Query::Value(values[rng.below(values.len())]),
        };
        match query {
            Query::Value(value) => {
                roots.mark_discharges(&mut markers.0, over, value, &mut discharged);
                roots.mark_addressed(&mut markers.1, value, &mut addressed);
                for id in &roots.discharges(artifact, projection, value) {
                    walked.mark(id);
                }
                for id in &roots.addressed(value) {
                    walked_addressed.mark(id);
                }
            }
            Query::Access(access) => {
                roots.mark_access_discharges(&mut markers.0, over, access, &mut discharged);
                for id in &roots.access_discharges(artifact, projection, access) {
                    walked.mark(id);
                }
            }
        }
        assert_eq!(discharged.0, walked.0);
        assert_eq!(addressed.0, walked_addressed.0);
    }
    (discharged.0.len(), addressed.0.len())
}

#[test]
fn the_marker_equals_the_walked_union_on_random_programs() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut marked = (0, 0);
    for _ in 0..120 {
        let ops = program(&mut rng);
        let artifact = artifact_with_parameters(ops, &[RDI, RSI]);
        let projection = projection(&artifact);
        let roots = canonicalize(&artifact, &projection).expect("canonical roots");
        let (discharged, addressed) = check(&artifact, &projection, &roots, &mut rng);
        marked = (marked.0 + discharged, marked.1 + addressed);
        // Absorbing at every reader shares producers between readers: the closures form a DAG.
        // Absorbing at some leaves a frame address read as a leaf a copy spells `&object` (D254).
        let always = |_: &r2rewrite::ExpansionQuery<'_>| true;
        let some = |query: &r2rewrite::ExpansionQuery<'_>| !query.value.0.is_multiple_of(3);
        for policy in [&always as &r2rewrite::ExpansionPolicy<'_>, &some] {
            let shared = canonicalize_with(&artifact, &projection, policy, &|_| None)
                .expect("canonical roots");
            let (discharged, addressed) = check(&artifact, &projection, &shared, &mut rng);
            marked = (marked.0 + discharged, marked.1 + addressed);
        }
    }
    assert!(
        marked.0 > 0 && marked.1 > 0,
        "the programs discharge and address: {marked:?}"
    );
}

/// A producer one read absorbs and another still reads is not discharged: its value is still read.
#[test]
fn a_producer_the_term_still_reads_is_not_discharged() {
    let artifact = artifact_with_parameters(
        vec![
            R2ILOp::IntMult {
                dst: tmp(0x100, 8),
                a: reg(RDI, 8),
                b: reg(RSI, 8),
            },
            R2ILOp::IntXor {
                dst: tmp(0x108, 8),
                a: tmp(0x100, 8),
                b: konst(1, 8),
            },
            R2ILOp::IntSub {
                dst: reg(RAX, 8),
                a: tmp(0x100, 8),
                b: tmp(0x108, 8),
            },
            R2ILOp::Return {
                target: konst(0, 8),
            },
        ],
        &[RDI, RSI],
    );
    let projection = projection(&artifact);
    let product = fixture::value_named(&artifact, "tmp:1000:100_1");
    // The first read of the product absorbs it; the second keeps it a leaf.
    let asked = std::cell::Cell::new(0);
    let once = |query: &r2rewrite::ExpansionQuery<'_>| {
        let first = query.value != product || asked.get() == 0;
        asked.set(asked.get() + usize::from(query.value == product));
        first
    };
    let roots = canonicalize_with(&artifact, &projection, &once, &|_| None).expect("roots");
    let graph = artifact.graph();
    let inst = graph.def_inst(product).expect("the product's instruction");
    let producer = (artifact.obligations().instruction_for_inst(graph, inst))
        .expect("an obligation")
        .id;
    let rax = fixture::value_named(&artifact, "RAX_1");
    assert!(
        roots.import().substituted(rax).contains(&producer),
        "absorbed once"
    );
    let discharged = roots.discharges(&artifact, &projection, rax);
    assert!(!discharged.contains(&producer), "{discharged:?}");
    let mut marked = Bitmap::default();
    let mut marker = roots.marker(Closure::Absorbed);
    roots.mark_discharges(&mut marker, (&artifact, &projection), rax, &mut marked);
    assert!(
        !marked.0.contains(&producer) && !marked.0.is_empty(),
        "{:?}",
        marked.0
    );
}
