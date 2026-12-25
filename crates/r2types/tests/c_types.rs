//! The C-type fact over in-memory programs: each value's entry, its type and what it rests on
//! (ROADMAP D779, doc/adr-typed-spelling.md S0).

use std::sync::Arc;

use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};
use r2source::Basis;
use r2ssa::{InstPayload, SSAOp, SsaArtifact, ValueId};
use r2types::{CTypeBasis, CTypeFacts, CTypeLike, ClassAtWidthCause};

fn arch() -> r2ssa::Arch {
    let mut arch = r2il::ArchSpec::new("x86-64");
    arch.addr_size = 8;
    for (index, name) in [
        "rdi", "rsi", "rdx", "rcx", "r8", "r9", "r10", "r11", "rax", "rsp", "rip",
    ]
    .into_iter()
    .enumerate()
    {
        arch.add_register(r2il::RegisterDef::new(name, index as u64 * 8, 8));
    }
    r2ssa::Arch::from(arch)
}

fn reg(index: u64) -> Varnode {
    Varnode::register(index * 8, 8)
}

fn facts(blocks: &[R2ILBlock]) -> (Arc<SsaArtifact>, CTypeFacts) {
    let source = Arc::new(SsaArtifact::for_decompile(blocks, Some(&arch())).expect("prepared"));
    let request = r2types::TypeAnalysisRequest::new(
        Arc::clone(&source),
        r2types::ParsedExternalContext::default(),
    )
    .expect("matching assumptions");
    let analysis = r2types::build_source_owned_type_analysis(request).expect("an analysis");
    let seeds = &analysis.function_facts().type_facts().c_type_seeds;
    let projection = r2ssa::MachineProjection::from_artifact(&source).expect("projected");
    let formals = r2types::FormalClasses::default();
    let types = CTypeFacts::of(&source, seeds, &formals, &projection);
    (source, types)
}

/// The output and the inputs of the one operation `matches` picks.
fn operation(
    source: &SsaArtifact,
    matches: impl Fn(&SSAOp<ValueId>) -> bool,
) -> (ValueId, Vec<ValueId>) {
    let graph = source.graph();
    let inst = (graph.insts.iter())
        .find(|inst| matches!(&inst.payload, InstPayload::Op(op) if matches(op)))
        .expect("the operation");
    (
        inst.output.expect("an output"),
        graph.inputs(inst.id).to_vec(),
    )
}

fn stored(block: &mut R2ILBlock, at: u64, value: Varnode) {
    block.push(R2ILOp::Store {
        space: SpaceId::Ram,
        addr: Varnode::constant(at, 8),
        val: value,
        ordering: r2il::AccessOrdering::Plain,
    });
}

/// `*0x2000 = rdi / rsi` (signed); `*0x2008 = rdx / rcx` and `*0x2010 = rdx s/ rcx`; the double
/// `r8 + r9` shifted right arithmetically; `*0x2020 = r10 + r11`.
fn seeded() -> Vec<R2ILBlock> {
    let mut block = R2ILBlock::new(0x1000, 4);
    let unique = |offset| Varnode::unique(offset, 8);
    block.push(R2ILOp::IntSDiv {
        dst: unique(0x100),
        a: reg(0),
        b: reg(1),
    });
    stored(&mut block, 0x2000, unique(0x100));
    block.push(R2ILOp::IntDiv {
        dst: unique(0x108),
        a: reg(2),
        b: reg(3),
    });
    block.push(R2ILOp::IntSDiv {
        dst: unique(0x110),
        a: reg(2),
        b: reg(3),
    });
    stored(&mut block, 0x2008, unique(0x108));
    stored(&mut block, 0x2010, unique(0x110));
    block.push(R2ILOp::FloatAdd {
        dst: unique(0x118),
        a: reg(4),
        b: reg(5),
    });
    block.push(R2ILOp::IntSRight {
        dst: unique(0x120),
        a: unique(0x118),
        b: Varnode::constant(1, 8),
    });
    stored(&mut block, 0x2018, unique(0x120));
    block.push(R2ILOp::IntAdd {
        dst: unique(0x128),
        a: reg(6),
        b: reg(7),
    });
    stored(&mut block, 0x2020, unique(0x128));
    block.push(R2ILOp::Return { target: reg(10) });
    vec![block]
}

#[test]
fn every_value_reads_an_entry_and_each_cause_is_stated() {
    let (source, types) = facts(&seeded());
    let graph = source.graph();
    assert_eq!(
        types.values(),
        graph.values.len(),
        "every value has an entry"
    );
    for index in 0..graph.values.len() {
        assert!(types.entry(ValueId(index as u32)).is_some());
    }

    // Body: a signed division seeds its operands signed, so `rdi` is `int64_t` on `Decoded`.
    let (quotient, operands) = operation(&source, |op| matches!(op, SSAOp::IntSDiv { .. }));
    let dividend = types.entry(operands[0]).expect("rdi's entry");
    assert_eq!(dividend.spelled, Some(CTypeLike::int(64)));
    assert_eq!(dividend.basis, CTypeBasis::Body(Basis::Decoded));
    assert_eq!(dividend.basis.basis(), Some(Basis::Decoded));

    // Unstated: nothing types the quotient; it is declared as the carrier and read at `uint64_t`.
    let quotient = types.entry(quotient).expect("the quotient's entry");
    assert_eq!(
        quotient.basis,
        CTypeBasis::ClassAtWidth(ClassAtWidthCause::Unstated)
    );
    assert_eq!(quotient.spelled, Some(r2types::unproven_parameter(64)));
    assert_eq!(quotient.spelled, quotient.declared_type());
    assert_eq!(quotient.class_type(), Some(CTypeLike::uint(64)));

    // Conflict: `rdx` is divided both ways, two sources of one grade (ruling 2).
    let (_, operands) = operation(&source, |op| matches!(op, SSAOp::IntDiv { .. }));
    let both = types.entry(operands[0]).expect("rdx's entry");
    assert_eq!(
        both.basis,
        CTypeBasis::ClassAtWidth(ClassAtWidthCause::Conflict)
    );
    assert_eq!(both.spelled, Some(r2types::unproven_parameter(64)));

    // NotHeld: the sum of two doubles is shifted as a signed integer; `int64_t` does not hold a
    // double, so the entry is `double` with the refused type kept.
    let (sum, _) = operation(&source, |op| matches!(op, SSAOp::FloatAdd { .. }));
    let sum = types.entry(sum).expect("the double's entry");
    assert_eq!(sum.class, r2ssa::MachineType::Float { width_bits: 64 });
    assert_eq!(sum.spelled, Some(CTypeLike::Float(64)));
    assert_eq!(
        sum.basis,
        CTypeBasis::ClassAtWidth(ClassAtWidthCause::NotHeld {
            refused: CTypeLike::int(64),
            basis: Basis::Decoded,
        })
    );
}

/// `rax = 1`, or `rax = 2` where `rdi` is zero; `*0x2000 = rax`.
fn merged() -> Vec<R2ILBlock> {
    let rax = reg(8);
    let mut entry = R2ILBlock::new(0x1000, 4);
    entry.push(R2ILOp::Copy {
        dst: rax.clone(),
        src: Varnode::constant(1, 8),
    });
    entry.push(R2ILOp::IntEqual {
        dst: Varnode::unique(0x300, 1),
        a: reg(0),
        b: Varnode::constant(0, 8),
    });
    entry.push(R2ILOp::CBranch {
        target: Varnode::constant(0x1008, 8),
        cond: Varnode::unique(0x300, 1),
    });
    let mut other = R2ILBlock::new(0x1004, 4);
    other.push(R2ILOp::Copy {
        dst: rax.clone(),
        src: Varnode::constant(2, 8),
    });
    other.push(R2ILOp::Branch {
        target: Varnode::constant(0x1008, 8),
    });
    let mut exit = R2ILBlock::new(0x1008, 4);
    stored(&mut exit, 0x2000, rax);
    exit.push(R2ILOp::Return { target: reg(10) });
    vec![entry, other, exit]
}

#[test]
fn one_local_class_has_one_entry() {
    let (source, types) = facts(&merged());
    let graph = source.graph();
    let phi = (graph.insts.iter())
        .find(|inst| matches!(inst.payload, InstPayload::Phi { .. }))
        .expect("the merge of rax");
    let merged = phi.output.expect("a merge value");
    let class = source.facts().classes.class_of(merged);
    let members = (0..graph.values.len() as u32)
        .map(ValueId)
        .filter(|value| source.facts().classes.class_of(*value) == class)
        .collect::<Vec<_>>();
    assert!(members.len() >= 3, "the merge and both writes: {members:?}");
    let entry: Option<r2types::EntryId> = types.entry_id(merged);
    assert!(members.iter().all(|value| types.entry_id(*value) == entry));
    assert!(types.entries().len() < graph.values.len());
}
