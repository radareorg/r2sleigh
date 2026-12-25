//! ADDR's oracle (D864, soundness.md "Oracle"): random IL programs run on `r2il::eval`, and each
//! held base must equal `origin + offset + Σ coefficient·term` in every run its premises admit.

use std::collections::BTreeMap;

use r2il::eval::{Flow, State, TransferKind};
use r2il::{ArchSpec, Endianness, R2ILBlock, R2ILOp, RegisterDef, SpaceId, Varnode};
use r2source::{Known, Premise};

use super::BaseOrigin;
use crate::ValueId;
use crate::{
    CanonicalStorageId, CanonicalStorageSpace, SourceAbiParameterSpec, SourceFunctionInterface,
    SourceFunctionReturn, SourceStackSlotSpec, SsaArtifact, StackAddressBase,
};

const SP: u64 = 32;
const LR: u64 = 40;
const REGS: [u64; 4] = [0, 8, 16, 24];
const RET: u64 = 0xdead_0000;
const SEED: u64 = 7;
const PROGRAMS: u64 = 3_000;

pub(super) struct Rng(pub u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Clone>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize].clone()
    }
}

fn arch_spec() -> ArchSpec {
    let mut arch = ArchSpec::new("aarch64");
    arch.addr_size = 8;
    for (i, off) in REGS.iter().enumerate() {
        arch.add_register(RegisterDef::new(format!("x{i}"), *off, 8));
    }
    arch.add_register(RegisterDef::new("sp", SP, 8));
    arch.add_register(RegisterDef::new("lr", LR, 8));
    arch
}

fn reg_storage(offset: u64) -> CanonicalStorageId {
    CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset,
        size: 8,
    }
}

fn interface(params: usize, tag: u64) -> SourceFunctionInterface {
    let local = |offset| {
        SourceStackSlotSpec::new_local(StackAddressBase::StackPointer, reg_storage(SP), offset, 8)
    };
    SourceFunctionInterface::new_exact(
        tag.to_le_bytes().to_vec(),
        r2source::ConventionId::Aapcs64,
        (0..params).map(|index| {
            SourceAbiParameterSpec::new(
                index as u32,
                reg_storage(REGS[index]),
                crate::SourceSlot::integer(index as u32),
            )
        }),
        SourceFunctionReturn::Void,
        [local(-16), local(-8)],
    )
    .and_then(|i| i.with_return_address_storage(reg_storage(LR)))
    .and_then(|i| i.with_stack_pointer_storage(reg_storage(SP)))
    .expect("interface")
}

/// One generated function: blocks, and which shape it took.
pub(super) struct Program {
    pub blocks: Vec<R2ILBlock>,
    pub params: usize,
    pub shape: &'static str,
}

struct Gen<'r> {
    rng: &'r mut Rng,
    next_unique: u64,
}

impl Gen<'_> {
    fn fresh(&mut self, size: u32) -> Varnode {
        self.next_unique += 0x10;
        Varnode::unique(self.next_unique, size)
    }

    fn constant(&mut self) -> Varnode {
        let c = match self.rng.below(6) {
            0 => self.rng.below(16) * 8,
            1 => self.rng.below(4096),
            2 => 0x60_0000 + self.rng.below(0x1000) * 8, // a global-looking literal
            3 => (self.rng.below(64) * 8).wrapping_neg(),
            4 => !0xf, // a tag mask
            _ => self.rng.below(8),
        };
        Varnode::constant(c, 8)
    }

    /// Straight-line ops over block-local uniques; registers only written at the block's end.
    fn body(&mut self, block: &mut R2ILBlock, pool: &mut Vec<Varnode>, n: usize) {
        for _ in 0..n {
            let a = self.rng.pick(pool);
            let dst = self.fresh(8);
            let op = match self.rng.below(16) {
                0..=3 => R2ILOp::IntAdd {
                    dst: dst.clone(),
                    a,
                    b: if self.rng.below(3) == 0 {
                        self.rng.pick(pool)
                    } else {
                        self.constant()
                    },
                },
                4 | 5 => R2ILOp::IntSub {
                    dst: dst.clone(),
                    a,
                    b: if self.rng.below(3) == 0 {
                        self.rng.pick(pool)
                    } else {
                        self.constant()
                    },
                },
                6 => R2ILOp::IntMult {
                    dst: dst.clone(),
                    a,
                    b: Varnode::constant(self.rng.below(4) + 1, 8),
                },
                7 => R2ILOp::IntAnd {
                    dst: dst.clone(),
                    a,
                    b: self.constant(),
                },
                8 => R2ILOp::IntOr {
                    dst: dst.clone(),
                    a,
                    b: Varnode::constant(self.rng.below(8), 8),
                },
                9 => R2ILOp::IntXor {
                    dst: dst.clone(),
                    a,
                    b: self.rng.pick(pool),
                },
                10 => R2ILOp::IntNegate {
                    dst: dst.clone(),
                    src: a,
                },
                11 => R2ILOp::PtrAdd {
                    dst: dst.clone(),
                    base: a,
                    index: self.rng.pick(pool),
                    element_size: [1, 4, 8][self.rng.below(3) as usize],
                },
                12 => {
                    // Truncate to 32 bits and widen back: pointer erasure through a narrow lane.
                    let narrow = self.fresh(4);
                    block.push(R2ILOp::Subpiece {
                        dst: narrow.clone(),
                        src: a,
                        offset: 0,
                    });
                    if self.rng.below(2) == 0 {
                        R2ILOp::IntZExt {
                            dst: dst.clone(),
                            src: narrow,
                        }
                    } else {
                        R2ILOp::IntSExt {
                            dst: dst.clone(),
                            src: narrow,
                        }
                    }
                }
                13 | 14 => R2ILOp::Load {
                    dst: dst.clone(),
                    space: SpaceId::Ram,
                    addr: a,
                },
                _ => {
                    block.push(R2ILOp::Store {
                        space: SpaceId::Ram,
                        addr: a,
                        val: self.rng.pick(pool),
                    });
                    R2ILOp::Copy {
                        dst: dst.clone(),
                        src: self.rng.pick(pool),
                    }
                }
            };
            block.push(op);
            pool.push(dst);
        }
    }

    fn spill_reload(&mut self, block: &mut R2ILBlock, pool: &mut Vec<Varnode>) {
        let slot = self.fresh(8);
        block.push(R2ILOp::IntSub {
            dst: slot.clone(),
            a: Varnode::register(SP, 8),
            b: Varnode::constant([8, 16][self.rng.below(2) as usize], 8),
        });
        let val = self.rng.pick(pool);
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: slot.clone(),
            val,
        });
        let back = self.fresh(8);
        block.push(R2ILOp::Load {
            dst: back.clone(),
            space: SpaceId::Ram,
            addr: slot,
        });
        pool.push(back);
    }

    fn write_regs(&mut self, block: &mut R2ILBlock, pool: &[Varnode], which: &[u64]) {
        for reg in which {
            block.push(R2ILOp::Copy {
                dst: Varnode::register(*reg, 8),
                src: self.rng.pick(pool),
            });
        }
    }
}

fn regs_pool() -> Vec<Varnode> {
    let mut v: Vec<_> = REGS.iter().map(|r| Varnode::register(*r, 8)).collect();
    v.push(Varnode::register(SP, 8));
    v
}

pub(super) fn generate(rng: &mut Rng) -> Program {
    let params = rng.below(4) as usize;
    let shape = rng.below(3);
    let mut g = Gen {
        rng,
        next_unique: 0,
    };
    let ret = || R2ILOp::Return {
        target: Varnode::register(LR, 8),
    };
    let n = 2 + g.rng.below(6) as usize;
    match shape {
        0 => {
            let mut b = R2ILBlock::new(0x1000, 4);
            let mut pool = regs_pool();
            if g.rng.below(2) == 0 {
                g.spill_reload(&mut b, &mut pool);
            }
            g.body(&mut b, &mut pool, n);
            b.push(ret());
            Program {
                blocks: vec![b],
                params,
                shape: "line",
            }
        }
        1 => {
            // Diamond: each arm writes x2 from its own pool; the join reads it.
            let mut entry = R2ILBlock::new(0x1000, 4);
            let mut pool = regs_pool();
            g.body(&mut entry, &mut pool, n / 2);
            let cond = g.fresh(1);
            entry.push(R2ILOp::IntLess {
                dst: cond.clone(),
                a: Varnode::register(24, 8),
                b: Varnode::constant(g.rng.below(1 << 20), 8),
            });
            entry.push(R2ILOp::CBranch {
                target: Varnode::constant(0x1008, 8),
                cond,
            });
            let mut left = R2ILBlock::new(0x1004, 4);
            let mut lp = regs_pool();
            let k = 1 + g.rng.below(3) as usize;
            g.body(&mut left, &mut lp, k);
            g.write_regs(&mut left, &lp, &[16]);
            left.push(R2ILOp::Branch {
                target: Varnode::constant(0x100c, 8),
            });
            let mut right = R2ILBlock::new(0x1008, 4);
            let mut rp = regs_pool();
            let k = 1 + g.rng.below(3) as usize;
            g.body(&mut right, &mut rp, k);
            g.write_regs(&mut right, &rp, &[16]);
            let mut join = R2ILBlock::new(0x100c, 4);
            let mut jp = regs_pool();
            g.body(&mut join, &mut jp, n);
            join.push(ret());
            Program {
                blocks: vec![entry, left, right, join],
                params,
                shape: "diamond",
            }
        }
        _ => {
            // Loop: x3 counts down from a small bound; the body rewrites x2 each iteration.
            let mut entry = R2ILBlock::new(0x1000, 4);
            let mut pool = regs_pool();
            g.body(&mut entry, &mut pool, n / 2);
            g.write_regs(&mut entry, &pool, &[16]);
            entry.push(R2ILOp::Copy {
                dst: Varnode::register(24, 8),
                src: Varnode::constant(1 + g.rng.below(4), 8),
            });
            let mut body = R2ILBlock::new(0x1004, 4);
            let mut bp = regs_pool();
            g.body(&mut body, &mut bp, n);
            g.write_regs(&mut body, &bp, &[16]);
            body.push(R2ILOp::IntSub {
                dst: Varnode::register(24, 8),
                a: Varnode::register(24, 8),
                b: Varnode::constant(1, 8),
            });
            let cond = g.fresh(1);
            body.push(R2ILOp::IntLess {
                dst: cond.clone(),
                a: Varnode::constant(0, 8),
                b: Varnode::register(24, 8),
            });
            body.push(R2ILOp::CBranch {
                target: Varnode::constant(0x1004, 8),
                cond,
            });
            let mut exit = R2ILBlock::new(0x1008, 4);
            let mut ep = regs_pool();
            g.body(&mut exit, &mut ep, 2);
            exit.push(ret());
            Program {
                blocks: vec![entry, body, exit],
                params,
                shape: "loop",
            }
        }
    }
}

/// Where each SSA value is defined, so a run can name the concrete value of each one.
struct DefMap {
    /// Block address -> the phis it defines over a register.
    phis: BTreeMap<u64, Vec<(ValueId, u64)>>,
    /// (block address, space is unique, storage offset, k-th write in the block) -> value.
    ops: BTreeMap<(u64, bool, u64, usize), ValueId>,
    /// Version-0 register values: entry state.
    entry: Vec<(ValueId, u64)>,
}

fn def_map(graph: &crate::graph::SsaGraph) -> DefMap {
    let mut phis: BTreeMap<u64, Vec<(ValueId, u64)>> = BTreeMap::new();
    let mut per_block: BTreeMap<(u64, bool, u64), Vec<(usize, ValueId)>> = BTreeMap::new();
    let mut entry = Vec::new();
    for value in graph.values.iter() {
        let Some(storage) = value.canonical_storage else {
            continue;
        };
        let unique = match storage.space {
            CanonicalStorageSpace::Unique => true,
            CanonicalStorageSpace::Register => false,
            _ => continue,
        };
        let Some(inst) = graph.def_inst(value.id).and_then(|i| graph.inst(i)) else {
            if !unique && value.var.version == 0 {
                entry.push((value.id, storage.offset));
            }
            continue;
        };
        let addr = graph.block(inst.block).expect("block").addr;
        match inst.payload {
            crate::graph::InstPayload::Phi { .. } if !unique => {
                phis.entry(addr)
                    .or_default()
                    .push((value.id, storage.offset));
            }
            crate::graph::InstPayload::Phi { .. } => {}
            crate::graph::InstPayload::Op(_) => per_block
                .entry((addr, unique, storage.offset))
                .or_default()
                .push((inst.ordinal, value.id)),
        }
    }
    let mut ops = BTreeMap::new();
    for ((addr, unique, offset), mut defs) in per_block {
        defs.sort();
        for (k, (_, id)) in defs.into_iter().enumerate() {
            ops.insert((addr, unique, offset, k), id);
        }
    }
    DefMap { phis, ops, entry }
}

/// One concrete instance of an SSA value, with every SSA value's latest instance at that moment.
struct Instance {
    value: u128,
    latest: BTreeMap<ValueId, u128>,
}

struct Run {
    instances: BTreeMap<ValueId, Vec<Instance>>,
    low_unmapped: bool,
    /// An IL write the SSA has no value for (an optimisation renamed or removed it).
    unmatched: usize,
}

fn byte_at(seed: u64, address: u64) -> u8 {
    let mut x = address ^ seed.rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15;
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x as u8
}

fn execute(program: &Program, defs: &DefMap, rng: &mut Rng, low_unmapped: bool) -> Run {
    let seed = rng.next();
    let mapped =
        move |address: u64| (!(low_unmapped && address < 0x1000)).then(|| byte_at(seed, address));
    let mut state = State::new(Endianness::Little, mapped, 1 << 14).expect("state");
    let values = [
        0x10_0000 + rng.below(0x1000) * 16,
        0x20_0000 + rng.below(0x1000) * 16,
        if rng.below(2) == 0 {
            rng.below(64)
        } else {
            0x30_0000 + rng.below(0x100) * 8
        },
        rng.below(1 << 21),
        0x7fff_0000 - rng.below(0x100) * 16,
        RET,
    ];
    let mut entry = BTreeMap::new();
    for (offset, value) in REGS.iter().chain([SP, LR].iter()).zip(values) {
        state
            .set_register(*offset, 8, u128::from(value))
            .expect("set");
        entry.insert(*offset, u128::from(value));
    }
    let mut latest: BTreeMap<ValueId, u128> = BTreeMap::new();
    let mut instances: BTreeMap<ValueId, Vec<Instance>> = BTreeMap::new();
    let mut unmatched = 0;
    for (id, offset) in &defs.entry {
        if let Some(v) = entry.get(offset) {
            latest.insert(*id, *v);
            instances.entry(*id).or_default().push(Instance {
                value: *v,
                latest: BTreeMap::new(),
            });
        }
    }
    let mut at = 0usize;
    'blocks: loop {
        let block = &program.blocks[at];
        for (id, reg) in defs.phis.get(&block.addr).into_iter().flatten() {
            if let Some(v) = state.register(*reg, 8) {
                latest.insert(*id, v);
                instances.entry(*id).or_default().push(Instance {
                    value: v,
                    latest: latest.clone(),
                });
            }
        }
        let mut counts: BTreeMap<(bool, u64), usize> = BTreeMap::new();
        for op in &block.ops {
            let flow = r2il::eval::step(op, &mut state);
            if let Some(dst) = op.output() {
                let unique = dst.space == SpaceId::Unique;
                if unique || dst.space == SpaceId::Register {
                    let k = counts.entry((unique, dst.offset)).or_default();
                    let key = (block.addr, unique, dst.offset, *k);
                    *k += 1;
                    if matches!(flow, Flow::Stop(_)) {
                        break 'blocks;
                    }
                    let Ok(value) = state.value(dst) else {
                        break 'blocks;
                    };
                    match defs.ops.get(&key) {
                        Some(id) => {
                            latest.insert(*id, value);
                            instances.entry(*id).or_default().push(Instance {
                                value,
                                latest: latest.clone(),
                            });
                        }
                        None => unmatched += 1,
                    }
                }
            }
            match flow {
                Flow::Next => {}
                Flow::Stop(_) => break 'blocks,
                Flow::Transfer(t) => {
                    if t.kind == TransferKind::Return {
                        break 'blocks;
                    }
                    match program.blocks.iter().position(|b| b.addr == t.to) {
                        Some(next) => {
                            at = next;
                            continue 'blocks;
                        }
                        None => break 'blocks,
                    }
                }
            }
        }
        at += 1;
        if at >= program.blocks.len() {
            break;
        }
    }
    Run {
        instances,
        low_unmapped,
        unmatched,
    }
}

#[derive(Default, Debug)]
pub(super) struct Tally {
    pub programs: usize,
    pub runs: usize,
    pub claims: usize,
    pub stated: usize,
    pub assumed: usize,
    pub checked: usize,
    pub skipped_premise: usize,
    pub unchecked_pointee: usize,
    pub unchecked_term: usize,
    pub unmatched_writes: usize,
    pub failing_claims: usize,
    pub failing_by_origin: BTreeMap<String, usize>,
    pub failures: Vec<String>,
    pub refusals: BTreeMap<String, usize>,
    pub build_fail: usize,
}

pub(super) fn check(
    program: &Program,
    tag: u64,
    rng: &mut Rng,
    runs: usize,
    tally: &mut Tally,
) -> bool {
    let arch = crate::Arch::from(arch_spec());
    let Some(artifact) = SsaArtifact::for_decompile_with_interface(
        &program.blocks,
        Some(&arch),
        interface(program.params, tag),
    ) else {
        tally.build_fail += 1;
        return false;
    };
    tally.programs += 1;
    let graph = artifact.graph();
    let addresses = artifact.addresses();
    let defs = def_map(graph);
    let records: Vec<Run> = (0..runs)
        .map(|i| execute(program, &defs, rng, i % 2 == 0))
        .collect();
    tally.runs += records.len();
    tally.unmatched_writes += records.iter().map(|r| r.unmatched).sum::<usize>();
    let entry_of = |run: &Run, reg: u64| {
        defs.entry
            .iter()
            .find(|(_, r)| *r == reg)
            .and_then(|(id, _)| run.instances.get(id)?.first().map(|i| i.value))
    };
    let mut failed = false;
    for value in graph.values.iter() {
        let Some(known) = addresses.provenance(value.id) else {
            continue;
        };
        let held = match known {
            Known::Held(held) => held,
            Known::Unknown(reason) => {
                let key = format!("{reason:?}");
                let key = key.split(['(', ' ']).next().unwrap_or("").to_string();
                *tally.refusals.entry(key).or_default() += 1;
                continue;
            }
        };
        tally.claims += 1;
        let premises = &held.confidence().premises;
        let assumed = premises.iter().next().is_some();
        if assumed {
            tally.assumed += 1
        } else {
            tally.stated += 1
        }
        let base = known.granted(premises).expect("held").clone();
        let mask = if value.var.size >= 16 {
            u128::MAX
        } else {
            (1u128 << (8 * value.var.size)) - 1
        };
        'runs: for run in &records {
            if assumed
                && premises.iter().any(|p| matches!(p, Premise::LowUnmapped))
                && !run.low_unmapped
            {
                tally.skipped_premise += 1;
                continue;
            }
            for instance in run.instances.get(&value.id).into_iter().flatten() {
                let origin = match &base.origin {
                    BaseOrigin::Formal { index, .. } => entry_of(run, REGS[*index]),
                    BaseOrigin::Frame => entry_of(run, SP),
                    BaseOrigin::Global { address } => Some(u128::from(*address)),
                    BaseOrigin::Pointee { .. } => {
                        tally.unchecked_pointee += 1;
                        continue 'runs;
                    }
                };
                let Some(origin) = origin else {
                    tally.unchecked_term += 1;
                    continue;
                };
                let mut expected = origin.wrapping_add(base.offset as i128 as u128);
                let mut terms_ok = true;
                for term in &base.terms {
                    match instance.latest.get(&term.value) {
                        Some(c) => {
                            expected = expected
                                .wrapping_add(c.wrapping_mul(term.coefficient as i128 as u128))
                        }
                        None => terms_ok = false,
                    }
                }
                if !terms_ok {
                    tally.unchecked_term += 1;
                    continue;
                }
                tally.checked += 1;
                if (expected & mask) != (instance.value & mask) {
                    tally.failing_claims += 1;
                    let def_kind = match graph
                        .def_inst(value.id)
                        .and_then(|i| graph.inst(i))
                        .map(|i| &i.payload)
                    {
                        Some(crate::graph::InstPayload::Phi { .. }) => "phi",
                        Some(_) => "op",
                        None => "entry",
                    };
                    let key = match &base.origin {
                        BaseOrigin::Formal { .. } => "Formal",
                        BaseOrigin::Frame => "Frame",
                        BaseOrigin::Global { .. } => "Global",
                        BaseOrigin::Pointee { .. } => "Pointee",
                    };
                    *tally
                        .failing_by_origin
                        .entry(format!(
                            "{}/{key}/{}/{def_kind}",
                            program.shape,
                            if assumed { "assumed" } else { "stated" }
                        ))
                        .or_default() += 1;
                    failed = true;
                    if tally.failures.len() < 12 {
                        let terms: Vec<String> = base
                            .terms
                            .iter()
                            .map(|t| format!("{}*{}", t.coefficient, graph.var(t.value).name()))
                            .collect();
                        tally.failures.push(format!(
                            "tag={tag} def={def_kind} shape={} value={}_{} origin={:?} offset={} terms={terms:?} premises={:?} expected={:#x} actual={:#x}",
                            program.shape,
                            value.var.name(),
                            value.var.version,
                            base.origin,
                            base.offset,
                            premises,
                            expected as u64,
                            instance.value
                        ));
                    }
                    break 'runs;
                }
            }
        }
    }
    failed
}

pub(super) fn render(program: &Program) -> String {
    let mut s = String::new();
    for b in &program.blocks {
        s.push_str(&format!("block {:#x}:\n", b.addr));
        for op in &b.ops {
            s.push_str(&format!("  {op}\n"));
        }
    }
    s
}

/// The obligation (engine.md, D864): no held base is refuted on seed 7's 3,000 programs.
#[test]
fn no_held_base_is_refuted() {
    let mut tally = Tally::default();
    let mut first_failing = None;
    for tag in 0..PROGRAMS {
        let mut rng = Rng(SEED.wrapping_mul(0x9E37_79B9).wrapping_add(tag) | 1);
        let program = generate(&mut rng);
        if check(&program, tag, &mut rng, 8, &mut tally) && first_failing.is_none() {
            first_failing = Some(render(&program));
        }
    }
    assert!(tally.checked > 0, "the oracle checked no claim: {tally:#?}");
    assert_eq!(
        tally.failing_claims,
        0,
        "{tally:#?}\n{}",
        first_failing.unwrap_or_default()
    );
}

/// Shrunk from seed 7: a phi of formal 0 and a number is `{Num, Formal 0}`, so it reads Mixed,
/// never formal 0 Stated (red on the `Bases(∅)` join).
#[test]
fn shrunk_phi_of_a_formal_and_a_number() {
    let mut entry = R2ILBlock::new(0x1000, 4);
    let cond = Varnode::unique(0x10, 1);
    entry.push(R2ILOp::IntLess {
        dst: cond.clone(),
        a: Varnode::register(24, 8),
        b: Varnode::constant(1 << 20, 8),
    });
    entry.push(R2ILOp::CBranch {
        target: Varnode::constant(0x1008, 8),
        cond,
    });
    let mut left = R2ILBlock::new(0x1004, 4);
    left.push(R2ILOp::Copy {
        dst: Varnode::register(16, 8),
        src: Varnode::register(0, 8),
    });
    left.push(R2ILOp::Branch {
        target: Varnode::constant(0x100c, 8),
    });
    let mut right = R2ILBlock::new(0x1008, 4);
    right.push(R2ILOp::IntMult {
        dst: Varnode::register(16, 8),
        a: Varnode::register(24, 8),
        b: Varnode::constant(3, 8),
    });
    let mut join = R2ILBlock::new(0x100c, 4);
    join.push(R2ILOp::Load {
        dst: Varnode::unique(0x20, 8),
        space: SpaceId::Ram,
        addr: Varnode::register(16, 8),
    });
    join.push(R2ILOp::Return {
        target: Varnode::register(LR, 8),
    });
    let program = Program {
        blocks: vec![entry, left, right, join],
        params: 1,
        shape: "shrunk",
    };
    let mut tally = Tally::default();
    let mut rng = Rng(3);
    let failed = check(&program, 0, &mut rng, 16, &mut tally);
    assert!(!failed, "{tally:#?}");
    assert_eq!(
        tally.refusals.get("Mixed"),
        Some(&2),
        "the phi and the load through it read Mixed: {tally:#?}"
    );
}
