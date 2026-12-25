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
            let op = self.op(block, pool, a, dst.clone());
            block.push(op);
            pool.push(dst);
        }
    }

    /// A pool value one time in three, else a constant.
    fn operand(&mut self, pool: &[Varnode]) -> Varnode {
        if self.rng.below(3) == 0 {
            self.rng.pick(pool)
        } else {
            self.constant()
        }
    }

    /// One op writing `dst` from `a`; a lane or a store goes into `block` first.
    fn op(&mut self, block: &mut R2ILBlock, pool: &[Varnode], a: Varnode, dst: Varnode) -> R2ILOp {
        match self.rng.below(16) {
            0..=3 => R2ILOp::IntAdd {
                dst,
                a,
                b: self.operand(pool),
            },
            4 | 5 => R2ILOp::IntSub {
                dst,
                a,
                b: self.operand(pool),
            },
            6 => R2ILOp::IntMult {
                dst,
                a,
                b: Varnode::constant(self.rng.below(4) + 1, 8),
            },
            7 => R2ILOp::IntAnd {
                dst,
                a,
                b: self.constant(),
            },
            8 => R2ILOp::IntOr {
                dst,
                a,
                b: Varnode::constant(self.rng.below(8), 8),
            },
            9 => R2ILOp::IntXor {
                dst,
                a,
                b: self.rng.pick(pool),
            },
            10 => R2ILOp::IntNegate { dst, src: a },
            11 => R2ILOp::PtrAdd {
                dst,
                base: a,
                index: self.rng.pick(pool),
                element_size: [1, 4, 8][self.rng.below(3) as usize],
            },
            12 => self.narrowed(block, a, dst),
            13 | 14 => R2ILOp::Load {
                dst,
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
                    dst,
                    src: self.rng.pick(pool),
                }
            }
        }
    }

    /// Truncate to 32 bits and widen back: pointer erasure through a narrow lane.
    fn narrowed(&mut self, block: &mut R2ILBlock, a: Varnode, dst: Varnode) -> R2ILOp {
        let narrow = self.fresh(4);
        block.push(R2ILOp::Subpiece {
            dst: narrow.clone(),
            src: a,
            offset: 0,
        });
        match self.rng.below(2) {
            0 => R2ILOp::IntZExt { dst, src: narrow },
            _ => R2ILOp::IntSExt { dst, src: narrow },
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

fn ret() -> R2ILOp {
    R2ILOp::Return {
        target: Varnode::register(LR, 8),
    }
}

pub(super) fn generate(rng: &mut Rng) -> Program {
    let params = rng.below(4) as usize;
    let shape = rng.below(3);
    let mut g = Gen {
        rng,
        next_unique: 0,
    };
    let n = 2 + g.rng.below(6) as usize;
    let (blocks, shape) = match shape {
        0 => (g.line(n), "line"),
        1 => (g.diamond(n), "diamond"),
        _ => (g.counted_loop(n), "loop"),
    };
    Program {
        blocks,
        params,
        shape,
    }
}

impl Gen<'_> {
    fn line(&mut self, n: usize) -> Vec<R2ILBlock> {
        let mut b = R2ILBlock::new(0x1000, 4);
        let mut pool = regs_pool();
        if self.rng.below(2) == 0 {
            self.spill_reload(&mut b, &mut pool);
        }
        self.body(&mut b, &mut pool, n);
        b.push(ret());
        vec![b]
    }

    /// A block at `addr` of `1..=3` ops from its own pool that writes x2.
    fn arm(&mut self, addr: u64) -> R2ILBlock {
        let mut arm = R2ILBlock::new(addr, 4);
        let mut pool = regs_pool();
        let k = 1 + self.rng.below(3) as usize;
        self.body(&mut arm, &mut pool, k);
        self.write_regs(&mut arm, &pool, &[16]);
        arm
    }

    /// Each arm writes x2 from its own pool; the join reads it.
    fn diamond(&mut self, n: usize) -> Vec<R2ILBlock> {
        let mut entry = R2ILBlock::new(0x1000, 4);
        let mut pool = regs_pool();
        self.body(&mut entry, &mut pool, n / 2);
        let cond = self.fresh(1);
        entry.push(R2ILOp::IntLess {
            dst: cond.clone(),
            a: Varnode::register(24, 8),
            b: Varnode::constant(self.rng.below(1 << 20), 8),
        });
        entry.push(R2ILOp::CBranch {
            target: Varnode::constant(0x1008, 8),
            cond,
        });
        let mut left = self.arm(0x1004);
        left.push(R2ILOp::Branch {
            target: Varnode::constant(0x100c, 8),
        });
        let right = self.arm(0x1008);
        let mut join = R2ILBlock::new(0x100c, 4);
        let mut jp = regs_pool();
        self.body(&mut join, &mut jp, n);
        join.push(ret());
        vec![entry, left, right, join]
    }

    /// x3 counts down from a small bound; the body rewrites x2 each iteration.
    fn counted_loop(&mut self, n: usize) -> Vec<R2ILBlock> {
        let mut entry = R2ILBlock::new(0x1000, 4);
        let mut pool = regs_pool();
        self.body(&mut entry, &mut pool, n / 2);
        self.write_regs(&mut entry, &pool, &[16]);
        entry.push(R2ILOp::Copy {
            dst: Varnode::register(24, 8),
            src: Varnode::constant(1 + self.rng.below(4), 8),
        });
        let mut body = R2ILBlock::new(0x1004, 4);
        let mut bp = regs_pool();
        self.body(&mut body, &mut bp, n);
        self.write_regs(&mut body, &bp, &[16]);
        body.push(R2ILOp::IntSub {
            dst: Varnode::register(24, 8),
            a: Varnode::register(24, 8),
            b: Varnode::constant(1, 8),
        });
        let cond = self.fresh(1);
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
        self.body(&mut exit, &mut ep, 2);
        exit.push(ret());
        vec![entry, body, exit]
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

/// Every SSA value's instances so far, and the latest of each.
#[derive(Default)]
struct Recorder {
    latest: BTreeMap<ValueId, u128>,
    instances: BTreeMap<ValueId, Vec<Instance>>,
    unmatched: usize,
}

impl Recorder {
    fn record(&mut self, id: ValueId, value: u128) {
        self.latest.insert(id, value);
        self.instances.entry(id).or_default().push(Instance {
            value,
            latest: self.latest.clone(),
        });
    }

    /// The SSA value an IL write to `dst` defines; `false` where its value cannot be read.
    fn wrote<M: r2il::eval::Mapped>(
        &mut self,
        defs: &DefMap,
        at: (u64, &mut BTreeMap<(bool, u64), usize>),
        dst: &Varnode,
        state: &mut State<M>,
    ) -> bool {
        let unique = dst.space == SpaceId::Unique;
        if !unique && dst.space != SpaceId::Register {
            return true;
        }
        let (addr, counts) = at;
        let k = counts.entry((unique, dst.offset)).or_default();
        let key = (addr, unique, dst.offset, *k);
        *k += 1;
        let Ok(value) = state.value(dst) else {
            return false;
        };
        match defs.ops.get(&key) {
            Some(id) => self.record(*id, value),
            None => self.unmatched += 1,
        }
        true
    }

    /// Runs block `at`; the block it moves to, `None` where the run ends.
    fn block<M: r2il::eval::Mapped>(
        &mut self,
        program: &Program,
        at: usize,
        defs: &DefMap,
        state: &mut State<M>,
    ) -> Option<usize> {
        let block = &program.blocks[at];
        for (id, reg) in defs.phis.get(&block.addr).into_iter().flatten() {
            if let Some(v) = state.register(*reg, 8) {
                self.record(*id, v);
            }
        }
        let mut counts = BTreeMap::new();
        for op in &block.ops {
            let flow = r2il::eval::step(op, state);
            if matches!(flow, Flow::Stop(_)) {
                return None;
            }
            if let Some(dst) = op.output()
                && !self.wrote(defs, (block.addr, &mut counts), dst, state)
            {
                return None;
            }
            match flow {
                Flow::Next => {}
                Flow::Stop(_) => return None,
                Flow::Transfer(t) if t.kind == TransferKind::Return => return None,
                Flow::Transfer(t) => return program.blocks.iter().position(|b| b.addr == t.to),
            }
        }
        (at + 1 < program.blocks.len()).then_some(at + 1)
    }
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
    let mut recorder = Recorder::default();
    for (id, offset) in &defs.entry {
        if let Some(v) = entry.get(offset) {
            recorder.latest.insert(*id, *v);
            recorder.instances.entry(*id).or_default().push(Instance {
                value: *v,
                latest: BTreeMap::new(),
            });
        }
    }
    let mut at = Some(0);
    while let Some(block) = at {
        at = recorder.block(program, block, defs, &mut state);
    }
    Run {
        instances: recorder.instances,
        low_unmapped,
        unmatched: recorder.unmatched,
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

/// The concrete value a held `base` names in `instance`, `None` where a term is not in it.
fn expected(base: &super::AddressBase, origin: u128, instance: &Instance) -> Option<u128> {
    let mut expected = origin.wrapping_add(base.offset as i128 as u128);
    for term in &base.terms {
        let c = instance.latest.get(&term.value)?;
        expected = expected.wrapping_add(c.wrapping_mul(term.coefficient as i128 as u128));
    }
    Some(expected)
}

/// A held base the oracle checks against every run its premises admit.
struct Claim<'g> {
    graph: &'g crate::graph::SsaGraph,
    value: &'g crate::graph::GraphValue,
    base: super::AddressBase,
    premises: &'g r2source::Premises,
    assumed: bool,
}

/// What a run states about one value's claim.
enum Verdict {
    Held,
    Unchecked,
    /// The value `expected` and `actual` in some instance.
    Refuted(u128, u128),
}

impl Claim<'_> {
    /// The verdict over `run`'s instances; the entry register `entry_of` names for an origin.
    fn over(
        &self,
        run: &Run,
        entry_of: impl Fn(u64) -> Option<u128>,
        tally: &mut Tally,
    ) -> Verdict {
        let mask = match self.value.var.size {
            16.. => u128::MAX,
            size => (1u128 << (8 * size)) - 1,
        };
        for instance in run.instances.get(&self.value.id).into_iter().flatten() {
            let origin = match &self.base.origin {
                BaseOrigin::Formal { index, .. } => entry_of(REGS[*index]),
                BaseOrigin::Frame => entry_of(SP),
                BaseOrigin::Global { address } => Some(u128::from(*address)),
                BaseOrigin::Pointee { .. } => {
                    tally.unchecked_pointee += 1;
                    return Verdict::Unchecked;
                }
            };
            let Some(expected) = origin.and_then(|origin| expected(&self.base, origin, instance))
            else {
                tally.unchecked_term += 1;
                continue;
            };
            tally.checked += 1;
            if (expected & mask) != (instance.value & mask) {
                return Verdict::Refuted(expected, instance.value);
            }
        }
        Verdict::Held
    }

    /// Counts the refutation under its shape, origin and definition, and keeps the first twelve.
    fn refuted(&self, program: &Program, tag: u64, seen: (u128, u128), tally: &mut Tally) {
        tally.failing_claims += 1;
        let def_kind = match (self.graph.def_inst(self.value.id))
            .and_then(|i| self.graph.inst(i))
            .map(|i| &i.payload)
        {
            Some(crate::graph::InstPayload::Phi { .. }) => "phi",
            Some(_) => "op",
            None => "entry",
        };
        let key = match &self.base.origin {
            BaseOrigin::Formal { .. } => "Formal",
            BaseOrigin::Frame => "Frame",
            BaseOrigin::Global { .. } => "Global",
            BaseOrigin::Pointee { .. } => "Pointee",
        };
        let held = if self.assumed { "assumed" } else { "stated" };
        let class = format!("{}/{key}/{held}/{def_kind}", program.shape);
        *tally.failing_by_origin.entry(class).or_default() += 1;
        if tally.failures.len() >= 12 {
            return;
        }
        let base = &self.base;
        let terms: Vec<String> = (base.terms.iter())
            .map(|t| format!("{}*{}", t.coefficient, self.graph.var(t.value).name()))
            .collect();
        tally.failures.push(format!(
            "tag={tag} def={def_kind} shape={} value={}_{} origin={:?} offset={} terms={terms:?} premises={:?} expected={:#x} actual={:#x}",
            program.shape,
            self.value.var.name(),
            self.value.var.version,
            base.origin,
            base.offset,
            self.premises,
            seen.0 as u64,
            seen.1
        ));
    }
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
        (defs.entry.iter())
            .find(|(_, r)| *r == reg)
            .and_then(|(id, _)| run.instances.get(id)?.first().map(|i| i.value))
    };
    let mut failed = false;
    for value in graph.values.iter() {
        let Some(claim) = addresses
            .provenance(value.id)
            .and_then(|known| claim(graph, value, known, tally))
        else {
            continue;
        };
        let low = claim
            .premises
            .iter()
            .any(|p| matches!(p, Premise::LowUnmapped));
        for run in &records {
            if claim.assumed && low && !run.low_unmapped {
                tally.skipped_premise += 1;
                continue;
            }
            match claim.over(run, |reg| entry_of(run, reg), tally) {
                Verdict::Held => {}
                Verdict::Unchecked => break,
                Verdict::Refuted(expected, actual) => {
                    claim.refuted(program, tag, (expected, actual), tally);
                    failed = true;
                    break;
                }
            }
        }
    }
    failed
}

/// The claim `known` makes for `value`, counting it; a refusal is counted by its reason.
fn claim<'g>(
    graph: &'g crate::graph::SsaGraph,
    value: &'g crate::graph::GraphValue,
    known: &'g Known<super::AddressBase, super::BaseRefusal>,
    tally: &mut Tally,
) -> Option<Claim<'g>> {
    let held = match known {
        Known::Held(held) => held,
        Known::Unknown(reason) => {
            let key = format!("{reason:?}");
            let key = key.split(['(', ' ']).next().unwrap_or("").to_string();
            *tally.refusals.entry(key).or_default() += 1;
            return None;
        }
    };
    tally.claims += 1;
    let premises = &held.confidence().premises;
    let assumed = premises.iter().next().is_some();
    if assumed {
        tally.assumed += 1;
    } else {
        tally.stated += 1;
    }
    Some(Claim {
        graph,
        value,
        base: known.granted(premises).expect("held").clone(),
        premises,
        assumed,
    })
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
