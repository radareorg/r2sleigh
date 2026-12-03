//! Where a value points in the frame: an SSA value as a root plus a constant byte offset.
//!
//! One walker for the passes that read stack addresses before preparation (the stack-protector
//! check, slot promotion): through copies, constant adds and subtracts, and merges whose every
//! source points at the same place. `O(definitions + operands)` to build, `O(1)` per constant and
//! per chain.

use std::collections::{BTreeMap, BTreeSet};

use crate::arena::OpId;
use crate::dense::{Csr, DenseId, IdMap};
use crate::function::SSAFunction;
use crate::op::SSAOp;
use crate::value_table::VarId;

pub(crate) type Op = SSAOp<VarId>;

/// An address as a root value plus a constant byte offset.
pub(crate) type Affine = (VarId, i64);

/// Each variable's defining operation or merge, and where each operation sits.
pub(crate) struct Definitions {
    defs: IdMap<VarId, (OpId, Op)>,
    phis: IdMap<VarId, Vec<VarId>>,
    /// Where each operation sits: its block and its index there.
    positions: IdMap<OpId, (u64, usize)>,
    /// The block each merge heads.
    phi_blocks: IdMap<VarId, u64>,
    /// A bound on any definition chain: every step moves to an operand defined earlier.
    values: usize,
    /// Where each merge points, where its sources agree (`Merge::Place`).
    merges: IdMap<VarId, Merge>,
    /// Each value as a root and offset up to the first merge or opaque definition.
    chains: IdMap<VarId, Affine>,
    /// What each value computes to, as `r2il::eval` states it at its width, where it is constant.
    constants: IdMap<VarId, Option<u64>>,
    /// The merge solve moved a state past its height; whoever built these refuses the function.
    exhausted: Option<crate::fixpoint::Exhausted>,
}

/// Where a set of operations sits, for [`Definitions::defined_before_some`].
pub(crate) struct Reach {
    /// Each block holding one of the operations, with the last one's index.
    last: BTreeMap<u64, usize>,
    /// Each block strictly dominating a block in `last`.
    above: BTreeSet<u64>,
}

impl Reach {
    pub(crate) fn is_empty(&self) -> bool {
        self.last.is_empty()
    }
}

/// What a merge of addresses is, solved once over every merge of the function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Merge {
    /// No source resolved yet.
    Undefined,
    Place(Affine),
    Conflict,
}

impl Merge {
    fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Undefined, other) | (other, Self::Undefined) => other,
            (Self::Place(a), Self::Place(b)) if a == b => self,
            _ => Self::Conflict,
        }
    }
}

impl Definitions {
    pub(crate) fn of(func: &SSAFunction) -> Self {
        let values = func.values().len();
        let mut defs = IdMap::new(values);
        let mut phis = IdMap::new(values);
        let mut positions = IdMap::new(func.id_limit());
        let mut phi_blocks = IdMap::new(values);
        for addr in func.block_addrs() {
            let Some(block) = func.get_block(*addr) else {
                continue;
            };
            for (_, phi) in block.sited_phis() {
                phi_blocks.insert(phi.dst, *addr);
                phis.insert(
                    phi.dst,
                    phi.sources.iter().map(|(_, source)| *source).collect(),
                );
            }
            for (index, (id, op)) in block.sited().enumerate() {
                positions.insert(id, (*addr, index));
                if let Some(dst) = op.dst() {
                    defs.insert(*dst, (id, op.clone()));
                }
            }
        }
        let mut definitions = Self {
            defs,
            phis,
            positions,
            phi_blocks,
            values,
            merges: IdMap::new(values),
            chains: IdMap::new(values),
            constants: IdMap::new(values),
            exhausted: None,
        };
        definitions.index_constants(func);
        definitions.index_chains(func);
        definitions.solve_merges(func);
        definitions
    }

    /// Every value's constant, through the one evaluator (`crate::constant::computed`): each value
    /// is expanded once and a merge is never read through, so `O(values + operands)` in all.
    fn index_constants(&mut self, func: &SSAFunction) {
        for start in 0..self.values {
            let mut pending = vec![(VarId::from_index(start), false)];
            while let Some((var, ready)) = pending.pop() {
                if !ready && self.constants.contains(var) {
                    continue;
                }
                if let Some(bits) = func.var(var).constant_bits() {
                    self.constants.insert(var, Some(bits));
                    continue;
                }
                let op = (self.defs.get(var).map(|(_, op)| op))
                    .filter(|op| crate::optimize::folds_over_constants(op));
                let Some(op) = op else {
                    self.constants.insert(var, None);
                    continue;
                };
                if !ready {
                    // Unknown until it is folded, so a malformed cycle through it reads no constant.
                    self.constants.insert(var, None);
                    pending.push((var, true));
                    pending.extend(op.sources().iter().map(|source| (**source, false)));
                    continue;
                }
                let operands = (op.sources().iter())
                    .map(|source| self.constants.get(**source).copied().flatten())
                    .collect::<Option<Vec<_>>>();
                let folded = operands.and_then(|operands| {
                    let facts = |var: &VarId| crate::op::var_facts(func.var(*var));
                    crate::constant::computed(op, facts, &operands)
                });
                self.constants.insert(var, folded);
            }
        }
    }

    /// Every value's chain, each extending its source's: a walk stops at the first value already
    /// indexed, so every value is stepped once, `O(values)` steps in all.
    fn index_chains(&mut self, func: &SSAFunction) {
        for start in 0..self.values {
            let start = VarId::from_index(start);
            let mut path = Vec::new();
            let mut var = start;
            let (root, mut offset) = loop {
                if let Some(known) = self.chains.get(var).copied() {
                    break known;
                }
                match self.step(func, var) {
                    // A definition reads an earlier one, so no path is longer than the values.
                    Some((source, delta)) if path.len() < self.values => {
                        path.push((var, delta));
                        var = source;
                    }
                    _ => break (var, 0),
                }
            };
            self.chains.insert(var, (root, offset));
            for (stepped, delta) in path.into_iter().rev() {
                offset = offset.wrapping_add(delta);
                self.chains.insert(stepped, (root, offset));
            }
        }
    }

    /// One step of a chain: the source a copy or a constant add or subtract reads, and by how much
    /// it moves; none at a merge or anything else.
    fn step(&self, func: &SSAFunction, var: VarId) -> Option<(VarId, i64)> {
        if self.phis.get(var).is_some() {
            return None;
        }
        let constant = |var: VarId| self.constant(func, var);
        match self.op(var)? {
            (_, SSAOp::Copy { src, .. } | SSAOp::CallRestore { src, .. }) => Some((*src, 0)),
            (_, SSAOp::IntAdd { a, b, .. }) => match (constant(*b), constant(*a)) {
                (Some(amount), _) => Some((*a, amount)),
                (None, Some(amount)) => Some((*b, amount)),
                (None, None) => None,
            },
            (_, SSAOp::IntSub { a, b, .. }) => {
                constant(*b).map(|amount| (*a, amount.wrapping_neg()))
            }
            _ => None,
        }
    }

    /// Every merge's place, on the sparse driver: a cell only falls (`Undefined`, a place,
    /// `Conflict`), so the lattice has height 2.
    fn solve_merges(&mut self, func: &SSAFunction) {
        let order = self.phis.iter().map(|(dst, _)| dst).collect::<Vec<_>>();
        let chains = order
            .iter()
            .map(|dst| {
                let sources = self.phis.get(*dst).map(Vec::as_slice).unwrap_or_default();
                let chains = sources.iter().map(|source| self.chain(func, *source));
                (*dst, chains.collect::<Vec<_>>())
            })
            .collect::<IdMap<VarId, Vec<Affine>>>();
        let readers = Csr::from_pairs(
            self.values,
            chains.iter().flat_map(|(dst, chains)| {
                let phis = &self.phis;
                chains
                    .iter()
                    .filter(move |(root, _)| phis.get(*root).is_some())
                    .map(move |(root, _)| (*root, dst))
            }),
        );
        let solved = crate::fixpoint::sparse(
            "frame-address-merges",
            2,
            &order,
            &readers,
            Merge::Undefined,
            |dst, cells| {
                let sources = chains.get(dst).map(Vec::as_slice).unwrap_or_default();
                sources
                    .iter()
                    .fold(Merge::Undefined, |joined, (root, offset)| {
                        joined.join(match cells.get(*root).copied() {
                            Some(Merge::Place((inner, at))) => {
                                Merge::Place((inner, at.wrapping_add(*offset)))
                            }
                            Some(other) => other,
                            None => Merge::Place((*root, *offset)),
                        })
                    })
            },
        );
        // An exhausted driver is a defect: every merge stays unresolved, and the function refuses.
        self.merges = solved.unwrap_or_else(|exhausted| {
            self.exhausted = Some(exhausted);
            IdMap::new(self.values)
        });
    }

    /// Whether the merge solve exceeded its height: a defect the function refuses on.
    pub(crate) const fn exhausted(&self) -> Option<crate::fixpoint::Exhausted> {
        self.exhausted
    }

    /// The constant a value computes to at its width, its bits as an offset. `O(1)`.
    pub(crate) fn constant(&self, func: &SSAFunction, var: VarId) -> Option<i64> {
        let bits = func.var(var).constant_bits();
        let folded = || self.constants.get(var).copied().flatten();
        bits.or_else(folded).map(|bits| bits as i64)
    }

    /// The absolute address a root and offset are, where the root is a constant.
    pub(crate) fn absolute(&self, func: &SSAFunction, (root, offset): Affine) -> Option<u64> {
        let base = self.constant(func, root)?;
        u64::try_from(base.wrapping_add(offset)).ok()
    }

    /// The block whose merge defines `var`.
    pub(crate) fn phi_block(&self, var: VarId) -> Option<u64> {
        self.phi_blocks.get(var).copied()
    }

    /// The sources of the merge defining `var`, empty where no merge does.
    pub(crate) fn phi_sources(&self, var: VarId) -> &[VarId] {
        self.phis.get(var).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn op(&self, var: VarId) -> Option<&(OpId, Op)> {
        self.defs.get(var)
    }

    /// Where an operation sits: its block and its index there.
    pub(crate) fn position(&self, op: OpId) -> Option<(u64, usize)> {
        self.positions.get(op).copied()
    }

    /// Whether operation `a` runs before `b` on every path to `b`.
    pub(crate) fn precedes(&self, func: &SSAFunction, a: OpId, b: OpId) -> bool {
        match (self.position(a), self.position(b)) {
            (Some((block_a, at)), Some((block_b, bt))) if block_a == block_b => at < bt,
            (Some((block_a, _)), Some((block_b, _))) => func.dominates(block_a, block_b),
            _ => false,
        }
    }

    /// The blocks `ops` sit in, each with its last index, and every block strictly dominating one:
    /// each idom chain is walked until it meets a marked block, so `O(ops + blocks)` inserts.
    pub(crate) fn reach_of(
        &self,
        func: &SSAFunction,
        ops: impl IntoIterator<Item = OpId>,
    ) -> Reach {
        let mut last = BTreeMap::new();
        for (block, at) in ops.into_iter().filter_map(|op| self.position(op)) {
            let held = last.entry(block).or_insert(at);
            *held = (*held).max(at);
        }
        let mut above = BTreeSet::new();
        for block in last.keys() {
            let mut up = func.idom(*block);
            while let Some(dominator) = up.filter(|dominator| above.insert(*dominator)) {
                up = func.idom(dominator);
            }
        }
        Reach { last, above }
    }

    /// Whether `var`'s definition, an operation or a merge, runs before some operation of `reach` on
    /// every path to it. `O(log blocks)`.
    pub(crate) fn defined_before_some(&self, var: VarId, reach: &Reach) -> bool {
        let reaches = |block: u64, at: Option<usize>| {
            reach.above.contains(&block)
                || (reach.last.get(&block)).is_some_and(|last| at.is_none_or(|at| at < *last))
        };
        match (self.defs.get(var), self.phi_blocks.get(var)) {
            (Some((def, _)), _) => {
                (self.position(*def)).is_some_and(|(block, at)| reaches(block, Some(at)))
            }
            (None, Some(head)) => reaches(*head, None),
            _ => false,
        }
    }

    /// The value a run of copies forwards.
    pub(crate) fn copied(&self, mut var: VarId) -> VarId {
        for _ in 0..self.values {
            match self.op(var) {
                Some((_, SSAOp::Copy { src, .. } | SSAOp::CallRestore { src, .. })) => var = *src,
                _ => return var,
            }
        }
        var
    }

    /// An address as a root and a constant offset; a merge whose sources all agree is that place.
    pub(crate) fn affine(&self, func: &SSAFunction, var: VarId) -> Affine {
        let (root, offset) = self.chain(func, var);
        match self.merges.get(root).copied() {
            Some(Merge::Place((inner, at))) => (inner, at.wrapping_add(offset)),
            _ => (root, offset),
        }
    }

    /// `var` as a root and offset through copies and constant adds and subtracts, stopping at a merge.
    fn chain(&self, _func: &SSAFunction, var: VarId) -> Affine {
        self.chains.get(var).copied().unwrap_or((var, 0))
    }

    /// The load a value is, through copies: its operation, its address and its width.
    pub(crate) fn load(&self, func: &SSAFunction, var: VarId) -> Option<(OpId, Affine, u32)> {
        match self.op(self.copied(var)) {
            Some((id, SSAOp::Load { dst, addr, .. })) => {
                Some((*id, self.affine(func, *addr), func.var(*dst).size))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, SpaceId, Varnode};

    /// D755: AArch64 `sub sp, sp, 1, lsl 12; sub sp, sp, 0xd70` lifts its first amount as
    /// `0x1 << 0xc`, a constant, so the address it gives is one exact place.
    #[test]
    fn a_shifted_immediate_moves_the_stack_pointer_by_a_constant() {
        let mut arch = ArchSpec::new("aarch64");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("x0", 0, 8));
        arch.add_register(RegisterDef::new("sp", 16, 8));
        let sp = Varnode::register(16, 8);
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntLeft {
            dst: Varnode::unique(0, 8),
            a: Varnode::constant(1, 8),
            b: Varnode::constant(0xc, 4),
        });
        block.push(R2ILOp::IntSub {
            dst: sp.clone(),
            a: sp.clone(),
            b: Varnode::unique(0, 8),
        });
        block.push(R2ILOp::IntSub {
            dst: sp.clone(),
            a: sp.clone(),
            b: Varnode::constant(0xd70, 8),
        });
        block.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: sp,
            val: Varnode::register(0, 8),
        });
        let func =
            SSAFunction::from_blocks_raw(&[block], Some(&crate::Arch::from(arch))).expect("ssa");
        let defs = Definitions::of(&func);
        let block = func.get_block(0x1000).expect("block");
        let (shift, address) =
            block
                .sited()
                .fold((None, None), |(shift, address), (_, op)| match op {
                    SSAOp::IntLeft { dst, .. } => (Some(*dst), address),
                    SSAOp::Store { addr, .. } => (shift, Some(*addr)),
                    _ => (shift, address),
                });
        assert_eq!(defs.constant(&func, shift.expect("shift")), Some(0x1000));
        let (root, offset) = defs.affine(&func, address.expect("store"));
        assert_eq!(offset, -0x1d70);
        assert!(defs.op(root).is_none(), "rooted at the entry stack pointer");
    }
}
