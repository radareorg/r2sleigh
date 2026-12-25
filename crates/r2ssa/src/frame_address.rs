//! Where a value points in the frame: an SSA value as a root plus a constant byte offset.
//!
//! One walker for the stack-protector check and slot promotion, through copies, constants and
//! same-place merges; `O(definitions + operands)` to build, `O(1)` per question.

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
        // What the frame questions ask `constant` of, gathered here so no build rescans the ops.
        let (mut amounts, mut accessed) = (Vec::new(), Vec::new());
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
                match op {
                    SSAOp::IntAdd { a, b, .. } => amounts.extend([*a, *b]),
                    SSAOp::IntSub { b, .. } => amounts.push(*b),
                    SSAOp::Store { val, .. } => amounts.push(*val),
                    _ => {}
                }
                accessed.extend(accessed_address(op));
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
            // Only the values the frame questions reach are recorded.
            constants: IdMap::default(),
            exhausted: None,
        };
        let mut pending = Vec::new();
        let Self {
            defs, constants, ..
        } = &mut definitions;
        fold(func, defs, constants, &mut pending, amounts);
        definitions.index_chains(func);
        definitions.solve_merges(func);
        // What `absolute` is asked, each load or store address's root (D800's guard store), once
        // the merges are solved.
        let mut constants = std::mem::take(&mut definitions.constants);
        let roots = (accessed.into_iter()).map(|addr| definitions.affine(func, addr).0);
        fold(func, &definitions.defs, &mut constants, &mut pending, roots);
        definitions.constants = constants;
        definitions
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

    /// The constant a value computes to at its width, its bits as an offset, for an add or subtract
    /// amount, a stored value or a load or store address's root. `O(1)`.
    pub(crate) fn constant(&self, func: &SSAFunction, var: VarId) -> Option<i64> {
        let bits = func.var(var).constant_bits();
        let folded = || self.constants.get(var).copied().flatten();
        debug_assert!(
            bits.is_some() || self.constants.contains(var) || !self.folds(var),
            "{var:?}: a constant no build asked for"
        );
        bits.or_else(folded).map(|bits| bits as i64)
    }

    /// Whether `var`'s definition folds over constants.
    fn folds(&self, var: VarId) -> bool {
        (self.defs.get(var)).is_some_and(|(_, op)| crate::optimize::folds_over_constants(op))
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

/// The address a load or store reads or writes through: its root is asked at build (D800).
const fn accessed_address(op: &SSAOp<VarId>) -> Option<VarId> {
    match op {
        SSAOp::Load { addr, .. } | SSAOp::Store { addr, .. } => Some(*addr),
        _ => None,
    }
}

/// Each `asked` value's constant through the one evaluator (`crate::constant::computed`), each value
/// expanded once into `known`, `O(values + operands)`; a merge is never read through.
fn fold(
    func: &SSAFunction,
    defs: &IdMap<VarId, (OpId, Op)>,
    known: &mut IdMap<VarId, Option<u64>>,
    pending: &mut Vec<(VarId, bool)>,
    asked: impl IntoIterator<Item = VarId>,
) {
    let literal = |var: VarId| func.var(var).constant_bits();
    let folds = |var: VarId, known: &IdMap<VarId, _>| {
        let op = (defs.get(var).map(|(_, op)| op)).filter(|_| literal(var).is_none());
        op.filter(|op| !known.contains(var) && crate::optimize::folds_over_constants(op))
    };
    for var in asked {
        if folds(var, known).is_none() {
            continue;
        }
        pending.push((var, false));
        while let Some((var, ready)) = pending.pop() {
            let op = match ready {
                true => defs.get(var).map(|(_, op)| op),
                false => folds(var, known),
            };
            let Some(op) = op else {
                continue;
            };
            if !ready {
                // Unknown until it is folded, so a malformed cycle through it reads no constant.
                known.insert(var, None);
                pending.push((var, true));
                op.sources()
                    .for_each(|source| pending.push((*source, false)));
                continue;
            }
            let (mut operands, mut count, mut all) = ([0; 3], 0, true);
            op.sources().for_each(|source| {
                let value = literal(*source).or_else(|| known.get(*source).copied().flatten());
                match (operands.get_mut(count), value) {
                    (Some(slot), Some(value)) => *slot = value,
                    _ => all = false,
                }
                count += 1;
            });
            let facts = |var: &VarId| crate::op::var_facts(func.var(*var));
            let folded = all.then(|| crate::constant::computed(op, facts, &operands[..count]));
            known.insert(var, folded.flatten());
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
            ordering: r2il::AccessOrdering::Plain,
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

    /// A load's address rooted at `0x1 << 0xc`, no amount and no stored value: the root `absolute`
    /// reads is folded at build all the same.
    #[test]
    fn a_load_through_a_folded_root_is_at_its_absolute_address() {
        let mut arch = ArchSpec::new("aarch64");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("x0", 0, 8));
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntLeft {
            dst: Varnode::unique(0, 8),
            a: Varnode::constant(1, 8),
            b: Varnode::constant(0xc, 4),
        });
        block.push(R2ILOp::Load {
            ordering: r2il::AccessOrdering::Plain,
            dst: Varnode::register(0, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0, 8),
        });
        let func =
            SSAFunction::from_blocks_raw(&[block], Some(&crate::Arch::from(arch))).expect("ssa");
        let defs = Definitions::of(&func);
        let block = func.get_block(0x1000).expect("block");
        let loaded = (block.ops().iter()).find_map(|op| match op {
            SSAOp::Load { dst, .. } => Some(*dst),
            _ => None,
        });
        let (_, address, _) = defs.load(&func, loaded.expect("load")).expect("a load");
        assert_eq!(defs.absolute(&func, address), Some(0x1000));
    }

    /// A store's address rooted at `0x1 << 0xc` is folded at build, as a load's is: D800 asks
    /// whether it writes the guard.
    #[test]
    fn a_store_through_a_folded_root_is_at_its_absolute_address() {
        let mut arch = ArchSpec::new("aarch64");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("x0", 0, 8));
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntLeft {
            dst: Varnode::unique(0, 8),
            a: Varnode::constant(1, 8),
            b: Varnode::constant(0xc, 4),
        });
        block.push(R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: SpaceId::Ram,
            addr: Varnode::unique(0, 8),
            val: Varnode::register(0, 8),
        });
        let func =
            SSAFunction::from_blocks_raw(&[block], Some(&crate::Arch::from(arch))).expect("ssa");
        let defs = Definitions::of(&func);
        let block = func.get_block(0x1000).expect("block");
        let address = (block.ops().iter()).find_map(|op| match op {
            SSAOp::Store { addr, .. } => Some(*addr),
            _ => None,
        });
        let address = defs.affine(&func, address.expect("store"));
        assert_eq!(defs.absolute(&func, address), Some(0x1000));
    }

    /// A stored value is asked at build: `0x1 << 0xc` stored, read by nothing else, folds.
    #[test]
    fn a_stored_value_folds_at_build() {
        let mut arch = ArchSpec::new("aarch64");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("x0", 0, 8));
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntLeft {
            dst: Varnode::unique(0, 8),
            a: Varnode::constant(1, 8),
            b: Varnode::constant(0xc, 4),
        });
        block.push(R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: SpaceId::Ram,
            addr: Varnode::register(0, 8),
            val: Varnode::unique(0, 8),
        });
        let func =
            SSAFunction::from_blocks_raw(&[block], Some(&crate::Arch::from(arch))).expect("ssa");
        let defs = Definitions::of(&func);
        let block = func.get_block(0x1000).expect("block");
        let stored = (block.ops().iter()).find_map(|op| match op {
            SSAOp::Store { val, .. } => Some(*val),
            _ => None,
        });
        assert_eq!(defs.constant(&func, stored.expect("store")), Some(0x1000));
    }
}
