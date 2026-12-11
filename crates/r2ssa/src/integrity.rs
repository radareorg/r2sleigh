//! Whole-function structural validation for canonical SSA.
//!
//! This validator checks facts that cannot be established by looking at one
//! operation in isolation: every non-entry value has exactly one definition,
//! phi inputs stay aligned with CFG predecessors, and phi storage/width facts
//! agree with the exact SSA value they describe.

use rustc_hash::{FxHashMap, FxHashSet};
use std::fmt;

use crate::function::{DefSite, SSAFunction, SourceSite};
use crate::graph::{InstId, SsaGraph, ValueId};
use crate::semantic::{PreparedFunctionFacts, SourceCallArgumentValue};
use crate::{CanonicalStorageId, SSAOp, SSAVar, VarId};

/// The scalar-width rule violated by one regular SSA operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarWidthRule {
    /// A copy preserves the exact bitvector width.
    CopyPreservesWidth,
    /// Integer comparisons produce a one-byte boolean value.
    ComparisonProducesBoolean,
    /// Both integer-comparison operands have the same width.
    ComparisonOperandsMatch,
    /// An extension strictly increases the source width.
    ExtensionWidens,
}

/// The invariant a validated function broke, without the sites that name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityRule {
    BlockOrderMismatch,
    EntryOutsideBlockDomain,
    RootHasPredecessors,
    RootDoesNotEnter,
    PredecessorOutsideBlockDomain,
    SuccessorOutsideBlockDomain,
    PredecessorNotReciprocal,
    SuccessorNotReciprocal,
    DefinitionAtVersionZero,
    DuplicateDefinition,
    MissingDefinition,
    PhiPredecessorMismatch,
    PhiWidthMismatch,
    PhiStorageMismatch,
    ScalarWidthMismatch,
    ZeroWidthValue,
    UseNotDominated,
    BoundaryValueNotDominated,
}

impl fmt::Display for IntegrityRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BlockOrderMismatch => "the block order does not cover the stored blocks",
            Self::EntryOutsideBlockDomain => "the entry is not a stored block",
            Self::RootHasPredecessors => "the root is reached by an edge",
            Self::RootDoesNotEnter => "the root does not lead to the entry alone",
            Self::PredecessorOutsideBlockDomain => {
                "a block has a predecessor outside the stored blocks"
            }
            Self::SuccessorOutsideBlockDomain => {
                "a block has a successor outside the stored blocks"
            }
            Self::PredecessorNotReciprocal => {
                "a predecessor edge is not matched by a successor edge"
            }
            Self::SuccessorNotReciprocal => "a successor edge is not matched by a predecessor edge",
            Self::DefinitionAtVersionZero => "a definition has version zero",
            Self::DuplicateDefinition => "a value is defined twice",
            Self::MissingDefinition => "a use has no definition",
            Self::PhiPredecessorMismatch => "a phi disagrees with its block's predecessors",
            Self::PhiWidthMismatch => "a phi source differs in width from its destination",
            Self::PhiStorageMismatch => "a phi's storage differs from its retained storage",
            Self::ScalarWidthMismatch => "an operation violates a scalar-width rule",
            Self::ZeroWidthValue => "a value has zero width",
            Self::UseNotDominated => "a read is not dominated by its definition",
            Self::BoundaryValueNotDominated => {
                "a boundary fact names a value its definition does not dominate"
            }
        })
    }
}

impl SsaIntegrityError {
    /// The invariant this violation breaks.
    pub const fn rule(&self) -> IntegrityRule {
        match self {
            Self::BlockOrderMismatch { .. } => IntegrityRule::BlockOrderMismatch,
            Self::EntryOutsideBlockDomain { .. } => IntegrityRule::EntryOutsideBlockDomain,
            Self::RootHasPredecessors { .. } => IntegrityRule::RootHasPredecessors,
            Self::RootDoesNotEnter { .. } => IntegrityRule::RootDoesNotEnter,
            Self::PredecessorOutsideBlockDomain { .. } => {
                IntegrityRule::PredecessorOutsideBlockDomain
            }
            Self::SuccessorOutsideBlockDomain { .. } => IntegrityRule::SuccessorOutsideBlockDomain,
            Self::PredecessorNotReciprocal { .. } => IntegrityRule::PredecessorNotReciprocal,
            Self::SuccessorNotReciprocal { .. } => IntegrityRule::SuccessorNotReciprocal,
            Self::DefinitionAtVersionZero { .. } => IntegrityRule::DefinitionAtVersionZero,
            Self::DuplicateDefinition { .. } => IntegrityRule::DuplicateDefinition,
            Self::MissingDefinition { .. } => IntegrityRule::MissingDefinition,
            Self::PhiPredecessorMismatch { .. } => IntegrityRule::PhiPredecessorMismatch,
            Self::PhiWidthMismatch { .. } => IntegrityRule::PhiWidthMismatch,
            Self::PhiStorageMismatch { .. } => IntegrityRule::PhiStorageMismatch,
            Self::ScalarWidthMismatch { .. } => IntegrityRule::ScalarWidthMismatch,
            Self::ZeroWidthValue { .. } => IntegrityRule::ZeroWidthValue,
            Self::UseNotDominated { .. } => IntegrityRule::UseNotDominated,
            Self::BoundaryValueNotDominated { .. } => IntegrityRule::BoundaryValueNotDominated,
        }
    }
}

/// A whole-function SSA invariant violation.
#[derive(Debug, Clone, PartialEq)]
pub enum SsaIntegrityError {
    BlockOrderMismatch {
        ordered: Vec<u64>,
        stored_count: usize,
    },
    EntryOutsideBlockDomain {
        entry: u64,
    },
    /// The root is reached by an edge, so the values the function is
    /// entered with would have no block of their own to be defined in.
    RootHasPredecessors {
        root: u64,
        predecessors: Vec<u64>,
    },
    /// The root is neither the entry nor the entry-edge block leading only
    /// to it.
    RootDoesNotEnter {
        root: u64,
        entry: u64,
        successors: Vec<u64>,
    },
    PredecessorOutsideBlockDomain {
        block_addr: u64,
        predecessor: u64,
    },
    SuccessorOutsideBlockDomain {
        block_addr: u64,
        successor: u64,
    },
    PredecessorNotReciprocal {
        block_addr: u64,
        predecessor: u64,
    },
    SuccessorNotReciprocal {
        block_addr: u64,
        successor: u64,
    },
    DefinitionAtVersionZero {
        block_addr: u64,
        site: DefSite,
        var: SSAVar,
    },
    DuplicateDefinition {
        var: SSAVar,
        first_block_addr: u64,
        first_site: DefSite,
        duplicate_block_addr: u64,
        duplicate_site: DefSite,
    },
    MissingDefinition {
        block_addr: u64,
        site: SourceSite,
        var: SSAVar,
    },
    PhiPredecessorMismatch {
        block_addr: u64,
        phi_idx: usize,
        expected: Vec<u64>,
        actual: Vec<u64>,
    },
    PhiWidthMismatch {
        block_addr: u64,
        phi_idx: usize,
        dst: SSAVar,
        source_idx: usize,
        source: SSAVar,
    },
    PhiStorageMismatch {
        block_addr: u64,
        phi_idx: usize,
        dst: SSAVar,
        declared: CanonicalStorageId,
        retained: Option<CanonicalStorageId>,
    },
    ScalarWidthMismatch {
        block_addr: u64,
        op_idx: usize,
        rule: ScalarWidthRule,
        op: SSAOp,
    },
    ZeroWidthValue {
        block_addr: u64,
        site: SsaValueSite,
        var: SSAVar,
    },
    /// A read whose definition does not dominate it: an operation reading a
    /// value defined later in its block or in a block that does not dominate
    /// its own, or a phi input defined where it does not dominate the edge's
    /// predecessor.
    UseNotDominated {
        block_addr: u64,
        site: SourceSite,
        var: SSAVar,
        def_block_addr: u64,
        def_site: DefSite,
    },
    /// A fact of the sealed function (a call's argument, a return's value, a branch's condition)
    /// names a value whose definition does not dominate the place the fact reads it.
    BoundaryValueNotDominated {
        fact: &'static str,
        site: BoundarySite,
        var: SSAVar,
    },
}

/// Where a boundary fact reads a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundarySite {
    /// Before this operation.
    Inst(InstId),
    /// At the end of the block at this address, where its branch is.
    BlockEnd(u64),
}

/// Exact site at which a zero-width SSA value was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsaValueSite {
    Definition(DefSite),
    Source(SourceSite),
}

impl fmt::Display for SsaIntegrityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlockOrderMismatch {
                ordered,
                stored_count,
            } => write!(
                f,
                "SSA block order {ordered:?} does not bijectively cover {stored_count} stored blocks"
            ),
            Self::EntryOutsideBlockDomain { entry } => write!(
                f,
                "SSA entry 0x{entry:x} is not present in the stored block domain"
            ),
            Self::RootHasPredecessors { root, predecessors } => {
                write!(f, "SSA root 0x{root:x} is reached from {predecessors:x?}")
            }
            Self::RootDoesNotEnter {
                root,
                entry,
                successors,
            } => write!(
                f,
                "SSA root 0x{root:x} does not lead to the entry 0x{entry:x} alone: it leads to {successors:x?}"
            ),
            Self::PredecessorOutsideBlockDomain {
                block_addr,
                predecessor,
            } => write!(
                f,
                "SSA block 0x{block_addr:x} has CFG predecessor 0x{predecessor:x} outside the stored block domain"
            ),
            Self::SuccessorOutsideBlockDomain {
                block_addr,
                successor,
            } => write!(
                f,
                "SSA block 0x{block_addr:x} has CFG successor 0x{successor:x} outside the stored block domain"
            ),
            Self::PredecessorNotReciprocal {
                block_addr,
                predecessor,
            } => write!(
                f,
                "SSA block 0x{block_addr:x} names CFG predecessor 0x{predecessor:x}, but that predecessor does not name the block as a successor"
            ),
            Self::SuccessorNotReciprocal {
                block_addr,
                successor,
            } => write!(
                f,
                "SSA block 0x{block_addr:x} names CFG successor 0x{successor:x}, but that successor does not name the block as a predecessor"
            ),
            Self::DefinitionAtVersionZero {
                block_addr,
                site,
                var,
            } => write!(
                f,
                "SSA destination {var} at {site:?} in block 0x{block_addr:x} has version zero"
            ),
            Self::DuplicateDefinition {
                var,
                first_block_addr,
                first_site,
                duplicate_block_addr,
                duplicate_site,
            } => write!(
                f,
                "SSA value {var} is defined twice: {first_site:?} in block \
                 0x{first_block_addr:x} and {duplicate_site:?} in block \
                 0x{duplicate_block_addr:x}"
            ),
            Self::MissingDefinition {
                block_addr,
                site,
                var,
            } => write!(
                f,
                "non-entry SSA use {var} at {site:?} in block 0x{block_addr:x} has no exact definition"
            ),
            Self::PhiPredecessorMismatch {
                block_addr,
                phi_idx,
                expected,
                actual,
            } => write!(
                f,
                "phi {phi_idx} in block 0x{block_addr:x} has predecessor sequence \
                 {actual:?}, expected {expected:?}"
            ),
            Self::PhiWidthMismatch {
                block_addr,
                phi_idx,
                dst,
                source_idx,
                source,
            } => write!(
                f,
                "phi {phi_idx} source {source_idx} ({source}) in block 0x{block_addr:x} \
                 does not match destination {dst} width"
            ),
            Self::PhiStorageMismatch {
                block_addr,
                phi_idx,
                dst,
                declared,
                retained,
            } => write!(
                f,
                "phi {phi_idx} in block 0x{block_addr:x} declares storage {declared:?} \
                 for {dst}, but its retained storage is {retained:?}"
            ),
            Self::ScalarWidthMismatch {
                block_addr,
                op_idx,
                rule,
                ..
            } => write!(
                f,
                "SSA operation {op_idx} in block 0x{block_addr:x} violates scalar-width rule {rule:?}"
            ),
            Self::ZeroWidthValue {
                block_addr,
                site,
                var,
            } => write!(
                f,
                "SSA value {var} at {site:?} in block 0x{block_addr:x} has zero width"
            ),
            Self::UseNotDominated {
                block_addr,
                site,
                var,
                def_block_addr,
                def_site,
            } => write!(
                f,
                "SSA value {var} read at {site:?} in block 0x{block_addr:x} is defined at \
                 {def_site:?} in block 0x{def_block_addr:x}, which does not dominate the read"
            ),
            Self::BoundaryValueNotDominated { fact, site, var } => write!(
                f,
                "the {fact} fact names {var} at {site:?}, which its definition does not dominate"
            ),
        }
    }
}

impl std::error::Error for SsaIntegrityError {}

#[derive(Debug, Clone, Copy)]
struct DefinitionLocation {
    block_addr: u64,
    site: DefSite,
}

#[derive(Debug)]
struct BlockTopology {
    predecessors: Vec<u64>,
    successors: Vec<u64>,
    predecessor_set: FxHashSet<u64>,
    successor_set: FxHashSet<u64>,
}

/// Validate the structural and scalar-width invariants of one SSA function.
///
/// Version zero is the explicit entry/live-in domain, so version-zero sources
/// (including constants) need no definition. Every source with a nonzero
/// version must match one exact [`SSAVar`] definition. The scan is
/// deterministic and linear in definitions, uses, and CFG edges (with
/// expected constant-time hash lookups).
#[expect(
    clippy::result_large_err,
    reason = "integrity diagnostics retain the exact offending SSA operation and values; validation runs only at artifact boundaries"
)]
pub fn validate_ssa_function(function: &SSAFunction) -> Result<(), SsaIntegrityError> {
    let ordered = function.block_addrs();
    let block_domain = ordered.iter().copied().collect::<FxHashSet<_>>();
    if ordered.len() != function.num_blocks()
        || block_domain.len() != ordered.len()
        || ordered
            .iter()
            .any(|addr| function.get_block(*addr).is_none())
    {
        return Err(SsaIntegrityError::BlockOrderMismatch {
            ordered: ordered.to_vec(),
            stored_count: function.num_blocks(),
        });
    }
    let root = function.root();
    for entry in [root, function.entry] {
        if !block_domain.contains(&entry) {
            return Err(SsaIntegrityError::EntryOutsideBlockDomain { entry });
        }
    }
    // The root is where the entry values are defined, so nothing may reach
    // it; where it is not the entry itself it is the entry-edge block, which
    // does nothing but lead there.
    let predecessors = function.predecessors(root);
    if !predecessors.is_empty() {
        return Err(SsaIntegrityError::RootHasPredecessors { root, predecessors });
    }
    if root != function.entry {
        let successors = function.successors(root);
        if root != crate::cfg::ENTRY_EDGE || successors != [function.entry] {
            return Err(SsaIntegrityError::RootDoesNotEnter {
                root,
                entry: function.entry,
                successors,
            });
        }
    }

    // `SsaGraph` stores only `block_order`, so every retained CFG edge must be
    // closed over that exact domain. Cache both directions once: deterministic
    // iteration follows `block_order` and the CFG's stable adjacency order,
    // while reciprocal membership remains expected O(1) per edge.
    let topology = ordered
        .iter()
        .map(|addr| {
            let predecessors = function.predecessors(*addr);
            let successors = function.successors(*addr);
            (
                *addr,
                BlockTopology {
                    predecessor_set: predecessors.iter().copied().collect(),
                    successor_set: successors.iter().copied().collect(),
                    predecessors,
                    successors,
                },
            )
        })
        .collect::<FxHashMap<_, _>>();

    for block_addr in ordered {
        let block_topology = topology
            .get(block_addr)
            .expect("topology is indexed from the validated block order");
        for predecessor in &block_topology.predecessors {
            if !block_domain.contains(predecessor) {
                return Err(SsaIntegrityError::PredecessorOutsideBlockDomain {
                    block_addr: *block_addr,
                    predecessor: *predecessor,
                });
            }
            let predecessor_topology = topology
                .get(predecessor)
                .expect("stored-domain predecessor has cached topology");
            if !predecessor_topology.successor_set.contains(block_addr) {
                return Err(SsaIntegrityError::PredecessorNotReciprocal {
                    block_addr: *block_addr,
                    predecessor: *predecessor,
                });
            }
        }
        for successor in &block_topology.successors {
            if !block_domain.contains(successor) {
                return Err(SsaIntegrityError::SuccessorOutsideBlockDomain {
                    block_addr: *block_addr,
                    successor: *successor,
                });
            }
            let successor_topology = topology
                .get(successor)
                .expect("stored-domain successor has cached topology");
            if !successor_topology.predecessor_set.contains(block_addr) {
                return Err(SsaIntegrityError::SuccessorNotReciprocal {
                    block_addr: *block_addr,
                    successor: *successor,
                });
            }
        }
    }

    let mut definitions = crate::dense::IdMap::<VarId, DefinitionLocation>::default();
    let var = |id: &VarId| function.var(*id);

    // Complete the definition table before checking uses: a legal SSA use can
    // precede its textual definition through a loop-carried phi edge.
    for block in function.blocks() {
        let mut failure = None;
        block.for_each_def(|definition| {
            if failure.is_some() {
                return;
            }
            let id = *definition.var;
            let var = var(definition.var);
            if var.size == 0 {
                failure = Some(SsaIntegrityError::ZeroWidthValue {
                    block_addr: block.addr,
                    site: SsaValueSite::Definition(definition.site),
                    var: var.clone(),
                });
                return;
            }
            if var.version == 0 {
                failure = Some(SsaIntegrityError::DefinitionAtVersionZero {
                    block_addr: block.addr,
                    site: definition.site,
                    var: var.clone(),
                });
                return;
            }
            let location = DefinitionLocation {
                block_addr: block.addr,
                site: definition.site,
            };
            if let Some(first) = definitions.insert(id, location) {
                failure = Some(SsaIntegrityError::DuplicateDefinition {
                    var: var.clone(),
                    first_block_addr: first.block_addr,
                    first_site: first.site,
                    duplicate_block_addr: block.addr,
                    duplicate_site: definition.site,
                });
            }
        });
        if let Some(failure) = failure {
            return Err(failure);
        }
    }

    let domtree = function.domtree();
    for block in function.blocks() {
        // Query once per block so the full validator remains linear in CFG
        // edges even when a merge block carries several phi values.
        let expected_predecessors = topology
            .get(&block.addr)
            .expect("validated SSA block has cached topology")
            .predecessors
            .clone();

        for (phi_idx, phi) in block.phis().iter().enumerate() {
            let actual_predecessors = phi
                .sources
                .iter()
                .map(|(predecessor, _)| *predecessor)
                .collect::<Vec<_>>();
            let mut seen_predecessors =
                FxHashSet::with_capacity_and_hasher(actual_predecessors.len(), Default::default());
            let has_duplicate = actual_predecessors
                .iter()
                .any(|predecessor| !seen_predecessors.insert(*predecessor));
            if has_duplicate || actual_predecessors != expected_predecessors {
                return Err(SsaIntegrityError::PhiPredecessorMismatch {
                    block_addr: block.addr,
                    phi_idx,
                    expected: expected_predecessors,
                    actual: actual_predecessors,
                });
            }

            let dst = var(&phi.dst);
            for (source_idx, (pred_addr, source)) in phi.sources.iter().enumerate() {
                let source = var(source);
                if source.size == 0 {
                    return Err(SsaIntegrityError::ZeroWidthValue {
                        block_addr: block.addr,
                        site: SsaValueSite::Source(SourceSite::Phi {
                            phi_idx,
                            src_idx: source_idx,
                            pred_addr: *pred_addr,
                        }),
                        var: source.clone(),
                    });
                }
                if source.size != dst.size {
                    return Err(SsaIntegrityError::PhiWidthMismatch {
                        block_addr: block.addr,
                        phi_idx,
                        dst: dst.clone(),
                        source_idx,
                        source: source.clone(),
                    });
                }
            }

            if let Some(declared) = phi.canonical_storage {
                let retained = function.storage_of(phi.dst);
                if declared.size != dst.size || retained != Some(declared) {
                    return Err(SsaIntegrityError::PhiStorageMismatch {
                        block_addr: block.addr,
                        phi_idx,
                        dst: dst.clone(),
                        declared,
                        retained,
                    });
                }
            }
        }

        for (op_idx, op) in block.ops().iter().enumerate() {
            let mut zero_width_source = None;
            let mut source_idx = 0usize;
            op.sources().for_each(|source| {
                let source = var(source);
                if zero_width_source.is_none() && source.size == 0 {
                    zero_width_source = Some((source_idx, source.clone()));
                }
                source_idx += 1;
            });
            if let Some((src_idx, var)) = zero_width_source {
                return Err(SsaIntegrityError::ZeroWidthValue {
                    block_addr: block.addr,
                    site: SsaValueSite::Source(SourceSite::Op { op_idx, src_idx }),
                    var,
                });
            }
            if let Some(rule) = scalar_width_violation(op, |id| var(id).size) {
                return Err(SsaIntegrityError::ScalarWidthMismatch {
                    block_addr: block.addr,
                    op_idx,
                    rule,
                    op: op.map(&mut |id| var(id).clone()),
                });
            }
        }

        let mut failure = None;
        block.for_each_source(|source| {
            if failure.is_some() {
                return;
            }
            let id = *source.var;
            let source_var = var(source.var);
            if source_var.size == 0 {
                failure = Some(SsaIntegrityError::ZeroWidthValue {
                    block_addr: block.addr,
                    site: SsaValueSite::Source(source.site),
                    var: source_var.clone(),
                });
                return;
            }
            if source_var.version == 0 {
                return;
            }
            let Some(definition) = definitions.get(id) else {
                failure = Some(SsaIntegrityError::MissingDefinition {
                    block_addr: block.addr,
                    site: source.site,
                    var: source_var.clone(),
                });
                return;
            };
            // Where the read happens: an operation reads at its own position,
            // a phi input at the end of the edge's predecessor.
            let dominated = match source.site {
                SourceSite::Phi { pred_addr, .. } => {
                    domtree.dominates(definition.block_addr, pred_addr)
                }
                SourceSite::Op { op_idx, .. } if definition.block_addr == block.addr => {
                    match definition.site {
                        DefSite::Phi { .. } => true,
                        DefSite::Op { op_idx: def_idx } => def_idx < op_idx,
                    }
                }
                SourceSite::Op { .. } => {
                    domtree.strictly_dominates(definition.block_addr, block.addr)
                }
            };
            if !dominated {
                failure = Some(SsaIntegrityError::UseNotDominated {
                    block_addr: block.addr,
                    site: source.site,
                    var: source_var.clone(),
                    def_block_addr: definition.block_addr,
                    def_site: definition.site,
                });
            }
        });
        if let Some(failure) = failure {
            return Err(failure);
        }
    }

    Ok(())
}

/// Whether `value` is defined where operation `ordinal` of the block at `block_addr` reads: an entry
/// value, a phi or earlier operation of it, or a strictly dominating block's. `O(1)`.
pub(crate) fn defined_before(
    function: &SSAFunction,
    graph: &SsaGraph,
    value: ValueId,
    block_addr: u64,
    ordinal: usize,
) -> bool {
    let Some(def) = graph.def_inst(value) else {
        return true;
    };
    let Some(def_block) = graph
        .inst(def)
        .and_then(|inst| graph.block(inst.block))
        .map(|block| block.addr)
    else {
        return false;
    };
    if def_block == block_addr {
        return graph
            .op_ordinal(def)
            .is_none_or(|defined| defined < ordinal);
    }
    function.domtree().strictly_dominates(def_block, block_addr)
}

/// Every value a boundary fact reads (call arguments, targets, return values, branch conditions,
/// switch selectors) is defined where it reads it, `O(facts)`; what is not a read is not checked.
#[expect(
    clippy::result_large_err,
    reason = "the diagnostic keeps the offending value; validation runs once, when the artifact is sealed"
)]
pub(crate) fn validate_boundary_values(
    function: &SSAFunction,
    graph: &SsaGraph,
    facts: &PreparedFunctionFacts,
) -> Result<(), SsaIntegrityError> {
    let read = |fact: &'static str, site: BoundarySite, value: ValueId| {
        let place = match site {
            BoundarySite::Inst(inst) => graph.walk_start(inst),
            BoundarySite::BlockEnd(addr) => Some((addr, usize::MAX)),
        };
        match place {
            Some((block_addr, ordinal))
                if defined_before(function, graph, value, block_addr, ordinal) =>
            {
                Ok(())
            }
            _ => Err(SsaIntegrityError::BoundaryValueNotDominated {
                fact,
                site,
                var: graph.var(value).clone(),
            }),
        }
    };
    for call in facts.boundaries.calls.values() {
        let site = BoundarySite::Inst(call.at);
        for argument in &call.arguments {
            if let SourceCallArgumentValue::Value(value) = argument.value {
                read("call argument", site, value)?;
            }
            if let Some(carrier) = argument.lane_of {
                read("call argument carrier", site, carrier)?;
            }
        }
    }
    for call in facts.call_sites.by_id.values() {
        read("call target", BoundarySite::Inst(call.at), call.target)?;
    }
    for ret in facts.boundaries.returns.values() {
        let site = BoundarySite::Inst(ret.at);
        for value in &ret.values {
            read("return value", site, value.value)?;
        }
        if let Some(address) = ret.return_address {
            read("return address", site, address.value)?;
        }
        if let Some(value) = ret.exit_stack_pointer.and_then(|sp| sp.value()) {
            read("exit stack pointer", site, value)?;
        }
    }
    for predicate in facts.predicates.predicates.values() {
        let site = BoundarySite::BlockEnd(predicate.block_addr);
        read("branch condition", site, predicate.condition)?;
    }
    for switch in facts.predicates.switches.values() {
        if let Some(selector) = switch.selector {
            read(
                "switch selector",
                BoundarySite::BlockEnd(switch.block_addr),
                selector,
            )?;
        }
    }
    Ok(())
}

fn scalar_width_violation<V>(op: &SSAOp<V>, size: impl Fn(&V) -> u32) -> Option<ScalarWidthRule> {
    match op {
        SSAOp::Copy { dst, src } if size(dst) != size(src) => {
            Some(ScalarWidthRule::CopyPreservesWidth)
        }
        SSAOp::IntEqual { dst, .. }
        | SSAOp::IntNotEqual { dst, .. }
        | SSAOp::IntLess { dst, .. }
        | SSAOp::IntSLess { dst, .. }
        | SSAOp::IntLessEqual { dst, .. }
        | SSAOp::IntSLessEqual { dst, .. }
            if size(dst) != 1 =>
        {
            Some(ScalarWidthRule::ComparisonProducesBoolean)
        }
        SSAOp::IntEqual { a, b, .. }
        | SSAOp::IntNotEqual { a, b, .. }
        | SSAOp::IntLess { a, b, .. }
        | SSAOp::IntSLess { a, b, .. }
        | SSAOp::IntLessEqual { a, b, .. }
        | SSAOp::IntSLessEqual { a, b, .. }
            if size(a) != size(b) =>
        {
            Some(ScalarWidthRule::ComparisonOperandsMatch)
        }
        SSAOp::IntZExt { dst, src } | SSAOp::IntSExt { dst, src } if size(dst) <= size(src) => {
            Some(ScalarWidthRule::ExtensionWidens)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PhiNode;
    use crate::cfg::{BasicBlock, BlockTerminator};
    use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};

    fn constant(value: u64, size: u32) -> Varnode {
        Varnode::new(SpaceId::Const, value, size)
    }

    fn register(offset: u64, size: u32) -> Varnode {
        Varnode::new(SpaceId::Register, offset, size)
    }

    fn diamond() -> SSAFunction {
        let blocks = [
            R2ILBlock {
                addr: 0x1000,
                size: 4,
                ops: vec![R2ILOp::CBranch {
                    target: constant(0x1008, 8),
                    cond: constant(1, 1),
                }],
                ..Default::default()
            },
            R2ILBlock {
                addr: 0x1004,
                size: 4,
                ops: vec![
                    R2ILOp::Copy {
                        dst: register(0, 8),
                        src: constant(1, 8),
                    },
                    R2ILOp::Branch {
                        target: constant(0x100c, 8),
                    },
                ],
                ..Default::default()
            },
            R2ILBlock {
                addr: 0x1008,
                size: 4,
                ops: vec![
                    R2ILOp::Copy {
                        dst: register(0, 8),
                        src: constant(2, 8),
                    },
                    R2ILOp::Branch {
                        target: constant(0x100c, 8),
                    },
                ],
                ..Default::default()
            },
            R2ILBlock {
                addr: 0x100c,
                size: 4,
                ops: vec![R2ILOp::IntAdd {
                    dst: register(8, 8),
                    a: register(0, 8),
                    b: constant(3, 8),
                }],
                ..Default::default()
            },
        ];

        SSAFunction::from_blocks_raw_no_arch(&blocks).expect("diamond must form SSA")
    }

    #[test]
    fn accepts_a_well_formed_function() {
        validate_ssa_function(&diamond()).expect("constructed SSA must be internally coherent");
    }

    #[test]
    fn rejects_entry_outside_the_stored_block_domain() {
        let mut function = diamond();
        function.corrupt_remove_block(function.entry);

        assert_eq!(
            validate_ssa_function(&function),
            Err(SsaIntegrityError::EntryOutsideBlockDomain { entry: 0x1000 })
        );
    }

    /// The entry values are defined at the root, so an edge into it is refused.
    #[test]
    fn rejects_a_root_that_an_edge_reaches() {
        let mut function = diamond();
        function
            .corrupt_cfg()
            .set_terminator(0x100c, BlockTerminator::Branch { target: 0x1000 });
        assert_eq!(
            validate_ssa_function(&function),
            Err(SsaIntegrityError::RootHasPredecessors {
                root: 0x1000,
                predecessors: vec![0x100c],
            })
        );
    }

    #[test]
    fn rejects_cfg_edges_that_leave_the_stored_block_domain() {
        let mut predecessor = diamond();
        let mut orphan = BasicBlock::new(0x3000);
        orphan.terminator = BlockTerminator::Branch { target: 0x100c };
        predecessor.corrupt_cfg().add_block(orphan);
        predecessor.corrupt_cfg().rebuild_edges();
        assert_eq!(
            validate_ssa_function(&predecessor),
            Err(SsaIntegrityError::PredecessorOutsideBlockDomain {
                block_addr: 0x100c,
                predecessor: 0x3000,
            })
        );

        let mut successor = diamond();
        let mut orphan = BasicBlock::new(0x3000);
        orphan.terminator = BlockTerminator::Return;
        successor.corrupt_cfg().add_block(orphan);
        successor
            .corrupt_cfg()
            .set_terminator(0x1004, BlockTerminator::Branch { target: 0x3000 });
        assert_eq!(
            validate_ssa_function(&successor),
            Err(SsaIntegrityError::SuccessorOutsideBlockDomain {
                block_addr: 0x1004,
                successor: 0x3000,
            })
        );
    }

    #[test]
    fn rejects_nonreciprocal_cfg_topology_before_graph_construction() {
        let mut function = diamond();
        // A duplicate CFG address makes the address index name the new node,
        // while existing edges still target the old node. The public topology
        // queries then disagree even though every reported address is stored.
        function.corrupt_cfg().add_block(BasicBlock::new(0x1008));

        assert_eq!(
            validate_ssa_function(&function),
            Err(SsaIntegrityError::SuccessorNotReciprocal {
                block_addr: 0x1000,
                successor: 0x1008,
            })
        );
    }

    #[test]
    fn symbolic_constructor_refuses_runtime_alias_overlap_with_disconnected_predecessor() {
        let blocks = vec![
            R2ILBlock {
                addr: 0x1000,
                size: 4,
                ops: vec![
                    R2ILOp::Copy {
                        dst: register(0, 8),
                        src: constant(0x11, 8),
                    },
                    R2ILOp::Branch {
                        target: constant(0x1020, 8),
                    },
                ],
                ..Default::default()
            },
            R2ILBlock {
                addr: 0x3000,
                size: 4,
                ops: vec![
                    R2ILOp::Copy {
                        dst: register(0, 8),
                        src: constant(0x22, 8),
                    },
                    R2ILOp::Branch {
                        target: constant(0x1020, 8),
                    },
                ],
                ..Default::default()
            },
            R2ILBlock {
                addr: 0x1020,
                size: 1,
                ops: vec![R2ILOp::Nop],
                ..Default::default()
            },
        ];

        assert!(crate::SsaArtifact::for_symbolic(&blocks, None).is_none());
    }

    #[test]
    fn symbolic_constructor_refuses_large_fanout_with_disconnected_tail() {
        let mut blocks = Vec::new();
        for idx in 0..50u64 {
            blocks.push(R2ILBlock {
                addr: 0x3000 + idx * 8,
                size: 4,
                ops: vec![R2ILOp::CBranch {
                    target: constant(0x3100, 8),
                    cond: register(0, 1),
                }],
                ..Default::default()
            });
            blocks.push(R2ILBlock {
                addr: 0x3004 + idx * 8,
                size: 4,
                ops: vec![R2ILOp::Branch {
                    target: constant(0x3008 + idx * 8, 8),
                }],
                ..Default::default()
            });
        }
        blocks.push(R2ILBlock {
            addr: 0x3100,
            size: 4,
            ops: vec![R2ILOp::Return {
                target: register(0, 8),
            }],
            ..Default::default()
        });

        assert!(crate::SsaArtifact::for_symbolic(&blocks, None).is_none());
    }

    #[test]
    fn rejects_a_nonzero_use_without_an_exact_definition() {
        let mut function = diamond();
        let mut merge = function.edit_block(0x100c).expect("merge block");
        merge.edit_op(0, |op| {
            let SSAOp::IntAdd { a, .. } = op else {
                panic!("expected merge use");
            };
            *a = SSAVar::new("reg:dead", 7, 8);
        });

        assert!(matches!(
            validate_ssa_function(&function),
            Err(SsaIntegrityError::MissingDefinition {
                block_addr: 0x100c,
                site: SourceSite::Op {
                    op_idx: 0,
                    src_idx: 0
                },
                ..
            })
        ));
    }

    /// A value one arm defines is not available after the join: the merge
    /// reads it through a phi, never directly.
    #[test]
    fn rejects_a_read_its_definition_does_not_dominate() {
        let mut function = diamond();
        let left = function.named_block(0x1004).expect("left block");
        let defined_in_left = left.ops()[0].dst().expect("copy destination").clone();
        let mut merge = function.edit_block(0x100c).expect("merge block");
        merge.edit_op(0, |op| {
            let SSAOp::IntAdd { a, .. } = op else {
                panic!("expected merge use");
            };
            *a = defined_in_left;
        });

        assert!(matches!(
            validate_ssa_function(&function),
            Err(SsaIntegrityError::UseNotDominated {
                block_addr: 0x100c,
                def_block_addr: 0x1004,
                site: SourceSite::Op {
                    op_idx: 0,
                    src_idx: 0
                },
                ..
            })
        ));
    }

    /// Inside one block a read must come after the operation that defines it.
    #[test]
    fn rejects_a_read_before_its_definition_in_the_same_block() {
        let mut function = diamond();
        let mut left = function.edit_block(0x1004).expect("left block");
        let defined = left.ops()[0].dst().expect("copy destination").clone();
        left.edit_op(0, |op| {
            let SSAOp::Copy { src, .. } = op else {
                panic!("expected the copy");
            };
            *src = defined;
        });

        assert!(matches!(
            validate_ssa_function(&function),
            Err(SsaIntegrityError::UseNotDominated {
                block_addr: 0x1004,
                def_block_addr: 0x1004,
                ..
            })
        ));
    }

    #[test]
    fn rejects_duplicate_and_version_zero_definitions() {
        let mut duplicate = diamond();
        let mut block = duplicate.edit_block(0x1004).expect("left block");
        let dst = block.ops()[0].dst().expect("copy destination").clone();
        block.push_op(
            SSAOp::Copy {
                dst,
                src: SSAVar::constant(9, 8),
            },
            None,
            crate::Pass::Fixture,
        );
        // Preparation captures what each operation writes before it validates: no panic first.
        let _ = crate::lanes::Written::capture(&duplicate, &crate::lanes::CallResults::default());
        assert!(matches!(
            validate_ssa_function(&duplicate),
            Err(SsaIntegrityError::DuplicateDefinition { .. })
        ));

        let mut zero = diamond();
        let mut block = zero.edit_block(0x1004).expect("left block");
        let dst = block.ops()[0].dst().expect("copy destination").clone();
        block.edit_op(0, |op| {
            let SSAOp::Copy { dst: written, .. } = op else {
                unreachable!();
            };
            *written = SSAVar::new(dst.name(), 0, dst.size);
        });
        assert!(matches!(
            validate_ssa_function(&zero),
            Err(SsaIntegrityError::DefinitionAtVersionZero { .. })
        ));
    }

    #[test]
    fn rejects_phi_predecessor_width_and_storage_drift() {
        let mut predecessor = diamond();
        predecessor
            .edit_block(0x100c)
            .expect("merge block")
            .edit_phi(0, |phi| {
                phi.sources.pop();
            });
        assert!(matches!(
            validate_ssa_function(&predecessor),
            Err(SsaIntegrityError::PhiPredecessorMismatch { .. })
        ));

        let mut width = diamond();
        let mut merge_block = width.edit_block(0x100c).expect("merge block");
        merge_block.edit_phi(0, |phi| {
            let old = phi.sources[0].1.clone();
            phi.sources[0].1 = SSAVar::new(old.name(), old.version, 4);
        });
        assert!(matches!(
            validate_ssa_function(&width),
            Err(SsaIntegrityError::PhiWidthMismatch { .. })
        ));

        let mut storage = diamond();
        let mut merge_block = storage.edit_block(0x100c).expect("merge block");
        merge_block.edit_phi(0, |phi| {
            let mut declared = phi.canonical_storage.expect("lifted phi storage");
            declared.offset += 1;
            phi.canonical_storage = Some(declared);
        });
        assert!(matches!(
            validate_ssa_function(&storage),
            Err(SsaIntegrityError::PhiStorageMismatch { .. })
        ));
    }

    #[test]
    fn rejects_scalar_width_drift_and_zero_width_values() {
        let mut scalar = diamond();
        let mut merge = scalar.edit_block(0x100c).expect("merge block");
        let dst = merge.ops()[0].dst().expect("merge destination").clone();
        merge.edit_op(0, |op| {
            *op = SSAOp::Copy {
                dst,
                src: SSAVar::constant(3, 4),
            };
        });
        assert!(matches!(
            validate_ssa_function(&scalar),
            Err(SsaIntegrityError::ScalarWidthMismatch {
                rule: ScalarWidthRule::CopyPreservesWidth,
                ..
            })
        ));

        let mut zero = diamond();
        let mut merge = zero.edit_block(0x100c).expect("merge block");
        merge.edit_op(0, |op| {
            let SSAOp::IntAdd { b, .. } = op else {
                unreachable!();
            };
            *b = SSAVar::constant(3, 0);
        });
        assert!(matches!(
            validate_ssa_function(&zero),
            Err(SsaIntegrityError::ZeroWidthValue {
                site: SsaValueSite::Source(SourceSite::Op {
                    op_idx: 0,
                    src_idx: 1
                }),
                ..
            })
        ));
    }

    #[test]
    fn accepts_constant_and_cross_name_phi_sources_with_exact_provenance() {
        let mut function = diamond();
        let source = function.named_block(0x1004).expect("left block").ops()[0]
            .dst()
            .expect("left definition")
            .clone();
        let alias = SSAVar::new("tmp:regalias:phi", source.version, source.size);
        function
            .edit_block(0x1004)
            .expect("left block")
            .edit_op(0, |op| {
                *op = SSAOp::Subpiece {
                    dst: alias.clone(),
                    src: SSAVar::initial("tmp:regalias:wide", 16),
                    offset: 0,
                };
            });

        let mut merge_block = function.edit_block(0x100c).expect("merge block");
        merge_block.edit_phi(0, |phi| {
            let size = phi.dst.size;
            let left_source = phi
                .sources
                .iter_mut()
                .find(|(predecessor, _)| *predecessor == 0x1004)
                .expect("left phi source");
            left_source.1 = alias;
            let right_source = phi
                .sources
                .iter_mut()
                .find(|(predecessor, _)| *predecessor == 0x1008)
                .expect("right phi source");
            right_source.1 = SSAVar::constant(2, size);
        });

        validate_ssa_function(&function)
            .expect("phi inputs need exact definitions and widths, not matching names");
    }

    #[test]
    fn predecessor_order_is_part_of_the_phi_contract() {
        let mut function = diamond();
        function
            .edit_block(0x100c)
            .expect("merge block")
            .edit_phi(0, |phi| phi.sources.swap(0, 1));

        assert!(matches!(
            validate_ssa_function(&function),
            Err(SsaIntegrityError::PhiPredecessorMismatch { .. })
        ));
    }

    #[test]
    fn public_phi_shape_remains_accepted_without_storage_provenance() {
        let mut function = diamond();
        let mut merge_block = function.edit_block(0x100c).expect("merge block");
        merge_block.edit_phi(0, |phi| {
            *phi = PhiNode {
                dst: phi.dst.clone(),
                sources: phi.sources.clone(),
                canonical_storage: None,
            };
        });

        validate_ssa_function(&function).expect("absent provenance is not fabricated");
    }
}
