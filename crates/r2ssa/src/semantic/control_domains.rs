//! Which region each predicate governs.

use super::*;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ControlDomainFacts {
    pub(crate) domains: BTreeMap<ControlDomainId, ControlDomain>,
    pub(crate) by_block: BTreeMap<u64, ControlDomainId>,
    /// The branch guards, each linked to the next guarded edge dominating it
    /// (doc/adr-structure-dominator-tree.md, "Control domains as a chain").
    links: Vec<GuardLink>,
}

/// One guarded edge and the nearest guarded edge dominating it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GuardLink {
    predicate: PredicateId,
    truth: bool,
    parent: Option<GuardLinkId>,
    /// The links on its chain, itself included.
    depth: u32,
}

impl ControlDomainFacts {
    /// Whether no block has a domain.
    pub fn is_empty(&self) -> bool {
        self.by_block.is_empty()
    }

    /// The branch guards that hold on every path into `block`, innermost first; `None` where the
    /// block has no domain or a path into it is not represented.
    #[cfg(test)]
    pub(crate) fn branch_guards(
        &self,
        block_addr: u64,
    ) -> Option<impl Iterator<Item = (PredicateId, bool)> + '_> {
        let domain = self
            .for_block(block_addr)
            .filter(|domain| domain.complete)?;
        Some(
            std::iter::successors(domain.branch, |link| self.links[link.0 as usize].parent).map(
                |link| {
                    let link = self.links[link.0 as usize];
                    (link.predicate, link.truth)
                },
            ),
        )
    }

    /// Each block's branch guards below the deepest link all their chains hold, innermost first;
    /// `None` where one has no complete domain. O(the guards returned + blocks).
    pub fn branch_guards_apart(&self, blocks: &[u64]) -> Option<Vec<Vec<(PredicateId, bool)>>> {
        let heads = (blocks.iter())
            .map(|block| {
                let domain = self.for_block(*block).filter(|domain| domain.complete)?;
                Some(domain.branch)
            })
            .collect::<Option<Vec<_>>>()?;
        let depth = |link: Option<GuardLinkId>| link.map_or(0, |link| self.link(link).depth);
        let up = |link: Option<GuardLinkId>| link.and_then(|link| self.link(link).parent);
        let mut common = heads.first().copied().flatten();
        for head in heads.iter().skip(1) {
            let mut other = *head;
            while depth(other) > depth(common) {
                other = up(other);
            }
            while depth(common) > depth(other) {
                common = up(common);
            }
            while common != other {
                (common, other) = (up(common), up(other));
            }
        }
        let apart = |head: Option<GuardLinkId>| {
            std::iter::successors(head, |link| self.link(*link).parent)
                .take_while(|link| Some(*link) != common)
                .map(|link| (self.link(link).predicate, self.link(link).truth))
                .collect()
        };
        Some(heads.into_iter().map(apart).collect())
    }

    fn link(&self, link: GuardLinkId) -> GuardLink {
        self.links[link.0 as usize]
    }

    pub(crate) fn for_block(&self, block_addr: u64) -> Option<&ControlDomain> {
        self.by_block
            .get(&block_addr)
            .and_then(|id| self.domains.get(id))
    }

    /// Every guard that holds in `domain`: its branch guards, innermost first, then its switch arms.
    #[cfg(test)]
    pub(crate) fn guards<'a>(
        &'a self,
        domain: &'a ControlDomain,
    ) -> impl Iterator<Item = ControlGuard> + 'a {
        std::iter::successors(domain.branch, |link| self.links[link.0 as usize].parent)
            .map(|link| {
                let GuardLink {
                    predicate, truth, ..
                } = self.links[link.0 as usize];
                ControlGuard::Branch { predicate, truth }
            })
            .chain(domain.arms.iter().cloned())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ControlDomainState {
    pub(crate) guards: BTreeSet<ControlGuard>,
    pub(crate) complete: bool,
}

/// Each block's domain: its branch guards a chain up the dominator tree (D2), its switch arms and
/// completeness a fixpoint (doc/adr-structure-dominator-tree.md, "Round 20").
pub(crate) fn collect_control_domain_facts(
    function: &SSAFunction,
    predicates: &PredicateFacts,
    structured: &StructuredDataflowFacts,
) -> Result<ControlDomainFacts, crate::fixpoint::Exhausted> {
    let tested = Tested::of(function, predicates);
    let guard_of =
        |predecessor, successor| control_guard_for_edge(function, &tested, predecessor, successor);
    let mut guard_universe = BTreeSet::new();
    for &predecessor in function.block_addrs() {
        for successor in function.successors(predecessor) {
            if let (Some(guard), _) = guard_of(predecessor, successor) {
                guard_universe.insert(guard);
            }
        }
    }
    // Every way out of each switch, so a merged arm that covers all of them can
    // be recognised as no constraint at all.
    let mut switch_arity = BTreeMap::<u64, (BTreeSet<u64>, bool)>::new();
    for &addr in function.block_addrs() {
        if let Some(block) = function.cfg().get_block(addr)
            && let BlockTerminator::Switch { cases, default } = &block.terminator
        {
            switch_arity.insert(
                addr,
                (
                    cases.iter().map(|(value, _)| *value).collect(),
                    default.is_some(),
                ),
            );
        }
    }
    // Arms and completeness from "every guard holds"; the height is the whole universe's, as
    // when branch guards shared the state, so no block refuses that did not.
    let root = function.root();
    let entered = ControlDomainState {
        guards: BTreeSet::new(),
        complete: true,
    };
    let solved = crate::fixpoint::forward_on_edges(
        function,
        "control-domains",
        guard_universe.len().saturating_add(2),
        entered.clone(),
        |state: &mut ControlDomainState, other: &ControlDomainState| {
            state.guards = meet_control_guards(&state.guards, &other.guards, &switch_arity);
            state.complete &= other.complete;
        },
        |predecessor, block, state: &ControlDomainState| {
            // Where control enters the function nothing is guarded yet,
            // however a later edge returns to it.
            if block == root {
                return entered.clone();
            }
            let mut along = state.clone();
            let (guard, edge_complete) = guard_of(predecessor, block);
            if let Some(guard @ ControlGuard::SwitchArm { .. }) = guard {
                insert_control_guard(&mut along.guards, guard, &switch_arity);
            }
            along.complete &= edge_complete;
            along
        },
        |_, state| state.clone(),
    );
    let mut states = solved
        .inspect_err(|exhausted| r2il::refusal_evidence!("control-domains", "{exhausted}"))?
        .entry;

    let (links, chain) = branch_chains(function, &tested, |block| states.contains_key(&block));

    let mut loops_by_block = BTreeMap::<u64, Vec<LoopId>>::new();
    for (loop_id, loop_fact) in &structured.loops {
        for block_addr in &loop_fact.body {
            loops_by_block
                .entry(*block_addr)
                .or_default()
                .push(*loop_id);
        }
    }
    for loops in loops_by_block.values_mut() {
        loops.sort_unstable();
        loops.dedup();
    }

    // Distinct links hold distinct guard sets, each naming its own edge, so a link is its set.
    type DomainKey = (Option<GuardLinkId>, Vec<ControlGuard>, Vec<LoopId>, bool);
    let mut domain_ids = BTreeMap::<DomainKey, ControlDomainId>::new();
    let mut domains = BTreeMap::new();
    let mut by_block = BTreeMap::new();
    for &block_addr in function.block_addrs() {
        // A block nothing reaches, or a pass that refused, claims no guard.
        let (branch, state) = match states.remove(&block_addr) {
            Some(state) => (
                (function.block_position(block_addr)).and_then(|at| chain[at]),
                state,
            ),
            None => (
                None,
                ControlDomainState {
                    guards: BTreeSet::new(),
                    complete: false,
                },
            ),
        };
        let arms = state.guards.into_iter().collect::<Vec<_>>();
        let loops = loops_by_block.remove(&block_addr).unwrap_or_default();
        let key = (branch, arms.clone(), loops.clone(), state.complete);
        let id = if let Some(id) = domain_ids.get(&key).copied() {
            id
        } else {
            let id = ControlDomainId(domain_ids.len() as u32);
            domain_ids.insert(key, id);
            domains.insert(
                id,
                ControlDomain {
                    id,
                    branch,
                    arms,
                    loops,
                    complete: state.complete,
                },
            );
            id
        };
        by_block.insert(block_addr, id);
    }
    Ok(ControlDomainFacts {
        domains,
        by_block,
        links,
    })
}

/// Each reached block's innermost branch guard: its dominator's, or the guard of its one in-edge
/// from a block it does not dominate (D1). The preorder visits a dominator first; `O(B + E)`.
fn branch_chains(
    function: &SSAFunction,
    tested: &Tested,
    reached: impl Fn(u64) -> bool,
) -> (Vec<GuardLink>, Vec<Option<GuardLinkId>>) {
    let domtree = function.domtree();
    let mut links = Vec::<GuardLink>::new();
    // By dense block position; a block the preorder does not visit has none.
    let mut chain = vec![None; function.block_addrs().len()];
    let place = |block| function.block_position(block);
    for block in domtree.preorder() {
        let parent = (domtree.idom(block).and_then(place)).and_then(|at| chain[at]);
        // The entry has no forward in-edge: it dominates every block that reaches it.
        let mut forward = (function.predecessors(block).into_iter())
            .filter(|pred| reached(*pred) && !domtree.dominates(block, *pred));
        let entering = match (forward.next(), forward.next()) {
            (Some(pred), None) => control_guard_for_edge(function, tested, pred, block).0,
            _ => None,
        };
        let link = match entering {
            Some(ControlGuard::Branch { predicate, truth }) => {
                let depth =
                    1 + parent.map_or(0, |parent: GuardLinkId| links[parent.0 as usize].depth);
                links.push(GuardLink {
                    predicate,
                    truth,
                    parent,
                    depth,
                });
                Some(GuardLinkId(
                    u32::try_from(links.len() - 1).expect("fewer than 2^32 blocks"),
                ))
            }
            _ => parent,
        };
        if let Some(at) = place(block) {
            chain[at] = link;
        }
    }
    (links, chain)
}

/// Meet two guard sets: what is true on both paths into a block.
///
/// A plain intersection for everything except two arms of the same switch. A
/// case body reached by its own arm and by falling through from the arm above
/// it has no guard common to both paths, and reporting nothing says the block
/// runs unconditionally, which is false. `SwitchArm` carries a vector of case
/// values precisely so it can say "the selector is one of these", so the arms
/// are merged rather than dropped. Growth is bounded by the switch's own case
/// count, so the fixpoint still converges.
/// The arms of one switch that a guard set holds, as one arm per switch block.
///
/// Two arms of the same switch on one state are one guard weakened to the
/// union of their cases: a path takes one arm, so the only thing both can say
/// together is "one of these". Keeping them as two guards let every meet mint
/// a new subset of the cases, and the states grew through the power set of a
/// switch's arms -- which is what took one function of a binary built at -O2
/// past a gigabyte and the harness's memory limit.
pub(crate) fn switch_arms_by_block(
    guards: &BTreeSet<ControlGuard>,
) -> BTreeMap<u64, (Vec<u64>, bool)> {
    let mut arms = BTreeMap::<u64, (Vec<u64>, bool)>::new();
    for guard in guards {
        let ControlGuard::SwitchArm {
            block_addr,
            case_values,
            includes_default,
        } = guard
        else {
            continue;
        };
        let entry = arms.entry(*block_addr).or_default();
        entry.0.extend(case_values.iter().copied());
        entry.1 |= *includes_default;
    }
    for (values, _) in arms.values_mut() {
        values.sort_unstable();
        values.dedup();
    }
    arms
}

/// A merged arm that covers every way out of the switch says nothing: the
/// block runs whatever the selector is. That is the block the switch converges
/// on, and giving it a guard would demand one from a rendering that correctly
/// has none.
pub(crate) fn switch_arm_is_vacuous(
    block_addr: u64,
    case_values: &[u64],
    includes_default: bool,
    switch_arity: &BTreeMap<u64, (BTreeSet<u64>, bool)>,
) -> bool {
    switch_arity
        .get(&block_addr)
        .is_some_and(|(all_values, has_default)| {
            all_values.iter().all(|value| case_values.contains(value))
                && (includes_default || !has_default)
        })
}

/// Add one guard to a state, keeping at most one arm per switch block.
pub(crate) fn insert_control_guard(
    guards: &mut BTreeSet<ControlGuard>,
    guard: ControlGuard,
    switch_arity: &BTreeMap<u64, (BTreeSet<u64>, bool)>,
) {
    let ControlGuard::SwitchArm {
        block_addr,
        case_values,
        includes_default,
    } = &guard
    else {
        guards.insert(guard);
        return;
    };
    let mut merged = case_values.clone();
    let mut default = *includes_default;
    let existing = guards
        .iter()
        .filter(|other| {
            matches!(other, ControlGuard::SwitchArm { block_addr: other_block, .. } if other_block == block_addr)
        })
        .cloned()
        .collect::<Vec<_>>();
    for other in existing {
        if let ControlGuard::SwitchArm {
            case_values: other_values,
            includes_default: other_default,
            ..
        } = &other
        {
            merged.extend(other_values.iter().copied());
            default |= *other_default;
        }
        guards.remove(&other);
    }
    merged.sort_unstable();
    merged.dedup();
    if switch_arm_is_vacuous(*block_addr, &merged, default, switch_arity) {
        return;
    }
    guards.insert(ControlGuard::SwitchArm {
        block_addr: *block_addr,
        case_values: merged,
        includes_default: default,
    });
}

/// What holds on every path into a block: the branch guards both sides
/// share, and for each switch both sides passed through, the arm covering
/// the cases either side took.
pub(crate) fn meet_control_guards(
    left: &BTreeSet<ControlGuard>,
    right: &BTreeSet<ControlGuard>,
    switch_arity: &BTreeMap<u64, (BTreeSet<u64>, bool)>,
) -> BTreeSet<ControlGuard> {
    let mut met = left
        .iter()
        .filter(|guard| matches!(guard, ControlGuard::Branch { .. }))
        .filter(|guard| right.contains(guard))
        .cloned()
        .collect::<BTreeSet<_>>();
    let right_arms = switch_arms_by_block(right);
    for (block_addr, (left_values, left_default)) in switch_arms_by_block(left) {
        let Some((right_values, right_default)) = right_arms.get(&block_addr) else {
            continue;
        };
        let mut merged = left_values;
        merged.extend(right_values.iter().copied());
        merged.sort_unstable();
        merged.dedup();
        let includes_default = left_default || *right_default;
        if switch_arm_is_vacuous(block_addr, &merged, includes_default, switch_arity) {
            continue;
        }
        met.insert(ControlGuard::SwitchArm {
            block_addr,
            case_values: merged,
            includes_default,
        });
    }
    met
}

/// Each block's predicate, by dense block position: the first its facts name.
pub(crate) struct Tested(Vec<Option<PredicateId>>);

impl Tested {
    pub(crate) fn of(function: &SSAFunction, predicates: &PredicateFacts) -> Self {
        let mut tested = vec![None; function.block_addrs().len()];
        for fact in predicates.predicates.values() {
            if let Some(at) = function.block_position(fact.block_addr) {
                tested[at].get_or_insert(fact.id);
            }
        }
        Self(tested)
    }

    fn at(&self, function: &SSAFunction, block: u64) -> Option<PredicateId> {
        self.0[function.block_position(block)?]
    }
}

/// The guard on a CFG edge and whether it is known. Edges are a function of terminators
/// (`CFG::rebuild_edges`), so only a conditional's untested predicate leaves one unknown.
pub(crate) fn control_guard_for_edge(
    function: &SSAFunction,
    tested: &Tested,
    predecessor: u64,
    successor: u64,
) -> (Option<ControlGuard>, bool) {
    debug_assert!(function.successors(predecessor).contains(&successor));
    let Some(block) = function.cfg().get_block(predecessor) else {
        return (None, false);
    };
    match &block.terminator {
        BlockTerminator::ConditionalBranch {
            true_target,
            false_target,
        } => {
            if true_target == false_target {
                return (None, true);
            }
            let Some(predicate) = tested.at(function, predecessor) else {
                return (None, false);
            };
            if *true_target == successor {
                (
                    Some(ControlGuard::Branch {
                        predicate,
                        truth: true,
                    }),
                    true,
                )
            } else if *false_target == successor {
                (
                    Some(ControlGuard::Branch {
                        predicate,
                        truth: false,
                    }),
                    true,
                )
            } else {
                (None, false)
            }
        }
        BlockTerminator::Switch { cases, default } => {
            let mut case_values = cases
                .iter()
                .filter_map(|(value, target)| (*target == successor).then_some(*value))
                .collect::<Vec<_>>();
            case_values.sort_unstable();
            case_values.dedup();
            let includes_default = *default == Some(successor);
            if case_values.is_empty() && !includes_default {
                return (None, false);
            }
            (
                Some(ControlGuard::SwitchArm {
                    block_addr: predecessor,
                    case_values,
                    includes_default,
                }),
                true,
            )
        }
        _ => (None, true),
    }
}
