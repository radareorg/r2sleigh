//! The definitions only a certified return's or direct call's target reads, through the copies
//! that carry it: they render no statement (doc/adr-decompiler-rewrite.md, D5).

use std::collections::BTreeSet;

use super::SsaArtifact;
use crate::SSAOp;
use crate::dense::{IdMap, IdSet};
use crate::graph::{InstId, InstPayload, SsaGraph, UseSite, ValueId};

impl SsaArtifact {
    /// Fill both carrier sets once, after the boundary and call certificates they read are sealed.
    pub(super) fn seal_control_carriers(&mut self) {
        let returns = return_control_carriers(self);
        let calls = direct_call_target_carriers(self);
        let certificates = &mut self.facts.certificates;
        (
            certificates.return_control_carriers,
            certificates.direct_call_target_carriers,
        ) = (returns, calls);
    }
}

/// The values a use set reaches whole: each site's operand whose every use is one of the sites.
/// Each distinct operand's uses are scanned once, so sites sharing one value cost `O(S + U)`.
#[cfg_attr(feature = "work-meter", track_caller)]
fn wholly_used(graph: &SsaGraph, sites: &BTreeSet<UseSite>) -> IdSet<ValueId> {
    let mut operands = IdSet::new(graph.values.len());
    for site in sites {
        if let Some(value) = graph.inputs(site.inst).get(site.input_idx).copied() {
            operands.insert(value);
        }
    }
    let mut values = IdSet::new(graph.values.len());
    for value in operands.iter() {
        let uses = graph.use_sites(value);
        crate::dense::count_visits(uses.len() as u64);
        if !uses.is_empty() && uses.iter().all(|site| sites.contains(site)) {
            values.insert(value);
        }
    }
    values
}

fn is_copy(graph: &SsaGraph, inst: InstId) -> bool {
    graph
        .inst(inst)
        .is_some_and(|inst| matches!(inst.payload, InstPayload::Op(SSAOp::Copy { .. })))
}

/// Close `values` over the copies that carry them: a value every use of which is a copy into the
/// set joins it. The least fixpoint, each value examined once per copy it feeds: `O(V + U)`.
fn close_over_control_copies(graph: &SsaGraph, values: &mut IdSet<ValueId>) {
    let mut work = values.iter().collect::<Vec<_>>();
    while let Some(output) = work.pop() {
        let Some(def) = graph.def_inst(output).filter(|def| is_copy(graph, *def)) else {
            continue;
        };
        for input in graph.inputs(def).iter().copied() {
            // An input of a copy has a use, so `all` decides over at least that one.
            if values.contains(input) {
                continue;
            }
            let reaches_only_control = graph.use_sites(input).iter().all(|site| {
                is_copy(graph, site.inst)
                    && (graph.inst(site.inst)).is_some_and(|inst| {
                        inst.output.is_some_and(|output| values.contains(output))
                    })
            });
            if reaches_only_control {
                values.insert(input);
                work.push(input);
            }
        }
    }
}

/// The defining instructions of `values`.
fn definitions(graph: &SsaGraph, values: &IdSet<ValueId>) -> IdSet<InstId> {
    let mut insts = IdSet::new(graph.insts.len());
    for value in values.iter() {
        if let Some(def) = graph.def_inst(value) {
            insts.insert(def);
        }
    }
    insts
}

/// The exact `Return` uses of a certified return address.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "a set of a few use sites, one per return (ROADMAP LX2)"
    )
)]
fn return_transfer_sites(
    graph: &SsaGraph,
    returns: &IdMap<InstId, crate::semantic::SourceReturnBoundaryFact>,
) -> BTreeSet<UseSite> {
    returns
        .iter()
        .filter_map(|(at, boundary)| {
            let fact = boundary.return_address?;
            let site = UseSite {
                inst: at,
                input_idx: 0,
            };
            // `use_sites` inverts `inputs`, so a return reading the address is that use.
            (boundary.at == at
                && graph.inst(at).is_some_and(|inst| {
                    matches!(inst.payload, InstPayload::Op(SSAOp::Return { .. }))
                        && graph.inputs(inst.id) == [fact.value]
                }))
            .then_some(site)
        })
        .collect()
}

/// The return address's carriers, the copy into the program counter included, and every
/// instruction a machine return-control certificate absorbed.
fn return_control_carriers(artifact: &SsaArtifact) -> IdSet<InstId> {
    let graph = artifact.graph();
    let controls = &artifact.certificates().machine_return_controls;
    let returns = &artifact.facts().boundaries.returns;
    let mut values = wholly_used(graph, &return_transfer_sites(graph, returns));
    for value in controls.values().flat_map(|control| control.values.iter()) {
        values.insert(*value);
    }
    close_over_control_copies(graph, &mut values);
    let mut insts = definitions(graph, &values);
    for inst in controls.values().flat_map(|control| control.insts.iter()) {
        insts.insert(*inst);
    }
    insts
}

/// The exact target uses of the calls whose certificate names a direct target: the call spells
/// the callee's name, so the operand renders nothing.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "a set of a few use sites, one per direct call (ROADMAP LX2)"
    )
)]
fn direct_call_target_sites(artifact: &SsaArtifact) -> BTreeSet<UseSite> {
    let graph = artifact.graph();
    (artifact.certificates().callsites.values())
        .filter_map(|certificate| {
            certificate.direct_target?;
            let inst = graph.inst(certificate.at)?;
            let site = UseSite {
                inst: certificate.at,
                input_idx: 0,
            };
            (graph.inputs(inst.id).first() == Some(&certificate.target)).then_some(site)
        })
        .collect()
}

/// The definitions whose whole result is a direct callee's address on its way to the call.
fn direct_call_target_carriers(artifact: &SsaArtifact) -> IdSet<InstId> {
    let graph = artifact.graph();
    let mut values = wholly_used(graph, &direct_call_target_sites(artifact));
    close_over_control_copies(graph, &mut values);
    definitions(graph, &values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SSAFunction;
    use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};

    /// `r40 = r8 + 1; r16 = r40; r24 = r16; [r40] = r40 where `stored`; return r24`, unforwarded.
    fn chain(stored: bool) -> SsaGraph {
        chain_copied(stored, false)
    }

    /// `chain`, with `r48 = r40` after the add where `copied`: a copy out of the set reads it.
    fn chain_copied(stored: bool, copied: bool) -> SsaGraph {
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::IntAdd {
            dst: Varnode::register(40, 8),
            a: Varnode::register(8, 8),
            b: Varnode::constant(1, 8),
        });
        if copied {
            block.push(R2ILOp::Copy {
                dst: Varnode::register(48, 8),
                src: Varnode::register(40, 8),
            });
        }
        block.push(R2ILOp::Copy {
            dst: Varnode::register(16, 8),
            src: Varnode::register(40, 8),
        });
        block.push(R2ILOp::Copy {
            dst: Varnode::register(24, 8),
            src: Varnode::register(16, 8),
        });
        if stored {
            block.push(R2ILOp::Store {
                space: SpaceId::Ram,
                addr: Varnode::constant(0x5000, 8),
                val: Varnode::register(40, 8),
                ordering: r2il::AccessOrdering::Plain,
            });
        }
        block.push(R2ILOp::Return {
            target: Varnode::register(24, 8),
        });
        let function = SSAFunction::from_blocks_raw(&[block], None).expect("ssa");
        SsaGraph::from_function(&function)
    }

    fn inst(graph: &SsaGraph, index: usize) -> InstId {
        graph
            .inst_spelled_at(0x1000, index)
            .expect("an instruction")
    }

    fn output(graph: &SsaGraph, index: usize) -> ValueId {
        (graph.inst(inst(graph, index)))
            .and_then(|inst| inst.output)
            .expect("an output")
    }

    fn return_site(graph: &SsaGraph, index: usize) -> BTreeSet<UseSite> {
        BTreeSet::from([UseSite {
            inst: inst(graph, index),
            input_idx: 0,
        }])
    }

    #[test]
    fn the_closure_follows_copies_back_to_their_producer() {
        let graph = chain(false);
        let mut values = wholly_used(&graph, &return_site(&graph, 3));
        assert_eq!(values.iter().collect::<Vec<_>>(), [output(&graph, 2)]);
        close_over_control_copies(&graph, &mut values);
        let insts = definitions(&graph, &values);
        assert_eq!(
            insts.iter().collect::<Vec<_>>(),
            [inst(&graph, 0), inst(&graph, 1), inst(&graph, 2)],
            "the add's only reader is a copy into the set; the entry read feeds an add"
        );
        assert!(!values.contains(graph.inputs(inst(&graph, 0))[0]));
    }

    #[test]
    fn a_value_with_another_reader_stops_the_closure() {
        let graph = chain(true);
        let mut values = wholly_used(&graph, &return_site(&graph, 4));
        close_over_control_copies(&graph, &mut values);
        let insts = definitions(&graph, &values);
        assert!(insts.contains(inst(&graph, 1)) && insts.contains(inst(&graph, 2)));
        assert!(
            !insts.contains(inst(&graph, 0)),
            "the store reads the add too"
        );
    }

    #[test]
    fn a_site_reaches_only_a_value_it_uses_whole() {
        let graph = chain(true);
        let add = output(&graph, 0);
        let store = UseSite {
            inst: inst(&graph, 3),
            input_idx: 1,
        };
        assert!(wholly_used(&graph, &BTreeSet::from([store])).is_empty());
        let copy = UseSite {
            inst: inst(&graph, 1),
            input_idx: 0,
        };
        let both = wholly_used(&graph, &BTreeSet::from([store, copy]));
        assert_eq!(both.iter().collect::<Vec<_>>(), [add]);
        let missing = UseSite {
            inst: inst(&graph, 4),
            input_idx: 3,
        };
        assert!(wholly_used(&graph, &BTreeSet::from([missing])).is_empty());
    }

    #[test]
    fn a_copy_out_of_the_set_stops_the_closure() {
        let graph = chain_copied(false, true);
        let mut values = wholly_used(&graph, &return_site(&graph, 4));
        close_over_control_copies(&graph, &mut values);
        let insts = definitions(&graph, &values);
        assert!(insts.contains(inst(&graph, 2)) && insts.contains(inst(&graph, 3)));
        assert!(
            !insts.contains(inst(&graph, 0)),
            "a copy into r48 reads the add too"
        );
        assert!(
            !insts.contains(inst(&graph, 1)),
            "nothing reads r48 into the set"
        );
    }

    /// The element visits of finding the carriers of `calls` direct calls to one target.
    #[cfg(feature = "work-meter")]
    fn carrier_visits(calls: usize) -> u64 {
        let mut block = R2ILBlock::new(0x1000, 4);
        for _ in 0..calls {
            block.push(R2ILOp::Call {
                target: Varnode::constant(0x401000, 8),
            });
        }
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let artifact = SsaArtifact::for_decompile(&[block], None).expect("call artifact");
        let graph = artifact.graph();
        let sites = direct_call_target_sites(&artifact);
        let target = graph.inputs(sites.first().expect("a direct call").inst)[0];
        assert_eq!(sites.len(), calls, "every call is direct");
        assert_eq!(graph.use_sites(target).len(), calls, "one interned target");
        let here = || crate::dense::element_visits_on_this_thread().expect("a work-meter build");
        let before = here();
        direct_call_target_carriers(&artifact);
        here() - before
    }

    /// Calls sharing one target value scan its uses once, not once per call (D780).
    #[cfg(feature = "work-meter")]
    #[test]
    fn calls_to_one_target_grow_the_carrier_search_linearly() {
        let (once, twice) = (carrier_visits(256), carrier_visits(512));
        assert!(
            twice as f64 <= 2.05 * once as f64,
            "{once} visits at 256 calls, {twice} at 512"
        );
    }

    /// The return reads the address the boundary states, at the boundary's own instruction.
    fn boundary(at: InstId, value: Option<ValueId>) -> crate::semantic::SourceReturnBoundaryFact {
        crate::semantic::SourceReturnBoundaryFact {
            at,
            values: Vec::new(),
            return_address: value.map(|value| crate::semantic::SourceReturnAddressFact {
                storage: crate::CanonicalStorageId {
                    space: crate::CanonicalStorageSpace::Register,
                    offset: 24,
                    size: 8,
                },
                value,
            }),
            exit_stack_pointer: None,
            complete: true,
            machine_state_complete: true,
            result_unproven: false,
            live_registers: Vec::new(),
        }
    }

    #[test]
    fn a_transfer_site_is_a_return_reading_its_stated_address_where_it_stands() {
        let graph = chain(false);
        let (ret, copy) = (inst(&graph, 3), inst(&graph, 2));
        let sites = |key: InstId, fact| {
            let mut returns = IdMap::default();
            returns.insert(key, fact);
            return_transfer_sites(&graph, &returns)
        };
        let address = output(&graph, 2);
        assert_eq!(
            sites(ret, boundary(ret, Some(address))),
            return_site(&graph, 3)
        );
        assert!(
            sites(ret, boundary(copy, Some(address))).is_empty(),
            "stated elsewhere"
        );
        assert!(
            sites(ret, boundary(ret, Some(output(&graph, 1)))).is_empty(),
            "not read"
        );
        assert!(
            sites(ret, boundary(ret, None)).is_empty(),
            "no address stated"
        );
        let copied = graph.inputs(copy)[0];
        assert!(
            sites(copy, boundary(copy, Some(copied))).is_empty(),
            "no return"
        );
    }
}
