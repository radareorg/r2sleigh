//! What the frame proves: its geometry, its round trips, its reloads.

use super::super::*;
use crate::view::ViewRelation;

/// Why a frame object's extent is assumed rather than proven: nothing declares it, no layout proves
/// it, and code outside its own accesses may reach past them (doc/adr-frame-model.md, extent rule).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentAssumption {
    /// Its address escapes, or an escaped address below it may reach it, and no callee reach bounds it.
    EscapedAddress,
    /// It is read or written through an index no value range bounds.
    UnboundedIndex,
}

/// Upstream decision for declaring one indexed stack object as an array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackArrayLayoutDisposition {
    /// No prepared access reaches this object through an indexed address.
    NotIndexed,
    /// Every access agrees on the element width and every index has an upper
    /// bound; the largest is the last byte offset.
    Proven(StackArrayLayoutCertificate),
    /// The object is indexed, but the exact geometry required by C was absent.
    Refused(StackArrayLayoutRefusal),
}

/// Exact byte geometry of one indexed stack object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackArrayLayoutCertificate {
    pub object: ObjectId,
    pub element_width: u32,
    pub stride: u32,
    pub maximum_constant_offset: u64,
    pub extent: u64,
    /// The complete stable set of indexed addresses reaching this object and
    /// the exact element index, when the byte scale can be removed without an
    /// invented expression.
    pub indexed_elements: Box<[StackArrayElementCertificate]>,
}

/// Exact index spelling for one access to a certified stack array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackArrayElementCertificate {
    pub address: ValueId,
    pub byte_offset: ValueId,
    pub element_index: Option<StackArrayElementIndex>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackArrayElementIndex {
    Value(ValueId),
    Constant(u64),
}

/// Why an indexed stack object deliberately remained scalar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackArrayLayoutRefusal {
    IncompleteAccessProvenance,
    ConflictingAccessWidths,
    /// An indexed access has no upper bound, so no constant offset ends the object.
    MissingConstantOffset,
    InvalidExtent,
    DisplacedIndexBase,
    /// Two accesses step through the object by different amounts, so it has
    /// no one element size.
    ConflictingStrides,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalleeStackAllocationCertificate {
    pub object: ObjectId,
    pub entry_offset: i64,
    pub size_bytes: u32,
    /// Every prepared access to this object, in stable access-id order.
    pub accesses: Box<[StructuredAccessId]>,
    /// Exact entry-SP-relative active stack-pointer offsets observed at those
    /// accesses. Repeated offsets are canonicalized away.
    pub active_sp_offsets: Box<[i64]>,
    /// True when the proof uses source-declared implicit storage beyond the
    /// active SP. Such a certificate is issued only for a call-free function.
    pub uses_implicit_area: bool,
    /// The size is the reach of the accesses rather than an element layout,
    /// so the object declares as bytes.
    pub byte_array: bool,
}

/// Exact proof that one anonymous callee-owned stack object is only a
/// save/reload carrier for entry machine state.
///
/// `insts` is the complete sorted operation domain removed by a consumer: the
/// same-width copy chain from the entry frame pointer into the store, the
/// store itself, every reload, and each reload's same-width copy chain back to
/// the exact entry storage. The collector issues this only when every value in
/// those chains has no observed use outside this domain -- a use no program
/// observation depends on, per [`crate::deadphi::DeadPhis`], is not a read the
/// program makes -- the object has no other access,
/// and the storage owns no parameter, result, call-boundary, stack-pointer, or
/// return-control role. Consumers therefore project an upstream disposition;
/// they never recognize prologue or epilogue syntax themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackFrameRoundTripCertificate {
    pub object: ObjectId,
    pub storage: CanonicalStorageId,
    pub entry_value: ValueId,
    pub store_access: StructuredAccessId,
    pub load_accesses: Box<[StructuredAccessId]>,
    pub insts: Box<[InstId]>,
    pub values: Box<[ValueId]>,
}

/// Closed graph domain used only to form certified stack addresses.
///
/// The collector computes the greatest set whose uses stay within pure
/// stack-root copy/add/sub operations, equal-root merge phis, exact stack-object
/// address operands, or separately certified frame save/reload operations. Any
/// call, return-value, comparison, ordinary arithmetic, or other escaping use
/// removes the value and every dependent computation from this certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StackGeometryCertificate {
    pub insts: crate::dense::IdSet<InstId>,
    pub values: crate::dense::IdSet<ValueId>,
    pub uses: BTreeSet<UseSite>,
    /// The stack-pointer arithmetic that only locates the frame: the geometry, and the adjustments
    /// whose other reads form the address of an object of this function's own frame.
    pub frame_setup: crate::dense::IdSet<InstId>,
    /// Instructions whose value addresses one own-frame object at one offset on every path (D254).
    pub object_addresses: crate::dense::IdSet<InstId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackCallArgumentCertificate {
    pub stack_offset: i64,
    pub value: ValueId,
    pub memory_access: StructuredAccessId,
}

pub(crate) fn exact_stack_pointer_offset(
    prep: Option<&crate::DecompilePrepFacts>,
    graph: &SsaGraph,
    state: ReachingStorageState,
) -> Option<i64> {
    match state {
        ReachingStorageState::PreservedEntry => Some(0),
        ReachingStorageState::Value(value) => graph
            .value(value)
            .and_then(|value| resolve_entry_stack_root(prep, value.id))
            .filter(|root| root.base == StackAddressBase::StackPointer)
            .map(|root| root.offset),
        ReachingStorageState::Unknown | ReachingStorageState::Conflict => None,
    }
}

pub(crate) fn checked_ranges_overlap(
    left_offset: i64,
    left_size: u32,
    right_offset: i64,
    right_size: u32,
) -> bool {
    let Some(left_end) = left_offset.checked_add(i64::from(left_size)) else {
        return true;
    };
    let Some(right_end) = right_offset.checked_add(i64::from(right_size)) else {
        return true;
    };
    left_offset < right_end && right_offset < left_end
}

#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub(crate) fn collect_callee_stack_allocation_certificates<'a>(
    function: &'a SSAFunction,
    prep: Option<&crate::DecompilePrepFacts>,
    graph: &'a SsaGraph,
    machine_context: Option<&SourceMachineContext>,
    objects: &ObjectModel,
    structured: &StructuredDataflowFacts,
    exact_stack_slots: &BTreeMap<(StackAddressBase, i64), SourceStackSlotSpec>,
    sizing: &AllocationSizing<'_>,
    stack_pointer_states: Option<&mut ReachingStorage<'a>>,
) -> BTreeMap<ObjectId, CalleeStackAllocationCertificate> {
    let AllocationSizing {
        array_layouts,
        values,
    } = sizing;
    let Some(machine_context) = machine_context else {
        return BTreeMap::new();
    };
    let roles = machine_context.machine_roles();
    let (Some(stack_pointer), Some(contract)) = (
        roles.stack_pointer_storage(),
        roles.stack_allocation_contract(),
    ) else {
        return BTreeMap::new();
    };
    let contains_call = graph.blocks.iter().any(|block| {
        graph.op_insts(block.id).iter().any(|inst| {
            graph
                .op(*inst)
                .is_some_and(|op| op.memory_effect().stated().is_none())
        })
    });
    let explicit_contract = SourceStackAllocationContract::new(contract.growth());
    // The function's solve of its stack pointer, where the roles name the same carrier.
    let mut own_states;
    let active_stack_pointer_states =
        match stack_pointer_states.filter(|states| states.storage() == stack_pointer) {
            Some(states) => states,
            None => {
                own_states = ReachingStorage::new(function, graph, stack_pointer);
                &mut own_states
            }
        };
    let mut candidates = BTreeMap::new();

    for (object, fact) in &objects.objects {
        let (space, base, offset) = match fact.kind {
            ObjectKind::StackSlot {
                space,
                base,
                offset,
            }
            | ObjectKind::FrameObject {
                space,
                base,
                offset,
            } => (space, base, offset),
            ObjectKind::Parameter { .. }
            | ObjectKind::Global { .. }
            | ObjectKind::HeapAlloc { .. }
            | ObjectKind::EscapedUnknown { .. }
            | ObjectKind::Pointee { .. } => continue,
        };
        // A slot debug information declares, or a parameter's, is the
        // program's; a local radare2 inferred from the body's accesses is
        // evidence, and a frame save it named is still a frame save.
        if space != SpaceId::Ram
            || exact_stack_slots.get(&(base, offset)).is_some_and(|slot| {
                slot.declared_by_debug_info() || !matches!(slot.role(), SourceStackSlotRole::Local)
            })
        {
            continue;
        }
        let Some(entry_root) = objects.entry_stack_roots.get(object).copied() else {
            continue;
        };
        if entry_root.base != StackAddressBase::StackPointer {
            continue;
        }
        let accesses = structured
            .memory_accesses
            .values()
            .filter(|access| access.object == *object)
            .collect::<Vec<_>>();
        let Some(first) = accesses.first() else {
            continue;
        };
        let element_width = first.width;
        if element_width == 0
            || accesses.iter().any(|access| {
                access.width != element_width
                    || !access.provenance_complete
                    || !ram_memory_access_matches_source(graph, objects, access)
            })
        {
            continue;
        }
        // Without an element layout the object is still as large as its
        // accesses reach; only where nothing bounds them is it one element.
        let (size_bytes, byte_array) = match array_layouts.get(object) {
            Some(StackArrayLayoutDisposition::Proven(layout)) => {
                let Ok(extent) = u32::try_from(layout.extent) else {
                    continue;
                };
                (extent, false)
            }
            Some(StackArrayLayoutDisposition::NotIndexed)
            | Some(StackArrayLayoutDisposition::Refused(_))
            | None => accessed_object_storage(graph, values, objects, structured, *object)
                .unwrap_or((element_width, false)),
        };

        // A home the convention gives the callee is its own at every access, wherever the
        // stack pointer stands: its callees' homes lie below the stack pointer it passes.
        let home = |offset: i64| {
            matches!(
                machine_context.stack_owner(offset),
                r2source::convention::StackOwner::Home { .. }
            )
        };
        let in_home = home(entry_root.offset)
            && entry_root
                .offset
                .checked_add(i64::from(size_bytes) - 1)
                .is_some_and(home);
        let mut active_sp_offsets = BTreeSet::new();
        let mut uses_implicit_area = false;
        let mut complete = true;
        for access in &accesses {
            // The stack pointer at the access, or at either edge of its instruction: one
            // instruction may move it and access at once (a pre-index `stp`), and nothing runs between.
            let boundary = active_stack_pointer_states.at(access.id.inst);
            let offsets = [
                boundary.map(|boundary| boundary.before),
                boundary.map(|boundary| boundary.instruction_start),
                boundary.map(|boundary| boundary.instruction_end),
            ]
            .map(|state| state.and_then(|state| exact_stack_pointer_offset(prep, graph, state)));
            // A merge keeps no phi of a stack pointer nothing reads there (`mov rbx, [rbp - 8]; leave`):
            // every edge hands it the same offset.
            let offsets = match offsets {
                [None, None, None] => {
                    let arriving = active_stack_pointer_states.arriving(access.id.inst);
                    let mut agreed = (arriving.into_iter())
                        .map(|state| exact_stack_pointer_offset(prep, graph, state));
                    let first = agreed.next().flatten();
                    let one = first.filter(|first| agreed.all(|other| other == Some(*first)));
                    [one, None, None]
                }
                known => known,
            };
            let owned_by = |contract: &SourceStackAllocationContract| {
                offsets.into_iter().flatten().find(|offset| {
                    contract.owns_entry_relative_range(*offset, entry_root.offset, size_bytes)
                })
            };
            let active_sp_offset = match (owned_by(&explicit_contract), owned_by(&contract)) {
                (Some(offset), _) => offset,
                (None, Some(offset)) => {
                    uses_implicit_area = true;
                    offset
                }
                (None, None) if in_home => {
                    active_sp_offsets.extend(offsets.into_iter().flatten().next());
                    continue;
                }
                (None, None) => {
                    complete = false;
                    break;
                }
            };
            active_sp_offsets.insert(active_sp_offset);
        }
        if !complete || uses_implicit_area && contains_call {
            continue;
        }
        candidates.insert(
            *object,
            CalleeStackAllocationCertificate {
                object: *object,
                entry_offset: entry_root.offset,
                size_bytes,
                accesses: accesses
                    .into_iter()
                    .map(|access| access.id)
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
                active_sp_offsets: active_sp_offsets
                    .into_iter()
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
                uses_implicit_area,
                byte_array,
            },
        );
    }

    candidates.retain(|object, certificate| {
        !objects.objects.iter().any(|(other_object, other_fact)| {
            if other_object == object {
                return false;
            }
            let Some(other_root) = objects.entry_stack_roots.get(other_object) else {
                return false;
            };
            let other_size = match other_fact.kind {
                ObjectKind::StackSlot { base, offset, .. }
                | ObjectKind::FrameObject { base, offset, .. } => {
                    match array_layouts.get(other_object) {
                        Some(StackArrayLayoutDisposition::Proven(layout)) => {
                            u32::try_from(layout.extent).ok()
                        }
                        Some(StackArrayLayoutDisposition::NotIndexed)
                        | Some(StackArrayLayoutDisposition::Refused(_))
                        | None => None,
                    }
                    .or_else(|| {
                        exact_stack_slots
                            .get(&(base, offset))
                            .map(SourceStackSlotSpec::size_bytes)
                    })
                    .or_else(|| {
                        let widths = structured
                            .memory_accesses
                            .values()
                            .filter(|access| access.object == *other_object && access.width > 0)
                            .map(|access| access.width)
                            .collect::<BTreeSet<_>>();
                        (widths.len() == 1).then(|| *widths.first().expect("one width"))
                    })
                }
                ObjectKind::Parameter { .. }
                | ObjectKind::Global { .. }
                | ObjectKind::HeapAlloc { .. }
                | ObjectKind::EscapedUnknown { .. }
                | ObjectKind::Pointee { .. } => None,
            };
            other_size.is_some_and(|other_size| {
                checked_ranges_overlap(
                    certificate.entry_offset,
                    certificate.size_bytes,
                    other_root.offset,
                    other_size,
                )
            })
        })
    });
    candidates
}

pub(crate) fn instruction_strictly_precedes(
    function: &SSAFunction,
    graph: &SsaGraph,
    first: InstId,
    second: InstId,
) -> bool {
    // Phis stand first in a block and precede no operation here.
    let operation = |id: InstId| {
        graph
            .inst(id)
            .filter(|inst| matches!(inst.payload, InstPayload::Op(_)))
    };
    let (Some(first), Some(second)) = (operation(first), operation(second)) else {
        return false;
    };
    if first.block == second.block {
        return first.ordinal < second.ordinal;
    }
    match (
        graph.block(first.block).map(|block| block.addr),
        graph.block(second.block).map(|block| block.addr),
    ) {
        (Some(first), Some(second)) => function.dominates(first, second),
        _ => false,
    }
}

#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "the members of one entity (a certificate, carrier, return or component): a few ids each, where a dense index would cost O(values) per entity"
    )
)]
pub(crate) fn collect_stack_frame_round_trip_certificates(
    body: Body<'_>,
    derived: Derived<'_>,
    callee_allocations: &BTreeMap<ObjectId, CalleeStackAllocationCertificate>,
    unobserved: &crate::deadphi::DeadPhis,
    live_out: &crate::liveout::FunctionLiveOut,
) -> (
    BTreeMap<ObjectId, StackFrameRoundTripCertificate>,
    crate::dense::IdMap<InstId, ObjectId>,
) {
    let Body {
        function,
        graph,
        machine_context,
        ..
    } = body;
    let (boundaries, structured) = (derived.boundaries, derived.structured);
    let mut certificates = BTreeMap::new();
    let mut by_inst = crate::dense::IdMap::default();
    for (object, allocation) in callee_allocations {
        let accesses = structured
            .memory_accesses
            .values()
            .filter(|access| access.object == *object)
            .collect::<Vec<_>>();
        let writes = accesses
            .iter()
            .copied()
            .filter(|access| access.is_write)
            .collect::<Vec<_>>();
        let reads = accesses
            .iter()
            .copied()
            .filter(|access| !access.is_write)
            .collect::<Vec<_>>();
        let [store] = writes.as_slice() else {
            r2il::refusal_evidence!(
                "frame-round-trip",
                "{object:?}: {} writes, {} reads",
                writes.len(),
                reads.len()
            );
            continue;
        };
        // A save no load reads (a function that never returns) is restored by nothing, and no
        // UB-free code reads outside its objects, so nothing observes it either.
        if accesses.len() != reads.len().saturating_add(1)
            || accesses.iter().any(|access| {
                !access.provenance_complete
                    || access.space != SpaceId::Ram
                    || access.width != allocation.size_bytes
            })
            || allocation.accesses.as_ref()
                != accesses
                    .iter()
                    .map(|access| access.id)
                    .collect::<Vec<_>>()
                    .as_slice()
        {
            r2il::refusal_evidence!(
                "frame-round-trip",
                "{object:?}: accesses {:?} allocation {:?} size {}",
                accesses
                    .iter()
                    .map(|access| (
                        access.id,
                        access.is_write,
                        access.width,
                        access.provenance_complete,
                        access.space
                    ))
                    .collect::<Vec<_>>(),
                allocation.accesses,
                allocation.size_bytes
            );
            continue;
        }

        let Some(store_inst) = graph.inst(store.id.inst) else {
            continue;
        };
        let InstPayload::Op(SSAOp::Store {
            space: SpaceId::Ram,
            ..
        }) = &store_inst.payload
        else {
            continue;
        };
        let Some(stored_value) = store.value else {
            r2il::refusal_evidence!("frame-round-trip", "{object:?}: store carries no value");
            continue;
        };
        if graph.inputs(store_inst.id) != [store.address, stored_value] {
            r2il::refusal_evidence!(
                "frame-round-trip",
                "{object:?}: store reads {:?}, fact says address {:?} value {stored_value:?}",
                graph.inputs(store_inst.id),
                store.address
            );
            continue;
        }
        let Some(crate::saved_register::EntryLane {
            lane: storage,
            entry: entry_value,
            insts: save_insts,
            values: save_values,
        }) = crate::saved_register::entry_lane(graph, stored_value, allocation.size_bytes)
        else {
            r2il::refusal_evidence!(
                "frame-round-trip",
                "{object:?}: stored value {stored_value:?} is not a copy chain from an entry register"
            );
            continue;
        };
        let machine_roles = machine_context.map(SourceMachineContext::machine_roles);
        if machine_roles.is_some_and(|roles| {
            roles
                .stack_pointer_storage()
                .into_iter()
                .chain(roles.return_address_storage())
                .any(|reserved| register_storages_overlap(storage, reserved))
        }) || boundaries.parameters.values().any(|parameter| {
            parameter.value() == Some(entry_value)
                || parameter.register().is_some_and(|(abi, lane)| {
                    register_storages_overlap(storage, lane)
                        || register_storages_overlap(storage, abi)
                })
        }) || boundaries.calls.values().any(|boundary| {
            boundary.arguments.iter().any(|argument| {
                matches!(argument.value, SourceCallArgumentValue::Value(value) if value == entry_value)
            })
        }) || boundaries.returns.values().any(|boundary| {
            boundary.values.iter().any(|value| value.value == entry_value)
        }) || machine_context
            .and_then(SourceMachineContext::function_interface)
            .is_some_and(|interface| {
                interface.parameters().iter().any(|parameter| {
                    parameter
                        .register_storage()
                        .is_some_and(|carrier| register_storages_overlap(storage, carrier))
                }) || interface
                    .return_kind()
                    .storages()
                    .any(|result| register_storages_overlap(storage, result))
            })
        {
            r2il::refusal_evidence!(
                "frame-round-trip",
                "{object:?}: {storage:?} is a reserved, parameter, argument or returned register"
            );
            continue;
        }

        let mut insts = save_insts;
        insts.insert(store.id.inst);
        let mut values = save_values;
        let mut load_accesses = Vec::with_capacity(reads.len());
        let mut complete = true;
        for load in reads {
            if !instruction_strictly_precedes(function, graph, store.id.inst, load.id.inst) {
                complete = false;
                break;
            }
            let Some(load_inst) = graph.inst(load.id.inst) else {
                complete = false;
                break;
            };
            let InstPayload::Op(SSAOp::Load {
                space: SpaceId::Ram,
                ..
            }) = &load_inst.payload
            else {
                complete = false;
                break;
            };
            let Some(loaded_value) = load.value else {
                complete = false;
                break;
            };
            if graph.inputs(load_inst.id) != [load.address]
                || load_inst.output != Some(loaded_value)
            {
                complete = false;
                break;
            }
            let Some((restore_insts, restore_values)) =
                crate::saved_register::restore(graph, loaded_value, storage)
            else {
                r2il::refusal_evidence!(
                    "frame-round-trip",
                    "{object:?}: reload {loaded_value:?} does not reach {storage:?} by copies alone"
                );
                complete = false;
                break;
            };
            if insts.contains(&load.id.inst)
                || restore_insts.iter().any(|inst| insts.contains(inst))
                || restore_values.iter().any(|value| values.contains(value))
            {
                complete = false;
                break;
            }
            insts.insert(load.id.inst);
            insts.extend(restore_insts);
            values.extend(restore_values);
            load_accesses.push(load.id);
        }
        // A use the program does not observe is not a read of the saved
        // register. The lifted body merges every storage live across a join, so
        // a callee-saved entry value picks up loop-header and exit merges -- and
        // the lane projections register alias repair materializes to feed them
        // -- for a register the program writes before it reads. Those merges
        // stay in the function on purpose, for the consumers that simulate
        // machine state, so the certificate that decides whether they mean
        // anything has to consult the upstream unobserved-value proof instead of
        // counting raw use sites. Nothing else is relaxed: the domain is still
        // the exact copy/store/load chains, and `DeadPhis` is empty unless the
        // obligation inventory is complete, so an incompletely proven function
        // still declines.
        // A copy of the saved register that nothing reads -- its readers were
        // forwarded to the register itself -- reads it to no effect, and that
        // is a fact of the graph alone, so it holds when the inventory is
        // incomplete and `DeadPhis` says nothing.
        let unread_copy = |site: &UseSite| {
            graph.inst(site.inst).is_some_and(|inst| {
                matches!(inst.payload, InstPayload::Op(SSAOp::Copy { .. }))
                    && inst.output.is_some_and(|output| {
                        graph.use_sites(output).is_empty() && !live_out.contains(output)
                    })
            })
        };
        let escaping_read = values.iter().find_map(|value| {
            graph
                .use_sites(*value)
                .iter()
                .find(|site| {
                    !insts.contains(&site.inst)
                        && !unobserved.unobserved_uses().contains(site)
                        && !unread_copy(site)
                })
                .map(|site| (*value, *site))
        });
        if !complete || escaping_read.is_some() || insts.iter().any(|inst| by_inst.contains(*inst))
        {
            r2il::refusal_evidence!(
                "frame-round-trip",
                "{object:?}: complete={complete} escaping read {escaping_read:?} of values {values:?} outside {insts:?}"
            );
            continue;
        }

        let certificate = StackFrameRoundTripCertificate {
            object: *object,
            storage,
            entry_value,
            store_access: store.id,
            load_accesses: load_accesses.into_boxed_slice(),
            insts: insts.iter().copied().collect::<Vec<_>>().into_boxed_slice(),
            values: values
                .iter()
                .copied()
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        };
        for inst in &certificate.insts {
            by_inst.insert(*inst, *object);
        }
        certificates.insert(*object, certificate);
    }
    (certificates, by_inst)
}

/// What the geometry collector needs from the answers already given.
///
/// The stack pointer's own arithmetic is the last thing certified, because
/// whether a use of it counts as a reader depends on what the frame, the
/// return control, and the merge analysis have already accounted for.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub(crate) struct StackGeometryContext<'a> {
    pub(crate) frame_round_trips: &'a BTreeMap<ObjectId, StackFrameRoundTripCertificate>,
    pub(crate) return_controls: &'a crate::dense::IdMap<InstId, MachineReturnControlCertificate>,
    pub(crate) unobserved: &'a crate::deadphi::DeadPhis,
    pub(crate) machine_context: Option<&'a SourceMachineContext>,
    pub(crate) declared_slots: &'a DeclaredStackSlots,
    /// The compiler-inserted operations: a read by one is no program reader of the frame.
    pub(crate) inserted: &'a crate::dense::IdSet<InstId>,
    /// Whether the frame walk gives each stack pointer one place; no walk, or none decided, is false.
    pub(crate) stack_pointer_placed: bool,
}

#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "a walk guard of one query: the few ids one walk visits, where a bitset would cost O(values) per query"
    )
)]
pub(crate) fn collect_stack_geometry_certificate(
    boundaries: &SourceBoundaryFacts,
    prep: Option<&crate::DecompilePrepFacts>,
    graph: &SsaGraph,
    objects: &ObjectModel,
    structured: &StructuredDataflowFacts,
    answered: &StackGeometryContext<'_>,
) -> StackGeometryCertificate {
    let StackGeometryContext {
        frame_round_trips,
        return_controls,
        unobserved,
        machine_context,
        declared_slots,
        inserted,
        stack_pointer_placed,
    } = answered;
    let Some(prep) = prep else {
        return StackGeometryCertificate::default();
    };
    let stack_root = |value: ValueId| {
        graph
            .value(value)
            .and_then(|value| resolve_entry_stack_root(Some(prep), value.id))
    };
    // A constant that arrived through a copy is still a constant. `add x29,
    // sp, #0x60` lifts to a copy of the immediate into a temporary and an add
    // of that temporary, so requiring the operand's own varnode to carry the
    // bits refused the one instruction that establishes the frame base, and
    // with it the whole stack-pointer chain: the prologue's decrement then
    // rendered as `SP_0 = SP_0 - 112`, reading an entry stack pointer no
    // statement had written. The walk ends because each step moves to a value
    // it has not seen and the graph is finite.
    let is_constant = |value: ValueId| {
        let mut current = value;
        let mut visited = BTreeSet::new();
        while visited.insert(current) {
            let Some(resolved) = graph.value(current) else {
                return false;
            };
            if resolved.var.constant_bits().is_some() {
                return true;
            }
            let Some(definition) = graph.def_inst(current).and_then(|inst| graph.inst(inst)) else {
                return false;
            };
            match &definition.payload {
                InstPayload::Op(SSAOp::Copy { .. }) if graph.inputs(definition.id).len() == 1 => {
                    current = graph.inputs(definition.id)[0];
                }
                _ => return false,
            }
        }
        false
    };

    // An exact stack address plus or less a constant: no index.
    let displaces_root =
        |inst: &crate::graph::GraphInst| match (&inst.payload, graph.inputs(inst.id)) {
            (InstPayload::Op(SSAOp::IntAdd { .. }), &[a, b]) => {
                (stack_root(a).is_some() && is_constant(b))
                    || (is_constant(a) && stack_root(b).is_some())
            }
            // A difference has a root only when a constant is taken off one (`stack_roots.rs`).
            (InstPayload::Op(SSAOp::IntSub { .. }), _) => inst
                .output
                .is_some_and(|output| stack_root(output).is_some()),
            _ => false,
        };

    // A declared array does not collapse into a bare name. `base + const`
    // renders as `name[const]`, so the constant survives as the subscript
    // index and the address computation is not geometry that vanishes.
    let declared_arrays = machine_context
        .and_then(SourceMachineContext::function_interface)
        .and_then(crate::SourceFunctionInterface::type_graph)
        .map(|types: &crate::SourceTypeGraph| {
            declared_slots
                .by_key
                .values()
                .filter(|slot| {
                    slot.logical_type()
                        .and_then(|id| usize::try_from(id).ok())
                        .and_then(|id| types.types().get(id))
                        .is_some_and(|ty| matches!(ty.kind(), SourceTypeKind::Array { .. }))
                })
                .map(|slot| (slot.base(), slot.offset()))
                .collect::<BTreeSet<_>>()
        })
        .unwrap_or_default();
    let addresses_declared_array = |value: ValueId| {
        !declared_arrays.is_empty()
            && objects
                .object_for_value(value, SpaceId::Ram)
                .and_then(|object| objects.object(object))
                .is_some_and(|object| match object.kind {
                    ObjectKind::StackSlot { base, offset, .. }
                    | ObjectKind::FrameObject { base, offset, .. } => {
                        declared_arrays.contains(&(base, offset))
                    }
                    _ => false,
                })
    };
    let mut geometry_outputs = crate::dense::IdMap::<InstId, ValueId>::default();
    let mut geometry_inputs = crate::dense::IdSet::<ValueId>::default();
    for inst in &graph.insts {
        let Some(output) = inst.output.filter(|output| stack_root(*output).is_some()) else {
            continue;
        };
        let output_root = stack_root(output);
        let exact = match &inst.payload {
            InstPayload::Phi { predecessors } => {
                !predecessors.is_empty()
                    && graph.inputs(inst.id).len() == predecessors.len()
                    && graph
                        .inputs(inst.id)
                        .iter()
                        .all(|input| stack_root(*input) == output_root)
            }
            // A restore is the copy the convention states: construction mints
            // it only for the carrier the callee brings back (rename.rs), so
            // its output is exactly its input's geometry.
            InstPayload::Op(SSAOp::Copy { .. } | SSAOp::CallRestore { .. }) => {
                graph.inputs(inst.id).len() == 1 && stack_root(graph.inputs(inst.id)[0]).is_some()
            }
            InstPayload::Op(SSAOp::IntAdd { .. }) => {
                displaces_root(inst) && !addresses_declared_array(output)
            }
            InstPayload::Op(SSAOp::IntSub { .. }) => displaces_root(inst),
            _ => false,
        };
        if exact {
            geometry_outputs.insert(inst.id, output);
            geometry_inputs.extend(graph.inputs(inst.id).iter().copied());
        }
    }
    // The copies `is_constant` read through hold a frame size: each joins once, so `O(I)`.
    let mut sizes = (geometry_inputs.iter())
        .filter(|value| stack_root(*value).is_none())
        .collect::<Vec<_>>();
    while let Some(size) = sizes.pop() {
        geometry_inputs.insert(size);
        if let Some(copy) = graph.def_inst(size)
            && let [source] = graph.inputs(copy)
            && geometry_outputs.insert(copy, size).is_none()
        {
            sizes.push(*source);
        }
    }

    let mut stack_address_uses = BTreeSet::new();
    for access in structured.memory_accesses.values() {
        let exact_stack_object = access.provenance_complete
            && matches!(
                objects.object(access.object).map(|object| &object.kind),
                Some(
                    ObjectKind::StackSlot { .. }
                        | ObjectKind::FrameObject { .. }
                        | ObjectKind::Parameter { .. }
                )
            );
        let Some(inst) = graph.inst(access.id.inst) else {
            continue;
        };
        // Only a load or store spells its address as access syntax; a linked load or conditional
        // store hands the address on as a value, which stays a use of its own.
        let spelled_as_access = matches!(&inst.payload, InstPayload::Op(op)
            if (op.memory_effect().stated())
                .and_then(crate::MemoryEffect::cell)
                .is_some_and(|cell| cell.is_plain()));
        if exact_stack_object
            && spelled_as_access
            && graph.inputs(inst.id).first() == Some(&access.address)
        {
            stack_address_uses.insert(UseSite {
                inst: access.id.inst,
                input_idx: 0,
            });
        }
    }
    let frame_uses = frame_round_trips
        .values()
        .flat_map(|certificate| certificate.insts.iter())
        .flat_map(|inst| {
            graph.inst(*inst).into_iter().flat_map(move |definition| {
                (0..graph.inputs(definition.id).len()).map(move |input_idx| UseSite {
                    inst: *inst,
                    input_idx,
                })
            })
        })
        .collect::<BTreeSet<_>>();
    let frame_values = frame_round_trips
        .values()
        .flat_map(|certificate| certificate.values.iter().copied())
        .collect::<crate::dense::IdSet<_>>();
    let return_control_uses = return_controls
        .values()
        .flat_map(|certificate| certificate.uses.iter().copied())
        .collect::<BTreeSet<_>>();
    let return_control_values = return_controls
        .values()
        .flat_map(|certificate| certificate.values.iter().copied())
        .collect::<crate::dense::IdSet<_>>();

    let mut program_values = boundaries
        .parameters
        .values()
        .filter_map(|parameter| parameter.value())
        .collect::<crate::dense::IdSet<_>>();
    for boundary in boundaries.calls.values() {
        program_values.extend(boundary.arguments.iter().filter_map(
            |argument| match argument.value {
                SourceCallArgumentValue::PreservedEntry => None,
                SourceCallArgumentValue::Value(value) => Some(value),
            },
        ));
        program_values.extend(boundary.results.iter().map(|result| result.value));
    }
    for boundary in boundaries.returns.values() {
        program_values.extend(boundary.values.iter().map(|value| value.value));
    }

    let values = graph
        .values
        .iter()
        .filter(|value| {
            !program_values.contains(value.id)
                && !frame_values.contains(value.id)
                && !return_control_values.contains(value.id)
                && (stack_root(value.id).is_some() || geometry_inputs.contains(value.id))
                && graph
                    .def_inst(value.id)
                    .is_none_or(|inst| geometry_outputs.get(inst).copied() == Some(value.id))
        })
        .map(|value| value.id)
        .collect::<crate::dense::IdSet<_>>();
    // A use inside a definition nothing observes is not a reader: `sub sp, sp, #0x70` lifts with
    // flag computations nothing reads.
    let inside = |site: &UseSite| {
        frame_uses.contains(site)
            || return_control_uses.contains(site)
            || stack_address_uses.contains(site)
            || unobserved.unobserved_uses().contains(site)
            || inserted.contains(site.inst)
    };
    let candidates = values.clone();
    let values = greatest_closed(graph, &geometry_outputs, values, inside, |value, site| {
        r2il::refusal_evidence!(
            "stack-geometry",
            "{value:?} leaves the geometry: read at {site:?} by {:?}; entry root {:?} of {} entry roots",
            graph.inst(site.inst).map(|inst| &inst.payload),
            stack_root(value),
            prep.entry_stack_address_roots.len(),
        );
    });
    // Frame setup also admits a read naming an object below the entry stack pointer, where the
    // source states the stack grows down: C names it. Another growth admits nothing.
    let callee_owned = |offset: i64| {
        machine_context.map_or(offset < 0, |machine| {
            machine.stack_owner(offset).callee_owned()
        })
    };
    // The own frame object `value` addresses, at a callee-owned offset.
    let own_object = |value: ValueId| {
        let object = objects.object_for_value(value, SpaceId::Ram)?;
        let kind = objects.object(object).map(|fact| &fact.kind);
        let own = matches!(
            kind,
            Some(ObjectKind::StackSlot { .. } | ObjectKind::FrameObject { .. })
        );
        let root = objects.entry_stack_roots.get(&object)?;
        (grows_down(*machine_context)
            && own
            && root.base == StackAddressBase::StackPointer
            && callee_owned(root.offset))
        .then_some(object)
    };
    // The object and the constant offset into it `value` addresses: no index.
    let exact_object = |value: ValueId| {
        let offset = objects.interior_offset(value).unwrap_or(0);
        (!objects.address_is_indexed(value))
            .then(|| Some((own_object(value)?, offset)))
            .flatten()
    };
    // A declared array's address is no geometry, and the stack pointer it is counted from still is,
    // where each stack pointer has one place: a block below a moved one has none in the frame.
    let names_own_object = |site: &UseSite| {
        let Some(inst) = graph.inst(site.inst) else {
            return false;
        };
        let counted_from = || {
            *stack_pointer_placed
                && displaces_root(inst)
                && stack_root(graph.inputs(inst.id)[site.input_idx]).is_some()
        };
        (geometry_outputs.contains(inst.id) || counted_from())
            && inst.output.and_then(own_object).is_some()
    };
    // A call's read of the stack pointer carrier says where the frame stands, never a value the
    // program uses: it neither makes the frame's arithmetic a program value nor names an object.
    let call_locates_frame = |site: &UseSite| {
        let carrier = machine_context.and_then(SourceMachineContext::stack_pointer_carrier);
        carrier.is_some()
            && matches!(
                graph.inst(site.inst).map(|inst| &inst.payload),
                Some(InstPayload::Op(SSAOp::CallUse { .. }))
            )
            && graph
                .value(graph.inputs(site.inst)[site.input_idx])
                .and_then(|value| value.canonical_storage)
                == carrier
    };
    let setup = greatest_closed(
        graph,
        &geometry_outputs,
        candidates,
        |site| inside(site) || names_own_object(site) || call_locates_frame(site),
        |_, _| {},
    );
    let frame_setup = (geometry_outputs.iter())
        .filter_map(|(inst, output)| setup.contains(*output).then_some(inst))
        .collect::<crate::dense::IdSet<_>>();
    // A merge joins only when every arm states the object it does; one pass, `O(I + phi inputs)`.
    let object_addresses = (graph.insts.iter())
        .filter(|inst| {
            geometry_outputs.contains(inst.id) || matches!(inst.payload, InstPayload::Phi { .. })
        })
        .filter(|inst| {
            let Some(object) = inst.output.and_then(exact_object) else {
                return false;
            };
            !matches!(inst.payload, InstPayload::Phi { .. })
                || (graph.inputs(inst.id).iter()).all(|input| exact_object(*input) == Some(object))
        })
        .map(|inst| inst.id)
        .collect::<crate::dense::IdSet<_>>();
    let insts = geometry_outputs
        .into_iter()
        .filter_map(|(inst, output)| values.contains(output).then_some(inst))
        .collect::<crate::dense::IdSet<_>>();
    let mut uses = stack_address_uses
        .difference(&frame_uses)
        .copied()
        .filter(|site| !return_control_uses.contains(site))
        .collect::<BTreeSet<_>>();
    for inst in &insts {
        let Some(definition) = graph.inst(inst) else {
            continue;
        };
        uses.extend(
            (0..graph.inputs(definition.id).len()).map(|input_idx| UseSite { inst, input_idx }),
        );
    }
    StackGeometryCertificate {
        insts,
        values,
        uses,
        frame_setup,
        object_addresses,
    }
}

/// Whether the source states the stack grows to lower addresses.
fn grows_down(machine_context: Option<&SourceMachineContext>) -> bool {
    (machine_context.map(SourceMachineContext::machine_roles))
        .and_then(|roles| roles.stack_allocation_contract())
        .is_some_and(|contract| contract.growth() == r2source::SourceStackGrowth::LowerAddresses)
}

/// The greatest subset of `values` whose every use is `inside` or an operand of a member's own
/// definition. A value that leaves re-checks only its operands, so each leaves once: O(V + E).
fn greatest_closed(
    graph: &SsaGraph,
    geometry_outputs: &crate::dense::IdMap<InstId, ValueId>,
    mut values: crate::dense::IdSet<ValueId>,
    inside: impl Fn(&UseSite) -> bool,
    mut leaves: impl FnMut(ValueId, UseSite),
) -> crate::dense::IdSet<ValueId> {
    let mut pending = values.iter().collect::<Vec<_>>();
    while let Some(value) = pending.pop() {
        if !values.contains(value) {
            continue;
        }
        let Some(site) = graph.use_sites(value).iter().copied().find(|site| {
            !inside(site)
                && !geometry_outputs
                    .get(site.inst)
                    .is_some_and(|output| values.contains(*output))
        }) else {
            continue;
        };
        leaves(value, site);
        values.remove(value);
        if let Some(definition) = graph.def_inst(value).and_then(|inst| graph.inst(inst)) {
            pending.extend(
                graph
                    .inputs(definition.id)
                    .iter()
                    .copied()
                    .filter(|input| values.contains(*input)),
            );
        }
    }
    values
}

/// The one width every complete access to this object uses.
///
/// `None` unless there is at least one access, all of them are the same width,
/// and every one carries complete provenance. A disagreement in width means the
/// object is read as more than one thing, which is not a geometry this can
/// state.
/// The storage an object's own accesses describe: one width, or, when they
/// disagree, the extent they reach, which declares as a byte array. Reuse of
/// a slot and slices of one variable both render through the byte spelling.
pub(crate) fn accessed_object_storage(
    graph: &SsaGraph,
    values: &crate::values::ValueRanges,
    objects: &ObjectModel,
    structured: &StructuredDataflowFacts,
    object: ObjectId,
) -> Option<(u32, bool)> {
    // A callee proven to write the object from its base wrote that far,
    // whatever this body reads of it afterwards.
    if let Some(reach) = objects.callee_write_reach.get(&object) {
        let accessed = accessed_object_extent(values, objects, structured, object);
        return Some((accessed.map_or(*reach, |extent| extent.max(*reach)), true));
    }
    // An access at a computed index lands wherever the index reaches, so the
    // widths its accesses share say nothing about how far the object goes.
    if structured
        .memory_accesses
        .values()
        .any(|access| access.object == object && objects.address_is_indexed(access.address))
    {
        return accessed_object_extent(values, objects, structured, object)
            .or_else(|| placed_object_extent(objects, structured, object))
            .map(|extent| (extent, true));
    }
    let mut width = None;
    let mut seen = 0usize;
    for access in structured.memory_accesses.values() {
        if access.object != object {
            continue;
        }
        seen += 1;
        if !access.provenance_complete || access.width == 0 {
            r2il::refusal_evidence!(
                "stack-object-width",
                "object={object:?} access={:?} provenance_complete={} width={}",
                access.address,
                access.provenance_complete,
                access.width
            );
            return None;
        }
        match width {
            None => width = Some(access.width),
            Some(existing) if existing == access.width => {}
            Some(existing) => {
                // Which accesses disagree, at what offsets, is what says
                // whether this is one object read two ways or two objects.
                let site_of = |id: &StructuredAccessId| graph.walk_start(id.inst);
                let filed = structured
                    .memory_accesses
                    .iter()
                    .filter(|(_, access)| access.object == object)
                    .map(|(id, access)| {
                        (
                            site_of(id),
                            access.address,
                            access.width,
                            access.object_offset,
                            access.is_write,
                        )
                    })
                    .collect::<Vec<_>>();
                r2il::refusal_evidence!(
                    "stack-object-width",
                    "object={object:?} widths disagree: {existing} and {}; accesses={filed:?}",
                    access.width
                );
                return accessed_object_extent(values, objects, structured, object)
                    .or_else(|| placed_object_extent(objects, structured, object))
                    .map(|extent| (extent, true));
            }
        }
    }
    if seen == 0 {
        // Which objects the accesses *do* carry is the fact that says whether
        // this object is unreferenced or the accesses were filed elsewhere.
        let filed: Vec<(ObjectId, ValueId, u32, bool)> = structured
            .memory_accesses
            .values()
            .map(|access| {
                (
                    access.object,
                    access.address,
                    access.width,
                    access.provenance_complete,
                )
            })
            .collect();
        r2il::refusal_evidence!(
            "stack-object-width",
            "object={object:?} has no accesses; all accesses={filed:?}"
        );
    }
    width.map(|width| (width, false))
}

/// How far the accesses whose offset the object model knows actually reach.
///
/// An access at a computed index whose bound is unproven cannot say how far the
/// object goes; it cannot shorten it either. The accesses that land at a known
/// offset prove those bytes belong to one object, which is exactly what the
/// byte array this extent names claims, and all it claims. Without this an
/// object written once as sixteen bytes and twice as eight -- one `stp q0, q0`
/// and its halves -- had no width at all, so nothing could name it.
fn placed_object_extent(
    objects: &ObjectModel,
    structured: &StructuredDataflowFacts,
    object: ObjectId,
) -> Option<u32> {
    let mut extent = 0u32;
    for access in structured.memory_accesses.values() {
        if access.object != object || objects.address_is_indexed(access.address) {
            continue;
        }
        let offset = u32::try_from(access.object_offset?).ok()?;
        extent = extent.max(offset.checked_add(access.width)?);
    }
    (extent > 0).then_some(extent)
}

/// The extent an object's accesses reach, when every one lands at a known non-negative offset
/// inside it (the containment proof); an indexed one ends at the frame ceiling (D761).
pub(crate) fn accessed_object_extent(
    values: &crate::values::ValueRanges,
    objects: &ObjectModel,
    structured: &StructuredDataflowFacts,
    object: ObjectId,
) -> Option<u32> {
    let ceiling = objects.frame_ceilings.get(&object).copied();
    let mut extent = 0u32;
    for access in structured.memory_accesses.values() {
        if access.object != object {
            continue;
        }
        // An indexed access reaches as far as its index from where its address starts (plus a
        // displacement, `table[i].high`); an unbounded index leaves the frame's layout to answer.
        let end = if objects.address_is_indexed(access.address) {
            let index = objects.index_for_address(access.address)?;
            let bound = values.upper_bound(index);
            // One unbounded index leaves the whole object unsized, so which
            // access it was is the fact that says why a buffer lost its size.
            r2il::refusal_evidence!(
                "accessed-object-extent",
                "{object:?} access {:?} index {index:?} bound={bound:?} displacement={} width={}",
                access.address,
                objects.indexed_displacement(access.address),
                access.width
            );
            let bound = bound?;
            // A base below the object (`buffer[i - 1]`) reaches less far, so nothing is added.
            let displacement =
                u64::try_from(objects.indexed_displacement(access.address).max(0)).ok()?;
            let end = (bound.saturating_add(displacement)).saturating_add(u64::from(access.width));
            // The range is MAY evidence: an index the program executes stays inside the object,
            // so the frame's ceiling ends it however far the range admits (`shared::clipped`).
            u32::try_from(ceiling.map_or(end, |ceiling| end.min(ceiling))).ok()?
        } else {
            let end = u32::try_from(access.object_offset?)
                .ok()?
                .checked_add(access.width)?;
            // An exact access past the frame's ceiling is in no one object: the layout answers.
            ceiling
                .is_none_or(|ceiling| u64::from(end) <= ceiling)
                .then_some(end)?
        };
        extent = extent.max(end);
    }
    (extent > 0).then_some(extent)
}

#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub(crate) struct AllocationSizing<'a> {
    pub(crate) array_layouts: &'a BTreeMap<ObjectId, StackArrayLayoutDisposition>,
    pub(crate) values: &'a crate::values::ValueRanges,
}

pub(crate) fn collect_stack_reload_source_certificates(
    body: Body<'_>,
    objects: &ObjectModel,
    memory: &MemorySSAFacts,
    accesses: &BTreeMap<StructuredAccessId, StructuredMemoryAccessFact>,
) -> crate::dense::IdMap<ValueId, StackReloadSourceCertificate> {
    let Body { prep, graph, .. } = body;
    let store_sources = collect_stack_store_sources(body, objects, memory, accesses);
    let mut certificates = crate::dense::IdMap::default();
    let mut ready = VecDeque::new();

    for access in accesses.values().filter(|access| {
        !access.is_write && ram_memory_access_matches_source(graph, objects, access)
    }) {
        let Some(value) = access.value else {
            continue;
        };
        let Some((base, offset)) = stack_object_root(objects, access.object) else {
            continue;
        };
        let Some(use_fact) = unique_memory_use_for_access(memory, access) else {
            continue;
        };
        let Some(source) = store_sources.get(&use_fact.version) else {
            continue;
        };
        if source.object != access.object || source.memory_width != access.width {
            continue;
        }
        let cert = StackReloadSourceCertificate {
            value,
            relation: ViewRelation::Identity,
            reload: value,
            source: source.value,
            canonical_source: source.canonical_source,
            object: access.object,
            base,
            offset,
            value_width: graph
                .value(value)
                .map(|value| value.var.size)
                .unwrap_or(access.width),
            memory_width: access.width,
            store_access: source.access,
            load_access: access.id,
            store_inst: source.access.inst,
            load_inst: access.id.inst,
        };
        insert_stack_reload_source_certificate(&mut certificates, &mut ready, cert);
    }

    // Whether a value computed from the reload is the reload's bits is the
    // view's answer; no operation is assumed to preserve them.
    let views = prep.map(|facts| &facts.views);
    let relation_to_reload = |output: ValueId, reload: ValueId| {
        if graph.value(output).is_none() || graph.value(reload).is_none() {
            return ViewRelation::Derived;
        }
        match views {
            Some(views) => views.relation(output, reload),
            None if output == reload => ViewRelation::Identity,
            None => ViewRelation::Derived,
        }
    };
    while let Some(value) = ready.pop_front() {
        let Some(cert) = certificates.get(value).cloned() else {
            continue;
        };
        for use_site in graph.use_sites(value) {
            let Some(inst) = graph.inst(use_site.inst) else {
                continue;
            };
            let Some(output) = stack_reload_propagation_output(graph, inst, value) else {
                continue;
            };
            if certificates.contains(output) {
                continue;
            }
            let value_width = graph
                .value(output)
                .map(|value| value.var.size)
                .unwrap_or(cert.value_width);
            insert_stack_reload_source_certificate(
                &mut certificates,
                &mut ready,
                StackReloadSourceCertificate {
                    value: output,
                    relation: relation_to_reload(output, cert.reload),
                    value_width,
                    ..cert.clone()
                },
            );
        }
    }

    certificates
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StackStoreSource {
    pub(crate) value: ValueId,
    pub(crate) canonical_source: ValueId,
    pub(crate) object: ObjectId,
    pub(crate) memory_width: u32,
    pub(crate) access: StructuredAccessId,
}

pub(crate) fn collect_stack_store_sources(
    body: Body<'_>,
    objects: &ObjectModel,
    memory: &MemorySSAFacts,
    accesses: &BTreeMap<StructuredAccessId, StructuredMemoryAccessFact>,
) -> BTreeMap<MemoryVersion, StackStoreSource> {
    let Body { prep, graph, .. } = body;
    let mut sources = BTreeMap::new();
    for access in accesses.values().filter(|access| {
        access.is_write && ram_memory_access_matches_source(graph, objects, access)
    }) {
        let Some(value) = access.value else {
            continue;
        };
        if stack_object_root(objects, access.object).is_none() {
            continue;
        }
        let Some(def_fact) = unique_memory_def_for_access(memory, access) else {
            continue;
        };
        sources.insert(
            def_fact.next_version,
            StackStoreSource {
                value,
                canonical_source: canonical_stack_source_value(prep, graph, value),
                object: access.object,
                memory_width: access.width,
                access: access.id,
            },
        );
    }
    sources
}

pub(crate) fn insert_stack_reload_source_certificate(
    certificates: &mut crate::dense::IdMap<ValueId, StackReloadSourceCertificate>,
    ready: &mut VecDeque<ValueId>,
    cert: StackReloadSourceCertificate,
) {
    let value = cert.value;
    if certificates.contains(value) {
        return;
    }
    certificates.insert(value, cert);
    ready.push_back(value);
}

pub(crate) fn stack_reload_propagation_output(
    graph: &SsaGraph,
    inst: &crate::graph::GraphInst,
    source: ValueId,
) -> Option<ValueId> {
    let output = inst.output?;
    match &inst.payload {
        InstPayload::Op(
            SSAOp::Copy { .. }
            | SSAOp::IntZExt { .. }
            | SSAOp::IntSExt { .. }
            | SSAOp::Trunc { .. }
            | SSAOp::Cast { .. }
            | SSAOp::Subpiece { .. },
        ) if graph.inputs(inst.id).len() == 1
            && graph.inputs(inst.id).first().copied() == Some(source) =>
        {
            Some(output)
        }
        InstPayload::Phi { .. } if expression_phi_is_identity(graph, inst) => {
            (graph.inputs(inst.id).first().copied() == Some(source)).then_some(output)
        }
        _ => None,
    }
}

pub(crate) fn unique_memory_def_for_access<'a>(
    memory: &'a MemorySSAFacts,
    access: &StructuredMemoryAccessFact,
) -> Option<&'a MemoryDefFact> {
    let mut matches = memory
        .defs_by_inst
        .get(access.id.inst)
        .into_iter()
        .flatten()
        .filter(|def| {
            def.location.space == access.space
                && def.location.object == access.object
                && def.location.size == access.width
        });
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

pub(crate) fn unique_memory_use_for_access<'a>(
    memory: &'a MemorySSAFacts,
    access: &StructuredMemoryAccessFact,
) -> Option<&'a MemoryUseFact> {
    let mut matches = memory
        .uses_by_inst
        .get(access.id.inst)
        .into_iter()
        .flatten()
        .filter(|use_fact| {
            use_fact.location.space == access.space
                && use_fact.location.object == access.object
                && use_fact.location.size == access.width
        });
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

pub(crate) fn canonical_stack_source_value(
    prep: Option<&crate::DecompilePrepFacts>,
    graph: &SsaGraph,
    source: ValueId,
) -> ValueId {
    if graph.value(source).is_none() {
        return source;
    }
    crate::view::class_value(graph, prep.map(|prep| &prep.views), source)
}

pub(crate) fn collect_stack_call_argument_values(
    prep: Option<&crate::DecompilePrepFacts>,
    graph: &SsaGraph,
    objects: &ObjectModel,
    structured: &StructuredDataflowFacts,
    call_site: &CallSiteFact,
    stack_pointer_states: Option<&mut ReachingStorage<'_>>,
) -> Vec<StackCallArgumentCertificate> {
    let Some((block_addr, op_idx)) = graph.walk_start(call_site.at) else {
        return Vec::new();
    };
    let Some(block) = graph.block_id_for_addr(block_addr) else {
        return Vec::new();
    };

    // Outgoing slots sit at and above the stack pointer as the call
    // instruction finds it. Objects are keyed by their position in a frame, so
    // the boundary is that pointer's position in the same frame: anything
    // below it is this function's own, not an argument.
    let Some((entering, _)) =
        call_entering_stack_pointer_offset(prep, graph, block_addr, op_idx, stack_pointer_states)
    else {
        return Vec::new();
    };
    let mut by_offset = BTreeMap::<i64, StackCallArgumentCertificate>::new();
    for &producer in graph.op_insts(block)[..op_idx].iter().rev() {
        let Some(op) = graph.op(producer) else {
            continue;
        };
        if op.is_call() || matches!(op, SSAOp::Return { .. }) {
            break;
        }
        let SSAOp::Store {
            space: SpaceId::Ram,
            val,
            ..
        } = op
        else {
            continue;
        };
        let value = *val;
        let accesses = StructuredAccessId {
            inst: producer,
            ordinal: 0,
        }..=StructuredAccessId {
            inst: producer,
            ordinal: u32::MAX,
        };
        for (access_id, access) in
            structured
                .memory_accesses
                .range(accesses)
                .filter(|(_, access)| {
                    access.is_write && ram_memory_access_matches_source(graph, objects, access)
                })
        {
            if access.value != Some(value) {
                continue;
            }
            // The slot and the pointer entering the call are read in the same
            // frame: an object in another one is not this call's argument area.
            let Some((base, offset)) = stack_object_root(objects, access.object) else {
                continue;
            };
            if base != entering.base || offset < entering.offset {
                continue;
            }
            by_offset
                .entry(offset)
                .or_insert(StackCallArgumentCertificate {
                    stack_offset: offset,
                    value,
                    memory_access: *access_id,
                });
        }
    }

    by_offset.into_values().collect()
}
