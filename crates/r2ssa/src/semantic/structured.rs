//! The dataflow facts the structured form is built from.

use super::*;

/// The width one entry of a code pointer run this value carries has, when
/// every one of its bytes comes from such a run.
pub(crate) fn code_pointer_run_stride(
    graph: &SsaGraph,
    machine_context: Option<&SourceMachineContext>,
    value: ValueId,
) -> Option<u64> {
    let machine_context = machine_context?;
    let inst = graph.def_inst(value).and_then(|inst| graph.inst(inst))?;
    let InstPayload::Op(SSAOp::Load { space, .. }) = &inst.payload else {
        return None;
    };
    let size = graph.value(value)?.var.size;
    code_pointer_run_bytes(graph, Some(machine_context), inst, *space, size)?;
    Some(u64::from(
        machine_context.memory_model().default_address_bits(),
    ))
}

/// The aggregate a source type identifies, when it is one.
/// How the parts of an object a wide store covers are addressed.
///
/// A struct or union names them; an array numbers them. Both are runs of
/// declared parts, and only the spelling differs, so one store decomposes the
/// same way into either.
pub(crate) enum MemberRunLayout<'a> {
    Aggregate(&'a crate::SourceAggregateLayout),
    Elements {
        stride_bits: u64,
        count: u64,
    },
    /// The object declares no parts, and the value the store carries divides
    /// it: a run of code pointer entries is one address per entry, and the
    /// entry is what states the width.
    Units {
        stride_bits: u64,
    },
}

pub(crate) fn member_run_layout(
    graph: &crate::SourceTypeGraph,
    type_id: u32,
) -> Option<MemberRunLayout<'_>> {
    let ty = graph.types().get(usize::try_from(type_id).ok()?)?;
    match ty.kind() {
        crate::SourceTypeKind::Struct { aggregate_id }
        | crate::SourceTypeKind::Union { aggregate_id } => graph
            .aggregates()
            .get(usize::try_from(aggregate_id).ok()?)
            .filter(|aggregate| aggregate.id() == aggregate_id && aggregate.type_id() == type_id)
            .map(MemberRunLayout::Aggregate),
        // An array with no bound is a flexible member: nothing is stored
        // into it whole, so it has no run of members to spell.
        crate::SourceTypeKind::Array {
            element_type_id,
            count: Some(count),
        } => {
            let element = graph.types().get(usize::try_from(element_type_id).ok()?)?;
            let stride_bits = element.size_bits();
            // A stride that is not whole bytes names no element boundary the
            // store's bytes could land on.
            (stride_bits > 0 && stride_bits % 8 == 0)
                .then_some(MemberRunLayout::Elements { stride_bits, count })
        }
        _ => None,
    }
}

/// The members an access of `width_bits` at `offset_bits` covers exactly,
/// each with the bytes of the stored value that land on it.
pub(crate) fn member_run_slices(
    layout: &MemberRunLayout<'_>,
    inst: InstId,
    offset_bits: u64,
    width_bits: u64,
    bytes: &[ByteSource],
    endianness: crate::machine_context::MachineMemoryEndianness,
) -> Option<Vec<MemberRunStoreMember>> {
    use crate::machine_context::MachineMemoryEndianness as Endianness;
    let end_bits = offset_bits.checked_add(width_bits)?;
    let store_bytes = usize::try_from(width_bits / 8).ok()?;
    (bytes.len() == store_bytes).then_some(())?;
    let mut members = Vec::new();
    let mut cursor = offset_bits;
    while cursor < end_bits {
        let (place, size_bits) = match layout {
            MemberRunLayout::Aggregate(aggregate) => {
                let mut at_cursor = aggregate
                    .members()
                    .iter()
                    .filter(|member| member.offset_bits() == cursor && member.size_bits() > 0);
                let member = at_cursor.next()?;
                // Members sharing an offset name the same bytes twice, and
                // nothing here can say which of them the machine meant.
                at_cursor.next().is_none().then_some(())?;
                (
                    MemberRunPlace::Field(member.name().to_string()),
                    member.size_bits(),
                )
            }
            MemberRunLayout::Elements { stride_bits, count } => {
                cursor.is_multiple_of(*stride_bits).then_some(())?;
                let index = cursor / stride_bits;
                (index < *count).then_some(())?;
                (MemberRunPlace::Element(index), *stride_bits)
            }
            MemberRunLayout::Units { stride_bits } => {
                cursor.is_multiple_of(*stride_bits).then_some(())?;
                (
                    MemberRunPlace::Unit {
                        index: cursor / stride_bits,
                        bits: *stride_bits,
                    },
                    *stride_bits,
                )
            }
        };
        let next = cursor.checked_add(size_bits)?;
        if next > end_bits || size_bits % 8 != 0 || size_bits > 64 {
            return None;
        }
        let width = usize::try_from(size_bits / 8).ok()?;
        let memory_offset = usize::try_from(cursor.checked_sub(offset_bits)? / 8).ok()?;
        // The value's bytes that land on the member, least significant first:
        // the lowest addresses hold the lowest bytes on a little-endian
        // machine and the highest on a big-endian one.
        let first = match endianness {
            Endianness::Little => memory_offset,
            Endianness::Big => store_bytes.checked_sub(memory_offset)?.checked_sub(width)?,
            Endianness::Mixed | Endianness::Custom | Endianness::Unknown => return None,
        };
        let slice = bytes.get(first..first.checked_add(width)?)?;
        let source = member_run_source(slice)?;
        members.push(MemberRunStoreMember {
            access: StructuredAccessId {
                inst,
                ordinal: u32::try_from(members.len()).ok()?,
            },
            place,
            offset: cursor / 8,
            width: u32::try_from(width).ok()?,
            source,
        });
        cursor = next;
    }
    (members.len() > 1).then_some(members)
}

/// The blocks on a cycle with more than one entry, inside a natural loop or not: the cyclic components
/// left once every back edge is taken away. The graph holds reached blocks alone. O(B + E).
pub(crate) fn collect_unstructured_cycle_blocks(
    graph: &SsaGraph,
    dom: &crate::domtree::DomTree,
) -> BTreeSet<u64> {
    use crate::dense::{Condensation, Csr, DenseId};
    let count = graph.blocks.len();
    let edges = (graph.blocks.iter()).flat_map(|block| {
        let successors = block.successors.iter().copied();
        successors
            .filter(|successor| {
                let to = graph.blocks.get(successor.index());
                to.is_some_and(|to| !dom.is_back_edge(block.addr, to.addr))
            })
            .map(move |successor| (block.id, successor))
    });
    let condensation = Condensation::of(&Csr::from_pairs(count, edges), []);
    (graph.blocks.iter())
        .filter(|block| condensation.is_cyclic(condensation.component(block.id)))
        .map(|block| block.addr)
        .collect()
}

pub(crate) fn collect_structured_memory_access_facts(
    graph: &SsaGraph,
    objects: &ObjectModel,
    memory: &MemorySSAFacts,
    machine_context: Option<&SourceMachineContext>,
    declared_slots: &DeclaredStackSlots,
) -> (
    BTreeMap<StructuredAccessId, StructuredMemoryAccessFact>,
    crate::dense::IdMap<InstId, MemberRunStoreCertificate>,
) {
    let mut access_facts = BTreeMap::new();
    let mut member_run_stores = crate::dense::IdMap::default();
    for block in &graph.blocks {
        for &inst in graph.op_insts(block.id) {
            let Some(op) = graph.op(inst) else {
                continue;
            };
            let op = &graph.named_op(op);
            let mut ordinal = 0u32;
            let semantics = op.semantics();
            let cell = match semantics.memory.stated() {
                Some(crate::MemoryEffect::Cell(cell)) => *cell,
                // A block's open span is D823's to record; an order or no effect has no cell.
                Some(
                    crate::MemoryEffect::None
                    | crate::MemoryEffect::Order(_)
                    | crate::MemoryEffect::Block(_),
                )
                | None => continue,
            };
            let Some(address) = graph.value_id_for_var(cell.addr) else {
                continue;
            };
            let side = |value: Option<&&SSAVar>, is_write| RawAccess {
                address,
                space: cell.space,
                value: value.and_then(|value| graph.value_id_for_var(value)),
                is_write,
                width: cell.width.size,
                synchronises: cell.synchronises(),
            };
            // A conditional write may leave the cell, so its old content is read too.
            if cell.uses_old() {
                insert_raw_memory_subeffect(
                    EffectSink {
                        facts: &mut access_facts,
                        ordinal: &mut ordinal,
                    },
                    memory,
                    objects,
                    inst,
                    side(cell.read.exactly(), false),
                );
            }
            if !cell.write.happens() {
                continue;
            }
            let write = side(cell.write.exactly(), true);
            // A plain store of a constant across several declared members is those members'
            // assignments, and each one is an access of its own for everything downstream.
            let run = (cell.is_plain())
                .then(|| {
                    member_run_store(
                        graph,
                        objects,
                        memory,
                        machine_context,
                        declared_slots,
                        inst,
                        write,
                    )
                })
                .flatten();
            let Some(run) = run else {
                insert_raw_memory_subeffect(
                    EffectSink {
                        facts: &mut access_facts,
                        ordinal: &mut ordinal,
                    },
                    memory,
                    objects,
                    inst,
                    write,
                );
                continue;
            };
            for member in &run.members {
                insert_raw_member_subeffect(
                    EffectSink {
                        facts: &mut access_facts,
                        ordinal: &mut ordinal,
                    },
                    memory,
                    objects,
                    inst,
                    write,
                    run.object,
                    member,
                );
            }
            member_run_stores.insert(inst, run);
        }
    }
    (access_facts, member_run_stores)
}

/// The declared members a wide constant store writes, one assignment each.
///
/// C has no scalar as wide as the store, and the layout says which members its
/// bytes are, so each member takes its own slice of the proven constant.
pub(crate) fn member_run_store(
    graph: &SsaGraph,
    objects: &ObjectModel,
    memory: &MemorySSAFacts,
    machine_context: Option<&SourceMachineContext>,
    declared_slots: &DeclaredStackSlots,
    inst: InstId,
    store: RawAccess,
) -> Option<MemberRunStoreCertificate> {
    let value = store.value?;
    let (address, space, width) = (store.address, store.space, store.width);
    if space != SpaceId::Ram || width == 0 {
        return None;
    }
    let type_graph = machine_context
        .and_then(SourceMachineContext::function_interface)
        .and_then(|interface| interface.type_graph())?;
    let provenance = raw_memory_subeffect_provenance(memory, objects, inst, store);
    if !provenance.complete {
        return None;
    }
    let offset_bits = u64::try_from(provenance.object_offset.filter(|offset| *offset >= 0)?)
        .ok()?
        .checked_mul(8)?;
    let (base, slot_offset) = match objects.object(provenance.object)?.kind {
        ObjectKind::StackSlot { base, offset, .. }
        | ObjectKind::FrameObject { base, offset, .. } => (base, offset),
        _ => return None,
    };
    let bytes = value_byte_sources(graph, machine_context, value)?;
    // What the object declares divides it; where it declares nothing, the
    // run of entries the store carries does.
    let layout = declared_slots
        .by_key
        .get(&(base, slot_offset))
        .and_then(SourceStackSlotSpec::logical_type)
        .and_then(|type_id| member_run_layout(type_graph, type_id))
        .or_else(|| {
            code_pointer_run_stride(graph, machine_context, value)
                .map(|stride_bits| MemberRunLayout::Units { stride_bits })
        })?;
    let members = member_run_slices(
        &layout,
        inst,
        offset_bits,
        u64::from(width).saturating_mul(8),
        &bytes,
        machine_context
            .map(|context| context.memory_model().default_endianness())
            .unwrap_or(crate::machine_context::MachineMemoryEndianness::Unknown),
    )?;
    // A lane is the member's whole value only when it is exactly as wide.
    for member in &members {
        if let MemberRunSource::Lane(lane) = member.source
            && graph.value(lane).map(|value| value.var.size) != Some(member.width)
        {
            return None;
        }
    }
    // The lifted store reads its address then its value, and the ledger needs
    // the exact operand it is about to call unrendered.
    let input_idx = graph
        .inputs(inst)
        .iter()
        .position(|input| *input == value)?;
    Some(MemberRunStoreCertificate {
        inst,
        object: provenance.object,
        address,
        value,
        value_use: UseSite { inst, input_idx },
        members,
    })
}

/// One member's own write, carrying the whole store's proven provenance.
pub(crate) fn insert_raw_member_subeffect(
    sink: EffectSink<'_>,
    memory: &MemorySSAFacts,
    objects: &ObjectModel,
    inst: InstId,
    store: RawAccess,
    object: ObjectId,
    member: &MemberRunStoreMember,
) {
    let (address, space) = (store.address, store.space);
    let provenance = raw_memory_subeffect_provenance(memory, objects, inst, store);
    insert_structured_memory_access(
        sink,
        inst,
        RawAccess {
            address,
            space,
            value: match member.source {
                MemberRunSource::Constant(_) => None,
                MemberRunSource::Lane(value) => Some(value),
            },
            is_write: true,
            width: member.width,
            synchronises: store.synchronises,
        },
        object,
        provenance.complete,
        i64::try_from(member.offset).ok(),
    );
}

#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub(crate) fn collect_structured_recursive_call_facts(
    function: &SSAFunction,
    call_sites: &CallSiteFacts,
) -> BTreeMap<CallSiteId, StructuredRecursiveCallFact> {
    let mut recursive_calls = BTreeMap::new();
    for (call_site, fact) in &call_sites.by_id {
        let Some(target) = fact.direct_target else {
            continue;
        };
        if target != function.entry {
            continue;
        }
        recursive_calls.insert(
            *call_site,
            StructuredRecursiveCallFact {
                call_site: *call_site,
                at: fact.at,
                target,
            },
        );
    }
    recursive_calls
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2il::{ArchSpec, R2ILBlock, R2ILOp, RegisterDef, SpaceId, Varnode};

    fn block(addr: u64, op: R2ILOp) -> R2ILBlock {
        let mut block = R2ILBlock::new(addr, 4);
        block.push(op);
        block
    }

    fn cbranch(target: u64) -> R2ILOp {
        R2ILOp::CBranch {
            target: Varnode::constant(target, 8),
            cond: Varnode::new(SpaceId::Register, 32, 1),
        }
    }

    /// The blocks the collector names in `blocks`, whose entry is the first.
    fn unstructured(blocks: &[R2ILBlock]) -> BTreeSet<u64> {
        let mut arch = ArchSpec::new("cycles");
        arch.add_register(RegisterDef::new("cond", 32, 1));
        arch.add_register(RegisterDef::new("pc", 0x80, 8));
        let function = SSAFunction::from_blocks_raw(blocks, Some(&crate::Arch::from(arch)))
            .expect("fixture SSA");
        let graph = SsaGraph::from_function_with_storage(&function);
        collect_unstructured_cycle_blocks(&graph, function.domtree())
    }

    fn branch(target: u64) -> R2ILOp {
        R2ILOp::Branch {
            target: Varnode::constant(target, 8),
        }
    }

    fn ret() -> R2ILOp {
        R2ILOp::Return {
            target: Varnode::new(SpaceId::Register, 0x80, 8),
        }
    }

    #[test]
    fn a_cycle_with_one_entry_is_a_loop_and_not_unstructured() {
        // 0x1004 and 0x1008 are a loop headed by 0x1004; 0x100c branches to itself.
        let loops = [
            block(0x1000, cbranch(0x100c)),
            block(0x1004, branch(0x1008)),
            block(0x1008, cbranch(0x1004)),
            block(0x100c, cbranch(0x100c)),
            block(0x1010, ret()),
        ];
        assert_eq!(unstructured(&loops), BTreeSet::new());
    }

    #[test]
    fn a_cycle_with_two_entries_is_unstructured_inside_a_loop_too() {
        // 0x1004 heads a loop to 0x1010 and enters the cycle of 0x1008 and 0x100c at both blocks.
        let nested = [
            block(0x1000, branch(0x1004)),
            block(0x1004, cbranch(0x100c)),
            block(0x1008, branch(0x100c)),
            block(0x100c, cbranch(0x1008)),
            block(0x1010, cbranch(0x1004)),
            block(0x1014, ret()),
        ];
        assert_eq!(unstructured(&nested), BTreeSet::from([0x1008, 0x100c]));
    }

    #[test]
    fn a_cycle_the_entry_does_not_reach_is_not_unstructured() {
        let unreached = [
            block(0x1000, ret()),
            block(0x1004, branch(0x1008)),
            block(0x1008, branch(0x1004)),
        ];
        assert_eq!(unstructured(&unreached), BTreeSet::new());
    }

    /// `struct pair { int a, b; } local` at entry SP - 16, written by one 8-byte constant store:
    /// the store is the members' two 4-byte writes, each an access of its own.
    #[test]
    fn a_wide_constant_store_over_declared_members_is_their_writes() {
        use crate::{
            CanonicalStorageId, CanonicalStorageSpace, SourceAggregateLayout,
            SourceAggregateMember, SourceFunctionInterface, SourceFunctionReturn, SourceType,
            SourceTypeGraph, SourceTypeKind,
        };
        let sp = CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset: 32,
            size: 8,
        };
        let members = ["a", "b"].into_iter().enumerate();
        let members = members.map(|(index, name)| {
            SourceAggregateMember::new(index as u32, 0, index as u64 * 32, 32, name)
        });
        let graph = SourceTypeGraph::new(
            [
                SourceType::new(0, SourceTypeKind::SignedInteger, 32, 32),
                SourceType::new(1, SourceTypeKind::Struct { aggregate_id: 0 }, 64, 32),
            ],
            [SourceAggregateLayout::new(
                0,
                1,
                64,
                32,
                r2source::AggregateName::tag("pair"),
                members,
            )],
        )
        .expect("valid pair graph");
        let slot =
            crate::SourceStackSlotSpec::new_local(StackAddressBase::StackPointer, sp, -16, 8);
        let interface = SourceFunctionInterface::new_with_logical_types(
            b"pair-local".to_vec(),
            r2source::ConventionId::Aapcs64,
            [],
            SourceFunctionReturn::Void,
            [slot.with_logical_type(1)],
            [],
            None,
            Some(graph),
        )
        .and_then(|interface| interface.with_stack_pointer_storage(sp))
        .expect("valid frame interface");
        let mut arch = ArchSpec::new("aarch64");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("sp", 32, 8));
        let mut entry = R2ILBlock::new(0x1000, 4);
        entry.push(R2ILOp::IntSub {
            dst: Varnode::unique(0x10, 8),
            a: Varnode::register(32, 8),
            b: Varnode::constant(16, 8),
        });
        entry.push(R2ILOp::Store {
            space: SpaceId::Ram,
            addr: Varnode::unique(0x10, 8),
            val: Varnode::constant(0x0000_0002_0000_0001, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        let artifact = crate::SsaArtifact::for_decompile_with_interface(
            &[entry],
            Some(&crate::Arch::new(arch)),
            interface,
        )
        .expect("prepared frame artifact");
        let structured = artifact.structured();
        let (store, _) = (structured.member_run_stores.iter())
            .next()
            .expect("the store is a member run");
        let writes = (structured.memory_accesses.values())
            .filter(|access| access.id.inst == store && access.is_write)
            .map(|access| (access.object_offset, access.width))
            .collect::<Vec<_>>();
        assert_eq!(writes, [(Some(0), 4), (Some(4), 4)]);
    }
}
