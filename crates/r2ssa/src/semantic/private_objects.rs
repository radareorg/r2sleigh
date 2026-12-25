//! Frame objects nothing outside the function can observe.

use super::*;

/// Frame objects no address of which leaves the function: the one escape analysis, `FrameReach` (doc/adr-frame-model.md).
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub(crate) fn private_stack_objects(objects: &ObjectModel) -> BTreeSet<ObjectId> {
    if objects.frame_reach.whole() {
        return BTreeSet::new();
    }
    let frame = objects.objects.iter().filter(|(_, fact)| {
        matches!(
            fact.kind,
            ObjectKind::StackSlot {
                space: SpaceId::Ram,
                ..
            } | ObjectKind::FrameObject {
                space: SpaceId::Ram,
                ..
            }
        )
    });
    let private = frame.filter(|(object, _)| !objects.frame_reach.escaped(**object));
    private.map(|(object, _)| *object).collect()
}

/// Every store that puts back into its object exactly what the object held.
///
/// Privacy is not required and would be wrong to require. The claim is that
/// memory ends holding what it held, which is true of the location whoever
/// else can name it; the probe's own slot is part of a frame whose address
/// reaches a callee, so a private-object test would decline exactly the case
/// this exists for. What is required is that both accesses are exactly
/// modelled -- an access the memory facts do not state completely carries an
/// unknown effect of its own and is never certified here.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub(crate) fn collect_memory_round_trips(
    graph: &SsaGraph,
    structured: &StructuredDataflowFacts,
) -> MemoryRoundTrips {
    let mut certificates = BTreeMap::new();
    // Where an access stands: its instruction's block and place in the
    // graph's order of that block.
    let place = |access: &crate::semantic::StructuredMemoryAccessFact| {
        graph
            .inst(access.id.inst)
            .map(|inst| (inst.block, inst.ordinal))
    };
    // Indexed once, so each write asks in O(log n) (doc/adr-frame-model.md, H):
    // the exact reads of each location in its block, and the writes of each object.
    type Location = (crate::graph::BlockId, ValueId, ObjectId, Option<i64>, u32);
    let mut reads = BTreeMap::<Location, Vec<(usize, &StructuredMemoryAccessFact)>>::new();
    let mut writes = BTreeMap::<(crate::graph::BlockId, ObjectId), Vec<usize>>::new();
    // The earliest read of each location that loaded each value: the read a round trip pairs with.
    let mut first_read = BTreeMap::<(Location, ValueId), (usize, StructuredAccessId)>::new();
    // Each block's ordering actions: a round trip spans none (D842, ruling R1).
    let mut ordering = BTreeMap::<crate::graph::BlockId, Vec<usize>>::new();
    // The writes a round trip may end on: placed, proven and plain.
    let mut candidates = Vec::new();
    for block in &graph.blocks {
        for &inst in graph.op_insts(block.id) {
            let orders = graph.op(inst).is_some_and(|op| {
                let semantics = op.semantics();
                match semantics.stated_memory() {
                    Some(crate::MemoryEffect::Cell(cell)) => cell.synchronises(),
                    Some(crate::MemoryEffect::Order(_)) => true,
                    _ => false,
                }
            });
            if let (true, Some(inst)) = (orders, graph.inst(inst)) {
                ordering.entry(inst.block).or_default().push(inst.ordinal);
            }
        }
    }
    for access in structured.memory_accesses.values() {
        let Some((block, at)) = place(access) else {
            continue;
        };
        if access.is_write {
            writes.entry((block, access.object)).or_default().push(at);
            if access.provenance_complete && !access.synchronises {
                candidates.push((block, at, access));
            }
        } else if access.provenance_complete {
            let location = (
                block,
                access.address,
                access.object,
                access.object_offset,
                access.width,
            );
            if let Some(value) = access.value.filter(|_| !access.synchronises) {
                let earliest = first_read
                    .entry((location, value))
                    .or_insert((at, access.id));
                *earliest = (*earliest).min((at, access.id));
            }
            reads.entry(location).or_default().push((at, access));
        }
    }
    for list in writes.values_mut() {
        list.sort_unstable();
    }
    for list in reads.values_mut() {
        list.sort_by_key(|(at, access)| (*at, access.id));
    }
    for (write_block, write_at, write) in candidates {
        let Some(stored) = write.value else {
            continue;
        };
        // Through copies, because the operation that leaves memory unchanged is
        // spelled as one: Sleigh lowers `or x, 0` to a copy of the loaded value.
        let mut value = stored;
        while let Some(source) = graph
            .def_inst(value)
            .and_then(|inst| graph.inst(inst))
            .and_then(|inst| match &inst.payload {
                crate::graph::InstPayload::Op(crate::SSAOp::Copy { .. }) => {
                    graph.inputs(inst.id).first().copied()
                }
                _ => None,
            })
        {
            value = source;
        }
        // The same address, not merely the same object. Two accesses to one
        // object at offsets nothing states exactly are not the same location:
        // `movzx eax, byte [rcx + r13]; mov byte [rdi + r13], al` is a byte
        // copy between two places in one region, and matching on the object
        // alone certified it as a round trip and deleted the copy.
        let location = (
            write_block,
            write.address,
            write.object,
            write.object_offset,
            write.width,
        );
        let same = reads.get(&location).map_or(&[][..], Vec::as_slice);
        let Some(&(read_at, read_id)) = first_read
            .get(&(location, value))
            .filter(|(at, _)| *at < write_at)
        else {
            continue;
        };
        let Some(read) = structured.memory_accesses.get(&read_id) else {
            continue;
        };
        let object_writes = writes
            .get(&(write_block, write.object))
            .map_or(&[][..], Vec::as_slice);
        let orders = ordering.get(&write_block).map_or(&[][..], Vec::as_slice);
        // The first write to the object or ordering action after `at`; after the read it is
        // this write unless something stands between them (D842, ruling R1).
        let barrier_after = |at: usize| {
            let first =
                |list: &[usize]| list.get(list.partition_point(|seen| *seen <= at)).copied();
            first(object_writes).into_iter().chain(first(orders)).min()
        };
        if barrier_after(read_at) != Some(write_at) {
            continue;
        }
        // Every later load of the same location the round trip left alone, up to the next
        // barrier: past it the location no longer holds what the certified read produced. A
        // synchronising read is itself an ordering action, so the barrier excludes it.
        let next_write = barrier_after(write_at).unwrap_or(usize::MAX);
        let redundant = same[same.partition_point(|(at, _)| *at <= write_at)..]
            .iter()
            .take_while(|(at, _)| *at < next_write)
            .map(|(_, access)| *access)
            .collect::<Vec<_>>();
        r2il::refusal_evidence!(
            "memory-round-trip",
            "{:?} stores back what {:?} read, so {:?} is unchanged; {} later reads say the same",
            write.id,
            read.id,
            write.object,
            redundant.len()
        );
        certificates.insert(
            write.id,
            MemoryRoundTripCertificate {
                write: write.id,
                read: read.id,
                object: write.object,
                redundant_reads: redundant.iter().map(|access| access.id).collect(),
            },
        );
    }
    MemoryRoundTrips::of(certificates)
}

/// A function's round trips, keyed by write, and every access they cover (D452).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryRoundTrips {
    certificates: BTreeMap<StructuredAccessId, MemoryRoundTripCertificate>,
    /// Each certificate's write, read and redundant reads, ascending and each once: `T' <= 3A`.
    covered: crate::dense::Metered<Vec<StructuredAccessId>>,
}

impl MemoryRoundTrips {
    /// The covered accesses of final certificates: one sort, `O(T' log T')`.
    fn of(certificates: BTreeMap<StructuredAccessId, MemoryRoundTripCertificate>) -> Self {
        let mut covered = (certificates.values())
            .flat_map(|trip| {
                [trip.write, trip.read]
                    .into_iter()
                    .chain(trip.redundant_reads.iter().copied())
            })
            .collect::<Vec<_>>();
        covered.sort_unstable();
        covered.dedup();
        Self {
            certificates,
            covered: covered.into(),
        }
    }

    pub const fn certificates(&self) -> &BTreeMap<StructuredAccessId, MemoryRoundTripCertificate> {
        &self.certificates
    }

    /// Every access a round trip covers, ascending.
    #[cfg_attr(feature = "work-meter", track_caller)]
    pub fn covered(&self) -> impl Iterator<Item = StructuredAccessId> + '_ {
        self.covered.iter().copied()
    }

    /// Asks about accesses in ascending id order: a merge, `O(1)` amortised per question.
    pub(crate) fn cursor(&self) -> CoveredCursor<'_> {
        CoveredCursor {
            rest: &self.covered,
            asked: None,
        }
    }
}

/// A merge walk of [`MemoryRoundTrips`]' covered accesses against ascending questions.
pub(crate) struct CoveredCursor<'a> {
    rest: &'a [StructuredAccessId],
    asked: Option<StructuredAccessId>,
}

impl CoveredCursor<'_> {
    /// Whether a round trip covers `access`; every question asks for an id no lower than the last.
    pub(crate) fn covers(&mut self, access: StructuredAccessId) -> bool {
        debug_assert!(self.asked <= Some(access), "questions ascend");
        self.asked = Some(access);
        // Each covered id is stepped past once over the walk.
        let below = (self.rest.iter())
            .take_while(|covered| **covered < access)
            .count();
        self.rest = &self.rest[below..];
        self.rest.first() == Some(&access)
    }
}

#[cfg(test)]
mod tests {
    use r2il::{AccessOrdering, ArchSpec, MemoryOrdering, R2ILBlock, R2ILOp, RegisterDef};
    use r2il::{SpaceId, Varnode};

    use crate::{CanonicalStorageId, CanonicalStorageSpace, SsaArtifact};

    const SP: u64 = 32;
    const RA: u64 = 24;

    /// Where an op stands: before the read, between it and the store back, or before the reload.
    type Placed = [Option<R2ILOp>; 3];

    /// A frame whose address a call takes; then `t = [sp + 8]`, `[sp + 8] = t` with `write`, and a
    /// reload, each op of `placed` where it stands.
    fn body(read: AccessOrdering, placed: Placed, write: AccessOrdering) -> R2ILBlock {
        let [before, between, after] = placed;
        let (sp, slot) = (Varnode::register(SP, 8), Varnode::unique(0x100, 8));
        let (loaded, kept) = (Varnode::unique(0x108, 8), Varnode::unique(0x110, 8));
        let mut entry = R2ILBlock::new(0x1000, 4);
        let ops = [
            R2ILOp::IntSub {
                dst: sp.clone(),
                a: sp.clone(),
                b: Varnode::constant(16, 8),
            },
            R2ILOp::Copy {
                dst: Varnode::register(8, 8),
                src: sp.clone(),
            },
            R2ILOp::Call {
                target: Varnode::constant(0x5000, 8),
            },
            R2ILOp::IntAdd {
                dst: slot.clone(),
                a: sp.clone(),
                b: Varnode::constant(8, 8),
            },
        ];
        ops.into_iter().chain(before).for_each(|op| entry.push(op));
        let ops = [R2ILOp::Load {
            dst: loaded.clone(),
            space: SpaceId::Ram,
            addr: slot.clone(),
            ordering: read,
        }];
        ops.into_iter().for_each(|op| entry.push(op));
        between.into_iter().for_each(|op| entry.push(op));
        let ops = [
            R2ILOp::Copy {
                dst: kept.clone(),
                src: loaded,
            },
            R2ILOp::Store {
                space: SpaceId::Ram,
                addr: slot.clone(),
                val: kept,
                ordering: write,
            },
        ];
        ops.into_iter().chain(after).for_each(|op| entry.push(op));
        let ops = [
            R2ILOp::Load {
                dst: Varnode::register(0, 8),
                space: SpaceId::Ram,
                addr: slot,
                ordering: AccessOrdering::Plain,
            },
            R2ILOp::IntAdd {
                dst: sp.clone(),
                a: sp,
                b: Varnode::constant(16, 8),
            },
            R2ILOp::Return {
                target: Varnode::register(RA, 8),
            },
        ];
        ops.into_iter().for_each(|op| entry.push(op));
        entry
    }

    /// Each round trip of [`body`] with its later reads: with nothing ordered, the slot's one
    /// round trip, its reload a later read (D842).
    fn round_trips(read: AccessOrdering, placed: Placed, write: AccessOrdering) -> Vec<usize> {
        let mut arch = ArchSpec::new("x86-64");
        arch.addr_size = 8;
        for (name, offset) in [
            ("rax", 0),
            ("rdi", 8),
            ("rsi", 16),
            ("rip", RA),
            ("rsp", SP),
        ] {
            arch.add_register(RegisterDef::new(name, offset, 8));
        }
        let entry = body(read, placed, write);
        let register = |offset| CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let inputs = crate::DecompileInputs {
            arch: Some(&crate::Arch::from(arch)),
            machine_roles: crate::SourceMachineRoles::new(Some(register(RA)), Some(register(SP)))
                .expect("machine roles"),
            conventions: Some(
                r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
                    .arguments(r2source::convention::SlotClass::Integer, [register(8)])
                    .result(r2source::convention::SlotClass::Integer, register(0))
                    .preserved([register(SP)])
                    .conventions(),
            ),
            ..Default::default()
        };
        let artifact = SsaArtifact::for_decompile_with(&[entry], inputs).expect("artifact");
        let trips = artifact.certificates().memory_round_trips.certificates();
        (trips.values())
            .map(|trip| trip.redundant_reads.len())
            .collect()
    }

    fn acquire_of_rsi() -> Option<R2ILOp> {
        Some(R2ILOp::Load {
            dst: Varnode::unique(0x200, 8),
            space: SpaceId::Ram,
            addr: Varnode::register(16, 8),
            ordering: AccessOrdering::Acquire,
        })
    }

    /// A round trip never spans an ordering action, nor is a synchronising access its read or
    /// its write, and no later read past one is the round trip's.
    #[test]
    fn a_round_trip_spans_no_ordering_action_and_anchors_on_no_synchronising_access() {
        use AccessOrdering::{Acquire, Plain, Release};
        let fence = || {
            Some(R2ILOp::Fence {
                ordering: MemoryOrdering::SeqCst,
            })
        };
        const NONE: [usize; 0] = [];
        let between = |op| [None, op, None];
        assert_eq!(round_trips(Plain, [None, None, None], Plain), [1], "plain");
        assert_eq!(
            round_trips(Plain, between(acquire_of_rsi()), Plain),
            NONE,
            "acquire"
        );
        assert_eq!(round_trips(Plain, between(fence()), Plain), NONE, "fence");
        assert_eq!(
            round_trips(Plain, [None, None, None], Release),
            NONE,
            "release"
        );
        assert_eq!(
            round_trips(Acquire, [None, None, None], Plain),
            NONE,
            "acquire read"
        );
        let after = round_trips(Plain, [None, None, acquire_of_rsi()], Plain);
        assert_eq!(
            after,
            [0],
            "an acquire before the reload ends the later reads"
        );
        let before = round_trips(Plain, [fence(), None, None], Plain);
        assert_eq!(
            before,
            [1],
            "a fence before the read orders nothing after it"
        );
    }

    /// The later reads end at the first ordering action after the write, so an acquiring reload
    /// of the slot is no later read of the round trip, nor is the plain reload past it.
    #[test]
    fn an_acquiring_reload_of_the_slot_ends_the_later_reads() {
        use AccessOrdering::{Acquire, Plain};
        let acquire_of_slot = R2ILOp::Load {
            dst: Varnode::unique(0x300, 8),
            space: SpaceId::Ram,
            addr: Varnode::unique(0x100, 8),
            ordering: Acquire,
        };
        let trips = round_trips(Plain, [None, None, Some(acquire_of_slot)], Plain);
        assert_eq!(trips, [0]);
    }
}
