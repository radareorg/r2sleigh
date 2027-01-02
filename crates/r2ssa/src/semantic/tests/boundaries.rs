//! What the collector proves crosses a call or a return.

use super::super::*;
use super::*;

#[test]
fn stack_helpers_require_exact_ram_source_fact_object_and_memory_location() {
    let mut block = R2ILBlock::new(0x1100, 4);
    block.push(R2ILOp::Load {
        dst: Varnode::unique(0x100, 8),
        space: SpaceId::Ram,
        addr: Varnode::constant(0x4000, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    let artifact = SsaArtifact::for_symbolic(&[block], None).expect("RAM load artifact");
    let access = artifact
        .facts()
        .structured
        .memory_accesses
        .values()
        .next()
        .expect("RAM load access")
        .clone();
    let mut objects = artifact.objects().clone();
    objects
        .objects
        .get_mut(&access.object)
        .expect("RAM load object")
        .kind = ObjectKind::StackSlot {
        space: SpaceId::Ram,
        base: StackAddressBase::StackPointer,
        offset: -8,
    };
    let structured = artifact.facts().structured.clone();

    assert!(super::super::ram_memory_access_matches_source(
        artifact.graph(),
        &objects,
        &access,
    ));
    assert_eq!(
        super::super::stack_memory_access_at(super::super::StackMemoryAccessInput {
            graph: artifact.graph(),
            structured: &structured,
            objects: &objects,
            inst: access.id.inst,
            is_write: false,
            value: access.value,
        }),
        Some((access.object, -8, access.id))
    );
    let facts = artifact.facts();
    let certificates = super::super::collect_prepared_function_certificates(
        super::super::Body {
            function: artifact.function(),
            prep: Some(artifact.decompile_prep_facts()),
            graph: artifact.graph(),
            machine_context: Some(artifact.machine_context()),
        },
        super::super::Derived {
            values: &Default::default(),
            boundaries: &facts.boundaries,
            objects: &objects,
            memory: &facts.memory,
            predicates: &facts.predicates,
            call_sites: &facts.call_sites,
            structured: &structured,
            obligations: &facts.obligations,
        },
        artifact.unobserved_merges(),
        artifact.live_out(),
        &BTreeSet::new(),
        &super::super::DeclaredStackSlots::default(),
        Default::default(),
        &Default::default(),
    )
    .expect("settles");
    assert_eq!(
        certificates
            .stack_slots
            .get(&access.object)
            .map(|slot| slot.space),
        Some(SpaceId::Ram)
    );

    let mut mismatched_fact = access.clone();
    mismatched_fact.space = SpaceId::Custom(7);
    assert!(!super::super::ram_memory_access_matches_source(
        artifact.graph(),
        &objects,
        &mismatched_fact,
    ));

    let mut mismatched_objects = objects.clone();
    mismatched_objects
        .objects
        .get_mut(&access.object)
        .expect("RAM load object")
        .kind = ObjectKind::StackSlot {
        space: SpaceId::Custom(7),
        base: StackAddressBase::StackPointer,
        offset: -8,
    };
    assert!(!super::super::ram_memory_access_matches_source(
        artifact.graph(),
        &mismatched_objects,
        &access,
    ));
    let certificates = super::super::collect_prepared_function_certificates(
        super::super::Body {
            function: artifact.function(),
            prep: Some(artifact.decompile_prep_facts()),
            graph: artifact.graph(),
            machine_context: Some(artifact.machine_context()),
        },
        super::super::Derived {
            values: &Default::default(),
            boundaries: &facts.boundaries,
            objects: &mismatched_objects,
            memory: &facts.memory,
            predicates: &facts.predicates,
            call_sites: &facts.call_sites,
            structured: &structured,
            obligations: &facts.obligations,
        },
        artifact.unobserved_merges(),
        artifact.live_out(),
        &BTreeSet::new(),
        &super::super::DeclaredStackSlots::default(),
        Default::default(),
        &Default::default(),
    )
    .expect("settles");
    assert!(!certificates.stack_slots.contains_key(&access.object));

    let mut mismatched_memory = artifact.facts().memory.clone();
    for use_fact in mismatched_memory
        .uses_by_inst
        .get_mut(access.id.inst)
        .expect("RAM memory use")
    {
        use_fact.location.space = SpaceId::Custom(7);
    }
    assert!(super::super::unique_memory_use_for_access(&mismatched_memory, &access).is_none());
}

fn storage(offset: u64, size: u32) -> crate::CanonicalStorageId {
    crate::CanonicalStorageId {
        space: crate::CanonicalStorageSpace::Register,
        offset,
        size,
    }
}

/// SysV's results in RAX and XMM0, over `ops` of a function or callee returning `returns`.
fn place_interface(returns: crate::SourceFunctionReturn) -> crate::SourceFunctionInterface {
    crate::SourceFunctionInterface::new_exact(
        b"place".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [],
        returns,
        [],
    )
    .and_then(|interface| interface.with_stack_pointer_storage(storage(0x20, 8)))
    .and_then(|interface| interface.with_return_address_storage(storage(0x288, 8)))
    .expect("an exact interface")
}

fn place_artifact(
    ops: Vec<R2ILOp>,
    own: crate::SourceFunctionInterface,
    sites: Vec<crate::SourceCallSiteInterface>,
) -> SsaArtifact {
    tail_artifact(ops, own, sites, Vec::new())
}

/// The same, where the ops at `tails` leave by a tail transfer.
fn tail_artifact(
    ops: Vec<R2ILOp>,
    own: crate::SourceFunctionInterface,
    sites: Vec<crate::SourceCallSiteInterface>,
    tails: Vec<crate::SourceCallSiteIdentity>,
) -> SsaArtifact {
    use r2source::convention::SlotClass;
    let mut arch = r2il::ArchSpec::new("x86-64");
    arch.addr_size = 8;
    let registers = [
        ("rax", 0, 8),
        ("rdi", 0x38, 8),
        ("rsp", 0x20, 8),
        ("rip", 0x288, 8),
        ("xmm0", 0x1200, 16),
        ("xmm0_da", 0x1200, 4),
    ];
    for (name, offset, size) in registers {
        arch.add_register(r2il::RegisterDef::new(name, offset, size));
    }
    let conventions = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
        .result(SlotClass::Integer, storage(0, 8))
        .result(SlotClass::Float, storage(0x1200, 8))
        .killed([storage(0, 8), storage(0x1200, 16)])
        .preserved([storage(0x20, 8), storage(0x288, 8)])
        .conventions();
    let mut block = R2ILBlock::new(0x1000, 4 * ops.len() as u32);
    for (at, op) in (0x1000..).step_by(4).zip(ops) {
        block.push_from(op, at);
    }
    let inputs = crate::DecompileInputs {
        arch: Some(&crate::Arch::new(arch)),
        function_interface: Some(own),
        conventions: Some(conventions),
        call_site_interfaces: sites,
        tail_call_identities: tails,
        ..Default::default()
    };
    SsaArtifact::for_decompile_with(&[block], inputs).expect("an artifact")
}

/// `rax = rdi + 1; ret`, under a closed world that decides RAX unread: no call reads a byte of RDI,
/// and the printed return still does. Undecided, a call may read all eight (D440, D1007).
#[test]
fn a_decided_unread_result_is_an_assumption_its_printed_return_reads_past() {
    let rax = crate::SourceFunctionReturn::Register {
        storage: storage(0, 8),
    };
    let decided = |integer_unread| {
        place_interface(rax).with_closed_result(r2source::SourceClosedDecision {
            result: None,
            integer_unread,
            through_slot: false,
        })
    };
    let read = |interface| {
        let ops = vec![
            R2ILOp::IntAdd {
                dst: Varnode::register(0, 8),
                a: Varnode::register(0x38, 8),
                b: Varnode::constant(1, 8),
            },
            R2ILOp::Return {
                target: Varnode::register(0x288, 8),
            },
        ];
        let artifact = place_artifact(ops, interface, Vec::new());
        let graph = artifact.graph();
        let sum = (graph.insts.iter())
            .find(|inst| matches!(graph.op(inst.id), Some(SSAOp::IntAdd { .. })))
            .expect("the sum");
        let input = graph.inputs(sum.id)[0];
        let demanded = artifact.facts().demanded.as_ref().expect("named exits");
        (demanded.bytes(input), demanded.is_unread(input))
    };
    assert_eq!(read(decided(true)), (0, false));
    assert_eq!(read(decided(false)), (0xff, false));
    let returned = super::super::returned_bytes;
    assert_eq!(returned(&decided(true)), Some(storage(0, 0)));
    assert_eq!(returned(&decided(false)), Some(storage(0, 8)));
    assert_eq!(
        returned(&place_interface(crate::SourceFunctionReturn::Void)),
        None
    );
}

/// `rax = rdi + 1; jmp g`: the jump's target names its reads, so the exit is named, and the sum is
/// read past the jump where `g` may leave RAX as it found it.
#[test]
fn a_tail_to_a_described_callee_is_a_named_exit() {
    let target = Varnode::ram(0x2000, 8);
    let identity = crate::SourceCallSiteIdentity::new(
        0x1004,
        crate::CanonicalStorageId::from_varnode(&target),
    );
    let site = crate::SourceCallSiteInterface::new(
        b"place".to_vec(),
        identity,
        true,
        r2source::ConventionId::SysVAmd64,
        [],
        false,
        crate::SourceCallResult::Void,
    )
    .expect("a site");
    let ops = vec![
        R2ILOp::IntAdd {
            dst: Varnode::register(0, 8),
            a: Varnode::register(0x38, 8),
            b: Varnode::constant(1, 8),
        },
        R2ILOp::Branch { target },
    ];
    let own = place_interface(crate::SourceFunctionReturn::Register {
        storage: storage(0, 8),
    });
    let artifact = tail_artifact(ops, own, vec![site], vec![identity]);
    let graph = artifact.graph();
    let sum = (graph.insts.iter())
        .find(|inst| matches!(graph.op(inst.id), Some(SSAOp::IntAdd { .. })))
        .expect("the sum");
    let demanded = artifact.facts().demanded.as_ref().expect("named exits");
    assert_eq!(demanded.bytes(graph.inputs(sum.id)[0]), 0xff);
}

/// What a callee's own header fills of the register a call reads: its bytes in the float register,
/// none where it names RAX, and nothing to say in RAX, where C converts (D161, D1007).
#[test]
fn a_call_states_how_much_of_its_result_the_callee_s_header_fills() {
    let (rax, xmm0) = (storage(0, 8), storage(0x1200, 16));
    let low = storage(0x1200, 4);
    let returning = |storage| place_interface(crate::SourceFunctionReturn::Register { storage });
    let either = place_interface(crate::SourceFunctionReturn::Unproven).with_result_carriers(
        r2source::SourceResultCarriers {
            integer: rax,
            float: Some(xmm0),
            second: None,
            integer_undefined: false,
            float_second: None,
            float_unwritten: false,
        },
    );
    let fills = |callee: crate::SourceFunctionInterface, result| {
        let target = Varnode::ram(0x2000, 8);
        let identity = crate::SourceCallSiteIdentity::new(
            0x1000,
            crate::CanonicalStorageId::from_varnode(&target),
        );
        let site = crate::SourceCallSiteInterface::new(
            b"place".to_vec(),
            identity,
            true,
            r2source::ConventionId::SysVAmd64,
            [],
            false,
            crate::SourceCallResult::register(result),
        )
        .and_then(|site| site.with_exact_callee_interface(callee))
        .expect("a site its callee agrees with");
        let ops = vec![
            R2ILOp::Call { target },
            R2ILOp::Return {
                target: Varnode::register(0x288, 8),
            },
        ];
        let own = place_interface(crate::SourceFunctionReturn::Void);
        let artifact = place_artifact(ops, own, vec![site]);
        let calls = &artifact.facts().boundaries.calls;
        calls.values().next().expect("the call").callee_fills
    };
    assert_eq!(fills(returning(low), low), Some(4));
    assert_eq!(fills(returning(xmm0), xmm0), Some(16));
    assert_eq!(fills(either, xmm0), Some(0));
    assert_eq!(fills(returning(rax), rax), None);
}
