use super::*;
use crate::{FunctionParamSpec, FunctionSignatureSpec};
use r2il::{
    ArchSpec, R2ILBlock, R2ILOp, RegisterBitSlice, RegisterDef, RegisterProjection,
    RegisterProjectionDisposition, RegisterStorage, SpaceId, Varnode,
};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};

/// The instruction a fixture names by its block and its place in the block.
fn inst_at(prepared: &r2ssa::SsaArtifact, block_addr: u64, index: usize) -> r2ssa::InstId {
    prepared
        .graph()
        .inst_for_op(op_at(prepared, block_addr, index))
        .expect("the fixture's instruction")
}

/// The operation a fixture names by its block and its place in the block.
fn op_at(prepared: &r2ssa::SsaArtifact, block_addr: u64, index: usize) -> r2ssa::OpId {
    prepared
        .named_block(block_addr)
        .and_then(|block| block.op_id(index))
        .expect("the fixture's operation")
}

#[test]
fn parameter_coalescing_values_are_exact_entry_membership() {
    let entry_values = BTreeSet::from([r2ssa::ValueId(7), r2ssa::ValueId(2), r2ssa::ValueId(11)]);
    let entity = CertifiedEntity::Parameter {
        id: r2ssa::SemanticId::Parameter(0),
        slot: 0,
        entry_values: entry_values.clone(),
        home_reload_values: BTreeSet::from([r2ssa::ValueId(20)]),
        carrier_width: 8,
        ty: None,
    };

    // The home slot's reloads are the parameter too: the slot is its
    // storage, so a register the body fills from it is not a copy.
    let mut expected = entry_values;
    expected.insert(r2ssa::ValueId(20));
    assert_eq!(entity.coalescing_values(), Some(expected));
}

#[test]
fn loop_carrier_coalescing_values_cover_every_program_point_role() {
    let entity = CertifiedEntity::LoopCarrier {
        id: r2ssa::SemanticId::LoopCarrier(r2ssa::ValueId(1)),
        loop_id: r2ssa::LoopId(0),
        header: 0x401000,
        phi: r2ssa::ValueId(1),
        width: 4,
        identity_values: BTreeSet::from([r2ssa::ValueId(4), r2ssa::ValueId(1)]),
        entries: vec![
            r2ssa::LoopCarrierEdgeValue {
                predecessor: 0x400ff0,
                value: r2ssa::ValueId(7),
                site: r2ssa::UseSite {
                    inst: r2ssa::InstId(20),
                    input_idx: 0,
                },
            },
            r2ssa::LoopCarrierEdgeValue {
                predecessor: 0x400fe0,
                value: r2ssa::ValueId(3),
                site: r2ssa::UseSite {
                    inst: r2ssa::InstId(20),
                    input_idx: 1,
                },
            },
        ],
        updates: vec![r2ssa::LoopCarrierUpdateFact {
            predecessor: 0x401010,
            value: r2ssa::ValueId(9),
            site: r2ssa::UseSite {
                inst: r2ssa::InstId(20),
                input_idx: 2,
            },
            identity_values: BTreeSet::from([r2ssa::ValueId(8), r2ssa::ValueId(2)]),
        }],
        dominating_initializers: vec![
            r2ssa::LoopCarrierEdgeValue {
                predecessor: 0x400fd0,
                value: r2ssa::ValueId(6),
                site: r2ssa::UseSite {
                    inst: r2ssa::InstId(30),
                    input_idx: 0,
                },
            },
            r2ssa::LoopCarrierEdgeValue {
                predecessor: 0x400fc0,
                value: r2ssa::ValueId(3),
                site: r2ssa::UseSite {
                    inst: r2ssa::InstId(30),
                    input_idx: 1,
                },
            },
        ],
        // Every member shares a run with the carrier; all but one also
        // hold a role the carrier proved, and that one is the span's to
        // offer rather than the carrier's to claim.
        members: [1, 2, 3, 4, 6, 7, 8, 9]
            .into_iter()
            .map(|value| r2ssa::LoopCarrierMemberFact {
                value: r2ssa::ValueId(value),
                roles: if value == 4 {
                    BTreeSet::from([r2ssa::LoopCarrierMemberRole::StorageContinuation])
                } else {
                    BTreeSet::from([
                        r2ssa::LoopCarrierMemberRole::StorageContinuation,
                        r2ssa::LoopCarrierMemberRole::Entry,
                    ])
                },
            })
            .collect(),
    };

    assert_eq!(
        entity.coalescing_values(),
        Some(BTreeSet::from([
            r2ssa::ValueId(1),
            r2ssa::ValueId(2),
            r2ssa::ValueId(3),
            r2ssa::ValueId(6),
            r2ssa::ValueId(7),
            r2ssa::ValueId(8),
            r2ssa::ValueId(9),
        ]))
    );
}

#[test]
fn coalescing_membership_is_order_independent_and_stack_slots_refuse_it() {
    let edge = |predecessor, value| r2ssa::LoopCarrierEdgeValue {
        predecessor,
        value: r2ssa::ValueId(value),
        site: r2ssa::UseSite {
            inst: r2ssa::InstId(value),
            input_idx: 0,
        },
    };
    let update = |predecessor, value, identities| r2ssa::LoopCarrierUpdateFact {
        predecessor,
        value: r2ssa::ValueId(value),
        site: r2ssa::UseSite {
            inst: r2ssa::InstId(value),
            input_idx: 0,
        },
        identity_values: identities,
    };
    let make_carrier =
        |entries, updates, dominating_initializers, members| CertifiedEntity::LoopCarrier {
            id: r2ssa::SemanticId::LoopCarrier(r2ssa::ValueId(1)),
            loop_id: r2ssa::LoopId(0),
            header: 0x401000,
            phi: r2ssa::ValueId(1),
            width: 8,
            identity_values: BTreeSet::from([r2ssa::ValueId(5), r2ssa::ValueId(1)]),
            entries,
            updates,
            dominating_initializers,
            members,
        };
    let members = |values: Vec<u32>| {
        values
            .into_iter()
            .map(|value| r2ssa::LoopCarrierMemberFact {
                value: r2ssa::ValueId(value),
                roles: BTreeSet::from([r2ssa::LoopCarrierMemberRole::StorageContinuation]),
            })
            .collect::<Vec<_>>()
    };
    let forward = make_carrier(
        vec![edge(10, 2), edge(20, 3)],
        vec![
            update(30, 4, BTreeSet::from([r2ssa::ValueId(6)])),
            update(40, 7, BTreeSet::from([r2ssa::ValueId(8)])),
        ],
        vec![edge(50, 9), edge(60, 10)],
        members(vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
    );
    let reversed = make_carrier(
        vec![edge(20, 3), edge(10, 2)],
        vec![
            update(40, 7, BTreeSet::from([r2ssa::ValueId(8)])),
            update(30, 4, BTreeSet::from([r2ssa::ValueId(6)])),
        ],
        vec![edge(60, 10), edge(50, 9)],
        members(vec![10, 9, 8, 7, 6, 5, 4, 3, 2, 1]),
    );
    let object = r2ssa::ObjectId(3);
    let stack_slot = CertifiedEntity::StackSlot {
        id: r2ssa::SemanticId::stack_slot(object),
        object,
        base: r2ssa::StackAddressBase::FramePointer,
        offset: -8,
        size: Some(8),
        array_layout: r2ssa::StackArrayLayoutDisposition::NotIndexed,
        source_slot: None,
        role: None.map(|slot: r2ssa::SourceStackSlotSpec| slot.role()),
        reload_values: BTreeSet::new(),
        stored_values: BTreeSet::new(),
        callee_allocation: None,
        ty: None,
    };

    assert_eq!(forward.coalescing_values(), reversed.coalescing_values());
    // No source slot, so no declared local to be the contents of.
    assert_eq!(stack_slot.coalescing_values(), None);
}

#[test]
fn exact_source_param_slots_ignore_misleading_register_names() {
    let mut arch = ArchSpec::new("x86-64");
    arch.add_register(RegisterDef::new("rax", 0x20, 8));
    arch.add_register(RegisterDef::new("not_an_argument", 0x20, 4));
    arch.add_register(RegisterDef::new("rdi", 0x30, 8));
    arch.add_register(RegisterDef::new("rip", 0x40, 8));
    let storage = r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset: 0x20,
        size: 8,
    };
    let logical = r2ssa::SourceLogicalValue::new(
        0,
        r2ssa::SourceCarrierProjection::new(r2ssa::SourceCarrierKind::Full, 0, 64),
    );
    let type_graph = r2ssa::SourceTypeGraph::new(
        [r2ssa::SourceType::new(
            0,
            r2ssa::SourceTypeKind::UnsignedInteger,
            64,
            64,
        )],
        [],
    )
    .expect("exact parameter type graph");
    let interface = r2ssa::SourceFunctionInterface::new_exact_with_logical_types(
        b"exact-param-alias".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [r2ssa::SourceAbiParameterSpec::new(
            0,
            storage,
            r2source::SourceSlot::integer(0),
        )],
        r2ssa::SourceFunctionReturn::Void,
        [],
        [Some(logical)],
        None,
        Some(type_graph),
    )
    .and_then(|interface| {
        interface.with_stack_pointer_storage(r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 0x30,
            size: 8,
        })
    })
    .and_then(|interface| {
        interface.with_return_address_storage(r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 0x40,
            size: 8,
        })
    })
    .expect("exact interface");
    let mut block = R2ILBlock::new(0x1000, 1);
    block.push(R2ILOp::Copy {
        dst: Varnode::unique(0x100, 8),
        src: Varnode::register(0x20, 8),
    });
    let source = r2ssa::SsaArtifact::for_decompile_with_interface(
        &[block],
        Some(&r2ssa::Arch::from(arch.clone())),
        interface,
    )
    .expect("prepared source");

    exact_source_param_slot_resolver(&source).expect("exact resolver");
    let parameter = source
        .facts()
        .boundaries
        .parameters
        .get(&0)
        .expect("exact boundary parameter");
    let parameter_var = &source
        .graph()
        .value(parameter.value().expect("a register formal"))
        .expect("parameter graph value")
        .var;
    assert_eq!(
        source
            .decompile_prep_facts()
            .formal_parameter_of(parameter.value().expect("a register formal")),
        Some(0),
        "SSA preparation must consume the same exact boundary slot"
    );
    assert_eq!(
        Some(parameter_var.name()),
        Some("rax"),
        "the deliberately ABI-misleading display name must not change the slot"
    );
}

#[test]
fn exact_source_param_slots_refuse_missing_interface() {
    let mut arch = ArchSpec::new("x86-64");
    arch.add_register(RegisterDef::new("rdi", 0x20, 8));
    let source = r2ssa::SsaArtifact::for_decompile(
        &[R2ILBlock::new(0x1000, 1)],
        Some(&r2ssa::Arch::from(arch.clone())),
    )
    .expect("prepared source without interface");

    assert!(exact_source_param_slot_resolver(&source).is_none());
}

fn exact_signed_i32_return_source(has_return: bool) -> r2ssa::SsaArtifact {
    signed_i32_return_source(has_return, true)
}

/// `eax + 7` returned through `rax`, under an interface whose graph a declaration states when `read`.
fn signed_i32_return_source(has_return: bool, read: bool) -> r2ssa::SsaArtifact {
    word_return_source(r2ssa::SourceTypeKind::SignedInteger, 32, has_return, read)
}

/// The same body, whose interface states that its result is the low `bits` of `rax`, a `kind`.
fn word_return_source(
    kind: r2ssa::SourceTypeKind,
    bits: u64,
    has_return: bool,
    read: bool,
) -> r2ssa::SsaArtifact {
    let mut arch = ArchSpec::new("x86-64");
    for (name, offset, size) in [
        ("rax", 0x00, 8),
        ("eax", 0x00, 4),
        ("rsp", 0x28, 8),
        ("rip", 0x30, 8),
    ] {
        arch.add_register(RegisterDef::new(name, offset, size));
    }
    let projection =
        |written: RegisterStorage, carrier: RegisterStorage, size_bits: u64| RegisterProjection {
            written,
            disposition: RegisterProjectionDisposition::Bound {
                carrier,
                slice: RegisterBitSlice {
                    lsb_bit_offset: 0,
                    size_bits,
                },
            },
        };
    arch.register_projections = vec![
        projection(
            RegisterStorage { offset: 0, size: 8 },
            RegisterStorage { offset: 0, size: 8 },
            64,
        ),
        projection(
            RegisterStorage { offset: 0, size: 4 },
            RegisterStorage { offset: 0, size: 8 },
            32,
        ),
        projection(
            RegisterStorage {
                offset: 0x28,
                size: 8,
            },
            RegisterStorage {
                offset: 0x28,
                size: 8,
            },
            64,
        ),
        projection(
            RegisterStorage {
                offset: 0x30,
                size: 8,
            },
            RegisterStorage {
                offset: 0x30,
                size: 8,
            },
            64,
        ),
    ];
    let mut block = R2ILBlock::new(0x401000, 2);
    // An arithmetic write followed by the carrier clear the lift states
    // for it. Arithmetic rather than a copy so the narrow result survives
    // as its own definition instead of being folded into its uses, and the
    // extension has an `eax` to name.
    block.push(R2ILOp::IntAdd {
        dst: Varnode::register(0, 4),
        a: Varnode::register(0, 4),
        b: Varnode::constant(7, 4),
    });
    block.push(R2ILOp::IntZExt {
        dst: Varnode::register(0, 8),
        src: Varnode::register(0, 4),
    });
    if has_return {
        block.push(R2ILOp::Return {
            target: Varnode::register(0x30, 8),
        });
    }
    let storage = |offset| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    let carrier = match bits {
        64 => r2ssa::SourceCarrierKind::Full,
        _ => r2ssa::SourceCarrierKind::LowBits,
    };
    let logical =
        r2ssa::SourceLogicalValue::new(0, r2ssa::SourceCarrierProjection::new(carrier, 0, bits));
    let graph = r2ssa::SourceTypeGraph::new([r2ssa::SourceType::new(0, kind, bits, bits)], [])
        .expect("exact signed return graph");
    let interface = r2ssa::SourceFunctionInterface::new_exact_with_logical_types(
        b"exact-signed-return".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [],
        r2ssa::SourceFunctionReturn::Register {
            storage: storage(0),
        },
        [],
        [],
        Some(logical),
        Some(graph),
    )
    .and_then(|interface| interface.with_stack_pointer_storage(storage(0x28)))
    .and_then(|interface| interface.with_return_address_storage(storage(0x30)))
    .map(|interface| {
        if read {
            interface.with_types(r2source::Confidence::of(r2source::Basis::Declared))
        } else {
            interface
        }
    })
    .expect("exact signed return interface");
    r2ssa::SsaArtifact::for_decompile_with_interface(
        &[block],
        Some(&r2ssa::Arch::from(arch.clone())),
        interface,
    )
    .expect("prepared signed return source")
}

#[test]
fn exact_source_return_type_preserves_signed_i32_with_matching_certificate() {
    let source = exact_signed_i32_return_source(true);

    assert_eq!(
        exact_source_return_type(&source),
        Some(CTypeLike::Int {
            bits: 32,
            signedness: crate::Signedness::Signed,
        })
    );

    let signature = FunctionSignatureSpec {
        ret_type: Some(CTypeLike::Int {
            bits: 32,
            signedness: crate::Signedness::Signed,
        }),
        params: Vec::new(),
        basis: crate::SignatureBasis::Inferred,
    };
    let mut facts = FunctionFacts::new(FunctionTypeFacts {
        merged_signature: Some(signature.clone()),
        signature_certificate: crate::SignatureCertificate::from_signature(
            &signature,
            [crate::SignatureCertificateSource::ExternalContext],
        ),
        ..FunctionTypeFacts::default()
    });
    let returns = ReturnTypeFact::decide(
        &source,
        &facts.callsite_signatures(),
        &crate::EvidenceTypes::default(),
    );
    facts.apply_return_type_fact(returns);
    assert_eq!(
        facts.return_type(),
        Some(&ReturnTypeFact::Decided {
            ty: crate::PrintedType::declared(
                signature.ret_type.expect("declared"),
                crate::Declaration::of_test(r2source::Basis::Declared),
            ),
            by: ReturnTypeEvidence::ExactSource,
        })
    );
    assert!(
        facts
            .type_facts()
            .signature_certificate
            .as_ref()
            .is_some_and(|certificate| certificate
                .sources
                .contains(&crate::SignatureCertificateSource::SourceReturnType))
    );
}

/// A `long` returned in `rax` is the whole register, and its certificate licenses its type.
#[test]
fn an_exact_return_type_is_licensed_where_it_fills_its_register() {
    let long = word_return_source(r2ssa::SourceTypeKind::SignedInteger, 64, true, true);
    assert_eq!(exact_source_return_type(&long), Some(CTypeLike::int(64)));
}

/// The carrier licenses an integer's low bits, `_Bool` and `int` alike. A float's low lane is typed
/// by the declaration that states it.
#[test]
fn a_float_in_the_low_bits_is_typed_by_its_declaration() {
    let float = word_return_source(r2ssa::SourceTypeKind::Float, 32, true, true);
    assert_eq!(float.certificates().returns.len(), 1);
    assert_eq!(exact_source_return_type(&float), None);
    let evidence = crate::EvidenceTypes::default();
    let fact = ReturnTypeFact::decide(&float, &BTreeMap::new(), &evidence);
    let by = crate::Declaration::of_test(r2source::Basis::Declared);
    let expected = ReturnTypeFact::Decided {
        ty: crate::PrintedType::declared(CTypeLike::Float(32), by),
        by: ReturnTypeEvidence::Declared,
    };
    assert_eq!(fact, expected);
}

#[test]
fn exact_source_return_type_refuses_missing_or_mismatched_certificate() {
    let missing = exact_signed_i32_return_source(false);
    assert!(missing.certificates().returns.is_empty());
    assert_eq!(exact_source_return_type(&missing), None);

    let matching = exact_signed_i32_return_source(true);
    let mut mismatched = matching.certificates().returns[0].clone();
    mismatched.width = 8;
    let logical = matching
        .machine_context()
        .function_interface()
        .and_then(r2ssa::SourceFunctionInterface::return_logical_value)
        .expect("exact logical return");
    assert!(!exact_return_certificate_matches(
        &mismatched,
        logical,
        4,
        &r2ssa::ReturnCarrier::Register {
            storage: r2ssa::CanonicalStorageId {
                space: r2ssa::CanonicalStorageSpace::Register,
                offset: 0,
                size: 8,
            },
        },
    ));
    let mut forged_logical = matching.certificates().returns[0].clone();
    forged_logical.source_logical_value = None;
    assert!(!exact_return_certificate_matches(
        &forged_logical,
        logical,
        4,
        &r2ssa::ReturnCarrier::Register {
            storage: r2ssa::CanonicalStorageId {
                space: r2ssa::CanonicalStorageSpace::Register,
                offset: 0,
                size: 8,
            },
        },
    ));
}

#[test]
fn exact_tail_return_requires_a_complete_matching_source_boundary() {
    let storage = r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset: 0,
        size: 8,
    };
    let target_storage = r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Ram,
        offset: 0x402000,
        size: 8,
    };
    let call_site_id = r2ssa::CallSiteId(0);
    let at = r2ssa::InstId(3);
    let target = r2ssa::ValueId(7);
    let call_site = r2ssa::CallSiteFact {
        id: call_site_id,
        at,
        raw_identity: Some(r2ssa::SourceCallSiteIdentity::new(0x401002, target_storage)),
        target,
        direct_target: Some(0x402000),
        reaches: Some(r2ssa::CallReach::Entry(0x402000)),
        target_slot: None,
        fallthrough: None,
        transfer: r2ssa::CallSiteTransfer::TailCall,
        callee_linkage: r2source::AdvisoryCalleeLinkage::Unknown,
        memory_effect: r2ssa::CallMemoryEffect::Unknown,
    };
    let certificate = r2ssa::CallsiteCertificate {
        call_site: call_site_id,
        at,
        target,
        direct_target: Some(0x402000),
        table_targets: None,
        fallthrough: None,
        transfer: r2ssa::CallSiteTransfer::TailCall,
        callee_linkage: r2source::AdvisoryCalleeLinkage::Unknown,
        premises: [r2source::Premise::ClosedWorld].into_iter().collect(),
        argument_values: Vec::new(),
        stack_argument_values: Vec::new(),
        return_address_store: None,
        argument_certificates: Vec::new(),
    };
    let mut boundary = r2ssa::SourceCallBoundaryFact {
        call_site: call_site_id,
        at,
        convention: Some(r2ssa::ConventionId::SysVAmd64),
        variadic: Some(false),
        never: None,
        may_not_return: None,
        result_kind: Some(r2ssa::SourceCallResult::register(storage)),
        unstated_lanes: Box::default(),
        callee_fills: None,
        unstated_carrier: None,
        ignored: Box::default(),
        reads_bound: None,
        arguments: Vec::new(),
        fixed_argument_count: Some(0),
        variadic_argument_count_evidence: None,
        variadic_argument_count_refusal: None,
        results: Vec::new(),
        complete: true,
        arguments_complete: true,
        results_complete: true,
        arguments_proven: true,
        passed: 0,
        refusal: None,
    };

    assert!(exact_tail_return_certificate_matches(
        &call_site,
        &certificate,
        &boundary,
        storage,
    ));

    boundary.complete = false;
    boundary.results_complete = false;
    assert!(!exact_tail_return_certificate_matches(
        &call_site,
        &certificate,
        &boundary,
        storage,
    ));
    boundary.complete = true;
    boundary.result_kind = Some(r2ssa::SourceCallResult::Void);
    assert!(!exact_tail_return_certificate_matches(
        &call_site,
        &certificate,
        &boundary,
        storage,
    ));
}

#[test]
fn exact_source_param_slots_accept_exact_empty_interface() {
    let mut arch = ArchSpec::new("x86-64");
    arch.add_register(RegisterDef::new("rsp", 0x30, 8));
    arch.add_register(RegisterDef::new("rip", 0x40, 8));
    let register_storage = |offset| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    let interface = r2ssa::SourceFunctionInterface::new_exact(
        b"exact-empty-interface".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [],
        r2ssa::SourceFunctionReturn::Void,
        [],
    )
    .and_then(|interface| interface.with_stack_pointer_storage(register_storage(0x30)))
    .and_then(|interface| interface.with_return_address_storage(register_storage(0x40)))
    .expect("exact empty interface");
    let source = r2ssa::SsaArtifact::for_decompile_with_interface(
        &[R2ILBlock::new(0x1000, 1)],
        Some(&r2ssa::Arch::from(arch.clone())),
        interface,
    )
    .expect("prepared source");

    assert!(
        exact_source_param_slot_resolver(&source)
            .expect("empty resolver")
            .is_empty()
    );
}

#[test]
fn function_facts_owns_canonical_callee_resolution() {
    let callsite = r2ssa::InstId(3);
    let function_names = FxHashMap::from_iter([(0x402000, "sym.helper".to_string())]);
    let symbols = FxHashMap::default();
    let callee_facts = BTreeMap::new();
    let ctx = crate::CalleeIdentityContext {
        function_names: &function_names,
        symbols: &symbols,
        callee_facts: &callee_facts,
    };
    let resolution = CalleeResolutionFacts::from_direct_call_targets([(callsite, 0x402000)], &ctx);

    let facts = FunctionFacts::default().with_callee_resolution(resolution);

    assert!(
        facts
            .callee_resolution()
            .and_then(|resolution| resolution.identity_for_callsite(callsite))
            .is_some(),
        "callsite identity must travel through FunctionFacts, not a render side channel"
    );
}

#[test]
fn prepared_display_name_does_not_create_a_known_signature() {
    let mut block = R2ILBlock::new(0x401000, 4);
    block.push(R2ILOp::Call {
        target: Varnode::constant(0x402000, 8),
    });
    let prepared = x86_stack_home_under(&[block], None, Vec::new()).expect("prepared direct call");
    let callsite = inst_at(&prepared, 0x401000, 0);
    let mut names = crate::DisplayNames::default();
    names.insert_function(0x402000, "sym.imp.__memcpy_chk");
    let mut facts = FunctionFacts::default();
    facts.set_display_names(names);

    facts.attach_prepared_decompile_evidence(&prepared);

    let identity = facts
        .callee_resolution()
        .and_then(|resolution| resolution.identity_for_callsite(callsite))
        .expect("direct target identity");
    assert_eq!(identity.raw_name(), "sym.imp.__memcpy_chk");
    assert!(identity.known_signature().is_none());
    assert_eq!(identity.non_variadic_known_arity(), None);
}

#[test]
fn a_recovered_pointer_replaces_a_storage_width_scalar() {
    let existing = CTypeLike::Int {
        bits: 32,
        signedness: crate::Signedness::Signed,
    };
    let recovered = CTypeLike::Pointer(Box::new(CTypeLike::Void));
    assert!(recovered_type_outranks(&existing, &recovered, 64));
}

/// A name carries what it stands for, so a width can be measured through
/// it. Before the target travelled with the name every consumer re-parsed
/// the text, which only worked for standard spellings, and any other named
/// type was replaced here by the machine word.
#[test]
fn a_named_type_is_as_wide_as_what_it_names() {
    let named = CTypeLike::named(
        "UInt16",
        CTypeLike::Int {
            bits: 16,
            signedness: crate::Signedness::Unsigned,
        },
    );
    assert_eq!(declaration_type_width_bits(&named, 64), Some(16));
    assert_eq!(admit_declaration_type(named.clone(), 16, 64), named);
    // A name with nothing behind it still has no width, so the storage
    // stands instead -- which is what this rule did for every name before.
    let opaque = CTypeLike::typedef("Opaque");
    assert_eq!(declaration_type_width_bits(&opaque, 64), None);
    assert_eq!(
        admit_declaration_type(opaque, 32, 64),
        CTypeLike::machine_bits(32)
    );
}

/// `_Bool` is one byte (D890): it types that storage and no wider one, and `<stdbool.h>`'s name for
/// it is as wide where the declaration leaves the name open.
#[test]
fn a_bool_types_one_byte_of_storage() {
    for ty in [CTypeLike::Bool, CTypeLike::typedef("bool")] {
        assert_eq!(declaration_type_width_bits(&ty, 64), Some(8), "{ty:?}");
    }
    let admitted = |bits| admissible_declaration_type(CTypeLike::Bool, bits, 64);
    assert_eq!(admitted(8), Some(CTypeLike::Bool));
    assert_eq!(admitted(32), None);
}

#[test]
fn a_named_aggregate_is_still_an_aggregate() {
    let named = CTypeLike::named(
        "bz_stream",
        CTypeLike::Struct(r2source::AggregateName::tag("type_0x5e55")),
    );
    assert!(
        matches!(named.unaliased(), CTypeLike::Struct(tag) if tag.identifier() == "type_0x5e55")
    );
    assert_eq!(crate::convert::render_c_type_like(&named), "bz_stream");
}

#[test]
fn declaration_admission_canonicalizes_only_builtin_scalar_spellings() {
    assert_eq!(
        admit_declaration_type(CTypeLike::typedef("int64_t"), 64, 64),
        CTypeLike::Int {
            bits: 64,
            signedness: crate::Signedness::Signed,
        }
    );
    assert_eq!(
        admit_declaration_type(CTypeLike::typedef("size_t"), 64, 64),
        CTypeLike::typedef("size_t"),
        "a semantic alias keeps its source-owned identity"
    );
}

#[test]
fn a_recovered_type_never_demotes_a_structured_one() {
    let existing = CTypeLike::Pointer(Box::new(CTypeLike::Struct(r2source::AggregateName::tag(
        "Node",
    ))));
    for recovered in [
        CTypeLike::Int {
            bits: 64,
            signedness: crate::Signedness::Signed,
        },
        CTypeLike::Pointer(Box::new(CTypeLike::Void)),
        CTypeLike::typedef("int64_t"),
    ] {
        assert!(
            !recovered_type_outranks(&existing, &recovered, 64),
            "{recovered:?} must not replace a struct pointer"
        );
    }
}

#[test]
fn a_recovered_type_that_renders_the_same_is_not_a_replacement() {
    let existing = CTypeLike::typedef("int32_t");
    let recovered = CTypeLike::Int {
        bits: 32,
        signedness: crate::Signedness::Signed,
    };
    assert!(!recovered_type_outranks(&existing, &recovered, 64));
}

#[test]
fn a_storage_width_scalar_is_not_evidence_for_replacing_another_one() {
    let existing = CTypeLike::Int {
        bits: 64,
        signedness: crate::Signedness::Signed,
    };
    let recovered = CTypeLike::Int {
        bits: 32,
        signedness: crate::Signedness::Unsigned,
    };
    assert!(!recovered_type_outranks(&existing, &recovered, 64));
}

#[test]
fn function_facts_owns_canonical_call_render_disposition() {
    let callsite = r2ssa::InstId(7);
    let target = r2ssa::ValueId(10);
    let arg = r2ssa::ValueId(11);
    let render = FunctionCallRenderFacts {
        by_callsite: r2ssa::dense::IdMap::from_iter([(
            callsite,
            CallsiteRenderFact {
                callsite,
                target: Some(target),
                disposition: CallsiteRenderDisposition::Statement,
                proof_values: vec![arg],
                residual_reason: None,
            },
        )]),
    };

    let facts = FunctionFacts::default().with_call_render(render);

    let fact = facts
        .call_render()
        .and_then(|render| render.fact_for_site(callsite))
        .expect("call render fact must travel through FunctionFacts");
    assert_eq!(fact.target, Some(target));
    assert_eq!(fact.disposition, CallsiteRenderDisposition::Statement);
    assert_eq!(fact.proof_values, vec![arg]);
}

/// A function declared `void` that ends in a tail call to a callee returning in rax discards the
/// result: the transfer is a void return, never `return callee();` (D776).
#[test]
fn a_void_function_s_tail_call_to_a_value_returning_callee_is_a_void_return() {
    let register = |offset| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    let target = r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Constant,
        offset: 0x402000,
        size: 8,
    };
    let mut block = R2ILBlock::new(0x401000, 4);
    block.stamp_instruction(0, 0x401000);
    block.push(R2ILOp::Branch {
        target: Varnode::constant(0x402000, 8),
    });
    let revision = b"void-tail".to_vec();
    let function_interface = r2ssa::SourceFunctionInterface::new_exact(
        revision.clone(),
        r2source::ConventionId::SysVAmd64,
        [],
        r2ssa::SourceFunctionReturn::Void,
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(register(0x30)))
    .and_then(|interface| interface.with_stack_pointer_storage(register(0x28)))
    .expect("an exact void interface");
    let identity = r2ssa::SourceCallSiteIdentity::new(0x401000, target);
    let call_interface = r2ssa::SourceCallSiteInterface::new(
        revision,
        identity,
        true,
        r2source::ConventionId::SysVAmd64,
        [],
        false,
        r2ssa::SourceCallResult::register(register(0x00)),
    )
    .expect("an exact call-site interface");
    let conventions = r2source::convention::testing::model(r2ssa::ConventionId::SysVAmd64)
        .killed([register(0x00), register(0x10), register(0x18)])
        .preserved([register(0x20), register(0x28), register(0x30)])
        .conventions();
    let prepared = r2ssa::SsaArtifact::for_decompile_with(
        &[block],
        r2ssa::DecompileInputs {
            arch: Some(&x86_stack_home_arch()),
            function_interface: Some(function_interface),
            conventions: Some(conventions),
            call_site_interfaces: vec![call_interface],
            tail_call_identities: vec![identity],
            ..Default::default()
        },
    )
    .expect("prepared");
    let certificate = (prepared.certificates().callsites.values())
        .next()
        .expect("a call");
    assert_eq!(certificate.transfer, r2ssa::CallSiteTransfer::TailCall);
    let boundary = &prepared.facts().boundaries.calls[&certificate.call_site];
    assert!(
        boundary.results_complete
            && matches!(
                boundary.result_kind,
                Some(r2ssa::SourceCallResult::Register { .. })
            ),
        "{boundary:#?}"
    );
    let render = prepared_call_render_facts(&prepared);
    let fact = render
        .by_callsite
        .values()
        .next()
        .expect("the call's render fact");
    assert_eq!(
        fact.disposition,
        CallsiteRenderDisposition::TerminalVoidReturn
    );
}

/// A call's render disposition reads the boundary's variadic state (D776): a call stated fixed is
/// a statement, and one stated variadic whose tail no count states is a residual.
#[test]
fn a_call_render_disposition_reads_the_boundary_s_variadic_state() {
    let disposition = |variadic: bool| {
        let mut block = R2ILBlock::new(0x401000, 4);
        block.stamp_instruction(0, 0x401000);
        block.push(R2ILOp::Call {
            target: Varnode::constant(0x402000, 8),
        });
        let target = r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Constant,
            offset: 0x402000,
            size: 8,
        };
        let interface = r2ssa::SourceCallSiteInterface::new(
            b"d776-render".to_vec(),
            r2ssa::SourceCallSiteIdentity::new(0x401000, target),
            true,
            r2source::ConventionId::SysVAmd64,
            [],
            variadic,
            r2ssa::SourceCallResult::Void,
        )
        .expect("an exact call-site interface");
        let prepared = x86_stack_home_under(&[block], None, vec![interface]).expect("prepared");
        let boundary = (prepared.facts().boundaries.calls.values())
            .next()
            .expect("a boundary");
        assert_eq!(boundary.variadic, Some(variadic));
        let render = prepared_call_render_facts(&prepared);
        let fact = render
            .by_callsite
            .values()
            .next()
            .expect("the call's render fact")
            .clone();
        (fact.disposition, fact.residual_reason)
    };
    assert_eq!(
        disposition(false),
        (CallsiteRenderDisposition::Statement, None)
    );
    let (residualized, reason) = disposition(true);
    assert_eq!(residualized, CallsiteRenderDisposition::Residualized);
    assert!(reason.is_some_and(|reason| reason.starts_with("variadic callsite: ")));
}

#[test]
fn prepared_call_results_bind_certified_exprs_to_stable_call_ids() {
    let mut block = R2ILBlock::new(0x401000, 4);
    block.stamp_instruction(0, 0x401000);
    block.push(R2ILOp::Call {
        target: Varnode::constant(0x402000, 8),
    });
    block.push(R2ILOp::IntSub {
        dst: Varnode::unique(0x100, 8),
        a: Varnode::register(0x20, 8),
        b: Varnode::constant(8, 8),
    });
    block.push(R2ILOp::Store {
        space: SpaceId::Ram,
        addr: Varnode::unique(0x100, 8),
        val: Varnode::register(0x00, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    let result_storage = r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset: 0,
        size: 8,
    };
    let target_storage = r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Constant,
        offset: 0x402000,
        size: 8,
    };
    let call_interface = r2ssa::SourceCallSiteInterface::new(
        b"certified-call-result-fixture".to_vec(),
        r2ssa::SourceCallSiteIdentity::new(0x401000, target_storage),
        true,
        r2source::ConventionId::SysVAmd64,
        [],
        false,
        r2ssa::SourceCallResult::register(result_storage),
    )
    .expect("exact call-result interface");
    let prepared = x86_stack_home_under(&[block], None, vec![call_interface])
        .expect("prepared exact call-result fixture");
    let mut facts = FunctionFacts::default();
    facts.attach_prepared_decompile_evidence(&prepared);

    let store_value = prepared
        .named_block(0x401000)
        .expect("entry block")
        .ops()
        .iter()
        .find_map(|op| match op {
            r2ssa::SSAOp::Store { val, .. } => prepared.graph().value_id_for_var(val),
            _ => None,
        })
        .expect("stored call result");
    let result = prepared
        .call_result_certificate_for_value(store_value)
        .expect("canonical call-result certificate");
    assert_eq!(result.relation, r2ssa::CallResultValueRelation::Identity);
    let binding = r2ssa::SemanticId::call(result.call_site);
    let render = facts.render().expect("render facts");

    assert!(render.expression_is_renderable(store_value));
    assert!(render.bindings_of(store_value).any(|role| *role == binding));
}

#[test]
fn an_implicit_call_read_keeps_its_entry_value_as_a_certified_parameter() {
    let mut block = R2ILBlock::new(0x401000, 4);
    block.stamp_instruction(0, 0x401000);
    let target = Varnode::constant(0x402000, 8);
    block.push(R2ILOp::Call {
        target: target.clone(),
    });
    let register_storage = |offset| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    let revision = b"implicit-call-parameter".to_vec();
    let parameter_storage = register_storage(0x10);
    let function_interface = r2ssa::SourceFunctionInterface::new_exact(
        revision.clone(),
        r2source::ConventionId::SysVAmd64,
        [r2ssa::SourceAbiParameterSpec::new(
            0,
            parameter_storage,
            r2source::SourceSlot::integer(0),
        )],
        r2ssa::SourceFunctionReturn::Void,
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(register_storage(0x30)))
    .and_then(|interface| interface.with_stack_pointer_storage(register_storage(0x28)))
    .expect("exact caller interface");
    let logical_parameter = r2ssa::SourceLogicalValue::new(
        0,
        r2ssa::SourceCarrierProjection::new(r2ssa::SourceCarrierKind::LowBits, 0, 32),
    );
    let callee_interface = r2ssa::SourceFunctionInterface::new_exact_with_logical_types(
        revision.clone(),
        r2source::ConventionId::SysVAmd64,
        [r2ssa::SourceAbiParameterSpec::new(
            0,
            parameter_storage,
            r2source::SourceSlot::integer(0),
        )],
        r2ssa::SourceFunctionReturn::Void,
        [],
        [Some(logical_parameter)],
        None,
        Some(
            r2ssa::SourceTypeGraph::new(
                [r2ssa::SourceType::new(
                    0,
                    r2ssa::SourceTypeKind::UnsignedInteger,
                    32,
                    32,
                )],
                [],
            )
            .expect("callee type graph"),
        ),
    )
    .expect("logical callee interface");
    let call_interface = r2ssa::SourceCallSiteInterface::new(
        revision,
        r2ssa::SourceCallSiteIdentity::new(
            0x401000,
            r2ssa::CanonicalStorageId::from_varnode(&target),
        ),
        true,
        r2source::ConventionId::SysVAmd64,
        [r2ssa::SourceCallArgumentSpec::new(0, parameter_storage)],
        false,
        r2ssa::SourceCallResult::Void,
    )
    .and_then(|interface| interface.with_exact_callee_interface(callee_interface.clone()))
    .expect("exact callee interface");
    let prepared = x86_stack_home_under(&[block], Some(function_interface), vec![call_interface])
        .expect("prepared implicit-call fixture");
    let parameter = prepared
        .facts()
        .boundaries
        .parameters
        .get(&0)
        .expect("entry parameter boundary");
    assert!(
        prepared
            .graph()
            .use_sites(parameter.value().expect("a register formal"))
            .is_empty()
    );
    assert_eq!(
        prepared
            .callsite_certificate_for_inst(inst_at(&prepared, 0x401000, 0))
            .expect("callsite certificate")
            .argument_values,
        [parameter.value().expect("a register formal")]
    );

    let mut facts = FunctionFacts::default();
    facts.attach_prepared_decompile_evidence(&prepared);
    let callsite = inst_at(&prepared, 0x401000, 0);
    assert_eq!(
        facts
            .callsites()
            .and_then(|facts| facts.declaration(callsite))
            .map(|declared| &declared.signature),
        None,
        "an exact carrier interface does not prove the callee's C signedness"
    );

    let callee_source = Arc::new(
        r2ssa::SsaArtifact::for_decompile_with_interface(
            &[R2ILBlock::new(0x402000, 4)],
            Some(&x86_stack_home_arch()),
            callee_interface,
        )
        .expect("prepared callee owner"),
    );
    let signed_signature = crate::FunctionType {
        return_type: CTypeLike::Void,
        params: vec![CTypeLike::Int {
            bits: 32,
            signedness: crate::Signedness::Signed,
        }],
        result_basis: r2source::Basis::Solved,
        bases: vec![r2source::Basis::Solved],
        variadic: false,
    };
    let source_owned_signature =
        SourceOwnedCalleeSignature::new(&callee_source, signed_signature.clone(), None)
            .expect("logical type fits the exact low-bit carrier");
    FunctionFacts::apply_callsite_callee_signatures(
        &prepared,
        &mut facts.callsites,
        &BTreeMap::from([(0x402000, source_owned_signature)]),
        &CalleeResolutionFacts::default(),
    );
    assert_eq!(
        facts
            .callsites()
            .and_then(|facts| facts.declaration(callsite))
            .map(|declared| &declared.signature),
        Some(&signed_signature),
        "only the retained callee body may add logical signedness"
    );
    facts.populate_certified_parameter_exprs(&prepared, &x86_stack_home_param_slots(&prepared));

    assert_eq!(
        facts
            .render()
            .expect("render facts")
            .parameter_values(0)
            .collect::<Vec<_>>(),
        [parameter.value().expect("a register formal")]
    );
}

#[test]
fn prepared_decompile_evidence_replaces_detached_source_dependent_rows() {
    let mut block = R2ILBlock::new(0x401000, 4);
    block.push(R2ILOp::Call {
        target: Varnode::constant(0x402000, 8),
    });
    let prepared = x86_stack_home_prepared(&[block]);
    let callsite = inst_at(&prepared, 0x401000, 0);
    let sentinel_value = r2ssa::ValueId(0xfeed);
    let sentinel_callsite = CallsiteCalleeFacts {
        call_site_id: r2ssa::CallSiteId(0xbeef),
        declaration: Some(0x402000),
        reads_declaration: true,
    };
    let sentinel_render = CallsiteRenderFact {
        callsite,
        target: Some(sentinel_value),
        disposition: CallsiteRenderDisposition::Residualized,
        proof_values: vec![sentinel_value],
        residual_reason: Some("upstream refusal".to_string()),
    };
    let string_value = r2ssa::ValueId(0xcafe);
    let existing_render = FunctionRenderFacts {
        string_literals_by_value: r2ssa::dense::IdMap::from_iter([(
            string_value,
            StringLiteralRenderFact {
                value: string_value,
                address: 0x600000,
                text: "existing".to_string(),
                source: StringLiteralRenderSource::TypedFunctionFacts,
            },
        )]),
        ..FunctionRenderFacts::default()
    };
    let mut facts = FunctionFacts::default()
        .with_callsites(FunctionCallsiteFacts {
            by_callsite: r2ssa::dense::IdMap::from_iter([(callsite, sentinel_callsite.clone())]),
            declarations: BTreeMap::new(),
        })
        .with_call_render(FunctionCallRenderFacts {
            by_callsite: r2ssa::dense::IdMap::from_iter([(callsite, sentinel_render.clone())]),
        })
        .with_render(existing_render);

    facts.attach_prepared_decompile_evidence(&prepared);

    assert_ne!(
        facts
            .callsites()
            .and_then(|callsites| callsites.by_callsite.get(callsite)),
        Some(&sentinel_callsite),
        "a detached callsite row must not outrank the retained prepared artifact"
    );
    assert_ne!(
        facts
            .call_render()
            .and_then(|render| render.fact_for_site(callsite)),
        Some(&sentinel_render),
        "a detached call-render disposition must not outrank the retained prepared artifact"
    );
    assert!(
        facts
            .render()
            .and_then(|render| render.string_literal_for_value(string_value))
            .is_none(),
        "an unvalidated detached string annotation must be removed during source rebuild"
    );
    assert!(
        facts
            .callee_resolution()
            .and_then(|resolution| resolution.identity_for_callsite(callsite))
            .is_some(),
        "prepared evidence should still fill missing FunctionFacts groups"
    );
}

#[test]
fn the_enriched_report_holds_the_projection_of_its_final_types() {
    let mut block = R2ILBlock::new(0x401000, 4);
    block.push(R2ILOp::Call {
        target: Varnode::constant(0x402000, 8),
    });
    let source = Arc::new(
        x86_stack_home_under(&[block], None, Vec::new())
            .expect("prepared source-owned seal fixture"),
    );
    let canonical_report = || {
        let mut report =
            FunctionFacts::default().with_assumptions(source.facts().assumptions.clone());
        SourceOwnedFunctionFacts::enrich_report_from_source_for_decompile(
            source.as_ref(),
            &mut report,
        );
        report
    };

    // The seal compares nothing: the projection enrichment leaves must be what the source
    // projects under the final types, and projecting writes no type.
    let report = canonical_report();
    assert!(!report.call_render.by_callsite.is_empty());
    assert!(!report.control.control_domains.is_empty());
    // The domains alone make the control facts non-empty.
    assert!(!report.control.is_empty());
    assert!(FunctionControlFacts::default().is_empty());
    let mut again = report.clone();
    let calls = CallFacts::project(
        source.as_ref(),
        &again.display_names,
        &again.types.callee_facts,
        &BTreeMap::new(),
    );
    again.install_calls(calls);
    SourceOwnedFunctionFacts::project_render(source.as_ref(), &mut again);
    assert_eq!(again.types, report.types);
    assert_eq!(again.callee_resolution, report.callee_resolution);
    assert_eq!(again.callsites, report.callsites);
    assert_eq!(again.call_render, report.call_render);
    assert_eq!(again.control, report.control);
    assert_eq!(again.render, report.render);
    assert!(SourceOwnedFunctionFacts::seal(source, report).is_some());
}

fn x86_stack_home_arch() -> r2ssa::Arch {
    r2ssa::Arch::new(x86_stack_home_arch_spec())
}

fn x86_stack_home_arch_spec() -> ArchSpec {
    let mut arch = ArchSpec::new("x86-64");
    arch.add_register(RegisterDef::new("rax", 0x00, 8));
    arch.add_register(RegisterDef::sub("eax", 0x00, 4, "rax"));
    arch.add_register(RegisterDef::new("rdi", 0x10, 8));
    arch.add_register(RegisterDef::new("rsi", 0x18, 8));
    arch.add_register(RegisterDef::sub("esi", 0x18, 4, "rsi"));
    arch.add_register(RegisterDef::new("rbp", 0x20, 8));
    arch.add_register(RegisterDef::new("rsp", 0x28, 8));
    arch.add_register(RegisterDef::new("rip", 0x30, 8));
    arch
}

/// The stack-home arch prepared where a call clobbers rax, rdi and rsi and preserves rbp, rsp and rip.
fn x86_stack_home_under(
    blocks: &[R2ILBlock],
    function_interface: Option<r2ssa::SourceFunctionInterface>,
    call_site_interfaces: Vec<r2ssa::SourceCallSiteInterface>,
) -> Option<r2ssa::SsaArtifact> {
    let storages = |offsets: [u64; 3]| {
        offsets.map(|offset| r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        })
    };
    // The calls under test pass their arguments on the stack: no register is read.
    let conventions = r2source::convention::testing::model(r2ssa::ConventionId::SysVAmd64)
        .killed(storages([0x00, 0x10, 0x18]))
        .preserved(storages([0x20, 0x28, 0x30]))
        .conventions();
    r2ssa::SsaArtifact::for_decompile_with(
        blocks,
        r2ssa::DecompileInputs {
            arch: Some(&x86_stack_home_arch()),
            function_interface,
            conventions: Some(conventions),
            call_site_interfaces,
            ..Default::default()
        },
    )
}

fn x86_stack_home_prepared(blocks: &[R2ILBlock]) -> r2ssa::SsaArtifact {
    let register_storage = |offset| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    let frame_pointer = register_storage(0x20);
    let parameter = register_storage(0x10);
    let second_parameter = register_storage(0x18);
    let interface = r2ssa::SourceFunctionInterface::new_exact(
        b"x86-stack-home-fixture".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [
            r2ssa::SourceAbiParameterSpec::new(0, parameter, r2source::SourceSlot::integer(0)),
            r2ssa::SourceAbiParameterSpec::new(
                1,
                second_parameter,
                r2source::SourceSlot::integer(1),
            ),
        ],
        r2ssa::SourceFunctionReturn::Register {
            storage: register_storage(0x00),
        },
        [r2ssa::SourceStackSlotSpec::new_parameter_home(
            r2ssa::StackAddressBase::FramePointer,
            frame_pointer,
            -8,
            8,
            0,
            parameter,
        )],
    )
    .and_then(|interface| interface.with_return_address_storage(register_storage(0x30)))
    .and_then(|interface| interface.with_stack_pointer_storage(register_storage(0x28)))
    .and_then(|interface| interface.with_frame_pointer_storage(frame_pointer))
    .expect("exact x86 stack-home interface");
    x86_stack_home_under(blocks, Some(interface), Vec::new())
        .expect("prepared exact stack-home fixture")
}

fn x86_stack_home_param_slots(prepared: &r2ssa::SsaArtifact) -> ParamSlotResolver {
    exact_source_param_slot_resolver(prepared).expect("exact source parameter slots")
}

#[test]
fn prepared_render_facts_certify_params_stack_memory_and_returns_by_semantic_id() {
    let mut block = R2ILBlock::new(0x401000, 4);
    block.push(R2ILOp::IntAdd {
        dst: Varnode::unique(0x100, 8),
        a: Varnode::register(0x20, 8),
        b: Varnode::constant(0xffff_ffff_ffff_fff8, 8),
    });
    block.push(R2ILOp::Store {
        space: SpaceId::Ram,
        addr: Varnode::unique(0x100, 8),
        val: Varnode::register(0x10, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::Load {
        dst: Varnode::register(0x00, 8),
        space: SpaceId::Ram,
        addr: Varnode::unique(0x100, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::IntAdd {
        dst: Varnode::register(0x00, 8),
        a: Varnode::register(0x00, 8),
        b: Varnode::register(0x00, 8),
    });
    block.push(R2ILOp::Return {
        target: Varnode::register(0x30, 8),
    });
    let prepared = x86_stack_home_prepared(&[block]);
    let signature = FunctionSignatureSpec {
        ret_type: Some(CTypeLike::Int {
            bits: 64,
            signedness: crate::Signedness::Unsigned,
        }),
        params: vec![FunctionParamSpec {
            name: Some("buffer".to_string()),
            ty: Some(CTypeLike::Int {
                bits: 64,
                signedness: crate::Signedness::Unsigned,
            }),
        }],
        basis: crate::SignatureBasis::Declared,
    };
    let mut facts = FunctionFacts::new(FunctionTypeFacts {
        merged_signature: Some(signature.clone()),
        signature_certificate: crate::SignatureCertificate::from_signature(
            &signature,
            [crate::SignatureCertificateSource::ExternalContext],
        ),
        ..FunctionTypeFacts::default()
    });
    facts.attach_prepared_decompile_evidence(&prepared);
    facts.populate_certified_parameter_exprs(&prepared, &x86_stack_home_param_slots(&prepared));
    let render = facts.render().expect("certified render facts");

    let rdi = prepared
        .graph()
        .values
        .iter()
        .find(|value| value.var.name().eq_ignore_ascii_case("rdi") && value.var.version == 0)
        .expect("entry rdi value");
    let param_id = r2ssa::SemanticId::parameter(0).expect("parameter ID");
    assert!(
        render.bindings_of(rdi.id).any(|role| *role == param_id),
        "entry parameter binding must use ABI slot identity"
    );
    assert!(render.parameter_values(0).any(|value| value == rdi.id));
    assert_eq!(
        render
            .certified_entities
            .values()
            .filter(|entity| matches!(entity, CertifiedEntity::Parameter { .. }))
            .count(),
        1
    );
    let reloaded = prepared
        .certificates()
        .stack_reloads
        .values()
        .find(|reload| reload.canonical_source == rdi.id)
        .expect("certified parameter-home reload");
    assert!(
        render
            .bindings_of(reloaded.value)
            .any(|role| *role == param_id),
        "parameter identity must cross its certified stack-home reload"
    );
    assert!(
        render
            .certified_effects
            .values()
            .filter_map(CertifiedEffect::memory_fact)
            .find(|fact| fact.access == reloaded.load_access)
            .is_some_and(|fact| !fact.materialize_result),
        "a certified stack-home reload must render through its stable identity even when the raw value has multiple expression uses"
    );
    assert!(
        render
            .bindings
            .values()
            .all(|roles| !roles.contains(&r2ssa::SemanticId::Parameter(1))),
        "unused ABI entry registers beyond signature arity must not become parameters"
    );

    let certified_entities = render.certified_entities.len();
    let memory_effects = render
        .certified_effects
        .values()
        .filter(|effect| {
            matches!(
                effect.kind(),
                CertifiedEffectKind::MemoryRead | CertifiedEffectKind::MemoryWrite
            )
        })
        .count();
    let return_effects = render
        .certified_effects
        .values()
        .filter(|effect| effect.kind() == CertifiedEffectKind::Return)
        .count();
    assert_eq!(certified_entities, 3);
    assert!(
        render
            .certified_entities
            .values()
            .any(|entity| matches!(entity, CertifiedEntity::Parameter { slot: 0, .. }))
    );
    assert!(
        render
            .certified_entities
            .values()
            .any(|entity| matches!(entity, CertifiedEntity::StackSlot { offset: -8, .. }))
    );
    assert_eq!(memory_effects, 2);
    assert!(return_effects >= 1);
    assert!(
        render
            .return_effect_id_for_inst(inst_at(&prepared, 0x401000, 4))
            .is_some()
    );
    assert!(
        render
            .return_for_inst(inst_at(&prepared, 0x401000, 4))
            .is_some()
    );
}

#[test]
fn prepared_render_facts_certify_branch_guarded_phi() {
    let mut entry = R2ILBlock::new(0x401000, 4);
    entry.push(R2ILOp::IntEqual {
        dst: Varnode::unique(0x300, 1),
        a: Varnode::register(0x10, 8),
        b: Varnode::constant(0, 8),
    });
    entry.push(R2ILOp::CBranch {
        target: Varnode::constant(0x401008, 8),
        cond: Varnode::unique(0x300, 1),
    });
    let mut when_false = R2ILBlock::new(0x401004, 4);
    when_false.push(R2ILOp::Copy {
        dst: Varnode::register(0x10, 8),
        src: Varnode::constant(1, 8),
    });
    when_false.push(R2ILOp::Branch {
        target: Varnode::constant(0x40100c, 8),
    });
    let mut when_true = R2ILBlock::new(0x401008, 4);
    when_true.push(R2ILOp::Branch {
        target: Varnode::constant(0x40100c, 8),
    });
    let mut exit = R2ILBlock::new(0x40100c, 4);
    exit.push(R2ILOp::Return {
        target: Varnode::register(0x10, 8),
    });
    let prepared = r2ssa::SsaArtifact::for_decompile(
        &[entry, when_false, when_true, exit],
        Some(&x86_stack_home_arch()),
    )
    .expect("prepared");
    let phi = prepared
        .named_block(0x40100c)
        .and_then(|block| {
            block
                .phis()
                .iter()
                .find(|phi| phi.dst.name() == "rdi")
                .cloned()
        })
        .and_then(|phi| prepared.graph().value_id_for_var(&phi.dst))
        .expect("return phi");
    let render = FunctionRenderFacts::from_prepared(&prepared);
    let guarded = render.guarded_phi_for_value(phi).expect("guarded phi");

    assert_eq!(
        guarded.predicate,
        r2ssa::SemanticId::predicate(r2ssa::PredicateId(0))
    );
    let r2ssa::SemanticId::Expression(true_value) = guarded.when_true.rendered else {
        panic!("guarded phi arm must render an expression identity");
    };
    assert_eq!(
        prepared.value_var(true_value),
        Some(&r2ssa::SSAVar::constant(0, 8)),
        "the true equality edge should substitute the proven constant"
    );
    assert_eq!(guarded.when_false.sources.len(), 1);
    assert_eq!(guarded.when_false.rendered, guarded.when_false.sources[0]);
}

#[test]
fn prepared_render_facts_materialize_load_for_distinct_consumers() {
    let mut block = R2ILBlock::new(0x402000, 4);
    block.push(R2ILOp::Load {
        dst: Varnode::register(0x00, 8),
        space: SpaceId::Ram,
        addr: Varnode::register(0x10, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::Store {
        space: SpaceId::Ram,
        addr: Varnode::register(0x18, 8),
        val: Varnode::register(0x00, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::Store {
        space: SpaceId::Ram,
        addr: Varnode::register(0x18, 8),
        val: Varnode::register(0x00, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::Return {
        target: Varnode::constant(0, 8),
    });
    let prepared = x86_stack_home_prepared(&[block]);
    let render = FunctionRenderFacts::from_prepared(&prepared);
    let read = render
        .memory_accesses()
        .find(|fact| !fact.is_write)
        .expect("certified load");

    assert!(
        read.materialize_result,
        "one certified load consumed by two rendered stores must be evaluated once"
    );
}

#[test]
fn prepared_render_facts_keep_single_consumer_load_inline() {
    let mut block = R2ILBlock::new(0x402000, 4);
    block.push(R2ILOp::Load {
        dst: Varnode::register(0x00, 8),
        space: SpaceId::Ram,
        addr: Varnode::register(0x10, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::Store {
        space: SpaceId::Ram,
        addr: Varnode::register(0x18, 8),
        val: Varnode::register(0x00, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::Return {
        target: Varnode::constant(0, 8),
    });
    let prepared = x86_stack_home_prepared(&[block]);
    let render = FunctionRenderFacts::from_prepared(&prepared);
    let read = render
        .memory_accesses()
        .find(|fact| !fact.is_write)
        .expect("certified load");

    assert!(
        !read.materialize_result,
        "a single rendered consumer should keep the load inline"
    );
}

#[test]
fn function_facts_owns_canonical_control_facts() {
    let branch = BranchPredicateFact {
        id: r2ssa::PredicateId(0),
        block_addr: 0x401000,
        condition: r2ssa::ValueId(31),
        comparison: Some(PredicateComparisonFact {
            kind: r2ssa::CompareKind::Equal,
            lhs: r2ssa::ValueId(32),
            rhs: r2ssa::ValueId(33),
        }),
        evaluated_comparison: None,
        render_comparison: Some(PredicateComparisonFact {
            kind: r2ssa::CompareKind::Equal,
            lhs: r2ssa::ValueId(32),
            rhs: r2ssa::ValueId(33),
        }),
        true_target: 0x401010,
        false_target: 0x401004,
    };
    let switch = SwitchSelectorFact {
        proof_node: r2ssa::ProofNodeId::switch_certificate(0x402000).to_string(),
        block_addr: 0x402000,
        selector: Some(r2ssa::ValueId(41)),
        cases: vec![(0, 0x402010), (1, 0x402020)],
        default: Some(0x402030),
        dispatch: vec![r2ssa::InstId(7)],
    };
    let loop_fact = LoopStructureFact {
        loop_id: r2ssa::LoopId(2),
        proof_node: r2ssa::ProofNodeId::loop_certificate(0x403000, r2ssa::LoopId(2)).to_string(),
        header: 0x403000,
        condition: Some(branch.id),
        condition_value: Some(branch.condition),
        body: vec![0x403000, 0x403010],
        latches: vec![0x403010],
        exits: vec![0x403020],
        for_loop: None,
    };
    let control = FunctionControlFacts {
        branch_predicates: BTreeMap::from([(branch.block_addr, branch.clone())]),
        block_assumptions: BTreeMap::from([(
            branch.true_target,
            vec![ControlBlockAssumptionFact {
                predecessor: branch.block_addr,
                predicate: branch.id,
                truth: true,
            }],
        )]),
        loops: BTreeMap::from([(loop_fact.loop_id, loop_fact)]),
        switches: BTreeMap::from([(switch.block_addr, switch.clone())]),
        control_domains: r2ssa::ControlDomainFacts::default(),
    };

    let facts = FunctionFacts::default().with_control(control);

    assert_eq!(
        facts
            .control()
            .and_then(|control| control.branch_for_block(0x401000)),
        Some(&branch),
        "branch predicate proof must travel through FunctionFacts"
    );
    assert_eq!(
        facts
            .control()
            .map(|control| control.assumptions_for_block(0x401010).count()),
        Some(1),
        "block assumption proof must travel through FunctionFacts"
    );
    assert_eq!(
        facts
            .control()
            .map(|control| control.loops_for_header(0x403000).count()),
        Some(1),
        "loop structure proof must travel through FunctionFacts"
    );
    assert_eq!(
        facts
            .control()
            .and_then(|control| control.switch_for_block(0x402000)),
        Some(&switch),
        "switch selector proof must travel through FunctionFacts"
    );
}

#[test]
fn function_facts_owns_canonical_render_facts() {
    let value = r2ssa::ValueId(51);
    let access = r2ssa::StructuredAccessId {
        inst: r2ssa::InstId(7),
        ordinal: 0,
    };
    let object = r2ssa::ObjectId(3);
    let memory_id = r2ssa::SemanticId::memory_access(access);
    let return_at = r2ssa::InstId(9);
    let return_id = r2ssa::SemanticId::return_value(return_at);
    let render = FunctionRenderFacts {
        renderable_expressions: [value].into_iter().collect(),
        bindings: r2ssa::dense::IdMap::default(),
        guarded_phis: r2ssa::dense::IdMap::default(),
        certified_entities: BTreeMap::from([(
            r2ssa::SemanticId::stack_slot(object),
            CertifiedEntity::StackSlot {
                id: r2ssa::SemanticId::stack_slot(object),
                object,
                base: r2ssa::StackAddressBase::FramePointer,
                offset: -8,
                size: None,
                array_layout: r2ssa::StackArrayLayoutDisposition::NotIndexed,
                source_slot: None,
                role: None.map(|slot: r2ssa::SourceStackSlotSpec| slot.role()),
                reload_values: BTreeSet::new(),
                stored_values: BTreeSet::new(),
                callee_allocation: None,
                ty: None,
            },
        )]),
        certified_effects: BTreeMap::from([
            (
                memory_id,
                CertifiedEffect::Memory {
                    id: memory_id,
                    fact: MemoryAccessRenderFact {
                        access,
                        space: r2il::SpaceId::Ram,
                        object,
                        address: r2ssa::ValueId(52),
                        value: Some(value),
                        is_write: true,
                        width: 8,
                        object_offset: None,
                        materialize_result: false,
                    },
                },
            ),
            (
                return_id,
                CertifiedEffect::Return {
                    id: return_id,
                    at: return_at,
                    fact: ReturnValueRenderFact {
                        at: return_at,
                        value,
                        width: 8,
                    },
                },
            ),
        ]),
        return_effects_by_inst: r2ssa::dense::IdMap::from_iter([(return_at, return_id)]),
        memory_effects_by_inst: by_direction([((r2ssa::InstId(7), true), vec![memory_id])]),
        string_literals_by_value: r2ssa::dense::IdMap::from_iter([(
            value,
            StringLiteralRenderFact {
                value,
                address: 0x402000,
                text: "value".to_string(),
                source: StringLiteralRenderSource::TypedFunctionFacts,
            },
        )]),
        array_accesses_by_inst: by_direction([(
            (r2ssa::InstId(7), true),
            vec![ArrayAccessRenderFact {
                access,
                object,
                is_write: true,
                field_offset: 0,
                element_stride: 8,
                access_width: 8,
                base: None,
                index: None,
            }],
        )]),
    };

    let facts = FunctionFacts::default().with_render(render);

    assert!(
        facts
            .render()
            .is_some_and(|render| render.expression_is_renderable(value)),
        "expression renderability proof must travel through FunctionFacts"
    );
    assert_eq!(
        facts
            .render()
            .and_then(|render| render.string_literal_for_value(value))
            .map(|literal| (literal.address, literal.text.as_str())),
        Some((0x402000, "value")),
        "string literal render proof must travel through FunctionFacts"
    );
    assert!(
        facts.render().is_some_and(|render| render
            .array_access_for_inst(r2ssa::InstId(7), true, 0, 8, Some(8))
            .is_some()),
        "array access render proof must travel through FunctionFacts"
    );
    assert_eq!(
        facts
            .render()
            .and_then(|render| {
                render.memory_access_for_inst(r2ssa::InstId(7), true, r2il::SpaceId::Ram)
            })
            .map(|memory| (memory.access, memory.space, memory.value, memory.width)),
        Some((access, r2il::SpaceId::Ram, Some(value), 8)),
        "memory access proof must travel through FunctionFacts"
    );
    assert_eq!(
        facts
            .render()
            .and_then(|render| render.return_for_inst(return_at))
            .map(|ret| (ret.value, ret.width)),
        Some((value, 8)),
        "return value proof must travel through FunctionFacts"
    );
    assert!(
        facts
            .render()
            .is_some_and(|render| render.has_stack_slot_offset(-8)),
        "stack-slot offset proof must travel through FunctionFacts"
    );
}

#[test]
fn function_render_facts_require_exact_array_access_identity() {
    let access = r2ssa::StructuredAccessId {
        inst: r2ssa::InstId(7),
        ordinal: 0,
    };
    let other_access = r2ssa::StructuredAccessId {
        inst: r2ssa::InstId(8),
        ordinal: 0,
    };
    let object = r2ssa::ObjectId(3);
    let value = r2ssa::ValueId(51);
    let memory_id = r2ssa::SemanticId::memory_access(access);
    let render = FunctionRenderFacts {
        certified_effects: BTreeMap::from([(
            memory_id,
            CertifiedEffect::Memory {
                id: memory_id,
                fact: MemoryAccessRenderFact {
                    access,
                    space: r2il::SpaceId::Ram,
                    object,
                    address: r2ssa::ValueId(52),
                    value: Some(value),
                    is_write: false,
                    width: 4,
                    object_offset: None,
                    materialize_result: false,
                },
            },
        )]),
        memory_effects_by_inst: by_direction([((r2ssa::InstId(7), false), vec![memory_id])]),
        array_accesses_by_inst: by_direction([(
            (r2ssa::InstId(7), false),
            vec![ArrayAccessRenderFact {
                access,
                object,
                is_write: false,
                field_offset: 0,
                element_stride: 4,
                access_width: 4,
                base: None,
                index: None,
            }],
        )]),
        ..FunctionRenderFacts::default()
    };

    assert!(
        render
            .array_access_for_inst(r2ssa::InstId(7), false, 0, 4, Some(4))
            .is_some(),
        "exact op/access/object/direction/width/stride identity should authorize array rendering"
    );
    assert!(
        render
            .array_access_for_inst(r2ssa::InstId(8), false, 0, 4, Some(4))
            .is_none(),
        "wrong op site must not authorize array rendering"
    );
    assert!(
        render
            .array_access_for_inst(r2ssa::InstId(7), true, 0, 4, Some(4))
            .is_none(),
        "wrong direction must not authorize array rendering"
    );
    assert!(
        render
            .array_access_for_inst(r2ssa::InstId(7), false, 4, 4, Some(4))
            .is_none(),
        "wrong field offset must not authorize array rendering"
    );
    assert!(
        render
            .array_access_for_inst(r2ssa::InstId(7), false, 0, 8, Some(4))
            .is_none(),
        "wrong stride must not authorize array rendering"
    );
    assert!(
        render
            .array_access_for_inst(r2ssa::InstId(7), false, 0, 4, Some(8))
            .is_none(),
        "wrong access width must not authorize array rendering"
    );

    let mut wrong_object = render.clone();
    wrong_object
        .array_accesses_by_inst
        .get_mut(r2ssa::InstId(7))
        .expect("array fact")
        .get_mut(false)
        .first_mut()
        .expect("array fact")
        .object = r2ssa::ObjectId(9);
    assert!(
        wrong_object
            .array_access_for_inst(r2ssa::InstId(7), false, 0, 4, Some(4))
            .is_none(),
        "wrong object identity must not authorize array rendering"
    );

    let mut wrong_access = render;
    wrong_access
        .array_accesses_by_inst
        .get_mut(r2ssa::InstId(7))
        .expect("array fact")
        .get_mut(false)
        .first_mut()
        .expect("array fact")
        .access = other_access;
    assert!(
        wrong_access
            .array_access_for_inst(r2ssa::InstId(7), false, 0, 4, Some(4))
            .is_none(),
        "wrong memory-access identity must not authorize array rendering"
    );
}

#[test]
fn memory_access_lookup_requires_exact_address_space() {
    let ram_access = r2ssa::StructuredAccessId {
        inst: r2ssa::InstId(7),
        ordinal: 0,
    };
    let custom_access = r2ssa::StructuredAccessId {
        inst: r2ssa::InstId(7),
        ordinal: 1,
    };
    let effect = |access, space| {
        let id = r2ssa::SemanticId::memory_access(access);
        (
            id,
            CertifiedEffect::Memory {
                id,
                fact: MemoryAccessRenderFact {
                    access,
                    space,
                    object: r2ssa::ObjectId(3),
                    address: r2ssa::ValueId(52),
                    value: Some(r2ssa::ValueId(51)),
                    is_write: false,
                    width: 4,
                    object_offset: None,
                    materialize_result: false,
                },
            },
        )
    };
    let ram_id = r2ssa::SemanticId::memory_access(ram_access);
    let custom_id = r2ssa::SemanticId::memory_access(custom_access);
    let render = FunctionRenderFacts {
        certified_effects: BTreeMap::from([
            effect(ram_access, r2il::SpaceId::Ram),
            effect(custom_access, r2il::SpaceId::Custom(7)),
        ]),
        memory_effects_by_inst: by_direction([(
            (r2ssa::InstId(7), false),
            vec![ram_id, custom_id],
        )]),
        ..FunctionRenderFacts::default()
    };

    assert_eq!(
        render
            .memory_access_for_inst(r2ssa::InstId(7), false, r2il::SpaceId::Ram)
            .map(|fact| fact.access),
        Some(ram_access)
    );
    assert_eq!(
        render
            .memory_access_for_inst(r2ssa::InstId(7), false, r2il::SpaceId::Custom(7))
            .map(|fact| fact.access),
        Some(custom_access)
    );
    assert!(
        render
            .memory_access_for_inst(r2ssa::InstId(7), false, r2il::SpaceId::Custom(8))
            .is_none()
    );
}

#[test]
fn decompile_type_override_requires_render_authorized_signature() {
    let base_signature = crate::FunctionSignatureSpec {
        ret_type: Some(crate::CTypeLike::Void),
        params: Vec::new(),
        basis: crate::SignatureBasis::Inferred,
    };
    let override_signature = crate::FunctionSignatureSpec {
        ret_type: Some(crate::CTypeLike::Int {
            bits: 64,
            signedness: crate::Signedness::Unsigned,
        }),
        params: vec![crate::FunctionParamSpec {
            name: Some("buf".to_string()),
            ty: Some(crate::CTypeLike::Pointer(Box::new(crate::CTypeLike::Int {
                bits: 8,
                signedness: crate::Signedness::Unsigned,
            }))),
        }],
        basis: crate::SignatureBasis::Declared,
    };
    let mut facts = FunctionFacts::new(FunctionTypeFacts {
        merged_signature: Some(base_signature.clone()),
        signature_certificate: crate::SignatureCertificate::from_signature(
            &base_signature,
            [crate::SignatureCertificateSource::ExternalContext],
        ),
        ..FunctionTypeFacts::default()
    });

    assert!(!facts.apply_decompile_type_override(FunctionTypeFacts {
        merged_signature: Some(override_signature.clone()),
        signature_certificate: None,
        ..FunctionTypeFacts::default()
    }));
    assert_eq!(
        facts.types.render_authorized_signature(),
        Some(&base_signature)
    );

    assert!(facts.apply_decompile_type_override(FunctionTypeFacts {
        merged_signature: Some(override_signature.clone()),
        signature_certificate: crate::SignatureCertificate::from_signature(
            &override_signature,
            [crate::SignatureCertificateSource::ExternalContext],
        ),
        ..FunctionTypeFacts::default()
    }));
    assert_eq!(
        facts.types.render_authorized_signature(),
        Some(&override_signature)
    );
}

fn summary_with_effects(id: r2ssa::InterprocFunctionId) -> r2ssa::FunctionSemanticSummary {
    let mut summary = r2ssa::FunctionSemanticSummary::unknown(id, Some("sym.effect".into()));
    summary.arg_effects.insert(
        0,
        r2ssa::SummaryArgEffect {
            escape: true,
            ..r2ssa::SummaryArgEffect::default()
        },
    );
    summary.arg_effects.insert(
        1,
        r2ssa::SummaryArgEffect {
            write: true,
            ..r2ssa::SummaryArgEffect::default()
        },
    );
    summary.memory_effects.push(r2ssa::SummaryMemoryEffect {
        kind: r2ssa::SummaryMemoryEffectKind::Write,
        location: r2ssa::SummaryMemoryLocation {
            region: r2ssa::SummaryMemoryRegion::Arg { index: 2 },
            range: None,
        },
    });
    summary.memory_effects.push(r2ssa::SummaryMemoryEffect {
        kind: r2ssa::SummaryMemoryEffectKind::Escape,
        location: r2ssa::SummaryMemoryLocation {
            region: r2ssa::SummaryMemoryRegion::Arg { index: 5 },
            range: None,
        },
    });
    summary.transfer_effects.push(r2ssa::SummaryTransferEffect {
        dst: r2ssa::SummaryMemoryLocation {
            region: r2ssa::SummaryMemoryRegion::Arg { index: 3 },
            range: None,
        },
        src: r2ssa::SummaryMemoryLocation {
            region: r2ssa::SummaryMemoryRegion::Arg { index: 4 },
            range: None,
        },
        len: r2ssa::SummaryTransferLength::Unknown,
    });
    summary
}

#[test]
fn summary_rollup_out_params_require_evidence() {
    let root = r2ssa::InterprocFunctionId(0x401000);
    let helper = r2ssa::InterprocFunctionId(0x402000);
    let set = r2ssa::InterprocSummarySet {
        schema_version: r2ssa::interproc::INTERPROC_SUMMARY_SCHEMA_VERSION,
        root: Some(root),
        summaries: BTreeMap::from([
            (root, summary_with_effects(root)),
            (helper, summary_with_effects(helper)),
        ]),
        diagnostics: Default::default(),
    };

    let view = InterprocSummaryView::new(Some(set)).expect("current interproc report schema");

    assert_eq!(view.out_param_indices(), vec![1, 2, 3]);
    assert_eq!(
        view.rollup
            .as_ref()
            .expect("rollup")
            .out_param_facts
            .iter()
            .map(|fact| (&fact.evidence, &fact.source))
            .collect::<Vec<_>>(),
        vec![
            (
                &OutParamCertificateEvidence::InterprocArgWrite,
                &OutParamCertificateSource::InterprocSummaryEffect {
                    function_id: root.0,
                    evidence: OutParamCertificateEvidence::InterprocArgWrite,
                    param_index: 1,
                    effect_index: 1,
                },
            ),
            (
                &OutParamCertificateEvidence::InterprocMemoryWrite,
                &OutParamCertificateSource::InterprocSummaryEffect {
                    function_id: root.0,
                    evidence: OutParamCertificateEvidence::InterprocMemoryWrite,
                    param_index: 2,
                    effect_index: 0,
                },
            ),
            (
                &OutParamCertificateEvidence::InterprocTransferDst,
                &OutParamCertificateSource::InterprocSummaryEffect {
                    function_id: root.0,
                    evidence: OutParamCertificateEvidence::InterprocTransferDst,
                    param_index: 3,
                    effect_index: 0,
                },
            ),
        ]
    );
    assert_eq!(view.pointer_param_indices(), &[0, 1, 2, 3, 4, 5]);
    let helper_view = view
        .helper_view_for_name("sym.effect")
        .expect("helper view");
    assert_eq!(
        out_param_indices_from_facts(&helper_view.out_param_facts),
        vec![1, 2, 3]
    );
    assert_eq!(helper_view.pointer_param_indices, vec![0, 1, 2, 3, 4, 5]);
}

#[test]
fn interproc_summary_view_rejects_stale_or_mislabeled_reports() {
    let id = r2ssa::InterprocFunctionId(0x401000);
    let stale = r2ssa::InterprocSummarySet {
        schema_version: 1,
        ..r2ssa::InterprocSummarySet::default()
    };
    assert_eq!(
        InterprocSummaryView::new(Some(stale)),
        Err(r2ssa::interproc::InterprocSummarySchemaError::ReportSchemaVersion { found: 1 })
    );

    let summary_id = r2ssa::InterprocFunctionId(0x402000);
    let mut mislabeled = r2ssa::InterprocSummarySet::default();
    mislabeled.summaries.insert(
        id,
        r2ssa::FunctionSemanticSummary::unknown(summary_id, None),
    );
    assert_eq!(
        InterprocSummaryView::new(Some(mislabeled)),
        Err(
            r2ssa::interproc::InterprocSummarySchemaError::FunctionIdentityMismatch {
                key: id,
                summary_id,
            }
        )
    );
}

/// `rax = zext(t)` returned through an interface that states the carrier and no type for it.
fn untyped_return_source() -> r2ssa::SsaArtifact {
    let mut arch = ArchSpec::new("x86-64");
    arch.add_register(r2il::RegisterDef::new("RAX", 0, 8));
    arch.add_register(r2il::RegisterDef::new("RIP", 8, 8));
    arch.add_register(r2il::RegisterDef::new("RSP", 16, 8));
    let register = |offset| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    let interface = r2ssa::SourceFunctionInterface::new_exact(
        b"untyped-return".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [],
        r2ssa::SourceFunctionReturn::Register {
            storage: register(0),
        },
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(register(8)))
    .and_then(|interface| interface.with_stack_pointer_storage(register(16)))
    .expect("carrier-only interface");
    let mut block = R2ILBlock::new(0x1000, 4);
    block.push(R2ILOp::IntZExt {
        dst: Varnode::register(0, 8),
        src: Varnode::unique(0x20, 4),
    });
    block.push(R2ILOp::Return {
        target: Varnode::register(8, 8),
    });
    r2ssa::SsaArtifact::for_decompile_with_interface(
        &[block],
        Some(&r2ssa::Arch::from(arch.clone())),
        interface,
    )
    .expect("prepared untyped return")
}

/// A declared graph decides the exact type; a body's recovered graph only writes its carrier (D201).
#[test]
fn a_recovered_graph_is_a_written_carrier_and_a_read_one_the_exact_type() {
    let int32 = CTypeLike::Int {
        bits: 32,
        signedness: crate::Signedness::Signed,
    };
    let decide = |source: &r2ssa::SsaArtifact| {
        ReturnTypeFact::decide(source, &BTreeMap::new(), &crate::EvidenceTypes::default())
    };
    assert_eq!(
        decide(&signed_i32_return_source(true, true)),
        ReturnTypeFact::Decided {
            ty: crate::PrintedType::declared(
                int32,
                crate::Declaration::of_test(r2source::Basis::Declared),
            ),
            by: ReturnTypeEvidence::ExactSource,
        }
    );
    assert_eq!(
        decide(&signed_i32_return_source(true, false)),
        ReturnTypeFact::Unproven {
            carrier: Some(CTypeLike::uint(32)),
            cause: Some(crate::UnprovenCause::Written),
            spelled: true,
        }
    );
}

#[test]
fn no_value_is_void_only_where_the_boundary_proves_it() {
    let arch = {
        let mut arch = ArchSpec::new("x86-64");
        arch.add_register(r2il::RegisterDef::new("RIP", 8, 8));
        arch
    };
    let mut block = R2ILBlock::new(0x1000, 4);
    block.push(R2ILOp::Return {
        target: Varnode::register(8, 8),
    });
    let unstated = r2ssa::SsaArtifact::for_patterns(&[block], Some(&r2ssa::Arch::from(arch)))
        .expect("prepared");
    assert_eq!(
        ReturnTypeFact::decide(
            &unstated,
            &BTreeMap::new(),
            &crate::EvidenceTypes::default()
        ),
        ReturnTypeFact::Unproven {
            carrier: None,
            cause: None,
            spelled: false,
        }
    );
}

#[test]
fn a_locally_inferred_signature_does_not_decide_the_return() {
    // Local inference once spelled every untyped return as a scalar and let the signature win.
    let source = untyped_return_source();
    let signature = FunctionSignatureSpec {
        ret_type: Some(CTypeLike::uint(32)),
        params: vec![FunctionParamSpec {
            name: None,
            ty: Some(CTypeLike::uint(64)),
        }],
        basis: crate::SignatureBasis::Inferred,
    };
    let mut facts = FunctionFacts::new(FunctionTypeFacts {
        merged_signature: Some(signature.clone()),
        signature_certificate: crate::SignatureCertificate::from_signature(
            &signature,
            [crate::SignatureCertificateSource::LocalInference],
        ),
        ..FunctionTypeFacts::default()
    });
    let returns = ReturnTypeFact::decide(
        &source,
        &facts.callsite_signatures(),
        &crate::EvidenceTypes::default(),
    );
    facts.apply_return_type_fact(returns);
    // The body writes the carrier and nothing states its type: unproven, never the local signature's.
    assert_eq!(
        facts.return_type(),
        Some(&ReturnTypeFact::Unproven {
            carrier: Some(CTypeLike::uint(64)),
            cause: Some(crate::UnprovenCause::Written),
            spelled: true,
        })
    );
    let merged = facts
        .type_facts()
        .merged_signature
        .as_ref()
        .expect("signature");
    // A caller's declaration reads the written carrier, the typedef's target, not the local `u32`.
    assert_eq!(
        merged.ret_type,
        Some(CTypeLike::uint(64)),
        "the signature states the carrier"
    );
}

/// One `struct pair { char c; int32_t i; }` stated at `i_at` bits, `size` bits and `align` bits.
fn pair_graph(i_at: u64, size: u64, align: u64) -> Option<r2ssa::SourceTypeGraph> {
    let pair = r2ssa::SourceTypeKind::Struct { aggregate_id: 0 };
    r2ssa::SourceTypeGraph::new(
        [
            r2ssa::SourceType::new(0, pair, size, align),
            r2ssa::SourceType::new(1, r2ssa::SourceTypeKind::Char { signed: Some(true) }, 8, 8),
            r2ssa::SourceType::new(2, r2ssa::SourceTypeKind::SignedInteger, 32, 32),
        ],
        [r2ssa::SourceAggregateLayout::new(
            0,
            0,
            size,
            align,
            r2source::AggregateName::tag("pair"),
            [
                r2ssa::SourceAggregateMember::new(0, 1, 0, 8, "c"),
                r2ssa::SourceAggregateMember::new(1, 2, i_at, 32, "i"),
            ],
        )],
    )
    .ok()
}

/// C pads `int32_t i` to offset 4 and the whole to 8: that stated layout is the natural one.
#[test]
fn a_naturally_padded_aggregate_is_defined() {
    let graph = pair_graph(32, 64, 32).expect("a padded pair");
    let definitions = AggregateDefinitions::of(&graph, 64);
    let definition = definitions
        .get(&r2source::AggregateName::tag("pair"))
        .expect("the natural layout");
    assert!(!definition.is_union);
    assert_eq!(definition.members.len(), 2);
    let (ty, name) = &definition.members[1];
    assert_eq!((ty.ty(), name.as_str()), (&CTypeLike::int(32), "i"));
    assert!(ty.declaration().is_some());
}

/// A packed pair (`i` at byte 1, 5 bytes) is not what C lays those members out as: refused.
#[test]
fn a_packed_aggregate_is_refused() {
    let graph = pair_graph(8, 40, 8).expect("a packed pair");
    assert_eq!(
        AggregateDefinitions::of(&graph, 64).get(&r2source::AggregateName::tag("pair")),
        None
    );
    let tail = pair_graph(32, 128, 64).expect("a pair padded past its alignment");
    assert_eq!(
        AggregateDefinitions::of(&tail, 64).get(&r2source::AggregateName::tag("pair")),
        None
    );
}

/// Facts by instruction and direction, as the render facts hold them.
fn by_direction<T>(
    entries: impl IntoIterator<Item = ((r2ssa::InstId, bool), Vec<T>)>,
) -> r2ssa::dense::IdMap<r2ssa::InstId, r2ssa::ByDirection<Vec<T>>> {
    let mut map = r2ssa::dense::IdMap::default();
    for ((inst, is_write), facts) in entries {
        *(map.get_or_insert_with(inst, r2ssa::ByDirection::default)).get_mut(is_write) = facts;
    }
    map
}

/// A return the interface's graph states rests on what the graph is read from: a library's
/// prototype is `Declared`, not the program's own debug information.
#[test]
fn an_exact_source_return_rests_on_the_interface_s_basis() {
    let source = exact_signed_i32_return_source(true);
    let fact = ReturnTypeFact::decide(&source, &BTreeMap::new(), &crate::EvidenceTypes::default());
    assert!(
        matches!(
            fact,
            ReturnTypeFact::Decided {
                by: ReturnTypeEvidence::ExactSource,
                ..
            }
        ),
        "{fact:?}"
    );
    assert_eq!(fact.basis(&source), Some(r2source::Basis::Declared));
}

/// A float result is the float register's low lane; an upper lane (`XMM0_Qb`) is none.
#[test]
fn a_float_result_is_the_low_lane_of_the_float_register() {
    let register = |offset, size| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size,
    };
    let xmm0 = Some(register(0x1200, 16));
    assert!(super::float_lane(xmm0, register(0x1200, 8)));
    assert!(super::float_lane(xmm0, register(0x1200, 4)));
    assert!(!super::float_lane(xmm0, register(0x1208, 8)));
    assert!(!super::float_lane(xmm0, register(0x1200, 2)));
    assert!(!super::float_lane(None, register(0x1200, 8)));
}

/// x86-64 `f(a, b)` at 0x402000, each a `uint32_t` in the low half of rdi and rsi, whose body
/// reads only `a`; its result in rax unstated where `unstated` (as a mangled name's), else void.
fn low_half_parameters_reading_the_first(unstated: bool) -> Arc<r2ssa::SsaArtifact> {
    let register = |offset| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    let low_half = Some(r2ssa::SourceLogicalValue::new(
        0,
        r2ssa::SourceCarrierProjection::new(r2ssa::SourceCarrierKind::LowBits, 0, 32),
    ));
    let types = r2ssa::SourceTypeGraph::new(
        [r2ssa::SourceType::new(
            0,
            r2ssa::SourceTypeKind::UnsignedInteger,
            32,
            32,
        )],
        [],
    )
    .expect("the parameters' type graph");
    let interface = r2ssa::SourceFunctionInterface::new_exact_with_logical_types(
        b"low-half-parameters".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [0x10, 0x18].into_iter().zip(0..).map(|(offset, index)| {
            r2ssa::SourceAbiParameterSpec::new(
                index,
                register(offset),
                r2source::SourceSlot::integer(index),
            )
        }),
        match unstated {
            true => r2ssa::SourceFunctionReturn::Unproven,
            false => r2ssa::SourceFunctionReturn::Void,
        },
        [],
        [low_half, low_half],
        None,
        Some(types),
    )
    .and_then(|interface| interface.with_return_address_storage(register(0x30)))
    .and_then(|interface| interface.with_stack_pointer_storage(register(0x28)))
    .expect("an exact interface");
    let seed = r2source::ResultPlace {
        slot: register(0x00),
        bits: 64,
        above: r2source::SourceAbove::Undefined,
    };
    let unstated = (unstated.then_some(r2source::SourceResultCause::Unstated))
        .and_then(|cause| r2source::SourceUnprovenResult::of([cause], Some(seed)));
    let interface = match unstated {
        Some(unstated) => interface.with_unproven_result(unstated),
        None => interface,
    };
    let mut block = R2ILBlock::new(0x402000, 4);
    block.stamp_instruction(0, 0x402000);
    block.push(R2ILOp::Copy {
        dst: Varnode::register(0x00, 8),
        src: Varnode::register(0x10, 8),
    });
    block.push(R2ILOp::Return {
        target: Varnode::register(0x30, 8),
    });
    Arc::new(x86_stack_home_under(&[block], Some(interface), Vec::new()).expect("prepared"))
}

/// A callee's signature for its callers spells every parameter at its interface's carrier, the
/// one its body never reads too, where the caller would otherwise restate it (D801).
#[test]
fn a_callee_signature_spells_an_unread_parameter_at_its_interface_carrier() {
    let source = low_half_parameters_reading_the_first(false);
    let request = crate::TypeAnalysisRequest::new(
        Arc::clone(&source),
        crate::ParsedExternalContext::default(),
    )
    .expect("a request");
    let analysis = crate::build_source_owned_type_analysis(request).expect("an analysis");
    let word = crate::unproven_parameter(32);
    let expected = crate::FunctionType {
        return_type: CTypeLike::Void,
        params: vec![word.clone(), word],
        result_basis: r2source::Basis::Certified,
        bases: vec![r2source::Basis::CarrierWidth; 2],
        variadic: false,
    };
    assert_eq!(
        analysis.source_owned_callee_signature(),
        SourceOwnedCalleeSignature::new(&source, expected, None)
    );
    // An unproven result with no carriers states its carrier at every call, not a header's type.
    let source = low_half_parameters_reading_the_first(true);
    let request = crate::TypeAnalysisRequest::new(
        Arc::clone(&source),
        crate::ParsedExternalContext::default(),
    )
    .expect("a request");
    let analysis = crate::build_source_owned_type_analysis(request).expect("an analysis");
    let signature = analysis
        .source_owned_callee_signature()
        .expect("a signature");
    assert_eq!(signature.signature.return_type, CTypeLike::Unknown);
}

/// The result each of `f`'s calls to `low_half_parameters_reading_the_first(true)` declares, one
/// per `sites` entry at 0x401000 + 5i reading that result (none: no site interface).
fn declared_results_of_an_unstated_callee(
    sites: &[Option<r2ssa::SourceCallResult>],
    signed: bool,
) -> Vec<Option<CTypeLike>> {
    (declarations_of_an_unstated_callee(sites, signed).into_iter())
        .map(|declared| declared.map(|declared| declared.return_type))
        .collect()
}

/// The prototype each call `declared_results_of_an_unstated_callee` makes declares.
fn declarations_of_an_unstated_callee(
    sites: &[Option<r2ssa::SourceCallResult>],
    signed: bool,
) -> Vec<Option<crate::FunctionType>> {
    let (prepared, facts) = calls_to_an_unstated_callee(sites, UnstatedCallee::signed(signed));
    (0..sites.len())
        .map(|call| {
            let callsite = inst_at(&prepared, 0x401000 + 5 * call as u64, 0);
            let declared = (facts.callsites()).and_then(|facts| facts.declaration(callsite));
            declared.map(|declared| declared.signature.clone())
        })
        .collect()
}

/// How `calls_to_an_unstated_callee` states its callee.
#[derive(Clone, Copy)]
struct UnstatedCallee {
    /// The callee's signature is known.
    signed: bool,
    /// Each site interface carries the signed callee's interface.
    exact: bool,
    /// The signature is variadic.
    variadic: bool,
}

impl UnstatedCallee {
    const fn signed(signed: bool) -> Self {
        Self {
            signed,
            exact: signed,
            variadic: false,
        }
    }
}

/// `f`'s calls of `declared_results_of_an_unstated_callee` and its facts.
fn calls_to_an_unstated_callee(
    sites: &[Option<r2ssa::SourceCallResult>],
    callee: UnstatedCallee,
) -> (r2ssa::SsaArtifact, FunctionFacts) {
    let UnstatedCallee {
        signed, variadic, ..
    } = callee;
    let signature = unstated_callee_signature(variadic);
    let at = |call: usize| 0x401000 + 5 * call as u64;
    let blocks = (0..sites.len())
        .map(|call| {
            let mut block = R2ILBlock::new(at(call), 5);
            block.stamp_instruction(0, at(call));
            block.push(R2ILOp::Call {
                target: Varnode::constant(0x402000, 8),
            });
            block
        })
        .collect::<Vec<_>>();
    let prepared = match sites.iter().all(Option::is_none) {
        true => x86_stack_home_prepared(&blocks),
        false => prepared_at_site_interfaces(&blocks, sites, &signature.interface, callee),
    };
    let mut facts = FunctionFacts::default();
    facts.attach_prepared_decompile_evidence(&prepared);
    FunctionFacts::apply_callsite_callee_signatures(
        &prepared,
        &mut facts.callsites,
        &BTreeMap::from_iter(signed.then_some((0x402000, signature))),
        &CalleeResolutionFacts::default(),
    );
    (prepared, facts)
}

/// The signature `calls_to_an_unstated_callee` states its signed callee by: its body's carriers.
fn unstated_callee_signature(variadic: bool) -> SourceOwnedCalleeSignature {
    let callee_body = low_half_parameters_reading_the_first(true);
    let unknown = crate::FunctionType {
        return_type: CTypeLike::Unknown,
        params: vec![crate::unproven_parameter(32), crate::unproven_parameter(32)],
        result_basis: r2source::Basis::CarrierWidth,
        bases: vec![r2source::Basis::CarrierWidth; 2],
        variadic,
    };
    SourceOwnedCalleeSignature::new(&callee_body, unknown, Some(32))
        .expect("the callee's signature")
}

/// `blocks` under a caller whose calls mint site interfaces reading `sites`' results.
fn prepared_at_site_interfaces(
    blocks: &[R2ILBlock],
    sites: &[Option<r2ssa::SourceCallResult>],
    interface: &r2ssa::SourceFunctionInterface,
    callee: UnstatedCallee,
) -> r2ssa::SsaArtifact {
    let UnstatedCallee { signed, exact, .. } = callee;
    let register = |offset| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    let at = |call: usize| 0x401000 + 5 * call as u64;
    let revision = b"caller".to_vec();
    let caller = r2ssa::SourceFunctionInterface::new_exact(
        revision.clone(),
        r2source::ConventionId::SysVAmd64,
        [],
        r2ssa::SourceFunctionReturn::Void,
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(register(0x30)))
    .and_then(|interface| interface.with_stack_pointer_storage(register(0x28)))
    .expect("the caller's interface");
    let target = r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Constant,
        offset: 0x402000,
        size: 8,
    };
    let calls = (sites.iter().enumerate())
        .filter_map(|(call, site)| Some((call, (*site)?)))
        .map(|(call, result)| {
            // The fixture states no convention, so an unsigned callee's register has no class.
            let passed = if signed { &[0x10, 0x18][..] } else { &[][..] };
            let arguments = passed.iter().copied().zip(0..);
            r2ssa::SourceCallSiteInterface::new(
                revision.clone(),
                r2ssa::SourceCallSiteIdentity::new(at(call), target),
                true,
                r2source::ConventionId::SysVAmd64,
                arguments
                    .map(|(at, index)| r2ssa::SourceCallArgumentSpec::new(index, register(at))),
                false,
                result,
            )
            .and_then(|call| match exact {
                true => call.with_exact_callee_interface(interface.clone()),
                false => Ok(call),
            })
            .expect("the call's interface")
        })
        .collect();
    x86_stack_home_under(blocks, Some(caller), calls).expect("prepared")
}

/// The result `f`'s one call declares (`declared_results_of_an_unstated_callee`).
fn declared_result_of_an_unstated_callee(
    site: Option<r2ssa::SourceCallResult>,
    signed: bool,
) -> Option<CTypeLike> {
    declared_results_of_an_unstated_callee(&[site], signed).remove(0)
}

/// Every call declares an unstated callee's result as its header's carrier word, whether it
/// mints no site interface or reads a wider carrier: one declaration per callee (D350, D201).
#[test]
fn every_call_declares_an_unstated_result_as_its_header_does() {
    let word = crate::unproven_parameter;
    assert_eq!(
        declared_result_of_an_unstated_callee(None, true),
        Some(word(32))
    );
    let carrier = r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset: 0,
        size: 8,
    };
    let unstated = r2ssa::SourceCallResult::Unstated { carrier };
    assert_eq!(
        declared_result_of_an_unstated_callee(Some(unstated), true),
        Some(word(32))
    );
    // No signature: the call's own carrier, as the typedef that claims no type (D307).
    assert_eq!(
        declared_result_of_an_unstated_callee(Some(unstated), false),
        Some(crate::unproven_result(64))
    );
}

/// A call whose site states its callee's unproven place, and no signature, declares that place
/// where it reads the place's register. A read of another register states no width of it (D1007).
#[test]
fn an_unsigned_call_declares_the_place_its_callee_fills_in_the_register_it_reads() {
    let (rax, xmm0) = (register_storage(0x00, 8), register_storage(0x1200, 8));
    let place = r2source::ResultPlace {
        slot: rax,
        bits: 32,
        above: r2source::SourceAbove::Undefined,
    };
    let unproven =
        r2source::SourceUnprovenResult::of([r2source::SourceResultCause::Unstated], Some(place))
            .expect("an unproven result");
    let callee = r2ssa::SourceFunctionInterface::new_exact(
        b"callee".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [],
        r2ssa::SourceFunctionReturn::Unproven,
        [],
    )
    .expect("the callee's interface")
    .with_result_carriers(r2source::SourceResultCarriers {
        integer: rax,
        float: Some(xmm0),
        second: None,
        integer_undefined: false,
        float_unwritten: false,
        float_second: None,
    })
    .with_unproven_result(unproven);
    let mut block = R2ILBlock::new(0x401000, 5);
    block.stamp_instruction(0, 0x401000);
    block.push(R2ILOp::Call {
        target: Varnode::constant(0x402000, 8),
    });
    let declared = |storage| {
        let width = r2source::SourceResultWidth::whole(storage);
        let prepared = prepared_at_site_interfaces(
            std::slice::from_ref(&block),
            &[Some(r2ssa::SourceCallResult::Register { storage, width })],
            &callee,
            UnstatedCallee {
                exact: true,
                ..UnstatedCallee::signed(false)
            },
        );
        let mut facts = FunctionFacts::default();
        facts.attach_prepared_decompile_evidence(&prepared);
        FunctionFacts::apply_callsite_callee_signatures(
            &prepared,
            &mut facts.callsites,
            &BTreeMap::new(),
            &CalleeResolutionFacts::default(),
        );
        let callsite = inst_at(&prepared, 0x401000, 0);
        let declared = (facts.callsites()).and_then(|facts| facts.declaration(callsite));
        declared.map(|declared| {
            (
                declared.signature.return_type.clone(),
                declared.unproven_bits,
            )
        })
    };
    assert_eq!(declared(rax), Some((crate::unproven_result(32), Some(32))));
    // The fixture's convention names no float result, so that read alone declares nothing.
    assert_eq!(declared(xmm0), None);
}

/// One declaration per callee (D350): two calls to an unsigned callee reading different carriers
/// leave it none at either, in either order; calls that agree declare it once.
#[test]
fn calls_stating_two_declarations_of_one_callee_leave_it_none() {
    let rax = r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset: 0,
        size: 8,
    };
    let eax = r2ssa::CanonicalStorageId { size: 4, ..rax };
    let wide = r2ssa::SourceCallResult::Unstated { carrier: rax };
    let narrow = r2ssa::SourceCallResult::Unstated { carrier: eax };
    for sites in [[Some(wide), Some(narrow)], [Some(narrow), Some(wide)]] {
        assert_eq!(
            declared_results_of_an_unstated_callee(&sites, false),
            vec![None, None]
        );
        // Disputed, not undeclared: each call still names the callee r2types holds no declaration of.
        let (prepared, facts) = calls_to_an_unstated_callee(&sites, UnstatedCallee::signed(false));
        let callsites = facts.callsites().expect("the calls' facts");
        for call in 0..2 {
            let site = callsites
                .by_callsite
                .get(inst_at(&prepared, 0x401000 + 5 * call, 0));
            assert_eq!(site.and_then(|site| site.declaration), Some(0x402000));
        }
    }
    let agreed = declarations_of_an_unstated_callee(&[Some(wide), Some(wide)], false);
    for declared in agreed {
        let declared = declared.expect("one declaration");
        assert_eq!(declared.return_type, crate::unproven_result(64));
        assert!(declared.params.is_empty() && !declared.variadic);
    }
    // A pair's two registers are one integer of both widths (doc/adr-language-profile.md).
    let rdx = r2ssa::CanonicalStorageId {
        offset: 0x10,
        ..rax
    };
    let pair = r2ssa::SourceCallResult::Pair {
        low: rax,
        high: rdx,
    };
    assert_eq!(
        declared_results_of_an_unstated_callee(&[Some(pair)], false),
        vec![Some(crate::unproven_parameter(128))]
    );
}

/// A signature the context supplies wins over what only carriers state: no carrier join or body
/// projection replaces a stated pointer parameter in the solve's prototypes (D350).
#[test]
fn a_supplied_callee_signature_is_never_replaced_by_a_carrier_declaration() {
    let rax = r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset: 0,
        size: 8,
    };
    let unstated = r2ssa::SourceCallResult::Unstated { carrier: rax };
    let supplied = crate::FunctionType {
        return_type: CTypeLike::Pointer(Box::new(CTypeLike::Void)),
        params: vec![CTypeLike::Pointer(Box::new(CTypeLike::uint(8)))],
        result_basis: r2source::Basis::Declared,
        bases: vec![r2source::Basis::Declared],
        variadic: false,
    };
    // No body states the callee, then a body whose projection only its carriers state.
    for signed in [false, true] {
        let (prepared, facts) =
            calls_to_an_unstated_callee(&[Some(unstated)], UnstatedCallee::signed(signed));
        let callsite = inst_at(&prepared, 0x401000, 0);
        if signed {
            let projected = facts
                .callsites()
                .and_then(|facts| facts.declaration(callsite));
            assert!(projected.is_some_and(|d| d.types.grade() > r2source::Grade::Declared));
        }
        let mut fact = CalleeFact::named(
            0x402000,
            Some("sym.helper".to_string()),
            CalleeLinkage::Internal,
        );
        fact.signature = Some(supplied.clone());
        let bodies =
            BTreeMap::from_iter(signed.then(|| (0x402000, unstated_callee_signature(false))));
        let calls = CallFacts::project(
            &prepared,
            &crate::DisplayNames::default(),
            &BTreeMap::from([(0x402000, fact)]),
            &bodies,
        );
        let call_site_id = calls.callsites.by_callsite[callsite].call_site_id;
        let signatures = super::callsite_signatures(&calls.callsites, &calls.resolution);
        assert_eq!(
            signatures.get(&call_site_id),
            Some(&supplied),
            "signed: {signed}"
        );
        assert!(calls.callsites.declaration(callsite).is_none());
    }
}

/// A call reads a declared result where it reads that type or a narrower integer's low part.
#[test]
fn a_call_reads_a_declared_result_at_it_or_its_low_part() {
    let (int32, int64) = (CTypeLike::uint(32), CTypeLike::uint(64));
    assert!(super::result_agrees(Some(&int64), &int64));
    assert!(super::result_agrees(Some(&int32), &int64));
    assert!(!super::result_agrees(Some(&int64), &int32));
    // The whole declared width at the other signedness is another type, not a low part.
    let signed = CTypeLike::Int {
        bits: 32,
        signedness: crate::Signedness::Signed,
    };
    assert!(!super::result_agrees(Some(&signed), &int32));
    assert!(!super::result_agrees(Some(&CTypeLike::Float(64)), &int64));
    assert!(!super::result_agrees(None, &int64));
}

/// The sealed facts of `source`, as the decompiler reads them.
fn sealed(source: Arc<r2ssa::SsaArtifact>) -> SourceOwnedFunctionFacts {
    let request = crate::TypeAnalysisRequest::new(source, crate::ParsedExternalContext::default())
        .expect("a request");
    (crate::build_source_owned_type_analysis(request).expect("an analysis"))
        .finalize_for_decompile()
        .expect("sealed facts")
}

/// Each formal is listed at the class its interface's carrier states; the definition's result is
/// the unproven carrier, the decided type or `void`, and a self-call reads its class (D779 S2).
#[test]
fn the_formals_and_the_result_are_stated_at_their_classes() {
    let uint = |width_bits| r2ssa::MachineType::Integer {
        width_bits,
        signedness: r2ssa::MachineSignedness::Unsigned,
    };
    let unstated = sealed(low_half_parameters_reading_the_first(true));
    let formals = unstated.formal_classes();
    let listed = (formals.listed.iter()).map(|formal| (formal.index, formal.class));
    assert_eq!(listed.collect::<Vec<_>>(), [(0, uint(32)), (1, uint(32))]);
    assert_eq!(formals.unclassed, None);
    assert_eq!(
        unstated.result_header(64),
        crate::ResultHeader::Carrier {
            declared: &CTypeLike::uint(64),
            bits: 64
        }
    );
    assert_eq!(unstated.result_class(64), Some(uint(64)));
    let void = sealed(low_half_parameters_reading_the_first(false));
    assert_eq!(
        void.result_header(64),
        crate::ResultHeader::Declared(&CTypeLike::Void)
    );
    assert_eq!(void.result_class(64), None);
    // A proven `int32_t` is declared as itself, not as a carrier of its width.
    let int32 = CTypeLike::Int {
        bits: 32,
        signedness: crate::Signedness::Signed,
    };
    let proven = sealed(Arc::new(signed_i32_return_source(true, true)));
    assert_eq!(
        proven.result_header(64),
        crate::ResultHeader::Declared(&int32)
    );
    assert_eq!(proven.result_class(64), Some(uint(32)));
    let written = sealed(Arc::new(signed_i32_return_source(true, false)));
    assert_eq!(written.result_header(64).carrier(), Some(32));
    // A result nothing decides claims no type either: sqlite `sqlite3ExprAffinity` (D884).
    assert_eq!(crate::ResultHeader::Word(64).carrier(), Some(64));
}

fn register_storage(offset: u64, size: u32) -> r2ssa::CanonicalStorageId {
    r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size,
    }
}

/// An import's interface: one integer parameter in rdi and `result`.
fn import_interface(result: r2ssa::SourceFunctionReturn) -> r2ssa::SourceFunctionInterface {
    let rdi = register_storage(0x10, 8);
    r2ssa::SourceFunctionInterface::new_exact(
        b"import".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [r2ssa::SourceAbiParameterSpec::new(
            0,
            rdi,
            r2source::SourceSlot::integer(0),
        )],
        result,
        [],
    )
    .expect("the import's interface")
}

fn import_signature(return_type: CTypeLike) -> crate::FunctionType {
    crate::FunctionType {
        return_type,
        params: vec![CTypeLike::Int {
            bits: 64,
            signedness: crate::Signedness::Signed,
        }],
        result_basis: r2source::Basis::Declared,
        bases: vec![r2source::Basis::Declared],
        variadic: false,
    }
}

/// An import's declaration is its signature where its interface agrees, else none: a
/// declaration that contradicts the machine is refused, not carried (D350).
#[test]
fn a_declared_import_states_its_signature_only_where_its_interface_agrees() {
    let int64 = CTypeLike::Int {
        bits: 64,
        signedness: crate::Signedness::Signed,
    };
    let rax = register_storage(0x00, 8);
    let returning = import_interface(r2ssa::SourceFunctionReturn::Register { storage: rax });
    let declared = SourceOwnedCalleeSignature::declared(
        0x5000,
        returning.clone(),
        import_signature(int64.clone()),
        64,
    )
    .expect("an agreeing declaration");
    assert_eq!(declared.address(), 0x5000);
    assert_eq!(declared.signature, import_signature(int64.clone()));
    let mut arity = import_signature(int64);
    arity.params.clear();
    assert_eq!(
        SourceOwnedCalleeSignature::declared(0x5000, returning, arity, 64),
        None
    );
    // A result the declaration does not state is the carrier the interface seeds (D330).
    let seed = r2source::ResultPlace {
        slot: rax,
        bits: 64,
        above: r2source::SourceAbove::Undefined,
    };
    let unstated =
        r2source::SourceUnprovenResult::of([r2source::SourceResultCause::Unstated], Some(seed))
            .expect("an unstated result");
    let seeded =
        import_interface(r2ssa::SourceFunctionReturn::Unproven).with_unproven_result(unstated);
    let declared = SourceOwnedCalleeSignature::declared(
        0x5000,
        seeded,
        import_signature(CTypeLike::Unknown),
        64,
    )
    .expect("an unstated declaration");
    assert_eq!(declared.unproven_bits, Some(64));
    // With neither a seed nor carriers, an unknown result states nothing.
    let unproven = import_interface(r2ssa::SourceFunctionReturn::Unproven);
    assert_eq!(
        SourceOwnedCalleeSignature::declared(
            0x5000,
            unproven,
            import_signature(CTypeLike::Unknown),
            64
        ),
        None
    );
}

/// A callee whose result is one of two carriers declares the integer carrier's word, and a
/// variadic prototype stays variadic in the declaration every call reads (D201, D350).
#[test]
fn a_carrier_result_declares_the_integer_carrier_s_word() {
    let rax = register_storage(0x00, 8);
    let carriers = r2source::SourceResultCarriers {
        integer: rax,
        float: None,
        second: None,
        integer_undefined: false,
        float_unwritten: false,
        float_second: None,
    };
    let interface =
        import_interface(r2ssa::SourceFunctionReturn::Unproven).with_result_carriers(carriers);
    let mut signature = import_signature(CTypeLike::Unknown);
    signature.variadic = true;
    let declared = SourceOwnedCalleeSignature::declared(0x5000, interface, signature, 64)
        .expect("a carrier declaration");
    assert_eq!(declared.unproven_bits, None);
    let declaration = declared
        .declaration(r2source::convention::TypedResults {
            integer: None,
            float: None,
            second: None,
        })
        .expect("its declaration");
    let word = crate::unproven_parameter(64);
    assert_eq!(declaration.signature.return_type, word);
    assert!(declaration.signature.variadic);
}

/// The type a call reads a declared result at: a pair's first register alone, the float register
/// at a float's width, else the declaration's own type (doc/adr-resolved-bodies.md).
#[test]
fn a_call_reads_a_declared_result_at_the_lane_it_takes() {
    let (rax, rdx) = (register_storage(0x00, 8), register_storage(0x10, 8));
    let (xmm0, xmm0_low) = (register_storage(0x1200, 16), register_storage(0x1200, 8));
    let whole = |storage| r2ssa::SourceCallResult::Register {
        storage,
        width: r2source::SourceResultWidth::whole(storage),
    };
    let int64 = CTypeLike::Int {
        bits: 64,
        signedness: crate::Signedness::Signed,
    };
    let pair = import_interface(r2ssa::SourceFunctionReturn::Pair {
        low: rax,
        high: rdx,
    });
    let pair = SourceOwnedCalleeSignature::declared(
        0x5000,
        pair,
        import_signature(CTypeLike::uint(128)),
        64,
    )
    .expect("a pair declaration");
    let half = Some(crate::unproven_parameter(64));
    assert_eq!(pair.read_type(whole(rax), None), half);
    let register = import_interface(r2ssa::SourceFunctionReturn::Register { storage: rax });
    let register =
        SourceOwnedCalleeSignature::declared(0x5000, register, import_signature(int64.clone()), 64)
            .expect("a register declaration");
    assert_eq!(
        register.read_type(whole(rax), Some(xmm0)),
        Some(int64.clone())
    );
    let float = import_interface(r2ssa::SourceFunctionReturn::Register { storage: xmm0_low });
    let float = SourceOwnedCalleeSignature::declared(0x5000, float, import_signature(int64), 64)
        .expect("a float-lane declaration");
    assert_eq!(
        float.read_type(whole(xmm0_low), Some(xmm0)),
        Some(CTypeLike::Float(64))
    );
}

/// A call whose site interface does not carry the callee's, or that is not variadic as its
/// declaration is, reads no declaration of it; the solver's prototypes are the declarations each call reads (D350).
#[test]
fn a_call_reads_its_callee_s_declaration_only_through_the_callee_s_interface() {
    let carrier = register_storage(0x00, 8);
    let unstated = Some(r2ssa::SourceCallResult::Unstated { carrier });
    let other = UnstatedCallee {
        exact: false,
        ..UnstatedCallee::signed(true)
    };
    // Nor does a call whose variadic state is not its callee's declaration's.
    let variadic = UnstatedCallee {
        variadic: true,
        ..UnstatedCallee::signed(true)
    };
    for callee in [other, variadic] {
        let (prepared, facts) = calls_to_an_unstated_callee(&[unstated], callee);
        let callsite = inst_at(&prepared, 0x401000, 0);
        let callsites = facts.callsites().expect("the call's facts");
        assert_eq!(callsites.declaration(callsite), None);
        assert!(facts.callsite_signatures().is_empty());
    }
    let (prepared, facts) = calls_to_an_unstated_callee(&[unstated], UnstatedCallee::signed(true));
    let callsite = inst_at(&prepared, 0x401000, 0);
    let callsites = facts.callsites().expect("the call's facts");
    let declared = callsites.declaration(callsite).expect("the declaration");
    let site = callsites
        .by_callsite
        .get(callsite)
        .expect("the site")
        .call_site_id;
    assert_eq!(
        facts.callsite_signatures(),
        BTreeMap::from([(site, declared.signature.clone())])
    );
}

/// An argument passed in an outgoing slot is its value's integer bits; a value the call does not
/// pass has no class (D779 S3).
#[test]
fn an_argument_is_classed_at_its_own_location() {
    let (prepared, _) = calls_to_an_unstated_callee(&[None], UnstatedCallee::signed(false));
    let mut certificate = (prepared.certificates().callsites.values().next())
        .expect("the call's certificate")
        .clone();
    // The call's 8-byte target, passed as if in an outgoing slot the promotion made a variable.
    let value = certificate.target;
    let int64 = r2ssa::MachineType::Integer {
        width_bits: 64,
        signedness: r2ssa::MachineSignedness::Unsigned,
    };
    assert_eq!(crate::argument_class(&prepared, &certificate, value), None);
    certificate.argument_certificates = vec![r2ssa::CallArgumentCertificate {
        index: 0,
        value,
        location: r2ssa::CallArgumentLocation::Variable { offset: 0 },
        source_inst: None,
    }];
    assert_eq!(
        crate::argument_class(&prepared, &certificate, value),
        Some(int64)
    );
}

/// Each call's site and whether r2types declares its callee, as r2dec reads them per call.
#[test]
fn each_call_names_its_site_and_whether_its_callee_is_declared() {
    let carrier = register_storage(0x00, 8);
    let unstated = Some(r2ssa::SourceCallResult::Unstated { carrier });
    let sites = [unstated, unstated];
    let (prepared, facts) = calls_to_an_unstated_callee(&sites, UnstatedCallee::signed(true));
    let callsites = facts.callsites().expect("the calls' facts");
    let listed = callsites.call_sites().collect::<Vec<_>>();
    let insts = listed.iter().map(|(inst, _)| *inst).collect::<Vec<_>>();
    assert_eq!(
        insts,
        [
            inst_at(&prepared, 0x401000, 0),
            inst_at(&prepared, 0x401005, 0)
        ]
    );
    for (inst, site) in listed {
        assert_eq!(callsites.call_site(inst), Some(site));
        assert!(callsites.declares_callee(inst));
    }
    // A call no signature and no site interface states declares nothing of its callee.
    let (prepared, facts) = calls_to_an_unstated_callee(&[None], UnstatedCallee::signed(false));
    let callsites = facts.callsites().expect("the call's facts");
    assert!(!callsites.declares_callee(inst_at(&prepared, 0x401000, 0)));
}

/// The 8-byte register at `offset`.
fn reg8(offset: u64) -> r2ssa::CanonicalStorageId {
    r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    }
}

/// x86-64 `f(p) { g(p); h(p); }`, `g` and `h` stating `slots` of their one parameter: `p`'s row
/// and solved type (D862).
fn handed_to_two_callees(slots: [(CTypeLike, r2source::Basis); 2]) -> Handed {
    let revision = b"handed-to-two-callees".to_vec();
    let call = |at: u64, target: u64| {
        let target = r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Constant,
            offset: target,
            size: 8,
        };
        r2ssa::SourceCallSiteInterface::new(
            revision.clone(),
            r2ssa::SourceCallSiteIdentity::new(at, target),
            true,
            r2source::ConventionId::SysVAmd64,
            [r2ssa::SourceCallArgumentSpec::new(0, reg8(0x10))],
            false,
            r2ssa::SourceCallResult::Void,
        )
        .expect("an exact call-site interface")
    };
    let conventions = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
        .arguments(r2source::convention::SlotClass::Integer, [reg8(0x10)])
        .killed([reg8(0x00), reg8(0x10)])
        .preserved([reg8(0x20), reg8(0x28), reg8(0x30)])
        .conventions();
    let source = r2ssa::SsaArtifact::for_decompile_with(
        &[handed_twice_block()],
        r2ssa::DecompileInputs {
            arch: Some(&x86_stack_home_arch()),
            function_interface: Some(handed_parameter_interface(&revision)),
            conventions: Some(conventions),
            call_site_interfaces: vec![call(0x401004, 0x402000), call(0x40100c, 0x403000)],
            ..Default::default()
        },
    )
    .expect("prepared");
    solved_against(&source, slots)
}

/// `rbp = rdi; call 0x402000; rdi = rbp; call 0x403000; ret`.
fn handed_twice_block() -> R2ILBlock {
    let (rdi, rbp) = (Varnode::register(0x10, 8), Varnode::register(0x20, 8));
    let mut block = R2ILBlock::new(0x401000, 16);
    let ops = [
        (
            0x401000,
            R2ILOp::Copy {
                dst: rbp.clone(),
                src: rdi.clone(),
            },
        ),
        (
            0x401004,
            R2ILOp::Call {
                target: Varnode::constant(0x402000, 8),
            },
        ),
        (0x401009, R2ILOp::Copy { dst: rdi, src: rbp }),
        (
            0x40100c,
            R2ILOp::Call {
                target: Varnode::constant(0x403000, 8),
            },
        ),
        (
            0x401011,
            R2ILOp::Return {
                target: Varnode::register(0x30, 8),
            },
        ),
    ];
    for (index, (at, op)) in ops.into_iter().enumerate() {
        block.stamp_instruction(index, at);
        block.push(op);
    }
    block
}

/// The exact interface of `f(p)`, `p` a 64-bit carrier in `rdi` no declaration types.
fn handed_parameter_interface(revision: &[u8]) -> r2ssa::SourceFunctionInterface {
    handed_interface_of(revision, 64)
}

/// The same with `p` the low `bits` of `rdi`.
fn handed_interface_of(revision: &[u8], bits: u32) -> r2ssa::SourceFunctionInterface {
    let carrier = r2ssa::SourceTypeGraph::new(
        [r2ssa::SourceType::new(
            0,
            r2ssa::SourceTypeKind::UnsignedInteger,
            u64::from(bits),
            u64::from(bits),
        )],
        [],
    )
    .expect("the carrier's type graph");
    let kind = match bits {
        64 => r2ssa::SourceCarrierKind::Full,
        _ => r2ssa::SourceCarrierKind::LowBits,
    };
    let whole = Some(r2ssa::SourceLogicalValue::new(
        0,
        r2ssa::SourceCarrierProjection::new(kind, 0, u64::from(bits)),
    ));
    r2ssa::SourceFunctionInterface::new_exact_with_logical_types(
        revision.to_vec(),
        r2source::ConventionId::SysVAmd64,
        [r2ssa::SourceAbiParameterSpec::new(
            0,
            reg8(0x10),
            r2source::SourceSlot::integer(0),
        )],
        r2ssa::SourceFunctionReturn::Void,
        [],
        [whole],
        None,
        Some(carrier),
    )
    .and_then(|interface| interface.with_return_address_storage(reg8(0x30)))
    .and_then(|interface| interface.with_stack_pointer_storage(reg8(0x28)))
    .expect("an exact interface")
}

/// A parameter whose interface states only its width is the pointer its own load certifies, at the
/// loaded width and on `Dereferenced`, never the interface's integer (D262, D876).
#[test]
fn a_width_only_parameter_the_body_loads_through_is_a_pointer() {
    let pointer = crate::PrintedType::undeclared(&CTypeLike::ptr(CTypeLike::i32()));
    let row = crate::SlotType::read(pointer, r2source::Basis::Dereferenced);
    assert_eq!(loaded_through(64), Some(crate::ParameterType::stated(row)));
}

/// A parameter narrower than a pointer is none, whatever the body loads through its register.
#[test]
fn a_narrow_parameter_the_body_loads_through_keeps_its_width() {
    let row = loaded_through(32).expect("p's row");
    assert_eq!(row.ty.spelled(), &crate::unproven_parameter(32));
}

/// The row of `f(p)`, `p` the low `bits` of the register the body loads through.
fn loaded_through(bits: u32) -> Option<crate::ParameterType> {
    let mut block = R2ILBlock::new(0x401000, 4);
    block.push(R2ILOp::Load {
        dst: Varnode::unique(0x100, 4),
        space: r2il::SpaceId::Ram,
        addr: Varnode::register(0x10, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::Store {
        space: r2il::SpaceId::Ram,
        addr: Varnode::constant(0x2000, 8),
        val: Varnode::unique(0x100, 4),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::Return {
        target: Varnode::register(0x30, 8),
    });
    let interface = handed_interface_of(b"width-only-loaded-through", bits);
    assert!(!interface.parameters()[0].basis().states_type());
    let source = r2ssa::SsaArtifact::for_decompile_with_interface(
        &[block],
        Some(&x86_stack_home_arch()),
        interface,
    )
    .expect("prepared");
    let solved = SolvedFunction::of(&source, &BTreeMap::new(), 64);
    let mut facts = FunctionFacts::default();
    assert!(facts.apply_exact_source_signature(&source, &solved));
    facts.types.parameter_types.row(0).cloned()
}

/// `source`'s parameter 0 row and solved type, its two calls' callees stating `slots`.
fn solved_against(source: &r2ssa::SsaArtifact, slots: [(CTypeLike, r2source::Basis); 2]) -> Handed {
    let sites = source.certificates().callsites.keys().copied();
    let signatures = (sites.zip(slots))
        .map(|(site, (ty, basis))| {
            let signature = crate::FunctionType {
                return_type: CTypeLike::Void,
                params: vec![ty],
                result_basis: basis,
                bases: vec![basis],
                variadic: false,
            };
            (site, signature)
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(signatures.len(), 2, "both calls certified");
    let solved = SolvedFunction::of(source, &signatures, 64);
    let entry = (source.facts().boundaries.parameters.get(&0))
        .and_then(|parameter| parameter.value())
        .expect("p's entry value");
    let mut facts = FunctionFacts::default();
    assert!(facts.apply_exact_source_signature(source, &solved));
    let row = facts
        .types
        .parameter_types
        .row(0)
        .cloned()
        .expect("p's row");
    let ty = solved.evidence.value_type(entry).cloned();
    let recovered = [None, ty.clone()].map(|existing| recovered_row(source, &solved, existing));
    Handed { row, ty, recovered }
}

/// What [`handed_to_two_callees`] reads of `p`: its exact row, its solved type, and the rows the
/// recovered path gives it where the signature spells nothing and where it spells `ty`.
struct Handed {
    row: crate::ParameterType,
    ty: Option<CTypeLike>,
    recovered: [Option<crate::ParameterType>; 2],
}

/// The row the recovered path gives parameter 0 where the signature already spells `existing`.
fn recovered_row(
    source: &r2ssa::SsaArtifact,
    solved: &SolvedFunction,
    existing: Option<CTypeLike>,
) -> Option<crate::ParameterType> {
    let signature = crate::FunctionSignatureSpec {
        ret_type: Some(CTypeLike::Void),
        params: vec![crate::FunctionParamSpec {
            name: None,
            ty: existing,
        }],
        basis: crate::SignatureBasis::Declared,
    };
    let mut facts = FunctionFacts::new(FunctionTypeFacts {
        merged_signature: Some(signature),
        ..FunctionTypeFacts::default()
    });
    facts.apply_recovered_evidence_types(source, &solved.evidence, 64);
    facts.types.parameter_types.row(0).cloned()
}

/// A call that reads the low part of a declared integer reads the declaration, through whatever
/// name spells either; one that reads a pointer, a float or a narrower integer does not (D884).
#[test]
fn a_low_part_agrees_with_a_declared_integer_by_any_name() {
    let agrees = |bits, declared: &CTypeLike| {
        super::result_agrees(Some(&crate::unproven_parameter(bits)), declared)
    };
    let size = CTypeLike::named("size_t", CTypeLike::u64());
    assert!(agrees(32, &size) && agrees(32, &CTypeLike::i64()));
    assert!(!agrees(64, &CTypeLike::u32()));
    assert!(!agrees(64, &CTypeLike::ptr(CTypeLike::Void)));
    assert!(!agrees(64, &CTypeLike::Float(64)));
    assert!(!super::result_agrees(None, &size));
}

/// A parameter only the solve typed prints no pointee, whichever fact it is read from (D884).
#[test]
fn a_certified_parameter_with_no_declaration_prints_unproven() {
    let source = low_half_parameters_reading_the_first(true);
    let id = r2ssa::SemanticId::Parameter(0);
    let entity = CertifiedEntity::Parameter {
        id,
        slot: 0,
        entry_values: BTreeSet::new(),
        home_reload_values: BTreeSet::new(),
        carrier_width: 8,
        ty: Some(CTypeLike::ptr(CTypeLike::i32())),
    };
    let render = FunctionRenderFacts {
        certified_entities: BTreeMap::from([(id, entity)]),
        ..FunctionRenderFacts::default()
    };
    let facts = FunctionFacts::default().with_render(render);
    let fact = super::parameter_fact(&source, &facts, 0, 64).map(|fact| fact.value);
    assert_eq!(fact, Some(crate::unproven_pointer()));
}

/// A declared parameter keeps its type whatever the solve learned of it (D884).
#[test]
fn a_solved_type_replaces_no_declared_parameter() {
    let kept = |basis| {
        let source = low_half_parameters_reading_the_first(true);
        let entry = (source.facts().boundaries.parameters.get(&0))
            .and_then(|parameter| parameter.value())
            .expect("the entry value");
        let solved = crate::EvidenceTypes::of_test(entry, CTypeLike::ptr(CTypeLike::i32()));
        let mut facts = FunctionFacts::new(FunctionTypeFacts {
            merged_signature: Some(crate::FunctionSignatureSpec {
                ret_type: Some(CTypeLike::Void),
                params: vec![crate::FunctionParamSpec {
                    name: None,
                    ty: Some(CTypeLike::u64()),
                }],
                basis,
            }),
            ..FunctionTypeFacts::default()
        });
        facts.apply_recovered_evidence_types(&source, &solved, 64);
        let signature = facts.types.merged_signature.expect("the signature");
        signature.params[0].ty.clone()
    };
    assert_eq!(
        kept(crate::SignatureBasis::Declared),
        Some(CTypeLike::u64())
    );
    let recovered = kept(crate::SignatureBasis::Inferred);
    assert_eq!(recovered, Some(crate::unproven_pointer()));
}

/// An unproven slot is the top of its width: a pointer survives it, alone it spells unproven, and
/// a meet at bottom spells unproven too, and an unproven carrier bounds nothing (D862, D884).
#[test]
fn an_unproven_slot_bounds_its_argument_as_doubt_of_its_width() {
    use crate::PointerRefusal::{ClassConflict, HandedUnproven};
    use r2source::Basis::{CarrierWidth, Declared};
    let pointer = CTypeLike::Pointer(Box::new(CTypeLike::Struct(r2source::AggregateName::tag(
        "node",
    ))));
    let unproven = crate::unproven_parameter(64);
    let long = CTypeLike::int(64);
    let spelled = |row: &crate::ParameterType| (row.ty.spelled().clone(), row.refused);
    // mujs `Math_abs` hands `J` to `js_tonumber`'s unproven slot and `js_pushnumber`'s pointer.
    let handed = handed_to_two_callees([
        (crate::unproven_result(64), CarrierWidth),
        (pointer.clone(), Declared),
    ]);
    assert_eq!(handed.ty, Some(pointer.clone()));
    // The callee declares its slot, not `J`, so `J`'s own row claims no pointer (D884).
    assert_eq!(spelled(&handed.row), (unproven.clone(), None));
    let printed = crate::unproven_pointer();
    let [unspelled, spelled_already] = handed.recovered;
    assert_eq!(unspelled.as_ref().map(spelled), Some((printed, None)));
    assert_eq!(spelled_already, None, "a spelled pointer is not restated");
    // Doubt alone: the carrier unproven, its cause named.
    let result = crate::unproven_result(64);
    let handed = handed_to_two_callees([
        (result.clone(), CarrierWidth),
        (result.clone(), CarrierWidth),
    ]);
    assert_eq!(handed.ty, Some(result));
    assert_eq!(
        spelled(&handed.row),
        (unproven.clone(), Some(HandedUnproven))
    );
    // A pointer and a signed integer have no common type: neither, and no integer,
    // whether the slots are declared or read from callee bodies.
    for by in [Declared, CarrierWidth] {
        let handed = handed_to_two_callees([(pointer.clone(), by), (long.clone(), by)]);
        assert_eq!(handed.ty, None);
        let conflict = (unproven.clone(), Some(ClassConflict));
        assert_eq!(spelled(&handed.row), conflict, "{by:?}");
    }
    // An unproven carrier bounds nothing and refuses nothing (D265, D884).
    let word = crate::unproven_parameter(64);
    let handed =
        handed_to_two_callees([(word.clone(), CarrierWidth), (word.clone(), CarrierWidth)]);
    assert_eq!(handed.ty, None);
    assert_eq!(spelled(&handed.row), (word, None));
}

/// The blocks of `f(p) { g(p); v = p; if (!p) v = *0x3000; h(v); }`.
fn two_calls_on_one_pointer() -> [R2ILBlock; 3] {
    let (rdi, rbp) = (Varnode::register(0x10, 8), Varnode::register(0x20, 8));
    let constant = |value| Varnode::constant(value, 8);
    let cond = Varnode::unique(0x50, 1);
    let block = |at: u64, ops: Vec<(u64, R2ILOp)>| {
        let mut block = R2ILBlock::new(at, 16);
        for (index, (at, op)) in ops.into_iter().enumerate() {
            block.stamp_instruction(index, at);
            block.push(op);
        }
        block
    };
    let copy = |dst: &Varnode, src: &Varnode| R2ILOp::Copy {
        dst: dst.clone(),
        src: src.clone(),
    };
    let calls = |target| R2ILOp::Call {
        target: constant(target),
    };
    let tested = R2ILOp::IntNotEqual {
        dst: cond.clone(),
        a: rbp.clone(),
        b: constant(0),
    };
    let branch = R2ILOp::CBranch {
        target: constant(0x401020),
        cond,
    };
    let load = R2ILOp::Load {
        dst: rbp.clone(),
        space: r2il::SpaceId::Ram,
        addr: constant(0x3000),
        ordering: r2il::AccessOrdering::Plain,
    };
    let ret = R2ILOp::Return {
        target: Varnode::register(0x30, 8),
    };
    let entry = vec![
        (0x401000, copy(&rbp, &rdi)),
        (0x401004, calls(0x402000)),
        (0x401009, tested),
        (0x40100a, branch),
    ];
    let last = vec![
        (0x401020, copy(&rdi, &rbp)),
        (0x401024, calls(0x403000)),
        (0x401029, ret),
    ];
    [
        block(0x401000, entry),
        block(0x401010, vec![(0x401010, load)]),
        block(0x401020, last),
    ]
}

/// [`two_calls_on_one_pointer`] with `g(void *)` and `h(char *)`, and its solve.
fn a_pointer_handed_to_two_callees() -> (r2ssa::SsaArtifact, SolvedFunction) {
    use r2source::Basis::Declared;
    let revision = b"handed-to-two".to_vec();
    let call = |at: u64, target: u64| {
        let callee = r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Constant,
            offset: target,
            size: 8,
        };
        r2ssa::SourceCallSiteInterface::new(
            revision.clone(),
            r2ssa::SourceCallSiteIdentity::new(at, callee),
            true,
            r2source::ConventionId::SysVAmd64,
            [r2ssa::SourceCallArgumentSpec::new(0, reg8(0x10))],
            false,
            r2ssa::SourceCallResult::Void,
        )
        .expect("site")
    };
    let conventions = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
        .arguments(r2source::convention::SlotClass::Integer, [reg8(0x10)])
        .killed([reg8(0x00), reg8(0x10)])
        .preserved([reg8(0x20), reg8(0x28), reg8(0x30)])
        .conventions();
    let source = r2ssa::SsaArtifact::for_decompile_with(
        &two_calls_on_one_pointer(),
        r2ssa::DecompileInputs {
            arch: Some(&x86_stack_home_arch()),
            function_interface: Some(handed_parameter_interface(&revision)),
            conventions: Some(conventions),
            call_site_interfaces: vec![call(0x401004, 0x402000), call(0x401024, 0x403000)],
            ..Default::default()
        },
    )
    .expect("prepared");
    let handed = [
        CTypeLike::ptr(CTypeLike::Void),
        CTypeLike::ptr(CTypeLike::plain_char(None)),
    ];
    let callees = (source.certificates().callsites.keys().copied())
        .zip(handed)
        .map(|(site, ty)| {
            let callee = crate::FunctionType {
                return_type: CTypeLike::Void,
                params: vec![ty],
                result_basis: Declared,
                bases: vec![Declared],
                variadic: false,
            };
            (site, callee)
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(callees.len(), 2);
    let solved = SolvedFunction::of(&source, &callees, 64);
    (source, solved)
}

/// A `void *` binds a variable only where the variable itself is declared one (D876): one learned
/// from a callee types no row and yields to `char *`, and a declared parameter leaves its copies free.
#[test]
fn a_declared_void_pointer_binds_its_own_variable_alone() {
    let (source, solved) = a_pointer_handed_to_two_callees();
    let mut facts = FunctionFacts::default();
    assert!(facts.apply_exact_source_signature(&source, &solved));
    let learned = facts.types.parameter_types.clone();
    let void = CTypeLike::ptr(CTypeLike::Void);
    let row = learned.row(0).expect("a row");
    assert!(!row.ty.is_declared());
    let width = crate::unproven_parameter(64);
    assert_eq!(row.ty.spelled(), &width, "neither callee types it (D884)");
    let by = crate::Declaration::of_test(r2source::Basis::Declared);
    let mut declared = learned.clone();
    let row = crate::ParameterType::stated(crate::SlotType::declared(void, by));
    declared.set(0, row);
    let projection = r2ssa::MachineProjection::from_artifact(&source).expect("projected");
    let parameter = (source.facts().boundaries.parameters[&0].value()).expect("placed");
    let own = source.facts().classes.class_of(parameter);
    let copies = (source.graph().values.iter())
        .filter(|value| value.canonical_storage == Some(reg8(0x20)) && value.id != parameter)
        .filter(|value| source.facts().classes.class_of(value.id) != own)
        .map(|value| value.id)
        .collect::<Vec<_>>();
    assert!(!copies.is_empty());
    let char = Some(CTypeLike::ptr(CTypeLike::plain_char(None)));
    for (rows, at_parameter) in [
        (learned, char.clone()),
        (declared, Some(crate::unproven_parameter(64))),
    ] {
        let seeds = crate::CTypeSeeds::of(&source, &solved, &rows);
        let types = crate::CTypeFacts::of(&source, &seeds, &Default::default(), &projection);
        let at = |value| types.entry(value).and_then(|entry| entry.spelled.clone());
        assert_eq!(at(parameter), at_parameter);
        for copy in &copies {
            assert_eq!(at(*copy), char, "{copy:?}");
        }
    }
}

/// Memory read through a pointer-wide slot makes it a pointer, on the body's own access or, where
/// every callee's agree on one width, on theirs; a narrower slot is none.
#[test]
fn only_a_pointer_wide_slot_is_read_through() {
    let pointer = crate::PrintedType::undeclared(&CTypeLike::ptr(CTypeLike::Void));
    let widths = r2ssa::AccessWidths::of;
    let read = |bits, certified, handed| {
        let ty = CTypeLike::uint(bits);
        super::read_through(&ty, certified, handed, 64)
            .map(|row| (row.ty.spelled().clone(), row.refused))
    };
    let stated = Some((crate::unproven_pointer(), None));
    assert_eq!(read(64, Some(&pointer), None), stated);
    assert_eq!(read(64, None, Some(widths(4))), stated);
    let two = widths(4).join(widths(8));
    let refused = Some(crate::PointerRefusal::PointeeWidths);
    let word = crate::unproven_parameter(64);
    assert_eq!(read(64, None, Some(two)), Some((word, refused)));
    assert_eq!(read(64, None, None), None);
    assert_eq!(read(32, Some(&pointer), Some(widths(4))), None);
}

/// A call reads a pair as one integer of both widths only where its callee names both registers,
/// the integer register alone as its word and the float one as a float.
#[test]
fn a_call_reads_a_pair_where_the_callee_names_both_registers() {
    use r2ssa::SourceCallResult::Pair;
    let [rax, rdx, rcx] = [0x00, 0x08, 0x18].map(reg8);
    let xmm0 = register_storage(0x1200, 8);
    let returned = import_interface(r2ssa::SourceFunctionReturn::Pair {
        low: rax,
        high: rdx,
    });
    let carried = import_interface(r2ssa::SourceFunctionReturn::Unproven).with_result_carriers(
        r2source::SourceResultCarriers {
            integer: rax,
            float: Some(xmm0),
            second: Some(rdx),
            integer_undefined: false,
            float_second: None,
            float_unwritten: false,
        },
    );
    let whole = Some(crate::unproven_parameter(128));
    for callee in [&returned, &carried] {
        let read = |low, high| super::call_result_type(callee, Pair { low, high });
        assert_eq!(read(rax, rdx), whole);
        assert_eq!(read(rax, rcx), None);
        assert_eq!(read(rcx, rdx), None);
    }
    let alone = |callee, storage| {
        let width = r2source::SourceResultWidth::whole(storage);
        let result = r2ssa::SourceCallResult::Register { storage, width };
        super::call_result_type(callee, result)
    };
    let word = Some(crate::unproven_parameter(64));
    assert_eq!(alone(&returned, rax), word);
    assert_eq!(alone(&returned, rdx), None);
    assert_eq!(alone(&carried, rax), word);
    assert_eq!(alone(&carried, xmm0), Some(CTypeLike::Float(64)));
}

/// A callee's slot or result that states only a width types nothing, whatever it rests on (D884).
#[test]
fn a_callee_s_width_only_slot_and_result_state_no_type() {
    use r2source::Basis::Declared;
    let stated = |source: &r2ssa::SsaArtifact, ty: &CTypeLike| {
        let callee = crate::FunctionType {
            return_type: ty.clone(),
            params: vec![ty.clone()],
            result_basis: Declared,
            bases: vec![Declared],
            variadic: false,
        };
        let sites = source.certificates().callsites.keys().copied();
        let callees = sites.map(|site| (site, callee.clone())).collect();
        SolvedFunction::of(source, &callees, 64)
            .evidence
            .stated()
            .len()
    };
    let (slots, _) = a_pointer_handed_to_two_callees();
    let result = r2ssa::SourceCallResult::Register {
        storage: reg8(0),
        width: r2source::SourceResultWidth::whole(reg8(0)),
    };
    let (results, _) = calls_to_an_unstated_callee(&[Some(result)], UnstatedCallee::signed(false));
    for source in [&slots, &results] {
        assert_ne!(stated(source, &CTypeLike::ptr(CTypeLike::Void)), 0);
        assert_eq!(stated(source, &crate::unproven_parameter(64)), 0);
    }
}

/// The recovered path names a doubted class's cause only on the type that class printed.
#[test]
fn a_doubted_row_names_its_cause_on_its_own_type_alone() {
    use r2source::Basis::CarrierWidth;
    let (source, _) = a_pointer_handed_to_two_callees();
    let result = crate::unproven_result(64);
    let callee = crate::FunctionType {
        return_type: CTypeLike::Void,
        params: vec![result.clone()],
        result_basis: CarrierWidth,
        bases: vec![CarrierWidth],
        variadic: false,
    };
    let sites = source.certificates().callsites.keys().copied();
    let callees = sites.map(|site| (site, callee.clone())).collect();
    let solved = SolvedFunction::of(&source, &callees, 64);
    let refused = |existing| recovered_row(&source, &solved, Some(existing)).map(|row| row.refused);
    let handed = Some(crate::PointerRefusal::HandedUnproven);
    assert_eq!(refused(result), Some(handed));
    assert_eq!(refused(CTypeLike::i64()), None);
}

/// A declaration of `void` is what types the return, not the boundary's lack of a result.
#[test]
fn a_declared_void_rests_on_its_declaration() {
    let mut block = R2ILBlock::new(0x401000, 1);
    block.push(R2ILOp::Return {
        target: Varnode::register(0x30, 8),
    });
    let interface = handed_parameter_interface(b"declared-void")
        .with_types(r2source::Confidence::of(r2source::Basis::Declared));
    let source = r2ssa::SsaArtifact::for_decompile_with_interface(
        &[block],
        Some(&x86_stack_home_arch()),
        interface,
    )
    .expect("prepared");
    let fact = ReturnTypeFact::decide(&source, &BTreeMap::new(), &crate::EvidenceTypes::default());
    let ReturnTypeFact::Decided { ty, by } = fact else {
        panic!("{fact:?}");
    };
    assert_eq!(
        (ty.ty(), by),
        (&CTypeLike::Void, ReturnTypeEvidence::Declared)
    );
}
