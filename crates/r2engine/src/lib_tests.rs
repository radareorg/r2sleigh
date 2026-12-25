use super::*;
use rustc_hash::FxHashMap;
use std::cell::Cell;

fn register_assumption(id: &str, name: &str, value: u64) -> r2ssa::AnalysisAssumption {
    r2ssa::AnalysisAssumption {
        id: Some(id.to_string()),
        subject: r2ssa::AssumptionSubject::Register {
            name: name.to_string(),
        },
        value: r2ssa::AssumptionValue::Constant { value },
        scope: r2ssa::AssumptionScope::Query,
        provenance: r2ssa::AssumptionProvenance::User,
    }
}

fn const_return_blocks(addr: u64, value: u64) -> Vec<R2ILBlock> {
    let mut block = R2ILBlock::new(addr, 4);
    block.push(r2il::R2ILOp::Return {
        target: r2il::Varnode::constant(value, 8),
    });
    vec![block]
}

fn test_source_snapshot(revision: &str) -> Arc<EngineSourceSnapshot> {
    Arc::new(
        EngineSourceSnapshot::new(revision.as_bytes().to_vec(), None, Vec::new())
            .expect("test source snapshot"),
    )
}

fn exact_empty_test_source_snapshot(revision: &str) -> Arc<EngineSourceSnapshot> {
    let revision_identity = revision.as_bytes().to_vec();
    let interface = r2ssa::SourceFunctionInterface::new_exact(
        revision_identity.clone(),
        r2source::ConventionId::SysVAmd64,
        std::iter::empty::<r2ssa::SourceAbiParameterSpec>(),
        r2ssa::SourceFunctionReturn::Void,
        std::iter::empty::<r2ssa::SourceStackSlotSpec>(),
    )
    .and_then(|interface| {
        interface.with_stack_pointer_storage(r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 0x28,
            size: 8,
        })
    })
    .and_then(|interface| {
        interface.with_return_address_storage(r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 0x30,
            size: 8,
        })
    })
    .expect("exact empty test interface");
    Arc::new(
        EngineSourceSnapshot::new(revision_identity, Some(interface), Vec::new())
            .expect("exact empty test source snapshot"),
    )
}

fn exact_rdi_test_source_snapshot(revision: &str) -> Arc<EngineSourceSnapshot> {
    let revision_identity = revision.as_bytes().to_vec();
    let interface = r2ssa::SourceFunctionInterface::new_exact(
        revision_identity.clone(),
        r2source::ConventionId::SysVAmd64,
        [r2ssa::SourceAbiParameterSpec::new(
            0,
            r2ssa::CanonicalStorageId {
                space: r2ssa::CanonicalStorageSpace::Register,
                offset: 0x10,
                size: 8,
            },
            r2source::SourceSlot::integer(0),
        )],
        r2ssa::SourceFunctionReturn::Void,
        std::iter::empty::<r2ssa::SourceStackSlotSpec>(),
    )
    .and_then(|interface| {
        interface.with_stack_pointer_storage(r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 0x28,
            size: 8,
        })
    })
    .and_then(|interface| {
        interface.with_return_address_storage(r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 0x30,
            size: 8,
        })
    })
    .expect("exact RDI test interface");
    Arc::new(
        EngineSourceSnapshot::new(revision_identity, Some(interface), Vec::new())
            .expect("exact RDI test source snapshot"),
    )
}

fn direct_call_return_blocks(addr: u64, target: u64) -> Vec<R2ILBlock> {
    let mut block = R2ILBlock::new(addr, 4);
    block.push(r2il::R2ILOp::Call {
        target: r2il::Varnode::constant(target, 8),
    });
    block.stamp_instruction(0, addr);
    block.push(r2il::R2ILOp::Return {
        target: r2il::Varnode::constant(0, 8),
    });
    vec![block]
}

fn source_snapshot_call_interface(
    revision_identity: &[u8],
    block_addr: u64,
    op_index: usize,
    target: u64,
) -> r2ssa::SourceCallSiteInterface {
    // Test transfers are lifted from instruction `block_addr + op_index`.
    r2ssa::SourceCallSiteInterface::new(
        revision_identity.to_vec(),
        r2ssa::SourceCallSiteIdentity::new(
            block_addr + op_index as u64,
            r2ssa::CanonicalStorageId {
                space: r2ssa::CanonicalStorageSpace::Constant,
                offset: target,
                size: 8,
            },
        ),
        true,
        r2source::ConventionId::SysVAmd64,
        Vec::<r2ssa::SourceCallArgumentSpec>::new(),
        false,
        r2ssa::SourceCallResult::Void,
    )
    .expect("source callsite interface")
}

fn source_snapshot_function_interface(revision_identity: &[u8]) -> r2ssa::SourceFunctionInterface {
    r2ssa::SourceFunctionInterface::new(
        revision_identity.to_vec(),
        r2source::ConventionId::SysVAmd64,
        Vec::<r2ssa::SourceAbiParameterSpec>::new(),
        r2ssa::SourceFunctionReturn::Register {
            storage: r2ssa::CanonicalStorageId {
                space: r2ssa::CanonicalStorageSpace::Register,
                offset: 0,
                size: 8,
            },
        },
        Vec::<r2ssa::SourceStackSlotSpec>::new(),
    )
    .expect("source function interface")
}

#[test]
fn engine_source_snapshot_preserves_exact_ordered_interfaces() {
    let revision = b"source-revision-1";
    let function_interface = source_snapshot_function_interface(revision);
    let first = source_snapshot_call_interface(revision, 0x401000, 1, 0x5000);
    let second = source_snapshot_call_interface(revision, 0x401000, 3, 0x6000);

    let snapshot = EngineSourceSnapshot::new(
        revision.to_vec(),
        Some(function_interface.clone()),
        vec![second.clone(), first.clone()],
    )
    .expect("coherent source snapshot");

    assert_eq!(snapshot.revision_identity(), revision);
    assert_eq!(snapshot.function_interface(), Some(&function_interface));
    assert_eq!(snapshot.call_site_interfaces(), &[second, first]);
}

#[test]
fn engine_source_snapshot_rejects_empty_mismatched_and_duplicate_authority() {
    assert_eq!(
        EngineSourceSnapshot::new(Vec::new(), None, Vec::new()),
        Err(EngineSourceSnapshotError::EmptyRevisionIdentity)
    );
    assert_eq!(
        EngineSourceSnapshot::new(
            b"source-revision-1".to_vec(),
            Some(source_snapshot_function_interface(b"source-revision-2")),
            Vec::new(),
        ),
        Err(EngineSourceSnapshotError::FunctionRevisionMismatch)
    );

    let first = source_snapshot_call_interface(b"source-revision-1", 0x401000, 1, 0x5000);
    assert_eq!(
        EngineSourceSnapshot::new(b"source-revision-2".to_vec(), None, vec![first.clone()],),
        Err(EngineSourceSnapshotError::CallSiteRevisionMismatch)
    );
    assert_eq!(
        EngineSourceSnapshot::new(
            b"source-revision-1".to_vec(),
            None,
            vec![first.clone(), first],
        ),
        Err(EngineSourceSnapshotError::DuplicateCallSiteIdentity)
    );

    let same_location_other_target =
        source_snapshot_call_interface(b"source-revision-1", 0x401000, 1, 0x6000);
    let first = source_snapshot_call_interface(b"source-revision-1", 0x401000, 1, 0x5000);
    assert_eq!(
        EngineSourceSnapshot::new(
            b"source-revision-1".to_vec(),
            None,
            vec![first, same_location_other_target],
        ),
        Err(EngineSourceSnapshotError::DuplicateCallSiteLocation)
    );
}

#[test]
fn authoritative_source_interface_reaches_prepared_ssa_through_request() {
    let revision = b"source-revision-1";
    let register = |offset| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    let function_interface = r2ssa::SourceFunctionInterface::new_exact(
        revision.to_vec(),
        r2source::ConventionId::SysVAmd64,
        Vec::<r2ssa::SourceAbiParameterSpec>::new(),
        r2ssa::SourceFunctionReturn::Register {
            storage: register(0),
        },
        Vec::<r2ssa::SourceStackSlotSpec>::new(),
    )
    .expect("exact source interface")
    .with_return_address_storage(register(0x30))
    .and_then(|interface| interface.with_stack_pointer_storage(register(0x28)))
    .expect("exact source machine carriers");
    let snapshot = Arc::new(
        EngineSourceSnapshot::new(
            revision.to_vec(),
            Some(function_interface),
            vec![source_snapshot_call_interface(
                revision, 0x401000, 0, 0x5000,
            )],
        )
        .expect("source snapshot")
        .with_conventions(x86_64_result_conventions()),
    );
    let mut blocks = direct_call_return_blocks(0x401000, 0x5000);
    blocks[0].ops[1] = r2il::R2ILOp::Return {
        target: r2il::Varnode::register(0x30, 8),
    };
    let arch = x86_64_result_arch();
    let request = EngineAnalyzeRequest::full_semantics_from_input(EngineAnalyzeRequestInput {
        function_name: "sym.snapshot".to_string(),
        function_addr: 0x401000,
        blocks,
        arch: Some(arch),
        source_snapshot: Some(snapshot.clone()),
        semantic_metadata_enabled: false,
        ptr_bits: Some(64),
        parsed_context: r2types::ParsedExternalContext::default(),
        include_interproc_summary_set: false,
    });
    assert!(Arc::ptr_eq(
        request.source_snapshot.as_ref().expect("request snapshot"),
        &snapshot
    ));

    let response = EngineSession::new()
        .analyze(request)
        .expect("snapshot-backed analysis");
    let context = response.artifact.ssa_func().machine_context();
    assert_eq!(
        context
            .function_interface()
            .expect("authoritative function interface")
            .revision_identity(),
        revision
    );
    let abi = context.abi_model();
    assert!(
        abi.return_boundary_is_coherent()
            && abi.argument_placement_is_coherent()
            && abi.frame_geometry_is_coherent()
            && abi.machine_carriers_are_coherent(),
        "authoritative source context must remain coherent: {context:#?}"
    );
    assert_eq!(context.call_site_interfaces().len(), 1);
    assert!(
        response
            .artifact
            .ssa_func()
            .facts()
            .boundaries
            .calls
            .values()
            .next()
            .expect("authoritative call boundary")
            .complete
    );
}

#[test]
fn absent_source_snapshot_refuses_before_ssa_construction() {
    let blocks = const_return_blocks(0x401000, 0);
    let arch = x86_64_result_arch();
    let session = EngineSession::new();
    let request = EngineAnalyzeRequest::full_semantics_from_input(EngineAnalyzeRequestInput {
        function_name: "sym.no_snapshot".to_string(),
        function_addr: 0x401000,
        blocks,
        arch: Some(arch),
        source_snapshot: None,
        semantic_metadata_enabled: false,
        ptr_bits: Some(64),
        parsed_context: r2types::ParsedExternalContext::default(),
        include_interproc_summary_set: false,
    });

    let refusal = session
        .analyze_checked(request)
        .expect_err("missing source snapshot must refuse");
    assert_eq!(refusal.reason, Unrendered::NoSnapshot);
    assert_eq!(
        refusal.reason.to_string(),
        "engine analysis requires an immutable source snapshot"
    );
    assert_eq!(refusal.to_string(), refusal.reason.to_string());
    assert_eq!(refusal.phase, EnginePhase::SnapshotContext);
}

#[test]
fn request_assumptions_produce_one_shared_semantic_artifact() {
    let arch = x86_64_exact_rdi_arch();
    let mut block = R2ILBlock::new(0x401000, 4);
    block.push(r2il::R2ILOp::Copy {
        dst: r2il::Varnode::unique(0, 8),
        src: r2il::Varnode::register(0x10, 8),
    });
    block.push(r2il::R2ILOp::Return {
        target: r2il::Varnode::unique(0, 8),
    });
    let parsed_context = r2types::ParsedExternalContext {
        assumptions: r2ssa::AssumptionSet::new(vec![register_assumption("rdi-seven", "RDI", 7)]),
        ..r2types::ParsedExternalContext::default()
    };
    let response = EngineSession::new()
        .analyze_checked(EngineAnalyzeRequest {
            function_name: "sym.assumed".to_string(),
            function_addr: 0x401000,
            blocks: vec![block],
            arch: Some(arch),
            source_snapshot: Some(exact_rdi_test_source_snapshot("sym.assumed/rev1")),
            trusted_ssa: None,
            callee_facts: Vec::new(),
            declared_signatures: Vec::new(),
            ptr_bits: 64,
            semantic_metadata_enabled: false,
            parsed_context,
            semantic_mode: EngineSemanticMode::Optional,
            include_interproc_summary_set: true,
            execution: EngineExecutionControl::default(),
        })
        .expect("assumption-conditioned analysis");

    assert!(response.artifact.trusted_ssa.is_none());
    let usage = &response.artifact.ssa_func().facts().assumption_usage;
    assert_eq!(usage.applied.len(), 1);
    assert!(usage.conflicts.is_empty());
}

/// What a call does on the result arch: rax clobbered, rsp and rip preserved.
fn x86_64_result_conventions() -> r2ssa::Conventions {
    let storage = |offset| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    r2source::convention::testing::model(r2ssa::ConventionId::SysVAmd64)
        .killed([storage(0)])
        .preserved([storage(0x28), storage(0x30)])
        .conventions()
}

fn x86_64_result_arch() -> r2ssa::Arch {
    r2ssa::Arch::new(x86_64_result_arch_spec())
}

fn x86_64_result_arch_spec() -> r2il::ArchSpec {
    let mut arch = r2il::ArchSpec::new("x86-64");
    arch.addr_size = 8;
    arch.set_memory_endianness(r2il::Endianness::Little);
    for (name, offset) in [("rax", 0), ("rsp", 0x28), ("rip", 0x30)] {
        let storage = r2il::RegisterStorage { offset, size: 8 };
        arch.add_register(r2il::RegisterDef::new(name, offset, 8));
        arch.register_projections.push(r2il::RegisterProjection {
            written: storage,
            disposition: r2il::RegisterProjectionDisposition::Bound {
                carrier: storage,
                slice: r2il::RegisterBitSlice {
                    lsb_bit_offset: 0,
                    size_bits: 64,
                },
            },
        });
    }
    arch
}

fn x86_64_exact_rdi_arch() -> r2ssa::Arch {
    r2ssa::Arch::new(x86_64_exact_rdi_arch_spec())
}

fn x86_64_exact_rdi_arch_spec() -> r2il::ArchSpec {
    let mut arch = x86_64_result_arch_spec();
    arch.add_register(r2il::RegisterDef::new("rdi", 0x10, 8));
    arch
}

/// A render target is the lifted machine's identity and width, whatever the name.
#[test]
fn a_render_target_is_the_machines_identity_and_width() {
    let mut arch = r2il::ArchSpec::new("amd64");
    arch.addr_size = 8;
    let requested = EngineRenderTarget::for_arch(Some(&r2ssa::Arch::from(arch.clone())), 64);
    assert_eq!(requested.architecture, "amd64");
    assert_eq!(requested.ptr_bits, 64);

    let prepared = r2ssa::SsaArtifact::for_decompile(
        &const_return_blocks(0x401000, 0),
        Some(&r2ssa::Arch::from(arch)),
    )
    .expect("prepared");
    assert_eq!(EngineRenderTarget::for_prepared(&prepared), Some(requested));
    assert!(
        EngineRenderTarget::for_arch(None, 32)
            .architecture
            .is_empty()
    );
}

#[test]
fn analyze_request_builders_own_semantic_mode_selection() {
    let parts = EngineAnalyzeRequestParts {
        function_name: "sym.builder".to_string(),
        function_addr: 0x401000,
        blocks: const_return_blocks(0x401000, 0),
        arch: None,
        source_snapshot: Some(test_source_snapshot("sym.builder/rev1")),
        ptr_bits: 64,
        semantic_metadata_enabled: false,
        parsed_context: r2types::ParsedExternalContext::default(),
        include_interproc_summary_set: true,
    };

    let full = EngineAnalyzeRequest::full_semantics(parts.clone());
    assert!(matches!(full.semantic_mode, EngineSemanticMode::Full));

    let compile_missing = EngineAnalyzeRequest::from_compile_missing_semantics(parts.clone(), true);
    assert!(matches!(
        compile_missing.semantic_mode,
        EngineSemanticMode::Full
    ));

    let optional = EngineAnalyzeRequest::from_compile_missing_semantics(parts, false);
    assert!(matches!(
        optional.semantic_mode,
        EngineSemanticMode::Optional
    ));
}

#[test]
fn analyze_request_input_builder_owns_parts_and_pointer_width() {
    let mut arch = r2il::ArchSpec::new("x86");
    arch.addr_size = 4;
    let input = EngineAnalyzeRequestInput {
        function_name: "sym.input_builder".to_string(),
        function_addr: 0x402000,
        blocks: const_return_blocks(0x402000, 0),
        arch: Some(arch.into()),
        source_snapshot: Some(test_source_snapshot("sym.input_builder/rev1")),
        ptr_bits: None,
        semantic_metadata_enabled: true,
        parsed_context: r2types::ParsedExternalContext::default(),
        include_interproc_summary_set: true,
    };

    let full = EngineAnalyzeRequest::full_semantics_from_input(input.clone());
    assert_eq!(full.ptr_bits, 32);
    assert!(matches!(full.semantic_mode, EngineSemanticMode::Full));
    assert_eq!(full.function_name, "sym.input_builder");

    let explicit = EngineAnalyzeRequest::from_input_with_compile_missing_semantics(
        EngineAnalyzeRequestInput {
            ptr_bits: Some(64),
            ..input
        },
        false,
    );
    assert_eq!(explicit.ptr_bits, 64);
    assert!(matches!(
        explicit.semantic_mode,
        EngineSemanticMode::Optional
    ));
}

#[test]
fn interproc_summary_build_uses_only_trusted_callee_bodies() {
    let root_addr = 0x401000;
    let helper_addr = 0x402000;
    let root_blocks = const_return_blocks(root_addr, 0);
    let helper_blocks = const_return_blocks(helper_addr, 1);
    let mut arch = r2il::ArchSpec::new("x86-64");
    arch.add_register(r2il::RegisterDef::new("rax", 0, 8));
    arch.add_register(r2il::RegisterDef::new("rdi", 8, 8));
    arch.add_register(r2il::RegisterDef::new("rip", 16, 8));
    arch.add_register(r2il::RegisterDef::new("rsp", 24, 8));
    let storage = |offset| r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    let interface = r2ssa::SourceFunctionInterface::new_exact(
        b"interproc-owner/rev1".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [r2ssa::SourceAbiParameterSpec::new(
            0,
            storage(8),
            r2source::SourceSlot::integer(0),
        )],
        r2ssa::SourceFunctionReturn::Register {
            storage: storage(0),
        },
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(storage(16)))
    .and_then(|interface| interface.with_stack_pointer_storage(storage(24)))
    .expect("exact interproc interface");
    let root_prepared = Arc::new(
        r2ssa::SsaArtifact::for_decompile_with_interface(
            &root_blocks,
            Some(&r2ssa::Arch::from(arch.clone())),
            interface.clone(),
        )
        .expect("root prepared"),
    );
    let helper_prepared = Arc::new(
        r2ssa::SsaArtifact::for_decompile_with_interface(
            &helper_blocks,
            Some(&r2ssa::Arch::from(arch.clone())),
            interface,
        )
        .expect("helper prepared"),
    );
    let analysis = EngineAnalysis::from_prepared_ssa(Arc::clone(&root_prepared));
    // A body that is not source-owned is refused when its contribution is
    // derived, which is before a caller can consult it at all.
    let solve = |callees: &[Arc<r2ssa::SsaArtifact>]| {
        let summaries = callees
            .iter()
            .map(|callee| {
                r2ssa::PreparedCalleeSummary::derive(
                    r2ssa::InterprocFunctionId(callee.function().entry),
                    callee,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        build_prepared_interproc_summary_set(InterprocSummaryBuildInput {
            analysis: &analysis,
            callee_summaries: &summaries,
        })
    };

    assert_eq!(
        solve(&[helper_prepared]).expect_err("manual helper must not become source evidence"),
        r2ssa::PreparedInterprocSummaryError::ManualFunction
    );

    let root_only = solve(&[]).expect("root-only prepared summary set");
    assert_eq!(root_only.report().diagnostics.scope_size, 1);
    assert!(
        !root_only
            .report()
            .summaries
            .contains_key(&r2ssa::InterprocFunctionId(helper_addr))
    );
}

#[test]
fn analyze_reports_planning_time() {
    let session = EngineSession::new();
    let request = EngineAnalyzeRequest {
        function_name: "sym.zero".to_string(),
        function_addr: 0x401000,
        blocks: const_return_blocks(0x401000, 0),
        arch: Some(x86_64_result_arch()),
        source_snapshot: Some(exact_empty_test_source_snapshot("sym.zero/analyze/rev1")),
        trusted_ssa: None,
        callee_facts: Vec::new(),
        declared_signatures: Vec::new(),
        ptr_bits: 64,
        semantic_metadata_enabled: false,
        parsed_context: r2types::ParsedExternalContext::default(),
        semantic_mode: EngineSemanticMode::Full,
        include_interproc_summary_set: true,
        execution: EngineExecutionControl::default(),
    };
    let response = session
        .analyze_checked(request)
        .unwrap_or_else(|error| panic!("analysis should succeed: {error:?}"));

    assert!(response.metrics.planning_time > Duration::default());
    assert_eq!(response.metrics.phase_timings.len(), EnginePhase::ALL.len());
    assert_eq!(
        response
            .metrics
            .phase_timings
            .iter()
            .map(|timing| timing.phase)
            .collect::<Vec<_>>(),
        EnginePhase::ALL
    );
    assert_eq!(
        response.metrics.phase_timings[2].status,
        EnginePhaseStatus::Executed
    );

    let decompiled = session.decompile_function(EngineFunctionDecompileRequest {
        analysis: EngineAnalyzeRequest::full_semantics_from_input(EngineAnalyzeRequestInput {
            function_name: "sym.zero".to_string(),
            function_addr: 0x401000,
            blocks: const_return_blocks(0x401000, 0),
            arch: Some(x86_64_result_arch()),
            source_snapshot: Some(exact_empty_test_source_snapshot("sym.zero/decompile/rev1")),
            ptr_bits: Some(64),
            semantic_metadata_enabled: false,
            parsed_context: r2types::ParsedExternalContext::default(),
            include_interproc_summary_set: true,
        }),
    });
    assert_eq!(
        decompiled.metrics.phase_timings.len(),
        EnginePhase::ALL.len()
    );
    assert_eq!(
        decompiled.metrics.phase_timings[10].status,
        EnginePhaseStatus::NotExecuted,
        "FFI conversion is outside the engine measurement boundary"
    );
}

impl EngineSession {
    /// Seal one request and render its C, as `pdd` does.
    fn decompile_function(
        &self,
        request: EngineFunctionDecompileRequest,
    ) -> EngineDecompileResponse {
        let execution = request.analysis.execution.clone();
        match self.seal_function(request) {
            Ok(sealed) => self.render_sealed(&sealed, &execution),
            Err(refused) => *refused,
        }
    }
}

/// A decompile's analysis of `blocks` under a fresh snapshot, as a trusted artifact's would run.
fn test_decompile_analysis(function_name: &str, blocks: Vec<R2ILBlock>) -> EngineAnalyzeRequest {
    EngineAnalyzeRequest::full_semantics_from_input(EngineAnalyzeRequestInput {
        function_name: function_name.to_string(),
        function_addr: blocks.first().map_or(0, |block| block.addr),
        blocks,
        arch: None,
        source_snapshot: Some(test_source_snapshot(&format!("{function_name}/rev1"))),
        ptr_bits: Some(64),
        semantic_metadata_enabled: false,
        parsed_context: r2types::ParsedExternalContext::default(),
        include_interproc_summary_set: true,
    })
}

fn controlled_ssa_test_request(
    function_name: &str,
    blocks: Vec<R2ILBlock>,
) -> EngineAnalyzeRequest {
    EngineAnalyzeRequest::full_semantics_from_input(EngineAnalyzeRequestInput {
        function_name: function_name.to_string(),
        function_addr: blocks.first().map(|block| block.addr).unwrap_or(0),
        blocks,
        arch: None,
        source_snapshot: Some(test_source_snapshot(&format!(
            "{function_name}/controlled/rev1"
        ))),
        semantic_metadata_enabled: false,
        ptr_bits: Some(64),
        parsed_context: r2types::ParsedExternalContext::default(),
        include_interproc_summary_set: false,
    })
}

fn controlled_r2dec_sealed() -> SealedFunctionAnalysis {
    let mut block = R2ILBlock::new(0x614000, 4);
    block.push(r2il::R2ILOp::Copy {
        dst: r2il::Varnode::register(0, 8),
        src: r2il::Varnode::constant(7, 8),
    });
    block.push(r2il::R2ILOp::Return {
        target: r2il::Varnode::register(0x30, 8),
    });
    let blocks = vec![block];
    let interface = r2ssa::SourceFunctionInterface::new_exact(
        b"controlled-r2dec-source".to_vec(),
        r2source::ConventionId::SysVAmd64,
        std::iter::empty::<r2ssa::SourceAbiParameterSpec>(),
        r2ssa::SourceFunctionReturn::Register {
            storage: r2ssa::CanonicalStorageId {
                space: r2ssa::CanonicalStorageSpace::Register,
                offset: 0,
                size: 8,
            },
        },
        std::iter::empty::<r2ssa::SourceStackSlotSpec>(),
    )
    .and_then(|interface| {
        interface.with_stack_pointer_storage(r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 0x28,
            size: 8,
        })
    })
    .and_then(|interface| {
        interface.with_return_address_storage(r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 0x30,
            size: 8,
        })
    })
    .expect("exact controlled r2dec interface");
    let prepared = Arc::new(
        r2ssa::SsaArtifact::for_decompile_with_interface(
            &blocks,
            Some(&x86_64_result_arch()),
            interface,
        )
        .expect("prepared render SSA")
        .with_name("sym.r2dec_controlled"),
    );
    let type_analysis = r2types::build_source_owned_type_analysis(
        r2types::TypeAnalysisRequest::new(prepared, r2types::ParsedExternalContext::default())
            .expect("coherent test owner request"),
    )
    .expect("source-owned test facts");
    let source_owned_facts = type_analysis
        .finalize_for_decompile()
        .expect("a sealed controlled r2dec analysis");
    SealedFunctionAnalysis {
        function_name: "sym.r2dec_controlled".to_string(),
        source_owned_facts,
        trusted_ssa: None,
        render_target: EngineRenderTarget {
            architecture: "x86-64".to_string(),
            ptr_bits: 64,
        },
        metrics: EngineMetrics::default(),
        import_stub: None,
    }
}

/// Its C, asked under a fresh control.
fn render_request(sealed: &SealedFunctionAnalysis) -> EngineDecompileRequest<'_> {
    EngineDecompileRequest {
        sealed,
        execution: EngineExecutionControl::default(),
    }
}

#[derive(Default)]
struct CountingRenderControl {
    polls: Cell<usize>,
}

impl r2ssa::SsaWorkControl for CountingRenderControl {
    fn poll(&self) -> Result<(), r2ssa::SsaExecutionStopReason> {
        self.polls.set(self.polls.get().saturating_add(1));
        Ok(())
    }
}

struct StopRenderAtPoll {
    polls: Cell<usize>,
    stop_at: usize,
    reason: r2ssa::SsaExecutionStopReason,
}

impl StopRenderAtPoll {
    fn new(stop_at: usize, reason: r2ssa::SsaExecutionStopReason) -> Self {
        Self {
            polls: Cell::new(0),
            stop_at,
            reason,
        }
    }
}

impl r2ssa::SsaWorkControl for StopRenderAtPoll {
    fn poll(&self) -> Result<(), r2ssa::SsaExecutionStopReason> {
        let polls = self.polls.get().saturating_add(1);
        self.polls.set(polls);
        if polls >= self.stop_at {
            Err(self.reason)
        } else {
            Ok(())
        }
    }
}

/// The renderer polls while it writes the control and once more to render the certified body.
#[test]
fn inner_stops_map_to_engine_refusals_and_keep_exact_audits() {
    inner_stops_keep_exact_audits(&[EnginePhase::Structuring, EnginePhase::Rendering]);
}

/// The first poll whose stop refuses each phase, stopping at every poll in turn.
fn first_stop_in_each_phase(
    session: &EngineSession,
    request: &EngineDecompileRequest<'_>,
    total_polls: usize,
    phases: &[EnginePhase],
) -> FxHashMap<EnginePhase, usize> {
    let mut observed = FxHashMap::default();
    for stop_at in 1..=total_polls {
        let stop = StopRenderAtPoll::new(stop_at, r2ssa::SsaExecutionStopReason::Cancelled);
        let response = session.decompile_with_r2dec_control(request.clone(), &stop);
        let phase = (phases.iter().copied())
            .find(|phase| {
                response.metrics.phase_timings.iter().any(|timing| {
                    timing.phase == *phase && timing.status == EnginePhaseStatus::Refused
                })
            })
            .expect("stopped render must mark one render phase refused");
        observed.entry(phase).or_insert(stop_at);
    }
    observed
}

/// A stop at each poll refuses the phase the pipeline polled in, and only that one: each phase in
/// `polled` is reached by some poll, and no other is.
fn inner_stops_keep_exact_audits(polled: &[EnginePhase]) {
    let session = EngineSession::new();
    let sealed = controlled_r2dec_sealed();
    let request = render_request(&sealed);
    let counting = CountingRenderControl::default();
    let controlled = session.decompile_with_r2dec_control(request.clone(), &counting);
    assert!(
        controlled.output.text().contains("return"),
        "the engine path must render the same exact fixture: {}",
        controlled.output
    );
    assert_ne!(
        controlled.effect_obligations(),
        EffectObligationAudit::NOT_RUN,
        "the completed native render must retain its exact effect audit"
    );
    assert!(
        controlled.output.function().is_some(),
        "the exact fixture must not be refused: {}",
        controlled.output
    );
    let completed_effect_obligations = controlled.effect_obligations();
    let total_polls = counting.polls.get();
    assert!(total_polls > 3, "r2dec pipeline must expose inner polls");

    // The phases a render stop can land in, in the order they run; which a pipeline polls in is its own.
    let render_phases = [
        EnginePhase::Normalization,
        EnginePhase::Structuring,
        EnginePhase::Rendering,
    ];
    let mut observed = first_stop_in_each_phase(&session, &request, total_polls, &render_phases);
    // The last poll stops the rendering itself, after everything before it completed.
    observed.insert(EnginePhase::Rendering, total_polls);
    let reached = render_phases
        .into_iter()
        .filter(|phase| observed.contains_key(phase))
        .collect::<Vec<_>>();
    assert_eq!(reached, polled, "polls={total_polls}: {observed:?}");

    for &phase in polled {
        let stop_at = observed[&phase];
        let reason = if phase == EnginePhase::Rendering {
            r2ssa::SsaExecutionStopReason::DeadlineExceeded
        } else {
            r2ssa::SsaExecutionStopReason::Cancelled
        };
        let stop = StopRenderAtPoll::new(stop_at, reason);
        let response = session.decompile_with_r2dec_control(request.clone(), &stop);
        let expected_reason = match reason {
            r2ssa::SsaExecutionStopReason::Cancelled => {
                format!("engine request cancelled during {} phase", phase.as_str())
            }
            r2ssa::SsaExecutionStopReason::DeadlineExceeded => format!(
                "engine request deadline exceeded during {} phase",
                phase.as_str()
            ),
        };
        assert_eq!(response.metrics.phase_timings.len(), EnginePhase::ALL.len());
        assert!(response.metrics.phase_timings.iter().any(|timing| {
            timing.phase == phase && timing.status == EnginePhaseStatus::Refused
        }));
        assert_eq!(
            response
                .metrics
                .phase_timings
                .iter()
                .filter(|timing| timing.status == EnginePhaseStatus::Refused)
                .count(),
            1,
            "only the interrupted phase is refused"
        );
        // Each render phase before the stopped one completed, and none after it ran.
        let order = |of: EnginePhase| render_phases.iter().position(|p| *p == of);
        let status = |of: EnginePhase| match order(of).cmp(&order(phase)) {
            std::cmp::Ordering::Less => EnginePhaseStatus::Folded,
            std::cmp::Ordering::Equal => EnginePhaseStatus::Refused,
            std::cmp::Ordering::Greater => EnginePhaseStatus::NotExecuted,
        };
        let normalization_status = status(EnginePhase::Normalization);
        let structuring_status = status(EnginePhase::Structuring);
        assert_eq!(
            response.metrics.phase_timings[EnginePhase::Normalization as usize].status,
            normalization_status
        );
        assert_eq!(
            response.metrics.phase_timings[EnginePhase::Structuring as usize].status,
            structuring_status
        );
        assert_eq!(
            response.metrics.phase_timings[EnginePhase::FfiConversion as usize].status,
            EnginePhaseStatus::NotExecuted
        );
        let refused = match &response.output {
            EngineRendering::Listing { reason, .. } => Some(reason.to_string()),
            EngineRendering::Function(_) => None,
        };
        // The stop is typed on the response, a body kept or not (D777).
        let typed = ExecutionStop {
            cause: reason,
            phase,
            during: true,
        };
        if phase == EnginePhase::Rendering {
            assert_eq!(
                response.stopped,
                Some(typed),
                "the kept body says it stopped"
            );
            assert_eq!(response.effect_obligations(), completed_effect_obligations);
            assert!(
                !response.output.text().trim().is_empty(),
                "the stopped render retains the partial output it reached"
            );
            assert_eq!(
                refused, None,
                "the body reached is kept: {}",
                response.output
            );
        } else {
            assert_eq!(
                response.effect_obligations(),
                EffectObligationAudit::NOT_RUN
            );
            assert_eq!(refused, Some(expected_reason));
            assert_eq!(
                response.stopped, None,
                "a refusal renders no body to have stopped"
            );
            assert!(matches!(
                &response.output,
                EngineRendering::Listing { reason: Unrendered::Stopped(stop), .. } if *stop == typed
            ));
            assert!(response.output.text().starts_with("/* r2sleigh refused"));
            assert!(!response.output.text().contains("() {"));
        }
    }
}

#[test]
fn r2dec_stop_mapping_preserves_all_decompiler_phases_and_reasons() {
    // Each renderer phase maps to its engine phase, with the reason spelled and the ledger kept.
    for (decompile_phase, engine_phase) in [
        (
            r2dec::DecompileWorkPhase::Structuring,
            EnginePhase::Structuring,
        ),
        (r2dec::DecompileWorkPhase::Rendering, EnginePhase::Rendering),
    ] {
        for reason in [
            r2ssa::SsaExecutionStopReason::Cancelled,
            r2ssa::SsaExecutionStopReason::DeadlineExceeded,
        ] {
            let mapped = engine_render_stop_from_decompiler(
                r2dec::DecompileExecutionStop::new(decompile_phase, reason),
                Some(stop_test_ledger()),
            );
            let counted = effect_obligations_of((*mapped.obligation_ledger).as_ref());
            assert_eq!(mapped.phase, engine_phase);
            assert_eq!(counted.total, 11);
            assert_eq!(counted.rendered, 6);
            assert_eq!(counted.justified_elision, 2);
            assert_eq!(counted.refused, 1);
            assert_eq!(counted.unaccounted, 2);
            assert_eq!(counted.conflicts, 1);
            // The columns account for every obligation, which a hand-written
            // audit could get wrong and a ledger cannot.
            assert_eq!(
                counted.total,
                counted.rendered
                    + counted.justified_elision
                    + counted.refused
                    + counted.gapped
                    + counted.unaccounted
            );
            assert!(mapped.normalization_completed);
            assert_eq!(
                mapped.structuring_completed,
                matches!(decompile_phase, r2dec::DecompileWorkPhase::Rendering)
            );
            match reason {
                r2ssa::SsaExecutionStopReason::Cancelled => {
                    assert_eq!(
                        mapped.reason.to_string(),
                        format!(
                            "engine request cancelled during {} phase",
                            engine_phase.as_str()
                        )
                    );
                }
                r2ssa::SsaExecutionStopReason::DeadlineExceeded => {
                    assert_eq!(
                        mapped.reason.to_string(),
                        format!(
                            "engine request deadline exceeded during {} phase",
                            engine_phase.as_str()
                        )
                    );
                }
            }
        }
    }
}

/// A function at 0x401000 of sixteen operations, each storing to memory,
/// whose obligations the ledger tests name by place.
fn ledger_test_artifact() -> r2ssa::SsaArtifact {
    let mut block = r2il::R2ILBlock::new(0x401000, 4);
    for index in 0..16u64 {
        block.push(r2il::R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::constant(0x500000 + index * 8, 8),
            val: r2il::Varnode::constant(index, 8),
        });
    }
    block.push(r2il::R2ILOp::Return {
        target: r2il::Varnode::constant(0, 8),
    });
    r2ssa::SsaArtifact::raw(&[block], None).expect("ledger test artifact")
}

/// The memory-write obligation of operation `index` of that function.
fn ledger_test_obligation(
    artifact: &r2ssa::SsaArtifact,
    index: usize,
) -> r2ssa::SemanticObligationId {
    let op = artifact
        .named_block(0x401000)
        .and_then(|block| block.op_id(index))
        .expect("the test operation");
    r2ssa::SemanticObligationId {
        instruction: r2ssa::CanonicalInstructionId {
            block_addr: 0x401000,
            site: r2ssa::CanonicalInstructionSite::Op(op),
        },
        kind: r2ssa::SemanticObligationKind::ObservableMemoryWrite,
        component: r2ssa::SemanticObligationComponent::Whole,
    }
}

/// Eleven obligations: six rendered, two elided, one refused, one of the
/// rendered with a conflicting second answer, and two nothing spoke about.
fn stop_test_ledger() -> r2dec::ledger::ObligationLedger {
    let artifact = ledger_test_artifact();
    let ids = (0..11)
        .map(|index| ledger_test_obligation(&artifact, index))
        .collect::<Vec<_>>();
    let mut ledger = r2dec::ledger::ObligationLedger::over(ids.iter().copied(), artifact.graph());
    let rendered = r2dec::ledger::Outcome::Rendered;
    for id in &ids[..5] {
        ledger.record(*id, rendered);
    }
    for id in &ids[5..7] {
        ledger.record(
            *id,
            r2dec::ledger::Outcome::Elided(r2dec::ledger::ElisionReason::StackFrame),
        );
    }
    ledger.record(ids[7], r2dec::ledger::Outcome::Refused);
    ledger.record(ids[8], rendered);
    ledger.record_conflict(ids[8]);
    ledger
}

#[test]
fn refused_effect_obligations_produce_a_typed_engine_refusal() {
    // The ledger is the fact the refusal is read from, so the test builds
    // one that closes to two refusals, one unaccounted and one conflict.
    let artifact = ledger_test_artifact();
    let ids = (7..16)
        .map(|index| ledger_test_obligation(&artifact, index))
        .collect::<Vec<_>>();
    let mut ledger = r2dec::ledger::ObligationLedger::over(ids.iter().copied(), artifact.graph());
    ledger.record(ids[0], r2dec::ledger::Outcome::Refused);
    ledger.record(ids[1], r2dec::ledger::Outcome::Refused);
    ledger.record(
        ids[2],
        r2dec::ledger::Outcome::Elided(r2dec::ledger::ElisionReason::StackFrame),
    );
    for id in &ids[3..7] {
        ledger.record(*id, r2dec::ledger::Outcome::Rendered);
    }
    ledger.record(ids[7], r2dec::ledger::Outcome::Rendered);
    ledger.record_conflict(ids[7]);
    let obligation_ledger = Some(ledger);
    let effect_obligations = effect_obligations_of(obligation_ledger.as_ref());
    assert!(
        refuses_effects(effect_obligations),
        "refused effects must refuse the native engine outcome"
    );
    let reason = Unrendered::Effects {
        audit: Box::new(effect_obligations),
        frame: None,
    };
    assert_eq!(
        reason.to_string(),
        "native effect obligations refused: 2 refused (memory-write at 0x401000:op:7), 1 unaccounted (memory-write at 0x401000:op:15), 1 conflicts (memory-write at 0x401000:op:14)"
    );
    let render_time = Duration::from_micros(17);
    let mut metrics = EngineMetrics::default();
    metrics.record_phase(
        EnginePhase::Rendering,
        EnginePhaseStatus::Refused,
        render_time,
    );
    let sentinel_facts = std::sync::Arc::new(FunctionFacts::default());
    let response = refused_decompile_response_with_metrics_and_audits(
        "sym.effect_refusal",
        reason.clone(),
        metrics,
        Some(std::sync::Arc::clone(&sentinel_facts)),
        obligation_ledger,
    );

    assert_eq!(response.effect_obligations(), effect_obligations);
    assert_eq!(
        response.metrics.phase_timings[EnginePhase::Rendering as usize].status,
        EnginePhaseStatus::Refused
    );
    assert!(matches!(
        &response.output,
        EngineRendering::Listing { reason: refused, .. } if *refused == reason
    ));
    assert!(response.output.text().starts_with("/* r2sleigh refused"));
    assert!(!refuses_effects(EffectObligationAudit::NOT_RUN));
    assert!(
        std::sync::Arc::ptr_eq(&response.function_facts, &sentinel_facts),
        "a late effect refusal retains the function facts it was handed"
    );
    assert!(
        refuses_effects(EffectObligationAudit {
            disposition: EffectObligationDisposition::Admitted,
            total: 1,
            rendered: 0,
            justified_elision: 0,
            refused: 1,
            gapped: 0,
            unaccounted: 0,
            conflicts: 0,
            refused_obligation: None,
            unaccounted_obligation: None,
            conflicting_obligation: None,
        }),
        "nonzero refusal counts fail closed independently of disposition"
    );
    let admitted = EffectObligationAudit {
        disposition: EffectObligationDisposition::Admitted,
        total: 1,
        rendered: 0,
        justified_elision: 0,
        refused: 0,
        gapped: 0,
        unaccounted: 0,
        conflicts: 0,
        refused_obligation: None,
        unaccounted_obligation: None,
        conflicting_obligation: None,
    };
    assert!(!refuses_effects(admitted));
    for audit in [
        EffectObligationAudit {
            unaccounted: 1,
            ..admitted
        },
        EffectObligationAudit {
            conflicts: 1,
            ..admitted
        },
    ] {
        assert!(refuses_effects(audit), "each count fails closed alone");
    }
}

fn analyze_with_injected_ssa_control<C: r2ssa::SsaWorkControl + ?Sized>(
    session: &EngineSession,
    request: EngineAnalyzeRequest,
    control: &C,
) -> Result<EngineAnalyzeResponse, EngineExecutionRefusal> {
    let started = Instant::now();
    let mut metrics = EngineMetrics::default();
    poll_engine_execution(&request.execution, EnginePhase::SnapshotContext, &metrics)?;
    let phase_started = Instant::now();
    metrics.record_phase(
        EnginePhase::SnapshotContext,
        EnginePhaseStatus::Executed,
        phase_started.elapsed(),
    );
    session.analyze_with_ssa_control(request, started, metrics, control)
}

enum SsaPollTrigger {
    Cancel(EngineCancellationToken),
    Stop(r2ssa::SsaExecutionStopReason),
}

struct DeterministicSsaControl {
    polls: Cell<usize>,
    stop_at: usize,
    trigger: SsaPollTrigger,
    downstream: Option<r2ssa::SsaExecutionControl>,
}

impl r2ssa::SsaWorkControl for DeterministicSsaControl {
    fn poll(&self) -> Result<(), r2ssa::SsaExecutionStopReason> {
        let polls = self.polls.get() + 1;
        self.polls.set(polls);
        if polls == self.stop_at {
            match &self.trigger {
                SsaPollTrigger::Cancel(cancellation) => cancellation.cancel(),
                SsaPollTrigger::Stop(reason) => return Err(*reason),
            }
        }
        self.downstream
            .as_ref()
            .map_or(Ok(()), r2ssa::SsaWorkControl::poll)
    }
}

#[test]
fn analyze_checked_maps_mid_ssa_cancellation() {
    let session = EngineSession::new();
    let cancellation = EngineCancellationToken::default();
    let request =
        controlled_ssa_test_request("sym.ssa_cancelled", const_return_blocks(0x611000, 7))
            .with_cancellation(cancellation.clone());
    let control = DeterministicSsaControl {
        polls: Cell::new(0),
        stop_at: 10,
        trigger: SsaPollTrigger::Cancel(cancellation),
        downstream: Some(request.execution.ssa_execution_control()),
    };

    let refusal = analyze_with_injected_ssa_control(&session, request, &control)
        .expect_err("mid-SSA cancellation must fail closed");

    assert_eq!(control.polls.get(), 10);
    assert_eq!(refusal.phase, EnginePhase::Ssa);
    assert_eq!(
        refusal.reason.to_string(),
        "engine request cancelled during ssa phase"
    );
    assert_eq!(
        refusal.metrics.phase_timings[EnginePhase::Ssa as usize].status,
        EnginePhaseStatus::Refused
    );
}

#[test]
fn analyze_checked_maps_mid_ssa_deadline() {
    let session = EngineSession::new();
    let request = controlled_ssa_test_request("sym.ssa_deadline", const_return_blocks(0x612000, 9));
    let control = DeterministicSsaControl {
        polls: Cell::new(0),
        stop_at: 10,
        trigger: SsaPollTrigger::Stop(r2ssa::SsaExecutionStopReason::DeadlineExceeded),
        downstream: None,
    };

    let refusal = analyze_with_injected_ssa_control(&session, request, &control)
        .expect_err("mid-SSA deadline must fail closed");

    assert_eq!(control.polls.get(), 10);
    assert_eq!(refusal.phase, EnginePhase::Ssa);
    assert_eq!(
        refusal.reason.to_string(),
        "engine request deadline exceeded during ssa phase"
    );
    assert_eq!(
        refusal.metrics.phase_timings[EnginePhase::Ssa as usize].status,
        EnginePhaseStatus::Refused
    );
}

#[test]
fn analyze_checked_keeps_malformed_ssa_distinct_from_execution_stops() {
    let session = EngineSession::new();
    let request = controlled_ssa_test_request("sym.ssa_malformed", Vec::new());
    let refusal = session
        .analyze_checked(request)
        .expect_err("malformed SSA input must fail closed");

    assert_eq!(refusal.phase, EnginePhase::Ssa);
    assert_eq!(
        refusal.reason,
        Unrendered::Prepare(r2ssa::SsaPrepareError::MalformedInput)
    );
    assert_eq!(
        refusal.reason.to_string(),
        "malformed SSA source input during ssa phase"
    );
    assert_eq!(
        refusal.metrics.phase_timings[EnginePhase::Ssa as usize].status,
        EnginePhaseStatus::Refused
    );
}

#[test]
fn controlled_ssa_build_is_unchanged() {
    let blocks = const_return_blocks(0x613000, 11);
    let snapshot = test_source_snapshot("sym.ssa_same/rev1");
    let prepared = build_engine_analysis_from_parts("sym.ssa_same", &blocks, None, &snapshot)
        .expect("snapshot-backed analysis");
    let controlled = build_engine_analysis_from_parts_with_control(
        "sym.ssa_same",
        &blocks,
        None,
        &snapshot,
        &r2ssa::SsaExecutionControl::default(),
    )
    .expect("controlled analysis");
    assert_eq!(prepared.ssa_func.graph(), controlled.ssa_func.graph());
    assert_eq!(prepared.ssa_func.facts(), controlled.ssa_func.facts());
}

#[test]
fn engine_execution_control_translates_combined_ssa_control() {
    let cancellation = EngineCancellationToken::default();
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(30))
        .expect("future deadline");
    let execution =
        EngineExecutionControl::with_cancellation_and_deadline(cancellation.clone(), deadline);
    let ssa = execution.ssa_execution_control();
    assert_eq!(ssa.deadline(), Some(deadline));

    cancellation.cancel();
    assert_eq!(
        r2ssa::SsaWorkControl::poll(&ssa),
        Err(r2ssa::SsaExecutionStopReason::Cancelled)
    );
}

#[test]
fn analyze_checked_refuses_pre_cancelled_request_with_full_phase_report() {
    let cancellation = EngineCancellationToken::default();
    cancellation.cancel();
    let request = EngineAnalyzeRequest::full_semantics_from_input(EngineAnalyzeRequestInput {
        function_name: "sym.cancelled".to_string(),
        function_addr: 0x401000,
        blocks: const_return_blocks(0x401000, 0),
        arch: None,
        source_snapshot: Some(test_source_snapshot("sym.cancelled/rev1")),
        semantic_metadata_enabled: false,
        ptr_bits: Some(64),
        parsed_context: r2types::ParsedExternalContext::default(),
        include_interproc_summary_set: false,
    })
    .with_cancellation(cancellation);

    let refusal = EngineSession::new()
        .analyze_checked(request)
        .expect_err("pre-cancelled analysis must fail closed");
    assert_eq!(refusal.phase, EnginePhase::SnapshotContext);
    assert!(
        (refusal.reason.to_string()).contains("cancelled before snapshot_context"),
        "{}",
        refusal.reason
    );
    assert_eq!(refusal.metrics.phase_timings.len(), EnginePhase::ALL.len());
    assert!(
        refusal
            .metrics
            .phase_timings
            .iter()
            .all(|timing| timing.status == EnginePhaseStatus::Refused)
    );
}

#[test]
fn decompile_expired_deadline_returns_actionable_refusal_without_c() {
    let deadline = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .expect("deadline before now");
    let control = EngineExecutionControl::new(EngineCancellationToken::default(), Some(deadline));
    let analysis = test_decompile_analysis("sym.expired", const_return_blocks(0x401000, 0))
        .with_execution_control(control);
    let response =
        EngineSession::new().decompile_function(EngineFunctionDecompileRequest { analysis });
    assert!(
        response
            .output
            .text()
            .contains("deadline exceeded before snapshot_context")
    );
    assert!(!response.output.text().contains("uint64_t sym_expired"));
    assert!(matches!(
        &response.output,
        EngineRendering::Listing { reason: Unrendered::Stopped(stop), .. }
            if stop.cause == r2ssa::SsaExecutionStopReason::DeadlineExceeded
    ));
    assert_eq!(response.metrics.phase_timings.len(), EnginePhase::ALL.len());
    assert!(
        response
            .metrics
            .phase_timings
            .iter()
            .all(|timing| timing.status == EnginePhaseStatus::Refused)
    );
}

#[test]
fn cancellation_and_deadline_coexist_and_refuse_without_partial_c() {
    let cancellation = EngineCancellationToken::default();
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(30))
        .expect("future deadline");
    let control =
        EngineExecutionControl::with_cancellation_and_deadline(cancellation.clone(), deadline);
    let analysis = test_decompile_analysis("sym.combined", const_return_blocks(0x401000, 7))
        .with_execution_control(control);
    assert_eq!(analysis.execution.deadline(), Some(deadline));
    cancellation.cancel();

    let response =
        EngineSession::new().decompile_function(EngineFunctionDecompileRequest { analysis });

    assert!(
        response
            .output
            .text()
            .contains("cancelled before snapshot_context")
    );
    assert!(!response.output.text().contains("uint64_t sym_combined"));
}

#[test]
fn engine_owns_public_guard_fallback_comments() {
    let hostile_name = "sym.*/\r\nint forged(void)";
    let hostile_reason = "budget */\nreturn 7";
    let comment = artifact_guard_fallback_comment(hostile_name, hostile_reason);
    let body = comment
        .strip_suffix("*/")
        .expect("engine fallback must remain one closed comment");
    assert!(!body.contains("*/"), "comment closed early: {comment}");
    assert!(!comment.contains(['\r', '\n']));
    assert!(comment.contains("r2sleigh refused"));
    assert!(comment.contains("sym.* /  int forged(void)"));
    assert!(comment.contains("budget * / return 7"));
}

#[test]
fn decompile_function_uses_engine_summary_preprobe_without_plugin_policy() {
    let blocks = const_return_blocks(0x401000, 0);
    let parsed_context = r2types::ParsedExternalContext::default();
    let session = EngineSession::new();

    let response = session.decompile_function(EngineFunctionDecompileRequest {
        analysis: EngineAnalyzeRequest {
            function_name: "dbg.init_node".to_string(),
            function_addr: 0x401000,
            blocks,
            arch: None,
            source_snapshot: Some(test_source_snapshot("dbg.init_node/rev1")),
            trusted_ssa: None,
            callee_facts: Vec::new(),
            declared_signatures: Vec::new(),
            ptr_bits: 64,
            semantic_metadata_enabled: false,
            parsed_context,
            semantic_mode: EngineSemanticMode::Full,
            include_interproc_summary_set: true,
            execution: EngineExecutionControl::default(),
        },
    });

    assert!(response.output.text().contains("init_node"));
}

#[test]
fn decompile_function_uses_canonical_display_identity_without_raw_payloads() {
    let blocks = const_return_blocks(0x401000, 0);
    let parsed_context = r2types::ParsedExternalContext::default();
    let session = EngineSession::new();

    let response = session.decompile_function(EngineFunctionDecompileRequest {
        analysis: EngineAnalyzeRequest {
            function_name: "dbg.raw_name".to_string(),
            function_addr: 0x401000,
            blocks,
            arch: None,
            source_snapshot: Some(test_source_snapshot("dbg.raw_name/rev1")),
            trusted_ssa: None,
            callee_facts: Vec::new(),
            declared_signatures: Vec::new(),
            ptr_bits: 64,
            semantic_metadata_enabled: false,
            parsed_context,
            semantic_mode: EngineSemanticMode::Full,
            include_interproc_summary_set: true,
            execution: EngineExecutionControl::default(),
        },
    });

    assert!(
        !response.output.text().contains("rendered_name"),
        "decompile display identity must come from canonical analysis input: {}",
        response.output
    );
    assert!(
        response.output.text().contains("raw_name"),
        "canonical analysis name must remain the r2engine display identity: {}",
        response.output
    );
}

#[test]
fn decompile_function_does_not_invent_raw_payload_callee_names() {
    let blocks = direct_call_return_blocks(0x401000, 0x5000);
    let parsed_context = r2types::ParsedExternalContext::default();
    let session = EngineSession::new();

    let response = session.decompile_function(EngineFunctionDecompileRequest {
        analysis: EngineAnalyzeRequest {
            function_name: "sym.caller".to_string(),
            function_addr: 0x401000,
            blocks,
            arch: None,
            source_snapshot: Some(test_source_snapshot("sym.caller/rev1")),
            trusted_ssa: None,
            callee_facts: Vec::new(),
            declared_signatures: Vec::new(),
            ptr_bits: 64,
            semantic_metadata_enabled: false,
            parsed_context,
            semantic_mode: EngineSemanticMode::Full,
            include_interproc_summary_set: true,
            execution: EngineExecutionControl::default(),
        },
    });

    assert!(
        !response.output.text().contains("printf"),
        "uncertified raw callee names must not appear in rendered calls: {}",
        response.output
    );
}

#[test]
fn decompile_function_does_not_invent_raw_payload_strings() {
    let blocks = const_return_blocks(0x401000, 0x6000);
    let parsed_context = r2types::ParsedExternalContext::default();
    let session = EngineSession::new();

    let response = session.decompile_function(EngineFunctionDecompileRequest {
        analysis: EngineAnalyzeRequest {
            function_name: "sym.string_const".to_string(),
            function_addr: 0x401000,
            blocks,
            arch: None,
            source_snapshot: Some(test_source_snapshot("sym.string_const/rev1")),
            trusted_ssa: None,
            callee_facts: Vec::new(),
            declared_signatures: Vec::new(),
            ptr_bits: 64,
            semantic_metadata_enabled: false,
            parsed_context,
            semantic_mode: EngineSemanticMode::Full,
            include_interproc_summary_set: true,
            execution: EngineExecutionControl::default(),
        },
    });

    assert!(
        !response.output.text().contains("raw string payload"),
        "uncertified raw strings must not render as string literals: {}",
        response.output
    );
}

#[test]
fn phase_timing_reports_executed_phases_and_omits_the_rest() {
    let mut metrics = EngineMetrics::default();
    metrics.record_phase(
        EnginePhase::Ssa,
        EnginePhaseStatus::Executed,
        Duration::from_micros(4_000),
    );
    metrics.record_phase(
        EnginePhase::Rendering,
        EnginePhaseStatus::Executed,
        Duration::from_micros(11_500),
    );
    metrics.record_phase(
        EnginePhase::Types,
        EnginePhaseStatus::Folded,
        Duration::default(),
    );
    let comment = format_phase_timing(&metrics);
    assert_eq!(
        comment,
        "/* r2dec timing: measured=15500us work=0 ssa=4000us types=folded rendering=11500us */"
    );
    // A phase this boundary never ran says nothing, rather than claiming
    // it cost nothing.
    assert!(!comment.contains("symbolic"));
}

#[test]
fn phase_timing_survives_a_refusal_so_refusing_can_be_compared_with_rendering() {
    let mut metrics = EngineMetrics::default();
    metrics.record_phase(
        EnginePhase::SnapshotContext,
        EnginePhaseStatus::Executed,
        Duration::from_micros(120),
    );
    metrics.refuse_from(EnginePhase::LiftNormalize);
    let comment = format_phase_timing(&metrics);
    assert!(
        comment.starts_with("/* r2dec timing: measured=120us"),
        "{comment}"
    );
    assert!(comment.contains("lift_normalize=refused"), "{comment}");
}

#[test]
fn a_panic_caught_at_rendering_refuses_from_its_own_phase_and_claims_none_before() {
    // The response used to say every phase from the snapshot on was refused,
    // which named the snapshot as where a rendering defect stopped the work.
    let panicked = isolation::Panicked {
        location: None,
        message: "a defect in the renderer".to_owned(),
    };
    let response = panicked_decompile_response("f", &panicked, EnginePhase::Structuring);
    let status = |phase| {
        let mut timings = response.metrics.phase_timings.iter();
        timings
            .find(|timing| timing.phase == phase)
            .map(|timing| timing.status)
    };
    for phase in [EnginePhase::SnapshotContext, EnginePhase::Types] {
        let status = status(phase);
        assert_eq!(status, Some(EnginePhaseStatus::NotExecuted), "{phase:?}");
    }
    for phase in [EnginePhase::Structuring, EnginePhase::Rendering] {
        assert_eq!(status(phase), Some(EnginePhaseStatus::Refused), "{phase:?}");
    }
    let text = response.output.text();
    assert!(text.contains("a defect in the renderer"), "{text}");
}
