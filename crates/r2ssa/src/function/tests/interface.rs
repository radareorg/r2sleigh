//! What the artifact proves about the function interface.

use super::super::*;
use super::*;

#[test]
fn tail_slot_identity_unifies_direct_ram_and_loaded_register_targets() {
    let slot = 0x1000_4010;
    let tail = advisory_call_site(0x2010, slot, r2source::AdvisoryCallTransfer::TailSlot);

    let mut direct_ram = R2ILBlock::new(0x2000, 0x14);
    direct_ram.push_from(
        R2ILOp::BranchInd {
            target: Varnode::ram(slot, 8),
        },
        0x2010,
    );
    let direct_identity = identity_of(&[direct_ram], &tail)
        .expect("the terminal branch reads the relocated RAM slot directly");

    let base = Varnode::constant(0x1000_4000, 8);
    let displacement = Varnode::constant(0x10, 8);
    let address = Varnode::unique(0x6500, 8);
    let loaded = Varnode::register(0x4080, 8);
    let pc = Varnode::register(0, 8);
    let mut through_register = R2ILBlock::new(0x2000, 0x14);
    through_register.push(R2ILOp::IntAdd {
        dst: address.clone(),
        a: base,
        b: displacement,
    });
    through_register.push(R2ILOp::Load {
        ordering: r2il::AccessOrdering::Plain,
        dst: loaded.clone(),
        space: r2il::SpaceId::Ram,
        addr: address,
    });
    through_register.push(R2ILOp::Copy {
        dst: pc.clone(),
        src: loaded,
    });
    through_register.push_from(R2ILOp::BranchInd { target: pc }, 0x2010);
    let loaded_identity = identity_of(&[through_register], &tail)
        .expect("the terminal branch reads a value loaded from the relocated slot");

    assert_eq!(direct_identity.target(), loaded_identity.target());
    assert_eq!(direct_identity.target().space, CanonicalStorageSpace::Ram);
    assert_eq!(direct_identity.target().offset, slot);
    assert!(identity_of(&[R2ILBlock::new(0x2000, 0x14)], &tail,).is_none());
}

/// One call, two calls, three: the stack pointer is where it started.
///
/// Sleigh lifts an x86-64 `call` as `RSP = RSP - 8` and the store of the
/// return address. The callee's `ret` puts the eight back, and the callee
/// is not in this function, so before the convention said so nothing did:
/// a function with one call grew a phantom slot at entry - 16, with two at
/// entry - 24, with three at entry - 32. Offsets taken after a call then
/// named a slot that does not exist, or worse, one that does and holds
/// something else.
#[test]
fn a_call_leaves_the_stack_pointer_where_the_convention_says_it_found_it() {
    let arch = make_x86_64_prep_arch();
    let sp_storage = CanonicalStorageId {
        space: crate::CanonicalStorageSpace::Register,
        offset: 16,
        size: 8,
    };
    let ra_storage = CanonicalStorageId {
        space: crate::CanonicalStorageSpace::Register,
        offset: 24,
        size: 8,
    };
    let rsp = make_reg(16, 8);

    // Three calls, each lifted the way Sleigh lifts one: the return
    // address pushed, then the transfer. Every operation carries the
    // instruction it came from, because that is what says where one call
    // instruction's stack traffic ends.
    let mut ops = Vec::new();
    let mut op_metadata = r2il::InstructionRuns::default();
    for index in 0..3u64 {
        let instr_addr = 0x4000 + index * 5;
        let first = ops.len();
        ops.push(R2ILOp::IntSub {
            dst: rsp.clone(),
            a: rsp.clone(),
            b: make_const(8, 8),
        });
        ops.push(R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: SpaceId::Ram,
            addr: rsp.clone(),
            val: make_const(instr_addr + 5, 8),
        });
        ops.push(R2ILOp::Call {
            target: make_ram(0x401000, 8),
        });
        for op_index in first..ops.len() {
            op_metadata.stamp(op_index, instr_addr);
        }
    }
    let last = ops.len();
    ops.push(R2ILOp::Return {
        target: make_const(0, 8),
    });
    op_metadata.stamp(last, 0x400f);

    let blocks = vec![R2ILBlock {
        addr: 0x4000,
        size: 16,
        ops,
        switch_info: None,
        op_metadata: Default::default(),
        instructions: op_metadata,
    }];

    let interface = SourceFunctionInterface::new_exact(
        b"call-chain-stack-pointer".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [],
        SourceFunctionReturn::Void,
        [],
    )
    .expect("exact interface")
    .with_return_address_storage(ra_storage)
    .expect("return-address carrier")
    .with_stack_pointer_storage(sp_storage)
    .expect("stack-pointer carrier");

    let prepared =
        crate::testing::prepared(&blocks, &arch, Some(interface), Vec::new(), [sp_storage])
            .expect("prepared SSA should build");
    let facts = prepared.decompile_prep_facts();
    let block = prepared.named_block(0x4000).expect("entry block");

    // The projection is the layer a new operation is most easily missed
    // in: three separate tables key on the operation kind, and all three
    // are needed before an entity exists for the restore's output. Two of
    // them refuse loudly and one -- the type table -- refuses as an entity
    // that was never built, which reads as a mismatch a long way from its
    // cause. Asserting it here costs nothing and is what the corpus took a
    // locked run to say.
    crate::machine::MachineFunction::from_artifact(&prepared)
        .expect("a restore is an ordinary machine expression");

    // Every restore the boundary states, in order. Three calls, three of
    // them, and the last one is what the return sees.
    let restored = block
        .ops()
        .iter()
        .filter_map(|op| match op {
            SSAOp::CallRestore { dst, .. } => Some(dst.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        restored.len(),
        3,
        "each call restores the carrier once: {:?}",
        block.ops()
    );

    for (index, dst) in restored.iter().enumerate() {
        assert_eq!(
            prepared
                .graph()
                .value_id_for_var(dst)
                .and_then(|dst| facts.entry_stack_address_root_of(dst))
                .copied(),
            Some(StackAddressRoot {
                base: StackAddressBase::StackPointer,
                offset: 0,
            }),
            "after call {index} the stack pointer is the entry stack pointer"
        );
    }

    // And nothing in the function ever offers a slot at the drifted
    // addresses the un-refunded pushes used to leave behind.
    let drifted = block
        .ops()
        .iter()
        .filter_map(|op| op.dst())
        .filter_map(|dst| prepared.graph().value_id_for_var(dst))
        .filter_map(|dst| facts.entry_stack_address_root_of(dst).copied())
        .filter(|root| {
            root.base == StackAddressBase::StackPointer && matches!(root.offset, -16 | -24 | -32)
        })
        .collect::<Vec<_>>();
    assert!(
        drifted.is_empty(),
        "no value addresses a slot the drift invented: {drifted:?}"
    );
}

#[test]
fn prepared_function_ssa_recovers_direct_call_target_from_ram_literal() {
    let blocks = vec![
        R2ILBlock {
            addr: 0x1300,
            size: 4,
            ops: vec![R2ILOp::Call {
                target: make_ram(0x401239, 8),
            }],
            ..Default::default()
        },
        R2ILBlock {
            addr: 0x1304,
            size: 4,
            ops: vec![R2ILOp::Return {
                target: make_const(0, 8),
            }],
            ..Default::default()
        },
    ];

    let prepared = SsaArtifact::raw(&blocks, None).expect("prepared SSA should build");
    let call = prepared
        .call_sites()
        .by_id
        .values()
        .next()
        .expect("call site fact");
    assert_eq!(call.direct_target, Some(0x401239));
    assert_eq!(
        call.reaches,
        Some(crate::CallReach::Entry(0x401239)),
        "a direct call enters its target"
    );
    assert_eq!(call.fallthrough, Some(0x1304));
}

#[test]
fn symbolic_function_ssa_recovers_indirect_call_target_from_copied_ram_literal() {
    let tmp = Varnode {
        space: SpaceId::Unique,
        offset: 0x10,
        size: 8,
    };
    let blocks = vec![
        R2ILBlock {
            addr: 0x1310,
            size: 4,
            ops: vec![
                R2ILOp::Copy {
                    dst: tmp.clone(),
                    src: make_ram(0x1400a6010, 8),
                },
                R2ILOp::CallInd { target: tmp },
            ],
            ..Default::default()
        },
        R2ILBlock {
            addr: 0x1314,
            size: 4,
            ops: vec![R2ILOp::Return {
                target: make_const(0, 8),
            }],
            ..Default::default()
        },
    ];

    let prepared =
        SsaArtifact::for_symbolic(&blocks, None).expect("symbolic prepared SSA should build");
    let call = prepared
        .call_sites()
        .by_id
        .values()
        .next()
        .expect("call site fact");
    assert_eq!(call.direct_target, Some(0x1400a6010));
    assert_eq!(
        call.reaches, None,
        "the call enters what the slot holds, not the slot, and no source states the slot sealed"
    );
    assert_eq!(call.fallthrough, Some(0x1314));
}

#[test]
fn resolved_call_target_uses_canonical_copied_const_root_when_fact_is_unresolved() {
    let tmp = Varnode {
        space: SpaceId::Unique,
        offset: 0x10,
        size: 8,
    };
    let blocks = vec![R2ILBlock {
        addr: 0x1310,
        size: 4,
        ops: vec![
            R2ILOp::Copy {
                dst: tmp.clone(),
                src: make_const(0x401050, 8),
            },
            R2ILOp::CallInd { target: tmp },
        ],
        ..Default::default()
    }];

    let prepared =
        SsaArtifact::for_symbolic(&blocks, None).expect("symbolic prepared SSA should build");
    let call = prepared
        .call_sites()
        .by_id
        .values()
        .next()
        .expect("call site fact");
    assert_eq!(call.direct_target, Some(0x401050));
    assert_eq!(
        call.reaches,
        Some(crate::CallReach::Entry(0x401050)),
        "a constant target is what the call enters"
    );
    assert_eq!(prepared.resolved_call_target(call), Some(0x401050));

    let mut unresolved_fact = call.clone();
    unresolved_fact.direct_target = None;
    assert_eq!(
        prepared.resolved_call_target(&unresolved_fact),
        Some(0x401050),
        "resolved call target must use the prepared canonical copied const root"
    );
}

/// The shared call passes the carriers of the format that consumes most;
/// on the other path the surplus operand is what the machine passed too.
#[test]
fn merged_formats_that_disagree_pass_the_larger_count() {
    let (_, call) = merged_format_call("opened %d", "closed %d as %s");
    let evidence = call
        .variadic_argument_count_evidence
        .expect("merged literal count");
    let format = evidence.format().expect("a format count");
    assert!(format.merged_literals);
    assert_eq!(format.format_consumed_argument_count, 2);
    assert_eq!(evidence.total_argument_count, 4);
    assert!(call.variadic_argument_count_refusal.is_none());
}

/// A callee that is not variadic takes what its prototype says, however
/// many argument registers the caller happens to have written. Extending
/// past the prototype there would be a claim about the callee, not an
/// observation about the call.
#[test]
fn a_fixed_callee_takes_only_the_arguments_its_prototype_names() {
    let (call, boundary) = variadic_format_call(4, false, None, None);
    assert_eq!(call.argument_values.len(), 2);
    assert_eq!(boundary.variadic, Some(false));
    assert_eq!(boundary.fixed_argument_count, Some(2));
}

#[test]
fn source_declared_entry_parameter_flows_into_an_implicit_call_read() {
    let mut arch = ArchSpec::new("aarch64");
    arch.addr_size = 8;
    arch.add_register(RegisterDef::new("x0", 0x4000, 8));
    arch.add_register(RegisterDef::new("x30", 0x4100, 8));
    arch.add_register(RegisterDef::new("sp", 0x4200, 8));
    let argument_storage = CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset: 0x4000,
        size: 8,
    };
    let return_address_storage = CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset: 0x4100,
        size: 8,
    };
    let stack_pointer_storage = CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset: 0x4200,
        size: 8,
    };
    let revision = b"preserved-entry-call-argument";
    let target = make_const(0x401000, 8);
    let mut blocks = [R2ILBlock {
        addr: 0x1600,
        size: 4,
        ops: vec![R2ILOp::Call {
            target: target.clone(),
        }],
        ..Default::default()
    }];
    blocks[0].stamp_instruction(0, 0x1600);
    let function_interface = SourceFunctionInterface::new_exact(
        revision.to_vec(),
        r2source::ConventionId::Aapcs64,
        [SourceAbiParameterSpec::new(
            0,
            argument_storage,
            r2source::SourceSlot::integer(0),
        )],
        SourceFunctionReturn::Void,
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(return_address_storage))
    .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer_storage))
    .expect("exact function interface");
    let call_interface = SourceCallSiteInterface::new(
        revision.to_vec(),
        SourceCallSiteIdentity::new(0x1600, CanonicalStorageId::from_varnode(&target)),
        true,
        r2source::ConventionId::Aapcs64,
        [SourceCallArgumentSpec::new(0, argument_storage)],
        false,
        SourceCallResult::register(argument_storage),
    )
    .expect("exact callsite interface");

    let prepared = crate::testing::prepared(
        &blocks,
        &crate::Arch::from(arch.clone()),
        Some(function_interface),
        vec![call_interface],
        [stack_pointer_storage],
    )
    .expect("prepared SSA");
    let abi = prepared.machine_context().abi_model();
    assert!(abi.return_boundary_is_coherent());
    assert!(abi.argument_placement_is_coherent());
    assert!(abi.frame_geometry_is_coherent());
    assert!(abi.machine_carriers_are_coherent());
    let parameter = prepared
        .facts()
        .boundaries
        .parameters
        .get(&0)
        .expect("source formal parameter fact");
    assert_eq!(
        parameter.register().map(|(_, lane)| lane),
        Some(argument_storage)
    );
    let parameter_value = parameter.value().expect("a register formal");
    assert_eq!(prepared.graph().def_inst(parameter_value), None);
    assert_eq!(
        prepared
            .graph()
            .value(parameter_value)
            .and_then(|value| prepared
                .decompile_prep_facts()
                .formal_parameter_of(value.id)),
        Some(0),
    );

    let boundary = prepared
        .facts()
        .boundaries
        .calls
        .get(&CallSiteId(0))
        .expect("source call boundary");
    assert!(boundary.complete);
    assert_eq!(
        boundary.arguments.as_slice(),
        [SourceCallArgumentFact {
            slot: CallBoundarySlot::Register {
                index: 0,
                storage: argument_storage,
            },
            value: SourceCallArgumentValue::Value(parameter_value),
            lane_of: None,
        }]
    );
    let certificate = prepared
        .sole_callsite_certificate_in_block(0x1600)
        .expect("prepared callsite certificate");
    assert_eq!(certificate.argument_values, [parameter_value]);
    assert_eq!(certificate.argument_certificates.len(), 1);
    assert_eq!(certificate.argument_certificates[0].value, parameter_value);
    assert_eq!(certificate.argument_certificates[0].source_inst, None);
    let obligation = prepared
        .obligations()
        .obligations_for_inst(certificate.at)
        .find(|obligation| obligation.id.kind == crate::SemanticObligationKind::CallArgument)
        .expect("call argument obligation");
    assert_eq!(obligation.inputs, [parameter_value]);
}

#[test]
fn prepared_certificates_index_call_args_memory_and_returns() {
    let mut arch = make_arm64_alias_arch_spec();
    for register in &mut arch.registers {
        if register.offset == 0 {
            register.name = if register.size == 8 { "rdx" } else { "edx" }.to_string();
        }
    }
    let mut blocks = vec![R2ILBlock {
        addr: 0x1600,
        size: 4,
        ops: vec![
            R2ILOp::Copy {
                dst: make_reg(0, 8),
                src: make_const(7, 8),
            },
            R2ILOp::Load {
                ordering: r2il::AccessOrdering::Plain,
                dst: make_reg(0x80, 8),
                space: SpaceId::Ram,
                addr: make_const(0x5000, 8),
            },
            R2ILOp::Call {
                target: make_const(0x2000, 8),
            },
            R2ILOp::Return {
                target: make_reg(0, 8),
            },
        ],
        ..Default::default()
    }];
    blocks[0].stamp_instruction(2, 0x1602);

    let argument_storage = CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset: 0,
        size: 8,
    };
    let call_interface = SourceCallSiteInterface::new(
        b"renamed-register-call-args".to_vec(),
        SourceCallSiteIdentity::new(
            0x1602,
            CanonicalStorageId {
                space: CanonicalStorageSpace::Constant,
                offset: 0x2000,
                size: 8,
            },
        ),
        true,
        r2source::ConventionId::Aapcs64,
        [SourceCallArgumentSpec::new(0, argument_storage)],
        false,
        SourceCallResult::Void,
    )
    .expect("exact callsite interface");
    let prepared = crate::testing::prepared(
        &blocks,
        &crate::Arch::from(arch.clone()),
        None,
        vec![call_interface],
        [],
    )
    .expect("prepared SSA");
    let call = prepared
        .sole_callsite_certificate_in_block(0x1600)
        .expect("callsite certificate");
    assert_eq!(prepared.graph().block_addr_of(call.at), Some(0x1600));
    assert_eq!(call.argument_values.len(), 1);
    let arg_value = call.argument_values[0];
    let arg = prepared.graph().value(arg_value).expect("arg value");
    assert_eq!(arg.canonical_storage, Some(argument_storage));
    let arg_source = prepared
        .graph()
        .def_inst(arg_value)
        .expect("register argument producer");
    let producer = prepared
        .graph()
        .inst(arg_source)
        .expect("argument producer");
    assert!(matches!(
        producer.payload,
        crate::graph::InstPayload::Op(SSAOp::Copy { .. })
    ));
    let [input] = prepared.graph().inputs(producer.id) else {
        panic!("register argument copy must have one exact input");
    };
    assert!(
        prepared
            .graph()
            .value(*input)
            .is_some_and(|value| value.var.constant_bits() == Some(7))
    );
    assert_eq!(call.argument_certificates.len(), 1);
    let typed_arg = &call.argument_certificates[0];
    assert_eq!(typed_arg.index, 0);
    assert_eq!(typed_arg.value, arg_value);
    assert_eq!(typed_arg.source_inst, Some(arg_source));
    match &typed_arg.location {
        CallArgumentLocation::Register { storage } => {
            assert_eq!(*storage, argument_storage)
        }
        CallArgumentLocation::Stack { .. } | CallArgumentLocation::Variable { .. } => {
            panic!("register argument should not be certified as stack")
        }
    }

    let memory = prepared
        .inst_at(0x1600, 1)
        .and_then(|inst| prepared.memory_certificate_for_inst(inst, false))
        .expect("memory certificate");
    assert_eq!(Some(memory.access.inst), prepared.inst_at(0x1600, 1));
    assert!(!memory.is_write);

    let return_idx = prepared
        .named_block(0x1600)
        .and_then(|block| {
            block
                .ops()
                .iter()
                .position(|op| matches!(op, SSAOp::Return { .. }))
        })
        .expect("return op index");
    assert!(
        prepared
            .inst_at(0x1600, return_idx)
            .and_then(|inst| prepared.return_certificate_for_inst(inst))
            .is_none()
    );

    let result = prepared
        .named_block(0x1600)
        .and_then(|block| {
            block
                .ops()
                .iter()
                .enumerate()
                .find_map(|(op_idx, op)| match op {
                    SSAOp::CallDefine { dst } => Some((op_idx, dst.clone())),
                    _ => None,
                })
        })
        .expect("post-call result op");
    let results = prepared
        .certificates()
        .call_results
        .values()
        .collect::<Vec<_>>();
    let inst = prepared.inst_at(0x1600, result.0);
    assert!(results.iter().all(|cert| Some(cert.at) != inst));
    assert!(results.iter().all(|cert| cert.call_site != call.call_site));
}

#[test]
fn a_register_an_earlier_call_clobbered_is_not_an_argument_of_the_next_call() {
    let arch = call_preservation_arch();
    let slot = |offset| call_preservation_storage(offset, 8);
    // call A; rdi = 1; call B. B has no prototype, so its arguments are
    // what the machine set for it: rdi, and not the rsi and rdx that A's
    // clobbers left behind.
    let block = call_preservation_block(vec![
        R2ILOp::Call {
            target: make_ram(0x2000, 8),
        },
        R2ILOp::Copy {
            dst: make_reg(8, 8),
            src: make_const(1, 8),
        },
        R2ILOp::Call {
            target: make_ram(0x3000, 8),
        },
        R2ILOp::Return {
            target: make_const(0, 8),
        },
    ]);
    let clobbered = [0, 8, 16, 24].map(|offset| call_preservation_storage(offset, 8));
    let convention = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
        .arguments(
            r2source::convention::SlotClass::Integer,
            [slot(8), slot(16), slot(24)],
        )
        .result(r2source::convention::SlotClass::Integer, slot(0))
        .killed(clobbered)
        .preserved([call_preservation_storage(32, 8)])
        .conventions();
    let machine_context = SourceMachineContext::from_blocks_with_interfaces(
        std::slice::from_ref(&block),
        Some(&arch),
        None,
        SourceMachineRoles::default(),
        Some(convention),
        Vec::new(),
    );
    let function = SSAFunction::from_blocks_for_decompile_with_interface_and_control(
        std::slice::from_ref(&block),
        Some(&arch),
        InterfaceQuestions::none(),
        &machine_context,
        &CalleeBoundaries::default(),
        None,
        &UncheckedSsaWorkControl,
    )
    .expect("decompile SSA");
    let artifact = SsaArtifact::from_prepared(function, machine_context);
    let facts = artifact.facts();
    let boundary_of = |target: u64| {
        let call = facts
            .call_sites
            .by_id
            .values()
            .find(|call| call.direct_target == Some(target))
            .expect("call site");
        facts.boundaries.calls.get(&call.id).expect("call boundary")
    };
    assert!(boundary_of(0x2000).arguments.is_empty());
    let second = boundary_of(0x3000);
    assert!(second.complete, "{second:?}");
    assert_eq!(
        second
            .arguments
            .iter()
            .map(|argument| argument.slot)
            .collect::<Vec<_>>(),
        vec![crate::semantic::CallBoundarySlot::Register {
            index: 0,
            storage: slot(8),
        }],
        "{second:?}"
    );
}

#[test]
fn a_convention_with_no_argument_registers_reads_the_area_it_passes_on() {
    // sp -= 8; [sp] = rdi        -- the caller materialises an argument
    // sp -= 8; [sp] = ret; call  -- the call instruction spends its slot
    // Nothing declares the callee. The convention says every argument is
    // on the stack, and the store above the call's pointer is the one it
    // passes; the slot above that has none, which ends the count.
    let mut arch = ArchSpec::new("x86-64");
    arch.addr_size = 8;
    arch.add_register(RegisterDef::new("rax", 0, 8));
    arch.add_register(RegisterDef::new("rdi", 8, 8));
    arch.add_register(RegisterDef::new("rip", 16, 8));
    arch.add_register(RegisterDef::new("rsp", 32, 8));
    let storage = |offset, size| CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset,
        size,
    };
    let sp = make_reg(32, 8);
    let ops = vec![
        R2ILOp::IntSub {
            dst: sp.clone(),
            a: sp.clone(),
            b: make_const(8, 8),
        },
        R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: SpaceId::Ram,
            addr: sp.clone(),
            val: make_reg(8, 8),
        },
        R2ILOp::IntSub {
            dst: sp.clone(),
            a: sp.clone(),
            b: make_const(8, 8),
        },
        R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: SpaceId::Ram,
            addr: sp,
            val: make_const(0x100d, 8),
        },
        R2ILOp::Call {
            target: make_ram(0x2000, 8),
        },
        R2ILOp::Return {
            target: make_reg(16, 8),
        },
    ];
    let mut op_metadata = r2il::InstructionRuns::default();
    for (index, instruction_addr) in [0x1000u64, 0x1000, 0x1008, 0x1008, 0x1008, 0x100d]
        .into_iter()
        .enumerate()
    {
        op_metadata.stamp(index, instruction_addr);
    }
    let block = R2ILBlock {
        addr: 0x1000,
        size: 16,
        ops,
        switch_info: None,
        op_metadata: Default::default(),
        instructions: op_metadata,
    };
    let interface = SourceFunctionInterface::new_exact(
        b"convention-stack-argument".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [],
        SourceFunctionReturn::Void,
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(storage(16, 8)))
    .and_then(|interface| interface.with_stack_pointer_storage(storage(32, 8)))
    .expect("caller interface");
    let convention = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
        .result(r2source::convention::SlotClass::Integer, storage(0, 8))
        .stack(0, 8)
        .preserved([storage(32, 8)])
        .conventions();
    let artifact = SsaArtifact::for_decompile_with(
        &[block],
        DecompileInputs {
            arch: Some(&crate::Arch::from(arch.clone())),
            function_interface: Some(interface),
            machine_roles: SourceMachineRoles::new(Some(storage(16, 8)), Some(storage(32, 8)))
                .expect("machine roles"),
            conventions: Some(convention),
            ..Default::default()
        },
    )
    .expect("artifact");
    let facts = artifact.facts();
    let call = facts
        .call_sites
        .by_id
        .values()
        .find(|call| call.direct_target == Some(0x2000))
        .expect("call site");
    let boundary = facts.boundaries.calls.get(&call.id).expect("boundary");
    assert!(boundary.complete, "{boundary:?}");
    let [argument] = boundary.arguments.as_slice() else {
        panic!("one stack argument: {boundary:?}");
    };
    assert_eq!(
        argument.slot,
        crate::semantic::CallBoundarySlot::Stack(-8),
        "{boundary:?}"
    );
}

/// `w2 = w0; x1 = x0; ret` under a declared `w0`, the low lane of `x0`, sealed; calls read `reads`.
fn narrow_formal(reads: &[(u64, u32)]) -> SsaArtifact {
    let mut arch = ArchSpec::new("aarch64");
    arch.addr_size = 8;
    arch.add_register(RegisterDef::new("x0", 0x4000, 8));
    arch.add_register(RegisterDef::new("w0", 0x4000, 4));
    arch.add_register(RegisterDef::new("x1", 0x4008, 8));
    arch.add_register(RegisterDef::new("w2", 0x4010, 4));
    arch.add_register(RegisterDef::new("x30", 0x4100, 8));
    arch.add_register(RegisterDef::new("sp", 0x4200, 8));
    let lane = CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset: 0x4000,
        size: 4,
    };
    let register = |offset, size| CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset,
        size,
    };
    // `w2 = w0` reads the declared lane; `x1 = x0` reads the whole register.
    let mut block = R2ILBlock::new(0x1600, 12);
    block.push(R2ILOp::Copy {
        dst: Varnode::register(0x4010, 4),
        src: Varnode::register(0x4000, 4),
    });
    block.push(R2ILOp::Copy {
        dst: Varnode::register(0x4008, 8),
        src: Varnode::register(0x4000, 8),
    });
    block.push(R2ILOp::Return {
        target: Varnode::register(0x4100, 8),
    });
    for op in 0..3 {
        block.stamp_instruction(op, 0x1600 + 4 * op as u64);
    }
    let interface = SourceFunctionInterface::new_exact(
        b"narrow-formal".to_vec(),
        r2source::ConventionId::Aapcs64,
        [SourceAbiParameterSpec::new(
            0,
            lane,
            r2source::SourceSlot::integer(0),
        )],
        SourceFunctionReturn::Void,
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(register(0x4100, 8)))
    .and_then(|interface| interface.with_stack_pointer_storage(register(0x4200, 8)))
    .expect("exact function interface");
    let reads = reads.iter().map(|(offset, size)| register(*offset, *size));
    crate::testing::prepared_under(
        &[block],
        &crate::Arch::from(arch.clone()),
        Some(interface),
        Vec::new(),
        crate::testing::conventions_reading([], [register(0x4200, 8)], reads),
    )
    .expect("the sealed function validates")
}

/// A narrow formal is the caller's lane, live at entry; a whole read takes it in its lane and the
/// caller's register above it: no byte is made up, and the sealed function validates (P1.7).
#[test]
fn a_narrow_formal_is_the_callers_lane_and_the_whole_register_keeps_the_callers_bytes() {
    let artifact = narrow_formal(&[]);
    let defined = artifact
        .named_blocks()
        .iter()
        .flat_map(|block| block.ops())
        .filter_map(SSAOp::dst)
        .cloned()
        .collect::<Vec<_>>();
    assert!(
        defined.iter().all(|var| var.version != 0),
        "a version-0 value is defined: {defined:?}"
    );
    // The whole register is rebuilt over the caller's register, not zero.
    let rebuilt = artifact
        .named_blocks()
        .iter()
        .flat_map(|block| block.ops())
        .find_map(|op| match op {
            SSAOp::Insert(insert) if insert.src.version == 0 => Some(insert.clone()),
            _ => None,
        })
        .expect("the whole register is the formal inserted into the caller's register");
    assert!(rebuilt.src.constant_bits().is_none(), "{rebuilt:?}");
    assert_eq!(rebuilt.value.size, 4);
    assert_eq!(rebuilt.value.version, 0);
}

/// `w2 = w0; ret` under a declared lane at x0's upper four bytes: the read below that lane is no
/// read of it, and finding so computes no offset into it (thumb-movpcadd, a debug underflow).
#[test]
fn a_read_below_a_declared_lane_reads_the_root_not_the_lane() {
    let mut arch = ArchSpec::new("aarch64");
    arch.addr_size = 8;
    arch.add_register(RegisterDef::new("x0", 0x4000, 8));
    arch.add_register(RegisterDef::new("w0", 0x4000, 4));
    arch.add_register(RegisterDef::new("x0_hi", 0x4004, 4));
    arch.add_register(RegisterDef::new("w2", 0x4010, 4));
    arch.add_register(RegisterDef::new("x30", 0x4100, 8));
    arch.add_register(RegisterDef::new("sp", 0x4200, 8));
    let register = |offset, size| CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset,
        size,
    };
    let mut block = R2ILBlock::new(0x1600, 12);
    block.push(R2ILOp::Copy {
        dst: Varnode::register(0x4010, 4),
        src: Varnode::register(0x4000, 4),
    });
    block.push(R2ILOp::Copy {
        dst: Varnode::register(0x4000, 8),
        src: Varnode::register(0x4000, 8),
    });
    block.push(R2ILOp::Return {
        target: Varnode::register(0x4100, 8),
    });
    for op in 0..3 {
        block.stamp_instruction(op, 0x1600 + 4 * op as u64);
    }
    let interface = SourceFunctionInterface::new_exact(
        b"upper-lane".to_vec(),
        r2source::ConventionId::Aapcs64,
        [SourceAbiParameterSpec::new(
            0,
            register(0x4004, 4),
            r2source::SourceSlot::integer(0),
        )],
        SourceFunctionReturn::Void,
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(register(0x4100, 8)))
    .and_then(|interface| interface.with_stack_pointer_storage(register(0x4200, 8)))
    .expect("exact function interface");
    let prepared = crate::testing::prepared_under(
        &[block],
        &crate::Arch::from(arch.clone()),
        Some(interface),
        Vec::new(),
        crate::testing::conventions_reading([], [register(0x4200, 8)], []),
    );
    assert!(prepared.is_some(), "the function prepares");
}

/// An assumption naming a declared lane binds the lane's projection, the caller's value there
/// (D774); the projection has no storage of its own, so a scan of storages ignored it.
#[test]
fn an_assumption_on_a_declared_lane_binds_its_projection() {
    use crate::{AnalysisAssumption, AssumptionProvenance, AssumptionScope, AssumptionSet};
    let artifact = narrow_formal(&[]);
    let assumption = AnalysisAssumption {
        id: Some("lane".to_string()),
        subject: crate::AssumptionSubject::Register {
            name: "w0".to_string(),
        },
        value: crate::AssumptionValue::Constant { value: 7 },
        scope: AssumptionScope::Query,
        provenance: AssumptionProvenance::User,
    };
    let conditioned = artifact.with_assumptions(&AssumptionSet::new(vec![assumption.clone()]));
    assert_eq!(conditioned.facts().assumption_usage.applied, [assumption]);
    let [binding] = conditioned.facts().applied_assumption_bindings.as_slice() else {
        panic!("one lane binding");
    };
    let crate::semantic::PreparedAssumptionBindingKind::Register {
        storage,
        value,
        bits,
        ..
    } = &binding.binding
    else {
        panic!("a register binding");
    };
    let lane = CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset: 0x4000,
        size: 4,
    };
    assert_eq!((*storage, *bits), (lane, 32));
    let graph = conditioned.graph();
    assert_eq!(graph.formal_projection_storage(*value), Some(lane));
    assert_eq!(graph.entry_storage(*value), Some(lane));
}

/// What the body never writes is what no output overlaps a byte of (D774): the rebuilt `x0`
/// overlaps the declared `w0`, so neither is spelled again at a second reader.
#[test]
fn the_unwritten_entry_values_are_those_no_output_overlaps() {
    let artifact = narrow_formal(&[(0x4000, 8), (0x4008, 8)]);
    let graph = artifact.graph();
    let written = (graph.insts.iter())
        .filter_map(|inst| graph.value(inst.output?)?.canonical_storage)
        .collect::<Vec<_>>();
    let unwritten = (graph.entry_values().iter())
        .filter(|(storage, _)| !written.iter().any(|output| output.overlaps(*storage)))
        .map(|(_, value)| *value)
        .collect::<std::collections::BTreeSet<_>>();
    let swept = graph.entry_values_unwritten();
    assert_eq!(
        swept
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        unwritten
    );
    assert!(swept.is_sorted());
    let lane = CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset: 0x4000,
        size: 4,
    };
    let [(_, projection)] = graph.entry_candidates(lane) else {
        panic!("one declared lane");
    };
    assert!(
        !swept.contains(projection),
        "the rebuilt root writes the lane"
    );
}

/// The graph's entry candidates are, for every storage, the values a walk reaching the entry may
/// read: a root's entry value, a formal lane's projection, or an argument the seal materialised.
#[test]
fn the_entry_candidates_are_each_storages_caller_values_lanes_included() {
    // `x1` is written, never read: the convention's argument is materialised after the build.
    let artifact = narrow_formal(&[(0x4000, 8), (0x4008, 8)]);
    let graph = artifact.graph();
    let wanted = |storage: CanonicalStorageId| {
        (graph.values.iter())
            .filter(|value| {
                let entry = graph.def_inst(value.id).is_none()
                    && value.var.version == 0
                    && value.canonical_storage == Some(storage);
                let lane = graph.formal_projection_storage(value.id) == Some(storage);
                value.var.size == storage.size && (entry || lane)
            })
            .map(|value| (storage, value.id))
            .collect::<Vec<_>>()
    };
    let storages = (graph.values.iter())
        .flat_map(|value| {
            [
                value.canonical_storage,
                graph.formal_projection_storage(value.id),
            ]
        })
        .flatten()
        .collect::<std::collections::BTreeSet<_>>();
    for storage in &storages {
        assert_eq!(
            graph.entry_candidates(*storage),
            wanted(*storage),
            "{storage:?}"
        );
    }
    let lane = CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset: 0x4000,
        size: 4,
    };
    let [(_, projection)] = graph.entry_candidates(lane) else {
        panic!(
            "one candidate for the declared lane: {:?}",
            graph.entry_candidates(lane)
        );
    };
    assert_eq!(graph.formal_projection_storage(*projection), Some(lane));
    assert!(
        !graph
            .entry_candidates(CanonicalStorageId { size: 8, ..lane })
            .is_empty()
    );
    let materialised = CanonicalStorageId {
        offset: 0x4008,
        size: 8,
        ..lane
    };
    let [(_, argument)] = graph.entry_candidates(materialised) else {
        panic!(
            "x1's entry value: {:?}",
            graph.entry_candidates(materialised)
        );
    };
    assert!(
        graph.use_sites(*argument).is_empty(),
        "minted after the build, read by no operation"
    );
    // One predicate: the location view holds the lane and its root, the index every value it
    // places, and a lift leaves no undefined value outside it (`walk_back` roots one).
    assert_eq!(graph.entry_storage(*projection), Some(lane));
    let mut at_root = [lane, CanonicalStorageId { size: 8, ..lane }]
        .iter()
        .flat_map(|storage| graph.entry_candidates(*storage))
        .map(|(_, value)| *value)
        .collect::<Vec<_>>();
    at_root.sort_unstable();
    assert_eq!(graph.entry_values_at(lane.location()), at_root);
    for value in &graph.values {
        let placed = graph.entry_storage(value.id);
        let defined = graph.def_inst(value.id).is_some() || value.var.is_const();
        assert!(defined || placed.is_some(), "{value:?}");
        let held = placed.map_or(&[][..], |storage| graph.entry_candidates(storage));
        assert_eq!(placed.is_some(), held.iter().any(|(_, at)| *at == value.id));
    }
}

/// A certified tail through a slot reaches it only where the source states the slot a sealed
/// import's, as the trusted path's `TailSealedSlot` does; any other slot reaches nowhere (D705).
#[cfg(feature = "test-support")]
#[test]
fn a_tail_through_a_slot_reaches_it_only_where_the_source_states_it_sealed() {
    let slot = 0x403ff0;
    let reaches = |sealed: bool| {
        let mut block = R2ILBlock::new(0x401000, 6);
        block.push_from(
            R2ILOp::BranchInd {
                target: Varnode::ram(slot, 8),
            },
            0x401000,
        );
        let target = CanonicalStorageId::from_varnode(&Varnode::ram(slot, 8));
        let identity = SourceCallSiteIdentity::new(0x401000, target);
        let mut arch = r2il::ArchSpec::new("x86-64");
        arch.add_register(r2il::RegisterDef::new("rsp", 0x28, 8));
        let call = SourceCallSiteInterface::new(
            b"slot".to_vec(),
            identity,
            true,
            r2source::ConventionId::SysVAmd64,
            [],
            false,
            SourceCallResult::Void,
        )
        .expect("an exact call-site interface");
        let rsp = CanonicalStorageId::from_varnode(&Varnode::register(0x28, 8));
        let inputs = DecompileInputs {
            arch: Some(&crate::Arch::new(arch)),
            machine_roles: SourceMachineRoles::new(None, Some(rsp)).expect("a stack pointer"),
            call_site_interfaces: vec![call],
            tail_call_identities: vec![identity],
            ..Default::default()
        };
        let sealed = BTreeMap::from_iter(sealed.then_some((identity, slot)));
        let prepared = SsaArtifact::for_decompile_with_sealed_slots(&[block], inputs, sealed)
            .expect("prepared");
        let calls = &prepared.facts().call_sites;
        assert_eq!(calls.by_id.len(), 1, "one tail call site");
        calls.by_id.values().next().and_then(|site| site.reaches)
    };
    assert_eq!(
        reaches(true),
        Some(crate::CallReach::SealedImportSlot(slot))
    );
    assert_eq!(reaches(false), None);
}

/// A call the walk went on past though nothing decides it comes back states why on its boundary,
/// from the instruction the walk named; a call the walk named nothing of states nothing (D797).
#[cfg(feature = "test-support")]
#[test]
fn a_call_nothing_decides_comes_back_states_why_on_its_boundary() {
    let mut block = R2ILBlock::new(0x401000, 11);
    for (at, target) in [(0x401000, 0x2000), (0x401005, 0x3000)] {
        let target = Varnode::new(SpaceId::Ram, target, 8);
        block.push_from(R2ILOp::Call { target }, at);
    }
    block.push_from(
        R2ILOp::Return {
            target: Varnode::register(0x30, 8),
        },
        0x40100a,
    );
    let mut arch = r2il::ArchSpec::new("x86-64");
    arch.add_register(r2il::RegisterDef::new("rsp", 0x28, 8));
    let inputs = DecompileInputs {
        arch: Some(&crate::Arch::new(arch)),
        ..Default::default()
    };
    let why = r2source::ReturnUnknown::Unread;
    let exits = AssumedExits {
        sites: Vec::new(),
        unknown: vec![crate::UnknownReturnSite {
            call: 0x401000,
            why,
        }],
    };
    let prepared =
        SsaArtifact::for_decompile_with_assumed_exits(&[block], inputs, &exits).expect("prepared");
    let facts = prepared.facts();
    let stated = |target: u64| {
        let call = (facts.call_sites.by_id.values())
            .find(|call| call.direct_target == Some(target))
            .expect("call site");
        facts.boundaries.calls[&call.id].may_not_return
    };
    assert_eq!((stated(0x2000), stated(0x3000)), (Some(why), None));
}
