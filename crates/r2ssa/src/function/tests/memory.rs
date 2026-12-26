//! What the artifact proves about memory and objects.

use super::super::*;
use super::*;

#[test]
fn a_halfword_offset_table_indexed_by_a_loaded_byte_selects_the_byte() {
    // `ldrb w8, [x0, x22]; ldrh w10, [x28, x8, lsl 1]; add x9, x9, x10, lsl 2;
    // br x9`: the selector is the byte, not the pointer it was read through
    // and not the table entry.
    let p = Varnode::register(0x10, 8);
    let i = Varnode::register(0x18, 8);
    let byte_address = Varnode::unique(0x100, 8);
    let byte = Varnode::register(0x20, 1);
    let index = Varnode::register(0x28, 8);
    let scaled = Varnode::unique(0x200, 8);
    let table = Varnode::register(0x38, 8);
    let entry_address = Varnode::unique(0x300, 8);
    let entry = Varnode::register(0x40, 2);
    let wide = Varnode::register(0x48, 8);
    let offset = Varnode::unique(0x400, 8);
    let base = Varnode::register(0x50, 8);
    let target = Varnode::register(0x58, 8);
    let pc = Varnode::register(0, 8);
    let mut block = R2ILBlock::new(0x1000, 4);
    block.push(R2ILOp::IntAdd {
        dst: byte_address.clone(),
        a: p,
        b: i,
    });
    block.push(R2ILOp::Load {
        dst: byte.clone(),
        space: r2il::SpaceId::Ram,
        addr: byte_address,
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::IntZExt {
        dst: index.clone(),
        src: byte,
    });
    block.push(R2ILOp::IntLeft {
        dst: scaled.clone(),
        a: index,
        b: Varnode::constant(1, 8),
    });
    block.push(R2ILOp::IntAdd {
        dst: entry_address.clone(),
        a: table,
        b: scaled,
    });
    block.push(R2ILOp::Load {
        dst: entry.clone(),
        space: r2il::SpaceId::Ram,
        addr: entry_address,
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::IntZExt {
        dst: wide.clone(),
        src: entry,
    });
    block.push(R2ILOp::IntLeft {
        dst: offset.clone(),
        a: wide,
        b: Varnode::constant(2, 8),
    });
    block.push(R2ILOp::IntAdd {
        dst: target.clone(),
        a: base,
        b: offset,
    });
    block.push(R2ILOp::Copy {
        dst: pc.clone(),
        src: target,
    });
    block.push(R2ILOp::BranchInd { target: pc });
    let function = SSAFunction::from_blocks_raw_no_arch(&[block]).expect("raw SSA should build");
    let selector = test_switch_selector(&function, 0x1000);
    assert!(
        selector.starts_with("reg:20"),
        "the selector is the loaded byte, got {selector}"
    );
}

#[test]
fn a_switch_on_a_field_selects_the_loaded_value_not_the_pointer() {
    // `switch (s->state)` is a load at `s + 4` feeding a jump table. The
    // address walk used to follow `s` as if it were the table's index, so
    // the selector came out as the pointer and the rendering wrote
    // `switch (s)` for a `DState *`.
    let pointer = Varnode::register(0x10, 8);
    let field_address = Varnode::unique(0x100, 8);
    let state = Varnode::register(0x20, 8);
    let scaled = Varnode::unique(0x200, 8);
    let entry_address = Varnode::unique(0x300, 8);
    let entry = Varnode::register(0x30, 8);
    let pc = Varnode::register(0, 8);
    let mut block = R2ILBlock::new(0x1000, 4);
    block.push(R2ILOp::IntAdd {
        dst: field_address.clone(),
        a: pointer,
        b: Varnode::constant(4, 8),
    });
    block.push(R2ILOp::Load {
        dst: state.clone(),
        space: r2il::SpaceId::Ram,
        addr: field_address,
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::IntMult {
        dst: scaled.clone(),
        a: state.clone(),
        b: Varnode::constant(8, 8),
    });
    block.push(R2ILOp::IntAdd {
        dst: entry_address.clone(),
        a: Varnode::constant(0x40_0000, 8),
        b: scaled,
    });
    block.push(R2ILOp::Load {
        dst: entry.clone(),
        space: r2il::SpaceId::Ram,
        addr: entry_address,
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::Copy {
        dst: pc.clone(),
        src: entry,
    });
    block.push(R2ILOp::BranchInd { target: pc });
    let function = SSAFunction::from_blocks_raw_no_arch(&[block]).expect("raw SSA should build");
    let selector = test_switch_selector(&function, 0x1000);
    let read_state = function
        .named_block(0x1000)
        .expect("the fixture block")
        .ops()
        .iter()
        .find_map(|op| match op {
            SSAOp::Load { dst, .. } if dst.size == state.size => Some(dst.name().to_string()),
            _ => None,
        })
        .expect("the field load");
    assert_eq!(
        selector, read_state,
        "the selector is the loaded state, not the pointer it was read through"
    );
}

#[test]
fn prepared_function_does_not_infer_memory_backed_return_phi() {
    let arch = make_x86_64_prep_arch();
    let blocks = vec![
        R2ILBlock {
            addr: 0x1200,
            size: 4,
            ops: vec![R2ILOp::CBranch {
                target: make_const(0x1210, 8),
                cond: make_reg(8, 8),
            }],
            ..Default::default()
        },
        R2ILBlock {
            addr: 0x1204,
            size: 4,
            ops: vec![
                R2ILOp::Load {
                    dst: make_reg(0, 4),
                    space: r2il::SpaceId::Ram,
                    addr: make_reg(8, 8),
                    ordering: r2il::AccessOrdering::Plain,
                },
                R2ILOp::Branch {
                    target: make_const(0x1214, 8),
                },
            ],
            ..Default::default()
        },
        R2ILBlock {
            addr: 0x1210,
            size: 4,
            ops: vec![
                R2ILOp::Load {
                    dst: make_reg(0, 4),
                    space: r2il::SpaceId::Ram,
                    addr: make_reg(8, 8),
                    ordering: r2il::AccessOrdering::Plain,
                },
                R2ILOp::Branch {
                    target: make_const(0x1214, 8),
                },
            ],
            ..Default::default()
        },
        R2ILBlock {
            addr: 0x1214,
            size: 4,
            ops: vec![R2ILOp::Return {
                target: make_reg(0, 4),
            }],
            ..Default::default()
        },
    ];

    let prepared =
        SsaArtifact::for_decompile(&blocks, Some(&arch)).expect("prepared SSA should build");
    assert!(prepared.certificates().returns.is_empty());
    assert!(
        prepared
            .inst_at(0x1214, 0)
            .and_then(|inst| prepared.return_certificate_for_inst(inst))
            .is_none()
    );
}

#[test]
fn prepared_function_ssa_collects_call_sites_and_memory_effects() {
    let blocks = vec![
        R2ILBlock {
            addr: 0x1200,
            size: 4,
            ops: vec![R2ILOp::Call {
                target: make_const(0x401000, 8),
            }],
            ..Default::default()
        },
        R2ILBlock {
            addr: 0x1204,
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
    assert_eq!(call.direct_target, Some(0x401000));
    assert_eq!(call.fallthrough, Some(0x1204));
    assert_eq!(
        call.memory_effect,
        crate::semantic::CallMemoryEffect::Unknown
    );

    let call_ref = call.at;
    let uses = prepared
        .memory()
        .uses_by_inst
        .get(call_ref)
        .expect("call memory use fact");
    let defs = prepared
        .memory()
        .defs_by_inst
        .get(call_ref)
        .expect("call memory def fact");
    assert_eq!(uses.len(), 1);
    assert_eq!(defs.len(), 1);
    assert_eq!(uses[0].location.object, defs[0].location.object);
    assert_eq!(
        prepared
            .objects()
            .object(uses[0].location.object)
            .map(|fact| &fact.kind),
        Some(&crate::semantic::ObjectKind::EscapedUnknown {
            space: r2il::SpaceId::Ram,
        })
    );
}

#[test]
fn prepared_function_ssa_builds_memory_phis_per_object() {
    let blocks = vec![
        R2ILBlock {
            addr: 0x1300,
            size: 4,
            ops: vec![R2ILOp::CBranch {
                target: make_const(0x1308, 8),
                cond: make_const(1, 1),
            }],
            ..Default::default()
        },
        R2ILBlock {
            addr: 0x1304,
            size: 4,
            ops: vec![
                R2ILOp::Store {
                    space: SpaceId::Ram,
                    addr: make_const(0x5000, 8),
                    val: make_const(1, 8),
                    ordering: r2il::AccessOrdering::Plain,
                },
                R2ILOp::Branch {
                    target: make_const(0x130c, 8),
                },
            ],
            ..Default::default()
        },
        R2ILBlock {
            addr: 0x1308,
            size: 4,
            ops: vec![R2ILOp::Store {
                space: SpaceId::Ram,
                addr: make_const(0x5000, 8),
                val: make_const(2, 8),
                ordering: r2il::AccessOrdering::Plain,
            }],
            ..Default::default()
        },
        R2ILBlock {
            addr: 0x130c,
            size: 4,
            ops: vec![
                R2ILOp::Load {
                    dst: make_reg(0, 8),
                    space: SpaceId::Ram,
                    addr: make_const(0x5000, 8),
                    ordering: r2il::AccessOrdering::Plain,
                },
                R2ILOp::Return {
                    target: make_reg(0, 8),
                },
            ],
            ..Default::default()
        },
    ];

    let prepared = SsaArtifact::raw(&blocks, None).expect("prepared SSA should build");
    let phis = prepared
        .memory()
        .phis_by_block
        .get(&0x130c)
        .expect("merge-block memory phi");
    assert_eq!(phis.len(), 1);
    assert_eq!(phis[0].inputs.len(), 2);

    let load_inst = prepared
        .graph()
        .inst_spelled_at(0x130c, 0)
        .expect("load inst");
    let load_use = prepared
        .memory()
        .uses_by_inst
        .get(load_inst)
        .and_then(|facts| facts.first())
        .expect("load use");
    assert_eq!(load_use.version, phis[0].output_version);
}

/// A loop that stores nothing to a location merges nothing for it: the
/// back edge carries the version that entered the loop, and the header's
/// load reads that store. A loop that does store merges the two.
#[test]
fn a_loop_merges_a_location_only_where_it_stores_to_it() {
    let looping = |store_in_loop: bool| {
        let mut body = vec![R2ILOp::Load {
            dst: make_reg(0, 8),
            space: SpaceId::Ram,
            addr: make_const(0x5000, 8),
            ordering: r2il::AccessOrdering::Plain,
        }];
        if store_in_loop {
            body.push(R2ILOp::Store {
                space: SpaceId::Ram,
                addr: make_const(0x5000, 8),
                val: make_const(2, 8),
                ordering: r2il::AccessOrdering::Plain,
            });
        }
        body.push(R2ILOp::CBranch {
            target: make_const(0x1404, 8),
            cond: make_reg(8, 1),
        });
        let blocks = vec![
            R2ILBlock {
                addr: 0x1400,
                size: 4,
                ops: vec![R2ILOp::Store {
                    space: SpaceId::Ram,
                    addr: make_const(0x5000, 8),
                    val: make_const(1, 8),
                    ordering: r2il::AccessOrdering::Plain,
                }],
                ..Default::default()
            },
            R2ILBlock {
                addr: 0x1404,
                size: 4,
                ops: body,
                ..Default::default()
            },
            R2ILBlock {
                addr: 0x1408,
                size: 4,
                ops: vec![R2ILOp::Return {
                    target: make_reg(0, 8),
                }],
                ..Default::default()
            },
        ];
        let prepared = SsaArtifact::raw(&blocks, None).expect("prepared SSA should build");
        let entry_store = prepared.graph().inst_spelled_at(0x1400, 0).expect("store");
        let stored = prepared.memory().defs_by_inst[entry_store][0].next_version;
        let load = prepared.graph().inst_spelled_at(0x1404, 0).expect("load");
        let loaded = prepared.memory().uses_by_inst[load][0].version;
        let merged = prepared.memory().phis_by_block.get(&0x1404).cloned();
        (stored, loaded, merged)
    };

    let (stored, loaded, merged) = looping(false);
    assert_eq!(merged, None, "nothing in the loop stores");
    assert_eq!(loaded, stored);

    let (stored, loaded, merged) = looping(true);
    let merged = merged.expect("the loop's store merges with the entry's");
    assert_eq!(merged.len(), 1);
    assert_eq!(loaded, merged[0].output_version);
    assert!(
        merged[0]
            .inputs
            .iter()
            .any(|(_, version)| *version == stored)
    );
}

fn plain_load(dst: Varnode, addr: Varnode) -> R2ILOp {
    R2ILOp::Load {
        dst,
        space: SpaceId::Ram,
        addr,
        ordering: r2il::AccessOrdering::Plain,
    }
}

fn plain_store(addr: Varnode, val: Varnode) -> R2ILOp {
    R2ILOp::Store {
        space: SpaceId::Ram,
        addr,
        val,
        ordering: r2il::AccessOrdering::Plain,
    }
}

#[test]
fn prepared_call_result_refuses_display_named_stack_store_reload_owner() {
    let arch = make_x86_64_prep_arch();
    let (slot, stored) = (make_unique(0x1780, 8), make_unique(0x1788, 8));
    let (loaded, alias) = (make_unique(0x1790, 8), make_unique(0x1798, 8));
    let truncated = make_unique(0x17a0, 4);
    let blocks = vec![R2ILBlock {
        addr: 0x1780,
        size: 4,
        ops: vec![
            R2ILOp::IntAdd {
                dst: slot.clone(),
                a: make_reg(24, 8),
                b: make_const(u64::MAX - 7, 8),
            },
            R2ILOp::Call {
                target: make_const(0x401000, 8),
            },
            R2ILOp::Copy {
                dst: stored.clone(),
                src: make_reg(0, 8),
            },
            plain_store(slot.clone(), stored),
            plain_load(loaded.clone(), slot),
            R2ILOp::Copy {
                dst: alias,
                src: loaded.clone(),
            },
            R2ILOp::Subpiece {
                dst: truncated,
                src: loaded,
                offset: 0,
            },
        ],
        ..Default::default()
    }];

    let prepared = prepared_preserving(&blocks, &arch, &["rbx", "rsp", "rbp"])
        .expect("prepared SSA should build");
    let alias_var = prepared
        .named_block(0x1780)
        .and_then(|block| {
            block.ops().iter().find_map(|op| match op {
                SSAOp::Copy { dst, .. } if dst.name() == "tmp:1780:1798" => Some(dst.clone()),
                _ => None,
            })
        })
        .expect("reloaded alias");
    let alias_value = prepared
        .graph()
        .value_id_for_var(&alias_var)
        .expect("alias value");
    assert!(
        prepared
            .call_result_certificate_for_value(alias_value)
            .is_none()
    );
    let truncated_var = prepared
        .named_block(0x1780)
        .and_then(|block| {
            block.ops().iter().find_map(|op| match op {
                SSAOp::Subpiece { dst, .. } if dst.name() == "tmp:1780:17a0" => Some(dst.clone()),
                _ => None,
            })
        })
        .expect("truncated call-result value");
    assert!(
        prepared
            .graph()
            .value_id_for_var(&truncated_var)
            .and_then(|value| prepared.call_result_certificate_for_value(value))
            .is_none()
    );
}

#[test]
fn an_address_kept_in_a_promoted_slot_is_followed_through_it() {
    // sp -= 32; x = [sp+16] = 7; p = [sp+8] = &x; r1 = *[sp+8]; [0x9000] = r1.
    // `p` never leaves, so its store carries `&x` to its load, and both places are variables.
    let sp = make_reg(0, 8);
    let sites = promotion_fixture(vec![
        R2ILOp::IntSub {
            dst: sp.clone(),
            a: sp.clone(),
            b: make_const(32, 8),
        },
        R2ILOp::IntAdd {
            dst: make_unique(0x100, 8),
            a: sp.clone(),
            b: make_const(16, 8),
        },
        R2ILOp::Store {
            space: SpaceId::Ram,
            addr: make_unique(0x100, 8),
            val: make_const(7, 8),
            ordering: r2il::AccessOrdering::Plain,
        },
        R2ILOp::IntAdd {
            dst: make_unique(0x108, 8),
            a: sp,
            b: make_const(8, 8),
        },
        R2ILOp::Store {
            space: SpaceId::Ram,
            addr: make_unique(0x108, 8),
            val: make_unique(0x100, 8),
            ordering: r2il::AccessOrdering::Plain,
        },
        R2ILOp::Load {
            dst: make_unique(0x110, 8),
            space: SpaceId::Ram,
            addr: make_unique(0x108, 8),
            ordering: r2il::AccessOrdering::Plain,
        },
        R2ILOp::Load {
            dst: make_reg(16, 8),
            space: SpaceId::Ram,
            addr: make_unique(0x110, 8),
            ordering: r2il::AccessOrdering::Plain,
        },
        R2ILOp::Store {
            space: SpaceId::Ram,
            addr: make_const(0x9000, 8),
            val: make_reg(16, 8),
            ordering: r2il::AccessOrdering::Plain,
        },
        R2ILOp::Return {
            target: make_reg(8, 8),
        },
    ]);
    assert_eq!(
        sites,
        BTreeSet::from([(0x4000, 2), (0x4000, 4), (0x4000, 5), (0x4000, 6)]),
        "the pointer's slot and the slot it holds are both variables"
    );
}

#[test]
fn an_escaped_frame_address_keeps_the_places_around_it_in_memory() {
    // sp -= 32; r1 = sp + 16 (through a temporary, as add-immediate lifts);
    // [sp] = r2; load [sp + 20]. The address in r1 may be offset either way, and no save slot bounds it.
    let sp = make_reg(0, 8);
    let sites = promotion_fixture(vec![
        R2ILOp::IntSub {
            dst: sp.clone(),
            a: sp.clone(),
            b: make_const(32, 8),
        },
        R2ILOp::Copy {
            dst: make_unique(0x100, 8),
            src: make_const(16, 8),
        },
        R2ILOp::IntAdd {
            dst: make_unique(0x108, 8),
            a: sp.clone(),
            b: make_unique(0x100, 8),
        },
        R2ILOp::Copy {
            dst: make_reg(16, 8),
            src: make_unique(0x108, 8),
        },
        R2ILOp::Store {
            space: SpaceId::Ram,
            addr: sp.clone(),
            val: make_reg(24, 8),
            ordering: r2il::AccessOrdering::Plain,
        },
        R2ILOp::IntAdd {
            dst: make_unique(0x110, 8),
            a: sp,
            b: make_const(20, 8),
        },
        R2ILOp::Load {
            dst: make_unique(0x118, 4),
            space: SpaceId::Ram,
            addr: make_unique(0x110, 8),
            ordering: r2il::AccessOrdering::Plain,
        },
        // Stored where anything may read it, `r1` hands the address on.
        R2ILOp::Store {
            space: SpaceId::Ram,
            addr: make_const(0x9000, 8),
            val: make_reg(16, 8),
            ordering: r2il::AccessOrdering::Plain,
        },
        R2ILOp::Return {
            target: make_reg(8, 8),
        },
    ]);
    assert_eq!(sites, BTreeSet::new(), "both slots stay in memory");
}

/// `sp -= 32; [sp + 16] = r2; fill [sp + 8 ..) with r1 bytes; load [sp + 16]`: the fill's
/// extent is data dependent, so the slot above where it starts stays in memory.
#[test]
fn a_block_fill_below_a_slot_keeps_it_in_memory() {
    let sp = make_reg(0, 8);
    let at = |dst: u64, offset: u64| R2ILOp::IntAdd {
        dst: make_unique(dst, 8),
        a: sp.clone(),
        b: make_const(offset, 8),
    };
    let sites = promotion_fixture(vec![
        R2ILOp::IntSub {
            dst: sp.clone(),
            a: sp.clone(),
            b: make_const(32, 8),
        },
        at(0x100, 16),
        R2ILOp::Store {
            space: SpaceId::Ram,
            addr: make_unique(0x100, 8),
            val: make_reg(24, 8),
            ordering: r2il::AccessOrdering::Plain,
        },
        at(0x108, 8),
        R2ILOp::BlockTransfer(Box::new(r2il::BlockTransfer {
            space: SpaceId::Ram,
            kind: r2il::BlockTransferKind::Fill,
            destination: make_unique(0x108, 8),
            source: make_const(0, 1),
            count: make_reg(16, 8),
            direction: make_const(0, 1),
            element_size: 1,
            answer: None,
        })),
        at(0x110, 16),
        R2ILOp::Load {
            dst: make_reg(16, 8),
            space: SpaceId::Ram,
            addr: make_unique(0x110, 8),
            ordering: r2il::AccessOrdering::Plain,
        },
        R2ILOp::Return {
            target: make_reg(8, 8),
        },
    ]);
    assert_eq!(sites, BTreeSet::new(), "the slot stays in memory");
}

#[test]
fn a_slot_read_back_past_an_unstated_call_stays_in_memory() {
    // sp -= 16; r2 = 7; [sp] = r2; sp -= 8; [sp] = return address; call; load [sp].
    let sp = make_reg(0, 8);
    let mut arch = ArchSpec::new("promotion-test");
    arch.addr_size = 8;
    arch.add_register(RegisterDef::new("sp", 0, 8));
    arch.add_register(RegisterDef::new("ra", 8, 8));
    arch.add_register(RegisterDef::new("r1", 16, 8));
    arch.add_register(RegisterDef::new("r2", 24, 8));
    arch.add_space(r2il::AddressSpace::ram(8));
    let storage = |offset| CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset,
        size: 8,
    };
    let interface = SourceFunctionInterface::new_exact(
        b"promotion-test".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [],
        SourceFunctionReturn::Void,
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(storage(8)))
    .and_then(|interface| interface.with_stack_pointer_storage(storage(0)))
    .expect("interface");
    let mut block = R2ILBlock::new(0x4000, 4);
    for op in [
        R2ILOp::IntSub {
            dst: sp.clone(),
            a: sp.clone(),
            b: make_const(16, 8),
        },
        R2ILOp::Copy {
            dst: make_reg(24, 8),
            src: make_const(7, 8),
        },
        R2ILOp::Store {
            space: SpaceId::Ram,
            addr: sp.clone(),
            val: make_reg(24, 8),
            ordering: r2il::AccessOrdering::Plain,
        },
        R2ILOp::IntSub {
            dst: sp.clone(),
            a: sp.clone(),
            b: make_const(8, 8),
        },
        R2ILOp::Store {
            space: SpaceId::Ram,
            addr: sp.clone(),
            val: make_const(0x4010, 8),
            ordering: r2il::AccessOrdering::Plain,
        },
        R2ILOp::Call {
            target: make_ram(0x5000, 8),
        },
        R2ILOp::Load {
            dst: make_reg(16, 8),
            space: SpaceId::Ram,
            addr: sp,
            ordering: r2il::AccessOrdering::Plain,
        },
        R2ILOp::Return {
            target: make_reg(8, 8),
        },
    ] {
        block.push(op);
    }
    let artifact = crate::testing::prepared(
        &[block],
        &crate::Arch::from(arch.clone()),
        Some(interface),
        Vec::new(),
        [storage(0)],
    )
    .expect("artifact");
    // Nothing states the callee, so its area from the pushed slot up may be rewritten: the read
    // of the pushed slot after the call stays a load (D369); `r2`'s slot, never read, promotes.
    assert_eq!(
        promoted_sites(artifact.function()),
        BTreeSet::from([(0x4000, 2)])
    );
}

/// `sp -= 8; [sp] = rdi; <between>; sp -= 8; [sp] = ret; call`, under a prototype that puts
/// argument 0 at +0 from the stack pointer the call finds: the slot the first store filled.
fn stack_argument_artifact(between: Option<R2ILOp>) -> SsaArtifact {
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
    let target = make_ram(0x2000, 8);
    let ops = vec![
        R2ILOp::IntSub {
            dst: sp.clone(),
            a: sp.clone(),
            b: make_const(8, 8),
        },
        R2ILOp::Store {
            space: SpaceId::Ram,
            addr: sp.clone(),
            val: make_reg(8, 8),
            ordering: r2il::AccessOrdering::Plain,
        },
    ];
    let mut ops = ops;
    let mut stamps = vec![0x1000u64, 0x1000];
    if let Some(op) = between {
        ops.push(op);
        stamps.push(0x1004);
    }
    stamps.extend([0x1008, 0x1008, 0x1008, 0x100d]);
    ops.extend([
        R2ILOp::IntSub {
            dst: sp.clone(),
            a: sp.clone(),
            b: make_const(8, 8),
        },
        R2ILOp::Store {
            space: SpaceId::Ram,
            addr: sp,
            val: make_const(0x100d, 8),
            ordering: r2il::AccessOrdering::Plain,
        },
        R2ILOp::Call {
            target: target.clone(),
        },
        R2ILOp::Return {
            target: make_reg(16, 8),
        },
    ]);
    let mut op_metadata = r2il::InstructionRuns::default();
    for (index, instruction_addr) in stamps.into_iter().enumerate() {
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
        b"stack-argument".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [SourceAbiParameterSpec::new(
            0,
            storage(8, 8),
            r2source::SourceSlot::integer(0),
        )],
        SourceFunctionReturn::Void,
        [],
    )
    .and_then(|interface| interface.with_return_address_storage(storage(16, 8)))
    .and_then(|interface| interface.with_stack_pointer_storage(storage(32, 8)))
    .expect("caller interface");
    let roles =
        SourceMachineRoles::new(Some(storage(16, 8)), Some(storage(32, 8))).expect("machine roles");
    let identity = SourceCallSiteIdentity::new(0x1008, CanonicalStorageId::from_varnode(&target));
    let call_interface = SourceCallSiteInterface::new(
        b"stack-argument".to_vec(),
        identity,
        true,
        r2source::ConventionId::SysVAmd64,
        [SourceCallArgumentSpec::on_stack(0, 0, 8)],
        false,
        SourceCallResult::Void,
    )
    .expect("callsite interface");
    SsaArtifact::for_decompile_with(
        &[block],
        DecompileInputs {
            arch: Some(&crate::Arch::from(arch.clone())),
            function_interface: Some(interface),
            machine_roles: roles,
            conventions: preserving([storage(32, 8)]),
            call_site_interfaces: vec![call_interface],
            ..Default::default()
        },
    )
    .expect("artifact")
}

/// The stack boundary of the call to 0x2000.
fn stack_boundary_of(artifact: &SsaArtifact) -> crate::semantic::SourceCallBoundaryFact {
    let facts = artifact.facts();
    let call = (facts.call_sites.by_id.values())
        .find(|call| call.direct_target == Some(0x2000))
        .expect("call site");
    facts
        .boundaries
        .calls
        .get(&call.id)
        .expect("boundary")
        .clone()
}

#[test]
fn a_declared_stack_argument_is_the_store_the_call_finds_above_its_stack_pointer() {
    let artifact = stack_argument_artifact(None);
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
    let crate::semantic::SourceCallArgumentValue::Value(value) = argument.value else {
        panic!("{boundary:?}");
    };
    assert_eq!(
        artifact.graph().value(value).map(|value| value.var.name()),
        Some("rdi"),
        "the argument is what the first store put in the slot"
    );
    let certificate = artifact
        .sole_callsite_certificate_in_block(0x1000)
        .expect("callsite certificate");
    assert!(
        matches!(
            certificate.argument_certificates.as_slice(),
            [crate::semantic::CallArgumentCertificate {
                index: 0,
                location: crate::semantic::CallArgumentLocation::Variable { offset: -8 },
                ..
            }]
        ),
        "{:?}",
        certificate.argument_certificates
    );
}

/// A user operation between the store and the call may write the slot through what it is
/// handed, so the store is no longer what the call reads.
#[test]
fn an_unplaced_effect_between_the_store_and_the_call_hides_the_stack_argument() {
    let user = R2ILOp::CallOther {
        output: Some(make_reg(0, 8)),
        userop: 7,
        inputs: vec![make_reg(32, 8)],
    };
    let boundary = stack_boundary_of(&stack_argument_artifact(Some(user)));
    assert!(
        boundary.arguments.is_empty() && !boundary.complete,
        "{boundary:?}"
    );
    let unreached = crate::semantic::CallBoundaryRefusal::DeclaredArgumentUnreached { index: 0 };
    assert_eq!(boundary.refusal, Some(unreached), "{boundary:?}");
}

#[test]
fn reads_of_the_same_bytes_under_the_same_memory_are_one_content_in_any_block() {
    // x1 = [x0]; x2 = [x0 + 8]; call; x3 = [x0]; goto next;
    // next: x4 = [x0]. x0 is the first parameter, so every read is of the
    // memory it points at: one object, at offsets 0 and 8.
    let mut arch = ArchSpec::new("aarch64");
    arch.addr_size = 8;
    for (index, name) in ["x0", "x1", "x2", "x3", "x4", "x5"].into_iter().enumerate() {
        arch.add_register(RegisterDef::new(name, index as u64 * 8, 8));
    }
    arch.add_register(RegisterDef::new("sp", 0x100, 8));
    arch.add_register(RegisterDef::new("x30", 0x108, 8));
    arch.add_space(r2il::AddressSpace::ram(8));
    let load = |dst: u64, addr: Varnode| R2ILOp::Load {
        dst: make_reg(dst, 8),
        space: SpaceId::Ram,
        addr,
        ordering: r2il::AccessOrdering::Plain,
    };
    let mut first = R2ILBlock::new(0x1000, 4);
    first.push(load(8, make_reg(0, 8)));
    first.push(R2ILOp::IntAdd {
        dst: make_unique(0x100, 8),
        a: make_reg(0, 8),
        b: make_const(8, 8),
    });
    first.push(load(16, make_unique(0x100, 8)));
    first.push(R2ILOp::Call {
        target: make_const(0x2000, 8),
    });
    first.push(load(24, make_reg(0, 8)));
    first.push(R2ILOp::Branch {
        target: make_const(0x1010, 8),
    });
    let mut next = R2ILBlock::new(0x1010, 4);
    next.push(load(32, make_reg(0, 8)));
    next.push(R2ILOp::Return {
        target: make_reg(0x108, 8),
    });
    let parameter = CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset: 0,
        size: 8,
    };
    let interface = crate::SourceFunctionInterface::new_exact(
        b"same-content-reads".to_vec(),
        r2source::ConventionId::Aapcs64,
        [SourceAbiParameterSpec::new(
            0,
            parameter,
            r2source::SourceSlot::integer(0),
        )],
        SourceFunctionReturn::Void,
        [],
    )
    .expect("interface");
    // The call keeps x0, so every read after it is still of the parameter's memory.
    let artifact = crate::testing::prepared(
        &[first, next],
        &crate::Arch::from(arch.clone()),
        Some(interface),
        Vec::new(),
        [parameter],
    )
    .expect("prepared");
    let reads = artifact
        .facts()
        .structured
        .memory_accesses
        .values()
        .filter(|access| !access.is_write)
        .map(|access| {
            (
                access.object,
                access.object_offset,
                access.value.expect("read value"),
            )
        })
        .collect::<Vec<_>>();
    let [
        (object, Some(0), a),
        (field_object, Some(8), b),
        (_, Some(0), d),
        (_, Some(0), e),
    ] = reads.as_slice()
    else {
        panic!("four reads of the parameter's memory: {reads:?}");
    };
    assert_eq!(object, field_object, "one object at two offsets");
    let (content, _) = artifact.recomputed_liveness();
    assert!(
        !content.same_content(*a, *b),
        "two fields of one object are two contents"
    );
    assert!(
        !content.same_content(*a, *d),
        "a call between the reads may have written the memory"
    );
    assert!(
        content.same_content(*d, *e),
        "nothing writes the memory between the reads, though they sit in two blocks"
    );
}

/// `sub rsp, 0x28; mov [rsp + 8], rdi; mov [rsp + 0x10], rsi; lea rdi, [rsp + 8]; mov rcx, rdx;
/// xor eax, eax; rep stosb; mov rax, [rsp + 0x10]; add rsp, 0x28; ret` under SysV.
const FILL_BELOW_A_SLOT: &[u8] = &[
    0x48, 0x83, 0xec, 0x28, 0x48, 0x89, 0x7c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x48, 0x8d,
    0x7c, 0x24, 0x08, 0x48, 0x89, 0xd1, 0x31, 0xc0, 0xf3, 0xaa, 0x48, 0x8b, 0x44, 0x24, 0x10, 0x48,
    0x83, 0xc4, 0x28, 0xc3,
];

/// `code` lifted at 0x1000 on `arch`, under `conventions` with `sp` the stack pointer.
fn lifted_with(
    arch: &str,
    code: &[u8],
    sp: &str,
    conventions: impl FnOnce(
        &dyn Fn(&str) -> CanonicalStorageId,
    ) -> r2source::convention::testing::Model,
) -> SsaArtifact {
    let machine = r2sleigh_lift::embedded_machine(arch).expect("an embedded machine");
    let (base, mut at, mut blocks) = (0x1000u64, 0x1000u64, Vec::new());
    while let Some(offset) = usize::try_from(at - base)
        .ok()
        .filter(|offset| *offset < code.len())
    {
        let mut window = code[offset..].to_vec();
        window.resize(window.len().max(16), 0);
        let block = machine.disasm.lift(&window, at).expect("the bytes lift");
        at += u64::from(block.size);
        blocks.push(block);
    }
    let storage = |name: &str| {
        let register = machine.arch.get_register(name).expect("a register");
        CanonicalStorageId::from_varnode(&Varnode::register(register.offset, register.size))
    };
    let roles = r2source::SourceMachineRoles::new(None, Some(storage(sp))).expect("roles");
    SsaArtifact::for_decompile_with(
        &blocks,
        DecompileInputs {
            arch: Some(&crate::Arch::new(std::sync::Arc::clone(&machine.arch))),
            machine_roles: roles,
            conventions: Some(conventions(&storage).conventions()),
            ..Default::default()
        },
    )
    .expect("artifact")
}

/// The width the two readers of `ValueViews::is_below_address` take is the memory model's own.
#[test]
fn a_stack_pointer_is_as_wide_as_the_machine_s_addresses() {
    let bodies: [(&str, &[u8], &str, u32); 3] = [
        ("x86-64", &[0xc3], "RSP", 64),
        ("aarch64", &[0xc0, 0x03, 0x5f, 0xd6], "sp", 64),
        ("arm-thumb", &[0x70, 0x47], "sp", 32),
    ];
    for (arch, code, sp, bits) in bodies {
        let artifact = lifted_with(arch, code, sp, |_| {
            r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
        });
        let machine = artifact.machine_context();
        let build = crate::semantic::BuildFacts::of(artifact.function(), Some(machine));
        assert_eq!(build.address_bits(), Some(bits), "{arch}");
        assert_eq!(
            machine.memory_model().default_address_bits(),
            bits,
            "{arch}"
        );
    }
}

/// The frame object starting at entry `offset`, if any.
fn frame_object(artifact: &SsaArtifact, offset: i64) -> Option<&crate::semantic::ObjectId> {
    artifact
        .objects()
        .stack_objects
        .get(&crate::semantic::StackObjectKey {
            root: StackAddressRoot {
                base: StackAddressBase::StackPointer,
                offset,
            },
            space: SpaceId::Ram,
        })
}

fn sysv(_: &dyn Fn(&str) -> CanonicalStorageId) -> r2source::convention::testing::Model {
    r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
}

/// The fill's extent is `rdx`, so from `rsp + 8` it may reach the slot above it: the escape run
/// joins both into one object (S27, OPSEM), where reading the fill as placed leaves them two.
#[test]
fn a_block_fill_opens_an_escape_run_over_the_slot_above_it() {
    let artifact = lifted_with("x86-64", FILL_BELOW_A_SLOT, "RSP", sysv);
    let stack = &artifact.objects().stack_objects;
    // The run from `rsp + 8` is one object; the slot above it is no object of its own.
    assert!(frame_object(&artifact, -0x20).is_some(), "{stack:?}");
    assert_eq!(frame_object(&artifact, -0x18), None, "{stack:?}");
}

/// `mov rax, [rsp - 0x10]; mov ecx, [rsp - 0xc]; add eax, ecx; ret`.
const WIDE_LOAD_THEN_ITS_HALF: &[u8] = &[
    0x48, 0x8b, 0x44, 0x24, 0xf0, 0x8b, 0x4c, 0x24, 0xf4, 0x01, 0xc8, 0xc3,
];

/// A load of its own width at an exact place proves the bytes it reads are one object, as a store
/// does: the half read at entry-0xc is a member of the object at entry-0x10, not a neighbour.
#[test]
fn a_wide_load_makes_the_place_inside_it_a_member() {
    let artifact = lifted_with("x86-64", WIDE_LOAD_THEN_ITS_HALF, "RSP", sysv);
    let stack = &artifact.objects().stack_objects;
    assert!(frame_object(&artifact, -0x10).is_some(), "{stack:?}");
    assert_eq!(frame_object(&artifact, -0xc), None, "{stack:?}");
}

/// libmagic.so `_JNIEnv::NewObject` (Thumb): r2 and r3 are pushed as varargs, r3 walks them, and
/// the `va_list` it leaves is stored at entry.sp-4 before `blx r4`.
const VA_LIST_FORWARDER: &[u8] = &[
    0x0c, 0xb4, 0x13, 0xb5, 0x04, 0xab, 0x04, 0xcb, 0x02, 0x68, 0x01, 0x93, 0x54, 0x6f, 0x04, 0x9a,
    0xa0, 0x47, 0x16, 0xbc, 0x08, 0xbc, 0x02, 0xb0, 0x18, 0x47,
];

/// The incoming offsets the forwarder's escapes reach, under a row whose integer arguments are
/// `arguments`, which preserves `sp`, and whose variadic spill adjoins the stack arguments (D762).
fn va_list_incoming(arguments: &[&str]) -> Option<BTreeSet<i64>> {
    let artifact = lifted_with("arm-thumb", VA_LIST_FORWARDER, "sp", |storage| {
        r2source::convention::testing::model(r2source::ConventionId::Aapcs32)
            .arguments(
                r2source::convention::SlotClass::Integer,
                arguments.iter().map(|name| storage(name)),
            )
            .preserved(["sp", "r4"].map(storage))
            .stack(0, 4)
            .forms(|forms| forms.spill_adjoins_stack = Some("AAPCS32 6.5"))
    });
    artifact.objects().frame_reach.escaped_incoming().cloned()
}

/// The run up from `va_list` walks into the stack arguments only through the last argument
/// register's spill just below the entry stack pointer: `r3` at entry.sp-4, not `r2` at -8.
#[test]
fn a_run_reaches_the_stack_arguments_only_through_the_last_argument_s_spill() {
    let through_r3 = va_list_incoming(&["r0", "r1", "r2", "r3"]).expect("a bounded reach");
    assert!(through_r3.contains(&0), "{through_r3:?}");
    let through_r2 = va_list_incoming(&["r0", "r1", "r2"]).expect("a bounded reach");
    assert!(!through_r2.contains(&0), "{through_r2:?}");
}

/// `push rbx; sub rsp, 8; mov [rsp], rdi; add rsp, 8; pop rbx; ret`.
const SLOT_BELOW_A_SAVE: &[u8] = &[
    0x53, 0x48, 0x83, 0xec, 0x08, 0x48, 0x89, 0x3c, 0x24, 0x48, 0x83, 0xc4, 0x08, 0x5b, 0xc3,
];

/// The save of `rbx`, which the row preserves, bounds the slot below it: the object at entry-16
/// ends at the save at entry-8, not at the entry stack pointer.
#[test]
fn a_save_of_a_preserved_register_bounds_the_slot_below_it() {
    let artifact = lifted_with("x86-64", SLOT_BELOW_A_SAVE, "RSP", |storage| {
        sysv(storage).preserved(["RBX", "RSP"].map(storage))
    });
    let objects = artifact.objects();
    let slot = *frame_object(&artifact, -16).expect("a slot at entry-16");
    assert_eq!(
        objects.frame_ceilings.get(&slot),
        Some(&8),
        "{:?}",
        objects.frame_ceilings
    );
}
