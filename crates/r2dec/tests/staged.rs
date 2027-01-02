//! What the staged pipeline renders from the facts r2ssa and r2types state (ROADMAP D780): an
//! elision, a switch's selector and dispatch, read and never re-derived here.

use std::sync::Arc;

use r2il::{R2ILBlock, R2ILOp, SwitchCase, SwitchInfo, Varnode};
use r2ssa::SsaArtifact;

/// A control that never stops the work.
struct Unbounded;

impl r2ssa::SsaWorkControl for Unbounded {
    fn poll(&self) -> Result<(), r2ssa::SsaExecutionStopReason> {
        Ok(())
    }
}

/// The text and the ledger's closure of `artifact`, rendered through the staged pipeline.
fn render(artifact: SsaArtifact) -> (String, r2dec::ledger::LedgerClosure) {
    let (text, closure, _) = render_with_outcomes(artifact);
    (text, closure)
}

/// `render`, with each obligation's outcome in the ledger's order.
fn render_with_outcomes(
    artifact: SsaArtifact,
) -> (
    String,
    r2dec::ledger::LedgerClosure,
    Vec<r2dec::ledger::Outcome>,
) {
    let request = r2types::TypeAnalysisRequest::new(
        Arc::new(artifact),
        r2types::ParsedExternalContext::default(),
    )
    .expect("a request");
    let facts = (r2types::build_source_owned_type_analysis(request).expect("an analysis"))
        .finalize_for_decompile()
        .expect("sealed facts");
    let input = r2dec::render::RenderInput::new(&facts, 64);
    let rendered = r2dec::render::render(&input, &Unbounded).expect("a rendering");
    let (function, ledger) = rendered.into_parts();
    let outcomes = ledger.entries().map(|(_, outcome)| outcome).collect();
    (function.text().to_owned(), ledger.close(), outcomes)
}

const RAX: u64 = 0;
const RDI: u64 = 8;
const RCX: u64 = 0x10;
const RDX: u64 = 0x18;
const R8: u64 = 0x20;
const RSP: u64 = 0x28;
const RIP: u64 = 0x30;
const XMM0: u64 = 0x1200;

fn register(offset: u64) -> r2ssa::CanonicalStorageId {
    r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    }
}

/// x86-64's registers this file reads, each whole.
fn arch() -> r2ssa::Arch {
    r2ssa::Arch::new(spec())
}

fn spec() -> r2il::ArchSpec {
    let mut arch = r2il::ArchSpec::new("x86-64");
    arch.addr_size = 8;
    arch.set_memory_endianness(r2il::Endianness::Little);
    for (name, offset) in [
        ("rax", RAX),
        ("rdi", RDI),
        ("rcx", RCX),
        ("rdx", RDX),
        ("r8", R8),
        ("rsp", RSP),
        ("rip", RIP),
    ] {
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
    arch.add_register(r2il::RegisterDef::sub("r8d", R8, 4, "r8"));
    arch.register_projections.push(r2il::RegisterProjection {
        written: r2il::RegisterStorage {
            offset: R8,
            size: 4,
        },
        disposition: r2il::RegisterProjectionDisposition::Bound {
            carrier: r2il::RegisterStorage {
                offset: R8,
                size: 8,
            },
            slice: r2il::RegisterBitSlice {
                lsb_bit_offset: 0,
                size_bits: 32,
            },
        },
    });
    arch
}

/// `f(rdi)` returning `rax` through `rip`, the return address.
fn prepared(blocks: &[R2ILBlock]) -> SsaArtifact {
    let rax = r2ssa::SourceFunctionReturn::Register {
        storage: register(RAX),
    };
    prepared_returning(blocks, rax)
}

/// `f(rdi)` returning `result` through `rip`, the return address.
fn prepared_returning(blocks: &[R2ILBlock], result: r2ssa::SourceFunctionReturn) -> SsaArtifact {
    let rdi = r2ssa::SourceAbiParameterSpec::new(0, register(RDI), r2ssa::SourceSlot::integer(0));
    let interface = r2ssa::SourceFunctionInterface::new_exact(
        b"staged".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [rdi],
        result,
        std::iter::empty::<r2ssa::SourceStackSlotSpec>(),
    )
    .and_then(|interface| interface.with_stack_pointer_storage(register(RSP)))
    .and_then(|interface| interface.with_return_address_storage(register(RIP)))
    .expect("an exact interface");
    SsaArtifact::for_decompile_with_interface(blocks, Some(&arch()), interface)
        .expect("prepared")
        .with_name("sym.staged")
}

/// `rcx = rdi & 3; switch (rcx) { case 1: .. case 2: .. default: .. }`, each arm its own result.
fn switch() -> SsaArtifact {
    let mut head = R2ILBlock::new(0x1080, 4);
    head.push(R2ILOp::IntAnd {
        dst: Varnode::register(RCX, 8),
        a: Varnode::register(RDI, 8),
        b: Varnode::constant(3, 8),
    });
    head.push(R2ILOp::BranchInd {
        target: Varnode::register(RCX, 8),
    });
    head.set_switch_info(SwitchInfo {
        switch_addr: 0x1080,
        default_target: Some(0x10b0),
        cases: vec![
            SwitchCase {
                value: 1,
                target: 0x1090,
            },
            SwitchCase {
                value: 2,
                target: 0x10a0,
            },
        ],
    });
    let arms = [(0x1090, 11), (0x10a0, 22), (0x10b0, 33)].map(|(addr, result)| {
        let mut block = R2ILBlock::new(addr, 4);
        block.push(R2ILOp::Copy {
            dst: Varnode::register(RAX, 8),
            src: Varnode::constant(result, 8),
        });
        block.push(R2ILOp::Return {
            target: Varnode::register(RIP, 8),
        });
        block
    });
    prepared(&[head, arms[0].clone(), arms[1].clone(), arms[2].clone()])
}

/// `rip = rdx + 8; rax = 7; return rip`: a return address only the return reads, which no machine
/// return-control certificate claims, so only r2ssa's carriers elide its producer.
fn returned_to_a_sum() -> SsaArtifact {
    let mut block = R2ILBlock::new(0x2000, 4);
    block.push(R2ILOp::IntAdd {
        dst: Varnode::register(RIP, 8),
        a: Varnode::register(RDX, 8),
        b: Varnode::constant(8, 8),
    });
    block.push(R2ILOp::Copy {
        dst: Varnode::register(RAX, 8),
        src: Varnode::constant(7, 8),
    });
    block.push(R2ILOp::Return {
        target: Varnode::register(RIP, 8),
    });
    prepared(&[block])
}

/// The switch reads its selector through `FunctionFacts`: the selector is bound and spelled, and
/// each case is the arm the certificate states.
#[test]
fn a_switch_spells_the_selector_its_certificate_states() {
    let (text, closure) = render(switch());
    let expected = "\
r2sleigh_result_u64 sym_staged(r2sleigh_unproven_u64 arg0)
{
    /* r2dec proof: no applied declaration states the type of parameter 0; 11 source obligations: 10 rendered, 1 elided, 0 refused; 4 statements rendered; the result is unproven (Written): 3 unproven-return carried */
    {
        switch ((uint64_t)((uint64_t)arg0 & (uint64_t)3U)) {
        case 2:
            {
                return r2sleigh_carrier_u64(22);
            }
        case 1:
            {
                return r2sleigh_carrier_u64(11);
            }
        default:
            {
                return r2sleigh_carrier_u64(33);
            }
        }
    }
}
";
    assert_eq!(text, expected);
    assert!(closure.is_closed(), "{closure:?}");
    assert_eq!((closure.rendered, closure.elided), (10, 1), "{closure:?}");
}

/// A return address only the return reads is control: r2ssa's carriers elide its definition, and
/// the ledger names that elision rather than leaving it unaccounted.
#[test]
fn a_return_address_only_the_return_reads_is_elided_as_control() {
    let artifact = returned_to_a_sum();
    let boundary = (artifact.facts().boundaries.returns.values().next()).expect("a return");
    let address = boundary.return_address.expect("its address").value;
    let producer = artifact.graph().def_inst(address).expect("the producer");
    let certificates = artifact.certificates();
    assert!(certificates.return_control_carriers.contains(producer));
    assert!(
        !certificates
            .machine_return_control_by_inst
            .contains(producer)
    );
    let (text, closure, outcomes) = render_with_outcomes(artifact);
    let control = r2dec::ledger::Outcome::Elided(r2dec::ledger::ElisionReason::ReturnControl);
    assert_eq!(outcomes.first(), Some(&control), "{outcomes:?}");
    assert!(text.contains("return r2sleigh_carrier_u64(7);"), "{text}");
    assert!(closure.is_closed(), "{closure:?}");
    assert_eq!((closure.rendered, closure.elided), (3, 1), "{closure:?}");
}

/// `rax = rdi + rcx`: `rcx` is an entry register no parameter admits, read as r2ssa states it.
fn reads_an_unadmitted_register() -> SsaArtifact {
    let mut block = R2ILBlock::new(0x3000, 4);
    block.push(R2ILOp::IntAdd {
        dst: Varnode::register(RAX, 8),
        a: Varnode::register(RDI, 8),
        b: Varnode::register(RCX, 8),
    });
    block.push(R2ILOp::Return {
        target: Varnode::register(RIP, 8),
    });
    prepared(&[block])
}

/// The read of a register the caller left, which C has no value for, is a residual named for what
/// r2ssa states it holds.
#[test]
fn an_unadmitted_entry_register_reads_as_the_residual_r2ssa_states() {
    let (text, closure) = render(reads_an_unadmitted_register());
    let read = "return (uint64_t)((uint64_t)arg0 + (uint64_t)r2sleigh_residual_u64(1));";
    assert!(text.contains(read), "{text}");
    assert!(
        text.contains("1 held from entry, read as residuals (RCX_0)"),
        "{text}"
    );
    assert!(closure.is_closed(), "{closure:?}");
    assert_eq!((closure.rendered, closure.gapped), (1, 2), "{closure:?}");
}

/// `rcx = *rdi; *(rdi + 8) = rcx; return 0`: a load only a store reads.
fn copies_a_word() -> SsaArtifact {
    let mut block = R2ILBlock::new(0x4000, 4);
    block.push(R2ILOp::Load {
        dst: Varnode::register(RCX, 8),
        space: r2il::SpaceId::Ram,
        addr: Varnode::register(RDI, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::IntAdd {
        dst: Varnode::register(RDX, 8),
        a: Varnode::register(RDI, 8),
        b: Varnode::constant(8, 8),
    });
    block.push(R2ILOp::Store {
        space: r2il::SpaceId::Ram,
        addr: Varnode::register(RDX, 8),
        val: Varnode::register(RCX, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::Copy {
        dst: Varnode::register(RAX, 8),
        src: Varnode::constant(0, 8),
    });
    block.push(R2ILOp::Return {
        target: Varnode::register(RIP, 8),
    });
    prepared(&[block])
}

/// A store reads its value first, so the load only it reads is spelled inside it, not bound.
#[test]
fn a_statement_absorbs_the_load_only_it_reads() {
    let (text, closure) = render(copies_a_word());
    let store =
        "r2sleigh_store_u64((void*)rdx_1, (uint64_t)r2sleigh_load_u64((void*)(uint64_t)arg0));";
    assert!(text.contains(store), "{text}");
    assert!(!text.contains("rcx_1"), "{text}");
    assert!(closure.is_closed(), "{closure:?}");
    assert_eq!((closure.rendered, closure.gapped), (7, 0), "{closure:?}");
}

/// siphash24's tail dispatch (hashes_gcc_x64_O2 0x40197a): `r8d &= 7; goto *table[r8]`, the
/// selector a lane write the dispatch alone reads after it.
fn switch_on_a_lane() -> SsaArtifact {
    let r8d = || Varnode::register(R8, 4);
    let tmp = |offset| Varnode::unique(offset, 8);
    let mut head = R2ILBlock::new(0x1080, 4);
    head.push(R2ILOp::IntAnd {
        dst: r8d(),
        a: r8d(),
        b: Varnode::constant(7, 4),
    });
    head.push(R2ILOp::IntZExt {
        dst: Varnode::register(R8, 8),
        src: r8d(),
    });
    head.push(R2ILOp::IntMult {
        dst: tmp(0),
        a: Varnode::register(R8, 8),
        b: Varnode::constant(8, 8),
    });
    head.push(R2ILOp::IntAdd {
        dst: tmp(8),
        a: Varnode::constant(0x402020, 8),
        b: tmp(0),
    });
    head.push(R2ILOp::Load {
        dst: tmp(0x10),
        space: r2il::SpaceId::Ram,
        addr: tmp(8),
        ordering: r2il::AccessOrdering::Plain,
    });
    head.push(R2ILOp::BranchInd { target: tmp(0x10) });
    head.set_switch_info(SwitchInfo {
        switch_addr: 0x1080,
        default_target: Some(0x10b0),
        cases: vec![
            SwitchCase {
                value: 1,
                target: 0x1090,
            },
            SwitchCase {
                value: 2,
                target: 0x10a0,
            },
        ],
    });
    let arms = [(0x1090, 11), (0x10a0, 22), (0x10b0, 33)].map(|(addr, result)| {
        let mut block = R2ILBlock::new(addr, 4);
        block.push(R2ILOp::Copy {
            dst: Varnode::register(RAX, 8),
            src: Varnode::constant(result, 8),
        });
        block.push(R2ILOp::Return {
            target: Varnode::register(RIP, 8),
        });
        block
    });
    prepared(&[head, arms[0].clone(), arms[1].clone(), arms[2].clone()])
}

/// The dispatch elides the lane write it reads, but the switch reads it as its selector: bound
/// once, spelled, and accounted, never left owed.
#[test]
fn a_switch_binds_the_selector_its_dispatch_reads() {
    let (text, closure) = render(switch_on_a_lane());
    let lane = "tmp_lane_1080_0_1_1 = (uint32_t)((uint32_t)tmp_lane_1080_0_0_1 & (uint32_t)7U);";
    assert!(text.contains(lane), "{text}");
    assert!(text.contains("switch (tmp_lane_1080_0_1_1) {"), "{text}");
    assert!(closure.is_closed(), "{closure:?}");
    assert_eq!(
        (closure.rendered, closure.elided, closure.gapped),
        (10, 6, 1),
        "{closure:?}"
    );
}

/// `call 0x2000; rax = 7; return`, the walk having gone on past the call though nothing decides it
/// comes back (D797); with `stated`, the call site's interface is exact, so the call is written.
fn kept_past_a_call(stated: bool) -> SsaArtifact {
    let mut block = R2ILBlock::new(0x1000, 10);
    let callee = Varnode::new(r2il::SpaceId::Ram, 0x2000, 8);
    block.push_from(
        R2ILOp::Call {
            target: callee.clone(),
        },
        0x1000,
    );
    let rax = Varnode::register(RAX, 8);
    block.push_from(
        R2ILOp::Copy {
            dst: rax,
            src: Varnode::constant(7, 8),
        },
        0x1005,
    );
    let rip = Varnode::register(RIP, 8);
    block.push_from(R2ILOp::Return { target: rip }, 0x1009);
    let identity = r2ssa::SourceCallSiteIdentity::new(
        0x1000,
        r2ssa::CanonicalStorageId::from_varnode(&callee),
    );
    let call = r2ssa::SourceCallSiteInterface::new(
        b"staged".to_vec(),
        identity,
        true,
        r2source::ConventionId::SysVAmd64,
        [],
        false,
        r2ssa::SourceCallResult::Void,
    )
    .expect("an exact call-site interface");
    let rsp = register(RSP);
    let interface = r2ssa::SourceFunctionInterface::new_exact(
        b"staged".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [],
        r2ssa::SourceFunctionReturn::Register {
            storage: register(RAX),
        },
        std::iter::empty::<r2ssa::SourceStackSlotSpec>(),
    )
    .and_then(|interface| interface.with_stack_pointer_storage(rsp))
    .and_then(|interface| interface.with_return_address_storage(register(RIP)))
    .expect("an exact interface");
    let arch = arch();
    let inputs = r2ssa::DecompileInputs {
        arch: Some(&arch),
        function_interface: Some(interface),
        call_site_interfaces: stated.then_some(call).into_iter().collect(),
        ..Default::default()
    };
    let exits = r2ssa::AssumedExits {
        sites: Vec::new(),
        unknown: vec![r2ssa::UnknownReturnSite {
            call: 0x1000,
            why: r2source::ReturnUnknown::Unstated,
        }],
    };
    SsaArtifact::for_decompile_with_assumed_exits(&[block], inputs, &exits)
        .expect("prepared")
        .with_name("sym.staged")
}

/// A call r2ssa states nothing decides comes back carries a marker naming the callee and why, both
/// where the call is written and where it is a gap; the code after it is kept (D797).
#[test]
fn a_call_nothing_decides_comes_back_is_marked_written_or_a_gap() {
    let marker = "fcn_2000();\n        /* fcn_2000 may not return: no library row states it */\n";
    let (text, _) = render(kept_past_a_call(true));
    assert!(text.contains(marker), "{text}");
    assert!(text.contains("return r2sleigh_carrier_u64(7);"), "{text}");
    let (text, _) = render(kept_past_a_call(false));
    let (gap, after) = text.split_once("/* fcn_2000 may not return").expect(&text);
    assert!(gap.contains("CallNotRendered at 0x1000"), "{text}");
    assert!(after.contains("return r2sleigh_carrier_u64(7);"), "{text}");
}

/// `__memset_avx2`'s shape (D798, D808): both arms of `rdi < 16` take `r8d` from `rdi`, one copy
/// class named by the first arm's lane; the second arm's guard reads its own arm's lane.
fn a_guard_on_each_arm_s_lane() -> SsaArtifact {
    let rdi = Varnode::register(RDI, 8);
    let lane = Varnode::register(R8, 4);
    let rax = Varnode::register(RAX, 8);
    let rip = Varnode::register(RIP, 8);
    let below = |dst: u64, a: Varnode, b: Varnode| R2ILOp::IntLess {
        dst: Varnode::unique(dst, 1),
        a,
        b,
    };
    let branch = |to: u64, cond: u64| R2ILOp::CBranch {
        target: Varnode::constant(to, 8),
        cond: Varnode::unique(cond, 1),
    };
    let ret = |value: Varnode| {
        [
            R2ILOp::Copy {
                dst: rax.clone(),
                src: value,
            },
            R2ILOp::Return {
                target: rip.clone(),
            },
        ]
    };
    let block = |addr: u64, ops: Vec<R2ILOp>| {
        let mut block = R2ILBlock::new(addr, 0x10);
        for op in ops {
            block.push(op);
        }
        block
    };
    let copy_lane = || R2ILOp::Subpiece {
        dst: lane.clone(),
        src: rdi.clone(),
        offset: 0,
    };
    let constant = |value: u64, size: u32| Varnode::constant(value, size);
    prepared(&[
        block(
            0x1000,
            vec![
                below(0x10, rdi.clone(), constant(16, 8)),
                branch(0x1040, 0x10),
            ],
        ),
        block(
            0x1010,
            vec![
                copy_lane(),
                below(0x20, lane.clone(), constant(32, 4)),
                branch(0x1060, 0x20),
            ],
        ),
        block(0x1020, ret(constant(1, 8)).to_vec()),
        block(
            0x1040,
            vec![
                copy_lane(),
                below(0x30, constant(7, 4), lane.clone()),
                branch(0x1060, 0x30),
            ],
        ),
        block(
            0x1050,
            vec![
                R2ILOp::IntZExt {
                    dst: rax.clone(),
                    src: lane.clone(),
                },
                R2ILOp::Return {
                    target: rip.clone(),
                },
            ],
        ),
        block(0x1060, ret(constant(0, 8)).to_vec()),
    ])
}

/// The guard reads the lane its own branch computed, so the solve settles (D808): the proof line
/// names no unsolved ranges, where before it named the guard at 0x1050 read before its writer.
#[test]
fn a_guard_on_its_own_branch_s_lane_leaves_the_solve_settled() {
    let (text, _) = render(a_guard_on_each_arm_s_lane());
    assert!(text.contains("r2dec proof:"), "{text}");
    assert!(!text.contains("value ranges unsolved"), "{text}");
}

/// `base = rsp - 0x48; *(base + rdi) = 7`, then `end`: the store's unbounded index leaves the
/// frame's extent assumed, so every access of it is (D799).
fn after_an_unbounded_store(addr: u64, end: &[R2ILOp]) -> R2ILBlock {
    let rsp = Varnode::register(RSP, 8);
    let (base, at) = (Varnode::unique(0x10, 8), Varnode::unique(0x20, 8));
    let mut block = R2ILBlock::new(addr, 0x10);
    let minus = Varnode::constant(0xffff_ffff_ffff_ffb8, 8);
    block.push(R2ILOp::IntAdd {
        dst: base.clone(),
        a: rsp,
        b: minus,
    });
    let rdi = Varnode::register(RDI, 8);
    block.push(R2ILOp::IntAdd {
        dst: at.clone(),
        a: base,
        b: rdi,
    });
    let val = Varnode::constant(7, 1);
    block.push(R2ILOp::Store {
        space: r2il::SpaceId::Ram,
        addr: at,
        val,
        ordering: r2il::AccessOrdering::Plain,
    });
    for op in end {
        block.push(op.clone());
    }
    block
}

/// The frame word at `rsp - 0x48` into `dst`.
fn frame_load(dst: Varnode) -> R2ILOp {
    R2ILOp::Load {
        dst,
        space: r2il::SpaceId::Ram,
        addr: Varnode::unique(0x10, 8),
        ordering: r2il::AccessOrdering::Plain,
    }
}

fn ret() -> R2ILOp {
    R2ILOp::Return {
        target: Varnode::register(RIP, 8),
    }
}

/// `rax = rax_of`, returned.
fn returning(addr: u64, value: u64) -> R2ILBlock {
    let mut block = R2ILBlock::new(addr, 0x10);
    let rax = Varnode::register(RAX, 8);
    block.push(R2ILOp::Copy {
        dst: rax,
        src: Varnode::constant(value, 8),
    });
    block.push(ret());
    block
}

/// After the store: `return *(rsp - 0x48)`, `if (*(rsp - 0x48))` on its byte, or `switch
/// (*(rsp - 0x48))`, each reading the assumed frame where its statement or test is written.
fn assumed_frame(shape: &str) -> SsaArtifact {
    let rax = Varnode::register(RAX, 8);
    match shape {
        "return" => prepared(&[after_an_unbounded_store(0x1000, &[frame_load(rax), ret()])]),
        "sum" => {
            let word = Varnode::register(R8, 8);
            let add = R2ILOp::IntAdd {
                dst: rax,
                a: word.clone(),
                b: Varnode::constant(1, 8),
            };
            prepared(&[after_an_unbounded_store(
                0x1000,
                &[frame_load(word), add, ret()],
            )])
        }
        "if" => {
            let test = Varnode::unique(0x40, 1);
            let cond = R2ILOp::CBranch {
                target: Varnode::constant(0x1020, 8),
                cond: test.clone(),
            };
            let head = after_an_unbounded_store(0x1000, &[frame_load(test), cond]);
            prepared(&[head, returning(0x1010, 1), returning(0x1020, 2)])
        }
        _ => {
            let selector = Varnode::unique(0x40, 8);
            let jump = R2ILOp::BranchInd {
                target: selector.clone(),
            };
            let mut head = after_an_unbounded_store(0x1000, &[frame_load(selector), jump]);
            let case = |value, target| SwitchCase { value, target };
            head.set_switch_info(SwitchInfo {
                switch_addr: 0x1000,
                default_target: Some(0x1030),
                cases: vec![case(1, 0x1010), case(2, 0x1020)],
            });
            let arms = [
                returning(0x1010, 11),
                returning(0x1020, 22),
                returning(0x1030, 33),
            ];
            prepared(&[head, arms[0].clone(), arms[1].clone(), arms[2].clone()])
        }
    }
}

/// Each line holding an access whose frame extent is assumed ends naming why, once per access
/// the proof line counts (D799); the line computing an address holds no access and no marker.
#[test]
fn each_assumed_access_is_marked_on_the_line_holding_it() {
    let (text, _) = render(assumed_frame("return"));
    let marker = " /* r2dec assumed: frame extent (unbounded index) */";
    let marked = text.lines().filter(|line| line.ends_with(marker));
    let marked = marked.map(str::trim_start).collect::<Vec<_>>();
    assert_eq!(marked.len(), 2, "{text}");
    assert!(marked[0].starts_with("r2sleigh_store_u8("), "{text}");
    assert!(
        marked[1].starts_with("return r2sleigh_carrier_u64("),
        "{text}"
    );
    assert!(text.contains("2 assumed (frame extent unproven)"), "{text}");
}

/// A conditional and an indirect jump's switch are written as `if`/`else` and `switch` after the
/// block's statements, the store marked where it is written (D799).
#[test]
fn a_test_and_a_selector_are_written_after_a_marked_store() {
    let store = "r2sleigh_store_u8((void*)tmp_1000_20_1, (uint8_t)7U); /* r2dec assumed: frame \
                 extent (unbounded index) */";
    let (text, _) = render(assumed_frame("if"));
    let (before, after) = text.split_once(store).expect(&text);
    assert!(!before.contains("if ("), "{text}");
    let arms = [
        "if (",
        "return r2sleigh_carrier_u64(2);",
        "} else {",
        "return r2sleigh_carrier_u64(1);",
    ];
    let mut rest = after;
    for arm in arms {
        rest = rest.split_once(arm).expect(&text).1;
    }
    let (text, _) = render(assumed_frame("switch"));
    let after = text.split_once(store).expect(&text).1;
    let switch = after.split_once("switch (").expect(&text).1;
    for arm in ["case 1:", "case 2:", "default:", "r2sleigh_carrier_u64(33)"] {
        assert!(switch.contains(arm), "{text}");
    }
}

/// `if (*(rsp - 0x48)) rax = 1; else rax = 2; return rax;` after the store: each arm reaches the
/// join through its merge copy.
fn merged_after_a_store() -> SsaArtifact {
    let test = Varnode::unique(0x40, 1);
    let cond = R2ILOp::CBranch {
        target: Varnode::constant(0x1020, 8),
        cond: test.clone(),
    };
    let head = after_an_unbounded_store(0x1000, &[frame_load(test), cond]);
    let arm = |addr: u64, value: u64| {
        let mut block = R2ILBlock::new(addr, 0x10);
        block.push(R2ILOp::Copy {
            dst: Varnode::register(RAX, 8),
            src: Varnode::constant(value, 8),
        });
        block.push(R2ILOp::Branch {
            target: Varnode::constant(0x1030, 8),
        });
        block
    };
    let mut join = R2ILBlock::new(0x1030, 0x10);
    join.push(ret());
    prepared(&[head, arm(0x1010, 1), arm(0x1020, 2), join])
}

/// Each arm's merge copy is written on the edge into the join, `rax_3 = 2` and `rax_3 = 1`, before
/// the join's `return` copied into each arm (D799's copies carry their sites).
#[test]
fn each_arm_writes_its_merge_copy_before_the_join() {
    let (text, _) = render(merged_after_a_store());
    for value in [2, 1] {
        let arm =
            format!("rax_3 = {value};\n            return r2sleigh_carrier_u64((uint64_t)rax_3);");
        assert!(text.contains(&arm), "{text}");
    }
}

/// `rax = rdi; rdx = 1; loop { r8 = rax; rax = rdx; rdx = r8; rdi -= 1 } while (rdi); return rax`:
/// the back edge copies two merges into each other.
fn swaps_in_a_loop() -> SsaArtifact {
    let reg = |offset| Varnode::register(offset, 8);
    let mut entry = R2ILBlock::new(0x5000, 4);
    entry.push(R2ILOp::Copy {
        dst: reg(RAX),
        src: reg(RDI),
    });
    entry.push(R2ILOp::Copy {
        dst: reg(RDX),
        src: Varnode::constant(1, 8),
    });
    let mut body = R2ILBlock::new(0x5004, 4);
    body.push(R2ILOp::Copy {
        dst: Varnode::unique(8, 8),
        src: reg(RAX),
    });
    body.push(R2ILOp::Copy {
        dst: reg(RAX),
        src: reg(RDX),
    });
    body.push(R2ILOp::Copy {
        dst: reg(RDX),
        src: Varnode::unique(8, 8),
    });
    body.push(R2ILOp::IntSub {
        dst: reg(RDI),
        a: reg(RDI),
        b: Varnode::constant(1, 8),
    });
    body.push(R2ILOp::IntNotEqual {
        dst: Varnode::unique(0, 1),
        a: reg(RDI),
        b: Varnode::constant(0, 8),
    });
    body.push(R2ILOp::CBranch {
        target: Varnode::constant(0x5004, 8),
        cond: Varnode::unique(0, 1),
    });
    let mut exit = R2ILBlock::new(0x5008, 4);
    exit.push(R2ILOp::Return { target: reg(RIP) });
    prepared(&[entry, body, exit])
}

/// A cycle of copies on the back edge goes through `_next` temporaries, each a local of its
/// merge's C type.
#[test]
fn a_cycle_of_merge_copies_goes_through_next_carriers() {
    let (text, closure) = render(swaps_in_a_loop());
    for line in [
        "    r2sleigh_unproven_u64 rax_2_next;",
        "    r2sleigh_unproven_u64 rdx_2_next;",
        "rdx_2_next = rax_2;",
        "rax_2 = rax_2_next;",
        "rdx_2 = rdx_2_next;",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
    assert!(closure.is_closed(), "{closure:?}");
}

/// `repne scasb` over `rdi` for `rdx` bytes: the count reached, which `rax` returns.
fn scans_for_a_byte() -> SsaArtifact {
    let mut block = R2ILBlock::new(0x7000, 4);
    let answer = Varnode::unique(0x100, 9);
    block.push(R2ILOp::BlockTransfer(Box::new(r2il::BlockTransfer {
        space: r2il::SpaceId::Ram,
        kind: r2il::BlockTransferKind::Scan(r2il::BlockStop::Equal),
        destination: Varnode::register(RDI, 8),
        source: Varnode::constant(0, 1),
        count: Varnode::register(RDX, 8),
        direction: Varnode::constant(0, 1),
        element_size: 1,
        answer: Some(answer.clone()),
    })));
    block.push(R2ILOp::Subpiece {
        dst: Varnode::register(RAX, 8),
        src: answer,
        offset: 0,
    });
    block.push(R2ILOp::Return {
        target: Varnode::register(RIP, 8),
    });
    prepared(&[block])
}

/// The count a scan reached is assigned, after the walk, to the name that reads it.
#[test]
fn a_scans_reached_count_is_assigned_to_its_reader() {
    let (text, closure) = render(scans_for_a_byte());
    assert!(text.contains("    r2sleigh_unproven_u64 rax_1;"), "{text}");
    assert!(text.contains("rax_1 = (uint64_t)reached;"), "{text}");
    assert!(closure.is_closed(), "{closure:?}");
}

/// `rax = rcx + rcx; rdx = r8 + rax; rax = rdx` in floats, over entry registers no parameter admits.
fn adds_unadmitted_floats() -> SsaArtifact {
    let reg = |offset| Varnode::register(offset, 8);
    let mut block = R2ILBlock::new(0x9000, 4);
    block.push(R2ILOp::FloatAdd {
        dst: reg(RAX),
        a: reg(RCX),
        b: reg(RCX),
    });
    block.push(R2ILOp::FloatAdd {
        dst: reg(RDX),
        a: reg(R8),
        b: reg(RAX),
    });
    block.push(R2ILOp::Copy {
        dst: reg(RAX),
        src: reg(RDX),
    });
    block.push(R2ILOp::Return { target: reg(RIP) });
    prepared(&[block])
}

/// An unadmitted entry register is read at the class its term reads it at: S1 does not move it.
#[test]
fn an_unadmitted_entry_register_is_read_at_its_terms_class() {
    let (text, _) = render(adds_unadmitted_floats());
    assert!(
        text.contains("rax_1 = r2sleigh_residual_f64(1) + r2sleigh_residual_f64(2);"),
        "{text}"
    );
    assert!(
        text.contains("rdx_1 = r2sleigh_residual_f64(3) + rax_1;"),
        "{text}"
    );
    assert!(!text.contains("r2sleigh_float_from_bits_64"), "{text}");
}

/// The verdict of `artifact`'s rendering, with its text.
fn verdict(artifact: SsaArtifact) -> (String, r2dec::ProofClauses) {
    let request = r2types::TypeAnalysisRequest::new(
        Arc::new(artifact),
        r2types::ParsedExternalContext::default(),
    )
    .expect("a request");
    let facts = (r2types::build_source_owned_type_analysis(request).expect("an analysis"))
        .finalize_for_decompile()
        .expect("sealed facts");
    let input = r2dec::render::RenderInput::new(&facts, 64);
    let rendered = r2dec::render::render(&input, &Unbounded).expect("a rendering");
    let (function, _) = rendered.into_parts();
    let clauses = function
        .emission()
        .proof_clauses()
        .expect("a body's verdict")
        .clone();
    (function.text().to_owned(), clauses)
}

/// Each never-assigned read the verdict states: its name and what it is owed to.
fn owed(clauses: &r2dec::ProofClauses) -> Vec<(String, Option<r2dec::Owed>)> {
    (clauses.unassigned().iter())
        .filter(|(cause, _)| *cause == r2dec::UnassignedCause::Unassigned)
        .flat_map(|(_, reads)| reads.iter().map(|read| (read.name.clone(), read.owed)))
        .collect()
}

/// `call rcx; return rax + 1`: a call no fact describes, whose result the return reads.
fn reads_a_gapped_call() -> SsaArtifact {
    let mut block = R2ILBlock::new(0x5000, 4);
    block.push(R2ILOp::CallInd {
        target: Varnode::register(RCX, 8),
    });
    let mut after = R2ILBlock::new(0x5004, 4);
    after.push(R2ILOp::IntAdd {
        dst: Varnode::register(RAX, 8),
        a: Varnode::register(RAX, 8),
        b: Varnode::constant(1, 8),
    });
    after.push(R2ILOp::Return {
        target: Varnode::register(RIP, 8),
    });
    prepared(&[block, after])
}

/// What the call left in `rax` no result certificate claims, so a certificate elides its definition;
/// the return reads it anyway, and the verdict owes the read to that elision (D724).
#[test]
fn a_read_of_an_unclaimed_clobber_is_owed_to_its_elision() {
    let (text, clauses) = verdict(reads_a_gapped_call());
    let reads = owed(&clauses);
    let reason = r2dec::ledger::ElisionReason::UnclaimedCallClobber;
    let elided = r2dec::Owed {
        cause: r2dec::OwedCause::Elided(reason),
        merge: false,
    };
    assert_eq!(reads.len(), 1, "{text}");
    assert_eq!(reads[0].1, Some(elided), "{text}");
    let spelled = format!("({} owed to an elided unclaimed-call-clobber)", reads[0].0);
    assert!(text.contains(&spelled), "{text}");
    assert_eq!(
        clauses.marked(),
        text.matches("r2sleigh_residual_").count(),
        "{text}"
    );
    assert_eq!(clauses.arity().parameters, 1, "{text}");
}

/// `*rdi = 0; return`, declared to return nothing: the verdict states a void result (D724).
#[test]
fn a_function_declared_to_return_nothing_states_a_void_result() {
    let mut block = R2ILBlock::new(0x8000, 4);
    block.push(R2ILOp::Store {
        space: r2il::SpaceId::Ram,
        addr: Varnode::register(RDI, 8),
        val: Varnode::constant(0, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::Return {
        target: Varnode::register(RIP, 8),
    });
    let artifact = prepared_returning(&[block], r2ssa::SourceFunctionReturn::Void);
    let (text, clauses) = verdict(artifact);
    assert!(
        matches!(clauses.result().state, r2dec::ResultState::Void(_)),
        "{text}"
    );
    assert_eq!(clauses.marked(), 0, "{text}");
}

/// `pop rax; return rax`, `_start`'s `pop rsi` (float_moves_zig_x86_64_O2g `0x10014b0`): the
/// body reads the caller's slot at the entry stack pointer, which no parameter admits.
#[test]
fn a_read_of_a_callers_slot_is_a_residual_named_by_its_entry_offset() {
    let mut block = R2ILBlock::new(0x9000, 4);
    block.push(R2ILOp::Load {
        dst: Varnode::unique(0, 8),
        space: r2il::SpaceId::Ram,
        addr: Varnode::register(RSP, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    block.push(R2ILOp::IntAdd {
        dst: Varnode::register(RSP, 8),
        a: Varnode::register(RSP, 8),
        b: Varnode::constant(8, 8),
    });
    block.push(R2ILOp::Copy {
        dst: Varnode::register(RAX, 8),
        src: Varnode::unique(0, 8),
    });
    block.push(R2ILOp::Return {
        target: Varnode::register(RIP, 8),
    });
    let (text, clauses) = verdict(prepared(&[block]));
    let reads = (clauses.unassigned().iter())
        .flat_map(|(cause, reads)| reads.iter().map(move |read| (*cause, read.name.as_str())))
        .collect::<Vec<_>>();
    assert_eq!(
        reads,
        [(r2dec::UnassignedCause::Held, "stack_p0")],
        "{text}"
    );
    assert!(text.contains("= r2sleigh_residual_u64(1);"), "{text}");
    assert_eq!(clauses.marked(), 1, "{text}");
}

/// `render_with_outcomes`, each signature in `callees` the declared prototype of its entry.
fn render_calling(
    artifact: SsaArtifact,
    callees: impl IntoIterator<Item = r2types::SourceOwnedCalleeSignature>,
) -> (String, Vec<r2dec::ledger::Outcome>) {
    render_calling_in(artifact, r2types::ParsedExternalContext::default(), callees)
}

/// [`render_calling`] under `context`: the names and library rows it states of each callee.
fn render_calling_in(
    artifact: SsaArtifact,
    context: r2types::ParsedExternalContext,
    callees: impl IntoIterator<Item = r2types::SourceOwnedCalleeSignature>,
) -> (String, Vec<r2dec::ledger::Outcome>) {
    let request = r2types::TypeAnalysisRequest::new(Arc::new(artifact), context)
        .and_then(|request| request.with_source_owned_callee_signatures(callees))
        .expect("a request");
    let facts = (r2types::build_source_owned_type_analysis(request).expect("an analysis"))
        .finalize_for_decompile()
        .expect("sealed facts");
    let input = r2dec::render::RenderInput::new(&facts, 64);
    let rendered = r2dec::render::render(&input, &Unbounded).expect("a rendering");
    let (function, ledger) = rendered.into_parts();
    let outcomes = ledger.entries().map(|(_, outcome)| outcome).collect();
    (function.text().to_owned(), outcomes)
}

/// An exact interface of one `rdi` parameter returning `returns`, its types `basis`.
fn one_parameter(
    returns: r2ssa::SourceFunctionReturn,
    basis: r2source::Basis,
) -> r2ssa::SourceFunctionInterface {
    untyped(returns).with_types(r2source::Confidence::of(basis))
}

/// [`one_parameter`] stating no basis for its types.
fn untyped(returns: r2ssa::SourceFunctionReturn) -> r2ssa::SourceFunctionInterface {
    let rdi = r2ssa::SourceAbiParameterSpec::new(0, register(RDI), r2ssa::SourceSlot::integer(0));
    r2ssa::SourceFunctionInterface::new_exact(
        b"staged".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [rdi],
        returns,
        std::iter::empty::<r2ssa::SourceStackSlotSpec>(),
    )
    .and_then(|interface| interface.with_stack_pointer_storage(register(RSP)))
    .and_then(|interface| interface.with_return_address_storage(register(RIP)))
    .expect("an exact interface")
}

/// `if (rdi) goto y; x: rdi -= 1; y: rsi -= 1; if (rsi) goto x; return`: x and y are a cycle, and
/// the entry block reaches both.
fn a_cycle_with_two_entries() -> SsaArtifact {
    let reg = |offset| Varnode::register(offset, 8);
    let counted = |at, register| {
        let mut block = R2ILBlock::new(at, 4);
        block.push(R2ILOp::IntSub {
            dst: reg(register),
            a: reg(register),
            b: Varnode::constant(1, 8),
        });
        block
    };
    let branch = |block: &mut R2ILBlock, register, target| {
        block.push(R2ILOp::IntNotEqual {
            dst: Varnode::unique(0, 1),
            a: reg(register),
            b: Varnode::constant(0, 8),
        });
        block.push(R2ILOp::CBranch {
            target: Varnode::constant(target, 8),
            cond: Varnode::unique(0, 1),
        });
    };
    let mut entry = R2ILBlock::new(0x5000, 4);
    branch(&mut entry, RDI, 0x5008);
    let x = counted(0x5004, RDI);
    let mut y = counted(0x5008, RSI);
    branch(&mut y, RSI, 0x5004);
    let mut exit = R2ILBlock::new(0x500c, 4);
    exit.push(R2ILOp::Return { target: reg(RIP) });
    prepared(&[entry, x, y, exit])
}

/// D910: the verdict reads from the function whether a cycle has more than one entry.
#[test]
fn a_cycle_with_two_entries_leaves_the_loop_count_incomplete() {
    let (text, clauses) = verdict(a_cycle_with_two_entries());
    assert!(clauses.loop_count_incomplete(), "{text}");
    assert!(text.contains("goto "), "{text}");
    let (text, clauses) = verdict(swaps_in_a_loop());
    assert!(!clauses.loop_count_incomplete(), "{text}");
}

/// A callee declared with its `int64_t` parameter and no result (D330): its carrier `rax`.
fn unstated_callee() -> r2ssa::SourceFunctionInterface {
    let seed = r2source::ResultPlace {
        slot: register(RAX),
        bits: 64,
        above: r2source::SourceAbove::Undefined,
    };
    let unstated =
        r2source::SourceUnprovenResult::of([r2source::SourceResultCause::Unstated], Some(seed));
    one_parameter(
        r2ssa::SourceFunctionReturn::Unproven,
        r2source::Basis::Declared,
    )
    .with_unproven_result(unstated.expect("a cause"))
}

/// The declared prototype `callee` states for entry `target`, returning `returns`.
fn prototype(
    target: u64,
    callee: r2ssa::SourceFunctionInterface,
    returns: r2types::CTypeLike,
) -> r2types::SourceOwnedCalleeSignature {
    let signature = r2types::FunctionType {
        return_type: returns,
        params: vec![r2types::CTypeLike::Int {
            bits: 64,
            signedness: r2types::Signedness::Signed,
        }],
        result_basis: r2source::Basis::Declared,
        bases: vec![r2source::Basis::Declared],
        variadic: false,
    };
    r2types::SourceOwnedCalleeSignature::declared(target, callee, signature, 64)
        .expect("a prototype the interface states")
}

/// [`arch`] with `eax`, its projections in the order the geometry requires.
fn arch_with_eax() -> r2ssa::Arch {
    let mut arch = spec();
    arch.add_register(r2il::RegisterDef::sub("eax", RAX, 4, "rax"));
    arch.register_projections.push(r2il::RegisterProjection {
        written: r2il::RegisterStorage {
            offset: RAX,
            size: 4,
        },
        disposition: r2il::RegisterProjectionDisposition::Bound {
            carrier: r2il::RegisterStorage {
                offset: RAX,
                size: 8,
            },
            slice: r2il::RegisterBitSlice {
                lsb_bit_offset: 0,
                size_bits: 32,
            },
        },
    });
    arch.add_register(r2il::RegisterDef::new("xmm0", XMM0, 16));
    arch.add_register(r2il::RegisterDef::sub("xmm0_qa", XMM0, 8, "xmm0"));
    for size in [8, 16] {
        arch.register_projections.push(r2il::RegisterProjection {
            written: r2il::RegisterStorage { offset: XMM0, size },
            disposition: r2il::RegisterProjectionDisposition::Bound {
                carrier: r2il::RegisterStorage {
                    offset: XMM0,
                    size: 16,
                },
                slice: r2il::RegisterBitSlice {
                    lsb_bit_offset: 0,
                    size_bits: u64::from(size) * 8,
                },
            },
        });
    }
    arch.register_projections
        .sort_by_key(|projection| projection.written);
    r2ssa::Arch::new(arch)
}

/// `f(rdi)` (`own`) calling 0x2000 at 0x1000, the site stating `result` and `callee` the callee's
/// interface: a tail, or a call storing `stored` to 0x2000.
struct Calling {
    tail: bool,
    stored: Option<Varnode>,
    result: r2ssa::SourceCallResult,
    callee: Option<r2ssa::SourceFunctionInterface>,
    own: r2ssa::SourceFunctionInterface,
    /// Whether a code pointer table names the callee, so its prototype is its identity's.
    tabled: bool,
}

fn plain_store(addr: Varnode, val: Varnode) -> R2ILOp {
    R2ILOp::Store {
        space: r2il::SpaceId::Ram,
        addr,
        val,
        ordering: r2il::AccessOrdering::Plain,
    }
}

impl Calling {
    const TARGET: u64 = 0x2000;

    fn artifact(self) -> SsaArtifact {
        self.artifact_to(Self::TARGET)
    }

    /// The artifact, its call to `target`.
    fn artifact_to(self, target: u64) -> SsaArtifact {
        self.artifact_calling(&[target], &[RDI], false)
    }

    /// The artifact, calling each of `targets` at 0x1000 + 5i, each passing `passed` and, where
    /// `variadic`, a variadic tail.
    fn artifact_calling(self, targets: &[u64], passed: &[u64], variadic: bool) -> SsaArtifact {
        let calls = (targets.iter()).map(|target| (*target, self.callee.clone(), passed.len()));
        let calls = calls.collect::<Vec<_>>();
        self.artifact_calling_each(&calls, passed, variadic)
    }

    /// [`Self::artifact_calling`], each call's site carrying its own callee interface and passing
    /// the first `n` of `passed`.
    fn artifact_calling_each(
        self,
        calls: &[(u64, Option<r2ssa::SourceFunctionInterface>, usize)],
        passed: &[u64],
        variadic: bool,
    ) -> SsaArtifact {
        let targets = calls.iter().map(|(target, ..)| *target).collect::<Vec<_>>();
        let at = |call: usize| 0x1000 + 5 * call as u64;
        let end = at(targets.len());
        let size = u32::try_from(end - 0x1000 + 5).expect("a short block");
        let mut block = R2ILBlock::new(0x1000, size);
        let callees = (targets.iter()).map(|target| Varnode::new(r2il::SpaceId::Ram, *target, 8));
        let callees = callees.collect::<Vec<_>>();
        for (call, callee) in callees.iter().enumerate() {
            let target = callee.clone();
            let transfer = if self.tail {
                R2ILOp::Branch { target }
            } else {
                R2ILOp::Call { target }
            };
            block.push_from(transfer, at(call));
        }
        if !self.tail {
            if let Some(val) = self.stored {
                block.push_from(plain_store(Varnode::constant(0x2000, 8), val), end);
            }
            let target = Varnode::register(RIP, 8);
            block.push_from(R2ILOp::Return { target }, end + 4);
        }
        let identities = (callees.iter().enumerate())
            .map(|(call, callee)| {
                let target = r2ssa::CanonicalStorageId::from_varnode(callee);
                r2ssa::SourceCallSiteIdentity::new(at(call), target)
            })
            .collect::<Vec<_>>();
        let arguments = |n: usize| {
            (passed[..n].iter().zip(0..))
                .map(|(at, index)| r2ssa::SourceCallArgumentSpec::new(index, register(*at)))
        };
        let sites = (identities.iter().zip(calls))
            .map(|(identity, (_, callee, n))| {
                let site = r2ssa::SourceCallSiteInterface::new(
                    b"staged".to_vec(),
                    *identity,
                    true,
                    r2source::ConventionId::SysVAmd64,
                    arguments(*n),
                    variadic,
                    self.result,
                );
                match callee {
                    Some(callee) => {
                        site.and_then(|site| site.with_exact_callee_interface(callee.clone()))
                    }
                    None => site,
                }
                .expect("an exact call-site interface")
            })
            .collect();
        let arch = arch_with_eax();
        let inputs = r2ssa::DecompileInputs {
            arch: Some(&arch),
            function_interface: Some(self.own),
            conventions: Some(sysv_passing_in(passed)),
            call_site_interfaces: sites,
            tail_call_identities: (identities.into_iter()).filter(|_| self.tail).collect(),
            ..Default::default()
        };
        let mut artifact = SsaArtifact::for_decompile_with(&[block], inputs)
            .expect("prepared")
            .with_name("sym.staged");
        if self.tabled {
            for target in &targets {
                artifact.record_code_pointer_entries([(0x3000, *target, None)]);
            }
        }
        artifact
    }
}

/// `f` as its widths alone state it, returning `returns`.
fn widths_returning(returns: r2ssa::SourceFunctionReturn) -> r2ssa::SourceFunctionInterface {
    one_parameter(returns, r2source::Basis::CarrierWidth)
}

/// A callee declared with parameters and no result is called at the carrier typedef where its
/// result is read at the carrier's own class (D330): the typedef claims no type.
#[test]
fn a_declared_callee_s_unstated_result_read_at_its_carrier_is_the_carrier_typedef() {
    let unstated = r2ssa::SourceCallResult::Unstated {
        carrier: register(RAX),
    };
    let read = Calling {
        tail: false,
        stored: Some(Varnode::register(RAX, 8)),
        result: unstated,
        callee: Some(unstated_callee()),
        own: widths_returning(r2ssa::SourceFunctionReturn::Void),
        tabled: false,
    };
    let declared = prototype(
        Calling::TARGET,
        unstated_callee(),
        r2types::CTypeLike::Unknown,
    );
    let (text, outcomes) = render_calling(read.artifact(), [declared]);
    assert!(
        text.contains("r2sleigh_result_u64 fcn_2000(int64_t);"),
        "{text}"
    );
    assert!(
        !outcomes
            .iter()
            .any(|outcome| matches!(outcome, r2dec::ledger::Outcome::Refused)),
        "{text}"
    );
}

/// A callee whose body leaves no value in any result lane (D458): no contract states its result.
fn holding_none() -> r2ssa::SourceFunctionInterface {
    let carriers = r2source::SourceResultCarriers {
        integer: register(RAX),
        float: None,
        second: None,
        integer_undefined: true,
        float_second: None,
        float_unwritten: true,
    };
    one_parameter(
        r2ssa::SourceFunctionReturn::Unproven,
        r2source::Basis::CarrierWidth,
    )
    .with_result_carriers(carriers)
}

/// A call or tail whose result nothing reads, to a callee no contract states, declares the
/// carrier typedef, never `void`: only r2ssa states `void` (D307).
#[test]
fn an_unread_result_of_an_unstated_callee_is_the_carrier_typedef() {
    let unread = |tail| Calling {
        tail,
        stored: None,
        result: r2ssa::SourceCallResult::Unstated {
            carrier: register(RAX),
        },
        callee: Some(holding_none()),
        own: widths_returning(r2ssa::SourceFunctionReturn::Void),
        tabled: false,
    };
    let (text, _) = render_calling(unread(false).artifact(), []);
    assert!(
        text.contains("r2sleigh_result_u64 fcn_2000(r2sleigh_unproven_u64);"),
        "{text}"
    );
    let (text, _) = render_calling(unread(true).artifact(), []);
    assert!(
        text.contains("r2sleigh_result_u64 fcn_2000(r2sleigh_unproven_u64);"),
        "{text}"
    );
    assert!(text.contains("fcn_2000(arg0);\n        return;"), "{text}");
}

/// `f(p)` storing 1 to `p + 4` and 2 to `p + 8`, its interface laying `p` out as a `struct s`
/// whose types state only their widths: no declaration types `p`.
fn stores_through_a_struct_pointer() -> SsaArtifact {
    let (rdi, at) = (Varnode::register(RDI, 8), Varnode::unique(0x100, 8));
    let mut block = R2ILBlock::new(0x1000, 10);
    let offset = Varnode::constant(4, 8);
    block.push(R2ILOp::IntAdd {
        dst: at.clone(),
        a: rdi,
        b: offset,
    });
    let (space, val) = (r2il::SpaceId::Ram, Varnode::constant(1, 4));
    block.push(R2ILOp::Store {
        space,
        addr: at,
        val,
        ordering: r2il::AccessOrdering::Plain,
    });
    let (space, val) = (r2il::SpaceId::Ram, Varnode::constant(2, 1));
    let wide = Varnode::unique(0x200, 8);
    block.push(R2ILOp::IntAdd {
        dst: wide.clone(),
        a: Varnode::register(RDI, 8),
        b: Varnode::constant(8, 8),
    });
    block.push(R2ILOp::Store {
        space,
        addr: wide,
        val,
        ordering: r2il::AccessOrdering::Plain,
    });
    let target = Varnode::register(RIP, 8);
    block.push(R2ILOp::Return { target });
    let int = r2ssa::SourceType::new(1, r2ssa::SourceTypeKind::SignedInteger, 32, 32);
    let pointer = r2ssa::SourceTypeKind::Pointer {
        target_type_id: 0,
        const_target: false,
    };
    let types = [
        r2ssa::SourceType::new(0, r2ssa::SourceTypeKind::Struct { aggregate_id: 0 }, 96, 32),
        int,
        r2ssa::SourceType::new(2, pointer, 64, 64),
        r2ssa::SourceType::new(3, r2ssa::SourceTypeKind::UnsignedInteger, 8, 8),
    ];
    let members = [
        r2ssa::SourceAggregateMember::new(0, 1, 0, 32, "a"),
        r2ssa::SourceAggregateMember::new(1, 1, 32, 32, "b"),
        r2ssa::SourceAggregateMember::new(2, 3, 64, 8, "c"),
    ];
    let layout =
        r2ssa::SourceAggregateLayout::new(0, 0, 96, 32, r2ssa::AggregateName::tag("s"), members);
    let graph = r2ssa::SourceTypeGraph::new(types, [layout]).expect("a struct s");
    let rdi = r2ssa::SourceAbiParameterSpec::new(0, register(RDI), r2ssa::SourceSlot::integer(0));
    let full = r2ssa::SourceCarrierProjection::new(r2ssa::SourceCarrierKind::Full, 0, 64);
    let interface = r2ssa::SourceFunctionInterface::new_exact_with_logical_types(
        b"staged".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [rdi],
        r2ssa::SourceFunctionReturn::Void,
        [],
        [Some(r2ssa::SourceLogicalValue::new(2, full))],
        None,
        Some(graph),
    )
    .map(|interface| interface.with_types(r2source::Confidence::of(r2source::Basis::CarrierWidth)))
    .and_then(|interface| interface.with_stack_pointer_storage(register(RSP)))
    .and_then(|interface| interface.with_return_address_storage(register(RIP)))
    .expect("an exact interface");
    let arch = arch();
    let inputs = r2ssa::DecompileInputs {
        arch: Some(&arch),
        function_interface: Some(interface),
        ..Default::default()
    };
    SsaArtifact::for_decompile_with(&[block], inputs)
        .expect("prepared")
        .with_name("sym.staged")
}

/// A parameter no declaration types is spelled through the record its accesses lay out, never
/// through the layout r2ssa projects from its interface (D359): `f_4`, not `b`.
#[test]
fn an_undeclared_parameter_is_spelled_through_its_own_record() {
    let (text, _) = render(stores_through_a_struct_pointer());
    assert!(text.contains("r2sleigh_unproven_u32 f_4;"), "{text}");
    assert!(
        text.contains("r2sleigh_store_u32((void*)&arg0->f_4, (uint32_t)1U);"),
        "{text}"
    );
    assert!(!text.contains("->b") && !text.contains("->c"), "{text}");
}

/// `f(p)` loading `q` from `p + 8` and storing four bytes at `q + 4` and eight at `q + 16`.
fn stores_through_a_loaded_pointer(interface: r2ssa::SourceFunctionInterface) -> SsaArtifact {
    let space = r2il::SpaceId::Ram;
    let mut block = R2ILBlock::new(0x1000, 10);
    let loaded = Varnode::unique(0x300, 8);
    let addr = Varnode::unique(0x800, 8);
    block.push(R2ILOp::IntAdd {
        dst: addr.clone(),
        a: Varnode::register(RDI, 8),
        b: Varnode::constant(8, 8),
    });
    block.push(R2ILOp::Load {
        dst: loaded.clone(),
        space,
        addr,
        ordering: r2il::AccessOrdering::Plain,
    });
    for (offset, size) in [(4, 4), (16, 8)] {
        let addr = Varnode::unique(0x100 * offset, 8);
        block.push(R2ILOp::IntAdd {
            dst: addr.clone(),
            a: loaded.clone(),
            b: Varnode::constant(offset, 8),
        });
        let val = Varnode::constant(1, size);
        block.push(R2ILOp::Store {
            space,
            addr,
            val,
            ordering: r2il::AccessOrdering::Plain,
        });
    }
    let target = Varnode::register(RIP, 8);
    block.push(R2ILOp::Return { target });
    let arch = arch();
    let inputs = r2ssa::DecompileInputs {
        arch: Some(&arch),
        function_interface: Some(interface),
        ..Default::default()
    };
    SsaArtifact::for_decompile_with(&[block], inputs)
        .expect("prepared")
        .with_name("sym.staged")
}

/// `f(struct s *)`, declared, of `struct s { int32_t a, b; struct s *next; int64_t c; }`.
fn taking_a_linked_struct() -> r2ssa::SourceFunctionInterface {
    let pointer = r2ssa::SourceTypeKind::Pointer {
        target_type_id: 0,
        const_target: false,
    };
    let types = [
        r2ssa::SourceType::new(
            0,
            r2ssa::SourceTypeKind::Struct { aggregate_id: 0 },
            192,
            64,
        ),
        r2ssa::SourceType::new(1, r2ssa::SourceTypeKind::SignedInteger, 32, 32),
        r2ssa::SourceType::new(2, pointer, 64, 64),
        r2ssa::SourceType::new(3, r2ssa::SourceTypeKind::SignedInteger, 64, 64),
    ];
    let members = [
        r2ssa::SourceAggregateMember::new(0, 1, 0, 32, "a"),
        r2ssa::SourceAggregateMember::new(1, 1, 32, 32, "b"),
        r2ssa::SourceAggregateMember::new(2, 2, 64, 64, "next"),
        r2ssa::SourceAggregateMember::new(3, 3, 128, 64, "c"),
    ];
    let layout =
        r2ssa::SourceAggregateLayout::new(0, 0, 192, 64, r2ssa::AggregateName::tag("s"), members);
    let graph = r2ssa::SourceTypeGraph::new(types, [layout]).expect("a struct s");
    let rdi = r2ssa::SourceAbiParameterSpec::new(0, register(RDI), r2ssa::SourceSlot::integer(0));
    let full = r2ssa::SourceCarrierProjection::new(r2ssa::SourceCarrierKind::Full, 0, 64);
    r2ssa::SourceFunctionInterface::new_exact_with_logical_types(
        b"staged".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [rdi],
        r2ssa::SourceFunctionReturn::Void,
        [],
        [Some(r2ssa::SourceLogicalValue::new(2, full))],
        None,
        Some(graph),
    )
    .map(|interface| interface.with_types(r2source::Confidence::of(r2source::Basis::Declared)))
    .and_then(|interface| interface.with_stack_pointer_storage(register(RSP)))
    .and_then(|interface| interface.with_return_address_storage(register(RIP)))
    .expect("an exact interface")
}

/// An access through a loaded pointer is a member of the record the pointer points to: the one the
/// declaration names, or, with no declaration, the one the accesses lay out.
#[test]
fn an_access_through_a_loaded_pointer_is_a_member_of_its_record() {
    let bare = untyped(r2ssa::SourceFunctionReturn::Void);
    for (interface, tag, [narrow, wide]) in [
        (taking_a_linked_struct(), "s", ["b", "c"]),
        (bare, "fcn_1000_at_0", ["f_4", "f_10"]),
    ] {
        let (text, _) = render(stores_through_a_loaded_pointer(interface));
        for (member, bits) in [(narrow, 32), (wide, 64)] {
            let store = format!(
                "r2sleigh_store_u{bits}((void*)&((struct {tag}*)tmp_1000_300_1)->{member}, "
            );
            assert!(text.contains(&store), "{store}: {text}");
        }
    }
}

/// `f(rdi)` at 0x1000 calling `target` with `rdi`, the site's result in `rax`: stored to 0x2000
/// and returned, or, where `tail`, a jump to `target` whose result `f` returns.
fn calling(target: u64, tail: bool) -> SsaArtifact {
    let returns = r2ssa::SourceFunctionReturn::Register {
        storage: register(RAX),
    };
    in_rax(tail, untyped(returns)).artifact_to(target)
}

/// A call to 0x2000 whose site reads all of `rax`, from `f` (`own`): a tail, or a call storing it.
fn in_rax(tail: bool, own: r2ssa::SourceFunctionInterface) -> Calling {
    Calling {
        tail,
        stored: Some(Varnode::register(RAX, 8)),
        result: r2ssa::SourceCallResult::Register {
            storage: register(RAX),
            width: r2source::SourceResultWidth::whole(register(RAX)),
        },
        callee: None,
        own,
        tabled: false,
    }
}

/// A call passes its argument and reads its result at the classes the convention states for
/// `rdi` and `rax`; a tail transfer returns the callee's result at the same class.
#[test]
fn a_call_passes_and_returns_at_the_convention_s_classes() {
    let (text, _) = render(calling(0x2000, false));
    assert!(
        text.contains("r2sleigh_unproven_u64 fcn_2000(r2sleigh_unproven_u64);"),
        "{text}"
    );
    assert!(text.contains("rax_1 = fcn_2000(arg0);"), "{text}");
    assert!(
        text.contains("return r2sleigh_carrier_u64((uint64_t)rax_1);"),
        "{text}"
    );
    let (text, _) = render(calling(0x2000, true));
    assert!(
        text.contains("return r2sleigh_carrier_u64(fcn_2000(arg0));"),
        "{text}"
    );
    // Declared `int32_t f(int64_t)`: the result is returned at `int32_t`'s class in `rax`.
    let (text, _) = render(in_rax(false, returning_an_int32()).artifact());
    assert!(
        text.starts_with("int32_t sym_staged(int64_t arg0)"),
        "{text}"
    );
    assert!(text.contains("return (int32_t)rax_1;"), "{text}");
    let (text, _) = render(in_rax(true, returning_an_int32()).artifact());
    assert!(text.contains("return fcn_2000((uint64_t)arg0);"), "{text}");
}

/// `int32_t f(int64_t)`, or its callee, returning in `rax`: the value its low 32 bits carry.
fn returning_an_int32() -> r2ssa::SourceFunctionInterface {
    let kind = r2ssa::SourceTypeKind::SignedInteger;
    let types = [(0, 32), (1, 64)].map(|(id, bits)| r2ssa::SourceType::new(id, kind, bits, bits));
    let graph = r2ssa::SourceTypeGraph::new(types, []).expect("an int32_t and an int64_t");
    let carried = |kind, bits| r2ssa::SourceCarrierProjection::new(kind, 0, bits);
    let (full, low) = (
        r2ssa::SourceCarrierKind::Full,
        r2ssa::SourceCarrierKind::LowBits,
    );
    let rdi = r2ssa::SourceAbiParameterSpec::new(0, register(RDI), r2ssa::SourceSlot::integer(0));
    r2ssa::SourceFunctionInterface::new_exact_with_logical_types(
        b"staged".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [rdi],
        r2ssa::SourceFunctionReturn::Register {
            storage: register(RAX),
        },
        [],
        [Some(r2ssa::SourceLogicalValue::new(1, carried(full, 64)))],
        Some(r2ssa::SourceLogicalValue::new(0, carried(low, 32))),
        Some(graph),
    )
    .map(|interface| interface.with_types(r2source::Confidence::of(r2source::Basis::Declared)))
    .and_then(|interface| interface.with_stack_pointer_storage(register(RSP)))
    .and_then(|interface| interface.with_return_address_storage(register(RIP)))
    .expect("an exact interface")
}

/// A tail to a callee a code pointer table names returns at the class its prototype declares,
/// `int32_t` in `rax`'s low half: the call is the function's own result.
#[test]
fn a_tail_to_a_declared_callee_returns_at_its_declared_class() {
    let int32 = r2types::CTypeLike::Int {
        bits: 32,
        signedness: r2types::Signedness::Signed,
    };
    let width = returning_an_int32()
        .result_width()
        .expect("a register result");
    let tail = Calling {
        tail: true,
        stored: None,
        result: r2ssa::SourceCallResult::Register {
            storage: register(RAX),
            width,
        },
        callee: Some(returning_an_int32()),
        own: returning_an_int32(),
        tabled: true,
    };
    let declared = prototype(Calling::TARGET, returning_an_int32(), int32);
    let (text, _) = render_calling(tail.artifact(), [declared]);
    assert!(text.contains("int32_t fcn_2000(int64_t);"), "{text}");
    assert!(text.contains("return (int32_t)fcn_2000(arg0);"), "{text}");
}

/// `int32_t* f(int32_t*)`, or its callee, in `rdi` and `rax`; `loss` is what the pointer lacks.
fn an_int32_pointer(loss: Option<r2source::SourceTypeLoss>) -> r2ssa::SourceFunctionInterface {
    let pointer = r2ssa::SourceTypeKind::Pointer {
        target_type_id: 0,
        const_target: false,
    };
    let types = [
        r2ssa::SourceType::new(0, r2ssa::SourceTypeKind::SignedInteger, 32, 32),
        r2ssa::SourceType::new(1, pointer, 64, 64).without(loss),
    ];
    let graph = r2ssa::SourceTypeGraph::new(types, []).expect("an int32_t and its pointer");
    let whole = r2ssa::SourceCarrierProjection::new(r2ssa::SourceCarrierKind::Full, 0, 64);
    let value = r2ssa::SourceLogicalValue::new(1, whole);
    let rdi = r2ssa::SourceAbiParameterSpec::new(0, register(RDI), r2ssa::SourceSlot::integer(0));
    r2ssa::SourceFunctionInterface::new_exact_with_logical_types(
        b"staged".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [rdi],
        r2ssa::SourceFunctionReturn::Register {
            storage: register(RAX),
        },
        [],
        [Some(value)],
        Some(value),
        Some(graph),
    )
    .map(|interface| interface.with_types(r2source::Confidence::of(r2source::Basis::Declared)))
    .and_then(|interface| interface.with_stack_pointer_storage(register(RSP)))
    .and_then(|interface| interface.with_return_address_storage(register(RIP)))
    .expect("an exact interface")
}

/// A tail returns a callee's result as it is at the function's own type, and a `uint64_t` as a
/// pointer by a cast: a C `return` converts between integers, and no integer to a pointer.
#[test]
fn a_tail_returns_an_integer_as_a_pointer_by_a_cast() {
    let unsigned = r2types::CTypeLike::Int {
        bits: 64,
        signedness: r2types::Signedness::Unsigned,
    };
    let returned = |callee: r2ssa::SourceFunctionInterface, at, own, returns| {
        let tail = Calling {
            tail: true,
            stored: None,
            result: r2ssa::SourceCallResult::Register {
                storage: at,
                width: callee.result_width().expect("a register result"),
            },
            callee: Some(callee.clone()),
            own,
            tabled: false,
        };
        let declared = prototype(Calling::TARGET, callee, returns);
        render_calling(tail.artifact(), [declared]).0
    };
    let rax = register(RAX);
    let callee = widths_returning(r2ssa::SourceFunctionReturn::Register { storage: rax });
    let text = returned(callee, rax, an_int32_pointer(None), unsigned);
    assert!(text.contains("return (int32_t*)fcn_2000("), "{text}");
    let xmm0 = register(XMM0);
    let double = returning_a_double(xmm0);
    let text = returned(double.clone(), xmm0, double, r2types::CTypeLike::Float(64));
    assert!(text.contains("return fcn_2000("), "{text}");
}

/// D890: the verdict names each declared subject its type graph holds without a qualifier.
#[test]
fn a_volatile_pointee_is_named_by_the_verdict() {
    let named = |loss| {
        let tail = Calling {
            tail: false,
            stored: None,
            result: r2ssa::SourceCallResult::Void,
            callee: Some(widths_returning(r2ssa::SourceFunctionReturn::Void)),
            own: an_int32_pointer(loss),
            tabled: false,
        };
        let (_, clauses) = verdict(tail.artifact());
        clauses.unheld_types().to_vec()
    };
    let loss = r2source::SourceTypeLoss::Volatile;
    assert_eq!(named(None), []);
    let subjects = ["the result", "parameter 0"].map(|subject| (subject.to_owned(), loss));
    assert_eq!(named(Some(loss)), subjects);
}

/// A call whose site states its result in `eax`, the low lane of the `rax` it defines, is
/// declared at that lane's class, `uint32_t`, not the whole register's.
#[test]
fn a_call_whose_result_is_a_low_lane_is_declared_at_the_lane() {
    let eax = r2ssa::CanonicalStorageId {
        size: 4,
        ..register(RAX)
    };
    let lane = Calling {
        tail: false,
        stored: Some(Varnode::register(RAX, 4)),
        result: r2ssa::SourceCallResult::Register {
            storage: eax,
            width: r2source::SourceResultWidth::whole(eax),
        },
        callee: None,
        own: widths_returning(r2ssa::SourceFunctionReturn::Void),
        tabled: false,
    };
    let (text, _) = render_calling(lane.artifact(), []);
    assert!(
        text.contains("r2sleigh_unproven_u32 fcn_2000(r2sleigh_unproven_u64);"),
        "{text}"
    );
    assert!(
        text.contains("= (uint64_t)(uint32_t)fcn_2000(arg0);"),
        "{text}"
    );
}

/// `double f(int64_t)` returning in `storage`: the value its low 64 bits carry.
fn returning_a_double(storage: r2ssa::CanonicalStorageId) -> r2ssa::SourceFunctionInterface {
    let types = [
        r2ssa::SourceType::new(0, r2ssa::SourceTypeKind::Float, 64, 64),
        r2ssa::SourceType::new(1, r2ssa::SourceTypeKind::SignedInteger, 64, 64),
    ];
    let graph = r2ssa::SourceTypeGraph::new(types, []).expect("a double and an int64_t");
    let carried = |kind, bits| r2ssa::SourceCarrierProjection::new(kind, 0, bits);
    let (full, low) = (
        r2ssa::SourceCarrierKind::Full,
        r2ssa::SourceCarrierKind::LowBits,
    );
    let rdi = r2ssa::SourceAbiParameterSpec::new(0, register(RDI), r2ssa::SourceSlot::integer(0));
    let low = match storage.size {
        8 => full,
        _ => low,
    };
    r2ssa::SourceFunctionInterface::new_exact_with_logical_types(
        b"staged".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [rdi],
        r2ssa::SourceFunctionReturn::Register { storage },
        [],
        [Some(r2ssa::SourceLogicalValue::new(1, carried(full, 64)))],
        Some(r2ssa::SourceLogicalValue::new(0, carried(low, 64))),
        Some(graph),
    )
    .map(|interface| interface.with_types(r2source::Confidence::of(r2source::Basis::Declared)))
    .and_then(|interface| interface.with_stack_pointer_storage(register(RSP)))
    .and_then(|interface| interface.with_return_address_storage(register(RIP)))
    .expect("an exact interface")
}

/// A tail from a function declared `double` but returning in `rax` is no C: the declared type
/// disagrees with the class its register holds, so no conversion of the callee's bits is written.
#[test]
fn a_tail_whose_declared_type_disagrees_with_its_register_is_refused() {
    let width = returning_an_int32()
        .result_width()
        .expect("a register result");
    let tail = Calling {
        tail: true,
        stored: None,
        result: r2ssa::SourceCallResult::Register {
            storage: register(RAX),
            width,
        },
        callee: Some(returning_an_int32()),
        own: returning_a_double(register(RAX)),
        tabled: false,
    };
    let (text, _) = render_calling(tail.artifact(), []);
    assert!(
        text.contains("r2dec gap: TailTransferNotRendered at 0x1000"),
        "{text}"
    );
    assert!(!text.contains("(double)"), "{text}");
}

/// The low `size` bytes of `xmm0`.
fn low_xmm0(size: u32) -> r2ssa::CanonicalStorageId {
    r2ssa::CanonicalStorageId {
        size,
        ..register(XMM0)
    }
}

/// A callee of an unproven result whose header names `rax`, its body writing `xmm0` too.
fn naming_rax() -> r2ssa::SourceFunctionInterface {
    widths_returning(r2ssa::SourceFunctionReturn::Unproven).with_result_carriers(
        r2source::SourceResultCarriers {
            integer: register(RAX),
            float: Some(low_xmm0(16)),
            second: None,
            integer_undefined: false,
            float_second: None,
            float_unwritten: false,
        },
    )
}

/// A call or tail to `callee`, its result the low `size` bytes of `xmm0`.
fn in_xmm0(tail: bool, size: u32, callee: r2ssa::SourceFunctionInterface) -> Calling {
    let returns = r2ssa::SourceFunctionReturn::Register {
        storage: low_xmm0(size),
    };
    Calling {
        tail,
        stored: Some(Varnode::register(XMM0, size)),
        result: r2ssa::SourceCallResult::register(low_xmm0(size)),
        callee: Some(callee),
        own: widths_returning(returns),
        tabled: false,
    }
}

/// A tail returns its callee's place only where the callee's header fills this function's: a whole
/// vector register crosses as its 128 bits, and a header naming `rax` fills none of it (D1007).
#[test]
fn a_tail_returns_a_float_place_only_where_the_callee_fills_it() {
    let whole = || {
        widths_returning(r2ssa::SourceFunctionReturn::Register {
            storage: low_xmm0(16),
        })
    };
    let (text, _) = render_calling(in_xmm0(true, 16, whole()).artifact(), []);
    assert!(
        text.contains("return r2sleigh_carrier_u128(fcn_2000(arg0));"),
        "{text}"
    );
    let (text, _) = render_calling(in_xmm0(true, 16, naming_rax()).artifact(), []);
    assert!(
        text.contains("r2dec gap: TailTransferNotRendered at 0x1000"),
        "{text}"
    );
}

/// A call whose callee's header names another register fills no byte the caller reads: the call is a
/// statement and the value a residual (D1007).
#[test]
fn a_call_that_fills_no_byte_of_its_register_leaves_a_residual() {
    let (text, _) = render_calling(in_xmm0(false, 8, naming_rax()).artifact(), []);
    assert!(text.contains("  fcn_2000(arg0);\n"), "{text}");
    assert!(text.contains("= r2sleigh_residual_"), "{text}");
    assert!(!text.contains("= fcn_2000("), "{text}");
}

/// A function of an unproven result whose place is the low `bytes` of `xmm0`.
fn placed_in_xmm0(bytes: u32) -> r2ssa::SourceFunctionInterface {
    let place = r2source::ResultPlace {
        slot: low_xmm0(16),
        bits: bytes * 8,
        above: r2source::SourceAbove::Undefined,
    };
    let unproven =
        r2source::SourceUnprovenResult::of([r2source::SourceResultCause::Ambiguous], Some(place));
    naming_rax().with_unproven_result(unproven.expect("a cause"))
}

/// A caller that reads the bytes its callee's place fills gets no mark, and one that reads a byte
/// above them gets a residual there (D1007).
#[test]
fn a_read_above_the_place_a_callee_fills_is_a_residual() {
    let reads = |bytes, filled| {
        render_calling(in_xmm0(false, bytes, placed_in_xmm0(filled)).artifact(), []).0
    };
    let word = |bits| {
        if bits == 128 {
            "__uint128_t"
        } else {
            "uint64_t"
        }
    };
    for bytes in [8, 16] {
        let text = reads(bytes, bytes);
        assert!(text.contains("fcn_2000(arg0)"), "{text}");
        assert!(!text.contains("r2sleigh_residual_u"), "{text}");
        let bits = bytes * 8;
        let returned = format!("return r2sleigh_carrier_u{bits}(({})xmm0_1);", word(bits));
        assert!(text.contains(&returned), "{text}");
    }
    let text = reads(16, 8);
    assert!(text.contains("fcn_2000(arg0)"), "{text}");
    assert!(text.contains("r2sleigh_residual_u"), "{text}");
    // The site states 8 bytes and its caller reads 16: the carrier that holds them has no value above.
    let mut narrow = in_xmm0(false, 16, placed_in_xmm0(8));
    narrow.result = r2ssa::SourceCallResult::register(low_xmm0(8));
    let (text, _) = render_calling(narrow.artifact(), []);
    let call = "r2sleigh_float_from_bits_64(fcn_2000(arg0)))";
    let marked = format!("{call} | r2sleigh_residual_u128(1) << 64;");
    assert!(text.contains(&marked), "{text}");
}

/// `return [rdi]`, or that float doubled where `sum`, in the low `size` bytes of `xmm0`.
fn returning_in_xmm0(size: u32, sum: bool) -> SsaArtifact {
    let dst = Varnode::register(XMM0, size);
    let mut block = R2ILBlock::new(0x9000, 4);
    block.push(R2ILOp::Load {
        dst: dst.clone(),
        space: r2il::SpaceId::Ram,
        addr: Varnode::register(RDI, 8),
        ordering: r2il::AccessOrdering::Plain,
    });
    if sum {
        block.push(R2ILOp::FloatAdd {
            dst: dst.clone(),
            a: dst.clone(),
            b: dst,
        });
    }
    block.push(R2ILOp::Return {
        target: Varnode::register(RIP, 8),
    });
    let arch = arch_with_eax();
    let inputs = r2ssa::DecompileInputs {
        arch: Some(&arch),
        function_interface: Some(widths_returning(r2ssa::SourceFunctionReturn::Register {
            storage: low_xmm0(size),
        })),
        conventions: Some(sysv_passing_in(&[RDI])),
        ..Default::default()
    };
    SsaArtifact::for_decompile_with(&[block], inputs)
        .expect("prepared")
        .with_name("sym.staged")
}

/// An unproven result leaves `xmm0` as its bits: a float through its bits, never converted, and a
/// whole register as its 128 (D1007).
#[test]
fn an_unproven_result_in_a_float_register_leaves_as_its_bits() {
    for (size, sum, returned) in [
        (
            8,
            false,
            "r2sleigh_carrier_u64((uint64_t)r2sleigh_load_u64(",
        ),
        (
            8,
            true,
            "r2sleigh_carrier_u64((uint64_t)r2sleigh_float_to_bits_64(",
        ),
        (
            16,
            false,
            "r2sleigh_carrier_u128((__uint128_t)r2sleigh_load_u128(",
        ),
    ] {
        let (text, _) = render(returning_in_xmm0(size, sum));
        assert!(text.contains(&format!("return {returned}")), "{text}");
    }
}

/// A call to the function's own entry is written at the header's types, its result read at the
/// class r2types states the function returns in (D779 S2).
#[test]
fn a_call_to_itself_reads_its_result_at_its_own_class() {
    let (text, _) = render(calling(0x1000, false));
    assert!(text.contains("rax_1 = sym_staged(arg0);"), "{text}");
    assert!(!text.contains("CallNotRendered"), "{text}");
}

/// SysV x86-64 passing integers in `passed`, its results in rax and xmm0.
fn sysv_passing_in(passed: &[u64]) -> r2source::Conventions {
    sysv_model(passed).conventions()
}

fn sysv_model(passed: &[u64]) -> r2source::convention::testing::Model {
    let (integer, float) = (
        r2source::convention::SlotClass::Integer,
        r2source::convention::SlotClass::Float,
    );
    let xmm0 = r2ssa::CanonicalStorageId {
        size: 16,
        ..register(XMM0)
    };
    r2source::convention::testing::model(r2ssa::ConventionId::SysVAmd64)
        .arguments(integer, passed.iter().copied().map(register))
        .result(integer, register(RAX))
        .result(float, xmm0)
        .killed(
            [RAX, RDI, RCX, RDX, R8]
                .map(register)
                .into_iter()
                .chain([xmm0]),
        )
        .preserved([RSP, RIP].map(register))
}

/// A context naming each `(entry, name, row)`: an import whose library row, if any, is `row`.
fn naming(
    callees: &[(u64, &str, Option<r2types::FunctionType>)],
) -> r2types::ParsedExternalContext {
    let facts = callees.iter().map(|(entry, name, row)| {
        let mut fact = r2types::CalleeFact::named(
            *entry,
            Some((*name).to_owned()),
            r2types::CalleeLinkage::Imported,
        );
        fact.signature.clone_from(row);
        (*entry, fact)
    });
    r2types::ParsedExternalContext {
        callee_facts: facts.collect(),
        ..Default::default()
    }
}

/// A call to `target` whose result, in `at`, it stores: `callee` its site's callee interface.
fn storing(callee: Option<r2ssa::SourceFunctionInterface>, at: u64) -> Calling {
    let storage = register(at);
    Calling {
        tail: false,
        stored: Some(Varnode::register(at, 8)),
        result: r2ssa::SourceCallResult::Register {
            storage,
            width: r2source::SourceResultWidth::whole(storage),
        },
        callee,
        own: widths_returning(r2ssa::SourceFunctionReturn::Void),
        tabled: false,
    }
}

/// [`storing`] the unstated result of [`unstated_callee`], whose interface its site carries.
fn storing_unstated(callee: Option<r2ssa::SourceFunctionInterface>) -> Calling {
    Calling {
        result: r2ssa::SourceCallResult::Unstated {
            carrier: register(RAX),
        },
        callee,
        ..storing(None, RAX)
    }
}

const DISAGREES: &str = "the call disagrees with its callee's declaration";

/// Every call to one callee spells its one declaration (D350); calls of one name reaching two
/// callees state two declarations, so all refuse, in either order.
#[test]
fn calls_of_one_name_declare_one_callee_and_two_callees_refuse() {
    let declared = prototype(
        Calling::TARGET,
        unstated_callee(),
        r2types::CTypeLike::Unknown,
    );
    let twice = storing_unstated(Some(unstated_callee()));
    let (text, _) = render_calling(
        twice.artifact_calling(&[0x2000, 0x2000], &[RDI], false),
        [declared],
    );
    assert_eq!(
        text.matches("r2sleigh_result_u64 fcn_2000(int64_t);")
            .count(),
        1,
        "{text}"
    );
    assert_eq!(
        text.matches("= fcn_2000(").count() + text.matches(" fcn_2000((int64_t)arg0);").count(),
        2,
        "{text}"
    );
    assert!(
        text.contains("2 callee prototypes supplied by the source"),
        "{text}"
    );
    for (first, second) in [(0x2000, 0x3000), (0x3000, 0x2000)] {
        let context = naming(&[(first, "helper", None), (second, "helper", None)]);
        let calls = storing_unstated(Some(holding_none()));
        let artifact = calls.artifact_calling(&[first, second], &[RDI], false);
        let (text, _) = render_calling_in(artifact, context, []);
        assert_eq!(
            text.matches(&format!("call to helper: {DISAGREES}"))
                .count(),
            2,
            "{text}"
        );
        assert!(!text.contains("helper("), "{text}");
    }
}

/// A call whose site does not carry the declared callee's interface reads no declaration of it, so
/// it is refused rather than declared at a second prototype.
#[test]
fn a_call_that_does_not_read_its_callee_s_declaration_is_refused() {
    let declared = prototype(
        Calling::TARGET,
        unstated_callee(),
        r2types::CTypeLike::Unknown,
    );
    let (text, _) = render_calling(storing_unstated(None).artifact(), [declared]);
    assert!(
        text.contains(&format!("call to fcn_2000: {DISAGREES}")),
        "{text}"
    );
    assert!(!text.contains("fcn_2000("), "{text}");
}

/// `int64_t f(int64_t)`, as a library row states it.
fn int64_of_int64() -> r2types::FunctionType {
    let int64 = r2types::CTypeLike::Int {
        bits: 64,
        signedness: r2types::Signedness::Signed,
    };
    r2types::FunctionType {
        return_type: int64.clone(),
        params: vec![int64],
        result_basis: r2source::Basis::Declared,
        bases: vec![r2source::Basis::Declared],
        variadic: false,
    }
}

/// A library row declares a callee r2types knows only from its body's carriers, or not at all
/// (a register no convention classes is passed); a declaration r2types states outranks the row.
#[test]
fn a_library_row_declares_a_callee_no_declaration_states() {
    let row = || naming(&[(Calling::TARGET, "labs", Some(int64_of_int64()))]);
    let projected = storing(Some(holding_none()), RAX).artifact();
    let (text, _) = render_calling_in(projected, row(), []);
    assert!(text.contains("int64_t labs(int64_t);"), "{text}");
    assert!(!text.contains("supplied by the source"), "{text}");
    let unclassed = storing(None, RAX).artifact_calling(&[Calling::TARGET], &[RCX], false);
    let (text, _) = render_calling_in(unclassed, row(), []);
    assert!(text.contains("int64_t labs(int64_t);"), "{text}");
    let declared = prototype(
        Calling::TARGET,
        unstated_callee(),
        r2types::CTypeLike::Unknown,
    );
    let read = storing_unstated(Some(unstated_callee())).artifact();
    let (text, _) = render_calling_in(read, row(), [declared]);
    assert!(
        text.contains("r2sleigh_result_u64 labs(int64_t);"),
        "{text}"
    );
    assert!(
        text.contains("1 callee prototype supplied by the source"),
        "{text}"
    );
}

/// `int64_t f(T *)`, `T` `pointee`, declared at `basis` by an interface of one parameter.
fn pointer_taking(
    pointee: &str,
    interface: r2ssa::SourceFunctionInterface,
) -> r2types::SourceOwnedCalleeSignature {
    let mut signature = int64_of_int64();
    let pointee = r2types::CTypeLike::Struct(r2ssa::AggregateName::tag(pointee));
    signature.params = vec![r2types::CTypeLike::Pointer(Box::new(pointee))];
    r2types::SourceOwnedCalleeSignature::declared(Calling::TARGET, interface, signature, 64)
        .expect("a pointer-taking declaration")
}

/// A declared pointer is spelled where its callee's graph lays out its tag, forward-declared as its
/// header does (W46); a tag nothing states, or two callees state apart, is refused.
#[test]
fn a_declared_pointer_is_spelled_only_where_its_tag_is_stated() {
    let rax = r2ssa::SourceFunctionReturn::Register {
        storage: register(RAX),
    };
    let laid_out = taking_a_struct_pointer();
    let (text, _) = render_calling(
        storing(Some(laid_out.clone()), RAX).artifact(),
        [pointer_taking("s", laid_out)],
    );
    assert!(text.contains("int64_t fcn_2000(struct s*);"), "{text}");
    let projected = one_parameter(rax, r2source::Basis::CarrierWidth);
    let (text, _) = render_calling(
        storing(Some(projected.clone()), RAX).artifact(),
        [pointer_taking("opaque", projected)],
    );
    assert!(text.contains("struct opaque;"), "{text}");
    assert!(text.contains("int64_t fcn_2000(struct opaque*);"), "{text}");
    let declared = one_parameter(rax, r2source::Basis::Declared);
    let (text, _) = render_calling(
        storing(Some(declared.clone()), RAX).artifact(),
        [pointer_taking("opaque", declared)],
    );
    let unspelled = "call to fcn_2000: its callee's declaration has no C spelling here";
    assert!(text.contains(unspelled), "{text}");
    assert!(!text.contains("opaque"), "{text}");
    // Two callees laying `s` out as a struct and as a union: no one declaration of `s` is C.
    let union = taking_a_tag_pointer(r2ssa::SourceTypeKind::Union { aggregate_id: 0 });
    let mut signature = int64_of_int64();
    let pointee = r2types::CTypeLike::Union(r2ssa::AggregateName::tag("s"));
    signature.params = vec![r2types::CTypeLike::Pointer(Box::new(pointee))];
    let as_union =
        r2types::SourceOwnedCalleeSignature::declared(0x3000, union.clone(), signature, 64)
            .expect("a union-taking declaration");
    let calls = [
        (Calling::TARGET, Some(taking_a_struct_pointer()), 1),
        (0x3000, Some(union), 1),
    ];
    let artifact = storing(None, RAX).artifact_calling_each(&calls, &[RDI], false);
    let (text, _) = render_calling(
        artifact,
        [pointer_taking("s", taking_a_struct_pointer()), as_union],
    );
    assert!(text.contains(unspelled), "{text}");
    assert!(text.contains(&unspelled.replace("2000", "3000")), "{text}");
    assert!(
        !text.contains("struct s") && !text.contains("union s"),
        "{text}"
    );
}

/// `int64_t f(struct s *)`, its graph laying out `struct s { int32_t a; }`, its types declared.
fn taking_a_struct_pointer() -> r2ssa::SourceFunctionInterface {
    taking_a_tag_pointer(r2ssa::SourceTypeKind::Struct { aggregate_id: 0 })
}

/// [`taking_a_struct_pointer`], `s` laid out as `tag`, a struct or a union.
fn taking_a_tag_pointer(tag: r2ssa::SourceTypeKind) -> r2ssa::SourceFunctionInterface {
    let pointer = r2ssa::SourceTypeKind::Pointer {
        target_type_id: 0,
        const_target: false,
    };
    let types = [
        r2ssa::SourceType::new(0, tag, 32, 32),
        r2ssa::SourceType::new(1, r2ssa::SourceTypeKind::SignedInteger, 32, 32),
        r2ssa::SourceType::new(2, pointer, 64, 64),
        r2ssa::SourceType::new(3, r2ssa::SourceTypeKind::SignedInteger, 64, 64),
    ];
    let members = [r2ssa::SourceAggregateMember::new(0, 1, 0, 32, "a")];
    let layout =
        r2ssa::SourceAggregateLayout::new(0, 0, 32, 32, r2ssa::AggregateName::tag("s"), members);
    let graph = r2ssa::SourceTypeGraph::new(types, [layout]).expect("a struct s");
    let rdi = r2ssa::SourceAbiParameterSpec::new(0, register(RDI), r2ssa::SourceSlot::integer(0));
    let full = r2ssa::SourceCarrierProjection::new(r2ssa::SourceCarrierKind::Full, 0, 64);
    r2ssa::SourceFunctionInterface::new_exact_with_logical_types(
        b"staged".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [rdi],
        r2ssa::SourceFunctionReturn::Register {
            storage: register(RAX),
        },
        [],
        [Some(r2ssa::SourceLogicalValue::new(2, full))],
        Some(r2ssa::SourceLogicalValue::new(3, full)),
        Some(graph),
    )
    .map(|interface| interface.with_types(r2source::Confidence::of(r2source::Basis::Declared)))
    .and_then(|interface| interface.with_stack_pointer_storage(register(RSP)))
    .and_then(|interface| interface.with_return_address_storage(register(RIP)))
    .expect("an exact interface")
}

/// A data object's name is no global where the function or a callee it declares has it.
#[test]
fn a_data_symbol_is_no_global_where_the_function_or_a_callee_has_its_name() {
    let render = |name| {
        let calls = storing(Some(holding_none()), RAX).artifact_calling(&[0x3000], &[RDI], false);
        let context = naming(&[(0x3000, "helper", Some(int64_of_int64()))]);
        render_calling_in(calls.with_data_symbol(0x2000, name), context, []).0
    };
    let text = render("obj.counter");
    assert!(
        text.contains("r2sleigh_store_u64((void*)&counter,"),
        "{text}"
    );
    for taken in ["obj.helper", "sym_staged"] {
        let text = render(taken);
        assert!(
            text.contains("r2sleigh_store_u64((void*)(uint64_t)0x2000U,"),
            "{text}"
        );
    }
}

/// A slot the callee ignores is declared at its typed residual whatever the declaration types it,
/// and every other parameter at the declaration's type.
#[test]
fn an_ignored_slot_is_declared_at_its_typed_residual() {
    let hole = r2ssa::SourceSlot {
        basis: r2source::Basis::Convention,
        ..r2ssa::SourceSlot::integer(0)
    };
    let rdi = r2ssa::SourceAbiParameterSpec::new(0, register(RDI), hole);
    let rsi = r2ssa::SourceAbiParameterSpec::new(1, register(RCX), r2ssa::SourceSlot::integer(1));
    let interface = r2ssa::SourceFunctionInterface::new_exact(
        b"staged".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [rdi, rsi],
        r2ssa::SourceFunctionReturn::Register {
            storage: register(RAX),
        },
        [],
    )
    .map(|interface| interface.with_types(r2source::Confidence::of(r2source::Basis::Declared)))
    .and_then(|interface| interface.with_stack_pointer_storage(register(RSP)))
    .and_then(|interface| interface.with_return_address_storage(register(RIP)))
    .expect("an exact interface");
    let mut signature = int64_of_int64();
    signature.params.push(signature.params[0].clone());
    signature.bases.push(r2source::Basis::Declared);
    let declared = r2types::SourceOwnedCalleeSignature::declared(
        Calling::TARGET,
        interface.clone(),
        signature,
        64,
    );
    let calls =
        storing(Some(interface), RAX).artifact_calling(&[Calling::TARGET], &[RDI, RCX], false);
    let (text, _) = render_calling(calls, declared);
    assert!(
        text.contains("int64_t fcn_2000(r2sleigh_unread_u64, int64_t);"),
        "{text}"
    );
}

/// A parameter handed only to a callee slot that proves no type is unproven as any undeclared
/// scalar is: its spelling says so, and no proof line repeats it (D862, D884).
#[test]
fn a_parameter_handed_only_to_an_unproven_slot_is_unproven_by_its_spelling() {
    let signature = r2types::FunctionType {
        return_type: r2types::CTypeLike::Void,
        params: vec![r2types::unproven_parameter(64)],
        result_basis: r2source::Basis::CarrierWidth,
        bases: vec![r2source::Basis::CarrierWidth],
        variadic: false,
    };
    let callee = widths_returning(r2ssa::SourceFunctionReturn::Void);
    let declared = r2types::SourceOwnedCalleeSignature::declared(
        Calling::TARGET,
        callee.clone(),
        signature,
        64,
    )
    .expect("a prototype the interface states");
    let handed = Calling {
        tail: false,
        stored: None,
        result: r2ssa::SourceCallResult::Void,
        callee: Some(callee),
        own: widths_returning(r2ssa::SourceFunctionReturn::Void),
        tabled: false,
    };
    let (text, _) = render_calling(handed.artifact(), [declared]);
    assert!(
        text.contains("sym_staged(r2sleigh_unproven_u64 arg0)"),
        "{text}"
    );
    // Its own type is what no declaration states: the callee's slot is not its cause.
    assert!(!text.contains("parameter 0 is unproven"), "{text}");
}

/// A tail no call-site interface reads is `Refused`: the header is the carrier typedef, never a
/// plain word, and the verdict `refused` at grade unknown, never proven (D833, the audit's D3).
#[test]
fn a_refused_tail_call_result_is_the_carrier_typedef_with_a_refused_verdict() {
    let callee = Varnode::new(r2il::SpaceId::Ram, Calling::TARGET, 8);
    let mut block = R2ILBlock::new(0x1000, 5);
    block.push_from(
        R2ILOp::Branch {
            target: callee.clone(),
        },
        0x1000,
    );
    let identity = r2ssa::SourceCallSiteIdentity::new(
        0x1000,
        r2ssa::CanonicalStorageId::from_varnode(&callee),
    );
    let rax = r2ssa::SourceFunctionReturn::Register {
        storage: register(RAX),
    };
    let own = widths_returning(rax).with_closed_result(r2source::SourceClosedDecision {
        result: Some(r2source::SourceClosedResult::Read(
            r2source::SourceReadLanes::Float { bytes: 8 },
        )),
        integer_unread: false,
        through_slot: false,
    });
    let arch = arch_with_eax();
    let inputs = r2ssa::DecompileInputs {
        arch: Some(&arch),
        function_interface: Some(own),
        conventions: Some(sysv_passing_in(&[RDI])),
        tail_call_identities: vec![identity],
        ..Default::default()
    };
    let artifact = SsaArtifact::for_decompile_with(&[block], inputs)
        .expect("prepared")
        .with_name("sym.staged");
    let request = r2types::TypeAnalysisRequest::new(
        Arc::new(artifact),
        r2types::ParsedExternalContext::default(),
    )
    .expect("a request");
    let facts = (r2types::build_source_owned_type_analysis(request).expect("an analysis"))
        .finalize_for_decompile()
        .expect("sealed facts");
    let refused = r2types::ReturnTypeRefusal::UnreadTailCall;
    let fact = facts.return_type();
    let stated = match fact {
        Some(r2types::ReturnTypeFact::Refused { refusal, .. }) => Some(*refusal),
        _ => None,
    };
    assert_eq!(stated, Some(refused), "{fact:?}");
    let input = r2dec::render::RenderInput::new(&facts, 64);
    let rendered = r2dec::render::render(&input, &Unbounded).expect("a rendering");
    let (function, _) = rendered.into_parts();
    let clauses = function
        .emission()
        .proof_clauses()
        .expect("a body's verdict");
    let text = function.text();
    assert!(
        text.starts_with("r2sleigh_result_u64 sym_staged("),
        "{text}"
    );
    assert_eq!(
        clauses.result().state,
        r2dec::ResultState::Refused(refused),
        "{text}"
    );
    assert_eq!(clauses.result().state.grade(), r2source::Grade::Unknown);
    assert!(
        text.contains("the result is refused (UnreadTailCall)"),
        "{text}"
    );
}

/// A pair call's value is held once in a local of both widths, which no declaration types; the half
/// that is read is its bits. A declaration that is no source local leaves their number unknown.
#[test]
fn a_pair_result_is_held_once_in_an_unproven_local() {
    let pair = Calling {
        tail: false,
        stored: Some(Varnode::register(RDX, 8)),
        result: r2ssa::SourceCallResult::Pair {
            low: register(RAX),
            high: register(RDX),
        },
        callee: None,
        own: widths_returning(r2ssa::SourceFunctionReturn::Void),
        tabled: false,
    };
    let (text, clauses) = verdict(pair.artifact());
    assert!(text.contains("r2sleigh_unproven_u128 pair_1000;"), "{text}");
    assert_eq!(text.matches("pair_1000 = ").count(), 1, "{text}");
    assert!(text.contains("pair_1000 >> "), "{text}");
    assert!(clauses.source_local_count_unknown(), "{text}");
}

/// Where the convention states the entry stack's alignment, the frame is one array of bytes no
/// declaration types (D884).
#[test]
fn the_frame_is_an_array_of_unproven_bytes() {
    let aligned = |forms: &mut r2source::convention::BoundaryForms| {
        forms.entry_stack = Some(r2source::SourceEntryStack {
            alignment: 16,
            residue: 8,
        });
    };
    let conventions = sysv_model(&[RDI]).forms(aligned).conventions();
    // `*(rsp - 0x18) = 1; *rdi = rsp - 0x18`: the word's address leaves the function.
    let at = Varnode::unique(0x10, 8);
    let store = |addr: Varnode, val: Varnode| R2ILOp::Store {
        space: r2il::SpaceId::Ram,
        addr,
        val,
        ordering: r2il::AccessOrdering::Plain,
    };
    let mut block = R2ILBlock::new(0x1000, 0x10);
    block.push(R2ILOp::IntSub {
        dst: at.clone(),
        a: Varnode::register(RSP, 8),
        b: Varnode::constant(0x18, 8),
    });
    block.push(store(at.clone(), Varnode::constant(1, 8)));
    block.push(store(Varnode::register(RDI, 8), at));
    block.push(ret());
    let own = widths_returning(r2ssa::SourceFunctionReturn::Void);
    let inputs = r2ssa::DecompileInputs {
        arch: Some(&arch()),
        function_interface: Some(own),
        conventions: Some(conventions),
        ..Default::default()
    };
    let artifact = SsaArtifact::for_decompile_with(&[block], inputs)
        .expect("prepared")
        .with_name("sym.staged");
    let (text, _) = render(artifact);
    assert!(text.contains("r2sleigh_unproven_u8 frame["), "{text}");
}

const RSI: u64 = 0x30;

/// `rdi = 5; rsi = 7; xmm1 = 0; call 0x2000; return`, the callee a floor of `floor` that may read
/// `xmm1` past them: the call's arity is refused, its floor proven; `wide` first squares 32 bytes at `xmm0`.
fn past_a_floor(floor_of: &[(u64, u32)], wide: bool) -> SsaArtifact {
    use r2source::convention::SlotClass;
    let [rsi, xmm1] = [RSI, 0x1220];
    let mut spec = r2il::ArchSpec::new("x86-64");
    spec.addr_size = 8;
    for (name, offset) in [
        ("rax", RAX),
        ("rdi", RDI),
        ("rsi", rsi),
        ("xmm0", XMM0),
        ("xmm1", xmm1),
        ("rip", 0x40),
    ] {
        spec.add_register(r2il::RegisterDef::new(name, offset, 8));
    }
    let mut block = R2ILBlock::new(0x1000, 20);
    let copy = |dst, value| R2ILOp::Copy {
        dst: Varnode::register(dst, 8),
        src: Varnode::constant(value, 8),
    };
    let callee = Varnode::new(r2il::SpaceId::Ram, 0x2000, 8);
    let squared = R2ILOp::IntMult {
        dst: Varnode::register(XMM0, 32),
        a: Varnode::register(XMM0, 32),
        b: Varnode::register(XMM0, 32),
    };
    let ops = [
        copy(RDI, 5),
        copy(rsi, 7),
        copy(xmm1, 0),
        R2ILOp::Call { target: callee },
    ];
    let ops = wide.then_some(squared).into_iter().chain(ops);
    for (at, op) in (0x1000..).zip(ops) {
        block.push_from(op, at);
    }
    let rip = Varnode::register(0x40, 8);
    block.push_from(R2ILOp::Return { target: rip }, 0x1010);
    let conventions = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
        .arguments(SlotClass::Integer, [RDI, rsi].map(register))
        .arguments(SlotClass::Float, [XMM0, xmm1].map(register))
        .result(SlotClass::Integer, register(RAX))
        .killed([RAX, RDI, rsi, xmm1].map(register))
        .conventions();
    let interface = |name: &[u8], parameters: &[(u64, u32)]| {
        let parameters = (parameters.iter().enumerate()).map(|(index, (offset, size))| {
            let slot = r2ssa::SourceSlot::integer(index as u32);
            let storage = r2ssa::CanonicalStorageId {
                size: *size,
                ..register(*offset)
            };
            r2ssa::SourceAbiParameterSpec::new(index as u32, storage, slot)
        });
        r2ssa::SourceFunctionInterface::new(
            name.to_vec(),
            r2source::ConventionId::SysVAmd64,
            parameters.collect::<Vec<_>>(),
            r2ssa::SourceFunctionReturn::Void,
            Vec::<r2ssa::SourceStackSlotSpec>::new(),
        )
        .expect("an interface")
    };
    let handed = r2source::SourceFloorCause::HandedOn(r2source::SourceUnprovenCall::Indirect);
    let floor = r2source::SourceArityFloor::of([handed]).expect("a floor");
    let callee =
        interface(b"callee", floor_of).with_arity_floor(floor.reading_past([register(xmm1)]));
    let arch = r2ssa::Arch::new(spec);
    let inputs = r2ssa::DecompileInputs {
        arch: Some(&arch),
        function_interface: Some(interface(b"caller", &[])),
        conventions: Some(conventions),
        callee_interfaces: std::iter::once((0x2000, callee)).collect(),
        ..Default::default()
    };
    SsaArtifact::for_decompile_with(&[block], inputs)
        .expect("prepared")
        .with_name("sym.staged")
}

/// A call refused past its floor is a gap whose residual passes the floor's values, in order, and
/// is never written as the call (shared-analyses §6.3).
#[test]
fn a_call_refused_past_its_floor_passes_its_floor_in_the_gap() {
    let (text, _) = render(past_a_floor(&[(RDI, 8), (RSI, 8)], false));
    assert_eq!(
        call_gap_residual(&text),
        "r2sleigh_residual_void(1, (uint64_t)5U, (uint64_t)7U)",
        "{text}"
    );
    assert!(!text.contains("fcn_2000("), "{text}");
}

/// The residual of `text`'s call gap at `0x1000`, up to its comment.
fn call_gap_residual(text: &str) -> &str {
    let gap = (text.lines()).find(|line| line.contains("CallNotRendered at 0x1000"));
    let gap = gap.unwrap_or_else(|| panic!("a call gap: {text}"));
    let residual = gap.trim_start().split("; /* r2dec gap").next();
    residual.unwrap_or_default()
}

/// A floor position holding what the caller was entered with, or a value C has no type for, is a
/// residual at its own position: the values beside it are still passed.
#[test]
fn a_position_a_gap_cannot_spell_drops_none_of_the_others() {
    let floor = [(XMM0, 8), (RDI, 8)];
    let (text, clauses) = verdict(past_a_floor(&floor, false));
    let residual = call_gap_residual(&text);
    assert!(residual.ends_with("(2), (uint64_t)5U)"), "{text}");
    let named = (clauses.unassigned().iter()).any(|(cause, reads)| {
        *cause == r2dec::UnassignedCause::Held && reads.iter().any(|read| read.name == "XMM0_0")
    });
    assert!(named, "{text}");

    let (text, _) = render(past_a_floor(&[(XMM0, 32), (RDI, 8)], true));
    assert_eq!(
        call_gap_residual(&text),
        "r2sleigh_residual_void(1, r2sleigh_residual_u64(2), (uint64_t)5U)",
        "{text}"
    );
}
