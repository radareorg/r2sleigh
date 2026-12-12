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

fn register(offset: u64) -> r2ssa::CanonicalStorageId {
    r2ssa::CanonicalStorageId {
        space: r2ssa::CanonicalStorageSpace::Register,
        offset,
        size: 8,
    }
}

/// x86-64's registers this file reads, each whole.
fn arch() -> r2ssa::Arch {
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
    r2ssa::Arch::new(arch)
}

/// `f(rdi)` returning `rax` through `rip`, the return address.
fn prepared(blocks: &[R2ILBlock]) -> SsaArtifact {
    let rdi = r2ssa::SourceAbiParameterSpec::new(0, register(RDI), r2ssa::SourceSlot::integer(0));
    let interface = r2ssa::SourceFunctionInterface::new_exact(
        b"staged".to_vec(),
        r2source::ConventionId::SysVAmd64,
        [rdi],
        r2ssa::SourceFunctionReturn::Register {
            storage: register(RAX),
        },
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
r2sleigh_result_u64 sym_staged(r2sleigh_word_u64 arg0)
{
    /* r2dec proof: no individual construct is marked; 11 source obligations: 10 rendered, 1 elided, 0 refused; 4 statements rendered; the result is unproven (Written): 3 unproven-return carried */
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
