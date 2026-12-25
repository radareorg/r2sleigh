//! A restated build kept only where its frame walk decides what its borrowed phases read (D738).

use std::collections::{BTreeMap, BTreeSet};

use crate::call_reads::{StackWrites, Transfers};
use crate::{CalleeEvidence, SsaExecutionControl, TrustedSsaArtifact};

/// `g: ret`; `f: sub rsp, 0x18; mov [rsp + 8], rdi; call g; mov edx, [rsp + 8];
/// mov rax, [rsp + 8]; add eax, edx; add rsp, 0x18; ret`: a slot read at two widths past a call.
const SPILLED: &[u8] = &[
    0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1000 g: ret
    0x48, 0x83, 0xec, 0x18, // 1010 f: sub rsp, 0x18
    0x48, 0x89, 0x7c, 0x24, 0x08, // 1014 mov [rsp + 8], rdi
    0xe8, 0xe2, 0xff, 0xff, 0xff, // 1019 call g
    0x8b, 0x54, 0x24, 0x08, // 101e mov edx, [rsp + 8]
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1022 mov rax, [rsp + 8]
    0x01, 0xd0, // 1027 add eax, edx
    0x48, 0x83, 0xc4, 0x18, // 1029 add rsp, 0x18
    0xc3, // 102d ret
];

/// The amd64 machine a capture states, with the SysV argument, result and preserved registers.
fn amd64(embedded: &r2sleigh_lift::EmbeddedMachine) -> r2source::native::NativeMachine {
    let register = |name: &str| {
        let register = (embedded.arch.registers.iter())
            .find(|register| register.name.eq_ignore_ascii_case(name))
            .expect("a named register");
        r2source::CanonicalStorageId {
            space: r2source::CanonicalStorageSpace::Register,
            offset: register.offset,
            size: register.size,
        }
    };
    let roles = r2source::SourceMachineRoles::new(Some(register("RIP")), Some(register("RSP")))
        .expect("machine roles")
        .with_role_register_names(r2source::SourceRoleRegisterNames::new(
            Some("RIP"),
            Some("RSP"),
            None,
        ));
    let conventions = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
        .arguments(
            r2source::convention::SlotClass::Integer,
            ["RDI", "RSI", "RDX", "RCX", "R8", "R9"].map(register),
        )
        .result(r2source::convention::SlotClass::Integer, register("RAX"))
        .preserved(["RSP", "RBX", "RBP", "R12", "R13", "R14", "R15"].map(register))
        .stack(8, 8)
        .conventions();
    r2source::native::NativeMachine {
        arch_id: "x86".to_owned(),
        cpu_id: embedded.cpu.to_owned(),
        bits: 64,
        endianness: r2source::SourceEndianness::Little,
        roles,
        conventions,
    }
}

/// `f` of [`SPILLED`] captured on an amd64 machine and lifted.
fn lifted() -> (r2sleigh_lift::TrustedLiftedFunction, crate::Arch) {
    lifted_deciding(None)
}

/// `f` of [`SPILLED`], with what r2engine's closed world decided of its result.
fn lifted_deciding(
    closed: Option<r2source::SourceClosedDecision>,
) -> (r2sleigh_lift::TrustedLiftedFunction, crate::Arch) {
    use r2source::native::{NativeBlock, NativeCall};
    let blocks = vec![
        NativeBlock {
            address: 0x1010,
            bytes: SPILLED[0x10..0x1e].to_vec(),
            successors: vec![(r2source::AdvisorySuccessorKind::Fallthrough, 0x101e)],
            switch: None,
            unresolved: false,
        },
        NativeBlock {
            address: 0x101e,
            bytes: SPILLED[0x1e..].to_vec(),
            successors: Vec::new(),
            switch: None,
            unresolved: false,
        },
    ];
    let calls = vec![NativeCall {
        instruction: 0x1019,
        target: 0x1000,
        name: None,
        transfer: r2source::AdvisoryCallTransfer::Call,
        linkage: r2source::AdvisoryCalleeLinkage::Internal,
    }];
    captured_deciding(blocks, calls, closed)
}

/// A function of `blocks` (the first its entry) captured on an amd64 machine and lifted.
pub(super) fn captured(
    blocks: Vec<r2source::native::NativeBlock>,
    calls: Vec<r2source::native::NativeCall>,
) -> (r2sleigh_lift::TrustedLiftedFunction, crate::Arch) {
    captured_deciding(blocks, calls, None)
}

fn captured_deciding(
    blocks: Vec<r2source::native::NativeBlock>,
    calls: Vec<r2source::native::NativeCall>,
    closed_result: Option<r2source::SourceClosedDecision>,
) -> (r2sleigh_lift::TrustedLiftedFunction, crate::Arch) {
    let embedded = r2sleigh_lift::embedded_machine("x86-64").expect("an x86-64 machine");
    let machine = amd64(&embedded);
    let function = r2source::native::NativeFunction {
        address: blocks[0].address,
        name: "sym.f".to_owned(),
        blocks,
        calls,
        string_literals: Vec::new(),
        immutable_literals: Vec::new(),
        read_only: Vec::new(),
        load: r2abi::statement::LoadBase::Unstated,
        data_symbols: Vec::new(),
        data_types: None,
        code_pointer_tables: Vec::new(),
        interface: None,
        parameter_names: Vec::new(),
        stack_slot_names: Vec::new(),
        signature: None,
        closed_result,
        frame_saves: Vec::new(),
        landing_pads: 0,
        member_calls: Vec::new(),
    };
    let snapshot = r2source::native::capture(&machine, function).expect("a capture");
    let lifted = r2sleigh_lift::Disassembler::lift_owned_function(snapshot).expect("a lift");
    (
        lifted,
        crate::Arch::new(std::sync::Arc::clone(&embedded.arch)),
    )
}

/// `g` stated to write `spans` of its caller's stack, from its pointer.
fn writing(spans: Vec<(i64, i64)>) -> CalleeEvidence {
    let writes = StackWrites::within(spans, Transfers::classified());
    CalleeEvidence {
        writes: BTreeMap::from([(0x1000, writes)]),
        ..CalleeEvidence::default()
    }
}

/// D738: `g` stated to write nothing frees the slot its unstated call may write, so the build the
/// address phase read is rebuilt; a second statement that moves no decision keeps it.
#[test]
fn a_statement_that_frees_a_slot_rebuilds_and_one_that_moves_nothing_keeps() {
    let (lifted, arch) = lifted();
    let (control, premises) = (SsaExecutionControl::default(), BTreeSet::new());
    let unstated = TrustedSsaArtifact::construct_with_callee_interfaces(
        lifted,
        Some(&arch),
        &control,
        &CalleeEvidence::default(),
        &premises,
    )
    .expect("a construction");
    let (freed, kept) = (unstated.restated(Some(&arch), &control, &writing(vec![]), &premises))
        .expect("a restatement");
    assert!(
        !kept,
        "the slot the call may write is free once g states it writes nothing"
    );
    let (_, kept) = (freed.restated(Some(&arch), &control, &writing(vec![(-8, -8)]), &premises))
        .expect("a restatement");
    assert!(kept, "an empty span of other spelling frees the same slots");
}

/// D837: a closed-world decision taken under C's premise for an unstated language reaches the
/// result's premises beside the closed world's; a stated language adds none.
#[test]
fn the_closed_decision_s_language_premise_reaches_the_result() {
    let premises_of = |unstated_language| {
        let decision = r2source::SourceClosedDecision {
            result: Some(r2source::SourceClosedResult::Unread),
            integer_unread: true,
            through_slot: false,
            unstated_language,
        };
        let (lifted, arch) = lifted_deciding(Some(decision));
        let control = SsaExecutionControl::default();
        let artifact = TrustedSsaArtifact::construct_with_callee_interfaces(
            lifted,
            Some(&arch),
            &control,
            &CalleeEvidence::default(),
            &BTreeSet::new(),
        )
        .expect("a construction");
        let sealed = artifact.seal(&control).expect("a seal");
        let boundary = sealed
            .boundary_without_facts()
            .expect("an undeclared boundary");
        boundary.premises
    };
    let (c, closed) = (
        r2source::Premise::SourceLanguageC,
        r2source::Premise::ClosedWorld,
    );
    assert_eq!(premises_of(true), BTreeSet::from([closed, c]));
    assert_eq!(premises_of(false), BTreeSet::from([closed]));
}
