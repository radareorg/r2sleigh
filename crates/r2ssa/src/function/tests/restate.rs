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
    captured(blocks, calls)
}

/// A function of `blocks` (the first its entry) captured on an amd64 machine and lifted.
pub(super) fn captured(
    blocks: Vec<r2source::native::NativeBlock>,
    calls: Vec<r2source::native::NativeCall>,
) -> (r2sleigh_lift::TrustedLiftedFunction, crate::Arch) {
    captured_over(blocks, calls, Vec::new())
}

/// [`captured`], with the bytes the program never writes at each address the body loads from.
pub(super) fn captured_over(
    blocks: Vec<r2source::native::NativeBlock>,
    calls: Vec<r2source::native::NativeCall>,
    read_only: Vec<(u64, Vec<u8>)>,
) -> (r2sleigh_lift::TrustedLiftedFunction, crate::Arch) {
    let load = r2abi::statement::LoadBase::Unstated;
    captured_in(blocks, calls, read_only, load, Vec::new())
}

/// [`captured_over`] from an image that states where it loads and which ranges its static data has.
fn captured_in(
    blocks: Vec<r2source::native::NativeBlock>,
    calls: Vec<r2source::native::NativeCall>,
    read_only: Vec<(u64, Vec<u8>)>,
    load: r2abi::statement::LoadBase,
    static_data: Vec<(u64, u64)>,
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
        read_only,
        load,
        static_data,
        data_symbols: Vec::new(),
        data_types: None,
        code_pointer_tables: Vec::new(),
        interface: None,
        parameter_names: Vec::new(),
        stack_slot_names: Vec::new(),
        signature: None,
        closed_result: None,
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

/// What an access adds to an address of static data is an index, however displaced since, where the
/// image stays put; elsewhere the sum is undecided, and a displacement as large keeps its base.
#[test]
fn an_index_into_static_data_is_told_from_a_displaced_pointer() {
    use r2abi::statement::LoadBase;
    let stored = |bytes: &[u8], load| {
        let block = r2source::native::NativeBlock {
            address: 0x1000,
            bytes: bytes.to_vec(),
            successors: Vec::new(),
            switch: None,
            unresolved: false,
        };
        let (lifted, _) = captured_in(
            vec![block],
            Vec::new(),
            Vec::new(),
            load,
            vec![(0x9000, 0x9100)],
        );
        let artifact = TrustedSsaArtifact::prepare(lifted).expect("it prepares");
        let artifact = artifact.artifact();
        let indexes = &artifact.certificates().static_data_indexes;
        let graph = artifact.graph();
        let store = (graph.insts.iter())
            .find_map(|inst| match graph.op(inst.id) {
                Some(crate::SSAOp::Store { addr, .. }) => Some(*addr),
                _ => None,
            })
            .expect("a store");
        let sum = graph.def_inst(store).expect("a sum");
        let based = artifact.displaced_from(sum).is_some();
        (indexes.contains(store), based)
    };
    // lea rcx, [rip + 0x7ff9 + 0x10]; mov byte [rcx + rdi], 5; ret
    let table = [
        0x48, 0x8d, 0x0d, 0x09, 0x80, 0, 0, 0xc6, 0x04, 0x39, 0x05, 0xc3,
    ];
    // The same with `lea rax, [rcx + rdi]; mov byte [rax + 4], 5`.
    let ahead = [
        0x48, 0x8d, 0x0d, 0x09, 0x80, 0, 0, 0x48, 0x8d, 0x04, 0x39, 0xc6, 0x40, 0x04, 0x05, 0xc3,
    ];
    // mov byte [rdi + 0x9010], 5; ret
    let field = [0xc6, 0x87, 0x10, 0x90, 0, 0, 0x05, 0xc3];
    for (load, proven) in [(LoadBase::Slid, false), (LoadBase::Linked, true)] {
        assert_eq!(stored(&table, load), (proven, false), "{load:?}");
        assert_eq!(stored(&ahead, load).0, proven, "{load:?}");
    }
    assert_eq!(stored(&field, LoadBase::Slid), (false, true));
    assert_eq!(stored(&field, LoadBase::Linked), (true, false));
}

/// An access on a value extended from a parameter's low half is based on no parameter, whether a
/// constant displaces it or nothing does; one on the whole parameter is.
#[test]
fn an_access_on_an_extended_lane_has_no_parameter_base() {
    let based = |bytes: &[u8]| {
        let block = r2source::native::NativeBlock {
            address: 0x1000,
            bytes: bytes.to_vec(),
            successors: Vec::new(),
            switch: None,
            unresolved: false,
        };
        let (lifted, _) = captured(vec![block], Vec::new());
        let artifact = TrustedSsaArtifact::prepare(lifted).expect("it prepares");
        let artifact = artifact.artifact();
        let graph = artifact.graph();
        let address = (graph.insts.iter())
            .find_map(|inst| match graph.op(inst.id) {
                Some(crate::SSAOp::Store { addr, .. }) => Some(*addr),
                _ => None,
            })
            .expect("a store");
        let object = (artifact.certificates().memory_accesses.values())
            .find(|access| access.address == address)
            .and_then(|access| artifact.objects().object(access.object));
        let parameter = matches!(
            object.map(|object| &object.kind),
            Some(crate::ObjectKind::Parameter { .. })
        );
        let displaced = (graph.def_inst(address)).and_then(|sum| artifact.displaced_from(sum));
        (parameter, displaced.is_some())
    };
    const EXTENDS: [&[u8]; 2] = [&[0x89, 0xf8], &[0x48, 0x63, 0xc7]]; // mov eax, edi; movsxd rax, edi
    for extend in EXTENDS {
        let ahead = [extend, &[0xc6, 0x40, 0x08, 0x05, 0xc3]].concat(); // mov byte [rax + 8], 5
        assert_eq!(based(&ahead), (false, false), "{extend:x?}");
        let at = [extend, &[0xc6, 0x00, 0x05, 0xc3]].concat(); // mov byte [rax], 5
        assert_eq!(based(&at), (false, false), "{extend:x?}");
    }
    assert_eq!(based(&[0xc6, 0x47, 0x08, 0x05, 0xc3]), (true, true)); // mov byte [rdi + 8], 5
}
