//! The frame objects an address names, read off a captured x86-64 function.

use std::collections::BTreeSet;

use crate::semantic::ObjectKind;
use crate::{CalleeEvidence, SsaExecutionControl, TrustedSsaArtifact};
use r2il::SpaceId;

/// `p = a & 1 ? other : &total; return p[i]` at `0x1000`, `index` computing `rsi` and `load` reading
/// the byte: the artifact and the address of its byte load through the select.
fn selected_byte_load(
    other: &[u8],
    index: &[u8],
    load: [u8; 4],
) -> (TrustedSsaArtifact, crate::graph::ValueId) {
    let mut bytes = vec![
        0x48, 0xc7, 0x44, 0x24, 0xb0, 0, 0, 0, 0, // mov qword [rsp - 0x50], 0
        0x0f, 0x1f, 0x44, 0x00, 0x00, // nop: `buf` is accessed only through `p`
        0x48, 0x8d, 0x44, 0x24, 0xb0, // lea rax, [rsp - 0x50]
    ];
    bytes.extend(other); // ends setting rcx: `lea rcx, [rsp - 0x48]`, or another address
    bytes.extend([
        0x40, 0xf6, 0xc7, 0x01, // test dil, 1
        0x48, 0x0f, 0x45, 0xc1, // cmovne rax, rcx
    ]);
    bytes.extend(index);
    bytes.extend(load);
    bytes.push(0xc3); // ret
    let block = r2source::native::NativeBlock {
        address: 0x1000,
        bytes,
        successors: Vec::new(),
        switch: None,
        unresolved: false,
    };
    let (lifted, arch) = super::restate::captured(vec![block], Vec::new());
    let artifact = TrustedSsaArtifact::prepare_with_callee_interfaces(
        lifted,
        Some(&arch),
        &SsaExecutionControl::default(),
        &CalleeEvidence::default(),
        &BTreeSet::new(),
    )
    .expect("a preparation");
    let graph = artifact.artifact().graph();
    let load = (0..graph.values.len()).find_map(|id| {
        let id = crate::graph::ValueId(id as u32);
        match &graph.inst(graph.def_inst(id)?)?.payload {
            crate::InstPayload::Op(crate::SSAOp::Load { addr, .. })
                if graph.values[id.0 as usize].var.size == 1 =>
            {
                Some(*addr)
            }
            _ => None,
        }
    });
    (artifact, load.expect("a byte load"))
}

/// `movzx eax, byte [rax + rsi]`, and with the select its second operand, `[rsi + rax]`.
const READ: [u8; 4] = [0x0f, 0xb6, 0x04, 0x30];
const READ_SWAPPED: [u8; 4] = [0x0f, 0xb6, 0x04, 0x06];

/// `lea rcx, [rsp - 0x48]`: the select's other arm is `buf`.
const BUF: [u8; 5] = [0x48, 0x8d, 0x4c, 0x24, 0xb8];

/// The kind of the object the byte load's address lies in, beside whether it is indexed.
fn placed(other: &[u8], index: &[u8], load: [u8; 4]) -> (Option<ObjectKind>, bool, bool) {
    let (artifact, address) = selected_byte_load(other, index, load);
    let objects = artifact.artifact().objects();
    let object = objects.object_for_value(address, SpaceId::Ram);
    let kind = object
        .and_then(|object| objects.object(object))
        .map(|fact| fact.kind.clone());
    let indexed = objects.address_is_indexed(address);
    (kind, indexed, objects.indexed_base_is_displaced(address))
}

/// D260: both places the select may name lie in one frame object, which the index walks from a
/// base it does not state, so the object proves no layout.
#[test]
fn a_select_of_two_frame_addresses_plus_an_index_lies_in_one_frame_object() {
    for read in [READ, READ_SWAPPED] {
        let (kind, indexed, displaced) = placed(&BUF, &[0x83, 0xe6, 0x07], read); // and esi, 7
        let frame = matches!(
            kind,
            Some(
                ObjectKind::StackSlot { offset: -80, .. }
                    | ObjectKind::FrameObject { offset: -80, .. }
            )
        );
        assert!(frame && indexed && displaced, "{kind:?}");
    }
}

/// The select plus another frame address is that address's own indexed place, not the select's.
#[test]
fn a_select_of_two_frame_addresses_plus_a_frame_address_is_not_the_select_s_object() {
    let (kind, _, _) = placed(&BUF, &[0x48, 0x8d, 0x74, 0x24, 0xc0], READ); // lea rsi, [rsp - 0x40]
    assert!(
        matches!(kind, Some(ObjectKind::StackSlot { offset: -64, .. })),
        "{kind:?}"
    );
}

/// A select of a frame address and a global's is in neither object: it is placed nowhere in the frame.
#[test]
fn a_select_of_a_frame_and_a_global_address_lies_in_no_frame_object() {
    let (kind, indexed, _) = placed(&[0xb9, 0x00, 0x40, 0x00, 0x00], &[0x83, 0xe6, 0x07], READ); // mov ecx, 0x4000
    let frame = matches!(
        kind,
        Some(ObjectKind::StackSlot { .. } | ObjectKind::FrameObject { .. })
    );
    assert!(!frame && !indexed, "{kind:?}");
}

/// A select of places either side of a save joins no runs: the run above it stays one object.
#[test]
fn a_select_of_frame_addresses_either_side_of_a_save_joins_no_runs() {
    let other = [
        0x48, 0xc7, 0x44, 0x24, 0xc8, 0, 0, 0, 0, // mov qword [rsp - 0x38], 0
        0x48, 0xc7, 0x44, 0x24, 0xc0, 0, 0, 0, 0, // mov qword [rsp - 0x40], 0
        0x48, 0x89, 0x5c, 0x24, 0xb8, // mov [rsp - 0x48], rbx: the save between the arms
        0x48, 0x8d, 0x4c, 0x24, 0xc0, // lea rcx, [rsp - 0x40]
    ];
    let (artifact, address) = selected_byte_load(&other, &[0x83, 0xe6, 0x07], READ); // and esi, 7
    let objects = artifact.artifact().objects();
    let frame = (objects.objects.values())
        .filter_map(|fact| match fact.kind {
            ObjectKind::StackSlot { offset, .. } | ObjectKind::FrameObject { offset, .. } => {
                Some(offset)
            }
            _ => None,
        })
        .filter(|offset| *offset < 0)
        .collect::<Vec<_>>();
    // `buf`, the save, and one object over the run from `rsp - 0x40` to `rsp - 0x30`.
    assert_eq!(frame, [-80, -72, -64]);
    let placed = objects.object_for_value(address, SpaceId::Ram);
    let kind = placed
        .and_then(|object| objects.object(object))
        .map(|fact| &fact.kind);
    let in_frame = matches!(
        kind,
        Some(ObjectKind::StackSlot { .. } | ObjectKind::FrameObject { .. })
    );
    assert!(
        !in_frame && !objects.address_is_indexed(address),
        "{kind:?}"
    );
}

/// A read through a select of two frame addresses reads each at its place, so a slot a save
/// separates from both stays a variable; an unplaced read would keep every slot in memory.
#[test]
fn a_read_through_a_select_of_frame_addresses_leaves_a_slot_below_a_save_promotable() {
    let other = [
        0x48, 0x89, 0x5c, 0x24, 0xa8, // mov [rsp - 0x58], rbx: the save
        0x48, 0x89, 0x54, 0x24, 0xa0, // mov [rsp - 0x60], rdx
        0x48, 0x8b, 0x54, 0x24, 0xa0, // mov rdx, [rsp - 0x60]
        0x48, 0x8d, 0x4c, 0x24, 0xb8, // lea rcx, [rsp - 0x48]
    ];
    let read = [0x0f, 0xb6, 0x40, 0x00]; // movzx eax, byte [rax + 0]
    let (artifact, _) = selected_byte_load(&other, &[], read);
    let promoted = artifact.artifact().function().promoted_slots();
    assert_eq!(promoted.len(), 2, "{promoted:?}");
}

/// `mov eax, [rip + 1]; ret` over four bytes the program never writes: the load folds into the
/// constant they hold (ROADMAP P5), and with no bytes captured it stays a load.
#[test]
fn a_load_of_captured_read_only_bytes_folds_to_their_constant() {
    let loads = |read_only: Vec<(u64, Vec<u8>)>| {
        let bytes = vec![0x8b, 0x05, 0x01, 0x00, 0x00, 0x00, 0xc3];
        let block = r2source::native::NativeBlock {
            address: 0x1000,
            bytes,
            successors: Vec::new(),
            switch: None,
            unresolved: false,
        };
        let (lifted, arch) = super::restate::captured_over(vec![block], Vec::new(), read_only);
        let artifact = TrustedSsaArtifact::prepare_with_callee_interfaces(
            lifted,
            Some(&arch),
            &SsaExecutionControl::default(),
            &CalleeEvidence::default(),
            &BTreeSet::new(),
        )
        .expect("a preparation");
        let graph = artifact.artifact().graph();
        // `ret`'s load of the return address stays; the word's is the one that folds.
        let folded = |inst: &crate::graph::GraphInst| match inst.payload {
            crate::InstPayload::Op(crate::SSAOp::Copy { src, .. }) => {
                graph.values[src.0 as usize].var.constant_bits() == Some(0x1122_3344)
            }
            _ => false,
        };
        graph.insts.iter().any(folded)
    };
    assert!(loads(vec![(0x1007, vec![0x44, 0x33, 0x22, 0x11])]));
    assert!(!loads(Vec::new()));
}
