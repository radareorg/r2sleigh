//! A capture the engine makes for itself, from the program's own bytes.
//!
//! Every snapshot until now arrived over the wire from radare2's side of the
//! bridge, which is why the mint is private: source authority must not be
//! assembled from detached pieces by code outside this crate. That rule is
//! about *where* a capture is assembled, not about *who* discovered the
//! bytes, so a capture the engine performs itself belongs here, beside the
//! wire decoder, and is minted by the same constructor under the same
//! validation.
//!
//! What a native capture deliberately does not carry is a function interface.
//! Nothing here recovers a prototype, and there is no radare2 to have one:
//! the convention slots and the machine roles are stated, and the artifact
//! builder reads the ABI off the instructions, which is the path it already
//! takes for any capture whose source had no prototype either.

use crate::{
    AdvisoryCallSite, AdvisoryCallTransfer, AdvisoryCalleeLinkage, AdvisorySuccessor,
    AdvisorySuccessorKind, CapturedSourceFields, DiagnosticIdentity, FunctionIdentity,
    FunctionPresentation, MachineProfile, OwnedFunctionBlock, OwnedFunctionImage,
    OwnedFunctionSnapshot, SnapshotValidationError, SourceCodePointerTable, SourceDataObject,
    SourceEndianness, SourceFunctionInterface, SourceMachineRoles, SourceSignaturePresentation,
    SourceStackSlotName,
};

/// The machine every function in one capture session runs on.
#[derive(Debug, Clone)]
pub struct NativeMachine {
    pub arch_id: String,
    pub cpu_id: String,
    pub bits: u32,
    pub endianness: SourceEndianness,
    pub roles: SourceMachineRoles,
    /// The default convention and what its calls run under; `place` reads its sections.
    pub conventions: crate::Conventions,
}

/// One basic block, as bytes and where control goes from it.
///
/// Bytes rather than lifted operations, because the trusted lift is what turns
/// a captured block into operations and it must be the only thing that does.
#[derive(Debug, Clone)]
pub struct NativeBlock {
    pub address: u64,
    pub bytes: Vec<u8>,
    /// Where control continues, and how. A target outside this function's own
    /// blocks is marked external by the capture rather than by the caller.
    pub successors: Vec<(AdvisorySuccessorKind, u64)>,
    /// The dispatch this block ends in, where a previous pass read its table.
    pub switch: Option<NativeSwitch>,
    /// Whether the walk stopped at this block's last transfer without learning
    /// where it goes. Such a block names no successor because none is known,
    /// which is not the claim that control leaves the function there.
    pub unresolved: bool,
}

/// A multiway dispatch, as the engine proved it.
#[derive(Debug, Clone)]
pub struct NativeSwitch {
    /// The instruction that makes the transfer.
    pub instruction: u64,
    /// What the selector is on each arm, and where that arm goes.
    pub cases: Vec<(u64, u64)>,
}

/// One direct transfer to another function the body makes.
#[derive(Debug, Clone)]
pub struct NativeCall {
    pub instruction: u64,
    pub target: u64,
    /// What the program calls the target. Presentation only: it spells the
    /// call in rendered output and is evidence about nothing.
    pub name: Option<String>,
    /// How control reaches the callee. A tail jump does not come back, and
    /// its result is this function's own.
    pub transfer: AdvisoryCallTransfer,
    /// Whether the target is this binary's own code or an import's stub.
    pub linkage: AdvisoryCalleeLinkage,
}

/// One function, as the engine walked it out of the image.
#[derive(Debug, Clone)]
pub struct NativeFunction {
    pub address: u64,
    pub name: String,
    pub blocks: Vec<NativeBlock>,
    pub calls: Vec<NativeCall>,
    /// Text the body points at, with the address it lives at.
    pub string_literals: Vec<(u64, String)>,
    /// The addresses of `string_literals` whose text and terminator no write reaches for the
    /// whole run, ascending (D409).
    pub immutable_literals: Vec<u64>,
    /// Bytes the program never writes at each address the body loads from, as the file holds them.
    pub read_only: Vec<(u64, Vec<u8>)>,
    /// Where the loader places the image, as its header states it.
    pub load: r2abi::statement::LoadBase,
    /// The address ranges the program's static data occupies, half-open and ascending.
    pub static_data: Vec<(u64, u64)>,
    /// Program data the body points at, named.
    pub data_symbols: Vec<SourceDataObject>,
    /// The graph each data object's type is a node of.
    pub data_types: Option<crate::SourceTypeGraph>,
    /// Tables of code pointers the body dispatches through, as read.
    ///
    /// Empty on a first capture: finding one needs the value analysis to say
    /// where the dispatch reads, and that runs on what a first capture builds.
    pub code_pointer_tables: Vec<SourceCodePointerTable>,
    /// The interface this capture states, where a first pass has proved one.
    ///
    /// Absent on a first capture, which is what makes the artifact builder
    /// recover an interface off the instructions. A second capture states what
    /// the first proved, so the stack slots it found are declared and the
    /// spills into them stop being memory.
    pub interface: Option<SourceFunctionInterface>,
    /// What to call each parameter the interface declares. Presentation only,
    /// and exactly as long as that list.
    pub parameter_names: Vec<String>,
    /// What the declaration calls each frame slot, where one said.
    ///
    /// Keyed by where the slot sits rather than by position, so a name lands
    /// on the slot the body proves rather than on the nth one recovered.
    pub stack_slot_names: Vec<SourceStackSlotName>,
    /// How the declaration spells this function, where one was found.
    ///
    /// The interface says where each parameter arrives and how wide it is; this
    /// says what the source called it, which is the only place a spelling like
    /// `size_t` or a parameter's own name survives.
    pub signature: Option<SourceSignaturePresentation>,
    /// What the program's calls to this function read of its result registers.
    pub closed_result: Option<crate::SourceClosedDecision>,
    /// The register saves the container's call-frame information states for
    /// this function.
    pub frame_saves: Vec<crate::SourceFrameSave>,
    /// How many landing pads the walk held apart from these blocks (D570): no analysis reads them.
    pub landing_pads: u32,
    /// Contracts a first seal minted for calls through a typed member (S32); empty on a first
    /// capture. One about another revision is not about this body and is dropped.
    pub member_calls: Vec<crate::SourceCallSiteInterface>,
}

/// Mint a snapshot from a capture the engine made itself.
pub fn capture(
    machine: &NativeMachine,
    function: NativeFunction,
) -> Result<OwnedFunctionSnapshot, SnapshotValidationError> {
    let own_blocks: Vec<u64> = function.blocks.iter().map(|block| block.address).collect();
    let total_source_bytes = function
        .blocks
        .iter()
        .map(|block| block.bytes.len())
        .sum::<usize>();
    let identity = revision_identity(function.address, &function.blocks);
    // An interface states facts about one revision; one from another capture of
    // other bytes is not about this function.
    let interface = function
        .interface
        .filter(|interface| interface.revision_identity() == identity.as_ref());
    // Where control leaves the function is not stated twice: it is every
    // successor that lands outside the blocks this walk kept.
    let mut external_exits: Vec<u64> = function
        .blocks
        .iter()
        .flat_map(|block| block.successors.iter())
        .map(|(_, target)| *target)
        .filter(|target| !own_blocks.contains(target))
        .collect();
    external_exits.sort_unstable();
    external_exits.dedup();

    let blocks = function
        .blocks
        .iter()
        .map(|block| OwnedFunctionBlock {
            address: block.address,
            bytes: block.bytes.as_slice().into(),
            successors: block
                .successors
                .iter()
                .flat_map(|(kind, target)| {
                    // An arm the dispatch names is one case edge per selector value that reaches it, labelled from the dispatch.
                    let mut values = block.switch.as_ref().map_or_else(Vec::new, |switch| {
                        let reaching = switch.cases.iter().filter(|(_, arm)| arm == target);
                        reaching.map(|(value, _)| *value).collect()
                    });
                    values.sort_unstable();
                    values.dedup();
                    let edge = |kind, case_value| AdvisorySuccessor {
                        kind,
                        target: *target,
                        case_value,
                        external: !own_blocks.contains(target),
                    };
                    match values.is_empty() {
                        true => vec![edge(*kind, None)],
                        false => values
                            .into_iter()
                            .map(|value| edge(AdvisorySuccessorKind::SwitchCase, Some(value)))
                            .collect(),
                    }
                })
                .collect(),
            switch_instruction: block.switch.as_ref().map(|switch| switch.instruction),
            transfer_unresolved: block.unresolved,
        })
        .collect::<Vec<_>>();

    let revision = identity.clone();
    let advisory_calls = function
        .calls
        .iter()
        .map(|call| {
            AdvisoryCallSite::described(
                call.instruction,
                call.target,
                call.transfer,
                call.name.clone(),
                call.linkage,
            )
        })
        .collect::<Vec<_>>();

    OwnedFunctionSnapshot::from_captured_parts(
        MachineProfile {
            arch_id: machine.arch_id.as_str().into(),
            cpu_id: machine.cpu_id.as_str().into(),
            bits: machine.bits,
            endianness: machine.endianness,
        },
        FunctionIdentity {
            address: function.address,
            closed: function.closed_result,
        },
        FunctionPresentation {
            display_name: function.name.as_str().into(),
            parameter_names: function
                .parameter_names
                .iter()
                .map(|name| name.as_str().into())
                .collect(),
            stack_slot_names: function.stack_slot_names.into_boxed_slice(),
            signature: function.signature,
        },
        OwnedFunctionImage {
            entry_address: function.address,
            blocks: blocks.into_boxed_slice(),
            external_exits: external_exits.into_boxed_slice(),
            string_literals: function.string_literals.into_boxed_slice(),
            immutable_literals: function.immutable_literals.into_boxed_slice(),
            read_only: function.read_only.into_boxed_slice(),
            load: function.load,
            static_data: function.static_data.into_boxed_slice(),
            data_symbols: function.data_symbols.into_boxed_slice(),
            data_types: function.data_types,
            code_pointer_tables: function.code_pointer_tables.into_boxed_slice(),
            frame_saves: {
                let mut saves = function.frame_saves;
                saves.sort_unstable_by_key(|save| (save.entry_offset, save.register));
                saves.into_boxed_slice()
            },
            landing_pads: function.landing_pads,
            total_source_bytes,
        },
        advisory_calls.into_boxed_slice(),
        identity,
        interface.clone(),
        machine.roles,
        Some(machine.conventions.clone()),
        CapturedSourceFields {
            // The walk bounds the function: every block it kept, it decoded.
            bounded_function_image: true,
            function_interface: interface.is_some(),
            // Every remaining flag says what the interface carried, so each one
            // is read off the interface and is false when there is none.
            exact_function_types: field(&interface, |i| i.type_graph().is_some()),
            exact_stack_slot_roles: field(
                &interface,
                SourceFunctionInterface::stack_slot_roles_complete,
            ),
            return_address_storage: field(&interface, |i| i.return_address_storage().is_some()),
            stack_pointer_storage: field(&interface, |i| i.stack_pointer_storage().is_some()),
            frame_pointer_storage: field(&interface, |i| i.frame_pointer_storage().is_some()),
            return_mechanism: field(&interface, |i| i.return_mechanism().is_some()),
            stack_allocation_contract: machine.roles.stack_allocation_contract().is_some(),
        },
        DiagnosticIdentity(0),
    )
    .and_then(|snapshot| {
        let member_calls = (function.member_calls.into_iter())
            .filter(|call| call.revision_identity() == revision.as_ref())
            .collect();
        snapshot.with_member_calls(member_calls)
    })
}

/// What an interface says about itself, or false where there is none.
fn field(
    interface: &Option<SourceFunctionInterface>,
    ask: impl Fn(&SourceFunctionInterface) -> bool,
) -> bool {
    interface.as_ref().is_some_and(ask)
}

/// An identity for what was captured, from what was captured.
///
/// Two captures of the same bytes at the same address are the same revision,
/// which is what a consumer correlating an interface against a call site
/// needs, and different bytes are a different revision even at one address.
/// FNV-1a because it must be identical on every machine and every run, which
/// a randomly seeded hash is not.
pub fn revision_identity(address: u64, blocks: &[NativeBlock]) -> Box<[u8]> {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |byte: u8| {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    };
    for byte in address.to_le_bytes() {
        eat(byte);
    }
    for block in blocks {
        for byte in block.address.to_le_bytes() {
            eat(byte);
        }
        for byte in &block.bytes {
            eat(*byte);
        }
    }
    let mut identity = Vec::with_capacity(7 + 8);
    identity.extend_from_slice(b"native:");
    identity.extend_from_slice(&hash.to_le_bytes());
    identity.into_boxed_slice()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CanonicalStorageId, CanonicalStorageSpace};

    fn storage(offset: u64, size: u32) -> CanonicalStorageId {
        CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size,
        }
    }

    fn machine() -> NativeMachine {
        let roles = SourceMachineRoles::new(Some(storage(0x288, 8)), Some(storage(0x20, 8)))
            .expect("machine roles");
        let conventions = crate::convention::testing::model(crate::ConventionId::SysVAmd64)
            .arguments(crate::convention::SlotClass::Integer, [storage(0x38, 8)])
            .result(crate::convention::SlotClass::Integer, storage(0x0, 8))
            .conventions();
        NativeMachine {
            arch_id: "x86".to_owned(),
            cpu_id: "x86-64".to_owned(),
            bits: 64,
            endianness: SourceEndianness::Little,
            roles,
            conventions,
        }
    }

    fn function() -> NativeFunction {
        NativeFunction {
            address: 0x1000,
            name: "fcn.1000".to_owned(),
            blocks: vec![
                NativeBlock {
                    address: 0x1000,
                    bytes: vec![0x48, 0x89, 0xf8, 0xc3],
                    successors: vec![(AdvisorySuccessorKind::Direct, 0x1004)],
                    switch: None,
                    unresolved: false,
                },
                NativeBlock {
                    address: 0x1004,
                    bytes: vec![0xc3],
                    successors: Vec::new(),
                    switch: None,
                    unresolved: false,
                },
            ],
            calls: Vec::new(),
            string_literals: Vec::new(),
            immutable_literals: Vec::new(),
            read_only: Vec::new(),
            load: r2abi::statement::LoadBase::Unstated,
            static_data: Vec::new(),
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
        }
    }

    #[test]
    fn a_native_capture_mints_a_snapshot() {
        let snapshot = capture(&machine(), function()).expect("snapshot");
        assert_eq!(snapshot.function().address(), 0x1000);
        assert_eq!(snapshot.presentation().display_name(), "fcn.1000");
        assert_eq!(snapshot.image().blocks().len(), 2);
        assert_eq!(snapshot.image().total_source_bytes(), 5);
        // No prototype is claimed; the artifact builder reads the ABI off the
        // instructions instead.
        assert!(snapshot.function_interface().is_none());
        assert_eq!(
            snapshot.convention().map(|model| model.id),
            Some(crate::ConventionId::SysVAmd64)
        );
    }

    #[test]
    fn the_same_bytes_are_the_same_revision_and_other_bytes_are_not() {
        let first = capture(&machine(), function()).expect("snapshot");
        let again = capture(&machine(), function()).expect("snapshot");
        assert_eq!(
            first.source_revision_identity(),
            again.source_revision_identity()
        );

        let mut changed = function();
        changed.blocks[0].bytes[0] = 0x90;
        let other = capture(&machine(), changed).expect("snapshot");
        assert_ne!(
            first.source_revision_identity(),
            other.source_revision_identity()
        );
    }

    #[test]
    fn a_successor_outside_the_function_is_external() {
        let mut leaving = function();
        leaving.blocks[1]
            .successors
            .push((AdvisorySuccessorKind::Direct, 0x2000));
        let snapshot = capture(&machine(), leaving).expect("snapshot");
        let successor = snapshot.image().blocks()[1].successors()[0];
        assert_eq!(successor.target(), 0x2000);
        assert!(successor.is_external());
        assert_eq!(snapshot.image().external_exits(), [0x2000]);
    }
}
