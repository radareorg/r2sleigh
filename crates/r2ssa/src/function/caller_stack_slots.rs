//! The caller's stack slots a body reads and never writes (doc/adr-frame-model.md, "Caller slots").

use std::collections::{BTreeMap, BTreeSet};

use super::SsaArtifact;
use crate::ObjectId;
use crate::semantic::{
    CallerSlotSupply, CallerStackSlotCertificate, EntryRegisterSupply, FormalHome,
};

impl SsaArtifact {
    /// Fill the certificate once the artifact is sealed.
    pub(super) fn seal_caller_stack_slots(&mut self) {
        self.facts.certificates.caller_stack_slots = caller_stack_slots(self);
    }

    /// What the caller left in the entry register `value` reads, where no parameter admits it;
    /// `None` for a value with a definition. `O(A + P)` over the argument registers and parameters.
    pub fn entry_register_supply(&self, value: crate::ValueId) -> Option<EntryRegisterSupply> {
        (self.graph().def_inst(value).is_none())
            .then(|| self.entry_storage_supply(self.graph().entry_storage(value)))
    }

    /// What the caller left in register `storage` at entry, whether or not a value names it.
    pub fn entry_storage_supply(
        &self,
        storage: Option<r2source::CanonicalStorageId>,
    ) -> EntryRegisterSupply {
        use r2source::convention::SlotClass;
        let context = self.machine_context();
        let slots = context.convention();
        let integer_slots =
            || (slots.into_iter()).flat_map(|slots| slots.arguments(SlotClass::Integer).iter());
        let is_slot = |storage: &r2source::CanonicalStorageId,
                       slot: &r2source::CanonicalStorageId| {
            slot.space == storage.space && slot.offset == storage.offset
        };
        let position =
            storage.and_then(|storage| integer_slots().position(|slot| is_slot(&storage, slot)));
        // The integer section's own parameters: a float one takes no integer slot.
        let integers = |interface: &crate::SourceFunctionInterface| {
            (interface.parameters().iter())
                .filter_map(r2source::SourceAbiParameterSpec::register_storage)
                .filter(|storage| integer_slots().any(|slot| is_slot(storage, slot)))
                .count()
        };
        let tail = context.function_interface().is_some_and(|interface| {
            interface.is_variadic()
                && (position.is_some_and(|slot| slot >= integers(interface))
                    || storage
                        .zip(slots.and_then(|model| model.forms.count_register))
                        .is_some_and(|(storage, count)| storage.overlaps(count)))
        });
        match (tail, position) {
            (true, position) => EntryRegisterSupply::VariadicTail {
                argument: position.is_some(),
            },
            (false, Some(_)) => EntryRegisterSupply::UnadmittedArgument,
            (false, None) => EntryRegisterSupply::HeldFromEntry,
        }
    }
}

/// Each caller slot only read, with what it holds. One pass over the accesses and the formals.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
fn caller_stack_slots(artifact: &SsaArtifact) -> BTreeMap<ObjectId, CallerStackSlotCertificate> {
    let machine = artifact.machine_context();
    let area_placed = (machine.convention()).is_some_and(|model| model.stack_arguments().is_some())
        && (machine.return_mechanism().is_some() || !machine.call_moves_stack_pointer());
    let formals = (artifact.facts().boundaries.parameters.values())
        .filter_map(|formal| match formal.home {
            FormalHome::Frame {
                object,
                offset,
                bytes,
            } => Some((formal.index, object, offset, bytes)),
            FormalHome::Register { .. } => None,
        })
        .collect::<Vec<_>>();
    let accesses = artifact.certificates().memory_accesses.values();
    let written = (accesses.clone())
        .filter(|access| access.is_write)
        .map(|access| access.object)
        .collect::<BTreeSet<_>>();
    let mut slots = BTreeMap::new();
    let mut partial = BTreeSet::new();
    for access in accesses.filter(|access| !access.is_write && !written.contains(&access.object)) {
        let Some(entry_offset) = (artifact.entry_stack_offset(access.object))
            .filter(|offset| artifact.caller_frame_offset(*offset))
        else {
            continue;
        };
        let end = entry_offset.saturating_add(i64::from(access.width));
        let formal = formals
            .iter()
            .find(|(_, _, at, bytes)| *at < end && entry_offset < at + i64::from(*bytes));
        let supply = match formal {
            // A read of the whole formal at its home is the formal; any other overlap is no slot.
            Some((index, object, at, bytes)) => {
                if *object != access.object || *at != entry_offset || *bytes != access.width {
                    partial.insert(access.object);
                    continue;
                }
                CallerSlotSupply::Formal(*index)
            }
            None if area_placed && !artifact.return_address_stack_object(access.object) => {
                CallerSlotSupply::UnadmittedArgument
            }
            None => CallerSlotSupply::HeldFromEntry,
        };
        let certificate = CallerStackSlotCertificate {
            entry_offset,
            supply,
        };
        slots.insert(access.object, certificate);
    }
    slots.retain(|object, _| !partial.contains(object));
    slots
}
