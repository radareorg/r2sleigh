//! D4: the function's own frame as one array in entry-SP coordinates, aligned as the convention
//! states the entry stack (doc/adr-decompiler-rewrite.md, "D4's frame"); `afv` and `pdd` read it (D633).

use std::collections::BTreeMap;

use crate::{CanonicalStorageId, ObjectId, SsaArtifact, ValueId};

/// Where each frame object lies in the one array, and the array's alignment and size.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
pub struct FrameLayout {
    /// The least entry offset any object starts at; the array's byte `pad` stands for it.
    low: i64,
    pad: u32,
    alignment: u32,
    bytes: u32,
    objects: BTreeMap<ObjectId, (i64, u32)>,
}

impl FrameLayout {
    /// The layout of `objects` (entry offset, size) under `sp % alignment == residue` at entry, less
    /// any with a byte `callee` does not own; the array reaches entry, or a home past it.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
        )
    )]
    pub(crate) fn lay_out(
        objects: impl IntoIterator<Item = (ObjectId, i64, u32)>,
        (alignment, residue): (u32, u32),
        callee: impl Fn(i64) -> bool,
    ) -> Option<Self> {
        if alignment == 0 || residue >= alignment {
            return None;
        }
        let objects = objects
            .into_iter()
            .filter(|(_, offset, size)| {
                *size > 0
                    && callee(*offset)
                    && offset
                        .checked_add(i64::from(*size) - 1)
                        .is_some_and(&callee)
            })
            .map(|(object, offset, size)| (object, (offset, size)))
            .collect::<BTreeMap<_, _>>();
        let low = objects.values().map(|(offset, _)| *offset).min()?;
        let high = (objects.values())
            .map(|(offset, size)| offset + i64::from(*size))
            .fold(0, i64::max);
        // `frame + pad` must sit where `entry_sp + low` does, modulo the alignment.
        let pad = (i64::from(residue) + low).rem_euclid(i64::from(alignment));
        let bytes = u32::try_from(pad.checked_add(high)?.checked_sub(low)?).ok()?;
        Some(Self {
            low,
            pad: u32::try_from(pad).ok()?,
            alignment,
            bytes,
            objects,
        })
    }

    /// The frame of the objects whose entry-SP coordinates r2ssa states, where the convention states
    /// the entry stack's alignment: every byte below the entry stack pointer is the function's own.
    pub fn of(artifact: &SsaArtifact) -> Option<Self> {
        let entry = artifact.machine_context().convention()?.forms.entry_stack?;
        let roots = &artifact.facts().objects.entry_stack_roots;
        let placed = artifact
            .certificates()
            .stack_slots
            .iter()
            .filter_map(|(object, slot)| {
                if let Some(allocation) = &slot.callee_allocation {
                    return Some((*object, allocation.entry_offset, allocation.size_bytes));
                }
                let root = roots
                    .get(object)
                    .filter(|root| root.base == crate::StackAddressBase::StackPointer)?;
                Some((*object, root.offset, slot.size?))
            });
        let callee = |offset: i64| !artifact.caller_frame_offset(offset);
        Self::lay_out(placed, (entry.alignment, entry.residue), callee)
    }

    /// The array's byte index of `object`'s first byte, and the object's size.
    pub fn at(&self, object: ObjectId) -> Option<(u32, u32)> {
        let (offset, size) = *self.objects.get(&object)?;
        let index = i64::from(self.pad) + (offset - self.low);
        Some((u32::try_from(index).ok()?, size))
    }

    pub const fn bytes(&self) -> u32 {
        self.bytes
    }

    pub const fn alignment(&self) -> u32 {
        self.alignment
    }

    /// The entry-stack offset of the array's byte 0.
    pub const fn start(&self) -> i64 {
        self.low - self.pad as i64
    }
}

/// What became of one frame slot, as the frame model proves it (D633).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotFate {
    /// Promotion took it out of memory; `holds` is the one value every version copies, where one does.
    Promoted { holds: Option<ValueId> },
    /// It holds a preserved register's entry value and nothing reads it but a restore.
    Save { storage: CanonicalStorageId },
    /// The home of this parameter, at its byte in the frame array where it has one.
    Home { parameter: u32, index: Option<u32> },
    /// A member of the frame array at this byte.
    Member { index: u32 },
}

/// A slot promotion took out of memory, at its entry-stack offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromotedSlot {
    pub offset: i64,
    pub size: u32,
    pub fate: SlotFate,
}

#[cfg(test)]
mod tests {
    use crate::ObjectId;

    use super::FrameLayout as Frame;

    fn below(offset: i64) -> bool {
        offset < 0
    }

    /// x86-64: `%rsp + 8` is 16-aligned at entry, so an object at entry offset -24 sits at an
    /// address that is 0 modulo 16 and keeps that place in the array.
    #[test]
    fn the_frame_keeps_the_machine_s_alignment() {
        let objects = [(ObjectId(1), -24, 8), (ObjectId(2), -8, 8)];
        let frame = Frame::lay_out(objects, (16, 8), below).expect("a frame");
        assert_eq!(frame.alignment(), 16);
        let (first, _) = frame.at(ObjectId(1)).expect("laid out");
        assert_eq!(first % 16, 0, "{frame:?}");
        assert_eq!(frame.at(ObjectId(2)), Some((first + 16, 8)));
        assert_eq!(frame.bytes(), first + 24);
        // AArch64: SP is 16-aligned at entry, so -24 is 8 modulo 16.
        let frame = Frame::lay_out(objects, (16, 0), below).expect("a frame");
        assert_eq!(frame.at(ObjectId(1)).map(|(at, _)| at % 16), Some(8));
    }

    /// A slot reaching the entry stack pointer or above is the caller's: the frame leaves it out.
    #[test]
    fn a_caller_s_slot_is_no_part_of_the_frame() {
        let objects = [
            (ObjectId(1), -8, 16),
            (ObjectId(2), 8, 8),
            (ObjectId(3), -16, 8),
        ];
        let frame = Frame::lay_out(objects, (16, 8), below).expect("the callee's slot");
        assert_eq!(frame.at(ObjectId(1)), None);
        assert_eq!(frame.at(ObjectId(2)), None);
        assert!(frame.at(ObjectId(3)).is_some());
        assert_eq!(Frame::lay_out([(ObjectId(2), 8, 8)], (16, 8), below), None);
    }

    /// A Microsoft x64 home the callee owns lies in the array past the return address: entry + 16
    /// is 8 modulo 16, and the array reaches the home's last byte.
    #[test]
    fn a_home_the_callee_owns_extends_the_frame_past_the_return_address() {
        let owned = |offset: i64| offset < 0 || (8..40).contains(&offset);
        let objects = [(ObjectId(1), -8, 8), (ObjectId(2), 16, 8)];
        let frame = Frame::lay_out(objects, (16, 8), owned).expect("a frame");
        let (local, _) = frame.at(ObjectId(1)).expect("the local");
        let (home, size) = frame.at(ObjectId(2)).expect("the home");
        assert_eq!((home - local, size), (24, 8));
        assert_eq!(home % 16, 8, "{frame:?}");
        assert_eq!(frame.bytes(), home + 8);
        let return_address = [(ObjectId(3), 0, 8)];
        assert_eq!(Frame::lay_out(return_address, (16, 8), owned), None);
    }
}
