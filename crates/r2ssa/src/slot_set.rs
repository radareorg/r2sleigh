//! A set of caller-visible storages, the unit VALUE's entry reads, MEMORY's callee writes and
//! BOUNDARY's clobbers are stated in (shared-analyses.md, sections 3.1, 3.2 and 3.4).

use std::collections::BTreeSet;

use r2source::CanonicalStorageId;

/// One storage a caller can see across a call: a register, or bytes at an offset from the
/// callee's entry stack pointer (the caller's argument area, hole d).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Slot {
    Register(CanonicalStorageId),
    Stack { offset: i64, bytes: u32 },
}

/// Slots in their order, so a set reaches output deterministically. No `Default`: an empty
/// may-write or clobber set states that nothing is written.
#[doc = "```compile_fail,E0599\nlet _ = r2ssa::SlotSet::default();\n```"]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SlotSet(pub BTreeSet<Slot>);
