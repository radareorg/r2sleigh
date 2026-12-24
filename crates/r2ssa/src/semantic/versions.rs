//! MEMORY's MEMVER output contract (shared-analyses.md 3.2): each location's version at a block,
//! with an account over the location set; the stub refuses every query (sound).

use r2il::SpaceId;
use r2source::{Account, Known};

use super::ObjectId;
use crate::BlockId;

/// A memory location MEMVER versions: a frame or global object, escaped memory in a space, or
/// the accesses no place states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VersionedLocation {
    Object(ObjectId),
    Escaped(SpaceId),
    Unplaced,
}

/// A location's version on entry to a block, ordered `Version < Merged < Opaque`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocationVersion {
    Version(u32),
    /// The phi at this block.
    Merged(BlockId),
    Opaque,
}

/// Why a location's version is not held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VersionRefusal {
    /// No producer yet (the CONTRACT stub); L12 MEMVER deletes this.
    Unbuilt,
}

/// Why the location set may miss a location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpenSpan {
    /// No producer yet (the CONTRACT stub); L12 MEMVER deletes this.
    Unbuilt,
}

/// One function's MEMVER answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryVersionFacts {
    _unbuilt: (),
}

impl MemoryVersionFacts {
    /// The stub provider: it versions nothing, so every query below refuses.
    pub fn unbuilt() -> Self {
        Self { _unbuilt: () }
    }

    /// `location`'s version on entry to `block`.
    pub fn version_at(
        &self,
        block: BlockId,
        location: VersionedLocation,
    ) -> Known<LocationVersion, VersionRefusal> {
        let _ = (block, location);
        Known::Unknown(VersionRefusal::Unbuilt)
    }

    /// Whether the versioned locations are every location the function touches.
    pub fn locations(&self) -> Account<OpenSpan> {
        Account::open(OpenSpan::Unbuilt)
    }
}
