//! Memory semantics and topology model for r2il.
//!
//! This module defines ordering, permissions, ranges, and atomic-kind hints.

use serde::{Deserialize, Serialize};

/// Memory ordering semantics.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum MemoryOrdering {
    Relaxed,
    Acquire,
    Release,
    AcqRel,
    SeqCst,
    #[default]
    Unknown,
}

/// How one access orders memory, as its instruction's SLEIGH states it (D842, ruling R1). `Plain` is
/// the architecture's baseline access (x86 `mov`, Arm `ldr`); it never means "no other agent writes".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessOrdering {
    Plain,
    /// `ldar`, `ldapr`, `ldlar`: the access is an acquire.
    Acquire,
    /// `stlr`, `stllr`: the access is a release.
    Release,
    SeqCst,
    /// An access of an exclusive or indivisible instruction the IL marks no other way (`ldxp`'s
    /// second load, A32 `ldrex`, `swp`); the instruction's own ordering rides along.
    Exclusive(MemoryOrdering),
}

impl AccessOrdering {
    /// Whether the access is an ordering action: everything but `Plain` (ruling R1).
    #[must_use]
    pub(crate) const fn synchronises(self) -> bool {
        !matches!(self, Self::Plain)
    }

    /// The ordering a synchronising access owes, as the fence vocabulary spells it.
    #[must_use]
    pub const fn ordering(self) -> Option<MemoryOrdering> {
        match self {
            Self::Plain => None,
            Self::Acquire => Some(MemoryOrdering::Acquire),
            Self::Release => Some(MemoryOrdering::Release),
            Self::SeqCst => Some(MemoryOrdering::SeqCst),
            Self::Exclusive(ordering) => Some(ordering),
        }
    }

    /// The access ordering a fence of `ordering` gives the access it is folded into.
    #[must_use]
    pub const fn of(ordering: MemoryOrdering) -> Self {
        match ordering {
            MemoryOrdering::Relaxed => Self::Plain,
            MemoryOrdering::Acquire => Self::Acquire,
            MemoryOrdering::Release => Self::Release,
            MemoryOrdering::AcqRel | MemoryOrdering::SeqCst | MemoryOrdering::Unknown => {
                Self::SeqCst
            }
        }
    }
}

/// Memory access permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct MemoryPermissions {
    /// Read capability.
    pub read: bool,
    /// Write capability.
    pub write: bool,
    /// Execute capability.
    pub execute: bool,
    /// Access is volatile (side effects / no elision).
    pub volatile: bool,
    /// Access is cacheable.
    pub cacheable: bool,
}

/// Valid memory range expressed as a half-open interval `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRange {
    pub start: u64,
    pub end: u64,
}

impl MemoryRange {
    /// Returns true when the given access interval is fully contained.
    pub fn contains_interval(&self, start: u64, size: u32) -> bool {
        let Some(end) = start.checked_add(size as u64) else {
            return false;
        };
        start >= self.start && end <= self.end
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn contains_interval_matches_half_open_math() {
        let range = MemoryRange {
            start: kani::any(),
            end: kani::any(),
        };
        let start: u64 = kani::any();
        let size: u32 = kani::any();

        let got = range.contains_interval(start, size);
        let expected = start
            .checked_add(size as u64)
            .is_some_and(|end| start >= range.start && end <= range.end);

        assert_eq!(got, expected);

        if got {
            let end = start.checked_add(size as u64).unwrap();
            assert!(range.start <= start);
            assert!(start <= end);
            assert!(end <= range.end);
        }
    }
}

/// Atomic operation kind hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AtomicKind {
    LoadLinked,
    StoreConditional,
    CompareExchange,
    ReadModifyWrite,
    Fence,
    #[default]
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::{AccessOrdering, AtomicKind, MemoryOrdering, MemoryPermissions, MemoryRange};

    /// Only a plain access is no ordering action, and each other owes the ordering it names (D842).
    #[test]
    fn every_ordering_but_plain_synchronises_and_owes_its_ordering() {
        let exclusive = AccessOrdering::Exclusive(MemoryOrdering::Release);
        for (access, owed) in [
            (AccessOrdering::Plain, None),
            (AccessOrdering::Acquire, Some(MemoryOrdering::Acquire)),
            (AccessOrdering::Release, Some(MemoryOrdering::Release)),
            (AccessOrdering::SeqCst, Some(MemoryOrdering::SeqCst)),
            (exclusive, Some(MemoryOrdering::Release)),
        ] {
            assert_eq!(access.synchronises(), owed.is_some(), "{access:?}");
            assert_eq!(access.ordering(), owed, "{access:?}");
        }
        assert_eq!(
            AccessOrdering::of(MemoryOrdering::Relaxed),
            AccessOrdering::Plain
        );
        assert_eq!(
            AccessOrdering::of(MemoryOrdering::AcqRel),
            AccessOrdering::SeqCst
        );
    }

    #[test]
    fn memory_ordering_serde_roundtrip() {
        let json = serde_json::to_string(&MemoryOrdering::AcqRel).expect("serialize");
        let decoded: MemoryOrdering = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, MemoryOrdering::AcqRel);
    }

    #[test]
    fn atomic_kind_serde_roundtrip() {
        let json = serde_json::to_string(&AtomicKind::ReadModifyWrite).expect("serialize");
        let decoded: AtomicKind = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, AtomicKind::ReadModifyWrite);
    }

    #[test]
    fn memory_permissions_serde_roundtrip() {
        let perms = MemoryPermissions {
            read: true,
            write: false,
            execute: true,
            volatile: true,
            cacheable: false,
        };
        let json = serde_json::to_string(&perms).expect("serialize");
        let decoded: MemoryPermissions = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, perms);
    }

    #[test]
    fn memory_permissions_serde_defaults_new_fields() {
        let json = r#"{"read":true,"write":false,"execute":false}"#;
        let decoded: MemoryPermissions = serde_json::from_str(json).expect("deserialize");
        assert!(decoded.read);
        assert!(!decoded.write);
        assert!(!decoded.execute);
        assert!(!decoded.volatile);
        assert!(!decoded.cacheable);
    }

    #[test]
    fn memory_range_contains_interval() {
        let range = MemoryRange {
            start: 0x1000,
            end: 0x1100,
        };
        assert!(range.contains_interval(0x1000, 4));
        assert!(range.contains_interval(0x10fc, 4));
        assert!(!range.contains_interval(0x10fd, 4));
        assert!(!range.contains_interval(0x0ff0, 4));
    }
}
