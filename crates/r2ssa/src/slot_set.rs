//! A set of caller-visible storages, the unit VALUE's entry reads, MEMORY's callee writes and
//! BOUNDARY's clobbers are stated in (shared-analyses.md, sections 3.1, 3.2 and 3.4).

use std::collections::BTreeSet;

use r2source::SourceParameterLocation;

/// Storages in their order, so a set reaches output deterministically. A member's stack bases are
/// [`SourceParameterLocation`]'s: a function's own set (entry reads, may-write) has `offset ==
/// callee_offset`; a call's clobbers carry both. No `Default`: an empty set states nothing.
#[doc = "```compile_fail,E0599\nlet _ = r2ssa::SlotSet::default();\n```"]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SlotSet(pub BTreeSet<SourceParameterLocation>);
