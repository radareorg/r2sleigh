//! The record a parameter's class's accesses lay out, span by span (doc/adr-memory-places.md,
//! invariants 2, 5 and 6; doc/adr-aggregates.md).

use std::collections::{BTreeMap, BTreeSet};

use crate::{AggregateDefinition, CTypeLike, EvidenceTypes, PrintedType, Signedness};

/// A parameter's record as its accesses lay it out: the tag, the members, the spans spelled at a
/// member's address, and the accesses refused one by one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InferredRecord {
    pub tag: String,
    pub definition: AggregateDefinition,
    /// The member at each accessed offset, by its index in `definition.members`.
    pub fields: BTreeMap<i64, usize>,
    /// Wider accesses that start at a member and end at a member's end or in padding: each is a
    /// byte copy at that member's address.
    pub spans: BTreeSet<(i64, u32)>,
    /// Accesses no member or span states, with why.
    pub refused: Vec<(i64, u32, SpanRefusal)>,
}

/// Why one access is neither a member nor a span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SpanRefusal {
    /// It starts inside a member.
    Interior,
    /// It starts at a member and ends inside another, or overlaps one it does not contain.
    Straddle,
    /// A width C does not align to itself, or an offset not aligned to the width.
    Unaligned,
    /// It starts below the record's base.
    BelowBase,
}

/// Why a parameter's accesses lay out no record at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordRefusal {
    /// Accesses of one width are as much an array's elements as a record's members
    /// (doc/adr-memory-places.md, invariant 6); a span or a misaligned scalar adds no width.
    OneWidth,
    /// No access is a member.
    NoMember,
}

/// Every record class's layout, by the class index `EvidenceTypes::records` gives: `None` where
/// it is recursive or lays out nothing. The record a parameter roots is under its slot too.
pub(crate) struct ClassRecords {
    pub(crate) parameters: BTreeMap<usize, InferredRecord>,
    pub(crate) classes: Vec<Option<InferredRecord>>,
}

/// Each record class's layout (doc/adr-memory-places.md, invariants 2 to 6).
pub(crate) fn class_records(source: &r2ssa::SsaArtifact, evidence: &EvidenceTypes) -> ClassRecords {
    let entry = source.function().entry;
    let ptr_bits = source
        .machine_context()
        .memory_model()
        .default_address_bits();
    let mut parameters = BTreeMap::new();
    let mut classes = Vec::new();
    let tags = tags(entry, evidence.records().iter().map(|class| class.name));
    for (class, tag) in evidence.records().iter().zip(tags) {
        if class.recursive {
            r2il::refusal_evidence!("record", "{entry:#x} {tag}: Recursive");
            classes.push(None);
            continue;
        }
        let accesses = (class.accesses.iter())
            .map(|(offset, width, value)| {
                let solved = (value.and_then(|value| evidence.value_type(value)))
                    .filter(|ty| {
                        field_type(ty)
                            && crate::function_facts::type_like_size_bytes(ty, ptr_bits)
                                == Some(u64::from(*width))
                    })
                    .cloned();
                (*offset, *width, solved)
            })
            .collect::<Vec<_>>();
        let laid = (!accesses.is_empty()).then(|| layout(&accesses));
        let record = match laid {
            Some(Ok((definition, fields, spans, refused))) => {
                for (offset, width, reason) in &refused {
                    r2il::refusal_evidence!(
                        "record-span",
                        "{entry:#x} {tag}: {width}@{offset}: {reason:?}"
                    );
                }
                Some(InferredRecord {
                    tag,
                    definition,
                    fields,
                    spans,
                    refused,
                })
            }
            Some(Err(reason)) => {
                r2il::refusal_evidence!("record", "{entry:#x} {tag}: {reason:?}");
                None
            }
            None => None,
        };
        if let (crate::evidence::RecordName::Parameter(slot), Some(record)) = (class.name, &record)
        {
            parameters.insert(slot, record.clone());
        }
        classes.push(record);
    }
    ClassRecords {
        parameters,
        classes,
    }
}

/// One tag per record class: `fcn_<entry>_arg<slot>`, or `fcn_<entry>_at_<address>` with `_<k>` for
/// the k-th later class an access of the same instruction names, so no two classes share a tag.
fn tags(entry: u64, names: impl Iterator<Item = crate::evidence::RecordName>) -> Vec<String> {
    let names = names.collect::<Vec<_>>();
    let mut at = BTreeMap::<u64, Vec<usize>>::new();
    for name in &names {
        if let crate::evidence::RecordName::At(address, position) = *name {
            at.entry(address).or_default().push(position);
        }
    }
    at.values_mut()
        .for_each(|positions| positions.sort_unstable());
    let spell = |name: crate::evidence::RecordName| match name {
        crate::evidence::RecordName::Parameter(slot) => format!("fcn_{entry:x}_arg{slot}"),
        crate::evidence::RecordName::At(address, position) => {
            match at[&address].binary_search(&position).unwrap_or(0) {
                0 => format!("fcn_{entry:x}_at_{address:x}"),
                k => format!("fcn_{entry:x}_at_{address:x}_{k}"),
            }
        }
    };
    names.into_iter().map(spell).collect()
}

type Laid = (
    AggregateDefinition,
    BTreeMap<i64, usize>,
    BTreeSet<(i64, u32)>,
    Vec<(i64, u32, SpanRefusal)>,
);

/// The members, spans and refusals of `accesses`, sorted by offset then width. Members are the
/// accesses that contain no other; `O(A log A)`: one pass, and a search per wider access.
pub(crate) fn layout(accesses: &[(i64, u32, Option<CTypeLike>)]) -> Result<Laid, RecordRefusal> {
    let distinct = distinct(accesses);
    let end = |offset: i64, width: u32| offset.saturating_add(i64::from(width));
    // Sorted by offset then width, an access contains another exactly when the one before it
    // starts where it does, or some later one ends no later: a suffix minimum of ends, `O(A)`.
    let mut first_end_after = vec![i64::MAX; distinct.len() + 1];
    for index in (0..distinct.len()).rev() {
        let (offset, width, ..) = distinct[index];
        first_end_after[index] = first_end_after[index + 1].min(end(offset, width));
    }
    let contains_other = |index: usize| {
        let (offset, width, ..) = distinct[index];
        (index > 0 && distinct[index - 1].0 == offset)
            || first_end_after[index + 1] <= end(offset, width)
    };
    let mut members = Vec::<(i64, u32, Option<CTypeLike>)>::new();
    let mut wider = Vec::<(i64, u32)>::new();
    let mut refused = Vec::new();
    for (index, (offset, width, ty, agreed)) in distinct.iter().enumerate() {
        let (offset, width, agreed) = (*offset, *width, *agreed);
        if contains_other(index) {
            wider.push((offset, width));
            continue;
        }
        if offset < 0 {
            refused.push((offset, width, SpanRefusal::BelowBase));
            continue;
        }
        if !matches!(width, 1 | 2 | 4 | 8) || misaligned(offset, width) {
            refused.push((offset, width, SpanRefusal::Unaligned));
            continue;
        }
        if (members.last()).is_some_and(|(at, bytes, _)| end(*at, *bytes) > offset) {
            refused.push((offset, width, SpanRefusal::Straddle));
            continue;
        }
        members.push((offset, width, ty.clone().filter(|_| agreed)));
    }
    if members.is_empty() {
        return Err(RecordRefusal::NoMember);
    }
    let starts = (members.iter().map(|(offset, ..)| *offset)).collect::<BTreeSet<_>>();
    let mut spans = BTreeSet::new();
    for (offset, width) in wider {
        // The member that holds the access's last byte, if any, must end where the access ends.
        let last = end(offset, width) - 1;
        let after = members.partition_point(|(at, ..)| *at <= last);
        let inside = (after.checked_sub(1).and_then(|index| members.get(index)))
            .filter(|(at, bytes, _)| last < end(*at, *bytes));
        let ends_cleanly =
            inside.is_none_or(|(at, bytes, _)| end(*at, *bytes) == end(offset, width));
        if !starts.contains(&offset) {
            refused.push((offset, width, SpanRefusal::Interior));
        } else if !ends_cleanly {
            refused.push((offset, width, SpanRefusal::Straddle));
        } else {
            spans.insert((offset, width));
        }
    }
    let widths = (members.iter().map(|(at, width, _)| (*at, *width)))
        .chain(refused.iter().map(|(at, width, _)| (*at, *width)))
        .filter(|(at, width)| !matches!(width, 1 | 2 | 4 | 8) || !misaligned(*at, *width))
        .map(|(_, width)| width)
        .collect::<BTreeSet<_>>();
    if widths.len() < 2 {
        return Err(RecordRefusal::OneWidth);
    }
    refused.sort();
    let (definition, fields) = definition(members);
    Ok((definition, fields, spans, refused))
}

/// Whether an access of `width` bytes sits off its own alignment, where C declares no scalar member.
fn misaligned(offset: i64, width: u32) -> bool {
    offset % i64::from(width) != 0
}

/// One entry per `(offset, width)`, in order, with its type and whether every solved type agreed.
fn distinct(
    accesses: &[(i64, u32, Option<CTypeLike>)],
) -> Vec<(i64, u32, Option<CTypeLike>, bool)> {
    let mut distinct = Vec::<(i64, u32, Option<CTypeLike>, bool)>::new();
    for (offset, width, ty) in accesses {
        match distinct.last_mut() {
            Some((at, bytes, held, agreed)) if *at == *offset && *bytes == *width => {
                // Two solved types of one member leave it untyped: its bytes are all it states.
                if *agreed && ty.is_some() && held.is_some() && held != ty {
                    *agreed = false;
                }
                if held.is_none() {
                    held.clone_from(ty);
                }
            }
            _ => distinct.push((*offset, *width, ty.clone(), true)),
        }
    }
    distinct
}

/// The definition of sorted, disjoint `members`, padded between them, and each member's index.
fn definition(
    members: Vec<(i64, u32, Option<CTypeLike>)>,
) -> (AggregateDefinition, BTreeMap<i64, usize>) {
    let mut definition = Vec::new();
    let mut fields = BTreeMap::new();
    let mut at = 0i64;
    for (offset, width, ty) in members {
        if offset > at {
            let bytes = usize::try_from(offset - at).ok();
            let pad = CTypeLike::Array(Box::new(CTypeLike::u8()), bytes);
            definition.push((PrintedType::undeclared(&pad), format!("_pad_{at:x}")));
        }
        let ty = ty.unwrap_or_else(|| CTypeLike::uint(width * 8));
        fields.insert(offset, definition.len());
        definition.push((PrintedType::undeclared(&ty), format!("f_{offset:x}")));
        at = offset.saturating_add(i64::from(width));
    }
    let definition = AggregateDefinition {
        is_union: false,
        members: definition,
    };
    (definition, fields)
}

/// A scalar a member can be spelled at: C aligns it to its own width. A sign the solve left
/// unstated has no C spelling, so the member stays unsolved and the record stays definable (D74).
fn field_type(ty: &CTypeLike) -> bool {
    match ty {
        CTypeLike::Int { signedness, .. } => *signedness != Signedness::Unknown,
        CTypeLike::Pointer(pointee) => !matches!(
            pointee.as_ref(),
            CTypeLike::Int {
                signedness: Signedness::Unknown,
                ..
            }
        ),
        CTypeLike::Float(_) | CTypeLike::Bool => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two classes rooted at accesses of one instruction (`movsb` through two loaded pointers) get
    /// two tags, so neither definition overwrites the other (Codex on #424).
    #[test]
    fn classes_rooted_at_one_instruction_get_distinct_tags() {
        use crate::evidence::RecordName::{At, Parameter};
        let names = [Parameter(0), At(0x1010, 7), At(0x1010, 3), At(0x1020, 9)];
        let tags = tags(0x1000, names.into_iter());
        assert_eq!(
            tags,
            [
                "fcn_1000_arg0",
                "fcn_1000_at_1010_1",
                "fcn_1000_at_1010",
                "fcn_1000_at_1020"
            ]
        );
    }

    fn int(bits: u32) -> CTypeLike {
        CTypeLike::Int {
            bits,
            signedness: Signedness::Unsigned,
        }
    }

    fn laid(accesses: &[(i64, u32)]) -> Result<Laid, RecordRefusal> {
        let mut accesses = (accesses.iter())
            .map(|(offset, width)| (*offset, *width, None))
            .collect::<Vec<_>>();
        accesses.sort_by_key(|(offset, width, _)| (*offset, *width));
        layout(&accesses)
    }

    fn names(definition: &AggregateDefinition) -> Vec<&str> {
        (definition.members.iter())
            .map(|(_, name)| name.as_str())
            .collect()
    }

    /// pigz `free_pool` stripped: `f_8` solved as a pointer to an integer of no stated sign, which
    /// left `struct fcn_403da0_arg0` undefined and its parameter `uint64_t`.
    #[test]
    fn a_field_of_no_stated_sign_is_not_solved() {
        let int = |signedness| CTypeLike::Int {
            bits: 64,
            signedness,
        };
        assert!(!field_type(&int(Signedness::Unknown)));
        assert!(!field_type(&CTypeLike::Pointer(Box::new(int(
            Signedness::Unknown
        )))));
        assert!(field_type(&int(Signedness::Unsigned)));
        assert!(field_type(&CTypeLike::Pointer(Box::new(int(
            Signedness::Signed
        )))));
        assert!(field_type(&CTypeLike::Pointer(Box::new(CTypeLike::Void))));
    }

    /// ADR test 2: `{4@0, 8@8, 16@0}` lays out `f_0`, `f_8`, and the 16-byte copy is a span.
    #[test]
    fn a_wide_access_over_members_is_a_span() {
        let (definition, fields, spans, refused) =
            laid(&[(0, 4), (8, 8), (0, 16)]).expect("a record");
        assert_eq!(names(&definition), ["f_0", "_pad_4", "f_8"]);
        let pad = CTypeLike::Array(Box::new(crate::unproven_parameter(8)), Some(4));
        assert_eq!(definition.members[1].0.ty(), &pad, "the gap from 4 to 8");
        assert_eq!(fields.keys().copied().collect::<Vec<_>>(), [0, 8]);
        assert_eq!(spans.into_iter().collect::<Vec<_>>(), [(0, 16)]);
        assert!(refused.is_empty());
    }

    /// ADR test 2: `{8@0, 4@4}` refuses only the 8-byte access, which starts before the member.
    #[test]
    fn an_access_starting_before_a_member_refuses_only_itself() {
        let (definition, _, spans, refused) = laid(&[(0, 8), (4, 4)]).expect("a record");
        assert_eq!(names(&definition), ["_pad_0", "f_4"]);
        assert!(spans.is_empty());
        assert_eq!(refused, [(0, 8, SpanRefusal::Interior)]);
    }

    /// A vector copy over two pointer fields: one member width, so no record (ruling 4).
    #[test]
    fn two_pointers_and_their_copy_stay_one_width() {
        assert_eq!(
            laid(&[(0, 8), (8, 8), (0, 16)]).map(|_| ()),
            Err(RecordRefusal::OneWidth)
        );
    }

    /// ADR test 7: `argv[1..3]` is one width, no record.
    #[test]
    fn argv_stays_one_width() {
        assert_eq!(
            laid(&[(8, 8), (16, 8), (24, 8)]).map(|_| ()),
            Err(RecordRefusal::OneWidth)
        );
    }

    /// lz4 `LZ4_compress_destSize` hashes `src` and `src + 1` at 4 and 8 bytes. C aligns no
    /// 4 or 8-byte member at 1, so the second width is no evidence and `const char*` gets no tag.
    #[test]
    fn a_misaligned_scalar_adds_no_width() {
        for accesses in [
            &[(0, 4), (0, 8), (1, 4), (1, 8)][..],
            &[(0, 4), (1, 8)],
            &[(0, 4), (6, 8)],
        ] {
            assert_eq!(
                laid(accesses).map(|_| ()),
                Err(RecordRefusal::OneWidth),
                "{accesses:?}"
            );
        }
        assert!(laid(&[(0, 8), (4, 4)]).is_ok(), "an aligned one still does");
        // sqlite `sqlite3VtabOverloadFunction` copies a record 16 bytes at a time, two members each.
        assert!(
            laid(&[(0, 8), (8, 8), (24, 16)]).is_ok(),
            "a block copy still does"
        );
    }

    /// ADR test 3: a member read once as a pointer and once as an integer is left untyped.
    #[test]
    fn two_solved_types_leave_a_member_untyped() {
        let pointer = CTypeLike::Pointer(Box::new(CTypeLike::Void));
        let accesses = [
            (0, 1, None),
            (8, 8, Some(pointer)),
            (
                8,
                8,
                Some(CTypeLike::Int {
                    bits: 64,
                    signedness: Signedness::Signed,
                }),
            ),
        ];
        let (definition, ..) = layout(&accesses).expect("a record");
        let carrier = PrintedType::undeclared(&int(64));
        assert_eq!(definition.members[2], (carrier, "f_8".to_owned()));
    }

    /// An access that overlaps a member without containing it is unaligned and refused alone.
    #[test]
    fn an_overlapping_unaligned_access_refuses_only_itself() {
        let (definition, _, _, refused) = laid(&[(0, 4), (2, 4), (8, 8)]).expect("a record");
        assert_eq!(names(&definition), ["f_0", "_pad_4", "f_8"]);
        assert_eq!(refused, [(2, 4, SpanRefusal::Unaligned)]);
    }
}
