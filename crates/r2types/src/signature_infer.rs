use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet};

use r2ssa::{ObjectKind, SSAOp, SSAVar, SsaArtifact};

use crate::PrintedType;
use crate::convert::CTypeLike;

use crate::analysis::{InferredSignature, InferredSignatureParam};
use crate::model::Signedness;
use crate::prepare::recover_signature_params_from_prepared_ssa;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignatureParamCandidate {
    pub name: String,
    pub ty: PrintedType,
    pub arg_index: usize,
    pub size_bytes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecoveredSignatureParam {
    pub name: String,
    pub arg_index: usize,
    /// A register formal's entry value; a stack formal has none (`FormalHome::Frame`).
    pub value: Option<r2ssa::ValueId>,
    pub size_bytes: u32,
    pub initial_ty: CTypeLike,
}

/// The signature the prepared function shows, typed by the function's one solve and return decision.
pub(crate) fn infer_signature_from_prepared_ssa(
    prepared: &SsaArtifact,
    solved: &crate::function_facts::SolvedFunction,
) -> InferredSignature {
    let evidence_types = &solved.evidence;
    let function_name = prepared
        .function()
        .name
        .clone()
        .unwrap_or_else(|| r2source::unnamed_function(prepared.function().entry));
    let ptr_bits = prepared
        .machine_context()
        .memory_model()
        .default_address_bits();
    let recovered_params = recover_signature_params_from_prepared_ssa(prepared, ptr_bits);
    let certified_parameter_widths = certified_parameter_memory_widths(prepared);

    let canonical_params = recovered_params
        .iter()
        .map(|param| {
            let certified_ty = certified_parameter_pointer_type(
                param.initial_ty.clone(),
                certified_parameter_widths.get(&param.arg_index),
            );
            let aggregate = (solved.records.get(&param.arg_index)).map(PrintedType::own_record);
            let ty = aggregate.unwrap_or_else(|| {
                let solved = param
                    .value
                    .and_then(|value| evidence_types.value_type(value));
                signature_type(solved.unwrap_or(&certified_ty), ptr_bits)
            });
            SignatureParamCandidate {
                name: param.name.clone(),
                ty,
                arg_index: param.arg_index,
                size_bytes: param.size_bytes,
            }
        })
        .collect::<Vec<_>>();

    build_inferred_signature(
        &function_name,
        ptr_bits,
        &canonical_params,
        solved.returns.decided(),
    )
}

fn certified_parameter_memory_widths(prepared: &SsaArtifact) -> FxHashMap<usize, BTreeSet<u32>> {
    let mut widths = FxHashMap::<usize, BTreeSet<u32>>::default();
    for access in prepared.certificates().memory_accesses.values() {
        let Some(index) = certified_memory_parameter(prepared, access) else {
            continue;
        };
        widths.entry(index).or_default().insert(access.width);
    }
    widths
}

fn certified_memory_parameter(
    prepared: &SsaArtifact,
    access: &r2ssa::MemoryAccessCertificate,
) -> Option<usize> {
    if access.space != r2il::SpaceId::Ram {
        return None;
    }
    prepared
        .objects()
        .object(access.object)
        .and_then(|object| match object.kind {
            ObjectKind::Parameter {
                space: r2il::SpaceId::Ram,
                index,
            } => Some(index),
            _ => None,
        })
        .or_else(|| {
            prepared
                .addresses()
                .parameter_expression(access.address)
                .map(|expression| expression.parameter)
        })
}

/// Each parameter a certified access addresses: a pointer to the record its accesses lay out, else
/// one that claims no pointee (D884).
pub(crate) fn certified_parameter_pointers(
    prepared: &SsaArtifact,
    records: &BTreeMap<usize, crate::records::InferredRecord>,
) -> BTreeMap<usize, PrintedType> {
    let pointer = |index: usize| match records.get(&index) {
        Some(record) => PrintedType::own_record(record),
        None => PrintedType::undeclared(&CTypeLike::ptr(CTypeLike::Void)),
    };
    let accesses = prepared.certificates().memory_accesses.values();
    (accesses.filter_map(|access| certified_memory_parameter(prepared, access)))
        .map(|index| (index, pointer(index)))
        .collect()
}

fn certified_parameter_pointer_type(
    initial_ty: CTypeLike,
    widths: Option<&BTreeSet<u32>>,
) -> CTypeLike {
    let Some(widths) = widths else {
        return initial_ty;
    };
    if matches!(
        initial_ty,
        CTypeLike::Pointer(ref inner)
            if !matches!(inner.as_ref(), CTypeLike::Void | CTypeLike::Unknown)
    ) {
        return initial_ty;
    }
    let Some(width) = widths.first().copied().filter(|_| widths.len() == 1) else {
        return CTypeLike::Pointer(Box::new(CTypeLike::Void));
    };
    let bits = width.saturating_mul(8);
    if !matches!(bits, 8 | 16 | 32 | 64) {
        return CTypeLike::Pointer(Box::new(CTypeLike::Void));
    }
    CTypeLike::Pointer(Box::new(CTypeLike::Int {
        bits,
        signedness: Signedness::Unknown,
    }))
}

/// The same-width aliases parameter signedness flows through beside the
/// merges: a certified reload and the value it reloads, and a parameter's
/// home and its reload.
pub(crate) fn signedness_aliases(
    prepared: &SsaArtifact,
    recovered_params: &[RecoveredSignatureParam],
) -> Vec<(r2ssa::ValueId, r2ssa::ValueId)> {
    let graph = prepared.graph();
    prepared
        .certificates()
        .stack_reloads
        .values()
        .filter(|reload| {
            reload.relation == r2ssa::ViewRelation::Identity
                && reload.value_width == reload.memory_width
        })
        .map(|reload| (reload.canonical_source, reload.value))
        .chain(
            certified_parameter_home_aliases(prepared, recovered_params)
                .iter()
                .filter_map(|(source, reload)| {
                    Some((
                        graph.value_id_for_var(source)?,
                        graph.value_id_for_var(reload)?,
                    ))
                }),
        )
        .collect()
}

#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
fn certified_parameter_home_aliases(
    prepared: &SsaArtifact,
    recovered_params: &[RecoveredSignatureParam],
) -> Vec<(SSAVar, SSAVar)> {
    let mut writes = FxHashMap::<r2ssa::ObjectId, Vec<&r2ssa::MemoryAccessCertificate>>::default();
    for access in prepared.certificates().memory_accesses.values() {
        if access.is_write
            && access.space == r2il::SpaceId::Ram
            && prepared
                .objects()
                .object(access.object)
                .is_some_and(|object| {
                    matches!(
                        object.kind,
                        ObjectKind::StackSlot {
                            space: r2il::SpaceId::Ram,
                            ..
                        } | ObjectKind::FrameObject {
                            space: r2il::SpaceId::Ram,
                            ..
                        }
                    )
                })
        {
            writes.entry(access.object).or_default().push(access);
        }
    }

    let mut aliases = Vec::new();
    for (object, stores) in writes {
        let [store] = stores.as_slice() else {
            continue;
        };
        let Some(stored) = store
            .value
            .and_then(|value| transparent_same_width_source(prepared, value))
        else {
            continue;
        };
        let Some(parameter_var) = recovered_params
            .iter()
            .filter_map(|parameter| prepared.value_var(parameter.value?))
            .find(|var| **var == stored)
        else {
            continue;
        };
        for load in prepared
            .certificates()
            .memory_accesses
            .values()
            .filter(|access| {
                !access.is_write && access.space == r2il::SpaceId::Ram && access.object == object
            })
        {
            if load.width != store.width || load.width != parameter_var.size {
                continue;
            }
            let Some(reload) = load
                .value
                .and_then(|value| prepared.value_var(value))
                .cloned()
            else {
                continue;
            };
            aliases.push((parameter_var.clone(), reload));
        }
    }
    aliases.sort();
    aliases.dedup();
    aliases
}

#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "a walk guard of one query: the few ids one walk visits, where a bitset would cost O(values) per query"
    )
)]
fn transparent_same_width_source(prepared: &SsaArtifact, start: r2ssa::ValueId) -> Option<SSAVar> {
    let mut current = start;
    let mut visited = FxHashSet::default();
    while visited.insert(current) {
        let current_var = prepared.value_var(current)?.clone();
        let Some(inst) = prepared
            .graph()
            .def_inst(current)
            .and_then(|inst| prepared.graph().inst(inst))
        else {
            return Some(current_var);
        };
        let r2ssa::InstPayload::Op(op) = &inst.payload else {
            return Some(current_var);
        };
        let graph = prepared.graph();
        let source = match op {
            SSAOp::Copy { src, .. } | SSAOp::New { src, .. } | SSAOp::Cast { src, .. } => *src,
            SSAOp::Subpiece { src, offset, .. }
                if *offset == 0 && graph.var(*src).size == current_var.size =>
            {
                *src
            }
            _ => return Some(current_var),
        };
        if graph.var(source).size != current_var.size {
            return Some(current_var);
        }
        current = source;
    }
    None
}

/// An aggregate no declaration names: its tag is empty, which no C identifier is (D482).
fn is_unmaterialized_aggregate_name(name: &str) -> bool {
    name.trim().is_empty()
}

pub(crate) fn materialize_signature_type_like(ty: CTypeLike, ptr_bits: u32) -> CTypeLike {
    match ty {
        CTypeLike::Pointer(inner) => {
            if matches!(*inner, CTypeLike::Unknown | CTypeLike::Void)
                || matches!(
                    inner.as_ref(),
                    CTypeLike::Struct(name) | CTypeLike::Union(name)
                        if is_unmaterialized_aggregate_name(name.identifier())
                )
                || matches!(
                    inner.as_ref(),
                    CTypeLike::Enum(name) if is_unmaterialized_aggregate_name(name)
                )
            {
                return CTypeLike::Pointer(Box::new(CTypeLike::Void));
            }
            CTypeLike::Pointer(Box::new(materialize_signature_type_like(*inner, ptr_bits)))
        }
        CTypeLike::Array(inner, len) => {
            if matches!(*inner, CTypeLike::Unknown | CTypeLike::Void) {
                return CTypeLike::Array(
                    Box::new(CTypeLike::Int {
                        bits: 8,
                        signedness: Signedness::Unsigned,
                    }),
                    len,
                );
            }
            CTypeLike::Array(
                Box::new(materialize_signature_type_like(*inner, ptr_bits)),
                len,
            )
        }
        CTypeLike::Unknown => crate::unproven_parameter(ptr_bits.max(8)),
        CTypeLike::Struct(name) if is_unmaterialized_aggregate_name(name.identifier()) => {
            crate::unproven_parameter(ptr_bits.max(8))
        }
        CTypeLike::Union(name) if is_unmaterialized_aggregate_name(name.identifier()) => {
            crate::unproven_parameter(ptr_bits.max(8))
        }
        CTypeLike::Enum(name) if is_unmaterialized_aggregate_name(&name) => {
            crate::unproven_parameter(ptr_bits.max(8))
        }
        CTypeLike::Typedef { name, .. } if name.trim().is_empty() => {
            crate::unproven_parameter(ptr_bits.max(8))
        }
        // No owner stated the sign, so C spells none (D265).
        CTypeLike::Int {
            bits: bits @ (8 | 16 | 32 | 64),
            signedness: Signedness::Unknown,
        } => crate::unproven_parameter(bits),
        other => other,
    }
}

/// Whether two signature types are the same type for signature purposes: equal once materialized
/// and builtin names folded; an unstated sign is its word, equal only to itself (D265).
pub(crate) fn signature_types_are_equivalent(
    left: &CTypeLike,
    right: &CTypeLike,
    ptr_bits: u32,
) -> bool {
    normalized_signature_type(left, ptr_bits) == normalized_signature_type(right, ptr_bits)
}

fn normalized_signature_type(ty: &CTypeLike, ptr_bits: u32) -> CTypeLike {
    resolve_builtin_typedefs(
        materialize_signature_type_like(ty.clone(), ptr_bits),
        ptr_bits,
    )
}

/// Fold a typedef whose name spells its own type (`int32_t`) into that type.
///
/// `size_t` stays a name: it states more than its width. Plain `int` folds to `int32_t`.
pub(crate) fn resolve_builtin_typedefs(ty: CTypeLike, ptr_bits: u32) -> CTypeLike {
    match ty {
        CTypeLike::Typedef { name, ty, prelude } => {
            let target = match ty.unaliased() {
                CTypeLike::Unknown => crate::convert::standard_type(&name, ptr_bits),
                target => Some(target.clone()),
            };
            let is_plain_c_int = matches!(name.trim().to_ascii_lowercase().as_str(), "int");
            match target {
                Some(target)
                    if is_plain_c_int || render_signature_type(&target, ptr_bits) == name =>
                {
                    target
                }
                _ => CTypeLike::Typedef { name, ty, prelude },
            }
        }
        CTypeLike::Pointer(inner) => {
            CTypeLike::Pointer(Box::new(resolve_builtin_typedefs(*inner, ptr_bits)))
        }
        CTypeLike::Array(inner, len) => {
            CTypeLike::Array(Box::new(resolve_builtin_typedefs(*inner, ptr_bits)), len)
        }
        CTypeLike::Const(inner) => {
            CTypeLike::Const(Box::new(resolve_builtin_typedefs(*inner, ptr_bits)))
        }
        other => other,
    }
}

pub(crate) fn render_signature_type(ty: &CTypeLike, ptr_bits: u32) -> String {
    match materialize_signature_type_like(ty.clone(), ptr_bits) {
        CTypeLike::Const(inner) => format!("const {}", render_signature_type(&inner, ptr_bits)),
        CTypeLike::Void => "void".to_string(),
        CTypeLike::Bool => "bool".to_string(),
        CTypeLike::Int {
            bits: 8,
            signedness: Signedness::Signed,
        } => "int8_t".to_string(),
        CTypeLike::Int {
            bits: 16,
            signedness: Signedness::Signed,
        } => "int16_t".to_string(),
        CTypeLike::Int {
            bits: 32,
            signedness: Signedness::Signed,
        } => "int32_t".to_string(),
        CTypeLike::Int {
            bits: 64,
            signedness: Signedness::Signed,
        } => "int64_t".to_string(),
        // The one spelling of a 128-bit integer a C compiler accepts, as
        // `render_c_type_like` spells it; `int128_t` is not one.
        CTypeLike::Int {
            bits: 128,
            signedness: Signedness::Signed,
        } => "__int128_t".to_string(),
        CTypeLike::Int {
            bits,
            signedness: Signedness::Signed,
        } => format!("int{bits}_t"),
        CTypeLike::Int {
            bits: 8,
            signedness: Signedness::Unsigned,
        } => "uint8_t".to_string(),
        CTypeLike::Int {
            bits: 16,
            signedness: Signedness::Unsigned,
        } => "uint16_t".to_string(),
        CTypeLike::Int {
            bits: 32,
            signedness: Signedness::Unsigned,
        } => "uint32_t".to_string(),
        CTypeLike::Int {
            bits: 64,
            signedness: Signedness::Unsigned,
        } => "uint64_t".to_string(),
        CTypeLike::Int {
            bits: 128,
            signedness: Signedness::Unsigned,
        } => "__uint128_t".to_string(),
        CTypeLike::Int {
            bits,
            signedness: Signedness::Unsigned,
        } => format!("uint{bits}_t"),
        CTypeLike::Float(32) => "float".to_string(),
        CTypeLike::Float(64) => "double".to_string(),
        CTypeLike::Float(bits) => format!("float{bits}"),
        CTypeLike::BitVector(bits) => format!("struct {}", crate::convert::bit_vector_tag(bits)),
        CTypeLike::Pointer(inner) => format!("{}*", render_signature_type(&inner, ptr_bits)),
        CTypeLike::Array(inner, Some(size)) => {
            format!("{}[{}]", render_signature_type(&inner, ptr_bits), size)
        }
        CTypeLike::Array(inner, None) => format!("{}[]", render_signature_type(&inner, ptr_bits)),
        CTypeLike::Struct(name) => name.spelled("struct"),
        CTypeLike::Union(name) => name.spelled("union"),
        CTypeLike::Enum(name) => format!("enum {name}"),
        CTypeLike::Typedef { name, .. } => name,
        CTypeLike::Function { .. } | CTypeLike::UnprototypedFunction(_) => "void (*)()".to_string(),
        CTypeLike::Unknown
        | CTypeLike::Int {
            signedness: Signedness::Unknown,
            ..
        } => crate::convert::render_c_type_like(ty),
    }
}

use crate::context::sanitize_c_identifier;

fn uniquify_name(base: String, used: &mut FxHashSet<String>) -> String {
    if used.insert(base.clone()) {
        return base;
    }
    let mut index = 1usize;
    loop {
        let candidate = format!("{base}_{index}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        index += 1;
    }
}

fn normalize_inferred_param_name(
    raw_name: &str,
    fallback_idx: usize,
    used: &mut FxHashSet<String>,
) -> String {
    let fallback = r2source::positional_parameter_name(fallback_idx);
    let clean = sanitize_c_identifier(raw_name).unwrap_or_else(|| fallback.clone());
    let clean = if clean.is_empty() { fallback } else { clean };
    uniquify_name(clean, used)
}

/// A type as an inferred signature states it: what the body suggests, claiming no declaration.
fn signature_type(ty: &CTypeLike, ptr_bits: u32) -> PrintedType {
    match ty {
        CTypeLike::Unknown => PrintedType::undeclared(&CTypeLike::uint(ptr_bits.max(8))),
        ty => PrintedType::undeclared(ty),
    }
}

pub(crate) fn build_inferred_signature(
    function_name: &str,
    ptr_bits: u32,
    params: &[SignatureParamCandidate],
    ret_type: Option<&CTypeLike>,
) -> InferredSignature {
    let mut ordered = params.to_vec();
    ordered.sort_by(|a, b| {
        a.arg_index
            .cmp(&b.arg_index)
            .then_with(|| a.name.cmp(&b.name))
    });
    let mut used_param_names = FxHashSet::default();
    let mut json_params = Vec::new();
    for param in &ordered {
        let slot = if param.arg_index == usize::MAX {
            json_params.len()
        } else {
            param.arg_index
        };
        while json_params.len() < slot {
            let gap_slot = json_params.len();
            json_params.push(InferredSignatureParam {
                name: normalize_inferred_param_name(
                    &r2source::positional_parameter_name(gap_slot),
                    gap_slot,
                    &mut used_param_names,
                ),
                ty: signature_type(&CTypeLike::Unknown, ptr_bits).into_ty(),
            });
        }
        json_params.push(InferredSignatureParam {
            name: normalize_inferred_param_name(&param.name, slot, &mut used_param_names),
            ty: param.ty.ty().clone(),
        });
    }
    // An undecided return states nothing.
    let ret_type = ret_type.map(|ty| materialize_signature_type_like(ty.clone(), ptr_bits));
    InferredSignature {
        function_name: function_name.to_string(),
        ret_type,
        params: json_params,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tag or typedef without a name is the word no declaration types; a named one stands.
    #[test]
    fn only_a_nameless_aggregate_is_unproven() {
        let typedef = |name: &str| CTypeLike::named(name, CTypeLike::u64());
        let kinds: [&dyn Fn(&str) -> CTypeLike; 4] = [
            &|name| CTypeLike::Struct(r2source::AggregateName::tag(name)),
            &|name| CTypeLike::Union(r2source::AggregateName::tag(name)),
            &|name| CTypeLike::Enum(name.to_owned()),
            &typedef,
        ];
        for kind in kinds {
            let word = materialize_signature_type_like(kind(" "), 64);
            assert_eq!(word, crate::unproven_parameter(64));
            assert_eq!(materialize_signature_type_like(kind("s"), 64), kind("s"));
        }
        // Behind a pointer a nameless tag is no pointee; a nameless typedef is the marked word.
        let behind = |ty| materialize_signature_type_like(CTypeLike::Pointer(Box::new(ty)), 64);
        let pointees = kinds.map(|kind| behind(kind(" ")));
        let void = CTypeLike::Pointer(Box::new(CTypeLike::Void));
        let word = CTypeLike::Pointer(Box::new(crate::unproven_parameter(64)));
        assert_eq!(pointees, [void.clone(), void.clone(), void, word]);
    }

    /// The signature with the function solved alone, no callee prototype supplied.
    fn inferred(prepared: &SsaArtifact) -> InferredSignature {
        let ptr_bits = prepared
            .machine_context()
            .memory_model()
            .default_address_bits();
        let solved =
            crate::function_facts::SolvedFunction::of(prepared, &BTreeMap::new(), ptr_bits);
        infer_signature_from_prepared_ssa(prepared, &solved)
    }

    #[test]
    fn plain_int_and_canonical_int32_are_equivalent() {
        let source_spelling = CTypeLike::typedef("int");
        let canonical = CTypeLike::Int {
            bits: 32,
            signedness: Signedness::Signed,
        };

        assert!(signature_types_are_equivalent(
            &source_spelling,
            &canonical,
            64
        ));
        assert!(signature_types_are_equivalent(
            &CTypeLike::Pointer(Box::new(source_spelling)),
            &CTypeLike::Pointer(Box::new(canonical)),
            64
        ));
    }

    /// Where comparing types differs from comparing the text they print to.
    ///
    /// The six sites this predicate replaced compared rendered strings, so any
    /// two types that print the same were treated as one. Comparing the types
    /// instead is only safe where the renderer is injective, and this test says
    /// exactly where it is not, rather than leaving it to be discovered by a
    /// wrong decompilation.
    #[test]
    fn comparing_types_agrees_with_comparing_their_spellings() {
        let mut cases = vec![
            CTypeLike::Void,
            CTypeLike::Bool,
            CTypeLike::Unknown,
            CTypeLike::Float(32),
            CTypeLike::Float(64),
            CTypeLike::Struct(r2source::AggregateName::tag("Demo")),
            CTypeLike::Union(r2source::AggregateName::tag("Demo")),
            CTypeLike::typedef("demo_t"),
            // The collision worth naming: a typedef whose spelling is exactly a
            // built-in type's spelling.
            CTypeLike::typedef("int32_t"),
            CTypeLike::typedef("size_t"),
        ];
        for bits in [8u32, 16, 32, 64] {
            for signedness in [
                Signedness::Signed,
                Signedness::Unsigned,
                Signedness::Unknown,
            ] {
                cases.push(CTypeLike::Int { bits, signedness });
            }
        }
        let scalars = cases.clone();
        for scalar in scalars {
            cases.push(CTypeLike::Pointer(Box::new(scalar)));
        }

        let ptr_bits = 64;
        let mut divergences = Vec::new();
        for left in &cases {
            for right in &cases {
                let by_type = signature_types_are_equivalent(left, right, ptr_bits);
                let by_spelling =
                    render_signature_type(left, ptr_bits) == render_signature_type(right, ptr_bits);
                if by_type != by_spelling {
                    divergences.push(format!(
                        "{left:?} vs {right:?}: by type {by_type}, by spelling {by_spelling}"
                    ));
                }
            }
        }
        assert!(
            divergences.is_empty(),
            "comparing types disagrees with comparing spellings:\n{}",
            divergences.join("\n")
        );
    }

    fn x86_return_arch() -> r2ssa::Arch {
        r2ssa::Arch::new(x86_return_arch_spec())
    }

    fn x86_return_arch_spec() -> r2il::ArchSpec {
        let mut arch = r2il::ArchSpec::new("x86-64");
        arch.add_register(r2il::RegisterDef::new("RAX", 0, 8));
        arch.add_register(r2il::RegisterDef::new("RIP", 8, 8));
        arch.add_register(r2il::RegisterDef::new("RSP", 16, 8));
        arch
    }

    fn prepared_x86_scalar_return(
        return_carrier_name: &str,
        convention: r2source::ConventionId,
    ) -> SsaArtifact {
        let mut arch = r2il::ArchSpec::new("x86-64");
        arch.add_register(r2il::RegisterDef::new(return_carrier_name, 0, 8));
        arch.add_register(r2il::RegisterDef::new("RIP", 8, 8));
        arch.add_register(r2il::RegisterDef::new("RSP", 16, 8));
        let register = |offset| r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let interface = r2ssa::SourceFunctionInterface::new_exact(
            format!("signature-{return_carrier_name}").into_bytes(),
            convention,
            [],
            r2ssa::SourceFunctionReturn::Register {
                storage: register(0),
            },
            [],
        )
        .and_then(|interface| interface.with_return_address_storage(register(8)))
        .and_then(|interface| interface.with_stack_pointer_storage(register(16)))
        .expect("exact renamed return interface");
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(r2il::R2ILOp::IntZExt {
            dst: r2il::Varnode::register(0, 8),
            src: r2il::Varnode::unique(0x20, 4),
        });
        block.push(r2il::R2ILOp::Return {
            target: r2il::Varnode::register(8, 8),
        });
        SsaArtifact::for_decompile_with_interface(
            &[block],
            Some(&r2ssa::Arch::from(arch.clone())),
            interface,
        )
        .expect("prepared renamed return source")
    }

    fn aarch64_parameter_arch() -> r2ssa::Arch {
        r2ssa::Arch::new(aarch64_parameter_arch_spec())
    }

    fn aarch64_parameter_arch_spec() -> r2il::ArchSpec {
        let mut arch = r2il::ArchSpec::new("aarch64");
        arch.addr_size = 8;
        arch.add_register(r2il::RegisterDef::new("x0", 0, 8));
        arch.add_register(r2il::RegisterDef::new("w0", 0, 4));
        arch.add_register(r2il::RegisterDef::new("sp", 16, 8));
        arch.add_register(r2il::RegisterDef::new("lr", 24, 8));
        arch
    }

    fn aarch64_prepared_with_stack_slot(
        block: r2il::R2ILBlock,
        stack_slot: r2ssa::SourceStackSlotSpec,
    ) -> SsaArtifact {
        aarch64_prepared(&[block], [stack_slot])
    }

    fn aarch64_prepared<const SLOTS: usize>(
        blocks: &[r2il::R2ILBlock],
        stack_slots: [r2ssa::SourceStackSlotSpec; SLOTS],
    ) -> SsaArtifact {
        let register_storage = |offset| r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let parameter = register_storage(0);
        let interface = r2ssa::SourceFunctionInterface::new_exact(
            b"aarch64-stack-fixture".to_vec(),
            r2source::ConventionId::Aapcs64,
            [r2ssa::SourceAbiParameterSpec::new(
                0,
                parameter,
                r2source::SourceSlot::integer(0),
            )],
            r2ssa::SourceFunctionReturn::Void,
            stack_slots,
        )
        .and_then(|interface| interface.with_return_address_storage(register_storage(24)))
        .and_then(|interface| interface.with_stack_pointer_storage(register_storage(16)))
        .expect("exact AArch64 stack interface");
        SsaArtifact::for_decompile_with_interface(
            blocks,
            Some(&aarch64_parameter_arch()),
            interface,
        )
        .expect("prepared exact AArch64 stack fixture")
    }

    /// The pointee `f(p) { *p = op(5); }` is typed at, `op` written into an 8-byte temporary.
    fn pointee_of_a_store(op: fn(r2il::Varnode, r2il::Varnode) -> r2il::R2ILOp) -> PrintedType {
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(op(
            r2il::Varnode::unique(0x40, 8),
            r2il::Varnode::constant(5, 8),
        ));
        block.push(r2il::R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::register(0, 8),
            val: r2il::Varnode::unique(0x40, 8),
        });
        let slot = r2ssa::SourceStackSlotSpec::new_local(
            r2ssa::StackAddressBase::StackPointer,
            r2ssa::CanonicalStorageId {
                space: r2ssa::CanonicalStorageSpace::Register,
                offset: 16,
                size: 8,
            },
            -8,
            1,
        );
        let prepared = aarch64_prepared_with_stack_slot(block, slot);
        let pointers = certified_parameter_pointers(&prepared, &BTreeMap::new());
        pointers
            .get(&0)
            .cloned()
            .expect("the store certifies a pointer")
    }

    /// Neither a stored float result nor a float converted to an integer states a pointee (D884).
    #[test]
    fn a_store_states_no_pointee() {
        let from_integer = pointee_of_a_store(|dst, src| r2il::R2ILOp::Int2Float { dst, src });
        assert_eq!(from_integer.ty(), &crate::unproven_pointer());
        let to_integer = pointee_of_a_store(|dst, src| r2il::R2ILOp::Float2Int { dst, src });
        assert_eq!(to_integer, from_integer);
    }

    #[test]
    fn a_zero_extended_byte_states_no_sign_of_its_pointee_through_a_stack_reload() {
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(r2il::R2ILOp::IntSub {
            dst: r2il::Varnode::unique(0x10, 8),
            a: r2il::Varnode::register(16, 8),
            b: r2il::Varnode::constant(8, 8),
        });
        block.push(r2il::R2ILOp::Load {
            ordering: r2il::AccessOrdering::Plain,
            dst: r2il::Varnode::unique(0x20, 1),
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::register(0, 8),
        });
        block.push(r2il::R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x10, 8),
            val: r2il::Varnode::unique(0x20, 1),
        });
        block.push(r2il::R2ILOp::Load {
            ordering: r2il::AccessOrdering::Plain,
            dst: r2il::Varnode::unique(0x30, 1),
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x10, 8),
        });
        block.push(r2il::R2ILOp::IntZExt {
            dst: r2il::Varnode::unique(0x40, 4),
            src: r2il::Varnode::unique(0x30, 1),
        });
        // The widened byte is observed, so a scalar would take its sign (D265).
        block.push(r2il::R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::register(8, 8),
            val: r2il::Varnode::unique(0x40, 4),
        });
        let prepared = aarch64_prepared_with_stack_slot(
            block,
            r2ssa::SourceStackSlotSpec::new_local(
                r2ssa::StackAddressBase::StackPointer,
                r2ssa::CanonicalStorageId {
                    space: r2ssa::CanonicalStorageSpace::Register,
                    offset: 16,
                    size: 8,
                },
                -8,
                1,
            ),
        );
        let inferred = inferred(&prepared);

        assert_eq!(
            render_signature_type(&inferred.params[0].ty, 64),
            "r2sleigh_unproven_u8*"
        );
    }

    #[test]
    fn an_unsigned_use_through_a_certified_stack_reload_states_no_sign() {
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(r2il::R2ILOp::IntSub {
            dst: r2il::Varnode::unique(0x10, 8),
            a: r2il::Varnode::register(16, 8),
            b: r2il::Varnode::constant(8, 8),
        });
        block.push(r2il::R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x10, 8),
            val: r2il::Varnode::register(0, 8),
        });
        block.push(r2il::R2ILOp::Load {
            ordering: r2il::AccessOrdering::Plain,
            dst: r2il::Varnode::unique(0x20, 8),
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x10, 8),
        });
        block.push(r2il::R2ILOp::IntLess {
            dst: r2il::Varnode::unique(0x30, 1),
            a: r2il::Varnode::unique(0x20, 8),
            b: r2il::Varnode::constant(10, 8),
        });
        block.push(r2il::R2ILOp::CBranch {
            target: r2il::Varnode::constant(0x2000, 8),
            cond: r2il::Varnode::unique(0x30, 1),
        });
        let stack_pointer = r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 16,
            size: 8,
        };
        let parameter = r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 0,
            size: 8,
        };
        let prepared = aarch64_prepared_with_stack_slot(
            block,
            r2ssa::SourceStackSlotSpec::new_parameter_home(
                r2ssa::StackAddressBase::StackPointer,
                stack_pointer,
                -8,
                8,
                0,
                parameter,
            ),
        );
        let inferred = inferred(&prepared);

        assert_eq!(
            render_signature_type(&inferred.params[0].ty, 64),
            "r2sleigh_unproven_u64",
            "an unsigned operation states no sign (D884)"
        );
    }

    /// `x0` is divided signed, and where it is zero reloaded with a word divided unsigned: the merge's
    /// class has no common type, and neither division states the parameter's sign (D862, D884).
    #[test]
    fn a_signed_division_states_no_sign_of_its_parameter() {
        let (parameter, word) = (
            r2il::Varnode::register(0, 8),
            r2il::Varnode::unique(0x10, 8),
        );
        let three = r2il::Varnode::constant(3, 8);
        let (quotient, zero) = (
            r2il::Varnode::unique(0x30, 8),
            r2il::Varnode::unique(0x40, 1),
        );
        let store = |at, val| r2il::R2ILOp::Store {
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::constant(at, 8),
            val,
            ordering: r2il::AccessOrdering::Plain,
        };
        let mut entry = r2il::R2ILBlock::new(0x1000, 4);
        entry.push(r2il::R2ILOp::IntSDiv {
            dst: quotient.clone(),
            a: parameter.clone(),
            b: three.clone(),
        });
        entry.push(store(0x2008, quotient.clone()));
        entry.push(r2il::R2ILOp::IntEqual {
            dst: zero.clone(),
            a: parameter.clone(),
            b: r2il::Varnode::constant(0, 8),
        });
        entry.push(r2il::R2ILOp::CBranch {
            target: r2il::Varnode::constant(0x1008, 8),
            cond: zero,
        });
        let mut other = r2il::R2ILBlock::new(0x1004, 4);
        other.push(r2il::R2ILOp::Load {
            dst: word.clone(),
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::constant(0x2000, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        other.push(r2il::R2ILOp::IntDiv {
            dst: quotient.clone(),
            a: word.clone(),
            b: three,
        });
        other.push(store(0x2010, quotient));
        other.push(r2il::R2ILOp::Copy {
            dst: parameter.clone(),
            src: word,
        });
        let mut exit = r2il::R2ILBlock::new(0x1008, 4);
        exit.push(store(0x2018, parameter));
        exit.push(r2il::R2ILOp::Return {
            target: r2il::Varnode::register(24, 8),
        });
        let prepared = aarch64_prepared(&[entry, other, exit], []);
        let solved = crate::function_facts::SolvedFunction::of(&prepared, &BTreeMap::new(), 64);
        let value = (prepared.facts().boundaries.parameters.get(&0))
            .and_then(|parameter| parameter.value())
            .expect("x0 arrives");
        assert!(solved.evidence.class_doubt(value).is_some());
        assert_eq!(solved.evidence.value_type(value), None);
        let inferred = infer_signature_from_prepared_ssa(&prepared, &solved);
        assert_eq!(
            render_signature_type(&inferred.params[0].ty, 64),
            "r2sleigh_unproven_u64"
        );
    }

    #[test]
    fn overwritten_stack_home_does_not_alias_parameter_signedness() {
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(r2il::R2ILOp::IntSub {
            dst: r2il::Varnode::unique(0x10, 8),
            a: r2il::Varnode::register(16, 8),
            b: r2il::Varnode::constant(8, 8),
        });
        block.push(r2il::R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x10, 8),
            val: r2il::Varnode::register(0, 8),
        });
        block.push(r2il::R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x10, 8),
            val: r2il::Varnode::constant(1, 8),
        });
        block.push(r2il::R2ILOp::Load {
            ordering: r2il::AccessOrdering::Plain,
            dst: r2il::Varnode::unique(0x20, 8),
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x10, 8),
        });
        let stack_pointer = r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 16,
            size: 8,
        };
        let parameter = r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 0,
            size: 8,
        };
        let prepared = aarch64_prepared_with_stack_slot(
            block,
            r2ssa::SourceStackSlotSpec::new_parameter_home(
                r2ssa::StackAddressBase::StackPointer,
                stack_pointer,
                -8,
                8,
                0,
                parameter,
            ),
        );
        let recovered = [RecoveredSignatureParam {
            name: "value".to_string(),
            arg_index: 0,
            value: prepared.graph().value_id_for_var(&SSAVar::new("x0", 0, 8)),
            size_bytes: 8,
            initial_ty: CTypeLike::Int {
                bits: 64,
                signedness: Signedness::Unknown,
            },
        }];

        assert!(certified_parameter_home_aliases(&prepared, &recovered).is_empty());
    }

    #[test]
    fn prepared_signature_uses_certified_return_value_not_control_target() {
        let arch = x86_return_arch();
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(r2il::R2ILOp::IntZExt {
            dst: r2il::Varnode::register(0, 8),
            src: r2il::Varnode::unique(0x20, 4),
        });
        block.push(r2il::R2ILOp::Return {
            target: r2il::Varnode::register(8, 8),
        });
        let return_storage = r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 0,
            size: 8,
        };
        let interface = r2ssa::SourceFunctionInterface::new_exact(
            b"certified-signature-return-fixture".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [],
            r2ssa::SourceFunctionReturn::Register {
                storage: return_storage,
            },
            [],
        )
        .and_then(|interface| {
            interface.with_return_address_storage(r2ssa::CanonicalStorageId {
                space: r2ssa::CanonicalStorageSpace::Register,
                offset: 8,
                size: 8,
            })
        })
        .and_then(|interface| {
            interface.with_stack_pointer_storage(r2ssa::CanonicalStorageId {
                space: r2ssa::CanonicalStorageSpace::Register,
                offset: 16,
                size: 8,
            })
        })
        .expect("exact function return interface");
        let prepared = SsaArtifact::for_decompile_with_interface(&[block], Some(&arch), interface)
            .expect("prepared exact return SSA");
        assert_eq!(
            prepared.certificates().returns.len(),
            1,
            "source-owned return fixture must certify one value"
        );
        let inferred = inferred(&prepared);

        // The certified value is untyped, so no return is claimed, least of all the control target's.
        assert_eq!(
            inferred
                .ret_type
                .as_ref()
                .map(|ty| render_signature_type(ty, 64))
                .unwrap_or_default(),
            ""
        );
    }

    #[test]
    fn misleading_xmm0_spelling_does_not_manufacture_a_float_return() {
        let inferred = inferred(&prepared_x86_scalar_return(
            "xmm0_misleading",
            r2source::ConventionId::SysVAmd64,
        ));

        assert_eq!(
            inferred
                .ret_type
                .as_ref()
                .map(|ty| render_signature_type(ty, 64))
                .unwrap_or_default(),
            ""
        );
        assert_ne!(
            inferred
                .ret_type
                .as_ref()
                .map(|ty| render_signature_type(ty, 64))
                .unwrap_or_default(),
            "float"
        );
        assert_ne!(
            inferred
                .ret_type
                .as_ref()
                .map(|ty| render_signature_type(ty, 64))
                .unwrap_or_default(),
            "double"
        );
    }

    #[test]
    fn prepared_signature_does_not_type_a_return_from_program_counter() {
        // Nothing the program counter holds is returned: void only where the boundary says so, else nothing.
        let arch = x86_return_arch();
        let returning = || {
            let mut block = r2il::R2ILBlock::new(0x1000, 4);
            block.push(r2il::R2ILOp::Return {
                target: r2il::Varnode::register(8, 8),
            });
            block
        };
        let unstated =
            SsaArtifact::for_patterns(&[returning()], Some(&arch)).expect("prepared SSA");
        assert_eq!(
            inferred(&unstated)
                .ret_type
                .as_ref()
                .map(|ty| render_signature_type(ty, 64))
                .unwrap_or_default(),
            ""
        );
        let register = |offset| r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        };
        let void = r2ssa::SourceFunctionInterface::new_exact(
            b"void-return-through-pc".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [],
            r2ssa::SourceFunctionReturn::Void,
            [],
        )
        .and_then(|interface| interface.with_return_address_storage(register(8)))
        .and_then(|interface| interface.with_stack_pointer_storage(register(16)))
        .expect("void interface");
        let stated = SsaArtifact::for_decompile_with_interface(&[returning()], Some(&arch), void)
            .expect("prepared void source");
        assert_eq!(
            inferred(&stated)
                .ret_type
                .as_ref()
                .map(|ty| render_signature_type(ty, 64))
                .unwrap_or_default(),
            "void"
        );
    }

    #[test]
    fn sparse_abi_parameters_materialize_preceding_slots() {
        let params = vec![
            SignatureParamCandidate {
                name: "arg0".to_string(),
                ty: PrintedType::undeclared(&CTypeLike::uint(64)),
                arg_index: 0,
                size_bytes: 8,
            },
            SignatureParamCandidate {
                name: "arg6".to_string(),
                ty: PrintedType::undeclared(&CTypeLike::int(32)),
                arg_index: 6,
                size_bytes: 4,
            },
        ];

        let inferred = build_inferred_signature("stack_arg", 64, &params, Some(&CTypeLike::Void));

        assert_eq!(inferred.params.len(), 7);
        for (slot, param) in inferred.params.iter().enumerate() {
            assert_eq!(param.name, format!("arg{slot}"));
        }
        // A gap and a recovered integer spell the unproven carrier (D884).
        assert_eq!(
            render_signature_type(&inferred.params[1].ty, 64),
            "r2sleigh_unproven_u64"
        );
        assert_eq!(
            render_signature_type(&inferred.params[6].ty, 64),
            "r2sleigh_unproven_u32"
        );
    }
}
