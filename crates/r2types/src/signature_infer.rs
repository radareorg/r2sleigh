use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet};

use r2ssa::dense::IdMap;
use r2ssa::{ObjectKind, SSAOp, SsaArtifact};

use crate::convert::CTypeLike;

use crate::analysis::{InferredSignature, InferredSignatureParam};
use crate::model::Signedness;
use crate::prepare::recover_signature_params_from_prepared_ssa;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignatureParamCandidate {
    pub name: String,
    pub ty: CTypeLike,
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

    let canonical_params = recovered_params
        .iter()
        .map(|param| {
            let aggregate = (solved.records.get(&param.arg_index))
                .map(|record| CTypeLike::Pointer(Box::new(CTypeLike::Struct(record.tag.clone()))));
            let bits = param.size_bytes.saturating_mul(8);
            let ty = aggregate.unwrap_or_else(|| {
                solved
                    .recovered_parameter(prepared, param.arg_index, bits)
                    .0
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

pub(crate) fn certified_memory_parameter(
    prepared: &SsaArtifact,
    access: &r2ssa::MemoryAccessCertificate,
) -> Option<usize> {
    if access.space != r2il::SpaceId::Ram {
        return None;
    }
    if (prepared.certificates().static_data_indexes).contains(access.address) {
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

/// Each parameter a certified access addresses, as a pointer to the record its accesses lay
/// out, else to the one width they read, its sign unstated (D265) unless a float (D353), or `void`.
pub(crate) fn certified_parameter_pointers(
    prepared: &SsaArtifact,
    records: &BTreeMap<usize, crate::records::InferredRecord>,
) -> BTreeMap<usize, CTypeLike> {
    let floats = pointee_floats(prepared);
    certified_parameter_memory_widths(prepared)
        .into_iter()
        .map(|(index, widths)| {
            if let Some(record) = records.get(&index) {
                let tag = CTypeLike::Struct(record.tag.clone());
                return (index, CTypeLike::Pointer(Box::new(tag)));
            }
            let pointer = match certified_parameter_pointer_type(CTypeLike::Void, Some(&widths)) {
                CTypeLike::Pointer(inner) => match *inner {
                    // A pointee every access carries as a float of its width is that float (D353).
                    CTypeLike::Int {
                        bits: bits @ (32 | 64),
                        ..
                    } if floats.get(&(index, bits)) == Some(&true) => {
                        CTypeLike::Pointer(Box::new(CTypeLike::Float(bits)))
                    }
                    CTypeLike::Int { bits, .. } => {
                        CTypeLike::Pointer(Box::new(crate::unstated_word(bits)))
                    }
                    inner => CTypeLike::Pointer(Box::new(inner)),
                },
                other => other,
            };
            (index, pointer)
        })
        .collect()
}

/// Whether every certified access at `(parameter, bits)` carries a float: each load used only by
/// float operations (through copies and merges), each store of one's result (D353). O(uses).
fn pointee_floats(prepared: &SsaArtifact) -> BTreeMap<(usize, u32), bool> {
    let graph = prepared.graph();
    // One visited set for every load, cleared of what each walk touched: O(uses reached).
    let mut seen = r2ssa::dense::IdSet::new(graph.values.len());
    let written_as_float = |value: r2ssa::ValueId| {
        (graph.def_inst(value).and_then(|inst| graph.op(inst)))
            .and_then(SSAOp::float_op)
            .is_some_and(r2il::FloatOp::writes_float)
    };
    let mut floats = BTreeMap::<(usize, u32), bool>::new();
    for access in prepared.certificates().memory_accesses.values() {
        let Some(index) = certified_memory_parameter(prepared, access) else {
            continue;
        };
        let float = access.value.is_some_and(|value| match access.is_write {
            true => written_as_float(value),
            false => read_as_float(graph, value, &mut seen),
        });
        let cell = floats
            .entry((index, access.width.saturating_mul(8)))
            .or_insert(true);
        *cell &= float;
    }
    floats
}

/// Whether an operation reads its operands as IEEE 754 bits (r2il's `FloatOp`).
fn reads_float(op: &SSAOp<r2ssa::ValueId>) -> bool {
    op.float_op().is_some_and(r2il::FloatOp::reads_float)
}

/// Whether every use of `value`, through copies and merges, reads it as a float and one is
/// reached; `seen` is left as it was found.
fn read_as_float(
    graph: &r2ssa::SsaGraph,
    value: r2ssa::ValueId,
    seen: &mut r2ssa::dense::IdSet<r2ssa::ValueId>,
) -> bool {
    let (mut pending, mut touched, mut any, mut other) = (vec![value], Vec::new(), false, false);
    while let Some(value) = pending.pop().filter(|_| !other) {
        if !seen.insert(value) {
            continue;
        }
        touched.push(value);
        for site in graph.use_sites(value) {
            match graph.op(site.inst) {
                _ if graph.moves(site.inst).contains(&value) => {
                    pending.extend(graph.inst(site.inst).and_then(|inst| inst.output));
                }
                Some(op) if reads_float(op) => any = true,
                _ => other = true,
            }
        }
    }
    for value in touched {
        seen.remove(value);
    }
    any && !other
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

/// Each reload with the one value stored where it reads: a certified identity reload, and a load of
/// a stack home the body stores a formal to once and nothing else.
pub(crate) fn reload_aliases(
    prepared: &SsaArtifact,
) -> impl Iterator<Item = (r2ssa::ValueId, r2ssa::ValueId)> + '_ {
    let reloads = prepared.certificates().stack_reloads.values();
    reloads
        .filter(|reload| {
            reload.relation == r2ssa::ViewRelation::Identity
                && reload.value_width == reload.memory_width
        })
        .map(|reload| (reload.canonical_source, reload.value))
        .chain(parameter_home_aliases(prepared))
}

/// Each whole load of a stack home whose one store is a formal, or its low lane, with that value.
/// O(accesses).
pub(crate) fn parameter_home_aliases(
    prepared: &SsaArtifact,
) -> Vec<(r2ssa::ValueId, r2ssa::ValueId)> {
    let graph = prepared.graph();
    let accesses = || {
        (prepared.certificates().memory_accesses.values())
            .filter(|access| access.space == r2il::SpaceId::Ram)
    };
    let formals = (prepared.facts().boundaries.parameters.values())
        .filter_map(|formal| formal.value())
        .collect::<r2ssa::dense::IdSet<_>>();
    let formal = |value| {
        let stored = graph.copied_from(value);
        let whole = match graph.def_inst(stored).and_then(|inst| graph.op(inst)) {
            Some(SSAOp::Subpiece { src, offset: 0, .. }) => graph.copied_from(*src),
            _ => stored,
        };
        formals.contains(whole).then_some(stored)
    };
    // The value each home holds; `None` once a second store writes it.
    let mut homes = IdMap::<r2ssa::ObjectId, Option<r2ssa::ValueId>>::default();
    for store in accesses().filter(|access| access.is_write) {
        let held = match homes.get(store.object) {
            Some(_) => None,
            None => store.value.and_then(formal),
        };
        homes.insert(store.object, held);
    }
    let frame = |object| {
        matches!(
            prepared.objects().object(object).map(|object| &object.kind),
            Some(ObjectKind::StackSlot { .. } | ObjectKind::FrameObject { .. })
        )
    };
    accesses()
        .filter(|access| !access.is_write)
        .filter_map(|load| {
            let stored =
                (homes.get(load.object).copied().flatten()).filter(|_| frame(load.object))?;
            let whole = load.width == graph.var(stored).size;
            Some((stored, load.value.filter(|_| whole)?))
        })
        .collect()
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
                    CTypeLike::Struct(name)
                        | CTypeLike::Union(name)
                        | CTypeLike::Enum(name)
                        if is_unmaterialized_aggregate_name(name)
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
        CTypeLike::Unknown => crate::unstated_word(ptr_bits.max(8)),
        CTypeLike::Struct(name) if is_unmaterialized_aggregate_name(&name) => {
            crate::unstated_word(ptr_bits.max(8))
        }
        CTypeLike::Union(name) if is_unmaterialized_aggregate_name(&name) => {
            crate::unstated_word(ptr_bits.max(8))
        }
        CTypeLike::Enum(name) if is_unmaterialized_aggregate_name(&name) => {
            crate::unstated_word(ptr_bits.max(8))
        }
        CTypeLike::Typedef { name, .. } if name.trim().is_empty() => {
            crate::unstated_word(ptr_bits.max(8))
        }
        // No owner stated the sign, so C spells none (D265).
        CTypeLike::Int {
            bits: bits @ (8 | 16 | 32 | 64),
            signedness: Signedness::Unknown,
        } => crate::unstated_word(bits),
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
            signedness: Signedness::Signed | Signedness::Unknown,
        } => "__int128_t".to_string(),
        CTypeLike::Int {
            bits,
            signedness: Signedness::Signed | Signedness::Unknown,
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
        CTypeLike::Struct(name) => format!("struct {name}"),
        CTypeLike::Union(name) => format!("union {name}"),
        CTypeLike::Enum(name) => format!("enum {name}"),
        CTypeLike::Typedef { name, .. } => name,
        CTypeLike::Function { .. } | CTypeLike::UnprototypedFunction(_) => "void (*)()".to_string(),
        CTypeLike::Unknown => "int64_t".to_string(),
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

/// A type as an inferred signature states it: materialized, an unstated sign its word (D265).
fn signature_type(ty: &CTypeLike, ptr_bits: u32) -> CTypeLike {
    materialize_signature_type_like(ty.clone(), ptr_bits)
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
                ty: signature_type(
                    &CTypeLike::Int {
                        bits: ptr_bits.max(8),
                        signedness: Signedness::Unknown,
                    },
                    ptr_bits,
                ),
            });
        }
        json_params.push(InferredSignatureParam {
            name: normalize_inferred_param_name(&param.name, slot, &mut used_param_names),
            ty: signature_type(&param.ty, ptr_bits),
        });
    }
    // An undecided return states nothing.
    let ret_type = ret_type.map(|ty| signature_type(ty, ptr_bits));
    InferredSignature {
        function_name: function_name.to_string(),
        ret_type,
        params: json_params,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            CTypeLike::Struct("Demo".to_string()),
            CTypeLike::Union("Demo".to_string()),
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
    fn pointee_of_a_store(op: fn(r2il::Varnode, r2il::Varnode) -> r2il::R2ILOp) -> CTypeLike {
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(op(
            r2il::Varnode::unique(0x40, 8),
            r2il::Varnode::constant(5, 8),
        ));
        block.push(r2il::R2ILOp::Store {
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::register(0, 8),
            val: r2il::Varnode::unique(0x40, 8),
            ordering: r2il::AccessOrdering::Plain,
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

    /// A store of a float's result is a float pointee; a float converted to an integer is not
    /// one (D353: r2il's `FloatOp` states which results are IEEE 754 bits).
    #[test]
    fn a_stored_float_result_types_its_pointee_and_an_integer_conversion_does_not() {
        let from_integer = pointee_of_a_store(|dst, src| r2il::R2ILOp::Int2Float { dst, src });
        assert_eq!(
            from_integer,
            CTypeLike::Pointer(Box::new(CTypeLike::Float(64)))
        );
        let to_integer = pointee_of_a_store(|dst, src| r2il::R2ILOp::Float2Int { dst, src });
        assert!(
            !matches!(&to_integer, CTypeLike::Pointer(inner) if matches!(**inner, CTypeLike::Float(_))),
            "{to_integer:?}"
        );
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
            dst: r2il::Varnode::unique(0x20, 1),
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::register(0, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(r2il::R2ILOp::Store {
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x10, 8),
            val: r2il::Varnode::unique(0x20, 1),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(r2il::R2ILOp::Load {
            dst: r2il::Varnode::unique(0x30, 1),
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x10, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(r2il::R2ILOp::IntZExt {
            dst: r2il::Varnode::unique(0x40, 4),
            src: r2il::Varnode::unique(0x30, 1),
        });
        // The widened byte is observed, so a scalar would take its sign (D265).
        block.push(r2il::R2ILOp::Store {
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::register(8, 8),
            val: r2il::Varnode::unique(0x40, 4),
            ordering: r2il::AccessOrdering::Plain,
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
            "r2sleigh_word_u8*"
        );
    }

    /// Divides the reload at 0x20 and branches on the quotient: only an integer is divided.
    fn read_quotient(block: &mut r2il::R2ILBlock, width: u32) {
        block.push(r2il::R2ILOp::IntDiv {
            dst: r2il::Varnode::unique(0x28, width),
            a: r2il::Varnode::unique(0x20, width),
            b: r2il::Varnode::constant(10, width),
        });
        block.push(r2il::R2ILOp::IntEqual {
            dst: r2il::Varnode::unique(0x30, 1),
            a: r2il::Varnode::unique(0x28, width),
            b: r2il::Varnode::constant(3, width),
        });
        block.push(r2il::R2ILOp::CBranch {
            target: r2il::Varnode::constant(0x2000, 8),
            cond: r2il::Varnode::unique(0x30, 1),
        });
    }

    #[test]
    fn prepared_signature_recovers_unsigned_scalar_through_certified_stack_reload() {
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(r2il::R2ILOp::IntSub {
            dst: r2il::Varnode::unique(0x10, 8),
            a: r2il::Varnode::register(16, 8),
            b: r2il::Varnode::constant(8, 8),
        });
        block.push(r2il::R2ILOp::Store {
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x10, 8),
            val: r2il::Varnode::register(0, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        block.push(r2il::R2ILOp::Load {
            dst: r2il::Varnode::unique(0x20, 8),
            space: r2il::SpaceId::Ram,
            addr: r2il::Varnode::unique(0x10, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        read_quotient(&mut block, 8);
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
            "uint64_t"
        );
    }

    /// `x0` is divided signed, and where it is zero reloaded with a word divided unsigned: the merge's
    /// class has no common type, and the parameter keeps the sign its own use states, as its exact row does (D862).
    #[test]
    fn a_parameter_keeps_its_own_sign_where_its_class_conflicts() {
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
        assert_eq!(solved.evidence.value_type(value), None);
        let inferred = infer_signature_from_prepared_ssa(&prepared, &solved);
        assert_eq!(render_signature_type(&inferred.params[0].ty, 64), "int64_t");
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
                ty: CTypeLike::Int {
                    bits: 64,
                    signedness: Signedness::Unknown,
                },
                arg_index: 0,
                size_bytes: 8,
            },
            SignatureParamCandidate {
                name: "arg6".to_string(),
                ty: CTypeLike::Int {
                    bits: 32,
                    signedness: Signedness::Signed,
                },
                arg_index: 6,
                size_bytes: 4,
            },
        ];

        let inferred = build_inferred_signature("stack_arg", 64, &params, Some(&CTypeLike::Void));

        assert_eq!(inferred.params.len(), 7);
        for (slot, param) in inferred.params.iter().enumerate() {
            assert_eq!(param.name, format!("arg{slot}"));
        }
        // A gap and a parameter no seed signs spell the unstated word (D265).
        assert_eq!(
            render_signature_type(&inferred.params[1].ty, 64),
            "r2sleigh_word_u64"
        );
        assert_eq!(render_signature_type(&inferred.params[6].ty, 64), "int32_t");
    }
}
