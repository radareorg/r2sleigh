//! Which accesses certify an array, and what its elements are.

use super::*;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ScalarArrayAccessCertificates {
    pub(crate) array_index: Vec<ArrayIndexCertificate>,
    pub(crate) render_candidates: Vec<ScalarArrayRenderCandidate>,
}

pub(crate) fn scalar_element_stride(ty: &CTypeLike, ptr_bits: u32) -> Option<u64> {
    match ty {
        CTypeLike::Const(inner) => scalar_element_stride(inner, ptr_bits),
        CTypeLike::Bool | CTypeLike::Int { .. } | CTypeLike::Float(_) => {
            estimate_type_like_size_bytes(ty, ptr_bits).filter(|size| *size > 0)
        }
        CTypeLike::Typedef { name, ty, .. } => {
            match crate::convert::typedef_target(name, ty, ptr_bits) {
                Some(target @ (CTypeLike::Bool | CTypeLike::Int { .. } | CTypeLike::Float(_))) => {
                    estimate_type_like_size_bytes(&target, ptr_bits).filter(|size| *size > 0)
                }
                _ => None,
            }
        }
        CTypeLike::Void
        | CTypeLike::Unknown
        | CTypeLike::Array(_, _)
        | CTypeLike::Struct(_)
        | CTypeLike::Union(_)
        | CTypeLike::Enum(_)
        | CTypeLike::BitVector(_)
        | CTypeLike::Function { .. } => None,
        CTypeLike::Pointer(_) | CTypeLike::UnprototypedFunction(_) => {
            Some((ptr_bits / 8).max(1) as u64)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scalar's stride is its size, through a typedef or a qualifier; an aggregate has none here.
    #[test]
    fn a_typedef_strides_as_its_target() {
        let stride = |ty: &CTypeLike| scalar_element_stride(ty, 64);
        assert_eq!(stride(&CTypeLike::typedef("int16_t")), Some(2));
        assert_eq!(
            stride(&CTypeLike::named("mine_t", CTypeLike::uint(32))),
            Some(4)
        );
        assert_eq!(
            stride(&CTypeLike::Const(Box::new(CTypeLike::uint(64)))),
            Some(8)
        );
        let node = CTypeLike::named(
            "node",
            CTypeLike::Struct(r2source::AggregateName::tag("node")),
        );
        assert_eq!(stride(&node), None);
    }
}
