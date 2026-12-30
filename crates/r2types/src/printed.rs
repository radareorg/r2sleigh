//! The one constructor of a printed C type: a declaration's own type, or a type that claims none
//! (ROADMAP D884; doc/adr-declared-types.md).

use r2source::Basis;

use crate::{CTypeLike, PreludeTypedef, Signedness};

/// Proof that a declaration states a type. A callee slot's `Basis::Declared` makes none, since it
/// states the callee and not the variable passed to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Declaration(Basis);

impl Declaration {
    /// The function's own declaration, where one states its interface's types.
    pub(crate) fn of_interface(interface: &r2ssa::SourceFunctionInterface) -> Option<Self> {
        (interface.types_are_declared()).then(|| Self(interface.types().basis))
    }

    /// This declaration, where the node `type_id` holds all it states (D890).
    pub(crate) fn of_node(self, graph: &r2ssa::SourceTypeGraph, type_id: u32) -> Option<Self> {
        (crate::convert::declared_type_loss(graph, type_id).is_none()).then_some(self)
    }

    /// The declaration a stated aggregate's layout is: a recovered graph holds no aggregate.
    pub(crate) const fn of_layout(_: &r2ssa::SourceAggregateLayout) -> Self {
        Self(Basis::DebugInfo)
    }

    pub const fn basis(self) -> Basis {
        self.0
    }

    #[cfg(test)]
    pub(crate) const fn of_test(basis: Basis) -> Self {
        Self(basis)
    }
}

/// A type as r2s prints it: private fields, so a sign or a pointee needs [`Self::declared`].
///
#[doc = "```compile_fail,E0423\nlet _ = r2types::PrintedType(r2types::CTypeLike::int(32), None);\n```"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrintedType(CTypeLike, Option<Declaration>);

impl PrintedType {
    /// The type `by` states, as it states it.
    pub const fn declared(ty: CTypeLike, by: Declaration) -> Self {
        Self(ty, Some(by))
    }

    /// The type a declaration's node converts to: `by` is `None` where the node holds the
    /// declaration incompletely ([`Declaration::of_node`]), and `ty` is its width alone.
    pub(crate) const fn converted(ty: CTypeLike, by: Option<Declaration>) -> Self {
        Self(ty, by)
    }

    /// What `ty`, read from the body, may print: its width or its being a pointer, never a sign,
    /// an integer class or a pointee. A float is its machine class. O(type).
    pub fn undeclared(ty: &CTypeLike) -> Self {
        Self(unclaimed(ty), None)
    }

    /// A pointer to a record this function's own accesses lay out.
    pub(crate) fn own_record(record: &crate::records::InferredRecord) -> Self {
        Self::record_pointer(&record.tag)
    }

    fn record_pointer(tag: &str) -> Self {
        let tag = CTypeLike::Struct(r2source::AggregateName::Tag(tag.to_owned()));
        Self(CTypeLike::Pointer(Box::new(tag)), None)
    }

    /// `ty` of a parameter whose own accesses lay out the record `tag`, where they lay out one.
    pub(crate) fn of_body(ty: &CTypeLike, tag: Option<&str>) -> Self {
        (tag.map(Self::record_pointer))
            .filter(|own| own.ty() == ty)
            .unwrap_or_else(|| Self::undeclared(ty))
    }

    /// The type as C spells it.
    pub const fn ty(&self) -> &CTypeLike {
        &self.0
    }

    pub fn into_ty(self) -> CTypeLike {
        self.0
    }

    /// The declaration that states it, where one does.
    pub const fn declaration(&self) -> Option<Declaration> {
        self.1
    }
}

/// `ty` with every claim no declaration made dropped.
fn unclaimed(ty: &CTypeLike) -> CTypeLike {
    match ty {
        CTypeLike::Typedef {
            prelude: Some(_), ..
        }
        | CTypeLike::Void
        | CTypeLike::Unknown
        | CTypeLike::Float(_)
        | CTypeLike::BitVector(_) => ty.clone(),
        CTypeLike::Typedef { ty, .. } | CTypeLike::Const(ty) => unclaimed(ty),
        CTypeLike::Bool => unproven_parameter(8),
        CTypeLike::Int { bits, .. } if CTypeLike::is_integer_width(*bits) => {
            unproven_parameter(*bits)
        }
        CTypeLike::Int { bits, .. } => CTypeLike::BitVector(*bits),
        CTypeLike::Pointer(_) | CTypeLike::Function { .. } | CTypeLike::UnprototypedFunction(_) => {
            unproven_pointer()
        }
        CTypeLike::Array(element, length) => {
            CTypeLike::Array(Box::new(unclaimed(element)), *length)
        }
        // By value, a tag no declaration states has no layout.
        CTypeLike::Struct(_) | CTypeLike::Union(_) | CTypeLike::Enum(_) => CTypeLike::Unknown,
    }
}

/// What `ty` prints as where its declaration is not held whole: no more than [`unclaimed`], and a
/// float, whose name would claim the declaration, as its bits.
pub(crate) fn width_alone(ty: &CTypeLike) -> CTypeLike {
    match ty.unaliased() {
        CTypeLike::Float(bits) => unclaimed(&CTypeLike::uint(*bits)),
        CTypeLike::Array(element, length) => {
            CTypeLike::Array(Box::new(width_alone(element)), *length)
        }
        _ => unclaimed(ty),
    }
}

/// The prelude typedef a scalar no declaration types spells: `r2sleigh_unproven_uN` over
/// `uintN_t`, which keeps wraparound defined and claims no C type (D610, D779, D884).
pub fn unproven_parameter(bits: u32) -> CTypeLike {
    carrier(PreludeTypedef::UnprovenParameter, "unproven", bits)
}

/// A pointer whose pointee no declaration states: `r2sleigh_unproven_u8*` (D883, D884).
pub fn unproven_pointer() -> CTypeLike {
    CTypeLike::Pointer(Box::new(unproven_parameter(8)))
}

/// An unproven result's header type: the prelude typedef over its carrier, which claims no C type
/// (doc/adr-scratch-result.md, "Rendering of Unproven").
pub fn unproven_result(bits: u32) -> CTypeLike {
    carrier(PreludeTypedef::ResultCarrier, "result", bits)
}

fn carrier(prelude: PreludeTypedef, kind: &str, bits: u32) -> CTypeLike {
    CTypeLike::Typedef {
        prelude: Some(prelude),
        name: format!("r2sleigh_{kind}_u{bits}"),
        ty: Box::new(CTypeLike::Int {
            bits,
            signedness: Signedness::Unsigned,
        }),
    }
}

/// `ty`, an unproven carrier as the integer it is over: a merge of evidence reads a weak scalar.
pub fn word_free(ty: &CTypeLike) -> &CTypeLike {
    match ty {
        CTypeLike::Typedef { ty: inner, .. } if is_width_only(ty) => inner,
        ty => ty,
    }
}

/// Whether `ty` is the typedef that states a width and no C type.
pub fn is_width_only(ty: &CTypeLike) -> bool {
    matches!(ty.prelude(), Some(PreludeTypedef::UnprovenParameter))
}

/// Whether `ty` prints, behind any pointer, array or qualifier, the typedef no declaration types.
pub fn holds_unproven(ty: &CTypeLike) -> bool {
    match ty {
        CTypeLike::Pointer(inner) | CTypeLike::Array(inner, _) | CTypeLike::Const(inner) => {
            holds_unproven(inner)
        }
        ty => is_width_only(ty),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every type a body can suggest prints without a sign, an integer class or a pointee; the
    /// same type prints as stated where a declaration states it (D884).
    #[test]
    fn only_a_declaration_reaches_a_sign_or_a_pointee() {
        let char_pointer = CTypeLike::ptr(CTypeLike::Const(Box::new(CTypeLike::i8())));
        let size_t = CTypeLike::named("size_t", CTypeLike::uint(64));
        let suggested = [
            (CTypeLike::int(32), unproven_parameter(32)),
            (CTypeLike::uint(128), unproven_parameter(128)),
            (size_t, unproven_parameter(64)),
            (CTypeLike::Bool, unproven_parameter(8)),
            (CTypeLike::uint(24), CTypeLike::BitVector(24)),
            (char_pointer, unproven_pointer()),
            (CTypeLike::ptr(CTypeLike::Void), unproven_pointer()),
            (
                CTypeLike::ptr(CTypeLike::Struct(r2source::AggregateName::tag("s"))),
                unproven_pointer(),
            ),
            (CTypeLike::ptr(CTypeLike::Float(64)), unproven_pointer()),
            (CTypeLike::Enum("e".into()), CTypeLike::Unknown),
            (CTypeLike::Float(64), CTypeLike::Float(64)),
            (unproven_result(32), unproven_result(32)),
        ];
        for (ty, printed) in suggested {
            let read = PrintedType::undeclared(&ty);
            assert_eq!(read.ty(), &printed, "{ty:?}");
            assert_eq!(read.declaration(), None);
            let by = Declaration(Basis::DebugInfo);
            let declared = PrintedType::declared(ty.clone(), by);
            assert_eq!((declared.ty(), declared.declaration()), (&ty, Some(by)));
        }
    }

    /// A record's tag prints for the parameter whose own accesses lay it out, and for no other (D884).
    #[test]
    fn a_tag_prints_only_for_its_own_base_pointer() {
        let to = |tag: &str| CTypeLike::ptr(CTypeLike::Struct(r2source::AggregateName::tag(tag)));
        let of_body = |ty: &CTypeLike, tag| PrintedType::of_body(ty, tag).into_ty();
        assert_eq!(of_body(&to("a"), Some("a")), to("a"));
        assert_eq!(of_body(&to("b"), Some("a")), unproven_pointer());
        assert_eq!(of_body(&to("a"), None), unproven_pointer());
        assert_eq!(
            of_body(&CTypeLike::i32(), Some("a")),
            unproven_parameter(32)
        );
    }

    /// A subject is unproven through any pointer, array or qualifier, and never by a declared type.
    #[test]
    fn an_unproven_pointee_or_element_leaves_its_subject_unproven() {
        let array = CTypeLike::Array(Box::new(unproven_parameter(32)), Some(4));
        let constant = CTypeLike::Const(Box::new(unproven_parameter(8)));
        for unproven in [unproven_pointer(), array, CTypeLike::ptr(constant)] {
            assert!(holds_unproven(&unproven), "{unproven:?}");
        }
        let tag = CTypeLike::ptr(CTypeLike::Struct(r2source::AggregateName::tag("a")));
        for stated in [tag, unproven_result(64), CTypeLike::uint(64)] {
            assert!(!holds_unproven(&stated), "{stated:?}");
        }
    }

    /// Only the unproven carrier states a width and no type; a named integer states one (D265).
    #[test]
    fn a_width_only_typedef_reads_as_its_integer() {
        assert!(is_width_only(&unproven_parameter(64)));
        assert_eq!(word_free(&unproven_parameter(64)), &CTypeLike::uint(64));
        let size_t = CTypeLike::named("size_t", CTypeLike::uint(64));
        for stated in [unproven_result(64), size_t, CTypeLike::uint(64)] {
            assert!(!is_width_only(&stated));
            assert_eq!(word_free(&stated), &stated);
        }
    }
}
