//! Each parameter's type and what it rests on, one row per convention slot (ROADMAP D261, D265,
//! RULING 1.1; doc/adr-call-boundary.md, "S29 as built").

use r2source::Basis;
use r2ssa::body_boundary::SlotId;
use r2ssa::dense::IdVec;

use crate::{CTypeLike, Signedness};

/// Why a width-only slot handed to a declared pointer keeps its width (D262, D71 A2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointerRefusal {
    /// The value is also handed to a slot a declaration types as no pointer.
    IntegerBound,
    /// The carrier is not as wide as a pointer.
    NotPointerWide,
    /// Callees handed it whole access through it at more than one width, or at one no integer
    /// spells: a pointer whose pointee no access states (D610).
    PointeeWidths,
    /// Its evidence class met only callee slots or results that prove no type (D862).
    HandedUnproven,
    /// Its evidence class holds two types no one type is below (D862).
    ClassConflict,
    /// Nothing the row reads states its class: the lattice's top, never a default integer.
    NoClassEvidence,
    /// Its evidence class is a pointer, and nothing states what it points at.
    PointeeUnstated,
}

impl PointerRefusal {
    /// The cause as the proof line names it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::IntegerBound => "IntegerBound",
            Self::NotPointerWide => "NotPointerWide",
            Self::PointeeWidths => "PointeeWidths",
            Self::HandedUnproven => "HandedUnproven",
            Self::ClassConflict => "ClassConflict",
            Self::NoClassEvidence => "NoClassEvidence",
            Self::PointeeUnstated => "PointeeUnstated",
        }
    }
}

/// What a width-only row's evidence proves of its value's class: nothing (top), an integer, a
/// pointer, a float, or two classes no one value has (bottom). An integer's sign is `SignFact`'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParameterClass {
    Top,
    Integer,
    Pointer,
    Float,
    Bottom,
}

impl ParameterClass {
    /// The class both `self` and `other` state: top is the identity, bottom absorbs, two
    /// different classes meet at bottom. O(1), loop-free.
    pub const fn meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::Top, class) | (class, Self::Top) => class,
            (Self::Integer, Self::Integer) => Self::Integer,
            (Self::Pointer, Self::Pointer) => Self::Pointer,
            (Self::Float, Self::Float) => Self::Float,
            _ => Self::Bottom,
        }
    }

    /// The class a solved type states: a doubted carrier, a record or no type states none.
    pub fn of_type(ty: &CTypeLike) -> Self {
        if doubted_width(ty).is_some() || is_unstated_word(ty) {
            return Self::Top;
        }
        match ty.unaliased() {
            CTypeLike::Pointer(_) => Self::Pointer,
            CTypeLike::Float(_) => Self::Float,
            CTypeLike::Int { .. } | CTypeLike::Bool | CTypeLike::Enum(_) => Self::Integer,
            _ => Self::Top,
        }
    }

    /// `row` where its class proves the integer it reads, else its carrier unproven with the
    /// cause named: a width-only integer row is never a default class (B4). `top` names why
    /// nothing proved one; any row but a width-only integer stands. O(1).
    pub fn settle(self, row: ParameterType, top: PointerRefusal) -> ParameterType {
        let SlotType::Integer(integer) = &row.ty else {
            return row;
        };
        let cause = match self {
            Self::Integer => return row,
            Self::Top => top,
            Self::Pointer => PointerRefusal::PointeeUnstated,
            // A float in an integer slot is two classes no one value holds.
            Self::Float | Self::Bottom => PointerRefusal::ClassConflict,
        };
        let refused = row.refused.unwrap_or(cause);
        r2il::refusal_evidence!("unproven-parameter", "{refused:?} at {} bits", integer.bits);
        let carrier = unproven_parameter(u32::from(integer.bits));
        ParameterType::refused(SlotType::Carrier(carrier, integer.width), refused)
    }
}

/// What the body states of an integer's sign: every sign-seeding use of the lane agrees, none
/// seeds, or two disagree. Only the first two kinds spell a C sign (D265, RULING 2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignFact {
    Signed(Basis),
    Unsigned(Basis),
    Unstated,
    Conflict,
}

impl SignFact {
    /// The sign the lane's seeds state, given which kinds seed it; a body reading is `Decoded`.
    pub fn of(signed: bool, unsigned: bool) -> Self {
        match (signed, unsigned) {
            (true, true) => Self::Conflict,
            (true, false) => Self::Signed(Basis::Decoded),
            (false, true) => Self::Unsigned(Basis::Decoded),
            (false, false) => Self::Unstated,
        }
    }

    /// The C sign stated, where one is.
    pub const fn signedness(self) -> Option<Signedness> {
        match self {
            Self::Signed(_) => Some(Signedness::Signed),
            Self::Unsigned(_) => Some(Signedness::Unsigned),
            Self::Unstated | Self::Conflict => None,
        }
    }
}

/// An integer read at `bits`, its width resting on `width` and its sign on `sign`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntegerDecl {
    pub bits: u8,
    pub width: Basis,
    pub sign: SignFact,
}

impl IntegerDecl {
    /// The type C spells: `intN_t` or `uintN_t` where the sign is stated, else the unstated word;
    /// an integer of no standard width (a 128-bit pair) keeps its unsigned spelling.
    pub fn spelled(self) -> CTypeLike {
        let bits = u32::from(self.bits);
        match self.sign.signedness() {
            Some(signedness) => CTypeLike::Int { bits, signedness },
            None if matches!(bits, 8 | 16 | 32 | 64) => unstated_word(bits),
            None => CTypeLike::Int {
                bits,
                signedness: Signedness::Unsigned,
            },
        }
    }
}

/// A slot's type: stated by a declaration, or read from the body (D265, D266).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotType {
    /// Debug information or a library's prototype states it.
    Declared(CTypeLike, Basis),
    Integer(IntegerDecl),
    Float {
        bits: u8,
        basis: Basis,
    },
    Pointer(CTypeLike, Basis),
    /// A width-only type no other row states (a bit vector): the storage it is read as.
    Carrier(CTypeLike, Basis),
}

impl SlotType {
    /// The row a type at `basis` gives: the declaration's own where the basis states a type, else
    /// what the body reads it as, an integer's sign from `sign`.
    pub fn of(ty: &CTypeLike, basis: Basis, sign: SignFact) -> Self {
        if basis.states_type() {
            return Self::Declared(ty.clone(), basis);
        }
        match ty.unaliased() {
            CTypeLike::Pointer(_) => Self::Pointer(ty.clone(), basis),
            CTypeLike::Float(bits) => Self::Float {
                bits: u8::try_from(*bits).unwrap_or(u8::MAX),
                basis,
            },
            CTypeLike::Int { bits, .. } if u8::try_from(*bits).is_ok() => {
                Self::Integer(IntegerDecl {
                    bits: u8::try_from(*bits).unwrap_or(u8::MAX),
                    width: basis,
                    sign,
                })
            }
            _ => Self::Carrier(ty.clone(), basis),
        }
    }

    /// The basis the type rests on: an integer's on its width.
    pub const fn basis(&self) -> Basis {
        match self {
            Self::Declared(_, basis)
            | Self::Pointer(_, basis)
            | Self::Carrier(_, basis)
            | Self::Float { basis, .. } => *basis,
            Self::Integer(integer) => integer.width,
        }
    }

    /// The one C spelling `pdd`, `pddj` and `afi` give the slot.
    pub fn spelled(&self) -> CTypeLike {
        match self {
            Self::Declared(ty, _) | Self::Pointer(ty, _) | Self::Carrier(ty, _) => ty.clone(),
            Self::Integer(integer) => integer.spelled(),
            Self::Float { bits, .. } => CTypeLike::Float(u32::from(*bits)),
        }
    }
}

/// A formal at its slot's class: a float register's width-only integer is the float of its width
/// (psABI 3.2.3 SSE class, AAPCS64 6.8.2 C.1), resting on the convention; any other stands.
pub(crate) fn at_slot_class(
    ty: CTypeLike,
    confidence: r2source::confidence::Confidence,
    class: Option<r2source::convention::SlotClass>,
) -> (CTypeLike, r2source::confidence::Confidence) {
    let float = matches!(class, Some(r2source::convention::SlotClass::Float));
    match ty.unaliased() {
        CTypeLike::Int {
            bits: bits @ (32 | 64),
            ..
        } if float && !confidence.basis.states_type() => (
            CTypeLike::Float(*bits),
            r2source::confidence::Confidence::of(Basis::Convention),
        ),
        _ => (ty, confidence),
    }
}

/// The prelude typedef an integer of no stated sign spells: `r2sleigh_word_uN` over `uintN_t`,
/// which keeps wraparound defined and claims no C sign (D265, as D165's hole typedef).
pub fn unstated_word(bits: u32) -> CTypeLike {
    CTypeLike::Typedef {
        prelude: Some(crate::PreludeTypedef::UnstatedWord),
        name: format!("{UNSTATED_WORD}{bits}"),
        ty: Box::new(CTypeLike::Int {
            bits,
            signedness: Signedness::Unsigned,
        }),
    }
}

/// The unstated word typedef's prefix.
const UNSTATED_WORD: &str = "r2sleigh_word_u";

/// The prelude typedef a parameter of no proven type spells: its carrier's width, which claims no
/// C type, as D201's result carrier (D610).
pub fn unproven_parameter(bits: u32) -> CTypeLike {
    CTypeLike::Typedef {
        prelude: Some(crate::PreludeTypedef::UnprovenParameter),
        name: format!("{UNPROVEN_PARAMETER}{bits}"),
        ty: Box::new(CTypeLike::Int {
            bits,
            signedness: Signedness::Unsigned,
        }),
    }
}

/// The unproven parameter typedef's prefix.
const UNPROVEN_PARAMETER: &str = "r2sleigh_unproven_u";

/// An unproven result's header type: the prelude typedef over its carrier, which claims no C type
/// (doc/adr-scratch-result.md, "Rendering of Unproven").
pub fn unproven_result(bits: u32) -> CTypeLike {
    CTypeLike::Typedef {
        prelude: Some(crate::PreludeTypedef::ResultCarrier),
        name: format!("{UNPROVEN_RESULT}{bits}"),
        ty: Box::new(CTypeLike::uint(bits)),
    }
}

/// The unproven result typedef's prefix.
const UNPROVEN_RESULT: &str = "r2sleigh_result_u";

/// An unsigned integer class as the unstated word over it; any other type as it is (D265).
pub fn unstated_class(ty: &CTypeLike) -> CTypeLike {
    match ty {
        CTypeLike::Int {
            bits: bits @ (8 | 16 | 32 | 64),
            signedness: Signedness::Unsigned,
        } => unstated_word(*bits),
        ty => ty.clone(),
    }
}

/// `ty`, the unstated word as the integer it is: a merge of evidence reads it as a weak scalar.
pub fn word_free(ty: &CTypeLike) -> &CTypeLike {
    match ty {
        CTypeLike::Typedef { ty: inner, .. } if is_unstated_word(ty) => inner,
        ty => ty,
    }
}

/// Whether `ty` is the unstated word typedef.
pub fn is_unstated_word(ty: &CTypeLike) -> bool {
    matches!(ty.prelude(), Some(crate::PreludeTypedef::UnstatedWord))
}

/// Whether `ty` is a typedef that states a width and no C type: the unstated word or an unproven
/// parameter's carrier, each read as its integer.
pub fn is_width_only(ty: &CTypeLike) -> bool {
    matches!(
        ty.prelude(),
        Some(crate::PreludeTypedef::UnstatedWord | crate::PreludeTypedef::UnprovenParameter)
    )
}

/// The width a typedef doubts: an unproven parameter's or result's carrier, which claims no type
/// and so bounds none, a top of its width (D862).
pub(crate) fn doubted_width(ty: &CTypeLike) -> Option<u32> {
    match ty {
        CTypeLike::Typedef { ty: inner, .. }
            if matches!(
                ty.prelude(),
                Some(
                    crate::PreludeTypedef::UnprovenParameter | crate::PreludeTypedef::ResultCarrier
                )
            ) =>
        {
            match inner.as_ref() {
                CTypeLike::Int { bits, .. } => Some(*bits),
                _ => None,
            }
        }
        _ => None,
    }
}

/// One slot's row: its type, and why a declared pointer did not reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParameterType {
    pub ty: SlotType,
    pub refused: Option<PointerRefusal>,
}

impl ParameterType {
    pub const fn stated(ty: SlotType) -> Self {
        Self { ty, refused: None }
    }

    pub const fn refused(ty: SlotType, why: PointerRefusal) -> Self {
        Self {
            ty,
            refused: Some(why),
        }
    }
}

/// The rows by slot, and the slot each formal is at. O(1) per lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParameterTypes {
    rows: IdVec<SlotId, Option<ParameterType>>,
    formals: Vec<SlotId>,
}

impl Default for ParameterTypes {
    fn default() -> Self {
        Self {
            rows: IdVec::filled(0, None),
            formals: Vec::new(),
        }
    }
}

impl ParameterTypes {
    /// The table over `formals`, each formal's slot in order, with no row stated yet.
    pub fn over(formals: Vec<SlotId>) -> Self {
        let len = formals
            .iter()
            .map(|slot| slot.0 as usize + 1)
            .max()
            .unwrap_or(0);
        Self {
            rows: IdVec::filled(len, None),
            formals,
        }
    }

    /// The table over an interface's parameters, at the slot each states. O(parameters).
    pub fn of_interface(interface: &r2source::SourceFunctionInterface) -> Self {
        let formals = (interface.parameters().iter())
            .map(|spec| SlotId(spec.slot().id))
            .collect();
        Self::over(formals)
    }

    /// State formal `formal`'s row; a formal the table is not over states nothing. O(1).
    pub fn set(&mut self, formal: usize, row: ParameterType) {
        if let Some(slot) = self.formals.get(formal) {
            self.rows[*slot] = Some(row);
        }
    }

    /// Formal `formal`'s row, where one is stated.
    pub fn row(&self, formal: usize) -> Option<&ParameterType> {
        self.rows.get(*self.formals.get(formal)?)?.as_ref()
    }

    /// The basis formal `formal`'s type rests on, where a row states it.
    pub fn basis(&self, formal: usize) -> Option<Basis> {
        self.row(formal).map(|row| row.ty.basis())
    }

    pub fn is_empty(&self) -> bool {
        self.formals.is_empty()
    }

    /// How many formals the table is over.
    pub fn formals(&self) -> usize {
        self.formals.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only an unproven parameter or result doubts a width; the unstated word and a named integer
    /// state one (D862, D265); each refusal is named as it is spelled.
    #[test]
    fn only_an_unproven_carrier_doubts_its_width() {
        assert_eq!(doubted_width(&unproven_parameter(64)), Some(64));
        assert_eq!(doubted_width(&unproven_result(32)), Some(32));
        let size_t = CTypeLike::Typedef {
            name: "size_t".into(),
            ty: Box::new(CTypeLike::uint(64)),
            prelude: None,
        };
        for stated in [unstated_word(64), size_t, CTypeLike::uint(64)] {
            assert_eq!(doubted_width(&stated), None, "{stated:?}");
        }
        for refusal in [
            PointerRefusal::IntegerBound,
            PointerRefusal::NotPointerWide,
            PointerRefusal::PointeeWidths,
            PointerRefusal::HandedUnproven,
            PointerRefusal::ClassConflict,
            PointerRefusal::NoClassEvidence,
            PointerRefusal::PointeeUnstated,
        ] {
            assert_eq!(refusal.name(), format!("{refusal:?}"));
        }
    }

    const CLASSES: [ParameterClass; 5] = [
        ParameterClass::Top,
        ParameterClass::Integer,
        ParameterClass::Pointer,
        ParameterClass::Float,
        ParameterClass::Bottom,
    ];

    /// The meet is a semilattice over every class (exhaustive): commutative, associative,
    /// idempotent, top its identity and bottom absorbing.
    #[test]
    fn the_class_meet_is_a_bounded_semilattice() {
        use ParameterClass::{Bottom, Top};
        for a in CLASSES {
            assert_eq!(a.meet(a), a);
            assert_eq!(a.meet(Top), a);
            assert_eq!(a.meet(Bottom), Bottom);
            for b in CLASSES {
                assert_eq!(a.meet(b), b.meet(a));
                assert!(a == b || a == Top || b == Top || a.meet(b) == Bottom);
                for c in CLASSES {
                    assert_eq!(a.meet(b).meet(c), a.meet(b.meet(c)));
                }
            }
        }
    }

    /// Only a proven integer keeps a width-only integer row; every other class spells the carrier
    /// unproven with a cause, top's the one it is given (B4).
    #[test]
    fn a_width_only_integer_row_is_never_a_default_class() {
        let row = || {
            ParameterType::stated(SlotType::Integer(IntegerDecl {
                bits: 64,
                width: Basis::Decoded,
                sign: SignFact::Unstated,
            }))
        };
        for class in CLASSES {
            let settled = class.settle(row(), PointerRefusal::NoClassEvidence);
            if class == ParameterClass::Integer {
                assert_eq!(settled, row());
                continue;
            }
            assert_eq!(settled.ty.spelled(), unproven_parameter(64), "{class:?}");
            let cause = match class {
                ParameterClass::Top => PointerRefusal::NoClassEvidence,
                ParameterClass::Pointer => PointerRefusal::PointeeUnstated,
                _ => PointerRefusal::ClassConflict,
            };
            assert_eq!(settled.refused, Some(cause), "{class:?}");
        }
        let pointer = ParameterType::stated(SlotType::Pointer(
            CTypeLike::Pointer(Box::new(CTypeLike::uint(8))),
            Basis::Dereferenced,
        ));
        let top = ParameterClass::Top.settle(pointer.clone(), PointerRefusal::NoClassEvidence);
        assert_eq!(top, pointer);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::ParameterClass;

    fn pick(tag: u8) -> ParameterClass {
        match tag % 5 {
            0 => ParameterClass::Top,
            1 => ParameterClass::Integer,
            2 => ParameterClass::Pointer,
            3 => ParameterClass::Float,
            _ => ParameterClass::Bottom,
        }
    }

    /// The row lattice's meet laws over every class: a join of evidence never depends on its order.
    #[kani::proof]
    fn class_meet_is_a_bounded_semilattice() {
        let (a, b, c) = (pick(kani::any()), pick(kani::any()), pick(kani::any()));
        assert!(a.meet(b) == b.meet(a));
        assert!(a.meet(b).meet(c) == a.meet(b.meet(c)));
        assert!(a.meet(a) == a);
        assert!(a.meet(ParameterClass::Top) == a);
        assert!(a.meet(ParameterClass::Bottom) == ParameterClass::Bottom);
    }
}
