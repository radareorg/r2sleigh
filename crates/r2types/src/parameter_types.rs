//! Each parameter's type and what it rests on, one row per convention slot (ROADMAP D261, D265,
//! RULING 1.1; doc/adr-call-boundary.md, "S29 as built").

use r2source::Basis;
use r2ssa::body_boundary::SlotId;
use r2ssa::dense::IdVec;

use crate::class_evidence::{Carrier, Evidence};
use crate::{CTypeLike, Signedness};

/// Why a width-only slot handed to a declared pointer keeps its width (D262, D71 A2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointerRefusal {
    /// The value is also handed to a slot a declaration types an integer or a float.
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
    /// Its evidence class is a pointer to a stated pointee, which only the solve reached: no
    /// declaration and no certified access through the parameter states it.
    PointerUncertified,
    /// Its evidence class is a pointer, and its uses state pointees no one type is below.
    PointeeConflict,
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
            Self::PointerUncertified => "PointerUncertified",
            Self::PointeeConflict => "PointeeConflict",
        }
    }
}

/// What a formal whose carrier alone is stated is typed from (doc/adr-call-boundary.md,
/// "Class (B4)"): the one place a width-only row is decided.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ParameterEvidence<'a> {
    /// What the uses its value reaches state of it.
    pub(crate) uses: Evidence,
    /// The pointer declared callee slots type its entry value (D262).
    pub(crate) declared: Option<&'a (CTypeLike, Basis)>,
    /// The pointer a certified access through it reads.
    pub(crate) certified: Option<&'a CTypeLike>,
    /// The widths callees handed it whole access at (D610).
    pub(crate) handed: Option<r2ssa::AccessWidths>,
    pub(crate) float_register: bool,
    /// The width it is read at, and a data pointer's.
    pub(crate) bits: u32,
    pub(crate) ptr_bits: u32,
}

impl ParameterEvidence<'_> {
    /// The row of a formal read as `slot`: a declaration's type, the pointer a witness states, the
    /// integer its uses prove, else the carrier unproven for its cause.
    pub(crate) fn row(&self, slot: SlotType) -> ParameterType {
        if slot.basis().states_type() {
            return ParameterType::stated(slot);
        }
        let bits = self.bits;
        let pointer_wide = bits == self.ptr_bits;
        if let Some(pointer) = self.pointer().filter(|_| pointer_wide) {
            return ParameterType::stated(pointer);
        }
        let SlotType::Integer(integer) = slot else {
            return ParameterType::stated(slot);
        };
        let carrier = Carrier {
            bits,
            pointer_wide,
            float_register: self.float_register,
            open_widths: (self.handed).is_some_and(|widths| handed_pointee(widths).is_none()),
        };
        let Some(refused) = self.uses.refusal(carrier) else {
            return ParameterType::stated(slot);
        };
        r2il::refusal_evidence!("unproven-parameter", "{refused:?} at {bits} bits");
        let carrier = SlotType::Carrier(unproven_parameter(bits), integer.width);
        ParameterType::refused(carrier, refused)
    }

    /// The pointer type stated of the entry value itself. An access states it whatever else reads
    /// the value; a slot it is handed to does where no declaration types it a scalar.
    fn pointer(&self) -> Option<SlotType> {
        let scalar = self.uses.has(Evidence::DECLARED_SCALAR);
        let declared = (self.declared)
            .filter(|_| !scalar)
            // A declared `void *` says less than the pointee a certified access reads.
            .filter(|(ty, _)| self.certified.is_none() || !crate::evidence::is_untyped_pointer(ty))
            .map(|(ty, by)| SlotType::Pointer(ty.clone(), *by));
        let certified =
            (self.certified).map(|ty| SlotType::Pointer(ty.clone(), Basis::Dereferenced));
        let handed = (self.handed)
            .filter(|_| !scalar)
            .and_then(handed_pointee)
            .map(|ty| SlotType::Pointer(ty, Basis::Dereferenced));
        declared.or(certified).or(handed)
    }
}

/// The pointer to the one width every callee accesses at, its sign unstated (D610).
fn handed_pointee(widths: r2ssa::AccessWidths) -> Option<CTypeLike> {
    match widths.only()?.checked_mul(8)? {
        bits @ (8 | 16 | 32 | 64) => Some(CTypeLike::Pointer(Box::new(unstated_word(bits)))),
        _ => None,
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

/// The prelude typedef a parameter or a local of no proven type spells: its carrier's width, which
/// claims no C type, as D201's result carrier (D610, D779).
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

/// An unsigned integer no evidence types as the carrier over it; a 128-bit one, which has no
/// carrier, and any other type as it is (D779).
pub fn unproven_integer(ty: &CTypeLike) -> CTypeLike {
    match ty {
        CTypeLike::Int {
            bits: bits @ (8 | 16 | 32 | 64),
            signedness: Signedness::Unsigned,
        } => unproven_parameter(*bits),
        ty => ty.clone(),
    }
}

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
            PointerRefusal::PointerUncertified,
            PointerRefusal::PointeeConflict,
        ] {
            assert_eq!(refusal.name(), format!("{refusal:?}"));
        }
    }

    /// A row takes the pointer its entry value witnesses: a declared one, a certified pointee before
    /// a declared `void *`, one handed width; a declared scalar slot leaves only the certified one.
    #[test]
    fn a_pointer_row_is_the_first_witness_standing() {
        let to = |ty| CTypeLike::Pointer(Box::new(ty));
        let node = (to(CTypeLike::Struct("node".into())), Basis::Declared);
        let void = (to(CTypeLike::Void), Basis::Declared);
        let word = to(CTypeLike::uint(32));
        let row = |declared, certified, handed, uses, bits| {
            let evidence = ParameterEvidence {
                uses,
                declared,
                certified,
                handed,
                float_register: false,
                bits,
                ptr_bits: 64,
            };
            let carrier = SlotType::of(&CTypeLike::uint(bits), Basis::Solved, SignFact::Unstated);
            evidence.row(carrier).ty.spelled()
        };
        let pointer = Evidence::POINTER;
        let scalar = pointer.join(Evidence::DECLARED_SCALAR);
        let one = |bytes| Some(r2ssa::AccessWidths::of(bytes));
        assert_eq!(row(Some(&node), Some(&word), None, pointer, 64), node.0);
        assert_eq!(row(Some(&void), Some(&word), None, pointer, 64), word);
        assert_eq!(row(Some(&void), None, None, pointer, 64), void.0);
        assert_eq!(row(Some(&node), Some(&word), None, scalar, 64), word);
        let unproven = unproven_parameter(64);
        assert_eq!(row(Some(&node), None, None, scalar, 64), unproven);
        assert_eq!(row(None, None, one(4), scalar, 64), unproven);
        for bytes in [1, 2, 4, 8] {
            let pointee = to(unstated_word(bytes * 8));
            assert_eq!(row(None, None, one(bytes), pointer, 64), pointee);
        }
        let both = one(4).map(|widths| widths.join(r2ssa::AccessWidths::of(8)));
        assert_eq!(row(None, None, both, pointer, 64), unproven);
        let narrow = row(Some(&node), Some(&word), None, pointer, 32);
        assert_eq!(narrow, unproven_parameter(32));
    }
}
