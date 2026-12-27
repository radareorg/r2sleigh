//! Each parameter's type and what it rests on, one row per convention slot (ROADMAP D261, D265,
//! RULING 1.1; doc/adr-call-boundary.md, "S29 as built").

use r2source::Basis;
use r2ssa::body_boundary::SlotId;
use r2ssa::dense::IdVec;

use crate::{CTypeLike, Declaration, PrintedType};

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
        }
    }
}

/// A slot's printed type and what it rests on (D265, D266, D884).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotType {
    printed: PrintedType,
    basis: Basis,
}

impl SlotType {
    /// The type the function's own declaration states.
    pub const fn declared(ty: CTypeLike, by: Declaration) -> Self {
        Self {
            printed: PrintedType::declared(ty, by),
            basis: by.basis(),
        }
    }

    /// What the body reads the slot as. A basis that states a type states another variable's, so
    /// this row rests on the solve that carried it here.
    pub fn read(printed: PrintedType, basis: Basis) -> Self {
        let basis = match basis.states_type() {
            true => Basis::Solved,
            false => basis,
        };
        Self { printed, basis }
    }

    /// The basis the type rests on: an undeclared scalar's on its width.
    pub const fn basis(&self) -> Basis {
        self.basis
    }

    pub const fn printed(&self) -> &PrintedType {
        &self.printed
    }

    pub const fn is_declared(&self) -> bool {
        self.printed.declaration().is_some()
    }

    /// The one C spelling `pdd`, `pddj` and `afi` give the slot.
    pub const fn spelled(&self) -> &CTypeLike {
        self.printed.ty()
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

    /// Each refusal is named as it is spelled.
    #[test]
    fn a_refusal_is_named_as_it_is_spelled() {
        for refusal in [
            PointerRefusal::IntegerBound,
            PointerRefusal::NotPointerWide,
            PointerRefusal::PointeeWidths,
            PointerRefusal::HandedUnproven,
            PointerRefusal::ClassConflict,
        ] {
            assert_eq!(refusal.name(), format!("{refusal:?}"));
        }
    }

    /// A callee's declared slot is no declaration of the variable passed to it, so a row read from
    /// it rests on the solve (D884).
    #[test]
    fn a_read_row_never_rests_on_a_declaration() {
        let pointer = PrintedType::undeclared(&CTypeLike::ptr(CTypeLike::Void));
        let read = |basis| SlotType::read(pointer.clone(), basis);
        for basis in [Basis::Declared, Basis::DebugInfo] {
            assert_eq!(read(basis).basis(), Basis::Solved);
        }
        assert_eq!(read(Basis::Dereferenced).basis(), Basis::Dereferenced);
        assert!(!read(Basis::Declared).is_declared());
    }
}
