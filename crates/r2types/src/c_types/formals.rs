//! Each formal's class and the function's own result, as C passes them (ROADMAP D779;
//! doc/adr-typed-spelling.md, "S2 as built").

use r2ssa::{MachineSignedness, MachineType};

use crate::{CTypeLike, ReturnTypeFact, SourceOwnedFunctionFacts};

/// One formal at the class C passes it in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormalClass {
    pub index: u32,
    pub home: r2ssa::FormalHome,
    pub class: MachineType,
}

/// The formals in ABI order, up to the first whose class is unknown (C17 6.7.6.3p10).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FormalClasses {
    pub listed: Vec<FormalClass>,
    /// The first formal no class is known for: the header lists those before it, a floor.
    pub unclassed: Option<u32>,
}

/// How the definition's header spells its result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultHeader<'a> {
    /// The decided type, or an unproven result's carrier of no C integer width.
    Declared(&'a CTypeLike),
    /// An unproven or refused carrier `bits` wide: the header spells [`crate::unproven_result`], a
    /// return converts to `declared`.
    Carrier { declared: &'a CTypeLike, bits: u32 },
    /// Nothing decided and no carrier known: a return converts to the machine word this wide, and
    /// the header spells it unproven (D884).
    Word(u32),
}

impl ResultHeader<'_> {
    /// The unproven result's carrier width, where the header spells one.
    pub const fn carrier(self) -> Option<u32> {
        match self {
            Self::Carrier { bits, .. } | Self::Word(bits) => Some(bits),
            Self::Declared(_) => None,
        }
    }
}

pub(crate) const fn integer(width_bits: u32) -> MachineType {
    MachineType::Integer {
        width_bits,
        signedness: MachineSignedness::Unsigned,
    }
}

/// The class C passes a value of declared type `ty` in, held at `width_bits`: a float of its own
/// width, or an integer for an integer, boolean, pointer or enum. `None` for anything else.
pub fn passed_class(ty: &CTypeLike, width_bits: u32) -> Option<MachineType> {
    match ty.unaliased() {
        // A float may travel as the low lane of a wider vector register.
        CTypeLike::Float(bits @ (32 | 64))
            if *bits <= width_bits && matches!(width_bits, 32 | 64 | 128) =>
        {
            Some(MachineType::Float { width_bits: *bits })
        }
        CTypeLike::Int { bits: 128, .. } if width_bits == 128 => Some(integer(128)),
        CTypeLike::Int { .. }
        | CTypeLike::Bool
        | CTypeLike::Pointer(_)
        | CTypeLike::Function { .. }
        | CTypeLike::UnprototypedFunction(_)
        | CTypeLike::Enum(_)
            if matches!(width_bits, 8 | 16 | 32 | 64) =>
        {
            Some(integer(width_bits))
        }
        _ => None,
    }
}

/// [`convention_class`] at the whole of `storage`, a result register's or an obligation's slot.
pub fn storage_class(
    artifact: &r2ssa::SsaArtifact,
    storage: r2source::CanonicalStorageId,
) -> Option<MachineType> {
    convention_class(artifact, storage, storage.size * 8)
}

/// [`storage_class`] of a result's place: a whole vector register is its 128 bits (ROADMAP D1007).
pub fn result_class(
    artifact: &r2ssa::SsaArtifact,
    place: r2source::CanonicalStorageId,
) -> Option<MachineType> {
    use r2source::convention::SlotClass;
    if place.size != 16 {
        return storage_class(artifact, place);
    }
    // The convention's own lane may be the register's low half (`XMM0_Qa`).
    let lane = r2source::CanonicalStorageId { size: 8, ..place };
    let class = artifact.machine_context().convention()?.class_of(lane)?;
    (class == SlotClass::Float).then_some(integer(128))
}

/// The class a call passes `value` in: its register's, or an outgoing stack slot's integer bits.
pub fn argument_class(
    artifact: &r2ssa::SsaArtifact,
    certificate: &r2ssa::CallsiteCertificate,
    value: r2ssa::ValueId,
) -> Option<MachineType> {
    let width = artifact.graph().var(value).size * 8;
    let location = (certificate.argument_certificates.iter())
        .find(|argument| argument.value == value)
        .map(|argument| &argument.location);
    match location? {
        r2ssa::CallArgumentLocation::Register { storage } => storage_class(artifact, *storage),
        r2ssa::CallArgumentLocation::Stack { .. }
        | r2ssa::CallArgumentLocation::Variable { .. } => {
            matches!(width, 8 | 16 | 32 | 64).then_some(integer(width))
        }
    }
}

/// The class a value `width_bits` wide has in `storage`, the convention's (`ConventionModel::class_of`);
/// `None` outside every slot.
pub(crate) fn convention_class(
    artifact: &r2ssa::SsaArtifact,
    storage: r2source::CanonicalStorageId,
    width_bits: u32,
) -> Option<MachineType> {
    use r2source::convention::SlotClass;
    match artifact.machine_context().convention()?.class_of(storage)? {
        SlotClass::Integer if matches!(width_bits, 8 | 16 | 32 | 64) => Some(integer(width_bits)),
        SlotClass::Float if matches!(width_bits, 32 | 64) => {
            Some(MachineType::Float { width_bits })
        }
        _ => None,
    }
}

/// One class from a declared type's and the carrier's, where either states it and they agree: the
/// register says which kind, the declaration the width within it.
pub fn agreed_class(
    declared: Option<MachineType>,
    carrier: Option<MachineType>,
) -> Option<MachineType> {
    let float = |ty: &MachineType| matches!(ty, MachineType::Float { .. });
    match (declared, carrier) {
        (Some(declared), Some(carrier)) => (float(&declared) == float(&carrier)
            && declared.width_bits() <= carrier.width_bits())
        .then_some(declared),
        (one, other) => one.or(other),
    }
}

/// Whether a value of the declared type is exactly what `class` holds: the same kind and width, so
/// converting between them changes no bit.
pub fn held_as(declared: &CTypeLike, class: &MachineType, ptr_bits: u32) -> bool {
    let (float, bits) = match declared {
        CTypeLike::Const(inner) => return held_as(inner, class, ptr_bits),
        CTypeLike::Typedef { ty, .. } => return held_as(ty, class, ptr_bits),
        CTypeLike::Pointer(_) | CTypeLike::Function { .. } | CTypeLike::UnprototypedFunction(_) => {
            (false, ptr_bits)
        }
        CTypeLike::Int { bits, .. } => (false, *bits),
        CTypeLike::Bool => (false, 8),
        CTypeLike::Float(bits) => (true, *bits),
        _ => return false,
    };
    matches!(class, MachineType::Float { .. }) == float && class.width_bits() == bits
}

impl SourceOwnedFunctionFacts {
    /// Each formal at its class: a register's the convention's, its declaration agreeing; a stack
    /// slot's its declaration's, else the machine word's. Listed while each is known. `O(P)`.
    pub fn formal_classes(&self) -> FormalClasses {
        let artifact = self.source();
        let classed = |parameter: &r2ssa::SourceFormalParameterFact| {
            let width_bits = parameter.bytes() * 8;
            let declared = (self.parameter_declaration(parameter.index as usize, width_bits))
                .map(|declared| passed_class(&declared, width_bits));
            let located = |(storage, _)| convention_class(artifact, storage, width_bits);
            let class = match (declared, parameter.register()) {
                (Some(None), _) => return None,
                (Some(Some(declared)), Some(register)) => {
                    agreed_class(Some(declared), located(register))?
                }
                (Some(Some(declared)), None) => declared,
                (None, Some(register)) => located(register)?,
                (None, None) => passed_class(&CTypeLike::machine_bits(width_bits), width_bits)?,
            };
            // A formal is declared at its value's own width: a lane of it is read by name.
            (class.width_bits() == width_bits).then_some(FormalClass {
                index: parameter.index,
                home: parameter.home,
                class,
            })
        };
        let mut formals = FormalClasses::default();
        for parameter in artifact.facts().boundaries.parameters.values() {
            match classed(parameter) {
                Some(formal) => formals.listed.push(formal),
                None => {
                    formals.unclassed = Some(parameter.index);
                    break;
                }
            }
        }
        formals
    }

    /// The class a call to itself reads the result in: the decided type's, else the unsigned word;
    /// `None` for `void` and for a refused result, which has no class (D833).
    pub fn result_class(&self, ptr_bits: u32) -> Option<MachineType> {
        match self.return_type() {
            Some(ReturnTypeFact::Refused { .. }) => None,
            fact => match fact.and_then(ReturnTypeFact::decided) {
                Some(CTypeLike::Void) => None,
                Some(ty) => ty.bits(ptr_bits).and_then(|bits| passed_class(ty, bits)),
                None => Some(integer(ptr_bits)),
            },
        }
    }

    /// The header's result type: an unproven or refused result's carrier typedef, claiming no C
    /// type (doc/adr-scratch-result.md, "Rendering of Unproven"; D833), else declared, else the word's.
    pub fn result_header(&self, ptr_bits: u32) -> ResultHeader<'_> {
        let fact = self.return_type();
        let declared = fact.and_then(ReturnTypeFact::declared);
        match declared {
            Some(declared @ CTypeLike::Int { bits, .. })
                if fact.is_some_and(|fact| fact.decided().is_none())
                    && matches!(bits, 8 | 16 | 32 | 64 | 128) =>
            {
                ResultHeader::Carrier {
                    declared,
                    bits: *bits,
                }
            }
            Some(declared) => ResultHeader::Declared(declared),
            None => ResultHeader::Word(ptr_bits),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INT32: MachineType = integer(32);
    const DOUBLE: MachineType = MachineType::Float { width_bits: 64 };

    #[test]
    fn a_declared_type_passes_in_its_kind_at_the_held_width() {
        assert_eq!(passed_class(&CTypeLike::Float(64), 128), Some(DOUBLE));
        assert_eq!(passed_class(&CTypeLike::Float(64), 32), None);
        assert_eq!(passed_class(&CTypeLike::Float(64), 96), None);
        assert_eq!(passed_class(&CTypeLike::Float(80), 128), None);
        assert_eq!(passed_class(&CTypeLike::int(32), 32), Some(INT32));
        assert_eq!(passed_class(&CTypeLike::Bool, 8), Some(integer(8)));
        let pointer = CTypeLike::Pointer(Box::new(CTypeLike::Void));
        assert_eq!(passed_class(&pointer, 64), Some(integer(64)));
        assert_eq!(passed_class(&CTypeLike::int(32), 128), None);
        let wide = CTypeLike::int(128);
        assert_eq!(passed_class(&wide, 128), Some(integer(128)));
        assert_eq!(passed_class(&wide, 64), Some(integer(64)));
        assert_eq!(passed_class(&CTypeLike::Void, 64), None);
    }

    fn register(offset: u64) -> r2source::CanonicalStorageId {
        r2source::CanonicalStorageId {
            space: r2source::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        }
    }

    #[test]
    fn a_convention_slot_states_its_kind_at_a_width_it_carries() {
        let mut arch = r2il::ArchSpec::new("x86-64");
        for (name, offset) in [("rdi", 0x10), ("xmm0", 0x20), ("rsp", 0x28), ("rip", 0x30)] {
            arch.add_register(r2il::RegisterDef::new(name, offset, 8));
        }
        let conventions = r2source::convention::testing::model(r2ssa::ConventionId::SysVAmd64)
            .arguments(r2source::convention::SlotClass::Integer, [register(0x10)])
            .arguments(r2source::convention::SlotClass::Float, [register(0x20)])
            .preserved([register(0x28), register(0x30)])
            .conventions();
        let mut block = r2il::R2ILBlock::new(0x1000, 4);
        block.push(r2il::R2ILOp::Return {
            target: r2il::Varnode::register(0x30, 8),
        });
        let inputs = r2ssa::DecompileInputs {
            arch: Some(&r2ssa::Arch::new(arch)),
            conventions: Some(conventions),
            ..Default::default()
        };
        let artifact = r2ssa::SsaArtifact::for_decompile_with(&[block], inputs).expect("prepared");
        let class = |offset, width_bits| convention_class(&artifact, register(offset), width_bits);
        assert_eq!(class(0x10, 64), Some(integer(64)));
        assert_eq!(class(0x10, 32), Some(INT32));
        assert_eq!(class(0x10, 128), None);
        assert_eq!(class(0x20, 64), Some(DOUBLE));
        assert_eq!(class(0x20, 32), Some(MachineType::Float { width_bits: 32 }));
        assert_eq!(class(0x20, 16), None);
        assert_eq!(class(0x28, 64), None);
        assert_eq!(storage_class(&artifact, register(0x10)), Some(integer(64)));
        assert_eq!(storage_class(&artifact, register(0x20)), Some(DOUBLE));
        // A whole vector register is its 128 bits; a general one has no such class (D1007).
        let whole = |offset| r2source::CanonicalStorageId {
            size: 16,
            ..register(offset)
        };
        assert_eq!(result_class(&artifact, whole(0x20)), Some(integer(128)));
        assert_eq!(result_class(&artifact, whole(0x10)), None);
        assert_eq!(result_class(&artifact, register(0x20)), Some(DOUBLE));
    }

    #[test]
    fn a_declaration_and_its_carrier_agree_on_kind_and_fit() {
        assert_eq!(agreed_class(Some(INT32), Some(integer(64))), Some(INT32));
        assert_eq!(agreed_class(Some(integer(64)), Some(INT32)), None);
        assert_eq!(agreed_class(Some(INT32), Some(INT32)), Some(INT32));
        assert_eq!(agreed_class(Some(DOUBLE), Some(integer(64))), None);
        assert_eq!(agreed_class(Some(INT32), None), Some(INT32));
        assert_eq!(agreed_class(None, Some(DOUBLE)), Some(DOUBLE));
        assert_eq!(agreed_class(None, None), None);
    }

    #[test]
    fn a_declared_type_is_held_by_its_kind_and_width() {
        let pointer = CTypeLike::Pointer(Box::new(CTypeLike::Void));
        assert!(held_as(&pointer, &integer(64), 64));
        assert!(!held_as(&pointer, &INT32, 64));
        assert!(held_as(&CTypeLike::Bool, &integer(8), 64));
        assert!(held_as(&CTypeLike::Float(64), &DOUBLE, 64));
        assert!(!held_as(&CTypeLike::Float(64), &integer(64), 64));
        assert!(!held_as(&CTypeLike::int(64), &DOUBLE, 64));
        let constant = CTypeLike::Const(Box::new(CTypeLike::int(32)));
        assert!(held_as(&constant, &INT32, 64));
        assert!(held_as(&crate::unproven_parameter(32), &INT32, 64));
        assert!(!held_as(&CTypeLike::Void, &INT32, 64));
    }
}
