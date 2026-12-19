//! The classes C passes a value in, and whether a declaration holds one (ROADMAP D779;
//! doc/adr-typed-spelling.md, "S2 as built").

use r2ssa::MachineType;

use crate::CTypeLike;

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

#[cfg(test)]
mod tests {
    use super::*;

    const fn integer(width_bits: u32) -> MachineType {
        MachineType::Integer {
            width_bits,
            signedness: r2ssa::MachineSignedness::Unsigned,
        }
    }

    const INT32: MachineType = integer(32);
    const DOUBLE: MachineType = MachineType::Float { width_bits: 64 };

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
        assert!(held_as(&crate::unstated_word(32), &INT32, 64));
        assert!(!held_as(&CTypeLike::Void, &INT32, 64));
    }
}
