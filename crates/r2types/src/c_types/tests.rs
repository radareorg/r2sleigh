//! A class's own C type.

use r2ssa::{MachineSignedness, MachineType};

use super::*;

fn integer(width_bits: u32) -> MachineType {
    MachineType::Integer {
        width_bits,
        signedness: MachineSignedness::Unsigned,
    }
}

fn float(width_bits: u32) -> MachineType {
    MachineType::Float { width_bits }
}

#[test]
fn a_class_is_spelled_at_its_own_type() {
    assert_eq!(class_type(&float(32)), Some(CTypeLike::Float(32)));
    assert_eq!(class_type(&float(64)), Some(CTypeLike::Float(64)));
    assert_eq!(class_type(&float(80)), None, "an x87 float has no C type");
    assert_eq!(class_type(&integer(8)), Some(CTypeLike::u8()));
    assert_eq!(class_type(&integer(128)), Some(CTypeLike::uint(128)));
    assert_eq!(class_type(&integer(256)), Some(CTypeLike::BitVector(256)));
    assert_eq!(class_type(&integer(512)), Some(CTypeLike::BitVector(512)));
    assert_eq!(class_type(&integer(24)), None);
    assert_eq!(
        class_type(&MachineType::Bool { storage_bits: 8 }),
        Some(CTypeLike::u8())
    );
}
