//! A class's own C type, the fallback of the C-type fact (ROADMAP D779;
//! doc/adr-typed-spelling.md, "The C-type fact").

use r2ssa::MachineType;

use crate::CTypeLike;

/// The class's own C type: `float` or `double`, the carrier past every C integer, else the
/// unsigned integer of the width; `None` where C has none.
pub fn class_type(class: &MachineType) -> Option<CTypeLike> {
    let bits = class.width_bits();
    match class {
        MachineType::Float { .. } => {
            r2ssa::float_width_is_supported(bits).then_some(CTypeLike::Float(bits))
        }
        _ if r2ssa::carrier_width_is_supported(bits) => Some(CTypeLike::BitVector(bits)),
        _ => CTypeLike::is_integer_width(bits).then_some(CTypeLike::uint(bits)),
    }
}

#[cfg(test)]
mod tests;
