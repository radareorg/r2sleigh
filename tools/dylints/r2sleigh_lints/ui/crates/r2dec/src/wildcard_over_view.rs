// aux-build:r2ssa.rs
#![allow(dead_code, lint_names_nothing, scan_in_loop, entity_keyed_map, unproven_negative)]

extern crate r2ssa;

use r2ssa::machine::MachineExprKind;

// A view built from operations is graded as they are (views extension).
fn effectful(kind: &MachineExprKind) -> bool {
    match kind {
        MachineExprKind::Source | MachineExprKind::Constant => false,
        MachineExprKind::MemoryRead { .. } | MachineExprKind::Call => true,
        _ => false,
    }
}

fn listed(kind: &MachineExprKind) -> bool {
    match kind {
        MachineExprKind::Source | MachineExprKind::Constant | MachineExprKind::Arithmetic { .. } => {
            false
        }
        MachineExprKind::MemoryRead { .. } | MachineExprKind::Call => true,
    }
}

fn main() {}
