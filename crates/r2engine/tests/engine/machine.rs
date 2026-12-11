//! What the open program says about the machine a storage lives in.

use crate::common;

use common::{Literal, ONE, opened};
use r2engine::Refusal;
use r2engine::native::Unassembled;
use r2engine::program::OpenProgram;
use r2engine::query::{Listing, Stop};
use r2ssa::{CanonicalStorageId, CanonicalStorageSpace};

fn register(offset: u64, size: u32) -> CanonicalStorageId {
    CanonicalStorageId {
        space: CanonicalStorageSpace::Register,
        offset,
        size,
    }
}

#[test]
fn a_register_is_spelled_by_the_machine_it_lives_in() {
    let program = opened();
    program.loaded().expect("the machine loads");
    let rax = register(0, 8);
    let eax = register(0, 4);
    let slot = CanonicalStorageId {
        space: CanonicalStorageSpace::Ram,
        ..rax
    };
    assert_eq!(program.spell_storage(ONE, rax).as_deref(), Some("rax"));
    assert_eq!(program.spell_storage(ONE, eax).as_deref(), Some("eax"));
    assert_eq!(program.spell_storage(ONE, slot), None);
}

/// A machine no Sleigh specification decodes is the request's typed refusal (D777): `loaded` says
/// so, and a listing, which needs no convention, answers it.
#[test]
fn a_machine_nothing_decodes_is_the_request_s_refusal() {
    let mut program = OpenProgram::of(Literal::new().in_machine("s390x", 64));
    let unloaded = program.loaded().expect_err("no specification");
    assert!(
        matches!(unloaded, Refusal::Unloaded(Unassembled::NoSpecification(_))),
        "{unloaded:?}"
    );
    let asked = Listing {
        start: ONE,
        stop: Stop::After(1),
    };
    let listed = program
        .listing(asked)
        .map(|_| ())
        .expect_err("nothing decodes");
    assert_eq!(listed, unloaded);
}

/// A machine that decodes and states no convention at its width loads, and a walk, which needs
/// the convention, is refused with the convention's absence.
#[test]
fn a_machine_with_no_convention_refuses_a_walk() {
    let mut program = OpenProgram::of(Literal::new().in_machine("x86-64", 16));
    program.loaded().expect("the machine loads");
    let walked = program.walk(ONE).map(|_| ()).expect_err("no convention");
    let unstated = Unassembled::NoConvention {
        architecture: "x86-64".to_owned(),
        bits: 16,
        go: false,
    };
    assert_eq!(walked, Refusal::Unloaded(unstated));
}
