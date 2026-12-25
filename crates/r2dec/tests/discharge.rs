//! What a kept statement discharges (D787): the producers its terms absorb are rendered there, so
//! the ledger closes with every obligation proven, and a store through an absorbed address is one.

#[path = "../../r2rewrite/tests/fixture/mod.rs"]
mod fixture;

use std::sync::Arc;

use fixture::{RAX, RDI, RIP, RSI, artifact_with_parameters, konst, reg, tmp};
use r2il::{R2ILOp, SpaceId};

/// The C and the ledger of a function built from `ops`, its parameters `rdi` and `rsi`.
fn rendered(ops: Vec<R2ILOp>) -> (String, r2dec::ledger::LedgerClosure) {
    let artifact = Arc::new(artifact_with_parameters(ops, &[RDI, RSI]));
    let request = r2types::TypeAnalysisRequest::new(artifact, Default::default())
        .expect("a coherent request");
    let facts = r2types::build_source_owned_type_analysis(request)
        .expect("type facts")
        .finalize_for_decompile()
        .expect("sealed facts");
    let input = r2dec::render::RenderInput::new(&facts, 64);
    let control = r2ssa::SsaExecutionControl::with_cancellation(Default::default());
    let (function, ledger) = r2dec::render::render(&input, &control)
        .expect("rendered")
        .into_parts();
    (function.text().to_owned(), ledger.close())
}

#[test]
fn an_absorbed_producer_is_rendered_by_its_reader() {
    let (text, closure) = rendered(vec![
        R2ILOp::IntAdd {
            dst: tmp(0x100, 8),
            a: reg(RDI, 8),
            b: konst(8, 8),
        },
        R2ILOp::IntMult {
            dst: tmp(0x108, 8),
            a: tmp(0x100, 8),
            b: reg(RSI, 8),
        },
        R2ILOp::IntXor {
            dst: reg(RAX, 8),
            a: tmp(0x108, 8),
            b: konst(5, 8),
        },
        R2ILOp::Return {
            target: reg(RIP, 8),
        },
    ]);
    assert!(closure.is_fully_proven(), "{closure:?}\n{text}");
}

#[test]
fn a_store_through_an_absorbed_address_is_rendered() {
    let (text, closure) = rendered(vec![
        R2ILOp::IntAdd {
            dst: tmp(0x100, 8),
            a: reg(RSI, 8),
            b: konst(16, 8),
        },
        R2ILOp::Store {
            ordering: r2il::AccessOrdering::Plain,
            space: SpaceId::Ram,
            addr: tmp(0x100, 8),
            val: reg(RDI, 8),
        },
        R2ILOp::Copy {
            dst: reg(RAX, 8),
            src: reg(RDI, 8),
        },
        R2ILOp::Return {
            target: reg(RIP, 8),
        },
    ]);
    assert!(closure.is_fully_proven(), "{closure:?}\n{text}");
}
