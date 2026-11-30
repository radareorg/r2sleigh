// aux-build:r2types.rs

extern crate r2types;

use r2types::callee::{CalleeIdentityContext, CalleeResolutionFacts};

fn main() {
    let ctx = CalleeIdentityContext;
    let resolution = CalleeResolutionFacts::from_direct_call_targets(&[(1, 0x401000)], &ctx);
    let _ = resolution.identity_for_callsite(1);
}
