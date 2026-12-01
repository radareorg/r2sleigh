// aux-build:r2types.rs

extern crate r2types;

use r2types::callee::{CalleeIdentity, CalleeIdentityContext, CalleeResolutionFacts};
use r2types::function_facts::prepared::InterprocSummaryView;

// A builder of the same name on r2dec's own type is not r2types' builder.
struct Local;

impl Local {
    fn from_direct_target() -> Self {
        Local
    }
}

fn main() {
    let facts = CalleeResolutionFacts;
    let ctx = CalleeIdentityContext;
    let identity = CalleeIdentity::from_direct_target(0x401000, &ctx);
    let _ = identity.is_import_policy_authorized();
    let _ = InterprocSummaryView.helper_view_for_name("sym.imp.printf");
    let _ = facts.identity_for_callsite(1).map(|identity| identity.is_imported());
    let _ = Local::from_direct_target();
}
