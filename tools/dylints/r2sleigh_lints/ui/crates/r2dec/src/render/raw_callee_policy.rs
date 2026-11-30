struct CalleeIdentityContext;
struct CalleeIdentity;
struct InterprocSummaryView;
struct CalleeResolutionFacts;

impl CalleeResolutionFacts {
    fn identity_for_callsite(&self) -> Option<CalleeIdentity> {
        Some(CalleeIdentity)
    }
}

impl CalleeIdentity {
    fn from_direct_target(_addr: u64, _ctx: &CalleeIdentityContext) -> Self {
        Self
    }

    fn is_import_policy_authorized(&self) -> bool {
        false
    }

    fn is_imported(&self) -> bool {
        false
    }
}

impl InterprocSummaryView {
    fn helper_view_for_name(&self, _name: &str) -> Option<()> {
        None
    }
}

struct Local;

impl Local {
    fn from_direct_target() -> Self {
        Self
    }
}

fn main() {
    let facts = CalleeResolutionFacts;
    let ctx = CalleeIdentityContext;
    let identity = CalleeIdentity::from_direct_target(0x401000, &ctx);
    let _ = identity.is_import_policy_authorized();
    let _ = InterprocSummaryView.helper_view_for_name("sym.imp.printf");
    let _ = facts.identity_for_callsite().map(|identity| identity.is_imported());
    let _ = Local::from_direct_target();
}
