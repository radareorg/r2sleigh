struct CalleeIdentityContext;
struct CalleeResolutionFacts;

impl CalleeResolutionFacts {
    fn from_direct_call_targets(_targets: &[(u64, u64)], _ctx: &CalleeIdentityContext) -> Self {
        Self
    }

    fn identity_for_callsite(&self, _callsite: u64) -> Option<u64> {
        None
    }
}

fn main() {
    let ctx = CalleeIdentityContext;
    let resolution = CalleeResolutionFacts::from_direct_call_targets(&[(1, 0x401000)], &ctx);
    let _ = resolution.identity_for_callsite(1);
}
