use std::collections::BTreeMap;

struct CalleeIdentityContext;
struct CalleeFact;

struct CalleeTargetIdentityRequest<'a> {
    direct_target_context: Option<&'a CalleeIdentityContext>,
}

struct CalleeTargetResolutionRequest<'a> {
    identity: CalleeTargetIdentityRequest<'a>,
    callee_facts: &'a BTreeMap<u64, CalleeFact>,
}

struct LocalPolicy {
    callee_facts: BTreeMap<u64, CalleeFact>,
}

fn main() {
    let ctx = CalleeIdentityContext;
    let name = "ram:401000";
    let owned = String::from("const:4");
    let facts = BTreeMap::new();
    let _ = name.strip_prefix("ram:");
    let _ = owned.trim_start_matches("const:");
    let _ = name.strip_prefix("tmp:");
    let _ = CalleeTargetIdentityRequest {
        direct_target_context: Some(&ctx),
    };
    let request = CalleeTargetResolutionRequest {
        identity: CalleeTargetIdentityRequest {
            direct_target_context: None,
        },
        callee_facts: &facts,
    };
    let _ = request.callee_facts.contains_key(&0x401000);
    let _ = request.identity.direct_target_context.is_none();
    let local = LocalPolicy {
        callee_facts: BTreeMap::new(),
    };
    let _ = local.callee_facts.contains_key(&0x401000);
}
