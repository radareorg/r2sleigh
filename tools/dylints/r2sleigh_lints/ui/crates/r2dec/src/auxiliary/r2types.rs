// Every item the lints name in r2types, at r2types' own paths.

pub mod function_facts {
    #[derive(Clone, Copy, PartialEq)]
    pub enum DecompileRouteKind {
        Standard,
        FallbackComment,
    }

    #[derive(Clone, PartialEq)]
    pub struct DecompileRouteFacts {
        pub kind: DecompileRouteKind,
    }

    pub struct FunctionFacts {
        pub route: Option<DecompileRouteFacts>,
    }

    impl FunctionFacts {
        pub fn decompile_route(&self) -> Option<&DecompileRouteFacts> {
            self.route.as_ref()
        }
    }

    pub mod prepared {
        pub struct InterprocSummaryView;

        impl InterprocSummaryView {
            pub fn helper_view_for_name(&self, _name: &str) -> Option<()> {
                None
            }
        }
    }
}

pub mod callee {
    use std::collections::BTreeMap;

    pub struct CalleeIdentityContext;
    pub struct CalleeFact;
    pub struct CalleeIdentity;

    impl CalleeIdentity {
        pub fn from_direct_target(_addr: u64, _ctx: &CalleeIdentityContext) -> Self {
            CalleeIdentity
        }

        pub fn is_import_policy_authorized(&self) -> bool {
            false
        }

        pub fn is_imported(&self) -> bool {
            false
        }
    }

    pub struct CalleeResolutionFacts;

    impl CalleeResolutionFacts {
        pub fn from_direct_call_targets(_targets: &[(u64, u64)], _ctx: &CalleeIdentityContext) -> Self {
            CalleeResolutionFacts
        }

        pub fn identity_for_callsite(&self, _callsite: u64) -> Option<CalleeIdentity> {
            None
        }
    }

    pub struct CalleeTargetIdentityRequest<'a> {
        pub direct_target_context: Option<&'a CalleeIdentityContext>,
    }

    pub struct CalleeTargetResolutionRequest<'a> {
        pub identity: CalleeTargetIdentityRequest<'a>,
        pub callee_facts: &'a BTreeMap<u64, CalleeFact>,
    }
}
