#![crate_name = "r2ssa"]
#![allow(dead_code, lint_names_nothing, scan_in_loop, entity_keyed_map, unproven_negative)]
// A partial mirror of r2ssa: a build, its source and their facts, at r2ssa's own paths.

mod function {
    pub struct SSAFunction {
        pub entry: u64,
    }
}

mod machine_context {
    pub struct SourceMachineContext;
}

mod semantic {
    pub mod build_facts {
        #[derive(Clone, Copy)]
        pub struct BuildFacts<'a> {
            pub function: &'a ::function::SSAFunction,
            pub context: &'a ::machine_context::SourceMachineContext,
        }
    }
}

use function::SSAFunction;
use machine_context::SourceMachineContext;
use semantic::build_facts::BuildFacts;

struct CFG;

impl SSAFunction {
    fn cfg(&self) -> &CFG {
        &CFG
    }

    fn call_passes(&self) -> bool {
        false
    }
}

impl SourceMachineContext {
    fn raw_call_site_at(&self, _instruction: u64) -> Option<u64> {
        None
    }

    fn call_reads(&self, _instruction: u64) -> Option<u64> {
        None
    }

    fn function_interface(&self) -> Option<u64> {
        None
    }

    fn stack_pointer_carrier(&self) -> Option<u64> {
        None
    }
}

impl<'a> BuildFacts<'a> {
    fn entry(&self) -> u64 {
        self.function.entry
    }

    fn cfg(&self) -> &'a CFG {
        self.function.cfg()
    }

    fn raw_call_site_at(&self, instruction: u64) -> Option<u64> {
        self.context.raw_call_site_at(instruction)
    }

    fn call_passes(&self) -> bool {
        self.function.call_passes()
    }

    fn call_reads(&self, instruction: u64) -> Option<u64> {
        self.context.call_reads(instruction)
    }

    fn interface(&self) -> Option<u64> {
        Some(self.context).and_then(SourceMachineContext::function_interface)
    }

    fn stack_pointer(&self) -> Option<u64> {
        Some(self.context).and_then(SourceMachineContext::stack_pointer_carrier)
    }

    fn function(&self) -> &'a SSAFunction {
        self.function
    }
}

fn main() {
    let function = SSAFunction { entry: 0 };
    let build = BuildFacts {
        function: &function,
        context: &SourceMachineContext,
    };
    let _ = (build.entry(), build.cfg(), build.raw_call_site_at(0));
    let _ = (build.call_passes(), build.call_reads(0), build.function().entry);
}
