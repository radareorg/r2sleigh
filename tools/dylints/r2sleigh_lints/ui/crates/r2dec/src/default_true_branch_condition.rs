#![crate_name = "r2dec"]
#![allow(lint_names_nothing, scan_in_loop, entity_keyed_map)]
// A partial mirror of r2dec: its expression type, at r2dec's own path.

mod ast {
    pub enum CExpr {
        IntLit(i64),
        Var(String),
    }
}

use ast::CExpr;

struct Block;

struct FoldCtx;

impl FoldCtx {
    fn condition(&self, _: &Block) -> Option<CExpr> {
        None
    }
}

fn bad_unwrap_or_default_true(ctx: &FoldCtx, block: &Block) -> CExpr {
    ctx.condition(block).unwrap_or(CExpr::IntLit(1))
}

fn bad_unwrap_or_else_default_true(ctx: &FoldCtx, block: &Block) -> CExpr {
    ctx.condition(block).unwrap_or_else(|| CExpr::IntLit(1))
}

fn bad_any_missing_expression(value: Option<CExpr>) -> CExpr {
    value.unwrap_or(CExpr::IntLit(1))
}

fn allowed_exact_true_condition() -> CExpr {
    CExpr::IntLit(1)
}

fn allowed_other_default(value: Option<CExpr>) -> CExpr {
    value.unwrap_or(CExpr::IntLit(0))
}

fn allowed_unresolved_condition(ctx: &FoldCtx, block: &Block) -> CExpr {
    ctx.condition(block)
        .unwrap_or_else(|| CExpr::Var("unresolved".to_string()))
}

// A variant of the same name on another enum is not r2dec's literal.
enum Other {
    IntLit(i64),
}

fn allowed_other_enum(value: Option<Other>) -> Other {
    value.unwrap_or(Other::IntLit(1))
}

fn main() {}
