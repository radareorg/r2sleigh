enum CExpr {
    IntLit(i64),
    Var(String),
}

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

fn main() {}
