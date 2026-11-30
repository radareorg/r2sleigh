#![crate_name = "r2dec"]
#![allow(dead_code, lint_names_nothing, scan_in_loop, entity_keyed_map)]
// A partial mirror of r2dec: its tree, at r2dec's own path. An observation node built by hand
// skips the fusion that keeps one occurrence's ids on one node.

mod ast {
    pub enum CExpr {
        Observed { ids: Vec<u32>, expr: Box<CExpr> },
        IntLit(i64),
    }

    pub enum CStmt {
        Observed { ids: Vec<u32>, stmt: Box<CStmt> },
        Expr(CExpr),
    }
}

use ast::{CExpr, CStmt};

impl CStmt {
    fn rewrite(self) -> Self {
        match self {
            Self::Observed { ids, stmt } => Self::Observed { ids, stmt },
            other => other,
        }
    }
}

fn mark(ids: Vec<u32>, expr: CExpr) -> CStmt {
    CStmt::Expr(CExpr::Observed {
        ids,
        expr: Box::new(expr),
    })
}

fn main() {
    let stmt = mark(vec![1], CExpr::IntLit(0)).rewrite();
    // Reading one is not building one.
    if let CStmt::Observed { ids, .. } = &stmt {
        let _ = ids.len();
    }
}
