#![crate_name = "r2dec"]
#![allow(dead_code, lint_names_nothing, scan_in_loop, entity_keyed_map)]
// A partial mirror of r2dec. The module that owns the observation node's canonical form builds it.

mod ast {
    pub enum CStmt {
        Observed { ids: Vec<u32>, stmt: Box<CStmt> },
        Empty,
    }

    impl CStmt {
        pub fn observe_all(ids: Vec<u32>, stmt: CStmt) -> Self {
            if ids.is_empty() {
                return stmt;
            }
            Self::Observed {
                ids,
                stmt: Box::new(stmt),
            }
        }
    }
}

fn main() {
    let _ = ast::CStmt::observe_all(vec![1], ast::CStmt::Empty);
}
