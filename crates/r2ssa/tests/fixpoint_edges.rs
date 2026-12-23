//! `fixpoint::forward_growing` over a CFG whose edges a block's own state adds (doc/adr-fixpoint.md,
//! "Growing edges").

use std::collections::BTreeSet;

use r2ssa::dense::{Csr, Node};
use r2ssa::fixpoint::{Entered, Join, forward_growing};

/// The facts reached: `SET` once `setjmp` returned directly, `LONGJMP` once a call after it ran.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reached(BTreeSet<u64>);

impl Join for Reached {
    fn join(&mut self, other: &Self) -> bool {
        let before = self.0.len();
        self.0.extend(other.0.iter().copied());
        self.0.len() != before
    }
}

const SET: u64 = 0;
const LONGJMP: u64 = 1;

/// `for(;;){ if(setjmp(b)) break; work(b); }` with the continuation laid out above `work`: 0 enters
/// at 3 (`setjmp`), 1 tests its result, 2 calls `work`, 4 is the break.
fn solve(grows: bool) -> r2ssa::fixpoint::Grown<Node, Reached> {
    let stated = Csr::from_pairs(
        5,
        [(0, 3), (3, 1), (1, 2), (2, 3)].map(|(f, t)| (Node(f), Node(t))),
    );
    let transfer = |block: Node, state: &Reached, added: &mut Vec<Node>| {
        let mut out = state.clone();
        match block.0 {
            3 => _ = (out.0.remove(&LONGJMP), out.0.insert(SET)),
            1 if grows && state.0.contains(&LONGJMP) => added.push(Node(4)),
            2 if state.0.contains(&SET) => {
                _ = grows.then(|| added.push(Node(1)));
                out.0.insert(LONGJMP);
            }
            _ => {}
        }
        out
    };
    let entry = Entered {
        block: Node(0),
        state: Reached(BTreeSet::new()),
    };
    forward_growing("returns-twice", &stated, entry, 4, transfer).expect("a monotone pass settles")
}

/// `work` is reached after `setjmp`, so it adds `2 → 1` (a `longjmp` lands at the continuation,
/// above it), whose second return opens the break `1 → 4`; the stated edges alone never reach 4.
#[test]
fn a_returns_twice_edge_added_mid_run_reaches_a_block_above_it() {
    let grown = solve(true);
    assert_eq!(grown.added[Node(2)], [Node(1)]);
    assert_eq!(grown.added[Node(1)], [Node(4)]);
    let both = Reached(BTreeSet::from([SET, LONGJMP]));
    assert_eq!(grown.entry.get(Node(1)), Some(&both));
    assert_eq!(grown.entry.get(Node(4)), Some(&both));

    let stated_only = solve(false);
    assert_eq!(stated_only.entry.get(Node(4)), None);
    assert!(stated_only.added.iter().all(|(_, row)| row.is_empty()));
}
