#!/usr/bin/env python3
"""D730's mutation target (ROADMAP D45): each mutant drops a return root the D694 fix added to recovery
(doc/adr-cold-closure.md, "D694 as built", "Return roots"), or a hand-on `settle` composes into a may-read
set; the tests that should kill it run, and the file is restored. A1's containment check
(`r2ssa::arity::uncontained`, asserted in debug builds) must catch each, whatever the rendering assertions
beside it say.

  mutants_d730.py [--check] [NAME...]    run (or only --check that every edit applies once) the named mutants, else all

Run from the repository root with the files below unmodified; the rules are mutants_d213.py's."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mutants_d75 import baseline, shell  # noqa: E402
from mutants_d213 import run  # noqa: E402

ARITY = "cargo test -p r2engine --test engine arity::a1_"

RECOVER = "crates/r2ssa/src/recover_interface.rs"
SETTLE = "crates/r2ssa/src/arity.rs"

MUTANTS = [
    # The direct returns beside a tail root nothing: the mutual recursion's accumulator is read only there.
    ("a-direct-return-beside-a-tail-roots-nothing",
     [(RECOVER, "        (Some((slot, returned)), false) if decided == [slot] => returned,\n"
                "        (_, false) => direct_returns(func, graph, &facts, &decided),",
       "        (_, false) => crate::liveout::FunctionLiveOut::default(),")],
     [ARITY]),
    # Only the first result lane is rooted at the returns: what feeds xmm0 beside rax goes unread (D734).
    ("an-unproven-results-lanes-root-nothing",
     [(RECOVER, "    let at_returns = (slots.results.iter()).flat_map(|lane| {",
       "    let at_returns = (slots.results.iter().take(1)).flat_map(|lane| {")],
     [ARITY]),
    # A value a call finds in a slot carries nothing to it: `f` hands `rsi` to `g` in `rsi` and `rdx`, both of
    # which `g` may read past its parameters, and `settle` drops `rsi` from `f`'s may-read set.
    ("a-found-value-carries-nothing-to-a-call",
     [(SETTLE, "            (found && carried(column.feeds.get(read.index())))\n"
               "                || (kept && !found)",
       "            (kept && !found)")],
     [ARITY]),
]


def main(args, sh=shell):
    check = "--check" in args
    names = [a for a in args if not a.startswith("--")]
    chosen = [m for m in MUTANTS if not names or m[0] in names]
    passed = {}
    if not check:
        if sh("git diff --quiet -- " + " ".join(sorted({p for _, e, _ in MUTANTS for p, _, _ in e})))[0]:
            return "a file a mutant edits has changes: commit or restore them first"
        passed, reason = baseline(sorted({c for _, _, tests in chosen for c in tests}), sh)
        if passed is None:
            return reason
    bad = 0
    for name, edits, tests in chosen:
        line, ok = run(name, edits, tests, check, passed, sh)
        print(("ok   " if ok else "WRONG"), line, flush=True)
        bad += not ok
    return 1 if bad else 0


if __name__ == "__main__":
    os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    sys.exit(main(sys.argv[1:]))
