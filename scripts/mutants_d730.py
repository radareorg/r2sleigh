#!/usr/bin/env python3
"""D730's mutation target (ROADMAP D45): each mutant drops a return root the D694 fix added to recovery
(doc/adr-cold-closure.md, "D694 as built", "Return roots"), or a hand-on `settle` composes into a may-read
set, or widens or empties a root of the witness's own; the tests that should kill it run, and the file is restored. A1's containment check
(`r2ssa::arity::uncontained`, asserted in debug builds) must catch each, whatever the rendering assertions
beside it say, but a mutant of the return-root rule both halves share (OR22), which only its own tests see.

  mutants_d730.py [--check] [NAME...]    run (or only --check that every edit applies once) the named mutants, else all

Run from the repository root with the files below unmodified; the rules are mutants_d213.py's."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mutants_d75 import baseline, shell  # noqa: E402
from mutants_d213 import run  # noqa: E402

ARITY = "cargo test -p r2engine --test engine arity::a1_"
# The one return-root rule both halves share, which `contain` cannot see: its table test and the engine's.
HANDED_BACK = ["cargo test -p r2ssa --lib arity::tests::handed_back_roots",
               "cargo test -p r2engine --test engine arity::a_register_kept_by_push"]
OWN_ENTRY = "            match home == Home::Mixed || register(storage) != home {"
RESTORED = "                true => SlotUse::Unknown(SourceFloorCause::HandedBack),"

RECOVER = "crates/r2ssa/src/recover_interface.rs"
SETTLE = "crates/r2ssa/src/arity.rs"

MUTANTS = [
    # The direct returns beside a tail its callee may write root nothing (D734's every-lane roots): the mutual
    # recursion's `ret`s hand back rax computed from rsi beside each `jmp`, so A1 finds rsi missing from both rows.
    ("a-direct-return-beside-a-tail-roots-nothing",
     [(RECOVER, "        let at = direct_returned_values(func, graph, &facts, lane.storage);\n",
       "        let at = match owned_tail_blocks(func, graph, &facts, &[lane.storage]).is_empty() {\n"
       "            true => direct_returned_values(func, graph, &facts, lane.storage),\n"
       "            false => crate::dense::IdSet::default(),\n"
       "        };\n")],
     [ARITY]),
    # Only the first result lane is rooted at the returns: what feeds xmm0 beside rax goes unread (D734).
    ("an-unproven-results-lanes-root-nothing",
     [(RECOVER, "    let at_returns = (slots.results.iter()).flat_map(|lane| {",
       "    let at_returns = (slots.results.iter().take(1)).flat_map(|lane| {")],
     [ARITY]),
    # A value a call finds in a slot carries nothing to it: `f` hands `rsi` to `g` in `rsi` and `rdx`, both of
    # which `g` may read past its parameters, and `settle` drops `rsi` from `f`'s may-read set.
    ("a-found-value-carries-nothing-to-a-call",
     [(SETTLE, "        (found && carried(column.feeds.get(read.index())))\n"
               "            || (kept && !found)",
       "        (kept && !found)")],
     [ARITY]),
    # A call that may read any slot reads only untouched and kept entries: `f`'s `mov rsi, rdi; jmp g` to a
    # floor listing nothing drops `rdi` (ld-2.31.so `print_missing_version`).
    ("an-unbounded-call-reads-no-carried-entry",
     [(SETTLE, "                || stored\n"
               "                || (0..skeleton.uses.len())\n"
               "                    .filter(|read| passed(*read))\n"
               "                    .any(|read| in_register(SlotId::from_index(read)));",
       "                || stored;")],
     [ARITY]),
    # A call that may read any slot reads no stored argument-area slot: armeb `0x11094`'s `str r2, [sp, 4]; mov
    # r2, r3; bl` to a floor listing nothing drops `r2`, which only the check's argument-area dual sees.
    ("an-unbounded-call-reads-no-stored-entry",
     [(SETTLE, "                || stored\n", "")],
     [ARITY]),
    # The witness roots no byte of a stated import's register: ceilf's float drops the entry xmm0 and xmm1 its
    # sum reads, an under-read containment cannot see; the witness's own pin from below must.
    ("a-stated-call-reads-none-of-its-register",
     [(RECOVER, "            .map(|listed| crate::arity::listed_bytes(*storage, listed, homes))",
       "            .map(|_| crate::bytes::ByteMask::NONE)")],
     [ARITY]),
    # The witness roots a stated import's whole register: `ceilf(float)` handed a 16-byte xmm0 reads the
    # entry's upper bytes, which no execution reads (ts3server `0x5d1450`); A1 fails on a sound row.
    ("a-stated-call-reads-its-whole-register",
     [(RECOVER, "            .map(|listed| crate::arity::listed_bytes(*storage, listed, homes))",
       "            .map(|_| crate::bytes::ByteMask::whole(storage.size))")],
     [ARITY]),
    # An entry handed back in any register is no read: `rdx` returned in `rax` is dropped (OR22).
    ("an-entry-handed-back-anywhere-is-no-read",
     [(SETTLE, OWN_ENTRY, OWN_ENTRY.replace("register(storage) != home", "false"))],
     HANDED_BACK),
    # The lane's own entry handed back is a read: `push rdx; pop rdx` takes rdx again (OR22).
    ("an-identity-hand-back-is-a-read",
     [(SETTLE, OWN_ENTRY, OWN_ENTRY.replace("home == Home::Mixed || register(storage) != home", "true"))],
     HANDED_BACK),
    # A restore no kept set states leaves no floor: `call keep` then `rdx + 1` claims no read (D758).
    ("a-restore-floors-nothing",
     [(RECOVER, RESTORED, RESTORED.replace("SlotUse::Unknown(SourceFloorCause::HandedBack)", "used"))],
     HANDED_BACK[1:]),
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
