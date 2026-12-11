#!/usr/bin/env python3
"""cargo-mutants over a pull request's changed lines (ROADMAP D769): a leftover the tests do not pin is caught
at the PR, not by an audit.

The diff is `git diff BASE...HEAD` over `crates/*/src`; `cargo mutants --in-diff` makes only the mutants on
its changed lines, and each runs its own package's tests. A missed mutant fails (exit 2): pin it with a test,
or mark code no test can tell apart `#[cfg_attr(test, mutants::skip)]` with the reason beside it. A timeout
counts as caught, so `--timeout` stays above a whole package's suite (CI builds and runs every suite in 20
minutes). More than `--budget` mutants fails before any build (exit 5): split the change, since mutating only
some of it would pass what was never run. No baseline run: CI's `quality` job runs the suite on the unmutated tree.

  mutants_diff.py --base SHA [--jobs N] [--shard K/N] [--budget M] [--timeout S] [--test-tool T] [--list]

Cost: per mutant, a rebuild of its package and its package's tests until the first failure
(doc/rewrite_quality_gates.md has the measured numbers).
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCES = ":(glob)crates/*/src/**/*.rs"
BUDGET = 80
TIMEOUT = 900
# cargo-mutants' exit codes: 0 every mutant caught or unviable, 2 one missed, 3 one timed out.
PASSING = {0, 3}


def diff(base: str, root: pathlib.Path = ROOT) -> str:
    """The changed source lines since the merge base with `base`."""
    out = subprocess.run(["git", "diff", "--no-ext-diff", "--no-color", f"{base}...HEAD", "--", SOURCES],
                         cwd=root, capture_output=True, text=True, check=True)
    return out.stdout


def shard(text: str) -> str:
    """`K/N` as cargo-mutants reads it: shards count from 0, so K < N."""
    k, _, n = text.partition("/")
    if not (k.isdigit() and n.isdigit() and int(k) < int(n)):
        raise argparse.ArgumentTypeError(f"shard {text!r} is not K/N with 0 <= K < N")
    return text


def mutants_command(patch: pathlib.Path, args: argparse.Namespace, listing: bool) -> list[str]:
    command = ["cargo", "mutants", "--workspace", "--all-features", "--in-diff", str(patch)]
    if listing:
        return command + ["--list", "--json"]
    command += ["--jobs", str(args.jobs), "--output", str(args.output), "--baseline", "skip",
                "--timeout", str(args.timeout), "--test-tool", args.test_tool]
    if args.shard:
        command += ["--shard", args.shard]
    return command


def main(argv: list[str] | None = None, root: pathlib.Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True, help="the pull request's base commit")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--shard", type=shard, help="K/N: run the K-th of N slices, K from 0")
    parser.add_argument("--budget", type=int, default=BUDGET)
    parser.add_argument("--timeout", type=int, default=TIMEOUT, help="seconds per mutant's tests")
    parser.add_argument("--test-tool", default="cargo", choices=["cargo", "nextest"])
    parser.add_argument("--output", type=pathlib.Path,
                        default=pathlib.Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "mutants-diff")
    parser.add_argument("--list", action="store_true", help="list the mutants and stop")
    args = parser.parse_args(argv)
    text = diff(args.base, root)
    if not text.strip():
        print("mutants: no source line changed")
        return 0
    args.output.mkdir(parents=True, exist_ok=True)
    patch = args.output / "changed.diff"
    patch.write_text(text)
    listed = subprocess.run(mutants_command(patch, args, listing=True), cwd=root, capture_output=True, text=True)
    if listed.returncode != 0:
        print(listed.stderr, file=sys.stderr)
        return listed.returncode
    count = len(json.loads(listed.stdout or "[]"))
    summary = f"mutants on the changed lines: {count} (budget {args.budget})"
    print(summary)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as out:
            out.write(summary + "\n")
    if args.list or count == 0:
        return 0
    if count > args.budget:
        print(f"error: {count} mutants exceed the budget of {args.budget}; split the change", file=sys.stderr)
        return 5
    run = subprocess.run(mutants_command(patch, args, listing=False), cwd=root)
    return 0 if run.returncode in PASSING else run.returncode


if __name__ == "__main__":
    sys.exit(main())
