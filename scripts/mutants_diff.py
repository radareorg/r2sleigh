#!/usr/bin/env python3
"""cargo-mutants over a pull request's changed lines (ROADMAP D769): a leftover the tests do not pin is caught
at the PR, not by an audit.

The diff is `git diff BASE...HEAD` over `crates/*/src`; `cargo mutants --in-diff` makes only the mutants on
its changed lines, and each runs its own package's tests. A missed mutant fails (exit 2): pin it with a test,
or mark code no test can tell apart `#[cfg_attr(test, mutants::skip)]` with the reason beside it. A timeout
counts as caught, sound while `--timeout` is twice a rebuild plus the slowest package's whole suite. Every
mutant runs: the size of a change costs shards, never a refusal. `--plan` prints the CI matrix,
`ceil(count / PER_SHARD)` shards, and refuses (exit 6) past GitHub's matrix limit rather than sample. No
baseline run: CI's `quality` job runs the suite on the unmutated tree.

  mutants_diff.py --base SHA [--jobs N] [--shard K/N] [--timeout S] [--test-tool T] [--list | --plan]

Cost: per mutant, a rebuild of its package and its package's tests until the first failure; PER_SHARD's
derivation and the measured numbers are in doc/rewrite_quality_gates.md.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCES = ":(glob)crates/*/src/**/*.rs"
# Over twice CI's rebuild plus r2s's whole suite (436 s); measured in doc/rewrite_quality_gates.md.
TIMEOUT = 900
# Mutants one runner finishes inside the job's 120 minutes; derived in doc/rewrite_quality_gates.md.
PER_SHARD = 30
# GitHub's limit on the jobs one matrix makes.
MAX_SHARDS = 256
# Exit status of a plan whose shards exceed MAX_SHARDS.
PAST_MATRIX_LIMIT = 6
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


class PastMatrixLimit(Exception):
    """More shards than one GitHub matrix holds: the gate refuses rather than run part of the mutants."""


def plan(count: int, per_shard: int = PER_SHARD, cap: int = MAX_SHARDS) -> list[str]:
    """The `K/N` shards that run `count` mutants, at most `per_shard` each: `N = ceil(count / per_shard)`.

    cargo-mutants' slice sharding gives shard K the K-th run of `ceil(count / N) <= per_shard` listed mutants,
    so the shards partition the listing. O(N).
    """
    n = math.ceil(count / per_shard)
    if n > cap:
        raise PastMatrixLimit(f"{count} mutants need {n} shards of {per_shard}, past the matrix limit of {cap} jobs")
    return [f"{k}/{n}" for k in range(n)]


def mutants_command(patch: pathlib.Path, args: argparse.Namespace, listing: bool) -> list[str]:
    command = ["cargo", "mutants", "--workspace", "--all-features", "--in-diff", str(patch)]
    if args.shard:
        command += ["--shard", args.shard, "--sharding", "slice"]
    if listing:
        return command + ["--list", "--json"]
    command += ["--jobs", str(args.jobs), "--output", str(args.output), "--baseline", "skip",
                "--timeout", str(args.timeout), "--test-tool", args.test_tool]
    return command


def emit_plan(count: int) -> int:
    """`count=` and `shards=` (JSON, for `fromJSON`) on stdout, or the refusal's cause on stderr."""
    try:
        shards = plan(count)
    except PastMatrixLimit as refusal:
        print(f"error: {refusal}; every mutant runs or the gate refuses, so split the change", file=sys.stderr)
        return PAST_MATRIX_LIMIT
    print(f"{len(shards)} shards of at most {PER_SHARD} mutants", file=sys.stderr)
    print(f"count={count}")
    print(f"shards={json.dumps(shards, separators=(',', ':'))}")
    return 0


def main(argv: list[str] | None = None, root: pathlib.Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True, help="the pull request's base commit")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--shard", type=shard, help="K/N: run the K-th of N slices, K from 0")
    parser.add_argument("--timeout", type=int, default=TIMEOUT, help="seconds per mutant's tests")
    parser.add_argument("--test-tool", default="cargo", choices=["cargo", "nextest"])
    parser.add_argument("--output", type=pathlib.Path,
                        default=pathlib.Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "mutants-diff")
    stop = parser.add_mutually_exclusive_group()
    stop.add_argument("--list", action="store_true", help="list the mutants and stop")
    stop.add_argument("--plan", action="store_true", help="print `count=` and the `shards=` matrix and stop")
    args = parser.parse_args(argv)
    if args.plan and args.shard:
        parser.error("--plan shards the whole listing; it takes no --shard")
    # In --plan, stdout is $GITHUB_OUTPUT's lines and the account goes to stderr.
    say = sys.stderr if args.plan else sys.stdout
    text = diff(args.base, root)
    if not text.strip():
        print("mutants: no source line changed", file=say)
        return emit_plan(0) if args.plan else 0
    args.output.mkdir(parents=True, exist_ok=True)
    patch = args.output / "changed.diff"
    patch.write_text(text)
    listed = subprocess.run(mutants_command(patch, args, listing=True), cwd=root, capture_output=True, text=True)
    if listed.returncode != 0:
        print(listed.stderr, file=sys.stderr)
        return listed.returncode
    count = len(json.loads(listed.stdout or "[]"))
    where = f" in shard {args.shard}" if args.shard else ""
    summary = f"mutants on the changed lines{where}: {count}"
    print(summary, file=say)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as out:
            out.write(summary + "\n")
    if args.plan:
        return emit_plan(count)
    if args.list or count == 0:
        return 0
    run = subprocess.run(mutants_command(patch, args, listing=False), cwd=root)
    return 0 if run.returncode in PASSING else run.returncode


if __name__ == "__main__":
    sys.exit(main())
