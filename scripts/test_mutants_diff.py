#!/usr/bin/env python3
"""Unit tests for mutants on a pull request's changed lines (ROADMAP D769). Pure Python and git: a fake `cargo` on
PATH stands for cargo-mutants, so what the script asks of it and what it makes of the answer are checked."""

from __future__ import annotations

import argparse
import inspect
import io
import json
import math
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import mutants_diff  # noqa: E402

# cargo-mutants' slice sharding: shard K of N gets the K-th run of ceil(count / N) listed mutants. The fake below
# follows it, and doc/rewrite_quality_gates.md records it checked against cargo-mutants 27.1.0's own listing.
def slice_of(listing: list[str], k: int, n: int) -> list[str]:
    size = math.ceil(len(listing) / n)
    return listing[k * size:(k + 1) * size]


# Lists $LISTED named mutants (its --shard's slice of them); a run appends its slice to $RAN, records its
# arguments in $CALLS and exits $EXIT, or 2 (missed) when its shard is $MISSED_SHARD.
FAKE_CARGO = "#!/usr/bin/env python3\nimport json, math, os, sys\n" + inspect.getsource(slice_of) + """
args = sys.argv[1:]
listing = [f"m{i}" for i in range(int(os.environ["LISTED"]))]
shard = args[args.index("--shard") + 1] if "--shard" in args else ""
if shard:
    assert args[args.index("--sharding") + 1] == "slice", args
    k, n = map(int, shard.split("/"))
    listing = slice_of(listing, k, n)
if "--list" in args:
    print(json.dumps([{"name": name} for name in listing]))
    sys.exit(0)
with open(os.environ["CALLS"], "w") as out:
    out.write(" ".join(args))
with open(os.environ["RAN"], "a") as out:
    out.write("".join(name + "\\n" for name in listing))
sys.exit(2 if shard and shard == os.environ.get("MISSED_SHARD") else int(os.environ["EXIT"]))
"""


def git(root: pathlib.Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True).stdout


class MutantsDiffTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        git(self.root, "init", "-q", "-b", "trunk")
        git(self.root, "config", "user.email", "t@t")
        git(self.root, "config", "user.name", "t")
        src = self.root / "crates/r2x/src"
        src.mkdir(parents=True)
        (src / "lib.rs").write_text("pub fn one() -> u8 { 1 }\n")
        (self.root / "crates/r2x/tests").mkdir()
        (self.root / "crates/r2x/tests/t.rs").write_text("#[test] fn t() {}\n")
        git(self.root, "add", ".")
        git(self.root, "commit", "-qm", "base")
        self.base = git(self.root, "rev-parse", "HEAD").strip()
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        (bin_dir / "cargo").write_text(FAKE_CARGO)
        (bin_dir / "cargo").chmod(0o755)
        self.calls = self.root / "calls.txt"
        self.ran = self.root / "ran.txt"
        self.env = {"PATH": f"{bin_dir}:{os.environ['PATH']}", "CALLS": str(self.calls), "RAN": str(self.ran),
                    "LISTED": "3", "EXIT": "0"}

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, *args: str, **env: str) -> int:
        return self.run_captured(*args, **env)[0]

    def run_captured(self, *args: str, **env: str) -> tuple[int, str, str]:
        saved = dict(os.environ)
        os.environ.update(self.env, **env)
        out, err = io.StringIO(), io.StringIO()
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = mutants_diff.main(["--base", self.base, "--output", str(self.root / "out"), *args],
                                         root=self.root)
            return code, out.getvalue(), err.getvalue()
        finally:
            os.environ.clear()
            os.environ.update(saved)

    def planned(self, listed: int) -> tuple[int, dict[str, str], str]:
        """The `--plan` exit status, its `$GITHUB_OUTPUT` lines and its stderr, for `listed` mutants."""
        code, out, err = self.run_captured("--plan", LISTED=str(listed))
        return code, dict(line.split("=", 1) for line in out.splitlines()), err

    def change(self, path: str, text: str):
        (self.root / path).write_text(text)
        git(self.root, "commit", "-qam", "change")

    def test_no_source_change_runs_nothing(self):
        self.change("crates/r2x/tests/t.rs", "#[test] fn u() {}\n")
        self.assertEqual(self.run_script(), 0)
        self.assertFalse(self.calls.exists())

    def test_the_changed_lines_are_mutated_with_their_packages_tests(self):
        self.change("crates/r2x/src/lib.rs", "pub fn one() -> u8 { 2 }\n")
        self.assertEqual(self.run_script("--shard", "1/2"), 0)
        call = self.calls.read_text()
        self.assertIn("mutants --workspace --all-features --in-diff", call)
        self.assertIn("--shard 1/2", call)
        self.assertIn("--baseline skip --timeout 900 --test-tool cargo", call)
        patch = (self.root / "out/changed.diff").read_text()
        self.assertIn("+pub fn one() -> u8 { 2 }", patch)
        self.assertNotIn("tests/t.rs", patch)

    def test_shards_count_from_zero(self):
        self.assertEqual(mutants_diff.shard("0/4"), "0/4")
        for bad in ("4/4", "1", "a/4", "-1/4"):
            with self.subTest(bad=bad), self.assertRaises(argparse.ArgumentTypeError):
                mutants_diff.shard(bad)

    def test_a_plan_makes_ceil_count_over_per_shard_shards(self):
        self.change("crates/r2x/src/lib.rs", "pub fn one() -> u8 { 2 }\n")
        code, out, _ = self.planned(300)
        self.assertEqual(code, 0)
        n = math.ceil(300 / mutants_diff.PER_SHARD)
        self.assertEqual(out, {"count": "300", "shards": json.dumps([f"{k}/{n}" for k in range(n)]).replace(" ", "")})
        self.assertFalse(self.calls.exists())

    def test_no_mutant_plans_no_shard(self):
        self.change("crates/r2x/src/lib.rs", "pub fn one() -> u8 { 2 }\n")
        self.assertEqual(self.planned(0)[:2], (0, {"count": "0", "shards": "[]"}))
        self.change("crates/r2x/tests/t.rs", "#[test] fn u() {}\n")
        self.base = git(self.root, "rev-parse", "HEAD").strip()
        self.assertEqual(self.planned(5)[:2], (0, {"count": "0", "shards": "[]"}))

    def test_the_planned_shards_run_every_mutant_once(self):
        self.change("crates/r2x/src/lib.rs", "pub fn one() -> u8 { 2 }\n")
        per = mutants_diff.PER_SHARD
        for listed in (1, per - 1, per, per + 1, 300, 454, 7 * per + 3):
            with self.subTest(listed=listed):
                self.ran.unlink(missing_ok=True)
                shards = json.loads(self.planned(listed)[1]["shards"])
                runs = []
                for shard in shards:
                    before = self.ran.read_text().splitlines() if self.ran.exists() else []
                    self.assertEqual(self.run_script("--shard", shard, LISTED=str(listed)), 0)
                    runs.append(self.ran.read_text().splitlines()[len(before):] if self.ran.exists() else [])
                self.assertTrue(all(len(run) <= per for run in runs), [len(run) for run in runs])
                ran = [name for run in runs for name in run]
                self.assertEqual(sorted(ran), sorted(f"m{i}" for i in range(listed)))
                self.assertEqual(len(ran), len(set(ran)))

    def test_slices_partition_every_listing_within_the_per_shard_bound(self):
        per = mutants_diff.PER_SHARD
        for count in range(0, mutants_diff.MAX_SHARDS * per + 1, 7):
            listing = list(range(count))
            n = len(mutants_diff.plan(count))
            self.assertEqual(n, math.ceil(count / per))
            parts = [slice_of(listing, k, n) for k in range(n)]
            self.assertEqual([m for part in parts for m in part], listing)
            self.assertTrue(all(len(part) <= per for part in parts), count)

    def test_a_missed_mutant_in_any_shard_fails(self):
        self.change("crates/r2x/src/lib.rs", "pub fn one() -> u8 { 2 }\n")
        shards = json.loads(self.planned(300)[1]["shards"])
        for missed in (shards[0], shards[len(shards) // 2], shards[-1]):
            with self.subTest(missed=missed):
                codes = {s: self.run_script("--shard", s, LISTED="300", MISSED_SHARD=missed) for s in shards}
                self.assertEqual({s for s, code in codes.items() if code}, {missed})
                self.assertEqual(codes[missed], 2)

    def test_a_missed_mutant_fails_and_a_timeout_counts_as_caught(self):
        self.change("crates/r2x/src/lib.rs", "pub fn one() -> u8 { 2 }\n")
        self.assertEqual(self.run_script(EXIT="2"), 2)
        self.assertEqual(self.run_script(EXIT="3"), 0)

    def test_no_size_is_refused_before_a_run(self):
        self.change("crates/r2x/src/lib.rs", "pub fn one() -> u8 { 2 }\n")
        limit = mutants_diff.MAX_SHARDS * mutants_diff.PER_SHARD
        for listed in (81, limit, limit + 1, 10 * limit):
            with self.subTest(listed=listed):
                self.calls.unlink(missing_ok=True)
                self.assertEqual(self.run_script(LISTED=str(listed)), 0)
                self.assertTrue(self.calls.exists())
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            mutants_diff.main(["--base", self.base, "--budget", "2"], root=self.root)

    def test_past_the_matrix_limit_the_plan_refuses_with_its_cause(self):
        self.change("crates/r2x/src/lib.rs", "pub fn one() -> u8 { 2 }\n")
        limit = mutants_diff.MAX_SHARDS * mutants_diff.PER_SHARD
        self.assertEqual(len(json.loads(self.planned(limit)[1]["shards"])), mutants_diff.MAX_SHARDS)
        code, out, err = self.planned(limit + 1)
        self.assertEqual(code, mutants_diff.PAST_MATRIX_LIMIT)
        self.assertEqual(out, {})
        self.assertIn(f"{limit + 1} mutants need {mutants_diff.MAX_SHARDS + 1} shards", err)
        self.assertIn("past the matrix limit of 256 jobs", err)
        self.assertFalse(self.calls.exists())

    def test_the_ci_matrix_is_the_plan(self):
        ci = (pathlib.Path(__file__).resolve().parent.parent / ".github/workflows/ci.yml").read_text()
        plan = ci[ci.index("  mutants-plan:"):ci.index("  mutants-diff:")]
        self.assertIn("if: needs.plan.outputs.mutants == 'true'", plan)
        self.assertIn('scripts/mutants_diff.py --base "$R2SLEIGH_MUTANTS_BASE" --plan >> "$GITHUB_OUTPUT"', plan)
        self.assertIn("shards: ${{ steps.list.outputs.shards }}", plan)
        job = ci[ci.index("  mutants-diff:"):]
        job = job[:job.index("\n  # ")]
        self.assertIn("needs: mutants-plan", job)
        self.assertIn("if: needs.mutants-plan.outputs.count != '0'", job)
        self.assertIn("shard: ${{ fromJSON(needs.mutants-plan.outputs.shards) }}", job)
        self.assertIn("R2SLEIGH_MUTANTS_SHARD: ${{ matrix.shard }}", job)
        self.assertNotRegex(job, r"shard: \[")

if __name__ == "__main__":
    unittest.main()
