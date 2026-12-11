#!/usr/bin/env python3
"""Unit tests for mutants on a pull request's changed lines (ROADMAP D769). Pure Python and git: a fake `cargo` on
PATH stands for cargo-mutants, so what the script asks of it and what it makes of the answer are checked."""

from __future__ import annotations

import argparse
import io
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

# Lists $LISTED mutants for `--list`, else records its arguments and exits $EXIT.
FAKE_CARGO = """#!/bin/sh
case " $* " in
  *" --list "*) python3 -c "import json, os; print(json.dumps([{}] * int(os.environ['LISTED'])))" ;;
  *) echo "$*" > "$CALLS"; exit "$EXIT" ;;
esac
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
        self.env = {"PATH": f"{bin_dir}:{os.environ['PATH']}", "CALLS": str(self.calls), "LISTED": "3", "EXIT": "0"}

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, *args: str, **env: str) -> int:
        saved = dict(os.environ)
        os.environ.update(self.env, **env)
        try:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return mutants_diff.main(["--base", self.base, "--output", str(self.root / "out"), *args],
                                         root=self.root)
        finally:
            os.environ.clear()
            os.environ.update(saved)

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

    def test_the_ci_matrix_runs_every_shard_once(self):
        ci = (pathlib.Path(__file__).resolve().parent.parent / ".github/workflows/ci.yml").read_text()
        job = ci[ci.index("  mutants-diff:"):]
        shards = re.search(r"shard: \[([^\]]*)\]", job).group(1).split(", ")
        n = int(shards[0].split("/")[1])
        self.assertEqual(sorted(mutants_diff.shard(s) for s in shards), [f"{k}/{n}" for k in range(n)])

    def test_a_missed_mutant_fails_and_a_timeout_counts_as_caught(self):
        self.change("crates/r2x/src/lib.rs", "pub fn one() -> u8 { 2 }\n")
        self.assertEqual(self.run_script(EXIT="2"), 2)
        self.assertEqual(self.run_script(EXIT="3"), 0)

    def test_over_budget_fails_before_any_build(self):
        self.change("crates/r2x/src/lib.rs", "pub fn one() -> u8 { 2 }\n")
        self.assertEqual(self.run_script("--budget", "2"), 5)
        self.assertFalse(self.calls.exists())


if __name__ == "__main__":
    unittest.main()
