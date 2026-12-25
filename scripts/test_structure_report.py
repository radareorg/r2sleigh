#!/usr/bin/env python3
"""Unit tests for the structure ratchet: a change is graded by its own delta against its base.

A scratch git repository stands in for the tree and a counts file in each commit for clippy; the
grading, the merge base and the cached base checkout are the script's own.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import structure_report  # noqa: E402

NESTED = "this block is too nested"


TARGETS: list[tuple[str, str]] = []


def fake_measure(tree: str, target: str) -> structure_report.Measurement:
    """The counts a tree's `counts` file states; each line `lint file:line` is one finding."""
    TARGETS.append((os.path.realpath(tree), os.path.realpath(target)))
    path = os.path.join(tree, "counts")
    if not os.path.exists(path):
        raise structure_report.Refused(f"{tree} does not build")
    counts = dict.fromkeys(structure_report.LINTS, 0)
    findings = []
    for line in open(path).read().split("\n"):
        if not line:
            continue
        lint, site = line.split()
        file, number = site.split(":")
        counts[lint] += 1
        findings.append((lint, file, int(number), NESTED))
    return structure_report.Measurement(counts, findings)


class Repo:
    """A scratch repository whose commits each state their counts."""

    def __init__(self, root: str) -> None:
        self.root = os.path.join(root, "repo")
        self.base_tree = os.path.join(root, "cache", "structure-base")
        os.makedirs(os.path.join(self.root, "scripts"))
        self.git("init", "-q", "-b", "master")
        self.git("config", "user.email", "t@example.invalid")
        self.git("config", "user.name", "t")

    def git(self, *args: str) -> str:
        return subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True, text=True).stdout.strip()

    def write(self, nested: list[str]) -> None:
        with open(os.path.join(self.root, "counts"), "w") as out:
            out.write("".join(f"excessive_nesting {site}\n" for site in nested))

    def commit(self, nested: list[str], message: str) -> str:
        self.write(nested)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def grade(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            status = structure_report.main(
                [*argv, "--base-tree", self.base_tree], measure=fake_measure, repo=self.root
            )
        return status, out.getvalue()


class Grading(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = tempfile.TemporaryDirectory()
        self.repo = Repo(self.scratch.name)
        self.p0 = self.repo.commit(["a.rs:1", "b.rs:5"], "p0")

    def tearDown(self) -> None:
        self.scratch.cleanup()

    def test_a_rise_in_the_change_fails_and_names_the_new_finding(self) -> None:
        self.repo.commit(["a.rs:1", "b.rs:5", "c.rs:9"], "rise")
        status, out = self.repo.grade("--base", self.p0)
        self.assertEqual(status, 1)
        self.assertIn("excessive_nesting 2 -> 3 ROSE", out)
        self.assertIn("+1 c.rs: this block is too nested (head lines 9)", out)
        self.assertNotIn("a.rs", out)

    def test_a_fall_passes_and_writes_nothing(self) -> None:
        self.repo.commit(["a.rs:1"], "fall")
        status, out = self.repo.grade("--base", self.p0)
        self.assertEqual(status, 0)
        self.assertIn("excessive_nesting 2 -> 1 fell", out)
        self.assertEqual(self.repo.git("status", "--porcelain"), "")

    def test_a_moved_finding_is_no_new_finding(self) -> None:
        self.repo.commit(["a.rs:40", "b.rs:5"], "shift")
        status, out = self.repo.grade("--base", self.p0)
        self.assertEqual(status, 0)
        self.assertIn("excessive_nesting 2 -> 2", out)

    def test_an_uncommitted_rise_in_the_working_tree_fails(self) -> None:
        self.repo.write(["a.rs:1", "b.rs:5", "c.rs:9"])
        self.assertEqual(self.repo.grade("--base", self.p0)[0], 1)

    def test_a_stacked_child_is_charged_only_its_own_delta(self) -> None:
        p1 = self.repo.commit(["a.rs:1", "b.rs:5", "c.rs:9"], "the parent rises by one")
        self.repo.commit(["a.rs:1", "b.rs:7", "c.rs:9"], "the child moves a finding and adds none")
        # The parent's +1 is the parent's: the child graded against it adds 0 and passes.
        self.assertEqual(self.repo.grade("--base", p1)[0], 0)
        # The same tree graded against the stack's bottom still carries the parent's rise.
        self.assertEqual(self.repo.grade("--base", self.p0)[0], 1)

    def test_the_deltas_of_a_stack_telescope(self) -> None:
        p1 = self.repo.commit(["a.rs:1", "b.rs:5", "c.rs:9"], "p1 +1")
        p2 = self.repo.commit(["a.rs:1", "c.rs:9"], "p2 -1")
        self.repo.git("checkout", "-q", "--detach", p1)
        self.assertEqual(self.repo.grade("--base", self.p0)[0], 1)
        self.repo.git("checkout", "-q", "--detach", p2)
        status, out = self.repo.grade("--base", p1)
        self.assertEqual(status, 0)
        self.assertIn("excessive_nesting 3 -> 2 fell", out)
        # The sum of the two deltas, +1 - 1, is the stack's: p0 -> p2 moves nothing.
        self.assertIn("excessive_nesting 2 -> 2", self.repo.grade("--base", self.p0)[1])

    def test_a_base_that_moved_on_after_the_fork_is_not_charged_to_the_change(self) -> None:
        self.repo.git("checkout", "-q", "-b", "round")
        tip = self.repo.commit(["a.rs:1", "b.rs:5", "x.rs:1", "y.rs:1"], "the round rises after the fork")
        self.repo.git("checkout", "-q", "-b", "pr", self.p0)
        self.repo.commit(["b.rs:5", "a.rs:1"], "the change adds nothing")
        status, out = self.repo.grade("--base", tip)
        self.assertEqual(status, 0)
        self.assertIn(f"base {self.p0[:12]}", out)

    def test_an_inherited_rise_merged_in_from_the_base_is_not_charged(self) -> None:
        self.repo.git("checkout", "-q", "-b", "round")
        tip = self.repo.commit(["a.rs:1", "b.rs:5", "x.rs:1"], "the round rises")
        self.repo.git("checkout", "-q", "-b", "pr", self.p0)
        open(os.path.join(self.repo.root, "change"), "w").close()
        self.repo.git("add", "change")
        self.repo.git("commit", "-q", "-m", "the change adds nothing")
        self.repo.git("merge", "-q", "--no-edit", tip)
        self.assertEqual(self.repo.git("merge-base", tip, "HEAD"), tip)
        self.assertEqual(self.repo.grade("--base", tip)[0], 0)

    def test_a_base_that_does_not_build_refuses(self) -> None:
        self.repo.git("rm", "-q", "counts")
        self.repo.git("commit", "-q", "-m", "does not build")
        broken = self.repo.git("rev-parse", "HEAD")
        self.repo.commit(["a.rs:1"], "builds again")
        status, out = self.repo.grade("--base", broken)
        self.assertEqual(status, 2)
        self.assertIn("refused", out)

    def test_a_head_that_does_not_build_refuses(self) -> None:
        os.remove(os.path.join(self.repo.root, "counts"))
        self.assertEqual(self.repo.grade("--base", self.p0)[0], 2)

    def test_an_unknown_base_refuses(self) -> None:
        self.assertEqual(self.repo.grade("--base", "no-such-ref")[0], 2)

    def test_the_base_checkout_is_reused_and_made_exact(self) -> None:
        p1 = self.repo.commit(["a.rs:1"], "p1")
        self.assertEqual(self.repo.grade("--base", self.p0)[0], 0)
        stray = os.path.join(self.repo.base_tree, "stray")
        open(stray, "w").close()
        self.assertEqual(self.repo.grade("--base", p1)[0], 0)
        self.assertFalse(os.path.exists(stray))
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo.base_tree, capture_output=True, text=True)
        self.assertEqual(head.stdout.strip(), p1)

    def test_a_base_checkout_its_repository_forgot_is_added_again(self) -> None:
        self.assertEqual(self.repo.grade("--base", self.p0)[0], 0)
        shutil.rmtree(os.path.join(self.repo.root, ".git", "worktrees"))
        self.assertEqual(self.repo.grade("--base", self.p0)[0], 0)

    def test_a_base_tree_that_is_no_linked_worktree_refuses_and_is_kept(self) -> None:
        os.makedirs(self.repo.base_tree)
        keep = os.path.join(self.repo.base_tree, "keep")
        open(keep, "w").close()
        self.assertEqual(self.repo.grade("--base", self.p0)[0], 2)
        self.assertTrue(os.path.exists(keep))

    def test_each_tree_builds_in_a_target_directory_of_its_own(self) -> None:
        TARGETS.clear()
        self.repo.commit(["a.rs:1"], "p1")
        self.assertEqual(self.repo.grade("--base", self.p0)[0], 0)
        self.assertEqual(self.repo.grade("--base", self.p0)[0], 0)
        owners: dict[str, set[str]] = {}
        for tree, target in TARGETS:
            owners.setdefault(target, set()).add(tree)
        self.assertEqual(len(owners), 2)
        self.assertTrue(all(len(trees) == 1 for trees in owners.values()), owners)

    def test_bless_records_only_a_pass(self) -> None:
        record = os.path.join(self.repo.root, "scripts", "structure-baseline.txt")
        self.repo.commit(["a.rs:1", "b.rs:5", "c.rs:9"], "rise")
        self.assertEqual(self.repo.grade("--base", self.p0, "--bless")[0], 1)
        self.assertFalse(os.path.exists(record))
        self.repo.commit(["a.rs:1"], "fall")
        self.assertEqual(self.repo.grade("--base", self.p0, "--bless")[0], 0)
        self.assertIn("excessive_nesting 1\n", open(record).read())

    def test_report_grades_nothing(self) -> None:
        self.repo.write(["a.rs:1", "b.rs:5", "c.rs:9", "d.rs:1"])
        status, out = self.repo.grade("--report")
        self.assertEqual(status, 0)
        self.assertIn("excessive_nesting 4", out)
        self.assertIn("nothing was graded", out)


def diagnostic(code: str | None, file: str, line: int, column: int, message: str) -> str:
    """One `compiler-message` record of cargo's JSON stream, as clippy states a finding."""
    span = {"file_name": file, "line_start": line, "column_start": column, "is_primary": True}
    body = {"message": message, "code": code and {"code": code}, "level": "warning", "spans": [span]}
    return json.dumps({"reason": "compiler-message", "message": body})


FINISHED = json.dumps({"reason": "build-finished", "success": True})


class Findings(unittest.TestCase):
    OUTPUT = "\n".join(
        [
            json.dumps({"reason": "compiler-artifact"}),
            diagnostic("clippy::excessive_nesting", "crates/a/src/x.rs", 12, 5, "this block is too nested"),
            diagnostic("clippy::excessive_nesting", "crates/a/src/x.rs", 12, 5, "this block is too nested"),
            diagnostic("clippy::too_many_lines", "crates/a/src/y.rs", 3, 1, "this function has too many lines (100/80)"),
            diagnostic("unused_variables", "crates/a/src/z.rs", 7, 1, "unused variable: `q`"),
            diagnostic(None, "crates/a/src/z.rs", 8, 1, "a note with no code"),
            diagnostic("clippy::needless_pass_by_ref_mut", "crates/a/src/w.rs", 4, 9, "reworded in any release"),
            FINISHED,
        ]
    )

    def test_each_site_counts_once_by_its_lint_code_and_other_warnings_not_at_all(self) -> None:
        found = structure_report.parse_findings(self.OUTPUT)
        self.assertEqual(
            found,
            [
                ("excessive_nesting", "crates/a/src/x.rs", 12, "this block is too nested"),
                ("too_many_lines", "crates/a/src/y.rs", 3, "this function has too many lines (100/80)"),
                ("needless_pass_by_ref_mut", "crates/a/src/w.rs", 4, "reworded in any release"),
            ],
        )

    def test_human_output_colored_or_plain_refuses_rather_than_reads_zero(self) -> None:
        # The PR 545 defect: CARGO_TERM_COLOR=always wraps `warning` in escapes and a text match read 0.
        for human in (
            "\x1b[1m\x1b[33mwarning\x1b[0m\x1b[1m: this block is too nested\x1b[0m\n",
            "crates/a/src/x.rs:12:5: warning: this block is too nested\n",
        ):
            with self.assertRaises(structure_report.Refused):
                structure_report.parse_findings(human + FINISHED)

    def test_a_stream_with_no_finished_build_refuses(self) -> None:
        for tail in ("", json.dumps({"reason": "build-finished", "success": False})):
            with self.assertRaises(structure_report.Refused):
                structure_report.parse_findings("\n".join([diagnostic(None, "a.rs", 1, 1, "x"), tail]))

    def test_a_longer_function_is_the_same_finding(self) -> None:
        base = structure_report.Measurement(
            dict.fromkeys(structure_report.LINTS, 0),
            [("too_many_lines", "y.rs", 3, "this function has too many lines (100/80)")],
        )
        head = structure_report.Measurement(
            dict.fromkeys(structure_report.LINTS, 0),
            [("too_many_lines", "y.rs", 9, "this function has too many lines (120/80)")],
        )
        self.assertEqual(structure_report.new_findings(base, head, "too_many_lines"), [])

    def test_every_lint_is_graded(self) -> None:
        base = structure_report.Measurement(dict.fromkeys(structure_report.LINTS, 0))
        for lint in structure_report.LINTS:
            head = structure_report.Measurement({**base.counts, lint: 1})
            self.assertEqual(structure_report.compare(base, head)[0], 1, lint)


SEEDS = {
    "too_many_arguments": "pub fn wide(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8) -> u8 {\n    a ^ b ^ c ^ d ^ e ^ f\n}\n",
    "excessive_nesting": (
        "pub fn deep(x: u8) -> u8 {\n    let mut y = x;\n    {\n        {\n            {\n                {\n"
        "                    {\n                        y += 1;\n                    }\n"
        "                }\n            }\n        }\n    }\n    y\n}\n"
    ),
}


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class RealClippy(unittest.TestCase):
    """The real instrument over a scratch crate, with cargo told to color everything it prints."""

    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp(prefix="structure-clippy-")
        self.tree = os.path.join(self.dir, "seed")
        os.makedirs(os.path.join(self.tree, "src"))
        with open(os.path.join(self.tree, "Cargo.toml"), "w") as manifest:
            manifest.write('[package]\nname = "seed"\nversion = "0.0.0"\nedition = "2021"\n\n[workspace]\n')
        self.color = os.environ.get("CARGO_TERM_COLOR")
        os.environ["CARGO_TERM_COLOR"] = "always"

    def tearDown(self) -> None:
        if self.color is None:
            os.environ.pop("CARGO_TERM_COLOR")
        else:
            os.environ["CARGO_TERM_COLOR"] = self.color
        shutil.rmtree(self.dir)

    def measure(self, source: str) -> dict[str, int]:
        with open(os.path.join(self.tree, "src", "lib.rs"), "w") as lib:
            lib.write(source)
        return structure_report.measure(self.tree, os.path.join(self.dir, "target")).counts

    def test_each_seeded_finding_counts_one_and_its_absence_zero(self) -> None:
        clean = self.measure("pub fn flat(a: u8) -> u8 {\n    a\n}\n")
        self.assertEqual({lint: clean[lint] for lint in structure_report.CLIPPY_LINTS}, dict.fromkeys(structure_report.CLIPPY_LINTS, 0))
        for lint, source in SEEDS.items():
            counts = self.measure(source)
            expected = {name: int(name == lint) for name in structure_report.CLIPPY_LINTS}
            self.assertEqual({name: counts[name] for name in structure_report.CLIPPY_LINTS}, expected, lint)


if __name__ == "__main__":
    unittest.main()
