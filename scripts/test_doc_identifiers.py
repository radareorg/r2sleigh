#!/usr/bin/env python3
"""Unit tests for the dead doc identifier check (ROADMAP D769). Pure Python and git; `quality-gate.sh --only
leftovers` runs the check itself on the tree."""

from __future__ import annotations

import collections
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import doc_identifiers as d  # noqa: E402

LIVE = {"SsaArtifact", "prepared_facts", "Db", "running"}


class SpanTests(unittest.TestCase):
    def test_code_shaped_spans_are_identifiers_and_words_and_commands_are_not(self):
        for span in ["prepared_facts", "SsaArtifact", "Db::running", "walk()", "R2S_STATS"]:
            self.assertTrue(d.is_identifier(span), span)
        for span in ["pdd", "aa; pdd", "0x58e3d0", "census.py", "Option<u8>", "main"]:
            self.assertFalse(d.is_identifier(span), span)

    def test_a_seeded_dead_identifier_is_found_and_live_or_history_ones_are_not(self):
        text = "`SsaArtifact` holds `prepared_facts`; `Db::running` and `Db::gone` and `gone_fn` (history).\n"
        self.assertEqual(d.dead("doc/adr-x.md", text, LIVE), collections.Counter({("doc/adr-x.md", "Db::gone"): 1}))

    def test_each_occurrence_counts(self):
        found = d.dead("ROADMAP.md", "`old_one` then `old_one`, and `old_one` (history)\n", LIVE)
        self.assertEqual(found[("ROADMAP.md", "old_one")], 2)


class LiveTests(unittest.TestCase):
    def test_the_baseline_and_markdown_vouch_for_no_identifier(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            listed = root / d.BASELINE.relative_to(d.ROOT)
            listed.parent.mkdir(parents=True)
            listed.write_text("doc/adr-a.md\tdead_fn\t1\n")
            (root / "notes.md").write_text("`other_fn`\n")
            (root / "code.rs").write_text("fn live_fn() {}\n")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            live = d.live_words(root)
        self.assertIn("live_fn", live)
        self.assertNotIn("dead_fn", live)
        self.assertNotIn("other_fn", live)


class RatchetTests(unittest.TestCase):
    def test_a_new_or_more_frequent_identifier_rises_and_a_fixed_one_falls(self):
        held = collections.Counter({("a.md", "kept_one"): 2, ("a.md", "fixed_one"): 1})
        found = collections.Counter({("a.md", "kept_one"): 3, ("a.md", "new_one"): 1})
        rose, fell = d.verdicts(found, held)
        self.assertEqual(len(rose), 2)
        self.assertIn("new_one", rose[1])
        self.assertEqual(fell, ["a.md: `fixed_one` fell to 0 from 1"])

    def test_the_baseline_round_trips(self):
        found = collections.Counter({("b.md", "y_z"): 1, ("a.md", "x::Y"): 2})
        self.assertEqual(d.read_baseline(d.render_baseline(found).splitlines()), found)

    def test_bless_lowers_the_list_and_refuses_to_raise_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "doc").mkdir()
            (root / "code.rs").write_text("fn live_fn() {}\n")
            (root / "doc/adr-a.md").write_text("`live_fn` and `dead_fn`\n")
            (root / "ROADMAP.md").write_text("| D1 | `live_fn` |\n")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            baseline = root / "baseline.txt"
            baseline.write_text(d.render_baseline(collections.Counter({("doc/adr-a.md", "dead_fn"): 1})))
            self.assertEqual(d.main(["--baseline", str(baseline)], root=root), 0)
            (root / "doc/adr-a.md").write_text("`live_fn` and `dead_fn` and `other_dead`\n")
            self.assertEqual(d.main(["--baseline", str(baseline)], root=root), 1)
            self.assertEqual(d.main(["--bless", "--baseline", str(baseline)], root=root), 1)
            (root / "doc/adr-a.md").write_text("`live_fn` and `dead_fn` (history)\n")
            self.assertEqual(d.main(["--baseline", str(baseline)], root=root), 1)
            self.assertEqual(d.main(["--bless", "--baseline", str(baseline)], root=root), 0)
            self.assertEqual(d.read_baseline(baseline.read_text().splitlines()), collections.Counter())


if __name__ == "__main__":
    unittest.main()
