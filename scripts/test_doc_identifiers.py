#!/usr/bin/env python3
"""Unit tests for the dead doc identifier check (ROADMAP D769). Pure Python and git; `quality-gate.sh --only
leftovers` runs the check itself on the tree."""

from __future__ import annotations

import collections
import contextlib
import io
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import doc_identifiers as d  # noqa: E402

LIVE = {"SsaArtifact", "prepared_facts", "Db", "running", "r2sleigh_word_uN"}


class SpanTests(unittest.TestCase):
    def test_code_shaped_spans_are_identifiers_and_words_and_commands_are_not(self):
        for span in ["prepared_facts", "SsaArtifact", "Db::running", "walk()", "R2S_STATS"]:
            self.assertTrue(d.is_identifier(span), span)
        for span in ["pdd", "aa; pdd", "0x58e3d0", "census.py", "Option<u8>", "main"]:
            self.assertFalse(d.is_identifier(span), span)

    def test_a_seeded_dead_identifier_is_found_and_live_or_marked_ones_are_not(self):
        text = ("`SsaArtifact` holds `prepared_facts`; `Db::running` and `Db::gone`, `gone_fn` (history), "
                "`NewThing` (planned), `BZ2_blockSort` (external), `old_one`'s (history) row, `r2sleigh_word_uN`.\n")
        self.assertEqual(d.dead("doc/adr-x.md", text, LIVE), collections.Counter({("doc/adr-x.md", "Db::gone"): 1}))

    def test_only_the_three_marks_count(self):
        for mark in ("(deleted)", "(History)", "(planned, later)", "(history"):
            with self.subTest(mark=mark):
                self.assertEqual(sum(d.dead("ROADMAP.md", f"`gone_fn` {mark}\n", LIVE).values()), 1)

    def test_each_occurrence_counts(self):
        found = d.dead("ROADMAP.md", "`old_one` then `old_one`, and `old_one` (history)\n", LIVE)
        self.assertEqual(found[("ROADMAP.md", "old_one")], 2)


class TreeTests(unittest.TestCase):
    def tree(self, files: dict[str, str]) -> int:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for name, text in files.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(text)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return d.main([], root=root)

    def test_markdown_vouches_for_nothing_and_a_width_family_is_live(self):
        base = {"code.rs": "fn live_fn() -> r2sleigh_word_u64 {}\n", "ROADMAP.md": "| D1 | `live_fn` |\n"}
        self.assertEqual(self.tree({**base, "doc/adr-a.md": "`live_fn`, `r2sleigh_word_uN`\n"}), 0)
        self.assertEqual(self.tree({**base, "doc/adr-a.md": "`dead_fn`\n", "notes.md": "`dead_fn`\n"}), 1)
        self.assertEqual(self.tree({**base, "doc/adr-a.md": "`dead_fn` (external)\n"}), 0)

    def test_a_gate_ledger_vouches_for_nothing(self):
        base = {"code.rs": "fn live_fn() {}\n", "ROADMAP.md": "| D1 | `gone_fn` |\n"}
        self.assertEqual(self.tree({**base, "scripts/unused_pub_baseline.txt": "r2ssa gone_fn\n"}), 1)
        self.assertEqual(self.tree({**base, "tests/gold/baseline.json": "{\"gone_fn\": 1}\n"}), 0)


if __name__ == "__main__":
    unittest.main()
