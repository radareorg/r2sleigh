#!/usr/bin/env python3
"""Unit tests for the Dylint warning ratchet. Pure Python; the last test reads the repository."""

from __future__ import annotations

import io
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import dylint_ratchet  # noqa: E402

# What `cargo dylint ... -- --all-features --lib --bins` prints with CARGO_TERM_COLOR=always.
LOG = """\
    Checking r2types v0.1.0 (/w/crates/r2types)
\x1b[1m\x1b[33mwarning\x1b[0m\x1b[1m: display spellings are for rendering\x1b[0m
\x1b[1m\x1b[33mwarning\x1b[0m\x1b[1m: `r2types` (lib) generated 1 warning\x1b[0m
warning: `r2dec` (lib) generated 4 warnings (1 duplicate)
warning: `r2s` (bin "r2s") generated 2 warnings (run `cargo fix --bin "r2s"` to apply 1 suggestion)
warning: `r2s` (manifest) generated 1 warning
warning: `r2ssa` (lib test) generated 9 warnings
warning: unused dependency `mimalloc`
    Finished `dev` profile [unoptimized] target(s) in 3m 29s
"""


class CountTests(unittest.TestCase):
    def test_lib_and_bin_summaries_are_summed_colours_stripped(self):
        self.assertEqual(dylint_ratchet.warnings_of(io.StringIO(LOG)), 7)

    def test_every_line_is_echoed_as_read(self):
        echo = io.StringIO()
        dylint_ratchet.warnings_of(io.StringIO(LOG), echo=echo)
        self.assertEqual(echo.getvalue(), LOG)

    def test_no_summary_counts_zero(self):
        self.assertEqual(dylint_ratchet.warnings_of(io.StringIO("    Finished\n")), 0)


# Two class sites (D835) among four warnings: the class is counted by site, not in the plain count.
CLASS_LOG = """\
\x1b[1m\x1b[33mwarning\x1b[0m\x1b[1m: this catch-all answers every `SSAOp` variant it does not name; read\x1b[0m
\x1b[0m   \x1b[0m\x1b[0m\x1b[1m\x1b[38;5;12m--> \x1b[0m\x1b[0mcrates/r2ssa/src/semantic/structured.rs:379:9\x1b[0m
warning: display spellings are for rendering
  --> crates/r2dec/src/a.rs:1:1
warning: this catch-all answers every `Known` variant it does not name; read the class
  --> crates/r2engine/src/program/arity.rs:878:13
warning: `r2ssa` (lib) generated 2 warnings
warning: `r2engine` (lib) generated 2 warnings
"""


class ClassTests(unittest.TestCase):
    def test_class_sites_are_counted_by_enum_and_file_apart_from_the_plain_count(self):
        count, sites = dylint_ratchet.read(io.StringIO(CLASS_LOG))
        self.assertEqual(count, 2)
        self.assertEqual(
            sites,
            {
                ("SSAOp", "crates/r2ssa/src/semantic/structured.rs"): 1,
                ("Known", "crates/r2engine/src/program/arity.rs"): 1,
            },
        )

    def test_a_class_warning_with_no_site_is_an_error(self):
        with self.assertRaises(ValueError):
            dylint_ratchet.read(io.StringIO("warning: this catch-all answers every `SSAOp` variant\n"))

    def test_the_class_is_held_exactly_per_file(self):
        held = dylint_ratchet.read_class("# comment\nSSAOp crates/a.rs 2\nKnown crates/b.rs 1\n")
        self.assertEqual(dylint_ratchet.class_verdicts(held.copy(), held), [])
        rose = held.copy()
        rose[("SSAOp", "crates/c.rs")] += 1
        self.assertEqual(
            dylint_ratchet.class_verdicts(rose, held),
            ["class sites of `SSAOp` in crates/c.rs rose from 0 to 1"],
        )
        fell = held.copy()
        fell[("SSAOp", "crates/a.rs")] -= 1
        (reason,) = dylint_ratchet.class_verdicts(fell, held)
        self.assertIn("in crates/a.rs fell to 1; lower", reason)

    def test_moving_a_site_between_files_fails_though_the_total_holds(self):
        held = dylint_ratchet.read_class("SSAOp crates/a.rs 1\n")
        moved = dylint_ratchet.read_class("SSAOp crates/b.rs 1\n")
        self.assertEqual(len(dylint_ratchet.class_verdicts(moved, held)), 2)

    def test_the_committed_class_baseline_parses_sorted_with_no_zero_rows(self):
        text = dylint_ratchet.CLASS_BASELINE.read_text()
        rows = [line.split() for line in text.splitlines() if line and not line.startswith("#")]
        self.assertEqual(rows, sorted(rows, key=lambda row: (row[0], row[1])))
        self.assertTrue(all(int(row[2]) > 0 for row in rows))
        self.assertEqual(len({(row[0], row[1]) for row in rows}), len(rows))


class VerdictTests(unittest.TestCase):
    def test_the_count_is_held_exactly(self):
        self.assertIsNone(dylint_ratchet.verdict(5, 5))
        self.assertIn("rose from 5 to 6", dylint_ratchet.verdict(6, 5))
        self.assertIn("fell to 4; lower", dylint_ratchet.verdict(4, 5))

    def test_the_script_exits_by_the_verdict(self):
        script = pathlib.Path(dylint_ratchet.__file__)
        baseline = dylint_ratchet.BASELINE
        held = int(baseline.read_text().strip())
        with tempfile.TemporaryDirectory() as tmp:
            empty = pathlib.Path(tmp) / "class.txt"
            empty.write_text("")
            for count, code in [(held, 0), (held + 1, 1)] + ([(held - 1, 1)] if held else []):
                log = f"warning: `c` (lib) generated {count} warnings\n" if count else ""
                env = {"PATH": "/usr/bin:/bin"}
                out = subprocess.run(
                    [sys.executable, str(script), "--class-baseline", str(empty)],
                    input=log.encode(),
                    capture_output=True,
                    env=env,
                )
                self.assertEqual(out.returncode, code, out.stderr)
                self.assertIn(f"Dylint warnings: {count} (baseline {held})", out.stdout.decode())

    def test_the_script_fails_on_a_class_site_the_baseline_does_not_hold(self):
        script = pathlib.Path(dylint_ratchet.__file__)
        held = int(dylint_ratchet.BASELINE.read_text().strip())
        with tempfile.TemporaryDirectory() as tmp:
            empty = pathlib.Path(tmp) / "class.txt"
            empty.write_text("")
            log = (
                "warning: this catch-all answers every `SSAOp` variant\n"
                "  --> crates/r2ssa/src/x.rs:1:1\n"
                f"warning: `c` (lib) generated {held + 1} warnings\n"
            )
            out = subprocess.run(
                [sys.executable, str(script), "--class-baseline", str(empty)],
                input=log.encode(),
                capture_output=True,
                env={"PATH": "/usr/bin:/bin"},
            )
            self.assertEqual(out.returncode, 1, out.stderr)
            self.assertIn("rose from 0 to 1", out.stderr.decode())
            self.assertIn(f"Dylint warnings: {held} (baseline {held})", out.stdout.decode())


if __name__ == "__main__":
    unittest.main()
