#!/usr/bin/env python3
"""Unit tests for the Dylint warning ratchet. Pure Python; the last test reads the repository."""

from __future__ import annotations

import io
import pathlib
import subprocess
import sys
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


class VerdictTests(unittest.TestCase):
    def test_the_count_is_held_exactly(self):
        self.assertIsNone(dylint_ratchet.verdict(5, 5))
        self.assertIn("rose from 5 to 6", dylint_ratchet.verdict(6, 5))
        self.assertIn("fell to 4; lower", dylint_ratchet.verdict(4, 5))

    def test_the_script_exits_by_the_verdict(self):
        script = pathlib.Path(dylint_ratchet.__file__)
        baseline = dylint_ratchet.BASELINE
        held = int(baseline.read_text().strip())
        for count, code in [(held, 0), (held + 1, 1)] + ([(held - 1, 1)] if held else []):
            log = f"warning: `c` (lib) generated {count} warnings\n" if count else ""
            env = {"PATH": "/usr/bin:/bin"}
            out = subprocess.run(
                [sys.executable, str(script)], input=log.encode(), capture_output=True, env=env
            )
            self.assertEqual(out.returncode, code, out.stderr)
            self.assertIn(f"Dylint warnings: {count} (baseline {held})", out.stdout.decode())


if __name__ == "__main__":
    unittest.main()
