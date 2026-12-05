#!/usr/bin/env python3
"""Unit tests for the scaling bench's arithmetic and generators (ROADMAP D404). No binary runs."""

from __future__ import annotations

import io
import subprocess
import sys
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scaling  # noqa: E402


class Instructions(unittest.TestCase):
    def test_valgrind_failure_reports_its_diagnostic(self) -> None:
        failed = subprocess.CompletedProcess(["valgrind"], 127, stderr="loader failed\n")
        stderr = io.StringIO()
        with patch.object(scaling.subprocess, "run", return_value=failed), redirect_stderr(stderr):
            with self.assertRaises(subprocess.CalledProcessError):
                scaling.instructions("r2s", "input", "0x10", "/tmp")
        self.assertEqual(stderr.getvalue(), "loader failed\n")


class Growth(unittest.TestCase):
    def test_a_linear_pass_reads_two_and_a_quadratic_four(self) -> None:
        fixed = 1_000_000_000
        self.assertEqual(scaling.growth(fixed, fixed + 5_000, fixed + 10_000), 2.0)
        self.assertEqual(scaling.growth(fixed, fixed + 5_000, fixed + 20_000), 4.0)

    def test_the_fixed_cost_hides_no_quadratic(self) -> None:
        # Ir(N) and Ir(2N) alone read 1.000015 here; less Ir(0) they read 4.
        fixed = 1_000_000_000
        self.assertGreater(scaling.growth(fixed, fixed + 5_000, fixed + 20_000), scaling.BUDGET)

    def test_a_size_that_costs_nothing_is_refused(self) -> None:
        self.assertIsNone(scaling.growth(10, 10, 12))
        self.assertIn("does not reach", scaling.verdict("d", None, 2.3, {}))


class Verdict(unittest.TestCase):
    def test_over_budget_fails_unless_open(self) -> None:
        self.assertIn("above 2.3", scaling.verdict("d", 3.9, 2.3, {}))
        self.assertIsNone(scaling.verdict("d", 3.9, 2.3, {"d": ("D397", None)}))

    def test_an_open_dimension_that_holds_fails_until_its_entry_goes(self) -> None:
        self.assertIn("delete its OPEN entry (D397)", scaling.verdict("d", 2.0, 2.3, {"d": ("D397", None)}))
        self.assertIsNone(scaling.verdict("d", 2.0, 2.3, {}))

    def test_a_held_dimension_fails_above_its_pin_and_passes_at_or_below_it(self) -> None:
        held = {"d": ("D443", 2.192)}
        self.assertIsNone(scaling.verdict("d", 2.192, 2.05, held))
        self.assertIsNone(scaling.verdict("d", 2.100, 2.05, held))
        self.assertIn("a new superlinear term", scaling.verdict("d", 2.647, 2.05, held))
        self.assertIn("delete its OPEN entry (D443)", scaling.verdict("d", 2.0, 2.05, held))


class Sites(unittest.TestCase):
    def test_a_site_that_quadruples_is_named_and_a_linear_one_is_not(self) -> None:
        fixed = {"a.rs:1": 10, "b.rs:2": 10}
        one = {"a.rs:1": 10 + 512 * 512, "b.rs:2": 10 + 4 * 512, "c.rs:3": 3}
        two = {"a.rs:1": 10 + 1024 * 1024, "b.rs:2": 10 + 4 * 1024, "c.rs:3": 30}
        grown = scaling.superlinear(512, fixed, one, two)
        self.assertEqual([site for site, _ in grown], ["a.rs:1"])

    def test_an_open_dimension_fails_on_a_site_its_row_does_not_own(self) -> None:
        grown = [("own.rs:7", "own.rs:7 4x"), ("new.rs:9", "new.rs:9 4x")]
        failed = scaling.unowned("d", grown, {"d": ("D1", None)}, {"D1": ("own.rs",)})
        self.assertEqual(len(failed), 1)
        self.assertIn("new.rs:9", failed[0])
        self.assertEqual(len(scaling.unowned("e", grown[:1], {}, {})), 1)

    def test_every_open_dimension_is_a_dimension_its_row_owns(self) -> None:
        for rows in (scaling.OPEN, scaling.SCAN_OPEN):
            self.assertLessEqual(set(rows), set(scaling.DIMENSIONS))
            for owner, held in rows.values():
                self.assertRegex(owner, r"^D\d+$")
                self.assertTrue(held is None or held > 2.0, owner)
        self.assertLessEqual(set(scaling.OPEN_SITES), {owner for owner, _ in scaling.SCAN_OPEN.values()})


class Generators(unittest.TestCase):
    def test_each_dimension_grows_its_source_with_n(self) -> None:
        for name, generate in scaling.DIMENSIONS.items():
            sizes = [len(generate(n)[1]) for n in (0, 8, 16)]
            self.assertLess(sizes[0], sizes[1], name)
            self.assertLess(sizes[1], sizes[2], name)
            self.assertIn(generate(8)[0], ("s", "c"), name)

    def test_the_rmw_dimension_writes_one_round_trip_per_slot_of_an_escaped_frame(self) -> None:
        kind, source = scaling.rmw_round_trips(4)
        self.assertEqual(kind, "s")
        self.assertEqual(source.count("orq $0, "), 4)
        self.assertIn("sub $40, %rsp\n    mov %rsp, %rdi\n    call g\n", source)
        self.assertIn("orq $0, 24(%rsp)\n", source)

    def test_the_sources_are_deterministic(self) -> None:
        for name, generate in scaling.DIMENSIONS.items():
            self.assertEqual(generate(16), generate(16), name)


if __name__ == "__main__":
    unittest.main()
