#!/usr/bin/env python3
"""Unit tests for the census's residual-site check on renderings the staged pipeline printed.

Pure Python; no binary runs.
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import census  # noqa: E402

# A file `contain` reads as a binary: ELF's magic, whatever its name or mode.
ELF = b"\x7fELF"

def sited(residual, sites, marked=None, unaccounted=0):
    """A `pddj` record whose ledger counts `residual` and lists `sites` residual sites."""
    return {"verdict": {"marked": sites if marked is None else marked}, "refused": None,
            "proof": {"residual": residual, "unaccounted": unaccounted},
            "residuals": [{"site": n + 1} for n in range(sites)]}


REFUSED = """/* r2sleigh refused sum_array: native effect obligations refused: 0 refused, 10 unaccounted (live-value-producer at 0x11e0:op:24), 0 conflicts */
"""


class ResidualSites(unittest.TestCase):
    def test_a_counted_residual_without_a_site_is_a_mismatch(self) -> None:
        # RISC-V `shape_call_chain` before the frame-setup fact: two prologue adds counted, no site.
        self.assertEqual(census.site_mismatches(sited(2, 0)), ["2 residual, no site"])

    def test_each_site_the_record_lists_is_counted(self) -> None:
        self.assertEqual(census.site_mismatches(sited(4, 2)), [])

    def test_an_unaccounted_obligation_is_a_mismatch(self) -> None:
        self.assertEqual(census.site_mismatches(sited(0, 0, unaccounted=2)), ["2 unaccounted"])

    def test_a_marked_count_the_sites_disagree_with_is_a_mismatch(self) -> None:
        self.assertEqual(census.site_mismatches(sited(3, 2, marked=3)), ["3 marked, 2 in the text"])

    def test_a_listing_states_no_verdict_and_is_no_mismatch(self) -> None:
        refused = {"verdict": None, "refused": {"kind": "effects", "reason": REFUSED}, "proof": {}, "residuals": []}
        self.assertEqual(census.site_mismatches(refused), [])

    def test_no_proof_prose_is_parsed(self) -> None:
        # D724: the census reads the typed verdict; no pattern over the proof line is left to drift.
        source = Path(census.__file__).read_text()
        self.assertNotIn("r2dec proof:", source)
        self.assertNotIn("read as residuals", source)


class Counters(unittest.TestCase):
    def test_a_read_owed_to_an_elided_stack_base_is_counted(self) -> None:
        reads = [{"cause": "never-assigned", "name": "RAX_2", "owed": "elided", "elision": "DeadStackBase"},
                 {"cause": "never-assigned", "name": "RCX_3", "owed": "call-gap"},
                 {"cause": "never-assigned", "name": "RDX_1", "owed": "elided", "elision": "UnclaimedCallClobber",
                  "merge": True},
                 {"cause": "held", "name": "RBX"}]
        records = [{"verdict": {"unassigned": reads}}, {"verdict": None}]
        self.assertEqual(census.counted(records), {"certified-elided": 1})
        self.assertEqual(census.owed(records[0])[2], ("elided", "UnclaimedCallClobber", True))
        self.assertEqual(len(census.owed(records[0])), 3)

    def test_the_committed_counters_parse(self) -> None:
        self.assertIn("certified-elided", census.stated_counters())


def fake_r2s(root, answer, status=0):
    """An `r2s` that lists one function at 0x1000 for `afl` and answers a session with `answer`."""
    script = Path(root) / "r2s"
    script.write_text(f"#!/bin/sh\ncase \"$*\" in *afl*) echo '0x1000 1 8 f'; exit 0;; esac\n"
                      f"cat >/dev/null\nprintf '%s' '{answer}'\nexit {status}\n")
    script.chmod(0o755)
    return str(script)


RENDERED = '{"addr": 4096, "refused": null, "proof": {}, "residuals": [], "verdict": {"marked": 0, "unassigned": []}}'
LISTING = ('{"addr": 4096, "refused": {"kind": "architecture", "reason": "no code"}, "proof": {}, '
           '"residuals": [], "verdict": null}')


class SessionRecords(unittest.TestCase):
    def test_a_failed_session_refuses_the_run(self) -> None:
        # Codex on #504: exit 1 after the separator read as a record with no issues, counter 0.
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(SystemExit) as refused:
                census.session_records(Path(root) / "bin", fake_r2s(root, census.RECORD + "\n", 1))
        self.assertIn("exit 1", str(refused.exception.code))

    def test_an_unreadable_record_refuses_the_run(self) -> None:
        for answer in ("", "r2s: nothing mapped", "null", '{"addr": 4096}', RENDERED.replace("4096", "4097"),
                       RENDERED.replace('{"marked": 0, "unassigned": []}', "null")):
            with self.subTest(answer=answer), tempfile.TemporaryDirectory() as root:
                with self.assertRaises(SystemExit) as refused:
                    census.session_records(Path(root) / "bin", fake_r2s(root, f"{census.RECORD}\n{answer}"))
                self.assertIn("unreadable pddj record", str(refused.exception.code))

    def test_a_typed_refusal_and_a_rendering_are_records(self) -> None:
        for answer in (RENDERED, LISTING):
            with self.subTest(answer=answer), tempfile.TemporaryDirectory() as root:
                records = census.session_records(Path(root) / "bin", fake_r2s(root, f"{census.RECORD}\n{answer}"))
                self.assertEqual(census.counted(records.values()), {"certified-elided": 0})


def floored(address, at_least, *causes):
    """A rendered `pddj` record whose arity is a floor of `at_least` for `causes`."""
    return {"addr": address, "refused": None, "proof": {}, "residuals": [],
            "verdict": {"marked": 0, "arity": {"parameters": at_least, "unclassed": None,
                                               "floor": {"at_least": at_least, "causes": list(causes)}}}}


def exact(address, parameters):
    return {"addr": address, "refused": None, "proof": {}, "residuals": [],
            "verdict": {"marked": 0, "arity": {"parameters": parameters, "floor": None, "unclassed": None}}}


def handed(entry):
    return {"HandedOn": {"Floor": entry}}


class Floors(unittest.TestCase):
    def records(self):
        # 0x10 -> 0x20 -> 0x30 (a jump the walk did not follow); 0x40 <-> 0x50, a hand-on cycle alone;
        # 0x60 hands on to 0x70, a variadic body exact by its own record; 0x80 is refused.
        return {f"{r['addr']:#010x}": r for r in (
            floored(0x10, 1, handed(0x20)), floored(0x20, 1, handed(0x30), {"HandedOn": "Indirect"}),
            floored(0x30, 2, "UnresolvedTransfer"), floored(0x40, 0, handed(0x50)),
            floored(0x50, 0, handed(0x40)), floored(0x60, 1, handed(0x70), {"Unplaced": "Aggregate"}),
            exact(0x70, 1), {"addr": 0x80, "refused": {"kind": "effects"}, "proof": {}, "residuals": [],
                             "verdict": None})}

    def test_a_floor_roots_where_its_hand_on_chain_meets_another_cause(self) -> None:
        rows = census.floor_rows(self.records())
        self.assertEqual(rows["root UnresolvedTransfer"], 3)
        self.assertEqual(rows["root HandedOn/Indirect"], 2)
        self.assertEqual(rows["root HandedOn/Floor:exact"], 1)
        self.assertEqual(rows["root Unplaced/Aggregate"], 1)
        self.assertEqual(rows["reach 0x30"], 3)
        self.assertEqual(rows["reach 0x20"], 2)

    def test_a_hand_on_cycle_alone_is_rootless(self) -> None:
        self.assertEqual(census.floor_rows(self.records())["rootless"], 2)

    def test_the_rows_count_each_arity_once_in_a_stated_order(self) -> None:
        rows = census.floor_rows(self.records())
        self.assertEqual(list(rows)[:7], ["functions", "exact", "floor", "unclassed", "at-least",
                                          "refused effects", "cause HandedOn/Floor"])
        self.assertEqual((rows["functions"], rows["exact"], rows["floor"], rows["at-least"]), (8, 1, 6, 5))
        self.assertEqual(rows["cause HandedOn/Floor"], 5)

    def table(self, root, binary):
        table = Path(root) / "floors.txt"
        sha = hashlib.sha256(binary.read_bytes()).hexdigest()
        table.write_text(f"# the table\nbinary bin {binary.name} {sha}\n")
        return table

    def run_floors(self, root, table, bless=False):
        answer = f"{census.RECORD}\n" + json.dumps(floored(0x1000, 1, "UnresolvedTransfer"))
        args = argparse.Namespace(r2s=fake_r2s(root, answer), bins=root, table=table, bless=bless)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            census.floors(args)
        return out.getvalue()

    def test_a_blessed_table_equals_its_rerun_and_a_moved_row_fails(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            binary = Path(root) / "bin.elf"
            binary.write_bytes(ELF)
            table = self.table(root, binary)
            with self.assertRaises(SystemExit):
                self.run_floors(root, table)
            self.run_floors(root, table, bless=True)
            self.assertIn("bin floor 1\nbin unclassed 0\n", table.read_text())
            self.assertTrue(table.read_text().startswith("# the table\n"))
            self.assertNotIn("moved", self.run_floors(root, table))
            table.write_text(table.read_text().replace("bin floor 1", "bin floor 0"))
            with self.assertRaises(SystemExit) as moved:
                self.run_floors(root, table)
            self.assertIn("1 rows moved", str(moved.exception.code))

    def test_other_bytes_than_the_table_states_refuse_the_run(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            binary = Path(root) / "bin.elf"
            binary.write_bytes(ELF)
            table = self.table(root, binary)
            binary.write_bytes(ELF + b"\0")
            with self.assertRaises(SystemExit) as refused:
                self.run_floors(root, table, bless=True)
            self.assertIn("is not the bin the table states", str(refused.exception.code))

    def test_the_committed_table_parses_and_states_the_survey_corpus(self) -> None:
        binaries, rows = census.stated_floors(census.FLOORS)
        self.assertIn("bash", binaries)
        self.assertEqual(set(rows), set(binaries))


class ExponentFit(unittest.TestCase):
    def test_a_power_law_fits_its_exponent(self):
        slope, r2 = census.fit([(n, 3 * n**2) for n in (300, 600, 1200, 5000)])
        self.assertAlmostEqual(slope, 2.0)
        self.assertAlmostEqual(r2, 1.0)

    def test_a_sample_spans_every_size(self):
        rows = [(address, address // 10) for address in range(3000, 13000, 10)]
        picked = census.evenly(rows, 5)
        self.assertEqual(len(picked), 5)
        self.assertEqual(min(n for _, n in picked), 300)
        self.assertEqual(max(n for _, n in picked), 1299)



class HeapSites(unittest.TestCase):
    def test_a_site_is_its_first_two_project_frames_past_the_allocator(self):
        profile = {
            "ftbl": ["[root]", "0x1: alloc (alloc/src/alloc.rs:95:9)",
                     "0x2: push (r2ssa/src/graph.rs:485:23)", "0x3: seal (src/function/stage.rs:199:25)",
                     "0x4: main (r2s/src/main.rs:47:29)"],
            "pps": [{"gb": 300, "fs": [1, 2, 3, 4]}, {"gb": 0, "fs": [1, 4]}, {"gb": 20, "fs": [1, 2, 3]}],
        }
        sites = census.heap_sites(profile)
        site = "push (r2ssa/src/graph.rs:485:23) <- seal (src/function/stage.rs:199:25)"
        self.assertEqual(sites, {site: 320})


# F1 of crates/r2engine/tests/engine/structure.rs under two write orders: the loop's merge `rax_2` has a gap for
# its entry copy, and one order reads it as a variable in the exit after the loop.
EXIT_INLINED = """
    /* r2dec proof: 3 constructs are marked below; 36 source obligations: 20 rendered, 8 elided, 0 refused, 8 residual; 11 statements rendered; 1 never assigned, read as residuals (RAX_2) */
    {
        r2sleigh_residual_void(1); /* r2dec gap: ValuesNotRendered at 0x1009 (render::values) */
        rdi_1 = arg0;
        for (; ; ) {
            if (c) {
                return (uint64_t)r2sleigh_residual_u64(2);
            } else {
                rax_2 = (uint64_t)((uint64_t)r2sleigh_residual_u64(3) + (uint64_t)1U);
                continue;
            }
        }
        L1:
        {
            return (uint64_t)((uint64_t)rax_2 + (uint64_t)5U);
        }
    }
"""
EXIT_AFTER = EXIT_INLINED.replace("r2sleigh_residual_u64(2)", "rax_2").replace("20 rendered", "22 rendered")


def record(code, **parts):
    unassigned = [{"cause": "never-assigned", "name": "RAX_2", "owed": "merge-copy"}]
    base = {"refused": None, "code": code, "proof": {"total": 36, "residual": 8}, "variables": [], "links": [],
            "verdict": {"marked": 3, "unassigned": unassigned},
            "lines": [{"line": 5, "addrs": [4096]}],
            "residuals": [{"site": 1, "type": "void", "cause": "gap", "gap": "ValuesNotRendered", "callee": None,
                           "reason": None, "line": 5}]}
    return {**base, **parts}


class WriteOrders(unittest.TestCase):
    def test_the_names_read_as_never_assigned_come_from_the_verdict(self) -> None:
        self.assertEqual(census.never_assigned(record(EXIT_INLINED)), ["RAX_2"])
        self.assertEqual(census.never_assigned(record(EXIT_INLINED, verdict={"marked": 3})), [])
        self.assertEqual(census.never_assigned(record(REFUSED, verdict=None)), [])

    def test_statements_are_leaves_without_control_or_site_numbers(self) -> None:
        leaves = census.leaf_statements(EXIT_INLINED)
        self.assertIn("rdi_1 = arg0;", leaves)
        self.assertIn("rax_2 = (uint64_t)((uint64_t)r2sleigh_residual_u64(N) + (uint64_t)1U);", leaves)
        self.assertIn("r2sleigh_residual_void(N); /* r2dec gap: ValuesNotRendered at 0x1009 (render::values) */", leaves)
        self.assertFalse([leaf for leaf in leaves if leaf.startswith(("for", "if", "continue", "L1"))])
        self.assertEqual(census.leaf_statements("L17: ;\nL4:\n    x = 1;\n"), ["x = 1;"])

    def test_a_layout_that_moves_only_control_moves_no_verdict(self) -> None:
        moved = EXIT_INLINED.replace("continue;", "goto L0;").replace("L1:", "L1: L2:")
        self.assertEqual(census.verdict_moves(census.fingerprint(record(EXIT_INLINED)),
                                              census.fingerprint(record(moved))), ([], None))

    def test_a_read_that_turns_from_a_residual_into_a_variable_is_a_moved_verdict(self) -> None:
        moves, refusal = census.verdict_moves(census.fingerprint(record(EXIT_INLINED)),
                                              census.fingerprint(record(EXIT_AFTER)))
        self.assertEqual((moves, refusal), (["statements"], None))

    def test_the_ledger_and_the_residual_sites_are_verdicts(self) -> None:
        natural = census.fingerprint(record(EXIT_INLINED))
        columns = census.fingerprint(record(EXIT_INLINED, proof={"total": 36, "residual": 6}))
        sites = census.fingerprint(record(EXIT_INLINED, lines=[{"line": 5, "addrs": [4100]}]))
        self.assertEqual(census.verdict_moves(natural, columns), (["proof"], None))
        self.assertEqual(census.verdict_moves(natural, sites), (["sites"], None))

    def test_a_selection_the_structurer_chose_differently_is_no_move(self) -> None:
        arms = EXIT_INLINED.replace("rdi_1 = arg0;", "x_1 = 1;\n        x_1 = 2;")
        selected = EXIT_INLINED.replace("rdi_1 = arg0;", "x_1 = c ? 1 : 2;")
        natural, mutant = census.fingerprint(record(arms)), census.fingerprint(record(selected))
        self.assertEqual(census.verdict_moves(natural, mutant), ([], None))
        self.assertNotEqual(natural["statements"], mutant["statements"])

    def test_a_statement_that_is_no_selection_is_a_move(self) -> None:
        other = EXIT_INLINED.replace("rdi_1 = arg0;", "x_1 = 1;\n        y_1 = 2;")
        lone = EXIT_INLINED.replace("rdi_1 = arg0;", "x_1 = c ? 1 : 2;")
        moves = census.verdict_moves(census.fingerprint(record(other)), census.fingerprint(record(lone)))
        self.assertEqual(moves, (["statements"], None))
        # A target assigned on one side only is no selection either.
        gone = census.fingerprint(record(EXIT_INLINED.replace("rdi_1 = arg0;", "")))
        self.assertEqual(census.verdict_moves(census.fingerprint(record(EXIT_INLINED)), gone)[0], ["statements"])

    def test_a_function_refused_under_one_side_only_is_reported_with_the_side(self) -> None:
        refused = census.fingerprint(record(REFUSED, refused={"kind": "rendering", "reason": "control certificate"}))
        natural = census.fingerprint(record(EXIT_INLINED))
        self.assertEqual(census.verdict_moves(natural, refused), ([], "refused only under the mutant"))
        self.assertEqual(census.verdict_moves(refused, natural), ([], "refused only at natural"))
        # No answer (a crash) is no fingerprint, and two of them agree.
        self.assertEqual(census.verdict_moves(natural, None), ([], "refused only under the mutant"))
        self.assertEqual(census.verdict_moves(None, natural), ([], "refused only at natural"))
        self.assertEqual(census.verdict_moves(None, None), ([], None))

    def test_a_verdict_that_moves_inside_a_refusal_is_a_moved_verdict(self) -> None:
        # ls-toybox 0x5323c: refused the same way, with 214 residual obligations on one side and 216 on the other.
        reason = {"kind": "rendering", "reason": "native effect obligations refused: 0 refused, 1 unaccounted"}
        was = census.fingerprint(record(REFUSED, refused=reason, proof={"total": 1252, "residual": 214}))
        now = census.fingerprint(record(REFUSED, refused=reason, proof={"total": 1252, "residual": 216}))
        self.assertEqual(census.verdict_moves(was, now), (["proof"], None))
        again = census.fingerprint(record(REFUSED, refused=reason, proof={"total": 1252, "residual": 214}))
        self.assertEqual(census.verdict_moves(was, again), ([], None))
        elsewhere = census.fingerprint(record(REFUSED, refused={**reason, "reason": reason["reason"] + " at 0x53748"},
                                              proof={"total": 1252, "residual": 214}))
        self.assertEqual(census.verdict_moves(was, elsewhere), (["refusal"], None))



# Run 43460444577 (Ge's tip 05da11feb against its base): each case's base and head allocation counts.
GE_TIP = {
    "0pack pdd @ 0x0058e3d0": (10_993_000, 11_219_817),
    "0pack pdd @ 0x0062ecf0": (12_322_511, 12_321_097),
    "pumasim pdd @ 0x0023fdf0": (27_296_158, 27_120_506),
    "pumasim pdd @ 0x004baf30": (20_561_863, 21_088_630),
    "pumasim afl": (99_622_591, 108_961_709),
    "0pack afl": (84_175_920, 88_592_097),
    "pumasim session: pdd of 50 functions": (149_880_316, 151_306_743),
}


GE_BASE = "05da11feb" + "0" * 31


class HeapBudget(unittest.TestCase):
    """A heap peak past 1.05 x the base fails unless a cause line names it, as allocations do."""

    def test_a_heap_rise_fails_without_a_line_and_stands_on_one(self) -> None:
        case = "pumasim session: pdd of 50 functions"
        rise = census.counted_rise("heap", case, 263.1, 291.7, 1.05, {}, GE_BASE)
        self.assertIn("263.1 MB -> 291.7 MB (1.1087x", rise)
        self.assertIn(f"`heap | {case} | {GE_BASE} | 1.1087 | Dnnn |", rise)
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as ledger:
            ledger.write(f"heap | {case} | {GE_BASE} | 1.1087 | D773 | the reference index\n")
        entries = census.causes(ledger.name)
        Path(ledger.name).unlink()
        self.assertIsNone(census.counted_rise("heap", case, 263.1, 291.7, 1.05, entries, GE_BASE))
        self.assertTrue(census.counted_rise("heap", case, 263.1, 292.0, 1.05, entries, GE_BASE))


class CountedBudget(unittest.TestCase):
    """D401: an allocation rise past 1.02 x the base fails unless a cause line names it."""

    def failing(self, entries, commit=GE_BASE):
        return sorted(case for case, (base, head) in GE_TIP.items()
                      if census.counted_rise("allocations", case, base, head, 1.02, entries, commit))

    def test_ge_tip_fails_the_budget_on_four_cases(self) -> None:
        # 1.3 passed all seven; 1.02 fails afl twice, 0x4baf30 at 1.0256 and 0x58e3d0 at 1.0206.
        self.assertEqual(self.failing({}), ["0pack afl", "0pack pdd @ 0x0058e3d0",
                                            "pumasim afl", "pumasim pdd @ 0x004baf30"])

    def test_the_message_prints_the_ratio_to_four_places(self) -> None:
        base, head = GE_TIP["0pack pdd @ 0x0058e3d0"]
        rise = census.counted_rise("allocations", "0pack pdd @ 0x0058e3d0", base, head, 1.02, {}, GE_BASE)
        self.assertIn("1.0206x", rise)
        self.assertIn(f"| {GE_BASE} | 1.0206 | Dnnn |", rise)

    def test_a_cause_line_for_the_base_commit_lets_the_rise_stand(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as ledger:
            ledger.write(f"# header\nallocations | pumasim afl | {GE_BASE} | 1.0937 | D367 | dispatch rounds\n")
        entries = census.causes(ledger.name)
        self.assertNotIn("pumasim afl", self.failing(entries))
        self.assertEqual(len(self.failing(entries)), 3)

    def test_a_cause_line_excuses_no_other_base_and_no_higher_head(self) -> None:
        entries = {("allocations", "pumasim afl", GE_BASE): ("1.0937", "D367", "x")}
        self.assertIn("pumasim afl", self.failing(entries, "1" * 40))
        self.assertIn("pumasim afl", self.failing(entries, None))
        entries = {("allocations", "pumasim afl", GE_BASE): ("1.0936", "D367", "x")}
        self.assertIn("pumasim afl", self.failing(entries))

    def test_a_cause_line_without_a_row_or_a_full_commit_is_refused(self) -> None:
        for line in ("allocations | pumasim afl | " + "a" * 40 + " | 1.0200 | because | slower\n",
                     "allocations | pumasim afl | 05da11feb | 1.0200 | D367 | slower\n",
                     "allocations | pumasim afl | " + "a" * 40 + " | 1.02 | D367 | slower\n"):
            with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as ledger:
                ledger.write(line)
            with self.assertRaises(SystemExit):
                census.causes(ledger.name)

    def test_the_budget_compares_the_unrounded_ratio(self) -> None:
        # 1.01004 prints 1.0100, and still fails a 1.01 budget with no line.
        self.assertTrue(census.counted_rise("instructions", "c", 100_000, 101_004, 1.01, {}, GE_BASE))

    def test_the_committed_ledger_parses(self) -> None:
        census.causes()


class Twins(unittest.TestCase):
    """D573: a cold case whose answer is its base's `aa; X` is timed and counted against that twin."""

    def ledger(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as ledger:
            ledger.write(text)
        return census.causes(ledger.name)

    def test_a_twin_line_runs_the_base_with_its_prefix_for_its_base_commit_only(self) -> None:
        entries = self.ledger(f"twin | pumasim pdd @ 0x0023fdf0 | {GE_BASE} | aa | D573 | one world\n")
        case, command = "pumasim pdd @ 0x0023fdf0", "pdd @ 0x0023fdf0"
        self.assertEqual(census.twinned(case, command, entries, GE_BASE), "aa; pdd @ 0x0023fdf0")
        self.assertEqual(census.twinned(case, command, entries, "1" * 40), command)
        self.assertEqual(census.twinned("0pack afl", "afl", entries, GE_BASE), "afl")

    def test_a_twin_line_raises_no_ceiling(self) -> None:
        entries = self.ledger(f"twin | pumasim pdd @ 0x0023fdf0 | {GE_BASE} | aa | D573 | one world\n")
        rise = census.counted_rise("instructions", "pumasim pdd @ 0x0023fdf0", 100, 102, 1.01, entries, GE_BASE)
        self.assertIn("1.0200x", rise)

    def test_a_twin_line_without_a_row_or_a_prefix_is_refused(self) -> None:
        for line in (f"twin | pumasim afl | {GE_BASE} | aa | because | x\n",
                     f"twin | pumasim afl | {GE_BASE} |  | D573 | x\n"):
            with self.assertRaises(SystemExit):
                self.ledger(line)


class CountedInstructions(unittest.TestCase):
    """D343: D365's adaef5bf0 against its parent, cold pumasim 0x23fdf0 under qemu-x86_64 (contabo)."""

    def test_d365_fails_the_one_percent_budget(self) -> None:
        rise = census.counted_rise("instructions", "pumasim pdd @ 0x0023fdf0", 21_615_983_388,
                                   23_071_247_954, 1.01, {}, None)
        self.assertIn("1.0673x", rise)


# PR #400's Timing vs Base jobs: base 40a7c7a71 and head counted per case under qemu (D343, D439).
RD4 = "40a7c7a71151e467b8114d782000999309c7e2bb"
JOBS = {
    132482923116: {"pumasim pdd @ 0x0023fdf0": (35_758_717_272, 37_546_906_334),
                   "0pack pdd @ 0x0062ecf0": (17_307_349_901, 19_882_688_789),
                   "bash aa; pdd @ 0x2e630": (15_554_546_857, 15_557_580_963),
                   "pumasim aa; pdd @ 0x3b6b20": (86_104_984_148, 86_127_708_973)},
    132493916374: {"pumasim pdd @ 0x0023fdf0": (35_758_995_278, 37_272_035_166),
                   "0pack pdd @ 0x0062ecf0": (17_307_492_621, 18_345_799_614),
                   "bash aa; pdd @ 0x2e630": (15_554_596_351, 15_568_923_175),
                   "pumasim aa; pdd @ 0x3b6b20": (86_105_314_655, 86_179_186_279)},
    132502715752: {"pumasim pdd @ 0x0023fdf0": (35_758_717_317, 37_272_337_342),
                   "0pack pdd @ 0x0062ecf0": (17_307_345_834, 18_345_932_264),
                   "bash aa; pdd @ 0x2e630": (15_554_549_580, 15_568_983_286),
                   "pumasim aa; pdd @ 0x3b6b20": (86_105_036_389, 86_179_639_047)},
}


class CountedNoise(unittest.TestCase):
    """D439: one cause line per case binds every job that counts the base commit, whatever its noise."""

    def failing(self, job, commit=RD4):
        entries = census.causes()
        return sorted(case for case, (base, head) in JOBS[job].items()
                      if census.counted_rise("instructions", case, base, head, 1.01, entries, commit))

    def test_the_two_jobs_with_equal_head_allocations_pass(self) -> None:
        self.assertEqual(self.failing(132493916374), [])
        self.assertEqual(self.failing(132502715752), [])

    def test_the_earlier_head_fails_both_lines(self) -> None:
        self.assertEqual(self.failing(132482923116), ["0pack pdd @ 0x0062ecf0", "pumasim pdd @ 0x0023fdf0"])

    def test_another_base_commit_binds_no_line(self) -> None:
        self.assertEqual(len(self.failing(132493916374, "0" * 40)), 2)

    def replay(self, job):
        """count_cases over JOBS[job], each process's count read from the job instead of qemu."""
        counts = {tuple(case.split(" ", 1)): pair for case, pair in JOBS[job].items()}
        seen = collections.Counter()

        def counted(qemu, plugin, binary, command, executable, workdir):
            seen[(binary.name, command, executable)] += 1
            base, head = counts[(binary.name, command)]
            return base if executable.endswith("base") else head

        cases = [tuple(case.split(" ", 1)) for case in JOBS[job]]
        with tempfile.TemporaryDirectory() as root:
            for name in {name for name, _ in cases}:
                (Path(root) / name).write_bytes(b"")
            for side in ("base", "head"):
                (Path(root) / side).write_bytes(side.encode())
            args = argparse.Namespace(bins=root, r2s=[f"{root}/base", f"{root}/head"], qemu="qemu", runs=1,
                                      budget=1.01, causes=str(census.CAUSES), base_commit=RD4, only=None, skip=None)
            out = io.StringIO()
            with mock.patch.object(census, "COUNTED", cases), \
                    mock.patch.object(census, "qemu_plugin", return_value="plugin"), \
                    mock.patch.object(census, "guest_instructions", counted), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                try:
                    census.count_cases(args)
                    status = 0
                except SystemExit as exit:
                    status = exit.code
        return status, out.getvalue(), seen

    def test_count_replays_each_job_with_the_base_counted_twice(self) -> None:
        for job, expected in ((132493916374, 0), (132502715752, 0), (132482923116, 1)):
            status, out, seen = self.replay(job)
            self.assertEqual(status, expected, job)
            self.assertIn("| pumasim pdd @ 0x0023fdf0 | 35,7", out)
            self.assertIn("| +0 |", out)
            self.assertEqual(sorted(set(seen.values())), [1, 2])
        self.assertIn(f"| base | {hashlib.sha256(b'base').hexdigest()} |", out)

    def test_a_counted_process_sees_only_the_fixed_environment(self) -> None:
        def plugin_writes(*_, **__):
            (Path(workdir) / "count").write_text("7")
            return argparse.Namespace(returncode=0)

        with tempfile.TemporaryDirectory() as workdir, mock.patch.dict(census.os.environ, {"X": "1"}), \
                mock.patch.object(census, "states_threads", return_value=True), \
                mock.patch.object(census.subprocess, "run", side_effect=plugin_writes) as run:
            self.assertEqual(census.guest_instructions("q", "p", Path("b"), "pdd", "r2s", workdir), 7)
        # Counted at W = 1, whatever the build's default width (D690, OR3).
        self.assertEqual(run.call_args.args[0][3:], ["r2s", "-e", "anal.threads=1", "-q", "-c", "pdd", "b"])
        env = run.call_args.kwargs["env"]
        self.assertEqual(env, census.COUNT_ENV)
        self.assertTrue(all(key in ("PATH", "LC_ALL") or key.startswith("MIMALLOC_") for key in env))


class TimedCases(unittest.TestCase):
    """D402: the chain's analysed cases are timed, and a missing binary fails the run."""

    def test_the_analysed_cases_are_timed_and_counted(self) -> None:
        for case in (("pumasim", "aa; pdd @ 0x3b6b20"), ("bash", "aa; pdd @ 0x2e630")):
            self.assertIn(case, census.TIMED)
            self.assertIn(case, census.COUNTED)

    def test_d690s_four_cold_cases_are_timed_counted_and_held(self) -> None:
        self.assertEqual(census.COLD, [("vim", "afi; pdd @ 0x1d52a0"), ("pumasim", "pdd @ 0x0023fdf0"),
                                       ("0pack", "pdd @ 0x0062ecf0"), ("bash", "pdf @ 0x1e1d0")])
        held = {line.split(" | ")[0] for line in census.STATS.read_text().splitlines() if not line.startswith("#")}
        for name, command in census.COLD:
            self.assertIn((name, command), census.TIMED)
            self.assertIn((name, command), census.COUNTED)
            self.assertIn(f"{name} {command}", held)

    def test_a_missing_binary_fails(self) -> None:
        with tempfile.TemporaryDirectory() as empty:
            args = argparse.Namespace(bins=empty, r2s=["/nonexistent", "/nonexistent"], runs=1,
                                      count_r2s=None, budget=1.3, rss_bound=census.RSS_BOUND, alloc_budget=1.02,
                                      heap_budget=1.05, causes=str(census.CAUSES), base_commit=None,
                                      threads=census.PINNED_W, only=None)
            with self.assertRaises(SystemExit):
                census.time_cases(args)

    def test_a_run_that_fails_is_no_measurement(self) -> None:
        with mock.patch.object(census, "states_threads", return_value=False), \
                self.assertRaises(SystemExit) as failed:
            census.measured(Path("/bin/true"), "pdd", "/bin/false")
        self.assertIn("exited 1", str(failed.exception))


class PinnedWidth(unittest.TestCase):
    """D690: W reaches r2s as `anal.threads` wherever the build states it (D695), else W is 1."""

    def setUp(self) -> None:
        census.states_threads.cache_clear()
        self.addCleanup(census.states_threads.cache_clear)

    def probe(self, returncode, stderr=""):
        done = argparse.Namespace(returncode=returncode, stderr=stderr)
        with mock.patch.object(census.subprocess, "run", return_value=done) as run:
            states = census.states_threads("r2s", Path("b"))
        self.assertEqual(run.call_args.args[0], ["r2s", "-e", "anal.threads=1", "-q", "-c", "", "b"])
        return states

    def test_a_build_without_the_key_runs_at_one_with_no_flag(self) -> None:
        self.assertFalse(self.probe(1, "r2s: Invalid config key anal.threads\n"))
        with mock.patch.object(census, "states_threads", return_value=False):
            self.assertEqual(census.invocation("r2s", Path("b"), "pdd", 64), (["r2s", "-q", "-c", "pdd", "b"], 1))

    def test_a_build_with_the_key_is_pinned_at_every_w_one_included(self) -> None:
        self.assertTrue(self.probe(0))
        with mock.patch.object(census, "states_threads", return_value=True):
            for w in (1, 64):
                argv, width = census.invocation("r2s", Path("b"), "pdd", w)
                self.assertEqual((argv[1:3], width), (["-e", f"anal.threads={w}"], w))

    def test_a_probe_that_fails_otherwise_stops_the_run(self) -> None:
        with self.assertRaises(SystemExit):
            self.probe(1, "r2s: unrecognised binary: Could not read file magic\n")

    def stats(self, at_width, threads):
        """`stats` over one case whose counts at each W are `at_width[W]`, against a baseline of W = 1's."""
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "bash").write_bytes(b"")
            baseline = Path(root) / "baseline.txt"
            baseline.write_text("".join(f"bash pdf @ 0x1e1d0 | {stat} | {count}\n"
                                        for stat, count in at_width[1].items()))
            args = argparse.Namespace(bins=root, r2s="r2s", baseline=str(baseline), bless=False,
                                      witness=False, threads=threads)
            err = io.StringIO()
            with mock.patch.object(census, "TIMED", [("bash", "pdf @ 0x1e1d0")]), \
                    mock.patch.object(census, "states_threads", return_value=True), \
                    mock.patch.object(census, "stats_of", lambda b, c, e, w: at_width[w]), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                try:
                    census.stats_cases(args)
                    return 0, err.getvalue()
                except SystemExit as exit:
                    return exit.code, err.getvalue()

    def test_a_count_that_moves_with_w_fails(self) -> None:
        held = {"resolved.computed": 618, "frames_built": 9}
        self.assertEqual(self.stats({1: held, 64: held}, [1, 64]), (0, ""))
        status, err = self.stats({1: held, 64: {**held, "resolved.computed": 619}}, [1, 64])
        self.assertEqual((status, err.strip()), (1, "W = 64: bash pdf @ 0x1e1d0: resolved.computed 618 -> 619"))

    def test_a_w_asked_that_the_build_lacks_is_said(self) -> None:
        held = {"resolved.computed": 618}
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "bash").write_bytes(b"")
            baseline = Path(root) / "baseline.txt"
            baseline.write_text("bash pdf @ 0x1e1d0 | resolved.computed | 618\n")
            args = argparse.Namespace(bins=root, r2s="r2s", baseline=str(baseline), bless=False,
                                      witness=False, threads=[1, 64])
            with mock.patch.object(census, "TIMED", [("bash", "pdf @ 0x1e1d0")]), \
                    mock.patch.object(census, "states_threads", return_value=False), \
                    mock.patch.object(census, "stats_of", lambda b, c, e, w: held), \
                    contextlib.redirect_stdout(out):
                census.stats_cases(args)
        self.assertIn("states no anal.threads, so W = [64] is counted at W = 1", out.getvalue())

    def timed(self, states, rss):
        """`time` over one case: base and head reach W where `states[side]` holds, and each run's
        peak RSS is `rss(side, W)`. Returns the exit status, every run as (side, W) and the table."""
        sides = {"base-r2s": "base", "head-r2s": "head"}
        runs = []

        def measured(binary, command, executable, threads=1):
            runs.append((sides[executable], threads))
            return 1.0, rss(sides[executable], threads), "same", None, None

        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "bash").write_bytes(b"")
            args = argparse.Namespace(bins=root, r2s=list(sides), runs=1, count_r2s=None, budget=1.3,
                                      rss_bound=census.RSS_BOUND, alloc_budget=1.02, heap_budget=1.05,
                                      causes=str(census.CAUSES), base_commit=None, threads=64, only=None)
            out = io.StringIO()
            with mock.patch.object(census, "TIMED", [("bash", "pdf @ 0x1e1d0")]), \
                    mock.patch.object(census, "states_threads", lambda e, b: states[sides[e]]), \
                    mock.patch.object(census, "measured", measured), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                try:
                    census.time_cases(args)
                    status = 0
                except SystemExit as exit:
                    status = exit.code
        return status, runs, out.getvalue()

    def test_sides_at_different_w_are_graded_at_one_and_the_lone_w_is_shown(self) -> None:
        # D695's own change: the head states the key, the base does not; the pool's RSS is no rise.
        status, runs, table = self.timed({"base": False, "head": True},
                                         lambda side, w: 100.0 if w == 1 else 400.0)
        self.assertEqual((status, runs), (0, [("base", 1), ("head", 1), ("head", 64)]))
        self.assertIn("| bash pdf @ 0x1e1d0 | 1 |", table)
        self.assertIn("head alone, ungraded | 64 |", table)
        # Graded at W = 1, the row is held to W = 1's bound.
        risen = self.timed({"base": False, "head": True}, lambda side, w: 115.0 if (side, w) == ("head", 1) else 100.0)
        self.assertEqual(risen[0], 1)

    def test_both_sides_at_the_pinned_w_grade_rss_at_one_too(self) -> None:
        status, runs, table = self.timed({"base": True, "head": True}, lambda side, w: 100.0)
        self.assertEqual((status, runs), (0, [("base", 64), ("head", 64), ("base", 1), ("head", 1)]))
        self.assertIn("| bash pdf @ 0x1e1d0 | 64 |", table)
        risen = self.timed({"base": True, "head": True},
                           lambda side, w: 100.0 * (census.SINGLE_RSS_BOUND + 0.01) if (side, w) == ("head", 1)
                           else 100.0)
        self.assertEqual(risen[0], 1)

    def test_only_selects_a_binarys_cases(self) -> None:
        cases = [("vim", "afi"), ("bash", "pdf"), ("vim", "pdd")]
        self.assertEqual(census.selected(cases, ["vim"]), [("vim", "afi"), ("vim", "pdd")])
        self.assertEqual(census.selected(cases, None), cases)
        self.assertEqual(census.selected(cases, None, ["vim"]), [("bash", "pdf")])


class HeapGates(unittest.TestCase):
    """D783: the heap peak grades memory; peak RSS, which wobbles at one heap, fails only past its
    width's bound: RSS_BOUND at the pinned W, SINGLE_RSS_BOUND at W = 1."""

    def timed(self, rss, heap, single=(170.0, 170.0), allocations=(1_000, 1_000)):
        """`time` over bash's cold case with peak RSS `rss` at the pinned W, `single` at W = 1 and `heap`,
        each (base, head) MB: the exit status and stderr."""
        sides = {"base": 0, "head": 1, "base-count": 0, "head-count": 1}

        def measured(binary, command, executable, threads=1):
            side = sides[executable]
            counted = executable.endswith("-count")
            return (1.0, (single if threads == 1 else rss)[side], "same",
                    allocations[side] if counted else None, heap[side] if counted else None)

        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "bash").write_bytes(b"")
            for executable in sides:
                (Path(root) / executable).write_bytes(b"")
            args = argparse.Namespace(bins=root, r2s=["base", "head"], runs=1,
                                      count_r2s=[str(Path(root) / "base-count"), str(Path(root) / "head-count")],
                                      budget=1.3, rss_bound=census.RSS_BOUND, alloc_budget=1.02, heap_budget=1.05,
                                      causes=str(census.CAUSES), base_commit=None, threads=64, only=None)
            sides = {**sides, **{str(Path(root) / name): sides[name] for name in ("base-count", "head-count")}}
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(census, "TIMED", [("bash", "pdf @ 0x1e1d0")]), \
                    mock.patch.object(census, "states_threads", return_value=True), \
                    mock.patch.object(census, "measured", measured), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    census.time_cases(args)
                    status = 0
                except SystemExit as exit:
                    status = exit.code
        self.assertIn(f"fails only past {census.RSS_BOUND}x at the pinned W, {census.SINGLE_RSS_BOUND}x at W = 1",
                      out.getvalue())
        return status, err.getvalue()

    def test_a_heap_growth_fails_at_flat_rss(self) -> None:
        status, err = self.timed(rss=(170.0, 170.0), heap=(120.0, 132.0))
        self.assertEqual(status, 1)
        self.assertIn("bash pdf @ 0x1e1d0: heap 120.0 MB -> 132.0 MB (1.1000x, budget 1.05)", err)
        self.assertNotIn("peak RSS", err)

    def test_453s_rss_wobble_at_the_pinned_w_and_one_heap_passes(self) -> None:
        # #453: 1.15x then 1.04x of the base's peak RSS at identical heap and allocation counts.
        for wobble in (1.15, 1.04):
            self.assertEqual(self.timed(rss=(170.0, 170.0 * wobble), heap=(120.0, 120.0)), (0, ""))

    def test_an_rss_rise_past_the_bound_at_the_pinned_w_fails_at_one_heap(self) -> None:
        status, err = self.timed(rss=(170.0, 170.0 * (census.RSS_BOUND + 0.01)), heap=(120.0, 120.0))
        self.assertEqual(status, 1)
        self.assertIn(f"bound {census.RSS_BOUND}", err)
        self.assertNotIn("at W = 1", err)

    def test_a_115x_rss_rise_at_w_1_fails_at_one_heap(self) -> None:
        # W = 1 spreads 1.024 run to run, so the pinned W's looser bound does not reach it.
        status, err = self.timed(rss=(170.0, 170.0), heap=(120.0, 120.0), single=(200.0, 230.0))
        self.assertEqual(status, 1)
        self.assertIn(f"at W = 1: peak RSS 200 MB -> 230 MB (1.15x, bound {census.SINGLE_RSS_BOUND})", err)
        self.assertEqual(self.timed(rss=(170.0, 170.0), heap=(120.0, 120.0), single=(200.0, 208.0)), (0, ""))

    def test_ci_grades_the_heap_at_105_and_passes_no_rss_flag(self) -> None:
        ci = (census.ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("--heap-budget 1.05", ci)
        self.assertNotIn("--rss-budget", ci)


class SessionHeld(unittest.TestCase):
    """D588: a session's peak RSS stays within 1.3x one cold request's, both of the head's build."""

    session, cold, _ = census.SESSION_HELD

    def test_the_d573_session_fails(self) -> None:
        over = census.session_held({self.session: 3897, self.cold: 422})
        self.assertIsNotNone(over)
        self.assertIn("9.23x", over)

    def test_a_session_within_the_bound_passes(self) -> None:
        self.assertIsNone(census.session_held({self.session: 548, self.cold: 422}))

    def test_both_cases_are_timed(self) -> None:
        labels = {f"{name} {label[0] if label else command}" for name, command, *label in census.TIMED}
        self.assertLessEqual({self.session, self.cold}, labels)


class StatsRatchet(unittest.TestCase):
    """D403: the engine's work counts are held exactly, a rise and a fall alike."""

    def test_a_rebuild_more_or_fewer_moves(self) -> None:
        held = {("pumasim pdd @ 0x0023fdf0", "rebuilt"): 0, ("pumasim pdd @ 0x0023fdf0", "frames_built"): 40}
        rose = {**held, ("pumasim pdd @ 0x0023fdf0", "rebuilt"): 21}
        fell = {**held, ("pumasim pdd @ 0x0023fdf0", "frames_built"): 39}
        self.assertEqual(census.stats_moves(held, rose), ["pumasim pdd @ 0x0023fdf0: rebuilt 0 -> 21"])
        self.assertEqual(census.stats_moves(held, fell), ["pumasim pdd @ 0x0023fdf0: frames_built 40 -> 39"])
        self.assertEqual(census.stats_moves(held, dict(held)), [])

    def test_a_stat_one_side_lacks_moves(self) -> None:
        self.assertEqual(census.stats_moves({}, {("c", "table_seals"): 3}), ["c: table_seals absent -> 3"])

    def test_the_arity_witness_is_held_at_zero_whatever_the_baseline(self) -> None:
        counted = {("pumasim session", "arity_unwitnessed"): 1, ("pumasim session", "rebuilt"): 1,
                   ("bash pdf", "defects"): 0}
        self.assertEqual(census.stats_nonzero(counted), ["pumasim session: arity_unwitnessed 1, held at 0"])
        self.assertEqual(census.stats_nonzero({("c", "arity_unwitnessed"): 0}), [])

    def test_a_row_a1_finds_uncontained_is_held_at_zero_whatever_the_baseline(self) -> None:
        counted = {("bash pdf", "arity_uncontained"): 1, ("bash pdf", "arity_contained"): 40}
        self.assertEqual(census.stats_nonzero(counted), ["bash pdf: arity_uncontained 1, held at 0"])

    def test_the_baseline_reads_back_what_the_printer_writes(self) -> None:
        text = ("r2s: stats: sealed.computed 12\nr2s: stats: frames_built 7\n"
                "r2s: stats: call_reads_built 3 of 4 rows, 0 reloaded of 9\nr2s: scans at a.rs:1 5\n")
        self.assertEqual(census.printed_stats(text), {"sealed.computed": 12, "frames_built": 7})
        self.assertEqual(census.printed_scan_sites(text), {"a.rs:1": 5})


class WitnessInCiOnly(unittest.TestCase):
    """D743: A1's witness runs in a `ci`-profile build alone; a release build prints neither count."""

    BASELINE = {"resolved.computed": 618, "arity_contained": 40, "arity_uncontained": 0}

    def stats(self, measured, bless=False, witness=False):
        """`stats` over one case printing `measured`, against a baseline of `BASELINE`."""
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "bash").write_bytes(b"")
            baseline = Path(root) / "baseline.txt"
            baseline.write_text("".join(f"bash pdf @ 0x1e1d0 | {stat} | {count}\n"
                                        for stat, count in self.BASELINE.items()))
            args = argparse.Namespace(bins=root, r2s="r2s", baseline=str(baseline), bless=bless,
                                      witness=witness, threads=[1])
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(census, "TIMED", [("bash", "pdf @ 0x1e1d0")]), \
                    mock.patch.object(census, "states_threads", return_value=True), \
                    mock.patch.object(census, "stats_of", lambda b, c, e, w: measured), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    census.stats_cases(args)
                    status = 0
                except SystemExit as exit:
                    status = exit.code
            return status, out.getvalue() + err.getvalue(), baseline.read_text()

    def test_a_release_build_is_held_on_every_count_but_the_witness(self) -> None:
        status, out, _ = self.stats({"resolved.computed": 618})
        self.assertEqual(status, 0, out)
        self.assertIn("runs no A1 witness", out)
        status, out, _ = self.stats({"resolved.computed": 619})
        self.assertEqual(status, 1, out)
        self.assertIn("resolved.computed 618 -> 619", out)

    def test_a_ci_build_is_held_on_the_witness_too(self) -> None:
        self.assertEqual(self.stats(self.BASELINE)[0], 0)
        status, out, _ = self.stats({**self.BASELINE, "arity_contained": 39})
        self.assertEqual(status, 1, out)
        self.assertIn("arity_contained 40 -> 39", out)

    def test_witness_refuses_a_build_that_prints_no_witness(self) -> None:
        status, out, _ = self.stats({"resolved.computed": 618}, witness=True)
        self.assertNotEqual(status, 0, out)
        self.assertIn("--profile ci", str(status) + out)
        self.assertEqual(self.stats(self.BASELINE, witness=True)[0], 0)

    def test_a_release_build_blesses_nothing(self) -> None:
        status, out, kept = self.stats({"resolved.computed": 600}, bless=True)
        self.assertNotEqual(status, 0, out)
        self.assertIn("--profile ci", str(status) + out)
        self.assertIn("arity_contained | 40", kept)

    def test_contain_refuses_a_build_that_runs_no_witness(self) -> None:
        done = mock.Mock(returncode=0, stderr="r2s: stats: defects 0\n")
        with tempfile.TemporaryDirectory() as root:
            binary = Path(root) / "a"
            binary.write_bytes(ELF)
            with mock.patch.object(census, "r2s", return_value="0x1000 1 2 main\n"), \
                    mock.patch.object(census, "invocation", side_effect=lambda r2s, b, c, w: ([r2s, c, str(b)], 1)), \
                    mock.patch.object(census.subprocess, "run", return_value=done) as run, \
                    contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as stopped:
                    census.contain(argparse.Namespace(r2s="r2s", binaries=[root], unchecked=False))
        self.assertIn("--profile ci", str(stopped.exception.code))
        # The refusal comes from the listing's probe, before any `aa; afi` session runs.
        self.assertEqual([call.args[0][1] for call in run.call_args_list], ["afl"])


class Containment(unittest.TestCase):
    """D730: A1 on every settled row, read from one traced session's counts per binary; every count
    is the engine's, the trace naming entries for the listing alone (D768)."""

    def run_over(self, runs: dict[Path, tuple[int, int, int, str]], *paths: str) -> tuple[int | None, str]:
        def run(argv, input=None, **_):
            if argv[-2] == "afl":
                return mock.Mock(returncode=0, stderr="r2s: stats: arity_contained 0\n")
            self.assertEqual(input, "aa\nafi @ 0x1000\nafi @ 0x2000\nq\n")
            self.assertEqual(argv, ["r2s", str(argv[-1])])
            checked, failed, vacuous, trace = runs[Path(argv[-1])]
            if checked < 0:
                return mock.Mock(returncode=101, stderr=trace)
            counts = {"arity_contained": checked, "arity_uncontained": failed, "arity_vacuous": vacuous,
                      "arity_unchecked": 0}
            stats = "".join(f"r2s: stats: {stat} {count}\n" for stat, count in counts.items())
            return mock.Mock(returncode=0, stderr=stats + trace)

        def listing(binary, command, executable):
            if runs.get(Path(binary), (0, 0, 0, ""))[3] == "undecoded":
                return "r2s: this build decodes no PowerPC code\n"
            return "0x1000 1 2 main\n0x2000 1 2 f\n"

        out = io.StringIO()
        with mock.patch.object(census, "r2s", side_effect=listing), \
                mock.patch.object(census, "invocation", side_effect=lambda r2s, b, c, w: ([r2s, "-c", c, str(b)], 1)), \
                mock.patch.object(census.subprocess, "run", side_effect=run), \
                contextlib.redirect_stdout(out):
            try:
                census.contain(argparse.Namespace(r2s="r2s", binaries=list(paths), unchecked=True))
            except SystemExit as exit:
                return exit.code, out.getvalue()
        return None, out.getvalue()

    @staticmethod
    def traced(*lines: str) -> str:
        return "".join(f"refusal evidence arity-containment at x: {line}\n" for line in lines)

    def test_every_row_contained_passes_and_counts_the_rows_and_functions(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            for name in ("a", "b.so.6"):
                (Path(root) / "shown").mkdir(exist_ok=True)
                (Path(root) / "shown" / name).write_bytes(ELF)
            (Path(root) / "shown" / "notes.txt").write_text("")
            (Path(root) / "shown" / "script").write_text("#!/bin/sh\n")
            (Path(root) / "shown" / "script").chmod(0o755)
            checked = self.traced("0x1000: 2 witnessed, 3 may be read of 14: checked",
                                  "0x2000: 0 witnessed, 1 may be read of 14: checked")
            declared = self.traced("0x1000: 1 witnessed, 14 may be read of 14: checked",
                                   "0x2000: unchecked, no recovered skeleton")
            runs = {Path(root) / "shown" / "a": (3, 0, 1, checked),
                    Path(root) / "shown" / "b.so.6": (4, 0, 1, declared)}
            code, out = self.run_over(runs, root)
        self.assertIsNone(code)
        self.assertIn("contain: 7 settled rows (2 vacuous: nothing witnessed or every slot readable), 3 of 4 "
                      "functions checked (1 with no recovered skeleton, 0 with no row) over 2 binaries, 0 miss",
                      out)
        self.assertIn("b.so.6: no skeleton: 0x2000", out)

    def test_a_row_missing_a_slot_fails_and_is_named(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            binary = Path(root) / "shapes"
            binary.write_bytes(ELF)
            trace = self.traced("0x1000: 1 witnessed, 1 may be read of 14: checked",
                                "0x1000: read raw, not in may-read: slots [1], handed on [], argument-area slots []")
            code, out = self.run_over({binary: (27, 1, 0, trace)}, str(binary))
        self.assertEqual(code, 1)
        self.assertIn("1 of 27 settled rows miss a slot read raw", out)
        self.assertIn("0x1000: read raw, not in may-read: slots [1]", out)
        self.assertIn("shapes: no row: 0x2000", out)

    def test_a_reworded_trace_moves_no_count_and_no_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            binary = Path(root) / "shapes"
            binary.write_bytes(ELF)
            reworded = self.traced("0x1000: 0 of 14 slots held, 14 readable: A1 holds")
            code, out = self.run_over({binary: (27, 0, 5, reworded)}, str(binary))
            self.assertIsNone(code, out)
            self.assertIn("contain: 27 settled rows (5 vacuous: nothing witnessed or every slot readable)", out)
            code, out = self.run_over({binary: (27, 1, 5, reworded)}, str(binary))
        self.assertEqual(code, 1)
        self.assertIn("1 of 27 settled rows miss a slot read raw", out)

    def test_a_binary_r2s_refuses_is_a_failed_session_not_an_exit(self) -> None:
        refusal = "r2s: unrecognised binary: Invalid ELF header size or alignment\n"
        counts = "".join(f"r2s: stats: {stat} 0\n" for stat in census.WITNESS)

        def run(argv, input=None, **_):
            refused = Path(argv[-1]).name == "a-refused"
            if argv[1:3] == ["-e", "anal.threads=1"] and argv[-3:-1] == ["-c", ""]:
                return mock.Mock(returncode=1 if refused else 0, stderr=refusal if refused else "")
            self.assertFalse(refused, argv)
            return mock.Mock(returncode=0, stderr=counts)

        def listing(binary, command, executable):
            return refusal if Path(binary).name == "a-refused" else "0x1000 1 2 main\n"

        census.states_threads.cache_clear()
        self.addCleanup(census.states_threads.cache_clear)
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as root:
            for name in ("a-refused", "fine"):
                (Path(root) / name).write_bytes(ELF)
            with mock.patch.object(census, "r2s", side_effect=listing), \
                    mock.patch.object(census.subprocess, "run", side_effect=run), \
                    contextlib.redirect_stdout(out):
                with self.assertRaises(SystemExit) as stopped:
                    census.contain(argparse.Namespace(r2s="r2s", binaries=[root], unchecked=False))
        self.assertEqual(stopped.exception.code, 1, out.getvalue())
        self.assertIn("a-refused: r2s refused it: exited 1: r2s: unrecognised binary", out.getvalue())
        self.assertIn("over 2 binaries, 0 miss a slot read raw or handed on; 1 panics or failed sessions",
                      out.getvalue())

    def test_a_build_printing_part_of_the_witness_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            binary = Path(root) / "old"
            binary.write_bytes(ELF)
            done = mock.Mock(returncode=0, stderr="r2s: stats: arity_contained 3\nr2s: stats: arity_uncontained 0\n")
            with mock.patch.object(census, "r2s", return_value="0x1000 1 2 main\n"), \
                    mock.patch.object(census, "invocation", side_effect=lambda r2s, b, c, w: ([r2s, c, str(b)], 1)), \
                    mock.patch.object(census.subprocess, "run", return_value=done):
                with self.assertRaises(SystemExit) as stopped:
                    census.contained(binary, "r2s")
        self.assertIn("prints no arity_vacuous, arity_unchecked", str(stopped.exception.code))

    def test_a_panic_or_a_failed_session_fails_and_an_undecoded_binary_is_counted_apart(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            for name in ("panics", "dies", "ppc", "fine"):
                (Path(root) / name).write_bytes(ELF)
            checked = self.traced("0x1000: 1 witnessed, 2 may be read of 14: checked")
            panicked = checked + "thread 'main' (7) panicked at crates/x.rs:1:2:\nattempt to add with overflow\n"
            runs = {Path(root) / "panics": (1, 0, 0, panicked), Path(root) / "dies": (-1, 0, 0, "Killed\n"),
                    Path(root) / "ppc": (0, 0, 0, "undecoded"), Path(root) / "fine": (1, 0, 0, checked)}
            code, out = self.run_over(runs, root)
        self.assertEqual(code, 1)
        self.assertIn("panics: panicked at crates/x.rs:1:2", out)
        self.assertIn("dies: `aa; afi` of every function exited 101 and printed no stats", out)
        self.assertIn("over 3 binaries, 0 miss a slot read raw or handed on; 2 panics or failed sessions; "
                      "1 binaries of an architecture this build decodes no code for", out)

class CarrierLocals(unittest.TestCase):
    def test_only_locals_at_no_stack_offset_count(self):
        record = {"variables": [
            {"name": "arg0", "kind": "param", "location": "arg:0"},
            {"name": "rdi_1", "kind": "local", "location": "carrier"},
            {"name": "local_8", "kind": "local", "location": "stack:-0x8"},
            {"name": "rdi_2", "kind": "local", "location": "carrier"},
        ]}
        self.assertEqual(census.carrier_count(record), 2)
        self.assertEqual(census.carrier_count({"cause": "timeout"}), 0)


if __name__ == "__main__":
    unittest.main()
