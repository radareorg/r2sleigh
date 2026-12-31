"""The DWARF-truth harness's own tests: the pinned fetch, the shape counter, r2s's struct layouts, slot names, the ratchet.

They run no r2s, and `cc` and `readelf` for the DWARF they grade by (doc/adr-dwarf-truth.md, "Validation").
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import archives  # noqa: E402
import facts as graded  # noqa: E402
import grade  # noqa: E402
import source  # noqa: E402
import test_c_types  # noqa: E402
import truth as truths  # noqa: E402
from target import AARCH64, X86_64  # noqa: E402
from truth import c_types  # noqa: E402

PREPROCESSED = '''# 1 "t.c"
struct pt { int x; long y; };
int g;
static int (*hook)(int) = 0;
long sum(struct pt *p, int n) {
    long s = 0;
    for (int i = 0; i < n; i++) { s += p[i].y; }
    do { s--; } while (s > 9);
    return s;
}
int classify(int c) { switch (c) { case 1: return 10; case 2: { return "while"[0]; } default: return 0; } }
int proto(int);
int main(void) { /* for while */ return classify(1); }
'''


class FetchTest(unittest.TestCase):
    GOOD = b"the pinned archive"
    PIN = hashlib.sha256(GOOD).hexdigest()

    def ensure(self, bodies: dict) -> list[str]:
        asked: list[str] = []

        def opener(url: str, timeout: float) -> io.BytesIO:
            asked.append(url)
            body = bodies[url].pop(0) if isinstance(bodies[url], list) else bodies[url]
            if isinstance(body, Exception):
                raise body
            return io.BytesIO(body)

        source = {"urls": list(bodies), "sha256": self.PIN}
        archives.ensure("pkg", source, self.archive, opener, pause=lambda _: None)
        return asked

    def setUp(self) -> None:
        cache = tempfile.TemporaryDirectory()
        self.addCleanup(cache.cleanup)
        self.archive = Path(cache.name) / "archives" / f"{self.PIN}.tar.gz"

    def test_the_first_url_with_the_pinned_bytes_is_used(self) -> None:
        asked = self.ensure({"https://up/pkg.tgz": b"<html>blocked</html>", "https://mirror/pkg.tgz": self.GOOD})
        self.assertEqual(asked, ["https://up/pkg.tgz", "https://mirror/pkg.tgz"])
        self.assertEqual(self.archive.read_bytes(), self.GOOD)
        self.assertEqual([p.name for p in self.archive.parent.iterdir()], [self.archive.name])

    def test_a_network_error_is_tried_again(self) -> None:
        asked = self.ensure({"https://up/pkg.tgz": [urllib.error.URLError("reset"), self.GOOD]})
        self.assertEqual(asked, ["https://up/pkg.tgz"] * 2)
        self.assertEqual(self.archive.read_bytes(), self.GOOD)

    def test_no_url_with_the_pinned_bytes_is_a_refusal_naming_each(self) -> None:
        wrong = b"<html>blocked</html>"
        missing = urllib.error.HTTPError("https://mirror/pkg.tgz", 404, "Not Found", {}, None)  # type: ignore[arg-type]
        with self.assertRaises(RuntimeError) as refused:
            self.ensure({"https://up/pkg.tgz": wrong, "https://mirror/pkg.tgz": missing})
        message = str(refused.exception)
        self.assertIn(self.PIN, message)
        self.assertIn(f"https://up/pkg.tgz has sha256 {hashlib.sha256(wrong).hexdigest()}", message)
        self.assertIn("https://mirror/pkg.tgz failed: HTTP Error 404", message)
        self.assertEqual(list(self.archive.parent.iterdir()), [])


class FingerprintTest(unittest.TestCase):
    def test_a_mirror_moves_no_fingerprint_and_a_pin_does(self) -> None:
        def print_of(urls: list[str], pin: str) -> bytes:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "corpus.json"
                path.write_text(json.dumps({"sources": {"pkg": {"urls": urls, "sha256": pin}}}))
                with mock.patch.object(grade.corpus, "MANIFEST", path):
                    return grade.fingerprinted(path)

        upstream = print_of(["https://up/pkg.tgz"], "aa")
        self.assertEqual(print_of(["https://up/pkg.tgz", "https://mirror/pkg.tgz"], "aa"), upstream)
        self.assertNotEqual(print_of(["https://up/pkg.tgz"], "bb"), upstream)


class ShapeTest(unittest.TestCase):
    def test_counts_each_definition_and_skips_declarations(self) -> None:
        shapes = {s.name: s for s in source.functions(PREPROCESSED)}
        self.assertEqual(sorted(shapes), ["classify", "main", "sum"])
        self.assertEqual((shapes["sum"].loops, shapes["sum"].switches, shapes["sum"].cases), (2, 0, 0))
        self.assertEqual((shapes["classify"].loops, shapes["classify"].switches, shapes["classify"].cases), (0, 1, 2))
        # A keyword inside a string or a comment is no control.
        self.assertEqual(shapes["main"].loops, 0)

    def test_line_markers_place_a_definition_at_its_source_line(self) -> None:
        text = '# 40 "a.c"\nint f(void)\n{ return 0; }\n'
        (shape,) = source.functions(text)
        self.assertEqual((shape.file, shape.line), ("a.c", 40))

    def test_a_definition_whose_result_is_a_function_pointer_is_read(self) -> None:
        text = ("int (*declared(int x))(int);\n"
                "int (*f(int x))(int) { while (x) x--; return 0; }\n"
                "int (*var)(int) = 0;\nint (*tab[2])(int) = { 0 };\n"
                "void (*(*chain(int a, void (*q)(int)))(int))(int)\n{ for (;;) while (a) ; }\n"
                "int g(int (*c)(int)) { switch (1) { case 1: ; } }\n"
                "int32_t(*)(int) old(int a) { for (;;) ; }\n"
                "MACRO((f)(int)) (g(int a))(int) { }\nint (*f(int))(int); int (*h[2])(int) { }\n")
        found = [(s.name, s.line, s.loops, s.switches) for s in source.functions(text)]
        self.assertEqual(found, [("f", 2, 1, 0), ("chain", 5, 2, 0), ("g", 7, 0, 1), ("old", 8, 1, 0)])

    def test_two_loops_at_one_start_stay_two(self) -> None:
        # One start, then two starts: gcc -O0 compiles both to the same instructions (doc/adr-dwarf-truth.md, D899).
        for body in ("while (1) { while (c()) a(); if (!d()) break; b(); }",
                     "while (1) { goto t; do { a(); t:; } while (c()); if (!d()) break; b(); goto t; }"):
            with self.subTest(body=body):
                self.assertEqual(source.shape_of(f"void f(void) {{ {body} }}", "f").loops, 2)

    def test_shape_of_reads_the_named_definition_in_rendered_c(self) -> None:
        code = "static int helper(void) { while (1) {} }\nint fcn_10(int a)\n{\n    switch (a) { case 0: break; }\n}\n"
        shape = source.shape_of(code, "fcn_10")
        self.assertEqual((shape.loops, shape.switches, shape.cases), (0, 1, 1))

    def loops(self, body: str) -> int:
        (shape,) = source.functions(f"int f(int a) {{ {body} }}\n")
        return shape.loops

    def test_a_do_while_zero_is_no_loop_and_every_other_loop_is(self) -> None:
        # Ruling 2026-12-27: the macro idiom runs its body once (D887).
        self.assertEqual(self.loops("do { a++; } while (0);"), 0)
        self.assertEqual(self.loops("do { do { a++; } while (0); if (a) { a--; } } while (0);"), 0)
        self.assertEqual(self.loops("do { while (a) { a--; } } while (0);"), 1)
        self.assertEqual(self.loops("do { do { a--; } while (a); } while (0);"), 1)
        for loop in ("do { a++; } while (a);", "do { a++; } while (1);", "do { a++; } while (0 + a);",
                     "while (0) { a++; }", "if (a) { a++; } while (0) { a--; }", "for (;;) { break; }",
                     "do { a++; } while (a); while (0) { a--; }"):
            with self.subTest(loop=loop):
                self.assertEqual(self.loops(loop), 2 if loop.count("while") == 2 else 1)

    def test_each_switch_holds_the_cases_of_its_own_body(self) -> None:
        text = ('# 5 "d/a.c"\nint f(int a) { switch (a) { case 1: switch (g(a)) { case 2: case 3: break; } case 4: ; }\n'
                "switch (a) { case 7: break; } if (a) { a++; } }\n")
        (shape,) = source.functions(text)
        self.assertEqual((shape.switches, shape.cases), (3, 5))
        self.assertEqual(shape.sites, (source.Switch("d/a.c", 5, 2), source.Switch("d/a.c", 5, 2),
                                       source.Switch("d/a.c", 6, 1)))
        (unbraced,) = source.functions("int f(int a) { switch (a) case 1: a++; return a; }\n")
        self.assertEqual((unbraced.switches, unbraced.cases, unbraced.sites), (1, 1, None))


TABLE, COMPARES = source.Switch("a.c", 7, 6), source.Switch("a.c", 9, 2)
THREE = source.Switch("a.c", 11, 3)


class SwitchTest(unittest.TestCase):
    """A switch is graded by the table its binary jumps through, never by what r2s prints (D887)."""

    def verdicts(self, sites, tables, switches: int | None, cases: int = 0,
                 doubts: graded.Doubts = graded.Doubts()) -> list[tuple[str, str, bool]]:
        fn = function(shape=source.Shape("f", "a.c", 1, 0, len(sites), sum(s.cases for s in sites), sites), tables=tables)
        answer = None if switches is None else said(doubts, shape=source.Shape("f", "", 1, 0, switches, cases))
        found = graded.facts(fn, answer, NoStructs(), [], [], True, {})
        return [(f.cls, f.verdict, f.claimed) for f in found if f.cls in ("control.switches", "control.cases")]

    def both(self, how: str, claimed: bool = False) -> list[tuple[str, str, bool]]:
        return [("control.switches", how, claimed), ("control.cases", how, claimed)]

    def test_a_table_switch_r2s_misses_is_silently_wrong(self) -> None:
        self.assertEqual(self.verdicts((TABLE,), (TABLE,), 1, 6), self.both("correct"))
        self.assertEqual(self.verdicts((TABLE,), (TABLE,), 0), self.both("silently_wrong"))
        self.assertEqual(self.verdicts((TABLE,), (TABLE,), 0, 0, graded.Doubts(control=True)), self.both("marked"))
        self.assertEqual(self.verdicts((TABLE,), (TABLE,), None), self.both("missing"))
        # A table beside a switch of plain compares is still owed.
        self.assertEqual(self.verdicts((TABLE, COMPARES), (TABLE,), 0), self.both("silently_wrong"))
        self.assertEqual(self.verdicts((TABLE, COMPARES), (TABLE,), None), self.both("missing"))

    def test_a_switch_of_plain_compares_is_graded_neither_way(self) -> None:
        for switches, cases in ((0, 0), (1, 2), (None, 0)):
            self.assertEqual(self.verdicts((COMPARES,), (), switches, cases), [])
        for switches, cases in ((1, 6), (2, 8)):
            self.assertEqual(self.verdicts((TABLE, COMPARES), (TABLE,), switches, cases), self.both("correct"))

    def test_a_table_beside_compares_admits_only_the_cases_of_whole_switches(self) -> None:
        def cases(switches: int, count: int, sites=(TABLE, COMPARES, THREE)) -> str:
            counted, held = self.verdicts(sites, (TABLE,), switches, count)
            self.assertEqual(counted[1], "correct" if 1 <= switches <= len(sites) else "silently_wrong")
            return held[1]
        # idxRemFunc: a table of 5 cases beside 5 compares, printed as one switch of 6.
        self.assertEqual(cases(1, 7, (TABLE, COMPARES)), "silently_wrong")
        allowed = {1: {6}, 2: {8, 9}, 3: {11}, 0: {6, 8, 9, 11}, 4: {6, 8, 9, 11}}
        for switches, counts in allowed.items():
            for count in range(5, 13):
                with self.subTest(switches=switches, count=count):
                    self.assertEqual(cases(switches, count), "correct" if count in counts else "silently_wrong")
        shape = source.Shape("f", "a.c", 1, 0, 3, 11, (TABLE, COMPARES, THREE))
        (fact,) = graded.switch_facts("cases", "f", shape, (TABLE,), source.Shape("f", "", 1, 0, 2, 10), False)
        self.assertEqual((fact.bucket, fact.detail), ("more", ": expected 9, said 10"))

    def test_a_switch_past_the_sources_is_wrong_and_owned_by_the_claim(self) -> None:
        self.assertEqual(self.verdicts((COMPARES,), (), 2, 3), self.both("silently_wrong", True))
        self.assertEqual(self.verdicts((TABLE, COMPARES), (TABLE,), 3, 9), self.both("silently_wrong"))
        self.assertEqual(self.verdicts((), (), 1, 1), self.both("silently_wrong"))
        self.assertEqual(self.verdicts((), (), 0), self.both("correct"))

    def test_unread_evidence_keeps_every_switch_graded(self) -> None:
        self.assertEqual(self.verdicts((COMPARES,), None, 0), self.both("silently_wrong"))
        self.assertEqual(self.verdicts((TABLE, COMPARES), None, 1, 6), self.both("silently_wrong"))

    def test_the_tables_are_the_switches_at_a_jumps_line(self) -> None:
        def tables(sites, *jumps):
            return truths.table_switches(source.Shape("f", "a.c", 1, 0, 0, 0, sites), list(jumps))
        both = (dataclasses.replace(TABLE, file="d/a.c"), COMPARES)
        self.assertEqual(tables(both), ())
        # gcc splits one switch over two tables where its values lie in two groups.
        self.assertEqual(tables(both, ("a.c", 7), ("a.c", 7)), both[:1])
        self.assertEqual(tables(both, ("a.c", 9), ("a.c", 7)), both)
        for unread in (None, ("a.c", 8), ("b.c", 7)):  # no line, a computed goto's line, another file's line
            self.assertIsNone(tables(both, ("a.c", 7), unread))
        self.assertIsNone(tables(both, ("b.c", 7)))
        self.assertIsNone(tables((TABLE, dataclasses.replace(COMPARES, line=7)), ("a.c", 7)))
        self.assertIsNone(tables(None))

    def test_the_indirect_jumps_are_read_from_the_code(self) -> None:
        listing = {X86_64: ("  10:\tnotrack jmp *%rax\n  12:\tjmp    *0x4020(,%rax,8)\n  19:\tjmp    *0x2f(%rip)   # 48 <x>\n"
                            "  1f:\tjmp    30 <f+0x10>\n  21:\tcall   *%rax\n  23:\tjmp    *%rax\n", [0x10, 0x12, 0x23]),
                   AARCH64: ("  10:\tbr\tx0\n  14:\tblr\tx0\n  18:\tb.eq\t20 <f+0x20>\n  1c:\tbrk\t#0x1\n", [0x10])}
        for target, (text, jumps) in listing.items():
            with self.subTest(target=target.name), \
                    mock.patch.multiple(truths, object_symbols=lambda *_: [], sections=lambda *_: {},
                                        function_symbols_flat=lambda *_: []), \
                    mock.patch("truth.subprocess.run", return_value=subprocess.CompletedProcess([], 0, text, "")):
                self.assertEqual(truths.referenced(Path("debug"), target)[1], jumps)

    def test_a_jumps_line_is_what_dwarf_gives_and_none_where_it_gives_none(self) -> None:
        def lines(text: str, *jumps: int):
            with mock.patch("truth.subprocess.run", return_value=subprocess.CompletedProcess([], 0, text, "")):
                return truths.indirect_lines(Path("debug"), X86_64, list(jumps))
        text = "/p/src/a.c:7 (discriminator 2)\n/p/src/a.c:19\n??:0\n/p/src/a.c:?\n"
        self.assertEqual(lines(text, 1, 2, 3, 4), {1: ("a.c", 7), 2: ("a.c", 19), 3: None, 4: None})
        self.assertEqual(lines(""), {})
        with self.assertRaises(RuntimeError):
            lines("??:0\n", 1, 2)


class LayoutTest(unittest.TestCase):
    def test_members_are_laid_out_naturally_and_padding_states_nothing(self) -> None:
        code = "struct fcn_1_arg0 {\n    uint32_t f_0;\n    uint8_t _pad_4[4];\n    uint64_t f_8;\n};\n"
        layout = graded.layouts(code)["struct fcn_1_arg0"]
        self.assertEqual([(offset, size) for offset, size, _ in layout], [(0, 4), (8, 8)])
        self.assertEqual(c_types.spell(layout[1][2]), "uint64_t")

    def test_an_unreadable_member_ends_the_layout_unknown(self) -> None:
        self.assertEqual(graded.layouts("struct s {\n    enum e f;\n};\n"), {"struct s": [graded.source_verdict.UNKNOWN]})


class SlotTest(unittest.TestCase):
    def test_frame_object_names_and_stated_locations_give_entry_offsets(self) -> None:
        self.assertEqual(graded.slot_of("stack_m20_1", "carrier"), -20)
        self.assertEqual(graded.slot_of("stack_p8", "carrier"), 8)
        self.assertEqual(graded.slot_of("x", "stack:-0x18"), -24)
        self.assertIsNone(graded.slot_of("rax_2", "carrier"))


def cell(correct: int, silent: list[str], marked: int = 0, missing: int = 0, graded_facts: int | None = None) -> dict:
    counts = {"correct": correct, "marked": marked, "silently_wrong": len(silent), "missing": missing}
    total = graded_facts if graded_facts is not None else correct + marked + len(silent) + missing
    return {"facts": {"signature.return": counts}, "graded": {"signature.return": total},
            "silent": [f"signature.return: {fact}: said x" for fact in silent], "silent_facts": silent}


class RatchetTest(unittest.TestCase):
    def baseline(self) -> dict:
        return {"cells": {"x86-64/O0/p": grade.recorded(cell(5, ["f return", "g return"], marked=1, missing=1))}}

    def test_fewer_correct_or_a_newly_silent_fact_is_a_regression(self) -> None:
        regressions, _ = grade.compare(self.baseline(), {"x86-64/O0/p": cell(4, ["f return", "g return", "h return"])})
        self.assertEqual(regressions, ["x86-64/O0/p signature.return: correct 5 -> 4",
                                       "x86-64/O0/p newly silent: h return"])

    def test_a_silent_fact_trading_places_with_another_is_a_regression_whatever_the_counts(self) -> None:
        # Codex on #498: a missing fact turned marked and a marked one turned silent leave every count but two as
        # they were; the silent fact is a new one, so it is named.
        moved = cell(5, ["f return", "h return"], marked=1, missing=1)
        regressions, gains = grade.compare(self.baseline(), {"x86-64/O0/p": moved})
        self.assertEqual(regressions, ["x86-64/O0/p newly silent: h return"])
        self.assertEqual(gains, ["x86-64/O0/p: 1 silent facts no longer silent"])

    def test_a_silent_fact_leaving_is_a_gain(self) -> None:
        regressions, gains = grade.compare(self.baseline(), {"x86-64/O0/p": cell(5, ["f return"], marked=2)})
        self.assertEqual((regressions, len(gains)), ([], 1))

    def test_only_the_truths_own_fact_count_moves_the_truth(self) -> None:
        traded = cell(5, ["f return"], marked=2, missing=1)
        self.assertEqual(grade.truth_moved(self.baseline(), {"x86-64/O0/p": traded}), [])
        # A spurious claim r2s stops making is a fact fewer, not a truth that moved (Codex on #497).
        fewer_claims = cell(5, ["f return", "g return"], marked=1, missing=1, graded_facts=9)
        self.assertEqual(grade.truth_moved(self.baseline(), {"x86-64/O0/p": fewer_claims}), [])
        more = cell(5, ["f return", "g return"], marked=1, missing=2)
        self.assertEqual(grade.truth_moved(self.baseline(), {"x86-64/O0/p": more}),
                         ["x86-64/O0/p signature.return: 9 facts -> 10"])

    def test_a_judged_entry_states_its_reason(self) -> None:
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "judged.json"
            path.write_text(json.dumps({"facts": [{"cell": "c", "fact": "f", "reason": " "}]}))
            with self.assertRaises(ValueError):
                grade.judged(path)
            path.write_text(json.dumps({"facts": [{"cell": "c", "fact": "f", "reason": "0x10: mov eax, 1"}]}))
            self.assertEqual(grade.judged(path), {("c", "f"): "0x10: mov eax, 1"})

    def test_rollups_sum_each_axis_of_the_cell_key(self) -> None:
        by = grade.rollups({"x86-64/O0/p": cell(5, ["a", "b"]), "aarch64/O0/p": cell(1, ["a"]),
                            "x86-64/O2/q": cell(3, [])})
        self.assertEqual(by["target"]["x86-64"]["correct"], 8)
        self.assertEqual(by["opt"]["O0"]["silently_wrong"], 3)
        self.assertEqual(sorted(by["program"]), ["p", "q"])


INT = c_types.parse_type("int32_t")
class SilentGateTest(unittest.TestCase):
    """The hard gate (ruling 2026-12-23): no fact newly silent against the PR base, whatever the counts do."""

    KEY = "x86-64/O2/p"

    def report(self, head: dict, base: dict | None) -> dict:
        out = {"cells": {self.KEY: head}}
        if base is not None:
            out["base"] = {"cells": {self.KEY: {"silent_facts": base["silent_facts"]}}}
        return out

    def gate(self, reports: dict[str, dict], *flags: str) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as scratch:
            paths = []
            for name, report in reports.items():
                paths.append(Path(scratch) / name)
                paths[-1].write_text(json.dumps(report))
            return subprocess.run([sys.executable, str(Path(grade.__file__)), "--silent-gate", *map(str, paths), *flags],
                                  capture_output=True, text=True)

    def test_a_seeded_silent_fact_fails_the_gate(self) -> None:
        base, head = cell(5, ["f return"]), cell(5, ["f return", "h return"])
        run = self.gate({"report-fast.json": self.report(head, base)}, "--require-base")
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertIn("SILENT: report-fast.json: x86-64/O2/p newly silent: h return", run.stderr)

    def test_a_count_drop_with_no_new_silent_fact_passes_the_gate_and_stays_a_ratchet_regression(self) -> None:
        base, head = cell(5, ["f return"]), cell(3, ["f return"], missing=2)
        self.assertEqual(self.gate({"report-fast.json": self.report(head, base)}, "--require-base").returncode, 0)
        regressions, _ = grade.compare({"cells": {self.KEY: grade.recorded(base)}}, {self.KEY: head})
        self.assertEqual(regressions, ["x86-64/O2/p signature.return: correct 5 -> 3"])

    def test_the_base_is_compared_fact_by_fact_not_through_the_committed_baseline(self) -> None:
        # The base carries "g return" as round debt: it is not this PR's; a second "h return" is.
        base, head = cell(5, ["g return", "h return"]), cell(5, ["g return", "h return", "h return"])
        self.assertEqual(grade.newly_silent({self.KEY: base}, {self.KEY: head}), ["x86-64/O2/p newly silent: h return"])
        self.assertEqual(grade.newly_silent({self.KEY: head}, {self.KEY: base}), [])
        # A cell the base could not read holds no silent fact: every one stated there is new.
        self.assertEqual(grade.newly_silent({}, {self.KEY: cell(1, ["f return"])}), ["x86-64/O2/p newly silent: f return"])

    def test_a_report_with_no_base_fails_where_a_base_is_required(self) -> None:
        unbased = {"report-fast.json": self.report(cell(5, []), None)}
        run = self.gate(unbased, "--require-base")
        self.assertEqual(run.returncode, 1)
        self.assertIn("no base was graded", run.stderr)
        self.assertEqual(self.gate(unbased).returncode, 0)

    def test_a_report_from_another_run_fails_however_clean(self) -> None:
        # A stale report (a restored cache) with 0 newly silent facts must not pass for this run's head and base.
        clean = self.report(cell(5, []), cell(5, []))
        expect = ("--require-base", "--expect-head", "h1", "--expect-base", "b1")
        for graded, ok in (({"head": "h1", "base": "b1"}, 0), ({"head": "h0", "base": "b1"}, 1),
                           ({"head": "h1", "base": "b0"}, 1), (None, 1)):
            report = dict(clean, graded=graded) if graded else clean
            run = self.gate({"report-fast.json": report}, *expect)
            self.assertEqual(run.returncode, ok, (graded, run.stderr))
            if ok:
                self.assertIn("not this run's", run.stderr)

    def attempts(self, reports: dict[str, dict | None]) -> subprocess.CompletedProcess:
        """The gate as ci.yml runs it, over a download holding these files (None: an empty artifact directory)."""
        with tempfile.TemporaryDirectory() as scratch:
            for name, report in reports.items():
                path = Path(scratch) / name
                (path if report is None else path.parent).mkdir(parents=True, exist_ok=True)
                if report is not None:
                    path.write_text(json.dumps(report))
            return subprocess.run([sys.executable, str(Path(grade.__file__)), "--silent-gate", scratch,
                                   "--require-base", "--expect-head", "h1", "--expect-base", "b1"],
                                  capture_output=True, text=True)

    def test_a_download_of_every_attempt_is_gated_on_the_newest_alone(self) -> None:
        ours = {"head": "h1", "base": "b1"}
        clean = dict(self.report(cell(5, []), cell(5, [])), graded=ours)
        silent = dict(self.report(cell(5, ["h return"]), cell(5, [])), graded=ours)
        other = dict(clean, graded={"head": "h0", "base": "b1"})
        unbased = dict(self.report(cell(5, []), None), graded=ours)
        nine, ten = "dwarf-truth-fast-7-9/report-fast.json", "dwarf-truth-fast-7-10/report-fast.json"
        for reports, code, said in (
                # One attempt made a report: the action extracts a lone match flat.
                ({"report-fast.json": clean}, 0, "0 silent-gate failures"),
                ({"report-fast.json": silent}, 1, "newly silent: h return"),
                ({"report-fast.json": other}, 1, "not this run's"),
                # Attempt 10 is newer than 9, whichever way they differ.
                ({nine: silent, ten: clean}, 0, "0 silent-gate failures"),
                ({nine: clean, ten: silent}, 1, "newly silent: h return"),
                # A newest report that cannot say fails: the older clean one does not stand in.
                ({nine: clean, ten: other}, 1, "not this run's"),
                ({nine: clean, ten: unbased}, 1, "no base was graded"),
                ({nine: clean, "dwarf-truth-fast-7-10": None}, 2, "0 reports from the run's newest attempt"),
                # No attempt made a report, which the action does not fail on, or their order is not stated.
                ({}, 2, "0 reports from the run's newest attempt"),
                ({"report-fast.json": clean, ten: clean}, 2, "no attempt order"),
                ({nine: clean, "dwarf-truth-fast/report-fast.json": clean}, 2, "no attempt order")):
            with self.subTest(reports=sorted(reports), said=said):
                run = self.attempts(reports)
                self.assertEqual(run.returncode, code, run.stderr)
                self.assertIn(said, run.stderr)

    def test_a_download_that_matched_nothing_and_made_no_directory_fails(self) -> None:
        run = subprocess.run([sys.executable, str(Path(grade.__file__)), "--silent-gate", "/no/such/download",
                              "--require-base"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 2, run.stderr)

    def test_grading_removes_the_report_it_would_write_before_it_grades(self) -> None:
        # A run that dies before writing (an unreadable head) leaves no earlier report behind to be uploaded.
        with tempfile.TemporaryDirectory() as scratch:
            stale = Path(scratch) / "report-fast.json"
            stale.write_text(json.dumps(self.report(cell(5, []), cell(5, []))))
            def dies(*_args):
                raise RuntimeError("the head's pddj is unparsable")
            argv = ["grade.py", "--r2s", "r2s", "--base-r2s", "base", "--json", str(stale)]
            with mock.patch.object(grade.corpus, "build_all", dies), mock.patch.object(sys, "argv", argv), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(grade.main(), 2)
            self.assertFalse(stale.exists())

    def test_a_judged_entry_does_not_excuse_a_fact_newly_silent_against_the_base(self) -> None:
        self.assertEqual(grade.silent_gate({"r": self.report(cell(5, ["luaD_poscall parameter 0"]), cell(5, []))}, True),
                         ["r: x86-64/O2/p newly silent: luaD_poscall parameter 0"])


WIDE = c_types.parse_type("uint64_t")


def function(**extra) -> truths.Function:
    return truths.Function(**{"name": "f", "entry": 0x10, "size": 16, "unit": "u.c", "decl_line": 1, "ret": INT,
                              "ret_offset": None, "params": [INT], "param_offsets": [None], "variadic": False, **extra})


def said(doubts: graded.Doubts = graded.Doubts(), **extra) -> graded.Said:
    fields = {"proto": c_types.parse_prototype("uint64_t f(uint64_t a, uint64_t b)"), "doubts": doubts,
              "locals": [], "globals": {}, "code": "", "body": "", "shape": None}
    return graded.Said(**{**fields, **extra})


def defines(code: str) -> graded.Said:
    """What r2s said where its C defines the records of ``code``."""
    return said(records=graded.records(code))


class NoStructs:
    """A debug build that states no struct: a pointer's members are only what a test patches in."""
    index: dict = {}

    def strip(self, offset):
        return None


def verdicts(fn: truths.Function, answer: graded.Said | None) -> dict[str, str]:
    return {fact.ident: fact.verdict for fact in graded.facts(fn, answer, NoStructs(), [], [], False, {})}


class MarkedTest(unittest.TestCase):
    def test_a_residual_marks_only_the_facts_it_doubts(self) -> None:
        # D800's canary check left a residual in each function it kept; that doubts no parameter's type.
        record = {"residuals": [{"cause": "never-assigned"}, {"cause": "gap", "gap": "CallNotRendered"}]}
        self.assertEqual(verdicts(function(), said(graded.doubts_of(record))), {
            "signature.return: f return": "silently_wrong",
            "signature.param_count: f parameters": "silently_wrong",
            "signature.param_type: f parameter 0": "silently_wrong",
        })

    def test_each_doubt_marks_its_own_fact(self) -> None:
        record = {"residuals": [{"cause": "unproven-return"}],
                  "verdict": {"unassigned": [{"cause": "unadmitted-argument", "name": "rdx"}]}}
        self.assertEqual(graded.doubts_of(record), graded.Doubts(result=True, arity=True))
        self.assertEqual(verdicts(function(), said(graded.doubts_of(record))), {
            "signature.return: f return": "marked",
            "signature.param_count: f parameters": "marked",
            "signature.param_type: f parameter 0": "silently_wrong",
        })
        self.assertTrue(graded.doubts_of({"residuals": [{"cause": "gap", "gap": "UnresolvedIndirectBranch"}]}).control)

    def test_the_local_count_doubt_marks_a_wrong_count_and_nothing_else(self) -> None:
        # Ruling 2026-12-27 (D886): one source local at entry - 16, as an int.
        fn = function(locals=[truths.Local("n", INT, None, -16)], shape=source.Shape("f", "", 1, 1, 0, 0), tables=())
        slot, spare = ("stack_m16", "uint64_t", "stack:-16"), ("t1", "uint64_t", "carrier")

        def every(doubts: graded.Doubts, *held) -> dict[str, str]:
            answer = said(doubts, locals=list(held), shape=source.Shape("f", "", 1, 0, 0, 0))
            return {f.ident: f.verdict for f in graded.facts(fn, answer, NoStructs(), [], [], True, {})}

        doubt = graded.doubts_of({"verdict": {"source_local_count_unknown": True}})
        self.assertEqual(doubt, graded.Doubts(local_count=True))
        stated, silent = every(doubt, slot, spare), every(graded.Doubts(), slot, spare)
        self.assertEqual(silent["locals.slot_type: f local n at -16"], "silently_wrong")
        self.assertEqual(silent["control.loops: f loops"], "silently_wrong")
        self.assertEqual({k: v for k, v in stated.items() if silent[k] != v}, {"locals.count: f locals": "marked"})
        self.assertEqual(silent["locals.count: f locals"], "silently_wrong")
        for doubts in (doubt, graded.Doubts()):
            self.assertEqual(every(doubts, slot)["locals.count: f locals"], "correct")

    def test_only_a_stated_doubt_marks_the_local_count(self) -> None:
        for verdict in (None, {}, {"source_local_count_unknown": False}, {"source_local_count_unknown": "unknown"}):
            self.assertFalse(graded.doubts_of({"verdict": verdict}).local_count)
        self.assertFalse(graded.doubts_of({"residuals": [{"cause": "source_local_count_unknown"}]}).local_count)

    def test_the_loop_count_doubt_marks_a_wrong_loop_count_and_nothing_else(self) -> None:
        # Ruling 2026-12-29 (D910): one source loop, one table switch of one case and one local; r2s prints two of each.
        site = source.Switch("f.c", 3, 1)
        fn = function(locals=[truths.Local("n", INT, None, -16)],
                      shape=source.Shape("f", "f.c", 1, 1, 1, 1, (site,)), tables=(site,))

        def every(doubts: graded.Doubts, loops: int) -> dict[str, str]:
            answer = said(doubts, locals=[("t1", "uint64_t", "carrier"), ("t2", "uint64_t", "carrier")],
                          shape=source.Shape("f", "", 1, loops, 2, 2))
            return {f.ident: f.verdict for f in graded.facts(fn, answer, NoStructs(), [], [], True, {})}

        doubt = graded.doubts_of({"verdict": {"loop_count_incomplete": True}})
        self.assertEqual(doubt, graded.Doubts(loop_count=True))
        stated, silent = every(doubt, 2), every(graded.Doubts(), 2)
        for wrong in ("control.loops: f loops", "control.switches: f switches", "control.cases: f cases"):
            self.assertEqual(silent[wrong], "silently_wrong")
        self.assertEqual({k: v for k, v in stated.items() if silent[k] != v}, {"control.loops: f loops": "marked"})
        # A count that is right stays correct beside the doubt, as a local count does.
        self.assertEqual(every(doubt, 1)["control.loops: f loops"], "correct")
        self.assertEqual(every(graded.Doubts(control=True), 2)["control.loops: f loops"], "marked")

    def test_only_a_stated_doubt_marks_the_loop_count(self) -> None:
        for verdict in (None, {}, {"loop_count_incomplete": False}, {"loop_count_incomplete": "true"}):
            self.assertFalse(graded.doubts_of({"verdict": verdict}).loop_count)
        self.assertFalse(graded.doubts_of({"residuals": [{"cause": "loop_count_incomplete"}]}).loop_count)

    def test_a_type_marker_marks_its_own_type(self) -> None:
        answer = said(proto=c_types.parse_prototype("r2sleigh_result_u32 f(r2sleigh_word_u32 a)"))
        self.assertEqual(verdicts(function(), answer)["signature.param_type: f parameter 0"], "marked")


class MemberTest(unittest.TestCase):
    def setUp(self) -> None:
        self.real = truths.struct_members
        truths.struct_members = lambda dwarf, offset: [(0, 4, INT, "a", None), (8, 8, WIDE, "b", None)] if offset else None

    def tearDown(self) -> None:
        truths.struct_members = self.real

    def test_a_struct_local_whose_slot_r2s_does_not_report_keeps_its_members_as_missing(self) -> None:
        # Codex on #497: the members were dropped, so reporting the slot later moved the graded fact count.
        pointer = c_types.parse_type("int32_t*")
        fn = function(locals=[truths.Local("p", pointer, 0x40, -24)])
        unreported = {k: v for k, v in verdicts(fn, said()).items() if k.startswith("struct.member")}
        self.assertEqual(unreported, {"struct.member: f local p->a": "missing", "struct.member: f local p->b": "missing"})
        layout = {"struct s": [(0, 4, INT), (8, 8, WIDE)]}
        reported = said(locals=[("stack_m24", "struct s*", "carrier")], records=graded.source_verdict.Records(structs=layout))
        members = {k: v for k, v in verdicts(fn, reported).items() if k.startswith("struct.member")}
        self.assertEqual(members, {"struct.member: f local p->a": "correct", "struct.member: f local p->b": "correct"})


    def member_verdicts(self, code: str) -> dict[str, str]:
        fn = function(locals=[truths.Local("p", c_types.parse_type("int32_t*"), 0x40, -24)])
        reported = said(locals=[("stack_m24", "struct s*", "carrier")], records=graded.records(code))
        return {k: v for k, v in verdicts(fn, reported).items() if k.startswith("struct.member")}

    def test_an_array_is_laid_at_its_element_alignment(self) -> None:
        # `{int32_t a; uint64_t b[1];}`: cc lays b at 8, where DWARF states it; an alignment of 1 put it at 4.
        members = self.member_verdicts("struct s {\n    int32_t f_0;\n    uint64_t f_8[1];\n};\n")
        self.assertEqual(members, {"struct.member: f local p->a": "correct", "struct.member: f local p->b": "correct"})

    def test_the_members_before_one_the_gate_cannot_lay_out_are_graded(self) -> None:
        members = self.member_verdicts("struct s {\n    int16_t f_0;\n    union u f_8;\n};\n")
        self.assertEqual(members, {"struct.member: f local p->a": "silently_wrong",
                                   "struct.member: f local p->b": "missing"})

    def test_an_unproven_pointee_marks_a_pointer_member_at_its_offset_alone(self) -> None:
        # D883: laid over another member, the spelling is a wrong place and stays silent.
        truths.struct_members = lambda dwarf, offset: [(8, 8, c_types.parse_type("char*"), "s", None)] if offset else None
        self.assertEqual(self.member_verdicts("struct s {\n    uint8_t _pad_0[8];\n    r2sleigh_unproven_u8* f_8;\n};\n"),
                         {"struct.member: f local p->s": "marked"})
        truths.struct_members = lambda dwarf, offset: [(4, 8, c_types.parse_type("char*"), "s", None)] if offset else None
        self.assertEqual(self.member_verdicts("struct s {\n    r2sleigh_unproven_u8* f_0;\n};\n"),
                         {"struct.member: f local p->s": "silently_wrong"})


class ArrayMemberTest(unittest.TestCase):
    """An array member holds every dimension as cc lays it out; a scalar array's elements are graded by its element."""

    @classmethod
    def setUpClass(cls) -> None:
        source = ("struct T { short x; short y; };\nstruct S { int a[2][3]; int b; short c[4]; struct T t[2]; };\n"
                  "int f(struct S *p) { return p->b + p->a[1][2] + p->c[1] + p->t[1].y; }\n"
                  "struct __attribute__((packed)) P { char x; int a[2]; };\nint g(struct P *q) { return q->a[1]; }\n"
                  "struct N { char *s[2]; };\nchar *h(struct N *n) { return n->s[1]; }\n")
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "s.c").write_text(source)
            subprocess.run(["cc", "-g", "-O0", "-c", "s.c", "-o", "s.o"], cwd=directory, check=True)
            cls.dwarf = truths.Dwarf.read(Path(directory) / "s.o")
        cls.pointer = next(s for s in cls.dwarf.subprograms() if s.name == "f").parameters[0].type_offset
        cls.packed = next(s for s in cls.dwarf.subprograms() if s.name == "g").parameters[0].type_offset
        cls.names = next(s for s in cls.dwarf.subprograms() if s.name == "h").parameters[0].type_offset

    def facts(self, *fields: str, pointer: int | None = None) -> dict[str, graded.Fact]:
        answer = defines("struct fcn_10_arg0 {\n" + "".join(f"    {f};\n" for f in fields) + "};\n")
        actual = c_types.parse_type("struct fcn_10_arg0*")
        at = self.pointer if pointer is None else pointer
        return {f.label: f for f in graded.member_facts(self.dwarf, "f", "p", at, actual, answer)}

    def members(self, *fields: str) -> dict[str, str]:
        return {label: fact.verdict for label, fact in self.facts(*fields).items()}

    def test_an_element_inside_a_multidimensional_array_is_graded_by_its_type(self) -> None:
        # Codex on #539: `a` is 24 bytes, so byte 16 is `a[1][1]`, not padding before `b` at 24.
        got = self.members("uint8_t _pad_0[16]", "int32_t f_10", "uint8_t _pad_14[4]", "int32_t f_18", "int16_t f_1c[4]")
        self.assertEqual(got, {"f p->a": "missing", "f p->b": "correct", "f p->c": "correct", "f p->t": "missing"})
        self.assertEqual(self.members("uint8_t _pad_0[16]", "uint32_t f_10")["f p->a"], "silently_wrong")
        self.assertEqual(self.members("int32_t f_0", "uint32_t f_4")["f p->a"], "silently_wrong")
        narrow = self.facts("uint8_t _pad_0[16]", "int16_t f_10")["f p->a"]
        self.assertEqual((narrow.verdict, narrow.bucket), ("silently_wrong", "misplaced"))
        # The packed `a` starts at 1: an `int32_t` at 4 straddles `a[0]` and `a[1]`.
        packed = self.facts("uint8_t _pad_0[4]", "int32_t f_4", pointer=self.packed)
        self.assertEqual(packed["f p->a"].verdict, "silently_wrong")

    def test_an_array_stated_whole_is_graded_by_its_element(self) -> None:
        got = self.members("int32_t f_0[6]", "uint8_t _pad_18[4]", "uint16_t f_1c[4]")
        self.assertEqual(got, {"f p->a": "correct", "f p->b": "missing", "f p->c": "silently_wrong", "f p->t": "missing"})
        self.assertEqual(self.members("uint32_t f_0[6]")["f p->a"], "silently_wrong")

    def test_a_marked_element_hides_no_silent_one(self) -> None:
        # D883: `r2sleigh_unproven_u8*` is marked, and an integer in the next element's place is still silent. The
        # record is one r2s recovered, so right elements that fill the array are missing (D911).
        doubted = "r2sleigh_unproven_u8* f_{}"
        for fields, how in (((doubted.format(0), doubted.format(8)), "marked"), (("char* f_0", doubted.format(8)), "marked"),
                            ((doubted.format(0), "uint64_t f_8"), "silently_wrong"),
                            (("uint64_t f_0", doubted.format(8)), "silently_wrong"), (("char* f_0",), "missing"),
                            (("char* f_0", "char* f_8"), "missing"), (("char* f_0[2]",), "correct")):
            with self.subTest(fields=fields):
                self.assertEqual(self.facts(*fields, pointer=self.names)["f p->s"].verdict, how)

    def test_an_array_stated_in_part_is_never_one_the_code_never_accesses(self) -> None:
        # D922 asks of a member r2s says nothing of; a part of `a` or `t` is something.
        def never(*fields: str) -> dict[str, str]:
            answer = defines("struct fcn_10_arg0 {\n" + "".join(f"    {f};\n" for f in fields) + "};\n")
            return {f.label[-1]: f.verdict for f in graded.member_facts(
                self.dwarf, "f", "p", self.pointer, c_types.parse_type("struct fcn_10_arg0*"), answer, lambda *_: True)}
        untouched = dict.fromkeys("abct", "never_accessed")
        self.assertEqual(never("uint8_t _pad_0[44]"), untouched)
        self.assertEqual(never("int32_t f_0"), {**untouched, "a": "missing"})

    def test_a_part_of_an_array_of_structs_stays_wrong_where_it_disagrees(self) -> None:
        self.assertEqual(self.members("uint8_t _pad_0[38]", "int32_t f_26")["f p->t"], "silently_wrong")


class RecordArrayTest(unittest.TestCase):
    """An array of records is one member of its full size (ruling 2026-12-29); its count and its element are compared."""

    T = "struct T {\n    int16_t x;\n    int32_t y;\n    char* s;\n};\n"
    U = T.replace("struct T", "struct U")
    S = "struct S {\n    int32_t n;\n    struct T t[4];\n    int64_t z;\n};\n"

    @classmethod
    def setUpClass(cls) -> None:
        fields = "short x; int y; char *s;"
        source = (f"struct T {{ {fields} }};\nstruct U {{ {fields} }};\n"
                  "struct S { int n; struct T t[4]; long z; };\nint f(struct S *p, struct U *u) { return p->n + u->y; }\n"
                  "struct V { struct T t[2]; };\nstruct W { struct V v[3]; };\nint g(struct W *p) { return p->v[1].t[1].y; }\n"
                  "struct One { struct T t[1]; };\nint h(struct One *p) { return p->t[0].y; }\n"
                  "struct B { int a; int b : 3; };\nstruct Q { int a; union { int i; float f; } u; };\n"
                  "struct R { struct B b[2]; struct Q q[2]; };\nint k(struct R *p) { return p->b[1].a + p->q[1].a; }\n"
                  "struct G { struct T t[2][3]; };\nint m(struct G *p) { return p->t[1][2].y; }\n"
                  "struct L { long a; };\nstruct Held { struct L w[1]; };\nlong w(struct Held *p) { return p->w[0].a; }\n"
                  "struct Y { long a; struct S s; };\nint y(struct Y *p) { return p->s.t[1].y; }\n"
                  "struct K { int n; int a[4]; char *s[2]; float f[2]; int d[2][3]; struct { long q; short h[4]; } i; };\n"
                  "struct P { struct K k[2]; };\nint c(struct P *p) { return p->k[1].n; }\n"
                  "struct M { struct V v[2]; };\nstruct N { struct M m[2]; };\nint o(struct N *p) { return p->m[1].v[1].t[1].y; }\n")
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "s.c").write_text(source)
            subprocess.run(["cc", "-g", "-O0", "-c", "s.c", "-o", "s.o"], cwd=directory, check=True)
            cls.dwarf = truths.Dwarf.read(Path(directory) / "s.o")
        cls.pointers = {s.name: s.parameters[0].type_offset for s in cls.dwarf.subprograms()}

    def members(self, name: str, tag: str, code: str) -> dict[str, str]:
        found = graded.member_facts(self.dwarf, name, "p", self.pointers[name], c_types.parse_type(f"struct {tag}*"),
                                    defines(code))
        return {fact.label.removeprefix(f"{name} p->"): fact.verdict for fact in found}

    def test_the_whole_array_is_right(self) -> None:
        self.assertEqual(self.members("f", "S", self.T + self.S), {"n": "correct", "t": "correct", "z": "correct"})

    def test_a_near_wrong_array_stays_wrong(self) -> None:
        for old, new in (("struct T t[4]", "struct T t[3]"), ("struct T t[4]", "struct T t[5]"),
                         ("struct T t[4]", "struct U t[4]"), ("struct T t[4]", "struct T t"),
                         ("struct T t[4]", "uint8_t t[64]"), ("struct T t[4]", "uint64_t t[8]"),
                         ("    struct T t", "    int64_t w;\n    struct T t"),
                         ("int32_t y", "uint32_t y"), ("char* s", "uint64_t s"),
                         ("int32_t y;", "int32_t y;\n    int64_t w;"), ("char* s;", "char* s;\n    int64_t w;")):
            with self.subTest(old=old, new=new):
                self.assertEqual(self.members("f", "S", (self.T + self.U + self.S).replace(old, new))["t"], "silently_wrong")

    def test_an_array_of_one_is_no_single_record(self) -> None:
        one = "struct One {\n    struct T t[1];\n};\n"
        self.assertEqual(self.members("h", "One", self.T + one), {"t": "correct"})
        self.assertEqual(self.members("h", "One", self.T + one.replace("[1]", "")), {"t": "silently_wrong"})

    def test_a_scalar_over_the_whole_array_is_wrong(self) -> None:
        for spelled in ("int64_t w;", "int64_t w[1];"):
            code = f"struct Held {{\n    {spelled}\n}};\n"
            self.assertEqual(self.members("w", "Held", code), {"w": "silently_wrong"})

    def test_an_array_inside_the_element_is_compared_too(self) -> None:
        inner = "struct V {\n    struct T t[2];\n};\n"
        outer = "struct W {\n    struct V v[3];\n};\n"
        self.assertEqual(self.members("g", "W", self.T + inner + outer), {"v": "correct"})
        self.assertEqual(self.members("g", "W", self.T.replace("int32_t y", "float y") + inner + outer),
                         {"v": "silently_wrong"})
        self.assertEqual(self.members("g", "W", self.T + self.U + inner.replace("struct T", "struct U") + outer),
                         {"v": "silently_wrong"})

    def test_an_element_the_layout_leaves_open_is_missing(self) -> None:
        code = self.T.replace("int16_t x;", "uint8_t _pad_0[2];") + self.S
        self.assertEqual(self.members("f", "S", code)["t"], "missing")
        code = ("struct B {\n    int32_t a;\n    uint8_t _pad_4[4];\n};\nstruct Q {\n    int32_t a;\n    int32_t u;\n};\n"
                "struct R {\n    struct B b[2];\n    struct Q q[2];\n};\n")
        self.assertEqual(self.members("k", "R", code), {"b": "missing", "q": "missing"})
        self.assertEqual(self.members("k", "R", code.replace("q[2]", "q[3]")), {"b": "missing", "q": "silently_wrong"})
        named = "struct Z {\n    int32_t a;\n    int32_t u;\n};\n" + code.replace("struct Q q", "struct Z q")
        self.assertEqual(self.members("k", "R", named), {"b": "missing", "q": "silently_wrong"})

    def test_a_part_that_cannot_be_compared_hides_no_wrong_member(self) -> None:
        code = ("struct B {\n    int32_t a;\n    uint8_t _pad_4[4];\n};\nstruct Q {\n    int32_t a;\n    int32_t u;\n};\n"
                "struct R {\n    struct B b[2];\n    struct Q q[2];\n};\n")
        self.assertEqual(self.members("k", "R", code.replace("int32_t a", "float a")),
                         {"b": "silently_wrong", "q": "silently_wrong"})

    K = ("struct I {\n    int64_t q;\n    int16_t h[4];\n};\n"
         "struct K {\n    int32_t n;\n    int32_t a[4];\n    char* s[2];\n    float f[2];\n    int32_t d[6];\n    struct I i;\n};\n")
    P = "struct P {\n    struct K k[2];\n};\n"

    def test_a_member_of_the_element_stated_in_part_is_missing_and_apart_is_wrong(self) -> None:
        self.assertEqual(self.members("c", "P", self.K + self.P), {"k": "correct"})
        for old, ty, count, width in (("int32_t a[4]", "int32_t", 4, 4), ("char* s[2]", "char*", 2, 8),
                                      ("float f[2]", "float", 2, 4), ("int32_t d[6]", "int32_t", 6, 4),
                                      ("int16_t h[4]", "int16_t", 4, 2)):
            self.assertIn(old, self.K)
            for stated in range(count + 1):
                # The first `stated` elements one by one, and the rest as bytes that state nothing.
                fields = [f"{ty} e_{index}" for index in range(stated)]
                fields += [f"{ty} _pad_e[{count - stated}]"] if stated < count else []
                with self.subTest(member=old, stated=stated):
                    code = self.K.replace(old, ";\n    ".join(fields)) + self.P
                    self.assertEqual(self.members("c", "P", code), {"k": "silently_wrong" if stated == count else "missing"})
                    # A part left open hides no wrong part.
                    self.assertEqual(self.members("c", "P", code.replace("int32_t n;", "float n;")), {"k": "silently_wrong"})

    def test_a_part_stated_only_past_the_first_element_is_missing(self) -> None:
        for fields in ("int32_t _pad_e[3];\n    int32_t e_3", "int32_t e_0;\n    int32_t _pad_e[2];\n    int32_t e_3"):
            self.assertEqual(self.members("c", "P", self.K.replace("int32_t a[4]", fields) + self.P), {"k": "missing"})

    def test_a_part_in_an_inner_array_of_records_is_missing(self) -> None:
        v = "struct V {\n    struct T t[2];\n};\n"
        outer = "struct M {\n    struct V v[2];\n};\nstruct N {\n    struct M m[2];\n};\n"
        self.assertEqual(self.members("o", "N", self.T + v + outer), {"m": "correct"})
        open_t = self.T.replace("int16_t x;", "uint8_t _pad_0[2];")
        self.assertEqual(self.members("o", "N", open_t + v + outer), {"m": "missing"})
        for cut in ("struct T t;\n    uint8_t _pad_t[16];", "struct T t[1];\n    uint8_t _pad_t[16];"):
            self.assertNotEqual(self.members("o", "N", self.T + v.replace("struct T t[2];", cut) + outer), {"m": "correct"})

    def test_an_array_in_a_record_held_by_value_is_read_there(self) -> None:
        outer = "struct Y {\n    int64_t a;\n    struct S s;\n};\n"
        right = {"a": "correct", "s.n": "correct", "s.t": "correct", "s.z": "correct"}
        self.assertEqual(self.members("y", "Y", self.T + self.S + outer), right)
        self.assertEqual(self.members("y", "Y", self.T + self.U + self.S.replace("struct T", "struct U") + outer),
                         {**right, "s.t": "silently_wrong"})

    def test_a_flat_spelling_of_two_dimensions_is_wrong(self) -> None:
        self.assertEqual(self.members("m", "G", self.T + "struct G {\n    struct T t[6];\n};\n"), {"t": "silently_wrong"})

    def test_two_definitions_that_count_the_array_apart_state_none(self) -> None:
        twice = self.S.replace("struct T t[4]", "struct T t[3];\n    struct T u")
        for code in (self.S + twice, twice + self.S):
            self.assertEqual(self.members("f", "S", self.T + code)["t"], "silently_wrong")


class MemberNameTest(unittest.TestCase):
    """A name of the source is wrong on bytes that share no extent of it (ROADMAP D905, D912)."""

    # Each source, r2s's C for it, and the members whose names are wrong.
    CASES = {
        "a struct named after its only member": (
            "struct I { int b; }; struct T { long a; struct I i; };",
            "struct Z { int32_t zz; }; struct T { int64_t a; struct Z b; };", ()),
        "an unnamed struct named after its only member": (
            "struct T { struct { char *next; }; short u; };",
            "struct Z { char* f; }; struct T { struct Z next; int16_t u; };", ()),
        "a member and a flattened one, where one name is a struct's too": (
            "struct B { double i; }; struct A { struct B b; }; struct T { char *len; struct A a; double b; };",
            "struct T { char* len; double b; double i; };", ("a.b.i", "b")),
        "a flattened member of a name the outer struct has too, right": (
            "struct I { long q; double n; }; struct T { struct I i; double n; };",
            "struct T { int64_t q; double n; double n_2; };", ("i.n",)),
        "the same C but for the outer name, which moved": (
            "struct I { long q; double n; }; struct T { struct I i; double n; };",
            "struct T { int64_t q; double n; double zz; };", ("i.n",)),
        "two structs of one member that trade names, which is the C of two named after their member": (
            "struct R { int f; }; struct Q { long b; }; struct T { struct R b; struct Q f; };",
            "struct R { int32_t f; }; struct Q { int64_t b; }; struct T { struct R f; struct Q b; };", ()),
        "a name moved into a struct of one member that keeps its name": (
            "struct I { int b; }; struct T { struct I i; struct { int i; } k; long b; };",
            "struct I { int32_t k; }; struct T { struct I i; struct I zz; int64_t b; };", ("i.b",)),
        "a struct named after its only member, with that name in a struct of that name elsewhere": (
            "struct I { int b; }; struct X { int q; long b; }; struct T { struct I i; struct X b; };",
            "struct I { int32_t b; }; struct X { int32_t q; int64_t b; }; struct T { struct I b; struct X b_2; };", ()),
        "a struct and its only member, both named after structs around them": (
            "struct I { int b; }; struct K { struct I i; int z; }; struct N { struct K k; int w; }; "
            "struct H { int q; long n; }; struct S { struct H k; }; struct T { struct N n; struct S s; };",
            "struct I { int32_t n; }; struct N { struct I k; int32_t z; int32_t w; }; struct T { struct N n; };",
            ("n.k.i.b",)),
        "an only member that keeps its name in a struct named after a member of it": (
            "struct B { int k; int m; }; struct I { struct B b; }; struct H { int q; char b; }; struct S { struct H k; }; "
            "struct T { struct I i; struct S s; };",
            "struct B { int32_t k; int32_t m; }; struct I { struct B b; }; struct T { struct I k; };", ("i.b.k", "i.b.m")),
        "an only member named after a struct around the one that keeps its name": (
            "struct I { int b; }; struct K { struct I i; int z; }; struct H { int q; long k; }; "
            "struct T { struct K k; struct H i; };",
            "struct I { int32_t k; }; struct T { struct I i; int32_t z; };", ("k.i.b",)),
        "a member named after one two structs down in the struct of that name": (
            "struct M { int next; }; struct I { struct M m; short len[3]; }; struct T { struct I next; long k; };",
            "struct I { int32_t zz; int16_t next[3]; }; struct T { struct I next; int64_t k; };", ("next.len",)),
        "a member named after an arm of a union beside it": (
            "struct M { union { long l; char s[3]; } u; int k; }; struct T { struct M m; };",
            "struct M { uint64_t u; int32_t l; }; struct T { struct M m; };", ("m.k",)),
        "a right flattened name, where the other member's type is another DIE of one spelling": (
            "struct I { long q; long n; }; struct T { struct I i; long long n; };",
            "struct T { int64_t q; int64_t n; int64_t n_2; };", ("i.n",)),
        "an array stated in part, whose bytes no one member holds": (
            "struct T { int a[4]; long q; };", "struct T { int32_t q; uint8_t _pad_4[12]; };", ()),
        "a name moved into the elements of an array of structs": (
            "struct E { int a; long b; }; struct T { struct E e[2]; int c; };",
            "struct E { int32_t c; int64_t b; }; struct T { struct E e[2]; int32_t a; };", ("c",)),
        "a struct named after its only member, which keeps its name": (
            "struct I { int b; }; struct T { long a; struct I i; };",
            "struct I { int32_t b; }; struct T { int64_t a; struct I b; };", ()),
        "one name moved out of a flattened struct": (
            "struct I { int a; long b; }; struct T { struct I i; int c; };",
            "struct T { int32_t zz; int64_t a; int32_t c; };", ("i.b",)),
        "one name moved in an unnamed struct r2s names": (
            "struct T { struct { int a; int b; }; long k; };",
            "struct Z { int32_t zz; int32_t a; }; struct T { struct Z f_0; int64_t k; };", (".b",)),
        "three names rotated in a flattened struct": (
            "struct I { int a; int b; int c; }; struct T { struct I i; long k; };",
            "struct T { int32_t b; int32_t c; int32_t a; int64_t k; };", ("i.a", "i.b", "i.c")),
        "three names rotated in a renamed struct": (
            "struct I { int a; int b; int c; }; struct T { struct I i; long k; };",
            "struct I { int32_t b; int32_t c; int32_t a; }; struct T { struct I zz; int64_t k; };", ("i.a", "i.b", "i.c")),
        "a union named by an arm": (
            "struct I { union { long l; char s[8]; }; int k; }; struct T { struct I i; long l; };",
            "struct T { uint64_t l; int32_t k; int64_t l_2; };", ()),
        "a member named by an arm of another union": (
            "struct T { union { int p; float q; } u; int k; };",
            "struct T { uint32_t u; int32_t p; };", ("k",)),
        "last names exchanged under structs that keep theirs": (
            "struct I { unsigned next; }; struct J { unsigned u; }; struct T { struct I next; struct J b; long k; };",
            "struct I { uint32_t u; }; struct J { uint32_t next; }; struct T { struct I next; struct J b; int64_t k; };",
            ("next.next", "b.u")),
        "a member exchanged with one of its struct's name": (
            "struct I { int len; char *a; }; struct T { struct I len; long k; };",
            "struct T { int32_t a; char* len; int64_t k; };", ("len.len",)),
        "a member named after another one of its struct, which has that name too": (
            "struct I { int next; short len[3]; }; struct T { struct I next; long k; };",
            "struct I { int32_t zz; int16_t next[3]; }; struct T { struct I next; int64_t k; };", ("next.len",)),
        "a union named by an arm shorter than it": (
            "struct I { union { long l; char s[3]; }; int k; }; struct T { struct I i; long l; };",
            "struct T { uint64_t s; int32_t k; int64_t l; };", ()),
        "a struct r2s adds, named after a struct that holds no byte": (
            "struct E {}; struct T { struct E e; int a; int b; long k; };",
            "struct Z { int32_t a; int32_t b; }; struct T { struct Z e; int64_t k; };", ("a", "b")),
        "a flattened struct that reuses a name": (
            "struct In { int a; }; struct G { struct In g; long a; }; struct T { struct G g; int a; };",
            "struct In { int32_t a; }; struct T { struct In g; int64_t a; int32_t a2; };", ()),
        "two structs of one type exchanged, with members of their names": (
            "struct P { int x; int y; }; struct T { struct P x; struct P y; long k; };",
            "struct P { int32_t x; int32_t y; }; struct T { struct P y; struct P x; int64_t k; };",
            ("x.x", "x.y", "y.x", "y.y")),
        "two structs exchanged that each hold a member of the other's name": (
            "struct A { int b; int c; }; struct B { int a; int c; }; struct T { struct A a; struct B b; long k; };",
            "struct A { int32_t b; int32_t c; }; struct B { int32_t a; int32_t c; }; "
            "struct T { struct A b; struct B a; int64_t k; };", ("a.b", "a.c", "b.a", "b.c")),
        "the name of a struct that holds no byte": (
            "struct E {}; struct T { struct E e; int a; long b; };",
            "struct T { int32_t e; int64_t b; };", ("a",)),
        "the name of a bit-field": (
            "struct T { unsigned a : 3; unsigned : 0; int b; };",
            "struct T { uint8_t _pad_0[4]; int32_t a; };", ("b",)),
        "the name of a member of an array's elements": (
            "struct E { int q; int a; }; struct T { struct E u[2]; int k; };",
            "struct E { int32_t q; int32_t a; }; struct T { struct E u[2]; int32_t q; };", ("k",)),
        "a name of the struct around the member, past a member of that name": (
            "struct X { int a; int x; long b; }; struct T { struct X x; };",
            "struct T { int32_t a; int32_t zz; int64_t x; };", ()),
        "a name of a member in a struct r2s regroups": (
            "struct X { int b; int x; int c; }; struct T { int a; struct X x; };",
            "struct Z { int32_t a; int32_t b; int32_t zz; }; struct T { struct Z x; int32_t c; };", ()),
        "offset names of a recovered struct held by value": (
            "struct I { int f_4; int f_0; }; struct T { long a; struct I i; };",
            "struct fcn_10_at_58 { int32_t f_0; int32_t f_4; }; struct T { int64_t a; struct fcn_10_at_58 i; };", ("i.f_4", "i.f_0")),
        "a struct that trades names with its first member": (
            "struct I { int u; int v; }; struct T { struct I i; long k; };",
            "struct I { int32_t i; int32_t v; }; struct T { struct I u; int64_t k; };", ("i.u", "i.v")),
        "an array named after a member of its elements": (
            "struct E { int q; int a; }; struct T { struct E u[2]; long a; };",
            "struct E { int32_t q; int32_t a; }; struct T { struct E a[2]; int64_t zz; };", ("u",)),
        "two structs exchanged that each hold a member of their new name": (
            "struct A { char *e; }; struct B { signed char g; signed char f[3]; }; struct T { struct A g; struct B e; };",
            "struct A { char* e; }; struct B { int8_t g; int8_t f[3]; }; struct T { struct A e; struct B g; };",
            ("e.g", "e.f")),
        "a struct around a whole struct, named after its first member": (
            "struct I { int k; int u; }; struct T { struct I a; long m; };",
            "struct I { int32_t k; int32_t u; }; struct W { struct I k; }; struct T { struct W a; int64_t m; };", ()),
    }

    def test_each_case(self) -> None:
        for name, (declared, said, wrong) in self.CASES.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                (Path(directory) / "s.c").write_text(f"{declared}\nint f(struct T *p) {{ return p != 0; }}\n")
                subprocess.run(["cc", "-g", "-O0", "-c", "s.c", "-o", "s.o"], cwd=directory, check=True)
                dwarf = truths.Dwarf.read(Path(directory) / "s.o")
                (function,) = dwarf.subprograms()
                code = said.replace("{ ", "{\n    ").replace("; }", ";\n}").replace("}; ", "};\n")
                code = re.sub(r"; (?=\S)", ";\n    ", code) + "\n"
                facts = list(graded.member_facts(dwarf, "f", "p", function.parameters[0].type_offset,
                                                 c_types.parse_type("struct T*"), defines(code)))
                self.assertEqual({f.label.removeprefix("f p->"): f.bucket for f in facts if f.verdict == "silently_wrong"},
                                 dict.fromkeys(wrong, "swapped_member"))


class MemberLineTest(unittest.TestCase):
    """Every member line `r2types::c_object_declaration` can spell is graded, or its record's facts are unread by name
    (ruling 2026-12-31, doc/adr-dwarf-truth.md, "The member lines the gate reads")."""

    SOURCE = (
        "typedef void Fn(int);\nstruct In { int x; signed char c; };\n"
        "union V { long i; double d; struct In in; void (*f)(int); unsigned char b[8]; void *p; };\n"
        "struct F { void *(*al)(void *, int, int); int (*(*pick)(int))(long); unsigned char (*row)[16];\n"
        "           const char *const names[3]; void (*ops[2])(void); int n; };\n"
        "struct U { int tag; union V v; union V many[2]; long after; };\n"
        "struct B { unsigned a : 3; unsigned b : 7; signed char c; long d : 40; long e; };\n"
        "struct H { short s; struct B in; int z; };\n"
        "struct M { unsigned char len[6][258]; int z; };\nstruct A { int n; struct B b[2]; };\n"
        "union W { struct In in; unsigned lo : 4; int k[2]; union V v; };\nstruct X { union W w; int t; };\n"
        "typedef struct { int u; long w; } Td;\nstruct T { long n; Td t[2]; };\n"
        "struct P { _Complex float (*cb)(int); struct { _Complex float (*cb)(int); } in; union { void (*f)(int); long q; } a; long l; };\n"
        + "".join(f"int f{s}(struct {s} *p) {{ return *(int *)p; }}\n" for s in "FUBHMAXPT"))
    IN = "struct In {\n    int32_t x;\n    int8_t c;\n};\n"
    V = IN + ("union V {\n    int64_t i;\n    double d;\n    struct In in;\n    void (*f)(int32_t);\n    uint8_t b[8];\n"
              "    void* p;\n};\n")
    F = ("struct F {\n    void* (*al)(void*, int32_t, int32_t);\n    int32_t (*(*pick)(int32_t))(int64_t);\n"
         "    uint8_t (*row)[16];\n    const char* const names[3];\n    void (*ops[2])(void);\n    int32_t n;\n};\n")
    U = V + "struct U {\n    int32_t tag;\n    union V v;\n    union V many[2];\n    int64_t after;\n};\n"
    B = ("struct B {\n    uint32_t a : 3;\n    uint32_t b : 7;\n    int8_t c;\n    int64_t d : 40;\n    int64_t e;\n};\n")
    W = V + ("union W {\n    struct In in;\n    uint32_t lo : 4;\n    int32_t k[2];\n    union V v;\n};\n"
             "struct X {\n    union W w;\n    int32_t t;\n};\n")

    @classmethod
    def setUpClass(cls) -> None:
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "s.c").write_text(cls.SOURCE)
            subprocess.run(["cc", "-g", "-O0", "-c", "s.c", "-o", "s.o"], cwd=directory, check=True)
            cls.dwarf = truths.Dwarf.read(Path(directory) / "s.o")
        cls.pointers = {s.name: s.parameters[0].type_offset for s in cls.dwarf.subprograms()}

    def facts(self, tag: str, code: str) -> dict[str, graded.Fact]:
        found = graded.member_facts(self.dwarf, "f", "p", self.pointers[f"f{tag}"], c_types.parse_type(f"struct {tag}*"),
                                    defines(code))
        return {fact.label.removeprefix("f p->"): fact for fact in found}

    def members(self, tag: str, code: str) -> dict[str, str]:
        return {name: fact.verdict for name, fact in self.facts(tag, code).items()}

    def check(self, tag: str, right: str, rows: tuple[tuple[str, str, str, str], ...]) -> None:
        """``right`` is right in full, and each row's edit moves its one member alone."""
        whole = self.members(tag, right)
        self.assertEqual(set(whole.values()), {"correct"}, whole)
        for old, new, name, verdict in rows:
            with self.subTest(old=old, new=new):
                self.assertEqual(right.count(old), 1)
                self.assertEqual(self.members(tag, right.replace(old, new)), {**whole, name: verdict})

    def test_function_pointers_and_pointers_to_arrays(self) -> None:
        silent = "silently_wrong"
        self.check("F", self.F, (
            ("void* (*al)", "int32_t (*al)", "al", silent), ("(void*, int32_t, int32_t)", "(void*, int32_t)", "al", silent),
            ("(void*, int32_t, int32_t)", "(void*, uint32_t, int32_t)", "al", silent),
            ("(void*, int32_t, int32_t)", "(void*, int32_t, int32_t, ...)", "al", silent),
            ("void* (*al)(void*, int32_t, int32_t)", "void* al", "al", silent),
            ("void* (*al)(void*, int32_t, int32_t)", "uint64_t al", "al", silent),
            ("(int64_t)", "(int32_t)", "pick", silent), ("(*pick)(int32_t)", "(*pick)(void)", "pick", silent),
            ("int32_t (*(*pick)(int32_t))(int64_t)", "int32_t (*pick)(int32_t)", "pick", silent),
            ("[16]", "[8]", "row", silent), ("uint8_t (*row)", "int8_t (*row)", "row", silent),
            ("uint8_t (*row)[16]", "uint8_t* row", "row", silent), ("const char*", "char*", "names", silent),
            # The object's own `const`: right with it or without it, and wrong where the source declares none.
            ("const names", "names", "names", "correct"), ("int32_t n;", "const int32_t n;", "n", silent),
            ("void (*ops[2])(void)", "void (*ops[2])(int32_t)", "ops", silent), ("int32_t n;", "uint32_t n;", "n", silent)))
        # A line that shifts every member after it is wrong at each.
        shifted = self.members("F", self.F.replace("(*row)[16]", "row[16]"))
        self.assertEqual((shifted["row"], shifted["n"], shifted["al"]), (silent, silent, "correct"))

    def test_arrays_of_several_dimensions(self) -> None:
        right = "struct M {\n    uint8_t len[6][258];\n    int32_t z;\n};\n"
        self.check("M", right, (("[6][258]", "[258][6]", "len", "silently_wrong"),
                                ("uint8_t len", "int8_t len", "len", "silently_wrong"),
                                ("[6][258]", "[3][2][258]", "len", "silently_wrong"),
                                # Written flat its elements are right, as before this ruling.
                                ("[6][258]", "[1548]", "len", "correct")))
        self.assertEqual(self.members("M", right + right.replace("[6][258]", "[258][6]")), {"len": "missing", "z": "missing"})

    def test_a_union_is_compared_arm_by_arm(self) -> None:
        wrong = lambda old, new, how="silently_wrong": (old, new, how)  # noqa: E731
        self.assertEqual(set(self.members("U", self.U).values()), {"correct"})
        for old, new, how in (
                wrong("int64_t i;", "uint64_t i;"), wrong("double d;", "uint8_t d;"), wrong("int32_t x;", "uint32_t x;"),
                wrong("int8_t c;", "int16_t c;"), wrong("(int32_t);", "(int64_t);"), wrong("b[8]", "b[4]"),
                wrong("b[8]", "b[2][4]"), wrong("void* p;", "int64_t p;"), wrong("double d;", "float extra;"),
                wrong("double d;", "int64_t d;"), wrong("    double d;\n", "", "missing"),
                wrong("double d;", "double other;", "correct"), wrong("int64_t i;", "r2sleigh_word_u64 i;", "marked"),
                wrong("int32_t x;\n", "int32_t x;\n    int8_t pad_4;\n")):
            with self.subTest(old=old, new=new):
                self.assertIn(old, self.U)
                self.assertEqual(self.members("U", self.U.replace(old, new, 1)),
                                 {"tag": "correct", "v": how, "many": how, "after": "correct"})
        self.assertEqual(self.members("U", self.U.replace("union V v;", "union V v[1];"))["v"], "silently_wrong")
        self.assertEqual(self.members("U", self.U.replace("union V v;", "void (*v)(int64_t);"))["v"], "silently_wrong")
        self.assertEqual(self.members("U", self.U.replace("union V v;", "void (*v)(int32_t);"))["v"], "missing")
        self.assertEqual(self.members("U", self.U.replace("many[2]", "many[1][2]"))["many"], "silently_wrong")

    def test_a_union_defined_twice_or_in_place_of_a_struct(self) -> None:
        again = self.V.replace(self.IN, "").replace("double d;", "int64_t d;")
        self.assertEqual(self.members("U", self.U.replace("struct U {", again + "struct U {")),
                         {"tag": "correct", "v": "missing", "many": "missing", "after": "missing"})
        # One typedef name for both, so the array's type agrees and only the kind of record tells them apart.
        code = "typedef union {\n    int32_t u;\n    int64_t w;\n    int8_t raw[16];\n} Td;\nstruct T {\n    int64_t n;\n    Td t[2];\n};\n"
        found = self.facts("T", code)["t"]
        self.assertEqual((found.verdict, found.bucket), ("silently_wrong", "union_for_another"))

    def test_a_union_in_a_union_and_a_bit_field_arm(self) -> None:
        self.assertEqual(self.members("X", self.W), {"w": "correct", "t": "correct"})
        for old, new, how in (("lo : 4", "lo : 5", "silently_wrong"), ("lo : 4", "lo", "silently_wrong"), ("uint32_t lo", "int32_t lo", "silently_wrong"),
                              ("int32_t k[2]", "int32_t k", "silently_wrong"), ("double d", "int64_t d", "silently_wrong"),
                              ("    uint32_t lo : 4;\n", "", "missing")):
            with self.subTest(new=new):
                self.assertEqual(self.members("X", self.W.replace(old, new)), {"w": how, "t": "correct"})

    def test_bit_fields_state_no_fact_and_a_wrong_one_is_silently_wrong(self) -> None:
        self.assertEqual(self.members("B", self.B), {"c": "correct", "e": "correct"})
        held = self.B + "struct H {\n    int16_t s;\n    struct B in;\n    int32_t z;\n};\n"
        self.assertEqual(self.members("H", held), dict.fromkeys(("s", "in.c", "in.e", "z"), "correct"))
        for old, new, bits in (("a : 3", "a : 4", (0, 4)), ("uint32_t a", "int32_t a", (0, 3)), ("b : 7", "b : 6", (3, 9)),
                               ("a : 3", "b_ : 3", None), ("d : 40", "d : 39", (24, 63))):
            with self.subTest(new=new):
                found = self.members("B", self.B.replace(old, new))
                wrong = {name for name, how in found.items() if how == "silently_wrong"}
                if bits is None:
                    self.assertEqual(wrong, set())
                else:
                    self.assertIn(f"bits {bits[0]} to {bits[1]}", wrong)
        crossed = self.B.replace("a : 3", "T : 3").replace("b : 7", "a : 7").replace("T : 3", "b : 3")
        self.assertEqual(self.members("B", crossed), {"c": "correct", "e": "correct", "bits 0 to 3": "silently_wrong",
                                                      "bits 3 to 10": "silently_wrong"})
        self.assertEqual(self.members("B", self.B.replace("int8_t c;", "int8_t c : 8;"))["c"], "silently_wrong")
        self.assertEqual(self.members("B", self.B.replace("uint32_t a", "r2sleigh_word_u32 a"))["bits 0 to 3"], "marked")
        self.assertEqual(self.members("H", held.replace("d : 40", "d : 39"))["bits 88 to 127"], "silently_wrong")
        array = self.B + "struct A {\n    int32_t n;\n    struct B b[2];\n};\n"
        self.assertEqual(self.members("A", array), {"n": "correct", "b": "missing"})
        self.assertEqual(self.members("A", array.replace("a : 3", "a : 2"))["b"], "silently_wrong")

    def test_a_bit_field_reads_the_same_in_every_form_dwarf_states_its_first_bit(self) -> None:
        # `struct { uint32_t a : 3, b : 5; union { uint32_t lo : 4; int32_t k; } w; }`, no compiler asked: clang and gcc's
        # structs state DW_AT_data_bit_offset, gcc's union arms and DWARF 2 state DW_AT_bit_offset, and an arm may state none.
        code = "union W {\n    uint32_t lo : 4;\n    int32_t k;\n};\nstruct X {\n    uint32_t a : 3;\n    uint32_t b : 5;\n    union W w;\n};\n"
        new, old, none = "DW_AT_data_bit_offset", "DW_AT_bit_offset", None
        for arm, field in ((new, new), (old, new), (none, new), (old, old), (none, old), (new, none)):
            graph = test_c_types.Graph()

            def bits(name: str, first: int, width: int, form: str | None):
                member = graph.child("DW_TAG_member", name=name, type=graph.write(c_types.parse_type("uint32_t")))
                states = {"DW_AT_bit_size": width}
                states |= {new: first} if form == new else {old: 32 - first - width, "DW_AT_byte_size": 4} if form == old else {}
                return dataclasses.replace(member, attrs=member.attrs | {key: str(value) for key, value in states.items()},
                                           forms=member.forms | dict.fromkeys(states, "data1"))
            whole = graph.child("DW_TAG_member", name="k", type=graph.write(c_types.parse_type("int32_t")))
            union = graph.die("DW_TAG_union_type", (bits("lo", 0, 4, arm), whole), name="W", size=4)
            held = graph.child("DW_TAG_member", name="w", type=union)
            held.attrs["DW_AT_data_member_location"], held.forms["DW_AT_data_member_location"] = "4", "data1"
            struct = graph.die("DW_TAG_structure_type", (bits("a", 0, 3, field), bits("b", 3, 5, field), held), name="X", size=8)
            pointer = graph.die("DW_TAG_pointer_type", size=8, type=struct)

            def members(text: str) -> dict[str, str]:
                return {fact.label.removeprefix("f p->"): fact.verdict for fact in graded.member_facts(
                    graph.dwarf(), "f", "p", pointer, c_types.parse_type("struct X*"), defines(text))}
            with self.subTest(arm=arm, field=field):
                if field is none:  # a struct's bit-field of no stated bit: nothing to compare
                    self.assertNotIn("silently_wrong", members(code.replace("a : 3", "a : 4")).values())
                    continue
                self.assertEqual(members(code), {"w": "correct"})
                self.assertEqual(members(code.replace("lo : 4", "lo : 5")), {"w": "silently_wrong"})
                self.assertEqual(members(code.replace("a : 3", "a : 4"))["bits 0 to 4"], "silently_wrong")

    def test_a_type_dwarf_cannot_spell_is_never_right_by_its_size(self) -> None:
        code = ("struct P {\n    float (*cb)(int32_t);\n    int32_t (*b)(void);\n    void (*f)(int32_t);\n    int64_t l;\n};\n")
        found = self.members("P", code)
        self.assertEqual((found["cb"], found["in.cb"], found["l"]), ("missing", "missing", "correct"))
        # The source's union printed as one of its arms states a part of it; as no arm of it, it is wrong.
        self.assertEqual(found["a"], "missing")
        self.assertEqual(self.members("P", code.replace("(*f)(int32_t)", "(*f)(int64_t)"))["a"], "silently_wrong")

    def test_a_line_the_gate_cannot_read_leaves_its_facts_unread_by_name(self) -> None:
        for line in ("enum e pick;", "__int128_t pick;", "float80 pick;", "/* unknown */ pick;", "Alias pick;", "int32_t pick[];",
                     "struct r2sleigh_v128 pick;", "int32_t pick : 33;", "float pick : 3;", "int32_t : 3;", "int32_t pick(void);",
                     "struct { int32_t a; } pick;", "union None pick;"):
            code = self.F.replace("int32_t (*(*pick)(int32_t))(int64_t);", line).replace("void* (*al)", "int32_t (*al)")
            with self.subTest(line=line):
                found = self.facts("F", code)
                # What was laid before the line is graded as ever: a wrong member there is still caught.
                self.assertEqual(found.pop("al").verdict, "silently_wrong")
                self.assertEqual({(f.verdict, f.bucket) for f in found.values()}, {("missing", "unread_line")})
                self.assertIn(line, found["n"].detail)
        tally = graded.Tally()
        for fact in self.facts("F", self.F.replace("int32_t (*(*pick)(int32_t))(int64_t);", "enum e pick;")).values():
            tally.add(fact)
        self.assertEqual(tally.buckets, {"struct.member:missing:unread_line": 5}, "the report counts them")
        # A member left out before the line is r2s's own gap, and so is a record r2s never defines.
        gap = self.facts("F", "struct F {\n    uint8_t _pad_0[8];\n    void* p;\n    enum e x;\n};\n")
        self.assertEqual((gap["al"].bucket, gap["row"].bucket), ("", "unread_line"))
        self.assertEqual(self.facts("F", "")["al"].bucket, "")
        declared = graded.member_facts(self.dwarf, "f", "p", self.pointers["fF"], c_types.parse_type("F*"),
                                       defines("typedef struct r2sleigh_incomplete_F F;\n"))
        self.assertEqual({(fact.verdict, fact.bucket) for fact in declared}, {("missing", "")})
        for code in ("struct F {\n    int32_t n;\n} __attribute__((packed));\n", "struct F {\n    int32_t n;\n}; /* note */\n",
                     self.F + self.F.replace("int32_t n;", "uint32_t n;")):
            with self.subTest(code=code):
                self.assertEqual({(f.verdict, f.bucket) for f in self.facts("F", code).values()}, {("missing", "unread_line")})
        self.assertEqual({f.bucket for f in self.facts("U", self.U.replace("double d;", "enum e d;")).values()},
                         {"", "unread_line"})


class MemberFormTest(unittest.TestCase):
    """r2s's C states a member in the source's form (ruling 2026-12-29), on a plain record and in an array of records."""

    T = "struct T {\n    int16_t x;\n    int32_t y;\n};\n"
    I = "struct I {\n    int64_t q;\n    int16_t h[4];\n    int32_t u;\n    int32_t v;\n};\n"
    K = ("struct K {\n    int32_t n;\n    int32_t a[4];\n    char* s[2];\n    int32_t d[6];\n    struct T t[2];\n"
         "    struct I i;\n    int8_t c;\n    int64_t z;\n    int64_t w;\n    int32_t e;\n    int32_t o[1];\n    int16_t r;\n};\n")
    P = "struct P {\n    struct K k[2];\n};\n"

    @classmethod
    def setUpClass(cls) -> None:
        source = ("struct T { short x; int y; };\nstruct I { long q; short h[4]; int u; int v; };\n"
                  "struct K { int n; int a[4]; char *s[2]; int d[2][3]; struct T t[2]; struct I i; signed char c; long z;\n"
                  "           long w; int e; int o[1]; short r; };\n"
                  "struct B { int n; unsigned b : 3; long z; };\nint b(struct B *p) { return p->n; }\n"
                  "struct F { long n; int k; char tail[]; };\nint f(struct F *p) { return p->k; }\n"
                  "union V { long l; char s[3]; };\nstruct U { char c; union V v; };\nint u(struct U *p) { return p->c; }\n"
                  "struct L { long a; long long b; };\nint l(struct L *p) { return p->a; }\n"
                  "struct R { int f_4; int f_0; };\nint r(struct R *p) { return p->f_4; }\n"
                  "struct O { int c[4]; };\nstruct H { struct O o; };\nint h(struct H *p) { return p->o.c[1]; }\n"
                  "struct P { struct K k[2]; };\nint k(struct K *p) { return p->n; }\nint c(struct P *p) { return p->k[1].n; }\n"
                  "struct Zero { signed char c; int z[0]; long l; };\nstruct Nest { signed char c; struct Zero in; };\n"
                  "struct J { int u; long q; };\nstruct A { struct J i; };\n"
                  "struct Flat { struct J i; int u; int w; };\nstruct Deep { struct A a; struct J i; };\n"
                  "struct C { struct J i; int u; };\nstruct Mid { struct C c; struct J d; int u; };\n"
                  "struct E { struct J i; int k; };\nstruct Skip { struct E a; long i; };\n"
                  "struct M { int a; };\nstruct N { struct M g; long a; };\nstruct Self { struct N g; int a; };\n"
                  "struct One { struct M o; int c; };\nstruct Lone { int c; };\nstruct Same { struct Lone o; int c; };\n"
                  "struct Z { int z[0]; };\n"
                  "struct Void { struct Z f; signed char a; int b[0]; int d[0]; long l; };\n"
                  "struct Rows { int n; struct Z d[2]; long l; char tail[]; };\n"
                  "struct Uni { int n; union V v; long l; };\n"
                  "struct Bag { int k; struct J i; };\nstruct Kept { struct Bag a; int m; };\n")
        # Each of these is read through a pointer to it, and as the element of an array of two.
        for tag in ("Zero", "Nest", "Flat", "Deep", "Mid", "Skip", "Self", "One", "Void", "Uni", "Kept", "Same"):
            source += (f"struct {tag}s {{ struct {tag} e[2]; }};\nint {tag}(struct {tag} *p) {{ return p != 0; }}\n"
                       f"int {tag}s(struct {tag}s *p) {{ return p != 0; }}\n")
        source += "int rows(struct Rows *p) { return p->n; }\n"
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "s.c").write_text(source)
            subprocess.run(["cc", "-g", "-O0", "-c", "s.c", "-o", "s.o"], cwd=directory, check=True)
            cls.dwarf = truths.Dwarf.read(Path(directory) / "s.o")
        cls.pointers = {s.name: s.parameters[0].type_offset for s in cls.dwarf.subprograms()}

    def facts(self, name: str, tag: str, code: str) -> list[graded.Fact]:
        return list(graded.member_facts(self.dwarf, name, "p", self.pointers[name],
                                        c_types.parse_type(f"struct {tag}*"), defines(code)))

    def moved(self, *edits: tuple[str, str], before: str = "", tags: dict[str, str] = {}) -> tuple[dict[str, str], str]:
        """What is not correct of the plain record once its right C is edited and its structs renamed by ``tags``, and
        the array of such records' verdict."""
        code = self.T + self.I + self.K + self.P
        for old, new in edits:
            self.assertEqual(code.count(old), 1, old)
            code = code.replace(old, new)
        for old, new in tags.items():
            code = code.replace(f"struct {old} ", f"struct {new} ")
        plain = {f.label.removeprefix("k p->"): f.verdict for f in self.facts("k", tags.get("K", "K"), before + code)}
        (array,) = self.facts("c", "P", before + code)
        self.assertFalse(array.claimed)
        return {name: how for name, how in plain.items() if how != "correct"}, array.verdict

    def both(self, tag: str, code: str) -> tuple[dict[str, str], str]:
        """What is not correct of the plain record, and the verdict of an array of two of them."""
        code += f"struct {tag}s {{\n    struct {tag} e[2];\n}};\n"
        plain = {f.label.removeprefix(f"{tag} p->"): f.verdict for f in self.facts(tag, tag, code)}
        (array,) = self.facts(f"{tag}s", f"{tag}s", code)
        return {name: how for name, how in plain.items() if how != "correct"}, array.verdict

    def test_the_sources_form_is_right(self) -> None:
        self.assertEqual(self.moved(), ({}, "correct"))

    def test_an_array_written_as_separate_members_is_wrong(self) -> None:
        for name, old, new in (("a", "int32_t a[4];", "int32_t a0;\n    int32_t a1;\n    int32_t a2;\n    int32_t a3;"),
                               ("a", "int32_t a[4];", "int32_t a0[2];\n    int32_t a1[2];"),
                               ("a", "int32_t a[4];", "int32_t a0[3];\n    int32_t a1;"),
                               ("s", "char* s[2];", "char* s0;\n    char* s1;"),
                               ("d", "int32_t d[6];", "int32_t d0[3];\n    int32_t d1[3];"),
                               ("t", "struct T t[2];", "struct T t0;\n    struct T t1;"),
                               ("i.h", "int16_t h[4];", "int16_t h0;\n    int16_t h1[3];")):
            with self.subTest(new=new):
                self.assertEqual(self.moved((old, new)), ({name: "silently_wrong"}, "silently_wrong"))
        held = "struct Four {\n    int32_t x;\n    int32_t y;\n    int32_t z;\n    int32_t w;\n};\n"
        self.assertEqual(self.moved(("int32_t a[4];", "struct Four a;"), before=held),
                         ({"a": "silently_wrong"}, "silently_wrong"))

    def test_an_array_as_separate_members_of_a_recovered_record_is_missing(self) -> None:
        """A record r2s recovered has no declaration, so its members claim no form (ruling 2026-12-29, D911)."""
        for name, old, new in (("a", "int32_t a[4];", "int32_t f_4;\n    int32_t f_8;\n    int32_t f_c;\n    int32_t f_10;"),
                               ("s", "char* s[2];", "char* f_18;\n    char* f_20;"),
                               ("d", "int32_t d[6];", "".join(f"int32_t f_{at:x};\n    " for at in range(40, 64, 4)).strip())):
            with self.subTest(new=new):
                self.assertEqual(self.moved((old, new), tags={"K": "fcn_10_arg0"})[0], {name: "missing"})
                self.assertEqual(self.moved((old, new)), ({name: "silently_wrong"}, "silently_wrong"))
        # An element that is wrong or doubted, and a shorter array, stay as in a declared record.
        for how, new in (("silently_wrong", "char* f_18;\n    int64_t f_20;"),
                         ("marked", "char* f_18;\n    r2sleigh_unproven_u8* f_20;"),
                         ("missing", "char* f_18;\n    uint8_t _pad_20[8];")):
            with self.subTest(new=new):
                self.assertEqual(self.moved(("char* s[2];", new), tags={"K": "fcn_10_arg0"})[0], {"s": how})
        for new in ("int32_t f_4[2];\n    uint8_t _pad_c[8];", "int32_t f_4[2];\n    int32_t f_c[2];"):
            with self.subTest(new=new):
                self.assertEqual(self.moved(("int32_t a[4];", new), tags={"K": "fcn_10_arg0"})[0], {"a": "silently_wrong"})

    def test_the_struct_that_states_the_elements_decides(self) -> None:
        """A declared struct inside a recovered one stays wrong, and a recovered one inside a declared one is missing."""
        apart = ("int16_t h[4];", "int16_t f_8;\n    int16_t f_a;\n    int16_t f_c;\n    int16_t f_e;")
        for tags, plain, array in (({}, "silently_wrong", "silently_wrong"),
                                   ({"I": "fcn_10_at_58"}, "missing", "missing"),
                                   ({"K": "fcn_10_arg0"}, "silently_wrong", "silently_wrong"),
                                   ({"K": "fcn_10_arg0", "I": "fcn_10_at_58"}, "missing", "silently_wrong")):
            with self.subTest(tags=tags):
                self.assertEqual(self.moved(apart, tags=tags), ({"i.h": plain}, array))
        # The source's array names its element, so an element of another name is wrong however right its members are.
        self.assertEqual(self.moved(tags={"K": "fcn_10_arg0"}), ({}, "silently_wrong"))
        # Elements stated partly by a declared struct are not a recovered record's.
        mixed = ("int32_t n;\n    int32_t a[4];", "int32_t n;\n    int32_t f_4;\n    int32_t f_8;\n    struct Two t2;")
        two = "struct Two {\n    int32_t x;\n    int32_t y;\n};\n"
        self.assertEqual(self.moved(mixed, before=two, tags={"K": "fcn_10_arg0"})[0], {"a": "silently_wrong"})

    def test_an_array_stated_in_part_is_missing(self) -> None:
        for name, old, new in (("a", "int32_t a[4];", "int32_t a;\n    int32_t _pad_a[3];"),
                               ("a", "int32_t a[4];", "int32_t a0;\n    int32_t _pad_a[2];\n    int32_t a3;"),
                               ("s", "char* s[2];", "char* s;\n    uint8_t _pad_s[8];"),
                               ("i.h", "int16_t h[4];", "int16_t h;\n    int16_t _pad_h[3];")):
            with self.subTest(new=new):
                self.assertEqual(self.moved((old, new)), ({name: "missing"}, "missing"))

    def test_a_shorter_array_stays_wrong(self) -> None:
        for name, old, new in (("a", "int32_t a[4];", "int32_t a[2];\n    int32_t _pad_a[2];"),
                               ("t", "struct T t[2];", "struct T t0;\n    uint8_t _pad_t[8];")):
            with self.subTest(new=new):
                self.assertEqual(self.moved((old, new)), ({name: "silently_wrong"}, "silently_wrong"))

    def test_two_members_swapped_are_wrong(self) -> None:
        for names, *edits in (
                (("z", "w"), ("int64_t z;\n    int64_t w;", "int64_t w;\n    int64_t z;")),
                (("n", "e"), ("int32_t n;", "int32_t e;"), ("int64_t w;\n    int32_t e;", "int64_t w;\n    int32_t n;")),
                (("i.u", "i.v"), ("int32_t u;\n    int32_t v;", "int32_t v;\n    int32_t u;"))):
            with self.subTest(names=names):
                self.assertEqual(self.moved(*edits), (dict.fromkeys(names, "silently_wrong"), "silently_wrong"))
        # One name moved and the other lost: the bytes that carry the moved name are wrong, the unknown name is not.
        self.assertEqual(self.moved(("int64_t z;\n    int64_t w;", "int64_t w;\n    int64_t zz;")),
                         ({"z": "silently_wrong"}, "silently_wrong"))

    def test_names_exchanged_between_two_types_are_wrong(self) -> None:
        """Each type stays in place and only the names trade places (ruling 2026-12-29, D912)."""
        for names, *edits in (
                (("c", "w"), ("int8_t c;", "int8_t w;"), ("int64_t w;", "int64_t c;")),
                (("a", "s"), ("int32_t a[4];", "int32_t s[4];"), ("char* s[2];", "char* a[2];")),
                (("n", "z"), ("int32_t n;", "int32_t z;"), ("int64_t z;", "int64_t n;")),
                (("t", "a"), ("int32_t a[4];", "int32_t t[4];"), ("struct T t[2];", "struct T a[2];")),
                (("i.q", "i.v"), ("int64_t q;", "int64_t v;"), ("int32_t v;", "int32_t q;")),
                # A struct held by value trades its own name: each member of it is read through a wrong one.
                (("i.q", "i.h", "i.u", "i.v", "z"), ("struct I i;", "struct I z;"), ("int64_t z;", "int64_t i;")),
                (("i.q", "i.h", "i.u", "i.v", "t"), ("struct I i;", "struct I t;"), ("struct T t[2];", "struct T i[2];"))):
            with self.subTest(names=names):
                self.assertEqual(self.moved(*edits), (dict.fromkeys(names, "silently_wrong"), "silently_wrong"))
        # Inside the element of an array the record holds, the array is wrong.
        self.assertEqual(self.moved(("int16_t x;\n    int32_t y;", "int16_t y;\n    int32_t x;")),
                         ({"t": "silently_wrong"}, "silently_wrong"))
        # One name moved and the other lost: the bytes that carry the moved name are wrong.
        self.assertEqual(self.moved(("int8_t c;", "int8_t w;"), ("int64_t w;", "int64_t ww;")),
                         ({"c": "silently_wrong"}, "silently_wrong"))
        # `long` and `long long` are two DIEs of one type.
        two = "struct L {\n    int64_t b;\n    int64_t a;\n};\n"
        self.assertEqual([f.verdict for f in self.facts("l", "L", two)], ["silently_wrong"] * 2)
        # A member the source leaves in padding, or a doubted type, is judged as before.
        self.assertEqual(self.moved(("int8_t c;", "r2sleigh_unproven_u8 w;"), ("int64_t w;", "int64_t c;"))[0],
                         {"c": "marked", "w": "silently_wrong"})

    def test_a_name_the_source_does_not_state_is_no_swap(self) -> None:
        for old, new in (("int64_t z;", "int64_t f_70;"), ("int32_t a[4];", "int32_t values[4];"),
                         ("struct I i;", "struct I inner;"), ("int32_t u;\n", "int32_t uu;\n")):
            with self.subTest(new=new):
                self.assertEqual(self.moved((old, new)), ({}, "correct"))
        # The source has an `n`, and `i.u` is no part of it.
        self.assertEqual(self.moved(("int32_t u;\n", "int32_t n;\n")), ({"i.u": "silently_wrong"}, "silently_wrong"))

    def test_a_flattened_struct_that_reuses_a_name(self) -> None:
        """`u` for `i.u` is right, but it is the full name of another `int32_t` too: D905's known false alarm."""
        flat = "    int32_t u;\n    int64_t q;\n    int32_t u2;\n"
        self.assertEqual(self.both("Flat", f"struct Flat {{\n{flat}    int32_t w;\n}};\n"),
                         ({"i.u": "silently_wrong"}, "silently_wrong"))
        j = "struct J {\n    int32_t u;\n    int64_t q;\n};\n"
        mid = f"struct C {{\n{flat}}};\nstruct Mid {{\n    struct C c;\n    struct J d;\n    int32_t u;\n}};\n"
        self.assertEqual(self.both("Mid", j + mid), ({"c.i.u": "silently_wrong"}, "silently_wrong"))
        # A flattened struct hides no swap: of another member's name, or of two whole structs' names.
        self.assertEqual(self.both("Flat", f"struct Flat {{\n{flat.replace('u2', 'w')}    int32_t u2;\n}};\n"),
                         (dict.fromkeys(("i.u", "u"), "silently_wrong"), "silently_wrong"))
        self.assertEqual(self.both("Deep", j + "struct A {\n    struct J i;\n};\nstruct Deep {\n    struct J i;\n    struct A a;\n};\n"),
                         (dict.fromkeys(("a.i.u", "a.i.q", "i.u", "i.q"), "silently_wrong"), "silently_wrong"))
        other = mid.replace("struct C c;", "struct C d;").replace("struct J d;", "struct J e;").replace("int32_t u2", "int32_t v")
        # `d` is the source's name for another struct, so the members r2s states through it are all wrong (D912).
        self.assertEqual(self.both("Mid", j + other),
                         (dict.fromkeys(("c.i.u", "c.i.q", "c.u"), "silently_wrong"), "silently_wrong"))

    J = "struct J {\n    int32_t u;\n    int64_t q;\n};\n"
    M = "struct M {\n    int32_t a;\n};\n"

    def test_a_flattened_holder_is_no_exchange(self) -> None:
        """r2s leaves out `a` or the outer `g`, so the names it keeps are the source's own for those bytes."""
        skip = "struct Skip {\n    struct J i;\n    int32_t k;\n    int64_t i2;\n};\n"
        self.assertEqual(self.both("Skip", self.J + skip), ({}, "correct"))
        self.assertEqual(self.both("Skip", self.J.replace(" u;", " f_0;") + skip), ({}, "correct"))
        self.assertEqual(self.both("Skip", self.J.replace(" u;", " f_0;").replace(" q;", " f_8;") + skip), ({}, "correct"))
        inner = "struct Self {\n    struct M g;\n    int64_t a;\n    int32_t a2;\n};\n"
        self.assertEqual(self.both("Self", self.M + inner), ({}, "correct"))
        self.assertEqual(self.both("One", "struct One {\n    int32_t o;\n    int32_t c;\n};\n"), ({}, "correct"))

    def test_a_holders_name_kept_for_what_it_holds_is_no_exchange(self) -> None:
        """r2s flattens `a` and gives the struct at 8 in it the name `a`: those bytes are `a`'s too."""
        kept = "struct Kept {\n    int32_t k;\n    struct J a;\n    int32_t m;\n};\n"
        self.assertEqual(self.both("Kept", self.J + kept), ({}, "correct"))
        # The name on bytes `a` does not hold is another member's.
        self.assertEqual(self.both("Kept", self.J + kept.replace("struct J a;", "struct J b;").replace("int32_t m;", "int32_t a;")),
                         ({"m": "silently_wrong"}, "silently_wrong"))

    def test_last_names_exchanged_through_a_holder_are_wrong(self) -> None:
        """`i.q` and the outer `i` trade last names: `i` is also the name of the struct that holds `i.q`, so one is wrong."""
        e = "struct E {\n    struct J i;\n    int32_t k;\n};\nstruct Skip {\n    struct E a;\n    int64_t q;\n};\n"
        self.assertEqual(self.both("Skip", self.J.replace(" q;", " i;") + e),
                         ({"i": "silently_wrong"}, "silently_wrong"))
        # `k` is the name of the member behind `i`, and `i.q` is no part of it.
        self.assertEqual(self.both("Skip", self.J.replace(" q;", " k;") + e.replace("int64_t q;", "int64_t i;")),
                         ({"a.i.q": "silently_wrong"}, "silently_wrong"))

    def test_a_struct_held_by_value_is_not_read_as_its_member(self) -> None:
        """`o` holds one `int c`, so `struct M c` at its bytes is no flattened `o.c`."""
        one = "struct One {\n    struct M c;\n    int32_t o;\n};\n"
        self.assertEqual(self.both("One", self.M + one), (dict.fromkeys(("o.a", "c"), "silently_wrong"), "silently_wrong"))

        # `c` is also the name of what `o` holds, so it is right for `o`'s bytes though the outer `c` is lost.
        same = "struct Same {\n    struct M c;\n    int32_t c2;\n};\n"
        self.assertEqual(self.both("Same", self.M + same), ({}, "correct"))

    def test_a_struct_and_its_first_member_that_trade_names_are_wrong(self) -> None:
        kept = "struct Bag {\n    int32_t a;\n    struct J i;\n};\nstruct Kept {\n    struct Bag k;\n    int32_t m;\n};\n"
        self.assertEqual(self.both("Kept", self.J + kept),
                         (dict.fromkeys(("a.k", "a.i.u", "a.i.q"), "silently_wrong"), "silently_wrong"))

    def test_a_member_of_the_wrong_holder_is_wrong(self) -> None:
        """`d.u` is a name of the source, for other bytes than `c.i.u`; the struct r2s calls `d` has no bytes of its own."""
        mid = ("struct Y {\n    int32_t u;\n    int32_t _pad_4;\n};\nstruct Mid {\n    struct Y d;\n    int64_t q;\n"
               "    int32_t u2;\n    struct J e;\n    int32_t v;\n};\n")
        self.assertEqual(self.both("Mid", self.J + mid), ({"c.i.u": "silently_wrong"}, "silently_wrong"))

    def test_a_flattened_name_is_exchanged_where_its_holders_name_moved(self) -> None:
        """`i` on the outer `u` is wrong, and D905 reads `u` on `i.u` as the outer one."""
        flat = "struct Flat {\n    int32_t u;\n    int64_t q;\n    int32_t i;\n    int32_t w;\n};\n"
        self.assertEqual(self.both("Flat", flat), (dict.fromkeys(("i.u", "u"), "silently_wrong"), "silently_wrong"))

    def test_a_struct_around_a_whole_struct_is_no_exchange(self) -> None:
        """`a.k` names all 24 bytes of `a`, of which the source's `a.k` is the first four."""
        kept = ("struct Bag {\n    int32_t k;\n    struct J i;\n};\nstruct W {\n    struct Bag k;\n};\n"
                "struct Kept {\n    struct W a;\n    int32_t m;\n};\n")
        self.assertEqual(self.both("Kept", self.J + kept), ({}, "correct"))

    def test_an_empty_struct_trades_names_with_the_member_at_its_offset(self) -> None:
        """Its empty arrays are in padding, so they are called invented with either names."""
        traded = self.void().replace("struct Z f;", "struct Z a;").replace("int8_t a;", "int8_t f;")
        self.assertEqual(self.both("Void", traded),
                         (dict.fromkeys(("a", "padding at 4"), "silently_wrong"), "silently_wrong"))

    def test_two_definitions_that_name_the_members_apart_state_no_name(self) -> None:
        apart = self.T.replace("int32_t y;", "int32_t zz;")
        self.assertEqual(graded.records(self.T + self.T).members["struct T"], [(0, 2, c_types.parse_type("int16_t"), "x"), (4, 4, INT, "y")])
        for code in (self.T + apart, apart + self.T):
            self.assertEqual(graded.records(code).members["struct T"], [])

    def test_a_recovered_tags_names_state_offsets(self) -> None:
        body = " {\n    int32_t f_0;\n    int32_t f_4;\n};\n"
        for tag, how in (("fcn_10_arg0", "correct"), ("R", "silently_wrong")):
            with self.subTest(tag=tag):
                self.assertEqual([f.verdict for f in self.facts("r", tag, f"struct {tag}{body}")], [how, how])

    def test_a_doubted_swapped_member_keeps_its_doubt(self) -> None:
        self.assertEqual(self.moved(("int64_t z;\n    int64_t w;", "r2sleigh_word_u64 w;\n    int64_t z;"))[0],
                         {"z": "marked", "w": "silently_wrong"})

    def test_an_array_wrapped_in_a_struct_is_wrong(self) -> None:
        for name, field in (("a", "int32_t a[4];"), ("s", "char* s[2];"), ("d", "int32_t d[6];"),
                            ("t", "struct T t[2];"), ("i.h", "int16_t h[4];")):
            with self.subTest(field=field):
                wrap = f"struct W {{\n    {field}\n}};\n"
                own = self.T if name == "t" else ""
                self.assertEqual(self.moved((field, f"struct W {field.split(' ')[-1].split('[')[0]};"), before=own + wrap),
                                 ({name: "silently_wrong"}, "silently_wrong"))
        padded = "struct W {\n    int32_t a[4];\n    uint8_t _pad_10[4];\n};\n"
        self.assertEqual(self.moved(("int32_t a[4];", "struct W a;"), before=padded), ({"a": "silently_wrong"}, "silently_wrong"))

    def test_the_sources_own_struct_of_one_array_is_no_wrapper(self) -> None:
        right = "struct O {\n    int32_t c[4];\n};\nstruct H {\n    struct O o;\n};\n"
        self.assertEqual([f.verdict for f in self.facts("h", "H", right)], ["correct"])
        twice = right.replace("struct O o;", "struct X o;").replace("struct H", "struct X {\n    struct O c;\n};\nstruct H")
        self.assertEqual([f.verdict for f in self.facts("h", "H", twice)], ["silently_wrong"])

    def test_a_struct_around_anything_but_one_array_is_no_wrapped_array(self) -> None:
        for wrap, *edit in (("struct W {\n    int64_t z;\n};\n", "int64_t z;", "struct W z;"),
                            ("struct W {\n    int32_t head;\n    int32_t a[4];\n};\n",
                             "int32_t n;\n    int32_t a[4];", "struct W both;")):
            with self.subTest(wrap=wrap):
                self.assertEqual(self.K.count(edit[0]), 1)
                code = self.T + self.I + wrap + self.K.replace(*edit)
                self.assertEqual([f.verdict for f in self.facts("k", "K", code) if f.verdict != "correct"], [])

    def test_a_doubted_wrapped_array_keeps_its_doubt(self) -> None:
        wrap = "struct W {\n    r2sleigh_unproven_u8* s[2];\n};\n"
        self.assertEqual(self.moved(("char* s[2];", "struct W s;"), before=wrap)[0], {"s": "marked"})

    def test_a_member_in_padding_is_wrong(self) -> None:
        for at, old, new in ((20, "int32_t a[4];", "int32_t a[4];\n    int32_t zz;"),
                             (22, "int32_t a[4];", "int32_t a[4];\n    uint8_t _pad_a[2];\n    int16_t zz;"),
                             (105, "int8_t c;", "int8_t c;\n    uint8_t zz[7];"),
                             (108, "int8_t c;", "int8_t c;\n    float zz;"),
                             (138, "int16_t r;", "int16_t r;\n    int16_t zz;"),
                             (138, "int16_t r;", "int16_t r;\n    uint8_t zz[10];")):
            with self.subTest(new=new):
                self.assertEqual(self.moved((old, new)), ({f"padding at {at}": "silently_wrong"}, "silently_wrong"))
        self.assertEqual(self.moved(("int16_t x;", "int16_t x;\n    int16_t zz;")),
                         ({"t": "silently_wrong"}, "silently_wrong"))
        self.assertEqual(self.moved(("int8_t c;", "int8_t c;\n    r2sleigh_unproven_u32 zz;"))[0], {"padding at 108": "marked"})

    def void(self) -> str:
        return ("struct Z {\n    int32_t z[0];\n};\nstruct Void {\n    struct Z f;\n    int8_t a;\n    int32_t b[0];\n"
                "    int32_t d[0];\n    int64_t l;\n};\n")

    def test_an_array_of_no_elements_in_padding_is_invented(self) -> None:
        """The source's own too, a known false alarm; one outside padding is not judged."""
        zero = "struct Zero {\n    int8_t c;\n    int32_t z[0];\n    int64_t l;\n};\n"
        padding = {"padding at 4": "silently_wrong"}
        for new, wrong in (("int32_t z[0];", padding), ("float z[0];", padding), ("int32_t f_4[0];", padding),
                           ("int32_t _pad_1[0];", {}), ("int32_t z[1];", padding),
                           ("r2sleigh_unproven_u32 z[0];", {"padding at 4": "marked"})):
            with self.subTest(new=new):
                self.assertEqual(self.both("Zero", zero.replace("int32_t z[0];", new))[0], wrong)
        late = zero.replace("    int32_t z[0];\n    int64_t l;\n", "    int64_t l;\n    int32_t z[0];\n")
        self.assertEqual(self.both("Zero", late), ({}, "correct"))
        self.assertEqual(self.both("Void", self.void().replace("int32_t z[0];", "float z[0];"))[0], padding)

    def test_a_pad_member_in_padding_is_right(self) -> None:
        for old, new in (("int32_t a[4];", "int32_t a[4];\n    uint8_t _pad_14[4];"),
                         ("int8_t c;", "int8_t c;\n    r2sleigh_unproven_u8 _pad_69[7];"),
                         ("int16_t r;", "int16_t r;\n    int16_t _pad;"), ("int16_t x;", "int16_t x;\n    int16_t _pad;")):
            with self.subTest(new=new):
                self.assertEqual(self.moved((old, new)), ({}, "correct"))

    def test_only_bytes_the_source_pads_are_padding(self) -> None:
        for name, right, wrong in (
                ("b", "    int32_t n;\n    uint8_t bits;\n    int64_t z;\n",
                 "    int32_t n;\n    uint8_t bits;\n    uint8_t zz;\n    int64_t z;\n"),
                ("f", "    int64_t n;\n    int32_t k;\n    int8_t tail[4];\n", None),
                ("u", "    int8_t c;\n    int64_t v;\n", "    int8_t c;\n    int8_t zz;\n    int64_t v;\n")):
            with self.subTest(name=name):
                tag = name.upper()
                invented = [f for f in self.facts(name, tag, f"struct {tag} {{\n{right}}};\n") if f.claimed]
                self.assertEqual(invented, [])
                if wrong is not None:
                    (fact,) = [f for f in self.facts(name, tag, f"struct {tag} {{\n{wrong}}};\n") if f.claimed]
                    self.assertEqual((fact.verdict, fact.bucket), ("silently_wrong", "invented_member"))

    def test_a_recovered_tags_member_in_padding_is_judged_once(self) -> None:
        code = "struct fcn_10_arg0 {\n    int32_t f_0;\n    uint8_t _pad_4[16];\n    int32_t f_14;\n};\n"
        self.assertEqual([f for f in self.facts("k", "fcn_10_arg0", code) if f.claimed], [])
        actual = c_types.parse_type("struct fcn_10_arg0*")
        pointee = graded.pointee_of(self.dwarf, self.pointers["k"], defines(code))
        self.assertEqual(graded.source_verdict.recovered_verdict(actual, pointee), ("silent", "recovered_member"))

    def test_one_element_for_an_array_of_one_is_right(self) -> None:
        self.assertEqual(self.moved(("int32_t o[1];", "int32_t o;")), ({}, "correct"))

    def test_a_doubted_separate_member_keeps_its_doubt(self) -> None:
        self.assertEqual(self.moved(("char* s[2];", "char* s0;\n    r2sleigh_unproven_u8* s1;"))[0], {"s": "marked"})


class PointeeConstTest(unittest.TestCase):
    """The ``const`` a local's or an array member's pointer points at is compared, as a parameter's is (2026-12-29)."""

    # name, the source's declaration, the right answer, and wrong ones: a `const` missing, invented or a level off.
    LOCALS = (
        ("a", "const char *a", "const char*", ("char*", "const char* const*", "const int32_t*")),
        ("b", "char *b", "char*", ("const char*",)),
        ("c", "const char *const *c", "const char* const*", ("const char**", "const const char**", "char* const*", "char**")),
        ("d", "const char **d", "const char**", ("const char* const*", "char**")),
        ("e", "char *const *e", "char* const*", ("const char**", "char**", "const char* const*")),
        ("g", "char *const g = 0", "char*", ("const char*",)),
        ("h", "int (*h)(const char *)", "int32_t (*)(const char*)", ("int32_t (*)(char*)",)),
        ("i", "volatile int *i", "int32_t*", ("const int32_t*",)),
    )

    @classmethod
    def setUpClass(cls) -> None:
        source = ("struct N { const char *s[2]; char *t[2]; const char *const u[2]; const int v[2]; };\n"
                  "const char *m(struct N *n) { return n->s[1]; }\n"
                  "void f(void) { " + " ".join(f"{declared};" for _, declared, _, _ in cls.LOCALS) + " }\n")
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "s.c").write_text(source)
            subprocess.run(["cc", "-g", "-O0", "-c", "s.c", "-o", "s.o"], cwd=directory, check=True)
            cls.dwarf = truths.Dwarf.read(Path(directory) / "s.o")
        cls.pointer = next(s for s in cls.dwarf.subprograms() if s.name == "m").parameters[0].type_offset
        cls.offsets = {die.text("DW_AT_name"): die.ref("DW_AT_type") for die in cls.dwarf.index.values()
                       if die.tag == "DW_TAG_variable"}

    def test_a_locals_pointee_const_is_compared(self) -> None:
        for name, declared, right, wrong in self.LOCALS:
            local = truths.Local(name, truths.expressible(self.dwarf, self.offsets[name], decay=False), None, -16)
            fact = f"locals.slot_type: f local {name} at -16"
            for spelled, how in [(right, "correct"), *((text, "silently_wrong") for text in wrong)]:
                with self.subTest(declared=declared, spelled=spelled):
                    answer = said(locals=[("stack_m16", spelled, "carrier")])
                    self.assertEqual(verdicts(function(locals=[local]), answer)[fact], how)

    def test_an_array_members_pointee_const_is_compared(self) -> None:
        right = ["const char* s[2]", "char* t[2]", "const char* u[2]", "int32_t v[2]"]
        for at, line, how in ((0, right[0], "correct"), (0, "char* s[2]", "silently_wrong"),
                              (1, "const char* t[2]", "silently_wrong"), (2, "char* u[2]", "silently_wrong"),
                              (0, "const char* s;\n    char* s1", "silently_wrong"),
                              (0, "char* s;\n    uint8_t _pad_s[8]", "silently_wrong"),
                              (0, "const char* s;\n    uint8_t _pad_s[8]", "missing")):
            with self.subTest(line=line):
                fields = [*right[:at], line, *right[at + 1:]]
                code = "struct N {\n" + "".join(f"    {f};\n" for f in fields) + "};\n"
                found = [fact.verdict for fact in graded.member_facts(self.dwarf, "m", "p", self.pointer,
                                                                     c_types.parse_type("struct N*"), defines(code))]
                self.assertEqual(found, ["correct"] * at + [how] + ["correct"] * (3 - at))


class TypedefRecordTest(unittest.TestCase):
    """A record's members are read under its tag or its typedef's name, and each is compared (ruling 2026-12-28)."""

    T = "typedef struct {\n    int32_t a;\n    uint64_t b;\n} T;\n"
    TAG = "struct T {\n    int64_t c;\n};\n"
    MISSING = {"f p->a": "missing", "f p->b": "missing"}

    @classmethod
    def setUpClass(cls) -> None:
        source = ("typedef struct { int a; unsigned long b; } T;\nstruct T { long c; };\n"
                  "typedef struct { short s; T in; } Outer;\ntypedef unsigned long Word;\n"
                  "int f(T *p) { return p->a; }\nlong g(struct T *p) { return p->c; }\n"
                  "int h(Outer *p) { return p->in.a; }\nlong w(Word *p) { return *p; }\n"
                  "typedef struct { short s; T in[2]; } Many;\nstruct Twin { int a; unsigned long b; };\n"
                  "struct Many { short s; struct Twin in[2]; };\n"
                  "int m(Many *p) { return p->in[1].a; }\nint n(struct Many *p) { return p->in[1].a; }\n")
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "s.c").write_text(source)
            subprocess.run(["cc", "-g", "-O0", "-c", "s.c", "-o", "s.o"], cwd=directory, check=True)
            cls.dwarf = truths.Dwarf.read(Path(directory) / "s.o")
        cls.pointers = {s.name: s.parameters[0].type_offset for s in cls.dwarf.subprograms()}

    def members(self, name: str, spelled: str, code: str) -> dict[str, str]:
        found = graded.member_facts(self.dwarf, name, "p", self.pointers[name], c_types.parse_type(spelled),
                                    defines(code))
        return {fact.label: fact.verdict for fact in found}

    def test_a_typedefs_record_is_graded_member_by_member(self) -> None:
        self.assertEqual(self.members("f", "T*", self.T), {"f p->a": "correct", "f p->b": "correct"})
        self.assertEqual(self.members("f", "const T*", self.T), {"f p->a": "correct", "f p->b": "correct"})

    def test_a_wrong_member_under_a_typedef_is_silently_wrong(self) -> None:
        for old, new in (("int32_t a", "uint32_t a"), ("int32_t a", "int64_t a"), ("int32_t a", "float a")):
            with self.subTest(new=new):
                self.assertEqual(self.members("f", "T*", self.T.replace(old, new)),
                                 {"f p->a": "silently_wrong", "f p->b": "correct"})
        self.assertEqual(self.members("f", "T*", self.T.replace("    int32_t a", "    uint8_t x[4];\n    int32_t a")),
                         {"f p->a": "silently_wrong", "f p->b": "correct", "f p->padding at 4": "silently_wrong"})
        self.assertEqual(self.members("f", "T*", self.T.replace("    uint64_t b;", "    uint8_t x[12];")),
                         {"f p->a": "correct", "f p->b": "silently_wrong"})

    def test_a_tag_and_a_typedef_of_one_name_are_never_exchanged(self) -> None:
        for code in (self.T + self.TAG, self.TAG + self.T):
            self.assertEqual(self.members("f", "T*", code), {"f p->a": "correct", "f p->b": "correct"})
            self.assertEqual(self.members("g", "struct T*", code), {"g p->c": "correct"})
            self.assertEqual(self.members("f", "struct T*", code), {"f p->a": "silently_wrong", "f p->b": "missing"})
            self.assertEqual(self.members("g", "T*", code), {"g p->c": "silently_wrong"})
        self.assertEqual(self.members("f", "T*", self.TAG), self.MISSING)
        self.assertEqual(self.members("f", "struct T*", self.T), self.MISSING)

    def test_a_name_with_no_layout_leaves_every_member_missing(self) -> None:
        for other in ("typedef struct r2sleigh_incomplete_T T;\n", "typedef uint64_t T;\n",
                      self.T.replace("struct", "union"), self.T.replace("int32_t", "int64_t")):
            with self.subTest(other=other):
                self.assertEqual(self.members("f", "T*", self.T + other), self.MISSING)
        self.assertEqual(self.members("f", "T*", "typedef struct r2sleigh_incomplete_T T;\n"), self.MISSING)
        self.assertEqual(self.members("f", "uint64_t*", self.T), self.MISSING)

    def test_an_array_of_a_typedefs_record_is_graded_as_an_array_of_a_tags(self) -> None:
        many = "typedef struct {\n    int16_t s;\n    T in[2];\n} Many;\n"
        tags = ("struct Twin {\n    int32_t a;\n    uint64_t b;\n};\n"
                "struct Many {\n    int16_t s;\n    struct Twin in[2];\n};\n")
        for old, new in (("", ""), ("int32_t a", "uint32_t a"), ("int16_t s", "int32_t s")):
            typedefs = self.members("m", "Many*", (self.T + many).replace(old, new))
            tagged = self.members("n", "struct Many*", tags.replace(old, new))
            self.assertEqual(list(typedefs.values()), list(tagged.values()), new)
        self.assertEqual(self.members("m", "Many*", self.T + many), {"m p->s": "correct", "m p->in": "correct"})

    def test_a_scalars_typedef_is_no_record(self) -> None:
        self.assertEqual(self.members("w", "Word*", self.T.replace(" T;", " Word;")), {})

    def test_a_typedefs_record_held_by_value_is_graded_in_place(self) -> None:
        outer = "typedef struct {\n    int16_t s;\n    T in;\n} Outer;\n"
        self.assertEqual(self.members("h", "Outer*", self.T + outer),
                         {"h p->s": "correct", "h p->in.a": "correct", "h p->in.b": "correct"})
        self.assertEqual(self.members("h", "Outer*", self.T.replace("int32_t", "uint32_t") + outer),
                         {"h p->s": "correct", "h p->in.a": "silently_wrong", "h p->in.b": "correct"})


class RecoveredTagTest(unittest.TestCase):
    """A pointer to a tag r2s recovered is graded by the layout DWARF states for its pointee (ruling 2026-12-23)."""

    def setUp(self) -> None:
        sys.path.insert(0, str(truths.REPO / "scripts"))
        from test_c_types import Graph
        graph = Graph()
        self.pointer = graph.record("node", 16, [("a", 0, INT), ("b", 8, WIDE)])
        self.dwarf = graph.dwarf()
        self.fn = function(params=[c_types.from_dwarf(self.dwarf, self.pointer)], param_offsets=[self.pointer])

    def grade(self, spelled: str, struct: str = "") -> dict[str, str]:
        answer = said(proto=c_types.parse_prototype(f"uint64_t f({spelled} a)"), code=struct,
                      records=graded.records(struct))
        return {fact.ident: fact.verdict for fact in graded.facts(self.fn, answer, self.dwarf, [], [], False, {})
                if fact.ident.startswith("signature.param_type")}

    def test_every_member_matching_is_correct(self) -> None:
        struct = "struct fcn_10_arg0 {\n    int32_t f_0;\n    uint64_t f_8;\n};\n"
        self.assertEqual(self.grade("struct fcn_10_arg0*", struct), {"signature.param_type: f parameter 0": "correct"})

    def test_one_member_wrong_is_silent(self) -> None:
        struct = "struct fcn_10_arg0 {\n    int32_t f_0;\n    uint32_t f_8;\n};\n"
        self.assertEqual(self.grade("struct fcn_10_arg0*", struct),
                         {"signature.param_type: f parameter 0": "silently_wrong"})

    def test_an_unmarked_spelling_stays_silent(self) -> None:
        struct = "struct other {\n    int32_t f_0;\n    uint64_t f_8;\n};\n"
        self.assertEqual(self.grade("struct other*", struct), {"signature.param_type: f parameter 0": "silently_wrong"})
        self.assertEqual(self.grade("void*"), {"signature.param_type: f parameter 0": "silently_wrong"})

    def test_a_recovered_tag_with_no_layout_to_check_is_marked(self) -> None:
        self.assertEqual(self.grade("struct fcn_10_arg0*"), {"signature.param_type: f parameter 0": "marked"})


class GlobalTest(unittest.TestCase):
    def test_a_spurious_reference_is_a_claim_no_truth_counts(self) -> None:
        objects = [truths.Global("table", 0x5000, 16)]
        answer = said(globals={0x5000: False})
        (spurious,) = [f for f in graded.facts(function(), answer, NoStructs(), objects, [0x5000], False, {})
                       if f.cls == "globals.referenced"]
        self.assertEqual((spurious.verdict, spurious.claimed), ("silently_wrong", True))
        tally = graded.Tally()
        tally.add(spurious)
        self.assertEqual(tally.graded["globals.referenced"], 0)
        residual = said(globals={0x5000: True})
        (marked,) = [f for f in graded.facts(function(), residual, NoStructs(), objects, [0x5000], False, {})
                     if f.cls == "globals.referenced"]
        self.assertEqual(marked.verdict, "marked")


class SplitFunctionTest(unittest.TestCase):
    """The globals of a function gcc split are those its hot and its cold part address, and no others."""

    HOT, COLD, GAP, AFTER = (truths.Global(name, 0x5000 + 0x100 * at, 4) for at, name in
                             enumerate(("hot", "cold", "gap", "after")))

    def read(self, fixture: str, refs: dict[int, set[int]], jumps: dict[int, tuple[str, int]] | None = None,
             shapes: dict[str, source.Shape] | None = None) -> truths.Truth:
        # `must_alloc` is hot at [0x13e0, 0x13fb) and cold at [0x1180, 0x1196); `main` at 0x11a0 lies between them.
        text = (truths.REPO / "tests" / "equiv" / "testdata" / "dwarf" / fixture).read_text()
        symbols = {0x13E0: (["must_alloc"], 0x1B), 0x11A0: (["main"], 0xD4)}
        objects = [self.HOT, self.COLD, self.GAP, self.AFTER]
        loaded = {f".data.{g.name}": range(g.address, g.address + 0x100) for g in objects}
        answer = subprocess.CompletedProcess([], 0, text, "")
        with (mock.patch("dwarf.subprocess.run", return_value=answer),
              mock.patch.multiple(truths, function_symbols=lambda *_: symbols, loaded_code=lambda *_: None,
                                  object_symbols=lambda *_: [], data_objects=lambda *_: objects,
                                  referenced=lambda *_: (refs, list(jumps or {}), []), function_symbols_flat=lambda *_: [], sections=lambda *_: loaded,
                                  indirect_lines=lambda *_: jumps or {})):
            return truths.read(Path("debug"), X86_64, mock.Mock(get=lambda *_: shapes or {}))

    def test_a_table_is_the_functions_whose_code_holds_its_jump(self) -> None:
        line = self.read("cold.gcc.O2.txt", {}).functions[0x13E0].decl_line
        sites = (source.Switch("a.c", 7, 3), source.Switch("a.c", 9, 2), source.Switch("a.c", 11, 4))
        shapes = {"must_alloc": source.Shape("must_alloc", "a.c", line, 0, 3, 9, sites)}
        # Hot at 0x13e0, cold at 0x1195; at each part's end and in `main`, a jump no switch line explains.
        jumps = {0x1195: ("a.c", 9), 0x1196: None, 0x11A0: ("a.c", 50), 0x13E0: ("a.c", 7), 0x13FB: ("a.c", 50)}
        self.assertEqual(self.read("cold.gcc.O2.txt", {}, jumps, shapes).functions[0x13E0].tables, sites[:2])
        self.assertEqual(self.read("cold.gcc.O2.txt", {}, {}, shapes).functions[0x13E0].tables, ())

    def test_the_globals_of_both_parts_are_the_functions_and_the_gaps_are_not(self) -> None:
        refs = {0x13FA: {0x5000}, 0x1180: {0x5100}, 0x1195: {0x5100, 0x5000}, 0x1196: {0x5200}, 0x11A0: {0x5200},
                0x13FB: {0x5300}, 0x117F: {0x5300}}
        for fixture in ("cold.gcc.O2.txt", "cold.gcc.O2.dwarf4.txt"):
            with self.subTest(fixture=fixture):
                truth = self.read(fixture, refs)
                split = truth.functions[0x13E0]
                self.assertEqual(split.globals, [self.HOT, self.COLD])
                self.assertEqual(split.addressed, {".data.hot", ".data.cold"})
                self.assertEqual(truth.functions[0x11A0].globals, [self.GAP])
                answer = said(globals={0x5100: False, 0x5200: False})
                got = [(f.label, f.verdict) for f in graded.facts(
                    split, answer, truth.dwarf, truth.globals, [g.address for g in truth.globals], False, truth.sections)
                    if f.cls == "globals.referenced"]
                self.assertEqual(sorted(verdict for _, verdict in got), ["correct", "missing", "silently_wrong"])
                self.assertEqual([verdict for label, verdict in got if "cold" in label], ["correct"])
                self.assertEqual([verdict for label, verdict in got if "gap" in label], ["silently_wrong"])

    def test_a_function_whose_code_the_dwarf_does_not_bound_is_named_ungradable(self) -> None:
        with mock.patch("dwarf.Dwarf._code", return_value=()):
            truth = self.read("cold.gcc.O2.txt", {})
        self.assertEqual([f.name for f in truth.functions.values()], ["main", "must_alloc"])
        with mock.patch("dwarf.Dwarf._code", return_value=None):
            truth = self.read("cold.gcc.O2.txt", {})
        self.assertEqual(truth.functions, {})
        self.assertEqual(truth.ungradable[truths.NO_EXTENT], ["main", "must_alloc"])


class FrameBytesTest(unittest.TestCase):
    """The row of the byte array r2s spells the frame through states no local's type (ruling 2026-12-31, D923)."""

    BYTES = "r2sleigh_unproven_u8 [24]"

    def slots(self, *rows: tuple[str, str, str], ctype: str = "int32_t", count: int = 1) -> tuple[str, str]:
        variables = [{"kind": "local", "name": name, "type": spelled, "origin": origin, "location": "stack:-0x18"}
                     for name, spelled, origin in rows]
        record = {"signature": "int32_t f(void)", "definition": "f", "variables": variables, "code": "int32_t f(void)\n{\n    return 0;\n}\n"}
        answer = graded.read_answer(mock.Mock(record=record, code=record["code"]))
        self.assertIsInstance(answer, graded.Said)
        fn = function(params=[], param_offsets=[], locals=[truths.Local("n", c_types.parse_type(ctype), None, -24)] * count)
        found = {f.cls: f.verdict for f in graded.facts(fn, answer, NoStructs(), [], [], True, {})}
        return found["locals.slot_type"], found["locals.count"]

    def test_the_frames_bytes_are_no_locals_type(self) -> None:
        for spelled in (self.BYTES, "r2sleigh_unproven_u8[24]"):
            for ctype in ("int32_t", "uint8_t", "char*"):
                with self.subTest(spelled=spelled, ctype=ctype):
                    self.assertEqual(self.slots(("frame", spelled, "frame-region"), ctype=ctype)[0], "missing")

    def test_a_type_stated_for_a_variable_is_graded_as_ever(self) -> None:
        for spelled, origin, verdict in (
                ("uint64_t", "frame-region", "silently_wrong"), ("uint8_t [24]", "frame-region", "silently_wrong"),
                ("r2sleigh_unproven_u8", "frame-region", "marked"), ("r2sleigh_unproven_u32 [6]", "frame-region", "silently_wrong"),
                (self.BYTES, "declared", "silently_wrong"), (self.BYTES, None, "silently_wrong"),
                ("int32_t", "declared", "correct"), ("int32_t", "frame-region", "correct")):
            with self.subTest(spelled=spelled, origin=origin):
                self.assertEqual(self.slots(("n", spelled, origin))[0], verdict)

    def test_the_frames_bytes_hide_no_variable_of_the_same_slot(self) -> None:
        frame = ("frame", self.BYTES, "frame-region")
        for spelled, verdict in (("int32_t", "correct"), ("uint64_t", "silently_wrong")):
            for rows in ((frame, ("n", spelled, "declared")), (("n", spelled, "declared"), frame)):
                self.assertEqual(self.slots(*rows)[0], verdict)

    def test_the_row_still_counts_as_a_declaration(self) -> None:
        self.assertEqual(self.slots(("frame", self.BYTES, "frame-region"))[1], "correct")
        self.assertEqual(self.slots(("frame", self.BYTES, "frame-region"), count=2)[1], "silently_wrong")


class FunctionPointerResultTest(unittest.TestCase):
    """A header C's own way (``T (*f(..))(..)``) is graded as any other: a right result passes, a wrong one does not."""

    def verdicts(self, signature: str) -> dict[str, str]:
        code = f"{signature} {{\n    while (a) a--;\n    return 0;\n}}\n"
        record = {"signature": signature, "code": code, "definition": "f", "variables": [], "residuals": []}
        answer = graded.read_answer(grade.r2s_batch.Answer(0x10, "ok", record=record))
        self.assertIsInstance(answer, graded.Said)
        fn = function(ret=c_types.parse_type("int32_t (*)(int32_t)"), params=[INT], param_offsets=[None],
                      shape=source.Shape("f", "", 1, 1, 0, 0), tables=())
        return {f.ident: f.verdict for f in graded.facts(fn, answer, NoStructs(), [], [], True, {})}

    def test_a_right_header_is_right_and_a_wrong_one_wrong(self) -> None:
        right = self.verdicts("int32_t (*f(int32_t a))(int32_t)")
        self.assertEqual(set(right.values()), {"correct"}, right)
        self.assertEqual(right["control.loops: f loops"], "correct")
        for wrong, fact in (("int64_t (*f(int32_t a))(int32_t)", "signature.return: f return"),
                            ("int32_t (*f(int32_t a))(int64_t)", "signature.return: f return"),
                            ("int32_t (*f(int32_t a))(void)", "signature.return: f return"),
                            ("int32_t f(int32_t a)", "signature.return: f return"),
                            ("int32_t (*f(uint32_t a))(int32_t)", "signature.param_type: f parameter 0"),
                            ("int32_t (*f(int32_t a, int32_t b))(int32_t)", "signature.param_count: f parameters")):
            with self.subTest(wrong=wrong):
                found = self.verdicts(wrong)
                self.assertEqual([key for key, how in found.items() if how != "correct"], [fact])
                self.assertEqual(found[fact], "silently_wrong")


class VerdictTest(unittest.TestCase):
    def test_types_are_judged_as_source_gold_judges_them(self) -> None:
        int32 = c_types.parse_type("int32_t")
        self.assertEqual(graded.judge_type("c", "f", int32, int32, False).verdict, "correct")
        self.assertEqual(graded.judge_type("c", "f", int32, c_types.parse_type("uint64_t"), False).verdict,
                         "silently_wrong")
        self.assertEqual(graded.judge_type("c", "f", int32, c_types.parse_type("uint64_t"), True).verdict, "marked")
        self.assertEqual(graded.judge_type("c", "f", int32, c_types.parse_type("r2sleigh_word_u32"), False).verdict,
                         "marked")
        self.assertEqual(graded.judge_type("c", "f", int32, None, False).verdict, "missing")
        # D883: a pointer whose pointee r2s doubts, against a pointer and against an integer.
        doubted = c_types.parse_type("r2sleigh_unproven_u8*")
        for source in ("void*", "char**"):
            self.assertEqual(graded.judge_type("c", "f", c_types.parse_type(source), doubted, False).verdict, "marked")
        self.assertEqual(graded.judge_type("c", "f", c_types.parse_type("uint64_t"), doubted, False).verdict,
                         "silently_wrong")


class PanicTest(unittest.TestCase):
    def test_a_panic_is_found_caught_or_not(self) -> None:
        # D812: lua's panic printed its hook line into pddj; bzip2's came back a `panicked` refusal.
        Answer = grade.r2s_batch.Answer
        hook = "thread 'main' (7) panicked at crates/r2engine/src/program/view.rs:534:37:\n{}"
        self.assertEqual(grade.panicked(Answer(0, "decline", text=hook)), "crates/r2engine/src/program/view.rs:534:37")
        caught = {"refused": {"kind": "panicked", "reason": "the analysis panicked at arity.rs:154:9"}}
        self.assertEqual(grade.panicked(Answer(0, "decline", record=caught)), "the analysis panicked at arity.rs:154:9")
        refused = {"refused": {"kind": "budget", "reason": "too large"}}
        self.assertIsNone(grade.panicked(Answer(0, "decline", record=refused)))
        self.assertIsNone(grade.panicked(Answer(0, "output", text="int f(void) { return 0; }")))


if __name__ == "__main__":
    unittest.main()
