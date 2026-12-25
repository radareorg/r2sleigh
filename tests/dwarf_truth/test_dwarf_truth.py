"""The DWARF-truth harness's own tests: the pinned fetch, the shape counter, r2s's struct layouts, slot names, the ratchet.

They run no compiler and no r2s (doc/adr-dwarf-truth.md, "Validation").
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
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
import truth as truths  # noqa: E402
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

    def test_shape_of_reads_the_named_definition_in_rendered_c(self) -> None:
        code = "static int helper(void) { while (1) {} }\nint fcn_10(int a)\n{\n    switch (a) { case 0: break; }\n}\n"
        shape = source.shape_of(code, "fcn_10")
        self.assertEqual((shape.loops, shape.switches, shape.cases), (0, 1, 1))


class LayoutTest(unittest.TestCase):
    def test_members_are_laid_out_naturally_and_padding_states_nothing(self) -> None:
        code = "struct fcn_1_arg0 {\n    uint32_t f_0;\n    uint8_t _pad_4[4];\n    uint64_t f_8;\n};\n"
        layout = graded.layouts(code)["fcn_1_arg0"]
        self.assertEqual([(offset, size) for offset, size, _ in layout], [(0, 4), (8, 8)])
        self.assertEqual(c_types.spell(layout[1][2]), "uint64_t")

    def test_an_unreadable_member_ends_the_layout_unknown(self) -> None:
        self.assertEqual(graded.layouts("struct s {\n    int (*f)(int);\n};\n"), {"s": [graded.source_verdict.UNKNOWN]})


class SlotTest(unittest.TestCase):
    def test_frame_object_names_and_stated_locations_give_entry_offsets(self) -> None:
        self.assertEqual(graded.slot_of("stack_m20_1", "carrier"), -20)
        self.assertEqual(graded.slot_of("stack_p8", "carrier"), 8)
        self.assertEqual(graded.slot_of("x", "stack:-0x18"), -24)
        self.assertIsNone(graded.slot_of("rax_2", "carrier"))


def cell(correct: int, silent: list[str], marked: int = 0, missing: int = 0, graded_facts: int | None = None,
         marked_facts: list | None = None) -> dict:
    """A cell whose correct facts are ``c0``..``c<correct - 1>`` and whose marked ones are ``marked_facts``."""
    counts = {"correct": correct, "marked": marked, "silently_wrong": len(silent), "missing": missing}
    total = graded_facts if graded_facts is not None else correct + marked + len(silent) + missing
    return {"facts": {"signature.return": counts}, "graded": {"signature.return": total},
            "silent": [f"signature.return: {fact}: said x" for fact in silent], "silent_facts": silent,
            "correct_facts": [f"c{i}" for i in range(correct)], "marked_facts": marked_facts or []}


class RatchetTest(unittest.TestCase):
    def baseline(self) -> dict:
        return {"cells": {"x86-64/O0/p": grade.recorded(cell(5, ["f return", "g return"], marked=1, missing=1))}}

    def test_fewer_correct_or_a_newly_silent_fact_is_a_regression(self) -> None:
        regressions, _ = grade.compare(self.baseline(), {"x86-64/O0/p": cell(4, ["f return", "g return", "h return"])})
        # A fact gone from the cell is named by the digest the baseline keeps.
        self.assertEqual(regressions, [f"x86-64/O0/p fell: {graded.digest('c4')}: correct -> missing",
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
            out["base"] = {"cells": {self.KEY: {"silent_facts": base["silent_facts"],
                                                "correct_facts": base["correct_facts"]}}}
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

    def test_a_correct_fact_falling_to_missing_fails_the_gate_and_the_ratchet(self) -> None:
        base, head = cell(5, ["f return"]), cell(3, ["f return"], missing=2)
        run = self.gate({"report-fast.json": self.report(head, base)}, "--require-base")
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertIn("SILENT: report-fast.json: x86-64/O2/p fell: c3: correct -> missing", run.stderr)
        regressions, _ = grade.compare({"cells": {self.KEY: grade.recorded(base)}}, {self.KEY: head})
        self.assertEqual(sorted(regressions), sorted(f"x86-64/O2/p fell: {graded.digest(c)}: correct -> missing"
                                                     for c in ("c3", "c4")))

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

    def graded_by_main(self, head: dict, base: dict) -> tuple[int, str, dict]:
        """main()'s exit, its stderr and the report it writes, grading ``KEY`` as ``head`` and ``base`` and a second
        build the base cannot read."""
        builds = [mock.Mock(key=self.KEY, error=None), mock.Mock(key="x86-64/O2/q", error=None)]

        def grade_build(b, r2s, _pool):
            if r2s == "base" and b.key != self.KEY:
                raise grade.source_verdict.Unreadable(Path(b.key), "pddj", {"0x10": "unparsable"})
            return {"functions": 1, "seconds": 0, **(base if r2s == "base" else head if b.key == self.KEY
                                                     else cell(1, []))}
        with tempfile.TemporaryDirectory() as scratch:
            out = Path(scratch) / "report-fast.json"
            argv = ["grade.py", "--r2s", "head", "--base-r2s", "base", "--json", str(out), "--jobs", "4"]
            data = {"levels": ["O2"], "targets": ["x86-64"], "sources": {}}
            err = io.StringIO()
            with mock.patch.object(grade.corpus, "manifest", lambda: data), \
                    mock.patch.object(grade.corpus, "build_all", lambda *_: (builds, {})), \
                    mock.patch.object(grade, "grade_build", grade_build), mock.patch.object(sys, "argv", argv), \
                    contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                code = grade.main()
            return code, err.getvalue(), json.loads(out.read_text())

    def test_the_report_main_writes_carries_the_base_correct_facts_the_gate_compares(self) -> None:
        # Q11 review: a base recorded with only its silent facts compared no fall, so every fall passed the gate.
        code, err, report = self.graded_by_main(cell(0, [], missing=5), cell(5, []))
        fell = [f"x86-64/O2/p fell: c{i}: correct -> missing" for i in range(5)]
        self.assertEqual(code, 1, err)
        self.assertEqual([line for line in err.splitlines() if line.startswith("VS BASE")],
                         [f"VS BASE: {line}" for line in fell])
        self.assertEqual(report["base"]["cells"]["x86-64/O2/q"],
                         {"silent_facts": [], "correct_facts": [], "marked_facts": []})
        run = self.gate({"report-fast.json": report}, "--require-base")
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertEqual([line for line in run.stderr.splitlines() if line.startswith("SILENT")],
                         [f"SILENT: report-fast.json: {line}" for line in fell])
        self.assertIn("(2 cells graded at the base, 5 base correct facts compared)", run.stderr)
        # A fall to marked under a listed cause passes both, and the count says what was compared.
        code, err, report = self.graded_by_main(
            cell(4, [], marked=1, marked_facts=[["c4", ["MayHandOn"]]]), cell(5, []))
        self.assertEqual(code, 0, err)
        run = self.gate({"report-fast.json": report}, "--require-base")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("0 silent-gate failures over 1 reports (2 cells graded at the base, 5 base correct facts "
                      "compared)", run.stderr)

    def test_a_base_that_records_no_correct_facts_fails_the_gate(self) -> None:
        # A report whose base omits correct_facts (an older grader's) compared nothing, so it cannot pass.
        _, _, report = self.graded_by_main(cell(5, []), cell(5, []))
        for base in report["base"]["cells"].values():
            del base["correct_facts"]
        run = self.gate({"report-fast.json": report}, "--require-base")
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertIn("SILENT: report-fast.json: x86-64/O2/p the base records no correct facts, so no fall can be "
                      "shown", run.stderr)
        self.assertIn("SILENT: report-fast.json: the base states no correct fact, so no fall can be shown", run.stderr)

    def test_a_judged_entry_does_not_excuse_a_fact_newly_silent_against_the_base(self) -> None:
        self.assertEqual(grade.silent_gate({"r": self.report(cell(5, ["luaD_poscall parameter 0"]), cell(5, []))}, True),
                         ["r: x86-64/O2/p newly silent: luaD_poscall parameter 0"])


class TruthPerGradeTest(unittest.TestCase):
    """Q11: a correct fact stays correct or falls to marked under causes from the closed list only."""

    KEY = "x86-64/O2/p"

    def head(self, *marked: tuple[str, list[str]], silent: tuple[str, ...] = ()) -> dict:
        return cell(4, list(silent), marked=len(marked), marked_facts=[[fact, causes] for fact, causes in marked])

    def judged(self, head: dict) -> tuple[list[str], list[str]]:
        base = cell(5, [])
        report = {"cells": {self.KEY: head}, "base": {"cells": {self.KEY: base}}}
        return grade.silent_gate({"r": report}, True), grade.compare({"cells": {self.KEY: grade.recorded(base)}},
                                                                       {self.KEY: head})[0]

    def test_a_fall_to_marked_under_a_listed_cause_passes(self) -> None:
        # D875's fixture: a fabricated Stated fact becomes Unknown(MayHandOn); the old count floor failed it.
        for cause in sorted(graded.source_verdict.FALL_CAUSES):
            self.assertEqual(self.judged(self.head(("c4", [cause]))), ([], []), cause)
        self.assertEqual(self.judged(self.head(("c4", ["MayHandOn", "OpenEdges"]))), ([], []))

    def test_a_fall_into_silent_fails(self) -> None:
        gate, ratchet = self.judged(self.head(silent=("c4",)))
        self.assertIn("r: x86-64/O2/p fell: c4: correct -> silently_wrong", gate)
        self.assertIn("x86-64/O2/p fell: c4: correct -> silently_wrong", ratchet)

    def test_a_fall_into_marked_with_no_listed_cause_fails(self) -> None:
        self.assertEqual(self.judged(self.head(("c4", []))),
                         (["r: x86-64/O2/p fell: c4: correct -> marked under no listed cause"],
                          ["x86-64/O2/p fell: c4: correct -> marked under no listed cause"]))
        for causes in (["Written"], ["MayHandOn", "Written"]):
            gate, ratchet = self.judged(self.head(("c4", causes)))
            self.assertEqual(gate, ["r: x86-64/O2/p fell: c4: correct -> marked under unlisted Written"], causes)
            self.assertEqual(len(ratchet), 1)

    def test_a_cell_recorded_without_its_correct_facts_keeps_the_count_floor(self) -> None:
        recorded = grade.recorded(cell(5, []))
        del recorded["correct"]
        head = self.head(("c4", ["MayHandOn"]))
        self.assertEqual(grade.compare({"cells": {self.KEY: recorded}}, {self.KEY: head})[0],
                         ["x86-64/O2/p signature.return: correct 5 -> 4"])

    def test_a_fall_into_missing_fails(self) -> None:
        self.assertEqual(self.judged(cell(4, [], missing=1))[0], ["r: x86-64/O2/p fell: c4: correct -> missing"])

    def test_one_fact_stated_twice_is_counted_as_a_multiset(self) -> None:
        # Two functions of one name: one stays correct, the other may fall only under a listed cause.
        base, head = cell(2, []), cell(1, [], marked=1, marked_facts=[["c0", []]])
        base["correct_facts"], head["correct_facts"] = ["c0", "c0"], ["c0"]
        self.assertEqual(grade.falls(base["correct_facts"], head),
                         ["fell: c0: correct -> marked under no listed cause"])
        head["marked_facts"] = [["c0", ["Mixed"]]]
        self.assertEqual(grade.falls(base["correct_facts"], head), [])

    def head_falls(self, record: dict, *, ret=INT, params=(INT,)) -> list[str]:
        """The falls of ``function()``'s facts, all correct at the base, when the head answers ``record``."""
        head = graded.Tally()
        for fact in graded.facts(function(ret=ret, params=list(params), param_offsets=[None] * len(params)),
                                 said(graded.doubts_of(record)), NoStructs(), [], [], False, {}):
            head.add(fact)
        base = ["signature.return: f return", "signature.param_count: f parameters"]
        return grade.falls(base, {"correct_facts": head.correct_facts, "silent_facts": head.silent_facts,
                                  "marked_facts": head.marked_facts})

    def test_an_unlisted_doubt_is_not_excused_by_an_unrelated_open_edge(self) -> None:
        # Red on the old reading: an open edge anywhere excused a result marked only by unproven-return.
        record = {"residuals": [{"cause": "gap", "gap": "TransferNotFollowed"}, {"cause": "unproven-return"}]}
        self.assertEqual(self.head_falls(record, params=(INT, INT)), [
            "fell: signature.return: f return: correct -> marked under unlisted unproven-return",
        ])
        self.assertEqual(graded.doubts_of(record).result, ("OpenEdges", "unproven-return"))

    def test_an_unlisted_arity_doubt_is_not_excused_by_a_handed_on_floor(self) -> None:
        record = {"residuals": [{"cause": "variadic-tail"}],
                  "verdict": {"arity": {"floor": {"at_least": 0,
                                                  "causes": [{"HandedOn": "Indirect"}, "RegisterRead"]}}}}
        self.assertEqual(graded.doubts_of(record).arity, ("MayHandOn", "RegisterRead", "variadic-tail"))
        self.assertEqual(self.head_falls(record, ret=WIDE), [
            "fell: signature.param_count: f parameters: correct -> marked under unlisted RegisterRead, variadic-tail",
        ])
        handed_on = {"residuals": [{"cause": "variadic-tail"}],
                     "verdict": {"arity": {"floor": {"at_least": 0, "causes": [{"HandedOn": "Indirect"}]}}}}
        self.assertEqual(self.head_falls(handed_on, ret=WIDE), [
            "fell: signature.param_count: f parameters: correct -> marked under unlisted variadic-tail",
        ])

    def test_a_floor_or_an_open_edge_alone_marks_no_result_or_count(self) -> None:
        # Only control is marked by an open edge; the floor and the edge attach to a count something else marks.
        record = {"residuals": [{"cause": "gap", "gap": "TransferNotFollowed"}],
                  "verdict": {"arity": {"floor": {"at_least": 0, "causes": [{"HandedOn": "Indirect"}]}}}}
        self.assertEqual(graded.doubts_of(record), graded.Doubts(control=("OpenEdges",)))
        self.assertEqual(self.head_falls(record, ret=WIDE),
                         ["fell: signature.param_count: f parameters: correct -> silently_wrong"])


WIDE = c_types.parse_type("uint64_t")


def function(**extra) -> truths.Function:
    return truths.Function(**{"name": "f", "entry": 0x10, "size": 16, "unit": "u.c", "decl_line": 1, "ret": INT,
                              "ret_offset": None, "params": [INT], "param_offsets": [None], "variadic": False, **extra})


def said(doubts: graded.Doubts = graded.Doubts(), **extra) -> graded.Said:
    fields = {"proto": c_types.parse_prototype("uint64_t f(uint64_t a, uint64_t b)"), "doubts": doubts,
              "locals": [], "globals": {}, "code": "", "body": "", "shape": None, "structs": {}}
    return graded.Said(**{**fields, **extra})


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
        self.assertEqual(graded.doubts_of(record),
                         graded.Doubts(result=("unproven-return",), arity=("unadmitted-argument",)))
        self.assertEqual(verdicts(function(), said(graded.doubts_of(record))), {
            "signature.return: f return": "marked",
            "signature.param_count: f parameters": "marked",
            "signature.param_type: f parameter 0": "silently_wrong",
        })
        self.assertTrue(graded.doubts_of({"residuals": [{"cause": "gap", "gap": "UnresolvedIndirectBranch"}]}).control)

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
        layout = {"s": [(0, 4, INT), (8, 8, WIDE)]}
        reported = said(locals=[("stack_m24", "struct s*", "carrier")], structs=layout)
        members = {k: v for k, v in verdicts(fn, reported).items() if k.startswith("struct.member")}
        self.assertEqual(members, {"struct.member: f local p->a": "correct", "struct.member: f local p->b": "correct"})


    def member_verdicts(self, code: str) -> dict[str, str]:
        fn = function(locals=[truths.Local("p", c_types.parse_type("int32_t*"), 0x40, -24)])
        reported = said(locals=[("stack_m24", "struct s*", "carrier")], structs=graded.layouts(code))
        return {k: v for k, v in verdicts(fn, reported).items() if k.startswith("struct.member")}

    def test_an_array_is_laid_at_its_element_alignment(self) -> None:
        # `{int32_t a; uint64_t b[1];}`: cc lays b at 8, where DWARF states it; an alignment of 1 put it at 4.
        members = self.member_verdicts("struct s {\n    int32_t f_0;\n    uint64_t f_8[1];\n};\n")
        self.assertEqual(members, {"struct.member: f local p->a": "correct", "struct.member: f local p->b": "correct"})

    def test_the_members_before_one_the_gate_cannot_lay_out_are_graded(self) -> None:
        members = self.member_verdicts("struct s {\n    int16_t f_0;\n    union u f_8;\n};\n")
        self.assertEqual(members, {"struct.member: f local p->a": "silently_wrong",
                                   "struct.member: f local p->b": "missing"})


class ArrayMemberTest(unittest.TestCase):
    """An array member holds every dimension as cc lays it out; a scalar array's elements are graded by its element."""

    @classmethod
    def setUpClass(cls) -> None:
        source = ("struct T { short x; short y; };\nstruct S { int a[2][3]; int b; short c[4]; struct T t[2]; };\n"
                  "int f(struct S *p) { return p->b + p->a[1][2] + p->c[1] + p->t[1].y; }\n"
                  "struct __attribute__((packed)) P { char x; int a[2]; };\nint g(struct P *q) { return q->a[1]; }\n")
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "s.c").write_text(source)
            subprocess.run(["cc", "-g", "-O0", "-c", "s.c", "-o", "s.o"], cwd=directory, check=True)
            cls.dwarf = truths.Dwarf.read(Path(directory) / "s.o")
        cls.pointer = next(s for s in cls.dwarf.subprograms() if s.name == "f").parameters[0].type_offset
        cls.packed = next(s for s in cls.dwarf.subprograms() if s.name == "g").parameters[0].type_offset

    def facts(self, *fields: str, pointer: int | None = None) -> dict[str, graded.Fact]:
        answer = said(structs=graded.layouts("struct fcn_10_arg0 {\n" + "".join(f"    {f};\n" for f in fields) + "};\n"))
        actual = c_types.parse_type("struct fcn_10_arg0*")
        at = self.pointer if pointer is None else pointer
        return {f.label: f for f in graded.member_facts(self.dwarf, "f", "p", at, actual, answer)}

    def members(self, *fields: str) -> dict[str, str]:
        return {label: fact.verdict for label, fact in self.facts(*fields).items()}

    def test_an_element_inside_a_multidimensional_array_is_graded_by_its_type(self) -> None:
        # Codex on #539: `a` is 24 bytes, so byte 16 is `a[1][1]`, not padding before `b` at 24.
        got = self.members("uint8_t _pad_0[16]", "int32_t f_10", "uint8_t _pad_14[4]", "int32_t f_18", "int16_t f_1c[4]")
        self.assertEqual(got, {"f p->a": "correct", "f p->b": "correct", "f p->c": "correct", "f p->t": "missing"})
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

    def test_a_part_of_an_array_of_structs_stays_wrong_where_it_disagrees(self) -> None:
        self.assertEqual(self.members("uint8_t _pad_0[38]", "int32_t f_26")["f p->t"], "silently_wrong")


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
                      structs=graded.layouts(struct))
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


class VerdictTest(unittest.TestCase):
    def test_types_are_judged_as_source_gold_judges_them(self) -> None:
        int32 = c_types.parse_type("int32_t")
        self.assertEqual(graded.judge_type("c", "f", int32, int32, ()).verdict, "correct")
        self.assertEqual(graded.judge_type("c", "f", int32, c_types.parse_type("uint64_t"), ()).verdict,
                         "silently_wrong")
        self.assertEqual(graded.judge_type("c", "f", int32, c_types.parse_type("uint64_t"), ("unproven-return",)).verdict,
                         "marked")
        self.assertEqual(graded.judge_type("c", "f", int32, c_types.parse_type("r2sleigh_word_u32"), ()).verdict,
                         "marked")
        self.assertEqual(graded.judge_type("c", "f", int32, None, ()).verdict, "missing")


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
