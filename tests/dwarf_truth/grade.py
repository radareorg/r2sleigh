#!/usr/bin/env python3
"""Grade r2s on the stripped DWARF-truth corpus against what its debug build says (doc/adr-dwarf-truth.md).

    grade.py --r2s R2S --tier fast|full [--json OUT] [--baseline B] [--accept-baseline [--truth-changed WHY]]
    grade.py --r2s R2S --base-r2s BASE ... --json OUT; grade.py --silent-gate OUT... [--require-base]

Every fact (``facts.py``) lands in one of the four classes the source-gold gate uses: ``correct``, ``marked`` (wrong,
and r2s states its doubt about that fact), ``silently_wrong`` (wrong and asserted), ``missing`` (the source has it,
r2s states nothing). A function the truth cannot grade is named under its reason and graded as nothing. Exit 0 on a
held ratchet, 1 on a regression, 2 on anything that leaves the gate unable to grade.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import sys
import time
import traceback
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build as corpus  # noqa: E402
import source  # noqa: E402
import truth as truths  # noqa: E402

sys.path.insert(0, str(corpus.REPO / "scripts"))
sys.path.insert(0, str(corpus.REPO / "tests" / "equiv"))
import source_verdict  # noqa: E402
import r2s_batch  # noqa: E402

import facts as graded  # noqa: E402
from facts import CLASSES, VERDICTS, Tally, digest  # noqa: E402

# 3: the baseline keeps each silent and each correct fact's id, the truth-owned fact counts, and the harness.
SCHEMA = 3
HARNESS = [*(HERE / name for name in ("facts.py", "truth.py", "source.py", "build.py", "corpus.json")),
           *(corpus.REPO / "scripts" / name for name in ("source_verdict.py", "c_types.py")),
           *(corpus.REPO / "tests" / "equiv" / name for name in ("dwarf.py", "r2s_batch.py", "target.py"))]
# Each r2s process answers at most this many functions, so one large build runs on several cores.
CHUNK = 64
# One function's bound: far above any function's time on the corpus, so a deadline is a hang, not a slow runner.
FUNCTION_TIMEOUT = 600.0

# ------------------------------------------------------------------ one build


def listing(binary: Path, r2s: str) -> set[int]:
    return set(source_verdict.listing(binary, r2s))


def shapes_of(debug: Path) -> dict[str, dict[str, source.Shape]]:
    pre = debug.parent / "pre"
    units = json.loads((pre / "units.json").read_text())
    return truths.preprocessed_shapes({unit: pre / name for unit, name in units.items()})


PANIC = re.compile(r"panicked at (\S+?):?$", re.MULTILINE)


def panicked(answer: r2s_batch.Answer) -> str | None:
    """Where r2s panicked answering, caught by isolation or not: no input may make `pdd` panic (D812)."""
    raised = PANIC.search(answer.text)
    if raised:
        return raised.group(1)
    refused = (answer.record or {}).get("refused") or {}
    return str(refused.get("reason", "")) if refused.get("kind") == "panicked" else None


def grade_build(b: corpus.Build, r2s: str, pool: concurrent.futures.Executor) -> dict:
    target = corpus.TARGETS[b.target]
    started = time.monotonic()
    truth = graded.truth_of(b, target, shapes_of(b.debug))
    listed = listing(b.stripped, r2s)
    wanted = [entry for entry in sorted(truth.functions) if entry in listed]
    chunks = [wanted[i:i + CHUNK] for i in range(0, len(wanted), CHUNK)]
    answers: dict[int, r2s_batch.Answer] = {}
    for report in pool.map(lambda chunk: r2s_batch.run_batch(r2s, b.stripped, chunk,
                                                            function_timeout=FUNCTION_TIMEOUT), chunks):
        answers.update(report.by_address())
    tally = Tally()
    starts = [g.address for g in truth.globals]
    unreadable, outcomes, unanswered, panics = {}, Counter(), {}, {}
    for entry, fn in sorted(truth.functions.items()):
        answer = answers.get(entry)
        if answer is not None and (raised := panicked(answer)):
            panics[fn.name] = raised
        outcome, said, why = graded.said_of(answer, entry in listed)
        outcomes[outcome] += 1
        if outcome.startswith("no answer"):
            unanswered[fn.name] = answer.cause[:200]
        if why is not None:
            unreadable[f"{entry:#x}"] = why
        for fact in graded.facts(fn, said, truth.dwarf, truth.globals, starts, b.opt == "O0", truth.sections):
            tally.add(fact)
    if unreadable:
        raise source_verdict.Unreadable(b.stripped, "pddj", unreadable)
    return {
        "functions": len(truth.functions),
        "outcomes": dict(sorted(outcomes.items())),
        "ungradable": {reason: len(names) for reason, names in truth.ungradable.items()},
        "facts": tally.counts,
        "graded": tally.graded,
        "buckets": dict(sorted(tally.buckets.items())),
        "no_answer": dict(sorted(unanswered.items())),
        "panics": dict(sorted(panics.items())),
        "slowest": sorted(((round(a.seconds, 1), f"{a.address:#x}") for a in answers.values()), reverse=True)[:3],
        "silent": sorted(tally.silent),
        "silent_facts": sorted(tally.silent_facts),
        "correct_facts": sorted(tally.correct_facts),
        "marked_facts": sorted([fact, list(causes)] for fact, causes in tally.marked_facts),
        "seconds": round(time.monotonic() - started, 1),
    }


# ------------------------------------------------------------------ the gate


def total(cells: dict[str, dict]) -> dict[str, dict[str, int]]:
    out = {cls: dict.fromkeys(VERDICTS, 0) for cls in CLASSES}
    for cell in cells.values():
        for cls, counts in cell["facts"].items():
            for verdict, n in counts.items():
                out[cls][verdict] += n
    return out


def recorded(cell: dict) -> dict:
    """What the baseline keeps of one cell: the four counts, the truth-owned fact counts, each silent and each correct
    fact's id."""
    return {"facts": cell["facts"], "graded": cell["graded"], "silent": sorted(map(digest, cell["silent_facts"])),
            "correct": sorted(map(digest, cell["correct_facts"]))}


def stated(cell: dict, ident=lambda fact: fact) -> list[tuple[str, str, tuple[str, ...]]]:
    """Each fact a cell states, as ``source_verdict.unlisted_falls`` reads it; a fact it does not list is missing."""
    return ([(ident(fact), "correct", ()) for fact in cell["correct_facts"]]
            + [(ident(fact), "marked", tuple(causes)) for fact, causes in cell["marked_facts"]]
            + [(ident(fact), "silently_wrong", ()) for fact in cell["silent_facts"]])


def falls(before: list[str], cell: dict, ident=lambda fact: fact) -> list[str]:
    """Each fact correct ``before`` that the cell does not keep correct or mark under listed causes only (Q11)."""
    named = {ident(fact): fact for fact, *_ in stated(cell)}
    return [f"fell: {named.get(fact, fact)}: correct -> {why}"
            for fact, why in source_verdict.unlisted_falls(before, stated(cell, ident))]


def compare(baseline: dict, cells: dict[str, dict]) -> tuple[list[str], list[str]]:
    """``(regressions, gains)``: per fact, a correct one stays correct or is marked under listed causes only, and a
    silent one is one the baseline holds; no count of other facts can stand for a fact that fell or became silent."""
    regressions, gains = [], []
    for key, before in sorted(baseline.get("cells", {}).items()):
        cell = cells.get(key)
        if cell is None:
            continue
        if "correct" in before:
            regressions.extend(f"{key} {line}" for line in falls(before["correct"], cell, digest))
        for cls, was in before["facts"].items():
            now = cell["facts"].get(cls, dict.fromkeys(VERDICTS, 0))
            # A cell recorded before its correct facts were (schema 2) keeps the count floor until re-recorded.
            if "correct" not in before and now["correct"] < was["correct"]:
                regressions.append(f"{key} {cls}: correct {was['correct']} -> {now['correct']}")
            elif now["correct"] > was["correct"]:
                gains.append(f"{key} {cls}: correct {was['correct']} -> {now['correct']}")
        held, now = Counter(before["silent"]), Counter(map(digest, cell["silent_facts"]))
        named = {digest(fact): fact for fact in cell["silent_facts"]}
        for ident, count in sorted((now - held).items(), key=lambda item: named[item[0]]):
            regressions.extend(f"{key} newly silent: {named[ident]}" for _ in range(count))
        if gone := sum((held - now).values()):
            gains.append(f"{key}: {gone} silent facts no longer silent")
    return regressions, gains


def newly_silent(base_cells: dict[str, dict], cells: dict[str, dict]) -> list[str]:
    """Each fact this run states silently that the base's r2s, graded by this harness on the same builds, did not:
    a multiset per cell, so no count and no judged entry stands for one (ruling 2026-12-23, doc/adr-dwarf-truth.md)."""
    out = []
    for key, cell in sorted(cells.items()):
        held = Counter(base_cells.get(key, {}).get("silent_facts", ()))
        for fact, count in sorted((Counter(cell["silent_facts"]) - held).items()):
            out.extend(f"{key} newly silent: {fact}" for _ in range(count))
    return out


def silent_gate(reports: dict[str, dict], require_base: bool, expect: dict[str, str] | None = None) -> list[str]:
    """Every failure of the silent-facts gate over these reports: a newly silent fact, a base-correct fact fallen
    unlisted, or a report that cannot say.
    ``expect`` names the head and base commits this run graded; a report recording others is stale and fails."""
    failures = []
    for name, report in sorted(reports.items()):
        stale = sorted(side for side, sha in (expect or {}).items() if report.get("graded", {}).get(side) != sha)
        if stale:
            failures.append(f"{name}: graded {report.get('graded')}, not this run's {expect} ({', '.join(stale)})")
            continue
        base = report.get("base")
        if base is None:
            if require_base:
                failures.append(f"{name}: no base was graded, so no fact can be shown not newly silent")
            continue
        failures.extend(f"{name}: {line}" for line in against_base(base["cells"], report["cells"]))
        if require_base and not compared(report):
            failures.append(f"{name}: the base states no correct fact, so no fall can be shown")
    return failures


# What a base cell keeps: enough to judge a fact newly silent and each correct fact's fall (Q11).
BASE_FIELDS = ("silent_facts", "correct_facts", "marked_facts")


def base_record(base_cells: dict[str, dict]) -> dict[str, dict]:
    """The report's ``base``: each cell's silent, correct and marked facts, as ``against_base`` reads them."""
    return {"cells": {key: {field: cell[field] for field in BASE_FIELDS} for key, cell in base_cells.items()}}


def against_base(base_cells: dict[str, dict], cells: dict[str, dict]) -> list[str]:
    """Each fact newly silent against the base, and each base-correct fact fallen other than as "Falls" allows; a
    cell whose base does not record its correct facts cannot show no fall, so it fails."""
    out = newly_silent(base_cells, cells)
    for key, cell in sorted(cells.items()):
        before = base_cells.get(key)
        if before is None or "correct_facts" not in before:
            out.append(f"{key} the base records no correct facts, so no fall can be shown")
            continue
        out.extend(f"{key} {line}" for line in falls(before["correct_facts"], cell))
    return out


def compared(report: dict) -> int:
    """How many base-correct facts the report's base-vs-head check compared."""
    return sum(len(cell.get("correct_facts", ())) for cell in report.get("base", {}).get("cells", {}).values())


def truth_moved(baseline: dict, cells: dict[str, dict]) -> list[str]:
    """Cells whose truth-owned fact count differs from the baseline's: the corpus or the harness changed. A fact
    emitted only for what r2s claims (``Fact.claimed``) is not counted, so no engine change moves this."""
    moved = []
    for key, before in sorted(baseline.get("cells", {}).items()):
        cell = cells.get(key)
        if cell is None:
            continue
        for cls in CLASSES:
            was, now = before["graded"].get(cls, 0), cell["graded"].get(cls, 0)
            if was != now:
                moved.append(f"{key} {cls}: {was} facts -> {now}")
    return moved


def harness() -> str:
    """The grading code and corpus a baseline was recorded under: only a change here can change the truth."""
    files = sorted(HARNESS)
    joined = hashlib.sha256()
    for path in files:
        joined.update(path.relative_to(corpus.REPO).as_posix().encode() + b"\0" + fingerprinted(path) + b"\0")
    return joined.hexdigest()


def fingerprinted(path: Path) -> bytes:
    """A file's bytes, except that the corpus's URLs are left out: a source is its pinned sha256, wherever served."""
    if path != corpus.MANIFEST:
        return path.read_bytes()
    data = json.loads(path.read_text())
    for source in data["sources"].values():
        del source["urls"]
    return json.dumps(data, indent=1, sort_keys=True).encode()


def judged(path: Path) -> dict[tuple[str, str], str]:
    """``(cell, fact) -> reason``: silent facts accepted one at a time, each read in the disassembly."""
    if not path.exists():
        return {}
    out = {}
    for entry in json.loads(path.read_text())["facts"]:
        if not entry.get("reason", "").strip():
            raise ValueError(f"judged fact {entry['cell']} {entry['fact']!r} states no reason")
        out[(entry["cell"], entry["fact"])] = entry["reason"]
    return out


def main() -> int:
    try:
        return run()
    except Exception:
        traceback.print_exc()
        return 2


def run() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--r2s", default=str(corpus.REPO / "target" / "debug" / "r2s"))
    parser.add_argument("--tier", choices=("fast", "full"), default="fast")
    parser.add_argument("--target", action="append", help="x86-64 or aarch64 (default: both)")
    parser.add_argument("--opt", action="append", help="O0, O2 or O3 (default: the tier's)")
    parser.add_argument("--program", action="append")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    parser.add_argument("--json", type=Path, help="write the full report here")
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--accept-baseline", action="store_true",
                        help="record this run, refused where any cell regressed")
    parser.add_argument("--judged", type=Path, default=corpus.REPO / "tests" / "dwarf_truth" / "judged.json",
                        help="with --accept-baseline: the silent facts accepted one at a time, each with its reason")
    parser.add_argument("--truth-changed", metavar="WHY",
                        help="with --accept-baseline: the harness or corpus changed what is graded, and why")
    parser.add_argument("--base-r2s", help="also grade this shell, the PR base's, on the same builds (fast tier)")
    parser.add_argument("--silent-gate", type=Path, nargs="+", metavar="REPORT",
                        help="grade nothing: fail on a newly silent fact or an unlisted fall in these --json reports")
    parser.add_argument("--require-base", action="store_true",
                        help="with --silent-gate: a report graded without --base-r2s fails")
    parser.add_argument("--head-sha", help="record the commit --r2s was built from in the report")
    parser.add_argument("--base-sha", help="record the commit --base-r2s was built from in the report")
    parser.add_argument("--expect-head", help="with --silent-gate: a report not recording this --head-sha fails")
    parser.add_argument("--expect-base", help="with --silent-gate: a report not recording this --base-sha fails")
    args = parser.parse_args()
    if args.silent_gate:
        expect = {side: sha for side, sha in (("head", args.expect_head), ("base", args.expect_base)) if sha}
        return gate_reports(args.silent_gate, args.require_base, expect)
    if args.json:
        # A report left from an earlier run (a restored cache) must not survive a run that writes none.
        args.json.unlink(missing_ok=True)
    data = corpus.manifest()
    levels = args.opt or data["levels"]
    builds, tools = corpus.build_all(args.tier, args.target or data["targets"], levels, args.program, args.jobs)
    failed = [b for b in builds if b.error]
    for b in failed:
        print(f"BUILD FAILED {b.key}: {b.error[:400]}", file=sys.stderr)
    if failed:
        return 2
    started = time.monotonic()
    cells = grade_all(builds, args.r2s, args.jobs, "")
    report = {
        "schema": SCHEMA,
        "tier": args.tier,
        "toolchain": tools,
        "sources": {name: src["sha256"] for name, src in sorted(data["sources"].items())},
        "seconds": round(time.monotonic() - started, 1),
        "total": total(cells),
        "by": rollups(cells),
        "cells": cells,
    }
    graded = {side: sha for side, sha in (("head", args.head_sha), ("base", args.base_r2s and args.base_sha)) if sha}
    if graded:
        report["graded"] = graded
    vs_base: list[str] = []
    if args.base_r2s:
        # A build the base cannot read holds no silent fact there: every one this run states in it is new.
        base_cells = grade_all(builds, args.base_r2s, args.jobs, "base ", unreadable_is_empty=True)
        report["base"] = base_record(base_cells)
        vs_base = against_base(report["base"]["cells"], cells)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=1) + "\n")
    summary(report)
    for line in vs_base:
        print(f"VS BASE: {line}", file=sys.stderr)
    return max(ratchet(args, report, cells, tools), 1 if vs_base else 0)


def grade_all(builds: list[corpus.Build], r2s: str, jobs: int, label: str,
              unreadable_is_empty: bool = False) -> dict[str, dict]:
    cells: dict[str, dict] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs // 4)) as outer:
            done = {outer.submit(grade_build, b, r2s, pool): b for b in builds}
            for future in concurrent.futures.as_completed(done):
                b = done[future]
                try:
                    cells[b.key] = future.result()
                except source_verdict.Unreadable as unreadable:
                    if not unreadable_is_empty:
                        raise
                    print(f"{label}{b.key} unreadable: {unreadable}", file=sys.stderr)
                    cells[b.key] = {"functions": 0, "seconds": 0, **{field: [] for field in BASE_FIELDS}}
                print(f"graded {label}{b.key}: {cells[b.key]['functions']} functions, {cells[b.key]['seconds']}s",
                      file=sys.stderr)
    return dict(sorted(cells.items()))


def gate_reports(paths: list[Path], require_base: bool, expect: dict[str, str]) -> int:
    reports = {path.name: json.loads(path.read_text()) for path in paths}
    failures = silent_gate(reports, require_base, expect)
    for line in failures:
        print(f"SILENT: {line}", file=sys.stderr)
    graded = sum(len(r.get("base", {}).get("cells", {})) for r in reports.values())
    facts = sum(map(compared, reports.values()))
    print(f"{len(failures)} silent-gate failures over {len(reports)} reports ({graded} cells graded at the base, "
          f"{facts} base correct facts compared)", file=sys.stderr)
    return 1 if failures else 0


def ratchet(args: argparse.Namespace, report: dict, cells: dict[str, dict], tools: dict) -> int:
    """The committed baseline's ratchet: a correct fact fallen unlisted or a fact newly silent (report-only on a
    round)."""
    if not args.baseline:
        return 0
    baseline = json.loads(args.baseline.read_text()) if args.baseline.exists() else {}
    blessed = baseline.get("toolchain", {})
    if baseline and any(blessed.get(name) != version for name, version in tools.items()):
        print(f"refusing to grade: the baseline was built by {baseline.get('toolchain')}, this run by {tools}",
              file=sys.stderr)
        return 2
    panics = [f"{key} {name}: {at}" for key, cell in cells.items() for name, at in cell["panics"].items()]
    for line in panics:
        print(f"PANIC: {line}", file=sys.stderr)
    # The grading code or corpus changed: no recorded fact can be compared, only re-recorded with the reason.
    changed = bool(baseline) and (baseline.get("schema") != SCHEMA or baseline.get("harness") != harness())
    if changed:
        print("the harness or corpus changed since the baseline was recorded", file=sys.stderr)
        if not args.accept_baseline:
            return 2
        if not args.truth_changed:
            print("re-record with --truth-changed WHY", file=sys.stderr)
            return 1
        if panics or set(baseline.get("cells", {})) - set(cells):
            print("a harness change is recorded from a full run of every cell, with no panic", file=sys.stderr)
            return 1
        return record(args, baseline, cells, tools, report)
    if args.truth_changed:
        print("--truth-changed: the harness and corpus are the baseline's, so the truth did not change",
              file=sys.stderr)
        return 1
    regressions, gains = compare(baseline, cells)
    moved = truth_moved(baseline, cells)
    for line in gains:
        print(f"better: {line}", file=sys.stderr)
    for line in moved:
        print(f"TRUTH MOVED: {line}", file=sys.stderr)
    ledger = judged(args.judged)
    accepted = [line for line in regressions if tuple(line.split(" newly silent: ")) in ledger]
    for line in regressions:
        print(f"{'judged' if line in accepted else 'REGRESSION'}: {line}", file=sys.stderr)
    unjudged = [line for line in regressions if line not in accepted]
    if args.accept_baseline:
        silent_now = {(key, fact) for key, cell in cells.items() for fact in cell["silent_facts"]}
        stale = sorted(f"{key} {fact}" for key, fact in ledger if key in cells and (key, fact) not in silent_now)
        for line in stale:
            print(f"STALE JUDGED ENTRY: {line} is not silent: remove it", file=sys.stderr)
        if panics:
            print("a panic is never recorded: fix it (D812)", file=sys.stderr)
        # Where the harness stood still, an unlisted fall is never recorded, and each newly silent fact only by its
        # own judged entry: no count of other facts stands for it (Codex on #498).
        if panics or moved or unjudged or stale:
            print("refusing to record a baseline that loosens the ratchet", file=sys.stderr)
            return 1
        print(f"{len(accepted)} newly silent facts accepted, each by its judged entry", file=sys.stderr)
        return record(args, baseline, cells, tools, report)
    missing = sorted(set(baseline.get("cells", {})) - set(cells)) if args.tier == "full" and not (
        args.target or args.opt or args.program) else []
    for key in missing:
        print(f"NOT GRADED: {key} is in the baseline", file=sys.stderr)
    if moved:
        return 2
    if gains and not regressions:
        print("re-record the baseline with --accept-baseline", file=sys.stderr)
    return 1 if regressions or missing or panics else 0


def record(args: argparse.Namespace, baseline: dict, cells: dict[str, dict], tools: dict, report: dict) -> int:
    out = {
        "schema": SCHEMA,
        "harness": harness(),
        "toolchain": dict(sorted({**baseline.get("toolchain", {}), **tools}.items())),
        "sources": report["sources"],
        "history": baseline.get("history", []) + ([args.truth_changed] if args.truth_changed else []),
        "cells": dict(sorted({**baseline.get("cells", {}),
                              **{key: recorded(cell) for key, cell in cells.items()}}.items())),
    }
    # A fast run records its cells into the one baseline; the totals are always the whole baseline's.
    out["total"] = total(out["cells"])
    args.baseline.write_text(json.dumps(out, indent=1) + "\n")
    print(f"baseline accepted: {args.baseline}", file=sys.stderr)
    return 0


def rollups(cells: dict[str, dict]) -> dict[str, dict[str, dict[str, int]]]:
    """Every verdict's count over all classes, per architecture, per level and per program."""
    out: dict[str, dict[str, dict[str, int]]] = {"target": {}, "opt": {}, "program": {}}
    for key, cell in cells.items():
        for axis, value in zip(("target", "opt", "program"), key.split("/")):
            counts = out[axis].setdefault(value, dict.fromkeys(VERDICTS, 0))
            for per_class in cell["facts"].values():
                for verdict, n in per_class.items():
                    counts[verdict] += n
    return {axis: dict(sorted(rows.items())) for axis, rows in out.items()}


def summary(report: dict) -> None:
    def row(label: str, counts: dict[str, int]) -> None:
        print(f"{label:24} {counts['correct']:8} {counts['marked']:8} {counts['silently_wrong']:8} {counts['missing']:8}")

    print(f"{'class':24} {'correct':>8} {'marked':>8} {'silent':>8} {'missing':>8}")
    for cls, counts in report["total"].items():
        row(cls, counts)
    for axis, rows in report["by"].items():
        print(f"\n{axis:24} {'correct':>8} {'marked':>8} {'silent':>8} {'missing':>8}")
        for label, counts in rows.items():
            row(label, counts)


if __name__ == "__main__":
    sys.exit(main())
