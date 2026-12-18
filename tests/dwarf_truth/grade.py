#!/usr/bin/env python3
"""Grade r2s on the stripped DWARF-truth corpus against what its debug build says (doc/adr-dwarf-truth.md).

    grade.py --r2s R2S --tier fast|full [--json OUT] [--baseline B] [--accept-baseline]

Every fact lands in one of the four classes the source-gold gate uses (``scripts/differential_truth.py``):
``correct``, ``marked`` (wrong, and the function's record or the type's typedef tells a reader not to trust it),
``silently_wrong`` (wrong and asserted), ``missing`` (the source has it, r2s states nothing). A function the truth
cannot grade is named under its reason and graded as nothing. Exit 0 on a held ratchet, 1 on a regression, 2 on
anything that leaves the gate unable to grade.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import time
import traceback
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build as corpus  # noqa: E402
import source  # noqa: E402
import truth as truths  # noqa: E402
from truth import c_types, scalar  # noqa: E402

sys.path.insert(0, str(corpus.REPO / "scripts"))
sys.path.insert(0, str(corpus.REPO / "tests" / "equiv"))
import differential_truth  # noqa: E402
import r2s_batch  # noqa: E402

CLASSES = (
    "signature.return", "signature.param_count", "signature.param_type",
    "locals.count", "locals.slot_type", "struct.member", "globals.referenced",
    "control.loops", "control.switches", "control.cases",
)
VERDICTS = ("correct", "marked", "silently_wrong", "missing")
# Each r2s process answers at most this many functions, so one large build runs on several cores.
CHUNK = 64
# One function's bound: far above any function's time on the corpus, so a deadline is a hang, not a slow runner.
FUNCTION_TIMEOUT = 600.0
_SLOT_NAME = re.compile(r"stack_([mp])(\d+)(?:_\d+)?")
_SLOT_LOCATION = re.compile(r"stack:([+-])0x([0-9a-f]+)")
_ADDR_LOCATION = re.compile(r"addr:0x([0-9a-f]+)")
_HEX = re.compile(r"\b0x([0-9a-fA-F]+)")
_STRUCT = re.compile(r"^struct (\w+) \{\n(.*?)\n\};", re.MULTILINE | re.DOTALL)
_MEMBER = re.compile(r"^\s*(.+?)\s*\b([A-Za-z_]\w*)\s*(?:\[(\d+)\])?;$")


@dataclass
class Fact:
    cls: str
    verdict: str
    label: str
    bucket: str = ""


class Tally:
    def __init__(self) -> None:
        self.counts = {cls: dict.fromkeys(VERDICTS, 0) for cls in CLASSES}
        self.silent: list[str] = []
        self.buckets: Counter = Counter()

    def add(self, fact: Fact) -> None:
        self.counts[fact.cls][fact.verdict] += 1
        if fact.verdict in ("marked", "silently_wrong") and fact.bucket:
            self.buckets[f"{fact.cls}:{fact.verdict}:{fact.bucket}"] += 1
        if fact.verdict == "silently_wrong":
            self.silent.append(f"{fact.cls}: {fact.label}")


# ------------------------------------------------------------------ what r2s says


def sizeof(ty: c_types.CType, structs: dict[str, list]) -> int | None:
    if ty.kind in (c_types.INT, c_types.FLOAT):
        return ty.width
    if ty.kind == c_types.BOOL:
        return 1
    if ty.kind == c_types.PTR:
        return 8
    if ty.kind == c_types.NAMED:
        word = re.fullmatch(r"r2sleigh_(?:word|result|unread|unproven)_[uf](\d+)", ty.name)
        if word:
            return int(word.group(1)) // 8
        if ty.name.startswith("struct ") and ty.name[7:] in structs:
            layout = structs[ty.name[7:]]
            return max((o + s for o, s, _ in layout), default=0)
    return None


def layouts(code: str) -> dict[str, list[tuple[int, int, c_types.CType]]]:
    """``tag -> [(offset, size, type)]`` of each struct the C defines, laid out in declaration order with natural
    alignment, as a C compiler lays out the members r2s prints; ``_pad`` members hold bytes and state no field."""
    out: dict[str, list[tuple[int, int, c_types.CType]]] = {}
    for found in _STRUCT.finditer(code):
        at, layout, readable = 0, [], True
        for line in found.group(2).splitlines():
            member = _MEMBER.match(line)
            if not member:
                readable = False
                break
            try:
                ty = c_types.parse_type(member.group(1))
            except c_types.ParseError:
                readable = False
                break
            size = sizeof(ty, out)
            if size is None:
                readable = False
                break
            count = int(member.group(3)) if member.group(3) else 1
            align = size if member.group(3) is None and size in (1, 2, 4, 8) else 1
            at = (at + align - 1) // align * align
            if not member.group(2).startswith("_pad"):
                layout.append((at, size * count, ty))
            at += size * count
        if readable:
            out[found.group(1)] = layout
    return out


@dataclass
class Said:
    proto: c_types.Prototype
    marked: bool
    locals: list[tuple[str, str, str]]
    globals: set[int]
    code: str
    body: str
    shape: source.Shape | None
    structs: dict[str, list]


def read_answer(answer: r2s_batch.Answer) -> Said | str:
    record = answer.record
    try:
        proto = c_types.parse_prototype(record["signature"])
    except c_types.ParseError as error:
        return f"signature {record['signature']!r} is no prototype ({error})"
    code = record["code"]
    start = code.find(f"{record['definition']}(")
    body = code[start:] if start >= 0 else ""
    variables = record.get("variables", [])
    referenced = {int(m.group(1), 16) for m in _HEX.finditer(body)}
    for var in variables:
        found = _ADDR_LOCATION.fullmatch(var.get("location", ""))
        if found:
            referenced.add(int(found.group(1), 16))
    return Said(
        proto=proto, marked=bool(record["residuals"]),
        locals=[(v["name"], v["type"], v["location"]) for v in variables if v.get("kind") == "local"],
        globals=referenced, code=code, body=body, shape=source.shape_of(code, record["definition"]),
        structs=layouts(code),
    )


def slot_of(name: str, location: str) -> int | None:
    """The entry-relative frame offset of a local: from its stated location, else from the name
    ``r2ssa::frame_object_name`` gives a frame object, which pddj states as ``carrier`` once promoted."""
    found = _SLOT_LOCATION.fullmatch(location)
    if found:
        return int(found.group(2), 16) * (-1 if found.group(1) == "-" else 1)
    found = _SLOT_NAME.fullmatch(name)
    if found:
        return int(found.group(2)) * (-1 if found.group(1) == "m" else 1)
    return None


# ------------------------------------------------------------------ the facts


def judge_type(cls: str, label: str, expected: c_types.CType, actual: c_types.CType | None, marked: bool) -> Fact:
    if actual is None:
        return Fact(cls, "missing", label)
    how, bucket, claimed = differential_truth.verdict(expected, actual, marked)
    verdict = {"correct": "correct", "marked": "marked", "silent": "silently_wrong"}[how]
    return Fact(cls, verdict, f"{label}: expected {c_types.spell(expected)!r}, said {c_types.spell(claimed)!r}",
                bucket or "")


def judge_count(cls: str, label: str, expected: int, actual: int | None, marked: bool) -> Fact:
    if actual is None:
        return Fact(cls, "missing", label)
    if actual == expected:
        return Fact(cls, "correct", label)
    bucket = "more" if actual > expected else "fewer"
    return Fact(cls, "marked" if marked else "silently_wrong", f"{label}: expected {expected}, said {actual}", bucket)


def member_facts(dwarf, fn: str, where: str, pointer_offset, actual: c_types.CType | None, said: Said | None):
    members = truths.struct_members(dwarf, pointer_offset)
    if members is None:
        return
    layout = None
    if said is not None and actual is not None and actual.kind == c_types.PTR and actual.target is not None:
        pointee = actual.target
        if pointee.kind == c_types.NAMED and pointee.name.startswith("struct "):
            layout = said.structs.get(pointee.name[7:])
    for offset, size, ty, name in members:
        label = f"{fn} {where}->{name or offset}"
        if layout is None:
            yield Fact("struct.member", "missing", label)
            continue
        exact = [m for m in layout if m[0] == offset and m[1] == size]
        overlap = [m for m in layout if m[0] < offset + size and offset < m[0] + m[1]]
        if exact and scalar(ty):
            yield judge_type("struct.member", label, ty, exact[0][2], said.marked)
        elif exact:
            yield Fact("struct.member", "correct", label)
        elif overlap and not scalar(ty) and all(offset <= m[0] and m[0] + m[1] <= offset + size for m in overlap):
            # Part of an array or a union stated, inside it: what it says of the whole is not graded.
            yield Fact("struct.member", "missing", label)
        elif overlap:
            yield Fact("struct.member", "marked" if said.marked else "silently_wrong",
                       f"{label}: expected {size} bytes at {offset}, said {overlap[0][1]} at {overlap[0][0]}",
                       "misplaced")
        else:
            yield Fact("struct.member", "missing", label)


def facts(fn: truths.Function, said: Said | None, dwarf, objects: list[truths.Global], starts: list[int],
          source_shaped: bool, sections: dict[str, range]):
    """Every fact of one function; with ``said`` None (r2s found no function there, or refused) each is missing.
    ``source_shaped``: the build keeps the source's control and locals (-O0), so their counts are graded."""
    marked = said.marked if said else False
    name = fn.name
    if fn.ret is not None and (fn.ret.kind == c_types.VOID or c_types.integer_class(fn.ret)):
        yield judge_type("signature.return", f"{name} return", fn.ret, said.proto.ret if said else None, marked)
    yield judge_count("signature.param_count", f"{name} parameters", len(fn.params),
                      len(said.proto.params) if said else None, marked)
    positional = all(p is not None and c_types.integer_class(p) for p in fn.params)
    for index, (expected, offset) in enumerate(zip(fn.params, fn.param_offsets)):
        actual = said.proto.params[index] if said and index < len(said.proto.params) else None
        if positional:
            yield judge_type("signature.param_type", f"{name} parameter {index}", expected, actual, marked)
            yield from member_facts(dwarf, name, f"parameter {index}", offset, actual, said)
    source_shaped = source_shaped and not fn.inlined
    if source_shaped:
        yield judge_count("locals.count", f"{name} locals", len(fn.locals), len(said.locals) if said else None, marked)
    by_slot: dict[int, list[str]] = {}
    for local_name, spelled, location in (said.locals if said else []):
        slot = slot_of(local_name, location)
        if slot is not None:
            by_slot.setdefault(slot, []).append(spelled)
    for local in fn.locals:
        if local.slot is None or not scalar(local.ctype):
            continue
        label = f"{name} local {local.name} at {local.slot}"
        spelled = sorted(set(by_slot.get(local.slot, [])))
        if not spelled:
            yield Fact("locals.slot_type", "missing", label)
            continue
        verdicts = []
        for text in spelled:
            try:
                verdicts.append(judge_type("locals.slot_type", label, local.ctype, c_types.parse_type(text), marked))
            except c_types.ParseError:
                verdicts.append(Fact("locals.slot_type", "missing", label))
        worst = max(verdicts, key=lambda f: ("correct", "missing", "marked", "silently_wrong").index(f.verdict))
        yield worst
        if local.type_offset is not None:
            actual = None
            try:
                actual = c_types.parse_type(spelled[0])
            except c_types.ParseError:
                pass
            yield from member_facts(dwarf, name, f"local {local.name}", local.type_offset, actual, said)
    expected = {g.address for g in fn.globals}
    named = {}
    if said:
        for address in said.globals:
            g = truths.containing(objects, starts, address)
            if g is not None:
                named[g.address] = g
    for g in fn.globals:
        label = f"{name} references {g.name}"
        yield Fact("globals.referenced", "correct" if g.address in named else "missing", label)
    for address in sorted(set(named) - expected):
        # Where the function forms an address in the object's section, the reference may be an anchor plus an
        # offset the truth does not follow (doc/adr-dwarf-truth.md, "Globals"): it is not graded.
        if any(address in extent for section, extent in sections.items() if section in fn.addressed):
            continue
        yield Fact("globals.referenced", "marked" if marked else "silently_wrong",
                   f"{name} references {named[address].name}, which its code does not", "spurious")
    if source_shaped and fn.shape is not None:
        shape = said.shape if said else None
        for key in source.SHAPE:
            yield judge_count(f"control.{key}", f"{name} {key}", getattr(fn.shape, key),
                              getattr(shape, key) if shape else None, marked)


# ------------------------------------------------------------------ one build


def listing(binary: Path, r2s: str) -> set[int]:
    return set(differential_truth.listing(binary, r2s))


def shapes_of(debug: Path) -> dict[str, dict[str, source.Shape]]:
    pre = debug.parent / "pre"
    units = json.loads((pre / "units.json").read_text())
    return truths.preprocessed_shapes({unit: pre / name for unit, name in units.items()})


def grade_build(b: corpus.Build, r2s: str, pool: concurrent.futures.Executor) -> dict:
    target = corpus.TARGETS[b.target]
    started = time.monotonic()
    truth = truths.read(b.debug, target, shapes_of(b.debug))
    # A program that names the units it is graded on (sbase's tools, not the libutil each links) grades only those.
    graded_units = next(p for p in corpus.manifest()["programs"] if p["name"] == b.program).get("grade")
    if graded_units:
        kept = {entry: fn for entry, fn in truth.functions.items()
                if any(fn.unit.endswith("/" + unit) for unit in graded_units)}
        truth.ungradable["outside the units the program is graded on"] = sorted(
            fn.name for entry, fn in truth.functions.items() if entry not in kept)
        truth.functions = kept
    listed = listing(b.stripped, r2s)
    wanted = [entry for entry in sorted(truth.functions) if entry in listed]
    chunks = [wanted[i:i + CHUNK] for i in range(0, len(wanted), CHUNK)]
    answers: dict[int, r2s_batch.Answer] = {}
    for report in pool.map(lambda chunk: r2s_batch.run_batch(r2s, b.stripped, chunk,
                                                            function_timeout=FUNCTION_TIMEOUT), chunks):
        answers.update(report.by_address())
    tally = Tally()
    starts = [g.address for g in truth.globals]
    unreadable, outcomes, unanswered = {}, Counter(), {}
    for entry, fn in sorted(truth.functions.items()):
        answer = answers.get(entry)
        said = None
        if entry not in listed:
            outcomes["unlisted"] += 1
        elif answer is None or answer.refusal is not None:
            outcomes["refused"] += 1
        elif not answer.ok:
            outcomes[f"no answer: {answer.kind}"] += 1
            unanswered[fn.name] = answer.cause[:200]
        else:
            read = read_answer(answer)
            if isinstance(read, str):
                unreadable[f"{entry:#x}"] = read
            else:
                said = read
                outcomes["rendered"] += 1
        for fact in facts(fn, said, truth.dwarf, truth.globals, starts, b.opt == "O0", truth.sections):
            tally.add(fact)
    if unreadable:
        raise differential_truth.Unreadable(b.stripped, "pddj", unreadable)
    return {
        "functions": len(truth.functions),
        "outcomes": dict(sorted(outcomes.items())),
        "ungradable": {reason: len(names) for reason, names in truth.ungradable.items()},
        "facts": tally.counts,
        "buckets": dict(sorted(tally.buckets.items())),
        "no_answer": dict(sorted(unanswered.items())),
        "slowest": sorted(((round(a.seconds, 1), f"{a.address:#x}") for a in answers.values()), reverse=True)[:3],
        "silent": sorted(tally.silent),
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


def compare(baseline: dict, cells: dict[str, dict]) -> tuple[list[str], list[str]]:
    """``(regressions, gains)``: per build and fact class, correct may only rise and silently_wrong only fall."""
    regressions, gains = [], []
    for key, recorded in sorted(baseline.get("cells", {}).items()):
        cell = cells.get(key)
        if cell is None:
            continue
        for cls, before in recorded.items():
            now = cell["facts"].get(cls, dict.fromkeys(VERDICTS, 0))
            if now["correct"] < before["correct"]:
                regressions.append(f"{key} {cls}: correct {before['correct']} -> {now['correct']}")
            elif now["correct"] > before["correct"]:
                gains.append(f"{key} {cls}: correct {before['correct']} -> {now['correct']}")
            if now["silently_wrong"] > before["silently_wrong"]:
                regressions.append(f"{key} {cls}: silently_wrong {before['silently_wrong']} -> {now['silently_wrong']}")
            elif now["silently_wrong"] < before["silently_wrong"]:
                gains.append(f"{key} {cls}: silently_wrong {before['silently_wrong']} -> {now['silently_wrong']}")
    return regressions, gains


def truth_moved(baseline: dict, cells: dict[str, dict]) -> list[str]:
    """Cells whose fact count differs from the baseline's: the truth or the harness changed, not the engine."""
    moved = []
    for key, recorded in sorted(baseline.get("cells", {}).items()):
        cell = cells.get(key)
        if cell is None:
            continue
        for cls, before in recorded.items():
            now = cell["facts"].get(cls, {})
            if sum(before.values()) != sum(now.values()):
                moved.append(f"{key} {cls}: {sum(before.values())} facts -> {sum(now.values())}")
    return moved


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
    parser.add_argument("--truth-changed", metavar="WHY",
                        help="with --accept-baseline: the harness or corpus changed what is graded, and why")
    args = parser.parse_args()
    data = corpus.manifest()
    levels = args.opt or data["levels"]
    builds, tools = corpus.build_all(args.tier, args.target or data["targets"], levels, args.program, args.jobs)
    failed = [b for b in builds if b.error]
    for b in failed:
        print(f"BUILD FAILED {b.key}: {b.error[:400]}", file=sys.stderr)
    if failed:
        return 2
    started = time.monotonic()
    cells: dict[str, dict] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs // 4)) as outer:
            done = {outer.submit(grade_build, b, args.r2s, pool): b for b in builds}
            for future in concurrent.futures.as_completed(done):
                b = done[future]
                cells[b.key] = future.result()
                print(f"graded {b.key}: {cells[b.key]['functions']} functions, {cells[b.key]['seconds']}s",
                      file=sys.stderr)
    cells = dict(sorted(cells.items()))
    report = {
        "schema": 1,
        "tier": args.tier,
        "toolchain": tools,
        "sources": {name: src["sha256"] for name, src in sorted(data["sources"].items())},
        "seconds": round(time.monotonic() - started, 1),
        "total": total(cells),
        "by": rollups(cells),
        "cells": cells,
    }
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=1) + "\n")
    summary(report)
    if not args.baseline:
        return 0
    baseline = json.loads(args.baseline.read_text()) if args.baseline.exists() else {}
    blessed = baseline.get("toolchain", {})
    if baseline and any(blessed.get(name) != version for name, version in tools.items()):
        print(f"refusing to grade: the baseline was built by {baseline.get('toolchain')}, this run by {tools}",
              file=sys.stderr)
        return 2
    regressions, gains = compare(baseline, cells)
    moved = truth_moved(baseline, cells)
    for line in gains:
        print(f"better: {line}", file=sys.stderr)
    for line in regressions:
        print(f"REGRESSION: {line}", file=sys.stderr)
    for line in moved:
        print(f"TRUTH MOVED: {line}", file=sys.stderr)
    if args.accept_baseline:
        # A regression is accepted only in a cell class whose graded facts changed, and only with the reason:
        # where the truth stood still, fewer correct or more silent facts are the engine's, and never recorded.
        shifted = {line.split(":")[0] for line in moved}
        unexplained = [line for line in regressions if line.split(":")[0] not in shifted]
        if unexplained or (regressions and not args.truth_changed):
            print("refusing to record a baseline that loosens the ratchet", file=sys.stderr)
            return 1
        if moved and not args.truth_changed:
            print("the graded facts changed: re-record with --truth-changed WHY", file=sys.stderr)
            return 1
        record = {
            "schema": 1,
            "toolchain": dict(sorted({**blessed, **tools}.items())),
            "sources": report["sources"],
            "history": baseline.get("history", []) + ([args.truth_changed] if args.truth_changed else []),
            "cells": dict(sorted({**baseline.get("cells", {}),
                                  **{key: cell["facts"] for key, cell in cells.items()}}.items())),
        }
        # A fast run records its cells into the one baseline; the totals are always the whole baseline's.
        record["total"] = total({key: {"facts": facts} for key, facts in record["cells"].items()})
        args.baseline.write_text(json.dumps(record, indent=1) + "\n")
        print(f"baseline accepted: {args.baseline}", file=sys.stderr)
        return 0
    missing = sorted(set(baseline.get("cells", {})) - set(cells)) if args.tier == "full" and not (
        args.target or args.opt or args.program) else []
    for key in missing:
        print(f"NOT GRADED: {key} is in the baseline", file=sys.stderr)
    if moved:
        return 2
    if gains and not regressions:
        print("re-record the baseline with --accept-baseline", file=sys.stderr)
    return 1 if regressions or missing else 0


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
