#!/usr/bin/env python3
"""Score recovery and soundness against a debug build of the same binary.

The same source compiled twice gives exact ground truth for free: the build
that kept its debug info says what every function really is, and the stripped
build is what the engine has to work from. Every fact the engine recovers from
the stripped build lands in one of four buckets.

    correct          recovered and it matches the debug build
    missing          the debug build has it and the engine does not
    marked-wrong     recovered wrongly, but the function carries a residual
                     marker, so a reader was told not to trust it
    silently-wrong   recovered wrongly and asserted as if proven

Recovery is how much of the truth comes back. Soundness is the share of
asserted facts that are not silently wrong, and it is the number that matters:
a decompiler that guesses confidently is worse than one that says it does not
know. Silently-wrong is a defect at the highest severity, never a quality nit.

The truth is what the debug build's DWARF declares, read by the oracle side's
own reader (`tests/equiv/dwarf.py`, `readelf`): each function's entry, its
result and its parameters. r2s never states the truth, because r2s on the
debug build recovers at most six register parameters and prints its own guess
for what it cannot read.

A function is graded only if it passes one predicate, `declared`: gcc produced
the DWARF, which states the signature (`DW_AT_prototyped`), the DIE states it
for itself (it is no instance of an origin, which is how a clone is described),
and its result and
every parameter are void, an integer or a pointer, the one register class the
gate states (it owns no table for any aggregate, vector, float or wide type).
The entry must also be the start of a FUNC symbol, one DIE per address, and
listed by the engine. Every other function is named in `ungradable` under its
reason and graded as nothing: a refusal costs a missing row, a wrong truth a
false soundness number. A debug build with no gradable function exits 2.

The marker granularity is the function, because that is the granularity the
renderer annotates at. A function whose `pddj` lists a residual has its
unmatched facts counted as marked rather than silent.

Every function is read from its `pddj` answer alone, by the reader the
equivalence gate and DecBench share (`tests/equiv/r2s_batch.py`). An answer the
reader cannot read is a failure of the gate (exit 2), never a marker: a gate
that scores a function it could not read grades a guess.

A baseline records the silent errors, each with its cause, and the correct
facts. The gate fails on a silent error it does not record and on a recorded
correct fact that is no longer correct: either moves only by a re-record.
With `--base-r2s`, the base's shell is graded on the same builds and a silent
error it did not make fails the gate whatever the baseline holds (ruling
2026-12-23): no re-record admits one.

A judged list (`--judged`, D802) holds the silent errors that are the grader's
fault: the machine code cannot state what the source declared, and each entry
says so from the disassembly, citing its instructions. A judged error is
counted apart from the silent errors, which are r2s's; soundness still counts
both. A judged entry the run no longer sees fails the gate until it is removed.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import subprocess
import sys
import traceback
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests" / "equiv"))
import c_types  # noqa: E402
import r2s_batch  # noqa: E402
from dwarf import Dwarf, Unplaced, function_symbols, loaded_code  # noqa: E402
from target import X86_64  # noqa: E402

import source_verdict  # noqa: E402
from source_verdict import Unreadable, listing, unproven, verdict  # noqa: E402


def read_dwarf(binary: Path, binutils_prefix: str) -> tuple[Dwarf, list, list[Unplaced]]:
    """The binary's DWARF, its functions at their entries, and the ones that have none.

    An entry is placed only where the binary's own symbol table starts a function, and has code only where a loaded
    segment maps file bytes past the headers.
    """
    target = dataclasses.replace(X86_64, binutils_prefix=binutils_prefix)
    try:
        code = loaded_code(binary)
    except (OSError, RuntimeError) as error:
        raise Unreadable(binary, "program headers", {"": f"{error}; they show which entries have code"}) from error
    try:
        dwarf = Dwarf.read(binary, target)
        placed, unplaced = dwarf.placed(function_symbols(binary, target), code)
    except (OSError, RuntimeError) as error:
        raise Unreadable(binary, "readelf", {"": f"{error}; it lists the functions the source defines"}) from error
    return dwarf, placed, unplaced


def build_id(binary: Path, binutils_prefix: str) -> str | None:
    """The GNU build ID the linker wrote, which `strip` keeps; None where the binary has none."""
    target = dataclasses.replace(X86_64, binutils_prefix=binutils_prefix)
    try:
        proc = subprocess.run([target.tool("readelf"), "--wide", "--notes", str(binary)],
                              capture_output=True, text=True, check=False)
    except OSError as error:
        raise Unreadable(binary, "readelf", {"": f"{error}; it states the build ID"}) from error
    found = re.search(r"Build ID: ([0-9a-f]+)", proc.stdout)
    return found.group(1) if found else None


def ask(binary: Path, address: int, r2s_bin: str) -> r2s_batch.Answer:
    """One function's `pddj`, read by the reader the equivalence gate and DecBench share.

    The `r2s: <message>` lines on stderr are an answer's declines; any other stderr line is not part of it.
    """
    try:
        proc = source_verdict.r2s(binary, f"s {address:#x}; pddj", r2s_bin)
    except subprocess.TimeoutExpired:
        return r2s_batch.Answer(address, "crash", cause="harness: r2s ran past its deadline")
    except OSError as error:
        return r2s_batch.Answer(address, "crash", cause=f"harness: cannot run {r2s_bin}: {error}")
    declines = "".join(
        line + "\n" for line in proc.stderr.splitlines() if line.startswith(r2s_batch.ERROR_PREFIX)
    )
    return r2s_batch.parse_pddj(address, declines + proc.stdout)


@dataclass
class Seen:
    """What `pddj` says of one function."""

    proto: c_types.Prototype
    # The record lists a residual: a reader was told not to trust the function.
    marked: bool
    # The layout of each struct its C defines (`source_verdict.layouts`): a recovered tag is graded by it.
    structs: dict[str, list] = field(default_factory=dict)
    # The listed causes it states (`source_verdict.falls_of`): what a correct fact may fall to marked under (Q11).
    falls: source_verdict.Falls = field(default_factory=source_verdict.Falls)


def signatures(binary: Path, addresses: list[int], r2s_bin: str) -> dict[int, Seen]:
    """What each function renders as, and whether its record lists a residual.

    One process per function rather than one per binary, because a refusal is
    per function and a batch that stops at the first one would score the rest
    as missing. A function `pddj` says it refuses has no signature and is
    absent, so its facts are missing; an answer that cannot be read is not a
    refusal and raises `Unreadable` for every such function at once.
    """
    out: dict[int, Seen] = {}
    unreadable: dict[str, str] = {}
    for addr in addresses:
        answer = ask(binary, addr, r2s_bin)
        if answer.refusal is not None:
            continue
        if not answer.ok:
            unreadable[f"{addr:#x}"] = answer.cause
            continue
        record = answer.record
        try:
            proto = c_types.parse_prototype(record["signature"])
        except c_types.ParseError as error:
            unreadable[f"{addr:#x}"] = f"signature {record['signature']!r} is no prototype ({error})"
            continue
        if proto.name != record["definition"]:
            unreadable[f"{addr:#x}"] = f"signature names {proto.name!r}, the definition is {record['definition']!r}"
            continue
        out[addr] = Seen(proto, bool(record["residuals"]), source_verdict.layouts(record["code"]),
                         source_verdict.falls_of(record))
    if unreadable:
        raise Unreadable(binary, "pddj", unreadable)
    return out


NOT_GCC = "a producer other than GNU C: the truth model is validated on gcc's DWARF only"
INSTANCE = "an instance of an origin: its parameters are the origin's, not necessarily those at its address"
NOT_PROTOTYPED = "no DW_AT_prototyped: it states no signature (-g1, C++), or a K&R one with no prototype in scope"
NOT_STATED = "a result or parameter whose ABI class the gate does not state"
SHARED = "it shares its entry address with another function"
# A rate over fewer than one in three of a build's functions with code does not describe the build (ROADMAP D70).
GRADED_FLOOR = 3
UNLISTED = "the engine does not list it in the debug build"


class Ungradable(Exception):
    """A function the gate cannot grade, with the reason it is named under in the report."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class Declared:
    """What the source declares of one function."""

    name: str
    ret: c_types.CType
    params: list[c_types.CType]
    # The DWARF and each fact's type DIE, result first: a pointer to a recovered tag is graded by the pointee's layout.
    dwarf: object = None
    offsets: list[int | None] = field(default_factory=list)


# `GNU C17 13.3.0 ...`, not `GNU C++17` (no prototyped flag), `GNU AS` or clang (whose formals can outlive the argument).
GNU_C = re.compile(r"GNU C\d")


def declared(dwarf: Dwarf, sub) -> Declared:
    """A function's result and parameters as its DWARF states them, or `Ungradable` with the first reason.

    The positions of the integer registers are fixed only while the result and every parameter are void, an
    integer or a pointer. The gate states the class of nothing else on any architecture: a struct result over 16
    bytes takes the first integer register on x86-64 and x8 on AArch64, and a vector, a float, a long double or
    a complex number is in a register file DWARF does not name.
    """
    if not GNU_C.match(sub.producer):
        raise Ungradable(NOT_GCC)
    if sub.instance:
        raise Ungradable(INSTANCE)
    if not sub.prototyped:
        raise Ungradable(NOT_PROTOTYPED)
    offsets = [sub.return_type] + [param.type_offset for param in sub.parameters]
    try:
        ret, *params = [c_types.decay(c_types.from_dwarf(dwarf, offset)) for offset in offsets]
    except c_types.NotExpressible as error:
        raise Ungradable(NOT_STATED) from error
    if not (ret.kind == c_types.VOID or c_types.integer_class(ret)) or not all(map(c_types.integer_class, params)):
        raise Ungradable(NOT_STATED)
    return Declared(sub.name, ret, params, dwarf, offsets)


PRESENCE = ("void_to_void", "void_to_value", "value_to_void", "value_to_value")
@dataclass
class Tally:
    """What `score` records beyond the four counts."""

    # The silent errors, each with its function's entry, spelled as the baseline records them.
    silent: list[tuple[int, str]] = field(default_factory=list)
    # The correct facts, spelled as the baseline records them: the ratchet `correct` cannot fall under (D786).
    correct: list[str] = field(default_factory=list)
    # The wrong facts, spelled as `correct` is: ``(fact, how, the listed causes a marked one is marked under)`` (Q11).
    wrong_facts: list[tuple[str, str, tuple[str, ...]]] = field(default_factory=list)
    # Marked and silent errors by role and bucket.
    wrong: dict[str, dict[str, dict[str, int]]] = field(default_factory=dict)
    # Return presence, void or value, truth to recovered.
    presence: dict[str, dict[str, int]] = field(
        default_factory=lambda: {cell: {"total": 0, "silent": 0} for cell in PRESENCE}
    )


def score(truth: dict[int, Declared],
          recovered: dict[int, Seen],
          tally: Tally | None = None) -> dict[str, int]:
    """Count every fact as correct, missing, marked wrong or silently wrong.

    A claim resting on a premise (a closed-world `void`) is scored like any other: `pddj` states premises
    per function and no fact's basis, so none is attributed.
    """
    counts = {"correct": 0, "missing": 0, "marked_wrong": 0, "silently_wrong": 0}
    tally = tally if tally is not None else Tally()

    def judge(addr: int, label: str, role: str, expected: c_types.CType, actual: c_types.CType | None, seen: Seen | None,
              pointee: source_verdict.Pointee | None) -> None:
        """One fact. `actual` is None where the engine says nothing, which includes a function it did not render."""
        if actual is None:
            counts["missing"] += 1
            return
        how, kind, actual = verdict(expected, actual, seen.marked, pointee)
        if how == "correct":
            counts["correct"] += 1
            tally.correct.append(f"{label}: {c_types.spell(expected)!r}")
            return
        marked = how == "marked"
        counts["marked_wrong" if marked else "silently_wrong"] += 1
        causes = seen.falls.every_path if marked and role == "return" else ()
        tally.wrong_facts.append((f"{label}: {c_types.spell(expected)!r}", how, causes))
        by_kind = tally.wrong.setdefault(how, {}).setdefault(role, {})
        by_kind[kind] = by_kind.get(kind, 0) + 1
        if not marked:
            # A silent error has to be nameable, or a gate that catches one
            # tells nobody which fact to go and look at.
            tally.silent.append((addr, f"{label}: expected {c_types.spell(expected)!r}, said {c_types.spell(actual)!r}"))

    for addr, source in truth.items():
        seen = recovered.get(addr)
        facts = [("return", "return", source.ret, seen.proto.ret if seen else None)] + [
            (f"parameter {index}", "parameter", expected,
             seen.proto.params[index] if seen and index < len(seen.proto.params) else None)
            for index, expected in enumerate(source.params)
        ]
        for position, (label, role, expected, actual) in enumerate(facts):
            offset = source.offsets[position] if position < len(source.offsets) else None
            pointee = (source_verdict.Pointee(source.dwarf, offset, seen.structs)
                       if seen is not None and source.dwarf is not None else None)
            judge(addr, f"{source.name} {label}", role, expected, actual, seen, pointee)
        if seen is not None:
            presence(tally, source.ret, seen.proto.ret, seen)
    return counts


def presence(tally: Tally, expected: c_types.CType, actual: c_types.CType, seen: Seen) -> None:
    """Does the function return a value at all: the question a proven `void` answers."""
    gone = (expected.kind == c_types.VOID, actual.kind == c_types.VOID)
    cell = tally.presence[f"{'void' if gone[0] else 'value'}_to_{'void' if gone[1] else 'value'}"]
    cell["total"] += 1
    if gone[0] != gone[1]:
        cell["silent"] += not (seen.marked or unproven(actual))


PLACEHOLDERS = {"todo", "tbd", "fixme", "xxx", "wip"}
MIN_CAUSE_WORDS = 3


def cause_is_stated(cause: object) -> bool:
    """A recorded cause is words about the fact: not a blank, a promise to write one, or a one-word shrug."""
    words = re.findall(r"\w+", cause) if isinstance(cause, str) else []
    return len(words) >= MIN_CAUSE_WORDS and words[0].lower() not in PLACEHOLDERS


ADDRESS = re.compile(r"\b0x[0-9a-f]+\b")


def read_judged(path: Path) -> dict[tuple[int, str], str]:
    """Each judged fact, keyed on its function's entry and spelling, and its disassembly reason (D802)."""
    try:
        entries = list(json.loads(path.read_text())["facts"])
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as error:
        raise Unjudgeable(f"{path}: {error!r}") from error
    judged: dict[tuple[int, str], str] = {}
    for entry in entries:  # a dict or string in place of the list yields entries that are no dict, refused below
        fact, reason, at = (entry.get("fact"), entry.get("reason"), entry.get("entry")) if isinstance(entry, dict) else (None,) * 3
        if not isinstance(fact, str) or not fact:
            raise Unjudgeable(f"{path}: an entry names no fact")
        # A name is no identity: two functions may share one, so a verdict names the entry it read (D802).
        if not isinstance(at, str) or not ADDRESS.fullmatch(at):
            raise Unjudgeable(f"{path}: {fact} names no function entry")
        if (int(at, 16), fact) in judged:
            raise Unjudgeable(f"{path}: {fact} at {at} is judged twice")
        # A verdict from the disassembly cites the instructions it read, not only words about them.
        if not cause_is_stated(reason) or not ADDRESS.search(reason):
            raise Unjudgeable(f"{path}: {fact} has no disassembly reason citing an instruction address")
        judged[int(at, 16), fact] = reason
    return judged


class Unjudgeable(Exception):
    """A judged list the gate cannot read: a refusal, never an empty list."""


def ordered(tally: dict[str, dict[str, int]]) -> dict[str, dict[str, int]]:
    """A tally with its keys sorted, so a report diffs the same on every run."""
    return {role: dict(sorted(kinds.items())) for role, kinds in sorted(tally.items())}


def refuse(message: str) -> int:
    print(f"refusing to score: {message}", file=sys.stderr)
    return 2


def partition(dwarf: Dwarf, placed: list, unplaced: list[Unplaced], called: dict[int, str]) -> tuple[dict[int, Declared], dict[str, list[str]]]:
    """The functions the gate grades, by entry, and every other function's name under the one reason it is not.

    A function DWARF cannot place, a DWARF the predicate refuses, two functions at one entry and a function the
    engine does not list on the debug build are all refused here, so none is graded by omission.
    """
    shared = Counter(sub.low_pc for sub in placed)
    truth: dict[int, Declared] = {}
    refused: dict[str, list[str]] = {}
    for gone in unplaced:
        refused.setdefault(gone.why, []).append(gone.name)
    for sub in placed:
        try:
            graded = declared(dwarf, sub)
        except Ungradable as error:
            refused.setdefault(error.reason, []).append(sub.name)
            continue
        if shared[sub.low_pc] > 1:
            refused.setdefault(SHARED, []).append(sub.name)
        elif sub.low_pc not in called:
            refused.setdefault(UNLISTED, []).append(sub.name)
        else:
            truth[sub.low_pc] = graded
    return truth, {reason: sorted(names) for reason, names in sorted(refused.items())}


def main() -> int:
    """Exit 0 or 1 on a verdict, 2 on anything else: CI accepts 0 and 1, and a Python traceback exits 1."""
    try:
        return grade()
    except Exception:
        traceback.print_exc()
        return 2


def grade() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--debug-build", type=Path, required=True,
                        help="build that kept its debug info; the ground truth")
    parser.add_argument("--stripped-build", type=Path, required=True,
                        help="same source, stripped; what the engine is given")
    parser.add_argument("--r2s", default="target/release/r2s")
    parser.add_argument("--binutils-prefix", default="",
                        help="prefix of readelf, which reads the DWARF (`g` for GNU binutils on macOS)")
    parser.add_argument("--json", type=Path, help="write the report here")
    parser.add_argument("--baseline", type=Path,
                        help="the silent errors already recorded, each with a cause, and the correct facts")
    parser.add_argument("--accept-baseline", action="store_true",
                        help="record this run's silent errors, after reading them")
    parser.add_argument("--judged", type=Path,
                        help="the silent errors that are the grader's fault, each with its disassembly reason (D802)")
    parser.add_argument("--base-r2s",
                        help="the PR base's shell: fail on a silent error it does not make, whatever the baseline says")
    args = parser.parse_args()
    try:
        judged = read_judged(args.judged) if args.judged else {}
    except Unjudgeable as error:
        return refuse(f"the judged list is unreadable: {error}")

    try:
        called = listing(args.debug_build, args.r2s)
        dwarf, placed, unplaced = read_dwarf(args.debug_build, args.binutils_prefix)
        _, stripped_placed, stripped_unplaced = read_dwarf(args.stripped_build, args.binutils_prefix)
        if stripped_placed or stripped_unplaced:
            return refuse("the stripped build carries DWARF, so the engine would be graded against its own input.")
        ids = build_id(args.debug_build, args.binutils_prefix), build_id(args.stripped_build, args.binutils_prefix)
        if ids[0] is None or ids[0] != ids[1]:
            return refuse(f"the builds are not shown to be one program: build ID {ids[0]} against {ids[1]}.")
        truth, ungradable = partition(dwarf, placed, unplaced, called)
        why = "; ".join(f"{len(names)} {reason}" for reason, names in ungradable.items())
        if not truth:
            return refuse(f"no function of the debug build is gradable ({why or 'its DWARF declares no function'}).")
        # Every function with code counts, placed, shared or not: only an entry outside the loaded code is left out.
        defined = len(placed) + sum(gone.code for gone in unplaced)
        if len(truth) * GRADED_FLOOR < defined:
            return refuse(f"{len(truth)} of {defined} functions are gradable, under one in {GRADED_FLOOR} ({why}).")
        stripped = listing(args.stripped_build, args.r2s)
        recovered = signatures(args.stripped_build, [addr for addr in sorted(truth) if addr in stripped], args.r2s)
        if not recovered:
            return refuse("the engine recovered no function from the stripped build, so every fact would be missing.")
    except Unreadable as unreadable:
        causes = list(unreadable.causes.items())
        for where, cause in causes[:10]:
            print(f"UNREADABLE {unreadable.command}: {unreadable.binary}{' ' + where if where else ''}: {cause}",
                  file=sys.stderr)
        if len(causes) > 10:
            print(f"... and {len(causes) - 10} more", file=sys.stderr)
        return refuse(str(unreadable))
    base_silent = silent_at_base(args, truth, judged) if args.base_r2s else None
    tally = Tally()
    entries = {sub.low_pc for sub in placed}
    buckets = score(truth, recovered, tally)
    # The grader's faults are counted apart; everything else silent is r2s's and stays a silent error.
    silent = [fact for at, fact in tally.silent if (at, fact) not in judged]
    seen_judged = [fact for at, fact in tally.silent if (at, fact) in judged]
    stale = sorted(f"{fact} at {at:#x}" for at, fact in set(judged) - set(tally.silent))

    asserted = buckets["correct"] + buckets["silently_wrong"]
    facts = sum(buckets.values())  # a graded function states its result, so a gradable build has a fact
    # No stripped binary states `const`, so the rate is also given without the errors that only differ in a qualifier.
    qualifier = sum(kinds.get("qualifier", 0) for kinds in tally.wrong.get("silent", {}).values())
    report = {
        "functions_in_dwarf": len(placed) + len(unplaced),
        "functions_in_truth": len(truth),
        "functions_recovered": len(recovered),
        "ungradable": ungradable,
        "without_dwarf": sorted(name for addr, name in called.items() if addr not in entries),
        "facts": buckets,
        "correct": tally.correct,
        "recovery_rate": round(buckets["correct"] / facts, 4),
        "soundness_rate": round(1 - buckets["silently_wrong"] / asserted, 4) if asserted else 1.0,
        "soundness_without_qualifier": (
            round(1 - (buckets["silently_wrong"] - qualifier) / (asserted - qualifier), 4) if asserted > qualifier else 1.0
        ),
        "silent": silent,
        "judged": seen_judged,
        "silent_buckets": ordered(tally.wrong.get("silent", {})),
        "marked_buckets": ordered(tally.wrong.get("marked", {})),
        "marked_sign": sum(kinds.get("unstated_sign", 0) for kinds in tally.wrong.get("marked", {}).values()),
        "return_presence": tally.presence,
    }
    if base_silent is not None:
        report["base_silent"] = base_silent
    print(json.dumps(report, indent=2))
    if args.judged:
        print(f"correct {len(tally.correct)}, judged {len(seen_judged)} (the grader's), silent {len(silent)} (r2s's)",
              file=sys.stderr)
    for fact in stale:
        print(f"JUDGED BUT NOT SILENT: {fact}: remove it from the judged list", file=sys.stderr)
    # The multiset keeps two functions that share a name apart.
    vs_base = sorted((Counter(silent) - Counter(base_silent)).elements()) if base_silent is not None else []
    for fact in vs_base:
        print(f"NEWLY SILENT VS BASE: {fact}", file=sys.stderr)
    if args.json:
        args.json.write_text(json.dumps(report, indent=2) + "\n")
    return max(ratchet(args, report, tally, silent, stale), 1 if vs_base else 0)


def silent_at_base(args: argparse.Namespace, truth: dict[int, Declared], judged) -> list[str]:
    """The silent errors the base's shell makes on the same stripped build, graded against the same truth.

    A build the base cannot read holds no silent error there, so every one the head states is new."""
    try:
        stripped = listing(args.stripped_build, args.base_r2s)
        recovered = signatures(args.stripped_build, [addr for addr in sorted(truth) if addr in stripped], args.base_r2s)
    except Unreadable as unreadable:
        print(f"the base's shell cannot read the build: {unreadable}", file=sys.stderr)
        return []
    tally = Tally()
    score(truth, recovered, tally)
    return [fact for at, fact in tally.silent if (at, fact) not in judged]


def ratchet(args: argparse.Namespace, report: dict, tally: Tally, silent: list[str], stale: list[str]) -> int:
    """The committed baseline's verdict: a silent error it does not record, a recorded cause gone, a correct fact lost."""
    recorded = (
        json.loads(args.baseline.read_text())
        if args.baseline and args.baseline.exists()
        else {}
    )

    # Re-recording comes first: after the comparison the flag did nothing whenever a baseline existed.
    if args.accept_baseline and args.baseline:
        # A recorded cause outlives the run that found it: the causes of the errors still here carry forward.
        why = {fact: cause for fact, cause in recorded.get("why", {}).items() if cause_is_stated(cause)}
        args.baseline.write_text(
            json.dumps(
                {**{k: v for k, v in report.items() if k != "base_silent"},
                 "why": {fact: why[fact] for fact in silent if fact in why}},
                indent=2,
            )
            + "\n"
        )
        print(f"baseline accepted: {args.baseline}", file=sys.stderr)
        uncaused = [fact for fact in silent if fact not in why]
        for fact in uncaused:
            print(f"NO CAUSE: {fact}", file=sys.stderr)
        return 1 if uncaused or stale else 0

    # A recorded silent error has a recorded cause, an unrecorded one is the failure this harness exists to catch.
    # The multiset keeps two functions that share a name apart; with no baseline every silent error is new.
    known = Counter(recorded.get("silent", []))
    new_silent = sorted((Counter(silent) - known).elements())
    causes = recorded.get("why", {})
    uncaused = sorted(fact for fact in known if not cause_is_stated(causes.get(fact)))
    fixed = sorted((known - Counter(silent)).elements())
    for fact in fixed:
        print(f"no longer silent: {fact}", file=sys.stderr)
    for fact in new_silent:
        print(f"SILENT ERROR: {fact}", file=sys.stderr)
    for fact in uncaused:
        print(f"NO CAUSE: {fact}", file=sys.stderr)
    # A correct fact falls only to marked under listed causes (Q11); any other fall is recorded with
    # --accept-baseline, never a silent move (D786).
    held, now = Counter(recorded.get("correct", [])), Counter(tally.correct if recorded else [])
    stated = [(fact, "correct", ()) for fact in tally.correct] + tally.wrong_facts
    lost = source_verdict.unlisted_falls(recorded.get("correct", []), stated if recorded else [])
    gained = sorted((now - held).elements())
    for fact in gained:
        print(f"newly correct: {fact}", file=sys.stderr)
    for fact in sorted((held - now - Counter(fact for fact, _ in lost)).elements()):
        print(f"marked under a listed cause: {fact}", file=sys.stderr)
    for fact, why in lost:
        print(f"NO LONGER CORRECT: {fact} ({why})", file=sys.stderr)
    unrecorded = bool(recorded) and "correct" not in recorded
    if unrecorded:
        print("NO CORRECT FACTS RECORDED: the baseline predates the ratchet", file=sys.stderr)
    failed = bool(new_silent or uncaused or lost or unrecorded or stale)
    if (fixed or gained or unrecorded) and not (new_silent or lost):
        print("re-record the baseline with --accept-baseline", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
