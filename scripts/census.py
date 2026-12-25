#!/usr/bin/env python3
"""The census and the release timing: what every function renders, and how long the big ones take.

  census.py run  --r2s R2S --out DIR [BINARY...]   pdd every function into DIR/<binary>.txt and its
                                                   pddj record into DIR/<binary>.json
  census.py diff BASE_DIR HEAD_DIR [--report FILE] summary of moved renderings, with the functions
                                                   whose typed verdict moved where both sides hold
                                                   records (a triage column; it blesses nothing);
                                                   the diff to FILE
  census.py golden --r2s R2S                       write tests/db/census/<binary>, one r2r test per
                                                   function of each committed binary, expectations
                                                   empty for `R2S_BLESS=1` to fill (tests/db/README.md)
  census.py sites DIR                              each function whose pddj record counts a residual
                                                   it lists no site for, an unaccounted obligation,
                                                   or a marked count its sites disagree with; fails
                                                   on any
  census.py counters --r2s R2S [--bless] [BINARY...]
                                                   the census counters (scripts/census_counters.txt)
                                                   from every function's pddj verdict, one session
                                                   per binary: fails on a counter that rises, and
                                                   with --bless writes one that fell
  census.py floors --r2s R2S --bins DIR [--table FILE] [--bless]
                                                   arity's floors over the survey corpus against
                                                   scripts/census_floors.txt (D736); a moved row fails
  census.py contain --r2s R2S [--unchecked] [PATH...]
                                                   A1's containment (D730): `aa` then `afi` of every
                                                   function, one session per binary (a directory: its
                                                   ELF files, recursively, those of an architecture the
                                                   build decodes no code for counted apart); the
                                                   settled rows and the functions checked (--unchecked
                                                   names the rest), and fails on any row whose may-read
                                                   set misses a slot its body reads raw or hands on, on
                                                   any panic or failed session, and on a build that
                                                   runs no witness (a release build, D743)
  census.py time --r2s BASE --r2s HEAD [--runs N] [--budget R] [--rss-bound R] [--threads W]
                 [--count-r2s BASE --count-r2s HEAD] [--alloc-budget R] [--heap-budget R]
                 [--causes FILE] [--base-commit SHA] [--only NAME]... --bins DIR
                                                   median release time and peak RSS per case at the
                                                   pinned W where both builds reach it (else W = 1,
                                                   the W one side alone reaches shown ungraded), peak
                                                   RSS at W = 1 too, and the allocation count and heap peak
                                                   from alloc-count builds at W = 1; fails when HEAD exceeds a
                                                   budget x BASE (time, allocations, heap) or its peak
                                                   RSS the looser --rss-bound at the pinned W
                                                   (SINGLE_RSS_BOUND at W = 1), a counted rise only without
                                                   a cause line for the base commit, or a case's
                                                   binary is missing; a `twin` line times and counts
                                                   its case against the base's `PREFIX; command`
  census.py count --r2s BASE --r2s HEAD --qemu QEMU [--runs N] [--budget R] [--causes FILE]
                  [--base-commit SHA] [--only NAME]... [--skip NAME]... --bins DIR
                                                   every guest instruction of an `r2s` process at
                                                   W = 1 per counted case under a `--enable-plugins`
                                                   qemu-user, in a fixed environment, the base
                                                   counted twice; fails as `time` does for
                                                   allocations
  census.py stats --r2s R2S [--baseline FILE] [--bless] [--witness] [--threads W]... --bins DIR
                                                   the engine's work counts (`R2S_STATS=1`) per timed
                                                   case at each W; fails on any move from the baseline,
                                                   and with --witness on a build that prints no A1 count
  census.py exponent --r2s R2S [--min-instructions N] [--sample N] [--max-exponent X]
                    [--out FILE] BINARY...         how `pdd` instructions retired, CPU time and
                                                   peak RSS grow with a function's instructions
                                                   (ROADMAP LX's exit): `afl; pdd @ f` less `afl`,
                                                   under `perf stat` (Linux); fails above X
  census.py orders --r2s R2S [--out DIR] [--reuse] [--min-live N] BINARY...
                                                   pddj of every function under the write orders of a
                                                   `--features placement_mutants` build (natural, then
                                                   o1: no exit inlined, o2: exits reversed, o3: merges
                                                   reversed); fails when a verdict differs from
                                                   natural's (ROADMAP D58) or an order moves no text
  census.py carriers DIR...                        the carrier locals each function declares (ROADMAP
                                                   D470): `pddj` locals at no stack offset, read from
                                                   `<project>_<binary>.json` records holding
                                                   `variables`, as the DecBench runner writes them
  census.py heap [--top N] [INSTRUCTIONS=]PROFILE...
                                                   bytes live at each dhat profile's heap peak by
                                                   allocation site (a `--features dhat-heap` build
                                                   run with R2S_HEAP_PROFILE=1 writes dhat-heap.json);
                                                   given each profile's
                                                   instruction count, how fast each site grows

With no binaries, `run` reads the repository's own: tests/coverage/pinned,
tests/fixtures and, where the coverage sweep compiled them, tests/coverage/artifacts/bin.
"""
import argparse
import collections
import concurrent.futures
import difflib
import functools
import hashlib
import json
import math
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Each job reads on one thread: the jobs fan out over the cores, so r2s's default of every core
# up to 16 (OR3, D784) would oversubscribe them. Set R2S_THREADS to run each at another width.
os.environ.setdefault("R2S_THREADS", "1")

ROOT = Path(__file__).resolve().parent.parent
# The functions where a quadratic pass shows first, and the two largest listings, in radare2's test binaries.
# One session over pumasim's largest functions and a sample down to its smallest: what a session holds
# between requests (doc/adr-memory-model.md, Gates).
SESSION = (
    0x23fdf0, 0x1fafb0, 0x2312c0, 0x4baf30, 0x213a60, 0x22a010, 0x1f61b0, 0x23da20,
    0x452a80, 0x421360, 0x4501a0, 0x414ca0, 0x26a7b0, 0x46a470, 0x41d770, 0x44e290,
    0x23ba50, 0x4ad0b0, 0x1e5fc0, 0x2690b0, 0x275e80, 0x274900, 0x273380, 0x1f4aa0,
    0x1f3390, 0x32b4b0, 0x523800, 0x4fea20, 0x5a42f0, 0x20e340, 0x38f3c0, 0x437a40,
    0x54cfd0, 0x57f2a0, 0x2e9a10, 0x529360, 0x37a6b0, 0x4ed1f0, 0x43c7c0, 0x5ac4f0,
    0x2d0fe0, 0x2f6e30, 0x4bff00, 0x3954c0, 0x42acd0, 0x2cfc20, 0x42af90, 0x1c4dc0,
    0x529df0, 0x4d7650,
)
# What a session's first request pays, the survey and the closure (D573, D690, doc/adr-cold-closure.md).
COLD = [("vim", "afi; pdd @ 0x1d52a0"), ("pumasim", "pdd @ 0x0023fdf0"), ("0pack", "pdd @ 0x0062ecf0"),
        ("bash", "pdf @ 0x1e1d0")]
TIMED = [("0pack", "pdd @ 0x0058e3d0"), ("0pack", "pdd @ 0x0062ecf0"),
         ("pumasim", "pdd @ 0x0023fdf0"), ("pumasim", "pdd @ 0x004baf30"),
         ("vim", "afi; pdd @ 0x1d52a0"), ("bash", "pdf @ 0x1e1d0"),
         ("pumasim", "afl"), ("0pack", "afl"),
         ("pumasim", "; ".join(f"pdd @ {address:#x}" for address in SESSION), "session: pdd of 50 functions"),
         # The chain's analysed cases (D402): `aa` walks every body, so a per-body cost shows here first.
         ("pumasim", "aa; pdd @ 0x3b6b20"), ("bash", "aa; pdd @ 0x2e630"),
         # The walk alone (D55, OR7) and the reference index, each cold.
         ("vim", "afb @ 0x1d52a0"), ("0pack", "ax"),
         # Thumb runs an `it` commits context in: their captures are decoded again, counted (D716).
         ("libarm.so", "aa"),
         # A mid-size survey no decoding batch repays: W = 64 must cost no more than W = 1 (D696).
         ("ls-focal", "aa; afl")]
# A session holds what a later request reads again, not what one request built: its peak RSS against
# one cold request's of the same build (D588, doc/adr-memory-model.md "Retention").
SESSION_HELD = ("pumasim session: pdd of 50 functions", "pumasim pdd @ 0x0023fdf0", 1.3)
# The cold cases and the analysed ones, counted whole-process under qemu at W = 1 (D343, D690).
COUNTED = [*COLD, ("bash", "aa; pdd @ 0x2e630"), ("pumasim", "aa; pdd @ 0x3b6b20")]
# The preparation pool's width (D695): counts at W = 1, wall and RSS at the pinned W (ruling OR2).
THREADS = "anal.threads"
PINNED_W = 64
# Peak RSS fails past these x the base: the pinned W's run-to-run spread at one heap, and W = 1's,
# which spreads 1.024 (D783, adr-memory-model.md "Gates").
RSS_BOUND = 1.3
SINGLE_RSS_BOUND = 1.1
# A counted rise past its budget stands only on a line naming its row and cause for that base
# commit, with the head/base ratio as printed for a ceiling, so it excuses no later rise (D401, D439).
CAUSES = ROOT / "scripts/cost_causes.txt"
CAUSE = re.compile(r"^(allocations|heap|instructions) \| (.+?) \| ([0-9a-f]{40}) \| (\d+\.\d{4}) \| (D\d+) \| (\S.*)$")
# A case whose answer equals the base's `PREFIX; command` is timed and counted against that twin on
# the base: `twin | case | base commit | prefix | Dnnn | cause`, budgets unchanged (D573).
TWIN = re.compile(r"^twin \| (.+?) \| ([0-9a-f]{40}) \| (\S[^|]*?) \| (D\d+) \| (\S.*)$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
# What a counted process sees: no host variable, and mimalloc's host-dependent options stated, so the
# count reads no runner's settings (D439; libmimalloc-sys 0.1.49, v2 src/options.c).
COUNT_ENV = {
    "PATH": "/usr/bin:/bin", "LC_ALL": "C",
    "MIMALLOC_ARENA_EAGER_COMMIT": "1", "MIMALLOC_EAGER_COMMIT": "1",
    "MIMALLOC_ALLOW_LARGE_OS_PAGES": "0", "MIMALLOC_RESERVE_HUGE_OS_PAGES": "0",
    "MIMALLOC_ALLOW_THP": "0", "MIMALLOC_PURGE_DELAY": "-1", "MIMALLOC_USE_NUMA_NODES": "1",
}
ALLOCATIONS = re.compile(r"^r2s: allocations: (\d+)$", re.MULTILINE)
HEAP_PEAK = re.compile(r"^r2s: heap peak: (\d+)$", re.MULTILINE)
INFO = re.compile(r"^addr: (0x[0-9a-f]+)\n(?:.*\n)*?num-instrs: (\d+)$", re.MULTILINE)
# A dhat frame the project does not own: the allocator, the standard library and its collections.
LIBRARY_FRAME = re.compile(r": <?(alloc|core|std|hashbrown)::|\((\?\?\?|dhat-|alloc/|core/|std/|hashbrown|smallvec"
                           r"|collections/|iter/|r2s/src/allocator"
                           r"|src/(raw_vec|vec|boxed|collections|alloc|ops|panic|iter|slice|str|string|fmt"
                           r"|hash|sync|rc|option|result|cell|ptr|mem|array|btree|clone|raw)/)")


COMMITTED = ("tests/coverage/pinned", "tests/fixtures")


def corpus(directories=(*COMMITTED, "tests/coverage/artifacts/bin")):
    found = []
    for directory in directories:
        for path in sorted((ROOT / directory).glob("*")):
            if path.is_file() and os.access(path, os.X_OK) and path.suffix == "":
                found.append(path)
    return found


def r2s(binary, command, executable):
    done = subprocess.run([executable, "-q", "-c", command, str(binary)],
                          capture_output=True, text=True, errors="replace")
    return done.stdout + done.stderr


# What separates a function's `pdd` text from its `pddj` record in one session's output.
RECORD = "== pddj"


def record_of(text, address, where):
    """The `pddj` record answered for `address`: a rendering with its verdict, or a typed refusal.
    Anything else is unreadable and refuses the run, never a record with no issues (D724)."""
    try:
        record = json.loads(text)
    except ValueError:
        record = None
    refused = record.get("refused") if isinstance(record, dict) else None
    verdict = record.get("verdict") if isinstance(record, dict) else None
    readable = (isinstance(record, dict) and record.get("addr") == int(address, 16)
                and isinstance(record.get("proof"), dict) and isinstance(record.get("residuals"), list)
                and (isinstance(refused, dict) and isinstance(refused.get("kind"), str)
                     if refused is not None else isinstance(verdict, dict))
                and (verdict is None or isinstance(verdict, dict) and isinstance(verdict.get("marked"), int)
                     and isinstance(verdict.get("unassigned", []), list)))
    if not readable:
        sys.exit(f"{where} {address}: an unreadable pddj record: {text[:200]!r}")
    return record


def census_one(executable, binary, out):
    listing = r2s(binary, "afl", executable)
    addresses = [line.split()[0] for line in listing.splitlines() if line.startswith("0x")]
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        # `aa` first: each rendering reads its callers, as an analysed session's does. The record is
        # the same rendering's, typed (D724).
        command = lambda a: f"aa; pdd @ {a}; ?e {RECORD}; pddj @ {a}"
        rendered = list(pool.map(lambda a: r2s(binary, command(a), executable), addresses))
    split = [answer.rpartition(f"{RECORD}\n") for answer in rendered]
    text = "".join(f"== {a}\n{body}" for a, (body, _, _) in zip(addresses, split))
    (out / f"{binary.name}.txt").write_text(text)
    records = {a: record_of(record, a, binary.name) for a, (_, _, record) in zip(addresses, split)}
    (out / f"{binary.name}.json").write_text(json.dumps(records, indent=1, sort_keys=True))
    return binary.name, len(addresses)


def run(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    binaries = [Path(b) for b in args.binaries] or corpus()
    for binary in binaries:
        name, count = census_one(args.r2s, binary, out)
        print(f"{name}: {count} functions")


def golden(args):
    """One r2r file per committed binary: its `afl`, then `aa; pdd` of each function it lists."""
    out = ROOT / "tests/db/census"
    out.mkdir(parents=True, exist_ok=True)
    for binary in corpus(COMMITTED):
        listing = r2s(binary, "afl", args.r2s)
        addresses = [line.split()[0] for line in listing.splitlines() if line.startswith("0x")]
        relative = binary.relative_to(ROOT).as_posix()
        test = (lambda name, commands: f"NAME={name}\nFILE={relative}\nCMDS={commands}\n"
                "EXPECT=<<EOF\nEOF\nEXPECT_ERR=<<EOF\nEOF\nRUN\n")
        header = (f"# The census of {binary.name}: what `aa; pdd` renders for each function `afl` lists.\n"
                  "# Regenerate with `scripts/census.py golden` when `afl` moves, then bless.\n")
        tests = [test("afl", "afl")] + [test(address, f"aa; pdd @ {address}") for address in addresses]
        (out / binary.name).write_text(header + "\n" + "\n".join(tests))
        print(f"{binary.name}: {len(addresses)} functions")


def functions(text):
    parts = re.split(r"^== (0x[0-9a-f]+)\n", text, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def counts(text):
    return (text.count("r2sleigh refused"), len(re.findall(r"r2sleigh_residual_\w+\(", text)))


def records_in(path):
    """The `pddj` records a run wrote beside `path`'s text, by address; `None` where it wrote none."""
    found = path.with_suffix(".json")
    return json.loads(found.read_text()) if found.exists() else None


def verdict(record):
    """What a record states of the function beside its text: its verdict, ledger and refusal."""
    if record is None:
        return None
    return {part: record.get(part) for part in ("verdict", "proof", "refused")}


def diff(args):
    base, head = Path(args.base), Path(args.head)
    names = sorted({p.name for p in base.glob("*.txt")} | {p.name for p in head.glob("*.txt")})
    report, rows, moved = [], [], 0
    for name in names:
        before = (base / name).read_text() if (base / name).exists() else ""
        after = (head / name).read_text() if (head / name).exists() else ""
        if before == after:
            continue
        a, b = functions(before), functions(after)
        changed = [f for f in sorted(set(a) | set(b)) if a.get(f) != b.get(f)]
        moved += len(changed)
        (r0, s0), (r1, s1) = counts(before), counts(after)
        # Triage only: a typed move says where to read first, and a quiet one blesses nothing.
        typed = [records_in(base / name), records_in(head / name)]
        verdicts = "-" if None in typed else sum(
            verdict(typed[0].get(f)) != verdict(typed[1].get(f)) for f in changed)
        rows.append(f"| {name} | {len(changed)} | {verdicts} | {r0} -> {r1} | {s0} -> {s1} |")
        for function in changed:
            report.extend(difflib.unified_diff(
                (a.get(function) or "").splitlines(keepends=True),
                (b.get(function) or "").splitlines(keepends=True),
                f"base/{name}@{function}", f"head/{name}@{function}"))
    if not rows:
        print("census: byte-identical")
    else:
        print(f"census: {moved} functions moved\n")
        print("| binary | functions moved | verdicts moved | refused | residuals |\n|---|---|---|---|---|")
        print("\n".join(rows))
    if args.report:
        Path(args.report).write_text("".join(report))


def site_mismatches(record):
    """Why a function's record counts a residual it lists no site for; empty when none. A listing
    states no verdict and is no mismatch."""
    if record.get("verdict") is None:
        return []
    proof, marked, sites = record["proof"], record["verdict"]["marked"], len(record["residuals"])
    return [reason for reason, wrong in (
        (f"{proof['residual']} residual, no site", proof["residual"] > 0 and sites == 0),
        (f"{proof['unaccounted']} unaccounted", proof["unaccounted"] > 0),
        (f"{marked} marked, {sites} in the text", marked != sites)) if wrong]


def sites(args):
    """A counted residual needs a site: a residual call or gap marker in the text (ledger.rs,
    Outcome::Gapped). A refusal for its effect obligations is listed, not failed."""
    mismatches, refused = 0, []
    for path in sorted(Path(args.dir).glob("*.json")):
        for address, record in json.loads(path.read_text()).items():
            record = record_of(json.dumps(record), address, path.stem)
            if reasons := site_mismatches(record):
                mismatches += 1
                print(f"{path.stem} {address}: {'; '.join(reasons)}")
            if (record.get("refused") or {}).get("kind") == "effects":
                refused.append(f"{path.stem} {address}: {record['refused']['reason']}")
    for line in refused:
        print(f"refused, effects: {line}")
    print(f"sites: {mismatches} mismatches, {len(refused)} refused for their effect obligations")
    if mismatches:
        sys.exit(1)


COUNTERS = ROOT / "scripts/census_counters.txt"
COUNTER = re.compile(r"^(\S+) (\d+)$")


def owed(record):
    """Each never-assigned read a record states, as (what it is owed to, the elision, through a merge)."""
    unassigned = (record.get("verdict") or {}).get("unassigned") or []
    return [(read.get("owed"), read.get("elision"), bool(read.get("merge")))
            for read in unassigned if read["cause"] == "never-assigned"]


def counted(records):
    """The census counters over every record: falling-only, one a line (D703's file). A read owed
    to a definition the dead-stack-base certificate elided contradicts the certificate (D724, D725)."""
    reads = [read for record in records for read in owed(record)]
    return {"certified-elided": sum(elision == "DeadStackBase" for _, elision, _ in reads)}


def stated_counters(path=COUNTERS):
    entries = {}
    for number, line in enumerate(Path(path).read_text().splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        found = COUNTER.match(line)
        if not found:
            sys.exit(f"{path}:{number}: not `counter count`")
        entries[found[1]] = int(found[2])
    return entries


def listed(binary, executable):
    """The entries `afl` lists, in its order."""
    return [line.split()[0] for line in r2s(binary, "afl", executable).splitlines() if line.startswith("0x")]


def session_records(binary, executable, addresses=None):
    """The `pddj` record of each of `addresses` (every function `afl` lists where none) in one analysed
    session, by address."""
    addresses = listed(binary, executable) if addresses is None else addresses
    script = "".join(f"?e {RECORD}\npddj @ {a}\n" for a in addresses)
    done = subprocess.run([executable, "-q", str(binary)], input=f"aa\n{script}q\n", capture_output=True,
                          text=True, errors="replace")
    parts = done.stdout.split(f"{RECORD}\n")[1:]
    if done.returncode or len(parts) != len(addresses):
        sys.exit(f"{binary.name}: {len(addresses)} functions listed, {len(parts)} answered (exit "
                 f"{done.returncode}): {done.stderr.strip()[:200]}")
    return {address: record_of(part, address, binary.name) for address, part in zip(addresses, parts)}


def counters(args):
    binaries = [Path(b) for b in args.binaries] or corpus(COMMITTED)
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        found = list(pool.map(lambda binary: session_records(binary, args.r2s), binaries))
    records = [record for answers in found for record in answers.values()]
    kinds = collections.Counter(f"{cause or '-'}{'/' + elision if elision else ''}{' via a merge' if merge else ''}"
                                for record in records for cause, elision, merge in owed(record))
    print(f"counters: {len(records)} functions in {len(binaries)} binaries")
    for kind, count in sorted(kinds.items()):
        print(f"  never-assigned owed to {kind}: {count}")
    now, held = counted(records), stated_counters(args.counters)
    risen = [f"{name} {held.get(name, 0)} -> {count}" for name, count in now.items() if count > held.get(name, 0)]
    for name, count in now.items():
        print(f"{name}: {count} (held {held.get(name, '-')})")
    if risen:
        sys.exit(f"counters rose: {', '.join(risen)}")
    if args.bless:
        lines = [line for line in Path(args.counters).read_text().splitlines()
                 if not COUNTER.match(line)]
        lines += [f"{name} {count}" for name, count in now.items()]
        Path(args.counters).write_text("\n".join(lines) + "\n")


FLOORS = ROOT / "scripts/census_floors.txt"
# The survey corpus, as radare2-testbins holds it at CI's TESTBINS_REF (`binary NAME PATH SHA256`).
FLOOR_BINARY = re.compile(r"^binary (\S+) (\S+) ([0-9a-f]{64})$")
FLOOR_ROW = re.compile(r"^(\S+) (\S+(?: \S+)?) (\d+)$")
# A session's `aa` is paid once per shard: shards this size keep pumasim's listing to minutes.
FLOOR_SHARD = 256
# The floors past which a root's reach is listed by entry, largest first.
FLOOR_ROOTS = 10


def cause_kind(cause):
    """`UnresolvedTransfer`, or a variant and its first payload's variant: `HandedOn/Floor`."""
    if isinstance(cause, str):
        return cause
    (outer, inner), = cause.items()
    if isinstance(inner, dict):
        inner = next(iter(inner))
    return f"{outer}/{inner}" if isinstance(inner, str) else outer


def floor_roots(floors, others):
    """Each floor's roots, as `(entry, kind)`: every floor it or its `HandedOn(Floor)` chain reaches
    that carries a cause of another kind; a hand-on to an entry with no floor roots there as
    `HandedOn/Floor:<exact|refused|unlisted>`, what `others` states of it. Tarjan's condensation,
    then one union per edge in reverse topological order: O(F + E) visits, O(F * R) set work."""
    edges = {f: sorted({c["HandedOn"]["Floor"] for c in causes if cause_kind(c) == "HandedOn/Floor"})
             for f, causes in floors.items()}
    own = {f: {(f, cause_kind(c)) for c in causes if cause_kind(c) != "HandedOn/Floor"}
           for f, causes in floors.items()}
    index, low, on, stack, roots = {}, {}, set(), [], {}
    for start in sorted(floors):
        if start in index:
            continue
        work = [(start, 0)]
        while work:
            node, at = work.pop()
            if at == 0:
                index[node] = low[node] = len(index)
                stack.append(node)
                on.add(node)
            successors = [s for s in edges[node] if s in floors]
            if at < len(successors):
                work.append((node, at + 1))
                successor = successors[at]
                if successor not in index:
                    work.append((successor, 0))
                elif successor in on:
                    low[node] = min(low[node], index[successor])
                continue
            for successor in successors:
                if successor in on:
                    low[node] = min(low[node], low[successor])
            if low[node] == index[node]:
                component = set()
                while True:
                    member = stack.pop()
                    on.discard(member)
                    component.add(member)
                    if member == node:
                        break
                # Tarjan closes a component after every one it reaches: its successors' roots stand.
                held = set()
                for member in sorted(component):
                    held |= own[member]
                    held |= {(s, f"HandedOn/Floor:{others.get(s, 'unlisted')}") for s in edges[member]
                             if s not in floors}
                    held |= {r for s in edges[member] if s in floors and s not in component for r in roots[s]}
                for member in component:
                    roots[member] = held
    return roots


def floor_rows(records):
    """One binary's arity table: functions, exact, floor, the sum of the floors' `at least`, each
    refusal kind, each cause kind by the floors carrying it, each root kind by the floors whose
    hand-on chain reaches it, the floors that reach no root (a hand-on cycle alone), and the
    largest roots by reach."""
    rows = collections.Counter(functions=len(records), exact=0, floor=0, unclassed=0)
    rows["at-least"] = 0
    floors, others = {}, {}
    for address, record in sorted(records.items(), key=lambda item: int(item[0], 16)):
        if record.get("refused"):
            rows[f"refused {record['refused']['kind']}"] += 1
            others[int(address, 16)] = "refused"
            continue
        arity = record["verdict"]["arity"]
        rows["unclassed"] += arity.get("unclassed") is not None
        if arity.get("floor") is None:
            rows["exact"] += 1
            others[int(address, 16)] = "exact"
            continue
        rows["floor"] += 1
        rows["at-least"] += arity["floor"]["at_least"]
        floors[int(address, 16)] = arity["floor"]["causes"]
    carried = collections.Counter(kind for causes in floors.values() for kind in {cause_kind(c) for c in causes})
    roots = floor_roots(floors, others)
    rooted = collections.Counter(kind for held in roots.values() for kind in {kind for _, kind in held})
    rows = {**{row: rows[row] for row in ("functions", "exact", "floor", "unclassed", "at-least")},
            **{row: count for row, count in sorted(rows.items()) if row.startswith("refused ")},
            **{f"cause {kind}": count for kind, count in sorted(carried.items())},
            "rootless": sum(not held for held in roots.values()),
            **{f"root {kind}": count for kind, count in sorted(rooted.items())}}
    reach = collections.Counter(entry for held in roots.values() for entry in {e for e, _ in held})
    for entry, count in sorted(reach.items(), key=lambda item: (-item[1], item[0]))[:FLOOR_ROOTS]:
        rows[f"reach {entry:#x}"] = count
    return rows


def stated_floors(path):
    """The committed table: each binary's path and sha256, and its rows, in the file's order."""
    binaries, rows = {}, {}
    for number, line in enumerate(Path(path).read_text().splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        if found := FLOOR_BINARY.match(line):
            binaries[found[1]] = (found[2], found[3])
        elif (found := FLOOR_ROW.match(line)) and found[1] in binaries:
            rows.setdefault(found[1], {})[found[2]] = int(found[3])
        else:
            sys.exit(f"{path}:{number}: neither `binary NAME PATH SHA256` nor `NAME ROW COUNT` of a stated binary")
    return binaries, rows


def floors(args):
    """Arity's floors over the survey corpus against the committed table (ROADMAP D736): any moved
    row fails, the binaries' bytes are checked first, and --bless writes the rows measured."""
    binaries, held = stated_floors(args.table)
    paths = {}
    for name, (relative, sha) in binaries.items():
        path = Path(args.bins) / relative
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != sha:
            sys.exit(f"floors: {path} is not the {name} the table states ({sha[:12]})")
        paths[name] = path
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        listings = dict(zip(paths, pool.map(lambda name: listed(paths[name], args.r2s), paths)))
        shards = [(name, listing[at:at + FLOOR_SHARD]) for name, listing in listings.items()
                  for at in range(0, len(listing), FLOOR_SHARD)]
        answered = list(pool.map(lambda shard: session_records(paths[shard[0]], args.r2s, shard[1]), shards))
    records = {name: {} for name in paths}
    for (name, _), answers in zip(shards, answered):
        records[name].update(answers)
    now = {name: floor_rows(records[name]) for name in paths}
    moved = []
    for name in paths:
        for row in sorted(set(now[name]) | set(held.get(name, {}))):
            was, is_ = held.get(name, {}).get(row), now[name].get(row)
            if was != is_:
                moved.append(f"{name} {row}: {'-' if was is None else was} -> {'-' if is_ is None else is_}")
    for name in paths:
        print(f"{name}: {now[name]['functions']} functions, {now[name]['exact']} exact, "
              f"{now[name]['floor']} floors (at least {now[name]['at-least']} in all)")
    print("".join(f"  moved: {line}\n" for line in moved), end="")
    if args.bless:
        kept = [line for line in Path(args.table).read_text().splitlines()
                if not line.strip() or line.startswith("#")]
        body = []
        for name, (relative, sha) in binaries.items():
            body.append(f"binary {name} {relative} {sha}")
            body += [f"{name} {row} {count}" for row, count in now[name].items()]
        Path(args.table).write_text("\n".join([*kept, *body]) + "\n")
    elif moved:
        sys.exit(f"floors: {len(moved)} rows moved from {args.table}; judge each, then --bless")


def causes(path=CAUSES):
    """Each cause line by (metric, case, base commit): the printed ratio it allows, its row and cause."""
    entries = {}
    for number, line in enumerate(Path(path).read_text().splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        if twin := TWIN.match(line):
            case, commit, prefix, row, cause = twin.groups()
            entries[("twin", case, commit)] = (prefix, row, cause)
            continue
        found = CAUSE.match(line)
        if not found:
            sys.exit(f"{path}:{number}: not `metric | case | base commit | head/base ceiling | Dnnn | cause`"
                     " or `twin | case | base commit | prefix | Dnnn | cause`")
        metric, case, commit, ceiling, row, cause = found.groups()
        entries[(metric, case, commit)] = (ceiling, row, cause)
    return entries


def twinned(case, command, entries, commit):
    """The command the base runs for this case: its twin's `PREFIX; command` where a line binds the
    base commit, else the case's own (D573)."""
    prefix, *_ = entries.get(("twin", case, commit), (None,))
    return f"{prefix}; {command}" if prefix else command


def printed_ratio(base, head):
    """HEAD/BASE to the four places every table prints and every cause line states."""
    return f"{head / base:.4f}"


def counted_rise(metric, case, base, head, budget, entries, commit):
    """Why HEAD's count fails against BASE's, or None: above budget x BASE with no cause line for
    the base commit whose ceiling holds the printed ratio."""
    if head / base <= budget:
        return None
    printed = printed_ratio(base, head)
    ceiling, *_ = entries.get((metric, case, commit), ("0.0000",))
    if float(printed) <= float(ceiling):
        return None
    shown = "{:,.1f} MB" if metric == "heap" else "{:,}"
    return (f"{case}: {metric} {shown.format(base)} -> {shown.format(head)} ({printed}x, budget {budget}); "
            f"a rise stands only "
            f"on a line in {CAUSES.relative_to(ROOT)}: "
            f"`{metric} | {case} | {commit or '<base commit>'} | {printed} | Dnnn | <cause>`")


class Refused(SystemExit):
    """A binary `r2s` refuses to open: the process's exit where a case needs it, `contain`'s failed
    session (D768); `reason` names the refusal without the binary."""

    def __init__(self, message, reason):
        super().__init__(message)
        self.reason = reason


@functools.cache
def states_threads(executable, binary):
    """Whether this build has the preparation pool's width as a key (D695): `-e` of a key it lacks
    exits 1 before any analysis; `Refused` where the binary does not open."""
    done = subprocess.run([executable, "-e", f"{THREADS}=1", "-q", "-c", "", str(binary)],
                          capture_output=True, text=True, errors="replace")
    if done.returncode == 0:
        return True
    if f"Invalid config key {THREADS}" in done.stderr:
        return False
    said = f"exited {done.returncode}: {done.stderr.strip()[:200]}"
    raise Refused(f"{executable}: `-e {THREADS}=1` on {binary} {said}", f"r2s refused it: {said}")


def invocation(executable, binary, command, threads):
    """The argv of one `r2s -q -c COMMAND BINARY` at W = `threads` and the W it runs at: the key where
    the build states it, since it defaults to many workers (OR3, D784), else no flag and W = 1."""
    if not states_threads(executable, binary):
        return [executable, "-q", "-c", command, str(binary)], 1
    return [executable, "-e", f"{THREADS}={threads}", "-q", "-c", command, str(binary)], threads


def measured(binary, command, executable, threads=1):
    """Wall seconds, this child's own peak RSS in MB, its output, and the allocations and heap peak
    in MB it reported, at W = `threads`; a run that fails is no measurement."""
    argv, _ = invocation(executable, binary, command, threads)
    with tempfile.TemporaryFile() as out:
        start = time.perf_counter()
        child = subprocess.Popen(argv, stdout=out, stderr=subprocess.STDOUT,
                                 env={**os.environ, "R2S_ALLOCATIONS": "1"})
        # wait4 reaps this child alone, so its rusage is this run's and no other's.
        _, status, usage = os.wait4(child.pid, 0)
        seconds = time.perf_counter() - start
        child.returncode = os.waitstatus_to_exitcode(status)
        out.seek(0)
        text = out.read().decode(errors="replace")
    if child.returncode != 0:
        sys.exit(f"{binary.name}: `{command}` exited {child.returncode}; no row: {text.strip()[-200:]}")
    # ru_maxrss is bytes on macOS and KiB on Linux.
    peak = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024) / (1 << 20)
    found = ALLOCATIONS.search(text)
    heap = HEAP_PEAK.search(text)
    output = HEAP_PEAK.sub("", ALLOCATIONS.sub("", text))
    return (seconds, peak, output, int(found.group(1)) if found else None,
            int(heap.group(1)) / (1 << 20) if heap else None)


def rss_rise(case, base, head, bound):
    """Why HEAD's peak RSS fails, or None: above `bound` x BASE. The heap peak is the memory budget;
    RSS, which wobbles run to run at one heap, only bounds a large rise (D783, doc/adr-memory-model.md)."""
    if head / base <= bound:
        return None
    return (f"{case}: peak RSS {base:.0f} MB -> {head:.0f} MB ({head / base:.2f}x, bound {bound}); "
            f"the heap budget grades memory, RSS fails only past its bound")


def session_held(peaks):
    """Why the head's session holds too much, or None: its peak RSS over SESSION_HELD's bound times
    the cold request's, both read from one build."""
    session, cold, bound = SESSION_HELD
    if session not in peaks or cold not in peaks:
        return None
    ratio = peaks[session] / peaks[cold]
    if ratio <= bound:
        return None
    return (f"{session}: peak RSS {peaks[session]:.0f} MB is {ratio:.2f}x {cold}'s {peaks[cold]:.0f} MB; "
            f"a session holds at most {bound}x one cold request (D588)")


def graded_width(widths, threads):
    """The W both sides are graded at: the asked W where both builds reach it, else 1 (OR2); two W
    would grade the pool against one thread (D695's own change)."""
    return threads if all(width == threads for width in widths) else 1


def selected(cases, only, skip=()):
    """The cases of the binaries `only` names, or every case, less those of the binaries `skip` names."""
    return [case for case in cases if (not only or case[0] in only) and case[0] not in (skip or ())]


def time_cases(args):
    failed, entries, held = [], causes(args.causes), {}
    commit = base_commit(args)
    print(f"Memory is graded on the heap peak at W = 1 ({args.heap_budget}x the base); peak RSS is reported "
          f"and fails only past {args.rss_bound}x at the pinned W, {SINGLE_RSS_BOUND}x at W = 1 (D783).\n")
    print("| case | W | base s | head s | ratio | base MB | head MB | ratio | base heap MB | head heap MB "
          "| ratio | allocations | output |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for name, command, *label in selected(TIMED, args.only):
        case = f"{name} {label[0] if label else command}"
        binary = Path(args.bins) / name
        if not binary.exists():
            failed.append(f"{case}: no {binary}; every timed case runs (D402)")
            continue
        seconds, peaks, digests, counts, heaps = {}, {}, {}, {}, {}
        commands = {"base": twinned(case, command, entries, commit), "head": command}
        widths = [invocation(executable, binary, "", args.threads)[1] for executable in args.r2s]
        w = graded_width(widths, args.threads)
        for side, executable in zip(("base", "head"), args.r2s):
            runs = [measured(binary, commands[side], executable, w) for _ in range(args.runs)]
            seconds[side] = statistics.median(run[0] for run in runs)
            peaks[side] = max(run[1] for run in runs)
            digests[side] = hashlib.sha256(runs[-1][2].encode()).hexdigest()[:12]
        # A base built before the count existed has no counting build; head's count stands alone.
        for side, executable in zip(("base", "head"), args.count_r2s or ()):
            if Path(executable).exists():
                counted = measured(binary, commands[side], executable)
                counts[side], heaps[side] = counted[3], counted[4]
        held[case] = peaks["head"]
        ratio = seconds["head"] / seconds["base"]
        rss = peaks["head"] / peaks["base"]
        allocations = ""
        if counts.get("base") and counts.get("head"):
            allocated = printed_ratio(counts["base"], counts["head"])
            allocations = f"{counts['base']:,} -> {counts['head']:,} ({allocated})"
            if rise := counted_rise("allocations", case, counts["base"], counts["head"], args.alloc_budget,
                                    entries, commit):
                failed.append(rise)
        elif counts.get("head"):
            allocations = f"{counts['head']:,}"
        heap = ["", "", ""]
        # A base from before the count may print none; the head's counting build must print its peak.
        if len(args.count_r2s or ()) == 2 and Path(args.count_r2s[1]).exists() and not heaps.get("head"):
            failed.append(f"{case}: the head's counting run printed no heap peak")
        if heaps.get("head"):
            heap[1] = f"{heaps['head']:.1f}"
        if heaps.get("base") and heaps.get("head"):
            grown = heaps["head"] / heaps["base"]
            heap = [f"{heaps['base']:.1f}", heap[1], f"{grown:.2f}"]
            if rise := counted_rise("heap", case, heaps["base"], heaps["head"], args.heap_budget, entries, commit):
                failed.append(rise)
        if ratio > args.budget:
            failed.append(f"{case}: {ratio:.2f}x the base's time")
        if over := rss_rise(case, peaks["base"], peaks["head"], args.rss_bound if w != 1 else SINGLE_RSS_BOUND):
            failed.append(over)
        same = digests["base"] == digests["head"]
        if commands["base"] != command:
            case = f"{case} (base: {commands['base'][:-len(command)]}…)"
        print(f"| {case} | {w} | {seconds['base']:.2f} | {seconds['head']:.2f} | {ratio:.2f} | "
              f"{peaks['base']:.0f} | {peaks['head']:.0f} | {rss:.2f} | {' | '.join(heap)} | "
              f"{allocations} | {'same' if same else 'moved'} |")
        # Peak RSS at W = 1 is graded beside the pinned W's (OR2); at W = 1 the row above is it.
        if w != 1:
            single = {side: measured(binary, commands[side], executable, 1)[1]
                      for side, executable in zip(("base", "head"), args.r2s)}
            grown = single["head"] / single["base"]
            if over := rss_rise(f"{case} at W = 1", single["base"], single["head"], SINGLE_RSS_BOUND):
                failed.append(over)
            print(f"| {case} | 1 | | | | {single['base']:.0f} | {single['head']:.0f} | {grown:.2f} | | | | | |")
        # A side that alone reaches the asked W is shown there, ungraded: no base shares its W.
        for side, executable, width in zip(("base", "head"), args.r2s, widths):
            if width != w:
                alone = measured(binary, commands[side], executable, width)
                print(f"| {case}: {side} alone, ungraded | {width} | {alone[0]:.2f} s | | | {alone[1]:.0f} MB "
                      f"| | | | | | | |")
    if over := session_held(held):
        failed.append(over)
    for line in failed:
        print(line, file=sys.stderr)
    if failed:
        sys.exit(1)


def qemu_plugin(qemu, workdir):
    """scripts/qemu_insns.c built against the header a `--enable-plugins` qemu installs beside its bin."""
    header = Path(qemu).resolve().parent.parent / "include" / "qemu-plugin.h"
    if not header.exists():
        sys.exit(f"{qemu} has no {header}: build qemu with --enable-plugins (D343)")
    plugin = Path(workdir) / "qemu_insns.so"
    subprocess.run(["cc", "-O2", "-Wall", "-Werror", "-shared", "-fPIC", f"-I{header.parent}",
                    str(ROOT / "scripts/qemu_insns.c"), "-o", str(plugin)], check=True)
    return plugin


def guest_instructions(qemu, plugin, binary, command, executable, workdir):
    """Every instruction one `r2s -q -c COMMAND BINARY` process retires at W = 1 under qemu-user, in
    COUNT_ENV."""
    out = Path(workdir) / "count"
    out.unlink(missing_ok=True)
    argv, _ = invocation(executable, binary, command, 1)
    done = subprocess.run([qemu, "-plugin", f"{plugin},out={out}", *argv],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(COUNT_ENV))
    if done.returncode != 0 or not out.exists():
        sys.exit(f"{binary.name}: `{command}` under qemu exited {done.returncode}; no count")
    return int(out.read_text())


def base_commit(args):
    """The base commit a cause line must name, or None, when no line binds (D439)."""
    if args.base_commit and not COMMIT.match(args.base_commit):
        sys.exit(f"--base-commit {args.base_commit}: not a full 40-digit commit")
    return args.base_commit


def count_cases(args):
    """Whole-process guest instructions of base, head and base again per counted case; a rise past
    the budget fails unless a cause line names the base commit (D343, D401, D439)."""
    failed, entries = [], causes(args.causes)
    commit = base_commit(args)
    print("| r2s | sha256 |\n|---|---|")
    for side, executable in zip(("base", "head"), args.r2s):
        print(f"| {side} | {hashlib.sha256(Path(executable).read_bytes()).hexdigest()} |")
    print("\n| case | base | head | ratio | base again | base difference |\n|---|---|---|---|---|---|")
    with tempfile.TemporaryDirectory() as workdir:
        plugin = qemu_plugin(args.qemu, workdir)
        for name, command in selected(COUNTED, args.only, args.skip):
            case = f"{name} {command}"
            binary = Path(args.bins) / name
            if not binary.exists():
                failed.append(f"{case}: no {binary}; every counted case runs")
                continue
            twin = twinned(case, command, entries, commit)
            sides = ((args.r2s[0], twin), (args.r2s[1], command), (args.r2s[0], twin))
            base, head, again = (statistics.median_low(
                guest_instructions(args.qemu, plugin, binary, run, executable, workdir)
                for _ in range(args.runs)) for executable, run in sides)
            label = case if twin == command else f"{case} (base: {twin[:-len(command)]}…)"
            print(f"| {label} | {base:,} | {head:,} | {printed_ratio(base, head)} | {again:,} | {again - base:+,} |",
                  flush=True)
            if rise := counted_rise("instructions", case, base, head, args.budget, entries, commit):
                failed.append(rise)
    for line in failed:
        print(line, file=sys.stderr)
    if failed:
        sys.exit(1)


STATS = ROOT / "scripts/stats_baseline.txt"
STAT = re.compile(r"^r2s: stats: (\S+) (\d+)$", re.MULTILINE)
SCAN_SITE = re.compile(r"^r2s: scans at (\S+) (\d+)$", re.MULTILINE)


def printed_stats(stderr):
    """The counts an `R2S_STATS=1` process printed (crates/r2s/src/main.rs `report_stats`), by name:
    every reader of them reads them here (D768)."""
    return {name: int(count) for name, count in STAT.findall(stderr)}


def printed_scan_sites(stderr):
    """The element visits a `work-meter` build's `R2S_STATS=1` process printed by call site (D417)."""
    return {site: int(count) for site, count in SCAN_SITE.findall(stderr)}


def stats_of(binary, command, executable, threads=1):
    """The engine's work counts one `R2S_STATS=1 r2s -q -c COMMAND BINARY` at W = `threads` prints,
    by name."""
    argv, _ = invocation(executable, binary, command, threads)
    done = subprocess.run(argv, capture_output=True, text=True, errors="replace",
                          env={**os.environ, "R2S_STATS": "1"})
    found = printed_stats(done.stderr)
    if done.returncode != 0 or not found:
        sys.exit(f"{binary.name}: `{command}` exited {done.returncode} and printed {len(found)} stats")
    return found


def stats_lines(path=STATS):
    """The baseline's `case | stat | count` lines, by (case, stat)."""
    held = {}
    for line in Path(path).read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            case, stat, count = line.rsplit(" | ", 2)
            held[(case, stat)] = int(count)
    return held


# Stats a sound engine holds at 0 in every case, whatever the baseline says: no bless moves them.
ZERO = ("defects", "arity_unwitnessed", "unwalked", "arity_uncontained")
# A1's witness, which only a `ci`-profile build runs and prints (D743).
WITNESS = ("arity_contained", "arity_uncontained", "arity_vacuous", "arity_unchecked")
NO_WITNESS = "this build runs no A1 witness (D743): build r2s with `--profile ci`"


def stats_nonzero(measured):
    """Every (case, stat) of ZERO that counted anything (D694: the one arity rule's witness)."""
    return [f"{case}: {stat} {count}, held at 0" for (case, stat), count in sorted(measured.items())
            if stat in ZERO and count != 0]


def stats_moves(held, measured):
    """Every (case, stat) whose count differs from the baseline's, either way: a rise is a cost the
    change must name, a fall a baseline to lower with it (zero tolerance, D403)."""
    return [f"{case}: {stat} {held.get((case, stat), 'absent')} -> {measured.get((case, stat), 'absent')}"
            for case, stat in sorted(set(held) | set(measured))
            if held.get((case, stat)) != measured.get((case, stat))]


def stats_cases(args):
    """Each timed case's engine work counts against scripts/stats_baseline.txt, held exactly at every
    W asked: W changes no count (doc/adr-cold-closure.md, invariant 3)."""
    by_width = collections.defaultdict(dict)
    for name, command, *label in TIMED:
        case = f"{name} {label[0] if label else command}"
        binary = Path(args.bins) / name
        if not binary.exists():
            sys.exit(f"{case}: no {binary}; every case runs")
        reached = {threads: invocation(args.r2s, binary, "", threads)[1] for threads in args.threads}
        if collapsed := sorted(asked for asked, w in reached.items() if asked != w):
            print(f"{case}: this build states no {THREADS}, so W = {collapsed} is counted at W = 1", flush=True)
        for w in sorted(set(reached.values())):
            counted = stats_of(binary, command, args.r2s, w)
            if args.witness and not any(stat in WITNESS for stat in counted):
                sys.exit(f"stats --witness: {NO_WITNESS}")
            by_width[w].update(((case, stat), count) for stat, count in counted.items())
            print(f"{case} (W = {w}): " + ", ".join(f"{stat} {count}" for stat, count in counted.items()),
                  flush=True)
    measured = by_width[min(by_width)]
    witnessed = any(stat in WITNESS for _, stat in measured)
    if not witnessed:
        print(f"{NO_WITNESS}; its counts are not held", flush=True)
    nonzero = [f"W = {w}: {line}" for w, counts in sorted(by_width.items()) for line in stats_nonzero(counts)]
    for line in nonzero:
        print(line, file=sys.stderr)
    if nonzero:
        sys.exit(1)
    if args.bless:
        if not witnessed:
            sys.exit(f"stats --bless: {NO_WITNESS}")
        header = ("# R2S_STATS=1 counts per census.py TIMED case, held exactly by `census.py stats` (ROADMAP D403).\n"
                  "# A move either way fails; rewrite with `census.py stats --bless` and name the cause.\n"
                  "# Release work only: a release and a `ci`-profile build print the same counts, but for\n"
                  "# A1's witness (arity_contained, _uncontained, _vacuous, _unchecked), which only a `ci` build\n"
                  "# prints (D743, D768).\n")
        Path(args.baseline).write_text(header + "".join(
            f"{case} | {stat} | {count}\n" for (case, stat), count in sorted(measured.items())))
        return
    held = stats_lines(args.baseline)
    held = {key: count for key, count in held.items() if witnessed or key[1] not in WITNESS}
    moves = [f"W = {w}: {line}" for w, counts in sorted(by_width.items()) for line in stats_moves(held, counts)]
    for line in moves:
        print(line, file=sys.stderr)
    if moves:
        sys.exit(1)


def is_elf(path):
    """Whether `path` starts with ELF's magic: a shared object's `.so.6` suffix and a missing exec bit
    decide nothing."""
    try:
        with open(path, "rb") as file:
            return file.read(4) == b"\x7fELF"
    except OSError:
        return False


def binaries_in(paths):
    """Each path, a directory read as its ELF files recursively; the corpus where none."""
    found = []
    for path in map(Path, paths):
        inside = sorted(path.rglob("*")) if path.is_dir() else [path]
        found.extend(p for p in inside if p.is_file() and is_elf(p))
    return found if paths else corpus()


UNDECODED = re.compile(r"^r2s: this build decodes no .*$", re.MULTILINE)
PANIC = re.compile(r"^thread .* panicked at (\S+?):?$", re.MULTILINE)


def contained(binary, executable):
    """A1's containment over `afi` of every function in one session: the settled rows checked, failed
    and vacuous as the engine counts them, each function `afl` lists with whether a row was checked
    for it, the trace line naming each failure, and each panic or failed session; `None` for an
    architecture the build decodes no code for."""
    listing = r2s(binary, "afl", executable)
    if UNDECODED.search(listing):
        return None
    functions = [line.split()[0] for line in listing.splitlines() if line.startswith("0x")]
    # One command a line on stdin: a libc's `afi` of every function is past one argument's limit.
    try:
        argv, _ = invocation(executable, binary, "aa", 1)
    except Refused as refused:
        return 0, 0, [(f, "no row") for f in functions], [], 0, [refused.reason]
    argv = [arg for arg in argv if arg not in ("-c", "aa")]
    script = "".join(f"{command}\n" for command in ["aa", *(f"afi @ {f}" for f in functions), "q"])
    # Only the containment rows are traced: every predicate's trace runs to gigabytes on a libc.
    done = subprocess.run(argv, input=script, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                          text=True, errors="replace", env={**os.environ, "R2S_STATS": "1",
                                                            "R2DEC_TRACE_REFUSAL": "arity-containment"})
    counted = printed_stats(done.stderr)
    broken = [f"panicked at {at}" for at in PANIC.findall(done.stderr)]
    if done.returncode != 0 or not counted:
        broken.append(f"`aa; afi` of every function exited {done.returncode} and printed no stats")
        return 0, 0, [(f, "no row") for f in functions], [], 0, broken
    if missing := [stat for stat in WITNESS if stat not in counted]:
        sys.exit(f"{binary.name}: prints no {', '.join(missing)}: {NO_WITNESS}")
    # The trace names entries for the listing alone: every count, so every verdict, is the engine's (D768).
    traced = [line.split(": ", 1)[-1] for line in done.stderr.splitlines() if "arity-containment" in line]
    def entries(suffix):
        return {int(line.split(":")[0], 16) for line in traced if line.endswith(suffix)}
    checked, declared = entries(": checked"), entries(": unchecked, no recovered skeleton")
    named = [line for line in traced if "not in may-read" in line]
    marked = {f: "checked" if int(f, 16) in checked else "no skeleton" if int(f, 16) in declared else "no row"
              for f in functions}
    rows, failed, vacuous = counted["arity_contained"], counted["arity_uncontained"], counted["arity_vacuous"]
    return rows, failed, list(marked.items()), named, vacuous, broken


def witness_runs(binaries, executable):
    """Whether the build prints A1's witness counts, read off the first binary whose listing prints
    any count: a release build prints none (D743)."""
    for binary in binaries:
        try:
            argv, _ = invocation(executable, binary, "afl", 1)
        except Refused:
            continue
        done = subprocess.run(argv, capture_output=True, text=True, errors="replace",
                              env={**os.environ, "R2S_STATS": "1"})
        counted = printed_stats(done.stderr)
        if done.returncode == 0 and counted:
            return WITNESS[0] in counted
    sys.exit("contain: no binary this build decodes")


def contain(args):
    """A1 on every settled row of each binary (doc/adr-cold-closure.md, "D730 as built"); the functions
    with no row are counted, and listed with --unchecked."""
    binaries = binaries_in(args.binaries)
    if not binaries:
        sys.exit("contain: no binary")
    # A listing prints the witness counts where the build runs it: refuse before any session (D743).
    if not witness_runs(binaries, args.r2s):
        sys.exit(f"contain: {NO_WITNESS}")
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        results = list(pool.map(lambda binary: contained(binary, args.r2s), binaries))
    checked = failed = vacuous = 0
    marks = collections.Counter()
    broken = []
    undecoded = sum(result is None for result in results)
    for binary, result in zip(binaries, results):
        if result is None:
            continue
        rows, uncontained, listed, named, empty, panics = result
        checked, failed, vacuous = checked + rows, failed + uncontained, vacuous + empty
        marks.update(mark for _, mark in listed)
        broken.extend(f"{binary}: {panic}" for panic in panics)
        if uncontained:
            print(f"{binary}: {uncontained} of {rows} settled rows miss a slot read raw")
            print("".join(f"  {line}\n" for line in named), end="")
        for mark in ("no skeleton", "no row"):
            if args.unchecked and (missing := [f for f, had in listed if had == mark]):
                print(f"{binary}: {mark}: {' '.join(missing)}")
    print("".join(f"{line}\n" for line in broken), end="")
    print(f"contain: {checked} settled rows ({vacuous} vacuous: nothing witnessed or every slot readable), "
          f"{marks['checked']} of {sum(marks.values())} functions checked ({marks['no skeleton']} with no "
          f"recovered skeleton, {marks['no row']} with no row) over {len(binaries) - undecoded} binaries, "
          f"{failed} miss a slot read raw or handed on; {len(broken)} panics or failed sessions; "
          f"{undecoded} binaries of an architecture this build decodes no code for")
    if failed or broken:
        sys.exit(1)


def retired(binary, command, executable):
    """User-space instructions retired, CPU milliseconds and peak RSS in MB of one run at W = 1
    that exited cleanly; `perf` is Linux's."""
    argv, _ = invocation(executable, binary, command, 1)
    with tempfile.NamedTemporaryFile() as counts:
        child = subprocess.Popen(["perf", "stat", "-x,", "-e", "instructions:u,task-clock",
                                  "-o", counts.name, *argv],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # wait4 reports the largest resident set among the child and what it reaped.
        _, status, usage = os.wait4(child.pid, 0)
        text = Path(counts.name).read_text()
    if os.waitstatus_to_exitcode(status) != 0:
        sys.exit(f"{binary.name}: `{command}` exited {os.waitstatus_to_exitcode(status)}; no row")
    counted = {line.split(",")[2].split(":")[0]: float(line.split(",")[0])
               for line in text.splitlines() if line.count(",") >= 2 and line.split(",")[0][:1].isdigit()}
    if "instructions" not in counted or "task-clock" not in counted:
        sys.exit(f"perf counted no instructions or task-clock: {text.strip()[:200]}")
    return int(counted["instructions"]), counted["task-clock"], usage.ru_maxrss / 1024


def instruction_counts(binary, executable):
    """Each function's instruction count, by address, from `afi` in batches of 256."""
    listing = r2s(binary, "afl", executable)
    addresses = [line.split()[0] for line in listing.splitlines() if line.startswith("0x")]
    found = {}
    for start in range(0, len(addresses), 256):
        text = r2s(binary, "; ".join(f"afi @ {a}" for a in addresses[start:start + 256]), executable)
        found.update((int(a, 16), int(n)) for a, n in INFO.findall(text))
    return found


def fit(points):
    """Least squares of log y on log x: the slope and R squared."""
    xs = [math.log(x) for x, _ in points]
    ys = [math.log(y) for _, y in points]
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    syy = sum((y - my) ** 2 for y in ys)
    return sxy / sxx, (sxy * sxy) / (sxx * syy) if syy else 1.0


def evenly(rows, count):
    """`count` rows evenly spaced by instruction count, so a fit sees the whole range."""
    by_size = sorted(rows, key=lambda row: (row[1], row[0]))
    if len(by_size) <= count or count < 2:
        return sorted(rows)
    step = (len(by_size) - 1) / (count - 1)
    return sorted({by_size[round(i * step)] for i in range(count)})


def exponent(args):
    rows = []
    for binary in map(Path, args.binaries):
        large = [row for row in instruction_counts(binary, args.r2s).items() if row[1] >= args.min_instructions]
        print(f"{binary.name}: {len(large)} functions of {args.min_instructions}+ instructions", flush=True)
        if not large:
            continue
        base_cost, base_ms, base_peak = retired(binary, "afl", args.r2s)
        for address, count in evenly(large, args.sample):
            cost, ms, peak = retired(binary, f"afl; pdd @ {address:#x}", args.r2s)
            row = (count, max(cost - base_cost, 1), max(ms - base_ms, 0.1), peak - base_peak)
            rows.append((binary.name, address, *row))
            print(f"  {address:#x} {count} {row[1] / 1e6:.1f}M {row[2]:.0f}ms {row[3]:.0f}MB", flush=True)
    if args.out:
        Path(args.out).write_text("".join(f"{b}\t{a:#x}\t{n}\t{c}\t{t:.1f}\t{p:.1f}\n"
                                          for b, a, n, c, t, p in rows))
    if len(rows) < 3:
        sys.exit("fewer than three functions: no fit")
    over = []
    for label, column in (("instructions retired", 3), ("CPU time", 4), ("peak RSS above afl's", 5)):
        points = [(row[2], row[column]) for row in rows if row[column] > (1 if column == 5 else 0)]
        if len(points) < 3:
            continue
        slope, r2 = fit(points)
        print(f"{label}: instructions^{slope:.2f} (R^2 {r2:.2f}) over {len(points)} functions")
        if args.max_exponent is not None and slope > args.max_exponent:
            over.append(f"{label} grows as instructions^{slope:.2f}, above {args.max_exponent}")
    for line in over:
        print(line, file=sys.stderr)
    if over:
        sys.exit(1)


def heap_sites(profile):
    """Bytes live at a dhat profile's global peak, by the first two frames the project owns."""
    frames = profile["ftbl"]
    sites = collections.Counter()
    for point in profile["pps"]:
        if not point["gb"]:
            continue
        own = [frames[i].split(": ", 1)[-1] for i in point["fs"]
               if frames[i] != "[root]" and not LIBRARY_FRAME.search(frames[i])]
        sites[" <- ".join(own[:2]) or "?"] += point["gb"]
    return sites


def heap(args):
    runs = []
    for spec in args.profiles:
        size, _, path = spec.rpartition("=")
        runs.append((int(size) if size else None, heap_sites(json.loads(Path(path).read_text()))))
    print("heap peak MB: " + "  ".join(f"{sum(sites.values()) / 1e6:.1f}" for _, sites in runs))
    total = collections.Counter()
    for _, sites in runs:
        total.update(sites)
    for site, _ in total.most_common(args.top):
        points = [(size, sites[site]) for size, sites in runs if size and sites.get(site)]
        growth = f"{fit(points)[0]:5.2f}" if len({size for size, _ in points}) >= 2 else "    -"
        cells = " ".join(f"{sites.get(site, 0) / 1e6:7.2f}" for _, sites in runs)
        print(f"{growth} {cells}  {' <- '.join(frame[:70] for frame in site.split(' <- '))}")


WRITE_ORDERS = ("natural", "o1", "o2", "o3")
RESIDUAL_CALL = re.compile(r"(r2sleigh_residual_\w+)\(\d+(?=[),])")
TRAILING_COMMENT = re.compile(r"\s*/\*.*?\*/\s*$")
LABEL = re.compile(r"^\w+:(\s*;)?$")
CONTROL = ("goto ", "continue;", "break;", "if (", "} else", "else", "for (", "while (", "} while (", "do {",
           "switch (", "case ", "default:", "/*")


def never_assigned(record):
    """The names the verdict states were never assigned."""
    unassigned = (record.get("verdict") or {}).get("unassigned") or []
    return sorted(read["name"] for read in unassigned if read["cause"] == "never-assigned")


def leaf_statements(code):
    """The set of statement lines of a rendering, apart from its control (a label, a jump, a brace) and
    the numbering of its residual sites: what no block write order may change. A set, since a tail is
    written once per jump to it."""
    leaves = set()
    for line in code.splitlines():
        line = line.strip()
        without_comment = TRAILING_COMMENT.sub("", line)
        if not without_comment.endswith(";") or line.startswith(CONTROL) or LABEL.match(line):
            continue
        leaves.add(RESIDUAL_CALL.sub(r"\1(N", line))
    return sorted(leaves)


def fingerprint(record):
    """What a rendering says that no write order may change: the ledger's columns, the values read as
    never assigned, the residual sites by (instruction address, cause, gap kind, callee, reason), the
    names it declares and links, and its leaf statements. A refused function has one too, its refusal
    (the kind and the reason, which counts the obligations and names the first unaccounted one) and
    its ledger, since a verdict can move inside a refusal (ROADMAP D68)."""
    refused = record.get("refused")
    addrs = {line["line"]: sorted(line["addrs"]) for line in record["lines"]}
    return {
        "refusal": json.dumps(refused, sort_keys=True) if refused else None,
        "proof": record["proof"],
        "never_assigned": never_assigned(record),
        "sites": sorted(json.dumps([addrs.get(site["line"], []), site["cause"], site["gap"], site["callee"],
                                    site["reason"], site["type"]]) for site in record["residuals"]),
        "variables": sorted(json.dumps(variable, sort_keys=True) for variable in record["variables"]),
        "links": sorted(json.dumps(link, sort_keys=True) for link in record["links"]),
        "statements": leaf_statements(record["code"]),
    }


ASSIGNMENT = re.compile(r"^(\S+) = (.*);$")


def selection_only(natural, mutant):
    """Whether two leaf-statement sets differ only where the structurer's selection pass chose differently:
    each variable they disagree on is assigned on both sides, and a conditional expression is one of the
    assignments (`if (c) x = a; else x = b;` against `x = c ? a : b;`). That pass reads the layout, so it is
    no verdict of D2's; any other difference is."""
    only = [line for line in set(natural) ^ set(mutant)]
    targets = collections.defaultdict(lambda: [0, 0, False])
    for line in only:
        found = ASSIGNMENT.match(line)
        if not found:
            return False
        side = targets[found[1]]
        side[0 if line in natural else 1] += 1
        side[2] |= " ? " in found[2]
    return all(n and m and ternary for n, m, ternary in targets.values())


def verdict_moves(natural, mutant):
    """The parts of two fingerprints that differ, and how the pair is refused (`None` where both or
    neither are). A function without an answer on a side (a crash) has no fingerprint. A difference in
    the statements that only the selection pass explains is no move (`selection_only`)."""
    if natural is None or mutant is None:
        return ([], "refused only under the mutant" if natural is not None else
                "refused only at natural" if mutant is not None else None)
    if bool(natural["refusal"]) != bool(mutant["refusal"]):
        return ([], "refused only under the mutant" if mutant["refusal"] else "refused only at natural")
    moved = [part for part in natural if natural[part] != mutant[part]]
    if "statements" in moved and selection_only(natural["statements"], mutant["statements"]):
        moved.remove("statements")
    return moved, None


def order_answers(args, order, binary):
    """`{address: (fingerprint or refusal, code hash)}` for every function of `binary` under `order`."""
    sys.path.insert(0, str(ROOT / "tests" / "equiv"))
    import r2s_batch

    # `aflj` names by flag spelling, which `asm.demangle` leaves alone (D574).
    listing = r2s(binary, "aa; aflj", args.r2s)
    rows = json.loads(listing[listing.index("["):listing.rindex("]") + 1])
    addresses = [row["addr"] for row in rows if not row["name"].startswith(("sym.imp", "sym._"))]
    env = {**os.environ, "R2SLEIGH_WRITE_ORDER": order}
    report = r2s_batch.run_batch(args.r2s, binary, addresses, function_timeout=120, startup_timeout=600, env=env)
    answers = {}
    for answer in report.answers:
        if answer.ok:
            record = answer.record
            answers[hex(answer.address)] = {"fingerprint": fingerprint(record),
                                            "text": hashlib.sha256(record["code"].encode()).hexdigest()}
        else:
            answers[hex(answer.address)] = {"fingerprint": None, "text": None, "cause": (answer.cause or "")[:120]}
    return answers


def orders(args):
    """Every function under each write order, against natural: its verdicts must not move, and the order
    must (a knob that moves no text proves nothing)."""
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    binaries = [Path(b) for b in args.binaries]
    results = {}
    for order in WRITE_ORDERS:
        cached = out / f"{order}.json"
        if args.reuse and cached.exists():
            results[order] = json.loads(cached.read_text())
            continue
        with concurrent.futures.ThreadPoolExecutor(min(3, len(binaries))) as pool:
            done = list(pool.map(lambda binary: order_answers(args, order, binary), binaries))
        results[order] = {binary.name: answers for binary, answers in zip(binaries, done)}
        cached.write_text(json.dumps(results[order]))
    failed = False
    total = sum(len(answers) for answers in results["natural"].values())
    print(f"orders: {total} functions in {', '.join(b.name for b in binaries)}")
    for order in WRITE_ORDERS[1:]:
        differ, live, selected, parity, shown = 0, 0, 0, collections.Counter(), []
        for name, natural in results["natural"].items():
            for address, was in natural.items():
                now = results[order][name].get(address, {"fingerprint": None, "text": None})
                moved, refusal = verdict_moves(was["fingerprint"], now["fingerprint"])
                live += was["text"] != now["text"]
                if was["fingerprint"] and now["fingerprint"] and not moved:
                    selected += was["fingerprint"]["statements"] != now["fingerprint"]["statements"]
                if refusal:
                    parity[refusal] += 1
                if moved or refusal:
                    differ += 1
                    shown.append(f"  {name} {address}: {', '.join(moved) or refusal}")
        print(f"{order}: {differ} differ, {live} change text, {selected} differ only in a selection, {dict(parity)}")
        print("\n".join(shown[:args.show]))
        failed |= differ > 0 or live < args.min_live
    if failed:
        sys.exit(1)


def carrier_count(record):
    """The locals a `pddj` record declares at no stack offset (D470's base)."""
    return sum(1 for v in record.get("variables") or [] if v.get("kind") == "local" and v.get("location") == "carrier")


def carriers(args):
    functions, declared = 0, 0
    for directory in args.dirs:
        for path in sorted(Path(directory).glob("*.json")):
            for record in json.loads(path.read_text()).values():
                functions += 1
                declared += carrier_count(record)
    print(f"carriers: {declared} carrier locals declared over {functions} functions")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("run")
    p.add_argument("--r2s", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("binaries", nargs="*")
    p.set_defaults(func=run)
    p = sub.add_parser("golden")
    p.add_argument("--r2s", required=True)
    p.set_defaults(func=golden)
    p = sub.add_parser("diff")
    p.add_argument("base")
    p.add_argument("head")
    p.add_argument("--report")
    p.set_defaults(func=diff)
    p = sub.add_parser("sites")
    p.add_argument("dir")
    p.set_defaults(func=sites)
    p = sub.add_parser("counters")
    p.add_argument("--r2s", required=True)
    p.add_argument("--counters", default=COUNTERS)
    p.add_argument("--bless", action="store_true")
    p.add_argument("binaries", nargs="*")
    p.set_defaults(func=counters)
    p = sub.add_parser("floors")
    p.add_argument("--r2s", required=True)
    p.add_argument("--bins", required=True)
    p.add_argument("--table", default=FLOORS)
    p.add_argument("--bless", action="store_true")
    p.set_defaults(func=floors)
    p = sub.add_parser("contain")
    p.add_argument("--r2s", required=True)
    p.add_argument("--unchecked", action="store_true")
    p.add_argument("binaries", nargs="*")
    p.set_defaults(func=contain)
    p = sub.add_parser("time")
    p.add_argument("--r2s", action="append", required=True)
    p.add_argument("--bins", required=True)
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--budget", type=float, default=1.25)
    p.add_argument("--rss-bound", type=float, default=RSS_BOUND, help="peak RSS's bound at the pinned W")
    p.add_argument("--threads", type=int, default=PINNED_W, help="the W wall and peak RSS are read at")
    p.add_argument("--count-r2s", action="append")
    p.add_argument("--alloc-budget", type=float, default=1.02)
    p.add_argument("--heap-budget", type=float, default=1.05)
    p.add_argument("--causes", default=str(CAUSES))
    p.add_argument("--base-commit")
    p.add_argument("--only", action="append", help="time only this binary's cases; repeatable")
    p.set_defaults(func=time_cases)
    p = sub.add_parser("count")
    p.add_argument("--r2s", action="append", required=True)
    p.add_argument("--qemu", required=True)
    p.add_argument("--bins", required=True)
    p.add_argument("--runs", type=int, default=1)
    p.add_argument("--budget", type=float, default=1.01)
    p.add_argument("--causes", default=str(CAUSES))
    p.add_argument("--base-commit")
    p.add_argument("--only", action="append", help="count only this binary's cases; repeatable")
    p.add_argument("--skip", action="append", help="count no case of this binary; repeatable")
    p.set_defaults(func=count_cases)
    p = sub.add_parser("stats")
    p.add_argument("--r2s", required=True)
    p.add_argument("--bins", required=True)
    p.add_argument("--baseline", default=str(STATS))
    p.add_argument("--bless", action="store_true")
    p.add_argument("--witness", action="store_true", help="refuse a build that prints no A1 count (D743)")
    p.add_argument("--threads", type=int, action="append", help="each W the counts are held at; 1 by default")
    p.set_defaults(func=stats_cases)
    p = sub.add_parser("exponent")
    p.add_argument("--r2s", required=True)
    p.add_argument("--min-instructions", type=int, default=300)
    p.add_argument("--sample", type=int, default=40)
    p.add_argument("--max-exponent", type=float)
    p.add_argument("--out")
    p.add_argument("binaries", nargs="+")
    p.set_defaults(func=exponent)
    p = sub.add_parser("orders")
    p.add_argument("--r2s", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--reuse", action="store_true", help="read an order's answers from OUT where it has them")
    p.add_argument("--min-live", type=int, default=50, help="the fewest functions each order must change the text of")
    p.add_argument("--show", type=int, default=20)
    p.add_argument("binaries", nargs="+")
    p.set_defaults(func=orders)
    p = sub.add_parser("carriers")
    p.add_argument("dirs", nargs="+")
    p.set_defaults(func=carriers)
    p = sub.add_parser("heap")
    p.add_argument("--top", type=int, default=30)
    p.add_argument("profiles", nargs="+")
    p.set_defaults(func=heap)
    args = parser.parse_args()
    if args.command == "stats":
        args.threads = args.threads or [1]
    if args.command in ("time", "count") and len(args.r2s) != 2:
        parser.error(f"{args.command} takes --r2s twice: base, then head")
    if args.command == "time" and args.count_r2s and len(args.count_r2s) != 2:
        parser.error("time takes --count-r2s twice: base, then head")
    args.func(args)


if __name__ == "__main__":
    main()
