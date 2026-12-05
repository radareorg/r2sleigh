#!/usr/bin/env python3
"""The scaling bench (ROADMAP D404): how `aa; pdd` of one generated function grows along each dimension.

  scaling.py [--r2s R2S] [--meter R2S] [--n N] [--budget R] [--only DIM] [--out DIR]

Each dimension generates the same function at sizes 0, N and 2N (N its own in `N_OF`, else 64, or
`--n` for all), builds it with `cc`, and counts
`r2s -q -c "aa; pdd @ f"` under callgrind. The size-0 count is the fixed cost (startup, the
Sleigh load, the rest of the binary), so a linear pass reads (Ir(2N) - Ir(0)) / (Ir(N) - Ir(0)) = 2
and a quadratic one 4; the budget is 2.3. A dimension another row owns that fails today is held
in OPEN: it fails until that row lands, and then once it passes; a meter hold also fails above
the growth it pins.

`--meter` grades a `work-meter` build the same way by its element visits (`r2s: stats: scans`,
D417) at `--meter-n`: P whole passes visit P*n elements and a rescan adds n^2, so the count is
exact where Ir is noisy, and cheap enough to run at sizes where n^2 outgrows P*n. A failing
dimension names each call site whose own visits more than triple from N to 2N.
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

BUDGET = 2.3
# A dimension graded past N = 64: a superlinear term with a small constant passes there (D693's
# reaching walks read 2.07 at 64 and 2.42 at 512 in one block; D457's 2.26 at 64, 2.44 at 128).
N_OF = {"calls_in_one_block": 256, "calls_across_blocks": 128, "rmw_round_trips": 128}
# Element visits at METER_N: a linear pass reads 2 exactly but for its constant terms (D417).
SCAN_BUDGET = 2.05
METER_N = 512
# A site whose own visits more than triple from N to 2N grows faster than n^1.58.
SITE_GROWTH = 3.0
# A dimension that fails today: the row that owns its cost, and the growth it is held at or None.
# It fails once within budget (delete the entry) and, where held, above HELD_SLACK over its growth.
# rmw_round_trips: memory SSA asks every held location per access, Ir 2.435 at N = 128 (D457).
OPEN = {"rmw_round_trips": ("D457", None)}
# Element visits are exact, so a meter hold pins its growth: a new superlinear term fails even in
# a file its row owns. unproven_returns: a `FunctionLiveOut::compute` walk per return (D443).
SCAN_OPEN = {"unproven_returns": ("D443", 2.192)}
HELD_SLACK = 0.01
# The files whose superlinear sites each open row owns, each walk counted at the code that asked
# for it; a site elsewhere fails in any dimension.
OPEN_SITES = {"D443": ("crates/r2ssa/src/recover_interface.rs",)}
START = "_start:\n    call f\n    mov $60, %eax\n    xor %edi, %edi\n    syscall\n"


def calls_in_one_block(n):
    """n calls to one walked callee in one block: a per-call scan of the block is O(n^2) (1cd65fdcc)."""
    body = "".join(f"    mov ${i}, %edi\n    call g\n" for i in range(n))
    return "s", f".text\n.globl _start\n{START}g:\n    ret\nf:\n    push %rbx\n{body}    pop %rbx\n    ret\n"


def calls_across_blocks(n):
    """n calls to one walked callee, each closing a block a branch joins after it: a walk per call
    back through every earlier block is O(n^2) (D693)."""
    body = "".join(f"    mov ${i}, %edi\n    call g\n    cmp ${i}, %esi\n    je .L{i}\n    nop\n.L{i}:\n"
                   for i in range(n))
    return "s", f".text\n.globl _start\n{START}g:\n    ret\nf:\n    push %rbx\n{body}    pop %rbx\n    ret\n"


def unproven_returns(n):
    """n returns whose stack pointer a dynamic adjust leaves unproven: a per-return walk of the
    function is O(n * (I + B)) (c67924d1a)."""
    tests = "".join(f"    cmp ${i}, %edi\n    je .Lr{i}\n" for i in range(n))
    arms = "".join(f".Lr{i}:\n    mov ${i}, %eax\n    add %rsi, %rsp\n    ret\n" for i in range(n))
    return "s", f".text\n.globl _start\n{START}f:\n{tests}    xor %eax, %eax\n    ret\n{arms}"


def struct_parameter_accesses(n):
    """n declared struct-pointer parameters, each read once: grouping accesses per parameter by a
    rescan is O(params * accesses) (adee2bc73)."""
    params = ", ".join(f"struct s *p{i}" for i in range(max(n, 1)))
    reads = " + ".join(f"p{i}->m{i % 4}" for i in range(n)) or "0"
    args = ", ".join("&v" for _ in range(max(n, 1)))
    return "c", (f"struct s {{ long m0, m1, m2, m3; }};\n"
                 f"__attribute__((noipa)) long f({params}) {{ return {reads}; }}\n"
                 f"int main(void) {{ struct s v = {{0}}; return (int)f({args}); }}\n")


def halting_calls(n):
    """n calls to a stub that halts on one argument value: a walker per call is O(n * body) (604ce3cb7)."""
    calls = "".join(f"    error(0, 0, \"%d\", {i});\n" for i in range(n))
    return "c", (f"#include <error.h>\n__attribute__((noipa)) void f(void) {{\n{calls}}}\n"
                 "int main(void) { f(); return 0; }\n")


def escaped_locals(n):
    """n locals whose addresses an unknown call takes, each read after: a scan of every opaque point
    per read is O(n^2) (D397, close_upward)."""
    decls = "".join(f"    long x{i} = {i};\n    g(&x{i});\n" for i in range(n))
    total = " + ".join(f"x{i}" for i in range(n)) or "0"
    return "c", (f"__attribute__((noipa)) void g(long *p) {{ (void)p; }}\n"
                 f"__attribute__((noipa)) long f(void) {{\n{decls}    return {total};\n}}\n"
                 "int main(void) { return (int)f(); }\n")


def rmw_round_trips(n):
    """n slots of a frame whose address a call takes, each `or $0` in place: a scan of every round
    trip per access is O(A * T), with T = n (D452)."""
    frame = 8 * (n + 1)
    body = "".join(f"    orq $0, {8 * i}(%rsp)\n" for i in range(n))
    return "s", (f".text\n.globl _start\n{START}g:\n    ret\nf:\n    push %rbx\n    sub ${frame}, %rsp\n"
                 f"    mov %rsp, %rdi\n    call g\n{body}    xor %eax, %eax\n    add ${frame}, %rsp\n"
                 f"    pop %rbx\n    ret\n")


DIMENSIONS = {
    "calls_in_one_block": calls_in_one_block,
    "calls_across_blocks": calls_across_blocks,
    "unproven_returns": unproven_returns,
    "struct_parameter_accesses": struct_parameter_accesses,
    "halting_calls": halting_calls,
    "escaped_locals": escaped_locals,
    "rmw_round_trips": rmw_round_trips,
}


def build(kind, source, out):
    """The generated function as a linked x86-64 ELF at `out`."""
    path = out.with_suffix("." + kind)
    path.write_text(source)
    flags = ["-nostdlib", "-static", "-no-pie"] if kind == "s" else ["-O1", "-g", "-fno-inline", "-no-pie"]
    subprocess.run(["cc", *flags, str(path), "-o", str(out)], check=True)
    symbols = subprocess.run(["nm", str(out)], capture_output=True, text=True, check=True).stdout
    address = re.search(r"^([0-9a-f]+) [Tt] f$", symbols, re.MULTILINE)
    if not address:
        sys.exit(f"{out}: no symbol f")
    return f"0x{int(address.group(1), 16):x}"


def instructions(r2s, binary, address, work):
    """Instructions callgrind counts for one `aa; pdd @ address` process."""
    out = Path(work) / "callgrind.out"
    done = subprocess.run(["valgrind", "--tool=callgrind", f"--callgrind-out-file={out}", r2s, "-q", "-c",
                           f"aa; pdd @ {address}", str(binary)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if done.returncode:
        sys.stderr.write(done.stderr)
        done.check_returncode()
    totals = re.search(r"^(?:summary|totals): (\d+)", out.read_text(), re.MULTILINE)
    if not totals:
        sys.exit(f"{out}: no totals line")
    return int(totals.group(1))


def scans(r2s, binary, address):
    """Element visits a `work-meter` build counts for one `aa; pdd @ address` process, in all and
    by call site."""
    done = subprocess.run([r2s, "-q", "-c", f"aa; pdd @ {address}", str(binary)],
                          env={**os.environ, "R2S_STATS": "1"}, capture_output=True, text=True)
    found = re.search(r"^r2s: stats: scans (\d+)$", done.stderr, re.MULTILINE)
    if done.returncode != 0 or not found:
        sys.exit(f"{binary}: exited {done.returncode} with no scans line; is {r2s} a work-meter build?")
    sites = {site: int(count) for site, count in
             re.findall(r"^r2s: scans at (\S+) (\d+)$", done.stderr, re.MULTILINE)}
    return int(found.group(1)), sites


def superlinear(n, fixed, one, two):
    """The sites whose visits beyond size 0 reach n at size N and more than triple at 2N."""
    grown = []
    for site in sorted(set(one) | set(two)):
        at_n = one.get(site, 0) - fixed.get(site, 0)
        at_2n = two.get(site, 0) - fixed.get(site, 0)
        if at_n >= n and at_2n > SITE_GROWTH * at_n:
            grown.append((site, f"{site} {at_n:,} to {at_2n:,} ({at_2n / at_n:.2f}x)"))
    return grown


def unowned(name, grown, open_rows=SCAN_OPEN, sites=OPEN_SITES):
    """Why each superlinear site of `name` fails: no open row of the dimension owns its file."""
    owned = sites.get(open_rows.get(name, (None, None))[0], ())
    return [f"{name}: {shown}; no open row owns it" for site, shown in grown
            if site.rsplit(":", 1)[0] not in owned]


def growth(fixed, one, two):
    """Ir(2N) over Ir(N), each less the size-0 run: 2 for a linear pass, 4 for a quadratic one."""
    if one <= fixed:
        return None
    return (two - fixed) / (one - fixed)


def verdict(name, ratio, budget, open_rows=OPEN):
    """Why the dimension fails, or None: over budget and not open, open and within it, or open and
    above the growth it is held at."""
    owner, held = open_rows.get(name, (None, None))
    if ratio is None:
        return f"{name}: size N cost no more than size 0; the generator does not reach the engine"
    if ratio > budget and owner is None:
        return f"{name}: grows {ratio:.2f}x from N to 2N, above {budget}"
    if ratio <= budget and owner is not None:
        return f"{name}: grows {ratio:.2f}x, within {budget}; delete its OPEN entry ({owner})"
    if held is not None and ratio > held + HELD_SLACK:
        return f"{name}: grows {ratio:.3f}x, above the {held} {owner} holds it at; a new superlinear term"
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--r2s", help="a build to count under callgrind")
    parser.add_argument("--meter", help="a work-meter build to count by element visits")
    parser.add_argument("--n", type=int)
    parser.add_argument("--meter-n", type=int, default=METER_N)
    parser.add_argument("--budget", type=float, default=BUDGET)
    parser.add_argument("--scan-budget", type=float, default=SCAN_BUDGET)
    parser.add_argument("--only", action="append", choices=sorted(DIMENSIONS))
    parser.add_argument("--out", help="keep the generated binaries here")
    args = parser.parse_args()
    if not (args.r2s or args.meter):
        parser.error("give --r2s, --meter or both")
    failed = []
    print("| dimension | count | size 0 | N | 2N | growth |\n|---|---|---|---|---|---|")
    with tempfile.TemporaryDirectory() as work:
        out = Path(args.out or work)
        out.mkdir(parents=True, exist_ok=True)

        def built(name, n):
            sizes = []
            for size in (0, n, 2 * n):
                binary = out / f"{name}-{size}"
                kind, source = DIMENSIONS[name](size)
                sizes.append((binary, build(kind, source, binary)))
            return sizes

        for name in args.only or DIMENSIONS:
            rows = []
            if args.r2s:
                n = args.n or N_OF.get(name, 64)
                counts = [instructions(args.r2s, binary, address, work) for binary, address in built(name, n)]
                rows.append(("Ir", counts, args.budget, OPEN, []))
            if args.meter:
                runs = [scans(args.meter, binary, address) for binary, address in built(name, args.meter_n)]
                grown = superlinear(args.meter_n, *(sites for _, sites in runs))
                rows.append(("scans", [total for total, _ in runs], args.scan_budget, SCAN_OPEN, grown))
            for label, counts, budget, open_rows, grown in rows:
                ratio = growth(*counts)
                shown = "n/a" if ratio is None else f"{ratio:.3f}"
                print(f"| {name} | {label} | {counts[0]:,} | {counts[1]:,} | {counts[2]:,} | {shown} |",
                      flush=True)
                for _, shown in grown:
                    print(f"{name}: {shown}", file=sys.stderr)
                failed.extend(f"{label}: {reason}" for reason in unowned(name, grown))
                if reason := verdict(name, ratio, budget, open_rows):
                    failed.append(f"{label}: {reason}")
    for line in failed:
        print(line, file=sys.stderr)
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
