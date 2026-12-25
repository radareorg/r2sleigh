#!/usr/bin/env python3
"""scorecard.py OUT SHA: read the measures scorecard.sh left in OUT, compute the five components, append one JSON
line to scorecard.jsonl and one row to scorecard.md. The formula is FORMULA below, printed verbatim into the
markdown header; change both together (a changed formula starts a new header block, see `formula_id`)."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
from pathlib import Path

SURVEY = Path("/home/aviuser/r2sleigh-survey")
JSONL = SURVEY / "scorecard.jsonl"
MD = SURVEY / "scorecard.md"

FORMULA = """\
clamp(x) = min(1, max(0, x)); half(n, h) = 1 / (1 + n/h)   (1 at n = 0, 0.5 at n = h, -> 0)

Soundness   S = 10 * (0.5*s1 + 0.2*s2 + 0.3*s3)
  s1 = clamp(1 - silent_rate / 0.50),  silent_rate = silent / (correct + marked + silent)   [DWARF-Truth fast]
  s2 = half(newly_silent, 1)                                                              [DWARF-Truth fast]
  s3 = half(invented + undefined_reads + panicked + crashed + unlisted, 1)               [certification]
C as read   C = 10 * (0.35*c1 + 0.25*c2 + 0.20*c3 + 0.20*c4)
  c1 = correct / (correct + marked + silent + missing)                                    [DWARF-Truth fast]
  c2 = clamp((1.2 - casts_per_line) / (1.2 - 0.3))   (0.74 -> 0.51, 0.3 -> 1)              [census sweep]
  c3 = clamp(1 - differ_rate / 0.10),  differ_rate = differ / pairs                       [extern_agree, DecBench]
  c4 = rendered / (rendered + refused)                                                    [certification]
Architecture A = 10 * (0.6*half(wildcard_arms, 100) + 0.4*half(defaulting_calls, 800))      [confident defaults]
Performance P = 10 * (0.8*mean_i p_i + 0.2*mean_i r_i) over the 4 cases (vim, bash, pumasim, 0pack)
  p_i = clamp(1 - log2(max(wall_i, 5 s) / 5 s) / 4)      (<= 5 s -> 1, 80 s -> 0)
  r_i = clamp(1 - log2(max(rss_i, 2 GiB) / 2 GiB) / 4)   (<= 2 GiB -> 1, 32 GiB -> 0)
Process     R = 10 * (0.7*gates_passed/gates + 0.3*(1 - debt_in_last_5_merges/5))
  gates: dwarf grade exit 0 (no REGRESSION line); newly_silent = 0; certification exit 0; invented = 0;
         extern_agree analysis ok (exit != 2); casts_per_line < 0.74 (round-20 exit gate);
         census run complete; DecBench tree matches decbench-MANIFEST.tsv; every timing case exit 0
  debt_in_last_5_merges: of the 5 round-20 merges up to the scored sha (tools/queue_loop.log), those with a round-debt.txt line
Overall     = 0.30*S + 0.25*C + 0.15*A + 0.15*P + 0.15*R
A missing measure scores its term 0 and is named in the row's notes."""


def formula_id() -> str:
    return hashlib.sha256(FORMULA.encode()).hexdigest()[:8]


def clamp(x: float) -> float:
    return min(1.0, max(0.0, x))


def half(n: float, h: float) -> float:
    return 1.0 / (1.0 + n / h)


def read(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def status(out: Path, name: str):
    text = read(out / f"{name}.exit").strip()
    return int(text) if text.lstrip("-").isdigit() else None


def dwarf(out: Path, notes: list[str]) -> dict:
    try:
        report = json.loads((out / "dwarf.json").read_text())
    except (OSError, ValueError):
        notes.append("dwarf: no report")
        return {}
    totals = dict.fromkeys(("correct", "marked", "silently_wrong", "missing"), 0)
    for counts in report["total"].values():
        for verdict in totals:
            totals[verdict] += counts.get(verdict, 0)
    err = read(out / "dwarf.err")
    return {
        "correct": totals["correct"], "marked": totals["marked"], "silent": totals["silently_wrong"],
        "missing": totals["missing"],
        "newly_silent": len(re.findall(r"^REGRESSION: .* newly silent: ", err, re.M)),
        "newly_silent_judged": len(re.findall(r"^judged: .* newly silent: ", err, re.M)),
        "regressions": len(re.findall(r"^REGRESSION: ", err, re.M)),
        "panics": len(re.findall(r"^PANIC: ", err, re.M)),
        "seconds": report.get("seconds"), "exit": status(out, "dwarf"),
    }


def certification(out: Path, notes: list[str]) -> dict:
    text = read(out / "cert.out")
    got = {}
    for key in ("rendered", "refused", "no body", "unlisted", "undefined reads", "panicked", "crashed",
                "calls graded", "invented", "dropped", "hole arguments", "pointer calls", "unjudged"):
        m = re.findall(rf"^\s*{re.escape(key)}\s+(\d+)\s*$", text, re.M)
        if m:
            got[key.replace(" ", "_")] = int(m[-1])
    if "rendered" not in got:
        notes.append("certification: no totals")
    got["exit"] = status(out, "cert")
    return got


def casts(out: Path, name: str) -> dict:
    m = re.search(r"casts (\d+) lines (\d+) per-line ([\d.]+)", read(out / name))
    return {"casts": int(m[1]), "lines": int(m[2]), "per_line": float(m[3])} if m else {}


def extern(out: Path, notes: list[str]) -> dict:
    m = re.search(r"^(\d+) of (\d+) differ; (\d+) callees declared two ways; refused: (.*)$", read(out / "extern.out"), re.M)
    if not m:
        notes.append("extern_agree: no summary line")
        return {"exit": status(out, "extern"), "manifest_ok": status(out, "manifest") == 0}
    return {"differ": int(m[1]), "pairs": int(m[2]), "two_ways": int(m[3]), "refused": m[4].strip(),
            "exit": status(out, "extern"), "manifest_ok": status(out, "manifest") == 0}


def timing(out: Path, notes: list[str]) -> dict:
    cases = {}
    for line in read(out / "timing.tsv").splitlines():
        name, addr, wall, rss, instr, code, load = line.split("\t")
        cases[name] = {"addr": addr, "wall_s": float(wall) if wall else None, "rss_kb": int(rss) if rss else None,
                       "instructions": int(instr) if instr.isdigit() else None, "exit": int(code), "load1": load}
    if len(cases) != 4:
        notes.append(f"timing: {len(cases)} of 4 cases")
    return cases


def defaults(out: Path, notes: list[str]) -> dict:
    try:
        return json.loads((out / "defaults.json").read_text())
    except (OSError, ValueError):
        notes.append("confident defaults: not counted")
        return {}


def debt_last5(sha: str) -> int | None:
    # merge_queue.sh's output, as queue_loop.sh logs it: the 5 merges up to and including the scored tip.
    merges = re.findall(r"^round-20 -> #\d+ ([0-9a-f]{40})$", read(SURVEY / "tools" / "queue_loop.log"), re.M)
    if sha in merges:
        merges = merges[: len(merges) - merges[::-1].index(sha)]
    if len(merges) < 5:
        return None
    debt = read(SURVEY / "round-debt.txt")
    return sum(1 for sha in merges[-5:] if sha in debt)


def score(m: dict, notes: list[str]) -> dict:
    d, c, x, t, f = m["dwarf"], m["certification"], m["extern_agree"], m["timing"], m["confident_defaults"]
    graded = d.get("correct", 0) + d.get("marked", 0) + d.get("silent", 0)
    s1 = clamp(1 - (d["silent"] / graded) / 0.50) if graded else 0.0
    s2 = half(d["newly_silent"], 1) if "newly_silent" in d else 0.0
    bad = [c.get(k) for k in ("invented", "undefined_reads", "panicked", "crashed", "unlisted")]
    s3 = half(sum(bad), 1) if None not in bad else 0.0
    S = 10 * (0.5 * s1 + 0.2 * s2 + 0.3 * s3)

    facts = graded + d.get("missing", 0)
    c1 = d["correct"] / facts if facts else 0.0
    cpl = m["casts"].get("per_line")
    c2 = clamp((1.2 - cpl) / 0.9) if cpl is not None else 0.0
    c3 = clamp(1 - (x["differ"] / x["pairs"]) / 0.10) if x.get("pairs") else 0.0
    shown = c.get("rendered", 0) + c.get("refused", 0)
    c4 = c.get("rendered", 0) / shown if shown else 0.0
    C = 10 * (0.35 * c1 + 0.25 * c2 + 0.20 * c3 + 0.20 * c4)

    A = (10 * (0.6 * half(f["wildcard_arms"], 100) + 0.4 * half(f["defaulting_calls"], 800))
         if f.get("wildcard_arms") is not None else 0.0)

    ps, rs = [], []
    for name in ("vim", "bash", "pumasim", "0pack"):
        case = t.get(name, {})
        ok = case.get("exit") == 0 and case.get("wall_s") is not None
        ps.append(clamp(1 - math.log2(max(case["wall_s"], 5.0) / 5.0) / 4) if ok else 0.0)
        rs.append(clamp(1 - math.log2(max(case["rss_kb"], 2 * 1024 * 1024) / (2 * 1024 * 1024)) / 4) if ok else 0.0)
    P = 10 * (0.8 * sum(ps) / 4 + 0.2 * sum(rs) / 4)

    gates = {
        "dwarf_exit_0": d.get("exit") == 0,
        "no_newly_silent": d.get("newly_silent") == 0,
        "cert_exit_0": c.get("exit") == 0,
        "invented_0": c.get("invented") == 0,
        "extern_analysis_ok": x.get("exit") in (0, 1) and "pairs" in x,
        "casts_below_0.74": cpl is not None and cpl < 0.74,
        "census_complete": m["census_exit"] == 0,
        "decbench_pinned": bool(x.get("manifest_ok")),
        "timing_ok": len(t) == 4 and all(case["exit"] == 0 for case in t.values()),
    }
    debt = m["debt_in_last_5_merges"]
    if debt is None:
        notes.append("process: fewer than 5 logged merges, debt term 0")
    R = 10 * (0.7 * sum(gates.values()) / len(gates) + 0.3 * (1 - debt / 5 if debt is not None else 0.0))
    overall = 0.30 * S + 0.25 * C + 0.15 * A + 0.15 * P + 0.15 * R
    r = lambda v: round(v, 2)
    return {"soundness": r(S), "c_as_read": r(C), "architecture": r(A), "performance": r(P), "process": r(R),
            "overall": r(overall), "gates": gates,
            "terms": {k: round(v, 4) for k, v in dict(s1=s1, s2=s2, s3=s3, c1=c1, c2=c2, c3=c3, c4=c4).items()}}


def header() -> str:
    return (f"\n## Formula {formula_id()}\n\nComputed by `tools/scorecard.py` from the measures `tools/scorecard.sh` "
            "takes; nothing in a row is estimated.\n\n```\n" + FORMULA + "\n```\n\n"
            "| date (UTC) | sha | S | C | A | P | R | overall | DWARF fast c/m/s/miss (new silent) | cert rendered/refused, invented | "
            "casts/line (golden) | extern differ/pairs, two-way | wall s vim/bash/puma/0pack | wildcard/defaulting | gates | notes |\n"
            "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")


def main() -> int:
    out, sha, started = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
    notes: list[str] = []
    m = {
        "dwarf": dwarf(out, notes), "certification": certification(out, notes),
        "casts": casts(out, "casts.out"), "casts_golden": casts(out, "casts-golden.out"),
        "census_exit": status(out, "census"), "extern_agree": extern(out, notes), "timing": timing(out, notes),
        "confident_defaults": defaults(out, notes), "debt_in_last_5_merges": debt_last5(sha),
    }
    if not m["casts"]:
        notes.append("casts: no census sweep")
    try:
        s = score(m, notes)
    except (KeyError, TypeError, ZeroDivisionError) as e:
        notes.append(f"score failed: {e!r}")
        s = {}
    f = m["confident_defaults"]
    if f.get("method"):
        notes.append(f["method"])
    row = {"date": started, "sha": sha, "formula": formula_id(), "scores": s, "measures": m, "notes": notes}
    with JSONL.open("a") as fh:
        fh.write(json.dumps(row, sort_keys=True) + "\n")

    text = read(MD)
    if not text:
        text = ("# r2sleigh round-20 scorecard\n\nOne row per `tools/scorecard.sh` run (after every 5th round-20 merge, "
                "ruling 2026-12-23); the machine-readable row is in `scorecard.jsonl`.\n")
    if f"## Formula {formula_id()}" not in text:
        text += header()
    d, c, x, t, cg = m["dwarf"], m["certification"], m["extern_agree"], m["timing"], m["casts_golden"]
    g = lambda k, src: src.get(k, "?")
    walls = "/".join(str(t.get(n, {}).get("wall_s", "?")) for n in ("vim", "bash", "pumasim", "0pack"))
    gates = s.get("gates", {})
    failed = [k for k, v in gates.items() if not v]
    cells = [started, sha[:9], *(str(s.get(k, "?")) for k in
             ("soundness", "c_as_read", "architecture", "performance", "process", "overall")),
             f"{g('correct', d)}/{g('marked', d)}/{g('silent', d)}/{g('missing', d)} ({g('newly_silent', d)})",
             f"{g('rendered', c)}/{g('refused', c)}, {g('invented', c)}",
             f"{m['casts'].get('per_line', '?')} ({cg.get('per_line', '?')})",
             f"{g('differ', x)}/{g('pairs', x)}, {g('two_ways', x)}", walls,
             f"{f.get('wildcard_arms', '?')}/{f.get('defaulting_calls', '?')}",
             f"{sum(gates.values())}/{len(gates)}" + (f" (failed: {', '.join(failed)})" if failed else ""),
             "; ".join(notes) or "-"]
    MD.write_text(text + "| " + " | ".join(cell.replace("|", "\\|") for cell in cells) + " |\n")
    print(MD.read_text().splitlines()[-1])
    return 0


if __name__ == "__main__":
    sys.exit(main())
