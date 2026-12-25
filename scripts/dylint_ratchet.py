#!/usr/bin/env python3
"""The Dylint warning ratchet (ROADMAP D698): `cargo dylint`'s output on stdin, held to the baseline.

The count is the sum of cargo's `warning: `<crate>` (lib|bin "<name>") generated N warnings`
summaries, colours stripped; a manifest's or a test target's summary is not counted, since the
gate lints `--lib --bins`. The count is held exactly: a rise fails, and so does a fall until
`tools/dylints/r2sleigh_lints/warning-baseline.txt` is lowered to it. Each line is echoed as read.

The confident-default class (ROADMAP D835) is held apart: each `wildcard_over_op` warning is
counted by enum and file against `tools/dylints/r2sleigh_lints/class-baseline.txt`, exactly, so
a new site fails and a removed one fails until its line is lowered. It is not in the plain count.
"""

from __future__ import annotations

import argparse
import collections
import io
import os
import pathlib
import re
import sys
from typing import Iterable, TextIO

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASELINE = ROOT / "tools/dylints/r2sleigh_lints/warning-baseline.txt"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
SUMMARY = re.compile(r'^warning: `[^`]*` \((?:lib|bin "[^"]*")\) generated (\d+) warnings?\b')
CLASS_BASELINE = ROOT / "tools/dylints/r2sleigh_lints/class-baseline.txt"
# The message of `WILDCARD_OVER_OP` (tools/dylints/r2sleigh_lints/src/wildcard_over_op.rs).
CLASS = re.compile(r"^warning: this catch-all answers every `([^`]+)` variant")
SITE = re.compile(r"^\s*--> ([^:]+):\d+:\d+")

Class = collections.Counter[tuple[str, str]]


def read(lines: Iterable[str], echo: TextIO | None = None) -> tuple[int, Class]:
    """The plain warnings the lib and bin summaries state, less the class's, and the class's sites
    by (enum, file), echoing each line of `lines` to `echo`."""
    total, sites, pending = 0, Class(), None
    for line in lines:
        if echo is not None:
            echo.write(line)
            echo.flush()
        plain = ANSI.sub("", line)
        if m := SUMMARY.match(plain):
            total += int(m.group(1))
        elif m := CLASS.match(plain):
            pending = m.group(1)
        elif pending is not None and (m := SITE.match(plain)):
            sites[(pending, m.group(1))] += 1
            pending = None
    if pending is not None:
        raise ValueError(f"a `{pending}` class warning has no site line")
    return total - sum(sites.values()), sites


def warnings_of(lines: Iterable[str], echo: TextIO | None = None) -> int:
    """The plain warnings among `lines` (see [`read`])."""
    return read(lines, echo)[0]


def read_class(text: str) -> Class:
    """The class baseline: `enum file count` per line, `#` comments skipped."""
    held = Class()
    for line in text.splitlines():
        if line.strip() and not line.startswith("#"):
            enum, file, count = line.split()
            held[(enum, file)] += int(count)
    return held


def class_verdicts(found: Class, held: Class) -> list[str]:
    """Each (enum, file) whose count differs from the baseline's, in sorted order."""
    reasons = []
    for enum, file in sorted(set(found) | set(held)):
        now, then = found[(enum, file)], held[(enum, file)]
        if now > then:
            reasons.append(f"class sites of `{enum}` in {file} rose from {then} to {now}")
        elif now < then:
            reasons.append(
                f"class sites of `{enum}` in {file} fell to {now}; lower "
                f"{CLASS_BASELINE.relative_to(ROOT)} to it"
            )
    return reasons


def verdict(count: int, baseline: int) -> str | None:
    """Why `count` fails the ratchet at `baseline`, or None when it holds."""
    if count > baseline:
        return f"Dylint warnings rose from {baseline} to {count}"
    if count < baseline:
        return f"Dylint warnings fell to {count}; lower {BASELINE.relative_to(ROOT)} to it"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--baseline", type=pathlib.Path, default=BASELINE)
    parser.add_argument("--class-baseline", type=pathlib.Path, default=CLASS_BASELINE)
    args = parser.parse_args(argv)
    baseline = int(args.baseline.read_text().strip())
    held = read_class(args.class_baseline.read_text())
    stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
    count, sites = read(stdin, echo=sys.stdout)
    lines = [
        f"Dylint warnings: {count} (baseline {baseline})",
        f"Confident-default class sites: {sum(sites.values())} (baseline {sum(held.values())})",
    ]
    print("\n".join(lines))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as out:
            out.write("\n".join(lines) + "\n")
    reasons = [reason for reason in [verdict(count, baseline)] if reason]
    reasons += class_verdicts(sites, held)
    prefix = "::error::" if os.environ.get("GITHUB_ACTIONS") == "true" else "error: "
    for reason in reasons:
        print(prefix + reason, file=sys.stderr)
    return 1 if reasons else 0


if __name__ == "__main__":
    sys.exit(main())
