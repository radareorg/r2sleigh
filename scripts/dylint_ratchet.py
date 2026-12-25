#!/usr/bin/env python3
"""The Dylint warning ratchet (ROADMAP D698): `cargo dylint`'s output on stdin, held to the baseline.

The count is the sum of cargo's `warning: `<crate>` (lib|bin "<name>") generated N warnings`
summaries, colours stripped; a manifest's or a test target's summary is not counted, since the
gate lints `--lib --bins`. The count is held exactly: a rise fails, and so does a fall until
`tools/dylints/r2sleigh_lints/warning-baseline.txt` is lowered to it. Each line is echoed as read.
"""

from __future__ import annotations

import argparse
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


def warnings_of(lines: Iterable[str], echo: TextIO | None = None) -> int:
    """The warnings the lib and bin summaries among `lines` state, echoing each line to `echo`."""
    total = 0
    for line in lines:
        if echo is not None:
            echo.write(line)
            echo.flush()
        if m := SUMMARY.match(ANSI.sub("", line)):
            total += int(m.group(1))
    return total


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
    args = parser.parse_args(argv)
    baseline = int(args.baseline.read_text().strip())
    stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
    count = warnings_of(stdin, echo=sys.stdout)
    line = f"Dylint warnings: {count} (baseline {baseline})"
    print(line)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as out:
            out.write(line + "\n")
    if reason := verdict(count, baseline):
        prefix = "::error::" if os.environ.get("GITHUB_ACTIONS") == "true" else "error: "
        print(prefix + reason, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
