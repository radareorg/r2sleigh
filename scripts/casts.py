#!/usr/bin/env python3
"""Casts per line (ROADMAP D700, D779 S0): the readability counter D700's ratchet reads.

A line is any line of the output read, blank and `== <address>` lines included. A cast is a
parenthesised C type written where an operand starts, not after a name, `]` or `)`, and followed by an
operand: a call's argument list is no cast, and a chain `(T)(U)x` counts once, as the sweep counted
(D700's 0.7427; this counter reads 0.7430 on the committed corpus at r20-d778). A type is a C scalar
(`uintN_t`, `intN_t`, `__int128`, `float`, `double`, `char`, `_Bool`, `void`), a `struct`, `union` or
`enum` tag, or any `*_t` or `r2sleigh_*` name, with `const` and `*`s.

  casts.py PATH...   census run outputs (`census.py run`: `== <address>` then the rendering), or r2r
                     files and directories of them (`tests/db`), whose `pdd` expectations are read

Prints the casts, the lines and the casts per line over every PATH. O(bytes read).
"""

from __future__ import annotations

import argparse
import pathlib
import re

TYPE = (
    r"(?:const\s+)?(?:(?:struct|union|enum)\s+\w+|u?int(?:8|16|32|64)_t|(?:unsigned\s+)?__u?int128(?:_t)?"
    r"|float|double|char|_Bool|void|r2sleigh_\w+|\w+_t)(?:\s*\*)*(?:\s*const)?"
)
CAST = re.compile(r"(?<![\w\])])\(\s*" + TYPE + r"\s*\)(?=\s*[\w(&*~!\-'\"])")
RUN = re.compile(r"^== 0x[0-9a-f]+$", re.M)


def renderings(path: pathlib.Path):
    """What a file holds to count: a census run whole, an r2r file's `pdd` expectations."""
    text = path.read_text(errors="replace")
    if RUN.search(text):
        yield text
        return
    for test in tests(text):
        if re.search(r"\bpdd\b(?!j)", test.get("CMDS", "")) and "EXPECT" in test:
            yield test["EXPECT"]


def tests(text: str):
    """Each test of an r2r file, its keys to their text, ended by `RUN` (tests/db/README.md): a value
    is the rest of its line, or `<<TAG` then the lines up to the one that is `TAG`. O(lines)."""
    lines, at, fields = text.splitlines(), 0, {}
    while at < len(lines):
        line = lines[at]
        at += 1
        if line.strip() == "RUN":
            yield fields
            fields = {}
        elif "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            if value.startswith("<<"):
                end = next((i for i in range(at, len(lines)) if lines[i] == value[2:]), len(lines))
                value, at = "".join(f"{body}\n" for body in lines[at:end]), end + 1
            fields[key] = value


def files(paths):
    for path in map(pathlib.Path, paths):
        yield from (sorted(p for p in path.rglob("*") if p.is_file()) if path.is_dir() else [path])


def count(text: str) -> tuple[int, int]:
    """The cast chains and the lines of one text."""
    lines = text.splitlines()
    return sum(len(CAST.findall(line)) for line in lines), len(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args(argv)
    casts = lines = 0
    for path in files(args.paths):
        for body in renderings(path):
            found, read = count(body)
            casts, lines = casts + found, lines + read
    ratio = casts / lines if lines else 0.0
    print(f"casts {casts} lines {lines} per-line {ratio:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
