#!/usr/bin/env python3
"""Counts the destructured tuple parameters of `fn` items: `(a, b): (A, B)` in a signature (ROADMAP D764).

Such a parameter binds two or more arguments while Clippy's `too_many_arguments` counts one, so a context
that has not been named hides behind it. `--count` is what `scripts/structure-report.sh` ratchets; it only
falls. Comments, strings and character literals are blanked first; closures and `fn` pointer types,
which name no item, are not read.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Iterable

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOTS = ("crates", "tools")
FN = re.compile(r"\bfn\s+(?:r#)?[A-Za-z_]\w*\s*")
RAW = re.compile(r'b?r(#*)"')
IDENT = re.compile(r"\w")
CHAR = re.compile(r"'(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]{1,6}\}|.)|[^\\'\n])'")
OPEN = {"(": ")", "[": "]", "{": "}"}
OPENER = re.compile(r"//|/\*|b?r#*\"|[\"']")


def spaced(text: str) -> str:
    """`text` with every character but a newline replaced by a space."""
    return re.sub(r"[^\n]", " ", text)


def block_end(text: str, i: int) -> int:
    """The index past the block comment, nested ones included, that opens at `i`."""
    depth, j = 1, i + 2
    while j < len(text) and depth:
        if text.startswith("/*", j):
            depth, j = depth + 1, j + 2
        elif text.startswith("*/", j):
            depth, j = depth - 1, j + 2
        else:
            j += 1
    return j


def literal_end(text: str, i: int) -> int | None:
    """The index past the string or character literal that opens at `i`, or None where none does."""
    raw = RAW.match(text, i)
    if raw and (i == 0 or not IDENT.match(text[i - 1])):
        end = text.find('"' + raw.group(1), raw.end())
        return len(text) if end < 0 else end + 1 + len(raw.group(1))
    if text[i] == '"':
        j = i + 1
        while j < len(text) and text[j] != '"':
            j += 2 if text[j] == "\\" else 1
        return j + 1
    char = CHAR.match(text, i) if text[i] == "'" else None
    return char.end() if char else None


def blanked(text: str) -> str:
    """`text` with every comment, string and character literal blanked, newlines kept."""
    out = []
    i = 0
    while found := OPENER.search(text, i):
        at = found.start()
        if text.startswith("//", at):
            end = text.find("\n", at)
            end = len(text) if end < 0 else end
        elif text.startswith("/*", at):
            end = block_end(text, at)
        else:
            end = literal_end(text, at)
        if end is None:
            out.append(text[i : at + 1])
            i = at + 1
        else:
            out.append(text[i:at])
            out.append(spaced(text[at:end]))
            i = end
    out.append(text[i:])
    return "".join(out)


def skip_generics(code: str, i: int) -> int:
    """The index past the `<...>` at `i`, an arrow inside a bound (`Fn() -> T`) closing nothing."""
    depth = 0
    while i < len(code):
        if code.startswith("->", i):
            i += 2
            continue
        if code[i] == "<":
            depth += 1
        elif code[i] == ">":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return i


def parameters(code: str, i: int) -> list[str]:
    """The top-level comma-separated parameters of the list whose `(` is at `i`."""
    closers: list[str] = []
    start, found, angles = i + 1, [], 0
    for j in range(i, len(code)):
        c = code[j]
        if c in OPEN:
            closers.append(OPEN[c])
        elif closers and c == closers[-1]:
            closers.pop()
            if not closers:
                found.append(code[start:j])
                break
        # A type's generic arguments (`HashMap<A, (B, C)>`) hold commas no parameter ends at.
        elif c == "<" and len(closers) == 1:
            angles += 1
        elif c == ">" and len(closers) == 1 and angles and code[j - 1] not in "-=":
            angles -= 1
        elif c == "," and len(closers) == 1 and not angles:
            found.append(code[start:j])
            start = j + 1
    return [parameter.strip() for parameter in found if parameter.strip()]


def is_tuple_pattern(parameter: str) -> bool:
    """Whether a parameter's pattern destructures a tuple, any attribute on it set aside."""
    return re.sub(r"^(?:#\s*\[[^\]]*\]\s*)+", "", parameter).startswith("(")


def tuple_parameters(text: str) -> int:
    """The destructured tuple parameters of the `fn` items in one Rust source."""
    code = blanked(text)
    total = 0
    for found in FN.finditer(code):
        i = found.end()
        if code.startswith("<", i):
            i = skip_generics(code, i)
            while i < len(code) and code[i].isspace():
                i += 1
        if code.startswith("(", i):
            total += sum(1 for parameter in parameters(code, i) if is_tuple_pattern(parameter))
    return total


def count(roots: Iterable[str]) -> int:
    """The destructured tuple parameters under `roots`, build directories left out."""
    total = 0
    for root in roots:
        for directory, names, files in os.walk(root):
            names[:] = [name for name in names if name != "target"]
            for file in files:
                if file.endswith(".rs"):
                    with open(os.path.join(directory, file), encoding="utf-8", errors="replace") as source:
                        total += tuple_parameters(source.read())
    return total


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--count", action="store_true", required=True, help="print the count under crates and tools")
    parser.parse_args(argv)
    print(count(os.path.join(REPO, root) for root in ROOTS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
