#!/usr/bin/env python3
"""Dead doc identifiers (ROADMAP D769): every backticked identifier in `doc/adr-*.md` and ROADMAP.md
names live code or is marked.

An identifier is a backticked span shaped like a Rust path (`a_b`, `CamelCase`, `Type::method`,
`f()`), with an underscore, a `::`, a call's `()` or an inner capital. It is live when each `::` segment
is a word of a tracked file that is not Markdown (code, scripts, tests, vendor, configuration); a
trailing `N` stands for a width (`r2sleigh_word_uN` is live by `r2sleigh_word_u64`). Otherwise its
closing backtick (or the `'s` after it) is followed by one mark (ruling 2026-12-10):

- ` (history)`: code or a design the repository once held, or recorded as deleted or not built;
- ` (planned)`: a name an open row or the ADR plans to create;
- ` (external)`: another program's name (a library, radare2, Ghidra, a binary this engine reads, a
  spelling of its output).

Any other is dead and fails.

  doc_identifiers.py

O(tracked bytes + doc bytes); about a second on this tree.
"""

from __future__ import annotations

import collections
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TICK = re.compile(r"`([^`\n]+)`")
PATH = re.compile(r"^(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*(?:\(\))?$")
WORD = re.compile(r"[A-Za-z_]\w*")
MARKS = ("history", "planned", "external")
MARKED = re.compile(r"(?:'s)? \((?:" + "|".join(MARKS) + r")\)")
WIDTH = re.compile(r"[0-9]+$")

Key = tuple[str, str]


def docs(root: pathlib.Path) -> list[pathlib.Path]:
    """The checked documents, in path order."""
    return sorted(root.glob("doc/adr-*.md")) + [root / "ROADMAP.md"]


def is_identifier(span: str) -> bool:
    """A Rust-path-shaped span that reads as code, not as a word or a command (`pdd`)."""
    shaped = "_" in span or "::" in span or span.endswith("()") or re.search(r"[a-z0-9][A-Z]", span) is not None
    return shaped and bool(PATH.match(span))


def live_words(root: pathlib.Path) -> set[str]:
    """Every word of every tracked file but Markdown, which would vouch for itself, and a gate's
    `*baseline.txt` ledger, which only lists names; plus each width family (`word_u64` adds `word_uN`)."""
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
    words: set[str] = set()
    for name in listed.decode().split("\0"):
        if not name or name.endswith(".md") or name.endswith("baseline.txt"):
            continue
        try:
            words.update(WORD.findall((root / name).read_text(errors="ignore")))
        except (IsADirectoryError, FileNotFoundError):
            continue
    return words | {WIDTH.sub("N", word) for word in words if WIDTH.search(word)}


def is_live(span: str, live: set[str]) -> bool:
    return all(part in live for part in span.removesuffix("()").split("::"))


def unmarked(line: str, live: set[str]):
    """Each dead identifier of `line` that carries no mark, as its match."""
    for m in TICK.finditer(line):
        if is_identifier(m.group(1)) and not MARKED.match(line, m.end()) and not is_live(m.group(1), live):
            yield m


def dead(path: str, text: str, live: set[str]) -> collections.Counter[Key]:
    """Each unmarked dead identifier of `text` with its count, keyed by `path`."""
    return collections.Counter((path, m.group(1)) for line in text.splitlines() for m in unmarked(line, live))


def main(argv: list[str] | None = None, root: pathlib.Path = ROOT) -> int:
    live = live_words(root)
    found: collections.Counter[Key] = collections.Counter()
    for doc in docs(root):
        found.update(dead(doc.relative_to(root).as_posix(), doc.read_text(), live))
    print(f"dead doc identifiers: {sum(found.values())} ({len(found)} distinct)")
    prefix = "::error::" if os.environ.get("GITHUB_ACTIONS") == "true" else "error: "
    for (path, span), count in sorted(found.items()):
        print(f"{prefix}{path}: `{span}` names no live code ({count}); rename it, or mark it "
              "(history), (planned) or (external)", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
