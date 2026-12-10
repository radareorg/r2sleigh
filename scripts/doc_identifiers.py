#!/usr/bin/env python3
"""Dead doc identifiers (ROADMAP D769): every backticked identifier in `doc/adr-*.md` and ROADMAP.md
names live code or is marked history.

An identifier is a backticked span shaped like a Rust path (`a_b`, `CamelCase`, `Type::method`,
`f()`), with an underscore, a `::`, a call's `()` or an inner capital. It is live when each `::` segment is a word of
a tracked file that is not Markdown (code, scripts, tests, vendor, configuration). It is marked history
when ` (history)` follows its closing backtick. The rest are dead; the ones standing when D769 landed
are listed in `doc_identifiers_baseline.txt` (path, identifier, count), held exactly: a new or more
frequent one fails, and so does a fall until the list is lowered with `--bless`, which only shrinks it.

  doc_identifiers.py [--bless]

O(tracked bytes + doc bytes); about a second on this tree.
"""

from __future__ import annotations

import argparse
import collections
import os
import pathlib
import re
import subprocess
import sys
from typing import Iterable

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASELINE = ROOT / "scripts/doc_identifiers_baseline.txt"
TICK = re.compile(r"`([^`\n]+)`")
PATH = re.compile(r"^(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*(?:\(\))?$")
WORD = re.compile(r"[A-Za-z_]\w*")
HISTORY = " (history)"

Key = tuple[str, str]


def docs(root: pathlib.Path) -> list[pathlib.Path]:
    """The checked documents, in path order."""
    return sorted(root.glob("doc/adr-*.md")) + [root / "ROADMAP.md"]


def is_identifier(span: str) -> bool:
    """A Rust-path-shaped span that reads as code, not as a word or a command (`pdd`)."""
    shaped = "_" in span or "::" in span or span.endswith("()") or re.search(r"[a-z0-9][A-Z]", span) is not None
    return shaped and bool(PATH.match(span))


def live_words(root: pathlib.Path) -> set[str]:
    """Every word of every tracked file but Markdown and the baseline, which would vouch for themselves."""
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
    words: set[str] = set()
    for name in listed.decode().split("\0"):
        if not name or name.endswith(".md") or name == BASELINE.relative_to(ROOT).as_posix():
            continue
        try:
            words.update(WORD.findall((root / name).read_text(errors="ignore")))
        except (IsADirectoryError, FileNotFoundError):
            continue
    return words


def dead(path: str, text: str, live: set[str]) -> collections.Counter[Key]:
    """Each dead identifier of `text` with its count, keyed by `path`."""
    found: collections.Counter[Key] = collections.Counter()
    for line in text.splitlines():
        for m in TICK.finditer(line):
            span = m.group(1)
            if not is_identifier(span) or line.startswith(HISTORY, m.end()):
                continue
            if not all(part in live for part in span.removesuffix("()").split("::")):
                found[(path, span)] += 1
    return found


def read_baseline(lines: Iterable[str]) -> collections.Counter[Key]:
    held: collections.Counter[Key] = collections.Counter()
    for line in lines:
        if line.strip() and not line.startswith("#"):
            path, span, count = line.rstrip("\n").split("\t")
            held[(path, span)] = int(count)
    return held


def render_baseline(found: collections.Counter[Key]) -> str:
    head = "# Dead doc identifiers standing (scripts/doc_identifiers.py): path, identifier, count. Only shrinks.\n"
    return head + "".join(f"{p}\t{s}\t{n}\n" for (p, s), n in sorted(found.items()))


def verdicts(found: collections.Counter[Key], held: collections.Counter[Key]) -> tuple[list[str], list[str]]:
    """What rose (fails) and what fell (fails until blessed), each a sorted message list."""
    rose = [f"{p}: `{s}` names no live code ({n}, listed {held[(p, s)]}); rename it or mark it (history)"
            for (p, s), n in sorted(found.items()) if n > held[(p, s)]]
    fell = [f"{p}: `{s}` fell to {found[(p, s)]} from {n}"
            for (p, s), n in sorted(held.items()) if found[(p, s)] < n]
    return rose, fell


def main(argv: list[str] | None = None, root: pathlib.Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bless", action="store_true", help="lower the baseline to the tree; never raises it")
    parser.add_argument("--baseline", type=pathlib.Path, default=BASELINE)
    args = parser.parse_args(argv)
    live = live_words(root)
    found: collections.Counter[Key] = collections.Counter()
    for doc in docs(root):
        found.update(dead(doc.relative_to(root).as_posix(), doc.read_text(), live))
    held = read_baseline(args.baseline.read_text().splitlines()) if args.baseline.exists() else collections.Counter()
    rose, fell = verdicts(found, held)
    print(f"dead doc identifiers: {sum(found.values())} ({len(found)} distinct; listed {sum(held.values())})")
    prefix = "::error::" if os.environ.get("GITHUB_ACTIONS") == "true" else "error: "
    for line in rose:
        print(prefix + line, file=sys.stderr)
    if args.bless:
        if rose:
            return 1
        args.baseline.write_text(render_baseline(found))
        return 0
    for line in fell:
        print(prefix + line + "; run scripts/doc_identifiers.py --bless", file=sys.stderr)
    return 1 if rose or fell else 0


if __name__ == "__main__":
    sys.exit(main())
