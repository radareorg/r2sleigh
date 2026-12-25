#!/usr/bin/env python3
"""Unused `pub` (ROADMAP D769): a library's `pub` item that nothing outside its crate names is `pub(crate)`.

An item is a `pub` fn, method, struct, enum, union, trait, type, const, static or mod in a library
crate's `src` (its unit tests left out). Outside its crate is every other tracked Rust or C source of the
workspace and its lints: the other crates, and its own package's integration tests, benches, examples and
binaries, which are API users (ruling 2026-12-10); its unit tests, in line or in `tests.rs`, are not.
An item is used when its name is a word there. The check reads words,
not resolved paths, so it cannot flag a used item (rustc's `unreachable_pub` covers reachability); it can
miss an unused one whose name another crate spells. The ones standing when D769 landed are listed in
`unused_pub_baseline.txt` (file, item, count), held exactly, and only shrink (`--bless`).

  unused_pub.py [--bless]

O(source bytes); about a second on this tree.
"""

from __future__ import annotations

import argparse
import collections
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASELINE = ROOT / "scripts/unused_pub_baseline.txt"
WORD = re.compile(r"[A-Za-z_]\w*")
ITEM = re.compile(
    r"^\s*pub\s+(?:(?:unsafe|const|async|extern\s+\"[^\"]*\")\s+)*(?:fn|struct|enum|union|trait|type|const|static|mod)"
    r"\s+(?:r#)?([A-Za-z_]\w*)",
    re.M,
)
STANDING = re.compile(r"\bconst\s+STANDING\w*\s*:[^=;]*=\s*&\[")
TEST_MODULE = re.compile(r"#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{")
CODE = (".rs", ".c", ".h", ".cc", ".cpp")

Key = tuple[str, str]


def without_test_modules(text: str) -> str:
    """`text` with each inline `#[cfg(test)] mod { ... }` cut out, braces counted."""
    while m := TEST_MODULE.search(text):
        end, depth = m.end(), 1
        while depth and end < len(text):
            depth += {"{": 1, "}": -1}.get(text[end], 0)
            end += 1
        text = text[:m.start()] + text[end:]
    return text


def without_standing(text: str) -> str:
    """`text` with each lint's `const STANDING… = &[ ... ]` cut out, brackets counted: a list of the sites a
    lint tolerates names them to exempt them, not to use them, so it must not hide one that is unused."""
    while m := STANDING.search(text):
        end, depth = m.end(), 1
        while depth and end < len(text):
            depth += {"[": 1, "]": -1}.get(text[end], 0)
            end += 1
        text = text[:m.start()] + text[end:]
    return text


def owner(path: str) -> str | None:
    """The crate directory whose library `path` is part of, its out-of-line unit tests included, or None
    for a binary or a file outside a crate's `src` (an integration test, bench or example)."""
    parts = path.split("/")
    if len(parts) < 4 or parts[0] != "crates" or parts[2] != "src" or not path.endswith(".rs"):
        return None
    return None if parts[3] in ("main.rs", "bin") else "/".join(parts[:2])


def is_unit_test(path: str) -> bool:
    parts = path.split("/")
    return parts[-1] == "tests.rs" or "tests" in parts[3:-1]


def unused(files: dict[str, str]) -> collections.Counter[Key]:
    """Each library `pub` item no file outside its crate names, counted by (file, name). A crate's own unit
    tests are inside it: an item only they exercise is still unused API."""
    owners = {path: crate for path in files
              if (crate := owner(path)) is not None and f"{crate}/src/lib.rs" in files}
    words = {path: set(WORD.findall(without_standing(text) if path.startswith("tools/") else text))
             for path, text in files.items()}
    outside: dict[str, set[str]] = {}
    for crate in set(owners.values()):
        outside[crate] = set().union(*(w for path, w in words.items() if owners.get(path) != crate))
    found: collections.Counter[Key] = collections.Counter()
    for path, crate in sorted(owners.items()):
        if is_unit_test(path):
            continue
        for name in ITEM.findall(without_test_modules(files[path])):
            if name not in outside[crate]:
                found[(path, name)] += 1
    return found


def tracked(root: pathlib.Path) -> dict[str, str]:
    """The workspace's Rust and C sources and the lints' (whose `ITEMS` name what they match), not their ui
    fixtures, which mirror items rather than use them."""
    listed = subprocess.run(["git", "ls-files", "-z", "--", "crates", "tools"], cwd=root,
                            capture_output=True, check=True).stdout.decode().split("\0")
    return {name: (root / name).read_text(errors="ignore") for name in listed
            if name.endswith(CODE) and "/ui/" not in name and (root / name).is_file()}


def read_baseline(lines: list[str]) -> collections.Counter[Key]:
    held: collections.Counter[Key] = collections.Counter()
    for line in lines:
        if line.strip() and not line.startswith("#"):
            path, name, count = line.split()
            held[(path, name)] = int(count)
    return held


def render_baseline(found: collections.Counter[Key]) -> str:
    head = "# Unused pub items standing (scripts/unused_pub.py): file, item, count. Only shrinks.\n"
    return head + "".join(f"{p} {n} {c}\n" for (p, n), c in sorted(found.items()))


def verdicts(found: collections.Counter[Key], held: collections.Counter[Key]) -> tuple[list[str], list[str]]:
    rose = [f"{p}: `pub {n}` is named nowhere outside its crate; make it pub(crate) or delete it"
            for (p, n), c in sorted(found.items()) if c > held[(p, n)]]
    fell = [f"{p}: `{n}` fell to {found[(p, n)]} from {c}" for (p, n), c in sorted(held.items()) if found[(p, n)] < c]
    return rose, fell


def main(argv: list[str] | None = None, root: pathlib.Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bless", action="store_true", help="lower the baseline to the tree; never raises it")
    parser.add_argument("--baseline", type=pathlib.Path, default=BASELINE)
    args = parser.parse_args(argv)
    found = unused(tracked(root))
    held = read_baseline(args.baseline.read_text().splitlines()) if args.baseline.exists() else collections.Counter()
    rose, fell = verdicts(found, held)
    print(f"unused pub items: {sum(found.values())} (listed {sum(held.values())})")
    prefix = "::error::" if os.environ.get("GITHUB_ACTIONS") == "true" else "error: "
    for line in rose:
        print(prefix + line, file=sys.stderr)
    if args.bless:
        if rose:
            return 1
        args.baseline.write_text(render_baseline(found))
        return 0
    for line in fell:
        print(prefix + line + "; run scripts/unused_pub.py --bless", file=sys.stderr)
    return 1 if rose or fell else 0


if __name__ == "__main__":
    sys.exit(main())
