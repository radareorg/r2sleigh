#!/usr/bin/env python3
"""The ast-grep rules for AGENTS.md's Anti-Hack Standard (ROADMAP D769), held to their baseline.

Runs the rules' own seeded cases (`ast-grep test`, tools/ast-grep/rule-tests), then `ast-grep scan`
over the tree (`sgconfig.yml`). Findings are counted by rule and file and held exactly to
`tools/ast-grep/baseline.txt`, the sites standing when D769 landed: a rise fails, and so does a fall
until the line is lowered. A suppression is `// ast-grep-ignore: <rule> -- <reason>`; one naming no
rule or giving no reason fails, since a bare one silences every rule.

  anti_hack.py [--ast-grep PATH]      (default: $AST_GREP, else `ast-grep` on PATH)

O(tree bytes); under a second on this tree.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from typing import Iterable

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASELINE = ROOT / "tools/ast-grep/baseline.txt"
IGNORE = re.compile(r"//\s*ast-grep-ignore\b(.*)$")
REASONED = re.compile(r"^:\s*[a-z0-9-]+(?:\s*,\s*[a-z0-9-]+)*\s+--\s+\S")
INSTALL = "download ast-grep 0.51.3 from https://github.com/ast-grep/ast-grep/releases"

Key = tuple[str, str]


def findings(stream: Iterable[str]) -> collections.Counter[Key]:
    """`ast-grep scan --json=stream`'s findings, counted by (rule, file)."""
    found: collections.Counter[Key] = collections.Counter()
    for line in stream:
        if line.strip():
            hit = json.loads(line)
            found[(hit["ruleId"], hit["file"])] += 1
    return found


def read_baseline(lines: Iterable[str]) -> collections.Counter[Key]:
    held: collections.Counter[Key] = collections.Counter()
    for line in lines:
        if line.strip() and not line.startswith("#"):
            rule, path, count = line.split()
            held[(rule, path)] = int(count)
    return held


def verdicts(found: collections.Counter[Key], held: collections.Counter[Key]) -> list[str]:
    """Each (rule, file) whose count moved, rises first."""
    rose = [f"{r} in {p} rose to {n} from {held[(r, p)]}" for (r, p), n in sorted(found.items()) if n > held[(r, p)]]
    fell = [f"{r} in {p} fell to {found[(r, p)]} from {n}; lower {BASELINE.relative_to(ROOT)} to it"
            for (r, p), n in sorted(held.items()) if found[(r, p)] < n]
    return rose + fell


def unreasoned_ignores(files: Iterable[pathlib.Path], root: pathlib.Path) -> list[str]:
    """Each `ast-grep-ignore` that names no rule or states no reason."""
    bad = []
    for path in files:
        for number, line in enumerate(path.read_text(errors="ignore").splitlines(), 1):
            if (m := IGNORE.search(line)) and not REASONED.match(m.group(1)):
                bad.append(f"{path.relative_to(root)}:{number}: `// ast-grep-ignore: <rule> -- <reason>`")
    return bad


def main(argv: list[str] | None = None, root: pathlib.Path = ROOT, baseline: pathlib.Path = BASELINE) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ast-grep", default=os.environ.get("AST_GREP", "ast-grep"))
    args = parser.parse_args(argv)
    binary = shutil.which(args.ast_grep)
    if binary is None:
        print(f"missing: ast-grep\ninstall: {INSTALL}", file=sys.stderr)
        return 127
    tested = subprocess.run([binary, "test", "--skip-snapshot-tests"], cwd=ROOT, capture_output=True, text=True)
    if tested.returncode != 0:
        print(tested.stdout + "error: an ast-grep rule missed a seeded case or fired on a valid one", file=sys.stderr)
        return 1
    config = ["--config", str(ROOT / "sgconfig.yml")]
    scan = subprocess.run([binary, "scan", *config, "--json=stream"], cwd=root, capture_output=True, text=True)
    # A finding exits 1 with this line; any other failure (a broken rule) is no count at all.
    if scan.returncode != 0 and "error(s) found in code" not in scan.stderr:
        print(scan.stderr, file=sys.stderr)
        return 2
    found = findings(scan.stdout.splitlines())
    held = read_baseline(baseline.read_text().splitlines())
    problems = verdicts(found, held) + unreasoned_ignores(sorted(root.glob("crates/**/*.rs")), root)
    print(f"anti-hack findings: {sum(found.values())} (baseline {sum(held.values())})")
    prefix = "::error::" if os.environ.get("GITHUB_ACTIONS") == "true" else "error: "
    for line in problems:
        print(prefix + line, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
