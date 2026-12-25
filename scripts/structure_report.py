#!/usr/bin/env python3
"""The structure ratchet: a change may lower the structural lint counts, never raise them.

A count C_l(T) is a function of a tree T, measured with one instrument: this script's lint list,
the head's toolchain and the head's `clippy.toml`. A change from its base B to the head H passes iff

    for every lint l:  C_l(H) - C_l(merge-base(B, H)) <= 0

so the verdict reads the change alone. In a stack each PR is charged its own delta and the deltas
telescope; a fall passes and nothing is blessed. No committed number is read: both sides are measured.

  structure_report.py --base REV     grade the working tree against merge-base(REV, HEAD)
  structure_report.py --report       print the working tree's counts; grades nothing, exits 0
  structure_report.py --base REV --bless
                                     grade, and on a pass record the counts in structure-baseline.txt,
                                     the item exit's record (no gate reads it)

Exit 0: no count rose. 1: a count rose. 2: refused (no base, a tree that does not build).
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Callable, Iterator, Sequence

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(SCRIPTS)
sys.path.insert(0, SCRIPTS)
import comment_runs  # noqa: E402
import tuple_params  # noqa: E402

# The lints, by the code clippy's JSON diagnostics carry (`clippy::<name>`): a count never reads message text.
CLIPPY_LINTS = (
    "too_many_arguments",
    "too_many_lines",
    "cognitive_complexity",
    "excessive_nesting",
    "redundant_clone",
    "assigning_clones",
    "needless_pass_by_ref_mut",
    "clone_on_ref_ptr",
    "mut_mut",
)
SOURCE_COUNTS = ("long_comments", "tuple_params")
LINTS = CLIPPY_LINTS + SOURCE_COUNTS

FIGURES = re.compile(r"\(\d+/\d+\)")


class Refused(Exception):
    """The delta cannot be measured; the gate refuses rather than pass."""


@dataclass
class Measurement:
    """What one tree measures: a count per lint, and each clippy finding as (lint, file, line, message)."""

    counts: dict[str, int]
    findings: list[tuple[str, str, int, str]] = field(default_factory=list)


def parse_findings(stream: str) -> list[tuple[str, str, int, str]]:
    """The structural findings of cargo's `--message-format=json` stream, each source site once, in order.

    Counted by the diagnostic's lint code, so styling, wrapping and wording cannot move a count. A
    stream that is not cargo's JSON, or whose build did not finish, refuses rather than read as zero.
    """
    seen: set[tuple[str, str, int, int, str]] = set()
    findings = []
    finished = False
    for line in stream.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            raise Refused(f"not a cargo JSON message: {line[:80]!r}") from None
        if record.get("reason") == "build-finished":
            finished = record.get("success") is True
        if record.get("reason") != "compiler-message":
            continue
        message = record["message"]
        code = (message.get("code") or {}).get("code") or ""
        lint = code.removeprefix("clippy::")
        if not code.startswith("clippy::") or lint not in CLIPPY_LINTS:
            continue
        primary = next((span for span in message["spans"] if span["is_primary"]), None)
        if primary is None:
            raise Refused(f"a {code} diagnostic names no source site: {message['message']!r}")
        # Cargo states a site once per unit that compiles it (a lib and its tests): one site, one finding.
        site = (lint, primary["file_name"], primary["line_start"], primary["column_start"], message["message"])
        if site not in seen:
            seen.add(site)
            findings.append((lint, primary["file_name"], primary["line_start"], message["message"]))
    if not finished:
        raise Refused("cargo's JSON stream states no finished build; no structure counts were taken")
    return findings


def git(*args: str, cwd: str) -> str:
    done = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if done.returncode != 0:
        raise Refused(f"git {' '.join(args)}: {done.stderr.strip()}")
    return done.stdout.strip()


def instrument_env(target: str) -> dict[str, str]:
    """One instrument for both trees: the head's toolchain and `clippy.toml`; `target` is the tree's own."""
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = target
    env["CLIPPY_CONF_DIR"] = REPO
    if "RUSTUP_TOOLCHAIN" not in env and shutil.which("rustup"):
        active = subprocess.run(["rustup", "show", "active-toolchain"], cwd=REPO, capture_output=True, text=True)
        if active.returncode == 0 and active.stdout.split():
            env["RUSTUP_TOOLCHAIN"] = active.stdout.split()[0]
    return env


def measure(tree: str, target: str) -> Measurement:
    """Clippy's structural lints over `tree` built in `target`, and the source counters over its files."""
    flags = ["-A", "clippy::all"]
    for name in CLIPPY_LINTS:
        flags += ["-W", f"clippy::{name}"]
    command = ["cargo", "clippy", "--workspace", "--all-targets", "--all-features", "--message-format=json", "--"]
    done = subprocess.run(command + flags, cwd=tree, env=instrument_env(target), capture_output=True, text=True)
    # The lints only warn, so clippy fails only when the tree does not build: never read that as a fall.
    if done.returncode != 0:
        sys.stderr.write("\n".join(done.stderr.splitlines()[-20:]) + "\n")
        raise Refused(f"clippy did not complete in {tree}; no structure counts were taken")
    findings = parse_findings(done.stdout)
    counts = collections.Counter(lint for lint, _, _, _ in findings)
    result = {name: counts.get(name, 0) for name in CLIPPY_LINTS}
    result["long_comments"] = comment_runs.count(os.path.join(tree, root) for root in comment_runs.ROOTS)
    result["tuple_params"] = tuple_params.count(os.path.join(tree, root) for root in tuple_params.ROOTS)
    return Measurement(result, findings)


@contextlib.contextmanager
def locked(path: str) -> Iterator[None]:
    """One run at a time per base checkout: two runs would check it out under each other."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def checkout(repo: str, tree: str, commit: str) -> None:
    """The cached base checkout at `commit`: one worktree reused across runs, made exact each time."""
    if os.path.isdir(tree) and not os.path.isfile(os.path.join(tree, ".git")):
        raise Refused(f"{tree} exists and is no linked git worktree; remove it or pass --base-tree")
    if os.path.isdir(tree):
        try:
            git("checkout", "-q", "--detach", "--force", commit, cwd=tree)
            git("clean", "-ffdxq", cwd=tree)
            return
        except Refused:
            # A checkout whose repository no longer knows it (a restored cache): add it again.
            shutil.rmtree(tree)
    git("worktree", "prune", cwd=repo)
    git("worktree", "add", "-q", "--detach", tree, commit, cwd=repo)


def new_findings(base: Measurement, head: Measurement, lint: str) -> list[str]:
    """The head's findings of `lint` beyond the base's, matched by file and message (line and figures moved)."""
    key = lambda finding: (finding[1], FIGURES.sub("(n/m)", finding[3]))  # noqa: E731
    extra = collections.Counter(key(f) for f in head.findings if f[0] == lint)
    extra.subtract(key(f) for f in base.findings if f[0] == lint)
    lines = []
    for (file, message), surplus in sorted(extra.items()):
        if surplus > 0:
            sites = sorted(f[2] for f in head.findings if f[0] == lint and key(f) == (file, message))
            lines.append(f"  +{surplus} {file}: {message} (head lines {', '.join(map(str, sites))})")
    return lines


def compare(base: Measurement, head: Measurement) -> tuple[int, list[str]]:
    """Exit status and report: 1 iff some lint's head count exceeds its base count."""
    status, report = 0, []
    for lint in LINTS:
        was, now = base.counts[lint], head.counts[lint]
        verdict = "ROSE" if now > was else ("fell" if now < was else "")
        report.append(f"{lint} {was} -> {now} {verdict}".rstrip())
        if now > was:
            status = 1
            report.extend(new_findings(base, head, lint))
            if lint == "long_comments":
                report.append("  the runs this change adds or lengthens: scripts/comment_runs.py --base <base>")
    return status, report


def render(counts: dict[str, int]) -> str:
    return "".join(f"{lint} {counts[lint]}\n" for lint in LINTS)


def main(
    argv: Sequence[str] | None = None, measure: Callable[[str, str], Measurement] = measure, repo: str = REPO
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--base", help="the commit the change is graded against: the PR's base, its parent in a stack")
    mode.add_argument("--report", action="store_true", help="print the counts and grade nothing")
    parser.add_argument("--bless", action="store_true", help="on a pass, record the counts (the item exit's record)")
    parser.add_argument("--base-tree", default=os.path.join(repo, "target", "structure-base"))
    args = parser.parse_args(argv)
    # One target directory per source path: cargo's fingerprints are mtimes of workspace-relative
    # paths, so a directory shared by two trees reuses one tree's crates, and replays its warnings, for the other.
    head_target = os.environ.get("CARGO_TARGET_DIR") or os.path.join(repo, "target", "structure")
    base_target = os.path.abspath(args.base_tree) + ".target"
    if args.bless and not args.base:
        parser.error("--bless records a graded pass, so it needs --base")
    try:
        if args.report:
            sys.stdout.write(render(measure(repo, head_target).counts))
            print("report only: no base was given, so nothing was graded")
            return 0
        fork = git("merge-base", args.base, "HEAD", cwd=repo)
        with locked(os.path.join(os.path.dirname(os.path.abspath(args.base_tree)), "structure-base.lock")):
            checkout(repo, args.base_tree, fork)
            base = measure(args.base_tree, base_target)
        head = measure(repo, head_target)
    except Refused as refusal:
        print(f"structure: refused: {refusal}", file=sys.stderr)
        return 2
    status, report = compare(base, head)
    print(f"structure: base {fork[:12]} (merge-base of {args.base} and HEAD) -> head, the working tree")
    print("\n".join(report))
    print("no count rose" if status == 0 else "a count rose in this change: lower it before this lands")
    if status == 0 and args.bless:
        with open(os.path.join(repo, "scripts", "structure-baseline.txt"), "w") as record:
            record.write(render(head.counts))
        print("recorded in scripts/structure-baseline.txt (no gate reads it)")
    return status


if __name__ == "__main__":
    sys.exit(main())
