#!/usr/bin/env python3
"""Which tiers a CI run grades: `ci.yml`'s `plan` job (ROADMAP D714, D729).

Reads EVENT, REQUESTED, BASE, HEAD and LABELED_FULL from the environment, as the job's step sets
them, and prints `full=`, `equivalence=` and `mutants=` lines for `$GITHUB_OUTPUT`.
"""

from __future__ import annotations

import os
import re
import sys
from typing import NamedTuple

TRUNK = "master"
# A round's integration branch (`round-19`, a split round's `round-19b`) and its stacked items (`r19-d705`, `r19c-d773`);
# a stray match (`r2-fix`) only runs equivalence where it was not asked for.
ROUND_BASE = re.compile(r"round-[0-9]+[a-z]?|r[0-9]+[a-z]?-.+")
# A round's integration branch alone, as the head of its pull request on the trunk.
ROUND_BRANCH = re.compile(r"round-[0-9]+[a-z]?")


class Tiers(NamedTuple):
    full: bool
    equivalence: bool


def tiers(event: str, requested: bool, base: str, labeled_full: bool) -> Tiers:
    """Every event but a pull request runs everything; a pull request on the trunk or labelled `full-ci` too.

    A pull request on a round's branch runs equivalence besides the first tier. O(len(base)).
    """
    full = event != "pull_request" or requested or base == TRUNK or labeled_full
    return Tiers(full=full, equivalence=full or ROUND_BASE.fullmatch(base) is not None)


def mutants(event: str, graded: Tiers, base: str, head: str) -> bool:
    """Mutants on the changed lines (D769) grade an item's pull request in the equivalence or full tier.

    A round's branch on the trunk is exempt: it is its items' sum, each mutated at its own pull request.
    """
    round_to_trunk = base == TRUNK and ROUND_BRANCH.fullmatch(head) is not None
    return event == "pull_request" and (graded.full or graded.equivalence) and not round_to_trunk


def main() -> int:
    env = os.environ.get
    event, base = env("EVENT", ""), env("BASE", "")
    t = tiers(event, env("REQUESTED") == "true", base, env("LABELED_FULL") == "true")
    print(f"full={str(t.full).lower()}")
    print(f"equivalence={str(t.equivalence).lower()}")
    print(f"mutants={str(mutants(event, t, base, env('HEAD', ''))).lower()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
