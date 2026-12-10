#!/usr/bin/env python3
"""Which tiers a CI run grades: `ci.yml`'s `plan` job (ROADMAP D714, D729).

Reads EVENT, REQUESTED, BASE and LABELED_FULL from the environment, as the job's step sets
them, and prints `full=` and `equivalence=` lines for `$GITHUB_OUTPUT`.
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


class Tiers(NamedTuple):
    full: bool
    equivalence: bool


def tiers(event: str, requested: bool, base: str, labeled_full: bool) -> Tiers:
    """Every event but a pull request runs everything; a pull request on the trunk or labelled `full-ci` too.

    A pull request on a round's branch runs equivalence besides the first tier. O(len(base)).
    """
    full = event != "pull_request" or requested or base == TRUNK or labeled_full
    return Tiers(full=full, equivalence=full or ROUND_BASE.fullmatch(base) is not None)


def main() -> int:
    env = os.environ.get
    t = tiers(env("EVENT", ""), env("REQUESTED") == "true", env("BASE", ""), env("LABELED_FULL") == "true")
    print(f"full={str(t.full).lower()}")
    print(f"equivalence={str(t.equivalence).lower()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
