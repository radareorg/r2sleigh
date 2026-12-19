#!/usr/bin/env python3
"""What source-gold and DWARF-truth grade with alike: the engine's function list and the verdict on one type it states.

`tests/dwarf_truth/grade.py` fingerprints this file, not `differential_truth.py`, so a change to source-gold's own
scoring is no change to the DWARF harness (D802).
"""

from __future__ import annotations

import dataclasses
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests" / "equiv"))
import c_types  # noqa: E402


def r2s(binary: Path, commands: str, r2s_bin: str) -> subprocess.CompletedProcess:
    """Ask the shell, and let a refusal answer.

    A refused function is a fact this harness scores rather than an error, so a
    non-zero exit is read for its output like any other.
    """
    return subprocess.run(
        [r2s_bin, "-q", "-c", commands, str(binary)],
        capture_output=True, text=True, errors="replace", timeout=1800, check=False,
    )


class Unreadable(Exception):
    """r2s or readelf gave an answer the gate cannot read, and scoring past it would grade a guess.

    `causes` is in the order the items were read, which is address order for a `pddj`.
    """

    def __init__(self, binary: Path, command: str, causes: dict[str, str]) -> None:
        super().__init__(f"no readable `{command}` answer for {len(causes)} item(s) of {binary}")
        self.binary = binary
        self.command = command
        self.causes = causes


def listing(binary: Path, r2s_bin: str) -> dict[int, str]:
    """Every function the engine believes this binary has, by address, with the name it gives it.

    A recorded fact has to be keyed by something that survives a rebuild, and
    an address does not: the same source compiled on another machine puts the
    same function somewhere else.
    """
    try:
        rows = json.loads(r2s(binary, "aflj", r2s_bin).stdout)
        if not all(isinstance(row["addr"], int) for row in rows):
            raise TypeError("an address that is no number")
        if not all(isinstance(row["name"], str) for row in rows):
            raise TypeError("a name that is no string")
        return {row["addr"]: row["name"] for row in rows}
    except (subprocess.TimeoutExpired, OSError) as error:
        raise Unreadable(binary, "aflj", {"": f"r2s did not answer ({error})"}) from error
    except (json.JSONDecodeError, TypeError, KeyError) as error:
        raise Unreadable(binary, "aflj", {"": f"not a list of functions ({error})"}) from error


# D201's carrier typedef states where the machine leaves a result and claims no C type (doc/adr-scratch-result.md);
# D165's hole typedef states a slot the body never reads and claims none either (doc/adr-call-boundary.md);
# D265's word typedef states an integer's width and no sign, alone or as a pointee;
# D610's unproven parameter typedef states a parameter's carrier, its cause on the proof line.
UNPROVEN_RESULT = re.compile(r"r2sleigh_result_u\d+|r2sleigh_unread_[uf]\d+|r2sleigh_unproven_u\d+")
UNSTATED_WORD = re.compile(r"r2sleigh_word_u(\d+)")


def unproven(actual: c_types.CType) -> bool:
    """A type spelled through a carrier or hole typedef: the engine marks it unproven, so it is no silent claim."""
    return actual.kind == c_types.NAMED and UNPROVEN_RESULT.fullmatch(actual.name) is not None


def unstated_sign(expected: c_types.CType, actual: c_types.CType) -> bool:
    """The word typedef where the source has an integer of its width, at the same pointer depth: only the sign is left
    unstated, which the word marks."""
    while expected.kind == actual.kind == c_types.PTR and expected.target is not None and actual.target is not None:
        expected, actual = expected.target, actual.target
    word = UNSTATED_WORD.fullmatch(actual.name) if actual.kind == c_types.NAMED else None
    return word is not None and expected.kind == c_types.INT and expected.width * 8 == int(word.group(1))


def claimed(actual: c_types.CType) -> c_types.CType:
    """The word typedef as the unsigned integer it is: everywhere it does not stand for an unstated sign, it claims that
    integer, so a pointer or width it gets wrong is graded as any other spelling's."""
    if actual.kind == c_types.PTR and actual.target is not None:
        return dataclasses.replace(actual, target=claimed(actual.target))
    word = UNSTATED_WORD.fullmatch(actual.name) if actual.kind == c_types.NAMED else None
    if word is None:
        return actual
    return c_types.CType(c_types.INT, int(word.group(1)) // 8, False)


def verdict(expected: c_types.CType, actual: c_types.CType, marked: bool) -> tuple[str, str | None, c_types.CType]:
    """One stated type against the source's: ``correct``, ``marked`` or ``silent``, the bucket of a wrong one, and the
    type the engine claims; ``marked`` is whether the function's record tells a reader not to trust it."""
    if actual == expected:
        return "correct", None, actual
    word = unstated_sign(expected, actual)
    actual = actual if word else claimed(actual)
    how = "marked" if marked or unproven(actual) or word else "silent"
    return how, "unstated_sign" if word else c_types.classify(expected, actual), actual
