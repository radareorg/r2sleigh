"""The control shape of each C function: loops, switches and case labels, counted on tokens.

DWARF states no loop and no switch (doc/adr-dwarf-truth.md, "Control"), so both sides are read the same way: the
source after the preprocessor, and the C r2s prints. A loop is a ``for`` or a ``while`` token (a ``do`` always closes
with one ``while``, so ``do`` is not counted again); a switch is a ``switch`` token; a case is a ``case`` token. A
loop written with ``goto`` is no loop here, on either side. One pass over the tokens: O(n) in the text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_TOKEN = re.compile(
    r"""(?P<marker>^\#\s*(?:line\s+)?(?P<line>\d+)\s+"(?P<file>(?:[^"\\]|\\.)*)"[^\n]*$)
      | (?P<directive>^\#[^\n]*$)
      | (?P<space>[ \t\r\f\v]+)
      | (?P<newline>\n)
      | (?P<comment>/\*.*?\*/|//[^\n]*)
      | (?P<string>(?:u8|[uUL])?"(?:[^"\\\n]|\\.)*")
      | (?P<char>(?:[uUL])?'(?:[^'\\\n]|\\.)*')
      | (?P<name>[A-Za-z_]\w*)
      | (?P<number>\.?\d(?:[\w.]|[eEpP][+-])*)
      | (?P<punct>.)""",
    re.VERBOSE | re.MULTILINE | re.DOTALL,
)
SHAPE = ("loops", "switches", "cases")
KEYWORD_SHAPE = {"for": "loops", "while": "loops", "switch": "switches", "case": "cases"}


@dataclass(frozen=True)
class Shape:
    """One function's control, as counted on its body's tokens."""

    name: str
    file: str
    line: int
    loops: int
    switches: int
    cases: int


def tokens(text: str):
    """``(kind, text, file, line)`` for each significant token; the preprocessor's line markers set file and line."""
    file, line = "", 1
    for found in _TOKEN.finditer(text):
        kind = found.lastgroup
        if kind == "marker":
            file, line = found.group("file"), int(found.group("line")) - 1
            continue
        if kind == "newline":
            line += 1
            continue
        if kind in ("space", "directive"):
            continue
        if kind == "comment":
            line += found.group(0).count("\n")
            continue
        yield kind, found.group(0), file, line


def functions(text: str) -> list[Shape]:
    """Every function definition at file scope: a ``{`` at depth 0 right after a ``)`` whose ``(`` follows a name."""
    out: list[Shape] = []
    depth = 0
    seen: list[tuple[str, str, str, int]] = []
    parens: list[int] = []
    opened = -1
    current: Shape | None = None
    counts = dict.fromkeys(SHAPE, 0)
    for token in tokens(text):
        kind, word = token[0], token[1]
        if current is not None:
            if word == "{":
                depth += 1
            elif word == "}":
                depth -= 1
                if depth == 0:
                    out.append(Shape(current.name, current.file, current.line, **counts))
                    current, seen, parens, opened = None, [], [], -1
            elif kind == "name" and word in KEYWORD_SHAPE:
                counts[KEYWORD_SHAPE[word]] += 1
            continue
        if depth > 0:
            depth += {"{": 1, "}": -1}.get(word, 0)
            if depth == 0:
                seen, parens, opened = [], [], -1
            continue
        if word == "{":
            if seen and seen[-1][1] == ")" and not parens and opened > 0 and seen[opened - 1][0] == "name":
                name = seen[opened - 1]
                current = Shape(name[1], name[2], name[3], 0, 0, 0)
                counts = dict.fromkeys(SHAPE, 0)
            depth = 1
            continue
        if word == ";":
            seen, parens, opened = [], [], -1
            continue
        if word == "(":
            parens.append(len(seen))
        elif word == ")" and parens:
            at = parens.pop()
            if not parens:
                opened = at
        seen.append(token)
    return out


def shape_of(code: str, name: str) -> Shape | None:
    """The definition of ``name`` in r2s's C, or None where the text defines no function of that name."""
    found = [shape for shape in functions(code) if shape.name == name]
    return found[-1] if found else None
