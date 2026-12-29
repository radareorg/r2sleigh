"""The control shape of each C function: loops, switches and case labels, counted on tokens.

DWARF states no loop and no switch (doc/adr-dwarf-truth.md, "Control"), so both sides are read the same way: the
source after the preprocessor, and the C r2s prints. A loop is a ``for`` or a ``while`` token (a ``do`` always closes
with one ``while``, so ``do`` is not counted again), except the ``while`` of a braced ``do { } while (0)``, which
runs its body once (ROADMAP D887); a switch is a ``switch`` token; a case is a ``case`` token. A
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
class Switch:
    """One ``switch`` token: where it stands, and the ``case`` labels of its own body."""

    file: str
    line: int
    cases: int


@dataclass(frozen=True)
class Shape:
    """One function's control, as counted on its body's tokens."""

    name: str
    file: str
    line: int
    loops: int
    switches: int
    cases: int
    # Each switch in token order; None where a switch's body has no braces, so no label is known to be its own.
    sites: tuple[Switch, ...] | None = ()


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


def control_of(body: list[tuple[str, str, str, int]]) -> tuple[int, int, int, tuple[Switch, ...] | None]:
    """The loops, switches, cases and switch sites of a body, its tokens after its ``{``: O(tokens)."""
    counts = dict.fromkeys(SHAPE, 0)
    depth = 1
    sites: list[tuple[str, int]] = []
    labels: list[int] = []
    inside: list[tuple[int, int]] = []  # each open switch's index, and the depth of its body
    dos: list[int] = []  # the depth of each open braced ``do`` body
    closed_do = False
    braced = True
    for at, (kind, word, file, line) in enumerate(body):
        ends_do, closed_do = closed_do, False
        if word == "{":
            depth += 1
            if at and body[at - 1][1] == "do":
                dos.append(depth)
        elif word == "}":
            closed_do = bool(dos) and dos[-1] == depth
            if closed_do:
                dos.pop()
            depth -= 1
            while inside and inside[-1][1] > depth:
                inside.pop()
        elif kind == "name" and word in KEYWORD_SHAPE:
            if ends_do and [token[1] for token in body[at + 1:at + 4]] == ["(", "0", ")"]:
                continue
            counts[KEYWORD_SHAPE[word]] += 1
            if word == "switch":
                braced = braced and opens_a_brace(body, at + 1)
                inside.append((len(sites), depth + 1))
                sites.append((file, line))
                labels.append(0)
            elif word == "case" and inside:
                labels[inside[-1][0]] += 1
    held = tuple(Switch(*site, cases) for site, cases in zip(sites, labels)) if braced else None
    return counts["loops"], counts["switches"], counts["cases"], held


def opens_a_brace(body: list[tuple[str, str, str, int]], at: int) -> bool:
    """Whether the parenthesis group at ``at`` is followed by a ``{``."""
    depth = 0
    for index in range(at, len(body)):
        depth += {"(": 1, ")": -1}.get(body[index][1], 0)
        if depth == 0:
            return index + 1 < len(body) and body[index + 1][1] == "{"
    return False


def functions(text: str) -> list[Shape]:
    """Every function definition at file scope: a ``{`` at depth 0 right after a ``)`` whose ``(`` follows a name, or
    closes the declarator of a result that is a pointer to a function (``int (*f(int x))(int) {``)."""
    out: list[Shape] = []
    depth = 0
    seen: list[tuple[str, str, str, int]] = []
    parens: list[int] = []
    opened = -1
    groups: dict[int, int] = {}  # each ``)``'s index in ``seen``, and its ``(``'s
    current: Shape | None = None
    body: list[tuple[str, str, str, int]] = []
    for token in tokens(text):
        kind, word = token[0], token[1]
        if current is not None:
            if word == "{":
                depth += 1
            elif word == "}":
                depth -= 1
                if depth == 0:
                    out.append(Shape(current.name, current.file, current.line, *control_of(body)))
                    current, seen, parens, opened, body = None, [], [], -1, []
                    continue
            body.append(token)
            continue
        if depth > 0:
            depth += {"{": 1, "}": -1}.get(word, 0)
            if depth == 0:
                seen, parens, opened = [], [], -1
            continue
        if word == "{":
            opened = declared_parameters(seen, groups, opened)
            if seen and seen[-1][1] == ")" and not parens and opened > 0 and seen[opened - 1][0] == "name":
                name = seen[opened - 1]
                current = Shape(name[1], name[2], name[3], 0, 0, 0)
            depth = 1
            continue
        if word == ";":
            seen, parens, opened = [], [], -1
            continue
        if word == "(":
            parens.append(len(seen))
        elif word == ")" and parens:
            at = groups[len(seen)] = parens.pop()
            if not parens:
                opened = at
        seen.append(token)
    return out


def declared_parameters(seen: list[tuple[str, str, str, int]], groups: dict[int, int], opened: int) -> int:
    """The ``(`` of the declared function's own parameters, ``opened`` being the last parenthesis group's: in
    ``(*f(int x))(int)`` it is inside the group before. O(nesting)."""
    while opened > 0 and seen[opened - 1][1] == ")":
        group = opened - 1
        inner = groups.get(group - 1) if seen[group - 1][1] == ")" else None
        if inner is None or group not in groups or seen[groups[group] + 1][1] != "*":
            break
        opened = inner
    return opened


def shape_of(code: str, name: str) -> Shape | None:
    """The definition of ``name`` in r2s's C, or None where the text defines no function of that name."""
    found = [shape for shape in functions(code) if shape.name == name]
    return found[-1] if found else None
