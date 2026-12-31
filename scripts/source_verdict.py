#!/usr/bin/env python3
"""What source-gold and DWARF-truth grade with alike: the engine's function list and the verdict on one type it states.

`tests/dwarf_truth/grade.py` fingerprints this file, not `differential_truth.py`, so a change to source-gold's own
scoring is no change to the DWARF harness (D802).
"""

from __future__ import annotations

import dataclasses
import json
import math
import re
import subprocess
import sys
from dataclasses import dataclass, field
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
# D883's `r2sleigh_unproven_u8*`, exactly: a pointer the engine claims, to a pointee no evidence proves.
UNPROVEN_POINTEE = c_types.pointer(c_types.CType(c_types.NAMED, name="r2sleigh_unproven_u8"))


def unproven(actual: c_types.CType) -> bool:
    """A type spelled through a carrier or hole typedef: the engine marks it unproven, so it is no silent claim."""
    return actual.kind == c_types.NAMED and UNPROVEN_RESULT.fullmatch(actual.name) is not None


def unproven_pointee(expected: c_types.CType, actual: c_types.CType) -> bool:
    """`r2sleigh_unproven_u8*` where the source's type is itself a pointer, of any depth: what it points at is what the
    spelling doubts, a missed level included. An integer, a struct or an array is no pointer, so the claim is wrong."""
    return actual == UNPROVEN_POINTEE and expected.kind == c_types.PTR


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


@dataclass(frozen=True)
class Pointee:
    """What grades a stated pointer to a recovered tag: the DWARF and the type DIE of the fact, and the layouts r2s's
    C defines (``layouts``). ``seen`` holds the (tag, DIE) pairs under comparison, so a recursive record terminates."""

    dwarf: object
    type_offset: int | None
    structs: dict[str, list]
    seen: frozenset = field(default=frozenset())


def verdict(expected: c_types.CType, actual: c_types.CType, marked: bool,
            pointee: Pointee | None = None) -> tuple[str, str | None, c_types.CType]:
    """One stated type against the source's: ``correct``, ``marked`` or ``silent``, the bucket of a wrong one, and the
    type the engine claims; ``marked`` is whether the function's record tells a reader not to trust it. A pointer to a
    recovered tag is graded by layout where ``pointee`` states the DIE (ruling 2026-12-23, doc/adr-dwarf-truth.md)."""
    if actual == expected:
        return "correct", None, actual
    if pointee is not None and expected.kind == c_types.PTR and recovered_tag(actual) is not None:
        how, bucket = recovered_verdict(actual, pointee)
        return ("marked" if marked and how == "silent" else how), bucket, actual
    word = unstated_sign(expected, actual)
    actual = actual if word else claimed(actual)
    doubted = unproven(actual) or unproven_pointee(expected, actual)
    how = "marked" if marked or doubted or word else "silent"
    return how, "unstated_sign" if word else c_types.classify(expected, actual), actual


# ------------------------------------------------------------------ a recovered tag, graded by layout

# r2types's record tags (`crates/r2types/src/records.rs`, `tags`): the spelling says the engine laid the record out.
RECOVERED_TAG = re.compile(r"(?:struct|union) (fcn_[0-9a-f]+_(?:arg\d+|at_[0-9a-f]+(?:_\d+)?))")
# A record r2s prints: member lines up to the first line that opens with `}`; what follows the brace (a typedef's name,
# an attribute) is kept.
_RECORD = re.compile(r"^(typedef )?(struct|union) (?:(\w+) )?\{\n((?:(?!\}).*\n)*)\}(.*);$", re.MULTILINE)
# A typedef with no body: of a scalar, a pointer, a function, an array, or a record the C leaves incomplete.
_ALIAS = re.compile(r"^typedef [^{\n;]*\b([A-Za-z_]\w*)(?:\)?(?:\(.*\)|\[\d*\]))*;", re.MULTILINE)
_NAME = re.compile(r"[A-Za-z_]\w*")
# A definition `_RECORD` cannot read, by its tag and what follows its brace: its facts are unread, by name.
_OPENED = re.compile(r"^(?:typedef )?(struct|union)\b ?(\w*)[^;\n()]*\{[^\n]*\n(?:(?!\}).*\n)*(?:\}(.*))?", re.MULTILINE)
_BITS = re.compile(r"(.*\w)\s*:\s*(\d+)")
# The rest of a struct from a member the gate cannot lay out: its bytes, and every later member's offset, are unknown.
UNKNOWN = (None, None, None)


def recovered_tag(actual: c_types.CType) -> str | None:
    """The tag of a pointer to a record r2s recovered, spelled as r2types names one; None for any other type."""
    if actual.kind != c_types.PTR or actual.target is None or actual.target.kind != c_types.NAMED:
        return None
    found = RECOVERED_TAG.fullmatch(actual.target.name)
    return found.group(1) if found else None


# The prelude typedefs that declare a C type (`r2dec::prelude::result_typedef`): `uintN_t`, `float`, `double`.
_PRELUDE = re.compile(r"r2sleigh_(?:word|result|unread|unproven)_(?:u(8|16|32|64)|f(32|64))")


def size_align(ty: c_types.CType, extents: dict[str, tuple[int, int]]) -> tuple[int, int] | None:
    """``(sizeof, _Alignof)`` of a member type under the LP64 ABIs graded, x86-64 SysV and AAPCS64, which agree here: a
    scalar is aligned to its size, an array to its element, a struct to its strictest member (``extents``); None where
    the gate does not know the type."""
    if ty.kind == c_types.ARRAY:
        element = size_align(ty.target, extents) if ty.target is not None and ty.count is not None else None
        return None if element is None else (element[0] * ty.count, element[1])
    size = None
    if ty.kind in (c_types.INT, c_types.FLOAT):
        size = ty.width
    elif ty.kind == c_types.BOOL:
        size = 1
    elif ty.kind == c_types.PTR:
        size = 8
    elif ty.kind == c_types.NAMED:
        word = _PRELUDE.fullmatch(ty.name)
        if word:
            size = int(word.group(1) or word.group(2)) // 8
        else:
            return extents.get(ty.name)
    return (size, size) if size in (1, 2, 4, 8, 16) else None


def member_line(line: str) -> tuple[c_types.CType, str, int | None] | None:
    """The type, the name and a bit-field's width of one member line, in any declarator C has; None where unreadable."""
    text = line.strip()
    bits = _BITS.fullmatch(text[:-1])
    try:
        parser = c_types.Parser(c_types.tokenize(bits.group(1) if bits else text[:-1]))
        ty = parser.declarator(parser.specifiers(), named=True)
        parser.finish()
    except c_types.ParseError:
        return None
    return (ty, parser.name, int(bits.group(2)) if bits else None) if parser.name and text.endswith(";") else None


def innermost(ty: c_types.CType) -> tuple[c_types.CType, tuple[int | None, ...]]:
    """What an array holds after every dimension, and the dimensions, outermost first."""
    counts: tuple[int | None, ...] = ()
    while ty.kind == c_types.ARRAY and ty.target is not None:
        ty, counts = ty.target, (*counts, ty.count)
    return ty, counts


def bit_field(ty: c_types.CType, width: int) -> c_types.CType:
    """A bit-field as an entry of a layout: a name no type of the source has, so it equals none."""
    return c_types.CType(c_types.NAMED, name=f"{c_types.spell(ty)} : {width}")


def is_bit_field(ty: c_types.CType) -> bool:
    return ty.kind == c_types.NAMED and " : " in ty.name


@dataclass
class Laid:
    """The members of one body, as ``Records`` holds them, its size and alignment, and the line that ended the layout."""

    layout: list = field(default_factory=list)
    arrays: list = field(default_factory=list)
    members: list = field(default_factory=list)
    bits: list = field(default_factory=list)
    extent: tuple[int, int] | None = None
    unread: str | None = None


@dataclass
class Records:
    """What r2s's C states of each record it defines, under the name C spells it by: ``struct T`` for a tag and ``T``
    for a typedef of an untagged record, so the two name spaces stay apart (C17 6.2.3)."""

    # Each struct's `(offset, size, type)`, a nested struct's and each element's members at their offsets in the outer.
    structs: dict[str, list] = field(default_factory=dict)
    # Each struct's arrays of records whole, `(offset, size, array type)`: `structs` flattens them and loses the count.
    arrays: dict[str, list] = field(default_factory=dict)
    # Each struct's members as its C states them, `(offset, size, type, name)`; a bit-field is in `bits` alone.
    members: dict[str, list] = field(default_factory=dict)
    # Each struct's bit-fields, `(first bit, width, type, name)`, a nested struct's at their bits in the outer.
    bits: dict[str, list] = field(default_factory=dict)
    # Each union's arms, `(name, record)`: `record` is a key of the maps above that holds the arm as its one member.
    unions: dict[str, list] = field(default_factory=dict)
    # Each record with a line the gate cannot read, and that line.
    unread: dict[str, str] = field(default_factory=dict)
    extents: dict[str, tuple[int, int]] = field(default_factory=dict)

    def lay(self, lines: list[str]) -> Laid:
        """The members of ``lines`` as the target ABI's C compiler lays them out (``size_align``). A line the gate cannot
        lay out ends the layout with ``UNKNOWN``. ``_pad`` members hold bytes and state no field. O(members stated)."""
        laid, bit, strictest = Laid(), 0, 1
        for line in lines:
            read = member_line(line)
            sized = size_align(read[0], self.extents) if read is not None else None
            if sized is None or read[2] is not None and not self._holds_bits(read, sized):
                laid.layout.append(UNKNOWN)
                laid.unread = line.strip()
                return laid
            (ty, name, width), (size, align) = read, sized
            strictest, states = max(strictest, align), not name.startswith("_pad")
            if width is not None:
                # Both ABIs keep a named bit-field inside one unit of its type (SysV 3.1.2, AAPCS64 8.1.8).
                unit = size * 8
                bit = bit if bit // unit == (bit + width - 1) // unit else (bit + unit - 1) // unit * unit
                if states:
                    laid.bits.append((bit, width, ty, name))
                    laid.layout.append((bit // 8, (bit + width - 1) // 8 - bit // 8 + 1, bit_field(ty, width)))
                bit += width
                continue
            at = ((bit + 7) // 8 + align - 1) // align * align
            bit = (at + size) * 8
            if states:
                self._state(laid, at, size, ty, name)
        laid.extent = (((bit + 7) // 8 + strictest - 1) // strictest * strictest, strictest)
        return laid

    @staticmethod
    def _holds_bits(read: tuple, sized: tuple[int, int]) -> bool:
        return (read[0].kind in (c_types.INT, c_types.BOOL) or _PRELUDE.fullmatch(read[0].name) is not None) and (
            0 < read[2] <= sized[0] * 8)

    def _state(self, laid: Laid, at: int, size: int, ty: c_types.CType, name: str) -> None:
        element, counts = innermost(ty)
        count = math.prod(counts)
        laid.members.append((at, size, ty, name))
        if element.kind == c_types.NAMED and element.name in self.extents and element.name not in self.unions:
            # Flattened in place, as `members_of` lays DWARF's nested structs; `size_align` sized it, so it is whole.
            nested, step = self.structs[element.name], size // count if count else 0
            laid.layout += [(at + k * step + o, n, t) for k in range(count) for o, n, t in nested]
            if not counts:  # an array's elements are compared one level in, by the element's own record
                laid.bits += [(at * 8 + bit, *rest) for bit, *rest in self.bits[element.name]]
                laid.arrays += [(at + o, n, t) for o, n, t in self.arrays[element.name]]
        else:
            laid.layout.append((at, size, element))
        if counts and element.kind == c_types.NAMED and element.name in self.extents:
            laid.arrays.append((at, size, ty))

    def lay_union(self, names: list[str], lines: list[str]) -> tuple[Laid, list[tuple[str, str]] | None]:
        """A union's extent, that of its largest arm, and each arm laid as the one member of a record of its own."""
        arms, extents = [], [(0, 1)]
        for index, line in enumerate(lines):
            laid = self.lay([line])
            if laid.extent is None:
                return Laid([UNKNOWN], unread=laid.unread), None
            extents.append(laid.extent)
            if laid.layout:  # `_pad` holds bytes and states no arm
                arms.append((member_line(line)[1], f"{names[0]}{ARM}{index}{ARM}{line.strip()}"))
                self.define(arms[-1][1], laid, None)
        strictest = max(align for _, align in extents)
        size = (max(size for size, _ in extents) + strictest - 1) // strictest * strictest
        return Laid([UNKNOWN], extent=(size, strictest)), arms

    def define(self, name: str, laid: Laid, arms: list[tuple[str, str]] | None) -> None:
        """One definition of ``name``; a second that differs leaves the name with no layout."""
        agrees = name not in self.structs or (
            (self.structs[name], self.extents.get(name)) == (laid.layout, laid.extent)
            and self.unions.get(name) == arms and _dimensions(self.members[name]) == _dimensions(laid.members))
        self.structs[name] = laid.layout if agrees else [UNKNOWN]
        for held, found in ((self.arrays, laid.arrays), (self.members, laid.members), (self.bits, laid.bits)):
            held[name] = found if agrees and held.get(name, found) == found else []
        if agrees and laid.extent is not None:
            self.extents[name] = laid.extent
            if arms is not None:
                self.unions[name] = arms
        else:
            self.extents.pop(name, None)
            self.unions.pop(name, None)
            self.unread.setdefault(name, laid.unread or f"a second definition of {name}")


def _dimensions(members: list) -> list:
    """Each member of several dimensions: a layout keeps its element alone, so two definitions are compared by these."""
    return [m[:3] for m in members if m[2].kind == c_types.ARRAY and m[2].target.kind == c_types.ARRAY]


def layouts(code: str) -> dict[str, list[tuple[int, int, c_types.CType]]]:
    """Each struct's members, an array of structs flattened element by element (``Records.structs``)."""
    return {name: laid for name, laid in records(code).structs.items() if ARM not in name}


# What joins a union's name and its arm's position in the arm's own record: no name of C has it.
ARM = "."


def records(code: str) -> Records:
    """Each record the C defines (``Records``). A union states no struct layout, so ``structs`` holds ``UNKNOWN`` alone
    for it and its arms are laid apart. So does every name of a definition the gate cannot read (a tag and a typedef at
    once, more than a name after the brace), and a name with a second, different definition."""
    out = Records()
    for name in _ALIAS.findall(code):
        out.define(name, Laid([UNKNOWN]), None)
        out.unread.pop(name, None)  # r2s states no body, so no line of it is unread
    read = set()
    for found in _RECORD.finditer(code):
        typedef, keyword, tag, body, after = found.groups()
        read.add(found.start())
        names = ([f"{keyword} {tag}"] if tag else []) + (_NAME.findall(after) if typedef else [])
        lines, arms = body.splitlines(), None
        if after.strip() not in ("", *names[:1]):
            laid = Laid([UNKNOWN], unread=found.group(0).splitlines()[-1])
        elif keyword == "struct":
            laid = out.lay(lines)
        else:
            laid, arms = out.lay_union(names, lines)
        for name in names:
            out.define(name, laid, arms)
    for opened in _OPENED.finditer(code):
        keyword, tag, after = opened.groups()
        for name in [] if opened.start() in read else ([f"{keyword} {tag}"] if tag else []) + _NAME.findall((after or "").split("/*")[0]):
            if name not in out.structs:
                out.define(name, Laid([UNKNOWN], unread=opened.group(0).splitlines()[0]), None)
    return out


def bit_field_bytes(dwarf, member, base: int) -> tuple[int, int] | None:
    """The bytes a bit-field's bits lie in (DWARF 4's data bit offset), else its stated storage unit (DWARF 2's);
    None where DWARF states neither, so no byte range is known."""
    if member.bit_offset is not None:
        first = base * 8 + member.bit_offset
        return first // 8, -(-(first + member.bit_size) // 8)
    unit = member.byte_size or dwarf.type(member.type_offset).size
    return (base + member.offset, base + member.offset + unit) if unit else None


def first_bit(dwarf, member, arm: bool) -> int | None:
    """A bit-field's first bit in its struct or union, in either form DWARF states it (little endian); None where it
    states neither, but a union's arm starts at the union."""
    if member.bit_offset is not None:
        return member.bit_offset
    if member.unit_bit is None:
        return 0 if arm else None
    unit = member.byte_size or dwarf.type(member.type_offset).size
    return (member.offset + unit) * 8 - member.unit_bit - member.bit_size if unit else None


def _subrange_count(bound) -> int | None:
    """Elements one ``DW_TAG_subrange_type`` states: its count, else its upper bound + 1; None where it states no
    constant bound, or a lower bound other than C's 0 or a stride, so the extent is not C's."""
    if any(name in bound.attrs for name in ("DW_AT_byte_stride", "DW_AT_bit_stride")):
        return None
    if bound.number("DW_AT_count") is not None:
        return bound.number("DW_AT_count")
    if "DW_AT_lower_bound" in bound.attrs and bound.number("DW_AT_lower_bound") != 0:
        return None
    upper = bound.number("DW_AT_upper_bound")
    return None if upper is None else upper + 1


def _array_size(dwarf, die) -> int | None:
    """An array's bytes: the product of every subrange's count (``int a[2][3]`` is 6 elements, not 2) times its
    element's; 0 for a first dimension of no bound (a flexible array) or of zero elements. None where any bound but the
    first states no constant, or the element states no size."""
    if any(name in die.attrs for name in ("DW_AT_byte_stride", "DW_AT_bit_stride")):
        return None
    bounds = [child for child in die.children if child.tag == "DW_TAG_subrange_type"]
    elements = 1 if bounds else 0  # an array of no subrange states no element
    for index, bound in enumerate(bounds):
        stated = any(name in bound.attrs for name in ("DW_AT_count", "DW_AT_upper_bound"))
        if not stated and index == 0:
            elements = 0  # `T a[]` or `T a[][n]`: no element is stated
            continue
        count = _subrange_count(bound) if stated else None
        if count is None:
            return None  # a VLA's bound, or an inner dimension of no bound
        elements *= count
    if not elements:
        return 0  # a flexible or zero-length array
    element = stated_size(dwarf, die.ref("DW_AT_type"))
    return None if element is None else elements * element


def stated_size(dwarf, type_offset: int | None) -> int | None:
    """The bytes a member's type holds: its stated byte size, an array's from every subrange (`dwarf.type` counts only
    the first), else `dwarf.type`'s size; 0 only where DWARF states zero; None where it states none."""
    base = dwarf.strip(type_offset)
    die = dwarf.index.get(base) if base is not None else None
    if die is None or die.flag("DW_AT_declaration") or "DW_AT_signature" in die.attrs:
        return None
    if "DW_AT_byte_size" in die.attrs:
        return die.number("DW_AT_byte_size")
    if die.tag == "DW_TAG_array_type":
        return _array_size(dwarf, die)
    return dwarf.type(type_offset).size or None


def members_of(dwarf, struct: int, base: int = 0, prefix: str = "", depth: int = 0,
               arm: int | None = None) -> tuple[list, list] | None:
    """``([(offset, size, type DIE, name)], unstated)`` of a defined struct, a nested struct's members in place of it
    at their offsets in the outer one; arrays and unions stay whole. ``unstated`` is each ``[start, end)`` of bytes a
    left-out member holds that DWARF does not lay out: a bit-field's, or from a last member DWARF states as zero-size on
    (end None, clamped to a nested struct's extent unless that is the outer tail). None where DWARF cannot say, or
    states no size for a member. ``arm`` lays one arm of a union alone."""
    if depth > 8:
        return None
    try:
        members = dwarf.members(struct)
    except ValueError:
        return None
    members = members if arm is None else [members[arm]]
    out, unstated = [], []
    for index, member in enumerate(members):
        last = index == len(members) - 1
        if member.bit_size is not None:
            bits = bit_field_bytes(dwarf, member, base)
            if bits is None:
                return None
            unstated.append(bits)
            continue
        size = stated_size(dwarf, member.type_offset)
        if size is None:
            return None  # a member of no stated size: no byte past its offset is known, as for a bit-field
        if size == 0:
            if last:  # a flexible array: the only bytes past the struct's size; one not last states no byte
                unstated.append((base + member.offset, None))
            continue
        inner = dwarf.strip(member.type_offset)
        die = dwarf.index.get(inner) if inner is not None else None
        name = f"{prefix}{member.name}"
        if die is not None and die.tag == "DW_TAG_structure_type" and not die.flag("DW_AT_declaration"):
            nested = members_of(dwarf, inner, base + member.offset, f"{name}.", depth + 1)
            if nested is None:
                return None
            out += nested[0]
            end = base + member.offset + size
            unstated += [(start, stop if stop is not None or last else end) for start, stop in nested[1]]
            continue
        out.append((base + member.offset, size, member.type_offset, name))
    return out, unstated


def bit_fields_of(dwarf, struct: int, base: int = 0, arm: int | None = None) -> list[tuple[int, int, int, str]] | None:
    """``(first bit, width, type DIE, name)`` of each bit-field of a defined struct, a nested struct's at its bits in the
    outer one; None where DWARF states no first bit. A struct ``members_of`` lays out."""
    out: list[tuple[int, int, int, str]] = []
    for member in dwarf.members(struct) if arm is None else [dwarf.members(struct)[arm]]:
        if member.bit_size is not None:
            if (first := first_bit(dwarf, member, arm is not None)) is None:
                return None
            out.append((base * 8 + first, member.bit_size, member.type_offset, member.name))
            continue
        inner = dwarf.strip(member.type_offset)
        die = dwarf.index.get(inner) if inner is not None else None
        if die is not None and die.tag == "DW_TAG_structure_type":
            nested = bit_fields_of(dwarf, inner, base + member.offset)
            if nested is None:
                return None
            out += nested
    return out


def _pointee(dwarf, pointer_offset: int | None, decay: bool) -> int | None:
    """The type DIE a pointer type points at, or where ``decay`` an array's element (the pointer it decays to)."""
    stripped = dwarf.strip(pointer_offset)
    die = dwarf.index.get(stripped) if stripped is not None else None
    if die is None or not (die.tag == "DW_TAG_pointer_type" or decay and die.tag == "DW_TAG_array_type"):
        return None
    return die.ref("DW_AT_type")


def pointed_struct(dwarf, pointer_offset: int | None, decay: bool = False) -> int | None:
    """The DIE of the defined struct a pointer type (or where ``decay`` an array) points at; None otherwise."""
    target = dwarf.strip(_pointee(dwarf, pointer_offset, decay))
    struct = dwarf.index.get(target) if target is not None else None
    if struct is None or struct.tag != "DW_TAG_structure_type" or struct.flag("DW_AT_declaration"):
        return None
    return target


def _stated(dwarf, offset: int | None) -> c_types.CType | None:
    """A member's type as a fact states it: qualifiers off the top, an array kept whole; None where c_types cannot."""
    try:
        return dataclasses.replace(c_types.from_dwarf(dwarf, offset), const=False, volatile=False)
    except c_types.NotExpressible:
        return None


def pointee_layout(dwarf, pointer_offset: int | None) -> tuple[int, list, list] | None:
    """``(size, [(offset, size, type, type DIE)], unstated)`` of the object a pointer type points at: a defined
    struct's members, or a scalar as one member at 0. None where DWARF states no layout (void, a union, a
    declaration). Every byte neither a member nor ``unstated`` holds is padding or past the size."""
    struct = pointed_struct(dwarf, pointer_offset, decay=True)
    if struct is not None:
        size = dwarf.index[struct].number("DW_AT_byte_size")
        laid = members_of(dwarf, struct)
        if size is None or laid is None:
            return None
        return size, [(o, s, _stated(dwarf, t), t) for o, s, t, _ in laid[0]], laid[1]
    target = _pointee(dwarf, pointer_offset, decay=True)
    if target is None:
        return None
    ty = _stated(dwarf, target)
    size = dwarf.type(target).size
    if ty is None or ty.kind not in (c_types.INT, c_types.BOOL, c_types.FLOAT, c_types.PTR) or not size:
        return None
    return size, [(0, size, ty, target)], [(size, None)]  # a scalar may head an array: past it, nothing is stated


def _aggregate(ty: c_types.CType | None) -> bool:
    return ty is None or ty.kind == c_types.ARRAY or (
        ty.kind == c_types.NAMED and ty.name.startswith(("struct ", "union ")))


def _unstated_only(offset: int, size: int, unstated: list) -> bool:
    """Whether DWARF leaves every byte of ``[offset, offset + size)`` unstated, not padding or past its size.
    ``O(u log u)`` in the unstated ranges."""
    reached = offset
    for start, end in sorted(unstated, key=lambda r: r[0]):
        if start > reached:
            break
        reached = max(reached, float("inf") if end is None else end)
    return reached >= offset + size


def _member_verdict(offset: int, size: int, ty: c_types.CType, laid: tuple[int, list, list],
                    pointee: Pointee) -> str:
    """One member r2s states against DWARF's at that offset: ``correct``, ``marked`` (DWARF keeps the bytes whole or
    unstated, or r2s doubts the member) or ``silent``."""
    _, items, unstated = laid
    item = next((i for i in items if i[0] <= offset < i[0] + i[1]), None)
    if item is None:
        into = any(offset < at + extent and at < offset + size for at, extent, _, _ in items)
        return "marked" if not into and _unstated_only(offset, size, unstated) else "silent"
    at, extent, expected, type_offset = item
    if offset + size > at + extent:
        return "silent"  # one stated member over two of DWARF's
    if expected is None and _pointee(pointee.dwarf, type_offset, decay=False) is not None:
        # A pointer c_types cannot spell (to an incomplete type): an integer there still disagrees.
        return "silent" if offset != at or size != extent or ty.kind != c_types.PTR else "marked"
    if expected is not None and expected.kind == c_types.ARRAY and expected.count:
        element = expected.target
        if element is None or _aggregate(element) or extent % expected.count:
            return "marked"
        width = extent // expected.count
        if (offset - at) % width or size % width:
            return "silent"
        array = pointee.dwarf.index.get(pointee.dwarf.strip(type_offset))
        expected, type_offset = element, array.ref("DW_AT_type") if array is not None else None
    elif _aggregate(expected):
        return "marked"
    elif offset != at or size != extent:
        return "silent"
    if ty.kind == c_types.NAMED and (ty.name.startswith(("struct ", "union ")) or ty.name in pointee.structs):
        return "marked"  # a union by value, under its tag or its typedef's name
    member = Pointee(pointee.dwarf, type_offset, pointee.structs, pointee.seen)
    return verdict(c_types.decay(expected), ty, False, member)[0]


def recovered_verdict(actual: c_types.CType, pointee: Pointee) -> tuple[str, str]:
    """A pointer to a recovered tag: ``correct`` only where every member it states matches DWARF's type at that offset
    (so none lies past DWARF's size); ``silent`` where any disagrees; ``marked`` (its spelling's doubt) otherwise."""
    tag = recovered_tag(actual)
    key = (tag, pointee.type_offset)
    if key in pointee.seen:
        return "correct", "recovered_layout"  # a recursive record: the members under comparison decide
    # `layouts` reads struct definitions only: a union's members all sit at 0, so a struct's offsets never grade one.
    stated = pointee.structs.get(actual.target.name)
    laid = pointee_layout(pointee.dwarf, pointee.type_offset)
    if not stated or laid is None:
        return "marked", "recovered_unchecked"
    inner = Pointee(pointee.dwarf, pointee.type_offset, pointee.structs, pointee.seen | {key})
    hows = ["marked" if (o, s, ty) == UNKNOWN else _member_verdict(o, s, ty, laid, inner) for o, s, ty in stated]
    if "silent" in hows:
        return "silent", "recovered_member"
    if all(how == "correct" for how in hows):
        return "correct", "recovered_layout"
    return "marked", "recovered_unchecked"
