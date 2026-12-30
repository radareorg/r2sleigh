"""Each fact the DWARF-truth corpus grades, from what a debug build states and what r2s answers (doc/adr-dwarf-truth.md).

This module is what is graded: a change here, in the truth or in the corpus moves the baseline's ``harness``,
and only then may a recorded fact change for a reason other than r2s (``grade.py --truth-changed``).
"""

from __future__ import annotations

import dataclasses
import itertools
import hashlib
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build as corpus  # noqa: E402
import source  # noqa: E402
import truth as truths  # noqa: E402
from truth import c_types, scalar  # noqa: E402

sys.path.insert(0, str(corpus.REPO / "scripts"))
sys.path.insert(0, str(corpus.REPO / "tests" / "equiv"))
import source_verdict  # noqa: E402
from source_verdict import layouts, records  # noqa: E402,F401  (the layout reader's owner)
import r2s_batch  # noqa: E402

CLASSES = (
    "signature.return", "signature.param_count", "signature.param_type",
    "locals.count", "locals.slot_type", "struct.member", "globals.referenced",
    "control.loops", "control.switches", "control.cases",
)
VERDICTS = ("correct", "marked", "silently_wrong", "missing")
_SLOT_NAME = re.compile(r"stack_([mp])(\d+)(?:_\d+)?")
_SLOT_LOCATION = re.compile(r"stack:([+-])0x([0-9a-f]+)")
_ADDR_LOCATION = re.compile(r"addr:0x([0-9a-f]+)")
_HEX = re.compile(r"\b0x([0-9a-fA-F]+)")


@dataclass
class Fact:
    cls: str
    verdict: str
    label: str
    bucket: str = ""
    detail: str = ""
    # Emitted only because r2s claims it (a spurious global): no truth owns it, so no fact count holds it.
    claimed: bool = False

    @property
    def ident(self) -> str:
        return f"{self.cls}: {self.label}"


def digest(ident: str) -> str:
    """A silent fact's identity as the baseline records it: the source fact, not what r2s said of it."""
    return hashlib.sha256(ident.encode()).hexdigest()[:12]


class Tally:
    def __init__(self) -> None:
        self.counts = {cls: dict.fromkeys(VERDICTS, 0) for cls in CLASSES}
        self.graded = dict.fromkeys(CLASSES, 0)
        self.silent: list[str] = []
        self.silent_facts: list[str] = []
        self.buckets: Counter = Counter()

    def add(self, fact: Fact) -> None:
        self.counts[fact.cls][fact.verdict] += 1
        self.graded[fact.cls] += not fact.claimed
        if fact.verdict in ("marked", "silently_wrong") and fact.bucket:
            self.buckets[f"{fact.cls}:{fact.verdict}:{fact.bucket}"] += 1
        if fact.verdict == "silently_wrong":
            self.silent.append(fact.ident + fact.detail)
            self.silent_facts.append(fact.ident)


# ------------------------------------------------------------------ what r2s says


# What a residual doubts (doc/adr-dwarf-truth.md, "Marked"): each fact is marked only by r2s's doubt about it.
RESULT_CAUSES = {"unproven-return", "unspecified-above"}
ARITY_CAUSES = {"unadmitted-argument", "variadic-tail"}
# r2dec's `GapKind::ends_control`, and the gap a return the interface proves no result for is spelled with.
CONTROL_GAPS = {"UnresolvedIndirectBranch", "TransferNotFollowed", "TailTransferNotRendered"}
RESULT_GAPS = {"UnprovenReturn"}


@dataclass(frozen=True)
class Doubts:
    """What the record says r2s does not trust: its result, its parameter list, its control shape, that its
    locals are as many as the source's, and that its loop statements are all its loops."""
    result: bool = False
    arity: bool = False
    control: bool = False
    local_count: bool = False
    loop_count: bool = False


def doubts_of(record: dict) -> Doubts:
    causes = {r.get("cause") for r in record.get("residuals", [])}
    gaps = {r.get("gap") for r in record.get("residuals", [])}
    verdict = record.get("verdict") or {}
    unassigned = {u.get("cause") for u in verdict.get("unassigned", [])}
    return Doubts(result=bool(causes & RESULT_CAUSES or gaps & RESULT_GAPS),
                  arity=bool((causes | unassigned) & ARITY_CAUSES),
                  control=bool(gaps & CONTROL_GAPS),
                  local_count=verdict.get("source_local_count_unknown") is True,
                  loop_count=verdict.get("loop_count_incomplete") is True)


@dataclass
class Said:
    proto: c_types.Prototype
    doubts: Doubts
    locals: list[tuple[str, str, str]]
    # Each address the body forms, and whether every statement forming it is a residual's.
    globals: dict[int, bool]
    code: str
    body: str
    shape: source.Shape | None
    structs: dict[str, list]
    # Each struct's arrays of structs, whole (`source_verdict.records`).
    arrays: dict[str, list] = field(default_factory=dict)
    # Each struct's members with their names, as its C states them (`source_verdict.records`).
    members: dict[str, list] = field(default_factory=dict)


def read_answer(answer: r2s_batch.Answer) -> Said | str:
    record = answer.record
    try:
        proto = c_types.parse_prototype(record["signature"])
    except c_types.ParseError as error:
        return f"signature {record['signature']!r} is no prototype ({error})"
    code = record["code"]
    start = code.find(f"{record['definition']}(")
    body = code[start:] if start >= 0 else ""
    variables = record.get("variables", [])
    residual_lines = {r.get("line") for r in record.get("residuals", [])}
    first = code.count("\n", 0, start) + 1 if start >= 0 else 0
    referenced: dict[int, bool] = {}
    for number, line in enumerate(body.split("\n"), first):
        for m in _HEX.finditer(line):
            address = int(m.group(1), 16)
            referenced[address] = referenced.get(address, True) and number in residual_lines
    for var in variables:
        found = _ADDR_LOCATION.fullmatch(var.get("location", ""))
        if found:
            referenced[int(found.group(1), 16)] = False
    structs, arrays, members = records(code)
    return Said(
        proto=proto, doubts=doubts_of(record),
        locals=[(v["name"], v["type"], v["location"]) for v in variables if v.get("kind") == "local"],
        globals=referenced, code=code, body=body, shape=source.shape_of(code, record["definition"]),
        structs=structs, arrays=arrays, members=members,
    )


def truth_of(b: corpus.Build, target, shapes) -> truths.Truth:
    """The build's truth, kept to the units its program is graded on (sbase's tools, not the libutil each links)."""
    truth = truths.read(b.debug, target, shapes)
    graded_units = next(p for p in corpus.manifest()["programs"] if p["name"] == b.program).get("grade")
    if graded_units:
        kept = {entry: fn for entry, fn in truth.functions.items()
                if any(fn.unit.endswith("/" + unit) for unit in graded_units)}
        truth.ungradable["outside the units the program is graded on"] = sorted(
            fn.name for entry, fn in truth.functions.items() if entry not in kept)
        truth.functions = kept
    return truth


def said_of(answer: r2s_batch.Answer | None, listed: bool) -> tuple[str, Said | None, str | None]:
    """``(outcome, what r2s said, why its record is unreadable)``; a function r2s says nothing of has every fact missing."""
    if not listed:
        return "unlisted", None, None
    if answer is None or answer.refusal is not None:
        return "refused", None, None
    if not answer.ok:
        return f"no answer: {answer.kind}", None, None
    read = read_answer(answer)
    if isinstance(read, str):
        return "unreadable", None, read
    return "rendered", read, None


def slot_of(name: str, location: str) -> int | None:
    """The entry-relative frame offset of a local: from its stated location, else from the name
    ``r2ssa::frame_object_name`` gives a frame object, which pddj states as ``carrier`` once promoted."""
    found = _SLOT_LOCATION.fullmatch(location)
    if found:
        return int(found.group(2), 16) * (-1 if found.group(1) == "-" else 1)
    found = _SLOT_NAME.fullmatch(name)
    if found:
        return int(found.group(2)) * (-1 if found.group(1) == "m" else 1)
    return None


# ------------------------------------------------------------------ the facts


def judge_type(cls: str, label: str, expected: c_types.CType, actual: c_types.CType | None, marked: bool,
               pointee: source_verdict.Pointee | None = None) -> Fact:
    if actual is None:
        return Fact(cls, "missing", label)
    how, bucket, claimed = source_verdict.verdict(expected, actual, marked, pointee)
    verdict = {"correct": "correct", "marked": "marked", "silent": "silently_wrong"}[how]
    return Fact(cls, verdict, label, bucket or "",
                f": expected {c_types.spell(expected)!r}, said {c_types.spell(claimed)!r}")


def judge_count(cls: str, label: str, expected: int, actual: int | None, marked: bool) -> Fact:
    if actual is None:
        return Fact(cls, "missing", label)
    if actual == expected:
        return Fact(cls, "correct", label)
    bucket = "more" if actual > expected else "fewer"
    return Fact(cls, "marked" if marked else "silently_wrong", label, bucket, f": expected {expected}, said {actual}")


def admitted_counts(key: str, shape: source.Shape, tables: tuple[source.Switch, ...], printed: int) -> set[int]:
    """The counts the source allows where r2s prints the table switches and any of the compare ones: for cases, the
    sums over as many switches as it printed. O(compares^2 * cases)."""
    if key == "switches":
        return set(range(len(tables), shape.switches + 1))
    # sums[n]: the cases of the tables and of some n compare switches.
    sums: list[set[int]] = [{sum(site.cases for site in tables)}]
    for site in (site for site in shape.sites if site not in tables):
        longer = [{total + site.cases for total in held} for held in sums]
        sums = [held | grown for held, grown in zip([*sums, set()], [set(), *longer])]
    beside = printed - len(tables)
    # A switch count no choice allows is wrong as its own fact; the cases are then judged over every choice.
    return sums[beside] if 0 <= beside < len(sums) else set().union(*sums)


def switch_facts(key: str, name: str, shape: source.Shape, tables: tuple[source.Switch, ...] | None,
                 stated: source.Shape | None, marked: bool):
    """The function's switches or cases. A switch the compiler turned into compares is not graded: r2s may print it
    or not, and only a count past the source's is wrong of it (doc/adr-dwarf-truth.md, "Switches")."""
    cls, label, most = f"control.{key}", f"{name} {key}", getattr(shape, key)
    actual = getattr(stated, key) if stated else None
    if tables is None or len(tables) == shape.switches:
        yield judge_count(cls, label, most, actual, marked)
    elif tables:
        allowed = admitted_counts(key, shape, tables, stated.switches) if stated else {most}
        nearest = min(allowed, key=lambda count: (abs(count - (actual or 0)), count))
        yield judge_count(cls, label, nearest, actual, marked)
    elif actual is not None and actual > most:
        yield dataclasses.replace(judge_count(cls, label, most, actual, marked), claimed=True)


def pointee_of(dwarf, type_offset: int | None, said: Said | None) -> source_verdict.Pointee | None:
    """What grades a pointer to a recovered tag at this DIE: the layouts r2s's C defines."""
    return source_verdict.Pointee(dwarf, type_offset, said.structs) if said is not None else None


def innermost(dwarf, ty: c_types.CType | None, type_offset: int | None) -> tuple[c_types.CType | None, int | None]:
    """An array's innermost element and its DIE (``int a[2][3]``: ``int``); any other type is its own."""
    while ty is not None and ty.kind == c_types.ARRAY:
        ty = ty.target
    die = dwarf.index.get(dwarf.strip(type_offset)) if type_offset is not None else None
    while die is not None and die.tag == "DW_TAG_array_type":  # one DIE holds every dimension
        type_offset = die.ref("DW_AT_type")
        die = dwarf.index.get(dwarf.strip(type_offset)) if type_offset is not None else None
    return ty, type_offset


def record_array(dwarf, label: str, expected: c_types.CType, element: str, element_offset: int | None,
                 actual: c_types.CType, said: Said) -> Fact:
    """An array of records r2s states over the source's whole extent: its count and its element's name as one type, then
    the element's own members, the worst of which is the fact. A part of the element nothing here compares (a union, a
    bit-field, a member r2s leaves out or states only in part) makes it missing at best, and hides no wrong member.
    O(the element's members * r2s's)."""
    laid = truths.record_members(dwarf, dwarf.strip(element_offset))
    members, unstated = laid if laid is not None else ([], [])
    judged = [judge_type("struct.member", label, expected, actual, False),
              *laid_facts(dwarf, label, dwarf.strip(element_offset), members, element, said),
              *invented_members(dwarf, label, dwarf.strip(element_offset), element, said)]
    if not members or unstated or any(not scalar(member[2]) for member in members):
        judged.append(Fact("struct.member", "missing", label))
    order = ("silently_wrong", "marked", "missing", "correct")
    return dataclasses.replace(min(judged, key=lambda fact: order.index(fact.verdict)), label=label, claimed=False)


def separate_members(said: Said, record: str | None, label: str, offset: int, size: int, stated: list) -> Fact:
    """A scalar array r2s states by single elements, each right: wrong where they fill it in a declared record, missing
    where a part is left out or a record r2s recovered states them all."""
    if sum(m[1] for m in stated) != size or all(in_recovered(said, record, *m[:2]) for m in stated):
        return Fact("struct.member", "missing", label)
    return Fact("struct.member", "silently_wrong", label, "separate_members",
                f": expected one array of {size} bytes at {offset}, said {len(stated)} members")


def invented_members(dwarf, of: str, struct: int | None, record: str | None, said: Said):
    """Each member r2s's C states that the source does not, a claim of r2s's alone: one in bytes the source pads
    (``_pad`` members state none), or an array of no elements. O(r2s's members * the record's gaps)."""
    gaps = truths.padding(dwarf, struct)
    extent = dwarf.index[struct].number("DW_AT_byte_size") if gaps else 0
    # One that also covers a member of the source is judged there; only the tail's padding ends at no member.
    invented = [(at, size, ty) for at, size, ty in said.structs.get(record, []) if size and any(
        start <= at < end and (at + size <= end or end == extent) for start, end in gaps)]
    for at, size, ty in invented + [(at, 0, ty) for at, ty in foreign_empty(dwarf, struct, record, said)]:
        where = "padding" if any(start <= at < end for start, end in gaps) else "no bytes"
        yield Fact("struct.member", "marked" if source_verdict.unproven(ty) else "silently_wrong",
                   f"{of}->{where} at {at}", "invented_member",
                   f": the source states no such member, said {size} bytes of {c_types.spell(ty)}", claimed=True)


def foreign_empty(dwarf, struct: int | None, record: str | None, said: Said) -> list[tuple[int, c_types.CType]]:
    """``(offset, element type)`` of each array of no elements r2s's C states that is none of the source's.
    One is at its offset, of its type, under its last name or one the source gives no member, in the source's order."""
    stated = empty_members(said, record)
    laid = truths.record_members(dwarf, struct) if stated else None
    if laid is None:
        return []
    left = truths.empty_arrays(dwarf, struct)
    names = {last(name) for _, _, name in truths.stated_members(dwarf, struct)} | {name for _, name, _ in left}
    unions = [(m[0], m[0] + m[1]) for m in laid[0] if dwarf.index[dwarf.strip(m[4])].tag == "DW_TAG_union_type"]
    out = []
    for at, name, ty, in_element in stated:
        for index, (offset, own, type_offset) in enumerate(left):
            if offset == at and (own == name or name not in names) and same_element(dwarf, type_offset, ty, said):
                left = left[index + 1:]
                break
        else:
            # What a union holds is not laid out, and an element that holds bytes is judged by itself (`record_array`).
            if not in_element and not any(start <= at < end for start, end in unions):
                out.append((at, ty))
    return out


def same_element(dwarf, type_offset: int | None, said_element: c_types.CType, said: Said) -> bool:
    """Whether r2s gives an array the source's element type; one no C type spells is not compared."""
    element, element_offset = innermost(dwarf, truths.expressible(dwarf, type_offset, decay=False), type_offset)
    return element is None or judge_type("struct.member", "", element, said_element, False,
                                         pointee_of(dwarf, element_offset, said)).verdict == "correct"


def empty_members(said: Said, record: str | None, base: int = 0) -> list[tuple[int, str, c_types.CType, bool]]:
    """``(offset, last name, element type, in an element that holds bytes)`` of each array of no elements r2s's C
    states, in each struct it holds and in each element of an array of them."""
    out = []
    for at, size, ty, name in said.members.get(record, []):
        element, count = (ty.target, ty.count) if ty.kind == c_types.ARRAY else (ty, 1)
        if count == 0:
            out.append((base + at, name, element, False))
        elif element.kind == c_types.NAMED and element.name in said.members:
            inner = empty_members(said, element.name)
            out += [(base + at + k * (size // count) + o, n, t, held or size > 0 and ty.kind == c_types.ARRAY)
                    for k in range(count if inner else 0) for o, n, t, held in inner]
    return out


def member_facts(dwarf, fn: str, where: str, pointer_offset, actual: c_types.CType | None, said: Said | None):
    members = truths.struct_members(dwarf, pointer_offset)
    if members is None:
        return
    record = None
    if actual is not None and actual.kind == c_types.PTR and actual.target is not None:
        # `layouts` keys a record as C spells it, by its tag or its typedef's name; another pointee's name is no key.
        record = actual.target.name
    struct = source_verdict.pointed_struct(dwarf, pointer_offset)
    yield from laid_facts(dwarf, f"{fn} {where}", struct, members, record, said)
    # A recovered tag's member in padding is judged once, by its pointer's type (`recovered_verdict`).
    if said is not None and record is not None and source_verdict.recovered_tag(actual) is None:
        yield from invented_members(dwarf, f"{fn} {where}", struct, record, said)


def stated_path(said: Said, record: str | None, offset: int, size: int) -> list:
    """The members r2s's C states exactly ``size`` bytes at ``offset`` of ``record`` through, outermost first: a struct
    held by value, then its member. Empty where none does. O(nesting * a record's members)."""
    path: list = []
    while True:
        holder = next((m for m in said.members.get(record, []) if m[0] <= offset and offset + size <= m[0] + m[1]), None)
        if holder is None:
            return []
        path.append(holder)
        if holder[2].kind != c_types.NAMED or holder[2].name not in said.members:
            return path if holder[:2] == (offset, size) else []
        record, offset = holder[2].name, offset - holder[0]


def in_recovered(said: Said, record: str | None, offset: int, size: int) -> bool:
    """Whether the struct that states these bytes as one member, the innermost held by value, is one r2s recovered."""
    path = stated_path(said, record, offset, size)
    holder = path[-2][2].name if len(path) > 1 else record
    return bool(path) and source_verdict.RECOVERED_TAG.fullmatch(holder) is not None


def laid_facts(dwarf, of: str, struct: int | None, members: list, record: str | None, said: Said | None):
    """Each member DWARF states, against what r2s's C defines under the name ``record``: the bytes and their type, then
    the form its C states them in (doc/adr-dwarf-truth.md, "The form of a member"); a wrong or doubted one is kept."""
    names = Names()
    # A recovered tag's names state offsets, so none is compared.
    if members and struct is not None and not source_verdict.RECOVERED_TAG.fullmatch(record or ""):
        names = source_names(dwarf, struct)
    paths = [stated_path(said, record, *member[:2]) if said is not None else [] for member in members]
    given = [names_given(path, names) for path in paths]
    wrong = exchanged(names, {name for path in given for name in path})
    for member, path, held, fact in zip(members, paths, given, placed_facts(dwarf, of, members, record, said), strict=True):
        form = None
        if path and fact.verdict in ("correct", "missing"):
            form = swapped(fact, held, wrong) or wrapped(dwarf, fact, member, path, said)
        yield form or fact


Extent = tuple[int, int]
# A name r2s's C gives bytes the source states: the extent, the full name, whether it is a struct held by value.
Given = tuple[Extent, str, bool]


def apart(one: Extent, other: Extent) -> bool:
    """Whether two extents are two members' bytes: a struct and its first member start together, and hold bytes both."""
    return one[0] != other[0] or (one[1] == 0) != (other[1] == 0)


@dataclasses.dataclass(frozen=True)
class Names:
    """The names a record of the source declares: each extent's full names, the extents of each full and last name, and
    the full names that hold others."""

    at: dict[Extent, list[str]] = dataclasses.field(default_factory=dict)
    full: dict[str, list[Extent]] = dataclasses.field(default_factory=dict)
    last: dict[str, list[Extent]] = dataclasses.field(default_factory=dict)
    holders: set[str] = dataclasses.field(default_factory=set)

    def of(self, extent: Extent, holds: bool) -> list[str]:
        """The source's names a member of r2s's at the extent can have: a struct held by value is not read as a scalar."""
        return [name for name in self.at[extent] if not holds or name in self.holders]

    def own(self, given: Given) -> bool:
        """Whether r2s gives the extent the source's name for it, whole or with holders left out, or a holder's."""
        extent, said, holds = given
        return any(name == said or name.startswith(f"{said}.") for name in self.at[extent]) or any(
            flattens(said, name) for name in self.of(extent, holds))

    def last_own(self, given: Given) -> bool:
        extent, said, holds = given
        return any(last(name) == last(said) for name in self.of(extent, holds))

    def elsewhere(self, given: Given) -> bool:
        """Whether r2s gives the extent the full name of other bytes alone."""
        extent, said, _ = given
        return said in self.full and all(apart(extent, other) for other in self.full[said])


def source_names(dwarf, struct: int) -> Names:
    names = Names()
    for at, size, name in truths.stated_members(dwarf, struct):
        names.at.setdefault((at, size), []).append(name)
        names.full.setdefault(name, []).append((at, size))
        names.last.setdefault(last(name), []).append((at, size))
        names.holders.add(name.rpartition(".")[0])
    return names


def last(name: str) -> str:
    return name.rpartition(".")[2]


def flattens(said: str, name: str) -> bool:
    """Whether ``said`` is the source's ``name``, whole or with holders left out (``u`` for ``i.u``)."""
    (*held, own), (*holders, leaf) = said.split("."), name.split(".")
    rest = iter(holders)
    return leaf == own and all(holder in rest for holder in held)


def names_given(path: list, names: Names) -> list[Given]:
    """The name r2s's C gives each extent of the source that its path to a member goes through, outermost first."""
    out, at = [], 0
    for depth, held in enumerate(path, 1):
        at += held[0]
        if (at, held[1]) in names.at:
            out.append(((at, held[1]), ".".join(m[3] for m in path[:depth]), depth < len(path)))
    return out


def exchanged(names: Names, given: set[Given]) -> dict[Given, int]:
    """Each name r2s gives the bytes of another member of the source, with where the source has that name
    (doc/adr-dwarf-truth.md, "Two members swapped"). O(names given * extents of one last name)."""
    wrong = {one: names.full[one[1]][0][0] for one in given if names.elsewhere(one) and not names.own(one)}
    moved = {said for _, said, _ in wrong}
    crossing = {(one[0], last(one[1])) for one in given if not names.own(one) and not names.last_own(one)}
    for one in given - wrong.keys():
        extent, said, _ = one
        if names.own(one):
            # `u` for `i.u` is also the record's own `u`: exchanged only where `i.u` or `i` names other bytes.
            if names.elsewhere(one) and any(whole in moved for name in names.at[extent]
                                            for whole in itertools.accumulate(name.split("."), "{}.{}".format)):
                wrong[one] = names.full[said][0][0]
        elif (extent, last(said)) in crossing:
            # Two last names that trade places, however r2s names what holds them.
            for other in names.last.get(last(said), []):
                if any((other, last(name)) in crossing for name in names.at[extent]):
                    wrong[one] = other[0]
                    break
    return wrong


def swapped(fact: Fact, given: list[Given], wrong: dict[Given, int]) -> Fact | None:
    """The fact made wrong where a name on r2s's path to the member, a struct's held by value too, is an exchanged one."""
    for one in given:
        if one in wrong:
            return Fact(fact.cls, "silently_wrong", fact.label, "swapped_member",
                        f": said {one[1]!r} is at {one[0][0]}, the source's at {wrong[one]}")
    return None


def wrapped(dwarf, fact: Fact, member: tuple, path: list, said: Said) -> Fact | None:
    """The fact made wrong where r2s states an array as the only member of a struct the source does not hold there."""
    die = dwarf.index.get(dwarf.strip(member[4]))
    if die is None or die.tag != "DW_TAG_array_type" or len(path) - 1 <= member[3].count("."):
        return None
    holder = path[-2][2].name
    if len(said.members[holder]) != 1:
        return None
    return Fact(fact.cls, "silently_wrong", fact.label, "wrapped_array",
                f": expected an array of {member[1]} bytes at {member[0]}, said it as the only member of {holder}")


def placed_facts(dwarf, of: str, members: list, record: str | None, said: Said | None):
    """Each member DWARF states, against what r2s's C lays at its offset."""
    layout = said.structs.get(record) if said is not None else None
    arrays = said.arrays.get(record, []) if said is not None else []
    if layout is not None:
        # The members laid before one the gate cannot lay out; DWARF's members past them are missing.
        layout = [m for m in layout if m != source_verdict.UNKNOWN] or None
    for offset, size, ty, name, type_offset in members:
        label = f"{of}->{name or offset}"
        if layout is None:
            yield Fact("struct.member", "missing", label)
            continue
        exact = [m for m in layout if m[0] == offset and m[1] == size]
        overlap = [m for m in layout if m[0] < offset + size and offset < m[0] + m[1]]
        whole = truths.expressible(dwarf, type_offset, decay=False) if ty is not None and ty.kind == c_types.PTR else ty
        element, element_offset = innermost(dwarf, whole, type_offset)
        elements = whole is not None and whole.kind == c_types.ARRAY and scalar(element)
        width = dwarf.type(element_offset).size if elements else 0
        # An array of records is one member of its full size, though the layout flattens r2s's into its elements' members.
        records_held = whole is not None and whole.kind == c_types.ARRAY and element.kind == c_types.NAMED
        held = [m for m in arrays if m[0] < offset + size and offset < m[0] + m[1]] if records_held else []
        overlap = overlap or held
        inside = all(offset <= m[0] and m[0] + m[1] <= offset + size for m in overlap)
        if held and held[0][:2] == (offset, size):
            yield record_array(dwarf, label, whole, element.name, element_offset, held[0][2], said)
        elif exact and elements:
            # A layout states an array as its element over the whole extent, so the elements are compared.
            yield judge_type("struct.member", label, element, exact[0][2], False, pointee_of(dwarf, element_offset, said))
        elif exact and scalar(ty):
            yield judge_type("struct.member", label, whole if records_held else ty, exact[0][2], False,
                             pointee_of(dwarf, type_offset, said))
        elif exact:
            yield Fact("struct.member", "correct", label)
        elif overlap and elements and width and inside and all((m[0] - offset) % width == 0 and m[1] == width for m in overlap):
            # Elements of a scalar array stated one by one: each is graded by the element's type, and none is an array.
            judged = [judge_type("struct.member", label, element, m[2], False, pointee_of(dwarf, element_offset, said))
                      for m in overlap]
            # The worst element is the fact: a marked one hides no silent one after it.
            worst = min(judged, key=lambda fact: ("silently_wrong", "marked", "correct").index(fact.verdict))
            yield worst if worst.verdict != "correct" else separate_members(said, record, label, offset, size, overlap)
        elif overlap and not scalar(ty) and inside:
            # Part of an array or a union stated, inside it: what it says of the whole is not graded.
            yield Fact("struct.member", "missing", label)
        elif overlap:
            # A member stated through a carrier or hole typedef is r2s's own doubt about that member.
            doubted = source_verdict.unproven(overlap[0][2])
            yield Fact("struct.member", "marked" if doubted else "silently_wrong", label, "misplaced",
                       f": expected {size} bytes at {offset}, said {overlap[0][1]} at {overlap[0][0]}")
        else:
            yield Fact("struct.member", "missing", label)


def facts(fn: truths.Function, said: Said | None, dwarf, objects: list[truths.Global], starts: list[int],
          source_shaped: bool, sections: dict[str, range]):
    """Every fact of one function; with ``said`` None (r2s found no function there, or refused) each is missing.
    ``source_shaped``: the build keeps the source's control and locals (-O0), so their counts are graded."""
    doubts = said.doubts if said else Doubts()
    name = fn.name
    if fn.ret is not None and (fn.ret.kind == c_types.VOID or c_types.integer_class(fn.ret)):
        yield judge_type("signature.return", f"{name} return", fn.ret, said.proto.ret if said else None,
                         doubts.result, pointee_of(dwarf, fn.ret_offset, said))
    yield judge_count("signature.param_count", f"{name} parameters", len(fn.params),
                      len(said.proto.params) if said else None, doubts.arity)
    positional = all(p is not None and c_types.integer_class(p) for p in fn.params)
    for index, (expected, offset) in enumerate(zip(fn.params, fn.param_offsets)):
        actual = said.proto.params[index] if said and index < len(said.proto.params) else None
        if positional:
            yield judge_type("signature.param_type", f"{name} parameter {index}", expected, actual, False,
                             pointee_of(dwarf, offset, said))
            yield from member_facts(dwarf, name, f"parameter {index}", offset, actual, said)
    source_shaped = source_shaped and not fn.inlined
    if source_shaped:
        yield judge_count("locals.count", f"{name} locals", len(fn.locals), len(said.locals) if said else None,
                          doubts.local_count)
    by_slot: dict[int, list[str]] = {}
    for local_name, spelled, location in (said.locals if said else []):
        slot = slot_of(local_name, location)
        if slot is not None:
            by_slot.setdefault(slot, []).append(spelled)
    for local in fn.locals:
        if local.slot is None or not scalar(local.ctype):
            continue
        label = f"{name} local {local.name} at {local.slot}"
        spelled = sorted(set(by_slot.get(local.slot, [])))
        verdicts = []
        for text in spelled:
            try:
                verdicts.append(judge_type("locals.slot_type", label, local.ctype, c_types.parse_type(text), False,
                                           pointee_of(dwarf, local.type_offset, said)))
            except c_types.ParseError:
                verdicts.append(Fact("locals.slot_type", "missing", label))
        order = ("correct", "missing", "marked", "silently_wrong")
        yield max(verdicts, key=lambda f: order.index(f.verdict)) if verdicts else Fact("locals.slot_type",
                                                                                         "missing", label)
        if local.type_offset is not None:
            # A slot r2s does not report still has its members: each is missing, never dropped.
            actual = None
            try:
                actual = c_types.parse_type(spelled[0]) if spelled else None
            except c_types.ParseError:
                pass
            yield from member_facts(dwarf, name, f"local {local.name}", local.type_offset, actual, said)
    expected = {g.address for g in fn.globals}
    named, doubted = {}, {}
    if said:
        for address, residual in said.globals.items():
            g = truths.containing(objects, starts, address)
            if g is not None:
                named[g.address] = g
                doubted[g.address] = doubted.get(g.address, True) and residual
    for g in fn.globals:
        label = f"{name} references {g.name}"
        yield Fact("globals.referenced", "correct" if g.address in named else "missing", label)
    for address in sorted(set(named) - expected):
        # Where the function forms an address in the object's section, the reference may be an anchor plus an
        # offset the truth does not follow (doc/adr-dwarf-truth.md, "Globals"): it is not graded.
        if any(address in extent for section, extent in sections.items() if section in fn.addressed):
            continue
        yield Fact("globals.referenced", "marked" if doubted[address] else "silently_wrong",
                   f"{name} references {named[address].name}, which its code does not", "spurious", claimed=True)
    if source_shaped and fn.shape is not None:
        shape = said.shape if said else None
        for key in source.SHAPE:
            if key == "loops":
                yield judge_count(f"control.{key}", f"{name} {key}", fn.shape.loops, shape.loops if shape else None,
                                  doubts.control or doubts.loop_count)
            else:
                yield from switch_facts(key, name, fn.shape, fn.tables, shape, doubts.control)
