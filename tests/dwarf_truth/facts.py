"""Each fact the DWARF-truth corpus grades, from what a debug build states and what r2s answers (doc/adr-dwarf-truth.md).

This module is what is graded: a change here, in the truth or in the corpus moves the baseline's ``harness``,
and only then may a recorded fact change for a reason other than r2s (``grade.py --truth-changed``).
"""

from __future__ import annotations

import bisect
import dataclasses
import functools
import itertools
import hashlib
import re
import sys
from collections import Counter
from collections.abc import Callable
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
# `never_accessed`: a member r2s does not state and the function's code provably never loads or stores through the
# pointer it is charged to. Stripped builds alone, where nothing else can state it.
VERDICTS = ("correct", "marked", "silently_wrong", "missing", "never_accessed")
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
        if fact.verdict != "correct" and fact.bucket:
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
    # Name, type and location; None as the type of the frame's byte array, which is no local's.
    locals: list[tuple[str, str | None, str]]
    # Each address the body forms, and whether every statement forming it is a residual's.
    globals: dict[int, bool]
    code: str
    body: str
    shape: source.Shape | None
    records: source_verdict.Records = field(default_factory=source_verdict.Records)

    @property
    def structs(self) -> dict[str, list]:
        return self.records.structs

    @property
    def arrays(self) -> dict[str, list]:
        return self.records.arrays

    @property
    def members(self) -> dict[str, list]:
        return self.records.members


def frame_bytes(variable: dict) -> bool:
    """Whether a declaration is the byte array r2s spells the whole frame through: it lies where the lowest local does
    and states no local's type (doc/adr-dwarf-truth.md, "A local's origin")."""
    return variable.get("origin") == "frame-region" and _FRAME_BYTES.fullmatch(variable["type"]) is not None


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
    return Said(
        proto=proto, doubts=doubts_of(record),
        locals=[(v["name"], None if frame_bytes(v) else v["type"], v["location"])
                for v in variables if v.get("kind") == "local"],
        globals=referenced, code=code, body=body, shape=source.shape_of(code, record["definition"]),
        records=records(code),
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


_FRAME_BYTES = re.compile(r"r2sleigh_unproven_u8 ?\[\d+\]")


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
    struct = dwarf.strip(element_offset)
    laid = truths.record_members(dwarf, struct)
    members, unstated = laid if laid is not None else ([], [])
    judged = [judge_type("struct.member", label, expected, actual, False)]
    if element in said.records.unions:
        judged.append(union_fact(dwarf, label, struct, element, said))
    else:
        judged += [*laid_facts(dwarf, label, struct, members, element, said),
                   *invented_members(dwarf, label, struct, element, said),
                   *wrong_bit_fields(dwarf, label, struct, members, element, said)]
        if not members or unstated or any(not scalar(member[2]) for member in members):
            judged.append(Fact("struct.member", "missing", label))
    return worst_of(judged, label)


def worst_of(judged: list[Fact], label: str) -> Fact:
    """One fact for a member r2s states in parts: the worst of them, so no right part hides a wrong one."""
    order = ("silently_wrong", "marked", "missing", "correct")
    return dataclasses.replace(min(judged, key=lambda fact: order.index(fact.verdict)), label=label, claimed=False)


def union_fact(dwarf, label: str, union: int | None, name: str, said: Said) -> Fact:
    """A union by value: each arm r2s states is the source's arm of that name, else any arm it equals, and an arm of the
    source r2s leaves out makes the union missing at best. O(r2s's arms * the source's * an arm's members)."""
    die = dwarf.index.get(union) if union is not None else None
    if die is None or die.tag != "DW_TAG_union_type":
        return Fact("struct.member", "silently_wrong", label, "union_for_another", f": the source has no union, said {name}")
    source, judged, stated = dwarf.members(union), [], set()
    for arm, record in said.records.unions[name]:
        same = [index for index, member in enumerate(source) if member.name == arm]
        tried = [(arm_fact(dwarf, label, union, index, record, said), index) for index in same or range(len(source))]
        order = ("correct", "missing", "marked", "silently_wrong")
        best, index = min(tried, key=lambda at: order.index(at[0].verdict),
                          default=(Fact("struct.member", "silently_wrong", label, "union_arm"), None))
        judged.append(dataclasses.replace(best, bucket="union_arm", detail=f": arm {arm!r}{best.detail}")
                      if best.verdict == "silently_wrong" else best)
        stated.add(index)
    if len(stated) < len(source):
        judged.append(Fact("struct.member", "missing", label))
    return worst_of(judged or [Fact("struct.member", "missing", label)], label)


def arm_fact(dwarf, label: str, union: int, arm: int, record: str, said: Said) -> Fact:
    """One arm of the source's union against the record that holds r2s's arm alone."""
    member = dwarf.members(union)[arm]
    if member.bit_size is not None:
        found = [*wrong_bit_fields(dwarf, label, union, [], record, said, arm)]
        whole = [bit[:2] for bit in said.records.bits[record]] == [
            (source_verdict.first_bit(dwarf, member, True), member.bit_size)]
        return worst_of([*found, Fact("struct.member", "correct" if whole else "silently_wrong", label, "union_arm")], label)
    size = source_verdict.stated_size(dwarf, member.type_offset)
    laid = truths.record_members(dwarf, union, arm)
    if laid is None or not size:
        return Fact("struct.member", "missing", label)  # DWARF states no extent for the arm
    ((_, extent, ty, _),) = said.members[record] or ((0, 0, c_types.NO_VALUE, ""),)
    if extent != size:
        return Fact("struct.member", "silently_wrong", label, "union_arm", f": expected {size} bytes, said {extent}")
    members, unstated = laid
    judged = [Fact("struct.member", "correct", label), *laid_facts(dwarf, label, union, members, record, said),
              *wrong_bit_fields(dwarf, label, union, members, record, said, arm)]
    inner = dwarf.strip(member.type_offset)
    if dwarf.index[inner].tag == "DW_TAG_structure_type" and ty.kind == c_types.NAMED:
        judged += invented_members(dwarf, label, inner, ty.name, said)
    stated = len(said.records.bits[record])
    if len(unstated) != stated or any(not compared(dwarf, held) for held in members):
        judged.append(Fact("struct.member", "missing", label))
    return worst_of(judged, label)


def compared(dwarf, member: tuple) -> bool:
    """Whether `placed_facts` compares all of a member: a scalar, an array of them, or a union."""
    element, _ = innermost(dwarf, member[2], member[4])
    die = dwarf.index.get(dwarf.strip(member[4]))
    return scalar(element) or die is not None and die.tag == "DW_TAG_union_type"


def wrong_bit_fields(dwarf, of: str, struct: int, members: list, record: str | None, said: Said, arm: int | None = None):
    """Each bit-field r2s's C states that the source has at no such bits, of another type or under the name of other
    bits: a claim of r2s's alone, as DWARF's bit-fields are no fact. One on a member's bytes is judged there.
    O(r2s's bit-fields * the source's)."""
    stated = said.records.bits.get(record, [])
    source = source_verdict.bit_fields_of(dwarf, struct, arm=arm) if stated else []
    names = {name for _, _, name in truths.named_members(dwarf, struct)} if stated else set()
    for bit, width, ty, name in stated:
        label = f"{of}->bits {bit} to {bit + width}"
        if source is None:
            yield Fact("struct.member", "missing", label, "unread_line", ": DWARF states no first bit", claimed=True)
            continue
        if any(m[0] * 8 < bit + width and bit < (m[0] + m[1]) * 8 for m in members):
            continue
        at = [field for field in source if field[:2] == (bit, width) and (field[3] == name or name not in names)]
        judged = [judge_type("struct.member", label, expected, truths.without_own_const(dwarf, offset, ty), False)
                  for _, _, offset, _ in at if (expected := truths.expressible(dwarf, offset)) is not None]
        if not at or judged and all(fact.verdict != "correct" for fact in judged):
            yield dataclasses.replace(
                judged[0] if judged else Fact("struct.member", "marked" if source_verdict.unproven(ty) else "silently_wrong", label),
                bucket="bit_field", detail=f": said {c_types.spell(ty)} {name} : {width}", claimed=True)


def separate_members(said: Said, record: str | None, label: str, offset: int, size: int, stated: list) -> Fact:
    """A scalar array r2s states by single elements, each right: wrong where they fill it in a declared record, missing
    where a part is left out or a record r2s recovered states them all."""
    if sum(m[1] for m in stated) != size or all(in_recovered(said, record, *m[:2]) for m in stated):
        return Fact("struct.member", "missing", label)
    return Fact("struct.member", "silently_wrong", label, "separate_members",
                f": expected one array of {size} bytes at {offset}, said {len(stated)} members")


def invented_members(dwarf, of: str, struct: int | None, record: str | None, said: Said):
    """Each member r2s's C states in bytes the source pads (``_pad`` members state none), a claim of r2s's alone.
    O(r2s's members * the record's gaps)."""
    gaps = truths.padding(dwarf, struct)
    extent = dwarf.index[struct].number("DW_AT_byte_size") if gaps else 0
    stated = (m for m in said.structs.get(record, []) if m == source_verdict.UNKNOWN or not source_verdict.is_bit_field(m[2]))
    for at, size, ty in stated:
        # One that also covers a member of the source is judged there; only the tail's padding ends at no member.
        if (at, size, ty) != source_verdict.UNKNOWN and any(
                start <= at < end and (at + size <= end or end == extent) for start, end in gaps):
            yield Fact("struct.member", "marked" if source_verdict.unproven(ty) else "silently_wrong",
                       f"{of}->padding at {at}", "invented_member",
                       f": the source pads these bytes, said {size} bytes of {c_types.spell(ty)}", claimed=True)


def member_facts(dwarf, fn: str, where: str, pointer_offset, actual: c_types.CType | None, said: Said | None,
                 never: Callable[[int, int, int], bool] | None = None):
    """Each member of the struct a pointer points at. ``never(offset, size, whole)`` is whether the function's code
    provably never accesses a member of a struct of ``whole`` bytes; None where that is not asked (a debug build)."""
    members = truths.struct_members(dwarf, pointer_offset)
    if members is None:
        return
    record = None
    if actual is not None and actual.kind == c_types.PTR and actual.target is not None:
        # `layouts` keys a record as C spells it, by its tag or its typedef's name; another pointee's name is no key.
        record = actual.target.name
    struct = source_verdict.pointed_struct(dwarf, pointer_offset)
    stated = [m for m in said.structs.get(record, []) if m != source_verdict.UNKNOWN] if said is not None else []
    judged = laid_facts(dwarf, f"{fn} {where}", struct, members, record, said)
    whole = dwarf.index[struct].number("DW_AT_byte_size") if never is not None else None
    for (offset, size, *_), fact in zip(members, judged, strict=True):
        if whole and (fact.verdict, fact.bucket) == ("missing", "") and never(offset, size, whole) and not any(
                at < offset + size and offset < at + extent for at, extent, _ in stated):
            fact = dataclasses.replace(fact, verdict="never_accessed")
        yield fact
    # A recovered tag's member in padding is judged once, by its pointer's type (`recovered_verdict`).
    if said is not None and record is not None and source_verdict.recovered_tag(actual) is None:
        yield from invented_members(dwarf, f"{fn} {where}", struct, record, said)
        yield from wrong_bit_fields(dwarf, f"{fn} {where}", struct, members, record, said)


def stated_path(said: Said, record: str | None, offset: int, size: int) -> list:
    """The members r2s's C states exactly ``size`` bytes at ``offset`` of ``record`` through, outermost first: a struct
    held by value, then its member. Empty where none does. O(nesting * log of a record's members)."""
    path: list = []
    while True:
        # Members are laid in order and share no byte, so only the last that starts here or before can hold the bytes.
        members = said.members.get(record, [])
        index = bisect.bisect_right(members, offset, key=lambda m: m[0]) - 1
        if index < 0:
            return []
        holder = members[index]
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
    paths = [stated_path(said, record, *member[:2]) if said is not None else [] for member in members]
    known = source_names(dwarf, struct) if struct is not None and any(paths) else SourceNames({}, {})
    named: dict[str, list[tuple]] = {}
    for member in members:
        named.setdefault(member[3], []).append(member)
    for member, path, fact in zip(members, paths, placed_facts(dwarf, of, members, record, said), strict=True):
        form = None
        if path and fact.verdict in ("correct", "missing"):
            form = (misnamed(fact, record, path, known) or swapped(dwarf, fact, member, path, record, named)
                    or wrapped(dwarf, fact, member, path, said) or reshaped(dwarf, fact, member, path[-1][2]))
        yield form or fact


class Extents:
    """The bytes of every source member of one name, sorted by start. One that holds no byte names no bytes."""

    def __init__(self, found: set[tuple[int, int]]):
        self.first = min(found)[0]
        some = sorted((start, end) for start, end in found if start < end)
        self.starts = [start for start, _ in some]
        self.last_end = list(itertools.accumulate((end for _, end in some), max))
        self.next_end = list(itertools.accumulate((end for _, end in reversed(some)), min))[::-1]

    def around(self, start: int, end: int) -> bool:
        """Whether one of them holds all of ``[start, end)``. O(log members)."""
        upto = bisect.bisect_right(self.starts, start)
        return upto > 0 and self.last_end[upto - 1] >= end

    def inside(self, start: int, end: int) -> bool:
        """Whether one of them lies in ``[start, end)``. O(log members)."""
        since = bisect.bisect_left(self.starts, start)
        return since < len(self.starts) and self.next_end[since] <= end


@dataclasses.dataclass(frozen=True)
class SourceNames:
    """Where a record of the source has each claim its names make, and the names of each extent."""

    of: dict[tuple[str, ...], Extents]
    at: dict[tuple[int, int], set[str]]


def source_names(dwarf, struct: int) -> SourceNames:
    found: dict[tuple[str, ...], set[tuple[int, int]]] = {}
    at: dict[tuple[int, int], set[str]] = {}
    for (start, end, name), holders in truths.named_members(dwarf, struct).items():
        at.setdefault((start, end), set()).add(name)
        for claim in ((name,), *((holder, name) for holder in holders)):
            found.setdefault(claim, set()).add((start, end))
    return SourceNames({claim: Extents(extents) for claim, extents in found.items()}, at)


def misnamed(fact: Fact, record: str | None, path: list, known: SourceNames) -> Fact | None:
    """The fact made wrong where a name on r2s's path to the member claims bytes the source gives other names
    (doc/adr-dwarf-truth.md, "Two members swapped"); a recovered tag's names state offsets, so they claim nothing."""
    at, given = 0, []
    for offset, size, ty, name in (held[:4] for held in path):
        at += offset
        if not source_verdict.RECOVERED_TAG.fullmatch(record or ""):
            given.append(((at, at + size), name))
        record = ty.name
    for index, (extent, name) in enumerate(given):
        own = known.at.get(extent, set())
        # The source names these bytes itself and r2s gives none of those names, so a member inside them lends none.
        withheld = bool(own) and not any(other == extent and said in own for other, said in given)
        # Where the source gives these bytes both names, a struct on just them and its member are right in either order.
        for claim in ((name,), *((holder, name) for other, holder in given[:index]
                                 if other != extent or name not in own or holder not in own)):
            place = known.of.get(claim)
            if place and not place.around(*extent) and (withheld or not place.inside(*extent)):
                return Fact(fact.cls, "silently_wrong", fact.label, "swapped_member",
                            f": said {'.'.join(claim)!r} is at {extent[0]}, the source's at {place.first}")
    return None


def swapped(dwarf, fact: Fact, member: tuple, path: list, record: str | None, named: dict[str, list[tuple]]) -> Fact | None:
    """The fact made wrong where r2s names the member's bytes as the source names another member of the same type. A
    name the source does not state is no evidence, and a recovered tag's names state offsets."""
    said = ".".join(m[3] for m in path)
    others = named.get(said, [])
    if source_verdict.RECOVERED_TAG.fullmatch(record or "") or any(m[0] == member[0] for m in others) or not any(
            same_type(dwarf, member, m) for m in others):
        return None
    return Fact(fact.cls, "silently_wrong", fact.label, "swapped_member",
                f": the source's {member[3]!r} is at {member[0]}, said {said!r}, its member at {others[0][0]}")


def same_type(dwarf, one: tuple, other: tuple) -> bool:
    """Two members of the source hold one type: the same DIE under typedefs and qualifiers, or one spelling of it."""
    spelled = [truths.expressible(dwarf, m[4], decay=False) for m in (one, other)]
    return dwarf.strip(one[4]) == dwarf.strip(other[4]) or spelled[0] is not None and spelled[0] == spelled[1]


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


def reshaped(dwarf, fact: Fact, member: tuple, stated: c_types.CType) -> Fact | None:
    """The fact made wrong where r2s states an array of several dimensions and the source's differ: a layout keeps an
    array's element alone. One written flat keeps the element's verdict, as before."""
    dimensions = source_verdict.innermost(stated)[1]
    whole = truths.expressible(dwarf, member[4], decay=False)
    if len(dimensions) < 2 or whole is None or source_verdict.innermost(whole)[1] == dimensions:
        return None
    return Fact(fact.cls, "silently_wrong", fact.label, "array_dimensions",
                f": expected {c_types.spell(whole)}, said {c_types.spell(stated)}")


def unread(said: Said | None, record: str | None, offset: int, label: str) -> Fact:
    """A member r2s's C does not state: missing, and named unread where it can stand in or past a line of the record the
    gate cannot read. What was laid before that line is graded."""
    line = said.records.unread.get(record) if said is not None else None
    laid = [m[0] + m[1] for m in said.structs.get(record, []) if m != source_verdict.UNKNOWN] if line else []
    if line is None or offset < max(laid, default=0):
        return Fact("struct.member", "missing", label)
    return Fact("struct.member", "missing", label, "unread_line", f": the gate cannot read {line!r}")


def exactly(dwarf, label: str, member: tuple, stated: c_types.CType, array: bool, said: Said) -> Fact:
    """A member neither scalar nor an array of scalars, stated on its own bytes. A union is compared arm by arm. A
    declarator the source's type cannot be compared with is no answer; any other type of that size is right."""
    die = dwarf.index.get(dwarf.strip(member[4]))
    union = die is not None and die.tag == "DW_TAG_union_type"
    if source_verdict.is_bit_field(stated) or array and union:
        return Fact("struct.member", "silently_wrong", label, "union_for_another" if union else "bit_field",
                    f": said {c_types.spell(stated)}")
    if stated.kind == c_types.NAMED and stated.name in said.records.unions:
        return union_fact(dwarf, label, dwarf.strip(member[4]), stated.name, said)
    if any(at.kind in (c_types.FUNC, c_types.ARRAY) for at in c_types.pointees(stated)):
        if union:
            arms = [truths.expressible(dwarf, arm.type_offset, decay=False) for arm in dwarf.members(dwarf.strip(member[4]))]
        else:
            element = dwarf.index.get(dwarf.strip(innermost(dwarf, None, member[4])[1]))
            arms = [stated] if element is not None and element.tag == "DW_TAG_pointer_type" else []
        return Fact("struct.member", "missing" if stated in arms else "silently_wrong", label, "uncompared",
                    f": said {c_types.spell(stated)}")
    return Fact("struct.member", "correct", label)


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
            yield unread(said, record, offset, label)
            continue
        overlap = [(*m[:2], truths.without_own_const(dwarf, type_offset, m[2])) for m in layout
                   if m[0] < offset + size and offset < m[0] + m[1]]
        exact = [m for m in overlap if m[0] == offset and m[1] == size]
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
            yield record_array(dwarf, label, whole, element.name, element_offset,
                               truths.without_own_const(dwarf, type_offset, held[0][2]), said)
        elif exact and elements:
            # A layout states an array as its element over the whole extent, so the elements are compared.
            yield judge_type("struct.member", label, element, exact[0][2], False, pointee_of(dwarf, element_offset, said))
        elif exact and scalar(ty):
            yield judge_type("struct.member", label, whole if records_held else ty, exact[0][2], False,
                             pointee_of(dwarf, type_offset, said))
        elif exact:
            array = any(m[:2] == (offset, size) for m in arrays)
            yield exactly(dwarf, label, (offset, size, ty, name, type_offset), exact[0][2], array, said)
        elif overlap and elements and width and inside and all((m[0] - offset) % width == 0 and m[1] == width for m in overlap):
            # Elements of a scalar array stated one by one: each is graded by the element's type, and none is an array.
            judged = [judge_type("struct.member", label, element, m[2], False, pointee_of(dwarf, element_offset, said))
                      for m in overlap]
            # The worst element is the fact: a marked one hides no silent one after it.
            worst = min(judged, key=lambda fact: ("silently_wrong", "marked", "correct").index(fact.verdict))
            yield worst if worst.verdict != "correct" else separate_members(said, record, label, offset, size, overlap)
        elif overlap and not scalar(ty) and inside and not any(source_verdict.is_bit_field(m[2]) for m in overlap):
            # Part of an array or a union stated, inside it: what it says of the whole is not graded.
            yield Fact("struct.member", "missing", label)
        elif overlap:
            # A member stated through a carrier or hole typedef is r2s's own doubt about that member.
            doubted = source_verdict.unproven(overlap[0][2])
            yield Fact("struct.member", "marked" if doubted else "silently_wrong", label, "misplaced",
                       f": expected {size} bytes at {offset}, said {overlap[0][1]} at {overlap[0][0]}")
        else:
            yield unread(said, record, offset, label)


def facts(fn: truths.Function, said: Said | None, dwarf, objects: list[truths.Global], starts: list[int],
          source_shaped: bool, sections: dict[str, range], stripped: bool = False):
    """Every fact of one function; with ``said`` None (r2s found no function there, or refused) each is missing.
    ``source_shaped``: the build keeps the source's control and locals (-O0), so their counts are graded.
    ``stripped``: r2s read a build with no DWARF, so a member the code never accesses is counted apart from missing."""
    def never(*holder):
        return functools.partial(fn.never_accesses, holder) if stripped else None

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
            yield from member_facts(dwarf, name, f"parameter {index}", offset, actual, said, never("parameter", index))
    source_shaped = source_shaped and not fn.inlined
    if source_shaped:
        yield judge_count("locals.count", f"{name} locals", len(fn.locals), len(said.locals) if said else None,
                          doubts.local_count)
    by_slot: dict[int, list[str]] = {}
    for local_name, spelled, location in (said.locals if said else []):
        slot = slot_of(local_name, location)
        if slot is not None and spelled is not None:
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
            yield from member_facts(dwarf, name, f"local {local.name}", local.type_offset, actual, said,
                                    never("local", local.slot))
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
        anchor = g.address in fn.anchors
        if g.address in named or not anchor:  # none is expected of an anchor; one r2s names is graded as ever
            yield Fact("globals.referenced", "correct" if g.address in named else "missing", label, claimed=anchor)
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
