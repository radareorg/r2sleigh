"""Each fact the DWARF-truth corpus grades, from what a debug build states and what r2s answers (doc/adr-dwarf-truth.md).

This module is what is graded: a change here, in the truth or in the corpus moves the baseline's ``harness``,
and only then may a recorded fact change for a reason other than r2s (``grade.py --truth-changed``).
"""

from __future__ import annotations

import hashlib
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build as corpus  # noqa: E402
import source  # noqa: E402
import truth as truths  # noqa: E402
from truth import c_types, scalar  # noqa: E402

sys.path.insert(0, str(corpus.REPO / "scripts"))
sys.path.insert(0, str(corpus.REPO / "tests" / "equiv"))
import differential_truth  # noqa: E402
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
_STRUCT = re.compile(r"^struct (\w+) \{\n(.*?)\n\};", re.MULTILINE | re.DOTALL)
_MEMBER = re.compile(r"^\s*(.+?)\s*\b([A-Za-z_]\w*)\s*(?:\[(\d+)\])?;$")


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


def sizeof(ty: c_types.CType, structs: dict[str, list]) -> int | None:
    if ty.kind in (c_types.INT, c_types.FLOAT):
        return ty.width
    if ty.kind == c_types.BOOL:
        return 1
    if ty.kind == c_types.PTR:
        return 8
    if ty.kind == c_types.NAMED:
        word = re.fullmatch(r"r2sleigh_(?:word|result|unread|unproven)_[uf](\d+)", ty.name)
        if word:
            return int(word.group(1)) // 8
        if ty.name.startswith("struct ") and ty.name[7:] in structs:
            layout = structs[ty.name[7:]]
            return max((o + s for o, s, _ in layout), default=0)
    return None


def layouts(code: str) -> dict[str, list[tuple[int, int, c_types.CType]]]:
    """``tag -> [(offset, size, type)]`` of each struct the C defines, laid out in declaration order with natural
    alignment, as a C compiler lays out the members r2s prints; ``_pad`` members hold bytes and state no field."""
    out: dict[str, list[tuple[int, int, c_types.CType]]] = {}
    for found in _STRUCT.finditer(code):
        at, layout, readable = 0, [], True
        for line in found.group(2).splitlines():
            member = _MEMBER.match(line)
            if not member:
                readable = False
                break
            try:
                ty = c_types.parse_type(member.group(1))
            except c_types.ParseError:
                readable = False
                break
            size = sizeof(ty, out)
            if size is None:
                readable = False
                break
            count = int(member.group(3)) if member.group(3) else 1
            align = size if member.group(3) is None and size in (1, 2, 4, 8) else 1
            at = (at + align - 1) // align * align
            if not member.group(2).startswith("_pad"):
                layout.append((at, size * count, ty))
            at += size * count
        if readable:
            out[found.group(1)] = layout
    return out


# What a residual doubts (doc/adr-dwarf-truth.md, "Marked"): each fact is marked only by r2s's doubt about it.
RESULT_CAUSES = {"unproven-return", "unspecified-above"}
ARITY_CAUSES = {"unadmitted-argument", "variadic-tail"}
# r2dec's `GapKind::ends_control`, and the gap a return the interface proves no result for is spelled with.
CONTROL_GAPS = {"UnresolvedIndirectBranch", "TransferNotFollowed", "TailTransferNotRendered"}
RESULT_GAPS = {"UnprovenReturn"}


@dataclass(frozen=True)
class Doubts:
    """What the record says r2s does not trust: its result, its parameter list, its control shape."""
    result: bool = False
    arity: bool = False
    control: bool = False


def doubts_of(record: dict) -> Doubts:
    causes = {r.get("cause") for r in record.get("residuals", [])}
    gaps = {r.get("gap") for r in record.get("residuals", [])}
    unassigned = {u.get("cause") for u in (record.get("clauses") or {}).get("unassigned", [])}
    return Doubts(result=bool(causes & RESULT_CAUSES or gaps & RESULT_GAPS),
                  arity=bool((causes | unassigned) & ARITY_CAUSES),
                  control=bool(gaps & CONTROL_GAPS))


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
        locals=[(v["name"], v["type"], v["location"]) for v in variables if v.get("kind") == "local"],
        globals=referenced, code=code, body=body, shape=source.shape_of(code, record["definition"]),
        structs=layouts(code),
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


def judge_type(cls: str, label: str, expected: c_types.CType, actual: c_types.CType | None, marked: bool) -> Fact:
    if actual is None:
        return Fact(cls, "missing", label)
    how, bucket, claimed = differential_truth.verdict(expected, actual, marked)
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


def member_facts(dwarf, fn: str, where: str, pointer_offset, actual: c_types.CType | None, said: Said | None):
    members = truths.struct_members(dwarf, pointer_offset)
    if members is None:
        return
    layout = None
    if said is not None and actual is not None and actual.kind == c_types.PTR and actual.target is not None:
        pointee = actual.target
        if pointee.kind == c_types.NAMED and pointee.name.startswith("struct "):
            layout = said.structs.get(pointee.name[7:])
    for offset, size, ty, name in members:
        label = f"{fn} {where}->{name or offset}"
        if layout is None:
            yield Fact("struct.member", "missing", label)
            continue
        exact = [m for m in layout if m[0] == offset and m[1] == size]
        overlap = [m for m in layout if m[0] < offset + size and offset < m[0] + m[1]]
        if exact and scalar(ty):
            yield judge_type("struct.member", label, ty, exact[0][2], False)
        elif exact:
            yield Fact("struct.member", "correct", label)
        elif overlap and not scalar(ty) and all(offset <= m[0] and m[0] + m[1] <= offset + size for m in overlap):
            # Part of an array or a union stated, inside it: what it says of the whole is not graded.
            yield Fact("struct.member", "missing", label)
        elif overlap:
            # A member stated through a carrier or hole typedef is r2s's own doubt about that member.
            doubted = differential_truth.unproven(overlap[0][2])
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
                         doubts.result)
    yield judge_count("signature.param_count", f"{name} parameters", len(fn.params),
                      len(said.proto.params) if said else None, doubts.arity)
    positional = all(p is not None and c_types.integer_class(p) for p in fn.params)
    for index, (expected, offset) in enumerate(zip(fn.params, fn.param_offsets)):
        actual = said.proto.params[index] if said and index < len(said.proto.params) else None
        if positional:
            yield judge_type("signature.param_type", f"{name} parameter {index}", expected, actual, False)
            yield from member_facts(dwarf, name, f"parameter {index}", offset, actual, said)
    source_shaped = source_shaped and not fn.inlined
    if source_shaped:
        yield judge_count("locals.count", f"{name} locals", len(fn.locals), len(said.locals) if said else None, False)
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
                verdicts.append(judge_type("locals.slot_type", label, local.ctype, c_types.parse_type(text), False))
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
            yield judge_count(f"control.{key}", f"{name} {key}", getattr(fn.shape, key),
                              getattr(shape, key) if shape else None, doubts.control)
