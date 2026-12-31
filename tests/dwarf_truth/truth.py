"""What the source says of each function of one debug build (doc/adr-dwarf-truth.md, "Truth").

The DWARF is read by the oracle's own reader (``tests/equiv/dwarf.py``) and spelled by ``scripts/c_types.py``, the
reader and spelling the source-gold gate uses, so the two gates agree on what a type is. Three facts DWARF does not
state come from elsewhere, each named where it is read: the globals a function references (the debug build's own
code), and its loops, switches and cases (the preprocessed source, ``source.py``).
"""

from __future__ import annotations

import re
import subprocess
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "tests" / "equiv"))
sys.path.insert(0, str(REPO / "scripts"))
import access  # noqa: E402
import c_types  # noqa: E402
from dwarf import Die, Dwarf, function_symbols, loaded_code  # noqa: E402
from target import Target  # noqa: E402

import source  # noqa: E402
import source_verdict  # noqa: E402

# The CFA is the stack pointer before the call; x86-64's call pushed 8 bytes below it, AArch64's pushed none. A slot's
# entry-relative offset (the one r2ssa::frame_object_name spells) is its DW_OP_fbreg offset less this bias.
CFA_BIAS = {"x86-64": -8, "aarch64": 0}
_FBREG = re.compile(r"byte block: 91 [0-9a-f ]+\t\(DW_OP_fbreg: (-?\d+)\)$")
_ADDR = re.compile(r"byte block: 3 [0-9a-f ]+\t\(DW_OP_addr: ([0-9a-f]+)\)$")
_CFA = re.compile(r"\(DW_OP_call_frame_cfa\)$")
GNU_C = re.compile(r"GNU C\d")
# Graded, such a function would be said to address nothing, and every global r2s names in it called wrong.
NO_EXTENT = "its DWARF states no readable extent of its code"


@dataclass
class Local:
    name: str
    # c_types spelling of the declared type, or None where c_types cannot state it.
    ctype: c_types.CType | None
    type_offset: int | None
    # Entry-relative frame offset where one DW_OP_fbreg states the whole life, else None.
    slot: int | None


@dataclass
class Global:
    name: str
    address: int
    size: int


@dataclass
class Function:
    name: str
    entry: int
    size: int
    unit: str
    decl_line: int
    ret: c_types.CType | None
    ret_offset: int | None
    params: list[c_types.CType | None]
    param_offsets: list[int | None]
    variadic: bool
    locals: list[Local] = field(default_factory=list)
    globals: list[Global] = field(default_factory=list)
    # Those of ``globals`` its code only reaches other objects from (AArch64): no source reference is behind them.
    anchors: set[int] = field(default_factory=set)
    # Every loaded section an instruction of the function forms an address in.
    addressed: set[str] = field(default_factory=set)
    # Another function's body is inlined into it (``inlines``).
    inlined: bool = False
    shape: source.Shape | None = None
    # The switches of ``shape`` the binary dispatches through a table; None where that cannot be read.
    tables: tuple[source.Switch, ...] | None = None
    # What its code does behind its pointers (``access.py``); None where that is not known or no fact asks.
    access: access.Access | None = None
    # The entry-relative slot a parameter is kept in, by its index.
    homes: dict[int, int] = field(default_factory=dict)

    def never_accesses(self, holder: tuple[str, int], start: int, size: int, whole: int) -> bool:
        """Whether the code provably loads and stores no byte of a member of the ``whole`` bytes behind a pointer:
        ``("parameter", index)`` or ``("local", slot)``. A parameter kept in a slot is read back from there, so both are asked."""
        kept = self.homes.get(holder[1]) if holder[0] == "parameter" else None
        return self.access is not None and all(
            self.access.never(root, start, start + size, whole)
            for root in (holder, *([("local", kept)] if kept is not None else [])))


@dataclass
class Truth:
    dwarf: Dwarf
    functions: dict[int, Function]
    # Every function the build defines and the truth does not grade, by reason.
    ungradable: dict[str, list[str]]
    globals: list[Global]
    sections: dict[str, range] = field(default_factory=dict)


def expressible(dwarf: Dwarf, offset: int | None, decay: bool = True) -> c_types.CType | None:
    """The type c_types spells for a DIE, decayed as a parameter's is where ``decay``, else as an object holds it
    (``held``); None where it cannot."""
    try:
        ty = c_types.from_dwarf(dwarf, offset)
        return c_types.decay(ty) if decay else held(ty)
    except c_types.NotExpressible:
        return None


def held(ty: c_types.CType) -> c_types.CType:
    """The type of an object: its own qualifiers dropped, an array's being its elements' (C17 6.7.3p9), and the ``const``
    of whatever it points at kept, as a parameter's is. ``volatile`` is dropped at every level."""
    if ty.kind == c_types.ARRAY:
        return replace(ty, target=held(ty.target), const=False, volatile=False)
    return replace(_without_volatile(ty), const=False)


def without_own_const(dwarf: Dwarf, offset: int | None, stated: c_types.CType) -> c_types.CType:
    """What r2s states of an object without the object's own ``const``, where the source declares that: ``held`` drops it
    from the truth. One the source does not declare stays, and is wrong."""
    try:
        ty = c_types.from_dwarf(dwarf, offset)
    except c_types.NotExpressible:
        return stated
    while ty.kind == c_types.ARRAY and not ty.const:
        ty = ty.target
    return _without_const(stated) if ty.const else stated


def _without_const(ty: c_types.CType) -> c_types.CType:
    return replace(ty, const=False, target=_without_const(ty.target) if ty.kind == c_types.ARRAY else ty.target)


def _without_volatile(ty: c_types.CType) -> c_types.CType:
    return replace(ty, volatile=False, target=_without_volatile(ty.target) if ty.target is not None else None,
                               params=tuple(_without_volatile(param) for param in ty.params))


def scalar(ty: c_types.CType | None) -> bool:
    """A type with one register-sized value: the class the source-gold gate grades, and floats."""
    return ty is not None and (c_types.integer_class(ty) or ty.kind == c_types.FLOAT)


def inlines(die: Die) -> bool:
    """The function's code holds another function's body (``DW_TAG_inlined_subroutine``, gcc's always_inline even
    at -O0): its control and its locals are no longer the source's own."""
    return any(child.tag == "DW_TAG_inlined_subroutine" or (child.tag == "DW_TAG_lexical_block" and inlines(child))
               for child in die.children)


def _variables(dwarf: Dwarf, die: Die, cfa: bool, bias: int, out: list[Local], statics: list[int]) -> None:
    for child in die.children:
        if child.tag == "DW_TAG_lexical_block":
            _variables(dwarf, child, cfa, bias, out, statics)
            continue
        if child.tag != "DW_TAG_variable":
            continue
        located = child.attrs.get("DW_AT_location", "")
        address = _ADDR.search(located)
        if address or child.flag("DW_AT_external"):
            if address:
                statics.append(int(address.group(1), 16))
            continue
        named = dwarf.stated(child, "DW_AT_name")
        typed = dwarf.stated(child, "DW_AT_type")
        offset = typed.ref("DW_AT_type")
        fbreg = _FBREG.search(located) if cfa else None
        out.append(Local(named.text("DW_AT_name") or "", expressible(dwarf, offset, decay=False), offset,
                         int(fbreg.group(1)) - bias if fbreg else None))


def data_objects(dwarf: Dwarf, symbols: list[tuple[int, int, str]]) -> list[Global]:
    """Every variable DWARF places at a fixed address, sized by its symbol: the globals and static locals."""
    sized = {address: size for address, size, _ in symbols}
    found: dict[int, Global] = {}
    for unit in dwarf.units:
        stack = list(unit.children)
        while stack:
            die = stack.pop()
            stack.extend(die.children)
            if die.tag != "DW_TAG_variable":
                continue
            address = _ADDR.search(die.attrs.get("DW_AT_location", ""))
            if not address:
                continue
            at = int(address.group(1), 16)
            named = dwarf.stated(die, "DW_AT_name")
            size = sized.get(at) or (dwarf.type(dwarf.stated(die, "DW_AT_type").ref("DW_AT_type")).size or 1)
            found.setdefault(at, Global(named.text("DW_AT_name") or "", at, size))
    return sorted(found.values(), key=lambda g: g.address)


def object_symbols(binary: Path, target: Target) -> list[tuple[int, int, str]]:
    proc = subprocess.run([target.tool("readelf"), "--wide", "--syms", str(binary)],
                          capture_output=True, text=True, check=True)
    out, in_symtab = [], False
    for line in proc.stdout.splitlines():
        if line.startswith("Symbol table"):
            in_symtab = "'.symtab'" in line
            continue
        fields = line.split()
        if in_symtab and len(fields) >= 8 and fields[3] == "OBJECT" and fields[6] != "UND":
            out.append((int(fields[1], 16), int(fields[2], 0), fields[7]))
    return out


def sections(binary: Path, target: Target) -> dict[str, range]:
    """``name -> addresses`` of each section the image loads."""
    proc = subprocess.run([target.tool("readelf"), "--wide", "--sections", str(binary)],
                          capture_output=True, text=True, check=True)
    found = {}
    for row in re.finditer(r"\]\s+(\S+)\s+\S+\s+([0-9a-f]{8,16})\s+[0-9a-f]+\s+([0-9a-f]+)\s", proc.stdout):
        start = int(row.group(2), 16)
        if start:
            found[row.group(1)] = range(start, start + int(row.group(3), 16))
    return found


_X86_TARGET = re.compile(r"#\s+([0-9a-f]+)\s+<")
_X86_ABSOLUTE = re.compile(r"(?<![#\w])\$?0x([0-9a-f]{6,})\b")
_X86_BRANCH = re.compile(r"\s(call|jmp|j[a-z]{1,3}|loop\w*)\s")
_INSN = re.compile(r"^\s*([0-9a-f]+):\s")
_RELOC = re.compile(r"^\s*[0-9a-f]+:\s+(R_\w+)\s+([^\s+-]+)([+-]0x[0-9a-f]+)?\s*$")


# x86-64 `jmp *%rax` or `jmp *0x0(,%rax,8)`, never `jmp *0x0(%rip)` (a stub's); AArch64 `br x0`.
_INDIRECT = re.compile(r":\s+(?:notrack\s+)?(?:jmp\s+\*(?!.*%rip)|br\s+x)")


def indirect_lines(binary: Path, target: Target, jumps: list[int]) -> dict[int, tuple[str, int] | None]:
    """The file name and line DWARF gives each jump, or None where it gives none: one ``addr2line`` run."""
    if not jumps:
        return {}
    proc = subprocess.run([target.tool("addr2line"), "-e", str(binary)], input="".join(f"{a:#x}\n" for a in jumps),
                          capture_output=True, text=True, check=True)
    rows = proc.stdout.splitlines()
    if len(rows) != len(jumps):
        raise RuntimeError(f"addr2line answered {len(rows)} of {len(jumps)} addresses of {binary}")
    found = (re.match(r"(.+):([1-9]\d*)(?: \(discriminator \d+\))?$", row) for row in rows)
    return {at: (Path(row.group(1)).name, int(row.group(2))) if row else None for at, row in zip(jumps, found)}


def table_switches(shape: source.Shape, jumps: list[tuple[str, int] | None]) -> tuple[source.Switch, ...] | None:
    """The switches an indirect jump of the function stands at the line of (doc/adr-dwarf-truth.md, "Switches").

    None, so every switch stays graded, where a jump has no switch's line or two switches share one."""
    if shape.sites is None:
        return None
    at = {(Path(site.file).name, site.line): site for site in shape.sites}
    if len(at) != len(shape.sites) or any(jump not in at for jump in jumps):
        return None
    return tuple(at[line] for line in sorted(set(jumps)))


def referenced(binary: Path, target: Target) -> tuple[dict[int, set[int]], list[int], list[tuple[int, str]]]:
    """``instruction address -> data addresses`` it names, from the debug build's own code, its indirect jumps, and
    each instruction's text.

    x86-64: objdump resolves each RIP-relative operand. AArch64: the linker kept each relocation (``--emit-relocs``),
    whose symbol plus addend is the address an ``adrp``/``add``/``ldr`` pair forms. One pass over the disassembly.
    """
    syms = {name: address for address, _, name in object_symbols(binary, target)}
    loaded = sections(binary, target)
    syms.update({name: extent.start for name, extent in loaded.items()})
    data = [extent for name, extent in loaded.items() if name.startswith((".data", ".rodata", ".bss", ".tbss",
                                                                          ".tdata"))]
    for address, _, name in function_symbols_flat(binary, target):
        syms.setdefault(name, address)
    proc = subprocess.run([target.tool("objdump"), "-dr", "--no-show-raw-insn", str(binary)],
                          capture_output=True, text=True, check=True)
    out: dict[int, set[int]] = {}
    jumps: list[int] = []
    lines: list[tuple[int, str]] = []
    last = 0
    for line in proc.stdout.splitlines():
        reloc = _RELOC.match(line)
        if reloc:
            # A PC-relative x86-64 relocation's addend folds in the distance to the next instruction, which the
            # disassembler's `# address` comment already resolves; every other relocation names S + A.
            relative = target.name == "x86-64" and ("PC" in reloc.group(1) or "PLT" in reloc.group(1))
            if reloc.group(2) in syms and not relative:
                out.setdefault(last, set()).add(syms[reloc.group(2)] + int(reloc.group(3) or "0", 16))
            continue
        insn = _INSN.match(line)
        if not insn:
            continue
        last = int(insn.group(1), 16)
        lines.append((last, line[insn.end():].strip()))
        if _INDIRECT.search(line):
            jumps.append(last)
        if target.name == "x86-64":
            for found in _X86_TARGET.finditer(line):
                out.setdefault(last, set()).add(int(found.group(1), 16))
            # A non-PIE build also names data by absolute address: an immediate or a displacement.
            if not _X86_BRANCH.search(line):
                for found in _X86_ABSOLUTE.finditer(line):
                    address = int(found.group(1), 16)
                    if any(address in extent for extent in data):
                        out.setdefault(last, set()).add(address)
    return out, jumps, lines


def function_symbols_flat(binary: Path, target: Target) -> list[tuple[int, int, str]]:
    return [(address, size, name) for address, (names, size) in function_symbols(binary, target).items()
            for name in names]


def containing(objects: list[Global], starts: list[int], address: int) -> Global | None:
    import bisect
    at = bisect.bisect_right(starts, address) - 1
    if at >= 0 and objects[at].address <= address < objects[at].address + max(objects[at].size, 1):
        return objects[at]
    return None


def read(debug: Path, target: Target, shapes: dict[str, dict[str, source.Shape]]) -> Truth:
    """Every gradable function of ``debug``, keyed by entry, and the reason each other one is not graded.

    ``shapes`` is ``unit -> name -> Shape`` from the preprocessed units. A function is graded where gcc wrote its
    DWARF, the DIE states a prototype, and its entry is one FUNC symbol of the same name as the DIE: an instance
    whose symbol carries a clone suffix (``.isra``, ``.constprop``) has a signature the source does not state.
    """
    dwarf = Dwarf.read(debug, target)
    symbols = function_symbols(debug, target)
    placed, unplaced = dwarf.placed(symbols, loaded_code(debug))
    ungradable: dict[str, list[str]] = {}
    for gone in unplaced:
        ungradable.setdefault(gone.why, []).append(gone.name)
    objects = data_objects(dwarf, object_symbols(debug, target))
    starts = [g.address for g in objects]
    refs, jumps, lines = referenced(debug, target)
    jumps.sort()
    jump_lines = indirect_lines(debug, target, jumps)
    loaded = sections(debug, target)
    ref_addresses = sorted(refs)
    import bisect
    entries: dict[int, int] = {}
    for sub in placed:
        entries[sub.low_pc] = entries.get(sub.low_pc, 0) + 1
    functions: dict[int, Function] = {}
    parts: dict[int, tuple[range, ...]] = {}
    lines.sort()
    code = access.Code(target.name == "x86-64", lines, entries=frozenset(
        address for address, _, name in function_symbols_flat(debug, target) if not name.endswith(".cold")))
    for sub in placed:
        names, _ = symbols.get(sub.low_pc, ([], 0))
        reason = None
        if not GNU_C.match(sub.producer):
            reason = "a producer other than GNU C"
        elif not sub.prototyped:
            reason = "no DW_AT_prototyped"
        elif entries[sub.low_pc] > 1:
            reason = "it shares its entry address with another function"
        elif sub.instance and sub.name not in names:
            reason = "a clone: its symbol is not the source's name, so its signature is not the source's"
        elif sub.code is None:
            reason = NO_EXTENT
        if reason:
            ungradable.setdefault(reason, []).append(sub.name)
            continue
        die = dwarf.index[sub.die]
        ret_offset = sub.return_type
        param_offsets = [p.type_offset for p in sub.parameters]
        frame = dwarf.stated(die, "DW_AT_frame_base").attrs.get("DW_AT_frame_base", "")
        function = Function(
            name=sub.name, entry=sub.low_pc, size=sub.size, unit=sub.unit, decl_line=sub.decl_line,
            ret=expressible(dwarf, ret_offset), ret_offset=ret_offset,
            params=[expressible(dwarf, offset) for offset in param_offsets], param_offsets=param_offsets,
            variadic=sub.variadic,
        )
        function.inlined = inlines(die)
        statics: list[int] = []
        _variables(dwarf, die, bool(die.attrs.get("DW_AT_frame_base")) and bool(_CFA.search(frame)),
                   CFA_BIAS[target.name], function.locals, statics)
        hit: dict[int, Global] = {}
        for part in sub.code:
            low = bisect.bisect_left(ref_addresses, part.start)
            high = bisect.bisect_left(ref_addresses, part.stop)
            for insn in ref_addresses[low:high]:
                for address in refs[insn]:
                    g = containing(objects, starts, address)
                    if g is not None:
                        hit[g.address] = g
                    function.addressed.update(name for name, extent in loaded.items() if address in extent)
        function.globals = [hit[a] for a in sorted(hit)]
        parts[sub.low_pc] = sub.code
        function.homes = homes(dwarf, die, bool(_CFA.search(frame)), CFA_BIAS[target.name])
        places = access_places(function.params, function.ret, code.x86)
        if places is not None and not function.variadic and function.ret is not None and (
                function.ret.kind != c_types.NAMED):  # an aggregate result may be written through a register of its own
            code.arity[sub.low_pc] = len(places)
        unit_shapes = shapes.get(sub.unit, {})
        shape = unit_shapes.get(sub.name)
        function.shape = shape if shape is not None and shape.line == sub.decl_line else None
        if function.shape is not None:
            function.tables = table_switches(function.shape, [
                jump_lines[at] for part in sub.code
                for at in jumps[bisect.bisect_left(jumps, part.start):bisect.bisect_left(jumps, part.stop)]])
        functions[sub.low_pc] = function
    for entry, function in functions.items():
        follow(dwarf, function, tuple(parts[entry]), code)
        if not code.x86 and function.access is not None:
            function.anchors = {g.address for g in function.globals if function.access.only_adds_to(
                g.address, g.address + max(g.size, 1), lambda at: containing(objects, starts, at) is not None)}
    return Truth(dwarf, functions, {k: sorted(v) for k, v in sorted(ungradable.items())}, objects, loaded)


def access_places(params: list[c_types.CType | None], ret: c_types.CType | None, x86: bool) -> dict[int, int] | None:
    """Parameter index -> which integer argument it is, by the calling convention; None where a type leaves it open: an
    aggregate, a value of two registers, floats past the eighth. x86-64 passes the address of an aggregate result first."""
    if any(p is None or p.kind != c_types.PTR and p.width not in (1, 2, 4, 8) for p in params) or x86 and (
            ret is None or ret.kind == c_types.NAMED) or sum(p.kind == c_types.FLOAT for p in params) > 8:
        return None
    whole = [index for index, param in enumerate(params) if param.kind != c_types.FLOAT]
    return {index: place for place, index in enumerate(whole)}


def homes(dwarf: Dwarf, die: Die, cfa: bool, bias: int) -> dict[int, int]:
    """Parameter index -> the entry-relative frame slot it is kept in, where DWARF states one place for all its life."""
    formals = [child for child in die.children if child.tag == "DW_TAG_formal_parameter"]
    found = ((index, _FBREG.search(child.attrs.get("DW_AT_location", ""))) for index, child in enumerate(formals))
    return {index: int(at.group(1)) - bias for index, at in found if at} if cfa else {}


def follow(dwarf: Dwarf, function: Function, parts: tuple[range, ...], code: access.Code) -> None:
    """State what the function's code does behind each pointer to a struct it holds, where a fact asks."""
    params = {index: offset for index, offset in enumerate(function.param_offsets)
              if source_verdict.pointed_struct(dwarf, offset) is not None}
    globals_ = [] if code.x86 else function.globals
    locals_ = [local for local in function.locals if local.slot is not None and local.ctype is not None
               and local.ctype.kind == c_types.PTR]
    if not globals_ and not params and not any(source_verdict.pointed_struct(dwarf, local.type_offset) is not None for local in locals_):
        return
    kept = {slot for index, slot in function.homes.items() if (param := function.params[index]) and param.kind == c_types.PTR}
    objects = [(local.slot, local.slot + (source_verdict.stated_size(dwarf, local.type_offset) or 1))
               for local in function.locals if local.slot is not None]
    objects += [(slot, slot + (source_verdict.stated_size(dwarf, function.param_offsets[index]) or 1))
                for index, slot in function.homes.items()]
    pointers = frozenset((*kept, *(local.slot for local in locals_)))
    ret = function.ret
    places = access_places(function.params, function.ret, code.x86)
    function.access = access.analyse(code, parts, access.Frame(
        places=places, pointers=pointers, objects=tuple(objects),
        returns=2 if ret is None else 0 if ret.kind == c_types.VOID else 1 if ret.kind == c_types.PTR or ret.width in (1, 2, 4, 8) else 2,
        alone=frozenset() if function.inlined else frozenset(slot for slot in pointers if sum(
            start < slot + 8 and slot < end for start, end in objects) == 1)))


def struct_members(dwarf: Dwarf, pointer_offset: int | None) -> list[tuple[int, int, c_types.CType | None, str, int | None]] | None:
    """``(offset, size, type, name, type DIE)`` of each member of the struct a pointer type points at, laid out by
    ``source_verdict.members_of``; None where it is no pointer to a struct DWARF defines. Bit-fields are left out."""
    laid = record_members(dwarf, source_verdict.pointed_struct(dwarf, pointer_offset))
    return laid[0] or None if laid is not None else None


def record_members(dwarf: Dwarf, struct: int | None, arm: int | None = None) -> tuple[list, list] | None:
    """A struct's members as ``struct_members`` states them, and the byte ranges DWARF leaves unstated; None where
    ``struct`` is no struct DWARF defines or a member states no size. ``arm`` reads one arm of a union alone."""
    die = dwarf.index.get(struct) if struct is not None else None
    kind = "DW_TAG_structure_type" if arm is None else "DW_TAG_union_type"
    if die is None or die.tag != kind or die.flag("DW_AT_declaration"):
        return None
    laid = source_verdict.members_of(dwarf, struct, arm=arm)
    return None if laid is None else ([(o, s, expressible(dwarf, t), name, t) for o, s, t, name in laid[0]], laid[1])


def padding(dwarf: Dwarf, struct: int | None) -> list[tuple[int, int]]:
    """Each ``[start, end)`` of a struct's bytes that no member holds and that DWARF does not leave unstated."""
    laid = record_members(dwarf, struct)
    size = dwarf.index[struct].number("DW_AT_byte_size") if laid is not None else None
    if size is None:
        return []
    held = [(m[0], m[0] + m[1]) for m in laid[0]] + [(start, size if end is None else end) for start, end in laid[1]]
    out, at = [], 0
    for start, end in sorted([*held, (size, size)]):
        if start > at:
            out.append((at, start))
        at = max(at, end)
    return out


def named_members(dwarf: Dwarf, struct: int) -> dict[tuple[int, int, str], frozenset[str]]:
    """``(start, end, name) -> names that hold it`` for each member a record names at any depth, bit-fields and an
    array's first element too. An arm has its union's bytes, and a member of no stated size none. Each record type is
    read once, from the inside out: O(members of the types * distinct entries in one * depth)."""
    read: dict[int, dict[tuple[int, int, str, bool], frozenset[str]]] = {}

    def inside(record: int) -> dict[tuple[int, int, str, bool], frozenset[str]]:
        if record in read:
            return read[record]
        out: dict[tuple[int, int, str, bool], frozenset[str]] = {}
        in_union = dwarf.index[record].tag == "DW_TAG_union_type"
        for member in dwarf.members(record):
            extent = member.offset, member.offset + (source_verdict.stated_size(dwarf, member.type_offset) or 0)
            if member.bit_size is not None:
                extent = source_verdict.bit_field_bytes(dwarf, member, 0) or extent
            own = frozenset((member.name,)) if member.name else frozenset()
            if member.name:
                out.setdefault((*extent, member.name, in_union), frozenset())
            inner = dwarf.strip(member.type_offset)
            while inner is not None and dwarf.index[inner].tag == "DW_TAG_array_type":
                inner = dwarf.strip(dwarf.index[inner].ref("DW_AT_type"))
            if inner is None or dwarf.index[inner].tag not in ("DW_TAG_structure_type", "DW_TAG_union_type"):
                continue
            for (start, end, name, arm), holders in inside(inner).items():
                at = extent if arm else (member.offset + start, member.offset + end)
                key = (*at, name, arm and in_union)
                out[key] = out.get(key, frozenset()) | holders | own
        read[record] = out
        return out

    found: dict[tuple[int, int, str], frozenset[str]] = {}
    for (start, end, name, _), holders in inside(struct).items():
        found[start, end, name] = found.get((start, end, name), frozenset()) | holders
    return found


def preprocessed_shapes(units: dict[str, Path]) -> dict[str, dict[str, source.Shape]]:
    """``unit -> name -> Shape`` for each unit's preprocessed text, the unit named as the compiler named it."""
    out: dict[str, dict[str, source.Shape]] = {}
    for unit, path in sorted(units.items()):
        found: dict[str, source.Shape] = {}
        for shape in source.functions(path.read_text(errors="replace")):
            found.setdefault(shape.name, shape)
        out[unit] = found
    return out


