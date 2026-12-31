"""Which bytes behind a function's pointers its own code loads or stores, read from the disassembly alone
(doc/adr-dwarf-truth.md, "A member the function never accesses").

A forward dataflow over one function. A value is a set of ``(root, offset)``: a root is a pointer parameter, a named
pointer local, the entry stack pointer, or (AArch64) an address the code forms. ``None`` as the offset is a move by an
amount the code does not state. What the analysis does not model costs an answer, never invents one: a pointer an
unmodelled instruction takes, a call may receive or the function returns has *escaped*, and nothing is known of it.

Values only grow at a join and a root has at most ``WIDEN`` offsets before they become ``None``, so the worklist ends in
O(instructions * roots * WIDEN) steps.
"""

from __future__ import annotations

import bisect
import functools
import heapq
import re
from dataclasses import dataclass, field

WIDEN = 6
EMPTY: frozenset = frozenset()
FRAME = "frame"  # the entry stack pointer; ("frame", address) is one an instruction moved by an unstated amount
SAVED = ("saved",)  # the caller's frame pointer: the slot it lies in is no outgoing argument
# (AArch64) an address the code forms, by the instruction that forms it; its offset is the address itself. A page
# address of `adrp` is `PAGE` until an amount is added to it, so each object formed from one page is a root of its own.
FORMED, PAGE = "formed", "page"


@dataclass
class Access:
    """What one function does behind its roots."""

    # The roots the analysis follows; of any other nothing is known.
    roots: set[tuple] = field(default_factory=set)
    # Root -> `(start, end)` byte ranges loaded or stored.
    touched: dict[tuple, set[tuple[int, int]]] = field(default_factory=dict)
    # Roots of which nothing more is known.
    escaped: set[tuple] = field(default_factory=set)
    # Formed address -> the byte ranges its value is used at: loaded, stored, compared, passed on, or moved by an
    # amount the code does not state.
    used: dict[tuple, set[tuple[int, int]]] = field(default_factory=dict)
    # Formed address -> the addresses its value had when the code added a stated amount to it.
    moved: dict[tuple, set[int]] = field(default_factory=dict)

    def never(self, root: tuple, start: int, end: int, whole: int) -> bool:
        """Whether the code provably loads and stores no byte of ``[start, end)`` behind ``root``, a pointer to an object
        of ``whole`` bytes. An access outside the object is one to a neighbour of its type, so it may be any member's."""
        end = end if end > start else whole  # a flexible array has no size of its own
        return root in self.roots and root not in self.escaped and all(
            0 <= lo and hi <= whole and (hi <= start or end <= lo) for lo, hi in self.touched.get(root, ()))

    def only_adds_to(self, start: int, end: int, held) -> bool:
        """Whether the code forms an address in the object ``[start, end)`` only to reach other objects from it: a value
        moves on from there, and each use of that value lies in an object ``held(address)`` states, never in this one."""
        def inside(address: int) -> bool:
            return start <= address < end

        through = {root for root, addresses in self.moved.items() if any(map(inside, addresses))}
        if not through or any(lo < end and start < hi for ranges in self.used.values() for lo, hi in ranges):
            return False
        return all(self.used.get(root) and all(held(lo) and held(hi - 1) for lo, hi in self.used[root]) for root in through)


@dataclass(frozen=True)
class Frame:
    """What the DWARF states of the function, for the calling convention and the frame."""

    # The integer registers each parameter arrives in, by its index: `integer_places`. None: no parameter is a root.
    places: dict[int, int] | None
    # Entry-relative slot of each named pointer local, and `[start, end)` of every named object of the frame.
    pointers: frozenset[int] = frozenset()
    objects: tuple[tuple[int, int], ...] = ()
    returns: bool = True


def widened(value: frozenset, found: Access) -> frozenset:
    if len(value) <= WIDEN and all(offset is not None for _, offset in value):
        return value
    if len(value) == 1 and next(iter(value))[0][0] not in (FORMED, PAGE):
        return value
    # A formed address whose offset is lost here counts as used: where it goes is not known.
    for root, offset in value:
        if root[0] in (FORMED, PAGE) and offset is not None:
            found.used.setdefault(root, set()).add((offset, offset + 1))
    held: dict[tuple, set] = {}
    for root, offset in value:
        held.setdefault(root, set()).add(offset)
    return frozenset((root, offset) for root, offsets in held.items()
                     for offset in ((None,) if len(offsets) > WIDEN or None in offsets else offsets))


@functools.lru_cache(maxsize=1 << 16)
def split(operands: str) -> list[str]:
    out, depth, at = [], 0, 0
    for index, char in enumerate(operands):
        depth += (char in "([{") - (char in ")]}")
        if char == "," and depth == 0:
            out.append(operands[at:index].strip())
            at = index + 1
    return [*out, operands[at:].strip()] if operands.strip() else []


class Machine:
    """One function's state and transfer, shared by the two architectures; ``step`` reads one instruction."""

    arguments: tuple[str, ...]
    scratch: tuple[str, ...]
    stack: str
    result: str
    first_stacked: int

    def __init__(self, frame: Frame, code: Code) -> None:
        self.frame, self.code = frame, code
        self.found = Access()
        self.regs: dict[str, frozenset] = {}
        self.slots: dict[tuple, frozenset] = {}
        # Stack bytes another function may hold the address of, what was ever stored where, and what stands for what.
        self.leaked: set[tuple] = set()
        self.stored: dict[tuple, set] = {}
        self.at = 0

    def entry(self) -> tuple[dict, dict]:
        regs, slots = {self.stack: frozenset({((FRAME,), 0)})}, {}
        self.found.roots.update(("local", slot) for slot in self.frame.pointers)
        for index, place in (self.frame.places or {}).items():
            value = frozenset({(("parameter", index), 0)})
            self.found.roots.add(("parameter", index))
            if place < len(self.arguments):
                regs[self.arguments[place]] = value
            else:
                slots[(FRAME,), self.first_stacked + 8 * (place - len(self.arguments))] = value
        return regs, slots

    # ---- values

    def get(self, register: str | None) -> frozenset:
        return self.regs.get(register, EMPTY) if register else EMPTY

    def put(self, register: str | None, value: frozenset) -> None:
        if register:
            self.regs[register] = widened(value, self.found)

    def moved(self, value: frozenset, by: int | None) -> frozenset:
        out = set()
        for root, offset in value:
            if root[0] in (FORMED, PAGE) and offset is not None:
                if by is None:
                    self.use(root, offset)
                elif root[0] == PAGE:
                    root = (FORMED, self.at)
                elif by:
                    self.found.moved.setdefault(root, set()).add(offset)
            out.add((root, None if offset is None or by is None else offset + by))
        return frozenset(out)

    def use(self, root: tuple, offset: int | None, width: int = 1) -> None:
        if offset is not None:  # one moved by an unstated amount was used where it was moved
            self.found.used.setdefault(root, set()).add((offset, offset + width))

    def compared(self, value: frozenset) -> None:
        for root, offset in value:
            if root[0] in (FORMED, PAGE):
                self.use(root, offset)

    def escape(self, value: frozenset) -> None:
        """Code the analysis does not follow holds the value."""
        for root, offset in value:
            if root[0] == FRAME:
                self.leaked.add((root, offset))
            elif root[0] in (FORMED, PAGE):
                self.use(root, offset)
            else:
                self.found.escaped.add(root)

    # ---- memory

    def reach(self, root: tuple, offset: int | None) -> tuple[int, int] | None:
        """The bytes of the frame an address handed out reaches: the named object it lies in, else all above it."""
        if offset is None:
            return None
        if root == (FRAME,):
            held = [(start, end) for start, end in self.frame.objects if start <= offset < end]
            if held:
                return min(start for start, _ in held), max(end for _, end in held)
        return offset, 1 << 62

    def load(self, address: frozenset, width: int, whole: bool) -> frozenset:
        """Record a load; the value it gives where it fills a register (``whole``), else what it takes escapes."""
        out: set = set()
        for root, offset in address:
            if root[0] != FRAME:
                self.touch(root, offset, width)
                continue
            if width < 8:
                continue  # part of a pointer is no pointer
            # The slots the load overlaps, looked up by place: a scan of them all is quadratic in an inlined function.
            near = None if offset is None else range(offset - 7, offset + width)
            for slot in [at for held, at in self.slots if held == root] if near is None else near:
                value = self.slots.get((root, slot), EMPTY)
                if width == 8 and whole and offset in (None, slot):
                    out |= value
                else:
                    self.escape(value)
            if root == (FRAME,):
                for slot in self.frame.pointers if near is None else self.frame.pointers.intersection(near):
                    if width == 8 and whole and offset in (None, slot):
                        out.add((("local", slot), 0))
                    else:
                        self.escape(frozenset({(("local", slot), 0)}))
        return widened(frozenset(out), self.found)

    def store(self, address: frozenset, width: int, value: frozenset, exact: bool = True) -> None:
        """Record a store; ``value`` is what the 8 bytes hold, ``exact`` False where ``width`` is
        only an upper bound. A pointer stored outside a known slot escapes."""
        if any(root[0] != FRAME or offset is None for root, offset in address) or not address or width != 8:
            self.escape(value)
        for root, offset in address:
            if root[0] != FRAME:
                self.touch(root, offset, width)
            elif offset is not None:
                sure = exact and len(address) == 1 and root == (FRAME,)
                for slot in range(offset, offset + width - 7) if sure else ():
                    if (root, slot) in self.slots:
                        self.slots[root, slot] = EMPTY
                if width == 8:
                    self.slots[root, offset] = widened(
                        value if sure else value | self.slots.get((root, offset), EMPTY), self.found)
                    if value:
                        self.stored.setdefault((root, offset), set()).update(value)

    def touch(self, root: tuple, offset: int | None, width: int) -> None:
        if root[0] in (FORMED, PAGE):
            self.use(root, offset, width)
        elif root != SAVED:
            if offset is None:
                self.found.escaped.add(root)
            else:
                self.found.touched.setdefault(root, set()).add((offset, offset + width))

    # ---- calls and the end

    def call(self, target: int | None) -> None:
        """What a callee may receive: its argument registers, all of them where its prototype is not known, and the
        stack arguments, which lie from the stack pointer up without a gap."""
        count = self.code.arity.get(target)
        for register in self.arguments[:count] if count is not None else (*self.arguments, "x8", "x18", "r10"):
            self.escape(self.get(register))
        more = None if count is None else max(0, count - len(self.arguments))
        for root, offset in self.get(self.stack):
            place = 0
            while offset is not None and (more is None or place < more):
                held = self.slots.get((root, offset + 8 * place))
                if held is None or any(at[0] == SAVED for at in held):
                    break
                self.escape(held)
                place += 1
        # A callee of the build may leave a scratch register as it was, and gcc then keeps a value there (-fipa-ra).
        for register in self.scratch if target not in self.code.entries else ():
            self.regs.pop(register, None)

    def leave(self) -> None:
        if self.frame.returns:
            self.escape(self.get(self.result))

    def finish(self) -> Access:
        """Close the leaks: a slot whose address left holds what was ever stored there, and a local stands for what was
        stored in its slot. Each round adds a root or a leak, so it ends."""
        found, before = self.found, None
        stands = [((("local", slot)), held, offset) for (root, slot), value in self.stored.items()
                  if root == (FRAME,) and slot in self.frame.pointers
                  for held, offset in value if held[0] not in (FRAME, FORMED, PAGE, "saved")]
        # A local that steps along what it points at: which of its objects an access lies in is not known.
        found.escaped.update(local for local, held, offset in stands if held == local and offset != 0)
        for _ in range(2 * len(self.stored) + len(stands) + 2):
            now = len(found.escaped), len(self.leaked), sum(map(len, found.touched.values()))
            if now == before:
                return found
            before = now
            ranges = [(root, self.reach(root, offset)) for root, offset in self.leaked]

            def out(root: tuple, slot: int) -> bool:
                return any(root == at and (r is None or slot < r[1] and r[0] < slot + 8) for at, r in ranges)

            for (root, slot), value in self.stored.items():
                if out(root, slot):
                    self.escape(frozenset(value))
            found.escaped.update(("local", slot) for slot in self.frame.pointers if out((FRAME,), slot))
            for local, held, offset in stands:
                if held == local:
                    continue
                if offset is None or {local, held} & found.escaped:
                    found.escaped.update((local, held))
                    continue
                behind, before_it = found.touched.setdefault(local, set()), found.touched.setdefault(held, set())
                behind.update([(lo - offset, hi - offset) for lo, hi in before_it])
                before_it.update([(lo + offset, hi + offset) for lo, hi in behind])
        found.escaped.update(root for local, held, _ in stands for root in (local, held))  # a cycle of moves
        return found

    def step(self, mnemonic: str, operands: str) -> None:
        raise NotImplementedError


_X86 = {}
for _full, _names in (("rax", "eax ax al ah"), ("rbx", "ebx bx bl bh"), ("rcx", "ecx cx cl ch"), ("rdx", "edx dx dl dh"),
                      ("rsi", "esi si sil"), ("rdi", "edi di dil"), ("rbp", "ebp bp bpl"), ("rsp", "esp sp spl")):
    _X86[_full] = (_full, 8)
    for _name in _names.split():
        _X86[_name] = (_full, 4 if _name[0] == "e" else 1 if _name[-1] in "lh" else 2)
for _index in range(8, 16):
    _X86[f"r{_index}"] = (f"r{_index}", 8)
    for _suffix, _width in (("d", 4), ("w", 2), ("b", 1)):
        _X86[f"r{_index}{_suffix}"] = (f"r{_index}", _width)
_X86_MEMORY = re.compile(r"(%[c-gs]s:)?(-?0x[0-9a-f]+)?(?:\(([^)]*)\))?")
_X86_READS = re.compile(r"(cmp|test|bt)[bwlq]?|v?u?comis[sd]|v?ptest")
_X86_STRING = re.compile(r"(movs|stos|lods|scas|cmps)([bwlq]?)")
_X86_PREFIX = re.compile(r"lock|notrack|bnd|data16|addr32|rep(n?[ez])?|[c-gs]s|rex(\.\w+)?")
_X86_EXACT = re.compile(r"v?mov([ua]p[sd]|dq[ua]\d*|s[sd]|[dq])")
_X86_IGNORED = re.compile(r"nop[wl]?|endbr64|prefetch\w*|pause|[lms]fence|cld|hlt|ud2|cltq|cqto|cltd|cwtl|cwtd|cbtw|set\w+")
_X86_WIDENING = re.compile(r"mov[sz]([bwl])[wlq]?")


class Unread(Exception):
    """An operand this module cannot parse; nothing is known of its function."""


class X86(Machine):
    arguments = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
    scratch = (*arguments, "rax", "r10", "r11")
    stack, result, first_stacked = "rsp", "rax", 8

    def entry(self) -> tuple[dict, dict]:
        regs, slots = super().entry()
        return {**regs, "rbp": frozenset({(SAVED, 0)})}, slots

    def address(self, operand: str) -> frozenset | None:
        """The value of a memory operand; None for a register or an immediate."""
        read = _X86_MEMORY.fullmatch(operand)
        if read is None or not operand:
            if "(" in operand and not operand.startswith("%st"):
                raise Unread(operand)
            return None
        base, index, *_ = [*(part.strip().lstrip("%") for part in (read.group(3) or "").split(",")), "", ""]
        value = self.moved(self.get(base), int(read.group(2) or "0", 16))
        if index and index != "riz":
            value = self.moved(value, None) | self.moved(self.get(index), None)
        return value

    def width(self, mnemonic: str, operands: list[str]) -> int | None:
        """Bytes a memory operand holds; None where not known."""
        if widening := _X86_WIDENING.fullmatch(mnemonic):
            return {"b": 1, "w": 2, "l": 4}[widening.group(1)]
        if mnemonic.startswith(("fx", "fnsave", "fnstenv", "frstor", "fldenv", "xsave", "xrstor", "cmpxchg8b", "cmpxchg16b")):
            return None
        if mnemonic.startswith(("cvt", "f")):
            return 16  # at most: an x87 or converting operand
        for operand in operands:
            if operand.startswith("%") and operand[1:] in _X86 and mnemonic[:2] not in ("sh", "sa", "ro"):
                return _X86[operand[1:]][1]
        if any(operand.startswith(("%xmm", "%ymm", "%zmm")) for operand in operands):
            if mnemonic in ("movss", "movd") or mnemonic.endswith("ss") and mnemonic[0] != "p":
                return 4
            if mnemonic in ("movq", "movlps", "movhps", "movlpd", "movhpd", "movsd") or (
                    mnemonic.endswith("sd") and mnemonic[0] != "p"):
                return 8
            return 64 if any(o.startswith("%zmm") for o in operands) else 32 if any(
                o.startswith("%ymm") for o in operands) else 16
        return {"b": 1, "w": 2, "l": 4, "q": 8}.get(mnemonic[-1])

    def step(self, mnemonic: str, operands: str) -> None:
        repeated = False
        while _X86_PREFIX.fullmatch(mnemonic):
            repeated |= mnemonic.startswith("rep")
            mnemonic, _, operands = operands.partition(" ")
        ops = split(operands)
        if mnemonic.startswith("call"):
            if ops and ops[0].startswith("*"):
                self.read(ops[0][1:], 8)
            direct = re.match(r"[0-9a-f]+", operands)
            return self.call(int(direct.group(), 16) if direct else None)
        if mnemonic.startswith("ret"):
            return self.leave()
        if mnemonic == "leave":
            frame = self.get("rbp")
            self.put("rbp", self.load(frame, 8, True))
            return self.put("rsp", self.moved(frame, 8))
        if mnemonic in ("push", "pushq"):
            value = self.read(ops[0], 8)
            self.put("rsp", self.moved(self.get("rsp"), -8))
            return self.store(self.get("rsp"), 8, value)
        if mnemonic in ("pop", "popq"):
            value = self.load(self.get("rsp"), 8, True)
            self.put("rsp", self.moved(self.get("rsp"), 8))
            return self.write(ops[0], 8, value)
        if mnemonic in ("syscall", "int", "sysenter"):
            return self.call(None)
        # objdump leaves the size out where a register states it: `rep stos %rax,%es:(%rdi)`.
        if (string := _X86_STRING.fullmatch(mnemonic)) and not any(operand.startswith("%xmm") for operand in ops):
            size = string.group(2) or next(
                ("bwlq"[(1, 2, 4, 8).index(_X86[o[1:]][1])] for o in ops if o[1:] in _X86), None)
            if size is None:
                raise Unread(mnemonic)
            return self.string(string.group(1) + size, repeated)
        if _X86_IGNORED.fullmatch(mnemonic):
            for operand in ops if mnemonic.startswith("set") else ():
                self.write(operand, 1, EMPTY)
            if mnemonic in ("cltq", "cqto", "cltd"):
                self.put("rax" if mnemonic == "cltq" else "rdx", EMPTY)
            return None
        return self.compute(mnemonic, ops)

    def compute(self, mnemonic: str, ops: list[str]) -> None:
        if not ops:
            return self.unmodelled(list(self.scratch))
        width, last = self.width(mnemonic, ops), ops[-1]
        if mnemonic.startswith("lea"):
            value = self.address(ops[0]) or EMPTY
            return self.write(last, width or 8, value)
        if mnemonic.startswith("bt"):
            self.escape(self.address(last) or EMPTY)  # a bit offset in a register reaches past the operand
        if _X86_READS.fullmatch(mnemonic):
            for operand in ops:
                self.compared(self.read(operand, width))
            return None
        if len(ops) == 2 and mnemonic in ("mov", "movq", "movabs", "movl", "movb", "movw", "movabsq"):
            return self.write(last, width, self.read(ops[0], width))
        if len(ops) == 2 and re.fullmatch(r"mov[sz][bwl][wlq]?|movslq", mnemonic):
            self.read(ops[0], 4 if mnemonic == "movslq" else width)
            return self.write(last, 4, EMPTY)
        if len(ops) == 2 and re.fullmatch(r"(add|sub)q?", mnemonic) and last[1:] in _X86 and _X86[last[1:]][1] == 8:
            by = int(ops[0][1:], 16) if ops[0].startswith("$") else None
            if by is not None and by >= 1 << 63:
                by -= 1 << 64
            before, value = self.get(last[1:]), self.read(ops[0], width) if by is None else EMPTY
            if last == "%rsp" and by is None:
                return self.put("rsp", frozenset({((FRAME, self.at), 0)}))
            sign = 1 if mnemonic.startswith("add") else -1
            return self.put(last[1:], self.moved(before, None if by is None else sign * by) | self.moved(value, None))
        if mnemonic.startswith("and") and last == "%rsp":
            return self.put("rsp", frozenset({((FRAME, self.at), 0)}))
        if mnemonic.startswith("cmov") and last[1:] in _X86:
            value = self.read(ops[0], width) | self.get(_X86[last[1:]][0])
            return self.write(last, width, value)
        # Any other: what it takes goes into the register it writes, moved by an unknown amount, else it escapes.
        taken = EMPTY
        for operand in ops[:-1] if mnemonic.startswith(("mov", "vmov")) else ops:  # a move reads no destination
            taken |= self.read(operand, width)
        if mnemonic.startswith(("xchg", "cmpxchg", "xadd")):
            self.escape(taken | self.get("rax"))
            for operand in ops:
                self.write(operand, width, EMPTY)
            return self.put("rax", EMPTY) if mnemonic.startswith("cmpxchg") else None
        if mnemonic.startswith(("mul", "div", "idiv", "imul", "cpuid")) and len(ops) == 1:
            self.put("rax", EMPTY)
            return self.put("rdx", EMPTY)
        if width is None and self.address(last) is not None:
            self.escape(self.address(last))
        if last[1:] in _X86 and last.startswith("%"):
            return self.put(_X86[last[1:]][0], self.moved(taken, None) if _X86[last[1:]][1] != 4 else EMPTY)
        self.escape(taken)
        if self.address(last) is not None and not mnemonic.startswith("bt"):
            self.store(self.address(last), width or 64, EMPTY, _X86_EXACT.fullmatch(mnemonic) is not None)
        return None

    def read(self, operand: str, width: int | None) -> frozenset:
        if operand.startswith("%") and ":" not in operand:
            known = _X86.get(operand[1:])
            return self.get(known[0]) if known and known[1] == 8 else EMPTY
        address = None if operand.startswith("$") else self.address(operand)
        if address is None:
            return EMPTY
        if width is None:
            self.escape(address)
            return EMPTY
        return self.load(address, width, width == 8)

    def write(self, operand: str, width: int | None, value: frozenset) -> None:
        if operand.startswith("%") and ":" not in operand:
            known = _X86.get(operand[1:])
            if known is None:
                return self.escape(value)
            if known[1] < 4:
                value = self.moved(self.get(known[0]), None)
            return self.put(known[0], value if known[1] != 4 else EMPTY)
        address = self.address(operand)
        if width is None:
            self.escape((address or EMPTY) | value)
        elif address is not None:
            self.store(address, width, value)
        return None

    def string(self, mnemonic: str, repeated: bool) -> None:
        width = {"b": 1, "w": 2, "l": 4, "q": 8}[mnemonic[-1]]
        kind = mnemonic[:4]
        for register, stores in (("rsi", False), ("rdi", True)):
            if register not in {"movs": ("rsi", "rdi"), "cmps": ("rsi", "rdi"), "lods": ("rsi",)}.get(kind, ("rdi",)):
                continue
            value = self.get(register)
            if repeated:
                self.escape(value)  # it reaches as far as the count says
                self.put(register, self.moved(value, None))
                continue
            if stores and kind in ("movs", "stos"):
                self.store(value, width, EMPTY)
                if width == 8 and kind == "stos":
                    self.escape(self.get("rax"))
            else:
                self.escape(self.load(value, width, width == 8))
            self.put(register, self.moved(value, width))
        if kind == "lods":
            self.put("rax", EMPTY)

    def unmodelled(self, registers: list[str]) -> None:
        for register in registers:
            self.escape(self.get(register))


_A64_REGISTER = re.compile(r"[xw](\d+)")
_A64_NO_VALUE = re.compile(r"nop|bti|paciasp|autiasp|dmb|dsb|isb|yield|prfu?m|hint|cbn?z|tbn?z|b(\.\w+)?")
_A64_READS = re.compile(r"cmp|cmn|tst|ccmp|ccmn|fcmpe?|fccmpe?")
_A64_WIDTHS = {"x": 8, "w": 4, "q": 16, "d": 8, "s": 4, "h": 2, "b": 1}


class AArch64(Machine):
    arguments = tuple(f"x{index}" for index in range(8))
    scratch = (*(f"x{index}" for index in range(19)), "x30")
    stack, result, first_stacked = "sp", "x0", 0

    def entry(self) -> tuple[dict, dict]:
        regs, slots = super().entry()
        return {**regs, "x29": frozenset({(SAVED, 0)})}, slots

    @staticmethod
    def name(operand: str) -> str | None:
        if operand in ("sp", "wsp"):
            return "sp"
        found = _A64_REGISTER.fullmatch(operand)
        return f"x{found.group(1)}" if found else None

    def step(self, mnemonic: str, operands: str) -> None:
        ops = split(operands)
        if mnemonic in ("bl", "blr", "svc"):
            direct = re.match(r"[0-9a-f]+", operands) if mnemonic == "bl" else None
            return self.call(int(direct.group(), 16) if direct else None)
        if mnemonic == "ret":
            return self.leave()
        if _A64_NO_VALUE.fullmatch(mnemonic):
            return None
        if _A64_READS.fullmatch(mnemonic):
            for operand in ops:
                self.compared(self.whole(operand))
            return None
        if any(operand.startswith("[") for operand in ops):
            return self.memory(mnemonic, ops)
        return self.compute(mnemonic, ops)

    def whole(self, operand: str) -> frozenset:
        return self.get(self.name(operand)) if operand[:1] == "x" or operand == "sp" else EMPTY

    def memory(self, mnemonic: str, ops: list[str]) -> None:
        at = next(index for index, operand in enumerate(ops) if operand.startswith("["))
        moves, inner = ops[at].endswith("!"), split(ops[at].rstrip("!")[1:-1])
        after, registers = ops[at + 1:], ops[:at]
        base = self.whole(inner[0])
        if len(inner) > 1 and not inner[1].startswith("#"):
            address = self.moved(base, None) | self.moved(self.whole(inner[1]), None)
        else:
            address = self.moved(base, int(inner[1][1:], 0) if len(inner) > 1 else 0)
        plain = re.fullmatch(r"(ld|st)(n?p|u?r|t?r|a?r|l?r|a?pr|a?ur|l?ur|a?xr|l?xr|a?xp|l?xp)(s?[bh]|sw)?", mnemonic)
        lanes = re.fullmatch(r"\{(v\d+\.\w+)((?:, ?v\d+\.\w+)*)\}", registers[0]) if len(registers) == 1 else None
        if plain is not None:
            loads, suffix = plain.group(1) == "ld", (plain.group(3) or "")[-1:]
            if not loads and "x" in mnemonic[2:]:
                self.put(self.name(registers[0]), EMPTY)  # the status of a store exclusive
                registers = registers[1:]
            width = {"b": 1, "h": 2, "w": 4}.get(suffix) or _A64_WIDTHS[registers[0][0]]
            values = [self.whole(register) for register in registers]
            for index, register in enumerate(registers):
                place = self.moved(address, index * width)
                whole = register[0] == "x" and width == 8
                if loads:
                    self.put(self.name(register), self.load(place, width, whole))
                else:
                    self.store(place, width, values[index] if whole else EMPTY)
        elif lanes is not None and mnemonic in ("st1", "ld1") and "." in registers[0]:
            width = 16 * (1 + lanes.group(2).count("v"))
            if mnemonic == "ld1":
                self.load(address, width, False)
            else:
                self.store(address, width, EMPTY)
        else:  # an atomic, a lane range: nothing is known of what it takes
            self.escape(address)
            for register in registers:
                self.escape(self.whole(register))
                self.put(self.name(register), EMPTY)
        if moves:
            self.put(self.name(inner[0]), address)
        elif after:
            self.put(self.name(inner[0]), self.moved(base, int(after[0][1:], 0) if after[0].startswith("#") else None))

    def compute(self, mnemonic: str, ops: list[str]) -> None:
        if not ops:
            return None
        to = self.name(ops[0])
        if mnemonic in ("adrp", "adr"):
            address = int(re.match(r"[0-9a-f]+", ops[1]).group(), 16)
            return self.put(to, frozenset({((PAGE if mnemonic == "adrp" else FORMED, self.at), address)}))
        if to is None and ops[0] in ("xzr", "wzr"):
            return None
        if mnemonic == "mov" and ops[0][0] in "xs" and len(ops) == 2:
            return self.put(to, self.whole(ops[1]))
        if mnemonic in ("add", "sub", "adds", "subs") and ops[0][0] in "xs" and ops[2].startswith("#"):
            by = int(ops[2][1:], 0) << (12 if len(ops) > 3 and ops[3].endswith("#12") else 0)
            return self.put(to, self.moved(self.whole(ops[1]), by if mnemonic[0] == "a" else -by))
        if to == "sp":
            return self.put("sp", self.whole(ops[1]) if mnemonic == "mov" else frozenset({((FRAME, self.at), 0)}))
        if mnemonic == "csel" and to is not None:
            return self.put(to, self.whole(ops[1]) | self.whole(ops[2]) if ops[0][0] == "x" else EMPTY)
        taken = EMPTY
        for operand in ops if mnemonic in ("movk", "bfi", "bfxil") else ops[1:]:
            taken |= self.whole(operand)
        if to is None:
            return self.escape(taken)
        return self.put(to, self.moved(taken, None) if ops[0][0] == "x" else EMPTY)


@dataclass
class Code:
    """The build's disassembly, one ``(address, mnemonic and operands)`` each, and what a call can name."""

    x86: bool
    lines: list[tuple[int, str]]
    # Function entry -> the integer registers and stack words its prototype takes; absent where not known.
    arity: dict[int, int] = field(default_factory=dict)
    # Every function symbol's address, a function's cold part left out.
    entries: frozenset[int] = frozenset()

    def of(self, parts: tuple[range, ...]) -> list[tuple[int, str, str]]:
        out = []
        for part in parts:
            low, high = (bisect.bisect_left(self.lines, (at, "")) for at in (part.start, part.stop))
            for at, text in self.lines[low:high]:
                mnemonic, operands = (*text.split(None, 1), "")[:2]
                out.append((at, mnemonic, re.sub(r"\s*(<[^>]*>.*|//.*|# .*)$", "", operands).strip()))
        return out


_JUMP = {True: re.compile(r"j\w+"), False: re.compile(r"b(\.\w+)?|cbn?z|tbn?z|br\w*")}
_ALWAYS = {True: "jmp", False: "b"}


def joined(known: tuple[dict, dict], new: tuple[dict, dict], found: Access, states: dict, to: int) -> bool:
    """Join what another path brings into a block's entry state; whether that state grew."""
    grown = tuple({key: value for key, more in after.items()
                   if ((held := before.get(key)) is None or not more <= held)
                   and (value := widened((held or EMPTY) | more, found)) != held} for before, after in zip(known, new))
    if not any(grown):
        return False
    states[to] = tuple({**before, **grew} for before, grew in zip(known, grown))
    return True


def analyse(code: Code, parts: tuple[range, ...], frame: Frame) -> Access | None:
    """What one function does behind its roots; None where its control flow cannot be followed."""
    body = code.of(parts)
    if not body or body[0][0] != parts[0].start:
        return None
    place = {at: index for index, (at, _, _) in enumerate(body)}
    follows: list[list[int]] = []
    heads, tails = {0}, set()
    for index, (at, mnemonic, operands) in enumerate(body):
        mnemonic = operands.split(" ")[0] if mnemonic in ("notrack", "bnd") else mnemonic
        next_one = [index + 1] if index + 1 < len(body) else []
        if _JUMP[code.x86].fullmatch(mnemonic):
            target = re.search(r"(?:^|, )([0-9a-f]+)$", operands)
            if target is None:
                return None  # through a register or a table
            to = int(target.group(1), 16)
            if to in place:
                heads.add(place[to])
                next_one = [place[to]] + (next_one if mnemonic.split(",")[0] not in (_ALWAYS[code.x86], "jmpq") else [])
            elif to in code.entries:
                tails.add(index)
                next_one = next_one if mnemonic not in (_ALWAYS[code.x86], "jmpq") else []
            else:
                return None
            heads.update([index + 1] if index + 1 < len(body) else [])
        elif mnemonic.startswith("ret") or mnemonic in ("hlt", "ud2", "brk", "udf"):
            next_one = []
            heads.update([index + 1] if index + 1 < len(body) else [])
        elif next_one and body[index + 1][0] in {part.start for part in parts}:
            next_one = []  # the end of one part runs into nothing
        follows.append(next_one)
    ordered = sorted(heads)
    ends = dict(zip(ordered, [*ordered[1:], len(body)]))
    machine = (X86 if code.x86 else AArch64)(frame, code)

    def run(head: int, state: tuple[dict, dict]) -> tuple[dict, dict]:
        machine.regs, machine.slots = dict(state[0]), dict(state[1])
        for index in range(head, ends[head]):
            machine.at, mnemonic, operands = body[index]
            if index in tails:
                machine.call(int(re.search(r"([0-9a-f]+)$", operands).group(1), 16))
            elif not _JUMP[code.x86].fullmatch(mnemonic):
                machine.step(mnemonic, operands)
        return machine.regs, machine.slots

    states = {0: machine.entry()}
    # The lowest waiting block first: a loop's body settles before the code after it runs.
    work, waiting = [0], {0}
    while work:
        head = heapq.heappop(work)
        waiting.discard(head)
        try:
            after = run(head, states[head])
        except Unread:
            return None
        for to in follows[ends[head] - 1]:
            known = states.get(to)
            if known is None:
                states[to] = after
            elif not joined(known, after, machine.found, states, to):
                continue
            if to not in waiting:
                waiting.add(to)
                heapq.heappush(work, to)
    return machine.finish()
