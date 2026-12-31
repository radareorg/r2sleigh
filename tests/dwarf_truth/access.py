"""Which bytes behind a function's pointers its own code loads or stores, read from the disassembly alone
(doc/adr-dwarf-truth.md, "A member the function never accesses").

A forward dataflow over one function. A value is a set of ``(root, offset)``: a root is a pointer parameter, a named
pointer local, the entry stack pointer, or (AArch64) an address the code forms. ``None`` as the offset is a move by an
amount the code does not state, or a part of the pointer. ``decode.py`` states what each instruction does and is a closed
list: an instruction it does not state ends the proof for the whole function, and so does a stack pointer whose offset is
not known. Vector registers hold no followed pointer: one that enters them has *escaped*, as has one a call may receive or
the function returns, and nothing is known of it.

Values only grow at a join and a root has at most ``WIDEN`` offsets before they become ``None``, so the worklist ends in
O(instructions * roots * WIDEN) steps.
"""

from __future__ import annotations

import bisect
import heapq
import re
from dataclasses import dataclass, field

import decode
from decode import Place, Unread

WIDEN = 6
SMALL = 0x1000  # no object lies below it
EMPTY: frozenset = frozenset()
FRAME = ("frame",)  # the entry stack pointer
SAVED = ("saved",)  # what a register the callee saves held at entry: the slot it lies in is no outgoing argument
FIXED = ("fixed",)  # the address of an object of no register's
BORN = "born"  # a pointer of no origin known, by the instruction that gave it: a named local may hold it later
MANY = (BORN, None)
LOST = (MANY, None)
OTHER = ("other",)  # beside an address of the frame, one that is not: a store through both may leave the function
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
    # How many registers a result may fill: 0 for void, 2 for a struct or a result that is not stated.
    returns: int = 2
    # Slots of `pointers` that share no byte with another object: only an address of their own reaches them.
    alone: frozenset[int] = frozenset()


def widened(value: frozenset, found: Access) -> frozenset:
    """The value with each root at a bounded number of offsets, or at any."""
    # A root that escaped is proved no more: it only says that a named local which takes the value is not followed.
    if gone := [item for item in value if item[0] in found.escaped and item != LOST]:
        value = value.difference(gone) | {LOST}
    if len(value) <= WIDEN and all(offset is not None for _, offset in value):
        return value
    if len(value) == 1 and next(iter(value))[0][0] not in (FORMED, PAGE):
        return value
    # A formed address whose offset is lost here counts as used: where it goes is not known.
    held: dict[tuple, set] = {}
    for root, offset in value:
        held.setdefault(root, set()).add(offset)
    out = set()
    many = [root for root in held if root[0] == BORN]
    if len(many) > WIDEN or MANY in held:  # one of too many: none of them is followed, and it stays so
        found.escaped.update((*many, MANY))
        out.add(LOST)
        held = {root: offsets for root, offsets in held.items() if root[0] != BORN}
    for root, offsets in held.items():
        lost = len(offsets) > WIDEN or None in offsets
        if lost and root[0] in (FORMED, PAGE):
            for offset in offsets - {None}:
                found.used.setdefault(root, set()).add((offset, offset + 1))
        out.update((root, offset) for offset in ((None,) if lost else offsets))
    return frozenset(out)


class Machine:
    """One function's state and what each effect of ``decode.py`` does to it."""

    def __init__(self, frame: Frame, code: Code) -> None:
        self.frame, self.code, self.rules = frame, code, decode.X86 if code.x86 else decode.AARCH64
        self.found = Access()
        # What a slot that holds nothing followed gives: a named local that takes it is not followed.
        self.lost = frozenset({LOST}) if frame.pointers else EMPTY
        self.found.escaped.update(root for root, _ in self.lost)
        self.regs: dict[str, frozenset] = {}
        # Offset in the frame -> how many bytes from there hold a value, and the value.
        self.slots: dict[int, tuple[int, frozenset]] = {}
        # (AArch64) register -> the number the code put there, on every path.
        self.numbers: dict[str, int] = {}
        # Frame offsets other code may hold the address of, and what was ever stored where.
        self.leaked: set[int | None] = set()
        self.stored: dict[int, set] = {}
        self.at = 0

    def entry(self) -> tuple[dict, dict, dict]:
        regs = {register: frozenset({(SAVED, 0)}) for register in self.rules.saved}
        regs[self.rules.stack] = frozenset({(FRAME, 0)})
        if self.frame.pointers:
            regs.update((register, frozenset({((BORN, register), 0)})) for register in self.rules.arguments)
        slots = {}
        self.found.roots.update(("local", slot) for slot in self.frame.pointers)
        for index, place in (self.frame.places or {}).items():
            value = frozenset({(("parameter", index), 0)})
            self.found.roots.add(("parameter", index))
            if place < len(self.rules.arguments):
                regs[self.rules.arguments[place]] = value
            else:
                slots[self.rules.first_stacked + 8 * (place - len(self.rules.arguments))] = 8, value
        return regs, slots, {}

    # ---- values

    def get(self, *registers: str | None) -> frozenset:
        out = EMPTY
        for register in registers:
            out |= self.regs.get(register, EMPTY) if register else EMPTY
        return out

    def put(self, register: str, value: frozenset) -> None:
        self.numbers.pop(register, None)
        value = widened(value, self.found)
        if register == self.rules.stack and not (len(value) == 1 and all(
                root == FRAME and offset is not None for root, offset in value)):
            raise Unread("a stack pointer moved by an unknown amount")
        if value:
            self.regs[register] = value
        else:
            self.regs.pop(register, None)

    def moved(self, value: frozenset, by: int | None) -> frozenset:
        out = set()
        for root, offset in value:
            if root in (OTHER, FIXED):
                by_now = 0
            elif offset is None or by is None:
                by_now = None
                if root[0] in (FORMED, PAGE):
                    self.use(root, offset)
                elif root == FRAME and offset is not None:
                    self.leaked.update(slot for slot in self.frame.alone if slot <= offset < slot + 8)
            else:
                by_now = offset + by
                if root[0] == PAGE:
                    root = (FORMED, self.at)
                elif root[0] == FORMED and by:
                    self.found.moved.setdefault(root, set()).add(offset)
            out.add((root, by_now))
        return frozenset(out)

    def use(self, root: tuple, offset: int | None, width: int = 1) -> None:
        if offset is not None:  # one moved by an unstated amount was used where it was moved
            self.found.used.setdefault(root, set()).add((offset, offset + width))

    def born(self, value: frozenset) -> frozenset:
        """A value of 8 bytes, which is a pointer of its own where it is none the analysis follows."""
        return value if value or not self.frame.pointers else frozenset({((BORN, self.at), 0)})

    def escape(self, value: frozenset) -> None:
        """Code the analysis does not follow holds the value."""
        for root, offset in value:
            if root == FRAME:
                self.leaked.add(offset)
            elif root[0] in (FORMED, PAGE):
                self.use(root, offset)
            elif root not in (SAVED, OTHER, FIXED):
                self.found.escaped.add(root)

    # ---- memory

    def address(self, place: Place) -> frozenset:
        if place.index is None:
            return self.moved(self.get(place.base), place.by)
        base = self.get(place.base)
        return self.moved((self.moved(base, place.by) if place.by else base) | self.get(place.index), None)

    def load(self, address: frozenset, width: int) -> frozenset:
        """Record a load, and what it takes: a pointer whole where the load is of its 8 bytes, else a part of it."""
        whole: set = set()
        partly: set = set()
        for root, offset in address:
            if root != FRAME:
                self.touch(root, offset, width)
                continue
            if offset is None:
                for _, value in self.slots.values():
                    partly |= value
                partly.update((("local", slot), 0) for slot in self.frame.pointers - self.frame.alone)
                partly |= self.lost
                continue
            for at in range(offset - 7, offset + width):  # by place: a scan of every slot is quadratic
                exact = at == offset and width == 8
                if (held := self.slots.get(at)) is not None and at + held[0] > offset:
                    (whole if exact and held[0] == 8 else partly).update(held[1])
                elif at == offset and at not in self.frame.pointers:
                    whole |= self.lost
                if at in self.frame.pointers:
                    (whole if exact else partly).add((("local", at), 0))
        return frozenset(whole) | self.moved(frozenset(partly), None)

    def store(self, address: frozenset, width: int, value: frozenset, sure: bool = True, small: bool = False) -> None:
        """Record a store of ``width`` bytes; ``sure`` is False where it may not happen, ``small`` states that no pointer
        is stored. A named local that is given a value of no known origin is not followed."""
        value = value if width == 8 or not value else self.moved(value, None)
        sure = sure and len(address) == 1
        if not address:
            self.escape(value)
        for root, offset in address:
            if root != FRAME or offset is None:
                self.touch(root, offset, width)
                self.escape(value)
                continue
            if sure:
                self.cut(offset, offset + width)
            else:  # what lay there may have gone
                for at in range(offset - 7, offset + width):
                    if (held := self.slots.get(at)) is not None and at + held[0] > offset:
                        self.slots[at] = held[0], widened(mixed(held[1]), self.found)
            if not small:
                fixed = any(root[0] in ("frame", "fixed", "other", "saved", FORMED, PAGE) for root, _ in value)
                for at in range(offset - 7, offset + width):
                    if at in self.frame.pointers and (at != offset or width != 8 or not value or fixed):
                        self.escape(value | {(("local", at), 0)})
            if value:
                self.stored.setdefault(offset, set()).update(value)
                if born := frozenset(item for item in value if item[0][0] == BORN):
                    # A slot keeps no origin: `stored` ties a named local to it, and any other slot loses it.
                    named = width == 8 and offset in self.frame.pointers
                    if not named:
                        self.escape(born)
                    value = value - born | (frozenset({(("local", offset), 0)}) if named else self.lost)
                if offset in self.slots or value != self.lost:
                    size, held = self.slots.get(offset, (0, EMPTY))
                    self.slots[offset] = max(size, min(width, 8)), widened(held | (value if sure else mixed(value)), self.found)

    def cut(self, start: int, end: int) -> None:
        """The bytes ``[start, end)`` are overwritten; what is left of a pointer beside them is a part of it."""
        for at in range(start - 7, end):
            if (held := self.slots.get(at)) is None or at + held[0] <= start:
                continue
            del self.slots[at]
            if at < start or at + held[0] > end:
                part = self.moved(held[1], None)
                if at < start:
                    self.slots[at] = start - at, part
                if at + held[0] > end:
                    size, more = self.slots.get(end, (0, EMPTY))
                    self.slots[end] = max(size, at + held[0] - end), more | part

    def touch(self, root: tuple, offset: int | None, width: int) -> None:
        if root[0] in (FORMED, PAGE):
            self.use(root, offset, width)
        elif root in (SAVED, OTHER, FIXED, FRAME):
            return
        elif offset is None:
            self.found.escaped.add(root)
        else:
            self.found.touched.setdefault(root, set()).add((offset, offset + width))

    # ---- calls and the end

    def call(self, target: int | None, tail: bool = False) -> None:
        """What a callee may receive: its argument registers, all of them where its prototype is not known, the registers
        no prototype states, and, unless its arguments all fit registers, whatever lies in the outgoing area."""
        count = self.code.arity.get(target)
        self.escape(self.get(*(self.rules.arguments if count is None else self.rules.arguments[:count]), *self.rules.unstated))
        if count is None or count > len(self.rules.arguments):
            ((_, low),) = self.get(self.rules.stack)
            # The area ends below a named object, a saved register and the frame's own end.
            ends = [start for start, _ in self.frame.objects if start >= low]
            ends += [at for at, (_, value) in self.slots.items() if at >= low and value == {(SAVED, 0)}]
            high = float("inf") if tail else min([0, *ends])
            for at, (size, value) in list(self.slots.items()):
                if at + size > low and at < high:
                    self.escape(value)
        # A callee of the build may leave a scratch register as it was, and gcc then keeps a value there (-fipa-ra).
        for register in self.rules.scratch:
            self.numbers.pop(register, None)
            if target not in self.code.entries:
                self.regs.pop(register, None)
        for register in self.rules.results:
            self.put(register, self.get(register) | self.born(EMPTY))

    def leave(self) -> None:
        self.escape(self.get(*self.rules.results[:self.frame.returns]))

    def reach(self, offset: int | None):
        """Whether code that holds a frame address may reach a slot: the named object the address lies in or ends, with
        every byte where it is in none; from an address that is not known, all but the slots that lie alone."""
        if offset is None:
            return lambda slot: slot not in self.frame.alone
        inside = [(start, end) for start, end in self.frame.objects if start <= offset <= end]
        if not any(offset < end for _, end in inside):
            return lambda slot: True
        return lambda slot: any(start < slot + 8 and slot < end for start, end in inside)

    def finish(self) -> Access:
        """Close the leaks: a slot whose address left holds what was ever stored there, and a local stands for what was
        stored in its slot. Each round adds a root or a leak, so it ends."""
        found, before = self.found, None
        stands = [(("local", slot), held, offset) for slot, value in self.stored.items() if slot in self.frame.pointers
                  for held, offset in value if held[0] in ("parameter", "local", BORN)]
        # A local that steps along what it points at: which of its objects an access lies in is not known.
        found.escaped.update(local for local, held, offset in stands if held == local and offset != 0)
        for _ in range(sum(map(len, self.stored.values())) + len(stands) + 2):
            now = len(found.escaped), len(self.leaked), sum(map(len, found.touched.values()))
            if now == before:
                return found
            before = now
            reaches = [self.reach(offset) for offset in self.leaked]
            for slot, value in self.stored.items():
                if any(reach(slot) for reach in reaches):
                    self.escape(frozenset(value))
            found.escaped.update(("local", slot) for slot in self.frame.pointers if any(reach(slot) for reach in reaches))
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

    # ---- one instruction

    def step(self, mnemonic: str, operands: str) -> None:
        for name, *rest in self.rules.effects(mnemonic, operands):
            getattr(self, "do_" + name)(*rest)

    def do_copy(self, to: str, *sources: str) -> None:
        """One of ``sources``, whole."""
        values = [self.get(source) for source in sources]
        value = frozenset().union(*values)
        self.put(to, mixed(value) if EMPTY in values else value)
        if len(sources) == 1 and sources[0] in self.numbers:
            self.numbers[to] = self.numbers[sources[0]]

    def do_add(self, to: str, source: str, by: int) -> None:
        self.put(to, self.moved(self.get(source), by))

    def do_add_register(self, to: str, left: str, right: str, sign: int) -> None:
        if right in self.numbers:
            return self.do_add(to, left, sign * self.numbers[right])
        return self.do_mix(to, left, right)

    def do_mix(self, to: str, *sources: str) -> None:
        """Computed from ``sources`` in a way that is not followed: it may hold a part of each."""
        self.put(to, self.born(self.moved(self.get(*sources), None)))

    def do_part(self, to: str, *sources: str) -> None:
        """The same where fewer than 8 bytes are written."""
        self.put(to, self.moved(self.get(*sources), None))

    def do_clear(self, *registers: str) -> None:
        """Written with what is no value the analysis follows."""
        for register in registers:
            self.put(register, self.born(EMPTY))

    def do_number(self, to: str, value: int) -> None:
        value = signed(value)
        self.put(to, EMPTY if 0 <= value < SMALL else frozenset({(FIXED, 0)}))
        self.numbers[to] = value

    def do_fixed(self, to: str) -> None:
        self.put(to, frozenset({(FIXED, 0)}))

    def do_number_part(self, to: str, value: int, shift: int) -> None:
        before = self.numbers.get(to)
        self.do_mix(to, to)
        if before is not None:
            self.numbers[to] = signed(before & ~(0xFFFF << shift) | value << shift)

    def do_form(self, to: str, page: bool, address: int) -> None:
        self.put(to, frozenset({((PAGE if page else FORMED, self.at), address)}))

    def do_load(self, to: str | None, place: Place, width: int) -> None:
        taken = self.load(self.address(place), width)
        if to is None:
            self.escape(taken)
        else:
            self.put(to, self.born(taken) if width == 8 else taken)

    def do_store(self, place: Place, width: int, source: str | None, sure: bool = True) -> None:
        small = source == decode.ZERO or 0 <= self.numbers.get(source, -1) < SMALL
        self.store(self.address(place), width, self.get(source), sure, small)

    def do_compared(self, *registers: str) -> None:
        for root, offset in self.get(*registers):
            if root[0] in (FORMED, PAGE):
                self.use(root, offset)

    def do_escape(self, *registers: str) -> None:
        self.escape(self.get(*registers))

    def do_address(self, to: str, place: Place) -> None:
        self.put(to, self.born(self.address(place)))

    def do_reach(self, place: Place) -> None:
        """An access at the place that reaches as far as a register says."""
        self.escape(self.address(place))

    def do_leave(self) -> None:
        self.leave()


def signed(value: int) -> int:
    """A number of 64 bits as an amount to add; objdump prints it without its sign."""
    return (value + (1 << 63)) % (1 << 64) - (1 << 63)


def mixed(value: frozenset) -> frozenset:
    """A value that on another path is none the analysis follows."""
    return value | {(OTHER, 0)} if any(root == FRAME for root, _ in value) else value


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


def grows(held: frozenset, more: frozenset, found: Access) -> bool:
    """Whether a widened value takes anything from another: not a root it holds at every offset."""
    if held is more:
        return False
    many, out = LOST in held, False
    for item in more - held:
        if many and (item[0][0] == BORN or item[0] in found.escaped):
            found.escaped.add(item[0])
        elif item[0][0] in (FORMED, PAGE) or (item[0], None) not in held:
            out = True
    return out


def joined(known: tuple[dict, dict, dict], new: tuple[dict, dict, dict], found: Access,
           lost: frozenset) -> tuple[dict, dict, dict] | None:
    """A block's entry state with what another path brings; None where it did not grow. A number holds on every path."""
    (regs, slots, numbers), (more_regs, more_slots, more_numbers) = known, new
    grown = {}
    for key in regs.keys() | more_regs.keys():
        held, more = regs.get(key, EMPTY), more_regs.get(key, EMPTY)
        if not held or not more:
            more = mixed(held | more)
        if grows(held, more, found) and (value := widened(held | more, found)) != held:
            grown[key] = value
    wider = {}
    for at in slots.keys() | more_slots.keys():
        before, more = slots.get(at, (0, EMPTY)), more_slots.get(at, (0, EMPTY))
        if before is not more:
            held, brought = before[1], more[1] if before[1] and more[1] else mixed(before[1] | more[1] | lost)
            value = widened(held | brought, found) if grows(held, brought, found) else held
            if (value := (max(before[0], more[0]), value)) != before:
                wider[at] = value
    fewer = {key: value for key, value in numbers.items() if more_numbers.get(key) == value}
    if not grown and not wider and len(fewer) == len(numbers):
        return None
    return {**regs, **grown}, {**slots, **wider}, fewer


def analyse(code: Code, parts: tuple[range, ...], frame: Frame) -> Access | None:
    """What one function does behind its roots; None where the code holds what ``decode.py`` does not state, or its
    control flow cannot be followed."""
    body = code.of(parts)
    if not body or body[0][0] != parts[0].start:
        return None
    rules = decode.X86 if code.x86 else decode.AARCH64
    place = {at: index for index, (at, _, _) in enumerate(body)}
    follows: list[list[int]] = []
    heads, flows = {0}, []
    for index, (at, mnemonic, operands) in enumerate(body):
        next_one = [index + 1] if index + 1 < len(body) else []
        try:
            kind, target = rules.flow(mnemonic, operands)
        except Unread:
            return None
        flows.append((kind, target))
        if kind in ("jump", "branch"):
            if target in place:
                heads.add(place[target])
                next_one = [place[target], *(next_one if kind == "branch" else [])]
            elif target in code.entries:
                flows[-1] = "tail", target
                next_one = next_one if kind == "branch" else []
            else:
                return None  # through a register or a table, or into code of no name
        elif kind in ("return", "trap"):
            next_one = []
        elif next_one and body[index + 1][0] in {part.start for part in parts}:
            next_one = []  # the end of one part runs into nothing
        if kind not in ("next", "call"):
            heads.update([index + 1] if index + 1 < len(body) else [])
        follows.append(next_one)
    ordered = sorted(heads)
    ends = dict(zip(ordered, [*ordered[1:], len(body)]))
    machine = Machine(frame, code)

    def run(head: int, state: tuple[dict, dict, dict]) -> tuple[dict, dict, dict]:
        machine.regs, machine.slots, machine.numbers = map(dict, state)
        for index in range(head, ends[head]):
            machine.at, mnemonic, operands = body[index]
            kind, target = flows[index]
            if kind != "tail":
                machine.step(mnemonic, operands)
            if kind in ("call", "tail"):
                machine.call(target, kind == "tail")
        return machine.regs, machine.slots, machine.numbers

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
            state = after if to not in states else joined(states[to], after, machine.found, machine.lost)
            if state is None:
                continue
            states[to] = state
            if len(state[0][rules.stack]) != 1:
                return None  # two paths bring two stack pointers
            if to not in waiting:
                waiting.add(to)
                heapq.heappush(work, to)
    return machine.finish()
