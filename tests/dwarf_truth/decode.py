"""What one instruction does to the values ``access.py`` follows, as a closed list per architecture.

``effects`` turns the text of an instruction into steps of ``access.Machine``, each a tuple of the name of its ``do_``
method and its arguments. A mnemonic, an operand or a form the tables do not state raises ``Unread``. Every width comes
from the operands: a register's own size, the suffix, or a table's row for the mnemonic.
"""

from __future__ import annotations

import functools
import re
from typing import NamedTuple


class Unread(Exception):
    """An instruction this module does not state; nothing is known of its function."""


class Place(NamedTuple):
    """A memory operand: ``base + by``, or moved by a register's amount; no register where the address is a constant."""

    base: str | None
    by: int = 0
    index: str | None = None


ZERO = "zero"  # stands for a register that holds a small number
T = "t"  # a register of no machine: what an instruction holds between its load and its store


@functools.lru_cache(maxsize=1 << 16)
def split(operands: str) -> tuple[str, ...]:
    out, depth, at = [], 0, 0
    for index, char in enumerate(operands):
        depth += (char in "([{") - (char in ")]}")
        if char == "," and depth == 0:
            out.append(operands[at:index].strip())
            at = index + 1
    return (*out, operands[at:].strip()) if operands.strip() else ()


def _names(text: str) -> frozenset[str]:
    return frozenset(text.split())


def _need(held: object) -> None:
    if not held:
        raise Unread


# ---- x86-64, as objdump spells it: AT&T, the destination last

_X86 = {}  # register -> the 64-bit register it is part of, and its bytes
for _full, _parts in (("rax", "eax ax al ah"), ("rbx", "ebx bx bl bh"), ("rcx", "ecx cx cl ch"), ("rdx", "edx dx dl dh"),
                      ("rsi", "esi si sil"), ("rdi", "edi di dil"), ("rbp", "ebp bp bpl"), ("rsp", "esp sp spl")):
    _X86[_full] = (_full, 8)
    for _name in _parts.split():
        _X86[_name] = (_full, 4 if _name[0] == "e" else 1 if _name[-1] in "lh" else 2)
for _index in range(8, 16):
    _X86[f"r{_index}"] = (f"r{_index}", 8)
    for _suffix, _width in (("d", 4), ("w", 2), ("b", 1)):
        _X86[f"r{_index}{_suffix}"] = (f"r{_index}", _width)

_MEMORY = re.compile(r"(?:%([c-gs]s):)?(-?0x[0-9a-f]+|0)?(?:\((?:%(\w+))?(?:,%(\w+),[1248])?\))?")
_IMMEDIATE = re.compile(r"\$(-?0x[0-9a-f]+|-?\d+)")
_VECTOR = re.compile(r"%xmm\d+")
_STACK = re.compile(r"%st(\(\d\))?")
_SUFFIX = {"b": 1, "w": 2, "l": 4, "q": 8}
_CONDITION = r"(?:n?[abglosepcz]|n?[abgl]e|p[eo])"
# A prefix and what it may stand before: elsewhere the machine refuses it or its meaning is another.
_PREFIXES = {name: re.compile(before) for name, before in {
    "lock": r"(?:add|adc|sub|sbb|and|or|xor|inc|dec|neg|not|bt[src]|xadd|xchg|cmpxchg)[bwlq]?",
    "notrack": r"(?:call|jmp)q?", "data16": r"data16|cs|nopw", "cs": r"nopw",
    "rep": r"(?:movs|stos)[bwlq]?", "repz": r"(?:cmps|scas)[bwlq]?|retq?", "repnz": r"(?:cmps|scas)[bwlq]?"}.items()}
_ADDRESS = re.compile(r"[0-9a-f]+")

_BINARY = _names("add sub and or xor adc sbb")
_UNARY = _names("inc dec neg not")
_SHIFTS = _names("shl shr sar rol ror rcl rcr")
_COUNTS = _names("bsf bsr tzcnt lzcnt popcnt blsr blsi blsmsk adcx adox")
_THREE = _names("andn bextr bzhi shlx shrx sarx rorx pdep pext")
_STRINGS = re.compile(r"(movs|stos|lods|scas|cmps)([bwlq]?)")
_WIDENING = re.compile(r"mov[sz](bw|bl|bq|wl|wq|lq)")
_NOTHING = _names("nop nopw nopl endbr64 pause mfence lfence sfence cld hlt ud2 int3 emms fwait "
                  "prefetcht0 prefetcht1 prefetcht2 prefetchnta prefetchw clc stc cmc")
# No operand: what is read, what is written from it, what is cleared.
_FIXED = {"cltq": ("rax", "rax"), "cwtl": ("rax", "rax"), "cbtw": ("rax", "rax"), "cltd": ("rax", "rdx"), "cqto": ("rax", "rdx"),
          "cwtd": ("rax", "rdx", "rdx")}  # `dx` alone is written
_CLEARS = {"cpuid": (("rax", "rcx"), ("rax", "rbx", "rcx", "rdx")), "xgetbv": (("rcx",), ("rax", "rdx"))}  # read, written

# Vector instructions whose memory operand is a whole register wide. Unicorn runs no AVX, so none of it is stated.
_VECTOR_WHOLE = _names("""
    movaps movups movapd movupd movdqa movdqu lddqu movntdq movntps movntpd movntdqa movshdup movsldup
    andps andpd andnps andnpd orps orpd xorps xorpd pand pandn por pxor ptest
    addps addpd subps subpd mulps mulpd divps divpd maxps maxpd minps minpd sqrtps sqrtpd addsubps addsubpd haddps haddpd hsubps hsubpd
    shufps shufpd unpcklps unpckhps unpcklpd unpckhpd blendps blendpd blendvps blendvpd pblendw pblendvb movhlps movlhps
    cmpeqps cmpltps cmpleps cmpneqps cmpnltps cmpnleps cmpunordps cmpordps
    cmpeqpd cmpltpd cmplepd cmpneqpd cmpnltpd cmpnlepd cmpunordpd cmpordpd
    paddb paddw paddd paddq psubb psubw psubd psubq paddsb paddsw paddusb paddusw psubsb psubsw psubusb psubusw
    pmulld pmullw pmulhw pmulhuw pmuludq pmuldq pmulhrsw pmaddwd pmaddubsw psadbw pavgb pavgw pabsb pabsw pabsd psignb psignw psignd
    phaddw phaddd phsubw phsubd pminub pminuw pminud pminsb pminsw pminsd pmaxub pmaxuw pmaxud pmaxsb pmaxsw pmaxsd
    pcmpeqb pcmpeqw pcmpeqd pcmpeqq pcmpgtb pcmpgtw pcmpgtd pcmpgtq pshufb pshufd pshufhw pshuflw palignr
    punpcklbw punpcklwd punpckldq punpcklqdq punpckhbw punpckhwd punpckhdq punpckhqdq packsswb packssdw packuswb packusdw
    aesenc aesenclast aesdec aesdeclast aesimc aeskeygenassist pclmulqdq pclmullqlqdq pclmulhqhqdq pclmullqhqdq pclmulhqlqdq
        cvtdq2ps cvtps2dq cvttps2dq
    pcmpistri pcmpistrm phminposuw mpsadbw roundps roundpd""")
_VECTOR_FIXED = {
    **dict.fromkeys(_names("psllw pslld psllq psrlw psrld psrlq psraw psrad pslldq psrldq"), 16),
    **dict.fromkeys(_names("movq movsd movlps movhps movlpd movhpd movddup addsd subsd mulsd divsd sqrtsd maxsd minsd ucomisd "
                           "comisd cvtsd2ss cvttsd2si cvtsd2si roundsd cmpeqsd cmpltsd cmplesd cmpneqsd cmpnltsd cmpnlesd "
                           "cmpunordsd cmpordsd cvtdq2pd cvtps2pd pmovzxbw pmovzxwd pmovzxdq pmovsxbw pmovsxwd pmovsxdq "
                           "pinsrq pextrq cvtsi2sdq cvtsi2ssq"), 8),
    **dict.fromkeys(_names("movd movss addss subss mulss divss sqrtss maxss minss ucomiss comiss cvtss2sd cvttss2si cvtss2si "
                           "roundss cmpeqss cmpltss cmpless cmpneqss cmpnltss cmpnless cmpunordss cmpordss pmovzxbd pmovzxwq "
                           "pmovsxbd pmovsxwq pinsrd pextrd cvtsi2sdl cvtsi2ssl extractps insertps"), 4),
    **dict.fromkeys(_names("pinsrw pextrw pmovzxbq pmovsxbq"), 2),
    **dict.fromkeys(_names("pinsrb pextrb"), 1),
    # No memory form is stated: a register's size decides.
    **dict.fromkeys(_names("cvtsi2sd cvtsi2ss movmskps movmskpd pmovmskb cvtpd2ps cvttpd2dq cvtpd2dq"), 0),
}
_VECTOR_STORES = _names("movaps movups movapd movupd movdqa movdqu movntdq movntps movntpd movq movsd movlps movhps movlpd movhpd movd "
                        "movss extractps pextrb pextrw pextrd pextrq")
_X87_MEMORY = {
    **{f"f{name}s": 4 for name in ("ld", "add", "sub", "subr", "mul", "div", "divr", "com", "comp")},
    **{f"f{name}l": 8 for name in ("ld", "add", "sub", "subr", "mul", "div", "divr", "com", "comp")},
    "fldt": 10, "filds": 2, "fildl": 4, "fildll": 8, "fldcw": 2,
}
_X87_STORES = {"fsts": 4, "fstps": 4, "fstl": 8, "fstpl": 8, "fstpt": 10, "fists": 2, "fistps": 2, "fistl": 4, "fistpl": 4,
               "fistpll": 8, "fisttps": 2, "fisttpl": 4, "fisttpll": 8, "fnstcw": 2, "fstcw": 2}
_X87_REGISTERS = re.compile(r"f(ld|st|stp|xch|add|addp|sub|subp|subr|subrp|mul|mulp|div|divp|divr|divrp|u?comi?p?|u?compp|cmov\w+|chs"
                            r"|abs|sqrt|rndint|scale|prem1?|ldz|ld1|ldpi|ldl2e|ldln2|ldlg2|ldl2t|xam|tst|free|nclex|ninit|yl2x|2xm1)")


def _place(operand: str) -> tuple[list, Place]:
    """An x86-64 memory operand; a register added to a segment's base escapes, as the address is no longer its own."""
    read = _MEMORY.fullmatch(operand)
    _need(read and operand)
    segment, by, *registers = read.groups()
    found = []
    for register in registers:
        full, width = _X86.get(register, (None, 8)) if register not in (None, "rip", "riz") else (None, 8)
        _need(width == 8 and (full or register in (None, "rip", "riz")))
        found.append(full)
    base, index = found
    if segment in ("fs", "gs"):
        return [("escape", base, index)], Place(None)
    by = int(by or "0", 16)
    return [], Place(base, by - (1 << 64) if by >= 1 << 63 else by, index)


class _X86Operand:
    """One operand: an immediate (``register`` and ``place`` None), a general register or memory."""

    def __init__(self, text: str) -> None:
        self.register = self.place = self.number = None
        self.width, self.before = None, []
        if number := _IMMEDIATE.fullmatch(text):
            value = int(number.group(1), 0)
            self.number = value - (1 << 64) if value >= 1 << 63 else value
        elif text[:1] == "%" and ":" not in text:
            _need(text[1:] in _X86)
            self.register, self.width = _X86[text[1:]]
        else:
            self.before, self.place = _place(text)

    def read(self, width: int, to: str = T) -> tuple[list, tuple[str, ...]]:
        if self.place is not None:
            return [*self.before, ("load", to, self.place, width)], (to,)
        return [], (self.register,) if self.register else ()

    def write(self, width: int, *sources: str, exact: tuple | None = None, sure: bool = True) -> list:
        """Write what comes from ``sources``, of no origin known where there is none; ``exact`` is the step that states it where all 8 bytes are written."""
        if self.place is not None:
            whole = len(sources) == 1 and exact is not None
            found = [] if whole or not sources else [("mix" if width == 8 else "part", T, *sources)]
            return [*self.before, *found, ("store", self.place, width, (sources[0] if whole else T) if sources else None, sure)]
        _need(self.register is not None)
        if width == 8 and exact is not None:
            return [exact]
        return [("mix" if width == 8 else "part", self.register, *sources, *([self.register] if width < 4 else []))]


def _x86_size(mnemonic: str, base: str, *operands: _X86Operand) -> int:
    """The size of an integer operation: its registers', which the suffix must not deny, else the suffix's."""
    widths = {operand.width for operand in operands if operand.width}
    if suffix := mnemonic[len(base):]:
        _need(suffix in _SUFFIX)
        widths.add(_SUFFIX[suffix])
    _need(len(widths) == 1)
    return widths.pop()


def _x86_named(mnemonic: str, names: frozenset[str]) -> str | None:
    return mnemonic if mnemonic in names else mnemonic[:-1] if mnemonic[-1:] in _SUFFIX and mnemonic[:-1] in names else None


def _x86_unprefixed(mnemonic: str, operands: str) -> tuple[frozenset, str, str]:
    held = set()
    while mnemonic in _PREFIXES:
        held.add(mnemonic)
        before, (mnemonic, _, operands) = _PREFIXES[mnemonic], operands.partition(" ")
        _need(before.fullmatch(mnemonic))
        operands = operands.strip()
    _need("lock" not in held or operands and _MEMORY.fullmatch(split(operands)[-1]))
    return frozenset(held), mnemonic, operands


@functools.lru_cache(maxsize=1 << 17)
def _x86_flow(mnemonic: str, operands: str) -> tuple[str, int | None]:
    _, mnemonic, operands = _x86_unprefixed(mnemonic, operands)
    target = int(operands, 16) if _ADDRESS.fullmatch(operands) else None
    if mnemonic in ("call", "callq"):
        return "call", target
    if mnemonic in ("jmp", "jmpq"):
        return "jump", target
    if re.fullmatch("j" + _CONDITION, mnemonic):
        _need(target is not None)
        return "branch", target
    if mnemonic in ("ret", "retq"):
        _need(not operands)
        return "return", None
    return "trap" if mnemonic in ("hlt", "ud2", "int3") else "next", None


@functools.lru_cache(maxsize=1 << 17)
def _x86_effects(mnemonic: str, operands: str) -> tuple:
    prefixes, mnemonic, operands = _x86_unprefixed(mnemonic, operands)
    texts = split(operands)
    if mnemonic == "xchg" and operands == "%ax,%ax":
        return ()
    if mnemonic in _NOTHING or re.fullmatch("j" + _CONDITION, mnemonic):
        return ()
    if mnemonic in ("call", "callq", "jmp", "jmpq"):
        if _ADDRESS.fullmatch(operands):
            return ()
        _need(operands[:1] == "*")
        target = _X86Operand(operands[1:])
        _need(target.width in (None, 8))
        return tuple(target.read(8)[0])
    if mnemonic in ("ret", "retq"):
        _need(not texts)
        return (("leave",),)
    if not texts and mnemonic in _FIXED:
        source, to, *kept = _FIXED[mnemonic]
        return (("mix", to, source, *kept),)
    if not texts and mnemonic in _CLEARS:
        read, written = _CLEARS[mnemonic]
        return ("escape", *read), ("clear", *written)
    if mnemonic == "leave":
        return ("copy", "rsp", "rbp"), ("load", "rbp", Place("rsp"), 8), ("add", "rsp", "rsp", 8)
    vectors = mnemonic.startswith("cvt") or any(_VECTOR.fullmatch(text) for text in texts)
    if (string := _STRINGS.fullmatch(mnemonic)) and not vectors:
        return tuple(_x86_string(string, texts, bool(prefixes & {"rep", "repz", "repnz"})))
    _need(not prefixes & {"rep", "repz", "repnz"})
    if mnemonic[0] == "f":
        return tuple(_x87(mnemonic, texts))
    if vectors:
        return tuple(_x86_vector(mnemonic, texts))
    return tuple(_x86_integer(mnemonic, [_X86Operand(text) for text in texts]))


def _x86_string(string: re.Match, texts: tuple[str, ...], repeated: bool) -> list:
    # objdump leaves the size out where a register states it: `rep stos %rax,%es:(%rdi)`.
    kind, sizes = string.group(1), {_X86[text[1:]][1] for text in texts if text[1:] in _X86}
    if string.group(2):
        sizes.add(_SUFFIX[string.group(2)])
    _need(len(sizes) == 1)
    width, held = sizes.pop(), ()
    uses = {"movs": ("rsi", "rdi"), "cmps": ("rsi", "rdi"), "lods": ("rsi",)}.get(kind, ("rdi",))
    out: list = []
    if kind in ("stos", "scas"):
        held = ("rax",)
    if repeated:  # it reaches as far as the count says, and the count runs out or stops at a match
        return [("escape", *uses, *held, "rcx"), *(("mix", register, register) for register in uses),
                ("number", "rcx", 0) if kind in ("movs", "stos") else ("part", "rcx", "rcx")]
    if kind != "stos":
        for register in uses if kind != "movs" else ("rsi",):
            out.append(("load", T, Place(register), width))
    if kind in ("movs", "stos"):
        out.append(("store", Place("rdi"), width, "rax" if kind == "stos" else T))
    if kind == "lods":
        out.append(("copy", "rax", T) if width == 8 else ("mix", "rax", "rax", T))
    return [*out, *(("add", register, register, width) for register in uses)]


def _x87(mnemonic: str, texts: tuple[str, ...]) -> list:
    if len(texts) == 1 and "%st" not in texts[0]:
        if texts[0] == "%ax" and mnemonic in ("fnstsw", "fstsw"):
            return [("mix", "rax", "rax")]
        before, place = _place(texts[0])
        if mnemonic in _X87_STORES:
            return [*before, ("store", place, _X87_STORES[mnemonic], None)]
        _need(mnemonic in _X87_MEMORY)
        return [*before, ("load", None, place, _X87_MEMORY[mnemonic])]
    _need(_X87_REGISTERS.fullmatch(mnemonic) and all(_STACK.fullmatch(text) for text in texts))
    return []


def _x86_vector(mnemonic: str, texts: tuple[str, ...]) -> list:
    """No vector register holds a followed pointer, so what goes in from elsewhere escapes and what comes out is none."""
    _need(mnemonic in _VECTOR_WHOLE or mnemonic in _VECTOR_FIXED)
    width = 16 if mnemonic in _VECTOR_WHOLE else _VECTOR_FIXED[mnemonic]
    out: list = []
    for index, text in enumerate(texts):
        if _VECTOR.fullmatch(text):
            continue
        operand, last = _X86Operand(text), index == len(texts) - 1
        if operand.place is not None:
            _need(width and (not last or mnemonic in _VECTOR_STORES))
            out += [*operand.before, ("store", operand.place, width, None) if last else ("load", None, operand.place, width)]
        elif operand.register is not None:
            out.append(("mix", operand.register) if last else ("escape", operand.register))
    if mnemonic == "pcmpistri":
        out.append(("clear", "rcx"))
    return out


def _x86_integer(mnemonic: str, ops: list[_X86Operand]) -> list:
    last = ops[-1] if ops else None
    if mnemonic == "movabs" or _x86_named(mnemonic, _names("mov")):
        _need(len(ops) == 2)
        source = ops[0]
        width = _x86_size("mov" if mnemonic == "movabs" else mnemonic, "mov", *ops)
        before, held = source.read(width)
        _need(source.place is None or last.place is None)
        if source.number is not None:
            if last.register:
                return [("number", last.register, source.number)] if width >= 4 else last.write(width)
            return [*last.before, ("number", T, source.number), ("store", last.place, width, T)]
        return [*before, *last.write(width, *held, exact=("copy", last.register, *held))]
    if widening := _WIDENING.fullmatch(mnemonic) or (mnemonic == "movslq" and re.fullmatch(r"movs(lq)", mnemonic)):
        _need(len(ops) == 2 and last.register and last.width == _SUFFIX[widening.group(1)[1]])
        width = _SUFFIX[widening.group(1)[0]]
        _need(ops[0].width in (None, width) and ops[0].number is None)
        before, held = ops[0].read(width)
        return [*before, *last.write(last.width, *held)]
    if mnemonic in ("push", "pushq", "pop", "popq"):
        _need(len(ops) == 1 and last.width in (None, 8))
        if mnemonic.startswith("push"):
            before, held = last.read(8)
            return [*before, ("copy", T, *held) if held else ("number", T, last.number), ("add", "rsp", "rsp", -8),
                    ("store", Place("rsp"), 8, T)]
        return [("load", T, Place("rsp"), 8), ("add", "rsp", "rsp", 8), *last.write(8, T, exact=("copy", last.register, T))]
    if mnemonic == "lea":
        _need(len(ops) == 2 and ops[0].place and not ops[0].before and last.register)
        place = ops[0].place
        exact = ("add", last.register, place.base, place.by) if place.index is None else None
        if last.width == 8 and exact and place.base:
            return [exact]
        if place.base is None and place.index is None and last.width >= 4:
            return [("fixed", last.register)]
        return [("address", T, place), *last.write(last.width, T, exact=("copy", last.register, T))]
    if base := _x86_named(mnemonic, _BINARY):
        _need(len(ops) == 2)
        width, source = _x86_size(mnemonic, base, *ops), ops[0]
        if base in ("xor", "sub") and source.register and source.register == last.register and width >= 4:
            return [("number", last.register, 0)]
        if base in ("add", "sub") and source.number is not None and last.width == 8:
            return [("add", last.register, last.register, source.number if base == "add" else -source.number)]
        before, held = source.read(width)
        after, own = last.read(width)
        return [*before, *after, *last.write(width, *held, *own)]
    if base := _x86_named(mnemonic, _UNARY | _SHIFTS):
        _need(len(ops) == 1 or len(ops) == 2 and base in _SHIFTS)
        width = _x86_size(mnemonic, base, last)
        count = ops[0].read(1)[1] if len(ops) == 2 else ()
        _need(len(ops) == 1 or ops[0].place is None)
        before, own = last.read(width)
        return [*before, *last.write(width, *own, *count)]
    if mnemonic in ("shld", "shrd", "shldl", "shldq", "shrdl", "shrdq"):
        _need(len(ops) == 3 and ops[0].place is None and ops[1].register)
        width = _x86_size(mnemonic, mnemonic[:4], ops[1], last)
        before, own = last.read(width)
        return [*before, *last.write(width, *own, *ops[0].read(1)[1], ops[1].register)]
    if base := _x86_named(mnemonic, _names("cmp test")):
        _need(len(ops) == 2)
        width = _x86_size(mnemonic, base, *ops)
        return [step for op in ops for before, held in (op.read(width),) for step in (*before, ("compared", *held))]
    if base := _x86_named(mnemonic, _names("bt bts btr btc")):
        _need(len(ops) == 2 and ops[0].place is None)
        if last.place is not None and ops[0].register:
            # A bit offset in a register reaches past the operand.
            return [*last.before, ("escape", ops[0].register), ("reach", last.place)]
        width = _x86_size(mnemonic, base, last)
        before, own = last.read(width)
        return [*before, ("compared", *own)] if base == "bt" else [*before, *last.write(width, *own, ops[0].register)]
    if re.fullmatch(f"set{_CONDITION}", mnemonic):
        _need(len(ops) == 1 and last.width in (None, 1))
        return last.write(1)
    if re.fullmatch(f"cmov{_CONDITION}", mnemonic):
        _need(len(ops) == 2 and last.register and ops[0].number is None and ops[0].width in (None, last.width))
        before, held = ops[0].read(last.width)
        return [*before, *last.write(last.width, *held, last.register, exact=("copy", last.register, *held, last.register))]
    if mnemonic in _COUNTS or mnemonic in _THREE or mnemonic in ("imul", "mulx") and len(ops) >= 2:
        _need(last.register and len(ops) == (2 if mnemonic in _COUNTS else 3) or mnemonic == "imul" and len(ops) in (2, 3))
        _need(all(op.width in (None, last.width) for op in ops))
        numbered = mnemonic == "rorx" or mnemonic == "imul" and len(ops) == 3
        _need([op.number is not None for op in ops] == [numbered, *(False for _ in ops[1:])])
        before, held = [], []
        for op in ops[:-2] if mnemonic == "mulx" else ops[:-1]:
            more, names = op.read(last.width)
            before, held = [*before, *more], [*held, *names]
        if mnemonic == "mulx":
            return [*before, ("copy", T, T) if not held else ("mix", T, *held, "rdx"),
                    *ops[1].write(last.width, T), *last.write(last.width, T)]
        if mnemonic in ("adcx", "adox", "bsf", "bsr") or len(ops) == 2 and mnemonic == "imul":
            held.append(last.register)
        return [*before, *last.write(last.width, *held)]
    if base := _x86_named(mnemonic, _names("mul imul div idiv")):
        _need(len(ops) == 1 and last.number is None)
        width = _x86_size(mnemonic, base, last)
        before, held = last.read(width)
        if width == 1:  # `ax` alone is read and written
            return [*before, ("mix", "rax", *held, "rax")]
        both = "div" in base or width == 2  # `ax` and `dx` alone are written
        return [*before, ("mix", T, *held, "rax", *(["rdx"] if both else [])), ("mix", "rax", T), ("mix", "rdx", T)]
    if mnemonic == "bswap":
        _need(len(ops) == 1 and last.register)
        return last.write(last.width, last.register)
    if base := _x86_named(mnemonic, _names("xchg xadd cmpxchg")):
        _need(len(ops) == 2 and ops[0].register)
        source, width = ops[0], _x86_size(mnemonic, base, *ops)
        before, own = last.read(width)
        if base == "xchg":
            return [*before, ("copy", "t2", *own), *last.write(width, source.register, exact=("copy", last.register, source.register)),
                    *source.write(width, "t2", exact=("copy", source.register, "t2"))]
        if base == "xadd":
            # The sum is written last: it is what a register that is both holds.
            return [*before, ("copy", "t2", *own), ("mix" if width == 8 else "part", T, source.register, *own),
                    *source.write(width, "t2", exact=("copy", source.register, "t2")), *last.write(width, T)]
        return [*before, ("copy", "t2", *own),
                *last.write(width, source.register, *own, exact=("copy", last.register, source.register, last.register), sure=False),
                ("mix", "rax", "rax", "t2")]
    if mnemonic in ("crc32b", "crc32w", "crc32l", "crc32q"):
        _need(len(ops) == 2 and last.register)
        before, held = ops[0].read(_SUFFIX[mnemonic[-1]])
        return [*before, *last.write(last.width, *held, last.register)]
    raise Unread


# ---- AArch64, the destination first

_A64_VECTOR = re.compile(r"[qdshb]\d+|v\d+\.(?:(?:8|16)b|[48]h|[24]s|[12]d|1q|(?:[bhsd]|2h|4b)\[\d+\])")
_A64_NUMBER = re.compile(r"#(-?0x[0-9a-f]+|-?\d+)")
_A64_FLOAT = re.compile(r"#-?\d+\.\d+(e[+-]\d+)?")
_A64_SHIFT = re.compile(r"(lsl|lsr|asr|ror|msl|sxt[bhwx]|uxt[bhwx])(?: #(\d+))?")
_A64_CONDITION = re.compile(r"eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al|nv|any|none")
_A64_LIST = re.compile(r"\{(v\d+\.\w+(?:(?:, ?|-)v\d+\.\w+)*)\}(\[\d+\])?")
_A64_BYTES = {"8b": 8, "16b": 16, "4h": 8, "8h": 16, "2s": 8, "4s": 16, "1d": 8, "2d": 16}
_A64_ELEMENT = {"b": 1, "h": 2, "s": 4, "d": 8, "q": 16}

_A64_COMPUTES = _names("""
    and ands orr orn eor eon bic bics adc adcs sbc sbcs ngc ngcs neg negs mvn lsl lsr asr ror mul mneg madd msub smull umull
    smaddl umaddl smsubl umsubl smnegl umnegl smulh umulh udiv sdiv clz cls rbit rev rev16 rev32 sxtb sxth sxtw uxtb uxth
    ubfx sbfx ubfiz sbfiz bfi bfxil bfc extr csinc csinv csneg cset csetm cinc cinv cneg
    crc32b crc32h crc32w crc32x crc32cb crc32ch crc32cw crc32cx""")
_A64_KEEPS = _names("bfi bfxil bfc")  # the rest of the destination stays
_A64_COMPARES = _names("cmp cmn tst ccmp ccmn")
_A64_NOTHING = _names("nop bti dmb dsb isb yield prfm prfum csdb")
_A64_SIGNS = _names("paciasp autiasp pacibsp autibsp")  # the return address in x30, with the stack pointer
_A64_SYSTEM = _names("tpidr_el0 fpcr fpsr")
_A64_VECTORS = _names("""
    fmov fadd fsub fmul fdiv fnmul fmadd fmsub fnmadd fnmsub fmla fmls fabs fneg fsqrt fmax fmin fmaxnm fminnm fcmp fcmpe fccmp
    fccmpe fcsel fcvt fcvtl fcvtl2 fcvtn fcvtn2 fcvtzs fcvtzu fcvtas fcvtau fcvtms fcvtmu fcvtps fcvtpu fcvtns fcvtnu scvtf ucvtf
    frintm frintp frintz frinta frintx frinti frintn fabd faddp fmaxp fminp fmaxv fminv fmaxnmv fminnmv fcmeq fcmge fcmgt fcmle
    fcmlt facge facgt frecpe frecps frsqrte frsqrts fmulx
    mov movi mvni dup umov smov ext tbl tbx zip1 zip2 uzp1 uzp2 trn1 trn2 rev16 rev32 rev64 rbit cnt clz cls
    and orr eor bic orn mvn bsl bit bif eor3 bcax rax1 xar add sub mul mla mls neg abs addp addv addhn addhn2 subhn raddhn
    saddl saddl2 uaddl uaddl2 saddw saddw2 uaddw uaddw2 ssubl ssubl2 usubl usubl2 ssubw ssubw2 usubw usubw2 smull smull2 umull umull2
    smlal smlal2 umlal umlal2 smlsl smlsl2 umlsl umlsl2 sqdmulh sqrdmulh sqdmull sqdmull2 pmull pmull2 pmul
    sadalp uadalp saddlp uaddlp saddlv uaddlv smax smin umax umin smaxp sminp umaxp uminp smaxv sminv umaxv uminv
    sabd uabd saba uaba sabal sabal2 uabal uabal2 sabdl uabdl uabdl2 shadd uhadd srhadd urhadd shsub uhsub sqadd uqadd sqsub uqsub
    cmeq cmge cmgt cmhi cmhs cmle cmlt cmtst shl shll shll2 sshll sshll2 ushll ushll2 sshl ushl sshr ushr ssra usra srshr urshr
    srsra ursra srshl urshl sqshl uqshl sqshlu shrn shrn2 rshrn rshrn2 sqshrn sqshrn2 uqshrn uqshrn2 sqshrun sqshrun2 sqrshrn
    sqrshrun sqrshrun2 uqrshrn sli sri xtn xtn2 sqxtn sqxtn2 uqxtn uqxtn2 sqxtun sqxtun2 sxtl sxtl2 uxtl uxtl2 udot sdot
    aese aesd aesmc aesimc sha1c sha1h sha1m sha1p sha1su0 sha1su1 sha256h sha256h2 sha256su0 sha256su1 sha512h sha512h2 sha512su0
    sha512su1""")
_A64_PLAIN = re.compile(r"(ld|st)(?:n|u|t|a|l|a?x|l?x|ap?u|lu)?(r|p)(sb|sh|sw|b|h)?")
_A64_PAIRS = _names("ldp ldnp ldpsw ldxp ldaxp stp stnp stxp stlxp")
_A64_MOVING = re.compile(r"(?:ld|st)(?:[rp](?:sb|sh|sw|b|h)?|[1-4]r?)")  # these may move their base register
_A64_ATOMIC = re.compile(r"(cas|swp|ld(?:add|clr|eor|set|smax|smin|umax|umin))(?:a|l|al)?(b|h)?")
_A64_LANES = re.compile(r"(ld|st)([1-4])(r?)")


def _general(operand: str) -> tuple[str | None, int]:
    """An AArch64 general register and its bytes; no name for the one that reads as zero."""
    if operand in ("xzr", "wzr"):
        return None, 8 if operand[0] == "x" else 4
    if operand in ("sp", "wsp"):
        return "sp", 8 if operand == "sp" else 4
    found = re.fullmatch(r"([xw])([12]?\d|30)", operand)
    _need(found)
    return f"x{found.group(2)}", 8 if found.group(1) == "x" else 4


def _is_general(operand: str) -> bool:
    return re.fullmatch(r"[xw](?:[12]?\d|30|zr)|w?sp", operand) is not None


@functools.lru_cache(maxsize=1 << 17)
def _a64_flow(mnemonic: str, operands: str) -> tuple[str, int | None]:
    ops = split(operands)
    target = int(ops[-1], 16) if ops and _ADDRESS.fullmatch(ops[-1]) else None
    if mnemonic in ("bl", "blr"):
        return "call", target if mnemonic == "bl" else None
    if mnemonic in ("b", "br"):
        return "jump", target if mnemonic == "b" else None
    conditional = mnemonic[:2] == "b." and _A64_CONDITION.fullmatch(mnemonic[2:]) and mnemonic not in ("b.al", "b.nv")
    if mnemonic in ("cbz", "cbnz", "tbz", "tbnz") or conditional:
        _need(target is not None)
        return "branch", target
    if mnemonic == "ret":
        _need(not ops)
        return "return", None
    return "trap" if mnemonic in ("brk", "udf", "hlt") else "next", None


@functools.lru_cache(maxsize=1 << 17)
def _a64_effects(mnemonic: str, operands: str) -> tuple:
    kind, _ = _a64_flow(mnemonic, operands)
    if mnemonic in ("cbz", "cbnz", "tbz", "tbnz"):
        return (("compared", *_registers(split(operands)[:1])),)
    if kind == "call":
        return (("clear", "x30"),)
    if kind != "next" or mnemonic in _A64_NOTHING:
        return (("leave",),) if kind == "return" else ()
    if mnemonic in _A64_SIGNS:
        _need(not operands)
        return (("mix", "x30", "x30"),)
    ops = split(operands)
    _need(ops)
    if any(op[0] == "[" for op in ops):
        return tuple(_a64_memory(mnemonic, ops))
    if mnemonic in ("adrp", "adr"):
        _need(len(ops) == 2 and _ADDRESS.fullmatch(ops[1]) and _is_general(ops[0]))
        return (("form", _general(ops[0])[0], mnemonic == "adrp", int(ops[1], 16)),)
    if mnemonic == "mrs":
        _need(len(ops) == 2 and ops[1] in _A64_SYSTEM)
        return (("clear", _general(ops[0])[0]),)
    if not all(_is_general(op) or _A64_NUMBER.fullmatch(op) or _A64_SHIFT.fullmatch(op) or _A64_CONDITION.fullmatch(op) for op in ops):
        return tuple(_a64_vector(mnemonic, ops))
    if mnemonic in _A64_COMPARES:
        return (("compared", *_registers(ops)),)
    return tuple(_a64_integer(mnemonic, ops))


def _registers(ops) -> list[str]:
    return [name for op in ops if _is_general(op) and (name := _general(op)[0])]


def _a64_integer(mnemonic: str, ops: tuple[str, ...]) -> list:
    if mnemonic in ("scvtf", "ucvtf", "dup", "fmov"):
        raise Unread
    to, width = _general(ops[0])
    sources = _registers(ops[1:])
    number = _A64_NUMBER.fullmatch(ops[-1])
    if mnemonic in ("add", "sub", "adds", "subs"):
        sign = 1 if mnemonic[0] == "a" else -1
        shift = _A64_SHIFT.fullmatch(ops[3]) if len(ops) == 4 else None
        _need(len(ops) == 3 or shift)
        if to is None:
            return [("compared", *sources)]
        flags = [("compared", *sources)] if mnemonic[-1] == "s" else []
        if by := _A64_NUMBER.fullmatch(ops[2]):
            _need(shift is None or shift.group(1) == "lsl")
            if width == 8 and sources:
                return [*flags, ("add", to, sources[0], sign * int(by.group(1), 0) << int(shift.group(2)) if shift else sign * int(by.group(1), 0))]
        elif width == 8 and shift is None and len(sources) == 2:
            return [*flags, ("add_register", to, *sources, sign)]
        return [("mix" if width == 8 else "part", to, *sources)]
    if to is None:
        _need(mnemonic in _A64_COMPUTES)
        return [("compared", *sources)]
    if mnemonic in ("mov", "movz", "movn", "movk"):
        shift = _A64_SHIFT.fullmatch(ops[-1])
        _need(len(ops) == 2 or len(ops) == 3 and shift and shift.group(1) == "lsl" and mnemonic != "mov")
        by = int(shift.group(2)) if shift else 0
        if not (number := _A64_NUMBER.fullmatch(ops[1])):
            _need(mnemonic == "mov" and _is_general(ops[1]))
            return [("copy" if width == 8 else "part", to, *sources)] if sources else [("number", to, 0)]
        value = int(number.group(1), 0)
        if mnemonic == "movk":
            return [("number_part", to, value, by)] if width == 8 else [("part", to, to)]
        value = ~(value << by) if mnemonic == "movn" else value << by
        return [("number", to, value if width == 8 else value & 0xFFFFFFFF)]
    if mnemonic == "csel":
        _need(len(ops) == 4)
        if width == 8 and sources:
            return [("copy", to, *sources, *([] if len(sources) == 2 else [ZERO]))]
        return [("part", to, *sources)]
    _need(mnemonic in _A64_COMPUTES)
    return [("mix" if width == 8 else "part", to, *sources, *([to] if mnemonic in _A64_KEEPS else []))]


def _a64_vector(mnemonic: str, ops: tuple[str, ...]) -> list:
    """No vector register holds a followed pointer, so what goes in from a general one escapes and what comes out is none."""
    _need(mnemonic in _A64_VECTORS)
    # Between a number and an integer in vector registers the width stays.
    if re.fullmatch(r"fcvt[amnpz][su]|[su]cvtf", mnemonic) and all(map(_A64_VECTOR.fullmatch, ops[:2])):
        _need(ops[0][0] == ops[1][0])
    _need(mnemonic not in ("fcvtn", "fcvtn2") or len(ops) == 2)
    for op in ops:
        _need(_is_general(op) or any(form.fullmatch(op) for form in (
            _A64_VECTOR, _A64_NUMBER, _A64_FLOAT, _A64_SHIFT, _A64_CONDITION, _A64_LIST)))
    out: list = [("escape", *_registers(ops[1:]))] if _registers(ops[1:]) else []
    if _is_general(ops[0]) and (to := _general(ops[0])[0]):
        out.append(("mix", to))
    return out


def _a64_place(text: str) -> tuple[Place, bool]:
    """A memory operand, and whether its base register takes the address (``!``)."""
    found = re.fullmatch(r"\[([^\]]*)\](!?)", text)
    _need(found)
    inner = split(found.group(1))
    base, width = _general(inner[0]) if _is_general(inner[0]) else (None, 0)
    _need(base and width == 8 and len(inner) <= 3)
    if len(inner) == 1:
        return Place(base), found.group(2) == "!"
    if number := _A64_NUMBER.fullmatch(inner[1]):
        _need(len(inner) == 2)
        return Place(base, int(number.group(1), 0)), found.group(2) == "!"
    _need(_is_general(inner[1]) and not found.group(2) and (len(inner) == 2 or _A64_SHIFT.fullmatch(inner[2])))
    index = _general(inner[1])[0]
    return Place(base, 0, index), False


def _a64_memory(mnemonic: str, ops: tuple[str, ...]) -> list:
    at = next(index for index, op in enumerate(ops) if op[0] == "[")
    registers, after = ops[:at], ops[at + 1:]
    place, moves = _a64_place(ops[at])
    _need(registers and len(after) <= (0 if moves else 1))
    base = place.base
    _need(not moves and not after or _A64_MOVING.fullmatch(mnemonic) and base not in _registers(registers))
    steps = _a64_transfer(mnemonic, registers, place)
    if moves:
        return [*steps[0], ("add", base, base, place.by), *steps[1]]
    if after:
        number = _A64_NUMBER.fullmatch(after[0])
        _need(number or _is_general(after[0]))
        _need(place == Place(base))
        step = ("add", base, base, int(number.group(1), 0)) if number else ("mix", base, base, _general(after[0])[0])
        return [*steps[0], step, *steps[1]]
    return [*steps[0], *steps[1]]


def _a64_transfer(mnemonic: str, registers: tuple[str, ...], place: Place) -> tuple[list, list]:
    """The accesses of a load or a store, and then what the registers take: a base register moves between the two."""
    if plain := _A64_PLAIN.fullmatch(mnemonic):
        loads, pair, suffix = plain.group(1) == "ld", plain.group(2) == "p", plain.group(3) or ""
        status, exclusive = [], not loads and "x" in mnemonic[2:]
        if exclusive:  # it states first whether it took place
            took, *given = (_general(register)[0] for register in registers)
            _need(took not in (*given, place.base))
            status, registers = [("clear", took)] if took else [], registers[1:]
        _need(len(registers) == 1 + pair and (not pair or mnemonic in _A64_PAIRS))
        whole = [_is_general(register) for register in registers]
        _need(len(set(whole)) == 1 and (whole[0] or not suffix and re.fullmatch(r"[qdshb]\d+", registers[0])))
        _need(place.index is None or not pair)
        _need(not loads or not pair or registers[0] != registers[1])
        _need(whole[0] or re.fullmatch(r"(?:ld|st)(?:u?r|n?p)", mnemonic))
        size = _general(registers[0])[1] if whole[0] else _A64_ELEMENT[registers[0][0]]
        width = {"b": 1, "h": 2, "w": 4}[suffix[-1]] if suffix else size
        first, then = [], []
        for index, register in enumerate(registers):
            here = place._replace(by=place.by + index * width) if index else place
            name = _general(register)[0] if whole[0] else None
            if not loads:
                first.append(("store", here, width, name or (ZERO if whole[0] else None), not exclusive))
            else:
                hold = f"t{index}" if name else None
                first.append(("load", hold, here, width))
                if name:
                    then.append(("copy" if width == 8 else "part", name, hold))
        return first, [*then, *status]
    if atomic := _A64_ATOMIC.fullmatch(mnemonic):
        _need(len(registers) == 2 and all(map(_is_general, registers)) and place == Place(place.base))
        (given, size), (taken, _) = map(_general, registers)
        width = {"b": 1, "h": 2}.get(atomic.group(2), size)
        kind = "copy" if width == 8 else "part"
        first = [("load", "t0", place, width)]
        if atomic.group(1) == "cas":  # compares the first register, which takes the old value, and stores the second
            return [*first, ("store", place, width, taken or ZERO, False)], [(kind, given, "t0", given)] if given else []
        first += [("copy", "t1", given) if given else ("number", "t1", 0)] if atomic.group(1) == "swp" else [("mix", "t1", given, "t0")]
        return [*first, ("store", place, width, "t1")], [(kind, taken, "t0")] if taken else []
    lanes, held = _A64_LANES.fullmatch(mnemonic), _A64_LIST.fullmatch(registers[0])
    _need(lanes and held and len(registers) == 1 and place == Place(place.base))
    names = re.split(r", ?|-", held.group(1))
    count = int(names[1].split(".")[0][1:]) - int(names[0].split(".")[0][1:]) + 1 if "-" in held.group(1) else len(names)
    kinds = {name.split(".")[1] for name in names}
    _need(len(kinds) == 1 and count > 0 and (lanes.group(2) == "1" or count == int(lanes.group(2))))
    kind = kinds.pop()
    if held.group(2) or lanes.group(3):
        _need(kind[-1] in _A64_ELEMENT)
        width = count * _A64_ELEMENT[kind[-1]]
    else:
        _need(kind in _A64_BYTES)
        width = count * _A64_BYTES[kind]
    return [("load", None, place, width) if lanes.group(1) == "ld" else ("store", place, width, None)], []


class Rules(NamedTuple):
    """One architecture: its calling convention and what its instructions do."""

    arguments: tuple[str, ...]
    results: tuple[str, ...]
    # Registers a callee may write, those it saves, and those that carry a value to one that no prototype states.
    scratch: tuple[str, ...]
    saved: tuple[str, ...]
    unstated: tuple[str, ...]
    stack: str
    first_stacked: int
    flow: object
    effects: object


X86 = Rules(("rdi", "rsi", "rdx", "rcx", "r8", "r9"), ("rax", "rdx"),
            ("rdi", "rsi", "rdx", "rcx", "r8", "r9", "rax", "r10", "r11"), ("rbx", "rbp", "r12", "r13", "r14", "r15"),
            ("r10", "r11"), "rsp", 8, _x86_flow, _x86_effects)
AARCH64 = Rules(tuple(f"x{index}" for index in range(8)), ("x0", "x1"), (*(f"x{index}" for index in range(19)), "x30"),
                tuple(f"x{index}" for index in range(19, 31)), ("x8", "x16", "x17", "x18"), "sp", 0, _a64_flow, _a64_effects)
