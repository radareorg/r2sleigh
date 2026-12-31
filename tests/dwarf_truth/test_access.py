#!/usr/bin/env python3
"""``access.py`` on listings written by hand: each rule on both architectures, and every way a pointer leaves."""

from __future__ import annotations

import dataclasses
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import access  # noqa: E402
import build as corpus  # noqa: E402
import facts as graded  # noqa: E402
import grade  # noqa: E402
import source  # noqa: E402
import truth as truths  # noqa: E402
from target import AARCH64, X86_64  # noqa: E402
from truth import c_types  # noqa: E402

START = 0x1000
POINTER = ("parameter", 0)


def listing(text: str) -> list[tuple[int, str]]:
    """One instruction a line, four bytes apart; ``@3`` is the address of line 3."""
    lines = [line.strip() for line in text.replace(";", "\n").splitlines() if line.strip()]
    for index in reversed(range(len(lines) + 1)):
        lines = [line.replace(f"@{index}", f"{START + 4 * index:x}") for line in lines]
    return [(START + 4 * index, line) for index, line in enumerate(lines)]


def behind(x86: bool, text: str, root: tuple = POINTER, frame: access.Frame = access.Frame({0: 0, 1: 1}), **code) -> list[int] | None:
    """The bytes of the first 64 behind ``root`` the code may touch; None where nothing is known."""
    lines = listing(text)
    found = access.analyse(access.Code(x86, lines, **code), (range(START, START + 4 * len(lines)),), frame)
    if found is None or root not in found.roots or root in found.escaped:
        return None
    return [at for at in range(64) if not found.never(root, at, at + 1, 64)]


def span(*ranges: tuple[int, int]) -> list[int]:
    return sorted({at for start, size in ranges for at in range(start, start + size)})


class BothTest(unittest.TestCase):
    def check(self, rows, **more) -> None:
        for what, x86, arm, expected in rows:
            for is_x86, text in ((True, x86), (False, arm)):
                if text is not None:
                    with self.subTest(what, target="x86-64" if is_x86 else "aarch64"):
                        self.assertEqual(behind(is_x86, text, **more), expected)


class TouchedTest(BothTest):
    """The bytes a load or a store names are touched, and no others."""

    def test_a_load_and_a_store_touch_their_own_bytes(self) -> None:
        self.check((
            ("a load of 4", "mov 0x8(%rdi),%eax; ret", "ldr w0, [x0, #8]; ret", span((8, 4))),
            ("a load of 8", "mov 0x8(%rdi),%rax; ret", "ldr x0, [x0, #8]; ret", span((8, 8))),
            ("a byte and a half", "movzbl 0x3(%rdi),%eax; movswl 0x6(%rdi),%eax; ret",
             "ldrb w1, [x0, #3]; ldrsh w0, [x0, #6]; ret", span((3, 1), (6, 2))),
            ("a sign-extended word", "movslq 0x8(%rdi),%rax; ret", "ldrsw x0, [x0, #8]; ret", span((8, 4))),
            ("a store", "movl $0x0,0x10(%rdi); xor %eax,%eax; ret", "str wzr, [x0, #16]; mov w0, #0x0; ret", span((16, 4))),
            ("a store of a register", "mov %sil,0x5(%rdi); xor %eax,%eax; ret", "strb w1, [x0, #5]; mov w0, #0x0; ret", span((5, 1))),
            ("a pair", None, "ldp x1, x2, [x0, #16]; mov w0, #0x0; ret", span((16, 16))),
            ("a pair of words", None, "stp w1, w2, [x0, #4]; mov w0, #0x0; ret", span((4, 8))),
            ("16 bytes", "movups 0x10(%rdi),%xmm0; xor %eax,%eax; ret", "ldr q0, [x0, #16]; mov w0, #0x0; ret", span((16, 16))),
            ("32 bytes", "vmovups 0x10(%rdi),%ymm0; xor %eax,%eax; ret", "ldp q0, q1, [x0, #16]; mov w0, #0x0; ret", span((16, 32))),
            ("a double", "movsd 0x8(%rdi),%xmm0; xor %eax,%eax; ret", "ldr d0, [x0, #8]; mov w0, #0x0; ret", span((8, 8))),
            ("a float", "movss 0x8(%rdi),%xmm0; xor %eax,%eax; ret", "ldr s0, [x0, #8]; mov w0, #0x0; ret", span((8, 4))),
            ("one string store", "xor %eax,%eax; stos %eax,%es:(%rdi); ret", None, span((0, 4))),
            ("one string move", "movsl %ds:(%rsi),%es:(%rdi); xor %eax,%eax; ret", None, span((0, 4))),
            ("a compare", "cmpb $0x0,0x9(%rdi); xor %eax,%eax; ret", None, span((9, 1))),
            ("a sum into memory", "addl $0x1,0xc(%rdi); xor %eax,%eax; ret", None, span((12, 4))),
            ("a condition set", "sete 0x1b(%rdi); xor %eax,%eax; ret", None, span((27, 1))),
            ("nothing", "xor %eax,%eax; ret", "mov w0, #0x0; ret", []),
            ("moved first", "add $0x10,%rdi; mov 0x4(%rdi),%eax; ret", "add x0, x0, #0x10; ldr w0, [x0, #4]; ret", span((20, 4))),
            ("moved back", "lea 0x20(%rdi),%rax; sub $0x8,%rax; mov (%rax),%eax; ret",
             "add x1, x0, #0x20; sub x1, x1, #0x8; ldr w0, [x1]; ret", span((24, 4))),
            ("moved by the access", None, "ldr w1, [x0], #8; ldr w1, [x0, #8]!; ldr w0, [x0]; ret", span((0, 4), (16, 4))),
        ))

    def test_every_path_counts(self) -> None:
        self.check((
            ("either arm", "test %esi,%esi; je @4; mov (%rdi),%eax; ret; mov 0x8(%rdi),%eax; ret",
             "cbz w1, @3; ldr w0, [x0]; ret; ldr w0, [x0, #8]; ret", span((0, 4), (8, 4))),
            ("one of two offsets", "lea 0x8(%rdi),%rax; test %esi,%esi; cmove %rdi,%rax; mov 0x4(%rax),%eax; ret",
             "add x2, x0, #0x8; cmp w1, #0x0; csel x2, x0, x2, eq; ldr w0, [x2, #4]; ret", span((4, 4), (12, 4))),
            ("a join of two offsets", "mov %rdi,%rax; test %esi,%esi; je @4; add $0x8,%rax; mov (%rax),%eax; ret",
             "mov x2, x0; cbz w1, @3; add x2, x2, #0x8; ldr w0, [x2]; ret", span((0, 4), (8, 4))),
            ("a loop that steps along it", "add $0x8,%rdi; mov (%rdi),%eax; test %eax,%eax; jne @0; ret",
             "add x0, x0, #0x8; ldr w1, [x0]; cbnz w1, @0; mov w0, #0x0; ret", None),
        ))

    def test_a_pointer_kept_in_the_frame_is_read_back(self) -> None:
        self.check((
            ("in its slot", "push %rbp; mov %rsp,%rbp; mov %rdi,-0x8(%rbp); mov -0x8(%rbp),%rax; mov 0x8(%rax),%eax; pop %rbp; ret",
             "sub sp, sp, #0x10; str x0, [sp, #8]; ldr x0, [sp, #8]; ldr w0, [x0, #8]; add sp, sp, #0x10; ret", span((8, 4))),
            ("a slot written over", "mov %rdi,-0x8(%rsp); movq $0x0,-0x8(%rsp); mov -0x8(%rsp),%rax; ret",
             "str x0, [sp, #-16]!; str xzr, [sp]; ldr x0, [sp], #16; ret", []),
            ("a slot read in part", "mov %rdi,-0x8(%rsp); mov -0xc(%rsp),%rax; ret",
             "str x0, [sp, #-16]!; ldur x0, [sp, #4]; ret", None),
            ("a slot read as a vector", "mov %rdi,-0x8(%rsp); movups -0x8(%rsp),%xmm0; ret",
             "str x0, [sp, #-16]!; ldr q0, [sp], #16; ret", None),
            ("a slot above a store of unknown size", "mov %rdi,-0x8(%rsp); vmovhps %xmm0,-0x10(%rsp); mov -0x8(%rsp),%rax; ret", None, None),
            ("a slot written over by a vector", "mov %rdi,-0x8(%rsp); movups %xmm0,-0x10(%rsp); mov -0x8(%rsp),%rax; ret",
             "str x0, [sp, #-16]!; str q0, [sp]; ldr x0, [sp], #16; ret", []),
        ))


class UnknownTest(BothTest):
    """Where the pointer goes to code or memory the analysis does not follow, nothing is known."""

    def test_a_pointer_that_leaves_is_unknown(self) -> None:
        self.check((
            ("passed to a call", "call 2000 <g>; ret", "bl 2000 <g>; ret", None),
            ("passed to a call through a pointer", "call *%rsi; ret", "blr x1; ret", None),
            ("passed by a tail call", "jmp 2000 <g>", "b 2000 <g>", None),
            ("passed moved", "add $0x10,%rdi; call 2000 <g>; ret", "add x0, x0, #0x10; bl 2000 <g>; ret", None),
            ("returned", "mov %rdi,%rax; ret", "ret", None),
            ("stored through another pointer", "mov %rdi,(%rsi); xor %eax,%eax; ret", "str x0, [x1]; mov w0, #0x0; ret", None),
            ("stored in a global", "mov %rdi,0x2f00(%rip); xor %eax,%eax; ret", "adrp x1, 5000 <g>; str x0, [x1]; mov w0, #0x0; ret", None),
            ("stored in itself", "mov %rdi,0x8(%rdi); xor %eax,%eax; ret", "str x0, [x0, #8]; mov w0, #0x0; ret", None),
            ("indexed", "mov (%rdi,%rsi,4),%eax; ret", "ldr w0, [x0, x1, lsl #2]; ret", None),
            ("indexed, then a constant", "add %rsi,%rdi; mov 0x8(%rdi),%eax; ret", "add x0, x0, x1; ldr w0, [x0, #8]; ret", None),
            ("as the index", "mov (%rsi,%rdi,1),%eax; ret", "ldr w0, [x1, x0]; ret", None),
            ("masked", "and $0xfffffffffffffff0,%rdi; mov (%rdi),%eax; ret", "and x0, x0, #0xfffffffffffffff0; ldr w0, [x0]; ret", None),
            ("filled by a string store", "mov $0x8,%ecx; xor %eax,%eax; rep stos %rax,%es:(%rdi); xor %eax,%eax; ret", None, None),
            ("filled, spelled without the segment", "mov $0x8,%ecx; xor %eax,%eax; rep stos %rax,(%rdi); xor %eax,%eax; ret", None, None),
            ("an operand the module cannot read", "mov 0x8(%rdi)@x,%eax; ret", None, None),
            ("copied from by a string move", "mov %rdi,%rax; mov %rsi,%rdi; mov %rax,%rsi; mov $0x8,%ecx; rep movsq %ds:(%rsi),%es:(%rdi); xor %eax,%eax; ret", None, None),
            ("through a jump table", "mov (%rdi),%eax; notrack jmp *%rax; ret", "ldr w1, [x0]; br x1; ret", None),
            ("a jump out of the function", "mov (%rdi),%eax; jmp 9998 <x>; ret", "ldr w1, [x0]; b 9998 <x>; ret", None),
            ("a bit index in a register", "bt %esi,(%rdi); xor %eax,%eax; ret", None, None),
            ("swapped by an atomic", "lock xchg %rdi,(%rsi); xor %eax,%eax; ret", "swp x0, x2, [x1]; mov w0, #0x0; ret", None),
            ("into a vector register", "movq %rdi,%xmm0; xor %eax,%eax; ret", "fmov d0, x0; mov w0, #0x0; ret", None),
        ), entries=frozenset({0x2000}))

    def test_a_call_whose_prototype_is_known_takes_its_arguments_alone(self) -> None:
        more = {"entries": frozenset({0x2000}), "arity": {0x2000: 1}}
        self.check((
            ("the pointer is its argument", "call 2000 <g>; xor %eax,%eax; ret", "bl 2000 <g>; mov w0, #0x0; ret", None),
            ("the pointer lies in the second register", "mov %rdi,%rsi; mov $0x1,%edi; call 2000 <g>; xor %eax,%eax; ret",
             "mov x1, x0; mov w0, #0x1; bl 2000 <g>; mov w0, #0x0; ret", []),
        ), **more)
        self.check((
            ("the pointer on the stack", "push %rdi; mov $0x1,%edi; call 2000 <g>; pop %rcx; xor %eax,%eax; ret",
             "str x0, [sp, #-16]!; mov w0, #0x1; bl 2000 <g>; add sp, sp, #0x10; mov w0, #0x0; ret", None),
        ), entries=frozenset({0x2000}), arity={0x2000: 9})

    def test_a_function_of_no_result_returns_no_pointer(self) -> None:
        for returns, expected in ((False, []), (True, None)):
            self.check((("left in the result register", "mov %rdi,%rax; ret", "ret", expected),),
                       frame=access.Frame({0: 0}, returns=returns))

    def test_a_slot_whose_address_leaves_holds_nothing_known(self) -> None:
        keep = ("mov %rdi,-0x8(%rsp); lea {}(%rsp),%rdi; call 2000 <g>; xor %eax,%eax; ret",
                "sub sp, sp, #0x40; str x0, [sp, #56]; add x0, sp, #{}; bl 2000 <g>; mov w0, #0x0; ret")
        for what, objects, at, expected in (
                ("its own", (), -8, None), ("one below, of no known size", (), -24, None),
                ("one below, an object of its own", ((-24, -8),), -24, []), ("one above", ((0, 16),), 0, [])):
            self.check(((what, keep[0].format(hex(at)), keep[1].format(64 + at) if at < 0 else None, expected),),
                       frame=access.Frame({0: 0}, objects=objects), entries=frozenset({0x2000}))

    def test_what_is_no_root_is_unknown(self) -> None:
        for x86, text in ((True, "xor %eax,%eax; ret"), (False, "mov w0, #0x0; ret")):
            self.assertIsNone(behind(x86, text, ("parameter", 2)))
            self.assertIsNone(behind(x86, text, frame=access.Frame(None)))
            self.assertIsNone(behind(x86, text, ("local", -8)))

    def test_a_member_of_no_size_reaches_the_end(self) -> None:
        lines = listing("mov 0x20(%rdi),%eax; ret")
        found = access.analyse(access.Code(True, lines), (range(START, START + 8),), access.Frame({0: 0}))
        self.assertEqual([found.never(POINTER, at, at, 64) for at in (16, 32, 36)], [False, False, True])

    def test_an_access_outside_the_object_may_be_any_members(self) -> None:
        self.assertEqual(behind(True, "mov 0x3c(%rdi),%eax; ret"), span((60, 4)))
        for x86, arm in (("mov 0x3d(%rdi),%eax; ret", "ldur w0, [x0, #61]; ret"), ("mov 0x40(%rdi),%eax; ret", "ldr w0, [x0, #64]; ret"),
                         ("mov -0x4(%rdi),%eax; ret", "ldur w0, [x0, #-4]; ret")):
            self.check(((x86, x86, arm, [*range(64)]),))


class LocalTest(BothTest):
    """A pointer local kept in a named slot."""

    def frame(self, *slots: int) -> access.Frame:
        return access.Frame({0: 0}, pointers=frozenset(slots), objects=tuple((slot, slot + 8) for slot in slots))

    def test_a_local_is_followed_from_its_slot(self) -> None:
        load = ("mov %rsi,-0x8(%rsp); mov -0x8(%rsp),%rax; mov 0x8(%rax),%eax; ret",
                "sub sp, sp, #0x10; str x1, [sp, #8]; ldr x0, [sp, #8]; ldr w0, [x0, #8]; ret")
        self.check((("loaded behind", *load, span((8, 4))),), root=("local", -8), frame=self.frame(-8))
        self.check((("another slot", *load, []),), root=("local", -16), frame=self.frame(-16))
        leaves = ("mov -0x8(%rsp),%rdi; call 2000 <g>; ret", "ldur x0, [sp, #-8]; bl 2000 <g>; ret")
        self.check((("passed on", *leaves, None),), root=("local", -8), frame=self.frame(-8))

    def test_a_local_and_what_was_stored_in_it_are_one_pointer(self) -> None:
        # local = parameter + 8; a load at 4 behind the local is one at 12 behind the parameter.
        text = ("lea 0x8(%rdi),%rax; mov %rax,-0x8(%rsp); mov -0x8(%rsp),%rax; mov 0x4(%rax),%eax; mov 0x20(%rdi),%ecx; ret",
                "sub sp, sp, #0x10; add x1, x0, #0x8; str x1, [sp, #8]; ldr x1, [sp, #8]; ldr w2, [x1, #4]; ldr w0, [x0, #32]; ret")
        self.check((("behind the parameter", *text, span((12, 4), (32, 4))),), frame=self.frame(-8))
        self.check((("behind the local", *text, span((4, 4), (24, 4))),), root=("local", -8), frame=self.frame(-8))
        gone = tuple(part.rsplit(";", 2)[0] + more for part, more in zip(text, ("; mov %rdi,(%rsi); ret", "; str x0, [x3]; ret")))
        self.check((("the parameter escapes", *gone, None),), root=("local", -8), frame=self.frame(-8))

    def test_a_local_that_steps_leaves_its_start_unknown(self) -> None:
        text = ("mov %rdi,-0x8(%rsp); mov -0x8(%rsp),%rax; add $0x8,%rax; mov %rax,-0x8(%rsp); mov (%rax),%ecx; test %ecx,%ecx; jne @1; xor %eax,%eax; ret",
                "sub sp, sp, #0x10; str x0, [sp, #8]; ldr x1, [sp, #8]; add x1, x1, #0x8; str x1, [sp, #8]; ldr w2, [x1]; cbnz w2, @2; mov w0, #0x0; ret")
        self.check((("what it started from", *text, None),), frame=self.frame(-8))
        # One step, no loop: `p = g(); p++; p->a`, whose access lies 8 behind the pointer first kept.
        text = ("movq $0x0,-0x8(%rsp); addq $0x8,-0x8(%rsp); mov -0x8(%rsp),%rax; add $0x8,%rax; mov %rax,-0x8(%rsp); mov (%rax),%eax; ret",
                "sub sp, sp, #0x10; ldr x1, [sp, #8]; add x1, x1, #0x8; str x1, [sp, #8]; ldr w0, [x1]; ret")
        self.check((("the local itself", *text, None),), root=("local", -8), frame=self.frame(-8))

    def test_a_local_whose_address_leaves_is_unknown(self) -> None:
        self.check((("its address passed on", "lea -0x8(%rsp),%rdi; call 2000 <g>; xor %eax,%eax; ret",
                     "sub sp, sp, #0x10; add x0, sp, #0x8; bl 2000 <g>; mov w0, #0x0; ret", None),),
                   root=("local", -8), frame=self.frame(-8))


class AnchorTest(unittest.TestCase):
    """AArch64: an object whose address only leads to others is no reference (ruling 2026-12-31, D924)."""

    # Three objects of 16 bytes side by side, and nothing known after them.
    OBJECTS = [truths.Global(name, 0x5000 + 16 * index, 16) for index, name in enumerate(("anchor", "other", "last"))]
    BASE = "adrp x1, 5000 <anchor>; add x1, x1, #0x0; "

    def anchors(self, text: str) -> list[str]:
        lines = listing(text)
        found = access.analyse(access.Code(False, lines, entries=frozenset({0x2000})), (range(START, START + 4 * len(lines)),),
                               access.Frame({0: 0}))
        starts = [g.address for g in self.OBJECTS]
        return [g.name for g in self.OBJECTS if found is not None and found.only_adds_to(
            g.address, g.address + g.size, lambda at: truths.containing(self.OBJECTS, starts, at) is not None)]

    def test_an_address_only_added_to_is_an_anchor(self) -> None:
        for what, text in (("loaded beside", "ldr w0, [x1, #16]; ret"), ("added to, then loaded", "add x2, x1, #0x10; ldr w0, [x2]; ret"),
                           ("added to, then passed on", "mov x9, x1; mov x1, #0x0; add x0, x9, #0x20; bl 2000 <g>; ret"),
                           ("added to, then indexed", "add x2, x1, #0x10; ldr w0, [x2, x3, lsl #2]; ret"),
                           ("two objects from one", "ldr w2, [x1, #16]; ldr w0, [x1, #32]; ret")):
            with self.subTest(what):
                self.assertEqual(self.anchors(self.BASE + text), ["anchor"])

    def test_an_object_the_code_uses_is_no_anchor(self) -> None:
        for what, text in (("loaded", "ldr w0, [x1]; ret"), ("loaded inside", "ldr w0, [x1, #12]; ret"),
                           ("loaded, and its neighbour too", "ldr w2, [x1]; ldr w0, [x1, #16]; ret"),
                           ("stored to", "str w0, [x1, #4]; ldr w0, [x1, #16]; ret"),
                           ("passed on", "ldr w2, [x1, #16]; mov x0, x1; bl 2000 <g>; ret"),
                           ("returned", "ldr w2, [x1, #16]; mov x0, x1; ret"),
                           ("its address stored", "ldr w2, [x1, #16]; str x1, [x0]; ret"),
                           ("compared", "ldr w2, [x1, #16]; cmp x0, x1; ret"),
                           ("indexed", "ldr w2, [x1, #16]; ldr w0, [x1, x0, lsl #2]; ret"),
                           ("a member of it passed on", "ldr w2, [x1, #16]; add x0, x1, #0x8; bl 2000 <g>; ret"),
                           ("reached past every known object", "ldr w0, [x1, #64]; ret"),
                           ("only formed", "mov w0, #0x0; ret"), ("added to, then dropped", "add x2, x1, #0x10; mov w0, #0x0; ret"),
                           ("a jump the analysis cannot follow", "ldr w0, [x1, #16]; br x0")):
            with self.subTest(what):
                self.assertEqual(self.anchors(self.BASE + text), [])

    def test_the_low_bits_of_an_address_are_no_move(self) -> None:
        # `adrp` gives the page alone; the object at its start is not what `add` or a load's offset moves from.
        self.assertEqual(self.anchors("adrp x1, 5000 <anchor>; add x1, x1, #0x10; ldr w0, [x1]; ret"), [])
        self.assertEqual(self.anchors("adrp x1, 5000 <anchor>; ldr w0, [x1, #16]; ret"), [])
        self.assertEqual(self.anchors("adrp x1, 5000 <anchor>; add x1, x1, #0x10; ldr w0, [x1, #16]; ret"), ["other"])

    def test_no_fact_is_expected_of_an_anchor_and_one_named_is_graded_as_ever(self) -> None:
        def graded_as(anchors: set[int], *named: int) -> list[tuple[str, str, bool]]:
            fn = truths.Function(name="f", entry=0, size=4, unit="", decl_line=0, ret=None, ret_offset=None, params=[], param_offsets=[],
                                 variadic=False, globals=self.OBJECTS[:2], anchors=anchors, addressed={".bss"})
            answer = graded.Said(proto=c_types.parse_prototype("void f(void)"), doubts=graded.Doubts(), locals=[],
                                 globals=dict.fromkeys(named, False), code="", body="", shape=None, records=graded.records(""))
            return [(f.label.split()[-1], f.verdict, f.claimed) for f in graded.facts(
                fn, answer, mock.Mock(index={}), self.OBJECTS, [g.address for g in self.OBJECTS], False, {".bss": range(0x5000, 0x5030)})
                if f.cls == "globals.referenced"]
        self.assertEqual(graded_as(set()), [("anchor", "missing", False), ("other", "missing", False)])
        self.assertEqual(graded_as({0x5000}), [("other", "missing", False)])
        self.assertEqual(graded_as({0x5000}, 0x5000, 0x5010), [("anchor", "correct", True), ("other", "correct", False)])


class VerdictTest(unittest.TestCase):
    """``never_accessed`` replaces ``missing`` alone, in a stripped build alone."""

    INT, WIDE = (c_types.parse_type(name) for name in ("int32_t", "uint64_t"))

    def members(self, code: str | None, stripped: bool = True, spelled: str = "struct s*", touched=((0, 4),), **known) -> dict[str, str]:
        held = access.Access(**{"roots": {POINTER}, "touched": {POINTER: set(touched)}, **known})
        fn = truths.Function(name="f", entry=0x10, size=16, unit="u.c", decl_line=1, ret=self.INT, ret_offset=None,
                             params=[c_types.parse_type("struct s*")], param_offsets=[1], variadic=False, access=held)
        answer = None if code is None else graded.Said(
            proto=c_types.parse_prototype(f"int32_t f({spelled} a)"), doubts=graded.Doubts(), locals=[], globals={}, code="",
            body="", shape=None, records=graded.records(code))
        laid = [(0, 4, self.INT, "a", None), (4, 4, self.INT, "b", None), (8, 8, self.WIDE, "c", None)]
        dwarf = mock.Mock(index={7: mock.Mock(number=lambda name: 16)}, strip=lambda offset: None, members=lambda record: [])
        with (mock.patch.object(truths, "struct_members", lambda dwarf, offset: laid if offset else None),
              mock.patch.object(graded.source_verdict, "pointed_struct", lambda dwarf, offset: 7)):
            found = list(graded.facts(fn, answer, dwarf, [], [], False, {}, stripped))
        return {fact.label.rsplit(">", 1)[-1]: fact.verdict for fact in found if fact.cls == "struct.member"}

    def test_only_a_member_the_code_never_accesses_leaves_missing(self) -> None:
        for code, spelled in ((None, "struct s*"), ("", "uint64_t"), ("", "struct s*")):
            with self.subTest(code=code, spelled=spelled):
                self.assertEqual(self.members(code, spelled=spelled), {"a": "missing", "b": "never_accessed", "c": "never_accessed"})
                self.assertEqual(self.members(code, False, spelled), dict.fromkeys("abc", "missing"))
        self.assertEqual(self.members(None, escaped={POINTER}), dict.fromkeys("abc", "missing"))
        self.assertEqual(self.members(None, roots=set()), dict.fromkeys("abc", "missing"))
        self.assertEqual(self.members(None, touched=((7, 8), (15, 16))), {"a": "never_accessed", "b": "missing", "c": "missing"})

    def test_a_stated_member_is_graded_as_ever(self) -> None:
        for b, verdict in (("int32_t b;", "correct"), ("float b;", "silently_wrong"), ("r2sleigh_word_u32 b;", "marked")):
            code = "struct s {\n    int32_t a;\n    " + b + "\n    uint64_t c;\n};\n"
            with self.subTest(b=b):
                for stripped in (True, False):
                    self.assertEqual(self.members(code, stripped, touched=()), {"a": "correct", "b": verdict, "c": "correct"})

    def test_a_member_stated_in_part_or_on_an_unread_line_stays_missing(self) -> None:
        partly = "struct s {\n    int32_t a;\n    uint8_t _pad_4[4];\n    uint32_t c;\n};\n"
        silent = self.members(partly, False, touched=())
        self.assertEqual(self.members(partly, touched=()), {**silent, "b": "never_accessed"})
        unread = "struct s {\n    int32_t a;\n    enum e b;\n};\n"
        self.assertEqual(self.members(unread, touched=()), {"a": "correct", "b": "missing", "c": "missing"})

    def test_a_parameter_kept_in_a_slot_asks_the_slot_too(self) -> None:
        fn = truths.Function(name="f", entry=0, size=1, unit="", decl_line=0, ret=None, ret_offset=None, params=[], param_offsets=[],
                             variadic=False, homes={0: -8}, access=access.Access(roots={POINTER, ("local", -8)}))
        self.assertTrue(fn.never_accesses(POINTER, 0, 4, 16))
        fn.access.touched["local", -8] = {(0, 4)}
        self.assertEqual([fn.never_accesses(POINTER, at, 4, 16) for at in (0, 4)], [False, True])
        self.assertFalse(dataclasses.replace(fn, access=None).never_accesses(POINTER, 4, 4, 16))


class ReportTest(unittest.TestCase):
    """A report or a baseline from before the count compares as before."""

    def test_the_new_count_reads_beside_an_older_report(self) -> None:
        old = {"correct": 5, "marked": 1, "silently_wrong": 1, "missing": 4}
        new = {"correct": 5, "marked": 1, "silently_wrong": 1, "missing": 1, "never_accessed": 3}

        def cells(counts: dict, silent: tuple[str, ...] = ("f a->b",)) -> dict:
            return {"x86-64/O0/p": {"facts": {"struct.member": counts}, "graded": {"struct.member": 11}, "silent_facts": list(silent)}}
        for before, after in ((old, new), (new, old)):
            base = {"cells": {key: grade.recorded(value) for key, value in cells(before).items()}}
            self.assertEqual(grade.compare(base, cells(after)), ([], []))
            self.assertEqual(grade.truth_moved(base, cells(after)), [])
            self.assertEqual(grade.compare(base, cells(after, ("f a->b", "f a->c")))[0], ["x86-64/O0/p newly silent: f a->c"])
            self.assertEqual(grade.compare(base, cells({**after, "correct": 4}))[0], ["x86-64/O0/p struct.member: correct 5 -> 4"])

    def test_the_gate_grades_the_build_it_stripped_as_stripped(self) -> None:
        seen = []

        def facts(*_args, stripped=False, **_more):
            seen.append(stripped)
            return ()
        fn = mock.Mock(entry=0x10)
        fn.name = "f"
        truth = mock.Mock(functions={0x10: fn}, globals=[], ungradable={})
        build = mock.MagicMock(target="x86-64", opt="O0")
        with (mock.patch.object(grade.graded, "facts", facts), mock.patch.object(grade.graded, "truth_of", return_value=truth),
              mock.patch.object(grade.graded, "said_of", return_value=("refused", None, None)),
              mock.patch.multiple(grade, listing=lambda *_: [], shapes_of=lambda *_: {})):
            grade.grade_build(build, "r2s", mock.MagicMock())
        self.assertEqual(seen, [True])


class PlacesTest(unittest.TestCase):
    """Which register each parameter arrives in, and which slot it is kept in."""

    def test_the_integer_parameters_are_counted_and_an_open_convention_is_none(self) -> None:
        def places(params: str, ret: str = "int32_t", x86: bool = True):
            return truths.access_places([p.type if hasattr(p, "type") else p for p in c_types.parse_prototype(f"{ret} f({params})").params],
                                        c_types.parse_type(ret), x86)
        self.assertEqual(places("char* a, double b, int32_t c"), {0: 0, 2: 1})
        self.assertIsNone(places("char* a, struct s b"))
        self.assertIsNone(places(", ".join(f"double a{index}" for index in range(9))))
        self.assertIsNone(places("char* a", "struct s"))
        self.assertEqual(places("char* a", "struct s", False), {0: 0})
        self.assertIsNone(truths.access_places([None], None, False))


if __name__ == "__main__":
    unittest.main()
