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
import decode  # noqa: E402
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


def behind(x86: bool, text: str, root: tuple = POINTER, frame: access.Frame = access.Frame({0: 0, 1: 1}, returns=1), **code) -> list[int] | None:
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
            ("32 bytes", "movups 0x10(%rdi),%xmm0; movups 0x20(%rdi),%xmm1; xor %eax,%eax; ret", "ldp q0, q1, [x0, #16]; mov w0, #0x0; ret", span((16, 32))),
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
            ("a slot above a store of unknown size", "mov %rdi,-0x8(%rsp); movhps %xmm0,-0x10(%rsp); mov -0x8(%rsp),%rax; ret", None, None),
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
                       frame=access.Frame({0: 0}, objects=objects, returns=1), entries=frozenset({0x2000}))

    def test_what_is_no_root_is_unknown(self) -> None:
        for x86, text in ((True, "xor %eax,%eax; ret"), (False, "mov w0, #0x0; ret")):
            self.assertIsNone(behind(x86, text, ("parameter", 2)))
            self.assertIsNone(behind(x86, text, frame=access.Frame(None, returns=1)))
            self.assertIsNone(behind(x86, text, ("local", -8)))

    def test_a_member_of_no_size_reaches_the_end(self) -> None:
        lines = listing("mov 0x20(%rdi),%eax; ret")
        found = access.analyse(access.Code(True, lines), (range(START, START + 8),), access.Frame({0: 0}, returns=1))
        self.assertEqual([found.never(POINTER, at, at, 64) for at in (16, 32, 36)], [False, False, True])

    def test_an_access_outside_the_object_may_be_any_members(self) -> None:
        self.assertEqual(behind(True, "mov 0x3c(%rdi),%eax; ret"), span((60, 4)))
        for x86, arm in (("mov 0x3d(%rdi),%eax; ret", "ldur w0, [x0, #61]; ret"), ("mov 0x40(%rdi),%eax; ret", "ldr w0, [x0, #64]; ret"),
                         ("mov -0x4(%rdi),%eax; ret", "ldur w0, [x0, #-4]; ret")):
            self.check(((x86, x86, arm, [*range(64)]),))


class LocalTest(BothTest):
    """A pointer local kept in a named slot."""

    def frame(self, *slots: int) -> access.Frame:
        return access.Frame({0: 0}, pointers=frozenset(slots), objects=tuple((slot, slot + 8) for slot in slots), returns=1)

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

    def test_a_local_that_takes_a_register_the_callee_saves_is_unknown(self) -> None:
        # `register struct S *cpu asm("r12")`: the caller's pointer is read through both the register and the local.
        self.check((("a global register variable", "mov %r12,-0x8(%rsp); mov 0x8(%r12),%eax; ret",
                     "sub sp, sp, #0x10; str x27, [sp, #8]; ldr w0, [x27, #8]; add sp, sp, #0x10; ret", None),),
                   root=("local", -8), frame=self.frame(-8))
        spilled = ("push %r12; mov %rsi,-0x10(%rsp); mov %rdi,%r12; mov -0x10(%rsp),%rax; mov 0x8(%rax),%eax; pop %r12; ret",
                   "sub sp, sp, #0x20; str x27, [sp, #24]; str x1, [sp, #8]; mov x27, x0; ldr x1, [sp, #8]; ldr w0, [x1, #8]; "
                   "ldr x27, [sp, #24]; add sp, sp, #0x20; ret")
        for x86, text, slot in ((True, spilled[0], -24), (False, spilled[1], -24)):
            with self.subTest("the register spilled and restored", x86=x86):
                self.assertEqual(behind(x86, text, ("local", slot), self.frame(slot)), span((8, 4)))

    def test_a_local_whose_address_leaves_is_unknown(self) -> None:
        self.check((("its address passed on", "lea -0x8(%rsp),%rdi; call 2000 <g>; xor %eax,%eax; ret",
                     "sub sp, sp, #0x10; add x0, sp, #0x8; bl 2000 <g>; mov w0, #0x0; ret", None),),
                   root=("local", -8), frame=self.frame(-8))


class ReviewTest(BothTest):
    """The review's listings: what a pointer reaches is touched, or nothing is known of it. None of them is `never`."""

    def rows(self, rows, **more) -> None:
        for what, x86, text, expected in rows:
            with self.subTest(what):
                self.assertEqual(behind(x86, text, **more), expected)

    def test_a_call_of_ten_arguments(self) -> None:
        self.rows((
            ("arg9 int, arg10 pointer, callee known arity 10", False, "sub sp, sp, #0x20; mov w8, #0x5; str w8, [sp]; str x0, [sp, #8]; mov x0, #0x0; bl 2000 <g>; ret", None),
        ), frame=access.Frame({0: 0}, returns=0), entries=frozenset({0x2000}), arity={0x2000: 10})

    def test_an_authenticated_call(self) -> None:
        self.rows((
            ("blraa call", False, "mov x3, x0; blraa x8, x9; ret", None),
        ))

    def test_the_static_chain(self) -> None:
        self.rows((
            ("static chain r10, known arity", True, "mov %rdi,-0x8(%rsp); lea -0x8(%rsp),%r10; xor %edi,%edi; call 2000 <g>; ret", None),
        ), frame=access.Frame({0: 0}, returns=0), entries=frozenset({0x2000}), arity={0x2000: 0})

    def test_the_end_pointer_of_a_local_array(self) -> None:
        self.rows((
            ("end pointer of a local array", True, "mov %rdi,-0x10(%rsp); lea -0x8(%rsp),%rdi; call 3000 <g>; ret", None),
        ), frame=access.Frame({0: 0}, objects=((-40, -8),), returns=0))

    def test_a_local_is_followed_in_the_register_it_came_in(self) -> None:
        self.rows((
            ("LOCAL large frame: sub sp, sp, x12", False, "mov x12, #0x2050; sub sp, sp, x12; bl 3000 <g>; str x0, [sp, #0x2048]; ldr x0, [sp, #0x2048]; ldr w0, [x0, #8]; add sp, sp, x12; ret", None),
            ("LOCAL rsp realigned", True, "and $0xffffffffffffffe0,%rsp; call 3000 <g>; mov %rax,0x8(%rsp); mov 0x8(%rsp),%rax; mov 0x8(%rax),%eax; ret", None),
            ("LOCAL used from the register it came in", True, "call 3000 <g>; mov %rax,-0x8(%rsp); mov 0x8(%rax),%eax; ret", span((8, 4))),
            ("LOCAL same, a64", False, "sub sp, sp, #0x10; bl 3000 <g>; str x0, [sp, #8]; ldr w1, [x0, #8]; ret", span((8, 4))),
            ("LOCAL stored by a vector then reg use", True, "call 3000 <g>; movq %rax,%xmm0; movups %xmm0,-0x10(%rsp); mov 0x8(%rax),%eax; ret", None),
        ), root=("local", -8), frame=access.Frame({0: 0}, pointers=frozenset({-8}), objects=((-8, 0),), returns=0))

    def test_a_second_result_register(self) -> None:
        for returns, expected in ((2, None), (1, [])):
            self.check((("the second word of a struct", "mov %rsi,%rdx; ret", "ret", expected),), root=("parameter", 1),
                       frame=access.Frame({0: 0, 1: 1}, returns=returns))

    def test_each_listing(self) -> None:
        self.rows((
            ("arg9 int, arg10 pointer, extern callee", False, "sub sp, sp, #0x20; mov w8, #0x5; str w8, [sp]; str x0, [sp, #8]; mov x0, #0x0; bl 3000 <g>; ret", None),
            ("movl int then pointer on the stack", True, "sub $0x18,%rsp; movl $0x5,(%rsp); mov %rdi,0x8(%rsp); xor %edi,%edi; call 3000 <g>; ret", None),
            ("struct by value (movups) then pointer", True, "push %rdi; sub $0x10,%rsp; movdqu (%rsi),%xmm0; movups %xmm0,(%rsp); xor %edi,%edi; call 3000 <g>; ret", None),
            ("vector arg str q0 then pointer", False, "sub sp, sp, #0x20; str q0, [sp]; str x0, [sp, #16]; mov x0, #0x0; bl 3000 <g>; ret", None),
            ("movq store kills next slot", True, "mov %rdi,-0x8(%rsp); movq %xmm0,-0x10(%rsp); mov -0x8(%rsp),%rax; mov 0x8(%rax),%eax; ret", span((8, 4))),
            ("movd store kills next slot", True, "mov %rdi,-0x8(%rsp); movd %xmm0,-0x10(%rsp); mov -0x8(%rsp),%rax; mov 0x8(%rax),%eax; ret", span((8, 4))),
            ("st1 {v0.8b} kills next slot", False, "sub sp, sp, #0x20; str x0, [sp, #8]; st1 {v0.8b}, [sp]; ldr x1, [sp, #8]; ldr w0, [x1, #8]; ret", span((8, 4))),
            ("cpyfp source", False, "mov x3, x1; mov x4, x0; mov x2, #0x20; cpyfp [x3]!, [x4]!, x2!; ret", None),
            ("retaa returns x0", False, "retaa", None),
            ("hvc", False, "hvc #0x0; ret", None),
            ("sve ldr z0", False, "ldr z0, [x0]; ret", None),
            ("ld1w sve", False, "ld1w {z0.s}, p0/z, [x0]; ret", None),
            ("addr32", True, "mov (%edi),%eax; ret", None),
            ("loop", True, "mov $0x3,%ecx; mov (%rdi),%eax; add $0x4,%rdi; loop @1; ret", None),
            ("maskmovdqu", True, "maskmovdqu %xmm1,%xmm0; ret", None),
            ("vmaskmovdqu", True, "vmaskmovdqu %xmm1,%xmm0; ret", None),
            ("movdir64b", True, "movdir64b (%rsi),%rdi; ret", None),
            ("two dword copies of a pointer", True, "mov %rdi,-0x8(%rsp); mov -0x8(%rsp),%eax; mov -0x4(%rsp),%edx; mov %eax,-0x18(%rsp); mov %edx,-0x14(%rsp); mov -0x18(%rsp),%rax; mov (%rax),%eax; ret", None),
            ("4-byte split of the pointer passed", True, "mov %rdi,-0x8(%rsp); mov -0x8(%rsp),%eax; mov %eax,(%rsi); mov -0x4(%rsp),%eax; mov %eax,0x4(%rsi); ret", None),
            ("shld/shrd", True, "shrd $0x20,%rdi,%rax; shl $0x20,%rax; mov (%rax),%eax; ret", None),
            ("mulx", True, "mulx (%rdi),%rax,%rcx; ret", span((0, 8))),
            ("cmpxchg16b", True, "lock cmpxchg16b (%rdi); ret", None),
            ("ldp x,x of slots", False, "stp x0, x1, [sp, #-16]!; ldp x2, x3, [sp], #16; ldr w0, [x2, #8]; ret", span((8, 4))),
            ("ldr with sxtw index and base frame", False, "str x0, [sp, #-16]!; add x1, sp, #0x0; ldr x2, [x1, w3, sxtw #3]; ldr w0, [x2, #8]; ret", None),
            ("xzr dest cas", False, "casal x2, x3, [x0]; ret", span((0, 8))),
            ("dc zva", False, "dc zva, x0; ret", None),
            ("ldr literal-lane ld1", False, "ld1 {v0.s}[1], [x0]; ret", span((0, 4))),
            ("ld2", False, "ld2 {v0.4s, v1.4s}, [x0]; ret", span((0, 32))),
            ("ld1r post", False, "ld1r {v0.4s}, [x0], #4; ret", span((0, 4))),
            ("push/pop copy", True, "push %rdi; pop %rax; mov 0x8(%rax),%eax; ret", span((8, 4))),
            ("jrcxz", True, "jrcxz @2; mov (%rdi),%eax; ret", None),
            ("rep cmpsb", True, "repz cmpsb %es:(%rdi),%ds:(%rsi); ret", None),
            ("pushf", True, "pushf; mov 0x4(%rdi),%eax; popf; ret", None),
            ("enter", True, "enter $0x10,$0x0; mov %rdi,-0x8(%rbp); mov -0x8(%rbp),%rax; mov 0x8(%rax),%eax; leave; ret", None),
            ("vgather", True, "vpgatherdd %ymm1,(%rdi,%ymm2,4),%ymm0; ret", None),
            ("sub reg-reg alias of pointer diff", True, "mov %rsi,%rax; sub %rdi,%rax; mov (%rdi,%rax,1),%ecx; ret", None),
            ("neg twice", True, "neg %rdi; neg %rdi; mov (%rdi),%eax; ret", None),
            ("lea with 32bit", True, "lea 0x4(%rdi),%rax; movslq %esi,%rsi; mov (%rax,%rsi,4),%eax; ret", None),
            ("stxr", False, "ldxr w1, [x0]; stxr w2, w1, [x0]; ret", span((0, 4))),
            ("swp", False, "swpal w1, w2, [x0]; ret", span((0, 4))),
            ("eret/tbz", False, "tbnz w1, #0, @2; ret; ldr w0, [x0, #4]; ret", span((4, 4))),
        ), frame=access.Frame({0: 0}, returns=0))

    # Where gcc states a frame's size in a register: the 18 locals, and how many wrong members of each the review counted.
    LARGE = (
        ("O0_bzip2 bzopen_or_bzdopen fp", -5056, 29, "stp x29, x30, [sp, #-16]!; mov x13, #0x13f0; sub sp, sp, x13; str x0, [sp, #64]; ldr x0, [sp, #64]; bl 3000 <g>; mov x0, #0x0; ret", None),
        ("O0_linenoise linenoiseHistoryLoad fp", -4128, 29, "stp x29, x30, [sp, #-16]!; mov x13, #0x1030; sub sp, sp, x13; str x0, [sp, #32]; ldr x0, [sp, #32]; bl 3000 <g>; mov x0, #0x0; ret", None),
        ("O0_lz4 LZ4_compress_fast_extState ctx", -4872, 6, "mov x12, #0x1ab0; sub sp, sp, x12; str x0, [sp, #1960]; ldr x0, [sp, #1960]; bl 3000 <g>; mov x0, #0x0; ret", None),
        ("O0_lz4 LZ4_compress_fast_extState_fastReset ctx", -7336, 6, "mov x12, #0x2830; sub sp, sp, x12; str x0, [sp, #2952]; ldr x0, [sp, #2952]; bl 3000 <g>; mov x0, #0x0; ret", None),
        ("O0_lz4 LZ4_compress_fast_continue streamPtr", -7312, 6, "mov x12, #0x2800; sub sp, sp, x12; str x0, [sp, #2928]; ldr x0, [sp, #2928]; ldr x1, [x0, #16384]; ldr x0, [sp, #2928]; ldr x0, [x0, #16392]; mov x0, #0x0; ret", [(16384, 8), (16392, 8)]),
        ("O0_lz4 LZ4F_compressFrame cctxPtr", -16672, 37, "stp x29, x30, [sp, #-16]!; mov x13, #0x4160; sub sp, sp, x13; str x0, [sp, #80]; ldr x0, [sp, #80]; str x1, [x0, #200]; ldr x0, [sp, #80]; strh w1, [x0, #208]; mov x0, #0x0; ret", [(200, 8), (208, 2)]),
        ("O0_miniz mz_zip_writer_init_file_v2 pFile", -4152, 29, "stp x29, x30, [sp, #-16]!; mov x13, #0x1060; sub sp, sp, x13; str x0, [sp, #56]; ldr x0, [sp, #56]; bl 3000 <g>; mov x0, #0x0; ret", None),
        ("O0_sbase-cat cp d", -12488, 5, "stp x29, x30, [sp, #-16]!; mov x13, #0x30f0; sub sp, sp, x13; str x0, [sp, #56]; ldr x0, [sp, #56]; bl 3000 <g>; mov x0, #0x0; ret", None),
        ("O0_sbase-cut cp d", -12488, 5, "stp x29, x30, [sp, #-16]!; mov x13, #0x30f0; sub sp, sp, x13; str x0, [sp, #56]; ldr x0, [sp, #56]; bl 3000 <g>; mov x0, #0x0; ret", None),
        ("O0_sbase-od cp d", -12488, 5, "stp x29, x30, [sp, #-16]!; mov x13, #0x30f0; sub sp, sp, x13; str x0, [sp, #56]; ldr x0, [sp, #56]; bl 3000 <g>; mov x0, #0x0; ret", None),
        ("O0_sbase-sed cp d", -12488, 5, "stp x29, x30, [sp, #-16]!; mov x13, #0x30f0; sub sp, sp, x13; str x0, [sp, #56]; ldr x0, [sp, #56]; bl 3000 <g>; mov x0, #0x0; ret", None),
        ("O0_sbase-sort cp d", -12488, 5, "stp x29, x30, [sp, #-16]!; mov x13, #0x30f0; sub sp, sp, x13; str x0, [sp, #56]; ldr x0, [sp, #56]; bl 3000 <g>; mov x0, #0x0; ret", None),
        ("O0_sbase-tr cp d", -12488, 5, "stp x29, x30, [sp, #-16]!; mov x13, #0x30f0; sub sp, sp, x13; str x0, [sp, #56]; ldr x0, [sp, #56]; bl 3000 <g>; mov x0, #0x0; ret", None),
        ("O0_sbase-uniq cp d", -12488, 5, "stp x29, x30, [sp, #-16]!; mov x13, #0x30f0; sub sp, sp, x13; str x0, [sp, #56]; ldr x0, [sp, #56]; bl 3000 <g>; mov x0, #0x0; ret", None),
        ("O0_sbase-wc cp d", -12488, 5, "stp x29, x30, [sp, #-16]!; mov x13, #0x30f0; sub sp, sp, x13; str x0, [sp, #56]; ldr x0, [sp, #56]; bl 3000 <g>; mov x0, #0x0; ret", None),
        ("O0_sqlite idxFindIndexes pStmt", -8264, 5, "stp x29, x30, [sp, #-16]!; mov x13, #0x2060; sub sp, sp, x13; str x0, [sp, #40]; ldr x0, [sp, #40]; ldr x0, [x0, #8]; ldr x0, [sp, #40]; ldr x1, [x0, #24]; mov x0, #0x0; ret", [(8, 8), (24, 8)]),
        ("O0_sqlite idxFindIndexes pEntry", -8256, 5, "stp x29, x30, [sp, #-16]!; mov x13, #0x2060; sub sp, sp, x13; str x0, [sp, #48]; ldr x0, [sp, #48]; ldr x0, [x0]; ldr x0, [sp, #48]; ldr x0, [x0, #32]; mov x0, #0x0; ret", [(0, 8), (32, 8)]),
        ("O0_sqlite main pVfs", -4776, 22, "stp x29, x30, [sp, #-32]!; mov x13, #0x1310; sub sp, sp, x13; str x0, [sp, #136]; ldr x0, [sp, #136]; bl 3000 <g>; mov x0, #0x0; ret", None),
    )

    def test_a_local_of_a_frame_whose_size_a_register_states(self) -> None:
        self.assertEqual(sum(wrong for _, _, wrong, _, _ in self.LARGE), 214)
        for name, slot, _, text, touched in self.LARGE:
            lines = listing(text)
            frame = access.Frame({0: 0}, pointers=frozenset({slot}), objects=((slot, slot + 8),), returns=1)
            found = access.analyse(access.Code(False, lines), (range(START, START + 4 * len(lines)),), frame)
            with self.subTest(name):
                if touched is None:
                    self.assertIn(("local", slot), found.escaped)
                else:
                    self.assertNotIn(("local", slot), found.escaped)
                    self.assertEqual(found.touched["local", slot], {(at, at + size) for at, size in touched})


class FormsTest(BothTest):
    """Forms whose effect unicorn found to be another than ``decode.py`` stated (doc/adr-dwarf-truth.md)."""

    def test_an_eight_bit_product_or_quotient_leaves_rdx(self) -> None:
        for text in ("mul %cl", "imul %cl", "div %cl", "idiv %cl", "mulb (%rsi)", "divb (%rsi)"):
            with self.subTest(text):
                self.assertEqual(behind(True, f"mov %rdi,%rdx; {text}; mov 0x8(%rdx),%eax; ret"), span((8, 4)))

    def test_what_a_register_keeps_or_takes_a_part_of_is_not_forgotten(self) -> None:
        for text in ("mov %rdi,%rdx; mul %cx", "mov %rdi,%rdx; imul %cx", "mov %rdi,%rdx; cwtd", "mov %rdi,%rdx; bsf %ecx,%edx",
                     "mov %rdi,%rdx; bsr %rcx,%rdx", "mov %rdi,%rdx; lea 0x10(%rip),%dx", "xor %edx,%edx; bts %rdi,%rdx",
                     "xor %edx,%edx; btc %rdi,%rdx", "bts %rdi,(%rsi)", "mov %rdi,%rax; cpuid"):
            with self.subTest(text):
                self.assertIsNone(behind(True, f"{text}; mov 0x8(%rdx),%eax; ret"))

    def test_what_an_instruction_reads_unnamed_is_used(self) -> None:
        for text in ("mov %rdi,%rax; mul %cl", "mov %rdi,%rdx; xor %eax,%eax; div %rcx"):
            with self.subTest(text):
                self.assertIsNone(behind(True, f"{text}; mov 0x8(%rax),%eax; ret"))
        self.assertIsNone(behind(True, "mov %rsi,%rcx; rep stos %al,%es:(%rdi); xor %eax,%eax; ret", ("parameter", 1)))

    def test_a_register_added_to_itself_and_exchanged_holds_the_sum(self) -> None:
        self.assertIsNone(self.after("mov $0x2,%eax", "xadd %rax,%rax").numbers.get("rax"))

    def test_a_repeated_store_uses_the_count_up(self) -> None:
        self.assertEqual(self.after("mov $0x2,%ecx", "rep stos %al,%es:(%rdi)").numbers, {"rcx": 0})
        self.assertEqual(self.after("mov $0x2,%ecx", "repz cmpsb %es:(%rdi),%ds:(%rsi)").numbers, {})

    def test_a_jump_through_memory_loads_its_target(self) -> None:
        self.assertEqual(self.after("jmp *0x10(%rdi)").found.touched, {POINTER: {(16, 24)}})

    def test_aarch64_numbers_hold_their_value(self) -> None:
        for text, value in (("mov x1, #0xffffffffffffffff", -1), ("movn x1, #0xf", -16), ("movn w1, #0xf", 0xFFFFFFF0),
                            ("movn x1, #0x1, lsl #16", ~0x10000)):
            with self.subTest(text):
                self.assertEqual(self.after(text, x86=False).numbers, {"x1": value})
        self.assertEqual(self.after("mov x1, #0x0", "movk x1, #0xffff, lsl #48", x86=False).numbers, {"x1": -(1 << 48)})

    def test_a_call_writes_the_link_register(self) -> None:
        for text in ("bl 40", "blr x3"):
            with self.subTest(text):
                machine = access.Machine(access.Frame({0: 0}, returns=0), access.Code(False, [], {}, frozenset({0x40})))
                machine.regs, machine.slots, machine.numbers = machine.entry()
                machine.step("mov", "x30, x0")
                machine.step(*text.split(None, 1))
                self.assertFalse(machine.regs.get("x30"))

    def test_an_exclusive_store_that_may_fail_keeps_the_slot(self) -> None:
        for text in ("stxr wzr, x1, [sp]", "stlxr w3, x1, [sp]"):
            with self.subTest(text):
                self.assertIn((POINTER, 0), self.after("str x0, [sp]", text, x86=False).slots[0][1])

    def after(self, *texts: str, x86: bool = True) -> access.Machine:
        machine = access.Machine(access.Frame({0: 0}, returns=0), access.Code(x86, [], {}))
        machine.regs, machine.slots, machine.numbers = machine.entry()
        for text in texts:
            machine.step(*(*text.split(None, 1), "")[:2])
        return machine

    def test_what_the_machine_refuses_or_unicorn_cannot_run_is_not_stated(self) -> None:
        for rules, texts in (
                (decode.X86, ("syscall", "vmovdqa %xmm0,%xmm1", "vpaddd %ymm0,%ymm1,%ymm2", "vzeroupper", "sha256rnds2 %xmm0,%xmm1,%xmm2",
                              "gf2p8mulb %xmm0,%xmm1", "cmpps $0x10,%xmm0,%xmm1", "imul %rax,%rcx,%rdx", "bextr $0x5,%rax,%rcx",
                              "lock add (%rcx),%eax", "lock mov %eax,(%rcx)", "rep add %eax,(%rcx)", "rdtsc", "call *%dx",
                              "rep lods %ds:(%rsi),%al")),
                (decode.AARCH64, ("svc #0x0", "ldp x1, x1, [x2]", "mrs x1, cntvct_el0", "b.al 40", "usdot v0.4s, v1.16b, v2.16b",
                                  "fcvtzs d0, s1", "scvtf d0, s1", "fcvtn v0.8b, v1.4h, v2.4h", "ldtp x3, x4, [x1]", "stlp x3, x4, [x1]",
                                  "stlur d0, [x1]", "stlr w3, [x1, #-4]!", "ldr x1, [x1], #8", "stxr w3, w3, [x1]", "stxr w3, x4, [x3]"))):
            for text in texts:
                with self.subTest(text), self.assertRaises(decode.Unread):
                    mnemonic, operands = (*text.split(None, 1), "")[:2]
                    rules.flow(mnemonic, operands)
                    rules.effects(mnemonic, operands)

    def test_a_system_call_ends_the_proof(self) -> None:
        self.assertIsNone(behind(False, "mov x9, x0; mov x0, #0x1; svc #0x0; mov w0, #0x0; ret"))
        self.assertIsNone(behind(True, "mov %rdi,%r9; xor %edi,%edi; syscall; xor %eax,%eax; ret"))

    def test_a_signature_changes_the_link_register(self) -> None:
        for text in ("paciasp", "autiasp", "pacibsp", "autibsp"):
            with self.subTest(text):
                self.assertEqual(self.after("mov x30, x0", text, x86=False).regs["x30"], frozenset({(POINTER, None)}))

    def test_an_addition_that_sets_the_flags_uses_an_address_the_code_forms(self) -> None:
        for text in ("adds x2, x1, #0x8", "subs x2, x1, x3"):
            with self.subTest(text):
                self.assertTrue(self.after("adr x1, 100", text, x86=False).found.used)
        self.assertFalse(self.after("adr x1, 100", "add x2, x1, #0x8", x86=False).found.used)


class ClosedListTest(BothTest):
    """What ``decode.py`` does not state ends the proof, and what it states is stated with its width."""

    def test_an_instruction_of_no_row_ends_the_proof_of_every_pointer(self) -> None:
        for x86, texts in ((True, ("frobnicate; ret", "frobnicate %rax; ret", "vfrob %ymm0,%ymm1; ret", "mov %cr0,%rax; ret", "add %rax; ret",
                                   "mov %al,%eax; ret", "addq %eax,%ecx; ret", "mov (%rax),(%rcx); ret", "ljmp *(%rax)", "jmp *%rax", "iretq",
                                   "xbegin @0; ret", "movups %rax; ret", "fxsave (%rax); ret", "lea (%rax),(%rcx); ret", "mov 0x8(%eax),%ecx; ret",
                                   "rep mov %eax,%ecx; ret", "ret $0x8", "jne (%rax); ret", "je out; ret")),
                           (False, ("frobnicate; ret", "frobnicate x1, x2; ret", "ldr z0, [x1]; ret", "add x1, x2; ret", "add z0.s, z1.s, z2.s; ret",
                                    "ldr x1, [w2]; ret", "ldr x1, 5000 <g>; ret", "braa x1, x2", "br x1", "eret", "retab", "ldr s0, [x1, z2.s]; ret",
                                    "ldp x1, s2, [x3]; ret", "mov p0.b, p1.b; ret", "ld1 {z0.s}, p0/z, [x1]; ret", "pacda x1, x2; ret",
                                    "ldr x1, [x2], x3, x4; ret", "csel x1, x2, x3; ret", "cbz x2, out; ret", "ret x5"))):
            self.assertEqual(behind(x86, "nop; ret", frame=access.Frame({0: 0}, returns=0)), [])
            for text in texts:
                with self.subTest(text, x86=x86):
                    self.assertIsNone(behind(x86, text, ("parameter", 1), access.Frame({1: 1}, returns=0)))

    def test_a_stack_pointer_of_no_known_offset_ends_the_proof(self) -> None:
        self.check((
            ("moved by a register the code put no number in", "sub %rsi,%rsp; ret", "sub sp, sp, x1; ret", None),
            ("aligned", "and $0xfffffffffffffff0,%rsp; ret", "and sp, x9, #0xfffffffffffffff0; ret", None),
            ("two of them at a join", "test %esi,%esi; je @3; push %rax; ret", "cbz w1, @2; sub sp, sp, #0x10; ret", None),
        ), frame=access.Frame({0: 0}, returns=0))

    def test_a_number_a_register_holds_is_added_as_it_is(self) -> None:
        frame = access.Frame({0: 0}, returns=0)
        for text, expected in (
                ("mov x9, #0x18; add x0, x0, x9; ldr w1, [x0]; ret", span((24, 4))),
                ("add x0, x0, #0x20; mov x9, #0x18; sub x0, x0, x9; ldr w1, [x0]; ret", span((8, 4))),
                ("mov x9, #0x8; movk x9, #0x1, lsl #16; add x9, x0, x9; sub x9, x9, #0x10, lsl #12; ldr w1, [x9]; ret", span((8, 4))),
                ("mov x9, #0x8; cbz w1, @3; mov x9, #0x10; add x0, x0, x9; ldr w1, [x0]; ret", None),
                ("mov x9, #0x8; bl 2000 <g>; add x0, x0, x9; ldr w1, [x0]; ret", None)):
            with self.subTest(text):
                self.assertEqual(behind(False, text, frame=frame, entries=frozenset({0x2000}), arity={0x2000: 0}), expected)

    def test_a_store_overwrites_its_own_bytes_alone(self) -> None:
        # The pointer lies at -8; each store ends at or below it, and the load that follows still takes it.
        load, arm = "; mov -0x8(%rsp),%rax; mov 0x8(%rax),%ecx; ret", "; ldr x1, [sp, #24]; ldr w2, [x1, #8]; ret"
        for x86, held, stores in (
                (True, "mov %rdi,-0x8(%rsp); ", ("movb $0x0,-0x9(%rsp)", "movw $0x0,-0xa(%rsp)", "movl $0x0,-0xc(%rsp)", "movq $0x0,-0x10(%rsp)",
                                                 "movss %xmm0,-0xc(%rsp)", "movsd %xmm0,-0x10(%rsp)", "movdqa %xmm0,-0x18(%rsp)",
                                                 "movdqu %xmm0,-0x18(%rsp)",
                                                 "pextrw $0x1,%xmm0,-0xa(%rsp)", "fstps -0xc(%rsp)", "fstpl -0x10(%rsp)", "fstpt -0x12(%rsp)",
                                                 "sete -0x9(%rsp)", "movhps %xmm0,-0x10(%rsp)")),
                (False, "sub sp, sp, #0x20; str x0, [sp, #24]; ", (
                    "strb w1, [sp, #23]", "strh w1, [sp, #22]", "str w1, [sp, #20]", "str x1, [sp, #16]", "str q0, [sp, #8]", "str d0, [sp, #16]",
                    "stp w1, w2, [sp, #16]", "stp x1, x2, [sp, #8]", "st1 {v0.8b, v1.8b, v2.8b}, [sp]", "st1 {v0.s}[1], [sp]", "stur s0, [sp, #20]"))):
            for store in stores:
                with self.subTest(store):
                    self.assertEqual(behind(x86, held + store + (load if x86 else arm), frame=access.Frame({0: 0}, returns=0)), span((8, 4)))

    def test_a_store_over_a_part_of_a_pointer_leaves_a_part_of_it(self) -> None:
        for x86, text in ((True, "mov %rdi,-0x8(%rsp); movl $0x0,-0x8(%rsp); mov -0x4(%rsp),%eax; mov %eax,(%rsi); ret"),
                          (True, "mov %rdi,-0x8(%rsp); movl $0x0,-0x4(%rsp); mov -0x8(%rsp),%rax; mov (%rax),%ecx; ret"),
                          (False, "sub sp, sp, #0x20; str x0, [sp, #24]; str wzr, [sp, #24]; ldr w2, [sp, #28]; str w2, [x1]; ret"),
                          (False, "sub sp, sp, #0x20; str x0, [sp, #24]; str xzr, [sp, #20]; ldr w2, [sp, #28]; str w2, [x1]; ret")):
            with self.subTest(text):
                self.assertIsNone(behind(x86, text, frame=access.Frame({0: 0}, returns=0)))

    def test_half_a_pointer_is_never_the_whole_of_it(self) -> None:
        self.check((
            ("four bytes loaded", "mov %rdi,-0x8(%rsp); mov -0x8(%rsp),%eax; mov 0x8(%rax),%ecx; ret",
             "sub sp, sp, #0x20; str x0, [sp, #24]; ldr w1, [sp, #24]; ldr w2, [x1, #8]; ret", None),
            ("four bytes stored on one path", "test %esi,%esi; je @4; mov %rdi,-0x8(%rsp); jmp @5; mov %edi,-0x8(%rsp); mov -0x8(%rsp),%rax; "
             "mov 0x8(%rax),%ecx; ret", "sub sp, sp, #0x20; cbz w1, @4; str x0, [sp, #24]; b @5; str w0, [sp, #24]; ldr x1, [sp, #24]; "
             "ldr w2, [x1, #8]; ret", None),
        ), frame=access.Frame({0: 0}, returns=0))

    def test_an_address_in_another_segment_is_not_known(self) -> None:
        self.assertIsNone(behind(True, "mov %fs:0x8(%rdi),%eax; ret", frame=access.Frame({0: 0}, returns=0)))
        self.assertEqual(behind(True, "mov %fs:0x28,%rax; mov 0x8(%rdi),%eax; ret", frame=access.Frame({0: 0}, returns=0)), span((8, 4)))

    def test_a_load_of_less_than_a_pointer_takes_a_part_of_it(self) -> None:
        machine = access.Machine(access.Frame({0: 0}, returns=1), access.Code(True, []))
        slot = frozenset({(access.FRAME, -8)})
        machine.store(slot, 8, frozenset({(("parameter", 0), 0)}))
        self.assertEqual(machine.load(slot, 8), {(("parameter", 0), 0)})
        self.assertEqual(machine.load(slot, 4), {(("parameter", 0), None)})

    def test_a_widening_vector_load_reads_half_or_less(self) -> None:
        for text, touched in (("pmovzxbw (%rdi),%xmm0", 8), ("pmovzxbd (%rdi),%xmm0", 4),
                              ("cvtps2pd (%rdi),%xmm0", 8), ("movddup (%rdi),%xmm0", 8)):
            with self.subTest(text):
                self.assertEqual(behind(True, text + "; ret", frame=access.Frame({0: 0}, returns=0)), span((0, touched)))

    def test_an_insert_keeps_the_rest_of_its_register(self) -> None:
        self.assertIsNone(behind(False, "bfi x0, x1, #0, #4; str x0, [x2]; ret", frame=access.Frame({0: 0}, returns=0)))

    def test_an_exchange_gives_the_register_what_the_slot_held(self) -> None:
        for text in ("mov %rdi,-0x8(%rsp); xchg %rsi,-0x8(%rsp); mov 0x8(%rsi),%eax; ret",
                     "xor %esi,%esi; xchg %rsi,%rdi; mov 0x8(%rsi),%eax; ret"):
            with self.subTest(text):
                self.assertEqual(behind(True, text, frame=access.Frame({0: 0}, returns=0)), span((8, 4)))

    def test_a_displacement_of_64_bits_is_signed(self) -> None:
        text = "lea 0x10(%rdi),%rax; mov 0xfffffffffffffff8(%rax),%ecx; ret"
        self.assertEqual(behind(True, text, frame=access.Frame({0: 0}, returns=0)), span((8, 4)))

    def test_a_slot_two_paths_fill_holds_either_pointer(self) -> None:
        for root in (("parameter", 0), ("parameter", 1)):
            self.check((("each path its own", "test %edx,%edx; je @4; mov %rdi,-0x8(%rsp); jmp @5; mov %rsi,-0x8(%rsp); mov -0x8(%rsp),%rax; "
                         "mov 0x8(%rax),%ecx; ret", "sub sp, sp, #0x20; cbz w2, @4; str x0, [sp, #24]; b @5; str x1, [sp, #24]; "
                         "ldr x3, [sp, #24]; ldr w4, [x3, #8]; ret", span((8, 4))),), root=root, frame=access.Frame({0: 0, 1: 1}, returns=0))

    def test_a_store_that_may_not_happen_overwrites_nothing(self) -> None:
        self.check((("a compare and exchange", "mov %rdi,-0x8(%rsp); lock cmpxchg %rcx,-0x8(%rsp); mov -0x8(%rsp),%rdx; mov 0x8(%rdx),%edx; ret",
                     None, None),
                    ("a store exclusive", None,
                     "sub sp, sp, #0x20; str x0, [sp, #24]; add x9, sp, #0x18; stxr w3, x2, [x9]; ldr x1, [sp, #24]; ldr w2, [x1, #8]; ret",
                     span((8, 4))),
                    ("one of two places", "mov %rdi,-0x8(%rsp); lea -0x8(%rsp),%rax; lea -0x18(%rsp),%rcx; test %esi,%esi; cmove %rcx,%rax; "
                     "movq $0x0,(%rax); mov -0x8(%rsp),%rdx; mov 0x8(%rdx),%ecx; ret",
                     "sub sp, sp, #0x20; str x0, [sp, #24]; add x9, sp, #0x18; add x10, sp, #0x8; cmp w1, #0x0; csel x9, x9, x10, eq; "
                     "str xzr, [x9]; ldr x1, [sp, #24]; ldr w2, [x1, #8]; ret", span((8, 4))),
                    ), frame=access.Frame({0: 0}, returns=0))

    def test_an_address_between_two_objects_reaches_both(self) -> None:
        frame = access.Frame({0: 0}, objects=((-32, -16), (-16, -8)), returns=0)
        self.check((("one past the first", "mov %rdi,-0x18(%rsp); lea -0x10(%rsp),%rdi; sub $0x20,%rsp; call 2000 <g>; ret",
                     "sub sp, sp, #0x20; str x0, [sp, #8]; add x0, sp, #0x10; bl 2000 <g>; ret", None),),
                   frame=frame, entries=frozenset({0x2000}), arity={0x2000: 1})

    def test_a_local_given_a_value_of_no_known_origin_is_not_followed(self) -> None:
        frame = access.Frame({0: 0}, pointers=frozenset({-8}), objects=((-8, 0),), returns=0)
        self.check((("a register nothing was put in", "mov %rax,-0x8(%rsp); mov 0x8(%rax),%ecx; ret",
                     "sub sp, sp, #0x10; str x9, [sp, #8]; ldr w1, [x9, #8]; ret", None),), root=("local", -8), frame=frame)

    def test_a_local_whose_value_may_be_another_s_is_not_followed(self) -> None:
        frame = access.Frame({0: 0, 1: 1}, pointers=frozenset({-8}), objects=((-8, 0),), returns=0)
        load, arm = "; mov 0x8(%rax),%ecx; ret", "; ldr w1, [x9, #8]; ret"
        more = {"root": ("local", -8), "frame": frame, "entries": frozenset({0x2000}), "arity": {0x2000: 1}}
        self.check((
            ("by way of a slot of no name", "call 3000 <g>; mov %rax,-0x18(%rsp); mov -0x18(%rsp),%rcx; mov %rcx,-0x8(%rsp)" + load,
             "sub sp, sp, #0x20; bl 3000 <g>; mov x9, x0; str x0, [sp, #8]; ldr x3, [sp, #8]; str x3, [sp, #24]" + arm, None),
            ("kept in such a slot too", "call 3000 <g>; mov %rax,-0x18(%rsp); mov %rax,-0x8(%rsp); mov -0x18(%rsp),%rcx; mov 0x8(%rcx),%edx; ret",
             "sub sp, sp, #0x20; bl 3000 <g>; str x0, [sp, #8]; str x0, [sp, #24]; ldr x9, [sp, #8]" + arm, None),
            ("a parameter's or another", "mov (%rsi),%rax; cmove %rdi,%rax; mov %rax,-0x18(%rsp); mov -0x18(%rsp),%rcx; mov %rcx,-0x8(%rsp)" + load,
             "sub sp, sp, #0x20; ldr x9, [x1]; csel x9, x9, x0, eq; str x9, [sp, #8]; ldr x3, [sp, #8]; str x3, [sp, #24]" + arm, None),
            ("a slot one path fills", "test %esi,%esi; je @3; mov %rdi,-0x18(%rsp); mov -0x18(%rsp),%rax; mov %rax,-0x8(%rsp)" + load,
             "sub sp, sp, #0x20; cbz w1, @3; str x0, [sp, #8]; ldr x9, [sp, #8]; str x9, [sp, #24]" + arm, None),
        ), **more)
        # Eight origins in one register: each may lie in the local, which was given the first of them.
        text = ("mov (%rdi),%rax; mov %rax,-0x8(%rsp); mov %rax,%rcx; "
                + "; ".join(f"test %esi,%esi; je @{6 + 3 * i}; mov (%rdi),%rcx" for i in range(8)) + "; mov 0x8(%rcx),%edx; ret")
        self.assertIsNone(behind(True, text, **more))
        # The first parameter is passed on, then either parameter is the local's.
        text = ("mov %rdi,%rbx; mov %rsi,%r12; call 2000 <g>; test %ebp,%ebp; je @6; mov %rbx,%r12; mov %r12,-0x8(%rsp); mov 0x8(%r12),%ecx; ret")
        self.assertIsNone(behind(True, text, **more))

    def test_an_address_moved_by_an_unknown_amount_reaches_all_but_the_slots_that_lie_alone(self) -> None:
        texts = ("mov %rdi,-0x8(%rsp); lea -0x20(%rsp,%rsi,8),%rdi; sub $0x20,%rsp; call 2000 <g>; ret",
                 "sub sp, sp, #0x20; str x0, [sp, #24]; add x2, sp, #0x0; add x0, x2, x1; bl 2000 <g>; ret")
        own = ("mov %rdi,-0x8(%rsp); lea -0x8(%rsp,%rsi,8),%rdi; sub $0x20,%rsp; call 2000 <g>; ret",
               "sub sp, sp, #0x20; str x0, [sp, #24]; add x2, sp, #0x18; add x0, x2, x1; bl 2000 <g>; ret")
        read = ("mov -0x20(%rsp,%rsi,8),%rax; mov 0x8(%rax),%ecx; ret",
                "sub sp, sp, #0x20; add x2, sp, #0x0; ldr x3, [x2, x1, lsl #3]; ldr w4, [x3, #8]; ret")
        for alone, passed, loaded in ((frozenset({-8}), [], []), (frozenset(), None, None)):
            frame = access.Frame({}, pointers=frozenset({-8}), objects=((-32, -8), (-8, 0)), returns=0, alone=alone)
            self.check((("an array's", *texts, passed), ("its own", *own, None), ("loaded from the array", *read, loaded)),
                       root=("local", -8), frame=frame, entries=frozenset({0x2000}), arity={0x2000: 1})

    def test_whatever_lies_in_the_outgoing_area_is_passed_on(self) -> None:
        # The callee's prototype is not known, or it takes arguments on the stack; one of few arguments reads no stack.
        texts = ("mov %rdi,-0x8(%rsp); sub $0x20,%rsp; mov $0x1,%edi; call 2000 <g>; ret",
                 "sub sp, sp, #0x20; str x0, [sp, #24]; mov w0, #0x1; bl 2000 <g>; ret")
        more = {"frame": access.Frame({0: 0}, returns=0), "entries": frozenset({0x2000})}
        for arity, expected in (({}, None), ({0x2000: 9}, None), ({0x2000: 1}, [])):
            self.check((("a pointer three words up", *texts, expected),), arity=arity, **more)
        named = access.Frame({0: 0}, returns=0, objects=((-0x20, -0x10),))
        self.check((("above a named object of the frame", *texts, []),), **{**more, "frame": named})


class AnchorTest(unittest.TestCase):
    """AArch64: an object whose address only leads to others is no reference (ruling 2026-12-31, D924)."""

    # Three objects of 16 bytes side by side, and nothing known after them.
    OBJECTS = [truths.Global(name, 0x5000 + 16 * index, 16) for index, name in enumerate(("anchor", "other", "last"))]
    BASE = "adrp x1, 5000 <anchor>; add x1, x1, #0x0; "

    def anchors(self, text: str) -> list[str]:
        lines = listing(text)
        found = access.analyse(access.Code(False, lines, entries=frozenset({0x2000})), (range(START, START + 4 * len(lines)),),
                               access.Frame({0: 0}, returns=1))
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
                           ("a jump the analysis cannot follow", "ldr w0, [x1, #16]; br x0"),
                           *((use, f"ldr w2, [x1, #16]; {use}; ret") for use in (
                               "subs xzr, x1, x4", "sub x5, x4, x1", "cmp w1, w4", "cbz x1, @0", "cbnz x1, @0", "tbz w1, #0, @0", "tst x1, #0x7",
                               "ccmp x1, x4, #0x0, eq", "pacda x1, x3", "madd x5, x1, x3, x4", "orr x5, x1, x4", "mov w5, w1", "fmov d0, x1",
                               "ins v0.d[1], x1", "dup v0.2d, x1", "csel x5, x1, x4, eq; ldr w6, [x5]", "str x1, [sp, #-16]!; bl 2000 <g>",
                               "ldp q0, q1, [x1]", "neg x5, x1", "bfi x5, x1, #3, #4")),
                           ("the ninth argument after a word", "sub sp, sp, #0x20; ldr w2, [x1, #16]; mov w8, #0x5; str w8, [sp]; "
                            "str x1, [sp, #8]; mov x1, #0x0; bl 3000 <g>; ret"),
                           ("returned from an authenticated call", "ldr w2, [x1, #16]; blraa x8, x9; ret")):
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

    def test_the_frame_the_proof_is_told(self) -> None:
        # `T f(struct s *p, long n) { struct s *q; char b[24]; struct s *r; }`, r in the last bytes of b.
        pointer, long = (c_types.parse_type(text) for text in ("struct s*", "int64_t"))
        sizes = {1: 8, 2: 8, 3: 24}

        def frame(ret, inlined: bool = False) -> access.Frame:
            fn = truths.Function(name="f", entry=0, size=1, unit="", decl_line=0, ret=ret, ret_offset=None, params=[pointer, long],
                                 param_offsets=[1, 2], variadic=False, homes={0: -8, 1: -16}, inlined=inlined, locals=[
                                     truths.Local("q", pointer, 1, -24), truths.Local("b", None, 3, -56), truths.Local("r", pointer, 1, -40),
                                     truths.Local("z", None, 4, -64)])
            with mock.patch.object(truths.access, "analyse", return_value=None) as asked, \
                    mock.patch.object(truths.source_verdict, "pointed_struct", side_effect=lambda _, at: 9 if at == 1 else None), \
                    mock.patch.object(truths.source_verdict, "stated_size", side_effect=lambda _, at: sizes.get(at)):
                truths.follow(None, fn, (), access.Code(True, []))
            return asked.call_args.args[2]
        told = frame(c_types.parse_type("void"))
        self.assertEqual((told.places, told.returns), ({0: 0, 1: 1}, 0))
        self.assertEqual(told.pointers, {-8, -24, -40})  # n's slot holds no pointer
        self.assertEqual(set(told.objects), {(-24, -16), (-56, -32), (-40, -32), (-64, -63), (-8, 0), (-16, -8)})
        self.assertEqual(told.alone, {-8, -24})  # r shares its bytes with b
        self.assertEqual(frame(None, inlined=True).alone, frozenset())
        for ret, registers in (("int32_t", 1), ("struct s*", 1), ("struct s", 2), ("__int128", 2), (None, 2)):
            with self.subTest(ret):
                self.assertEqual(frame(c_types.parse_type(ret) if ret else None).returns, registers)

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
