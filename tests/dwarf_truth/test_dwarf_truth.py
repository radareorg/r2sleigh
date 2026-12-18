"""The DWARF-truth harness's own tests: the shape counter, r2s's struct layouts, slot names and the ratchet.

They run no compiler and no r2s (doc/adr-dwarf-truth.md, "Validation").
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import grade  # noqa: E402
import source  # noqa: E402
from truth import c_types  # noqa: E402

PREPROCESSED = '''# 1 "t.c"
struct pt { int x; long y; };
int g;
static int (*hook)(int) = 0;
long sum(struct pt *p, int n) {
    long s = 0;
    for (int i = 0; i < n; i++) { s += p[i].y; }
    do { s--; } while (s > 9);
    return s;
}
int classify(int c) { switch (c) { case 1: return 10; case 2: { return "while"[0]; } default: return 0; } }
int proto(int);
int main(void) { /* for while */ return classify(1); }
'''


class ShapeTest(unittest.TestCase):
    def test_counts_each_definition_and_skips_declarations(self) -> None:
        shapes = {s.name: s for s in source.functions(PREPROCESSED)}
        self.assertEqual(sorted(shapes), ["classify", "main", "sum"])
        self.assertEqual((shapes["sum"].loops, shapes["sum"].switches, shapes["sum"].cases), (2, 0, 0))
        self.assertEqual((shapes["classify"].loops, shapes["classify"].switches, shapes["classify"].cases), (0, 1, 2))
        # A keyword inside a string or a comment is no control.
        self.assertEqual(shapes["main"].loops, 0)

    def test_line_markers_place_a_definition_at_its_source_line(self) -> None:
        text = '# 40 "a.c"\nint f(void)\n{ return 0; }\n'
        (shape,) = source.functions(text)
        self.assertEqual((shape.file, shape.line), ("a.c", 40))

    def test_shape_of_reads_the_named_definition_in_rendered_c(self) -> None:
        code = "static int helper(void) { while (1) {} }\nint fcn_10(int a)\n{\n    switch (a) { case 0: break; }\n}\n"
        shape = source.shape_of(code, "fcn_10")
        self.assertEqual((shape.loops, shape.switches, shape.cases), (0, 1, 1))


class LayoutTest(unittest.TestCase):
    def test_members_are_laid_out_naturally_and_padding_states_nothing(self) -> None:
        code = "struct fcn_1_arg0 {\n    uint32_t f_0;\n    uint8_t _pad_4[4];\n    uint64_t f_8;\n};\n"
        layout = grade.layouts(code)["fcn_1_arg0"]
        self.assertEqual([(offset, size) for offset, size, _ in layout], [(0, 4), (8, 8)])
        self.assertEqual(c_types.spell(layout[1][2]), "uint64_t")

    def test_a_struct_with_an_unreadable_member_has_no_layout(self) -> None:
        self.assertEqual(grade.layouts("struct s {\n    int (*f)(int);\n};\n"), {})


class SlotTest(unittest.TestCase):
    def test_frame_object_names_and_stated_locations_give_entry_offsets(self) -> None:
        self.assertEqual(grade.slot_of("stack_m20_1", "carrier"), -20)
        self.assertEqual(grade.slot_of("stack_p8", "carrier"), 8)
        self.assertEqual(grade.slot_of("x", "stack:-0x18"), -24)
        self.assertIsNone(grade.slot_of("rax_2", "carrier"))


def cell(correct: int, silent: int, marked: int = 0, missing: int = 0) -> dict:
    return {"facts": {"signature.return": {"correct": correct, "marked": marked, "silently_wrong": silent,
                                           "missing": missing}}}


class RatchetTest(unittest.TestCase):
    def baseline(self) -> dict:
        return {"cells": {"x86-64/O0/p": cell(5, 2)["facts"]}}

    def test_fewer_correct_or_more_silent_is_a_regression(self) -> None:
        regressions, _ = grade.compare(self.baseline(), {"x86-64/O0/p": cell(4, 3, marked=1)})
        self.assertEqual(len(regressions), 2)

    def test_a_marked_error_trading_a_silent_one_is_a_gain(self) -> None:
        regressions, gains = grade.compare(self.baseline(), {"x86-64/O0/p": cell(5, 1, marked=1)})
        self.assertEqual((regressions, len(gains)), ([], 1))

    def test_a_changed_fact_count_is_the_truth_moving_not_the_engine(self) -> None:
        self.assertEqual(grade.truth_moved(self.baseline(), {"x86-64/O0/p": cell(5, 2)}), [])
        self.assertEqual(len(grade.truth_moved(self.baseline(), {"x86-64/O0/p": cell(5, 2, missing=1)})), 1)

    def test_rollups_sum_each_axis_of_the_cell_key(self) -> None:
        by = grade.rollups({"x86-64/O0/p": cell(5, 2), "aarch64/O0/p": cell(1, 1), "x86-64/O2/q": cell(3, 0)})
        self.assertEqual(by["target"]["x86-64"]["correct"], 8)
        self.assertEqual(by["opt"]["O0"]["silently_wrong"], 3)
        self.assertEqual(sorted(by["program"]), ["p", "q"])


class VerdictTest(unittest.TestCase):
    def test_types_are_judged_as_source_gold_judges_them(self) -> None:
        int32 = c_types.parse_type("int32_t")
        self.assertEqual(grade.judge_type("c", "f", int32, int32, False).verdict, "correct")
        self.assertEqual(grade.judge_type("c", "f", int32, c_types.parse_type("uint64_t"), False).verdict,
                         "silently_wrong")
        self.assertEqual(grade.judge_type("c", "f", int32, c_types.parse_type("uint64_t"), True).verdict, "marked")
        self.assertEqual(grade.judge_type("c", "f", int32, c_types.parse_type("r2sleigh_word_u32"), False).verdict,
                         "marked")
        self.assertEqual(grade.judge_type("c", "f", int32, None, False).verdict, "missing")


if __name__ == "__main__":
    unittest.main()
