#!/usr/bin/env python3
"""Unit tests for the casts-per-line counter (D779 S0). Pure Python."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import casts  # noqa: E402


class Count(unittest.TestCase):
    def test_a_chain_of_casts_counts_once(self) -> None:
        line = "    rax_2 = (uint64_t)(uint32_t)open(arg0, (int32_t)-1);"
        self.assertEqual(casts.count(line), (2, 1))

    def test_a_call_or_a_group_is_no_cast(self) -> None:
        self.assertEqual(casts.count("x = f(size_t) + (a)(b) + g(uint8_t)x;"), (0, 1))

    def test_pointers_tags_and_carriers_are_types(self) -> None:
        line = "p = (const char *)q + (struct s*)r + (r2sleigh_word_u64)s + (double)t;"
        self.assertEqual(casts.count(line), (4, 1))

    def test_every_line_is_a_line(self) -> None:
        self.assertEqual(casts.count("{\n\n    return (uint8_t)x;\n}\n"), (1, 4))


class Read(unittest.TestCase):
    def test_a_census_run_is_read_whole_and_an_r2r_file_by_its_pdd(self) -> None:
        body = "uint8_t f(void)\n{\n    return (uint8_t)x;\n}\n"
        with tempfile.TemporaryDirectory() as root:
            run = pathlib.Path(root, "bin.txt")
            run.write_text(f"== 0x1000\n{body}== 0x2000\n{body}")
            golden = pathlib.Path(root, "bin")
            golden.write_text(f"NAME=f\nFILE=x\nCMDS=aa; pdd @ 0x1000\nEXPECT=<<EOF\n{body}EOF\nRUN\n"
                              f"NAME=g\nFILE=x\nCMDS=pddj @ 0x1000\nEXPECT=<<EOF\n(uint8_t)x\nEOF\nRUN\n")
            self.assertEqual([casts.count(b) for b in casts.renderings(run)], [(2, 10)])
            self.assertEqual([casts.count(b) for b in casts.renderings(golden)], [(1, 4)])


    def test_an_r2r_files_heredoc_commands_and_any_key_order_are_read(self) -> None:
        # tests/db/README.md: CMDS one per line in a heredoc, EXPECT_ERR or ARGS between the keys,
        # and a tag other than EOF where the text holds an `EOF` line.
        body = "{\n    return (uint8_t)x;\n}\n"
        text = (
            "# A comment.\nNAME=f\nFILE=x\nCMDS=<<EOF\ns 0x1000\npdd\nEOF\nEXPECT_ERR=<<EOF\nEOF\n"
            f"EXPECT=<<EOF\n{body}EOF\nRUN\n\n"
            "NAME=g\nFILE=x\nARGS=-e a=b\nCMDS=<<EOF\npd 4\nEOF\nEXPECT=<<EOF\n(uint8_t)y\nEOF\nRUN\n"
            f"NAME=h\nFILE=x\nCMDS=<<EOF\npdd @ 0x1000\npddj\nEOF\nEXPECT=<<EOF_\n{body}EOF\n(int8_t)z\nEOF_\nRUN\n"
            "NAME=i\nFILE=x\nCMDS=pdd\nRUN\n"
        )
        with tempfile.TemporaryDirectory() as root:
            golden = pathlib.Path(root, "heredoc")
            golden.write_text(text)
            self.assertEqual([casts.count(b) for b in casts.renderings(golden)], [(1, 3), (2, 5)])

    def test_a_test_is_counted_only_once_its_run_line_ends_it(self) -> None:
        self.assertEqual(list(casts.tests("NAME=f\nCMDS=pdd\nEXPECT=<<EOF\n(char)x\nEOF\n")), [])


if __name__ == "__main__":
    unittest.main()
