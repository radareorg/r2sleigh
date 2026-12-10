#!/usr/bin/env python3
"""Unit tests for the count of destructured tuple parameters (`scripts/tuple_params.py`, D764). Pure Python."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import tuple_params  # noqa: E402


class Parameters(unittest.TestCase):
    def count(self, text: str) -> int:
        return tuple_params.tuple_parameters(text)

    def test_each_tuple_pattern_counts_once_however_wide(self) -> None:
        self.assertEqual(self.count("fn f((a, b, c): (u8, u8, u8), d: u8) {}"), 1)
        self.assertEqual(self.count("fn f((a, b): (u8, u8), (c, d): (u8, u8)) {}"), 2)

    def test_a_tuple_type_bound_to_one_name_is_no_destructuring(self) -> None:
        self.assertEqual(self.count("fn f(pair: (u8, u8), at: Option<(u8, u8)>) {}"), 0)

    def test_a_generic_argument_list_ends_no_parameter(self) -> None:
        self.assertEqual(self.count("fn f(map: HashMap<u8, (u8, u8)>, g: impl Fn(u8) -> u8) {}"), 0)
        self.assertEqual(self.count("fn f(map: Map<K, V>, (a, b): (u8, u8)) {}"), 1)

    def test_generics_arrows_lifetimes_and_attributes_are_read_through(self) -> None:
        text = "fn f<'a, F: Fn(u8) -> u8>(#[allow(x)] (a, b): (&'a u8, F), c: &'a [u8; 2]) {}"
        self.assertEqual(self.count(text), 1)

    def test_methods_count_beside_free_functions(self) -> None:
        self.assertEqual(self.count("impl S { pub(crate) fn m(&self, (a, b): (u8, u8)) {} }"), 1)

    def test_closures_and_fn_pointer_types_name_no_item(self) -> None:
        self.assertEqual(self.count("fn f(g: fn((u8, u8))) { let h = |(a, b): (u8, u8)| a; }"), 0)

    def test_comments_strings_and_chars_are_not_read(self) -> None:
        text = "\n".join(
            [
                "// fn a((x, y): (u8, u8)) {}",
                "/* fn b((x, y): (u8, u8)) /* nested */ fn c((x, y): (u8, u8)) */",
                'fn d() { let _ = "fn e((x, y): (u8, u8)) \\" fn g((x, y): X)"; }',
                'fn h() { let _ = r#"fn i((x, y): (u8, u8)) "quoted""#; let _ = b\'"\'; }',
                "fn j((x, y): (u8, u8)) { let _ = '(' ; }",
            ]
        )
        self.assertEqual(self.count(text), 1)


class Count(unittest.TestCase):
    def test_the_count_walks_the_tree_and_skips_build_directories(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            for path in ("crates/a/src/lib.rs", "crates/a/target/debug/x.rs", "tools/b.rs", "crates/c.txt"):
                full = os.path.join(root, path)
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w", encoding="utf-8") as out:
                    out.write("fn f((a, b): (u8, u8)) {}\n")
            roots = (os.path.join(root, "crates"), os.path.join(root, "tools"))
            self.assertEqual(tuple_params.count(roots), 2)


if __name__ == "__main__":
    unittest.main()
