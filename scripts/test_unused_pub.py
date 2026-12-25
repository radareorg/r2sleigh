#!/usr/bin/env python3
"""Unit tests for the unused `pub` check (ROADMAP D769). Pure Python and git; `quality-gate.sh --only leftovers`
runs the check itself on the tree."""

from __future__ import annotations

import collections
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import unused_pub as u  # noqa: E402

LIB_A = """\
pub fn by_other_crate() {}
pub fn by_own_test() {}
pub fn by_own_bench() {}
pub fn by_own_binary() {}
pub(crate) fn narrowed() {}
pub struct Unused;
impl Unused {
    pub fn unused_method(&self) {}
}
pub const fn by_c() {}
#[cfg(test)]
mod tests {
    pub fn in_a_test_module() { super::Unused.unused_method() }
}
"""


def seeded(extra: dict[str, str] | None = None) -> dict[str, str]:
    files = {
        "crates/a/src/lib.rs": LIB_A,
        "crates/a/src/main.rs": "fn main() { a::by_own_binary() }\n",
        "crates/a/tests/t.rs": "#[test] fn t() { a::by_own_test() }\n",
        "crates/a/benches/b.rs": "fn b() { a::by_own_bench() }\n",
        "crates/a/radare2/core.c": "void by_c(void);\n",
        "crates/b/src/lib.rs": "pub fn uses() { a::by_other_crate() }\n",
        "tools/lints/ui/crates/a/src/mirror.rs": "pub struct Unused; fn unused_method() {}\n",
    }
    files.update(extra or {})
    return files


class UnusedTests(unittest.TestCase):
    def test_only_items_nothing_outside_the_crate_names_are_unused(self):
        files = seeded()
        found = u.unused({k: v for k, v in files.items() if "/ui/" not in k})
        self.assertEqual(found, collections.Counter({
            ("crates/a/src/lib.rs", "Unused"): 1,
            ("crates/a/src/lib.rs", "unused_method"): 1,
            ("crates/b/src/lib.rs", "uses"): 1,
        }))

    def test_an_out_of_line_unit_test_is_inside_its_crate(self):
        for path in ("crates/a/src/tests.rs", "crates/a/src/disasm/tests.rs", "crates/a/src/tests/x.rs"):
            with self.subTest(path=path):
                files = {**seeded(), path: "pub fn helper() { super::Unused.unused_method() }\n"}
                found = u.unused({k: v for k, v in files.items() if "/ui/" not in k})
                self.assertEqual(sorted(n for _, n in found), ["Unused", "unused_method", "uses"])

    def test_a_binary_crate_is_no_library(self):
        found = u.unused({"crates/c/src/main.rs": "pub fn alone() {}\n", "crates/c/src/x.rs": "pub fn x() {}\n"})
        self.assertEqual(found, collections.Counter())

    def test_a_ui_fixture_is_no_user_and_a_lint_is_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            files = seeded({"tools/lints/src/named.rs": 'const ITEMS: &[&str] = &["b::uses"];\n'})
            for name, text in files.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(text)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            found = u.unused(u.tracked(root))
        self.assertEqual(sorted(n for _, n in found), ["Unused", "unused_method"])

    def test_a_lints_standing_list_is_no_use(self):
        standing = 'const STANDING_SCANS: &[(&str, usize)] = &[\n    ("b::uses", 1), ("a::[x]", 2),\n];\n'
        files = seeded({"tools/lints/src/scale.rs": standing + 'const ITEMS: &[&str] = &["a::Unused"];\n'})
        found = u.unused({k: v for k, v in files.items() if "/ui/" not in k})
        self.assertEqual(sorted(n for _, n in found), ["unused_method", "uses"])


class RatchetTests(unittest.TestCase):
    def test_a_new_one_rises_and_a_narrowed_one_falls(self):
        held = collections.Counter({("a.rs", "old"): 1, ("a.rs", "kept"): 1})
        found = collections.Counter({("a.rs", "kept"): 1, ("a.rs", "new"): 1})
        rose, fell = u.verdicts(found, held)
        self.assertEqual(len(rose), 1)
        self.assertIn("`pub new`", rose[0])
        self.assertEqual(fell, ["a.rs: `old` fell to 0 from 1"])
        self.assertEqual(u.read_baseline(u.render_baseline(held).splitlines()), held)


if __name__ == "__main__":
    unittest.main()
