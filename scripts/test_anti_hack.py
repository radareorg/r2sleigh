#!/usr/bin/env python3
"""Unit tests for the anti-hack rules' ratchet (ROADMAP D769). The seeded tests run ast-grep ($AST_GREP, else on
PATH) over a seeded tree; `scripts/quality-gate.sh --only leftovers` runs the check itself on the repository."""

from __future__ import annotations

import collections
import io
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stderr

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import anti_hack  # noqa: E402

HIT = '{"ruleId": "name-equals-literal", "file": "crates/r2dec/src/ast.rs"}\n'


class RatchetTests(unittest.TestCase):
    def test_findings_count_by_rule_and_file(self):
        found = anti_hack.findings(io.StringIO(HIT * 2 + "\n"))
        self.assertEqual(found, collections.Counter({("name-equals-literal", "crates/r2dec/src/ast.rs"): 2}))

    def test_a_rise_and_a_fall_each_fail(self):
        held = anti_hack.read_baseline(["# head", "a-rule crates/x.rs 2", "b-rule crates/y.rs 1"])
        found = collections.Counter({("a-rule", "crates/x.rs"): 3})
        rose, fell = anti_hack.verdicts(found, held)
        self.assertEqual(rose, "a-rule in crates/x.rs rose to 3 from 2")
        self.assertTrue(fell.startswith("b-rule in crates/y.rs fell to 0 from 1; lower "))
        self.assertEqual(anti_hack.verdicts(held, held), [])

    def test_a_suppression_names_its_rule_and_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "a.rs"
            src.write_text("// ast-grep-ignore: env-switch-below-r2s -- a trace knob\n"
                           "// ast-grep-ignore\n"
                           "// ast-grep-ignore: env-switch-below-r2s\n"
                           "// ast-grep-ignore: a-rule, b-rule -- both judged\n")
            bad = anti_hack.unreasoned_ignores([src], root)
        self.assertEqual([line.split(":")[1] for line in bad], ["2", "3"])


class SeededTests(unittest.TestCase):
    """Each rule fires through the real scan on a seeded tree, and a reasoned suppression holds it."""

    def scan(self, files: dict[str, str]) -> int:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for name, text in files.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(text)
            (root / "baseline.txt").write_text("")
            with redirect_stderr(io.StringIO()):
                return anti_hack.main([], root=root, baseline=root / "baseline.txt")

    def test_a_seeded_hack_fails_and_its_judged_suppression_passes(self):
        seed = 'fn noreturn(f: &Func) -> bool { f.name == "exit" }\n'
        self.assertEqual(self.scan({"crates/r2engine/src/seed.rs": seed}), 1)
        judged = "// ast-grep-ignore: name-equals-literal -- C keys `main` on its identifier\n" + seed
        self.assertEqual(self.scan({"crates/r2engine/src/seed.rs": judged}), 0)
        self.assertEqual(self.scan({"crates/r2engine/src/seed.rs": "// ast-grep-ignore\n" + seed}), 1)

    def test_every_rule_fires_on_a_seed(self):
        seeds = {
            "test-cfg-in-production": ("crates/r2ssa/src/a.rs", "fn w() -> u32 { if cfg!(test) { 1 } else { 2 } }\n"),
            "env-switch-below-r2s": ("crates/r2ssa/src/a.rs", 'fn w() -> bool { std::env::var("X").is_ok() }\n'),
            "corpus-name-in-code": ("crates/r2types/src/a.rs", 'const B: &str = "pumasim";\n'),
            "name-equals-literal": ("crates/r2dec/src/a.rs", 'fn w(f: &F) -> bool { f.name() == "exit" }\n'),
            "summary-local-spelled": ("crates/r2dec/src/a.rs", 'const L: &str = "summary_iter";\n'),
            "rendered-text-rewrite": ("crates/r2dec/src/a.rs", 'fn w(c: String) -> String { c.replace("a", "") }\n'),
            "cfg-attr-allow-without-reason": ("crates/r2s/src/a.rs", "#[cfg_attr(kani, allow(unused))] fn w() {}\n"),
        }
        rules = sorted(p.stem for p in (anti_hack.ROOT / "tools/ast-grep/rules").glob("*.yml"))
        self.assertEqual(sorted(seeds), rules)
        for rule, (path, text) in seeds.items():
            with self.subTest(rule=rule):
                self.assertEqual(self.scan({path: text}), 1)


if __name__ == "__main__":
    unittest.main()
