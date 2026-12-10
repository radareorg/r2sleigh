#!/usr/bin/env python3
"""The workspace's lint table fails a seeded case (ROADMAP D769): a `pub` no path outside its crate reaches
(`unreachable_pub`) and an allow without a reason (`clippy::allow_attributes_without_reason`), under CI's
`cargo clippy -- -D warnings`. Runs Clippy on a two-line crate, a few seconds; needs cargo and clippy."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import tempfile
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKSPACE = tomllib.loads((ROOT / "Cargo.toml").read_text())
SEED = """\
mod inner {
    pub fn reached() {}
}
#[allow(dead_code)]
fn unused() {}
pub fn api() {
    inner::reached()
}
"""
FIXED = SEED.replace("    pub fn", "    pub(crate) fn").replace("(dead_code)", '(dead_code, reason = "a seed")')


def toml_value(value: object) -> str:
    """A lint level: a string, or an inline table of strings and string lists."""
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{key} = {toml_value(v)}" for key, v in value.items()) + " }"
    return json.dumps(value)


def lint_table() -> str:
    """The root's `[workspace.lints]` as a package's own `[lints]`."""
    out = []
    for tool, lints in WORKSPACE["workspace"]["lints"].items():
        out.append(f"[lints.{tool}]")
        out += [f"{name} = {toml_value(level)}" for name, level in lints.items()]
    return "\n".join(out) + "\n"


def clippy(source: str) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / "src").mkdir()
        (root / "src/lib.rs").write_text(source)
        manifest = '[package]\nname = "seed"\nversion = "0.0.0"\nedition = "2024"\n\n[workspace]\n\n' + lint_table()
        (root / "Cargo.toml").write_text(manifest)
        channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        env = dict(os.environ, CARGO_TARGET_DIR=str(root / "target"), RUSTUP_TOOLCHAIN=channel)
        return subprocess.run(["cargo", "clippy", "--quiet", "--", "-D", "warnings"], cwd=root, env=env,
                              capture_output=True, text=True)


class LintTableTests(unittest.TestCase):
    def test_every_member_inherits_the_workspace_lints(self):
        for member in WORKSPACE["workspace"]["members"]:
            with self.subTest(member=member):
                manifest = tomllib.loads((ROOT / member / "Cargo.toml").read_text())
                self.assertEqual(manifest.get("lints"), {"workspace": True})

    def test_the_table_denies_the_seeded_leftovers_and_passes_them_fixed(self):
        seeded = clippy(SEED)
        self.assertNotEqual(seeded.returncode, 0, seeded.stderr)
        self.assertIn("unreachable `pub` item", seeded.stderr)
        self.assertIn("`allow` attribute without specifying a reason", seeded.stderr)
        fixed = clippy(FIXED)
        self.assertEqual(fixed.returncode, 0, fixed.stderr)


if __name__ == "__main__":
    unittest.main()
