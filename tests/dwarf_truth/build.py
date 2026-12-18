"""Fetch, verify and build the DWARF-truth corpus (doc/adr-dwarf-truth.md).

Every source in ``corpus.json`` is a pinned archive: it is fetched once into the
cache, refused unless its sha256 is the one recorded, and unpacked into a
directory of its own. Every program is one compiler invocation over its units
(``-g``, non-PIE, ``--emit-relocs`` for the global-reference truth), then
``strip --strip-all`` makes the copy r2s is shown. Binaries live in the cache,
never in git; a build is reused while its recipe and compiler are unchanged.
"""

from __future__ import annotations

import concurrent.futures
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "tests" / "equiv"))

from target import TARGETS, Target  # noqa: E402

MANIFEST = HERE / "corpus.json"
_EMPTY_MAIN = "int main(void) { return 0; }\n"


PREFIX = "/dwarf-truth"


def cache_root() -> Path:
    return Path(os.environ.get("DWARF_TRUTH_CACHE", REPO / "target" / "dwarf-truth")).resolve()


def manifest() -> dict:
    return json.loads(MANIFEST.read_text())


@dataclass(frozen=True)
class Build:
    """One program built for one target at one level: the debug copy and the stripped twin."""

    program: str
    target: str
    opt: str
    debug: Path
    stripped: Path
    error: str | None = None

    @property
    def key(self) -> str:
        return f"{self.target}/{self.opt}/{self.program}"


def toolchain(targets: list[str]) -> dict[str, str]:
    """The first line of each tool's ``--version``: a baseline grades only runs built and read the same way."""
    found = {}
    tools = {f"gcc {name}": [*TARGETS[name].compiler("gcc")] for name in targets}
    tools["readelf"] = ["readelf"]
    tools["objdump"] = ["objdump"]
    for label, argv in sorted(tools.items()):
        try:
            out = subprocess.run([*argv, "--version"], capture_output=True, text=True, check=False).stdout
        except FileNotFoundError:
            out = ""
        found[label] = (out.splitlines() or ["absent"])[0].strip()
    return found


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch(name: str, source: dict) -> Path:
    """The unpacked root of one pinned source; an archive whose hash differs is refused, never used."""
    root = cache_root() / "src" / f"{name}-{source['sha256'][:12]}"
    if (root / ".verified").exists():
        return root / source["root"]
    archive = cache_root() / "archives" / f"{source['sha256']}.{source['format']}"
    archive.parent.mkdir(parents=True, exist_ok=True)
    if not archive.exists() or sha256(archive) != source["sha256"]:
        partial = archive.with_suffix(".part")
        with urllib.request.urlopen(source["url"], timeout=300) as response, partial.open("wb") as out:
            shutil.copyfileobj(response, out)
        got = sha256(partial)
        if got != source["sha256"]:
            partial.unlink()
            raise RuntimeError(f"{name}: {source['url']} has sha256 {got}, the corpus pins {source['sha256']}")
        partial.rename(archive)
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True)
    if source["format"] == "zip":
        with zipfile.ZipFile(archive) as packed:
            packed.extractall(root)
    else:
        with tarfile.open(archive) as packed:
            packed.extractall(root, filter="data")
    (root / ".verified").write_text(source["sha256"] + "\n")
    return root / source["root"]


def units(root: Path, program: dict) -> list[Path]:
    excluded = {root / item for item in program.get("exclude", [])}
    found: list[Path] = []
    for pattern in program["units"]:
        matches = sorted(Path(path) for path in glob.glob(str(root / pattern)))
        if not matches:
            raise RuntimeError(f"{program['name']}: no unit matches {pattern}")
        found += [path for path in matches if path not in excluded and path not in found]
    return found


def argv(target: Target, opt: str, root: Path, program: dict, flags: list[str], out: Path) -> list[str]:
    """One invocation compiles and links every unit: the recipe the build key hashes."""
    # The cache's own path never reaches a binary: `__FILE__` strings and DWARF paths are the same on every host.
    cmd = [*target.compiler("gcc"), f"-{opt}", *flags, f"-ffile-prefix-map={cache_root()}={PREFIX}"]
    cmd += [f"-I{root / inc}" for inc in program.get("include", [])]
    if program.get("generated"):
        # Headers a project's own build system would generate, spelled in the manifest.
        gen = cache_root() / "generated" / program["name"]
        gen.mkdir(parents=True, exist_ok=True)
        for name, text in sorted(program["generated"].items()):
            (gen / name).write_text(text)
        cmd.append(f"-I{gen}")
    cmd += [f"-D{define}" for define in program.get("defines", [])]
    cmd += program.get("cflags", [])
    cmd += [str(path) for path in units(root, program)]
    if program["main"] == "empty":
        main = cache_root() / "empty_main.c"
        if not main.exists():
            main.parent.mkdir(parents=True, exist_ok=True)
            main.write_text(_EMPTY_MAIN)
        cmd += ["-x", "c", str(main)]
    return cmd + ["-o", str(out), *program.get("libs", [])]


def build_one(program: dict, target_name: str, opt: str, data: dict, tools: dict[str, str]) -> Build:
    target = TARGETS[target_name]
    root = fetch(program["source"], data["sources"][program["source"]])
    out = cache_root() / "bin" / target_name / opt / program["name"]
    debug, stripped = out / "debug", out / "stripped"
    cmd = argv(target, opt, root, program, data["flags"], debug)
    recipe = json.dumps({"argv": cmd, "compiler": tools[f"gcc {target_name}"]}, sort_keys=True)
    stamp = out / "recipe.json"
    if stamp.exists() and stamp.read_text() == recipe and debug.exists() and stripped.exists():
        return Build(program["name"], target_name, opt, debug, stripped)
    out.mkdir(parents=True, exist_ok=True)
    stamp.unlink(missing_ok=True)
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=root, check=False)
    if proc.returncode != 0:
        return Build(program["name"], target_name, opt, debug, stripped,
                     error=f"build failed: {proc.stderr.strip()[-2000:]}")
    strip = subprocess.run([target.tool("strip"), "--strip-all", "-o", str(stripped), str(debug)],
                           capture_output=True, text=True, check=False)
    if strip.returncode != 0:
        return Build(program["name"], target_name, opt, debug, stripped, error=f"strip failed: {strip.stderr}")
    error = preprocess(cmd, root, program, out / "pre")
    if error:
        return Build(program["name"], target_name, opt, debug, stripped, error=error)
    stamp.write_text(recipe)
    return Build(program["name"], target_name, opt, debug, stripped)


def preprocess(cmd: list[str], root: Path, program: dict, pre: Path) -> str | None:
    """Each unit after the preprocessor, under the flags it was compiled with: the source the control shape is
    counted on. ``units.json`` maps the unit as DWARF names it (the path given to gcc) to its text."""
    sources = [str(path) for path in units(root, program)]
    flags = [arg for arg in cmd[:cmd.index("-o")] if arg not in sources and not arg.startswith("-Wl,")]
    flags = [arg for arg in flags if arg not in ("-g",)]
    if program["main"] == "empty":
        flags = flags[:-3]  # the empty main: `-x c <file>`, never graded
    pre.mkdir(parents=True, exist_ok=True)
    index = {}
    for number, unit in enumerate(sources):
        text = pre / f"{number}.i"
        proc = subprocess.run([*flags, "-E", unit, "-o", str(text)], capture_output=True, text=True,
                              cwd=root, check=False)
        if proc.returncode != 0:
            return f"preprocess failed: {unit}: {proc.stderr.strip()[-1000:]}"
        index[unit.replace(str(cache_root()), PREFIX, 1)] = text.name
    (pre / "units.json").write_text(json.dumps(index, indent=1, sort_keys=True) + "\n")
    return None


def select(data: dict, tier: str, programs: list[str] | None = None) -> list[dict]:
    """The fast tier is the programs marked fast; the full tier is every program."""
    chosen = [p for p in data["programs"] if tier == "full" or p["tier"] == "fast"]
    if programs:
        chosen = [p for p in chosen if p["name"] in programs]
    return chosen


def build_all(tier: str, targets: list[str], levels: list[str], programs: list[str] | None = None,
              jobs: int | None = None) -> tuple[list[Build], dict[str, str]]:
    data = manifest()
    tools = toolchain(targets)
    chosen = select(data, tier, programs)
    for name in sorted({p["source"] for p in chosen}):
        fetch(name, data["sources"][name])
    work = [(p, t, o) for t in targets for o in levels for p in chosen]
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs or os.cpu_count()) as pool:
        builds = list(pool.map(lambda item: build_one(*item, data, tools), work))
    return builds, tools


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", choices=("fast", "full"), default="fast")
    parser.add_argument("--target", action="append", choices=sorted(TARGETS), help="default: the manifest's")
    parser.add_argument("--opt", action="append", help="default: the manifest's levels")
    parser.add_argument("--program", action="append")
    parser.add_argument("--jobs", type=int)
    args = parser.parse_args()
    data = manifest()
    builds, tools = build_all(args.tier, args.target or data["targets"], args.opt or data["levels"],
                              args.program, args.jobs)
    failed = [b for b in builds if b.error]
    for build in builds:
        print(f"{'FAIL' if build.error else 'ok  '} {build.key}{': ' + build.error if build.error else ''}")
    print(json.dumps(tools, indent=1))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
