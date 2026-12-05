#!/usr/bin/env python3
"""Exercise the actual radare2 router against the native and r2pipe backends."""

import argparse
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time


SETUP = "wx b801000000c3; af"
MODES = "pdcj; pdco; pdca; pdcc; pdc*; pdct"
PATCH = "wx b802000000c3; pdcj"
SWITCH = "o malloc://64 0x1000; s 0x1000; ompg +x; wx b803000000c3; af; pdcj"
BRANCH = "wx b80100000085ff740483c002c331c0c3; af; pdcb @ 9"


def r2_run(executable, args, commands, binary=None):
    env = dict(os.environ, R2_NOPLUGINS="1", R2S_HOST_STATS="1")
    target = binary if binary else "malloc://64"
    arch = [] if binary else ["-a", "x86", "-b", "64"]
    return subprocess.run(
        [executable, "-N", "-q", *arch, "-e", "scr.color=0",
         *args, "-c", commands, target],
        capture_output=True, text=True, timeout=90, check=True, env=env,
    )


def documents(output):
    return [json.loads(line) for line in output.splitlines() if line.startswith("{\"code\":")]


def check_document(document, value, address=5):
    assert f"return r2sleigh_carrier_u32({value});" in document["code"], document
    code = document["code"].encode()
    assert any(item.get("offset") == address for item in document["annotations"]), document
    assert any(item["type"] == "syntax_highlight" for item in document["annotations"]), document
    for item in document["annotations"]:
        assert 0 <= item["start"] < item["end"] <= len(code), item


def check_modes(output):
    assert "0x0000000000000005 |" in output, output
    assert "0x0000000000000005  ret" in output, output
    assert "typedef " in output, output
    assert "CCu base64:" in output, output
    assert "CFunction" in output, output


def check_relocation_view(run):
    root = Path(__file__).resolve().parents[3]
    target = "/bin/ls" if sys.platform == "darwin" else (
        root / "tests/fixtures/float_returns_zig_x86_64_O2g"
    )
    results = []
    for apply in ("false", "true"):
        result = run(["-e", f"bin.relocs.apply={apply}"], "pdcj; e io.overlay", target)
        document, = documents(result.stdout)
        assert document["annotations"], result
        assert result.stdout.splitlines()[-1] == "true", result
        results.append(document)
    assert results[0] == results[1], "the relocation overlay changed the engine's loader input"


def check_worker_restart(args, config):
    directory = re.search(r"--r2-pipe (/tmp/r2s-[^ ]+) ", config.read_text()).group(1)
    process = subprocess.Popen(
        [args.r2, "-N", "-q0", "-a", "x86", "-b", "64", "malloc://64"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
    )

    def reply():
        output = bytearray()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if not select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
                break
            byte = process.stdout.read(1)
            if not byte:
                raise AssertionError(f"radare2 closed before replying: {process.stderr.read().decode()}")
            if byte == b"\0":
                return output.decode()
            output.extend(byte)
        raise AssertionError("radare2 reply timed out")

    def command(text):
        process.stdin.write((text + "\n").encode())
        return reply()

    try:
        reply()
        command(f". {config}")
        first = command(SETUP + "; pdcj")
        check_document(documents(first)[0], 1)
        rows = subprocess.check_output(["ps", "-eo", "pid=,args="], text=True).splitlines()
        workers = [int(row.split(None, 1)[0]) for row in rows
                   if row.split(None, 1)[1].endswith(f" --r2-worker {directory}")]
        assert len(workers) == 1, workers
        os.kill(workers[0], signal.SIGKILL)
        deadline = time.monotonic() + 5
        while True:
            try:
                with socket.socket(socket.AF_UNIX) as probe:
                    probe.connect(f"{directory}/worker-v2")
            except ConnectionRefusedError:
                break
            if time.monotonic() >= deadline:
                raise AssertionError("worker did not stop")
            time.sleep(0.01)
        second = command("pdcj")
        check_document(documents(second)[0], 1)
        command("$r2sdcstop")
        assert not Path(directory).exists(), directory
    finally:
        process.kill()
        process.wait(timeout=5)


def native(args):
    with tempfile.TemporaryDirectory(prefix="r2s-plugin-") as workdir:
        plugin = Path(workdir) / args.plugin.name
        plugin.symlink_to(args.plugin.resolve())
        load = f"L {plugin}; "
        result = r2_run(args.r2, ["-e", "cmd.pdc=pd:s"],
                        load + f"Lc~r2sleigh; pdc?; {SETUP}; {MODES}; {PATCH}; {SWITCH}")
        assert not result.stderr, result.stderr
        assert "r2sleigh" in result.stdout
        assert "Usage: r2s pdc" in result.stdout
        check_modes(result.stdout)
        first, patched, switched = documents(result.stdout)
        check_document(first, 1)
        check_document(patched, 2)
        check_document(switched, 3, 0x1005)
        graph = r2_run(args.r2, ["-e", "cmd.pdc=pd:s"], load + BRANCH)
        assert not graph.stderr, graph.stderr
        assert graph.stdout.strip(), graph
        if args.discover:
            choices = r2_run(args.r2, [], load + "LDj")
            assert "pd:s" in json.loads(choices.stdout)["decompilers"], choices
        preload = Path(workdir) / "load.r2"
        preload.write_text(f"L {plugin}\n")
        settings = r2_run(
            args.r2,
            ["-I", str(preload), "-e", "cmd.pdc=pd:s", "-e", "r2s.mode=offsets",
             "-e", "r2s.linear.count=2"],
            f"{SETUP}; pdc; pdcj; e r2s.mode; e r2s.linear.count; "
            "e r2s.mode=helpers; pdc; pdco",
        )
        assert not settings.stderr, settings.stderr
        assert settings.stdout.count("0x0000000000000005 |") == 2, settings.stdout
        assert "\noffsets\n2\n" in settings.stdout, settings.stdout
        assert "typedef " in settings.stdout, settings.stdout
        assert documents(settings.stdout) == [first], settings.stdout
        relaunch = r2_run(args.r2, [], load + "L-r2sleigh; " + load + "r2s?")
        assert "Usage: r2s pdc" in relaunch.stdout, relaunch
        check_relocation_view(lambda flags, commands, target: r2_run(
            args.r2, ["-e", "cmd.pdc=pd:s", *flags], load + commands, target,
        ))
        print("native plugin: modes, startup settings, block view, reload, patch, target switch and relocations")
        return first, patched, switched


def pipe(args):
    with tempfile.TemporaryDirectory(prefix="r2s-worker-") as workdir:
        config = Path(workdir) / "setup.r2"
        with config.open("w") as stream:
            subprocess.run([args.r2s, "--r2-setup"], stdout=stream, timeout=10, check=True)
        result = r2_run(args.r2, ["-i", str(config)],
                        f"{SETUP}; {MODES}; pdcj~{{annotations[0].offset}}; {PATCH}; {SWITCH}; $r2sdcstop")
        assert "query state reused, render queries computed 1" in result.stderr, result
        assert result.stderr.count("r2s worker: query state new") == 3, result
        assert "\n5\n" in result.stdout or "\n0\n" in result.stdout, result
        first, patched, switched = documents(result.stdout)
        check_modes(result.stdout)
        check_document(first, 1)
        check_document(patched, 2)
        check_document(switched, 3, 0x1005)
        def relocated_run(flags, commands, target):
            with config.open("w") as stream:
                subprocess.run([args.r2s, "--r2-setup"], stdout=stream, timeout=10, check=True)
            return r2_run(args.r2, ["-i", str(config), *flags], commands + "; $r2sdcstop", target)

        check_relocation_view(relocated_run)
        with config.open("w") as stream:
            subprocess.run([args.r2s, "--r2-setup"], stdout=stream, timeout=10, check=True)
        check_worker_restart(args, config)
        print("r2pipe worker: modes, JSON capture, warm reuse, patch, target switch and relocations")
        return first, patched, switched


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--r2", default="radare2")
    parser.add_argument("--plugin", type=Path)
    parser.add_argument("--r2s", type=Path)
    parser.add_argument("--discover", action="store_true", help="check the updated radare2 picker")
    args = parser.parse_args()
    if not (args.plugin or args.r2s):
        parser.error("supply --plugin, --r2s, or both")
    native_results = native(args) if args.plugin else None
    pipe_results = pipe(args) if args.r2s else None
    if native_results and pipe_results:
        assert native_results == pipe_results


if __name__ == "__main__":
    main()
