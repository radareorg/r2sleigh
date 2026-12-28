#!/usr/bin/env python3
"""Exercise the actual radare2 router against the native core plugin."""

import argparse
import json
import os
import signal
import struct
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time


SETUP = "wx b801000000c3; af"
MODES = "pdcj; pdco; pdca; pdcc; pdc*"
PATCH = "wx b802000000c3; pdcj"
SWITCH = "o malloc://64 0x1000; s 0x1000; ompg +x; wx b803000000c3; af; pdcj"
BRANCH = "wx b80100000085ff740483c002c331c0c3; af; pdcb @ 9"


def r2_run(executable, args, commands, binary=None, timeout=90, **variables):
    env = dict(os.environ, R2_NOPLUGINS="1", R2S_HOST_STATS="1", **variables)
    target = binary if binary else "malloc://64"
    arch = [] if binary else ["-a", "x86", "-b", "64"]
    return subprocess.run(
        [executable, "-N", "-q", *arch, "-e", "scr.color=0",
         *args, "-c", commands, target],
        capture_output=True, text=True, timeout=timeout, check=True, env=env,
    )


def documents(output):
    return [json.loads(line) for line in output.splitlines() if line.startswith("{\"code\":")]


def check_document(document, value, address=5):
    assert f"return r2sleigh_carrier_u32({value});" in document["code"], document
    code = document["code"].encode()
    assert any(item.get("offset") == address for item in document["annotations"]), document
    assert any(item["type"] == "syntax_highlight" for item in document["annotations"]), document
    # The typed verdict says what the proof line spells (D752).
    result = document["verdict"]["result"]
    assert "the result is unproven (Written)" in document["code"], document
    assert (result["state"], result["cause"]) == ("unproven", "Written"), document
    for item in document["annotations"]:
        assert 0 <= item["start"] < item["end"] <= len(code), item


def check_modes(output):
    assert "0x0000000000000005 |" in output, output
    assert "0x0000000000000005  ret" in output, output
    assert "typedef " in output, output
    assert "CCu base64:" in output, output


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


def check_refusals(run):
    """Every refusal answers a JSON request's document on stdout and a text request on stderr."""
    views = run([], f"{SETUP}; e io.mask=0xffff; pd:sj; pd:s; e io.mask=0; "
                "e cfg.debug=true; pd:sj; e cfg.debug=false; pd:sj", None)
    masked = "r2s needs an unmasked I/O view, and radare2 masks addresses (io.mask)"
    debugging = "r2s needs a static I/O view, and radare2 is debugging (cfg.debug)"
    refused, debugged, answered = documents(views.stdout)
    assert refused == {"code": "", "annotations": [], "errors": [masked]}, views
    assert debugged == {"code": "", "annotations": [], "errors": [debugging]}, views
    check_document(answered, 1)
    assert f"ERROR: {masked}" in views.stderr, views
    fixture = Path(__file__).resolve().parents[3] / "tests/fixtures/float_returns_zig_x86_64_O2g"
    data = run([], "pd:sj @ section..rodata; pd:s @ section..rodata", fixture)
    document, = documents(data.stdout)
    unheld = "no function holds 0x1000380: no body the program lists reaches it"
    assert document == {"code": "", "annotations": [], "errors": [unheld]}, data
    assert f"ERROR: {unheld}" in data.stderr, data
    # aarch64 whose effect ledger refuses: a listing with no analysis record states its reason.
    unbalanced = "c0000034fd7bbfa941000034a10080d2fd7b40a91f2003d5c0035fd6"
    ledger = run([], f"e asm.arch=arm; e asm.bits=64; wx {unbalanced}; af; pd:sj; pd:s", None)
    document, = documents(ledger.stdout)
    error, = document["errors"]
    assert document["code"] == "" and error.startswith("native effect obligations refused:"), ledger
    assert f"/* r2sleigh refused fcn.00000000: {error} */" in ledger.stdout, ledger


def check_containing(run):
    """A seek inside a function reads the engine's containing function; radare2's start is a hint."""
    fixture = Path(__file__).resolve().parents[3] / "tests/fixtures/float_returns_zig_x86_64_O2g"
    # 0x1001578 is inside loop_sum (0x1001570); radare2's `af` there starts a function of its own.
    seeks = run([], "s 0x1001578; pd:sj; af; pd:sj", fixture)
    held, hinted = documents(seeks.stdout)
    assert held["code"].startswith("double loop_sum(const double* v, int32_t n)"), seeks
    assert "errors" not in held, seeks
    assert hinted["code"] == held["code"], seeks
    differs = ("radare2's function at 0x1001578 is not r2s's: "
               "r2s reads the one at 0x1001570 holding 0x1001578")
    assert hinted["errors"] == [differs], seeks
    # Every other mode prints its answer alone and says the disagreement once in radare2's log.
    for mode in ("", "o"):
        text = run([], f"s 0x1001578; af; pd:s{mode}", fixture)
        assert "double loop_sum(const double* v, int32_t n)" in text.stdout, text
        assert differs not in text.stdout and text.stderr.count(differs) == 1, text
    # Raw bytes state no function: without radare2's `af` a seek in them is refused; with it read,
    # and the engine's walk agreeing with radare2's start says nothing.
    raw = run([], "wx b801000000c3; pd:sj @ 5; af; pd:sj @ 5", None)
    refused, read = documents(raw.stdout)
    unheld = "no function holds 0x5: no body the program lists reaches it"
    assert refused == {"code": "", "annotations": [], "errors": [unheld]}, raw
    check_document(read, 1)
    assert "errors" not in read, raw


NAVIGATION = [
    ("function_name", "add", 0x11a9), ("function_name", "sum_array", 0x11c1),
    ("function_name", "classify", 0x120a), ("function_name", "list_len", 0x1277),
    ("function_name", "mul_div", 0x12a8), ("function_name", "avg", 0x12ef),
    ("function_name", "fact", 0x1362), ("function_name", "fill", 0x1391),
    ("global_variable", "g_msg", 0x4018), ("function_name", "copy_name", 0x13e3),
    ("function_name", "sext", 0x144c), ("function_name", "rotl", 0x146d),
    ("function_name", "bit_count", 0x1489), ("function_name", "find", 0x14b5),
    ("function_name", "dispatch", 0x1521), ("function_name", "printf", 0x10a0),
    ("function_name", "__stack_chk_fail", 0x1090),
]


def targets(document):
    """Each click target in `document`: its type, the name its span spells, and its offset."""
    code = document["code"].encode()
    found = []
    for item in document["annotations"]:
        if item["type"] in ("function_name", "global_variable"):
            name = code[item["start"]:item["end"]].decode()
            assert item.get("name", name) == name, item
            found.append((item["type"], name, item["offset"]))
    return found


def check_navigation(run):
    """`pd:sj` click targets are where radare2's own `is` (`ir` for a GOT slot) places each name,
    rebased (D751)."""
    fixture = Path(__file__).resolve().parents[3] / "tests/fixtures/rv_O0g"
    base = 0x10000000
    result = run(["-B", hex(base)], "pd:sj @ main; pd:sj @ sym.fact; isj", fixture)
    main, fact = documents(result.stdout)
    symbols = json.loads(result.stdout.splitlines()[-1])
    placed = {(item["name"].removeprefix("imp."), item["vaddr"]) for item in symbols}
    found = targets(main)
    assert found == [(kind, name, base + at) for kind, name, at in NAVIGATION], found
    assert all((name, at) in placed for _, name, at in found), (found, placed)
    assert targets(fact) == [("function_name", "fact", base + 0x1362)], fact
    # A `-fno-plt` main calls each import through its sealed GOT slot: radare2's `reloc.<name>`.
    fixture = fixture.with_name("got_calls_gcc_x64_O0")
    result = run(["-B", hex(base)], "pd:sj @ main; irj", fixture)
    main, = documents(result.stdout)
    relocations = json.loads(result.stdout.splitlines()[-1])
    slots = {(item["name"], item["vaddr"]) for item in relocations if "name" in item}
    found = targets(main)
    assert [name for _, name, _ in found] == ["strdup", "puts", "strlen", "free"], found
    assert all(kind == "function_name" and (name, at) in slots for kind, name, at in found), (
        found, slots)


def check_rebased(run):
    """Under `-B` the engine runs where radare2 places a PIE: its `fcn_` names, literals and
    reasons spell radare2's addresses; without `-B` the placement is the link's; an `ET_EXEC`
    elsewhere is refused."""
    fixture = Path(__file__).resolve().parents[3] / "tests/fixtures/rv_O0g_stripped"
    linked, = documents(run([], "pd:sj @ 0x1549", fixture).stdout)
    assert "fcn_11a9(" in linked["code"] and "0x4018" in linked["code"], linked
    base = 0x10000000
    # `aaa`, not `aa`: only its call analysis (`aac`) lists a stripped main's callees.
    result = run(["-B", hex(base)], f"aaa; pd:sj @ {base + 0x1549:#x}; "
                 f"pd:sj @ {base + 0x2004:#x}; aflj", fixture)
    main, rodata = documents(result.stdout)
    starts = {item["addr"] for item in json.loads(result.stdout.splitlines()[-1])}
    named = [(name, at) for kind, name, at in targets(main) if name.startswith("fcn_")]
    unplaced = [(name, at) for kind, name, at in targets(linked) if name.startswith("fcn_")]
    assert named == [(f"fcn_{at + base:x}", at + base) for _, at in unplaced], (named, unplaced)
    assert named and all(int(name[4:], 16) == at and at in starts for name, at in named), named
    assert f"{base + 0x4018:#x}" in main["code"] and "0x4018U" not in main["code"], main
    unheld = f"no function holds {base + 0x2004:#x}: no body the program lists reaches it"
    assert rodata == {"code": "", "annotations": [], "errors": [unheld]}, rodata
    fixed = fixture.with_name("float_partial_clang_aarch64_O2")
    moved = 0x200000 + base
    result = run(["-B", hex(moved)], f"pd:sj @ {moved + 0x10188:#x}", fixed)
    refused, = documents(result.stdout)
    reason = (f"radare2 places the program at {moved:#x} (bin.baddr), but its header states it "
              "runs only where it is linked, at 0x200000")
    assert refused == {"code": "", "annotations": [], "errors": [reason]}, result


def program_headers(data):
    """Each ELF64 program header's offset in `data`."""
    table, = struct.unpack_from("<Q", data, 0x20)
    size, count = struct.unpack_from("<HH", data, 0x36)
    return [table + index * size for index in range(count)]


def check_views(run, workdir):
    """radare2's writes reach the next answer; a 1 TiB zero fill, a large file and a segment inside
    another are read as radare2 maps them, and a PE's headers it leaves unmapped as the file's (D750)."""
    fixture = Path(__file__).resolve().parents[3] / "tests/fixtures/rv_O0g"
    add = "int32_t add(int32_t a, int32_t b)"
    patch = "wx b807000000c3 @ sym.add+4"
    # A cache write in a container's code, then the cache dropped; and a write to the file (-w).
    cached = run(["-e", "io.cache=true"],
                 f"pd:sj @ sym.add; {patch}; pd:sj @ sym.add; wc-*; pd:sj @ sym.add", fixture)
    before, written, dropped = documents(cached.stdout)
    assert add in before["code"] and "return (int32_t)7U;" in written["code"], cached
    assert dropped == before, cached
    writable = workdir / "writable"
    writable.write_bytes(fixture.read_bytes())
    # The write's event reaches a loaded program, through radare2's map from the file offset.
    wrote = run(["-w"], f"pd:sj @ sym.add; {patch}; pd:sj @ sym.add", writable)
    unwritten, document = documents(wrote.stdout)
    assert unwritten == before and "return (int32_t)7U;" in document["code"], wrote
    # A reopen (`oo`) of the file changed on disk keeps radare2's fd and maps: another view.
    reopened = workdir / "reopened"
    reopened.write_bytes(fixture.read_bytes())
    again = run([], f"pd:sj @ sym.add; !cp {writable} {reopened}; oo; pd:sj @ sym.add", reopened)
    first, second = documents(again.stdout)
    assert first == before and "return (int32_t)7U;" in second["code"], again
    whole = bytearray(fixture.read_bytes())
    bss = bytearray(whole)
    load, = [at for at in program_headers(bss)
             if struct.unpack_from("<IIQQ", bss, at)[0::3] == (1, 0x3da0)]
    memsz, = struct.unpack_from("<Q", bss, load + 40)
    struct.pack_into("<Q", bss, load + 40, memsz + (1 << 40))
    contained = bytearray(whole)
    stack, = [at for at in program_headers(contained)
              if struct.unpack_from("<I", contained, at)[0] == 0x6474E551]
    struct.pack_into("<IIQQQQQQ", contained, stack, 1, 4, 0x1100, 0x1100, 0x1100, 0x10, 0x10, 0x1000)
    # radare2's zero fill is null://, never read: it drops a write, which raises its event.
    zero = workdir / "bss"
    zero.write_bytes(bss)
    filled = run(["-w"], "pd:sj @ main; wx 41 @ 0x4030; p8 1 @ 0x4030; pd:sj @ main", zero)
    first, second = documents(filled.stdout)
    assert "int32_t main(int32_t argc, char** argv)" in first["code"], filled
    assert "errors" not in first and second == first, filled
    assert "\n00\n" in filled.stdout, filled
    # radare2 maps no PE headers: the view holds the file's bytes there, refuses a cache write
    # there until it is dropped, and reads a map placed there later as another view. A code map
    # radare2 drops (`om-`) is read from the file too, and every document says so.
    pe = fixture.parent / "pe_imports_x64.dll"
    layout = run([], "oj; omj", pe).stdout.splitlines()
    fd, = [item["fd"] for item in json.loads(layout[-2]) if item["raised"]]
    code, = [item["map"] for item in json.loads(layout[-1])
             if item["fd"] == fd and item["from"] == 0x140001000]
    headers = run(["-e", "io.cache=true"],
                  "pd:sj @ 0x140001000; wx 90 @ 0x140000000; pd:sj @ 0x140001000; "
                  f"wc- 0x140000000 0x140000001; om {fd} 0x140000000 0x200 0; "
                  f"pd:sj @ 0x140001000; om- {code}; pd:sj @ 0x140001000", pe)
    first, cached, mapped, dropped = documents(headers.stdout)
    assert "start_here(void)" in first["code"] and "errors" not in first, headers
    reason = ("radare2's cache holds a write at 0x140000000..0x140000001, where it maps nothing; "
              "drop it (wc- 0x140000000 0x140000001) to decompile")
    assert cached == {"code": "", "annotations": [], "errors": [reason]}, headers
    assert mapped == first, headers
    said = ("radare2 maps nothing at 0x140001000..0x140001200; "
            "the file's bytes stand there as the container places them")
    assert dropped == dict(first, errors=[said]), headers
    views = {"large": whole + bytes(70 << 20), "contained": contained}
    for name, data in views.items():
        path = workdir / name
        path.write_bytes(data)
        result = run([], "pd:sj @ main", path)
        document, = documents(result.stdout)
        assert "int32_t main(int32_t argc, char** argv)" in document["code"], (name, result)
        assert "errors" not in document, (name, result)


def reopen_growth(names, resident, passes, limit=4096):
    """Each file's VmRSS in kB on a reopen pass less its own one pass earlier; a delta at `limit`
    or over is a leak on reopening that file (ruling 2026-12-18). The first pass is no baseline:
    a file's first reading precedes what the files after it load once (Sleigh specifications)."""
    width = len(names)
    assert passes >= 3 and len(resident) == passes * width, resident
    deltas = {name: [resident[at * width + index] - resident[(at - 1) * width + index]
                     for at in range(2, passes)] for index, name in enumerate(names)}
    leaks = {name: grown for name, grown in deltas.items() if max(grown) >= limit}
    assert not leaks, f"reopening grew VmRSS by {limit} kB or more over the pass before: {leaks}"
    return deltas


def check_files(run):
    """A long-lived radare2 that opens files again holds nothing new: only the first pass over them
    may grow its resident set (Sleigh specifications, M11's interner entries)."""
    fixtures = Path(__file__).resolve().parents[3] / "tests/fixtures"
    names = ("rv_O0g", "member_call_gcc_x64_O2g", "member_call_gcc_aarch64_O2g",
             "noreturn_guards_gcc_aarch64_O2", "frame_pointer_locals_clang_O0g",
             "atomics_clang_aarch64_O2g", "c_cleanup_gcc_aarch64_O0")
    # The rule refuses one file's leak that a later, larger file's resident set would hide.
    try:
        reopen_growth(("small", "large"), [1000, 9000, 5000, 9000, 9096, 9100], 3)
    except AssertionError:
        pass
    else:
        raise AssertionError("reopen_growth missed a 4096 kB leak on reopening one file")
    step = "; ".join(f"o--; o {fixtures / name}; pd:sj @ main; cat /proc/self/status~VmRSS[1]"
                     for name in names)
    passes = 4
    result = run([], "e r2s.threads=1; " + "; ".join([step] * passes), fixtures / names[0])
    answers = documents(result.stdout)
    resident = [int(line) for line in result.stdout.splitlines() if line.isdigit()]
    assert len(answers) == len(resident) == passes * len(names), result
    assert all(answer["code"] and "errors" not in answer for answer in answers), result
    assert answers[len(names):] == answers[:len(names)] * (passes - 1), "a reopened file answered anew"
    deltas = reopen_growth(names, resident, passes)
    print("reopen deltas (kB, passes 3 and 4 each less the one before): "
          + ", ".join(f"{name} {grown}" for name, grown in deltas.items()))
    return {"files_first_pass_kb": resident[len(names) - 1] - resident[0],
            "files_reopened_max_delta_kb": max(max(grown) for grown in deltas.values())}


def peak(r2, load, commands, binary):
    """radare2's answer to `commands`, its peak resident set in MiB as its own /proc states it
    (a child's rusage counts its parent's before exec), and the wall seconds taken."""
    started = time.monotonic()
    result = r2_run(r2, [], load + commands + "; cat /proc/self/status~VmHWM[1]", binary, timeout=600)
    *answer, high = result.stdout.splitlines()
    return "\n".join(answer), round(int(high) / 1024, 1), round(time.monotonic() - started, 2)


def measure(r2, load, large):
    """`pd:sj @ main` of a large binary inside radare2, at W = 1 and at the default width: one
    answer at every width (D695), and the memory it takes recorded (D754)."""
    width, floor, _ = peak(r2, load, "e r2s.threads", large)
    one, rss_one, seconds_one = peak(r2, load, "e r2s.threads=1; pd:sj @ main", large)
    every, rss_every, seconds_every = peak(r2, load, "pd:sj @ main", large)
    answer, = documents(one)
    assert answer["code"] and "errors" not in answer, one
    assert documents(every) == [answer], "the default width answered other bytes than W = 1"
    return {"default_width": int(width), "rss_floor_mb": floor, "rss_w1_mb": rss_one,
            "seconds_w1": seconds_one, "rss_default_mb": rss_every, "seconds_default": seconds_every}


def check_break(r2, load, large):
    """radare2's break (SIGINT, as ^C) stops a long `pd:sj` within a second, and the next request
    answers what a session that was never broken does (D748)."""
    whole = r2_run(r2, [], load + "pd:sj @ entry0", large)
    env = dict(os.environ, R2_NOPLUGINS="1")
    broken = subprocess.Popen(
        [r2, "-N", "-q", "-e", "scr.color=0", "-c",
         load + "e r2s.threads=1; pd:sj @ main; pd:sj @ entry0", str(large)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    said = []
    reader = threading.Thread(
        target=lambda: said.extend((time.monotonic(), line) for line in broken.stderr), daemon=True)
    reader.start()
    # Opening the binary takes well under this; its `main` at W = 1 runs for tens of seconds.
    time.sleep(3)
    sent = time.monotonic()
    broken.send_signal(signal.SIGINT)
    # Read on daemon threads so a plugin that never finishes fails here in 90 s, not at the
    # job's timeout, even if something it started still holds the pipes.
    out = []
    collector = threading.Thread(target=lambda: out.append(broken.stdout.read()), daemon=True)
    collector.start()
    try:
        code = broken.wait(timeout=90)
    except subprocess.TimeoutExpired:
        broken.kill()
        broken.wait()
        raise AssertionError("pd:sj did not finish within 90 s of radare2's break") from None
    collector.join()
    reader.join()
    assert code == 0, code
    output = out[0]
    stopped = [at for at, line in said if "stopped by radare2's break" in line]
    assert stopped, ("no break was said: the request ignored it or ended first", said, output[:200])
    assert stopped[0] - sent < 1.0, f"the break stopped pd:sj {stopped[0] - sent:.2f} s after SIGINT"
    assert documents(output) == documents(whole.stdout), "the answer after the break differs"
    return {"break_seconds": round(stopped[0] - sent, 3)}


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
             "-e", "r2s.linear.count=2", "-e", "r2s.threads=2"],
            f"{SETUP}; pdc; pdcj; e r2s.mode; e r2s.linear.count; e r2s.threads; "
            "e r2s.mode=helpers; pdc; pdco",
        )
        assert not settings.stderr, settings.stderr
        assert settings.stdout.count("0x0000000000000005 |") == 2, settings.stdout
        assert "\noffsets\n2\n2\n" in settings.stdout, settings.stdout
        assert "typedef " in settings.stdout, settings.stdout
        assert documents(settings.stdout) == [first], settings.stdout
        widths = r2_run(args.r2, [], load + "e r2s.threads; e r2s.threads=0; e r2s.threads",
                        R2S_THREADS="3")
        assert widths.stdout.split() == ["3", "3"], widths
        assert "r2s.threads must be between 1 and 4096" in widths.stderr, widths
        refused = r2_run(args.r2, ["-a", "mips", "-b", "32"], load + "pd:sj")
        assert documents(refused.stdout) == [
            {"code": "", "annotations": [], "errors": ["unsupported target mips-32"]}
        ], refused
        relaunch = r2_run(args.r2, [], load + "L-r2sleigh; " + load + "r2s?")
        assert "Usage: r2s pdc" in relaunch.stdout, relaunch
        check_relocation_view(lambda flags, commands, target: r2_run(
            args.r2, ["-e", "cmd.pdc=pd:s", *flags], load + commands, target,
        ))
        check_refusals(lambda flags, commands, target: r2_run(
            args.r2, flags, load + commands, target,
        ))
        check_containing(lambda flags, commands, target: r2_run(
            args.r2, flags, load + commands, target,
        ))
        check_navigation(lambda flags, commands, target: r2_run(
            args.r2, flags, load + commands, target,
        ))
        check_rebased(lambda flags, commands, target: r2_run(
            args.r2, flags, load + commands, target,
        ))
        check_views(lambda flags, commands, target: r2_run(
            args.r2, flags, load + commands, target,
        ), Path(workdir))
        print("native plugin: modes, startup settings, refusals, containing function, block view, "
              "reload, patch, target switch, relocations, click targets, rebases and radare2's views")
        record = {}
        if sys.platform == "linux":
            # Huge pages round this one process's resident set up by megabytes (ruling 2026-12-28).
            record.update(check_files(lambda flags, commands, target: r2_run(
                args.r2, flags, load + commands, target, MIMALLOC_ALLOW_THP="0",
            )))
        if args.large:
            assert sys.platform == "linux", "--large reads radare2's /proc"
            record.update(check_break(args.r2, load, args.large))
            record.update(measure(args.r2, load, args.large))
        lines = "".join(f"{key}={value}\n" for key, value in record.items())
        print(lines, end="")
        if args.record:
            with open(args.record, "a", encoding="utf-8") as out:
                out.write(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--r2", default="radare2")
    parser.add_argument("--plugin", type=Path, required=True)
    parser.add_argument("--discover", action="store_true", help="check the updated radare2 picker")
    parser.add_argument("--large", type=Path,
                        help="a binary whose main runs long (radare2's bash): the break and its memory")
    parser.add_argument("--record", type=Path, help="append the measures as key=value lines here")
    native(parser.parse_args())


if __name__ == "__main__":
    main()
