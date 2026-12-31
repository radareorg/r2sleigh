#!/usr/bin/env python3
"""Write programs whose separate debug file is hostile, for hostile_sweep.py (D940, D941).

    python3 scripts/hostile_debug_files.py OUT
    python3 scripts/hostile_sweep.py --r2s target/release/r2s --command "i; afl; pdd" OUT

Each case is one stripped program and `.debug/<case>.debug` beside it. The debug file keeps the
program's build ID, so it is proved and read: a file refused before reading would test nothing.
"""

import os
import pathlib
import random
import shutil
import struct
import sys
import zlib

HERE = pathlib.Path(__file__).resolve().parent.parent / "tests/fixtures/debug_files"
PROGRAM, DEBUG = HERE / "struct_pointers_x64", HERE / "struct_pointers_x64.debug"
SHF_COMPRESSED, ZLIB, ZSTD = 0x800, 1, 2
MIB = 1 << 20


def headers(data):
    """(offset of the header, name, sh_offset, sh_size) of each section of a little-endian ELF64."""
    table, = struct.unpack_from("<Q", data, 0x28)
    size, count, names = struct.unpack_from("<HHH", data, 0x3A)
    rows = [struct.unpack_from("<IIQQQQ", data, table + size * i) for i in range(count)]
    strings = rows[names][4]
    for i, row in enumerate(rows):
        start = strings + row[0]
        yield table + size * i, data[start:data.index(b"\0", start)].decode(), row[4], row[5]


def replaced(data, changes):
    """`data` with each named section's bytes put at the end, as a compressed section."""
    out = bytearray(data)
    for at, name, _, _ in list(headers(data)):
        if name in changes:
            body = changes[name]
            flags, = struct.unpack_from("<Q", out, at + 8)
            struct.pack_into("<Q", out, at + 8, flags | SHF_COMPRESSED)
            struct.pack_into("<QQ", out, at + 24, len(out), len(body))
            out += body
    return bytes(out)


def without(data, section):
    """`data` with the section's name taken away."""
    out = bytearray(data)
    for at, name, _, _ in headers(data):
        if name == section:
            struct.pack_into("<I", out, at, 0)
    return bytes(out)


def chdr(kind, size, body):
    return struct.pack("<IIQQ", kind, 0, size, 1) + body


def zeros(size, byte=b"\0"):
    """`size` equal bytes as zlib, about 1,000 to 1."""
    return chdr(ZLIB, size, zlib.compress(byte * size, 9))


def zstd_run(size, stated, window=0x58):
    """A zstd frame of RLE blocks: 4 bytes for each 128 KiB. `window` is its window descriptor."""
    blocks, block = b"", 128 << 10
    for start in range(0, size, block):
        length = min(block, size - start)
        head = (start + length >= size) | 1 << 1 | length << 3
        blocks += head.to_bytes(3, "little") + b"\0"
    return chdr(ZSTD, stated, b"\x28\xb5\x2f\xfd\x00" + bytes([window]) + blocks)


def units(size):
    """`.debug_info` of one unit of `size` bytes, each of them an entry of one byte."""
    header = struct.pack("<IHIB", size - 4, 4, 0, 8)
    return header + b"\1" + b"\2" * (size - len(header) - 1)


def text(size):
    """`size` zero bytes for `.debug_str`, stored so that they compress no more than 28 to 1."""
    pad = os.urandom(size // 28)
    return chdr(ZLIB, size + len(pad), zlib.compress(pad + b"\0" * size, 1))


def cases(debug):
    abbrev = b"\1\x11\1\0\0" + b"\2\x24\0\0\0" + b"\0"  # A compile unit, then base types.
    small = chdr(ZLIB, len(abbrev), zlib.compress(abbrev))
    entries = units(4 * MIB - 64)
    dense = chdr(ZLIB, len(entries), zlib.compress(entries, 9))
    yield "stated_2_to_40", replaced(debug, {".debug_info": chdr(ZLIB, 1 << 40, b"x\x9c")})
    yield "stated_2_to_64", replaced(debug, {".debug_info": chdr(ZSTD, (1 << 64) - 1, b"")})
    yield "zeros_64m", replaced(debug, {".debug_str": zeros(64 * MIB)})
    yield "zeros_under_budget", replaced(debug, {".debug_info": zeros(4 * MIB - 4096)})
    yield "more_than_stated", replaced(debug, {".debug_info": chdr(ZLIB, 16, zeros(64 * MIB)[24:])})
    yield "zstd_more_than_stated", replaced(debug, {".debug_info": zstd_run(1 << 30, 16)})
    yield "zstd_window", replaced(debug, {".debug_info": zstd_run(4096, 4096, 0xFF)})
    yield "zstd_cut", replaced(debug, {".debug_info": zstd_run(4096, 4096)[:28]})
    yield "entries", replaced(debug, {".debug_info": dense, ".debug_abbrev": small})
    # The ratio allows it, the ceiling does not: 33 MB that states 960 MB.
    yield "text_960m", replaced(debug, {".debug_str": text(925 * MIB)})
    yield "text_at_the_ceiling", replaced(debug, {".debug_str": text(245 * MIB)})
    # Two proved files with symbols and no `.debug_info`: the search goes past both.
    alone = without(replaced(debug, {".debug_str": text(245 * MIB)}), ".debug_info")
    yield "two_texts_at_the_ceiling", alone, alone
    # A window descriptor of 128 MiB with as much behind it.
    yield "zstd_wide_window", replaced(debug, {".debug_str": zstd_run(4 * MIB - 65536, 4 * MIB - 65536, 0x88)})
    # As many entries as 1 MiB may state; bytes after the last abbreviation are never read.
    entries = units(7 * MIB)
    held = zlib.compress(entries, 9)
    table = abbrev + os.urandom(MIB - len(held))
    yield "entries_at_the_ratio", replaced(debug, {
        ".debug_info": chdr(ZLIB, len(entries), held),
        ".debug_abbrev": chdr(ZLIB, len(table), zlib.compress(table, 0)),
    })
    past = bytearray(debug)
    for at, name, _, _ in headers(debug):
        if name in (".symtab", ".debug_line"):
            struct.pack_into("<QQ", past, at + 24, 1 << 40, 1 << 62)
    yield "tables_past_the_end", bytes(past)
    spans = [(start, size) for _, name, start, size in headers(debug)
             if size and name.startswith((".debug", ".symtab", ".strtab"))]
    for seed in range(200):
        draw = random.Random(seed)
        damaged = bytearray(debug)
        for _ in range(draw.randint(1, 24)):
            start, size = draw.choice(spans)
            damaged[start + draw.randrange(size)] = draw.randrange(256)
        yield f"damaged_{seed:03}", bytes(damaged)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = pathlib.Path(sys.argv[1])
    (out / ".debug").mkdir(parents=True)
    count = 0
    for name, *files in cases(DEBUG.read_bytes()):
        shutil.copy(PROGRAM, out / name)
        for file, debug in zip((f"{name}.debug", name), files):
            (out / ".debug" / file).write_bytes(debug)
        count += 1
    print(f"{count} cases in {out}")


if __name__ == "__main__":
    main()
