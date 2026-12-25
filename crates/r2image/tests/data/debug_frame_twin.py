#!/usr/bin/env python3
"""Write the debug-frame-twin fixtures: two leaves `.eh_frame` and `.debug_frame` both describe.

`.cfi_sections .eh_frame, .debug_frame` emits both sections. In `debug_frame_twin.elf`, `f`'s
`.eh_frame` FDE names itself as its CIE, so it does not parse, while `.debug_frame` still
describes `f`; `g` reads in both. No runtime unwinder reads `.debug_frame`, so `f`'s unwinding is
unread, never "resumes". In `debug_frame_unread.elf` every `.eh_frame` FDE reads and a third
`.debug_frame` FDE names `f`'s as its CIE: an address no frame covers stays unframed.
"""

import pathlib
import struct

TEXT_ADDR = 0x401000
F, G = TEXT_ADDR, TEXT_ADDR + 0x10

text = bytearray(b"\xcc" * 0x20)
# f: call g; ret
text[0x00:0x06] = bytes([0xE8, 0x0B, 0, 0, 0, 0xC3])
# g: ret
text[0x10:0x11] = bytes([0xC3])

EH_ADDR = 0x402000


def padded(body):
    """A CIE or FDE: its length, then `body` padded with DW_CFA_nop to a multiple of 8."""
    body = body + b"\0" * (-(len(body) + 4) % 8)
    return struct.pack("<I", len(body)) + body


# CIE: version 1, "zR", code 1, data -8, return address r16, pointers pcrel sdata4;
# def_cfa rsp+8, r16 at cfa-8: the state a call leaves.
eh_cie = padded(
    struct.pack("<I", 0)
    + bytes([1])
    + b"zR\0"
    + bytes([1, 0x78, 0x10, 1, 0x1B])
    + bytes([0x0C, 0x07, 0x08, 0x90, 0x01])
)


def eh_fde(offset, start, size, cie_at):
    """An FDE at `offset` describing `start..start+size`, whose CIE is at `cie_at`."""
    pointer = offset + 4 - cie_at  # the CIE pointer counts back from its own field
    begin = EH_ADDR + offset + 8  # pc_begin is relative to its own field
    return padded(struct.pack("<Iii", pointer, start - begin, size) + bytes([0]))




def write(out, eh_broken):
    """`eh_broken`: `f`'s `.eh_frame` FDE does not parse; else a `.debug_frame` FDE does not."""
    eh_frame = bytearray(eh_cie)
    # f: when broken, its CIE pointer names f's own FDE, which is no CIE.
    eh_frame += eh_fde(len(eh_frame), F, 0x06, len(eh_frame) if eh_broken else 0)
    eh_frame += eh_fde(len(eh_frame), G, 0x01, 0)
    eh_frame += struct.pack("<I", 0)
    debug_frame = debug_cie + debug_fde(F, 0x06) + debug_fde(G, 0x01)
    if not eh_broken:
        debug_frame += debug_fde(G + 4, 0x04, len(debug_cie))
    elf = image(bytes(eh_frame), debug_frame)
    pathlib.Path(__file__).with_name(out).write_bytes(elf)
    print("wrote", out, len(elf), "bytes")


# `.debug_frame` CIE: id 0xffffffff, version 1, no augmentation, code 1, data -8, return r16.
debug_cie = padded(
    struct.pack("<I", 0xFFFFFFFF)
    + bytes([1])
    + b"\0"
    + bytes([1, 0x78, 0x10])
    + bytes([0x0C, 0x07, 0x08, 0x90, 0x01])
)


def debug_fde(start, size, cie_at=0):
    """A `.debug_frame` FDE: its CIE's section offset, then absolute 8-byte start and size."""
    return padded(struct.pack("<IQQ", cie_at, start, size))


def image(eh_frame, debug_frame):
    """The ELF: `.text`, `.eh_frame` and `.debug_frame`, with one PT_LOAD through `.eh_frame`."""
    names = b"\0.text\0.eh_frame\0.debug_frame\0.shstrtab\0"
    name = {
        n: names.index(b"\0" + n.encode() + b"\0") + 1
        for n in (".text", ".eh_frame", ".debug_frame", ".shstrtab")
    }

    text_off = 0x1000
    eh_off = 0x2000
    debug_off = eh_off + len(eh_frame)
    shstrtab_off = debug_off + len(debug_frame)
    shoff = (shstrtab_off + len(names) + 7) & ~7


    def header(nm, kind, flags, addr, off, size, align):
        return struct.pack("<IIQQQQIIQQ", nm, kind, flags, addr, off, size, 0, 0, align, 0)


    sections = b"".join(
        [
            header(0, 0, 0, 0, 0, 0, 0),
            header(name[".text"], 1, 0x6, TEXT_ADDR, text_off, len(text), 16),
            header(name[".eh_frame"], 1, 0x2, EH_ADDR, eh_off, len(eh_frame), 8),
            header(name[".debug_frame"], 1, 0, 0, debug_off, len(debug_frame), 8),
            header(name[".shstrtab"], 3, 0, 0, shstrtab_off, len(names), 1),
        ]
    )

    # One PT_LOAD maps the file from offset 0 at 0x400000, through `.eh_frame`.
    phoff = 0x40
    segment = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, debug_off, debug_off, 0x1000)

    elf = bytearray(b"\x7fELF\x02\x01\x01\x00" + b"\0" * 8)
    elf += struct.pack("<HHIQQQIHHHHHH", 2, 0x3E, 1, F, phoff, shoff, 0, 64, 56, 1, 64, 5, 4)
    elf += segment
    elf += b"\0" * (text_off - len(elf))
    elf += text
    elf += b"\0" * (eh_off - len(elf))
    elf += eh_frame + debug_frame + names
    elf += b"\0" * (shoff - len(elf))
    elf += sections
    return bytes(elf)


write("debug_frame_twin.elf", True)
write("debug_frame_unread.elf", False)
