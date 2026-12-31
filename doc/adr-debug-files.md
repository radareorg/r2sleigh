# ADR: separate debug files and compressed debug sections

Status: built in round 20 (ROADMAP D940, D941).

## Problem

Distributions strip a program and ship its DWARF and `.symtab` as a second ELF
file (GDB manual, "Debugging Information in Separate Files"). r2s looked for no
such file, so a stripped program with its debug package installed was read as if
the package were not there. Compressed debug sections were handed to the DWARF
reader as they lie in the file: every type was lost and nothing said so.

## Search

`r2s` alone knows files (`crates/r2s/src/debugfile.rs`). It looks when the
program is an ELF, no relocatable object, and has no `.debug_info`. `<root>` is
each entry of `dir.debuglink`, separated by `:`, by default `/usr/lib/debug`.
The first proved file is used:

1. `<root>/.build-id/ab/cdef….debug`;
2. each name beside the program, then in `.debug/` there; again in the directory
   the program really is in, where it is reached through a link;
3. each name at `<root>/<directory of the program>/`, then at `<root>/`.

The names are the one `.gnu_debuglink` states, `<program>.debug` and
`<program>`. A link that states a path, not one file name, names nothing.
Nothing is fetched. `bin.dbginfo=false` turns the search off. Both keys are
radare2's, are read before the program opens, and are refused later in the
session.

## Proof

`r2image` judges bytes (`crates/r2image/src/companion.rs`, `Opening::offer`).
Every statement both files make is compared, and one that differs refuses the
file whatever else is equal:

| build ID | CRC of `.gnu_debuglink` | allocated sections | answer |
|---|---|---|---|
| differs | any | any | refused |
| equal or absent in one | differs | any | refused |
| equal or absent in one | equal or not compared | another address, name or size, or other bytes | refused |
| equal | equal or not compared | agree | used, `build-id` |
| absent in one | equal | agree | used, `debuglink crc` |
| absent in one | not compared | every byte held by both, and equal | used, `same bytes` |
| absent in one | not compared | agree, some bytes in one file only | refused: only the name matches |

- The CRC covers a whole file, so it is compared only for a file found under the
  name the link states.
- `--only-keep-debug` turns loaded sections into `SHT_NOBITS`; those agree by
  address, name and size and prove nothing.
- Another machine, class or byte order is refused first.
- A file prelinked or moved to other addresses is refused; nothing is slid.

`i` prints `dbg_file` (radare2's key) with the path and the proof, and one
`debug file refused:` line for each file rejected; `ij` has `bin.dbg_file`.
`idl` prints the link's name as radare2 does, then what was used and refused.

## Facts

The debug file is not a second source. `r2image` reads its DWARF with the one
reader, and its `.symtab` as the program's static table where the program has
none, each section index said again in the program's numbering. So a stripped
program with its debug file gives the unstripped build's answer.

## Sections

`DebugSections` (`crates/r2image/src/debug/sections.rs`) is the only place a DWARF
section is read; declarations, unit languages and `.debug_frame` take it from there.
zlib and zstd are decoded in the gABI form (`SHF_COMPRESSED`) and zlib in the
old `.zdebug_` form.

- Bound, checked before allocation: all compressed sections together may state
  4 MiB, or 32 times their compressed bytes where that is more, and never over
  1 GiB. GCC's DWARF compresses about 2 to 1.
- A stream must end at its stated size with its checksum. `object` ignores how
  a zlib stream ends, so r2image decodes zlib itself with the same `flate2`.
- One section that does not read leaves the DWARF unread: a missing
  `.debug_str` would leave records without names. `i` prints
  `debug section refused: <section>: <reason>`.
- A file completed by a DWZ file (`.gnu_debugaltlink`) is refused the same way:
  an unresolved origin loses a return type, which would read as `void`. Its
  `.symtab` still counts.

## Left out

dSYM, `.dwo`, `.dwp`, DWZ, headers, setting a file by hand (`obf`). The radare2
plugin and `r2sleigh-cli` open bytes and look for no file.

## Costs

One lookup a candidate path: 2 a name beside the program and in each root, 1 a
root for the build ID. Proof is O(sections log sections) and the bytes both
files hold, and O(file) for the CRC where the link names the file. The file is
mapped, not copied; decompressed sections live until the image is built.
