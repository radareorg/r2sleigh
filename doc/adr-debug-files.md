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
program is an ELF without `.debug_info`. A relocatable file that names a debug
file gets one line in `i` that it is not read: its DWARF needs relocations
applied. `<root>` is each entry of `dir.debuglink`, separated by `:`, by default
`/usr/lib/debug`. Files are tried in this order until one with DWARF is used
("Proof"):

1. `<root>/.build-id/ab/cdef….debug`;
2. each name beside the program, then in `.debug/` there; again in the directory
   the program really is in, where it is reached through a link;
3. each name at `<root>/<directory of the program>/`, then at `<root>/`.

The names are the one `.gnu_debuglink` states, `<program>.debug` and
`<program>`. A link that states a path or holds a control character names
nothing, and `i` says so. Nothing is fetched. `bin.dbginfo=false` turns the
search off. Both keys are radare2's, are read before the program opens, and are
refused later in the session.

## Proof

A build ID counts only from 8 bytes on (lld's `fast` is the shortest a linker
computes) and when it is not one byte repeated: `--build-id=0x00` gives every
program the same one. Any other is as absent.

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
- Another machine, class or byte order is refused first. So is a file that is
  not regular, or is larger than 1 GiB: a sparse file states any size for free.
- A file prelinked or moved to other addresses is refused; nothing is slid.
- `.debug_info` counts as DWARF when every unit header and the first unit's root
  entry read: O(units) and one abbreviation table. Otherwise it is damaged.
  Bytes after the last unit are a header that does not read. Damage below that
  root entry, or inside a later unit, is not looked for.
- A proved file with a damaged section is refused too, and so is one that adds
  nothing: no DWARF, and no symbol the program lacks (a copy of the program).
- The first proved file with DWARF is used and ends the search. One that adds
  symbols alone is used only where no file with DWARF follows; of several, the
  first is used. Until the search ends it is held as an open file, not mapped.
- The size, the modification time and the change time are taken before a file is
  judged and compared after it, and again when the image is built. One that
  changed is refused by name, the program opens without it, and the search does
  not start again. A file renamed over or deleted counts as changed, as its
  change time moves.
- Not seen: a write after the last check, which only a private copy would close,
  and one within the same step of the file system's clock (a few milliseconds)
  as the change before it. A file cut short while its map is read still ends
  the process.

What the proof cannot see:

- The build ID is the proof. One full ID copied onto another program of equal
  layout is accepted, as is code patched after the split, by ID or by CRC.
- `same bytes` covers what is loaded. Two builds that differ only in the names
  of functions or fields are equal there.
- A program without a section table has no layout to compare; its ID or CRC
  decides alone.

`i` prints `dbg_file` (radare2's key) with the path and the proof, and one
`debug file refused:` line for each file rejected; `ij` has `bin.dbg_file`.
`idl` prints the link's name as radare2 does, then what was used and refused.

## Facts

The debug file is not a second source. `r2image` reads its DWARF with the one
reader. The rows of its `.symtab` join the program's, each section index said
again in the program's numbering; one name at one address stays one symbol, so
a table `strip -K` left in part is completed. Where the two files name one
address differently, neither table outranks the other: `is` lists both names,
and the function takes a global before a local one and then the one that sorts
first, as with two names in one table. A stripped program with its debug file
gives the unstripped build's answer.

## Sections

`DebugSections` (`crates/r2image/src/debug/sections.rs`) is the only place a DWARF
section is read; declarations, unit languages and `.debug_frame` take it from there.
zlib and zstd are decoded in the gABI form (`SHF_COMPRESSED`) and zlib in the
old `.zdebug_` form.

- Bound, checked before decoding: all compressed sections together may state
  4 MiB, or 32 times their compressed bytes, and never over 256 MiB; the
  sections that hold entries (all but `.debug_str`, `.debug_line_str` and
  `.debug_line`) 4 MiB or 8 times theirs. Of 60 real files, all that state more
  than 4 MiB of entries compress them under 4 to 1. A larger file is refused
  with the reason, a legal one too: a debug file whose compressed sections state
  over 256 MiB has to be decompressed first
  (`objcopy --decompress-debug-sections`).
- The bound is on sections, not on what is built from them. A name shared by
  many entries is copied for each: 1,000 functions that share one 1 MiB name
  take about 1 GB, from a debug file of 8 KB. A plain program can state the
  same.
- Resident memory grows with the bytes decoded: the admitted size is allocated
  zeroed, and the system backs a page when it is written. `object` ignores how a
  zlib stream ends, so r2image decodes both forms itself, with `flate2` and
  `ruzstd`. A stream must end at its stated size, with its
  checksum where it has one; zstd may be many frames, as mold writes it.
- A Go unit declares no function: no parameter, result or local. Go lists
  results among the parameters, for some functions in one of two entries only,
  and gives a parameter in several registers no location, so a header would be
  wrong or short. `i` states it once. The unit does declare its objects: a
  global has one address and one type.
- `.debug_line` is decoded though no fact comes from it: gimli reads no unit
  whose line program header is missing.
- One section that does not read leaves the DWARF unread: a missing
  `.debug_str` would leave records without names. `i` prints
  `debug section refused: <section>: <reason>`.
- A file completed by a DWZ file (`.gnu_debugaltlink`) is refused the same way:
  an unresolved origin loses a return type, which would read as `void`. Its
  `.symtab` still counts.

## Left out

dSYM, `.dwo`, `.dwp`, DWZ, headers. The radare2 plugin and `r2sleigh-cli` open
bytes and look for no file.

Three parts of the design are not built:

- `obf`, a debug file named by hand. A user names its directory with
  `-e dir.debuglink=<dir>`; a file under another name is not found.
- The address map. A debug file whose sections lie at other addresses, such as
  one of a prelinked program, is refused, so its types and names are not read.
- `bin.dbginfo=false` in the harnesses that grade stripped programs. A debug
  file on the machine with the program's build ID would give a stripped run the
  debug build's names and types.

## Costs

One lookup a candidate path: 2 a name beside the program and in each root, 1 a
root for the build ID. Proof is O(sections log sections) and the bytes both
files hold, then O(file) for the CRC where the link names the file, read in
chunks that hold no memory. The file is mapped, not copied. Its sections are
decompressed once, for the proof. Those of a file with DWARF live until the
image is built; those of a file without are released when it is judged, so one
file's sections are in memory at a time. For the image nothing reads the
sections of a file without `.debug_info` but `.debug_frame`, which alone is
decoded a second time.
