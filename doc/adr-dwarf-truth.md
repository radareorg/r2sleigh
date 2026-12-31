# ADR: the DWARF-truth corpus

Status: built (D809). The measure every round after 20 is graded by (ruling 2026-12-18).

## Problem

The source-gold gate (`scripts/differential_truth.py`, D70) grades one fact family, the signature, on a handful of
fixtures and test binaries. The census and certification read what r2s prints and judge it against itself; the
equivalence gate (`tests/equiv`) runs the rendering, which proves behaviour on the vectors it draws but states
nothing about whether a local, a struct member or a loop is the source's. None of them answers: how close is r2s's
C to the C the binary was compiled from, on real programs, per fact?

## Decision

A pinned corpus of real C programs is built with `-g` at `-O0`, `-O2` and `-O3` for x86-64 and aarch64, each build
is stripped, r2s's `pddj` on the stripped copy is graded against what the debug copy's DWARF (and, for control, the
preprocessed source) says, and the counts are an up-only ratchet. It reuses, and owns nothing that, the source-gold
and equivalence gates own:

| Fact | Owner reused |
|---|---|
| reading DWARF (`readelf`), placing a function at its entry | `tests/equiv/dwarf.py` (`Dwarf`, `placed`, `function_symbols`) |
| spelling and comparing C types, the word/carrier typedefs that mark doubt | `scripts/c_types.py`, `source_verdict.verdict` |
| asking r2s for many functions and reading `pddj` | `tests/equiv/r2s_batch.py` |
| compilers, sysroots, strip, the toolchain record | `tests/equiv/target.py` (`X86_64`, `AARCH64`) |

### Corpus

`tests/dwarf_truth/corpus.json` pins 25 source archives by sha256, each with its URLs (the upstream tarball or
git-rev codeload URL, then an immutable mirror: a GitHub release asset, a snapshot.debian.org file named by its sha1
or a Wayback capture) and links 32 programs from them: zlib (with minigzip), bzip2, lua, the sqlite 3.45.1
amalgamation with its shell, cJSON, eight sbase tools (cat, cut, od, sed, sort, tr, uniq, wc: each graded on its own
unit, not libutil), md4c with md2html, tinyexpr, miniz, stb_image, lz4, libdeflate, linenoise, inih, utf8proc, mujs,
sdb (radare2's key-value store, MIT), xxHash, parson, tiny-AES-c, Monocypher, lodepng, picohttpparser, zstd
(library, no assembly) and jsmn. Every license is permissive (recorded per source). A library with no `main` is
linked with an empty one and `--gc-sections` is not used, so every function stays.

Each build is `gcc -g -O<n> -no-pie -fno-pie -w -Wl,--emit-relocs -ffile-prefix-map=<cache>=/dwarf-truth`, the same
compiler table `tests/equiv` uses (`gcc` and `aarch64-linux-gnu-gcc` 13.3 on ubuntu-24.04), then
`strip --strip-all`. `--emit-relocs` keeps the link's relocations in the debug copy only (strip removes them): they are the
truth of which global an instruction addresses on aarch64, where `adrp`/`add` pairs name no address. The prefix map
keeps the cache path out of every binary. Sources and binaries are never in git: `archives.py` fetches into
`$DWARF_TRUTH_CACHE` (default `target/dwarf-truth`) from the first URL whose body has the pinned sha256 (each URL
tried briefly again on a network error, every URL and the hash it served named when none matches), and rebuilds a
binary only when its recipe (argv and compiler version) changes. A mirror is added only after its bytes were
downloaded and matched the pin; a pin is never changed to fit a host. CI caches `archives/` keyed on the pins alone
and the rest of that directory keyed on `corpus.json` and `build.py`, so a harness edit downloads nothing again.

The baseline records the toolchain (`build.toolchain`, the `--version` line of each compiler) the way
`tests/equiv/baseline*.json` does, and a run under a different toolchain refuses to grade (exit 2). The runner
image's gcc is not that record: ubuntu-24.04 shipped `13.3.0-6ubuntu2~24.04.1` while the archive and the baseline
held `~24.04.2`. So every CI job that builds with gcc installs the release the baselines name through one
action (`GCC_13` in `.github/actions/gcc-13`, every gcc-13 package of the x86-64 compiler and of the aarch64 cross
toolchain pinned to it; one toolchain everywhere, ruled 2026-12-19, so the equivalence ratchets run on a host with
that release too), and `scripts/test_ci_plan.py` fails where a job, the pin and a baseline disagree. A toolchain bump is a deliberate change of
both, re-recorded under `--truth-changed`; it is never matched by recording under whatever a runner carries.

### Truth

Read from the debug build, per function placed at a FUNC symbol's start, from gcc's DWARF only (`GNU C`):

- **signature**: the result type, the parameter count, each parameter's type (`DW_TAG_formal_parameter`);
- **locals**: every `DW_TAG_variable` under the subprogram and its lexical blocks with a frame location, its type,
  and its slot: `DW_OP_fbreg` against a `DW_OP_call_frame_cfa` frame base, as an offset from the stack pointer at
  entry (x86-64's CFA is 8 above it; aarch64's is it);
- **structs**: for a parameter or local that is a pointer to a struct, each member's offset, size and type
  (`DW_TAG_member`, `DW_AT_data_member_location`), a nested struct flattened into its members at their outer
  offsets (a layout states scalars, not nesting); arrays and unions stay whole, and a part of one stated inside it
  is missing, not wrong; an array's extent is every dimension's (`int a[2][3]` is 24 bytes); a scalar array stated
  whole is graded by its innermost element's type, one stated by single elements is never right ("The form of a
  member" below), and an array of structs is one member ("An array of records" below);
- **globals referenced**: every data object (an `OBJECT` symbol with a DWARF variable at its address) that an
  instruction of the function addresses, in every range of its code ("Globals" below): on x86-64 the disassembler's resolved `# addr` and absolute operands
  inside a data section, on aarch64 the `R_AARCH64_*` relocations `--emit-relocs` kept. gcc addresses static data
  through a section anchor plus an offset: an object that is only such an anchor is no reference ("An anchor" below),
  and the objects reached from it are not added to the truth, so a reference r2s states that the truth
  lacks is graded silently wrong only where the function forms no address in that object's section at all;
- **control**: loop, switch and case counts. DWARF states no loop and no switch: lexical blocks bound scopes, not
  loops, and line rows cannot tell a `for` from a `goto`. So control is counted on tokens (`tests/dwarf_truth/source.py`)
  of the unit after the preprocessor under the build's own flags, matched to the DIE by name, file and
  `DW_AT_decl_line`, and counted the same way on the C r2s prints. A `for`/`while` is a loop (`do` closes with a
  `while`), `switch` a switch, `case` a case; a `goto` loop is none, on either side, and neither is a braced
  `do { } while (0)`, whose body runs once (ruling 2026-12-27, ROADMAP D887). A function that inlines
  another (`DW_TAG_inlined_subroutine`: zstd's always-inline templates even at -O0) has its control and local
  count ungraded: its code is no longer its own source's.

### Globals

A function's code is what its DIE states (`Subprogram.code`, `tests/equiv/dwarf.py`): the one range of
`DW_AT_low_pc` and `DW_AT_high_pc`, or every range of its `DW_AT_ranges` list (ROADMAP D881). gcc splits a function
into a hot and a cold part at -O2 and gives it a list and no `DW_AT_high_pc`. Read by `DW_AT_high_pc` alone its length
was 0, so its truth held no global but its first instruction's, and every other global r2s named in it was graded
silently wrong.

- `truth.read` collects references range by range. The cold part's count once with the hot part's, and code between
  the two parts is another function's and does not count.
- readelf prints a list's addresses with its base added. A base selection is a row of its own in three spellings (an
  address, DWARF 4's all-ones marker and an address, DWARF 5's index and an address) and is no range.
- A function whose extent no DWARF states readably, or that two sections state differently, is ungradable under that
  reason. No function of the 12 builds measured is. One stated to be of length 0 (a body gcc proved unreachable) has
  an extent, which is empty, and is graded.
- `Subprogram.size` stays `DW_AT_high_pc`'s one length. The equivalence gate reads it where no symbol states a size,
  for the immediates and the extent of the function under test, and both need one contiguous run from the entry.

**An anchor.** On aarch64 gcc forms the address of one object and reaches its neighbours from it by an offset. The
relocation names the first object, which the source function never mentions, so no fact is expected of it (ruling
2026-12-31, ROADMAP D924). The use is proved from the code by the dataflow of "A member the function never accesses", not
guessed from the name. An object is an anchor of a function where all of this holds:

- the function forms an address inside the object and adds a stated amount to it;
- no load, store, comparison, index, call, return or stored pointer uses an address inside the object;
- every address reached from it is used, and lies in another object the DWARF states;
- the function's code is followed whole.

An anchor r2s names all the same is a claim and is graded as before, so no correct count falls. Every other global stays
expected. One limit: an index by a register that starts exactly at the object's end is read as one into the next object,
and a loop running backwards would look the same. 80 anchors have such an index; in all 80 the x86-64 build of the
function names the next object and not the anchor.

A use is whatever `decode.py` does not state as harmless: a comparison in any form (`subs xzr`, 32-bit, `ccmp`), a branch
on the address (`cbz`), arithmetic on it other than adding a stated amount, and any instruction of no row.

Measured 2026-12-31 on the saved answers of r2s 7298b9b2f, 192 cells a side: 1,327 globals are anchors, all in aarch64
O2 and O3. 1,290 missing facts leave the stripped cells and 1,290 the debug ones; the others are anchors r2s names, which stay
correct. No other fact moves. In 58 of them the first version of
the proof saw no anchor; every use in those reaches another object.

Measured 2026-12-26 on the 12 full-tier builds on the build host: of 3,266 graded functions, 30 had no extent (26 in
x86-64/O2/sqlite, 4 in x86-64/O2/zlib) and 0 have none now. In x86-64/O2/sqlite the truth grows from 598 globals to
676, and no function loses one. `globals.referenced` there, on the same answers before and after:

| r2s | grader | correct | marked | silently_wrong | missing |
|---|---|---|---|---|---|
| #553's head | before | 558 | 2 | 68 | 40 |
| #553's head | after | 628 | 0 | 0 | 48 |
| `r2s-549` | before | 561 | 7 | 70 | 37 |
| `r2s-549` | after | 638 | 0 | 0 | 38 |

The new missing facts are all in sqlite3Pragma: 8 on the first binary, 1 (zFake) on the second. The other classes
are identical. The two facts newly silent in `r2s-549` against #553's head (likeInfoNorm and likeInfoAlt) are correct.

Measured 2026-12-27 on all 192 cells with r2s at 32bfe0bfb's engine, against CI's reports of 32bfe0bfb under the old
harness: 8 cells move and 184 are identical. Only `globals.referenced` moves, and no fact is newly silent:

| Cell | correct | marked | silently_wrong | missing |
|---|---|---|---|---|
| x86-64/O2/sqlite | +70 | -2 | -68 | +8 |
| x86-64/O3/sqlite | +79 | -2 | -77 | +8 |
| x86-64/O2/sdb | +1 | 0 | -1 | +5 |
| x86-64/O3/sdb | 0 | 0 | 0 | +3 |
| x86-64/O2/zlib and x86-64/O3/zlib, each | +3 | 0 | -3 | 0 |
| x86-64/O2/mujs and x86-64/O3/mujs, each | +1 | 0 | -1 | 0 |

Each fact that moves belongs to a function whose DIE states a range list. The gcc 13.3 builds split no function
for aarch64 and none at -O0, so those cells cannot move.

### Grading

Each fact is **correct**, **marked** (wrong, and r2s states its own doubt about that fact), **silently_wrong**
(wrong and asserted), **missing** (the source has it, r2s states nothing, refused, or found no function there) or
**never_accessed** (a missing struct member the function's code never touches: "A member the function never accesses").
Ten fact classes:

| Class | Graded where | Correct when |
|---|---|---|
| `signature.return` | result void or integer class | type equal, as source-gold |
| `signature.param_count` | every function | count equal |
| `signature.param_type` | every parameter integer class | type equal, by position |
| `locals.count` | -O0 | r2s's local count equals DWARF's |
| `locals.slot_type` | scalar local with a frame slot | r2s names that slot (`stack_mN`, `stack:` location) with the type |
| `struct.member` | pointer-to-struct parameter or local | the record r2s names at that position, by tag or typedef ("A record's name"), lays a member at the offset with the size and type |
| `globals.referenced` | each object the code addresses | r2s's code names an address inside it; one it names that the code does not is silently wrong |
| `control.loops` | -O0 | count equal |
| `control.switches`, `.cases` | -O0, a switch the binary jumps through a table for | count equal ("Switches") |

### Marked

A fact is marked only by r2s's doubt about that fact, never by a residual elsewhere in its function
(`tests/dwarf_truth/facts.py`, `Doubts`):

| Fact | Marked by |
|---|---|
| a type (return, parameter, slot, member) | its spelling: a carrier, hole, unproven or word typedef (`source_verdict.verdict`) |
| a type spelled `r2sleigh_unproven_u8*` | its spelling, only where the source's type is itself a pointer (below) |
| `signature.return` | also an `unproven-return` or `unspecified-above` residual, or an `UnprovenReturn` gap |
| `signature.param_count` | an `unadmitted-argument` residual or unassigned read, or a `variadic-tail` read |
| a member r2s lays at the wrong offset | its member spelled through a carrier or hole typedef |
| a spurious `globals.referenced` | every statement that forms the address is a residual's |
| `control.*` | a gap that ends control (`GapKind::ends_control`: an unresolved indirect branch, a transfer not followed) |
| `locals.count` | `verdict.source_local_count_unknown` ("A local's origin"), and nothing else is marked by it |
| `control.loops` | also `verdict.loop_count_incomplete` ("A cycle written with goto"), and nothing else is marked by it |

`r2sleigh_unproven_u8*` is how r2s spells a pointer whose pointee no evidence proves (ROADMAP D883). It makes two
claims: that the type is a pointer, which r2s asserts, and what it points at, which r2s doubts. Only the second is
marked (`source_verdict.unproven_pointee`):

| Source type | Verdict |
|---|---|
| a pointer of any depth (`void*`, `char*`, `struct s*`, a function pointer, `char**`, `uint8_t (*)[4]`, `char *(*)[4]`) | marked |
| no pointer (`uint64_t`, `void`, a struct, an array: `char *[4]`) | silently wrong: the pointer is asserted, and it is wrong |

What a pointer points at is the pointee, and a further pointer is part of it, so the doubt covers the depth (ruling
2026-12-27, widening the first one from depth one). `char *(*)[4]` is a pointer, to an array of pointers, so it is
marked. `char *[4]` is an array, which is no pointer: as a local's type it is silently wrong. As a parameter C makes it
`char**`, which is marked, and as a struct member each element, a `char*`, is graded by itself.

The gate can therefore no longer report a missed pointer level. Where r2s prints `r2sleigh_unproven_u8*` for a `char**`,
the fact is marked like one for a `char*`, and no count tells the two apart. A stated level is still graded:
`r2sleigh_unproven_u8**` claims a depth, and `uint64_t*` for a `char**` is silently wrong.

It is never correct, not even against `uint8_t*`. The rule reads that one spelling. Another width
(`r2sleigh_unproven_u64*`), another typedef (`r2sleigh_result_u8*`), a qualifier or a second `*` is graded as before,
and so is `void*`, whose spelling states no doubt. A misplaced member is not marked by it, and a value where the source
returns `void` stays silent. A scalar array's elements stated one by one are graded by the worst of them, so a marked
element hides no silent one after it.

Measured 2026-12-27 by judging again each silent type fact of two 192-cell reports, without running r2s. In #544's
(external) report 0 facts move: it has no such spelling. In #550's (external) report 936 `signature.param_type` facts
move from silently wrong to marked, and at most 145 `struct.member` facts, since a member stated element by element
stays silent where a later element is. 4 parameters stay silent (the source has `uint64_t`). None moves to correct.

The reports cannot give two counts exactly. They hold no layouts, so the 8,143 silent recovered tags of #550's were not
judged again: 7,673 have another silent member and stay silent, an estimate from their member facts, and the other 470
may turn marked. None can turn correct, since one marked member prevents it. They do not name marked facts, so the
element order may turn at most 73 marked `struct.member` facts silent in #550's report and 72 in #544's, which is every
marked member they hold. It moved no fact of the 192 cells graded at 32bfe0bfb's engine, which spells no
`r2sleigh_unproven_u8*` in any silent fact. These counts are of the rule at depth one.

The wider rule moves none of them either. The spelling is in 0 of the 33,588 answers 32bfe0bfb's r2s gives over the 192
cells, and both harnesses grade those answers alike, fact by fact. `baseline.json` records the fingerprint alone.

A pointer to a tag r2s recovered (r2types's record names, `fcn_<entry>_arg<slot>` and `fcn_<entry>_at_<address>`,
`source_verdict.RECOVERED_TAG`) is graded by layout, not by name (ruling 2026-12-23, `source_verdict.recovered_verdict`,
shared by both gates). DWARF's pointee is laid out as `struct.member` lays it, nested structs flattened in place.
r2s's `struct` is laid out as the target ABI's compiler lays it (x86-64 SysV and AAPCS64 agree on every type r2s
prints: a scalar aligned to its size, an array to its element, a struct to its strictest member and padded to a
multiple of it; `source_verdict.layouts`, checked against `cc`'s and clang's `offsetof` by
`test_differential_truth.AbiLayout`), its nested structs flattened alike, and each member it states is compared at its
offset. A member the gate cannot lay out (an enum, an unknown typedef, an incomplete record), an attribute after the
brace or two different definitions of one name leave the bytes from there unknown: what precedes is graded, the rest is
marked, and `struct.member` counts DWARF's members past it missing and names the line ("The member lines the gate
reads"). A `union` spelling is never graded by a `struct`
of its tag:

| Case | Verdict |
|---|---|
| every stated member equals DWARF's member at that offset, in size and type (a pointer member to a recovered tag by the same rule) | correct |
| a stated member disagrees: another type or size, one member over two of DWARF's, an integer where DWARF has a pointer, or bytes DWARF states as padding or past its size | silently wrong (marked where the fact's own doubt marks it) |
| no member disagrees, but one is not shown right: inside a union or an array of aggregates, a pointer to an incomplete type, or wholly in bytes DWARF leaves unstated: past a scalar pointee, the bytes a bit-field's bits lie in, or from a struct's last, flexible (zero-size) member on | marked |
| DWARF states no layout for the pointee (a union, `void`, a declaration, a member or bit-field of no stated size), or r2s's `struct` cannot be read | marked |

An array DIE (a member's) is graded as the pointer it decays to; a recovered tag met again inside its own members is
taken as matching, so a recursive record is judged by its other members. The unstated bytes are local: a bit-field or
flexible member elsewhere in the struct leaves padding and the bytes past its size stated. A zero-size member that is
not last states no byte, and a nested struct's flexible tail stops at its end unless it is the outer tail
(`source_verdict.members_of`).

The spelling is the mark: a tag r2s did not name as recovered, and `void*` for a known pointee, are graded as any other
type and stay silently wrong.

Before this rule a residual anywhere marked every fact of the function. D800's restored canary check reads the guard
held from entry, which leaves a `held-from-entry` residual, and that moved about 1,250 parameter types (and members,
local counts and returns) of the same functions from silently wrong to marked, though nothing about them had changed.

Counts of locals and control are graded at `-O0` only: an optimiser unrolls, merges and drops loops and
variables, so the source's count is not a fact of the `-O2` binary. Type, slot, member and global facts are graded
at every level, because they stay facts of the code (an `-O2` local in a register has no slot and is not graded).

A function is ungradable, and named under its reason, where source-gold's predicate refuses it (`declared`), or
where two DIEs share its entry. Every fact is counted per build cell (`<arch>/<opt>/<program>`) and class, and the
report gives per program, per level, per arch and overall totals.

### A record's name

r2s prints a record under its tag (`struct T`) or, where the source gives an untagged struct only a typedef's name,
under that name (`T`; [declared types](adr-declared-types.md), "The name of a record"). `struct.member` reads the members
of both and compares each as before (ROADMAP D889, ruling 2026-12-28, "Read both spellings"). Before it only `struct T`
was looked up, so every member of `typedef struct {...} T;` counted missing, right or wrong.

`source_verdict.layouts` keys each layout by the type as C spells it, so `struct T` and `T` are two records (C17
6.2.3), and neither is ever read for the other. A name states a layout only where every definition of it is one
readable struct:

| r2s prints | Members under `T*` |
|---|---|
| `typedef struct {...} T;` | compared, so a wrong one is silently wrong |
| only `struct T {...};` | missing: `T` is another name |
| `typedef struct r2sleigh_incomplete_T T;`, a typedef of a scalar, a pointer, a function or an array | missing: no layout |
| `typedef union {...} T;` | missing under a pointer; compared arm by arm as a member |
| an attribute after the brace, a tag and a typedef in one definition, two declarators | missing, unread by name |
| a readable `T` beside any of these or beside a different `T`, in either order | missing: the two disagree |

A typedef's record held by value is flattened in its holder, as a tag's is. A recovered record is always a tag, so
`recovered_verdict` reads `struct fcn_...` alone. The verdict on the type itself does not change: `T*` and `struct T*`
differ, and `size_align` sizes a typedef only where the C gives it a readable struct.

Three gaps stand, none of them new, and none grades a wrong member under a typedef that it would not under a tag:

- A typedef's name says neither `struct` nor `union`, so a struct printed as `typedef union {...} T;` grades `T*`
  correct and every member missing. A tag's keyword makes the parameter silently wrong.
- A union member printed as an integer of its size grades correct, and a wrong member named `_pad...` grades missing.
- A source record named as a `<stddef.h>` type (`size_t`) is read as that integer: its parameter grades silently wrong.

The same answers under both harnesses (192 debug cells; correct, marked, silently wrong, missing over all classes):

| Engine | Before D889 | After |
|---|---|---|
| e54266b38, which prints every record as a tag | 309,644 / 16,106 / 5,966 / 1,092,343 | the same, fact by fact |
| 5b27e9906 (D888) | 297,613 / 16,106 / 1,749 / 1,108,591 | 313,761 / 16,106 / 1,849 / 1,092,343 |

The 100 members that turn silent are silent at e54266b38 too. 70 are the engine's: sdb's `bool` members print as
`uint8_t`. 30 were the grader's: zstd's `const BYTE *ip[4]` printed right, but the element of an array member was read
with every qualifier dropped, so `const uint8_t*` was compared with `uint8_t*`. D897 (below) reads its `const`.

### An array of records

DWARF states `struct T t[4]` as one member of 64 bytes. The layout of r2s's C flattened the same line into 12 members,
so a right answer was silently wrong (`expected 64 bytes at 8, said 2 at 8`). Now `source_verdict.records` also keeps
each such array whole, and `struct.member` compares it as one member (ROADMAP D896, ruling 2026-12-29):

| r2s states | Verdict |
|---|---|
| the same offset, size, count and element name, and every member of the element right | correct |
| another count, element name, offset or size, `struct T t` for `struct T t[1]`, or `t[6]` for `t[2][3]` | silently wrong |
| the array right and a member of the element wrong | silently wrong |
| the array right, and in the element a member missing or stated only in part (`int32_t a;` and padding for `int a[4]`), a bit-field or a type DWARF only declares | missing |

The element is compared by name, as a pointer's target is, and then member by member, so a record under the right name
with a wrong body does not pass. Arrays inside the element are compared the same way. Every other member, and
`recovered_verdict`, still reads the flattened layout.

### The member lines the gate reads

The gate read a member line as a type, a name and at most one dimension. A function pointer, a pointer to an array, an
array of two dimensions, a union or a bit-field ended the layout, and every member from there on was missing: 18,209 of
the debug builds' missing facts at 289f647c6, 17,712 of them behind a function pointer. The user ruled on 2026-12-31 that
the gate reads these lines (ROADMAP D921). `source_verdict.member_line` now parses each line with the declarator parser
the prototypes use (`c_types.Parser`), so it reads every form `r2types::c_object_declaration` writes, nested ones too.

| r2s's line | Verdict |
|---|---|
| a pointer to a function or an array, any depth, or an array of them | compared as a type: a wrong result, parameter, `...` or dimension is silently wrong |
| an array of several dimensions | the element's verdict, and silently wrong where two or more dimensions differ from the source's |
| a union by value (`union V v`, or its typedef's name) | each arm against the source's arm of that name, else against any arm it equals: a wrong arm is silently wrong, an arm of the source left out makes the member missing, all arms right is correct |
| a union where the source has another member, or an array of one where the source has one | silently wrong |
| a bit-field | a claim of r2s's alone: silently wrong where the source has no bit-field of that type at those bits, or gives its name to other bits |
| a bit-field on bytes the source gives a whole member | silently wrong, at that member |
| a pointer to a function or an array where DWARF's type cannot be spelled | missing; silently wrong where the source has no pointer there |
| an object's own `const` (`const char* const names[3]`) | dropped where the source declares it, as in the truth; wrong where it does not |

DWARF's bit-fields are still no fact of their own, so a right one adds nothing to correct. Bit-fields are laid out as
both ABIs do (SysV 3.1.2, AAPCS64 8.1.8: a field stays inside one unit of its type), and unions by their largest arm and
strictest alignment. `AbiLayout` checks both against `cc` and clang for x86-64 and AArch64 on generated records.

**A line the gate cannot read** (`enum e pick;`, `__int128_t pick;`, an unknown typedef, `int32_t x[]`) ends the layout,
as before. Each fact it can touch is missing in the bucket `unread_line`, and its detail quotes the line. Members laid
before the line are graded, so a wrong one there is still caught. A definition whose braces or tail the gate cannot read
and a second, different definition of one name are named the same way. A record r2s only declares is r2s's own gap and is
missing with no bucket. Reports count the bucket; the baseline records none.

**A bit-field's first bit** is stated in one of three forms, and `source_verdict.first_bit` reads all of them:
`DW_AT_data_bit_offset`; `DW_AT_bit_offset`, counted from the storage unit's most significant bit, which DWARF 2 and 3 use
and gcc 13 still uses for a union's arm under DWARF 5; and nothing, which in a union is bit 0. In a struct a field that
states neither has no known bit and is compared with nothing.

Not caught, as before: a union of the source printed as any one type of its size (an integer, `double`, `char *`,
`int32_t[2]`) is correct; so is `int32_t m[6]` for `int m[2][3]`. New with these lines: `void (*v)()` for the source's
`void (*v)(void)` is correct, as a C prototype with no parameters states none.

On the saved answers of 192 cells, no stripped fact moves. In the debug builds, answers of the engine before slice 1 of
the declared types gain correct members, all of them missing before, and answers of slice 1 gain more (ROADMAP D921
states the numbers). No fact becomes marked or silently wrong, and no line of either engine is left unread.

Cost: O(members stated) to read, O(r2s's arms * the source's arms * members of an arm) per union, O(r2s's bit-fields * the
source's) per record.

### A member the function never accesses

A stripped binary states nothing about a member that the function neither loads nor stores through its pointer, so
`struct.member` counts it `never_accessed` and not missing (ruling 2026-12-31, ROADMAP D922). Three conditions, all
needed: the build is stripped, r2s's record states no byte of the member and has no unread line, and the machine code
proves that no byte of it is accessed. A member r2s does state is graded as before, right, marked or wrong. A debug
build names every member, so there the verdict does not exist.

The proof is `tests/dwarf_truth/access.py`, a forward dataflow over the disassembly that `truth.read` already takes. It
reads no r2s output. A value is a set of (root, offset); the roots are the pointer parameters in their argument
registers, the named pointer locals in their frame slots and in the register each value came in, and the entry stack
pointer. The proof is of a negative, so an unknown always counts as an access: a member stays missing wherever the code
leaves an open question.

**The instructions are a closed list.** `tests/dwarf_truth/decode.py` states, per mnemonic and operand form, what each
instruction loads, stores, moves and computes. A mnemonic or a form of no row ends the proof for every pointer of the
function; there is no default. A width comes from the operand's register, the suffix or the mnemonic's row, never from a
guess, so a store overwrites its own bytes and no neighbour's. The list covers all but 2,086 (AVX) of the 5,737,603
instructions of the 192 cells.

Every row is checked against a second implementation. The forms are generated from the tables of `decode.py`: on x86-64 each
mnemonic with each combination of operand kinds and widths, on AArch64 every value of bits 10 to 31 of the encoding. llvm-mc
must assemble a form and unicorn 2.1.4 must run it; a form that one of the two refuses has no row. One instruction runs with
random registers and memory, and again with one register or one stack slot changed. A register or byte that changes with a
value must carry that value in the model, a value the model states must be the one the machine has, and every byte accessed
must be stated. 11,499 forms ran, 2,356 of x86-64 and 9,143 of AArch64. 11,201 were compared and none is wrong now; the other
298 move the stack pointer by an amount the model does not take, so they always end the proof. The check found, for one, that
an 8-bit `mul` had been stated to write `rdx`.

So AVX, SHA and `syscall` have no row on x86-64, and `svc`, SVE, authenticated calls and returns, `hvc`, `dc zva` and most
system registers have none on AArch64. Four SSE loads (`cvtdq2pd`, `cvtps2pd`, `roundsd`, `roundss`) read more in unicorn
than on a processor; their widths were measured with the operand at the end of a page.

| The pointer | Why nothing is known |
|---|---|
| is passed on, returned, or stored outside a known frame slot | code the analysis does not read may access any member |
| lies in a slot whose address leaves the function | the slot may be read or written elsewhere |
| is moved or indexed by an amount the code does not state | the access may reach any member |
| is accessed outside its struct's bytes, or steps along an array | the access is to a neighbour, whose member it may be |
| is copied in part, as two halves | the halves may be joined again: a part counts as the pointer |
| lies in the outgoing stack area at a call that reads its arguments from there | an argument, whatever its neighbours' sizes |
| is a local's value and may be one of several | which one the local holds is not known |
| is a local's value and came in a register the callee saves | the register may be a global variable (`register struct S *cpu asm("r12")`), read beside the local |

The whole function stays unproved where an instruction has no row, a jump goes through a register or a table, or the
stack pointer moves by an amount the code does not state. An amount the code puts in a register is followed exactly: gcc
writes `mov x13, #0x13f0; sub sp, sp, x13` for a large AArch64 frame.

A call to a function whose DWARF prototype is known takes the argument registers the prototype fills; any other call takes
them all, and what the outgoing area holds. A parameter kept in a frame slot is asked at both places.
The question is asked of one pointer: a second pointer of the same type (`p->next->a`) says nothing about `p->a`.

For each cell the old missing count is the new missing count plus `never_accessed`; `graded`, `correct`, `marked`,
`silently_wrong` and the list of silent facts do not change. No gate reads the new count: `compare` reads `correct` and
the silent facts, `truth_moved` reads `graded`. So a report or baseline from before D922, which lacks the key, compares as
before.

Measured 2026-12-31 on the saved answers of r2s 7298b9b2f, 192 stripped cells: 194,115 of 1,112,366 missing members become
`never_accessed`, and nothing else moves. 25 of the 6,013 that the first version of the proof did not reach were read
beside the disassembly, and are right. As a second method the machine code of all 192 cells ran in an emulator with branches
forced at random: 6,402 functions, 195,585 members asked behind parameters and locals. It finds no access, call, return or
store that contradicts the proof. The proof adds 106 s of CPU over the 192 cells, 30 s of them in the aarch64 O0 cells.

### The form of a member

The bytes and the types of an answer can be right while its C states another record. The user ruled on 2026-12-29 that
such an answer is wrong, on a plain record and in an element of an array of records. r2s's own `_pad` members state no
field and are never wrong here.

**An array written as separate members** (ROADMAP D903, D911). `int32_t a0; int32_t a1; int32_t a2; int32_t a3;` for `int
a[4]` was correct, because each element was graded alone. `facts.separate_members` now reads the elements together:

| r2s states a scalar array by single elements | Verdict |
|---|---|
| an element of another type | silently wrong, as before |
| an element of a doubted type, the others right | marked, as before |
| each right, and together they fill the array | silently wrong |
| the same, where every element is a member of a record r2s recovered (`fcn_10_arg0`) | missing |
| each right, and a part of the array is left out (`int32_t a;` and `int32_t _pad[3];`) | missing, as in an element of an array of records (D896) |

The last row holds for an element of an array of records too, so D896's own check of a part is gone:
a member is correct only where r2s's C states its whole extent.

A record r2s recovered has no declaration, so its members claim the bytes the code reads and no form (ruling later on
2026-12-29). The struct that states the elements decides: a declared struct held by value in a recovered record stays
silently wrong, and a recovered one held in a declared record is missing (`facts.in_recovered`). An element of an array
of records names its element, so a recovered name there is silently wrong before its members are read.

Two answers stay silently wrong until they are ruled on. An array of records written as separate right members in a
recovered record is misplaced. An array of the source whose elements r2s states half in a declared struct and half as
plain members of a recovered record is one written as separate members.

Two shorter arrays (`int32_t a[2]; int32_t b[2];`), and records written one by one for an array of records, were
silently wrong before and stay so. One element for an array of one (`int32_t a;` for `int a[1]`) stays correct.
`recovered_verdict`, which source-gold shares, still grades an element of an array alone.

**An invented member in padding** (ROADMAP D904). `struct.member` walked the source's members only, so a member r2s's C
states in bytes the source pads was read by nothing. `truths.padding` lists each run of bytes no member holds; a
bit-field's bytes, a flexible array's tail and a union's extent are not padding. `facts.invented_members` yields one
fact for each member of r2s's that starts in such a run and covers no member of the source. It is silently wrong, or
marked where the member's own type states r2s's doubt. On a plain record the fact is a claim of r2s's alone, as a
global the code does not reference is, so the counts of the truth do not move with the engine. In an element of an
array of records it makes the array wrong. Three cases are left as they were:

- a `_pad` member is never invented;
- a member in padding of a tag r2s recovered and named after a function is judged once, by the pointer's type ("Marked"
  above: silently wrong). Those are the 12 such members of the stripped answers, lua's `GCObject` read as the
  larger object that holds it and sqlite's `Index`;
- a member that starts past the size of a plain record is not compared, and neither is a member after one whose size
  the grader cannot read (`UNKNOWN`).

An array of no elements that stands in padding is called invented too, the source's own `int z[0]` in `struct { signed
char c; int z[0]; long l; }` with it: a known false alarm. DWARF's laid-out members leave such an array out, so the
grader does not know it. One outside padding is not judged. The fix is a change of its own, because an answer with a
wrong name may be caught by this alone.

**Two members swapped** (ROADMAP D905, D912). Two members of one type that trade places leave every offset, size and
type right. So do two members of different types whose names alone trade places (`int16_t y; int32_t x;` for `int16_t x;
int32_t y;`), which the user ruled wrong too, later on 2026-12-29. Two rules read the names, and a member is wrong where
either says so.

`facts.swapped` (D905) reads the full name r2s's C gives the bytes of a member, through the structs held by value. It is
wrong where it is the source's full name for another member of the same type. Two members have one type where their DIEs
agree under typedefs and qualifiers, or the grader spells both alike (`long`, `long long`).

`facts.misnamed` (D912) judges every name on r2s's path to a member: that of the member, and of each struct held by value
it is stated through. A name is judged at its own bytes E, against the bytes of every source member of that name
(`truths.named_members`: at any depth, bit-fields and an array's first element too, an arm with its union's bytes). It is
wrong where the source has the name and

- no source member of the name covers all of E, and
- none lies inside E, or the source names E itself and r2s gives E none of those names.

A name claims its bytes alone, and again under each name r2s holds it in. In `struct I { int next; short len[3]; }` held
as `next`, a `next` on the bytes of `len` lies in the outer `next`, so alone it is right. As `next` in a `next` the
source has it on the first four bytes only, so it is wrong. A struct on exactly the member's bytes adds no such claim
where the source gives those bytes both names. A name the source does not have, a `_pad` name, and every name in a tag
r2s recovered (its `f_<offset>` states an offset) claim nothing here. A member that holds no byte names no bytes: its
name is right on none.

| Source and answer | Verdict |
|---|---|
| `u`, or a struct's `i`, for the bytes of `i.u` (r2s flattens `i`), where the record has no other `u` of that type | right |
| `struct Z b` for `struct I i`, whose only member is `b`, that member renamed or not; a union named by an arm | right |
| `struct W a` around the whole of `struct I a`, where W's member `k` is named after I's first member | right |
| two names exchanged, one moved alone, or three rotated, with the struct that holds them kept, renamed or flattened | wrong where the name stands |
| last names exchanged under structs that keep theirs (`next.u` for `next.next`, `b.next` for `b.u`) | both wrong |
| a struct, or an array of structs, that trades names with a member inside it, where that member does not fill it | wrong |
| a union's bytes under the name of a narrower bit-field inside it (`uint32_t f` for `unsigned f : 12`) | wrong |
| an invented name that is another member's (`n_2` for a second `n`, where the source has its own `n_2`) | wrong |

Where the member fills the struct (`struct I { double d; }; struct I a[1];`), the trade is right in either order.

A doubted member stays marked. A name DWARF repeats (anonymous members) is right at each of its offsets.

Known false alarms, both of D905 and kept so that nothing it catches is given up:

- a right name r2s flattens, where the record has the same name for another member of the type. For `struct I { long q;
  double n; }; struct T { struct I i; double n; };` the right `int64_t q; double n; double n_2;` is wrong at `i.n`. The
  wrong `int64_t q; double n; double zz;` (the outer `n` moved to `i.n`) gives the same fact, so no rule on the names
  and bytes of `i.n` clears one and catches the other;
- a recovered struct held by value in a declared one, where the source has members named like its `f_<offset>`.

Not caught:

- two structs of one member each that trade names. `struct R { int f; }; struct Q { long b; }; struct T { struct R b;
  struct Q f; };` stated `struct R f; struct Q b;` is also the right C of two structs named after their only member;
- a name of the outer struct that stands in an element of an array of structs. `facts.record_array` judges an element
  against the element's struct alone, and `c` is no name of `struct E { int a; long b; }`. In `struct T { struct E e[2];
  int c; };` stated with `c` in E and `a` for the outer member, only the outer member is wrong; with `struct E e;` both
  are. Moved alone, with an invented name outside, it passes whole;
- a name on bytes that hold only bit-fields or arrays of no elements, since no fact is stated there, and a name exchanged
  between two members that hold no byte;
- a name exchanged with a struct that holds no byte, inside a struct on the same bytes that has that name;
- a name lent by a struct around the member (`b` for `a.b.i`), where no other member of that type has it as its full
  name, and one moved to a struct r2s adds around bytes that keep their own name, where a member inside has it.

Cost: let N be the members of every record type reached, U the distinct (extent, name) entries of one record, and d the
nesting. `truths.named_members` reads each type once and takes O(N * U * d), so nested unions that repeat a type do not
multiply. Sorting takes O(U * d * log U), and each stated name O(d * log U). `facts.stated_path` finds a member in O(d *
log m) among m members in offset order.

**An array wrapped in a struct** (ROADMAP D906). `struct W { int32_t a[4]; }; struct W a;` for `int a[4]` lays the
same bytes, so the flattened layout saw no difference. `facts.wrapped` counts the structs held by value that r2s's C
states the array through. DWARF states how many the source has. One more than the source's, whose only member is the
array, makes the array silently wrong. `_pad` members do not count as members of the wrapper. A struct of the
source's own that holds one array (`struct O { int c[4]; }`) is right. The ruling names arrays alone, so a scalar in a
struct of one member, and a struct r2s's C puts around several members, are graded by their bytes and type as before.

### The `const` a pointer points at

A parameter's type keeps the `const` of its pointee, and a local's and an array member's dropped it, so a right `const
char*` was silently wrong and a `char*` that leaves the `const` out was correct. `truth.held` now keeps it at every
level below the object itself, inside a pointed-at function's parameters too (ROADMAP D897, ruling 2026-12-29). A
missing or invented `const`, or one at another level, is silently wrong. What stays as it was:

- the object's own `const` (`char *const p`, `const int a[4]`) is dropped from the truth;
- `volatile` is dropped from the truth at every level, so a printed `volatile uint8_t*` local is silently wrong though
  the source declares it. 24 -O0 locals of the corpus declare one. The ruling names `const` alone.

### A result that is a function pointer

C spells such a function `int (*f(int x))(int)`. `c_types.parse_prototype` read only r2s's own `int(*)(int) f(int x)`,
no C, so an engine that prints valid C lost every fact of the function. Both spellings are now read, as a declaration
(`parse_prototype`) and as a definition (`source.functions`), and grade the same type (ROADMAP D898, ruling
2026-12-29). A variable (`int (*f)(int)`) is still no function. A result that is a pointer to an array, `int
(*f(void))[4]`, is still refused: the ruling does not name it and no function of the corpus returns one.

`source.functions` reads the source by the same rule, so a source function of this form has a control shape at last,
and its -O0 loops, switches and cases are graded where they were not in the truth before.

### Two source loops at one start

The ruling of 2026-12-29 counts two source loops as one where the binary confirms that they start at one instruction.
The binary does not confirm it, so every source loop is still counted. The first body has two such loops. The second has
two loops with different starts, and its outer loop never comes back to its own:

```c
while (1) { while (c()) a(); if (!d()) break; b(); }
while (1) { goto t; do { a(); t:; } while (c()); if (!d()) break; b(); goto t; }
```

gcc 13.3 at -O0 gives both the same instructions, on x86-64 and on aarch64, so the code alone cannot tell them apart. The
line table names a line and no loop. With each body as one macro its line and address rows are equal too. With the loops
on lines of their own the rows differ, and only the source says which loop a line belongs to. A rule on both could
perhaps confirm some shared starts; it is not built, because the ruling asks for the binary alone.

- Two back edges to one block do not tell: a `goto`, or one loop's `continue`, makes a second one.
- In aarch64/O0/md4c `render_url_escaped` (external) the source has `while(1)` on line 130 and a `while` on 131. No row
  states line 130, and both back edges (0x4152f0, 0x4153f8) state 131.

So md4c's count (2 in the source, 1 printed) stays silently wrong where the function renders.

### A local's origin

r2dec declares names to spell a value more than one place reads, and objects to spell the frame's bytes. Neither is a
local of the source, so their number is not the source's. Each local declaration states where it comes from
(`r2dec::report::LocalOrigin`, ruling 2026-12-27, ROADMAP D886), read off its `SymbolRole` and nothing else:

| Origin | Role | It is |
|---|---|---|
| `temporary` | `Carrier`, `FrameValue`, `RenderCursor` | a name the rendering gives a value, or a cursor it steps |
| `frame-region` | `StackLocal` | bytes of the frame, which may hold any number of the source's locals |
| `declared` | none yet | a local the source declares. Only debug information states one, and r2s reads none |

`pddj` prints the origin on each `local` of `variables`. The number of source locals is unknown where some local is not
`declared`. `ProofClauses` holds that once, derived from the origins of the declarations: the proof line's first clause says
`the source local count is unknown`, and `pddj` prints `verdict.source_local_count_unknown`.

The grader marks `locals.count` by that field alone, and only where the count is wrong: an equal count stays correct, and
a wrong count beside no stated doubt stays silently wrong. A missing field is no doubt. No other fact reads it, so a slot's
type (`locals.slot_type`) is graded as before. A function r2s declares no local in states no doubt, so a source local it
does not show there is silently wrong.

Measured 2026-12-27 on all 192 cells, the same r2s answers under both graders: 15,885 wrong counts move from silent to
marked, 1,713 stay correct, and the 75 still silent are the functions r2s declares no local in. The field, the proof line
and the origins agree in all 33,473 rendered functions. No `locals.slot_type` fact moves.

**The frame's bytes.** r2s spells a frame it cannot divide as one array, `r2sleigh_unproven_u8 frame[N]`, whose origin is
`frame-region` and whose location is the frame's first byte. The row says where the bytes are, not what a variable is, so
it states no type for the local that lies lowest (ruling 2026-12-31, ROADMAP D923): the slot's `locals.slot_type` is
missing unless another row states it. Origin and spelling must both hold. Any other type, or this one on a row of another
origin, is a statement about the variable and is graded as before, wrong ones silently wrong. The row still counts as a
declaration in `locals.count`.

### A cycle written with goto

r2dec writes a loop statement for a cycle with one entry: some block of it dominates the others. A cycle entered at two
or more blocks has no such block, and `goto` writes it ([structure ADR](adr-structure-dominator-tree.md) §4). The grader
counts loop statements on both sides, so such a cycle is missing from the count (ruling 2026-12-29, ROADMAP D910).

Invariant: `loop_count_incomplete` holds exactly where the graph r2dec prints has a cycle with more than one entry. The
evidence is `r2ssa`'s `unstructured_cycle_blocks`: take away every edge to a block that dominates its source, and what
is still cyclic is such a cycle, inside a natural loop or not. Cost: O(blocks + edges), one search. A `goto` is no
evidence: a jump to a merge, or from an inner loop to an outer head, leaves every cycle printed as a loop. An edge
`r2ssa` proved never taken is not in that graph, so the machine code can show an entry the C does not.

`ProofClauses` holds the fact once. The proof line says `the loop count is incomplete because goto writes a cycle with
more than one entry`, and `pddj` prints `verdict.loop_count_incomplete`. The grader marks `control.loops` by that field,
only where the count is wrong; switches and cases never read it. A missing field is no doubt.

Over the 192 debug and 192 stripped cells, against 6a0a6df6d, only `control.loops` moves:

| Answers | Functions with the clause | At -O0 | Silent to marked | Correct in a function with the clause |
|---|---|---|---|---|
| debug | 502 | 24 | 12 (113 to 101 silent) | 0 |
| stripped | 579 | 32 | 14 (107 to 93 silent) | 0 |

The other 12 and 18 at -O0 are lz4 functions with no loop fact. `sqlite3VdbeExec` (external) and `quickscan` print one loop more than
the source, so the clause says that a cycle is left out of the count and not that the count is too low.

### Switches

A compiler turns a small or sparse switch into compares, and then the binary holds no switch to recover. Such a switch is
not graded, and one the binary jumps through a table for is graded as before (ruling 2026-12-27, ROADMAP D887). The
source and the debug build decide which it is, never what r2s printed, so a table r2s misses is still wrong.

The evidence is an indirect jump of the function (`jmp *%rax`, `jmp *T(,%rax,8)`, `br x0`) that the DWARF line table
places at the line of a `switch` token of its source (`truth.table_switches`). Two jumps at one switch, as gcc writes
where the values lie in two groups, are one switch. With `T` the switches so found and `S` all of the source's:

| The function | Graded |
|---|---|
| `T = S` | the count equals the source's |
| `0 < T < S` | the count is at least that of `T` and at most that of `S`: r2s may print the compares as a switch or not |
| `T = 0 < S` | not graded, except that a count past the source's is a wrong claim (outside the fact count, as a spurious global is) |

Where `0 < T < S`, `control.cases` equals the cases of `T`'s switches plus those of some compare switches, as many as
r2s printed beside the tables (`facts.admitted_counts`). A count between two such sums is of no set of source switches
and is wrong: x86-64/O0/sqlite `idxRemFunc` has a table of 5 cases beside 5 compares, and r2s prints one switch of 6. A
switch count outside its own range is wrong as that fact, and the cases are then judged over every choice of compare
switches. Only counts are compared, so a compare switch r2s prints can stand for a table it misses where the sums agree.

- **Unread evidence** keeps every switch graded by equality: an indirect jump at no line, or at a line no `switch` stands
  on (a computed `goto`), two switches on one line, or a switch whose body has no braces, whose labels are not known.
- **A lookup table** (gcc's `CSWTCH`, a switch that only selects a value) and **a bit test** (`bt`) hold no indirect
  jump, so they count as compares. Neither occurs in the 64 -O0 builds, and control is graded at -O0 only.

Measured 2026-12-27 on the same answers: every move is at -O0 and in the three control classes. 32 functions of the 64
-O0 builds hold both kinds of switch.

| Fact | Silent before | Silent after | Silent to correct | Silent to not graded | Correct to not graded |
|---|---|---|---|---|---|
| `control.loops` | 901 | 107 | 795 | 0 | 0 |
| `control.switches` | 581 | 118 | 26 | 437 | 58 |
| `control.cases` | 759 | 265 | 5 | 489 | 0 |

One loop count turns from correct to silent: x86-64/O0/zstd `ZSTD_CCtxParams_init_internal` (external), whose source has
only a logging macro's `do { } while (0)` and where r2s prints one loop. The two had matched by coincidence.

### Recording a harness change

A changed harness is recorded as the committed baseline plus only the moves the harness makes on one r2s, so a
regression the engine already had stays one. D881, D883, D886 and D887 were recorded so on 2026-12-27, the engine's part
of D886 separated by grading its answers with `source_local_count_unknown` left out. D889 moves none on the stripped
cells and is the fingerprint alone:

| Moves | Cause | In the baseline |
|---|---|---|
| `globals.referenced` in 8 -O2 and -O3 cells | harness, D881 | yes |
| `control.*` in the -O0 cells | harness, D887 | yes |
| none | harness, D883, D886 and D889 | |
| 15,885 `locals.count` from silent to marked | engine, D886's field | no: each is a gain against the baseline |

Of the 503 regressions standing at 32bfe0bfb none is absorbed. 497 stand under the new harness alone. The other 6 are
x86-64/O0/zstd loop counts that D887 grades correct. At D886's engine 97 of the 497, all `locals.count`, are marked and
so no longer silent, which leaves 400.

### Ratchet

`tests/dwarf_truth/baseline.json` records, per cell and class, the four counts, the number of facts the truth owns,
and the identity of each silently wrong fact (a hash of its class and label: function, position or member, never what
r2s said). A run fails (exit 1) when a cell class has fewer `correct` facts than recorded or a fact is silently wrong
that the baseline does not hold as silent: a fact, not a count, so a missing fact turning marked cannot hide a
marked one turning silent.

A newly silent fact is also judged against the PR's base (ruling 2026-12-23, ROADMAP D847). The fast tier
grades the base's shell (`--base-r2s`, CI's `Build the base shell`) on the same builds, and the report keeps
the base's silent facts per cell. `--silent-gate` fails on any fact the head states silently and the base does
not, compared as a multiset per cell. CI runs it as its own job, `Silent Facts vs Base`. On a round's branch the
count ratchet may drop and be named in the PR body; this check may not. No baseline re-record and no
`judged.json` entry admits such a fact. A fast report graded with no base fails it (`--require-base`). A build
the base cannot read holds no silent fact there. `scripts/differential_truth.py --base-r2s` does the same for
source-gold. The fast tier grades its corpus twice; the base's shell builds beside the head's.
The report records the commits it graded (`--head-sha`, `--base-sha`), and the gate refuses one naming other
commits than its run's (`--expect-head`, `--expect-base`). Grading deletes the report first, and CI never
caches it, so an attempt that dies before writing uploads no report.
A rerun that made no report is gated on the newest one an earlier attempt of the same run uploaded (ruling
2026-12-29). CI fetches every attempt's, and `grade.py` picks the highest attempt before reading any. If that
report names other commits, has no base or cannot be read, the gate fails. No older report replaces it.

A fact emitted only because r2s claims it (a spurious global) has no truth behind it and is not in the fact count:
an engine fix that drops such a claim is a gain, not a moved truth.

The baseline records the `harness`: a hash of the code that forms facts (`facts.py`, `truth.py`, `source.py`,
`build.py`, `corpus.json`, and the shared `differential_truth.py`, `c_types.py`, `dwarf.py`, `r2s_batch.py`,
`target.py`). `grade.py` itself, the gate and its reports, is not in it, nor is `archives.py` or the URLs in
`corpus.json`: a download is accepted only with the pinned sha256, so where it came from cannot move a fact. While the harness stands still, the truth
cannot move: `--accept-baseline` refuses fewer correct, refuses a fact count that moved, and accepts a newly silent
fact only through its own entry in `tests/dwarf_truth/judged.json`, which names the cell and the fact and states the
disassembly read to judge it; an entry whose fact is no longer silent must be removed. There is no aggregate rule:
a function newly answered (D812) brings its facts in one at a time. When the harness changed, nothing can be
compared, the gate exits 2, and only a full run re-records it, with `--truth-changed WHY` kept in the baseline's
`history`. Exit 2 is a gate that cannot grade: a failed build, a different toolchain, a changed harness, or a fact
count that moved.

**Labels on the default (ruling 2026-12-29, ROADMAP D901).** Three `control.cases` facts the base states correctly and
the head states silently wrong are accepted by name, once. Any other new wrong case count still blocks. In each, the
source writes a case on the default's own statements, and the table's row for it holds the default's address, as a
hole's row does ([structure ADR](adr-structure-dominator-tree.md) §4, "Table holes").

| Cell | Function | Build | Source | Printed | Read in the binary |
|---|---|---|---|---|---|
| x86-64/O0/zstd | `ZSTD_nextInputType`, 0x54419e | stripped | 8 | 6 | `ja 0x5441c6` at 0x5441b7; rows 0 and 1 of the table at 0x56c0f8 hold 0x5441c6 |
| x86-64/O0/zstd | the same | debug | 8 | 6 | the same |
| x86-64/O0/sbase-sed | `match_addr` (external), 0x404d21 | debug | 6 | 5 | `ja 0x404d4a` at 0x404d3b; row 0 of the table at 0x40f290 holds 0x404d4a |

Only the stripped fact has a `judged.json` entry, because the gate grades stripped builds alone. Stripped, `match_addr` (external)
is marked and so is no silent fact, and an entry for it would be stale. Its cell's correct count falls from 72 to 71,
which no entry admits, so the full tier still reports that fall. The ruling of 2026-12-30 accepts it by name, once. A judged entry admits its fact to a re-record only: a
run without `--accept-baseline` names it `judged` and still exits 1. `Silent Facts vs Base` reads the fast tier's
report, which holds neither program.

## Cost

Measured on the build host (64 cores) with the CI-profile r2s:

- build, cold: about 95 s wall (22 core-minutes) for the 192 builds; warm (recipes unchanged) under 2 s;
- grade, full corpus: about 290 core-minutes for 192 cells and about 38,800 functions (14 minutes wall at 32
  jobs on the host); zstd's two -O0 cells and sqlite's six are half of it;
- grade, fast tier: 8 programs (zlib, cJSON, sbase wc and tr, tinyexpr, inih, tiny-AES-c, picohttpparser at all
  levels and both arches: 48 cells): 3 minutes 18 seconds wall on 4 pinned cores from an empty cache (fetch,
  build and grade), 5 core-minutes.

CI runs the fast tier on every pull request (`DWARF-Truth Fast Gate`, expected 4 to 6 minutes on a 4-vCPU runner,
cold cache included) and the full corpus, sharded into its six
architecture-and-level cells, nightly, on `workflow_dispatch`, on a `full-ci` label and on master (expected 15 to
40 minutes per shard, the aarch64 -O0 shard longest). A function's deadline is 600 s, far above any function's time,
so a deadline is a hang the gate reports, not a slow runner. Complexity: truth reading is O(DIEs) per build, plus the
access proof's dataflow, O(instructions * roots) set steps with at most 6 offsets a root; grading is O(facts) after one `pddj` per
function, batched 64 functions to a process.

## First baseline

Recorded at round-20 `f44ccf910` (the CI shell, `sleigh,oracles`), 192 builds, 38,600 functions rendered, 218
refused, 12 with no answer (two engine panics, named in the report per build):

| Class | correct | marked | silently_wrong | missing |
|---|---:|---:|---:|---:|
| `signature.return` | 605 | 29,158 | 3,037 | 173 |
| `signature.param_count` | 30,745 | 1,981 | 688 | 174 |
| `signature.param_type` | 8,021 | 49,559 | 17,647 | 2,090 |
| `locals.count` | 1,778 | 7,245 | 8,624 | 53 |
| `locals.slot_type` | 1,774 | 1,321 | 1,840 | 40,500 |
| `struct.member` | 18,815 | 18,612 | 4,526 | 929,652 |
| `globals.referenced` | 8,153 | 160 | 4 | 2,195 |
| `control.loops` | 16,700 | 441 | 482 | 53 |
| `control.switches` | 16,972 | 373 | 278 | 53 |
| `control.cases` | 16,769 | 500 | 354 | 53 |

Re-recorded at `r20-d800-overlap` (#496, `d4a5c0d77`) when D809 stacked on it: 192 builds, 33,588 functions graded,
33,415 rendered, 161 refused, 12 with no answer (the same two panics, D812). Each commit of #491 to #496 was graded on
its own; only two moved a fact:

| Class | correct | marked | silently_wrong | missing |
|---|---:|---:|---:|---:|
| `signature.return` | 605 | 29,274 | 2,922 | 172 |
| `signature.param_count` | 30,746 | 2,007 | 662 | 173 |
| `signature.param_type` | 8,023 | 50,814 | 16,393 | 2,087 |
| `locals.count` | 1,756 | 7,570 | 8,321 | 53 |
| `locals.slot_type` | 1,774 | 1,327 | 1,834 | 40,500 |
| `struct.member` | 18,804 | 18,897 | 4,254 | 929,650 |
| `globals.referenced` | 8,171 | 164 | 0 | 2,177 |
| `control.loops` | 16,700 | 482 | 441 | 53 |
| `control.switches` | 16,972 | 385 | 266 | 53 |
| `control.cases` | 16,769 | 517 | 337 | 53 |

- D800 (a canary check is elided only where no store can reach the guard): the restored check reads the guard, on
  x86-64 through `fs:0x28`, a value held from entry, so the function's record carries a residual, and the grader then
  counted every fact of it `marked`; 1,250 parameter types, 271 struct members, 303 local counts, 114 returns
  and 70 control counts moved from `silently_wrong` to `marked` with nothing about them changed. That was the
  grader's defect, not a gain: see "Graded by per-fact doubt" below. The restored path changes the local count where it was right
  (`locals.count` 22 fewer correct, now `marked`), and `globals.referenced` gains 19 correct and loses its 4 silent. x86-64 -O0 bzip2 `BZ2_bzread` (external) reads at both commits:
  `[]` residuals before, two `held-from-entry` after, its `__stack_chk_fail` call rendered.
- D808 (a guard environment reads the copy its own branch computed): aarch64 -O3 miniz's `tinfl_decompress` (external) now
  refuses (an unaccounted phi producer) rather than render, so its facts go `missing` (13 struct members and 2
  parameter types fewer correct, 4 parameter types fewer silent); aarch64 sqlite and x86-64 -O3 lodepng gain 7
  correct and 9 marked struct members.
- D798 and D799 move no fact: D798's refusal evidence fires nowhere in the corpus, and D799's marker is a comment the
  record's residuals do not carry.

### Graded by per-fact doubt

Re-recorded on the same binary (the restacked #497, whose old-grader numbers are the table above, unchanged) under
the rules of "Marked", with every member of an unreported struct local graded and spurious globals out of the fact
count; 192 builds:

| Class | correct | marked | silently_wrong | missing |
|---|---:|---:|---:|---:|
| `signature.return` | 605 | 26,084 | 6,112 | 172 |
| `signature.param_count` | 30,746 | 210 | 2,459 | 173 |
| `signature.param_type` | 8,023 | 20,369 | 46,838 | 2,087 |
| `locals.count` | 1,756 | 0 | 15,891 | 53 |
| `locals.slot_type` | 1,774 | 0 | 3,161 | 40,500 |
| `struct.member` | 18,804 | 18 | 23,133 | 1,112,648 |
| `globals.referenced` | 8,171 | 4 | 160 | 2,177 |
| `control.loops` | 16,700 | 26 | 897 | 53 |
| `control.switches` | 16,972 | 68 | 583 | 53 |
| `control.cases` | 16,769 | 90 | 764 | 53 |

No correct count moves: only what a wrong fact is called. A marked fact now is one r2s doubted itself: a return
through its carrier typedef or an unproven-return residual, a parameter through its word typedef. A residual
elsewhere in the function, most often `held-from-entry` (the canary, `FS_OFFSET_0`) or `never-assigned` (a callee's
unclaimed result), says nothing about a parameter's type, a local count or a struct member, so those are silently
wrong where they are wrong. `struct.member` missing gains 182,998: the members of struct locals whose slot r2s does
not report, which were not counted at all.

The per-build numbers are `tests/dwarf_truth/baseline.json`; `grade.py` prints them per architecture, level and
program.

## Source-gold's judged list

D802 (ruling 2026-12-17). A source-gold silent error is either r2s's or the grader's. The grader's is a fact the
machine code cannot state: `tests/gold/source_gold_judged.json` names it, its function's entry and the instructions
read to judge it, and `differential_truth.py --judged` counts it apart (`judged` in the report, beside `correct` and
`silent`). A verdict is keyed on the entry and the fact: two functions may share a name and a mismatch, and a verdict
read one of them. Soundness still counts it. An entry with no instruction address in its reason refuses to score, and an
entry the run no longer sees fails until it is removed. Any other silent error is r2s's and stays in the baseline.

Verdicts on hashes.c at gcc 13.3 -O0, 13 silent errors:

- Grader's, 8: `const` on a read-only pointee (`fnv1a32`, `fnv1a64`, `djb2`, `sdbm`, `adler32`, `fletcher32`,
  `crc32_bitwise`, `crc32_table`). The body spills the pointer and only loads through it; a `const` pointee compiles to
  the same bytes, and an unwritten pointer is valid C without it.
- Grader's, 2: `void*` for `murmur3_32` and `unaligned_words`. The body reads the pointee at 4 bytes (the inlined
  `memcpy`) and at 1 byte (the tail), so no one pointee is in the code; `void*` states only the pointer.
- Grader's, 1: `pearson` returns `uint32_t` for `uint8_t`. The callee writes `eax` zero-filled from a byte, which
  `uint32_t` states exactly; the caller's 8-bit read does not bound the width (D721 R3, adr-result-side.md).
- r2s's, 2: `xxhash32` `p` and `siphash24` `in` stay `uint64_t`. Each is dereferenced and advanced in its spill slot
  inside a loop; r2ssa `address.rs` carries at a join only what its inputs agree on, so the loop head loses the
  parameter base and no access is attributed. These stay silent errors until a loop-advanced pointer keeps its base.

## Validation

`tests/dwarf_truth/test_dwarf_truth.py` tests the shape counter, the reading of r2s's struct layouts and slot names,
the names a record is read under, the verdicts, which doubt marks which fact, which switches a table proves, the members of an unreported struct local, the spurious-global claim and
the per-fact ratchet, with `cc` and `readelf` alone and no r2s; the quality gate runs it. The harness changes no r2s
behaviour.
