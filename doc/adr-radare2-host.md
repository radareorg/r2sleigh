ADR: the bytes radare2 hosts r2s on (D750)
==========================================

Status: built (round 19b). Owner: `crates/r2s/src/host` and `crates/r2s/radare2/core.c`.

The plugin's `Source` is r2s's own, `r2s::opened::Opened`: an `r2image::Image` whose patch layer
holds every write. One program (`OpenProgram`) lives across radare2's writes; a write reaches it as
`Image::write`, which bumps `byte_revision` and records the range, so the query database keeps every
answer whose bytes no write touched (`written_since`), exactly as after r2s's own `wx`.

Layers
------

radare2's view of an address, beneath its relocation overlay, is three layers. The view reads each
from its owner:

| Layer | radare2 | How the view reads it |
|---|---|---|
| the file | the selected descriptor | read once at load (space 0, `r_io_desc_read_at`) and parsed by r2image, which places it |
| the maps | the bank's submaps: file maps, `mmap.*` zero fills, user maps | listed per call (`R2sPiece`); where a map is neither the file at the offset the container places nor a zero fill under the segment's own, its bytes are read through it (space 1) and differing bytes become patches |
| the cache | `io.cache` layers over the maps | its ranges listed per call and read again through space 1 |

Space 1 reads each map's descriptor with `r_io_fd_read_at`, then lays `r_io_cache_read_at` over the
buffer, as `r_io_read_at` layers them. radare2's relocation overlay is read by neither: the engine
applies the loader's writes itself from `Container::loader_writes`. No global I/O flag is flipped.

Invariants
----------

1. **Source is immutable during a request.** Every libr call runs in `core.c` on radare2's calling
   thread, before the request; `Source::read` (engine pool workers too) reads only the image.
2. **The bytes are radare2's or the file's.** Where radare2 maps nothing under a segment the
   container maps it holds no byte (its `0xff` is fill), so the view holds the descriptor's bytes
   as the container places them, read again where a write event names them; a cache write there,
   which no space can read, is refused until dropped (`wc- A B`). The gap is part of the layout:
   another map layout (`om`) or another descriptor object is another view, read anew. A reopen
   (`oo`) keeps the fd, the maps and the bin's id, but opens its descriptor before closing the
   old, so the object's address names it. Segments and permissions are what the container
   states, never radare2's maps (`-w` makes every map writable).
3. **What radare2 may have written is read again.** `R_EVENT_IO_WRITE` names a descriptor offset
   but no descriptor, so every map of that offset but a zero fill is read again: an
   over-approximation, and only a byte that differs is patched. The cache has no event, so its
   ranges, now and at the last call, are read again on every call. More than 4096 write ranges
   between calls become one range covering them.
4. **Zero fill is never read.** The image reads a segment's tail past its file bytes as zero, and
   radare2 maps it from a `null://` descriptor, which reads zeros and drops every write, so
   neither is copied or read; only `io.cache`'s ranges over it are. Any other map is read in
   1 MiB chunks, radare2's break checked between them.
5. **One disjoint segment map, the loader's.** r2image lays segments out in header order, a later
   one mapping over an earlier, as Linux does (an r-- `PT_LOAD` inside `.text` leaves that page
   r-- in `/proc/PID/maps`); a read stops where mapping stops. radare2 adds its section maps in
   reverse (`cbin.c`, `r_list_foreach_prev` (external)), so the earlier stays on top: there the plugin reads
   radare2's bytes under the container's permissions, as r2s reads the file's. Only a file out of
   the ELF specification's ascending `p_vaddr` order shows the difference.
6. **A dropped view returns its pages.** The engine thread collects every 256 MiB it frees (D782),
   a count that runs on across views, so without more a view's resident set depended on where the
   views before it left the count: PR #484 failed smoke's reopen gate at 4308 and 4452 kB with no
   byte kept, where its parent passed at 44. `Session::forget` drops the view and forces the
   collect: a pass reopening the seven files then grows about 150 kB, 60 kB of it radare2's own
   with no request answered. Of the gate's remaining 3 MB, most is one file against another (the
   first pass's last file against the largest), not growth.
   The gate's process runs with `MIMALLOC_ALLOW_THP=0` (ruling 2026-12-28). mimalloc asks for
   2 MiB pages on its arena, so on CI's runners a change of placement raised `rv_O0g` by 3988 to
   4588 kB once, on pass 3, and by nothing after; without them the largest growth of any file was
   1020 kB in 12 runs. The limit and the rule stand. The gate no longer sees growth that huge pages
   alone cause.

Placement
---------

radare2's base (`bin.baddr`, `-B`) is a fact about the program, so its Source owner applies it:
`image_of` parses the descriptor's file and calls `Image::placed(descriptor.base)`, and the engine
runs in radare2's addresses. Every address it spells (C names such as `fcn_X` (external), literals, refusal
reasons, notes, offsets) is radare2's by construction; the host translates nothing.

- **The rule** (`r2abi::placement`): an address moves iff it names a place in the image. Segments,
  loaded sections, entries, stubs, loader-write places, relocation places, sealed ranges, unwind
  frames and pads, declarations, language ranges and a symbol in a loaded section move; a relative
  or resolver word moves; an absolute word, a preemptible default and a symbol with no section
  move only where the value is a nonzero address inside the mapped span. 0, constants, a
  thread-local offset, an import and an unloaded section stay; a symbol whose section index names
  no stated section (an unsectioned dynamic table) moves as one with no section. A relocation's
  `addend` is the file's, in link addresses: compare its loader write, not it, with a placed
  address (D239's slot). Every record is destructured whole, so a new address field does not
  compile until its rule is written.
- **Only a slid image moves** (`LoadBase::Slid`, ELF `ET_DYN`), by whole pages, inside the
  machine's address space, and with no code word the loader writes with an unstated value (whose
  file bytes hold the link value). Anything else under a base other than its own is refused with
  the reason: an `ET_EXEC` "runs only where it is linked"; PE, Mach-O and a relocatable object
  state no other address yet (their base relocations and slide are not read as placement).
- At its own base `placed` is the identity, so radare2 without `-B` and standalone r2s (which
  never places) read the parse unchanged. A placement precedes every write.

Threads
-------

radare2 calls the plugin from whichever thread runs the command: the main thread for a sync
command, a new thread per task for iaito's background `pd:s`. The engine's program is `!Send`
(`Rc` in the query database, and its decoder shares an `Rc` with the building thread's
thread-local cache), so it never follows those calls:

- **The engine thread owns the program.** `host::engine::Engine`, the handle `r2s_host_new`
  returns, starts one thread (`r2s-engine`, 8 MiB stack, as `r2engine::pool::WORKER_STACK`) at
  the first request; every `Loaded`/`OpenProgram` is built, refreshed, rendered and dropped there,
  and `r2s_host_free` joins it. The handle is `Send` by construction (a compile-time assertion);
  the program is not, so it cannot leave that thread.
- **radare2's calling thread owns libr.** It sends the request and blocks in `r2s_host_run`,
  answering the engine's host calls until the answer arrives: `Read{space, address, size}` →
  bytes or error, `Pieces{address, size}` → pieces or error, then `Done{answer, notes}`. Each
  request has its own pair of channels, so a call that ends early (an unwind) fails the engine's
  next host call, and the caller waits out that request before it returns.
- **The break crosses as a reader.** The console flag's reader (`ffi::Break`, the one `unsafe impl
  Send`) goes with the request; the engine's watcher polls it into D689's token as before, and the
  engine drops it before answering.
- **A panic on the engine thread** is caught there, refuses the request ("r2s engine panicked while
  answering radare2"), and drops the loaded view; the same thread answers on and reads the view
  whole again. A thread that ended anyway is started afresh, with a fresh session, at the next
  request.

Notes
-----

What an answer says beside it (radare2's start where the engine's differs, a gap, a width the
system refused) has one producer, the session, and one speller, `host::said`: `pd:sj` and
`pd:sjb` hold the notes in `errors`, refused or not (iaito reads only stdout); every other mode,
its refusal and a break log them after the answer (`r2s_host_run`'s `aside`, `R_LOG_WARN`), so
stdout stays the answer alone. Help and an unknown mode ran no request and say none.

A rendered `pd:sj` or `pd:sjb` document also carries `verdict`, the engine's
`r2engine::VerdictJson` that `pddj` prints, built from the same `r2dec::ProofClauses` the proof
line is spelled from (D752); a refusal carries none.

Cost
----

Load: `O(file)` copied and parsed; zero fill neither copied nor read (a 1 TiB `.bss` loads in
0.5 s). A warm request: `O(P)` map pieces listed, `O((W + C) * P)` ranges for `W` write ranges,
`C` cache items and `P` pieces, plus the bytes they cover read and compared. A write costs what
the engine's invalidation costs (D790 owns it; the survey reads every body, so the rendering is
computed again while the function's own arity is kept):
pumasim `0x4c54f0` after an unrelated `wx`, at every core 3.6 to 4.4 s in the plugin against 2.9
to 4.7 s for r2s's `pdd`, at one worker 9.5 to 10.1 s against 8.2 to 10.5 s; warm, 0.01 s.

Budgets, each refused visibly: 1 GiB copied (the file or a raw map); 1 GiB read through radare2's
maps or from its descriptor in one pass (a load or a refresh), refused before any read; and 4 MiB of patches, since the
patch layer holds one entry per byte. radare2's break stops a pass between 1 MiB chunks.

Not seen
--------

- A write radare2 puts in its relocation overlay (a `wx` over a slot `bin.relocs.apply=true`
  relocated) raises no event and is beneath no read.
- A write over container metadata changes bytes, never what the container states (`Source`).
- A file changed on disk under an open descriptor, or closed and opened again (`o-`, then `o`)
  where radare2 reuses the descriptor's address, fd and bin id.
- A byte radare2 wrote and later restored stays patched, holding the restored value.

Judged
------

- radare2 maps no PE headers (`bin_pe`'s (external) maps start at the first section; measured on radare2
  fcbf271203), while r2image maps them at the image base as the Windows loader does: the header
  page is a gap, and the plugin's C equals r2s's `pdd` on `seh_x64.exe`, `testapp-msvc64.exe`,
  `cpp_sample.exe` and `pe_imports_x64.dll`. A gap under an executable segment (an `om-` of a code
  map; a flat PE's RWX headers) is the same layout, but radare2's `pd` shows fill there, so every
  document says `radare2 maps nothing at A..B; the file's bytes stand there as the container
  places them`; the r-- headers of a sectioned PE stay unsaid.
