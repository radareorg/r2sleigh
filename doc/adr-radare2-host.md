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
| the maps | the bank's submaps: file maps, `mmap.*` zero fills, user maps | listed per call (`R2sPiece`); where a map is not the file at the offset the container places, its bytes are read through it (space 1) and differing bytes become patches |
| the cache | `io.cache` layers over the maps | its ranges listed per call and read again through space 1 |

Space 1 reads each map's descriptor with `r_io_fd_read_at`, then lays `r_io_cache_read_at` over the
buffer, as `r_io_read_at` layers them. radare2's relocation overlay is read by neither: the engine
applies the loader's writes itself from `Container::loader_writes`. No global I/O flag is flipped.

Invariants
----------

1. **Source is immutable during a request.** Every libr call runs in `core.c` on radare2's calling
   thread, before the request; `Source::read` (engine pool workers too) reads only the image.
2. **The view is radare2's or refused.** A segment the container maps that radare2 maps nothing at
   is refused; another map layout (`om`) or another descriptor object is another view, read anew.
   A reopen (`oo`) keeps the fd, the maps and the bin's id, but opens its descriptor before
   closing the old, so the object's address names it.
3. **What radare2 may have written is read again.** `R_EVENT_IO_WRITE` names a descriptor offset
   but no descriptor, so every map of that offset is read again: an over-approximation, and only
   a byte that differs is patched. The cache has no event, so its ranges, now and at the last
   call, are read again on every call. More than 4096 write ranges between calls become one range
   covering them.
4. **Zero fill is no copy.** The image reads a segment's tail past its file bytes as zero; at load
   radare2's map there is scanned in 1 MiB chunks and only a non-zero byte becomes a patch.
5. **One disjoint segment map.** r2image lays segments out in header order, a later one mapping
   over an earlier, which keeps what lies on either side; a read stops where mapping stops.

Cost
----

Load: `O(file)` copied and parsed, `O(zero fill)` scanned, not held. A warm request: `O(P)` map
pieces listed, `O((W + C) * P)` ranges for `W` write ranges, `C` cache items and `P` pieces, plus
the bytes they cover read and compared. A write costs what the engine's invalidation costs (D790 owns it):
pumasim `0x4c54f0` after an unrelated `wx`, at every core 3.6 to 4.4 s in the plugin against 2.9
to 4.7 s for r2s's `pdd`, at one worker 9.5 to 10.1 s against 8.2 to 10.5 s; warm, 0.01 s.

Budgets, each refused visibly: 1 GiB copied (the file or a raw map), and 4 MiB of patches, since
the patch layer holds one entry per byte.

Not seen
--------

- A write radare2 puts in its relocation overlay (a `wx` over a slot `bin.relocs.apply=true`
  relocated) raises no event and is beneath no read.
- A write over container metadata changes bytes, never what the container states (`Source`).
- A file changed on disk under an open descriptor, or closed and opened again (`o-`, then `o`)
  where radare2 reuses the descriptor's address, fd and bin id.
- A byte radare2 wrote and later restored stays patched, holding the restored value.
