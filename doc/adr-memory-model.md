# ADR: memory is a linear budget

Status: proposed (2026-10-12). Amends PF3 (capacities in bytes) and D26 (the
allocator), and gives F2.5 and LX their per-operation target.

## Model

A request's peak resident memory is four terms:

```
M = F + R + P(f) + A
```

- `F`, fixed: the opened image, its symbol and name tables, and the Sleigh
  specifications. Paid once per process.
- `R`, retained: what the query database holds between requests (analyses,
  sealings, walks, renderings, callee reads).
- `P(f)`, the function's own peak: every representation of `f` live at the
  worst moment of its analysis and rendering.
- `A`, the allocator's retained pages: freed memory mimalloc has not returned.

Linear means `P(f) ≤ c · n(f)` with `n` the function's SSA operations and `c`
a stated constant, `R ≤` a stated byte budget, and no term that grows with a
product of two sizes. A function past the budget refuses with a typed reason
(AGENTS.md, bounded search); it never takes the machine down.

## Measured (2026-10-12, release `pdd`, macOS)

| Term | Measurement |
|---|---|
| `F` | 68 MB (0pack) to 90 MB (pumasim): a 5-byte function's whole RSS |
| `P(f)` growth | over 148 functions in six binaries (pumasim, 0pack, ts3server, vim, libstdc++, dwarf_rust_bubble), `RSS − F` grows as size^0.71 and time as size^0.67: no real function is superlinear |
| `c` | about 2.1 KB of heap per SSA operation at the top (pumasim `0x23fdf0`: 194.7 MB heap peak, 92,007 operations) |
| `F` and `c`, 2026-10-13 (#188) | `F`: 38.0 MB heap and 93.4 MB RSS (pumasim's 6-byte stub `0x1c3030`); pumasim `0x23fdf0`: 136.3 MB heap, so `c = (136.3 − 38.0) MB / 92,007` = 1.07 KB per operation. The cuts sized and left (the type interned 2.3 MiB, value geometries 3.4, obligation identities about 3, native spans 1.7) reach about 950 B: the 600 B exit is F2.5's single numbering (`GraphInst` and `GraphValue` are 64 bytes each, 12 MiB on 0pack) |
| largest real function | ts3server `fcn.004430b0`, 107 KB of code: 598 MB, 2.3 s |
| `R`, one session | 25 to 97 medium pumasim functions plateau at 445 to 484 MB; 50 functions including the largest reach 869 MB (heap 778.5 MB: render facts 52, liveness 48, graphs 48, value tables 43, ledgers 37, obligations 46) |
| program survey | `afl` on pumasim: 1.3 s and 156 MB, once per session; a 100-byte function whose indirect call asks the call graph's returns pays all of it (`init_fpri` (external)) |
| `A` | 56 MB on the pumasim Gui constructor at the default purge delay (contabo, 2026-10-11) |

Every function over 1 GB in the sweep was the walk decoding a debug file's
zero fill as code (libc-2.26-debug.so: `_IO_vfscanf` (external) 1.2 GB,
`__rpc_thread_destroy` (external) 4.7 GB); the walk now stops at the file's last byte
(`UnresolvedReason::Unbacked`).

## Where `c` goes

At the Gui constructor's peak about ten representations of one function are
live together: the lift, the function's operations and value table, the graph
(instructions, values, uses), liveness, the obligation inventory, the semantic
facts and certificates, the type facts, the render facts, the machine
projection, the term arena, codegen's tokens and the ledger. Each is linear;
together they cost about 2 KB per operation, because every phase's output
stays alive until the response is built.

## Decisions

1. **Phases consume what only they read.** A representation whose last reader
   is the next phase is moved into it and dropped there (the machine
   projection into the term import, the term arena into codegen, tokens into
   text). The peak becomes the largest phase, not the sum of all. Target
   `c ≤ 600 B` per operation, then `c ≤ 300 B` with F2's single numbering
   (one variable table, the graph indexing the function's operations).
2. **Holding is no substitute for an algorithm.** The value of holding an
   answer is its recompute cost over its bytes: a whole analysis costs about
   8 ns per byte to compute again (pumasim's Gui constructor, 1.6 s for
   195 MB), a callee's summary microseconds per byte. A query is held only
   where it is a program-wide fact computed once (callee summaries, names,
   returns, the survey: `Retention::Held`, O(program) in all); a function's
   walk, analysis, sealing and rendering are held only while they are the
   newest (`Retention::Newest`), and asked again they are computed again,
   whose cost is the algorithm's to lower. Every query states its retention.
   A dropped answer keeps its revisions and dependencies only where a held
   answer read it (a callee's walk, which its summary reads), so that answer
   still validates after a write; otherwise its entry goes. That metadata is
   O(functions asked), and dropping costs O(log n) per compute (2026-10-13).
   Then `R` is the program-wide facts and the last function's answers,
   whatever the session's length.
3. **The allocator returns garbage on a byte count, not a clock** (D338,
   "Deterministic memory" below): r2s's allocator forces a collect after
   every 256 MiB the database thread frees and every 64 MiB a pool worker
   frees (D782), and mimalloc's purge timer never fires. A pool worker
   also collects as each task ends, since what other threads free of its
   blocks counts on no thread of its own (D759). mimalloc's forced collect
   purges every arena process-wide, so at W > 1 this purge also runs at each
   worker task end, not only per quantum a thread frees. Collects at
   query and analysis-phase ends were measured first and left more garbage
   resident: the peak sits inside one long phase.
4. **No structure grows with a product.** The audit (2026-10-12) found five:
   memory SSA's per-block location maps `O(B·L)`, control-domain guard sets
   `O(B·D)`, per-call memory facts `O(C·F)`, per-block assumption and
   call-result maps cloned down the dominator tree, and phi placement before
   pruning. None dominated a measured peak, but a hostile function below the
   budget can grow any of them, so each is replaced as LX work, and the
   linear claim holds only once all five are: one memory chain with phis at
   the iterated frontier of all definitions and a memoised clobber walk
   (LLVM's MemorySSA); dominator pre/post intervals for guard membership; a
   scoped table with an undo log along the dominator walk; interned location
   sets for call effects; pruned SSA placed from liveness. Until then the
   budget (decision 5) bounds them.
5. **A budget refuses.** A function whose lifted operations (the walk's
   count, known before SSA is built) exceed the budget's share refuses
   before its analysis with the count and the budget.

## Done (2026-10-12, stack #165)

| PR | Change | Measured |
|---|---|---|
| #166 | The walk stops at the file's last byte | the over-1 GB functions refuse in 0.44 s |
| #168 | A held rendering keeps text, ledger and premises | 50-function session 935 to 645 MB |
| #169 | Per-function answers held only while newest | session 441 to 385 MB, time unchanged |
| #170 | A prepared function keeps its walk's outline | heap peak 194.7 to 193.0 MB |
| #171 | Facts nothing reads are not kept | heap peak 193.0 to 183.6 MB, 471 lines deleted |
| #172 | Each obligation held once, columns by place | heap peak 183.4 to 180.6 MB |
| #173 | A value's definition, inputs and width are the graph's alone | heap peak 180.6 to 173.8 MB; the peak moves from render to preparation |
| #174 | The inventory's seeds a bit per whole-instruction kind; one backward pass taints the incomplete returns: a block reached through an edge keeps every definition, a return's own block those before its last | heap peak 173.8 to 172.2 MB (the render phase's again), 0pack 199.5 to 189.4 MB; peak RSS 0pack 334 to 298 MB |
| #175 | The term arena interns its types (a node 56 to 32 bytes), its side tables dense and shrunk once canonical; root steps as runs; the unread `reads` lists and producer ids deleted | heap peak 172.2 to 166.7 MB (now the type seal's), 0pack 189.4 to 177.6 MB; pumasim 3% faster |
| #176 | The array inference borrows its operations; the inventory's table sized from its seeds and sorted in place; the import's roots recorded as runs as each completes | heap peak 166.7 to 158.6 MB; peak RSS 4 to 7% lower |
| #177 | The timing gate reports and holds each case's heap peak (1.05x) and times a 50-function session | gate |
| #178 | `dense::HashIndex`, slots of row ids and hash bits, owns the value table's and the graph's variable-to-id lookups: at most half full, a slot's high hash bits let a probe skip another row unread, and growth rehashes every row, `O(rows)` | heap 1.2 to 2.4% lower, time unchanged |
| #183 | The seal drops the function's operations; the graph holds each once | heap peak 0pack 167.3 to 162.4 MB, pumasim 147.6 to 143.8 |
| #185 | The machine projection holds one root per instruction; an entity's output and producer are read from the graph and the obligations | heap peak 0pack 162.4 to 159.2 MB, pumasim 143.8 to 141.1 |
| #186 | The seal drops the value table and the operation origins; the reaching scan groups by the graph's instruction column | heap peak 0pack 159.1 to 158.3 MB, session 187.5 to 179.6 |
| #187 | A written-lane record of data throughout is its size; the pass keeps one copy | heap peak 0pack 158.3 to 148.2 MB, pumasim 139.9 to 133.1, session 179.6 to 168.5 |
| #188 | A graph instruction's disposition is its state and its run of the table; its identity is the graph's | heap peak 0pack 148.2 to 144.2 MB, pumasim 133.1 to 130.0, session 168.5 to 163.4 |
| #189 | The image maps its file rather than copying it into the heap | heap peak pumasim `afl` 95.4 to 86.4 MB, 0pack `afl` 57.5 to 50.0, session 163.4 to 154.3 |
| #191 | A relocation boxes its symbol; a symbol's name is one string shared by the name table and its seeks | `F` (pumasim's stub) 28.46 to 25.00 MB of heap |

## Deterministic memory (D338, 2026-11-11)

Peak RSS of one command was a mixture of two modes run to run, with the
same output and the same live-heap peak (131.4 MiB counted): CI's timing
gate failed PR #360 on 0pack `pdd @ 0x62ecf0` at 1.10 to 1.12 of its base
with a 1.1 budget. Two inputs differed per run. Measured on contabo with
#360's CI binary (MiB, 12 runs each) and an `LD_PRELOAD` that fixes chosen
`getrandom` calls:

| Run | Peak RSS |
|---|---|
| default | 208.1 to 241.5, two modes |
| purge off (`MIMALLOC_PURGE_DELAY=-1`) | 234.6 to 267.5, two modes |
| purge off, std's 16-byte hash key fixed | 267.0 to 267.7 |
| purge off, mimalloc's 32-byte key fixed | 235.7 to 267.4, two modes |
| both keys fixed, default purge | 218.6 to 245.4 |
| purge at once (`0`) | 188.6 to 189.1, about 18% more CPU |

- **The hash seed.** std's `RandomState` keys every `HashMap` and `HashSet`
  from one `getrandom` per thread, so iteration and growth order, and with
  them which mimalloc pages fill, differed per run. Every hashed collection
  is now rustc-hash's `FxHashMap`/`FxHashSet`, and `clippy.toml`'s
  `disallowed-types` refuses std's `HashMap`, `HashSet` and `RandomState`.
  With purging off the Fx build peaks at 235.8 to 236.2 MiB over 8 runs, so
  the workspace's maps were the whole hash cause. A fixed seed is public;
  maps keyed by names a binary or type database chooses (r2dec's symbols,
  r2types' external aggregates) are `BTreeMap`s, `O(log n)` whatever the keys.
- **The purge clock.** mimalloc v3 purges a freed page 1 s after it frees,
  checked when it next looks, so whether a phase's garbage is resident at
  the next peak depended on wall time and load. r2s now sets the delay past
  any run and forces `mi_collect(true)` after every 64 MiB freed: a function
  of the allocation sequence alone, a load and a store per free and one heap
  walk per collect.

The cadence trades resident garbage for purge work (system time: the
purge's `madvise` and the faults that touch a purged page again). Measured
on the PR's base, MiB peak and median system seconds, 0pack `0x62ecf0` /
pumasim `0x23fdf0`, 5 to 10 runs each:

| Policy | Peak RSS | System s |
|---|---|---|
| base (std hasher, 1 s clock) | 224.7 to 237.2 / 225.4 to 245.7 | 0.76 / 1.02 |
| collect every 16 MiB freed | 200.9 to 201.2 / 205.3 to 205.9 | 1.47 / 1.83 |
| every 32 MiB | 207.2 to 207.9 / 207.7 to 209.3 | 1.41 / 1.76 |
| every 64 MiB | 212.4 to 212.6 / 216.9 to 218.2 | 1.25 / 1.40 |
| every 256 MiB | 225.2 to 234.6 / not run | 0.85 |
| at each 4 MiB fall below the high mark | 204.4 to 204.6 / 209.3 to 209.6 | 1.42 / 1.84 |
| at each 16 MiB fall below the high mark | 227.2 to 227.5 / 225.8 to 226.1 | 1.10 / 1.11 |
| at each query end, each analysis phase | 226.6 / 219.7, 222.2 | |

64 MiB was the largest cadence whose peak stays under the base's lowest on
both functions; it is now a pool worker's quantum, r2s's
`WORKER_PURGE_EVERY`, and the database thread's is 256 MiB (D782, below). A fall below the high
mark purges no churn but misses garbage left among live pages, and a phase
end comes too late inside one long phase.

What the rest of the peak is, sampled from `/proc/pid/smaps` at 0pack's
peak with purging at once: mimalloc 130.9 MiB (the live heap), glibc's heap
32.1 MiB (libsla's C++ objects, 27.6 MiB live at exit: audit P27), r2s's
text 15.7 MiB, the mapped binary 5.8 MiB, shared libraries 3.3 MiB. The C++
heap and the text have no owner here that can shrink them.

## The purge quantum by thread (D782, 2026-12-11)

Purges are the allocation volume over the quantum Q, and the pages a purge
makes refault grow about as `Q^0.5`, so purge faults fall about as
`Q^-0.5` (survey 2026-12-11, `design-systems.md` P4). The database thread
now collects every 256 MiB it frees; a pool worker keeps 64 MiB, since 256
MiB on every worker cost 17 to 41% RSS at W = 88. The pool's
`start_handler` calls `r2il::allocation::worker_started` before a worker's
first task, which runs the hook r2s registers with `on_worker_start`; every
other thread (the shell's, the plugin's engine thread) counts at the
database quantum. Both rules are functions of the thread's own allocation
sequence, so D338 holds.

Measured base `r20-d778` against the branch, release builds, min of 3 runs
(pumasim min of 7), on a host at load 130 to 300 (run-to-run cycles spread
up to 8%, so cycles are indicative; faults and instructions are not
load-sensitive). Peak RSS is a spread across runs, not load-insensitive: a
range is given where the runs differed. Output md5 identical in every run.

| Case, W | Faults | Peak RSS | cycles:u |
|---|---|---|---|
| 0pack, 1 | -46.5% | up to +5.8% | -8.1% |
| pumasim, 1 (7 runs) | -45.3% | +0.5 to +2.8% | -2.3% (kernel -15.1%, both -3.0%) |
| vim, 1 | -39.4% | +2.4% | -1.9% |
| session, 1 | -40.8% | +7.1% (1.20x cold, D588 1.3) | -2.8% |
| 0pack, 88 | -34.2% | +4.2% | +1.5% |
| pumasim, 88 (7 runs) | -24.6% | +3.8% | -3.3% (kernel -16.3%, both -4.4%) |
| vim, 88 | -5.4% | +4.5% | +7.3% |
| session, 88 | -22.9% | +4.0% | -2.3% |

Instructions retired move under 0.02%. A quiet-host rerun of the cycle
column is open (ROADMAP D782).

## Left

The phases now peak within a few MB of each other, so a cut in one moves
the peak. 0pack's (177.6 MB) is render's: one numbering (MM.6, the
function, table and graph), the machine projection and render structures
(MM.8), compact identities (MM.7). Then the fixed cost (MM.4, 29.8 MB); the
allocator's collect is D338's. The facts only sealing reads (MM.3) are
5.3 MB of memory SSA at the render peak, and dropping them needs the
analysis and its sealing as one query: conditional. ROADMAP item MM
orders them.

## D588 as built (round 15): a held read shares its list

pumasim's 50-function `pdd` session held 3,290 MB on the Mac (4c6d6e775):
2,815 MB were `ComponentForwarding`'s dependency lists, 87.8 M `Dep::Query`
items of 32 bytes in 501 lists. `Db::held` spliced the held answer's whole
list into the reader's frame, so each component's list copied every list
below it: `O(Σ components below)` items per component, quadratic in a
forwarding cone.

`Db::held` now keeps the held list's byte ranges in the reader's frame (they
coalesce with the reader's own) and its other reads as one `Dep::Held`, an
`Rc` of that list from its first query on. `Dep::moved_since` walks a nested
list in order and stops where the spliced list stopped, so revalidation
after a write and every answer are unchanged; `has_read` walks the nested
lists once each. The deepest nesting on that session is 13 lists
(`forwarded`; `summary` 8), so the recursive walk and drop stay shallow.
Cost: a held read is `O(byte ranges)` in place of
`O(list)`; a list stores its own reads plus one item per held list read.
The session peaks at 701 MB (-79%), cold `pdd @ 0x23fdf0` at 364 MB (was
448), both outputs byte-identical, 356.6 G against 368.7 G.

Measured by a scratch probe that tags each allocation with the innermost
running query (dhat's backtrace ran 730 times slower): the tables are in
round 15's scratchpad `designs/round15/d588-dhat.md`. Left: the session's peak sits inside the request
that builds the program-wide `ReferenceIndex` (276 MB at its peak, 170 MB
held, 87% decoded lines in `Claimant.line`), whose cold peak alone is
506 MB; the gate (1.3 times one cold request) stays open on that fact.

## Gates

- The heap peak, beside time, RSS and the allocation count: r2s's
  `alloc-count` build feeds r2il's counters and reports its peak live bytes
  (`r2s: heap peak`, equal to dhat's to 0.01%), and `census.py time` fails a
  case whose head exceeds 1.05x its base (`--heap-budget`, CI).
- Session retention: `census.py time` times one session over pumasim's 50
  functions (its largest and a sample down to its smallest) under the same
  RSS, heap and time budgets.
- Heap gates, RSS bounds (D783, 2026-12-11). The heap peak at W = 1 is the
  memory budget (1.05x); peak RSS fails only past `census.py`'s `RSS_BOUND`
  (1.3x) at the pinned W and `SINGLE_RSS_BOUND` (1.1x) at W = 1, each from
  its width's measured spread. #453's bash `pdf @ 0x1e1d0` read 1.15 then
  1.04 of its base's peak RSS at identical heap and allocations, past CI's
  old 1.1. Measured on the 88-core host at load 80
  to 340, one `--profile ci` build, MiB:

  | Run | Peak RSS | Heap peak |
  |---|---|---|
  | W = 64, 10 runs | 303.8 to 428.3 (1.41) | |
  | W = 64, 10 runs, `alloc-count` | 345.7 to 417.4 (1.21) | 81.4 to 108.4 (1.33) |
  | W = 1, 10 runs | 168.4 to 172.6 (1.024) | |
  | W = 1, 3 runs, `alloc-count` | 166.6 to 169.2 (1.015) | 67,288,082 bytes each |

  The gate reads the largest of 5 runs per side at W = 64: over the 252
  ways to split the first ten runs into two fives, the worst ratio of the
  maxima is 1.237, so 1.3 is the smallest round bound above it. W = 1's one
  run per side spreads 1.024 over ten runs, so W = 1 keeps CI's 1.1, about
  four times that spread: a 1.15x RSS rise there at an unchanged heap still
  fails, and the spread points #453's 1.15 to the pinned W. The heap is
  graded at W = 1 only, where it is exact: at W = 64 it spreads further than
  RSS. A 30% RSS rise at the pinned W at an unchanged heap (the allocator,
  libsla's C++ heap, text) still fails.
- The sweep that found the zero fill: every function over 512 MB in the
  measured binaries is named and judged.

## Cost

Each decision is linear: moving a phase's input is O(1); GreedyDual-Size is
O(log k) per access over `k` held entries; a forced collect is one walk of
the allocator's segments; the replacements in 4 are each O(n) or O(n log n).
