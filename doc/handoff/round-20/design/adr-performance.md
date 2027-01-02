# ADR: performance — one lift, one fate row and one grade per question

Status: proposed (performance study, 2026-12-20, at `origin/round-20` 2ac5c47a6). Ruling 2026-12-20: profile
now, fix after round 20. Targets: release `pdd` under 1 s typical, under 5 s for the largest, first answer on
libc in a few seconds. Read beside [cold-closure](adr-cold-closure.md), [query-database](adr-query-database.md),
[result-side](adr-result-side.md) and the 2026-12-11 survey (`doc/survey-2026-12-11/performance.md`), whose
numbers this one replaces where they differ.

## Context

### How it was measured

- Binaries: release with `CARGO_PROFILE_RELEASE_DEBUG=true`, `strip = false`, `-C force-frame-pointers=yes` and
  `-fno-omit-frame-pointer` for the vendored C++ (`r2s.fp`, profiled with `perf record -F 499 --call-graph fp`,
  folded with `inferno-collapse-perf | c++filt`); the same build with `alloc-count` (allocation counts, heap peak)
  and with `dhat-heap` (system allocator, so heaptrack can hook it, run under
  `systemd-run --user --scope -p MemoryMax=60G -p MemorySwapMax=0`). Timings are the stripped release build.
- Instructions are `perf stat -e instructions:u` at W = 1 and are host-independent. Wall times are at the default
  width W = 16 (D784's `PAYING`) and at W = 64, on the 88-core host at load 15 to 30 (W = 16) and 28 to 67
  (W = 64); W = 1 walls ran at load up to 140 and are not quoted.
- Cases: vim `afi; pdd @ 0x1d52a0`; pumasim `pdd @ 0x23fdf0` and `0x4baf30`; 0pack `pdd @ 0x58e3d0` and
  `0x62ecf0`; libc (host glibc 2.39, `/lib/x86_64-linux-gnu/libc.so.6`, sha1 515ccb45…) `pdd @ 0x79350`, its
  largest function (1974 blocks, 37 KB); census's 50-function pumasim `SESSION` as one process.
- Artifacts: `/home/aviuser/r2sleigh-survey/perf-study/` (`prof/*.svg` flame graphs, `prof/*.folded`,
  `prof/stage_table.txt`, `prof/top30.txt`, `time/`, `stats/` (`R2S_STATS=1`), `alloc/`, `builds/`, `heap/*.zst`,
  `tools/` (`phases.py`, `q.py`, `split.py`, `top.py`)).

### The measured profile

| Case | Instructions (W = 1) | Allocations | Heap peak | W = 16 wall / CPU | W = 16 RSS | W = 64 wall | W = 64 RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| vim 0x1d52a0 | 34.5 G | 30.5 M | 98 MB | 4.06 / 10.1 s | 239 MB | 3.88 s | 254 MB |
| pumasim 0x23fdf0 | 121.6 G | 95.3 M | 255 MB | 22.92 / 41.4 s | 409 MB | 23.38 s | 415 MB |
| pumasim 0x4baf30 | 114.8 G | 92.5 M | 189 MB | 24.25 / 41.7 s | 322 MB | 22.21 s | 339 MB |
| 0pack 0x58e3d0 | 42.5 G | 29.5 M | 200 MB | 7.73 / 15.2 s | 330 MB | 6.83 s | 335 MB |
| 0pack 0x62ecf0 | 69.1 G | 46.7 M | 197 MB | 16.67 / 23.8 s | 318 MB | 12.94 s | 343 MB |
| libc 0x79350 | 81.4 G | 67.9 M | 148 MB | 17.84 / 22.5 s | 291 MB | 16.31 s | 298 MB |
| pumasim session (50) | 356.9 G | 295.4 M | 273 MB | 88.67 / 133.4 s | 495 MB | 76.22 s | 494 MB |

Premise check. vim's cold `afi; pdd` is no longer about 10 s: D794's brackets brought it to 3.9 to 4.1 s at
W = 16 and 64 (10.0 s at W = 1). It is inside the 4 s ROADMAP budget only at W = 64. pumasim 0x23fdf0 is 23 s,
as reported. On libc, `afl` (the survey) answers in 2.6 s. But the largest function takes 17.8 s and prints a
refusal (a dynamic frame). Even `qsort`, a 12-byte tail call, takes 5.0 s: the closed world walks 1,376 bodies
for it (`walked.computed 1376`, `direct_sites.computed 334`, `table_seals 209`).

What one cold request computes (`R2S_STATS=1`, W = 16):

| Case | bodies walked for fates | callee reads (alone SSA) | call boundaries | direct-site joins | dispatch seals | frames |
|---|---:|---:|---:|---:|---:|---:|
| vim | 355 | 128 | 55 | 3 | 240 | 131 |
| pumasim 0x23fdf0 | 8,108 | 560 | 527 | 4,131 | 878 | 652 |
| 0pack 0x62ecf0 | 3,098 | 58 | 223 | 345 | 305 | 73 |
| libc 0x79350 | 2,317 | 136 | 49 | 689 | 209 | 154 |
| session | 11,368 | 1,623 | 1,167 | 6,707 | 878 | 2,270 |

pumasim has 15,298 functions. One `pdd` walks 8,108 of them a second time, after the survey has walked them all
once. `collect-phase` traces (`builds/`) count full SSA builds per request: vim 372 builds of 357 bodies, pumasim
1,538 of 1,407, libc 375 of 316, 0pack 0x62ecf0 379 of 361.

**By stage.** The buckets are exclusive, each taken from the innermost query frame (`prof/stage_table.txt`;
% of W = 1 samples):

| Stage (owner) | vim | puma 23f | puma 4ba | 0pack 58e | 0pack 62e | libc | session |
|---|---:|---:|---:|---:|---:|---:|---:|
| Survey: walk, lift, discovery (`SurveyQuery`) | 36.3 | 20.1 | 23.4 | 44.2 | 28.3 | 13.1 | 6.7 |
| Survey: dispatch-table seals (`table_reads`, `later_tables`) | **41.2** | 8.2 | 10.2 | 10.7 | 6.6 | 10.0 | 2.7 |
| Callee closure: alone SSA and resolution (`callee_read`, `Resolved`, `Arity`) | 16.0 | **30.8** | **29.6** | 11.9 | **29.2** | **40.8** | **45.4** |
| Closed-world fates: `Walked` relift | 3.3 | **21.6** | **19.9** | 2.7 | **20.3** | 14.3 | 9.8 |
| Closed-world fates: `SiteFates`/`LaneFlows`/`RegisterEffects` | 1.2 | 12.1 | 11.2 | 0.8 | 11.2 | 8.0 | 4.3 |
| `DirectSites`/`CallBoundary`, the reference index | 0.1 | 1.0 | 1.1 | 0.1 | 0.3 | 0.2 | **16.4** |
| Target analysis (`Analysed`) | 0.0 | 3.6 | 2.0 | 21.8 | 1.5 | 9.3 | 9.9 |
| Render (r2dec) | 0.0 | 1.3 | 0.7 | 6.3 | 0.6 | 3.2 | 3.8 |

**By phase.** Innermost project frame, with allocator and std time charged to the caller (`phases.py`):

| Phase | vim | puma 23f | puma 4ba | 0pack 58e | 0pack 62e | libc | session |
|---|---:|---:|---:|---:|---:|---:|---:|
| Lift: Sleigh decode (libsla C++) | 20.2 | 17.8 | 19.4 | 21.7 | 22.4 | 12.6 | 11.6 |
| Lift: r2sleigh-lift translate | 12.7 | 11.1 | 11.5 | 11.7 | 11.9 | 8.3 | 7.7 |
| Lift: r2il canonicalize, temporaries, validate | 7.1 | 10.8 | 10.7 | 7.3 | 11.8 | 8.7 | 7.3 |
| SSA construction (cfg, dom, rename, phi, def-use, liveness) | 17.7 | 13.7 | 14.4 | 15.4 | 12.1 | 21.5 | 20.3 |
| Certificates, obligations, prepared facts | 10.2 | 11.2 | 10.4 | 12.4 | 10.7 | 14.1 | 17.8 |
| Values and ranges fixpoint | 12.3 | 6.9 | 6.8 | 7.8 | 5.9 | 10.2 | 9.0 |
| Engine discovery, walk, orchestration | 7.4 | 9.8 | 9.3 | 8.8 | 9.6 | 5.1 | 6.0 |
| Interface, arity, call reads | 1.4 | 6.7 | 6.0 | 1.3 | 5.7 | 4.8 | 4.1 |
| Optimize | 3.6 | 2.0 | 2.1 | 2.3 | 1.8 | 3.5 | 2.9 |
| Frame (frame_reach, layout, stack) | 2.0 | 1.5 | 1.3 | 1.8 | 1.5 | 3.9 | 2.1 |
| Query database | 1.1 | 2.6 | 2.6 | 0.9 | 2.0 | 0.9 | 3.1 |
| Machine projection, memory/objects, types, rewrite, structuring, render | 1.5 | 3.1 | 2.5 | 7.6 | 2.3 | 4.6 | 5.9 |

Lifting is 40% of every cold request (35 to 46% outside the session). Memory and frame are each under 4%,
types under 1.1%, structuring and render under 2% except 0pack 0x58e3d0 (1.6). The cost is upstream of the
decompiler: lifting bodies again, and building decompile-grade SSA for questions that need less.

**Top 30 functions.** The mean over the seven cases is in `prof/top30.txt`. Inclusive: `TrustedSsaArtifact::construct`
30.7; `lifted_parts`/`lift_instruction` 30.6; `Resolved` 44.2 (outside vim); `CallBoundary` 24.3;
`built_for_decompile` 17.9; `SiteFates` 17.2; `Walked` 13.0; `recover_interface` 8.2. Self, the first seven
reading [kernel] 6.9 (page clearing and faults after purges), `_mi_page_malloc_zero` 4.0, memmove 3.6,
`translate_traced` 2.0, `ghidra::DecisionNode::resolve` 1.8, `mi_free` 1.5, `SleighDecoder::resolve` 1.5; then
`number_temporaries`, `SemanticObligationInventory::collect` (3.5 self in the session, allocator charged),
`name::intern`, `inst_combine`, `ReachingStorage::at`, `AddressCollector::collect`, `ValueTable::id_of`,
`stated::code`, each 0.5 to 1.8. The allocator (mimalloc, `__rust_alloc`, `RawVec`) is 14 to 18% inclusive.

**Parallelism.** Per-thread timelines of 0.5 s buckets at W = 16 (`prof/w16.*`):

| Case | wall | CPU | database thread | 0.5 s buckets under 1.5 cores busy |
|---|---:|---:|---:|---:|
| pumasim 0x23fdf0 | 23 s | 60 s (the profiling run) | 36.9 s | 177 of 187 |
| libc 0x79350 | 18 s | 40 s | 27.1 s | 162 of 170 |

After the first 3 s, pumasim's database thread spends its time in `Walked` relift (32%), callee alone SSA (29%),
`SiteFates` (18%), the target (7%) and `DirectSites`/`CallBoundary` (5%). The pool workers spend 89% of theirs in
alone preparations. libc reads the same. Only `Db::batch`'s alone preparations (D695) leave the database thread.
The relift, the site fates and the survey's table seals are serial. Hence CPU/wall is 1.4 to 2.5 at W = 16 and
W = 64 buys nothing over W = 16 (D784 is right).

### Allocation and memory

Calls to the allocator: vim 30.5 M, pumasim 95.3 M, the session 295 M; heap peak 98 to 273 MB. Peak RSS at
W = 16 is 1.1 to 1.2 times W = 1 (D719's shared specification holds). Under heaptrack (vim, system allocator):
30.9 M calls, 10.3 M temporary, peak 121 MB. By crate: r2ssa 42%, r2engine 5%, r2il 3.7%, and Sleigh's
`RustPcodeEmitProxy::dump` 7.4% of all calls (its `VarnodeData` vectors, one per emitted p-code op). D781's
`Operands` has removed the `R2ILOp::inputs` sites the 12-11 survey found (32% of calls then; 0% now). Peak heap is
the survey's discovery fixpoint and its tables (`discovery::Fixpoint::run` 5.7%), the instruction bytes loaded per
decode (`ByteLoader::load_instruction_bytes` 5.8%) and the database's held rows (`Db::reads` 2.2%). Memory is
not the constraint on time; repeated work is.

## Decision: the culprits and their redesigns

Each culprit names its evidence, its owner, the redesign, and its cost before and after. B is a body's blocks,
I its instructions, C the program's call sites, F its functions, r a body's table rounds, and S a dispatch's
backward slice.

### C1. The closed world lifts every caller again (`Walked` for `SiteFates`) — 14 to 22% (pumasim, 0pack, libc)

- Evidence: `SiteFates::compute` (`program/fates.rs:1352`) reads each caller's `LaneFlows` (`:1466`), and that
  needs a `Walked` (`program/analysis.rs:121`, `native::walk_reading` `native.rs:811`). `walk_reading` lifts the
  body again through `Walk::decode`, and `walk_dispatched` lifts it a second time if tables moved it (`:826`,
  `:836`). The survey has already decoded every one of these bodies. `lift_instruction` under `Walked` is 15.5%
  of pumasim (`split.py`), 15.2% of 0pack 0x62ecf0 and 10.5% of libc. `walked.computed` is 8,108 on one pumasim
  `pdd`. In the session the reference index's `listed_walk` (`requests.rs:1413`) lifts each body a third time
  (6% of the session).
- Invariant: a body's per-call lane flows (`LiftSummary`: `kept`, `reads`, the `RegisterEffects` row) are a pure
  function of the body's bytes and its tables. They are a fact about the body, not about the request.
- Redesign: the survey's walk deposits each body's `LaneFlows` row while it holds the lift, then drops the lift.
  Rows, not lifts, are held, which answers D611's RSS stop: a row is O(call sites × lanes), not O(I). `Walked` is
  then demanded only by `Analysed` (the target) and by alone preparations, and `listed_walk` reads the same row
  (D611's "one walk per body").
- Complexity: per cold request, O(Σ over demanded callers of lift(I)) ≈ O(C_closure × I̅), repeated per
  request, becomes O(C_closure) row reads. The survey pays O(Σ I) once (it already does) plus O(Σ B + E) for the
  backward pass, in parallel.
- Owner: r2engine (`fates.rs`, `analysis.rs`, `returns.rs` walk). D611 is the row (round 24, OR11); this
  proposes it ahead.

### C2. A dispatch-table read builds a decompile-grade artifact — vim 41%, others 7 to 11%

- Evidence: `Native::table_reads` (`native.rs:2896`) calls `convention_seal` (`:3338`) →
  `TrustedSsaArtifact::seal_against_convention` (`r2ssa/src/function/mod.rs:2889`) → `sealed`/`construct`
  (`:2958`, `:2976`) → `built_for_decompile` (`function/build.rs:165`). That is the whole optimize, slot
  promotion, prepared-facts and certificate pipeline, and it runs only to read `dispatch_table_reads()`.
  `later_tables` (`native.rs:962`) seals the whole body again each round (12.1% of vim directly under it) and
  per region (`read_tables`, 8.9%). Inside vim's 35.7%: SSA build 13.8, optimize 8.5, the dispatch read itself
  7.7, value ranges 1.9. `table_seals` = 240 (vim), 878 (pumasim).
- Invariant: a dispatch's targets are fixed by the value range of its address expression: the backward slice from
  the indirect branch through its load, bounded by the guards that dominate it (`indirect.rs:544`,
  `prepared_dispatch_table_reads` `:576`).
- Redesign: a dispatch-grade preparation in r2ssa with SSA over the body; value ranges and predicates restricted
  to the slice of each dispatch's address and its dominating guards; no optimize, no obligations, no certificates.
  One incremental SSA per body across rounds, extended by the blocks each round adds, not a reseal per round.
  Where the slice cannot be closed the full seal stays the refusal path, so nothing becomes a confident fact
  (Non-Negotiable 8).
- Complexity: O(r × prepare(B, I)) per dispatching body becomes O(prepare_ssa(B, I) + r × S), with S ≪ I.
- Owner: r2ssa (`indirect.rs`, `values.rs` on `r2ssa::fixpoint`); r2engine `native.rs` asks it.

### C3. Every callee of the closure pays a decompile-grade construction — 16 to 45%

- Evidence: `native::callee_read` (`native.rs:1908`) → `resolved_alone` (`:1786`) → `first_alone` (`:1803`) →
  `TrustedSsaArtifact::construct` and `TrustedSeal::collect` (`Native::finish` → `collected`, 7% of pumasim).
  Inside pumasim's 28.4%: SSA build 6.0, seal 4.2, `PreparedFunctionFacts` 2.6, optimize 2.2,
  `SemanticObligationInventory::collect` (`obligation.rs:890`) 2.1, values 1.5, `recover_interface` 1.4,
  certificates 1.1. What the caller reads is arity, lane reads, stack writes and the result
  (`CalleeRead`, `SourceFunctionInterface`), and `recover_interface` is only 1.4 of the 28.4. The session spends
  45% here: 1,623 callee reads.
- Invariant: a callee's interface is decided by its arity skeleton (slot uses and widths), its stack writes and
  its result lanes. These need SSA, def-use, liveness and the frame. They do not need certificates, obligations,
  optimize or the machine projection (D326/D693: a settled arity only from a statement).
- Redesign: grades in the type, not in a flag. `PreparationGrade::{Interface, Decompile}` keys the alone
  preparation; `Interface` runs construction, liveness, frame and `recover_interface`, and refuses (never
  guesses) where a fact needs a stronger grade, which then asks `Decompile`. The target alone is
  `Decompile`. This is D697's "lift-grade ceiling" in the form the 12-11 survey's item 4 asked for. D691
  rejected D697 because it saved no wall time at W = 64. That was measured while C1 and C2 kept the database
  thread serial, so the gain could not show; it will.
- Complexity: per callee O(full prepare) ≈ O(I × passes), with about 12 passes, becomes O(I × 4 passes);
  measured target -60% of this stage.
- Owner: r2ssa (the grade's pass list), r2engine `analysis.rs` (`CalleeReads` asks the grade).

### C4. The closed world's demand is program-wide for any one function

- Evidence: `qsort` (12 bytes) costs 5 s and walks 1,376 bodies. pumasim 0x23fdf0 joins 4,131 direct sites
  through `ComponentForwarding`/`CallersFirst` (`fates.rs:505`, `:552`). A callee's result fate is the join over
  every caller (`DirectSites`, `:309`), and a forwarder's over its callers' callers. A single function's answer
  therefore pulls a forwarding component, and on large C++ that is much of the program.
- Invariant: the closed-world result decision of a callee is a program fact (adr-result-side §4). It is the same
  for every request.
- Redesign: compute it as one program-wide pass after the survey. `SiteFates` for every body (C1's rows), then
  `DirectSites` joined per callee, in parallel and in callee order. Hold it as a session row and spill it to the
  on-disk cache keyed by the binary's hash. A request reads O(1). The survey already costs O(Σ I), so this adds
  O(C + F) and no new asymptotics.
- Complexity: per request O(component(target) × I̅) becomes O(1) after an O(C + F) pass paid once per program
  (and once per binary with the cache).
- Owner: r2engine `fates.rs` (the pass), `query/db.rs` (the held row).

### C5. The database thread serializes everything but alone preparations

- Evidence: the W = 16 timeline above. 177 of 187 buckets run fewer than 1.5 cores. `Walked`, `SiteFates`, the
  table seals and `DirectSites` run on the database thread. Only `prepare_alone` (`program/arity.rs:206`) spreads
  through `Db::batch` (D695). The survey's walk batches spread only past `MARGIN` (`pool.rs:100`) up to
  `DECODERS` (`pool.rs:115`).
- Invariant: `LaneFlows`, `SiteFates` and a body's table reads are pure per body. Their keys are known as a
  frontier before any of them is computed (the closure's callee list, the survey's body list).
- Redesign: give these queries `AloneProgram`-style purity (cold-closure §4) and run them through `Db::batch` as
  frontiers, as D695 did for alone preparations. With C1 and C4 most of them move into the survey pass, which is
  one wide frontier of F bodies.
- Complexity: unchanged; span falls from O(Σ work) to O(Σ work / W + critical path).
- Owner: r2engine `query/db.rs`, `pool.rs`.

### C6. Lifting's constant — 35 to 46% of every request, paid two or three times per body

- Evidence: Sleigh's C++ decoder 12 to 22%, `translate_traced` 8 to 13%, r2il canonicalize, temporaries and
  validate 7 to 12%. `RustPcodeEmitProxy::dump` (`vendor/libsla/src/sleigh.rs:530`) makes 7.4% of all
  allocation calls (one `Vec<VarnodeData>` per op), and in pumasim's flame it is 5%. The same body is lifted by
  the survey, by `Walked` and by `listed_walk` (C1).
- Redesign: after C1 removes the second and third lifts, emit p-code into a reused per-decoder arena (no per-op
  vector) and fuse `number_temporaries` and `validate` into the translate pass (one walk of the op stream, not
  three). D788's dense temporaries is the start.
- Complexity: unchanged O(I); a constant of about -20% of lifting is expected.
- Owner: r2sleigh-lift, vendor/libsla, r2il.

### C7. Allocator churn and page refaults — 14 to 18% allocator, 6 to 8% kernel

- Evidence: kernel self time 6.2 to 8.3% in every case (page clearing after purges, as in the 12-11 survey §3);
  `_mi_page_malloc_zero` 4.0% self. D782's purge law has already cut the faults by 39 to 47%.
- Redesign: none ahead of C1 to C3. The churn is the full SSA artifacts that C2 and C3 stop building
  (1,538 builds on one pumasim request). Re-measure afterwards; jemalloc stays D782's measured alternative.

### Not culprits (checked)

- Hash maps where dense ids exist: 36 `BTreeMap`/`HashMap`/`BTreeSet` keyed by `SSAVar`/`ValueId`/`InstId`/
  `VarId`/`BlockId` remain in r2ssa (facts.rs, certificates/shared.rs, liveout.rs, defuse.rs 5 each). None
  shows above 0.3% self; the hot tables (`IdMap`, `ValueTable`) are already dense. Leave them to D11's Dylint
  as owners land.
- Quadratic loops: none on the real cases. `ReachingStorage::at` (`semantic/reaching.rs:60`) scans a block once
  per first query, which is linear. Compare-and-return arms (D443) and `rmw_round_trips` (D457) stay the
  generated-shape risks of the 12-11 survey §4.
- Repeated solver queries: `fold_into` (`constant.rs:243`) allocates a whole `IdMap` of `graph.values.len()`
  per `folded_value` call (`:217`). That is O(V) per query, so O(V × Q) with 12 callers outside `constant.rs`.
  It is only 0.8 to 1.6% today (`fold_all`), but it is an asymptotic trap: memoise it per artifact as one
  `IdMap` filled lazily.
- Memory, frame, types, structuring, render: each under 4% (frame 3.9% on libc).

## Reuse across queries

- **The database holds facts, not transients.** C1 and C4 turn per-request work into program rows:
  `LaneFlows` per body, the closed-world `CallBoundary` per callee and `DispatchTables` per body. `Retention::Held`
  with a byte budget, as today. Warm reuse already works (a repeated `pdd` costs about 9 M instructions, survey
  12-11), so the gap is cold work, not the database.
- **Grades are part of the key.** `(FunctionKey, PreparationGrade)`. An `Interface` row never answers a
  `Decompile` ask, and a `Decompile` row answers both (it is a superset). One owner, no second policy.
- **Summaries feed proofs, not C** (AGENTS Summaries). `Interface`-grade rows feed arity and callee reads only.
  A function's own `pdd` always runs `Decompile`.
- **Incremental after writes.** D790's byte dependencies keep the program rows (C4) valid until a write touches
  a body they read. A write re-derives that body's `LaneFlows` and its callees' boundaries, not the program.
- **Across processes.** The program rows of C4 are deterministic functions of the bytes. A versioned on-disk
  cache keyed by (binary hash, engine version) makes the second open of libc answer at warm cost. This is
  deferred to after C1 to C5, and only if the first-answer target is still missed.

## Parallelism

- What serializes today: the database thread computes every query not dispatched by `Db::batch`. The pool is
  idle (the 12-11 off-CPU trace: workers parked in `wait_until_cold`, no lock contention).
- After C1, C4 and C5 the survey becomes one wide pass, with walk, lane flows and table reads per body over the
  pool, and preparation's frontiers fill W. The 0.13 s per-worker Sleigh load D719 removed is no longer a reason
  to hold `MARGIN`; re-measure it.
- W = 16 (`PAYING`) stays the default until a sweep shows W = 32 paying. RSS at W = 16 is 1.1 to 1.2 times W = 1
  today.
- Determinism: frontiers deposit in key order (`BTreeMap`), as `Db::batch` does. Byte-identical output at
  W = 1, 16 and 64 is the gate (D695's).

## Conflicts with the round-20 rewrites and Round 21, and the order

| Fix | op-semantics table (3b, `MemoryEffect::of` in r2ssa `op.rs`) | `Known<T,R>` (D836) | Round 21 type solver (D817, D818) |
|---|---|---|---|
| C1 one lift, lane-flow rows | none: engine only. `LiftSummary`'s fields keep their types | the row's fields become `Known` when D836 lands; define it on `Known` if D836 is in | none |
| C2 dispatch grade | touches `indirect.rs`/`values.rs`, which the table's consumers read: land after the table | `ValueRanges`' refusal (D798) is already typed; low | none |
| C3 interface grade | **conflicts**: the grade's pass list is what the table classifies (call effects, frame writes). Build on it | **conflicts**: `CalleeRead` and `SourceFunctionInterface` carry the confidence D836 rewrites | **conflicts**: D817's generation is `O(V + I)` over an `SsaArtifact` per function and D818 runs on arity's condensation. If it asks `Decompile` for every SCC member, C3's gain is gone. D817 must read the grade it needs |
| C4 program-wide fates | none | `CallBoundary`'s `SourceClosedDecision` becomes `Known`: light | D818's closed-world top-down reads the same program rows: a gain |
| C5 parallel frontiers | none | none | D818's SCC queries should enter as frontiers too |
| C6 lift constant | r2il `access.rs` is the table's R2IL twin: land after | none | none |
| `fold_into` memo | none | none | none |

Order that avoids rework:

1. **Now, after round 20's exit (engine only): C1, then C4, then C5.** They touch only r2engine's query layer and
   the existing `LiftSummary`, and they remove the serial database-thread work, so every later gain shows in wall
   time. Define the new rows on `Known` if D836 has landed; otherwise use D836's shape so the change is mechanical.
2. **After the op-semantics table lands: C2 and C6.** Both read op effects in r2ssa/r2il inner loops.
3. **After D836 and before D817's generation query: C3.** It lays down `PreparationGrade` and states which grade
   `TypeConstraints(fn)` asks for, so the solver is built on the grade rather than retrofitted to it.
4. **Any time: `fold_into` memo, C7 re-measure.**

## Expected gains (projected from the measured shares, instructions at W = 1)

C1 removes 85% of the `Walked` stage (C4's pass still lifts once, in the survey). C2 removes 75% of the
dispatch-seal stage. C3 removes 60% of the callee closure. Shares are from `stage_table.txt`.

| Case | today | after C1 | after C1 to C2 | after C1 to C3 | W = 16 wall today |
|---|---:|---:|---:|---:|---:|
| vim | 34.5 G | 97% | 66% | 56% → 19.5 G | 4.06 s |
| pumasim 0x23fdf0 | 121.6 G | 82% | 75% | 57% → 69 G | 22.9 s |
| pumasim 0x4baf30 | 114.8 G | 83% | 75% | 58% → 66 G | 24.3 s |
| 0pack 0x58e3d0 | 42.5 G | 98% | 90% | 83% → 35 G | 7.7 s |
| 0pack 0x62ecf0 | 69.1 G | 83% | 78% | 60% → 42 G | 16.7 s |
| libc 0x79350 | 81.4 G | 88% | 80% | 56% → 45 G | 17.8 s |
| session | 356.9 G | 86% | 84% | 57% → 202 G | 88.7 s |

Instructions alone fall 17 to 45%. Instructions alone do not meet the targets; wall time needs C4 and C5.
Today the database thread is 37 of pumasim's 60 CPU-seconds. With C4's program pass parallel at about 8 effective
cores and C5's frontiers, the per-request serial part is the target's own `Analysed`/`Rendered` (pumasim 5%, libc
12%) plus the critical path. Projected walls at W = 16:

| Case | projected wall | target |
|---|---:|---:|
| vim | ~1.5 s | < 1 s typical; vim's survey (36%) is the floor until C6 |
| pumasim 0x23fdf0 | ~3 to 4 s | < 5 s largest |
| libc 0x79350 | ~3 s | a few seconds |
| typical function (qsort) | under 1 s once the C4 pass is held | < 1 s |

These are projections from shares, not measurements. Confidence: the instruction shares are measured; the
removal fractions (85/75/60%) are design estimates; the wall projection assumes about 8x effective parallelism
of C4's pass. The 12-11 survey measured at most 4.1x on today's frontiers.

## Proposed ROADMAP rows

Numbers are placeholders (D85x); each exit is measured with `census.py` counted instructions at W = 1 and wall at
W = 16, medians of 3, on the named cases at 2ac5c47a6's corpus.

| Row | Owner | What | Exit |
|---|---|---|---|
| D850 | r2engine `fates.rs`, `analysis.rs`, `returns.rs` | One lift per body: the survey deposits each body's `LaneFlows` row; `Walked` only for the target and alone preparations; `listed_walk` reads the row (D611's row, ahead of round 24) | pumasim 0x23fdf0 instructions ≤ 102 G (-16%); `walked.computed` ≤ the closure's callee count (from 8,108); heap peak within 1.05x; byte-identical output, census judged |
| D851 | r2engine `fates.rs`, `query/db.rs` | The closed world as one program pass after the survey: `SiteFates` for every body, `DirectSites` per callee, held and byte-dependent (D790) | libc `pdd @ qsort` cold ≤ 2.5 s and `walked.computed` 0 on the request; pumasim 0x23fdf0 W = 16 wall ≤ 12 s; session ≤ 280 G |
| D852 | r2engine `query/db.rs`, `pool.rs` | Pure per-body queries (`LaneFlows`, `SiteFates`, table reads) run as `Db::batch` frontiers; `MARGIN` re-measured | pumasim 0x23fdf0 W = 16 CPU/wall ≥ 6; fewer than 30% of 0.5 s buckets under 1.5 cores busy; W = 1/16/64 byte-identical |
| D853 | r2ssa `indirect.rs`, `values.rs`; r2engine `native.rs` | A dispatch-grade preparation: one incremental SSA per body across rounds, ranges on each dispatch's slice; full seal only as the refusal path | vim `afi; pdd @ 0x1d52a0` instructions ≤ 23 G (-33%); W = 16 wall ≤ 2.5 s; `table_seals` → slice count; equivalence and certification unchanged |
| D854 | r2ssa (grade pass list), r2engine `analysis.rs` | `PreparationGrade::{Interface, Decompile}` in the alone key; callee reads at `Interface`, refusing upward; D817's `TypeConstraints` states its grade | libc 0x79350 instructions ≤ 55 G; session ≤ 220 G; D809 `correct`/`silently_wrong` unchanged per cell; arity equal on the census corpus |
| D855 | r2sleigh-lift, vendor/libsla, r2il | Lift constant: p-code emitted into a per-decoder arena; temporaries and validation fused into translate | lift-phase instructions -20% on 0pack 0x58e3d0 (lift is 41% there); allocation calls -7% |
| D856 | r2ssa `constant.rs` | `folded_value` memoised per artifact (one lazily filled `IdMap`), not one O(V) map per query | `fold_all` inclusive share ≤ 0.3%; scaling probe with Q folds over V values linear |
| D857 | census | The performance targets as gates: cold W = 16 wall vim ≤ 1 s, pumasim 0x23fdf0 ≤ 5 s, libc largest ≤ 5 s, libc `qsort` ≤ 1 s, libc `afl` ≤ 3 s; instructions held per row above | `census.py` `TIMED` gains the libc cases (host glibc pinned by hash in the corpus) |

## Consequences

- The survey becomes the place program-wide facts are made once, in parallel. A request reads rows, and the cold
  cost of a single `pdd` approaches the target's own analysis plus a one-time program pass.
- `PreparationGrade` is a new contract every preparation consumer must state. A missed grade is a refusal, never
  a downgrade.
- The 4 s vim budget is met today only at W = 64 (3.88 s); the 1 s target needs D853 and a parallel survey.
- Risk: D851's program pass costs a few seconds up front on a program the user asks one function of. If libc's
  first answer misses, measure the pass on libc before C3 and consider the on-disk cache.
