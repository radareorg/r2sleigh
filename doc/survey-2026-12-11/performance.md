# r2sleigh performance survey at 459a282d5

Status: FINAL (the host restarted four times during the survey; every number below names the host it came from).

Scope: cold `pdd` on 0pack `0x58e3d0` and pumasim `0x23fdf0`; cold `afi; pdd @ 0x1d52a0` on vim; `aa` and
`aa; pdd @ 0x2e630` on bash; the 50-function pumasim session (`census.py` `SESSION`) as the warm case.
Artifacts are in `survey workspace perf/`.

## How it was measured

- Binary: `cargo build --profile profiling -p r2s --features sleigh` (release, line tables, not stripped)
  with `RUSTFLAGS=-C force-frame-pointers=yes` and `CXXFLAGS/CFLAGS=-fno-omit-frame-pointer` so that
  `perf --call-graph fp` unwinds through Rust, the vendored Ghidra C++ and mimalloc. This is CI's
  counted shell (no `oracles`) without `ci`'s debug assertions and overflow checks, so its absolute
  instruction counts are lower than CI's `census.py count`. Copy: `perf/r2s.profiling`.
- Variants, each a temporary edit reverted right after the build (`git status` clean each time):
  `perf/r2s.sysalloc` (`#[global_allocator]` = `std::alloc::System`: glibc, or jemalloc through
  `LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libjemalloc.so.2`, and the build heaptrack can hook) and
  `perf/r2s.nopurge` (mimalloc with `allocator::collect`'s forced `mi_collect(true)` disabled).
- Width knob: `R2S_THREADS` (or `-e anal.threads=N`); the default is every core (OR3).
- Instruction counts are `perf stat -e instructions:u`. They are host-independent and matched exactly
  on both hosts (pumasim 138.92 G both times). Cycles are `cycles:u`.
- Hosts: profiles, off-CPU traces and the first allocator run were taken on the old 64-core Xeon Gold
  6330 at load 15 to 100. All wall times, the scaling sweep and the final allocator table come from
  the upgraded 88-core host (load 0.2 to 3 for the scaling sweep, up to about 20 for the allocator
  table). Sample shares are host-independent to within a few points; wall times from the old host
  are not quoted.
- Flamegraphs: `perf record -F 499 --call-graph fp` at W = 1 (W = 64 for vim too), folded with
  `inferno-collapse-perf | c++filt`. Tools are in `survey workspace tools/`: `hot.py`
  (top inclusive and self), `phase.py` (pipeline stage x component x leaf kind), `incl.py`,
  `construct_split.py`, `split_by.py`, `offcpu.py`, `heapsites.py`, `dims.py`.

## Per-case table (88-core host, W = 1 unless stated, 3 runs each)

| Case | Instructions | Wall min / median | Peak RSS | W = 88 wall median (cores used) | W = 88 RSS |
|---|---|---|---|---|---|
| 0pack `pdd @ 0x58e3d0` | 53.86 G | 10.27 / 10.33 s | 283 MB | 7.69 s (2.05) | 327 MB |
| pumasim `pdd @ 0x23fdf0` | 138.92 G | 33.47 / 33.64 s | 360 MB | 21.79 s (1.82) | 409 MB |
| vim `afi; pdd @ 0x1d52a0` | 169.54 G | 35.85 / 36.20 s | 236 MB | 9.02 s (5.05) | 402 MB |
| bash `aa` | 7.56 G | 1.49 / 1.51 s | 95 MB | 1.51 s (1.00) | 96 MB |
| bash `aa; pdd @ 0x2e630` | 13.93 G | 2.80 / 2.81 s | 95 MB | 2.80 s (1.03) | 109 MB |
| pumasim session, 50 x `pdd` | 399.82 G | 87.15 s (1 run) | 439 MB | 72.59 s (1.58) | 526 MB |
| pumasim `pdd @ 0x23fdf0` twice | 138.93 G: the second request costs 9 M | | | | |

The bash `aa` rows print nothing by design (`aa` is silent; `aa; afl` lists 1,568 functions).
Load during the sweep: 0.2 to 3 (`perf/scaling/load.txt`). Raw: `perf/scaling/summary.txt`.

## 1. Where the time goes

Stage = the innermost pipeline marker on the stack; component = the innermost project frame, with
allocator and std time charged to the caller (`phase.py`). W = 1.

| Case | Survey / discovery | Callee preparation (arity, alone, callee reads, fates) | Target analysis | Render |
|---|---|---|---|---|
| 0pack | 50.2% | 17.9% | 16.6% | 12.2% |
| pumasim | 31.4% | 62.3% | 3.8% | 1.1% |
| vim | 17.2% | 82.0% | ~0 | ~0 |
| bash `aa` | 97.6% | 0.1% | | |
| session (50 x pdd) | 11.1% | 75.1% | 9.6% | 3.5% |

| Case | r2ssa | Sleigh C++ | r2sleigh-lift | r2il | r2engine | r2rewrite | r2dec | interner | query db | r2types |
|---|---|---|---|---|---|---|---|---|---|---|
| 0pack | 39.2 | 18.9 | 11.3 | 7.4 | 9.0 | 8.2 | 1.6 | 1.7 | 0.9 | 0.6 |
| pumasim | 42.0 | 16.7 | 12.0 | 11.9 | 10.6 | 0.3 | 0.3 | 1.3 | 3.4 | 0.9 |
| vim | 70.4 | 7.7 | 5.6 | 6.0 | 5.4 | | | 2.1 | 0.9 | 1.6 |
| bash `aa` | 28.6 | 31.1 | 15.0 | 7.9 | 11.5 | | | 1.4 | 2.3 | 0.2 |
| session | 55.1 | 11.8 | 8.7 | 8.4 | 9.1 | 0.8 | 1.2 | 1.5 | 2.0 | 1.2 |

Leaf kind (self time): allocator (mimalloc + `__rust_alloc`/`dealloc` + `RawVec` growth) 13% (0pack),
20% (pumasim), 22% (vim), 19% (bash), 22% (session); B-tree operations 5 to 9.5%; memcpy and memmove
4 to 5%; kernel 2.5 to 10% (page clearing after purges, see section 3). Lexically, a quarter to a third
of all CPU is data-structure overhead (allocation, B-trees, copies), not analysis.

### Top hotspots per case (W = 1, % of samples)

0pack `pdd @ 0x58e3d0`: `SurveyQuery` 50.2 incl; `Walk::run_outside` 40.1; `Walk::decode` 36.3;
`Disassembler::lift_instruction` 33.4 (31.9 under the survey); `Analysed` 34.5;
`TrustedSsaArtifact::construct` 29.0 (13.8 in `first_alone`, 9.3 in `seal_captured`, 5.9 in
`convention_seal`); `CallBoundary` 16.7; r2rewrite `Import::producers`/`addressed`/`substituted` and
the `BTreeSet<CanonicalInstructionId>` inserts they do, about 8. Self: `clear_page_erms` 7.9,
`_mi_page_malloc_zero` 3.6, memmove 3.3, `mi_free` 1.9, `BTreeMap<CanonicalInstructionId>::insert`
1.8 (+1.7 node split), `translate_traced` 1.8, `DecisionNode::resolve` 1.8, `SleighDecoder::resolve`
1.1, `Vec<StepView>::extend` 1.1, `number_temporaries` 0.9, `R2ILOp::inputs` 0.9.

pumasim `pdd @ 0x23fdf0`: `Analysed` 66.1; `Resolved` (callee reads through `read_callee`) 59.0;
`outside_resolved` 44.7; `Walk::run_outside` 37.6; `Walk::decode` 34.9; `lift_instruction` 32.1
(17.4 under the survey, 14.7 under `Walked`, the bodies the preparation walks again);
`CallBoundary` 31.3; `ComponentForwarding` 28.6; `SiteFates` 27.8; `callee_read` 28.0;
`TrustedSsaArtifact::construct` 26.7 (17.9 `first_alone`). Self: `_mi_page_malloc_zero` 7.0,
memmove 3.6, `clear_page_erms` 2.8, `mi_free` 2.6, `DecisionNode::resolve` 1.8, `translate_traced`
1.7, `SemanticObligationInventory::collect` 1.2, `R2ILOp::inputs` 1.2.

vim `afi; pdd @ 0x1d52a0`: `Arity` 81.9 (the target's arity pulls 1,566 alone preparations:
`callee_reads.computed 1566`, `frames_built 1567`); `run_alone` 68.3; `resolved_alone` 63.7;
`TrustedSsaArtifact::construct` 48.0 (41.8 `first_alone`), of which `built_for_decompile` 27.1,
`TrustedSeal::collect` 14.9, `recover_interface` 13.7, `from_blocks_raw` 13.4, `optimize` 8.1,
`PreparedFunctionFacts` 9.1, objects/memory SSA 6.5; `fates::Summary` 8.1. Self:
`_mi_page_malloc_zero` 8.5, memmove 3.2, `mi_free` 2.5, `SemanticObligationInventory::collect` 1.6,
`clear_page_erms` 1.6, `AddressCollector::collect` 1.0, `ReachingStorage::at` 0.9,
`SsaGraph::from_function_with_storage` 0.8, `name::intern` 0.8, `ValueTable::intern` 0.8.

bash `aa`: the survey is 97.6%; `Walk::decode` 47.2; `lift_instruction` 43.4; Sleigh C++ 31.1
component share; self `clear_page_erms` 7.6, `_mi_page_malloc_zero` 4.6, memmove 3.6, `mi_free` 3.5,
`DecisionNode::resolve` 2.7, `mi_theap_malloc_aligned` 2.2, `R2ILOp::inputs` 1.3.

Session (50 x `pdd`, pumasim): `Analysed` 84.8; `Resolved` 52.1; `callee_read` 37.4;
`TrustedSsaArtifact::construct` 35.9 (26.1 `first_alone`); `lift_instruction` 20.4 (7.9 `Walked`,
6.3 `Analysed`, 6.2 survey). Self: `_mi_page_malloc_zero` 8.5, memmove 3.7, `mi_free` 2.4,
`SemanticObligationInventory::collect` 1.6, `DecisionNode::resolve` 1.4.

Warm reuse works: a second `pdd` of the same function costs 9 M instructions against 138.9 G for the
first, and the session's 50 requests cost 2.9 times one cold request.

The mimalloc fast path's self time is a cache miss, not work: `perf annotate` puts 93% of
`_mi_page_malloc_zero`'s samples on the load of the free list's next pointer. It measures how much
cold memory the engine churns through.

Fixed cost: an empty generated function costs 580 M instructions, 84% of it
`load_embedded_specification` (Ghidra `SleighBase::decode` of the x86-64 `.sla`, about 0.13 s), paid
once per process and once per pool worker that decodes.

Flamegraphs: `perf/flame/{0pack,pumasim,vim,bash_aa,session,warm2x}.W1.svg`, `vim.W64.svg`, plus
`straight_line_{0,1024}.svg` and `compare_return_arms_512.svg`; reports `*.hot.txt` and `*.phase.txt`.

## 2. Parallel scaling

| Case | W = 1 | W = 8 | W = 64 | W = 88 | Best speedup | CPU at W = 88 / W = 1 | RSS W = 88 / W = 1 |
|---|---|---|---|---|---|---|---|
| vim | 36.20 s | 10.02 | 8.83 | 9.02 | 4.1x | 1.25 | 1.70 |
| pumasim | 33.64 | 22.61 | 22.80 | 21.79 | 1.54x | 1.17 | 1.14 |
| 0pack | 10.33 | 7.90 | 7.84 | 7.69 | 1.34x | 1.49 | 1.16 |
| bash `aa; pdd` | 2.81 | 2.80 | 2.78 | 2.80 | 1.00x | 1.02 | 1.15 |
| bash `aa` | 1.51 | 1.49 | 1.51 | 1.51 | 1.00x | 1.00 | 1.01 |

(Medians of 3; 88-core host.) W = 8 already gets almost all of the gain; W = 64 and 88 add 5 to 50%
CPU, 0.3 to 1.7% instructions and up to 70% RSS for at most 12% more wall.

Why it does not scale (old host, vim at W = 64, `perf/offcpu/`):
- No lock contention. Of 145 thread-seconds asleep, 143.9 were rayon workers parked in
  `Sleep::sleep` (`wait_until_cold`); `r2engine::pool::pull` 0.6 s, the ahead channels 0.6 s;
  preemption 3.4 s. Workers are idle, not blocked.
- The work is serial. A 0.5 s timeline from the cycle samples shows 4 to 6 s with only the database
  thread running, then 3 to 5 busy cores on average out of 64, peaking near 8
  (`perf/offcpu/vim.W64.concurrency.txt`).
- The survey walks bodies on the database thread. `ahead.rs` reads only dispatch tables ahead on the
  pool, and survey walk batches spread to at most `DECODERS` = 16 workers, and only when the batch
  fills `MARGIN` = 4 workers' worth of the 0.13 s per-worker Sleigh load. bash's survey never
  spreads (CPU/wall 1.00 at every W); 0pack's is 50% of its CPU and serial.
- Preparation is a breadth-first frontier over arity dependencies (`Pool::breadth_first`), and one
  large body (pumasim, 0pack) is one task.
- At W = 64, 20% of vim's samples are in the kernel: `clear_page_erms` 12.9%, page faults under
  `mi_page_free_list_extend` 10.9%, `madvise` 4.4%, TLB shootdowns (`smp_call_function_many_cond`)
  3.8%. These are refaults after mimalloc's forced purges (section 3), and they grow with W.

## 3. Memory

Allocator experiment (88-core host, one run per cell; the output is byte-identical across all four
allocators; `perf/alloc/summary.txt`):

| Case, W | mimalloc (shipped) cycles / RSS | mimalloc, no forced collect | glibc | jemalloc (LD_PRELOAD) |
|---|---|---|---|---|
| 0pack W1 | 24.27 G / 283 MB | 24.71 / 331 | 28.71 / 250 | 25.27 / 247 |
| pumasim W1 | 80.98 / 361 | 71.99 / 415 | 82.74 / 322 | 71.53 / 318 |
| vim W1 | 92.81 / 236 | 89.42 / 278 | 104.71 / 197 | 89.22 / 191 |
| bash aa W1 | 3.90 / 95 | 4.05 / 104 | 4.20 / 69 | 3.85 / 71 |
| 0pack W88 | 31.25 / 321 | 30.20 / 534 | 33.67 / 313 | 31.21 / 330 |
| pumasim W88 | 84.31 / 414 | 83.07 / 629 | 92.72 / 404 | 81.87 / 390 |
| vim W88 | 101.28 / 392 | 95.26 / 782 | 107.90 / 477 | 97.19 / 405 |

Instructions: jemalloc +1.6% (0pack) to +5.1% (vim) over mimalloc; glibc +10 to +14%. Page faults:
mimalloc 245 k to 995 k, no-collect 9.6 k to 14 k, jemalloc 196 k to 366 k.

- The forced collect (`PURGE_EVERY` = 64 MiB per thread and at every pool task's end, D338/D759) costs
  11% of pumasim's cycles and 4% of vim's at W = 1, up to 6% at W = 88, and is the source of the
  kernel page-clearing time. Without it RSS rises 15 to 100%, so the purge buys memory; it is the
  granularity that is expensive.
- jemalloc matches no-collect's cycles (pumasim -11.7%, vim -3.9%, 0pack +4.1% against shipped
  mimalloc) with 10 to 19% less RSS at W = 1, and about the same RSS at W = 88 (vim 405 against
  392 MB, pumasim 390 against 414). The old host's run agreed: vim -7%, pumasim -4% cycles,
  -13 to -18% RSS. Caveat: one run per cell, and D338's requirement that RSS be a deterministic
  function of the input is unverified for jemalloc.

Allocation profile (heaptrack, system-allocator build, W = 1; `perf/heap/`):
- 0pack: 64.1 M allocation calls (32.7 M temporary), 210.5 MB peak heap.
  By call site: `R2ILOp::inputs` 27.2% of all calls and `inputs_mut` 5.3% (each returns a fresh
  `Vec<&Varnode>`; callers `translate::canonicalize_memory_operands`, `translate_traced`,
  `whole_unique_reads`, `number_temporaries` (twice), `validate_op`, about 5% each, so each lifted op
  allocates about six times), `PcodeDisassemblyOutput::dump` 6.7%, `SSAOp::sources` 6.2% (a `Vec` over
  `for_each_source`), `[u8]::to_vec` 5.1%, `RustPcodeEmitProxy::dump` 5.0%.
  By crate: r2il 35.6%, r2ssa 23.2%, Sleigh C++ 7.5%, r2sleigh-lift 7.3%.
  Peak heap by site: `SsaGraph::from_function_with_storage` 9.8%, `MachineProjection::from_artifact`
  5.8%, Ghidra `OpTpl::decode` (the spec) 4.6%, memory SSA 4.5%, r2dec `Values` 6.1%,
  `SsaGraph::shrink_to_fit` 3.0%, `TermArena::shrink_to_fit` 2.4%. By crate: r2ssa 52.6%, r2dec 12.9%,
  Sleigh C++ 11.1%, r2engine 6.7%, r2rewrite 6.0%.
- pumasim (W = 1): 67.2 M allocation calls (36.7 M temporary), 136.0 MB peak heap. vim: 55.3 M calls
  (27.4 M temporary), 128.7 MB peak heap (its recording is cut a few lines short; totals are a floor).
  By call site the same picture as 0pack: `R2ILOp::inputs` 21.0% (vim 15.8%) plus `inputs_mut` 4.0%
  (2.7%), `String::clone` 6.5% (6.3%), Sleigh's `RustPcodeEmitProxy::dump` and its `VarnodeData` vec
  6.6% each (4.1%), boxed allocations 15.7% (9.8%).
  Peak heap is mostly B-tree nodes and `Vec` growth: B-tree node inserts about 35% of pumasim's peak
  (u64-keyed sets and maps, `BTreeMap<u64, Vec<(u64, u64)>>`, r2abi frame units) and 21% of vim's,
  `Vec::grow` 14.6% (23.7%); the decoded Sleigh specification (`OpTpl`/`ConstructTpl`/symbol table
  decode) is 17.1% (18.1%) of peak at W = 1, held once per decoder; the name interner 2.9% (3.0%).
  Recorded under heaptrack in a 60 GB memory-capped scope; `perf/heap/heapsites-pumasim-vim.txt`.
  The earlier attempts died because heaptrack's own interpreter grew to 164 GB and the kernel's
  per-user OOM killer took the whole session with it.

RSS grows with W: vim 236 MB at W = 1, 336 at W = 8, 402 at W = 88; per-worker decoders and mimalloc's
per-thread heaps.

## 4. Algorithmic risks

Extra scaling dimensions (`tools/dims.py`, `aa; pdd @ f` on generated x86-64 functions, instructions
above the size-0 fixed cost of 580 M; a linear pass reads 2.0 per doubling):

| Dimension | +N = 64 | +128 | +256 | Doubling ratios |
|---|---|---|---|---|
| straight-line block (2 insns each) | 301 M | 610 M | 1,237 M | 2.02, 2.03 |
| dependent `lea` chain | 70 M | 139 M | 279 M | 1.98, 2.01 |
| compare-and-return arms | 397 M | 887 M | 2,186 M | **2.23, 2.46** |
| distinct callees, one call each | 399 M | 807 M | 1,630 M | 2.02, 2.02 |
| sequential if-diamonds | 356 M | 728 M | 1,511 M | 2.04, 2.08 |
| stack slots written then read | 266 M | 546 M | 1,165 M | 2.05, **2.13** |
| callee chain depth | 512 M | 1,026 M | 2,060 M | 2.00, 2.01 |

- Compare-and-return arms are superlinear. At N = 512, `fuse_compare_chains_in_function` takes 10.7%
  self (26% inclusive) and `ControlGuard` slice compares 6.4%. This is D443's open clause.
- Stack slots drift upward (2.13 at 256), the same family as `rmw_round_trips` (D457: memory SSA asks
  every held location per access).
- The constant is large: about 2.4 M instructions per machine instruction of straight-line code. In
  that case the target is SSA-constructed twice, as its own alone preparation (`first_alone` 18.3%)
  and again for the final seal (`seal_captured` 18.6%).
- r2rewrite `Import::producers`/`addressed` walk a value's substitution closure on demand, per value,
  into a fresh `BTreeSet` (`driver.rs` says "held per value, a substitution chain's sets grow with its
  square"). That is O(V x closure) in the worst case; 8% of 0pack, but linear on the dependent-chain
  probe.
- Known residuals, checked against the code: `FunctionLiveOut::compute`'s per-return sets,
  O(R x (B + E)) (D443 open clause), and `rmw_round_trips` (D457, `scaling.py` `OPEN`, round 24).
  The profiles show neither on the real cases (liveness is under 2%).

## 5. Binary size and compile-time hot spots

`cargo bloat --release` (`perf/bloat-*.txt`): the file is 34.7 MiB, of which .text is 17.4 MiB.
.text by crate: r2ssa 5.6 MiB (32%), std 3.0, r2engine 2.4, r2dec 1.2, r2types 1.0, r2image 0.54,
r2sleigh-lift 0.50, r2abi 0.33, r2source 0.32, clap_builder 0.30. The rest of the file is mostly the
embedded `.sla` specifications. Largest functions: `Recovery::recover` 66 KiB,
`collect_prepared_function_certificates` 51, `frame_reach::Walker::run` 48,
`collect_source_boundary_facts` 41, `r2dec::render::render` 39, `ObjectModelBuilder::build` 37,
`SemanticObligationInventory::collect` 36.

`cargo llvm-lines --release` (`perf/llvm-lines-*.txt`): r2ssa 3.04 M LLVM lines / 66.7 k
instantiations; r2engine 1.13 M / 26.7 k. Top items: `SSAOp` `Display::fmt` (two instances, 14.7 k
lines each), `MachineBuilder::lower_op` 7.5 k, `MachineFunction::validate_expr_type` 5.0 k,
`TrustedSsaArtifact::construct` 3.8 k, `collect_source_boundary_facts` 3.3 k. No generic blow-up:
the largest multi-copy item is serde's `SSAOp` visitor with 80 copies, 160 lines. r2ssa is the
compile-time critical path by size.

## 6. Rating: 5 / 10

What it does well:
- Deterministic: output is byte-identical at every W and with every allocator tried.
- Instruction counts are flat across W, within 2%.
- Warm reuse is excellent: a repeat request costs 9 M instructions, about 0.01%.
- On every generated dimension but one, the passes are linear.
- Costs are gated in CI: counted instructions, `scaling.py`, the work meter, and an RSS ratchet.

Why only 5:
- A cold request on a large function is still 10 to 36 s at W = 1 and 8 to 22 s at the default width.
  The round-19 target of vim under 4 s at W = 64 is not met on this host (8.8 s).
- Parallelism tops out at 1.3 to 4x on 88 cores, and bash's survey does not parallelise at all.
- A fifth of CPU is allocator time, with another 5 to 10% in B-trees and memmove. One accessor,
  `R2ILOp::inputs`, makes 32% of all allocation calls.
- Each callee of the arity closure pays a full decompile-grade SSA construction (vim: 1,566 of them,
  48% of CPU), and the target of a straight-line function is constructed twice.
- The survey's walks are thrown away and the bodies lifted again for preparation (pumasim 14.7% of
  CPU).
- About 2.4 M instructions per machine instruction is a heavy constant.
- One known superlinear shape remains (compare-and-return arms, 2.46 per doubling).

## 7. Top 8 opportunities, ranked by expected gain over effort

1. **Stop allocating in hot accessors** (`R2ILOp::inputs`/`inputs_mut` return a `Vec`; so does
   `SSAOp::sources`).
   - Evidence: in the 0pack heaptrack, `inputs` + `inputs_mut` are 32.5% of 64.1 M allocation calls
     and `sources` another 6.2%. About six `inputs()` calls per lifted op: canonicalize, translate,
     unique reads, `number_temporaries` x2, `validate_op`. Their CPU is 1.2 to 2.4% inclusive plus
     their share of the allocator's 13 to 22%.
   - Change: return an iterator or `SmallVec<[&Varnode; 3]>`, or use the existing `for_each_source`.
     109 `.inputs()` and 36 `.sources()` call sites.
   - Expected: -35% allocations, -3 to -5% cycles. Effort: small and mechanical.
   - Owner: none by name. Under D26 ("allocation is budgeted") and **MM** (memory as a linear budget).
2. **Purge at a coarser grain, or measure jemalloc** (`r2s/src/allocator.rs`).
   - Evidence: the forced `mi_collect(true)` every 64 MiB per thread and at every pool task end costs
     11% of pumasim's cycles and 4% of vim's at W = 1, and up to 6% at W = 88. It is 280 k to 995 k
     page faults against 10 k without it, and 20% kernel time on vim at W = 64 (`clear_page_erms`,
     madvise, TLB shootdowns).
   - jemalloc gets the same cycles back with 10 to 19% less RSS at W = 1 and equal RSS at W = 88.
   - Expected: -4 to -11% cycles. Effort: small; needs D338's determinism re-checked and D588 held.
   - Owner: D26 ("the allocator chosen by measurement"), D338, D759; D754 set mimalloc.
3. **One walk per body for the survey and the preparation** (`Walked` relifts).
   - Evidence: `lift_instruction` under `Walked` is 14.7% of pumasim, 7.4% of vim and 7.9% of the
     session, on bodies the survey already decoded.
   - Expected: -7 to -15% on closure-heavy cases. Effort: medium; built off-branch once, stopped on
     peak RSS.
   - Owner: **D611** (open, ruling OR11, round 24); related to D716 and D717 ("reuse waits on one
     specification owner").
4. **An arity-grade preparation instead of a decompile-grade one for callees.**
   - Evidence: `first_alone`'s `TrustedSsaArtifact::construct` is 41.8% of vim, 17.9% of pumasim and
     26.1% of the session. Inside it, `recover_interface` is 13.7 of vim's 48%; the rest is
     `built_for_decompile` (optimize, `PreparedFunctionFacts`, certificates, value ranges, memory SSA)
     that a callee's arity and reads may not need.
   - Expected: up to -30% on vim-like closures. Effort: large; must keep D326/D693's soundness (a
     settled arity only from a statement).
   - Owner: OR6 / D697 (a lift-grade ceiling, round 24); D693/D694 own the arity rule.
5. **Parallelise the survey's body walks, and share one decoded Sleigh specification across workers.**
   - Evidence: bash `aa` uses 1.00 core at every W, and 0pack's survey (50% of its CPU) is serial.
     `ahead.rs` reads only tables ahead, and walk batches spread only past `MARGIN` = 4 workers' worth
     of the 0.13 s, 580 M-instruction per-worker `.sla` decode.
   - Expected: bash `aa` and 0pack wall 1.3 to 2x at W >= 8. Effort: medium-large; the spec is
     immutable after decode, with context per decoder.
   - Owner: D696/D765 (batch sizes, `MARGIN`) for the spread; VC (vendored core) and OR20/D716 for
     one specification owner. No row owns sharing the decoded spec across threads.
6. **Build the target's artifact once.**
   - Evidence: on straight-line code with no callees, the target is constructed as its own alone
     preparation (`first_alone` 18.3%) and again for the seal (`seal_captured` 18.6%). On 0pack it
     is 13.8% + 9.3%.
   - Change: reuse the alone artifact when the closure states no callee fact that changes it.
   - Expected: -10 to -18% on leaf-heavy targets. Effort: medium.
   - Owner: none explicit. Closest are D694 (`Resolved` waits on result owners only) and the
     cold-closure ADR.
7. **Dense, memoised substitution closures in r2rewrite import.**
   - Evidence: `Import::producers`/`addressed`/`substituted` each build a fresh `BTreeSet` per value
     by walking the closure, about 8% of 0pack's render. `BTreeMap<CanonicalInstructionId>::insert`
     plus node splits are 3.4% self, and `driver.rs` itself notes the quadratic growth.
   - Expected: -5 to -8% on large renders. Effort: small-medium.
   - Owner: **LX** ("dense `Import::producers`"; LX2 entity-keyed maps), round 24.
8. **Finish D443's compare-and-return arms.**
   - Evidence: 2.23 then 2.46 per doubling; `fuse_compare_chains_in_function` 10.7% self and
     `ControlGuard` compares 6.4% at N = 512.
   - Expected: removes the one superlinear shape found; small on today's cases. Effort: medium.
   - Owner: **D443** (open clause). D457 (`rmw_round_trips`, round 24) is the same family as the
     `stack_slots` drift (2.13).

Also noticed: preparation at W > 8 buys nothing on these cases but costs RSS (vim 336 MB at W = 8
against 402 at W = 88). OR3's default of every core could cap at 16, as `DECODERS` already does for
the survey.
