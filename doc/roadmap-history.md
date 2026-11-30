r2sleigh Roadmap history
========================

[ROADMAP.md](../ROADMAP.md) as it stood on 2026-10-14 (master 98dd6e06), before it was
restructured around the [end-to-end audit](reviews/2026-10-end-to-end-audit.md). Each
row's dated measurements, done work and amendments are kept here verbatim; the roadmap
keeps only what is left, its owner and its exit. Item IDs are unchanged.


The one ordered list: what is done, what is left, in what order. Design lives
in the ADRs linked from each row; the why in [doc/engine-vision.md](engine-vision.md);
the working rules in [AGENTS.md](../AGENTS.md). Where this file and an ADR
disagree, this file wins and the disagreement is a defect.

`r2s` is the tool: one engine (discovery, lifting, SSA, memory, types, a
certifying decompiler) under radare2's command language, a visual mode, and an
agent surface. It prints C only where checked facts justify it; otherwise a
counted residual or a refusal that says why.

Gates
-----

In order of authority. A benchmark score is never proof; output is read by
hand before a quality claim.

| Gate | Question |
|------|----------|
| Equivalence (`tests/equiv`) | Does the C compute what the machine code computes? The north star. |
| Census (`pdd` of every coverage, pinned and stripped function) | Did any rendering move? A structural change is byte-identical or names each moved line. |
| Certification (`scripts/certify_render.py`) | Does every rendering read only what it assigns, and never panic? |
| Source-gold (`scripts/differential_truth.py`) | Are signatures what the source declared, or marked? |
| Coverage (`tests/coverage`) | How much of a binary renders; does any regress? |
| Differential (`scripts/diff_r2.py`) | Where discovery, naming, decoding disagree with radare2, and who is right. |
| Structure (`scripts/structure-report.sh`) | Did nesting, length, arguments or clones rise? |

Where this stands (2026-10-11: `rebuild` merged to master at the D switch, #142)
--------------------------------------------------------------------------------

| Measure | Value |
|---------|-------|
| Pipeline | `pdd` renders through the staged decompiler only (#122); the legacy decompiler is deleted (#123); r2dec 17.5k lines against the 20k exit |
| Equivalence | x86-64 659/756 equal (legacy 635), aarch64 631/756 (legacy 606); no differs, ub, uninit or compile error on either; both baselines blessed at #122 with a cause per moved record |
| Losses at the switch | 8 records equal to residual-trap, each with its owner: `shape_call_chain` aarch64 gcc-O1/O2 (fixed in #126), `combined` aarch64 clang-O1/O2 (fixed in #127), `shape_byte_indexed_buffer` x86 clang-O2 and aarch64 clang-O2/gcc-O1 (a load through `p = a & 1 ? buf : &total`, a select of two frame addresses no offset places, so slot promotion refuses the whole frame: P4; the byte loop's counter is unbounded too, since the value ranges do not read a counted loop's trips, but bounding it moved no census line, so it waits for a consumer), `shape_function_pointer` x86 clang-O0 (an unproven table-call arity, refused by decision) |
| Coverage | rendered 561 of 562 (was 549); gated gaps rise in Mach-O `_main`, `_start`, `shape_function_pointer`, `vfold`, `shape_signed_divmod`, each named in the bless |
| Tests | r2ssa, r2types, r2dec, r2engine, r2s 1550 passed at #127 |
| Cost (release `pdd`, Mac, median of 3) | 0pack `0x58e3d0` 1.96 s and 474 MB (legacy 2.73 s, 560 MB); pumasim `0x23fdf0` 2.83 s (legacy 3.54 s) |
| Structure | at baseline after the deletion (long_comments 2646, too_many_lines 274) |
| LX exit, measured 2026-10-11 at #127 (`scripts/census.py exponent`) | marginal `pdd` cost (instructions retired by `afl; pdd @ f` less `afl`, contabo) grows as instructions^0.80 (R^2 0.44) over 80 functions of 300+ instructions sampled from 0pack and pumasim: met. Peak RSS above the open grows as instructions^1.17 (R^2 0.36): not met; the pumasim Gui constructor peaks at 452 MB against 250 (396 MB after LX1d to LX1j, of which 133 MB is the open and Sleigh) |
| SM exit, measured 2026-10-11 | callee reads are 52.8% of sort 0x3f50 `pdd` against 10%, and 85.8% of pumasim 0x1dc0a0 (300 instructions, 18.6 G instructions, 219 MB above the open): the low R^2 above is callee preparation, not body size |
| Exit left | The maintainer merged `rebuild` to master at the D switch (#142, 2026-10-11), with LX's RSS and SM's callee share not met: both are master's work now, and neither falls far by trimming passes. Measured 2026-10-11 (samply, sort `0x3f50` `pdd`): callee reads 47.3%, interface recovery's provisional fact pass 17.4% (its obligation inventory is read by `ProvenProgramObservations`, so a recovery-only subset saves about 4%), the seal's fact pass about 22% over a graph the seal rebuilds, the walk's preparation to read dispatch tables about 10%. The Gui constructor's 432 MB holds 133 MB fixed and about 50 MB of mimalloc's retained pages; its heap peak is one function in several representations (F2). LX's 250 MB for the Gui constructor, in numbers (2026-10-11, 396 MB today): 133 MB is the open and Sleigh and about 57 MB is mimalloc's retained pages at its default purge delay, which leaves 60 MB for the function's own peak against about 206 today; with the purge delay at 25 ms (13% more wall time), 117 MB. The exit as written needs the allocator set and F2's single representation, or the fixed and allocator shares excluded. |

The 2026-10-04 review rated the code 4/10: sound ideas and discipline (~7),
weak algorithms and structure (~3) — hand-rolled iteration, recomputation,
entity-keyed side tables, eight caches, twelve owners of the frame, a renderer
that proves again. Hence **algorithms and structure before features**.

The 2026-10-07 cost model ([next-pass](adr-next-pass.md)) states the bound
each stage must meet, measures today's engine against it by file and line, and
adds the four items that reach it: PF, SM, LX and T.

Decisions
---------

| | Decision | State |
|-|----------|-------|
| D1 | Restructure, not rewrite: one roadmap item per branch replaces its owner outright and deletes the old path in the same branch; the gates run once at the item's exit, and the census diff is read there (was: run beside until the gates agree, 2026-10-06) | standing |
| D2 | Stable identity before more facts | done (F1) |
| D3 | Stages are types | done (F1) |
| D4 | Provenance on every fact, as `Fact<T>` | C0–C1 done |
| D5 | Gates are blessed in CI, never on a laptop | standing |
| D6 | Equivalence runs on arm64 too | standing |
| D7 | The visual mode never calls the engine while drawing | done (V1) |
| D8 | The observation journal is replaced by D, not kept | standing |
| D9 | Location SSA is superseded; its remainder was F2.2 | done |
| D10 | DecBench is measured again only where PyPI is reachable | standing |
| D11 | No new iteration off the fixpoint driver or a stated worklist; no silent cap; no entity-keyed map; no cache outside the query database. Dylints enforce each as its owner lands | standing |
| D12 | One IR, indexed once ([adr-one-ir](adr-one-ir.md)) | F2 |
| D13 | One query database ([adr-query-database](adr-query-database.md)) | Q |
| D14 | One frame model ([adr-frame-model](adr-frame-model.md)) | P4 |
| D15 | One machine profile from the trusted Sleigh bundle; no architecture-name match below the lifter ([adr-machine-profile](adr-machine-profile.md)) | M |
| D16 | One byte relation: every pass that asks which bytes an operation reads or writes reads one relation, and a boundary slot is a lane of a root ([adr-byte-relation](adr-byte-relation.md)) | B |
| D17 | No new crates: a layer boundary inside a crate is a module boundary enforced by a Dylint; the IR depends on neither the lifter nor type inference | L |
| D18 | Untrusted input is bounded: a read stops at the bytes the file holds, and every pass states its cost; a fuzzed or hostile binary meets the same time and memory budget as any other (2026-10-07, [sweep](reviews/2026-10-performance-and-memory.md)) | H |
| D19 | Performance is a gate: release time, peak RSS and allocation count are budgeted on named workloads in CI, beside the census | PF |
| D20 | The decompiler is rewritten, not refactored: r2dec is replaced as a whole from the sealed facts, built beside the old path until the gates agree, then the old path is deleted in the same item (amends D1 for D only; [decompiler-rewrite](adr-decompiler-rewrite.md)); amended by D27: the old path is deleted once D1 to D5 render, on the `rebuild` branch | D |
| D21 | The source language is a profile: the container states each function's language (Go buildinfo and pclntab, rustc markers, DWARF language, mangling); its profile states conventions, premises, compiler-inserted checks, runtime models, names and the printer. The IR, facts and proof name no language, and C is the default profile, not an assumption ([language-profile](adr-language-profile.md)) | LP |
| D22 | Every pass is an index with a stated bound: a per-function pass costs `O((V + E) · h)` or says at its definition why not; the storage version at a point is an index over what renaming and K1's memory SSA compute (D9 stands), never a walk; a dataflow state is sparse; a fact computed twice has one owner; a silent cap is a stated budget with typed refusal (2026-10-07, [next-pass](adr-next-pass.md)) | LX |
| D23 | Summaries compose over the call graph: a body is prepared once per session at summary grade and held; a root reads held summaries, and its demand beyond its direct callees reads only what is already held, so no `pdd` pays a transitive closure; components are solved on the fixpoint driver ([next-pass](adr-next-pass.md)) | SM |
| D24 | The lift is a query per address over a compact IL: `Lifted(address, mode)` held under a byte budget, the Sleigh context persisting across decodes, a varnode `(space, offset, size)` whose metadata is the machine profile's ([next-pass](adr-next-pass.md)) | PF, LF |
| D25 | Types are one monotone system: union-find with one lattice meet per class over dense ids, incremental, with no restart and no round cap; the confidence-scored second system is deleted and what it found that the lattice cannot state is a residual ([next-pass](adr-next-pass.md)) | T |
| D27 | Contract first, then the layers behind it (2026-10-08): D0's `RenderInput` is the dense input F2 and T must provide, served first by an adapter over today's `SourceOwnedFunctionFacts`; D1 to D5 are written against it and the old r2dec is deleted; LX and T then replace the adapter's backing with no change to D. Old r2dec reads every fact shape r2ssa and r2types produce, so changing those first pays adapters on code D deletes, and writing D against today's shapes pays D twice. The work runs on one integration branch, `rebuild`, where equivalence, certification and the census report instead of block; every commit there still builds and passes the workspace tests, the Dylints and the proofs, so equivalence stays measurable and a regression bisects; master keeps every gate. `rebuild` merges at D's switch criterion with LX's and SM's exits met | done: `rebuild` merged to master at the switch (#142, 2026-10-11) |
| D26 | Allocation is budgeted: one arena per function, indexes sized at the seal, a global allocator chosen by measurement, and the allocation count gated with time and peak RSS (D19) ([next-pass](adr-next-pass.md)) | PF |

The Sleigh crates (`libsla`, `libsla-sys`, `sleigh-config`) are vendored (`vendor/`), so M0's rest reads `.ldefs` and `.dwarf` by changing `vendor/sleigh-config/build.rs`.

The program
-----------

### Foundation

| Item | ADR | Done | Left |
|------|-----|------|------|
| **G0** Gates real | [testing](testing.md) | the census and release timing (budget 1.3x on the large functions) and the x86-64 equivalence ratchet are CI jobs; the aarch64 equivalence ratchet is a CI job (cross gcc 13, clang 18, qemu-user, the blessed toolchain); the clang-21 failures are fixed; CI in two tiers (#216, 2026-10-13): a run was 42 jobs and 217 runner-minutes, 30 of them the equivalence ratchets, and a 30-PR restack queued about 6,500 runner-minutes on radareorg's shared slots; every push now runs format, Clippy, tests, Dylints, the build, certification, hostile input and source-gold, and both ratchets, timing and coverage run on master, nightly, in a merge queue, on the PR whose base is master, or by the `full-ci` label (`ci-on-request.yml`, a separate workflow so a label posts no skipped check over a gate); golden files in r2r's format (#217): `tests/db/`, run by `crates/r2s/tests/golden.rs` (libtest-mimic, `R2S_BLESS=1`), the 9 insta snapshots byte for byte and the census as 384 tests (6 s release, identical on macOS and Linux), so a PR's diff shows every moved line; it merges after stacks #190 and #209 and is blessed once against that master | the timing gate has no verdict where the base refuses and the head renders (0pack `0x58e3d0` at #213: 1.89x, since a refusal is fast): report "base refused" and require an explicit bless instead of failing on the ratio |
| **B** One byte relation | [byte-relation](adr-byte-relation.md) | B0 one transfer, checked against the evaluator; B1 one closure; B3 call results, returns and reaching values match the program root; argument lanes, entry-lane projections and certificates match by lane, and a declared float slot narrows to its value's low lane; float merges and root writes answer the lane; a shift by a constant whole number of bytes moves bytes in the backward relation (#127) | B3 rest: the forward lane relation (`lanes.rs`) still reads that shift as data; a recovered interface's float slots (with P7); B4 measured, no instance yet (see the ADR); liveness over locations (B2, r2dec's dead values, moved into D2: the inventory must own liveness first) |
| **L** Layering | — | L2 C typing at render boundaries (`typed`) moved from r2rewrite to r2dec, so r2rewrite no longer depends on r2types; L4 r2sleigh-export merged into r2sleigh-cli (13 crates); L1 the body walk moved to r2engine and `block::to_ssa` takes a spelling, so r2ssa reads the lifter only for the trusted-lift authority types; L3a only a stated import takes its library model by name; L3b the library models are the engine's (`r2engine::library`), handed to preparation as `CalleeEvidence` beside the callees' interfaces, preserved registers and reach |   L5 r2ssa's IR and facts layers as modules with a Dylint boundary |
| **F1** Stable ids, stage types | [stable-identity](adr-stable-identity.md) | all | — |
| **K** One fixpoint driver | [fixpoint](adr-fixpoint.md) | r2ssa; the drivers refuse a state that moves past its stated height, where they refused a visit count that a monotone pass with fan-in exceeds (2026-10-13, #213): stack-roots on 0pack `0x58e3d0` was the one hit, a merge climbing back through a combinator that read `At` over a pending answer (`Rooted::either`, monotone), and the function renders where it refused; an exhausted pass refuses the function, typed (`SsaPrepareError::Exhausted`, named on the refusal), where control domains, memory SSA, call results, stack roots and the frame-address merges kept empty facts or seeds (Q1, #214) | the address-provenance walk (`address.rs`) is still its own loop with a visit budget: onto the driver, then its exhaustion refuses too; the optimiser's round budget and the depth-8 walks (`FOLD_DEPTH`, `frame_address`, `shared.rs` induction, r2types' `arrays.rs`) are T's and LX's, per the 2026-10-13 caps audit; a Dylint for a `fixpoint::*` result matched to a default; r2types' loops (with T); r2dec's are deleted by D; r2ssa's silent caps: none left (LX1f, 2026-10-11). Of the five listed 2026-10-07, `promote.rs` is gone, the optimiser's rounds are a stated budget that says when it is met, `forward.rs`'s chain walk stops only at a cycle; `compare_values_equivalent` is a loop over the shorter chain, the loop-phi renderability walk a memo, `O(V + E)`, and the combine fold's depth the stated `FOLD_DEPTH`, reported when met |
| **F2** One IR, indexed once | [one-ir](adr-one-ir.md) | F2.0; F2.1 and F2.2 in part (dense dominators, loops, liveness once; interface recovery reads its provisional graph once); F2.3; F2.6 (entity-keyed-map Dylint fatal in r2ssa and r2types, in CI) | F2.1 `FunctionIndex` on `Sealed`; F2.2 one byte-granular liveness model (#47, #50); F2.3's name-keyed readers deleted; F2.4 builder with incremental def-use (one graph build); F2.5 projections as indexes. All land in LX, which this ADR owns |
| **M** One machine profile | [machine-profile](adr-machine-profile.md) | M0 cspec parsed, languages chosen through `.ldefs`, `.pspec` tracked values, `.dwarf` numbers; M1 slots, call effect, convention rows; M2 r2ssa reads roles and slots only (call reads in the call effect, `AbiProfile` source-only, family enum replaced by the lift's identity, DF role gone); M3 r2types tables gone (stack roots, stated argument registers, no convention guess); M4 r2dec config is a pointer width; M5 DWARF numbers from the language, frame pointer a cited row; M6a RV64 embedded and admitted, `jalr` stubs named, `shapes_zig_riscv64_O0` in the census | M6 rest: RISC-V 64 opens, decodes, names imports and renders 29 of `shapes`' 39 functions with no arm added; the 10 refusals are frame-base homes (P4), and RISC-V has no equivalence target yet |
| **Q** One query database | [query-database](adr-query-database.md) | Q0 the database (red-green, a random-write session equals a fresh open); Q1 in part (names, import stubs); Q3 returns, survey and modes as queries over one `View`, with held lookups and deposits; Q2 the analysis, callee reads and sealing as queries, stops typed and never held, the memo deleted; Q3e pointer parameters as a query; Q4a the reference index as a query; Q4b renderings as a query, capacity keeps dependencies; Q4c machines load lazily, `ensure_current` deleted; Q4d `Revision` deleted; Q4e the cache Dylint fatal in r2engine ; the exit test over the real program holds | Q2 rest (decode and lift per address as queries) is PF1; Q3 rest (summaries) is SM; from review of #211 (2026-10-14): a held query that ended `Transient` or `Stopped` (a cyclic `PointerParameters`) left its reads marked `read_by_held`, so a displaced newest-only entry kept its tombstone; an entry now counts the held queries still running that read it, and a query's end confirms the mark (held), hands it to a held asker, or releases it, which drops a tombstone nothing held read (deferring the mark lost the tombstone mid-frame, and rolling it back unmarked an entry a held query beneath had read) |
| **P4** One frame model | [frame-model](adr-frame-model.md) | one partition, one escape analysis, promotion as an SSA rewrite, the canary under its premise, a merged extent for the objects an escaped address reaches, an unproven arity refusing its call; `afv` agrees with `pdd`; the exit bar run and blessed (PR #69) | — |
| **H** Hostile input | [performance-and-memory](reviews/2026-10-performance-and-memory.md) | `r2image` clamps every section and segment file range to the bytes the file holds (`fuzzed/elf9` `q` 1.1 s, was a hang); `name_strings` scans only the bytes a segment's file range holds (`fuzzed/file12` `pd 5` 43 MB, was 1.2 GB); `collect_memory_round_trips` indexed by block, ordinal and value; `accesses_at(inst)` a range query; `return_effects` through its index; `BTreeMap::append` replaced by `extend` in placement (`pe/65535sects.exe` `pdd` 25 s, was over 580 s; 18 s and 1.76 GB with PF); `scripts/hostile_sweep.py` and the `hostile-gate` CI job: 887 of 887 fuzzed and PE files within 30 s and 512 MB on `afl` and 120 s and 3 GB on `pdd` | — |
| **PF** Performance foundation | [next-pass](adr-next-pass.md), [performance-and-memory](reviews/2026-10-performance-and-memory.md) | PF0 the Sleigh context persists: `SleighBase` keeps its context fields, `Sleigh` records a committed context and marks cached parses stale, and the bridge rebuilds the context only after a commit (`sleigh-compiler` vendored onto the one Ghidra copy). PF1 a varnode is `(space, offset, size)`: `Varnode` 112 to 24 B, `R2ILOp` 464 to 112 B; address spaces map by a scan of a short list. PF2 mimalloc, chosen over jemalloc and the system allocator by measurement. PF3 analyses and sealings held by SSA operations (200,000), not one each. PF4 the timing gate holds peak RSS and allocation count (`alloc-count`) beside time, with `afl` cases. pumasim `afl` 6.0 to about 2.2 s, 0pack `afl` 1.8 to 1.4 s (macOS, profiling build); outputs identical | the walk's lift read by the trusted lift (`Lifted`): each body is lifted again under the certifying specification, and that cost is callee preparation, so it is SM's; one arena per function and indexes sized at the seal (allocator frames are 12% of pumasim `pdd`, none above 1.5%), with LX and D, which rewrite those structures; `r2ssa::name::intern` into the database (D11), with LX's name-keyed readers; the purge delay (D26), the maintainer's to set: libmimalloc-sys 0.1.49's default holds freed pages, so pumasim `afl; pdd @ 0x23fdf0` (contabo, 2026-10-11) peaks at 393 MB by default, 363 MB at `purge_delay` 100 ms and 340 MB at 25 ms, for 10% and 13% more wall time (system time 0.9 to 2.1 s, the purges) |
| **LF** Lift once | [next-pass](adr-next-pass.md) D24 | PF0 and PF1 (the Sleigh context persists; the compact IL); one Sleigh parse per thread: the walk's machine reads the trusted profile's (review item 8), `ls pdd @ 0x4070` 0.741 to 0.659 s and 167 to 140 MB, pumasim `afl` 196 to 173 MB, 0pack `afl` 145 to 122 MB, outputs identical (2026-10-08) | measured by samply (2026-10-08), lifting is 2.6 to 5.1% of a large `pdd` (0pack 0x62ecf0: trusted lift 3.5%, walk 2.6%; pumasim 0x23fdf0: 2.8%), so `Lifted(address, mode)` for the walk, the trusted lift and a restatement is deferred into SM, where a callee is lifted once per session; reconsider if lifting passes 10% of a timed `pdd` after SM. Investigate: `afl` is 79.5% decode (Sleigh's p-code 50.7%, translation into r2il 23.1%), so whether discovery can follow control without translating every operation |
| **MF** Memory footprint | [performance-and-memory](reviews/2026-10-performance-and-memory.md) | measured with dhat at each workload's heap peak: r2rewrite keeps each root's own rewrites and direct substitutions and walks a value's trace and absorbed producers on demand (330 MB of pumasim 0x23fdf0's peak); the sealed `FunctionFacts` shared by `Arc` with the response and r2dec (19 MB per copy on 0pack); a running query records each read range and asked query once (two 32 MB lists in pumasim's survey); the walk's decoded map holds sizes alone. Peak RSS: pumasim `pdd @ 0x23fdf0` 900 to 534 MB, 0pack `pdd @ 0x58e3d0` 678 to 577 MB, pumasim `afl` 351 to 195 MB, 0pack `afl` 270 to 144 MB, times equal, outputs identical; the timing gate's RSS budget 1.3 to 1.1 | the rest is one function held in several representations at once (SSA blocks, graph, r2dec's normalized projection, the binding plan's shadow arena, the observation journal, about 10 to 25 MB each on 0pack): D deletes r2dec's, F2 the rest; interface recovery's provisional full fact pass (the obligation inventory alone 87 MB on 0pack 0x62ecf0) is SM's summary grade; `call_results`' per-block state copies (review item 7) are LX's |
| **SM** Summaries | [next-pass](adr-next-pass.md) D23 | `CalleeReads` held per `(address, thumb)`; `ComesBack` as the bounded lazy fixpoint; `Demand` over result owners; demand stops at the direct callees (2026-10-11: one `pdd` of pumasim 0x1dc0a0 prepares 44 bodies for its 43 direct callees). Measured 2026-10-11 at #129: a sweep of all 209 sort functions in one process runs 2.55 s and prepares bodies 544 times (125 twice, 53 four times: the root's `Analysed`, the callee read prepared alone, and the read again with its result's owners, which nothing holds); preparation is 63% of the sweep and `callee_read` 33.5% (52.8% of a cold `pdd` of 0x3f50). Reading the Gui constructor's interface (8250 instructions) for pumasim 0x1dc0a0 costs one build, 61 ms raw and 102 ms prepared, before recovery and the seal; in one `pdd` an identical (entry, extent) is rebuilt for 0 to 2% of build time, so the sweep's repeats are the same entry walked and prepared under different keys | the summary grade of preparation (interface, preserved carriers, reach, result, memory effects, signature) as a subset of the passes, measured against the full one; `Summary(f)` the one held value a root reads; components of the call graph solved on the driver; demand beyond direct callees reads only what is held; the summary-grade r2types run (17% of 0pack `pdd` inside `CalleeFacts::derive`, which includes it). Its r2engine half (`Summary(f)` held, components on the driver, bounded demand) runs beside D; its summary grade is designed over T's one solve and one projection, after T1 and T2 (Order, step 5.8). Exit: a sweep prepares each body once; callee reads under 10% of sort 0x3f50 `pdd` (35 to 42% today); Q3's rest and P6's remainder closed |
| **LX** Linear per function | [next-pass](adr-next-pass.md) D22, [one-ir](adr-one-ir.md) | LX1 (2026-10-08, shape-neutral, measured by samply on the timed `pdd`s): renaming names a function's call boundary once (`BoundaryIdentities`), not at every call, 1.5 to 2.1% faster; the obligation inventory holds its obligations in one sorted vector (`ObligationTable`), median RSS 1 to 5% lower; census byte-identical. Measured and left: one large `pdd` prepares 39 callees (0pack 0x62ecf0, 71.3% of its time) to 119 (pumasim 0x23fdf0, 26 of them a second time with their result's owners), 9 to 28 ms each, spread over passes of 1 to 5% each (renaming, the inventory's seed maps, objects and memory, certificates, the optimizer); the machine context rebuilt per-architecture tables (1.2 to 5.5%, LX1b below); a callee prepared again with its result's owners is LX2's incremental preparation. LX1b (2026-10-11): the per-architecture tables are built once in one `r2ssa::Arch` over the specification the lifter, the engine and every artifact share (validated projection query, name maps, tracked values, outermost registers, memory model, register families); two global caches and three per-function `ArchSpec` clones are deleted; census byte-identical, release `pdd` 3 to 14% faster on the timed functions. LX1c (2026-10-11): `call_results` copies a `dense::SparseMap` per block (model 8), where its `IdMap` state cost `O(B · V)`: 130 of the Gui constructor's 329 MB heap peak; total allocation 8.16 to 6.88 GB, peak RSS 18 to 31 MB lower, census byte-identical. LX1d (2026-10-11): r2rewrite walks a value's discharged instructions on demand where it held each value's transitive closure, quadratic along a substitution chain: the Gui constructor's dhat heap peak 327 to 275 MB, its peak RSS 457 to 432 MB (contabo, median of 3), 0pack `0x58e3d0` 489 to 474 MB, census byte-identical. Of the Gui constructor's 432 MB, 133 MB is fixed (the open 73 MB, Sleigh loaded 60 MB) and about 50 MB is mimalloc's retained pages (`MIMALLOC_PURGE_DELAY=0` gives 382 MB at 25% more time); the heap peak is next a long tail of one function's representations (the sealed graph 15 MB, r2types' certified expressions 12 MB, the obligation inventory's dense dispositions 13 MB, lane captures 9 MB), which is F2's and D's. LX1e (2026-10-11): a walk stopped at a dispatch reads its table off the sealed function (`dispatch_table_reads_with_callee_interfaces`), not off a full preparation; `construct` is the one build both finish from, and SM's summary grade is another finish: sort `0x3f50` 3.6% fewer instructions retired, census byte-identical. LX1g (2026-10-11): the seal copies the analysed facts only when it refuses (`FinalizationRefused` hands them back): 0pack `0x58e3d0` heap peak 335 to 311 MB, peak RSS 475 to 455 MB; its remaining seal-time double is the guard that rebuilds the render projection to compare, which T's one projection owner removes. LX1h to LX1j (2026-10-11, found by `census.py heap`, sites compared across four functions of 1823 to 12735 instructions): the seal keeps of the lane record only the conventional extensions (its per-operation bytes are recovery's, before the seal; 19 MB on 0pack, growing as instructions^1.17); the obligation inventory holds each instruction's identity once; an analysis shares the walk the query database holds. Since #131, `afl; pdd` peak RSS (contabo, median of 3): pumasim Gui constructor `0x23fdf0` 451 to 396 MB, 0pack `0x58e3d0` 486 to 412 MB; census byte-identical throughout. LX1k (2026-10-11): an instruction's obligations are its run of the sorted table, not a copy of their identities in each disposition and machine entity: heap peak 0pack 280 to 263 MB, pumasim 248 to 238 MB, and 0.2 to 0.5% fewer instructions retired; Q5 (#222): `entity_keyed_map` lowers the written type (aliases and tuple keys count), names `VarId` and `TermId`, owns and denies in every crate, and runs over the workspace in CI; LX2's map debt is enumerated as 65 sites in 44 allowed items (r2rewrite 35, r2ssa 19, r2dec 11) | the storage index `version_at(point, location)`, one dominator-tree walk with a stack per location (`O(B + writes + reads)`), replacing the reaching walks (`semantic/shared.rs:990`, `O(C · carriers · B²)`); `liveout`, `liveness` and `promote` at their bound; `DeadPhis`, formals, `FunctionLiveOut`, `class_values` and `ValueViews` computed once; the collector once when there is no interface; F2.1, F2.2, F2.4, F2.5 and K's rest; interface recovery reads the one pass (its provisional full fact pass held an 87 MB obligation inventory on 0pack 0x62ecf0); LP1's boundary half (several results, two-register values) with the boundaries rewrite. It lands behind D0 and deletes D27's adapter. Exit: `pdd` instructions retired and CPU time grow no faster than instructions^1.05 over the 300+ instruction functions, measured by `scripts/census.py exponent --max-exponent 1.05` at the item's exit (an hour for 80 functions on contabo, so not in per-PR CI); peak RSS linear in instructions; pumasim Gui constructor under 250 MB with D; from review of #222 (2026-10-14): Q5's 12 `entity_keyed_map` allows in r2ssa sit on functions, so a new entity-keyed `let` in those bodies passes; each map moves to a dense index here, and an allow a signature does not need narrows to its statement |
| **T** Types as one monotone system | [next-pass](adr-next-pass.md) D25, [types](types.md) | the union-find solver with one meet per class (`solver.rs`); measured 2026-10-13 at #215 (T1 `e38f98d7` and T2 `ad74b911` landed: no arena clone, no seal rebuild): each function runs 2 solves (`signature_infer.rs:76` with no callee prototypes, `function_facts/mod.rs:2825` with them), 5 signedness passes, 3 score loops (`arrays.rs:102` and `globals.rs:160` capped at 6 rounds, `structs.rs:816` uncapped) and 2 projections (`project()` at `:1225` only fills the call facts solve 2 reads), times (1 + callees) once per program state since callee reads are the `CalleeReads` query; T step 1 (#219): `TypePlan`, `globals.rs` and the sealed `evidence_types` deleted, none of them read in production (the string signature the tests pinned now reads `merged_signature`, which names parameters from `arg0` as the rendering does), census byte-identical; `FunctionRenderFacts` is no dead output: enrichment reads its member, array and memory accesses, bindings and parameter values between the solves, so it splits with the projection (step 2); the pointer-base rounds a worklist over class-indexed accesses, `O(A + E)` (#220), and the projection built once, its call facts before the solve (#221: session 0.97x time and peak RSS); step 3 measured before any code: emptying the struct and array inference (`T3_EMPTY`) leaves the census byte-identical and moves 0 of 756 equivalence cells on x86-64 and 0 on aarch64, with the r2engine and r2s suites passing, so step 3 was a deletion: the named-SSA struct walk (uncapped), the scalar array walk (6 rounds) and everything only they used, 3,917 lines with 13 tests that pinned their certificates, census byte-identical, 0pack `0x58e3d0` 0.85x and the pumasim session 0.91x; a struct-typed parameter (P9) is new work from r2ssa's address facts, and the `u8` scores that still rank the remaining struct paths (projection, DWARF fields) are step 3c. Done 2026-10-14, each measured on contabo before code moved (switches never merged) and census byte-identical after: 3c, the signature certificate's `u8` was a boolean (96 if the signature states a type or names a parameter) and three candidate scores had no reader, so `signature_is_specific` replaces the one and the rest are deleted (#226); step 4, `CallFacts` are projected once before the solve, so each function runs one solve with every callee prototype and decides its return once from it (`SolvedFunction`, #227; a switch giving the first solve the prototypes moved no cell on either arch); step 5, `NamedSignedness` (1.45% of the pumasim session, a name-keyed rerun of the solve's own pass) is gone, the stack slots read the solve's dense map and the analysis takes no named blocks (#228), then one signedness map with merges and parameter-home aliases serves the solve, the stack slots and parameter signedness; the scored struct declarations (projection, field accesses named by a `DefaultHasher` hash, external alignment, materialised signature names, 672 lines) are deleted, their switch moving no cell; every r2types worklist states its termination, and an audit of the 24 loops found no cap keeping a partial result. A parameter's structure is P9's (doc/adr-aggregates.md). Then the `struct_decls`, `slot_type_overrides` and `slot_field_profiles` plumbing, empty in production since the deletion, went with the local field accesses and their certificates (981 lines, census byte-identical). Left: the string-typed slot maps and name keys: the visible bindings (`RecoveredVariable`, `SignatureContextMaps`, `VarTypeCandidate`, `RecoveredVarKey`, `StackAccesses`) were a dead output, since nothing outside r2types read `FunctionTypeFacts::visible_bindings` and stack variables (kind `v`) never matched the `b`/`s` kinds their keys parsed, so they were deleted with their tests (804 lines, census byte-identical, 2026-10-14); left: the inferred signature's `param_type` and `ret_type` strings, which two parsers read differently on all 11 of C's base names (`int`, `long`, `size_t`, ...: sized `Int`s through `parse_c_type_like`, `Typedef { name, ty: Unknown }` through `parse_signature_type_preserving_c_typedefs`, which also maps `uintptr_t` to `size_t`), and the solve's library prototypes emit them, so typing it is a per-site rewrite of about 40 sites, each choosing its reading (audited 2026-10-14, deferred behind P9b); and `type_name_is_generic`, whose spelling rule erases pointer depth (`void**` is generic) and treats a dotted typedef and a dotted struct tag differently, to be replaced by the lattice's own ordering, then `FunctionTypeFacts` and `FunctionRenderFacts` as indexes over dense ids | the solver incremental, so pointer bases found through accesses join it with no restart (`evidence.rs:93`, at most `2A + 1` rounds cloning the arena today); one solve per function (three today) and one signedness pass (six today); the render projection built once: the seal's guard (`seal_with_callee_signatures`) rebuilds it to compare against the analysis's, so at 0pack `0x58e3d0`'s seal the render facts are live twice (12 to 16 MB each) beside an 18 MB compare clone, and `rebuild_source_owned_decompile_evidence` is about 4% of sort `0x3f50` `pdd`; the projection reads the final types and one step rewrites their field certificates in place (`normalize_field_certificates_from_external_layout`), so it is built once after the last type change (measured 2026-10-11); `named_blocks()` copies and the name-keyed def maps deleted; the confidence-scored `structs`, `arrays` and `globals` system deleted (uncapped and 6-round loops, `u8` scores), its findings residuals where the lattice cannot state them; `FunctionTypeFacts` and `FunctionRenderFacts` as indexes over dense ids (about 20 `BTreeMap`s reachable today); C3's r2types part. D0, which D4 reads it through, landed with D (#142, D27); T1 and T2 go first in Order step 5.8, the dense indexes with LX2. Exit: one solve per function, no loop off the driver, a struct pointer rendered as its struct (P9's first exit) or refused with the reason |
| **LP** Language profiles | [language-profile](adr-language-profile.md) | LP0 each function's language as the container states it (DWARF units' ranges, then a symbol's mangling, then the program's: Go buildinfo, rustc, Swift and Objective-C sections, a CLR header, C++ names or runtime, else C), carried on each rendering; `i` prints `lang` and `pddj` `language`; against radare2's `i~^lang`, ELF 171, Mach-O 121 of 126 and PE 233 agree, the rest judged | LP1 conventions per function (Go ABIInternal on x86-64 and arm64, Rust scalar pairs), boundaries with several results and two-register values; LP2 premises and compiler-inserted checks per profile (C's canary, Go's `morestack`, Rust's bounds and overflow checks), the frame ADR restated against the profile's premise; LP3 runtime models (Go runtime, Rust `core`/`alloc`, C++ ABI) and demangling (Rust legacy and v0, Itanium, Go); LP4 equivalence corpora in Rust, Go and C++ on x86-64 and aarch64. Exit: a Go or Rust function renders under its own convention or refuses with that reason, never under the C one. LP1's engine half is done (opens `rebuild`): `.go.buildinfo` states the Go version (go-cdetect 1.18, dwarf_go_tree 1.14); r2abi's `golang` row (ABIInternal) and `golang_abi0` row are chosen by version (1.17 on Linux, macOS and Windows amd64, 1.18 everywhere); Ghidra's Go specifications are corrected to `abi-internal.md` (vendor/README.md); r2engine assembles a second target and picks it by the language at each function's entry; ABI0 refuses (`NativeRefusal::Convention`). go-cdetect's `reflect.(*funcType).Len` renders `return reflect___rtype__Len(RAX_0);` where C rendered `(void)`; the census is byte-identical (no fixture is Go). Follow-ups: the boundary half (several results, two-register values) lands with LX; the two r2dec defects it exposed (a parameter's variable reassigned while its entry value is read; entry RDX's high bits dropped after `sete dl`) are deleted with the old r2dec, not patched; investigate: a Go assembly function is ABI0 inside an ABIInternal binary, and only the linker's `.abi0` suffix (when a wrapper exists) or pclntab's ASM flag (newer toolchains) states it, so today it is read under ABIInternal; conditional: the AArch64 Go specification is corrected but unchecked on a binary until LP4's arm64 Go corpus exists. LP2's Go half is done: the convention row states `g.stackguard0` (R14+16, x28+16) and r2abi's runtime model says `runtime.morestack` re-enters its caller, so r2ssa decides the check under the premise `go-runtime` (the routine's name states it, the premise says it keeps the contract) and the proof says "assuming go-runtime"; on 120 go-cdetect functions `morestack` calls fall 16 to 0 and residual obligations 4157 to 1914; census byte-identical. Follow-ups: `runtime.(*moduledata).textAddr` now refuses where it rendered 321 residuals (its callees' own checks are now decided, their facts changed, and an R8 merge at 0x44c5bb the old render read as a residual is now read by nothing yet owes a volatile-or-unknown effect no outcome speaks for); `afi` reads the prepared function, so a decided check's failing block leaves its block count, as the canary's does; the aarch64 Go prologue is done (2026-10-13): the check matcher reads AArch64's `b.ls` (`!(guard <= sp') || sp' - guard == 0`) as x86's unsigned `<=`, and r2image reads a pclntab whose `textStart` is 0 (Go 1.27 writes 0; `runtime/symtab.go` names the field unused) from the module record's `text` (found by its `pcHeader` and `ftab`), where it had counted entries from 0 and on arm64 marked `runtime.throw` assembly. On a Go 1.27 program (120 functions per arch): arm64 `morestack` mentions 4 to 0, operations marked compiler-inserted 0 to 418, `X28` read as a residual in 89 functions to 19; on both arches the 17 and 18 functions now read as ABI0 are all assembly (`.s`); census byte-identical (`an_aarch64_go_stack_check_is_compiler_inserted_by_the_runtime_model`, `the_module_record_states_where_text_begins`). LP3's first runtime model is done (2026-10-13): the routines Go's compiler ends a block after (`throw`, `gopanic`, the bounds and conversion panics: `ssagen/ssa.go`, 55 names in `r2abi::runtime::exits`) never return under `go-runtime`, where the container states the callee is Go. The no-return answer carries its premise (`discovery::Return`); a body that never returns only through such a call takes it for granted, through every waiting caller (one pass over the fixpoint's wait edges); the proof line says `N calls never return (assuming go-runtime)` and `afi` `noreturn: true (assuming go-runtime)`. The checks a panic's fall-through had kept a branch are decided: undecided checks 26 to 0 (arm64), 28 to 0 (amd64), 26 to 0 on go-cdetect (Go 1.18); amd64 renders 19 functions it refused (an obligation owed only by the garbage after a panic), go-cdetect 12; residuals on the functions rendered before 6991 to 6541 (arm64), 3852 to 3815 (amd64), 2681 to 2556 (go-cdetect, with the 12 more); census byte-identical (`a_go_runtime_panic_ends_its_caller_under_the_runtime_s_contract`). Two arm64 functions owe 2 more residual obligations with the same C text, a callee's boundary having changed. Recorded: pclntab's `_func.funcID` (byte 40) states `gopanic`, `morestack`, `abort` and `goexit` without a name, a stronger statement than the symbol for those. Next, an assembly function declared `<ABIInternal>` (`runtime.memequal`, `cmpstring`) reads as ABI0 because the ASM flag states assembly, not the ABI (only an `.abi0` suffix states ABI0); C++ and Rust checks remain with LP3's names |
| **D** Decompiler rewrite | [decompiler-rewrite](adr-decompiler-rewrite.md) | R1 (proved simplifiers) carries over as D3's rule set; SD's structurer and certificate as D1. D0 (2026-10-08): `r2dec::render::RenderInput` borrows the sealed facts behind private fields and hands a stage the function, graph, certificates, obligations, control facts and return type; r2engine's `RenderTier::Staged` routes to it and r2s's `e dec.pipeline=staged` selects it. D1: SD's placement (now from the CFG, dominator tree and loops alone) writes every block once, each block's operations one gap, each test and selector a residual, an edge out of the function a residual `return`, a block control never leaves or a targetless dispatch a trap; the §3 certificate holds on every census function (0 refused), every obligation is gapped, the legacy census is byte-identical. Staged against legacy, 5 runs: pumasim `pdd @ 0x4baf30` 1.349 s and 321 MB against 2.386 s and 353 MB, 0pack `pdd @ 0x58e3d0` 1.176 against 1.858 s, so the old r2dec costs 0.68 to 1.04 s there and D2 to D5 have that to spend. D2 and D3, increment 1 (leaf code): statements from the obligation inventory, one inline-or-bind rule shared with r2rewrite's import, phi copies on edges, frame arrays only for storage r2ssa proves the callee's, terms spelled unsigned at their width; calls are gaps. Census: 140 of 361 functions render with no gap or residual, 0 refused (legacy 290 clean, 24 refused); gaps by kind 611 `ValueHasNoCType` (256-bit AVX, one binary), 387 calls, 335 other effects, 257 terms, 216 stores. Staged against legacy, release, 3 runs: 0pack `0x58e3d0` 1.31 s and 471 MB against 1.93 s and 559 MB, `0x62ecf0` 1.41 against 1.49 s, pumasim `0x23fdf0` 2.03 against 2.61 s, `0x4baf30` 1.48 s against 2.71 s. The equivalence matrix grades the staged pipeline beside legacy, gating nothing. D2 increment 2: a call renders from its callsite certificate where a prototype describes it and r2types names the callee; every parameter, return, argument and result takes its register class from the convention slots, a declared type agreeing; a table dispatch switches on its certificate's selector. Three silent miscompiles found by hand and fixed: a tail call written as `return;`, a `double` parameter declared `uint64_t` (passed in RDI), a float stored as a converted integer. Census: 173 of 361 clean; 115 of the 182 call gaps are calls no prototype describes. The workspace suite on the restacked top: 2125 passed, 0 failed (contabo VM). Staged equivalence, x86-64, 756 records against legacy's baseline: run 1 (D2 increment 2) 577 equal, 6 compile errors (a recursive call declared as an extern) and 9 no-records (a panic in parallel copies), both fixed; run 2 (with lane inserts and D4) 622 equal against legacy's 629, no staged-only failure, the same 3 `differs` and 3 `ub` as legacy. Then D4 (one frame array aligned as `entry_stack` states, every object below the entry stack pointer, a literal offset held to its object's extent, a computed index spelled from the one object its address names), D1.1 (SD's readability rewrites on the staged tree: 531 gotos to 83), calls without a prototype where r2ssa proves the arity, indirect calls through their target, floats in a vector register's low lane: census 210 of 361 clean. Run 3 (lanes and calls) 630 equal against legacy's 629: 13 gained, 5 lost to a layout gate on computed frame indices (arrays of records r2ssa refuses as displaced bases), since replaced by the one-object rule; no staged-only failure, the same 3 `differs` and 4 `ub` as legacy. Found by the gate, shared with legacy: `avg` (review.c, stripped) returns `double` in XMM0 and both pipelines render it returning the loop counter from RAX, because the recovered interface picks RAX where the body writes both result registers; the fix is upstream (the interface states the carrier unproven where the body alone cannot tell) Result carriers (2026-10-09, #85 to #87, the fix the gate asked for): a body writing both result registers states its result unproven and names both (`result_carriers`); each call takes the register its own code reads after it (`r2ssa::caller_reads`), and only the rendered root asks every call in the program (the survey), because a survey per callee cost 0pack `pdd @ 0x62ecf0` 35.7 G instructions against 22.8 G and the timing gate caught it; a float carrier is the lane its readers take (AArch64's d0 of Z0), and a wide carrier certified narrower returns its low field; a parameter handed on untouched, or read only for a call of unproven arity, leaves the arity a floor its callers fill. Legacy equivalence x86-64 629 to 638, aarch64 600 to 606, every move judged in the baselines; pumasim `0x4baf30` 34.6 G to 24.0 G instructions. D4 (#88): a function a declaration gives no parameters is `ret (*)()`. #89: the staged proof line from its ledger, the marker id owned by the AST, a table `switch` that reads its selector though the dispatch is elided (siphash24 residual to clean). | Switch criterion: staged against legacy at #88's top, graded on contabo: x86-64 644 equal against 638, aarch64 611 against 606, and staged has no `differs`, `ub` or compile error on either architecture where legacy has 2, 29 and 5 on aarch64. Since (#90, 2026-10-09): calls pass their stack arguments; a register held from entry reads as a residual; population count; a float constant is its bits (a silent miscompile: `x + 1.0` added the integer of 1.0's bits); a declared pointer parameter is declared so; an obligation whose text evaluates a residual is residual on the proof line; both ledgers read one certificate elision (`r2dec::certified`, moved out of the binding plan); wide carriers through the bitvector helpers (aarch64's Z registers): staged census 550 to 561 clean of the 680 the sweep now holds, gaps 66 to 45. Switching `pdd` to staged fails 71 of 497 r2engine and r2s tests: the native behavior tests that compile and run the C pass in staged but four (256-bit moves, `rep scas`/`rep cmps`, a packed extension); the rest assert legacy's spelling or need a staged capability (fences, user operations, system calls, exclusive pairs, `rep movs`, 256-bit loads, the incoming stack slots `_start` reads) or pddj's invariants (control residuals carry cause `gap` without a marker). Call refusals by cause (#91, `R2DEC_TRACE_REFUSAL`): 47 over the census, of which 18 are `_start` passing its realigned stack pointer, 3 a va_list, 16 incomplete arguments r2ssa states (Mach-O `_main`, riscv64), 8 riscv64 variadic declarations that disagree and 2 a result class, which #92 traced to r2ssa recovering `push rbp; mov rbp, rsp; pop rbp; ret` as returning RBP in both pipelines (the PIC-thunk rule took the restored frame pointer for a result; now a register reloaded from its own save is no result). #93: an AArch64 `addv` to B0 left `cnt`'s lanes in bytes 1 to 15 (a Ghidra 11.4 spec bug: staged's `bit_count` returned 0x08080820 for all ones), and an odd-width register zero lifts as aligned pieces. #96 (2026-10-09): staged equivalence at #93 graded 631 of 756 equal on aarch64 (bar 631) with two silent miscompiles, both one cause: a store into a callee-owned frame slot no body access reads was elided as dead though its address escaped or a call reached it (`shape_pointer_to_pointer` clang-O1 faulted, `shape_struct_array` gcc-O2 read `table[0]` uninitialized); the elision now asks `FrameReach`. Census: staged 5 functions gain stores (variadic save areas, `printf` stack slots), legacy 2 move with no refusal added. Follow-ups: r2ssa recovers no parameter for `f` that reads x1 but never x0 (`escape(void)`): the parameter prefix stops at the first unread slot by design (`recover_interface.rs` `in_order`), though an observed read of a caller-saved argument slot implies every slot below it is declared; extending the prefix is sound for the callee's arity where the convention fills integer slots in sequence (SysV, Go ABIInternal; AAPCS64 only for even gaps, rule C.9 pads odd ones) but unsound for its callers, since dead-argument elimination leaves the gap register unset at call sites; deferred until after D, as one contract change: a sequential-fill fact on `SourceConventionSlots`, `unused` gap parameters on the recovered interface, boundary minting that skips them, and a residual argument in r2dec. Investigate (correctness, PE): `r2sleigh-lift` `profile.rs` reads only direct `pentry` children and drops `<group>` and `join align`, so Win64's positional xmm/GPR pairs give no integer argument slots today; a staged obligation neither rendered nor elided counts as residual with no marker (investigate, `values.rs` `close`). #98, D4 slice (c): a constant call argument at text r2engine's `text_at` proves (static, NUL-terminated, never written) is a string literal, read from the one table legacy reads (`display_names().strings()`); legacy census byte-identical, staged 12 functions spell `printf` formats and hash inputs. Follow-ups: `PreparedFunctionFacts::string_literal_for_value` is never filled (delete, next); r2ssa's `source_string_literals` is a second copy of the table (one owner, later). #99, D4 slice (d): an access at a global's exact address is spelled by the container's name, at the DWARF-declared type where C can spell it at the access width, else through the byte helper at `&name` (`extern char name[]`), from the tables legacy's `name_of_constant_address` reads; legacy census byte-identical, staged 22 functions name `g_sink`, `g_counter`, `__dso_handle` and others. D switch progress: 10 tests restated from legacy local names to the facts they check (70 to 60 of 502 failing with `pdd` on staged); left: the `frame.rs` extents (staged's one `frame` array), the proof line's held-from-entry naming. #101 (staged operations): 256-bit loads and stores by byte copy, `rep movs/scas/cmps` as the element loop `r2il::eval` runs, user operations (`svc`, `dmb`, `syscall`) as gaps named by the specification where legacy spelled `CallSupervisor(0)` and dropped the syscall number, an operator on a wide carrier a gap; an entry register no parameter admits reads as a `HeldFromEntry` residual. #102 (declared types): callee carrier widths from `exact_callee_interface`, `noreturn` from the block graph, parameter names from the declaration, an index off a named global spelled off it; legacy census byte-identical, staged 85 functions move with no refusal or residual added. With `pdd` on staged, 52 of 508 r2engine and r2s tests fail (was 70): about 15 control and frame facts (under way), about 13 pddj and other invariants, 4 typed standalone locals that ADR D4's one `frame` array answers by offset (restate to the `afv` range fact), 2 legacy spellings (float constants as bits by #90, memory through helpers by D3). #103 (control and frame facts): `afv` lists the frame model's locals for both pipelines (the second owner in `requests.rs` deleted), plain literals, `(void)` discarded reads, one if/else assignment as a ternary, held-from-entry reads named on the proof line, `__builtin_return_address(0)`; 27 of 508 fail with `pdd` on staged. Staged equivalence at #96: aarch64 633 of 756 (no `differs`, `ub` or `uninit`), x86-64 656 with two `uninit` records, fixed by #104: a store at an unbounded index was elided as a dead slot while a neighbouring object's unbounded read reached it (`extent_assumption` now states `UnboundedIndex` for any unbounded indexed access, and no frame store is elided while a frame read has one). Follow-ups: `stack_array_layout` proves a layout when any one indexed access is bounded, so an object with one bounded and one unbounded write could still be elided (investigate, owner r2ssa certificates); legacy still declares separate scalars past which it indexes (deleted with legacy). The legacy deletion runs beside the switch on `d-delete-legacy`: commit 1 moves the shared items out of the legacy modules; `pdim` and `pdih` are deleted with the legacy driver (maintainer decision, 2026-10-09). #105: a stack array layout is proven only when every index is bounded (one bounded index had proven an extent an unbounded neighbour exceeds); legacy `shape_stack_buffer` then indexes past one-byte scalars, 5 equivalence records blessed `ub` with that cause (deleted with legacy). #106: staged invariants (a stopped body kept, control traps as marked gaps, argument slots read with no parameter named apart from held values, constant arguments plain). #107: an access beside an unbounded index counts as assumed on both proof lines (`obligation_extent_assumption`, r2ssa, one owner). #108: a string literal stands only where a pointer to `char` is wanted (#98 had spelled `hv`'s initializer as `"\t"` and `half_stride` read past it: 2 aarch64 `differs` at #101). #109: D4 slice (e), declared struct and function-pointer types, defined only where C's natural layout reproduces the stated offsets and size, one spelling one layout (review). Quality review (2026-10-10, each item scored, below 8 is rewritten before the switch): the dead frame-store elision (#96, #104, #105) 6/10, r2dec rebuilds a dead-store fact from r2ssa certificates and was patched three times, rewrite as one r2ssa certificate (escape, call reach, extent) r2dec only reads; a staged unread value elided in `close()` 5/10, a deadness fact rebuilt downstream, rewrite at r2ssa's obligation seeding; #103's ternary 7/10, applied after the control certificate, move before it; #101, #106 to #109 8/10. With `pdd` on staged, 3 of 513 r2engine and r2s tests fail; the exit-bar dry run at #108 passed (fmt, workspace clippy, structure, nextest 2176 of 2176). Rewrites (2026-10-10): #110, the dead frame-store fact is one r2ssa certificate (`PreparedFunctionCertificates::dead_frame_stores`: escape, call reach, unbounded extent) r2dec only reads, 8/10; #111, a RISC-V `auipc`+`jalr` whose target its block folds is a direct call (legacy-only clean 19 to 15, the 15 left are unjustified legacy output: 10 float truncations without a range guard, 5 `_start` reads of stack slots it never assigns); #112, the one-assignment selection (ternary) is written by the structurer before the control certificate, which checks it (`StatementRole::Selects`), 8/10, census byte-identical. Blocked: the staged `close()` elision (5/10) rewritten at r2ssa's obligation seeding changes legacy C, because legacy's carrier rules read `DeadPhis` (`sum_array` becomes `for(;;)` with split carriers) and breaks #107's `a_reach_beside_an_unbounded_index_leaves_the_extent_assumed`; it lands after legacy is deleted, and the review fixtures stay a standing switch failure until then. #113: a cspec `<group>` is one argument position (r2sleigh-lift `PrototypeEntry.position`, projected as `SourceConventionSlots.shared_positions`), so Win64 states RCX, RDX, R8, R9 and XMM0 to XMM3 positionally where it stated none; `handed_functions` places through `placed_prefix` (on SysV `f(double, void(*)())` had read the callback from RSI), 8.5/10. #114: every residual the staged proof line counts has a site in the text or a named cause (`census.py sites`: 23 mismatches to 0); the canary address is compiler-inserted (r2ssa `stack_protector`), prologue stack adjustments are `StackGeometryCertificate::frame_setup`, a branch whose arms meet owes a transfer with no inputs, and the one exception, `PendingObligationSeeding` (11 functions, counted on the proof line), excuses only `unobserved_private_reads` members until the seeding fix lands; legacy now refuses syscalls `fcn.401010` (it read an elided condition), 8/10. #115: `StackSlotCertificate::unbounded_index` for every frame object, read by `extent_assumption` and `dead_frame_stores` (an unbounded read of an object with no callee allocation had left its extent unmarked and a store elided), `indexed_past_any_bound` deleted, census byte-identical, 9/10. Staged equivalence at #112: aarch64 633 of 756 equal, no `differs`, `ub`, `uninit` or compile error. Stack 97 closes at #115; the legacy deletion opens the next stack. Deletion branch: shared items moved out of the legacy modules (8/10), a caller's stack-argument slot (7/10, to restate as an r2ssa fact), the jump-table dispatch closed at r2ssa (8/10). #116: staged review fixes (the ledger commits per statement, a literal index of all ones refused, a duplicable term bounded at 64 nodes, `INT_MIN / -1` guarded by an `undefined-quotient` residual), 8/10. #117: pre-merge correctness fixes (a return reads only its declared result's bytes, `PreparedFunctionFacts::demanded`; float reads at two widths leave the carrier unproven; the downward-stack frame rule only under `LowerAddresses`), 8/10. #118: every residual the equivalence corpus counts has its site (31 records #114 refused restored, 0 refused); staged equivalence at #118's head: x86-64 659 of 756 equal, aarch64 631, no `differs`, `ub`, `uninit` or compile error. #119: the shared items move out of the legacy modules (proof line, shape rewrites, string-literal gate), census byte-identical, 8/10. #120: staged reads the caller's stack slots from one r2ssa certificate (`PreparedFunctionCertificates::caller_stack_slots`), its own argument-area rule deleted, 8/10. The switch (#122, 2026-10-10): `pdd`, `pddj`, `pddo` and the visual mode render staged; `e dec.pipeline=legacy` selects legacy until its deletion. Workspace suite 2239 passed, 1 failed: the review fixtures count residuals the proof line names pending obligation seeding, and pddj's proof check now reads that named cause as `census.py sites` does. Census: 322 of 361 functions move, refused 22 to 0, functions with a residual 147 to 207, sites 0 mismatches. Staged equivalence at the switch: x86-64 659 of 756 equal, aarch64 631, no `differs`, `ub`, `uninit` or compile error. Release `pdd`, 3 runs, staged against legacy: 0pack `0x58e3d0` 1.96 s and 474 MB against 2.73 s and 560 MB, `0x62ecf0` 2.01 s and 437 MB against 2.16 s and 446 MB, pumasim `0x23fdf0` 2.83 s and 446 MB against 3.54 s and 507 MB, `0x4baf30` 1.96 s and 321 MB against 2.28 s and 349 MB. Follow-ups: a constant left shift demands only the low bytes (hashes `combined`, aarch64 clang, reads x0's unspecified upper half); constant-pool loads in vectorised loops (`shape_byte_indexed_buffer`) are unspelled terms. Switch re-measured at #93: 70 of 500 tests fail with `pdd` on staged; about 14 need source-declared types (D4 types, under way: callee prototypes first), 16 assert legacy's local names (`RAX_2`, `stack_m120`; restated as the facts they check, since D4's one `frame` array is the design), 15 need staged operations (barriers, `svc`, exclusive pairs, `rep` string operations, 256-bit packed extensions), 15 control and frame facts (jump-table arms, canaries, discarded loads, the return-address slot), 10 pddj and other invariants. Staged 256 clean against legacy 282 on the census before these. Of the 27 functions legacy renders clean and staged does not: 7 truncate a float to an integer (staged refuses `FloatToInteger`, below), 4 are `_start`, whose initial-stack reads staged refuses where legacy reads a `stack_p0` it never assigns, 3 hold 256-bit AVX or Z values, 5 are RISC-V variadic calls (no equivalence target), 2 are siphash24's switch (fixed on `d5-proof`), and 6 others, each to read by hand (rv `main`'s store and call, shapes gcc-O0 0x401176, float_returns aarch64's stores). `TRUNC` out of range is undefined in C: staged spells a range-guarded cast whose out-of-range arm is a residual (#89, ADR floating-point decision 5); legacy still casts unguarded. D5 rest: the old r2dec deleted (`observation_journal`, `binding_plan`, `placement`, `normalize`, `fold`, `analysis/prepared_semantic`, `effect_ledger`, the retries: 53k lines, leaving r2dec 28.6k against the 20k exit), with the r2engine call sites still on the legacy path; `structure` depends on `fold`, `binding_plan` and `normalize` first. Follow-ups, classified: conditional on r2abi stating `__libc_start_main`'s `main` as `int (*)(int, char**, char**)`, manual_limits gcc-O2 `main` and code_pointer_table aarch64 clang-O0 `main` lose their residual return; deferred to SM, an indirect call's arity from the common prototype of its table's entries (shape_function_pointer, table_dispatch at gcc-O0); P7, a void function whose callers read neither result register stays a residual (`crc32_init`, `fill`); investigate, a staged read of a variable whose definition is a gap (sound only because the gap traps first; certification should state it). Legacy deleted (#123, 2026-10-10): r2engine renders one pipeline (`RenderTier`, `dec.pipeline`, `pdim` and `pdih` gone), r2dec/src 84,963 to 17,564 lines, census byte-identical to the switch; a self call whose result nothing reads discharges its definition, which legacy's deleted `CallBoundaryCarrier` elision had answered. #124 (the `close()` rewrite): r2ssa owes a private frame read only once its liveness walk reaches it, and `unobserved_private_reads`, the `close()` branch and `UnsitedReason` are deleted; 176 census functions move their proof lines, no line of C. Not checked here: `uncompress2` and `deflateInit2_` (the zlib corpus is not on these machines). Exit: `observation_journal`, `binding_plan`, `placement`, `normalize`, `fold`, `analysis/prepared_semantic`, `effect_ledger` and the retries deleted; r2dec under 20k lines; `uncompress2` and `deflateInit2_` render right or refuse |
| **W** Real-binary sweep gate | [real-binary-sweep](reviews/2026-10-real-binary-sweep.md) | jump-table negative cases, PLT stubs by their own transfer, guarded zero-extension bounds (this branch) | coreutils (ls, sort, cp, date, stat) and zlib with DWARF as a CI gate against radare2, objdump and DWARF. Exit: afl finds every function radare2 does (76 missing), survey follows dispatch tables so afl/afb/axt agree with afi/pdf (with P6), the remaining jump-table shapes resolve or refuse, `__assert_fail` and `__stack_chk_fail` are noreturn, preemptible PLT stubs are named, `main` is named in stripped binaries, one function has one spelling, and every disagreement is judged |

### Analysis

| Item | Done | Left (exit) |
|------|------|-------------|
| **PE** Written-lane result widths ([written-lanes](adr-written-lanes.md)) | result widths | the rest is B (one relation, `cover(demanded)`, the eval/Kani check) |
| **P1.7** Entry lanes are the caller's | done | — |
| **C** Provenance ([provenance](adr-provenance.md)) | C0; C1 types and the format parameter; C4's references (#196): annotations, references and claims carry `Basis`, `query::Support` is deleted, and its order disagreement is judged for the grades (a declaration outranks a callee's dereference) and pinned | C1 r2dec reads the grade (`from_source_signature` deleted); C2's rest (the function's return and argument types are `Fact`s, #197): the convention, local types, syscalls, and the JSON carrying each confidence; C3 r2types on `Basis` (with T); C4's answer-field Dylint |
| **P5** Values as an index | the value view states lanes: `INSERT(w, x, k)` with `x` another value's bits at `k` grows `w`'s prefix through the lane, and an insert above keeps the bits below it; `ValueViews::low_lane_value` indexes, per root, the value that is exactly its low bits at each width; a register call argument reached as a wider root write names that value, its root write kept as `lane_of` and checked by the certificate (`swap_call`: `return scale(b, a);`); a load from bytes the program never writes folds to them, captured by r2engine where `TableBytes` says read-only and no literal store overlaps (`store(1.25, p)`, `x *= 0.5`); `r2il::eval` refuses an insert past the 128 carried bits | the renderer reads the views (D2): bound lane carriers (`__uint128_t XMM0_5 = (__uint128_t)bits(half(..))`), bitwise vector ops on a scalar lane (`andpd`/`orpd` in `floor_at`) and all-literal lane inserts (`xorps` zeroing) are D's, since folding the inserts to 128-bit literals first loses the lane the argument narrowing reads; a return slot reached as a wider root reads the views as arguments do (with LX's storage index); a load whose literal address SSA folds (aarch64 `adrp`/`ldr`) is captured on the restated preparation, as folded string literals are LZCOUNT is a machine operation (2026-10-13), spelled through the prelude's `r2sleigh_lzcount_<bits>`: `value_count_bits` moves from `residual-trap` to `equal` in 9 of 12 cells; clang's aarch64 popcount (`cnt` then `uaddlv`) still traps, `NEON_uaddlv` being a user operation with no model (next). |
| **P6** One resolved body per function, as a query | [resolved-bodies](adr-resolved-bodies.md); P6a the walk through dispatch tables is the `Walked` query; P6c1 a callee resolved as a root is; P6c2 return-only demand (`Resolved`, `Demand`, `result_owners`); `read_callees` kept as the one loop a root reads callees through (the database answers it with `Resolved`, a plain `Program` with each callee resolved alone) | its remainder is SM: a summary held once per session with demand bounded to what is held, so the 21 s transitive resolution measured for pumasim `main` is never paid by one `pdd`; parameters stay what each body proves alone |
| **I** Unread container facts (CFI, LSDA, IBT, RELRO, init arrays) | init, fini and preinit arrays as entries (`EntryKind`) and RELRO as sealed ranges (`TableBytes::LoaderWritten`), both earlier; CFI (#184): each frame `.eh_frame` states seeds discovery as `Stated`, except a frame in a section of linkage code (the stub walk now returns those sections, `naming::Linkage`, so a CET `.plt` of resolver and lazy entries counts though it names no stub); stripped coreutils `true` 74 of 74 FDE starts found (functions 13 to 78; radare2 `aaa` 26), `ls` 279 of 279 (105 to 283; radare2 145); the rest are GCC `.cold` fragments' own FDEs, judged functions as their local symbols say when unstripped; census: stripped `hashes_gcc_x64_O2` now finds `_dl_relocate_static_pie` at 0x401270, rendered as the unstripped build renders it; `DT_INIT` and `DT_FINI` (#223): the loader's own hooks are entries (`EntryKind::InitHook`, `FiniHook`, stated at their dynamic entries) that discovery seeds, so a stripped `.init` and `.fini` are bodies (census: `_init` and `_fini` in the two stripped fixtures); `ie`/`iee` and naming skip them, as radare2 does | LSDA landing pads as statements about their functions (a C++ catch block no edge reaches); IBT `endbr64` markers as candidate starts (decoded, so weaker than a frame, and only where no frame states one); the differential sweep (W) to grade function sets against radare2 and DWARF |
| **P7** Call contracts | Darwin arm64 variadic tail (M1c); declared `double` arguments reach their calls (B3); a float result beside an integer register the body never computed, where every reading call reads the float one (2026-10-13: stripped `avg` renders `double` with its loop, where its return was a residual); an argument register the body hands back untouched, where every reading call reads it (AArch64's `narrow8` and `narrow64` at -O1/-O2 are a bare `ret`: they render `return arg0;`, where they returned a residual); caller evidence behind `aa` (2026-10-13, user decision): reading callers surveys the program, which a fresh `pdd` no longer pays, so a fresh open renders the body alone and its open result is a residual; `aa` sets `Callers::Read` in every analysis key, and census, certification, the sweep and equivalence run it first (census with `aa` byte-identical); Q7 (2026-10-13): a result no call reads is void under `Premise::ClosedWorld` (#215, then the closed-world PR): every call overwrites each result register byte by byte (`integer_overwritten`, `float_overwritten`), and r2engine states the calls are every way in (`SourceResultReads.exhaustive`: every caller read, no other reference, entry, export or stored word names the entry, and every code byte is in a body, a linkage section or filler), granted only under `aa` and spelled on the proof line; measured: refusing on any unresolved transfer moved 0 cells (crt's `br x16` tail calls made it true everywhere), the predicate forced true moved 16 aarch64 cells (`shape_stash`, `mixed_touch`, `inverted_void`, `crc32_init`, `indirect_store`, `fill`) and lost none; the coverage rule with a call read once per instruction moves all 16, the ceiling (the 10 it moved alone rose to 16 once a call two bodies hold stopped counting twice) | no dropped or invented argument; printf's stack tail on x86-64; a recovered interface's float parameters and float result (a body's float work feeds only the float result, so recovery never observes it; the variadic save area's spills read as parameters in both classes, and the convention's `al` read at entry states the tail) |; deferred: x86 `crc32_init`/`fill` and, since the closed world needs the second result register overwritten (#224's review), aarch64 gcc-O1 `mixed_touch` (a call followed by another call); next: the closed world counts x1 as a possible result where the body writes it anywhere (`result_register_written`), while a pair needs it written on every return (`written_on_every_return`), so aligning them needs no caller to overwrite an x1 that can be no pair: deciding needs the caller's liveness past later calls and their callees' entry reads, which a stripped local function states nowhere; conditional: lld's `int3` padding refuses the closed world (it lifts as an interrupt, an indirect call and a return), worth a rule only if a corpus links with lld; from review (2026-10-14): a body leaving RAX as the caller left it and writing XMM0 was typed at its callers by the integer carrier (`(double)` of the bits); preparing callees with caller reads fixed it at 1.85x time and 2.23x allocations on 0pack `0x62ecf0` (reverted, #204), and the call site now types a float-width read of the convention's float register as that float instead (census byte-identical); next, `body_proven_result` takes XMM0 as "the one register the convention does not name" though the convention names it, which only its integer typing kept from spelling a return on `void g(double *p, double x)`, and excluding the float slot from its candidates was measured (census byte-identical) but makes the `cvtsi2sd` body `void f(void)` even beside a caller reading XMM0, since the caller-reads float path rests on it: the float path must own XMM0 first; a call site of a callee proven a pair now takes the first register alone where its own reads leave the second unread (#206); only a function's own interface reaches its recursive calls as a pair today, and such a self-call refuses earlier ("reads an argument slot past its parameters"), so the rule is pinned by a minting test; a call whose scan ends before it touches the second register (a jump, a later call that may take RDX as its third argument, a `ret`) no longer counts as reading none of it, so such a callee keeps its second register open (#215; 39 census functions gain that note, C otherwise unchanged); deciding them needs the caller's liveness past the block, as `crc32_init` does; a conditional tail jump (`jne g`, ARM's `bne g`) is indexed as a transfer (#207) but no call-site contract names it (`unique_call_site_identity` and the machine context take a terminal `Branch` only), so its function refuses at the control certificate (#234): rendering `if (c) return g(...)` needs the tail arm as an exit boundary in the CFG, the correlation and the machine context
| **P8** Data objects and strings | — | `iz` lists proven strings |
| **P9** Types over the graph | [aggregates](adr-aggregates.md) | a struct pointer is not `uint32_t*`. First exit done 2026-10-14: r2ssa states each formal's pointee fields (`certificates().parameter_fields`: every memory operation the parameter's value reaches, through operations, merges and its home's reloads and ending at a load's output, is a certified constant-offset access, or the first that is not); r2types lays out a structure where those fields have two widths or more, aligned and disjoint, typed by the solve; `certified_parameter_pointers`, the one writer of a stripped parameter's pointee, types it `struct fcn_<entry>_arg<slot>*`, and `render::tags` defines it beside the declared graph's. Census: 4 functions (`mixed_touch`, `rec_spread`, `out_param_parse` at -O0 and -O2) gain a definition and a structure pointer; fields of one width (`argv[1..3]`, a 16-byte store split in two) stay pointers. From review of #231 (2026-10-14): the proof line names each inferred structure ("1 structure laid out from a parameter's accesses"), since the accesses prove a layout and the struct is its chosen spelling; a linked, guarded, atomic or block access through a parameter refuses (`Unmodelled`); the reach walk is one per formal, O(P · (values + uses)), and measured free on contabo (0pack `0x58e3d0`, `0x62ecf0` and pumasim `0x23fdf0` at 5.0 to 6.4 s with and without P9, +1 to 2.5% RSS), so one pass over `fixpoint::sparse` with a u64 parameter mask waits on a function whose formals share closures (conditional). P9b's inferred half (2026-10-14): an access through a parameter that points to its inferred structure is a byte copy at the member's address (`r2sleigh_load_u16((void*)&arg0->f_2)`), since the accesses prove offsets and widths but not the object's effective type or alignment, so no member lvalue (`arg0->f_2`) is formed; little-endian only, as every byte copy; the 4 census functions move only in their addresses, and their proof lines are unchanged. Next: declared aggregates' members (all or nothing against the declared layout), callers' declarations of an inferred structure parameter (a caller still declares `uint64_t mixed_touch(uint64_t)`), arrays of structures, recursive and polymorphic types |
| **P11** Names and commands | The ELF sweep, 2026-10-12 and 13 (`diff_r2.py`, 235 radare2 test bins): 96 disagreeing pairs, every one judged in `scripts/diff_r2_judged.toml` (#192), which the harness reads: it fails on an unjudged disagreement and lists a judgment nothing matched (`scripts/test_diff_r2.py`, in CI). radare2's defects, each an upstream candidate: ARM stubs named one entry off (`libarm.so` 0x3e110 reads `__cxa_finalize`'s slot, `libflutter.so` 0x4e6da0 `__cxa_atexit`'s), aarch64 PLT entries assumed 16 bytes where they are 24 (`ls-toybox`), `.plt.got` stubs unnamed, objects' Thumb bit cleared, `SHN_ABS` rebased, BE8 read big-endian, LDR (register) spelled as a pool load, M-profile `msr` called invalid, unmapped tails listed as `ff`, a debuginfo `e_entry` dropped. r2s's choices: names only where claimed, pool loads as encoded, `sym.imp.` for every stub. Fixed on the way: a read crosses into a segment beginning where its own ends (`test.ko` `px` stopped at `.init.text`'s end) | Done (#193): of several symbols at one address the strongest binding names it (r2s took the alphabetically first: WEAK `_Exit` over GLOBAL `_exit`; six libc listings now agree), and a string's flag is its escaped text through radare2's flag filter (`.` kept, a newline `_n`). Deferred: a section-less object's stubs (`libarm64.so`), which needs a stub found by the call that reaches it where no section bounds the walk. Done (#194): Sleigh's spellings read as radare2 writes them (`push`/`pop`/`ldm` for the stack's load and store multiple, no ARM zero offset, no x86 `ptr` before a segment or scale of one), and `lea` keeps its brackets around a number and gives them to a name standing for the address, as radare2 does (a stripping rule that claimed otherwise is deleted); seven more listings agree. Deferred, ungraded ARM32: an ARM listing steps one byte past an undecodable word, and PLT0's literal word refuses the stub walk (`libverifyPass.so`). Conditional: a section table past the file's end (`libmemalloc-dump-mem`), ET_REL relocations in listings and NOBITS placement, `e_entry` 0 in a static-pie. The mach0 corpus (125 files, 446 disagreeing pairs at #194, unjudged), first read: in a fat file r2s states a file offset from its slice's start (`a.out` `_main` paddr 0x7f60, radare2 0x1bf60, the file's own), which was r2s's defect across `iS`, `is`, `ie` and `ir`, fixed (#195: `Image::file_base`; six more symbol listings agree); `ie`'s `vhaddr` column, the entry field's address, r2s fills and radare2 leaves empty (r2s right); the two seek different entries in many (`px`, `pd`); the large `is` sets (`TrollStore` 242, `BatteryLife` 231, `core.dwarf` 156). The harness now judges a value by the column r2s prints it in, and a judgment may list binaries (#198); `px` pads its header to a 64-bit address's width as radare2 does (agreeing on 116 files, from 30); ARM's `r10` is `sl`. Judged at #198: `ie` 95 of 98 (the `vhaddr` column radare2 leaves empty), `iS` 116 of 124 (Mach-O section flags radare2 prints as 0, a fat file's `paddr` radare2 counts from the slice), `pd` 46 of 55 (claimed names only, name choice, Swift names until LP3, `LC_FUNCTION_STARTS` names unfilled, the fat slice r2s reads; r2s's defects: Thumb at an ARMv7 Mach-O entry, and symbol flags not filtered as radare2 filters them). Fixed: a header a stub section's own entries jump to is its resolver and names no import (Mach-O's `__stub_helper` was named `imp.dyld_stub_binder` over all 397 bytes; `is` now agrees on 114 files, from 57). Left unjudged: `px` 9, `pd` 8, `iS` 8, `is` 6, `ie` 3 (the dSYMs' symbols, `hellocxx-osx-i386`'s entry, `longIdentifiers.dylib`'s `udf`). The upstream pull requests, each one idea, once the maintainer agrees |
| **SD** Structuring quality ([structure-dominator-tree](adr-structure-dominator-tree.md)) | dominator-tree structurer | no more labels than the old structurer; condition chains and irreducible-entry splitting behind a BDD identity check; lexical ancestry as dominance retires `region_does_not_dominate_occurrence` |

### Surface

| Item | Done | Left |
|------|------|------|
| **V1** Visual-mode core | done | its worker asks Q once Q lands |
| **S1** Verb table, `?`, `e` | done | `j` on every verb |
| **V2** Colour from the engine | done | `eco` themes |
| **V3** Completion | shell | visual-mode hints, palette, `?` |
| **V4** Panels, linked cursors | — | a C line lights its instructions in every pane |
| **V5** Graphs through one renderer | — | `agf`/`agc`/`agx` share it, layout off the UI thread |
| **S2** `@@`, search, pipes | — | `diff_r2.py` covers the `j` forms |
| **E** Emulation, then verify | — | aarch64 originals checked against host-compiled renderings |
| **A** Agent surface | — | transcript and shuffled-order determinism tests |
| **V6** Annotation as user facts | — | an edit shows in every pane without reopening |

### Gate work

| Item | Left |
|------|------|
| Pinned containers; compiled coverage cells as pinned bytes | gate results independent of the runner |
| `PipelineTests`/`SelfTestSuite` stall on hosted runners | both gate again |
| arm64 equivalence in CI (D6) | done with G0 |
| Rust, Go and C++ equivalence (LP4) | each language graded on its own corpus on both architectures |
| macOS arm64 equivalence | Mach-O renderings run beside their originals |
| Stage merges of PR #67 to master | finished items land on master |
| "Where this stands" generated from CI artifacts | no hand-typed status |
| Ratchet on file length (largest today 5.2k lines) | no file grows past the cap |
| D11 Dylints: unbudgeted loops | fatal in r2engine (caches outside Q: fatal since Q4e) |
| The promotion predicate ([frame-model](adr-frame-model.md)) | a proof or a mutation target: the 2026-10-07 survey verified no published strong-update rule, so the predicate is the engine's own claim |
| Hygiene: `long_comments` ratchet (3833), dead code | comments one or two lines; no unreferenced items; the structure ratchets are suspended inside an item and blessed at its exit (AGENTS.md, Validation Bar) |

Order
-----

Done out of order: Q (step 6) landed before G0, B, P4 and R. From 2026-10-06
the order is the dependency path, and nothing jumps it.

Amended 2026-10-07 after the real-binary sweep and the performance review: R
is replaced by D, and H, PF and W enter the path before it. Amended again the
same day by the cost model ([next-pass](adr-next-pass.md)): PF is
restated, and SM, LX and T enter. An item runs beside D when it owns a crate
D does not touch; each is its own branch.

Amended 2026-10-08 (D27): the open stack (#71 to #76) merges to master;
then the rebuild runs contract first on `rebuild`. The old order kept the old
r2dec alive while LX and T changed the shapes it reads, and that is how one
function came to be held in seven representations at once (MF). The
maintainer accepts broken renderings on `rebuild` until it merges.

0. **G0**, **B**, **R1**, **P4**: done.
1. **H**: hostile input bounded: done. It was first because a hang or a
   2 GB read on a fuzzed binary is a defect in every command.
2. **PF**: the performance foundation (PF0 to PF4): done, so D is measured
   against a fast baseline and not against Sleigh re-initialisation and
   allocator churn. Its rest is SM's, LX's and D's.
3. **P5**: values as an index, which D2 reads: done; its rest is D2's and LX's.
   **MF**, the memory footprint, ran here on 2026-10-08 at the maintainer's
   request (sessions ran out of memory and swap): done; its rest is D's, F2's,
   SM's and LX's.
4. **LP0**: each function's language: done (#74). **MF** merges with it (#76).
5. On `rebuild`, each item its own pull request into it:
   1. **LP1**'s engine half, which opens the branch: done.
   2. **LF**: one Sleigh parse per thread, done; the double lift is SM's
      (measured 2.6 to 5.1% of a large `pdd`).
   3. **LX1**, done in part (renaming, the inventory; the rest is a long tail
      of 1 to 5% passes, so D goes next), LX's passes that change no fact
      shape a renderer reads, so they pay no adapter on the old r2dec: the collector once (interface
      recovery reads the pass the seal runs), the per-architecture machine
      tables once (done, LX1b), sparse `call_results` states, `version_at` in place of
      the reaching walks. Measured 2026-10-08 (samply): callee reads are
      39.9% of pumasim 0x23fdf0's `pdd` and 71.3% of 0pack 0x62ecf0's, of
      which the SSA build is 8.3% and 13.3% and recovery's provisional fact
      pass 7.2% and 11.4%; the machine context rebuilds per-architecture
      tables at 1.2 to 5.5%.
   4. **D**: D0 as the dense contract with its adapter, D1 to D5, then the
      old r2dec deleted (27.6 to 36.3% of a large `pdd`). Beside it on
      `rebuild`: **W**. At 2026-10-09: D0 to D4 render, the stack #80 to #88
      waits to merge, and D5 (the proof line, then the deletion) is next;
      the switch waits on the 27 census functions in D's row.
   5. **LX2**, LX's dense fact indexes behind D0, deleting the adapter;
      LP1's boundary half with it.
   6. **SM**'s summary grade over LX's passes, then **T**, behind D0.
      Reversed 2026-10-08: SM had moved before D on the 31.0% callee share;
      a static map of what a callee read consumes (the summary's obligation
      authority needs the inventory, objects, memory, addresses, call sites,
      boundaries and live-out) leaves only the render-only certificate maps
      and r2types' render build to skip, 4.9% of pumasim 0x23fdf0's `pdd`
      and 5.7% of 0pack 0x62ecf0's. Superseded by step 8 (2026-10-11): a
      callee's signature reads almost every type pass, so T's one solve and
      one projection go first and SM's grade is designed over them.
   7. `rebuild` merged to master at D's switch (#142, 2026-10-11), the
      maintainer's call, before LX's and SM's exits held; LX2, SM and T
      continue on master in step 8's order.
   8. On master, the rewrites the 2026-10-11 measurements identified, in
      dependency order, each its own item, its bound the model it names
      ([next-pass](adr-next-pass.md)) and its exit a number the census
      or `census.py` checks:
      1. **T1**, one type solve (model 5): the incremental union-find with
         one meet per class in place of three `solve_evidence_types` runs,
         six signedness passes and the `2A + 1` rounds that clone the arena
         (`evidence.rs:93`); solves and signedness are 3.4 to 4.3% of a
         large `pdd`, in every root and every callee read. Exit: one solve
         and one signedness pass per function, counted. Done (2026-10-11):
         `meet` is the greatest lower bound of the subtype order, its laws
         property-tested (an `int64_t` against an `int` of unknown sign met
         at `Bottom`; arrays and structs met at `Bottom` and broke
         associativity), and the evidence joins one incremental solver, so a
         refinement round adds its bounds with no restart: 0.6 to 1.1% fewer
         instructions retired, census byte-identical. Left (T1c): one session
         across the three solves a root runs (signature inference, recovered
         parameter types, the seal), each later one only adding prototypes.
      2. **T2**, the render projection owned once: the seal reads the
         analysis's projection instead of rebuilding it to compare
         (`seal_with_callee_signatures`): about 4% of sort `0x3f50`, a
         second render copy and an 18 MB clone at 0pack's seal. The
         projection reads the final types (the merged signature, its
         certificate, the field certificates), and one step rewrites the
         field certificates in place
         (`normalize_field_certificates_from_external_layout`), so built once
         it is built after the last type change, and that rewrite becomes
         the type pass's. Done (2026-10-12): enrichment normalises and
         canonicalises the types, then projects once (`project` writes no
         type fact); the seal takes a `ProjectedFacts`, which only
         enrichment makes, and keeps enrichment's evidence solve. 0.8 to
         1.7% fewer instructions retired; peak RSS unmoved (the clone was
         transient, not at the peak); census byte-identical.
      3. **SM1**, the summary grade (model 3) over T1 and T2, measured again
         before its design: callee reads are 47% of sort `pdd` against
         SM's 10%, and a callee's signature reads almost every type pass.
         Measured 2026-10-12 after T2 (samply, sort `0x3f50`): callee reads
         45.3%, of which preparation 33.2% (the SSA build 11.9%, interface
         recovery 8.7%, the seal's fact passes about 10%), type analysis
         8.1% (struct inference 2.2%, enrichment 2.0%), the summary 1.7%
         and the lift 1.8%. The exported signature and
         `PreparedCalleeSummary` read everything but the render-only
         certificate maps (about 1.5%) and the callee's render projection
         (about 1.5%), so a summary grade's ceiling is about 3 points, and
         struct inference only where the signature names no struct. SM's
         10% exit is LX4's (recovery) and F2's (the build), not SM1's.
      4. **LX3**, `version_at` (model 2): Braun's `readVariable` memoised
         per `(block, location)` over the locations a pass asks, a merge
         with no phi answered by its predecessors' agreement as the
         reaching walks answer it. A point inside a block (before an
         `InstId`, a machine instruction's start or end, as
         `reaching_storage_boundaries` keys it) is the last write to the
         location before it in the block, else the block's entry value:
         4.5% of a large `pdd` today. Exit:
         `reaching_storage_boundaries` deleted, census byte-identical. Done
         (2026-10-12): `ReachingStorage` solves a block's entry over the
         blocks backward-reachable from it through blocks that do not write
         the storage (the walk's equations closed over that region, so the
         same least fixpoint), keeps it, and scans a queried block once; the
         walk and its three graph-sized maps are deleted. Sort `0x3f50`
         4.9% to 2.8% of `pdd`; 1.4 to 2.7% fewer instructions retired;
         census byte-identical. Measured beside it: the root is
         constructed twice, once by the walk to read its dispatch tables
         (11.5% of sort `pdd`) and again by `prepare_restated` (13.2%).
      5. **LX4**, recovery's pass: interface recovery collects the full fact
         pass on the preliminary build (17.4% of sort `pdd` across every
         preparation) and reads its inventory, objects, boundaries, call
         sites, loops and liveness; a cheaper recovery is a new algorithm
         whose output is the interface, so it moves the census, every moved
         line judged. Measured 2026-10-12 after LX3 (samply, sort `0x3f50`):
         recovery is 18.3% of `pdd`, nearly all its fact pass (objects 3.8%,
         the inventory 3.1%, certificates 2.4%, addresses 1.3%, loops 1.2%,
         value ranges 1.1%, liveness 0.9%). It reads the inventory's
         observation roots (`ProvenProgramObservations`), objects,
         boundaries, call sites, structured memory accesses and one
         certificate (`machine_return_controls`), whose closure is most of
         the pass: a recovery-grade collector saves under 3 points. The seal
         collects the pass again because its rewrites read the recovered
         interface (lane projections for each formal lane, demand over the
         result carriers) and rebuild the graph, so one collection is F2.4's
         incremental builder: the seal's edits applied to the preliminary
         graph and its facts. LX4 lands with F2.4.
      6. **F2's representations** (models 4 and 9): one function held once,
         the graph, machine projection and term arena indexes over it, the
         obligation dispositions (112 bytes) and `OpMetadata` (about 200
         bytes per op, a tree per block) dense columns: about 206 MB of the
         Gui constructor's peak against the 60 MB LX's 250 MB exit leaves.
         In part (2026-10-12, #152 to #159, each census byte-identical):
         an op's instruction is a run column, the name table holds the
         lowest address per spelling, the graph's instruction index is
         runs, its arrays are sized from the arena's live count, an
         instruction's storage is its output value's, a native-span source
         names no span, the sealed function and graph shrink once edited,
         and certified expressions are a dense index. pumasim `pdd @
         0x23fdf0` heap peak (dhat) 236.9 MB to 199.4 MB; release `pdd`
         peak RSS 16 to 19% under master at #153 (exit bar). Then: the
         struct inference shares the type analysis's named blocks and
         borrows its definitions (about 38 MB off its hump), and the
         graph's inputs are one `Csr` read through `SsaGraph::inputs`
         (graph build 10.9 to 8.4 MB); heap peak 197.0 to 194.7 MB, the
         render phase's now. Left, per `doc/adr-one-ir.md` ("The op after
         the seal"): the graph indexing the function's renumbered
         operations, the machine projection and term arena as indexes
         (F2.5).
      7. **LX2**, D27's adapter deleted: D0 reads T's and F2's dense
         indexes.
      8. **D26**'s purge delay, the maintainer's (PF row).
      9. **MM**, memory as a linear budget
         ([memory-model](adr-memory-model.md)). Two causes, measured
         2026-10-12: a session held whole per-function answers (renderings
         with their facts, analyses and sealings up to 200,000 operations
         each), and one function's peak holds about ten representations of
         it at once, about 2 KB of heap per SSA operation. The only
         functions over 1 GB were a debug file's zero fill decoded as code.
         Done (stack #165): the walk stops at the file's last byte (#166);
         a held rendering keeps its text, ledger and premises (#168); a
         function's walk, analysis, sealing and rendering are held only
         while newest, program-wide facts (summaries, names, returns) held
         (#169); a prepared function keeps its walk's outline, not its lift
         (#170); facts nothing reads are not kept (#171); the ledger holds
         each obligation once (#172); a value's definition, inputs and
         width are the graph's alone (#173: r2ssa's expression
         certificates and r2types' certified expressions each copied them
         per value, 10.6 MB at the render peak); the inventory's seeds are
         a bit per kind owed of the whole instruction, and one backward
         pass taints every return whose interface is unproven (#174: each
         seeded instruction had held its own `BTreeSet`, and each such
         return, every return during recovery, rescanned every
         instruction, `O(k · (B + I))`: 35.5 MB at preparation's peak);
         the term arena holds a type once and a node in 32 bytes, its side
         tables dense, its arrays shrunk once canonical, and the import's
         root steps are runs over two arrays (#175: every value's
         canonical term also built a transitive producer set to fill a
         `reads` list nothing read, and its import held a 32-byte producer
         id nothing read); r2types' array inference borrows the
         operations it indexes by name, the inventory's table is sized
         from its seeds and sorted in place, and the import's roots are
         recorded as runs as each completes (#176: the inference cloned
         every operation twice, 42.6 MB at the type seal; the table kept
         its doubling slack and a stable sort's scratch; the importer held
         a hash map of two vectors per root, 9.2 MB); one open-addressed
         index (`dense::HashIndex`) owns each variable-to-id lookup (#178:
         the value table keyed a `HashMap` by a second copy of every
         variable beside the graph's own index; heap 1.2 to 2.4% lower,
         time unchanged). A 50-function `pdd` session: pumasim 935 to 385 MB, 0pack 765 to
         386 MB, time unchanged. Since #172: heap peak (dhat) pumasim
         `pdd @ 0x23fdf0` 180.6 to 158.6 MB (197.0 at #167), 0pack
         `0x58e3d0` 199.5 to 177.6 MB since #173; release peak RSS, median
         of 5, 0pack 340 to 275 MB, pumasim 311 to 272 MB; pumasim's time
         1.57 to 1.49 s. Each phase's peak is now within a few MB of the
         others (preparation's inventory build, the type seal's array
         inference, render's import), so a cut in one moves the peak to
         the next. 0pack's (177.6 MB, about 1.9 KB per operation) is
         render's: the analysis artifact 58.4 MB, render's own 25.0 MB,
         the machine projection 18.9 MB, the term import 9.5 MB. The array
         inference still keys maps by spelled names, in six rounds that
         keep a partial result when they run out: T deletes it (below).
         Left, largest first:
         1. **MM.6** one encoding of each operation after the seal: the
            graph owns it and the function's blocks, as the builder's, are
            dropped at the seal (0pack's render peak at #179: the
            function's operations, arena and table 14.4 MB beside the
            graph's 19.3); 30 post-seal reader files re-key, 3 readers
            named for a decision ([one-ir](adr-one-ir.md), "The op
            after the seal", amended 2026-10-12: the plan had the graph
            index the function's operations, which hands 216 graph-only
            signatures a handle back). Step 1 done (#182): every
            post-seal reader of the function's operations (22 r2ssa files,
            r2types' named copy, now spelled from the graph by
            `SsaGraph::named_blocks`, r2dec and r2engine) reads the graph;
            the named copies those passes built per call are gone. `pdd` 2
            to 6% faster, the 50-function session 3%, allocations 1% fewer,
            heap peaks unchanged, census byte-identical. Step 2 done
            (#183): the seal drops the function's blocks of operations once
            the graph is built and the function validated, keeping its CFG,
            arena and records; a read of them is a debug assertion
            (`a_sealed_function_refuses_to_read_its_operations`), and the
            tests read the graph (`SsaArtifact::named_block(s)`). Heap peak
            0pack `0x58e3d0` 167.3 to 162.4 MiB, pumasim 147.6 to 143.8,
            the session 191.4 to 187.5; time 2 to 4% lower; census
            byte-identical. Step 3 done (#186): the seal drops the value
            table and the operation origins too. Their one post-seal reader,
            the reaching scan's instruction grouping, asks the graph's
            instruction column (`instruction_for_inst`), and slot promotion
            records its lifted sites while the origins exist. A read of
            either is a debug assertion: the suite's six test readers now
            read the graph. Heap peak 0pack 159.1 to 158.3 MiB, pumasim
            141.1 to 139.9, the 50-function session 187.5 to 179.6 (each
            held function keeps neither); census byte-identical. 0pack's
            peak moved to interface recovery's preparation. Left: a
            compile-time type for the sealed function in place of the debug
            assertions, and the `formal_*` maps keyed by `VarId`, which no
            post-seal reader can reach.
         2. **MM.4** the fixed cost `F` (29.8 MB: the file's bytes 9.5,
            symbols 7.6, names 4.2), PF's. Measured 2026-10-13 (dhat,
            pumasim's 6-byte stub): 36.2 MiB of heap, 93.4 MB RSS. Step 1
            done (#189): the image maps its file read-only (`memmap2`; a fat
            Mach-O's slice is a range of the map) where it read a copy into
            the heap. Heap peak falls by the file's size in every case:
            pumasim `afl` 95.4 to 86.4 MiB, 0pack `afl` 57.5 to 50.0, pumasim
            `0x23fdf0` 130.0 to 120.9, the session 163.4 to 154.3; census
            byte-identical. The mapped pages count in RSS once read, and the
            kernel can drop them without swap. Step 2 done (#191): a
            relocation boxes its symbol (112 to 64 bytes; pumasim's 28,026
            relocations nearly all name none), and a symbol's name is one
            `Arc<str>` shared by the symbol, the name table and its seeks,
            which are one map per namespace keyed by the text past the
            prefix where they were four copies. pumasim's stub 28.46 to
            25.00 MB of heap (12%); census byte-identical. Left: the loader's
            composed writes 2.6, the unwind frames 3.2, the symbols' own
            layout (96 bytes, three `Option<usize>` indexes).

            The exit (`c ≤ 600 B`) is not in reach of MM's contained steps:
            at #191 `c` is 1.07 KB on pumasim's largest function, and the
            cuts left and sized (the type interned 2.3 MiB, value geometries
            3.4, obligation identities about 3, native spans 1.7) reach about
            950 B. The rest is F2's single numbering, F2.4 and F2.5:
            `GraphInst` and `GraphValue` are 64 bytes each (12 MiB on 0pack),
            and interface recovery collects the fact pass the seal collects
            again (LX4). MM pauses here until the stacks merge and that plan
            is agreed.
         3. **MM.7** compact identities: a disposition (48 B per
            instruction) and an imported value carry a 32-byte canonical
            instruction id the graph already implies; an obligation copies
            its instruction's graph inputs where it states none of its own.
            Step 1 done (#188): a graph instruction's disposition is its
            state and its run of the sorted table (12 bytes), the identity
            read off the graph when asked (`CanonicalInstructionId::of`);
            `obligations_for_inst` reads the run in O(1) where it searched by
            a 32-byte key. Heap peak 0pack 148.2 to 144.2 MiB, pumasim 133.1
            to 130.0, session 168.5 to 163.4; census byte-identical. Left:
            each obligation's 80-byte identity and its own copy of its
            instruction's inputs (0pack: 4.5 MiB at the peak), the rewrite's
            substitutions and `discharges` naming producers by canonical
            identity where r2dec maps them back to instructions.
         4. **MM.8** the machine projection (13.6 MB, a 72-byte node, 32
            of it the type) and render's own structures (7.6 MB). Step 1
            done (#185): an entity stated its output and producer beside
            its root (48 bytes, and an index by output), both the graph's
            and the obligations'; the projection now holds one root per
            instruction and builds the entity on read, and validation of
            the copies against their owners is gone with them. 0pack heap
            peak 162.4 to 159.2 MiB, pumasim 143.8 to 141.1, session
            unchanged (its peak is elsewhere); time unchanged; census
            byte-identical. Left: the type interned (0pack: 99,033 nodes,
            28 distinct types; 72 to 48 bytes a node, about 2.3 MiB, 115
            reads to move), the value geometries (40 bytes a value, 3.3
            MiB), and `discharges` returning instruction ids, which r2dec
            maps back from canonical ids (MM.7).
         5. **MM.9** D26: one forced collect at each phase boundary,
            measured.
         5a. Done (#187): the written-lane record held 24 bytes a byte,
            twice (by variable and by operation), through interface
            recovery's preparation, where 0pack peaked after #186; 73,988 of
            the largest function's 74,097 outputs are data throughout. A
            record is now its size where every byte is data, and the pass
            keeps each variable's definition in place of a second copy.
            Heap peak 0pack 158.3 to 148.2 MiB, pumasim 139.9 to 133.1,
            session 179.6 to 168.5; peak RSS 4 to 7% lower; time 1 to 2%
            lower; census byte-identical. 0pack's peak is render's again:
            the graph 17.8, the image 8.0, the projection's nodes 7.1,
            obligation dispositions 10.0, term leaves 5.4. Left: the
            capture's `while` over every block until nothing moves is a
            round-robin fixpoint, owed to `r2ssa::fixpoint` (D11).
         6. **MM.3** (conditional) facts only sealing reads, measured
            2026-10-12 at the render peak: the fact pass holds 28.7 MB (the
            35.7 estimate counted r2types'), of which memory SSA 5.3 MB
            (struct inference, slicing and recomputed liveness read it),
            the inventory's preallocation 4.4 MB, predicates and control
            domains under 0.1 MB. Dropping them at the seal needs the
            analysis and its sealing as one query, since both hold one
            `Arc<SsaArtifact>`: worth it only once the rest are done.
         7. Done (#179, D11): `populate_certified_parameter_exprs` copied a
            parameter's binding along same-width copies in a `while
            changed` loop over every value, `O(V · chain)`; one walk forward
            from the bound values over their uses states the same map,
            `O(V + E)`, census byte-identical.
         Gates (#177): `census.py time` reports and gates each case's heap
         peak from the `alloc-count` build (1.05x the base) and times a
         50-function pumasim session under the RSS, heap and time budgets;
         at #176 the session's heap peak is 196.5 MiB against 151.3 for
         its largest function alone. Exit: `c ≤ 600 B` per operation, then
         `≤ 300 B`.
6. **LP2 to LP4**, then **I**, **C2, C4**, **P7, P8, P9, P11**.
7. Beside the path, as small items when a step waits on CI: **L5**, **M6**
   rest.
8. **Surface** on its own branch: S2, A and V3 now; V4, V5 and the rest after
   `rebuild` merges.

Every item replaces what it owns and deletes the old path in its own branch
(D1, amended by D20 for D); at its exit it deletes more than it adds or says
why, names each moved census line, adds no renderer policy while D is open,
meets D19's budgets, and violates nothing in D11.

Upstream radare2 (differential target, [radare2-function-walk](adr-radare2-function-walk.md)):
`ret` given one definition, one read-ahead cache per walk, predecessor in the
frame, edge-labelled path state, the callee-recursion cap derived. Each its own
pull request, measured alone.

After the program, each only once its consumers exist: binary diffing over
callee summaries, exception-handler recovery, the techniques of #65 (switch
prover harness, SAILR idioms as r2rewrite rules, library identification,
Retypd after P9), static rewriting, deobfuscation, trace recording.

Issues
------

| Issue | State | Owner |
|-------|-------|-------|
| #47, #50 | one liveness model in r2ssa; consumers remain | F2, D |
| 2026-10 sweep | [real-binary-sweep](reviews/2026-10-real-binary-sweep.md), [performance-and-memory](reviews/2026-10-performance-and-memory.md) | H, PF, W, D |
| #63 | fixed on CI | close after review |
| #58 | widths fixed; pointee types open | P9 |
| #61 | 85 of 98 traps | P4 (canary), D, P7 |
| #65 | slice library and switch prover landed | after the program |

Standing debt
-------------

- r2types' confidence loops rank by `u8` scores and two stop after six rounds; r2types solves three times and runs signedness six times per function (T).
- r2ssa walks back from each call site for each carrier (`semantic/shared.rs:990`) and copies a dense state per block in `call_results`; five caps keep a partial result silently (LX).
- Each instruction is lifted at least twice per analysis (LF).
- A reload certified as the stored value binds as a copy of the stored temporary (three census functions; D2).
- Listing claims follow the demand release, valid only for the function's meaning; annotations must read the index before it (F2).
- Address-proven formals change no test or census function: P7 proves their use or deletes them.
- Pointer parameters take the width every access reads, so `Rec *` renders as `uint32_t *` (P9).
- `pdd` on 32-bit ARM is not admitted until its Sleigh tuple is verified.
- Entry condition flags cannot be booleans until the specification carries a flag fact.
- `StackObjectRefusal::ParameterHomeWidthMismatch` survives S2; shown genuine or deleted.
- r2dec's `NormalizedOpSite` rows are positions in an edited copy; deleted by D.
- `def_use_graph` seals a raw function to answer a listing (F2.1, in LX).
- `seal_body_proven_interface` rewrites the format parameter after the build (C1).
- x87 80-bit floats refuse ([floating-point](adr-floating-point.md)).
- Partition-first's conservatism (read closure, `CallRestore`, return carrier, call-use reads) and the semantic-kernel ADR's rewrite against F2 and D fold into D's ADR.


Amendments after 2026-10-14
---------------------------

Rows whose done work left [ROADMAP.md](../ROADMAP.md) later, kept verbatim with the date they left.

### D58, as it stood before the emission landed (2026-10-23, base `8cff06fe`)

| D58 | A rendering decision depends on facts, not on the order placement writes blocks. Landed: a callee's declaration is its first call's in address order among the calls that state one (`Values::decide_prototypes`, `O(calls log callees)`), so pumasim `0x003b6b20`'s `png_free` stays `void` with 23 residual sites whichever exit is written first. Left, next: whether a name reads as a value or a NeverAssigned residual is the text written so far (`Values::read_name`, the `assigned` set), and no write order makes it right for a loop-carried merge whose entry copy is a gap, because its latch copy is written after every header-side read; the owner is a two-phase emission in `render::values` that knows which definitions and edge copies render before any read (definite assignment, not a set of statements written), gated by an engine test that gives the same verdict under every block write order. Repro: 0pack `pdd @ 0x00476982` (`Obfuscator::ELF::RegisterManager::get_by_str`), residual sites 7 at the base and at the chains head and 9 at the stack's head (its author measured 7 before and 9 at the sole-exit commit on the branch alone), because the inlined exit is written before the latch copy `rsp_8 = rsp_10`: `rsp_8 + 8` became `r2sleigh_residual_u64(2) + 8` and `rsp_24 = rsp_8` became `rsp_24 = r2sleigh_residual_u64(3)`, the proof line's never-assigned set (`RAX_5`, `RSP_8`) unchanged; the entry edge into the loop is the `ValuesNotRendered` gap at `0x4769b1`, so the text before the sole-exit commit (`e2401bdf` on the stack) read `rsp_8` after the loop on a zero-trip path where nothing assigns it, and the new verdict is the conservative one there. Also next: a callee's result is a program fact, so a call that discards it should not spell the callee `void` and a call that reads it `uint64_t` (the disagreement is `png_free`'s two sites that overwrite `rax` against five that do not), because the first call in address order can be the minority form and the calls that lose become gaps whose result's readers read NeverAssigned (pumasim `0x40c140`: `QPointArray::setPoint` 14 disagreeing sites against 46 once the first call by address declares it, `0x34c050`: `QGDict::look_ptr` declared `void` leaves 6 more never-assigned reads; 0pack `0x66d2b0`, `0x66f040` and `0x670e80`: `el::base::MessageBuilder::operator<<` declared `void` by a first call that drops its result, 5 disagreeing sites against 15); and the certificate asks nothing of a copy's statements (a copy that drops one passes `I_S` and the ledger, found by mutating `tails::copies`; conditional on a per-occurrence statement check that blocks written in parts do not break) The skeptic's measurements at the stack's head (2026-10-23): residual verdicts still depend on the write order, identically at the base (reversing the loop exits' write order changes the ledger of 119 of 2,436 functions, reversing the merge children's 183; bash `0x3c2b0` 0 to 3 gaps, `0x26760` 1,026 to 1,152; `0x85d70` 232 to 231 residual with no new evidence), while callee declarations no longer do (0 of 11,091 differ under both permutations, 2 and 4 at the base); the address-order declaration moves 22 of 13,093 declarations against the base (14 `void` to a value, 8 a value to `void`), 21 more obligations in 4 functions and 62 fewer in 13, and bash `0x61520` is the repro of the tie break ignoring a call that reads the result (`set_signal_handler` returns a pointer and becomes `void`, its reader `RAX_3` never assigned, 12 to 13 residual). Gate for the two-phase emission: an engine test that one verdict holds under every write order, with the permutations above as the mutants; timing: next | SD, next |

### P7's Left, as it stood before the gap table (2026-11-13, `origin/rebuild-design` `eada8041a`)

the cost P7 took, measured: a cold `pdd` does not demand arity (it took 0pack 0x62ecf0 from 20.0 to 36.5 G), so a call to a callee whose arity is a floor is a residual (pumasim 0x23fdf0 74 to 1,009 call gaps: 610 floors, 330 counted off registers alone, 347 of them indirect; pumasim +2.9%, gzdoom +4.8% as it renders 1,000 more calls); next, import arity from a declaration and never from the PLT stub's body, with cited Itanium C++ ABI and runtime rows (293 of pumasim's floors are `_Znwm`, 98 of 0pack's 103 gaps are imports; under way); then an indirect call's slot named in its gap, the "`aa` may resolve it" hint once a floor states whether it has owners, demanding arity on a cold `pdd` only where the root writes past a floor (SM; measured there: where `aa` demands it, it closes 9 of pumasim `0x23fdf0`'s 317 floors, so it waits on LP's `may-hand-on` and indirect arity), a cycle's results are their least fixpoint (D37: an unproven result states its causes, `Returned`, `Tailed`, `TailsDisagree`, `NoReturn`, `Clobbered`, `HandedBack`, `Ambiguous`, `Undefined`; a member is result-open where every cause is a call to a named callee and one is a member; it is seeded at the convention's carrier at the width the paths of its own write, assumed to its partners, and kept only where its own read states what was assumed, else `cycle-fixpoint` refusal evidence and each keeps what it had; it runs on every request's result demand, not under `aa`): gcc -O1 `shape_mutual_even` and `shape_mutual_odd` render `return rax_6` of the partner's call instead of a trap, a member with no path of its own, one handing back the caller's register or returning an indirect call stays a residual; release `aa; pdd`: 0pack `0x62ecf0` 69.21 to 69.34 G (+0.2%), `0x58e3d0` 81.18 to 81.29 G (+0.15%), pumasim `0x23fdf0` 67.11 to 67.17 G (+0.1%), `pdd` 0pack 20.29 to 20.28 G, pumasim 19.15 to 19.17 G, outputs byte-identical, peak RSS within 6%; census 430 unmoved, `aa; pdd` of 4,000 functions (2,000 each of 0pack and pumasim) byte-identical to the base build; equivalence cells at risk, graded on contabo: `shape_mutual_even` and `shape_mutual_odd` at gcc-O1 on x86-64 and aarch64 (trap expected to become equal) and their callers `shape_recurse_mutual` and `main`; the width of a call-defined value is still the carrier's (`recovered_result` reads a `CallDefine` as all data), so a pair over `int` renders `uint64_t`, which needs the callee's logical width on the call fact (next); `result_ambiguous` is set at four sites and the `Ambiguous` cause at one: the other three leave the result void, proven or `HandedBack`, and ask the callers, so the bool is wider than the cause; state that ask on the interface, then `native.rs`'s one reader reads it and the bool goes (next); `result_calls` and `seed_result` each recompute the result slot's live-out that recovery computed, up to three scans on the unproven path, flat in timing (next)), AArch64 `bl g; bl f` with g's x0 ending the count; general demangling scoped as `AtLeast(explicit)` plus variadic only (mangling states neither `this` nor the return, and legacy Rust mangling with no bare-function-type states no arity); `mbr_identifier_translate` declared once a cited source exists (deferred: only a private Libinfo header states it); the 41 "disagrees with its declaration" gaps, conditional; i386 stack parameters placed and a call clobbering the outgoing area (W9); a message send's fixed count from its selector's method type encoding, stated by r2image from the Mach-O ObjC metadata (W10's rest: hello-objc's six sends are residuals until then); float parameters and results recovered, no invented `(void)` (W11); the parameter prefix past an unread slot (W12); W14's rest: the count-driven tail where clang -O0 reaches the `va_list` through a stored address and where x86-64 clang -O2 unrolls the loop (nine of twelve shapes.c builds prove it; ADR "Count-driven tail"), AArch64's register-counted call to an unread variadic callee, a variadic tail jump's gap spelled by its refusal; a proven syscall named (M16); noreturn facts: `__`-prefixed keys, `DW_AT_noreturn`, `rt_sigreturn`, `longjmp`, `_Unwind_Resume`, `__cxa_rethrow` (W24); one case-preserving callee identity on address and typed linkage (D10); `crc32_init`/`fill` and aarch64 gcc-O1 `mixed_touch`; the closed world's x1 (`result_register_written`) aligned with pairs (`written_on_every_return`); conditional on P7 and P9 closing: `afs`, `afts` and `afc` print the signature and the cited convention `pdd` proves (command-gap rank 4), never a second inference; the float path owning XMM0 before `body_proven_result` excludes it; printf's stack tail on x86-64; a conditional tail jump as an exit; conditional: lld's `int3` padding under the closed world, and `__libc_start_main`'s `main` as `int (*)(int, char**, char**)`; hand audit 3.5 to 3.7, in order: the callee's logical result width (149 DecBench functions return `\| residual(n) << 32`) before D72; W12's parameter prefix (203 functions); a parameter handed on untouched (`_exit()` drops `exit`'s status, wrong C); W11's floats without DWARF (0 of 8 builds); indirect calls through structure fields (145 functions) and C++ virtual calls (0pack 3,667 sites)

### FS, Q and P7's clause lists, as the re-plan placed them (2026-11-30, base 10c75bd2)

Each clause is open work in its item's round; ROADMAP.md keeps the item's row, its audit rows and its gate.

| Row | Owner | Fact or invariant | Gate | Status |
|-----|-------|-------------------|------|--------|
| **FS** | r2engine | One owner for function starts and bodies (audit W4, W29, W40 to W42, audit D1, audit D6): `LC_FUNCTION_STARTS` before seeding (audit W30); the `afb`/`afi` drift (ls 0x4070); one containing-function query (audit W45, audit D2); overlaps typed (audit W6), `Overlaps` a D29 record `pdf` and `pdil` spell; entry refusals as D29 records; `aflj size` and the dispatch default edge (`case.default`) as radare2's; a dispatching body walked twice (6% of libc `afl`); table bounds from value ranges (`__strncmp_ssse3`); `afi` for blocks SCCP and switch fusion remove; the `Computes` fate rule judged against radare2; pumasim `0x204060` `SetDriver` unread; indexed table accesses as references (audit M12); IBT `endbr64` a weaker start; the `__spawni_child` heap-pointer reload; conditional: fragment frames (`__strptime_internal`, `parse_dollars`) | the sweep (**W**) and `diff_r2.py` clean on function sets; `afl`, `afb`, `afi`, `axt` agree on every corpus function | open; round 21 |
| **Q** | r2engine | One query database: a no-op write re-runs nothing (audit P8; a `Newest` tombstone, eviction counts retained readers); `aa` keys only result-ambiguous functions (audit P9); lazy ARM32 modes (audit P11); one name table at open (audit P15); a text-only held rendering (audit P16); incremental discovery after a write (audit P17); the reference index from the survey with one lift (audit P7); a walk continued past its tables (libc `lift_body` +25%); a per-function interner; a relative number folding to 0 is no address (ld `lea rdx, [0x0]`); `ValueUse::Consumes` and `Tests` pruned at their D41 owner; conditional on a cpuid render: `Unimplemented` states its write set. `afb`/`agf` from `Walked` (audit P10) is D55's | the first `axt` within 2x `afl`; a no-op write recomputes nothing | open; round 24 |
| **P7** | r2ssa; owners per row | Call contracts: the open call-boundary rows; AArch64 `bl g`, demangled AtLeast, i386 stack params (audit W9), a message send's count from its type encoding (audit W10), cold float params (audit W11, D358), the parameter prefix past an unread slot (audit W12, 203 functions), a proven syscall named (audit M16), printf tails, a conditional tail jump as an exit, struct-field and C++ virtual calls | no invented or dropped argument in certification's arity check; W7 to W11 repros render a refusal or the true prototype | open; round 22 |

Rows removed on 2026-11-15
--------------------------

The rewrite of ROADMAP.md (branch `roadmap-rewrite`, on `rebuild-design-6` f011873c0) removed the closed rows below.
Code and docs still cite them by number. Each row's full text is in `git show f011873c0:ROADMAP.md`.

| Row | Fact | Commit |
|-----|------|--------|
| D2 | Stable identity before more facts | 4255a254a |
| D3 | Stages are types | 7ca3ae995 |
| D7 | The visual mode never calls the engine while drawing | none |
| D8 | The observation journal is replaced by D, not kept | none |
| D9 | Location SSA is superseded | none |
| D20 | The decompiler is rewritten, not refactored | none |
| D34 | A lift pass over one instruction's ops edits through one plan whose applier keeps every instruction-relative label on its op, and (cut) | 050434e3b, 35657f480 |
| D37 | r2ssa states why an arity is a floor, one typed variant per floor branch (an unresolved transfer, a supervisor entry, an argument area (cut) | 8a6e99f45 |
| D58 | A rendering decision depends on facts, not on the order placement writes blocks | 13769b53c |
| D59 | A condition chain whose exit is a `continue` to its own head is certified | 135aaba14 |
| D60 | The structurer's data guards each have an end to end engine test and the certificate reads what a copy says | 39a1edad0 |
| D62 | A callee's result presence is one fact per callee, stated by r2ssa and joined by r2engine's `CallBoundary` (D166) and projected by r2types, (cut) | f2256c1aa |
| D72 | A function is declared with a value because its body leaves the carrier, though no caller reads it | a037e4c2a |
| D77 | `crates/r2s/tests/commands.rs` `a_pipe_closed_between_prompts_ends_the_shell_at_the_prompt` failed about 1 run in 4 under load on macOS (cut) | 445b4c45a |
| D100 | A header whose parameters are only a floor says so (D71's second review | 8859e701a |
| D106 | A declared prototype that reads fewer registers than an undeclared call left a producer with no owner in r2dec's ledger, and the function (cut) | 865a4bfe6 |
| D150 | A dead flag write in the block that ends at a table jump is accounted, so the switch renders | 45a20491a (D253) |
| D151 | A library row is keyed by the name a program links and a platform is read from what the container states | e616a0b87 |
| D153 | `pdd` after `aa` costs only what the function needs | e953c1269 |
| D154 | The Win64 frame boundary is the ABI's | cae55e25f, 5a7d42b63 |
| D155 | The ELF frame-boundary forms are the ABI's | 85e6c4532 |
| D160 | The call boundary has one owner chain | ab93d6950, e7f542ebc |
| D161 | A call-defined value has the callee's width | 23bfb8832 |
| D162 | D153's design, from the profile ([call-boundary](adr-call-boundary.md), "S3 as built") | 8a8f77220 |
| D163 | One placement rule in r2ssa for declared, recovered and import parameters, with stack locations, the DWARF arrival check and `DW_CC_nocall` (cut) | feed8ef82 |
| D164 | Stack parameters are formals (`FormalHome::Frame` in r2ssa formal facts | 1134e3d2d |
| D165 | Parameters by section | 8859e701a |
| D166 | One `CallBoundary` per `(CalleeKey, World)` in r2engine | 658927d90 |
| D167 | D151's design | 34ce81b97 |
| D168 | Types reach r2types as `SourceTypeGraph` and `TypeId` through one converter | 1b6d0256c |
| D169 | D154's design | cae55e25f |
| D170 | D155's design | 9361be1f5 |
| D172 | The "`_exit` is `AtLeast(1)`" gate is dropped | 1bf5c694c |
| D200 | A result lane holds a value only where a C expression of the function defines a byte that a return leaves | ed78febf2 |
| D201 | `Unproven` renders without claiming a result | 45dd6419d |
| D202 | The closed world proves a written result unread, never void | d0be1b46c |
| D208 | Decision | none (decided 2026-11-10) |
| D209 | The target's C data model has one owner | e32c632c8 |
| D210 | Call-boundary S13 | cf8b0dfd6 |
| D214 | A select whose arm is dead under its own condition reads nothing | dd52d2a59 |
| D215 | `/GS` from the load configuration | 5a7d42b63 |
| D217 | Slot promotion promotes a frame address held in an outgoing stack-argument slot | d8487d42d |
| D218 | A variadic import's vector reads at one call come from its format | 8cc30d289 |
| D219 | A lane forwarded through a caller whose own result is read is never `Dead` | 8cc30d289 |
| D220 | Microsoft x64 floating varargs and a home `va_list`'s count | 5a7d42b63 |
| D221 | A format spilled to the frame is still the call's format | 4ed8bbf7c |
| D225 | Callees whose parameters are a floor mint no call contract, so a caller's extern comes from the call's own classes (`uint64_t (cut) | 628c264f3 |
| D228 | The hand-off `Read` for a cited fixed parameter (`sqrt(avg())` decides `double`) | 27d20ec95 |
| D250 | A call in a program that states a second convention may run under either | 9b1494a16 |
| D251 | An import binds the library its container identity names, never a bare name (design review finding 6) | 9b1494a16 |
| D253 | The obligation inventory owns who reads a value, a switch dispatch owns what only it reads, and every obligation says why it was seeded (S23 | 45a20491a |
| D255 | A walk names a call's exit only where the callee's noreturn is declared (S23 | 9725d9a82 |
| D256 | A member pointing to an opaque name is `void *`, so the structure stays (S23 | 10453c109 |
| D268 | The inferred signature is typed (D168 rest, RULING 1.3) | 6213b0cda |
| D305 | The lane set | f57e1cb57 |
| D309 | No new production reader of the convention views and strings S34 deletes ([call-boundary](adr-call-boundary.md), "The joined model") | c611eea2d |


Rows removed on 2026-11-30
--------------------------

The re-plan of ROADMAP.md (branch `roadmap-replan-2026-11`, on master 10c75bd2) removed the built, rejected, merged and
superseded rows below; its plan (rounds 19 to 26) and the round-19 design ([cold-closure](adr-cold-closure.md)) replace the
old Order section. Code and docs still cite them by number. Each row's full text is in `git show 10c75bd2:ROADMAP.md`.

| Row | Fact | Commit |
|-----|------|--------|
| P6 | One resolved body per function: Its remainder is item **SM**'s | none (held; its remainder was SM's; merged into D694, round 19, by the 2026-11-30 re-plan, which moved SM's clause "arity on a cold `pdd` (conditional on **LP**)" to D694 with its LP condition; code comments citing P6 in `r2s/src/visual.rs`, `program/resolved.rs`, `program/requests.rs`, `query/db.rs` move with D694) |
| D35 | x86-64 has a CPU oracle recorded on contabo and replayed on every host | 0126492c9 |
| D36 | A temporary is named by where it is defined | 166ffa98e |
| D39 | A weekly job reports how far the Ghidra base, `TESTBINS_REF` and the judged radare2 release drift | f3985f01a |
| D42 | A refusal is a property of the stage type | 1dff1ba55 |
| D43 | Every gate runs at a stack's tip, and every baseline source is in an equivalence shard | 680e4855d |
| D171 | An indirect call through a DWARF member of function-pointer type is placed by the declaration's rule | 64a99401c |
| D203 | The scratch-void gate | 0e06a22fb |
| D204 | r2abi's void rows are audited before any row decides a void | f80e5d42a |
| D213 | The closed world decides an entry-input result lane `void` when every call site leaves it `Dead` | 55c532e95 |
| D216 | A Win64 equivalence target | 092d17a85 |
| D227 | A vector lane a body zeroes reaches its return through passing callees | fb7e6e28f |
| D229 | `TerminateProcess` on the current-process handle and `int 0x29` end a path | 87d1419fe |
| D245 | `scratch_void.py --target`: a build or baseline of another machine is exit 2 | b2533fe19 |
| D246 | CI grades AArch64 scratch voids | 016881692 |
| D252 | One `Arc<ConventionModel>` per call site: a bound import takes the default model, a stated body its model, any other call `AnyCall` | 71cc05317 |
| D262 | A width-only parameter handed to a declared pointer slot is that pointer | 0d7185ef8 |
| D264 | `Tail::Flagged` counts only glibc's `open` with `__OPEN_NEEDS_MODE` cited | 13894db79 |
| D265 | A parameter's sign is `Decoded` over every live sign-seeding use (hand audit 3.6) | 9232da795 |
| D266 | A formal is read at the widest offset-0 lane an operation reads whole | 344174edc |
| D267 | `Exit::Lane` only if `sum_arr` prints `UntypedReturn` | none (held, nothing to build) |
| D269 | `ParamClass::of` is the one classifier of a declared parameter's class | 7b0d77bca |
| D270 | A projected load of a member typed pointer to code is a member call | 82faf0deb |
| D271 | One call-site contract per member call, from the member's signature | 82faf0deb |
| D272 | Certification grades a call through a member | c25e29eb0 |
| D282 | `CallReads` is the one owner of what a call reads | 3b5568d3e |
| D283 | `CallUse` carries its register | 16148743f |
| D284 | Frame escape has one walk | a94cb0845 |
| D289 | A kept restatement's second recovery runs the dynamic phases only (`StaticPrefix`, Step A) | 3db753085 |
| D290 | `FrameReach` walks once, before promotion and the canary | 55be5c4cf |
| D291 | The handed-back `Read(Integer)` arm is deleted | 71afcd35d |
| D308 | `void_soundness.py` grades callers' externs | ec94ec1bf |
| D323 | `mov r32, imm32` lifts as a 32-bit write and its widening | cd16feae0 |
| D324 | A body no return path leaves is never `void` | cd16feae0 |
| D327 | `SlotUse::Unread` is a proof | 999d63d09 |
| D328 | A floor whose only cause is `Homed` is exact only where no escaped address points at an argument slot | 999d63d09 |
| D329 | An argument-area read that crosses two slots or sits at an indexed place is no proof of arity | 999d63d09 |
| D339 | A `slow` verdict is graded against the original's CPU time on the same runner | 829f467e0 |
| D340 | A return whose result is `Unproven` reads no register | a9ed15159 |
| D341 | Under `time`, a `slow` is the processor's verdict | 11b1d1ebd |
| D345 | `ExternalTypeDb` and its name normalizers deleted | c513fefc8 |
| D346 | The projection descends nested by-value members and states its member path | 6b8fa01c6 |
| D347 | `parse_c_type_like` is test-only | f25f6a6de |
| D348 | Member projection past parameter roots: frame, data-object and loaded-member roots | 92e4d507d |
| D349 | One gap table with one owner and state per gap | 531c6b798 |
| D351 | The stack pointer at each call has one reading | ddb5dd58d |
| D352 | x86 `int3` and `int1` are traps | 5b8062a23 |
| D356 | A shrink-wrapped AArch64 return has an exit stack pointer | 3d7078c26 |
| D359 | r2dec spells a projected member (`cur->next`) | e65b14f36 |
| D361 | A data-object root for a member whose object start the body never references | e65b14f36 |
| D363 | A call on a returning path keeps a register its callee keeps (transitive `kept` | caf4bba7c |
| D364 | A call through a bound import's slot (`call [__imp_X]`) takes its import's site model through D390's one map | 4f111b8c2 |
| D366 | A call argument is demanded at its callee's held lane | c6dabf7da |
| D368 | An escape run is one frame object | e676f3936 |
| D369 | Promotion keeps in memory a stack argument slot its call may rewrite | 443eb0a4a |
| D370 | A guard's bound on an index value, on the WTO driver | 2856176a5 |
| D373 | A tail exit to a variadic, incomplete or unstated callee reads its count register beside its arguments | c942ef737 |
| D377 | A stated callee's incoming stack writes are `CallReads::writes`, apart from its reads | dc96ad6a8, 88d232c19 |
| D379 | A bound ends no C: r2dec ends control only at a proven `Never` | f78e5f11e |
| D380 | `afi` says `noreturn: true` only for a proof and spells a bound as one | f78e5f11e |
| D381 | A tail transfer's writes count in its body's incoming writes | 207460def |
| D383 | A library summary binds through the row `Imports::bind` returns, never a normalised name | 330d2fad2 |
| D384 | One per-site `Never` carries its proof | f78e5f11e |
| D385 | One held callee convention per callee | a3c1ac812 |
| D386 | One call-site translation of the return-address spend | ac3e7d884 |
| D387 | One aggregate table at the target's `ptr_bits` | 4ca606ffc |
| D388 | `EvidenceTypes.slot_types` deleted | af0a9854c |
| D391 | Handle tags (FILE, DIR) come from rows | b908db75d |
| D392 | A `CallUse`'s call has one derivation | 37bd70411 |
| D394 | A member base comes from the projection | 94c3df0d8 |
| D395 | An uncited row proves no `never` | 442f3a4fb |
| D399 | One restatement path, counted once | 3af7b8489 |
| D406 | No uncited row states noreturn | none (built) |
| D409 | A counted printf bounds its stack writes | e41227c90 |
| D410 | `Never` has private fields, a `Citation` witness and one `proves` | 3926b190b |
| D412 | One condensation over `Csr` in `dense` | 595e941d1 |
| D427 | `rewritten` kills at an exact whole-width store | a1d1be599 |
| D428 | A call that may return twice keeps the frame | none (rejected) |
| D429 | `vfold`'s escaped incoming area bounds its writes (kind V) | none (rejected) |
| D430 | Record the premise behind `StackWrites::arguments()` | none (rejected) |
| D431 | An import's call reads RAX at AL's width where no stated bound covers it (psABI Figure 3.4) | e3ab01f5c |
| D434 | A slot the body reads is not `Unread` | de1cef64d |
| D435 | Semi-naive descent from W' | bc0741289 |
| D437 | The format fold steps only blocks with a cited printf site | 28ae1efd2 |
| D438 | Register-walk class lookup by one direct table and one CSR | 700f64c8b |
| D441 | A callee's incoming writes compose over its write-blocking calls: `WritesBound::solve` is the one composition, and the held (cut) | 41003ea2e |
| D442 | A body the closed world decides seals once: `Native::resolve` asks the decision before the first seal and captures under it, and so does (cut) | 94bc163ec, efcadb0e6 |
| D445 | A tail caller forwarding the integer lane is a way in on it: `integer_dead_at_every_call` takes one call or one lane-0 tail caller, and (cut) | c14a75b3a |
| D447 | The frame walk reads no call in a block a decided branch cuts off, under `LoadBase::Linked` only (gABI chapter 5, "Base Address"): (cut) | 455f19b0a, 6c9d09b6b |
| D448 | `__cxa_finalize` cites GCC 13 libstdc++'s `cxxabi.h` lines 134-135 and the Itanium C++ ABI 3.3.5.3: one fixed parameter, so a call reads (cut) | 4796fc1f2 |
| D449 | The uncited rows a glibc 2.39 header states are cited: 49 rows (portable 41, glibc 8) move to `types-glibc.sdb.txt` with header and line, (cut) | 8b748f4bd, e0462dfa6 |
| D450 | `Posture.pic: bool` is `load: LoadBase { Linked, Slid, Unstated }`, default `Unstated`: `pic: false` on Mach-O, PE and `ET_REL` was a (cut) | c7418095b |
| D451 | The load base reaches `SourceMachineContext`: `native::Program::load_base()` (default `Unstated` | c83f2d06f |
| D452 | Whether an access is a round trip's is one sorted list: `collect_memory_round_trips` returns `MemoryRoundTrips`, the certificates and (cut) | f0a8e4161, c92c30717 |
| D458 | A tail transfer states a callee's result lane no value reaches: after D449, grep O2-noinline `0x9670`'s tail to `0x9570` states `0x9570`'s (cut) | 7dde5e931, c60368f3b |
| D459 | No fold and no callee class is decided by a spelling | none (built) |
| D461 | `NeverProof::Uncited` and `Never::uncited` are deleted with their readers: `r2source/src/confidence.rs`, `r2ssa/src/demand.rs`, (cut) | none (built) |
| D470 | Variable merging: SSA values that share one storage location and do not interfere join into one named local, so `rax_19`-style temporaries (cut) | eb327af9a |
| D474 | A switch prover: an if-chain comparing one value against constants, or a bounded jump table, prints as `switch` with each case value proven | none (built, round 14) |
| D475 | A syscall's "never returns" is a typed field on its row: `returns` (`crates/r2abi/src/syscalls.rs:57-59`) decides it by the names `exit` (cut) | 01952225e (deleted) |
| D477 | A lane projection is a typed fact on the value: `SSAVar` holds a `LANE` bit in the byte that held `is_constant` (`flags` | 30f06fa2b |
| D481 | A parameter's spelling decides no type authority | c9780ef76 |
| D482 | No type name decides a placeholder | 0fd50f80b |
| D483 | No stack-name prefix decides renderability. r2types: `recovered_stack_owner_name_is_renderable` (cut) | 7cf361933 |
| D484 | `normalize_callee_name` deleted (`crates/r2types/src/callee.rs:612-655`) | 55ad2eb1b |
| D485 | An uncited table states no noreturn. r2abi `LibraryRows::typed` sets `noreturn` only on a cited row, as it sets `effects` and a tail | none (built) |
| D486 | A stack-reentering runtime call needs the Go premise: `reentering_calls` (`crates/r2engine/src/native.rs:3157-3168`) trusts (cut) | 9266d77d1 |
| D487 | A declared type's identity is its declaration: `named: BTreeMap<String, u32>` (`crates/r2engine/src/declared/graph.rs:35-36`, `:164`) (cut) | 8de91b08b |
| D488 | `plain_function_name` and `EngineFunctionIdentity` deleted (`crates/r2engine/src/route.rs:6-110`): they strip `sym.`, `dbg.`, `fcn.`, (cut) | 392c95c2d |
| D489 | One owner drops relocation slots from data objects: r2engine `data_symbols` (`crates/r2engine/src/native.rs:3231-3235`) drops a slot where (cut) | 0fe8344c1 |
| D491 | Record identity across units: two declared nodes are one type when their labelled unfoldings are equal (variant, record kind, tag, size, (cut) | none (built) |
| D492 | The names r2types and r2dec receive (`CalleeIdentity.raw_name`, `display_name`) are `r2abi::SymbolName`, so D460's lint covers the four (cut) | none (done, round 12) |
| D505 | A supervisor call whose number is a constant that a cited row says never returns is a proven end, and `composed` (cut) | 0144650a9 |
| D506 | An address strictly inside the extent a sized function symbol states is no new function (ELF gABI `st_size` of an `STT_FUNC`): (cut) | e8f7862af |
| D520 | The proof line and `afi` spell the cause r2ssa states: `UnprovenCause::Ambiguous` (`function_facts/returns.rs`) is its own cause, read (cut) | ebf779e9e |
| D521 | An indirect call that loads its target from one RAM slot states that slot: `RawCallSite.slot` is each `CallInd`'s loaded slot in (cut) | cc45c3d35 |
| D525 | A forwarder whose tail's callee holds no value keeps result carriers, so its callers keep a call contract: grep O2-noinline `fcn_9670` (cut) | none (built, rd13-prototypes-3) |
| D530 | Linkage code no section header states is read from the lazy slots: each JUMP_SLOT slot's file word points at PLT[0] (ELF gABI lazy binding, (cut) | none (done, round 13) |
| D533 | An unnamed function whose entry a branch reaches is named for the synthetic root: r2dec `render/mod.rs:76` and `render/values.rs:145` spell (cut) | none (done, round 13) |
| D534 | A decided stack check that removes the last edge into the entered address leaves the `ENTRY_EDGE` root and the entry's one-source merges, (cut) | none (done, round 13) |
| D540 | A shift prints a count guard only where the count can reach the width, and a read at bit 0 prints no shift | c4f0c0819, e70cdf19b |
| D542 | An ELF whose section headers list no `.dynsym` states its dynamic symbols through the dynamic table: r2image `loader/elf.rs` reads (cut) | none (done, round 13) |
| D546 | A call site passes each argument at its callee parameter's home: find O2-noinline `0x12588` lists R9 for `fcn_12370`'s sixth parameter, (cut) | none (built, round 18) |
| D565 | `pdf` flow lines from r2engine's block edges ([display](adr-display.md)): solid for an unconditional edge, a lane for a conditional (cut) | none (built, round 15) |
| D567 | Listing notes split into reader text (default) and proof text (`e asm.proof=true`) ([display](adr-display.md)): each note is (cut) | none (built, round 14) |
| D568 | `pdd` rails ([display](adr-display.md)): one `│` per nesting level at 4 cells, folding to a depth count `│ N>` past 24 levels (bash (cut) | none (built, round 15) |
| D569 | One theme table in r2s-tui `theme.rs` for `pdf`, `pdd`, `afi`, `VV` and visual mode ([display](adr-display.md)): radare2's syntax roles (cut) | none (built, round 15) |
| D570 | Landing pads are blocks of the owning function: r2abi `runtime::PERSONALITIES` states the call-site table of `__gxx_personality_v0` and (cut) | none (built, rd14-cxx) |
| D571 | Strings: every code-referenced address and suffix stated, immediates annotated, control bytes escaped, no `adrp` page-base notes (end-user (cut) | none (built, round 15) |
| D572 | r2image decompresses `.gnu_debugdata` (an xz MiniDebugInfo ELF) as a second symbol source, stated as the container states it | none (built, round 15) |
| D574 | One function name everywhere ([display](adr-display.md)): `afl`, `afi`, the `pdf` header, the `pdd` signature (today `fcn_1e1d0` (cut) | none (built, round 15) |
| D575 | Verbs from the end-user sweep: `aaa`, `ij`, `izj`, `pdfj`, seek history, group help and a nearest-verb hint, each spelled as radare2 spells (cut) | none (built, round 16) |
| D579 | `Annotation` carries `confidence: Confidence` (basis and premises) in place of `support: Basis`, and refusals are kinds with typed reasons (cut) | ea2f6d6a2 |
| D580 | The mark per state beside `Basis::spelled()` ([display](adr-display.md)) (cut) | d5554c76d, ea2f6d6a2 |
| D581 | Plain-mode contract for pipes, goldens and `diff_r2.py` ([display](adr-display.md)): when stdout is no terminal, no ESC byte | none (built, round 14) |
| D583 | A negative stack offset spells signed, `stack-0x2c` ([display](adr-display.md)): `listing.rs:463` formats an `i64` with `{offset:+#x}` (cut) | none (built, round 14) |
| D584 | The `ret` note and `afi` read one result owner, r2types' sealed `ReturnTypeFact`: `query/result.rs` (cut) | none (built) |
| D585 | A supervisor call is named against the kernel's syscall table only where it is the platform's system-call instruction: (cut) | ea2f6d6a2 |
| D586 | The caller closure's cost, attributed (Mac, release with line tables, samply at 1-2 kHz, samples by the innermost query `compute` frame on (cut) | none (replaced by D691) |
| D589 | One lift per body: a body `RegisterEffects` lifted for a deep read is lifted again when `CallersFirst` pops it, because `Walked` is (cut) | none (built, rd16-flow) |
| D590 | The handed reader: a body that hands a function to an import's code-pointer parameter (`hands_a_function`) is lifted and sealed whole to (cut) | 19649c3e8, 8727f6120, e3bc4d273, 8f3c22833 |
| D592 | A call's argument mapping states the premises it rests on, per call site: r2ssa's `CallsiteCertificate` carries the set (`ClosedWorld` (cut) | none (built, round 15) |
| D612 | The reference index holds no decoded line: `query/references.rs` `Claimant.line` keeps every referencing instruction's listing line (cut) | none (built, round 16) |
| D619 | The survey states how many indirect transfers no walk followed ([display](adr-display.md), D566): a trace records each indirect call it (cut) | 768391be5 |
| D620 | `pdd` within 160 cells on a terminal (D568): a statement wider than the room left after the column and the rails wraps at an operator onto (cut) | eb327af9a, 09a238efe |
| D621 | The typed response carries the proof line's type clauses (D568): data object types refused and registers never assigned, as counts with (cut) | 0dcdf7d6b |
| D622 | Gap rows tell bytes another body holds from bytes no body holds (D566): `;-- N bytes not in this function` where a walked body holds them, (cut) | none (built, round 16) |
| D624 | A demangled name a listing prints is typed after `s` ([display](adr-display.md), names): 3,096 of 0pack's 8,699 `afl` names and 2,107 (cut) | 768391be5 |
| D633 | `afv` lists each frame slot by its fate in the one frame model (P4 step 0's largest class): a promoted slot (337 of 582 offsets) as (cut) | ee57c8eee, eb327af9a |
| D636 | x86-64 lazy import stubs no section states (D530, D577): `lazy_stubs` (r2engine `program/naming.rs`) read the lowest lazy slot word as PLT0 (cut) | none (done, round 17) |
| D641 | Step 0 only | none (done, round 18) |
| D642 | `MemoryPlaces`: each certified access has one base and one `Place`, or one typed refusal, dense in `memory_accesses` order | none (built, round 18) |
| D643 | `Constraint::Field`, a refusal per span, the span rule (`Straddle` and `Interior` refuse one span, no union), `OneWidth` refused | none (built, round 18) |
| D644 | A loaded pointer used as a base has a record | none (built, round 18) |
| D648 | 0pack `LIEF::DEX::File::raw(bool) const` 0x673c60's dispatch at 0x673f3d (cut) | none (built) |
| D658 | Ruling: a member of a pointer reached record is no lvalue | none (ruled 2026-11-21: refuse) |
| D659 | Step 0 only | none (step 0 done; its work is D666 to D669) |
| D661 | `pdd` never prints `(void)` when formals exist (cut) | none (built, round 18) |
| D662 | The initialiser, terminator and preinitialiser arrays are what the container states for the loader: `DT_INIT_ARRAY`, `DT_FINI_ARRAY`, (cut) | none (built) |
| D663 | `static` is what the container states: `Some(true)` with no `PT_INTERP` and either no `PT_DYNAMIC` or no `DT_NEEDED` with `DF_1_PIE` (cut) | none (built); still the witness `row` of a missed value at `scripts/diff_r2_judged.toml:2508`, to be re-pointed to D665 in a code commit |
| D664 | AArch64 logical immediates whose `imms` fills the element are UNDEFINED (Arm ARM `DecodeBitMasks` (cut) | none (built) |
| D665 | The judged table states what the pin prints: the `aoj` entry `r2s = '^orr x\d+, xzr, '` (r2-right) is deleted, stale since 9b774b5c5 added (cut) | none (built) |
| D688 | The 16-colour refusal cell and `_` read on every terminal theme, and a grep keeps colour where `scr.color.grep` asks (cut) | none (built, d688-legend-contrast) |

### Sections removed on 2026-11-30, as they stood (10c75bd2)

ROADMAP.md's stack table, round exits, ordering lists, judged golden moves in full, renumbered rows, audit rows by item and
the merged radare2 list, kept verbatim. Item and row IDs are unchanged.

#### The current stack

| PR | Branch | Rows | State |
|----|--------|------|-------|
| #398 to #405 | `rebuild-design-3` to `rebuild-design-7`, `roadmap-rewrite` | rounds 3 to 7, D370 to D443, and the rewrite | merged 2026-11-15 |
| #406 | `roadmap-rewrite` on master | judged golden moves leave the regression count | merged 2026-11-16 |
| #407, #408 | `rebuild-design-8` | round 8: D422, D444, D445, D446, D448 | merged 2026-11-16 |
| #409 | `r2audit` on master | D475 to D490 | merged 2026-11-17 (718a898b2) |
| #410 | `rebuild-design-9` on #409 | round 9: D449, D450, D452, D457, D458; D451 stopped on its file list, D447 waits on it | merged 2026-11-17 (718a898b2) |
| #413 | `rebuild-design-10` on #410 | round 10: D451, D447, D442's open part, D475, D477, D480 to D484, D486, D488, D489; D485, D487 and D458 stopped on their dry runs; D460, D461 open | merged 2026-11-17 (718a898b2) |
| #414 | `rebuild-design-11` on #413 | round 11: D406, D485, D461, D491, D459, D476, D495, D477's cost row; D490 (its 558 unjudged facts judged in 36 classes, rows D507 to D514); D487, D350, D456, D458 and D454 stopped with their owners named; D460 not started | merged 2026-11-17 (718a898b2) |
| #415 | `rebuild-design-12` on #414 | round 12: D487, D520, D460, D492, D467 step 1; D458 (waits on D525), D350, D521, D456 with D522, D503 (D533, D534) and D505 stopped with their owners named; D506 and D530 built and held on the radare2-only ratchet | merged 2026-11-17 (718a898b2) |
| #416 | `rebuild-design-13` on master | round 13: D521, D458, D525, D541, D506, D542, D530, D505, D533, D534, D540, D471 (indirect calls), D211 (judged table), F2.2b; D350, D503 and F2.2a stopped on facts; D456 with D522, D532, D504, D474, D473 and P4 step 0 open | merged 2026-11-18 (9ccbda83a) |
| #417 | `rebuild-design-14` on master | round 14: D573 (one world), D584, D587, D580, D579, D583, D581, D567, D570, D599, D585, D473, D474; D586, D588, D592, D598 open; D610's results and parameters built (source-gold hashes green; `tail` and clones `main` parameter 1 stop facts) | merged 2026-11-20 (768391be5) |
| #419 | `rust-1.100` on #417 | Rust 1.100.0, its new lints fixed at their owners | merged 2026-11-20 (768391be5) |
| #420 | `rebuild-design-15` on #419 | round 15: D588 (shared dependency lists; the session gate open), D590, D592, D582 (all but `aoj` notes), D569, D565, D566 in part, D568, D574, D571, D572; D586 and D591 measured; D589 stopped on the format fold; D611, D612, D619 to D624 open | merged 2026-11-20 (768391be5) |
| #421 | `rebuild-design-16` on master | round 16: D612 with D588's gate met, D619, D622, D566's `*` result line, D589, D598 parts 1 and 2, D621, D620 in part, D582's `aoj` notes, D575, D624, D577 in part, D576 part 3, 22 judged entries made deliberate; D611 step 0 over its 1.0% gate (2.0 to 4.1%), to be built, D470 and P4 at step 0, D636, D637, D630 to D633 open | merged 2026-11-23 (bd8d52ce4) |
| #422 | `rebuild-design-17` on #421 | round 17: D470 (local classes in r2ssa, renamed under a text certificate in r2dec), D636, D633, D620's remainder, D650; D605 and D632 traced; D604 built and reverted at the exit (its narrowing breaks the value solve's bound on 3 more pumasim bodies); D611 built and held on session peak RSS (470 MB against its 460 MB gate), D637 stopped at step 0 on the frame model's unplaced address; D646 to D648 and D651 open; exit fixes: D470's ten structure rises paid, Codex P2 (D636's linkage is the decoded runs) | merged 2026-11-23 (bd8d52ce4) |
| #424 | `rebuild-design-18` on master | round 18 (memory places and records): D640, D653 for `optarg` and `optind`, D659, D656 and D641 step 0, D642, D643, D644, D546, D661, D664, D662, D663, D665, D648; D660 built and reverted (AArch64 equivalence); D654, D655, D647, D657, D646 stopped on facts; D649, D652, D645, D350, D456, D513 not started | open |

Round 8's exit, on rebuild-design-8: D211 20 functions and 28 sites (gate 5); floor callees 873;
DecBench loads 39,354 and stores 24,059 over 2,621 functions, 2 refused; 32 golden records differ
from master 500216e6d, 18 of them regressions; scan growth 2.000 on the five scaling dimensions;
equivalence held, x86-64 744 equal and aarch64 749, `review.c` clang-O2 `fact` `slow` on both as in the baseline.
Cold pumasim `pdd` falls 1.61% and cold 0pack 0.44% against rebuild-design-7 (D422).

Round 9's exit, on rebuild-design-9 (D449, D450, D452; D451 stopped on its file list, so D447 is not built): D211 19 functions
and 24 sites; floor callees 837; DecBench loads 39,256 and stores 23,950, 0 refused; golden regressions stay 18, census 0 of
369 moved. Scan growth 2.000 on six scaling dimensions; `rmw_round_trips` Ir stays over 2.3 under D457. Against rebuild-design-8
(contabo `instructions:u`, median of 3): cold pumasim `pdd` +0.079%, cold 0pack -0.016%, bash `aa; pdd` +0.925% and pumasim
`aa; pdd` +0.472%, both on D449's `cost_causes.txt` lines (fix owner D454); outputs identical.

Round 10's exit, on rebuild-design-10 (four chains merged in the ruling's order: ssa-dec, engine-names, load-base, types-names): golden
regressions fall from 18 to 10, D447 returning 8 X records to master's text (C identical, proof-line obligation counts); 0 other of 451
goldens moved. DecBench byte-identical to round 9 on 2,621 functions: D211 19 functions and 24 sites, floor callees 837, loads 39,256 and
stores 23,950, 0 refused. Against rebuild-design-9 (contabo `instructions:u`, median of 3): cold pumasim `pdd` -0.119%, cold 0pack
+0.010%, bash `aa; pdd` -0.049%, pumasim `aa; pdd` -2.071% (seal-once); outputs identical. D477 alone stays over its +0.10% gate
(+0.127% / +0.184% / +0.038% / +0.130% on its chain), on the merged head the types-names chain (-0.21% cold pumasim) and D442 cover it. Not built: D485, D487 and D458 stop
on their dry runs, D461 waits on D485, and D460 needs a typed definition of a symbol name.

Round 11's exit, on rebuild-design-11 (four chains merged in the ruling's order: result-lanes, prototypes, differential, names-finish; D460 had no
commits): 0 of 451 goldens moved, so golden regressions stay 10. DecBench against round 10 on 2,621 functions: 5 functions move, all D495's
(diff's 4 `_setjmp` callers and O2-noinline `0x8df0`), residual obligations 7,295 to 7,283, floor callees 837 to 836; D211 19 functions and 24
sites, loads 39,256 and stores 23,950, 0 refused. Against rebuild-design-10 (contabo `instructions:u`, median of 3): cold pumasim `pdd` -2.75%,
cold 0pack -2.98%, bash `aa; pdd` -1.14%, pumasim `aa; pdd` -3.18% (D477's dense storage column); outputs identical but pumasim `aa; pdd`,
whose four `png_error` calls state a cited `noreturn` (D406) and lose four `TransferNotFollowed` gaps. The D490 gate's 539 `afv`,
9 `axt` and 10 `afl` unjudged facts are judged in 36 classes by mechanism (rows D507 to D514 own our defects); no earlier judgment
was widened. `census.py stats`: pumasim's table seals fall 1,385 to 1,384 (D406: one table lies past a
now-noreturn `__longjmp_chk` call; `afl` byte-equal), blessed.

Round 12's exit, on rebuild-design-12 (three chains merged in the ruling's order: lanes-names without D460 and D492, prototypes-2,
discovery, then D460 and D492 cherry-picked last): D487, D520, D460, D492 and D467 step 1 land; D458 (waits on D525), D350, D521, D456
with D522, D503 (D533, D534) and D505 stop with their owners named; D506 and D530 are built and held, each raising a radare2-only
count that may only fall. 0 of 451 goldens moved, so golden regressions stay 10. DecBench against round 11 on 2,621 functions: 79
functions move one proof line `(Written)` to `(Ambiguous)` (D520) and nothing else; D211 19 functions and 24 sites, floor callees
836, residual obligations 7,283, loads 39,256 and stores 23,950, 0 refused. `extern_agree.py`: 451 of 6,320 pairs differ, 15 callees
declared two ways, 30 `declaration-disagrees`, as at round 11. The refuter replays 11 recordings, 0 refuted, 0 slid. Against
rebuild-design-11 (contabo `instructions:u`, median of 3): cold pumasim `pdd` +0.026%, cold 0pack +0.047%, bash `aa; pdd` +0.016%,
pumasim `aa; pdd` -0.053%; outputs identical.

Round 13's exit, on rebuild-design-13 from master 718a898b2 (four chains merged in the ruling's order: prototypes-3, discovery-2,
output-1, core-f22): D521, D458 with D525, D541, D506, D542, D530, D505, D533, D534, D540, D471 for indirect calls, D211's judged
table and F2.2b land; D350 (step 0 traced), D503 (go-cdetect `pdd` moves on 1,370 functions) and F2.2a (its index cost over its gate)
stop on facts; D456 with D522, D532, D504, D474, D473 and P4 step 0 stay open. Golden regressions stay 10: the moved tests are
D540's and D471's judged moves. DecBench against round 12 on 2,621 functions: 1,715 move, each line explained by the prototypes-3 or output-1
render (core-f22 moves none). Shift guards 3,427 to 0 and `>> 0U` 21,924 to 0 (D540); proof-line residual obligations 31,788 to
31,729 (grep O2-noinline `0x9670` 68 to 9, D458); residual sites 7,283 to 7,282; loads and stores 39,256 / 23,950 to 39,246 / 23,940
(D471, 10 zlib functions promote a slot across `zalloc`); 145 functions name `frame-isolation`; 33 gaps name an indirect call's slot
(D521); 3 headers lose `fcn_ffffffffffffffff` (D533); D211 19 functions and 24 sites, each judged; floor callees 836; 0 refused.
`extern_agree.py`: 451 of 6,323 pairs differ, 15 callees declared two ways, 30 `declaration-disagrees`. D490 elf radare2-only `afl`
155 to 146, `is` 10,020 to 9,941, `axt` 361 held. The refuter replays 11 recordings, 0 refuted. Against master (contabo
`instructions:u`, median of 3, merge 22a5e7a7e): cold pumasim `pdd` -0.136%, cold 0pack -0.088%, bash `aa; pdd` +0.166%, pumasim
`aa; pdd` -0.084%; bash's rise is D471's (+0.158% on its chain): frame isolation promotes 141 slots in 35 functions where 138 in 33
were promoted, and the output moves with it.

Round 14's exit, on rebuild-design-14 from rebuild-design-13 ea2f6d6a2 (four chains merged in the ruling's order: answers,
display-core, cxx, output-2): D573 makes every request answer in the closed world `aa; X` answered, so `pdd`, `pdf` and `afi` are a
function of the bytes and the request; D584 reads the `ret` note from `afi`'s result; D580, D579, D583, D581 and D567 give every note
a mark cell and move the basis words behind `e asm.proof`; D570 holds landing pads and `.cold` parts as blocks of their functions
(D599 walks them only where a reader asks); D585 names no hypercall as a syscall; D473 prints rotates and D474 prints equality chains
as `switch`. D586, D588, D592 and D598 stay open, and D610 is the stop fact the exit found: source-gold reads 21 new silent type errors (2 in the gating hashes step), the base's `aa;` answers now graded cold. The trade the user rules on before the merge: a cold request pays the survey and
the caller closure (contabo `instructions:u`, ea2f6d6a2 / head: cold pumasim `pdd @ 0x23fdf0` 19.36 to 147.58 G, cold 0pack
`pdd @ 0x62ecf0` 13.43 to 105.11 G, cold bash `pdf @ 0x1e1d0` 5.34 to 60.15 G); each equals its `aa;` twin byte for byte, and
`census.py` grades it against the base's twin through a `twin` cause line, every budget unchanged. Against those twins: +0.94%,
+1.21% (D570's pad walk, cause line) and +0.15%; bash `aa; pdd` +0.118% (display-core +0.077%, D573 +0.017%, D570 the rest),
pumasim `aa; pdd` +1.968% (D570's line). DecBench on 2,621 functions against ea2f6d6a2: 106 move, 13 by D473 and D474 (switches 132 to
147, 14 `r2sleigh_rotl64` calls in 2 functions) and 93 by D579's refusal words in gap comments (243 lines); loads and stores, residual sites,
obligations, floors 836, `<< 32` 24 and refused 0 unchanged. 62 of 62 goldens without `aa` equal their `aa;` answers. Golden
regressions stay 10; the moved tests are judged moves (round 14 rows above). The suite passes 3,705 tests (8 ignored); D490 judges 155
more `axt` calls in pads radare2 skips (D570) and blesses elf radare2-only `axt` 361 to 237; certification invents 0, void_soundness
finds 0 false voids, `census.py time` and `count` pass against the twins.

Round 15's exit, on rebuild-design-15 from rebuild-design-14 4c6d6e775 (four chains merged in the ruling's order: cost-closure,
call-facts, names-strings, listing): D590 reads a handed constant off the walk's own lift, so no body is sealed for it, and cold
0pack and pumasim's `aa;` cost about 27% less; D588 shares held dependency lists, so the 50-function pumasim session
peaks at 706 MB where it peaked at 3,749 MB (Mac), still over the ruling's 549 MB (D612 next); D592 states each call's own premises;
D582 explains a note in `ao`, `pdfj` and `pd?`; D569, D565, D566 and D568 give `pdf` radare2's colours, flow lanes and header and
`pdd` its rails, plain `pdd` byte-identical; D574 spells one name everywhere and demangles as `c++filt` does; D571 states moved
strings as unknowns; D572 reads `.gnu_debugdata`. D589 stopped on the format fold, D586 and D591 are measured, D570's +1.97% is
recorded, not cut. Against 4c6d6e775 (contabo `instructions:u`, median of 3): cold pumasim `pdd @ 0x23fdf0` 147.63 to 127.86 G
(-13.39%), cold 0pack `pdd @ 0x62ecf0` 105.20 to 77.25 G (-26.58%), bash `aa; pdd @ 0x2e630` -0.76%, pumasim `aa; pdd @ 0x3b6b20`
-27.35%, bash cold `pdf @ 0x1e1d0` -0.24% (peak RSS +5.8 MiB, the header's reads); each cold answer equals its `aa;` twin; the four
`pdd` outputs equal the base. DecBench on 2,621 functions: 0 moved. Scan growth 1.998 to 2.003 on six scaling dimensions (`rmw_round_trips` Ir 2.375 held in `OPEN`, D457). Goldens: 14 lines re-blessed on the merged tree, judged
(round 15 row above); regressions stay 10. The merged tree's 25 structure rises were paid at their owners (c387b15c6). The suite
passes 3,786 tests (8 ignored); equivalence holds 828 records on both arches; D490 0 unjudged; certification invents 0 (127 calls graded on
contabo, 109 on CI); void_soundness renders 0 of 1,858 read results void; `census.py time` and `stats` pass; the history gate moves 0 of 9; the refuter replays 11, 0 refuted. Source-gold stays red on D610's `combined` parameter 0.

Round 16's exit, on rebuild-design-16 from master 768391be5 (four chains merged in the ruling's order: cost-index, flow,
surface-sweep, render): D612 keeps the reference index as columns, so the 50-function pumasim session peaks at 460 MB where it
peaked at 708 MB (Mac), 1.19 times one cold request, and D588's gate (549 MB) is met; D589 lifts each body once
(`site_fates_relifted` 0 on every row); D598 states the pad entry state (parts 1 and 2); D619, D622 and D566 state unresolved
transfers, unheld gaps and the `*` result line; D621 and D620 type the proof clauses and wrap on a terminal; D582, D575, D624,
D577 and D576 part 3 close the sweep's verbs; 22 judged entries are deliberate. The exit paid 9 structure rises at their owners
and fixed one Codex finding: a deposited row that moves now moves its owner's answer (`query/db.rs`). Against 768391be5
(contabo `instructions:u`, median of 3): cold pumasim `pdd @ 0x23fdf0` 128.00 to 121.78 G (-4.87%), cold 0pack `pdd @ 0x62ecf0`
77.29 to 75.25 G (-2.64%), bash `aa; pdd @ 0x2e630` -1.99%, pumasim `aa; pdd @ 0x3b6b20` -0.53%, bash cold `pdf @ 0x1e1d0` -2.36%
(16 lines move: D619's count, D622's gaps); peak RSS +5, +11 and +4 MiB on the three cold rows (flow's `LaneFlows` rows and the
closed world D598 decides on unwinding images); each cold answer equals its `aa;` twin. DecBench on 2,621 functions: 0 moved.
104 of 105 goldens without `aa` equal their `aa;` answers (the other is D636's BROKEN golden). The suite passes 3,843 tests
(10 ignored); equivalence holds 828 records on both arches; D490 0 unjudged; certification invents 0 (127 calls on contabo,
109 on CI); void_soundness renders 0 of 1,858 read results void; history gate 0 of 9 moved; scan growth 1.998 to 2.003
(`rmw_round_trips` Ir 2.373 held in `OPEN`, D457); the refuter replays 11, 0 refuted; `frame_agree.py` 0 of 582 (D633 next).

Round 17's exit, on rebuild-design-17 from rebuild-design-16 eb327af9a (four chains merged in the ruling's order: walk-index,
stubs-frame-pads, render-rest, classes): D470 spells each r2ssa local class as one symbol where the finished text satisfies
Chaitin's condition, so DecBench's carrier locals fall 77,428 to 61,682 (on the classes head) and 1,229 of 2,621 functions move with 0 equivalence
verdict moves; D636 names x86-64 lazy stubs no section states (the five damaged crackmes list the intact crackme's 16 functions);
D633 lists each `afv` slot by its fate (`frame_agree.py` 579 of 582 agree, `pdd-only` 3 for D647, 0 of 137 `pdd reads` names
wrong on the merged head); D620 leaves no laid line over 160 cells on the four pinned fixtures; D650 raises DecBench's
switches 147 to 159. D604 was reverted at the exit: its narrowing on `x` for `x & x` breaks the value solve's bound on 3
more pumasim bodies, and `sym.process_display_basi` 0x52dd60 loses its 17-entry table (135 to 123 blocks). The exit paid D470's ten structure rises at their owners (6648dba6a) and fixed
one Codex finding: D636's linkage is the runs its stubs and resolver decode, not one range across code between them (ce498541f).
Against eb327af9a (contabo `instructions:u`, median of 3): cold pumasim `pdd @ 0x23fdf0` 121.757 to 121.831 G (+0.06%), cold
0pack `pdd @ 0x62ecf0` 75.235 to 75.281 G (+0.06%), bash `aa; pdd @ 0x2e630` +0.01%, pumasim `aa; pdd @ 0x3b6b20` -0.03%, bash
cold `pdf @ 0x1e1d0` 58.673 to 58.771 G (+0.17%; D470 +0.121%, D633/D636 +0.056%, one `cost_causes.txt` line); peak RSS flat
(349, 266, 93, 215, 166 MiB); each cold answer equals its `aa;` twin; the Mac 50-function session peaks at 473 MB (gate 549;
Mac peak RSS moves by up to 36 MB between two copies of one binary, so contabo's is the RSS row).
105 of 105 goldens without `aa` equal their `aa;` answers. The suite passes 3,863 tests (9 ignored);
equivalence holds 828 records on x86-64 (744 equal, 0 verdict moves on contabo) and both arches on CI; D490 0 unjudged;
certification invents 0 (127 calls); void_soundness renders 0 of 1,858 read results void; history gate 0 of 9 moved; scan
growth 1.998 to 2.003 (`rmw_round_trips` Ir 2.373 held in `OPEN`, D457); the refuter replays 11, 0 refuted.

Round 18's exit, on rebuild-design-18 from master bd8d52ce4 (five chains merged in the ruling's order: gate-objects,
surface-pads, prototypes, frame-objects, places-records). DecBench (2,621 functions, `scripts/memory_sites.py`): body loads
34,819 to 34,664, body stores 20,361 to 20,339, residual sites 7,282 to 7,167, typed address sites 4,721 to 21,359, lvalue sites
0 to 177; 548 functions move a counter. 966 of the typed sites are in the 12 functions D546 and D661 move: D661 gives bzip2 O2 0x8d80
its formals and D643 then lays out `struct fcn_8d80_arg0` (862 sites). `extern_agree.py` on DecBench: 443 of 6,323 pairs
differ at the base, 346 of 6,319 here; callees declared two ways 13 to 11; `declaration-disagrees` 30. Exit fixes: D661's
proof test takes D644's laid-out triple; the structure rises (too_many_lines +2, cognitive_complexity +2, excessive_nesting
+11, 4 comment runs) paid at their owners, and r2types' private Tarjan replaced by r2ssa's `Condensation`; DecBench
byte-identical before and after (2,621 of 2,621). Against bd8d52ce4 (contabo `instructions:u`, median of 3): cold pumasim
`pdd @ 0x23fdf0` -0.007%, cold 0pack `pdd @ 0x62ecf0` 75.281 to 75.483 G (+0.268%, D648 and D643), bash `aa; pdd @ 0x2e630`
+0.191% and pumasim `aa; pdd @ 0x3b6b20` +0.213% (D643's record solve, D546/D661), bash cold `pdf @ 0x1e1d0` -0.145%; three
`cost_causes.txt` lines; peak RSS 347, 268, 93, 214, 162 MiB. Mac 50-function session 19.55 s both, 451.5 to 438.6 MB (gate
549). The suite passes 3,896 tests (9 ignored); 103 of 105 goldens without `aa` equal their `aa;` answers (the two `call_line`
entries, as at the base); certification invents 0 (85 calls graded); void_soundness 0 of 1,858; history gate 0 of 9; frame
agreement 579 of 582; the refuter replays 11, 0 refuted; D490 0 unjudged (radare2 6.2.4, elf, mach0 and pe; 0pack `axt` radare2-only 16 to 0 after D648, `i` agree 192
to 206 after D663); equivalence holds 828 records on x86-64 (744 equal, 0 status and 0 definition moves on contabo).

#### Next rounds, from the rulings

1. D211 to its gate of at most 5. After round 9, 19 functions stay; D372's stated half is the next owner.
   D451 with `program/view.rs` and `tests/engine/native.rs` in its file list, then D447 (8 X records back); `seal-once` (D442) on rebuild-design-9.
2. D413's item C2, then C3 (a tail callee that overwrites RAX). Entry: a composed fixpoint dry run over at least 2 functions and 6 sites, cold within 2%.
3. D376's cold ask. Entry: the cold write-blocking reach on pumasim `0x23fdf0` and 0pack `0x62ecf0`, and a lift-grade write cost.
4. D378's kinds V, I and F. V needs D429 costed; I needs a cited premise for indirect callees (psABI line 410 exempts local functions).
5. D414 stays held until a build grade fits D23's 2%.
6. Cost: D442's open part and D443 (D422's index built), then D367, D374, D419, D420, D344, D285's (2) and (3), D375. D424 needs a ruling before D354's gate can close.
7. Witnesses: D425, D433's citation check, D350's upstream declaration, D421's one folder.
8. D415's gates; D418 after D413 and the build key.
9. Then the open rows and items by owner above, the lift and container first.

#### Order after round 9 (2026-11-16)

The core is ready for output work on the call boundary and control flow (certification 0 invented, 0 false voids; every scaling dimension linear). Two core items gate readability:

1. D211 stops at its proven-irreducible set; see Open questions.
2. Names are hints (non-negotiable 6), after the radare2 root-cause audit: D475, D477 and D480 to D489 delete the name-keyed rules, and one Dylint rejects a symbol-name comparison in r2ssa, r2types, r2engine and r2dec so the class cannot return. Hack ledger rows 5 and 6.
3. Prototypes: **P7** with D350 (one declaration per callee) and D476 (the preserved-register set cited, the cspec's `unaffected` list no longer proof).
4. D490: the differential gate grades analysis verbs (`afl`, `afb`, `afi`, `afv`, `axt`) against radare2, so each radare2 root-cause class has a measured answer.
   Then D467: a run-based refuter grades rendered functions against the binary (user order, 2026-11-16).
5. Core: **P4** (one frame model; `frame_agree.py` reads 0 of 582) and **F2**.2 (byte-granular liveness).
6. Output: **SD**, D471 (after its ruling), D470, D473, D474, then **D**.
7. The open radare2 classes: **LF** (lift once) and **P8** (strings).
8. D466: library signatures and constant identity, as hints with confidence; then D468's typed loss questions and D463's truth gate (user order, 2026-11-16).

The architecture stands: the audit found no layer to rewrite, and 6 of radare2's 12 root-cause classes are removed at their owner. The order changes because the repeats are correctness defects, and correctness comes before readability.

The blind rating audit at rebuild-design-8 (30 functions against source, Ghidra 12.1.4 and kuna on 4) scored 6.3 of 10: correctness 8.8, readability 3.5, types 6.2; Ghidra and kuna 7.1 on their 4. Frame slots left as `frame + N` cost the most (10 functions), so **P4** goes before **SD**. P4, P7 with D350, D75 and **SD** reach about 6.9; D470 and D471 about 7.2. D473 and D474 lift the readability ceiling past that.

#### Hack ledger, closed rows

| # | Hack | State | Rows |
|---|------|-------|------|
| 3 | 5 uncited noreturn rows stay bounds, so callers name no exit | closed at rebuild-design-11: 3 rows cited (glibc 2.39 `bits/setjmp2.h`, GCC 13.2 `unwind-cxx.h`, Apple Libc `stack_protector.c`), `xalloc_die` (gnulib's) deleted; an uncited table states no noreturn (D485) and `NeverProof::Uncited` is gone (D461) | D406, D485, D461 |
| 4 | The six default-deny violations of the call-boundary ruling, section 2 | closed | D276, D264 (twice), D265, D240, D252, each with its test |
| 6 | Names decided facts in 12 places (radare2 root-cause audit, 2026-11-16, and D459). Closed at rebuild-design-10: syscall noreturn by `exit` (D475, deleted), `runtime.morestack` by name (D486), arity by `argN` (D480), type authority by word lists (D481), placeholder types by prefix (D482), stack-owner names by prefix (D483), callee identity by normalised name (D484, D488), relocation slots by `reloc.` (D489). Closed at rebuild-design-11: a lane by its `tmp:lane:` spelling (D477, its cost row falls 1.1% to 3.2%), an uncited noreturn row closing a fallthrough (D406, D485, D461), temporary, constant and memory by prefix and callee class by `ram:`/`const:` (D459) | closed at round 12: the first type binding wins (D487, the library graph's quotient); a name's text read only where an item states why, Dylint `name_decides_fact` at deny over r2engine, r2ssa, r2types and r2dec (D460, D492) | D487, D460, D492 |

#### Judged golden moves

These records differ from master and are correct; they are not regressions. Judged 2026-11-15 from the round-8 trace, each bisected to its bless commit.

| Records | Kind | Why the new output is right | Commit |
|---------|------|-----------------------------|--------|
| branchy 0x401764 `main`; hashes O2 and stripped 0x401050 `main`; rv_O0g_stripped 0x1549, rv_O2 0x10c0 `main` | P | D227's closed-world decision rests on `UbFreeSource`; the proof line now names it, master's omitted it | e508c86bb |
| syscalls_static_O2 0x401050 | G | D440's integer lane states a proven result master did not | 7d5ba5984 |
| `register_tm_clones` in branchy 0x4010e0, frame_pointer_locals 0x10a0, hashes O2 0x4012b0, rv_O0g 0x1120, rv_O2 0x12e0, shapes 0x401100, two_units 0x10c0 | G | D445: `frame_dummy` tails to it and its only way in is the loader's `.init_array` call, whose glibc row reads no result (`dl-init.c` `call_init`, `r2abi::loader_call`); C identical, the proof line adds "no call reads the integer result register" | c14a75b3a |
| cmd `member_calls` | G | D359 names the DWARF member call master printed bare | e508c86bb |
| 104 tests, 590 lines: `tests/db/census` 95 (branchy_gcc_x64_O0 5, float_compares_zig_aarch64_O2g 1, float_compares_zig_x86_64_O2g 2, float_moves_zig_x86_64_O2g 1, float_returns_zig_aarch64_O2g 1, float_returns_zig_x86_64_O2g 3, hashes_gcc_x64_O2 14, hashes_gcc_x64_O2_stripped 14, loop_exits_gcc_x64_O2 2, manual_limits_O0 7, manual_limits_O2 7, rv_O0g 6, rv_O0g_stripped 5, rv_O2 10, shapes_gcc_x64_O0 16, two_units_O0g 1), `tests/db/cmd` 9 (atomics 1, member_calls 5, noreturn_guards 1, structure 1, tiers 1) | P | constant shift guard folded, D540: each moved line equals its parent with the guard folded or `>> 0U` removed under `CExpr::cast`'s collapse rules (strip-and-compare, 0 unexplained); `compile_check.py` passes on the 22 fixtures | e70cdf19b |
| 7 tests: census `code_pointer_table_O0` 0x100000420, `rv_O0g` and `rv_O0g_stripped` 0x1521, `shapes_gcc_x64_O0` 0x4020d9; cmd `listing` (aarch64 function listing), `member_calls` (2) | P, G | D471: five add the proof line's frame-isolation clause alone; `_table_dispatch`'s loop counter at `[sp + 4]`, which no address exposes, is promoted past `table[i]()`'s indirect call, so the loop prints `while (3 > stack_m76_1)` and the listing states the counter's ranges and 4 trips | b22bd05e2 |
| 5 tests: cmd `listing` (aarch64 function listing), `refusals` (riscv64), `structure` (2), `tiers` (fnv1a32 C) | P, G | D573: each ran without `aa` and now prints the closed answer; each equals the parent's `aa; X` byte for byte (56 of 56 such goldens), with `closed-world` on the proof line | D573 |
| cmd `relocatable` (relocatable object listing) | P | D584: the `ret` at 0x0800005e states `result unproven (rax, Written)`, what `afi` states of the function; it printed `returns rax (certified)` against an unproven result | D584 |
| 6 tests, 37 lines: cmd `listing` (what the engine proved, siphash24 cases, aarch64 function listing, thumb after a backward blx; 31 note lines), `relocatable` (relocatable object listing, 5), `refusals` (riscv64 `afi` result row, 1) | S | D567, D579: each note keeps its fact and changes only its spelling or gains a mark: the basis word moves behind `e asm.proof` (`(certified)` 36 to 0 in these goldens), a mark cell after `;` states the standing (`~` solved, `*` a premise, `!` a refusal), a refused call gains its reason in r2ssa's words (`! args: no arity is stated, only the registers written before it`; `! args of sym.imp.ext: the import has no declaration to state its arguments`, the callee named where no operand names it), `Holds` reads `in file`, `Loaded` reads `=value after relocation`, a call states its arguments once, the `afi` result reads `result: unproven ; ! a0, Written`. No line loses a fact | D567 |
| 8 tests, 112 lines: census `hashes_gcc_x64_O2` and `hashes_gcc_x64_O2_stripped` 0x401680, 0x401750, 0x4018b0, 0x401b50 | G | D473: 60 shift pairs per file over one value with counts k and w - k print as `r2sleigh_rotl32`/`r2sleigh_rotl64(x, k)`, rule `shift.rotate` proven by Z3 and against `r2il::eval`; each line equals its parent under the identity, statements unchanged, the pddj units compile | rd14-output-2 D473 |
| 3 tests: census `hashes_gcc_x64_O2` and `hashes_gcc_x64_O2_stripped` 0x401680, `manual_limits_O2` 0x1000005dc | G | D474: an else-if chain of 3 equality tests of one variable against distinct proven constants prints as `switch` with the arms in test order; statements, labels and depth unchanged; the proof line's statement count moves by the `if`s folded and the `break`s added (44 to 45, 17 to 16) | rd14-output-2 D474 |
| DecBench 12 functions (not goldens): zlib example, example64, libz, minigzip, minigzip64 O2 0x44b0/0x6240/0x7120, O2-noinline 0x49a0/0x6520/0x7430; libz O2 0x9be0, O2-noinline 0x9920 | G | D650: the literal side of each `cmp eax, imm` is a proven constant again, so D474 prints `switch` with cases 69, 73, 91, 103 (or 2, 3, 1) in test order, read against the `cmp`/`je` runs at 0x4bf0, 0x6980, 0x7860, 0x50a8, 0x6c28, 0x7b38, 0x9f54, 0x9c64; arms equal up to indentation, the last `!=` arm becomes `default` | rd17-render-rest D650 |
| 10 tests, 29 lines, re-blessed on the merged round 14 tree: cmd `landing_pads` (5 tests, 10 lines), `listing` (what the engine proved, siphash24 cases, aarch64 function listing; 10 lines), `refusals` (riscv64, 2), `relocatable` (1) | S, P | Each chain blessed its goldens on its own parent; the merge composes their classes and adds no fact. `landing_pads` (cxx, written cold before D573 and D567): the `afi` result row, call notes and `axt` coverage line take D567's spelling, calls to `_Z5riskyi` and `_ZN5GuardD1Ev` take D579's `*` (D592's per-call over-mark), `__stack_chk_fail` reads `^ () ; ^ noreturn` (its declared row), the `ret` reads `! result unproven (rax, Written)` (D584, `afi` says the same), and `pdd` declares `r2sleigh_word_u32 _Z5riskyi` where it printed `r2sleigh_result_u32`: `guarded` reads `risky`'s eax at 0x132a, a positive caller read the closed answer states (D573). `listing`: the `ret` notes take the result's own confidence (`.`, carrier-width, as `afi`), and the loop and induction notes of fnv1a32 and siphash take `*` from the function's recorded `closed-world` premise (D579 carries a function's premises on every certificate note; D592 owns the per-fact set). `refusals` riscv64 and `relocatable`: D573's closed `afi` (`r2sleigh_word_u64`, no unproven row) and D584's `!` with D567's spelling | rebuild-design-14 |
| 75 tests: census 70 (branchy_gcc_x64_O0 7, code_pointer_table_O0 2, hashes_gcc_x64_O2 6, hashes_gcc_x64_O2_stripped 6, manual_limits_O0 8, manual_limits_O2 8, rv_O0g_stripped 6, rv_O2 6, shapes_gcc_x64_O0 21), cmd 5 (`landing_pads` 1, `listing` 2, `refusals` 1, `structure` 1) | U | D610: a closed-world read result's decided word becomes the same value carried through `r2sleigh_carrier_uN`, its header `r2sleigh_result_uN` and the cause named (proof lines: `PointerWide` 27, `WidthUnbounded` 22, `WidthBetween` 16; the `ret` note and `afi` row follow); the word claimed a width or a kind no evidence pins (source-gold: `used_c`'s callers truncate a `long`, `pearson`'s body widens a `uint8_t`, `argv_at` returns a pointer). Every moved line normalises to its parent; 0 other lines | 1fb4bdb89 |
| 4 tests, 7 lines: cmd `listing` (what the engine proved, siphash24 cases; 4 lines), `landing_pads` (2), `relocatable` (1) | P | D592, class "a premise mark leaves a note whose fact rests on no premise": each line differs from its parent only in the mark cell, `*` to space. The loop and induction notes of fnv1a32 and siphash24 rest on no closed fact (the closed result's premises are the result's, witness `call_premises.rs`); `_ZN5GuardD1Ev`'s call and setter and `sym.g`'s call map onto a callee whose alone read states the same parameter list exactly | D592 |
| 1 test: cmd `opcodes` ("AArch64: writeback": `ao` gains a `notes:` block) | S | D582, class "notes block appended": no earlier line moves; each note is the one `pdf` prints on that line, with its basis, grade and premises | D582 |
| 3 tests, 3 lines: cmd `opcodes` (`aoj` a register written before read, ARM BE8 `aoj 1 @ 0x10218`, an invalid byte) | S | D582 round 16, class "`aoj` gains `notes`": each object adds `"notes":[]` between `mnemonic` and `opcode`, no other byte moves; `pd 1` prints no note on those lines | D582 |
| 3 tests, 5 lines: cmd `landing_pads` (the handler's call is referenced 1, the pads of guarded 1, pdf lists the pads 3) | N2 | D574: a mangled name in an operand, an `axt` owner or the `afi` `name:` row is shown as GNU `c++filt` prints it (`sym._Z5riskyi` to `risky(int)`, `sym._ZN5GuardD1Ev` to `Guard::~Guard()`, `sym._Z7guardedi` to `guarded(int)`); the same symbol, Stated; `e asm.demangle=false` prints each line as its parent. N1 (`fcn.<hex>` to `fcn.%08x`): 0 golden lines | D574 |
| 10 tests, 330 lines: cmd `listing` (what the engine proved, siphash24 cases, aarch64 function listing, thumb after a backward blx), `landing_pads` (5), `relocatable` (1) | R, C | D565: class R, cells 0 to 11 of a `pdf` row take the rail and flow lanes (290 lines); class C, the first `;` moves to `asm.cmt.col` 71 (1 line, `pd`); both (39 lines). `listing_witness.py` (S/designs/round15): each moved line, cells 0 to 11 blanked and the spaces before its first `;` collapsed, equals its parent; 0 differ, 0 lines added or lost | rd15-listing D565 |
| 5 tests, 83 lines: cmd `listing` (what the engine proved, siphash24 cases, aarch64 function listing), `landing_pads` (2), `relocatable` (1) | H, A, R | D566: class H, 35 header, span and gap rows added above or between unmoved lines; class A, `afi`'s `args:` row gains `; ~ at least 1 args` where the interface states a floor (1); class R, 47 lines of `guarded` take the pad's `jmp 0x133c` arrow (D565's edges reach any listed line, a correction blessed here). `listing_witness.py`: 0 differ. Base to head (4c6d6e775, the 4 files): R 290, C 1, R+C 39, H 27, A 1, 0 differ; new tests `ascii flow lanes`, `no flow lanes`, `header of an unproven result` and `tests/db/cmd/rails` | rd15-listing D566 |
| 3 tests, 14 lines, re-blessed on the merged round 15 tree: cmd `landing_pads` (pdf and afi of guarded, axt; 7 lines), `listing` (what the engine proved, siphash24 cases, fnv1a32; 6), `relocatable` (1) | P, N2 | Each chain blessed its goldens on its own parent; the merge composes D592's class (the mark cell `*` to space on the loop, induction and call notes whose fact rests on no premise: 9 lines) with D574's (a mangled name shown as `c++filt` prints it: `risky(int)`, `Guard::~Guard()`, `guarded(int)` in `afi` and `axt`: 5 lines, the call at 0x1337 in both classes) and the exit's one wiring call, the `pdf` header naming its function by `NameDb::function` under `asm.demangle` (`┌ 279: guarded(int) (arg0, ?);`: 1 line). Every moved line differs from listing's blessed line in those cells only; 0 header result lines moved (D610's lines were already in each chain's parent) | rebuild-design-15 |
| 4 tests, 10 lines: census `hashes_gcc_x64_O2` and `hashes_gcc_x64_O2_stripped` 0x401050 (`main`'s declaration of `combined` and its call), 0x401b50 (`combined`'s header and proof line) | U | D610 parameters: `combined` hands its first parameter whole to four callees, and `murmur3_32` reads it at more than one width, so the word that claimed an integer becomes `r2sleigh_unproven_u64` with `parameter 0 is unproven (PointeeWidths)`; the body and every call are unchanged | D610 parameters |
| 10 tests, 11 lines: cmd `listing` (7: hashes fnv1a32, crc32_bitwise, siphash24 `5 indirect transfers unresolved` x6, aarch64 function listing `1 indirect transfer unresolved`), `landing_pads` (3: x86-64 `guarded` header `12`, `axt` coverage 9 to 12, AArch64 coverage 11 to 12), `relocatable` (1: the `?` line leaves) | H | D619, class "D619 header count": the survey counts every opaque call and unresolved dispatch, so `indirect transfers unread` becomes the count and `axt` reads the same number (sealed-slot calls now counted, default-deny); `relocated.elf` holds two direct calls and no indirect transfer, so its list is complete | rd16-cost-index D619 |
| 3 tests, 4 lines: cmd `listing` (fnv1a32 0x40135d x3, siphash24 0x401987) | H | D622, class "D622 gap kind": alignment padding no walked body holds reads `;-- ? N bytes in no block` | rd16-cost-index D622 |
| 3 tests, 4 lines: cmd `listing` (fnv1a32 x3, crc32_bitwise x1) | H | D566, class "D566 * result line": `│ ; * result rests on closed-world`, what `afi`'s `result: proven` row states | rd16-cost-index D566 |
| 2 tests, 9 lines: cmd `posture` ("a section table past the file's end": 8 `afl` rows added, 2 changed; "a refused section table still reaches main through __libc_start_main" leaves BROKEN) | G | D636, class "D636 own stub": the stub 0x400578 is named `sym.imp.__libc_start_main` from its slot, its five neighbours are listed, and `main`, `__libc_csu_init`, `__libc_csu_fini` are read from its call; the listing equals the intact crackme's, entry0 ends at its `hlt` (41 bytes, 1 block) | rd17-stubs-frame-pads D636 |
| 61 tests, 393 lines added and 820 removed: census 56 (branchy_gcc_x64_O0 2, float_returns_zig_aarch64_O2g 1, float_returns_zig_x86_64_O2g 1, frame_pointer_locals_clang_O0g 1, hashes_gcc_x64_O2 14, hashes_gcc_x64_O2_stripped 14, loop_exits_gcc_x64_O2 1, manual_limits_O2 6, rv_O0g 1, rv_O0g_stripped 1, rv_O2 9, shapes_gcc_x64_O0 4, two_units_O0g 1), cmd 5 (`atomics` 1, `rails` 1, `structure` 2, `tiers` 1) | L | D470, four line classes, each line the traced renaming map explains: "member spelled as its class symbol" (709 lines, plus 182 declarations no text names), "self copy deleted" (205 `L = L;`; 61 proof lines' `statements rendered` fall by them, obligations equal), "loop rotated after its copies left" (60 lines, e.g. hashes `fnv1a64` and `murmur3_32` to `do ... while`), "arm emptied by its deleted copies" (15 `if (c) { } else { S }` arms, a form the base already prints 24 times). Each join satisfies the text certificate's hypothesis; equivalence decides the semantics | rd17-classes D470 |
| 1 test, 1 line: cmd `posture` ("shared object": `static   false` removed) | S | D663, class "static unstated": arm_plt_lld_be8.so holds `PT_DYNAMIC` and states no `PT_INTERP`, `DT_NEEDED`, `DT_SONAME` or `DF_1_PIE` (its 10 dynamic tags read by hand), so nothing the container states answers `static` and `i` prints no row | D663 |
| DecBench 548 functions (not goldens): 11 D653 (`optind`, `optarg` lvalues), 12 D546/D661 (formals at their homes; find O2 0x7e50 and 0x14700 gain a residual where a callee's declared argument reaches no value), 525 D643/D644 (typed member addresses) | G, U | each typed address is a member a solved record states at that offset, each lvalue the loader's copy, the glibc row and the size agree on; a call whose declared argument nothing reaches is a residual, never a guessed argument; read against `pd`: bzip2 O2 0x8d80 (`[rdi + 0x6c]` is `&arg0->f_6c`), grep O2 0x5050, diff O2 0x6d60, find O2 0x7e50 | round 18 exit |

The regression count is 18 at rebuild-design-7: 8 X, 5 X with C, 3 I, 1 V, and shapes 0x402206 `main`, whose proof line is a P move but whose C waits on V, I, E and O (D378). In each, master printed C resting on a call it could not bound, so the move is sound, but the fact that restores master's output is owed. At rebuild-design-8 it stays 18: D448 settles the C part of the 5 X with C, so 13 X, 3 I, 1 V and shapes `main`; D447 owes the 13 X. At rebuild-design-10 it is 10: D447 returns 8 X records to master (branchy 0x401120, hashes O2 and stripped 0x4012f0, shapes 0x401140, zig aarch64 `float_calls` 0x10105a0, `float_compares` 0x10105cc, `float_moves` 0x1010520, `float_returns` 0x1010630), leaving 5 X (D453's, `Slid` images), 3 I, 1 V and shapes `main`.

#### Renumbered rows

| Fact | Old | New | Where |
|------|-----|-----|-------|
| rd3-exit: a three-member forwarding cycle | D379 | D408 | 42778c52e; D379 is rd4-never's walk-only `noreturn` |
| rd3-exit: a variadic call's tail count bounds its stack writes | D380 | D409 | 42778c52e; D380 is rd4-never's `afi` spelling |
| D226's incremental builds | D282 to D285 | D286 to D289 | commits 3b5568d3e and a94cb0845 keep the old numbers |
| S25's cold cost | D285, then D340 | D344 | D340 is #378's unproven-return row |

No reference in `crates/`, `tests/`, `doc/` or `scripts/` uses an old number in its old meaning.

#### Audit rows by item

Every row of the [audit](reviews/2026-10-end-to-end-audit.md) has one owning item.

| Item | Audit rows |
|------|------------|
| H | W53 |
| I | W1, W5, W31, W33, W34, W35, W37, W38, W39, M1, M4, M5, M6, M7, M8, M18, P12, P14, P28 |
| VC | W15, W16, W17, W18, W19, W21, M15, T7, B1, B2, B3, B4, P13, P23 |
| LS | W2, W3, W20, W22, W23, W25, W26, M2, M13 |
| M | audit D8 |
| LF | P18, P24 |
| L | audit D9, B5 |
| K | audit section 5.4's budgets |
| B | W13, audit D7 |
| P5 | M14 |
| LX | P2, P3, P4, P5, P6, P19, P20, P21, P22, P25, P29, P30, audit D11, audit D15 |
| MM | P31 |
| Q | P7, P8, P9, P10, P11, P15, P16, P17 |
| FS | W4, W6, W29, W30, W40, W41, W42, W45, audit D1, audit D2, audit D6, M12 |
| D | W44 |
| RF | W43, W63, audit D4, audit D14 |
| SM | P1 |
| P7 | W7, W8, W9, W10, W11, W12, W14, W24, M3, M16, audit D3, audit D10 |
| P4 | W48, audit D5 |
| T | W46, W47, W49, W50 |
| P8 | W32, M17 |
| P11 | W27, W28, W36 |
| SD | audit D13 |
| S1 | M9 |
| S2 | W60, M10, M11 |
| S3 | W52, W61, M20 |
| V7 | W54, W55, W56, W57, W58, W59, W62, M19, P32 |
| CL | W51, M21, T13 |
| GT | T1, T2, T3, T4, T5, T6, T8, T10, T12, T14, T19, T20, T21, T23 |
| G0 | T9, T11, T15, T16, T17, T18, T22 |
| BD | B6, B7, B8, B9, B10 |
| PF | P26, P27 |
| Hygiene | M22, audit D12, audit D16 |

#### Upstream radare2, merged and closed

Merged 2026-10-15: #26965, #26970, #26984, #26985, #26986, #26988, #26991, #26995, #26996, #26997.
Closed unmerged: `aea` on unmapped memory (#26987), arm64 `mrs`/`msr` `tpidr_el0` (#26994). Issue #26983 (BE8 code byte order) is closed.

#### Open questions, as they stood


- AGENTS.md's Validation Bar still names the `rebuild` exemption (D27), which ended when `rebuild` merged as #142.
- Decided 2026-11-16 (user): D211's gate reads as the irreducible set. It passes when every remaining function carries a proof of irreducibility or names a premise row; the count target 5 is retired.
- Decided 2026-11-16 (user): D471's frame isolation is a default premise. A callee writes the caller's frame only through pointers the caller passed; the gates at `native.rs:6708` and `:6770` change to read the premise.
- Decided 2026-11-16 (user): no guess mode. `pdd` stays proof-only; readability rises only through proven facts (P4, D470, SD, D473). D465 and D469 are not added; D468 states questions and reads no answer.
- Item rows' open clauses (I, P4, P7, SD, T) and unknown-shaped clauses (D158 `elf_stripped`, D76 chain4500) are not yet checked against code.
Next free row: D491 (D459 to D462 from the round 10 ruling, D462 reserved and unclaimed; D463, D464, D466 to D468 added at the round 10 exit; D465 and D469 unused; D470 to D490 taken earlier). Unused: D292 to D304 and D334 to D337. D291 was minted in this rewrite for 71afcd35d.
