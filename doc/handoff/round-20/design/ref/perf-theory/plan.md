# r2sleigh performance plan from first principles (2026-12-11)

Synthesis of five measured models and three design angles, each checked by two verifiers; files are under `/home/aviuser/r2sleigh-survey/perf-theory/`. Counts are `instructions:u` at W = 1 (0pack 55.3 G, pumasim 142.4 G, vim 173.2 G). Wall figures after a change are **model results, not runs**, unless marked measured.

**Headline.** The engine is instruction-bound, not memory-bound (IPC 1.7–2.0, L3 stalls 6–9%). A cold request costs 3–6x a lift-once, SSA-once bound and gets 1.3–4x from 88 cores. Four terms carry it: callees prepared that the answer never needed (vim), every instruction lifted 2–3 times (all), body work on the one database thread (pumasim, session), and a quadratic closure walk in r2rewrite (0pack).

## 1. Cost equation and lower bound

`C(req) = C0 + s·I_P + κ·ΣN_cl + μ·R + (τ+ρ)·N_f` — I_P program instructions, ΣN_cl closure-callee instructions, R instructions relifted after the survey, N_f target instructions. Fit: ±3.5% on 12 of 13 cold requests, +7.8% on the 13th (`cost-equation.md`).

| Term | Fitted (instr per machine instr) | Bound | Ratio | Why |
|---|---|---|---|---|
| C0 startup | 0.60–0.95 G flat | — | — | 84% `.sla` decode, once per process |
| s survey | 36.6k–62.7k | 28.8k | 2.2x (vim) | table constructions |
| κ closure callee | 673k (823k on vim) | 108k | 7.7x | decompile-grade preparation, 2.4 relifts |
| μ relift | 55k | 0 | — | lifts per instruction 1.03–3.3; 6 on straight-line code |
| τ target | 1.20M | 136k | 8.8x | built twice; each pass costs 7–10 linear passes per op |
| ρ render | 0.18M (0.6M on chains) | 12–28k | 6–50x | superlinear on dependency chains |
| whole straight-line request | 2,612k | 239k | 10.9x | |

Whole request against the bound: vim 5.1–6.4x, bash `0x84fa0` 5.9x, pumasim 3.2x, 0pack 2.9x, survey-dominated cases 1.4–1.7x. Recomputed facts alone are 9–35% of a request (`redundancy.md`).

## 2. Work and span

W = total work, S = dataflow span, r = W/T1. Brent: `max(W/p, S) ≤ T_p ≤ (W−S)/p + S`. The survey's "1.8–5x" is cores used, not speedup.

| Case | T1 (s) | W/S | Brent T88 (s) | Measured T88 (s) | Measured speedup | Bound today |
|---|---|---|---|---|---|---|
| vim | 35.8 | 7.61 | ≤ 5.12 | 9.02 | 4.01x | serial gathers (`Walked`, `RegisterEffects`) on the database thread: 3.19 s |
| pumasim | 33.5 | 5.84 | ≤ 6.11 | 21.79 | 1.54x | serial result-owner closure: 15.11 s |
| 0pack | 10.3 | 1.73 | ≤ 6.06 | 7.69 | 1.34x | one serial target grain; contention costs 1.56 s |

Committer saturation (`design-systems.md` Theorem 1): with serial work G and parallel work T, speedup ≤ 1 + T/G, reached at p = T/G. Caps today: 7.53 / 1.64 / 1.73. vim's closure batch saturates at p = 5.9, which is why 8 workers take all its gain. The infinite-width model of today's structure predicts 9.19 / 20.90 / 7.50 s. Idle workers are a symptom of span, not a scheduler defect.

## 3. Ranked improvements

Gains are the verifiers' corrected figures, in 0pack / pumasim / vim order. "Serial path": the term is on the database thread, so the W = 88 wall falls by about the same share.

| # | Improvement | Term | ΔInstructions W = 1 | W = 88 wall | Memory | Effort | Owner |
|---|---|---|---|---|---|---|---|
| 1 | Saturating discharge marker | ρ | −9.1% / 0 / 0 (6.2% of cycles) | serial path | +100 KB | 3 days | LX |
| 2 | Purge law, database thread only | contention | cycles −1.0 to −5.9% (pumasim) | ≈ 0 | RSS −0.7 to +5.6% | 1 day | D782 |
| 3 | Lazy arity closure by brackets | κ·ΣN_cl | 0 / ≈ 0 / −66 to −74% | vim 2.5–5.2 s (bounds, not simulated) | −45 MB | medium | new row beside D694, D411 |
| 4 | Dense replacements for hot B-trees | all constants | cycles −3.3% / −5.0% / −3.4% | same share | pumasim −30 MB peak | 1–2 weeks | new row (D781's sequel), MM |
| 5 | Orbit lift (address-free template) | lift constant | −22.5% / −19.5% / −7.6% | partial (survey is serial on 0pack, pumasim) | +3.3 MB shared | 1.5 weeks | LF, D717 |
| 6 | Gathers and resolutions off the database thread | S | 0 | vim 5.85–6.15 s; pumasim ≥ 7.2 s, 5.7 s with parallel resolutions | `Walked` rows up to 136 MB unbudgeted | 3–5 weeks | D611, D50, new row |
| 7 | Compact per-body lift store | μ·R | −4.7% / −13.3% / −5.8%; session −13.0% | small after 6 | cold RSS +7.5 to +10.7% | 3–4 weeks | D611, D716, OR11 |
| 8 | Structural linearization and the N = 256 gate | exponents | ≤ 0.7% / 0.8% / 3.2% | — | guards become (guard, parent) | 1.5 weeks | D443, D457, K, D741 |
| 9 | Self-scheduled survey rounds | S | 0 | −0.50 s / — / −0.43 s | 0 | days | D765, D696 |
| 10 | Target constructed once | τ | 0 to −5.9% / 0 to −2.7% / 0 | 0pack −0.28 to −0.86 s | holds 67–85 MB longer | 2 weeks | D718 follow-up |
| 11 | Survey translate on demand from raw p-code | s | −6 to −13% / −4 to −8% / small | serial path | — | medium | D611, D716, LF |
| 12 | Persistent survey blob | s·I_P, later processes | second process 2.05x / 1.48x / 1.23x | same | tens of MB disk | large, needs ADR | Q, D13, D418 |

Per item: invariant, complexity, status, falsifier.

1. **Marker.** Consumers only OR closures into a bitmap, so a `done` bit per step ("closure fully marked") gives the same marked set at every instant (`design-algebraic.md` §3, C1). Σ|closure|·log → O(e + Q). Replay of all 12,753 real queries: 7,491,962 visits → 20,197, sets equal, 0 exceptions hit. Needs two marker states (bind and render bitmaps). Output byte-identical.
2. **Purge.** Purges = allocation volume / Q (predicted 485 / 380 / 145, measured 575 / 446 / 174); refaults ∝ Q^−0.5 (`design-systems.md` P4). Q = 256 MiB removes 41–44% of purge faults at W = 1 (measured). At W = 88 it costs +17 to +41% RSS, so workers stay at 64 MiB. Time is not proportional to faults, hence the wide range. Falsifier: quiet host, pumasim cycles fall < 1%.
3. **Lazy closure.** Solve `settle` over the explored set with unexplored callees at ⊥ and at ⊤; where both agree, the row is the engine's row (§5, T1; `design-demand-driven.md` P1, `verify-dd-sound.md`). Preparation cost becomes a sum over the explored set: vim reads 122 of 1,565 bodies; 0 unequal rows of 1,867 roots. vim: 164.3 → 43.4–56 G (2.9–3.8x); bash `0x84fa0` 2.6x; pumasim and the session **zero or negative** as designed, because every root re-solves its brackets each wave. Required: ⊤ defined in r2ssa with every field greatest (the hand-built one gave 75,640 wrong chains); the order without `exact`; brackets memoised across roots, or fallback to the full closure past a stated explored fraction; D730's witness in `WITNESS` builds. Makes D697/OR6 unnecessary for the cold closure. Falsifier: one unequal root on the census corpus.
4. **B-trees.** Measured cycle ratios 2.0–6.5x for inline sorted arrays, sorted parallel vectors and a start-bitmap for `decoded` (20.6 MB → 1.6 MB). Items: per-instruction temp maps, `Numbers.written` per varnode, interned `RenameIdentity`, address maps (`data-structures.md`). The closure sets are item 1's. Three ratios are assumed, not measured.
5. **Orbit lift.** A deterministic decode that never read its address is identical at every address (`design-algebraic.md` §1, L1). 57–67% of instructions repeat an address-free byte string; 157,354 of 157,779 strings lift identically at two addresses. D·c_lift → (D−H)·c_lift + O(L) per probe. Required: an address-free translate (Rust's `translated` reads the address, the gap in L3); key on live context (Thumb `globalset`); 16-byte window; hits count in `DECODES`; one shared table. The 1,500-instruction hit cost is assumed; at 6,000 the gain is 16.8 / 16.7 / 6.9%. Falsifier (1 day): taint counter with no table; < 50% address-free repeats on pumasim refutes.
6. **Off the database thread.** A task's value equals the in-line value if every row it reads is held and final or awaited, and an absent row answers `Missed` (`design-systems.md` Lemma 1). Database thread Θ(Σ walks) → O((n+E) log n). Required: `Walked` as a budgeted database row (a per-batch memo is a second owner); one node per body family; "running on a worker" distinct from `Cycle` (`view.rs:448`), or a pending callee becomes D411's top. After item 3 the vim half shrinks to 122 bodies; the pumasim half (106 parallel resolutions) is the prize: 21.8 → 5.7–7.2 s. Falsifier: ~50-line walk-ahead; vim above 7.5 s refutes the model.
7. **Lift store.** A lift is a pure function of (bytes, context); postcard is 46 B per instruction and decodes at 2,149 instructions against 28,666 to lift (`redundancy.md` §1). Required: `window` and `continuation` columns. Marginal with item 5: together 24.1 / 25.0 / 9.9%. Misses D611's RSS gate without OR11.
8. **Linearization.** An edge dominates a block iff its head does and every other in-edge of the head is a back edge, so guards are a hash-consed chain along the dominator tree (`design-algebraic.md` §4, D1/D2; 0 mismatches on 80,934 blocks). Loop carriers Θ(K·I) → O(V·α); r2types Θ(K³) → O(K). loop_chain 1024: 83.1 G → 5–8.6 G. The census can move where a height refusal disappears. A robustness item.
9. **Rounds.** Atomic cursor, grain 1; indexed slots keep the address-order merge.
10. **Target once.** Sound by `BuildKey` (D365, D399), but D718 measured that the keys differ on 0pack `0x58e3d0`; then the gain needs incremental restatement, which is design only. Count equal-key targets first.
11. **Translate on demand.** The op-kind filter is refuted; translating kept raw p-code when a reader asks is sound. Zero where `holds_values`; overlaps 5 and 7.
12. **Survey blob.** One blob under a whole-image fingerprint (content hash of executable and `.sla`). Decode cost unmeasured.

**Composite at W = 1** (1, 4, 5, 7; items 4 and 5 overlap in the lift path, so upper bounds): 0pack ≤ 36.5% (1.57x), pumasim ≤ 30.0% (1.43x); vim 3.8x from item 3 alone. That still leaves 2–4x above the bound: the per-pass constant (7–10 linear passes per op), which no proposal here attacks.

**Dropped.**
- `WaysInto` byte scan: `jmp rel8` has no address field and RELA addends are not in the file, so `only_called` could be wrongly true.
- Slot-threshold demand: unsound when a floor callee's reads are not a prefix; gain unmeasured.
- Flow-grade survey by op-kind filter: `mov rax, imm; call rax` loses its folded target.
- Demand-gated speculation: the simulation knew future demand; as written vim is 5.33 s, and item 3 removes its subject.
- Interface-grade pool rows: 0.6% on vim after item 3, −2.7% on pumasim; readers treat `InterfaceOnly` as "no facts" (D573 hazard).
- Byte-budgeted seal table: contradicts the 2026-12-04 ruling.
- Q = 256 MiB on workers: +17 to +41% RSS at W = 88.
- Bump arena per function: removes only 3.4–4.2% of instructions.
- Preorder intervals for the import closure: substitutions form a DAG, not a forest.
- Persistent store at 265x: re-asks the same function with `Rendered` withheld.
- "Sleigh spec decoded per worker" (`performance.md` item 5): loaded once.
- SCC scheduling, longest-first, admission control, NUMA copies: ≤ 0.12 s each.

## 4. Sequence across rounds 20–24

- **Round 20 (riders in item 2, after the seams D776–D780; D781 built).** D782 as item 2. Item 1 pulled from LX (3 days, byte-identical). Item 4 as D781's sequel. One-day falsifiers that decide later rounds: orbit taint counter; `BuildKey` kept rate; exhaustive bracket test with r2ssa's ⊤; `scaling.py` at N = 256 with five new shapes held `OPEN`. D784's default width waits for item 6.
- **Round 21.** No cost work; amend `adr-cold-closure.md` (brackets; `Walked` row) from the falsifier results; item 9 if D696 is touched.
- **Round 22 (call contracts; D411 is here).** Item 3, landing with D411's matrix because ⊤ and the missing statement are the same lattice question.
- **Round 23 (fixpoint driver, K, D741).** Item 8 with the driver; the N = 256 gate turns blocking.
- **Round 24 (cost, one IR, query database).** Item 5, then 7 (LF, D611, D716, D717, OR11), 11 only if the survey still dominates; item 6 (D50), pumasim half first, then D784; item 10 if its falsifier passed; item 12's ADR (Q, D13, D418). Proposed exit gates: lifts per program instruction ≤ 1.1; database-thread work ≤ 25% of W on pumasim.

## 5. New mathematics

- **T1, bracket theorem (lazy closure).** Let F be `settle`'s step, monotone on the statement lattice ordered without `exact`, with least fixpoint x*. For explored set E, let x⊥ and x⊤ be the fixpoints with every unexplored callee pinned at ⊥ and ⊤. Then x⊥ ≤ x* ≤ x⊤ on E, and a body whose callees are all explored with x⊥ = x⊤ has the row x*. *Status:* monotonicity tested exhaustively (0 violations of 56,040,768 pairs; 2,264,192 with `exact` in the order); 0 wrong of 495,112 chains with a true ⊤; 0 unequal of 1,867 real roots. Not proven for the full statement type; ⊤ is not yet defined in r2ssa.
- **T2, closure span is a shortest path.** Alone preparation reads no callee's arity, so D(v) = min_u (D(u) + c(u)) and S = max_v (D(v) + c(v)). *Status:* derived; two estimates on vim give 13.83 and 11.46 Gi (callee-first: 112.17 Gi).
- **T3, committer saturation.** Speedup ≤ 1 + T/G at p = T/G. *Status:* proven (two lines); predicts walls within 6%.
- **T4, orbit invariance.** A decode that reads neither `inst_start` nor `inst_next` and commits no context is constant on its address orbit. *Status:* L1 proven; the Rust translate step is a lemma about specifications, tested on 157,779 strings, not proven.
- **T5, saturating marker.** The marked set equals the union of closures minus exceptions at every instant. *Status:* proof in the design; 30,000 random DAGs and a full replay agree.
- **T6, edge dominance (D1/D2, item 8).** *Status:* checked on random CFGs two ways; irreducible flow not generated.

## 6. Questions for your ruling

1. **OR11.** Accept +7.5 to +10.7% cold RSS for one lift per body, or hold item 7 until the encoding is under about 20 B per instruction? Item 5 does not need this ruling.
2. **Orbit table ownership.** May a specification-level memo sit beside `shared_specification`, outside the query database? It is a function of (spec, context, bytes), not of a program.
3. **Lazy closure and D573.** Rows are equal by T1, but premises today extend from the rows read. May premises be defined on the fixpoint rather than on what was explored, and may ⊤ live in r2ssa beside `nothing`?
4. **`Walked` byte budget.** Item 6 needs cold-closure invariant 10 changed from "at most W walks" to a byte budget, which reopens the 2026-12-04 ruling against pool byte budgets.
5. **Items 1 and 4 in round 20?** Both are small; item 1 is byte-identical by replay, item 4 by design only.
6. **N = 256 scaling gate.** Seven shapes fail it today. Hold them `OPEN` until round 23, or block now?
7. **Persistent store.** Is a private, checksummed cache file through `Source` in scope? Realistic gain: 1.2–2.0x for a second process.
8. **Parallel resolutions for pumasim** (the largest wall gain, 3–3.8x): round 24, or earlier?

**Also noticed.** `taskset` changes what the engine does (pumasim survey samples 30% → 76% at equal instructions), probably through `available_parallelism`; not checked in code. Harnesses should not pin.
