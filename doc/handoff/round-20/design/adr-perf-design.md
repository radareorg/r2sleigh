# ADR: the cost of a query is the facts it demands — performance design

Status: proposed, 2026-12-22. Ruling: design now, build after round 20. Inputs: `adr-performance.md`
(the 2026-12-20 profile, culprits C1-C5, rows D850-D857), `perf-study/` (stage table, `R2S_STATS` counters,
timings), `shared-analyses.md` (VALUE, MEMORY, CONTROL, BOUNDARY; section 3 contracts), `confident-defaults.md`,
`formal-evidence-opsem.md` Revision 4, `adr-type-inference.md`, `formal-type-solver.md`, AGENT-RULES.md
"Principles bar (ruling 2026-12-22)", and the repo's `doc/adr-query-database.md` and `doc/adr-one-ir.md`.

Code read: `origin/round-20` f32444b52 (r20-d669-r3 is on it patch-for-patch: `git cherry` shows all 11 of its
commits as already applied), `r20-d836` (4 commits ahead), `r20-opsem` (9 ahead, D836 included), `r20-d789` (3
ahead), `r20-d507` (1 ahead). Line numbers are at those heads.

Measured for this ADR (`perf-study/design/`, binaries `perf-study/bin/r2s.fp` at 2ac5c47a6, the corpus at
3bc992e70, W = 16, host under shared load): the survey (`afl`) per binary, cold `afi`/`afv`/`pdd` on bash, and
cold `afi` on each binary's median-size function. The model's arithmetic is in `perf-study/design/model.py` and
was run, not done by hand. Nothing was built.

## 1. First principle and notation

**A query costs what the facts it demands cost, and no more.** Program size shows up only when the fact itself is
program-wide: the function set, a callee's callers in the closed world, the census. Everything else must be
proportional to the target, its demanded callees and their demanded callers, each counted once a session.

| Symbol | Meaning |
|---|---|
| `P` | the program: `N` functions, `Σ I` instructions over every body |
| `I_f`, `B_f`, `V_f` | instructions, blocks, SSA values of body `f` |
| `C(f)` | `f`'s direct callees; `C*(f)` the closure the D794 brackets actually read (the cut closure) |
| `K(g)` | `g`'s callers (direct sites), from the reference index |
| grades | `Lift` (p-code), `Walk` (CFG, extents, call sites, tables), `Interface` (SSA + VALUE/MEMORY/CONTROL readouts), `Decompile` (optimise, frame model, certificates), `Typed`, `Rendered` |

Unit costs from the profile (instructions:u at W = 1; `model.py`):

| Unit | Value | Source |
|---|---:|---|
| λ survey walk + lift, per code byte | 6.2 k to 7.2 k | vim, pumasim 0x23fdf0, 0pack 0x58e3d0 |
| ρ relift of one body for the closed world (`Walked`) | 2.7 M to 5.0 M | 6 cases |
| α one alone callee read (Decompile-grade SSA + resolution) | 43 M (vim) to 348 M (0pack 0x62ecf0) | closure bucket / `callee_reads.computed` |
| σ one dispatch-table seal (full Decompile build) | 11 M (pumasim) to 59 M (vim) | seal bucket / `table_seals` |
| δ Decompile + render of the target, per byte | 161 k | pumasim 0x23fdf0 (37 KB) |
| rate | 3.5 to 3.9 G instructions per CPU-second | vim, pumasim 0x23fdf0 at W = 1 |

Program sizes (`afl` of r2s.fp):

| Binary | functions | code bytes | median body | p99 | largest | survey `afl` wall | survey RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| bash | 1,568 | 0.50 MB | 98 B | 3.6 KB | 13.0 KB | 1.31 s | 100 MB |
| vim | 4,701 | 1.80 MB | 115 B | 4.5 KB | 50.6 KB | 3.92 s | 290 MB |
| 0pack | 8,699 | 2.62 MB | 50 B | 4.1 KB | 84.8 KB | 3.23 s | 253 MB |
| pumasim | 15,298 | 3.94 MB | 72 B | 3.0 KB | 51.7 KB | 4.29 s | 289 MB |

## 2. What a query costs today, and what it demands

New measurements (W = 16, cold):

| Request | wall | CPU | bodies walked again | alone callee reads | direct-site joins | table seals |
|---|---:|---:|---:|---:|---:|---:|
| bash `pdd` @ largest (13 KB) | 10.2 s | 11.5 s | 1,491 | 247 | 269 | 44 |
| bash `afi` @ largest | 11.0 s | 12.4 s | 1,492 | 247 | 269 | 44 |
| bash `pdd` @ median (98 B) | 5.5 s | 7.9 s | 709 | 123 | 28 | 44 |
| bash `afi` @ median | 4.7 s | 7.0 s | 710 | 123 | 28 | 44 |
| bash `afv` @ median | 5.0 s | 7.3 s | | | | |
| pumasim `afi` @ median (72 B) | 5.8 s | 22.9 s | 700 | 144 | 246 | 878 |
| vim `afi` @ median (115 B) | 3.9 s | 9.5 s | 57 | 0 | 1 | 240 |
| 0pack `afi` @ median (50 B) | 2.8 s | 10.1 s | 29 | 2 | 9 | 305 |

Four facts this table adds to `adr-performance.md`:

1. **`afi` and `afv` cost what `pdd` costs** (bash: within 10% both ways). They read the sealed analysis through
   `function_info` (`program/requests.rs:729-761`: the walk, then the sealed facts, `:755`). Rendering is 0 to 6% of a
   request (stage table), so leaving out the renderer saves nothing. The savings have to come from the facts
   behind it.
2. **A 98-byte bash function walks 709 of 1,568 bodies again (45% of the program)** and reads 123 callees alone.
   It is not the size of the target that sets the cost of a small request: it is the closure, and the callers of
   each closure member.
3. **The survey is the floor.** vim's median `afi` (3.9 s) is vim's `afl` (3.92 s): no closure, 240 table
   seals. In vim, 41% of a request's instructions are dispatch-table seals inside the survey (σ = 59 M each).
4. **A cold request uses 1.1 to 4 cores of 16** (bash 1.1x, vim 2.4x, pumasim 4x). This is C5: the database
   thread does the work in sequence.

### 2.1 The facts each query kind demands

The fact catalogue. Each row is one query. Arrows point to what it reads.

```
Bytes/Source ─► Lift(insn) ─► Walk(f) ─┬─► Survey(P): function set, Returns fixpoint, References(P)
                                        │        ▲ (Walk of every body; Returns(g) feeds Walk(f) of g's callers)
                                        ├─► LaneFlows(f) ─► SiteFates(c) ─► CallerSites(g) ─┐  (closed world)
                                        ├─► DispatchSlice(f) (tables; D853)                 │
                                        └─► Interface(f) ◄── Summary(g) for g ∈ C(f)         │
                                               │              ▲ (Summary(g) ← Interface(g), Summary(C(g)); SCC = one row)
                                               ├─► Summary(f) ◄───────── ClosedRefinement(f) ◄┘ (only for an open residual)
                                               ├─► Formals(f), Frame(f)
                                               └─► Decompile(f) ─► TypeConstraints(f) ─► Scheme(f) ◄ Scheme(C*(f))
                                                        │                                 │
                                                        └──────────► Rendered(f) ◄────────┘
```

| Query | Facts demanded | Minimal work | Today |
|---|---|---|---|
| `afl` | Survey(P) | `O(Σ I)` lift + walk, the Returns fixpoint over function ids, slices for tables: parallel, once a session | full Decompile seal per tabled body (σ), serial rounds |
| `pdd f` | Walk(f); Summary(g) for g ∈ C*(f); ClosedRefinement(g) only where Summary(g) leaves an open residual the closed world can close; Decompile(f); Scheme(C*(f)) and Types(f); Rendered(f) | `O(I_f log V_f)` + `Σ_{g ∈ C*(f)} O(I_g)` at Interface + `Σ_{g open} O(K(g) · sites)` row reads + `O(V_f + E_f)·h` types | α at Decompile grade per callee; ρ relift per caller of each refined callee |
| `afi f` | Walk(f) shape (size, blocks, edges, exits, calls); Formals(f), Frame(f); the types it prints; Returns(f) | the shape fields from the Walk row at `O(1)`; args/locals from Interface + Frame; types as `pdd` | the full `pdd` pipeline minus rendering |
| `afv f` | Formals(f) with D507's `ArgumentHome`; Frame(f) locals; their types | as `afi` without the shape | as `afi` |
| census (every `pddj`) | everything, once | `O(Σ I log V)` + `O(Σ sites)` + types `O(size · h · K)`: linear in the program up to logs | `Σ_f` of each request's closure, softened by session reuse (the 50-function session costs 7.1 G per function against 121.6 G cold) |

Why the closure is demanded at all: a caller needs from a callee exactly what crosses the call. That is BOUNDARY's
inputs in `shared-analyses.md` §3.4: `R_must ⊆ R_may` (the D669 argument read set; the floor `AtLeast(n), past`),
the result lanes, the proven clobber/keep set (hole (c)), the memory effects mapped through arguments (MEMORY's
EFFECTS projection with `incoming` writes), and the continuation (`Returns | NoReturn | ReturnsTwice | Unknown`,
CONTROL). Nothing else. Above all, not the callee's SSA, its frame names or its types (types are a separate row,
Scheme).

## 3. Design

### 3.1 The callee summary is the only thing a caller reads of a callee

`r2ssa::CalleeSummary` (it replaces `PreparedCalleeSummary` as the cross-function row). It is a projection of the
four shared analyses over the callee's Interface artifact:

```rust
pub struct CalleeSummary {
    pub reads: Known<EntryReads /* must, may: SlotSet + stack half (hole d) */, ReadRefusal>,
    pub results: Known<ResultLanes, ResultRefusal>,
    pub keeps: Known<SlotSet /* proven kept; clobber = complement within the convention */, KeepRefusal>,
    pub effects: Known<CalleeEffects /* per-argument reach, globals, incoming writes */, EffectRefusal>,
    pub continuation: Known<Continuation, ControlRefusal>,
    pub account: Account<SummaryGap>,
}
```

- **Value-equal and address-free.** `#[derive(PartialEq, Eq, Hash)]`, and it holds no block list or copied
  library rows: an import is named by its r2abi row id. Equality is what lets the database stop early ("early
  cutoff"): when a write to g's bytes leaves `Summary(g)` equal, no caller is recomputed.
- **Premises travel in the facts.** A combined Assumed fact carries the union of premises (law LU). A reader
  grants at read time through `Known::granted(&Premises)` (`r20-d836 confidence.rs:739`), so one row serves both
  open-world and closed-world readers. An import's frame-isolation fact stays printed `Assumed{FrameIsolation}`.
- **SCCs are one row.** A recursive component's summaries are solved together on `r2ssa::fixpoint::sparse` over
  function ids. This replaces `arity.rs:1620-1622`'s `loop {}` (`truth`). A component is one query, so a cycle
  is never a value.
- **The cut.** D794's brackets stay the demand rule. A callee's summary reads its own callees' summaries only where
  a slot is handed on (`R_may` past the callee's own reads, `shared-analyses.md` hole (a)). Unread bodies sit at
  `nothing` and `top`, and a body whose brackets agree is exact. `C*(f)` is what the brackets read, not `C` closed
  transitively.

### 3.2 Preparation grades: one incremental SSA per body

`PreparationGrade::{Interface, Decompile}` (D854). The grades are not two pipelines. `Interface(f)` is
lift → CFG → rename (against `Summary(C(f))` for `CalleeBoundaries`, `build.rs:165` construction) → VALUE,
MEMORY (ADDR, MEMVER, EFFECTS), CONTROL → the readouts. `Decompile(f)` **extends the same artifact**: slot
promotion, `fold_loads`, stack protector, security cookie, stack bound, `prepare`, frame model, certificates. It
never rebuilds. A dispatch-table read (D853) is Interface over the slice of blocks that reach the dispatch, and
the full seal is only the refusal path. Every caller demands the callee at `Interface`. Only the target is
`Decompile`. A demand that needs more than the grade holds refuses upward. It never re-derives downstream.

Cost: `Interface(g)` is `O((V + E) · h · log V)` (the shared analyses' stated heights). The profile does not
separate Interface from Decompile today. The D854 target (libc 0x79350 from 81.4 G to ≤ 55 G) implies an Interface
read near 0.2 α. That is a target to measure, not a measurement.

### 3.3 One lift per body, held as projections

The survey already lifts and walks every body once. It deposits, held and byte-dependent: `Walk(f)` (shape, call
sites, slot loads), `LaneFlows(f)` and `RegisterEffects(f)` (D850), and `SiteFates(f)` for the closed world (D851).
After the survey, no request relifts a body for the closed world. The bodies that need SSA (the target, `C*(f)`,
the tabled bodies) are lifted once more, for their one SSA. That is at most two lifts per body per session. An
exact one-lift design would have to hold the p-code for the whole program; see Q2.

### 3.4 Demand-driven closed world

The closed world is program-wide by nature: "every caller of g" needs the reference index, which comes from the
survey. Its cost per request must still be row reads:

- `ClosedRefinement(g)` is demanded only where `Summary(g)` leaves a residual that the closed world could close.
  This is the shape `resolved.rs:95-112` already uses on the result side, where some `SourceResultCause`s never ask.
  The decision is a function of facts, never of what happens to be cached, so output does not depend on session
  history.
- `CallerSites(g)` reads `SiteFates(c)` for c ∈ K(g): `O(Σ sites)` over held rows, no `Walked`.
- The `World` key on `CallBoundary` (`fates.rs:190`) stays a split between two queries (open, closed). It must
  not duplicate the open half inside the closed row.

### 3.5 The database: a single-threaded memo, parallel frontiers

The `Db` stays single-threaded (`query/db.rs:310`, `RefCell`/`Rc`). That keeps determinism and cycle detection
simple. Parallelism comes from **frontiers** (D852), which generalise `prepare_alone`/`batch_waker`
(`arity.rs:206-260`, today hard-wired to `TypeId::of::<CalleeReads>()`):

1. The db thread computes a query's next demanded keys. For a summary these are the bracket wave. For the survey
   they are the walk round. For the closed world they are the callers' `SiteFates`.
2. Workers run the pure computes for those keys (`Lift`, `Walk`, `LaneFlows`, `Interface`, `DispatchSlice`). Each
   sees only bytes and held rows.
3. Results are deposited in key order. W = 1/16/64 must be byte-identical.

This makes the survey parallel too. The survey is 67% of vim's design-side instructions, so the 1 s vim target
depends on it.

### 3.6 Incremental recompute

The red-green revalidation exists (`db.rs:13-20`). What it lacks is **value equality on the rows dependents
read**. `Shared<T>` and `Analysis` compare by `Arc::ptr_eq` (`program/analysis.rs:20-24`, `:35-39`), so every
recompute counts as a change and invalidates every dependent. With `CalleeSummary`, `Walk` shape and `LaneFlows`
compared by value, a write to g costs `Interface(g)`, and then only the callers whose read of `Summary(g)`
actually changed. The large `Arc`'d artifacts may stay pointer-compared as long as no cross-function row depends on
them.

### 3.7 Per-query cost after the design

Asymptotic (one cold request, survey included; the survey is paid once a session):

| Query | Cost |
|---|---|
| `afl` | `O(Σ I)` parallel, plus `O(N · h)` for the Returns fixpoint over function ids |
| `pdd f` | survey + `O(I_f log V_f)` + `Σ_{g∈C*(f)} O(I_g log V_g)` (Interface) + `Σ_{g open} O(K(g) sites)` + types `O((V+E)·h·K)` over `f` and `C*(f)`'s schemes |
| `afi`/`afv f` | `pdd f` minus `Rendered(f)` while they print types. Without types, survey + `Interface(f)` + `Frame(f)` + `Summary(C*(f))` (Q3) |
| census | `O(Σ I log V)` + `O(Σ sites)` + `O(size·h·K)`: each body is lifted at most twice, read at Interface once and at Decompile once |

Practical estimates (instructions at W = 1, `model.py`; each factor is that row's stated target, not a measurement;
CPU-seconds at 3.7 G/s):

| Case | today | after D850 + D853 + D854 + D855 | ratio | CPU s after |
|---|---:|---:|---:|---:|
| vim 0x1d52a0 | 34.5 G | 14.9 G | 0.43 | 4.0 |
| pumasim 0x23fdf0 | 121.6 G | 52.6 G | 0.43 | 14.2 |
| pumasim 0x4baf30 | 114.8 G | 50.0 G | 0.44 | 13.5 |
| 0pack 0x58e3d0 | 42.5 G | 29.9 G | 0.70 | 8.1 |
| 0pack 0x62ecf0 | 69.1 G | 31.3 G | 0.45 | 8.5 |
| libc 0x79350 | 81.4 G | 34.6 G | 0.42 | 9.3 |
| pumasim session (50) | 356.9 G | 180.4 G | 0.51 | 48.8 |

Wall time is CPU time divided by the frontier parallelism. The D852 gate asks for at least 6 on pumasim. At 6x,
pumasim 0x23fdf0 comes to about 2.4 s, under the 5 s target. vim at 1 s needs about 4x on the survey and its
slices. 0pack 0x58e3d0 is target-bound (21.8% is its own analysis), so only D855 and the type rows move it.

bash (no instruction counts measured; wall-time reasoning, labelled as estimate): the median `afi` is 4.7 s, of
which 1.3 s is the survey. The rest is 123 alone reads and 710 relifts. After the design: relifts go to 0, and the
reads become about 123 × 0.2α. With α ≈ 70 M (pumasim-like), that is about 1.7 G, roughly 0.5 CPU-s. So the
estimate is about 1.3 s survey + 0.2 s parallel.

Census estimate, linear in code size: (0.8λ + k·δ + δ) per byte, for Interface = k × Decompile, k ∈ {0.2, 0.5}.

| Binary | G instructions | CPU-s | wall at 12x |
|---|---:|---:|---:|
| bash | 99 to 124 | 25 to 32 | 2 to 3 s |
| vim | 356 to 443 | 91 to 113 | 8 to 9 s |
| 0pack | 519 to 646 | 133 to 166 | 11 to 14 s |
| pumasim | 781 to 971 | 200 to 249 | 17 to 21 s |

δ is taken from the largest pumasim function. Per byte, small bodies cost less, so these are upper estimates.

## 4. Rows D850-D857 on this design (amended), and new rows

| Row | Design section | Amendment |
|---|---|---|
| D850 | 3.3 | `LaneFlows` becomes `Retention::Held` and is deposited by the survey (`fates.rs:1470` is `Consumed` today). `read_body` (`fates.rs:1645-1660`) reads the held `Walk` and never asks `Walked`. Gate as written, plus `walked.computed` = 0 for bodies the survey walked |
| D851 | 3.4 | Add: `ClosedRefinement(g)` is asked only for an open residual (the `resolved.rs:95-112` shape, extended to arguments), and rows carry `Assumed{ClosedWorld}` premises instead of world-specific copies. Gate adds the bash median `afi` ≤ 1.5 s wall (from 4.7 s) |
| D852 | 3.5 | Generalise `prepare_alone`'s waker into a `Db` frontier API for any pure per-body query, the survey included. Results are deposited in key order. Gate adds the survey: vim `afl` ≤ 1.5 s (from 3.92 s) |
| D853 | 3.2 | The slice is Interface grade over the reaching blocks: one artifact that the target's Decompile later extends. Delete `rounds_hold`'s dropped full snapshot (`native.rs:2934`) |
| D854 | 3.1, 3.2 | Central row. `CalleeSummary` (value-equal, address-free, `Known` fields) replaces `PreparedCalleeSummary` as the cross-function row. It is derived from the Interface artifact. `CalleeReads` is keyed by grade. D817's `TypeConstraints` states its grade |
| D855 | — | Unchanged |
| D856 | 3.2 | **Amended**: a "lazily filled `IdMap` per artifact" is a private memo, which AGENTS.md forbids. Fold once at artifact construction into a dense `IdVec`, or make it a query row. Gate unchanged |
| D857 | 2 | Add the median-function cases (`afi` on each binary's median body) and a counter gate: on a request, `walked.computed` ≤ bodies the survey did not walk, and `callee_reads.computed` ≤ \|C*(f)\| |
| D858 (new) | 3.6 | Rows compare by value: `Shared`/`Analysis` `ptr_eq` (`analysis.rs:20-39`) is replaced for every cross-function row. Gate: after `wx` of one byte inside g whose summary does not move, 0 callers are recomputed |
| D859 (new) | 3.1 | `CalleeFacts` (`lib.rs:806`) and `SourceMachineContext::walked_callees` (`machine_context.rs:502`) carry `CalleeSummary` plus a separate signature row, not whole `SourceFunctionInterface`s. Gate: arity and census unchanged; a type-only change in g recomputes no caller arity |
| D860 (new) | 2.1 | `afi`/`afv` read by owner: shape from `Walk`, formals from `Formals` (D507's `ArgumentHome`), locals from `Frame`, types from the type rows. No `read_sealed` unless a field needs Decompile (Q3) |
| D861 (new) | 3.1 | The D818 type schemes use the same bracket cut: an unread callee's scheme is ⊤ and a scheme is read only where it can move f. Without this, `SccTypes` over the whole condensation is program-wide on every request |

Numbers D858-D861 were unclaimed in ROADMAP (round-20, r20-d836, r20-opsem) and in the survey files on 2026-12-22.

## 5. Round-20 code that blocks or conflicts with this design

Severity: **B** = blocks a row, **C** = conflicts (the row would have to rewrite it), **m** = minor.

### origin/round-20 (f32444b52, r20-d669-r3 included)

| # | Sev | Where | Conflict | Change that avoids it |
|---|---|---|---|---|
| 1 | B | `crates/r2ssa/src/interproc/mod.rs:1184-1197`, `:1204-1236` | `PreparedCalleeSummary::derive` needs a full `Arc<SsaArtifact>` with `TrustedSource` provenance. It holds `blocks: Vec<(u64,u32)>` and `library: BTreeMap<u64, FunctionSemanticSummary>` (copied rows), and has no `PartialEq` | Derive `CalleeSummary` from the Interface artifact (D854). Drop `blocks` (readers use `Walk`). Name library rows by id. Derive `PartialEq, Eq, Hash` |
| 2 | B | `crates/r2engine/src/program/analysis.rs:343-361` (`CalleeReads`, key `(u64,bool)`), `native.rs:1890-1960` (`callee_read` → `resolved_alone` → `callee_summary`) | The callee read has no grade and always builds Decompile-grade SSA (α) | Key by `PreparationGrade`, or add an `Interface` query that `CalleeReads` reads. Callers ask `Interface` |
| 3 | B | `crates/r2engine/src/program/analysis.rs:20-24`, `:35-39` | `Shared<T>` and `Analysis` equality is `Arc::ptr_eq`, so red-green never cuts off early and a recompute invalidates every dependent | Value equality on the summary, shape and lane rows (D858). Keep `ptr_eq` only on artifacts that no cross-function row reads |
| 4 | B | `crates/r2engine/src/program/fates.rs:1470` (`LaneFlows`, `Retention::Consumed`), `:1645-1660` (`read_body` → `db.get::<Walked>`) | The closed world relifts every caller (ρ × thousands) | Held and deposited by the survey (D850) |
| 5 | C | `crates/r2engine/src/native.rs:2896-2917` (`table_reads` → `convention_seal` `:3338`) → `crates/r2ssa/src/function/mod.rs:2895` `seal_against_convention` → `function/build.rs:165` `built_for_decompile` | A table read runs the whole Decompile build (slot promotion, folds, cookie, stack bound, `prepare`) | Interface over the slice (D853). The Decompile build extends the slice artifact instead of rebuilding it |
| 6 | C | `crates/r2engine/src/native.rs:2934` (`rounds_hold`: `drop(self.snapshot(...)?)`) | A full snapshot is built only for its refusal and then dropped | Check the slice reads only. A snapshot refusal that matters becomes a typed refusal of the slice |
| 7 | C | `crates/r2engine/src/lib.rs:806-812` (`CalleeFacts { interface, summary, signature }`), `crates/r2ssa/src/machine_context.rs:502` (`walked_callees: BTreeMap<u64, Option<SourceFunctionInterface>>`) | A caller's seal depends on whole callee interfaces (`contracts.rs:1255`, about 40 fields), so any change to an interface field invalidates every caller | Carry `CalleeSummary` plus a separate signature row (D859) |
| 8 | C | `crates/r2engine/src/query/db.rs:310` (`Registry(RefCell<…Rc<dyn AnyTable>>)`), `program/arity.rs:206-260` (`prepare_alone`, `batch_waker` filtering `TypeId::of::<CalleeReads>()`) | Parallelism is hard-wired to one query. Everything else runs on the db thread (1.1x to 4x of 16 cores) | Keep the single-threaded `Db`. Add a frontier API that any pure per-body query can join (D852). Do not move to concurrent tables |
| 9 | C | `crates/r2engine/src/program/requests.rs:729-761` (`function_info`) | `afi`/`afv` demand `analysed` and `read_sealed`, which is the cost of `pdd` | Read by owner (D860). The shape fields come from `walked_shape` alone |
| 10 | C | `crates/r2engine/src/program/fates.rs:190`, `:214-240` (`CallBoundary` keyed `(CalleeKey, World)`); `view.rs:545-552`, `resolved.rs:228`, `:653` (`world: Closed`) | The closed row recomputes `AloneInterface` and the forwarding, and every resolution asks `World::Closed` | The closed row reads the open row and `CallerSites`. It is asked only for an open residual (D851). Also check `fates.rs:25`'s doc ("only under `aa`") against `resolved.rs:228`, which sets `World::Closed` unconditionally (not traced to whether `aa` gates it) |
| 11 | m | `crates/r2engine/src/program/arity.rs:1620-1622` (`truth`, `loop {}`) | An iteration that is not on `r2ssa::fixpoint` (D11); it becomes the SCC solve of 3.1 | `fixpoint::sparse` over function ids, with a stated height |
| 12 | m | `crates/r2ssa/src/interproc/mod.rs:2292` (`graph.named_op(op)`) | The summary scan uses the F2.3 transitional name reader | Iterate by `InstId` when the summary moves to Interface (also on r20-opsem `:2295`) |

### In-flight branches

| # | Sev | Branch, where | Conflict | Change that avoids it |
|---|---|---|---|---|
| 13 | C | r20-d669-r3 (landed): `crates/r2ssa/src/semantic/boundaries.rs:1114` `convention_call_boundary`, `:1444-1530` `Unscanned::handed`/`floor` | The floor's `past` comes from `Arity` brackets over `CalleeReads` (Decompile grade). `handed` filters the whole slot list (`:1468-1472`), the soundness hole `shared-analyses.md` §4 names. A wrong exact arity would also be a wrong early-cutoff key | Fix BOUNDARY first (`shared-analyses.md` §4). Feed `R_must`/`R_may` from `CalleeSummary.reads`, whose `may` the D669 `past` list becomes (`machine_context.rs` `CalleeStatement.past`) |
| 14 | C | r20-opsem: `crates/r2ssa/src/interproc/mod.rs:1207-1236` | The rewrite onto `op.semantics()` keeps the derivation from the full `TrustedSource` artifact and the `blocks` and `library` fields | Land as is. D854 moves the same code onto the Interface artifact. When the summary arm is next touched, do not add fields that need Decompile passes |
| 15 | m | r20-opsem: `crates/r2ssa/src/op/semantics.rs:382-384` (`SSAOp::semantics`) | None. It is `O(1)` per op and borrowed, which is what `place()` needs. Supportive | Keep it as the only classifier that Interface-grade passes read |
| 16 | m | r20-d836: `crates/r2source/src/confidence.rs:202`, `:231-234` (`Premise::ALL: [Self; 8]`, `Premises(u8)`, `assert!(ALL.len() <= 8)`) | The bitset is full. `shared-analyses.md` adds `DataRaceFree` (and the rulings may add more), and summary rows carry `Premises` | Widen to `u16` now, while it is cheap. It stays `Copy`, so summary equality stays `O(1)` |
| 17 | m | r20-d836: `confidence.rs:708-709`, `:780-781` (`Known`, `Account` derive `Serialize` but not `Deserialize`) | Not a blocker in round 20. A persistent cross-session cache would need it | Leave as is. Record that rows must stay serialisable |
| 18 | C | r20-d789: `crates/r2ssa/src/function/mod.rs:2524`, `:2552-2579` (`CallOperations::reading_slots` runs `reaching_constant::Flow::new` and `loaded_call_slots` inside each SSA build); `crates/r2engine/src/body.rs:1607-1621` (the walk resolves the same slot through `loaded_target_slot`); `fates.rs:1878` (`CallerFlow::new`) | One fact (the slot a call loads its target from) is solved in the walk, again in every seal of a body with a `CallSlot` call, and a third time for caller flows | The walk states the slot per call site in the held `Walk` row, through `AdvisoryCallSite`. SSA construction reads it, with no second solve |
| 19 | m | r20-d789: `crates/r2engine/src/body.rs:953-956` (`unslotted: BTreeSet<u64>`, `sealed_loads: BTreeMap<u64, …>` on every `Walk`) | Two more address-keyed maps on a row that D850 holds for every body (memory) | Fine by D11 (addresses are not dense ids). Measure the held `Walk` size at D850 |
| 20 | m | r20-d507: `crates/r2engine/src/program/info.rs:80-91`, `:286-297` (`ArgumentHome` from `r2ssa::FormalHome`) | None. A typed projection is the shape D860 wants. It reads the full artifact only because `function_info` does | Keep. D860 moves its source to the `Formals` row |

Design conflicts that are not code yet: `adr-type-inference.md:138` (`SccTypes` bottom-up over the whole
condensation) needs D861's cut, and D817's "O(V + I) over an `SsaArtifact`" must name its grade (D854).

## 6. Questions for the owner

- **Q1. The survey floor.** Every cold request pays the whole-program survey: 1.3 to 4.3 s today, and about 1 s
  if it runs in parallel. That cost is inherent to the closed world and to discovery. Should some setting, such as
  `-e r2s.world=open`, let a cold `pdd` answer without the survey, under printed `Unknown(ClosedWorld)` residuals?
  The output would then differ by setting, never by cache state.
- **Q2. One lift or two.** Holding p-code for every body gives exactly one lift (memory not measured; it is
  likely to exceed the D850 1.05x heap gate). Holding projections only gives at most two lifts per closure body.
  This ADR picks two. Agree?
- **Q3. What `afi`/`afv` print.** While they print argument types, they need the type solve and the callee
  schemes, so they cost about what `pdd` costs. May `afi`'s shape fields answer from the survey alone, with types
  as a separate field that can be `Unknown`? Or must `afi` stay one sealed read?
- **Q4. What the closed world may change.** Does `ClosedRefinement` only close open residuals, or can it also
  refine an exact open fact (for example a constant argument)? If only the former, D851's demand cut preserves
  output and its gate is a byte-identical census. If the latter, the cut changes output and needs a ruling.
- **Q5. The Interface pass list.** Is MEMORY's caller-slot readout (the stack half of `R_may`, hole (d)) at
  Interface grade? It needs the frame stratum, and that may pull in slot promotion. Which passes in
  `built_for_decompile` are allowed below `prepare`?
- **Q6. Database threading.** This ADR keeps the single-threaded `Db` plus frontiers. A concurrent `Db` (sharded
  tables) would remove the db thread as a bottleneck, at the cost of rewriting `db.rs` and its cycle detection.
  Keep the frontiers?
- **Q7. Summary equality versus addresses.** Early cutoff needs `CalleeSummary` without block extents or copied
  library rows. Do any readers of `PreparedCalleeSummary::blocks` need them from the summary, rather than from the
  `Walk` row?
- **Q8. Row numbers.** Should D858-D861 be claimed as listed, or folded into D854 and D857?
