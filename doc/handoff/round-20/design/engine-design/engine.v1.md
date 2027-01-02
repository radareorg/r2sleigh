# ADR: one analysis engine, with one written meaning per fact

Status: proposed, 2026-12-25. Nothing here was built, timed or proven. The repo is unchanged.
Inputs: `design-ai.md` (trait core), `design-datalog.md` (key-guarded lattice Datalog),
`design-ide.md` (IFDS/IDE with modes), `soundness.md` (the three layers and the ADDR oracle
prototype), and the 2026-12-25 rulings.

## Decision

1. **The engine is a trait-based monotone core in `r2ssa::fixpoint`**, taken from the AI design.
   An analysis supplies:
   - a lattice;
   - one meaning γ, written once over the bit-vector algebra that `r2il::eval::apply` is generic over;
   - one transfer per row of each op-table (D841) column it reads;
   - a readout into `Known<T,R>`.

   The engine owns iteration, strata, budgets, refusal, premise union, the Account and the
   post-fixpoint certificate. Without γ an analysis does not compile into the engine.
2. **Three grafts.**
   - From IDE: powerset lattices with lane-relation transfers run on a bit-parallel fast path the
     engine picks from the lattice type, and must-facts are computed as complements (T5).
   - From Datalog: transfers read only through declared indexes (key guards), a changed cell is
     recomputed from all its inputs ("pull"), and upward-closed tests are allowed inside a recursive
     stratum (the Flix rule).
   - From AI: relational γ over pairs of perturbed runs, and dynamic edges.
3. **The three soundness layers read the one γ**:
   - the oracle at `u128`;
   - Kani at symbolic small widths;
   - z3 at full width.

   The solver-free certificate (F#(S) ⊑ S) runs after every solve, in production.
4. **Interprocedural work is one query per call-graph SCC**, with early cutoff on a value-equal
   `CalleeSummary`. All four designs converge on this. It deletes the five hand-written
   interprocedural fixpoints.
5. **Seven decisions remain for the user (§9)**, each with three options derived from a first
   principle. The body describes the recommended option of each, marked *(rec.)*. None is taken.

## 1. Scoring the three engines

The scale is 1 to 5, where 5 is best. The soundness layers are common to all three engines, so
they are scored as "how naturally they attach".

| Criterion | AI trait core | Datalog | IDE with modes |
|---|---|---|---|
| Soundness argument | **5**. Induction on run length plus an untrusted driver checked by an O(V+E) certificate. Relational γ covers dependence claims, and control dependence is forced to ⊤ by the engine, not by each analysis. | **4**. The same checker (T2). Labelled eval as provenance γ is partly circular: the labels' meaning is defined by the thing under test. `anti`/`mono` tags add an obligation per rule. | **3**. Classic theorems (RHS95, Kildall) for mode R. Mode M has no precision theorem, and **origin and demand are explicit-flow only**. Pairs that diverge on the path are discarded, so an implicit flow is never refuted (its own §8). |
| Expressiveness (VALUE, MEMORY/ADDR/MEMVER/EFFECTS, CONTROL, BOUNDARY, ValueKind, R21 types) | **5**. Every analysis maps to a mode. Greatest fixpoints are duals. Reduced products give `place()`. Dynamic edges give CONTROL. Type unification stays in r2types, which is true of all three. | **4**. Everything except relational domains. Widening breaks order independence. The key guard forbids the general joins nobody needs. | **3**. Needs three modes. ADDR's "Sum may be a number" bit, base − base, `Merged(phi_b)`, ranges and SCCP all fall out of IDE into mode M. |
| Performance on large binaries | **4**. O(h·(V+E)) per analysis. The model's upper bound is about 191 ms on 0pack's largest body. Origin's byte lanes are about 40% of the cost. | **4**. O(fan-out) per rule, no hash joins. Pull recompute costs more on high fan-in phis. Up to 30 M evaluations on 0pack's largest body. | **5**. Bit-parallel: lanes × kinds fit in `[u64;2]`. About 8.8 M pops on 0pack's largest body, from sizes measured with `afi`/`pdil`. |
| Determinism | **5**. Unique lfp, dense-id bucket worklist, WTO from `BlockId`. | **5**. Tarski, min-id schedule, fixed WTO. | **5**. Unique lfp, WTO, `min` reason. |
| How the soundness layers attach | **5**. γ per lattice is generic over `Word`, so it is three instantiations of one definition. Kani harnesses are generated from the traits. | **4**. γ per relation. A rule program is harder to self-compose for SMT. | **4**. γ per analysis. Kani works per lane relation, which is clean, but two-run γ is weakened by discarding divergent pairs. |
| Migration cost and risk | **4**. The existing `forward`/`sparse`/`Wto` become thin instances. One analysis per stacked item. | **2**. A new rule evaluator, strata inference and a why-provenance debugger before the first analysis moves. Rule programs are harder to read than loops. | **3**. A new `ValueFlow` node graph (Value, Entry, Exit, Use, Def, Loc and Block nodes) is a second representation beside the one IR unless it *is* the IR's index (adr-one-ir). |
| Fit with Rust and the query database | **5**. Traits with monomorphised transfers, `IdVec`/`Csr`, one query per stratum or SCC. Dylints can see every row. | **3**. A DSL: a macro is opaque to Kani and the Dylints, and a builder API loses exhaustiveness. | **4**. Fine. The supergraph options conflict with the rule that a query costs only the facts it demands, but its own pick avoids them. |
| **Total (of 35)** | **33** | **26** | **27** |

**Why AI wins.** Only its soundness argument covers dependence claims (origin, demand, ADDR,
ValueKind, NotArg: half the analyses), and only it maps every analysis to one core. IDE's speed
and Datalog's index discipline are properties of evaluation, so they are grafted in (§2.4, §2.5).

## 2. The engine

### 2.1 What an analysis is

```
A = (L, ⊑, ⊥, ⊔, ∇?, height, dir, fix∈{lfp, gfp-as-dual-lfp}, γ, τ per (column,row), readout)
```

Traits in `r2ssa::fixpoint`:

- `Lattice` (with `HEIGHT` or `Widen`);
- `Concretise<W: BitAlg>`, where `BitAlg` is the algebra `eval::apply` is generic over: `u128`, a
  Kani symbolic word, or a z3 `BV`;
- `Transfer<C: Column>`, one method per row with an exhaustive match, so a new D841 row fails to
  compile until every analysis reading that column states it;
- `Readout`.

A transfer returns `Out<L> { value, open: Option<Cause> }`. A row whose effect is not stated
(`Unstated`, `Unlisted`, `UnplacedEffect`, `Faults::Unstated`) returns ⊤ with a cause. The engine
joins the causes into the `Account`. No analysis matches on `SSAOp` or writes account logic.

### 2.2 Iteration modes, all owned by the engine

| Mode | Used by |
|---|---|
| sparse over def-use `Csr`, forward or backward | origin, demand, ADDR, ValueKind, SCCP values |
| dense over `BlockId` | CONTROL, liveness |
| sparse over memory SSA | MEMVER, EFFECTS |
| widened on the WTO (Bourdoncle), with thresholds and one descending pass | ranges, strided intervals |
| dynamic edges from a declared finite candidate universe, added only under *may* conditions (IDE T7); a *must* condition is a readout after the solve, never an edge generator | CONTROL, SCCP, MEMVER store→load |
| gfp as the lfp of the dual order (IDE T5: the gfp of ∩ is the complement of the lfp of ∪) | `EntryReads.must`, `fates.rs`, `certificates/stack.rs`, frame reach, the ValueKind U cell |
| SCC summary iteration (§5) | every `CalleeSummary` field |

### 2.3 Products and strata

- **Stratified**: a stratum reads earlier strata frozen (KIND over ADDR; BOUNDARY over VALUE, MEMVER); the declared stratum graph is checked acyclic.
- **Reduced**: an idempotent, non-increasing, γ-preserving reduction after each transfer; `place()` is the canonical one, its three laws Kani-proven.
- **Upward-closed tests inside a recursive stratum** (Datalog T4): `memver(b, RA) ⊒ Merged` is monotone, so CONTROL and MEMVER share one stratum with no outer loop. A downward-closed test may read only a final stratum; the input declaration says which, and the engine rejects the other.
- **Outer loop only for SSA rebuild**: absorbing `.cold` adds phis, so rebuild → re-solve → decide, bounded by the candidate count, then `Open(Fragment)`.

### 2.4 Key-guarded inputs and pull recompute (from Datalog)

A transfer reads only through `Inputs<'_>`: operands via the def-use `Csr`, edges, declared frozen strata, callee summaries by `CallId`. That gives O(fan-in) evaluation with no hash join, an exact re-evaluation for the certificate and SMT stage 1, and a Dylint target (no transfer touches `SSAFunction`). Readers of a changed cell recompute from all current inputs, because base − base, "Sum may be a number" and `Merged(phi_b)` are not distributive.

### 2.5 The bit-parallel fast path (from IDE)

When `L = Powerset<D>`, `|D| ≤ 128`, and a row is a **lane relation** (data: each output bit's input bits), the engine stores `[u64; 2]` and propagates by OR. The analysis writes rows as relations; the engine specialises. Fewer than 200 interned relations replace the copies in liveness, demand, `site_boundary` and the eight `recover_interface` walks. Per-byte-lane origin, as ruled, is then at most 96 bits per value, not 16 `u8` cells.

### 2.6 Guarantees (sketches; proofs in the source designs)

- **Termination**: at most `HEIGHT·(cells+edges)` evaluations, plus the candidate edge universe; ∇ bounds widened chains. Over budget gives `Exhausted` and every cell of the instance reads `Unknown(Budget)`; a partial state is never read.
- **Soundness**: monotone, locally sound transfers (`c ∈ γ(a) ⇒ apply(c) ∈ γ(τ(a))`) and a post-fixpoint over-approximate every run, by induction on run length (on the self-composed program for relational γ; control dependence per D1).
- **Untrusted driver**: an O(V+E) check F#(S) ⊑ S after every solve (Besson–Jensen–Pichardie). Failure panics in tests, gives `Unknown(ValidationRefused::NotFixed)` in release.
- **Determinism**: unique lfp; bucketed bitset worklist in dense-id order, so cost and `Exhausted` reproduce; WTO from `BlockId`; `IdVec`/`BTreeMap` output; `min` refusal cause.

## 3. The analyses on the engine

| Analysis | Cell / lattice | Mode | γ (kind) | Key rows and rulings |
|---|---|---|---|---|
| VALUE origin | (ValueId, lane) × P{Local, EntryArg, EntryForeign, CallResult, CallLeftover, Unstated}, h=6, bit-parallel | sparse fwd | relational: re-randomise source class k; if k ∉ O, the byte is unchanged | Choice is a union, never a decision. `Loaded` carries the stored origin only when MEMVER's round trip is Known. CallLeftover only when `keeps` is Stated. A storage with no CallUse gives Unstated. EntryForeign only past a Stated exact interface. |
| VALUE demand | byte mask × Readers{Own, HandedOn, SaveArea, Homed}, bit-parallel | sparse bwd lfp; `must` by complement | relational: flipping a byte outside the mask changes no Own observation | Branch conditions, addresses and stored values are Own. HandedOn only when the slot is in `R_may(G)`. |
| ADDR | S ⊆ Roots ∪ {Num}, \|S\| ≤ 2, ordered ⊇, plus `Pending`/`Not`; IDE `+c` offset per root | sparse, gfp as dual | relational: relocation equivariance; shift a root by δ, and v moves by δ or by 0 | **Ruling: number ⊔ address = {Num, r}, and the readout gives `Unknown(Mixed)`.** This is exactly the fix for the 681 refutations the oracle prototype found at `provenance.rs:52`, where a number was `Bases{∅}` and vanished at the join. The same base in base − base gives {Num}, read as a Scalar offset. Different bases give `Not`, read as Unknown. The escape rule is a per-object `IdSet`. |
| MEMVER | memory-SSA node: unreached < Version < Merged < Opaque, with `Account<OpenSpan>` | sparse over memory SSA | value: eval's access log shows the load reads the last store v | A non-Plain ordering mints versions for every Escaped location. A callee's defs are mapped through `R_may`, never through BOUNDARY (stratification forces this, critic C5). A non-escaping slot across an import is `Assumed{FrameIsolation}`. Store→load edges are added under may-alias (D2). |
| EFFECTS | per root: Kinds × Extent, with `Account<SummaryGap>` | stratum after ADDR | value: every logged access at a root-derived address is within kinds and extent | Extent comes from ADDR offsets. |
| CONTROL | reached `IdSet`, edge overlay, absorbed set, per-call `Known<Continuation>`, `Account<OpenEdges>` | dense, dynamic edges, in one recursive stratum with MEMVER | value: visited ⊆ reached; with a Complete account, every executed transfer is on a stated edge | Returns-twice edges from every reached call, found by iteration, not layout (hole b). LSDA pads only under a reviewed personality. `.cold` absorbed by E3, never by name. A local call is Ordinary only with a Complete account and `RaEscapes = Held(false)`. |
| BOUNDARY | flat ⊥ < {Arg, NotArg} < Unknown(reason) per (call, slot) | readout, no loop | NotArg relational (perturb s at k, nothing after changes); Arg: the log shows G reads s first | It is the shared-analyses §6.3 table. A slot in `R_may∖R_must` holding a value is `Unknown(MayHandOn)` with no premise. An open CONTROL account gives `Unknown(OpenEdges)`. A slot meeting two rows joins to Unknown, so no verdict depends on order. |
| ValueKind | 𝕂_Ω cells: L (flow, lfp, h=5) and U (demand, by complement, h=4); witnesses in a side `Csr` | stratum over ADDR | relational: reuses ADDR's relocation classes | **X22**: compare operands get no demand. **X23**: shift, mask and every integer-only row put no demand on their operands; Kani checks the backward transfer is ⊤. A phi of {s} and {d} is Undecided, consistent with Mixed. A demand-proven Pointer is `Assumed{Provenance \| TypedSource}`, checked on the DWARF corpus only. |
| Others | SCCP (dynamic edges), ranges (widened), site live bytes (budget, `None` → `Unknown(Budget)`), `fates`/`stack`/frame reach (dual gfp), the eight interface walks (readouts of VALUE) | as listed | per lattice | Each deletes its own worklist. |
| R21 type solver | unification stays in r2types | — | checked on the DWARF corpus | Reads KIND, ADDR, EFFECTS, `CalleeSummary` as frozen strata; outputs `Known` with their premises unioned. Unification is not a transfer over op columns. |

## 4. Known, Account and premise union

The readout is the only place a lattice element becomes a claim.

| Engine state of the cell | Readout |
|---|---|
| `Exhausted` or certificate failed | `Unknown(Budget \| ValidationRefused::NotFixed)` |
| stage-1/2 SMT refused or refuted (where enabled, D4) | `Unknown(ValidationRefused{Timeout \| Unencodable \| Refuted})` |
| ⊤ or undecided, including {Num, r} | `Unknown(R)` |
| decided, no premises | `Stated{basis}` |
| decided, premises p | `Assumed{p}` |

- **Premise union (R2, LU) is structural**: lattices lift to `L × Premises`, joined (a⊔b, p∪q); a transfer can add a premise, never drop one. Granularity is D3.
- **Width**: `r2source::Premises` is a `u8` over four premises (ClosedWorld, UbFreeSource, GoRuntime, FrameIsolation). DataRaceFree, LowUnmapped, Provenance and TypedSource are added in r2source, their owner.
- **Account**: `Complete < Open(causes)`; a readout depending on completeness is Unknown while Open (Kani, per readout).

## 5. Interprocedural

One query per call-graph SCC: cells are `FunctionId`s, the lattice is the product of the `CalleeSummary` fields (reads, results, keeps, effects, continuation, account), same engine and certificate. With symbolic entry facts the solved exit state is the summary (identity flow = "returns argument j"; ADDR offset = memcpy's `Formal(0)+0`; `keeps` = slots reaching exit through `Restored`). Demand-driven under adr-perf-design's cut; the closed world is a later stratum `Summary(g)` never reads; early cutoff on a value-equal, address-free summary. Deletes `arity.rs:494`, `program/arity.rs:657/822`, `fates.rs:803`, `resolved.rs:534`, and Returns in `discovery.rs:502`. Discovery stays a query-level fixpoint.

## 6. The soundness stack, integrated

**The one owner of meaning.** `eval::apply` today takes concrete `Word`s
(`eval.rs:515`). It becomes `apply<W: BitAlg>`, and `eval::step` stays the concrete interpreter
over it. γ is written once per lattice over `BitAlg`. So there is one semantics of the ops and one
of each fact, instantiated three times. This is soundness Q1(B), and all four designs agree on it.

### 6.1 Layer 1: the differential oracle (empirical, all widths)

- **Claims**: every Stated or Assumed cell, mapped to run points by an observation index from `rename` (Phi → taken edge's storage, CallUse → state at the call, CallDefine → state after the call model).
- **Programs**: (1) per op at 1 to 8 bytes against `eval::step`; (2) a generator with one production per D841 column (a row without one fails a test) plus templates: spill/reload, phi of two bases, phi of a number and an address (`shrunk_phi_of_a_formal_and_a_number`), save/restore, wrapper, loop-laid setjmp, `.cold`, landing pad, calls, compares and shifts on pointers; (3) corpus functions through D467's replay, plus mutation.
- **Inputs**: seeded random and boundary values, then a solver-found input for each unreached phi input or block, confirmed on eval. The prototype's first shrunk case passed only because it never took the bad branch.
- **Calls**: local callees run their bodies; imports run an adversarial stub bounded by the `CalleeSummary` or r2abi row (writes within may-write, clobbers outside `keeps`, continuation as stated), which makes the scheme compositional.
- **Premises** are environments: FrameIsolation, LowUnmapped, ClosedWorld are modelled; DataRaceFree, TypedSource, Provenance claims are skipped and counted, never passed. Relational γ runs two copies (D1).
- **Gates**: any refutation fails; every row is exercised; rising skip or Unknown counts alarm. Refutations are shrunk and checked in red.

### 6.2 Layer 2: Kani (exhaustive, small widths)

Harnesses are macro-generated from the traits (about 170 plus generated):
- **per lattice**: order and lub laws; **join soundness** γ(a) ∪ γ(b) ⊆ γ(a⊔b), the law missing today, and the only one the ADDR defect fails; γ monotone; height; widening, reduction and premise laws; "Open ⇒ not Stated";
- **per (lattice, row)**: monotone and locally sound against `apply<KaniWord>`; **per op**: the table's column matches `apply`; lane relations once, as non-interference;
- **widths per family** (IDE's bounds): 1, 2, 4 bytes symbolic; 8 bytes for bitwise, add, sub, shift, resize; ≤ 4 for mul, div, rem. Beyond that: a lane-induction argument plus layer 1. The driver is not proven; the certificate replaces it.

### 6.3 Layer 3: per-function SMT validation (exact, budgeted)

- **Stage 0**, always on: the certificate, solver-free, O(V+E), trusted with the readouts.
- **Stage 1**, local inductive checks: assume γ of the cell's declared `Inputs`, encode the op via `apply<z3::BV>`, require `¬γ(out)` unsat. About one query per definition, no unrolling; true-but-not-inductive facts refuse as `NotInductive`.
- **Stage 2**, relational self-composition for facts that decide BOUNDARY verdicts and ValueKind Pointer.
- `CallOther`, `Unimplemented`, non-binary32/64 floats refuse `Unencodable`; a deterministic z3 `rlimit` per function gives `Timeout`; a model is confirmed on eval before it counts as a refutation. One r2engine query, `ValidatedFacts(f)`, applies refusal policy; where stages run is D4.

## 7. Performance

Model upper bounds (every cell at full height) for the largest body: bash 13.0 KB (0x55dd0, 2,920 insns) about 1.7 M pops / 29 ms; vim 50.6 KB about 6.2 M / 114 ms; pumasim 51.7 KB (0x23fdf0, 10,362 insns) about 6.6 M / 116 ms; 0pack 84.8 KB (0x58e3d0, 12,751 insns) about 8.8 M / 191 ms. Sizes are measured; pops and times are the IDE and AI models. Each analysis is O(h·(V+E)) at O(fan-in) per evaluation; MEMVER O(3·(M+E_M)); BOUNDARY O(calls·slots); the certificate at most 1/h more. Interface on every function would be about 1 to 9 s single-threaded, so it stays demand-driven and parallel per SCC. Gate: release `pdd` on 0pack 0x58e3d0 and 0x62ecf0 and pumasim 0x23fdf0 within 1.05× per step; M0 times the core first.

## 8. Migration (stacked items; each deletes the old path when it lands)

| Step | Lands | Deletes |
|---|---|---|
| M0 | engine core, certificate, bucket worklist, `Inputs` key guard; `forward`, `forward_on_edges`, `sparse` and `Wto` become instances | the `u64`-keyed `Solution` maps |
| M1 | `apply<W: BitAlg>`, Kani and z3 words, harness macro; Premises widened in r2source | ad-hoc harnesses in `strided.rs`, `lattice.rs`, `confidence.rs`, `provenance.rs` |
| M2 | the oracle (generator, observation index, stubs, shrinker), seeded from `oracle-proto` | `every_op.rs`'s structural-only checks |
| M3 | ADDR with {Num, r} → Mixed; the r2types readers in the same PR | `provenance.rs`'s hand join; turns the prototype's 681 refutations to 0 |
| M4 | VALUE on the bit-parallel path | arity `back`/`spread_marks`, `ReachingWalks`, the eight `recover_interface` walks, the `liveout` worklists |
| M5 | MEMVER, EFFECTS, CONTROL in one recursive stratum | frame_reach rounds, `reaching_constant`, the `build_memory_ssa` forward pass, name-based `.cold`, `noreturn: false` |
| M6 | SCC driver, `CalleeSummary` | the five interprocedural fixpoints, `PreparedCalleeSummary` |
| M7 | BOUNDARY, ValueKind (VK1b) | L0's TEMPORARY HACK, `Unscanned`, `left_result`, `reaching_stack_slot_value` |
| M8 | SCCP, ranges, site live bytes, dual-gfp ports | their worklists |
| M9 | `ITERATION_OUTSIDE_ENGINE` Dylint ratcheting 118 worklists and 34 `loop {}` sites; SMT stages per D4 | — |

M5 is the riskiest; its oracle templates (setjmp, `.cold`, spill across a call) land red in M2.

## 9. Decisions for the user (three options each, from first principles)

Each option set is derived from the principle stated with it.

**D1. What a dependence claim means.** Principle: a fact must mean what its consumer acts on, and the oracle must be able to refute it.

1. Full non-interference: implicit flows count, ⊤ under every branch a perturbation can flip. Complete, least precise (`x = c ? 1 : 2` is not Local).
2. **(rec.)** Data dependence on a fixed path; implicit flows are carried by demand, where branch conditions are Own readers, so a callee branching on a slot reads it. The oracle solves for same-path inputs instead of discarding divergent pairs. BOUNDARY and types consume data provenance, so this is what they act on.
3. Value γ only, via shadow tags in eval: precise but partly circular, since tags define their own meaning.

**D2. How ADDR and MEMVER are coupled.** Principle: the system must stay monotone, or a cap keeps
a partial result.

1. **(rec.)** One recursive stratum: store→load edges are added under may-alias, and must facts
   (`MemoryRoundTrip`) are read out afterwards (IDE T7).
2. Stratified rounds ADDR → MEMVER → ADDR. Not monotone, so it needs a refusal at the round cap.
3. No memory flow into ADDR. Spilled pointers become Unknown.

**D3. Premise granularity.** Principle: a fact carries exactly the premises it read, at a cost
that can be bounded.

1. **(rec.)** One premise word per cell, (a⊔b, p∪q). This costs 1 to 2 bytes per cell. A
   bit-parallel cell can over-attribute: a fact may report a premise that only another bit needed.
2. One premise word per fact bit (IDE C2). Exact per bit, at 16 bytes per bit-parallel cell.
3. Premise antichains per path. Exact, but has no bound, which violates the budget rule.

**D4. Where SMT stages 1 and 2 run.** Principle: validation with a budget and refusal, deterministic, with stated cost.

1. **(rec.)** Stage 0 always; stages 1–2 in CI, the certification gate and `pddo`, via `ValidatedFacts(f)`.
2. Stage 1 always, refusing past a per-function rlimit: the strictest reading of the ruling; every `pdd` pays O(defs) queries, and the timing gate decides.
3. Stage 1 only for facts a readout demands (Datalog DP5): cheaper, but the validated set depends on which readouts ran.

**D5. Which oracle sources gate a merge.** Principle: a gate must be deterministic and fast; a
report may be broad. All three sources run either way.

1. **(rec.)** Per op and the table-driven generator gate; the corpus reports nightly.
2. All three gate, with a fixed corpus seed per merge base.
3. Per op only gates; the generator and corpus report.

**D6. How a transfer row is written.** Principle: no bespoke analysis code; the row is the unit
of proof.

1. **(rec.)** Exhaustive Rust `match` per column, with lane relations as interned data where the
   lattice is a powerset. Kani and Dylints see every row.
2. Rows generated from a domain-generic `eval` (abstract interpretation of `apply`). One source of
   truth, but precision is limited to what the generic abstraction gives.
3. A rule DSL (Datalog style). Declarative, but opaque to Kani and the Dylints behind a macro.

**D7. Lattices without finite height** (ranges, strided intervals). Principle: termination stated where written; precision loss visible.

1. **(rec.)** Widening at WTO heads, thresholds, one descending pass, Kani-proven ∇ laws.
2. Finite height only: ⊤ is a refusal, so loop counters refuse.
3. Widening with thresholds from the function's own compare constants: more precise, still deterministic.

**Not offered** (all four designs agree, or ruled): SCC queries with early cutoff, `apply<W>` as the one semantics, the certificate, {Num, r} → Mixed, z3 0.21 with deterministic rlimit.

## 10. Weaknesses and what is unverified

- Relational γ doubles oracle runs and SMT encodings; perturbations are sampled per claim.
- D3.1 can over-attribute premises on bit-parallel cells.
- The engine is unproven; only the certificate checker and readouts are trusted.
- Unrefutable behaviour (`CallOther`, x87, signals, concurrency) is Unknown through the Account, with counts gated.
- Type unification, discovery and path-sensitive replay (D467, switch bounds) stay outside the engine; replay shares `apply<z3::BV>`.
- Cost figures are the source designs' models; only function sizes were measured. Relocation equivariance as provenance ground truth is argued, not tested. The one empirical result is the prototype's 681 ADDR refutations on `r20-vk1a` (b731179a7, seed 7, 3,000 programs), from the join this ADDR lattice replaces.
