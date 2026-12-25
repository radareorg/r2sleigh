# One generic engine, the graph-reachability angle: IFDS/IDE over a sparse value-flow graph

Status: design only, 2026-12-25. Nothing in the repo was edited. Inputs: `engine-design/survey.md`, `shared-analyses.md`,
`valuekind.md` and its 2026-12-25 rulings, `formal-evidence-opsem.md` Rev. 4 (D836, laws LU, Mono-V), `formal-type-solver.md`,
`adr-perf-design.md` §3.1 (`CalleeSummary`), the repo's `doc/adr-one-ir.md` and `doc/adr-query-database.md`,
`r2ssa/src/fixpoint.rs`, `r2il/src/eval.rs` and `r2source/src/confidence.rs` at origin/round-20 ecc510f96. The only
numbers I measured are function sizes (`afi`, `pdil` with `perf-study/bin/r2s.fp`). Everything in §6 is a bound or
an estimate from `scratch/ide/cost.py`. None of it is a timing.

Confidence key: **[proof]** means a proof sketch in this document, **[lit]** means a published theorem, **[measured]**
means I ran it, **[est]** means a model estimate, and **[design]** means a proposal that has not been checked.

## 0. Verdict and the choices for you

From first principles, the angle comes out like this. **Reachability should be the engine's fast path. It should not
be the engine's definition.** Four of the required analyses are exactly IFDS: VALUE origin, VALUE demand, the ValueKind
flow and demand cells, and CONTROL reach. ADDR's offset is exactly IDE (linear constant propagation). The per-procedure
summary falls out as composed relations, and it is the `CalleeSummary`. Four other required pieces are not distributive:

- the ruling `base − base` gives Scalar for the same base and Unknown for different bases (a binary transfer that
  correlates its operands), and ADDR's "may be a pure number" bit on `Sum`, which is an AND of the two operands;
- the ruling that a merge of a number and an address is `Unknown(Mixed)` (a readout over a set, which is fine), plus
  the co-addend graft G-rule (a cross-cell read);
- MEMVER's `Merged(phi_b)` (a join that depends on the node);
- value ranges and SCCP.

So the one engine is a sparse monotone engine. A row of the transfer table is a *relation* in reachability mode, an
*edge function* in IDE mode, or a *node transfer* in fallback mode. All three modes share one worklist, one graph, one
budget, one Known readout, and one γ and proof interface. That still meets the ruling "one engine, soundness once per
lattice". In this angle, the lattice of reachability mode is `P(D)` for a finite `D`. Its laws are proven **once** for
every reachability analysis. Each analysis then proves only that its edge relations are sound against `eval`.

Each decision below has three options from first principles, and I recommend one. They are cross-referenced in the
sections.

| # | Decision | Option 1 | Option 2 | Option 3 | Recommended |
|---|---|---|---|---|---|
| C1 | Engine core | **Monotone sparse core with three row modes: relation, edge function, node transfer** (IFDS/IDE are fast paths) | IDE everywhere: force every analysis into edge functions and approximate non-distributive rows by ⊤-functions | Two engines (an IFDS tabulator plus the existing `wto_sparse`) | 1. Option 2 loses the base−base and Mixed precision the rulings require. Option 3 breaks "one engine". |
| C2 | Premise tracking (LU) | Union over the whole dependence cone per node (16 bits, O(E)) | **One premise word per (node, fact bit), propagated with the fact** | Premise antichains per path (exact, exponential worst case) | 2. Option 1 violates LU's "read is exact", because it charges a fact premises that it did not read. Option 3 has no bound. |
| C3 | γ for dependency facts (origin, demand, kind demand) | **Two runs, perturbing the sources outside the claim and comparing on the same path (2-safety, eval only)** | A shadow-taint instrumented eval | Check only one-run facts and leave dependency facts to Kani | 1. Option 2 is a second semantics, which means a second owner. Option 3 never tests the composed analysis. |
| C4 | ADDR × MEMVER reduced product | **One monotone system: may-alias store→load edges added on the fly; must facts (round trip, Version) are readouts after the fixpoint** | Stratified rounds ADDR → MEMVER → ADDR up to k rounds | No memory flow into ADDR (a load is `Pointee`/`Not` only) | 1. Option 2 is not monotone (§1.4 T7), so a cap would keep a partial result. Option 3 refuses the spill shape that VK1a exists for. |
| C5 | Per-function SMT | Stage 1 only: a solver-free post-fixpoint check | **Stage 1, then stage 2 (each instantiated row against `apply`'s bit-vector encoding, block-local), then stage 3 (relational self-composition) under a budget** | Whole-function SMT of every fact | 2. Option 1 trusts the table against the IL. Option 3 times out on the large functions (§6). |
| C6 | Interprocedural | **Bottom-up functional summaries (Sharir-Pnueli) per SCC query; the closed world is a later stratum** | Demand-driven IFDS tabulation over a supergraph built per query | Whole-program IFDS supergraph | 1. Options 2 and 3 conflict with "cost of a query = facts it demands" and with early cutoff. |

## 1. The mathematical model

### 1.1 The graph

For a sealed function f, the engine owns one query, `ValueFlow(f)`. It is built in O(ops) from the op table and has
no per-analysis copy:

- **Nodes `N`** (dense `NodeId`; the layout is laid out in §6):
  - `Value(v)` for each `ValueId`;
  - `Entry(s)` and `Exit(s)` for each convention slot s (registers, plus the stack half as an `ArgArea` node per
    8-byte slot up to a stated bound);
  - `Use(k, s)` and `Def(k, s)` for each call k and slot s (rename already emits `CallUse` and `CallDefine` per slot);
  - `Loc(b, ℓ)` for a memory location ℓ at a merge block b (memory-SSA phi nodes), created on demand (C4);
  - `Block(b)` for CONTROL.
- **Edges `E`** (a `Csr` in both directions): an edge n→m labelled with `(row, operand index, lane map)` whenever m's
  defining row reads n. The lane map is the byte relation the row states (§2.1). Every label comes from
  `OpSemantics`. No analysis matches on `SSAOp` (the `WILDCARD_OVER_OP` Dylint already enforces this).
- **Dynamic edges.** An analysis may *add* edges from a declared finite universe (store→load under may-alias,
  call→pad, setjmp-continuation edges, absorbed fragments). Edges are never removed during a solve (T7).

**The required op-table change (survey gap 1).** The `value` column keeps `r2il::eval::Operation` next to the
coarse `ValueFlow`, as `ValueFlow::Arithmetic(Operation)` and `Test(Operation)`. Each lane relation, edge function
and Kani obligation is then indexed by the same `Operation` that `apply` executes. This is the "one semantics, two
interpretations" join point.

### 1.2 What an analysis is

An analysis `A` is a tuple `(D or L, mode, direction, seeds, row transfer, γ, readout, refusals)`:

- **Mode R (reachability, IFDS).** A finite fact universe `D` with dense `FactId`, and state `P(D)` per node. A row
  gives a relation `ρ ⊆ D_in × D_out` per in-edge, plus a gen set. The transfer is
  `out(m) = gen(m) ∪ ⋃_{n→m} ρ_{n→m}(out(n))`. It is distributive by construction.
- **Mode E (IDE).** State `D → L` with a finite-height lattice L, and edge functions from a family `F ⊆ (L → L)` that
  is closed under composition and join, has identity and ⊥, and whose members are distributive over join.
- **Mode M (monotone fallback).** Any lattice L per node, a monotone node transfer `τ_m(L^{preds}) → L`, an optional
  widening `∇` placed at the WTO heads of the node graph, and a stated height or a widening.
- **γ.** `γ : element → (Run, point) → bool` is a predicate on concrete runs (one run, or a pair of runs for
  dependency facts; C3). It is generic over the word type: the same γ is evaluated on `eval` words (oracle), on
  `kani::any()` words (Kani) and on `z3::BV` (SMT).
- **Readout.** A pure, monotone function from the solved state to `Known<T, R>` (§3). This is where caps such as
  `|S| ≤ 2` and readouts such as Mixed live, so the propagated lattice stays a plain powerset.

### 1.3 The solver

There is one worklist, a binary heap keyed by `(stratum, priority(n))`. Priority is reverse-post-order over the
node graph for forward analyses and post-order for backward ones. For mode R, a node is pushed only when its bitset
changes. For mode E, it is pushed when its environment changes (jump functions, as in Sagiv-Reps-Horwitz phase 1).
For mode M, it is pushed when the joined input changes. A pop budget per query turns into
`Exhausted → Known::Unknown(Budget)` **for the whole analysis instance**. A partial least fixpoint under-approximates a
may-set, so it is never kept.

### 1.4 Guarantees and proof sketches

- **T1, termination (R) [proof].** A bit (n, d) goes from 0 to 1 at most once, and n is pushed only on a change, so
  there are at most |N|·|D| pushes. Each pop of n scans out(n). Total work is ≤ Σ_n |out(n)| · ⌈|D|/64⌉ · (number
  of times n changes) ≤ E·|D| word operations. With bit-parallel words, the practical bound is E·⌈|D|/64⌉ · k,
  where k is the observed number of changes per node.
- **T1′, termination (E, M) [proof].** In E mode an environment value at (n, d) can only ascend L, whose height is h,
  and the edge functions have height h_F. That gives ≤ |N|·|D|·h pushes. M mode is bounded by the stated height, or
  by widening at the WTO heads (Bourdoncle [lit]). A stated height that is exceeded is `Exhausted`, as in
  `fixpoint.rs` today.
- **T2, soundness [proof, given the per-row obligation].** Obligation (Kani, §5.2): for every row r and every
  concrete step `σ →_r σ'` of `eval`, if the inputs satisfy γ(a) then the output satisfies γ(f_r(a)). This is local
  soundness, `f ∘ γ ⊆ γ ∘ f#`. The solution S is a post-fixpoint: `f_r(S(preds)) ⊑ S(m)` for every node. Induction on
  the length of an `eval` run then shows that every reached concrete state at m is in γ(S(m)). The base case is the
  entry seeds, which γ covers by construction. For the two-run γ (C3), the induction runs over pairs of runs in
  lockstep along the same block sequence. The claim is explicit-flow provenance and does not cover implicit flows.
  §8 says how control dependence is handled.
- **T3, precision [lit].** For mode R/E within one procedure, the MFP solution equals the meet-over-paths solution
  (Kildall; distributivity). Across procedures, applying a summary relation at the call equals the meet over
  realizable paths (Reps-Horwitz-Sagiv 1995; Sharir-Pnueli functional approach). This is what makes the
  CalleeSummary *exact* for distributive facts, not merely sound.
- **T4, determinism [proof].** The least fixpoint of a monotone system is unique, so the worklist order changes only
  the cost. With widening the result can depend on order, so ∇ is applied only at WTO heads in a fixed WTO built from
  dense ids. Readouts are pure. Refusal reasons are chosen by `min` under a total order on `R`, never "the first one
  found". No hash iteration reaches output.
- **T5, must facts by complement [proof].** A greatest fixpoint of intersections `M(n) = g(n) ∩ ⋂ ρ(M(pred))`, with
  each ρ preserving intersections, is the complement of a least fixpoint of unions:
  `¬M(n) = ¬g(n) ∪ ⋃ ρ*(¬M(pred))`, where ρ* is the dual relation. So "promoted set only shrinks" (frame reach),
  `fates.rs:1603`, `certificates/stack.rs:1111` and ValueKind's demand cell U all become mode R over the complement
  ("demotion causes reach"). This holds when D is finite and each ρ is a relation, which is true for all four.
- **T6, stratification [proof].** An analysis may read the *final* solution of an earlier stratum in its transfer,
  even non-monotonically (for example "if L(a) = {d} then ..."). The engine checks at registration that the
  stratum DAG is acyclic. Each stratum is a monotone system over constants, so T1, T2 and T4 apply per stratum.
  Mutual dependence must be declared as one product (C4) or as dynamic edges (T7).
- **T7, monotone edge growth [proof].** Suppose an edge (n, m) is added only when a condition φ(S) holds, and φ is
  monotone in S (a "may" condition: once true, it stays true as S grows). Then the combined system
  `S ↦ F_{E(S)}(S)` is monotone, because more facts give more edges and more edges give more facts. Knaster-Tarski
  then gives a least fixpoint, and termination holds because the edge universe is finite. The *must* condition
  ("the location is exactly ℓ") is **not** monotone in S, which is why C4 option 2 fails: a coarser ADDR in round
  i+1 would remove a round-trip edge that round i used.
- **T8, summaries [lit + proof].** Within an SCC, the summary of each member is a monotone function of the members'
  summaries. Kleene iteration from ⊥ over the finite product lattice reaches the least fixpoint, and the fixed member
  order makes it deterministic.

## 2. The required analyses, concretely

### 2.1 Lane relations, used by every byte-level analysis

A value of w bytes has lanes 0..w−1. The row gives the relation λ ⊆ lanes(in) × lanes(out) from the `value` column:

| `ValueFlow` row | λ (operand lane i → result lane j) |
|---|---|
| `Copy(v)`, `Restored(v)` | i → i |
| `Resize{View}` | i → i for i < w_out |
| `Resize{Zero}` | i → i for i < w_in; high lanes gen `Local` |
| `Resize{Sign}` | i → i, and lane w_in−1 → every high lane |
| `Choice(&[v])` (Phi) | i → i from every input |
| `Shift{a, b}` with b constant by c bytes | i → i ± c; `b` → no lane |
| `Shift` with b not a constant, or by c bits not a multiple of 8 | every lane of a → every lane; b → every lane |
| `Mask{a, b}` with b constant | lane i of a → i if byte i of b ≠ 0 |
| `Sum`, `Difference`, `Product`, `Negation`, `Arithmetic(op)` | carries: lane i → lanes j ≥ i (`Sum`/`Difference`/`Negation`); all → all (`Product`, other `Operation`s) |
| `Test(op)` | every lane → lane 0 |
| `Fragment`, `Loaded`, `Opaque`, `None` | no flow; gen per analysis |

Every row of this table is one Kani obligation per lane relation (§5.2). It is the only place where "which result byte
depends on which operand byte" is stated. Today that rule is written in each of `liveness.rs`, `demand.rs`,
`site_boundary.rs` and the eight walks of `recover_interface.rs`.

### 2.2 VALUE

- **Origin, mode R, forward.** `D = lanes × {Local, EntryArg, EntryForeign, CallResult, CallLeftover, Unstated}`,
  which is ≤ 16 × 6 = 96 bits, two words.
  - Gens:
    - `Entry(s)` gives `EntryArg` if s is a convention argument slot and `EntryForeign` otherwise;
    - a constant or a `Resize{Zero}` high lane gives `Local`;
    - `Def(k, s)` gives `CallResult(lane)` when `Summary(g).results` holds s, and `CallLeftover` when
      `Summary(g).keeps` does not hold s and the result does not either;
    - `RegisterWrites::{UserOutput, Unstated}` gives `Unstated`.
  - The relation is λ above, with the kind carried unchanged. `Arithmetic` mixes values but keeps the kinds, because
    origin is "made from".
  - Readout per (v, lane): `Known<OriginSet, ValueRefusal>`. `Mixed` is the readout `S ∩ Value ≠ ∅ ∧ S ∩ Garbage ≠ ∅`
    (§3).
- **Demand, mode R, backward.** `D = bytes × {Own, HandedOn, SaveArea, Homed}`, also ≤ 96 bits.
  - Seeds: a stored value, a store or load address, a branch selector, a `Return` target and an `Exit(s)` with s a
    stated result give `Own`. A `Use(k, s)` with s ∈ `Summary(g).reads.may` gives `HandedOn`. A store to the frame
    whose round-trip readout (MEMORY) reloads into a restore of the same entry register gives `SaveArea`.
  - The relation is λ reversed (ρ*).
  - Per-function readout: `EntryReads{may = {s : Entry(s) has any demand bit}, must = …}`. For `must` I use T5: the
    complement problem "some path from entry to an exit avoids an Own read of s" is mode R on `Block` nodes.
  - Which call a HandedOn came from (needed for MayHandOn's `{s}` and for the D794 cut) is not a fact bit, since that
    would make D per-call. It is a readout: one forward pass from each `Entry(s)` over the same Csr, so
    O(|slots|·(V+E)) and only when a `Use` is reached.
- **`RaEscapes` for CONTROL.** This is mode R reachability from `Entry(return-address slot)` to any store-value or
  call-use node.

### 2.3 MEMORY

- **ADDR, modes R and E together (the IDE formulation).**
  - `D = Roots ∪ {Scalar, Opaque}`, with Roots = {Formal(k), Global(g), Frame, Pointee(load id)}, interned per
    function as dense ids.
  - The E-mode value per root is the offset in the flat lattice `{⊥ < c ∈ ℤ/2^64 < ⊤}`. The edge family is
    `F = {λo. o + c} ∪ {λo. ⊤} ∪ {λo. ⊥}`. It is closed under composition (`(+c₁)∘(+c₂) = +(c₁+c₂)` mod 2^64) and
    under join (`+c ⊔ +c' = ⊤`-function when c ≠ c'), and it is distributive. This is Sagiv-Reps-Horwitz's linear
    constant propagation restricted to a = 1.
  - Edges: `Copy`, `Resize{View}` at full pointer width and `Choice` give identity. `Sum{a, b, scale}` gives the
    root edges from both operands: `+c` on a's roots when b is the constant c·scale, and `λ⊤` otherwise. Which side
    is the pointer is not chosen. Both flow, and the readout decides. The `Scalar` bit is not an edge. It is
    `Scalar(a) ∧ Scalar(b)` ("may be a pure number"), a one-bit mode M node transfer that is monotone but not
    distributive. Without it, `p + i` would read as Mixed. A
    constant ≥ 4096 that lies in a mapped section gens `Global(g)` at offset c. A constant < 4096 gens `Scalar`
    under the premise `LowUnmapped` (LOW(12)). `Entry(s)` gens `Formal(k)`. The stack pointer at entry gens `Frame`
    at 0. A load gens `Pointee(id)`. `CallDefine`, `UserOutput` and `Unstated` gen `Opaque`.
  - **Ruling 1 (Mixed)** is a readout, not a lattice change. If `Scalar ∈ S` and any root is in S, the result is
    `Unknown(Mixed)`. A phi of a number and an address therefore reaches Mixed with no special case, because the phi
    only unions.
  - **Ruling 2 (base − base)** is the other non-distributive row, `Difference{a, b}`, a mode M node transfer inside
    the same system. Write R_a and R_b for the root sets.
    - Root part:
      - if R_b = ∅, it is R_a with offset −c (or ⊤);
      - if R_a = R_b = {r}, it is ∅ and `Scalar` is set, with offset `o_a − o_b` when both are constants;
      - if R_a ≠ ∅, R_b ≠ ∅ and R_a ∪ R_b has more than one root, it is `{Scalar, Opaque}`;
      - if R_a = ∅ ≠ R_b, it is `{Opaque}` (a number minus an address).
    - Scalar part: `Scalar(a) ∧ Scalar(b)`, as for `Sum`. Opaque in either operand gives Opaque.
    - Each case's output contains the output of the case before it, in the order pending, then same base, then
      different bases. So the transfer is monotone in set order and needs no stratum (T6). The readout goes Scalar,
      then Unknown. Kani checks monotonicity exhaustively over 3 roots, the Scalar and Opaque bits, and 2 offsets
      (§5.2).
  - Readout per v: `Known<AddressBase, BaseRefusal>`. `Bases(S)` with `|S| ≤ 2`; Not if Opaque ∈ S or |S| > 2;
    Mixed as above. Pending means no bit is set, which is the optimistic top of B's lattice, and the least fixpoint in
    reach order is B's greatest. This is the same solution, now with T3's precision theorem.
- **place() and MEMVER (C4, option 1).**
  - The location of a cell access with address value a is `place(a) = {(r, o) : r ∈ roots(a), o = offset(a,r)}`, and
    it is *may*. It grows with S, so T7 applies.
  - MEMVER is mode M over `Loc(b, ℓ)` nodes. L is flat: `unreached < Version(store) < Merged(b) < Opaque`, and the
    join at block b mints `Merged(b)`. This is a node-dependent join, the one real departure from IFDS. It is
    monotone because Merged(b) is fixed per node. A store whose `place` is not a singleton with a constant offset
    makes every location it may touch Opaque (a weak update). A `MemoryEffect::Unknown{Callee}` applies
    `Summary(g).effects`: a write per reached root makes it Opaque, and no write keeps the version under
    `Assumed{FrameIsolation}` for an import.
  - The **dynamic value edges**: a store's value node gets an edge to a load's result node when the store may reach
    the load (a MEMVER version may come from it) and they may alias. This is how ADDR sees a spilled pointer come
    back. The condition is monotone, so ADDR and MEMVER form one system.
  - The *must* facts are readouts after the fixpoint. `Known<MemoryRoundTrip>` is Stated{Decoded} iff the load's
    version is exactly `Version(s)`, s is placed to one location, the widths match and the location does not
    escape. It is Assumed{DataRaceFree} or Assumed{FrameIsolation} per Theorem A″, and Unknown otherwise. The
    location set's `Account<OpenSpan>` is Open iff an Opaque access reaches.
- **EFFECTS, mode R.** Per root, `D = roots × {Read, Write, Escape, Free, Sync}`. A cell access with address a gens
  the kind on every root of a, with the extent taken from the E-mode offsets: `Bytes(o + width)`, or
  `ArgLength(j)`/`Unbounded` when the offset is ⊤ and the index's origin is `EntryArg(j)`. Escape is generated when a
  root reaches a store value or a `Use(k, s)` whose callee summary escapes s. This is the `effects` field of the
  CalleeSummary, read off at `Exit`.

### 2.4 CONTROL

CONTROL is mode R over `Block(b)` nodes with dynamic edges. `D = {Reached}` plus `Account` seeds.

- Seed: entry. Edge universe:
  - CFG edges with control `Falls` or `Transfer`;
  - the `Continuation` edge of each call, added only if `Summary(g).continuation ∈ {Returns, ReturnsTwice}` or
    Unknown;
  - landing-pad edges (call → pad) from r2image's LSDA `LandingPadRow`, added when the call is reached and the
    callee summary does not state `NeverUnwinds`;
  - returns-twice edges: for a call k₀ to a `ReturnsTwice` callee (the r2abi `Continuation` row with its reviewed
    `ContinuationClosure`), an edge from every reached call k after k₀'s continuation whose callee may longjmp
    (Unknown or stated) back to k₀'s continuation;
  - `.cold` absorption: a jump to a fragment whose E3 test (frame version at the jump equals the parent's) holds is
    absorbed as blocks, and otherwise it is a tail call. E3 reads MEMVER over the current edges. An added edge only
    merges versions, so E3 only weakens and the decision moves only from TailCall to Fragment (D846's order). That
    makes it a monotone condition, and T7 applies. CONTROL and MEMVER are one product.
- Account: a reached row with `ControlEffect::Unlisted`, an unresolved `Transfer` target, `Trap` with an unstated
  continuation, or a `ContinuationClosure` that does not cover the callee gens `Open(OpenEdges{reason})`. The readout
  is `ControlAccount(Account<OpenEdges>)`, plus a per-call `Known<Continuation, OpenEdges>`.
- **The edge index** that VALUE, MEMORY and BOUNDARY iterate over *is* CONTROL's solved edge set. So CONTROL is
  stratum 0, except for its .cold and returns-twice loop with MEMVER, which T7 makes one stratum.

### 2.5 BOUNDARY

BOUNDARY needs no solve. It is a readout per call, O(|slots|), over strata already solved (shared-analyses §6.3,
rule unchanged):

- `D_k(s) = origin(Use(k, s))` for a register. In SSA the reaching definition *is* the CallUse operand, so "reaching
  defs" costs nothing. For a stack slot, it is MEMVER's version at `place(sp_k + off(s))`.
- `R_may(G)` and `R_must(G)` are `Summary(G).reads`.
- Verdicts:
  - s ∉ R_may gives NotArg;
  - D ∋ Unstated, or Mixed, gives Unknown;
  - s ∈ R_must with D ∩ Value ≠ ∅ gives Arg;
  - s ∈ R_must with D ⊆ Garbage gives SlotSkipped;
  - s ∈ R_may∖R_must with D ⊆ Garbage gives NotArg;
  - **s ∈ R_may∖R_must with D ∩ Value ≠ ∅ gives `Unknown(MayHandOn{s})`, refused and never guessed.**
  - CONTROL Open gives Unknown(OpenEdges).
- Results: lane l is a result iff `Summary(G).results` states it and `origin(Def(k, l)) ∋ CallResult`. Clobbers come
  from `Summary(G).keeps`.

The readout functions are pure and monotone in their inputs, and each verdict is one of shared-analyses §6.4's
eleven cases. Those cases become the unit tests, and the oracle (§5.1) checks them through runs.

### 2.6 ValueKind (VK1b)

- **L, the flow cell, mode R forward.** `D = {z, s, d, c, Ω}`. Gens:
  - d from an ADDR readout `Bases(S)` with Frame or Global roots;
  - d from a dereferenced address (an `Own` address read in demand, from stratum 1);
  - c from a code address;
  - z/s from constants under ι;
  - z/s from `Test` results;
  - Ω from `Unstated` and `Opaque`.
  The relation is the identity on kinds through `Copy`, `Resize{View}` and `Choice`, and on the pointer side of
  `Sum` and `Difference`. `Arithmetic` gives s.
- **U, the demand cell, gfp by T5.** It is computed as mode R backward over the complement "forbidden kinds".
  - A use as a load or store address forbids {z, s}.
  - A use as a `Product` operand forbids {d, c}.
  - **X22: a compare operand (a `Test` row) contributes no forbidden set.**
  - **X23: a shift or mask operand (any integer-only T6 row) contributes no forbidden set.**
  - The co-addend graft ("a pointer co-addend makes the other addend Scalar") reads the *final* L of the other
    operand. It is non-monotone in L, so it sits in the next stratum (T6): U is stratum k+1 over the final L.
- Readout: kind = L ∩ ¬U.
  - `Known<ValueKind, KindRefusal>` is Pointer iff the kind is in {d, c} with a stated basis.
  - The premises (`Provenance`, `LowUnmapped`, `TypedSource`) are unioned per fact bit (C2).
  - Ω gives Unknown(Open).
  - An empty L ∩ ¬U on a reached value is a contradiction, which means an unsound row. It is a hard error that the
    oracle and Kani are meant to make unreachable.

### 2.7 Everything else, by mode

- **Mode R:** liveness, `demand.rs`, site live bytes (`site_boundary.rs:1617`'s budget becomes T1's bound), reaching
  constants (height 2 is the readout of a 2-bit fact), frame reach and fates (T5), and the eight walks of
  `recover_interface.rs`. Those walks are origin and demand readouts: `read_on_entry` = `EntryReads`,
  `written_at_returns` = origin at `Exit`, `lane_supply` = λ, and `dependents_of` = forward reach.
- **Mode E:** linear constants for SCCP's constant half.
- **Mode M:** value ranges (strided intervals, widening at WTO heads, which is today's `wto_sparse`), SCCP's
  executable-edge half (a conditional edge is a dynamic edge under the monotone condition "selector may be k"),
  MEMVER and base − base.

## 3. Known<T, R>, Account and premise union

- **Fact bit to Known.** Each readout maps a solved state to `Known<T, R>`:
  - `Held(Fact{value, basis, Q})` when every bit it read is free of Ω and `Unknown` causes. Q = ∅ gives `Stated{basis}`,
    and Q ≠ ∅ gives `Assumed{Q}`.
  - `Unknown(r)` when a refusal bit is set, where r is the `min` under R's total order (T4).
- **Premise union, C2 option 2.**
  - Each row instance carries `Q_e: Premises(u16)`. Examples: `LowUnmapped` on the small-constant gen, `FrameIsolation`
    on an import's no-write effect, `DataRaceFree` on a round trip through an escaping location, and `TypedSource` on
    a DWARF seed.
  - Each (node, fact bit) carries `q(n, d) = ⋃ { Q_e ∪ q(n', d') : (n', d') contributed (n, d) }`. It propagates with the
    fact in the same pop.
  - This is a second monotone component of height 16 per bit, so T1 still holds with |D| scaled by 17.
  - The readout's Q is the union of q over **exactly the bits it read**. That is LU, and it gives Mono-V for every
    granted view `G` for free: `granted(G)` holds iff Q ⊆ G, and Q only grows.
  - An `and_seq` readout whose left operand is a held `false` does not read the right one, so it does not union the
    right one's premises. This is LU's "read is exact", N8.
- **Account.** `Account<C>` per index is the same machinery: a reached Open seed (Unlisted, Unstated read,
  `OpenSpan`) sets an account bit. Per function, `Account` is the union of those bits on the nodes the index covers.
  An index is never `Complete` when a reached row is Unstated.
- **The rule for partial results.** Exhausted refuses the whole instance as `Unknown(Budget)` (§1.3). There is no
  per-node "best effort".

## 4. Interprocedural: summaries, SCCs, demand and incrementality

- **The summary is the analysis's exit state as a function of its entry state.** In mode R/E, with symbolic entry
  facts (`Entry(s)` gens a fact tagged s), the solved `Exit` and `Use` nodes give a relation `entry facts → exit
  facts`. That relation is the IFDS summary edge, and it is the `CalleeSummary`:
  - `reads` = demand at `Entry`: may as computed, must by T5;
  - `results` = origin at `Exit(s)`. `EntryArg(j)` through identity means "returns its argument j", and the ADDR
    offset gives `Formal(0)+0` for memcpy-shaped returns;
  - `keeps` = the slots where `Exit(s)` has exactly `{EntryArg/EntryForeign of s}` through `Restored` (identity edge
    function). Clobber is the complement within the convention;
  - `effects` = EFFECTS at `Exit`;
  - `continuation` = CONTROL's readout at the returns;
  - `account` = the union of the analyses' accounts.
  It is value-equal and address-free, so early cutoff works as adr-perf §3.1 requires.
- **Application at a call is composition.** `Def(k, s)` gens are the callee summary's relation applied to the
  caller's `Use(k, ·)` facts. T3 gives the meet over realizable paths. This is one rule for every distributive
  analysis.
- **SCCs (C6, option 1).**
  - `Summary(scc)` is one query. Members start at ⊥ (reads nothing, results nothing, keeps every slot, which is the
    optimistic start for the *keeps* must-fact by T5's complement, no effects, continuation `NoReturn`, i.e.
    unreached).
  - The members are re-solved in a fixed order (dense function id) until no summary changes. T8 gives termination at
    height ≤ Σ members' summary heights, and the budget refuses the whole SCC.
  - This one driver replaces the five interprocedural fixpoints: `arity.rs:494` (`loop {}`), `program/arity.rs:657/822`,
    `fates.rs:803`, `resolved.rs:534` and the Returns fixpoint in `discovery.rs:502`.
- **Demand and the cut.** A caller demands `Summary(g)` only where a `Use(k, s)` is reached (D794's brackets). The
  cut is the same as adr-perf §3.1: a callee reads its own callees' summaries only where it hands a slot on. An
  unread body is `Unknown`, never ⊥. ⊥ is only the in-SCC starting point.
- **The closed world is a later stratum.** `ClosedRefinement(g)` reads callers' `Use` facts through the reference
  index, and it is demanded only where `Summary(g)` leaves a residual. `Summary(g)` never reads it, so no cycle is
  possible (T6 at program level).
- **Incremental.** `ValueFlow(f)`, each stratum's solution and `Summary` are query values. A byte write re-derives
  `ValueFlow(f)`, the solve re-runs per function (no in-place incremental IFDS; see §8), and early cutoff on
  `Summary` equality stops the wave at callers.

## 5. The three soundness layers, built in

The engine fixes one interface per analysis: `rows → relation / edge fn / transfer`, `γ`, `readout`. All three
layers consume only that interface, so a new analysis gets all three by implementing it.

### 5.1 The differential oracle (r2il::eval is the truth)

- **Programs.**
  - Generated programs are random `R2ILOp` CFGs over a small register file, with stack and globals. A generator per
    analysis family supplies templates that reach the interesting facts: spill and reload, `base − base`, phi of a
    number and an address, a pass-through wrapper (MayHandOn), save and restore, setjmp, and a pad. This is the
    YARPGen idea.
  - Generated callees are themselves IL. The harness *enters* them, because `eval` never does, and it records each
    callee's entry slots read-before-written, its writes and its returns.
  - No UB filter is needed: only "the run did not stop".
  - Real code: corpus functions run from random entry states, as `oracle.rs` does today. A run that stops
    `Unmodelled` (`CallOther`) is a prefix, and only facts at points before the stop are judged.
- **Mapping runs to claims.** Each `ValueId` records its defining IL op index and storage. A Phi is the storage's
  value at block entry. `Def(k, s)` is the storage after the call returns. `eval`'s `take_accesses` gives the last
  writer per byte, which is used for MEMVER.
- **γ per fact class (C3, option 1).**
  - One run: ADDR (`v = base_r + o`, where the harness knows the concrete values of entry args, frame and globals);
    MEMVER and the round trip (the loaded bytes' last writer is the stated store); CONTROL (every executed transfer
    is an edge of the index when Account is Complete); BOUNDARY results; EFFECTS (every concrete access lies in the
    stated roots and extent).
  - Two runs: origin, demand, `EntryReads` and kind demand. Perturb the sources outside the claim (entry slots not in
    S, call results not stated, or the bytes of v outside the demand mask, overwritten at v's definition). If both
    runs take the same block sequence and the claimed point differs, the claim is refuted. A pair whose paths differ
    is discarded and counted, so a claim tested only by discarded pairs is reported as untested, not passed.
- **Facts under premises** are judged only in runs that satisfy the premise (for example, no harness write between
  the store and the load for FrameIsolation). Facts under `DataRaceFree` are skipped *by premise* and counted.
- **Gate.** A run that contradicts any `Held` fact fails. An `Unknown` fact is never judged. The proportion of facts
  that are Held is reported so that a refusal storm is visible.

### 5.2 Kani: proven once per lattice, once per row

- **Once per mode, generic.**
  - `BitSet<N>` as a join-semilattice: partial order, join is the lub, ⊥, and height N. Proven over `[u64; 2]`.
  - The premise component: union is monotone, and `granted` is monotone (Mono-V).
  - The IDE family `F_add`: closure under composition and join, associativity, distributivity, and height 3. Proven
    with symbolic u64 c, which is cheap because it is only addition.
  - 𝕂_Ω: exhaustive over its 32 elements.
  - MEMVER's flat lattice with node-minted Merged: laws plus monotonicity of the node join.
- **Once per row, for each lane relation λ.** Non-interference: for all operand words x, x′ that agree on the lanes
  that λ maps into the result lane j, `apply(op, x)` and `apply(op, x′)` agree on lane j. Bounds:
  - widths 1, 2 and 4 bytes fully symbolic for every `Operation`;
  - 8 bytes for bitwise, add, sub, shifts (with a symbolic amount) and resize;
  - `Product`, `Div` and `Rem` at ≤ 4 bytes, because SAT blow-up on 64-bit multiply is known; 8 bytes for those is
    covered by the oracle;
  - floats are checked only on `Test` (lane 0) and `Resize`.
- **Per E-row.** `Sum` with a constant: `γ(o) ⇒ γ(o + c)` mod 2^64 at u64.
- **Per M-row.** The base − base transfer: monotone in both arguments (for sets over 3 roots × 2 offsets,
  exhaustive), and sound: `(r + o₁) − (r + o₂) = o₁ − o₂` at u64.
- **Per readout.** Monotone in its inputs, and LU: the premises the readout returns are exactly the union over the
  bits it read.

### 5.3 Per-function SMT validation, three stages (C5, option 2)

1. **Certificate check, solver-free, O(V+E)** (Besson-Jensen-Pichardie). Recompute one transfer per node from the
   stated solution and check `f(S(preds)) ⊑ S(n)` together with the seeds. This checks the *engine*: worklist bugs,
   missed dynamic edges, or a cache serving a stale solution. It runs always, in release builds too, and it costs
   less than one solve.
2. **Row instances against the IL, block-local SMT.** For each instantiated row whose abstract inputs are not ⊤, check
   the instance's local soundness against the op's bit-vector encoding, which is generated from the same `apply`
   made generic over a word domain (`Word`, `kani::any`, `z3::BV`). This catches table-vs-IL drift that Kani's
   bounded widths cannot: wide multiply, and a lift that writes a storage the row does not list. The budget is
   10 ms per query, and on Timeout or `Unencodable(op)` the result is
   `Known::Unknown(ValidationRefused{…})` on that function's facts that read the instance.
3. **Relational, budgeted.** Self-composition of the function's blocks to check one-run facts (ADDR offsets, round
   trips) inductively, and two-copy self-composition for the BOUNDARY-critical dependency facts only (the
   `Use(k, s)` origins that decide Arg/NotArg). The budget per function is stated per binary (default 2 s per
   function and 16 queries). A miss refuses the BOUNDARY verdict as `ValidationRefused{Timeout}`, which renders as a
   residual. It runs in the certification gate, not in every `pdd`.

## 6. Complexity with the dense-id layout

- **Layout.**
  - `NodeId = u32`: values first (`ValueId` is the prefix, so `IdVec<ValueId,_>` views are zero-copy), then slot and
    call nodes, then `Loc` nodes and blocks.
  - `Csr<NodeId>` forward and reverse, with edge labels in a parallel `Vec<EdgeLabel{row: u32, lanes: u16}>`. Lane
    relations are interned per `(ValueFlow, widths)`, giving under 200 distinct entries.
  - State per mode R analysis: `IdVec<NodeId, [u64; ⌈|D|/64⌉]>`, plus a `u16` premise word per bit only for the bits
    set. That is a sparse `IdMap` per node, ordered.
- **Sizes [measured].** `afi` on the large functions:

| Function | insns | blocks | edges | calls |
|---|---:|---:|---:|---:|
| bash `0x55dd0` | 2,920 | 746 | 1,207 | 309 |
| pumasim `0x23fdf0` | 10,362 | 826 | 1,295 | 1,437 |
| 0pack `0x58e3d0` | 12,751 | 59 | 100 | 2,229 |

  Measured ratios: `pdil` of bash 0x55dd0 has 4.86 IL ops per instruction and 4.54 bytes per instruction. The vim row
  in the table below is estimated from vim's largest function, 50.6 KB.
- **Cost [est], `scratch/ide/cost.py`.** Assumptions: V = ops + 16·calls, E ≈ 2V, and the stated heights. Worst-case
  pops over all six byte-level instances (origin, demand, ADDR, ADDR offset, KIND L, KIND U) per function:

| Function | V | E | worst pops, sum of 6 | state + Csr |
|---|---:|---:|---:|---:|
| bash `0x55dd0` | 19 k | 38 k | 1.7 M | 0.6 MB |
| vim largest | 69 k | 137 k | 6.2 M | 2.0 MB |
| pumasim `0x23fdf0` | 73 k | 147 k | 6.6 M | 2.1 MB |
| 0pack `0x58e3d0` | 98 k | 195 k | 8.8 M | 2.8 MB |

  These are T1 upper bounds with bit-parallel words. Real pops are typically 1 to 3 per node, about 3×V per analysis.
  No ns-per-pop figure was measured, so there is no wall-clock claim here. 0pack `0x58e3d0` is boundary-dominated:
  2,229 calls × 16 slots = 36 k boundary nodes, and BOUNDARY's readout is O(36 k).
- **Per analysis:**
  - Mode R: O((V+E)·⌈|D|/64⌉·k).
  - Mode E: O((V+E)·|D|·h_F) with h_F = 3.
  - MEMVER: O((B + stores)·|locations|·3), with the location count capped and `Open(OpenSpan)` past the cap.
  - CONTROL: O(B + E_cfg + candidate edges).
  - BOUNDARY: O(calls·slots).
  - SMT stage 1: O(V+E).
- **Program level [est].** Summaries are at most `slots²` relation bits per function. That is 0.4 M entries for bash,
  1.2 M for vim, 2.2 M for 0pack and 3.9 M for pumasim, i.e. ≤ 16 MB, and it is demand-driven, so a `pdd` touches
  only `C*(f)`. An SCC costs Σ members × rounds, where rounds ≤ the summary height and the budget refuses past it.
- **No repeated scans.** The 8 walks of `recover_interface.rs` and the separate liveness, demand and site-boundary
  passes each scan the function today. In this design they are readouts of ≤ 2 solves over one Csr. Release `pdd`
  timing on 0pack and pumasim is the gate that would show whether this is a net gain. It has not been measured.

## 7. Migration (one roadmap item per step; old path deleted when the new owner lands, D1)

Each step keeps the tree green as follows. The new instance lands, its oracle templates and Kani rows land, the old
code is deleted in the same PR, equivalence runs on x86-64 and aarch64, and the census reads every moved line. A new
Dylint, `ITERATION_OUTSIDE_ENGINE`, ratchets the 118 worklists and 34 `loop {}` sites down, and its exact baseline
falls at each step.

| Step | Lands | Deletes |
|---|---|---|
| E0 | `r2ssa::engine`: `ValueFlow(f)` query, modes R/E/M, budget, T4 heap, the Known readout, premise words; `fixpoint::{forward, forward_on_edges, sparse, wto_sparse}` become thin modes of it; `value` column keeps `Operation`; generic `apply<W>`; Kani for BitSet, F_add, premise laws; oracle harness with γ trait and the eval-entering call driver | nothing beyond re-pointing the 9 driver calls |
| E1 | VALUE origin and demand (the r20-contract `value_flow.rs` stubs become instances); lane-relation Kani rows | `recover_interface.rs` walks, `liveness.rs`/`demand.rs` own solvers, `site_boundary.rs:1617` |
| E2 | CONTROL with dynamic edges (pads, returns-twice, .cold under E3) | `forward_on_edges` callers' bespoke edge logic; `discovery.rs` Returns worklist moves to E6 |
| E3 | ADDR as R+E, base−base as M row; VK1a's `address/provenance.rs` becomes the instance | `address.rs` match and VK1a's own sparse transfer |
| E4 | MEMVER + place + dynamic store→load edges, EFFECTS | `build_memory_ssa`'s own forward, frame reach rounds (`walk.rs:1242`, T5), `fates.rs:1603`, `certificates/stack.rs:1111` gfps |
| E5 | ValueKind L/U (VK1b) directly on engine, X22/X23 as absent rows | the r2types pointer readers (VK1a ruling: same PR, no projection) |
| E6 | SCC summary driver; `CalleeSummary` read off exit states | `arity.rs:494` `loop {}`, `program/arity.rs:657/822`, `fates.rs:803`, `resolved.rs:534`, `discovery.rs:502` fixpoints, `PreparedCalleeSummary` |
| E7 | BOUNDARY readout | `convention_call_boundary` logic, `reaching_stack_slot_value`, `reaching_abi_value_at` |
| E8 | mode M ports: value ranges, SCCP, reaching constants; SMT stages 1-3 | `optimize.rs` worklists, `reaching_constant.rs:442`, `values.rs` own driver |

The order follows the strata. CONTROL's edge index is needed by everything, but VALUE is first because its contract
stubs exist and it deletes the most walks. E2 depends on E4 only for the `.cold` E3 test, which lands in E4 as the
declared CONTROL×MEMVER product.

## 8. What this angle does badly, and what covers it

1. **Non-distributive and relational domains** (ranges, SCCP conditions, base − base, loop bounds, `x < y`). IFDS
   brings no precision there. They are covered by mode M with WTO widening, which is the same engine, but T3 does not
   apply. Relational domains such as octagons are out of scope, and a fact that needs one stays Unknown.
2. **Implicit flows.** Value-flow edges ignore control dependence, so origin and demand are explicit-flow facts.
   Their γ is "on the same path" (§5.1). Facts that need "this branch depends on s" (MayHandOn through a branch) get
   one extra relation: a selector's demand bits flow to the blocks it controls through the CONTROL post-dominance
   Csr. That is O(E), but it is an extension I have not checked.
3. **IFDS assumes a fixed supergraph.** The dynamic edges (T7) and node-minted joins (MEMVER) leave classic
   tabulation. The engine proves its own T7 instead of citing RHS95. The cost is that the published IFDS complexity
   bound does not apply to those components.
4. **Incremental IFDS within a function is not attempted.** A byte change re-solves the function, and incrementality
   is at the query and summary level only. This is acceptable by the cost model, but a large function edited
   repeatedly pays a full solve each time.
5. **Per-path precision of premises.** C2 option 2 is per fact bit, not per path. A fact reached on one path under
   FrameIsolation and on another without it is reported Assumed. That is sound and deterministic, but coarser than
   option 3.
6. **Points-to.** The `|S| ≤ 2` cap and the per-function root interning give no heap abstraction. Heap facts are
   `Pointee(load)` roots and stay Unknown beyond one dereference.
7. **Context.** The functional summaries are context-sensitive only for distributive facts. Mode M facts (ranges)
   across calls get the callee's summary-level ⊤ unless a later design adds context.
8. **Type inference.** The round-21 solver's powerset classes fit mode R, but `Scheme(g)` unification with subtyping
   is not reachability. It stays r2types' own solver over the engine's facts, which is a known non-goal of this
   engine.
9. **SMT stage 3** doubles the formula for dependency facts and will refuse often on large functions. The oracle and
   Kani carry that load, and refusal renders as a residual.

## 9. What I do not know

- The real pops-per-node, ns-per-pop and memory on the large functions. Nothing was built.
- Whether the op table's lane relations are exact for every `Operation`. The table in §2.1 is my derivation, and
  carries (`Sum` lane i → j ≥ i) are conservative.
- The exact Gen rules for `CallLeftover` and `EntryForeign` beyond shared-analyses §3.1's text, and whether
  `Pointee` roots need load-id interning or a coarser key.
- Whether `oracle.rs`'s run-to-SSA map can be made exact at Phi and CallDefine without lifter cooperation.
- Whether returns-twice edges need the CONTROL post-dominance extension of §8.2 to keep VALUE sound across longjmp.
