# Design: one generic engine as a key-guarded lattice Datalog over dense ids

Status: proposed, 2026-12-25. Angle: declarative Datalog core (Ascent / Flix / egglog style, built in-house).
Inputs: `engine-design/survey.md`, `shared-analyses.md` (VALUE, MEMORY, CONTROL, BOUNDARY and its rulings),
`valuekind.md` (all rulings through 2026-12-25), `adr-perf-design.md` (CalleeSummary, query costs),
`formal-evidence-opsem.md` (op table, Theorem A″), `formal-type-solver.md` (𝕂, T1-T7), repo `doc/adr-one-ir.md`,
`doc/adr-query-database.md`, `crates/r2ssa/src/fixpoint.rs`, `crates/r2il/src/eval*`, `crates/r2source/src/confidence.rs`
on origin/round-20 ecc510f96, op table on r20-l3-opsem / r20-vk1a.
Nothing was built, run, timed or proven. Costs in §6 are bounds computed by `scratch/datalog_cost.py` from
assumed densities, labelled as such.

---

## 0. The choices for you (three options each, from first principles)

Each decision is reduced to its first principle, then to the three strongest options. The recommendation is
marked; the others are real alternatives, not strawmen.

**DP1. What the engine is.** Principle: one owner of iteration, transfers as data, dense-id joins, deterministic,
Kani-checkable.

| | Option | Gains | Costs |
|---|---|---|---|
| **A (rec.)** | In-house *key-guarded lattice Datalog* (KGLD) in `r2ssa::fixpoint`: relations are `IdVec<K, L>` over dense ids, rules are typed Rust values, joins only along declared indexes (`Csr`, functional maps), semi-naive over an `IdSet` delta | O(n) joins by construction; `Known`, budgets, `Exhausted` native; Kani sees plain Rust | we write and maintain the evaluator (~1.5-2.5 kLoC est.) |
| B | Adopt Ascent (lattice relations, BYODS for dense storage) | mature semi-naive and stratification for free | proc-macro code that Kani and Dylints cannot read; hash-indexed by default; general joins invite O(n³) rules; external dependency on a hot path |
| C | Datalog as executable spec only (Soufflé/egglog as a second oracle), production on typed `sparse`/`wto` drivers | no new evaluator | two definitions of each analysis: the spec and the code can disagree (violates one owner) |

**DP2. Non-finite lattices (ranges, strided intervals, affine offsets).** Principle: termination without losing
determinism.

| | Option | Gains | Costs |
|---|---|---|---|
| **A (rec.)** | *Widening strata*: a stratum may declare `∇`; the engine evaluates it under the stratum's Bourdoncle WTO (today's `wto_sparse` schedule), widening at heads, then one descent | ranges stay in the one engine | result depends on the schedule, so the schedule is part of the spec (fixed WTO, fixed id order) |
| B | Finite height only: ranges become budgeted lattices (`P_≤n ∪ {⊤}`), ⊤ is refusal | pure Datalog semantics, unique least fixpoint | loop counters refuse where widening would prove `[0,n)` |
| C | Ranges keep their own AI driver outside the engine | no change to `values.rs` | a second engine; violates the ruling |

**DP3. Interprocedural unit.** Principle: a query costs the facts it demands (adr-perf-design §1).

| | Option | Gains | Costs |
|---|---|---|---|
| **A (rec.)** | One query per call-graph SCC: one engine run over the members' relations (function id as outer key), output `CalleeSummary` per member | replaces the five hand fixpoints; cost = closure demanded | SCC condensation must be a query (D818) |
| B | Whole-program Datalog (Doop style) with a magic-set rewrite for demand | one fixpoint for everything | a supergraph per request; breaks the per-query cost model; cold `afl` pays for all functions |
| C | Per-function queries, cycles returned as `Cycle` values, outer SCC loop in r2engine | finest reuse | iteration leaks into r2engine (second owner of a fixpoint) |

**DP4. Incrementality.** Principle: a no-op write recomputes nothing; writes are rare, bodies are small (median
72-115 B).

| | Option | Gains | Costs |
|---|---|---|---|
| **A (rec.)** | Function-grain recompute inside a query, value-equal `CalleeSummary` as the early cutoff (backdating) | simple, deterministic, matches `query/db.rs` | an edit re-solves its whole function |
| B | DRed / counting inside relations (delete-and-rederive) | sub-function updates | deletion support for lattice relations is subtle (non-invertible joins); little gain at these sizes |
| C | Differential dataflow timestamps | general incrementality | heavy runtime; order nondeterminism to tame; not Kani-checkable |

**DP5. Shape of per-function SMT validation (ruled in production, with budget and refusal).** Principle: check what
Kani could not bound, and only what reaches output.

| | Option | Gains | Costs |
|---|---|---|---|
| **A (rec.)** | Stage A solver-free post-fixedness over all relations, always; stage B per-op local-soundness *instances* at full width for numeric facts that a readout demands, deterministic `rlimit` budget | linear stage A; stage B scales with demanded facts | an op-local query cannot use facts from other ops beyond the stated inputs |
| B | Per-block inductiveness: one query per block conjoining γ of the block's in-facts, the ops, and ¬γ of out-facts | catches composition errors at full width | queries grow with block size; budget refusals on the big 0pack/pumasim blocks |
| C | One query per function | strongest | does not scale past small functions; budget refuses most of what matters |

**DP6. γ for provenance lattices (Origin, ADDR, KIND).** Principle: γ must be defined by `r2il::eval`, never by the
table under test.

| | Option | Gains | Costs |
|---|---|---|---|
| **A (rec.)** | *Labelled eval*: `eval` generic over a value domain `D`; `D = (bytes, labels)` propagates labels by what eval itself computes (identity bytes carry labels, everything else is `Local`) | γ checkable per run and provable in Kani against the same `apply` | the identity-byte rule needs its own Kani proof against `apply` |
| B | Dynamic slicing of a plain trace afterwards | no change to eval | slow, and a second definition of dependence |
| C | Twin runs only (non-interference: perturb, compare) | no labels | only checks demand-like facts; cannot check Origin = CallResult |

DP6 B and C are kept as tools anyway: C is the oracle for demand (§5.1).

---

## 1. Mathematical model

### 1.1 Objects

- **Program EDB.** After seal, the op table and the IR give base relations over dense ids (`ValueId`, `InstId`,
  `BlockId`, `CallId`, `LocId`, `FnId`), all built once in O(I):
  `def(v,i)`, `operand(i,n,v)` (Csr), `inblock(i,b)`, `cfg(b,b')` (Csr), `entry(v,s)`, `calluse(k,s,u)`,
  `calldefine(v,k,s)`, `callee(k,g)`, and the table columns as functional relations
  `val(i): ValueFlow`, `mem(i): Known<MemoryEffect,UnplacedEffect>`, `reg(i): RegisterEffect`,
  `ctl(i): ControlEffect`, `fault(i): Faults`, plus eval's `op(i): r2il::eval::Operation` (gap (c)1 of the survey:
  the `Arithmetic`/`Test` rows are refined by the operation, not by a coarser column).
  Statement EDB: r2abi rows (`Continuation`, `noreturn`, prototypes, syscall rows), LSDA `pad(k,b)`, `ConventionModel`.
- **An analysis** is `A = (L, ⊑, ⊥, ⊔, h or ∇, γ, R, ρ)`:
  - `(L, ⊑)` a join-semilattice in *iteration order* (higher = fewer guarantees; optimistic tops such as ADDR's
    `Pending` are this order's ⊥);
  - `h` a stated height, or a widening `∇` (DP2);
  - `γ : L → P(Σ)` monotone, Σ the concrete states of `eval` at the key's program point (for provenance lattices,
    labelled states, DP6);
  - `R` a set of rules `H(k) ⊒ f(B₁(k₁),…,Bₙ(kₙ)) :- guard`, where each `kᵢ` is reached from the anchor by declared
    index lookups (key-guarded), `f` is the transfer for one op-table column row, and each body atom is tagged
    `mono` (f is monotone in it) or `anti` (it is read through a downward-closed test, e.g. "⊆ Garbage", "∉ R_may");
  - `ρ : L × Annot → Known<T,R>` the readout (§3).
- **Lattice relation.** `Rel<K: DenseId, L>` stores exactly one `L` per key (a functional dependency); a derived
  tuple is joined in. Boolean relations are `Rel<K, bool>`; set relations `Rel<K, SmallSet>`; a relation with a
  non-dense key (edges added by CONTROL) is `Rel<BlockId, P(BlockId)>`, a successor overlay.

### 1.2 Evaluation

The engine builds the predicate dependency graph from the rules; its SCCs are strata. **Stratification law:** an
`anti` edge must point to a strictly lower stratum. A negative cycle is rejected when the analysis program is
built (a unit test per program; a Dylint that every program is built in a test).
Within a stratum the engine runs *pull* semi-naive evaluation:

```
Δ := keys whose rule inputs changed (initially every key with a seed), an IdSet per relation, ordered by id
while Δ ≠ ∅:
  k := min-id key in the earliest relation of Δ     (deterministic)
  new := ⊔ over rules r with head key k of f_r(current inputs)
  if new ⋢ X(k): X(k) := X(k) ⊔ new; moves(k) += 1; if moves(k) > h: return Exhausted{k}
                 Δ ∪= readers(k)                    (static Csr + dynamic overlay)
```

Pull (recompute the head from all current inputs) instead of push-delta is required because the transfers are not
distributive (interval product, Lemma R2's two-base rule); for distributive rules the two coincide.

### 1.3 Guarantees and proof sketches

**T1 Termination.** In a finite-height stratum each key moves at most `h` times (each move strictly ascends), so the
loop body runs at most `Σ_k (1 + h·|readers(k)|)` times. With `∇` (DP2 A), a WTO head moves through `∇`, which makes
every ascending chain at a head finite (the definition of widening), and Bourdoncle's theorem bounds the rest.
Exceeding `h` is `Exhausted`, which is refused, never kept (fixpoint.rs's existing contract).

**T2 Soundness (given sound transfers).** Let `X` be any assignment with (i) seeds: `init_p ⊆ γ(X(p))` at entry
points, (ii) *post-fixedness*: `X ⊒ T#(X)`, and (iii) *local soundness* of each rule: for every concrete step
`s →_i s'` of `eval` at op `i`, `s ∈ γ(inputs)` implies `s' ∈ γ(f_i(inputs))`. Then every reachable state at `p` is
in `γ(X(p))`. Proof by induction on run length: the base is (i); the step uses (iii) to get
`s' ∈ γ(f_i(X(p)))`, then (ii) `X(p') ⊒ f_i(X(p))` and monotone γ give `s' ∈ γ(X(p'))`. ∎
Three consequences shape the design:
- Soundness needs post-fixedness, not least-ness or termination order. So the evaluator need not be trusted: a
  linear checker re-establishes (ii) on its output (Besson-Jensen-Pichardie; CompCert/Verasco's "unproven solver,
  proven checker"). That checker is SMT stage A (§5.3).
- Optimistic analyses (ADDR's `Pending`, SCCP's ⊤, MEMVER's unreached) are sound because their ⊥ has `γ(⊥) = ∅` for
  unreached points, and the result is a fixpoint.
- Greatest-fixpoint analyses (fates `:1603`, stack certificates `:1111`, frame reach, KIND's demand cell U) are the
  least fixpoint of the dual order. T2 covers them unchanged; no special driver.

**T3 Determinism.** In a finite-height stratum the result is the unique least fixpoint (Tarski), so it is independent
of schedule; the schedule is still fixed (min-id) so `Exhausted` evidence and work counts are reproducible. In a
widening stratum the result depends on the schedule, which is fixed by the WTO (built from RPO in id order) and the
id order inside components. No hash iteration exists in the engine (`IdVec`, `IdSet`, `Csr` only).

**T4 Stratified negation is sound.** An `anti` read happens after its stratum is final, so the test reads a fixpoint
value; the downward-closed test cannot be invalidated later. Upward-closed tests on a lattice value
(`memver(b,RA) ⊒ Merged`) are monotone and allowed inside a recursive stratum (the Flix rule). This is what lets
CONTROL, MEMVER, ADDR stratum 1 and VALUE origin share one recursive stratum (§2.3).

**T5 Budgets are lattices.** Every budget is a truncation `P_≤n(X) ∪ {⊤_refused}`: adding past `n` jumps to ⊤, which
is monotone and has height `n+1`. So "a cap that silently keeps a partial result" (AGENTS D11) cannot be written:
the cap's value is the refusal element, and ρ maps it to `Unknown(Budget)`.

---

## 2. The analyses as rules

Notation: `H(k) ⊒ e :- body`. `[anti]` marks a read of a lower stratum. Row names are op-table rows; each
analysis's transfer table is one exhaustive `match` per column with no `_` (`WILDCARD_OVER_OP`). That match is the
analysis's `f`; it is data handed to the engine, not a pass.

### 2.1 VALUE: per byte-lane origin and entry demand

```
rel origin[(ValueId, Lane)] : P{Local, EntryArg, EntryForeign, CallResult(l), CallLeftover, Unstated}   h = 6
origin(v,l) ⊒ {}                         -- ⊥: an unreached value contributes nothing
origin(v,l) ⊒ {Local}                    :- def(v,i), reached(inblock(i)), reg.writes(i)=Output, val(i) ∉ {Copy, Resize View}
origin(v,l) ⊒ origin(s, lane_of(i,l))    :- def(v,i), val(i) ∈ {Copy(s), Resize{src:s, extend:View}}   -- Copy/Extract/Insert lanes
origin(v,l) ⊒ origin(a,l)                :- def(v,i), reg.reads(i)=Merge, operand(i,_,a), reached_edge(a→i)
origin(v,l) ⊒ {CallResult(l)}            :- calldefine(v,k,s), l ∈ result_lanes(k)              -- Stated SourceCallResult
origin(v,l) ⊒ {CallLeftover}             :- calldefine(v,k,s), l ∉ result_lanes(k), clobber_proven(k,s)
origin(v,l) ⊒ {CallLeftover} ∪ origin(u,l) :- calldefine(v,k,s), [anti] ¬clobber_proven(k,s), calluse(k,s,u)
origin(v,l) ⊒ {Unstated}                 :- calldefine(v,k,s), [anti] ¬clobber_proven(k,s), no calluse(k,s,_)
origin(v,l) ⊒ ALL ∖ {EntryArg}           :- calldefine(v,k,_), [anti] result_unproven(k)
origin(v,l) ⊒ origin(s,l)                :- def(v,i), reg.writes(i)=Restored, val(i)=Restored(s)
origin(v,l) ⊒ {Unstated}                 :- def(v,i), reg.writes(i) ∈ {UserOutput, Unstated}
origin(v,l) ⊒ {EntryForeign}             :- entry(v,s), own_interface_exact(f), s past it      -- EDB statement (hole a)
origin(v,l) ⊒ {EntryArg}                 :- entry(v,s), s ∈ Slots(κ_f), [anti] ¬(own exact ∧ s past)
origin(v,l) ⊒ {EntryForeign}             :- entry(v,s), s ∉ Slots(κ_f)                         -- callee-saved etc.

rel demand[ValueId] : ByteMask × P{Own, HandedOn(k), SaveArea, Homed}    h ≤ W + 4 + calls (budgeted, T5)
demand(a) ⊒ bytes(i,n,demand(v))         :- def(v,i), operand(i,n,a), reg.reads(i) ∈ {Operands, Merge}
demand(u) ⊒ (ALL, {HandedOn(k)})         :- calluse(k,s,u), s ∈ r_may(callee(k))      -- mono: r_may only grows
demand(a) ⊒ (ALL, {Own})                 :- mem(i)=Cell{addr:a,..} | Cell{write:Exactly(a)|From(a)}
demand(a) ⊒ (ALL, {Own})                 :- ctl(i) ∈ {Transfer{cond:a}, Switch{selector:a}}
demand(r) ⊒ (result_row_lanes(f), {Own}) :- ret(i), returns(i,r)          -- row None ⇒ gap ResultUnstated (S8)
demand(u) ⊒ (bytes, {SaveArea})          :- restored_pair(i,u)            -- saved_register.rs's pair, as a rule
gap_value(f) ⊒ {UnstatedRead}            :- reached(inblock(i)), reg.reads(i)=Unstated
gap_value(f) ⊒ {UnboundedReads}          :- calluse(k,_,_), r_may(callee(k)) = ⊤
```

`r_may(g)` is `EntryReads.may` of `g`'s `CalleeSummary`: a lower query (other SCC) or the same recursive stratum
(same SCC, §4). Readout: `EntryReads.may = {s | entry(v,s), demand(v) ≠ ∅}`, `must` = floor homes demanded on every
path (a must-relation `undemanded_on_some_path[Storage]`, lfp in dual order), `RaEscapes` = `demand` readers of the
entry RA value include anything but `SaveArea`.

### 2.2 MEMORY: ADDR, MEMVER with Account, EFFECTS

One classifier, `place(i) = MemoryEffect::place(mem(i), addr, summaries)`, is a *derived relation*, not a function
three strata call: `placed(i) : Known<P_≤2(LocId), Unplaced>`.

**ADDR** with the 2026-12-25 rulings. Iteration order:
`Pending (⊥) < Bases(S), |S| = 1 < Bases(S), |S| = 2 < Mixed < Opaque`, plus `Scalar` with `Scalar ⊔ Bases(S) = Mixed`
(ruling: a merge of a number and an address is `Unknown(Mixed)`, never the address). `S ⊆ {Formal(k), Global(g),
Frame(off), Pointee(r)}` each with an affine offset; |S| > 2 jumps to `Mixed` (T5). Height 5.

```
rel addr[ValueId] : AddrL
addr(v) ⊒ Bases{Frame(0)}                 :- entry(v, sp)
addr(v) ⊒ Bases{Formal(j)}                :- entry(v,s), s = slot_j(κ_f)          -- stratum 3 only (below)
addr(v) ⊒ addr(s)                         :- def(v,i), val(i)=Copy(s)
addr(v) ⊒ shift(addr(a), c·scale)         :- def(v,i), val(i)=Sum{a,b,scale}, const(b,c)
addr(v) ⊒ Bases{base(addr(a)) ∪ Global(g)}:- val(i)=Sum{a,b}, placed_global(b,g)      -- S6: no longer picks the formal
addr(v) ⊒ keep_base(addr(a))              :- val(i)=Sum{a,b}, addr(b)=Scalar           -- D815 IntegerUse
addr(v) ⊒ Mixed                           :- val(i)=Sum{a,b}, addr(a),addr(b) both non-Scalar (X7: nothing decided)
addr(v) ⊒ Scalar                          :- val(i)=Difference{a,b}, same_base(addr(a),addr(b))   -- ruling: base−base
addr(v) ⊒ Mixed                           :- val(i)=Difference{a,b}, different_bases(addr(a),addr(b))
addr(v) ⊒ ⊔ addr(a)                       :- reg.reads(i)=Merge, operand(i,_,a)         -- Scalar ⊔ Bases = Mixed
addr(v) ⊒ Bases{Pointee(root(addr(p)))}   :- mem(i)=Cell{addr:p, read:Exactly(v)}, [anti] ¬round_trip(i)
addr(v) ⊒ addr(stored(i))                 :- val(i)=Loaded, round_trip(i) Held            -- spill reload, with premises
addr(v) ⊒ Scalar                          :- val(i) ∈ {Product, Shift, Negation, Test, Arithmetic(op) with op integer-only}
addr(v) ⊒ Opaque                          :- calldefine(v,..) | reg.writes(i) ∈ {UserOutput, Unstated}
```

Strata (VK1a's three, now derived by the engine rather than hand-ordered): stratum 1 = rules without `Formal`/
`Pointee`/`Loaded` (frame expressions) in the recursive CONTROL/MEMVER component; stratum 3 = the full rule set,
which only refines keys stratum 1 left `Pending`, so no stratum-2 fact is invalidated (stated as a lemma and checked
by stage A: stratum 3's output agrees with stratum 1 on every key stratum 1 moved).

**MEMVER** per `(BlockId, LocId)`, flat in iteration order `unreached < Version(i) < Merged(φ_{b,ℓ}) < Opaque`
(h = 3), locations dense (`LocId` = frame and global objects, `Escaped(space)`, `Unplaced`; LX2's dense ask):

```
memin(b,ℓ)  ⊒ memout(p,ℓ)                 :- succ(p,b)                       -- succ = cfg ∪ CONTROL overlay
memout(b,ℓ) ⊒ fold_ops(b, ℓ, memin(b,ℓ))  -- block transfer: per op, by mem(i):
   Cell, placed(i) = {ℓ}         : Version(i)                      (strong)
   Cell, placed(i) ∋ ℓ, |placed|=2 : current ⊔ Version(i) = Merged (weak)
   Block{dst,count}              : may-def over [off, off+count) or [off,∞) with gap OpenSpan
   Order(_), or ordering ≠ Plain : Version(i) for every Escaped ℓ        (R1: never a round-trip anchor)
   Unknown(Callee) at k          : Version(i) for ℓ ∈ map(effects(callee(k)), may_args(k)) ∪ frame_reach.call(k) ∪ Escaped
                                    import, ℓ non-escaping frame slot: keep version, annot += FrameIsolation
   Unknown(UserOperation{in})    : Version(i) for roots(in) ∪ Escaped
   Unknown(Unimplemented|Allocation), or placed(i) = Unplaced : Version(i) for Unplaced; gap_mem ⊒ {OpenSpan}
   None                          : identity
round_trip(i_load) : Known<MemoryRoundTrip>   (readout, Theorem A″)
```

The call row maps the callee's effects through **`may_args(k)`** (ADDR of every `calluse` in `R_may(callee)`), not
through BOUNDARY's exact argument decision. That is the stratification's consequence: BOUNDARY reads MEMVER with
`anti` tests, so MEMVER cannot read BOUNDARY. The may-set is an over-approximation, so it is sound and only more
conservative where `R_may ∖ R_must` is non-empty, which BOUNDARY refuses anyway (MayHandOn).

**EFFECTS** per `(FnId, Root)`: `Kinds ⊆ {Read, Write, Escape, Free, Sync}` × `Extent` chain
`None < Bytes(n) < ArgLength(j) < Unbounded`, with `gap_effects(f) : P(SummaryGap)`:

```
effect(f,r) ⊒ (Read|Write, Bytes(w))  :- mem(i)=Cell{width:w,..}, placed(i) ⊆ roots r
effect(f,dst) ⊒ (Write, ext(count))   :- mem(i)=Block{dst,count}  -- ArgLength(j) if count is formal j, Bytes(c), else Unbounded
effect(f,r) ⊒ (Sync, ·)               :- mem(i)=Order(_) | Cell{discipline:Linked|Atomic|..}
effect(f,r') ⊒ map_formal(effect(g, Formal(j)), u) :- callee(k)=g, calluse(k, slot_j, u), r' ∈ roots(addr(u))
```

### 2.3 CONTROL: account, continuations, returns-twice, landing pads, `.cold`

```
rel reached[BlockId] : bool                rel succx[BlockId] : P_≤budget(BlockId)     -- the overlay
rel cont[CallId] : ⊥ < {Ordinary, Never, ReturnsTwice, ByArgument(n)} < Open(cause)
rel gap_ctl(f)  : P{Indirect, Continuation, ReturnTarget, Unlisted, UnwindGap, Fragment, ReturnAddressEscapes}  h = 8
rel absorbed(f) : P_≤region_budget(EntryId)

reached(entry_f) ⊒ true
reached(b') ⊒ true            :- reached(b), succ(b,b')                     -- succ = cfg ∪ succx
reached(c)  ⊒ true            :- reached(b), call k in b, cont(k) ∈ {Ordinary, ReturnsTwice}, c = fallthrough(k)
cont(k) ⊒ row.continuation    :- callee(k)=import g, bound row(g) Stated     -- names alone never bind
cont(k) ⊒ Never               :- row(g).noreturn = Stated(true)
cont(k) ⊒ ByArgument(n)       :- syscall row, const(nr_value(k), n) under Stated kernel (D829)
cont(k) ⊒ Ordinary            :- callee(k)=local g, summary(g).account = Complete, summary(g).ra_escapes = Held(false)
cont(k) ⊒ Open(ReturnAddressEscapes) :- callee(k)=local g, summary(g).ra_escapes ⊒ May     -- mono in g's order
cont(k) ⊒ Open(Continuation)  :- callee(k)=import g, row unbound or Unstated
succx(blk(k2)) ⊒ {cont_block(k)} :- cont(k) = ReturnsTwice, reached_after(k, k2)    -- hole b, loop-laid setjmp
succx(blk(k)) ⊒ {pad}         :- pad(k, pad)                                  -- LSDA under listed personality (EDB)
succx(blk(k)) ⊒ {terminate}   :- outside every range under __gxx_personality_v0
gap_ctl(f) ⊒ {UnwindGap}      :- FDE with unparsed or truncated LSDA
gap_ctl(f) ⊒ {Indirect}       :- reached(b), ctl(i)=Transfer{indirect}, resolved(i) = ⊤     -- resolution set budgeted
succx(b) ⊒ resolved(i)        :- reached(b), ctl(i)=Transfer{indirect}, resolved(i) ≠ ⊤
gap_ctl(f) ⊒ {Unlisted}       :- reached(inblock(i)), ctl(i)=Unlisted
gap_ctl(f) ⊒ {ReturnTarget}   :- reached(b), ctl(i)=Return, not_e3(i)
not_e3(i) ⊒ true              :- memver_at(i, RA) ⊒ Merged  ∨  sp_delta(i) ≠ 0      -- upward-closed: allowed in-stratum
absorbed(f) ⊒ {g}             :- reached(b), ctl(i)=Branch to entry g, not_e3(i)        -- .cold is a fragment
succx(b) ⊒ {entry_g}          :- absorbed(f) ∋ g
gap_ctl(f) ⊒ {Fragment}       :- absorbed(f) = ⊤                                        -- region budget, T5
tail_call(i)                  :- [anti] ¬not_e3(i), ctl(i)=Branch to entry g           -- readout stratum
```

`reached_after(k, ·)` is a per-returns-twice-site reachability relation; there are practically none (R ≈ 0), so its
O(R·(B+E)) is negligible. The recursive stratum here is {reached, succx, cont, not_e3, absorbed, memin/memout,
addr stratum 1, origin}; every cross read inside it is `mono` or an upward test. A `TailCall` can only move to
`Fragment`, never back (D846's order), because `not_e3` only rises. The program-level `Returns(f) ∈ {Never <
Returns}` and `Unknown` while the account is open, is a rule over `FnId` in the SCC stratum (§4), replacing
`discovery.rs:820-870`.

### 2.4 BOUNDARY: args = reaching defs ∩ callee may-read, MayHandOn refused

BOUNDARY is a readout stratum: it reads final VALUE, MEMVER, CONTROL and callee summaries with `anti` tests, and has
no recursion (shared-analyses §3.4). Per `(CallId, Slot)`, flat `⊥ < {Arg, NotArg} < Unknown(reason)`:

```
D(k,s) := origin(u, lanes(s))  for calluse(k,s,u);  origin(entry(s));  or class(memver(blk_k, [sp_k+off(s)]))
verdict(k,s) ⊒ NotArg                      :- [anti] s ∉ r_may(g)
verdict(k,s) ⊒ Unknown(Unstated|Mixed)     :- Unstated ∈ D(k,s) or D mixed
verdict(k,s) ⊒ Arg                         :- s ∈ r_must(g), D(k,s) ∩ Value ≠ ∅
verdict(k,s) ⊒ Unknown(SlotSkipped)        :- s ∈ r_must(g), [anti] D(k,s) ⊆ Garbage
verdict(k,s) ⊒ NotArg                      :- s ∈ r_may∖r_must, [anti] D(k,s) ⊆ Garbage
verdict(k,s) ⊒ Unknown(MayHandOn{s})       :- s ∈ r_may∖r_must, D(k,s) ∩ Value ≠ ∅         -- no premise (Q-B)
verdict(k,h) ⊒ Unknown(Unstated)           :- h ∈ Hidden(κ), Unstated ∈ D(k,h)
exact(k)                                   :- every verdict ∈ {Arg, NotArg}, lo = hi per class, prefix per section,
                                              gap_ctl(f) = ∅ on paths into k, stack half Complete     -- all [anti]
```

Two rules for one key join: `Arg ⊔ Unknown = Unknown`, so a slot that meets two rows is refused, which is the
table's "every slot examined, no order dependence" for free. Spelling uses the first refusal in slot order, a
readout concern. Cost O(|Slots(κ)| + |Hidden|) per call.

### 2.5 ValueKind (X22, X23)

Two relations over 𝕂_Ω = P({z,s,d,c}) + Ω (h = 5): `kind_L` (flow, lfp) and `kind_U` (demand, lfp of the dual over
reversed flow, i.e. the gfp). KIND reads ADDR and never writes it (product, no invalidation).

```
kind_L(v) ⊒ seed(addr(v))          -- Frame → {d} Decoded; Global → {s,d}, or {d} by relocation class (X21);
                                      Formal, Pointee, call result → Ω; Bases(two) → Lemma R2 rule; Mixed → Ω
kind_L(v) ⊒ kind_L(s)              :- val(i)=Copy(s) | Resize{src:s, View}
kind_L(v) ⊒ T4(kind_L(a),kind_L(b)):- val(i)=Sum{a,b}            ;  T4′ for Difference (tagged − tagged = Scalar)
kind_L(v) ⊒ T5(..)                 :- val(i)=Mask{a,b}
kind_L(v) ⊒ {z,s}                  :- val(i) ∈ Untagging rows (T6)
kind_L(v) ⊒ kind_L(stored(i)) ⊗ annot(round_trip(i)) :- val(i)=Loaded, round_trip(i) Held
kind_L(v) ⊒ ⊔ kind_L(a)            :- Merge (Phi)                 -- number ⊔ address ⇒ readout Unknown(Mixed)

kind_U(a) ⊒' {d}                   :- a is the address operand of a Cell access (Lemma R2 carrier)
kind_U(a) ⊒' {c}                   :- a is an indirect-call target
kind_U(a) ⊒' Scalar, annot += INT(w) :- a operand of a T6 op whose row is not Compare, Shift or Mask
kind_U(u) ⊒' formal_kind(g,j) ⊗ its premises :- calluse(k, slot_j, u), callee(k)=g     -- never upgraded
kind_U(a) ⊒' back_T4(kind_U(v))    :- val(i)=Sum{a,b}, const ι(b)    ; also T4′, T5
```

(`⊒'` is the dual order.) **X22 and X23 are rows, not absences:** the transfer table's `Test(Compare)`,
`Shift` and `Mask` rows for `kind_U` return `NoDemand` explicitly, so the exhaustive match keeps them visible and a
negative oracle test (a pointer compared at a loop bound; a pointer shifted or masked) asserts the readout does not
become `Scalar`. Readout: `kind = kind_L ⊓ kind_U`; Held only when a single class and no Ω; premises are the union of
the contributing annotations.

---

## 3. Known<T,R>, Account and premise union

**Annotation.** Every lattice cell is paired with `Annot = (basis: Basis, premises: Premises(u16))`, ordered
`(b₁,P₁) ⊑ (b₂,P₂)` iff `b₁` is at least as strong and `P₁ ⊆ P₂` (weaker = higher). Body conjunction and alternative
join are both the annotation join: basis = the weakest basis, premises = union. This is premise union R2 / law LU,
held by construction: no rule can drop a premise, because rules return values and the engine joins the annotation
from the inputs it actually read. A rule may *add* a premise (FrameIsolation at an import call, INT(w) at a T6
operand, DataRaceFree at an escaping round trip). Height grows by `|Grade| + 16`.

**Account.** Each analysis has one gap relation `gap_A(f) : P(Cause_A)` (monotone, only grows). The readout stratum
computes `Account = Complete` iff `gap_A(f) = ∅`, an `anti` read, so it is never decided while a cause can still
appear. Consumers gate on it with `anti` atoms (BOUNDARY's exact needs `gap_ctl = ∅`).

**Readout ρ.** Per relation, `ρ(cell, annot) → Known<T,R>`:
- a refusal element (`Mixed`, `Opaque`, `Ω`, budget ⊤, `Unknown(reason)`) → `Unknown(R)` with its reason;
- a proper element with `premises = ∅` → `Held(Fact{Stated{basis}})`;
- with premises → `Held(Fact{Assumed{premises}})`.
ρ runs once per key in id order: O(keys), deterministic.

---

## 4. Interprocedural: SCC iteration, CalleeSummary, demand and increments

- **Query shape (DP3 A).** `scc_of(f)` is a query over D818's condensation. `scc_solve(scc)` runs one engine program
  whose keys are `(FnId, local id)`; the member relations are disjoint `IdVec`s with an `FnId` offset. Cross-member
  atoms (`r_may(g)`, `effect(g,·)`, `summary(g).ra_escapes`, `Returns(g)`) are ordinary `mono` atoms, so the SCC is
  one recursive stratum. Callees outside the SCC are lower queries read through `CalleeSummary` (the EDB of this
  run).
- **CalleeSummary** (adr-perf-design) is ρ applied to the member's final relations: `EntryReads{must,may}`,
  `RaEscapes`, `Account`, `EFFECTS` per formal root, result lanes, `Continuation`, `Returns`, formal kinds with
  premises. It is value-equal and address-free, so `scc_solve` backdates when a recompute yields an equal summary
  (DP4 A), which fixes the `Arc::ptr_eq` invalidation adr-perf-design names.
- **Deleted fixpoints.** `arity.rs:494` `loop {}`, `program/arity.rs:657/822`, `fates.rs:803`, `resolved.rs:534`,
  `discovery.rs:502`: each is one rule set over `FnId` inside `scc_solve`, not a loop.
- **Demand.** A request asks for the readouts it renders; the query DB evaluates only `scc_solve` of the cut closure
  `C*(f)`. This is the magic-set transformation done by the database instead of by rule rewriting. Inside a
  function the program runs whole: an O(n) solve over a 72-115 B median body is cheaper than demand bookkeeping.
- **Discovery** (program level) is the one place the whole program is in play; it is a stratum over `FnId` with
  `returns`/`believed` sets that only grow, and stays in r2engine as the request owner calling the same engine.

---

## 5. The three soundness layers, built in

### 5.1 Differential oracle against `r2il::eval`

- **γ is code.** Each relation declares `gamma(key, cell, annot, &RunView) -> Verdict{Holds, Refuted(witness),
  Unobservable(why)}`. Provenance γ uses labelled eval (DP6 A): `eval` generic over `D`; `D = (bytes, labels)`
  where a byte whose output equals an input byte for every input (proven per `Operation` in Kani) carries the
  input's labels and every other byte is `Local`; call results carry `CallResult(l)`, entry bytes `EntryArg`/
  `EntryForeign` by the harness's convention. Demand is checked by twin runs (DP6 C): perturb undemanded bytes,
  compare stores, branch decisions, the callee's reads and return lanes; any difference refutes.
- **RunView** maps a run to keys: `ValueId` → (InstId, storage, version) from `def`; `Phi` → the storage on entry to
  the block via the taken edge; `CallUse` → state at the call; `CallDefine`/`CallRestore` → state after the
  harness's call model; `BlockId` → visits. This generalises `r2engine/tests/engine/oracle.rs`.
- **Generator.** Random IL programs from templates covering every `(column, row)` of the table at least once, plus
  shapes that reach interesting facts: spill/reload, setjmp-laid loops, pads, two-base adds, pointer compare and
  shift (X22/X23), push;ret. Small call graphs with bodies, so the harness *enters* local callees and checks
  CalleeSummary and BOUNDARY end to end. Imports are modelled by havoc within the cited row's effects, which makes
  FrameIsolation true by construction. No UB filter is needed; a run that stops `Unwritten`/`Unmodelled` checks its
  prefix.
- **Premises.** The harness reports which premises each run satisfies (DataRaceFree: one thread, always;
  FrameIsolation: by the import model; LP64: by arch). A fact whose premise the run cannot establish (UbFreeSource)
  is `Unobservable`, counted, never passed.
- **Accounts are claims too.** `Complete` CONTROL refutes on any executed edge not in `cfg ∪ succx`; `Complete`
  VALUE refutes on any entry byte read that is not in `may`.
- **Gates.** Any `Refuted` fails. Per rule, the corpus must exercise at least one derived tuple (a rule never
  exercised is a generator gap, listed). The same oracle runs over lifted corpus functions with SplitMix entry states.

### 5.2 Kani

Generated per lattice and per transfer row from the program declarations (`#[cfg(kani)]` harness generators):

| Obligation | Form | Bound |
|---|---|---|
| order, lub, ⊥ least | `leq` reflexive/antisymmetric/transitive; `join` upper and least | exhaustive for carriers ≤ 2⁸ (Origin 64, OpenEdges 128, 𝕂_Ω 17); ADDR with 3 base kinds, ≤ 2 bases, offsets in i8 |
| height | `rank(x) ≤ h` and `x ⊏ y ⇒ rank(x) < rank(y)` | same |
| γ monotone | `x ⊑ y ∧ s ∈ γ(x) ⇒ s ∈ γ(y)` | values ≤ 16 bits |
| transfer monotone | per row: `a ⊑ b ⇒ f(a) ⊑ f(b)` | same carriers |
| local soundness | per row: `s ∈ γ(in) ⇒ apply(op, s) ∈ γ(f(in))` against `r2il::eval::apply` | widths 1-2 bytes; full width left to stage B |
| annotation law LU | join is union on premises; no rule output has fewer premises than its inputs | 4 premise bits |
| budget truncation | `P_≤n ∪ {⊤}` is a lattice and insert is monotone | n ≤ 4 |
| labelled eval | identity-byte rule per `Operation` | 1-2 byte widths |
| checker core | stage A's per-key check implies `X(k) ⊒ f(inputs)` | 3 keys, 2 rules |

The evaluator itself is not proven: the checker is (T2's first consequence).

### 5.3 Per-function SMT validation (DP5 A)

- **Stage A, always, solver-free.** After a solve, re-evaluate every rule once on the final `X` and check
  `X(k) ⊒ f(inputs)` for every key, plus seeds and the stratification of reads. O(rule evaluations of one pass) =
  O((V+E)·fan). A failure is an engine bug: the function's facts become `Unknown(ValidationRefused::NotFixed)` and a
  test fails.
- **Stage B, demanded numeric facts.** For each op whose output fact a readout demands and whose lattice was only
  bounded by Kani below full width (constants, ranges, strided, ADDR offsets, KIND's T4/T5 algebra), assert
  `γ_z3(inputs) ∧ op_z3(i) ∧ ¬γ_z3(output)` unsat. `op_z3` is `eval`'s `apply` instantiated at `D = z3::BV` (one
  semantics, two interpretations), so the encoding has no second owner. `γ_z3` is the relation's `gamma` at the
  symbolic domain. Also checks ρ: "cell implies stated fact".
- **Budget.** A z3 `rlimit` per function (deterministic, unlike wall time), split evenly over demanded queries in id
  order. Over budget or an op with no encoding (`CallOther`, x87): the fact is `Unknown(ValidationRefused{Budget |
  Unencodable(op)})` and renders marked. libz3 4.8.12 and `z3` 0.21 are present; per-query cost is not measured.

---

## 6. Complexity with the dense-id layout

Every rule join follows a `Csr` or functional `IdVec`, so a rule evaluation is O(fan) and a stratum costs
O(Σ_k h·(1+readers(k))). With dense ids there is no `log V` factor (shared-analyses's bounds carried it for BTree
lookups). Space is O(V·lanes) per relation, one `IdSet` delta per relation.

Per analysis: VALUE origin O((V+E)·6·lanes); demand O((V+E)·(W+4+C)), W = 8 in practice; ADDR O((V+E)·5); MEMVER
O((B+E)·L·3); KIND O((V+E)·10); CONTROL O((B+E)·8 + R·(B+E)); BOUNDARY O(calls·|Slots|); stage A one pass of each;
SCC O(Σ members + iterations·Σ summary deltas), iterations bounded by summary heights.

Worst-case rule evaluations (every key climbs its full height; `scratch/datalog_cost.py`; **assumed** densities: 1.5
or 3 SSA values per code byte, one block per 20 B, one call per 40 B, two readers per value, L = 50 locations):

| binary | largest body | evaluations, largest body | program (all functions) |
|---|---:|---:|---:|
| bash | 13.0 KB | 2.4 M - 4.6 M | 93 M - 177 M |
| vim | 50.6 KB | 9.5 M - 17.9 M | 336 M - 636 M |
| pumasim | 51.7 KB | 9.7 M - 18.3 M | 736 M - 1.39 G |
| 0pack | 84.8 KB | 15.8 M - 30.0 M | 489 M - 926 M |

At an assumed ~74 instructions per evaluation (20 ns at 3.7 G/s), pumasim's largest body costs 0.7-1.4 G
instructions, 9-16 % of its measured Decompile+render (δ·51.7 KB = 8.3 G). Real runs climb far less than full
height; these are ceilings. Unmeasured: the actual density, stage B's per-query cost, and the overlay's cost on the
big 0pack bodies. The timing gate (release `pdd` on 0pack and pumasim large functions) decides.

---

## 7. Migration (one roadmap item each; the old path deleted when the new owner lands, D1)

1. **E0 engine core** in `r2ssa::fixpoint`: `Lattice`, `Rel<K,L>`, `Rule`, `Program` (strata from rule tags),
   pull semi-naive evaluator, overlay index, budget lattice, `Annot`, ρ, stage A. Kani harness generators. Re-express
   `sparse`/`forward_on_edges`/`wto_sparse` as one-relation programs; their 9 callers move; the three drivers are
   deleted. Green: equivalence on x86-64/aarch64.
2. **E1 labelled eval and oracle**: `eval` generic over `D` in r2il; RunView; generator; `oracle.rs` and D467's
   replay move onto it. No analysis changes.
3. **E2 finite-height ports already on the driver**: ADDR (vk1a), reaching constants, liveness/demand. Deletes their
   worklists and `address.rs`'s wildcard match.
4. **E3 VALUE** (L10): deletes `shared.rs:833` `reaching_abi_value_at`, `recover_interface.rs`'s eight walks
   (`:1256..4401`), `liveout.rs`'s worklists.
5. **E4 CONTROL + MEMVER + ADDR stratum 1** as one recursive stratum: deletes `build_memory_ssa`'s forward pass,
   discovery's name-based `.cold`/`tail_calls` (`discovery.rs:86, :856`), `native.rs:1462/1489` `noreturn: false`.
6. **E5 SCC solve + BOUNDARY + CalleeSummary**: deletes the five interprocedural fixpoints and
   `boundaries.rs`'s count loop and helpers (the list in shared-analyses §3.4).
7. **E6 dual-order ports**: fates `:1603`, stack certificates `:1111`, frame reach rounds (`walk.rs:1242`).
8. **E7 KIND** (VK1b) with X22/X23 rows and negative oracle tests.
9. **E8 widening strata**: value ranges and SCCP (`values.rs:542`, `optimize.rs:583`); stage B.
10. **E9 ratchet**: a Dylint `HAND_FIXPOINT` (a `while let Some(_) = work.pop()` or `loop {}` over ids outside
    `r2ssa::fixpoint`) with the census as an exact ratchet down to zero.

## 8. What this angle cannot do well, and the cover

- **Widening breaks Datalog's order independence.** Covered by DP2 A: widening strata run under a fixed WTO; T3
  states the weaker determinism. Pure-Datalog engines (Flix, Ascent) do not offer this; it is our evaluator's mode.
- **Relational and disjunctive domains** (octagons, path-sensitive facts) do not fit key-guarded rules. Not needed
  by any analysis in the inventory; a relational fact would be a lattice over a small key tuple with an explicit
  budget, or stage-B SMT.
- **General joins** (Andersen points-to, O(n³)) are excluded by the key-guard. MEMORY uses ADDR's ≤ 2 bases instead;
  a whole-heap points-to would need a separate design.
- **Rewrites** (SCCP folding, optimise) are not facts; the engine computes facts and r2rewrite rewrites.
- **Rules still need exhaustive transfer tables per analysis.** The engine removes iteration code, not transfer
  code; the table's exhaustiveness and the Kani rows keep that code honest.
- **Debugging a rule program** is harder than reading a loop; the cover is Datalog's strength, why-provenance: record
  per key the first rule that moved it, O(keys), printed by a maintainer verb.
- **Facts behind `CallOther`, x87 and concurrency** cannot be refuted by eval; the oracle counts them `Unobservable`,
  and stage B refuses `Unencodable`.

## 9. Not verified

Nothing was built or run. The evaluator size, per-evaluation cost, value density, stage B cost and whether ADDR's
stratum-3 refinement lemma holds on real code are estimates or claims to check. The ADDR element order with
`Scalar` and `Mixed` is my reading of the 2026-12-25 rulings, not a ruled lattice.
