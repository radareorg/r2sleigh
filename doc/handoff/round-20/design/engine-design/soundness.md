# The soundness stack: differential oracle, Kani transfers, per-function SMT validation

Status: design, 2026-12-25. No repository code was changed. Read against `origin/round-20` ecc510f96, `r20-vk1a`
b731179a7 (ADDR on the D841 table) and `r20-l3-opsem` (D841). The prototype is in `oracle-proto/` (section 5).
Rulings it serves (user, 2026-12-25): all three mechanisms; one generic engine (lattice + one transfer per op-table
column, one fixpoint driver, soundness proven once per lattice). Rulings it keeps: `Known<T,R> = Stated{basis} |
Assumed{premise} | Unknown`, `Account`, premises union (R2), AGENTS.md performance and determinism.

Per the user's request, each decision in section 1 gives three options worked out from first principles, with a
recommendation. The user chooses. The rest of the document is written for the recommended options and says where
another choice would change it.

---

## 0. The first principle: one meaning per fact, three checkers

A claim is sound when it holds on every run it talks about. So each fact kind needs a **meaning**, written down once:
a predicate `γ(fact, run, point) -> bool` over a concrete execution. The three layers differ only in how they
quantify over runs:

| Layer | Runs it quantifies over | What it proves or refutes | Cost |
|---|---|---|---|
| 1. Differential oracle | sampled concrete runs of sampled programs | refutes a fact (a counterexample run) | linear in ops times runs |
| 2. Kani transfers | all inputs of one op at bounded width | proves a transfer and the lattice laws, once per lattice | CI minutes, independent of programs |
| 3. Per-function SMT | all runs of one function, under its premises | proves or refutes one function's stated facts, with a budget | per function, refusal past the budget |

They all read the same `γ`. If each layer wrote its own `γ`, there would be three owners of one meaning, and they
would drift (Non-Negotiable 1). The prototype shows this is the real hazard. ADDR on `r20-vk1a` has no written `γ`.
Its Kani harnesses prove join commutative, associative and a glb, but not that join is *sound*. Its readout states a
`Held` affine address that one path of a phi does not satisfy (section 5). A law of the form
`x ∈ γ(a) ⇒ x ∈ γ(a ⊔ b)` would have caught this in Kani in seconds. The algebra-only laws cannot catch it.

**The attachment surface.** The stack does not depend on how the engine is built (Datalog, a lattice plus columns,
or the current drivers). It needs four things from any engine:

1. `L`: the lattice element per dense id (`IdVec<ValueId, L>`, or per (block, location)).
2. `γ_L(l, ν) -> bool`: the meaning of an element under a valuation `ν` of the dense ids it mentions.
3. `T_c(L…) -> L`: the transfer for each op-table column `c` (D841), the only code that reads an op.
4. `readout(l) -> Known<T, R>` and `γ_T(t, ν)`: the published fact and its meaning, with
   `readout(l) = Held(t) ⇒ γ_L(l) ⊆ γ_T(t)`. This is the readout law. The prototype's bug lives here and in join.

With these four, layer 2 proves (2)-(4) once per lattice, layer 1 checks `γ_T` on runs, and layer 3 checks `γ_T`
symbolically. A new analysis that implements the trait gets all three layers without writing new checker code. A
lattice without a `γ` does not compile into the engine. This is the invariant that stops the bug class.

---

## 1. Decisions for the user (three options each)

### Q1. Who owns `γ`, and in what form?

- **(A) A Rust predicate over concrete values, beside each lattice in r2ssa.** Layers 1 and 2 use it directly. Kani
  runs plain Rust. Layer 3 needs a second, symbolic encoding of the same predicate, so there are two definitions and
  a test that they agree on sampled valuations. This is the cheapest to start, but it has two owners.
- **(B) One generic definition over a bit-vector algebra (recommended).** `trait Bv { add, sub, mul, and, eq, ult,
  ite, extract, … }` (r2il owns the algebra, next to `eval::apply`). It has two instances: `Concrete` (u128 plus a
  width, used by the oracle and by Kani with `kani::any`) and `Symbolic` (solver terms, used by layer 3). `γ_L`,
  `γ_T` and the premise predicates are written once, as `fn holds<B: Bv>(&self, ν: &impl Valuation<B>) -> B::Bool`.
  This gives one owner and three consumers. It costs one trait and its two instances, about 400 lines. Risk: a `γ`
  that needs quantifiers, such as "no object is mapped below 4 KiB", cannot be written as a bit-vector term. Such a
  premise becomes an *environment predicate* that the run harness controls (oracle), assumes (SMT), or that is out of
  Kani's scope.
- **(C) `γ` as data: a small predicate IR in r2source, read by three interpreters.** Facts would carry their meaning
  as a term. This is the most uniform, and facts become serialisable proof obligations. But it adds a third IR next to
  r2il and the term arena (r2rewrite), and the interpreters can disagree with each other. It is heavier than (B)
  without being more sound.

### Q2. Where do the oracle's programs come from?

- **(A) A typed random generator driven by the D841 table.** One production per table column, so a new op row is
  generated automatically, `every_op.rs`-style, and an op the generator cannot produce fails a test. Fast,
  deterministic, and it reaches every column. Its programs do not look like compiler output.
- **(B) Real lifted functions from the survey corpus (testbins at 3bc992e70), with random entry states.** They have
  the shapes the engine actually sees (prologues, spills, `-fipa-ra`, GOT tails, setjmp). But coverage is whatever
  the corpus holds, and calls, syscalls and unmapped memory cut runs short.
- **(C) Both, plus structure-aware mutation of the seeds from (B) (recommended, staged).** (A) first, because it is
  what found the ADDR bug. Then (B) through the existing `r2engine::query::replay` (D467) harness. Then mutation:
  swap an operand, insert a phi input, retag a pointer, move a store across a call. That gives realistic shapes with
  generator coverage.

### Q3. How are inputs chosen for a program?

- **(A) Seeded random values plus boundary values (0, 1, -1, min/max, near-zero addresses, tagged pointers), plus
  balanced branches.** The prototype's first shrunk case passed only because one branch was never taken (section 5).
  So the harness must at least report per-claim coverage: each phi input and each block reached in some run.
- **(B) Coverage-guided fuzzing (cargo-fuzz/libFuzzer with `arbitrary`) over program and input bytes together.**
  Finds rare paths. It is nondeterministic unless you replay its corpus, and needs a nightly toolchain.
- **(C) (A) plus concolic completion from layer 3 (recommended once layer 3 exists).** For a phi input or block that
  no run reached, ask the solver for an entry state that reaches it, then run it on `r2il::eval`. The solver proposes,
  and the ground truth decides. This is deterministic and needs no fuzzing runtime.

### Q4. What is the Kani harness's unit?

- **(A) Per op.** About 80 harnesses per lattice, mostly duplicates, since most ops share a column.
- **(B) Per column, plus one table-soundness harness per op (recommended).** Transfer soundness is proven once per
  (lattice, column). Separately, for each op, prove that the column D841 assigns it agrees with `eval::apply`. For
  example, `ValueFlow::Sum{a,b,scale}` means `apply(op,[x,y]) == x + scale·y mod 2^w`. Together these cover every op
  with (lattices × columns) + ops harnesses.
- **(C) One generic harness per lattice law, instantiated by a macro over the table.** This is (B) written
  generically, with the fewest lines. But a failure is harder to read, and the macro becomes a second listing of the
  table unless it reads the table itself. Adopt it later if (B)'s harness count grows.

### Q5. What shape does the SMT check take?

- **(A) Bounded model checking of the whole function, with loops unrolled k times.** It is complete only for
  loop-free code, the formula grows with k, and it misses facts that fail past k.
- **(B) Local inductive checking: each stated fact is a candidate invariant (recommended).** For each definition
  `v = op(u₁…uₙ)`, check one query: `⋀ γ(fact(uᵢ)) ∧ premises ∧ ⟦op⟧ ⇒ γ(fact(v))`. Phis check each incoming edge
  under the predecessor's facts. Entry values check against the interface. That is O(n) small queries, each of
  bounded size. Loops need no unrolling, because the stated facts *are* the invariant. A fact that is true but not
  inductive, because it needs a stronger invariant than the engine stated, gets `Unknown(NotInductive)`. That is a
  refusal, never a pass.
- **(C) One global query: all facts together as the invariant, one solver call per function.** Same logic as (B).
  Fewer calls, but one timeout loses the whole function, and the counterexample does not point at the failing fact.
  Use it only as (B)'s fast path when all local queries are trivial.

### Q6. Which solver, and how is it bound?

- **(A) `z3` crate 0.21 in-process (recommended to start).** It is already in `Cargo.lock` (r2rewrite's rule
  proofs), and is strong on bit-vectors and arrays. Its `rlimit` resource budget is deterministic, unlike a wall-clock
  timeout. That matters because a refusal must not depend on machine load (Non-Negotiable 7).
- **(B) Bitwuzla through its C API.** Often the fastest on QF_ABV, but it has no maintained Rust binding (we would
  own one), and it is less mature for incremental use.
- **(C) A solver-agnostic SMT-LIB2 pipe (`easy-smt`-style) with z3/cvc5/bitwuzla as processes.** It isolates crashes
  and allows a solver portfolio, and it is the right shape for CI. But each query pays the process I/O, and a
  deterministic budget needs each solver's own resource limit. Recommended later for CI only. Keep (A) in-process,
  behind a `Solver` trait so either can be used.

### Q7. Where does layer 3 run, and what does a refutation do?

- **(A) CI only: nightly over the corpus, sharded, with a failure blocking the next merge.** No runtime cost or
  policy. Users never see a validated fact.
- **(B) At query time behind an engine option, maintainer tier (`pddo`-style).** r2engine refuses a refuted fact:
  `Known::Unknown(Refuted{query})` downgrades it, and refusal policy is r2engine's. This is useful for triage. The
  default path is unchanged.
- **(C) Both (recommended).** CI is the gate. The query-time path is the same r2engine query (`ValidatedFacts(f)` in
  the query database, `doc/adr-query-database.md`), so CI and users run one code path. A refutation at query time is a
  refusal plus a bug report, never a silent pass.

### Q8 (from the prototype). How does ADDR stop a number from vanishing at a join?

`Provenance::join` on `r20-vk1a` is `Bases{S₁} ⊔ Bases{S₂} = Bases{S₁ ∪ S₂}`, and a number is `Bases{∅}`, so a number
is the identity for join. `phi(x0, x3·3)` reads as `Held(Formal(0)+0)` with no premise.

- **(A) A number is a candidate of its own: `Bases{S, may_number}`, the flag ORed at join (recommended).** The
  readout is `Held` only when `S = {b}` and `!may_number`. Otherwise it is `Unknown(MaybeNumber{b})`, which VK1b's
  ValueKind can still read as a candidate. Height grows by one. `γ` becomes: on every run, `v = b + Σterms` or
  (`may_number` and nothing).
- **(B) Join with a number gives `Not`.** Simplest, but it loses the candidate that ValueKind and the type solver want
  (`p = cond ? obj : NULL` is common).
- **(C) Keep the per-incoming-edge facts and state `Assumed{PathPremise(edge)}`.** Most precise, but this is a new
  premise kind, and the facts grow with the number of phi inputs. Not justified by the current consumers.

---

## 2. Layer 1: the differential oracle

### 2.1 The generator (Q2 A, then C)

A program is a function: blocks of `R2ILOp` on a small ABI-shaped architecture (the prototype uses aarch64-shaped
x0..x3, sp, lr, as in `address.rs`'s tests), plus an interface (`SourceFunctionInterface::new_exact` with k formals),
plus callees.

- **Typed values.** The generator keeps a pool of live varnodes per sort: `Int(w)`, `Ptr(base)` (formal, frame,
  global, pointee), `Tagged(ptr, bits)`, `Bool`. It draws operands for each column's production from the right sort,
  and with probability p from the *wrong* sort. Pointers vs integers and unions (the same storage read as both) exist
  only because of these deliberate ill-sorted draws. The prototype ORs 2 or 7 into pointers for tags, multiplies
  pointers, and subtracts pointer from pointer.
- **Every column.** One production per D841 column: `ValueFlow::{Copy, Resize(sign/zero), Sum(scale), Difference,
  Product, Negation, Mask, Choice, Either, Arithmetic, Test, Fragment, Loaded, Opaque}`, `MemoryEffect::{Cell, Block,
  Order}` and `Unknown{Callee, UserOperation}`, and `ControlEffect::{Falls, Transfer, Switch, Return, Trap}`. A unit
  test asserts that for every op the table lists, `generate` can emit it. It is the `every_op.rs` pattern, so adding an
  op row without a production fails CI.
- **Control shapes.** line, diamond, loop (bounded counter), nested loop, switch (`BranchInd` over a table in a mapped
  global), early return, and a tail call. Phis come from a register written on several paths.
- **Memory.** Mapped regions: frame (`[sp-4096, sp+256)`), two globals, and heap objects reached through formals.
  Bytes come from a seeded hash of the address (`byte_at`), so memory is deterministic and needs no allocation. Spill
  and reload pairs, stores through formals, block transfers.
- **Escaping frames.** Store a frame address to a global or pass it to a callee, then reload after the call. The
  callee body writes through it. This is the case that ADDR's hole-(e) escape rule and D824's frame isolation rest on.
- **Calls and returns.** A program is a small call graph. Each callee is a generated body under a stated convention,
  and `Call` runs it, because the eval loop follows `Flow::Transfer` into the callee's blocks. This is what reaches
  #520's floor, VALUE's CallLeftover, `-fipa-ra` keeps, setjmp-shaped bodies (a store of the return address) and
  BOUNDARY. A callee may also be an *import stub* bound to an r2abi row. The harness runs it as havoc within the row:
  random results in the result lanes, the clobber set randomised, the preserved set kept. So the run tests the
  analysis's *use* of the row, not the row itself.

Complexity: generation is O(ops). Program size is bounded (default ≤ 6 blocks, ≤ 40 ops, ≤ 3 functions) so that
shrinking stays cheap.

### 2.2 Execution and the trace

`r2il::eval::step` per op on `State<M>` (`Mapped` is the hashed-bytes closure, with an option to unmap the low page).
To name SSA values in a run, the harness maps each IL write to its SSA definition: (block address, storage, k-th write
in the block) to `ValueId`, and phis are read at block entry from the register state. The prototype checks this map:
0 unmatched writes over 24,000 runs. The trace is per `ValueId`: a list of instances, each carrying the latest
valuation `ν` of every other id at that moment, which is what a `γ` with affine terms needs. Cost: O(ops × runs ×
live ids) for full valuations. The production harness keeps only the ids that facts mention.

What r2il should give (a small API, owned by r2il): a read-only `State::peek(&Varnode)` for register and unique
spaces. The prototype adds it in its scratch copy, because there is a register read but no unique read. Possibly also
an observer hook in `run`. Nothing else is needed.

### 2.3 The checker: from `Known` to run predicates

For each published fact `Known::Held(h)` with premises `P`:

- `Stated` (P = ∅): `γ_T(value, ν)` must hold at every instance in every run.
- `Assumed{P}`: checked only in runs whose *environment* satisfies P, with each premise given as an executable
  predicate. Example: `LowUnmapped` holds in a run whose mapping has nothing below 4 KiB; the prototype alternates
  runs. A run outside P is counted as skipped, not passed. A premise with no executable predicate makes the fact
  `Untestable(premise)`, which is reported as a count, never as passing. R2 (premises union) is checked by
  construction: a derived fact with premises P₁ ∪ P₂ is checked only in runs that satisfy both.
- `Unknown(r)`: there is no claim and nothing to check. The refusal *reasons* are tallied, so a change that turns
  facts into refusals shows up as a moved count, not a pass.
- `Account::Complete` (an index that claims to list everything, such as a may-write set or a callee read set): the
  run's observed accesses or reads must be a subset of the listed set. This is checked from `State::take_accesses` per
  instruction.

Which facts map to which predicates:

| Fact | `γ` on a run | Checkable by the oracle |
|---|---|---|
| constant, affine value, range, known bits | value equals or lies in the stated set | yes |
| ADDR `Held(AddressBase{origin, terms, offset})` | `v = origin(ν) + Σ cᵢ·ν(tᵢ) + offset mod 2^w` | yes. `Pointee` needs the load's address chain from the access log (planned; unchecked in the prototype) |
| MEMVER version equality | the load reads the bytes the named store wrote | yes, from the access log |
| EFFECTS / may-write set, `Account::Complete` | every access is inside the set | yes |
| arity / NotArg(s) | a 2-run property: changing s at the call changes nothing the callee observes | yes, by paired runs that differ only in s (self-composition) |
| ValueKind pointer/integer | no bit-level meaning. Checked through its consequences: a `Pointer` is used as an address on some run, and an `Integer` is never the address of a successful access | partly. Most kind facts are refutable, not provable |
| control: noreturn, returns-twice, `ControlAccount` | a run that returns from a noreturn call refutes it. Termination cannot be checked | refutation only |
| C-level, type names, DWARF agreement | none here. That is the DWARF-truth gate's job (D809) | no |

### 2.4 Shrinking

The counterexample signature is (fact kind, origin, def kind, failing predicate). Delta debugging keeps the signature
and tries, in order: drop a function, drop a block (redirecting its predecessors), drop an op, replace an operand by a
constant or an entry register, narrow widths, and fewer runs (find the one failing input, then shrink the input
values toward 0 or a boundary). Each step is O(program) to rebuild SSA and rerun, and programs are at most 40 ops, so
a shrink costs well under a second. The output is a serialised `R2ILBlock` list, an interface and an input. It is
committed to the regression corpus as a test that is red until the fix lands (AGENTS.md: the test fails on the old
bug).

### 2.5 Real-binary seeding (Q2 B)

Through `r2engine::query::replay` (D467): lift a corpus function the way `pdd` reads it, take its stated facts from the
same `SsaArtifact`, and run it on K random entry states. The image bytes are mapped, everything else is hashed. Calls
go to import stubs (havoc within the r2abi row) or recursively to local bodies, up to a depth, after which there is a
havoc stub with an open account. The run stops at `Stop::Unmodelled` or `Unmapped`. Stopped runs are counted, and an
instance is checked only up to where its run stopped. `REPLAY_BUDGET` (2²²) bounds each run. The harness must put
both sides of each conditional branch on some run, so it reports per-function coverage and uses Q3's concolic
completion.

### 2.6 Limits, stated

- **eval's coverage.** Floating point, custom spaces and user operations (`CallOther`) stop with `Unmodelled`. Facts
  downstream of them are unchecked, not passed, and are reported by count. Atomics and block transfers are modelled.
- **Nondeterminism.** There is none in eval. The only nondeterminism is the environment (callee behaviour, memory
  contents, syscalls), and it is all drawn from the seeded RNG. Syscalls are user ops or traps: a run stops there, or a
  stub havocs within the r2abi syscall row.
- **Sampling is not proof.** The oracle refutes. Only layers 2 and 3 prove. The oracle's value is that it is
  independent of the analysis code and runs on the ground truth.
- **Instruction-level interleavings and concurrency** are out of scope. `Order` effects are checked only for the
  sequential claims they make.

### 2.7 CI

- **Regression corpus** (`crates/r2ssa/tests/oracle/corpus/*.ron`): every shrunk counterexample, run by the normal
  test suite. Cost is milliseconds each.
- **Budgeted fuzz job.** N programs from a seed derived from the PR's merge-base SHA, so a run is deterministic and
  reproducible and rotates per base. The default is 20,000 programs × 8 runs in about 60 s release (the prototype:
  3,000 × 8 in 4 s debug, including SSA construction). The job fails on any refuted `Held` fact, prints the shrunk
  program, and uploads it as a corpus candidate.
- **Nightly**: 10⁶ programs and the corpus-seeded mode over the survey bins, sharded like the mutants job.
- **Mutation testing tie-in.** `cargo mutants` on a lattice's transfers must be killed by its Kani harnesses or by the
  oracle. A transfer mutant that survives both is a gap in the stack, not in the tests.

---

## 3. Layer 2: Kani-proven transfers and lattice laws

### 3.1 Harness shapes (Q4 B)

All harnesses are generic over `L` through the trait in section 0, and instantiated per lattice with bounded
parameters (bases from `u8`, |S| ≤ `MAX_BASES`, width 1 byte, and 2 bytes for shift, mult and div).

1. **Join soundness (the missing law):** `x ∈ γ(a) ⇒ x ∈ γ(a ⊔ b)`, for both operands.
2. **Order and concretisation agree:** `a ≤ b ⇒ γ(a) ⊆ γ(b)` (γ is monotone). Plus `⊥` is empty and `⊤` is
   everything.
3. **Algebra:** join commutative, associative and idempotent; `≤` consistent with join. These already exist for
   `Provenance` and are kept.
4. **Monotone transfer:** `a ≤ a' ⇒ T_c(a) ≤ T_c(a')` per column. This is what the fixpoint driver's termination
   argument needs.
5. **Transfer soundness per column:** for all `aᵢ` and all `xᵢ ∈ γ(aᵢ)`, `apply(op, x) ∈ γ(T_c(a))`. `apply` is
   `r2il::eval::apply`, the single-op ground truth. The existing `a_displaced_offset_is_the_machine_sum` is one such
   harness, for ADDR's Sum.
6. **Table soundness per op:** the column D841 gives an op agrees with `apply`. For example, `Sum{a, b, scale}` means
   `apply = a + scale·b`, `Resize{Sign}` means sign extension, and `Mask` means a bitwise and. Without this, (5) proves
   the transfer against the column but not against the op.
7. **Readout law:** `readout(l) = Held(t) ⇒ γ_L(l) ⊆ γ_T(t)`, and the premises of `t` are exactly the premises `l`
   relies on. This is where a `Known` is minted, so it is where Stated vs Assumed is proven.
8. **Height:** a rank function `rank: L → [0, HEIGHT)` that strictly falls on each strict ascent. This proves the
   driver's termination bound and backs the budget claim (D11: a cap that keeps a partial result silently is a bug).

The fixpoint driver (`r2ssa::fixpoint::{forward, forward_on_edges, sparse, wto_sparse}`) is proven once and
generically: with a monotone transfer on a finite-height lattice, the result is a post-fixpoint, checked on all
graphs of ≤ 4 nodes. That proof is generic, so no analysis re-proves it.

Count: (lattices × (laws + columns)) + ops. With 4 lattices (VALUE, ADDR, MEMVER, CONTROL), about 8 laws and about 15
columns, plus about 80 ops, that is about 170 harnesses, each a few seconds to a minute. It fits the existing `kani`
CI job (`kani-verifier 0.67.0`, `scripts/quality-gate.sh --only kani`).

### 3.2 What the bounds leave unproven

- **Width generalisation.** Proofs at 8 and 16 bits do not imply 64 bits for carry, shift-amount ≥ width, signed
  division overflow, or extension edge cases. Mitigation: write `apply` and the transfers width-polymorphically, keep
  the harnesses at two widths, and let layer 1 run at full width.
- **Set sizes and base identities** above the bound. These are parametric arguments that Kani does not make. A
  proptest at larger bounds is evidence, not proof.
- **Composition across a whole function** (phis over many edges, memory SSA, interprocedural summaries, SCC solving).
  This is layers 1 and 3.
- **The SSA construction itself** (rename, phi placement, the CallDefine set at `rename.rs:990-1016`). A transfer can
  be sound while the graph it runs on is wrong. That is layer 1's job: it runs the *IL*, not the SSA.
- **`γ` itself** may be the wrong meaning, one a consumer does not expect. Only review and the oracle's consumer-level
  predicates catch that. The ADDR finding is partly of this kind.

---

## 4. Layer 3: per-function SMT validation

### 4.1 Encoding (Q5 B)

- **Values.** One bit-vector constant per `ValueId` at its width. Each op's `⟦op⟧` comes from the *same* `Bv` algebra
  as `apply` (Q1 B). The encoding is `apply` instantiated at `Symbolic`, so the SMT semantics and eval's semantics have
  one owner. Phis: per incoming edge, the phi equals that edge's operand. Edge conditions become path assumptions.
- **Memory.** An array `BV64 → BV8` per memory version, from MEMVER's versions. A store is a `store` chain. A `Block`
  op with a symbolic length becomes an uninterpreted havoc over the stated span (`Account::Open` if unbounded).
- **Calls.** The callee's summary (EFFECTS, its result facts, its clobber set from the convention row) is the
  assumption. Validating the callee is its own job. An open summary means havoc.
- **Premises.** Environment premises become assumptions: `LowUnmapped` holds as "no access below 4 KiB succeeds", so
  the encoding adds `addr ≥ 4096` at each access that the fact's derivation passes through.
- **Facts.** `γ_T` at `Symbolic`.

Each local query asks for `⋀ γ(operand facts) ∧ path ∧ premises ∧ ⟦op⟧ ∧ ¬γ(fact(v))` and checks it: unsat means
proven, sat means refuted (the model is a counterexample, which goes to layer 1 for confirmation on `eval` before it
is reported, so the ground truth decides), and unknown or budget means a refusal.

### 4.2 Which facts can be checked

| Fact | Checkable | How |
|---|---|---|
| constants, affine ADDR, ranges, known bits, nonzero | yes, inductively | local query per def |
| MEMVER: this load reads that store | yes | array theory, the alias question as a query |
| EFFECTS may-write set, `Account::Complete` | yes | each access address is in the set |
| NotArg / arity floor | yes, as a 2-safety property | self-composition: two copies of the callee's reads, differing in s, have equal observations |
| ValueKind | only its refutable consequences | `Integer(v)` and v is an access's address on a satisfiable path refutes it |
| control: Ordinary continuation, noreturn | refutation only | reachability of a return. Termination and liveness are out of scope |
| facts across external callees past their row | no | assumptions, not facts |
| types and names, C rendering | no | other gates |

### 4.3 Budget, determinism, cost

- **Budget:** z3 `rlimit` per query (deterministic), plus a per-function budget of Σ rlimit. Past it, the result is
  `Unknown(SolverBudget{spent})` for the remaining facts. It is a refusal: printed, counted, and never a pass.
- **Order:** queries in definition order. Results go in an `IdVec<ValueId, Verdict>`, and output is deterministic.
- **Cost model:** n defs × (query of size O(fan-in + |γ|)). An *estimate* (not measured here) for such small BV queries is
  0.1-2 ms each, so a 2,000-value function takes about 1 s, and the large 0pack and pumasim functions (tens of thousands of
  values) take tens of seconds. That is why the default path does not run it. Caching is per (function revision, fact
  hash) in the query database, so an unchanged function is never re-validated.
- **Placement (Q7 C):** an r2engine query `ValidatedFacts(f)`. CI nightly over the survey corpus, sharded. A
  maintainer verb or engine option at query time. A refutation becomes `Unknown(Refuted)` through r2engine's refusal
  policy, never through a second owner downstream.

---

## 5. Prototype: what it found on today's analyses

**Where:** `oracle-proto/oracle.rs` (about 700 lines). It runs as a `#[cfg(test)]` module inside a scratch snapshot of
`r20-vk1a` b731179a7 (`oracle-proto/vk1a-src/crates/r2ssa/src/address/oracle.rs`, plus a 4-line `State::peek` in the
scratch `r2il::eval`). Run: `ORACLE_N=3000 ORACLE_SEED=7 cargo test -p r2ssa --lib oracle_addr_provenance -- --nocapture`
in `vk1a-src`.

**What it does:** it generates line, diamond and loop programs over x0..x3, sp and lr, with adds, subs, mults, ors
(tags), ands, `PtrAdd`, negation, spill/reload, and loads through formals. It builds `SsaArtifact::for_decompile_with_interface`
with k exact formals, runs each program 8 times on `r2il::eval` with seeded entry states (alternating `LowUnmapped`),
and checks every `AddressProvenanceFacts::provenance` fact that is `Held`:
`v = origin + Σ coef·term + offset (mod 2^w)` at every SSA instance. Assumed facts are checked only in runs that
satisfy their premise.

**Result (seed 7, 3,000 programs, 24,000 runs):** 22,745 held claims (20,731 Stated, 2,014 Assumed{LowUnmapped}).
127,243 instances were checked, 7,424 were skipped for the premise, and 6,084 Pointee instances were unchecked.
**681 claims were refuted, all in diamond and loop programs, and 0 in straight-line programs.** By origin:
Formal/Stated 273, Frame/Stated 238, the rest Assumed and Global. 541 of the refuted claims are defined by phis and 140 by
ops. The op-defined ones inspected (tags 111, 215 and 277) are all downstream of a refuted phi. Seed 1 with 2,000 programs gives the same picture (522 refuted). Every write in every
run mapped to an SSA value (0 unmatched).

**Root cause (shrunk by hand to 4 blocks and 4 ops, committed as `shrunk_phi_of_a_formal_and_a_number`):**

```
0x1000: c = x3 < 0x100000 ; CBRANCH 0x1008 if c
0x1004: x2 = COPY x0      ; BRANCH 0x100c
0x1008: x2 = x3 * 3
0x100c: t = LOAD [x2]     ; RETURN lr
```

ADDR states `x2_3 = phi(x2_1, x2_2)` as `Held(Formal(0) + 0)` with no premise, and the load as `Held(Pointee(Formal
0)[0])`. On every run that takes 0x1008, x2_3 = 3·x3. The cause is `provenance.rs:52`: a number is `Bases{∅}`, and
`Bases{S₁} ⊔ Bases{S₂} = Bases{S₁ ∪ S₂}`, so join drops the number. This is the ADR's own lattice ("`Bases(S1) ≤
Bases(S2)` iff `S1 ⊇ S2`", shared-analyses.md §3.2), so the defect is in the design, not the code. The existing Kani
proofs (comm/assoc/glb) hold. Only a γ-soundness law fails. Consumers get the wrong fact: VK1b's ValueKind would read
`x2` as a pointer from formal 0, and the type solver would read `*x2` as a field of `*param_1`. A fix is Q8.

**Two lessons for the design:**

- **Coverage.** The first version of the shrunk case had the branch threshold at 100 against inputs up to 2²¹. It
  never took 0x1008 and *passed*. So layer 1 must report per-phi-input coverage and complete it (Q3 C).
- **Meaning.** Whether this is a bug depends on what `Held(AddressBase)` means. It contains an exact affine offset, so
  every reading of it as an address claim is refuted on the number path. The weakest reading, "if it is an address it
  points into b's object", cannot be tested without objects, which is exactly why each fact needs a written `γ`
  (section 0).

**Not exercised (stated, not guessed):**

- #520's floor and the arity/BOUNDARY facts need calls in the generator (section 2.1). The prototype has none.
- C5's pointer erasure (#522, D789) is in r2engine's `Walk` / sign-demand path, not in r2ssa's ADDR. It needs the
  corpus-seeded mode through `replay`.
- VK1a's spill escape and Pointee claims: 6,084 instances were unchecked because the prototype does not yet read the
  load's address chain from the access log.

---

## 6. Build order (each step independently checkable)

1. r2il: `Bv` algebra with `Concrete` and `apply` on it, and `State::peek`. Check: the existing eval tests are
   unchanged, and Kani shows that `apply` at `Concrete` equals today's `apply`.
2. r2ssa: the `Meaning` trait (γ_L, readout law, γ_T) for ADDR, plus Q8's fix. Check: Kani law 1 is red on the
   b731179a7 lattice and green after the fix, and the shrunk test is red and then green.
3. Oracle harness in `crates/r2ssa/tests/oracle/` (the generator from the D841 table, the trace, the checker,
   shrinking), plus the corpus and CI job. Check: 0 refutations at the fixed seed, and the corpus replays.
4. Kani laws 1-8 for VALUE, ADDR, MEMVER and CONTROL as each lattice lands on the generic engine.
5. Calls and import stubs in the generator (reaches #520, VALUE, BOUNDARY). Then corpus seeding through `replay`.
6. Layer 3: `Symbolic` instance, local inductive queries, the `ValidatedFacts` query, nightly CI. Then concolic
   completion for layer 1.

Each step adds a check that fails before it and passes after. None weakens an existing proof or gate.
