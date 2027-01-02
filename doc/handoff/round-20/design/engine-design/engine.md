# ADR: one analysis engine, with one written meaning per fact (revision 2)

Status: proposed, revision 2, 2026-12-25. Nothing here is built, timed or proven, and the repo is
unchanged. Revision 1 is kept as `engine.v1.md`. This revision answers three attacks:
soundness (`attack/`), performance (`perf-attack/`) and migration (read from the tree and CI). The
third attack's text stopped part way through B1. B1 is answered from what arrived, and nothing
after it was received.

Inputs: `design-ai.md`, `design-datalog.md`, `design-ide.md`, `soundness.md`, the rulings of
2026-12-23 and 2026-12-25 (all three soundness mechanisms; one generic engine), and the tree at
origin/round-20 `ecc510f96`.

What I checked again myself:
- `attack/demos.py` C1–C6 rerun: the output matches the attack;
- `R2ILOp` has 86 variants and `Operation::of` maps 39, so 47 are outside it;
- `Premises` has `ALL: [Self; 10]`;
- CI runs `structure-report.sh` (`ci.yml:134`);
- PR checks: #526 has 8 failing, #538 9, #540 3, #541 2;
- the perf-attack arithmetic, recomputed in Python.

I did not rerun the oracle, the z3 benchmarks or the timings.

## Decision

1. **One engine, in `r2ssa::fixpoint`.** An analysis is a lattice, one meaning γ, one transfer
   per row, and a readout into `Known<T,R>`. Rows are `eval::Operation` for values and D841's
   columns for effects (Q9). The engine owns everything else:
   - iteration, strata, dynamic edges and the WTO;
   - budgets that refuse;
   - premise cones, the `Account` and the certificate.

   No analysis has its own loop, worklist or account logic, and a Dylint enforces it (D874).
2. **Four soundness layers read one semantics.**
   - Layer 0 checks that semantics against something outside it (Q4).
   - Layer 1 is the differential oracle on `r2il::eval`.
   - Layer 2 is Kani on every lattice law and every (lattice, row) transfer.
   - Layer 3 is per-function SMT: rename translation validation, uncovered (row, width) pairs and
     relational stage 2, with an rlimit and refusal.

   A solver-free certificate runs after every solve in production. It now checks the initial
   state, the closure of dynamic edges and summary identity (attack S7).
3. **The semantics is `Machine<W: BitAlg>`, covering all 86 `R2ILOp` variants.**
   - `BitAlg` includes refusal, so γ is defined over `Result<W, Stop>`.
   - The concrete and Kani instances live in r2il. The z3 instance lives in `r2ssa::validate`
     behind a newtype, so r2il gains no dependency (attack A5).
4. **Interprocedural work is one query per call-graph SCC on L4's driver.**
   - Summaries are `(value, premises, account)`, so the database's equality cutoff sees a change
     of grade.
   - A member that runs out of budget publishes ⊤.
   - How the SCC iterates is decided by Q8.
5. **Migration is keyed by the live lanes.**
   - The engine core lands as L4 (#526) finished on the engine traits, before L8d, L10, L11 or L14
     merge.
   - The ADDR branch is VK1a, with its join fixed before its PR opens. "M3" is dropped.
   - A step −1 makes the base green.
6. **Thirteen decisions need the user (§11).** Each has three options, and each option is derived
   from a stated first principle. The body describes the recommended option, marked *(rec.)*.

## 1. Why the AI trait core (unchanged from revision 1)

The AI trait core scores 33 of 35, IDE with modes 27 and Datalog 26 (`engine.v1.md` §1). The
attacks do not change the ranking: every forced change is either a property of the engine core
(certificate, premise cones, WTO) or a choice inside one analysis. Two grafts are reshaped:

- Datalog's "pull" recompute now applies to fixed-arity rows only. A phi is a pure join, updated
  incrementally (attack P-C1).
- IDE's jump functions become the SCC mode (Q8, recommended option).

## 2. The engine

### 2.1 What an analysis is

```
A = (L, ⊑, ⊥, ⊔, ∇?, HEIGHT, dir, fix ∈ {lfp, complement-of-lfp}, γ, τ per row, readout, init)
```

These are the traits in `r2ssa::fixpoint`:

- **`Lattice`**: `HEIGHT`, or `Widen`.
- **`Init`**: the initial value at the entry and at every symbolic summary input. This is new, and
  the certificate checks `init ⊑ S`.
- **`Concretise<W: BitAlg>`**: γ over `Result<W, Stop>`.
- **`Transfer`**: one exhaustive `match` over `eval::Operation` for value rows, and one over each
  D841 column (memory, registers, control, faults) for effect rows. A new row fails to compile in
  every analysis that reads its column.
- **`Readout`**: declares `completeness_dependent()`. The engine forces it to `true` for every
  complement readout (attack S6).

A transfer returns `Out<L> { value, open: Option<Cause> }`. A row whose effect is not stated
returns ⊤ with a cause. A transfer reads only through `Inputs<'_>`: the def-use `Csr`, edges,
frozen strata, and callee summaries by `CallId`.

### 2.2 Modes

| Mode | Used by | Change |
|---|---|---|
| sparse over def-use, forward or backward | VALUE, ADDR, KNOWNBITS, ValueKind | phis are incremental joins (P-C1) |
| dense over `BlockId` | CONTROL, liveness | |
| sparse over partitioned memory SSA | MEMVER, EFFECTS | partition by Q7; versions built on demand from loads (P-C2, P-C3) |
| widened on a WTO | ranges, strided intervals | WTO over static edges plus every declared candidate edge (S10); thresholds per WTO component, capped (P-C8) |
| dynamic edges from a finite declared universe, added under *may* conditions | CONTROL, KNOWNBITS, MEMVER | the certificate checks closure (S7) |
| complement of a least fixpoint, for must-facts | `EntryReads.must`, fates, stack, frame reach, ValueKind U | always completeness-dependent (S6); premises come from the backward cone (S5) |
| SCC summary iteration (§5) | `CalleeSummary` | Q8; widening at call-graph WTO heads |

**"Greatest fixpoint as dual" is gone as a mode name (attack S4).** It meant computing a
must-fact as the complement of a may-lfp. ADDR is a may-set ordered by ⊆, joined by ∪ and solved
as a least fixpoint. No analysis is solved in the ⊇ order.

### 2.3 Evaluation cost: what changed, not what exists

- **Phis.** A phi's transfer is `⊔` over its reachable inputs. Inputs only rise, and an input
  edge only becomes reachable, never unreachable. So `new = old ⊔ Δinput` is exact, which makes a
  phi update O(1) per input change instead of O(fan-in).
  - Kani proves it per lattice: `old ⊔ a′ = ⊔(inputs with a replaced by a′)` whenever `a ⊑ a′`.
  - The certificate evaluates each phi in full once, which costs O(Σ fan-in) = O(E).
- **Fixed-arity rows** (base − base, "Sum may be a number") are recomputed from all inputs at
  O(arity).
- **Bit-parallel cells.** A powerset cell over more than 128 bits is split into (value,
  16-lane chunk) (P-C6). Values wider than 16 bytes get chunked cells. Eval refuses them, so their
  claims are checked by Kani and z3 only, and the oracle counts them as unexercised.

### 2.4 Termination, budgets and counters

- **Bound.** Each cell changes at most `HEIGHT` times. Widening bounds the infinite-height
  lattices on the extended WTO. The SCC mode has its own bound (§5).
- **Budgets.** Every instance has an evaluation budget and refuses when it is exceeded. When
  that happens, the instance is `Exhausted`: every readout is `Unknown(Budget)`, and a summary
  publishes ⊤ (S8).
- **Counters.** Every instance reports the same deterministic counters: pops, evaluations,
  `Exhausted`, memory-SSA nodes, SMT queries and SMT refusals. These counters, not wall-clock
  time, are what each step is gated on (attack A4, D875).

### 2.5 The certificate (stage 0, production)

The checks, in O(V + E + E_dyn + calls):

1. `F#(S) ⊑ S` for every cell.
2. `init ⊑ S` at the entry and at every symbolic summary input. This rejects the all-⊥ state
   (C2).
3. Dynamic-edge closure: every candidate whose may-condition holds in S is in E.
4. Every call read the summary that the callee's certified solve produced, matched by query key
   and value hash in the database.

A failure panics in tests. In release it gives `Unknown(ValidationRefused::NotFixed)` for the
whole instance.

### 2.6 Retained state (P-C9)

- Solutions are **non-retained queries**: the database keeps their dependency record and hash,
  but not their value, and recomputes them on demand.
- Retained values are readouts (`Known`, `Account`) and summaries.
- This needs one new query kind in `query/db.rs`. Its equality cutoff works on the hash.
- The cost is a re-solve when the certificate or SMT needs the vectors. That re-solve happens
  inside the same query.

## 3. The analyses on the engine

| Analysis | Lattice | γ | Rows and rules (changes in bold) |
|---|---|---|---|
| KNOWNBITS (**new owner; subsumes SCCP and `constant.rs`**) | per value (known-0, known-1); dynamic edges for SCCP | value: in every run, the bits stated known have those values | Seeds come only from stated rows: the ABI's stack alignment at entry (r2abi), section alignment (r2image), and allocator alignment (r2abi row). A Formal root has no known bits. This is where alignment lives under Q2 (rec.). |
| ADDR | **S ⊆ Roots ∪ {Num}, ordered ⊆, joined ∪, lfp**, \|S\| ≤ 2 then ⊤; an offset per root; **`Not(R)` with the set of roots it depends on** | relational: relocate a root by δ, **δ over any value (Q2 rec.)**, and v moves by δ or by 0 | {Num, r} reads `Unknown(Mixed)`. The same root in base − base gives Num, read as a Scalar offset. Alignment and tag ops are `Not({r})` alone; the reduction `place()` with KNOWNBITS restores the placement when the masked bits are known in every run. **Escape rule (e′): an object escapes when any value is formed whose ADDR is `Not(R)` with the object's root in R.** A comparison of two values on the same root is δ-invariant, so it gives Num and does not escape. A comparison against a constant gives `Not({r})` and escapes, which also closes binary search by comparisons. |
| VALUE origin | (ValueId, lane chunk) × P{Local, EntryArg, EntryForeign, CallResult, CallLeftover, Unstated} | **intraprocedural: data dependence on a fixed path; at a call: non-interference through the summary (Q1 rec.)** | **The origin of a call result is `CallResult ∪ ⋃{origin(arg j) : j ∈ summary.dep}`. `dep` is data ∪ control: an argument j is in `dep` if it is data-reachable to the result, or if it is demanded `Own` by any branch the result is control-dependent on in the callee.** An import's `dep` comes from its r2abi row; an unstated row gives all arguments. `CallResult`'s γ re-randomises only the stub's free outputs. |
| VALUE demand | byte mask × Readers{Own, HandedOn, SaveArea, Homed}; must-facts by complement | relational | Branch conditions, addresses and stored values are `Own`. Complement readouts are completeness-dependent, and take the premise union of their backward cone. |
| MEMVER | memory-SSA node per **alias class** (Q7): unreached < Version < Merged < Opaque, `Account<OpenSpan>` | value: eval's access log shows the load reads the last store v | Versions are built backward from loads only. A call mints one version for the escaped class, not one per location. A non-Plain ordering (L13) mints a version and never anchors. A non-escaping slot across an import is `Assumed{FrameIsolation}`, with the premise recorded on the omitted may-def (S5). |
| EFFECTS | per root: Kinds × Extent, `Account<SummaryGap>` | value | Extents come from ADDR offsets and widen at call-graph WTO heads (P-C5). |
| CONTROL | reached set, edge overlay, per-call `Known<Continuation>`, `Account<OpenEdges>`; one recursive stratum with MEMVER | value | **Jump-table candidates are read through MEMVER's initial version. A table in a writable or relocated section opens the account (S10). A store whose may-alias set meets executable memory opens the account `Open(SelfModifying)` (S11). A target inside a decoded instruction is decoded as its own block, with the oracle template "overlapping".** |
| BOUNDARY | flat ⊥ < {Arg, NotArg} < Unknown(reason) per (call, slot) | NotArg relational; Arg by the access log | **NotArg is a complement readout: Unknown while CONTROL is Open, and it carries its backward cone's premises (C6: FrameIsolation).** |
| ValueKind | 𝕂_Ω cells L and U over ADDR and KNOWNBITS | relational | X22 and X23 as ruled. A demand-proven Pointer is `Assumed{Provenance \| TypedSource}`. |
| ranges and strided intervals | widened | value | Thresholds are the constants compared inside the WTO component, at most 8 per component (P-C8). |
| fates, stack, frame reach | complement of a least fixpoint | per lattice | Completeness-dependent. |
| R21 type solver | unification stays in r2types | DWARF corpus | Reads the strata frozen. |

## 4. Known, Account and premises

| Engine state | Readout |
|---|---|
| `Exhausted`, or the certificate failed | `Unknown(Budget \| ValidationRefused::NotFixed)` |
| SMT refused or refuted (where Q6 runs it) | `Unknown(ValidationRefused{Timeout \| Unencodable \| Refuted})` |
| ⊤, undecided or Mixed | `Unknown(R)` |
| a completeness-dependent readout while the `Account` is Open | `Unknown(R::Open(cause))` |
| decided, empty premise cone | `Stated{basis}` |
| decided, premise cone p | `Assumed{p}` |

- **Where premises attach (S5, Q3 rec.).**
  - The graph builder records a premise on every edge it adds and on every edge it omits under
    a premise. An omission is a phantom record at the would-be target.
  - The engine runs a companion bit-parallel pass over `u16` premise words. Forward, it unions
    along the cells a readout read. Backward, it covers the cone of a complement readout.
  - The cost is O(V+E) and 2 bytes per cell. The cone over-attributes a premise, and never
    under-attributes one.
- **Premises (A7).** `r2source::Premises` is already a `u16` over 10 premises. Only `Provenance`
  is added, plus `LowUnmapped` from VK1a. The widening step is deleted from the plan.

## 5. Interprocedural

- **Driver.** One query per call-graph SCC, on L4's (#526) driver, made an engine mode.
- **Summaries.** A summary is `CalleeSummary = Known-shaped(value, premises, account)`. The
  database's early cutoff is equality over all three, so a callee that moves from Stated to
  `Assumed{ClosedWorld}` reaches its callers (S8). Kani law: equal summaries give equal caller
  readouts.
- **Exhaustion.** An `Exhausted` member publishes ⊤: it reads all, keeps none, and its
  continuation is Unknown with cause `Budget`.
  - Attack S8 also asked that callers re-solve from scratch. That part fails: every caller
    transfer is monotone in the summaries, so the caller's current iterate is below its new least
    fixpoint, and continuing from it is exact (Kleene). Callers continue; they do not restart.
- **Iteration (Q8 rec.).** Each body is solved once with callee summaries as symbolic parameters
  (jump functions).
  - The SCC then iterates the compact relation in DFS postorder (measured 7 to 11× fewer
    re-solves than an arbitrary order).
  - Lane-relation fields are exact.
  - Non-distributive fields (ADDR offsets, EFFECTS extents) get at most k = 3 body re-solves,
    then widening at call-graph WTO heads (so `f(s+1)` recursion goes to [0,∞)), then ⊤ with
    cause `Recursive`.
  - Termination is stated where the iteration is written.
- **Cost.** Demand-driven under adr-perf-design's bracket cut. Today's vim `pdd @ 0x21f960`
  (68 s, 1,630 `callee_reads`) is the reference to beat; it is not yet a gate.

## 6. Soundness stack

### 6.0 Layer 0: the semantics against the machine (Q4 rec.)

- **Lifter.** Per instruction, run the lift on random states and compare with the machine:
  - native x86-64 by single-stepping in a ptrace'd child;
  - aarch64 under qemu-user;
  - flags the manual leaves undefined are masked per instruction.

  This is the only layer that sees Sleigh errors, because layers 1 to 3 all read the same lift.
- **r2abi rows.** Real-libc calls under ptrace, diffing callee-saved registers and written memory
  against the row (for example, `free` with no writes is refuted).

### 6.1 Layer 1: the differential oracle

Unchanged from revision 1, plus the following.

- **Generator.** One production per `Operation` row and per D841 column row. New templates:
  - XOR launder, AND-mask and integer round trip (S2);
  - a strlen-callee composition (S1);
  - self-modifying store-then-jump and overlapping decode (S11);
  - a jump table in a writable section (S10);
  - a premise-justified absence (S5).
- **Eval.** A new `Stop::SelfModifying` when control reaches a byte written in this run. Eval
  executes the cached lift, so without this stop the ground truth is wrong.
- **Premise environments.** An exhaustive `match` over `Premise::ALL`, so a new premise fails to
  compile there. Each premise is either Modelled or Skipped-and-counted:

  | Modelled | Skipped and counted |
  |---|---|
  | ClosedWorld (all callees local) | UbFreeSource |
  | FrameIsolation (stubs never write the caller's frame) | GoRuntime |
  | LowUnmapped (low pages unmapped) | HeaderLinkage |
  | DataRaceFree (one thread is a data-race-free environment) | SourceLanguageC |
  | LinuxKernel (eval's system-call model is Linux's) | TypedSource |
  | LP64DataModel (the ArchSpec) | Provenance |

- **Gates.**
  - Stop counts are gated per function, as well as skip counts, so AVX code does not vanish.
  - A refutation from a corpus function counts only on a recorded or generator state. It is
    never waived by name: each triage adds an entry-constraint test.
- **What the oracle cannot see** is listed in §12: noreturn and termination, loop-carried pairs,
  premise-gated claims. Those facts rest on Kani, the certificate and SMT.

### 6.2 Layer 2: Kani

- **Lattice laws:** order, lub, join soundness `γ(a)∪γ(b) ⊆ γ(a⊔b)` over the operation the
  engine applies, the incremental-phi law (§2.3), widening, reduction, premise laws, "Open ⇒ not
  Stated" per completeness-dependent readout, and summary-cutoff equality.
- **Per (lattice, row):** monotone and locally sound against `Machine<KaniWord>`.
- **Lane relations:** at least 2 lanes, and at least 3 for variable shifts (C4).
- **Mul, div and rem at 8 and 16 bytes** are discharged offline with z3 over `Machine<Z3Word>`,
  including the INT64_MIN / −1 case as `apply` defines it.
- Harnesses are generated from the traits, and absorb D835's monotonicity harness.

### 6.3 Layer 3: per-function SMT

- **Rename translation validation, once per function, per block (Q5 rec.).** It checks that the
  SSA block is equivalent to the storage block under the rename map. This catches wrong
  partial-register defs, which stage 1 over SSA cannot.
- **Stage 1** runs only for (row, width) pairs outside Kani's coverage: mul, div and rem at 8
  bytes, and wider chunks.
- **Stage 2** is relational, for BOUNDARY verdicts and ValueKind Pointer.
- **Budget.** A deterministic `rlimit` per function. A refusal gives `Unknown(ValidationRefused)`.
  A model counts as a refutation only after it is confirmed on eval.
- **Where it runs:** Q6 (rec.: in production, only for the facts the output reads).

## 7. Performance

Measured by the perf attack (minimal SSA, toy solve, so V is an upper bound):

- each cell changes 1.00 to 1.14 times;
- the drivers are phi fan-in (Σfan-in² = 18.3 M on vim 0x15d650), store→load pairs (3.17 M
  there), versions per call (5.1 M possible on 0pack 0x58e3d0), SCC size (vim: 1,037 functions,
  48% of the code) and SMT (196 µs to 2.6 s per query).

| Driver | Design response | Cost after |
|---|---|---|
| phi pull | incremental join (§2.3) | O(changes + E) |
| store→load pairs | alias-class memory SSA (Q7) | O(n·α(n) + M + E_M) |
| versions per call | built on demand from loads (1,693 loads on vim 0x15d650; 412 on 0pack 0x58e3d0); one escaped-class version per call | at most 2,229 call versions on 0pack, not 5.1 M |
| SCC | parametric bodies, postorder, k = 3, widening (Q8) | about one body solve per member, plus the relation |
| SMT | uncovered rows, rename TV per block (at most 3,107 blocks), rlimit (Q6) | not measured: D870 measures first |
| widening | thresholds per component, at most 8 | O(ops × depth × 16) |
| bit height | 16-lane chunks | |
| retained memory | non-retained solutions (§2.6) | readouts and summaries only |

**Gates (A4).**
- Per step: the deterministic counters of §2.4, on the 13 perf-attack bodies plus 0pack
  0x62ecf0. A counter may not rise by more than its stated asymptotic bound.
- At the round exit only: release `pdd` on 0pack 0x58e3d0 and 0x62ecf0 and on pumasim 0x23fdf0,
  as the median of at least 10 runs on a quiet slot, within one cumulative 1.05× of the round
  base. Measured on a loaded host, the coefficient of variation is 2.83%, so a single run cannot
  resolve 5%.

## 8. The attacks, one by one

### 8.1 Soundness attack

| # | Attack | Verdict | Change |
|---|---|---|---|
| S1 | Summaries break fixed-path dependence (C3) | holds | §3 VALUE: call-result origin = CallResult ∪ the arguments in `dep`, where `dep` is data ∪ control; Q1 |
| S2 | XOR and mask laundering beats escape rule (e) | holds | (e′): `Not(R)` carries roots, and forming one escapes them; templates added |
| S3 | ADDR has no δ domain (C1) | holds | δ over any value in ADDR; alignment moved to KNOWNBITS and `place()`; Q2 |
| S4 | ⊇ order makes `phi({F0},{Num}) = {}` (C5) | holds | ⊆, ∪, lfp; the mode renamed (§2.2) |
| S5 | A premise justifying an absence is lost (C6) | holds | premises on included and omitted edges; cone union; Q3 |
| S6 | Complement facts are false when control is Open | holds | complement readouts are forced completeness-dependent; Kani law |
| S7 | The certificate accepts ⊥ (C2) | holds | init, dynamic-edge closure, summary hash (§2.5) |
| S8 | Cutoff ignores grade; an exhausted member is optimistic | holds; "re-solve from scratch" fails | Known-shaped summaries, ⊤ on exhaustion; callers continue, because they are monotone (§5) |
| S9 | Lane relations proven at one byte miss carries (C4) | holds | at least 2 lanes (3 for shifts); offline z3 for mul, div and rem at 8 and 16 bytes |
| S10 | Dynamic edges create loops outside the WTO; jump tables read from file bytes | holds | WTO over candidate edges; tables read through MEMVER; a writable table opens the account |
| S11 | Self-modifying code makes eval wrong; overlapping decodes | holds | `Stop::SelfModifying`; `Open(SelfModifying)`; overlap template |
| S-gaps | Lifter errors, wrong r2abi rows, stops, noreturn, loop pairs, infeasible entry states, premise-gated claims | hold | layer 0 (Q4); stop gates; exhaustive premise map with DataRaceFree modelled; the rest listed as residual risk (§12) |
| S-SMT | SMT trusts rename; 47 ops have no generic meaning; NotInductive and others | hold (NotInductive mostly fails) | rename TV (Q5); `Machine<W>` over all 86 ops. Stage 1 is now a local check of one op against its inputs' γ, so it cannot be "not inductive": a refusal means the row is unsound at that width, or a timeout |

### 8.2 Performance attack

| # | Attack | Verdict | Change |
|---|---|---|---|
| P-C1 | Phi pull is quadratic | holds | incremental join, exact because phis are joins and inputs rise (not a choice: the option is exact) |
| P-C2 | Store→load pairs are O(loads × stores) | holds | alias-class memory SSA; Q7 |
| P-C3 | Versions per escaped location per call | holds | built on demand from loads; one escaped-class version per call |
| P-C4 | An SCC is whole-program | holds | Q8; postorder stated |
| P-C5 | A recursive summary climbs forever | holds | widening at call-graph WTO heads (or Q8 option 2, which needs none) |
| P-C6 | Height 96; ymm values past 128 bits | holds (cost only) | 16-lane chunks |
| P-C7 | Stage 1 per definition is infeasible | holds | only uncovered rows; Q6 |
| P-C8 | Function-wide thresholds | holds | per component, capped |
| P-C9 | Retaining every vector | holds | non-retained solution queries |

### 8.3 Migration attack

| # | Attack | Verdict | Change |
|---|---|---|---|
| A1 | The 681 refutations measure unmerged VK1a; three ADDR rewrites | holds, by reading | Live `address.rs:629` joins phis flat (equal or `Not`), so it cannot lose a number the way `Bases(∅)` did. Not executed: D864 ports the oracle to the live API and runs it. VK1a fixes its join before its PR. M3 is dropped. `r20-l8-opsem-address` is dropped, and its sparse driver is superseded by the engine. One correction: VK1a sits on the *pushed* L3 (`ae4c92545`, based on round-20 `7c6698d22`), as do CONTRACT, L13a and L8a–d. The local `r20-l3-opsem` (`a6464fefe`) is a rebase of L3 onto `ecc510f96`. Every stack rebases onto that, and L3 is re-pushed. |
| A2 | The plan restarts in-flight work | holds | the plan is keyed by lanes (§9, §10); L4's SCC driver is the engine's |
| A3 | The base is red; CI enforces `long_comments` per commit | holds | step −1 (D864); Q10 |
| A4 | A 1.05× single-run gate is below noise | holds | counters per step; median of 10 at exit, cumulative (§7) |
| A5 | `apply<W>` is a rewrite; z3 would enter r2il | holds | refusal in `BitAlg`; z3 newtype in `r2ssa::validate`; callers named in D867 |
| A6 | No value column in canonical D841 | holds | Q9 |
| A7 | Premise facts are stale; the oracle map is not exhaustive | holds | §4 and §6.1 |
| B1 | Correct output turns gate rows red (MayHandOn, OpenEdges, Mixed) | holds | Q11 |

## 9. Build plan

New rows start at **D864**. The highest row is D862 in ROADMAP on origin/round-20 and D863 in
`valuekind.md`. Each row below is one PR (or one stack where marked) and deletes the old path
when it lands. Per AGENTS.md, inside an item each edit runs fmt, clippy and the touched crates'
tests, and the full bar runs at the item's exit.

**Rule used to write each "Test (red first)" cell:** it names the test that fails on the parent
and passes on the row. "Obligation" names what layers 1 to 3 must discharge for the row.

### Phase A: base

| Row | Lands (lane) | Test (red first) | Obligation | Deletes |
|---|---|---|---|---|
| **D864** Stack base | 1. Re-push L3 at its rebase onto `ecc510f96` and open its PR. 2. Rebase CONTRACT (#540), L13a–d (#541), L8a–c and VK1a onto it. 3. Make #538, #540 and #526 green: `long_comments` 2212 to 2213 on #540 (a shortened comment, or Q10), DWARF-Truth on #526, 8 failures on #538, each with a recorded cause. 4. Port `oracle-proto` to the live `address.rs` API and record its refutation count. 5. Fix VK1a's join to {Num, r} → Mixed. 6. Record dispositions (§10). | `shrunk_phi_of_a_formal_and_a_number` on VK1a: red at `b731179a7`, green after the join fix | the oracle prototype at 0 refutations on VK1a (seed 7, 3,000 programs); the count on the live tree recorded, not assumed | VK1a's `Bases(∅)` join; the branch `r20-l8-opsem-address` |

### Phase B: engine core and semantics

| Row | Lands (lane) | Test (red first) | Obligation | Deletes |
|---|---|---|---|---|
| **D865** Engine core | L4 (#526) finished on the traits. Covers: `Lattice`, `Init`, `Transfer` over `Operation` plus D841 columns, `Inputs` key guard; bucket worklist; sparse, dense, dynamic-edge, complement and SCC modes; WTO over candidate edges; incremental phis; chunked bit-parallel cells; premise cones; `Account`; budgets → `Exhausted`; counters; non-retained solution queries in `query/db.rs`. `forward`, `sparse` and `Wto` become instances. | (1) a 692-input synthetic phi: evaluations ≤ 2·(V+E) (red under pull). (2) A candidate back edge makes a loop that terminates under widening (red: the static WTO has no head). (3) C6: `NotArg(s)` with FrameIsolation reads `Assumed` (red: Stated). (4) A complement readout under an Open account reads Unknown. | Kani: generic lattice-law macro, join soundness over the applied op, the incremental-phi law, "Open ⇒ not Stated" | `u64`-keyed `Solution` maps; `arity.rs:494` `loop {}` and the interproc round loop (through L4) |
| **D866** Certificate | §2.5: F#(S) ⊑ S, init, dynamic closure, summary hash | C2: the all-⊥ state is rejected (red: accepted); a dropped candidate edge is rejected | Kani: the checker accepts S iff it is a post-fixpoint above init (at small sizes) | |
| **D867** `Machine<W: BitAlg>` | `apply` and `step` generic over memory and control for all 86 `R2ILOp`; refusal in `BitAlg` (`Result<W, Stop>`); `Stop::SelfModifying`; Kani word under `cfg(kani)` in r2il; z3 newtype in `r2ssa::validate` (feature `smt`). Callers moved: `constant.rs:165` and `independence.rs` (178, 243, 519, 651, 700). | a store into `.text` then a jump to it stops with `SelfModifying` (red: runs the stale ops); an exhaustiveness test that every `R2ILOp` steps over `BitAlg` | Kani: `Machine<KaniWord>` ≡ `Machine<u128>` at 1, 2, 4 bytes; z3: equivalence per `Operation` at 8 and 16 bytes; z3 refuses (`Unencodable`) exactly where eval refuses | eval's concrete-only value paths (one semantics) |

### Phase C: soundness layers

| Row | Lands (lane) | Test (red first) | Obligation | Deletes |
|---|---|---|---|---|
| **D868** Oracle (layer 1) | from `oracle-proto`: generator with one production per row; the §6.1 templates; observation index from rename; adversarial stubs bounded by r2abi rows and summaries; solver-found inputs; shrinker; exhaustive premise map; stop and skip gates per function | a planted unsound transfer (mutation: ADDR `Xor` row returns placed) is refuted and shrunk; a new `Premise` variant fails to compile in the map | it is the obligation of every later row: 0 refutations on the generator; corpus reported | `every_op.rs`'s structural-only checks |
| **D869** Kani generator (layer 2; absorbs D835) | harness macros per lattice and per (lattice, row); lane harnesses at 2 or more lanes (3 or more for shifts); offline z3 for mul, div and rem at 8 and 16 bytes | C4: the add lane relation is refuted at 2 lanes (red: passes at 1) | per lattice and per row, as §6.2 | ad-hoc harnesses in `strided.rs`, `lattice.rs`, `confidence.rs` |
| **D870** SMT (layer 3) | `ValidatedFacts(f)` in r2engine, applying refusal policy; rename TV per block; stage 1 on uncovered rows; stage 2; rlimit; measures `pdd` cost on the 13 bodies before Q6's placement goes on | an injected rename bug (the `mov ah,cl` partial def written whole) is refuted by TV (red: the stage-1-over-SSA check passes) | z3 models are confirmed on eval | |
| **D871** Layer 0 (Q4) | lift against native x86-64 and qemu aarch64 per instruction; r2abi rows against real libc | a seeded Sleigh mutation (a carry flag inverted) is caught; `free` stated with no writes is refuted | none beyond itself | |

### Phase D: analyses, in dependency order

| Row | Lands (lane) | Test (red first) | Obligation | Deletes |
|---|---|---|---|---|
| **D872** KNOWNBITS | the new owner of bits and constants, with SCCP's dynamic edges | `(rsp+20)&-16` at an ABI-aligned entry is known to be rsp+8 (red: Not); `p&~15` on a Formal is not placed | value γ in the oracle; Kani per row | `constant.rs`'s iteration, `reaching_constant`, the SCCP worklist |
| **D863-ADDR** (VK1a, L11) | ADDR on the engine: ⊆/∪ lfp, `Not(R)`, (e′), `place()` with KNOWNBITS. Absorbs D825's stop-gap and D362's frame-pointer distance. The r2types readers move in the same PR. | `f_xor` and `f_align` (`attack/all2.s`): the slot is escaped (red on VK1a: not escaped); XOR, mask and round-trip templates | relocation γ at any δ; Kani on join soundness and every row; the reduction laws | live `address.rs` hand join, `frame_address.rs`'s walk, VK1a's own driver |
| **VALUE** (L10; D827, D834) | origin and demand on bit-parallel cells; the call-result rule (Q1); `Entry(s)` identity; tail-jump hand-on | C3 `y = f_len(x)+1` has EntryForeign in its origin (red: `{Local, CallResult}`); shared-analyses gaps 2 and 6 | relational oracle with same-path solving; Kani lane relations; composition lemma for `dep` | arity `back` and `spread_marks`, `ReachingWalks`, the eight `recover_interface` walks, the `liveout` worklists, L8d's formal dependence |
| **MEMVER** (L12, L13's MEMVER rule; D823, D824, D842) | alias-class memory SSA (Q7), versions on demand, `Known<MemoryRoundTrip>`, `Known<CallerSlotSupply>`; CONTROL's edges frozen to static | `f_xor` does not forward 1 as Stated: red with escape rule (e) and green with (e′). Today's `r2s` keeps the reload, so this guards the new path rather than fixing the old one; counter on vim 0x15d650: memory-SSA nodes ≤ 2·(M + calls) | value γ (access log); Kani per row | the `build_memory_ssa` forward pass, frame_reach rounds, `private_objects.rs` and `caller_stack_slots.rs` hand walks |
| **CONTROL** (L15, L16, L17; D844, D845, D846) | joins MEMVER's recursive stratum; tables read through MEMVER; SMC opening; overlap; returns-twice by iteration; pads; G4′. The L15 and L16 work is ported as rows. | a writable jump table opens the account; setjmp laid in a loop; `.cold` absorbed by E3 not by name; lp.cc pad 0x11e4 | value γ; the outer rebuild loop's bound stated | name-based `.cold`, discovery's G4, `noreturn: false`, the L15 worklists |
| **EFFECTS + SCC** (L14; D858, D859 shape) | `CalleeSummary` Known-shaped; SCC mode (Q8) in postorder; ⊤ on exhaustion; widening at call-graph heads | P-C5 `f(s)` terminates with [0,∞) (red: no bound); a callee moving to `Assumed{ClosedWorld}` reaches its caller (red: Stated); counter on vim's SCC: body solves ≤ 3·\|SCC\| | Kani on summary laws and widening; the oracle's call templates | the five interprocedural fixpoints, `PreparedCalleeSummary` |
| **BOUNDARY** (L18; D669, D666, D826) | readout over VALUE × MEMVER × CONTROL | shared-analyses §6.4 case 1 (Codex P1); C6 at a call | relational NotArg in the oracle; stage 2 on verdicts | L0's TEMPORARY HACK, `Unscanned`, `left_result`, `reaching_stack_slot_value`, `reaching_abi_value_at` |
| **D863-KIND** (VK1b) | ValueKind over ADDR and KNOWNBITS | `valuekind.md` §1 S1 to S7; `sum_bytes`, `must_alloc`, `pick(long i)` | Kani: X23 backward rows are ⊤; stage 2 on Pointer | r2types' own pointer inference (D810, D815, D825's stop-gap) |
| **D873** Ranges and the complement ports | ranges and strided intervals with per-component thresholds; site live bytes; fates, stack and frame reach as complements | counter on vim 0xb5830: range evaluations ≤ ops·depth·16 (red: about 8.2 M) | Kani widening laws | their worklists |

### Phase E: lock-in and gates

| Row | Lands (lane) | Test (red first) | Obligation | Deletes |
|---|---|---|---|---|
| **D874** Dylints | `ITERATION_OUTSIDE_ENGINE` (ratchets the 118 worklists and 34 `loop {}` sites to 0); `TRANSFER_TOUCHES_SSAFUNCTION`; `WILDCARD_OVER_OP` without a baseline | a fixture crate with a `while let Some(_) = worklist.pop()` fails the lint | | the ratchet baselines |
| **D875** Gates restated | counter gates per step; wall-clock median at exit; the gate rows restated per Q11 | a fixture where a fabricated Stated fact becomes `Unknown(MayHandOn)` passes the gate (red: the floor fails it) | | the single-run 1.05× per-step gate |

**Dependencies:**
- D864 → D865 → D866 → D867 → {D868, D869} → D870;
- D871 runs in parallel after D867;
- D872 → ADDR → VALUE → MEMVER → CONTROL → EFFECTS + SCC → BOUNDARY → KIND → D873 → D874 → D875.

Every analysis row needs D866 and D868 landed, so it is born certified and refutable. D870 and
D871 do not block the analysis rows; they block the round exit.

**ROADMAP mapping:**
- Rows D864 to D871 and D874 to D875 are new rows in round 20's re-plan, placed before L8d.
- D872 is new, and goes before L11.
- The analysis rows are not new rows. Each is the existing lane, finished on the engine, so their
  D rows (D823 to D846, D863) keep their numbers and gain the engine as their driver.
- D873 is round 21 ("reasoning"), unless the user moves it.

## 10. In-flight work

| Work | Disposition | Why |
|---|---|---|
| L1 D836 (#521, merged) | survives | `Known` and `Account` are the readout types |
| L2 D843 (#538) | survives as is once green | the premise-union combinators are the engine's premise algebra |
| L3 D841 (`r20-l3-opsem`) | survives as is; re-pushed as the rebase | the effect columns |
| CONTRACT (#540) | survives as is once green | typed output contracts the readouts fill |
| L13a–d D842 (#541 and stack) | survives as is (IL ordering, lift); its MEMVER synchronising rule is ported as a MEMVER row | an IL fact, not an iteration |
| L4 (#526) | ported: it *is* D865's driver and SCC mode | A2 |
| L8a, L8b, L8c | survive as is | table consumers with no iteration |
| L8d, `r20-l8-opsem-dependence` | ported into VALUE, then deleted | a second VALUE driver |
| `r20-l8-opsem-address`, `r20-l8-opsem-consumers` | dropped (consumers' commits are already in L8a–c) | superseded by ADDR on the engine |
| VK1 and VK1a | ported: VK1a's lattice (join fixed) becomes D863-ADDR; its `ValueFlow` column is dropped (Q9) | A1, A6 |
| L0 (merged interim) | survives until BOUNDARY deletes it | `// TEMPORARY HACK:` as ruled |
| L5a statement rows (#527), L16a LSDA parse (#534), L6 D507, L7 D833, L9 arity floors | survive as is | statements and consumers, no iteration |
| L15, L16 (WIP), L17 (wip) | ported as CONTROL rows | their worklists are deleted |
| L18 (only CONTRACT commits so far) | no work lost; built on the engine | |
| "M0 to M9" of revision 1 | dropped as numbering; replaced by §9 | A2 |

## 11. Decisions for the user

Each question gives three designs derived from different principles. One is marked *(rec.)*.

**Q1. What a dependence fact means across a call.** Principle: a fact must survive composition
and mean what its consumer acts on.

1. *(rec.)* **Scoped meaning.**
   - Inside a function, origin is data dependence on a fixed path.
   - At a summary boundary it is non-interference over all of the callee's paths: `dep` = data ∪
     control, where the control part is read from demand's branch `Own`.
   - Identity facts ("returns argument j") stay value equations in ADDR and KNOWNBITS, so memcpy
     keeps its precision.
   - Trade-off: two meanings joined by one composition lemma, which needs a proof.
2. **Non-interference everywhere.**
   - One meaning; a control-dependence stratum is added (post-dominance frontiers, O(V+E)).
   - Trade-off: `x = c ? 1 : 2` is no longer Local, but it is compositional by construction, and
     the oracle needs no same-path pairs.
3. **Two facts with two owners.**
   - Data dependence over the whole trace (callee paths included), and a separate guard
     footprint.
   - Summaries export both, and each consumer declares which it reads.
   - Trade-off: the most precise and the most honest, but every consumer has to choose, and
     same-trace pairs are hard to find for the oracle across loops.

**Q2. Where alignment and address range live.** Principle: a relocation meaning must quantify over
what a loader and a caller can actually produce.

1. **Per-root δ domain inside ADDR.**
   - δ is a multiple of 2^k_r inside the canonical range, with k from r2image, the r2abi stack
     row and the allocator row. Formal roots have k = 0.
   - Trade-off: one analysis, but ADDR's γ depends on r2abi rows, and every transfer carries k.
2. *(rec.)* **Alignment as a value fact.**
   - ADDR is relocation-equivariant at any δ.
   - KNOWNBITS states the low and high bits from the same rows.
   - The reduction `place()` restores the placement where the masked bits are known.
   - Trade-off: a reduced product to prove, but one owner per fact, the simplest Kani domain, and
     KNOWNBITS also serves SCCP and types.
3. **Alignment as a premise.**
   - A placement through a mask is `Assumed{RootAligned(r, 2^k)}`, discharged to Stated only
     where a cited row states the alignment.
   - Trade-off: γ takes nothing on trust, but it needs parametric premises (past the `u16`), and
     facts that are true are graded Assumed until discharged.

**Q3. Where premises attach.** Principle: a fact carries every premise its truth rests on,
including the premises that justified an absence, at a bounded cost.

1. *(rec.)* **On the graph.**
   - Included and omitted builder edges carry premises, and a companion pass unions the
     premises over each readout's cone.
   - O(V+E), 2 bytes per cell.
   - Trade-off: it over-attributes premises within the cone.
2. **Worlds.**
   - Solve once with no premise, with every may-edge present, and once in the granted world.
   - A fact is Stated if the premise-free solve has it, and `Assumed{the premises the function
     used}` if only the granted solve has it.
   - Trade-off: absences are exact by construction and there is no bookkeeping in lattices, but
     it costs 2× the solves and over-attributes to the function's premises.
3. **Exact per bit.**
   - Every powerset bit carries premises for its presence and for its absence.
   - Trade-off: exact, but about 384 bytes per 96-bit cell, which is about 0.4 GB at 1 M values.

**Q4. The ground truth for the lifter.** Principle: the semantics every layer reads must be
checked against something outside it.

1. *(rec.)* **The machine.**
   - Per instruction, on random states: native x86-64 by ptrace, aarch64 under qemu-user,
     undefined flags masked.
   - r2abi rows checked against real libc.
   - Trade-off: infrastructure, and qemu is itself a model for aarch64.
2. **An independent formal specification.**
   - Sail ARM (ASL-derived) and a published x86-64 semantics, checked per instruction by z3.
   - Trade-off: exhaustive per instruction, but a large integration with incomplete x86 coverage
     (AVX), and neither side is the hardware.
3. **Real traces.**
   - Record executions of the corpus (qemu plugin or rr) and replay each executed instruction's
     lift from the recorded pre-state.
   - Trade-off: no infeasible states and the exact distribution real code hits, but no corner
     states.

**Q5. How rename is validated.** Principle: each trusted component is checked once, by a layer that
sees it from outside.

1. **Raw-storage stage 1.**
   - Every fact query encodes storage state, with SSA as annotations.
   - Trade-off: the strongest check, but every fact query grows.
2. *(rec.)* **Rename TV per block, once per function, cached as a query.**
   - Stage 1 stays over SSA.
   - Trade-off: one owner and a cost independent of the fact count, but one more z3 encoding to
     maintain.
3. **The oracle only.**
   - Layer 1 executes raw IL and observes through the observation index, so it checks rename end
     to end.
   - Trade-off: no SMT cost, but statistical: only sampled paths and functions are covered.

**Q6. Where per-function SMT runs.** Principle: every Stated fact a user reads has been validated
against its own function, with a deterministic budget and refusal.

1. **Gate only.**
   - CI, certification and `pddo`; production runs the certificate only.
   - Trade-off: no cost in `pdd`, but binaries outside the corpus are never SMT-checked.
2. *(rec.)* **Production, demanded.**
   - `pdd` validates the cone of the readouts its output reads (rename TV of the blocks touched,
     uncovered rows, stage 2 on verdicts) under one rlimit per function. A refusal reads
     `Unknown(ValidationRefused)`.
   - Trade-off: the cost is unmeasured, so D870 measures it first, and output depends on a
     deterministic budget constant.
3. **Precomputed program fact.**
   - `ValidatedFacts(f)` runs for every function when the binary opens, persisted by binary hash;
     `pdd` waits for its function.
   - Trade-off: validated once and reused across sessions, but whole-binary throughput cost on
     first open.

**Q7. The structure of memory dependence.** Principle: memory edges exist per alias class and
only where a load reads.

1. *(rec.)* **Steensgaard partition, then memory SSA per class.**
   - A flow-insensitive unification over ADDR roots, O(n·α(n)), then memory SSA per class built
     from loads, refined within a class by offsets.
   - Trade-off: a fixed structure and no budget refusal, but flow-insensitive merging loses some
     precision.
2. **Monotone partition inside the stratum.**
   - Union-find classes merge as ADDR rises, and memory phis are recomputed per merge.
   - Trade-off: the most precise, but iterated dominance frontiers at each merge, and the
     structure is part of the fixpoint.
3. **A demand walker.**
   - One chain; a clobber walk per load with ADDR disambiguation and a per-load budget, refusing
     as `Merged`.
   - Trade-off: the cheapest to build (1,693 loads on the worst body), but precision depends on
     the budget.

**Q8. How an SCC iterates.** Principle: an SCC iteration reruns the summary relation, not the
bodies, and terminates where it is written.

1. *(rec.)* **Parametric bodies.**
   - Solve each body once with symbolic callee summaries, and iterate the relation in postorder.
   - Non-distributive fields get k = 3 re-solves, then widening, then ⊤.
   - Trade-off: the best precision per cost, but a jump-function representation per field.
2. **Descend from ⊤.**
   - Every round is sound, so a budget cut keeps a labelled sound answer, and no widening is
     needed (C5 cannot happen).
   - Trade-off: pass-through recursion loses all precision.
3. **Field-stratified SCC queries.**
   - Continuation, then reads, then keeps and effects, each its own SCC query under D794's cut,
     each with a smaller height.
   - Trade-off: smaller lattices, but more queries, and the field order has to be acyclic.

**Q9. The row space of value transfers.** Principle: the unit of proof is the unit the semantics
defines.

1. *(rec.)* **Value rows are `eval::Operation` (39), and effect rows are D841's four columns.**
   - `ValueFlow` and `bytes::Rule` become derived functions checked by Kani, then are deleted.
   - Trade-off: two row spaces, each matching what defines it.
2. **Every row is an `R2ILOp` (86).**
   - D841's columns become Kani-checked projections, and the unit is `Machine<W>::step`.
   - Trade-off: one row space for everything, but each analysis states many ⊤ rows.
3. **Coarse `ValueFlow` (17 rows), with a Kani-checked map onto `Operation`.**
   - Coarse rows must be ⊤.
   - Trade-off: fewer rows and VK1a's table is kept, but precision is bounded by the coarseness
     (`Arithmetic`).

**Q10. The structure ratchet.** Principle: a rule is enforced where it is stated.

1. *(rec.)* **CI compares against the item's base.**
   - The count is checked against the bottom of the PR stack, so inside an item it can move and
     the exit PR blesses it. CI then matches AGENTS.md.
   - Trade-off: CI needs the item base from the stack chain.
2. **Per-commit ratchet, with AGENTS.md amended.**
   - No suspension.
   - Trade-off: simple and strict, but in-flight items pay now.
3. **Exit-only.**
   - The structure counts leave CI's blocking path and run in `quality-gate.sh` at item exit.
   - Trade-off: no per-PR noise, but a regression is found late.

**Q11. Gate rows that a correct engine turns red.** Principle: a gate must not reward fabrication.

1. **Per-class counts with judged rises.**
   - Residual and DWARF-truth rows are restated by class (MayHandOn, OpenEdges, Mixed, Budget),
     and each rise is listed in the PR as a named, removed fabrication with a fixture.
   - Trade-off: precise, but each rise is a human judgment.
2. **Block on falsity only.**
   - "Wrong" (a DWARF contradiction or an oracle refutation) may never rise. Correct and residual
     counts are reported trends, re-baselined once per port.
   - Trade-off: simple, but precision can erode unnoticed.
3. *(rec.)* **Grade-aware truth.**
   - DWARF-truth counts per grade (Stated-correct, Assumed-correct, Unknown, wrong).
   - Wrong may not rise, and Stated-correct may fall only into Unknown with a refusal cause from
     the closed list, checked mechanically.
   - Trade-off: an invariant instead of a judgment, but a grading change in `scripts/c_types.py`.

**Q12. Which oracle sources gate a merge** (carried from revision 1 D5). Principle: a gate is
deterministic and fast; a report may be broad.

1. *(rec.)* The per-op and generator sources gate; the corpus reports nightly.
2. All three gate, with a fixed seed per merge base.
3. Only per-op gates.

**Q13. How a transfer row is written** (carried from revision 1 D6). Principle: the row is the unit
of proof.

1. *(rec.)* An exhaustive Rust `match`, with lane relations as interned data.
2. Rows generated by abstract interpretation of `Machine<W>`.
3. A rule DSL.

**Settled, so no longer offered:**
- the incremental phi join, because it is exact;
- dropping "gfp as dual" as a mode (S4);
- certificate init and closure;
- ⊤ on exhaustion;
- Known-shaped summaries;
- per-component widening thresholds (revision 1 D7 option 3, capped);
- non-retained solutions;
- one cumulative timing budget.

## 12. Residual risk and what is unverified

- **Not refuted by any layer:**
  - noreturn and termination claims, which are Stated only from cited rows or CONTROL's
    structural proof under a Complete account;
  - loop-carried relational pairs whose trip count depends on the perturbed input;
  - TypedSource, Provenance, UbFreeSource, GoRuntime, HeaderLinkage and SourceLanguageC claims,
    which are skipped and counted.
- **Unmeasured:** SMT cost in production (Q6); rename TV cost; parametric-body precision (Q8);
  Steensgaard precision loss (Q7); KNOWNBITS coverage of real prologues. The perf figures come
  from minimal SSA and a toy solve.
- **By reading only:** the live `address.rs` phi join is flat, so it does not have the
  `Bases(∅)` defect. D864 runs the oracle to confirm.
- **Proof obligations not yet written:** the composition lemma for `dep` (Q1); the reduction
  laws of `place()` with KNOWNBITS (Q2); the cone premise law (Q3).

## Rulings (2026-12-25, user)

All thirteen questions answered with the recommended design:
Q1 two scopes (path data dependence inside a function, non-interference at a summary); Q2 alignment is a KNOWNBITS value fact, place() restores placement;
Q3 premises on graph edges (added and omitted), unioned over the readout cone; Q4 lifter ground truth is the real machine (native x86-64 by ptrace, aarch64 under qemu);
Q5 rename validated once per block by SMT, cached as a query; Q6 SMT runs in production pdd for the facts the output reads, one rlimit per function, after D870 measures cost;
Q7 Steensgaard partition then memory SSA per class; Q8 parametric bodies, postorder, 3 re-solves, widening, then top;
Q9 eval::Operation rows for values plus D841's four effect columns (ValueFlow and bytes::Rule deleted); Q10 CI compares structure counts against the item's base;
Q11 truth per grade (wrong may not rise; Stated-correct may fall only into Unknown with a closed-list cause), a gate-lane change; Q12 per-op checks and the generator gate merges, the corpus reports nightly;
Q13 transfers are exhaustive Rust matches with lane relations as interned data.
