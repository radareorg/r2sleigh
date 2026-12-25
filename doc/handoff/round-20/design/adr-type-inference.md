# ADR: whole-program type inference from constraints

Status: Proposed (2026-12-19) for the round after round 20 (ruling 2026-12-19: the rewrite comes right after round
20 exits, ahead of the old 21a, 21 and 22, and absorbs D810, D811 and DWARF-stated types; CFI frame extents and RTTI
stay in a later 21a). Graded by the DWARF-truth corpus ([dwarf-truth](adr-dwarf-truth.md), D809). Written against
origin/round-20 at 439c918c7.

## Decision

r2types' core becomes one constraint system. Each value of a function gets a type variable, indexed by its dense
`ValueId`. The evidence r2ssa states becomes subtype constraints over those variables and over the fields they
reach. The image, its debug information and cited rows give stated bounds. One solver closes the system across the
call graph, callee SCCs first, on `r2ssa::fixpoint`. Every query that leaves the system is a **`TypeFact`**: a type
together with what proves it, or a named refusal. An unproven type is spelled as unproven. It is never an integer by
default.

The constraint language is Retypd's: subtyping, field labels and a polymorphic scheme per callee [1]. It is solved
the way BinSub solves it, by algebraic subtyping [3, 4, 5] rather than Retypd's saturation. The atoms sit in a lattice
of small finite height, with TIE-style upper and lower bounds per variable [2]. The old evidence solver is deleted at
the cutover.

## Broken invariants today

Evidence comes from the D809 per-fact baseline (192 builds, about 38.8k functions) and the fast tier I re-graded at
439c918c7 (48 builds, 1,850 functions, `/tmp/ti-fast.json`).

| class | correct | marked | silently wrong |
|---|---|---|---|
| `signature.param_type` | 8,028 | 20,373 | 46,853 |
| `locals.count` (-O0) | 1,756 | 0 | 15,891 |
| `struct.member` | 18,816 | 18 | 23,143 |
| `signature.return` | 605 | 26,094 | 6,114 |

In the fast tier, 2,197 of the 2,325 silently wrong parameter types (94%) are pointer errors: `pointee` 1,287 and
`pointer_as_integer` 910. Of the 1,148 silently wrong struct members, 658 (57%) are pointer errors. Of the 733
silently wrong local counts, 729 are `more`. In full-tier `pointer_as_integer` parameters, the claimed type is
`uint64_t` in 9,882 cases (pre-D809-review grade, `full-2.json`).

**I1. With no evidence, a value is claimed to be an integer.** `r2sleigh_word_uN` means "an integer whose sign is
unstated". The solver gives it to every value it leaves at ⊤ of its width (`parameter_types.rs`, "the prelude
typedef an integer of no stated sign spells"), so the grader reads it as an integer claim (`differential_truth.claimed`).
For example, all 86 bare-word parameters among cJSON's first 80 functions at x86-64 -O0 are spelled that way. The
solver refuses internally ("an unobserved merge of an index and a pointer types neither as the other", `evidence.rs`),
yet the output says integer.

**I2. Evidence stops at memory.** At -O0 a parameter is stored to its home slot and read back. The old solver joins
values only through SSA identity (`Copy`, `New`, `Phi`; `gather_ssa_identities`), so the reload is a new variable.
In `cJSON_AddItemReferenceToArray` (x86-64 -O0, 0x404876), `arg0` is stored to `frame+24`, reloaded, and passed to
`fcn_40460f(r2sleigh_word_u64*, …)`, whose parameter is a proven pointer. r2dec casts the reload, `(r2sleigh_word_u64*)tmp_4048ac_8_1`,
and `arg0` stays a word. `afv` even says `stack_m16 … ; home of arg0`.

**I3. An address sum with two candidates decides nothing, then defaults (I1).** In `jsmn_parse_primitive`
(x86-64 -O0, 0x4011bf) there is `load_u8(zext32(pos) + arg1)`. A zero-extended 32-bit operand cannot be an LP64
pointer, so `arg1` is the pointer, but no rule says so. The said type is `r2sleigh_word_u64`; the truth is `const char*`.

**I4. No interprocedural flow beyond the declared callees at each site.** `CalleeFacts::derive` reads the imports'
declarations, and D803 is still open. A tail transfer is no call site ("TailTransferNotRendered … r2ssa states no call
site here"). So `cJSON_ParseWithLength` (O2, `jmp cJSON_ParseWithLengthOpts`) gets nothing from its callee. A pointer
stored into a heap field (`cJSON_CreateStringReference`, O2: `mov [rax+0x20], rbx`) is typed only by the functions
that read that field, which nothing connects.

**I5. A pointee is the width of the first access.** `struct cJSON*` is said as `uint64_t*` (136 in the fast tier) and
`struct z_stream_s*` as `uint64_t*` (160). One load width becomes a claimed pointee type, and there is no record
variable for a field to land on.

**I6. Locals are machine carriers.** `locals.count` counts every `kind: local` in `pddj`: SSA carriers (`rax_3`,
`tmp_40133d_0_1`) and parameter homes. In `add_item_to_array`, one is expected and 5 are said. Nothing states which
values are one source variable.

**I7. Structure.** The constraint keys are `SSAVar` (`constraint.rs`), against D11's dense-index rule. The type arena
interns through a `BTreeMap<Type, usize>`. `globals` and `arrays` stop after 6 rounds ([fixpoint](adr-fixpoint.md),
"r2types … still stop after 6 rounds"). Each function is solved alone (`SolvedFunction::of`).

## The model

### Variables

- One **value variable** per `(function, ValueId)`, an `IdVec` over the artifact's dense ids
  ([one IR](adr-one-ir.md)). Values of one D811 source local share one variable (union at generation time). This is
  sound because one source variable has one declared type.
- **Interface variables** per function: `F.in_k` for each convention slot of the settled interface, and `F.out_k` for
  each result lane. Tail transfers and calls bind to them.
- **Derived variables** `α.l₁…lₙ` with Retypd's labels [1]: `.load`, `.store`, and `.σw@k` (a w-bit field at byte
  offset k). They are interned per function in a dense arena keyed by `(base, label)`, never by text. Their depth is
  bounded by `K = 4`. A cycle closes on the arena node, which gives D645's recursive record. Anything deeper is
  refused (`Depth`).
- **Object variables** for each global and each allocation site that r2ssa's memory model names (`ObjectId`). These
  live program-wide in the query database, never in a private table.

### Constraint sources

Each constraint carries its witness (`InstId` or a stated row) and its `r2source::Basis`.

| source | constraint | basis |
|---|---|---|
| copy, phi input, store→load through a slot that D811 or the frame model proves isolated | `a ⊑ b` | Decoded |
| load `v = *(a + k)` at width w | `a ⊑ P.load.σw@k`, `P.load.σw@k ⊑ v`, `a ⊑ Ptr` | Decoded |
| store `*(a + k) = v` | `v ⊑ a.store.σw@k`, `a ⊑ Ptr` | Decoded |
| address sum `a + b` that is dereferenced | exactly one operand is `Ptr`. One proven `Num` forces the other to `Ptr`; otherwise refusal `PointerOrInteger` | Decoded |
| integer operations: `mul`, `div`, `rem`, signed comparison, shift count, zero or sign extension from below pointer width | `v ⊑ Num(w, sign)` | Decoded |
| call or tail transfer to F | `arg_k ⊑ inst(F).in_k`, `inst(F).out_k ⊑ result` (a fresh instance of F's scheme) | Called |
| constant | small, unmapped: `Num`. In a mapped range: a candidate only. `Ptr` only through a relocation or a `Computes` address claim ([query database](adr-query-database.md), "Rule") | Stated / Decoded |
| relocation at a slot or operand | `Ptr` (code or data, as the target section says) | Stated |
| CFI (when the later 21a lands frame extents) | the CFA and frame slots are a frame object; `sp`-derived values are `Ptr(frame)` | Stated |
| DWARF parameter, variable or member type, bound by location expression at the pc range | `v = T` | DebugInfo |
| r2abi cited prototype bound to an import the container names | `arg ⊑ T` as a **hint**: it ranks below a contradicting Decoded bound, and a conflict is stated, not resolved toward the row | Declared |
| a symbol name | nothing (D460) | — |

### Lattice and subtyping

The atoms are ⊥, `Num(w){sign: ?, s, u}`, `Float(w)`, `Ptr(data)`, `Ptr(code)` and `Bool`, joined to ⊤ per width. The
height is h ≤ 6 per variable. Records are not atoms. They are the set of `.σw@k` labels a variable carries, with a
width-and-offset consistency check (`misplaced` and overlap refuse). Each variable keeps a lower bound (what flows in)
and an upper bound (what its uses demand), as TIE does [2]. The type is proven when the bounds meet a single atom with
an admissible basis. A ⊤-only upper bound with no lower bound is `NoEvidence`. It is never `Num`.

### Why Retypd's language and a BinSub solver

- **Retypd** [1] has the two things the evidence needs. Field labels on derived variables address I5 and
  `struct.member`. Polymorphic schemes per callee keep a generic helper (`memcpy`-like wrappers, allocator hooks) from
  merging its callers' types. Unification-based inference (Mycroft [6], and what `IncrementalSolver` does today per
  class) invents a common type across callers: that is fake C.
- Retypd's pushdown saturation is cubic in the worst case. **BinSub** [3] shows the same polymorphic machine-code
  subtyping can be solved by algebraic subtyping (biunification [4, 5]) in near-linear time, and reports large
  speedups over Retypd on the same inputs. Schemes simplify to their interface variables, so a scheme is small and
  canonical, which the query database needs for early cutoff.
- **TIE** [2] adds explicit bounds and the rule for choosing between them. We keep TIE's bounds and reject its
  monomorphic whole-program unification.
- Survey context: Caballero and Lin [7].

## Whole-program solving

1. **Generate** (per function, query `TypeConstraints(fn)`): `O(V + I)` over the `SsaArtifact`, D810's
   `PointerEvidence` and D811's `SourceLocals`. The keys are dense, and the output is a constraint graph in `Csr` form.
2. **Simplify to a scheme** (query `TypeScheme(fn)`): BinSub-style elimination of the function's internal variables,
   keeping its interface and object variables. Output is canonicalized by deterministic interface order
   (`BTreeMap` order; [stable identity](adr-stable-identity.md)) so that equal schemes compare equal.
3. **Bottom-up over SCCs** (query `SccTypes(scc)`, reusing `program/arity.rs`'s condensation, which is D803's driver):
   - Each callee's scheme is instantiated freshly at each site.
   - Inside one SCC the members are monomorphic and solved jointly on `fixpoint::sparse` over the constraint graph.
   - The state is one atom pair per (variable, label path). A cell moves at most h times, so a run is
     `O((V + E)·h·K)`.
   - `Join` is the bound join. Exceeding the stated height is `fixpoint::Exhausted`, which is a bug, not a budget.
4. **Top-down, closed world only** (query `CallerTypes(fn)`): an argument's lower bound flows into `F.in_k` only when
   r2engine's discovery proves every caller of F is known (not exported, address not taken, the `ClosedWorld`
   premise). Otherwise caller evidence is a hint and never proves. The caller set is a function of the bytes, so the
   answer stays a function of the bytes and the request (D573).
5. **Budgets**, stated where written, each with an explicit refusal:
   - constraints per SCC at most `B_scc = c·Σ(V + I)`;
   - SCC members at most `M`;
   - callers consulted top-down at most `N`, with their body size at most `S`;
   - label depth K.

   A budget that runs out leaves each variable at the answer of its own function's solve (step 3 with callee schemes
   only, no intra-SCC sharing), and every type that differs is `Unproven(Budget{what, bound})`. Nothing partial goes
   unnamed (ROADMAP **K**, D54). The constants are fixed by measurement in the scaling row, and D805 may escalate a
   refusal once by a stated multiple.
6. **Incremental**: all five steps are queries in `r2engine::query` ([query database](adr-query-database.md)), with
   dependencies recorded and cycles as values (an SCC is one query, so it never reaches itself). A changed artifact
   regenerates its constraints. If its simplified scheme is equal, propagation stops (early cutoff). Single-function
   `pdd` asks only its callee closure's schemes and, in a closed world, at most N callers.

## Confidence and refusal are outputs

```text
TypeFact = r2source::Known<Solved, TypeRefusal>      // D836's evidence contract; no private Proof type
Solved   = { ty: SolvedType, witness: SmallVec<Witness> }
Known    = Held(Fact<Solved>)                         // was Proven { basis, witness }; a default
                                                      // names its premises in Fact's Confidence
         | Unknown(TypeRefusal)                       // NoEvidence | PointerOrInteger | PointeeUnknown | Depth
                                                      // | Budget{..} | OpenWorld | Conflict{a, b}
```

A type is read through `Known::value` (no premise, basis above a convention) or `Known::granted` (its premises granted); the Dylint
`FACT_DEFAULT` denies a `Default` or an `unwrap_or` that turns an `Unknown` into a type.

- **Spelling** (r2dec spells, r2types decides):
  - `Stated Num` with an unstated sign: `r2sleigh_word_uN`. The word now means "integer proven, sign unstated", and
    nothing else.
  - `Unknown(NoEvidence)` or `Unknown(PointerOrInteger)`: `r2sleigh_unproven_uN`, which the grader already counts as marked.
  - A proven pointer with an unproven pointee: `r2sleigh_unproven_u8*`. This needs one recorded harness change (the
    grader marks a pointer whose pointee is an unproven typedef). The other choice, `void*`, is graded silent.
  - `Conflict`: the class fallback with both bases named in the proof line.
- `CTypeBasis` gains `Solved(Basis)` and `ClassAtWidth`'s cause gains the `TypeRefusal` cases, so D779's per-class
  `CTypeFacts` keeps its shape and every spelled type keeps an r2types basis.
- `PointerRefusal` (`parameter_types.rs`) is subsumed by `TypeRefusal`. `unproven_parameters` in `render/input.rs`
  reads `TypeRefusal`.

## Contracts and owners

| owner | states | contract |
|---|---|---|
| r2image | DWARF `TypeGraph`, relocations, symbols as hints | unchanged |
| r2abi | cited prototypes | unchanged, consumed as Declared hints |
| r2ssa | `PointerEvidence` (D810), `SourceLocals` (D811), memory objects and fields, frame isolation, tail transfers as call sites | new indexes on `PreparedFunctionFacts`, dense `IdMap` / `Csr` |
| r2types | constraint generation from those facts, the lattice, schemes, the solver step, `TypeFact`, record layouts, `CTypeFacts` | `FunctionTypeFacts` keeps its name and role. Its payload becomes `TypeSolution` (one `IdMap<ValueId, TypeFactId>`, interface facts, records) and the old `EvidenceTypes` / `SolvedFunction` / `IncrementalSolver` are removed |
| r2engine | call graph, SCC order, closed-world admission, budgets, refusal escalation, the five queries | typed request and response; `DecompileRouteFacts` unchanged |
| r2dec | spelling only | reads `SourceOwnedFunctionFacts` → `CTypeFacts` / `TypeFact`; chooses no type (D779's Dylint) |

- `SourceOwnedFunctionFacts` keeps the exact `Arc<SsaArtifact>`. It also holds an `Arc` to the scheme instances its
  facts read, so runtime authority is still one retained object.
- `FunctionFacts` stays the advisory report and projects `TypeFact` with its proof.
- `ProgramDataObjectTypeFacts` becomes the projection of object variables.

## Where D810, D811 and DWARF types plug in

Each is a row of the new round, built so the solver reads it directly.

- **D810, pointer evidence (r2ssa)**:
  - a `PointerEvidence` index, one `Csr` row per value, with entries `Deref{site, offset, width, load|store}`,
    `AddressSum{site, other}`, `HandedTo{site, callee, slot}`, `StoredAt{object, offset}`;
  - an `IntegerUse` row (extension from below pointer width, multiply, divide, signed compare, shift count).

  These rows are the Decoded constraint sources in the table above: generation is a translation of them, not a second
  analysis. It costs `O(V + I)`, built once in preparation.
- **D811, source locals (r2ssa)**: it extends `LocalClasses` (it does not add a second partition) across parameter
  homes and spill and reload through frame slots that the frame model proves isolated. The condition is no
  interference, one storage class and one width. The solver unions each class into one variable, which is I2's fix.
  r2dec's locals are its classes, which is I6's fix: carriers that are no source local render as expressions or
  stay carriers (`kind: carrier`).
- **DWARF-stated types (r2engine binds, r2types consumes)**: r2image's `TypeGraph` entries are bound to values by
  location expression and pc range, and become `DebugInfo` equalities. A location the binder cannot place is refused
  per entry. The corpus is stripped, so this is graded by a debug-build tier (below), never by the stripped corpus.

## Migration (ruling 2026-12-19)

The order follows the ruling: the round opens right after round 20's exit. Inside the round, DWARF, equivalence,
certification and the census report but do not block. Fake C and invented types still block, through certification's
`invented` count and the Dylints. All of them are restored at the round's exit against round 20's exit baselines.
The old path is cut over and deleted early: once the honest spelling lands, running both paths would mean
maintaining two owners of one fact (non-negotiable 1). A temporary second path buys only a comparison, and the
round-20 exit binary (bincache) already provides that.

- **Judging.** Every row grades the full tier against the round-20 exit baseline, per cell and class, with
  `grade.py --baseline`. The row's commit records the report-only deltas.
- **Exit.** At exit, `correct` falls in no cell, and `silently_wrong` rises in no cell, for every class.
- **The expected cost of honesty.** I1's fix (D814) turns silent claims into marked ones, and it can lower `correct`
  where today's default integer was right by luck. D814 counts that set first, and the later rows must win it back
  with proofs before the exit.
- **Deletion criteria.** These files go: `evidence.rs`, `solver.rs`, `lattice.rs`, `constraint.rs`, `model.rs`, the
  per-function `SolvedFunction`, and the 6-round `globals` and `arrays` loops. **T** and **C**'s C3 close or are
  rewritten onto this. D803 is superseded by D818. D807 stays in round 22, as the re-ask this solver's record facts
  feed. No `SSAVar`-keyed type map is left (`ENTITY_KEYED_MAP` Dylint). `structure-report.sh` does not rise.

### Proposed ROADMAP section

```markdown
### Round 21: types from constraints

Goal: every type `pddj` states is proven or marked; pointer, pointee, local-count and member classes rise from the
D809 baseline by proof ([type inference](doc/adr-type-inference.md)). Gates report only inside the round; restored at
its exit. Items, in order: D813 to D822. CFI frame extents and RTTI move to round 21a.

Exit gate: per D809 cell and class, `correct` not below and `silently_wrong` not above round 20's exit baseline;
`signature.param_type` and `struct.member` pointer classes and `locals.count` `silently_wrong` fall; equivalence on
x86-64 and aarch64; certification 0 invented; census judged; release `pdd` on 0pack and pumasim within budget; the
full exit bar.
```

| row | owner | what | exit check |
|---|---|---|---|
| D813 | `tests/dwarf_truth` | Harness for the round: a pointer whose pointee is an unproven typedef is marked as to its pointee; `grade.py --diff A B` per cell and class with lucky-correct listing; a debug-build tier (unstripped, the DWARF route) | harness change recorded with its reason; grader tests; re-blessed baseline equal except the recorded rule |
| D814 | r2types (spelling), r2dec reads | An unproven type is marked (I1): `r2sleigh_word_uN` only for a proven integer, ⊤ spells `r2sleigh_unproven_uN` | `pointer_as_integer` silent per cell falls to the residual a word still covers (target 0); the lucky-correct set counted and listed; certification 0 invented |
| D815 | r2ssa | `PointerEvidence` and `IntegerUse` (absorbs D810), tail transfers as call sites | `O(V + I)` stated; engine test: `zext32(i) + p` loaded makes `p` a pointer, red on the parent; jsmn `jsmn_parse_primitive` arg1 proven |
| D816 | r2ssa | `SourceLocals` over `LocalClasses` (absorbs D811): homes and isolated spill slots | `locals.count` silent at -O0 falls; cJSON `add_item_to_array` says 1 local; equivalence both architectures |
| D817 | r2types | The constraint model: dense variables, labels, atom lattice, generation, scheme simplification; Kani harness for lattice laws (join, height) | lattice harness green; schemes canonical (renumbering test); single-function generation `O(V + I)` |
| D818 | r2engine | `TypeScheme` / `SccTypes` / `CallerTypes` queries on arity's condensation (supersedes D803), budgets with `Unproven(Budget)`, closed-world top-down | bomb `phase_4` / `func4` agree; cJSON `AddItemReferenceToArray` arg0 and `ParseWithLength` arg0 proven pointers; `scripts/scaling.py` linear; no unnamed partial result |
| D819 | r2engine binds, r2types consumes | DWARF-stated types bound by location; relocations; cited rows as Declared hints with stated conflicts | debug-build tier: `correct` on the DWARF route ≥ 99% of placed facts, every miss with a refusal; stripped corpus unchanged by it |
| D820 | r2types | Records from labels: layouts, pointee types, recursive records (D645), allocation-site and global objects | `pointee` and `struct.member` pointer silent fall; cJSON `struct cJSON*` laid out at its member offsets in corpus functions |
| D821 | r2types, r2dec | Cutover: `FunctionTypeFacts` is the solution, `CTypeFacts` on `Solved` bases, `PointerRefusal` → `TypeRefusal`; the old path deleted (list above), **T** / C3 closed | no file of the old path; Dylint `ENTITY_KEYED_MAP` clean in r2types; D779's Dylint unchanged; census judged |
| D822 | all | Round exit: gates restored, timing | the exit gate above; release `pdd` on the large 0pack / pumasim functions at most 1.05× round 20's exit |

D814 lands before the solver because it is the invariant the solver must keep, and it measures how much of `correct`
rests on luck. D815 and D816 feed D817's generation directly.

## Complexity targets

| step | cost |
|---|---|
| generation | `O(V + I)` per function |
| scheme simplification | `O(C log C)` in its constraints C |
| SCC solve | `O((V + E)·h·K)`, h ≤ 6, K = 4 |
| top-down | `O(callsites)` within N callers |
| program | `O(size·h·K)` |
| memory | `O(V + labels)` per function, plus schemes |
| lookups | `O(1)` by dense id |

Single `pdd` cost is bounded by its callee closure plus N callers. Ordering everywhere is `BTreeMap` or dense order.

## Risks

- **Lucky correct.** Honest refusal lowers `correct` where the default guessed right. It is mitigated by integer rules
  that are proofs (extensions, multiplication, signed comparisons, cited rows). The size is counted by D814 before
  anything else depends on it.
- **The zext rule needs an LP64 data model.** It is stated per `LanguageProfile` (pointer width). An ILP32 or x32
  target gets no zext-integer rule.
- **Budgets on big SCCs** (Lua's VM, sqlite's parser): refusals there are correct but visible. The constants are set
  by measurement, and D805 escalation applies.
- **DWARF binding at -O2** (location lists): refused per entry, never guessed.
- **Polymorphism.** Over-generalised schemes lose a caller's fact, which shows up as marked, not wrong. Unification
  is the failure mode we exclude.
- **Grader change in D813.** The pointee-marked rule must reflect r2s's own doubt (it spells the unproven typedef),
  not a softening; this is judged when it is recorded.

## Open questions

1. The pointee refusal spelling: `r2sleigh_unproven_u8*` and the D813 grader rule, or a new opaque typedef?
2. The closed-world caller budget N / S, and whether a top-down fact needs `Premise::ClosedWorld` printed in the proof
   line.
3. If D814 lowers `correct` in some cells, does the ruling hold the exit to "not below round 20" even if that holds
   the round open longer? This ADR assumes yes.
4. Round numbering: this ADR names the new round "Round 21" and shifts the old 21a / 21 / 22 (CFI, RTTI, D803's
   successors) after it.

## References

1. M. Noonan, A. Loginov, D. Cok. *Polymorphic Type Inference for Machine Code* (Retypd). PLDI 2016. arXiv:1603.05495.
2. J. Lee, T. Avgerinos, D. Brumley. *TIE: Principled Reverse Engineering of Types in Binary Programs*. NDSS 2011.
3. I. Smith. *BinSub: The Simple Essence of Polymorphic Type Inference for Machine Code*. SAS 2024. arXiv:2409.01841.
4. L. Parreaux. *The Simple Essence of Algebraic Subtyping*. ICFP 2020.
5. S. Dolan, A. Mycroft. *Polymorphism, Subtyping, and Type Inference in MLsub*. POPL 2017.
6. A. Mycroft. *Type-Based Decompilation*. ESOP 1999.
7. J. Caballero, Z. Lin. *Type Inference on Executables*. ACM Computing Surveys 48(4), 2016.

## Rulings on the open questions (user, 2026-12-19)

1. A proven pointer whose pointee is unknown is spelled `r2sleigh_unproven_u8*`. The grader counts it as marked.
2. Callers refine a callee top-down only when it has static linkage, its address never escapes, every caller has been seen, and the call-graph component is within budget. The proof line prints the closed-world premise.
3. The round exits only when no class in any DWARF cell is below round 20's exit. A fact that was right by luck has to come back proven.
4. This round is named Round 21, with rows D813 to D822. The old 21a, 21 and 22 move after it, and CFI frame extents and RTTI go to a later 21a.
