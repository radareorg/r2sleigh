# Principles review 1: r20-d836 and r20-opsem under the bar of 2026-12-22

Read-only. Nothing pushed, nothing edited in the repo. All line numbers below refer to these heads:

| Branch | Head | Notes |
|---|---|---|
| `r20-d836` (local and origin) | `b16e81297` | the slot head `b38b73ad7` is the same branch one review commit earlier: it differs only in `FACT_DEFAULT` path-call form, the ui test and two doc lines |
| `r20-opsem` | `e273b419d` | stacked on d836 at `3033041de` |
| `wip/r20-s7-12221426` (`slots/s7`) | `a172b0034` | r20-opsem rebased onto the newer d836 base (`e273a3ae1`), plus one WIP commit that touches `op/semantics.rs` (`writes_unstated` formatting) and `semantic/frame_reach.rs` (a new `is_plain()` filter). The slot worktree is clean, so the "uncommitted lane work" is all inside that WIP commit |

The bar (AGENT-RULES.md, "Principles bar"): each analysis states (1) lattice, (2) per-op transfer read from OPSEM with
no per-pass wildcard, (3) driver `r2ssa::fixpoint` or a worklist with termination stated where it is written, (4)
output as `Known<T,R>` with its Unknown condition, (5) complexity. Each transfer has a property test or Kani harness.
Reject hand-written scans, early-stop partial results, and bespoke walks that a fixpoint over OPSEM would answer.

How I checked: I read the diffs (`origin/round-20..b16e81297`, `3033041de..e273b419d`, `b16e81297..a172b0034`), every
consumer the D841 row lists, `fixpoint.rs`'s contract, and the spec's §9.1 and §9.2 must-change lists. I ran nothing:
no build, no tests, no Kani. Every claim below comes from reading the code. Where I could not settle a claim by
reading, I mark it **(verify)**.

---

## 1. r20-d836: `Known<T,R>`, `Account`, `Absence`, `FACT_DEFAULT`

This is a contract, not an analysis, so the bar applies as: is the lattice stated, are the combinators the laws, and
does each have a property or Kani check.

| Bar item | State on `b16e81297` |
|---|---|
| Lattice | Stated in the spec (formal-evidence-opsem.md §1, Definition 4) but **not in the code or the ROADMAP D836 row**. `Known` has no `meet`/`join`, so the order lives only in `grade()` |
| Transfer / combinators | Only `stated`, `assumed`, `value`, `granted`, `grade`, `mark`, `assuming` (`confidence.rs:716-775`). No `map`, `and_then`, `zip`, `meet` or Kleene connectives. Ruling R2 (combined Assumed facts carry the union of premises) holds only on `Fact::with` through `Confidence::and` (`confidence.rs:623-628`, `689`). Code that holds a `Known` has to destructure it to combine two facts, which skips both the union and the `value()` gate |
| Output / Unknown | `Known::Unknown(R)` and `Account::Open(C)`: correct shape, no `Default` (checked by `compile_fail` doctests) |
| Kani / property | One harness, `grade_is_monotone_as_a_fact_weakens` (`confidence.rs:1133`). The spec's six §8.2 harnesses are not ported |

### Findings

- **D836-1 (must-fix) The `value()` gate can be bypassed.** `Known::Held(Fact<T>)` exposes `Fact { pub value, pub confidence }`
  (`confidence.rs:658-661`, `709`). Any `match k { Known::Held(f) => f.value, .. }` reads an Assumed or Convention
  fact as a value, and `FACT_DEFAULT` cannot see it. This is not hypothetical: OPSEM already does it in
  `op/semantics.rs:286` (`stated_memory`), `stack_protector.rs` (`Known::Held(fact) => match fact.value`) and
  `interproc/mod.rs` (`Known::Held(fact) => &fact.value`). Today these are safe only because OPSEM's basis is always
  `Decoded`. Spec §1.4 G2: make `Held<T>` hold private fields.
- **D836-2 (must-fix) `Known::stated(value, Basis)` accepts `Basis::Convention`** (`confidence.rs:718`). That mints a
  `Held` whose `value()` is `None`: a "stated" fact that answers nothing (spec G1, needs the `Evidenced` basis).
- **D836-3 (must-fix) No combinators.** Add spec §1.5's set (`map`, `and_then`, `zip`, `meet` with `R::conflict`,
  strict Kleene `and`/`or`/`not`, `and_seq`/`or_seq`), each with law LU and a Kani or property harness. Without
  them every later row will hand-roll the union, which is the one-owner violation R2 exists to prevent.
- **D836-4 (must-fix) `Premises(u8)` is full** (`confidence.rs:231`; 8 of 8 bits used). R1's `DataRaceFree` and R4's
  `TypedSource` cannot be added until it becomes `u16`.
- **D836-5 (must-fix) `Account::Complete` is a public constructor** (`confidence.rs:781`), so any crate can claim an
  index is complete. Spec B4: make `Account` opaque so that `Complete` can be minted only through `sealed(owner)`.
- **D836-6 (must-fix) `FACT_DEFAULT` misses the false-default combinators.** `DEFAULTING` lists `is_none_or` but
  not `is_some_and` or `is_ok_and` (`fact_default.rs:21-37`). `known.value().is_some_and(p)` turns Unknown into
  `false`, the same defect as `is_none_or` turning it into `true`. The lint also does not fire on a `Default` of a type
  that contains a `Known`, `Account` or `Absence` (spec B3, the `ProofClauses` shape), and it exempts all test code
  (`is_in_test`).
- **D836-7 (should) Port the spec's §8.2 Kani harnesses** over `Premises(kani::any::<u16>())`, and record the lattice
  and R2 in the D836 row.

Verdict: **fix**. The core shape is right (no Default, no `From`, `Account` is separate from `Known`). The gaps are
the ones spec §9.1 listed on 2026-12-20, and none of them has landed on `b16e81297` or `b38b73ad7`.

---

## 2. r20-opsem (D841) and its WIP head

### 2.1 The table itself (`crates/r2ssa/src/op/semantics.rs`)

The table is a per-op transfer source rather than an analysis. The column checks:

| Column | Exhaustive without wildcard? | Unknown stated? | Finding |
|---|---|---|---|
| memory | yes, through the group macros | yes: `Known::Unknown(UnplacedEffect::{Callee, UserOperation, Allocation, Unimplemented})` | good |
| registers | yes | `RegisterReads/Writes::Unstated` | good |
| control | yes | **no**: `state_operation!() => ControlEffect::Falls` (`semantics.rs:536`) covers `CallOther` and `Unimplemented` | **OPSEM-1** |
| faults | yes | **no**: `memory_operation!()`, `control_operation!()` and `state_operation!() => Faults::Never` (`semantics.rs:400-407`) | **OPSEM-2** |
| ordering | **column missing** | none | **OPSEM-3** |

- **OPSEM-1 (must-fix) Control falls through for ops whose control is unknown.** An unknown instruction or an uncited
  user operation is claimed to fall through, so the table states a fact it does not have (ruling R3, spec §9.2 item
  5). Add `ControlEffect::Unlisted`, or make `control` a `Known<ControlEffect, UnlistedControl>`.
- **OPSEM-2 (must-fix) The faults column claims "never" for loads, stores, calls, user operations and unknown
  instructions.** A load can fault, and an `Unimplemented` op can do anything. Consumers rely on this column:
  `demand.rs:42`, `optimize.rs:1244` (`is_value`, which decides speculation), `obligation.rs:2195` (`Trap` seeded
  only for `OnZeroDivisor`). Give `Faults` an `OnAccess` variant and an `Unstated` variant (or make it a `Known`),
  and make each consumer refuse on Unstated.
- **OPSEM-3 (must-fix, row D842) The ordering column is missing.** `Load`/`Store` map to `Discipline::Plain`
  because r2il has no ordering field. The rulings say memory ordering is a lifted fact (R1), so this is D842's work
  in r2il and lift, but D841 has to leave room for it: `structured.rs:201` still records `Order` effects as "no
  cell", and `private_objects.rs` reads no discipline or ordering at all (0 matches). See spec §9.2 items 1-4.
- **OPSEM-4 (should) `is_pure()` ignores `faults`** (`semantics.rs:355-359`). An `IntDiv` is "pure". Each caller has to
  remember to add `&& faults == Never`. `demand.rs` and `optimize.rs` do. `certificates/expressions.rs` swaps
  `expression_op_is_pure` for `is_pure()` without the check. That matches the old behaviour, but the fact now has two
  halves that callers must join by hand. Either fold `faults` into `is_pure`, or name the narrow predicate
  `computes_from_operands`.
- **OPSEM-5 (should) `reads_memory()` and `writes_memory()` return `false` on Unknown** (`semantics.rs:337-351`,
  re-exported as `SSAOp::is_memory_read` at `op.rs:1573`). A call "writes no memory". Every current caller is safe:
  `recover_interface.rs:3827/3833` ORs in `unplaced_over_operands`, `security_cookie.rs:102` already requires
  `keeps_memory`, and `certificates/expressions.rs:176/239/360` treat a non-read as not renderable. Still, this is
  the confident-default shape in an API. Rename them `states_read`/`states_write`, or return `Known<bool, _>`.
- **OPSEM-6 (should) `stated_memory()` reads `fact.value` directly** (`semantics.rs:286`) instead of `memory.value()`.
  It is the first place D836-1's bypass is used.
- **OPSEM-7 (must-fix, test) Each transfer needs a property test.** The table has example tests only.
  `the_table_states_each_access_r2il_states` (`semantics.rs:753`) cross-checks 6 ops (Load, Store, LoadLinked,
  StoreConditional, Fence, CpuId). It skips `LoadGuarded`, `StoreGuarded`, `Atomic` (each fetch op and
  compare-exchange), `BlockTransfer` (each kind), `CallOther`, `New` and `Unimplemented`. The bar asks for a property
  per transfer. The minimum is a test that builds one instance of **every** `R2ILOp` variant (an exhaustive
  constructor that fails to compile on a new variant) and checks agreement with r2il's `memory_accesses`,
  `reads_unstated` and `writes_unstated` on each. A Kani harness over `r2il::eval` would be stronger: for a cell
  access, the executable semantics touches exactly the stated address and width.
- **OPSEM-8 (nit) The group macros are a hidden wildcard.** A new variant added to `state_operation!()` (`op.rs:743`)
  gets `Falls` and `Never` silently. The promise that "a new op fails to compile here" holds only for a variant that
  is not added to a group. The planned Dylint `WILDCARD_OVER_OP` (D823) should treat a group-macro edit as a table
  change that needs review.

### 2.2 Consumers D841 touches, judged against the bar

The D841 rewrite moves each consumer's op list onto the table, which is the right direction. The bar also asks
whether each of these analyses has a lattice, a driver, a Known output and a complexity. Most of them do not, and
several keep a per-pass `match` with a wildcard.

| Analysis (file) | Driver | Wildcard over ops | Output | Complexity stated | Finding |
|---|---|---|---|---|---|
| address provenance (`address.rs`) | hand-written worklist `while let Some(index) = work.pop_first()` (`:435`) with a visit budget | `transfer_ops` still matches `SSAOp::Load/LoadLinked/LoadGuarded` by hand, then `InstPayload::Op(op) => derive_op_expression(op)` (`:645-652`) | budget overrun returns `AddressProvenanceFacts::default()` (`:443`): no facts at all, the same as "none found" | no | **CON-1** |
| frame-carrier dependence (`interproc/dependence.rs`) | `while dependence.pass(prepared) {}` (`:124`): re-sweeps every block until nothing changes; termination not stated | `op_bits` is on the table now (`:290-306`), good | bits | no | **CON-2** |
| reload pairing (`reload.rs`) | sole-predecessor tree walk; termination stated in the comment ("each block is entered once") | `step` matches `Load`/`Store` by hand, then `op if clobbers(op) => held.clear(), _ => {}` (`:355-356`) | `IdMap<ValueId, ValueId>`, a dense id map | partly | **CON-3** |
| call-argument stack slot (`semantic/boundaries.rs::reaching_stack_slot_value`) | recursive backward scan over predecessors with a `visited` set | the D841 arm `_ if stated_memory().is_none()` (`:942`), then `Store{Ram}` only, then `_ => {}` (`:980`) | `Option<ValueId>` | no | **CON-4** |
| entry stack roots (`function/rewrite.rs:537-555`) | one `.all()` scan | `match semantics.memory { Known::Unknown(UserOperation) => .., _ if .. , _ => true }` | bool | no | **CON-5** |
| SCCP unmodelled region (`optimize.rs::after_unmodelled_effects`, **new in D841**) | hand-written reachability worklist (`:524-538`); termination implicit | n/a, it reads the table | `FxHashSet<u64>` keyed by block address | `O(n + e)` | **CON-6** |
| escape spans (`semantic/frame_reach.rs::escape_spans`) | one O(insts) scan | none | `Vec<(i64,i64)>`; `return Vec::new()` when `frame_points` or `calls()` is missing (`:246`, `:253`) | stated | **CON-7** |
| interproc SCC summaries (`interproc/mod.rs`) | per-SCC round loop with a stated height bound (`scc_fixpoint_round_bound`, `:1729`) and a `converged` flag | collector on the table, good | summary + converged | stated in the comment | passes the bar (termination stated); not on `r2ssa::fixpoint`, which is intraprocedural |
| `stack_protector::guard_written`, `stack_bound`, `security_cookie::inert`, `demand`, `memory_places`, `obligation`, `structured`, `objects`, `shared`, `facts`, r2dec `values.rs`, r2engine `stub.rs` | O(ops) predicates or seeders | moved onto the table, no `_ =>` over `SSAOp` added; `obligation.rs:2089/2119/2189` match the table's enums exhaustively | n/a | mostly | fine. `security_cookie::derived_only_from` refuses at its budget (`:95`), which is a refusal and not a partial result |

- **CON-1 (must-fix) Address provenance returns an empty result on budget overrun.**
  - *Defect:* when the budget runs out, `return AddressProvenanceFacts::default()` (`address.rs:443`) hands back no
    facts, and consumers cannot tell "budget hit" from "no address derived". The refusal is in evidence only, not in
    the data.
  - *Fix:* move the pass onto `r2ssa::fixpoint::forward` with a stated height, so `Exhausted` is the refusal, and
    return the facts with `Account::Open(Exhausted)`.
  - *Same pass:* derive the load column from `cell.read.exactly()` instead of matching three load variants by hand.
    `stack_out: BTreeMap<u64, Spills>` (`:285`) and `rank: BTreeMap<u64, usize>` key on block address rather than a
    dense `BlockId`.
- **CON-2 (must-fix) `dependence.rs:124` is a full-function rescan loop with no stated bound.** It does terminate,
  because each value's bits only rise in a `u64`, but the bar says the bound has to be written where the loop is.
  The bits are a sparse value lattice, so `fixpoint::sparse` (values + edges × 64) answers the same question.
  **(verify)** `reloaded_bits` (`:311-321`) gives a load from non-frame memory 0 bits, meaning "depends on no
  formal". For a may-dependence that is an under-approximation, unless an escaped formal is accounted for elsewhere
  (`exposed_formals`).
- **CON-3 (should) `reload.rs::step` keeps a per-pass match with `_ => {}`** (`:355-356`). Replace it with the table:
  for a plain cell, read sets the slot and write stores it; otherwise `keeps_memory()` or clear. The bespoke tree walk
  is acceptable under the bar because its termination is stated, but the row should state its lattice (slot → value,
  reset at a non-sole-predecessor join) and its complexity.
- **CON-4 (must-fix, soundness, pre-existing, in a line D841 edited) The call-argument slot scan misses writes it does
  not recognise.**
  - *What is missed:* the backward scan in `boundaries.rs:927-980` refuses on unplaced effects (`:942`) and handles
    only plain `Store{Ram}`. A `BlockTransfer` (for example `rep stosb` over the outgoing argument area), a
    `StoreGuarded`, a `StoreConditional` or an `Atomic` write to the slot falls into `_ => {}` and is skipped.
  - *Consequence:* the scan returns an older stored value as the call argument, and r2dec renders it as C.
  - *Second hole:* a non-promoted `Store` whose address has no root is logged and then skipped with `continue`
    (`:955-963`), even though it may alias the slot.
  - *Fix:* with the table this is a one-liner. A plain `Cell` write at the slot returns its value. Any other `writes_memory()`
    that may overlap the slot, or a rootless store, refuses.
  - *Overlap:* this is S2/S3 territory (D824), but D824's row names `private_objects.rs` and `caller_stack_slots.rs`,
    not this function. Either add it to D824 or fix it in D841.
- **CON-5 (must-fix) Entry stack roots are confidently "stable" across a syscall, and the match ends in `_ => true`.**
  - *Wildcard:* `rewrite.rs:537-555` matches `semantics.memory` with `_ if … => …, _ => true`. That is a per-pass
    wildcard, and its default is the confident answer.
  - *Syscall:* for a `UserOperation` with no output, `writes_no_frame_carrier(None)` is `true`, while the table says
    that op writes `RegisterWrites::Unstated`. The D841 row records this as left open (formal-evidence O3). Under the
    bar it is a fact defaulting to confident.
  - *Fix:* match on `registers.writes` exhaustively and refuse on `Unstated`. If that refusal costs too much, state
    the result as `Assumed{FrameIsolation}` (or a new premise) instead of `Stated`.
- **CON-6 (should) The new SCCP gate is a hand-written reachability worklist.** `after_unmodelled_effects`
  (`optimize.rs:524`) uses `FxHashSet<u64>` keyed by block address. The `reached.insert` guard makes it terminate,
  but that is not stated. Use the function's dense `BlockId` index (`IdSet`), or `fixpoint::forward` with a boolean
  lattice (height 1). It is also coarse: every register after any syscall loses its constant, not just the registers
  the syscall writes. That is sound but costs output.
- **CON-7 (must-fix, pre-existing) `escape_spans` reads "no frame points" or "no call convention" as "no escape".**
  It returns `Vec::new()` (`frame_reach.rs:246`, `:253`), and the caller (`facts.rs:2070-2083`) adds no
  `callee_write_spans` in that case. **(verify)** whether `callee_spans.unbounded` covers this case elsewhere. If it
  does not, an empty result here is an absence read as proven. Return `Account::Open(cause)` or an unbounded span.
- **WIP-1 (must-fix before landing) The WIP filter on non-plain accesses has no stated reason and no test.**
  `a172b0034` adds `.filter(|cell| cell.is_plain())` to the escape-span widths loop (`frame_reach.rs:271`), so
  atomic, linked and guarded frame accesses no longer mark where a place starts or how wide it is. A missing place
  start probably widens a run, which would be the conservative direction, but no test or row says so. Before landing:
  - state why in the row or the commit;
  - add a test with an atomic access into a frame place;
  - confirm the span neither shrinks nor merges two places.

### 2.3 Summary of the D841 row against the bar

The row states the table's columns and the deleted lists. It does not state, for any consumer it rewrote, the
lattice, the driver, the Known output or the Unknown condition. The table's own complexity (`O(1)` per op) is stated.
The consumers' complexities are stated for `stack_protector`, `frame_reach`, `security_cookie` and SCCP's gate, but
not for `address`, `dependence`, `reload` or `boundaries`.

Verdict: **fix**. The table is the right owner, and the deny-lists it deleted were real hazards. The blockers are
OPSEM-1, OPSEM-2 and OPSEM-7 in the table, and CON-1, CON-2, CON-4, CON-5 and CON-7 in the analyses it rewires.
OPSEM-3 is D842's work, but D841 must not claim `Plain` where D842 will say otherwise. The WIP head has to carry
WIP-1 before it lands.

---

## 3. Must-fix list, in landing order

1. D836: private `Held<T>` (D836-1); `stated` takes `Evidenced` (D836-2); the combinators with laws and Kani
   (D836-3, D836-7); `Premises(u16)` plus `DataRaceFree` and `TypedSource` (D836-4); opaque sealed `Account`
   (D836-5); `FACT_DEFAULT` gets `is_some_and`/`is_ok_and` and the containing-type `Default` rule (D836-6).
2. D841 table: `ControlEffect::Unlisted` (OPSEM-1); `Faults::{OnAccess, Unstated}` with consumers that refuse
   (OPSEM-2); a property test over every `R2ILOp` variant against r2il (OPSEM-7).
3. D841 consumers:
   - `boundaries.rs` refuses on a non-plain write or a rootless store before the call (CON-4);
   - `rewrite.rs` refuses or assumes across an unstated register write (CON-5);
   - `address.rs` moves to `fixpoint` and returns `Account::Open` on exhaustion (CON-1);
   - `dependence.rs` moves to `fixpoint::sparse` (CON-2);
   - `escape_spans` returns open, not empty (CON-7).
4. WIP: justify and test the `is_plain` filter (WIP-1).
5. Should-fix: OPSEM-4, OPSEM-5, OPSEM-6, OPSEM-8, CON-3, CON-6.

## 4. Questions for the autopilot (answers change the plan)

1. **CON-4 owner.** Fix the call-argument slot scan in D841, since D841 edited the arm, or add `boundaries.rs` to
   D824's row? It renders wrong C today, so I would fix it in D841.
2. **Faults (OPSEM-2).** Should the column be a `Known<Faults, Unstated>`, or an enum with `OnAccess`? With
   `OnAccess`, no consumer may move a load past a branch unless the load is proven dereferenceable. That may move the
   census.
3. **CON-5 premise.** If refusing entry-stack-root stability across `syscall` is too costly, is
   `Assumed{FrameIsolation}` the right premise? It is the import-call ruling's premise. Or should "a syscall preserves
   rsp" be a cited r2abi row (a `Stated` basis from the Linux syscall ABI)? I lean to the r2abi row, so the fact is
   Stated with a citation rather than assumed.
4. **Interprocedural driver.** `r2ssa::fixpoint` is intraprocedural. Is the interproc SCC round loop (termination
   stated, `converged` flag) acceptable under the bar as written, or should it also move to a shared SCC driver?
5. **Scope of the bar for pre-existing passes.** CON-1, CON-2 and CON-7 are pre-existing passes whose transfers
   D841 edited. Does touching a transfer pull the whole pass under the bar now (my reading), or only at the pass's own
   row?
