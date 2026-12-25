# Survey for one generic analysis engine with three soundness mechanisms

Status: survey, 2026-12-25. This is the read-only input to the engine design that follows the 2026-12-25 rulings:
(1) a differential oracle that runs random IL programs on `r2il::eval`, where any stated fact a run contradicts
fails; (2) Kani proofs of each per-op transfer and of each lattice's laws; (3) per-function SMT validation of the
stated facts against the function's own IL, with a budget and a refusal; and **one generic engine**, where an
analysis is a lattice plus one transfer per op-table column, run by one fixpoint driver, with soundness proven once
per lattice. Nothing in the repo was edited. The scratch census is in `engine-design/scratch/`
(`census.py`, `census-r20.tsv`, `census-l8d.tsv`, `fn-docs.txt`).

The user's standing request for this workflow is that each decision be offered as the three best first-principles
options for the user to choose from. This survey does not decide anything. Section 6 names, per open decision, the
three options the evidence supports, so the design step can put them to the user.

## 0. Trees read, and how sure each claim is

| Tree | Commit | What it holds for this survey |
|---|---|---|
| `origin/round-20` | ecc510f96 (2026-12-24) | the baseline: `fixpoint.rs`, `r2il::eval`, `confidence.rs`, every analysis in §1 |
| `r20-l3-opsem` | a6464fefe (2026-12-25) | D841 `op/semantics.rs` and `every_op.rs` (not on origin) |
| `r20-l13` / `r20-l13a` | b94408ebc | D842: every IL load and store carries an `AccessOrdering`, which `CellAccess` gets as a field |
| `r20-l8a..d` | 46f814c28 (l8c) | D841 consumers: address, renaming (unstated writes end versions), syscall rows per call number |
| `r20-vk1a` | b731179a7 | D863 VK1a: `OpSemantics::value: ValueFlow`, and ADDR's lattice on `fixpoint::sparse` |
| `r20-contract` (PR #540) | 9704c4989 | `r2engine/src/program/shared_analyses.rs`: stub queries for VALUE, MEMORY, CONTROL, BOUNDARY; `r2ssa/src/value_flow.rs`, `cfg/account.rs`, `semantic/versions.rs`, `interproc/summary.rs` as types only |

Marks: **[read]** means I read the code at that line. **[census]** means a scripted count from `census.py`, which
counts `fixpoint::` calls, `loop {`, `while let Some(.. .pop..())`, `SSAOp::` / `R2ILOp::` arms and `_ =>` arms per
file, with test modules cut. A count is a smell indicator, not a proof: a `loop {` in `dense.rs` is a hash probe, not
an analysis. **[doc]** means taken from a survey document and not re-read. Line numbers are in `origin/round-20` unless
a branch is named.

## 1. (a) Every analysis and classifier today

### 1.1 The driver that exists: `r2ssa::fixpoint` [read]

`crates/r2ssa/src/fixpoint.rs` (983 lines) has four drivers and one weak topological order:

| Driver | Signature (shape) | Lattice the driver knows | Notes |
|---|---|---|---|
| `forward` `:59` | `S: Join`, `transfer(block_addr: u64, &S) -> S` | `Join::join(&mut self,&Self)->bool` `:25`, nothing else | blocks keyed by **`u64` address**, not `BlockId` |
| `forward_on_edges` `:83` | `join: Fn`, `edge(from,to,&S)->S`, `transfer` | none: `S: Clone + PartialEq` | iterates `function.block_addrs()` and the function's own edges; an analysis cannot add edges (shared-analyses CONTROL needs this) |
| `sparse` `:176` | `I: DenseId`, `order`, `readers: Csr`, `eval(I,&IdMap)->L` | none: `L: Clone + PartialEq` | the value-level driver; direction is chosen by `order`/`readers`, so backward is free |
| `wto_sparse` `:~420` | `Wto<B>` (Bourdoncle), `Step` ascent/descent | none; widening is inside the caller's `eval` | used by value ranges only |

What the driver gives every pass: a stated `height` and `Exhausted` when a cell moves more times than the height
allows (`:29`), logged through `r2il::refusal_evidence!`; deterministic order (RPO, dense ids, `BTreeMap`).
What it does not give: no `Lattice` trait (no ⊥, ⊑, widen, height as types), no transfer type, no per-op dispatch,
no product or reduced-product combinator, no interprocedural driver (each SCC solver is hand-written), no edge
growth. **The lattice and the transfer of every pass are implicit in a closure.** That is the gap between today and
"one generic engine".

Driver use [census]: 9 call sites in 8 non-test files on round-20 (`values.rs`, `frame_address.rs`,
`function/stack_roots.rs` ×2, `semantic/objects.rs`, `semantic/control_domains.rs`,
`semantic/frame_reach/walk.rs`, `semantic/certificates/call_results.rs`, `interproc/mod.rs:2920`,
`r2engine/src/program/fates.rs:803`). Against that: **118 hand-written worklists and 34 `loop {}` sites in 67
files** of r2ssa/r2types/r2engine, and **1,552 `SSAOp::` arms with 507 `_ =>` arms**. `.semantics()` is read 0 times
on round-20; on `r20-vk1a` it is read in about 15 files (address, obligation, rewrite, recover_interface, shared,
op predicates, stub). The full table is `scratch/census-r20.tsv`.

### 1.2 The inventory, grouped by the fact each computes

Columns: **lattice** (explicit or implicit; height where stated), **driver**, **op handling** (how the pass reads an
operation), **output**. "match" means the pass matches on `SSAOp` variants itself.

#### VALUE family: what a value is

| Analysis | File:line | Lattice | Driver | Op handling | Output |
|---|---|---|---|---|---|
| Value ranges | `r2ssa/src/values.rs:542` `solve_counted` | strided intervals (`strided.rs`, 4 Kani harnesses), widening at WTO heads, semi-naive descent | `wto_sparse` | match, 34 `SSAOp` arms, 9 wildcards | `ValueRanges` per `ValueId` |
| SCCP | `optimize.rs:583` `sccp_with_control` | Wegman-Zadeck {⊤, const, ⊥} dense vector + executable edges | own worklist ×2 | match (optimize.rs has 99 arms, 32 wildcards); folds via `r2il::eval::apply` | constants, dead edges; then rewrites |
| Constant fold | `constant.rs:250` `fold_into` | memo `known`, acyclic | own worklist | `crate::constant::computed` → `r2il::eval::apply` | constant per value |
| Reaching constants | `reaching_constant.rs:442` `solve` | ⊤ → one def → many (height 2) | own worklist, stated termination | over (block, storage) nodes | defs reaching a node |
| Frame address merges | `frame_address.rs:189` `solve_merges` | Undefined → place → Conflict (height 2) | `sparse` | match 9 | place per merge |
| Stack roots | `function/stack_roots.rs:200,409` | Pending → root → … | `sparse` ×2 + worklist `:256` | match 6 | root and indexed object per value |
| ADDR (round-20) | `address.rs:435` `collect` | optimistic expression × spill slot, visit budget | own worklist | match 20, 8 wildcards | `AddressProvenanceFacts` |
| ADDR (r20-vk1a) | `address/provenance.rs` | `Pending > Bases(S) > Not`, `1≤|S|≤2`, `Bases(S1)≤Bases(S2)` iff `S1⊇S2`; LOW(12) premise | `sparse` over the `value` column | `OpSemantics::value` (no wildcard) | `Known<AddressBase, BaseRefusal>` |
| Value views | `view.rs:765,785` `settle`/`drain` | per SCC, components settled first | own SCC loop | match 11 | views over values |
| Entry identities (r2types) | `r2types/src/evidence.rs:352` | ⊤ → Entry → ⊥ (height 2) | own worklist | match 6, 20 wildcards | entry value per value |
| Signedness (r2types) | `signedness.rs:97,138,171` | sign evidence flowed backward | three worklists | match 21 | signedness per value |
| Float use | `signature_infer.rs:208` `read_as_float` | boolean, all uses | DFS | match | float formals |
| Origin (contract stub) | `r20-contract` `value_flow.rs` | `OriginSet` per (value, lane), height 6×lanes [doc] | none yet | — | `Known<OriginSet, ValueRefusal>` |

#### DEMAND / liveness family: what is read

| Analysis | File:line | Lattice | Driver | Op handling | Output |
|---|---|---|---|---|---|
| Liveness | `liveness.rs:519` `compute_with_relocations`, `:743` `unread_phis` | byte masks / union-find segments | own worklists | none (uses graph) | live ranges |
| Live-out | `liveout.rs:241,320,397` | marks per block | three worklists | match 2 | `ReturnReach` |
| Site live bytes | `site_boundary.rs:1617` `solve(budget)` | live bytes per block start; **`None` past budget** | own worklist, budget → refusal | `R2ILOp` 12 | live bytes |
| Dead merges | `deadphi.rs` (`proven_unread_bytes` `:151`) | byte masks | own | — | merges nothing observes |
| Effects | `demand.rs:37` `has_effect` | boolean classifier | none | match 61 | pure vs effect |
| Dead frame stores | `function/dead_frame_stores.rs:109` | count of non-dead uses | worklist | uses `demand::has_effect` | dead store values |
| Obligations | `obligation.rs:2026,2407` | taint (reachability) | two worklists | match 104 | live dependencies |
| Observed values | `certificates/mod.rs:1639` | reachability | worklist | match | observed set |

#### MEMORY family

| Analysis | File:line | Lattice | Driver | Op handling | Output |
|---|---|---|---|---|---|
| Memory SSA | `semantic/objects.rs:298` `build_memory_ssa`, `Holding` `Join` `:176` | per block × object, flat versions | `forward` | match 7 | `MemorySSAFacts` |
| Frame reach | `semantic/frame_reach/walk.rs:1242` (rounds; promoted set only shrinks), `:1798` `reaching_rewrites` | events per block; greatest set by rounds | `sparse` + own rounds loop | match 27, 19 wildcards | frame reach facts |
| Slot promotion | `slot_promotion.rs:280,447` | dominator-tree version stack | own | match 7 | slots as SSA values |
| Reloads | `reload.rs:257` | load → reread load | worklist | — | reload map |
| Aggregate access | `aggregate_access.rs:461` | projection roots | worklist | match 3, 7 wildcards | projections |
| Summary memory locations | `interproc/mod.rs:2587` `classify_memory_access_location_value` | walk to base, acyclic | `loop {}` | match | `SummaryMemoryLocation` |
| Call arguments' carriers | `interproc/mod.rs:2920` | flat per carrier: unreached → content → unknown | `forward_on_edges` | match | carrier map per block |
| Dependence | `interproc/dependence.rs` | — | — | match 12 | dependence edges |
| MEMVER (contract stub) | `r20-contract` `semantic/versions.rs` | unreached < Version < Merged < Opaque per location [doc] | none yet | — | `MemoryVersionFacts` |

#### CONTROL family

| Analysis | File:line | Lattice | Driver | Op handling | Output |
|---|---|---|---|---|---|
| Control domains | `semantic/control_domains.rs:157` | guard chains up the dominator tree + switch-arm completeness | `forward_on_edges` | — | per-block domain |
| Dominators, frontiers | `domtree.rs:130,272` | Cooper-Harvey-Kennedy iteration | own loop | — | trees, IDF |
| Natural loops | `natural_loops.rs:55` | sets | worklist | — | loops |
| Discovery | `r2engine/src/discovery.rs:502` `run`, `:617,660,720` | returns and believed sets only grow; `composed` least fixpoint over waits | own rounds + worklists | `R2ILOp` | functions, returns, noreturn |
| Returns | `r2engine/src/program/returns.rs:694` | per body | own loop | — | comes back or not |
| Pad walks | `r2engine/src/body.rs:1109` | walked set | worklist | — | landing pads decoded |
| ControlAccount (stub) | `r20-contract` `cfg/account.rs` | `Account<OpenEdges>` | none yet | — | `ControlFacts` |

#### INTERFACE / BOUNDARY family: arity, results, call boundaries

| Analysis | File:line | Lattice | Driver | Op handling | Output |
|---|---|---|---|---|---|
| Arity settle | `r2ssa/src/arity.rs:494` `settle` | per callee row, SCC | **`loop {}`** (shared-analyses names this for replacement) | match 7 | settled arity |
| Arity walks | `arity.rs:1687` `walk_back` O(V×68), `:1896` `spread_marks` (marks grow ≤ slots) | sets | worklists | — | roots, marks |
| Program arity | `r2engine/src/program/arity.rs:657` `least_fixpoint`, `:822` `rise` (low/high brackets), `:920` `frontier`, `:1002` `exact` | brackets [low, high] per slot | own worklists ×6 | — | `Arity` per body |
| Fates | `r2engine/src/program/fates.rs:803` (`sparse`, height `LANES*LANE_HEIGHT`), `:1603` `greatest_kept` (GFP) | per lane | `sparse` + worklists | — | result decided per callee |
| Resolved bodies | `r2engine/src/program/resolved.rs:534` | cycle results, LFP | worklist | — | resolved body |
| Interface recovery | `recover_interface.rs:1256..4401` (8 walks: `read_on_entry`, `written_at_returns`, `lane_supply`, `dependents_of`, `moved_beyond_merges`, `unobserved_use`, `unproven_readers`, `lane_at_returns`) | lanes, booleans | eight worklists | match 22, 26 wildcards | interface skeleton |
| Call boundary | `semantic/boundaries.rs:1095,2623,3348` | reaching register defs `O(E×R'×R'/64)` | worklists | match 21 | `convention_call_boundary` |
| Saved registers, save area | `saved_register.rs:84,141`, `save_area.rs:346` | patterns | loops | match | restores |

#### CERTIFICATES and recognisers

| Analysis | File:line | Lattice | Driver | Op handling |
|---|---|---|---|---|
| Call-result certificates | `semantic/certificates/call_results.rs:47`, `Join` `:110` | flow state | `forward` | match 9 |
| Renderable expressions | `certificates/expressions.rs:243,320` | decided once per value | worklist | match |
| Stack certificates | `certificates/stack.rs:1111` `greatest_closed` (GFP), `:1393` | sets | worklist | match |
| Return lanes | `certificates/returns.rs:582` | exact lane | loop | match 6 |
| Security cookie, stack protector | `security_cookie.rs:93..585`, `stack_protector.rs:312,388` | patterns, bounded at 64 ops | worklists | match 20 |
| Tail cursors, tail counts, trips, loop carriers | `tail_cursors.rs:67,381,568`, `tail_count.rs:1008`, `semantic/trips.rs:386`, `semantic/loops.rs:411` | tags | worklists | match 30 |

#### TYPES (r2types)

| Analysis | File:line | Lattice | Driver |
|---|---|---|---|
| Type solver | `r2types/src/solver.rs:124` `unify` | union-find + meet over regular trees (`lattice.rs:157`, a proptest for glb `:650`, one Kani harness) | own worklist |
| Indexed pointer bases | `evidence.rs:884` | per access | worklist |
| Render facts | `function_facts/prepared.rs:891,1483,1647` | sets, saturating counts | worklists |
| Round-21 plan | `formal-type-solver.md` §2 [doc] | powerset of four value classes (height 4, pair 8), stratified bits | `fixpoint::sparse` per SCC |

### 1.3 What the inventory says for the design

1. **Most lattices are already finite and small.** Most analyses whose order I read state a height of 2 to 6, or a set that
   only grows or only shrinks over a finite universe (I did not count them exhaustively). Three need widening or a budget: value
   ranges (strided intervals, widening at WTO heads), site live bytes (`solve(budget)` returns `None`) and ADDR's
   round-20 visit budget. A generic engine needs two driver modes: **finite height** (a height that is checked) and
   **widened** (WTO heads plus descent). It does not need a third.
2. **Three directions occur**: forward over blocks (memory SSA, control domains, carriers), sparse over values in
   either direction (ranges, roots, ADDR, demand), and **greatest fixpoints** (`greatest_kept`, `greatest_closed`,
   frame reach rounds). `sparse` handles a GFP only when the dual order is passed in by hand. A `Lattice` trait
   should state its direction, so that a GFP is not a convention hidden in a closure.
3. **Interprocedural solving is hand-written five times**: `arity.rs:494`, `program/arity.rs:657/822`,
   `fates.rs:803/1603`, `resolved.rs:534` and `discovery.rs:502`. Each is a least or greatest fixpoint over an SCC of
   function ids with its own termination argument. One driver over `Condensation` (`dense.rs`) would replace all of
   them.
4. **Op handling is the largest source of bespoke code**: 1,552 variant arms and 507 wildcards. The op table (§3)
   exists to remove these arms. On the lanes only ADDR has moved onto it so far (`r20-vk1a`).
5. **Many "analyses" are reachability or closure over def-use** (`close_over_control_copies`, `values_reading_memory`,
   `live_values`, `control_condition_values`, `read_only_by`, `derived_only_from`). These are powerset lattices of
   height 1 per element, and a generic sparse driver with a boolean lattice covers them at the same `O(V+U)` cost.
   By the doc comments in `scratch/fn-docs.txt`, a large share of the 118 worklists
   have this shape; I did not classify every one.
6. **Transformations iterate too** (`optimize.rs:131` loops passes until nothing changes; `fuse_compare_chains`).
   These are rewrites, not analyses, and they fall outside the "lattice plus transfer" ruling. The design has to say
   what they do: they could read engine facts and rewrite through `r2rewrite`, whose rules have z3 proofs.

## 2. (b) What `r2il::eval` executes, and what it cannot

Source: `crates/r2il/src/eval.rs` (1,838 lines) and `eval/independence.rs` (1,107) [read].

### 2.1 The machine

- `State<M: Mapped>`: one concrete byte state. Registers and `Unique` are byte maps. RAM is the bytes the run wrote
  (`written: BTreeMap<u64,u8>`), and below them the bytes `Mapped::byte(addr) -> Option<u8>` maps. Byte order is
  fixed at construction (`State::new(endian, mapped, budget)` returns `None` when the endianness does not say how a
  word lies).
- `Stop` (why a run stops, with no claim about what follows): `Unmodelled` (an op or width it does not execute),
  `Unmapped{address}`, `Unwritten{space,offset}` (a read of a byte nothing wrote, so **uninitialised state stops the
  run; it is never an arbitrary value**), `Undefined` (division by zero, a signed quotient that does not fit, a boolean
  that is neither 0 nor 1), `Exhausted` (budget counted per op and per block element).
- `Flow`: `Next` | `Transfer{kind: Jump|Call|Return, to}` | `Stop`. `step(op,&mut State)` runs one op. An instruction's
  ops run with their local labels followed. `end_instruction()` kills the temporaries, so a read of a dead `Unique`
  stops.
- Accesses are recorded (`take_accesses`: `Access{kind: Read|Write, ...}`), so a run can be compared with what the
  table states about memory.
- `apply(Operation, words)` is the one statement of what a value op computes. **Every constant fold in the engine
  answers through it** (`constant.rs`, `frame_address.rs`, `optimize.rs`, and `independence.rs`'s "what an
  operation's value does not depend on").

### 2.2 Ops executed (76 of the 86 `R2ILOp` variants)

- All integer arithmetic, logic, shift, compare, carry/borrow, extension, `Subpiece`, `Piece`, `Insert`, `PopCount`,
  `Lzcount`, `PtrAdd`, `PtrSub`, `Select`, `Bool*`, `Copy`: through `Operation::of` and `apply`, with p-code's width
  rules checked.
- `Load`/`Store`/`LoadGuarded`/`StoreGuarded` **in `SpaceId::Ram` only**. A guarded access is no access where its
  guard fails.
- `BlockTransfer` in Ram (rep movs/stos/cmps/scas): one element per unit of budget, in the stated direction.
- `Atomic` in Ram (fetch-op and update, single-threaded); `LoadLinked`/`StoreConditional`/`ClearExclusive` with one
  thread's monitor (Arm ARM B2.9.2); `Fence`, `IndivisibleAccess` and `Nop` change nothing (one thread sees its own
  accesses in order).
- Float: IEEE binary32 and binary64 only. Every arithmetic NaN is the one canonical quiet NaN (p-code leaves the
  payload open, so the evaluator fixes one and a fact that depends on a NaN payload cannot be refuted). The rounding
  mode is round-to-nearest (Rust `f32`/`f64`).
- Control: `Branch`, `CBranch`, `BranchInd`, `Call`, `CallInd`, `Return` give a `Transfer`. **The evaluator does not
  enter a callee.** What happens at a call belongs to the caller of `step` (the oracle harness).

### 2.3 What it cannot execute (the oracle's limits)

| Not executed | Consequence for the oracle |
|---|---|
| `CallOther` (syscalls, user ops, intrinsics) | stops `Unmodelled`. A fact about a function with a syscall can be refuted only on the prefix before it, unless the harness models the call through a cited row (the r2abi syscall rows of D841 L8c). |
| `Cast`, `New`, `CpuId`, `SegmentOp`, `Extract`, `Breakpoint`, `Unimplemented` | `Unmodelled`. Per `formal-evidence-opsem.md` §3.1, no crate builds these outside tests except `CallOther`/`Unimplemented` [doc], so in practice the gap is `CallOther` and `Unimplemented`. |
| `Indirect`, `Multiequal` | IL forms of SSA ops that the lift never emits. |
| SSA-only ops `Phi`, `CallUse`, `CallDefine`, `CallRestore`, `Switch` | not in `R2ILOp`. **The oracle runs the IL, not the SSA**, so a fact about an SSA value needs a map from a run to a `ValueId`: the instruction and storage a value is defined at, and its version. `r2engine/tests/engine/oracle.rs` does this at instruction granularity for listing claims. |
| Loads and stores outside Ram (`Custom` spaces, `Const` writes) | `Unmodelled`. |
| Other float widths (x87 80-bit, binary16, binary128), rounding modes, FP exceptions/flags | `Unmodelled` or not modelled. A fact about the x87 stack cannot be refuted. |
| Concurrency, signals, `longjmp` from a handler, self-modifying code | one thread over a fixed image. Facts under `Assumed{DataRaceFree}` cannot be refuted by a run, and the oracle must skip them by premise, not pass them. |
| Callees | the harness chooses: stop at the call (a refutation prefix), run the callee's own lift, or apply its summary. Only the second refutes a summary. |
| Undefined behaviour | there is none in the IL beyond `Stop::Undefined` and `Unwritten`. This is a large advantage over Csmith's setting: a generated IL program needs no UB filter, only "the run did not stop" (§4.9). |

### 2.4 The oracle infrastructure that already exists [read]

- `r2engine/tests/engine/oracle.rs` (about 1,300 lines): "every claim `pd` and `pdf` make holds on every run of the
  function's own lift, and a claim no run rules on fails". It draws random entry states (`SplitMix`), runs the lift
  with a `BUDGET`, and keeps a ledger per claim of how many runs ruled on it. Claims cover call arguments, dispatch
  arms and loop inductions (`inducted` `:1199`). The certified cases (`:217`) inject a wrong claim and expect
  `Contradicted`. **This is mechanism (1) for listing claims, over hand-written byte literals, not over random
  programs.**
- `r2engine/src/query/replay.rs` with `r2s/tests/refuter.rs` (D467, `pdie`): a recorded leaf run replayed through
  `r2il::eval` against the machine's own run.
- `r2sleigh-lift/tests/{x86_64,aarch64}_oracle.rs`: the lift plus `eval` against a real CPU (`driver.c`). This
  validates the ground truth itself, and is the reason `eval` can be the oracle.
- `op/semantics/every_op.rs` (`r20-l3-opsem`): a proptest over every `R2ILOp` variant (512 cases per property) that
  the table's memory, register, control and fault columns agree with what **r2il states** (`memory_accesses`,
  `reads_unstated`, `writes_unstated`, `is_control_flow`). This is structural agreement with r2il's metadata, not
  semantic agreement with a run of `eval`. A run-based check (the table says "no memory effect", and `eval`'s
  `take_accesses` is empty) is the missing half.

## 3. (c) The op-semantics table (D841, `r20-l3-opsem`, with D842 on `r20-l13` and D863's `value` on `r20-vk1a`)

`crates/r2ssa/src/op/semantics.rs` (about 800 lines) gives `SSAOp::semantics() -> OpSemantics<'_, V>` [read]. It is
exhaustive with no wildcard, so a new op fails to compile, and the `WILDCARD_OVER_OP` Dylint enforces this [doc].
Purity and observability are derived from the columns, never stored.

| Column | Type | Rows | Where |
|---|---|---|---|
| **memory** | `Known<MemoryEffect, UnplacedEffect>` | `MemoryEffect = None \| Cell(CellAccess) \| Block(&BlockTransferOp) \| Order(OrderEffect)`; `CellAccess{space, addr, width, read: CellValue, write: CellValue, discipline, ordering}`; `CellValue = No \| Exactly(v) \| From(v)`; `Discipline = Plain \| Linked(ord) \| Conditional{ord} \| Guarded{guard[, ord]} \| Atomic(&op)`; `OrderEffect = Fence(ord) \| ClearExclusive \| Indivisible`. `UnplacedEffect = Callee \| UserOperation{inputs} \| Allocation \| Unimplemented`, which is an effect that is someone else's to state, so it is `Unknown`, never `None` | l3, l13 |
| **ordering** (D842) | `AccessOrdering` field of `CellAccess` (every IL load and store carries it; R2PSTC08) | `Plain`, … as the lift states it (ruling R1) | l13a |
| **registers** | `RegisterEffect{reads: RegisterReads, writes: RegisterWrites}` | `RegisterReads = Operands \| Merge \| Boundary \| Unstated`; `RegisterWrites = Output \| CallResult \| Restored \| UserOutput \| Unstated` | l3 |
| **control** | `ControlEffect` | `Falls \| Unlisted \| Transfer(OpTransfer{direct, call,…}) \| Switch{selector} \| Return{target} \| Trap`. `Unlisted` (D844) is an op whose writes r2il leaves unstated, so it is never `Falls` | l3 |
| **faults** | `Faults` | `Never \| OnZeroDivisor \| OnAccess \| Unstated`. A consumer that moves or drops an op refuses on everything but `Never` | l3 |
| **value** (D863) | `ValueFlow` | `None, Copy(v), Restored(v), Resize{src, extend: Zero\|Sign\|View}, Choice(&[v]), Either{a,b}, Sum{a,b,scale}, Difference{a,b,scale}, Mask{a,b}, Product{a,b}, Shift{a,b}, Negation(v), Arithmetic, Test, Fragment, Loaded, Opaque` (formal-type-solver T1-T7) | vk1a |

Derived predicates: `stated_memory`, `placed`, `writes_unstated`, `is_undescribed`, `unplaced_over_operands`,
`states_read`, `states_write`, `keeps_memory`, `is_pure` ("its only effect is its output and it cannot fault").

**Fit with "a transfer per op-table column".** The table has six columns, and each row is a small closed enum. That
is the right shape for a generic engine: an analysis gives one transfer for each row of the columns it reads, and
nothing else. Three gaps:

1. **`value` is coarse for VALUE-like lattices.** `Arithmetic` merges add-with-carry, div, rem, compare-producing
   ops and the float ops. `Test` merges every compare. A range or constant lattice needs the exact operation, and
   `apply` has it. The cleanest form is likely a `value` row that keeps the `r2il::eval::Operation`, so that a
   precise domain can read it, while ADDR and KIND read only the coarse class. Otherwise value ranges and SCCP keep
   their own matches, which breaks the "no bespoke analysis code" ruling.
2. **SSA-only ops have no eval counterpart.** `Phi` (`Choice`), `CallUse`/`CallDefine`/`CallRestore` (`Boundary`,
   `CallResult`, `Restored`) and `Switch` are where the interesting facts are (boundary, arity). Their transfer
   cannot be Kani-proven against `eval` op by op. It must be proven against a **definition** of the SSA construction:
   a phi is the value on the incoming edge, and a CallDefine is the callee's write under a summary. That makes the
   summary, and not the op, the unit of proof at calls.
3. **The table describes the op, not the place.** `MemoryEffect::Cell{addr}` names an operand. Which object it is
   comes from ADDR, so the memory transfer is a two-stage function: `place(op, ADDR, BOUNDARY, summaries)`
   (shared-analyses §3). That is a reduced product of two lattices, and the engine has to support one.

## 4. (d) Prior art, and how each fits

**4.1 Abstract interpretation (Cousot & Cousot 1977, 1979; Bourdoncle 1993).** An analysis is an abstract domain
(A, ⊑, ⊔, ⊥, ∇, Δ) with a concretisation γ to sets of concrete states, and each abstract transfer f# must satisfy
f(γ(a)) ⊆ γ(f#(a)). Soundness of the whole result follows from local soundness of each transfer plus a sound
fixpoint (widening). This is exactly the ruling's "soundness proven once per lattice": the obligations are the
lattice laws and one local soundness condition per transfer row, and the fixpoint theorem is proven once for the
driver. `wto_sparse` already implements Bourdoncle's WTO, recursive strategy and descent. Production libraries that
package this as "domain trait + one iterator" are the closest models for the engine: Facebook's SPARTA (C++,
header-only; `AbstractDomain` concept, `MonotonicFixpointIterator` over WTO, products and maps as combinators), NASA's
IKOS, Crab/Clam (generic numerical domains for LLVM) and Mopsa. **Fit: very high. This is the theory the engine
implements.** The work is choosing γ for each lattice in terms of `r2il::eval`'s `State`, so that Kani can check
f(γ(a)) ⊆ γ(f#(a)) for real.

**4.2 Monotone frameworks (Kildall 1973; Kam & Ullman 1977).** A finite-height semilattice and monotone transfers,
solved by a worklist to the maximal fixed point. MFP equals MOP when the transfers are distributive. `fixpoint.rs`
is a Kildall engine with a stated height. Most of §1's analyses (height 2 to 6, or set growth) are monotone
frameworks that need no widening. **Fit: this is the "finite-height mode" of §1.3 (1).** The engine's height check
turns "terminates" into a runtime refusal (`Exhausted`). A Kani proof of monotonicity per transfer row can turn it
into a theorem.

**4.3 IFDS / IDE (Reps, Horwitz & Sagiv 1995; Sagiv, Reps & Horwitz 1996).** Interprocedural, finite, distributive
subset problems as graph reachability over an exploded supergraph, context-sensitive at a cost of O(E·D³). IDE adds
value environments. Rust has no mature IFDS crate; the JVM has Heros and Soot, and Phasar covers LLVM. The fit is
partial. R_may (which entry storages a callee may read, transitively), taint-like reachability and "a value reaches a
store, call or CallOther" (the RA-escape rule, shared-analyses hole f) are distributive subset problems, and IFDS
gives them **context sensitivity without per-call-site re-analysis**. r2sleigh's interprocedural model, though, is
**summaries over the SCC condensation** (adr-perf-design §3.1: "the callee summary is the only thing a caller reads
of a callee"), and IFDS's summary edges are exactly that. **Fit: the right theory for the interprocedural driver of
distributive set lattices, as summary functions D→2^D per callee. A whole-program exploded supergraph does not fit.
It conflicts with the demand-driven, per-query cost model.**

**4.4 Datalog engines.**
- *Soufflé* (C++ codegen, semi-naive, subsumption, used by Doop and ddisasm). *Doop* is Java points-to written as
  Datalog rules. Of these, **ddisasm** (GrammaTech, binary disassembly as Datalog) is the closest prior art, and it
  shows that binary analysis in Datalog is viable at scale.
- *Ascent* (Rust macro, semi-naive; `lattice` relations with user lattices; BYODS custom data structures; a
  parallel mode). *Crepe* (Rust macro, no lattices). *Datafrog* (rustc's Polonius; leapjoin, a library rather than a
  language).
- *egglog* (Datalog with equality saturation; `:merge` lattice functions; e-graphs).

Fit. **For**: rules are declarative, strata make dependences explicit, and semi-naive evaluation is the incremental
fixpoint for free. Ascent's lattice relations are exactly "lattice plus rules". **Against**: AGENTS.md requires
dense-id indexes (`IdVec`, `Csr`), budgets with refusal, `Known` with `Account`, and deterministic output. Ascent
keeps relations in hash tables; ordering can be recovered by sorting, but per-query cost on the largest functions
(0pack, pumasim) is unmeasured. Kani over macro-generated code is impractical. The rules themselves are a new
artefact with no soundness proof: Datalog proves nothing about a rule's semantic correctness, so the per-op
obligation stays. Stack-depth and SCC policy, `Exhausted` and premises are not expressible natively. **Fit: medium
as a specification language and as a test oracle (write each analysis a second time in Ascent and compare it with
the engine on random programs). Low as the production engine** under the dense-index, budget and determinism rules.
egglog fits `r2rewrite` (term rewriting with proofs) more than this engine.

**4.5 Salsa-style demand-driven incremental queries.** Salsa (rust-analyzer) is a memoised query graph with
dependencies recorded during execution, red-green revalidation, durability levels and cycle recovery by fixpoint
(Salsa 3's `cycle_initial`/`cycle_recover` iterate a cycle to a fixpoint). `r2engine::query::db` (ADR Q) already is
this design: dependencies recorded, not declared; "cycles are values"; red-green. `adr-perf-design.md` §3.6 names
what it lacks: value equality on rows, so that an unchanged answer stops propagation. **Fit: very high, already
adopted.** The design question is the boundary. The per-function fixpoint (intra) runs inside one query and is not
memoised per cell. The interprocedural fixpoint over SCCs either (a) runs inside one query per SCC, which is today's
`arity`/`fates` shape, or (b) lets the database's own cycle handling iterate summary queries, which is Salsa's
fixpoint cycle. Option (b) gives one interprocedural driver for free, if the database's cycle iteration is made
monotone and bounded by a stated height.

**4.6 CompCert / Verasco (Leroy et al.; Jourdan, Laporte, Blazy, Leroy & Pichardie, POPL 2015).** Verasco is an
abstract interpreter for C#minor proven sound in Coq against CompCert's semantics. Its architecture is a modular
abstract-domain interface (a "states" domain over a numerical domain over a value domain), and each domain's
soundness is proven once against γ. CompCert itself mixes proven passes with **translation validation** (register
allocation and some optimisations run an unproven algorithm and a proven validator). **Fit: high as a pattern, low as
a tool.** The pattern matches the ruling: (i) one interface, with each domain proven once (Verasco's per-domain
proofs map to Kani harnesses per lattice); (ii) "unproven solver + proven checker", which is mechanism (3). Coq is
out of scope. Kani proves bounded instances (widths ≤ 8 or 16 bits, small sets), which is weaker than Coq's
unbounded proofs. That bound has to be stated as the residual gap, for example by proving at width w and arguing
width-genericity from the code's parametricity, or by a z3 proof at 64 bits.

**4.7 Ghidra's decompiler dataflow.** Heritage builds SSA incrementally over address spaces (registers first, stack
later, as `ActionHeritage` passes re-run when new spaces are "heritaged"). Indirect effects at calls are modelled as
`INDIRECT` ops. Most work is a rule pool (`ActionPool` and `Rule`s keyed by opcode, applied until no change), plus
targeted solvers: `ValueSetSolver` (WTO plus widening, Bourdoncle; used for jump tables), parameter and return
recovery (`ParamActive` trials), `ActionInferTypes` (iterative propagation), and `ActionRestructure` with stack
recovery. It makes no soundness claim; it is heuristic and "looks good" by design. **Fit: low for the soundness
ruling, useful as a counter-example and a feature checklist.** Ghidra's opcode-keyed rule pool is the bespoke-per-op
structure the ruling forbids. Its INDIRECT ops are close to r2sleigh's `CallUse`/`CallDefine`. Its incremental
heritage of spaces resembles MEMORY's strata.

**4.8 Translation validation and SMT (Pnueli, Siegel & Singerman 1998; Necula 2000; Alive/Alive2, Lopes et al.
2021).** Instead of proving an analysis, check each output: encode the function's IL as bit-vector formulas (QF_ABV:
bit-vectors with arrays for memory) and ask the solver whether a state exists in which the program runs and the
stated fact is false. Unsat means the fact is valid on this function. Sat gives a counterexample (a concrete entry
state, which can be replayed through `eval`, closing a loop with mechanism (1)). Unknown or timeout gives a refusal.
Loops need either a stated invariant (the analysis's own fixpoint state at loop heads is the inductive invariant:
check that it is preserved by one iteration and implies the fact, which is how certificate checkers validate
abstract interpretation results) or bounded unrolling (which makes the check a bounded refutation, not a proof).
Rust bindings: `z3` 0.21 (already a workspace dependency, used offline by `r2rewrite/tests/rule_proofs.rs`; system
libz3 is 4.8.12 here); `easy-smt` (SMT-LIB over a pipe, solver-agnostic; works with bitwuzla and cvc5 as
subprocesses, with no FFI); bitwuzla has C bindings, and Rust crates exist but are less mature; Boolector is
superseded by bitwuzla. **Fit: high for mechanism (3) under two rules.** (a) Validate *certificates*: the analysis
emits its per-block state, and the solver checks local inductiveness block by block, which is O(B) small queries,
each with a budget, instead of one whole-function query. (b) The encoding of each op must come from the same source
as `eval`, or be differential-tested against it, so that the SMT semantics and the oracle semantics cannot drift. A
`bv` encoding of `apply`'s `Operation` checked against `apply` by proptest or Kani is that bridge. Cost: SMT must sit
behind a budget and a query-level cache, and it must not run in `pdd`'s hot path by default. That is a policy for
r2engine (when a fact needs `Validated`) to decide.

**4.9 Csmith / YARPGen-style random program generation (Yang et al., PLDI 2011; Livinskii, Babokin & Regehr, OOPSLA
2020).** Generators that emit programs which are UB-free by construction, used with differential testing across
compilers. YARPGen adds "generation policies" to reach optimisation patterns, and checks UB with arithmetic
precondition tracking. **Fit: high, and easier than in C.** The IL has no UB beyond `Stop`, so a generator over
`R2ILOp` needs no UB filter: run, and discard the runs that stop. What matters is **coverage of the facts**, not of
the ops. A random straight-line program rarely produces a loop with a spilled pointer, a pass-through wrapper or a
setjmp shape. So the generator needs YARPGen-style policies: templates per analysis (spill/reload pairs,
callee-saved save/restore, a frame pointer, a phi of two bases, block transfers through an argument, calls with
summaries) filled with random ops and widths. There are two levels: (i) **per-op**: random `R2ILOp` plus random
state, checking each transfer row on one op (the cheap analogue of the Kani proof, at 64 bits); (ii)
**per-program**: a random CFG of such ops, lifted to SSA by the real `rename`, analysed by the engine, and each
stated fact checked on N random entry states. A refutation shrinks (proptest shrinking) to a minimal program, which
becomes a regression test. `fact_mutants.rs` (feature `fact_mutants`) and the D835 evidence-monotonicity harness are
the existing pieces it would sit beside.

**4.10 Also relevant.** BAP, Binsec and angr do binary-level analysis over an IL with an executable semantics, and
binary VSA (Balakrishnan & Reps, WYSINWYX) is the precedent for ADDR's frame and global regions. **Certified
abstract interpretation by certificate checking** (Besson, Jensen & Pichardie, 2006) shows that a fixpoint can be
*checked* in one pass of `f#(s) ⊑ s` per block, so mechanism (3) has a cheap, solver-free first stage: re-run each
transfer once over the stated solution and check post-fixedness. That costs O(V+E), needs no SMT, and catches a
driver or "kept partial result" bug before SMT is ever asked.

## 5. What the three mechanisms need from the engine

| Mechanism | What it checks | What the engine must expose | What exists today |
|---|---|---|---|
| (1) Oracle | each stated fact against N runs of random IL on `eval` | a **concretisation per fact**: `holds(fact, run_state_at(point)) -> bool`, with points mapped from `ValueId`/`BlockId` to instruction and storage in the run | `oracle.rs` (listing claims), `every_op.rs` (structural), SplitMix states; no random program generator, no per-fact γ |
| (2) Kani | lattice laws (⊑ is a partial order, ⊔ is a lub, ⊥, monotone transfers, height) and **local soundness** f(γ(a)) ⊆ γ(f#(a)) per row against `eval::apply` at small widths | a `Lattice` trait with `leq`, `join`, `bottom`, `height`, plus `Transfer` per column row as pure functions of abstract inputs, both with `#[cfg(kani)]` harness generators; γ as a predicate over concrete words | ad-hoc harnesses in `strided.rs` (4), `confidence.rs` (3), `r2types/callee.rs` (12), `lattice.rs` (1); Kani 0.67 installed; the formal-evidence prototype proved `Known` laws over 13 bases × 256 premise sets |
| (3) SMT | each function's stated facts against its own IL: post-fixedness, then the inductiveness of the solution plus "solution implies fact" | per block, the solution state as a formula (`γ` again, symbolic), op encodings sharing `apply`'s definition, a budget, and `Known::Unknown(ValidationRefused{Timeout\|Unencodable(op)})` | `z3` crate 0.21 (r2rewrite tests only); no per-function encoder |

So **γ is the one artefact all three mechanisms share**. Each lattice states γ once, as a predicate over a concrete
word or state. Mechanism (1) evaluates γ on runs, (2) proves transfers against γ symbolically at small widths, and (3)
asserts γ in SMT at full width. If γ is written three times, the three mechanisms can disagree with each other, so the
design should make γ a single definition, generic over the "word" type (`u128` concrete, a Kani symbolic value, a z3
`BV` term).

## 6. Open decisions, three first-principles options each (for the design step)

Each option below follows from §1 to §5. None is chosen here.

**D-A. The shape of the engine.**
1. *A typed monotone-framework library in r2ssa* (the SPARTA/Verasco pattern). It has traits `Lattice` (leq, join,
   bottom, height or widen, direction) and `Transfer<Column>` with one method per row of each op-table column. Two
   drivers, `fixpoint::sparse` (finite height) and `wto_sparse` (widened), are generalised over the traits, plus one
   SCC driver over `Condensation` for summaries. Combinators: product, reduced product (for `place`), map over dense
   ids. This is the smallest step from today, and every analysis in §1 maps onto it.
2. *Datalog with lattices (Ascent) as the engine.* Analyses are rules over relations of dense ids, with strata for
   ADDR → MEMVER → KIND. It is the most declarative, and interprocedural rules come free. It conflicts with dense
   indexes, budgets, `Known`, and Kani at the rule level, and its cost on the large functions is unmeasured.
3. *One semantics, two interpretations.* Make `r2il::eval`'s `apply` and `step` generic over a value domain `D`, so
   that `D = concrete` is the oracle and `D = abstract lattice` is the analysis. A transfer is then not written but
   *instantiated* from the evaluator (the "abstracting abstract machines" and Sail-style single-source pattern).
   Soundness reduces to each domain's primitive operations, which Kani proves once per lattice, and the oracle and
   the analysis cannot drift. The costs: SSA-only ops and calls still need hand transfers (§3 gap 2), and `eval`
   becomes generic code on a hot path.

**D-B. Where γ and the transfer rows live.** (1) In the op table: each column row carries its concrete meaning as a
function, and analyses give abstract rows. (2) In `r2il::eval` (`Operation` as the row key; the op table's `value`
column keeps the `Operation`). (3) In each lattice's module, with the table only classifying.

**D-C. The interprocedural driver.** (1) One SCC fixpoint over `Condensation` inside a query per SCC, replacing the
five hand-written ones (§1.3 (3)). (2) The query database's cycle iteration (Salsa-3 style) as *the* interprocedural
fixpoint, with a stated height per summary. (3) IFDS-style summary functions for distributive set lattices, and (1)
for the rest.

**D-D. What mechanism (3) checks.** (1) Post-fixedness only, solver-free, O(V+E) (Besson-Jensen-Pichardie). (2)
Per-block inductiveness of the stated solution plus "solution implies fact", in SMT with a per-query budget, and a
refusal on timeout. (3) Bounded-path SMT refutation (unrolling k), which yields a refutation, not a proof, and is
reported as such.

**D-E. The oracle's program source.** (1) Per-op random state only (each transfer row at 64 bits). (2) Random CFGs
from per-analysis templates (YARPGen policies) through the real `rename` and engine. (3) Real lifted functions from
the corpus (0pack, pumasim, bash) with random entry states, and callees run or summarised by premise.

## 7. Facts the design must respect (verified)

- `fixpoint` drivers know no lattice beyond `Join`/`PartialEq` and a height; `forward*` keys blocks by `u64` address
  (`fixpoint.rs:59,83`).
- `r2il::eval` executes 76 of 86 `R2ILOp` variants; it does not execute `CallOther`, `Cast`, `CpuId`, `Extract`,
  `Indirect`, `Multiequal`, `New`, `SegmentOp`, `Breakpoint` or `Unimplemented`; memory is Ram only; floats are
  binary32/64 with a canonical NaN; uninitialised reads stop; it never enters a callee.
- `SSAOp` has 89 variants and `R2ILOp` 86. `SSAOp` adds `Phi`, `CallUse`, `CallDefine`, `CallRestore` and `Switch`, and
  drops `Indirect` and `Multiequal`. The SSA-only ops have no concrete semantics in `eval`.
- The op table has six columns: memory, ordering (inside a cell), registers, control, faults, and value (vk1a only).
  The value column is coarse (`Arithmetic`, `Test`).
- Round-20 has 9 driver call sites against 118 worklists, 34 `loop {}` sites, and 1,552 `SSAOp` arms with 507
  wildcards [census]. Only ADDR (vk1a) reads the `value` column.
- `z3` 0.21 is a workspace dependency used by one test file. libz3 4.8.12 and Kani 0.67 are installed on this host.

## 8. What I do not know

- Whether the `value` column was meant to stay coarse. valuekind.md's rulings fix it for ADDR and KIND. They do not
  say whether ranges and SCCP should read it.
- The cost of a generic, trait-dispatched driver against today's closures on the large 0pack and pumasim functions.
  Nothing was built or timed.
- Whether `r2engine::query::db`'s cycle handling can iterate monotonically today. ADR Q says "cycles are values",
  which suggests it cannot yet.
- How `oracle.rs` maps a run to SSA values for anything finer than an instruction's annotations.
