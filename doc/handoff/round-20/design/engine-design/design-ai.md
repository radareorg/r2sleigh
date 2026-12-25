# Design: one generic analysis engine, built as an abstract-interpretation core in r2ssa

Status: design, 2026-12-25. I edited no repo code. The inputs are `engine-design/survey.md` and the documents it
cites, plus code on `origin/round-20` (ecc510f96), `r20-vk1a` (b731179a7), `r20-l3-opsem` and `r20-contract`.
The cost figures come from `engine-design/scratch/cost_ai.py`, a model whose assumptions are stated and not
measured. Nothing in this document was built, timed or proven. Where a claim is a proof sketch, it says so.

The user asked that each choice be offered as the three best options, reasoned from first principles, for the user
to pick. Section 9 lists the decisions. Each comes with three options and a recommendation, and none is taken
here. The body of the document describes the recommended option of each decision, so the design reads as one
whole. It says where a different pick would change it.

## 0. The idea in one paragraph

An analysis is data, not code. It consists of:

- a lattice;
- a **concretisation γ**, written once, generic over the word type;
- one transfer per row of each op-table column it reads;
- a readout into `Known<T,R>`.

The engine in `r2ssa::fixpoint` owns everything else:

- iteration, in sparse or dense form, forward or backward;
- least and greatest fixpoints;
- widening and the WTO;
- the edges a pass adds;
- products and reductions;
- SCC iteration over summaries;
- budgets and refusal;
- premise union and the Account;
- the post-fixpoint certificate.

The three soundness mechanisms are three interpreters of the same γ:

| Mechanism | How it interprets γ |
|---|---|
| (1) Oracle | evaluates γ on `r2il::eval` runs, with `u128` words |
| (2) Kani | proves the transfers against γ with symbolic words at small widths |
| (3) SMT | asserts γ with z3 bit-vector words at full width, and checks the function's own solution |

Because γ has one definition, the three mechanisms cannot disagree about what a fact means.

The new finding of this angle is that **half the analyses are hyperproperties**. Origin, demand, ADDR provenance,
ValueKind and BOUNDARY's NotArg are dependence claims, not value claims: no single run can refute "this byte comes
only from the caller". So γ must come in two kinds:

- a **value γ**, a predicate on one run;
- a **relational γ**, a predicate on a pair of runs that differ by one *perturbation*.

The perturbations are relocating an object, re-randomising one source, or changing one slot at a call. The engine,
the Kani harness generator and the SMT encoder all support both kinds through self-composition.

## 1. The mathematical model

### 1.1 Objects

- A function f in SSA. Its values, instructions, blocks and def-use edges are dense ids: `ValueId`, `InstId`,
  `BlockId`, and `EdgeId` in a `Csr`.
- The **observation map** ρ, built by `rename` as an index, maps each `ValueId` to (`InstId`, output varnode) or, for
  a `Phi`, to (block, incoming edge, storage). A run's observation `obs(run, v)` is then the word the IL wrote there
  at that visit.
- The **concrete semantics** is `r2il::eval::step` over `State<M>`. A run is a finite sequence of states that ends
  in `Flow::Return`, `Stop` or the budget. Runs that stop are discarded and never count as evidence.
- The **op table**: `OpSemantics` has the columns value, memory (ordering inside a cell access), registers, control
  and faults. A column row is an enum variant with no `_` arm.

### 1.2 What an analysis is

```text
A = ( L, ⊑, ⊥, ⊔, ∇?, h, dir ∈ {Fwd, Bwd}, fix ∈ {Least, Greatest}, mode ∈ {Sparse(Csr), Dense(BlockId)},
      γ : L → P(Obs) | P(Obs × Obs),   τ_c : Row_c × L^k → Out<L>  for each column c it reads,
      read : L × Premises × Account → Known<T,R> )
```

`Out<L> = { value: L, open: Option<Cause> }`. A row that cannot state its effect, such as `Unstated`, `Unlisted`,
`UnplacedEffect` or `Faults::Unstated`, returns ⊤ together with its cause. The engine joins the causes into the
`Account`, so an analysis never writes account logic. "Transfer per column" means the transfer is total over the
column's rows. It never matches on `SSAOp`, and the `WILDCARD_OVER_OP` Dylint already enforces this.

In Rust the analysis is a set of traits, sketched here and not compiled:

```rust
pub trait Lattice: Clone + Eq + Hash {            // one byte to a few words; stored in IdVec
    fn bottom() -> Self; fn top() -> Self;
    fn leq(&self, o: &Self) -> bool;
    fn join(&self, o: &Self) -> Self;
    const HEIGHT: Height;                         // Finite(n) | Widened
    fn widen(&self, next: &Self) -> Self { self.join(next) }
}
pub trait Concretise<W: Word>: Lattice {          // W = u128 | kani symbolic | z3 BV
    type Obs;                                     // Value(W) | Pair(W, W) | MemEvent | ControlEvent
    fn holds(&self, obs: &Self::Obs, ctx: &W::Ctx) -> W::Bool;
}
pub trait Transfer<C: Column>: Lattice {          // one method, exhaustive over C's rows
    fn transfer(row: &C::Row<'_>, inputs: &Inputs<'_, Self>, env: &Env<'_>) -> Out<Self>;
}
pub trait Readout: Lattice { type T; type R; fn read(&self, p: Premises, a: &Account) -> Known<Self::T, Self::R>; }
```

### 1.3 What the engine guarantees, with proof sketches

**Termination.** In finite mode, every cell moves strictly upward in ⊑ (downward for greatest fixpoints), at most h
times. A worklist pop happens only after a cell's input changed. So the number of transfer evaluations is at most
h·(|cells| + |edges|). In widened mode, ∇ is applied at WTO heads (Bourdoncle), and the standard condition that
every ∇-chain stabilises gives termination. The engine also counts moves against the stated height or budget. When
the count exceeds it, the run returns `Exhausted`, and **the readout of every affected cell is
`Unknown(Budget)`**. A partial state is never read, because the readout accepts only a certified post-fixpoint
(below).

**Soundness.** Assume each τ is monotone and *locally sound*:

> ∀ row, ∀ a, ∀ concrete inputs x ∈ γ(a): the result of `eval` on x lies in γ(τ(row, a)). For a relational γ, the
> condition is the same with pairs of inputs.

Then any post-fixpoint S, meaning F#(S) ⊑ S, over-approximates the collecting semantics:
lfp F ⊆ γ(S).

*Proof sketch.* The argument is induction on run length. The entry state is in γ(S(entry)) by the seeding rule.
Each step stays inside γ by local soundness. A join only enlarges γ, by monotonicity of γ. A merge point is a join
of its predecessors by post-fixedness. For a relational γ, the same induction runs on the product program
(self-composition), which is sound because both copies take the same step: the perturbation changes data, not
control. When the perturbation could change control, the γ of every cell control-dependent on the perturbed source
is ⊤, which is the standard taint-of-branch rule. The engine enforces this by joining a control-dependence
contribution from CONTROL's edge index. An analysis does not opt into it.

For greatest fixpoints (demand cells and the shrinking sets of `fates.rs` and `certificates/stack.rs`), the
analysis is a least fixpoint over the dual lattice L^op. The claim is then a must-claim, whose γ is antitone in ⊑.
The same theorem applies to the dual.

Soundness needs a post-fixpoint, not the least one. So **the driver is not trusted**: after every solve, the engine
rechecks F#(S) ⊑ S in one O(V+E) pass, the Besson–Jensen–Pichardie check. That check is part of the readout. A
failed check is a bug, which panics in tests and returns `Unknown(ValidationRefused::NotFixed)` in release.

**Determinism.** In finite mode, the least fixpoint is unique (Kildall–Tarski), so the result does not depend on
the order of the worklist. The worklist still pops in dense-id order: reverse postorder index for dense mode,
definition order for sparse mode, using a bucket bitset with a cursor. The cost is fixed and the `Exhausted` point
is reproducible. In widened mode the result does depend on order, and the order is the WTO, computed
deterministically from `BlockId` order. Every output map is an `IdVec` or a `BTreeMap`.

**Premises and Account.** These are the same in every analysis.

- Premises: the engine lifts every L to L_P = L × Premises(u16), with
  (a, p) ⊑ (b, q) iff a ⊑ b and p ⊆ q, and the join (a⊔b, p∪q). This is law LU, the premise union of ruling R2.
  The concretisation is γ_P(a, p) = { obs | the run satisfies every premise in p ⇒ obs ∈ γ(a) }. It is monotone in
  p, so a fact that rests on more premises claims less. The height of L_P is h + 16.
- Account: a lattice of its own, `Complete < Open(causes)` with causes ordered by ⊆, of height |Cause|+1. It is
  joined from the `open` field of every `Out`.

**Reduced and stratified products.**

- *Stratified*: A2 reads A1's solution as a frozen environment `Env`. Soundness composes, because A1's solution is
  sound and A2's transfers are sound for any sound environment. KIND after ADDR, and MEMVER after ADDR stratum 1,
  are this kind of product.
- *Reduced*: (L1 × L2, ρ), where ρ is idempotent, reductive (ρ(x) ⊑ x) and γ-preserving (γ(ρ(x)) = γ(x)). The
  engine applies ρ after each transfer. `place()` is the reduction that turns MEMORY's `Cell(addr)` into a
  location through ADDR, inside ADDR stratum 3 and MEMVER, which run as one solve.
- Kani proves each ρ's three laws, by enumeration over small instances.

**Dynamic edges.** In dense mode, the successors of a block are `edges(S)`, a monotone function of the current
state: `edges(S) ⊆ edges(S')` whenever S ⊑ S'. The added edges are part of the state, so termination still holds
with height h + |candidate edges|. CONTROL needs this for returns-twice edges, pads and fragments.

**SSA rebuild loop.** Some decisions, such as absorbing a `.cold` fragment, need new phis. That gives an *outer*
stratum loop: rebuild SSA (a query), re-solve, decide. The decided set is monotone, so the number of rounds is at
most the number of candidates.

## 2. Every analysis, expressed concretely

Notation: P(X) is the powerset of X ordered by ⊆. "Value γ" means a predicate on one run. "Rel γ[π]" means a
predicate on (run, run′), where run′ is run with perturbation π. Every transfer reads only the column named.

### 2.1 VALUE: origin per byte lane, and entry demand

**Cells.** One cell per (ValueId, byte lane), a `LaneId` taken from a prefix sum of widths, stored in
`IdVec<LaneId, u8>`. The value-use `Csr` is lifted to lanes.

**Origin.** The lattice is P({Local, EntryArg, EntryForeign, CallResult, CallLeftover, Unstated}), one byte per
lane, height 6. The analysis is forward, least fixpoint, sparse.

γ is Rel γ[π = re-randomise source class k]. It says that if k ∉ O(v, ℓ), then byte ℓ of v is equal in run and run′.
"Re-randomising" a class means:

| Class | What the perturbation changes |
|---|---|
| EntryArg / EntryForeign | the entry value of the storage |
| CallResult(lane) | the callee model's result lane |
| CallLeftover | the callee model's clobber value of that storage |
| Unstated | the value of an `Unstated` write in the harness |
| Local | constants and loads by the function itself, re-seeded |

Transfers come from the **value** column, lane-wise:

- `Copy(v)` and `Restored(v)`: the same lane of v.
- `Resize{View}`: the lanes are shifted.
- `Resize{Zero}`: the high lanes are {Local}.
- `Resize{Sign}`: the high lanes are the origin of the sign lane.
- `Fragment`: each piece's lanes.
- `Choice(srcs)`: the union per lane. A phi is a union, which is never a decision.
- `Sum`, `Difference`, `Product`, `Shift`, `Mask`, `Arithmetic` and `Test`: the union of all lanes of all operands,
  for every result lane. This is coarse, and it is sound because carries cross lanes.
- `Loaded`: MEMVER's reaching store origin when the round trip is Known, and {Unstated} otherwise.
- `Opaque`: {Unstated}.

The **registers** column gives the boundary rows:

- `CallResult`: CallResult(lane) for lanes in the callee's `results`.
- A convention clobber: {CallLeftover} only when the clobber is *proven*, from `keeps` Stated in the CalleeSummary.
  Otherwise it is {CallLeftover} ∪ O(src of the CallUse of the same storage). This is the fix for hole (c).
- A storage with no CallUse that is outside κ's call-read set: {Unstated} (gap 7).
- The entry definition: EntryForeign only when f's interface is Stated exact and the storage lies past it. EntryArg
  otherwise (the fix for hole (a)).

**Demand.** Each value has a `ByteMask` and a set Readers ⊆ {Own, HandedOn(call), SaveArea, Homed}, as one cell:
`(u16 mask, u8 readers)` plus a sorted spill list for HandedOn. The analysis is backward, least fixpoint over
union, sparse over the reverse Csr, with height bytes + 4 + calls.

γ is Rel γ[π = flip byte b of v's definition]. It says that if b ∉ mask, then no Own observation changes, where Own
observations are the return lanes, stores to memory not owned by the frame, call operands to callees whose R_may
excludes the slot, and branch conditions. HandedOn(call) is `R_may(G)` of the CalleeSummary.

Transfers:

- The value column, backward: the result's demanded lanes go to the operand lanes by the inverse of the forward
  lane map.
- The control column: a branch condition demands all its bytes.
- The registers column: `CallUse(s)` demands s as HandedOn when s ∈ R_may(G), and as nothing when s ∉ R_may(G).
- Save and restore pairs come from the memory column (a store of the entry value followed by the restored load):
  SaveArea.

**Readout.**

- Per lane: `Known<OriginSet, ValueRefusal>`.
- Per function: `Known<EntryReads{must, may}, ReadRefusal>` with `Account<ReadGap>`. `may` is the set of entry lanes
  with a non-empty demand. `must` is computed by a second, dual solve (demand on every path, the greatest fixpoint
  over CONTROL's post-dominance), which the engine runs as a `Greatest` instance of the same lattice.
- `RaEscapes: Known<bool>`, for register-RA machines. On stack-RA machines it comes from MEMVER (§2.2).

### 2.2 MEMORY: ADDR, MEMVER, EFFECTS

**ADDR (stratum 1 and stratum 3).** One cell per ValueId. The lattice is
`Pending (⊤, optimistic) > Bases(S) > Not`, with S ⊆ Roots ∪ {Num}, |S| ≤ 2, and Bases(S1) ≤ Bases(S2) iff
S1 ⊇ S2. Its height is 2(|S|max+1)+1 = 7 (the `r20-vk1a` commit). Here the "number" base is Bases({Num}), which is
`r20-vk1a`'s Bases(∅) made explicit so the readout can see it. Roots are Formal(k), Global(g), Frame, Pointee(r),
and Escaped. The analysis is a greatest fixpoint from Pending, computed as a least fixpoint on L^op, sparse.

**The 2026-12-25 rulings, as lattice facts:**

1. *A merge of a number and an address is Unknown(Mixed).* At a phi, the join is the union of the sets, so
   Bases({Num}) ⊔ Bases({r}) = Bases({Num, r}). The **readout** maps any S that holds both Num and a root to
   `Unknown(Mixed)`. It never maps it to r. The rule lives in the readout and not in the join, so the join stays a
   lattice join (associative and commutative). The proof obligation "readout never names r when Num ∈ S" is one
   Kani harness.
2. *`base − base` with the same base is a Scalar offset, and different bases give Unknown.* The transfer for the
   `Difference{a, b}` row: if a = Bases({r}), b = Bases({r}) and r ≠ Num, the result is Bases({Num}), and its
   readout is the Scalar offset. With different or multiple bases the result is `Not`, which reads as
   `Unknown(BaseDifference)`.
3. *r2types readers move in the same PR, with no projection.* This is a consumer rule: `ValueKindFacts` and
   `AddressProvenanceFacts` are the only readers. The migration (§7, M3) deletes the r2types expression readers.
4. A fact that becomes Unknown renders as (unproven). That belongs to r2dec, and the engine only guarantees the
   `Known::Unknown` reason.

**γ is relocation equivariance**, Rel γ[π = relocate root r by δ], with δ a random multiple of 16:

| Root r | What the perturbation moves |
|---|---|
| Frame | the entry sp |
| Global(g) | the load bias |
| Formal(k) | the object a pointer argument points at, copied to a new address |
| Pointee(r) | the cell's pointee copied |

The claim is Bases(S) ⊨ ∀ r: v′ − v ∈ {δ if r ∈ S is the base this run took, 0 otherwise}. With Num ∈ S, invariance
is allowed. `Not` claims nothing.

This is the ground truth of "derived from base r" without a provenance-tagged semantics. It costs two runs per root
tested.

**Transfers** (value column, plus `place()` as the reduction):

- `Sum{a,b,scale}`: an address plus Bases({Num}) keeps the base. Two non-Num bases give Bases(Sa ∪ Sb) under the
  |S| ≤ 2 cap. Past the cap, the result is Not.
- `Mask` with an ι constant: keeps the base, under the LOW(12) premise, so the premise is added to the cell.
- `Loaded`: Pointee(base) for each base, or the reaching store's expression when MEMVER's round trip is Known
  (stratum 3).
- `Opaque`, the CallResult and UserOutput registers rows: Not.
- `Arithmetic`, `Test`, `Product`, `Shift`: Bases({Num}). This is sound because the result is invariant under
  relocation only when the operands are numbers. With an address operand the result is Not, decided by the transfer.
- **The escape rule (hole e).** In stratum 1, a frame expression that flows as a store value, a call operand, a
  CallOther input or a return sets the frame object's `escaped` bit, a monotone per-object `IdSet`.

**MEMVER.** One cell per (memory-SSA node, location). It is sparse over memory SSA, not dense over block ×
location, because `B·|Loc|` is too big on 0pack (§6). The lattice is
`unreached < Version(v) < Merged(φ) < Opaque`, with height 3. The location set carries `Account<OpenSpan>`. The
analysis is forward, least fixpoint, over CONTROL's edge index.

γ is a value γ over the eval access log (`take_accesses`). `Version(v)` at a load means the bytes read are the bytes
last written by the store v.

Transfers come from the **memory** column, through `place()`:

- `Cell`: a def or use of the placed location. A may-alias address defs every location it may name.
- `Block`: a may-def over the span (an open span opens the account).
- `Order`, or an `AccessOrdering` other than Plain: synchronising, which mints a version for every Escaped location
  and is never an anchor (R1).
- `Unknown(Callee)`: defs from the callee's EFFECTS mapped through R_may, not BOUNDARY (completeness critic C5),
  plus Escaped. A non-escaping frame slot keeps its version across an import only as `Assumed{FrameIsolation}`.
- `Unknown(UserOperation)`: defs of the input roots, plus Escaped.
- `Unknown(Unimplemented | Allocation)`, or an address that ADDR leaves Not: a def of `Unplaced`, which opens the
  account.

The readout gives `Known<MemoryRoundTrip>`:

- `Stated{Decoded}`;
- `Assumed{DataRaceFree}` for an escaping location with only plain accesses;
- `Assumed{FrameIsolation}` across an import;
- Unknown otherwise.

It also gives the caller-slot supply (the stack half of R_may, hole d). On stack-RA machines it gives `RaEscapes`:
whether the entry version of `[entry_sp]` reaches a store value, a call operand or a CallOther input.

**EFFECTS.** One cell per root: Kinds ⊆ {Read, Write, Escape, Free, Sync} × Extent (None < Bytes(n) < ArgLength(j)
< Unbounded), plus `Account<SummaryGap>`. The analysis is a forward, least-fixpoint fold over the memory column. It
is a *stratum* of MEMVER's solve and reads the same `place()`.

γ is a value γ over the access log. Every access at an address derived from root r (judged by relocation
equivariance again) has its kind in Kinds and stays within Extent.

EFFECTS is projected into `CalleeSummary.effects`.

### 2.3 CONTROL

The mode is dense over `BlockId` **with dynamic edges**. The state is:

- the reached blocks, `IdSet<BlockId>`;
- the added edges, a sorted `Vec<(BlockId, BlockId, EdgeKind)>`;
- the absorbed fragments, `IdSet<Entry>`;
- `ControlAccount = Account<OpenEdges>`;
- per call, `Known<Continuation, OpenEdges>`.

All of these only grow, so the height is B + |candidate edges| + |candidate fragments| + 8.

γ is a value γ over control events. If a run visits block b, then b is reached. If the account is Complete, then
every transfer target observed in the run (`Flow::Transfer`) is on a stated edge. A Continuation Ordinary at call k
means the run returns to k's fallthrough exactly once per entry into the callee, or never returns. Under the callee
model it is checked by the harness.

Transfers come from the **control** column:

- `Falls` and `Transfer` (direct): the edge.
- `Switch`: `indirect.rs`'s Known set, or `Open(Indirect)`.
- `Return`: E3 from MEMVER (sp equals entry sp, and the RA slot holds the entry version), or `Open(ReturnTarget)`.
- `Trap`: no edge.
- `Unlisted`: `Open(Unlisted)`.
- A call: the bound r2abi row, or a local callee with a Complete account and `RaEscapes = Held(false)`, which gives
  Ordinary. Otherwise `Open(ReturnAddressEscapes)` (hole f).

Three cases add edges or fragments:

- **Returns-twice.** `edges(S)` adds an edge from every reached call after the site back to its continuation, so
  the loop-laid setjmp of hole (b) is found by iteration and not by layout order.
- **Landing pads.** LSDA rows under a reviewed personality give Stated call→pad edges, and under
  `__gxx_personality_v0` a Stated terminate edge outside every range. Any other personality gives `Open(UnwindGap)`.
- **`.cold` and fragments.** A branch to another entry is a tail call only under E3. Otherwise it is a fragment
  candidate. Absorption needs E3, which needs MEMVER over the new edges, so absorption runs in the **outer stratum
  loop** of §1.3: CONTROL inner solve, SSA rebuild (a query), MEMVER, absorb. That is at most |candidates| rounds,
  each bounded by the region budget, and past the budget the result is `Open(Fragment)`. The order is D846's: a
  TailCall decision only moves to Fragment.

The program-level `Returns(f) ∈ {Never < Returns}` is an SCC lattice, solved by the driver of §4.

### 2.4 BOUNDARY: a readout with no iteration of its own

BOUNDARY is a `Readout` over the product (VALUE × MEMORY × CONTROL) at a call, plus the callee's `CalleeSummary`.
It is a pure function, evaluated once per (call k, slot s) on a flat lattice ⊥ < {Arg, NotArg} < Unknown(reason).
It reads:

- R_must(G) ⊆ R_may(G), from `summary.reads`;
- D_k(s), from VALUE origin at k's CallUse(s), or from MEMVER's version of `[sp_k + off(s)]` for stack slots;
- the account, from CONTROL.

The rules:

- **Arg** iff s ∈ R_must(G) and D_k(s) ∩ {Local, EntryArg, CallResult} ≠ ∅.
- **NotArg** iff s ∉ R_may(G), or D_k(s) ⊆ {CallLeftover (proven), EntryForeign (Stated exact)} and s ∉ R_must(G).
- If D_k(s) is garbage only and s ∈ R_must(G), the result is `Unknown(SlotSkipped)` (hole h).
- If s ∈ R_may(G) ∖ R_must(G) and D_k(s) holds a value, the result is **`Unknown(MayHandOn)`, with no premise**
  (ruling 2026-12-23 Q4).
- If CONTROL's account is open, the result is `Unknown(OpenEdges)`.

"args = reaching defs ∩ callee may-read" is exactly D_k(s) ≠ ∅ intersected with R_may(G).

γ comes in two kinds:

- NotArg is Rel γ[π = perturb slot s at k]: every observation after k is unchanged.
- Arg is a value γ: on every run that enters G, G reads s before writing it, which is visible in the access log.

### 2.5 ValueKind (with X22 and X23)

There are two cells per ValueId over 𝕂_Ω = P({z, s, d, c}) + Ω, height 5:

- **L**, the flow cell: forward, least fixpoint, sparse.
- **U**, the demand cell: a backward greatest fixpoint over the reversed flow edges, height 4, with witnesses kept
  outside the lattice in a `Csr` of use rows (G2).

KIND is a *stratified* product over ADDR: it reads ADDR's solution as `Env` and never writes it.

γ also uses relocation equivariance, so it is the same perturbation as ADDR:

| Class | Meaning in runs |
|---|---|
| z | the value is 0 |
| s | the value is invariant under every relocation |
| d | the value is equivariant to a data object and is dereferenced or derived from one |
| c | the value is equivariant to the load bias and is a code address |

Rules from the rulings:

- **X22**: a `Test` row (a compare) gives its result the class {s} and puts no demand on its operands.
- **X23**: `Shift` and `Mask` rows, and every integer-only T6 row, put no demand on their operands.

Both are transfer facts. Kani checks "no demand" as the backward transfer returning ⊤ (the identity of the meet).

Other demand rules: a dereference demands {z, d} of its address operand. An indirect call target demands {c}.
Demand crosses `Sum` and `Mask` only over an ι constant.

The flow seeds come from ADDR:

| ADDR fact | Seed |
|---|---|
| Frame | {d} Decoded |
| Global | {s, d}, or {d} when r2image's relocation class is "address" |
| Formal, Pointee, call result | Ω |
| Bases(2) | Lemma R2, a separate pass that is antitone in L, so it never feeds L |

The readout is valuekind.md §4: K = L ∩ U, and Pointer, Scalar or Unknown(NoWitness | OnlyNull | Undecided |
Conflict | Budget). The ruling "a merge of a number and an address is Unknown(Mixed)" holds here too, because a phi
of {s} and {d} gives L = {s, d}, which is mixed and therefore `Undecided`.

The limit of what can be tested: demand-proven Pointer is `Assumed{Provenance | TypedSource}`. That premise speaks
about the *source* program, not about the IL, so a random IL run cannot refute it, and the oracle skips it by
premise (§5.1).

### 2.6 The same engine, beyond the four analyses

| Analysis | Mode | How it fits |
|---|---|---|
| SCCP | Dense with dynamic edges | the executable-edge set is the edge state; the value transfer is `eval::apply` |
| Ranges | Widened | the strided intervals, unchanged |
| Reaching constants | Finite | height 2 |
| Site live bytes | Finite with a budget | `None` is replaced by `Unknown(Budget)` |
| `fates.rs`, `certificates/stack.rs`, frame reach | Greatest | the dual lattice |
| Interface recovery's eight walks | Instances of VALUE | the demand or origin readouts |
| Discovery | Program level | §8 |

## 3. Known readout, Account and premise union

The readout is the only place where a lattice element becomes a claim:

| Engine state of the cell | Readout |
|---|---|
| `Exhausted` or the certificate failed | `Unknown(Budget)`, or `Unknown(ValidationRefused)` |
| SMT refused when validation is on (D5 option 2) | `Unknown(ValidationRefused{Timeout \| Unencodable(op)})` |
| The analysis readout says ⊤ or undecided | `Unknown(R)`, with R from the analysis |
| A decided element with premises p = ∅ | `Stated{basis}`, the basis from the analysis (Decoded, Certified, Declared) |
| A decided element with p ≠ ∅ | `Assumed{premise: p}` |

The function-level `Account` is the engine's join of causes. A readout whose answer depends on completeness (exact
arity, round trip over a call, Ordinary) receives the Account and must return Unknown while it is Open. That is a
Kani obligation on each such readout: "Open ⇒ not Stated".

Premise union is structural. Every cell is (L, Premises), and the D843 combinators (`zip`, `and_seq`) are the
product's join, so a fact from two Assumed inputs carries p∪q automatically. A reader grants premises at read time
through `Known::granted(&Premises)`, so one solution serves both open-world and closed-world readers. The engine
never solves twice for two premise grants.

## 4. Interprocedural

**The unit.** One query per call-graph SCC. The cells are `FunctionId`s within the SCC, and the lattice is
`SummaryLattice`, the product of every analysis's summary projection:

```text
CalleeSummary { reads, results, keeps, effects, continuation, account }
```

Each field is `Known<…>` (adr-perf-design §3.1). The field lattices are VALUE's EntryReads, VALUE's result lanes,
the keeps set, EFFECTS and CONTROL's Continuation. Their height is the sum of the field heights, finite. The driver
is the same engine in sparse mode over `FunctionId`, with readers being the callers within the SCC. Seeding: the
least-fixpoint fields start at ⊥ (reads nothing, writes nothing). That is sound only because the iteration reaches
a post-fixpoint, and the post-fixpoint check applies to the summary lattice too.

**Demand-driven.** `Summary(g)` is a query that demands `Interface(g)`, which runs the per-function analyses at
Interface grade against `Summary(C(g))`. A caller demands only the callees its call sites reach, and the cut of
adr-perf-design §3.1 applies: a callee's summary reads its own callees only where a slot is handed on.

**Incremental.** `CalleeSummary` derives `PartialEq, Eq, Hash` and is address-free. When g's bytes change and
`Summary(g)` comes out equal, the database's early cutoff stops propagation to callers. Inside an SCC, a change
re-solves only that SCC's row.

**Cycles.** `r2engine::query::db` returns a `Cycle` value for a recursive demand. Because an SCC is one row, a
cycle between functions is never a value. It is the engine's iteration inside the row. The `Cycle` value remains
only for cycles across query kinds, which are bugs.

**What it deletes.** The five hand-written interprocedural fixpoints: `arity.rs:494` (`loop {}`),
`program/arity.rs:657/822`, `fates.rs:803`, `resolved.rs:534`, and the Returns part of `discovery.rs:502`.

## 5. The three soundness layers inside the engine

### 5.1 The oracle (mechanism 1)

**How claims are obtained.** The engine enumerates claims generically. For every analysis A and every cell with a
readout of `Stated` or `Assumed`, it emits `Claim { analysis: A::NAME, cell, known, γ-kind }`. No analysis writes
claim code. A `Claims` iterator over the solved `IdVec` and ρ map each cell to observation points.

The oracle draws programs from three levels:

1. **Per op.** A random `R2ILOp` with random operands and state, at 1, 2, 4 and 8 bytes. Each column row's transfer
   is checked against `eval::step`: concretise the abstract inputs by sampling from γ(a), run one step, and check
   the output against γ(τ(a)). This is the cheap 64-bit analogue of the Kani proof.
2. **Per program.** Random CFGs built from per-analysis templates (YARPGen-style policies):
   - spill and reload of a frame address;
   - phi of two bases, and phi of a number and an address (the Mixed ruling);
   - callee-saved save and restore;
   - a pass-through wrapper;
   - a setjmp laid out in a loop;
   - a `.cold` fragment;
   - block transfers through an argument;
   - calls with summaries;
   - compares and shifts on pointers (X22, X23).
   The holes are filled with random ops and widths. Each program goes through the real `rename` and the real
   engine, and is run on N random entry states.
3. **Corpus.** Real lifted functions from bash, vim, 0pack and pumasim, with random entry states and callees
   handled by the **callee model**.

**The callee model.** At a call, the harness does not enter the callee. It runs an *adversarial stub constrained by
the CalleeSummary under test*:

- it writes random bytes into `effects.may_write`, and only there;
- it randomises every clobbered register outside `keeps`;
- it returns per `continuation` (for ReturnsTwice, the harness returns twice).

This tests the caller's use of the summary. The summary itself is tested by running G's body as the function under
test, so the scheme is compositional. When the premise `FrameIsolation` is not granted, the stub may also write the
caller's frame.

**Premises are harness constraints.** For each premise there is an environment model:

| Premise | What the harness does |
|---|---|
| FrameIsolation | the stub does not write the caller frame |
| LowUnmapped | the low 4 KiB is unmapped, so a load there stops |
| ClosedWorld | the callers are the program's actual callers |
| DataRaceFree | always true in one thread, so a claim that rests on it is **skipped and counted**, never passed |
| TypedSource, Provenance | need a typed source program, so they are checked only on the compiled-C corpus, where DWARF gives the types |

An `Assumed{p}` claim is checked only on runs whose environment satisfies p. A `Stated` claim is checked on every
run, under the adversarial model.

**Relational γ.** For each claim of the Rel kind, the harness runs the pair (run, π(run)) for each perturbation the
claim names: the sources not in O, the roots for ADDR and KIND, the slot at k. That is at most 2·|roots| extra runs
per entry state. Runs that stop are dropped in pairs.

**Failure.** A contradiction is shrunk by proptest to a minimal IL program and checked in as a regression test
under `crates/r2ssa/tests/oracle/`. The oracle is a test target. Its sampling budget is the gate's (for example
10⁴ programs per analysis per CI run), and its counts are reported: checked, skipped by premise, stopped.

### 5.2 Kani (mechanism 2)

Each harness is *generated* by a macro from the traits. Nobody writes one by hand.

**Per lattice:**

- ⊑ is a partial order;
- ⊔ is the least upper bound, and is commutative, associative and idempotent;
- ⊥ is the identity of ⊔;
- the height is bounded: a strictly increasing chain is no longer than the stated height. This is checked by
  enumeration for finite carriers with at most 2¹⁶ elements, and by a ranking function otherwise;
- ∇ satisfies a ⊔ b ⊑ a ∇ b, plus the chain condition, by a ranking function;
- γ is monotone: a ⊑ b ⇒ γ(a) ⊆ γ(b), with symbolic observations;
- each reduction ρ is idempotent, reductive and γ-preserving;
- the premise lift is monotone in p;
- the Account join is monotone, and Open ⇒ not Stated in each readout.

**Per transfer row:**

- it is monotone in every input;
- it is *locally sound against eval*: symbolic words x with `γ(a).holds(x)` imply
  `γ(τ(a)).holds(eval::apply(op, x))`. Kani's symbolic words implement the same `Word` trait that `eval::apply`
  is generic over (D3, option 2). For a relational γ, there are two symbolic words and the perturbation constraint.

**Bounds.** They are stated per harness:

| What | Bound |
|---|---|
| Arithmetic rows | widths of 1 and 2 bytes, full domain |
| Byte-lane rows | 4 lanes |
| ADDR | 3 roots plus Num, \|S\| ≤ 2 |
| Premises | all 2¹⁶ subsets for the union law, 16 sampled for transfers |
| `Choice` (phi) | arity 3 |

Width-generic rows (Copy, Resize, Choice, Fragment) are proven at width 2. Their 8- and 16-byte instances follow by
lane induction, which is the only paper step, and the oracle covers widths 4 to 16 empirically.

**Not proven by Kani.** The driver. It is replaced by the certificate check, which is O(V+E) code small enough to
prove on graphs of at most 4 nodes as a sanity harness.

Kani 0.67 is installed. The existing ad-hoc harnesses (`strided.rs` 4, `confidence.rs` 3, `r2types/callee.rs` 12,
`lattice.rs` 1, and `provenance.rs`'s join tests) become generated instances.

### 5.3 Per-function SMT validation (mechanism 3)

There are two stages. Both run on the solved `IdVec`.

- **Stage 0, solver-free, always on.** The post-fixedness check F#(S) ⊑ S, in O(V+E), and the "Open ⇒ not Stated"
  readout check. It catches driver bugs, kept partial results and wrong `edges(S)`.
- **Stage 1, SMT.** For each block, encode its IL in QF_BV. The z3 `BV` type implements `Word`, so the encoding *is*
  `eval::apply` instantiated at z3. Then assert γ(S(pre)) and every op, and check ¬γ(S(post)) for unsatisfiability.
  That checks inductiveness at full width. A relational γ uses two copies of the block that share control
  (self-composition). The check "solution implies fact" is the readout's γ against the solved cell.
  - Memory is an SMT array per space, and the access-log γ is encoded as array reads.
  - `CallOther` and `Unimplemented` cannot be encoded, so they get
    `Unknown(ValidationRefused::Unencodable(op))` for every claim whose cone contains them.
  - Floats other than binary32 and binary64 are unencodable too.

**Budget.** The validation of a function is a query with an op budget (encoded ops ≤ 50k), a z3 rlimit per block,
and a wall cap per function, for example 200 ms. A block that runs past the budget refuses: its claims become
`Unknown(ValidationRefused::Timeout)` when validation is the gate (D5 option 2), or are reported when validation is
an audit (D5 option 1). The engine never keeps an unvalidated fact as validated.

## 6. Complexity

**Layout.**

- cells are `IdVec<ValueId | LaneId | BlockId | FunctionId, L>`, one to four bytes for most lattices;
- the readers are the existing `Csr`;
- the worklist is a bucketed bitset by dense order with a cursor, O(1) amortised per pop. A heap would add log V;
- premises are a `u16` per cell, stored only for lattices that can carry them;
- witness rows, the U demand and EFFECTS extents live in side `Csr`s.

Per function, an analysis costs O(h·(V+E)) transfer evaluations, each O(1) through a column row. MEMVER is
O(3·(M + E_M)) over memory SSA. CONTROL is O((B+E)·(1+R)).

The cost model is `scratch/cost_ai.py`. Its assumptions are not measured: 3.8 bytes per instruction, 5 IL ops per
instruction, 0.9 SSA values per op, 2.2 def-use edges per value, 4 lanes per value, and 40 machine instructions per
transfer evaluation at the 3.7 G/s rate in adr-perf-design. It gives an upper bound with every cell moving its full
height:

| Binary | Largest body | V | E | Transfer evaluations, all analyses | Engine time, largest |
|---|---:|---:|---:|---:|---:|
| bash | 13.0 KB | 15 k | 34 k | 2.7 M | ~29 ms |
| vim | 50.6 KB | 60 k | 132 k | 10.5 M | ~114 ms |
| 0pack | 84.8 KB | 100 k | 221 k | 17.6 M | ~191 ms |
| pumasim | 51.7 KB | 61 k | 135 k | 10.8 M | ~116 ms |

With a heap worklist instead of buckets, the times are about 2.6x higher: 70, 294, 507 and 301 ms. Interface grade
over every function, which is what the survey pays, takes about 104 M, 374 M, 545 M and 819 M evaluations, or about
1.1 s, 4.0 s, 5.9 s and 8.9 s at one thread. This is the reason Interface must stay demand-driven (adr-perf-design)
and parallel per SCC.

Origin's 4 lanes dominate (about 40% of the total). If the gate shows that, the lane cell can be a value-level cell
with a lane mask fallback (D6).

The other mechanisms:

- Stage 0 validation adds one pass, at most 1/h of the solve.
- Stage 1 SMT is not on the `pdd` path unless validation is set to gate.
- The oracle and Kani cost CI time only.
- The relational γ doubles oracle runs per perturbation. It does not change the engine's cost.

The gate: release `pdd` timing on 0pack 0x58e3d0, 0x62ecf0 and pumasim 0x23fdf0, within 1.05x of the parent for
each migration step.

## 7. Migration, each step green and each deleting code

Each step is one roadmap item, stacked on the one before. The old path is deleted when the new owner lands (D1).

| Step | Adds | Deletes |
|---|---|---|
| **M0** engine core (r2ssa) | the `Lattice`, `Concretise<W>`, `Transfer<C>`, `Readout` traits; the sparse, dense and dense-with-dynamic-edges modes; the Greatest dual; widened WTO; the premise lift; the Account; stage 0 certificate; the bucketed worklist; `BlockId` keys | `forward`'s `u64` keys; `forward`, `forward_on_edges`, `sparse` and `wto_sparse` become thin instances; `Join` |
| **M1** generic eval | `Word` trait; `eval::apply<W: Word>` (`u128` unchanged); a Kani `Word`; z3 `BV` behind `feature = "smt"`; the Kani harness macro | the ad-hoc harnesses in `strided.rs`, `lattice.rs`, `confidence.rs`, `provenance.rs` |
| **M2** oracle | the ρ index from `rename`; claim enumeration; the per-op level; the callee model; premise environments; the shrinker (as `crates/r2ssa/tests/oracle/`) | `every_op.rs`'s structural-only proptests (subsumed); `oracle.rs` listing claims become claims of CONTROL and VALUE |
| **M3** ADDR (VK1a) | first client; the Num base made explicit; the Mixed and base−base readouts; the relocation-equivariance γ; r2types parameter and pointee readers moved in the same PR (ruling) | `provenance.rs`'s hand join and tests; r2types expression readers |
| **M4** VALUE (L10) | origin, demand, EntryReads | arity's `back` and `spread_marks`; `reaching_abi_value_at` and `ReachingWalks` (`shared.rs:833/882`); `recover_interface.rs`'s eight walks; `liveout.rs`'s worklists (`:241, 320, 347, 397, 1522`) |
| **M5** MEMVER and EFFECTS (L12, L14) | the stratified and reduced products, `place()` as ρ | `build_memory_ssa`'s driver use; `frame_reach/walk.rs`'s rounds loop (a greatest fixpoint by hand); `reaching_constant.rs`'s worklist; `PreparedCalleeSummary` → `CalleeSummary` |
| **M6** SCC driver | per-SCC query rows, `SummaryLattice` | `arity.rs:494`; `program/arity.rs:657/822`; `fates.rs:803`; `resolved.rs:534` |
| **M7** CONTROL (L15, L17) | dynamic edges, the outer stratum loop, program Returns on M6 | `discovery.rs`'s Returns worklist (`:820-870`); G4 and `.cold` naming; `declared_return` `noreturn: false` |
| **M8** BOUNDARY readout (L18) and ValueKind (VK1b) | the two readouts | L0's `// TEMPORARY HACK:`; `Unscanned`; `left_result`; `reaching_stack_slot_value` |
| **M9** the remaining passes | SCCP (dynamic edges), ranges (widened), site live bytes (budget), `fates.rs:1603` and `certificates/stack.rs:1111` (Greatest) | their worklists; `optimize.rs`'s two SCCP loops; `values.rs` `solve_counted` |
| **M10** ratchet | a Dylint `WORKLIST_OUTSIDE_FIXPOINT`: a `VecDeque` or `BinaryHeap` worklist, or a `loop {}` over cells, outside `r2ssa::fixpoint`, with a baseline that only falls; then stage 1 SMT in the gate | nothing, it only ratchets |

The order follows the shared-analyses L-items: M3 is VK1a, M4 is L10, M5 is L12 and L14, M7 is L15 to L17, M8 is L18
and VK1b. M0 to M2 come first, so that every client lands with its γ, its generated Kani harnesses and its oracle
templates in the same PR.

## 8. What this angle does badly, and what covers it

1. **Hyperproperties cost twice.** Every relational γ doubles oracle runs and SMT encodings, and Kani's state grows
   with it. *Cover:* bound the perturbations per claim. The class-level shortcut "source in O" can be sampled
   rather than exhausted.
2. **Type inference is not a monotone framework over op columns.** Unification of record layouts, scheme
   generalisation and the r2types solver of formal-type-solver.md are equivalence relations with union-find. They
   could be forced into a lattice (partitions ordered by refinement), but the transfers would be per constraint, not
   per op row. *Cover:* the engine serves the r2ssa facts that r2types reads (KIND, ADDR, EFFECTS). The solver stays
   in r2types, and the oracle tests its output on the typed-C corpus, where DWARF is ground truth.
3. **Discovery grows the set of functions.** The SCC driver assumes a fixed call graph, and discovery adds nodes.
   *Cover:* discovery stays a query-level fixpoint, the survey row, whose monotone `believed` and `returns` sets are
   a dynamic-node instance. The proven part is only Returns, which runs on M6 once the set is closed.
4. **Path sensitivity.** The engine is flow-sensitive and path-insensitive. The D467 replay refuter, indirect-jump
   resolution and switch bounds need path conditions. *Cover:* they stay SMT queries, as now. Mechanism (3)'s z3
   encoding is shared with them, so there is one encoding of the IL.
5. **What cannot be refuted.** `CallOther`, `Unimplemented`, x87, binary16 and binary128, signals, concurrency,
   self-modifying code. *Cover:* these become Unknown through the Account (they are `Unstated` rows), so no Stated
   fact depends on them. The oracle reports "skipped by Unmodelled" counts, and an Unmodelled count that grows is a
   gate alarm.
6. **Widening loses precision** (ranges). *Cover:* a stated descending phase and threshold widening by constants
   from the function. Both are per-lattice and proven by the same ∇ laws.
7. **Structuring and rendering** (r2dec) are not analyses in this sense. *Cover:* the certification gate, unchanged.
8. **The proof of the engine itself is not mechanised.** *Cover:* the driver is untrusted. Only the O(V+E) checker
   and the readout are on the trusted path, and both are small.

## 9. Decisions, three first-principles options each, for the user to choose

**D1. The shape of the engine.**

1. **(Recommended for this angle.)** A trait-based abstract-interpretation core in r2ssa, as above. It is the
   smallest step from `fixpoint.rs`, every analysis in the survey maps onto it, and it meets Kani and dense ids
   directly.
2. *One semantics, two interpretations.* Transfers are instantiated from a domain-generic `eval`
   (`D = concrete | abstract`). Oracle and analysis cannot drift, but SSA-only rows and calls still need hand
   transfers, and the generic code sits on the hot path.
3. *Datalog with lattices (Ascent).* It is the most declarative, but it conflicts with budgets, `Known`, dense ids
   and Kani. It is better kept as a second oracle or a spec than as the engine.

**D2. How γ is represented.**

1. **(Recommended.)** Value γ plus relational γ over perturbation pairs: relocation, re-randomisation, slot change.
   This is ground truth from eval with no new semantics, and the costs are 2x runs and self-composition.
2. A *shadow-tagged eval*: each byte carries a provenance tag set and γ reads the tags, one run each. This is
   cheaper, but the tag propagation rules are themselves an analysis. That makes the oracle partly circular, and
   the rules would need their own proof against (1).
3. Value γ only, with dependence analyses tested indirectly through their downstream value claims (BOUNDARY's
   effect on runs, MEMVER round trips). This is simplest, but origin and provenance would never be refuted
   directly.

**D3. Where transfer rows and γ live.**

1. γ in each lattice's module, transfers per column in the analysis module, and the op table only classifies.
2. **(Recommended.)** The same, but `eval::apply` is generic over `Word` and the `value` column row keeps
   eval's `Operation`. Transfers for `Arithmetic` and `Test` dispatch on the `Operation`, which closes survey §3
   gap 1, and Kani and SMT instantiate the same `apply`.
3. Rows carry their concrete meaning inside the op table, so the table is the semantics, and eval is generated from
   it. This is the most single-source option, and also the largest rewrite (r2il would depend on r2ssa's table, or
   the table would move to r2il).

**D4. The interprocedural driver.**

1. **(Recommended.)** One SCC query per component, iterated by the same engine over `FunctionId`, with early cutoff
   on the value-equal `CalleeSummary`.
2. The database's own cycle iteration, Salsa-3 style, as *the* fixpoint, with a stated height per query. That is
   one mechanism fewer, but it makes cycles values again and moves termination into `r2engine`.
3. IFDS-style summary functions for the distributive set lattices (origin, EFFECTS kinds), and (1) for the rest.
   This is more precise for context, but it means two drivers.

**D5. What mechanism (3) does in production.**

1. **(Recommended.)** Stage 0 always. Stage 1 SMT in CI, the gate and `pddo`, reporting refutations as failures,
   never refusing in `pdd`.
2. Stage 1 always, with a budget, refusing what times out. This is the strongest claim, but it adds cost to every
   query and output varies with the budget (deterministic only by rlimit).
3. Bounded-path SMT refutation (unrolled k), reported as refutation, not proof. It is cheaper than inductiveness and
   never certifies.

**D6. The oracle's program source.** This follows survey D-E, and the recommendation is all three in sequence:

1. per op;
2. per-analysis templates through the real `rename`;
3. the corpus with the callee model.

The choice the user makes is which one *gates* merges. The recommendation is that (1) and (2) gate and (3)
reports.

**D7. VALUE origin cell granularity.**

1. **(Recommended for round 20, per the Q5 ruling.)** Per byte lane.
2. Per value with a lane mask for `Fragment` and `Resize` only, which cuts the cost by about 3x on the model, with
   less precision on pieces.
3. Per lane, with lanes allocated lazily only for values that a `Fragment`, `Resize{View}` or `Piece` touches,
   which is exact where it matters and a value cell elsewhere.

## 10. Not verified

- No code was written or built. The traits above are sketches.
- The cost figures come from an unmeasured model.
- Relocation equivariance as the ground truth for provenance is argued, not tested. A run in which an address
  coincides numerically with an unrelated constant cannot break it, since only the difference under δ is checked.
  An object whose address is folded into control (`if (p == q)`) is handled by the control-dependence rule of §1.3,
  and that rule's precision is unmeasured.
- The `must` half of EntryReads as a greatest fixpoint over post-dominance is a design proposal. shared-analyses.md
  does not state its driver.
