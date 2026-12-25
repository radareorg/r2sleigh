# ADR: ValueKind, the one owner of "pointer or integer" (D863)

Status: proposed, 2026-12-23. Round 20. Supersedes ROADMAP D810 and `adr-type-inference.md` D815; deletes the D825
stop-gap. Read against `origin/round-20` 914fbd522.

## 0. Decision

Build ValueKind as **MEMORY stratum 4 in r2ssa**: one module, no new crate. It is the kind half of
`formal-type-solver.md` (𝕂, §2.2; transfers §3.3; Lemma R2 §6), moved from r2types to r2ssa as AGENT-RULES "Gate
ownership" requires, and fed by ADDR. r2types reads `SsaArtifact::value_kind(v)` and stops deciding pointer-ness.

Two designs were proposed (A: ADDR + a backward USE set + an iterated KIND; B: the formal solver's flow/demand
pair over 𝕂). **B is the sounder base.** A fails on six of the seven required shapes (§2); B fails on two, and both
are fixable inside its own model (§3). Five parts of A are grafted onto B (§4).

Facts checked for this ADR:
- No lane branch for CONTRACT, L8, L10, L11 (`r20-mem-addr`), L12 or L14 exists on origin (`git ls-remote`).
- `r20-l3-opsem` (818692c5e, D841's `OpSemantics`) exists only locally; A's claim that it is on origin is wrong.
- `Premise::TypedSource` and `Premises(u16)` exist only on `origin/r20-l1-d836`, not on round-20.
- r2ssa `demand.rs` is the byte-demand relation (adr-byte-relation), not a kind demand, so it does not overlap.
- `address.rs:595-615` classifies ops with its own `match` ending in `_ => {}`, which the Principles bar forbids.
- Open PRs #526 (L4), #527 (L5a) and #530 (L7) do not overlap this.

## 1. The shapes (gcc -O2 x86-64, `/tmp/vk-shapes/s.c`, disassembly read)

| # | shape | body | truth |
|---|---|---|---|
| S1 | laundered: `*(int*)(((uintptr_t)p+15)&~15)` | `add $0xf,%rdi; and $-16,%rdi; mov (%rdi)` | p pointer |
| S2 | tagged: `sink((void*)((uintptr_t)p\|1))`; `untag(t)`: `*(int*)(t&~1)` | `or $1,%rdi; jmp sink`; `and $-2,%rdi; mov (%rdi)` | p, t carry an address |
| S3 | size vs pointer difference: `(size_t)(end-p) >= n`; `(uintptr_t)p < limit` | `sub %rdi,%rsi; cmp %rdx,%rsi; setae`; `cmp %rsi,%rdi; setb` | n, limit integers |
| S3b | pointer never dereferenced: `for(p=a;p!=end;p+=3) c++` | -O1: `add $3; cmp; jne`, then `sub; imul` | a, end, p pointers |
| S4 | union `{long i; char *p;}`: `k ? *(char*)v : v*3` | `mov (%rsi),%rax; ... movsbq (%rax) / lea (%rax,%rax,2)` | v has no one kind |
| S5 | address-taken int: `int x; fill(&x); return x*2` | `lea 4(%rsp),%rdi; call; mov 4(%rsp),%eax; add %eax,%eax` | &x pointer, x integer |
| S6 | unknown callee result: `char *q = unk(); return *q` | `call; movsbl (%rax)` | q pointer at that use |
| S7 | only passed on: `sink((void*)v)` | `jmp sink` | nothing is known |

## 2. Design A broken

1. **Its KIND rules are not monotone.** Two of the iterated rules read other KIND cells: `AddendOfDeref` with a
   Pointer co-addend makes the other addend Scalar, and `ComparedWith` a Pointer makes the operand a Pointer. When the
   co-addend falls from Pointer to `Unknown(Conflict)`, the rule's output must rise back to "no fact". A lower input
   then gives a higher output, so the result depends on visit order. Example: `*(a+b)`, with `a` both dereferenced
   and handed to a Scalar-declared slot. If `a` is visited first as Pointer, `b` gets a stale Scalar. A's own "no
   flip" Kani harness would fail on this.
2. **S3: compare-as-evidence is false C.** In `below(p, limit)`, `(uintptr_t)p < limit` is defined C, and A makes
   `limit` a Pointer under `Assumed{SourceLanguageC}`, so the premise it prints is false. The same rule fires on any
   pointer-difference compare where ADDR keeps a base.
3. **S1, S2: `IntegerOnly` covers and/or.** A's "bool" ops cover `IntAnd` and `IntOr`, so the masked or tagged value
   gives `p` an `IntegerOperand` use and no address use. `p` then becomes Scalar, `Assumed{SourceLanguageC}`, but `p`
   is a `char*` (S1) or an `int*` (S2).
4. **S3b: A has no difference arm.** In `sub %rdi,%rax` then `imul`, the difference is not a Scalar seed. If sub falls
   under `IntegerOnly`, `a` and `end` become Scalar, which is false. If it falls under `Sum`, nothing is decided and the
   proven Scalar of the difference is lost.
5. **The readout states Scalar from an absence.** It gives `Scalar{Decoded}` when the use set is complete and has no
   address use. That is negative evidence presented as a Stated fact (formal X15). Example: a non-PIE placed constant
   `&g` that is only compared (`p == &g`, X12/X19) reads `Scalar{Decoded}`.
6. **S4, S6: a dereference is graded `Stated{Dereferenced}`.** A witness at one use is not a declaration of the value
   (X4). In S4 the union `v` becomes a Stated pointer, although it is a `long` on the other path. A dereference also
   rests on provenance at w (PROV), which is an assumption about the source. B grades the same cell
   `Assumed{TypedSource}`. A's `HandedTo` also drops the callee formal's premises at the call edge.
7. **The narrow rule uses the space's address width.** Under x32 or aarch64 ILP32 a pointer is 32 bits in a 64-bit
   space, and the rule refuses it. P must come from the data model.
8. **A relocated global is `Pointer{Stated}`.** X21 breaks this: a `TPOFF64` word is an offset, and a weak undefined
   `GLOB_DAT` word may be 0.

A holds on S5, S7 and the unknown-callee half of S6.

## 3. Design B broken, and repaired inside its model

1. **Compares.** B's table puts compares in T6, whose operands get the `INT(w)` demand (formal §3.3). B's prose
   instead says compares only add sign bits. Taken literally, the table gives `p < end` in `sum_bytes` and S3b the
   demand `{z,s}`. Met with the dereference's `{z,d}`, that is `{z}`, so `OnlyNull`, and B's own `sum_bytes`
   expectation fails. **Repair:** a comparison's result is a `Scalar` seed, and its operands get no kind demand. This
   amends `formal-type-solver.md` §3.3 as **X22**: a pointer compare falsifies INT(w) at every loop bound.
2. **Two disjoint demands are misreported.** In S4 (and in X2, an address both hashed and dereferenced), U = `{z,d}` ⊓
   `{z,s}` = `{z}` reads as `OnlyNull`. **Repair:** a demand records its witness, an A-style use row, and two demands
   whose non-zero parts are disjoint give `Conflict{use, use}`. That is sound and lossy. It is never resolved by
   dropping the later stratum.
3. **Demand stops at ADDR's addends.** In S1 the address is the `and` result, so `p` gets no demand. B's answer,
   Unknown, is sound but loses a fact. **Repair (from A's Affine use rule):** the demand passes backward through T4,
   T4′ and T5 to the one tagged operand when the other operand is a constant that is ι by T2 (LOW(n), or a mask). This
   is the exact inverse of the flow row t(a ∘ b) = t(a) when t(b) = ι, so it adds no premise. S1's `p` becomes Pointer
   `Assumed{TypedSource}`.
4. **The footprint depth is bounded by "ADDR's |S| ≤ 2".** That bounds the number of bases, not pointee depth, so
   `p->a->b->c…` is unbounded. **Repair (from A):** a depth cap D with `Account::Open(DepthCut)`, and
   `Open(Recursive)` on a step back to a visited root. D645 still owns recursive records.

After the repairs, B on the shapes:

| shape | result |
|---|---|
| S1 | p Pointer `Assumed{Provenance, LowUnmapped}` |
| S2 | `tag`'s p Unknown (`NoWitness`). `untag`'s t Pointer `Assumed{Provenance, LowUnmapped}`: t carries provenance, and the source's `uintptr_t` is what Provenance assumes away. This residual is accepted and printed |
| S3 | n and limit Unknown. In the closed world the difference is Scalar (tagged − tagged) and n is still Unknown |
| S3b | a, end, p Unknown; the difference and the product are Scalar `Decoded` |
| S4 | `Conflict` |
| S5 | `&x` Pointer `Decoded` (Frame). x Unknown, because the call clobbers it and MEMVER has no round trip |
| S6 | q Pointer `Assumed{Provenance}` |
| S7 | Unknown |

## 4. The design (B, with grafts G1-G5)

**Lattice.** 𝕂_Ω = (P({z,s,d,c}), ⊆) plus an absorbing Ω (Open), of height 5. There are two cells per value: L, the
flow cell (least fixpoint), and U, the demand cell (greatest fixpoint over the reversed flow edges). The demand cell
carries its witnesses as D815's `Csr` evidence rows (**G2**), not inside the lattice.

ADDR (`Pending > Bases(S) > Not`, |S| ≤ 2) is provenance; KIND is class. They form a product: KIND reads ADDR and
never writes it, so no stratum invalidates an earlier one. Seeds from ADDR:
- `Frame`: {d} `Decoded`.
- `Global`: {s,d} by T2, or {d} only when r2image's relocation class says "address" (X21).
- `Formal`, `Pointee`, call result: Ω.
- `Bases({r1,r2})`: Lemma R2. With two non-ι addends nothing is decided (X7, `pick`), which replaces the D825 stop-gap.

**Transfers: one OPSEM column (G1).** `OpSemantics` gets one exhaustive column, `value: ValueFlow`, used by both
ADDR and KIND. Its variants:
- `Copy(src)`
- `Sum{a,b}`, `Diff{a,b}` (T4 and T4′: tagged − tagged is Scalar)
- `Masking{a,b}` (T5)
- `Untagging`: the T6 ops by name (mul, div, rem, nonzero shifts, xor, neg, not, compares, carries, bools, counts,
  float ops, a truncation below P, an extension of a non-constant)
- `Extension{src,from}`
- `Load(access)`
- `CallResult(site)`
- `Open`

The column has no `_` arm, so a new `SSAOp` fails `every_op.rs`. ADDR's `match` at `address.rs:595-615` moves onto
this column and is deleted. The column lands as an L3 follow-up, so the table keeps one owner.

**Uses.**
- A Lemma R2 carrier of `Addr(w)` gets ⊑_w {d}; an indirect-call target gets ⊑ {c}.
- The demand passes backward through T4, T4′ and T5 when the other operand is a ι constant (§3.3).
- A value handed to a callee formal gets that formal's kind from the CalleeSummary. The premises of that kind are
  carried, never upgraded. An unproven slot demands nothing.
- A non-compare T6 operand gets ⊑ `Scalar` under INT(w), at stratum 3, `Assumed`.
- A compare operand gets nothing (X22).
- `Load` forwards the stored value's class only under MEMVER's `Known<MemoryRoundTrip>`, with its premise; otherwise
  Ω. Until L12 lands, every load is Ω: more Unknown, nothing false.

**Driver.** Every pass runs on `r2ssa::fixpoint::sparse`, in this order:
1. ADDR strata 1 and 3.
2. MEMVER.
3. The L pass, a least fixpoint of height 5.
4. The Lemma R2 pass. It is antitone in L, so its output never feeds pass 3.
5. The U pass, a greatest fixpoint of height 4.
6. The declared pass, L′ = L ⊓ δ(U).

Evidence strata: 0 decoded; 1 FrameIsolation; 2 MEMVER; 3 DebugInfo and INT(w); 4 r2abi Declared; 5 ClosedWorld
entry kinds, granted only by r2engine's `ClosedRefinement` from `SiteFates` (D851) where a formal is Unknown.
Formal and result kinds cross functions through the CalleeSummary, and a recursive component is solved on L4's SCC
driver. `Exhausted` makes every affected cell `Budget`; no partial result is kept.

**Output.** `PreparedFunctionFacts` gets `ValueKindFacts { kinds: IdVec<ValueId, Known<ValueKind, KindRefusal>>,
account }`, read through `SsaArtifact::value_kind(v)`.

```rust
pub enum ValueKind { Pointer(PointerClass /* Data | Code | Either */), Scalar }
pub enum KindRefusal { Open(OpenCause), NoWitness, OnlyNull, Undecided { flow: KindSet, demand: KindSet },
                       Conflict { a: Witness, b: Witness }, Budget }
```

The readout uses K = L ∩ U (or U when L = Ω) and X = K∖{z}:
- **Pointer** iff ∅ ≠ X ⊆ {d,c}. It is flow-proven, with basis Decoded, Stated, Certified or Declared, when
  L∖{z} ⊆ {d,c}. Otherwise it is demand-proven: Dereferenced or Called (Handed in VK3), `Assumed{Provenance}` (PROV(w) or
  PROVc(w), the premise formal decision 1 names; VK1 fix round), plus `TypedSource` where the demand
  crossed a phi and `LowUnmapped` (LOW(12)) where it crossed a constant. A `Solved` Scalar from an INT(w) use is
  `Assumed{TypedSource}`. The demand crosses a sum or mask only over an ι constant: a dereferenced sum whose
  addends are neither constant nor tagged decides neither, and refuses a flow-stated Scalar on either addend
  (`KindRefusal::Addend`), so `a + i*4` and `((p>>4)<<4) + i` alike leave the base unproven.
- **Scalar** iff X = {s} and that rests on a seed: a T6 result, a pointer difference, an offset relocation, LOW(n), or
  INT(w) (Assumed). It never rests on an absence of uses (A's fault 5).
- A value narrower than P is never Pointer. P is stated by the `LanguageProfile` and the data model
  (`Premise::LP64DataModel` where assumed). Width never makes a value Pointer.
- **Unknown** in every other case:
  - `NoWitness`: L = Ω and U = ⊤.
  - `OnlyNull`: K = {z}.
  - `Undecided`: a mixed X.
  - `Conflict`: L against U, or U against U.
  - `Budget`: `Exhausted`.

The Unknown cases that must stay Unknown are `(char*)n` with no dereference, an escaping store and reload, an unknown
callee's result with no use, and the X4 union.

**Complexity.**
- The L pass is O((V+E)·5·log V) and the U pass O((V+E)·4·log V), on sparse's ordered worklist. Each transfer is O(1)
  through a 16×16 table.
- The Lemma R2 pass is O(A·k), with k ≤ |ADDR terms| + 1.
- The cells are one byte each in an `IdVec`, with O(1) lookup. There is no new whole-function rescan: the passes
  reuse ADDR's `Csr` readers and the OPSEM column.
- Practical cost: three sparse passes per function. The gate is release `pdd` on the large 0pack and pumasim
  functions, within D822's 1.05x.

**Tests.**
- Kani:
  - `kind_transfer_sound`: cls(eval(op,a,b)) ∈ t_op(cls a, cls b) against `r2il::eval`.
  - The lattice laws.
  - Each `ValueFlow` arm is monotone, checked by enumeration.
  - The backward T4/T5 demand is the inverse of the forward row.
  - Lemma R2 never names a carrier between two non-ι addends.
  - The readout never yields Scalar on a `Conflict`.
- Proptest: the result does not depend on evaluation order, and termination stays within h·(V+E).
- D835 evidence monotonicity: deleting a dereference or a row never raises a grade and never turns Pointer into
  Scalar.
- The readout is a mutation target.

## 5. Callee layouts reach the caller (TYPEID E1 gap)

**Cause.** `CalleeDeclaration` (`function_facts/mod.rs:215`) and `SourceOwnedCalleeSignature` (`:657`) carry only a
`FunctionType`. `intern_structural` (`evidence.rs:1066`) therefore interns `Struct(tag)` with no fields, and
`meet_structs` has nothing to meet.

**Split (G3, A's resolution of `adr-perf-design.md:111-112`).**
- **The CalleeSummary (D854) carries memory facts only:** no types, no addresses, value-equal. Per formal and per
  result lane it states `Known<FormalShape, ShapeRefusal>`:

  ```
  FormalShape { kind: Known<ValueKind>, footprint: Footprint }
  Footprint = a local arena of nodes, each BTreeMap<offset, Cell { width, access: Read | Write,
              kind: Known<ValueKind>, pointee: Option<NodeId> }>
  ```

  - It is projected from ADDR stratum 3's `parameter_expression` and `pointee_expression` (`address.rs:107-115`)
    over the certified accesses.
  - Depth is capped at D, with `Open(DepthCut)`, plus `Open(Recursive)`.
  - A result whose provenance is `Formal(j)+c` is stated as that provenance, so the caller computes the result's kind
    from its own actual.
  - The formal's kind absorbs `SummaryArgEffect` and `NegativeFact::Pointer` (`interproc/mod.rs:403`) and D610's
    `callee_dereferenced` (`machine_context.rs:1392`): one fact.
  - A type-only change leaves the summary equal, which keeps D859's early cutoff.
  - If D854 has not landed, the shape goes on `PreparedCalleeSummary`, the struct D854 renames. That is one struct,
    not a second owner.
- **r2types `Scheme(g)`:** `CalleeScheme { params, result, records: BTreeMap<RecordVar, InferredRecord> }` replaces
  `CalleeDeclaration::signature` as the payload.
  - Member C types come from g's own records. A pointee is a `RecordVar`, never `Struct(String)`.
  - `intern_structural` interns the fields.
  - E1 applies only on a certified call edge: identity relation, slot below the proven arity, offset 0. On such an
    edge it meets the footprint's cells into the actual's own record. The caller defines the record in its own unit.
  - Callees never gain their callers' fields. D862 later joins the `RecordVar`s.
- **Cost:** O(accesses through formals · log) once per `Summary(g)`, plus O(fields) per call edge.

## 6. r2types sites that stop deciding pointer-ness (G4: union of A §8 and B §8, lines checked at 914fbd522)

- `signedness.rs:64-83`. The ZExt, IntLess/IntLessEqual and Div seeds stay as sign use bits only, and apply only where
  the kind is Scalar.
- `evidence.rs`:
  - `:642` `gather_scalar_signedness` (the `is_integer_width` bind at `:653`) binds `Int` only for Scalar.
  - `:561` `slot_bound` and `:1387` `declared_bounds` give a Scalar{Declared} kind on the handed value, never a
    class-wide `Integer`.
  - Deleted: `:860` `gather_indexed_pointer_bases`, `:924` `address_sum_operands`, `:951` `solved_is_pointer`,
    `:1561` `pointee_type_for_width`.
  - `:238` `handed_dereferenced` is replaced by the summary's formal kind.
- `parameter_types.rs`. The `PointerRefusal` variants become a projection of `KindRefusal`. `:192`
  `unproven_parameter` stays out of the lattice, so an Unknown kind gives the solver no bound. That is C1's root.
- `function_facts/mod.rs`:
  - `:2121` `pointer_wide` is no longer a gate; width stays only as a necessary condition.
  - `:2137-2166` the handed and declared branches, `:2363` `unless_doubted` and `:2384` `handed_pointer` are deleted.
- `function_facts/prepared.rs:920` `recovered_type_outranks` uses the kind.
- `records.rs:71-76` and `:274` `field_type`: a member's kind is the stored or loaded value's kind.
- `prepare.rs:4-28` and `:81` `source_parameter_has_certified_memory_use` (D825's hole): read the formal's kind.
- `signature_infer.rs:127` and `:266` keep the pointee only.
- **Spelling (A):** an Unknown kind spells `r2sleigh_unproven_uN`, and `r2sleigh_word_uN` means Scalar with no stated
  sign.
- **Kept:** `lattice.rs`'s meet (Pointer ⊓ Int is a conflict, and only Scalar now binds Int); the width-fit checks at
  `c_types.rs:458` and `function_facts/mod.rs:570`.

## 7. ROADMAP row (round 20; rewrite D810's row to "superseded by D863")

| D863 | r2ssa `value_kind.rs` (MEMORY stratum 4), the OPSEM `value` column; r2ssa `interproc` (CalleeSummary `FormalShape`); r2types `Scheme(g)`, `evidence.rs`, `signedness.rs`, `parameter_types.rs`, `function_facts/`, `records.rs`, `prepare.rs`, `signature_infer.rs` | Pointer versus integer has one owner. r2ssa states `Known<ValueKind, KindRefusal>` per value: 𝕂 flow and demand cells over ADDR provenance and Lemma R2, Pointer from a stated base, a dereference or a stated callee formal; Scalar only from a seed; Unknown otherwise; never Pointer from width and never Scalar from a sign or an absence. A callee's formals and results cross as kinds and footprints, and the caller lays out the record. r2types consumes the kind and deletes its own pointer inference. Supersedes D810 and D815 and deletes D825's stop-gap (`valuekind.md`) | Engine tests in the `native.rs` style: `sum_bytes` arg0 Pointer, `n` never Pointer; `must_alloc` `void**`; `vptr` and `argv_at` unproven in the open world and Pointer `Assumed{ClosedWorld}` when granted; `ip(intptr_t, uintptr_t)` never Pointer; S1-S7 of `valuekind.md` §1; `pick(long i)` unproven; mujs C1's 19 cells not silent; miniz C6 `uint8_t*`. Kani transfer soundness and monotonicity; release `pdd` within 1.05x |

## 8. Build plan

**VK1, r2ssa: ADDR on OPSEM, plus ValueKind.** It stacks on L1 (`r20-l1-d836`: `TypedSource`, `Premises(u16)`) and
L3 (`r20-l3-opsem`, which must be pushed first). It absorbs L11, because no `r20-mem-addr` exists.
- Contents:
  - the `value: ValueFlow` column;
  - ADDR strata 1 and 3 on `sparse`, with the hole (e) escape, moved off `address.rs`'s wildcard match;
  - the L, Lemma R2, U and declared passes;
  - `ValueKindFacts` on `PreparedFunctionFacts`, and `SsaArtifact::value_kind`;
  - the X22 note in `formal-type-solver.md`.
- No consumer reads the kind yet, so rendering is unchanged.
- Tests: §4's Kani and proptest harnesses, and r2ssa or engine tests that assert the kinds of §1 and §7. Each test
  asserts on the kind fact itself.

**VK2, callee shapes through the summary (E1).** It stacks on VK1 and L4 (#526).
- `FormalShape` and `Footprint` go in the CalleeSummary, absorbing `SummaryArgEffect`, `NegativeFact::Pointer` and
  `callee_dereferenced`.
- Formal and result kinds cross functions on the SCC driver.
- r2types gets `CalleeScheme` with `RecordVar` pointees, `RecordRef` in place of the tag on `CalleeDeclaration` and
  `SourceOwnedCalleeSignature`, a structural `intern_structural`, and E1 on certified edges only.
- Tests: mujs `js_State` laid out in the caller, with no bare `struct fcn_420c28_arg0`; a callee never gains a
  caller's field. Census lines move on records; each is judged.

**VK3, r2types consumes ValueKind.** It stacks on VK2.
- Delete the §6 sites. Gate the sign seeds and the `Int` binds on Scalar, and spell Unknown as `unproven`.
- Delete D825's stop-gap. Rewrite D810's row.
- Tests: the C1 and C6 failing-first tests (red on the parent), `sum_bytes` and `must_alloc` rendered, and
  `ip` and `pick` negative.
- Expect a wide census move from `word` to `unproven` on Unknown kinds, narrow loads included. Each moved line is
  read and judged. DWARF-Truth and Source-Gold are read, never changed.

## 9. Not verified

- No code was built and no test was run. The shapes were compiled and disassembled, but r2s was not run on them.
- The lattice and transfer claims rest on `formal-type-solver.md` and its scripts, which were not re-run.
- The mujs and miniz expectations come from `dwarf-debt/C1.md`, `dwarf-debt/C6.md` and the D862 commit.
- Open question to measure in VK3: how many 32- or 16-bit values, such as S5's `x`, become `unproven`. A narrow value
  can be a fragment of a pointer copied piecewise (T3), so "narrow, therefore Scalar" is not sound and is not proposed.

## Rulings (2026-12-24)

- VK1 splits: VK1a builds the ADDR provenance stratum (strata 1 and 3 on `fixpoint::sparse` over the op table's `value` column, Bases(S), the spill escape; deletes `address.rs`'s wildcard match). VK1b builds ValueKind reading VK1a, with the missing Kani harnesses and the order proptest (antichain of minimal rest sets).
- X23: a shift or mask (any integer-only T6 op) puts no kind demand on its operand, as compares do (X22). Kind comes from other evidence or stays Unknown.
- The layout grader is fixed in the gate lane first: alignment and padding as the ABI computes them, tested against `cc` offsetof.

## Rulings (2026-12-25, VK1a escalation)

- A phi (or any merge) of a number and an address is `Unknown(Mixed)`, never the address.
- `base − base` with the same base is a Scalar offset; different bases give Unknown.
- VK1a moves r2types' parameter and pointee expression readers onto the new lattice in the same PR; no compatibility projection, no second owner. A fact that becomes Unknown must render marked (unproven), never silent.
