# ADR: typed spelling, the C-type fact

Status: Accepted (2026-12-11) under the OR23 ruling and the D779 design rulings of the same day, for ROADMAP D779.
S0 to S3 are built (see "S0 as built" to "S3 as built"); S4 is next.
D700 (cast deletion), D156 (signed locals), D713 (`size_t n` in `afi` and `pdd`) and D350 (one declaration per
callee) build on the stages below.

## Decision

r2types states the C type of every value, local, parameter and result of a function, with what the type rests on.
r2dec spells that type and chooses none. One rule, from the OR23 ruling (2026-12-11), governs which type is spelled:
a value is spelled at its r2types type where that type holds its class's bits; otherwise it is unsigned at its
width, the fallback D3 spells today, and r2types states the fallback and its cause.

- **One owner.** The fact is `CTypeFacts`, r2types'. What it rests on (`CTypeSeeds`, a field of
  `FunctionTypeFacts`) is stated once inside the enrichment that already solves the function's types
  (`SolvedFunction`); the fact is assembled from it by its reader, with the `MachineProjection` the reader already
  holds, so the projection is built once. Its keys are dense `ValueId`s of the exact artifact that
  `SourceOwnedFunctionFacts` retains, so the ids are valid wherever r2dec reads them.
- **Per local class.** `structure::classes` may merge the values of one r2ssa `LocalClasses` class into one C
  variable, so the type is stated once per class and every value of the class reads the same entry.
- **Operators stay r2dec's.** The type an operation is computed in (unsigned and at least `int` wide, or signed
  where the term's `MachineSignedness` says so) spells the machine operation, not a value. It moves behind one
  function in `render/terms.rs`, the only place the Dylint lets r2dec build an integer `CTypeLike` (ruling 1).
- **Casts go only by lemma.** A cast is deleted only under one of the lemmas below (C1 with C's promotion rule).
  An independent check, `CastCheck` (planned), re-types the sealed C by C's rules alone and re-checks each one. A
  function whose check fails is spelled again with no deletion.
- **No new semantics.** The fact never invents a type. Where nothing states one, where two sources disagree, or
  where the stated type does not hold the class's bits, the entry is the fallback with its cause. An integer's
  fallback is declared as `r2sleigh_unproven_uN`, which claims no C type (D876), and computed at `uintN_t`.

## Where r2dec chooses a C type today

Each site, at the survey's commit (459a282d5; line numbers on `round-20-plan`), with what it decides and from
what. Files are under `crates/r2dec/src/`.

| Site | Decides | From |
|---|---|---|
| `render/terms.rs:56-65` `c_type` | the C type of every `MachineType`: `uintN_t`, `float`, `double` or the bit-vector carrier | the class alone |
| `render/values.rs:1150-1180` (`declare`, the loop over bound values) | one local per bound value at `c_type` of its class | `value_type` |
| `render/values.rs:1248-1259` `value_type` | the class a value is held at: its name's, its term's, else unsigned at its byte width | the graph's width |
| `render/values.rs:1098-1140` `declare` (parameters), `:1076-1094` `parameter_type`, `:163` `unstated_class` | each formal's declaration: stated, analysed or the unstated word; whether its reads are cast to the class | `RenderInput::declared_parameter`, `parameter_declaration`, the `spellable`, `untagged_pointer`, `analysed_pointer` and `held_as` filters |
| `render/values.rs:2997-3030` `parameters`, `:2966-2979` `agreed`, `:2918-2940` `class_of`, `:2945-2960` `located_class` (history) | each formal's class: the declaration's against the convention register's; `CTypeLike::machine_bits` where neither (`:3017`); the list cut at the first unknown | `SourceFormalParameterFact`, the convention |
| `render/calls.rs:325-339` `spellable` | which declared types C may spell: a typedef other than `char` or a width-only one is stripped to its target (D713's `uint64_t` for `size_t`) | the declaration |
| `render/calls.rs:739-776` `arguments` | each argument's class: the register's, a declaration agreeing; a stack or variable argument unsigned at its width (`:751-756`) | call certificate, signature |
| `render/calls.rs:780-817` `result_class`, `:589-605` `tail_result`, `:492-499` (pair result) | the call result's class; a register pair forced unsigned | boundary, obligations, signature |
| `render/calls.rs:124-160` `Prototype::of`, `of_projection`; `:169` `analysed_pointer`; `:355` `untagged_pointer` | a callee's parameter and result spellings; a pointer with no spellable pointee as `void *` | the callee's `FunctionType` |
| `render/values.rs:1915-1990` `argument_type`, `return_type`, `declaration`, `decide_prototypes` (history); `:175-200` `extern_decl`; `:3195` `joined` | the declaration of each named callee, joined over its calls (D350, HACK-5) | the plans, `unstated_class` |
| `render/mod.rs:563-600` `result_type`, `unproven_carrier_bits` (history), `spell_unproven_carrier` (history), `word`, `word_type` | the function's own result: declared, else the machine word; the unproven carrier typedef | `ReturnTypeFact` |
| `render/values.rs:131-149` `Own::of` | the function's own result class for self-calls: unsigned machine word where nothing is decided | `ReturnTypeFact::decided` |
| `render/values.rs:2474-2527` `returned`, `:2529` `returned_pair`, `:2085-2125` (tail return) | the C type a return converts to, the word where undecided | `ReturnTypeFact`, convention |
| `prelude.rs:670` `result_carrier` (history) | the `r2sleigh_result_uN` typedef, the one carrier typedef r2dec owns (r2types owns `unstated_word`, `unproven_parameter`, `unread_slot`) | width |
| `render/calls.rs:250-300` `at_width`, `render/values.rs:3055-3090` `fit`, `render/terms.rs:706` `reclass`, `:128` `at_sink`, `render/calls.rs:174` `to_declared` | the casts at a width or class change and at a sink | `c_type` of both classes |
| `render/values.rs:1355,1370,1446,1470,1481,1504,2373,2793`, `render/values/transfer.rs:244` | residual and read casts, stores, `next_carrier`'s `_next` temporary | `c_type` |

Not a choice, and kept: the operation types in `render/terms.rs` (`integer`, `signed`, `computed`, `wrapping`,
`divide`, `compare`, `convert`, `literal`), which spell what the term's operation does at its width. Global objects
are typed by `ProgramDataObjectTypeFacts`, which is r2types'. Layout reconciliation in `render/tags.rs` is D780's.

## What r2types already computes

- **Per-value evidence, discarded.** `SolvedFunction` (`function_facts/mod.rs:1351`) holds `signedness`, from
  `ClassEvidence` (`class_evidence.rs`): sign-seeding operations flowed back through same-width aliases
  and merges, `O(ops + aliases)`. It also holds `evidence: EvidenceTypes` (`evidence.rs:47`), whose `value_types`
  is the solver's type per `ValueId` from call-site prototypes, certified access widths and SSA identities. Both
  are crate-private. They only enrich the parameter rows (`function_facts/mod.rs:2480-2520`,
  `recovered_type_outranks`) and the return (`returns.rs:460`). No consumer sees a value's type.
- **Parameters.** `ParameterTypes` (`parameter_types.rs:240`) is one `SlotType` per convention slot, each on an
  `r2source::Basis` (D261, D265). `IntegerDecl` carries `SignFact`, and `SlotType::spelled` is the one spelling
  `pdd`, `pddj` and `afi` give.
- **The result.** `ReturnTypeFact` (`returns.rs:9`): `Decided` with its `ReturnTypeEvidence`, `Unproven` with its
  carrier and `UnprovenCause`, or `Refused`.
- **What `FunctionTypeFacts` (`facts.rs:489`) lacks.** It has the merged signature, parameter rows, records, callee
  facts, data objects and certificates, and no field for a value or a local.
- **DWARF.** r2image reads parameters and frame locals (`debug.rs:688-720`). r2engine places the locals as
  `SourceStackSlotSpec` with a logical type in the interface's `SourceTypeGraph` (`declared/frame.rs:121-133`), and
  r2ssa answers `stack_slot_logical_type` per frame object. r2types reads none of it into values.
- **Cited rows and settled interfaces.** Library prototypes reach `callee_facts` and the call sites' signatures on
  `Basis::Declared`. The function's own `SourceFunctionInterface`, and each callee's after the arity settle, state
  storage widths (`ReturnTypeEvidence::Carrier`).
- **r2ssa facts the fact reads.** `LocalClasses` (D470), and `ValueRanges`, which are unsigned, non-wrapping
  strided intervals. Wrapped and known-bit ranges are D722's, in round 23.

So the evidence exists, and the missing piece is a stated contract: a per-value C type with its basis, the classes
it is constant over, and the fallback stated rather than chosen.

## The C-type fact

`CTypeFacts`, on `FunctionTypeFacts`:

- `by_value`: `IdVec<ValueId, EntryId>`, with each value's entry, `O(1)` per lookup.
- `entries`: one `CTypeEntry` per `LocalClasses` class that holds a bound value:
  - `class`: the class's `MachineType`, which every value of the class has (r2ssa's invariant);
  - `spelled`: the `CTypeLike` r2dec declares the local at;
  - `basis`: `CTypeBasis`.
- Formals: `ParameterTypes` stays the owner of each formal's declaration and gains its class (the
  `agreed`/`located_class` (history) decision, moved). A formal's entry value reads the entry built from that row, so there
  is one owner.
- The result: `ReturnTypeFact` stays the owner. Its unproven carrier becomes `unproven_result` (planned) beside
  `unproven_parameter`, and `result_carrier` (history) leaves r2dec.
- Callees: D350's declaration keyed by callee in the query database uses the same `CTypeBasis` and states each
  parameter's class. A call site reads it and converts each argument as C converts at a prototype.

`CTypeBasis` says where a stated type comes from, and maps to the `r2source::Basis` that grades it, so
grading keeps one owner:

| Variant | Evidence | `r2source::Basis` |
|---|---|---|
| `Dwarf` | the function's DWARF: a formal, a frame local through `stack_slot_logical_type`, the return | `DebugInfo` |
| `CitedRow` | an r2abi row with its citation: a library callee's parameter or result reaching this value | `Declared` |
| `Interface` | the function's own settled interface or a callee's: width and class, a stated pointer | `Certified`, `Called` |
| `Body` | the body's sign-seeding operations (`SignFact`, D265's rule) and the solver's pointer evidence | `Decoded`, `Solved` |
| `ClassAtWidth(cause)` | nothing stated, or the stated type was refused | none |

`ClassAtWidthCause` is one of `Unstated`, `Conflict` (two sources of equal grade disagree within a
class), or `NotHeld` (the stated type does not hold the class's bits; the refused type and its basis are kept for
`pddj`).

**Precedence.** The strongest grade wins (`Basis::grade`). Equal grades that disagree give `Conflict`. A
`CitedRow` or `Interface` type reaches a value only through an exact copy, merge or call boundary: the edges
`ClassEvidence` already follows, and the solver's equality classes.

**How a class's bits relate to the type (OR23).** A type T *holds* a class κ when every bit pattern κ can hold is
exactly one value of T, and C's conversions between T and the unsigned integer of κ's width carry that value back
and forth unchanged:

| κ | T holds κ when T is | Otherwise |
|---|---|---|
| `Integer{w}`, w in {8, 16, 32, 64, 128} | an integer type of width w, either sign, a typedef of one included (`size_t`, `int32_t`) | `uintN_t` |
| `Integer{w}`, w the address width | an object or function pointer: stored and copied whole; arithmetic stays the class's (see Risks) | `uintN_t` |
| `Integer{8}` | `_Bool` never: C converts to it by `!= 0`, not modulo (C17 6.3.1.2) | `uint8_t` |
| `Integer{w}` | an enum only where r2types states its underlying integer type of width w | `uintN_t` |
| `Float{32}`, `Float{64}` | `float`, `double` | the class's float |
| a bit vector D3 carries | nothing: the carrier struct stays | the carrier |

The signed half of the integer row takes a premise today's C already takes: converting an unsigned value that
`intN_t` does not hold is implementation-defined (C17 6.3.1.3p3). GCC and Clang define it as modulo 2^N, and the
sign-extension spelling in `render/terms.rs` `convert` relies on it now. Ruling 4 makes it a typed premise,
`Premise::ModularSignedConversion` (planned), named on the proof line of every function whose spelling converts
to a signed type a value it may not hold (see the re-check).

**Cost.** Seeding is one pass over values, formals, returns, call boundaries and DWARF slots,
`O(V + P + R + A + S)`. The class join is one union pass over `LocalClasses`, `O(V)`. Per class, precedence and
the holds test are `O(1)`. The solver and the signedness pass already run once per function and are reused, not
recomputed. In total, `O(V + I)` per function, linear in the values and instructions.

## D3 amended

The decompiler rewrite's "Spelling (D3)" bullet reads: a term is spelled by its kind as unsigned C at its width.
Amended:

- A value's name is declared at the type its `CTypeEntry` spells: r2types' type where that type holds the class's
  bits, unsigned at the class's width where it does not, a fallback r2types states with its cause.
- A term's operator is computed as D3 says: unsigned and at least `int` wide, signed where the term's
  interpretation is signed, with the shift guard and the byte copies unchanged. Each cast this introduces between
  a typed name and the operation type is deleted only under a lemma below, and `CastCheck` (planned) re-checks the deletion.
- Refusals are unchanged. `ValueHasNoCType` now means the fact states no C type for the class (an 80-bit float, an
  odd width), rather than that `c_type` answered `None`.

## The cast lemma

**Definitions.** A term t has class `Integer{w}` and machine value [t] in Z/2^w. The C expression e spelling it has
type τ(e), the type C evaluates it in after integer promotion (C17 6.3.1.1p2) and the usual arithmetic conversions
(6.3.1.8), and value v(e). Its consumer demands the low d ≤ w bits. The spelling invariant S(e, t, d) is: v(e) mod
2^d = [t] mod 2^d, and evaluating e has no undefined behaviour. D3's spelling satisfies S by construction, and each
lemma below preserves it.

- **L0, identity.** `(T)e` with τ(e) = T is e.
- **L1, conversion at a sink.** An assignment (6.5.16.1p2), a `return` (6.8.6.4p3) or a prototyped argument
  (6.5.2.2p7) converts its operand to the sink's type T as the cast would. So `(T)e` there is e, when T and τ(e) are
  arithmetic and T is not `_Bool`. A conversion between a pointer and an integer is never deleted (a constraint,
  6.5.16.1p1).
- **L2, extension under truncation.** For a zero or sign extension E from width u to W, and w ≤ u: the low w bits of
  E(x) are the low w bits of x. A widening the consumer's demand never reaches is deleted.
- **L3, C1 with the promotion rule.** For op in {+, −, ×, &, |, ^, ~, << k with k < w} on W-bit values and w ≤ W:
  trunc_w(op(x, y)) = op_w(trunc_w x, trunc_w y). (Reduction modulo 2^w is a ring homomorphism Z/2^W → Z/2^w, since
  2^w divides 2^W; the bitwise operators act per bit; bit i of x << k is bit i − k of x, below w when i < w;
  doc/drafts/information-recovery.md 5.2.) So the operand casts to the computed width are deleted, under P:
  - **P, the promotion rule.** Let S be the type C computes op in from the operands' types. If S is unsigned,
    arithmetic is modulo 2^width(S) (6.2.5p9) and P holds. If S is signed, P needs the operation free of overflow
    (6.5p5): + and − by ub(x) + ub(y) ≤ max(S), × by ub(x) · ub(y) ≤ max(S), << k by ub(x) · 2^k ≤ max(S), with the
    bounds read from `ValueRanges` and each operand nonnegative by its bound (ub < 2^(width(S)−1)); &, |, ^ and ~
    never overflow. Where P fails, one operand keeps an unsigned cast at width(S) (`(uint32_t)a * b`), which makes
    S unsigned (6.3.1.8).
  - **The case P exists for.** `uint16_t * uint16_t` is computed in `int`, and 65,535² = 4,294,836,225 exceeds
    `INT_MAX` = 2,147,483,647, so one cast stays unless the ranges bound the product. 255² = 65,025 and
    2 · 65,535 = 131,070 fit.
- **L4, operations that read high bits.** A comparison, `/`, `%`, `>>`, a widening and an integer-to-float conversion
  read every bit of their operands. The cast of an operand to the operation's type I (`intN_t` or `uintN_t` at the
  term's width and interpretation) is deleted only when C's conversions of both operands to their common type give
  the values they have at I: each operand's type has I's signedness and width ≤ w, and the common type has I's
  signedness. Operands narrower than `int` promote to `int` keeping their values, so `int8_t < int8_t` and
  `uint8_t < uint8_t` both compare as the machine does.
- **L5, typed literals.** An operand literal takes the suffix that gives it its partner's type (`U`, and `UL` or `ULL`
  by the target's data model, LP64, LLP64 or ILP32, read from a cited r2abi row, `DataModel` (planned): ruling 6) in
  place of a cast. A target with no row keeps the cast. A literal at a sink is the plain literal where the sink's type
  holds it, which is `at_sink` today.

The worked case from the survey's hand read 1, `fnv1a32`, shows the lemmas together:
`(uint32_t)((uint64_t)(int32_t)((uint32_t)(uint8_t)tmp ^ (uint32_t)rax_2) * (uint64_t)0x1000193U)`. With `b` typed
`uint8_t` and `h` typed `uint32_t`, L0 removes the inner casts and L3 the xor's: `b` promotes to `int` and converts
to `unsigned int`, an exact xor. L2 removes the sign extension, since only the low 32 bits are demanded, and L3
with L5 removes the 64-bit multiply, computed in `unsigned int`, which wraps. The result is `h = (h ^ b) *
0x1000193U;`. The equality trunc32(sext64(x) · 0x1000193) = trunc32(x · 0x1000193) was checked over 100,000 random
x before this was written.

**The re-check.** The deletion pass (D700) only edits the C tree, and `CastCheck` (planned), in r2dec beside
`structure/certify.rs`, trusts nothing it says. It takes the sealed tree, the `CTypeFacts` and `ValueRanges`, and
in one bottom-up pass recomputes τ for every node by C17's promotion, conversion and assignment rules alone. At
each node that carries a term observation (`CExpr::Observed` ids map nodes to terms), it checks S: τ is wide
enough for the demanded bits; L4's conditions hold where the operation reads high bits; and P holds wherever τ is
signed, with the range bound read again from `ValueRanges`. A failure re-spells the function with no deletion
(D3's spelling, which needs no check), names it through `refusal_evidence` (`cast-check`), and counts it for
certification, whose gate is 0. Kani harnesses in the algebraic tier of `scripts/quality-gate.sh` prove L2, L3
with P, and L4 for w in {8, 16, 32}, against a bit-precise model of promotion and the usual arithmetic
conversions. The same pass marks each conversion to a signed type whose operand's range is not proven inside
that type; where any is left, the proof line names `Premise::ModularSignedConversion` (planned) (ruling 4). Cost:
`O(n)` over the C nodes, `O(1)` per range lookup.

## What is deleted in r2dec

By the stage that removes it:

- S1: `c_type` at every value site (the `declare` loop, `next_carrier`, `read_name`, `entry_read`, the residual
  casts, stores, `transfer.rs:244`) and `value_type`'s fallback, which read the entry instead.
- S2: `parameters`' class choice, `agreed`, `class_of`, `located_class` (history), `held_as`, `unstated_class`,
  `Own::of`'s word, `result_type`'s own word (it spells `ResultHeader::Word`'s width), `unproven_carrier_bits`
  (history), and `result_carrier` (history), moved to r2types as `unproven_result`.
- S3: `arguments`' and `result_class`'s class choices, `tail_result`'s, the pair result's forced unsigned, the
  argument and return type choices in `argument_type`, `return_type`, `extern_decl` and `Prototype::of`, the
  undecided return's word (`Values::returned`'s `word_type`), and with D350, `decide_prototypes` (history) and `joined`.
- S4: `c_type` itself and `word` (a switch selector's and a gap's type). The operation types become one function,
  the one site the Dylint allows.
- D713 deletes `spellable`'s typedef strip (`render/calls.rs:332-335`) once S2 has its rows spelled, and with it
  `parameter_type`'s tag fallbacks (`spellable`, `untagged_pointer`, `analysed_pointer`).

## Stages

Each stage is one pull request. Every stage's gate includes `cargo fmt`, clippy, the touched crates' tests, and
equivalence on x86-64 and aarch64.

| Stage | Lands | Gate | Cost |
|---|---|---|---|
| S0 | `CTypeFacts` built in `SolvedFunction` from what r2types already computes, on `FunctionTypeFacts`; `RenderInput` gains a lookup; nothing renders from it. The committed casts-per-line counter, `scripts/casts.py` (planned), calibrated to the sweep's 0.7427 (15,746 casts in 21,201 lines) | census byte-identical; a `crates/r2types/tests/` test over an in-memory program states a `Dwarf`, a `CitedRow`, a `Body` and each `ClassAtWidth` cause; a test that one class has one entry | `O(V + I)` per function |
| S1 | value and local types read `CTypeEntry::class_type`, the fallback the entry states for every class, so the output does not move while the owner does | census byte-identical; casts per line equal | `O(1)` per value |
| S2 | formals and the result: the class, the declaration and the carrier come from `ParameterTypes` and `ReturnTypeFact`; `result_carrier` (history) moves to r2types | census byte-identical; a test that `afi` and `pdd` spell one parameter row; `afi` unchanged | `O(P + R)` |
| S3 (D350) | call sites read the callee-keyed declaration, and `decide_prototypes` (history) is deleted in the same change (ruling 5) | census judged (merged declarations); `extern_agree.py` callees declared two ways 0 | `O(A)` per call, `O(log C)` per declaration lookup |
| S4 | the Dylint `r2dec_chooses_c_type` (planned) at deny: no `CTypeLike` scalar built in `crates/r2dec/src/render/` outside the operation-type function and tests. D779 exits here | Dylint baseline 0; the exit bar (AGENTS.md) | none |
| S5 (D700) | the lemmas L0 to L5, the deletion pass and `CastCheck` (planned) with its Kani harnesses, on S1's types; the r2abi `DataModel` (planned) rows with their citations, which L5 reads; `Premise::ModularSignedConversion` (planned) named on the proof line where `CastCheck` (planned) finds a conversion that relies on it | casts per line below 0.74 on the census sweep; 0 identity casts; proof lines that gain the premise judged in the census; a target without a `DataModel` (planned) row keeps its literal casts; `CastCheck` (planned) failures 0 over the corpus; certification 0 invented | `O(n)` C nodes, twice |
| S6 (D156) | entries spell `spelled` instead of `class_type`: signed and DWARF-typed locals, and without DWARF, locals signed on `Body` evidence (ruling 2) | the DWARF-graded signedness count rises on bzip2 -O0 and gzip -O2; casts per line not above S5's; census judged line by line | `O(1)` per value |

D713 lands after S2, and D350 lands as S3. S5 comes before S6 so that typed locals never arrive without the lemmas
that delete their casts. Each moved census line in S3 and S6 is judged by hand against the disassembly, per AGENTS.md
Task Protocol 6. Release `pdd` timing on the 0pack and pumasim functions is taken at S0 and S5, the two stages that
add a pass.

## S0 as built

`r2types::CTypeSeeds` (`crates/r2types/src/c_types.rs`) is a field of `FunctionTypeFacts`, built by
`CTypeSeeds::of` in `enrich_report_from_source` from the `SolvedFunction` the enrichment already holds and the final
`ParameterTypes`: the stated seeds by value, each value's body signs, the solve's pointers and its classes.
`CTypeFacts::of(source, seeds, projection)` assembles the fact where a reader holds the projection; nothing in r2dec
reads it yet, so release builds never assemble it.

- **Class.** A value's class is the type of its root in r2ssa's `MachineProjection`, the projection r2dec builds
  over the same artifact and hands to `CTypeFacts::of`; a value with no root (a formal, a constant) is unsigned at its width, as `value_type`
  falls back. An integer's sign and an address's provenance are erased, since they are the operations' (ruling 1).
  A function with no projection has no fact, as r2dec refuses it.
- **Entries.** One per `LocalClasses` class and C class: r2ssa joins a location's contents along merges, and a
  merge is unsigned at its width while a float operation's output is a float, so the two get an entry each.
  `by_value` covers every value of the graph.
- **Seeds.** `Dwarf`: a formal whose `ParameterTypes` row rests on `DebugInfo`, and an argument a callee's DWARF
  row types. `CitedRow`: a row on `Declared`. `Interface`: a row on any other basis that states a type (a formal's
  stated pointer); a width-only basis seeds nothing. `Body`: the signedness pass's seeds (`Decoded`; both kinds is a
  disagreeing seed), and the solve's pointer on `Solved` where no stated seed reached the value's solve class (the
  solve read that pointer from the stated row).
- **Reach.** A stated seed reaches every value the solve equates with its value (copies, observed merges, a scalar
  cell's loads and stores). Each solve class is reduced to one seed first, so a class adds one seed per entry.
- **Decision.** The strongest `Basis::grade` wins; two of that grade that disagree give `Conflict`; a chosen type that
  does not hold the class gives `NotHeld` with it and its basis. Otherwise `Unstated`. A fallback spells
  `CTypeEntry::class_type`, the one `r2types::class_type` that r2dec's `terms::c_type` also reads.
- **Meet.** The seeds of the strongest grade meet pairwise, commutatively and associatively, so their order is not the
  answer's: of two that agree, the one stating a sign the other leaves unstated, so each later seed is checked against
  the most specific before it (agreement through an unstated sign is not transitive: `char *` agrees with both
  `signed char *` and `unsigned char *`); `void *` yields to any object pointer, at the outermost level alone
  (C17 6.3.2.3p1: `malloc`'s result handed to `strcpy`), except a formal's own declaration: a use at another
  object pointer conflicts with it at that variable, which is then marked, and binds no copy (a `void *` learned from a
  callee, or a copy of the formal, still yields); of two equally specific, the greatest type in `CTypeLike`'s order (a
  qualifier or a name over what it stands for; of two names, the later spelling), then the stronger `Basis`.
- **Cost.** Seeds: one pass over values and the formals, `O(V + I)`, beside the solve. Assembly: one pass over
  values with `O(1)` seeds each, `O(V)`, on the reader's projection. Built first in the enrichment with a projection
  of its own, the fact cost every analysed function a second projection, read or not: counted instructions rose
  4.3% on vim `afi; pdd` and 4.6% on bash `pdf`, and 0pack `0x58e3d0`'s heap 6.2% (CI on #479); a second
  projection is about 85% of that rise. Split at the projection, counted instructions sit at most 0.18% above
  S0-1 (bash `pdf`) and the heap at most 2%.
- **Not yet.** Not seeded: a frame local's DWARF type
  (`stack_slot_logical_type`) and the function's DWARF return; a call result is (D876). `apply_decompile_type_override` (tests only) does not rebuild the fact.
- **Casts per line.** `scripts/casts.py` counts cast chains (a run of adjacent casts once) over every line of a
  census run. It reads 0.7430 (12,761 / 17,174) on the committed corpus at `r20-d778`, against the sweep's 0.7427.

## S1 as built

`Values::new` assembles `CTypeFacts::of` over the projection it already builds, from `RenderInput::c_type_seeds`,
so the fact is assembled once per spelling attempt, `O(V)`, with no second projection. Every value site reads the
entry's `class_type`: `read_name`'s residuals and the proof line's names, `assign_value`'s sink and `assign_answer` (`transfer.rs`). `value_type` falls
back to the entry's class where a value has no term. An entry register no parameter admits (`entry_read`) is still
read at the class of the term reading it: its entry's class is the width default until r2types states it from the
value's uses, and reading it there would wrap a float read's residual in a bit reinterpretation.

- **Still the operations'.** A name's held `MachineType` (the class `terms::reclass` and `fit` convert from) is
  still the term's, which the entry's class equals for every bound value; the stores' cell type and a caller slot's
  residual (`caller_read`) are the memory access's, not a value's. The formals' class and declaration are S2's.
- **Measured.** An instrumented build compared each site's old type with the entry's over the committed census
  (698 functions) and 60 radare2 test binaries (2,650 functions): no site differed, and the census is byte-identical.

## Unstated locals (D876)

A local whose entry rests on `ClassAtWidth` is declared `r2sleigh_unproven_uN`, brought forward from round 21
because round 20's exit blocks on newly silent facts. `CTypeEntry::declared_type` states it, r2dec's
`declare_local` declares every value's local and `_next` temporary at it. `afv` types a promoted slot from the
same entries (`CTypeFacts::slot_types`), or as the parameter it holds, and a slot nothing types is the carrier.
Its projection is read for `afi` and `afv` alone (`FunctionInfo::with_frame`), never for a listing. The body reads the name as its class's `uintN_t`, so no cast is added. A
128-bit class has no carrier and stays `__uint128_t`. A pointer the body alone proves, held in an integer
class, is declared at the carrier too: `uint64_t` would drop the mark and state a wrong type. A local a type is stated for keeps its class's own type
until S6 declares the stated one.

- **Call results.** `FunctionType::result_basis` states what a callee's result rests on, and a result on
  `DebugInfo` or `Declared` seeds its value's entry, so a local holding `strlen`'s result is `uint64_t`. A 32-bit
  result read in a 64-bit register does not hold the class (`NotHeld`), so that local is unproven.
- **Frame slots.** A slot's type is read from the interface's type graph only where its types are declared: a
  recovered graph's integer node is a width.
- **Pointees.** How a load's value is used states no sign of the pointee, since a program may cast each element. A
  pointee no declaration types is `r2sleigh_word_uN*`; a scalar parameter keeps the sign its operations state. The
  solver's own copy of the rule, `pointee_with_loaded_signedness`, stays: it types record fields, and no
  parameter's spelling reads it (D74 folds the two owners).

## S2 as built

`SourceOwnedFunctionFacts::formal_classes` (`crates/r2types/src/c_types/formals.rs`) states each formal in ABI
order at the class C passes it in, `O(P)`: a register's the convention's (`convention_class`, or `storage_class` at
a storage's whole width), its declaration agreeing (`agreed_class`); a stack slot's its declaration's (`passed_class`), else the word's; the list stops at
the first formal of no known class. `result_class` states the class a call to the function itself reads, and
`result_header` the definition's result: an unproven result's carrier (`unproven_result`, the typedef that claims
no C type, moved from r2dec's `prelude.rs`), the declared type, or the word. `held_as` and `unstated_class` moved
with them. r2dec's `parameters`, `class_of`, `located_class` (history), `agreed`, `held_as`, `unstated_class`,
`unproven_carrier_bits` (history), `spell_unproven_carrier` (history) and `result_carrier` (history) are deleted;
`declare`, the self-call and the header read these.
`CTypeFacts::of` takes the formals, so a register formal's entry is at the class its name is read at.

- **One spelling.** `afi`'s unproven carrier is `result_header`'s, the typedef r2types builds, not a format string
  of its own; `crates/r2s/tests/signatures.rs` checks that `afi` and `pdd` declare every function with a body of
  `shapes_gcc_x64_O0` alike (the unproven carriers included); `crates/r2dec/tests/staged.rs` pins a call's, a
  tail's and a self-call's classes, declared and not. Census byte-identical (41 binaries).
- **Still r2dec's.** Which tags a declaration may name (`calls::spellable` over `render/tags.rs`) is the unit's
  layout, D713's with D780's `render/tags.rs`: `parameter_type` still picks each formal's declaration through
  `spellable`, `untagged_pointer` and `analysed_pointer`, then r2types' `held_as`. Call sites' declarations and the
  undecided return's word (`Values::returned`) are S3's; `word`, a switch selector's and a gap's type, is S4's
  operation-type function. The header's word is r2types': `returned_type` spells `ResultHeader::Word(bits)`.

## S3 as built

`FunctionCallsiteFacts::declarations` (`crates/r2types/src/function_facts/mod.rs`) holds each direct
callee's one `CalleeDeclaration`, keyed by callee address: its parameters, its result typed from the
callee's own interface (a pair or float lane by its carriers, an unstated result as the header's carrier
word), whether it is variadic, its unproven carrier and its types' `Confidence`. A function of the callee
alone, so every call to it reads the same one, `O(S log C)` per function for `S` sites and `C` callees.

- **Which calls read it.** A site reads the declaration where its interface is the callee's, its
  variadic state is the declaration's and the result it reads agrees (`result_agrees`); a call that
  does not is refused `DeclarationDisagrees`, never re-declared at its own types.
- **A callee no signature states.** Each call states the declaration its carriers give
  (`site_declaration`: each argument at `argument_class`, its result at the site's carrier, an unstated
  one as `unproven_result`), and the calls are joined per callee: two that differ leave the callee none,
  so both refuse, in any order (test `calls_stating_two_declarations_of_one_callee_leave_it_none`).
- **The callee's own header.** `source_owned_callee_signature` falls back to the header's own facts where
  no render-authorized signature exists: the declared result else the word, an unproven carrier as the
  typedef `ResultHeader::Carrier` spells, so callers declare what the definition spells.
- **Deleted from r2dec:** `decide_prototypes` (history), `joined` (history), `declaration` (history)
  and the per-site copy of the callee's signature; `declare` in `render/values.rs` reads
  `RenderInput::callee_declaration` and spells it, refusing `DeclarationNotSpelled` where C cannot. A
  `void` callee whose result a statement reads is `DeclarationDisagrees`; one whose result nothing reads
  is called as `void`.
- **One name, one extern.** `plan_calls` joins each named call's `calls::Spelling` (everything
  `extern_decl` writes but the name) per name; calls of one name that differ, two static callees or a
  tag one unit lays out, all refuse `DeclarationDisagrees` before any is written, so no block order picks
  one (tests in `crates/r2dec/tests/staged.rs`).
- **Still r2dec's (S4):** `argument_type` and `return_type`, each argument's and result's class type at the
  call (the extern takes the declaration's types), and `Prototype::of`'s spelling filters.

## Risks, and what stays a residual

- **Pointer arithmetic is excluded,** as in the draft's section 5.2. A pointer-typed name is read as its class
  where an integer operation reads it, the cast `read_name` writes today, and L1 removes that cast only at a sink of
  the pointer's type. `uint32_t *` scaling against byte offsets keeps its cast.
- **Signed arithmetic keeps its casts until D722.** `ValueRanges` are unsigned and do not wrap, so P is proved only
  for operands bounded below 2^(width − 1). Arithmetic on negative values stays computed unsigned, a cast per
  operand, until wrapped ranges land (round 23).
- **The 256-bit carriers stay.** In `ops_scale` (hand read 12), the double comes back in `z0`, a 256-bit class.
  `double` does not hold that class's bits, so the entry is the carrier until r2ssa states the read lane (D721's
  width, or a lane projection). That is a residual, not a fallback the fact could lift.
- **Float copies.** `float` and `double` hold `Float{32}` and `Float{64}` on SSE and NEON, where a copy keeps a
  NaN's payload. An x87 class is not a `Float{32,64}` class and stays refused.
- **Conflicts show as `uintN_t`.** A class whose members two sources of equal grade type differently is
  `ClassAtWidth(Conflict)`: counted, and visible in `pddj`.
- **S6 moves much of the census.** S0 to S4 are byte-identical by design, so that the moving stage is the one that
  changes types, and only that one needs the judging.
- **No committed metric.** No script defines casts per line today (survey, quality.md); S0 commits one before any
  gate reads it.
- **Residuals that stay unsigned at width:** values nothing types; `_Bool` and enum classes without a stated
  underlying type; bit vectors; lanes of a wider declared value; every class under `Conflict`.

## Rulings (2026-12-11)

The user ruled on the design's six questions, and the sections above state them.

1. The operation types (unsigned and at least `int` wide, or signed per the term's interpretation) spell the
   machine operation. They stay in r2dec behind one function the Dylint allows; OR23 does not move them.
2. Without DWARF, the body's sign evidence may make a local signed, on basis `Body`. Conflicting evidence falls back
   to unsigned at width with `Conflict` as the cause.
3. A `CastCheck` (planned) failure re-spells the function with every cast kept and is counted; the gate requires 0.
4. The two's-complement (modulo 2^N) conversion to a signed type is a typed premise,
   `Premise::ModularSignedConversion` (planned), named on the proof line of every function whose spelling relies on
   it. It lands at S5.
5. S3 is D350: the call sites' types come from the fact, and `decide_prototypes` (history) is deleted in the same change.
6. Each target's data model (LP64, LLP64, ILP32), which L5's literal suffixes read, comes from a cited r2abi row,
   `DataModel` (planned). It lands at S5.
