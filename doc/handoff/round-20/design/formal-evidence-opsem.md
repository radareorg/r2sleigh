# The evidence contract (D836) and the operation table (OPSEM): formal specification

> **Revision 4 (2026-12-22, the adversarial check of Revision 3 answered; §8.0).** Every counterexample stands
> and is repaired by a rule, not a narrowed claim: (i) R1: ordering is a property of an instruction's access set
> (the instruction rule), checked by V5′, a reviewed per-mnemonic list, so A32 `ldrex*` and both halves of
> `ldxp`/`ldaxp` are `Exclusive` (§3.3); (ii) R2: `Evidence` is a fixed slot vector, forgetting is weakening in
> place (Rule F), and Theorem 5‴ holds in every view that grants no refuted premise, a limit Proposition L proves
> necessary (§1.7; **[K4]** 10 Kani harnesses, 0 failures; **[E4]** `ev_limits.py`); (iii) R3: an import's
> continuation comes from its binding to a library with a reviewed closed returns-twice list (glibc's exported
> `__sigsetjmp`, `__vfork`, `swapcontext` included), never from "no row"; returns-twice edges come from every later
> call; a jump to an entry with the frame live is a fragment of the caller (Rule G4′, §3.4); (iv) G10: Lemma P′
> discharges an analysed callee with no premise (§3.5). New rows D842 to D846 are in `confident-defaults.md`.
> Open for the user: Q1, Q5 (precision only), Q7 (a)/(b), Q11 (§8.4).
>
> **Revision 3 (2026-12-22, the user's rulings R1 to R4 applied).** Revision 2 cited a §8 "Resolution of the
> refutation" and a §8.4 of rulings, and wrote neither; both are now §8, and the round-20 deltas are §9. The
> rulings of the user (2026-12-22) are binding and are called **R1 to R4** here; the six rulings Revision 2 asked
> are renamed **Q1 to Q6** (§8.4 says which R1 to R3 settle). What changed in the design: (i) **R1:** the memory
> ordering of every access is a lifted fact (`r2il::AccessOrdering`, the table's new *ordering* column, §3.2, §3.3);
> a synchronising operation is never elided, merged or a round-trip anchor, and the round trip through escaping
> memory is `Assumed{DataRaceFree}` while one through non-escaping frame memory stays proven (Theorem A″, §3.5).
> (ii) **R2:** every combinator carries the union of its inputs' premises; the Kleene connectives become strict
> (Bochvar) with McCarthy's left-sequential forms beside them, `Evidence` loses `better`, and evidence-monotonicity
> now holds in **every** granted view, so invariant K-G is retired (§1.5, §1.7, §1.8, §2.3; **[K3]**: six Kani
> harnesses and one seeded fault). (iii) **R3:** landing pads are stated edges read from the LSDA by r2image, a
> returns-twice callee needs a cited r2abi row, and any other unlisted transfer opens the edge account (§3.4).
> (iv) **R4** (round 21) is recorded at the type exit (§2.3). One refutation claim is shown wrong in part: B13's
> AArch64 row misquotes its own saved output (§8.2). New mark **[K3]**: proved by Kani 0.67.0 on the reduced model
> `/home/aviuser/r2sleigh-survey/formal-evidence-opsem-r3/known-r2` (4 bases, 16 premise bits, `bool` values),
> output `kani.out.txt`; **[E3]**: enumerated by `formal-evidence-opsem-r3/u2.py` (`u2.out.txt`, `FAILURES 0`);
> **[R3]**: run on the round-20 binary `bincache/10870009a…-ci-sleigh+oracles/r2s`, saved in
> `formal-evidence-opsem-r3/fx/`.
>
> **Revision 2 (2026-12-20, repaired against `formal-evidence-opsem.refute.md`).** The refutation lists 22 breaks
> and 14 gaps. All 36 are accepted; none is contested. Every false claim is corrected where it stood, and §8
> ("Resolution of the refutation") takes each point in turn with the repaired definition, lemma and proof. What
> withstood the attack is unchanged: Lemmas 1 to 5 and 8, Theorems 1, 3 and 4(a), the laws LF, LM, LA, LG, LW and
> Mono, the table against `eval`'s `Stop::Undefined` sites, and corrections C1 to C4. Three results change the
> design, not only a proof: (i) a default is minted only against a **proven silence** (`by_default`, §1.6), so
> `or_assume` is deleted and forgetting evidence can no longer raise a fact; (ii) a premise is **granted at the
> mint**, so every stored fact is held under the session's grant and Theorem 6 is restated for exactly two views
> (§2.3); (iii) Theorems A to C run on an explicit **quiescence** hypothesis with two named ways to discharge it,
> and the CFG is a derived index with an account, not a hypothesis (§3.4, §3.5). Six rulings are asked of the
> user (§8.4). New evidence marks: **[E2]** enumerated in the repair prototype
> (`formal-evidence-opsem-repair-proto/known-repair`, 19 tests and 6 doctests, 8 seeded faults killed);
> **[calc]** computed by a script in its `calc/`; **[RF]** run by the refuter (its `fx/out/`), read here and not
> rerun; **[D]** derived on paper, not run. A **[K]** mark still stands only where the definition it was proved
> of is unchanged; where this revision changes a definition the mark is replaced, never kept.

2026-12-20. Design and proof only: no repository file was changed and nothing was pushed. Written against

- `origin/round-20` at 639a241e3 and the audited tree feecca05a (`/home/aviuser/r2sleigh-survey/audit-wt`). The
  two fork at 06db12249 (round-20 is one commit past it, the audited tree seven) and differ in r2ssa only in
  `address.rs` and the frame walk; 2ac5c47a6 is an ancestor of all three trees named here. Line numbers are the audited
  tree's; of the 42 cited here as `file.rs:line` all but one read the same at 639a241e3 and at 10870009a (checked
  by script, Appendix A; the one is the audit's label `address.rs:782` for S6, whose function starts at `:779`
  there and `:790` at both later commits), and where the spill tracker is quoted it is quoted at 639a241e3;
- `r20-d836` at a475fc16d, where D836 is **already built and in review** (`Known`, `Account`, `Absence`,
  `FACT_DEFAULT`). Part 1 therefore specifies the algebra on the built type and lists the deltas, instead of
  proposing a second type;
- "OPSEM" names no row of `ROADMAP.md` in any of these trees. It is taken here to be D823 (`MemoryEffect::of`,
  planned) widened from the memory effect to the whole row of an operation. If the row is opened under another
  number, only the name moves.

**The trees moved while this was written** (§6.3). When it was finished (2026-12-20, 10:53 UTC) `origin/round-20`
was at 10870009a, `r20-d836` at 3033041de, and a branch `r20-opsem` held an uncommitted draft of the table. Every
reproduction and every citation was rechecked at 10870009a and stands; the draft is read against this
specification in §6.3, and two of its rows state what a reproduction here refutes.

Inputs: `confident-defaults.md` (23 defects, rows D823 to D840), `adr-type-inference.md` (with the rulings of
2026-12-19), `doc/adr-*.md`, `AGENTS.md`.

## 0. How to read this document

Every claim carries one of these marks. Nothing is marked stronger than what was done.

| Mark | Meaning |
|---|---|
| **[K]** | Proved by Kani 0.67.0 (CBMC, CaDiCaL) on the prototype: symbolic over all 13 bases, all 256 premise sets, every `u8` value, unless a bound is stated |
| **[E]** | Checked by enumeration in the prototype's `laws.rs`: over a reduced universe (4 bases, at most 3 premises, 2 or 3 values), or over all 3327 warrants where that is said |
| **[B]** | Checked by running against the code as built at a475fc16d (a `git archive` snapshot, path dependency) |
| **[X]** | Checked by running against the real `r2il` of that snapshot: its `eval` (400,000 random steps) or its predicates (one of every operation) |
| **[R]** | Reproduced on the audited binary (`bincache/feecca05a…-ci-sleigh/r2s`). All 45 saved outputs (Appendix A) were rerun on the binaries of 639a241e3 and of 10870009a (`bincache/…-ci-sleigh+oracles/r2s`) and are byte-identical on all three: every wrong output below stands at round-20's head |
| **[P]** | Proved in this document by hand, not machine-checked |
| **[read]** | Established by reading the source, not by running anything |

Appendix A is the verification record (commands, counts, what did not finish). The prototypes live outside the
repository: `/tmp/known-proto` (the algebra), `/tmp/known-built` (differential tests against the built type),
`/tmp/opsem-proto` (the table and its conformance test against `r2il::eval`). A copy of them, of the fixtures and
of every saved output is in `/home/aviuser/r2sleigh-survey/formal-evidence-opsem-proto/`; read `/tmp/X` anywhere
below as that directory's `X` (A.8).

Labels. `LF1` to `LS`: the laws of §1.5; `N1` to `N7`: laws that must not hold; `K0` to `K2`: invariants of the
type; `G1` to `G3`: gaps in the built type; `C1` to `C4`: counterexamples of §2.2; `V1` to `V4`: the tests of §2.5;
`M1` to `M3`, `R`, `C`, `Mo`, `O`, `S`: the clauses of "covers" (§3.4); `A1` to `A3`: Theorem A's hypotheses;
`P0` to `P11`: migration steps; `O1` to `O16`: open problems. `S1…`, `I1…`, `E1…`, `T1`, `D1…` are the audit's rows
and `D8xx` the ROADMAP's.

Results an implementer must not miss, each argued below:

8. A decision is needed before the memory ports land (§6, O3): 1606 of the 1756 x86-64 user operations name an
   output (the vector instructions). With the default row alone each one blocks every carrier and round trip.
   *Revision 2:* assuming them `Confined` as a class is refuted (`vpgatherdd` reads memory its inputs do not name,
   §8 B19); the candidate set is cut by a structural test first, and the rest is a ruling (§8.4).

---

# Part 1. `r2source::Known<T, R>` and `Account<C>`

## 1.1 The objects that already exist

All in `crates/r2source/src/confidence.rs`, re-exported from the crate root.

- **Basis.** `B` = the 13 variants of `Basis`, a chain under the derived `Ord`, strongest first:
  `Stated < DebugInfo < Decoded < Called < Folded < Certified < Solved < Handed < Declared < Dereferenced < Reached <
  CarrierWidth < Convention`. Write `b ≽ b'` for "`b` is at least as strong as `b'`" (`b <= b'` in Rust).
- **Premise.** `P` = the 8 variants of `Premise` at a475fc16d: `ClosedWorld`, `UbFreeSource`, `GoRuntime`,
  `FrameIsolation`, `HeaderLinkage`, `LinuxKernel`, `LP64DataModel`, `SourceLanguageC`. `Premises(u8)` is a subset of
  `P`; **the byte is full** (§6, open problem O1).
- **Confidence.** `C = B × 𝒫(P)`, 13 × 256 = 3328 values. `Confidence::and` takes the weaker basis and the union of
  the premises.
- **Fact.** `Fact<T> { pub value: T, pub confidence: Confidence }`, with `map`, `with`, `at_least(Grade)`.
- **Grade** (7, strongest first, `Unknown` added by D836), **Mark** (weakest first).

**Definition 1 (evidence order).** `(b, Q) ⊑ (b', Q')` iff `b' ≽ b` and `Q' ⊆ Q`: the right side rests on a basis no
weaker and on no more premises. `(C, ⊑)` is the product of a chain and a reversed powerset, so a distributive
lattice with top `⊤ = (Stated, ∅)` and bottom `(Convention, P)`.

**Lemma 1.** `Confidence::and` is the meet of `(C, ⊑)`: idempotent, commutative, associative, `c ⊓ ⊤ = c`, and the
greatest lower bound. **[K]** `confidence_and_is_a_meet_semilattice_with_a_top`; the prototype's mirror of
`Confidence` equals the built one on `and` and on `cmp` for all 3328² pairs **[B]**.

**Lemma 2.** The derived total order `Confidence::cmp` (basis, then the number of premises, then the premise set) is a
linear extension of `⊑`: `c ⊑ c'` implies `c' <= c` in Rust's order. **[K]**
`the_total_order_is_a_linear_extension_of_the_evidence_order`. So ranking by `cmp` never contradicts the evidence
order, but two confidences that `cmp` ranks may be incomparable in `⊑` (for example `(Decoded, {p₁, p₂})` and
`(Reached, {p₁})`): `cmp` chooses, `⊑` does not. This matters in §1.7 and §1.8. That `cmp` is a total order at
all is **[K]** `the_total_order_is_the_lexicographic_order_of_an_injective_key`: it is the lexicographic order of
(basis, number of premises, the first premise only one of the two names), and that key tells confidences apart.

## 1.2 Warrants and standing

**Definition 2 (warrant).** `W = C ∖ {(Convention, ∅)}`: 3327 values. The excluded point is the *bare convention*: a
default that names no premise, so no reader can know what to grant in order to read it.

**Invariant K0.** Every held fact rests on a warrant. Equivalently, in the three-state reading the audit sketched:

- K1: a fact `Stated` (no premise) never has basis `Convention`;
- K2: a fact `Assumed` names at least one premise.

**Lemma 3 (closure).** `W` is closed under `⊓`. *Proof.* `(b, Q) ⊓ (b', Q') = (weaker(b, b'), Q ∪ Q')`. This equals
`(Convention, ∅)` only if `Q = Q' = ∅` and one of `b, b'` is `Convention`, that is only if one operand already is the
bare convention. ∎ **[K]** `only_the_bare_convention_is_no_warrant_and_and_keeps_it_out`. Hence no combinator built
from `⊓` leaves the normal form, and K0 need only be enforced where a fact is constructed.

**Definition 3 (standing).** `standing : W → {Assumed, Stated}`, `Stated` iff `Q = ∅`. On facts:
`Unknown < Assumed < Stated`. `standing(w ⊓ w') = Stated` iff both are `Stated` **[K]**.

The built `grade()` refines standing: it is `basis.grade()` when no premise is named and `Grade::Assumed` otherwise,
and `Grade::Unknown` for an unknown. Collapsing `Stated, Proven, Bounded, Declared, Read` to `Stated` gives exactly
`standing` on every warrant **[B]** `the_built_known_reads_as_the_normal_form`.

## 1.3 The type, its order and its meaning

**Definition 4.** `Known<T, R> = R + T × W`: `Unknown(r)` or a value with a warrant. The three states of the audit's
sketch are the three standings; they are constructors and grades, not three stored shapes.

**Definition 5 (claim order, exact facts).** For `T` with equality: `Unknown(r) ⊑ k` for every `k`;
`(v, w) ⊑ (v', w')` iff `v = v'` and `w ⊑ w'`. Two unknowns are equivalent whatever their reasons: reasons explain,
they do not claim. (This is a preorder; it is a partial order on the quotient by reasons.)

**Definition 6 (views).** For `G ⊆ P`, `view_G(k) = Some(v)` if `k = (v, (b, Q))` with `Q ⊆ G`, else `None`.
`Known::value` is `view_∅`; `Known::granted(G)` is `view_G`.

**Lemma 4 (views are monotone).** `k ⊑ k'` implies `view_G(k) ⊑ view_G(k')` in the flat order (`None` below every
`Some(v)`, distinct `Some`s incomparable), for every `G`; and `standing(k) ≤ standing(k')`. **[K]**
`standing_and_every_view_are_monotone_in_the_claim_order`.

**Definition 7 (soundness of a fact).** Fix a set of *worlds*; a world `ω` gives each fact `f` a true value
`⟦f⟧(ω) ∈ T` and a set `holds(ω) ⊆ P` of premises true in it. A `Known` for `f` is *sound at `ω`* iff it is
`Unknown(r)`, or it is `(v, (b, Q))` and `Q ⊆ holds(ω)` implies `v = ⟦f⟧(ω)`. The basis does not enter soundness: it
is provenance, and it orders trust between sound facts. A producer is sound iff its output is sound at every world
compatible with its input.

This is the possible-worlds reading of an assumption-labelled fact (de Kleer's ATMS environments, 1986), restricted
to one environment per fact. The restriction is where §1.7 and §1.8 lose information; see O2.

## 1.4 The type as built (a475fc16d), and three gaps

```rust
// crates/r2source/src/confidence.rs at a475fc16d
#[must_use]
pub enum Known<T, R> { Held(Fact<T>), Unknown(R) }        // no Default, no From<T>: compile_fail doctests
impl<T, R> Known<T, R> {
    pub fn stated(value: T, basis: Basis) -> Self;
    pub fn assumed(value: T, basis: Basis, premise: Premise) -> Self;
    pub fn value(&self) -> Option<&T>;                     // no premise and a basis above a convention
    pub fn granted(&self, granted: &Premises) -> Option<&T>;
    pub fn grade(&self) -> Grade;
    pub fn mark(&self) -> Mark;
    pub fn assuming(self, premise: Premise) -> Self;
}
#[must_use] pub enum Account<C> { Complete, Open(C) }      // absent(&self) -> Absence<&C>
#[must_use] pub enum Absence<C> { Proven, Unknown(C) }
```

What holds **[B]**: off the bare convention, `value`, `granted` under each of the 256 grants and the standing behind
`grade` equal the normal form of §1.3 on every one of the 3327 warrants; `grade()` never rises and `mark()` never
falls along `⊑`, on all 597,051 comparable pairs of confidences (91 ordered pairs of bases × 3⁸ nested pairs of
premise sets), which is the whole order and not only the chain `Stated → Assumed → Unknown` that the built Kani
harness `grade_is_monotone_as_a_fact_weakens` walks.

**G1. The bare convention is representable and can be laundered.** `Known::stated(v, Basis::Convention)` builds a
held fact that grades `Assumed` and that no grant reads (`granted(P) = None`): a silent unknown with no reason. It
becomes readable the moment it is combined, with the one combinator that exists today, with any fact under any
premise:

```rust
let language = Known::<&str, ()>::stated("c", Basis::Convention);            // read by no grant
let model = Known::<&str, ()>::assumed("lp64", Basis::Convention, Premise::LP64DataModel);
let (Known::Held(language), Known::Held(model)) = (language, model) else { unreachable!() };
let both = Known::<_, ()>::Held(language.with(model, |l, m| (l, m)));
assert_eq!(both.granted(&lp64), Some(&("c", "lp64")));   // the C default, read under an unrelated premise
```

**[B]** `a_bare_convention_is_read_under_an_unrelated_premise`. This is Lemma 3 read backwards: `⊓` keeps `W` closed
only if no operand is outside `W`.

**G2. The payload answers past the gate.** `Known::Held(fact)` exposes `Fact<T>`, whose fields are public and whose
own gate ignores premises:

```rust
let assumed = Known::<u8, ()>::assumed(8, Basis::Stated, Premise::LP64DataModel);
assert_eq!(assumed.value(), None);
let Known::Held(fact) = &assumed else { unreachable!() };
assert_eq!(fact.at_least(Grade::Stated), Some(&8));      // and `fact.value` is simply 8
```

**[B]** `the_held_fact_answers_past_the_gate`. `FACT_DEFAULT` does not see it: no defaulting combinator is involved.

**G3. A proven absence can be written down.** `Absence::Proven` is a public unit variant, so
`let forged: Absence<&str> = Absence::Proven;` compiles with no account in sight. **[B]**
`a_proven_absence_needs_no_account`.

**Deltas for D836** (review items). *Revision 2:* the first draft said "all three are type-level, none needs a
lint". That holds for G1 only. G2 is closed for the gate and not for a closure (§8 B5); G3 is closed only once
`Account` itself is opaque (§8 B4). The deltas as repaired, all in the repair prototype (`known.rs`, `account.rs`):

```rust
/// A basis that is evidence about this program: every `Basis` but `Convention` (K1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub struct Evidenced(Basis);                               // private field
impl Evidenced {
    pub const fn of(basis: Basis) -> Option<Self>;         // an exhaustive match over Basis, no `_`
    pub const fn basis(self) -> Basis;
}

/// The premises a reader takes for granted. *Revision 3 (R2):* used only to read (`Known::granted`), never to
/// mint, so a fact is grant-independent; `Granted<'s>` and invariant K-G are retired (§1.7, §2.3).
pub struct Grants(Premises);                               // private field
impl Grants {
    pub const fn of(premises: Premises) -> Self;           // r2engine only: the request's policy
}

/// What a held fact rests on: a `Confidence` that is not the bare convention (K0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
pub struct Warrant(Confidence);                            // private field; no Ord (Lemma 2: `cmp` chooses)
impl Warrant {
    pub const fn of(confidence: Confidence) -> Option<Self>;   // None only for (Convention, ∅)
    pub const fn confidence(self) -> Confidence;
    pub fn and(self, other: Self) -> Self;                 // Confidence::and; closed by Lemma 3
    pub fn assuming(self, premise: Premise) -> Self;       // the union with {premise} (R2); no grant needed
    pub const fn standing(self) -> Standing;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub enum Standing { Unknown, Assumed, Stated }             // weakest first, like Mark

/// A value with its warrant. Fields private: the two *gates* are `Known::value` and `Known::granted`.
pub struct Held<T> { value: T, warrant: Warrant }

#[must_use]
pub enum Known<T, R> { Held(Held<T>), Unknown(R) }
impl<T, R> Known<T, R> {
    pub fn stated(value: T, basis: Evidenced) -> Self;     // was `basis: Basis`: closes G1
    pub fn assuming(self, premise: Premise) -> Self;       // the only way a premise enters a derived fact
    pub fn by_default(value: T, silence: Silence) -> Self; // the only mint of a bare convention (§1.6)
    pub fn granted(&self, session: &Grants) -> Option<&T>; // was `granted(&Premises)`
}

/// Who may seal an account. One variant per index, each constructed in its owner's file only (lint, §4.3).
pub enum Owner { /* LoaderWrites, DynamicTable, ProgramHeaders, OsNotes, MemoryAccesses, Edges, … */ }
pub struct Account<C>(Repr<C>);                            // opaque: no public `Complete` (closes G3)
impl<C> Account<C> {
    pub const fn open(cause: C) -> Self;
    pub const fn sealed(owner: Owner) -> Self;             // INV-A is `owner`'s lemma, stated where it seals
    pub fn derived<'a>(support: impl IntoIterator<Item = &'a Self>) -> Self;   // Lemma 6': the meet over a support
    pub fn and(self, other: Self) -> Self;
    pub fn absent(&self) -> Absence<C>;
}
pub struct ProvenAbsent(());                               // minted only by `absent` on a sealed account
pub enum Absence<C> { Proven(ProvenAbsent), Unknown(C) }
```

**What the deltas close, exactly.** *G1:* closed by the type; `Known::stated(v, Convention)` does not compile.
*G2 (the gates):* `value()` and `granted()` are the only functions that return the value by reference, and
`value()` is `None` for every fact that is not a statement. **This is not "the value leaves only through the
gates"**: a closure handed to `map` or `and_then` receives the value and can copy it into a capture, and no closure
is needed at all, since `k.meet(stated(c)).standing() ≠ Unknown` iff `k` holds `c` **[E2]**
`b5_what_a_closure_or_a_meet_lets_out_and_what_it_does_not`. What does hold is a congruence, Lemma G (§8 B5):
`value()` of anything built from facts by the combinators is a function of the `value()` views of those facts
**[E2]**. The side-effect leak is a lint's job (§4.3, `FACT_ESCAPES_COMBINATOR`), not a type's. *G3:* closed in
three layers, none of which the type gives alone (§8 B4): (i) outside r2source a `ProvenAbsent` comes only from
`absent` on a sealed account (four `compile_fail` doctests **[E2]**); (ii) a sealed account comes only from
`sealed(owner)` or from `derived` over sealed ones; (iii) an `Owner` variant is named in exactly one file. (iii) is
a lint with an exact, empty baseline, and INV-A for that file is a lemma someone proves. The first draft's
Theorem 4(c) stopped at (i) with a public `Account::Complete`, where `Account::Complete.absent()` forges the proof.

`Confidence` stays the one owner of basis and premises (the review's point): `Warrant` and `Evidenced` are witnesses
over it in the style of the existing sealed `Citation` and `Never`, not second representations. `Fact<T>` keeps its 28
sites until D4 folds them; the folding rule is K0: *each bare-convention `Fact` names its premise or becomes
`Unknown` with a reason*. The sites today **[read]**: `r2types/src/function_facts/mod.rs:40,78`,
`r2types/src/parameter_types.rs:162`, `r2source/src/contracts.rs:1824`, `r2ssa/src/recover_interface.rs:210`
(`StackSlotRead::Unread => Basis::Convention`, the S8 site).

Name clash to settle in the same change: the Dylint crate's item table is an enum also called `Known`
(`tools/dylints/r2sleigh_lints/src/named.rs`); the built lint already refers to the evidence type as
`Known::FactKnown`. Harmless, but every reader trips on it once.

## 1.5 Combinators and the laws they obey

Signatures (to add to `impl Known`; all are in the prototype `/tmp/known-proto/src/known.rs`):

```rust
impl<T, R> Known<T, R> {
    pub fn standing(&self) -> Standing;
    pub fn warrant(&self) -> Option<Warrant>;
    pub fn reason(&self) -> Option<&R>;
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Known<U, R>;
    pub fn and_then<U>(self, f: impl FnOnce(T) -> Known<U, R>) -> Known<U, R>;
    pub fn zip<U>(self, other: Known<U, R>) -> Known<(T, U), R>;
    pub fn map_reason<S>(self, f: impl FnOnce(R) -> S) -> Known<T, S>;
    /// Under `premise`: the warrant gains it (law LU). The only way a premise enters a derived fact; minted only
    /// in the premise's owner module (`MINTED_OUTSIDE_OWNER`, §4.3). *Revision 3:* no `Granted` (K-G retired).
    pub fn assuming(self, premise: Premise) -> Self;
    /// The convention's value where every record class that could say otherwise is proven silent (§1.6).
    pub fn by_default(value: T, silence: Silence) -> Self;
}
impl<T: Eq, R: Reason> Known<T, R> {                       // `Eq`, not `PartialEq` (§8 G9): NaN ≠ NaN
    /// Agreement: the value both carry, resting on both; `R::conflict()` where they differ.
    pub fn meet(self, other: Self) -> Self;
}
/// Why a fact is unknown: a commutative idempotent monoid (§1.5, "Reasons"). *Revision 2:* was
/// `Clone + Ord` with `conflict()` greatest and reasons combined by `min`, which erases a budget (§8 B1).
pub trait Reason: Clone + Eq {
    /// Two operands disagreed and neither gave a cause: the identity of `combine`.
    fn conflict() -> Self;
    /// What an accumulator reads as when no source spoke at all.
    fn unsourced() -> Self;
    /// The cause of an unknown with two unknown operands. Associative, commutative, idempotent.
    fn combine(self, other: Self) -> Self;
}
/// Proof that every record class `premise` yields to holds no record (§1.6). Private fields.
pub struct Silence { premise: Premise }
impl Silence {
    /// One proven absence per class of `yields_to(premise)`; the first class with none is the error, and a
    /// premise that names no convention is one too.
    pub fn of(premise: Premise, proofs: &[(EvidenceClass, ProvenAbsent)]) -> Result<Self, Unlicensed>;
}
```

Definitions, with `k = (v, w)` or `Unknown(r)`:

- `map f`: `(v, w) ↦ (f v, w)`; `Unknown(r) ↦ Unknown(r)`.
- `and_then f`: `Unknown(r) ↦ Unknown(r)`; `(v, w) ↦` `Unknown(r')` if `f v = Unknown(r')`, and `(u, w ⊓ w')` if
  `f v = (u, w')`.
- `zip`: `((v, w), (u, w')) ↦ ((v, u), w ⊓ w')`; if either is unknown, the leftmost unknown's reason.
- `meet`: `((v, w), (v', w')) ↦ (v, w ⊓ w')` if `v = v'`, else `Unknown(conflict())`; one unknown gives that
  unknown; two give `Unknown(combine(r, r'))`.
- `assuming p`, `p` granted: `(v, (b, Q)) ↦ (v, (b, Q ∪ {p}))`; `Unknown(r) ↦ Unknown(r)`.
- `by_default(v, silence(p))`: the constant `(v, (Convention, {p}))`. It takes no `Known` argument: it is a mint,
  not a combinator, and it can be called only with a `Silence` (§1.6). *Revision 2:* replaces
  `or_assume(v, p)`, which fired on any `Unknown`, a conflict or a budget included (§8 B6).
- `restricted(G)` is **deleted**. It applied a grant when a fact was read; the grant is now applied when the
  premise is attached (`Grants::grant` returns `None` and the caller answers `Unknown(Ungranted(p))`), which is
  `restricted` before every combinator. LR1 below is what made that the right order.

`Known<T, R>` is, mathematically, the writer monad over the meet-semilattice `(W, ⊓)`, whose top `(Stated, ∅)` is
itself a warrant (§8 G14; the first draft wrote `W ∪ {⊤}`), composed with the error
monad over `R` (Moggi 1991). The laws below are that structure's, minus the one piece that must stay out of the API.

**Laws that hold.**

| Id | Law | Status |
|---|---|---|
| LF1, LF2 | `map id = id`; `map (g ∘ f) = map g ∘ map f` | **[P]** by definition: `map` touches only the `T` component |
| LM1 | `k.and_then(f).and_then(g) = k.and_then(\|v\| f(v).and_then(g))` | **[K]** `and_then_is_associative_…` (`f`, `g` symbolic as two facts each) |
| LM2 | `warrant(k.and_then(f)) ⊑ warrant(k)`: a conclusion never rests on less than what selected it (no laundering) | **[K]** `and_then_never_rests_on_less_than_its_receiver` |
| LA1 | `a.zip(b) = a.and_then(\|x\| b.map(\|y\| (x, y)))`, reasons included | **[K]** `zip_is_associative_and_is_what_and_then_derives` |
| LA2 | `zip` is associative up to re-bracketing the tuple | **[K]** same harness |
| LA3 | `zip` is commutative up to swapping the tuple **on values and warrants**; on reasons it is left-biased, by argument order, which is program text and so deterministic | **[P]** from Lemma 1 |
| LG1 | `meet` is the greatest lower bound in the claim order | **[K]** `meet_is_the_greatest_lower_bound_and_a_semilattice` |
| LG2 | `meet` is idempotent, commutative and associative **exactly, reasons included** | **[K]** same harness |
| LW1 | `k.assuming(p) ⊑ k`; `standing ≤ Assumed`; `value()` is `None` | **[K]** `weakening_only_ever_weakens` |
| LD1 | `by_default` never yields a statement: its standing is `Assumed` and `value()` is `None`. It has no `Known` argument, so it cannot replace a fact, a conflict or a budget | **[E2]** `b6_a_default_fires_on_a_proven_silence_and_on_nothing_else` (the **[K]** harness `a_default_is_never_a_statement` was of `or_assume` and is retired) |
| LR1 | Granting before combining loses nothing, and combining first does. *Revision 2:* now the invariant K-G (§2.3), not a combinator | **[E]** `granting_before_joining_loses_nothing_…` (first draft); **[E2]** `b10_a_table_minted_under_one_grant_is_not_monotone_read_under_another` |
| Mono | `map`, `and_then`, `zip`, `meet`, `assuming`, and (*Revision 3*) the strict `and`, `or`, `not` and the sequential `and_seq`, `or_seq` are monotone in each `Known` argument for the claim order. Revision 2's connectives and `Evidence::join` were not (§8 B10): they kept one warrant of two | **[K]** `map_zip_and_then_and_meet_are_monotone`; **[K3]** below |
| LU (*R2*) | Every combinator carries the **union** of the premises of the inputs it read: if `c(k₁, …, kₙ)` is held on `(b, Q)` then `Q = ⋃ Qᵢ` over the inputs read, and `b` is the weakest of their bases. No combinator chooses "the better" warrant. "Read" is exact: `and_seq`'s right operand is not read when the left is a held `false` | **[K3]** `a_combined_fact_carries_the_union_of_its_inputs_premises` |
| Mono-V (*R2*) | For **every** `G ⊆ P`, `view_G` of each combinator is monotone in each argument, and `view_G ∘ Evidence::known` is monotone in each source on consistent sources. Revision 2 had this for `G ∈ {∅, G*}` under K-G only | **[K3]** `every_combinator_is_monotone_in_every_granted_view`, `the_left_sequential_and_is_monotone_in_every_granted_view`, `evidence_is_monotone_in_every_granted_view_on_consistent_sources`; **[E3]** `u2.py` (exhaustive over 4 bases × 8 premise sets × 2 values) |
| N8 (*R2*) | **Not** a law: a short circuit over an unknown. `Held(false, w).and(Unknown) = Held(false, w)` with union where both are held is not monotone in `view_G` | **[K3]** `a_short_circuit_over_an_unknown_is_not_monotone` (`should_panic`, fails as required); **[E3]** 10464 violating triples |
| LS | each combinator preserves soundness (Definition 7), `map f` for exact `T` and any `f` | **[P]** below |

*Proof of LS.* `map`: the premises are unchanged and `f(⟦f⟧(ω))` is the true value of the derived fact. `zip`,
`and_then`, `meet`: the result's premises are `Q ∪ Q'`; if they hold at `ω` then both inputs' premises hold, so both
values are true, so the pair, the dependent value or the common value is true. `assuming`: more premises, same value.
`by_default(v, silence(p))` is sound **only if the convention is**: at
every world where `p` holds, the fact is `v`. That is the definition of the premise, and the reason the premise must
be named. ∎

**Reasons** (*Revision 2*, §8 B1). `(R, combine, conflict())` is a commutative idempotent monoid: a join-semilattice
with a least element. LG2 holds **iff `conflict()` is the identity of `combine`**. *Necessity:* if
`combine(conflict(), b) ≠ b` for some `b`, then `(Stated 0 ⊓ Stated 1) ⊓ Unknown(b) = Unknown(combine(conflict(), b))`
while `Stated 0 ⊓ (Stated 1 ⊓ Unknown(b)) = Stated 0 ⊓ Unknown(b) = Unknown(b)`. *Sufficiency:* case analysis on which
operands are held; with three unknowns it is associativity of `combine`, with a clash it is the identity law
**[E2]** `b1_meet_is_associative_exactly_when_the_conflict_is_the_identity` (three instances that satisfy the law
and one, `Loud`, that does not and is caught). The first draft had the chain instance: `combine = min` on a derived
`Ord` with `conflict()` greatest. That instance is lawful, and it is where B1 bites: **`min` keeps the least reason,
so the least reason erases every other.** With the order the draft adopted for the ADR's `TypeRefusal`
(`NoEvidence` first, "the conflict sorts last, as the ADR lists it"), `Unknown(Budget).meet(Unknown(NoEvidence))` is
`Unknown(NoEvidence)` **[RF]**, and the ADR's "every type that differs is `Unproven(Budget{..})`" is lost by one meet.

*Definition (actionable).* `A ⊆ R` is the set of causes a reader must act on (`Budget`, `Depth`, `Unreadable`,
`OpenWorld`, `Ungranted`). **Law LR-A:** `a ∈ A` implies `combine(a, b) ∈ A` for every `b`. In lattice terms `A` is an
up-set of `(R, ⊑)` where `a ⊑ b` iff `combine(a, b) = b`; the order is by how much the reason asks of the reader,
with `conflict()` least. Two lawful instances, both checked **[E2]**
`b1_reasons_are_a_commutative_idempotent_monoid_and_an_actionable_cause_is_never_erased`:

- **a chain** (`combine = min` on a derived `Ord`): the variants are declared **most actionable first**, then
  `NoEvidence`, then the conflict last. For the ADR: `Budget{..} < Depth < OpenWorld < PointeeUnknown <
  PointerOrInteger < NoEvidence < Conflict`. One cause survives a combination; which one is the declaration order;
- **a set of causes** (`combine = ∪`, `conflict() = ∅`): every cause survives. This is the instance to use when a
  reader must see two causes at once (a budget and an open world).

The ADR's `Conflict{a, b}` names two bases; a generic `meet` is parametric in `T` and cannot build the pair, so the
pair is the solver's to record where its `constrain` fails, and the generic `conflict()` is a unit variant (O15).
`PointerOrInteger` is not a conflict: it is an address sum with neither operand proven, an undecided class.

**A reason is not a channel a gate may poll.** LR-A is about two unknown operands. A deciding operand drops the
other's reason whatever `R` is: `Unknown(Budget).and(Stated(false)) = Stated(false)`, and `zip` keeps the leftmost
unknown's reason (LA1) **[E2]** `b1_a_deciding_operand_drops_the_budget_so_no_guard_may_read_reasons`. Both are right:
a decided answer does not depend on the undecided operand. So "no fact in either run is `Unknown(Budget)`" (V3's
guard in the first draft) does not detect that a budget was hit. A budget is reported by the driver that enforces
it (`fixpoint::Exhausted` at head), and V3 reads that (§2.5).

`map_reason f` keeps the claim order for every `f` (the order ignores reasons). It commutes with `meet` only when `f`
is monotone and maps conflict to conflict **[E]** (counterexample for an order-reversing `f` in
`a_reason_map_keeps_the_claim_order_…`). A layer's translation of a lower layer's refusal must therefore be monotone.

**Laws that must not hold**, each with what breaks.

**N1. No unit.** `η(v) = (v, (Stated, ∅))` satisfies `η(v).and_then(f) = f(v)` and `k.and_then(η) = k` **[K]**, so
`Known` *is* a monad on paper. Exposing `η` as `From<T>`, `pure` or `Known::new(v)` is exactly the forged basis the
contract exists to prevent: any value becomes a statement on the strongest basis. `Known` is a semimonad (a `Bind`
without `Pure`), and correspondingly an `Apply` without `pure`. The built `compile_fail` doctest for `From` stays.

**N2. No `Default`.** See Theorem 2 and Proposition N2 in §1.9: the ground is arity, not soundness.

**N3. No total extractor.** See Theorem 1 in §1.9.

**N4. Not an `Alternative`.** `a.or_else(|| b)` (take `b` when `a` is unknown) is not monotone: `Unknown ⊑ Stated(1)`
but `Unknown.or_else(Stated(0)) = Stated(0) ⋢ Stated(1) = Stated(1).or_else(Stated(0))`. Read as a deletion: remove
the evidence for `a`, and one `Stated` value turns into another. That is the audit's forbidden change, produced by a
combinator. Two monotone replacements exist: consult both and detect disagreement (`Evidence`, §1.7), or keep the
alternative strictly below every statement and license it by a proven silence (`by_default`, §1.6).

**N5. No join on `Known` itself.** A binary "combine independent evidence" on `Known` that treats an unknown as the
identity and a disagreement as `Unknown(conflict)` is not associative **[E]**
`a_join_on_known_itself_is_not_associative`:
`(Stated 0 + Stated 0) + Stated 1 = Stated 0 + Stated 1 = Unknown(Conflict)`, but
`Stated 0 + (Stated 0 + Stated 1) = Stated 0 + Unknown(Conflict) = Stated 0`. The result would depend on the order
sources arrive in, which AGENTS.md rule 7 forbids. The conflict must be remembered, so the accumulator is a larger
type than the readout.

**N6. No `Ord` on `Known`.** A derived order would rank values of `T` and warrants in one comparison. `Confidence`
has `Ord` for ranking (Lemma 2); `Known` has the claim order, which is partial and is not for sorting.

**N7. `map` is for exact values.** If `T` is a *bound* (a floor "at least these arguments", a set of instances found
so far), `map f` is sound only for `f` monotone in `T`'s own order: `floor.map(|n| n == 0)` turns "at least 0" into
"none". A bound is a newtype whose accessors are monotone; a negative over it goes through `Account` (§1.11).

## 1.6 A default is a mint licensed by a proven silence

*Revision 2.* The first draft had `or_assume(v, p)`: on any `Unknown`, the convention's value under `p`; and it
called this "Reiter's default rule (1980)". It is not (§8 B6). Reiter's normal default `: f = v / f = v` is
applicable only if `f = v` is *consistent* with what is known. `or_assume` fired on every unknown, so with two notes
stating OpenBSD and FreeBSD (a conflict, `Unknown`) it answered `Assumed(Linux)` against both **[RF]**. It also made
forgetting raise a fact (C1 of §2.2). Both go with the combinator. What replaces it is not a combinator.

**Definitions.** A *record class* `c` is a kind of container record that can state a fact (`EvidenceClass`: an OS
note, the `EI_OSABI` byte, `DW_AT_language`, a data-model row). Each class has an index in the sense of §1.11: the
true set `D_c` of records the image holds, the held set `H_c ⊆ D_c` the reader produced, and an account. For a
premise `p` that names a convention ("the kernel is Linux"), `yields_to(p)` is the finite list of classes whose
records can state the fact the convention is about; the table is §2.3's, owned by r2source beside `Premise`, an
exhaustive match. A *silence* for `p` is one `ProvenAbsent` per class of `yields_to(p)`: proof that `D_c` holds no
record on the question. By Theorem 4(c) each comes from a sealed account, so a silence exists only where every
class was read whole and found empty.

```rust
/// `None` for a premise that names no convention (a hypothesis): it licenses no default at all.
pub const fn yields_to(premise: Premise) -> Option<&'static [EvidenceClass]>;   // exhaustive over Premise
pub enum Unlicensed { NotAConvention(Premise), Unproven(EvidenceClass) }
impl Silence { pub fn of(premise: Premise, proofs: &[(EvidenceClass, ProvenAbsent)]) -> Result<Self, Unlicensed>; }
impl<T, R> Known<T, R> { pub fn by_default(value: T, silence: Silence<'_>) -> Self; }   // (value, (Convention, {p}))
```

**Proposition D (`by_default` is the applicability of the normal default, proven).** Let `Th(E)` be the statements
of all records the image holds on the fact `f` (the true sets `D_c`, `c ∈ yields_to(p)`), and assume the table is
exhaustive: no other record states `f`. Then exactly one of four cases holds, and `by_default(v, ·)` can be called
in the first only:

1. *Every `D_c` is empty and every account is sealed.* `Th(E)` says nothing of `f`, so `f = v` is consistent with
   it and the default is applicable. A silence exists; the fact is `Assumed(v, {p})`.
2. *Some record states a value.* The engine reads it: `Stated(v')`. If `v' ≠ v` the default is inapplicable; if
   `v' = v` it is redundant. No silence exists (`H_c` is non-empty, so no proof of absence for `c`).
3. *Two records disagree.* `Th(E)` is inconsistent and nothing is consistent with it. The engine answers
   `Unknown(conflict())` from the join (§1.7). No silence exists.
4. *Some account is open and nothing is held.* Whether `f = v` is consistent with `Th(E)` is undecided by what was
   read. No silence exists; the engine answers `Unknown` with the open account's cause.

*Proof.* The cases partition the states of the indexes (INV-P and INV-A, §1.11). In case 1, `Silence::of` succeeds
by construction. In cases 2 and 3 some `H_c` is non-empty, so `lookup` on that class answers `Present`, never
`Absent(Proven)`. In case 4 an open account's `absent()` is `Unknown` (Theorem 4a). So `Silence::of` returns `Err`
in cases 2 to 4. A premise that names no convention (`UbFreeSource`, `ClosedWorld`, …) has no list and no default:
`Silence::of` answers `NotAConvention` whatever is proven. ∎ **[E2]**
`b6_a_default_fires_on_a_proven_silence_and_on_nothing_else`: two classes, three
kernels, every held set and both account states (256 states); the fact is `Assumed` iff case 1, and the two-note
conflict is `Unknown(conflict())`. Two seeded faults are caught (a silence that skips the check; a "proof" from an
open account).

**Corollary D1 (forgetting mints no default).** Forget a record: it leaves `H_c` and the account of `c` opens.
Then no silence for `p` exists, so the fact is `Unknown`. A default therefore never *appears* on forgetting, in any
view, and LD1 with Theorem 4(b) gives monotonicity of both views without an exception clause (§2.3) **[E2]** (the
same test, every single forgetting from every consistent state).

**Where this departs from Reiter (1980), and why.** (i) Consistency is decided against a finite table of record
classes, not against a first-order theory, where it is not even semi-decidable; the price is that the table must be
exhaustive, which is O11's review. (ii) The conclusion is not added to the theory. It is held under the premise's
name (`Assumed(v, {p})`), as an ATMS assumption is (de Kleer 1986) or a Theorist hypothesis (Poole, "A logical
framework for default reasoning", *Artificial Intelligence* 36, 1988; from memory): a reader who does not grant
`p` sees nothing. (iii) One default per fact and no default about another default's justification, so there is one
extension and no choice between extensions to make deterministic. (iv) Applicability must be *proven*: Reiter's
rule applies when the negation is not derivable, which an engine with unread tables cannot know; case 4 is the
difference, and it is the audit's bug class I2/I4/E1 ("no note means Linux").

**What a default costs under the grant** (*Revision 3*). The default is minted whatever the session grants; every
fact derived from it carries `p` (LM2, LU). A session that does not grant `p` reads it through `granted` as `None`
and prints "assumed under `p`"; `value()` never reads it.

## 1.7 Independent evidence: `Evidence<T, R>`

```rust
/// Independent statements of one fact, joined. A semilattice, so arrival order cannot show.
#[must_use]
pub struct Evidence<T, R> { stated: Slot<T>, assumed: Slot<T>, reason: Option<R> }   // fields private
enum Slot<T> { Empty, One(T, Warrant), Clash }

impl<T: Eq, R: Reason> Evidence<T, R> {                    // `Eq`: §8 G9
    pub const fn none() -> Self;                           // no source has spoken; takes no reason (§8 B1)
    pub fn of(source: Known<T, R>) -> Self;                // one source
    pub fn join(self, source: Known<T, R>) -> Self;        // by definition `self.merge(Self::of(source))`
    pub fn merge(self, other: Self) -> Self;
    pub fn known(self) -> Known<T, R>;                     // the readout
    pub const fn contradicted(&self) -> bool;              // two statements differ
    pub fn refuted(&self) -> Option<Premises>;             // a statement disagrees with an assumption: its premises
}
```

`Slot::merge`: `Empty` is the identity; `Clash` absorbs; `One(v, w) · One(v', w')` is `One(v, better(w, w'))` if
`v = v'` and `Clash` otherwise. `better` is the greater under (standing, then `Confidence::cmp`). `join` puts a
statement in the `stated` slot, an assumption in the `assumed` slot, an unknown's reason into `reason` by
`combine`, lifted to `Option` with `None` the identity (`None · x = x`, `Some(a) · Some(b) = Some(combine(a, b))`).
Readout `known()`:

| `stated` | `assumed` | readout |
|---|---|---|
| `One(v, w)` | anything | `(v, w)`: a statement outranks every assumption, including a clash among them |
| `Empty` | `One(v, w)` | `(v, w)` |
| `Clash` | anything | `Unknown(conflict())` |
| `Empty` | `Clash` | `Unknown(conflict())` |
| `Empty` | `Empty` | `Unknown(r)` if `reason` is `Some(r)`; `Unknown(R::unsourced())` if no source spoke at all |

**Theorem (Evidence is a semilattice with an identity).** `merge` is idempotent, commutative and associative,
`none()` is its identity, and `e.join(k) = e.merge(none().join(k))` for every `e` and `k`.

*Revision 2 (§8 B1).* The first draft had `none(reason: R)` and claimed `e.join(k) = e.merge(none(r).join(k))`.
With `reason: R` merged by `min` that identity holds for all `e`, `k` iff `r` is the greatest reason: for a held `k`
the left reason is `e.reason` and the right one `min(e.reason, r)`. The greatest reason is `conflict()`, and
`none(conflict())` reads "conflict" where no source disagreed. So no seed is both neutral and honest. The Kani
harness seeded only with the least reason and could not see it. The repair removes the seed: "no source spoke" is
`None`, outside `R`, and the readout names it (`R::unsourced()`). The identity is then the definition of `join`.

*Proof.* `Evidence` is a product of three components merged pointwise; a product of semilattices with identities is
one. `Option<R>` under the lifted `combine` is the semilattice `R` with a new least element adjoined, which is a
semilattice with identity `None`. For a slot, order `Slot<T>` by `Empty < One(v, w) < Clash` and
`One(v, w) ≤ One(v', w')` iff `v = v'` and `w ≤ w'` in the *total* order behind `better`. This is a partial order in
which every pair has a least upper bound: for equal values it is `One(v, max(w, w'))`, for different values the only
common upper bound is `Clash`. `merge` computes that least upper bound, with `Empty` the least element, and a binary
join of a partial order is idempotent, commutative and associative. Reflexivity of `=` on `T` is used for
idempotence (`One(v, w) · One(v, w) = One(v, w)` needs `v = v`): hence `T: Eq`. With `T: PartialEq` and `T = f64`,
`One(NaN, w) · One(NaN, w) = Clash` **[RF]**; the bound `Eq` makes that a compile error **[E2]** (doctest). ∎

Machine checks. The whole, for **every** seed `e` (not the least one): identity, idempotence, commutativity,
`join = merge ∘ of`, and associativity on a spread sample of triples, over two reason instances (a set of causes
and a chain) **[E2]** `b1_evidence_is_a_commutative_idempotent_monoid_for_every_seed`; a left-biased `combine`
seeded as a fault is caught. The two slot components are unchanged from the first draft, and its harnesses stand
for them: one slot's idempotence, commutativity, identity and absorbing element **[K]**
`a_slot_merge_is_idempotent_and_commutative_with_a_bottom_and_a_top`; `better` is a total order's choice **[K]**
`better_is_the_lesser_under_a_key_that_tells_warrants_apart` and **[E]** on every pair of the 3327 warrants. The
first draft's `evidence_merge_is_associative` and `evidence_merge_is_idempotent_and_commutative_and_join_is_merge`
**[K]** were proved of `reason: R` under `min`; they are proofs of the chain instance's `Some` case only and must
be rerun on the repaired type before D836 cites them (not done here: no Kani run in this revision).

**`refuted()`.** If the `stated` slot holds `v` and the `assumed` slot holds `v' ≠ v`, the readout is the statement
(row 1), and the assumption's premise set cannot all hold in this world: it is a nogood in de Kleer's sense.
`refuted()` returns it so the session can say "premise `p` is contradicted by a record" instead of silently
outranking it **[E2]** `b10_a_statement_that_disagrees_with_an_assumption_names_the_refuted_premises`.

**Lemma 5 (a new source never lowers a statement).** If `e.known()` is `Stated(v)` on basis `b`, then
`e.join(k).known()` is `Stated(v)` on a basis no weaker, **unless** `k` states a different value, and then the
evidence is `contradicted()` and stays so under every further join; a contradiction is never read as a value.
**[K]** `a_new_source_never_lowers_a_statement_and_a_contradiction_is_never_a_value`.

Why two slots and not one with `better`: with one slot, a basis-first choice lets a removal raise the standing
**[E]** `choosing_by_basis_first_would_let_a_removal_raise_the_standing`. Separating statements from assumptions
makes "statement first" structural, not a tie-break rule a later edit can reorder.

**What the join loses, exactly** (*Revision 3, ruling R2*). Revision 2's assumed slot kept one warrant, chosen by
`better`; with `a = Assumed(1, {p₁})`, `b = Assumed(2, {p₂})` and `G = {p₁}` the join read `None` where `a` alone read
`Some(1)` **[E]**, and two agreeing assumptions on incomparable premises kept the one `cmp` preferred, so a session
granting only the other lost the value. R2 rules that a join carries the **union** of the premises of its sources.
The repaired slot is:

```rust
// crates/r2source/src/evidence.rs (the assumed tier; the stated tier and `reason` are as above)
enum AssumedSlot<T, R> { Empty, Held(T, Warrant), Unknown(R) }   // no `better`, no `Clash`: a clash is `Unknown(R::conflict())`
impl<T: Eq, R: Reason> AssumedSlot<T, R> {
    /// The meet of `Known` (§1.5): equal values on `w ⊓ w'` (the weaker basis, the union of premises), unequal ones
    /// `Unknown(conflict())`, and **strict**: an unknown source leaves the tier unknown.
    fn join(self, source: Known<T, R>) -> Self;
}
```

The readout is: a held statement tier decides (Lemma 5, unchanged); otherwise a held assumed tier; otherwise the
reason. A source the account proves silent is no source and is never joined; an unknown source (an open account,
a budget) is joined and keeps the tier unknown. *Why strict:* skipping an unknown source is "the better one" over
time. With sources `{Assumed(1, {p}), Unknown}` a lenient join reads `1` under `{p}`; resolve the unknown to
`Assumed(1, {q})` and the union `{p, q}` reads nothing under `{p}`: a gain of evidence lost a value. Seeded as a
fault in the Kani model, the lenient join is caught **[K3]** (`kani.seeded-lenient.out.txt`: `1 of 350 failed`).

**Theorem 5″ (the join is monotone in every view).** Let `E` be a consistent set of sources (every held one states
one value `v`), `E'` obtained by weakening one source in the claim order (forgetting is weakening to `Unknown`), and
`G ⊆ P` any set. Then `view_G(known(E')) ⊑ view_G(known(E))`. *Proof.* Cases on the tier that decides at `E'`.
(i) The stated tier holds `v` at `E'`: its sources are a subset of `E`'s held statements (weakening removes or
weakens one), so it holds `v` at `E`, both on `∅`, and both views are `Some(v)`. (ii) The stated tier is empty or
unknown at `E'` and the assumed tier is held, `(v, (b', Q'))`: `Q'` is the union over the assumed sources of `E'`,
each held. At `E` the stated tier either holds `v` (view `Some(v)`, done) or not; then the assumed sources of `E`
are those of `E'` with one possibly stronger, all held (strictness: if one were unknown at `E` it is unknown at `E'`
too, since weakening never turns an unknown into a held source), so the union `Q ⊆ Q'` and `view_G` at `E` is
`Some(v)` whenever it is at `E'`. (iii) Otherwise `view_G(known(E')) = None`, below everything. ∎ **[P]**,
**[K3]** `evidence_is_monotone_in_every_granted_view_on_consistent_sources` (three sources, every weakening),
**[E3]** 1290408 weakenings, 0 violations. On inconsistent `E` the property is false and was never claimed
(Definition 9's hypothesis; **[E3]** without the restriction: 2005056 violations, all of them a conflict resolved
by forgetting one side).

*Revision 4* (adversary B10, counterexamples 1 and 2). Two things Theorem 5″ used and did not enforce are now
rules, and its hypothesis is replaced by a proved limit.

**Rule F (forgetting is weakening in place, never removal).** An `Evidence` is indexed by `EvidenceClass`
(r2abi::statement, Q1's (a′)) with **one slot per class that bears on the fact**, fixed by the fact's kind, not by
what the boundary happened to hand over: `Evidence::of_classes(kind)` creates every slot `Unknown(NotRead)`, and
`join` only overwrites a slot. A table the boundary could not read is its slot left `Unknown(Unreadable)`; a table
proven silent is `Stated(ProvenAbsent)` from the `Lookup`. There is no constructor from a `Vec` and no way to drop a
slot, so "a shorter `Vec`" (§1.10's last paragraph) is not expressible. Adversary counterexample 1 (`Held(1,{P})`
and `Held(1,{Q})` meet to `Held(1,{P,Q})`, invisible under `view_{P}`; dropping the second source made it visible)
is then the weakening of slot 2 to `Unknown`, and strictness makes the meet `Unknown`: `view_{P}` stays `None`.
**[run]** `formal-evidence-opsem-r4/ev_limits.py`: over every source set of size ≤ 3 on 2 values and 3 premises,
removal breaks monotonicity 16710 times; weakening in place, 0 times under Theorem 5‴'s hypothesis.

**Theorem 5‴ (monotone in every view, with its limit).** Let `E` be a slot vector whose stated slots do not
disagree, `E'` obtained by weakening one slot in the claim order, and `G ⊆ P` any set that grants **no premise
refuted at `E`** (`G ∩ ⋃ refuted(E) = ∅`, where `refuted` is the readout's list of premise sets whose assumed value
a held statement contradicts). Then `view_G(known(E')) ⊑ view_G(known(E))`. *Proof.* As 5″'s (i)–(iii), with one
added case: at `E'` the stated tier is unknown and an assumed `(v', Q')` is held with `v' ≠` the value `E` stated.
Then `Q'` is refuted at `E`, so `Q' ⊄ G` by hypothesis and `view_G(known(E')) = None`. ∎ **[P]**; **[run]**
`ev_limits.py`: 0 violations under the hypothesis; 1182 violations, every one with a granted refuted premise, when
it is dropped (adversary counterexample 2 is one).

**The limit is necessary (Proposition L).** No readout that lets a granted assumption decide can be monotone in a
view that grants a refuted premise. *Proof.* Take `hi = {Stated(1), Assumed(0, {P})}` and `lo = {Unknown,
Assumed(0, {P})}`, `G = {P}`. `lo` is also the slot vector of a program in which the statement was never readable
and `P` holds, where `view_{P}` must be `Some(0)` for the assumption to be usable at all; the readout sees only
`lo`, so `view_{P}(lo) = Some(0)`, while `view_{P}(hi) = Some(1)` because a statement beats an assumption. `0` and
`1` are incomparable. ∎ So R2's "every granted view" is read as "every view whose grant the evidence does not
refute", and the engine enforces it: `Evidence::refuted()` is a fact, r2engine removes a refuted premise from the
session's `Grants` **for that fact** and prints `premise P refuted by <basis>` in the proof line. Two disagreeing
statements are `Unknown(Conflict)` and outside the theorem (one of them is false; that is H-stated's failure, a
container defect reported, not a premise).

**Kani** (added to §8.2's design): `forgetting_a_slot_is_weakening_in_place` (an `Evidence` built by
`of_classes`; every slot weakened to every lower claim; monotone under every `G` that grants no refuted premise),
`#[kani::should_panic] removing_a_source_is_not_monotone` (the counterexample-1 shape, kept as the negative), and
`#[kani::should_panic] a_view_granting_a_refuted_premise_is_not_monotone` (Proposition L's pair).

What R2 costs: a fact two independent assumptions support is read only by a session that grants both. The
lossless structure is still de Kleer's label (a set of minimal environments per value); that is O2, not needed for
soundness or monotonicity.

**Rule (grant at the mint): retired** (*Revision 3*). Revision 2 made every source minted under the session's grant
`G*` (invariant K-G) because `better` made views other than `G*` non-monotone. Under R2 every view is monotone
(Mono-V), so a fact does not depend on the grant at all: **facts are grant-independent, views are grant-dependent.**
`assuming` takes a `Premise` (as D836 built it), `Silence::of` takes the premise and its proofs (no `Granted`),
and `G*` leaves the query key (O14 closes): one fact table per program, read under any grant. The refuter's
`b10_a_table_minted_under_one_grant_is_not_monotone_read_under_another` becomes a positive test: minted under any
grant, read under any other, monotone **[K3]**.

## 1.8 `Known<bool, R>`: strict connectives, and McCarthy's sequential ones (*Revision 3, ruling R2*)

```rust
impl<R: Reason> Known<bool, R> {
    pub fn and(self, other: Self) -> Self;                       // strict: both held, value a ∧ b on w ⊓ w'; else unknown
    pub fn or(self, other: Self) -> Self;                        // strict: both held, value a ∨ b on w ⊓ w'; else unknown
    pub fn not(self) -> Self;                                    // the other value on the same warrant
    pub fn and_seq(self, then: impl FnOnce() -> Self) -> Self;   // a held false decides on its own warrant; true reads `then`
    pub fn or_seq(self, then: impl FnOnce() -> Self) -> Self;    // a held true decides on its own warrant; false reads `then`
}
```

Revision 2 had Kleene's strong connectives (K3, Kleene 1952 §64): a held `false` decided `and` alone, on "the
`better`" warrant when both sides decided. Ruling R2 forbids the choice, and the union it requires is incompatible
with the strong short circuit: `a = Assumed(false, {p})`, `G = {p}`: `a.and(Unknown)` reads `false`; resolve the
unknown to `Assumed(false, {q})` and the union `{p, q}` reads nothing under `{p}` (the refuter's B10 instance, with
union in place of `better`). This is law N8 (§1.5): no monotone connective both unions premises and decides past an
unknown operand **[K3]** (`should_panic`) **[E3]**. The two monotone choices are kept, each with its use:

- **`and`, `or` (Bochvar's internal, "weak Kleene", connectives).** Strict in `Unknown`; a held result rests on
  both operands, `(min basis, Q ∪ Q')` (law LU). Commutative, associative, idempotent on values and warrants;
  reasons combine by `R::combine` (B1's monoid). De Morgan holds exactly with `not` **[E]** (unchanged:
  `kleene_negation_is_an_involution_and_de_morgan_holds_with_its_warrants`, whose instances with an unknown operand
  now read unknown on both sides). Use: a conjunction of independent facts, neither of which is evaluated "first".
- **`and_seq`, `or_seq` (McCarthy 1963, the left-sequential connectives).** `a.and_seq(|| b)` is
  `a.and_then(|x| if x { b } else { η(false) })`: when `a` is a held `false`, `b` is **not an input** and the result
  is `a`; when `a` is a held `true`, the result is `b` on `w_a ⊓ w_b`; an unknown `a` is unknown. It is an `and_then`,
  so LM1, LM2 and LS cover it with no new law, and it is monotone in each argument in every view **[K3]**
  `the_left_sequential_and_is_monotone_in_every_granted_view`. It is not commutative: the order is the program's
  (a guard and what it guards), which is program text and so deterministic. Use: "`x` is a pointer and `*x` is
  read-only" where the second fact is computed only under the first.

Soundness (LS) for both: if every premise of a held result holds at `ω`, every input read holds there, and the
value is the connective of the true values **[K3]** `a_granted_result_has_granted_inputs`. What strictness costs:
`false ∧ unknown` is unknown. A caller that needs the short circuit states which operand is the guard (`and_seq`),
and so states why the other is not an input; nothing else decides past an unknown.

The two-valued idioms and what they become: `a && b` over facts is `a.and(b)`; `!x.is_some_and(p)` is
`x.map(p).not()`; `opt.is_none()` asked of a lookup is `Account::absent` (§1.11), never a `map`.

## 1.9 Why there is no `Default` and no `unwrap_or`

**Theorem 1 (no total extractor is monotone).** Let `|T| ≥ 2` and let `e : Known<T, R> → T` be right on statements:
`e(Stated(v)) = v`. Then `e` is not monotone from the claim order to the discrete order on `T`.

*Proof.* Let `t₀ = e(Unknown(r))` and pick `v ≠ t₀`. `Unknown(r) ⊑ Stated(v)`, but `e(Unknown(r)) = t₀` and
`e(Stated(v)) = v` are distinct, hence incomparable in the discrete order. ∎ **[E]**
`no_total_extractor_is_monotone` (every one of the `|T|` constant defaults fails).

The discrete order is the right codomain: it is the order in which "one `Stated` value must not turn into another"
is monotonicity. So `unwrap_or(d)`, `unwrap_or_default()`, `unwrap_or_else(f)`, `map_or(d, f)` and a hand-written
`match { Some(v) => v, None => d }` over `value()` or `granted()` all have the same defect: whatever is computed from
the returned `T` is graded by the consumer's own basis, the default has become a value with a pedigree, and removing
the evidence changes it. This is the mechanism of I4, I6, I7, I9, E1 and T1.

**Corollary (two monotone total readings, and the one that is sound without the premise).** *Revision 2 (§8 B2).*
Let `T` be ordered by information, with a weakest claim `⊤_T` that every value refines (a may-set with "everything",
a span with `Whole`), and call a total reading `e : Known<T, R> → T` *monotone* if `k ⊑ k'` implies `e(k')` refines
`e(k)`. The first draft said `or_weakest` (`v` on `Stated(v)`, `⊤_T` otherwise) is "the only monotone total
reading". It is not. The *trusting* reading `e'` (`v` on any held fact, `⊤_T` on `Unknown`) is total and monotone too,
and differs from `or_weakest` on every assumed fact with `v ≠ ⊤_T`: 9,945 of the 13,310 elements of the refuter's
universe **[RF]** (the count is `13·255·3`, and `(12 + 13·255)·4 + 2 = 13,310`, **[E2]**). What singles `or_weakest`
out is soundness, not monotonicity:

**Proposition W.** Let `X ⊆ T` be the exact values (those a fact can truly have), and suppose `⊤_T` is the only
element every `x ∈ X` refines. Call `e` *premise-free sound* if, whenever `k` is sound at `ω` (Definition 7), the
true value refines `e(k)`. Then `or_weakest` is premise-free sound, and every premise-free sound `e` has
`e(k) = ⊤_T` on every assumed and every unknown `k`; so `or_weakest` is the pointwise most informative one.

*Proof.* Soundness of `or_weakest`: on `Stated(v)` the fact is `v` at every world where `k` is sound; elsewhere it
returns `⊤_T`, which everything refines. Now let `k = (v, (b, Q))` with `Q ≠ ∅` and let `x ∈ X`. There is a world
where some premise of `Q` fails and the fact is `x` (a premise is a hypothesis about the world, not a theorem); `k`
is sound there vacuously, so `x` refines `e(k)`. This holds for every `x ∈ X`, so `e(k) = ⊤_T`. For `Unknown` the
same with no premise at all. ∎ **[E2]** `b2_two_monotone_total_readings_and_the_one_that_is_sound_without_the_premise`.

`e'` is sound exactly at the worlds where the premises hold. That is a legitimate reading *when the result keeps
the warrant* (`granted(G*)` inside `and_then`, LM2). Used bare, it is the laundering of G2, and **no monotonicity
test can see it**: EM-S and EM-G pass. It is `FACT_DEFAULT`'s case (c) and nothing else's (§4.3).

```rust
/// A claim type with a claim that says nothing: every value of the type is no weaker.
pub trait Weakest { fn weakest() -> Self; }
impl<T: Weakest, R> Known<T, R> { pub fn or_weakest(self) -> T; }   // Assumed and Unknown read as weakest()
```

This is how Part 3 consumes an unknown count or direction (`Span::Whole`) without a default: the fallback is the top
of an over-approximation, not a guess. `or_weakest` drops the reason, so it is for the inside of an analysis; a
reported fact keeps its `Known`.

**Theorem 2 (sound constants).** Let `c : Known<T, R>` be a constant.
(a) If for every premise set `Q` the fact takes at least two values among the worlds where `Q` holds, then `c` is
sound at every world iff `c = Unknown(r)`.
(b) If `p` is a convention for the fact (the fact is `v` at every world where `p` holds), then `(v, (b, Q))` with
`p ∈ Q` is sound at every world as well.

*Proof.* (a) `Stated(v)` and `Assumed(v, Q)` are unsound at a world satisfying `Q` where the fact is `v' ≠ v`.
(b) Where `Q` holds, `p` holds, so the fact is `v`. ∎

*Revision 2 (§8 G1, B3).* The first draft had (a) alone and drew "so `Default` could only return `Unknown(r)`" from
it. (a)'s hypothesis fails exactly for a conventional fact, which is where the audit's defaults live (I2, I4, E1):
by (b) a sound constant *exists* there. What excludes `Default` is not soundness. It is arity:

**Proposition N2 (no grounded constant).** In an engine with Proposition D (§1.6), a held fact
`(v, (Convention, {p}))` is minted only by `by_default(v, silence)`, and a `Silence` is built from one
`ProvenAbsent` per class (image inputs; *Revision 3:* no `Granted`, K-G being retired, §1.7). `Default::default()`
takes no input. A `Default` could still call `Known::assumed(v, basis, p)`, which takes no evidence either; that is
why `Known::assumed` is minted only in a premise's owner module (`MINTED_OUTSIDE_OWNER`, §4.3) and why a written
`Default` is `FACT_DEFAULT`'s (§4.3): the argument is a lint's, as Revision 2 already said of containers. So the only
value an `impl Default for Known` can return is `Unknown(r)`, with a reason no producer gave. `Grade::Unknown` is
documented as "asked, and nothing answers"; a defaulted unknown was never asked. This is groundedness (GR, §2.3)
applied to the type's own constructor.

**What the missing `Default` does and does not make structural.** The first draft: "with no `Default` on `Known`,
`#[derive(Default)]` on any struct holding one does not compile". False as soon as the struct holds the fact inside
a standard container: `Option<Known<…>>`, `Vec<Known<…>>` and `BTreeMap<_, Known<…>>` are `Default` whatever
`Known` is, so the derive compiles **[RF]**. At head, `ProofClauses` derives `Default`
(`r2dec/src/render/proof.rs:684`, with `Arity` at `:634` and `ResultState` at `:642`, **[read]** at 4858bf4f7), so
D1 ("0 parameters and void" from `ProofClauses::default()`) is not made impossible by the type. The principle that
is true: **a container of facts is an index (§1.11), and its empty value is the claim that nothing was recorded.**
`None` and the empty `Vec` say `H = ∅` and say nothing of the account. So:

- *structural:* an index type holds its `Account` beside its container, and `Account` has no `Default` (it is
  opaque and needs an owner or a cause). A struct holding such an index cannot derive `Default`. This covers
  every fact collection once it is an index;
- *lint:* `FACT_DEFAULT` (e) must fire on a **derived or written** `Default` for any type whose fields, through
  generic arguments and local ADTs, reach a fact type, and on `Default::default()`, `unwrap_or_default`,
  `mem::take` and `..Default::default()` at such a type (§4.3). The first draft's (e) covered written impls only,
  on the false ground that a derive cannot compile.

## 1.10 How `Option`, `bool` and two-valued enums map

General rules.

| Old shape | What it conflates | New shape |
|---|---|---|
| `Option<T>`, `None` = "not found" | absent and unknown | `Known<T, R>`; `None` is `Unknown(r)` unless a witness of absence exists, and then the fact is `Known<Option<T>, R>` with `Stated(None)` |
| `bool` from `any(p)` over records | nothing, for `true` | `true` is `stated`; `false` is `stated` only under a sealed account, else `Unknown(cause)` |
| `bool` from `all`, `!any`, `is_empty`, `is_none`, `!contains` | "none recorded" and "none exist" | `Account::absent` (§1.11) |
| `bool` from a deny-list `!matches!(op, A \| B)` | "not listed" and "harmless" | a predicate on the operation's row (Part 3) |
| two-valued enum where one value doubles as "don't know" (`Read \| Unread`, `Comes \| Never`, `Proven \| Unproven`) | a negative and an unknown | `Known<E, R>` over the two real values |
| `Option<T>::unwrap_or(convention)` | a default and a fact | `Known::by_default(convention, silence)` where every class the premise yields to is proven silent (§1.6); `Unknown` everywhere else, a conflict and an unread table included |
| `#[default]` variant on a fact enum | the same | no `Default`; the variant that means "unknown" leaves the enum |
| `Result<T, E>::unwrap_or_default()` on a parse | unreadable and empty | `Account::open(Unreadable { .. })` on what the parse feeds |
| `#[derive(Default)]` on a struct of `Option<Fact>` / `Vec<Fact>` | "nothing recorded" and "nothing exists" | an index with its `Account` beside it; no `Default` (§1.9, Proposition N2) |
| `match (a, b, _) => X` over a key with a wildcard | an unlisted key and a listed one | a cited row or `Unknown(NoRow)` |

The 23 audit rows, each as the rule it instantiates.

| Row | Site (audit tree) | Becomes |
|---|---|---|
| S1 | `semantic/structured.rs` `_ => {}`: no access fact for BlockTransfer, CallOther | the index's `Account` is `Open(OpaqueAccess)` wherever an unlisted row may reach; rows from Part 3 |
| S2 | `private_objects.rs` round trip across a call | "no write between" is an `Absence`; `Proven` only under a complete account (Theorem A) |
| S3 | `caller_stack_slots.rs` slot held from entry | the same (Theorem C) |
| S4 | `interproc/mod.rs` reach `BTreeMap<usize, ArgumentReach>`, absent key read as no reach | `Lookup`; the reach type has `Weakest` (unbounded); an open account reads `weakest()` |
| S5 | `security_cookie.rs` `inert` deny-list | row predicate (Theorem E) |
| S6 | `address.rs:782` `formal + const`: the formal is always the base | two candidates, no evidence between them: `Unknown(AmbiguousBase)`; in `Evidence` terms two assumptions that clash |
| S7 | `semantic/boundaries.rs:97/427` and `machine_context.rs:2146` decide "classable" differently | one owner accessor, the count a `Known<_, UnclassedOperand>` (`SECOND_CLASSIFIER`, §4.3) |
| S8 | `recover_interface.rs:2932` VFP read reaching an unlisted result register gives `Unread` | `Read \| Unread` is `Known`: a read reaching an unstated result is `Unknown(floor)` |
| I1 | `loader/elf.rs:270` `binds_locally -> bool` | `Known<Binding, _>` from four lookups (`e_type`, `DF_1_PIE`, `PT_INTERP`, `DT_SONAME`), each `Present`, `Absent(Proven)` or `Absent(Unknown)`: `Local` if `ET_EXEC`, or `DF_1_PIE` present, or `PT_INTERP` present and `DT_SONAME` proven absent; `Preemptible` if `DF_1_PIE` proven absent and (`PT_INTERP` proven absent or `DT_SONAME` present); **`Unknown` otherwise**. *Revision 2 (§8 B8):* the first draft ended "otherwise `Stated(Preemptible)`", a catch-all that states; on a static PIE, forgetting `DT_FLAGS_1` turned `Stated(Local)` into `Stated(Preemptible)` **[RF]**. The repaired rule is the supervaluation of D828's and is monotone **[calc]** `binding.py` |
| I2 | `platform.rs:54`, `kernel()`: no note means Linux | the notes and `EI_OSABI` joined in `Evidence`; if both classes are proven silent, `by_default(Linux, silence(LinuxKernel))`; two notes that disagree are `Unknown(conflict())`, never Linux (§1.6). LM2 carries the premise into every syscall citation, so it is no `Cited::Kernel` |
| I3 | `loader/macho.rs:474` unreadable chained fixups record nothing | loader-write index `Account::open(UnreadTable { range })`; `stated_word` over it is `Unknown` |
| I4 | `language.rs:324` `unwrap_or(SourceLanguage::C)`, `#[default] C` | `Unknown`, or `by_default(C, silence(SourceLanguageC))` where `DW_AT_language`, the producer string and the language's own sections are proven absent |
| I5 | r2abi `convention.rs:121` `(arm, 64, _) => Aapcs64` | a cited row per kernel or `Unknown(NoRow)` |
| I6 | r2abi `convention.rs:130` `go(None) => Abi0` | `Known<GoAbi, _>`: stated version or floor, else unknown |
| I7 | `debug.rs:536` `DW_AT_lower_bound` `unwrap_or(0)` | `language.and_then(default_lower_bound)`; an unlisted language is `Unknown` |
| I8 | `loader/elf.rs:417`, `pe.rs:242` unreadable relocation table dropped | `Account::open` on loader writes; permanence reads `Account::derived` over the accounts it reads (Lemma 6') |
| I9 | `versions.rs:25` `of(elf).unwrap_or_default()` | `Known<Versions, Unreadable>`; binding by version refuses on unknown |
| E1 | `declared/mod.rs:103` `unwrap_or(CDataModel::unix(..))` | `Unknown(NoRow)`, or `by_default(lp64, silence(LP64DataModel))` where the data-model table is sealed and has no row |
| E2 | `native.rs:1489` `noreturn: false => Comes` | `Known<Return, Unstated>`: `Comes` only from a citation |
| T1 | `records.rs:257` member `unwrap_or(Int { .. })` | `Unknown`, spelled `unstated_word` |
| D1 | `codegen.rs:783` `ProofClauses::default()` | no `Default`: Proposition N2, with `FACT_DEFAULT` (e) on the derive (the type alone does not stop it, §1.9) |
| D2 | `r2il/access.rs:21` `syscall` accesses reported as complete | r2il states `RegisterEffect::Unlisted`; r2engine's `records.rs` turns it into `Account::Open(UnstatedOperands)`. **r2il cannot name `r2source::Account`**: it depends on no workspace crate **[read]** |
| D3 | `render/proof.rs:654` `Refused` filtered as "not unproven", so proven | `Known<ReturnType, Refusal>`: a refusal is an unknown, never the other value |

**Where the I-rows can name these types (*Revision 2*, §8 B9).** As first written the I-rows do not type-check.
`Known`, `Account` and `Premise` are r2source's; at 4858bf4f7 the workspace dependencies are `r2abi → ∅`,
`r2image → r2abi`, `r2il → ∅`, `r2source → r2abi, r2il` **[read]** (each `Cargo.toml`), and the sites of I1 to I9
are in r2image and r2abi. `Source::container()` returns `&r2abi::statement::Container`, whose tables are plain
collections with no account, so "unreadable" has no vocabulary at the boundary either. The rows above say *what*
each site must answer. *Where the type lives* is a ruling (§8.4, Q1), between:

| Option | What moves | For | Against |
|---|---|---|---|
| (a) a leaf crate under r2abi | the whole contract (`Basis`, `Premise`, `Confidence`, `Known`, `Evidence`, `Account`, `Lookup`, `Grants`); r2source re-exports it | one vocabulary in every crate; r2image still cannot default, because `by_default` needs a `Granted` and only r2engine has a `Grants` | a thirteenth crate; `how_far_a_derived_fact_is_trusted_has_one_definition` (`crates/r2s/tests/architecture.rs`) names r2source as the owner and moves with it |
| (a') the index contract into `r2abi::statement` | `Account`, `Absence`, `ProvenAbsent`, `Lookup`, `Owner`, `EvidenceClass` only; `Known` stays in r2source | r2image keeps "no inference" by construction: it returns records and `Lookup`s, and r2engine turns lookups into `Known`s. Each `Container` table gains its account | rules that *combine* records (I1's four lookups, I2's default) move from r2image to r2engine: D828 and D829 change owner |
| (b) a vocabulary per crate, converted in r2engine | nothing | no crate moves; it is what D831, D837 and D838 already do with their own three-valued enums | one fact in parallel representations, which AGENTS.md lists as a smell; every conversion is a place to drop the unknown |

Recommended: **(a')**. It is the smallest move that makes a proven absence nameable at the `Source` boundary, it
keeps `Known` where the architecture test pins it, and it puts I1's rule and I2's default in r2engine, where
AGENTS.md puts "the request is built" and where the session's grant is. V3 (§2.5) cannot be built before this is
ruled: today a forgetting at the boundary has nothing to hand the engine but a shorter `Vec`. *Revision 4:* that is
not monotone (adversary B10 (1)); Rule F (§1.7) makes every `Evidence` a fixed slot vector over `EvidenceClass`,
so whichever option Q1 takes, the boundary hands a `Lookup` per class (`Found`, `Absent(Proven)`, `Unread`) and an
unread table is a slot at `Unknown`, never a missing element. Q1 decides only where `EvidenceClass` and `Lookup`
are declared.

## 1.11 `Account`: what "absent" means

**Definitions.** An *index* over keys `K` describes a true set `D ⊆ K` that the index's producer cannot see directly
(the operations that write object `o`; the relocations that write address `a`; the callers of `f`). The index holds
`H ⊆ K` and an account `α : K → Account<C>` (one account for the whole index is the constant case).

- **INV-P (positives are true).** `H ⊆ D`.
- **INV-A (the account is honest).** For every key `k`: `α(k)` sealed implies (`k ∈ D` implies `k ∈ H`).
  ("Sealed" is the first draft's `Complete`; the variant is no longer public, §1.4.)

An index built by recognising what it understands satisfies INV-P by construction and is *not* complete by
construction. The audit's S1 to S4, I3, I8 and D2 are one bug: such an index read as if absence were a proof.

```rust
#[must_use] pub struct Account<C>(Repr<C>);  // opaque (§1.4): open(cause) | sealed(owner) | derived(support)
impl<C> Account<C> {
    pub fn absent(&self) -> Absence<C>;       // Proven(token) iff sealed
    /// The meet: sealed only where both are. `derived` is this over a whole support (Lemma 6').
    pub fn and(self, other: Self) -> Self;    // an open side's cause is kept; of two, the left (program order)
}
#[must_use] pub enum Lookup<V, C> { Present(V), Absent(Absence<C>) }
```

`lookup(k)` is `Present(record)` if `k ∈ H`, else `Absent(α(k).absent())`.

**Theorem 3 (a proven absence is an absence).** Under INV-A, `lookup(k) = Absent(Proven(_))` implies `k ∉ D`.

*Proof.* The answer is `Absent` iff `k ∉ H`, and `Proven` iff `α(k)` is sealed. By the contrapositive of INV-A,
`α(k)` sealed and `k ∉ H` give `k ∉ D`. ∎ **[K]** `an_absent_key_is_proven_absent_only_where_it_is` (an 8-key
index with symbolic `H`, `α`, `D`).

**Definition 8 (forgetting).** `forget(k)` removes `k` from `H` and sets `α(k) = Open(c)`. Order lookup answers by
`Absent(Unknown(_)) ⊏ Present(v)` and `Absent(Unknown(_)) ⊏ Absent(Proven)`, the two definite answers incomparable.

**Theorem 4 (a lookup never upgrades an unknown to a proven negative).**
(a) `forget(k)` preserves INV-P and INV-A.
(b) After `forget(k)`, `lookup(k) = Absent(Unknown(c))`, and every answer after forgetting is `⊑` the answer
before: `Present` never becomes `Absent(Proven)`, and no `Absent(Unknown)` becomes `Absent(Proven)`. With one
account per key, `lookup(j)` is moreover unchanged for every `j ≠ k`. With one account for the whole index it is
not: the account opens, so every proven absence in the index becomes unknown (*Revision 2*, §8 G2; the first draft
claimed "unchanged" for both).
(c) *Revision 2 (§8 B4).* Three layers, each with its own evidence:
  (c1) outside r2source, a value `Absence::Proven(_)` was returned by `Account::absent` on a sealed account;
  (c2) a sealed account was returned by `Account::sealed(owner)`, or by `derived`/`and` over sealed accounts;
  (c3) each `Owner` variant is constructed in one file, and INV-A for the index sealed there is a lemma about that
  file's code.

*Proof.* (a) `H` shrinks, so INV-P holds; INV-A at `k` is vacuous once `α(k)` is open, and elsewhere nothing
changed (with one account for the index it is vacuous everywhere). (b) By the definition of `lookup`.
(c1) `ProvenAbsent` and `Account` have private fields; the only functions returning either are those named
(four `compile_fail` doctests, **[E2]**). (c2) By inspection of the three constructors: `open` never seals, and
`and` seals only if both sides are sealed (**[E2]** `b4_a_proven_absence_comes_from_a_sealed_account_alone`; a
seeded `and` that keeps a seal is caught). (c3) is not a theorem of the type system: it is the lint
`ACCOUNT_SEALED_OUTSIDE_OWNER` (§4.3) with an empty baseline, plus one stated lemma per owner. ∎
INV-A after forgetting and (b) are **[K]** for the per-key case in the first draft's harness, and **[E2]**
`g2_forgetting_a_key_moves_no_lookup_up_and_moves_others_only_under_one_account` for both cases. The first draft's
(c) read "returned by `Account::absent` on a `Complete` account" with `Account::Complete` a public unit variant:
true, and vacuous, since `Account::Complete.absent()` mints the proof with no index in sight **[RF]**.

**Lemma 6' (derived indexes).** *Revision 2 (§8 B7); replaces Lemma 6.* Let indexes `I₁ … Iₙ` have key sets `Kᵢ`,
true sets `Dᵢ`, held sets `Hᵢ` and accounts `αᵢ`, all honest (INV-P, INV-A). Write `K = ⊔ Kᵢ` (keys tagged by their
index), `D = ⊔ Dᵢ`, `H = ⊔ Hᵢ`, so `H ⊆ D ⊆ K`. A *derivation* is a map `φ : 𝒫(K) → 𝒫(K_J)`; the derived index has
`H_J = φ(H)` and true set `D_J = φ(D)`. Fix a key `j ∈ K_J`.

- `Σ ⊆ K` is a *support* of `j` if `j ∈ φ(S) ⇔ j ∈ φ(S')` whenever `S ∩ Σ = S' ∩ Σ`.
- `φ` is *monotone at `j` outside `N ⊆ K`* if `j ∈ φ(S) ⇒ j ∈ φ(S')` whenever `S ⊆ S'` and `S ∩ N = S' ∩ N`.

(a) **Exactness.** If `α(x)` is sealed for every `x` in a support `Σ` of `j`, then `j ∈ H_J ⇔ j ∈ D_J`. So
`α_J(j) = Account::derived(α(x) : x ∈ Σ)` satisfies INV-A at `j`, and wherever it is sealed, INV-P at `j` too.
(b) **Positives of a monotone derivation.** If `φ` is monotone at `j` outside `∅`, then `j ∈ H_J ⇒ j ∈ D_J`, with
no account read.
(c) **Positives in general.** If `φ` is monotone at `j` outside `N` and `α(x)` is sealed for every `x ∈ N`, then
`j ∈ H_J ⇒ j ∈ D_J`. Otherwise `lookup_J(j)` may not answer `Present`: it answers `Absent(Unknown)`.
(d) **Tightness.** For finitely many keys, no key of the least support can be dropped from (a), and no key at
which `φ` is not monotone can be dropped from (c): for each such key `x` there are honest indexes, sealed
everywhere but at `x`, where the conclusion fails.

*Proof.* A sealed key is exact: INV-P gives `x ∈ H ⇒ x ∈ D` and INV-A gives the converse. (a) `H ∩ Σ = D ∩ Σ`, so
by the definition of a support `j ∈ φ(H) ⇔ j ∈ φ(D)`. (b), (c) `H ⊆ D` by INV-P and `H ∩ N = D ∩ N` by exactness on
`N`, so monotonicity outside `N` gives `j ∈ φ(H) ⇒ j ∈ φ(D)`. (d) If `x` is in the least support there is `S ∌ x`
with `j ∈ φ(S) ⇎ j ∈ φ(S ∪ {x})`; take `D = S ∪ {x}`, `H = S`, `α(x)` open and every other key sealed. This is honest
and `j ∈ H_J ⇎ j ∈ D_J`. For (c) take `S ∌ x` with `j ∈ φ(S)` and `j ∉ φ(S ∪ {x})`, the same way. ∎
Supports are closed under supersets and finite intersections, so any support is sound and the least one is the
most precise. **[E2]** `b7_lemma_6_prime_over_every_derivation_of_one_key_from_four`: all 65,536 Boolean
derivations of one key from four, each over all 625 honest states (40,960,000 cases), (a) to (d) including
tightness key by key.

*What was wrong.* Lemma 6 took `α_J = α₁.and(α₂)` and proved INV-A "if both are complete". Read with one account
per index that is the case `Σ = K`, and correct for INV-A. Read per key, as §1.11 defines accounts and as the uses
below need, it takes `α_J(j) = α₁(j).and(α₂(j))`, i.e. assumes `{j}` is a support of `j`. And it never addressed
INV-P for `J`, which fails for a derivation that is not monotone. The refuter's two instances **[RF]**, both
through the repaired API **[E2]** `b7_the_refuters_two_derivations_through_the_api`: (1) `φ(H₁, H₂) = {0}` if
`1 ∈ H₁`, else `∅`: the support of key 0 is key 1 of the first index; with that key open and true, the per-key
meet at key 0 is sealed and "proves" key 0 absent, and `derived` over the support is open. (2) `φ = H₁ ∖ H₂` with
`H₁ = D₁ = {0}` sealed, `H₂ = ∅` open, `D₂ = {0}`: `H_J = {0}`, `D_J = ∅`. `φ` is monotone outside `K₂`, so by (c)
the positive needs `α₂(0)` sealed; it is open, so the lookup answers `Absent(Unknown)`, not `Present`.

`and` is a meet: idempotent, commutative on sealedness, associative, sealed only where both are **[K]**
`an_account_meet_is_complete_only_where_both_are` (first draft's type), **[E2]** (repaired type).

**From a lookup to a fact.** One suggested bridge (not prototyped; three lines):

```rust
impl<V, C> Lookup<V, C> {
    /// Whether the key is there: true on a record, false only on a proven absence.
    pub fn holds(self, basis: Evidenced) -> Known<bool, C>;
}
```

`any(p)` over an index is then `Stated(true)` on the first record satisfying `p` and otherwise
`account.absent()` mapped the same way; `all(p)` is `not(any(not p))`.

**Where accounts go (complexity).** `StructuredDataflowFacts.memory_accesses`: a block-local question ("is there a
may-write to `o` between positions `i` and `j`?") needs a positional account. Keep, per block, the prefix count of
unlisted operations (`IdMap<InstId, u32>`, built in the same `O(I)` pass that builds the facts), so "no unlisted
operation in `(i, j)`" is two reads, `O(1)`; a function-wide question about an object is one flag for all escaped
objects (the first unlisted operation in instruction order, for a deterministic cause) plus `Complete` for objects
frame reach proves unreachable (sealed by that certificate's owner): `O(1)` per query, `O(I + O)` to build. The
support of a derived fact is named where it is derived, and `Account::derived` over it costs its size once. The
index must not offer an iterator over
records that does not also hand over the account: the audit's consumers all read `iter()`.

The ADR's ruling 2 of 2026-12-19 is this contract in type-inference clothing: "every caller has been seen" is a
sealed account on the caller index of a static function whose address never escapes. That absence is itself
derived, and by Lemma 6' its support is **every address-taking site of the image**: every function body's
operations, every data relocation and every pointer-sized initialised datum. Its account is `derived` over all of
them, not the function's own key; one unlisted operation anywhere opens it. "Within budget" is `Unknown(Budget)`
otherwise, and the printed closed-world premise is `assuming(granted(Premise::ClosedWorld))`. The same holds for
Retypd's `const` rule (§5.1): its account is the meet over every operation that may write through any alias of the
pointer, not over the parameter's key.


---

# Part 2. Evidence-monotonicity

## 2.1 Objects

*Revision 2 (§8 B9, B12).* The first draft's objects had two holes: an item could be "a symbol", which changes
what a key means, and "unreadable" had no representation at the boundary. Both are closed here by definition.

- **Evidence state.** The engine's whole input is what `r2engine::program::Source` gives. An *evidence state* `E` is
  the bytes, one index `(H_c, α_c)` per record class `c` (§1.11: a note, a dynamic entry, a relocation table, a
  chained-fixup table, a version section, a symbol, a DWARF attribute, a language mark, a library or ABI row's
  citation), and a row `τ(o)` per operation (Part 3).
- **World, honesty.** A *world* `ω` fixes the program and its environment: the true record sets `D_c(ω)`, the
  behaviour of every operation, the premises that hold (`holds(ω) ⊆ P`). `E` is *honest at `ω`* iff every index
  satisfies INV-P and INV-A against `D_c(ω)` and every row covers its operation at `ω` (Definition 12).
  `worlds(E)` is the set of worlds `E` is honest at.
- **Weakening.** `E' ⊑ E` iff the bytes are equal and, for every class and key: `H'_c ⊆ H_c`; `α'_c(k)` sealed
  implies `α_c(k)` sealed; every key of `H_c ∖ H'_c` has an open account in `E'`; and `τ'(o)` allows at least what
  `τ(o)` allows (the order of Definition 14). *Forgetting* a record is the least such step: Definition 8.
  **Deleting a record is not a weakening.** An index that lost a record and kept its seal describes another image
  (one without the note, without `DT_SONAME`), and `worlds` of it is disjoint from `worlds(E)` on that key.
- **Lemma 10 (weakening enlarges the worlds).** `E' ⊑ E` implies `worlds(E) ⊆ worlds(E')`. *Proof.* Let `E` be
  honest at `ω`. INV-P: `H'_c ⊆ H_c ⊆ D_c(ω)`. INV-A at `k`: if `α'_c(k)` is sealed then `α_c(k)` is, so `k ∈ D_c(ω)`
  implies `k ∈ H_c`, and `k ∉ H_c ∖ H'_c` (its account would be open), so `k ∈ H'_c`. Rows: a row that allows more
  covers whatever the stronger one covers (Definition 14). ∎
- **Subject, key.** A *subject* is a pair `(entry, extent)`: an entry address and the set of instruction addresses the
  engine analyses as one function. A *key* is `(subject, property)`. Its meaning `⟦k⟧ : worlds → T_k` is a function
  of the world alone: a property of the executions that enter at `entry`, up to the first transfer out of
  `extent`. The first draft keyed a fact by a name ("the arguments of `fall`"), and a name denotes different byte
  ranges under different symbol tables.
- **Decomposition.** `Π(E)` is the set of subjects the engine derives from `E` (discovery). A record class is a
  *decomposition class* if forgetting one of its records can change `Π`: symbols, entry points, exception and
  unwind tables, relocations that name code, jump tables. Every other class is an *attribute class*.
- **Engine.** `F(E)` maps each key `k` with subject in `Π(E)` to a `Known<T_k, R>`. Keys are everything a command
  prints with a grade (`afi`'s facts, the proof line's clauses) and, inside r2ssa, every certificate.
- **Session.** `G* ⊆ P` is the set of premises the session grants; it is an input of `F` and constant below.

**Why decomposition classes are set apart (§8 B12).** One body, `mov %rdi,%rax; movb $0,(%rdi); ret`, at `fall`.
With a second global symbol `nextw` at the second instruction, head reports `size: 3`, `args: 0 ; ~ at least 0
args`; without it, `size: 7`, `args: 1` **[RF]**. Read as "one symbol forgotten", a statement appeared. Neither
answer is unsound, and they are answers to different keys: `(fall, [0, 3))` and `(fall, [0, 7))`. Discovery splits a
function where an entry appears, so extents are *antitone* in the entry set, and a split function is analysed
through a summary where the unsplit one is analysed inline, which may be weaker. No combinator of this contract is
antitone, so monotonicity across a change of `Π` is not a property this design can give by construction, and it is
not claimed: every monotonicity statement below is for `E' ⊑ E` with `Π(E') = Π(E)`. For weakenings of attribute
classes that holds by definition. For decomposition classes what remains is soundness (Theorem 5(i)) and GR.

## 2.2 The property as the audit wrote it is false

The audit's wording (`confident-defaults.md`, 3c; D835): after deleting "an op's record, a relocation table, a note,
a DWARF attribute, or a library row's citation", for every reported fact "its `grade()` must not rise and a `Stated`
value must not change into a different `Stated` value". Three counterexamples, none of them a defect:

**C1 (deleting is not forgetting: `Unknown` rises to `Assumed`).** D829's own target behaviour. `E`: an ELF whose
note says OpenBSD. The kernel is `Stated(OpenBSD)`; no syscall table is cited for it, so whether `quit` returns is
`Unknown(NoRow)`. *Delete* the note, as the audit says: the image now has a note table read whole and empty, the
silence is proven, the kernel is `by_default(Linux, …)`, the Linux table says the call never returns, and the fact
is `Assumed(Never, {LinuxKernel})`. The grade rose from `Unknown` to `Assumed`, rightly: it is another image, and
the default is its correct reading. *Revision 2:* the first draft took this for what happens on *forgetting* and
built an exception (EM-A, "defeaters") around it. With the default licensed by a proven silence (§1.6), forgetting
the note opens the account, no silence exists, and the kernel is `Unknown`: nothing rises (Corollary D1). The
counterexample stands against the audit's wording ("after deleting"), and it is the reason the test must open an
account and must not remove a record. **[P]**, not run: D829 is not built.

**C2 (a budget: `Unknown` rises to `Stated`).** The type ADR refuses a call-graph component over budget whole:
"every type that differs is `Unproven(Budget{what, bound})`". Weaken one direct call's target to unknown: the
component splits, each part is within budget, and types the larger component refused are now proven. Any budget
makes `F` non-monotone in everything that changes the amount of work. **[P]**

**C3 (deleting an instruction: one `Stated` value becomes another, rightly).** `f: movb $0,(%rdi); ret` has the
exact reach `{arg0: [0, 1)}`. Delete the store: `f: ret` has reach `{}`. Both are statements and both are true. The
audit's "S4 (drop the plain store and the reach empties)" is this, so it is not evidence of a defect. An operation's
*record in an index* can be forgotten (the account opens); an operation can be *weakened* (its row replaced by one
that allows more); it cannot be removed, because then `worlds(E')` no longer contains the program.

**C4 (a caveat: priority between sources).** A consumer that prefers one source and falls back to another
(`row.or_else(computed)`) can, when the preferred source is forgotten, raise the basis (`Declared` to `Folded`) or
change the value (§1.5 N4). Under this contract that consumer is wrong (sources are joined, §1.7), so the property
should flag it. It is listed so that nobody repairs the test.

## 2.3 The property that holds

*Revision 2.* This section is rewritten. The first draft's Theorem 6 claimed EM-S, an assumption property EM-A
"for every `G ⊆ P`", and GR. EM-A is false with no default anywhere (§8 B10), its fixpoint lemma is false for a
widened solution (§8 B11), and the theorem did not reach the places where statements are minted (§8 G3). What
follows is what can be proved, with each hypothesis one that a type, a lint or a test checks.

**Views.** For a fact `k`, `h_S(k)` is its *statement view*: `v` if `k = Stated(v)`, else `⊥`. `h_G(k)` is its
*granted view*: `v` if `k` is held on premises `Q ⊆ G`, else `⊥`. Order `T ∪ {⊥}` flat (`⊥` below everything, values
incomparable) for an exact `T`, and by the claim's own order for a bound or a may-set (§1.5 N7).
`E` is *consistent for a view* if no join in `F(E)` has two sources with different non-`⊥` views. For `h_S` that is
"no join reports `contradicted()`"; for `h_{G*}`, also "none reports `refuted()`" (§1.7). Both are observable, and
both follow from soundness: sound sources with a non-`⊥` statement view all hold the true value, and so do sound
sources held under `G*` at a world where `G*` holds.

**Definition 9 (EM-S, statement monotonicity).** For all `E' ⊑ E` with `Π(E') = Π(E)` and `E` consistent for `h_S`,
and every key `k`: `h_S(F(E')(k)) ⊑ h_S(F(E)(k))`. In words: **weakening evidence never creates a statement, never
changes one, and never strengthens a bound.** Where sources are joined (C4), also the basis of a surviving
statement does not get stronger (Lemma 5): that is the true half of "its `grade()` must not rise".

**Definition 10 (EM-G, monotonicity under the session's grant).** The same with `h_{G*}` and consistency for
`h_{G*}`: **weakening evidence never creates a held fact, never changes one.** It replaces the first draft's EM-A
("for every `G ⊆ P` … unless the fact names a premise that yields to the forgotten class"). There is no exception
clause, because the only construct that needed one is gone (Corollary D1), and there is no "every `G`", because an
engine computes one column of that table:

**Invariant K-G: retired** (*Revision 3*). Revision 2 needed every held fact to satisfy `Q ⊆ G*` because the
connectives and the join kept one warrant of two (B10). Under ruling R2 they union (law LU), and Mono-V holds in
every view, so the property is stated for every grant:

**Theorem 6‴ (EM in every view).** Let `F` be built from mints (`stated`, `assumed`, `by_default` on a `Silence`),
the combinators of §1.5 and §1.8, `Evidence::join`, and analyses of classes (F1) and (F2) of Lemma F. Then for every
`G ⊆ P`, every `E' ⊑ E` with `Π(E') = Π(E)` and `E` consistent, and every key `k`,
`view_G(F(E')(k)) ⊑ view_G(F(E)(k))`. *Proof.* Induction on the construction of `F(·)(k)`. A mint is monotone in
its inputs (a statement needs its record, which `E'` may lack: `Unknown`; a default needs its silence, which
forgetting opens: Corollary D1). Each combinator and the join is monotone in each argument in `view_G` (Mono-V,
Theorem 5″), and a composite of monotone maps is monotone. An analysis of class (F1) or (F2) is a least fixpoint of
a transformer monotone in its inputs (Lemma F), and a pointwise-larger transformer has a larger least fixpoint
(Tarski; the direct argument: `lfp Φ'` is a pre-fixpoint of `Φ` when `Φ ⊑ Φ'`). Class (F3), a widened solution,
is excluded and judged by V4 (Lemma F, ruling Q4). ∎ **[P]**; the base cases **[K3]**. The views a command has are
then `h_∅` ("on no premise") and `h_{G*}` ("under the session's grant"), and neither needs the fact to have been
computed under `G*`.

**The DWARF exit under TypedSource** (*ruling R4, round 21*). The type exit grades a recovered type against DWARF.
From round 21 a type held `Assumed` under `Premise::TypedSource` (the type solver's premise: the binary was compiled
from a typed source whose uses determine its types) counts as **correct** when it agrees with DWARF, with the
premise printed beside it; it is never graded `Stated`. Round 20 adds the premise's name only (§9).

**Lemma V (both views are monotone congruences).** Let `V` be `h_S`, or (*Revision 3*) `h_G` for any `G ⊆ P`. For each combinator `c`
of §1.5 and §1.8 there is a function `ĉ` on views, monotone in each argument, with
`V(c(k₁, …, kₙ)) = ĉ(V(k₁), …, V(kₙ))`. For `Evidence` the same holds on sources consistent for `V`.

*Proof.* Case by case; `⊥` is "no view".
- `map f`: `f̂(⊥) = ⊥`, `f̂(v) = f(v)`. The warrant is unchanged, so the standing is.
- `zip`, `meet`: strict in both arguments; `zip^(v, u) = (v, u)`, `meet^(v, v') = v` if `v = v'` and `⊥` if not. For
  `h_S`: the result's warrant is `w ⊓ w'`, which is premise-free iff both are (the premise set is the union), and
  never the bare convention (Lemma 3). A strict function into a flat order is monotone.
- `and_then f`: `ĉ(⊥) = ⊥`, `ĉ(v) = V(f(v))`; for `h_S`, by LM2 the result is a statement iff the receiver and
  `f(v)` both are.
- `assuming(p)`: for `h_{G*}` the identity (`p ∈ G*`); for `h_S` the constant `⊥`.
- `and`, `or`, `not`: Kleene's strong connectives on `{⊥, false, true}`, monotone in the information order
  (Kleene 1952, §64). For `h_S` this uses that `better` prefers a statement to an assumption (§1.7): `a.and(b)` is
  `Stated(false)` iff one operand is, and `Stated(true)` iff both are.
- `Evidence`: on sources consistent for `V`, the readout's view is the common value if some source has a view and
  `⊥` if none has. For `h_S` that is the `stated` slot; for `h_{G*}`, both slots. Lowering a source's view removes
  it from that set.
∎ **[E2]** `b10_under_the_grant_at_the_mint_every_combinator_is_monotone_for_both_views` (27 facts over two values,
three bases, two premises and a default; every argument position of every combinator, both views),
`b5_the_statement_view_of_a_derived_fact_depends_on_statement_views_alone` (the congruence for `h_S`),
`b10_a_join_is_monotone_on_consistent_sources_and_only_there` (and fails off them, counted). A `better` that ignores
standing, seeded as a fault, breaks both the congruence and the monotonicity.

The congruence for `h_S` is the noninterference the first draft's G2 was after (Lemma G, §8 B5): **no assumed value
influences any statement.** *Revision 3:* under R2 no grant is needed at the mint: the refuter's
`b10_a_table_minted_under_one_grant_is_not_monotone_read_under_another` was an artefact of `better`, and with law
LU every `h_G` is monotone **[K3]** `every_combinator_is_monotone_in_every_granted_view`.

**Definition 11 (GR, groundedness).** Each reported fact kind `κ` declares the non-empty set `sources(κ)` of record
classes that can state it. For every `E`: with every record of every class in `sources(κ)` forgotten, no fact of
kind `κ` is **stronger than the weakest claim of its type**: for an exact kind, no statement; for a bound, only the
trivial bound. (Kinds the decoded code alone states list the class "code" and are exempt.) *Revision 2 (§8 G3):* the
first draft said "no fact of kind `κ` is a statement", which a true floor ("at least 0 arguments") violates.

EM-S is relative: it compares the engine with itself, so a default applied always passes it. GR is the absolute
companion: a statement that survives the loss of everything able to state it was a default.

**Theorem 5 (what a failure means).** Suppose `E' ⊑ E`, so `worlds(E) ⊆ worlds(E')` (Lemma 10), and let `k` be a
key of both (its meaning `⟦k⟧` is then one function on worlds, §2.1).
(i) If `F` is sound and both `F(E')(k)` and `F(E)(k)` state exact values, the values are equal.
(ii) If `F(E')(k) = Stated(v)` and `F(E)(k)` is not `Stated(v)`, then either `F(E')(k)` is unsound at some world of
`worlds(E')`, or `Stated(v)` was a sound answer at `E` that `F` did not give.

*Proof.* (i) The actual world `ω` lies in both sets; soundness (Definition 7) makes both values `⟦k⟧(ω)`.
(ii) If `F(E')(k)` is sound on `worlds(E')`, it is sound on the subset `worlds(E)`. ∎

So "a `Stated` value changed" always proves unsoundness, at `E` or at `E'`. "A statement appeared" proves
unsoundness *unless* the engine is merely non-monotone. Four sources of that are now known: a budget (C2), a
priority between sources (C4), a change of decomposition (§2.1), and a widening (Lemma F below). Excluding them by
design, or by the test's scope, is what makes every red result of the gate a real defect.

**Lemma F (which fixpoints are monotone in their transformer).** Let `(L, ⊑)` be a complete lattice, ordered so
that the less precise is above, and `Φ, Φ' : L → L` monotone with `Φ ⊑ Φ'` pointwise.
(F1) `lfp Φ ⊑ lfp Φ'`.
(F2) If `ρ` is an upper closure on `L` (monotone, extensive, idempotent), then `lfp(ρ ∘ Φ) ⊑ lfp(ρ ∘ Φ')`, and so is
the result of any fixed number of descending steps `x ↦ x ⊓ Φ(x)` from it. If `ρ(L)` has no infinite ascending
chain, chaotic iteration from `⊥` reaches `lfp(ρ ∘ Φ)` in at most `height(ρ(L))` strict steps per component.
(F3) A post-fixpoint reached with a widening `∇` (Cousot and Cousot, POPL 1977, §9) is sound and is **not** monotone
in `Φ`.

*Proof.* (F1) Let `x' = lfp Φ'`. Then `Φ(x') ⊑ Φ'(x') = x'`, so `x'` is a pre-fixpoint of `Φ`, and `lfp Φ` is the
least pre-fixpoint (Tarski 1955). (F2) `ρ ∘ Φ ⊑ ρ ∘ Φ'` pointwise since `ρ` is monotone; apply (F1); `x ⊓ Φ(x)` is
monotone in `x` and in `Φ`, and stays above `lfp Φ` (both `x` and `Φ(x)` are). Termination: the iterates form an
ascending chain in `ρ(L)`. (F3) Soundness: a
post-fixpoint is above `lfp Φ` by Tarski. Non-monotonicity, two instances. *The refuter's:* for
`x = 0; while (*) if (x < 10) x++`, the transformer `Φ(X) = [0,0] ⊔ ((X ⊓ (−∞, 9]) + 1) ⊔ (X ⊓ [10, ∞))` widens to
`[0, ∞)`, and the weaker `Φ'(X) = [0,0] ⊔ [min(l,0), max(h,10)]` stabilises at `[0, 10]` **[RF]** `calc/widen.py`.
*Under V4's own weakening:* prefix the loop with `x₀ = OP; x₁ = min(x₀, 10)`. With `OP`'s row precise (the constant
0) the head phi starts at `[0,0]`, moves, and is widened to `[0, ∞)`; one descending step leaves it there (the
`x ≥ 10` arm is the identity). With `OP`'s row replaced by the top row the phi starts at `[0, 10]`, which is already
a post-fixpoint, and never moves. Forgetting a row turns `x ∈ [0, ∞)` into `x ∈ [0, 10]` **[calc]** `widen_v4.py`
(a model of the scheme `widen(old, old ⊔ new)` then `old ⊓ new` read at `crates/r2ssa/src/values.rs:780–790`; **not
run on head**). The refuter found no instance under V4's weakening and claimed none; this is one, in the model. ∎

The first draft's proof ("`Φⁿ(⊥) ⊑ Φ'ⁿ(⊥)` for all `n`, hence `lfp Φ ⊑ lfp Φ'`") is valid only where the least
fixpoint is the supremum of that chain (continuity, or finite height); (F1) needs neither. Its hypothesis "least
fixpoints of monotone transfer functions run to convergence" does not describe value ranges at head, which are
(F3): `fixpoint::wto_sparse("value ranges", …)` with `slot.widen(&slot.join(&computed))` ascending and
`slot.refine(&slot.meet(&computed))` descending **[read]** at 4858bf4f7. So for every fact that reads a range (a
`Scaled` reach, a switch bound) EM is not by construction today. Two ways out, a ruling (§8.4, Q4):

- **(α) round, do not widen.** At a head phi replace `∇` by an upper closure onto a fixed finite set of landmark
  bounds per width (`0`, `±1`, `2^k − 1`, `2^k`, the signed and unsigned extremes; `ℓ ≤ 32` per bound). That is
  (F2): monotone by construction, sound, and the ascending phase costs at most `ℓ` times the widened one (a bound
  moves at most `ℓ` times, where a widened bound moves once). Precision on a counted loop is the same after one
  descending step (`[0, 127]` refines to `[0, 10]` as `[0, ∞)` does). A landmark set drawn from the function's
  constants would be finer and stays monotone only if it is uncapped (a cap that drops constants is not a coarser
  closure), which is `O(I)` landmarks and is not proposed. To be measured on the census and on release `pdd` of the
  large functions before it lands.
- **(β) keep the widening** and take ranges out of the by-construction claim: V4 with loops is then the only
  evidence, and a V4 result "a bound appeared" on a range-reading fact is *judged*, not failed, because by (F3) it
  may be the widening and no defect.

**Exits (§8 G3).** An analysis (a fixpoint, a block scan) returns a result `x` in its own domain `(A, ⊑_A)`, and a
fact is minted from it by `Known::stated(…, basis)`. Call that function `exit : A → Known<T, R>`. The first
draft's hypotheses listed combinators over `Known` and never reached it. Each exit has three obligations:

- **(X1) warrant.** The exit's warrant is the meet of its own basis and of the warrant of every fact the analysis
  read through `value()` or `granted()` (LM2 across the analysis). An input read through `or_weakest` adds
  nothing: by Proposition W the result is sound without its premises.
- **(X2) monotone.** `x ⊑_A x'` (less precise) implies `exit(x') ⊑ exit(x)` in both views. Concretely an exit may
  state on a test that is closed in the right direction ("the may-write set is inside `S`", "the must-set
  contains `a`") and never on equality with a bound ("the reach is exactly `S`") unless the result carries a
  sealed account.
- **(X3) grounded.** On the analysis's least precise result the exit is no stronger than the weakest claim.

**Theorem 6' (EM-S and EM-G by construction).** Fix `G*`. Suppose
(i) every producer at the `Source` boundary answers positives from records and negatives only through
`Account::absent`, and every derived index takes its account over a support (Lemma 6');
(ii) held facts are minted only by `Known::stated` at a producer or an exit satisfying (X1) to (X3), by
`assuming(premise)` in the premise's owner module, and by `by_default(_, Silence)`;
(iii) every other fact is computed from those by `map` (monotone `f` for bounds), `zip`, `and_then`, `meet`,
`assuming`, the strict and sequential connectives (§1.8), joins in `Evidence`, and `or_weakest` into analyses of class (F1) or (F2) of
Lemma F, run to convergence or refused whole;
(iv) no budget is hit in either run.
Then EM-S and EM-G hold, and (*Revision 3*) EM in every view `h_G` (Theorem 6‴), and GR holds with `sources(κ)` the classes the producers of `κ` read.

*Proof.* Let `E' ⊑ E` with `Π(E') = Π(E)`, `E` consistent, `V` one of the two views. *Producers:* each answer at `E'`
is `⊑` the answer at `E` (Theorem 4(b), Lemma 6'). *Defaults:* if `by_default` is minted at `E'`, its silence is a
set of proven absences at `E'`, which are proven absences at `E` (a seal at `E'` is a seal at `E`, and `H' ⊆ H`
with the forgotten keys open), so the same default is minted at `E` (Corollary D1). *Derived facts:* induction
over the computation at `E'`. The subjects are the same (`Π(E') = Π(E)`), and a combinator runs its closure only on
a non-`⊥` view, which by induction is the view at `E`; so every query made at `E'` is made at `E` with the same
arguments, and control never branches on a view except as `ĉ` does. By Lemma V each fact's view at `E'`
is `ĉ` of views that are below those at `E`, and `ĉ` is monotone; joins are over sources consistent at `E`, hence at
`E'` (a view at `E'` is `⊥` or the view at `E`). *Analyses:* `or_weakest` is monotone into `T`'s order (Proposition
W), a weaker row gives a transformer pointwise above (Definition 14), Lemma F (F1, F2) gives a less precise
result, and (X2) gives a lower fact. *GR:* with `sources(κ)` forgotten every producer of `κ` answers `Unknown`; no
silence exists; `map`, `zip`, `and_then`, `meet` are strict in `⊥`, a Kleene connective is decided only by a
non-`⊥` operand, an `Evidence` with no viewed source reads `⊥`; an analysis fed `⊤` inputs exits no stronger than
the weakest claim (X3). ∎ **[P]**; Lemma V and Corollary D1 are **[E2]**; (F3) is excluded, not proved.

**What each hypothesis is checked by.** (i) Theorem 4(c): the opaque `Account`, `ACCOUNT_SEALED_OUTSIDE_OWNER`.
(ii) the types of §1.4 (`Evidenced`, `Granted`, `Silence`); (X1) to (X3) are per-exit obligations, listed with the
certificate that owns each exit (Part 3: Theorems A to E each end in one). (iii) `FACT_DEFAULT` (§4.3) for the
shapes that are not combinators. (iv) the driver's exhaustion report. EM-S and EM-G are then *tested* (V3, V4)
because (X2) and the scope of (iii) are obligations on code no type sees, not because the theorem is in doubt.

**The licence table** (was "defeaters"). `yields_to` has one job now: the classes whose proven silence licenses a
default. Premises attached by `assuming` have no row: forgetting can only remove a fact that carries them.

| Premise | Minted by | The default is licensed by a proven silence of |
|---|---|---|
| `LinuxKernel` | `by_default` | every OS or ABI note, `EI_OSABI`, the interpreter path |
| `LP64DataModel` | `by_default` | the data-model rows for the target |
| `SourceLanguageC` | `by_default` | `DW_AT_language`, a producer string, a language's own sections or mangling |
| `ClosedWorld`, `HeaderLinkage`, `GoRuntime`, `FrameIsolation`, `UbFreeSource` | `assuming` | (no default; no row) |
| `DataRaceFree` (*R1*), `TypedSource` (*R4*, round 21) | `assuming`, in the round-trip certificate (r2ssa `semantic/private_objects.rs`) and the type solver (r2types) only | (no default; no row): `yields_to` is `None`, so `Silence::of` answers `NotAConvention` |

The classes are read off the premise documentation at a475fc16d **[read]**; the table is a proposal (O11). Its
owner is r2source, beside `Premise` (`yields_to(premise) -> Option<&'static [EvidenceClass]>`, `None` for the last
row, and a test that no convention's list is empty: an empty list would be a default nothing can contradict
**[E2]** `b6_a_hypothesis_licenses_no_default_and_a_convention_yields_to_something`). The first
draft's row "`GoRuntime`, `FrameIsolation`, `UbFreeSource`: nothing … so EM-S extends to every view for them" is
withdrawn: it is the claim B10 refutes. **The table's exhaustiveness is checkable at run time:** if a class missing
from a row states the fact, the default fires and a statement disagrees with it, so the join reports `refuted()`
with a `Convention` basis. Zero such reports over the corpus is the test; one is a missing class (or an image that
contradicts itself, which the report then names).

The theorem is the reason the contract has exactly these combinators: the gate does not test an emergent property,
it tests that the code is built from them.

## 2.4 Which audit row is red under which property

Predicted from the audit's description of each defect; D823 to D840 are not built, so **none of this column was run**
except where marked.

| Row | Red under | The weakening |
|---|---|---|
| I2 | GR | forget every note and `EI_OSABI`: the kernel is still stated Linux |
| I4, I6, I7, E1, T1, D1, D3 | GR | forget the language marks / the Go version / the bound and the language / the data-model row / the member's type / the import's row / the return's evidence: the fact is still stated |
| I5 | GR | forget the kernel evidence: the convention is still AAPCS64 |
| I3 | EM-S | forget the chained fixups: chain-encoded words become held words |
| I8 | EM-S | forget `DT_RELA`: "sealed" appears |
| I9 | EM-S | forget `.gnu.version_r`: a binding appears |
| E2 | EM-S | forget a noreturn row's citation: `Never` becomes `Comes` |
| I1 | EM-S, *of the fix as specified* | D828's rule ends "otherwise `Preemptible`": forgetting `DT_SONAME` turns `Stated(Preemptible)` into `Stated(Local)`, and on a static PIE forgetting `DT_FLAGS_1` turns `Stated(Local)` into `Stated(Preemptible)` **[RF]**. Every absence in the rule must be an `Absence::Proven`, the "otherwise" included (row I1 of §1.10, §8 B8) |
| S2 | EM-S over rows | replace the intervening store by an operation with the `⊤` row: the round trip appears. **[R]**, §2.5 |
| S1, S3, S4, S5, S8, D2 | neither; the interference matrix (§2.5) | the engine is wrong the same way before and after |
| S6 | neither | two derivations, one picked: a clash, caught by D825's own test |
| S7 | neither | two readers of one value, one of them reading less: `SECOND_CLASSIFIER` (§4.3) |

The audit's exit for D835 says the test is "red on the parent for I3, S4 and E2". I3 and E2 agree with this table; S4
does not (C3).

## 2.5 What monotonicity cannot see, and the tests that can

A consumer with a wildcard arm is wrong in a monotone way. Take S4: the summary's operation match has an arm for
`Unimplemented` (the reach becomes unbounded) and none for `BlockTransfer` (`_ => {}`). Weakening the block transfer
to "unknown" moves the reach from `{}` to unbounded, which is the right direction. S5 the same: `CallOther` and
`Unimplemented` are on `inert`'s deny-list, `Atomic` is not. The defect is that the answer *at `E`* is too strong, and
no comparison of the engine with itself shows that. What a weakening does show is a consumer whose default arm treats
the unknown operation itself as harmless. `structured.rs` is one:

| Fixture (`/tmp/opsem-notes/em/vs.s`, audited binary) | Between the load of `g` and the store back | Round trip certified? |
|---|---|---|
| `vn` | nothing | yes (right if `g` is not volatile and no other thread writes it: §3.5, A3) |
| `vp` | `movq $9, h` (another object) | yes (right, on the same condition) |
| `vs` | `movq $9, g` | no (right): both stores rendered |
| `vr` | `fxsave g` = `CALLOTHER(_fxsave) [RDI]`, which writes 512 bytes at `g` | **yes (wrong)**: the body is the residual and a return; the restore of `g` is gone |

**[R]**, trace `private_objects.rs:166` "stores back what … read, so ObjectId(3) is unchanged". `vs → vr` weakens one
operation's row and a statement appears: an EM-S failure, red on the parent, and a wrong-C case the audit did not
have (its S1 names CallOther; its reproductions are a call and a block fill).

Four tests, each with what it compares. Together they are the gate; none replaces another.

| Test | Layer | Compares | Catches | Red on the parent |
|---|---|---|---|---|
| V1 conformance | r2il, `crates/r2il/src/semantics.rs` `#[cfg(test)]` | every row with `r2il::eval` on random states, one run and two | a row that allows too little: a must-write that is a may-write, a missing access, a monitor effect, an output that depends on an unnamed register | n/a (new); prototype green for M1, M3, the write half of R, C and Mo, 10 seeded faults caught **[X]**; the two-run half of R and the `Output` column are specified below and **not prototyped** |
| V2 interference matrix | r2ssa, `crates/r2ssa/tests/` | every certificate kind against every operation shape placed inside it **and at each anchor**, with the table as an exact oracle per column; *Revision 3:* every shape also in each `AccessOrdering` (R1), and the round trip's warrant checked against A″'s three cases | a consumer that ignores a row; an explicit arm that accepts the wrong operation as an anchor | round trip × {call **[R]** `h`, block fill **[R]** `r`, user op **[R]** `vr`}; round trip with an anchor that is an `Atomic` or a linked pair **[RF]** (§8 B18); held-from-entry × {block fill **[R]** `c7`, call through an escaped address **[R]** `c9`}; cookie check × atomic (audit's `gs.rs` probe); bounded reach × block fill (audit's `bt.s`) |
| V3 EM-S, EM-G, GR | r2engine, `crates/r2engine/tests/engine/` | `F(E')` with `F(E)` over a fixed list of forgettings of **attribute classes** at the `Source` boundary, under one grant `G*` | closed-world readings of indexes; unlabelled defaults; a default that fires on an unread table | §2.4. **Blocked** until the boundary can say "not read" (Q1, §8 B9) |
| V4 EM-S over rows | r2ssa | certificates before and after replacing one operation by `Unimplemented` or by a `CallOther` of an unknown user operation, on blocks **with loops** | a consumer whose default arm absorbs the unknown | `vs → vr` **[R]** |
| V5 lift residue | r2sleigh-lift, with the equivalence gate | every instruction of the bundle whose lift is empty, or drops an operand of its constructor, against an explicit reviewed list | an instruction the lift silently makes a no-op or a narrower access (`mfence`, `vpgatherdd`) | new; the five instruction classes of §8 B20 **[RF]** |

**V2 in detail.** Rows of the matrix: one exemplar of each operation and shape (the 86 variants plus the other block
kinds, the other atomic update, a conditional store with no result, a user operation with no output: 93 in the
prototype's `every_operation()`, and r2ssa's five). Columns: `RoundTrip`, `Reload`, `HeldFromEntry`, `BoundedReach`,
`CookieCheck`. A cell builds the column's minimal host as an in-memory r2il block (not from bytes: no one
architecture lifts every operation), puts the row's operation between the certificate's two anchors with its
address operand aimed at the certified location, and asserts:

```
RoundTrip      is issued  ⟺  A0″, A1, A2, A4 hold, and (S) holds or L is a non-escaping slot (Theorem A″);
               its warrant is ∅, {FrameIsolation} or {DataRaceFree} ∪ … exactly as A″ lists (R1)
Reload         is issued  ⟺  the hypotheses of Theorem B″ hold
HeldFromEntry  is issued  ⟺  the hypotheses of Theorem C″ hold and the control account is complete (R3)
ExactArity     is issued  ⟺  the control account is complete (R3); otherwise only the floor
BoundedReach   states Φ's least fixpoint, and its account is open ⟺ some row on the path is unlisted or `Whole`
CookieCheck    is issued  ⟺  every operation is inert and E′ holds (Theorem E′)
```

Each right-hand side is computed from the table alone (§3.4, §3.5), so the oracle is exact: an "iff" per column.
*Revision 2 (§8 G5).* The first draft's oracle was two implications (`interferes ⟹ not issued`; `Listed([])` and
`Pure` `⟹ issued`). A row that neither interferes nor is `Listed([])` and `Pure` asserted nothing: `Fence`,
`LoadLinked`, `ClearExclusive`, `IndivisibleAccess`, `Load`, `LoadGuarded`, the scans. And no cell put an operation
*at* an anchor, which is where two explicit arms fail at head (§8 B18). Both halves of each "iff" are needed: a fix
that makes a predicate reject everything passes "only if" vacuously, and the audit's own `inert` formula is such a
fix (§3.6, S5). Cells: (93 placed between the anchors + 93 as the first anchor + 93 as the second) × 5 columns, each
one function of under ten operations: `O(cells)` engine runs, deterministic order.

**V1 in detail** (*Revision 2*, §8 G5). Three additions. (1) *The other half of R* ("the effect depends on `ρ` only
through the named inputs") is a two-run property: run `eval` from `σ` and from `σ'` that agree on the named inputs
and on the listed read extents and differ everywhere else; the outputs, the listed writes and the stop must agree.
(2) *The `Output` column:* a `Function(Total)` row never stops `Undefined` and passes (1); `Function(Unspecified)`
and `Faults` rows stop only as their row says. `Observed` and `Partial` are permissions and cannot be refuted by
runs. (3) *Coverage:* the generator is `every_operation()` behind an exhaustive match, so the 60 value operations
the first prototype did not exercise are exercised, and a new variant does not compile until it has an exemplar.
What V1 cannot check: clause S, which is a statement about the architecture and has no counterpart in `eval`
(§3.4), and anything wider than `eval` carries (16 bytes, `Stop::Unmodelled` beyond). Those rows are cited, not
measured, and the document says which (§3.4, H-τ).

**V3 in detail.** One fixture per boundary (an ELF with a note, `DT_RELA`, version sections and DWARF; a Mach-O with
chained fixups; a PE with a relocation directory), each an in-memory image in the style of
`crates/r2engine/tests/engine/native.rs`. The forgetting list is a `const` array of `(class, selector)` in
declaration order. For each entry: build `E' = forget(E, entry)` *at the `Source` implementation* (the test's own
`Source`, so no production hook), run the same fixed command list, and compare every reported fact: EM-S on
`value()`, EM-G on `granted(G*)` for the one grant the two runs share, and once per class GR. *Revision 2:* the list
holds attribute classes only (§2.1); a forgetting is an opened account, never a removed record (C1); and EM-G is
tested for `G*` alone, since no other column of the table is a property of the engine (§8 B10). A budget is
detected from the driver's exhaustion report, not from reasons: `Unknown(Budget)` can be dropped by a deciding
operand (§1.5), so "no fact is `Unknown(Budget)`" does not show that none was hit. The fixture asserts
`contradicted()` and `refuted()` nowhere (consistency for both views). Cost: `(1 + items) ×` one engine run per
fixture. A separate, one-directional run covers decomposition classes: forget a symbol and assert soundness only
(Theorem 5(i): two exact answers to one key agree).

**V4 in detail.** proptest (a dev-dependency of r2ssa already): a generator of straight-line, one-diamond **and
one-loop** r2il functions over a small alphabet (loads and stores at two addresses, one call, one block fill,
arithmetic, a compare-and-branch back edge), one random position weakened. Shrinking gives pairs like `vs → vr`
directly. *Revision 2 (§8 B11, G5):* without loops V4 never reaches a fixpoint, which is where Lemma F separates the
monotone analyses from the widened one. Under ruling Q4(β) a result "a bound appeared" on a fact that reads a
value range is reported for judgement and does not fail the run.

**V5 in detail** (*Revision 2*, §8 B20). H-lift (§3.4) is a statement about the lifter, and nothing in V1 to V4
reaches it. An instruction whose p-code is empty states "no effect"; that is true of `nop` and false of `mfence`.
So the lifter keeps a reviewed residue list per architecture, and the test walks the Sleigh bundle's constructors
once: every constructor whose semantic section is empty, or names a user operation whose inputs omit an operand of
the constructor's own display section, must be on the list with the row that replaces the silence (`Fence`,
`Trap`, `Unlisted`). One pass over the bundle, `O(constructors)`; the list is an index and its account is sealed
by that pass. The equivalence gate stays the evidence for the instructions it grades.

**Kani.** The contract's harnesses are Appendix B; they belong in `crates/r2source/src/confidence.rs` under the
existing `#[cfg(kani)] mod`, run by `scripts/quality-gate.sh` as it runs the built one. All 22 are green on the
final prototype source in one run (Appendix A, with times): 16 take under a minute each, one a minute and a half,
and five take 4, 4, 11, 18 and 27 minutes. For the gate the last two are too slow: prove the `Evidence` laws over an abstract totally ordered
warrant (a `u16` rank), which the two key harnesses now justify. That last restructuring is **not run**.

Mutation targets (`cargo-mutants`, as D835 plans): `Account::absent`, `Account::and`, `Silence::of`, `Grants::grant`, `Known::granted`, `Known::value`,
`Warrant::of`, `Slot::merge`, `Evidence::known`, and the row constructors of Part 3. Six seeded mutants of the
prototype algebra and ten of the prototype table were all killed by the tests above (Appendix A).

*Revision 2.* The contract's Kani harnesses were proved of the first draft's definitions. Those whose definitions
are unchanged stand (Appendix A lists them); `a_default_is_never_a_statement` (of `or_assume`) is retired, and the
three `Evidence` harnesses must be re-proved over `reason: Option<R>` with a symbolic seed (the first run seeded
with the least reason only, which is how B1 passed it). Until that run exists, the repaired `Evidence` laws rest
on enumeration **[E2]**, and D836 must not cite Kani for them.

---

# Part 3. `OpSemantics`: one table over the operations

## 3.1 Root cause, and the concrete semantics the table is measured against

`r2il` already owns an exhaustive `R2ILOp::memory_accesses()` (address operand, width, repeated) and
`reads_unstated()` / `writes_unstated()`. `r2ssa::SSAOp<V>` has neither: it answers *whether* (`is_memory_read`,
`is_memory_write`, `writes_unstated`, `has_observable_effects`) and never *where* **[read]**. So every r2ssa consumer
that needs an address destructures variants itself, lists the ones its author had in mind, and closes with a
catch-all. The five failing sites are five such lists. The fix is not a better list in each place; it is the owner
answering "where, how wide, how surely, and what else" for every operation, once.

**Concrete semantics.** A machine state is `σ = (ρ, μ, m, ε)`: registers and temporaries `ρ`, memory `μ` per space,
the exclusive monitor `m ∈ Option<(address, width)>`, and `ε`, everything the IL does not name (other threads, the
kernel, devices, processor state with no varnode). `Step(o, σ)` is the set of outcomes `(σ', flow, A)` of operation
`o` from `σ`, where `A` is the sequence of memory accesses `(kind, address, width)` it made.

*Revision 2 (§8 B15, B20, G14).* Three things the first draft left unsaid are part of the definition:

- **Agents.** `μ` changes by the steps of this thread's operations, and by two agents no operation of the function
  stands for: *other threads*, whose steps interleave with this thread's, and *the platform* (the kernel writes a
  signal frame below the stack pointer; a debugger; a device). An *execution* is an interleaving of this thread's
  steps with *foreign events*, each a change of `μ`. "Memory at `L` is unchanged across `π`" is therefore two
  statements: no step of `π` writes `L` (the rows), and no foreign event writes `L` during `π` (*quiescence*,
  §3.4). The first draft proved the first and concluded both.
- **Stops.** `eval` stops in three ways: `Stop::Undefined` (the IL gives no result for these inputs),
  `Stop::Unmodelled` (below), and `Stop::Unmapped` (a load or a store of an unmapped byte) **[RF]**. It has no stop
  for a store to a mapped byte that is not writable: in the model a store succeeds wherever a load of the same
  bytes did. On the machine it does not (§3.5, A5).
- **Width.** `eval` carries 16 bytes; a wider result is `Stop::Unmodelled` **[RF]** (`eval.rs:15`, `:292`). For an
  operand wider than that (`YMM`, `ZMM`, a 32-byte temporary) the definition is the IL's own text and no row is
  measured.

- For the 76 operations `r2il::eval` models, on one thread, `eval`'s outcome is the definition. `Stop::Undefined`
  means the IL gives no result for these inputs.
- `eval` refuses 10 with `Stop::Unmodelled` ("the run cannot go on, and says nothing about what follows"):
  `Breakpoint`, `CallOther`, `Cast`, `CpuId`, `Extract`, `Indirect`, `Multiequal`, `New`, `SegmentOp`,
  `Unimplemented` **[read]**, confirmed for the five the test reaches **[X]**. For these `Step` is whatever the
  machine does, and the table may say less than "anything" only where the IL's own definition does.
- Ten r2il operations have **no producer**: the lifter turns every pseudo-op but `CallOther`, and every analysis
  op-code, into `LiftError::Unsupported` (`r2sleigh-lift/src/disasm/mod.rs`, the op-code match), and outside tests
  no crate builds an `R2ILOp::{CpuId, New, Cast, Extract, Insert, SegmentOp, Multiequal, Indirect, PtrSub, Nop}`
  (a syntax scan of every expression that names a variant, Appendix A). The p-code reference agrees for six of
  them: `MULTIEQUAL`, `INDIRECT`, `PTRADD`, `PTRSUB`, `CAST` and `INSERT` "are not generated as part of the raw
  translation of a machine instruction" (Ghidra, "Additional P-CODE Operations", re-read). They can still arrive in
  serialized IL. On the SSA side `SSAOp::Insert` is live: renaming mints it for a write to part of a register
  (`rename.rs:376`, `:1111`). The rows below follow the doc comments, and `eval` for the three it models (`Insert`,
  `PtrSub`, `Nop`). For the seven `eval` does not model either, deleting them is cleaner than specifying them (O7).

**Two hypotheses, not one** (*Revision 2*, §8 B20). **H-τ**: each row covers its IL operation (Definition 12), with
`eval` the definition where it has one. **H-lift**: for every instruction, the rows of the operations it lifts to,
in order, cover what the machine does when it executes the instruction. The theorems of §3.5 are about the binary,
so they need both; the first draft stated and evidenced the first only. H-lift fails at head on five classes
**[RF]**: a float operation after the rounding mode changed (`addsd` after `ldmxcsr`: `FloatAdd` is
`Function(Total)` and `eval` rounds to nearest-even, so two sums under two modes fold to `x == x`); `hlt` (a
`Branch` to itself, rendered as an unmarked empty loop); `mfence`, `lfence`, `sfence`, `pause` (no operation at
all); gathers and masked moves (§3.3, CallOther); `clflush` (an `Always` read the machine does not make). The
repairs are rows, not proofs: a float operation reads the rounding mode, so its row is `ReadsUnnamed`, or the fact
that folds it is held under a named premise ("the default floating-point environment"), exactly as O5 argues for
the direction flag; an instruction the architecture defines as an ordering point lifts to a `Fence`, and
(*Revision 3, ruling R1*) an access the architecture orders lifts with that ordering on the access itself
(`AccessOrdering`, §3.2), read from the SLEIGH semantics; `hlt` is a `Trap`. What gates H-lift is the equivalence gate for the instructions it grades, and V5 (§2.5) for every lift that
is empty or drops an operand.

## 3.2 The types

```rust
// crates/r2il/src/semantics.rs (new). r2il owns every row; generic in the operand so r2ssa shares the constructors.

/// Why an effect is not listed, and so who else may state it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unlisted {
    /// A callee runs: its summary states the effect, or nothing does.
    Callee,
    /// A user operation: its language's row states the effect, or nothing does.
    UserOp { index: u32, named_output: bool },
    /// The lift has no semantics for the instruction.
    Unimplemented,
    /// An allocation the low IL does not model.
    Allocation,
    /// Control left to the environment: what runs before it comes back, if it does, is unstated.
    Trap,
}
/// Who may state what an unlisted effect is. Owned here, so a cause filter elsewhere is a reading, not a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refiner { /** The callee's summary. */ Summary, /** The language profile's row. */ Profile, /** No one. */ Nothing }
impl Unlisted { pub const fn refined_by(self) -> Refiner; }   // exhaustive: Callee, UserOp, and the other three

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Occurs { /** Whenever the operation completes. */ Always, /** A guard, a comparison or the monitor decides. */ May }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extent<'a, V> {
    /// As many bytes as `operand` is wide, from the address.
    Of(&'a V),
    /// Up to `count` elements of `element` bytes, the first at the address, descending where `direction` is not zero.
    Run { element: u32, count: &'a V, direction: &'a V },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access<'a, V> {
    pub kind: AccessKind,              // r2il::eval::AccessKind { Read, Write }
    pub space: SpaceId,
    pub address: &'a V,
    pub extent: Extent<'a, V>,
    pub occurs: Occurs,
    /// The operand that is exactly the bytes read or written, where one is.
    pub value: Option<&'a V>,
    /// *Revision 3, ruling R1:* the ordering the instruction states for this access (lifted, never inferred).
    pub ordering: AccessOrdering,
}

// crates/r2il/src/memory.rs, beside `MemoryOrdering` (which stays the type of `Fence` and of an exclusive pair).
/// How an access orders memory, as the SLEIGH semantics of its instruction state it (ruling R1). `Plain` is the
/// architecture's baseline access (x86 `mov`, Arm `ldr`/`str`); it is never read as "no other agent writes".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
pub enum AccessOrdering {
    Plain,
    /// `ldar`, `ldapr`, `lda`, the read of an acquire or acq-rel read-modify-write.
    Acquire,
    /// `stlr`, `stl`, the write of a release or acq-rel read-modify-write.
    Release,
    /// x86 `xchg` with memory and every `lock`-prefixed access; the accesses of a seq-cst read-modify-write.
    SeqCst,
    /// One side of a monitor pair (`ldxr`/`stxr`, `ldrex`/`strex`, `lr`/`sc`); the pair's own ordering rides along.
    Exclusive(MemoryOrdering),
}
impl AccessOrdering {
    /// Whether the access is an ordering action: everything but `Plain` (ruling R1).
    pub const fn synchronises(self) -> bool { !matches!(self, Self::Plain) }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryEffect<'a, V> {
    /// Every access, in the order made: at most three, held inline (as `memory_accesses` holds them today).
    Listed(Accesses<'a, V>),
    /// It may read or write any byte of any space.
    Unlisted(Unlisted),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterEffect {
    /// Reads its inputs and writes its output, nothing else.
    Named,
    /// Reads registers no operand names; writes its output alone.
    ReadsUnnamed,
    /// May read and write any register.
    Unlisted(Unlisted),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    Next,
    Jump { conditional: bool, direct: bool },
    /// A multiway jump whose block terminator carries the targets (r2ssa only).
    Switch,
    Call { direct: bool },
    Return,
    Trap,
    /// It may not come back, or come back elsewhere.
    Unlisted(Unlisted),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Monitor { Untouched, /** Marks the address and width read. */ Marks, /** Reads the mark and clears it. */ Takes, Clears, Unlisted(Unlisted) }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Domain { Total, /** No result stated on some inputs; no trap. */ Unspecified, /** Traps on some inputs. */ Faults }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Output {
    None,
    /// A function of the named inputs alone.
    Function(Domain),
    /// A function of the named inputs **and of the edge the block was entered by** (r2ssa's `Phi`; §8 B17).
    Selected,
    /// Also depends on memory, the monitor, unnamed registers or the environment.
    Observed,
    /// Written on some executions only: elsewhere the output keeps what it held.
    Partial,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpSemantics<'a, V> {
    pub memory: MemoryEffect<'a, V>,
    pub registers: RegisterEffect,
    pub control: Control,
    pub monitor: Monitor,
    /// What it may be among the ordering actions of the source's concurrency model (§3.4; was `synchronises: bool`).
    pub ordering: Ordering,
    pub output: Output,
}

/// What the operation is as an ordering action (*Revision 3, ruling R1*): derived from its accesses' lifted
/// `AccessOrdering` and its kind, never stored beside them. A row still cannot see `_Atomic` in an x86 `mov`
/// (§8 B13): that access is `Plain`, and what licenses reading it as unshared is Definition 13b and Theorem A″.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ordering {
    /// Every listed access is `AccessOrdering::Plain` (or there is none) and the op is no fence: no ordering action.
    Plain,
    /// One access orders (`Acquire`, `Release`, `SeqCst`, `Exclusive`), or the op is a `Fence`, an `Atomic`, a
    /// `ClearExclusive` or an `IndivisibleAccess`.
    Synchronises,
    /// May hold any ordering actions: a call, a block move with no stated ordering, anything unlisted.
    Compound,
}
impl<V> OpSemantics<'_, V> {
    /// Ruling R1: such an op is never elided, merged, forwarded across, or an anchor of a round trip.
    pub const fn synchronises(&self) -> bool { !matches!(self.ordering, Ordering::Plain) }
}

/// Derived, never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Purity { Pure, PureWhereDefined, Observes, Effects }
```

None of these has a `Default`; `MemoryEffect::Listed` of nothing is written `Accesses::none()` and is a statement
("touches no memory"), not an absence.

**Routers.** The two enums are distinct types, so there are two matches, both exhaustive, both in the owner file,
neither with a catch-all:

```rust
impl R2ILOp   { pub fn semantics(&self) -> OpSemantics<'_, Varnode>; }   // crates/r2il/src/opcode.rs
impl<V> SSAOp<V> { pub fn semantics(&self) -> OpSemantics<'_, V>; }      // crates/r2ssa/src/op.rs
```

Each arm only moves fields into a row constructor of `r2il::semantics` named after the variant
(`rows::load(dst, space, addr)`, `rows::block_transfer(&transfer)`, `rows::value(Domain::Total)`, …). r2ssa adds
five rows of its own (`Phi`, `Switch`, `CallDefine`, `CallRestore`, `CallUse`). The routers cannot disagree on a
shared operation except by calling a different constructor, and one test in r2ssa forbids that: for one exemplar of
each of the 84 shared variants, lift the r2il operation to SSA and compare the two rows up to the operand map.

`Extent::Of(operand)` instead of a byte count is what lets one constructor serve `Varnode`, `SSAVar`, `VarId` and
`ValueId`: the last two carry no width, and their consumers already resolve widths through the value table. r2il's
`memory_accesses()` stays as the `Varnode` view (`size = operand.size`). The prototype used `Bytes(u32)` because it
only instantiates `Varnode`.

**Derived readings.** Every predicate about an operation's *effect* that the two owners expose today becomes one
line over the row:

```rust
impl<V> OpSemantics<'_, V> {
    pub fn lists(&self, kind: AccessKind) -> bool;        // a listed access of that kind
    pub fn may_read_memory(&self) -> bool;                // lists(Read)  || memory is Unlisted
    pub fn may_write_memory(&self) -> bool;               // lists(Write) || memory is Unlisted
    pub fn reads_unnamed(&self) -> bool;                  // registers is ReadsUnnamed or Unlisted: true at every call
    pub fn writes_unnamed(&self) -> bool;                 // registers is Unlisted: true at every call
    pub fn unsummarised(&self) -> bool;                   // registers is Unlisted(c) and c.refined_by() != Summary
    pub fn memory_spaces(&self) -> Spaces;                // None | One(space) | Unlisted: three answers
    pub fn purity(&self) -> Purity;
    pub fn is_inert(&self) -> bool;                       // §3.5, Theorem E′
    pub fn must_stay(&self, keep_reads: bool) -> bool;    // what dead-code removal may not remove
}
```

*Revision 2 (§8 B21).* The first draft said "every predicate … becomes one line over the row" and that P1 and P2
move nothing. Three corrections.

1. **Two questions had one name.** At head `writes_unstated()` is `CallOther | Unimplemented` on both owners
   (`r2il/src/opcode.rs:1184`, `r2ssa/src/op.rs:1604` **[read]** at 4858bf4f7). `writes_unnamed()` ("registers is
   `Unlisted`") is also true of `Call`, `CallInd`, `Breakpoint` and `New`. The first asks "an unlisted effect no
   summary will refine"; the second "may write a register it does not name". Today's question is `unsummarised()`,
   and its cause filter is no second table: who refines a cause is stated once, by `Unlisted::refined_by`. The
   callers **[read]**: `r2ssa/src/address.rs:612` and `site_boundary.rs:1372` ask
   `is_call() || writes_unstated()`, which is `writes_unnamed()` up to `Breakpoint` (no CFG successor) and `New`
   (no producer); `semantic/frame_reach/walk.rs:1346` and `site_boundary.rs:1253` ask it alone and mean
   `unsummarised()`. `reads_unstated()` (`CallOther | CpuId | Unimplemented`, `opcode.rs:1175`) has two callers,
   `r2il/src/eval/independence.rs:333` and `:413`, and is `unsummarised()` or `ReadsUnnamed`. P1 and P2 introduce
   the readings with today's extensions, so nothing moves there; each caller then moves to the reading it means
   in a step of its own, with the census. (The refutation counts six callers of `writes_unstated`; two of its six
   call `reads_unstated`, and its `site_boundary.rs:1256` is `:1372` at 10870009a and at 4858bf4f7. Its point
   stands.)
2. **Not every public method is a reading.** `float_op`, `value_movement`, `writes_only_temporaries`,
   `is_local_branch`, `local_offset` on `R2ILOp`, and `operation`, `stored`, `jump`, `call` on `SSAOp` **[RF]**
   name the operation or project an operand; they state no effect and stay as matches in the owner file. The rule,
   which `SECOND_CLASSIFIER` (2) enforces (§4.3): a match may say *which* operation this is and hand out its
   operands; whatever says what the operation *does* reads the row.
3. **`memory_space()` needs a third answer.** At head it is `Some(space)` for eight arms and `_ => None`
   (`op.rs:1307` **[read]**): `None` is both "touches no memory" and "a call". That is the `is_control_flow()`
   defect in the memory column; `memory_spaces()` returns `None | One(space) | Unlisted`.

`purity`: `Effects` if it may write memory, or its registers are `Unlisted`, or control is not `Next`, or the monitor
is not `Untouched`, or its ordering is not `Plain`; else `Observes` if it may read memory, or reads unnamed
registers, or its output is `Observed` or `Partial`; else `PureWhereDefined` if its output is
`Function(Unspecified | Faults)`; else `Pure`. Purity is about effects. **It does not say the output is a function
of the inputs**: a `Phi` is `Pure` and its output is `Selected` (§8 B17). Clause O of Definition 12 speaks of
`Function(d)` only. Over the 86 operations that gives 19, 4, 12 and 51 (a block scan or compare is `Observes`, a
move or fill `Effects`) **[X]** (computed with `synchronises`; `ordering ≠ Plain` holds of the same operations and
of the block move, which was `Effects` already, so the counts stand **[D]**).

Agreement with what `r2il` has today, on one of every one of the 86 variants and seven further shapes **[X]**
(`/tmp/opsem-proto/src/derived.rs`):

| Today | From the row | Agrees |
|---|---|---|
| `memory_accesses()` (kind, space, address, size, repeated), in order | the listed accesses | all |
| `is_memory_read()`, `is_memory_write()` | `lists(Read)`, `lists(Write)` | all |
| `writes_unstated()` | `unsummarised()`: `registers` is `Unlisted(c)`, `c.refined_by() ≠ Summary`, i.e. `UserOp \| Unimplemented \| Allocation \| Trap` | all but `Breakpoint` and `New`, where today's answer is `false`: a deliberate move (a trap has no CFG successor; `New` has no producer), or keep a two-cause filter and move nothing |
| `reads_unstated()` | that, or `ReadsUnnamed` | the same |
| `transfer()` is `Some`, its `direct` and `call` | `control` is `Jump` or `Call`, same flags | all (`transfer()` is `None` for `Return`: it names a target) |
| `is_control_flow()` | `control` is `Jump`, `Call`, `Return` or `Trap` | all; it is `false` on the three operations whose control is `Unlisted` (`CallOther`, `Unimplemented`, `New`) |
| `is_speculatable_value()` | `output` is `Function(Total \| Unspecified)` and purity at most `PureWhereDefined` | all but `Indirect` |

The one deviation is deliberate: `Indirect` ("dst is src unless the operation `indirect` wrote it") is `Observed`,
and today it counts as speculatable; it has no producer. Note what the first three rows mean: `is_memory_write()` is
"lists a write", and it is `false` for a call and for a user operation. The name reads as "may write" and five
consumers read it so. After the port the two questions have two names. The `is_control_flow()` row is the same
defect in the control column, in the owner itself: `is_control_flow()` is an exhaustive match (no catch-all) into `bool`, and a
`bool` has no way to say "unstated", so a user operation is "not control flow". Exhaustiveness is necessary and not
sufficient: the answer type needs the third value (§1.10, "a negative and an unknown").

r2ssa's `has_observable_effects(keep_reads)` is, up to one row, `must_stay(keep_reads)`: control not `Next`, or
`lists(Write)`, or memory `Unlisted`, or ordering not `Plain`, or the monitor touched, or output `Partial`, or a
`Run` extent, or `ReadsUnnamed`, **or output `Function(Faults)`**, or (`keep_reads` and `lists(Read)`); plus
`CallUse`, which has no effect and exists so liveness keeps its producer: the owner says so in one line
(`SSAOp::must_stay`), not the row. *Revision 2 (§8 G12):* the first draft omitted `Function(Faults)` and claimed
equality with the list at `op.rs:1613`. A division that traps must stay: removing it removes the trap. Head's
`has_observable_effects` does not name `IntDiv` **[read]**; the trapping division is kept by a second owner, r2dec's
`machine_effectful` (`render/values.rs:294`, arms `Divide | Remainder`, then a catch-all over `MachineExprKind`,
**[read]** at 4858bf4f7). So `must_stay` and `has_observable_effects` differ on the four division operations, and
that difference is the point: the fact "this operation can trap" gets one owner, the row, and r2ssa's dead-code
pass then keeps a division it removes today (a census move to judge), or the split stays and is written down.
Variant by variant the rest is the list at `op.rs:1613` **[P]**, by enumeration against the notes of that
function; not run, since the prototype does not build r2ssa (O12).

## 3.3 The table

`R` and `W` are read and write accesses `[address, address + |operand|)`; `Run(x)` is a run from address operand
`x`. Columns not shown are `Named`, `Next`, `Untouched`, not synchronising.

**Value operations (63).**

| Operations | Output | Purity |
|---|---|---|
| `Copy IntAdd IntSub IntMult IntNegate IntCarry IntSCarry IntSBorrow IntAnd IntOr IntXor IntNot IntLeft IntRight IntSRight IntEqual IntNotEqual IntLess IntSLess IntLessEqual IntSLessEqual IntZExt IntSExt Piece Subpiece PopCount Lzcount FloatAdd FloatSub FloatMult FloatDiv FloatNeg FloatAbs FloatSqrt FloatCeil FloatFloor FloatNaN FloatEqual FloatNotEqual FloatLess FloatLessEqual Int2Float FloatFloat PtrAdd` (44) and, with no producer, `PtrSub Insert Multiequal SegmentOp Cast Extract` (6) | `Function(Total)` | `Pure` |
| `BoolNot BoolAnd BoolOr BoolXor Select` (an operand that is not 0 or 1), `FloatRound` (a tie), `Trunc Float2Int` (NaN, out of range) | `Function(Unspecified)` | `PureWhereDefined` |
| `IntDiv IntSDiv IntRem IntSRem` | `Function(Faults)` | `PureWhereDefined` |
| `Indirect` (unproduced) | `Observed` | `Observes` |

The second and third lines are where `eval` answers `Stop::Undefined` **[read]**, seen for `BoolAnd` and `IntDiv`
**[X]**.

**Memory operations (11).** *Revision 3 (ruling R1):* the column **Access ordering** is the lifted
`AccessOrdering` of each access, in the order of the Memory column; **Ordering** is the op's derived class.

| Operation | Memory | Access ordering | Monitor | Ordering | Output | Purity |
|---|---|---|---|---|---|---|
| `Load { dst, space, addr, ordering }` | `R` of `dst`, always, value `dst` | `ordering` (`Plain`, `Acquire`, `SeqCst`) | | `Plain` iff `ordering` is `Plain`, else `Synchronises` | `Observed` | `Observes` if `Plain`, else `Effects` |
| `Store { space, addr, val, ordering }` | `W` of `val`, always, value `val` | `ordering` (`Plain`, `Release`, `SeqCst`) | | the same | `None` | `Effects` |
| `LoadGuarded { dst, .., guard, ordering }` | `R` of `dst`, **may** | `ordering` | | the same | **`Partial`** | `Observes` if `Plain`, else `Effects` |
| `StoreGuarded { .., val, guard, ordering }` | `W` of `val`, **may**, value `val` | `ordering` | | the same | `None` | `Effects` |
| `LoadLinked { dst, ordering, .. }` | `R` of `dst`, always | `Exclusive(ordering)` | `Marks` | `Synchronises` | `Observed` | `Effects` |
| `StoreConditional { result, .., val, ordering }` | `W` of `val`, **may** | `Exclusive(ordering)` | `Takes` | `Synchronises` | `Observed` if a result is named | `Effects` |
| `ClearExclusive` | none | | `Clears` | `Synchronises` | `None` | `Effects` |
| `Atomic`, `Fetch { op, operand }`, `ordering` | `R` of `dst` always, then `W` of `dst` always | read: `Acquire` if `ordering ∈ {Acquire, AcqRel}`, write: `Release` if `ordering ∈ {Release, AcqRel}`, both `SeqCst` if `SeqCst`, `Plain` for `Relaxed` | | `Synchronises` (indivisible whatever its ordering: never a plain anchor, §3.5 A0) | `Observed` (the old value) | `Effects` |
| `Atomic`, `CompareExchange { expected, replacement }`, `ordering` | `R` of `dst` always, then `W` of `dst` **may**, value `replacement` | as `Fetch` | | `Synchronises` | `Observed` | `Effects` |
| `Fence { ordering }` | none | | | `Synchronises` | `None` | `Effects` |
| `IndivisibleAccess` | none of its own: the plain accesses after it, to the end of the instruction, are one indivisible access | | | `Synchronises`, and it *governs* those accesses: none of them is a plain anchor (§3.5 A0) | `None` | `Effects` |
| `BlockTransfer`, `Move` | `R Run(source)` always, `W Run(destination)` always | `Plain`, `Plain` | | `Plain` (a write then a read per element: Definition 13b reads it as a possible pair) | `None` | `Effects` |
| `BlockTransfer`, `Fill` | `W Run(destination)` always (the value is `source`) | `Plain` | | `Plain` | `None` | `Effects` |
| `BlockTransfer`, `Scan(stop)` | `R Run(destination)` **may** (a prefix) | `Plain` | | `Plain` | `Observed` (the answer) | `Observes` |
| `BlockTransfer`, `Compare(stop)` | `R Run(source)` **may**, `R Run(destination)` **may** | `Plain`, `Plain` | | `Plain` | `Observed` | `Observes` |

Every other operation has no access and `Ordering::Plain`, except `Call`, `CallInd`, an unlisted `CallOther` and
`Unimplemented`, which are `Compound` (their memory is `Unlisted`). A `CallOther` with a cited `Confined` row is
`Plain` only if the row also states that it orders nothing; a cited barrier user operation (`DataMemoryBarrier`,
`DataSynchronizationBarrier`, `InstructionSynchronizationBarrier`) lowers to `Fence { SeqCst }` in the lift
(today it stays an unlisted `CallOther`, which is `Compound`: conservative and so sound).

**Where the column comes from** (ruling R1: lifted, from the SLEIGH semantics; `r2sleigh-lift` is the owner).

| Architecture, instruction | SLEIGH today | Lift at head **[R3]** / **[RF]** | Lift required |
|---|---|---|---|
| AArch64 `ldar`, `ldapr`, `ldlar`, `ldaxr` | `LoadAcquire()` / `LoadAcquirePC()` after the load (vendored `sleigh-config` #15) | `LOAD`, then `FENCE(Acquire)` (`a64.one_ldar.pdil.txt`) | `LOAD … ordering: Acquire` (`ldaxr`: `LoadLinked { ordering: Acquire }`): the marker is read by the instruction rule below, not folded into a neighbouring op; no separate `Fence` |
| AArch64 `stlr`, `stllr`, `stlxr` | `StoreRelease()` before the store | `FENCE(Release)`, then `STORE` (`a64.one_stlr.pdil.txt`) | `STORE … ordering: Release` |
| AArch64 `ldxp`, `ldaxp` (and `stxp`, `stlxp`) | `SetExclusiveMonitors(addrReg, 16:1)` before **both** loads (the monitor spans 16 bytes); `ldaxp` ends with `LoadAcquire()` after the second load (`AARCH64base.sinc:2916`, `:3586`) **[read]**; r2sleigh-lift's recogniser binds the monitor to the next load only | `LOAD_LINKED [x0]`, then a **plain** `LOAD [x0+8]`; `ldaxp`: `FENCE(Acquire)` as op 5, after the second load (adv-r3 `run_b.txt`, `run_c.txt`) **[run, adversary]** | both halves one `LoadLinked` of 16 bytes (or two `LoadLinked`s sharing the instruction's monitor), ordering `Exclusive` (`ldaxp`: `Exclusive` + `Acquire`) on **both**; the store pair likewise `StoreConditional` on both halves |
| A32/T32 v6+ `ldrex`, `ldrexb`, `ldrexh`, `ldrexd` | **no marker**: `Rd = *Rn;` (`ARMinstructions.sinc:2949`, `:2959`, `:2965`, `:2973`); only `strex*` carries `hasExclusiveAccess` (`:5613`) | a bare `LOAD` (adv-r3 `e.s`/`d.s`) **[run, adversary]**; `strex` is `STORE_CONDITIONAL` | a `sleigh-config` patch giving `ldrex*` a `SetExclusiveMonitors(Rn, width)` pcodeop (as AArch64 has); lift to `LoadLinked`, ordering `Exclusive`; `ldrexd` both words. Until the patch lands, r2sleigh-lift states `Exclusive` from the reviewed mnemonic list (V5′) and the gap is a listed residue, never `Plain` |
| AArch64 LSE `ldadd{a,l,al}`, `swp*`, `cas*` | atomic bracket | `ATOMIC_* (ordering)` | unchanged; per access as in the table |
| A32/T32 v8 `lda`, `ldab`, `ldah`, `ldaex*`; `stl`, `stlb`, `stlh`, `stlex*` | **no marker** (`ARMv8.sinc:408`: `Rd = *Rn`) | plain `LOAD` / `STORE` (`a32.one_lda.pdil.txt`) | a `sleigh-config` patch marking them as #15 marked AArch64, then as AArch64 |
| x86 `xchg` with memory, `lock`-prefixed RMW | `LOCK`/`UNLOCK` bracket | `ATOMIC_* (SeqCst)` (`lb.a_xchg.pdil.txt`) | unchanged |
| x86 `mfence`, `lfence`, `sfence` | **empty body** (`ia.sinc:5333`) | nothing (`fe.f_mfence.pdil.txt`) | a `sleigh-config` patch giving each a pcodeop; lift to `Fence { SeqCst }`, `Fence { Acquire }`, `Fence { Release }` |
| x86 `mov` (incl. a C11 acquire load or release store under TSO) | plain | `LOAD` / `STORE` | `Plain`: TSO's order is the baseline, not a stated ordering; Theorem A″ reads it under `DataRaceFree` |
| x86 `pause`, `prefetch*`, `clflush` | hints | nothing / a read | no ordering; on V5's reviewed list with the reason (`clflush`'s read is B20's) |
| Arm `dmb`, `dsb`, `isb` | `CALLOTHER(DataMemoryBarrier)` etc. | `CALLOTHER` | `Fence { SeqCst }` |
| RISC-V `fence`, `amo*.aq/.rl`, `lr`/`sc` | not checked here | not run | as above; on V5′'s mnemonic list from the RISC-V ISA manual's A extension and `fence` **[derived]** |

**The instruction rule** (*Revision 4*, adversary B13 (iii)). Ordering is a property of an *instruction's* access
set, not of the op a marker happens to follow: if one instruction's p-code holds an acquire marker, **every** load
of that instruction is `Acquire`; a release marker, **every** store is `Release`; an exclusive marker or monitor
pcodeop on any access, **every** access of that instruction in the same direction is `Exclusive` (so a pair's two
halves agree); a marker the rule cannot attribute (a marker in an instruction with no access, other than a barrier)
is a V5′ failure, not a guess. The rule is `O(k)` per instruction of `k` ops and runs once at lift. It makes
`ldaxp`'s trailing `FENCE(Acquire)` mark both loads and leaves no op `Relaxed`.

**V5′ (replaces "V5 enumerates every constructor with a marker").** A marker search cannot find a markerless
exclusive (`ldrex*`) or a half the SLEIGH left plain (`ldxp`'s second load). V5′ is a **reviewed per-mnemonic
list** per architecture, taken from the manual's class tables, not from the SLEIGH: AArch64 "Load/Store exclusive",
"Load-Acquire/Store-Release", "Atomic memory operations", and the barriers (Arm ARM C3.2.6–C3.2.12, §C6); A32/T32
`ldrex*`/`strex*`/`lda*`/`stl*`/`clrex`, `dmb`/`dsb`/`isb`; x86 `xchg` with memory, every `lock`-able RMW (Intel
SDM Vol. 3A §9.1.2.2), `mfence`/`lfence`/`sfence`; RISC-V A and `fence`. For every mnemonic on the list V5′ lifts
one encoding per addressing form and asserts the `AccessOrdering` of **each** access (both halves of a pair) and
each `Fence`; a mnemonic the lift does not yet meet stays on the list as a known gap with its reason, and the op
table reads a known-gap access as `Synchronises` (never `Plain`). V5′ is a test over a list, `O(list)` per bundle
build. r2il's serialized form changes (a field on four ops), so the IL version moves.

**Control (7) and state (5).**

| Operation | Row |
|---|---|
| `Branch { target }`, `CBranch { target, cond }`, `BranchInd { target }` | `Jump { conditional, direct }`, `direct` as `transfer()` has it; any non-zero `cond` is taken. An indirect jump's **target set is not in the row**: it is the edge index's (§3.4, family E4) |
| `Return { target }` | `Return`: an indirect jump through the return-address location. That it returns to the caller is the edge index's fact, certified by Lemma RS (§3.4, family E3); `push; ret` is a jump **[RF]**, and (*ruling R3*) an uncertified `Return` opens the function's edge account |
| `Call { target }`, `CallInd { target }` | `Call { direct }`; memory, registers and monitor `Unlisted(Callee)`; ordering `Compound`. **Where control continues is not in the row**: once at the next operation, never, at a landing pad (*R3:* a stated edge read from the LSDA), or again later (*R3:* only by a cited r2abi returns-twice row) are the edge index's facts (§3.4, family E2) |
| `Breakpoint` | `Trap`; memory, registers and monitor `Unlisted(Trap)`; ordering `Compound` |
| `CallOther { output, userop, inputs }` | everything `Unlisted(UserOp { index: userop, named_output })`; ordering `Compound`; output `Observed` or `None` |
| `Unimplemented` | everything `Unlisted(Unimplemented)`; ordering `Compound` |
| `New { dst, src }` (unproduced) | everything `Unlisted(Allocation)`; output `Observed` |
| `CpuId { dst }` (unproduced) | no memory; `ReadsUnnamed`; output `Observed`; `Observes` |
| `Nop` (unproduced) | nothing; `Pure` |

**r2ssa's own (5).**

| Operation | Row |
|---|---|
| `Phi { dst, sources }` | output **`Selected`**: the source its incoming edge selects, so a function of the sources *and of the edge*; no effect (purity `Pure`). *Revision 2 (§8 B17):* the first draft wrote `Function(Total)`, and clause O is false of it |
| `Switch { selector }` | `Control::Switch` |
| `CallDefine { dst }` | output `Observed` (what the callee left); `Observes` |
| `CallRestore { dst, src }` | `Function(Total)`, `dst = src`; `Pure`. That it holds is the boundary's claim, graded where it is emitted |
| `CallUse { src, storage }` | reads `src`; no output; never removed while its call stands |

Notes on the rows that the audit asked about.

**BlockTransfer.** `eval::block` runs up to `count` elements, element `i` at `(base ± i·e) & mask`, descending iff
the `direction` operand is not zero, and a scan or compare stops early **[read]**. So the footprint is a function of
three runtime values, any of which may be unknown. One owner function computes it (prototype
`/tmp/known-proto/src/span.rs`; its home is `r2il::semantics`):

```rust
pub enum Span { Empty, Range { lo: u128, hi: u128 }, Whole }
pub enum Count { Exactly(u64), AtMost(u64), Unknown }
pub enum Direction { Ascending, Descending, Unknown }
impl Weakest for Span { fn weakest() -> Self { Span::Whole } }
/// The width of an address **operand**: 1, 2, 4 or 8 bytes. `eval` holds an address in a `u64`, so there are four.
pub enum AddressWidth { One, Two, Four, Eight }
impl AddressWidth { pub const fn of(bytes: u32) -> Option<Self>; }   // None for any other width: the caller answers Whole
/// Every byte a run of `count` elements of `element` bytes from `base` may touch.
pub fn run_span(base: u64, element: u32, count: Count, direction: Direction, operand: AddressWidth) -> Span;
/// One access of `width` bytes at `address`: `Whole` if it crosses the end of its space, as `eval` wraps (§8 G11).
pub fn access_span(address: u64, width: u32, space_bytes: u32) -> Span;
```

With `n` the count or its bound, `e` the element and `M = 2^(8·operand)`: `n = 0` gives `Empty`; ascending
`[base, base + n·e)`; descending `[base − (n−1)·e, base + e)`; direction unknown, the hull
`[base − (n−1)·e, base + n·e)`; an unknown count, a run whose first or last element starts outside `[0, M)`, or a
range that ends above `2^64`, gives `Whole`.

*Revision 2 (§8 G7).* The last parameter was `pointer_bytes` and the text left open whose width it is. It must be
the width of the **address operand**, which is what `eval::block` wraps at, not the width of the space:
`addr32 rep movsb` on x86-64 lifts to `BLOCKMOVE [ram]EDI <- ESI x ECX`, a 4-byte operand in an 8-byte space
**[RF]**. With base `0xFFFF_FFF0` and 32 one-byte elements, the run wraps to address 0 at index 16; read with the
space's width the span is `[0xFFFF_FFF0, 0x1_0000_0010)` and misses it; read with the operand's width it is
`Whole` **[E2]**. The parameter is now a type with four values, so a width of 16 (where the first draft's shift
overflowed) cannot be passed.

*Lemma 7′ (the span holds the run).* For every operand width in `{1, 2, 4, 8}`, base, count `n`, index `i < n`,
element width `e ≥ 1`, direction, and each state of knowledge about count and direction, the bytes
`[x_i, x_i + e)` with `x_i = (base ± i·e) mod M` that `eval` touches at index `i` lie inside `run_span`, or the span
is `Whole`.

*Proof.* Let `ℓ = (n − 1)·e`. Ascending: if `base + ℓ < M` then for every `i < n`, `base + i·e ≤ base + ℓ < M`, so
`x_i = base + i·e` with no reduction, and `[x_i, x_i + e) ⊆ [base, base + ℓ + e)`. Otherwise the span is `Whole`.
Descending: if `ℓ ≤ base` then `x_i = base − i·e ≥ base − ℓ ≥ 0`, and `[x_i, x_i + e) ⊆ [base − ℓ, base + e)`.
Direction unknown: both conditions, and the hull holds both ranges. `AtMost(n)`: a run of `m ≤ n` elements is a
prefix of the run of `n`. A range ending above `2^64` is replaced by `Whole`, so a `Range` never wraps in the
space. ∎ **[E2]** `g7_a_run_span_holds_every_element_at_every_operand_width`: a 1-byte operand exhaustively (all
256 bases, elements 1, 2, 3, 4 and 8, every count to 70, which is past two wraps); for 2, 4 and 8 bytes, eleven
bases at the bottom, the middle and the top of the operand's range, elements 1 to 16 and counts to 33; every
index, three directions, exact and bounded counts. A span computed without the wrap test, seeded as a fault, is
caught. The first draft's **[K]**
harnesses (`…_64_bit_space`, `…_32_bit_space`) proved the 4- and 8-byte cases of the same statement with the wrap
at the parameter's width; they stand for those two widths once the parameter is read as the operand's, and 1 and
2 are **[E2]** only. Exact when the direction is known **[E]**; against `eval` itself, every access of 76,702
random block transfers lies in the span under all four states of knowledge, with addresses drawn near 0, 2³² and
2⁶⁴ **[X]** (first draft; the generator drew 8-byte operands in a 64-bit space, so it never met the case above).

"The write starts at the destination" is false when the direction flag is set: the audit's proposed
`Block { dst, src, count, kind }` needs the direction too. In `c7` the fill is
`BLOCKFILL [ram]RDI <- AL x RCX (1 bytes each, direction DF)` with `RDI = RSP + 8`, `RCX = 8`, and `DF` an entry
register **[R]**: ascending it covers `[RSP+8, RSP+16)`, descending `[RSP+1, RSP+9)`, which runs into the return
address; the hull is `[RSP+1, RSP+16)`. A must-write (a kill, or a forwarded value) may be claimed only with the
count and the direction both proven; a scan's or compare's reads are a prefix, so they are `May` over the whole run.
That `DF` is clear on entry is the callers' duty under the psABI (r2abi cites it, `platform.rs`
`X86_DIRECTION_FLAG`): a fact about code outside the function, so an assumption (O5).

**CallOther.** Default: everything unlisted, including that it may not return. Two refinements exist, both owned by
r2sleigh-lift's language profile (`ArchSpec.{user_ops, supervisor_calls, system_calls}` are there already):

```rust
// r2sleigh-lift: one row per user operation the profile can state; no row means the default.
pub enum UserOpClass {
    /// Enters the supervisor; `system_call` where a syscall table reads its number register.
    Supervisor { system_call: bool },
    /// Cited: reads its named inputs, writes its named output, touches no memory, returns.
    Confined,
    /// Cited: continues at the next operation or at the constant its `target`th input names; its
    /// registers stay unlisted and it lists no memory access (x86 `xbegin`, the one instance known).
    Transfers { target: u8 },
}
```

*Lemma 8 (the shape of an output-less user operation decides nothing).* If a user operation with no named output
"writes only the output its p-code names", it writes no register and no memory. Some are like that (`xend()`,
`ia.sinc:4947`, commits a transaction) and some are not: `rdtscp()` (`:4817`) has the same shape, no input and no
output, and writes `EAX`, `EDX` and `ECX`; the same file writes its twin out, `tmp:8 = rdtsc(); EDX = tmp(4);
EAX = tmp(0);` (`:4436`). Equal p-code, different machines: no rule that reads the shape is both sound and exact.
The sound one is the default row, and an operation that is neutral gets a cited `Confined` row. **[read]**
In the bundled x86-64 specification (`x86-64.slaspec` and the 23 files it includes, `sleigh-config` 1.0.1 as
`Cargo.lock` pins it) 138 of the 1756 declared user operations are used in statement position, 134 of them only
there (`rdtscp`, `swapgs`, `xsave*`, `xrstor*`, `_fxsave`, `_fxrstor`, `clzero`, `wrmsr`, `xbegin`, …). AArch64 has
145 of 623, ARM 98 of 328, RISC-V 19 of 33 (`ecall` among them), MIPS 28 of 136 (script in Appendix A).

Today three consumers hard-code the opposite of the owner **[read]**: `reaching_rules.rs:34` ("A user operation
writes only the output its p-code names, except one that enters the supervisor"), `interproc/mod.rs:2485` and
`function/rewrite.rs:521`, against `R2ILOp::writes_unstated()` ("`syscall` writes memory through any address a
register holds"). Five reproductions on the audited binary **[R]**:

| Fixture | Code | Rendered | Actually |
|---|---|---|---|
| `/tmp/opsem-notes/x/rd.so` `f` | `mov %rdi,%rax; rdtscp; ret` | `r2sleigh_residual_void(1); /* UserOperation(rdtscp) */ return r2sleigh_carrier_u64((uint64_t)arg0);` | the time-stamp counter's low half; `:RDTSCP { rdtscp(); }` names no output |
| `/tmp/opsem-notes/em/vs.so` `vr` | `mov g,%rdx; lea g,%rdi; fxsave (%rdi); mov %rdx,g; ret` | the residual and a return: the restore of `g` is elided | `fxsave` writes 512 bytes at `g` |
| `/tmp/opsem-notes/rv/ec.so` `f` (RISC-V) | `li a7,172; ecall; ret` | `afi`: `args: 0`, result `EntryInput`; no supervisor floor | `ecall` is the system call; it is not in `SUPERVISOR_CALLS`, a list of names |
| `/tmp/opsem-notes/x/tw.so` `w3`, `u3` | `w3: xbegin 1f; xend; ret; 1: movb $0,40(%rdi); ret` | `afl`: a 10-byte, one-block `w3`; `afi`: `args: 0`, no floor mark; the caller renders `w3();` | on an abort control continues at `1:`, which reads `rdi` and writes through it; those five bytes are in no function |
| `/tmp/opsem-notes/x/tx.so` `t` | `xbegin 1f; mov $1,%eax; xabort $0; mov $2,%eax; ret; 1: mov $3,%eax; ret` | two residuals, then `return r2sleigh_carrier_u32(2);` | run natively, `t()` is 3: no execution returns 2 |

**Control is a column of the same row.** `xbegin rel` lifts to `CALLOTHER(xbegin) [handler]`: the abort handler's
address is an input, and control may continue there. Four places answer "falls through" for a user operation, none
with evidence **[read]**: `R2ILOp::is_control_flow()` (`state_operation!() => false`); `r2sleigh-lift/src/flow.rs`
(`_ => None`, then `.unwrap_or(Flow::Fall)`, a variant documented "the next instruction and nowhere else");
`r2ssa/src/cfg.rs:347` (`_ => continue`, "Skip non-control-flow ops"); and, through the first, the body walk in
`r2engine/src/body.rs`. The last two rows of the table are the result. The `fxsave` twin `w2` prints
`args: 0 ; ~ at least 0 args`, a floor, and its caller refuses the call; `w3` prints an exact 0. radare2 6.2.3 gives
`w3` the same 10 bytes and one block, so the differential gate cannot see this. The table says `Unlisted`; what a
function may state when one of its operations has unlisted control is O9.

The p-code reference says the same of the operation itself (Ghidra, "Pseudo P-CODE Operations", re-read):
"Ideally, the output parameter is determined by the input parameters, and no variable is affected except the output
parameter. But this is no longer a strict requirement, side-effects are possible", and of the class, "Pseudo
operators may violate the requirement placed on other p-code operations that all effects must be explicit". So
"writes only its named output" is the ideal case, stated by nobody for any one operation.

**`Confined` is a cited row, or a default licensed by a structural silence** (*Revision 2*, §8 B19). The first draft
offered `or_assume(Confined, Premise::UserOpsConfined)` for every user operation that names an output. That is
refuted by the instruction's own operand list **[RF]**:

| Instruction | Lift at head | Machine |
|---|---|---|
| `vpgatherdd %ymm2,(%rdi,%ymm1,4),%ymm0` | `YMM0 = CALLOTHER(vpgatherdd) [YMM0, YMM2]` | reads eight words at `rdi + 4·ymm1[i]`; neither `rdi` nor `ymm1` is an input |
| `vpgatherdd (%rdi,%zmm1,4),%zmm0{%k1}` | a `LOAD`, then `CALLOTHER(vpgatherdd_avx512f)` of the loaded value | reads up to sixteen words and writes `k1`; the index and the mask are not inputs |
| `vmaskmovps %ymm0,%ymm1,(%rdi)` | `CALLOTHER(vmaskmovps_avx) [YMM1, YMM0]`, then a 32-byte `STORE` | writes only the selected elements: an `Always` write the machine does not make (H-lift) |

Each names an output. Head's signature of the gather function loses the pointer **[RF]**. So the class is not
`Confined`, and a default applied to it is B6 again: a convention asserted where a record says otherwise. In the
terms of §1.6 the question has two record classes, both owned by r2sleigh-lift, where the Sleigh constructor is
known:

- *the profile's rows:* a cited `UserOpClass` for this user operation (`Confined`, `Supervisor`, `Transfers`);
- *the constructor's operands:* an operand of the instruction that reaches no emitted operation, or a memory
  operand whose address is handed to the user operation (so the user operation dereferences it). Either is a
  record that the user operation's effect is wider than its inputs and output.

A cited row is a statement. With no row, `Confined` is `by_default(Confined, silence(UserOpsConfined))`, minted
only where the operation names an output (Lemma 8) and both classes are proven silent: the profile holds no row,
and the constructor was read whole and drops no operand. The gathers fail the second, so they keep the default
row. The test is necessary, not sufficient: an instruction with implicit operands has nothing to drop (`rdtscp`
is the example, and Lemma 8 already excludes it for naming no output), so what survives it is still an
assumption, held under a premise and printed. Cost: once per constructor, `O(operands × emitted operations)`.
Whether the premise exists and is granted is ruling Q5 (§8.4); it is a ninth premise (O1).

**Atomic.** One read and one write of `|dst|` bytes at `addr`; the write is `Always` for a fetch and `May` for a
compare-exchange (`eval` stores iff `expected == old`) **[X]** (a seeded "always" is caught). Its ordering is `Both`, so
it is a release and an acquire, and it is never an anchor of a round trip: `mov status,%rax; xchg %rax,status` is
certified as one at head and is not one **[RF]** (§3.5 A0, §3.6). `dst` is the old value: `Observed`.

**StoreConditional.** The write is `May` and the result `Observed`, **always**: no row lets a consumer conclude that
a conditional store took. `eval`'s monitor (takes exactly after a linked load of the same address and width, with
nothing between touching it, **[X]** over 200,000 sequences) is one thread's idealisation of Arm ARM B2.9; real
hardware may fail the store at any time. The monitor column therefore serves two readings only: these operations
are `Effects`, and a region from `LoadLinked` to `StoreConditional` is not inert.

**LoadGuarded.** `eval` leaves `dst` unchanged when the guard is 0, and SSA renaming gives `dst` a new version with
only `addr` and `guard` as inputs **[read]**: the old `dst` is not an SSA input. So the SSA value is defined only on
executions where the guard held: `Output::Partial`. The lifter always loads into a temporary of its own, so no
consumer is known to misread it; a consumer that treats it as "the loaded value" unconditionally would be wrong, and
the row now says so (O6).

**Breakpoint.** `Trap`. The CFG gives it no successor (`cfg.rs:343`: "A trap goes to the handler and not back"
**[read]**), so no CFG path continues past it and H-cfg′ makes its effect on resumption moot. The row still says
`Unlisted(Trap)`, the default-deny reading of an operation `eval` does not model: a consumer that walks operations
in address order, outside the CFG, stays sound. That no handler or debugger resumes is the engine's standing
reading and is named by no premise (O4).

## 3.4 Covering, spans, interference, quiescence and edges

*Revision 2.* This section is rewritten around three objects the first draft did not have: what a `Plain` access
may be as an ordering action (§8 B13), *quiescence*, the hypothesis that no agent other than the function's own
operations writes a location (§8 B14, B15), and the CFG as a derived index with an account (§8 B16).

**Definition 12 (a row covers an operation).** `τ` covers `o` iff for every `σ` and every
`(σ', flow, A) ∈ Step(o, σ)`:

- **M1** every access in `A` is allowed by a listed access evaluated in `σ` (same kind and space, inside its
  extent), or memory is `Unlisted`;
- **M2** `μ'` differs from `μ` only inside listed write extents, or memory is `Unlisted` (this is the step's own
  effect; a foreign event is no step of `o`, §3.1);
- **M3** if the step completes, every listed access with `Always` is in `A`, a run in full and in order;
- **R** `ρ'` differs from `ρ` only on the named output, unless registers are `Unlisted`; under `Named` the outcome
  depends on `ρ` only through the named inputs;
- **C** `flow` is one `control` allows; **Mo** `m'` is what `monitor` says; **O** under `Function(d)` the output is
  a function of the inputs wherever `d` defines it, and under `Selected` a function of the inputs and of the edge
  by which the block was entered;
- **S′** every ordering action of the step is one `ordering` allows. In the source's concurrency model (C11
  §5.1.2.4) the actions that order threads are a *release* and an *acquire*. `Releases`, `Acquires` and `Both`
  allow one action of that kind; `Compound` allows any sequence; `Plain` allows a release at a listed write and an
  acquire at a listed read, and nothing where it lists no access.

The first draft's clause was "**S** if `synchronises` is false, the operation is no ordering point of the
architecture's memory model", and H-τ took it "by definition". It is a statement about the machine and the
source, so it is true or false, and of `Load` and `Store` it is false **[RF]**: on x86-64 a `memory_order_release`
store and a `memory_order_acquire` load compile to plain `mov` (x86-TSO orders them without a barrier: Owens,
Sarkar and Sewell, TPHOLs 2009); at head AArch64 `stlr`/`ldar` and A32 `stl`/`lda` lift to plain `STORE`/`LOAD`.
No row can see `_Atomic` in a `mov`. So `Plain` does not say "no ordering action"; it says "no more than its
accesses", and whether an access is one is decided per location (Definition 13b).

`γ(τ)` is the set of operations' behaviours `τ` covers; `τ ⊑ τ'` iff `γ(τ) ⊆ γ(τ')`. The row with every column
`Unlisted` and ordering `Compound` is the top. **The direction of `May` (§8 B18):** by M3 an `Always` access must
occur, so a row with `Always` covers fewer behaviours than the same row with `May`: `Always ⊑ May`, strictly. A
consumer that reads a may-write as a definition (a kill, a value to forward) assumes the `Always` row, which is
*below* the table's. As interference (M2 alone) the two rows agree. The first draft said of such an arm that its
row is "the table's or above it"; for a definition it is below.

**H-τ (the table covers).** Evidence, exactly: M1, M3, the write half of R, C and Mo for 26 variants (all 11
memory, all 7 control, all 5 state, `Copy`, `IntDiv`, `BoolAnd`) on 400,000 random steps of the real `eval`, with
ten seeded faults in the rows all caught **[X]**; M2 follows from M1 because `State::store` logs every write it
makes **[read]**; the other 60 value operations write only their output by the construction of `eval`'s value
path **[read]** and were not exercised; the other half of R and the `Output` column are specified for V1 and not
measured (§2.5). **S′ is cited, never measured:** `eval` has one thread. The `Both` and `Compound` rows
over-approximate (an atomic, a fence, a linked pair, a call), and `Plain` is made safe by the reading of
Definition 13b, not by evidence about the architecture. The 10 operations `eval` refuses have the row their doc
comment gives or the top. **H-lift** (§3.1) is separate and fails at head on five instruction classes.

**Definition 13 (interference).** A location `L` is a space and a byte range that does not wrap. The *alias oracle*
answers `may_overlap(span, L)`; **H-alias**: it answers "disjoint" only when the two are disjoint on every
execution. `interferes(τ, L)` iff `τ.memory` is `Unlisted` and no summary refines it to a set disjoint from `L`, or
some listed write `a` in `L`'s space (or in a space not known) has `may_overlap(span(a), L)`, where `span(a)` is
`access_span` (`[address, address + width)`, and `Whole` if that crosses the end of the space, as `eval` wraps:
§8 G11), or `run_span` with what is known of the count and direction, and `Whole` when the address is unknown.

*Cost* (*Revision 2*, §8 B22; the first draft said "`O(1)` per operation and location"). One oracle query per
listed write (at most three in a row), plus one per reach term of a call's summary transported through the call's
arguments: `O(1 + t)` queries for a call whose summary has `t` terms. The oracle is `O(1)` in the cases it
decides: two offsets of one frame (an interval comparison); a frame slot proven unexposed against anything not
frame-relative (Lemma P); two addresses in different spaces. Everything else it answers "may overlap" in `O(1)`,
because there is no alias analysis outside the frame (O13). For `S` tracked slots and `I` operations the kill sets
are built once: each write's span against the slots sorted by offset, `O(I·log S + hits + T)` with `T` the total
of summary terms at call sites.

**Definition 13b (quiet locations; release, acquire, pair).** `plain(L)`, a `Known`, is one of:

- `Private`: `L` is a slot of the current activation's frame that Lemma P covers;
- `Plain`: the debug information states the type of the lvalue the access is made through, and neither
  `DW_TAG_atomic_type` nor `DW_TAG_volatile_type` is on its chain (`Stated` on `Basis::DebugInfo`);
- `Shared`: it states one of the two;
- `Unknown(NoDebugInfo)` otherwise.

`L` is *quiet* iff `plain(L)` is `Private` or `Plain`. For an operation `o` with row `τ`:
`may_release(o)` iff `τ.ordering ∈ {Releases, Both, Compound}`, or it is `Plain` and `o` lists a write to a location
that is not quiet. `may_acquire(o)` iff `τ.ordering ∈ {Acquires, Both, Compound}`, or it is `Plain` and `o` lists a
read of a location that is not quiet. `may_pair(o)` iff `τ.ordering = Compound`, or it is `Plain` and `o` lists a
`Run` write and a `Run` read, neither quiet (a block move writes, then reads the next element). A sequence of
operations is *pair-free* iff no `o_p` in it has `may_pair` and no `p < q` have `may_release(o_p)` and
`may_acquire(o_q)`. One operation with `Both` is one action and is not a pair by itself.

**Lemma R (between two accesses, only a release followed by an acquire lets another thread in).** Take an
execution of the source program with no data race. Let `a₁`, `a₂` be accesses by thread `T` to a location `L` that
is not atomic, `a₁` sequenced before `a₂`, and `u` a write to `L` by another thread that conflicts with both. If
`T` performs no release followed by an acquire strictly between `a₁` and `a₂`, then `u` happens before `a₁` or
`a₂` happens before `u`.

*Proof.* `u` conflicts with `a₁` and with `a₂`, and there is no race, so each pair is ordered by happens-before
(`hb`, the transitive closure of sequenced-before `sb` and synchronises-with `sw`). Suppose neither conclusion
holds: `a₁ hb u` and `u hb a₂`. The chain from `a₁` to `u` starts in `T` and ends in another thread, so it has a
first edge that leaves `T`; an edge between threads is an `sw` edge, and its source `e₁` is a release by `T` (an
atomic store, an unlock, a thread creation, a fence). `a₁` is an access to a non-atomic location, so it is no
release, and `a₁ sb e₁`. In the same way the chain from `u` to `a₂` has a last edge entering `T`, whose target `e₂`
is an acquire by `T` with `e₂ sb a₂`. Now `e₁ hb u hb e₂` and `hb` is a strict partial order, so `e₁ ≠ e₂` and not
`e₂ sb e₁` (else `e₂ hb e₁ hb e₂`). One thread's actions are totally ordered by `sb` at the machine level, so
`e₁ sb e₂`: a release followed by an acquire, strictly between `a₁` and `a₂`. ∎ **[D]** (C11's definitions from
memory). This is the condition of Ševčík, "Safe optimisations for shared-memory concurrent programs" (PLDI 2011),
for eliminating a redundant access: "no release-acquire pair … between" **[RF]** (the refuter's search extract; not
re-read here). The first draft's A3 asked for no "synchronising" operation, with plain accesses counted as none.

**Lemma P (a private slot is quiet).** Let `S` be a slot of the frame of an activation `α` such that
(P1) no operation of `α`'s function exposes an address from which `S` is reachable: frame reach certifies it, under
a sealed account of the function's operations;
(P2) at every point considered, `S` lies at or above `sp − z`, where `z` is the red zone the cited r2abi row gives
the platform's ABI (`r2abi::convention`, `red_zone`; 0 where the row states none).
Then, under `FrameIsolation` and `UbFreeSource`, no callee step and no foreign event writes `S` while `α` is live.

*Proof.* A write to `S` by code other than `α`'s own operations needs an address of a byte of `S`. (a) It was
handed one `α` exposed: excluded by P1. (b) It computed one from another object's address or from the stack
pointer. For a callee that is what `FrameIsolation` excludes ("a callee writes its caller's frame only through an
address the caller exposed"). For another thread or a signal handler it is pointer arithmetic that leaves its
object, undefined in the source (C11 §6.5.6p8), excluded by `UbFreeSource`. (c) The platform writes it: a signal
frame is pushed below `sp − z`, by the ABI's red-zone clause, and P2 puts `S` above that. ∎ **[P]**, on the premises'
text as documented at head and the ABI rows as r2abi cites them; nothing run. The refuter's `below` stores at
`rsp − 1024`, P2 fails, the kernel overwrites the slot, and head forwards the store unmarked **[RF]**.

**Definition 13c (quiescence).** `Q(L, π)`: in the execution considered, no foreign event writes `L` while the
steps of `π` run. Two ways to have it, and no third:

- **Q-TP** (thread-private): `plain(L) = Private`. By Lemma P. Warrant: `FrameIsolation`, `UbFreeSource`.
- **Q-SRC** (stated plain): `plain(L) = Plain`, and `π` is pair-free between its two anchors, which both access
  `L`. By Lemma R no other thread's write lies between them; a signal handler that writes an object that is not
  a lock-free atomic or `volatile sig_atomic_t` is undefined (C11 §7.14.1.1p5). Warrant: `Basis::DebugInfo` and
  `UbFreeSource`; the statement is about the source the binary was compiled from, which is what that premise is
  about.

With `plain(L)` `Shared` or `Unknown` there is no quiescence and no certificate: the access is kept (AGENTS.md rule
8). Whether an unknown qualifier may be read as plain under a premise is ruling Q3 (§8.4). *Revision 3:* R1 decides it. An escaping `L`
whose qualifier is unknown is read under `Premise::DataRaceFree`; a non-escaping frame slot needs no premise; Q-TP's
warrant (`FrameIsolation`, `UbFreeSource`) and Q-SRC's pair-freeness are superseded inside one block by Theorem A″,
and stay as written (Lemma P, `FrameIsolation`) for a non-escaping slot across a call (Theorems B″, C″).

**Lemma P′ (a callee discharged by its summary)** (*Revision 4*, adversary G10). In Lemma P's case (b), a callee
whose summary is sealed and states its frame reach (`FrameReach`: every write is to its own frame below its entry
`sp`, or through an address derived from an argument or a global, transitively over its own callees' summaries)
cannot compute an address of `S` from the stack pointer, so (b) holds **with no premise** for that call; `S` must
also be unexposed to the arguments (P1). `FrameIsolation` is then needed only for a call whose callee has no such
summary (an import, an unanalysed or open callee). Both cases also need the caller's control account sealed at the
call (Rule R3): with a returns-twice continuation unstated, the path from the store to the reload is not known
(adversary B16, `sj`), and the fact is `Unknown(OpenEdges)` before any premise is consulted. *Proof.* (b) for that
call: the callee's writes are enumerated by the sealed summary and none is `sp`-relative above its entry. ∎ **[P]**

**Lemma 9′ (frame).** Let `π = o₁ … oₙ` be steps of one activation in an execution, each row covering its operation
(H-τ, H-lift), no `oᵢ` interfering with `L`, and `Q(L, π)`. Then `μ` restricted to `L` is the same after `π` as
before.

*Proof.* Induction on the number of events of the execution between the first and the last step of `π`: the steps
of `π`, the steps of its callees, and the foreign events interleaved with them. A foreign event does not write
`L`, by `Q`. A step of `oᵢ` changes memory only inside its listed write extents (M2), or its row is unlisted and by
non-interference a sound summary (H-sum, Theorem D′) bounds its writes, callee steps included, by a set disjoint
from `L`. A listed write extent lies inside `span(a)` (Lemma 7′ for runs), and `may_overlap(span(a), L)` is false,
so by H-alias it is disjoint from `L`. ∎ The first draft's Lemma 9 read "executed … on one thread" and ran its
induction over the operations of `π` alone. That is the frame rule (Reynolds 2002; Yang and O'Hearn 2002) with the
footprint taken from an effect row (Gifford and Lucassen 1986) and without what makes the rule sound under
concurrency: the command must *own* its footprint (O'Hearn, "Resources, concurrency, and local reasoning", *TCS*
375, 2007). `Q` is the ownership statement. Without it the lemma is false on one thread: a signal frame is a
foreign event **[RF]**.

**The CFG is a derived index** (§8 B16). Collapse each callee activation of an execution to one step of the call.
The *edge index* of a function has keys `(operation, successor)`; its true set holds the pairs consecutive in some
collapsed execution of an activation, and its held set is the CFG's edges. It is derived (Lemma 6′) from four
families, each with an owner and an account:

| Family | Owner of the fact | Sealed when |
|---|---|---|
| **E1** successors of an operation whose control is `Unlisted` | the row | the profile gives the user operation a `Transfers` or `Confined` row; open otherwise (the first draft's only case) |
| **E2** continuations of a call | the callee's summary; r2image's LSDA table; r2abi's cited rows | (*ruling R3*) the callee's continuations are stated: an analysed callee returns at most once to the next operation by Lemma RS; an import by its binding (Rule R3 (d), Revision 4): bound to a library with a closed `ContinuationClosure` row, `Ordinary`, `ReturnsTwice` (glibc: `setjmp`, `_setjmp`, `__sigsetjmp`, `vfork`, `__vfork`, `getcontext`, `swapcontext`) or `ByArgument` (`syscall`) by that row; bound to none, open; a name is a hint and leaves it open; **and** the landing pads are read: the FDE covering the function has no LSDA (none, `Stated`), or its LSDA's call-site table is read whole (each pad an edge, `Stated`); an unread or unreadable LSDA opens the account |
| **E3** the target of a `Return` | the frame model | the return-address slot is held from entry and the stack pointer is the entry's (Lemma RS) |
| **E4** the targets of an indirect jump | jump-table recovery | the target set is proven whole (a bounded selector and a table read whole) |

**H-cfg′.** Every collapsed execution of an activation is a path of the CFG. It holds where the edge account is
sealed, which by Lemma 6′ is the meet over all four families at every operation of the function, and nowhere else.
Every certificate whose proof quantifies over CFG paths (Theorems B′ to E′, an exact arity, an exact reach, "does
not return") is issued under a sealed edge account or is `Unknown(OpenEdges)`; a floor ("at least `n` arguments")
needs none. The first draft's H-cfg failed "where an operation's control is `Unlisted`" only. It fails with every
control column listed **[RF]**: a callee that returns twice (`stc(…, 1) = 2`); a landing pad, where head prints
`args: 0` exact and `result: proven` and natively `f(41) = 42`; `push; ret`, rendered `return 0x10d0;` unmarked
while control continues elsewhere; a retpoline, rendered as an empty loop.

**The control account under ruling R3** (*Revision 3*). R3 decides what Revision 2 left to Q6 and to the four
families' owners. The types, by owner:

```rust
// crates/r2abi/src/statement/unwind.rs (new): what the container states; r2image parses, nothing infers.
pub struct LandingPadRow { pub call_site: Range<u64>, pub landing_pad: Option<u64>, pub action: u64 }
pub struct FunctionUnwind { pub fde: Range<u64>, pub lsda: Lsda }
pub enum Lsda { None, Read(Vec<LandingPadRow>), Unread(UnreadTable) }   // `None` only when the FDE's augmentation has no 'L'
// `Container::unwind: Table<FunctionUnwind>` with its `Account` (§1.11): sealed when `.eh_frame` (and
// `.gcc_except_table`) were read whole; a function no FDE covers has `Absence::Proven` only under a sealed account.

// crates/r2abi/src/library.rs: one more column on a cited `LibraryRow`.
pub enum Continuation { Ordinary, Never, ReturnsTwice, ByArgument }   // Revision 4: rows bound to exported symbols, below
// One row per library whose returns-twice set is reviewed closed (glibc by symbol version): an import bound to it
// and not on the list is `Ordinary` by that row, a statement; an import bound to no closed library has no row.
pub struct ContinuationClosure { pub library: LibraryId, pub returns_twice: &'static [&'static str], pub by_argument: &'static [&'static str], pub citation: Citation }

// crates/r2ssa/src/cfg/account.rs (new): the edge index's account, per function, an index over dense op ids.
pub enum OpenEdges {
    /// A call's continuations are not stated: an import bound to no closed library, a name that hints at
    /// returning twice, a `ByArgument` callee with an unproven argument, an analysed callee Lemma RS does not
    /// certify, or an unread LSDA.
    Continuation { call: InstId },
    /// A jump into another function's entry with this activation's frame live (not a tail call, Rule G4′) whose
    /// fragment could not be absorbed into this function's region.
    Fragment { at: InstId, target: u64 },
    /// A `Return` whose slot is not certified (Lemma RS): `push; ret`, a return to an address the caller did not
    /// push, a retpoline.
    Return { at: InstId },
    /// An indirect jump with no proven target set, or a user operation with `Unlisted` control.
    Transfer { at: InstId },
}
pub struct ControlAccount(Account<OpenEdges>);              // sealed iff no `OpenEdges` exists for the function
impl ControlAccount { pub fn complete(&self) -> Absence<&OpenEdges>; }
```

**Rule (R3).** (a) A landing pad is an edge `call → pad`, `Stated` on the LSDA record, for each call inside a
call-site range with a pad. (b) A call is `ReturnsTwice` only by a cited r2abi row bound to the import (library and
symbol, as every `LibraryRow`); a callee merely *named* `setjmp` (a local function, a stripped static libc) gives
`OpenEdges::Continuation`, never `Ordinary` and never `ReturnsTwice`. With a cited row, the call's second
continuation is entered from every later call of the function (the longjmp is in a callee); those abnormal edges
are `Stated` on the row, carry the ABI's callee-saved registers and nothing else, and seal E2 for that call; until
they are built the call is `OpenEdges::Continuation` (round 20). (c) A `Return` not certified by Lemma RS, an
indirect jump with no proven target set, and any transfer the table lists as `Unlisted` open the account. (d)
(*Revision 4*, replacing Revision 3's "an import with no row is `Ordinary`", which adversary B16 refutes with
`__sigsetjmp`) An import's continuation is decided by its binding: (d1) bound by a symbol version or by
`DT_NEEDED` plus a unique definition to a library with a `ContinuationClosure` row, it is `ReturnsTwice` or
`ByArgument` if its exported symbol is on that row's lists and `Ordinary` otherwise, `Stated` on the row; (d2)
bound to no closed library, or bound only by name, it is `OpenEdges::Continuation`. So the closed list is the
cited statement R3 requires, and "no row" never means `Ordinary`. The glibc row lists the **exported** symbols, not
the header macros: `setjmp`, `_setjmp`, `__sigsetjmp` (glibc exports no `sigsetjmp`; it is a macro, `setjmp.h:74`,
and `pthread.h:769` marks `__sigsetjmp_cancel`, an alias, `returns_twice`), `vfork`, `__vfork`, `getcontext`,
`swapcontext` (a saved context may be resumed more than once); `ByArgument`: `syscall` (`SYS_vfork`, `SYS_clone`
return twice; `Ordinary` only where the number argument is a proven constant not in the kernel's returns-twice
set). **[run]** on the build host's glibc 2.39: `nm -D` exports exactly `setjmp`, `_setjmp`, `__sigsetjmp`,
`vfork`, `__vfork`, `getcontext`, `swapcontext` of these, and no `sigsetjmp`. Citation: ISO C 7.13.1.1
(`setjmp`), POSIX.1-2008 `sigsetjmp`, `vfork` (POSIX.1-2001), `getcontext`/`swapcontext` (POSIX.1-2001,
XSI), and the glibc symbol list; GCC's `special_function_p` (`calls.cc`) is a cross-check, not the citation
(not checked here). That the list is *closed* (no other glibc export returns twice) is a reviewed claim with a
gate: V5′'s sibling `scripts/check-continuation-closure.py` lists every glibc `FUNC` export of the pinned version
and fails on any not reviewed. (e) A `ReturnsTwice` call `c` gets `Stated` abnormal edges into its continuation
from every call reachable from `c` (the `longjmp`, or a child's `_exit`, is in a callee) and from `c` itself, as
(b); none from a `Return` of the function (a `longjmp` to a returned frame is undefined, C 7.13.2.1p2; a fact that
rests on that absence carries `UbFreeSource` by law LU). Cost: `O(I)` with one reachability pass per
returns-twice site, `O(I·s)` for `s` sites, `s` almost always 0 or 1.

**Check against the counterexample** **[derived]**. `adv-r3/sj.c` (gcc -O1, no DWARF) imports `__sigsetjmp` with
version `GLIBC_2.2.5`, so (d1) makes it `ReturnsTwice`; (e) adds the edge from the later call `thrower(1)` (whose body calls `__longjmp_chk`) to
the continuation; the store of `b` to frame+44 then reaches the reload on a path of `G`, B″'s (B1) fails, and the
reload is not forwarded: `sj(1,5)` is not rendered as `return arg0`. Before (e) is built, (b) leaves it
`OpenEdges::Continuation` and B″ is `Unknown(OpenEdges)`. Either way the native 6 is not contradicted.

**Rule G4′ (a jump to an entry is a tail call only with the frame torn down).** *Revision 4* (adversary G4,
`adv-r3/lp2.cc`). A `Branch` to another function's entry is a tail call only when the frame model states, at the
branch, the stack pointer equal to the entry's and the return-address slot holding the entry value (E3's
condition, Lemma RS); then the callee's account is the suffix's. Otherwise the target is a **fragment of this
activation** (a `.cold` part is the common case; its symbol is a hint and decides nothing): r2engine's discovery
absorbs the fragment's operations into this function's region (transitively, bounded by the region budget), so the
fragment's stack reads, writes and its own open edges are this function's; a fragment it cannot absorb (shared
with another function, over budget) is `OpenEdges::Fragment`. In lp2 the pad's `jmp _Z1flllllll.cold` runs with
`f`'s frame live, so the cold code's read of stack argument 7 is `f`'s and exact arity is not 1 **[derived]**;
head and D836 print `args: 1` **[run, adversary]**, the row's failing test. Cost: one frame-model read per jump to
an entry, `O(1)` on the frame index; absorption is part of region discovery, `O(I)`.

**Which facts need the complete account.** Exact arity (an "`n` arguments" without "at least"), an exact reach,
Theorems B″ and C″, "does not return", and the round trip's interval when it is not one block. Each reads
`ControlAccount::complete()`; under `Absence::Unknown(open)` it is `Unknown(OpenEdges(open))`, and a floor ("at
least `n`") is still issued. Cost: the account is one pass over the function's ops, `O(I)`, with the LSDA rows of the
function found by one lookup in the container's interval index, `O(log F)`; it is a query, cached with the CFG.

**Lemma RS (returns are proper).** Let `G` be a function's CFG built with no successor for a `Return`. Suppose E1,
E2 and E4 are sealed at every operation, and for every `Return` `ρ` the hypotheses of Theorem C′ hold for the
return-address slot on every path of `G` from the entry to `ρ`, with the stack pointer at `ρ` the entry's. Then
every activation runs a path of `G`, and if it reaches a `Return` that step is its last and goes to the caller's
continuation.

*Proof.* Induction on the number of steps of the activation, callee steps included. Its steps before its first
`Return` are not returns, so each successor is an edge of `G`: by E1 and E4 for a user operation and an indirect
jump, and by E2 for a call, whose callee activation is shorter and so by induction (an analysed callee), by its
cited row, or by Q6 comes back at most once and to the continuation. So the prefix up to the first `Return` `ρ` is
a path of `G` from the entry. Theorem C′ on that path, which holds no `Return`, gives that the slot holds the
caller's return address at `ρ`; with the stack pointer restored, `ρ` transfers there and the activation ends. ∎
No circularity: C′ is only ever applied to a path that contains no `Return`, and `G` gives a `Return` no successor.

The refuter's four fixtures under this account: `stc` calls `lj`, whose last transfer is an indirect jump through a
loaded address (E4 open), so `lj` is not known to return properly, the call's E2 is open, and `stc`'s account is
open (head is already conservative there **[RF]**); the landing pad is an E2 edge the unwind record states, and it
lies in the function's extent or the extent is wrong (§2.1); in `pr2` the return slot is written by the `push`, so
E3 is open; in the retpoline the slot is overwritten and E3 is open. Cost: E1 and E4 are one row read per
operation; E2 is one lookup per call site in the summaries and one in the unwind records, sorted by address,
`O(log n)`; E3 is one more tracked slot in the dataflow of Theorem C′.

## 3.5 The derived analyses are sound relative to the table

*Revision 2.* Theorems A to E are restated as A′ to E′. The first draft's statements are false as written
(§8 B14 to B17): each proof used "no other agent writes `L`" or "the execution is a CFG path" without having it.

Standing hypotheses: **H-τ** and **H-lift** (§3.1, §3.4); **H-alias**; **H-cfg′** where a proof walks CFG paths: the
edge account is sealed (§3.4); **H-sum**: each summary used is a post-fixpoint (Theorem D′). The first draft's
**H-seq** ("one thread, or else A3") is gone: its place is taken by quiescence, stated in each theorem.

**Theorem A′ (memory round trip).** Let `r = Load` of width `w` at address value `a` in space `p`, at position `i`
of block `B`, and `s` a `Store` or `StoreGuarded` of width `w` at the same SSA value `a` **in the same space**, at
position `j > i` of `B`, whose stored value is `r`'s output through `Copy` only. Let `L = [a, a + w)` in `p`, not
crossing the end of the space. Suppose
(A0) `r` and `s` are those plain operations and no `IndivisibleAccess` governs either;
(A1) no operation strictly between interferes with `L`;
(A2) the account of the access index over `(i, j)` is sealed, so A1 was asked of every operation there;
(Q) `L` is quiet over `[i, j]`: Q-TP, or Q-SRC with the operations strictly between pair-free (Definition 13c).
Then (i) in every execution in which the step of `s` completes, deleting `s` changes no `(ρ, μ, m)` after `j`, and
under Q-SRC the source program has the same behaviours with and without the assignment; (ii) the step of `s`
completes whenever `r`'s did, if `L` is writable when `s` runs: always for a `Private` `L`, and under
`UbFreeSource` for any `L` (a store the source makes to an object it may not modify is undefined, C11 §6.7.3p6).
**Not preserved under any hypothesis:** what the store is as an event outside `(ρ, μ, m)`: a page's dirty or
copy-on-write state, a write watch, the cache.

*Proof.* One execution of `B` gives `a` one value, so both accesses are at `L`, in one space. `r` is `Always` and
its output is the bytes of `L` at `i` (M1). By A1, A2, Q and Lemma 9′, `L` holds those bytes at `j`. So `s`, if it
writes, writes what is there; if its guard is false it writes nothing. Its row has no other effect: registers
`Named` with no output, `Next`, monitor untouched, ordering `Plain`; and a plain write to a quiet location is no
release (a `Private` slot is seen by no other thread; a `Plain` object is not atomic), so no thread is ordered by
it. That is (i) for the state. For the behaviours under Q-SRC: by Lemma R every other thread's write to `L` happens
before `r` or after `s` in every race-free execution, so the executions with and without `s` correspond by
deleting or inserting it; this is the safety of eliminating a redundant write after a read (Ševčík 2011), cited
and not re-proved here. (ii) By A0 and M1 the step of `s` stops only if a byte of `L` cannot be written; `r` read
those bytes, so they are mapped. ∎ **[P]**.

*What each hypothesis excludes* **[RF]** (all four are certified or elided at head):

| Refuted with | Excluded by | At head |
|---|---|---|
| `atomic_store(&status, atomic_load(&status))`: `mov status,%rax; mov %rax,status` or `mov; xchg`. The write-back overwrote a concurrent store in 18 and 4 of 20000 native runs | Q: with DWARF `plain(L) = Shared`; without, `Unknown`. For the `xchg`, also A0 | `void ack(void) { return; }`, unmarked |
| A32: a release and an acquire between the load and a guarded write-back, one block; under qemu the old value overwrote 5 in 1998 of 2000 runs | Q-SRC: a plain store to one flag, then a plain load of another, neither quiet: not pair-free | the certificate is issued |
| `touchr`: the store faults where the load did not (SIGSEGV) | (ii): no premise granted, no claim that the store completes | elided |
| `lock orb $0,(%rdi)`, and "the same SSA value" in another space | A0 (the marker governs both accesses); "in the same space" | |

**The certificate as a fact (exit, §2.3).** Its warrant is the meet of what its hypotheses rest on (X1): under Q-TP,
`assuming(FrameIsolation)` and `assuming(UbFreeSource)`; under Q-SRC, the basis `DebugInfo` and
`assuming(UbFreeSource)`. A session that does not grant the premise has no certificate and keeps the store. It is
monotone (X2): each hypothesis is "no operation in a set has a property", and a weaker row only adds properties.
Cost per block of `n` operations: positions of interfering and unlisted operations and the `next release` /
`next acquire` arrays in `O(n)`; then per candidate pair A1 by binary search among the positions that interfere
with `L`, `O(log n)`, A2 by a prefix count, `O(1)`, and pair-freedom in `O(1)`: a release followed by an acquire
lies strictly between `i` and `j` iff the first acquire after the first release after `i` is before `j`. *Proof.*
If a pair `(p, q)` exists, the first release `p₀ > i` has `p₀ ≤ p < q`, so the first acquire after `p₀` is at most
`q < j`. The converse is immediate. ∎

What the proof needs that the code does not have. *A2:* `private_objects.rs` consults the structured
accesses of the block and nothing says which operations have none **[read]**. *A0:* the read must be a plain
`Load`: a `LoadGuarded` output is `Partial`, and neither an `Atomic` nor a `LoadLinked` … `StoreConditional` pair
is a round trip (the result, the monitor and the ordering are observable); head certifies both **[RF]** (§3.6). A
guarded write-back adds nothing to the hypotheses, and the ARM fixture
`ldr r3,[r0]; cmp r1,#0; strne r3,[r0]` is certified today **[R]**. *Q:* the certificate names no premise;
`private_objects.rs`, `caller_stack_slots.rs`, `reload.rs` and `address.rs` contain no `Premise` **[read]**. That
one is a defect with a reproduction **[R]** (`/tmp/opsem-notes/vol/vol.c`, gcc 13.3 `-O2`, both binaries
byte-identical):

| Source | Code | Rendered |
|---|---|---|
| `volatile unsigned long status; void ack(void) { status = status; }` | `mov status,%rax; mov %rax,status; ret` | `return r2sleigh_carrier_u64((uint64_t)r2sleigh_load_u64((void*)&status));` (the store is gone) |
| `void ackp(volatile unsigned long *reg) { *reg = *reg; }` | `mov (%rdi),%rax; mov %rax,(%rdi); ret` | `return (uint64_t)r2sleigh_residual_u64(1);`, the proof line saying "owed to an elided memory-round-trip" |
| the same two, built with `-g` (DWARF types both as `DW_TAG_volatile_type`) | the same | `void ack(void) { return; }` and `void ackp(uint64_t* reg) { return; }`, "no individual construct is marked"; `afi` prints `(uint64_t* reg)` |

Reading a status register and writing the value back is how a write-one-to-clear register is acknowledged; the
rendered C does nothing. Two facts make this more than a corner. First, `unsigned long plain; plain = plain;`
compiles to a bare `ret` under gcc 13.3 and clang 18.1 at `-O2` and keeps both `mov`s at `-O0` (run): in optimized
code a round trip with nothing between survives only where the compiler was not allowed to remove it, so the
certificate fires on exactly the population where it is most likely wrong. Second, with DWARF the qualifier is
*stated* and is neither read by the certificate nor printed in the type. In the contract's terms: `plain(L)` of
Definition 13b is a `Known`, `Stated` by DWARF either way and `Unknown(NoDebugInfo)` without it, and the
certificate is the Kleene conjunction of A0, A1, A2 and Q (§1.8). Unknown keeps the store. Reading an unknown
qualifier as plain would be `by_default(Plain, silence(p))`: a ninth premise, licensed only where the debug
information is proven to say nothing about the object; `UbFreeSource` covers the race and not the qualifier.
That is ruling Q3 (§8.4, O8).

**Theorem A″ (memory round trip, ruling R1)** (*Revision 3*; supersedes A′'s (A0) and (Q)). Let `r`, `s`, `B`,
`i < j`, `L` be as in Theorem A′. Write `sync(i, j)` for "some operation strictly between `r` and `s` has
`synchronises()`" (§3.2). Suppose (A0″) `r` and `s` are `Load`/`Store` (or `StoreGuarded`) with
`AccessOrdering::Plain`, governed by no `IndivisibleAccess`; (A1) and (A2) as in A′; (S) `¬sync(i, j)`, required only when `L` is
not a non-escaping frame slot; (A4) `L`
lies outside the asynchronously written region at every operation of `[i, j]`: at or above the stack pointer, or
inside the red zone where the cited ABI row states one (x86-64 System V: 128 bytes, psABI §3.2.2; AAPCS64 Linux:
none). Then the conclusion of A′ holds, and the certificate is the fact
- `Stated` on `Basis::Decoded` if `L` is a **non-escaping frame slot** (a frame object whose `FrameReach` account
  is sealed and says it never escaped) and DWARF does not state it `volatile`, with no call between, or with
  every call between discharged by Lemma P′ (an analysed callee with a sealed frame-reach summary); with any other
  call between, `Assumed(_, {FrameIsolation})` (Lemma P); no ordering premise in any case (R1). Every case needs
  the control account sealed over `[i, j]` (Rule R3, Lemma P′);
- `Assumed(_, {DataRaceFree})` on `Basis::Decoded` if `L` is anything else (an escaping slot, an object reached
  through an argument, a global) and DWARF states neither `DW_TAG_atomic_type` nor `DW_TAG_volatile_type` on its
  chain; by law LU the fact also carries `UbFreeSource` from A′(ii) (that `s` cannot fault where `r` did not)
  unless the container states `L` writable (a global in a writable section), so the refuter's `touchr` (a round
  trip through a read-only pointer, SIGSEGV natively) is printed as resting on both;
- `Unknown(SharedObject)` (the store is kept) if DWARF states either qualifier, and `Unknown(Synchronising)` if
  (A0″) or (S) fails.

**`Premise::DataRaceFree`** ("data-race-free"; R1). *In every execution, any two accesses by different agents
(threads, signal handlers, devices) to overlapping bytes, at least one a write and at least one with
`AccessOrdering::Plain`, are ordered by happens-before, where happens-before is program order joined with
synchronises-with between the program's **lifted** synchronising operations.* It is a statement about the machine
program, over the lifted orderings, not about the C source: a C11 relaxed or acquire/release atomic that the
compiler lowered to a plain `mov` (x86-TSO, Owens, Sarkar and Sewell 2009) or to a plain `ldr`/`str` (relaxed, Arm)
**violates** it, so the refuter's `ack` (`fx/at/at.c`, x86-64, no DWARF) is certified under the premise and the
premise is false there. That is the price R1 accepts; the printed premise is what makes it visible, a session that
does not grant `DataRaceFree` keeps the store, and with `-g` DWARF's `DW_TAG_atomic_type` refuses it outright.

*Proof.* Fix an execution in which `r` and `s` run on thread `T`. Every write to a byte of `L` in the real-time
interval between them is one of: (1) an operation of `T` in `(i, j)`: none, by A1, A2, H-τ, H-lift and H-alias;
(2) a callee step: none, since a `Call` strictly between interferes with every `L` its summary does not exclude
(A1), and for an escaping `L` it is `Compound`, so (S) excludes it too; (3) an asynchronous write on `T`'s behalf (a signal frame, the kernel): only below the region of
(A4), by the cited ABI row; (4) a write `w` by another agent. *Non-escaping slot:* `w` needs an address of `L`, and
under the engine's standing hypothesis H-addr (an agent obtains an address of a frame object only from a value the
activation published; doc/adr-frame-model.md) the sealed `FrameReach` account says no such value exists; so there
is no `w`, and no premise is used. (H-addr is the hypothesis every `FrameReach` fact already stands on, like H-τ;
it is not a premise of this fact, which is what R1 rules.) *Escaping `L`, under `DataRaceFree`:* by the DRF-SC
theorem (Adve and Hill 1990; Boehm and Adve, PLDI 2008) the execution is sequentially consistent, so let `<` be its
total order, consistent with happens-before. `w` conflicts with `r` and with `s`, both `Plain`, so it is ordered
with each by happens-before. If `r` happens before `w`, the chain leaves `T` at a synchronising operation of `T`
after `r`; by (S) that operation is after `s` in program order, so `s` happens before `w` and `s < w`. If `w`
happens before `r`, then `w < r`. In both cases `w` is not between `r` and `s` in `<`. So `L` holds at `j` what `r`
read, and Lemma 9′'s conclusion follows with (1) to (4) in place of its quiescence hypothesis. ∎ **[P]**

*Why (S) and not Revision 2's pair-freeness.* Lemma R needs a release followed by an acquire between `r` and `s`;
(S) forbids any synchronising operation, which is stronger and so sound, costs one prefix count per block (`O(n)`
to build, `O(1)` per query), and is what R1 says of a synchronising access ("never … forwarded across"). A
pair-free refinement may be added later with its own test.

*What it decides at head and on the in-flight branch* **[R3]**. `acqrel_rt: ldar x1,[x0]; stlr x1,[x0]; ret`
(`formal-evidence-opsem-r3/fx/rt.s`) lifts to `LOAD; FENCE(Acquire); FENCE(Release); STORE`, and both the round-20
binary and the D836 binary (3033041de) certify `InstId(3) stores back what InstId(0) read, so ObjectId(0) is
unchanged` (`rt.acqrel_rt.txt`): the fences are ignored. Under A″ both anchors are `Acquire`/`Release` (A0″ fails)
and, in today's lift, two `Fence`s lie between ((S) fails): `Unknown(Synchronising)`, the store kept.
`plain_rt: ldr; str` through `x0` is an escaping `L`: `Assumed(_, {DataRaceFree})`, rendered with the premise.

**Theorems B″ and C″.** Theorems B′ and C′ (below) take the same repair, by case on `L`. A non-escaping frame
slot needs no (S) and no concurrency premise (case (4) of the proof uses H-addr alone), so calls may lie on the
path, each discharged as Lemma P does under `FrameIsolation` (a callee is not another agent; R1 is about ordering
and leaves that premise where it was). Any other `L` needs (S) over the path, which a call (`Compound`) fails, so
B″ and C″ for escaping memory hold only on call-free paths, under `DataRaceFree`. Both read (A4), and C″ (and B″
across blocks) reads the control account (§3.4, R3): `Unknown(OpenEdges)` when it is open.

**Theorem B′ (spill and reload).** Let `s = Store` (`Always`) of value `v`, width `w`, at address value `a` in space
`p`, and `r = Load` of width `w` at the same value `a` in the same space, with `s` dominating `r`, neither governed
by an `IndivisibleAccess`. If (B1) no operation on any CFG path from `s` to `r` interferes with `L = [a, a + w)`,
(B2) the access account over those paths and the function's edge account are sealed, and (Q) on every such path
`L` is quiet: Q-TP, or Q-SRC with the path pair-free, then `r`'s output is `v`.

*Proof.* The executed suffix from the last execution of `s` to `r` is a CFG path (H-cfg′, by B2); apply Lemma 9′
and M1 of `Store` and `Load`. ∎ **[P]**. The refuter's two counterexamples to the first draft **[RF]**: two threads
with plain `mov`s and `t1() = 2`, where the path holds a plain store to one flag and a plain load of another, so
it is not pair-free and `g` has no stated type (head reloads: right); and `below`, a store at `rsp − 1024`
overwritten by a signal frame on one thread, where P2 of Lemma P fails (head forwards it unmarked: wrong).

*Cost* (§8 B22; the first draft gave none). A forward must-problem over the CFG with one bit per tracked slot
(`available`): generated at a store to the slot, killed by an interfering operation. Quiescence under Q-SRC adds a
second bit (`released`: some path since the store holds a `may_release`), generated at a `may_release`, killed at
a store to the slot; `available` is then also killed at a `may_pair`, and at a `may_acquire` where `released` may
hold. The two can be solved in sequence, `released` first: `available` at a point is the meet over paths, a path
with a release and then an acquire kills it, and that is exactly a path on which `released` holds at the acquire
(the framework is distributive). Each is a gen/kill bit-vector problem: `O((B + E)·⌈S/64⌉)` per pass over `B`
blocks and `E` edges, at most `d + 2` passes in reverse postorder for loop-connectedness `d` (Kam and Ullman,
*JACM* 23, 1976; from memory), on `r2ssa::fixpoint`. The spill tracker is the consumer nearest to this theorem
already. At 639a241e3,
`address.rs` `written()` (`:591`) gives a `Store` a strong update; lets `StoreGuarded`, `StoreConditional` and
`Atomic` only replace what they may overlap ("It may not happen: it states no slot's value"); drops every slot of
the space on any other listed write (a block transfer); and across a call or `writes_unstated()` keeps only the slots
the frame walk proves unwritten **[read]**. That is the row read by hand: `Always` with a width, `May`, a `Run`
extent, `Unlisted`. `reload.rs` `clobbers()` is a deny-list to the same end. Both are coarser than `interferes` and
sound for every row but `Breakpoint` and `New`, which fall into `_ => {}` in the first and are named by neither;
that is vacuous today (no CFG path continues past a trap, nothing lifts `New`) and is why P9 moves nothing. The
audited tree had the last three cases in one arm, so an explicit write was answered by a question about calls;
639a241e3 split them by hand at this one site ("an explicit write the frame walk did not place keeps no spill").
The table makes that split once, for every consumer. What neither has is P2 of Lemma P: a slot below the red zone
is tracked like any other.

**Theorem C′ (a slot held from entry).** Let `r = Load` of width `w` from frame slot `S`. If (C1) no operation on any
CFG path from the entry to `r` interferes with `S`, (C2) the access account over those paths and the edge account
are sealed, and (C3) `S` is `Private` along them (Lemma P: P1 and P2), then `r`'s output is what `S` held at entry.
Q-SRC is not available here: there is no first access for Lemma R to stand on.

*Proof.* Lemma 9′ along the executed path, which is a CFG path by H-cfg′. ∎ **[P]**. For a call on the path,
`interferes` is decided by the callee's summary when there is one; when there is none, "the callee does not write
`S`" is Lemma P: a slot whose address the function never exposed, under `Premise::FrameIsolation` ("a callee writes
its caller's frame only through an address the caller exposed"). The fact is then `assuming(FrameIsolation)`, and
today it names nothing **[read]**. *Revision 2 (§8 G10):* across a call the first draft's A3 held of no
multithreaded program (every call synchronises), so in their main use Theorems B and C were vacuous; what carries
a slot across a call is Lemma P, and it is now the stated hypothesis. `c7` fails C1 through a block fill and `c9`
through a call given the slot's address; both are invisible because `written` is built from structured accesses
only. Cost: the `available` problem of Theorem B′ with the entry as the one generator.

**Theorem D′ (summaries).** Let `Φ` be the summary functional: `Φ(Σ)(f)` joins, over the operations of `f`,
- each row's effect, where a listed access whose span is `Whole` contributes the top of its space;
- for a call, `Σ(callee)` transported through the call's arguments in place of `Unlisted(Callee)`, and the top
  where the callee is unknown;
- for a transfer that leaves the function's extent and is not a `Return` (a tail jump, a fall-through into the
  next function), `Σ(target)` as for a call, and the top where the target is unknown;
- the top for any other unlisted row.

If every row covers its operation (H-τ, H-lift), transport over-approximates, and the edge account of every
function involved is sealed (H-cfg′), then for every post-fixpoint `Σ ⊒ Φ(Σ)`, every function `f` and every
**prefix** of an execution of an activation of `f`, the bytes read or written in that prefix by the activation and
by everything it called lie in `γ(Σ(f))`.

*Proof.* Induction on the length of the prefix. The empty prefix touches nothing. Otherwise let `e` be its last
event and apply the hypothesis to the prefix without it. If `e` is a step of an operation of `f` that is not a
transfer out, its accesses are allowed by its row (M1), and that row's effect is joined into `Φ(Σ)(f) ⊑ Σ(f)`; a
`Whole` span or an unlisted row contributed the top. If `e` is a step inside an activation of `g` that `f` entered
at a call, a tail jump or a fall-through, then the events of that activation form a prefix of an execution of
`g`, shorter than the whole; by induction they lie in `γ(Σ(g))`, hence, transported, in `γ(Φ(Σ)(f)) ⊆ γ(Σ(f))`.
That the activation entered is one whose summary was joined at that operation is H-cfg′. ∎ **[P]** (Cousot and
Cousot 1977: a post-fixpoint of a sound abstract transformer is a sound approximation; Sharir and Pnueli 1981 for
the functional view of procedures.)

*Revision 2 (§8 G4).* Three repairs. The first draft's induction was "on the number of steps of an execution of
`f`" with "a call's execution is shorter", which says nothing of an execution that never ends or traps inside a
callee: the property is a safety property, and the induction must be over prefixes. A tail jump and a
fall-through lift to a `Branch` or to nothing, so they added nothing to `Φ` while the callee's accesses happened.
And only an unlisted row raised the summary to the top; a block transfer with an unknown count is *listed*, with
span `Whole`, and must do the same.

Three consequences. (i) An iterate `Φⁿ(⊥)` cut off by a budget is below the least fixpoint and is not a
post-fixpoint: on exhaustion the answer is the top, which is what AGENTS.md's "a cap that silently keeps a partial
result is a bug" says. (ii) The argument reach `argument_touch_reach() -> BTreeMap<usize, ArgumentReach>` is an
index: a missing key is "this argument is not touched" only under a sealed account, which a function does not
have if it or a callee holds an unlisted row, a `Whole` span or an open edge account; the reach type is `Weakest`
(unbounded). At head `ArgumentReach` derives `Default` and the derived value is the empty, bounded reach, the
strongest claim of the type (`interproc/mod.rs:125` **[RF]**): the derive goes with the port (§1.9, Proposition
N2). (iii) *Cost and termination* (*Revision 2*, §8 B22). The first draft: "`O(I)` per function per iteration; the
lattice height bounds iterations as it does today". Neither half stands. The reach lattice has a chain of length
2⁶⁴ (the spans `[0, n)`), so its height bounds nothing; and no reach fixpoint runs on the driver at head: the
callers of `r2ssa::fixpoint` are the value ranges, the interface recovery and `r2engine/src/program/fates.rs:803`,
which solves call fates **[RF]**, **[read]** at 4858bf4f7. So the fixpoint over a recursive component is new work,
and its design is:

- one query per strongly connected component of the call graph, on `r2ssa::fixpoint`, as
  `doc/adr-query-database.md` rules ("Cycles are values … one query per strongly connected component"); an acyclic
  component is one evaluation per function, `O(I)` in all;
- inside a component, the lattice is rounded by an upper closure (Lemma F, F2): the ends of a span are moved
  outward to the nearest *landmark*, where the landmark set `Λ` is the constant displacements that occur in the
  component's operations, with `Whole` beyond the last. The hull of two landmark spans is a landmark span, so the
  rounded lattice is closed under join, and each reach term's lower end can fall and its upper end rise through
  at most `|Λ| + 1` values each: height `h = 2|Λ| + 2` per term, which is the height the driver is told
  (`doc/adr-fixpoint.md`: "The caller states the lattice height"). Worst case `O(T·|Λ|)` re-evaluations of a
  function for `T` reach terms, each `O(I_f)`; a recursion that advances a pointer reaches `Whole` in one step past
  the last landmark;
- it is monotone in the rows (F2): weakening a row raises `Φ` and can only remove landmarks, which makes the
  closure coarser. A cap on `|Λ|` would not be a coarser closure and is not allowed; the budget is the driver's,
  and exhausting it refuses the component whole (consequence (i)).

**Theorem E′ (the security-cookie check).** `is_inert()` iff: no listed write and memory not `Unlisted`; registers
`Named`; monitor `Untouched`; ordering `Plain`; control `Next`, a direct `Jump`, `Switch` or `Return`; output neither
`Partial` nor `Function(Faults)`. Let `t` be the output of one plain `Load` of exactly the cookie's address and
width, and let `D` be the least set of SSA values that holds the argument's entry value, `t` and the constants,
and is closed under (a) an operation whose output is `Function(Total)` and whose inputs are all in `D`, and (b) a
`Phi` whose sources are all in `D`. Suppose
(E1) every operation on every CFG path from the entry to a `Return` is inert;
(E2) **every** conditional or multi-way transfer on such a path is decided by a value of `D`;
(E3) the edge account is sealed (H-cfg′; each `Return` proper by Lemma RS).
Then, under `Premise::UbFreeSource` (as today): whether the activation returns is a function of the argument and
of the cookie's value at the load, and on returning paths memory and the monitor are unchanged, nothing outside
the named registers is written, and no release is performed, so no other thread can observe the activation.

*Proof.* By E3 the execution is a CFG path. Claim, by induction on `k`: the sequence of the first `k` blocks
executed, and the value of every `D`-value defined in them, are functions of the argument and the cookie's value.
`k = 0`: the entry block. Step: inside the `k`-th block every `D`-value is, by the definition of `D`, the argument,
`t`, a constant, a total function of `D`-values (O under `Function(Total)`), or a `Phi` of `D`-values, whose output
is a function of its sources and of the edge by which the block was entered (O under `Selected`); that edge is the
last pair of the block sequence, which is a function of the two by the induction hypothesis. The block ends in a
transfer decided by a `D`-value (E2) or an unconditional one, so the next block is a function of the two. Hence
whether the path reaches a `Return` is. By covering and E1, an inert operation changes only its named output (R),
no memory (M2 with no listed write), no monitor (Mo), stays in the function (C), and performs no release (S′:
ordering `Plain` with no listed write). ∎ **[P]**

*Revision 2 (§8 B17).* The first draft asked that "the condition that selects the returning arm is a composition
of `Pure` operations over the entry value of the argument and the output of one plain `Load`", and called `Phi`
`Pure`. For

    B0:  t = Load [cookie] ; u = Load [other] ; CBranch B2 if u
    B1:  Branch B2
    B2:  x = Phi(B0: t, B1: arg) ; c = IntEqual(x, t) ; CBranch B3 if c ; Branch FAIL
    B3:  Return

every operation on a returning path is inert and `c` is such a composition, yet the function returns iff
`[other] ≠ 0` or `arg = cookie` **[RF]** (derived). Two things were wrong: a `Phi`'s output is not a function of its
inputs, and the hypothesis was asked of one condition, not of every transfer. Here `x ∈ D` and `c ∈ D`, but the
`CBranch` on `u` is a transfer on a returning path decided by a value outside `D`, so E2 fails. Head is stricter
than both statements: `derived_only_from` refuses every `Phi` and stops at `BUDGET = 64` **[RF]**; E′ admits the
`Phi`s that E2 makes safe and needs no budget. Cost: `D` is a least fixpoint over the def-use graph, one worklist
pass, `O(V + U)` for `V` values and `U` uses; E1 and E2 are one pass over the blocks that reach a `Return`.

`inert` today is a deny-list (`is_call`, `Store`, `StoreGuarded`, `StoreConditional`, `CallOther`, `Unimplemented`,
an indirect transfer). Everything else passes, including `Atomic` (writes memory), a block move or fill (writes
memory), `LoadLinked` and `ClearExclusive` (the monitor), `Fence`, `Breakpoint` and `New`; and `derived_only_from`
walks through any inert operation but a plain `Load`, so a condition computed from an atomic's result, a guarded
load, or `cpuid` counts as "derived from the argument" **[read]**.

**The audit's replacement proves no check.** It proposes
`inert = !has_observable_effects(true) && !writes_unstated() && !is_call()`. `proves_check` requires `inert` of
*every* operation of the function (`found.sited().all(|(_, op)| inert(op))`), which includes the cookie `Load`
(observable when reads are kept) and every `CBranch` and `Return` (control is observable). So the formula is false
for every function and `/GS` recognition disappears silently **[read]**, and D823's exit check ("the atomic-arm
`check` is not proven `/GS`") passes vacuously. V2's positive half exists for this.

## 3.6 Where soundness failed: the catch-all arms, and two explicit ones

**Definition 14 (effective row).** A consumer `c` that matches on variants assigns each operation the row its arm
assumes, `τ_c(o)`. Theorems A′ to E′ hold for `c` with `τ_c` in place of the table **if** `τ(o) ⊑ τ_c(o)` for every
`o`. *Revision 2 (§8 G13):* the first draft said "iff". The converse fails: a consumer may assume a non-covering
row in a column its certificate never reads. An explicit arm is written looking at one operation; a catch-all
assigns one row to every operation its author did not think of.

**Proposition 10′.** For each consumer in the table below, the operations of its fourth column are in its catch-all
and have `τ(o) ⋢ τ_c(o)`. These are not all of `{o : τ(o) ⋢ τ_c(o)}`: at head the round-trip certificate has two
**explicit** arms with the same defect (the table's last two rows).

*Revision 2 (§8 B18).* The first draft's Proposition 10 claimed "for each failing consumer, `{o : τ(o) ⋢ τ_c(o)}`
lies inside its catch-all", under the heading "the wildcard arms are exactly where soundness failed". Two runs at
head refute "exactly" **[RF]**. The cause of the class is a missing *column*, and a catch-all is only its most
common syntax: an arm written for `Atomic` before there was an ordering column is wrong the same way.

| Consumer (a475fc16d) | Catch-all | Assumes | Operations in it with a larger row | Reproduced |
|---|---|---|---|---|
| `semantic/structured.rs:379` | `_ => {}` | no access | `BlockTransfer`, `Call`, `CallInd`, `CallOther`, `Unimplemented`, `New`, `Breakpoint` | `h` (call), `r` and `c7` (block fill), `c9` (call), `vr` (user op) **[R]** |
| `semantic/objects.rs:114`, **memory SSA** | `_ => {}` after `op if op.is_call()` | no use, no definition | `BlockTransfer`, `CallOther`, `Unimplemented`, `New`, `Breakpoint` | **[read]**: no memory version is minted for them |
| `interproc/mod.rs`, the summary match | `_ => {}` | no effect on the summary | `BlockTransfer`; `CallOther` reaches only its named inputs | `bt.so` `clr2` **[R]**: `(r2sleigh_word_u64 arg0, …)` where the twin with one plain store gives `r2sleigh_word_u8* arg0` |
| `interproc/dependence.rs:364` | `_ => continue` | no dependence | the same | **[read]** |
| `security_cookie.rs:216` `inert` | everything not denied | inert | `Atomic`, `BlockTransfer`, `LoadLinked`, `ClearExclusive`, `Fence`, `IndivisibleAccess`, `LoadGuarded`, `Breakpoint`, `New` | the audit's `gs.rs` probe (atomic) |
| `cfg.rs:347`, the terminator scan (and `is_control_flow()`; `flow.rs` the same but for `Unimplemented`, which it alone calls a trap) | `_ => continue` | control is `Next` | `CallOther`, `Unimplemented`, `New` | `tw.so` `w3`, `tx.so` `t` **[R]** |
| `private_objects.rs`, the round trip's write-back, **explicit arm** | (none) | `Atomic` is "a read and a write" | `Atomic`: its ordering is `Both` and its output `Observed` | `mov status,%rax; xchg %rax,status`: certified, rendered `void ack(void) { return; }`; natively the write-back overwrote a concurrent store in 4 of 20000 runs **[RF]** |
| the same, **explicit arm** | (none) | `LoadLinked`, `StoreConditional` are a read and a write | their monitor (`Marks`, `Takes`), ordering `Both`, and the store's `May` | `ldxr x1,[x0]; stxr w2,x1,[x0]`: certified; the status the elided store would have produced renders as a residual **[RF]** |

*Proof.* For the catch-alls. In each of the first four consumers the explicit arms are `Load`, `LoadLinked`,
`LoadGuarded` as reads, `Store`, `StoreGuarded` as writes, `StoreConditional` and `Atomic` as a read and a write,
and in `objects.rs` calls as uses and definitions of what they reach **[read]**. *As interference* (M1, M2) each of
these rows is the table's or above it. They are not above it in the other columns, which is the last two rows of
the table: by S′ and Mo the arm's row excludes behaviours the table's allows, and by M3 a `May` write read as a
write is below the table's row, not above (§3.4). The
catch-all assumes the empty row, which covers an operation iff its table row lists no access and is not unlisted:
true of the value operations, the jumps, `Return`, `Nop`, `CpuId`, `Fence`, `ClearExclusive`, `IndivisibleAccess`,
and false of exactly the operations in the fourth column. `inert` assumes more than the empty access row (also no
monitor effect, no ordering point and a result that is a function of the inputs), so more operations fall outside
it: its fourth column. In `cfg.rs` the explicit arms are the seven control
operations and the catch-all assumes `Next`, which covers every operation whose control is `Next` and none whose
control is `Unlisted`: those three **[X]** (§3.2). ∎

Three qualifications.

1. **Alias failures are separate.** `q` (`mov g5,%rdx; movq $9,(%rdi); mov %rdx,g5`) and `r2` lose the restore
   across a plain `Store` through another pointer: the `Store` arm exists, and the failure is that a different
   `ObjectId` is read as "does not overlap" **[R]**. That is H-alias, not H-τ. Porting to the table does not fix it;
   `interferes` with a sound oracle does. D824 should test `q` separately.
2. **May and must.** The explicit arms record a guarded or conditional write as a write, with no flag
   (`is_write: true` for `Store` and `StoreGuarded` alike **[read]**). As interference that is safe. A consumer that
   reads a recorded write as a *definition* (a kill, a value to forward) is wrong for `StoreGuarded`,
   `StoreConditional` and a compare-exchange. *Revision 2:* the first draft called this "a latent row" with no
   wrong output reproduced. For the round trip's anchors it is not latent: the two rows above are reproduced
   **[RF]**. For the spill tracker it stays latent, and head is right there: `str; ldxr; stxr; ldr`, the same with
   `casal`, and the same on a frame slot all reload **[RF]**. Memory SSA must treat a `May` write as a weak update
   (the χ of Chow et al. 1996).
3. **What follows for the migration.** Replacing the catch-alls does not remove the two explicit-arm
   certificates. Theorem A′'s A0 does, and only V2 with an operation of every row placed *at* each anchor checks
   it (§2.5).

**The correction that matters for ordering.** D824 says a round trip or a held slot is "certified only against
memory SSA and frame reach". Memory SSA is built by `collect_access_summaries`, the second row of the table above:
it mints no version for a block transfer or a user operation. Certifying against it inherits the hole. It is ported
before anything certifies against it (§4.1). Frame reach is the sound precedent: `frame_reach/walk.rs` ends in
`_ => self.points.set_whole()`, a catch-all that assigns the top row, and `memory_addresses()` there already lists
`Atomic` and `BlockTransfer` **[read]**.

---

# Part 4. Migration

## 4.1 Order

Each step is one branch, lands with the test that was red before it, and deletes the classifier it replaces (ROADMAP
D1: the old path goes when the new owner lands). P1 and P2 change no behaviour; from P3 on, rendered output moves
and the exit bar of AGENTS.md applies (equivalence on x86-64 and aarch64, the census read, release `pdd` timing on
the large 0pack and pumasim functions).

| Step | Where | What lands | Turns right |
|---|---|---|---|
| P0 | r2source (D836, in review) | the deltas of §1.4 (`Evidenced`, `Warrant`, `Held`, `Grants`/`Granted`, the opaque `Account` with `Owner`, `ProvenAbsent`); the combinators of §1.5 with `Reason` as a monoid; `Silence` and `by_default` (no `or_assume`); `Evidence` with `reason: Option<R>`; `Account::derived`; `Lookup`; the harnesses of Appendix B re-proved on these definitions | G1, G2 (the gates), G3 |
| P0b | r2abi `statement`, r2image, r2s (`Source`), r2engine (ruling Q1) | the index contract at the `Source` boundary: each `Container` table carries its account, so a reader can say "not read" and r2engine can hold a proven absence | I3, I8, I9; I1 and I2 become expressible; V3 can be built |
| P1 | r2il | `crates/r2il/src/semantics.rs`: the types, the row constructors, `run_span`; `R2ILOp::semantics()`; the existing predicates of `opcode.rs` rewritten as readings of the row; V1 and the agreement test of §3.2 | nothing moves |
| P2 | r2ssa `op.rs` | `SSAOp::semantics()`, five own rows, the twin test; `is_memory_read`, `is_memory_write`, `writes_unstated`, `has_observable_effects`, `memory_space` become readings | nothing moves |
| P3 | r2ssa `semantic/objects.rs` | **memory SSA first**: uses and definitions from the rows; a `May` write is a weak definition; an unlisted row uses and defines what a call with no summary does | block transfers and user operations get memory versions |
| P4 | r2ssa `semantic/structured.rs`, `semantic/shared.rs` | access facts from the rows, each with its `Occurs` and extent; the positional account (per block, a prefix count of unlisted operations); the two `unwrap_or(ObjectId(0))` become unknowns | the index says what it does not hold |
| P4b | r2ssa `cfg.rs` and the frame model; r2engine (summaries, unwind records from r2image) | the edge index with its four families E1 to E4 and Lemma RS (§3.4): a call's continuations, a `Return`'s target and an indirect jump's targets are facts with accounts; exact arity, exact reach and "does not return" read the edge account | the landing-pad function's exact `args: 0` and `result: proven`; `pr2`; the retpoline **[RF]** |
| P5 | r2ssa `semantic/private_objects.rs`, `function/caller_stack_slots.rs` (D824) | Theorems A′ and C′ as written: plain anchors (A0), `interferes` over memory SSA and frame reach, the accounts read, quiescence (`plain(L)` from DWARF, Lemma P with the ABI's red zone), the premises named | `h`, `r`, `c7`, `c9`, `vr`; `q` and `r2` with the alias oracle; `ack` (volatile and atomic), the `xchg` and `ldxr`/`stxr` round trips, the A32 release/acquire shape, `below` **[RF]** |
| P6 | r2ssa `interproc/mod.rs`, `interproc/dependence.rs` | summaries from the rows (Theorem D′): tail jumps and fall-through join the target's summary, a `Whole` span is the top; the reach is `Weakest`, a lookup, and has no `Default`; a recursive component is one query on the driver with the landmark closure; carriers clobbered by `writes_unnamed()` | `bt`, `rdtscp` |
| P7 | r2sleigh-lift profile and `flow.rs`; r2ssa `reaching_rules.rs`, `function/rewrite.rs`, `cfg.rs`; r2engine `body.rs` | `UserOpClass` per user operation, the three hard-coded "writes only its named output" rules deleted; the structural test for `Confined` candidates (§3.3) and the lift residue list (V5): fences lift to `Fence`, `hlt` to a `Trap`; RISC-V `ecall` and the other architectures' system calls named; the control column read where blocks end (O9) | `ecall`, `w3`; `a_gather`'s signature, `idle`, `sbw` **[RF]** |
| P8 | r2ssa `security_cookie.rs` | `is_inert()` and the `D`-closure of Theorem E′ (every transfer on a returning path decided by a `D`-value), with the positive test | the `gs.rs` probe |
| P9 | r2ssa `reload.rs`, `address.rs`, `semantic/frame_reach/walk.rs` | the three conservative copies read the row | nothing moves (one owner instead of four) |
| P10 | r2il `access.rs`, r2engine `records.rs` (D834) | `RegisterEffect::Unlisted` reported as an open account | D2 |
| P11 | the remaining sites (`optimize.rs`, `obligation.rs`, `machine/mod.rs`, `demand.rs`, r2dec `render/values.rs`, r2types) | readings of the row | the standing list of §4.3 is empty |

Why this order. P0b before any I-row and before V3 (§1.10). P1 and P2 before everything else: the table must exist and be checked against `eval` before any consumer
trusts it. P3 before P5: D824 certifies against memory SSA (§3.6). P4 before P5: Theorem A′'s A2 needs the account.
P4b before P5, P6 and P8: Theorems B′ to E′ are stated under a sealed edge account, and until it exists every exact
arity and every "proven" result that rests on CFG paths is unearned (§8 B16).
P6 before P8 is not required; P7 can land any time after P1. P9 is last among the r2ssa ports because those three
are already sound.

*Revision 2.* Two steps are new (P0b, P4b) and P5 to P8 are the primed theorems. "Nothing moves" for P1 and P2
holds because each derived reading is introduced with today's extension (`unsummarised()` for
`writes_unstated()`; `has_observable_effects` unchanged). Two moves the first draft would have made silently are
separate, judged steps: `must_stay` keeping a trapping division (§3.2, G12) and each caller of
`writes_unstated()` choosing between `unsummarised()` and `writes_unnamed()` (§3.2, B21).

**Against the draft on `r20-opsem`** (§6.3; uncommitted, read and not built). It starts at P2 with no P1, so its
table is over `SSAOp` alone (O16). It ports the single-cell part of P3 and P4 (`objects.rs`, `structured.rs`),
P6's summary match, P8, P9 and part of P11 (`obligation.rs`, `stack_protector.rs`, `stack_bound.rs`, r2dec
`render/values.rs`), and none of P5, P7 or P10. Wherever the table ends up living, the order above binds what is
left: memory versions and access facts for block transfers and user operations (the rest of P3 and P4) before P5,
and O3 before either.

**O3 is ruled before P3.** From P3 on an unlisted row is treated as a call with no summary. A vector instruction
is a user operation with a named output (1606 of the 1756 in x86-64), so with the default row alone every function
with vector code loses its memory versions, carriers and round trips at each one, and the census moves for a
reason that is no defect. The row for a named-output user operation with no citation is decided first (§6, O3).

## 4.2 What each old classifier becomes

| Today (a475fc16d) | Becomes |
|---|---|
| `R2ILOp::memory_accesses()` | the `Varnode` view of `semantics().memory` (kept: the right public shape for r2il's own users) |
| `R2ILOp::is_memory_read / is_memory_write`, `SSAOp::` the same | `semantics().lists(Read / Write)`; callers that meant "may" call `may_read_memory / may_write_memory` |
| `R2ILOp::reads_unstated / writes_unstated`, `SSAOp::writes_unstated` | `unsummarised()` (with `ReadsUnnamed` for the read side): the same extension. **Not** `reads_unnamed() / writes_unnamed()`, which are also true at every call; a caller moves to those only where it meant them (§3.2, §8 B21) |
| `SSAOp::memory_space()` with `_ => None` (`op.rs:1307` at 4858bf4f7) | `memory_spaces()`: `One(space)` for the listed accesses, `None` only for `Listed` of nothing, `Unlisted` for a call or a user operation |
| `SSAOp::has_observable_effects(keep)` | `must_stay(keep)`, which also keeps `Function(Faults)`; r2dec's `machine_effectful` (`render/values.rs:294`) then reads the row instead of owning "can trap" (§3.2, §8 G12) |
| `R2ILOp::is_speculatable_value()` | `output` is `Function(Total \| Unspecified)` and purity at most `PureWhereDefined` |
| `structured.rs:198` match, `_ => {}` | `for access in op.semantics().memory` plus the account |
| `objects.rs:45` match, `op if op.is_call()`, `_ => {}` | the same loop; `Unlisted(Callee)` keeps `call_locations` |
| `interproc/mod.rs` summary match, `_ => {}`; `has_volatile_or_unknown_effect`; `apply_call_carrier_transfer`'s `!CallOther` | the row: accesses feed the reach, `writes_unnamed()` clobbers carriers unless the profile says `Confined` |
| `interproc/dependence.rs:364`, `_ => continue` | the row's accesses |
| `security_cookie.rs` `inert()`, `derived_only_from`'s `!Load` | `is_inert()`; membership in `D` (Theorem E′): output `Function(Total)` with inputs in `D`, or a `Phi` of `D`-values. Not `purity() == Pure`: a `Phi` is `Pure` and its output is `Selected` |
| `reload.rs` `clobbers()` | `may_write_memory() \|\| writes_unnamed() \|\| control is Call \|\| ordering is not Plain \|\| monitor touched \|\| output is Partial \|\| a Run extent` (variant by variant what it lists now **[P]**, plus `Breakpoint` and `New`) |
| `address.rs` `written()` (`:591` at 639a241e3), a match with `_ => {}` | per listed write: `Always` with an operand's width, the strong update; `May`, replace what it may overlap; a `Run` extent, drop the space; memory `Unlisted`, keep what the frame walk proves unwritten |
| `frame_reach/walk.rs` `memory_addresses()` | the address operands of the listed accesses; its `_ => set_whole()` stays, as the reading of an unlisted row |
| `reaching_rules.rs:34`, `interproc/mod.rs:2485`, `function/rewrite.rs:521` (user operations) | `UserOpClass` from the profile, default unlisted |
| `r2il/access.rs` `register_accesses` returning `Option`, `None` only for `Unimplemented` | reads and writes with `RegisterEffect` beside them; incomplete for every unlisted row |
| `R2ILOp::is_control_flow()`; `flow.rs` `of()` with `_ => None` and `unwrap_or(Flow::Fall)`; `cfg.rs:347` `_ => continue` | `semantics().control`; `Unlisted` is its own answer (a `Flow::Unstated`, a terminator with an open successor set), never `Fall` |

## 4.3 The Dylints: three, repaired, and two new

All three are `LateLintPass`es in `tools/dylints/r2sleigh_lints`, resolve items through the crate's `named.rs` table,
skip test code as the existing lints do, and are `deny`. They reuse `named_variants`, `defaults_the_rest` and
`asks_r2il` from `R2IL_OP_PROPERTY_OUTSIDE_R2IL` (D41), which the first one generalises.

*Revision 2 (§8 G6, B3, B4, B5).* A lint is a syntactic approximation, and the first draft wrote each as a list
of shapes to deny. A deny-list with an implicit "everything else passes" is the defect this document is about, one
level up; the refutation names a dozen shapes that pass. Where it can be, each rule is turned round into an
**allow-list** ("a gate result may be consumed only by these forms; anything else fires"), so a shape nobody
thought of fires instead of passing. No completeness is claimed for any lint: what each *guarantees* is stated
with it, and V2 (exact, per column) and V3 remain the evidence that a consumer reads its rows and its accounts.

### `WILDCARD_OVER_OP`

Fires on a `match` expression (HIR `ExprKind::Match`; a `matches!` is one after expansion, so the lint reads the
expansion and reports at `span.source_callsite()`, as D41 does), and on an `if let` (`ExprKind::If` over
`ExprKind::Let`) or a `let … else` (`LetStmt` with `els`), each read as a two-arm match whose second arm is the
`else` block, or `{}` where there is none, when all of:

1. the scrutinee's type, with references, `Box` and one `Option` peeled, is `r2il::R2ILOp` or `r2ssa::SSAOp<_>`;
2. some arm defaults the rest: an unguarded `_` or bare binding at the top level, or one of the operation's type
   inside a wrapper pattern (`defaults_the_rest`, as D41 has it);
3. the other arms name at least two distinct variants of that enum (`named_variants`);
4. the defaulting arm's body does not diverge by panic (`unreachable!`, `panic!`, `unimplemented!`, `todo!`): an
   arm that asserts is no classification;
5. the enclosing function's path is not in the lint's `STANDING` list.

**Rule 1 also takes a row type**: an enum defined in the module that owns the table (`r2il::semantics` here,
`r2ssa::op::semantics` in the draft of §6.3; resolved by the parent module of the type's `DefId`, so there is no
list of types to keep), bare or as either parameter of a `Known<_, _>`. Once a consumer matches on `op.semantics().memory` and not on the operation, a catch-all over the
column is the same defect one level up, and rule 1 as first written cannot see it. For a row type rule 3 is dropped
on a `match` (a column has few variants: a written `match` with a catch-all names too few of them whatever it names)
and kept on `matches!`, `if let` and `let … else`, which are projections. The case exists already: §6.3, item 5.

There is **no exemption for the owner files**: `SSAOp::memory_space` has a `_ => None` today (`op.rs:1317`),
`op.rs` has three catch-all arms outside its tests and `opcode.rs` seven **[read]**. The routers are exhaustive, so
they pass. Why it catches what D41 missed: D41 looks only at `R2ILOp`, only outside `crates/r2il/`, and only at a
`match` whose type is `bool`, `Varnode`, `ValueUse`, `ControlTransfer` or `MemoryAccess` (bare or in an `Option`,
`Vec`, slice or array) and whose default arm asks no `R2ILOp` method; the audit's sites match on `SSAOp`, answer
with `()`, or are a `matches!`.

`STANDING` follows `UNPROVEN_NEGATIVE`'s precedent (a `const` list of paths "standing when the lint landed", each
removed by the row that ports it): it is an exact baseline inside the lint, it only shrinks, and a path in it that no
longer triggers is itself an error, reported in `check_crate_post` as that lint does ("`<path>` is gone; delete its
standing entry").

Census at the audited tree, by an ast-grep approximation of rules 1 to 4 (syntax only: a scrutinee is taken to be
an operation when an arm names `SSAOp::` or `R2ILOp::`), tests excluded:

| Form | Naming two or more variants | Naming one |
|---|---|---|
| `match` with a catch-all whose body does not diverge | 152 (r2ssa 104, r2sleigh-lift 22, r2il 15, r2dec 5, r2types 4, r2engine 2) | 80 |
| `matches!` | 56 (r2ssa 45, r2il 5, r2sleigh-lift 2, r2types 2, r2dec 1, r2engine 1) | 109 |
| `if let`, `let … else` | 15 (r2ssa 7, r2sleigh-lift 6, r2il 2) | 112 |
| **all** | **223** (r2ssa 156) | 301 |

Fifty of the first two rows are in `r2ssa::semantic`, `r2ssa::interproc` and `r2ssa::security_cookie`. So D823's
exit "green with no baseline on r2ssa" cannot be met honestly in one row. The exit that can: `STANDING` holds no
path under those three modules after P8, and is empty after P11.

Not caught, by design: a catch-all naming **one** variant (the last column). Most are projections ("if this is a
`Copy`, its source"); some are scans ("collect every `Store`") and those are the bug class with `n = 1`. No
syntactic rule separates the two. They are a warn-level sibling, `WILDCARD_OVER_ONE_OP`, held by the Dylint warning
ratchet (`scripts/dylint_ratchet.py`, an exact count in `warning-baseline.txt`, D698), and V2 is what actually
guards the scans.

**Three extensions** (*Revision 2*, §8 G6).

- **Chains.** Rule 3 counts the variants named across a chain on one scrutinee: `matches!(op, A) ||
  matches!(op, B)`, and `if let A = op { … } else if let B = op { … }`, name two. The lint collects the `Let` and
  expanded-`matches!` nodes of one `||`/`&&` tree or one `else if` chain whose scrutinees are the same place (the
  same local, through `&` and field projections). A chain is the same classification as the `match` it avoids.
- **The enums an operation carries.** Rule 1 also takes every enum that is the type of a field of a variant of
  `R2ILOp` or `SSAOp` (`BlockTransferKind`, `AtomicUpdate`, `ValueUse`, `ValueMovement`): computed once per crate
  from the two definitions, so there is no list to keep. A catch-all over `BlockTransferKind` assigns one row to
  `Move` and `Scan`.
- **Views built from operations.** An enum built *from* the operations and matched instead of them is a second
  place for the same catch-all: `r2ssa::machine::MachineExprKind`, whose reader `machine_effectful`
  (`r2dec/src/render/values.rs:294` at 4858bf4f7) decides "reads memory or can trap" and ends in a catch-all
  **[read]**. No structural rule finds such a type. They are listed (`OPERATION_VIEWS` in `named.rs`), and the list
  is the weak point: a new view is unguarded until someone adds it. The mitigation is the row itself: once
  `MachineExprKind` carries, or can ask for, the `OpSemantics` of what it was built from, its readers have no
  reason to classify.

What it still does not see: a classification by *name* (a `match` on a user operation's name string). That is the
profile's job to remove (P7 replaces the name lists with `UserOpClass`), and AGENTS.md rule 6 already says a name
is a hint.

### `FACT_DEFAULT`

As built it has two rules; keep both. (Two review commits after a475fc16d, at 3033041de, make rule (b) follow a
read through immutable `let` bindings and see the path-call form `Option::unwrap_or(x, d)`; `crates/r2source` is
byte-identical between the two commits, so Part 1 is unaffected.)

- (a) An `impl Default` (written or derived) whose self type is `Known`, `Account` or `Absence`.
- (b) A call, outside tests, of one of 15 defaulting methods (`unwrap_or`, `unwrap_or_else`, `unwrap_or_default`,
  `map_or`, `map_or_else`, `or`, `or_else` on both `Option` and `Result`, and `Option::is_none_or`) whose result
  type is one of those three, or whose receiver chain starts at `Known::value` or `Known::granted`.

Three additions, each the same defect by Theorem 1 with different syntax.

- (c) A `match`, `if let … else` or `let … else` whose scrutinee is a call of `Known::value` or `Known::granted`
  (through `&`, `as_ref`, `copied`, `cloned`, `as_deref`, `map`), whose `None` arm or `else` block does not diverge,
  and whose type is not `Option<_>`, `Result<_, _>`, `Known<_, _>` or `()`: the absent case was given a value.
  *Revision 2:* a `()`-typed `if let Some(v) = gate { x = v; }` into a `let mut x = d;` declared outside is the same
  default with the assignment moved, so the `()` exemption holds only if the present arm neither assigns to nor
  mutably borrows a place declared outside the `if`.
- (d) A `match` on a `Known` with an arm `Known::Unknown(_)` whose reason is not bound and whose body has a type
  other than those four: an unknown turned into a value without its reason being read. *Revision 2:* a reason
  bound and not used (`Unknown(_why) => d`) is not bound.
- (e) *Revision 2 (§8 B3).* An `impl Default`, **derived or written**, for a type from which a fact type is
  reachable: through its fields, through the generic arguments of `Option`, `Vec`, `Box`, the maps and tuples, and
  through local ADTs, to a fixed point over the crate's types. And a call of `Default::default`,
  `unwrap_or_default`, `mem::take` or a struct update `..Default::default()` at such a type. The first draft:
  "a derive cannot compile, so only the written form needs the rule". It compiles whenever the fact sits in a
  standard container (§1.9); `ProofClauses` at head is the instance.
- (f) *Revision 2 (§8 G6): rule (b) turned round.* (b) lists 15 defaulting methods, and a method that decides
  without defaulting passes it: `is_some_and`, `is_some`, `is_none`, `==` and `!=` against `Some(_)`,
  `Option::max`/`min`/`cmp`, `filter_map` and `flatten` over options. So the rule is stated from the other side.
  The value returned by a gate (`Known::value`, `Known::granted`, a `Lookup`), followed through immutable `let`
  bindings as (b) does at 3033041de, may be consumed **only** by: `?`; a `match`, `if let` or `let … else` that
  passes (c); `map`, `and_then`, `zip`, `as_ref`, `as_deref`, `copied`, `cloned`, `ok_or`, `ok_or_else`, whose
  result is again subject to this rule; or being returned or passed on as an `Option` or a `Result`. Any other
  use fires. "Is it known?" is asked of the fact, with `standing()`, not of the gate's result with `is_some()`.

Add `Evidence`, `Lookup`, `Warrant`, `Held`, `Silence` and `Grants` to the evidence types. **What `FACT_DEFAULT`
guarantees:** in a function that it passes, the absent case of a gate result reaches a value only through an arm
that names the reason or returns the absence. What stays invisible: a default taken inside a helper that receives
the `Option` (rule (f) lets an `Option` be passed on, and does not follow it into the callee), and a default on a
fact type not yet converted to `Known` (`SourceLanguage`'s `#[default] C`, `FramePoints: Default`,
`ArgumentReach: Default`). The first is GR's job (§2.3); the second ends when the row that owns the type converts
it.

### `FACT_ESCAPES_COMBINATOR` (new; §8 B5)

A closure passed to `Known::map` or `Known::and_then` receives the value of a fact that may be assumed.
The lint fires if the closure can write to its environment: one of its captures is by unique or mutable borrow
(`UpvarCapture::ByRef` with a kind other than `Immutable`), or by value of a `&mut`, or has a type that is not
`Freeze` (a `Cell`, a `RefCell`, a lock, an atomic). **Guarantee:** a closure that passes captures only shared
borrows and copies of `Freeze` data, so it cannot change a local of its caller; with no `static mut` and no
thread-local (AGENTS.md's rule against private memos), its only output is its return value, which the combinator
wraps with the receiver's warrant (LM2). That is the hypothesis "the clients are functions" of Lemma G (§8 B5).
Not covered: a value compared through `meet` and observed through `standing()` or `reason()`. Those are observers
for rendering; a fact minted in a branch on one has, by (X1) of §2.3, the observed fact's warrant.

### `MINTED_OUTSIDE_OWNER` (new; §8 B4, B10)

Two constructors are capabilities, and each is called in its owner's file only.

- `Account::sealed(Owner::X)`, and any path expression `Owner::X`: only in the one file `named.rs` registers for
  `X`. An `Owner` variant with no row, or named in two files, is an error in `check_crate_post`. This is layer (c3)
  of Theorem 4; the lemma that INV-A holds for the index sealed there is written at that call.
- `Grants::of`: only where r2engine builds the request (*Revision 3:* a reading policy only; K-G is retired, §2.3).
- `Known::assumed`, `Known::assuming(p)`: only in the module that owns `p` (a row of `Premise::owner()`, one per
  premise); elsewhere a premise enters a fact only by combining with one that carries it.

The baseline is exact and empty from the day the type lands: there is no legacy call to grandfather.

### `SECOND_CLASSIFIER`

One principle: the owner of a fact answers questions about it; an answer re-derived elsewhere from the owner's raw
parts drifts.

**What the audit's wording would flag.** S7 is two readers of one r2abi value,
`r2abi::format::PrintfConsumedArguments { count, any_floating, floating, long_double, gapped }` (the audit shortens
the name). `machine_context.rs:2146` refuses `long_double || gapped || count > 64`; `semantic/boundaries.rs:107`
and `:429` test `any_floating` and take `count` **[read]**. The defective reader is the one that reads *less*. A
lint on "a predicate that reads `gapped`, `long_double` or `count` outside the owner" fires on the careful reader
and passes the careless one. So the rule keys on reading the payload at all.

- (1) **Fields.** The lint holds a table `OWNED` of `(type, fields, owner crate)`, first entry
  `(r2abi::format::PrintfConsumedArguments, [count, any_floating, floating, long_double, gapped], r2abi)`. It fires
  on a field expression (HIR `ExprKind::Field`) or a struct-pattern field whose base type, references peeled, is the
  entry's type and whose name is listed, in any crate but the owner. Readers go through the owner's one accessor,
  for this entry `fn classed(&self) -> Result<ClassedTail, UnclassedOperand>`, where only `ClassedTail` holds the
  count. Today it fires in four files: r2ssa `semantic/boundaries.rs`, `machine_context.rs`,
  `recover_interface.rs`, and r2engine `program/fates.rs` **[read]**.

  With every field listed, the entry says "these fields are private", and for this type that is the better fix:
  make them private and the compiler enforces rule (1) at no cost (§1.10, "an unlisted key and a listed one": the
  count is a `Known<_, UnclassedOperand>`). The lint is for an owner whose fields must stay public because they are
  serialized or printed: the candidates are the facts consumers re-classify today, such as
  `StructuredMemoryAccessFact.{provenance_complete, object_offset}`.
- (2) **Operations.** The exhaustive twin of D41. It fires on a `match` over `R2ILOp` or `SSAOp<_>`, outside
  `crates/r2il/src/opcode.rs`, `crates/r2il/src/semantics.rs` and `crates/r2ssa/src/op.rs`, that names at least two
  variants, has **no** catch-all, and whose type answers an operation property. *Revision 2 (§8 G6):* the first
  draft listed the answer types (`bool`, `ValueUse`, `ControlTransfer`, `MemoryAccess`, the row types). A locally
  defined two-valued enum is not on any list, and a `()`-typed match that pushes into two vectors classifies with
  no answer type at all. So the test is on the shape of the answer: `bool`; a row type; **any enum all of whose
  variants are unit** (local or not: such a type can only be a class); an `Option`, `Vec`, slice or array of
  those; or `()` where two arms have different effects on places declared outside the match (an assignment, a
  mutable borrow, a `push` or an `insert`). What is left is what a consumer may do: say *which* operation this is
  and hand out its operands (§3.2), or interpret its value (an evaluator, a lowering to a term), whose answer
  carries data. It also fires on a call of a row constructor of `r2il::semantics` outside those three files. With
  a catch-all the match is `WILDCARD_OVER_OP`'s; the two never both fire. Such a match survives a new variant (the
  compiler asks) and is still a second table: `R2ILOp::is_control_flow()` is the shape, an exhaustive match into
  `bool` that answers "no" for a user operation (§3.2). The first draft's census (19 exhaustive matches outside the
  owner files, none answering with booleans, "fires nowhere today") was taken with the listed types and **is not
  valid for the widened test**; it was not retaken. `obligation.rs:2094` is the one hand-kept match over all 89
  variants; its type is `()`, and under the widened test it fires if its arms differ in effect, which is what P11
  removes.

A recogniser that names one variant is neither lint's business.

---

# 5. Where this departs from the literature

Four sources were **re-read** for this document and are quoted: Retypd (arXiv:1603.05495v2), TIE (the NDSS
proceedings PDF), BinSub (arXiv:2409.01841v1) and the Ghidra p-code reference. Parreaux's paper could not be
fetched; the author's own article version of it was read instead and is what is quoted. Dolan and Mycroft (four
addresses failed) and Cousot and Cousot (the scan has no text layer) were **not re-read**: they are cited from
memory, for standard results only, and nothing is quoted from them. The same holds for §5.5. *Revision 2* adds
Ševčík (PLDI 2011), Owens, Sarkar and Sewell (TPHOLs 2009), O'Hearn (TCS 2007), Kam and Ullman (JACM 1976) and
Poole (AIJ 1988): all from memory, none re-read; the one phrase quoted from Ševčík is the refuter's search extract.
No literature tool was used for this revision.

## 5.1 Retypd (Noonan, Loginov and Cok, PLDI 2016)

Kept: the constraint language (subtyping between derived type variables; the labels `.in_L`, `.out_L`, `.load`,
`.store`, `.σN@k`) and one scheme per procedure, solved bottom-up over the call graph's components. The labels
`.load`, `.store` and `.σN@k` are the type-side reading of an `Access` of Part 3 (kind, width, offset). r2types
should generate them from `semantics().memory` and not from a match of its own: then a block transfer and a guarded
store give types the capabilities they give memory analysis, and an unlisted row opens the account of the pointer.

Three departures.

**(a) `const` by non-derivability.** Retypd annotates a parameter at location `L` "when the constraint set C for
procedure p satisfies C ⊢ VAR p.in_L.load and C ⊬ VAR p.in_L.store" (Example 4.1). The second conjunct is a
negative read off the absence of a derivation: an `Absence` (§1.11), `Proven` only under a sealed account whose
support (Lemma 6′) is **every operation that may write through any alias of the pointer**, not the parameter's own
key (every such operation is listed, and the pointer reaches nothing
unsummarised). The paper's evaluation shows why the grade matters: 98% of the source's `const` parameters are
recovered, and "we do not have a straightforward way to detect how many of Retypd's additional const annotations
are correct" (§6.4). In this engine the rule would fire on the audit's S4: `clr2` zeroes its argument with
`rep stosb`, the summary's wildcard arm produces no store through it, so `C ⊬ p.in_0.store` and the parameter is
`const`. The ADR infers no `const`. If a later row does, it is `Known<Const, _>`, `Stated` only through
`Account::absent()` on an account sealed over that support (Theorem 4, Lemma 6′).

**(b) A heuristic second phase.** "The principled type-inference phase is followed by a second phase that uses
heuristics to 'downgrade' the inferred types to human-readable C types before display." Here no phase chooses. What
the solver did not prove is spelled as a refusal (ruling 1: `r2sleigh_unproven_u8*`), and display is `value()` or
`granted()`, which are monotone views (Lemma 4). Incompatible scalar constraints become in Retypd a C `union`
built from antichains of the scalar lattice (Example 4.2); here they are `Unknown(Conflict { .. })`, see §5.3 (c).

**(c) Specialisation to the uses found.** Retypd specialises a scheme "to the most specific scheme that is
compatible with all statically-discovered uses" (Example 4.3). That is a closed-world reading of an index of
callers. Ruling 2 of 2026-12-19 takes the rule and states its licence: static linkage, the address never escapes,
every caller seen, the component within budget, the premise printed. In this contract that is a sealed account
of callers, derived over every address-taking site of the image (§1.11), and `assuming(granted(ClosedWorld))`.

## 5.2 TIE (Lee, Avgerinos and Brumley, NDSS 2011)

Kept: an upper and a lower bound per variable, TIE's "type interval"; the ADR has it. TIE's soundness notion is
that the source type lies between the bounds (Definition 6.1), and it remarks that "an algorithm could output ⊤ for
the upper bound and ⊥ as a lower bound and always be conservative". Theorem 2 of §1.9 is that remark for facts in
general, and GR (§2.3) is the gate against the opposite vice.

**(a) The warrant is a second coordinate.** An interval says how much is known about a type, not what the bound
rests on: a bound from a decoded access, one from DWARF and one from a library row bound to an import by name are
the same kind of bound. Here each bound is a `Known`; combining bounds takes the weaker basis and the union of the
premises (LA1, LM2). The two orders are independent: the interval is a statement in the type lattice, the warrant a
statement about its proof.

**(b) An interval is sound under an open account; one endpoint is not.** If the constraints found are a subset of
the true ones, `L_found ⊑ L_true ⊑ τ ⊑ U_true ⊑ U_found`: the interval only narrows as evidence arrives, so it may
be read at any time, and once closed (`L = U`) further evidence can contradict it and can never move it to another
type. That is the ADR's rule ("proven when the bounds meet a single atom"), and it is EM-S for types. Reading one
endpoint is different. TIE "translat[es] the lower bound unless it is ⊥. If the lower bound is ⊥, we output the
upper bound. We found this heuristic to provide the most accurate results" (§8). An endpoint is a claim that no
further constraint exists, an `Absence`; and a rule that switches endpoints as evidence arrives is a total
extractor (Theorem 1). Here an interval that has not closed is a refusal that prints both bounds.

**(c) Dropped constraints.** "The last option in our algorithm is to drop the constraint. We do this to continue
typing the remaining variables, instead of failing and returning the type ⊥ for all variables" (§6.3.1). Which of
two contradicting constraints survives then depends on the order they are processed in (AGENTS.md rule 7), and
removing the survivor turns one stated type into another (N4). Here a contradiction is `Unknown(conflict)` for the
facts derived from it and for no others, and `Evidence` remembers it, so later agreement cannot erase it (N5,
Lemma 5). TIE's aim, not to lose every variable to one conflict, is met by scoping the conflict, not by choosing.

## 5.3 Algebraic subtyping (Dolan and Mycroft, POPL 2017; Parreaux, ICFP 2020) and BinSub (Smith, SAS 2024)

Kept: the solver's shape. A variable is its bounds (in Simple-sub literally
`VariableState(lowerBounds, upperBounds)`), inference propagates constraints between them, and BinSub shows that
"Retypd's type system can be reformulated within the framework of algebraic subtyping, resulting in a 63x average
speedup on an evaluation dataset of 1568 functions". A failed `constrain` ("cannot constrain") is
`Unknown(conflict)`.

**(a) Principality is a closed-world notion.** Algebraic subtyping keeps "the principal type property" by letting
unions stand in positive positions and intersections in negative ones ("unions and bottom are positive types …
while intersections and top are negative types"). Principal means most general among the types consistent with the
constraints of *the term*, and for a source term the term is all the evidence there is. A function scheme displays
exactly the endpoints of §5.2 (b): an output is the union of what was seen to flow out, an input the intersection
of the demands seen. For a binary these are a floor and a ceiling (N7): exact under a complete account of the
function's operations and edges, and otherwise the best reading of an index. So a scheme is `Stated` where the
account of its function is complete (no unlisted row, no open edge, §3.3 `w3`) and carries its account otherwise.

**(b) A priority between a pointer and an integer.** BinSub can represent the conflict (`int16 ⊓ ptr(α, β)` is
"bottom (a type denoting that no subtype exists)") and then "the heuristics in 3.3 describes how pointers are
prioritized over atomic types when aggregating a type solution for a variable as a C type". A priority between
sources is N4: with the pointer evidence the variable is a pointer, without it an integer, both stated. Here two
proven classes that disagree are `Unknown(Conflict { a, b })`, both bases in the proof line (the ADR's own rule for
a cited row against a decoded bound: "a conflict is stated, not resolved toward the row"), and a class nothing
proves is `Unknown(PointerOrInteger)`.

**(c) Unions.** `int ⊔ ptr` in positive position is a legitimate principal type in a language that has it. C's
`union` is a storage declaration, not the join of the types that flowed somewhere, and rendering one from
disagreement invents a declaration (AGENTS.md non-negotiable 8). Algebraically: the join of independent evidence
lives in `Evidence`, whose reading of a clash is `Unknown` (§1.7), and `Known` has no join at all (N5).

**(d) A bound is not joined like an exact value** (*Revision 2*, §8 G8). All four systems solve to bounds in a
lattice. `Evidence<T, R>` (§1.7) compares values for equality: it is the accumulator for an *exact* fact (a
kernel, a binding, a language), whose information order is flat. For a lattice-valued `T` it is the wrong merge:
two independent upper bounds `int32` and `num` do not clash, they combine to their meet. The accumulator for a
bound is the same two slots with the lattice operation in place of equality:

    Bounds<T> = { stated: (T, W), assumed: (T, W) },   merge componentwise by (⊓_T, ⊓_W)

where a stated source goes into `stated` and every source into `assumed`. `(T, ⊓_T)` with its weakest claim `⊤_T`
and `(W, ⊓)` with `(Stated, ∅)` are meet-semilattices with a top (the second is **[K]**
`confidence_and_is_a_meet_semilattice_with_a_top`), so `Bounds<T>` is one, with the identity `(⊤_T, (Stated, ∅))`
in both slots: the trivial bound, which rests on nothing. So for a bound the unit that N1 withholds from `Known`
*exists and is honest*. The statement view is the `stated` slot and the granted view the `assumed` one; both are
monotone in each source (a meet is). A contradiction is not `v ≠ v'` but an empty interval (`L ⋢ U`), which the
solver finds and reports as `Unknown(conflict())`. `TypeFact = Known<Solved, TypeRefusal>` holds an interval, so
sources of a type combine by `Bounds`, never by `Evidence`. **[D]**, not prototyped.

**(e) The basis is read as part of the claim, and `⊓` does not respect that reading** (§8 G8). Definition 7 says
the basis "does not enter soundness: it is provenance". In the definition that is so. In the code it is not: at
head `Basis::states_type()` is `DebugInfo | Declared`, documented "a type on this basis states the C type, where
every other basis states only a width", with nine uses in r2types and one in r2dec **[read]** at 4858bf4f7. So the
basis says *what is claimed*, and two facts with one value and two bases claim different things. That reading is
not monotone along the chain: `states_type()` is true at ranks 2 and 9 and false between. `Confidence::and` takes
the weaker basis, so `Decoded ⊓ Declared = Declared`: combining a width-only fact with a declared type yields a
basis that "states the C type" **[D]** (from the two definitions; whether a path at head does this was not
searched). One fact has two owners here, the value and the basis. The repair that fits rule 1 of AGENTS.md: what
is claimed belongs to the value (`Known<CType, _>` or `Known<Width, _>`, with the monotone `map(width_of)` between
them), and `states_type()` leaves `Basis`. This is O17.

## 5.4 Abstract interpretation (Cousot and Cousot, POPL 1977 and POPL 1979)

Used as is: a post-fixpoint of a sound abstract transformer is a sound result (Theorem D′), and a weaker
transformer has a weaker least fixpoint (Lemma F, F1, by Tarski's characterisation; the first draft's chain
argument needed continuity or finite height). The setting differs in five ways; none is a disagreement with the
theory.

**(a) The concrete semantics is partly unstated.** The theory starts from a given semantics. `r2il::eval` gives one
for 76 operations and none for 10, and a user operation is by the p-code reference's own words one "whose exact
effect on a machine's memory state is not fully modeled". The table supplies the missing transformers as ⊤
(`Unlisted`); H-τ is the assumption that each row covers the machine; V1 checks the rows against `eval` where `eval`
speaks. "Sound with respect to the table" is therefore the strongest statement available, and it is the one made.

**(b) The program is partly unseen.** A collecting semantics over all paths presumes all the code. Here edges,
callers and tables are indexes of what the container and discovery state. `Account` records where an index is
complete, and "no write on any path" is `Absence::Proven` only there. This is Reiter's closed-world assumption
(1978) turned from a global convention into a value every negative must hold.

**(c) A budget is not a widening.** A widening jumps above the least fixpoint and stays sound. A cap that stops the
iteration and keeps the current iterate is below it and is no post-fixpoint: AGENTS.md's "a cap that silently keeps
a partial result is a bug". The one sound answer on exhaustion is ⊤, here `Unknown(Budget { .. })`, and it makes
the engine non-monotone in whatever changes the amount of work (§2.2 C2, O10).

**(c′) A widening is sound and is not monotone** (*Revision 2*, §8 B11). Their widening (POPL 1977, §9) trades the
least fixpoint for a post-fixpoint reached in finitely many steps. Soundness survives; monotonicity in the
transformer does not (Lemma F, F3), so an analysis that widens cannot be in the scope of a by-construction
monotonicity theorem. Where monotonicity is wanted, the tool from the same theory is a coarser *domain* (an upper
closure, POPL 1979), not a faster *iteration*: Lemma F (F2), ruling Q4.

**(d) A warrant is not an abstract value.** An abstract value describes states. A warrant names the hypotheses on
the world under which a description holds (Definition 7). Abstract interpreters keep such hypotheses beside the
analysis (no undefined behaviour, a given alias model); here they are in the type and in the proof line, per fact.
The nearest formal relative is assumption-based truth maintenance (de Kleer 1986), cut down to one environment per
fact (O2).

## 5.5 Smaller debts

| Source (from memory) | Used for | Difference |
|---|---|---|
| Reiter, "A logic for default reasoning", *Artificial Intelligence* 13, 1980 | `by_default` (§1.6) | a normal default fires only if its conclusion is consistent with what is known; the first draft's `or_assume` fired on any unknown and was not his rule (§8 B6). Here consistency is decided against a finite table of record classes and must be *proven* (every class read whole and silent); one default per fact; the conclusion is held under the premise's name |
| Poole, "A logical framework for default reasoning", *Artificial Intelligence* 36, 1988 | the same | a default is a named hypothesis one may assume if consistent; here the name is a `Premise` and the session grants it or not |
| de Kleer, "An assumption-based TMS", *Artificial Intelligence* 28, 1986 | Definition 7; K-G (§2.3); `refuted()` (§1.7) | a label is a set of minimal environments; one environment per fact is what makes a join and a connective non-monotone in an arbitrary granted view (§8 B10). The engine computes the one column `G*`; a statement that disagrees with an assumption yields his nogood |
| Kleene, *Introduction to Metamathematics*, 1952, §64 | `Known<bool, R>` (§1.8) | each decided value carries the warrant of what decided it |
| Belnap, "A useful four-valued logic", 1977 | `Slot<T>` (§1.7): nothing, one value, a clash is the flat lattice in his knowledge order, FOUR when `T = bool` | "both" stays in the accumulator and is read as unknown, never as a value. The reason it reads as is `conflict()`, the identity of `combine`, so any actionable cause beside it survives (§8 B1) |
| Moggi, "Notions of computation and monads", 1991; Wadler, "Theorems for free!", 1989 | `Known = R + T × W`; laws tested over a small `T` | the unit exists and is withheld (N1) |
| Gifford and Lucassen, "Integrating functional and imperative programming", 1986 | `Purity` and effect rows (§3.2) | no inference: the table is the declaration; one class added (`PureWhereDefined`) |
| Reynolds, LICS 2002; Yang and O'Hearn, FoSSaCS 2002; O'Hearn, "Resources, concurrency, and local reasoning", *TCS* 375, 2007 | Lemma 9′ | footprints come from rows; a `May` access widens a footprint, which is safe for framing and not for a strong update. The frame rule is sound for a footprint the command *owns*; the first draft had no ownership statement, and quiescence (Definition 13c) is it (§8 B15) |
| Chow, Chan, Liu, Lo and Streich, "Effective representation of aliases and indirect memory operations in SSA form", CC 1996 | `Occurs::May` (a write is their χ, a read their μ) | the may/must bit is stated by the operation's row, not by an alias analysis |
| Boehm, "Threads cannot be implemented as a library", PLDI 2005; Boehm and Adve, PLDI 2008 | Q of Theorem A′ | they forbid a compiler to *introduce* a store of a value just read, and bound what it may do between synchronisation operations *as the source defines them*, which include every atomic access; a machine row cannot show those (§8 B13) |
| Ševčík, "Safe optimisations for shared-memory concurrent programs", PLDI 2011 | Lemma R; Theorem A′ (i) | his condition for eliminating a redundant access is no release-acquire pair between, on a non-volatile location. Used as the statement; the proof of Lemma R here is a direct one from happens-before |
| Owens, Sarkar and Sewell, "A better x86 memory model: x86-TSO", TPHOLs 2009 | clause S′ | why a release store and an acquire load are plain `mov`s on x86, so no row can see them |
| Kam and Ullman, "Global data flow analysis and iterative algorithms", *JACM* 23, 1976 | the cost of Theorems B′ and C′ | none: a gen/kill problem in reverse postorder converges in `d + 2` passes |
| Sharir and Pnueli 1981; Tarski, *Pacific J. Math.* 5, 1955 | Theorem D′, Lemma F | none; (F1) is the least-pre-fixpoint characterisation, which needs no continuity |

**References.** M. Noonan, A. Loginov, D. Cok, "Polymorphic Type Inference for Machine Code", PLDI 2016.
J. Lee, T. Avgerinos, D. Brumley, "TIE: Principled Reverse Engineering of Types in Binary Programs", NDSS 2011.
S. Dolan, A. Mycroft, "Polymorphism, Subtyping, and Type Inference in MLsub", POPL 2017. L. Parreaux, "The Simple
Essence of Algebraic Subtyping: Principal Type Inference with Subtyping Made Easy", Proc. ACM Program. Lang. 4
(ICFP), article 124, 2020 (read as the author's article "Demystifying MLsub", March 2020, which the author calls an
older version of the paper). I. Smith, "BinSub: The Simple Essence of Polymorphic Type Inference for Machine Code",
SAS 2024. P. Cousot, R. Cousot, "Abstract Interpretation: A Unified Lattice Model for Static Analysis of Programs
by Construction or Approximation of Fixpoints", POPL 1977; "Systematic Design of Program Analysis Frameworks",
POPL 1979. R. Reiter, "On Closed World Data Bases", 1978. J. de Kleer, "An Assumption-based TMS", Artificial
Intelligence 28, 1986. Ghidra, *P-Code Reference Manual*, `https://ghidra.re/ghidra_docs/languages/html/pcoderef.html`.

---

# 6. Corrections and open problems

## 6.1 Corrections to the inputs

Each is argued where the reference points. This is the list, for whoever revises the audit, the rows and the ADR.

**The evidence contract.**

1. *The type is one shape.* The request names three variants, `Stated{basis}`, `Assumed{premise}` and
   `Unknown(reason)`. One premise per assumption is not closed under `zip`: two facts assumed on different premises
   give a fact that rests on both (LA1, LM2). With a set of premises and a basis in both held variants, the two differ
   only in whether the set is empty, which is `Held(Fact<T>)`, as built and as the audit's sketch now has it (§1.3).
2. *D836 is built, and its exit does not close it.* "Kani: `grade()` monotone under `Stated→Assumed→Unknown`" holds
   **[B]**, and G1, G2 and G3 all pass it (§1.4).
3. *"Evidence deletion never raises a grade" is false* in three ways that are no defect: a deleted record (C1: another
   image, whose default is its right reading), a budget (C2), a deleted instruction (C3). D835's "red on the parent
   for … S4" is C3 (§2.2, §2.4). The gate is EM-S, EM-G and GR (§2.3), over *forgetting* (an opened account), never
   over deletion, and over attribute classes only. *Revision 2:* the first draft's gate was "EM-S, EM-A and GR";
   EM-A is false (§8 B10).
4. *Deleting evidence at the `Source` boundary does not reach S1, S3, S4, S5, S8 or D2*: the engine is wrong the same
   way before and after. Their tests are V1 and V2 (§2.5).
5. *r2il cannot name `Account`* (D834 as worded): it depends on no workspace crate. r2il states
   `RegisterEffect::Unlisted` and r2engine opens the account (§1.10, row D2).
6. *D828's rule needs an account, three times.* "`PT_INTERP` without `DT_SONAME`" reads an absence off the dynamic
   table, and "otherwise `Preemptible`" reads three more (§1.10 row I1, §2.4, §8 B8).
7. *`conflict()` must be the identity of the reasons' `combine`*, or `meet` is not associative; and a cause a reader
   must act on must absorb, or one meet erases a budget. In a chain under `min` that puts the actionable causes
   first and the conflict last; `PointerOrInteger` is an undecided class, not a conflict (§1.5, O15). *Revision 2:*
   the first draft said "the greatest reason" and ordered `NoEvidence` first, which erases `Budget` (§8 B1).
8. *Two `FACT_DEFAULT` sites the audit does not list*: `semantic/shared.rs:2910` and `:3022`,
   `unwrap_or(ObjectId(0))` (P4).

**The operation table.**

9. *Memory SSA is a sixth wildcard classifier* (`semantic/objects.rs:114`). D824's "certified only against memory SSA"
   is unsound until it is ported, so P3 comes before P5 (§3.6).
10. *The audit's `inert` formula proves no check.* `!has_observable_effects(true) && !writes_unstated() && !is_call()`
    is false on the cookie's own `Load` and on every terminator, and `proves_check` asks it of every operation of the
    returning blocks (§3.5, Theorem E′).
11. *An exhaustive match is not enough, and the owner files are not clean.* `op.rs` holds three catch-alls outside
    its tests and `opcode.rs` seven; `is_control_flow()` is exhaustive and still answers `false` where control is
    unstated, because a `bool` has no third answer (§3.2, §4.3).
12. *`q` and `r2` are not wildcard failures.* The `Store` arm exists; two different `ObjectId`s are read as "cannot
    alias" (H-alias, §3.5, O13).
13. *A block transfer's footprint depends on its direction operand*, on x86 the entry value of `DF`. Over both
    directions the hull of `n` elements of `s` bytes at `d` is `[d − (n−1)s, d + ns)`; the renderer's ascending loop
    assumes a direction nobody prints (§3.3, O5).
14. *The exclusive monitor is a third part of the state*, beside memory and registers. `StoreConditional` is a
    may-write whose result is observed, whatever stands between it and the `LoadLinked` (§3.3).
15. *Three consumers hard-code "a user operation writes only its named output"*, against
    `R2ILOp::writes_unstated()` and against the p-code reference. `rdtscp` is the counterexample **[R]** (§3.3, Lemma 8).
16. *A user operation's control is unstated too.* Four classifiers answer "falls through" for `xbegin` **[R]**, and
    they disagree with each other on `Unimplemented`: `flow.rs` calls it a trap, `cfg.rs` and `is_control_flow()`
    let it fall through (§3.3, §3.6).
17. *A round trip is not removable without a premise.* `private_objects.rs` says "Privacy is not required and would
    be wrong to require"; a `volatile` object refutes it **[R]**, with DWARF stating the qualifier (§3.5, O8).
    `doc/adr-memory-places.md:241` already records the call between the read and the write as "Read, untested": it
    is `h`, **[R]**.
18. *Ten r2il operations have no producer*, and `eval` models three of them (§3.1, O7).
19. *`is_memory_write()` means "lists a write", not "may write".* At head `address.rs:609` to `:611` would keep every
    tracked slot across a listed write whose `memory_space()` is `None`; no operation is one today (§3.5).

**The lints.**

20. *`WILDCARD_OVER_OP` "green with no baseline on r2ssa" cannot be met in one row*: 223 sites, 156 of them in r2ssa.
    The lint must also read `matches!`, `if let`, `let … else` and the row's own types (§4.3).
21. *`SECOND_CLASSIFIER` as the audit words it flags the careful reader and passes the careless one* (§4.3).
22. *AGENTS.md's p-code reference address answers 404.* The pages live under
    `https://ghidra.re/ghidra_docs/languages/html/`.

**Found by the refutation at head** (*Revision 2*; all **[RF]**, none rerun here; its §9 and §11 hold the commands
and outputs). They are defects of the engine, outside the first draft's claims, and each has an owner above.

23. *Unmarked wrong output:* `below` (a store below the red zone forwarded), `ack` (an atomic and a volatile
    write-back elided), `pr2` (`push; ret` rendered as a return of the pushed address), `thunk` (a retpoline as an
    empty loop), `fr` (two sums under two rounding modes folded to `x == x`), `idle` (`hlt` as an unmarked loop),
    `sbw` (a fence gone), `rtglobal`; the signature of `a_gather` (the pointer lost); the exact `args: 0` and
    `result: proven` of the landing-pad function. Owners: Lemma P (P2), Theorem A′ (Q, A0), the edge index (E2,
    E3), H-lift.
24. *A debug assertion and a release build disagree.* Plain round-trip functions (`touch`, `touch_or`, `lk4`) panic
    on the CI build (`arity.rs:1042`, "A1 fails") and on the release build of the same commit render
    `touch(void)` with exact `args: 0`, although the function reads and writes through its first argument. An
    assertion that only one build runs is a gate only that build has.

## 6.2 Open problems

**O1. `Premises(u8)` is full.** *Revision 3: decided.* `DataRaceFree` (R1) and `TypedSource` (R4) make ten; the set becomes `Premises(u16)` in D836 (§9.1), with `const _: () = assert!(Premise::ALL.len() <= u16::BITS as usize);`, and the Kani bounds move from 256 to 65536 premise sets (the harnesses are symbolic, so this is a bound, not a loop). Revision 2's text follows. Eight premises, eight bits. O3, O4, O5 and O8 each ask for another. The built code
is safe against it: a ninth does not compile until the set is widened
(`const _: () = assert!(Premise::ALL.len() <= u8::BITS as usize)`), and the set serializes as the sequence it
holds, so widening changes no stored form. What widening costs is the checking. With `u16` there are
13 × 65,536 − 1 = 851,967 warrants and 7.3 × 10¹¹ pairs, so the enumerations marked **[E]** "on every pair of
warrants" stop being runnable; the two key harnesses (`…_injective_key`, `better_is_the_lesser_…`) are symbolic in
the set and are what carries the theorem then. They are not rerun at 16 bits.

**O2. One environment per fact.** *Revision 3:* no longer a monotonicity problem (R2, Theorem 5″); still the precision problem that a value two independent assumptions support is read only under both. A slot keeps one warrant, so a fact read under a grant other than the one it
was minted under can lose a readable value, and can gain one on forgetting (§8 B10). Soundness is not affected.
The lossless form is a set of minimal environments per value with nogoods (de Kleer 1986), at most
`C(8, 4) = 70` per value. Invariant K-G avoids it at the price of putting the grant set in every query key
(§2.3). Open: whether any fact must be cached across sessions that grant differently. If one must, it needs
labels, and Lemma V must be re-proved pointwise in `G`.

**O3. A user operation that names an output, and has no cited row.** 1606 of the 1756 x86-64 user operations. The
choices: (a) the default row, sound, and every function with a vector instruction loses its carriers and round
trips; (b) `by_default(Confined, silence(UserOpsConfined))` where the constructor drops no operand (§3.3),
visible on every such function's proof line, a ninth premise; (c) a cited row per operation, exact and large (997
of the definitions are in `avx512.sinc`). *Revision 2:* the first draft recommended (b) for the whole class, by
`or_assume`. The gathers refute that (§8 B19). The recommendation is now: the structural test first, which
needs no premise and removes the operations whose own operand list contradicts `Confined`; then (b) for what
passes it, with (c) overriding. How many of the 1606 pass is **not measured**. It is ruling Q5, needed before P3.
Lemma 8 keeps it away from operations with no output.

**O4. `Breakpoint`.** The CFG gives it no successor. Under a debugger control does come back. "No debugger" is an
assumption on the world that no premise names.

**O5. `DF` on entry.** r2abi cites the psABI's rule that the direction flag is clear on entry
(`X86_DIRECTION_FLAG`). The facts that use it (a block transfer's span, the ascending loop the renderer prints)
name no premise. Either the span is `Whole` in the direction, or it is assumed with a premise printed.

**O6. `LoadGuarded`.** `eval` leaves `dst` alone when the guard is 0; SSA gives `dst` a new version. The lifter
writes a temporary of its own, so no consumer sees the difference. The row says `Partial` until `validate.rs`
enforces that shape; then it can be tightened.

**O7. Operations nobody produces.** `CpuId`, `New`, `Cast`, `Extract`, `SegmentOp`, `Multiequal`, `Indirect` have no
producer and no `eval`. Their rows cannot be checked by V1. Deleting them (86 to 79) is cleaner than specifying
them; the cost is the serialized IL's version.

**O8. The premise of a round trip.** *Revision 3: decided by R1* (Theorem A″): escaping memory under `DataRaceFree`, non-escaping frame memory with no premise, DWARF qualifiers refusing. Q3 is closed. Theorem A′ needs quiescence. Lemma P gives it for a private frame slot, and a
stated plain type with a pair-free interval gives it under `UbFreeSource`. For everything else (no debug
information; a global of unknown qualifier) there is no certificate, and the census cost of that is **not
measured**. Ruling Q3 is whether to add a premise ("an object with no stated qualifier is plain and unshared
between two adjacent accesses") that licenses a default there. One fact argues for refusing: at `-O2` gcc 13.3
and clang 18.1 delete a non-volatile `x = x`, so in optimised code a round trip that survived with nothing between
is evidence *for* the qualifier, and the refuter's `ack` on an `_Atomic` object is the same population.

**O9. The edge account.** *Revision 3: decided by R3* (§3.4, "The control account under ruling R3"); what is left is the reading of R3 for an import with no row (§8.4). *Revision 2 (§8 B16).* The first draft opened the edge account for one family (an
operation whose control is `Unlisted`). There are four (§3.4): a call's continuations, a `Return`'s target and an
indirect jump's targets are facts too, and until each has an owner and an account every "no path" claim is
unearned: exact arity, exact reach, "does not return". What a sealed account costs in precision is **not
measured**: how many functions hold an unresolved indirect jump, a call to an unanalysed callee, or a `Return`
whose slot is not certified. For family E2 with an unknown callee the choice is ruling Q6. The 138
statement-position user operations of x86-64 are few enough to cite one by one (`Supervisor`, `Confined`,
`Transfers`), leaving the default for the rest.

**O10. Budgets.** A budget makes the engine non-monotone in anything that changes the amount of work (C2). No
budget keyed on work can be monotone: weakening a call target splits a component. So the gate runs with budgets no
fixture reaches. Whether one was reached is read from the driver's exhaustion report, not from the facts: a
`Budget` reason can be dropped by a deciding operand (§1.5), so its absence from the output proves nothing.

**O11. `yields_to`.** The table of §2.3 is read off the premises' documentation. Each row needs its owner's word: a
class too few is a false alarm, a class too many a blind spot.

**O12. Specified, not built.** V2, V3, V4 and V5 are designs. The five lints are specified and not written; the
census of `SECOND_CLASSIFIER` (2) is not retaken for its widened test. `must_stay` differs from
`has_observable_effects` on the trapping divisions by design (§3.2). The verdicts of §2.4 are derived, not run:
the rows they test are not built. Nothing here was compiled against r2ssa. Of Revision 2: the algebra of Part 1
and Lemma 6′ are enumerated **[E2]**; Lemmas R, P, RS and Theorems A′ to E′ and 6′ are proofs on paper **[P]**; the
widening instance under V4's weakening is a model **[calc]**, not a run on head.

**O13. An alias oracle for memory outside the frame.** Two object ids that differ are not two places that differ
(`q`, `r2`). Until a proof of disjointness exists (two globals with stated extents; a frame slot that never
escaped against anything else), a store through an unresolved pointer interferes with every object outside the
frame and every escaped slot.

**O14. Accounts in the query database, the grant in the key, and the Kani gate.** *Revision 3:* the grant leaves the key (facts are grant-independent under R2, §1.7); the rest stands. Where each index keeps its
account, how `Account::derived` composes across queries, and what invalidates it are not designed here; §1.11
gives the per-block prefix count and its cost only. `G*` is an input of every query that mints a premise (K-G), so
it is part of the key; with one grant per session that is a constant. Two harnesses take 18 and 27 minutes; the
restructuring over an abstract rank that would bring them under a minute is not run. **The harnesses were not
rerun for Revision 2**: those of `Evidence` and of `or_assume` are of definitions that changed (§2.5).

**O15. `Conflict{a, b}` and `conflict()`.** The ADR's refusal names two bases. A generic `meet`, and a `Clash` slot,
cannot: the first is parametric in `T`, the second would have to choose two of three. Proposed: the solver records
the pair where `constrain` fails, and `Reason::conflict()` is a unit variant that is the identity of `combine` (in
a chain under `min`: declared last). Which two bases the proof line prints when three sources disagree is then
the solver's rule, and it must not depend on arrival order.

**O16. Where the table lives.** §3.2 puts the rows in r2il, routed from `R2ILOp` and `SSAOp`. The draft of §6.3
puts them in r2ssa over `SSAOp`, with the memory column a `Known`. The choice is the maintainers'; §6.3 gives what
each costs.

**O17. The basis read as the claim** (*Revision 2*, §5.3 (e), §8 G8). `Basis::states_type()` makes the basis say
what a type fact claims (the C type, or only a width), and `Confidence::and` does not respect that reading
(`Decoded ⊓ Declared = Declared`). The proposal is to move the claim into the value. It is r2types' to decide,
and D779 is moving that ground at head.

**O18. Discovery is not monotone in its inputs** (§2.1, §8 B12). A function is split where an entry appears, so
extents are antitone in the entry set, and no monotonicity is claimed across a change of decomposition. Two
designs would give it: analyse every entry's *reachable* extent (a cover, so extents overlap and grow with
nothing), or key every fact by its extent and compare only equal keys (what §2.1 does). The first changes what a
function is; it is recorded here, not proposed.

**O19. The source-level arguments rest on the debug information describing the object accessed.** Q-SRC reads the
type DWARF states for the lvalue an access goes through. That the access *is* to that object is the same fact
r2types uses to name it, with the same warrant; a pointer of plain type aimed at an atomic object is a
qualifier-dropping cast and undefined on access, which `UbFreeSource` covers for `volatile` (C11 §6.7.3p6) and,
by the same reading, for `_Atomic`. That last step is an interpretation of the standard, from memory, and should
be checked by whoever rules on Q3.

## 6.3 The trees as they stood when this was finished (2026-12-20, 10:53 UTC)

Three things moved while this was written. None changes a result; the third is news for the implementer.

**`origin/round-20` went from 639a241e3 to 10870009a.** `crates/r2il` and `crates/r2sleigh-lift` are
byte-identical at a475fc16d, feecca05a, 639a241e3 and 10870009a (`git diff --quiet`), so every **[X]** result
holds for all four. r2ssa changed in `semantic/facts.rs`, the frame reach and its walk, and tests. All 45 saved
outputs were rerun on a binary
built at 10870009a and are byte-identical **[R]**; the citations read the same (Appendix A).

**`r20-d836` went from a475fc16d to 3033041de**: two commits to `FACT_DEFAULT` (§4.3). `crates/r2source` is
byte-identical between them, so every **[B]** result holds.

**A branch `r20-opsem` exists**, at 3033041de, with an uncommitted draft of the table in
`/home/aviuser/r2sleigh-survey/slots/s2` (`crates/r2ssa/src/op/semantics.rs`, 609 lines, and 20 edited files). It
was read twice, at 10:43 and 10:53 UTC, and had changed between; it is not built here and nothing below was run
on it. What follows is **[read]** of the second reading (copy in `/tmp/opsem-notes/s2snap2/`) and may be out of
date by the time it is read.

What the draft has, where §3 and the audit differ, and it is right:

- `inert` is not the audit's formula (correction 10): it admits a plain load, a return and a direct jump and
  refuses every other memory effect. Every operation it admits satisfies `is_inert()` of Theorem E (it is stricter
  on a block scan or compare, which it refuses), so the theorem applies to it;
- the interprocedural summary gives a block transfer an unbounded reach, the direction §2.5 says `clr2` needs;
- the memory column is a `Known<MemoryEffect, UnplacedEffect>`, so the built `FACT_DEFAULT` already denies a
  default on it. §3.2's plain enum does not get that for free. If the table stays in r2ssa this is the reason to
  keep the `Known`; if it moves to r2il, r2il states the plain enum and the r2ssa router lifts it.

Where it contradicts a result of this document:

1. **Two tables.** The draft classifies `SSAOp`. `R2ILOp` keeps `memory_accesses()`, `reads_unstated()`,
   `writes_unstated()`, `is_control_flow()` and `access.rs`, and the consumers that read those cannot see the draft:
   `cfg.rs` (the terminator scan), `r2sleigh-lift/src/flow.rs`, `r2engine/src/body.rs`, `site_boundary.rs`. Every
   control defect of §3.3 is in that set. V1 has to cross the SSA conversion to reach `eval`. This is O16.
2. **`CallOther` is given `writes: RegisterWrites::Output`**, under the comment "A user operation writes only its
   named output (r2il `writes_unstated` is memory)". That is the rule of correction 15, now a row of the table.
   `rd.so f` refutes it on all three binaries **[R]**, and Lemma 8 shows no rule on the shape can be right. In the
   draft's own terms: `Unstated` where `output` is `None`, and where it is named, a cited row or a premise (O3);
   `is_undescribed()` then has to see it, or `rdtscp` keeps its carriers.
3. **`ControlEffect` has no unstated variant**, and `CallOther`, `Unimplemented` and `New` are `Falls`. `tw.so`
   `w3` and `tx.so` `t` refute the first **[R]**; for the second, `flow.rs` in the same tree says `Flow::Trap`.
   The column needs the variant even while every consumer reads it as falling through: then that reading is a
   visible decision of the consumer (O9) and not a statement of the table.
4. **A guarded store is a strong definition.** `uses_old()` is true for `Discipline::Conditional` and not for
   `Guarded`, against its own comment ("a conditional write may leave it"); `eval` writes only when the guard is 1
   (`eval.rs:732`). Memory SSA does the same today (§3.6); the draft carries it into the row.
5. **A catch-all over the row.** Between the two readings the carrier rule of `function/rewrite.rs` went from an
   exhaustive match on `RegisterWrites` to `match semantics.memory { Known::Unknown(UserOperation { .. }) => …,
   _ if … => false, _ if … => …, _ => true }`. `WILDCARD_OVER_OP` as first specified looks at operations only; §4.3
   now takes row types for this reason.
6. **What it defers, by its own comments**: memory versions for a block transfer, a user operation and an unknown
   instruction ("D824's to version"), and a block's access facts ("D823's to record"). That agrees with P3 and P4.
   Until both land, memory SSA still does not see those operations, and correction 9 stands.

Predicted from the files it touches, **not run**: `clr2` moves and the atomic-arm check is refused (the draft adds
that test); `rd.so f`, `vr`, `w3`, `t`, `ack`, `ecall`, `h`, `q`, `r`, `r2`, `c7` and `c9` do not move, because
`reaching_rules.rs`, `semantic/private_objects.rs`, `function/caller_stack_slots.rs` and `cfg.rs` are untouched.

---

# 8. Resolution of the refutation

*Revision 3 (2026-12-22).* Revision 2 cited this section throughout and did not contain it. It is written here
against the refutation (`formal-evidence-opsem.refute.md`, 22 breaks, 14 gaps) and the user's rulings of
2026-12-22. **No break or gap is shown wrong as a break**: each counterexample was re-read against the text it
attacks, and each stands. One supporting fact is wrong in detail: B13's AArch64 row (below). Three of the refutation's own *repairs* are replaced by a ruling: B13's "machine reading" (every
plain access to unproven-private memory may release or acquire) by R1's lifted ordering and `DataRaceFree`; B10's
grant at the mint by R2's union; B16's "unknown" continuation for every unlisted callee by R3's cited rows.
Evidence marks added here: **[K3]** Kani 0.67.0 on `formal-evidence-opsem-r3/known-r2` (6 harnesses, 0 failures;
one seeded fault caught, `kani.out.txt`, `kani.seeded-lenient.out.txt`); **[E3]** enumeration `u2.py`
(`u2.out.txt`: `FAILURES 0`); **[R3]** run here on `bincache/10870009a…-ci-sleigh+oracles/r2s` (round-20 head as
audited) and `bincache/3033041de…-ci-sleigh+oracles/r2s` (the D836 branch), fixture `formal-evidence-opsem-r3/fx/rt.s`.

## 8.0 Revision 4: the adversarial check of Revision 3 (2026-12-22)

An adversarial check of Revision 3 (fixtures `adv-r3/`; tags as there) found R3 not resolved (a returns-twice
counterexample), R1 and R2 partly resolved (one counterexample each), and B9, B19, B20 dependent on open
questions. Every counterexample was re-read against the text it attacks and **each stands**; none is answered by
narrowing a claim without a rule that enforces it. Evidence marks added here: **[K4]** Kani on
`formal-evidence-opsem-r4/known-r4` (the r3 model plus `or_seq`, LU over the sequential connectives, Rule F, and
two `should_panic` limits; `kani.r4.out.txt`); **[E4]** `formal-evidence-opsem-r4/ev_limits.py`
(`ev_limits.out.txt`). Revision 3's text is kept as `formal-evidence-opsem-r4/formal-evidence-opsem.rev3.md`.

| Item | Adversary verdict | Revision 4 repair | Where | Status |
|---|---|---|---|---|
| R1 / B13 (i) | A32 `ldrex*` lifts to a bare `LOAD`; the round trip `ldrex; str` passes A0″ | `ldrex*` gets a `sleigh-config` monitor pcodeop and lifts to `LoadLinked`/`Exclusive`; until then the V5′ list states it a known gap, read `Synchronises`, never `Plain` | §3.3 lift table | resolved in the spec; the patch is D842 |
| R1 / B13 (ii), B18 | `ldxp`/`ldaxp`: only the first half is `LOAD_LINKED`; head elides the first-half store-back | the instruction rule: an exclusive marker marks every access of the instruction in that direction; both halves `Exclusive` | §3.3 "The instruction rule" | resolved in the spec; failing tests in D842 |
| R1 / B13 (iii) | `ldaxp`'s `FENCE(Acquire)` follows the second load; "folds into the access it follows" mis-assigns it | ordering is a property of the instruction's access set, not of the op the marker follows | §3.3 | resolved |
| R1 / B20 | V5 searches markers, so it cannot find markerless exclusives or plain halves | V5′: a reviewed per-mnemonic list from the manuals' class tables; every access of every listed mnemonic asserted | §3.3 "V5′" | resolved in the spec; D842's gate |
| R2 / B10 (1) | forgetting a source as a shorter `Vec` raises `view_{P}` | Rule F: `Evidence` is a fixed slot vector over `EvidenceClass`; forgetting is weakening in place, removal is not expressible | §1.7, §1.10 | resolved **[E4]** **[K4]** |
| R2 / B10 (2) | weakening a statement flips `view_{P}` from 1 to 0 when `P` is refuted | Theorem 5‴ with the limit as hypothesis; Proposition L proves the limit necessary; r2engine strips a refuted premise from that fact's grant and prints it | §1.7 | resolved (a proved limit) **[E4]** **[K4]** |
| R2 / Also noticed | the Kani model had no `or_seq`; LU did not cover `and_seq`/`or_seq` | both added | `known-r4` | resolved **[K4]** |
| R2 / Also noticed | `discovery.rs:774` `offer` keeps the stronger `Confidence` by `Ord` | `offer` becomes an `Evidence` join (Rule F slot per source); premise-free today, so no output moves | §9.1 delta 5 | open in code; D843 |
| R3 / B16 | `__sigsetjmp` has no row; rule (d) made a no-row import `Ordinary`; B″ forwarded 0, natively 6 | rule (d) replaced: continuation from the binding to a library with a reviewed closed `ContinuationClosure` row (glibc's exported symbols, `__sigsetjmp` and `__vfork` included; `syscall` `ByArgument`); bound to none, open. (e) abnormal edges from every later call | §3.4 Rule R3 (d), (e) | resolved in the spec; D844 |
| R3 / B16 | `OpenEdges::Continuation`'s doc and rule (d) contradicted each other | one rule; the doc lists exactly (d2)'s cases | §3.4 | resolved |
| R3 / B16, G4 | lp2: the pad jumps to `f.cold`, which reads stack argument 7; `args: 1` | Rule G4′: a jump to an entry is a tail call only with the frame torn down; otherwise the fragment is absorbed into the function, or `OpenEdges::Fragment` | §3.4 | resolved in the spec; D846 (LSDA: D845) |
| G10 (1) | the spec gave `Assumed{FrameIsolation}` with a call between; R1 says no premise | Lemma P′: an analysed callee with a sealed frame-reach summary discharges the call with no premise; `FrameIsolation` only for an import or open callee | §3.5 | resolved, with Q11 |
| G10 (2) | `FrameIsolation` across a call is unsound where the account is wrongly sealed | Lemma P′ and A″ require the control account sealed over the interval; B16's repair seals it only on stated continuations | §3.5 | resolved |
| B9 | Q1 still asked; Theorem 5″ assumed forgetting = weakening while l.865 said a shorter `Vec` | Rule F removes the dependency of B10 on Q1; Q1 now decides only where `EvidenceClass`/`Lookup` are declared | §1.10 | open: Q1 |
| B19 | Q5 still asked | the sound default until Q5 is ruled: a user operation with no cited row is not `Confined` (its control or write set is `Unlisted`, which opens the account); Q5 decides only precision | §3.3 | open: Q5 (precision only) |

## 8.1 The rulings, and where each lands

| Ruling | Decides | Lands in |
|---|---|---|
| **R1** ordering is a lifted fact | B13, B14, B15, B18 (atomic anchors), G10, O8, Q3 | `r2il::AccessOrdering` on `Load`/`Store`/`LoadGuarded`/`StoreGuarded` (§3.2); the table's **Access ordering** and **Ordering** columns (§3.3); lift requirements per architecture (§3.3); Theorem A″, B″, C″ (§3.5); `Premise::DataRaceFree` |
| **R2** combinators union premises | B10, B1's reason channel (in part), O2 (monotonicity half), O14 (grant in the key) | law LU, law N8, Mono-V for every `G` (§1.5); strict and sequential connectives (§1.8); the strict union join (§1.7, Theorem 5″); K-G retired, Theorem 6‴ (§2.3); Kani design §8.2 under B10 |
| **R3** control: LSDA edges, cited returns-twice rows, open account otherwise | B16, G4 (in part), O9, Q6 | `r2abi::statement::unwind`, `Continuation` on `LibraryRow`, `r2ssa` `ControlAccount` (§3.4); exact arity and Theorem C″ read it |
| **R4** (round 21) `Assumed` under `TypedSource` counts as correct at the DWARF exit | the type exit's grading | §2.3; round 20 adds only the premise (§9) |
| prior: an unproven pointee spells `r2sleigh_unproven_u8*` | rendering of a pointer whose pointee the solver did not prove | §5.3 (unchanged); the escaping round trip of A″ renders through it where the address is an argument |

## 8.2 The breaks

**B1** (`join` is not `merge` with a fresh seed; `min` erases `Budget`). *Accepted; repaired in Revision 2* (§1.5
"Reasons", §1.7): `reason: Option<R>` with `None` the identity, `Reason::combine` a commutative idempotent monoid,
and the chain instance declares actionable causes first (`Budget < Depth < OpenWorld < … < NoEvidence <
Conflict`). *Revision 3* keeps that and adds what R2 implies for reasons: strict `and`/`or` combine both unknown
operands' reasons, so a budget on either side survives (the strong connectives dropped it when the other side
decided, B1's second instance). A reason is still no gate (§1.5).

**B2** (`or_weakest` is not "the only monotone total reading"). *Accepted; repaired in Revision 2* (§1.9,
corollary and Proposition W): the trusting reading (`v` on any held fact) is total and monotone too; what singles
out `or_weakest` is premise-free soundness, and it is the most informative premise-free sound reading.

**B3** (`#[derive(Default)]` on a struct holding a `Known` compiles: `ProofClauses`). *Accepted; repaired in
Revision 2* (§1.9, §4.3 `FACT_DEFAULT` (e)): the lint fires on a derived or written `Default` of any type whose
fields, through `Option`, `Vec`, `BTreeMap`, tuples and arrays, reach `Known`, `Account` or `Absence`. On D836 the
lint fires on `Default` *of* the three types only (`fact_default.rs`, `EVIDENCE`); the extension is a §9 delta.

**B4** (`Account::Complete` is public, so `Complete.absent()` forges a proven absence). *Accepted; repaired in
Revision 2* (§1.4 deltas, §1.11): `Account<C>` is opaque (`open`, `sealed(Owner)`, `derived(support)`), `Owner`
variants are constructed only in their index's file (`MINTED_OUTSIDE_OWNER`). D836 still has `pub enum Account<C>
{ Complete, Open(C) }`: a §9 delta.

**B5** (an assumed value leaves through `map`). *Accepted; repaired in Revision 2* as a statement of what the type
gives (a value cannot be read *as a `T`* without a grant; it can be computed with inside a combinator) plus the
lint `FACT_ESCAPES_COMBINATOR` for a closure that writes a capture. R2 does not change it.

**B6** (`or_assume` is not Reiter's default). *Accepted; repaired in Revision 2* (§1.6): `or_assume` is deleted;
`by_default(v, Silence)` fires only on a proven silence of every class the premise yields to (Proposition D).
*Revision 3:* `Silence::of` no longer takes a `Granted` (K-G retired): a default is a fact, minted whatever the
session grants, read only by a session that grants its premise.

**B7** (Lemma 6 false for per-key accounts; says nothing of positives). *Accepted; repaired in Revision 2*: Lemma
6′ with the support `supp(φ, k)` and INV-P (§1.11).

**B8** (I1's "otherwise `Stated(Preemptible)`"). *Accepted; repaired in Revision 2* (§1.10 row I1): every absence
is an `Absence::Proven`, the residue `Unknown`; checked monotone (`binding.py`).

**B9** (the I-rows name `Known`/`Account` in crates that cannot name them; `Source` cannot say "unreadable").
*Accepted; repaired in Revision 2* as the placement ruling Q1 (§1.10): option (a′), the index contract
(`Account`, `Absence`, `ProvenAbsent`, `Lookup`, `Owner`, `EvidenceClass`) in `r2abi::statement`, `Known` in
r2source. Still asked (§8.4). R3's `unwind` table is the first new `Container` table that needs it. *Revision 4:*
B10 no longer depends on it (Rule F, §1.7): the slot vector is the fix, and Q1 decides only the declaring crate.

**B10** (Theorem 6 false: EM-A fails with no `or_assume`; the join and the connectives keep one warrant of two).
*Accepted; Revision 2's repair (K-G) is replaced by ruling R2.* Revision 2 restricted every mint to the session's
grant so that `better` could only choose among granted warrants. R2 removes the choice: every combinator's held
result rests on the **union** of the premises of the inputs it read (law LU), the connectives are strict or
left-sequential (§1.8), and the join's assumed tier is the strict meet (§1.7). Then `view_G` is monotone for every
`G` (Mono-V; Theorems 5″ and 6‴). Why strictness is forced, not chosen: law N8 (§1.5), the refuter's instance with
union in place of `better`; Kani finds the counterexample (`should_panic` harness) and catches a lenient join
seeded as a fault **[K3]**.

*The Kani harness design* (R2 asks for one). Target: `crates/r2source/src/confidence.rs`, `#[cfg(kani)] mod
proofs`, run by `scripts/quality-gate.sh --only kani`. Prototype: `formal-evidence-opsem-r3/known-r2/src/lib.rs`,
all six green **[K3]**. Generators: `any_basis()` over the 13 `Basis` variants (4 in the prototype), `any_warrant()`
= `Warrant::of(any_basis(), Premises(kani::any()))` with `kani::assume(is_some())` (so the bare convention is
excluded by the type, not the harness), `any_known::<bool>()` held or `Unknown(any_reason())`, and the grant `G =
Premises(kani::any())`, i.e. **every** view, all 2¹⁶ premise sets symbolically.

```rust
#[kani::proof] fn a_combined_fact_carries_the_union_of_its_inputs_premises();   // LU: and, or, meet, zip, and_then, not
#[kani::proof] fn every_combinator_is_monotone_in_every_granted_view();         // lo ⊑ hi ⇒ view_G(c(lo, b)) ⊑ view_G(c(hi, b)), both sides
#[kani::proof] fn the_left_sequential_and_is_monotone_in_every_granted_view();  // and_seq, or_seq (or_seq added, Revision 4)
#[kani::proof] fn a_sequential_fact_carries_the_union_of_the_inputs_it_read();  // LU for and_seq, or_seq (Revision 4)
#[kani::proof] fn forgetting_a_slot_is_weakening_in_place();                    // Theorem 5‴, Rule F (Revision 4)
#[kani::proof] #[kani::should_panic] fn removing_a_source_is_not_monotone();    // adversary B10 (1), kept as the negative
#[kani::proof] #[kani::should_panic] fn a_view_granting_a_refuted_premise_is_not_monotone();   // Proposition L, B10 (2)
#[kani::proof] fn a_granted_result_has_granted_inputs();                        // LS under every G
#[kani::proof] #[kani::should_panic] fn a_short_circuit_over_an_unknown_is_not_monotone();   // N8: the shape R2 rules out
#[kani::proof] #[kani::unwind(4)]
fn evidence_is_monotone_in_every_granted_view_on_consistent_sources();          // three sources, any one weakened (forgetting
                                                                               // included), consistent ⇒ view_G monotone
```

The ported harnesses replace `b10_a_table_minted_under_one_grant_is_not_monotone_read_under_another` (now
positive) and retire `kleene_conjunction_is_sound_and_as_decided_as_it_can_be` (the strong connective is gone).
Bounds: three sources is the smallest number at which a strict join differs from a lenient one after one
weakening; the enumeration **[E3]** covers two of each tier over 4 bases and 3 premises exhaustively (1290408
weakenings).

**B11** (Theorem 6 (ii) does not describe the value ranges; Lemma F fails for a widened solution). *Accepted;
repaired in Revision 2* (Lemma F, classes F1 to F3; ruling Q4). Theorem 6‴ excludes (F3) explicitly.

**B12** (with "a symbol" as an item, EM-S fails on a sound engine). *Accepted; repaired in Revision 2* (§2.1): a
key carries its extent, so the forgetting that changes a function's extent changes the key, and Π is part of
Definition 9's hypothesis.

**B13** (clause S cannot hold "by definition": `ldar`/`stlr`, `lda`/`stl` lift to plain `LOAD`/`STORE`; `mfence`
lifts to nothing). *Accepted, and decided by R1.* The refutation's facts stand at head **[RF]** except its
AArch64 row, which is **wrong in detail**: it gives the lift of `ldar x0,[x0]` as `x0 = LOAD [ram]x0` alone, but
the saved output it cites reads `0: x0 = LOAD [ram]x0`, `1: FENCE(Acquire)`, and `stlr` reads `0: FENCE(Release)`,
`1: STORE [ram]x0 = x1` (`a64.one_ldar.pdil.txt` lines 5 and 6, `a64.one_stlr.pdil.txt` lines 5 and 6; vendored
`sleigh-config` #15 marks them). So on AArch64 the IL already states the ordering, beside the access; the defect
is the consumer, which records no access for `MemoryEffect::Order` and certifies the round trip across both
fences **[R3]** (`rt.acqrel_rt.txt`). The break stands on A32 (`lda`/`stl` lift to bare `LOAD`/`STORE`:
`ARMv8.sinc:408` has no marker) and on x86 (fences lift to nothing: `ia.sinc:5333` is an empty body), and the
conclusion stands everywhere. The refutation's repair (read every plain
access to unproven-private memory as possibly synchronising) is not taken: R1 makes ordering a property of the
access, stated by the lift, and the op table reads it (§3.2 `AccessOrdering`, §3.3 columns and the lift table).
Clause S is now true by construction *of the lifted program*: an op with no ordered access and no fence is no
ordering point **of the IL**; that the IL's orderings are the machine's is H-lift, gated by V5. What no lift can
show (a C11 atomic compiled to an x86 `mov`) is what `DataRaceFree` assumes, printed.

**B14** (Theorem A false: (a) an atomic `ack`, (b) A32 release/acquire between, (c) `touch` through `rdi`, (d) "same
space" missing). *Accepted; repaired by Theorem A″ (R1).* (a) No DWARF: certified `Assumed(_, {DataRaceFree})`,
printed, and the premise is false of that program; with DWARF `DW_TAG_atomic_type` refuses it. (b) Today the A32
lift has no fences (B13), so (S) cannot see them; after the lift patch `stl`/`lda` are `Release`/`Acquire`
accesses, (S) fails, `Unknown(Synchronising)`. On AArch64 the same shape is refused already by (S), the fences
being in the lift **[R3]**: `acqrel_rt` is certified at head and on D836 and refused under A″. (c) An argument
pointer is escaping memory: `Assumed(_, {DataRaceFree, UbFreeSource})`; the debug-build panic
(`arity.rs:1042: A1 fails`) is a separate defect of the arity check that A″ does not fix (§8.4, also noticed).
(d) "in the same space" is in A′ and A″.

**B15** (Theorem B and Lemma 9 false: two threads; one thread with a signal frame below `sp`). *Accepted; repaired
by Theorem B″ (R1) and (A4).* (a) is the escaping case: (S) fails at the release store and the acquire loop.
(b) is (A4): a slot below the stack pointer outside the red zone is asynchronously writable, whatever the thread
count.

**B16** (H-cfg fails with every control column listed: returns-twice, a landing pad, `push; ret`). *Revision 4:*
Revision 3's resolution was **wrong**: its rule (d) made a no-row import `Ordinary`, and `__sigsetjmp` (glibc's
real symbol behind the `sigsetjmp` macro) has no row, so `sj(1,5)` would render `return arg0` against a native 6
(adversary `adv-r3/sj.c`). Rule R3 (d), (e) and G4′ (§3.4) replace it; §8.0 has the table. *Accepted;
decided by R3* (§3.4, "The control account under ruling R3"). A landing pad is a `Stated` edge from the LSDA;
returns-twice needs a cited `Continuation::ReturnsTwice` row (setjmp, sigsetjmp, _setjmp, vfork, getcontext), and
a name alone opens the account; `push; ret`, a return to an address the caller did not push, and any unlisted
transfer open it. Exact arity and Theorem C″ read the account and are `Unknown(OpenEdges)` when it is open. The
refutation's `f(long)` with a `try` (`args: 0` exact, the result proven) becomes: E2 sealed only once the LSDA is
read, its pad an edge, and the pad's path reads `rdi`, so `args: 1` **[derived]** (not run: R3's account is not built).

**B17** (the `Phi` row violates clause O; Theorem E admits a non-check). *Accepted; repaired in Revision 2* (§3.2,
§3.3): the `Phi` output is `Selected`, a function of the sources and of the entry edge, and Theorem E′ takes the
least set `D` of values derived from the cookie load, closed under the edges that select.

**B18** (Proposition 10 false: an `Atomic` and an `ldxr`/`stxr` pair accepted as round-trip anchors). *Accepted;
decided by R1*: every `Atomic`, `LoadLinked`, `StoreConditional` is `Synchronises` and fails (A0″). At head
`bar_xchg` and `sc_roundtrip` are certified **[RF]**; on OPSEM the round trip still reads no discipline (§9.2).
*Revision 4:* that only helps where the lift emits them. A32 `ldrex*` is a plain `LOAD` and `ldxp`'s second half is
plain, and at head `ldxp`/`ldaxp` + `stp` already elide the first-half store ("2 elided", adversary `run.txt`,
`run_b.txt`). The instruction rule and V5′ (§3.3) make every access of an exclusive instruction `Exclusive`; the
three reproductions are D842's failing tests.

**B19** (O3's recommendation (b) assumes `Confined` for user operations that are not: `vpgatherdd`, `vmaskmovps`).
*Accepted; repaired in Revision 2* (§3.3): candidates are cut structurally in r2sleigh-lift (an operand of the
constructor that reaches no emitted op, or a memory operand handed to the user op, is a silence breaker), the rest
is a ruling (Q5). *Revision 4:* until Q5 is ruled the default is the sound one: no cited row, not `Confined`
(`Unlisted`, so the account opens). Q5 then only decides how much precision a reviewed row may buy back.

**B20** (H-τ's evidence is about `eval`; the theorems need H-lift, and it fails: fences, gathers). *Accepted;
repaired in Revision 2* (V5); R1 extends V5 to ordering markers (§3.3). *Revision 4:* a marker search misses
markerless exclusives (A32 `ldrex*`) and plain pair halves (`ldxp`), so V5 is replaced for ordering by V5′, a
reviewed per-mnemonic list from the architecture manuals, asserting every access of every listed mnemonic.

**B21** (§3.2's readings and §4.2's replacements do not match the code). *Accepted; repaired in Revision 2*:
`writes_unnamed()` and `unsummarised()` are two questions, each caller moved to the one it meant.

**B22** (complexity claims of Definition 13 and Theorem D (iii); none for A, B, C). *Accepted; repaired in
Revision 2* (§3.4 cost, §3.5). Revision 3 adds: (S) is a prefix count of synchronising ops per block, `O(n)` to
build, `O(1)` per query; the control account is `O(I)` per function plus `O(log F)` for its LSDA rows; the strict
connectives and join are `O(1)` per operation on a `u16` premise set.

## 8.3 The gaps

**G1** (Theorem 2 does not carry the argument against `Default`). *Accepted*: Proposition N2 (§1.9) is the
argument, and Revision 3 says where it needs the lint (`Known::assumed` takes no evidence).

**G2** (Theorem 4(b): "`lookup(j)` unchanged for `j ≠ k`" false for a constant account). *Accepted; repaired in
Revision 2*: per-key accounts, Lemma 6′.

**G3** (Theorems 5 and 6 leave out the exits). *Accepted; repaired in Revision 2* (X1 to X3); Theorem 6‴ keeps
them as mints.

**G4** (Theorem D: prefixes of activations; tail transfers). *Accepted; repaired in Revision 2*; R3 adds that a
tail transfer to an address that is not a function entry opens the account (`OpenEdges::Transfer`). *Revision 4:*
a jump *to an entry* with the frame live is not a tail call either (lp2's `.cold`): Rule G4′ (§3.4) absorbs the
fragment into the function, or opens `OpenEdges::Fragment`, so its stack reads reach the function's arity.

**G5** (the V2 oracle was two implications). *Accepted; repaired in Revision 2* (an "iff" per column); Revision 3
adds the ordering dimension and the `ExactArity` column (§2.5).

**G6** (`WILDCARD_OVER_OP` rule 3 passes a chain of single-variant arms). *Accepted; repaired in Revision 2*
(rule 1 takes row types; rule 3 dropped on a `match` over a row type). `AccessOrdering` and `Ordering` are row
types, so a catch-all over them is caught.

**G7** (Lemma 7's `pointer_bytes` must be the address operand's width). *Accepted; repaired in Revision 2* (§3.3).

**G8** (Definition 7 against the code; `Evidence` compares values for equality). *Accepted; repaired in Revision
2* (§5.3 (d)): `Evidence` is the accumulator for exact, flat-ordered facts; a lattice-valued fact (a type bound)
combines by its meet, not by equality. Under R2 that meet carries the union of premises too (law LU).

**G9** (`Eq`, not `PartialEq`). *Accepted; repaired in Revision 2* (`impl<T: Eq, R: Reason>`).

**G10** (thread-privacy is the lemma B and C run on). *Accepted; decided by R1*: non-escaping frame memory is
proven with no premise (H-addr and the sealed `FrameReach` account), everything else under `DataRaceFree`.
*Revision 4:* across a call, Lemma P′ (§3.5) discharges an analysed callee by its sealed frame-reach summary with no
premise; `FrameIsolation` remains only for an import or an open callee, which is not an ordering premise (Q11 asks
whether R1 meant to waive it too). Both need the control account sealed over the interval, which is what made
`sj` unsound under Revision 3.

**G11** (spans must wrap as `eval` does). *Accepted; repaired in Revision 2* (`Span::Whole` past the end of a space).

**G12** (`must_stay` omits a fault). *Accepted; repaired in Revision 2* (output `Function(Faults)` keeps it).
R1 adds: a synchronising op always stays.

**G13** (Definition 14 is only "if"). *Accepted; repaired in Revision 2*.

**G14** (`W ∪ {⊤}` is `W`; `Stop::Unmapped`). *Accepted; repaired in Revision 2* (§1.5, §3.1).

## 8.4 Rulings given, and questions still open

Given (2026-12-22): R1 to R4 above. Revision 2's own asked rulings, renamed Q1 to Q6 so that R1 to R4 keep the
user's names: **Q1** where the index contract lives (B9): still asked, (a′) recommended. **Q2** (not used in the
text). **Q3** whether an unknown qualifier is read as plain under a premise: *closed by R1* (`DataRaceFree`).
**Q4** widened analyses (round, or judge by V4): still asked. **Q5** `Confined` for user operations with no cited
row (O3): still asked. **Q6** continuations of an unknown callee: *closed by R3*.

New questions this revision cannot settle from the rulings (the user asked to be asked):

- **Q7. An import with no `LibraryRow` at all.** *Revision 3's reading ("no row is `Ordinary`") is withdrawn:
  adversary B16 refutes it with `__sigsetjmp`.* Revision 4 (Rule R3 (d)) binds the continuation to a reviewed
  closed list per library (`ContinuationClosure`): an import bound to glibc and not on its returns-twice list is
  `Ordinary` by that row; bound to no closed library, open. What still needs the user: (a) that a reviewed closed
  list, gated by a script over the pinned glibc's exports, counts as R3's "cited row" (recommended; the literal
  alternative opens the account at every libc call and loses exact arity almost everywhere); (b) which libraries
  get a closed list in round 20 (recommended: glibc only; musl, bionic, msvcrt open until reviewed).
- **Q11. `FrameIsolation` across an import call.** R1 says non-escaping frame memory "stays proven with no
  premise". Lemma P′ achieves that for analysed callees; an import has no summary, and nothing but the ABI says it
  does not write `sp`-relative into its caller. Keep `Assumed{FrameIsolation}` there (recommended: sound, printed),
  or rule that the cited ABI row itself states it, making it `Stated` on the convention row?
- **Q8. C11 atomics on x86 under `DataRaceFree`.** The premise is false for a relaxed or acquire/release atomic
  compiled to a plain `mov`, so the refuter's `ack` is certified, printed as resting on `DataRaceFree`. The
  alternative, refusing every round trip through escaping memory with no DWARF on x86, loses every such round
  trip in stripped binaries. This revision follows R1's text (assume, print). Confirm.
- **Q9. (S) or pair-freeness.** A″ forbids any synchronising op between the anchors (sound, simple, `O(1)`);
  Lemma R would allow a release alone or an acquire alone. Take the stronger condition now?
- **Q10. The `sleigh-config` patches** for A32 `lda`/`stl` (and their exclusive forms) and x86 `mfence`/`lfence`/
  `sfence` change vendored SLEIGH in the fork, as #15 did for AArch64. Upstream to Ghidra as well?

**Also noticed** (not part of this task, not fixed): the debug-assertion panic at
`crates/r2engine/src/program/arity.rs:1042` ("A1 fails … Uncontained") on `touch`, `touch_or`, `lk4` **[RF]**,
whose release build prints `args: 0`: a release build that drops a check the debug build enforces is the
"silent cap" AGENTS.md calls a bug.

# 9. Delta for the round-20 builds

Read at `r20-d836` = 3033041de (four commits on 2ac5c47a6: 8a317542c, a475fc16d, b38b73ad7, 3033041de) and
`r20-opsem` = e273b419d (five on top of it: af1f964b1 D841, then four review commits to e273b419d), both local,
not on `origin/round-20` (b6068ff17). D841 is the row the ROADMAP names OPSEM.

## 9.1 `r20-d836` (r2source `confidence.rs`, Dylint `FACT_DEFAULT`)

What it has **[read]**: `Premise` with 8 variants and `Premises(u8)` (`assert!(Premise::ALL.len() <= u8::BITS)`);
`Confidence::and` = weaker basis and `premises.extend` (already the union R2 asks); `Fact<T> { pub value, pub
confidence }` with `Fact::with` over `Confidence::and`; `pub enum Known<T, R> { Held(Fact<T>), Unknown(R) }` with
`stated(value, basis: Basis)`, `assumed(value, basis, premise)`, `value()`, `granted(&Premises)`, `grade()`,
`mark()`, `assuming(premise: Premise)`; `pub enum Account<C> { Complete, Open(C) }`, `absent() -> Absence<&C>`,
`pub enum Absence<C> { Proven, Unknown(C) }`; `FACT_DEFAULT` on `Default` of the three types and on defaulting
`Option`/`Result` combinators; one Kani harness, `grade_is_monotone_as_a_fact_weakens`. No `map`, `and_then`,
`zip`, `meet`, connectives or `Evidence` on `Known` yet.

Must change:

1. **Premises.** Add `Premise::DataRaceFree` (spelled `data-race-free`; R1) and `Premise::TypedSource` (spelled
   `typed-source`; R4, minted by round 21's solver only). `Premises(u8)` becomes `Premises(u16)`; the assertion
   reads `u16::BITS`; `serde` form unchanged (a sorted list of names).
2. **Combinators under R2.** Add to `impl Known` exactly §1.5's set with law LU: `map`, `and_then`, `zip`, `meet`
   (`T: Eq`, conflict to `R::conflict()`), `assuming(Premise)`; on `Known<bool, R>`: strict `and`, `or`, `not`,
   and `and_seq`, `or_seq` (§1.8). **No** strong-Kleene short circuit, no `better`, no `or_assume`, no `or_else`.
   `Reason: Clone + Eq` with `conflict`, `unsourced`, `combine` (B1).
3. **Keep `assuming(premise: Premise)`** as built (Revision 2's `Granted` is retired); add no `Grants` beyond a
   read policy (`granted(&Premises)` stays the reading gate).
4. **The gaps the refutation found in the built type** (§1.4 G1 to G3): `Known::stated` takes `Evidenced` (no
   `Basis::Convention`); `Held<T>` with private fields replaces `Held(Fact<T>)` (G2); `Account` opaque, `Complete`
   only via `sealed(Owner)` (B4), `ProvenAbsent(())` minted only by `absent` on a sealed account.
5. **`FACT_DEFAULT` (e)** (B3): fire on a derived or written `Default` of any type reaching `Known`, `Account` or
   `Absence` through `Option`, `Vec`, `BTreeMap`, tuples, arrays; ui test on a `ProofClauses`-shaped struct.
6. **Kani**: port the six harnesses of §8.2 (B10) next to `grade_is_monotone_as_a_fact_weakens`, over 13 bases and
   `Premises(kani::any::<u16>())`.
7. **ROADMAP D836 row**: record R2 (union), the two premises, and that the Kleene connectives are strict.
8. *Revision 4* (row D843). `Evidence` per Rule F (§1.7): `Evidence::of_classes(kind)`, one slot per
   `EvidenceClass`, `join` overwrites a slot, no `Vec` constructor; `refuted()` as a fact; the three Revision 4
   harnesses. `discovery.rs:774` `offer` (keeps "the stronger" `Confidence` by `Ord`) becomes a slot join.

## 9.2 `r20-opsem` (D841: `crates/r2ssa/src/op/semantics.rs`, 800 lines, and its consumers)

What it has **[read]**: one table over `SSAOp` in r2ssa (not in r2il as §3.2 proposes); `memory: Known<
MemoryEffect, UnplacedEffect>` with `MemoryEffect::{None, Cell(CellAccess), Block, Order(OrderEffect)}`;
`CellAccess { space, addr, width, read, write, discipline }` with `Discipline::{Plain, Linked(MemoryOrdering),
Conditional { ordering }, Guarded { guard, ordering }, Atomic(&AtomicOp)}`; `OrderEffect::{Fence(MemoryOrdering),
ClearExclusive, Indivisible}`; `Load`/`Store` map to `Discipline::Plain` (`r2il::R2ILOp::Load { dst, space, addr
}` has no ordering field); `keeps_memory` = `cell.is_plain() && !cell.write.happens()`; `ControlEffect::{Falls,
Transfer(OpTransfer), Switch, Return, Trap}` with `CallOther` and `Unimplemented` mapped to `Falls`;
`structured.rs` records no access for `MemoryEffect::Order` ("an order or no effect has no cell"), and
`private_objects.rs` reads no discipline or ordering, so a fence between a load and its store-back is invisible to
the round trip **[read]**, as the D836 binary shows on `acqrel_rt` **[R3]**.

Must change:

1. **r2il first (R1).** Add `ordering: AccessOrdering` to `R2ILOp::{Load, Store, LoadGuarded, StoreGuarded}` and
   their `SSAOp` mirrors, `AccessOrdering::{Plain, Acquire, Release, SeqCst}` (and `Exclusive(MemoryOrdering)` for
   the linked pair, replacing `Discipline::Linked`/`Conditional`'s bare ordering); bump the IL serialization
   version. In r2sleigh-lift, read AArch64 `LoadAcquire`/`LoadAcquirePC`/`StoreRelease` by the instruction rule
   (§3.3, Revision 4: every load or store of the instruction, not the adjacent op; `disasm/mod.rs:3201` today
   emits a `Fence`), bind `SetExclusiveMonitors` to every access of a pair (`ldxp`/`ldaxp`/`stxp`/`stlxp`), and lower `DataMemoryBarrier`/`DataSynchronizationBarrier`/
   `InstructionSynchronizationBarrier` to `Fence { SeqCst }`. The A32 and x86 fence cases need the
   `sleigh-config` patches of Q10, and A32 `ldrex*` a monitor pcodeop (Revision 4); until they land those
   instructions stay on V5′'s reviewed list as known gaps, read `Synchronises`. This is row D842 (on D841).
2. **The table's columns.** `CellAccess` gains `ordering: AccessOrdering`; `OpSemantics` gains `ordering:
   Ordering::{Plain, Synchronises, Compound}` derived in the exhaustive match (no wildcard), and
   `fn synchronises(&self) -> bool`. `Discipline::Atomic`, `Linked`, `Conditional`, `OrderEffect::*` are
   `Synchronises`; `Call`, `CallInd`, unlisted `CallOther`, `Unimplemented` are `Compound`.
3. **Consumers that must read it (R1: never elided, merged, forwarded across, or a round-trip write-back).**
   `semantic/private_objects.rs` (the round trip: A0″, (S), the A″ warrant), `semantic/structured.rs` (record
   `Order` effects as interval breakers, not as "no cell"), `reload.rs` and `function/rewrite.rs` (forwarding),
   `keeps_memory`/`is_pure` and dead-code removal (`must_stay` includes `synchronises()`), SCCP and the cut. Each
   gets a V2 row with each `AccessOrdering`.
4. **The certificate becomes a fact** with A″'s three warrants (`Stated` for a non-escaping slot with no call
   between; `{FrameIsolation}` with one; `{DataRaceFree}` ∪ … for escaping memory), so r2dec prints the premise.
   Tests: `acqrel_rt` keeps its store (red on the parent: certified at 3033041de **[R3]**); `plain_rt` renders the
   store elided with "rests on data-race-free"; a frame-slot round trip is unmarked.
5. **Control (R3).** `CallOther` with no cited `Transfers`/`Confined` row and `Unimplemented` are not `Falls`:
   give `ControlEffect` an `Unlisted` variant (or make `control` a `Known<ControlEffect, UnlistedControl>`), which
   opens the control account; `Return` stays `Return` and is a return only once Lemma RS certifies it. The account
   itself (`r2ssa/src/cfg/account.rs`, `r2abi::statement::unwind`, `Continuation` on `LibraryRow`) is a new row
   after D841, not D841's; D841 must only not *claim* `Falls` where control is unstated.
6. **ROADMAP D841 row**: name the ordering column and R1; move "S1's block access record, S2, S3" unchanged; add
   the control-account row as D841's successor and point D824 (round trips) at Theorem A″.

The table stays in r2ssa (D841's choice, §6.3 item 1) only if r2il's predicates are deleted in favour of it;
otherwise `R2ILOp::memory_accesses` remains a second owner of "where", which AGENTS.md rule 1 forbids. That choice
is D841's to state; this spec's §3.2 placement (r2il) is the cleaner owner because the ordering is an r2il field.

# Appendix A. Verification record

One host, 2026-12-20, times UTC: x86-64 Linux, `nproc` 64, rustc 1.100.0, cargo-kani 0.67.0, ast-grep 0.51.3,
gcc 13.3.0, clang 18.1.3, radare2 6.2.3. No file of the repository or of any worktree was edited: `git show`,
`git archive`, `git diff`, `git status`, `git log`, `git merge-base` and file reads only. One thing outside `/tmp`
and this document's own files was created: the build cache's entry for 10870009a (`tools/bincache.sh 10870009a ci
sleigh,oracles`). That tool builds in the host's shared slot `slots/sbase`, which it checks out at the commit asked
for under its own lock; another cache build has moved the slot on since.

## A.1 Trees and binaries

| Tree | Commit | Used for |
|---|---|---|
| audited | feecca05a, `/home/aviuser/r2sleigh-survey/audit-wt` | every line number, the census, every **[read]** |
| round-20 when started | 639a241e3 | citations, reruns |
| round-20 when finished | 10870009a | citations, reruns |
| D836 as built | a475fc16d, `git archive` into `/tmp/d836-snap` | **[B]** and **[X]**, compiled as a path dependency |
| D836 when finished | 3033041de | read; `crates/r2source` and `crates/r2il` byte-identical to a475fc16d |
| the table draft | `r20-opsem`, uncommitted, read at 10:43 and 10:53 | §6.3, **[read]** only |

Ancestry by `git merge-base`: 2ac5c47a6 is an ancestor of all of them; feecca05a and 639a241e3 fork at
06db12249; a475fc16d is 2ac5c47a6 and two commits. By `git diff --quiet`, `crates/r2il` and
`crates/r2sleigh-lift` are byte-identical at a475fc16d, feecca05a, 639a241e3 and 10870009a; `crates/r2source`
differs between a475fc16d and the other three by D836 alone (263 lines). `Cargo.lock` pins `sleigh-config` 1.0.1
in all four.

Binaries, all from `/home/aviuser/r2sleigh-survey/bincache/`: `feecca05a…-ci-sleigh/r2s`,
`639a241e3…-ci-sleigh+oracles/r2s`, `10870009a…-ci-sleigh+oracles/r2s`. No binary of a475fc16d or of the draft was
built or run.

## A.2 The prototypes

| Prototype | What it is | Result on the final sources (11:14) |
|---|---|---|
| `/tmp/known-proto` | the algebra of Part 1 on a mirror of `Confidence`: `known.rs`, `account.rs`, `span.rs`; the laws by enumeration in `laws.rs` | 25 passed, 0 failed |
| `/tmp/known-built` | the same questions asked of the type as built (a475fc16d) | 6 passed, 0 failed |
| `/tmp/opsem-proto` | the table of §3.3 as one exhaustive match over the real `R2ILOp`; `conformance.rs` against the real `r2il::eval`; `derived.rs` against the real predicates | 3 passed, 0 failed |

The prototype of Part 1 stores a held fact as a value and a `Warrant` (the type of §1.4's delta), not as the built
`Fact<T>`; `known-built` is what ties the two together: the mirror's `and` and `cmp` equal the built ones on all
3328² pairs, and the built `grade()` and `mark()` are monotone on all 91 × 6561 = 597,051 comparable pairs.
The three reproductions of G1, G2 and G3 are tests of `known-built` that pass, which is the defect.

`conformance.rs` draws 400,000 random steps (operation shape, operands, machine state), runs `r2il::eval`, and
checks the step against the row: every byte that changed is in a listed write or the row is unlisted; a write
marked `Always` happened; the monitor moved as the row says; control went where the row allows; only the named
output changed. `derived.rs` builds one operation of each of 93 shapes and compares every predicate `opcode.rs`
has with its reading of the row (§3.2).

## A.3 Kani

`cargo kani --harness <name>` once per harness, twelve at a time, one run on the final source (the copy it ran on
is `diff -r`-identical to `/tmp/known-proto/src`). 22 of 22 `VERIFICATION:- SUCCESSFUL`, every exit status 0.

| Harness | Proves | Seconds |
|---|---|---|
| `confidence_and_is_a_meet_semilattice_with_a_top` | Lemma 1 | 2 |
| `the_total_order_is_a_linear_extension_of_the_evidence_order` | Lemma 2 | 27 |
| `the_total_order_is_the_lexicographic_order_of_an_injective_key` | Lemma 2, that `cmp` is total | 39 |
| `only_the_bare_convention_is_no_warrant_and_and_keeps_it_out` | Lemma 3 | 3 |
| `standing_and_every_view_are_monotone_in_the_claim_order` | Lemma 4 | 5 |
| `and_then_is_associative_and_the_withheld_unit_would_be_its_identity` | LM1, N1 | 12 |
| `and_then_never_rests_on_less_than_its_receiver` | LM2, LD1 | 3 |
| `zip_is_associative_and_is_what_and_then_derives` | LA1, LA2 | 9 |
| `meet_is_the_greatest_lower_bound_and_a_semilattice` | LG1, LG2 | 11 |
| `weakening_only_ever_weakens` | LW1 | 5 |
| `a_default_is_never_a_statement` | LD1 | 4 |
| `map_zip_and_then_and_meet_are_monotone` | Mono | 17 |
| `better_is_the_lesser_under_a_key_that_tells_warrants_apart` | §1.7, `better` is a total order's choice | 641 |
| `a_slot_merge_is_idempotent_and_commutative_with_a_bottom_and_a_top` | §1.7, one slot | 252 |
| `evidence_merge_is_associative` | §1.7, over a 4-valued `T` | 1100 |
| `evidence_merge_is_idempotent_and_commutative_and_join_is_merge` | §1.7 | 1644 |
| `a_new_source_never_lowers_a_statement_and_a_contradiction_is_never_a_value` | Lemma 5 | 258 |
| `kleene_conjunction_is_sound_and_as_decided_as_it_can_be` | §1.8 | 88 |
| `an_absent_key_is_proven_absent_only_where_it_is` | Theorems 3 and 4 | 1 |
| `an_account_meet_is_complete_only_where_both_are` | Lemma 6 | 2 |
| `a_run_span_holds_every_element_in_a_32_bit_space` | Lemma 7 | 20 |
| `a_run_span_holds_every_element_in_a_64_bit_space` | Lemma 7 | 42 |

What did not finish, before these: three harnesses that asked the solver for a law of a symbolic order directly
(`evidence_is_a_semilattice_so_arrival_order_cannot_show`, stopped at 2700 s;
`a_slot_merge_is_a_semilattice_with_a_bottom_and_a_top`, 2400 s; `better_is_the_greater_of_a_total_order`, 2000 s).
They were replaced by the pairwise and key harnesses above, which prove the same statements by a different
route: a function that returns the lesser of two values under an injective key is the minimum of a total order.
The key's faithfulness to `Premises`' own order (bit reversal against "the first premise only one of them names")
was also checked outside Kani on all 65,536 pairs of premise sets, with no disagreement.

## A.4 Seeded faults

The algebra, six faults, each killed (`/tmp/opsem-notes/final/algebra_mutants.txt`, baseline 25 passed):

| Fault | Killed by |
|---|---|
| `better` compares by `Confidence::cmp` alone, ignoring standing | `better_is_the_minimum_of_a_rank_on_every_pair_of_warrants`, `kleene_connectives_are_sound_and_never_lower_the_standing` |
| `Warrant::and` keeps only the left premises | four tests, among them `map_zip_and_then_and_meet_are_monotone` |
| `meet` of two different values keeps the left one | `meet_is_the_greatest_lower_bound_and_a_semilattice` |
| a clash of statements reads as the assumed value | `a_contradiction_is_never_read_as_a_value_and_stays_one` |
| a descending span is one element short | `a_run_span_holds_every_element_and_is_exact_where_the_direction_is_known` |
| forgetting a record keeps the account complete | `an_absent_key_is_proven_absent_only_where_it_is_and_forgetting_proves_nothing` |

The table, ten faults selected by `OPSEM_MUTANT`, each killed (rerun at 11:05 after `derived.rs` last changed;
`/tmp/opsem-notes/final/mut2/`; with no fault, 3 passed):

| Fault | Killed by |
|---|---|
| 1: a compare-exchange always writes | conformance |
| 2: a conditional store always writes | conformance |
| 3: a guarded load always reads | conformance |
| 4: a scan or compare lists no read of its destination | conformance and the derived predicates |
| 6: a store lists one byte | conformance and the derived predicates |
| 7: `ClearExclusive` leaves the monitor | the conditional-store test |
| 8: `LoadLinked` leaves the monitor | the conditional-store test |
| 9: `CallOther` is a value row | conformance and the derived predicates |
| 10: a compare lists no read of its source | conformance and the derived predicates |
| 11: a run of unknown direction is read as ascending | conformance |

## A.5 Reproductions

`r2s -q -c '<command> @ sym.<function>' <fixture>`, the whole output and the exit status saved, 45 outputs
(`/tmp/opsem-notes/head/`). `/tmp/opsem-notes/final/rerun.sh <binary> <directory>` reruns them and compares bytes:
45 of 45 identical on each of the three binaries of A.1. Two of the 45 are no finding (`sy.so` has no symbol `f`;
exit status 1 on all three). Fixtures: `A` = `/home/aviuser/r2sleigh-survey/audit-r2ssa-confident`, `V` =
`/home/aviuser/r2sleigh-survey/verify-confident` (the audit's), `N` = `/tmp/opsem-notes` (this document's; x86-64
by `gcc -shared -nostdlib`, the RISC-V and ARM ones by the Debian cross compilers).

| Fixture, function | Code | Rendered or stated | True |
|---|---|---|---|
| `A/h.so` `h` | `mov g5,%rbx; call f5; mov %rbx,g5`, `f5` stores 7 to `g5` | `f5(); return r2sleigh_residual_u64(1);` | the store back restores `g5` |
| `A/h.so` `q` | load `g5`; store 9 through `arg0`; store back | the store of 9 and a residual return | `arg0` may be `&g5` |
| `A/r.so` `r`, `r2` | load `g4`; `rep stosb` over it (`r2`: through `arg0`); store back | the fill loop and `return r2sleigh_carrier_u32(0);`, no store back | the store back restores `g4` |
| `A/c7.so` `c7` | `rep stosb` over the caller's slot of `g`, then read it | `tmp = (uint64_t)g; return tmp;` | 0 |
| `A/c9.so` `c9` | `set(&g)` writes 42, then read it | `tmp = (uint64_t)g; return tmp;` | 42 |
| `A/c8.so` `c8` | the same through an import | residuals only | (a correct refusal; the control case) |
| `V/bt.so` `clr`, `clr2` | `movb $0,(%rdi); rep stosb` / `rep stosb` alone | `clr(r2sleigh_word_u8* arg0, …)` / `clr2(r2sleigh_word_u64 arg0, …)` | both write through `arg0` |
| `N/em/vs.so` `vn`, `vp`, `vs`, `vr` | §2.5's table | `vn`, `vp`: elided; `vs`: kept; `vr`: elided | `vr` must keep it: `fxsave` wrote `g` |
| `N/em/v.so` `v`, `vg` | store 1, `fxsave` over it, load | the load is kept, re-read after the residual | (right; the control case for `vr`) |
| `N/em/w.so` `u0`, `u1`, `u2`; `w0`, `w1`, `w2` | a callee that stores, block-fills or `fxsave`s through `arg0`; callers that read the slot after | `w0(r2sleigh_word_u8* arg0)`, `w1(r2sleigh_word_u64 arg0)`, `w2()` with "at least 0 args"; every caller re-reads | `w1` and `w2` write through `arg0` |
| `N/x/rd.so` `f`, `g` | `mov %rdi,%rax; rdtscp; ret` / `…; mov %rsi,%rcx; rdtscp; mov %rcx,%rax; ret` | `return …(arg0);` / `return …(arg1);` | the counter's low half / `IA32_TSC_AUX` |
| `N/x/tw.so` `w3`, `u3`, `w4`, `u4` | `xbegin 1f; xend; ret; 1: movb $0,40(%rdi); ret` and a twin that stores to `g` | `w3`: 10 bytes, one block, `args: 0`; `u3` renders `w3();` | the handler at `1:` is in no function |
| `N/x/tx.so` `t`, `u` | `xbegin 1f; mov $1,%eax; xabort $0; mov $2,%eax; ret; 1: mov $3,%eax; ret` | `return r2sleigh_carrier_u32(2);` | 3 (`N/x/txmain` run on this host prints `t=3 u=1`) |
| `N/rv/ec.so` `f` | `li a7,172; ecall; ret` | `afi`: `args: 0`, result `EntryInput`; `pdil`: `CALLOTHER(ecall)` | a system call: reads `a7`, writes `a0` |
| `N/arm/gs.so` `rt`, `fwd` | `ldr r3,[r0]; cmp r1,#0; strne r3,[r0]` | `pdil`: the store back is `STORE_GUARDED … if …`; `afi`: `rt(r2sleigh_word_u32* arg0, r2sleigh_word_u32 arg1)`. The certificate's trace line was seen once on the audited binary and is not among the 45; `pdd` refuses ARM 32-bit | (right in value; a may-write certified as a write, §3.6) |
| `N/vol/vol.so` `ack`, `ackp`, `same` | gcc `-O2`: `volatile` `status = status;`, `*reg = *reg;` | the store back elided in both | both accesses are observable |
| `N/vol/volg.so` the same, `-g` | DWARF types both `DW_TAG_volatile_type` | `void ack(void) { return; }`, `void ackp(uint64_t* reg) { return; }` | the same, and the qualifier is stated |

`txmain` needs a processor with RTM enabled; on one without, `xbegin` faults or always aborts and `u` returns 3.

## A.6 Counts and scripts

- **Citations.** `cites2.py`, `cites3.py`: 42 distinct `file.rs:line` citations. 32 name one file each and read
  the same in the audited tree, at 639a241e3 and at 10870009a. 10 name a file name that two or three crates have;
  in every candidate file but one the line reads the same at all three commits. The one is
  `crates/r2ssa/src/address.rs:782`, the audit's label for S6.
- **User operations.** `final/userops.py` over `sleigh-config` 1.0.1, following `@include`: x86-64, 1756 declared
  (`define pcodeop`), 138 used in statement position, 134 only there, 1606 only with a named output, 997 of the
  definitions in `avx512.sinc`; x86 1653 and 129; AArch64 623, 145 and 131; ARM (v8, little-endian) 328, 98 and 97;
  RISC-V (lp64d) 33 and 19; MIPS (64-bit, little-endian) 136, 28 and 27.
- **Producers.** `final/producers.py`: outside test code, no crate builds any of `CpuId`, `New`, `Cast`, `Extract`,
  `Insert`, `SegmentOp`, `Multiequal`, `Indirect`, `PtrSub`, `Nop` as an `R2ILOp` (audited tree and 639a241e3; a
  syntax scan, so a constructor reached through a macro would be missed, and none was found by reading).
- **The lint census** (§4.3). ast-grep rules `sg/{wild,pat,iflet,exh}.yml` over the audited tree, test code
  excluded by path and `cfg(test)`. Syntactic and approximate: a type alias or a re-export under another name is
  not seen. 32 exhaustive matches over an operation outside tests, 19 of them outside the owner files, none of
  type `bool`.

## A.7 Not run

- Nothing was compiled against r2ssa, r2types, r2engine or r2dec. Every statement about them is **[read]**, **[R]**
  on a built binary, or **[P]**.
- The table draft of §6.3 was read, not built, and no fixture was run on it.
- V2, V3 and V4 (§2.5) are designs. The three lints (§4.3) are specified, not written; their census is syntactic.
- The harnesses were not run at sixteen premise bits (O1), nor in the faster form of O14.
- The census, `userops.py` and `producers.py` were not rerun at 10870009a. The crates and the Sleigh files the last
  two read are byte-identical there; the census counts r2ssa files of which three changed.
- Dolan and Mycroft (POPL 2017) and Cousot and Cousot (POPL 1977, 1979) were not re-read (§5).

## A.8 Where the files are

`/tmp` does not outlive the host's next cleanup, so a copy is in
`/home/aviuser/r2sleigh-survey/formal-evidence-opsem-proto/` (2 MB, 353 files, no build directories): read
`/tmp/X` in this document as that directory's `X`, for `known-proto`, `known-built`, `opsem-proto`,
`known-kani6/out` (the 22 Kani logs and `SUMMARY.txt`) and `opsem-notes` (fixtures with their sources, the 45
saved outputs, the three reruns, the scripts, the ast-grep rules, the two readings of the draft). To rebuild:

```sh
mkdir -p /tmp/d836-snap
git -C /home/aviuser/code/r2sleigh archive a475fc16d Cargo.toml Cargo.lock crates | tar -x -C /tmp/d836-snap
cp -r /home/aviuser/r2sleigh-survey/formal-evidence-opsem-proto/{known-proto,known-built,opsem-proto} /tmp/
(cd /tmp/known-proto && cargo test --release)     # 25 passed
(cd /tmp/known-built && cargo test --release)     # 6 passed
(cd /tmp/opsem-proto && cargo test --release)     # 3 passed; OPSEM_MUTANT=1,2,3,4,6..11 each fails
(cd /tmp/known-proto && xargs -P 12 -I{} cargo kani --harness {} < harnesses.txt)
```

---

## A.9 Revision 3 records (2026-12-22)

All under `/home/aviuser/r2sleigh-survey/formal-evidence-opsem-r3/`.

| What | File | Result |
|---|---|---|
| R2 model and Kani harnesses (4 bases, `Premises(u16)`, `bool`, three-source `Evidence`) | `known-r2/src/lib.rs` | `kani.out.txt`: `Complete - 6 successfully verified harnesses, 0 failures, 6 total` (one is `should_panic`, N8) |
| Seeded fault: an assumed-tier join that skips an unknown source | `kani.seeded-lenient.out.txt` | `1 of 350 failed`, `VERIFICATION:- FAILED`: caught |
| Enumeration of the strict connectives, the meet, the tiered join, the lookup gate | `u2.py`, `u2.out.txt` | `FAILURES 0`; the short-circuit variant 10464 violations (required); the join 0 violations over 1290408 weakenings of consistent sources |
| The same join with an unknown assumed source skipped | `u2_lenient.py`, `u2_lenient.out.txt` | 62208 violations: why the tier is strict |
| `acqrel_rt` (`ldar; stlr` round trip), `plain_rt` (`ldr; str`), AArch64 | `fx/rt.s`, `fx/rt.so`, `fx/rt.acqrel_rt.txt`, `fx/rt.plain_rt.txt` | at 10870009a: `LOAD; FENCE(Acquire); FENCE(Release); STORE`, certified "stores back what … read"; at 3033041de (D836): 3 certificate lines, the same |

Not run in Revision 3: anything on a build of `r20-opsem` (no binary exists in `bincache`); the A32 and x86 lift
patches; the control account; V2 to V5. The Kani model is reduced (4 bases, not 13); the port to
`confidence.rs` is §9.1 item 6.

# Appendix B. The Kani harnesses

`/tmp/known-proto/src/proofs.rs` as run for A.3, whole. It is written against the prototype's names: `Known::with(v,
w)` builds a held fact from a value and a `Warrant` (§1.4's delta), `Warrant::of` is the one gate that refuses the
bare convention, `Premises(u8)` is the mirror of the built set, and `Why` stands for a reason type with
`Reason::conflict()` greatest. Porting it to `crates/r2source/src/confidence.rs` is a renaming once P0's deltas
exist; until `Warrant` exists, `any_warrant()` is `any_confidence()` under
`kani::assume(c != (Convention, ∅))`. `#[kani::unwind(10)]` bounds `Premises::cmp`, which walks at most eight
premises.

```rust
//! Kani harnesses for the core combinators: the same laws as `laws.rs`, over every basis, every
//! premise set and every `u8` value, symbolically.

use crate::account::{Absence, Account, BitIndex, Lookup};
use crate::confidence::{Basis, Confidence, Premise, Premises};
use crate::known::{Evidence, Known, Reason, Slot, Standing, Warrant};
use crate::span::{Count, Direction, Span, element_at, run_span};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Why {
    NoEvidence,
    Budget,
    Conflict,
}

impl Reason for Why {
    fn conflict() -> Self {
        Self::Conflict
    }
}

type K = Known<u8, Why>;

fn any_basis() -> Basis {
    let index: usize = kani::any();
    kani::assume(index < Basis::ALL.len());
    Basis::ALL[index]
}

fn any_premise() -> Premise {
    let index: usize = kani::any();
    kani::assume(index < Premise::ALL.len());
    Premise::ALL[index]
}

fn any_confidence() -> Confidence {
    Confidence { basis: any_basis(), premises: Premises(kani::any()) }
}

fn any_warrant() -> Warrant {
    let warrant = Warrant::of(any_confidence());
    kani::assume(warrant.is_some());
    warrant.unwrap()
}

fn any_why() -> Why {
    match kani::any::<u8>() % 3 {
        0 => Why::NoEvidence,
        1 => Why::Budget,
        _ => Why::Conflict,
    }
}

fn any_known() -> K {
    if kani::any() { K::with(kani::any(), any_warrant()) } else { K::Unknown(any_why()) }
}

#[kani::proof]
fn confidence_and_is_a_meet_semilattice_with_a_top() {
    let (a, b, c) = (any_confidence(), any_confidence(), any_confidence());
    assert!(a.and(&a) == a);
    assert!(a.and(&b) == b.and(&a));
    assert!(a.and(&b).and(&c) == a.and(&b.and(&c)));
    assert!(a.and(&Confidence::of(Basis::Stated)) == a);
    let meet = a.and(&b);
    assert!(meet.no_stronger_than(&a) && meet.no_stronger_than(&b));
    if c.no_stronger_than(&a) && c.no_stronger_than(&b) {
        assert!(c.no_stronger_than(&meet));
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn the_total_order_is_a_linear_extension_of_the_evidence_order() {
    let (a, b) = (any_confidence(), any_confidence());
    if a.no_stronger_than(&b) {
        assert!(b <= a);
    }
}

#[kani::proof]
fn only_the_bare_convention_is_no_warrant_and_and_keeps_it_out() {
    let confidence = any_confidence();
    match Warrant::of(confidence) {
        Some(warrant) => assert!(warrant.confidence() == confidence),
        None => assert!(confidence == Confidence::of(Basis::Convention)),
    }
    let (a, b) = (any_warrant(), any_warrant());
    let both = a.and(b);
    assert!(both.confidence() == a.confidence().and(&b.confidence()));
    assert!(both.confidence() != Confidence::of(Basis::Convention));
    // Stated exactly when both are.
    assert!((both.standing() == Standing::Stated) == (a.standing() == Standing::Stated && b.standing() == Standing::Stated));
}

#[kani::proof]
fn standing_and_every_view_are_monotone_in_the_claim_order() {
    let (a, b) = (any_known(), any_known());
    if a.claims_no_more_than(&b) {
        assert!(a.standing() <= b.standing());
        let grants = Premises(kani::any());
        let seen = a.granted(&grants);
        assert!(seen.is_none() || seen == b.granted(&grants));
        assert!(a.value().is_none() || a.value() == b.value());
    }
}

/// `assuming` and the forgetting map only move down: the row's "grade() monotone under
/// Stated -> Assumed -> Unknown".
#[kani::proof]
fn weakening_only_ever_weakens() {
    let known = any_known();
    let weaker = known.clone().assuming(any_premise());
    assert!(weaker.claims_no_more_than(&known));
    assert!(weaker.standing() <= known.standing());
    assert!(weaker.standing() != Standing::Stated);
    assert!(weaker.value().is_none());
    let forgotten = K::Unknown(any_why());
    assert!(forgotten.claims_no_more_than(&weaker) && forgotten.claims_no_more_than(&known));
}

#[kani::proof]
fn map_zip_and_then_and_meet_are_monotone() {
    let (a, b, c) = (any_known(), any_known(), any_known());
    let (f0, f1) = (any_known(), any_known());
    let step = |value: u8| if value == 0 { f0.clone() } else { f1.clone() };
    kani::assume(a.claims_no_more_than(&b));
    assert!(a.clone().map(|v| v ^ 1).claims_no_more_than(&b.clone().map(|v| v ^ 1)));
    assert!(a.clone().and_then(step).claims_no_more_than(&b.clone().and_then(step)));
    assert!(a.clone().zip(c.clone()).claims_no_more_than(&b.clone().zip(c.clone())));
    assert!(c.clone().zip(a.clone()).claims_no_more_than(&c.clone().zip(b.clone())));
    assert!(a.clone().meet(c.clone()).claims_no_more_than(&b.clone().meet(c.clone())));
    let premise = any_premise();
    assert!(a.clone().assuming(premise).claims_no_more_than(&b.clone().assuming(premise)));
}

#[kani::proof]
fn meet_is_the_greatest_lower_bound_and_a_semilattice() {
    let (a, b, c) = (any_known(), any_known(), any_known());
    assert!(a.clone().meet(a.clone()) == a);
    let meet = a.clone().meet(b.clone());
    assert!(meet == b.clone().meet(a.clone()));
    assert!(meet.claims_no_more_than(&a) && meet.claims_no_more_than(&b));
    assert!(a.clone().meet(b.clone()).meet(c.clone()) == a.clone().meet(b.clone().meet(c.clone())));
    if c.claims_no_more_than(&a) && c.claims_no_more_than(&b) {
        assert!(c.claims_no_more_than(&meet));
    }
}

#[kani::proof]
fn zip_is_associative_and_is_what_and_then_derives() {
    let (a, b, c) = (any_known(), any_known(), any_known());
    let derived = a.clone().and_then(|left| b.clone().map(|right| (left, right)));
    assert!(a.clone().zip(b.clone()) == derived);
    let left = a.clone().zip(b.clone()).zip(c.clone()).map(|((x, y), z)| (x, y, z));
    let right = a.clone().zip(b.clone().zip(c.clone())).map(|(x, (y, z))| (x, y, z));
    assert!(left == right);
}

#[kani::proof]
fn and_then_is_associative_and_the_withheld_unit_would_be_its_identity() {
    let a = any_known();
    let (f0, f1, g0, g1) = (any_known(), any_known(), any_known(), any_known());
    let f = |value: u8| if value == 0 { f0.clone() } else { f1.clone() };
    let g = |value: u8| if value == 0 { g0.clone() } else { g1.clone() };
    assert!(a.clone().and_then(f).and_then(g) == a.clone().and_then(|v| f(v).and_then(g)));
    // The unit the API withholds: a statement on the strongest basis.
    let unit = |value: u8| K::with(value, Warrant::of(Confidence::of(Basis::Stated)).unwrap());
    assert!(a.clone().and_then(unit) == a);
    let value: u8 = kani::any();
    assert!(unit(value).and_then(f) == f(value));
}

/// `Confidence`'s order is the lexicographic order of a key that tells confidences apart: by
/// basis, then by how many premises, then by the first premise only one of them names. So it is total.
#[kani::proof]
#[kani::unwind(10)]
fn the_total_order_is_the_lexicographic_order_of_an_injective_key() {
    let (a, b) = (any_confidence(), any_confidence());
    let key = |c: Confidence| (c.basis, c.premises.0.count_ones(), std::cmp::Reverse(c.premises.0.reverse_bits()));
    assert!(a.cmp(&b) == key(a).cmp(&key(b)));
    assert!((key(a) == key(b)) == (a == b));
}

/// What makes a slot a semilattice: `better` is the lesser under a key that tells warrants apart,
/// the minimum of a total order, so it is idempotent, commutative, associative and one of its arguments.
#[kani::proof]
#[kani::unwind(10)]
fn better_is_the_lesser_under_a_key_that_tells_warrants_apart() {
    let (a, b) = (any_warrant(), any_warrant());
    let key = |warrant: Warrant| (std::cmp::Reverse(warrant.standing()), warrant.confidence());
    assert!((key(a) == key(b)) == (a == b));
    let best = a.better(b);
    assert!(best == a || best == b);
    assert!(key(best) <= key(a) && key(best) <= key(b));
    assert!(best == b.better(a));
    // A statement is better than any assumption.
    if a.standing() == Standing::Stated && b.standing() == Standing::Assumed {
        assert!(best == a);
    }
}

fn any_slot() -> Slot<u8> {
    match kani::any::<u8>() % 3 {
        0 => Slot::Empty,
        1 => Slot::One(kani::any(), any_warrant()),
        _ => Slot::Clash,
    }
}

/// One slot of `Evidence`, on every pair: idempotent and commutative, `Empty` its identity and
/// `Clash` absorbing. Associativity is `evidence_merge_is_associative`, over both slots at once.
#[kani::proof]
#[kani::unwind(10)]
fn a_slot_merge_is_idempotent_and_commutative_with_a_bottom_and_a_top() {
    let (a, b) = (any_slot(), any_slot());
    assert!(a.clone().merge(a.clone()) == a);
    assert!(a.clone().merge(b.clone()) == b.clone().merge(a.clone()));
    assert!(a.clone().merge(Slot::Empty) == a);
    assert!(Slot::Empty.merge(a.clone()) == a);
    assert!(a.clone().merge(Slot::Clash) == Slot::Clash);
}

#[kani::proof]
#[kani::unwind(10)]
fn evidence_merge_is_idempotent_and_commutative_and_join_is_merge() {
    let (a, b) = (any_known(), any_known());
    let of = |source: &K| Evidence::none(Why::NoEvidence).join(source.clone());
    assert!(of(&a).merge(of(&a)) == of(&a));
    assert!(of(&a).merge(of(&b)) == of(&b).merge(of(&a)));
    assert!(of(&a).join(b.clone()) == of(&a).merge(of(&b)));
}

/// Associativity over four values: `merge` only compares values, and four realise every way
/// three of them can be equal or differ.
#[kani::proof]
#[kani::unwind(10)]
fn evidence_merge_is_associative() {
    let small = || {
        let known = any_known();
        kani::assume(known.granted(&Premises(u8::MAX)).is_none_or(|value| *value < 4));
        known
    };
    let (a, b, c) = (small(), small(), small());
    let of = |source: &K| Evidence::none(Why::NoEvidence).join(source.clone());
    assert!(of(&a).merge(of(&b)).merge(of(&c)) == of(&a).merge(of(&b).merge(of(&c))));
}

#[kani::proof]
#[kani::unwind(10)]
fn a_new_source_never_lowers_a_statement_and_a_contradiction_is_never_a_value() {
    let (a, b, c) = (any_known(), any_known(), any_known());
    let two = Evidence::none(Why::NoEvidence).join(a.clone()).join(b.clone());
    let three = two.clone().join(c.clone());
    if two.contradicted() {
        assert!(three.contradicted());
    }
    let later = three.clone().known();
    if three.contradicted() {
        assert!(later == K::Unknown(Why::Conflict));
    } else if let K::Stated { value, basis } = two.known() {
        match later {
            K::Stated { value: kept, basis: on } => assert!(kept == value && on <= basis),
            K::Assumed { .. } | K::Unknown(_) => panic!("a statement was lost"),
        }
    } else if c.standing() != Standing::Stated {
        // No statement from sources that state nothing.
        assert!(later.standing() != Standing::Stated);
    }
}

#[kani::proof]
fn a_default_is_never_a_statement() {
    let known = any_known();
    let defaulted = known.clone().or_assume(kani::any(), any_premise());
    assert!(defaulted.value() == known.value());
    assert!(defaulted.standing() != Standing::Unknown);
    assert!((defaulted.standing() == Standing::Stated) == (known.standing() == Standing::Stated));
}

#[kani::proof]
#[kani::unwind(10)]
fn kleene_conjunction_is_sound_and_as_decided_as_it_can_be() {
    let any_bool = || -> Known<bool, Why> {
        if kani::any() { Known::with(kani::any(), any_warrant()) } else { Known::Unknown(any_why()) }
    };
    let (a, b) = (any_bool(), any_bool());
    let all = Premises(u8::MAX);
    let (va, vb) = (a.granted(&all).copied(), b.granted(&all).copied());
    let and = a.clone().and(b.clone());
    let or = a.clone().or(b.clone());
    let (x, y): (bool, bool) = (kani::any(), kani::any());
    if va.is_none_or(|v| v == x) && vb.is_none_or(|v| v == y) {
        assert!(and.granted(&all).is_none_or(|v| *v == (x && y)));
        assert!(or.granted(&all).is_none_or(|v| *v == (x || y)));
    }
    assert!((and.granted(&all) == Some(&false)) == (va == Some(false) || vb == Some(false)));
    assert!((and.granted(&all) == Some(&true)) == (va == Some(true) && vb == Some(true)));
    // A statement comes only from statements.
    if and.standing() == Standing::Stated {
        assert!(a.standing() == Standing::Stated || b.standing() == Standing::Stated);
    }
}

#[kani::proof]
fn an_absent_key_is_proven_absent_only_where_it_is() {
    let index = BitIndex { held: kani::any(), complete: kani::any() };
    let truth: u8 = kani::any();
    let key: u8 = kani::any();
    kani::assume(key < 8);
    kani::assume(index.accounts_for(truth));
    if index.lookup(key) == Lookup::Absent(Account::<u8>::Complete.absent()) {
        assert!(truth & (1 << key) == 0);
    }
    // Forgetting keeps the invariant, proves nothing about the key, and moves no other answer.
    let forgotten = index.forget(key);
    assert!(forgotten.accounts_for(truth));
    assert!(forgotten.lookup(key) == Lookup::Absent(Absence::Unknown(key)));
    let other: u8 = kani::any();
    kani::assume(other < 8 && other != key);
    assert!(forgotten.lookup(other) == index.lookup(other));
}

#[kani::proof]
fn an_account_meet_is_complete_only_where_both_are() {
    let any_account = || -> Account<u8> { if kani::any() { Account::Complete } else { Account::Open(kani::any()) } };
    let (a, b, c) = (any_account(), any_account(), any_account());
    assert!(a.clone().and(b.clone()) == b.clone().and(a.clone()));
    assert!(a.clone().and(a.clone()) == a);
    assert!(a.clone().and(b.clone()).and(c.clone()) == a.clone().and(b.clone().and(c.clone())));
    assert!((a.clone().and(b.clone()) == Account::Complete) == (a == Account::Complete && b == Account::Complete));
}

fn span_holds(pointer_bytes: u32) {
    let base: u64 = kani::any();
    let count: u64 = kani::any();
    let index: u64 = kani::any();
    let descending: bool = kani::any();
    let knows: bool = kani::any();
    kani::assume(index < count);
    let space = 1u128 << (8 * pointer_bytes);
    kani::assume(u128::from(base) < space);
    let direction = match (knows, descending) {
        (false, _) => Direction::Unknown,
        (true, false) => Direction::Ascending,
        (true, true) => Direction::Descending,
    };
    for element in [1u32, 2, 4, 8] {
        let at = element_at(base, element, index, descending, pointer_bytes);
        let wraps = at + u128::from(element) > space;
        for bound in [Count::Exactly(count), Count::AtMost(count)] {
            match run_span(base, element, bound, direction, pointer_bytes) {
                Span::Empty => panic!("a run with an element is not empty"),
                Span::Whole => {}
                span @ Span::Range { lo, hi } => {
                    assert!(lo < hi && hi <= space);
                    assert!(!wraps && span.covers(at, u128::from(element)));
                }
            }
        }
    }
}

#[kani::proof]
fn a_run_span_holds_every_element_in_a_64_bit_space() {
    span_holds(8);
}

#[kani::proof]
fn a_run_span_holds_every_element_in_a_32_bit_space() {
    span_holds(4);
}

/// No laundering: what `and_then` concludes rests on no less than what selected it; and a
/// default leaves every held fact exactly as it is.
#[kani::proof]
fn and_then_never_rests_on_less_than_its_receiver() {
    let a = any_known();
    let (f0, f1) = (any_known(), any_known());
    let then = a.clone().and_then(|value: u8| if value == 0 { f0.clone() } else { f1.clone() });
    if let (Some(before), Some(after)) = (a.warrant(), then.warrant()) {
        assert!(after.confidence().no_stronger_than(&before.confidence()));
    }
    assert!(then.standing() <= a.standing());
    let defaulted = a.clone().or_assume(kani::any(), any_premise());
    if a.standing() != Standing::Unknown {
        assert!(defaulted == a);
    }
}
```

## Rulings (2026-12-22, second set)

- Q1: the evidence-class types live in `r2ssa`.
- Q5: a user op with no cited row is unlisted (sound default); no precision buy-back this round.
- Q7a: a reviewed closed per-library list, completeness checked by script, counts as R3's cited r2abi row.
- Q7b: round 20 ships the glibc list only; other libraries open the account.
- Q11: calls to imports keep the printed `Assumed{FrameIsolation}` premise; no ABI row required.
