# Program-wide type identity (round 20): the chosen design

Status: design only. Nothing here is built or measured. The code anchors were read on origin/round-20
927619cb5 (`evidence.rs:581-604`, `parameter_types.rs:184-195`, `records.rs:38-60,118`, `lattice.rs:300-330`,
r2dec `render/tags.rs`, `render/calls.rs`). Inputs: designs A ("Tier S / Tier U") and B ("interface-first
union-find"), `formal-type-solver.md` §3.7 and §4.2, and `dwarf-debt/C1.md`.

## 0. Verdict

**A's Tier S is the base, with one repair. B's union-find over call edges is rejected.** From B we keep its
C1-A lattice rule, its refusal list, its deterministic component budget, its representative key, its typed
dense ids, its tag closure per unit and its full-corpus silent gate.

Each break below was checked by reasoning over the code anchors. None was run.

| Shape | A (Tier S as written) | B (TE union-find) | Chosen |
|---|---|---|---|
| **Unrelated structs, same first member.** `g(struct A *a){return a->x;}` and `h(struct B *b){return b->y;}`, no common flow | **Breaks.** S1 merges every pair of structurally equal records in the program, so both records are `{0:u32}` and get one tag. With 15k pumasim functions, every record that reads only one leading int collapses into one mega-tag. A coincidence is not evidence. | Holds, because no edge joins them | Holds: records share a class only through a flow edge (§2) |
| **Same first member, joined through a cast.** bash `list_length((GENERIC_LIST *)w)` with `WORD_LIST`, `REDIRECT`, `PROCESS` | Holds: no merge unless the layouts are equal | **Breaks.** TE ("no cast at a prototyped call") is false for this idiom, and the binary cannot show it. Equal spans with different kinds only mark the member Unknown and the class survives, so every list type becomes one struct holding all their fields. The callee header gains the callers' fields. | Holds: fields flow only from callee to caller (§2) |
| **`void*` container / allocator.** Every caller dereferences the result of `xmalloc` or `ht_get` with its own layout | Holds | **Breaks on stripped binaries.** The typed-root rule is reachability over undirected equalities, so `(xmalloc, Result)` is typed through any caller. Every heap type then unifies: G12 is lost, and the class conflicts or becomes a mega-struct. | Holds: a formal or result with no laid-out record is not a node |
| **Escaping or address-taken callee** (mujs `Math_*` registered through a pointer; a callback that is also called directly) | Holds | Holds, but its seen callers' fields reach the escaping callee's declaration | Holds: an edge states one call's equality and needs no `ClosedWorld` (ruling 2 untouched), and the callee never gains fields |
| **Recursive data and recursive functions.** `g(m){ if (m) g(m->next); }` | Claims that S1 handles recursion coinductively. But `records.rs` lays out `None` for a recursive class, so there is nothing to handle until D645 (round 23) | **Breaks ownership.** Congruence through the self-call closes `next` into a cycle, which is a second owner of D645's recursive records | Identity never creates a cycle (Lemma 2 below). Recursive records stay D645's. |
| **Downcast X18** | Spreads `rhs` only into callers that flow to the downcasting function, the same as Round 21 schemes | Spreads `rhs` into every unit that declares the base type, including sibling callees | Same as A, Assumed under TR, open as O13 |

Of B's design issues, two stand. **C1 does not need identity** and lands first, on its own. **The cost** of
spelling one name across units is a component-wide solve. A's D1 (merging contradicts the Round 21 solver) and
D2 (P_param) stand as well: Tier U and B's TE premise are out of scope until P_param is ruled on.

## 1. Lattice (principles bar 1)

**Domain.**
- A **record variable** `RecordVar = (entry, RecordName)` names one laid-out `InferredRecord` of one solved
  function.
- The node set is dense, `RecordVarId` over an `IdVec` (D11).
- The node set holds only records that `class_records` lays out. These are never nodes: a refused record
  (`RecordRefusal::OneWidth`, `NoMember`), a recursive class (`None`), and an empty record. Making them nodes is
  how A's and B's `void*` sinks would join everything.

**Layout.**
- A layout is `BTreeMap<offset, (width, kind, pointee: Option<RecordVarId>)>`.
- `kind` is the member's solved evidence. A pointer member with no laid-out pointee has `pointee = None`.

**Fact.** A partition of the nodes into program types. The order is refinement:
- bottom is the finest partition, every record its own type (today's per-function tags);
- the answer is the least partition that closes the accepted edges (§2) under congruence.

**Unknown.** A value whose solved record is refused, or bounded by two classes that are not equal, has no class.
It spells `r2sleigh_unproven_u8*` (ruling 1) where the value is a proven pointer, and the existing lattice
otherwise.

**Prerequisite (C1-A, B §1).** An unproven callee slot (D610, for example `PointeeWidths`) bounds only a width:
it is top of that width, never `Int{N,Unsigned}`. This is the `evidence.rs:596-604` and
`parameter_types.rs:186` reading. Without it, J's class is a conflict before identity ever sees it.

## 2. Constraints (what may create identity)

Names never create a constraint. Structural equality alone never creates one either: it is the **check**, and
flow is the **generator**. This is the repair to A's S1.

**E1, callee view (directional).** Take a direct call where all of these hold:
- r2ssa's `SourceCallBoundaryFact` proves the arguments;
- the slot k is below the proven fixed arity, the certificate's `relation.is_identity()` holds, the offset is
  0 and the value has full pointer width.

Then the actual's record has the formal's fields met into it. Round 20 already does this, as D801's callee
declared bound, the meet in `lattice.rs::meet_structs`. The fields flow from callee to caller only (§3.7: "p
sees q's fields, q does not see p's").

Two more rules:
- The callee's record never changes.
- The same applies to a call result, from `out` to the caller's value, under the same conditions.

**Accepting an edge.** The pair (actual record, formal record) is an edge of the identity graph. It is accepted
iff the two records are bisimilar after E1's meet: same offsets, widths and kinds, with pointees bisimilar in
turn.

| Case | Outcome |
|---|---|
| J only passed, own ⊆ formal | Union = formal: accepted, one class |
| `f(p){ g(p); h(p); }` with equal g and h layouts | f's record equals both: g, h and f join (siblings through their caller) |
| Caller's own fields exceed the formal's | Not bisimilar: no identity. The caller keeps its record, which already holds the formal's fields. |

**E2, congruence.** When an accepted edge joins r and q, each pointer member present in both joins its two
pointees. They are bisimilar by construction.

**E3, declared tags.** A record whose slot DWARF, `SourceTypeGraph` or r2abi states as a non-`void`, non-`char`
aggregate names its class. A class holding two different declared tags refuses back to singletons. This is
computed on the closure, never while merging.

**Refused, so no edge (each with a recorded reason):**
- variadic slots and slots past the proven arity;
- indirect calls, including callbacks;
- tail transfers without a certified boundary (L10);
- unproven callee slots;
- stated `void*` and `char*` slots;
- a non-zero offset (`&J->f`, base+k), which is D820's "contains-at-k";
- a width mismatch;
- overlapping members of unequal span: refused, never a union.

**Not refused.** Escaping or address-taken callees. One edge states one call's equality; ruling 2 is untouched.

**Premise.** Every accepted edge is `Assumed` under TR of both ends, which is §3.7's premise for any record
spelling. A tag names a **layout class among flow-connected records**, not "the source type". Source-type
identity is P_param (A's D2) and needs its own ruling.

## 3. Transfer and driver (principles bar 2 and 3)

There is no per-op transfer. Identity reads solved records, not ops, and the op-level work stays in the existing
solver (D841's table). The pass has two parts.

1. **Bisimulation partition P.** Hopcroft partition refinement over the nodes, a greatest fixpoint.
   - Start from blocks keyed by the (offset, width, kind, pointee is None) signature, then split on each
     member's pointee block.
   - Termination: every round raises the block count, and there are at most N blocks. The worklist states this
     where it is written. There is no cap and no partial result.
2. **Closure.** Union-find over the accepted edges. An edge (r, q) is accepted iff P(r) = P(q). Each union pushes
   its E2 pointee pairs.
   - Termination: each union lowers the class count, so there are at most N−1 unions, each pushing at most its
     member count.

**Lemma 1 (order independence).** The accepted edge set depends only on P, and P is the unique coarsest
bisimulation. The result is the least equivalence that holds those edges and is closed under E2, which is
unique. Visit order is therefore irrelevant.

**Lemma 2 (no invented cycle).** Laid-out records form a DAG through `pointee`, because recursive classes are
`None`. Bisimilar DAG nodes have equal finite unfoldings, and a node's unfolding strictly contains its pointee's.
So no node is P-equal to a descendant, and the quotient stays acyclic. Recursive types arrive only with D645's
records, which the same algorithm reads unchanged.

**Representative.** Chosen after the solve, as the minimum over the class of B's total key:
1. a declared tag;
2. else the lowest `(entry, slot)` parameter root, spelled `fcn_<entry>_arg<slot>` as today;
3. else the lowest result root;
4. else the lowest `(entry, At(addr, k))`.

It never depends on a union-find root.

## 4. Output `Known<T,R>` (principles bar 4)

| Fact | Known | Unknown |
|---|---|---|
| Parameter or result pointee | `ProgramTypeId`: `Stated` when E3 names it; otherwise `Assumed{TR}` (Round 21: TypedSource/TR) | Refused record, or bounded by two non-bisimilar classes: `r2sleigh_unproven_u8*`, with the refusal `TypeIdentity::{Refused, Conflict, Budget}` in `pddj` |
| Member | As per-function today: kind from the function's own witness or from E1's meet; a pointer member's pointee is a `ProgramTypeId` | Kind conflict: `r2sleigh_unproven_uW` |
| Unit tags | Every `ProgramTypeId` reachable from the signature, locals, callee declarations and members is defined once, and forward-declared behind a pointer | A known recovered pointee is never `void*` (C1's second half) |

## 5. Owner, contracts, query

**r2types.**
- Recovered struct identity stops being a string. `StructShape.name` for a recovered record becomes a typed
  `RecordVar`. Today the tag is a `String` minted by `records.rs::tags()` and compared by `lattice.rs::agreed()`,
  which breaks Non-negotiable 4.
- New `r2types::identity::refine(&[RecordSummary]) -> TypeIdentity { classes: IdVec<ProgramTypeId, TypeDef>,
  of: IdVec<RecordVarId, Option<ProgramTypeId>> }`.

**r2engine.**
- Query `type_identity(component)`. The component is the connected set of record variables under candidate
  edges, explored through `DirectSites` and the reference index.
- The query is keyed by the component's minimum `RecordVar`, so any start finds the same key.
- It lives only in the query database.
- Local typing reads callee `RecordVar`s, never program classes, so there is no query cycle (B §0.4).

**Budget (from B).** A component larger than `B_identity` record variables is `Unknown(Budget)` as a whole, and
every member keeps its per-function tag. Exploration counts at most `B_identity + 1` nodes, so the predicate
does not depend on order. No time budget.

**Projection.**
- `SourceOwnedFunctionFacts` holds `Arc<TypeIdentity>` and the ids its unit uses.
- `CalleeDeclaration` carries the closure of the ids its signature names.
- r2dec spells only `ProgramTypeId` → (name, definition).

**Deleted when it lands:**
- `records.rs::tags()`, which moves to the representative;
- `lattice.rs::agreed()`'s recovered-name branch;
- `render/tags.rs::of_parts`'s callee voting (`declarable`, `unit_kinds`) and `void_pointer` for recovered tags;
- `render/calls.rs::analysed_pointer`, `untagged_pointer` and `pointee_spelling` for recovered tags.

D332's opaque mangled `this` stays.

**Composes with Round 21.** This is a naming quotient over solved records, and it adds no field or kind. At D821
it reads D820's records unchanged. Round 21 must not carry its own cross-function tag naming.

## 6. Complexity (principles bar 5)

**Asymptotic.**
- P is O(F log N), for N laid-out records and F members.
- The closure is O((E + F)·α(N)).
- Unit tag closure is O(M log M).
- Exploration costs Σ prep+type over the component's functions. Callees are already solved for D801. Callers
  and siblings are new.

**Practical: unmeasured, and this is the risk.** For mujs, `js_State` likely spans most of the program. A cold
`pdd` then types a whole component. PR 2 measures component sizes and cold `pdd` on 0pack `0x58e3d0`, pumasim
`0x23fdf0`, vim `0x1d52a0`, bash and mujs before `B_identity` is set. The limit is D822's 1.05×.

**If it cannot meet 1.05×,** the alternative is canonical structural names: local, with no component, but they
bring back the coincidental merge of §0 row 1. That needs a ruling, not a quiet switch.

## 7. Tests, red first

1. **C1-A (r2types, inline).** A value handed to a certified struct-pointer slot and to an unproven slot gets the
   pointer. Handed only to the unproven slot, it gets `unproven`. D801's
   `a_callee_s_unstated_words_bound_nothing` still holds.
2. **Across functions (r2engine, `native.rs` style).** `g` and `h` have equal layouts `{0:u32, 8:ptr}`, and
   `f(p){g(p);h(p);}`. All three units spell one tag, defined in each unit. `pdd f; pdd g` is byte-identical to
   `pdd g; pdd f`.
3. **Same first member, unrelated (negative).** `g` reads A's `{0:u32}` and `h` reads B's `{0:u32}`, with no
   common flow. They spell two tags.
4. **GENERIC_LIST (negative).** Two callers with different records beyond `list_length`'s `{0:ptr}` stay two
   types, and `list_length`'s unit declares only `{0:ptr}`.
5. **Conflict.** `f` passes p to `g` (`0:u32`) and to `h` (`0:u64`, overlapping). f's p is
   `r2sleigh_unproven_u8*` with `TypeIdentity::Conflict`, and neither g's nor h's tag gains a member.
6. **Allocator.** Two callers dereference `xmalloc`'s result with different layouts and stay two types. A
   `free`-like slot, a variadic slot and an indirect call form no edge.
7. **Recursion.** Self-recursive `g(m){g(m->next);}` produces no recursive tag (Lemma 2; D645 owns cycles).
8. **Properties (proptest or Kani).**
   - The partition is invariant under permutations of nodes and edges.
   - Two records share a class only if a path of accepted edges joins them.
   - The quotient is acyclic on DAG input.
   - The budget predicate is order-free.
9. **Gates.**
   - DWARF-Truth: the 19 C1 cells are not silent;
   - the **full** corpus under `--silent-gate` with no newly silent fact (B §0.2, because X18 can spread);
   - Source-Gold;
   - census, each moved line judged;
   - equivalence on x86-64 and aarch64;
   - release `pdd` timing.

## 8. ROADMAP row

| D862 | r2types `identity` (new), `records.rs`, `lattice.rs` (typed `RecordVar` in place of tag strings); r2engine `type_identity` query; r2dec `render/tags.rs`, `render/calls.rs` spell only | One recovered record type per flow-connected layout class across the program (`doc/adr-type-inference.md`; `type-identity.md`). Nodes are laid-out `InferredRecord`s; refused, recursive and empty records are never nodes. A call edge (certified boundary, identity relation, offset 0, slot below proven fixed arity; results likewise) moves the formal's fields into the actual only, and joins the two records iff they are then bisimilar; congruence joins their pointees; two declared tags refuse the class. Hopcroft partition plus union-find closure: order-free, never a cycle (D645 owns recursive records), representative by the least declared tag, then parameter, result, access root. A value bounded by two unequal classes, and a component over `B_identity`, is `r2sleigh_unproven_u8*` with a `TypeIdentity` refusal. A known recovered pointee is never `void *`. Callees never gain callers' fields; no TE/P_param premise (Tier U needs its own ruling). Deletes `records.rs::tags`, `agreed()`'s recovered branch, `tags.rs` callee voting and `void_pointer`, `calls.rs` `analysed_pointer`/`untagged_pointer` for recovered tags. Needs the C1 row (unproven slot bounds a width, never `Int`) first | tests 2-8 of `type-identity.md` red on round-20; DWARF-Truth full corpus `--silent-gate` 0 newly silent; C1's 19 cells not silent; Source-Gold; census judged; equivalence x86-64/aarch64; release `pdd` on 0pack/pumasim within D822's 1.05x | open; round 20 (waits behind stop-the-line) |

## 9. Open questions for a ruling

- **Q1. P_param / TE.** Should a formal's declared pointee be assumed to be the actual's type? That is Tier U,
  with one `js_State`. It reopens G5, G6 and G12 in Round 21. It is not part of this row.
- **Q2. Naming semantics.** Confirm that a recovered tag names a layout class among flow-connected records, not
  a source type. If the measurement fails 1.05×, may names become canonical structural names, accepting
  coincidental sharing?
- **Q3. Unverified: `meet_structs` and overlapping members.** `lattice.rs::meet_structs` keys fields by offset
  only, so `0:u64` met with `4:u32` may keep both members. That would make an impossible layout, which E1
  relies on to refuse. PR 2 writes this test first.
