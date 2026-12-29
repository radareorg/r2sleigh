# ADR: a printed type is a declared type

Status: decided by the maintainer 2026-12-27 (ROADMAP D884, D885); "The name of a record" is D888. This ADR owns *when* r2s may print a C type.
[Typed spelling](adr-typed-spelling.md) owns how a printed type is read, cast and laid out in r2dec.

## Rule

r2s prints a type only where a declaration states it: debug information, the function's own declared prototype,
or a record of equal standing (a cited library row for the library function itself).

| Subject with no declaration | Printed |
|---|---|
| A scalar, `N` bits | `r2sleigh_unproven_uN` |
| A pointer to a record this function's own accesses lay out | `struct fcn_X_argK*` |
| Any other value the code accesses memory through | `r2sleigh_unproven_u8*` |
| A value in a float register, or read by float operations alone | `float` or `double`, its machine class |
| A result no return proves | `r2sleigh_result_uN` ([scratch result](adr-scratch-result.md)) |

- The subjects are parameters, locals, members, pointees and returns, in every view that spells one.
- The sign stays visible where the machine reads the value: as a cast at that use, or in a helper's name.
- A callee's declared slot never types the caller's variable. C converts `void*` to `FILE*`, and `char*` to
  `const char*`, with no cast, so the call does not state what the variable was declared.
  A parameter whose only evidence is such a slot is `r2sleigh_unproven_u64`: a cast may stand there, so the slot does
  not even make it a pointer. It is a pointer where the function, or a callee's own body, accesses memory through it.
- A pointer the code loads through is `r2sleigh_unproven_u8*` even where the source declared `T**`: the levels below
  the first are part of the pointee, which nothing states. D883 marks the spelling against a pointer of any depth
  (ruling 2026-12-27), so the DWARF gate no longer reports a missed level.
- A record belongs to one base pointer. A merge or a select joins no record. Not yet: until slice 3 the solve's
  record classes still join there, so a parameter can print a member that only another base is read at.
- A record tag claims that these offsets were accessed through this pointer, and nothing more.

Open decision: a float is the one type a machine class still prints. C has no spelling for "a value in a float register of
unknown type", and an integer carrier there would move the value to an integer register at every call. It is a
class and not a sign. 103 of 21,804 graded parameters in the measurement below print `double` wrongly.
With slice 1, 104 of 75,337 on all 192 stripped cells do, none newly: sqlite's `ctimestampFunc` (external) parameter 1
is an `int32_t`.

## The name of a record

C keeps tags and typedef names in two name spaces (C17 6.2.3). `typedef struct { ... } ctx;` declares `ctx` and no
`struct ctx`. `r2abi::AggregateName` says which of the two a declaration states, and `None` says it states neither.

| Declaration | Fact | Printed |
|---|---|---|
| `struct ctx { ... };`, under any typedef of it | `Tag("ctx")` | `struct ctx { ... };`, `struct ctx*` |
| `typedef struct { ... } ctx;` | `Typedef("ctx")` | `typedef struct { ... } ctx;`, `ctx*` |
| `struct { ... } object;` | `None` | no type; a record that holds one by value is not laid out |

- **Owner.** `r2image` reads it from DWARF, the only debug format it reads. The first typedef in entry order whose
  type is the untagged record names it. All typedefs outside a body are read before the first type is, so the order in
  which types are reached decides nothing. A second typedef of the record is the same type and prints as the first.
- **Contract.** The name travels typed: `Record::name`, `SourceAggregateLayout::name`, `CTypeLike::Struct` and `Union`,
  and r2dec's table of definitions. No layer spells it into a string and reads it back.
- **Order.** A typedef name is undeclared until its definition, even behind a pointer. `render::tags` places such a
  definition before every definition and prototype that names it, and drops definitions that need each other first,
  which only two units' records can.
- **Not laid out.** C cannot declare a typedef incomplete without a tag, so r2s prints
  `typedef struct r2sleigh_incomplete_ctx ctx;`. The prefix says the tag is r2s's.
- **Taken names.** Functions, objects, parameters and locals share the typedefs' name space. Where a function or an
  object the rendering names prints as the typedef's name (a static local `tab.0` prints as `tab_0`), the pointee is
  marked `r2sleigh_unproven_u8*` in a header, a member and a result, and a call whose prototype needs the name is
  refused. A parameter or a local that hides it from a type in its scope is renamed (`ctx* ctx_`).
- **Enums.** An enum still prints as its integer, so its name reaches no output.
- **C++.** A class has a tag. A derived class is refused, since the model has no base class: its pointer is `void*`.
  Its tag alone would not do: `Boxed<int>` is no C identifier, and a tag does not say its namespace.

## A type held incompletely

The interface's type graph has no place for some of what a declaration states. Printing the rest as the declared type
would be a false claim, so the node names what it lacks (`r2source::SourceTypeLoss`, D890):

| Loss | Set on | Example |
|---|---|---|
| `Volatile` | the pointer or array that reaches the object, or the member, local or global itself | `volatile int *status` |
| `Atomic` | the same places; an object that is also `volatile` names that alone, since a node names one loss | `_Atomic int *hits` |
| `FloatFormat` | a float that is neither 32 nor 64 bits wide: x87 and binary128 are both 128 bits | `long double wide` |

- `r2types::source_type_like` prints a type whose spelling reaches a loss by its width: `r2sleigh_unproven_u8*`,
  `r2sleigh_unproven_u32`. A loss behind a record's name is its member's own.
- The proof line names each result and parameter so printed: `declared, but not held whole: parameter 0 (volatile)`.
  `pddj` carries them in `verdict.unheld_types`.
- A global is refused with `DataObjectTypeRefusal::IncompleteSourceType`.
- `callback *` is held whole: `int32_t (**slot)(int32_t)`.
- One speller writes every C type, alone or around a name (`r2types::c_object_declaration`). It walks the type from the
  outside in, one level a step, so it ends on every type. Clang states the `const` of `const row` on the array and gcc
  on its element; both print on the element, where C17 6.7.3p9 puts it: `const int32_t (*p)[4]`.
- A pointer to a type the graph cannot place at all is still `void*`, as for a C++ class above.

`_Bool` is a kind of its own. C converts to it by `!= 0` over the whole operand, and the ABI states the low byte, so a
returned or passed value is cut to its byte first: `(_Bool)(uint8_t)rax_1`.

A formal whose own location list names it by `DW_OP_GNU_parameter_ref`, in any range, is `Arrival::Unpassed` (D735)
unless a register holds it at the entry: GCC removed it from the clone, so its declaration places nothing and the
clone's parameters print unproven.

## Why no operation proves a type

C lets a program cast at every use, and a compiler rewrites a value's operations without a cast in the source.
Each row below compiles that way, and is in `tests/fixtures/src/declared_types.c`, built by GCC 13.3 for both
architectures at O0 and O2.

| Machine operation | Claim it would make | Source that breaks it |
|---|---|---|
| `idiv`, `sdiv` | signed | `(unsigned)((int)u / 3)`, and `u8 / u8` after promotion |
| `sar`, `asr` | signed | `-(u >> 31)` |
| `shr`, `lsr` | unsigned | `s / 3`, `s < 0` |
| `jb`, `b.lo` | unsigned | `s >= 0 && s < 10`, a `switch` on an `int` |
| `jl`, `b.lt` | signed | `(u >> 1) < 100` |
| `movslq`, `sxtw` | signed | `a[(int)u]` |
| 64-bit `sar`, `idiv` | an integer | a by-value struct's second field; `union { int64_t i; void *p; }` |
| An argument of `strlen`, `feof` | `const char*`, `FILE*` | a `char*`, `uint8_t*` or `void*` variable |
| `testb $4, 4(%rdi)` | a byte member | `f->flags & 4` over a `uint32_t` |

## Measured

Machine readings against DWARF, gcc 13.3 at O0, O2 and O3, 67 stripped cells (agree with the source's sign,
disagree):

| Reading | Agree | Disagree |
|---|---|---|
| unsigned compare and branch | 3,770 | 230 |
| signed compare and branch | 3,636 | 96 |
| sign extension | 3,372 | 179 |
| zero extension | 3,656 | 916 |
| logical right shift | 752 | 220 |
| arithmetic right shift | 120 | 12 |
| unsigned divide | 48 | 5 |
| signed divide | 19 | 1 |

What each printing rule would cost on the same cells. The base has 21,804 correct and 54,158 silently wrong facts.
Every number in this table is an estimate.

| | State only declarations (chosen) | State direct full-width readings | State the most likely type |
|---|---|---|---|
| Correct facts lost | 20,669 | 11,950 | 10,048 |
| Wrong facts removed | 51,823 | 50,650 | 49,749 |
| Wrong facts left | 2,292 | 3,465 | 4,365 |

Slice 1 on all 192 cells against 32bfe0bfb's engine, one grader (D883 at any depth): 26,832 correct type facts become
marked, 72,180 silently wrong ones become marked, 1,272 stay silently wrong, and 0 facts are newly silent.
On the debug builds 0 facts are newly silent and no class's correct total falls. One parameter does fall to marked, in
two cells: sdb `json_get` (external) parameter 1 (x86-64 O2 and O3). r2s recovers 3 parameters where DWARF declares 2,
so the declaration is not applied, and the `const char*` it printed came from a callee's slot.

A binary with debug information keeps every declared type r2s applies. Where r2s does not apply a function's own
DWARF, slice 1 removes the guess that stood in for it. In up to 300 functions of each of 22 debug binaries, 27 headers
changed a definite type, and 4 of those only gained a `const`. `make` of `member_call_gcc_x64_O2g` declares `int n`
and went from `int32_t` to `r2sleigh_unproven_u32`; sdb O2 `rangstr_new` (external) lost `const char*`. The missing
application is older than slice 1: in the cases opened, the base printed `argN` names there too.

Of the 26,832, 130 (126 members, 4 parameters, in 17 cell-and-class entries) are gains over the committed DWARF
baseline that it never recorded, so recording slice 1's fall there takes 26,702.

A stripped program still prints `extern char name[]` for a data symbol whose type nothing states, such as `sink` in
`loop_exits_gcc_x64_O2`. That `char` is a claim this rule does not yet cover.

## Owner

`r2types::printed` is the only constructor of a printed type. `PrintedType` has private fields:

- `PrintedType::declared` takes a `Declaration`, and a `Declaration` is made only from an interface whose types are
  declared or from a declared aggregate's layout. A `Basis` alone does not make one: a callee slot's
  `Basis::Declared` states the callee, not the variable.
- `PrintedType::undeclared` takes any type the body suggests and drops every claim the table above does not allow.
- `PrintedType::own_record` and `of_body` take the record this parameter's own accesses laid out,
  except that until slice 3 a merge can still join it with another base's.

So a machine operation has no way to a definite sign or a scalar pointee. `crates/r2s/tests/declared_types.rs` checks
the same rule on every subject r2s prints for the fixtures, stripped and with their DWARF.

## What the text says of an unproven type

- The proof line's first clause names what no applied declaration states: "no applied declaration states the types of
  parameters 0 1 and 3 locals, and the source local count is unknown". It says "applied" because DWARF may declare a
  variable r2s did not match to the rendering, as in sdb's `Aindexof` (external) and `json_get` (external). The count
  of locals is D886's ([DWARF truth](adr-dwarf-truth.md), "A local's origin"). `pddj` carries the types as
  `verdict.unproven_types`.
- `verdict.marked` stays the count of residuals, which trap; an unproven type does not.
- Each unproven typedef in the prelude carries the reason as its comment.
- A result spelled `r2sleigh_result_uN` is not in the clause: the line's own result clause names its cause.

## Slices

| Slice | Content | Deletes |
|---|---|---|
| 1 (D884) | The printing rule for every subject; the solver still decides pointer class and records | `r2sleigh_word_uN`, `SignFact` (history), `IntegerDecl` (history), the sign fill of results |
| 2 (D885) | Callee slots leave the solve too; the sign passes go | `signedness.rs`, the signed half of `lattice.rs`, `pointee_with_loaded_signedness` |
| 3 (D885) | Records keyed by base pointer; no merge or select joins two | the solve's record classes |
| 4 (D885) | Pointers move to the one owner | the constraint solver |

