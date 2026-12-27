# ADR: a printed type is a declared type

Status: decided by the maintainer 2026-12-27 (ROADMAP D884, D885). This ADR owns *when* r2s may print a C type.
[Typed spelling](adr-typed-spelling.md) owns how a printed type is read, cast and laid out in r2dec.

## Rule

r2s prints a type only where a declaration states it: debug information, the function's own declared prototype,
or a record of equal standing (a cited library row for the library function itself).

| Subject with no declaration | Printed |
|---|---|
| A scalar, `N` bits | `r2sleigh_unproven_uN` |
| A pointer to a record this function's own accesses lay out | `struct fcn_X_argK*` |
| Any other pointer | `r2sleigh_unproven_u8*` |
| A value in a float register, or read by float operations alone | `float` or `double`, its machine class |
| A result no return proves | `r2sleigh_result_uN` ([scratch result](adr-scratch-result.md)) |

- The subjects are parameters, locals, members, pointees and returns, in every view that spells one.
- The sign stays visible where the machine reads the value: as a cast at that use, or in a helper's name.
- A callee's declared slot never types the caller's variable. C converts `void*` to `FILE*`, and `char*` to
  `const char*`, with no cast, so the call does not state what the variable was declared.
- A record belongs to one base pointer. A merge or a select joins no record.
- A record tag claims that these offsets were accessed through this pointer, and nothing more.

A float is the one type a machine class still prints. C has no spelling for "a value in a float register of
unknown type", and an integer carrier there would move the value to an integer register at every call. It is a
class and not a sign. 103 of 21,804 graded parameters in the measurement below print `double` wrongly.

## Why no operation proves a type

C lets a program cast at every use, and a compiler rewrites a value's operations without a cast in the source.
Each row below compiles that way; the fixtures are `tests/fixtures/declared_types/`.

| Machine operation | Claim it would make | Source that breaks it | File |
|---|---|---|---|
| `idiv`, `sdiv` | signed | `(unsigned)((int)u / 3)`, and `u8 / u8` after promotion | `ops.c`, `prem.c` |
| `sar`, `asr` | signed | `-(u >> 31)` | `ops.c` |
| `shr`, `lsr` | unsigned | `s / 3`, `s < 0` | `ops.c` |
| `jb`, `b.lo` | unsigned | `s >= 0 && s < 10`, a `switch` on an `int` | `ops.c`, `prem.c` |
| `jl`, `b.lt` | signed | `(u >> 1) < 100` | `ops.c` |
| `movslq`, `sxtw` | signed | `a[(int)u]` | `prem.c` |
| 64-bit `sar`, `idiv` | an integer | a by-value struct's second field; `union { int64_t i; void *p; }` | `slots.c` |
| An argument of `strlen`, `feof` | `const char*`, `FILE*` | a `char*`, `uint8_t*` or `void*` variable | `slots.c` |
| `testb $4, 4(%rdi)` | a byte member | `f->flags & 4` over a `uint32_t` | `slots.c` |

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

A binary with debug information keeps its declared types.

## Owner

`r2types::printed` is the only constructor of a printed type. `PrintedType` has private fields:

- `PrintedType::declared` takes a `Declaration`, and a `Declaration` is made only from an interface whose types are
  declared or from a declared aggregate's layout. A `Basis` alone does not make one: a callee slot's
  `Basis::Declared` states the callee, not the variable.
- `PrintedType::undeclared` takes any type the body suggests and drops every claim the table above does not allow.
- `PrintedType::own_record` takes a record this function laid out.

So a machine operation has no way to a definite sign or a scalar pointee. `scripts/declared_types.py` checks the
same rule on the rendered output of the stripped fixtures.

## Slices

| Slice | Content | Deletes |
|---|---|---|
| 1 (D884) | The printing rule for every subject; the solver still decides pointer class and records | `r2sleigh_word_uN`, `SignFact` (history), `IntegerDecl` (history), the sign fill of results |
| 2 (D885) | Callee slots leave the caller's evidence; the sign passes go | `signedness.rs`, the signed half of `lattice.rs`, `pointee_with_loaded_signedness` |
| 3 (D885) | Records keyed by base pointer; no merge or select joins two | the solve's record classes |
| 4 (D885) | Pointers move to the one owner | the constraint solver |

