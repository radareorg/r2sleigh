# ADR: the result side of the call boundary

Status: built in slices, each in its "as built" section; "Decided, pending the maintainer" 1 to 5 await the maintainer (D280) (ROADMAP P7; D206's ruling; rows D310 to D313; the design S15, S16, S24, S25, S26, S30, S31a, S31b and S36 build). It amends doc/adr-call-boundary.md "The callee's boundary" and the as-built sections listed under "Amendments". Read at origin/s10-win64 `d8487d42d`, with an independent design review folded in.

## Problem

Seven slices change the result seam, and no section states the design they share:

| Slice | Rows | What it changes on the result side |
|---|---|---|
| S15 | D218, D219 | which vector lanes a variadic import reads at one call; forwarding through a caller whose result is read |
| S16 | D212, W46 | per-lane pass-through at a call; call-site minting for two carriers; rv_O2 `avg`'s XMM0 double |
| S36 | none yet | false voids: x87 `st0`/`st1` hold no lane; `c_f3_chain_c` reads XMM1 after a `void` extern |
| S24 | D74, gap G1, gap G19 | `SourceAbove::Zero` and `Sign` producers; the `COPY:8` constant; the silent `void` |
| S26 | D166, gap G3, gap G4 | an import whose row states no result; declaration-against-body disputes |
| S30 | D205 | void from declared callback slots |
| S31 (split into S31a and S31b) | gap G9, gap G10 | the one-seal decision; `CalleeEntry` (history) cost; dead `SiteBoundary.written` |

The code at `d8487d42d` shows why one design is needed:

- Three places decide presence. r2ssa `recover_interface` decides the open result (`recover_interface.rs:1572-1800`). r2engine `fates::decide` (`fates.rs:353-432`) decides the closed one at each seal, and r2ssa re-applies it (`:1786-1800`). r2types decides the `Written` or `EntryInput` cause. `CallBoundary` holds evidence and no decision.
- A forwarding cycle is cut by the database. The answer is `Hold::Transient` and depends on which member was asked first (`fates.rs:77-79, 282-291`).
- Recovery holds three lanes: the integer, float and second registers. The convention states six on SysV (RAX, RDX, XMM0, XMM1, ST0, ST1) and six on AAPCS64 (X0, X1, Q0 to Q3). The closed world's `held` leaves x87 out of the lanes that must be dead (`fates.rs:265-267`), and `ResultLanes::of` drops lanes past `OTHERS = 4` without a refusal (`site_boundary.rs:64-87`).
- `void_soundness.py` names 16 x87 header false voids in `known.json`. It grades headers only. The S36 triage (166 builds of 22 programs) counts 799 extern false voids at head and 1,199 at base; 12 are new since #355 (`c_cld_chain_*`).
- The extern voids have one cause: r2ssa `convention_call_boundary` (`semantic/boundaries.rs:858`) states a call's result only in the integer slot. A read of XMM0, XMM1 or ST0 after a call with no contract leaves `results` empty, and r2dec spells `void`.
- Two computations state what a callee does to its entry registers: `preserved_call_carriers` (history) from the prepared SSA (`semantic/shared.rs:775`) and `EntrySummary` (history) from a raw-lift pass (`fates.rs:545-573`). S16's draft adds a third, `EntrySummary::passes` (history).
- Five computations state what a call reads: `uncertified_call_reads` (history) (`function/mod.rs:3015`), `save_area::read_only_by` (`save_area.rs:297`), `CallEffect.takes` (`fates.rs:689-758`), slot promotion's `CallArguments::of` (`slot_promotion.rs:356-412`) and `unproven_calls_reached` (history) (`recover_interface.rs:2225-2277`). Three walks state frame escape: `FrameReach`, slot promotion's `Reach` (where D217 lived) and `stack_protector::escapes`.
- `fates.rs:422` decides `Void` for a function nothing calls. No call executes it, so no fact decides its result.
- `SourceAbove` has one producer value, `Undefined` (`contracts.rs:508`, `lanes.rs:690`).
- r2engine `function_type` drops a signature whose result is `Unknown` (`declared/mod.rs:382`). 0pack has 1,222 `declaration-disagrees` sites and pumasim 690.
- `SourceLoaderRole` (history) had a reader in `recover_interface` and no producer: `native.rs:2142` always passed `None`. S22 deleted it (D238).
- `SiteBoundary.written` has no reader and is computed at every `Unknown` site (`site_boundary.rs:137, 911-933`).
- Cost: pumasim `0x3b6b20` `aa; pdd` went from 64.378 G to 66.400 G instructions (+3.1%) over the stack. No profile splits the 66.40 G. `Walked` is `Retention::Newest` (`analysis.rs:125`), so each `CalleeEntry` (history) lifts its callee again.

## Decision

The result side has four parts, each with one owner:

1. The lane set: r2engine `ConventionModel.results`, one record per convention.
2. Two per-lane facts, both stated by r2ssa: supply (what a callee leaves in a lane) and demand (what a caller does with it after a call).
3. One decision per callee and world, held by r2engine `CallBoundary` and solved per strongly connected component. r2types projects it, and the seal applies it.
4. Default-deny constructors. A lane no constructor proves is `Unproven`.

### 1. The lane set

`ConventionModel.results` is the one list of result lanes. It joins the cspec's `<output>` with the cited `SpecOverride::Results` rows. Every reader takes its lanes from it: r2ssa recovery, `site_boundary`, call-site minting, r2engine `fates`, the r2types projection. `ResultLanes::of` and `fates::held_lanes` become reads of this list, indexed by dense `LaneId`.

```rust
pub struct ResultLane {                 // r2source, extends today's ResultLane
    pub storage: CanonicalStorageId,
    pub class: SlotClass,               // Integer or Float
    pub extension: Extension,
    pub stated_by: LaneSource,          // Specification or Override
    pub entry: LaneEntry,               // what the lane holds at entry, by the convention
    pub follows: Option<LaneId>,        // holds a result only beside this lane
}
pub enum LaneEntry {
    Input,       // an argument location: its entry bytes are the caller's argument
    Scratch,     // no argument location: its entry bytes define nothing (scratch-result case 1)
    Empty,       // x87: the stack is empty at entry (SysV 3.2.1)
}
pub struct ResultLaneSet {
    pub lanes: IdVec<LaneId, ResultLane>, // at most LANES = 7, else refused
    pub complete: Option<&'static str>,   // the citation that states the set complete
}
```

| Convention | Lanes, in `LaneId` order | `entry` | `follows` | Complete by |
|---|---|---|---|---|
| SysV x86-64 | RAX, XMM0, RDX, XMM1, ST0, ST1 | RAX Scratch; XMM0, RDX, XMM1 Input; ST0, ST1 Empty | RDX after RAX; XMM1 after XMM0; ST1 after ST0 | psABI 1.0, 3.2.3 "Returning of Values" |
| Microsoft x64 | RAX, XMM0 | RAX Scratch; XMM0 Input | none | Microsoft x64 "Return values" |
| AAPCS64, Apple arm64 | X0, Q0, X1, Q1, Q2, Q3 | all Input | X1 after X0; Q1 after Q0, Q2 after Q1, Q3 after Q2 | AAPCS64 6.9 "Result return" |

Rules:

- `entry` is the convention's default. A body that reads a `Scratch` lane's entry value treats that lane as `Input` for itself. A variadic SysV body reads AL, so its RAX is `Input`, and it is never `void` from case 1 (D200's gate, CI shape `sum_args`). This is today's `entry_defines_nothing`, stated per lane.
- `follows` is cited. The psABI fills INTEGER eightbytes from RAX then RDX, SSE eightbytes from XMM0 then XMM1, and COMPLEX_X87 from ST0 then ST1. AAPCS64 returns an HFA in consecutive registers from v0. A lane whose `follows` lane decides `None` holds no result. This generalizes D213's `integer_undefined`, which exempts RDX beside an undefined RAX.
- A lane set above `LANES` is refused by name: Go's ABIInternal returns in 9 integer and 15 float registers. A refused set makes every result of that convention `Unproven`.
- The set is an upper bound only where `complete` cites one. A convention with `complete: None` never decides `Void` or `None` on any lane. This moves only ungraded conventions (i386, RISC-V, AAPCS32, Go). S36 measures it on the census.
- AArch64 x8 is `SlotClass::HiddenReturn` on the input side. It is no result lane: AAPCS64 does not require x8 back.
- A vector result wider than its lane (`__m256` (external) in YMM0) has no lane. A declaration that states one is `Unproven(Unplaced)`.
- The lift writes x87 results as registers: `FLD` assigns `ST0` (`ia.sinc:5860-5865`), and `fpushv`/`fpopv` shift `ST0` to `ST7` (`:2270-2290`). So the ST0 and ST1 lanes are visible to the same walk as RAX.

### 2. Two facts per lane

#### Supply: what a callee leaves

```rust
pub enum LaneResult {                   // r2ssa; one value per lane, at a callee and at a call
    Unreached,                          // no return path reaches this lane's exit
    None,                               // no return leaves a byte the callee defines or the caller passed
    PassThrough,                        // every return leaves the lane's entry bytes
    Result { width: SourceResultWidth, basis: Basis },
    Unproven { width: SourceResultWidth, causes: CauseSet },
}
```

Owner: r2ssa recovery, in the open read (`CalleeReads`). One live-out walk covers every lane of the set and replaces today's five single-lane walks (`recover_interface.rs:1095, 1131, 1580, 1717, 1767`). It classifies each return path from `lanes::Byte`:

- every byte `Fill::Undefined` (scratch-result cases 1 to 3), or the entry byte of a `Scratch` or `Empty` lane: `None`;
- every byte `Filled { Entry }` of this lane: `PassThrough`;
- any `Data` or `Widened` byte: `Unproven { causes: {Written} }`, with `written_width` and the fill above;
- a path the walk cannot follow (an unresolved tail, budget): `Unproven { causes: {Unknown} }`.

`Result` is never a path fact. It comes only from a constructor in section 3.

The join over return paths, per lane:

| ⊔ | Unreached | None | PassThrough | Unproven(c, w) |
|---|---|---|---|---|
| Unreached | Unreached | None | PassThrough | Unproven(c, w) |
| None | | None | `Scratch`/`Empty`: None. `Input`: Unproven({HandedBack}) | Unproven(c, w) |
| PassThrough | | | PassThrough | Unproven(c ∪ {HandedBack if `Input`}, w) |
| Unproven(c', w') | | | | Unproven(c ∪ c', w ⊔ w') |

- `None ⊔ Unproven = Unproven` is scratch-result's "undefined joined with data is data".
- `None ⊔ PassThrough` on a `Scratch` lane is `None`. The caller's bytes survive only some paths, so no compiled caller relies on them, and a read after the call is a residual.
- On an `Input` lane the same join is `Unproven({HandedBack})`. This is D208: an XMM0 entry byte at a return on some path.
- `w ⊔ w'` joins byte by byte through `lanes::Byte`. `logical` is one past the highest `Data` or `Widened` byte. `above` is `Zero` or `Sign` only where every byte above is that fill on every path.
- Height per lane: 3 element steps (on a `Scratch` lane `Unreached` < `PassThrough` < `None` < `Unproven`, since `None ⊔ PassThrough = None`), 4 width steps (1, 2, 4, 8, 16 bytes) and 1 `above` step (`Zero` or `Sign` to `Undefined`): 8. `causes` is a finite set carried beside the element. It never drives iteration.
- The supply also records, per lane, whether some return path is proven to leave no caller byte (a write or an undefined fill). The decision reads it.

Two projections read one value:

- At the callee's header: `PassThrough` on an `Input` lane is `Unproven({HandedBack})` (EntryInput). On a `Scratch` or `Empty` lane it is `None`.
- At a call: `PassThrough` means the bytes after the call are the bytes before it, and the caller's lowering defines nothing there. `None` means a read after the call is a residual. `Unproven` is the call's carrier, spelled `r2sleigh_result_uN` (D201). `Result` is the callee's value at its width.

`SourceCallResult` becomes one `LaneResult` (planned) per `LaneId` on the call-site interface. `Void` at a call means every lane is `None` or `PassThrough`.

#### Demand: what a caller does

Demand is today's `site_boundary::LaneFate`: `Dead`, `Read(ByteMask)`, `Returned(ByteMask)` and `Unknown`. r2ssa states it per call; r2engine joins it over every call into `JoinedLane` flags (`read`, `unknown`, `cycle`, `dead`) and a byte mask. The join is monotone: `dead` falls once, each other flag rises once, and the mask rises by at most 16 bits.

One demand constructor is added. A lane handed to a call whose stated boundary reads that location is `Read`: a cited fixed parameter (`sqrt(double)` after `avg()`), or later an operand a fully parsed format proves. Under `UbFreeSource`, C passes no value it did not define. Today such a hand-off is `Unknown` ("no evidence that the caller reads the result").

### 3. The decision and its constructors

#### One decision, held

r2engine `CallBoundary(callee, World)` holds `BoundaryResult`: each lane's decision, the function's result, its premises and its disputes. It reads the callee's supply from the open read and the joined demand from `SiteFates`. Forwarding is solved per strongly connected component of the forwarder graph on `r2ssa::fixpoint`, so every member gets the same answer, and the answer is held. r2types projects `BoundaryResult` into C types. The final seal reads it as a stated input, like a declaration, and applies it with no rule of its own.

Under the closed world, each lane's supply meets its joined demand:

| Supply at the callee \ demand at every call | Dead at every way in | Read at some call | Otherwise |
|---|---|---|---|
| Unreached | Unreached | Unreached | Unreached |
| None | None | None; a `Dispute` if the callee overwrites the lane on every path | None |
| PassThrough, `Scratch` or `Empty` | None | None (the caller reads its own bytes) | None |
| PassThrough, `Input` | None, premise `ClosedWorld` | Unproven({HandedBack}) | Unproven({HandedBack}) |
| Unproven, causes only `HandedBack` or `NoReturn` | None, premise `ClosedWorld` (D213) | Result at `Solved`, premise `UbFreeSource` alone (R1, D721), where some path leaves no caller byte | Unproven |
| Unproven, any other cause (`Written`, `Returned`, `Tailed`, `Clobbered`, `Unknown`) | Unproven({Unread}) (D202) | Result at `Solved`, premise `UbFreeSource` (R1, D721), where some path leaves no caller byte | Unproven |
| Result (a declaration) | Result | Result | Result |

- `Read` decides `Result` only where some return path is proven to leave no caller byte in the lane. A lane whose paths are only pass-through or unfollowed stays `Unproven`.
- The reason: under `-fipa-ra`, `void f(long x, long y){ sink = y; }` leaves x0 alone, so a caller that keeps its own `a` in x0 across the call and reads it has the same bytes as `r = keep(a, b)`. A path that writes the lane admits no such reading: no compiler keeps a caller value in a register the callee may write.
- "Dead at every way in" needs at least one call; on the integer lane, one call or one tail caller that forwards the lane (D445). A function nothing calls or tails to keeps its open result: no call executes it, so no fact decides it.
- The `Result` width is the callee's own written width (R3, "D721 as built"); no read bounds it.

The function's result follows from its lanes:

- `Void`: every lane `None`, and at least one lane not `Unreached`. A body with no return path is `NoReturn`, never `Void`.
- `Value`: the lanes that decide `Result` form one group (section 4). Every other lane is `None` or `Unproven({Unread})`. A written lane that is `Unknown` beside a `Result` lane makes the whole result `Unproven({Ambiguous})`: a struct `{long, double}` returns in RAX and XMM0, so reading RAX alone proves no `uint64_t`.
- `Unproven` otherwise. The carriers are the `Unproven` lanes, and the causes are the union of each lane's causes. `resolved.rs` `result_owners` reads that union as it does today.
- The open world (a cold `pdd`) has no demand. Its `BoundaryResult` is the supply's header projection.

#### Constructors

A lane that no row below proves is `Unproven`.

| Fact | Constructor | Owner | Basis and premise |
|---|---|---|---|
| Lane `None` | every return path leaves `Fill::Undefined` bytes (scratch-result cases 1 to 3) | r2ssa `lanes`, recovery | `Decoded`; `UbFreeSource` where a decided canary check writes it |
| Lane `None` | the lane's `follows` lane is `None` | r2engine decision, from the cited lane set | as the lane it follows |
| Lane `None` | an `Input` pass-through or handed-back lane `Dead` at every way in, one call or more | r2engine decision | `Solved`, `ClosedWorld` |
| Every lane `None` | a declaration states `void` (DWARF whose arrivals hold, a cited row) | r2engine `declared`, placed by r2ssa `place` | `DebugInfo` or `Declared` |
| Lane `None` at the loader's way in | the loader calls an ELF termination function (`DT_FINI`, a `DT_FINI_ARRAY` entry) reading nothing: the gABI's atexit mechanism and C17's `void (*)(void)` handler; or a glibc or musl constructor, whose call each library's start-up makes as a statement (D240). Bionic and an unnamed library have no row | r2image states the entries and a `RELA` slot's addend word; r2abi `loader_call(format, library, kind)` cites the row; r2engine `Escapes` drops the entry, its stated word and that addend (S22, Ga) | `Solved`, `ClosedWorld` |
| Lane read at the loader's way in | dyld hands an `LC_MAIN` `main`'s `int` to `exit` (`ResultRead::Integer { bytes: 4 }`, D227) | r2abi `loader_call`; r2engine `DirectSites` joins the read (Ga) | evidence, as a call's read |
| Every lane `None` | the address flows only into parameters declared `void (*)(...)` (D205) | r2engine `Escapes` taking sites, r2abi typed rows | `Declared`, `UbFreeSource` |
| `Void` | every lane `None`, one return reached | r2engine decision | the weakest basis of its lanes; the union of their premises |
| Demand `Dead` at a call | the forward walk from the call reaches an overwrite or the path's end before any read | r2ssa `site_boundary` | evidence |
| Demand `Dead` at every way in, on one lane | every call joined `dead` on the lane; one call or more; no unread caller; the forwarder component dead; `only_called` holds for the callee and for each forwarder of that lane on that lane (D444) | r2engine `fates` (`EveryWayIn` keyed by callee and lane), `reads::only_called` | `ClosedWorld` |
| Closed world | `only_called(f, calls)` with positive coverage of every way in (section 4, "The closed world"); the held `ReferenceIndex` counts exactly `calls` call references | r2engine `reads.rs`; under `aa` only (`World::Closed`) | the premise `ClosedWorld` on every decision that rests on it |
| `PassThrough` | the body's held register effect states the lane kept on every path to a return; a call on a path to a return keeps only what its callee's closed row keeps, and a call naming no callee denies (section 5, D363) | r2ssa register effect, held by r2engine | `Decoded` |
| `Result` | DWARF for this body whose arrivals hold | r2engine `declared`, r2ssa `place` | `DebugInfo` |
| `Result` | a cited library row, through an import binding | r2abi, r2engine | `Declared` |
| `Result` | the decision: a lane `Read` at some call, where some path leaves no caller byte | r2engine decision | `Solved`, `UbFreeSource` (D721) |
| `above: Zero` or `Sign` | every byte above `logical` is that fill on every path | r2ssa `lanes` (S24) | `Decoded` |
| `above` of a declared result | the convention's result extension row; with no row, `Undefined` | r2abi `SpecOverride::Extension` | `Declared` |

Nothing else constructs `Void`, `Dead`, `PassThrough` or `Result`. Names, call-site counts and use patterns construct nothing.

### 4. Cases

#### Forwarding and cycles

- A `Returned` lane at a call forwards to the caller's own demand on the same lane (built in S7).
- D219 needs no engine change: `sites_of` (history) joins each lane on its own, and `DeadIfEveryWayIn` holds whatever the caller's integer lane does (S15's note).
- The forwarder graph is solved per strongly connected component on `r2ssa::fixpoint`, one query per component (doc/adr-query-database.md). A component of two or more members, or one forwarding to itself, decides `Read` where any member's outside call reads the lane. Otherwise it is `Unproven({ForwardCycle})`: a cycle proves no read (the call-boundary ADR's Coverage 2). `every_way_in`'s private memo (`fates.rs:204-244`) becomes the component's answer.
- A tail transfer to a callee is that callee's supply on the path: `PassThrough` through a leaf that leaves RAX alone. Tails inside a cycle start at `Unreached` and rise in `least_fixpoint`, within the height above.

#### The closed world

`only_called` (`reads.rs:15-56`) and `Escapes` (`reads.rs:61-121`) must rest on positive coverage: every byte and word that could name a function is read, and anything unread refuses. At `d8487d42d`:

| Way in | Coverage | Code |
|---|---|---|
| Executable bytes | positive: every byte of a loaded code section (else an executable segment) is held by a walked body, a linkage section or padding, or the closed world refuses (S7 cost, `4b6c83365`) | `unaccounted_code`, `padding` |
| Bodies | positive: one unread body refuses | `index.coverage.unread` |
| Instructions | positive: every non-call reference the index claims escapes, a loop jump excepted | `index.claimed()` |
| File words | positive: every 8- and 4-byte window of every mapped segment, with bit 0 cleared, that equals an entry escapes | `stored_words` |
| Loader writes | partial: a write enters the index only where `stated_address()` is `Some` (`statement.rs:796-806`). `WriteKind::Unknown` (a signed pointer, an undecoded format), `Resolver` (an IFUNC resolver the loader calls) and non-word encodings are skipped | `References::read_words` |
| Entries, exports | positive over the container's lists | `container.entries`, `exported` |
| Machine, format, language | refused outside 64-bit x86 and Arm, ELF and Mach-O, and C, C++ and Rust | `Escapes::compute`, `only_called` |

The loader-write row is a deny list. S31a makes it positive: a `Resolver` write's resolver escapes, and an `Unknown` write, or a non-word write whose target is this image's code, refuses the closed world. Where r2image can state a reserved word, it states it as `NotAnAddress`, and the refusal is lifted at the owner. S31a measures how many binaries of the census and the 35 DecBench builds the refusal costs.

Two gaps stay named: AArch64's large code model (`movz`/`movk`, doc/adr-resolved-bodies.md, item 6), and an `adrp`+`add` inside padding.

S31a's gate adds one mutant per way in: an export, a non-symbol entry, a non-call reference, an 8-byte and a 4-byte stored word, a Thumb bit, a relative loader write, a resolver write, an unknown write, an unread body, an unaccounted code byte, a language, a call count one short. Each mutant drops one way in from `Escapes` or `only_called`, and an engine test that passes on the base must fail on it.

##### What caps the closed world's yield (S18, D241)

Measured at `19ff0d899` (S36), release r2s under `aa`, on the 102 source-void class C functions of the 35 DecBench builds ([scratch-result](adr-scratch-result.md), "Evidence"). 29 are `void` in the open world (D200 took them). The closed world decides 0. 73 stay undecided: 50 `Unproven(EntryInput)`, 16 `Unproven(Written)`, 7 refused. The gate's 4 `void-closed` at that base are `mbiter_multi_reloc` and `mbuiter_multi_reloc` in cmp and sdiff (O2-noinline). No call reaches them, they are outside class C, and S31a's one-call minimum moves them to `Unproven`. At S31a `c183bdf75` the count is 0 of 102.

Each of the 73 was traced from its supply cause, its way in and the fate of the result lanes (RAX, XMM0) at every call the engine holds. A function counts under every cause it has; "sole" counts a function with one cause.

| Cause | Functions | Sole | What it is |
|---|---|---|---|
| A way in is unknown | 71 | 5 | `Escapes` refuses the image for 62 (`code no body holds`, 12 builds); 8 a forwarder or an unread caller, 6 a call the engine misses, 5 no call, 1 a stored word |
| An unread lane | 45 | 0 | a callee read at `Depth::Shallow` (41), a lane the walk loses (22), a callee's tail call (17), an indirect call (6) |
| An uncited library row | 41 | 1 | the lane crosses a call to an import whose row is `Tail::Unstated`, here or in a callee |
| Forwarding | 39 | 0 | the lane is returned into the caller (20), a tail call forwards it (9), the supply is a direct call's result (15) |
| The supply is written | 8 | 0 | `Register` or `Written`, no demand question |
| A callee reads the lane | 7 | 0 | a cited import or an image callee reads it |
| Refused | 7 | 0 | the function renders nothing |
| An import with no row | 5 | 0 | 31 names at the class C callers' sites: `__overflow` (25 sites), `fchdir`, `__ctype_get_mb_cur_max`, `fork`, `sysconf`, `dup2`, `wcwidth` |
| A cycle | 0 | 0 | |

Two switches in the engine bound what removing a cause can yield. `MEASURE_CITE` (history) reads every `Unstated` row as `Tail::None`, which is more than any citation can state (it also fixes `open` and `ioctl`). `MEASURE_GO_ON` (history) skips the two whole-image refusals of `Escapes`. Both are upper bounds.

| Run | `void-closed` at `19ff0d899` | at S31a `c183bdf75` | Which, at S31a |
|---|---|---|---|
| base | 0 | 0 | |
| every row cited | 1 | 1 | sdiff `checksigs` |
| the image refusals skipped | 5 | 1 | bzip2 `uInt64_toAscii` |
| both | 9 | 6 | those two, diff `check_color_output` and `print_message_queue`, find `set_option_defaults` (external), diff3 `output_diff3` |

At `19ff0d899` four of the five skipped-refusal voids were diff `set_color_palette` and `finish_output` (O2 and O2-noinline) with 0 calls held: `main`'s unwalked case blocks call them, so those voids were the refusal's own reason. S31a's one-call minimum decides none of them.

- The causes are a conjunction. No single cause holds more than 5 functions alone. At S31a, with the rows cited and the image refusals gone, 67 of 73 still wait on an unread lane (45 at `19ff0d899`) or forwarding (42).
- `code no body holds` has two causes. In 9 builds (41 functions) a table jump's index has no bound in r2ssa `values`, so its case blocks are in no body: gzip `main` (`0x3b9a`) reaches its dispatch from two guarded predecessors (`ja` at `0x3b98`, `jbe` at `0x3c15`), and a branch assumption holds only where its edge dominates; `printf_fetchargs` (`0x10f89`) tests `cmp [rax], 0x16` and reloads the word. Both read `4294967296 entries`. The other ranges of those builds, untraced, sit in `quotearg_buffer_restyled` (8 builds), diff `main` and `diff_2_files`, find `pred_newerXY` (external), `get_expr` (history) and `do_fprintf`, grep `grepdesc` and `grepdirent`. Owner: r2ssa `values` and `indirect` (D244). In the 3 bzip2 builds (21 functions) the bytes follow a call to `BZ2_bz__AssertH__fail` (`0x5f80`, `afi`: `noreturn: true`), whose callers were compiled without knowing it: 17 ranges of 4 to 81 bytes in `BZ2_decompress`, `BZ2_compressBlock`, `sendMTFValues`, `mainSort` and `BZ2_hbMakeCodeLengths`. Owner: r2engine `reads::padding` (D244).
- The unread lanes and forwarding are S16's (the per-lane supply and the minted call) and S31b's (the register effect replaces the shallow read).
- The cited rows are this slice's (D242). Their measured bound is 1 function alone and 4 more once the image is closed. `Escapes` stays as it is: skipping its refusals alone yields 1 function, and a sound replacement has to escape everything the unheld bytes name.

#### The variadic read bound

An import call reads its row's fixed locations. Under `Unstated`, `Variadic`, `Format` or `VaList` it also reads every later argument location of the convention. Two facts may narrow that tail, and both are all or nothing:

- A count register the convention states (SysV `al`) whose value the call's block states (`Counted`, built).
- A format the call's own constant states and r2ssa `printf.rs` parses fully: every conversion known, every position valid, the text in static data no write reaches. Then the vector tail is exactly the format's floating operands. S15 builds the case of zero floating operands. A format with floating operands keeps every location until a row extends the same parse to count them.

Any refusal (no literal, a spilled format, an unknown conversion) keeps every location. A partial parse never narrows. Integer reads are never narrowed by a format.

#### Struct in registers

A result spanning lanes is one group, decided per callee (D62 generalized). The ABI's groups:

| Convention | Groups |
|---|---|
| SysV x86-64 | {RAX}, {RAX, RDX}, {XMM0}, {XMM0, XMM1}, {RAX, XMM0}, {XMM0, RAX}, {ST0}, {ST0, ST1} |
| AAPCS64 | {X0}, {X0, X1}, {Q0} to {Q0, Q1, Q2, Q3} (HFA and HVA) |
| Microsoft x64 | {RAX}, {XMM0} |

- A declaration states the group through `place` once it classifies aggregates. The cspec `<rule>` elements are refused today (gap G18), so a declared aggregate result is `Unproven({Unplaced})` until then.
- Without a declaration, the group is the lanes that decide `Result`. A written lane in no group that is `Unknown` makes the result `Unproven({Ambiguous})`.
- No group proves a C type. `{XMM0, XMM1}` is `struct { double, double }`, `_Complex double` or `struct { float a, b, c, d; }`. The header spells a group through a prelude carrier struct with one member per lane (`r2sleigh_result_xmm0_xmm1` (planned)), only where a compile test shows the target's compiler returns that struct in exactly those lanes. Like D201's `r2sleigh_result_uN`, it claims no C type, and `tests/equiv` defines it. A group with no such test spells a residual per lane (Decided 1).
- `c_f3_chain_c`'s callee returns `{float, float, float}` in XMM0 and XMM1. Its XMM1 supply is `Unproven({Written})`, so the callee is never `void`, and neither is its extern.
- rv_O2 `avg` writes RAX (a scratch pointer) and XMM0 (`divsd`). Both lanes are `Unproven({Written})`. A cold header spells the group carrier and names both lanes. Under `aa`, a call that reads XMM0, or hands it to a cited fixed float parameter, decides XMM0 `Result`. RAX then needs `Dead` or `Unread` for `double avg(...)`.

#### Declaration against body

The authority order holds per lane: DWARF whose arrivals hold, then the body, then a library row (imports only), then the convention. A loser is a `Dispute { lane, kept, lost }`. Disputes are refusal evidence and decide nothing. The decision mints every dispute, and `BoundaryResult` holds them.

| Case | Kept | Lost | Output |
|---|---|---|---|
| A declared or body `None` lane that a closed-world call reads, where the callee overwrites it on every path | Declared or Body | Calls | built in S7b |
| DWARF states a result; every lane of its class is `None` on every return path (an IPA-SRA clone such as find `visit_open_fds.constprop.0.isra.0`) | Declared | Body | the declaration's type; each return renders a residual, since no byte defines the value |
| DWARF states `void`; the body writes a defined byte | Declared | Body | `void`; the written lane is named on the proof line |
| DWARF states a float result; the body writes only the integer lane | Declared | Body | the declaration's type; the dispute names the lane |
| A declared width narrower than the written width | none | none | no dispute: `logical` is the declared width and the bytes above are `Undefined` |

DWARF stays first (Decided 5). The body never beats it on the result: the IPA-SRA row mints the `Dispute` and keeps the declared type. The check is `O(LANES)` per seal.

#### Imports with an unstated result

A row may state parameters and no result. Itanium mangling encodes no result for a non-template name (S13). An uncited sdb row is `Tail::Unstated`.

- `function_type` keeps the signature and states its result `Unproven({Unstated})` on every lane the convention kills. Today it returns `None`, so r2dec builds each call's extern from that call's arguments and 1,222 0pack sites disagree.
- The extern spells the parameters and the carrier typedef. One extern per callee.
- S13's `Passing` rule stands. `HiddenResultUnstated` places nothing where the first argument register may hold a hidden result pointer (SysV `rdi`, Microsoft x64 `rcx`). `VttUnstated` places nothing anywhere.
- An import is never `PassThrough` on a lane its convention kills.
- A call to an import with no row, or a call whose callee mints no contract, reads every argument location and defines every killed lane `Unproven`. It is never `void` (S36).

### 5. One held register effect, and the cost

#### What a callee does to its entry registers

S31b replaces `EntrySummary` (history) and the `CalleeEntry` (history) lift with one held fact. S16 builds on `preserved_call_carriers` (history) as it stands, and adds no `EntrySummary::passes` (history).

```rust
pub struct RegisterEffect {             // r2ssa site_boundary; per body, no world, held by r2engine
    pub kept: UniverseSet,              // registers every path to a return leaves as found
    pub overwrites: LaneBytes,          // bytes every path to a return overwrites
    pub takes: LaneBytes,               // bytes some path reads, forwards in a tail or loses
}
```

- One function computes it from the lift, `O((B + E) × LANES)`.
- The default bound: an inner callee with no held effect takes every argument register, keeps nothing and overwrites nothing known, as an unknown callee does today (`fates.rs:718-722`). A cold `pdd` computes each callee's effect against that bound and recurses into no other effect.
- The effect's key is world-free; the row is computed on ask, or deposited by `SiteFates` from the walk it holds, before any deep read, with the computed row's dependencies. An inner call reads its callee shallowly, so no row reads another and cold and `aa` give one answer. The survey premise is struck: discovery's trace keeps no lift ("S31b as built").
- Readers: `SiteFates`' call effects (today `CalleeEntry` (history)), call-site minting, the `PassThrough` constructor. The `CalleeEntry` (history) query and its second lift are deleted.
- `preserved_call_carriers` (history) stays until S31b measures zero yield loss from it. The raw-lift pass does not see a register saved to the stack and restored, which the SSA set does. Until that count is zero, both stand, and the register effect never states a lane `kept` that the preserved set denies.
- An unsummarized image callee takes every argument register. On AArch64 that opens q1 to q3 at every later call, so D213's voids depend on a row being present for every callee.

#### What a call reads, and what escapes

- What a call reads has one owner: r2ssa `CallReads`, derived once per callee statement (an exact interface, a placed row with its `Tail`, or the convention's every-location default). `uncertified_call_reads` (history), `read_only_by`'s `CallUse` arm, `CallEffect.takes`, and slot promotion's `CallArguments::of` read it. Each stops recomputing it.
- Frame escape has one owner: `FrameReach`. Slot promotion and the canary decision run before the seal, so the escape walk moves before them and all three read it. D217's defect lived in the second walk.
- Both are parameter- and frame-side fixes. S25 builds `CallReads`; the escape walk joins it if the phase order allows, and otherwise gets its own row.

#### Where the decision is computed

- The open read (`CalleeReads`) states supply. `CallBoundary(callee, Closed)` decides once and holds `BoundaryResult`. Where the decision moves the result, `Resolved` seals again with it as a stated input, as `closed_alone` and `outside_resolved` do today. S7 measured that reseal under 1% of bash's `aa; pdd` (2 functions decided in bash, 4 in pumasim `0x3b6b20`).
- The decision deletes `fates::decide`, `fates::disputes`, the `closed` arms of `recover_interface` and r2types' cause choice. `SourceClosedResult` stays as the type the seal reads.
- The query graph has no cycle. Traced read-only at `d8487d42d`:
  - `CalleeReads` prepares with `Stated::default()`, whose world is `Open` (`native.rs:1085-1090`, `analysis.rs:200-212`). Its callees are read through `View::read_callee` (`view.rs:275-291`) at `Demand::Result`, so `closed_alone` returns its open read and `outside_resolved` prepares in the open world. `closed_result` (`native.rs:1595`) runs only where the world is `Closed`, so no open read asks `CallBoundary`.
  - `SiteFates` and the entry summary read `Walked`, which "asks for no callee" (`analysis.rs:238`). `ReferenceIndex` reads `SurveyQuery`, `Walked` and the loader writes. `Escapes` reads `SurveyQuery` and `ReferenceIndex`. `SurveyQuery` runs discovery and deposits `ComesBack`.
  - So `CallBoundary` reaches no `Resolved` at `Demand::Arity` and no closed seal.
- A database cycle is a defect. S31a's test fails when a `CallBoundary` compute reaches `Resolved` at `Demand::Arity` or another `CallBoundary` outside the forwarder component. No seal reads a cycle as "no demand", and no `Transient` fallback stays.

#### Complexity

| Work | Cost | Held |
|---|---|---|
| Supply | one live-out walk over every lane, `O((V + E) × LANES)`, replacing five single-lane walks | in the open read |
| Demand at one caller | `O((B + E) × LANES)`; an inner callee's effect read in `O(1)` | `SiteFates` |
| Register effect | `O((B + E) × LANES)` per body, plus a bit-vector fixpoint per component | per body |
| Decision | `O(sites of the callee) + O(LANES)`, forwarding `O(V + E)` per component | `CallBoundary` |
| Every way in | one `only_called` per member of a forwarding component | per component |

The `aa` fixpoint bound becomes `O(k + (s + H)·E)` with `H = Σ register locations + S + 8·R`, R the lanes of the set (6 on SysV and AAPCS64). The call-boundary ADR had `5·R`.

#### Cost gates

Release, median of three:

- pumasim `0x3b6b20` `aa; pdd` at or under 64.38 G (head 66.40 G).
- cold `pdd` on 0pack `0x62ecf0` and pumasim `0x23fdf0` within 0.3% of base.
- bash `0x2e630` `aa; pdd` at or under D153's 15.43 G.
- peak footprint within 2%; output byte-identical where the slice moves no rendering.

The register effect's cost is an estimate. It moves a pass into every `aa`: about 1 G per 450 bodies on bash, inferred from the S7 profile taken before "S7 cost". It removes `CalleeEntry`'s (history) 17.5% of that profile and its second lift. No profile splits pumasim's 66.40 G, so S31b profiles pumasim `0x3b6b20` first (samply), then lands the register effect, the deleted `written` computation and the one-call minimum, measuring each. If the survey pass costs more than it saves, the fallback is the same function asked lazily per call, which keeps one owner.

## Parameter side

Three default-allow constructors on the parameter side came from the same review. Each becomes default-deny at r2ssa recovery, and S25 fixes all three beside D214.

| Finding | Today | Default-deny rule | Owner |
|---|---|---|---|
| An entry value read only by `CallOther`, `CpuId` or `Unimplemented` is `SlotUse::Unread` (`recover_interface.rs:2375-2421`). `ProvenProgramObservations` is not the complement of proven-dead values (`deadphi.rs:48-56`). A `wrmsr` or `out` wrapper probably mints `(void)`, and its callers drop the argument with no floor | `Unread` is the complement of positive observation | `Unread` only for values `DeadPhis::unobserved_values` proves dead. A positive observation is `Read`. Every other use is `Unknown(cause)` with a floor | r2ssa `recover_interface`, `deadphi` |
| A floor whose only cause is `Homed` is exact at every caller (`reads_past`, `contracts.rs:359-364`; `machine_context.rs:3072-3081`). Win64 `Homed` checks only the home's own escape (`escapes_directly`, `recover_interface.rs:2357`). hello_gs `0x140001090` mints `(uint64_t arg0, uint64_t arg1)`, so a call passing a third argument probably drops it with no residual | `Homed` past the reads is exact | `Homed` is exact only where no escaped frame address reaches the home region (`FrameReach` reach). Otherwise the floor stays `AtLeast` and calls stay residual | r2ssa frame model |
| A read crossing two stack slots stops `argument_area_slots` (history) with no floor (`recover_interface.rs:521-524`). Reads with incomplete provenance are skipped (`:439`). With a full register section the arity is exact at the truncated count | a silent stop | a crossing or unprovenanced read is `Unknown` with floor cause `ArgumentAreaRead` | r2ssa `recover_interface` |

A fourth belongs with them: `adopt_convention` sets `results_complete = true` always and `arguments_complete` from caller writes (`boundaries.rs:1244-1271`), which `handed_to` reads as arity proof. `arguments_complete` comes only from a callee statement or a declaration; caller writes stay evidence. This one was read and has no measurement, so S25 writes the failing test first.

## Slices

| Order | Slice | Rows | Builds | Owner | Gates |
|---|---|---|---|---|---|
| 1 | S15 | D218, D219; D221 to D224 | the format read bound | r2engine `Placement::reads`, `fates`; r2ssa `printf.rs` | 13 of 15 aarch64 records `void` under `aa` with `ClosedWorld`; `printf("%f")` keeps q0 read; 3 D218 mutants killed; equivalence on both targets |
| 2 | S36 | D305 to D308 | the lane set (`entry`, `follows`, `complete`, refusal past `LANES`); the supply walk for the lanes outside the typed three; a call with no contract states every killed lane `Unproven`; `void_soundness.py` grades externs | r2engine `ConventionModel`; r2ssa recovery, `convention_call_boundary`; r2dec spells | header false voids 16 to 0, `known.json` x87 entries deleted; extern false voids 799 to 0, with no named remainder and no `known.json` entry; an x87 `long double` leaf is never `void`; `c_f3_chain_c`'s five externs are not `void` |
| 3 | S31a | D314 to D317 | `BoundaryResult` held in `CallBoundary`; the forwarder component solve on `r2ssa::fixpoint`; the loader-write coverage of the closed world; `fates::decide`, `fates::disputes`, the `closed` arms of `recover_interface` and r2types' cause choice deleted | r2engine `fates`, `reads`, `resolved`; r2ssa `fixpoint` | census byte-identical, each move named; `mutants_d213.py` all killed; one mutant per way in killed; the no-cycle test |
| 4 | S16 | D212, W46; D225 to D228 | the supply lattice per lane at the callee and the call; the typed three folded into S36's walk; `SourceCallResult` per lane; groups; the hand-off `Read` for cited fixed parameters; on the existing `preserved_call_carriers` (history) | r2ssa | D212's 10 records: each `void` under `aa` with `ClosedWorld`, or `Unproven(EntryInput)` with its open lane named; W46's 24 pairs to 0 or each named; rv_O2 `avg` never a RAX-only header; 0 false voids, headers and externs; the handed-back `Read(Integer)` arm's moves counted |
| 5 | S24 | D74, gap G1, gap G19; D322 to D325 | `above: Zero` and `Sign`; the instruction's write width through the constant fold; the silent `void` traced; gcc's `xor eax, eax` scrub `Undefined` | r2ssa `lanes`, `stack_protector`; the fold's owner | an engine test: a body's 32-bit zero-extended result states `Zero`; D70's `width_wider` bucket falls with no `width_narrower` rise; pigz `alloc` (`0x4044b0`) is not `void` |
| 6 | S25 | D214; D326 to D329 | the parameter side above; `CallReads` | r2ssa `recover_interface`, `deadphi`, frame model | an engine test per finding that fails on today's code; certification invents 0 arguments; equivalence on both targets |
| 7 | S26 | gap G3, gap G4; D330 to D333 | signatures with an `Unproven` result; declaration-against-body disputes | r2engine `declared`, decision | 0pack `declaration-disagrees` below 1,222 and pumasim below 690; engine tests: the IPA-SRA shape keeps its declared type and mints `Dispute { kept: Declared, lost: Body }`; a `Passing::Stated` mangled import keeps its parameters and a carrier extern; `HiddenResultUnstated` on SysV still places nothing |
| 8 | S30 | D205; D334 to D337 | the declared-callback `None` constructor | r2engine `Escapes`; r2abi typed rows (after S28) | 4 true, 0 false |
| 9 | S31b | gap G9, gap G10; D318 to D321 | the register effect (survey-held, default bound on a cold `pdd`); `CalleeEntry` (history) deleted; `SiteBoundary.written` and `written_before` deleted; the one-call minimum for closed-world decisions | r2engine `fates`, survey; r2ssa `site_boundary` | pumasim `0x3b6b20` profiled first, then the cost gates; the one-call minimum's moves named (built in S31a: the census twins and 13 equivalence records, "S31a as built"); `preserved_call_carriers` (history) deleted only at zero measured yield loss |

S22 (gap G11, D237 to D240) runs beside these in group A. It was built as a way in of the closed world, not as `SourceLoaderRole` (history): a declared `void` outranks the closed world, so it would hide a call that reads the result. Under S31b's one-call minimum, the row's call counts as one call that leaves every lane dead, or the 9 `_fini` return to residuals. S16 rebases onto S31a, so the decision has one home before the lattice grows.

Every slice also holds: `void_soundness.py` at 0 false voids in headers and externs (once S36 grades externs), `scratch_void.py` exit 0, both equivalence ratchets, the touched crates' engine tests, the census judged line by line.

### What S15 changes to fit

- Nothing structural. Its format bound is the demand constructor of section 4, and its per-site effect lives in `SiteFates`, the caller's held query.
- It states the bound as "fully parsed or every location". The zero-float case is the first instance; a format with floating operands keeps every location.
- It keeps integer reads whole.
- It builds no hand-off `Read`: a format with no floating conversion proves no vector operand. The hand-off `Read` for cited fixed parameters is S16's.
- D219 adds its test and no code.
- The two spilled-format records (clang -O0 `shape_stash`, `mixed_touch`) get their own row.

### What S36 changes to fit

- It reads `entry` and `follows` from the lane set. Today's draft subtracts the typed slots and the argument slots from `ConventionModel.results`, and states "second lanes follow their first" in prose.
- Its ST0 and ST1 walk is the supply walk of section 2, written once over every lane outside the typed three. S16 then folds the typed three into it, so no lane keeps a walk of its own.
- It owns the call-site fallback. A call with no contract states every killed lane `Unproven`, so S16's 18 W46 calls with no exact callee interface start from that fact, and S16 does not change the fallback again.
- The gate gains externs with no `known.json` entries, and it holds 0 extern false voids with no named remainder.

### What S16 changes to fit

- Its four fates are the lattice: `Pass` is `PassThrough`, `None` is `None`, `Result` is `Result`, and `Unstated` is `Unproven`.
- `Result` comes only from a constructor. Its draft takes "the integer carrier, else the float carrier" of an unproven result. With two written carriers that picks one, so both stay `Unproven` as one group.
- Its `EntrySummary::passes` (history) is not built. `PassThrough` reads the existing `preserved_call_carriers` (history). The register effect is S31b's alone.
- It rebases onto S31a, so its lattice feeds the held decision and adds no rule to `fates::decide`, which S31a deletes.
- D212 does not close by pass-through alone. `testf` tails to `setExit`, a leaf that leaves RAX and XMM0 alone. RAX is `Scratch`, so it is `None`. XMM0 is `Input`, so `testf` is `Unproven(EntryInput)` (D208), and `void` only where the closed world finds XMM0 dead at every call; `main` leaves it open. The gate names each record's outcome.
- The as-built arm in which a closed-world `Read(Integer)` makes a handed-back argument the result (`recover_interface.rs:1685-1707`) contradicts the decision table. S16 counts its moves and reads each by hand. Deleting it waits for that count (Decided 2).

### S36 as built (2026-11-11)

What the code said that this ADR did not, and the owner chosen:

- The lane set (D305). r2abi `ConventionRow.results: Option<ResultSet>` states the pairs (`follows`), the lanes empty at entry and the citation that states the set complete: SysV x86-64 (psABI 3.2.3, 3.2.1), Microsoft x64 ("Return values") and AAPCS64 (6.9; Apple arm64 inherits it). r2engine `convention_model` builds `ResultLane.entry` (`Empty` where the row says, `Input` where an argument register overlaps, else `Scratch`), `ResultLane.follows` (a position in `results`) and `ConventionModel.results_complete`. A set of more than `RESULT_LANES` (7) distinct lanes is refused by leaving `results_complete` none. `follows` is a position, not yet a `LaneId`: `LaneId` stays r2ssa's until S16 types the lattice.
- The supply walk (D306) is r2ssa `unheld_lane_written`, one live-out walk per lane past copies and merges, run where the open result is `Void` or `Unproven`. It walks every lane outside the typed three whose entry is not `Input` and whose first lane holds something (st0, then st1). An `Input` lane outside the typed three (xmm1, q1 to q3) follows a typed lane, which decides it. It also walks the float lane for a call's bytes only: a forwarder of an unstated call's XMM0 (ldb.clang `p_ldb_forward_b`, `{long, double}` back in RAX and XMM0, RAX popped) was `void`; S16 folds the typed three into the walk. A body write gives `Written`, an unstated call's bytes `Returned`; either makes the result `Unproven`, and keeps the closed world from deciding `Void` over it (the `Void` arm needs no such cause). `known.json`'s cause, "the struct's long double comes back in x87 st0", was wrong for ldb: the struct is `{long, double}`.
- The walk runs only where a `Void` is being decided: the open result is `Void`, or it is `Unproven` and the closed world decides `Void`. On the float lane a call's bytes count only where the callee's recovered carriers include the float lane, or it states none (an import with no cited result, an indirect call): scratch-result case 2 for the rest, until S16's per-lane supply.
- `complete: None` gives `SourceResultCause::LanesUnbounded`, spelled `LanesUnbounded` on the proof line and in `afi`, below `Written` and `EntryInput`.
- The fallback (D307): `convention_call_boundary`'s call, where the callee states no result (`CalleeStatement.result` none, or no statement), states `SourceCallBoundaryFact.unstated_lanes` (every result lane the call kills) and `unstated_carrier`, the carrier the result is spelled in: the callee header's seed (`CalleeStatement.seed`), else the convention's integer lane at its width (D201). A callee whose body proves `void` states every lane, so its extern stays `void`. r2dec spells a call nothing reads at the carrier r2ssa states (`unstated_carrier`, or a stated register's width), and `void` only where r2ssa states `Void`: it chooses no width of its own (PR #366 review). The field is S16's `unstated_lanes`, set here on the fallback and by S16 on minted calls.
- The gate (D308): `void_soundness.py` renders every function of each stripped build and grades each caller's extern of a read function: `void` fails, a refused call counts, and more than a tenth of read functions with no extern row fails. `known.json` is empty and admits no extern. The `--min-premised 1` floor is replaced by a stronger check: every `ignored` producer forwards what a call wrote, so an unread result rendered `void` fails (D202). The 8 premised voids at s10-win64 were the x87 `ignored` producers: each rested on the x87 hole.

Measured, release r2s on the 22 programs built by gcc 13.3 and clang 18.1 (166 builds, Linux, scored on the Mac with `--prebuilt`):

| | base b86f65f97 | s10-win64 505319748 | S36 |
|---|---|---|---|
| Header false voids | 429 | 16 (all x87 `known.json`) | 0 |
| Extern false voids | 1,199 | 799 | 0 |
| Unread results rendered `void` | 0 | 8 | 0 |
| Calls refused (counted) | | 292 | 292 |

- `c_f3_chain_c` (f3.gcc.O1 `0x138f`): extern `void p_f3_chain_c(uint64_t)` at base and head; now `r2sleigh_result_u64 fcn_1379(uint64_t)`, the callee's header. Its XMM1 read stays a residual (`XMM1_QA_1` (external) never assigned).
- `p_cld_forward_re` (cld.clang.O1 `0x1420`, `call rax; fstp st(1); pop rax; ret`): `void` at base and head; now `r2sleigh_result_u64` with an unstated-call cause. The x87 result has no group carrier yet (S16).
- 12 of the 799 extern voids were introduced by #355 (D200): clang `c_cld_chain_*` declared `uint64_t` at base. The other 787 were at base.
- Every function of the 166 builds: 139 headers move. 24 are source values leaving `void`. 115 are source-void consumers whose return leaves XMM0 as an unstated call left it (`c_v2_chain_lo`: `call p; movsd [sink], xmm0; ret`); `double c(){ double v = p(); sink = v; return v; }` has those bytes, so `Unproven` is the sound header.
- `scratch_void.py` over the 35 DecBench builds: `void-open` 272 to 249, `void-closed` 4 to 4; each of the 23 lost voids returns XMM0 as a call no contract states left it (zlib's `test_flush` ends `call deflateEnd@plt; ...; ret`, an import with no cited result: section 4, "Imports with an unstated result"). Each is named `moves` in `known.txt`, and the recorded floors fall to 249 and 253 by name.
- Release cost, Mac `time -l`, median of 3, base `s37-view-lint`: 0pack `pdd @ 0x62ecf0` 15.41 to 15.43 G instructions; pumasim `aa; pdd @ 0x3b6b20` 66.39 to 66.48 G; pumasim `pdd @ 0x23fdf0` 19.91 to 24.45 G, peak 213 to 236 MB. The root's own result moves (`Gui::Gui` is `Unproven`, 5 more residuals), but the rise is a callee prepared twice: see "The cold step, bisected". Restricting the walk to `Void` decisions left 24.45 G because `0x2312c0` is a `Void` decision.
- Certification (radare2 ELF bins, 24 binaries, 8 functions): 50 rendered, 30 refused, 0 invented, 0 undefined reads, the same as `s37-view-lint`. Coverage sweep: 560 of 562 rendered, no regression.
- Census, every `afl` function of the 23 census fixtures: 1 line moves, `code_pointer_table_O0` `_main`'s extern `void _table_dispatch` to `r2sleigh_result_u64`, the callee's own header.


## Amendments

- doc/adr-call-boundary.md, "The callee's boundary": `BoundaryResult` and the six presence rules are replaced by sections 2 and 3. `CallBoundary` holds the decision, and `disputes` with it.
- "S6 as built": "The sketch's `results` is not built". The per-lane supply is built, carries causes, and costs one walk over every lane.
- "S7 as built": "x87 `st0`/`st1` are not held" holds for entry bytes only. A body that writes them leaves `Unproven` supply there, and the decision needs them dead.
- "S7 as built": "Presence is decided by `fates::decide` at seal time, not held". `CallBoundary` decides once and holds it.
- "S7 as built", `CallEffect.takes`: "A byte it may take stays open: not dead, and no evidence that the caller reads the result". A lane handed to a cited fixed parameter is `Read`.
- "The result side as built": "A function nothing calls is `Sites { calls: 0 }`. It is decided only where it hands back an input (void)". A closed-world decision needs one call or more.
- "The result side as built": `SourceResultCarriers::integer_undefined` becomes the integer lane's `None` supply, with `follows` exempting RDX.
- "S7 cost": "`CalleeEntry` (history) still lifts each callee of a caller". S31b's register effect replaces it.
- "S2 as built": "Every producer states `above: Undefined`". S24 adds `Zero` and `Sign` from the body's bytes. `a_staged_call_to_a_carried_callee_is_declared_at_its_carriers_widths` changes premise: a body's implicit zero above a 32-bit write is `Zero`, and callers render the extension. `bits_above_a_declared_narrower_result_are_never_zero` stays: a declaration states `Undefined`. S24 adds `a_body_result_zero_extended_on_every_path_states_zero_above`. D340's two `bits_above_a_call_result_*` tests change callee: `mov eax, edi; ret` states `Zero` above, so their `narrow` leaves RAX unwritten on one return path, which states no fill.
- "S6 as built", rule 3: "Every other unobserved use is `Unread`". It becomes `Unknown(cause)` with a floor (S25).
- doc/adr-scratch-result.md, Owners: "Result bytes, `Fill::Undefined` | r2ssa `lanes` (one record, `BodyBoundary.results`)" becomes the per-lane supply in the open read. "Void, Unproven cause | r2engine `CallBoundary`" stands, and r2types' cause choice goes.
- D212's row: its narrow fix (`integer_undefined` plus the tail block kept) becomes `PassThrough` through the tail, with the outcome above.

## D206

D206 asks whether "a write whose only reader is the return" (Ghidra's `onlyOpUse` positive) is `Value` evidence. Scratch-result Decided 5 deferred it to an ADR on the Value side. This ADR states every `Value` constructor, so it rules on D206.

The ruling: rejected as a constructor. A byte-identical pair defeats it:

```c
void h(volatile int *p) { (void)*p; }
int  k(volatile int *p) { return *p; }
```

Apple clang 21.0.0, `-target x86_64-linux-gnu`, compiles both to `mov eax, [rdi]; ret` at `-O2`, and to the same 7 instructions at `-O0`. The load's only reader is the return in both. D206 would declare `h` with a value.

The measured precision (3,011 of 4,039 source values, 4 source voids, all measurement misses) makes it a useful hint. No hint decides `Value` (AGENTS rule 6). D206's gate becomes a negative engine test: `h` is never declared with a value from its body alone. The ruling is taken, pending the maintainer (Decided 4).

## Rejected alternatives

- Keep the typed three and add lanes as cases. The x87 false voids come from a missing case. A seventh case in `recover_interface` adds a seventh place to miss one.
- Decide in r2ssa inside the seal (this ADR's first draft). Forwarding needs a program-wide component solve, which is a query, and a decision inside each seal holds no answer per component.
- Decide in r2engine at each seal and re-apply in r2ssa (today). The rules live twice, and nothing holds the answer.
- `EntrySummary::passes` (history) beside `preserved_call_carriers` (history) (S16's draft). Three computations of one per-body fact. A callee that saves and restores RAX would differ between them.
- `Read` on a pure pass-through lane decides `Value`. `-fipa-ra` lets a caller read its own value across a callee that leaves the register alone, with `keep`'s bytes.
- `None ⊔ PassThrough = PassThrough` at a call. The caller's bytes survive only some paths, so no compiled caller relies on them.
- A closed-world `Void` for a function nothing calls. No execution reads its result, so nothing proves one.
- D206's positive. The volatile pair above.
- Ghidra's negative (another use means no output). 1,011 false voids (scratch-result, "Rejected candidates").
- A partial format parse narrows the tail. One misread conversion drops a read, which makes a lane `Dead`, which makes a false void.
- A C struct type from the lanes read. `{XMM0, XMM1}` is `struct { double, double }` or `_Complex double` with the same bytes.
- A width from a constant's magnitude. clang compiles `long f(void){ return 5; }` to `mov eax, 5`. The machine's zero above is a fact; the type is not. S24 keeps the instruction's write width through the fold and adds no magnitude rule.
- A held answer from a cut cycle. It depends on which member was asked first. The component solve gives one answer.
- `Result` from one read lane while another written lane is `Unknown`. `{long, double}` returns in RAX and XMM0, so `uint64_t` would claim the whole result.
- `CalleeEntry` (history) with a cheaper lift. It keeps a second owner beside the SSA preserved set and re-lifts what the survey already lifted.

## Decided, pending the maintainer

Each default below is taken so the slices run. The maintainer may reverse any of them.

1. Groups without a declaration spell the prelude carrier struct (`r2sleigh_result_xmm0_xmm1` (planned)) only where a compile test shows the target's compiler returns that struct in exactly those lanes. Otherwise each lane spells a residual.
2. The as-built handed-back `Read(Integer)` arm is measured first, in S16. Where the handed-back lane is a parameter, deleting it spells `r2sleigh_carrier_uN(argK)` and equivalence holds. Where it is no parameter (a narrowing `ret` that never reads x0), the return traps, and equivalence moves `equal` to `residual-trap`. The deletion follows the count.
3. A convention whose result set no row cites complete (`complete: None`) loses `Void`: i386, RISC-V, AAPCS32 and Go headers move to `Unproven`.
4. D206's candidate is rejected as a `Value` constructor (section "D206").
5. DWARF stays first on the result. A DWARF result whose lanes are `None` on every return path keeps its declared type and mints `Dispute { kept: Declared, lost: Body }`. The body never beats DWARF.

## S31a as built (2026-11-11)

What the code said that this ADR did not, and the owner chosen. Rows D314 to D317.

- The decision is held, keyed by the supply the seal hands in. `CallBoundary` is keyed `(CalleeKey, World, Option<Supply>)` and holds `BoundaryResult { lanes, result, premises, disputes }`. `Supply` is the seal's own result shape: declared, return kind, carriers (float, second, `integer_undefined`) and handed-back-only. Section 5 has the decision read `CalleeReads`. That read resolves callees at `Demand::Result`, so a forwarder of a callee's closed-world result (`a_forwarder_of_a_stated_float_result_its_caller_reads_is_never_void`, `a_forwarding_cycle_decides_the_same_whichever_function_is_asked_first`) carries no carrier there, and no default-deny constructor decides it. Reading the closed read instead is the cycle the no-cycle test forbids. So the first seal states the supply and the decision reads only it, `ComponentForwarding`, `EveryWayIn` and `CalleeEntry` (history). Over the census, 644 seals asked 330 (binary, function, supply) decisions, and no function was decided under two supplies. S16's per-lane supply composes a callee's supply at the call; the decision then reads the open read alone (D317).
- Forwarding is one query per strongly connected component of the forwarder graph. `DirectSites(f)` joins the calls to `f` and keeps each lane a call returns into its caller. `ComponentForwarding(f)` condenses those edges (`r2ssa::dense::Reached` and `Condensation`, D412), solves each component on `r2ssa::fixpoint::sparse` (an inflationary join, height `LANES × 134`), and deposits every member. An edge inside a component that reaches no read there is `Cycle`, never dead. `EveryWayIn(f)` is held per function: a dead forwarder is in a later component, so the question ends without a memo. `fates::every_way_in`, its memo and the `Hold::Transient` cut are deleted.
- The edge prune reads the direct calls only: a returned lane is forwarded unless a direct call reads it, or past the typed three while a held lane is already open. The old prune read lanes the same loop was joining, which made the answer depend on caller order.
- Deleted: `fates::decide`, `fates::disputes` and their per-seal call in `View::closed_result`; the guarded `closed` arms of `recover_interface`, now one application of the stated decision; r2types' written-cause choice, now `SourceFunctionInterface::written_cause` beside the facts it reads. `SourceClosedResult` stays the type the seal reads.
- S36's guard stays in the seal: its walk of the lanes outside the typed three runs only where a `Void` is being decided, so the first seal's supply does not carry it, and a decided `Void` yields to a lane that walk finds written (`a_written_x87_result_is_never_void_cold_or_under_the_closed_world`). S16's supply walk over every lane moves it into the supply.
- The one-call minimum, assigned to S31b by the slice table, is built here: a closed-world `Void` needs one call or more, and a loader call a cited row states reads nothing (S22, r2abi `loader_call`) is one, so the 9 census `_fini` stay `void`. A written result's `Unread` moves no C, so only the program's own calls decide it, as S7's cost rule had it. `an_entry_input_lane_nothing_calls_keeps_its_open_result` replaces the void test of a function nothing enters.
- The no-cycle test: `Db` names the query each frame runs, and `Db::defect` counts a forbidden dependency. `Resolved` at `Demand::Arity` under a `call-boundary` frame, or one function's boundary inside another's, is a defect. `a_call_boundary_reaches_no_closed_seal` asserts 0 over five fixtures, and `mutants_s31a.py`'s `a-boundary-reads-a-closed-seal` shows it red.
- Closed-world coverage of loader writes is positive. `References::read_words` takes a stated word, and a `Resolver` write names its resolver, which escapes. An `Unknown` write, or a non-word write whose target is code, is recorded in `Coverage::unstated`, and `Escapes` refuses on it. r2image states two kinds the deny list skipped: `WriteKind::Reserved` for the loader's GOT words (x86-64 psABI 5.2, AAELF64; MIPS's whole table stays `Unknown`), and `WriteKind::Copy` for `R_*_COPY`, whose bytes name this image only through exported definitions.
- Measured cost of the refusal: every dynamic census binary held one 16-byte `Unknown` (the reserved GOT words), and 33 of the 35 DecBench builds held `R_X86_64_COPY` writes besides. With `Reserved` and `Copy` stated, the refusal costs 0 of the 23 census binaries and 0 of the 35 DecBench builds.
- The one way in the ADR lists that no fixture can isolate, a call count one short, is tested on its predicate (`every_call_read`).

Gates, parent S17 (`d4a8999e3`; tests, census, structure and mutants again on the restacked `c27790b8a`), Mac (contabo was held by another session's job):

- Tests: 2,191 pass in the touched crates (r2abi, r2image, r2source, r2ssa, r2types, r2engine, r2dec); clippy `-D warnings` clean over the workspace; Dylint 8, the baseline; `excessive_nesting` 445 to 444 (the direct join's loop moved into a function of its own), `long_comments` 2,485 to 2,484.
- Census: 444 goldens, 4 move, all the one-call minimum: `_dl_relocate_static_pie` in `branchy_gcc_x64_O0`, `hashes_gcc_x64_O2` and `shapes_gcc_x64_O0`, and `fcn_401270` in `hashes_gcc_x64_O2_stripped`, from `void` with the closed-world premise to `r2sleigh_result_u64` with `unproven (EntryInput)`. Nothing calls them, so no fact decides their result; glibc declares them `void`, which only a declaration states. The coverage sweep's three pinned `_dl_relocate_static_pie` go from 0 to 2 gapped obligations (the residual return), and the three `_fini`, `void` since S22, from 2 to 0; `coverage-baseline.json` records both.
- Equivalence: 13 records leave `equal` for `residual-trap`, every one a function nothing in the program calls (the harness reaches it by address; traced `0 calls` on `total_add` and `and_chain_effect` gcc-O1): x86-64 `and_chain_effect` gcc-O1/O2 and `total_add` clang-O1/O2 and gcc-O1/O2; aarch64 `and_chain_effect` gcc-O1/O2 and `total_add` clang-O0/O1/O2 and gcc-O1/O2. D213 made them `void` from no call at all, which section 3 rejects; they return to the residual they had at #355, owner P7 (the result proof; the ratchet takes ROADMAP items, not rows). No other record moves on either target. Source-gold (`void_soundness` 0 false voids in headers and externs, `scratch_void`), certification, the radare2 differential and CI's timing gate pass.
- Mutants: `mutants_s31a.py` 15 of 15 killed (the 13 ways in, the closed-seal read, a decided void over a written lane); `mutants_d213.py` 20 of 20, its decision mutants retargeted at the held decision, `nothing-called-is-never-decided` inverted to the one-call minimum and `a-loader-call-is-no-call` added. Below 4 GiB a 4-byte window holds every 8-byte word's entry, so the 8-byte way in is tested on an image above it (`a_pointer_wide_word_above_four_gib_names_its_function`).
- Cost: release, median of three, instructions retired on the Mac, parent S17 `d4a8999e3` against this slice; every output byte-identical: bash `0x2e630` `aa; pdd` 14.357 to 14.347 G (D153 bound 15.43 G); pumasim `0x3b6b20` `aa; pdd` 66.357 to 66.356 G (head bound 66.40 G); pumasim `0x23fdf0` `pdd` 24.375 to 24.385 G; 0pack `0x62ecf0` `pdd` 15.37 to 15.38 G. Peak footprint: bash 65.1 MB both, pumasim `aa` 205.4 to 204.5 MB, 0pack 220.3 to 224.3 MB (+1.8%); pumasim cold spreads 215 to 238 MB run to run on both sides. A cold `pdd` asks no `CallBoundary`, so the held decision moves nothing there: `outside_resolved`'s second preparation of a function whose result owner now states a result is a supply change, which S16 measures (D226). The bound per cold `pdd` is two preparations of each function the `Demand::Result` closure reaches (`CalleeReads`, then `outside_resolved` where an owner outside its component states a result), plus a cycle's fixpoint rounds.

## S18 as built (2026-11-11)

What the measurement said that the slice's plan did not, and the owner chosen. Rows D241 to D244.

- The plan named uncited rows as the cap. The split (section 4, "What caps the closed world's yield") says otherwise: of the 73 undecided class C functions, an unknown way in touches 71, an unread lane 45, an uncited row 41 and forwarding 39, and no cause holds more than 5 alone. Citing every row has a measured bound of 1 function at the parent S31a `c183bdf75`. The rows are built because they are this slice's and r2abi's, and their yield is that 1.
- The 4 `void-closed` the plan counted are not class C. They are `mbiter_multi_reloc` and `mbuiter_multi_reloc` in cmp and sdiff (O2-noinline), which no call reaches. S31a's one-call minimum moves them to `Unproven`, so the parent's count is 0 of 102.
- `Escapes` is not changed. Skipping its image refusals yields 1 function at the parent (bzip2 `uInt64_toAscii`). At `19ff0d899` it yielded 5, and 4 of those were diff's `set_color_palette` and `finish_output`, called only from `main`'s unwalked case blocks: the refusal was right. The two causes of `code no body holds` go to their owners as D244.
- The rows (D242). 398 rows of `types.sdb.txt` and 20 of `types-linux.sdb.txt` move to `types-posix.sdb.txt` and `types-glibc.sdb.txt`. Each is respelled from the declaration glibc 2.39's header gives under the mode its source names: 351 under `-std=c17` (ISO C17), 54 with `_POSIX_C_SOURCE=200809L`, 4 with `_XOPEN_SOURCE=700`, 9 with `_GNU_SOURCE`. A row keeps its scope: `a_scope_states_each_name_once` holds, so a glibc row that ISO C or POSIX states (`_Exit`, `waitpid`, `sigaction`) stays glibc's where libSystem's or bionic's table has its own.
- The respelling changed 91 of the 418 prototypes radare2 stated (`long int` read as `long`). On each of glibc, bionic and libSystem 56 rows gain a sized type (`arithmetic`, `floating_point` (external) and `func` were radare2's spellings). 5 change a width on glibc and bionic (`readlink` returns `ssize_t`, `strndup` takes `size_t`, `random` returns `long`, `wcstoimax`, `wcstoumax`) and 8 on libSystem, where `chmod`, `fchmod` and `umask` take its 16-bit `mode_t`. `fwscanf` and `swscanf` state their format, and `quick_exit` is noreturn. No row loses a size on any of the three.
- 123 rows stay radare2's, each named with its reason in `data/uncited-rows.txt`, which a test lets only fall. 62 no glibc header declares (BSD, Darwin, Swift, gnulib, the `<math.h>` macros). 22 glibc declares only under `_GNU_SOURCE` while every library reads the portable table (`dcgettext`, 287 sites in the class C callers, `getopt_long`, `bzero`). 7 take or return a record or an array typedef by value. 5 take a function pointer the row reader does not spell (`qsort`, `bsearch`, `signal`, `atexit`, `at_quick_exit`). `basename` has two declarations.
- 26 of the 123 were moved and taken back after the census over the 35 DecBench builds (420 functions moved, residuals up in 19 builds, find 1,199 to 1,266). `open`, `open64`, `openat` and `prctl` are variadic with no format, and r2dec renders a `Tail::Variadic` call as `CallNotRendered` (`missing_format_parameter`): 52 `open` and 11 `openat` sites, and the wrappers that forward to them. 22 rows name a record through a pointer that radare2 spelled otherwise: `void *` (`stat`, `fstat`, `lstat`, `sigprocmask`, `utimes`), a bare tag (`localtime`'s `tm *`) or no `const` (`bind`), and a prototype naming one renders every parameter `uint64_t` (D151): 31 `stat`, 28 `fstat` and 10 `lstat` declarations. Their citations are right and their renderers are not ready, so they wait on those owners.
- `scripts/audit_abi_rows.py --cc gcc`, which CI runs, compiles each cited row of the two tables that names a header against it: `__builtin_types_compatible_p(__typeof__(name), row)` under a mode the row's comment names, after the headers the standard's synopsis lists first (`<stdio.h>` for a `FILE` in `<wchar.h>`) and through the public wrapper of a glibc fortify header. A row citing GCC's `builtins.def` (`__sprintf_chk`) names no header that declares it and is not compiled. The moved rows stay under the script's return check too.
- A second witness for the portable move: Apple clang with libSystem's headers, under the same modes, declares 503 of the 506 compiled portable rows as spelled. The 3: `setstate` takes `const char *` there, and `mkdtemp` and `nl_langinfo_l` sit behind other macros.
- D151's rows, from the same probe on the glibc 2.39 host: `__overflow` and `__uflow` (`<stdio.h>`), `wcwidth`, `__ctype_get_mb_cur_max`, `dup2`, `fchdir`, `fdatasync`, `fork`, `fsync`, `sysconf` and `getpagesize` are glibc rows, since bionic's table states its own; `getchar_unlocked`, `putchar_unlocked`, `endgrent` and `endpwent` are portable. The 7 fortified string builtins leave radare2's table with `__stpcpy_chk` and `__mempcpy_chk` added, cited to GCC's `builtins.def`; GCC 13's `__builtin___*_chk` types agree with all 9. `re_compile_pattern` (external), `re_search` (external), `re_match` (external), `re_set_syntax` (external) and `gnu_dev_makedev` (external) still have no row: they take a record pointer or a type r2abi does not size.
- `mode_t` (D243). `Width::KernelMode` reads `CDataModel::kernel_mode_bits`: 16 on i386 and 32-bit Arm, 32 on x86-64, AArch64 and RV64 (Linux `asm-generic/posix_types.h` and the two overrides; bionic `sys/types.h` types `mode_t` as `__kernel_mode_t`). bionic's `mknod`, `mknodat`, `mkdirat`, `fchmodat` and `__umask_chk` place their mode.
- The bionic guard rows (D243). `guard_row` states bionic's x86 canary slot, `%fs:0x28` and `%gs:0x14`, from bionic's `tls_defines.h` (`TLS_SLOT_STACK_GUARD 5`) and LLVM's `getIRStackGuard` (Android from API 17). bionic's `__stack_chk_fail` moves from radare2's `types-android.sdb.txt` to the cited table, from `private/bionic_ssp.h` and its definition's one call to `async_safe_fatal`.

Gates, measured against S31a `c183bdf75` on the Mac with release r2s; the branch was then rebased onto S20 (`ccacf5df3`, restacked as `626fcb388`), where the touched crates' tests and the class C grade were run again:

| | parent | S18 |
|---|---|---|
| `void-closed`, 102 class C source voids | 0 | 1 (sdiff `checksigs`) |
| `scratch_void.py`, 35 builds: `void-closed` source void, source value | 0, 0 | 1, 0 |
| `scratch_void.py`: `void-open` source void, source value | 247, 2 | 247, 2 |
| `scratch_void.py`: `VOID LOST` against the recorded baseline | 25 | the same 25 |
| `void_soundness.py`, 166 builds: header false voids, extern false voids | 0, 0 of 2,166 | 0, 0 of 2,166 |
| Census, 444 goldens | | 0 move |
| Census, every function of the 35 DecBench builds | | 152 functions move, residuals 7 fewer, refusals unmoved |
| Release `pdd`, instructions retired, median of 3: pumasim `0x23fdf0`, 0pack `0x62ecf0` | 24.403 G, 15.403 G | 24.412 G, 15.408 G, output identical |

- On the PR's parent S20 `626fcb388` and this head: `void_soundness.py` exits 0 (0 headers, 0 of 2,166 externs); `scratch_void.py` counts `void-open` 249 source void and 2 source value on both, `void-closed` 0 and 1 (0 source value), no lost void, and exits 1 on both on the closed floor alone (249 and 250 under the 253 the baseline records).
- With D151's rows on S20: the DecBench census moves 362 functions against the head without them, residuals 8,919 to 7,728, refusals 87 unmoved. 74 `__ctype_get_mb_cur_max`, 43 `__overflow`, 32 `fchdir`, 20 `getpagesize`, 16 `wcwidth`, 9 `sysconf` and 7 `fork` calls render where the import had no declaration, and the callers' results follow. `void-open` rises 249 to 254 source void with 2 source value unmoved, `void-closed` stays 1 and 0, `void_soundness.py` exits 0, and `scratch_void.py` exits 0 (255 over the closed floor 253). The glibc 2.39 host compiles all 574 cited rows of the tree before these rows with 0 errors.
- The 5 new open-world voids are diff's `pr_context_hunk`, `pr_forward_ed_hunk`, `pr_unidiff_hunk`, `print_ed_hunk` and `print_normal_hunk` (O2), all source void. `print_normal_hunk` (`0xcd00`) read by hand: its 4 `__overflow` calls render, no residual is left, and its returns follow the canary check, whose residue is undefined (scratch-result case 3).
- bionic, `ls-toybox` (AArch64), parent against head: 48 functions move, residuals 3,831 to 3,779, refusals 22 unmoved; `mknod`, `mkdir`, `chmod`, `fchmod` and `__umask_chk` calls render their mode where the parent left `CallNotRendered`.
- Not run: `mutants_d203.py` with its `void-row` mutant retargeted at `types-posix.sdb.txt`. It needs the Linux source-gold corpus; `test_scratch_void.py` shows only that the edit applies once.
- The first glibc 2.39 run of the prototype check (CI, GCC 13) passed 547 of 574 cited rows. The 27 failures were the probe's: a missing synopsis header, a fortify header included directly, 4 XSI rows probed under POSIX, 5 asm-redirected names. No prototype was wrong.
- `scratch_void.py` exits 1 at S31a and on the S31a-based head on the same lines: 25 lost voids and the floors (open 247 under 272). They moved between s10-win64 `505319748` and S36 `19ff0d899` (bzip2 -O0 `BZ2_blockSort` is `void` at the first and `Unproven(Written)` at the second), and `decbench_baseline.json` and `known.txt` were not updated there. This slice does not rebless them.
- The 152 moved DecBench functions, each kind read: `memchr` takes `const void *` (ISO C17 7.24.5.1; 32 declarations), `write` takes `const void *` (22) and a record field read through it follows, `mmap`'s offset is signed `off_t` (12), `fchmod` takes unsigned `mode_t` (5), `strtoull` returns `unsigned long long`, `readlink` takes `size_t` and returns `ssize_t`, `strndup` takes `size_t`, and gzip's 2 `modf` calls render where radare2's `floating_point` (external) row stated no prototype. sdiff `checksigs` (`0x4b20`) is `void` and its `return r2sleigh_residual_u64(1)` is `return;`: the import calls after its 4 call sites state fixed prototypes, so three result lanes go from unknown to dead.
- The moved causes on the 35 builds: `Unproven(Written)` 985 to 978 source void, `Unread` 5 to 12, `EntryInput` 137 to 136. A cited fixed prototype stops a call reading lanes past it, so a closed-world read reaches further before it stops. No source value becomes `void`.

## S25 as built (2026-11-11)

What the build found that the plan did not, and the owner chosen. Rows D214, D225, D326 to D329, D282 to D284.

- Finding 11 (D326). `SourceCallBoundaryFact::arguments_complete` states that each listed argument reaches the call, and the certificate reads it to show the registers a caller wrote. It bounds no arity. The arity verdict is `arguments_proven`, read through `may_read_unlisted`: `handed_to`, `read_only_by`'s `CallUse` arm and the formal dependence read it. The two fields differ at one constructor (`adopt_convention` with no callee statement), so neither is deleted.
- The circular proof it ends. Under `aa` a body is recovered again with its own last interface in the context, so `own_parameter` was false for a slot the last round left unread, the count at an indirect call ended there, and the slot stayed unread. A cold `pdd` already minted the floor. Both now mint `HandedOn(Indirect)`.
- Finding 2 (D327). `DeadPhis::unobserved_values` cannot answer during recovery. The obligation inventory holds every definition that reaches a return whose interface is unproven as unsupported (`taint_incomplete_boundary_inputs`), and recovery runs before that interface exists: `xor edx, edx` and gcc -O0's dead home copy were both held by it. The inventory now states `unmodelled()`, the instructions unsupported for a reason of their own. `ProvenProgramObservations::proven_unread` is: no observation depends on the value, and it is outside the closure of the unmodelled instructions' inputs. Cost: one more `O(V + E)` closure, only in a body that holds an unmodelled instruction.
- Finding 3 (D328). `FrameReach::escaped_incoming` states the entry offsets at or above the entry stack pointer that escaped addresses point at, or that one is unplaced. A value the frame places is classified by its own offset; only an unplaced value inherits from its inputs. Recovery counts an offset where it is an argument's place: a stack argument, or a home that holds its position's entry register. MSVC keeps locals and shuffled copies in the home area, and such a home is the body's slot: counting every offset at or above the entry pointer floored 128 of 1,009 recoveries on hello_gs, and the argument-place rule floors 6 functions. The cause is `ArgumentAreaEscapes`; a proven variadic tail is exempt, since its cursor is that escape.
- Finding 8 (D329). `ArgumentArea::unknown` (history) carries three cases to the floor cause `ArgumentAreaRead`, whatever the register sections hold: a read crossing two slots, a read whose address the frame places only up to an index (`indexed_stack_address_root_of`), and a read that may be of the area whose value is neither observed nor proven unread. A read with incomplete provenance asks the memory annotations whether any names the area.
- `CallReads` (D282). One type, three constructors by callee statement: `exact` (a complete, fixed interface: its registers, the reserved stack and each stack slot), `placed` (a library row, built by r2engine `Placement::reads`) and `every_location` (the default). It replaces r2engine `ImportReads` (history) and `FormatTail`, r2ssa `unknown_call_takes` (history) and `argument_takes` (history), and `SourceMachineContext::call_argument_area` (history). `CallEffect.takes`, slot promotion's `CallArguments` and `FrameReach`'s call areas read it. `handed_to` and `read_only_by`'s `CallUse` arm read the boundary's verdict of the same statement (`may_read_unlisted`), which adds whether each stated argument reaches the call.
- Not moved onto `CallReads` (D283): `uncertified_call_reads` (history) and the boundary's own argument list. The first is what the rendered text performs at a call, keyed by value class, since copy forwarding renames a `CallUse` input. Moving it needs `CallUse` to name each input's register, which it now does (`storage`); `uncertified_call_reads` (history) is replaced by `unpassed_call_reads`, still read off the boundary's argument list (D283 open).
- Frame escape keeps three walks (D284). Slot promotion and the canary decision run in `function/build.rs` on `SSAFunction` operations, before the graph, the prep facts and the object model exist. `FrameReach` runs on those. Promotion's walk also depends on which places it promotes. One owner needs a walk at the build stage that states escaped entry offsets, which `FrameReach` maps to objects.
- The cycle's world. D326 gives a function whose untouched register reaches a call of unproven arity a floor that a member of its component owns, so `least_fixpoint` settles it. `Cycle::resolve` read members in the open world while `closed_alone` and `outside_resolved` seal in the closed one: 36 callers of hello_gs `fcn_140006150` (external) declared `r2sleigh_result_u64` beside its `uint64_t` header. It reads in `world_of(demand)` now, one read per member. A closed read asks `CallBoundary`, which reads `CalleeReads` and never `Resolved` at `Demand::Arity`, so no query cycle forms; S31a's no-cycle test holds.
- D225, taken here because S25 makes more floors. A floor callee mints no call-site interface, so r2types applied no callee signature and r2dec spelled the extern from the call's classes. `apply_callsite_callee_signatures` applies the header projection where the site has no interface and the callee's arity is a floor; r2dec spells it through `Prototype::of_projection` and decides nothing. hello_gs mismatching extern result lines: 26 at the parent, 19 here.
- D214. r2ssa `edge_fold` folds a block's branch and select conditions under each in-edge (this block's merges take that edge's arm; the in-edge's own branch states its condition; 64 operations per condition and edge; anything else is unknown and the arm stays read). `bytes::closure_under` and the inventory's liveness walk carry the in-edges a value is read under, so `DeadPhis::unobserved_uses` holds an arm no path reads and r2dec binds and copies nothing on it. clang 18.1 -O1 `table_walk` renders two parameters and no entry-ECX read; `main` passes two arguments. The gate is met up to D227: equivalence `manual_limits.c::clang-O1::main` leaves `never-assigned` and still traps at its return, an unproven two-register result (`unproven-return`), blessed with that cause.
- Cost. Release, instructions retired, median of 3, against master `ca413c45c`: bash `aa; pdd @ 0x2e630` 14.418 G to 14.416 G, pumasim `aa; pdd @ 0x3b6b20` 64.473 G to 64.497 G (+0.04%). Cold `pdd` is over the 0.3% gate: 0pack `0x62ecf0` 15.455 G to 15.523 G (+0.44%), pumasim `0x23fdf0` 23.953 G to 24.082 G (+0.54%). A release bisect puts all of it on D214: the commits before it measure 15.449 G and 23.944 G. D214 first cost +0.89% and +1.58%, since every byte closure, the liveness walk and r2dec's merge copies carried per-edge sets. `edge_fold::narrows` folds each block once per inventory, and where no fold drops an in-edge the walks are the plain ones and `DeadPhis::arm_read` asks nothing. With the fold check forced off pumasim measures 24.059 G, so the fold is 23 M of the 129 M left; the rest is D214's dead-arm bookkeeping, not attributed (D344).
- A saved tail register handed to a call stays a tail (`TAIL_KEPT`): a variadic header drops no argument, so `read_only_by` denies there only for a home.

## S16b as measured (2026-11-11)

D226 asked for one preparation per function on a cold `pdd`, output byte-identical to S16. Measured on S39 `39ff8eda9` (S16's code), release, Mac. No code is kept.

- Cold pumasim `pdd @ 0x23fdf0` is 24.71 G and 1.39 s. It makes 145 preparations: 107 alone (0.54 s) and 38 second ones (0.28 s, 4.9 G). `0x2312c0` is 0.20 s alone and 0.19 s again (3.4 G each).
- The gate is 20.02 G. Removing all 38 second preparations gives about 19.8 G. That leaves 0.2 G for finding the owners, so `0x2312c0` must be built once and nearly every other second preparation must go.
- One preparation of the 146 splits into `construct` 0.74 s (65%), `SSAFunction::seal` 0.08 s (7%) and `collect` 0.31 s (27%). `construct` is one SSA build that recovery reads and the seal keeps. The callees' statements enter that build (`CalleeBoundaries`, `correlate_call_site_interfaces`), so no part of it is shared between the alone and the stated preparation.
- The owners are a fact of the alone build. `result_calls` reads the live-out values of the SSA, after `recover_interface` decides whether the result is unproven (`returned_result`, `direct_return_result`, `written_bytes` (history), `defines_nothing`). A probe that stops after recovery still pays 65% per function: about 23 G.
- A re-seal inside one `resolve` (the closed world's `seal_first` pattern) saves the first `collect`: about 1.3 G, to 23.4 G. It needs the owner graph before any seal is dropped, so Tarjan's search would hold seals. Not built.
- A raw backward walk was run in shadow beside the alone read: the last writer of the integer and float lanes at each return, direct tail targets, none where a call is indirect. It costs 1.9 ms over 107 bodies (0.03 G). Two cuts were run on pumasim, neither kept.
  - Cut 1 (one definition per return, tail blocks walked): 19 of 107 functions differ. Cut 2 (every reaching definition, returns only): 17 of 107, and 5 of 23 on 0pack `0x62ecf0`.
  - 12 functions miss their owners in both cuts, `0x2312c0` among them. All 12 dump the same shape: the integer lane's last write is the body's own, and the float lane holds a callee's bytes. Read on `0x35ae60`, that write is the stack protector's `xor rax, fs:[0x28]`. `lanes` records it as `Fill::Undefined` where `stack_protector::decide` decided the check, so the integer lane holds nothing and the callee owns the result.
  - `stack_protector::decide` proves the check on the SSA function: frame definitions, a slot stored once, both guard reads, under `Premise::UbFreeSource`. A copy of it on lifted blocks is a second owner of that proof, and a weaker pattern names an owner where the proof refuses.
  - The other differences moved with the cut: 7 in cut 1 (6 from walking tail blocks), 5 in cut 2 (4 from taking a merged definition, which the alone read states as a register). The two cuts were not combined, so the count with the 12 set aside is not measured.
- Stating a different owner set is sound and moves statements: a missed owner leaves `0x35ae60` `Unproven` where S16 resolves it `Void`.
- S16 against S18 `5fa7c9dc3`, one run each (medians of 3 are in "The cold step, bisected"): cold pumasim 24.46 to 24.71 G, 0pack `0x62ecf0` 15.47 to 15.66 G, bash `aa; pdd @ 0x2e630` 14.38 to 14.40 G, pumasim `aa; pdd @ 0x3b6b20` 66.38 to 66.79 G. Under `aa` the alone read is the `CallBoundary` supply (D317) and names the arity owners, so one preparation does not apply there.

The bound stays two preparations per function the `Demand::Result` closure reaches, plus a cycle's rounds.

## The cold step, bisected (2026-11-12)

Every PR head from #360 to #372 was built in release and measured on the Mac (`/usr/bin/time -l`, instructions retired, median of 3, one `heavy.sh` lock).

| PR | Head | pumasim `pdd @ 0x23fdf0` | 0pack `pdd @ 0x62ecf0` | bash `aa; pdd @ 0x2e630` | pumasim `aa; pdd @ 0x3b6b20` |
|---|---|---|---|---|---|
| #360 s10-win64 | f26030869 | 19.95 | 15.47 | 14.31 | 66.46 |
| #365 s37-view-lint | 33222faf2 | 19.91 | 15.38 | 14.34 | 66.40 |
| #366 s36-false-voids | ec94ec1bf | 24.46 | 15.43 | 14.34 | 66.46 |
| #370 s18-cited-rows | 5fa7c9dc3 | 24.45 | 15.49 | 14.38 | 66.42 |
| #371 s16-result-pass | 64d75c27d | 24.67 | 15.68 | 14.44 | 66.88 |
| #373 master | ca413c45c | 23.94 | 15.44 | 14.42 | 64.46 |

- The step is #366, and f57e1cb57 is its one commit that touches a crate. #361 to #365 and #367 to #370 each move pumasim cold by under 0.04 G.
- Mechanism, read from `R2DEC_TRACE_REFUSAL=1` evidence at #365 and #366. `0x2312c0` (`Gui::languageChange` (external), 810 blocks, 17,867 bytes) calls `0x3f0010` (`QStringData::deleteSelf` (external)) at `0x235866`, then runs `mov rax, [rsp+8]; xor rax, fs:[0x28]` at `0x23586b` and returns. Its integer lane holds the stack protector's residue, and XMM0 at its return holds what that call left. At #365 its alone read is `Void`. At #366 the float-lane walk of `unheld_lane_written` makes it `Unproven` with cause `Returned(Direct(0x3f0010))`. `outside_resolved` resolves `0x3f0010` (`Void`) and prepares `0x2312c0` again: 1 SSA build to 2. The call to `0x3534e0` (`QTabWidget::changeTab` (external), header `r2sleigh_result_u64`) stays unstated in that second build; `0x3534e0` is first prepared at #371, where S16 names it an owner too. `0x2312c0`'s own header is `void` at #365, #366 and master, and the root's extern of it is `uint64_t _ZN3Gui14languageChangeEv(uint64_t)` at every head.
- Counts on pumasim cold, #365 to #366: interface recoveries 124 to 135, SSA builds 133 to 144, functions prepared 93 to 101 (8 new owners). Built twice goes 37 to 40: `0x2312c0`, `0x2f2cc0`, `0x30f950` and `0x335830` go from once to twice, the new `0x230db0` and `0x35ae60` are built twice, and `0x333bf0`, `0x333d70` and `0x376450` are built once where they were built twice. 0pack `0x62ecf0` builds 19 functions 20 times at both heads.
- With the float-lane walk skipped, #366 measures 19.99 G (4.47 G lower) and builds 133 times, as #365 does. Its output moves 420 lines against #366: `Gui::Gui` is `void` again. That is a `void` S36 cannot prove (its last call is to an import that states no result), so the walk stays. The 4.47 G is not split per function at #366; S16b's split at S39, with two owners stated, puts `0x2312c0`'s second preparation at 3.4 G.
- S16's own deltas, #370 to #371. 0pack cold +0.19 G: 19 functions and 20 builds become 24 and 28 (5 new owners; `0x48901c`, `0x49274a` and `0x5f8060` built twice), and `outside_resolved` rises from 0.8% to 1.8% of samples. pumasim `aa; pdd` +0.46 G: the build count is 1,739 against 1,740, so the cost is per preparation; `r2ssa::rename::append_call_boundary_defs` rises from 129 to 173 of 8,068 samples (probably the per-lane call definitions, 0.5% of the run). Sampling noise on the loaded machine is 2%, so that attribution is not exact.
- Profile of pumasim cold at #371 (samply, 5,034 samples): `outside_resolved` is 16.4% inclusive, about 4.0 G (S16b's timed split gives 4.9 G). Inside it the SSA build (`from_blocks_for_decompile_with_interface_and_control`) is 33%, the final `collected` 21%. Recovery's own fact collection (`collect_with_context` under `recover_interface_inner`) is 19% of the whole run.

What was tried against the 2% gate (20.32 G), and why none lands:

- An ordering hint from a raw backward walk, with today's second preparation kept where the SSA disagrees. It needs an accept check that yields the alone read's owners from the build against the predicted owners. `construct` hands each stated owner's interface and preserved carriers to `CalleeBoundaries`, which the SSA build reads, so that build is a different SSA and cannot state them. Without the check a wrong prediction moves output.
- The hint's yield, scored on S16b's log at S39 for the shape S36 made: 10 of the 38 second preparations are predicted (258 ms of 299 ms), and 12 functions are predicted an owner the alone read does not name (145 ms of wasted preparation, `0x23da20` alone 95 ms), before the extra owners those predictions resolve.
- Reusing the alone SSA build for the second preparation saves at most its 33%: about 1.3 G, to 23.4 G. Skipping the first `collect` saves about 1.3 G ("S16b as measured"). Both together miss the gate.
- The register effect of section 5 does not decide it cold: an inner callee with no held effect overwrites nothing known, and `0x2312c0`'s other owner at S16, `0x3534e0`, makes calls.

Master is lower than #371 through S38's fixed hasher alone; its output on the four commands is byte-identical to #371's and `0x2312c0` is still built twice.

So the second preparation is the cost of a default-deny `void` on the float lane: `0x2312c0` is `void` at #366 only because `0x3f0010` states `Void`. No code changes here, and D226's gate stands failing.

## S24 as built (2026-11-12)

What the code said that this ADR did not, and the owner chosen. Rows D322 to D325.

- `above` (gap G1). r2ssa `lanes::above` reads each return path's bytes above the joined width: `Zero` or `Sign` where every byte above is that fill alone on every path, else `Undefined`. `recovered_result_over` collects the paths beside `signed`. A path that leaves no defined byte, a returned value narrower than the slot, a stated extension (`Widened`) and a joined fill state nothing. O(paths × bytes), inside the walk that already reads them.
- The fact travels in the contract: `SourceFunctionInterface::result_above` (set by recovery alone, so a declaration stays `Undefined`), read by `result_width()`, which the three call-site copiers already use, and `ResultPlace::above` for an unproven result's carrier. A tail keeps its callee's fill only where every direct return states the same one.
- A cycle's seed is its optimistic start: `seed_result` skips the cyclic calls without lowering the fill, and `resolved::join` lowers it to `Undefined` where a read disagrees. Lowering it at the skip made a member's read (`Zero`) differ from its assumption for ever (`under_aa_a_member_stating_its_result_keeps_it_while_its_arity_is_open`).
- The write width of `mov r32, imm32` (D74). The loss is no fold of ours: Ghidra's `ia.sinc` writes B8+r as `CRmr32 = imm32`, and `CRmr32` exports the 64-bit register, so the lift's first operation was `RAX = COPY imm:8`. The vendored text now reads `Rmr32 = imm32; build check_Rmr32_dest`, the text of its `C7 /0` sibling (`vendor/README.md`; Ghidra master still has `CRmr32`, and the two leave one machine state). `lanes` then records four data bytes and the convention's zero fill. No rule reads a constant's magnitude: `movabs rax, 5` stays eight bytes.
- The silent `void` (D74). pigz `0x4044b0` is gcc's `alloc.part.11`: `xor edx, edx; lea rsi, "not enough memory"; mov edi, 12; xor eax, eax; call try_throw_`, with no return path. `returned_result` made a body closed by calls that never come back `Void`, the one `Void` no constructor of section 3 proves. The contract keeps `Void` as what a call to it leaves, since `Unproven` there mints no call contract and its seven callers lose the call. `SourceFunctionInterface::no_return_reached` states the rest: r2types projects the header and the callers' extern as the carrier word with the cause "no return reached".
- Gap G19 is refused. gcc merges the scrub with a C zero. gcc 13.3 `-O2 -fstack-protector-all` compiles `unsigned n8(const unsigned char *s) { unsigned r = 0; volatile char b[8]; b[0] = 1; if (*s) r = s[1]; return r; }` to one `xor eax, eax` after the guard store, checks in RDX, and returns that zero on the path that skips the load. In `n1` (`for (i = 0; i < 64; i++) b[i] = s[i];`, `-O1`) the scrub is the loop's index (`movzx edx, [rdi + rax]`), and in `g` (`printf("%d\n", x)` after the prologue, `-O2`) it is the vector count in AL before `call __printf_chk`. An `Undefined` scrub would make the returned zero a residual. scratch.rs `a_guard_scrub_a_return_reads_is_the_returned_zero` holds the bytes.
- Groups: the decision is built, the carrier typedef is not (D325). r2ssa states `SourceResultCarriers::float_second`, the lane the cited `follows` row puts after the float one (`site_boundary::ResultLanes::after_float`, read by recovery and by the callers' join), where `lane_supply` finds a written byte at a return. r2engine `BoundaryResult::decided` decides no lane where the float lane and that lane are both read: the result stays `Unproven`, and each lane spells a residual (Decided 1's default). The direct join (`forwarded_lanes`) forwards the lane after the float one where a call reads or returns the float lane; its shortcut joined every lane past the typed three `Unknown` once another lane was open, which hid the read of XMM1 behind `p_f3_chain_c`. A lane it does not forward is still joined `Unknown`, never dead. Forwarding every lane past the typed three cost 0.39 G on bash `aa; pdd @ 0x2e630` (14.479 to 14.867 G): each kept lane is an edge of the forwarder graph, so `ComponentForwarding` solves more callers. `float_second` is the lane's dense id, so r2engine reads no convention view for it.
- The compile test for the carrier, Apple clang 21.0.0, `struct { double xmm0; double xmm1; }` returned by value at `-O1`: `-target x86_64-linux-gnu` returns it in XMM0 and XMM1, `-target aarch64-linux-gnu` in d0 and d1, `-target x86_64-pc-windows-msvc` through RCX in memory. AArch64 returns `struct f3 { float a, b, c; }` in s0, s1 and s2, three lanes at four bytes, a different shape. The rule reads one follower: an HFA's q2 and q3 are not in `float_second`, so a caller that reads q0 and q2 alone still decides q0. Spelling the typedef needs a result kind r2dec returns and reads by member; `Pair` is one integer across two registers and compares whole storages. It is D325's open part.

Gates, parent master `ca413c45c`, Mac release:

- Tests: 2,746 pass in the touched crates (r2abi, r2source, r2ssa, r2types, r2engine, r2dec, r2s with the goldens) and 195 in r2sleigh-lift; clippy `-D warnings` clean over the workspace; Dylint 8, the baseline; `structure-report.sh` and the comment runs unmoved.
- Engine tests: `a_body_result_zero_extended_on_every_path_states_zero_above`, `a_body_result_one_path_never_writes_states_nothing_above`, `a_returned_constant_is_as_wide_as_the_instruction_that_wrote_it`, `a_body_no_return_path_leaves_is_never_void`, `a_guard_scrub_a_return_reads_is_the_returned_zero`, `a_float_result_beside_a_written_and_read_second_lane_is_no_double`; `bits_above_a_declared_narrower_result_are_never_zero` unchanged. Unit: `the_fill_above_a_result_is_stated_only_where_every_path_agrees`, `a_lane_the_prune_does_not_forward_is_unknown_never_dead`, lift `a_32_bit_immediate_move_writes_the_doubleword_and_widens_it`. 20 expectations in older tests move from a 64-bit to a 32-bit result, each a `mov eax, imm` body.
- Census: 24 goldens move. 29 headers `uint64_t` to `uint32_t` and 12 `r2sleigh_result_u64` to `_u32`. Each named source function is `int` or `uint32_t` (`fnv1a32`, `classify`, `nested`, the branchy `gate_*`, checked against `tests/corpus`, `tests/gold` and `tests/fixtures/src`), and the `fcn_` rows are their stripped twins; `deregister_tm_clones` and its stripped twins are glibc `void`, an unproven carrier on both sides. 17 `_start` and `entry0` headers `void` to `r2sleigh_result_u64`, "no return reached". Residual lines 15 to 10: manual_limits_O0 `_main` loses five `| r2sleigh_residual_u64(n) << 32` after AArch64 callees that write w0. The 9 gap lines move only their operation index (one more operation per `mov r32, imm32`).
- Hand-read, `r2s -q -c 'aa; s <f>; pdd'`: the AArch64 gcc -O1 `struct f3` chain (`p_f3_inner` in s0, s1, s2) prints `r2sleigh_result_u64` where master printed `float`; f3 gcc -O1 stripped `0x1149` (`p_f3_inner`: `movq xmm0, [rsp - 0x14]` of two floats, `cvtsi2ss xmm1, rdi`) and `0x1341` (`p_f3_chain_a`) print `r2sleigh_result_u64` with a residual return, where master printed `double`; rv_O0g_stripped `avg` (`0x12ef`) stays `double` (XMM1 is its scratch, read by no call). pigz stripped `0x4044b0`, cold and `aa`: `r2sleigh_result_u64 fcn_4044b0(void)`, the call `fcn_411e60(12, 0x41d138)` rendered, its extern `__attribute__((noreturn)) r2sleigh_result_u64 fcn_411e60(uint32_t, uint64_t, ...)`. Over pigz's 221 functions the `<< 32` residuals after `fcn_403a80` (external) go, and three headers narrow (`0x4035e0`, `0x40a420`, `0x41b8b0`).
- D70 on the source-gold builds (hashes -O0, returns, scratch, clones, gcc 13.3): the facts are equal on master and head, with no silent return row in either width bucket, since a cold `pdd` marks these results unproven. On radare2's pigz (`differential_truth.py`, debug against stripped): silent 35 to 35, with no `width_wider` or `width_narrower` return row on either side (this build's `main` is not graded); correct 73 to 70 and marked 194 to 197, the three source `void` functions that never return (D324's cost). The `width_wider` fall is read on the census alone: the 41 narrowed headers above, no header widened. D74's 19 silent rows were DecBench's, which this slice did not rerun.
- Source-gold on the build host (gcc 13.3): `differential_truth.py` on hashes and returns against their baselines, `scratch_void.py` and `void_soundness.py` exit 0: 1,858 read results, 0 rendered `void`; 2,166 externs of read results, 0 `void`.
- Cost: release, median of three, instructions retired on the Mac, master against head: 0pack `0x62ecf0` `pdd` 15.443 to 15.477 G (+0.22%); pumasim `0x23fdf0` `pdd` 23.940 to 24.122 G (+0.76%); bash `0x2e630` `aa; pdd` 14.421 to 14.468 G (+0.33%, output identical, bound 15.43 G); pumasim `0x3b6b20` `aa; pdd` 64.455 to 64.740 G (+0.44%). The cold rises are the one more operation per `mov r32, imm32`. Peak footprint: 0pack 204.3 to 209.4 MB (+2.5%), pumasim cold 211.0 to 208.6 MB, bash 61.2 to 60.4 MB, pumasim `aa` 189.8 to 191.1 MB.
- Certification (`certify_render.py`, radare2 `test/bins/elf`, 80 binaries of 8 functions): 241 rendered, 0 undefined reads, 0 invented, 0 dropped. Coverage sweep: 560 of 562 rendered, the 109 pinned all rendered, no regression. `mutants_s31a.py`, `mutants_d213.py`, `mutants_d203.py` (`some-path-join` retargeted at the join's new text), `mutants_d68.py` and `mutants_d75.py` apply.
- Equivalence on both targets is left to this PR's full tier.

## S26 as built (2026-11-11)

What the code said that this ADR did not, and the owner chosen. Rows D330 to D333.

Imports with an unstated result (D330):

- The fact is the row's. r2abi `LibraryRow.result` is `RowResult::Stated` for a table row and `Unstated` for a row read from a mangled name. r2engine keys on it, never on an unreadable return type: an aggregate result is `Unplaced` and may shift the parameters behind a hidden pointer, so it still states no signature.
- r2engine `declared` states the import's interface `Unproven`, cause `SourceResultCause::Unstated`, seeded at the convention's integer result lane, and names no carriers: no lane is one the callee's body is known to write. `function_type` keeps the parameters with an `Unknown` result. `SourceOwnedCalleeSignature::declared` reads the carrier's bits off the interface's seed.
- Changing `function_type` alone moved nothing. The signature was dropped at three later checks: r2types refused `(Unproven, Unknown)` without carriers, `apply_callsite_callee_signatures` needs a minted call contract, and r2dec refuses a prototype with an unspellable type.
- The call states no result, once. `SourceCallResult::Unstated { carrier }` is the minted contract's result for a callee whose interface has `unstated_carrier()`. r2ssa `collect_source_boundary_facts` reads that one statement: `result_kind` none and every killed lane unstated, as `state_unstated_result` does for a call with no contract (S36), so `returned_by_call` reads `Unstated`. The first build minted `Unproven { integer, float }`, which `returned_by_call` reads as `Undecided`, a callee whose body writes both lanes (S16): 85 0pack returns of `mov rax, rbx; ret` after an `__ostream_insert` (external) call became `Ambiguous`, residual where the base carried the value. The second build kept that contract and overrode the boundary, two statements of one fact; the variant removes the pair.
- r2dec `CallPlan.carrier` holds the callee's carrier bits where a declaration states no result. `return_type` declares the carrier typedef at every call, read, unread or a tail. A read at any other class refuses `result-not-spelled`. One extern per callee follows, because the three spellings (`uint64_t` read, the carrier unread, `void` at a tail) were the disagreement.
- The parameters keep their count and classes, not their declared types. `this` is a pointer to a class the name states and no C tag declares, so r2dec `Prototype::of` refuses the whole prototype and the call passes each argument at its register's class: `r2sleigh_result_u64 _ZNSo9_M_insertImEERSoT_(uint64_t, uint64_t)`. Spelling the declared types is D332.
- S13's `Passing` rule is unchanged: `leading_unstated` runs before any placement, so `HiddenResultUnstated` on SysV and `VttUnstated` place nothing and state no interface.
- Item 3 was built by S36 and S15: `state_unstated_result` states every killed lane, and `fates::callee` reads every argument location for an import whose `reads` is none. `a_call_to_an_import_with_no_stated_result_is_never_void` pins the three import kinds.

Declaration against body (D331):

- A stated interface skips recovery, so a DWARF body had no per-lane supply. r2ssa `body_result_lanes` reads it at the seal (`seal_body_result`), for a declared interface only. `ReturnReach::over` walks back from every returning block at once, each block once (D443). `lane_at_returns` then visits each value a return's bytes come from, once, through merges, copies and the convention's extensions: `Written` by a stated call result, a parameter or a computed byte, `None` by none, `Open` otherwise. A tail whose callee may write the lane, a clobbered return, the lane's own entry byte where it is an input, an unstated or incomplete call, a compiler-inserted write, and a slice, concat or insert over a defined byte are `Open`. O(blocks + edges + values reached) per lane.
- Five defects found by reading the moves and by review, each fixed. A declaration rebuilds each formal as an `Insert` at entry, so `returns_the_callers_value` missed the caller's own `argc` in x0 and read it as written (`__libc_csu_init`, 4 goldens); the walk asks `SsaGraph::written_by_body`. `entry_defines_nothing` reads only the integer argument slots, so an untouched q0 read as `None`; the walk reads every argument location of the `ConventionModel`. The seal keeps no per-operation record (`Written::sealed`), so a canary check's residue read as data (0pack `fmt::basic_writer::write_str` (external) `0x6e4400`, `mov rax, [rsp+0x18]; xor rax, fs:[0x28]`); a function with a compiler-inserted write proves no operation's bytes. `written_bytes` (history) recomputes that record by recursion with no memo, exponential over shared operands (Codex, #375); the walk does not call it. `FunctionLiveOut::compute` walks back once per return, O(returns x blocks) (Codex, #377); the declared body uses the one shared walk, and recovery's per-return `compute` is unchanged.
- One rule, in the contract: r2source `SourceFunctionInterface::body_disputed_lanes` yields a declared lane the body leaves `None`, and a lane a declared `void` leaves `Written`. r2engine `fates::body_disputes` mints `Dispute { lane, kept: Declared, lost: Body }` from it into `BoundaryResult.disputes`. r2dec spells the same projection on the proof line: "the declared result is kept against the body: no return defines the integer result register".
- The open world holds no `BoundaryResult` (`CallBoundary(Entry, Open)` is none, and asking `CalleeReads` for a cold root would prepare it twice). A cold `pdd` prints the clause from the sealed interface. Under `aa` the decision holds the dispute and emits `call-boundary-dispute`.
- The float-result row (DWARF states a float, the body writes only the integer lane) is the first rule on the float lane. It mints only where the float lane is proven `None`, which an argument register never is on SysV x86-64 or AAPCS64, so it is unreached on the graded targets.
- Nothing is decided: the header, the returns and the extern are the declaration's. A declared result whose lane is `None` already rendered a residual return.

Gates, release r2s, measured on parent S38 `510e01acd` (master's tree at #373), `aa` then `pddj` of every `afl` function:

- 0pack `declaration-disagrees` 1,221 to 353 (868 fewer; the ADR's 1,222 was measured at S13). 770 were `__ostream_insert` (external), 37 `endl`, 19 `_M_insert<unsigned long>`. The 353 left are image callees whose parameters are a floor (`el::base::MessageBuilder::operator<<` 199), which is D225.
- pumasim 685 to 625 (60 fewer). No function refuses that rendered, and no function has more residuals.
- 0pack by reason, base to head: `count-from-registers` 2,636 to 2,632, `argument-operand` 286 to 282, `import-unplaced` 3,823 unmoved, `import-undeclared` 56 unmoved. `never-assigned` residuals fall 62 and rise 18: a call that now renders passes the residual its argument already was.
- 0pack headers: 13 parameters move `uint64_t` to `void*` and 1 to `const char*` (handed to a declared pointer parameter). 2 lose an inferred structure (`_Backref_matcher::_M_apply` (external) `0x48776a`, `0x497eec`), and 2 functions refuse that rendered with 8 marked constructs (`fmt::internal::thousands_sep<char>` `0x6e17a0` and `<wchar_t>` `0x6e1920`, `live-value-producer` at a register phi). Both are D333.
- Disputes on 0pack: 41 functions, all a declared `void` whose return leaves a defined value in RAX; 3 read against `pd`. `fmt::basic_writer::int_writer<int>` (`0x6e3490`) returns at `0x6e34c4` with `eax` from `add eax, 0x2b`. `fmt::internal::basic_buffer<wchar_t>::append` (`0x6e19d0`) returns after `call memmove`, whose row states its result in RAX. pumasim: 0.
- Hand-read, `r2s -q -c 'aa; s <f>; pddj'` on radare2's `test/bins/elf/0pack`: `LIEF::MachO::RPathCommand::print` (external) (`0x5e5c40`): the second `__ostream_insert` (external) call was a gap and now passes `arg1`, `arg0[7]` and `arg0[8]`, as `mov rdx, [rdi+0x40]; mov rsi, [rdi+0x38]; mov rdi, rbx` states; 7 residual obligations to 0. `LIEF::MachO::Binary::print` (`0x5bf720`): 4 `endl` gaps render, and 2 pass `r2sleigh_residual_u64`, the result of an earlier call that is still a gap. `el::base::MessageBuilder::operator<<(unsigned)` (`0x661da0`): unchanged, `return r2sleigh_carrier_u64(arg0)`.
- Engine tests: `a_mangled_import_with_no_stated_result_keeps_its_parameters_in_one_carrier_extern` (base: `uint64_t`), `an_aarch64_mangled_import_places_its_parameters_and_declares_the_carrier` (`_Z3fooi` in w0, the hidden pointer being x8's), `a_call_to_an_import_with_no_stated_result_is_never_void`, `a_mangled_import_whose_result_is_unstated_places_no_argument` (S13's, unchanged), `a_declared_result_no_return_defines_keeps_its_type_and_disputes_the_body` (cold and `aa`), `a_declared_void_whose_body_writes_a_result_lane_stays_void_and_names_the_lane`; unit `a_declaration_its_body_contradicts_is_kept_and_the_body_loses`.
- Census: 445 goldens, 2 move, each the dispute clause on a DWARF `void`, each read against its bytes. x86-64 `store` (`0x1001510`) returns with `xmm0 = x + x`. rv_O0g `fill` (`0x1391`) returns with `eax = v + g_counter`. AArch64 `store` (`d0 = x + x` inserted into q0) and `forward` (the caller's own x0, copied through x19 past a tail that leaves it) are `Open` and print no clause.
- Tests: 2,744 pass in the touched crates (r2abi, r2source, r2ssa, r2types, r2dec, r2engine, r2s with the goldens); clippy `-D warnings` clean over the workspace; Dylint 8, the baseline; `structure-report.sh` passes with no count moved; `certify_render.py` over radare2's `test/bins/elf` (80 binaries, 8 functions each) reads 0 undefined, 0 invented. Every mutant of `mutants_s31a.py`, `mutants_d213.py`, `mutants_d203.py`, `mutants_d68.py` and `mutants_d75.py` still applies.
- Cost: release, median of three, instructions retired on the Mac, parent against head: 0pack `0x62ecf0` `pdd` 15.439 to 15.505 G, +0.43% (258 output lines move, the calls that now render); pumasim `0x23fdf0` `pdd` 23.934 to 23.955 G; bash `0x2e630` `aa; pdd` 14.418 to 14.409 G (D153 bound 15.43 G); pumasim `0x3b6b20` `aa; pdd` 64.436 to 64.405 G. The last three print identical output. Peak footprint: 0pack 204.3 to 204.2 MB, pumasim cold 211.0 to 213.4 MB, bash 61.2 MB both, pumasim `aa` 189.7 to 188.5 MB. Before the two review fixes 0pack `0x62ecf0` was 15.438 to 15.436 G. The +0.43% is not the walk: `0x62ecf0` never runs it, a build with the walk switched off costs the same, and so does one with `liveout.rs` at its parent's text. It follows the rewrite of `lane_at_returns` in `recover_interface.rs`, probably a code-generation shift in recovery's functions; not localized further.

## S18b as built (2026-11-12)

Row D244. S18 named two causes of `code no body holds`. Tracing each unheld range found six. Four are built, and the fifth (dispatch rounds) is written and held back on its cost. `Escapes` refused the image of 17 of the 35 builds (S18 counted the 12 that hold a class C function) and refuses 12.

| Cause | Builds | Owner | Built |
|---|---|---|---|
| A table index reached from two tested edges | gzip 2 (`main` `0x3b9a`) | r2ssa `values` | yes |
| A table index tested in memory and reloaded | gzip 2, find 2, diff 2 (`0x10f89`, `0x94af`, `0xa9b0`, `0x76c0`) | r2ssa `reload` | yes |
| A 16-bit test of a 64-bit index | grep 2 (`0x9d2a`: a merge of `movzwl` words in `rax`, then `cmp $0xe, %ax`) | r2ssa `values` | yes |
| Code after a call that never returns | bzip2 3 (17 ranges) | r2engine `reads` | yes |
| A dispatch first reached through an arm | diff 2, diff3 2, find 2, grep 2 (`quotearg_buffer_restyled`, 3 inner dispatches) | r2engine `native`, `body` | no, D285 |
| A table base that is a loop's merge | diff 2 (`main` `0x50a1`: `rbx` is a phi of the `lea` and the loop's back edge) | r2ssa `values` | no, D285 |
| Not traced | xmlwf 2 (`0x31be`), libz.so 2 (`inflateBack` `0x7e2c`) | | no, D285 |

- The row counted 9 builds under the first two causes. 7 of those also need the fifth, which S18 left untraced: `DispatchTables` reads one round (resolved-bodies D6), so `quotearg_buffer_restyled`'s inner dispatches stop the walk. bzip2 (3 builds) and gzip (2) answer now.
- A merge reads each input under its own edge (doc/ssa.md, "Branch assumptions"). `edge_dominates` is unchanged, and a value the merge block reads directly still narrows nothing: `an_edge_into_a_merge_narrows_nothing_there` passes as written. A phi is read once before the carry forward and never queued, so the descent still walks a DAG. Cost: `O(phi inputs)`, and one cloned environment per tested edge into a block that has phis.
- A reload through one address is the tested load (doc/adr-frame-model.md, "Reloads", which states the proof obligation). This replaces that ADR's "stack slots only". Any store, call or opaque operation between the loads ends the fact, and a frame store does too: `a_store_through_an_unknown_pointer_keeps_the_pointed_loads_apart`.
- A guard on a copy bounds every zero extension of the copy class, through any number of extensions. The solver holds the extensions by class, sorted once per solve (`O(I log I)`), where it walked the compared value's own users.
- A guard on the low lane of a value bounds the value where the ascent already holds it inside the lane's width: then the value is the lane. A `movzbl` index tested by `cmp $0x7, %al` read 256 entries, 248 past its table (0pack `0x648d4e`); it reads 8.
- Code after an exit. The brief asked for bytes "unreachable by any reference in the held `ReferenceIndex`". That is not built: the index is built after `unaccounted_code` ("S7 cost"), and it states nothing of a relative table entry or an unresolved dispatch, so it cannot state that nothing enters the bytes. D244's own rule is built, and it holds whether or not the bytes run. A gap that starts at the address after a call discovery ended a block at (`Survey::after_exit`, from each trace's gated and slot-halting calls) is held where every instruction decodes, every transfer is direct to known code, an instruction with no transfer only moves values, and every constant and static address its operations hold joins `escaped`. "Only moves" is `R2ILOp::value_movement`, which classes every operation: what reaches a register or memory is an input, a loaded word or a literal, and arithmetic leaves only a temporary used as an address or a one-byte flag. So `mov eax, 0x1002; sub eax, 2` (a function's address in no operand, PR #379 review) refuses the gap. bzip2's 17 gaps hold `mov`, `movd`, `movdqa`, `movslq`, `test`, `xor r, r`, `jmp`, `jg`, `call` and `nop`. A call from the gap escapes its callee: it is never counted as a read call. A model's-word `Never` qualifies, since nothing rests on the call not returning.
- x86 only. An x86 instruction states an address whole. AArch64 forms one across `adrp` and `add`, which only a body's def-use joins, so its gaps stay unheld.
- Dispatch rounds are not in this slice. Reading the dispatches a walk through the read tables first stops at, sealed through those tables, takes the refused images from 12 to 6 and class C `void-closed` to 4 (measured). It costs 4.9 G more on pumasim `aa; pdd @ 0x3b6b20` (76.75 to 81.68 G on the Linux host) and 0.5 G on bash, with the same output for both functions. It waits for its own slice (D285).

Gates, release r2s on the Mac, parent S39 `ec38e0d93` against this head:

| | parent | S18b |
|---|---|---|
| Builds of the 35 whose image `Escapes` refuses (every function rendered under `aa`, traced) | 17 | 12 |
| `void-closed`, 102 class C source voids | 1 | 2 (`uInt64_toAscii`, `checksigs`) |
| `scratch_void.py`, 35 builds: `void-closed` source void, source value | 3, 0 | 5, 0 |
| `scratch_void.py`: `void-open` source void, source value | 256, 2 | 255, 2 |
| `scratch_void.py`: lost voids, exit | 2 (`print_sdiff_hunk`, diff O2 and O2-noinline), 1 | the same 2, 1 |
| `void_soundness.py`, 166 builds: header false voids, extern false voids | 0, 0 of 2,166 | 0, 0 of 2,166 |
| Census, every function of the 35 builds | | 56 functions move, 11 builds |
| 35 builds: `switch` statements, case labels, `UnresolvedIndirectBranch` gaps, refusals | 201, 2,761, 118, 140 | 209, 3,045, 104, 149 |

Timing, instructions retired, median of 3:

| | parent | S18b | |
|---|---|---|---|
| pumasim `pdd @ 0x23fdf0`, cold | 24.66 G | 24.66 G | output identical |
| 0pack `pdd @ 0x62ecf0`, cold | 15.66 G | 15.73 G | output identical |
| bash `aa; pdd @ 0x2e630` (bound 15.43 G) | 14.39 G | 14.63 G | output identical |
| pumasim `aa; pdd @ 0x3b6b20` | 66.75 G | 73.49 G | `inflate` gains its declaration |

- The 6.7 G (10%) on pumasim under `aa` is coverage. 63 of its 284 dispatches read `4294967296` or `65536 entries`, so their arms were in no body. 60 are bounded now (863 entries) and `aa` walks their arms: the bodies hold 48,691 more bytes (3,601,960 to 3,650,651) in the same 15,298 functions. 21 more tables read 256 entries past a tested bound of 6 to 17 and read that bound now. Each dispatch is read once: 284 table reads for 284 dispatch instructions, on both sides. 0pack: 5 of 5 unbounded dispatches bounded (70 entries), 6 tables narrowed from 256 to 8 or 9, 17,191 more bytes held.
- The one new void is bzip2 `uInt64_toAscii` (O2), source void; its caller `0x38c0` renders the second call where it left `CallNotRendered`. `_fini` renders `void` with `return;` in 3 builds where it returned a residual. gzip `copy_stat` (O2-noinline), `void` in the open world, now also states `no call reads the result (assuming closed-world)` and the gate counts it closed; its C is unmoved. The proof line names a premise the open proof does not need; its owner is the proof line (D233).
- The 9 new refusals are the functions whose tables are now read: gzip `main` and `printf_fetchargs`, find `pred_and` and `0xa990` (O2 and O2-noinline each), and grep `0xa240` (O2-noinline). Each walks its arms and is refused by effect accounting (`live-value-producer` at the dispatch block), the refusal `quotearg_buffer_restyled` already had in gzip (`0xfa70`, 85 unaccounted). Before, each rendered the code up to an `UnresolvedIndirectBranch` gap and no arm. Owner: S23's rows.
- Read by hand, `aa; pdd`: find `do_fprintf` `0xf5b0` renders 910 lines and 3 switches with 127 case labels (104 lines and a gap). diff `diff_2_files` `0x6d60` renders its 9-case switch. grep `0x92c0` renders 632 lines where it rendered 471.
- 27 of the 56 moves are the proof line alone: `the result is unproven (Written)` becomes `no call reads the result (assuming closed-world); the result is unproven (Unread)` where the closed world now answers.

## S31b as built (2026-11-13)

What the code said that this ADR did not, and the owner chosen. Rows D318 to D321. Gap G10 is closed; gap G9 stays open on its cost gate.

- One owner (D318). r2ssa `site_boundary::RegisterEffect { kept, overwrites, takes }` comes from `CallerFlow::register_effect` over the walk's lift; `overwrites` and `takes` keep `entry_summary`'s (history) backward pass. r2engine `RegisterEffects`, keyed `(entry, thumb)` and `Held`, replaces `CalleeEntry` (history); `SiteFates`' call effects and `disputes_of` read it. Inner calls read shallowly, so no row reads another: the key holds no world, and cold and `aa` give one answer. A register effect that reaches `Resolved` or a `CallBoundary(Entry)` is a defect (`a_call_boundary_reaches_no_closed_seal` counts it).
- `kept` is a bit set over the machine's outermost registers (`Arch::outermost_registers`, now `pub`), within the call universe. The note sized it by the universe; indexing the outermost registers lets the row carry its `Arch` (one shared `Arc`) and no universe. Starts and ends of the outermost registers both ascend, so the registers one storage overlaps are one run, found by two `partition_point`s. `machine_context::call_universe` (history) and `kept` share one filter, `CallUniverse::of`; `kept` reads the convention model's `clobbers`, since the `convention_view_read` (history) Dylint forbids a new `SourceCallEffect` (history) reader.
- `kept` is default-deny. It is empty where a block is open, leaves or is irregular; where a block with no successor ends other than in a `Return` or in a call whose declaration states `Never` with no premise (RULING 1.4, `Walker::declared`; a body-derived `Never` is a lower bound and denies); where no return is reached; and where a call, an operation with unstated effects or a register-space memory access runs in a block a return is reached from. Otherwise it is the universe less every register an output there overlaps. `O(B + E + ops × log r)`; the universe is built only for a body that passes the scan, since most bodies make a call.
- Amended by D363 (rd2-conv2): the row holds `unwritten` (what no operation but a call writes on a path to a return) and `pending` (those calls' callees, from the walk's `callee_at`); a call naming no callee empties both. r2engine `KeptAcross` (history), keyed `(entry, thumb)` and `Held`, closes a row over each pending callee's own `KeptAcross` (history): `kept` is `unwritten` intersected with theirs. A cycle, a callee with no row, a stub, an import slot call or another machine keeps nothing. No `register-effects` row reads another; `Program::kept_at` and the deep `CallEffect.kept` read `KeptAcross` (history). Cost: `O(p × r / 64)` per row; a cold `pdd` may lift every body a return path reaches, measured at the exit. Amended by D413 (rd5-summaries): `KeptAcross` (history) is deleted. A cycle now keeps the greatest fixpoint, not nothing. `Summary.kept` is the one answer ([adr-resolved-bodies](adr-resolved-bodies.md), "The lift grade as built").
- The transfer (D319). `CallEffect.kept` is the callee's `kept` on the caller's lanes; a lane is kept only where kept registers cover every byte of it. `Pass::step` doubts only the bytes a non-`All` call does not keep. Imports, indirect calls, a shallow read and a missing row keep nothing. rv_O2 `avg` (`0x1430`) is `double avg(...)` under `aa`: `main` calls `avg`, then the leaf `fact`, then reads XMM0, and `fact` writes only EAX.
- The deposit (ruled ACCEPT WITH CHANGES, 2026-11-13). `Walked` is `Newest`, so a body `SiteFates` walked was lifted again when a caller later asked its row. `SiteFates` now deposits the body's row first, right after its flow and before its deep read, so the row carries the dependencies a computed row has; at `9003eacd7` it deposited after the deep read and inherited the callees' rows. One function, `read_body`, builds the prefix both computes share. A deposit made after the frame read a `RegisterEffects` row is a defect and is not made (`Db::has_read`); the mutant `a-deposit-after-the-deep-read` (`mutants_d213.py`) restores the old order and `a_deposited_register_effect_renders_as_the_one_asked_directly` kills it. The census is byte-identical with the deposit and without it, and the DecBench census with the move and without it.
- The cost path (release, Mac, instructions retired, median of 3). Against `87ea80e3c`: lazy, as designed, +0.061 G on pumasim `0x3b6b20` `aa; pdd` and +0.015 G on bash `0x2e630`; `kept`'s scan and universe are about 0.02 G of it, and about 0.045 G stayed unattributed after four A/B builds. The `Walked::compute` deposit (RULING 3, first branch) cost +1.93 G and +26% peak on pumasim and +0.61 G on bash, since every walk under `aa` paid a pass. `Keep::Effects` (second branch) fails on arithmetic: pumasim's survey holds 15,298 bodies, a mask pass costs about 1 M instructions per body (`flow_of`'s share in the trace), and the saving is at most 231 callee lifts of about 2.9 M each. The `SiteFates` deposit: -0.060 G on pumasim and -4.9% on bash.
- `written` (D321). `SiteBoundary.written`, `written_before` and `site_fates`' argument registers are deleted; output byte-identical, -0.008 G on pumasim `aa` (contabo).
- The loss count for D320 (a scratch script over `R2DEC_TRACE_REFUSAL` rows: `register-effect` and `preserved-carriers`, both as `offset:size` lists), at the head. Against the set callee recovery computes (`recover`), `kept` ⊄ preserved is 0 over 260 census and 72 DecBench functions. Against the artifact's set, which `CalleeFacts` reads (`prepare`), it is 7 of 221 census and 21 of 4,481 DecBench functions, each RDI, RSI, R8, R9 or AArch64 x2/x3. No raw operation on a path to a return writes any of them (one bash write sits on a path that ends at `exit`). The one probed, rv_O2 `add`, is the prepared `RDI_1 = INSERT(0, EDI_0, 0)` that re-widens a 32-bit parameter, which `preserved_call_carriers` (history) counts as a write; the other 27 are unprobed. Preserved ⊄ `kept` is 21 census and 12 DecBench (`recover`), 36 and 67 (`prepare`). The 21 census ones are named: 16 `deregister_tm_clones` and `register_tm_clones`, whose `jmp rax` the SSA prunes after folding the guard and the raw flow keeps open; 2 `frame_dummy` direct tails; 3 static `syscall` stubs (rule 3). The rest are not yet named. D320 stays open.
- `avg`'s parameter moves from `int64_t*` to `uint64_t*` (source `const double *`), accepted under default-deny: the rendered `r2sleigh_load_u64` proves a 64-bit word, and the move drops a sign claim no operation supported. Every load feeds `float_from_bits`, so `double *` has evidence; D353 (r2types `SlotType`, S29) owns it.

Gates, parent the S28 tip `ec8687e74`:

- Tests: r2ssa 770 and r2engine (lib and `engine`) pass; goldens 451 pass with rv_O2 `main` and `avg` moved; clippy `--workspace --all-targets --all-features -D warnings` clean. Unit: `a_read_past_a_later_call_that_keeps_the_lane_is_the_earlier_calls_read`, `a_leaf_keeps_each_register_it_never_writes`, `a_body_that_writes_the_lane_on_one_path_keeps_nothing_of_it`, `a_body_with_an_open_exit_or_a_tail_transfer_keeps_nothing`, `a_body_with_an_unstated_operation_keeps_nothing`, `a_call_on_a_path_to_a_return_keeps_nothing` (history), `a_never_returning_exit_hides_its_writes`. Engine: `a_read_past_a_callee_that_keeps_the_lane_is_the_earlier_calls_read` (fails on the parent), `a_deposited_register_effect_renders_as_the_one_asked_directly`.
- Census, measured on the pre-rebase parent `87ea80e3c`: repo 2 functions move (rv_O2 `main` and `avg`, residuals 24 to 21); DecBench (10 builds) byte-identical. On `ec8687e74` the 451 goldens pass with the same rv_O2 lines, and the DecBench census is byte-identical against it.
- Cost, Mac, median of 3, after the ruled move: pumasim `0x23fdf0` `pdd` 19.861 to 19.879 G (+0.09%); 0pack `0x62ecf0` `pdd` 14.833 to 14.842 G (+0.06%); bash `0x2e630` `aa; pdd` 14.623 to 13.465 G (-7.9%, bound 15.43 G; -4.7% with the deposit after the deep read; the extra fall is unprofiled, output identical); pumasim `0x3b6b20` `aa; pdd` 70.842 to 70.776 G (-0.066 G; the same parent binary read 70.855 G in another run, a 0.014 G spread). Output identical on all four; peak within 0.1%. The note's gate (parent less 0.08 G) is not met within that spread: gap G9 open.
- Equivalence (CI run 43334774351, the chain's tip): x86-64 moves two records, both blessed: review.c gcc-O2 `avg` residual-trap to equal, and gcc-O2 `main`'s first trap from the never-assigned XMM0 to its call to `dispatch` (arity a floor of 1, the call writes 3; P7). aarch64 moves only S27's two known records.
- Certification (`certify_render.py`, radare2 `test/bins/elf`, 80 binaries of 8 functions): 242 rendered, 0 undefined reads, 0 invented, 0 dropped. Dylint 8, the baseline. `structure-report.sh`: no rise; `long_comments` 2,475 to 2,474.

## Relift order as built (D354, 2026-11-14)

The callers a `ComponentForwarding(root)` joins have their `SiteFates` asked in call-graph rank order before `DirectSites` joins them. `SiteFates` deposits a body's register effect, so a deep read that reaches a lower-ranked caller finds its row held. Without that order the deep read lifts the body, and since `Walked` is `Newest`, its own `SiteFates` lifts it again.

- `CallRanks` (r2engine `ranks.rs`) is a held, program-wide index. It runs D412's one condensation over the survey's call and tail edges, caller to callee with successors ascending. A body's order is (component, finish, address). The component is the close index, callee first. Cost `O(F + E)` plus `O(E log E)` to sort. A cold `pdd` never asks it.
- `CallersFirst` is the worklist: a min-heap on that order, dense sets over the ranks' nodes, and each callee's count of unpopped callers. It admits `root` and pushes its callers. A popped body has its `SiteFates` asked. A callee is resolved when its last caller pops: `DirectSites` joins the held fates, and each caller it returns a lane to is admitted. Tail callers come from `DirectSites`' own `returned`, with no ask. Each body is pushed, popped and admitted once: `O(|A| log |A| + Σ deg)`.
- This is the ruling's lazy variant. The prune is `forwarded_lanes` inside `DirectSites`, so no second predicate exists. `callee_first` (history) and `direct_sites`' pre-loop are deleted.
- Equivalence (ruling finding 9, re-proved for the lazy order). The worklist asks `SiteFates`, `RegisterEffects` through deep reads, and `DirectSites`. It asks `DirectSites` only for admitted callees, the nodes `Reached` asks, and it asks each one only after every caller is held. Each value is a function of its key. Tarjan and `solve` therefore read the same graph and inputs, and output is byte-identical: pumasim `aa; pdd @ 0x3b6b20` matches the parent.
- Counters in `AnalysisStats`, printed by `R2S_STATS`. `site_fates_in_direct_sites` is 0 when every caller was asked first. `site_fates_never_joined` is `|A⁺ \ A|`, 0 by construction. `site_fates_relifted` counts pops whose row a deep read lifted first.
- Gate (ruling change 8). Walks on pumasim `aa; pdd @ 0x3b6b20`, release, `Walked` computes: parent 372, eager 365, lazy 375. The parent has 50 `register-effects`-then-`site-fates` relifts. In both variants' traces, 30 of them cross `ComponentForwarding` roots. Eager removes every relift within one root but asks 13 more bodies, 9 of them never joined. Lazy leaves 23 within roots. Neither reaches 28 fewer walks. Lazy lands because it holds `A⁺ = A` and deletes `callee_first` (history). Its +3 walks cost about 0.009 G (0.012%). D354's 0.08 G gate stays unmet. The 30 cross-root relifts are D424: the first root's deep reads lift bodies that later roots pop. Fixing them needs a seed over every root the render asks, which no ruling covers. The other 24 relifts cross `callee-reads` and `resolved`.
- Test: `a_caller_of_another_callee_is_read_before_the_caller_calling_it` walks 7 bodies, against 8 on the parent. `c1`'s deep read lifts `c2`, and only `b`'s `DirectSites` asks `c2`. The test also asserts `site_fates_relifted`, `site_fates_in_direct_sites` and `site_fates_never_joined` are all 0.

## D440 as built (2026-11-15)

The integer lane dead at every way in (round 7 ruling, section 2; C1a and C1b of `round7/residuals.md`).

- Fact. Under `ClosedWorld`, where `EveryWayIn` holds, a register result has one call or more, and its integer lane is `Dead` (not `unknown`, not `cycle`) at every joined site, no executed instruction reads its RAX after a return. Proof: every return lands at a joined site (`only_called`, forwarders asked by `EveryWayIn`); each site's forward walk writes RAX before any read (`site_boundary`). Section 3's table states the rule per lane (D202); before D440 `all_dead` applied it only when every lane was dead.
- Owner. r2engine `fates`: `integer_dead_at_every_call` gates one `EveryWayIn` ask for a `Returns::Register` supply; the integer lane's `LaneDecision::Dead` is the decision. `BoundaryResult::decision` carries it in `r2source::SourceClosedDecision { result: Option<_>, integer_unread, through_slot }`, so a decision may name the lane beside no result (most C1b functions) or beside `ForwardCycle` (diff O2-noinline `0xae80`). No second channel; `Unread` is never returned while another held lane is open.
- The seal keeps `integer_unread` only for a `Register` result in the integer register (`float: false`). r2ssa `returned_bytes` then answers 0 bytes of that register: demand's return roots and a tail's `ours` drop RAX alone, XMM0 and RDX stay rooted, and r2dec's tail return (`values.rs`) demands none through the same function. A function-level `Unread` sets the lane too (C1a).
- The proof line names the lane: "no call reads the integer result register (assuming closed-world)", never "no call reads the result", where only the lane is decided (`SourceFunctionInterface::only_integer_lane_unread`).
- Cost: one held `EveryWayIn` ask per function whose integer lane is dead and no read decides it; the readers are O(1). A new decision also costs what any decision does: the closed seal again (`native.rs`, `finish`) and `closed_alone`'s closed read for its callers (`resolved.rs`). DecBench decides 168 more of 2,621 functions; the four timed commands render the same text.
- Not built: `Returns::Unproven` (the ruling's `R7_LANEDEAD2` (history), 0 gain); loader-only ways in stay unasked for a written result ("S7 cost").

Measured against `rd7-format` (0c75d191d):

- DecBench 2,621 (`s2count.py`): `residual << 32` 36 to 26 functions, 53 to 37 sites, 0 new, 2,619 outputs kept; floors 873, loads 39,426, stores 24,107, `r2dec gap` 3,672 unchanged; `r2sleigh_residual_` 9,210 to 9,191.
- 168 functions move: 130 in the proof line only. 38 move C, each read by hand. 10 lose every `<< 32` (bzip2 O2 `0x78b0`; diff O2 `0xb090`; bzip2 O2-noinline `0x3350`, `0x3380`, `0x7720`, `0x78f0`, `0xac50`; diff O2-noinline `0xae80`, `0xdf60`; grep O2-noinline `0x8e70`); the tail forms return `r2sleigh_carrier_u64` of the zero-extended `int`. diff O2-noinline `0x7cd0` loses a `<< 8` residual above `fcn_fa00`'s (external) byte through its existing `Unread` (C1a). 27 move only a callee's prototype in its callers: zlib `fcn_a470` (external), `fcn_a550` (external), `fcn_d0e0` (external), `fcn_cfe0` (external) (parameter 2 `const void*`, 24 callers) and diff O2-noinline `fcn_f280` (external) (parameter 1 `r2sleigh_word_u8` (history), 3 callers). Cause, by a probe that filters integer-only decisions out of `closed_alone` (`resolved.rs`) and restores the old prototypes: each callee now has a decision, so `closed_alone` reads it again in the closed world with its owners asked, the read every decided callee gets. Each new prototype equals the callee's own rendered signature, the same at base and head.
- Cost, contabo perf `instructions:u`, median of 3, against rebuild-design-6 (f011873c0): pumasim `pdd @ 0x23fdf0` 20.285 to 20.292 G (+0.04%, D432's +0.03% included), 0pack `pdd @ 0x62ecf0` 13.920 to 13.919 G (-0.01%), bash `aa; pdd @ 0x2e630` 13.617 to 13.616 G (-0.01%), pumasim `aa; pdd @ 0x3b6b20` 73.529 to 73.513 G (-0.02%); against D432's head each is within 0.01%. Outputs identical.
- Equivalence, contabo, time-graded: x86-64 742 equal and 2 `slow` (`shapes.c` gcc-O1 `shape_mutual_even` and `shape_mutual_odd`, one vector each), both equal when base and head are rerun alone, so 744 held; aarch64 749 equal, no record moves against `baseline-aarch64.json`. `void_soundness`: 0 false voids, 0 externs void.
- Census: 1 record, `syscalls_static_O2` `0x401050`, proof line only, C identical.
- Tests (`result_lanes.rs`): the call form, the tail form and an existing `Unread`, red on 0c75d191d; default-deny (RAX taken by an indirect call, address stored, no call, a forwarding cycle), each case killed by a mutant of its guard; the lane clause, red on 0c75d191d.

## D444 as built (2026-11-15, rd8-int-lane-ways)

`EveryWayIn` is one query keyed by callee and lane (round 8 ruling, section 2; C10 and C6 of `round8/residuals.md`).

- Fact. f's lane bytes at a return are observable only by an instruction that runs after f returns with the lane not yet overwritten. A site whose fate on lane L is `Dead` overwrites the lane before any read, return or tail, so that caller's own ways in play no part on L. A `Returned` fate on L hands the bytes to the caller's L only: a move into another register is a `Read`. So the ways in of lane L are f's calls and, recursively, those of the forwarders of L.
- Owner. r2engine `fates`. `Forwarding.forwarders` holds `Forwarder { at, caller }`, sorted by lane then caller. `EveryWayIn((f, at))` asks `only_called` once and each forwarder of lane `at` on that lane. The all-lane ask (`all_dead`, an `Unread` or `Void` result) is `only_called` and the same query over every lane's forwarders. `EveryWayIn` keyed per callee, which asked every forwarder all-lane, is deleted.
- The integer lane is `Dead` where every way in holds, or where `integer_dead_at_every_call` holds and `EveryWayIn((f, 0))` answers true. Other lanes are `Dead` only under the all-lane ask. The decision reaches the seal through `SourceClosedDecision::integer_unread`, and the proof line names the integer lane only.
- C6: `integer_dead_at_every_call` also takes an `Unproven` supply. The rule needs no carrier: every byte of lane 0 is unobserved, whatever the result's later shape. A supply whose integer register no return defines holds no lane (`holds`).
- Default-deny. A forwarder that escapes, an unread caller or a call count short of the index answers false (`only_called`). Forwarders sit in later components, so a cycle of asks cannot form; a cycle of lane-0 forwarders inside a component joins `Cycle`, never dead.
- Cost: one held ask per decided body, O(log F + F₀) for F forwarders, F₀ of them on lane 0, plus `only_called`'s O(log n). Contabo perf, median of 3 against b30b59eef in the same job: 20.274 G (+0.00%), 13.909 G (-0.00%), 13.617 G (+0.01%), 73.391 G (+0.01%); outputs identical. `scripts/scaling.py` growth equal on all 5 dimensions (Ir within 0.001, scans identical).
- Measured on D446: DecBench `residual << 32` 27 to 21 functions, 38 to 29 sites. Removed, each read by hand (only `| r2sleigh_residual_u64(n) << 32` leaves a narrow call result): diff O2 `0xd530` (3 `__overflow` sites), `0xf560` (`__fprintf_chk`); diff O2-noinline `0xd0d0` (2 `putc_unlocked`), `0xf0b0`; find O2-noinline `0xf270` (`fcn_18ac0` (external)), `0xf900` (`fcn_17830` (external)). None of the six stays. 86 more functions add only the clause "no call reads the integer result register (assuming closed-world)". Floors 873, loads 39,354, stores 24,059, 2,619 outputs kept, gaps 3,672. Census 0 of 369 moved. The output equals the probe's `lw` run on every function but D446's `0xeaf0`, so the all-lane ask taken per lane moved nothing the probe's all-lane query did not.
- Open: the all-lane ask passes every lane's forwarders, held or not, so a caller that leaves x87 ST0 and ST1 untouched still hands their ways in to `f`'s `Unread`, although `f` holds no result there. A fixture whose only open way in is such a lane stays undecided (`call f; mov eax, 1; ret` called by a body that clears XMM0, XMM1 and RDX and whose address is stored). No test pins an `Unread` the per-lane ask decides alone.
- Equivalence: contabo: x86-64 744 equal and review.c clang-O2 `fact` `slow` (identical C), every baseline record held; aarch64 not run at this head ; all 828 aarch64 records render byte-identical C under D444 and D445, whose run holds 749. `void_soundness`: 0 false voids, 0 externs void.
- Tests: `result_lanes::an_integer_lane_dead_at_a_caller_whose_own_way_in_is_open_reads_no_residual` (red on the parent in its stored-address case) and `fates::tests::an_unproven_results_integer_lane_dead_at_every_call_is_decided_on_its_ways_in` (red on the parent). Default-deny: `an_integer_lane_forwarder_not_closed_keeps_the_bits_above_a_narrow_callee` (an escaping lane-0 forwarder, a lane-0 forwarder cycle, an indirect call before the overwrite). No engine fixture reaches an `Unproven` supply at the decision: each tail shape tried was a `Register` supply there, so C6 is graded by the unit test and DecBench (find O2-noinline `0xf270`, `0xf900`).

## D445 as built (2026-11-15, rd8-int-lane-ways)

A tail caller is a way in on the integer lane (C12 of `round8/residuals.md`).

- Fact. A tail transfer is `Returned` on every held lane (`direct_sites`, D227), so a tail caller whose own lane 0 is dead is a lane-0 forwarder. Where f has no call, those tail callers are f's only ways in on lane 0, and D444's query asks each on that lane.
- Owner. r2engine `fates`: `integer_dead_at_every_call` takes one call or one lane-0 forwarder. D440's rule that 0 calls keeps the residual is deleted where a lane-0 tail caller exists. The all-lane `all_dead` keeps one call or more.
- Default-deny: 0 calls and no tail caller keeps the residual; a tail caller whose own lane-0 way in is open answers false (`only_called`).
- Census: 7 records move one proof line each, "no call reads the integer result register (assuming closed-world)", C identical, all `register_tm_clones` reached by `frame_dummy`'s tail (judged moves, kind G): branchy_gcc_x64_O0 `0x4010e0`, frame_pointer_locals_clang_O0g `0x10a0`, hashes_gcc_x64_O2 `0x4012b0`, rv_O0g `0x1120`, rv_O2 `0x12e0`, shapes_gcc_x64_O0 `0x401100`, two_units_O0g `0x10c0`. `frame_dummy`'s only way in is the loader's `.init_array` call, which r2abi `loader_call` cites with its result unread (`reads.rs:167-186`); `Escapes` drops that entry and its word.
- Hand check, branchy_gcc_x64_O0: `frame_dummy` (`0x401150`) has 0 references; the `.init_array` word at `0x403df8` holds `0x401150`; `R2DEC_TRACE_REFUSAL` prints "the loader's Init call reads Nothing" with glibc `call_init`'s citation; `frame_dummy`'s one transfer is `jmp register_tm_clones` at `0x401154`. Each of the 7 renders the same C with the clause added.
- Measured on D444: DecBench `residual << 32` 21 to 20 functions, 29 to 28 sites (find O2-noinline `0xf8d0`, `fcn_18ac0`'s (external) result, read by hand); 35 more add only the clause. Floors 873, loads 39,354, stores 24,059, 2,619 kept, gaps 3,672. Cost 20.274 G (+0.00%), 13.909 G (-0.00%), 13.616 G (+0.01%), 73.391 G (+0.01%) against b30b59eef; outputs identical; `scaling.py` growth unchanged.
- Equivalence: contabo: x86-64 744 equal and review.c clang-O2 `fact` `slow` (identical C), every baseline record held; aarch64 749 equal, every baseline record held. `void_soundness`: 0 false voids, 0 externs void.
- Tests: `result_lanes::a_function_only_tailed_to_by_a_dead_lane_caller_reads_no_residual` and `fates::tests::a_lane_zero_tail_caller_is_a_way_in_on_the_integer_lane`, each red on the parent; default-deny `a_function_with_no_closed_lane_zero_way_in_keeps_the_bits_above_a_narrow_callee`.

## D442 as built (2026-11-15)

A closed-world body is sealed once. `Native::resolve` asks `CallBoundary`'s decision before the first seal and captures under it; `finish` seals again only where the body has no open interface (the decision is dropped, as before) or the decision was not asked first. `resolve_built` (history) runs in the open world and never asks. The path that does not ask first is `resolved_alone` (`native.rs`), the build path asking callees: under `aa` it captures with nothing asked, so a decided body there still seals twice (D442's open part). Before, `finish` sealed, then asked, then sealed again whenever a decision held, so D440 sealed every body whose integer lane is decided twice. The decision is a query of the entry and the database (`View::closed_result`), so asking it first reads nothing of the first seal and moves no dependency; the capture is the one the second seal used, so the output is the same.

- Gate: `result_lanes::a_body_the_closed_world_decides_seals_once`: rendering a decided `f` reads as many build recoveries as its undecided twin, 5 against 4 on 41003ea2e.
- Found by Scaling Bench on PR #403: `unproven_returns` Ir grew 2.300 (budget 2.3; rd6 2.280, D432 2.266). Callgrind on `unproven_returns-64` and `-128`: `TrustedSsaArtifact::sealed` ran 1x on rd6 and 2x on the merge, +172 M and +406 M instructions, for a proof-line clause.
- What is left superlinear in one seal on that dimension is D443's.

The open part, built 2026-11-16 (rd10-load-base): `resolved_alone` asks first too. `Stated.decided` holds the caller's closed decision, asked under the gate `finish` asks it (the demand is `Arity` and the alone read states an interface) by `outside_resolved` and the cycle member read; `closed_alone` passes the decision it already holds. `resolved_alone` builds under it (`construct_first(.., decided)`, `premises_reading(decided.is_some())` for the build and the D376 restatement) and hands `finish` `asked = decided`. `finish` keeps its re-seal where the answers differ: an alone interface does not imply an open one, so that path is the fallback and its output is the old one. The output equals the old second seal through D376's restate-equals-rebuild contract; it is byte-identical on the four timed commands, the generated binaries and the census.

- Gate: the same test, `f` read as `caller`'s callee under `aa`: 3 build recoveries over the undecided twin on the parent, 2 after (one build, one seal).
- Cost: pumasim `aa; pdd @ 0x3b6b20` 73.795 G to 72.158 G (-2.219%), bash `aa; pdd @ 0x2e630` -0.080%, cold commands 0.000% (contabo `instructions:u`, median of 3).

## D458 and D525 as built (2026-11-17, rd13-prototypes-3)

- D458 is round 12's patch: `SourceResultCarriers.float_unwritten`, witnessed at the handed-back producer by `written_at_returns` over the direct returns' float live-out; `call_lanes` states `Unstated` at the integer carrier where `hold_no_value`; the callee check accepts it; `semantic/boundaries.rs` gives such a call no value at the carrier.
- D525: a tail keeps the caller's return address, so a forwarder's lanes at return are its tail callees' lanes at theirs. `tails_hold_no_value` reads each owned tail's site contract: `Unstated` at one carrier, its callee's carriers `hold_no_value`. That contract's `result_kind` is `None` (D330), so the producer runs under `TailResult::Unproven`.
- `forwarded_carriers`: `float_unwritten` is `written_at_returns` over the float live-out with the tail blocks kept as exits. `integer_undefined` holds only where `direct_returns_beside_void_tails` answers `(Void, None)`; elsewhere the integer lane is stated open, no negative fact: the tails leave it undefined, a direct return leaves data, and undefined joined with data is data (doc/adr-scratch-result.md, "As built"). grep O2-noinline `fcn_9670` is that case: `0x96a2` returns `lseek`'s RAX. The ruling's other reading, no carriers there, keeps `0x9d30`'s wrong extern.
- Gate: DecBench moves the 50 functions round 12 listed, 4 of them in C (grep `0x9670`, `0x9d30`; xmlwf `0x3a30`; bzip2 `0xee90`), each extern equal to its callee header's result type.

## D610 as built (2026-11-18, rd15-d610)

A closed-world read proves a result exists. Its type needs the width pinned and, at a pointer's width, the kind.

- Fact. A caller compiled against the declaration reads at most the declared width before it extends, and the body writes at least it, so the declared width lies between the widest read and the width the body writes. It is pinned where they agree, and only where every read is known.
- Owners. r2ssa `site_boundary`: `LaneFate::Read { bytes, returned, lost }` states the bytes another path hands back to the caller's callers or loses. r2engine `fates.rs`: `every_read` (history) walks the callers a lane is returned to, read lanes included (`Direct.read_returned`), and fails on an `unknown`, `cycle` or `unbounded` lane or on a function whose reads are not every read (`reads_known` (history): `only_called`, or every take into a cited slot by `DeclaredSlot`); `bounded` (history) states `SourceReadLanes::Integer { widest }`. r2types `decided_from` (`read_width`): decided at the body's width where the widest read equals it and it is below a pointer's; otherwise `Unproven` with `WidthUnbounded` (history), `WidthBetween` (history) or `PointerWide` (history), carried through `r2sleigh_carrier_uN`.
- Refuted: deciding at the widest read alone. gclib `used_c`, statics `g_1` and `s_8` have callers that truncate (`(int)used_c(v, 2)`, source `long`); source-gold read 3 new silent widths and 3 `bool` results as bytes.
- Cost: one walk per decided integer read, each function pushed only when its mask grows, at most 128 times: `O((V + E) x 128)` over the returners it reaches, typically itself alone. A session deciding every member of a chain of k forwarders walks `O(k^2)`; a held per-lane answer over the forwarder components would make it `O(V + E)`, and no measured binary needs it (census `stats` held exactly; contabo +0.093% at most). `Escapes` and `DeclaredSlot` are held program queries.
- Open: the two parameter lines of D610 (`combined` p0, clones `main` p1) are stop facts. A read is an instruction's input width, so `mov r11, rax; shl r11, 32` reads 8 bytes of a 32-bit result (hashes O2 `djb2`, `WidthBetween` (history)): demanded bytes would decide it.

## D610 parameters as built (2026-11-19)

A parameter handed whole to callees that load or store through it is an address; the pointee is what every access through it reads.

- Fact. r2ssa's callee summary states, per argument, the width of each load and store whose address is the argument plus an offset (`AccessWidths`, a bit per width), and opens the argument where an access it does not state may reach it: handed to a call, exposed through the frame, stored, accessed at no argument region, or read by an operation nothing describes (`argument_access_widths`).
- Owners. r2engine records each read callee's widths beside its reach (`Callees`, `CalleeEvidence::dereferenced`, `SourceMachineContext::callee_dereferenced`). r2types `handed_dereferenced` joins, for each parameter entry value, the widths of every callee it is handed whole at the site's integer position (D365's numbering), and opens it where a call states no arguments, a callee has no read body, a stack or indirect slot takes it, or the body's own accesses at no argument region reach it (`own_unstated_access_formals`). The row: one stated width is `r2sleigh_word_uN *` (`Basis::Dereferenced`, sign unstated); any other join is `r2sleigh_unproven_uN` with `PointerRefusal::PointeeWidths` on the proof line. A declared slot (D262) and the body's own certified access still decide first.
- Grader. `scripts/differential_truth.py` reads `r2sleigh_unproven_uN` as it reads D201's result carrier: a typedef that claims no C type. The baseline is unchanged.
- Source-gold (gcc 13): hashes `combined` p0 is unproven (four callees, `murmur3_32` reads 4 and 1 bytes), the step exits 0 against the baseline, 13 silent; shapes 31 to 30 (clones `use_part` p0 is `r2sleigh_word_u64 *`, source `int64_t *`, the sign unstated).
- Cost: `O(arguments)` per body over facts the summary already walks; the body's own pass runs only where a parameter is handed to an accessing callee.
- Refuted for results: `tail`'s one caller reads 8 bytes at offset 8, which states nothing of the pointee at offset 0 (source `struct node *`); a result a caller dereferences stays `Unproven` until accesses at offset 0 state a pointee.
- Open: clones `main` p1 (`r2sleigh_word_u64 *` for `char **`): the pointee is pointer-wide and handed to a reading callee, so its own kind is the same question one level down.

## D721 as built (2026-12-11, r20-d721)

A read result's existence and its width are two facts (doc/drafts/information-recovery.md 4.1, ruling 2026-12-02).

- Existence (R1). A call whose live read of lane l reaches the call's own definition of l proves the callee returns a value there: l is call-clobbered (psABI 3.2.1, AAPCS64 6.1.1), so under `-fipa-ra` the compiler keeps no value of its own in it, and C17 6.3.2.2p1 and 6.9.1p12 forbid reading a `void` or fallen-off result. The premise is the ub-free source alone: `SourceClosedDecision::premises` states `UbFreeSource` for a `Read`, and `ClosedWorld` only beside a dead integer lane; `Unread`, `Void` and `ForwardCycle` keep `ClosedWorld` (R2). The proof line reads "a call reads the result (assuming ub-free)".
- Width (R3, at the written width). r2types `read_width` decides at W, the width the body's returns write (`written_width`: the logical value's width within the register), with no read's width. Proof: a reader of w ≤ W bits truncates, which C17 6.3.1.3p2 (and GCC's and Clang's modulo conversion to a signed type) computes as the machine does. A reader of w > W bits exists only where the body leaves a fill above W: a zero or sign fill (r2ssa's lanes, `SourceAbove`, S24) on every path, which the C type extends to exactly (6.3.1.3p1); the caller's bytes above W are read by no caller of the source's type, which a conforming compiler writes in full and whose upper bits the ABI leaves unspecified (psABI 3.2.3, AAPCS64 6.9), so the decision rests on the read's own premise. The sign follows the fill: a sign fill is a signed W-bit integer, a zero fill is never signed (the unstated word or an unsigned W-bit integer), and a whole register or the caller's bytes take their seeds' sign as before (`signed_by` (history)).
- Not the least k. The draft's least k in {8, 16, 32, 64} from `ValueRanges` would declare `uint8_t` for a `setcc al; movzx eax, al` body. A compiled caller of the original program, and the equivalence harness (`equiv_rt.c` compares the DWARF width of RAX), reads the original type's width, which may exceed k; GCC -O2 compiles `uint8_t f(int a, int b) { return a < b; }` to `cmp; setl al; ret`, leaving bits 8 to 31 the caller's. k below W is therefore exact only for C readers and refuted at the machine boundary, so W is the floor; `IntSExt`'s range is not needed and not built.
- Floats. A reader of 4 bytes of an 8-byte float reads bits of the double, which no C conversion computes, so the callee's width is exact for no disagreeing reader; `Read(Float)` still needs the reads to agree.
- Deleted: r2engine `every_read` (history), `reads_known` (history), `bounded` (history), `Direct::read_returned` (history), `JoinedLane::unbounded` (history); r2ssa `LaneFate::Read`'s `returned` and `lost` (now `Read(ByteMask)`); r2source `SourceReadLanes::Integer`'s `widest`; r2types `WidthUnbounded` (history), `WidthBetween` (history), `PointerWide` (history). D610's refuted cases read again: `used_c` is the body's 64-bit word, `pearson` its zero-extended 32 bits, `argv_at` a 64-bit word silent on pointerness.
- Cost: `O(1)` per decided result over the interface's stated width and fill, where D610 walked `O((V + E) × 128)` per read.
- Refuted on the way: deciding only over a stated fill left 4 bash results and 2 census results undecided whose every known reader agreed (`shape_bool_probe`'s `setb al`); the ABI argument above decides them, and no closed world is asked.
- Measured: radare2's test `bash`, every function by `afi` after `aa` (numbers in ROADMAP D721); the fixture `tests/gold/width_unbounded.c` holds six results whose address a table takes, each `WidthUnbounded` on the parent at every compiler and level.

## The place of a result (D1007)

**Fact.** A result has a place: its register, the low bytes the body fills there, what stands above them, and a class (integer, float, bits). r2ssa owns it. `ResultPlace { slot, bits, above }` is that fact, for either register: `SourceFunctionInterface::result_place` states it from the register a return names, else from the `SourceUnprovenResult`. The header, the `return`, the call, a discarded call and a cycle's fixpoint read only that.

**Where it was dropped.** The interface of an unproven float result named XMM0 and r2types kept its width alone, so the header said `r2sleigh_result_u64`, the return converted the `double` to an integer and the caller converted it back: 3.39 arrived as 3.0. The convention model also names the lane at 8 bytes on x86-64 (the cspec's `XMM0_Qa`), so bytes 8 to 15 of a vector are in no fact. AArch64's `q0` is 16 bytes in its cspec.

**Rule, step 1 (unproven results).**

1. The lane of an unproven float result is the whole register, 16 bytes on both machines.
2. `bytes` is the longest low run (4, 8 or 16) that the body or a stated call result fills at every direct return. Bytes left from entry are not filled: a scalar conversion leaves them, and so does an insert into a vector argument, and the body cannot tell the two apart. A reload fills what the machine loads: `movsd` and `ldr d0` clear bytes 8 to 15, so a printed zero is the value.
3. A call result fills the bytes its callee's place states, and no more. Bytes above a run are `SourceAbove::Undefined`. A call that reads one gets a residual, wherever the value goes next (a store, a return); a call that reads none gets no mark. u_mem is this case: it stores and reloads all 16 bytes with `movups`, and the 8 upper ones come from a call that states 8.
4. A tail is a call whose result this function returns. The run is that of the direct returns, or of the tails where there is none. Each tail is compared with it: a callee whose place is narrower, unproven ones included, leaves that exit a residual and does not narrow the header. r2dec prints a tail only where the two places are equal, size included.
5. A run of 0 is the argument register handed back as found. The header names the place. The return reads the parameter where one is stated for that register, at the parameter's bytes, and is a residual where none is (`p0`).
6. A call to the function itself reads the same place as any other call.
7. The class of a 16 byte run is bits. The carrier is `__uint128_t`, under the prelude's result typedef and carrier at 128 bits (r2sleigh_result_u128). A run of 4 or 8 bytes keeps `_u32` or `_u64`.
8. A float place crosses the return and the call as bits, by `r2sleigh_float_to_bits_N` and `r2sleigh_float_from_bits_N`. No number conversion is spelled between a carrier and a float.

**Step 2 (D1008, proven results).** A closed world that reads the lane decides the width from the uses, on the whole register: a use that depends on a byte from 8 up makes the result 16 bytes of bits, else it is `double` or `float` as today. A copy or a spill asks its own uses; a store that leaves the frame is a use. The body's writes prove no width, since `movsd` from memory clears the upper half.

**What stays unproven.** The C type of every such result, and a body that writes both result registers: `SourceCallResult::Unproven { integer, float }` stays, its return is a residual and a call that reads a lane gets one. Where such a body also leaves by a tail whose result is in the float register, that register crosses as bits and a read of the integer one is a residual. In step 1 the proven `double` of a vector stays wrong (46 known functions), and so does a tail callee decided that way.

**An entry value no byte of which is read** prints as zero: the base of a lane write whose other bytes the text drops. Each return the text prints is a read of its place. That no call reads the result is an assumption of the closed world, so it does not make a returned entry value a zero; that value stays a residual (`DemandedBytes::is_unread`).

**Cost.** No new walk of the live-out: the run is read off the one the float lane already has. One pass over the blocks states the call each `CallDefine` stands for. `HeldBytes` reads a value the lift recorded off its record and solves the rest as one least fixpoint on `r2ssa::fixpoint`, so the run costs `O(insts + edges x bytes + returns)`. A value on a cycle has one answer whichever return asks. A byte rises from what the paths into the cycle left, so one they left from entry stays unfilled, and one nothing reaches is undefined. The recursion before it took such a byte as data and walked every path around the cycle. A 16 byte run demands all 16 bytes of its inserts. On AArch64 every scalar write clears the upper bytes, so most unproven float results there have a 16 byte run; the bound of 1.01 in instructions per timed case is measured on both architectures.

**Tests.** On both architectures unless named. 16 bytes read: `q25` and `q4` give both words. The low 8 bytes read: `q37` keeps its bits. A float at 4 bytes. The upper half read alone. Runs of 16 and 8 on two returns. A run of 0. A tail to an unproven callee, and one to a narrower place. Recursion: the member and its caller read one place. A discarded result: the extern equals the header. `cvtsi2ss` read at 8 bytes (x86-64, `q73`). A body that writes both registers converts nothing. A `movsd` reload has no residual; u_mem has one.

## Open questions

1. The register effect is computed on ask or deposited by `SiteFates` ("S31b as built", ruled). pumasim `0x3b6b20` does not meet the note's gate (-0.07 G against -0.08 G, run spread 0.014 G); the next lever is D354.
2. The loader-write refusal (`Unknown` writes) costs no census or DecBench binary once r2image states `Reserved` and `Copy` (S31a as built); MIPS's whole reserved table and undecoded Mach-O chain formats still refuse.
3. A cold `pdd` prepares a function twice where an owner's statement moves its result (D226). The step is S36's f57e1cb57 ("The cold step, bisected"). No output-identical one-preparation design was found: the raw walk has no accept check, and SSA reuse saves at most 1.3 G of the 4.75 G. Open for the maintainer: keep the bound of two and regrade D226 against #366 (24.46 G), or fund a design that states a callee's float lane without its resolved body. Owner `resolved.rs`.
4. Row numbers come from ROADMAP's "Reserved rows" table. This ADR holds D310 to D313.

## D589 as measured (round 15): the relifts' price, and what a projection must state

A probe kept the walk `RegisterEffects` lifted until the popped `SiteFates`
read it, and freed it there (never pushed). Only the counted relifts went:
`walked.computed` fell by 497, 1,794 and 408 against 495, 1,792 and 407
relifts (the rest are walks `Walked`'s newest entry then reused). Contabo
`instructions:u`, median of 3: cold 0pack `pdd @ 0x62ecf0` -2.135%, cold
pumasim `pdd @ 0x23fdf0` -3.721%, bash `pdf @ 0x1e1d0` -2.066%, outputs
byte-identical. That is the most a lane-flow projection can save.

The ruled projection keeps, per block, the events the site-fate pass reads:
result-lane reads and overwrites, call sites, returns. The deep read reads
more. `Reading::effects` folds each printf-format call's format register
with `BlockOrigins` over every operation of its block (D218), and where that
leaves the format unknown it asks `ConventionSeal`, which lifts the body
again and seals it; `count_of` reads the last write of the count register
the deep effect names before each counting call. A `COPY` into the format
register is no result-lane event, so the projection drops it. A projection
that serves the deep read states, per call site and at the lift, the folded
format address and the count register's last write. That widens the ruled
event set, so the build stopped there (ROADMAP D589).

## D589 as built (round 16): one lift per body

Default taken (round 16 ruling, finding 3): the projection's events are
widened by two per-site facts, the address of a float-free printf format the
one lift folded (the block's `BlockOrigins`, else the seal's fold) and the
count register's state before each counting call (`count_of`). Both are
computed at that lift by the same functions; no output or premise moves.

Proof the projection is exact. `Pass::step` leaves every live set as found
on an operation that is inert, or that is no call, no return, has no
unstated read and whose output and unignored inputs cover no lane byte: the
kill is empty, the doubt is the output's lane bytes (none), nothing merges
and `read` adds nothing. A pass over the remaining steps in order, with the
same modes, edges, `leaves`, `open` and `irregular`, gives the same `Live`
at every block start and the same fate at every site. `predicated` and
`count_of` read operations a step drops, so each call event keeps both.

Shape. r2ssa `site_boundary.rs`: one `Pass` over a `Steps` trait, which the
lifted blocks (`CallerFlow`) and the projection (`LaneFlow`) implement; one
`step`, no second transfer function. `LaneFlow` holds the graph, per block
its events (operation, weak/call/return/unstated flags, a lane mask written
and read, the nonzero lane bytes in one arena) and per call its count
statement and predication. `O(B + E + events)`. r2engine `fates.rs`:
`RegisterEffects` deposits a `LaneFlows` row with the projection, each
call's callee, the folded format addresses and the direct sites; `SiteFates`
takes it (`Retention::Consumed`, `Db::take`: released once read, so nothing
is computed from it twice) and asks no `Walked`. The format's `CallEffect`
is not stored: `import_takes` reads the depth. Where the deep effects name
other lanes or another count register, the body lifts again and
`site_fates_relifted` counts it; that counter now counts a real lift in
`SiteFates`, no longer a held row in `CallersFirst::pop`.

Measured (Mac release, probe build that also lifted each projected body and
compared, never pushed): projected bodies equal to their lift on 495 of 495
(0pack `pdd @ 0x62ecf0`), 1,792 of 1,792 (pumasim `pdd @ 0x23fdf0`), 407 of
407 (bash `pdf @ 0x1e1d0`), 108 of 108 (bash `aa; pdd @ 0x2e630`), 2,333 of
2,333 (pumasim 50-function session); `site_fates_relifted` 0 on each;
outputs byte-identical to the base. Rows a deep read deposits whose own
`SiteFates` is never asked stay held: r2ssa bytes live at the session's peak
4.9 MB (4,386 rows, mean 2.2 KB, largest 114 KB), 3.2 MB on cold 0pack.

Peak RSS, the gate D589 misses (Mac, release, session): 675 MiB at the
base, 699 to 715 MiB across head builds. The live heap peak moves 492.5 MB
to 496.8 MB (`alloc-count`, `R2S_ALLOCATIONS=1`); the rest is freed pages
mimalloc keeps until its next purge (`PURGE_EVERY`, 64 MB), whose phase
moves with the 2,333 lifts removed. The exit judges it in D588's sum.

## Pads in the flow (D598, round 16)

A call with a landing pad has two successors: its normal return, and the
pad the unwinder enters when the callee or a callee of it throws. The lane
pass reads the second edge with the entry state below. Each clause carries
its citation; a clause with none found stays open, and the edge then reads
that register as `open`.

1. The unwinder writes two registers before entering the pad. Itanium C++
   ABI, Exception Handling, section 1.6.3 (personality routine, phase 2):
   "it may set up registers (including IP) with suitable values for
   entering the landing pad". Which registers: GCC 14.2.0
   `libstdc++-v3/libsupc++/eh_personality.cc:728-731`,
   "`_Unwind_SetGR (context, __builtin_eh_return_data_regno (0),
   __builtin_extend_pointer (ue_header)); _Unwind_SetGR (context,
   __builtin_eh_return_data_regno (1), handler_switch_value);`". x86-64:
   `gcc/config/i386/i386.h:2124` "`#define EH_RETURN_DATA_REGNO(N) ((N) <=
   DX_REG ? (N) : INVALID_REGNUM)`" with `gcc/config/i386/i386.md:408-409`
   `(AX_REG 0)`, `(DX_REG 1)`: RAX and RDX. AArch64:
   `gcc/config/aarch64/aarch64.h:702-704` "Use R0 through R3 to pass
   exception handling information" and `((N) < 4 ? ((unsigned int)
   R0_REGNUM + (N)) : INVALID_REGNUM)`; the personality sets only data
   registers 0 and 1, so X0 and X1. The edge kills those lanes: a pad's
   read of RAX, RDX, X0 or X1 reads the unwinder's value, never a call's.
2. Callee-saved registers are as at the call. Itanium C++ ABI, section
   1.6.3: "All registers specified as callee-saved by the base ABI are
   restored". A lane is no callee-saved register on either machine, so no
   lane value crosses the edge by this clause; `unwritten` intersects what
   the callee keeps with the convention's callee-saved set on the edge.
3. Every other call-clobbered register is undefined. Itanium C++ ABI,
   section 1.6.3: "scratch (or caller-saved) registers are not preserved,
   and their contents are undefined on transfer." The edge makes every
   other lane doubtful, as a weak write does: a pad's read of it is `open`,
   never `Read` (no value is stated) and never `Dead` (the read is made).
4. The callee did not return, so it states no result on the edge: no pad
   read is a read of the unwinding call's own result. That call's fate is
   its normal return's.
5. Memory is as after an unknown call: open. No clause above states memory,
   and the pass tracks registers only.

The stack pointer as at the call (the unwinder restores it from the frame's
CFI, DWARF 5 section 6.4) is not a lane and is read by no clause here.

As built (r2ssa, round 16): `CallerFlow::with_unwinds` takes each call's
pad address and the unwinder's registers. `Graph::unwinds` holds the edges;
the pad block is a predecessor of the call's block, so the worklist requeues
the call when the pad's live set moves. `Pass::step` joins, before an
unwinding call, the pad's live-in with the unwinder's lanes killed and every
other lane's read, returned and forwarded bytes moved to `open`; a pad no
block starts loses every lane. `LaneFlow` keeps the edges, so the projection
and the lift give equal fates. `unwritten` keeps nothing where a pad reaches
a return or names no block (clause 2, default-deny), and S30's `fate_from`
answers `Other` on any body with an edge. Complexity unchanged:
`O((B + E + U) × LANES)` per pass. The engine passes no edge yet: part 3
(walking pads in `lift_body`, per-reader refusals) waits on D632, the next
closed-world refusal on both unwinding images.

## D443 as built (2026-12-10, r19c-d760)

What every return of a function hands back in a storage is one fact with one owner, `liveout.rs`, and recovery reads it as an aggregate. Before, `FunctionLiveOut::compute` walked back from each returning block on its own (`collect_reaching` (history)), so R returns cost O(R (B + E)) per storage, and recovery asked it per lane and per candidate (`result_register_written`, `written_on_every_return`, `lane_supply`, `left_by_calls`, `body_proven_result`, `seed_result`, the direct returns beside a tail). On `scaling.py`'s `unproven_returns` each of the first two grew 3.97x per doubling; D760 removed linear visits elsewhere and the dimension's scans rose from the 2.192 hold to 2.202.

What recovery reads of a storage's returns is aggregate: the values that reach some return, whether any block returns, which returns are unresolved, which are clobbered, and (body lanes) whether a path reaches a return from the entry unwritten. None of it needs a set per return. `ReturnReach` answers it:

- One walk back from every returning block at once (`Region::walk`). Each block is reached once and read once by `reach_in_block`; the walk records each block's definitions, whether it stops the walk (a covering write or a call or supervisor call that clobbers), and each edge `(predecessor, block)` it goes on along. Per-block facts do not depend on which return asked, so this is exactly the union of the old per-return walks' block sets. O(ops + phis + B + E).
- Three spreads forward along those edges (`Region::spread`), each block marked at most once, O(B + E): `found` from every recording block (a return's walk records a definition), `clobbered` from every clobbering block (a return's walk reaches a clobber), and `from_entry` from the entry where it neither records nor stops, through blocks that record nothing (a return's walk reaches the entry having written none of the storage).
- A return is unresolved where a storage's walk is not `found`, is `clobbered`, or is `from_entry`; clobbered where it is `clobbered`. This is the old per-return `complete = found && !reaches_entry && !clobbered`, for every return at once.

Invariant: for each return r and storage s, r is marked by a spread iff the old walk from r would have reached a seed of it, because the edges the walk records are exactly the steps any return's walk takes from a block that lets it through, and the spread follows them in reverse. With S storages the whole is O(S (ops + phis + B + E) + R log R) for every input, with no set copied or unioned per block: the values are one dense `IdSet` per storage. `ReturnReach::beside` sets returns aside before the walk (what `compute(..).without(..)` did after it). `Reaching` is the same walk from one block, for a body's tail reads: its block marks are allocated once per body and cleared by the list of blocks a walk touched, and the values come from the walk's records, so each question costs O(ops + phis + E + k log k) of the region it walks (k values found), not O(B + V/64).

`FunctionLiveOut::compute` keeps the values per return. Its one pipeline caller is the collection (`semantic::CollectedLiveness`), once per artifact; the per-return sets are read by `ValueLiveness` (a returned value is read at the end of each return it reaches) and by `demanded`'s `without`, which drops the returns a written result leaves undefined. Every aggregate-only reader takes `ReturnReach`: `DemandedBytes::of`/`of_returning` and `exits_are_named_beside` read its values and unresolved returns, and the prepare stage's `release_undemanded_bytes` builds it with `ReturnReach::stated` (an empty storage list leaves every return unresolved, as `compute` does), so the seal pays no per-return walk. It runs `ReturnReach`'s passes and then walks back from each return over the `found` blocks only, reusing each block's recorded definitions, never `reach_in_block`. That part stays O(R (B + E)) at worst (many returns behind one write of the storage); D443's row keeps it open. Exact per-return sets are per-source reachability sets of a general graph, for which no linear algorithm is known.

### The per-return sets on chains (D795, round 20)

A found block that records nothing and goes on to exactly one found block hands back what that block hands back, so each found block has a chain head (`Region::chain_heads`): itself, or its one successor's head, settled in one pass over the found blocks with each followed chain compressed, O(B + E). A return's walk starts at its head and steps to heads, so it visits only blocks that record or merge. On `shared_result_returns` (n tests, each to a return, behind one write) every head is the writing block and each walk is one step: O(B + E + Σ|set|), the output's size. The bound stays O(R (B + E)) where returns sit behind many merges; the sets are unchanged (`the_linear_passes_answer_as_the_walk_per_return`, the old walk as oracle).

The return boundary's walks for the return registers and the stack pointer (`collect_source_boundary_facts`) walked back from each return alone, O(R · depth) on the same shape; they now join the function's batch of reaching walks (`ReachingWalks`), whose clean blocks' answers are one per storage and policy whatever walk asked (doc/adr-cold-closure.md, Reaching walks), as the calls' walks already did.

Measured (`scaling.py` as CI runs it, N = 256 to 512): `shared_result_returns` Ir 2.374 to 2.275 and scans 2.140 to 2.000; its `OPEN`, `SCAN_OPEN` and `OPEN_SITES` entries are deleted.

- Equivalence: `liveout::reach::the_linear_passes_answer_as_the_walk_per_return` (proptest, 512 random CFGs with full, partial, second-register and call writes and loops), `the_shapes_agree_with_the_walk_per_return`: values, per-return sets, unresolved, clobbered, `has_returns`, the set-aside form, the one-lane form and `reaching` from every block, against the old walk kept verbatim as the oracle. Red on a mutant that lets the entry spread through recording blocks.
- Cost: `return_reach_is_linear_on_a_chain_and_on_many_returns` (`work-meter`) bounds element visits at 2N by 2.05x those at N (N = 500, 1000, 2000) on a chain of partial writes with one return and on N returns behind a chain of N tests; `compute`'s per-return sets on the chain likewise. `the_prepare_stage_demand_is_linear_on_many_returns` bounds `release_undemanded_bytes` under a `RAX` result the same way on N returns behind one AL lane write; with the old `compute` there it read 261,019 to 1,022,019 visits at N = 500 (3.92x).
- Measured: `scaling.py` `unproven_returns` scans 2.202 at 8de986625 to 2.000, its `SCAN_OPEN` hold and `OPEN_SITES` deleted; Ir 2.203 (budget 2.3). Release, one `RAX` lane, 8de986625 against this: a chain of 8000 partial writes, `compute` 4.03 ms to 3.29 ms and the aggregate (the old `over_every_return` (history), now `ReturnReach::over`) 2.87 ms to 2.36 ms, each about 2x per doubling (the refuted component-union design took 3.03 s here); 8000 tests each to a return that writes nothing behind one entry write, `compute` 7.11 s to 289 ms (the per-return sets; 4x per doubling, the open part) and the aggregate 7.03 ms to 5.97 ms. The census and A1's containment over radare2's ELF bins are unchanged.
- Release `pdd`, 8de986625 against this (`instructions:u`): 0pack `0x58e3d0` 52.397 G to 52.353 G (-0.08%), pumasim `0x23fdf0` 135.334 G to 135.368 G (+0.03%); output identical.

## D812 as built: a register effect's seal states no callee

The DWARF corpus (D809) found `pdd` panicking on 11 Lua functions at aarch64
-O2/-O3 (`view.rs:534`, "a statement asks for no other root"). The chain:
`CalleeReads(g)` asks `RegisterEffects(caller)` for a call it walks; the shallow
format fold leaves a reloaded format unknown and asks `ConventionSeal(caller)`;
the seal states the callees whose writes kept the loaded place (D376) from
their alone reads, and `g` is one of them, so `CalleeReads(g)` reaches itself.
The broken invariant is `RegisterEffects`' own: no row reads another, and D376's
"an alone read asks none".

The test's shape (`a_format_seal_below_an_alone_read_asks_no_callee`): `g` calls
`caller` on a path that never returns, and `caller` reloads its spilled format
past its call of `g`. `y`'s build asks `g`'s writes, so `g`'s alone read asks
`caller`'s register effect, whose format fold seals `caller`; that seal asked
`g` to state itself, which is `g`'s alone read again.

`ConventionSeal` is keyed by `SealAsks`. A shallow reading asks
`SealAsks::None`: the seal states no callee, so nothing below an alone read
reads a statement, whatever order the session asks in. Its fold is sound and
coarser: a callee it would have asked stays unstated, so a place it kept stays
unknown. `SealedConvention::unasked` says so, and a format the seal then left
unknown marks the `LaneFlows` projection `unasked`; `SiteFates`, a deep reading,
does not take such a projection but lifts again and seals with
`SealAsks::Callees`, so its fates read what they read before (the lane-flow
test's `f` stays `void`, at one counted relift). The cost is one seal and one
lift per body whose spilled format crosses an unstated call; a cycle the old
seal entered is not entered at all, so no answer depends on where a walk
entered it.
