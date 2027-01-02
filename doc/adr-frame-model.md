# ADR: one frame model

Status: proposed (ROADMAP P4, after F2 and M; decision D14)

## Decision

The frame model is one index of the sealed function (doc/adr-one-ir.md) and
the only owner of what a stack frame holds. Today twelve places each decide
part of it: identity (`ObjectModelBuilder`, `promote.rs`'s `PromotedSlot`,
r2types' `StackAddressRoot` slots, and the binding plan's `stack_m{offset}`),
extent (three rules), escape (four analyses), containment (three rules), and
roles. On top of that, r2engine's `restated_slots` (history) feeds proofs back in as
declarations.

- **Inputs:** the stack roots (exact, entry-relative, indexed); the memory
  accesses with their widths; the call boundaries, including what a callee
  writes through a pointer; the declared slots (debug information only); and
  the frame boundaries (save slots and the return address, from the machine
  profile).
- **One partition.** The frame is a set of disjoint intervals of entry-stack
  offsets. It is built in one pass over the accesses and the declared slots,
  with an interval tree for containment. An object's identity is its
  interval, and `ObjectId`s are assigned in offset order, so they are stable
  for a sealed function.
- **One extent rule,** applied in this order: a declaration; then a proven
  layout (an array stride over an index range); then the union of the
  accesses and of what callees are proven to write. There is no gap-filling
  and no largest-width guess.
- **One escape analysis,** on the fixpoint driver. An object escapes when its
  address reaches memory, a call, a return or an unmodelled operation.
- **Roles from structure:** Local, ParameterHome, SavedRegister,
  ReturnAddress, OutgoingArguments, Padding and Canary. A canary is a slot
  written once at entry from a load relative to the thread pointer, read only
  by a comparison whose failing edge reaches a call that does not return, and
  never escaping. Its comparison is elided as a `compiler-inserted` obligation
  under `Premise::UbFreeSource`, and the premise is shown. A consumer that
  refuses the premise (A's `--strict`, a verification mode) keeps the check
  as a residual.
- **Promotion is an SSA rewrite.** A private, non-escaping object whose every
  access is a full-width load or store of one value becomes that value. The
  rewrite reads the frame model, replacing pre-SSA `promote.rs`.
- **Dead frame stores.** `PreparedFunctionCertificates::dead_frame_stores`
  holds every access of a frame object the function allocates at each of its
  accesses (`CalleeStackAllocationCertificate`) when every access is a write,
  the object does not escape, no call reaches it (`FrameReach`: an unbounded
  call reaches every object, a bounded one its argument area), and no access
  reaches it at an unbounded index (`StackSlotCertificate::unbounded_index`,
  any frame object, owned or not). The set is empty while any frame read has
  an unbounded index: since objects partition the frame, only such a read can
  land on another object. Filled once per sealed artifact (and per
  `with_assumptions`), O(objects + accesses + calls); r2dec reads it.
- **Caller slots.** `PreparedFunctionCertificates::caller_stack_slots` holds
  each object at or above the entry stack pointer that the body reads and no
  access writes, outside every stack parameter the interface admits, with its
  entry offset and what it holds: the convention's argument area
  (`UnadmittedArgument`) once the argument area's place is proven (the
  convention states stack arguments, and the return address's place is
  known or a call leaves the stack pointer alone), else `HeldFromEntry`, which
  the return-address slot always is. Filled once per sealed artifact,
  O(accesses + parameters); the staged renderer reads it.
- **No feedback.** A declaration belongs to the debug information and a proof
  to the frame model, and neither is restated as the other (C).
- **Consumers read it:** the certificates, memory SSA (its locations become
  frame objects, with phis keyed by `BlockId`), r2types, the renderer, and
  `afv`/`afi`, so the shell and the C name the same objects the same way.

### Escape spans

D290 as built (2026-11-13, `rd-frame`). One walk states frame escape: `semantic::frame_reach::walk`, run in `function/build.rs` before slot promotion, over the raw SSA from the entry stack pointer. Each value holds a set of entry-offset points (`Exact`, `Indexed` up or either way, `Derived`), at most 64, past which it is `Top`. The result, `FramePoints`, is held on `SSAFunction` through preparation; a function with none (raw and pattern builds) reads the whole frame.

- **Sinks, default deny.** A `CallUse`, a `CallOther`, a stored value no carrying place takes, a register a call reads without a convention, and a place a call's argument area reads (`CallReads::stack`, `handed`) put the points in `escaped`. An access no exact load or store of one place states (an indexed or merged address, a linked, guarded, atomic or block access) goes to `opaque` with its operation. A target, a return or any other consumed use is `whole`. A tail transfer hands on the address each register holds where it runs: the version the nearest definition up the dominator chain states, not every version defined before it (D381, D755). That is the held version only where SSA keeps the merge: SSA's liveness (`phi::live_in_by_block`) reads a call's argument registers and a return's result, but nothing at a tail, so an address one arm alone takes before a tail has no merge there and is not handed on (D757).
- **Derived.** A value computed from an address by more than offset arithmetic (a mask, an `xor`, a merge of an address with a non-address, a merge or held place that moves again) keeps its points as `Derived`. The seal keeps a derived address in its object (provenance under `UbFreeSource`). Promotion and the canary place it nowhere, as an unknown address. The re-move rule is the widening: a stepped pointer settles in two rounds.
- **Upward indices (D731).** An `Indexed { from, up }` point is the address `sp + from + i`; `up` states `i >= 0`, so the access reaches only `[from, ∞)`. `up` holds only where the index's top bit is proven clear (`clear_top_bits`): a zero extension adds its fill, a mask keeps the larger count, a logical right shift by `k` adds `k`; a value below `2^(w - z)` shifted left by `k <= z` keeps `z - k`, and a product of factors below `2^(w - za)` and `2^(w - zb)` is below `2^(2w - za - zb)`, so it keeps `za + zb - w` where that is positive. Anything else, or past 32 visits, proves nothing. A second index added to an indexed point keeps `up` only where both are upward, and a constant added or subtracted moves `from` with it, so `from` stays the least address an upward point reaches.
- **Readers.** Promotion asks `reaches(place, saves)`; the canary decision asks `may_reach_below(end)`, which no object bound or save separates ("D800 as built"). The seal maps escaped points with `FrameIndex::containing`, adds the points of each opaque access the object model places in no frame object or in the unknown object (S27's rule), and closes the objects to the compiler slots (saves, a decided canary at its slot's base): nothing proves where the object an escaped address points into ends (`rows[4]` is four objects to the partition and one to the callee that indexes it), and no C object spans a compiler slot. `escaped_incoming` is the escaped offsets at or above 0, and 0 where a run passes a variadic spill the convention row says adjoins the stack arguments (D762).
- **One build.** The spans are read from the points before the object model exists: a run opens at the lowest escaped place, or the start of the place an interior address lies in, and at the points of opaque accesses no stack root places; it closes at the next compiler slot's offset, else at its last place's widest access. Under `whole` runs still open (an escaped object keeps its extent), but a derived point opens none: its offset is where its address was computed from, and nothing keeps it in that place's object (D755). `collect_object_and_memory_facts` builds the model once; `BuildInputs` (history) and `CallAreas` are deleted.
- **One end per span (D368).** The object builder clips every callee write span and escape run to the frame boundaries once, before the evidenced roots read them, so an object's extent and its callee reach are one end. A reach that still passes every boundary refuses (`frame-callee-reach`) and the object keeps its accesses' extent. aarch64 clang-O1 `shape_pointer_to_pointer` had read an unclipped `2^35` end, overflowed `u32` and dropped the reach. An object's accessed extent ends at its frame ceiling the same way (D761): an index bounded only by its type is MAY evidence, and lab1B `0x80489b7`'s `stack_m33` (external) had stated `u32::MAX` bytes from `i < strlen(buf)`.
- **A select is a merge (D260).** A `Select`'s two arms are merge sources, as a phi's are (`Uses::selects`); its condition is only tested. An opaque access whose points lie in several escape runs joins the runs from its lowest to its highest into one run unless a compiler slot lies between (`join_spans`), and the object model places a select of two frame addresses of one object plus an index in that object (`selected_object`), indexed from a displaced base, so no layout is proven and every access states `frame extent (unbounded index)`. Before, the select was `Derived`: the access was placed nowhere and its read was `TermNotSpelled`. Cost: `O(operations)` for the uses, `O(1)` per address, `O(unplaced accesses x runs)` for the joins.
- **A canary inside an object.** One rule, read in the object build before any escape run is seeded: a canary store inside a declared slot, a write span clipped to the frame boundaries, or above the root of a write no extent bounds (to its boundary) is no compiler slot. The escape runs and the seal both read `ObjectModel::interior_canaries` (history).
- **One stack pointer per call (D351).** The walk places each call's area base once, in the boundary's coordinates (a `CallRestore`'s pointer, else the reaching one past what the transfer spends), on `FramePoints::call_bases`; the seal maps `CallReads::stack` from it to objects, and a call it does not place reaches the whole frame.
- **Sources of a load (D986).** A load from a carried place has as its sources the stores that reach it, as a merge has its operands (`walk/slots.rs`). Where every one stores a frame address the load holds what the place holds. Where some store something else the load holds those points as `Derived`, so an access through it is at no placed address: that round is unplaced and ends the walk, and the function promotes nothing. Where none stores an address the load holds none. The entry is a source of its own: on a path with no store the place holds what it held before the function ran. Before, a store of anything but a frame address left no trace, so `*p = y` after `p = c ? &v : o` was an exact store to `v`, and the write to `*o` was lost without a mark. With debug information the same functions were right, since a declared local stays in memory and so carries nothing.
  The entry counts as a source because the code is read, not the C rule about unset variables. It costs nothing on the 192 GCC builds: the form without the entry gives the same text on the 71 functions the rule first changed, and it can refuse nothing the strict form accepts, since it drops a source and adds none. An access through mixed points keeps the whole frame in memory (D987). Such a walk is unplaced and not whole, and `escaped_incoming` still lists what it knows: an address with no offset makes the frame whole, and a `Derived` point below 0 reaches an argument only by arithmetic that leaves its object. In 159 of the 192 builds, 1,403 of the 36,629 functions whose walk and seal were both traced are unplaced, not whole, and list no offset at or above 0; the count was stopped there.
  A store that writes the place in part or at another width, a block copy and a call's write need no source here, since each keeps the place from being promoted, and a place not promoted carries nothing in the last round: `place_facts` refuses two widths and an overlap and any place the caller owns, `eligible` refuses a place an opaque access, a call's write or an escape reaches.
  The walk runs the flow when no value is pending, over the places accessed or given an address since the last time, and a load with mixed sources is degraded only when the flow moves nothing. Each pass after the first follows a value that rose. A value rises at most 65 times (64 points, then `Top`), so the passes are at most `65 x V + 1`, and one costs `O(moved places x (B + E) + accesses)`.
- **Carried places.** Promotion assumes every place an address is stored into carries it to its loads, then withdraws the places it refuses until the assumption holds, at most one round per place. A round that reads an unplaced address promotes nothing, so its places keep their stores: the walk runs once more with no place carrying and holds both rounds' points, so each stored address also leaves. An entry edge runs the prologue again, so any escape or opaque access there reads the whole frame, and promotion refuses.

Deleted: `slot_promotion::Reach` with its classifier, `stack_protector::escapes`, `FrameReach`'s seal taint (`escaped_objects` (history), `Carry`, `Incoming`), `CallAreas`, `BuildInputs` (history) and the second build. Cost: the walk is `O(rounds x 65 x (V + E))`, rounds at most the carrier places; the seal is `O(points x log objects)`. Moves, judged by the Exit bar: a phi of two exact addresses keeps both, so the places it reads stay in memory and the rest may promote (promotion said `whole`); a compared address no longer escapes the canary's slot; gcc -O2 `shape_byte_indexed_buffer`'s run opens at `rsp + 8`, where the old taint's origin union also took `rsp + 0`.

## Reloads

Value ranges narrow by copy class, and two loads of one slot are two values. `r2ssa::reload` names, for
each load of an exact entry-stack slot, the earlier load it rereads: the two loads read one width at one
slot along a chain of blocks each entered only from the one before, and no write to a slot that may
overlap, call or opaque operation runs between them. The value solver reads such a load as that earlier
load under what its block assumes, and puts the loads of one chain in one copy class, so `cmp dword [rsp +
0x10], 0x11; ja` bounds the index a later `mov eax, [rsp + 0x10]` feeds a jump table (libc-2.31 `clnt_sperror`)
whichever load of the slot the compare read. A slot nothing escapes is promoted to a value (P4.3) and needs
none of this. Memory SSA cannot own the fact: the object model it is built over reads the value ranges. Cost
`O(ops log h)` for `h` held slots: one table is walked down the chains with an undo trail, so a branch copies
nothing, a clobber moves the table into the trail in `O(1)`, and a store to an exact slot keeps what it
misses, looking only at the slots within 64 bytes of it; any other write drops all of it.

A word outside the exact frame is held too (D244, 2026-11-11; this replaces "stack slots only"). Two loads of
one width whose addresses are one constant, or one copy class plus one constant, read one place. The later is
the earlier's bits along the same chains, and any store, call or opaque operation between them ends that:
nothing says a pointer is outside the frame, so a frame store drops every place, in `O(1)` by starting a new
era. The proof obligation: both loads read one address value, and no operation between them on the one path
that joins them may write memory at all. An operation the walk cannot prove writes nothing ends the fact, and
an unproven pair is two values (`a_store_through_an_unknown_pointer_keeps_the_pointed_loads_apart`). Places are numbered densely over the loads that share one (`O(L log L)`), so a lookup is one index. The
premise is that no other agent writes the word between two reads no operation separates. The compiler that
emitted `cmpl $0x16, (%rax); ja; mov (%rax), %edx; jmp *table(,%rdx,4)` took it: its table has 23 entries, and
a volatile read is never duplicated. A program that breaks the premise reads past its own table. Measured: gzip
`printf_fetchargs` `0x10f89`, find `0x94af` and `0xa9b0`, diff `0x76c0` (a static address) each read `4294967296
entries` before.

A word read where chains meet is held when every edge brings it (2027-01-02). At the join `J` a load `L` reads
one word, and on each edge `P -> J` a load `Li` on the chain that ends at `P` read the same word: its address
is `L`'s, with the merge of `J` its base is taken through to that edge's operand, or with a base defined in a
block that strictly dominates `J`. Where nothing is added to the base, the operand is the address itself, so a
loop that steps it (`p = p + 1`) brings the word one past the merge. Nothing may write between `Li` and the
end of `P`, nor between the start of `J` and `L`. Both addresses are then one address, also where the edge
closes a loop and `Li` is `L` of the round before. The base of `Li` is defined above `Li`, and the chain from
`Li` to the end of `P` does not define it again, so the edge's operand is computed from the value of the base
that `Li` read. The base of `L` is a merge of `J` or is defined in a block that strictly dominates `J`, and
nothing from the start of `J` to `L` defines it again. A copy is as fresh as its source, which is defined
above it. The range of `L` is then the join over the edges of `Li`'s range under what its edge proves
(`values`, one cell at `J`, widened at a loop's head as a phi is). `L` joins no `Li`'s copy class: on another
path it is another value. An edge that brings no load of its own, only what an earlier join holds, proves
nothing. mujs `js_typeof` (`0x4075f3`) guards the byte `[rax + 0xf]` against 7 on two paths with an `rax`
each, and its dispatch read 256 entries of a table of 8. A join asks for a word only where some load reads it
on every edge, so the cost is `O(Q log L)` over the `Q` edges of the words read below joins, besides the walk.

### Low bytes at a merge

A path tests the low bytes of its own register value, and the merge names the whole register, whose range says
nothing of its low bytes (2027-01-02). `lane_merge` states them: where a value read at 1, 2 or 4 bytes is,
with copies, extensions and low parts taken off, a phi, its range is the join over the edges of each edge's
own low part under what the edge proves. An edge's part is one computed in a block that dominates the edge's
source, or what the edge's value extends where that is as narrow, else the value the edge brings. Two low
parts of one value are one value, so they share a copy class and a test of one bounds both: the value is
defined above both, and a path that defined it anew would run past both again. bzip2 `main` (`0x401870`,
`movzx eax, al; jmp [8*rax + table]`) tests `al` against 0x49 on both ways in and merges `eax`. With both ways
in followed it reads 74 cases, where the merge alone reads 256. The cost is `O(V + L log L)` over the `L` low
parts, and for each merge its edges times the low parts of the value each brings: `k` merges of one value with
`k` parts cost `k^2`.

## Done

- P4.0, measured (2026-10-06): `scripts/frame_agree.py` compares `afv` with
  `pddj`'s declared locals at each entry-stack offset over the census. 99 of
  1218 offsets agree: afv-only 946 (promoted slots and saved registers the
  rendering declares nothing for), afv-twice 49 (one promoted offset at two
  widths), pdd-twice 43 (a slot and a temporary bound to it), pdd-only 31,
  type 29, name 21 (`afv` spells `stack_m{N}` where the rendering uses the
  debug information's name). This is the number every P4 step moves.
- P4.1: one extent rule's forbidden halves deleted (the gap extent and the
  widest-access guess); one escape analysis, `FrameReach`'s O(V + E) taint,
  with every sink stated once, read by the obligations (`private` is the
  frame objects not escaped), the certificates, memory SSA and r2dec's
  binding plan; `private_stack_objects`' per-object walk,
  `escaping_roots` (history)/`escaping_addresses` (history), `callee_reached` (history) and r2dec's own
  walk deleted; containment one `FrameIndex` (O(log n)). Census: one
  rendering fixed (stores to locals read through a pointer array were
  dropped), 14 `_start` reorderings. `promote.rs`'s escape set is P4.3's.
- P4.2: r2types' own frame-slot map, roles and authorizations deleted
  (3163 lines, unread in production); a frame object has one name
  (`SourceOwnedFunctionFacts::stack_object_name`: the debug information's,
  else `r2ssa::frame_object_name`).
- P4.4, `afv` half (amended 2026-10-06): `afv` lists the frame locals the
  C rendering declares (`VariableLocation::Frame`), read from the cached
  rendering, and the frame model only where the rendering refused. A
  promoted slot's value is reported at its offset (`SymbolRole::FrameValue`);
  a call's own return-address push is no local. `frame_agree`: 385 of 385
  offsets agree over rendered functions (90 refused). Coverage: three
  `_start`s gap 13 to 14, because the read of the caller's `[sp]` now stays
  before the pushes through the realigned stack pointer, in program order.
  Amended 2026-10-09 (D switch): `afv` reads the frame model for both
  pipelines, since staged declares one `frame` array; a promoted copy of the
  return address a return reads is frame management. `frame_agree` moves
  back toward afv-only offsets until P4's exit makes the two agree.
- P4.4, canary half (amended 2026-10-06): the check is decided in r2ssa
  before preparation (`stack_protector.rs`), not as a frame role: gcc at
  -O0 keeps the canary in a slot, but promotion often takes it out of
  memory, leaving two reads of the guard compared. Under
  `Premise::UbFreeSource`, which r2engine grants (`accepted_premises`), a
  check comparing two reads of the platform's guard slot (r2abi states
  it: x86-64 Linux `fs_base+0x28`, i386 Linux `gs_base+0x14`; a
  thread-local read twice is not one), directly or through a slot written once before
  the reload, whose mismatch edge reaches only a call that does not return,
  passes: the failing edge and block go, every reread becomes a copy of the
  first read (so a live `reload - guard` folds to zero), and the reads and
  the slot store are certified `compiler_inserted` unless something outside
  them is observed reading one (a returned carrier holding the canary keeps
  its residual). The removed failure block's instructions stay in the
  inventory as `CompilerInserted` obligations, so `total` does not shrink
  by deletion. The proof line and `pddj`'s `premises` name the premise. Census:
  14 functions lose the canary residual and `__stack_chk_fail`; one array
  shrinks to its own 16 bytes. The x86-64 baseline holds 38 canary traps;
  aarch64's guard is a global (`__stack_chk_guard`), which this rule does
  not read. A consumer refusing the premise is item A's. Superseded by
  "D800 as built": the check is decided on a proof, not on the premise.
- P5 (audit P5, #252): a call that moved nothing reads the stack pointer off
  the function's one reaching solve of its carrier (`ReachingStorage`): O(1)
  per call once its block is scanned, O(ops + (B + E) log B) per function,
  where a walk per call cost O(B · depth), cloning its path per block. A
  `ret` ends its block and an x86 `call` is followed by its `CallRestore`, so
  the solve crosses no transfer. gzdoom's AArch64 case fell from 34.9 to 3.3 s.

- D471, frame isolation (user ruling 2026-11-16): `Premise::FrameIsolation` is
  granted by default (`r2engine::native::accepted_premises`, withdrawn per
  request from `NativeTarget::premises`). The code is compiler output, so a
  callee writes its caller's frame only through an address the caller exposed
  or in a stack parameter home its contract states, and no caller reads a
  parameter home back; C17 6.5.6p8 and psABI 3.2.2 motivate it. The frame walk
  bounds a call site whose target is no address to `(i64::MIN, base)`, the
  call's own push and its callee's frame, where nothing states its writes;
  exposure stays the escape walk's, so a handed, escaped or globally stored
  slot keeps its load. A walked callee's stated write still kills. The walk
  sets `FramePoints::isolated` where the premise bounded an indirect call's
  write over a loaded place (`O(places + calls log places)`), and the function
  names the premise exactly there. D378's kinds E and O wait on a premise
  witness in the callee's statement.

## Left

- Extent, amended (2026-10-07, user decision "assume and label"): where
  nothing declares an object and no layout proves it, but code outside its
  own accesses may reach past them (an escaped address, or an index no
  value range bounds), the C declares the accessed extent and every access
  to the object counts in the proof's `assumed` column
  (`SsaArtifact::extent_assumption`). FrameReach closes an escaped address
  upward to the next compiler-owned slot (a save, the canary), so every
  store such an access could read stays (P4.1e). A layout proof (the
  `% d` rewrite) moves an object out of `assumed`. Measured: 46 rendered
  functions with an escaped frame object, 2 with an unbounded index.
  Per access (D799, ruling 2026-12-17 "marker, not gap"): each statement
  holding an access the ledger closes `Assumed` ends its line with
  `/* r2dec assumed: frame extent (why) */`, or `N frame extents` for N such
  accesses, `why` naming each `ExtentAssumption` once. The markers on a
  function sum to the proof line's `assumed` count, a statement the
  structurer copies (a tail, a joined return) marked at every copy; the C is
  unchanged.
- Extent, amended again (2026-10-07, user decision "merge the reach"): an
  escaped address may reach every object from it up to the next slot the
  compiler owns or that holds a register's entry value (a save, the return
  address, a parameter's home), so that run is one object
  (`FrameReach::escape_spans`, seeded into the builder as write spans and
  built once more). C's pointer arithmetic across it is then defined:
  `shape_pointer_to_pointer`'s `rows[4]` and its neighbours are one
  88-byte object, where the assumed extent split them into scalars and
  differed. A run opens at an object whose own address escapes, so the
  outgoing argument area below the locals (Darwin's variadic tail) stays
  the call's. Left assumed: an interior address reaching down past its
  object's base, and indexes no range bounds (39 census functions, from
  43). Cost: one arm64 -O0 `main` spells an interior address of its merged
  run through the stack pointer, a residual (r2dec's address spelling, D).
- P4.0, amended (D1, 2026-10-06): no second model beside the owners.
  `ObjectModelBuilder`, which the certificates, memory SSA, `FrameReach`,
  the binding plan and `afv` already read, grows into the frame model, and
  each other owner is deleted into it. The exit measure is
  `scripts/frame_agree.py`.
- P4.1: certificates and memory SSA read it. Exit: `ObjectModelBuilder`'s
  frame half, `FrameReach`'s containment, `private_stack_objects` and three
  escape analyses (`escaping_roots` (history), `FrameReach`'s taint, `promote.rs`'s
  `escaped`) are deleted.
- P4.2: r2types and the renderer read it. Exit: `prepare.rs`'s width
  fallback, r2types' frame roles and its `StackSlotKey` (history) slots are deleted.
- P4.3: promotion as an SSA rewrite. Exit: `promote.rs`, `PromotedSlot`,
  `promoted_slot_sites` (history) and the `(block, index)`-keyed promoted maps are
  deleted.
- P4.3 done (2026-10-07): `promote.rs`, its `promoted` map threaded
  through phi placement and renaming, and `promoted_slot_sites` (history) are
  deleted. `slot_promotion.rs` runs after SSA construction, before the
  stack-protector decision, so preparation seals one frame:
  - `frame_address.rs` resolves an address to a root and offset through
    copies, constant arithmetic and merges, the merges solved once on
    `fixpoint::sparse` (height 2). A recursive merge walk took 0pack
    `0x62ecf0` past 49 minutes.
  - An address escapes into a call use, a stored value, or a register a
    call may read (the convention's argument registers, every register
    without one); the stack and frame pointers are bases, never handed on.
  - Saves are entry-block stores of a preserved register's entry value
    (any register without a convention); a save read back stays in memory
    and bounds what an escape reaches.
  - Phis go at the iterated frontier where the slot is live (pruned).
  The census against `promote.rs`: rv_O2 13 -> 11 and branchy_arm64 O1/O2
  one residual fewer each. Pre-index saves kept in memory exposed the
  callee-allocation proof reading sp only at the access: P4.3d lets either
  edge of the access's machine instruction own it, the explicit area
  first (x86-64's red zone would otherwise mark a `push` implicit).
- P4.4: exit measured at P4's exit: the 38 x86-64 canary residual traps
  (all on `FS_OFFSET_0`) leave the equivalence baseline.
- P4 extent, left (2026-10-07): the canary elision let equivalence run
  functions whose residual trap had hidden layout defects. Fixed: the
  escape closure (P4.1e/g) and the `% d` layout proof (P4.1h). Standing:
  gcc -O1 `shape_struct_array` walks a pointer over a frame array
  (`p += 8`, eight steps), which no layout proof reads, so the C splits
  the array (UB in the rendering); a layout proof over an induction
  pointer closes it. gcc -O0 `unaligned_words` dereferences an address
  of unproven alignment as `*(uint32_t*)`: a renderer defect (R), not P4.
  gcc -O1/O2 `shape_byte_indexed_buffer` moved from residual-trap to an
  honest refusal.
- P4.5 done (2026-10-07): the frame owns the slots it proves
  (`SsaArtifact::proved_parameter_home`, `stack_slot_role`,
  `stack_slot_logical_type`); `restated()` restates only declarations,
  `restated_slots` (history) is deleted. Removing the restatement exposed
  `promote.rs` deciding escape upward only: P4.3a-c make a frame address
  stored or held in a register (at a call or the block's end) escape both
  ways to a save slot strictly between, take the frame pointer from the
  convention (`SourceMachineRoles::frame_pointer_storage`), and let an
  indexed address handed on escape both ways. Cost, judged: clang -O0
  `shape_pointer_to_pointer` stores `&rows` into `cursor` below it, so
  `cursor` stays in memory, the callee's reach no longer merges `rows`
  into one 32-byte object, and the rendering (counted `assumed`) differs
  where it was equal.
- P4.5: the restatement removed. Exit: the proved half of `restated_slots` (history)
  is deleted.
- Exit for the whole of P4: one owner of frame objects, and `afv` agrees with
  `pdd` on every local's name and extent.

## P4 step 0: frame agreement by class (round 16)

`scripts/frame_agree.py` at 768391be5 on the committed census (`tests/coverage/pinned`,
`tests/fixtures`; 203 functions with a disagreement, 132 refused and not compared): 0 of 582
offsets agree. Each class with one witness and its cause:

| Class | Offsets | Witness | Cause |
|---|---|---|---|
| `afv-only`, slot promoted | 337 | branchy_gcc_x64_O0 `gate_one` 0x401156: `afv` lists `uint32_t stack_m12 @ entry.sp-0xc`, the spill of `edi` at `[rbp - 0x4]`; `pdd` reads `arg0` and declares nothing there | slot promotion (`slot_promotion.rs`) turns the slot into values; `afv` lists the slot from the access, not from its fate |
| `afv-only`, inside a frame array | 171 | branchy_gcc_x64_O0 `main` 0x401764: `afv` lists `stack_m552` at `entry.sp-0x228`; `pdd` declares `uint8_t frame[568]` at offset 0 | the frame is one byte array where no layout proves its objects; `afv` lists the slots the array holds |
| `afv-only`, register save | 20 | branchy_gcc_x64_O0 `__do_global_dtors_aux` 0x401120: `afv` lists `uint64_t stack_m8 @ entry.sp-0x8`, the `push rbp` | a save of a preserved register's entry value is elided by `pdd` and listed by `afv` |
| `pdd-only` | 54 | the same `main`: `uint8_t frame[568]` at `stack:0` | the frame array's one declaration; `afv` has no row for it |
| `name`, `type`, `afv-twice`, `pdd-twice` | 0 | none | no offset is named by both sides, so no name or type is compared yet |

Every disagreement is one side stating an object the other states as something else: no offset
holds two objects with different names or types. The first P4 code row is D633, from the
largest class: the frame model states each slot's fate, and `afv` lists it by that fate.

## D633 as built (round 17)

`afv` and `pdd` read one frame model. r2ssa owns the frame array's layout (`FrameLayout`,
moved from r2dec `render/frame.rs`, which is deleted) and each slot's fate (`SlotFate`):

| Fate | Where it is proven | `afv` suffix |
|---|---|---|
| promoted | slot promotion's values (`SsaArtifact::promoted_slots`, `O(values)`); `holds` is the one value every version copies, no merge | `; promoted`, `; promoted, pdd reads arg0` where that value is a formal parameter |
| save | a certified frame round trip (`StackFrameRoundTripCertificate.storage`), or a promoted slot holding a preserved register's entry lane (`saved_register`) | `; save of rbp` |
| home | `stack_slot_role` states a parameter home | `; home of n`, with `, in frame at +0x8` where the array is listed |
| member | the object's byte in `FrameLayout` (`SsaArtifact::slot_fates`, a dense column by `ObjectId`, `O(slots log slots)`) | `; in frame at +0x10` |

`afv` lists `var uint8_t frame[N] @ entry.sp-<start>` where a listed slot is a member; `pddj`
places `frame` at the same entry offset (`stack:-0x238`, `stack:+0x0` before). A promoted slot
has no `ObjectId` (promotion removes its memory accesses), so promoted fates are a sorted list by
offset beside the column; this departs from the ruled "column by `ObjectId`" for that class.

`frame_agree.py` on the committed census: 0 of 582 offsets agreed at eb327af9a (`afv-only` 528,
`pdd-only` 54); at D633 579 of 582 agree (`name` 0, `type` 0, `afv-only` 0, the twice classes
0). The 3 left are `pdd-only` frame arrays: shapes_gcc_x64_O0 `mixed_fold` 0x40182c, 0x401515,
rv_O0g 0x144c, where the only frame object is a parameter home the rendering also reads at
narrower widths, so `pdd` names the home through `frame` while `afv` lists no member. Whether a
rendering names an object is decided at spell time (`values.rs` declares `frame` on first use);
stating it upstream is P4's next row. The 579 rows by fate: promoted 285
(137 name the parameter `pdd` reads, each checked against the rendering's parameters, 0 wrong),
home 115, member 108, the array 51, save 20. "Home" is a fifth fate the ruling did not list: a
role `stack_slot_role` states, which agrees standing alone. `frame_agree.py --committed` runs in
`scripts/quality-gate.sh` with these counts as its bounds.

## D654 step 0 (round 18)

Measured at 5f39d32a6 over DecBench (2,621 functions) with a probe patch that ships nothing: each
promotion pass's refusal, the origin of each derived point that reaches a sink or an opaque access, and
the reason each kept place stays in memory. Class A (frame sites, `classify.py` on the base dump) is
9,437 sites in 577 functions.

**One join.** 120 listed functions refuse the whole frame on at least one promotion pass; 102 of them
have class A sites, 4,693 in all. 87 refuse on every pass (4,171 sites) and 15 on some (522). The
trace holds 120 more refusing entries that no list names: callees built while a listed caller renders.
The traces taken at eb327af9a (`designs/memtypes/prom`) give the same 120, 102 and 120. The two counts
measured there are two joins: 102 is the listed functions with a frame site; 217 (`frameb.py`) is every
traced entry, listed or a callee, that refuses and never promotes a slot (113 of them listed), and its
3,519 sites are the `frame + K` sites alone. The gate counts the 102.

**Origins.** No refusal comes from an access whose address has no points. One function refuses as
`whole`, where a float operation consumes a frame address with one known point. 119 refuse on a
derived point, whose offset is known. So every unplaced address has known base candidates: 120 of 120
functions, 4,693 of 4,693 sites. By the step that derived a point (a function may have several):

| Origin of the derived point | Functions | Sites |
|---|---|---|
| a merge of a frame address with a non-address | 115 | 4,593 |
| a merge that moves again (the widening) | 71 | 3,661 |
| a mask or a mix | 36 | 2,041 |
| a place stored twice (the widening) | 12 | 1,026 |
| subtracted from | 8 | 561 |

**D654's rule moves nothing.** A probe switch makes each derived point an escape at its offset, either
way, as D654 states; the walk is otherwise unchanged. Refused passes fall from 555 to 4, and 26 builds
promote more places, each a register save between -40 and -8 that `pdd` already elides. The DecBench
dump is byte-identical, 2,621 of 2,621: loads and stores move 0. An escape reaches every place up to
the next save on either side, and at -O2 every save sits above every local, so a derived address
reaches every local. Under the switch the 4,693 sites of the formerly refused functions stay in memory as:
reached by an escape 3,122 (1,460 of them also rewritten), accessed at two widths 789, an opaque
access 749, the one `whole` function 31, a save 2. D654 is not built. The largest class is the reach,
D674's.

On AArch64, switch-hello-world `_vfprintf_r` (external) 0x16e9c (D637) refuses the whole frame on four derived
points (-896, -872, -640, -624). Under the switch its whole-frame refusal lifts and 13 places promote,
all saves; `[sp, 0x90]` (entry -1136) stays in memory because it is accessed at two widths (7 accesses
in the walk: the 64-bit table address and 32-bit `str w25`), so the table read stays unresolved and its 198 loads
and stores do not move.

**Kept places.** Each class A site, by the reason its place stays in memory on the rendered pass
(`kept` in `walk.rs`; a site through a merged local is resolved through its one definition):

| Reason | Sites | Functions |
|---|---|---|
| the whole frame, a derived point on every pass | 4,171 | 87 |
| a call's write area covers it before a load (`rewritten`, D369) | 1,397 | 131 |
| rewritten, and an escape reaches it | 1,305 | 225 |
| an escape reaches it | 1,236 | 219 |
| accessed at two widths | 811 | 60 |
| the whole frame on the rendered pass, another pass promoted | 325 | 5 |
| an indexed address, an opaque access with no exact place | 57 | 14 |
| handed to a call as a stack argument, and reached | 56 | 24 |
| overlapped by another place (alone or with the above) | 59 | 34 |
| a constant offset through a merged local, an opaque access | 7 | 2 |
| a save read back | 9 | 9 |
| the entry block runs again | 4 | 2 |
| unexplained | 0 | 0 |

Every kept place fails the lvalue licence of D655 for the reason promotion refused it: an escape run,
a call's write area, two widths or an overlap. A place that clears all of them is promoted already.

## D731 and D755 as built (round 19)

The measurements behind ROADMAP's one-line statuses of D731 and D755 (the rows keep the verdict).

- **D731 (96a874f8).** `non_negative` holds through `<<` and `*` only where the top bit is proven
  clear ("Upward indices (D731)" above); spill slots die under guarded stores and overlapping writes
  (`i128` intervals, adr-memory-places.md "Spill slots (D731)"); indexed frame points keep every
  refusal; each rule has a red test. Equivalence is identical record for record. The census moves
  three judged lines (d0913c5f): `manual_limits_O0` `_main` and `rv_O0g_stripped` `fcn_1549` lose
  `r2sleigh_word_u64*` on argv (adr-memory-places.md says `char **`), and `rv_O0g` spells argv's
  index as `+ 8U`, since a slot left in memory loses its spill at every call and user operation (the
  pass reads no callee statement, D289); restoring them is D738's.
- **D755, the fold (4b9b7f9a7).** `Definitions::constant` answers through
  `crate::constant::computed` for the values the frame questions ask (add and subtract amounts and
  stored values before the chains, each load address's root after the merges), gathered in the
  constructor's one walk of the operations and folded on demand into a table that holds only them
  (`O(ops)` to gather, `O(folded values + operands)` to fold, `O(1)` per question), a `debug_assert`
  failing any other ask. The walk's `set` states `DynamicFrame` and `whole` wherever the stack
  pointer holds a point no offset places (ebd4ec56e), and the old exact-to-index detector is
  deleted. r2pay `0x9080` states the 1,475 vars of d0913c5f and its diff_r2 judgment is removed;
  equivalence 828 held, census byte-identical.
- **D755, reopened by CI.** ld-2.31.so `0xee90` lost the object `lea rsi, [rbp-0x490]` hands on
  (entry.sp-0x498): `whole` ended every escape run, so a place only its address reaches had none.
  The fix (r19-d755b): the unplaced stack pointer holds `Top` in `set`, anchoring nothing at its
  last place; `escape_spans` opens runs under `whole` too, at each escaped point offsets place,
  never at a derived one (its offset is where it was computed from: 754392adc `0x0806f2f0`'s aligned
  `(esp + 0xf) & -16` had run through the saves to 67 args); and a tail transfer hands on only the
  version each register holds where it runs (D381 had escaped every version defined before it:
  ifunc_rel64 `0x43fea0`'s dead `lea rax, [rsp + 0xf]` had opened a run over 46 locals). ld `0xee90`
  states `struct r2sleigh_bits_9024 stack_m1176` (rbp is placed before `sub rsp, rax`), r2pay
  `0x9080` the run from entry.sp-0xbc (its address stored at 0xace4) to the saves across the
  undecided canary (1,469 vars, no 27520-bit struct), bash `glob_vector` its 18 rbp locals.
- **D755, the sweep.** `afv` over every function of 172 elf binaries (91,634) against d5a5028d: 738
  move, 176 of them to what 07f2b3eb stated. The rest are of three kinds. Runs reopened in frames
  `whole` for other reasons, by the rule of any frame (bash `printf_builtin` (external) `lea rdx, [rsp + 0x50]`
  handed on; bashbot `sendTCP` (external) opens the same run with its VLA as without). Precision the held tail
  adds (calc.file `uw_frame_state_for` (external) -0x24 is `read_sleb128`'s 4-byte write, no dead `edx` escaped
  at `jmp eax`; arm1 `_int_memalign` (external) no longer states a save slot as a var). And a real object lost,
  exposed rather than caused: level01 `__get_phys_pages` 0x08078a80 and `__get_avphys_pages` (external)
  0x08078ad0, 754392adc 0x0806fc80 and 0x0806fca0 hand `&info` to `__sysinfo`, an i386 system-call
  wrapper stated at exactly 0 (D756), so d5a5028d stated their `struct sysinfo` (512 and 448 bits)
  only through the dead `eax` the old tail rule escaped; the scalars and the promoted argument slot
  now stated are not blessed. No arity rises; 7 fall, each a floor before and after (libflutter
  `entry.init5..7` 4 to at least 0, truth 0; thumb-movpcadd `_IO_sgetn` 3 to at least 1 and
  `__overflow` 2 to at least 1, whose `r1`, `r2` reach only `bx r3`, which D37 leaves a floor); no
  wrapped size is new; `pdd` moves in 46 of 472 x86-64 and AArch64 movers, 20 only by rebasing the
  same frame offsets.
- **D755, known gaps, the floor kept.** libmagic.so's seven `_JNIEnv::Call*Method` forwarders
  (0x6074, 0x60a4, 0x60c0, 0x60ea, 0x695e, 0x697c, 0x8794) lose `ArgumentAreaEscapes`, as their
  va_list (entry.sp-4) walks into the incoming area by ABI contiguity and `escaped_incoming` counts
  offsets at or above 0 only (D762); an address one arm alone takes before a tail is not handed on
  (D757), as at d5a5028d. (0x8794 is `__cxa_end_catch`, which escapes nothing; six forwarders.)
- **D762, the spill adjoins the stack arguments.** Where the convention row cites that a variadic
  callee's spill of its argument registers lies directly below its incoming stack arguments
  (`r2abi::ConventionRow::spill_adjoins_stack`: AAPCS32 8.1.4 and 6.5 rules A.3 and C.5, RISC-V
  psABI "va_list, va_start, and va_arg"), an escape run no compiler slot ends below the entry stack
  pointer walks on into the argument area, entry offset 0 joins `escaped_incoming`, and the floor
  states `ArgumentAreaEscapes`. The run must pass the spill itself: the last integer argument
  register's entry value stored at entry.sp minus its width; with no such store, or no row stating
  the contiguity (AAPCS64 and System V AMD64 hold their save area apart in a `va_list` struct;
  i386's and Win64's arguments and homes lie at or above 0 already), nothing changes. A frame-shape
  rule ("nothing sits at entry.sp") was tried and rejected: it floored AArch64 and RISC-V bodies
  with no spill. Cost: one pass over the ops, only where the row states it and a run reaches the
  entry stack pointer.
- **D755, cost and tests.** The held versions are one preorder walk of the dominator tree (`O(blocks
  + ops + tails x registers)`; a walk up each tail's chain was quadratic in tails where a register
  is never redefined). Red engine tests (an aligned buffer in a dynamic frame swallows no local; an
  address overwritten before a tail is not handed on; a dead frame address before an unresolved tail
  observes no home) and a red walk test; census byte-identical against d5a5028d; aarch64 equivalence
  was not run where it was built (no cross toolchain). Measured over 01ad14898 (r19-d755cost):
  4b9b7f9a7 had folded every value of the raw function into the table on each of up to four builds
  per function, so CI counted pumasim pdd 1.1434 -> 1.1529 and pumasim session allocations 1.1615 ->
  1.1965; folding only the asked values brings the 15 timed allocation cases to 0.9574-1.0000 of
  e8c66085a and 0.9801-1.0004 of 07f2b3eb, and the 5 counted cases to 0.9999-1.0076 of 07f2b3eb,
  output byte-identical. What stays above 07f2b3eb is the r19-struct2 merge (D734, D743, D744;
  pumasim pdd 1.0024, bash pdf 1.0085) and D755's leftover (pumasim pdd 1.0004, its `debug_assert`
  1.0001 of that), named in `scripts/cost_causes.txt`.

## D800 as built (round 20)

The stack-protector check is decided only where r2ssa proves its canary unwritten; elsewhere it
renders as code (its reads of the guard, its compare and its `__stack_chk_fail` call) under no
premise. `Premise::UbFreeSource` no longer licenses it: before, every recognised check was elided
on the premise alone, so an overflow of a local array into the canary rendered as code that could
not fail.

The proof, per check (`stack_protector::guard_written`, `canary_unwritten`):

1. **The function writes no guard.** No store of the function addresses the guard word the
   platform states (`r2abi::guard_row`); one that does keeps every check. `Definitions` folds each
   store address's root as it does a load's, so a linked guard's copy is found at its absolute
   address. That the runtime alone writes the word is the cited row's statement, not r2ssa's proof.
2. **The canary slot has one writer.** Each side read through a slot reads the one exact store
   that writes any byte of it (`SlotStores::sole_writer`), addressed from the entry stack pointer.
3. **No other write reaches the slot.** The frame walk's `FramePoints` hold every frame address
   that escapes to a callee or is accessed other than by an exact load or store. An escaped point
   or a writing opaque access reaches the slot unless it is `Upward` from at or above the slot's
   end; an unplaced or derived point reaches it; a read-only opaque access writes nothing. No
   object bound and no save separates a point from the slot: a C object's extent is what the
   UB-free premise would assume. Where the walk bounded an indirect call's writes, that rests on
   `Premise::FrameIsolation`, recorded and spelled as before (D471).

Cost: `O(stores)` for (1) and `O(points)` per slot for (3), over the walk the build already ran;
a function with no walk (`frame_points` none) proves nothing. The `/GS` check
(`security_cookie.rs`) and Go's stack bound keep their premises, now recorded per check on
`SSAFunction::compiler_inserted_premises` and spelled only beside the checks that rest on them.

Tests: `stack_protector::tests::a_store_that_may_reach_the_canary_keeps_the_check` (each clause
of the proof), `native::a_stack_protector_check_a_store_may_reach_renders` (a callee writing over
the canary, red on the parent) and `linked_guard::a_canary_whose_guard_the_function_writes_is_kept`.

Goldens at the item (x86-64): 15 checks were elided on the premise alone (14 census functions and
`cmd/member_calls`); 2 are proven (`slot_eq_guard`, `shape_function_pointer`: nothing writing
escapes below the canary) and 13 render the check; 0 elide on the premise alone.

## D996 as built (round 20)

- **Rule.** A stack pointer adjustment is frame setup when every read of it stays in the geometry, names an object of the frame, or is a call's read of the carrier. "Names an object" is a question to the reading instruction: an exact stack address plus or less a constant whose result is an object below the entry stack pointer.
- **Why not the geometry table.** The address of a declared array is kept out of the geometry, because `base + const` renders as `name[const]`. A rule that asked the table alone took the allocation for a value the program reads, and effect accounting refused the function.
- **What stays refused.** An index, a comparison, and an address at or above the entry stack pointer name no object of the frame. The array's own address still needs its own entry in the ledger: the text renders it, or the function is refused.
- **Dynamic frame.** An `alloca` or a variable length array moves the stack pointer below the fixed frame, where no offset places the block. The text wrote that block below `frame[]`, and only the refusal over the declared array's address had held such a function back. So the reading instruction is asked only where the frame walk gives every stack pointer exactly one place. `FramePoints` states it once: placed, moved at a known instruction, or not placed. No walk, a walk that decided nothing, a stack pointer set from no frame address, and two places that meet in one block (an `alloca` of constant size on one path) all count as not placed. The meeting is read from the edges into the block: SSA drops a merge that nothing reads, and Clang at O1 restores the stack pointer from the frame pointer, so there the merge has no phi. A loop's back edge and an edge into a block that never returns count as any other edge. In the merged case no amount is unstated, so `dynamic_frame()` answers none and the refusal names the unaccounted value only.
- **Which edges the walk sees.** It runs in `slot_promotion::promote`, on the graph as lifted. `stack_protector`, `stack_bound` and the optimiser remove or fuse blocks, and all three run later. Pruning, which runs before, drops merges, never operations. Four edges are absent. A block no path from the entry reaches is not in the SSA; its edge into a reached block refuses the function (`PredecessorOutsideBlockDomain`). A call that never returns has no edge behind it. A call's edge to its landing pad is not in the graph, and the pad is not rendered. A jump whose targets are not known has no edge either, and the text ends there in an `UnresolvedIndirectBranch` mark, so it renders no path the walk did not see.
- **Open.** The condition keeps a refusal and does not repair the fault behind it: on aarch64 an address below the last fixed allocation is still written below `frame[]` without a mark where no declared array stands beside the `alloca`. Once such an address is refused or marked, the condition can go.
- **Cost.** One look at each reader, `O(uses)`, and one pass over the values before the rounds finds the stack pointers the body defines and the pairs that two edges bring to one block, `O(blocks + edges + operations)`; each round looks those up, because its values are gone when it ends.

## Consequences

- Equivalence and the census change at P4.3 and P4.4, and each change is read
  by hand.
- The canary elision is the first use of `Premise` as a condition on output.
