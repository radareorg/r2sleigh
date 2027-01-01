# ADR: the cold closure — arity settles apart, preparation runs in parallel

Status: accepted, built in round 19 through D734 and OR22 (each "as built" section below; D758 and
D759 open); restates D23 by ruling; amends
[resolved-bodies](adr-resolved-bodies.md) "Arity" and [query-database](adr-query-database.md)
"Consequences")

## Context

- D573 stays (user ruling 2026-11-30): every cold answer is what `aa; X` answers, so the first
  request pays the closed world's closure. It is made fast by algorithm, then parallelism; never by
  a cheaper cold world.
- Measured on vim `afi @ 0x1d52a0`, a 31-byte function (Linux, 64 cores, release, 10c75bd2):
  90.9 s, 277 MB, one core. Self time: `resolved` 42.4 s over 618 computes (617 asked by
  `resolved`), `callee-reads` 23.4 s over 1,447 (910 asked by `component`), `walked` 7.4 s over
  6,767 for about 4,700 functions, `reference-index` 6.0 s, `survey` 6.9 s inclusive. The
  closure is shared: three `pdd` in one session cost what one does.
- The closure is the arity half of the owner graph. `bodies()` chains `arity_owners` (history), so a body
  that hands an untouched argument slot to a callee of unproven arity makes that callee an owner,
  and `Resolved(f)` waits on `Resolved(g)`: a whole re-preparation (69 ms) that recurses and runs
  `state_asked` again. Owner edges counted in `bodies()`, before the import filter and with
  repeats: arity 5,434, result 1,468. With the
  arity edges dropped (A/B, reverted): `resolved` 1, `callee-reads` 54, `walked` 68, 7.3 s, the
  survey's floor.
- The fact is needed. Of 138 functions (bash, pigz, bomb, 0pack), 7 move without the edges, and
  each, read against disassembly and source, loses proven precision: an exact arity or a rendered
  call (bomb `secret_phase` (external) and `phase_defused` (external), 0pack `0x6c2730`, bash `0x63a60`, `0x7b380`), a
  tighter floor (bash `0x81c80`), or a call bound to its callee's exact interface (bash `0x33f80`,
  whose unbound side spells `int32_t` from the caller's literal). P7 forbids dropping them.
- So the defect is how the fact is derived: recovery is the only arity rule, so one arity costs
  the hand-on closure prepared twice per body. Floors are register-slot questions: on bash, 908
  of 1,032 floored preparations name only `HandedOn` causes; stack and frame causes are 0.2%.
- The call model depends on the asker. `rename.rs` kills a call's clobbers less its callee's
  stated kept set, and a callee states one only as an owner, an asked callee or a root's callee
  (`record_reads`). An alone read kills every clobber at a local call, a resolution keeps what
  its owners keep: the slots that reach a call untouched differ between the two.
- "Arity" in [resolved-bodies](adr-resolved-bodies.md) says a request without `aa` demands results
  only and pays no arity closure. D573 made that false.
- No request can be stopped: r2s installs no control, handles no SIGINT, and the TUI worker is
  serial. Everything runs on one core: the database is `Rc`/`RefCell`; r2ssa holds no `Rc` but
  interns names in one process-wide `Mutex` with first-seen ids (`name.rs:84`).

## Decision

### 1. Arity has one rule (r2ssa)

Interface recovery states a body's arity skeleton and decides its arity with one function.

- **Skeleton.** Per section: the use the body makes of each slot, with the widths it reads. The
  pins: every floor cause that is not a direct call (an unresolved transfer, a supervisor entry,
  an argument-area cause, a register read, `Homed`, `Unplaced`, an indirect call, a `Stated`
  callee whose arguments are unreached). Per direct call, one column over the section's slots:
  the entry value arrives untouched, the body wrote and maps it, or a merge the count cannot see
  refuses it; and whether a slot read past merges reaches every call (gcc's `mov rbp, rsi`).
- **`settle(skeleton, statement_of)`**: the section rule, the holes, the probe past the count,
  and the slots each callee's statement reads, applied to those statements. Recovery calls it
  with its machine context's statements, so a preparation's arity and the composed arity are one
  function.
- **One call model, whoever prepares the body.** A call to a walked body kills its convention's
  clobbers less the kept set the callee's held `Summary` states (D320, D363), as the root's
  `read_callees` states it today. The columns then do not depend on which callees are owners.
  The price: an alone read now asks `Summary` of each walked direct callee, so it pulls lift-grade
  rows (`RegisterEffects`, hence walks) over the callees' pruned pending cone.
- D693 is recovery's internal refactor, and the skeleton stays private to r2ssa; D694 exports it
  as its first reader outside recovery.
- Rulings, decided 2026-12-01: **R1** a pinned body's count still rises through its callees'
  statements, and a pin only floors it (superseding the all-or-nothing rule of `arity_owners` (history),
  since deleted); **R2** a slot a floor callee's statement lists as read proves the caller's
  parameter, and an unlisted one stays unproven; **R3** a tail hand-off reads the tail callee's
  statement as a call does. A variadic callee is a floor that keeps its tail; a `Stated` callee
  whose arguments go unreached is a pin.
- As built (D693, `r2ssa::arity`): per section, `count = max(c0, j + 1 for each entry slot j a
  slot some callee surely reads carries)`; exact where no pin stands and no slot past the count,
  every one of them, may be handed a call its callee's statement leaves unbounded. `c0` is rule 1
  over the body's own uses, which rest on no walked body's call (`find_beside`). A column per call
  that may read past its list holds the slots whose entry value may arrive, and for a walked call
  the slots a callee finds a value in, the entry slots (and argument-area reads) each value carries,
  the integer slots written before it (W7), the stack homes stored before it with their feeds, and
  the integer slots holding a printf literal or a constant. A callee reads: stating nothing, the
  written slots (W7, the convention's count); otherwise its listed slots (R2), whether its homes are
  held or not, and a variadic one the tail its call fixes (the literal's operands, or
  `SourceTailCount::bound` of the constant at its count parameter), which also bounds that call. An
  exact callee whose home the call does not hold is `Stated`, named by the slots that reach it; a
  stack parameter it reads that the call does not store, or one no slot places, pins the call. A home
  a walked call of unproven arity may be handed names that call instead of `Homed`. The argument
  area is read on the body's own, and a read a credited callee read carries is observed, one only
  handed to an unbounded call unproven, one handed to no call none. A call to the body itself reads
  the iterate, from an exact statement of nothing, until it repeats.
- The lattice `settle` is monotone over: a statement rises with its homes, its reads and a fall
  from exact to floor; counts never fall as a callee rises, and at equal counts exactness never
  rises (an exhaustive inline property test). "No statement" is not its bottom: it reads the W7
  prefix, so D694 seeds from the alone statements or the exact statement of nothing.
- Cost: `settle` is `O(calls × R²)` (each credited slot's carried set) plus a sort of each slot's
  reached calls; the self call's fixpoint ends within `2(R + 1)` rounds. The skeleton costs one
  more `O(V + E)` observation closure, `O(calls × R)` reaching walks, one dependents worklist
  `O((R + A) × (V + E))` for A argument-area reads, and stack walks ending at the first slot holding
  no store. Every preparation's arity is `settle`; `Assumed` tracks a cycle member's results and
  writes only (D694).
- As built, one call model: `Callees::keep` states each walked direct body callee's held kept set
  in every preparation (alone, resolved, root) and in the convention seal; imports and sealed import
  slots are no walked body, whatever interface is held. The dispatch-table and supervisor-halt
  seals stay outside it: they run inside the walk, where asking a callee's `Summary` (hence its walk) could ask the walk being built. Under it
  a forwarder whose callees keep the float and second lanes leaves only the integer lane at its
  returns, so recovery states that lane as the unproven result's carrier (D317); without it the
  closed world found no carrier for `__libc_start_main`'s `main` and refused.

### 2. Arity composes over the hand-on graph (r2engine)

`Arity(f)` (held, keyed `(entry, thumb)`) solves `settle` over D412's condensation of the hand-on
graph, callee first. An edge is a direct callee to which an unpinned skeleton hands a hole or an
untouched slot at or past its alone count (a rising count moves the probe up). This is a superset
of today's owner edges, where the probe names only the first slot past the count; D691 counts both
graphs, so the expansion is measured before D694 lands. A node reads only its skeleton, an alone
read.

- Within a component, counts rise to their least fixpoint, each at most its section's size.
- Exactness is the greatest fixpoint over the settled counts. An unpinned member starts exact and
  turns floor once, when a callee it hands a probe or hole slot to is not exact.
- Every member is deposited. `Arity` reads held rows of solved components and asks no `Arity`, so
  no query cycle forms.
- A missing, refused or stopped skeleton is the top: its callers keep their floors (D411).

### 3. `Resolved` waits on result owners only

The demand is results only again ([resolved-bodies](adr-resolved-bodies.md), "Demand: results
only").

- A resolution states each callee its arity waits on by that callee's alone read with its settled
  arity. `settle` asks no caller, so the statement is mapped on the alone read's premises and no
  `Premise::ClosedWorld` (ruling 2026-12-02, D718; `native::settled_mapping`); a floor row's
  mapping keeps it, since a call past a floor is mapped by what the caller writes. An assumed
  member's still carries it (D592). No resolution asks `Resolved` of an arity owner.
- A body is resolved again only where its settled arity, a result owner or the closed decision
  moves it.
- `Component` is Tarjan over result edges. A cycle's fixpoint tracks results and writes only.

### 4. Alone preparations run in parallel

- **Purity by type.** `native::Program` splits. `AloneProgram` holds what an alone read asks over
  the bytes (`body::Bytes`): `name_at`, `import_at`, `control`, `holds_static_data`, `holds_code`,
  `places_function`, `extents`, `language_at`, `load_base`, `kept_at`, `site_convention_at`,
  `frame_saves` and `needs_decoder`. `Walkable` is `AloneProgram` with `body::Program`: the alone
  path takes `&dyn Walkable` where it walks, `&dyn AloneProgram` elsewhere. `Program` adds the
  resolution callbacks: `note_rebuilt`, `reads_at`, `target_at`, `closed_result`, `read_callee`,
  `callee_statement` and `callee_writes`.
- **Snapshot.** `View` implements both traits on the database thread. A `Sync` snapshot implements
  `AloneProgram` for a worker: the inputs at the request's revision, the held program tables
  shared by `Arc` (names, imports, conventions, returns), and the kept sets gathered for its
  chunk. It records the byte ranges it reads.
- **`Db::batch`** takes a frontier of the hand-on graph in chunks of W:
  1. The database thread computes the chunk's walks (`Walked`) and the answers it gathers.
  2. A rayon pool of W workers prepares the chunk.
  3. Each row is deposited with its own dependencies: its byte ranges and the queries gathered
     for it, never the host frame's list.
  4. A stopped row is not held and taints only its readers. Finished rows are deposited.
  5. Work counts are summed in key order, and the chunk's walks are dropped.
- The database thread hosts the pool (an `in_place_scope`) and is never itself a worker; no task
  touches `Db`. Resolved preparations and rendering stay on the database thread.
- Gathering a chunk's walks and kept sets is serial work on the database thread, so it counts
  inside the wall bound below.
- W is a resource input (`anal.threads`), never an analysis bound. Each pool thread loads its own
  machine, since the Sleigh specification is thread-local. This is not D50's pool; D50 builds on
  the same primitive.
- **Names intern apart from the schedule.** An id is derived from the text, in a sharded table
  with a lock-free read path and no `u32::MAX` saturation. D54's per-function clause stays open.
- As built (D692): a name carries `text_hash`, a fixed `const fn` of its bytes, and no id; `Hash`
  and `index_hash` read it, `Ord` the text, `Eq` the entry. It is not an identity: a collision
  costs a probe, never a merge, since the table and every map compare the text or the entry. The
  table is 64 shards by the hash's high bits. A shard's probe table holds `&'static` entries in
  `once_cell::race::OnceRef` slots (one atomic pointer, set once), at most half full, doubled by
  copy under the shard's lock; entries are written into 256-entry chunks that never move. A hit
  is one slot load, one deref and one comparison, no lock (D775 adds a read section); a miss retries
  under the lock, which keeps one entry per spelling. There is no count cap: only allocation
  failure ends growth. A superseded table was kept, since a reader may hold it, so slots cost up
  to twice the live table; D775 frees it once no reader can (below, "D775 as built").
- The hash is unkeyed and absorbs a word at a time, so a chosen next word cancels any state
  difference: crafted collisions are cheap, and a key would make `Hash` differ per process. They
  cost probe length only, and names are lifter spellings in which a binary chooses hex digits.

### 5. The survey walks each round in parallel

- Each discovery round walks its pending bodies on the pool against one snapshot of the returns
  oracle, and merges in address order.
- The oracle only grows: a proven return or a cited never. An undecided callee holds its caller's
  walk at the call until a later round, and a walk is resumed until it is final. So the rounds
  reach the serial least fixpoint.
- A recorded fact that is not monotone in the oracle keeps its reader serial.
- First, D587's open part: `Walking::open` runs isolated.

### 6. A request can be stopped

- `Db::execute` polls the request's control at each query boundary, and the survey and the
  reference index poll inside.
- r2s sets the control on SIGINT, and r2s-tui on a newer request.
- A stopped answer is never held (`query/db.rs`), so a stop moves no later answer.
- As built (D689): the poll is one load of the caller's flag (`OpenProgram::stop_on`). A set flag
  unwinds with an `r2engine::Stopped` payload, never a value, to the request's boundary, which
  answers `Stopped`. `isolation::isolated` re-throws it, and a stop r2ssa's poll sees first
  unwinds the same way (`NativeRefusal::of_preparation`), so no refusal value means "stopped". `Db`
  alone decides "stopped": an answer whose flag is set when its compute returns, which read a
  stopped answer, or which unwound, is not held; neither is a deposit made after the flag, nor a
  row a stopped answer deposited beside itself before it. The body walker polls once per address
  it pops, so one large body does not outrun a stop. A stopped request adds nothing to the work
  meters, and `OpenProgram::stopped` says the engine saw it. A pool task (D695) returns a stopped
  row instead.
- r2s: `^C` while a line runs stops it where it lands: a statement's work (nothing printed), its
  printing (cut between 64 KiB chunks, the first always printed) or the statements after it. It
  prints `r2s: interrupted` on stderr and keeps the session; `-qc` exits 130. A statement that
  finished is printed and its effects stand. Waiting for input, or on a second `^C` before the
  stop lands, the shell exits 130. In the visual mode SIGINT does nothing: the terminal is raw, so
  `^C` is the mode's key, and exiting would leave the terminal raw. The line editor also holds the
  terminal raw while it reads a line, so there `^C` is a key the prompt reads, and SIGINT arrives
  only while a line runs or a pipe reads; the handler only touches atomics (`r2s/src/interrupt.rs`).
  r2s-tui: a newer rendering, graph or list key stops the one in flight; a request sent while
  one runs that no pane shows stops it, since the worker is serial (a glance away that asks
  nothing leaves it running); a command (`:`, `z`) stops every one in flight, as its answer makes
  them stale; leaving, however the drawing thread ends, stops every fetch, command and seek by
  name. A write is never stopped. `r2s_tui::run` serves the host on the calling thread and reads
  and draws the terminal on a thread of its own that never touches the host; leaving mid-answer
  restores the terminal at once, and `run` returns the host, at the seek the user left, once the
  engine polls.

### 7. Conditional: a ceiling on what a call may read

Built only if D691 measures it net-positive.

- **The row.** r2ssa states each body's lift-grade entry reads: the argument lanes read before
  they are written, with calls killing nothing. The top is reached at an indirect call, an
  unresolved transfer, a `CallOther` or a tail to an unknown target. A known tail adds its
  target's reads and argument area. `AL` and `x8` are named lanes.
- **Composition and carrier.** r2engine composes the rows over the call graph, a least fixpoint
  over unions. `CallReads` carries the result as a `Negative` (`ReadCeiling` (planned), under
  `Premise::ClosedWorld`, guarded by `compile_fail`).
- **One question.** Every reader of `may_read_unlisted` asks `may_read(slot)` of the boundary
  instead, so a slot outside the ceiling is never handed. The readers: the probe, `handed_to`,
  `homed_in_its_home`, deadphi, interproc dependence (twice), interproc and obligation.
- **Cost.** Killing nothing is sound without the ABI premise, but it makes the cone the reachable
  call graph. Its rows come from the survey's walk (D611) or a batch.

### 8. The block views read the walk (D55, ruling OR7)

- `afb` and `agf` state every block `Walked` holds, with its read dispatches and pads. Their edges
  come from one `Shape` (`program/requests.rs`), which `afi` and the listing's flow also read, in
  `O(B log B + S log B)`. The function is the one holding the address (D749): at a stated start,
  which the survey always lists, they ask no survey, analysis, seal or closure, and `R2S_STATS`
  counts one walk on x86-64 and AArch64 (`commands.rs`); anywhere else the survey decides the
  holder, once per byte revision. ARM32 has a Thumb decoder, so its walk's key asks `Modes`, which
  asks the survey (lazy ARM32 modes are audit P11, row Q).
- There is no dead-block note. No analysis is asked, and reading one an earlier request left held
  would make the answer depend on history (D573). `pdf` and `afi` stay analysis-grade.
- Cold, on vim, `afb @ 0x1d52a0` went from 113 s to 0.14 s.

### Not taken

- Dropping the arity edges: 7 of 138 functions lose proven precision (P7).
- Parallel re-preparation over today's semantics: the work stays about 73 s of CPU per cold
  request, and a resolution calls back into the database five ways.
- A lift-grade skeleton as the arity rule: a second owner of what recovery decides.
- A cheaper cold world (`anal.world=open`, D591): ruled out by D573.

## Invariants

1. D573: every cold answer equals `aa; X` byte for byte (`history_gate.py`,
   `crates/r2s/tests/history.rs`).
2. One arity rule: only `settle` decides an arity, and every preparation and `Arity` call it.
3. Unique fixpoints: counts only rise and exactness falls once, so evaluation order, W and scope
   change no value. W = 1 and W = N give byte-identical output and equal work counts (D403).
4. Default-deny (D411): a missing, refused or stopped row is the top. An exact arity's witness is
   its `Arity` row, minted only by `settle`. The ceiling is a `Negative`.
5. Premises: a settled statement is mapped on its alone read's premises, never on
   `Premise::ClosedWorld`: arity settled over direct calls needs no caller (ruling 2026-12-02,
   amending D592's). A callee row's premises are not carried, since `Row` holds none; a callee
   stated under a premise would need them. ClosedWorld stays on caller-side facts: void,
   `Unread`, an exhaustive width, an indirect target set, a floor's mapping, an assumed member.
6. Stops are per row: a stopped row and its readers are never held, and finished rows stay.
7. Isolation: each task runs under `isolation::isolated`, installed per pool thread, so a panic
   refuses that body (D587).
8. One owner, no cache: workers write nothing shared, the snapshot lives for one chunk, and no
   cell joins r2engine outside `query::db`.
9. No cap: the fixpoints end by lattice height, and W bounds no answer.
10. Memory: at most W walks and W preparations are live at once, and D588's session gate holds at
    a pinned W.
11. Two grades: a root and a summary stay separate resolutions.

## Complexity

- **Skeleton:** one alone preparation per body in the hand-on closure (today's `CalleeReads`),
  plus `O(calls × R)` for its columns, with R slots per section.
- **One call model:** a held `Summary` per walked direct callee of each skeleton body, `O(walks +
  ops)` over the pruned pending cone (D413's `Summary` stops at the callee that empties the
  bound). D691 counts these rows; today's A/B floor walked 68 bodies.
- **`Arity`:** the condensation is `O(V + E)` over the hand-on graph. Solving it is
  `O((V + E) × R)` evaluations of `settle`, since each count rises at most R times.
- **`Resolved`:** one re-preparation per demanded body whose settled arity, result owner or
  closed decision moves it. The recursion follows result edges only.
- **Wall time:** the survey, plus at each frontier depth the chunk's serial gathering and its
  slowest preparation: `O(work / W + gathering + depth × p99)`.
- **Ceiling (if built):** `O(ops)` per body, plus `O((V + E) × r)` to compose over the call
  graph, for r argument lanes.

## Steps

| Row | Step | Gate |
|-----|------|------|
| D689 | Stops: query boundaries, survey and reference index poll; SIGINT; TUI | SIGINT mid-`pdd` then `pdd` prints a fresh session's bytes; stop within 0.5 s on vim cold |
| D55 | `afb`, `agf` answer from `Walked` | `afb` asks no analysis; `afb` goldens and D490 byte-identical, or a ruling |
| D690 | Cold cases timed: vim `0x1d52a0`, pumasim `0x23fdf0`, 0pack `0x62ecf0`, bash `pdf @ 0x1e1d0` (`census.py` `COLD`); W reaches r2s as `-e anal.threads=W` wherever the build states the key, else W is 1; wall and RSS are graded at the W both sides reach, RSS at W = 1 too | instructions at W = 1, wall at pinned W, RSS, work counts in `stats_baseline.txt` |
| D691 | Step 0: closure shape under today's probe edges and §2's edges, settle differential, alone-path audit, the walks and `RegisterEffects` rows the one call model adds, ceiling discharge by minting site, survey split, per-preparation RSS, spec load per thread | numbers committed here; each differential disagreement explained; D697's go or no-go; D696 takes the reference index's parallel sort if it lies on a D690 cold path |
| D692 | Interner ids from the text, sharded | census byte-identical; two orders on two threads give equal `Hash` and `Ord` |
| D693 | Skeleton and `settle` in recovery; one call model | inline tests per rule; census moves only under the one call model, each judged; its walks and rows on the D690 cases stated |
| D694 | `Arity`; `Resolved` over result owners; arity half deleted | differential holds; the 7 A/B functions keep master's arities; vim resolved re-preparations ≤ 5 |
| D695 | `AloneProgram`, snapshot, `Db::batch` | W = 1 and W = 64 byte-identical, stats equal; vim cold ≤ 10 s at W = 64 |
| D587 | `Walking::open` isolated | a panic in a resumed walk refuses that walk only |
| D696 | Parallel survey rounds | `aa; afl` byte-identical over the ELF corpus; vim cold ≤ 4 s at W = 64 |
| D697 | Ceiling, if D691 says so | saved skeleton time above its cost; containment: every slot any preparation of a callee (alone or resolved, floor or exact) reads, homes or hands lies inside its ceiling, 0 violations |

The targets of 10 s and 4 s are on the Linux host. D691's numbers may revise them, but only by
ruling.

## Gates

- **Differential before deletion.** `settle(skeleton(f), master's final callee arities)` equals
  master's `Resolved(f)` arity over the census, the 138 functions and the 7 A/B functions. Each
  disagreement is judged before D694 deletes anything.
- **The known loss class.** A callee is now stated by its alone read and settled arity, where
  master stated its whole resolved read: D610 handed-parameter types, D546 homes, writes, reach
  and widths. A census line that moves for that reason gets its fact's own composed owner (writes
  are D441's `IncomingWrites`; types are r2types') before D694 lands (ruling OR4, 2026-11-30). It is
  never a re-preparation and never a bless.
- **Unchanged correctness gates.** `history_gate.py` and `history.rs`: 0 moved. Census: every
  moved line judged. Equivalence on x86-64 and aarch64. Certification: 0 invented, 0 dropped,
  0 panics. Source-gold green. `diff_r2.py`: 0 unjudged.
- **Cost.** Instructions at W = 1 fall on the four D690 cases. Release `pdd` timing on the large
  0pack and pumasim functions is not worse. D588's 50-function session stays within 1.3× one cold
  request at the pinned W.

## Step 0 measured (D691)

Base `eed72355`, Linux, 64 cores, release with line tables. The probes were temporary and
env-gated, and they are reverted: self time per query in `Db::execute` (nested computes
subtracted), phase timers in `resolved_alone`, `finish` and `read_of`, owner edges in `bodies()`,
r2ssa recovery's reach for every slot at or past the alone count and every hole lane (the calls a
slot may reach, and those its entry value surely reaches), each read's arity by class, counters on
`View`'s `Program` methods, survey phases, a lift-grade ceiling with its cost split, a perf window
and spec loads in r2s and in the lift crate's test binary.
Wall, RSS and instructions come from the build with probes compiled but off, with the four cases
run at once. Self times come from the same build with probes on (+2%). Heap peaks and the
per-preparation pairing come from the `alloc-count` build (+20%). A heap peak is live heap above
the compute's start, nested computes included, not RSS. The ceiling's cost comes from the four
cases run one at a time. Every probe run printed the same bytes as the clean build.

**Cold cases at W = 1.**

| Case | Wall | `instructions:u` | Peak RSS | `resolved` | `callee-reads` | `walked` |
|------|-----:|-----------------:|---------:|-----------:|---------------:|---------:|
| vim `afi; pdd @ 0x1d52a0` | 87.5 s | 368.2 G | 279 MB | 618 | 1,448 | 6,767 |
| pumasim `pdd @ 0x23fdf0` | 27.6 s | 122.1 G | 353 MB | 171 | 352 | 8,192 |
| 0pack `pdd @ 0x62ecf0` | 16.1 s | 75.5 G | 273 MB | 37 | 47 | 3,397 |
| bash `pdf @ 0x1e1d0` | 13.9 s | 58.5 G | 165 MB | 300 | 508 | 2,031 |

**(1) Today's owner graph.** These are the edges `bodies()` names, after the import filter and
deduplicated per body. The roots are the callees the root's read asks `Resolved` of. The component
count equals the `resolved` computes in every case.

| | vim | pumasim | 0pack | bash |
|---|---:|---:|---:|---:|
| roots | 1 | 61 | 17 | 63 |
| bodies in the closure (`bodies()` calls with repeats) | 911 (1,529) | 171 (425) | 38 (69) | 305 (896) |
| result edges / arity edges | 488 / 1,796 | 72 / 101 | 8 / 23 | 117 / 423 |
| components; cyclic sizes | 618; 289, 5, 2, 16 self-loops | 171; none | 37; 2, 1 self-loop | 300; 4, 3 |
| condensation depth; widest level | 15; 319 | 14; 80 | 4; 25 | 19; 118 |
| closure over arity edges alone | 43 (one SCC of 14) | 112 | 31 | 247 |
| closure over result edges alone (§3's `Resolved`) | 1 | 107 | 23 | 85 |

On vim the closure is the mix: arity edges reach 43 bodies, and those bodies' result edges reach
the rest. The 289-member component is one `resolved` compute with 29.2 s of self time:
`least_fixpoint` prepares its members 753 times.

**(2) §2's hand-on graph.** Each body's alone read is taken (the probe asks `CalleeReads` of every
body it reaches). A body is unpinned where it has no floor or only `HandedOn(Unstated | Floor)`
causes. An edge runs to a direct body callee handed a hole or a slot at or past the alone count.

| | vim | pumasim | 0pack | bash |
|---|---:|---:|---:|---:|
| today's probe edges only (= arity closure above) | 43 | 112 | 31 | 247 |
| §2, integer section: bodies / edges; cyclic | 1,177 / 3,055; 514, 5, 2 | 151 / 126; none | 31 / 21; none | 582 / 1,177; 5, 4, 4, 3, 2 |
| §2, integer and float: bodies / edges; cyclic | 1,323 / 3,691; 619, 5, 2 | 175 / 165; none | 31 / 21; none | 599 / 1,289; 12, 6, 5, 4, 3, 2 |
| condensation depth; BFS discovery levels | 8; 24 | 15; 15 | 4; 4 | 20; 9 |
| in today's alone reads / new / today's outside §2 | 1,157 / 166 / 289 | 165 / 10 / 187 | 31 / 0 / 16 | 406 / 193 / 102 |
| alone CPU over the closure | 21.8 s | 2.4 s | 2.2 s | 5.8 s |
| W = 64 by levels (each level waits on its slowest body) | 4.9 s | 0.9 s | 2.0 s | 1.2 s |
| W = 64 asynchronous bound (critical path) | 1.28 s | 0.79 s | 1.96 s | 0.57 s |
| integer and float, seeded from §3's result closure too | 1,323 | 213 | 41 (one body unread by the probe) | 606 |

§2 replaces vim's 1,434 resolved preparations and 618 `Resolved` computes with about 1,323 alone
reads and 1 resolution. The vim component grows from 289 to 619 members. Its exactness is the
greatest fixpoint, so one non-exact member floors every member that hands it a slot, where today
753 preparations proved some of them exact. D694's differential must name these members.

The probe uses today's alone-read call model, which kills every clobber at a local call. §1's one
call model keeps a callee's kept set, so more slots reach later calls untouched. These sizes are
therefore a lower bound.

**(3) Self time per query** (seconds, and computes in brackets):

| Query | vim | pumasim | 0pack | bash |
|-------|----:|--------:|------:|-----:|
| `resolved` | 42.2 (618) | 1.9 (171) | 2.3 (37) | 3.7 (300) |
| `callee-reads` | 23.8 (1,448) | 5.3 (352) | 2.4 (47) | 6.4 (508) |
| `walked` | 7.3 (6,767) | 5.7 (8,192) | 3.1 (3,397) | 1.6 (2,031) |
| `reference-index` | 5.9 (1) | – | – | – |
| `survey`, self | 3.3 | 6.6 | 4.6 | 0.9 |
| `dispatch-tables` and `later-tables` | 3.9 | 2.7 | 1.1 | 0.7 |
| `site-fates` and `register-effects` | 2.1 | 3.1 | 1.6 | 0.5 |
| everything else | 1.0 | 2.0 | 0.4 | 0.2 |

Why `resolved` costs 4.2× an alone read on vim (68 vs 16.4 ms per compute):

- Repetition: 1,434 preparations for 618 computes (2.32 each). 753 of them are cycle members,
  476 are `outside_resolved` and 205 are `closed_alone`. They cover 774 bodies, so 660 are repeats
  (OR1).
- Body size: the resolved set's bodies cost 1.39× the others alone (20.1 vs 14.5 ms).
- Restates: 422 of them rebuild (7.6 s). A first resolved preparation over the same body's alone
  one has a median of 1.07 (p10 0.89, p90 1.70).
- Bookkeeping outside preparation takes 0.2 s.

Per preparation the phases add up to 29.3 ms resolved and 16.4 ms alone:

| Phase | Resolved | Alone |
|-------|---------:|------:|
| `construct_first` | 21.1 s | 14.7 s |
| `restate_against` | 7.6 s | 0 s |
| `finish` (collect) | 8.1 s | 5.6 s |
| `seal` | 2.6 s | 1.7 s |
| `CalleeFacts::derive` | 2.2 s | 1.5 s |

The timer pairing above is the evidence: no cost is intrinsic to a resolution. Perf only
corroborates it. A whole-run profile (49 Hz) splits alone and resolved preparations alike: the seal
27–39%, lifting 19–24%, r2types' type analysis 16–19%, `PreparedCalleeSummary::derive` 14–17%.
A second profile covers only the 289-member compute (perf's control fifo, 499 Hz, 64 KB dwarf
copies, 32,147 samples). In it, 37.5% of samples unwind to a query frame; the rest stop in libsla
or past the copy. Of the samples whose innermost query is `Resolved`, the seal takes 32%, lifting
20%, SSA construction 17%, type analysis 16% and `PreparedCalleeSummary::derive` 13%. That is the
alone shape. Inside the same window, nested walks take 9.8% and the reference index 9.2%: vim's
reference index is built inside this cycle.
On 0pack, 4.4 s of the 16 s request is one callee, `0x58e3d0` (52 blocks, 27,751 operations,
D586's unsearched case). It is prepared alone in 2.0 s and again by `closed_alone` in 2.4 s. §3 keeps
that second preparation wherever the closed decision moves the body. The rest of 0pack past the
survey is 3,397 walks (3.1 s) and 1,644 `site-fates`.
`reference-index` is not a sort: 48% `lift_after`, 12% `spell`. It relifts each body's lines. The
closed world asks it (`calls_claimed` and `Escapes` in `reads.rs`), and a plain `pdd @ 0x1d52a0`
on vim asks it too. The other three cases refuse before it is built.

**One call model.**

| | vim | pumasim | 0pack | bash |
|---|---:|---:|---:|---:|
| walked direct body callees of the skeletons | 1,659 | 304 | 22 | 643 |
| `Summary` rows new after the request | 0 | 0 | 0 | 27 |
| `RegisterEffects` rows new after the request | 0 | 0 | 0 | 23 |
| skeleton re-walks (`Walked` is `Newest`; about 1.1 ms each) | 1,323 | 175 | 30–31 | 598–599 |

The rows were counted after the request, so this is the marginal cost over the rows today's
result side already holds; §3 may ask them in another order. A re-walk count moves by one between
runs because the body walked last is still the newest.

**(4) The alone path's `&dyn Program` calls** (vim, 1,446 alone preparations; the nested `walked`
compute is excluded):

| Kind | Methods and calls |
|------|-------------------|
| `body::Program` | `read` 22,050; `loader_writes` 7,034; `permanence` 4,281 |
| `native::Program` | `holds_static_data` 144,405; `import_at` 80,771; `name_at` 53,507; `site_convention_at` 12,453; `language_at` 9,630; `control`, `frame_saves` and `load_base` 1,446 each |
| Never called | `closed_result`, `read_callee`, `callee_statement`, `callee_writes`, `reads_at`, `kept_at`, `note_rebuilt` |

Every call is in §4's `AloneProgram`, and none is a resolution callback, so the split holds. A
snapshot must replace `View`'s `Rc` tables (`NameDb`, `Linkage`, `StatedStarts`, `ModeMap`) with
`Arc`, and log the ranges `read` now records through `Db::reads`.

**(5) The survey** (seconds; `ComesBack` is the `answers` fixpoint):

| Phase | vim | pumasim | 0pack | bash |
|-------|----:|--------:|------:|-----:|
| bodies walked in round 0; new in the dispatch round | 4,701; 0 | 15,298; 0 | 8,699; 0 | 1,568; 0 |
| first walks / resumes after a callee returns | 1.37 / 1.55 (5,577) | 2.67 / 2.58 (13,748) | 1.74 / 1.74 (5,692) | 0.42 / 0.34 (1,719) |
| hand-on reads | 0.05 | 0.43 | 0.63 | 0.00 |
| table queries in the dispatch round | 3.96 | 2.73 | 1.06 | 0.69 |
| pads; inverted tables; `ComesBack` | 0.01; 0.01; 0.01 | 0.29; 0.01; 0.03 | 0.24; 0.01; 0.02 | 0.00 each |
| total | 7.3 | 9.4 | 5.7 | 1.6 |

Discovery converges in one round of walk and resume through the returns oracle. The dispatch round
finds no body on any case. §5 parallelizes the walks and resumes, but not the table queries, which
are the largest part on vim. This run does not count the monotone rounds §5's held walks need,
because that needs §5's scheduler.

**(6) Memory and spec load.**

| | vim | pumasim | 0pack | bash |
|---|---:|---:|---:|---:|
| heap peak, whole request | 172 MB | 245 MB | 178 MB | 69 MB |
| alone preparation, mean / max | 1.1 / 55 MB | 1.1 / 94 MB | 3.6 / 116 MB | 0.9 / 27 MB |
| walk, mean / max | 0.15 / 18 MB | 0.11 / 8.5 MB | 0.15 / 13 MB | 0.11 / 3.5 MB |
| survey | 97 MB | 97 MB | 60 MB | 15 MB |

Spec loads, measured after one warm-up load per specification, each count run twice:

| Specification, process | 1 thread | 8 at once, median | 64 at once, first run | 64 at once, second run | 64 held at once |
|------------------------|---------:|------------------:|----------------------:|-----------------------:|----------------:|
| x86-64, r2s | 90–100 ms, 34–36 MB | 96–155 ms | 1.33 s (median 1.28 s) | 0.23 s | 2.8 GB |
| x86-64, test binary | 85–106 ms | 93–108 ms | 1.77 s (median 1.58 s) | 0.34 s | ≥ 1.6 GB |
| AArch64, r2s | 75–76 ms, 29 MB | 80–86 ms | 0.25 s | 0.28 s | 2.2 GB |
| AArch64, test binary | 72–73 ms | 79 ms | 0.27 s | 0.26 s | ≥ 1.5 GB |

The earlier AArch64 figures (133 ms alone, 90 ms at 8) came from the first AArch64 load in the
process, which pays first touch: the warm-up load takes 101–104 ms and every later one 72–76 ms, so
there is no inversion. A cold heap costs the first 64-way load 1.3–1.8 s; the second, reusing freed
pages, costs 0.23–0.34 s. 53% of that first load is kernel time under `operator new` (page faults
and `mmap`). r2s's mimalloc does not override malloc, so libsla's C++ allocations go to glibc in r2s
as in the test binary. "Held" is RSS while all 64 loads are alive: r2s holds 34–43 MB per x86-64
load and 29–33 MB per AArch64 load. The test binary samples RSS per thread as it finishes, so its
figure is a lower bound.

**(7) D697's ceiling.** The probe is a lift-grade entry-read fixpoint over register lanes. Calls
kill nothing. The top is an indirect call, a call with no transfer, an unresolved transfer, or an
import that declares no exact list; a declared import reads its listed registers. It models no
argument area and no `AL` or `x8` lanes. Treating `CallOther` as the top or as a plain read gives
the same counts. The rows are composed in one pass over Tarjan's condensation of the call graph,
each component to its least fixpoint, and the result equals a round-robin fixpoint's on every case.

Today one site mints a `HandedOn` floor cause: the probe past the count (`recover_interface.rs:2567`
at the base). The hole loop (`:2556`) and `unobserved_use` (`:2982`, dropped at `:2534`) only mark
a slot's use. So "by minting site" is one row, split below by how the probe slot reaches its calls.

| | vim | pumasim | 0pack | bash |
|---|---:|---:|---:|---:|
| floors with only `HandedOn` causes | 892 | 113 | 22 | 352 |
| discharged today: every probe lane outside its callee's ceiling, imports included | 162 | 15 | 6 | 46 |
| of them, probe slot untouched / copied through a saved register | 129 / 33 | 13 / 2 | 5 / 1 | 29 / 17 |
| discharged under §2: hole lanes outside the ceiling too | 161 | 15 | 5 | 46 |
| §2 closure without the ceiling → with it (hole lanes filtered too) | 1,323 → 1,103; SCC 619 → 617 | 175 → 151 | 31 → 23; depth 4 → 2 | 599 → 523 |
| alone CPU saved | 0.93 s | 0.08 s | 0.03 s | 0.33 s |
| critical path at W = 64, without → with | 1.28 → 1.28 s | 0.79 → 0.79 s | 1.96 → 1.96 s | 0.57 → 0.57 s |
| bodies whose ceiling is the top | 48% | 50% | 36% | 49% |

Its cost, split by where the walk would come from (`Walked` is `Newest`, so every walk here is a
re-walk):

| | vim | pumasim | 0pack | bash |
|---|---:|---:|---:|---:|
| (a) skeleton bodies, walked by the alone reads anyway | 1,323: 1.15 s | 175: 0.11 s | 31: 0.08 s | 599: 0.39 s |
| (b1) direct callees of skeletons, walked by §1's one call model | 392: 0.33 s | 199: 0.10 s | 8: 0.01 s | 114: 0.11 s |
| (b2) other bodies, walked only for the ceiling | 668: 0.64 s | 1,494: 1.09 s | 79: 0.04 s | 262: 0.21 s |
| (c) row extraction + Tarjan + composition (evaluations) | 88 + 5 + 43 ms (9,720) | 52 + 3 + 5 ms (2,056) | 29 + 0 + 0 ms (136) | 29 + 2 + 6 ms (1,702) |
| net CPU, rows from today's walks (b2 + c) | +0.16 s | −1.07 s | −0.04 s | +0.09 s |
| net CPU, the same without the one call model's walks (b1 + b2 + c) | −0.17 s | −1.16 s | −0.05 s | −0.02 s |
| net CPU, rows from the survey's walk, D611 (c) | +0.80 s | +0.02 s | 0.00 s | +0.29 s |

The composition costs at most 47 ms; the cost is the walks. Rows read from today's walks break even
at best, and pumasim loses a second. Rows read from the survey's walk save CPU on vim and bash. At
W = 64 the ceiling saves no wall time on any case: the bodies it removes are off the critical path.
So D697 is a no-go for round 19, on two grounds. Round 19's target is wall time at W = 64, and the
ceiling does not move it. Its CPU gain also depends on D611's survey rows, which land in round 24.
The 162 floors it makes exact on vim are precision, and that is OR6's question. Measure it again
with D611, against D693's `settle`.

**Settle differential, emulated.** `settle` lands with D693. Until then it is emulated from each
skeleton's probe data, with master's final callee arities: `Resolved`'s answer where one exists,
else the alone read. A slot past the count becomes a parameter when its entry value surely reaches a
callee whose statement reads that slot. A slot it may only reach counts for nothing. The probe slot
floors when a callee it may reach is a floor, or a body's probe names an import. A pinned body keeps
its alone count, as §1 says. The comparison is with master's `Resolved(f)`: the integer count, the
float count and floor or exact. It covers every row `Resolved` produced on the four cases, except
one vim body whose read states no interface.

| | vim | pumasim | 0pack | bash | all |
|---|---:|---:|---:|---:|---:|
| `Resolved` rows | 910 | 171 | 38 | 305 | 1,424 |
| agree | 868 | 150 | 37 | 291 | 1,346 (94.5%) |
| with "may reach" for "surely reaches" | 618 | 140 | 31 | 230 | 1,019 |

Each of the 78 disagreements falls into one of these classes:

| Class | Rows | Example | Judgement |
|-------|-----:|---------|-----------|
| The emulation misses a copy through a saved register | 30 | vim `0xd29c0` | The probe's "surely" test does not follow copies, and master's does. §1's column for a slot read past merges carries this. An emulation gap |
| A floor callee's listed slot | 17 | vim `msg_add_fname` (external) hands `rdi` untouched to `home_replace` (external) (floor, 5 listed) | `settle` counts the slot, but master does not: the boundary may read unlisted slots, so the slot stays unproven. `msg_add_fname` (external) has 2 parameters, so there `settle` is closer. A rule to rule on |
| A pinned body raised by master | 12 | bash `0x699a0` (`Homed`): master 4 exact, alone 0 | Master raises pinned bodies through callee statements, and `Homed` is positional. §1's "a pinned body settles to what it reads alone" loses these. Recommendation below |
| The call model | 8 | vim `0x7f090`: master names `0x7ec10`, which the alone read never reaches | The two call models differ (Context). D693's one call model removes the difference |
| A variadic callee | 4 | pumasim `0x3e1ef0` hands on to `qWarning(const char*, ...)` | The emulated statement drops the variadic tail, and `settle`'s statement keeps it. An emulation gap |
| A tail hand-off | 4 | vim `alloc`: `jmp alloc_check` (exact, 1) | `settle` uses the tail callee's statement, and master does not. `alloc` takes 1 parameter. A gain |
| A stated callee whose arguments go unreached | 2 | vim `0xf0220` | Master pins `HandedOn(Stated)`, and the emulation lacks that pin. §1 lists it |
| A cycle member seeded at its floor | 1 | vim `0x117850` states `0x208cf0` as a floor; `0x208cf0`'s own row is exact | Both are in the 289-member cycle, and `0x208cf0`'s owner (`0x20b950`) is not, so `Assumed` seeds it at its floor. `raise` never lowers a floor. §2's exactness is a greatest fixpoint and states it exact. Master is the less precise |

The census, the 138 functions and the 7 A/B functions need `settle` itself, so they wait for D693.

**Not measured.** The monotone survey rounds need §5's scheduler. The full W = 64 run waits on D695.

### Wall budget at W = 64, and recommendations (since ruled: OR3, R1 to R3)

vim, from the self times above. Each row is wall time with the rows run one after another. The
last column is the work divided by 64, or the longest single compute where that is larger:

| Part | After D695 as written | After D696 as written | Needed for 4 s | What it takes |
|------|----------------------:|----------------------:|---------------:|---------------|
| survey walks and resumes | 2.92 s | 0.13 s | 0.13 s | D696 (longest walk 131 ms) |
| table queries | 3.96 s | 3.96 s | 1.49 s | on the pool; one `later-tables` compute takes 1.49 s alone |
| reference index (asked by the closed world, not `afi`) | 5.87 s | 5.87 s | 0.09 s | per body on the pool, or read from the survey's walks |
| skeleton walks gathered on the database thread | 1.40 s | 1.40 s | 0.13 s | walks on the pool |
| skeleton preparations | 4.90 s (levels) | 4.90 s | 1.28 s | an asynchronous `Db::batch` (critical path) |
| result side (`site-fates`, `register-effects`) | 2.11 s | 2.11 s | 0.04 s | on the pool |
| 64 spec loads at once (r2s) | 1.33 s | 1.33 s | 0.23–1.33 s | a warm heap, or loads begun before the survey |
| everything else (`callee-summary` 0.55 s, ...) | 1.00 s | 1.00 s | 0.12 s | on the pool (longest `callee-summary` 125 ms) |
| the root's resolution (3.6 ms) and render (1 ms) | < 0.01 s | < 0.01 s | < 0.01 s | |
| total | ≈ 23.5 s | ≈ 20.7 s | 3.5–4.6 s | |

The last column assumes no allocator or memory-bandwidth contention, with per-body times measured
at W = 1. That does not hold for spec loads: (6) shows a cold 64-way load spending 53% of its time
in the kernel. D695's real W = 64 run must confirm every row.

1. **Targets.** "vim cold ≤ 10 s at W = 64" (D695) and "≤ 4 s" (D696, exit) cannot be met as
   scoped. Either D695 and D696 grow by the last column's rows, or the targets become ≤ 24 s after
   D695 and ≤ 21 s after D696, with 4 s moved to a later item. Even with every row, 4 s also needs
   the 1.49 s `later-tables` compute split and the spec loads kept off a cold heap. Dropping `afi`
   from the case would not help, because `pdd` asks the reference index through the closed world.
2. **`Db::batch` streams.** A body is prepared as soon as an edge names it, not level by level:
   on vim the critical path is 1.28 s against 4.9 s by levels.
3. **OR3 against memory.** At W = 64 the x86-64 specification alone holds 2.8 GB in r2s (34–43 MB
   per load), about 10× vim's whole request today (279 MB). Alone preparations also peak at up to
   116 MB each. Either `anal.threads` defaults to fewer threads, or workers load lazily and D588's
   gate counts them.
4. **D697: no-go for round 19.** It saves no wall time at W = 64, and it saves CPU only with D611's
   survey rows (round 24). OR6 stays open as a precision question, to be measured again with D611.
5. **D694's gate** names vim's 619-member component beside the 7 A/B functions. Of today's 1,446
   vim alone reads, 289 lie outside §2's closure (`state_asked`, `IncomingWrites`). D694 deletes
   them.
6. **D696** takes no parallel sort, because the reference index sorts nothing on these paths. Its
   cost is relifting per body.
7. **`settle`'s rules (D693).** Three rules need a ruling. First, a pinned body's count still rises
   through its callees' statements: pins only floor it, and `Homed` is a pin only past the settled
   count (12 rows). Second, does a floor callee's listed slot prove the caller's parameter? On these
   17 rows, `settle` says yes and master says no; on vim's `msg_add_fname` (external) the source sides with
   yes, and the other 16 are unread. Third, a tail hand-off reads the tail callee's statement
   (4 rows, a gain). Each moves master's census.
8. **The full differential.** The step's gate asks for `settle(skeleton(f), master's final callee
   arities)` against master's `Resolved(f)`. `settle` does not exist before D693, so the full
   differential (the census, the 138 functions, the 7 A/B functions) should run at D693 and gate
   D694, as the Gates section says. This step records the emulated differential above: 94.5% agree
   on the four cases, and every disagreement is judged.

## Settle differential (D693)

A temporary env-gated probe, reverted: every `CalleeReads` and `Resolved` row a run computes,
dumped by a round-19 build (`8398130c`), and, in the D693 build, `settle` over each such
function's alone skeleton with those final callee rows (`Resolved` where held, else the alone
read). A row agrees where both sections' counts and floor or exact are equal. Bodies whose
interface DWARF states have no skeleton (230 rows). The rows carry no counted tail, so the probe
credits none (the engine does).

| | cold cases | 138 A/B functions | census corpus |
|---|---:|---:|---:|
| against round-19's `Resolved` | 1,178 of 1,424 | 255 of 298 | 198 of 209 |

The 278 functions that disagree, by class:

| Class | Rows | Judgement |
|-------|-----:|-----------|
| A slot past the first past the count reaches a call its callee leaves unbounded | 232 | soundness, the reviewed rule: a floor callee (184; bash `xrealloc` hands `rcx` to `fatal_error`, whose format `dcgettext` returns), a callee round-19 never prepared (22, the probe's gap), an indirect call (8), a `Stated` one (5), mixed (13) |
| A floor callee's unlisted written slot proves nothing (R2) | 22 | soundness: bash `err_unboundvar(name)` hands `name` to `report_error`'s (external) tail, whose format no literal fixes |
| A self call reads what the body settles to | 1 | gain: vim `check_snapshot_rec(a, b)` was 6 through `sete r8b`/`r9b` under W7 |
| A tail hand-off (R3), a pinned body rising (R1), or a callee round-19 left unstated | 33 | gain, as before |
| A variadic call whose literal or constant count fixes its tail bounds it | 8 | gain: bash `file_error` calls `report_error("%s: %s", name, strerror(errno))` |
| A cycle member exact by its final rows | 3 | gain: vim `0x117850`, `0x210ee0`, `0xe44b0` |
| The argument area handed to a floor callee's unlisted slot | 1 | soundness (R2): pumasim `QGridLayout(QWidget*, int, int, int, int, const char*)` hands `name` in `r8` to `QLayout`, a floor listing four |

Rows: 300, some functions in two sets. No disagreement is a loss settle could fix: each drop in
count or exactness rests on a call the callee's statement leaves unbounded. The 232 floors are the
measured price of checking every slot, which the composition (D694) and floor statements naming the
slots they may read past are to repay.

Against D693's own rows (`Resolved` where held, else the alone read), settle agrees with 1,948 of
1,995 cold, 319 of 321 A/B and 208 of 209 census rows. Of the 50 that disagree, 45 rise (count or
exactness) where the engine's `Resolved` never re-prepared against the final callee rows (R1, R3, a
pinned body, the seeded cycle members); four vim callers of `emsgn` fall because `Resolved` read
`emsgn`'s alone row (listing `rsi` through W7) and settle its final one (not listing it), the
staleness D694 deletes; shapes `0x401515` is the rows' missing counted tail (the engine renders it
exact).

The census moves in 23 functions: 21 proof lines now name the call a slot past the count reaches;
shapes `main` refuses its call to `shape_function_pointer`, whose `r8` and `r9` reach an indirect
call; c_cleanup `main`'s `argv` reaches `guarded`, a floor, so its result is read whole. Engine
tests judged: `_Znwm`'s uncited row (D411) floors its caller; a self-recursive writer is exact, so
its caller's result is `Ambiguous`, the slot unfolded either way.

Wall at W = 1, release, against round-19: vim 87.1 → 129.2 s, bash 13.8 → 28.3 s, 0pack 16.3 →
19.0 s, pumasim 27.0 → 29.1 s, 0pack `0x58e3d0` 10.8 → 13.5 s. With the probe at the first slot
only (otherwise this build) bash takes 15.2 s: the rise is the floors each further slot names,
which `arity_owners` (history) re-prepares (D694's deletion), not `settle`.

cargo-mutants over `arity.rs`: 117 mutants, 88 caught, 11 unviable, 2 timeouts (the self call's
fixpoint does not end under a reversed `unproven` or `settled` rule) and 16 missed, each since
caught by a test beside the rule (rerun at those sites: 21 of 22 caught, the last by hand).

## D694 as built

- **Lattice.** Per body and section, `A(f) = (count, may_read)`: `f` surely reads `[0, count)`,
  and `may_read` (`Settled::may_read`) is a sound upper bound on the entry slots `f`, or any call it
  hands one to, may read. Both only rise as the callees' statements rise (homes, reads, may-read
  sets, exact to floor), so the composition's least fixpoint is well defined. Exactness is derived:
  outside a variadic save area, `f` is exact iff no pin stands, the argument area is no floor and
  `may_read ⊆ [0, count)` in every section. Every section is probed, the float one with no
  parameter too: D693's premise that a float section nothing reads probes no call is retired
  (gcc -O2 `k2(double x)` handing `x` to a call through a pointer was stated `k2(void)` and its
  caller `h2` dropped the double). A save area's tail is read, so it is in `may_read`.
- **What a call reads.** A slot reaches a call (`reaches`) where its entry value may sit in a slot
  the callee's statement may read (`CalleeArity::may_read`, a floor's listed registers past its
  count): carried into a found slot (`feeds`), untouched in its own where no value is found there,
  in a slot no value is found in where the body moves it (`kept`), or read back from memory where
  the body writes it there (`opaque`, `loaded`). A call whose statement lists nothing, an indirect
  one or an import with no bounded declaration may read any. No exactness enters what a call may
  read, so bounded and unbounded calls take one rule. A body's own call reads `CalleeArity::settled`,
  never less than what `stated` gives its callers (variadic and argument-area bodies read any).
- **`kept`** is a value moved past merges other than a call's read of its register (`CallUse`) and a
  move nothing reads (a dropped home): neither puts the value in another slot.
- **Contract.** `SourceArityFloor::past`: the registers past the count a call may read, listed only
  where no pin and no argument-area read stands; a declaration lists none, which reads as any (D411).
- **Composition** (`program/arity.rs`). `Arity(f)` reads alone reads only. Its edges are
  `Column::reached`: a call an unread entry slot or area read may reach, or a tail transfer.
  Condensation callee first; a component's members iterate from the bottom by a worklist to their
  joint least fixpoint, a member's callers evaluated again where what `stated` reads of it moves
  (counts, bases, the floor's reach and list, the may-read set, area); every member deposited, held
  transient where an alone read met a query cycle. A row is the alone interface restated to the
  settled arity; a declaration (an interface no recovery ran for) as stated; nothing where no
  interface stands or the restatement fails (D411, traced), never the unsettled alone arity.
  `O(V + E)` condensation and `O(k + c·(R + A)·E)` evaluations of `settle` per component, `c` the
  times one slot's facts can move, `A ≤ HOLE_BUDGET` area slots.
- **`Resolved`** waits on result owners only. It prepares a body again where a result owner proves,
  the closed world decides, or its settled arity differs from its alone read's; that preparation's
  `settle` reads each reached callee's row, and where the arity moves those callees are stated by
  their alone reads at the settled arity (mapped as the row, no ClosedWorld: invariant 5) with
  composed writes. Its observation reads no result decision (D734), so it states its row's arity,
  and a read stating its row's parameters is mapped as the row is: the restatement to the row
  (`at_row` (history), `arity_restated` (history)) is deleted. The witness `arity_unwitnessed` counts
  answers whose arity is not the row's, held at 0 in every stats case by `census.py stats`.
- **Reaching walks.** Since D693's one call model a slot a walked callee keeps crosses every earlier
  call, so a walk for it runs back to the entry, and the skeleton's and the boundary pass's
  `O(C × R)` walks each scanned every block on the way: `O(C × R × ops)` in one block, more across
  blocks (D404's `calls_in_one_block`, `calls_across_blocks`). Two indexes built with the graph
  answer them now, each exact against the scan. `EntryCandidates`, extended by `ensure_entry_value`,
  gives a storage's caller values at the entry in `O(log K)`. `WalkStops`, `O(ops log ops)` to
  build, keys each block's register writes by storage and what `step` reads of them (call,
  `CallDefine`, an insert's position and width, other), with its returns, calls and storage-less
  definitions; every write of one key decides a storage alike, so a walk's in-block answer is the
  last of each nearby key that decides it, `O(K log ops)` for the K keys within the widest write of
  the storage. `WalkStops::clean` marks the blocks no cycle reaches (Kosaraju, `O(B + E)`): no
  path's `visited` changes the answer at their end, so a batch of walks (`ReachingWalks`, opened by
  `arity_skeleton` and `collect_source_boundary_facts`) shares it per storage and policy, and a walk
  across clean blocks costs `O(K log ops)` per block it is the first to reach. The batch is the
  walk's own memo widened to the batch for the blocks the graph proves path-free; it holds nothing
  past the batch, so it is no second owner of a program fact. `walk_indexes_current` checks both,
  the clean set with `WalkStops`, against a rebuild once per sealed graph. What stays: a single walk
  (`value_reaching`, the variadic and return walkers) shares nothing, and a walk from a call in or
  after a loop re-walks the blocks a cycle reaches, `O(blocks a cycle reaches)` per walk.
- **Deleted:** `arity_owners` (history), `arity_open` (history), `member_owned`'s (history) arity half, `Assumed`'s count, floor
  and their raise, `proves()`'s exact clause; `Component` is Tarjan over result edges and the cycle
  fixpoint tracks results and writes only.
- **Return roots** (the mutual-recursion fix). Recovery's provisional context states no interface
  of the body's own, so no `ReturnValue` obligation carries an input: recovery's own return roots
  are the only ones, and they were filled only for a body with no tail and a decided carrier. gcc
  and clang -O1/-O2 `shape_mutual_even`/`shape_mutual_odd` read `accumulator` only in `return accumulator ^ c`
  and in the walked tail's argument, which `find_beside` drops; both settled at exactly one and 11
  shapes.c records differed. Now a result a tail's statement or a direct return decides roots what
  the direct returns hand back, as with no tail, and each lane of an unproven result no decision
  roots roots what the body wrote there, at the bytes its instruction wrote, never an entry byte a
  merge hands back (D358's float rule, every lane): a caller may read any of them. A1 holds again:
  a read reaching a lane a caller may read is evidence and in `may_read`, in the skeleton and in
  every preparation (one root list for `observations` and `own`). Cost: `O(lanes × (B + calls))`
  per unproven-result recovery over the build's written record, borrowed.

Tests: the exhaustive monotonicity and exactness relation over every three-slot body (more than
1M rising pairs); an oracle over 200,000 random calls on two integer, two float and one area slot
(the may-read set, exactness, the self call and `settled ⊒ stated` against what the callee truly
may read), which restoring the float premise fails; a composed oracle over 20,000 random cyclic
systems against the true may-read fixpoint, equal in first, last and random order; `rises` on each
fact alone (count, basis, may-read set, `full`, area, a pin); k2/h2 in the engine (`k2` floors and
`h2` never renders `k2()`); a row's declaration, top and failed restatement.

Against round-19's `Resolved` rows before D693, 544 of the differential's rows disagree: 272 floor
where master was exact, 216 exact where master floored, 37 at a higher count, 19 lower. Retiring the
float premise moved 201 rows from the earlier D694 build: 108 new floors, 87 exact rows back to
master's floor and 6 to a floor at another count. The 114 new floors were traced, each naming a
callee whose listed past registers are the vector registers (the 87 agree with master and print no
trace; they follow from the same change): `xmm0`-`xmm7` reach, untouched, an indirect call or a
variadic call whose format is no literal, whose `al` count is not read (vim `ml_flush_line` (external) under
`diff_buf_delete` (external), bomb `submitr`). The `al` bound on a variadic call's vector reads recovers 2
of them (D715 as built, below). The other 164 floors rest on a call that may read the register it is
handed: an indirect call, an unresolved transfer, a variadic tail, an import with no declaration
(`_Znwm`, `__xstat64` (external), `tgoto`, `__isoc99_sscanf`) and cycles through them, three on an exact callee
whose home the call finds no value for (vim `hash_find`'s (external) tail jump). The 216 exact rows are
may-read proofs: no register past the count reaches a call that may read it. vim
`check_snapshot_rec` (external) and `restore_snapshot` (external) fall from master's 6 to the source's 2 (byte writes are
not reads). The census moves in 7 functions against D693: c_cleanup `0x9e8` and rv `main` (both
builds) exact, c_cleanup `main` floors on its homed register, `syscalls` `entry0` and member_call
name fewer calls, and member_call `0x401390` floors at 2 (the vector registers reach its virtual
call). A/B: 3 of 138 move from the earlier build (bash `0x265f0`, bomb `submitr`, `driver_post` (external),
each a floor on vector reach; `driver_post`'s (external) result widens to 64 bits, its callers' calls to a
floor being residuals that read no result); the seven D691 functions do not move from it. Against
master 28 of 138 differ; of the seven, four keep master's text, bash `0x81c80` keeps its arity with
one cause fewer, `0x7b380` is exact at 1, and bomb `phase_defused` (external) floors at 0: `r9` and the vector
registers enter `__isoc99_sscanf`, which states nothing, untouched. The history gate moves 0
answers.

Wall at W = 1, release, against round 19 before D693 in one session (mean of two runs): vim 87.0 →
39.7 s (`resolved` computed once), 0pack `0x62ecf0` 16.5 → 16.5 s, 0pack `0x58e3d0` 11.2 → 11.6 s,
pumasim 27.6 → 31.3 s, bash `pdf` 13.9 → 17.6 s. By the task's numbers four of five gates are unmet
(bash, pumasim, `0x58e3d0`, and 0pack at 16.3 s, equal here to round 19's own 16.5 s); the fixes
move no bash work count (16.4 to 17.6 s across sessions), and pumasim's `frames_built` and `walked`
rise by a few where alone reads now floor on vector registers and are prepared again. On bash
(callgrind, 60.5 → 76.3 G instructions) preparations rise from 489 to 760 at no higher cost each;
`arity_skeleton` is 5.3 G of the rise. The count is the closure: an untouched vector register
reaches nearly every call, so the hand-on graph is the call graph, and a sound exactness reads every
reached body's skeleton (bash's `Arity` at `0x1ffc0` reaches 620 bodies); round 19 was faster
because its first-slot rule took no closure. A read that stops after construction does not pay: 431
bodies are read only under `Arity` (a bound of 5.3 s), but about 280 are read under `Arity` first
and in full later, and would build twice. This blocks landing absent a ruling: accept this wall over
the unsound first-slot rule's, or fund a staged preparation (a construction held and resumed) as its
own item.

## D794 as built: the arity closure by brackets

`Arity(root)` no longer prepares every body reachable over `Column::reached` edges; it reads the
hand-on graph in waves and stops where reading more cannot move the root (perf plan item 3, T1).

- **Lattice and bounds.** The bracket order is D694's without exactness: homes, reads, may-read
  (`None` greatest), unplaced, and the read argument-area parameters a call stores (one it does not
  store is unplaced). `CalleeArity::nothing` is its bottom; `CalleeArity::top(caller, entry)`,
  beside it in r2ssa, its top at a caller: every slot read and homed, a floor, unplaced, each home
  the caller's calls to `entry` store read, may read any. D411's missing statement lies between
  them. `brackets_hold_every_statement_between_nothing_and_top` checks, over every three-slot body
  (with and without a stored home) and every statement (plain, unplaced, area-reading, variadic),
  that `settle` then restate is monotone in this order and bounded by `nothing` and `top`.
- **T1.** For explored set E, let `low` and `high` be the least fixpoints over E with every unread
  body at `nothing` and at `top`. Then `low ≤ x* ≤ high` on E (x* the whole closure's fixpoint, the
  rows today's composition deposits). Proof: pin the unread bodies at x*; x*|E is a fixpoint of that
  system, and its least fixpoint extended by x* is a pre-fixpoint of the whole system, so the two
  agree; monotonicity in the pins gives the bounds. `high` need only be a post-fixpoint: any `y`
  with `T(y) ≤ y` for the top-pinned system is above the least fixpoint of the x*-pinned one.
- **Stable, exact.** A read body is stable where `low` and `high` read alike (`rises`), so both
  equal x* to every caller. A body's `low` is x*'s where it is stable, held, or reaches no unread
  body through unstable read bodies (the restriction of a joint least fixpoint to a subsystem is
  that subsystem's least fixpoint with the rest pinned). A row is x*'s row, cause labels included,
  where every successor is exact, since `settle` reads a callee only through `CalleeArity::of`.
- **Waves.** From the root: read the wave's bodies in one pool batch (`prepare_alone` without
  descent), number their callees (a held row is exact at once), carry both fixpoints on from the
  wave and its callers, then the next wave is every unread body the root reaches through unstable
  read bodies. It ends when that set is empty, at worst at today's closure. `low` only rises as E
  grows (an unread body's `nothing` is a read body's first iterate) and `high` only falls (a newly
  read body starts at `top`, its pin), so neither is solved again per wave.
- **The reach, kept.** `Brackets::frontier` keeps `explored`, the bodies the root reaches through
  unstable read bodies, across waves instead of walking it again from the root (a chain of N
  forwarders read one per wave would cost Θ(N²)). A body's stability moves only where `read` or
  `rise` set it, so only the wave and the bodies `rise` touched are checked. A body that settles
  unmarks what its successors reach through unstable read bodies; each unmarked body is explored
  again where an explored unstable caller still reaches it, and the reach then spreads from those,
  from the wave and from any body that became unstable. Growth is O(V + E) over all waves; a
  settling costs the explored bodies below it and their callers. Under `oracles` every wave's
  frontier is checked against the whole walk, and
  `the_frontier_is_kept_across_waves_in_linear_work` meters it on a 32 and a 64 forwarder chain
  (123 and 251 bodies and edges; the whole walk per wave took 994 and 4,034).
- **Answer and deposits.** The root's row is its `low` row; every other read body whose successors
  are all exact is deposited, the rest hold only their alone reads. Rows are x*'s, so D573 holds:
  a later request finds fewer rows held and reads more, never answers differently. A cycled alone
  read keeps the root transient and deposits nothing, as before. Premises are defined on the
  fixpoint, not on what was read (ruling 2026-12-11).
- **Oracle and witness.** The brackets answer and deposit in every build. Under `oracles` (CI's
  gate shell, tests) D694's composition then solves the whole closure below the root (`whole`, no
  deposit), and each row the brackets return must equal its row there. A1's witness (D730) checks
  each row the brackets return, and under `oracles` `whole` checks every other body, so the gate
  shell's `census.py contain` still witnesses the whole closure below every root. A `WITNESS`
  build without `oracles` (the counted `ci` shell `census.py stats` reads) now witnesses only the
  returned rows: a read body that is not exact has no x* row to check, since its `low` iterate
  under-states may-read and A1 against it could fail falsely. Restoring the whole closure there
  would cost the closure the brackets avoid, so its `arity_contained` counts fell with the reads
  (vim `afi; pdd @ 0x1d52a0` 1563 → 73, bash `pdf @ 0x1e1d0` 712 → 389) and the gate shell's
  `contain` is the whole-closure witness.
  `the_brackets_answer_and_witness_only_their_exact_rows_without_the_whole_closure` holds that
  path without `agree`: the rows returned and the one witness each.
- **Cost.** Per root `Σ_E c(v)` alone reads instead of `Σ_{V*} c(v)`, plus `O((|E| + edges(E))·h)`
  `settle` evaluations per bracket for lattice height h, across all waves. No cross-root memo or
  explored-fraction fallback was needed: the verifier's per-wave re-solve is gone, and an alone read
  costs about 500 `settle` evaluations (85 M against 0.17 M instructions).
- **Measured** (`instructions:u`, ci profile `sleigh` as CI counts it, outputs identical; W = 1
  median of 3 unless one run, then the default width's median of 3):

| Case | base 769c71e8b | brackets | ratio |
|---|---|---|---|
| vim `afi; pdd @ 0x1d52a0`, W = 1 | 187.77 G | 42.89 G | 0.228 (4.38x) |
| pumasim `pdd @ 0x23fdf0`, W = 1 | 150.28 G | 147.97 G | 0.985 |
| pumasim session, 50 `pdd`, W = 1 (one run) | 437.06 G | 433.68 G | 0.992 |
| 0pack `pdd @ 0x58e3d0`, W = 1 | 57.839 G | 57.863 G | 1.0004 |
| vim, default width | 191.13 G | 44.51 G | 0.233 |
| pumasim session, default width | 449.05 G | 445.55 G | 0.992 |
| bash `pdd @ 0x84fa0`, default width (one run) | 81.12 G | 34.95 G | 0.431 |
| vim `pdd @ 0x9e930`, default width (one run) | 263.41 G | 219.60 G | 0.834 |
| bash `aa; pdd @ 0x2e630`, default width (one run) | 14.85 G | 14.84 G | 1.000 |

  0pack's five-body closure pays both brackets for no pruning: +24 M (0.04%).
  vim's peak RSS fell 633 → 251 MB. `the_brackets_read_no_body_past_a_stable_caller` (engine
  tests) holds the pruning: a stable caller of an open callee stops the waves, and its caller's
  row is deposited while its own is not. Census over the committed corpus byte-identical against the
  base for both the gate shell (oracle asserting on every root) and the counted shell.

## D730 as built

A1 (doc/drafts/information-recovery.md §4.4: every entry slot read in any execution is in may(f)) is
checked on every body with a recovered skeleton, apart from how arity is recovered. D694 broke it for
three merges because a read fed only a return; the check fails on that class whatever rule recovers
arity. It has two halves: what the body's own operations read, and what its calls are handed.

- **The own witness** (`r2ssa::arity::RawReads`, stated at recovery on `AritySkeleton::raw` and
  `AreaSlotRead::raw`). The values the body's own operations read a byte of: one byte closure from
  roots of its own, never recovery's observations or uses. Since D734 its return roots are one rule
  recovery observes too (`handed_back_roots`), so a defect there under-reads in both and `contain`
  cannot see it: a table test pins that rule on its own. The roots: every input of
  an operation with an effect (`demand::has_effect`); the `CallUse` of each listed, non-ignored
  argument of a call no walked body's statement or unlisted read decides (a stated import); and in
  every result lane, whatever the result decision, what wrote a byte a return hands back. An entry
  register slot is read where an entry value or lane overlapping it is reached; an argument-area
  slot where the value of a read of it is.
- **The hand-on witness** (`Column::handed`, `r2ssa::arity::Handing`). For every other call, each
  slot a `CallUse` fills, with the entry slots no own operation reads whose value reaches a byte of
  it: a forward mark from those entry values, confirmed by one byte closure per marked value the
  body wrote. The closure takes every byte of the `CallUse`: `unpcklpd xmm1, xmm0` hands the
  entry's double on in the upper half of a 16-byte register, above the callee's slot, and there the
  list is a floor (`HandedAbove`, "D971 as built"). A tail transfer and an untouched entry mint no `CallUse`; there the check reads recovery's
  column facts (`may`, `found`, `feeds`, `kept`, `opaque`, `loaded`).
- **What is not a read**, each a fact some other owner states:
  1. a `CallUse` of a call whose callee's statement decides what it reads, alone: it is read at
     `Arity`, where the callee's row is known (the hand-on half);
  2. an entry byte a return hands back where its own register holds it, through copies, merges,
     byte views (`Subpiece`, `Piece`) or an insert's base, the slot saved and restored included: no
     operation reads it (an identity hand-back, OR22, "OR22 as built"), on a little-endian register
     file. An entry handed back in another register or at another byte is a read (the mutual
     recursion's accumulator, `rsi` in `rax`), and so is a byte restored as an insert's operand;
  3. a merge arm an edge fold proves unread (D214), as the observations read it;
  4. a store into a frame object whose address never escapes (`frame_reach`): a read of what an
     object's loads give back reads every value stored into it, in rounds until no object is new.
- **No exemption.** A variadic save area's slot is `SlotUse::SaveArea`, which `readable` puts in
  may_read, so A2 holds it whole; the former exemption was dead and read recovery's classification.
- **The check** (`r2ssa::arity::uncontained`): each raw register slot outside `Settled::may_read`;
  for each call, the callee read as `settle` reads it (`call_may`, the body's own row for a self
  call), per slot the call may read: the hand-on witness, an entry arriving where no value is found,
  what a found value carries, a kept entry where none is found and an opaque one where one is loaded;
  per argument-area slot it may read (every stored one for an unbounded call, else each listed read
  parameter at its offset and width): what the store carries, and every opaque entry where it is
  reloaded or nothing is stored; outside may_read (`handed_in`: apart from the hand-on witness, the
  exact dual of settle's per-entry-slot `reaches`, each entry one `reaches` admits); each raw area slot no settled
  area slot covers, where the area is not unknown or past its budget and no floor reads past its
  parameters with no list. `Arity` runs it on every member of every component it solves, and
  `Analysed` asks a root's own row, which no caller asks. It counts `arity_contained`,
  `arity_uncontained`, `arity_vacuous` and `arity_unchecked` (`R2S_STATS=1`; `contain`'s counts and
  verdicts are these, the trace only naming entries, D768), traces each row under `R2DEC_TRACE_REFUSAL`
  (`arity-containment`: slots witnessed, may be read, of how many; a violation named; a body with no
  recovered skeleton, a declared interface, `unchecked`), and asserts once per `Arity`, after every
  row is counted, in debug builds. It never moves an arity: it observes.
- **Where it runs** (D743, ruling 2026-12-03): where debug assertions do (`r2ssa::arity::WITNESS`),
  the `ci` profile every CI gate grades and the dev and test builds. A release build computes no
  `RawReads`, no hand-on marks and no check, and prints none of its counts, so `census.py contain` refuses
  it; `census.py stats` holds its counts only where a build prints them, and blesses only there
  (CI's step passes `--witness`, refusing a build that prints none). The skeleton's witness fields
  (`raw`, a column's `handed`, an area read's `raw`) are `None` there, and `uncontained` with them,
  so no consumer reads an empty witness as a fact. `Analysed` still asks the root's own `Arity` row
  in every build: it costs about 0.002% of bash `pdf @ 0x1e1d0` and keeps the `arity.*` work counts
  the same in a release and a `ci` build.
- **Shared with recovery**, so a defect there moves both and stays invisible: the byte closure
  (`bytes::closure_under`), the edge folds, `frame_reach.escaped` and the frame objects, the entry
  values' definition, the column facts above, and `call_may` (the callee's statement as settle reads
  it). The roots, the hand-on marks and the per-slot dual are the check's own.
- **Not witnessed**: a value a call finds through memory the body did not frame (only `opaque` and
  `loaded` say so). What a call is handed in its argument area is checked only through the column
  facts (each `StackHome`'s `feeds` and `loaded`): the own witness drops a store into an unescaped
  frame object (rule 4), so an under-read in `feed_stack` moves both.
- **The gates.** `scripts/census.py contain` asks `afi` of every function of each binary in one
  traced session, prints the rows, the vacuous ones (nothing witnessed, or every slot readable) and
  the functions checked, with no skeleton or with no row (`--unchecked` names them), and fails on
  any `arity_uncontained`: CI runs it over the committed corpus and over each x86-64 equivalence
  shard's builds, whether or not the shard's grading passed. `census.py stats` holds
  `arity_uncontained` at 0 in every timed case, whatever the baseline.

Measured after review (b9b2a44e and the walk fix): over the committed corpus 518 rows, 518 of 681
functions checked (the other 163 declare their interface in DWARF: no skeleton), 212 rows
non-vacuous (175 witness nothing, 131 may read every slot, 103 both); over the 60 x86-64
equivalence builds 1,340 rows, 1,340 of 1,340 functions, 764 non-vacuous. No violation in either.
Before review: 237 and 716 rows, 153 and 585 non-vacuous, no root checked. The 20,000-system oracle
in `program/arity.rs` asserts the check empty on every sound fixpoint.

Mutation (`scripts/mutants_d730.py`): seven mutants run against the engine's `arity::a1_` tests. Two
empty recovery's every-lane roots (`a-direct-return-beside-a-tail-roots-nothing`,
`an-unproven-results-lanes-root-nothing`, "D734 as built"); three drop what `settle`'s `reaches`
composes (`a-found-value-carries-nothing-to-a-call`: `f` hands `rsi` to `g` in `rdx`, which `g` may
read past its parameters; `an-unbounded-call-reads-no-carried-entry`;
`an-unbounded-call-reads-no-stored-entry`), each killed by
`a1_every_slot_a_settled_body_reads_raw_or_hands_on_is_one_it_may_read` through the debug assertion;
two move the witness's own root (`a-stated-call-reads-its-whole-register`, which fails A1 on a sound
row, and `a-stated-call-reads-none-of-its-register`, an under-read containment cannot see, killed by
`a1_a_stated_import_reads_the_entry_bytes_its_listed_argument_covers`). The return-root rule both
halves share is mutated against its own tests ("OR22 as built"). Skipping the `HandedOn` assignment
is no A1 defect, since `reached` still puts the slot in may_read; it lowers counts, and nine engine
arity tests and ten r2ssa settle tests kill it.

Weaker witnesses, tried first, each failed on round 19 without a soundness defect, and set the four
rules above: a value-level walk read `-O0` homes (`pure_zero_guard`, branchy -O0 `0x401322`: the
home is loaded only for a callee that reads nothing), an `xor edx, edx` whose fold left a dead
`Subpiece` (rv -O2 `bit_count`), the bytes above `setg dl` that `movzx` drops (branchy gcc -O1
`0x401207`), an `rdx` handed back through a merge at the return (rv -O2 `mul_div`) and the
`cmove` arm a fold proves dead (manual_limits clang -O1 `table_walk`, `0x4012a0`).

Cost: one `over_every_return` (history) per result lane and one closure round per framed object first read,
`O(K × (V + E) + lanes × (B + E))` per recovery; the hand-on marks `O(R × (V + E))` and one closure
per marked written `CallUse` and slot it fills; the check `O(calls × (R + stored) × R / 64)` per row. A root's own row is one more
`Arity` per analysed root, its callees' rows held: `arity.computed` +1 per timed root (+2 for vim's
`afi; pdd`, +37 over the pumasim session's 50), no other count moved by it. A held alone read no
longer drops the newest walk in `prepare_alone`, since it gathers nothing: the root's walk stays
(bash `pdf` re-walks 8 bodies fewer, the pumasim session 114). Release wall at W = 64 against round
19 (afb80220), three runs: 0pack `pdd` 0x58e3d0 1.04 and 0x62ecf0 0.98, pumasim `pdd` 0x23fdf0 1.00
and 0x4baf30 1.01, the pumasim session 1.01, vim `afi; pdd` 1.01, bash `pdf` 1.01; peak RSS within
1.07; every output the same. The session's RSS against one cold request (2.01x, D588's 1.3x) fails
as round 19's does (1.93x). It is live heap, not retention (`alloc-count` at 9777ba28f, W = 64:
the session's heap peaks at 514 MB against the cold request's 244, 2.10x; at W = 1, 291 against
244, 1.19x; `MIMALLOC_PURGE_DELAY=0` moves neither RSS): invariant 10 fails at the pinned W on
every round-19 build, and CI grades it there once its base states `anal.threads` (e8c66085 does).
D759 found it in D717's listing and in worker retention, not in preparations ("D759 as built").

### A1 over radare2's ELF corpus

`contain` graded only the committed corpus and the equivalence builds; a `ci` sweep of `aa; afv` of
every function over the 172 radare2 test ELFs this build decodes failed A1 on 21, from D730's merge
(3938ac24) on: no later merge introduced either class.

- **`settle` under-read (a soundness defect).** For a call that may read any slot
  (`MayRead::Any`: an unstated callee, a variadic or unlisted floor) `reaches` read only kept and
  untouched entries, never what a found value carries, a reloaded opaque one, or a stored
  argument-area slot; the `Slots` branch did. ld-2.31.so `print_missing_version` (`mov rcx, rsi;
  mov r8, rdx; jmp _dl_dprintf`, whose literal tail is not fixed at the tail) left rsi and rdx out of
  may_read, so a caller could drop them. Both branches now share one per-slot test, the `Any` one
  over every passed slot: `O(R)` per slot, `settle` still `O(calls × R²)`. The oracle missed it
  because each value it carried was also kept; `Moved` now carries one that is not.
- **The witness over-read.** A stated import's `CallUse` was rooted whole: ts3server `0x5d1450`
  hands `ceilf(float)` a 16-byte xmm0 whose upper bytes are the entry's, read in no execution. A
  root is now the bytes its listed arguments cover (`listed_bytes`, by offset on a little-endian
  register file, else whole).
- **The check's argument-area dual (review).** `reaches`' new `stored` term had no counterpart in
  `uncontained`: `handed_in` read register slots alone, and the own witness drops a store into an
  unescaped frame object, so deleting `|| stored` left every gate green. `handed_in` now reads the
  argument area as `reaches` does, both branches: apart from the hand-on witness, each entry it
  names is one `reaches` admits. With `|| stored` deleted a `ci` build now fails A1 on armeb
  `0x11094` (`str r2, [sp, 4]; mov r2, r3; bl`, slot r2), libarm.so `0x3a568` and `0x3a1e8`; the
  engine fixture is that Thumb shape, the oracle stores an entry or a reloaded value in a call's
  argument area, and `an-unbounded-call-reads-no-stored-entry` is its mutant. The x86 shape tried
  (`mov [rsp], rdi`) makes the entry `kept`, which reaches every call anyway, so the fixture is Thumb.
- **The witness from below.** A root narrowed to its listed bytes trusts the stated prototype's
  widths, which recovery reads too, and containment cannot see an under-read: a witness that roots
  no byte passes every check. An engine test pins it (`addss xmm0, xmm1; call ceilf` witnesses both
  entries) and `a-stated-call-reads-none-of-its-register` empties the root. An untouched entry
  handed to a stated import mints no `CallUse`, so `call ceilf` alone witnesses nothing.
- **Narrow integer arguments (open, OR27).** An integer listed narrower than 4 bytes is
  rooted at its listed width. psABI 3.2.3 leaves the bits above a `_Bool`, `char` or `short`
  argument unspecified, but clang's callees read `edi` as if the caller extended it; where a body
  writes only `dil` before such a call, the callee reads entry bytes the narrowed root does not
  cover. No corpus row shows it. Rooting at the convention's extension width is the alternative.
- **libarm.so `0x3a1b4` is an over-read.** Its r1 moves `unread` to `word` (fa282153's release
  moves) only because the frame's address escapes to a floor (`str r3, [sp, 4]` stores `r7 + 8`)
  and the opaque rule applies: r1 is pushed below the `va_list`, a sound but conservative read no
  callee is known to make. armeb `0x19684`'s r0 and r2 are real reads (its format consumes both).
- **The tail mutant, retargeted.** `a-direct-return-beside-a-tail-roots-nothing` emptied `live_out`,
  which since D734 roots nothing A1 grades. It now empties recovery's every-lane roots where a tail's
  callee may write the lane; the witness walks every return (`over_every_return` (history)), so `arity::a1_` kills it.
- **One byte-order owner.** `ArchSpec::space_endianness` states a space's byte order (its declared
  one, else the data's); the lifter and the machine context's space entries take it from there, and
  `Homes::of_registers` (A1's listed bytes, OR22's homes) and `RegisterFamilyInfo` (liveness's
  families) both read the register space's.
- **The gate.** `contain` reads ELF files by magic (a `.so.6` or a missing exec bit no longer hides
  one), counts an architecture the build decodes no code for apart, fails on a panic or a failed
  session instead of stopping, and traces only `arity-containment` (`R2DEC_TRACE_REFUSAL` takes a
  predicate list: every predicate's trace held 32 GB of a libc's stderr). Its commands go on stdin,
  a libc's `afi` of every function being past one argument's length, and a piped `r2s` session
  prints its `R2S_STATS` counts at its end as a `-c` one does.
- **Measured** (`contain`, `afi` of each of 91,634 functions over 172 ELFs): 86,041 settled rows,
  22 misses, 25 panics, 5,577 CPU seconds (10 min 40 s at 64 threads). CI keeps `contain` on the committed corpus and the
  equivalence builds: the whole corpus is about 93 runner CPU minutes, and it stays red on two
  standing defects in 11 binaries (8 and 5, the two thumb-movpcadd binaries in both), D760 and
  D761. A `ci` `aa; afv` sweep (a different session per binary, so 50 panics, not 25) with the
  argument-area dual (6f7ec09f) prints the same as fab32367 on every binary: 40 A1 panics, all
  `registers:` rows on VFP lanes, no `handed:` row, and 10 frame-extent panics. The dual's `Slots`
  arm (a stated callee's stack parameters) is graded by that sweep alone: where `credit` reads a
  stored parameter, the entry is already a read.
  - **ARM32 VFP slots (22 rows, 8 binaries; recovery under-reads).** `__gnu_Unwind_Save_VFP_D` (external)
    (`vstmia r0, {d0-d15}`) reads every byte of s0..s15, but `observed_in_slot` credits a wide read
    to its low lane only, so the row states s1..s3 of each q register `unread` (in release C too).
    Making each covered slot a read would render a double as two floats: it needs a ruling on one
    parameter spanning overlapping slots (OR30, D760). A debug underflow in
    `mint_entry_lane_projections` (`then_some` evaluating an offset below the lane) refused these
    functions before any row.
  - **A 4 GiB frame object (5 binaries).** `accessed_object_extent` takes an index bounded only by
    its 32-bit type as proven, so lab1B `0x80489b7`'s `stack_m33` (external) is `u32::MAX` bytes
    (`struct r2sleigh_bits_4294967288`, release too) and `program/info.rs` overflows in debug (D761).

## D715 as built

- **The fact.** System V psABI 1.0, 3.2.3: at a call to a function declared with `...` or with no
  prototype, `%al` "must be an upper bound on the number of vector registers used and is in the
  range 0-8 inclusive"; 3.5.7: it "must be set to the total number of floating point parameters
  passed to the function in vector registers". r2abi's SysV row now quotes both. A variadic callee
  reads no vector register its caller does not pass (the ABI premise every convention row rests on),
  so a call whose count is at most `k` may read only the first `k` float slots and the callee's own
  homes.
- **Only a cited variadic import.** `Column::vectors` stands only at a fixed callee a cited
  declaration states variadic with no float parameter. A fixed callee ignores `%al`, an indirect
  call names no callee to prove variadic, an uncited row's `...` proves nothing (D411), and a K&R
  call sets `%al` too, but a prototyped callee may read floats no count counted. A named float
  parameter keeps an import unbounded: deliberate conservatism (the psABI counts named vectors too,
  and its homes could be excluded as a body's are), which no measured row needs.
- **No walked body.** A walked variadic body's row states nothing of the floats past its homes that
  its own calls are handed: D694 probes no save-area slot. gcc's `vlog(fmt, ...) { hook(); ... }`
  hands `hook` every untouched `xmm` and still rows exact, so trusting a count through it made
  `vlog`'s caller exact at `al = 0` where `hook` may read `xmm0`-`xmm7` (the first build did; review
  repro, now an engine test). Bounding one needs that fact on its row, a new interface field or a
  floor over the float section past its homes: a change to D694's save-area rule, held for a ruling
  (OR28).
- **The count.** `count_register_bound` (`semantic/boundaries.rs`) owns the bound at a call: the value
  ranges' upper bound on what the call's own `CallUse` of the count register reads
  (`count_register_value`), or on the root its view says holds those low bytes (clang's `mov al, 1`
  inserts into `rax`, whose range is the top); a merge of constants bounds it by the largest.
  `passed_vectors` keeps it where at most the site's float argument count and where the site places
  floats in the body's float slots. Two readers ask other questions: `count_register_set` whether
  the body sets the count to a constant for that call alone (evidence the call is variadic, a
  boundary refusal), and `site_boundary`'s `count_of` whether a lifted block states nought, over
  the lift before SSA exists. r2engine `fates.rs` names only the register.
- **The rule.** `MayRead::Any` carries the float range past the count: an untouched slot there
  reaches no read. Integer slots, the argument area and a kept value (it may sit in an integer
  register the tail reads) reach as before; `unproven`, the causes it names for integers and
  `Column::reached` (the hand-on edges) do not move. The bound is fixed per column, whatever any
  statement says, so `settle`'s order is untouched.
- **AArch64 and Win64.** Neither states a count register, so nothing moves. AAPCS64 passes a
  variadic tail in x0-x7 and v0-v7 as it does named arguments and `va_start` saves every remaining v
  register, so only a literal format bounds the vector reads (`FormatTail`); Apple arm64 passes the
  tail on the stack (`variadic_on_stack`); Microsoft x64 copies a variadic float into its integer
  register.
- **Cost.** O(the call's reads + R) per call to a cited variadic import in the skeleton, nothing at
  any other call; O(1) per slot in `settle`'s `reaches`, no allocation. `Column` stays within 216
  bytes (as a `usize`, `vectors` grew it to 232 and vim's cold peak by 6 MB).

Measured against round-19 (`cb3b5243`) with the D694 probe, reverted; the base run reproduced
D694's. Of the 109 rows (104 functions) the retired float premise floored where master was exact, 2
are exact again, both master's: bomb `submitr` (7 parameters; `xor eax, eax` before a
`__sprintf_chk` whose format no literal table fixes) and vim `netbeans_end(void)` (the same before
`__sprintf_chk`); both through a cited import, so the walked-body narrowing keeps them (rerun on
`c7ad467d`: 270 floors and 216 exacts against master, as before it). 3 vim floors name fewer
calls. No row falls, no count moves, and no row is exact where master floored. The other 107 rest on what no
count bounds: 105 reach an indirect call or a body an unresolved transfer pins (vim `vim_strchr`'s (external)
call through a pointer, bash `xfree`, pumasim `QMutex::lock` (external)), 2 only `_Znwm`'s uncited row. A/B: 2
of 138 move, both back to master's text (`submitr`; `driver_post` (external) exact at 4, its result `u32`
again). The census is byte-identical, `census.py stats` moves no counter, the history gate moves 0
answers. Wall at W = 1 on the first build (`28c59560`, release, mean of two): vim 38.0 → 38.7 s,
pumasim 30.2 → 30.6 s, 0pack `0x62ecf0` 15.6 → 16.0 s, bash `pdf` 17.1 → 16.5 s, 0pack `0x58e3d0`
11.3 → 11.0 s, within the runs' spread; peaks within 1%. The narrowing only removes work; on
`c7ad467d` vim cold took 39.3, 38.3 s against round-19's 40.9, 39.1 s, peak 241 against 242 MB.

Open: the undeclared imports these chains also reach (`tgoto`, `tputs`, `Gpm_Open` (external); bomb
`phase_defused`'s (external) `__isoc99_sscanf`) state nothing, so a call to one may read any register. A cited
row would bound each, a variadic one by its count; every chain among the 107 that reaches one also
reaches an indirect call or a pin.

## D587 and D695 as built

- **D587's open part.** Every step a survey walk takes reads its body under the isolation its first
  had: `open` (resumed past a call), `dispatch`, `halt`, `handed` and the pads' walk answer a
  refusal on a panic, and the fixpoint replaces the walk by it (`Fixpoint::refuse`): it states no
  call, comes back, and what it offered stands. An unwalked body leaves the reference index's
  coverage unread, so `Escapes` refuses and the closed world proves no negative fact over any callee
  (`a_resumed_walk_that_panics_refuses_that_walk_only`: `f`, void when read whole, is unproven).
- **Purity by type.** `body::Bytes` holds the reads of bytes and of the container's mapping;
  `body::Program: Bytes` adds the walk's questions. `native::AloneProgram: Bytes` holds what (4)
  lists of an alone read; `native::Program` adds the resolution's callbacks. `Native` holds an
  `AloneProgram`, and resolution goes through `Stated::resolver`, which only the database thread
  sets, so a reader with no `Program` reaches no other body. The view's names, linkage, stated
  starts and modes are `Arc` rows.
- **Snapshot** (`program/snapshot.rs`). `Tables` is what a batch's workers share, `Sync` wherever
  the source is (sources are `Sync`): the bytes, the container, the extents, the loader's slots, the
  names and linkage by `Arc`, the request's control. `Gathered` is what the database thread asks for
  one body before a worker reads it, in the read's own order: each call target's convention
  (`declare_imports`), then each body callee's kept set (`Callees::keep`, so `Summary`). `Snapshot`
  answers `AloneProgram` from both, records each byte range it reads in the database's recorder
  (`query::db::ByteReads`, which `Db::resume` takes, so a row's dependencies have one owner) and
  counts its work apart (`EngineExecutionControl::apart`). A question nothing gathered answers is no
  guess: the read is missed, counted as a defect, and the database thread reads that body itself. A
  body only the database thread decodes (no trusted profile) is read there at its gather, before any
  key past it is gathered. The lookups both readers
  make (`region_in`, `name_in`, `import_in`, code, frame saves) have one owner, `view.rs`.
- **`Db::suspend`, `Db::resume`, a dropped row.** `suspend` begins a row as asking would (its frame
  pushed, its key running), runs the gathering in the frame, sets the frame aside in the table,
  apart from the frames on the stack, and hands back a `Suspended` guard; `resume` consumes it and
  holds the pure part's value through the one policy `execute` holds an answer by (`Table::hold`),
  its dependencies the gathering's and the worker's byte ranges; a guard dropped unfinished abandons
  its row, nothing held. A row finished after the stop is not held (D689), and every row a batch
  left suspended is abandoned however it ends, its guard dropped (D763).
- **One worker protocol (D763).** Every worker read, a survey step, a table read and its probe, a
  listing and an alone read, ends in `Apart::run`: its stop caught, what it took kept, and a missed
  question (or the `Missed` test mode's refusal) handed back to the database thread.
- **A suspended row read early.** A gather can ask the row of a key whose read still runs (a
  printf-family callee's convention seal states its unstated callees by `callee_statement`; the
  pointer summary reads a held `CalleeReads`). At W = 1 that row is held by then, so `get`, `held`
  and `holds` call the batch's waker first (`Db::waking`): it waits for that key's worker result
  (`Results::take`) and resumes the row, which the read then reuses, as at W = 1. A read no waker
  finishes is a counted defect; a worker's defect met there unwinds to its batch
  (`isolation::Deferred`), not to the asker's boundary. None of the five cold cases woke a row
  (probed at W = 8 in queue order); the db and pool tests drive it.
- **The pool** (`pool.rs`). `Pool::breadth_first(roots, results, gather, run, finish)`: each key is
  gathered and finished on the database thread once, and the keys a finish names join the queue
  once each. At W = 1 there are no workers: each key is gathered, run and finished in queue order.
  On workers the database thread gathers the next queued key while fewer than W tasks run (so at
  most W walks are live) and finishes each key as its result arrives; a task's panic unwinds at its
  finish (`isolation::raise` keeps its location). It hosts the pool (`in_place_scope`) and is never
  a worker. Workers get the main thread's 8 MiB stack (`WORKER_STACK`), since an overflow aborts
  rather than refuses. The workers start with the first batch that has a task; where the system
  refuses them (`ulimit -v`, a thread limit) the batch runs on one thread and `threads_refused` says
  why, which r2s prints once.
- **Scheduling.** `Arity` prepares its closure before its condensation (`prepare_alone`), from the
  root over `callees`' edges, a held `Arity` row a leaf; the condensation then reads held rows. An
  edge is known only once its caller's skeleton is read. A sound frontier from the walks instead is
  the call graph's closure, far wider than the hand-on one (bodies read: vim 2,543 against 1,563,
  bash 975 against 711, pumasim 2,072 against 503, 0pack 174 against 58, over every `Arity` of the
  request), and 2 of vim's hand-on bodies (`0x4ae808`, `0x4ae830`) lie outside the survey's call
  edges. Finishing in queue order instead starved the workers: on vim's batch at W = 64 (9.0 s) the
  database thread spent 4.8 s gathering and 4.2 s waiting on the head with every queued key
  gathered, and 0 s with W tasks running. So the batch finishes as results arrive, and its gathers
  commute: a held query's computed and reused counts are each a function of the set of keys asked,
  and a row still suspended is finished first when read. The one effect that depended on order was
  `Walked`, which holds only its newest, so a gather reused the walk the previous one asked last
  (walked moved by 3 to 24 between runs); each gather now releases the newest walk first
  (`Db::drop_newest`), at every width. Five cold cases at W = 1, 4 and 64, three runs each, give
  one output and one set of counts per case; `census.py stats` at W = 1 and 64 holds it.
- **Counting apart.** A worker's meters are its own and join the request's on the database thread
  when its row is resumed, a sum, so no two threads count into one line. r2s's allocator counted frees in one shared
  word ("the engine frees on one thread"); each thread now counts its own and collects its own heap
  every 64 MiB (D338 per thread). The two took vim at W = 64 from 21.6 to 16.6 s.
- **Sleigh per worker.** A specification is thread-confined: `Sleigh` holds the symbol table and the
  address spaces by value (`SleighBase`) beside its decode state (`ContextCache`,
  `DisassemblyCache`, the parser contexts). Sharing the compiled tables needs `SleighBase` split, in
  the vendored Ghidra, into an immutable language every thread reads and a per-thread decoder, with
  an audit that decoding mutates neither (pattern expressions' reference counts, the spaces); not
  done here. A worker loaded its own on its first task (`EmbeddedMachine::profile`, until D716 and
  D719): on vim's closure 28 of 64 workers loaded, 0.145 s each (4.1 s of CPU, 0.2 s the longest).
  Which workers take a task is the scheduler's, so peak RSS at W = 64 is not a function of the input
  alone (D338 holds at W = 1 only): pumasim's cold case peaked at 1.49 GB in one run and 1.04 GB in
  the next. A batch of short tasks loses to the loads: the survey's first round of tables read ahead
  on the pool (a walk's snapshot of the round's returns, measured and not kept) took pumasim from
  29.3 to 29.4 s and 0pack `0x58e3d0` from 11.4 to 12.6 s, both at 3.3 GB, 856 of 1,365 reads on
  workers.
- **`anal.threads`** (r2s): `e anal.threads=W` and `R2S_THREADS`, every core up to 16 by default
  (OR3, D784). The engine's `OpenProgram` defaults to one worker, so a library user or a test asks
  for its pool.

Measured on the 64-core Linux host with the final code's release build (680bd1fc; the binary
built at fac5d720, whose code it is), one process at a time on a quiet host (load 2 to 4); base is
round 19 at cb3b5243. W = 64 twice (a / b); peak RSS is `time`'s maximum resident set:

| Case | base, W = 1 | final, W = 1 | final, W = 64 | RSS, W = 1 / W = 64 | gate at W = 64 |
|------|------------:|-------------:|--------------:|--------------------:|----------------|
| vim `afi; pdd @ 0x1d52a0` | 38.5 s | 39.3 s | 14.3 / 14.2 s | 250 MB / 1.81, 1.88 GB | ≤ 10 s: not met |
| bash `pdf @ 0x1e1d0` | 16.9 s | 17.6 s | 8.9 / 8.6 s | 172 MB / 1.65, 1.89 GB | < 13.9 s: met |
| pumasim `pdd @ 0x23fdf0` | 30.4 s | 30.3 s | 29.2 / 29.0 s | 369 MB / 0.94, 0.98 GB | < 27.6 s: not met |
| 0pack `pdd @ 0x62ecf0` | 15.8 s | 15.8 s | 16.2 / 16.2 s | 276 MB / 445, 402 MB | < 16.5 s: met |
| 0pack `pdd @ 0x58e3d0` | 11.2 s | 11.7 s | 11.8 / 11.9 s | 282 MB / 339, 340 MB | < 11.2 s: not met |

pumasim and 0pack gain nothing because their wall is the database thread's own: on pumasim (self
time per query at W = 64) the survey with its table reads 9.5 s, `walked` 5.9 s, `resolved` 2.2 s,
`site-fates` 2.2 s, `arity` 2.1 s, `analysed` 1.3 s and `register-effects` 1.2 s, about 25 s before
any alone read, which come in 84 closures of 6 bodies on average; 0pack `0x58e3d0`'s closures hold
4 bodies, one read of 1.94 s, beside a 4.8 s survey and a 1.9 s analysis of the root.

Instructions at W = 1 (callgrind, final against base): vim 175.27 to 176.31 G (+0.59%), bash
+0.58%, pumasim +0.20%, 0pack `0x62ecf0` +0.20% and `0x58e3d0` +0.12%, each printing the same
bytes under valgrind.

The five cases print the same bytes on the base, at W = 1 and at W = 64, with equal work counts at
W = 1, 4 and 64 over three runs each; so do the census corpus (39 binaries: base, W = 1 and W = 64
byte-identical), pumasim's 50-function session and a 150-function bash session. D588 at W = 1:
pumasim's session peaks at 449 MB, 1.22 times its cold case; bash's at 187 MB, 1.09 times. At
W = 64 pumasim's session peaks at 1.69 GB, 1.7 to 1.8 times its cold case, and fails: each worker
that takes a task loads its own specification (34 to 43 MB) and keeps it, so RSS at W = 64 is the
scheduler's, not the input's (D338 holds at W = 1 only). A per-batch collect of the workers' heaps
(`mi_collect` on every worker) was measured and not kept: vim 1.47 GB without it and 1.57 GB with
it, bash's session 1.76 and 1.82 GB, within the loads' run-to-run spread. SIGINT at W = 64 stops vim's cold `pdd` within 12 to
33 ms wherever it lands (2 to 12 s in), and the next `pdd` prints a fresh session's bytes.
`history_gate.py` moves 0 answers (its jobs now at one thread each: 1 min of system time against
38 min with every job on every core).

The counts that move against cb3b5243 (`census.py stats`, alike at W = 1 and W = 64, re-blessed):
`callee_reads.reused` and `arity.reused` rise because the discovery reads each closure body's row,
and each held `Arity` leaf, once before the condensation reads it again; `walked.computed` rises and
`walked.reused` falls by as much, the asks equal, because every gather releases the newest walk
(bash 2,052 to 2,063 computed, pumasim 8,134 to 8,148, 0pack 3,099 to 3,101 and 47 to 48, pumasim's
session 11,425 to 11,554, vim none against the breadth-first build). No computed preparation, frame,
seal or condensation count moves.

What the targets need beyond this. vim at W = 64 is the survey (3 s), its table reads (4.2 s, one
`later-tables` 1.5 s) and the closure batch (about 7 s), the batch now bound by the database
thread's gathering (4.8 s: each body's walk, and its callees' register effects and walks for their
kept sets). Those walks and register effects need a snapshot of the survey's returns oracle to run on
workers (the one D696 needs); short tasks and D588 at W = 64 need a specification that does not
cost a load per worker (`SleighBase` shared, above). pumasim and 0pack `0x58e3d0` need their serial
survey and resolution work on the pool; no alone-read schedule reaches their gates.

## D716 as built

- **The walk's lift is the capture's.** The walk decodes each instruction with
  `Disassembler::lift_instruction` on the machine's certifying view (`machine_of` now wraps the
  thread's trusted load as `shared_trusted_profile` does). An instruction's lift carries its session's
  `GenuineLiftAuthority` only where it was decoded in `DecodeContext::SPECIFICATION` and
  `PcodeDisassembly::context_committed` is false after its decode: it read the processor
  specification's own context and left it so for the next one. `WalkedBlock::join` makes a block of
  such a run under one session, unbroken, genuine. A block lift clears the cache at the block's
  start and decodes the same instructions in the same order, so by induction over the run (no
  commit before instruction k in either decode) it gives the same operations, spans and bytes.
  One premise is Sleigh's: the walk decodes a block's last instructions with the bytes the image
  holds past them, the block lift with zeros, and the two agree only where no constructor that a
  zero tail matches is more specific than the one the real tail matched. A test walks runs before
  five non-zero tails (two, `9b d9 38` and `9b db e3`, extend `fwait` into the run); the oracle
  below checks it on every capture.
  No x86 or AArch64 language file holds a `globalset`, so every block they walk is genuine; three of
  ARM's do: a Thumb `it` commits at its fall-through, and the instructions decoded under the
  carried condition bits are not.
- **One assembler.** `TrustedLiftedFunction::from_walk` takes, for each captured block, the
  walked block of the same address and bytes, genuine, one session's, decoded by exactly the
  profile `from_machine` selects for the capture, and runs what `lift_owned_function` runs after
  its decode (`assembled`: carriers restated, switch cases, the link-register call, the graph and
  layout checked). Where the walk does not hold the capture it hands the capture back
  (`Unwalked`), so nothing is cloned for a fallback. A debug build compares the walked lift with a
  block lift of the same capture and panics where one lifts and the other refuses, or where their
  blocks differ; it runs only on a thread already holding the specification (the database thread,
  which prepares every body at W = 1), so it loads none on a worker.
- **AArch64 is decoded again.** The engine walks AArch64 with AppleSilicon's decoder, and
  `from_machine` names v8A for every AArch64 capture. AppleSilicon admits the AMX encodings, which
  v8A refuses, so its lift is not v8A's: a Linux AArch64 body holding `0x00201001` rendered a
  `UserOperation(__amx_ldx)` gap where the base refuses the function. A walk's lift serves only a
  capture of its own profile, so every AArch64 capture is gathered on the database thread and
  decoded with v8A there, as the base decoded it, counted in `relifted`. Which specification is
  an AArch64 machine has two owners (`selection` for the walk, `from_tuple` for the capture); one
  owner moves output on AMX encodings and needs a ruling. Cost below.
- **One predicate.** `Walk::lifts_capture(target)` (every block genuine under the profile the
  target's capture tuple selects, `capture_profile`, the tuple `machine` states) decides both the
  gather (`AloneGather::Here` where it fails) and `trusted_lift`. A capture the walk said it held and
  did not is a defect, `unwalked`, held at 0 by `census.py stats` beside `defects`; it is then
  decoded again where a decoder is held. Otherwise a walk that is not the capture's is decoded
  again by `lift_owned_function` on the database thread and counted in `relifted`.
- **Workers hold no specification.** `TargetParts::target` gives a target with no decoder, and
  `NativeTarget::program_counter` travels with it. A worker's read that parsed a specification
  (`specification_loads_here` (history) moved) is handed back to the database thread as a counted defect,
  so the claim is tested at every width in every build (`a_worker_reads_its_walk_s_lift_and_decodes_nothing`
  fails at W = 4 with the oracle unguarded). The table and pad readers take the decoder as an
  argument, so no reader on a worker can default it. The per-worker load (0.145 s, 34–43 MB, D695)
  is gone, and so is a cost D695 did not name: a worker's lift carried its own load's architecture,
  so `construct` rebuilt the `r2ssa::Arch` tables for every worker preparation (`arch-tables`: 634
  on bash at W = 8, now 0). AArch64, decoded again with v8A, still rebuilds them on every
  preparation, as the base did.
- **Vendor.** libsla-sys passes `SleighDecoder::contextCommitted` through and libsla reads it after
  each p-code decode (vendor/README.md).
- **Cost.** A capture's lift is `O(bytes + ops)` copied off its walk, where it was a Sleigh decode
  of every instruction per capture, one to three captures per preparation. A walked block holds one
  authority and one span per instruction; at most W walks are live (D695), so the held lift is the
  walk's, never a second copy.

Measured on the 64-core host, release, base `552c4496` against the head after review in one
session, each case twice with base and head interleaved; load (1-minute average) 2 to 13 at W = 1,
3 to 10 at W = 64. Peak RSS is `time`'s maximum resident set; instructions are
`perf stat -e instructions:u` at W = 1. The 0pack rows at W = 1 are a second pass (load 5 to 10):
the first had a load-20 outlier.

| Case | W = 1, base / head | W = 64, base / head | RSS W = 1, base / head | RSS W = 64, base / head | instructions, W = 1 |
|------|-------------------:|--------------------:|-----------------------:|------------------------:|--------------------:|
| vim `afi; pdd @ 0x1d52a0` | 40.5, 41.3 / 39.9, 40.6 s | 13.6, 13.8 / 12.8, 12.8 s | 249 / 250 MB | 1.78, 1.66 GB / 506, 470 MB | 169.3 → 164.0 G (−3.2%) |
| bash `pdf @ 0x1e1d0` | 17.4, 17.7 / 17.9, 17.8 s | 8.4, 8.4 / 7.7, 7.8 s | 171 / 177 MB | 2.64, 1.38 GB / 384, 426 MB | 72.1 → 70.1 G (−2.8%) |
| pumasim `pdd @ 0x23fdf0` | 31.9, 31.7 / 31.2, 31.5 s | 29.3, 29.4 / 28.0, 27.9 s | 369 / 372 MB | 888, 953 / 429, 436 MB | 135.5 → 133.3 G (−1.6%) |
| 0pack `pdd @ 0x62ecf0` | 16.5, 17.4 / 16.8, 16.9 s | 16.3, 16.0 / 15.4, 15.5 s | 276 / 279 MB | 401, 446 / 292, 292 MB | 73.8 → 73.0 G (−1.1%) |
| 0pack `pdd @ 0x58e3d0` | 12.3, 14.5 / 12.2, 11.2 s | 11.6, 12.1 / 12.5, 11.5 s | 282 / 281 MB | 334, 337 / 299, 298 MB | 54.6 → 53.9 G (−1.3%) |

AArch64, decoded again on the database thread (ls-toybox `pdd @ 0x501c8`, `tar_main` (external), 859
captures decoded again at W = 1 and W = 64 alike, `defects` and `unwalked` 0, the base's bytes): 12.0 and 12.2 s against 12.1 and 12.1 s at W = 1, 11.6
and 12.3 s against 12.2 and 12.6 s at W = 64, peak RSS at W = 64 168 MB against 292 MB. Its serial
survey dominates there, so the pool's parallelism the base had on AArch64 bought nothing measurable.

The five cases print the base's bytes at W = 1 and W = 64; `census.py stats` at W = 1 and 64
moves no counter (new rows only: `unwalked` 0 everywhere, the libarm.so `aa` case); the census
corpus (39 binaries) is byte-identical at W = 1, at W = 64 and on a ci-profile build that runs the
strengthened oracle; `history_gate.py` moves 0 answers. SIGINT at W = 64 stops vim's cold `pdd`
within 7 to 37 ms 1 to 10 s in, and the next `pdd` prints a fresh session's bytes.

RSS at W = 64 approaches W = 1 without reaching it: up to W live preparations (0pack's alone reads
peak at 116 MB each, D691) and each worker's allocator heap remain. At W = 64 vim peaks at 1.9 to
2.0 times its W = 1 peak, bash 2.2 to 2.4, pumasim 1.2, 0pack 1.05 and 1.06. At W = 1 the head's
peak is within 7 MB of the base's (a walk keeps a span per instruction).

**Thumb.** An `it` commits context, and every later instruction of the run loses its authority
until the next reset, including later blocks a block lift would decode alike; such a body is
gathered on the database thread and decoded again per capture, where the base ran it on a worker.
Live but small: libarm.so `aa` decodes 13 captures again (0.45 s, the base's time), now a
`census.py stats` case. A block could stay genuine where the run's committed context provably
equals the initial one at its start; that needs the context read back from libsla and is not built.

## D718 measured: the decided body's second preparation is a second statement

D718 asked for a decided body prepared once, by knowing its closed decision before its first
preparation or by restating only the result premise. Both premises were measured, with a reverted
probe (each preparation's time and the hash of the `BuildKey` its first construction reads, at
W = 1, the five cases run at once), and neither holds.

- **The decision reads the body's own alone read.** `CallBoundary(Entry, Closed)` reads
  `CalleeReads(entry)` for `Supply::of`: whether a declaration states the result, the return kind,
  the result carriers (float, second, an undefined integer lane, the lane after the float) and
  whether every unproven cause is a handed-back input or no return, and `body_disputes`. It reads
  the callers' fates beside it. So no decision precedes the body's alone preparation.
- **The second preparation reads other callee statements.** A root's is resolved against its
  callees' resolved reads; a `closed_alone` whose arity moves states its settled callees by their
  alone reads with composed writes (D694). Its build differs from the alone read's:

| Case | preparations | bodies prepared twice | second preparations | `BuildKey` equal to the alone read's | differs in |
|------|-------------:|----------------------:|--------------------:|-------------------------------------:|------------|
| vim `afi; pdd @ 0x1d52a0` | 1,568 | 3 | 3 (0.03 s) | 1 (0.00 s) | areas 2, lane reads 1 |
| bash `pdf @ 0x1e1d0` | 824 | 73 | 73 (2.93 s) | 29 (0.29 s) | areas 41, reach 13, lane reads 1 |
| pumasim `pdd @ 0x23fdf0` | 686 | 93 | 93 (5.01 s) | 37 (0.53 s) | areas 36, reach 53, lane reads 1 |
| 0pack `pdd @ 0x62ecf0` | 76 | 15 | 15 (2.93 s) | 4 (0.10 s) | areas 9, reach 7, narrow results 3, lane reads 1 |
| 0pack `pdd @ 0x58e3d0` | 7 | 2 | 2 (2.57 s) | 1 (0.03 s) | areas, reach, lane reads |

  Kept sets and callee results never differ (the one call model, D693). Every expensive second
  preparation is a different statement of the callees, not the result premise restated: on
  `0x58e3d0` its own alone read (construct 1.11 s, seal 0.15 s, collect 0.57 s, derive 0.09 s at
  W = 1) exists only for the root's `Supply`, and the root is then prepared again against its
  resolved callees (1.9 s). D691's 205 `closed_alone` re-preparations on vim are gone since D694.
- **Rechecked after review.** Premise 1 holds in code: `BoundaryResult::decided` takes
  `Supply::of(open)`, the body's own open read (D317). Premise 2 was reproduced on the reviewed
  head with the same probe (each preparation's `BuildKey` hashes, applied and reverted): on
  `0x58e3d0` the root's first `BuildKey` differs from its alone read's in `areas`, `lane_reads`
  and `upward`, and on `0x62ecf0` the 0pack row above recurs (4 of 15 equal, premises aside).
- **The gate is unmet.** With D716, 0pack `0x58e3d0` takes 11.0 to 12.3 s at W = 1 over four
  runs against 11.2 s (base 11.8 to 14.5 s, load 6 to 13; on a quiet host earlier, 11.3 and 11.6
  against base 11.5 and 11.2 s); instructions 54.6 → 53.9 G. The resolved and rebuilt counts do not
  move: no work was removed, only the relift's share.

Options considered (OR21 chose 3, below):

1. Re-scope D718 to the restatable class: a second preparation whose build key equals the alone
   read's keeps its build, about 0.5 s per case at most, and needs the alone construction held until
   its resolution asks it, which is D611's RSS question.
2. Read the supply from the body's resolved open read: a semantic change the census would judge,
   outside D573's "never different" unless every move is proven.
3. An interface-grade open read for a root's supply: construct and seal, no collect or derive,
   about 0.66 s on `0x58e3d0`, the only route found to its gate. It holds only where `finish` would
   not seal again (no declaration, no folded literal, no member call), so it is conditional and a
   second computation of the alone interface beside `CalleeReads`.

**As built under ruling OR21 (option 3, root only).** A root's alone read exists for its own
`CallBoundary` supply and its own `Arity` row (A1, D730), neither of which reads facts. Both now
ask `AloneInterface`: the held `CalleeReads` row where one is held, else `native::interface_read`,
which stops at the first seal where `finish` takes it as the answer (open, undeclared, no folded
literal) and r2ssa's `TrustedSeal::boundary_without_facts` states that collecting moves nothing it
states (`seal_body_proven_interface` moves a declared result and a body-proven format, so either
refuses it). Elsewhere it collects and deposits the `CalleeReads` row. So only a body nothing has
yet read in full is read for its interface, which on the counted cases is exactly the root: no
callee is constructed twice, and a body read later as a callee is read in full, as before.
`TrustedSeal::collect` asserts the equality in debug builds. Release, qemu instructions at W = 1
against 9c91adf8: 0pack `0x58e3d0` 56.72 to 53.06 G (master 57.56 G; its gate, W = 1 wall,
10.4 and 11.0 s against master's 11.3 and 11.5 s, interleaved), pumasim
`0x23fdf0` 139.17 to 136.87 G, 0pack `0x62ecf0` 76.59 to 76.17 G, bash `pdf @ 0x1e1d0` 74.63 to
74.33 G; the `aa` cases and vim within 0.02%. Output, census and equivalence (828 of 828)
unchanged; `census.py stats` moves one alone read and one frame per cold root.

## D696 and D717 as built

- **Rounds** (`discovery.rs`). The survey's fixpoint runs in rounds. A round's steps are every
  pending first walk and every walk held at a call to a callee that joined since, resumed past each
  such callee in ascending order (`Step`, `Stepped`); all read one `Oracle`, an earlier run's answer
  or a declaration, else whether the callee was in `returning` when the round began. Results merge
  in address order, every walk back before any transfer is absorbed; a tail caller of a joined
  callee joins in the merge, a walk held at its call is resumed next round. `ComesBack`'s own
  fixpoint (`discovery::returns`) runs the same rounds on the database thread.
- **The rounds reach the serial least fixpoint.** The returns only grow: a body joins only when a
  walk under returns no larger than the least fixpoint's reaches a return (or a tail callee joins,
  or it cannot be walked), so every round stays below the least fixpoint. A walk is a closure over
  decoded instructions in which a call continues past it iff its callee returns, so a walk under
  fewer returns is a prefix of the walk under more, and resuming at a held call's fallthrough adds
  exactly what a walk told that callee from the start reaches. Each callee that joins has its
  waiters resumed the round after (`tell`; a waiter added later is told at its `wait`), and the
  rounds end only when nothing is pending or held at a returning callee: a fixpoint, so the least.
  What a step returns reads its walk and the round's oracle only, and a resumed or dispatched trace
  decodes from a fresh decoder context (`Trace::open`, `Trace::dispatch`: whether a specification's
  context continues depends on what that thread decoded last), so no result reads the thread or W.
  The facts not monotone in the returns keep their readers serial and at the points they were: the
  dispatch round's walk through the arms (live returns, address order), the hand-on and halt reads
  at a still fixpoint, and the first-wins `ComesBack` deposits at the same still fixpoints. The
  proof covers the believed set and the returns only. Three facts are decided by the order offers
  and walks arrive in, which is now round then address (fixed, the same at every W) and was base's
  worklist order: a body's instruction set where two callers offer it in different sets, which
  instructions the `BODY_INSTRUCTIONS` budget stops after, and an overlap's winner. They are
  accepted divergences from base, not proven equal (ruling needed): no ARM ELF of the corpus offers
  any address in both sets (12 files, `aa; afl`, counted by instrumenting `offer`), so no gate case
  can exercise the first, and the 408-file corpus moves none.
- **Workers.** `Walking::pooled` (the survey's walker) builds `snapshot::Walks`: stated starts,
  halting stubs, the link register, the convention rulings (`Rulings`, now `CalleeConvention`'s one
  owner inside `Machines`) and models, the primary target's parts and the profiles a worker loads
  its decoders from. A worker's `Snapshot` answers `body::Program` from them; the slot questions
  (`return_through_in`, `halts_on_through_in`, `yields_through_in`) and `site_convention_in` have one
  owner each, which the view calls too; `declared_return` takes the rows and an `AloneProgram`.
- **Spread** (`Pool::spread`, after review). A worker's first task pays its specification load,
  about 0.13 s: the work of about 512 walks or resumes (0.2 to 0.3 ms each), 52 first table reads
  (2.5 ms on ls, 2 to 4 ms on vim, pumasim, 0pack) or 160 listings (0.8 ms). A batch spreads over
  cold workers only where it fills `MARGIN` = 4 of them with a load's work each (its wall, a load
  beside its share, is then at most half its serial work), or over workers an earlier batch warmed
  at an eighth of that each; at most W and `DECODERS` = 16, where the survey's wall stops falling
  (vim `afl` 3.6 s at W = 8, 3.4 at 16, 3.5 at 64). Below two it reads on the database thread, as
  at W = 1. Every task of a spread batch runs on the first `spread` workers
  (`Results::on_first`: those workers pull from one queue, the rest return at once), so the
  workers that ever decode for the survey and the index are among the first `spread` (16 at most;
  which of them takes a task is the schedule's); preparations (D695) still take any worker. A batch
  asked while such a batch is live runs on the database thread, since its workers serve only it. First built, a batch split at break-even
  over any worker rayon woke and each later table read was its own task: ls-focal `aa; afl` at
  W = 64 took 0.82 s and 454 MB against 0.50 s and 93 MB at W = 1, pumasim's `afl` 2.9 GB.
- **Loads.** A worker's Sleigh load allocates through glibc, whose thread arena grows by `M_TOP_PAD`
  (128 KiB) per `mprotect` under the address space's write lock: 64 workers loading at once took
  1.73 s each, 104.7 s of thread time. r2s sets 64 MiB (`allocator.rs`): 0.34 s each, 14.4 s in all;
  untouched pad is not resident (vim `afl` at W = 64 2,905 MB before, 2,930 MB after). r2s sets it
  only when the session asks for more than one worker (`allocator::workers`), a process-wide tuning
  (ruling needed, D26). The review's W = 1 RSS rise (+2 to 3%) was not the pad: with it unset at
  W = 1 pumasim still peaked at 372 MB against 365; the survey's second copy of its answers and its
  W = 1 snapshot were (368 MB without them, `1a9576d1`).
- **Table reads ahead** (`ahead.rs`). Before each dispatch round each body's first round
  (`DispatchTables`) is suspended in its row's frame, read on a worker against the survey's answers
  just deposited, and held (`Db::resume_asking`) only where every `ComesBack` answer and convention
  it took equals the held row, asked again in the row's frame, which makes them its dependencies
  (`Checks::same`). A first read that leaves later rounds open queues a probe: a clone of the body's
  walk followed through the first round's arms against the round's returns; where it reaches a
  dispatch that round did not see, `LaterTables` is read the same way, on the batch's workers (a
  known later read is counted in the batch's spread). The probe asks a subset of
  what the round asks, since the round follows the arms against returns that only grow. Every other
  row (a miss, an answer the database holds otherwise, a body only this thread decodes) is left to
  the serial loop, which reads them in address order as before; held rows count their seals once.
- **The reference index** (`lines.rs`, D717). `ReferenceIndex` is one held row: the database thread
  gathers in its frame what `listed_walk` asks of each walked body (target, the tables its walk
  held, its `SupervisorHalts` row where the survey's walk entered the supervisor), a worker relifts
  and lists the body with its own decoder against the survey's final answers (`Survey::returns`),
  and `pointer_use` answers only where the callee's convention places no argument in a held register
  (as the view does before it asks a summary). A listing's machine is a `Decoder` view (decoder,
  architecture, shared tables; `Decoders::at` returns one). Each listing is checked and its byte
  ranges recorded in address order; every other body, and every body of a program that enters calls
  through its mode map (Thumb), is listed on the database thread in address order, as before. On
  0pack 233 of 8,699 bodies list there (0.81 s). vim's cold `afi; pdd` does not build the index at
  this base (the closed world refuses at `0x7abaa`, "code no body holds", before asking it), so D717
  moves 0pack `ax` and `axt`, not vim. The ROADMAP gate ("never relifting", "vim cold wall falls")
  is not met: a worker relifts each body (`listed_walk`), and reusing the walk's lines needs D716's
  lift; vim's 5.9 s index is built by `ax` (15.3 to 15.6 s at W = 1, `afl` 7.1 to 7.7 s), graded
  below.

Measured on the 64-core Linux host, release, base `552c4496` built in the same session, the head
`c8f392ff`, each case twice with base and head interleaved; W = 64 at load 2.5 to 4.7, W = 1 beside
another agent's test runs (load 6 to 11). Peak RSS is `time`'s maximum resident set. Every run
printed base's bytes:

| Case | base, W = 1 | head, W = 1 | base, W = 64 | head, W = 64 | RSS W = 1, base / head | RSS W = 64, base / head | gate at W = 64 |
|------|------------:|------------:|-------------:|-------------:|-----------------------:|------------------------:|----------------|
| vim `afi; pdd @ 0x1d52a0` | 43.0 / 42.5 s | 42.4 / 41.3 s | 13.9 / 14.2 s | 9.9 / 9.8 s | 245 / 242 MB | 1.65–2.22 / 1.86–1.92 GB | ≤ 10 s: met |
| bash `pdf @ 0x1e1d0` | 17.3 / 16.9 s | 17.3 / 17.4 s | 8.7 / 9.5 s | 7.9 / 7.9 s | 165 / 170 MB | 2.87–2.97 / 1.69–1.78 GB | |
| pumasim `pdd @ 0x23fdf0` | 31.8 / 32.6 s | 32.2 / 31.4 s | 29.9 / 30.2 s | 24.4 / 23.3 s | 362 / 363 MB | 0.92 / 2.52–2.74 GB | < 27.6 s: met |
| 0pack `pdd @ 0x62ecf0` | 16.4 / 16.3 s | 16.0 / 15.9 s | 16.4 / 16.4 s | 13.4 / 13.3 s | 265 / 276 MB | 0.39 / 1.25–1.43 GB | |
| 0pack `pdd @ 0x58e3d0` | 11.7 / 11.4 s | 12.0 / 11.3 s | 11.7 / 11.4 s | 9.0 / 8.7 s | 277 / 275 MB | 0.33 / 1.39–1.48 GB | < 11.2 s: met |

The survey alone (`afl`) at W = 64: vim 6.95 to 3.76 s, pumasim 10.19 to 4.26 s, 0pack 6.03 to
3.26 s; at W = 1 7.20 to 6.92, 10.38 to 10.17, 6.01 to 5.81 s. `ax` at W = 64: 0pack 13.25 to
5.49 s, bash 3.70 to 2.18 s. `aa; afl` and `ax` over the 408 ELF corpus files are byte-identical to
base at W = 1 and W = 64 (stdout, stderr, status), and `axt` at 15 addresses of bash, 0pack and ls;
the census (39 binaries) is byte-identical at W = 1 and W = 64; `census.py stats` moves no counter
at either width; `history_gate.py` moves 0 answers. SIGINT at W = 64 stops vim's cold request
within 7 to 72 ms wherever it lands (0.5 to 9 s in; base 8 to 68 ms), the process exits within
0.23 s (the workers' specifications are unmapped), and the next `pdd` in the session prints a fresh
session's bytes. Instructions at W = 1 are not counted here (`perf` is barred on the host); CI's
count job grades them.

What remains. vim's W = 64 wall is now the closure batch's gathering (each body's walk and its
callees' register effects, about 4.8 s on the database thread) beside the survey's 1.5 s
`later-tables` read; the gathering's walks need the same snapshot on the pool (D716's lift, or a
batch of `Walked` rows). Hand-on reads (0.5 to 0.9 s on pumasim and 0pack) and pad walks (0.3 s)
stay serial. RSS at W = 64 is the workers' specifications: each worker that takes a run loads one
(35 to 43 MB), so the cases whose survey now spreads (pumasim, 0pack) peak at 1.2 to 2.7 GB against
base's 0.3 to 0.9 GB, past CI's 1.1 budget, while bash falls from 2.9 to 1.7 GB. D716's "workers
hold no Sleigh specification" now meets survey walks that decode on workers: they need a shared
immutable `SleighBase` (above) or their walks back on one thread.

### D696 and D717 after review

- **Workers.** Decoding batches (survey rounds, table reads ahead, index listings) run on the first
  `spread` workers only, under the spread rule above; a round's steps, the fallbacks among them,
  join the survey in address order once the batch is back; a worker step whose snapshot missed a
  question is retaken here from a copy of the step (every worker path now maps a miss to the
  database thread); a worker walk records unwinds as its walker does. `Apart` (a hidden pool
  setting) sends every batch to workers and can refuse every load or read: the pool tests hold
  W = 4 to W = 1's bytes and counts with each worker row taken, refused or missed.
- **One owner.** The survey no longer keeps a second copy of the answers it deposits for
  `ComesBack`; the index reads each walked body's held answer when it lists on workers. No walker
  snapshot is built at W = 1.

Measured on the 64-core host, release, base `552c4496` (source checked file by file) and the head
at `7124c1f1`, interleaved, twice each (a / b); load 1 to 3 except the first W = 64 vim and bash
runs (7 to 10). Every run printed base's bytes and base's `R2S_STATS` counts:

| Case | base, W = 1 | head, W = 1 | base, W = 64 | head, W = 64 | RSS W = 1, base / head | RSS W = 64, base / head |
|------|------------:|------------:|-------------:|-------------:|-----------------------:|------------------------:|
| vim `afi; pdd @ 0x1d52a0` | 39.1 / 40.6 s | 40.4 / 40.6 s | 14.3 / 14.7 s | 10.3 / 10.2 s | 248 / 255 MB | 1.66–2.00 / 1.79–2.25 GB |
| bash `pdf @ 0x1e1d0` | 17.2 / 17.8 s | 17.7 / 17.6 s | 9.0 / 9.5 s | 8.8 / 8.7 s | 170 / 174–175 MB | 1.70–2.09 / 1.42–1.43 GB |
| pumasim `pdd @ 0x23fdf0` | 31.4 / 31.4 s | 32.1 / 30.8 s | 30.5 / 30.5 s | 24.6 / 24.1 s | 365 / 374–378 MB | 0.92–0.95 / 1.09 GB |
| 0pack `pdd @ 0x62ecf0` | 16.5 / 16.4 s | 16.5 / 16.3 s | 16.9 / 16.8 s | 13.7 / 13.6 s | 275 / 281 MB | 0.40 / 1.02–1.03 GB |
| 0pack `pdd @ 0x58e3d0` | 11.3 / 11.6 s | 11.6 / 11.5 s | 11.4 / 12.0 s | 9.1 / 9.0 s | 280 / 282 MB | 0.33 / 1.02–1.03 GB |
| vim `ax` | 15.6 / 15.3 s | 15.3 / 15.3 s | 16.0 / 15.8 s | 9.0 / 8.7 s | 209 / 204 MB | 0.21 / 0.98–0.99 GB |
| 0pack `ax` | 13.7 / 14.0 s | 13.7 / 13.5 s | 13.5 / 13.6 s | 5.9 / 6.1 s | 169–171 / 174–181 MB | 0.17 / 1.09 GB |
| ls-focal `aa; afl` | 0.58 / 0.58 s | 0.50 / 0.54 s | 0.53 / 0.52 s | 0.48 / 0.54 s | 93 / 94–95 MB | 93 / 95 MB |
| vim `afl` | 7.1 / 7.7 s | 7.0 / 7.2 s | 7.3 / 7.3 s | 3.5 / 3.4 s | 205 / 204 MB | 205 / 660–675 MB |
| pumasim `afl` | 10.3 / 10.6 s | 10.3 / 10.2 s | 10.1 / 10.4 s | 4.5 / 4.6 s | 226 / 218 MB | 226 / 937–943 MB |

rust_full, pigz and freebsd-ls `aa; afl` at W = 64 sit within 0.04 s and 3 MB of base. The
listing's held answers (`1a9576d1`) take pumasim's W = 1 peak to 367–369 MB and 0pack `ax` at
W = 64 to 6.0–6.2 s. `aa; afl` and `ax` over the 408 ELF files print base's stdout, stderr and
status at W = 1 and 64; the census (39 binaries) is byte-identical to base at W = 1 and 64;
`census.py stats` moves no counter at either W (ls-focal's new rows blessed); `history_gate.py`
moves 0 answers of 15 functions. The final head (`Results::on_first`) prints the same corpus
and census bytes at W = 1 and 64; at W = 64 (load 3 to 4.5) ls-focal 0.56 s, vim `afl` 3.65 s,
0pack `ax` 5.9 s, and the five cold cases against base vim 14.5 to 10.5 s, bash 9.3 to 8.9 s,
pumasim 32.1 to 24.9 s, 0pack `0x62ecf0` 17.4 to 13.9 s and `0x58e3d0` 12.4 to 9.0 s. SIGINT at
W = 64 stops vim's cold request within 16 to 98 ms, 0.5 to 7 s in (survey and closure), and the
next request prints a fresh session's bytes.

Gates. pumasim (< 27.6 s) and 0pack `0x58e3d0` (< 11.2 s) are met at W = 64; vim's ≤ 10 s is not
in this session (10.2 to 10.3 s, base 14.3 to 14.7 s against 13.9 to 14.2 s when first built). D717's
gate is not met: no vim cold request builds the index, the workers relift each body (reuse waits on
D716), and its gain is `ax`'s (vim 15.8 to 8.7 s, 0pack 13.6 to 6.0 s at W = 64). RSS at W = 64 is
up to 16 specifications (35 to 43 MB each) beside the preparations': pumasim 1.09 GB and 0pack
1.03 GB against base's 0.92 and 0.33, past CI's `--rss-budget 1.1`; `DECODERS` = 8 would take about
0.3 GB off for about 0.6 s of pumasim's survey. Rulings needed: that RSS against D338/OR2 and
D716's "workers hold no specification" (or a shared `SleighBase`); the glibc pad (D26); the three
order-decided discovery facts above; D717 graded on `ax`.

**With D716 (merged).** A preparation's worker holds no decoder (`TargetParts::target`), and
`run_alone` hands back a read that parsed a specification; the decoding batches load the walk's
specification, certifying (`Apart::load`, `TargetParts::with`), on their first `spread` workers, so
a worker's table seal reads its walk's lift and `relifted` is the same at every W (an AArch64 seal
decoded again there still loads v8A). A shared immutable `SleighBase` is the follow-up.

## D719 as built

- **A decode writes only its decoder** (vendored Ghidra, `sleigh.hh`, `sleigh.cc`). `SleighDecoder`
  holds the loader, the context database and its `ContextCache`, the `DisassemblyCache` of parses,
  the `PcodeCacher`, `contextcommitted` and `contexttargets`, and decodes (`obtainContext`,
  `resolve`, `resolveHandles`, `oneInstruction`, `printAssembly`, `instructionLength`) reading the
  specification through a `const Sleigh *`. A `Sleigh` keeps one for its own `Translate` methods,
  so Ghidra's callers are unchanged. `ParserContext` and `DisassemblyCache` name their decoder, so
  `inst_next2` decodes in the thread's own context (no vendored language uses it).
  `TripleSymbol::resolve` and its four overrides are `const`; their bodies only read.
- **What a decode reads is never written**, field by field (`SleighProxy` is the bridge's `Sleigh`):

| Owner | Fields | Written | During a decode |
|---|---|---|---|
| `AddrSpaceManager` | `baselist`, `name2Space`, `shortcut2Space`, the eight space pointers | `insertSpace`, at load | read |
| `AddrSpaceManager` | `resolvelist`, `nohighptr`; `joinallocate`, `splitset`, `splitlist` (`mutable`) | decompiler setup; `findAddJoin` | never: no Sleigh, pattern, template, context or bridge path calls either |
| `Translate` | `target_isbigendian`, `unique_base`, `alignment`; `floatformats` | `decode`, at load; decompiler | read; never |
| `SleighBase` | `root`, `symtab` (its `curscope` set once by `decode`), `maxdelayslotbytes`, `unique_allocatemask`, `numSections`, `userop`, `varnode_xref`, `contextsymbols`; `indexer` | `decode` and `buildXrefs`, at load | read; never |
| `Sleigh`, `SleighProxy` | `own_decoder` and its `loader` and `context` | registration and the processor spec, at load | never once built: Rust reaches only the getters and `new_decoder`, and `SleighProxy`'s four `Translate` decode methods throw |
| symbols, constructors, decision trees, patterns, expressions, templates | every field, the expressions' `refcount` | `decode` (`layClaim`), destruction | read, through `const` methods only |
| `Constructor::inerror`, `PatternEquation::resultpattern` (`mutable`) | | the spec compiler (`setError`, `genPattern`) | never: a loaded `.sla` builds no `pateq` |
| `AddrSpace` | every field, `refcount` | `insertSpace`, `~AddrSpaceManager` | read |
| the processor spec's `DocumentStorage` | `doclist`, `tagmap`, the elements | `parseDocument` under `parseDocumentMutex`, at load | read by each decoder's construction and committed reset (`getTag`, `XmlDecode` over `const Element`) |
| each decoder | `ContextInternal`, `ContextCache` (its `mutable` window), `DisassemblyCache`, each `ParserContext` (`mutable n2addr`), `PcodeCacher`, the commit record, `RustLoadImageProxy::inner` | its own thread | written |

  The decode path holds no `const_cast` (external). Process globals, from `nm` of every libsla object: the
  element and attribute ids (static initialisation), their lookup maps and lists (filled once under
  libsla's `Once`, then read), `uintbmasks` and `opcode_name` (read only), the spec compiler's and
  p-code parser's scanner state (never reached by a decode) and the XML parser's (behind
  `parseDocumentMutex`, at load); the only function-local statics are that mutex and
  `marshal.cc`'s registration lists.
- **By type.** libsla's `GhidraSpecification` is `Send + Sync`: `&self` reaches the getters above
  and `new_decoder`, which reads `contextsymbols`, the constant space, the delay-slot sizes and the
  processor spec. `GhidraSleigh` is one decoder, neither `Send` nor `Sync`, holding the `Arc` that
  keeps its specification alive (declared after the decoder, so dropped after it) and decoding
  through `&mut self`. r2sleigh-lift loads each trusted profile once per process
  (`SPECIFICATIONS`, one lock per profile: a `LoadedSpecification` with its derived tables, `ArchSpec`
  and authority) and keeps one `ThreadDecoder` per thread and profile (`DECODERS`). A decoder costs
  47 to 73 µs and about 35 KB resident when made, against a 76 to 105 ms parse and 34 MB (x86-64,
  release; 400 decoders of one specification took 14 MB).
- **What else moves.** (1) One load is one session: every thread's lifts of a profile carry one
  `GenuineLiftAuthority`, so a capture whose walked blocks were decoded on different threads is one
  session's in `walked_lifts`; it is one specification. `from_trusted_profile` still mints its own.
  (2) Address-space ids, the spaces' addresses, are equal on every thread. (3) The worker guard
  counts decodes (`decodes_here`) where it counted loads, and the debug oracle runs, uncounted,
  where the thread holds a decoder (`holds_decoder_here`) where it held a load: with the oracle
  counted, `a_worker_reads_its_walk_s_lift_and_decodes_nothing` fails at W = 4.
- **Determinism.** A decode reads the specification, the bytes, the address and its decoder's
  context; a decoder continues only its own last decode (the stamps are process-unique) and resets
  at every public boundary, so no output reads the thread or the order.
  `crates/r2sleigh-lift/tests/shared_specification.rs` and the ThreadSanitizer gate: see "D719
  after review".
- **Left as it was.** The decoding batches' schedule (`Pool::spread`, `MARGIN`, `WARM`,
  `DECODERS`, `STEPS_PER_WORKER` (history), `READS_PER_WORKER` (history), `BODIES_PER_WORKER` (history)) was sized for D696's
  0.13 s load and is kept: retuning it for a 60 µs decoder is its own measured change. AArch64
  captures are still decoded again with v8A on the database thread (D716), now through that
  thread's decoder of the one v8A load; a preparation worker could make its own v8A decoder, but
  where captures decode is D716's and OR20's. The glibc pad (`allocator::workers`) lost its premise
  and stays for D26's ruling: without it (head, W = 64, three runs each) RSS moved within ±20 MB and
  wall within the spread on six of eight cases; vim and bash averaged 0.3 s slower (10.3 against
  10.0 s, 8.5 against 8.2 s).

Measured on the 64-core host (a VMware guest), release, base `00cf00fc` against the head
`204479b6`, base and head interleaved; peak RSS is `wait4`'s; every run printed base's bytes. The
first pass's vim, bash and pumasim rows overlapped a stray filesystem scan, so theirs are a second
pass on the quiet host (pumasim's first W = 64 run of each build, 24.2 and 24.3 s, is left out as a
cold start, and one head vim run at W = 1, 43.9 s at a load of 5):

| Case | W = 64, base / head | RSS W = 64, base / head | W = 1, base / head | RSS W = 1, base / head | head RSS, W = 64 / W = 1 |
|------|--------------------:|------------------------:|-------------------:|-----------------------:|-------------------------:|
| vim `afi; pdd @ 0x1d52a0` | 9.54, 9.55, 10.37 / 9.12, 9.34, 9.38 s | 805–874 / 435–522 MB | 36.8–38.6 / 37.3–38.8 s | 245 / 245 MB | 1.78–2.13 |
| bash `pdf @ 0x1e1d0` | 8.05, 8.15, 8.17 / 8.06, 8.20, 8.75 s | 356–405 / 365–410 MB | 16.7, 17.0 / 16.8, 17.0 s | 174 / 176 MB | 2.07–2.33 |
| pumasim `pdd @ 0x23fdf0` | 21.93, 22.21, 22.23 / 21.67, 21.68, 21.91 s | 1,052–1,079 / 430–449 MB | 29.2, 29.2 / 29.3, 29.4 s | 363 / 367 MB | 1.17–1.22 |
| 0pack `pdd @ 0x62ecf0` | 12.44, 14.27 / 12.25, 13.40 s | 973, 980 / 371, 381 MB | 16.6, 16.7 / 16.9, 17.3 s | 280 / 277 MB | 1.34–1.38 |
| 0pack `pdd @ 0x58e3d0` | 8.97, 9.16 / 8.58, 9.06 s | 1,001, 1,011 / 382, 392 MB | 11.7, 12.2 / 11.8, 12.0 s | 278 / 281 MB | 1.36–1.42 |
| 0pack `ax` | 5.66, 5.67 / 4.99, 5.45 s | 1,066, 1,072 / 484, 493 MB | 14.0, 14.1 / 14.3, 14.4 s | 187 / 176 MB | 2.75–2.80 |

The survey alone (pumasim `afl`, W = 64, four runs): 4.18 to 4.52 s against 3.65 to 4.06 s, 906 to
931 MB against 306 to 325 MB, 19.7 to 20.1 s of user time against 13.7 to 14.4 s (the 16 loads).
Instructions at W = 1 (callgrind, 0pack `pdd @ 0x58e3d0`, the same bytes): 56,115,934,120 against
56,122,010,877 (+0.011%: each decoder's construction).

What W = 64 still holds, by component (head, one run each; `/proc/PID/smaps` sampled every 50 ms,
the largest sample; the live Rust heap is an `alloc-count` build's heap peak, whose shared counters
ran it 1.2 to 5 times slower at W = 64, so its concurrency, and that column, only approximate the
release run's):

| Case | peak RSS, W = 1 / 64 | file-backed | stacks at W = 64 | glibc's `[heap]`: the specification | anonymous (mimalloc's Rust heap), W = 1 / 64 | live Rust heap at its peak, W = 1 / 64 |
|------|---------------------:|------------:|-----------------:|--------------------------------------:|----------------------:|-----------------------------------:|
| vim `afi; pdd @ 0x1d52a0` | 245 / 475 MB | 24 MB | 4 MB | 33 MB | 183 / 415 MB | 130 / 164 MB |
| bash `pdf @ 0x1e1d0` | 177 / 388 MB | 23 MB | 4 MB | 33 MB | 120 / 332 MB | 66 / 90 MB |
| pumasim `pdd @ 0x23fdf0` | 367 / 442 MB | 31 MB | 3 MB | 33 MB | 298 / 381 MB | 242 / 243 MB |
| 0pack `pdd @ 0x62ecf0` | 277 / 374 MB | 29 MB | 2 MB | 33 MB | 210 / 316 MB | 177 / 178 MB |
| 0pack `pdd @ 0x58e3d0` | 281 / 400 MB | 31 MB | 2 MB | 33 MB | 207 / 340 MB | 173 / 174 MB |
| 0pack `ax` | 175 / 486 MB | 28 MB | 2 MB | 33 MB | 103 / 424 MB | 69 / 223 MB |

The specification is the 33 MB of glibc's main heap at both widths, where base held one more load
per decoding worker at W = 64 (vim 330 MB more, pumasim and 0pack 580 to 630 MB). What W = 64 adds
is the Rust heap: live data of work in flight (vim 34 MB, bash 23 MB, 0pack `ax` 154 MB, the
index's listings held until they merge in address order; none on pumasim and 0pack `pdd`, whose
peak is a serial phase), and memory mimalloc's 65 thread heaps hold without it being live: bytes
each thread frees and purges only every 64 MiB it has freed (D338; purging every 16 MiB takes bash
from 364 to 345 MB at W = 64, every 4 MiB to 315 MB, at 8.15 and 8.34 s, and every MiB does not
finish in 300 s), partly filled pages per thread and size class (0pack `0x58e3d0`: mimalloc's pages
peak at 1.2 K at W = 1 and 1.9 K at W = 64), and blocks freed by another thread than their heap's,
which return when that thread next allocates or collects. Stacks take 2 to 4 MB; the decoders, about
35 KB each when made, a few MB over 64 threads, below the sampler's resolution. So the gate's
1.3 times is met on pumasim (1.17 to 1.22) and not met on 0pack `pdd` (1.34 to 1.42), vim, bash and
0pack `ax` (1.8 to 2.8). None of the excess is a specification: it is the Rust heap's retention
(D26, D338) and work in flight, the index's held listings on `ax` (D717); the row's gate stays open
on those cases.

Wall at W = 64 is not worse than base's in the same session on any case: vim, pumasim and 0pack
`ax` are faster (decoding workers no longer pay a 0.13 s load, 5 to 6 s of CPU on pumasim), bash
and 0pack `pdd` within the run-to-run spread. The census (39 binaries) is byte-identical between
base and head at W = 1 and at W = 64, and between W = 1 and W = 64 on each; `census.py stats
--threads 1 --threads 64` moves no counter in the 15 timed cases; `history_gate.py` moves 0 answers
of 15 functions.

### D719 after review

- **The shared specification cannot decode.** `SleighProxy` overrides the four `Translate` methods
  that would decode through the `Sleigh`'s own decoder (`instructionLength`, `oneInstruction`,
  `printAssembly`, `allowContextSet`) to throw, so a `const Translate *` to a shared one cannot
  write it; Rust already reaches only its getters (`UniquePtr` in an `Arc`). `new_decoder` is an
  `unsafe` bridge function: the decoder borrows the specification and its processor spec, which
  `GhidraSleigh` keeps in the `Arc` it drops after the decoder.
- **`inst_next2`** decodes through the asking decoder (`ParserContext` names it). No vendored
  language uses it, so `tests/next_instruction_pair.rs` compiles one that does with the vendored
  compiler and decodes it on two threads; decoding the pair through the shared `Sleigh` fails it.
- **One lock per profile.** `SPECIFICATIONS` is a cell per embedded profile (`profile as usize`),
  so a 76 to 105 ms parse blocks only its own profile's first users.
- **The worker guard counts decodes** (`decodes_here`, every P-code and native decode), not
  decoders made: a worker already holding a decoder decoded unseen. The debug oracle in `from_walk`
  is uncounted; counted, `a_worker_reads_its_walk_s_lift_and_decodes_nothing` fails at W = 4.
- **A session is one load.** `same_session` holds for parts decoded by different threads' decoders,
  which is sound because an attested lift decodes in the processor spec's context and every public
  boundary resets it. `blocks_walked_on_two_threads_are_one_thread_s_walk` walks a Thumb function's
  blocks on two threads, one decoder having committed an `it` at the same address first; without
  the boundary reset it fails.
- **The stress test** (`tests/shared_specification.rs`) covers x86-64, Thumb, AArch64 v8A and
  AppleSilicon, and MIPS32 BE with a `b; addiu` delay slot (32-byte windows: a branch reads 16 bytes
  past its slot). The reference is an independent load per profile on its own thread; the 64
  threads, each in its own order and profile rotation, race the first shared load of each profile,
  and the test asserts exactly one shared parse per profile and one decoder per thread and profile.
  It passes in debug and release.
- **ThreadSanitizer gate**, std instrumented so the locks' happens-before is seen:

  ```bash
  CC=clang CXX=clang++ RUSTFLAGS=-Zsanitizer=thread CARGO_TARGET_DIR=<scratch> \
    cargo +nightly test -Zbuild-std --target x86_64-unknown-linux-gnu -p r2sleigh-lift \
    --all-features --test shared_specification --test next_instruction_pair
  ```

  On nightly 1.98.0 (2026-06-17, with `rust-src`; `libsla.a` references `__tsan_read8` (external)), with the
  first loads racing through `SPECIFICATIONS`: no report, both tests pass. A write to the shared
  `SleighProxy` planted in `DecoderProxy::disassemblePcode` is reported 6 times. This replaces the
  `-Cunsafe-allow-abi-mismatch` run above, whose uninstrumented std cannot see a `Mutex` and so
  cannot check publication through the cells.

Measured again on the 64-core host (load 1 to 7), release, base `00cf00fc` against this head,
interleaved, W = 64 three times and W = 1 once; every run printed base's bytes:

| Case | W = 64, base / head | RSS W = 64, base / head | W = 1, base / head | RSS W = 1, base / head | head RSS, W = 64 / W = 1 |
|------|--------------------:|------------------------:|-------------------:|-----------------------:|-------------------------:|
| vim `afi; pdd @ 0x1d52a0` | 9.95, 9.67, 9.74 / 9.31, 9.32, 9.70 s | 811–847 / 474–479 MB | 38.2 / 37.9 s | 245 / 244 MB | 1.94–1.96 |
| bash `pdf @ 0x1e1d0` | 7.98, 7.76, 7.71 / 7.97, 8.11, 8.00 s | 358–365 / 370–386 MB | 16.2 / 16.1 s | 176 / 175 MB | 2.11–2.21 |
| pumasim `pdd @ 0x23fdf0` | 23.21, 23.37, 23.26 / 23.35, 21.93, 22.91 s | 1,065 / 438–447 MB | 30.3 / 30.5 s | 364 / 366 MB | 1.20–1.22 |
| 0pack `pdd @ 0x62ecf0` | 12.95, 13.74, 13.09 / 12.26, 13.26, 13.28 s | 980–999 / 388–399 MB | 16.1 / 15.5 s | 280 / 274 MB | 1.42–1.46 |
| 0pack `pdd @ 0x58e3d0` | 10.62, 8.64, 8.60 / 8.11, 8.92, 8.33 s | 979–1,019 / 386–400 MB | 11.1 / 11.0 s | 278 / 276 MB | 1.40–1.45 |
| 0pack `ax` | 5.73, 5.66, 5.59 / 5.53, 5.22, 5.49 s | 1,045–1,064 / 482–503 MB | 12.9 / 13.2 s | 179 / 184 MB | 2.62–2.73 |

Wall at W = 64, medians against round 19's: vim 9.32 (9.8), bash 8.00 (8.1; one run 8.11, base's
median 7.76), pumasim 22.91 (23.5), 0pack 13.26 (13.6) and 8.33 (8.7), 0pack `ax` 5.49 s (5.8); bash
is the one case slower than base here, within its spread.

What W = 64 holds, from the release binary's own allocator (`MIMALLOC_SHOW_STATS=1`, one run each;
these replace the `alloc-count` column above, whose build ran 1.2 to 5 times slower at W = 64).
Rust's heap is mimalloc's; the specification and the rest of the C++ are glibc's 33 MB `[heap]` at
both widths, outside these counts:

| Case | peak RSS, W = 1 / 64 | mimalloc committed peak, W = 1 / 64 (base W = 64) | pages in use at peak, W = 1 / 64 | abandoned pages at peak, W = 1 / 64 | purged, W = 1 / 64 |
|------|---------------------:|--------------------------------------------------:|---------------------------------:|------------------------------------:|-------------------:|
| vim `afi; pdd @ 0x1d52a0` | 244 / 486 MiB | 222 / 825 MiB (842) | 1.6 K / 3.0 K | 1.3 K / 1.2 K | 5.1 / 10.3 GiB |
| bash `pdf @ 0x1e1d0` | 173 / 378 MiB | 166 / 579 MiB (806) | 867 / 1.8 K | 638 / 439 | 1.6 / 3.5 GiB |
| pumasim `pdd @ 0x23fdf0` | 366 / 447 MiB | 381 / 602 MiB (702) | 2.2 K / 2.9 K | 1.8 K / 1.8 K | 2.0 / 3.9 GiB |
| 0pack `pdd @ 0x62ecf0` | 274 / 374 MiB | 282 / 543 MiB (634) | 1.3 K / 2.2 K | 1.0 K / 1.1 K | 1.8 / 2.4 GiB |
| 0pack `pdd @ 0x58e3d0` | 276 / 389 MiB | 284 / 516 MiB (600) | 1.2 K / 2.0 K | 980 / 1.0 K | 1.7 / 2.0 GiB |
| 0pack `ax` | 177 / 476 MiB | 187 / 725 MiB (789) | 1.0 K / 2.5 K | 930 / 1.1 K | 1.5 / 2.0 GiB |

At W = 1 mimalloc's committed peak is within 25 MiB of the peak RSS; at W = 64 it is 130 to 340
MiB above it, memory the 65 thread heaps took and purged again (the purged totals double). The pages in use at
the peak roughly double while the abandoned ones (left by a thread for another to reclaim) stay
level, so the excess over W = 1 is pages each thread heap holds at once: live work in flight (on
`ax`, D717's listings held until they merge in address order, +1.5 K pages) and partly filled pages
per thread and size class, which a thread returns only every 64 MiB it frees (D338's
`PURGE_EVERY`, D26). None of it is a specification. So the 1.3 times gate is met on pumasim
(1.20 to 1.22) and stays open on vim, bash, 0pack `pdd` and 0pack `ax`, owed to D338/D26 (purge
cadence and per-thread retention) and D717 (held listings on `ax`); its ruling is theirs.

The census (39 binaries) is byte-identical to base at W = 1 and at W = 64, and between W = 1 and
W = 64; `census.py stats --threads 1 --threads 64` moves no counter; `history_gate.py` moves 0
answers of 15 functions.


## D734 as built

- **Slots.** Recovery's observation roots every result lane of the convention at the direct returns,
  whatever the result decision, by A1's rule (`r2ssa::arity::handed_back_roots`, shared with
  `RawReads`): back through merges, byte views and an insert's base, by the byte rule, to what
  wrote the bytes a return hands back; an entry byte handed back through them is no read (D358;
  since OR22 only where its own register holds it, through copies too: "OR22 as built"). The roots
  no longer read the decision: not the decided lane's live-out, not D694's `if result == Unproven`
  gate, not `float_root`'s (history) raw float live-out. So a body's alone read, its `Arity` row and every
  later preparation of it observe one set of slots.
- **Widths.** A slot is read at the width the decided result reads it: a second observation from the
  decided result's roots alone (a closed float read at its bytes), taken only where it reaches the
  slot, and run only where its roots differ from every lane's. Rooting the decided demand alone
  would move slots: `q0 = (x2 + 1):(x1 + 1)` read at four bytes reaches no x2
  (`a_narrower_decided_read_keeps_every_slot`). `pickf`/`twice` (`movaps`, `addss; movaps`) state
  `float` again and `scal` (`mulps; cvttss2si`) its `float`, which reading every lane whole made
  `double`.
- **Returns.** The direct returns (`direct_returns`: a lane at a tail whose callee may write it is
  the callee's), their values in one walk from all of them (`direct_returned_values`, through
  `ReturnReach::beside`); `RawReads` walks every return, as a witness may over-read.
- **Witness.** `handed_back_roots` is the one return-root rule of both halves, so a defect there is
  invisible to `contain`; `handed_back_roots_root_what_wrote_the_lane` and
  `handed_back_roots_walk_views_and_merges` pin it (entry, another register's entry, the lane's own
  entry through a save and used, an op; `Piece`, `Subpiece`, an insert, a merge).
- **Cost.** `O(lanes × (B + E))` for the live-outs and `O(V × 65)` for the byte walk back, per
  preparation (as first built, `compute` walked once per return: `unproven_returns` Ir 2.432, 2.239
  once one walk; a walk is metered at the code that asked for it, so `scaling.py --meter` pins the
  dimension's other per-return walks at scans 2.192 and that call put back reads 2.647 and fails),
  and one more observation closure where the decided roots differ. `census.py time`
  against fc0a0cb2 at W = 64, median of 3 on a shared host: every timed case within 0.97 to 1.03
  but the pumasim 50-function session (73.3 to 77.5 s, 1.06) and bash `aa; pdd @ 0x2e630` (3.12
  to 3.39 s, 1.09); peak RSS within 0.98 to 1.06. The session's RSS against one cold `pdd` (1.96x,
  over 1.3x) fails at fc0a0cb2 too (2.01x). `census.py count --only bash` (guest instructions, W =
  1): `aa; pdd @ 0x2e630` 0.9998, so its 1.09 is noise; `pdf @ 0x1e1d0` 1.0099.
- **Corpus.** `tests/fixtures/result_lanes_gcc_x64_O2` puts the classes below in the census and
  `contain`: `twice` and `scal` (width), `keep_rdx` (glibc's `push`/`pop` of rdx) and `dead_lane`
  (ls's `sete dl; sete cl; or edx, ecx`). At fc0a0cb2 `contain` misses `keep_rdx`'s rdx.
- **Moves.** The census's 39 earlier binaries are byte-identical; only the fixture moves, as above.
  pumasim `QWidget::repaint` (`0x292420`) states 6 alone, in its row and in its own `pdd` (was 7, 7
  and 6), and its callers pass 6; on the 50-function pumasim session the `double` an xmm0 merge
  handed back leaves `QPainter::drawPixmap` (external) (both), `QCommonStyle::drawControl` (external), both
  `drawComplexControl` (external)s, and `QWidget::resize`'s floor falls from 4 to 3. Against fc0a0cb2 by `afi`
  over the 80 radare2 test ELFs, every arity move is a slot A1's raw witness reads or hands on (where
  fc0a0cb2 stated a floor, a vacuous row), and `contain` on `ls` and `ifunc_rel64` falls from 9
  misses to 1:
  - fedora `ls`: the seven `rev_strcmp_df_*`/`rev_xstrcoll_df_version` (external) take rdx (2 to 3): the
    `or edx, ecx` after `sete dl` leaves the caller's upper rdx bytes in the rdx lane.
  - `ifunc_rel64` (static glibc): 51 functions gain slots, 14 move a width. The root is
    `__lll_lock_wait_private` and `__lll_unlock_wake_private` (external), which keep rdx by `push`/`pop`, then a
    `Copy` hand-back and so a read: their callers hand them rdx, so the callers' rdx is read
    in turn up the lock users (`_IO_flush_all_lockp` (external), `abort`, `__fcloseall` (external), the malloc hooks);
    `strip` is `dead_lane`'s shape (rdx, r8). The cost is plain: slots no C source names, and
    callers passing `r2sleigh_residual`s or never-assigned locals for them
    (`_nl_expand_alias(r13_1, rsi_7, rdx_7)` in `_nl_find_domain` (external)). OR22, ruled since, removes the
    cascade ("OR22 as built").
  - `ld-2.31.so` `dl_cet_check` (external): rdx `u64` to `u32`, the width `mov %edx, %esi` reads where D694's
    written-width roots read the whole register.
  - `ifunc_rel64` `0x40a370`'s handed-on miss is fc0a0cb2's too, and stands.
  The engine fixture `a_released_wide_insert_base_is_rendered_where_it_is_read` keeps its v2 input:
  the byte rule reads v3 at the inserted lane's bytes, so the vector result lane is no 16-byte read.
  x86-64 equivalence holds 828 of 828. AArch64, not graded at the exit, moved three records (CI run
  47155907866, bisected to 7e6bb13af): `branchy.c` gcc-O1/O2 `inverted_void` and
  `flag_materialisation.c` gcc-O1 `classify` read x0 only as w0 and hand its upper bytes back
  through a `Phi`, no read by OR22 as ruled, so x0 is a four-byte parameter and the carried unproven
  return reads the rest as an `unadmitted-argument` residual. fc0a0cb2's `u64` parameter rested on
  rooting that entry `Phi` whole; the three are blessed in `baseline-aarch64.json` (P7).

## OR22 as built

The ruling (2026-12-03): a value that only flows back unchanged into the register it came from is no
read of that slot; any other use is.

- **The rule** (`r2ssa::arity::handed_back_roots`, the one return-root rule of `RawReads` and
  recovery's observation). Walking back from each lane a return hands back, every value carries its
  home: the register-space offset where its byte 0 lands. A `Copy`, `Phi` and an insert's base keep
  it, `Subpiece { offset }` moves the source's down by `offset`, `Piece` puts `hi` at the home plus
  `lo`'s width. An entry value (or an entry-lane projection) whose register offset equals its home is
  handed back where its register holds it and is no root; any other entry, at another register, at
  another byte, or reached at two homes, is rooted with its bytes, and any other operation is rooted
  as before. A slot promoted out of the frame is `Copy`s, so `push rdx; pop rdx` and a save to a slot
  and back are this case.
- **The invariant.** An entry slot is read iff its entry value reaches a byte of some root: an input
  of an operation with an effect, a decided `CallUse`, a framed store's value once its load is read,
  or a return root. The walk passes only through operations that move bytes unchanged, so an entry
  byte it does not root reached the return through moves alone and at its own position: the value
  flowed back unchanged into its register. Any other use of the byte is one of the other roots, which
  the walk does not touch, so it is still read. The walk changes no root but the return's, so it
  removes reads only where every path from the entry ends at its own register at a return.
- **Homes.** A home is a storage offset, which places a lane only where the register file is
  little-endian (a big-endian file puts `w0` at `r0 + 4`, its high end at the offset; liveness's
  `ValueContent` maps lanes by the lifter's projections). Elsewhere (`Homes::Refused`) a byte view
  gives its value two homes, so every entry a `Subpiece` or `Piece` reaches is rooted; a whole copy or
  merge moves no lane and keeps its home on any file (D758). A byte restored through an insert
  (`push rdx; mov dl, 9; mov dl, [rsp]`) is the insert's operand and stays rooted: a read.
- **Hand-on: the kept set states the restore (D758 as built).** A callee that hands a slot back is
  not read there, so its row lacks the slot, and a caller handing it the register untouched passes
  no argument. The caller's SSA defines at the call every register the callee's kept set lacks, so
  the kept set must state the restore, or a caller reading the register past the call (`call keep3;
  lea rax, [rdi + rsi]; add rax, rdx`, openlog's facility across `lll_lock`) reads the call's value
  and states an exact arity short of what it reads. Before D758 recovery floored the slot
  (`SourceFloorCause::HandedBack`, deleted). Now, below.

- **No home.** `unobserved_use` calls an entry copied only into a slot nothing reads `Homed` (-O0's
  dropped home store). The copy that restores the entry into its own register is no such store, so
  only it is kept from counting as one; a dropped home store beside it is still `Homed`. D755's
  `a_dead_frame_address_before_an_unresolved_tail_observes_no_home` (rdi and rsi homed, reloaded into
  themselves for `jmp rax`, a tail and no return) keeps 0 arguments and its `UnresolvedTransfer`
  floor, not `Homed`.
- **Cost.** `O(V × 68)` per walk: a value is walked again only when its mask gains a byte (65 times
  at most), its home moves (twice: unset, one offset, two) or a write first carries it; the kept
  gate is one `O(log r)` compare per entry reached. `unobserved_use` adds one storage compare per
  copy it already walks.
- **Tests.** `handed_back_roots_root_what_wrote_the_lane` and `handed_back_roots_walk_views_and_merges` (the own entry
  through a save and reassembled from its halves, no root; another register's entry, through a save,
  as a `Piece` half and as swapped halves, rooted; a save on a refused file, rooted);
  `a_byte_restored_by_an_insert_is_read`; `a_restore_is_a_copy_back_not_a_merge_or_an_insert` (history) (a save
  and restore, on one arm too, restores; an untouched register, an arm leaving it alone, a low byte
  written, do not); the engine's
  `a_register_kept_by_push_and_pop_is_no_parameter_of_the_body_or_its_callers` (`push rdx; pop rdx`
  takes rdi alone, and so does its caller; popped into rax or used, rdx is read); mutants in
  `mutants_d730.py`, since `contain` cannot see this shared rule.
- **Moves.** The census moves only `result_lanes_gcc_x64_O2` (external): `keep_rdx` 3 to 1 at a `HandedBack`
  floor, and `main`'s call to it becomes a residual (`CallNotRendered`: the floored callee may read
  past rdi), the floor's price until D758. `afi` of every function of 65 radare2 test ELFs (9,201
  functions) against round 19 (6b17c83d9; b6be09202 and c2b146afd move no output) and against
  1a6b56822, before D734: 168 falls, 24 narrower widths, 1 new floor, no rise. 167 falls land exactly
  on what 1a6b56822 stated, floor included: D734's cascade undone, not a new rule's reach. They are
  floors on both sides of the change, so none is a claim the change makes: `__lll_lock_wait_private`
  3 to at least 1, `getprotobynumber` at least 1 (its C arity), `_mcount` (external) at least 0, `abort` at
  least 0. Some lose a real parameter D734 had found by accident, each a loss of D758, not of
  OR22: `openlog` 0xf63b0 keeps `logfac` in rdx across `call __lll_lock_wait_private`, which keeps
  it, and hands it to `openlog_internal` (external) (at least 3), so it states at least 2 where C says 3, and its
  gap text "no value reaches its declared argument 2" is the kept set's (on the fast path rdx is
  never written); `_IO_seekpos` (external) 3 to at least 1 (its mode crosses the lock to
  `_IO_seekpos_unlocked` (external)), `getutline_r` (external) 3 to at least 2 (rdx to the indirect `call [rax + 0x18]`),
  `__fopen_internal` (external) 3 to at least 2 (`is32` through r13d to `_IO_new_file_fopen`'s (external) unproven fourth
  parameter) and `_mid_memalign` 3 to at least 2 (the caller address to the hook tail). The one fall
  away from 1a6b56822 is libtoolocore `openAt` (external) (1 to at least 0): `mov x0, x0` hands x0 back over a
  `svc` whose lift writes no x0, a restore, and its `SupervisorEntry` floor stands. The new floor is
  demangle-test-cpp `allocator_traits::max_size` (external) 0x1c57 (0 to at least 0): -O0 reloads rdi into rdi
  for a callee that keeps it, so rdi comes back restored. The widths fall to what the body reads
  (`_Unwind_GetGR` (external) `int`, `read_encoded_value_with_base` (external) `u8`). x86-64 equivalence holds 828 of 828;
  AArch64 equivalence is not run here (the baseline counts with a qemu plugin, perf here), so CI's
  shard grades it and `openAt` (external) is the mover to judge.
- **AArch64 movers (judged 2026-12-04, at 9777ba28f).** AArch64 equivalence holds 826 of 828. On
  AArch64 the first argument and the result share x0, so a -O0 `return q` is this rule's restore:
  `branchy.c` gcc-O0 `narrow64` (0x400940, `str x0, [sp, 8]; ldr x0, [sp, 8]`; `uint32_t(uint64_t)`)
  goes from `fcn_400940(r2sleigh_word_u64 arg0)` returning `r2sleigh_carrier_u64(arg0)` to at
  least 0 at a `HandedBack` floor, its unproven return spelling X0_0 as an `unadmitted-argument`
  residual; `main`'s call to it is `CallNotRendered`, `keep_rdx`'s price. clang-O0 reloads into x8
  and `mov w0, w8`, another register, so is unmoved. The two are D758's, and await CI's bless (D5).
  Unchanged by the move: the result side still says `WidthBetween` (history), not `HandedBack`, since
  `returns_the_callers_value` walks only `Phi`s while this walk passes the promoted slot's `Copy`.
  D758 restores both and gives the result side the one walk ("D758 as built").

## D758 as built

The ruling (2026-12-04): the kept set learns a restore from the one owner, removing OR22's interim
floor. The lift grade's `RegisterEffect` is extended, not routed around: it stays cycle-free and
read alone (D320, D363, D695), and the restore is a fact of the body's lift.

- **The fact** (`RegisterEffect::restored`, r2ssa `site_boundary`). The universe's written
  registers every return hands back as their entry values. `arity::restored_registers` builds the
  lift's own SSA (`SSAFunction::promoted_alone`: construction and slot promotion, no preparation)
  under the body's convention and roles and no callee's statement, so a call defines every register
  its convention clobbers, and asks OR22's walk (`arity::restores_its_entry`) of each candidate over
  every return: restored iff no operation, no other entry, no entry off its home and no constant
  reaches it, and no call clobbers it on a path. It is computed only where `unwritten` is (every
  exit a return or a declared `Never`; a call naming no callee or `cpuid`'s unstated read leaves
  nothing unwritten but its restores are still read) and only for registers a sieve passes (`FrameSlots`):
  some path stores the register's entry value through a frame address, loads it back through one
  with no call between, and reaches a return still holding it, a frame address being the stack or
  frame pointer plus or minus constants, followed through a block's temporaries. A call between
  makes the slot the callee's argument area, which promotion keeps in memory, and a restore is
  the last write on its path, so no restore is lost. The sieve is a forward may-dataflow over the
  blocks reaching a return (registers unwritten and uncalled since entry; entry values saved with
  no call since; registers holding one reloaded), run only where `unwritten`'s own pass finds a
  register stored and loaded through the frame at all; the frame itself is built only for a body
  it passes. It only spares the construction; the walk decides. On pumasim `pdd @ 0x23fdf0` and
  0pack `pdd @ 0x62ecf0` no row constructs (a flow-blind sieve built 601 of 7,468 on pumasim, +14%
  counted instructions).
- **No cycle.** `restored(f)` reads `f`'s lift and convention alone: no kept set, no callee row, no
  preparation. The kept set is `kept(f) = (unwritten(f) ∩ ⋂ kept(p)) ∪ restored(f)` over the
  pending callees (`RegisterEffect::closed`, `unwritten_kept`), still a greatest fixpoint: only the
  unwritten part shrinks. A body that only calls a restorer keeps what it restores
  (`call keep3; ret` keeps rdi, rsi, rdx), since its own `unwritten` holds them.
- **Recovery reads the same fact** (`CalleeEvidence::own_restored`, `SourceMachineContext::restores`).
  Every preparation that recovers is handed the body's own `restored` (`AloneProgram::restored_at`,
  `Callees::keep_own`, gathered for an alone worker; a convention seal recovers nothing and asks
  none). A copy back lands only in a register the body writes, which `unwritten` lacks, so there
  `kept` is exactly `restored`, with no closure over callees to ask. OR22's walk passes an entry a
  copy carried back to its home only into a register the body restores and the recovered result
  does not name (a named result is the call's output to callers, `CalleeBoundaries` drops it from
  their kept set); anywhere else the copy back is rooted, D734's read, and needs no floor. An entry
  back at its home through merges and byte views alone is OR22's no-read as before. A1's witness
  (`RawReads`) reads the one rule.
- **The result side** asks the same walk (`arity::hands_back_the_callers`) under the machine's
  `Homes`: the returns hand back every byte of the carrier's entry at its home through copies, merges
  and byte views, so a promoted slot's `Copy` is a hand-back, as a `Phi` was. On AArch64 gcc -O0 `narrow64` (`str x0, [sp, 8]; ldr x0, [sp, 8]`) x0
  is the named result, so the copy back is read: `narrow64(arg0)` returns `arg0`, an entry input.
- **An unstated write restores nothing.** An operation whose writes the lift does not state
  (`R2ILOp::writes_unstated`: a `CallOther` such as `syscall` or `svc`, `Unimplemented`) on a path
  to a return empties the whole row, as it did before D758: `read(0, rsp, 8)` between `push rdx` and
  `pop rdx` hands back the bytes read, and promotion does not see the frame address in rsi reach the
  `syscall`, so the walk alone would call it a restore (`a_save_an_unstated_write_may_reach_is_no_restore`).
  The sieve resets on one as on a call. `cpuid` writes its output alone and stays read, but the x86
  lift spells it `Unimplemented`. So the futex `syscall` in `__lll_lock_wait_private` and
  `__lll_lock_wake_private` (`push rdx; ...; syscall; pop rdx`) restores nothing: they read rdx
  (at least 3, a supervisor entry), and their callers floor as at e8c66085 (radare2's `libc.so.6`:
  `openlog` 3, `getprotobynumber` 3 where C says 1, `_IO_seekpos` (external) 3, `getutline_r` (external) 3, `_mid_memalign`
  3, `__fopen_internal` (external) 2 at an indirect call and `_IO_new_file_fopen` (external)). Reading that restore again
  needs the kernel's memory effect stated (D771).
- **Bounded.** The construction polls the request's control (`KeptBy::control`, the engine's
  `ssa_execution_control`): stopped, the row restores nothing, and `effect_on_flow` polls the stop so
  no stopped row is kept.
- **Not stated.** A save live across a call: read under no callee's statement, a call may write its
  argument area, which holds every slot above the stack pointer at the call, so `_mcount`'s (external) saves
  promote no slot and keep nothing (the `-pg` arguments stay a read). A restore through another
  register (`mov r8, rdx; ...; mov rdx, r8`), which the sieve passes over. Both are reads, never a
  claim.
- **Cost.** The sieve is `O(ops × t)` over the blocks reaching a return, `t` the temporaries live in
  a block. A body it passes costs one construction and promotion, `O(ops)` plus promotion's walk,
  then per candidate one `FunctionLiveOut` and one `O(V × 68)` walk, once per held
  `RegisterEffects` row. An alone read now asks its root's row too, before it runs: a worker reads
  only what `Gathered::of` asked (D695), so an ask at the copy back would miss and read the body
  again on the database thread. The D403 work counts move by those rows' walks and import
  boundaries (0pack `ax` 22 to 28 walks, 5 to 14 boundaries; the pumasim session 11,440 to 11,445
  walks), each output unchanged.
- **Tests.** `a_register_saved_and_loaded_back_is_kept` (popped elsewhere, saved where a call may
  write, after a call defined it, with no frame: not kept); `a_restore_hands_back_every_byte_on_every_path`;
  `the_callers_value_comes_back_through_copies_and_merges_whole`; `handed_back_roots_*` (a copy back
  unkept is read; on a refused file a copy passes and a view roots); the engine's
  `a_register_kept_by_push_and_pop_...` (`keep` 1, `reads` 3, both exact),
  `a_caller_reads_past_a_call_the_registers_its_callee_restores` (`sum3` and through `wrap` 3
  exact, `keep3` 0) and `an_aarch64_slot_round_trip_into_the_result_register_is_its_parameter_returned`;
  three mutants in `mutants_d730.py`.

## D759 as built

D588's W = 64 miss had two causes, neither a preparation in flight.

- **Where the heap was.** On pumasim's 50-function session (`alloc-count` at 9777ba28f, a reverted
  probe per pool batch) the live heap peaked inside one batch: D717's listing (`lines.rs`,
  `Pool::runs` on 16 pinned workers) in the fifth `pdd` (`0x213a60`) rose from 215 to 511 MB over
  16 s. No D695 batch moved it more than 16 MB, nor ran more than 13 tasks at once. dhat at the
  peak: 204 MB in `walked_by_block`'s lines, 35 in `number_spans`, 34 in `annotated`. `runs` hands
  back every part's result when the last ends, so every body's `Vec<Line>` was live at once, while
  `Indexing::read` keeps only each claiming line's references and its address, length and owner.
- **Claims, not lines.** A worker reduces its listing to `references::Claims` (`Claims::of`, the
  one reduction both paths take), so the batch's result type holds no line, and the database
  thread folds claims in address order: the index is the same. Held `O(Σ (claims + read) + W ×
  body)` against `O(Σ lines)`, a body's `Read` (its byte reads, control and checks) kept until
  the fold absorbs it; `Pool::runs` holds every part's result until its last. Session heap peak 514 to 293 MB (cold 244, 1.20x); the batch 215 to 261,
  the index itself. `heap/main.rs` (its own binary, a counting allocator) grades what W = 4 adds
  over W = 1: 1.8 MB over 64 bodies and 12.7 over 1,024 before, 1.1 and 1.7 to 1.9 after.
- **Retention.** RSS still read 1.33x (`census.py time` at 27c58740f): at the peak 483 MB
  was mimalloc's against 293 live. D338 collects a thread's heap once it frees 64 MiB, but a worker
  frees little itself; the database thread frees what a worker allocated (reads, walks, tables),
  and only the owning worker's collect returns those pages. Each worker now collects as its task
  ends (`allocation::on_task_end`, set by r2s's allocator; W = 1 calls nothing).
- **The collect is D338's purge too.** mimalloc v3's `mi_collect(true)` frees the thread's empty
  pages and then purges every arena whatever its delay (`theap.c` `mi_theap_collect_ex` (external),
  `arena.c` `mi_arenas_try_purge` (external) with force and visit-all), so the slices any thread freed are
  returned at each worker task end, not once per 64 MiB a thread frees. The two are not fully
  apart: on the session at W = 64 no collect read 577 and 600 MB, a worker's `mi_collect(false)`
  (its non-full pages, the purge left at D338's count) 556 and 577, the forced collect 535 and
  535 (two runs each). The system time is the purge's.
- **Measured.** Session 527 to 536 MB against cold 416 to 420, 1.25 to 1.29x over five
  interleaved pairs, and 1.23 to 1.29x over three more on a host at load 2 (521 to 541 against
  418 to 425, the gate's max over max 1.27x); `census.py time` 531 against 425 MB (1.25x) at
  47325def2 and 537 against 421 (1.28x; 1.21x at W = 1) at c240351a0. Two W = 64 RSS read above
  base in one run each, inside the 1.1 RSS budget: vim's cold `afi; pdd` 538 against 502 MB
  (1.07x) at 47325def2, 0.79 to 0.99x in four interleaved runs and 0.84 to 0.90x in three others;
  pumasim's `aa; pdd` 324 against 316 (1.03x) at c240351a0, 0.97x in two earlier runs. Every
  other W = 64 RSS read at or below base's in every run. vim's cold `afi; pdd` spends 4.4 s of system time against 3.3 (wall 10.7
  against 10.6 s, four interleaved runs). Collecting every worker at each batch's end too moved
  nothing (533, 545 MB) and cost 1 s cold: not kept. W = 1 calls no hook (bash `aa; pdd` counts
  the same instructions within 11,785 with it set or unset); the free path's code moved, -0.07% to
  -0.12% on pumasim. cc177415f's `MIMALLOC_PURGE_DELAY=0` check did not test retention:
  `allocator::install` sets the delay first, overriding the variable.
- **Awaiting rulings.** The pool admits by count still: no measured excess lies in preparations
  in flight, and a budget on admissions cannot bound `runs`' held results, so the 2026-12-04
  ruling's mechanism is not built. What remains above W = 1's 1.19x is the reference index the
  session holds and the cold request never builds (46 MB), and the workers' partly used pages; it
  leaves D588 1 to 3% of margin. D759 stays open on three rulings: the heap budget, D338's purge
  at each worker task end, and whether D588's bound states the index.

## D775 as built

D692's lock-free reads kept every superseded probe table, since a reader may hold one. A grown
shard now frees its old table once no reader can hold it (`name.rs`).

- **The invariant.** A shard owns one live table (`Shard::table`, from `Box::into_raw`). Only an
  insert, under the shard's lock, replaces it, and the table it unlinks (`Retired`) is freed by
  that same `intern` after the lock is released, once every read section open at the unlinking
  has closed. A read section (`Section`) is one thread's lock-free `find`: its reader's `seq` is
  odd from entry to exit, and it is one probe of a half-full table that takes no lock and waits
  on nothing, so the wait ends. A section that began after the unlinking loads the new table;
  one that began before it shows odd to the grower, which waits for its exit. No other thread
  is waited for, and no table is freed later than the `intern` that retired it.
- **Why the grower sees it.** Entry is `seq.fetch_add(1, SeqCst)`, then `table.load(SeqCst)`;
  the grower runs `table.swap(SeqCst)`, `fence(SeqCst)`, then loads every `seq`. If the reader's
  load returned the old table it is coherence-ordered before the swap, so it and the entry before
  it precede the grower's fence in the single total order (C++20 [atomics.order], an SC operation
  coherence-ordered before an operation that happens before an SC fence), and the grower's later
  load of `seq` cannot read a value older than the entry (an SC fence that happens before a load
  coherence-ordered before an SC operation). The exit is a Release store the grower's Acquire
  load reads, so the section's reads happen before the free. A thread's reader comes from
  `READERS`, chunks of `2^i` 128-byte records reused when their thread exits; `Lease::take` ends
  with an SC fence, so a grower whose scan misses a new chunk orders its fence before that one
  (two SC fences, each preceded by what the other's side reads), and the new reader's first load
  sees the new table.
- **Under the lock.** The insert path reads the live table holding the lock, which no other
  thread can unlink; a thread whose lease is already destroyed at its exit reads that way too.
  `Shard::table` takes the lock or a section as its witness (`Holds`) and lends the table for no
  longer.
- **Cost.** A lookup adds a thread-local read, one locked add on the thread's own 128-byte line
  and a plain store: no shared line is written or scanned. A growth scans every reader record
  (`O(threads)`) and waits for those inside a section; a shard grows `O(log n)` times. Between
  interns the tables are the live ones; during a growth, the two it copies between, as in D692.
- **Not taken.** crossbeam-epoch: its pin reads the global epoch, every 128th pin walks every
  participant (`O(W)` cross-core reads at W = 64), and a retired table waits on other threads'
  pins rather than on the sections that could hold it. A split-ordered list (Shalev and Shavit)
  never retires a table, but a lookup walks a linked chain and an entry costs more bytes than a
  half-full open table's slots.
- **Tests.** `a_retired_table_outlives_every_section_that_holds_it` parks a section on a shard's
  table while another thread grows that shard: the table is not freed while the section is open,
  and the growth frees it once it closes. `retired_tables_are_freed_under_concurrent_growth` runs
  eight writers in racing pairs and four lock-free readers in a process of its own, then states
  the tables' bytes equal the live tables'. `readers_racing_growth_read_no_freed_table` is sized
  for Miri (`cargo +nightly miri test -p r2ssa --lib name::tests::readers_racing`): it passes,
  and with the grower's wait removed Miri reports the race between a reader's slot load and the
  free. The first two fail on that mutant too, and the second on one that never frees.

- **Measured** (release `alloc-count`, base ea260feff, two runs each, outputs byte-identical; a
  shared host at load 74, so wall is noise):

  | Case | W | Heap peak MB | Peak RSS MB | Wall s |
  |---|---|---|---|---|
  | pumasim session, 50 `pdd` | 1 | 288.18 to 282.93 | 444.7, 444.8 to 431.5, 433.3 | 121.9, 119.6 to 126.3, 108.4 |
  | pumasim session, 50 `pdd` | 64 | 297.44 to 289.10 | 527.4, 533.4 to 504.6, 521.6 | 130.3, 136.5 to 122.9, 206.7 |
  | pumasim `pdd @ 0x4baf30` | 1 | 202.49 to 198.33 | 323.1, 320.2 to 319.5, 319.1 | 37.8, 52.8 to 44.8, 46.5 |
  | pumasim `pdd @ 0x4baf30` | 64 | 202.96 to 198.81 | 366.0, 370.9 to 364.8, 357.4 | 44.9, 45.8 to 48.7, 47.4 |
  | 0pack `pdd @ 0x58e3d0` | 1 | 188.38 to 187.37 | 289.3 to 292.6 against 296.1 to 296.8 (5 runs) | 12.9 to 14.5 against 12.7 to 15.1 |
  | 0pack `pdd @ 0x58e3d0` | 64 | 188.85 to 187.84 | 315.7, 320.0 to 316.6, 322.0 | 15.2, 14.4 to 14.3, 15.9 |
  | libarm.so `aa` | 1 | 5.617 to 5.558 | 67.4 to 67.3 | 0.6 to 0.5 |

  0pack at W = 1 counts 53,856,516,352 to 53,862,415,571 instructions under callgrind (+0.011%;
  `intern` inclusive 94.4 to 97.1 M over 0.6 M calls). Its peak RSS reads 3.5 to 4.7 MB higher in
  every run while its heap peak falls 1.0 MB: resident pages, not live bytes; not bisected.
  The `scaling` measurement reads 55 to 67 ns per held lookup on one thread before, 63 to 99 after
  (three runs each), and 8 threads stay within that range: the locked add, on no shared line.

## Preparation's default width (D784 as built)

OR3 made the default every core. On the 88-core host all but one timed case gain no wall past 16
workers and pay RSS past it, so the default is every core up to `r2engine::pool::PAYING`
(16), owned by `r2engine::pool::default_width`; `anal.threads`, `r2s.threads` and `R2S_THREADS`
still set any width from 1 to 4096 and are never capped. CI's runners report 4 cores, so the
gates' width does not move.

The sweep (CI profile at 43cd43df9, all fifteen `census.py` `TIMED` cases, three rounds
interleaved over W, wall minimum and peak RSS maximum in MB, host load 13 to 76): every case
printed the same bytes at every W, the counting build's included.

| case | W = 1 | W = 4 | W = 8 | W = 16 | W = 32 | W = 64 |
|---|---|---|---|---|---|---|
| 0pack `pdd @ 0x58e3d0` | 9.61 s, 298 | 7.92 s, 320 | 7.22 s, 306 | 7.06 s, 333 | 6.95 s, 332 | 7.02 s, 336 |
| 0pack `pdd @ 0x62ecf0` | 17.36 s, 309 | 13.15 s, 305 | 13.52 s, 323 | 14.44 s, 332 | 14.66 s, 335 | 13.79 s, 340 |
| pumasim `pdd @ 0x23fdf0` | 30.62 s, 377 | 27.75 s, 390 | 23.37 s, 397 | 22.30 s, 409 | 22.62 s, 417 | 23.40 s, 419 |
| pumasim `pdd @ 0x4baf30` | 31.06 s, 300 | 24.02 s, 313 | 23.95 s, 320 | 23.12 s, 331 | 23.95 s, 337 | 24.03 s, 349 |
| vim `afi; pdd @ 0x1d52a0` | 9.04 s, 214 | 5.03 s, 279 | 4.25 s, 285 | 4.36 s, 287 | 4.16 s, 284 | 4.21 s, 268 |
| bash `pdf @ 0x1e1d0` | 12.70 s, 160 | 9.64 s, 215 | 9.73 s, 256 | 10.60 s, 258 | 10.06 s, 284 | 9.63 s, 262 |
| pumasim `afl` | 10.07 s, 236 | 4.54 s, 250 | 3.77 s, 282 | 3.42 s, 318 | 3.42 s, 327 | 3.44 s, 337 |
| 0pack `afl` | 5.95 s, 174 | 3.67 s, 212 | 2.89 s, 216 | 2.63 s, 258 | 2.66 s, 242 | 2.67 s, 255 |
| pumasim session, 50 `pdd` | 97.69 s, 430 | 84.81 s, 468 | 81.86 s, 479 | 79.45 s, 497 | 84.59 s, 505 | 80.72 s, 513 |
| pumasim `aa; pdd @ 0x3b6b20` | 11.60 s, 246 | 6.00 s, 249 | 5.39 s, 274 | 5.19 s, 313 | 5.02 s, 348 | 5.14 s, 333 |
| 0pack `ax` | 14.57 s | 7.52 s | 5.70 s | 5.36 s | 4.62 s | 4.97 s |

bash `aa; pdd @ 0x2e630`, vim `afb`, libarm.so `aa` and ls-focal `aa; afl` are flat from W = 1
(0.14 to 2.6 s). The RSS of 0pack `ax` and those four read 246 MB at every W and is not used.

Past 16 one case pays: 0pack `ax` is 14% faster at 32 by minimum and 8% by median (4.99 s against
5.42 s). Elsewhere the best wall past 16 is within 1 s of W = 16, and where it is lower (0pack
`0x62ecf0`, bash) W = 4 is lower still, which is load, not width, while peak RSS at 32 moves -16 to
+35 MB from 16 (+26 on bash `pdf`, +35 on pumasim `aa; pdd`). Below 16, 8 costs pumasim and 0pack
`afl` 9% of wall. The earlier sweep to W = 88 (2026-12-12: 0pack `0x58e3d0` 324 to 353 MB, pumasim
`0x23fdf0` 410 to 426 MB) and the survey (vim 336 MB at 8, 402 MB at 88) show RSS rising past 16 for
no wall. Heap at W > 1 depends on which worker takes a task (D783), so heap is graded at W = 1 only
and is no input here.

## D765 as built: the decoding batches sized for D719's decoder

- **Measured.** Release builds on the shared 64-core host (load 40 to 90 for these), W = 64,
  with temporary per-item timers on the workers and the database thread (not committed). A
  worker's decoder (`Apart::load`) costs 0.3 to 1.5 µs median, not D719's 60 µs. Per item,
  worker side: a survey step 0.14 to 0.18 ms median (0.4 to 1.3 ms mean), a table read 0.6 to
  1.4 ms (2.5 to 14 ms mean), a listing 0.25 ms (1.2 ms mean); database side, gathered and
  finished: a step 0.5 µs, a table read 12 to 23 µs plus 6 to 14 µs, a listing 2 plus 3 to 8 µs.
  A pinned batch of empty tasks takes 0.07 to 0.25 ms on two to four workers and 0.35 to 0.8 ms
  on sixteen (`runs`, 41 batches each, three passes): the handoff, a warm worker's fixed cost.
- **A cold worker's memory.** The same survey at a forced width (`bash aa; pdd`, `ls-focal aa;
  afl`, pumasim `afl`, W = 64, medians of three, load 10 to 40): the first workers woken add 27
  to 31 MB (bash 105 → 136 MB at two, ls 95 → 122), each further one 1 to 5 MB (bash 206 MB at
  sixteen, ls 134, pumasim 239 → 300); libarm's table reads add about 2 MB a worker (66 → 126 MB
  at sixteen). Wall gained: bash 2.99 → 1.95 s, ls 0.47 → 0.41 s. A warm worker, one an earlier
  batch ran, has paid its heap: waking it again costs its handoff.
- **Derived.** A batch's work is its items times the call site's median item cost (`STEP_US` 160,
  `READ_US` 1,000, `LIST_US` 250). A warm worker takes one `WARM_US` = 1 ms share: four handoffs,
  so its handoff is at most a quarter of its work. A cold worker takes one `COLD_US` = 80 ms
  share, and a batch wakes cold workers only where `MARGIN` = 4 of them fill: its first workers'
  27 to 31 MB is more than the 10% budget of every session whose largest batch is below 320 ms
  (bash's survey rounds at most 250 ms and its table reads 181, ls 62 and 116, libarm 99: all
  at or below 110 MB at W = 1), so those stay on one thread; above it (vim 752 ms, 0pack 1,391,
  pumasim 2,448) the pool runs. Width is then min(W, `DECODERS`, work / share), by share kind.
  Measured against it: per-item sizes alone (a worker per handoff, no start) raised bash `aa;
  pdd` to 1.91x base RSS and ls to 1.43x; a 20 ms cold share took libarm to 126 MB (1.31x); a
  start of 350 or 500 ms with no warm share left 0pack `afl` and `ax` 20 to 60% slower.
- **Glibc pad (OR31).** `allocator::workers` keeps the 64 MiB `M_TOP_PAD` on D719's measure
  (vim and bash 0.3 s slower without it at W = 64); its comment states that reason, not the load.

## D669 as built: a call past a floor that may read nothing it is not passed

- **Rule.** A floor callee's settled statement lists the registers past its count a call may read
  (`SourceArityFloor::past`, D694: a sound upper bound). One reading of it serves every caller:
  `SourceFunctionInterface::may_read_past_with` answers none where the parameters bound the reads,
  the list, or any (`None`) for a variadic tail, an uncited row or a floor that lists nothing;
  `arity.rs` `may_read_of` and `CalleeStatement::past` both read it. The boundary renders a call to
  a floor with exactly the floor's arguments only where (a) no slot it wrote past the floor overlaps
  a register the callee may read (`boundaries.rs` `unread_past`), and (b) no register the callee
  may read outside the integer slots the count scanned (`xmm`/`v` registers, every argument register
  where the list is `None`) may hold an argument by the count's own tests (`Unscanned::handed`): a
  call's leftover is an argument only in a lane the convention returns a result in, any of them
  (SysV `rax`, `rdx`, `xmm0`, `xmm1`; AAPCS64 `x0`, `x1`, `q0` to `q3`), that the callee may read
  (`Unscanned::hands_result`, which the integer scan asks too: AArch64 `x0`), an arrival only where
  it is this function's own parameter, and any other value, or one no walk resolves, is one where the body writes the
  register other than as a call's clobber (`BodyWrites`, one index per function, which the
  integer scan's unresolved merges now read too).
  Anything else keeps the `Floor` refusal (W7), its `written` counting both.
- **Below the floor.** Each position is passed whatever reaches it, but a hole its statement lists
  (`CalleeStatement::ignored`, D165) is passed as a typed residual, never as a value; a floor that
  lists nothing (pinned) bounds no hole. A call refused past the floor keeps every position in its
  gap (`SourceCallBoundaryFact::passed_slots`): one C cannot spell is a residual naming its cause.
- **Proof sketch.** Positions below the floor are passed whatever reaches them. A register outside
  the callee's may-read set is read by no execution of it or of a call it hands a slot to (D694's
  lattice), so dropping it changes no value. A register inside the set that the count never
  scanned is dropped only where nothing the caller put there can be an argument: (b) is the
  integer scan's own test applied to it, so the two classes cannot disagree.
- **The bug this closes.** As first built, (b) was missing: a floor listing `xmm0` (`d` hands it
  to `call rax`) rendered `d(5, 7)` while the caller wrote `xmm0`, whether the caller wrote the
  floor's integers or more; member_call gcc-O2 `main` rendered `ops_scale(&o)`, dropping the
  `(double)argc` the source passes. Pinned on x86-64 and AArch64 by `arity.rs`
  `a_call_writing_a_float_register_its_floor_may_read_stays_a_gap` and in `boundaries.rs`.
- **The review's second fix.** A result an earlier call left was still counted as garbage: after
  `call g`, `d(5, 7)` dropped the `g()` in `xmm0`/`d0` that `d(5, 7, g())` passes, and a floor-0
  callee right after a call returning `x0` rendered `e()`. Pinned by `arity.rs`
  `a_result_an_earlier_call_left_where_the_floor_may_read_stays_a_gap` (each case fails before) and
  in `boundaries.rs`, where a non-result leftover (`xmm1`) still ends the count. It moves the
  census (rv O0g `fcn_1549`'s `fcn_1521`, shapes gcc-O0 `main`'s `shape_function_pointer` and
  syscalls static O2 `entry0`'s `fcn_401030` back to gaps after a call; two gaps' counts) and
  equivalence: x86-64 63 → 66 residual traps (shapes clang-O0 and gcc-O0 `main`, review.c gcc-O0
  `main`), aarch64 61 → 65 (shapes gcc-O0 and gcc-O2 `main`, review.c gcc-O0 and gcc-O1 `main`),
  0 differs: each a call to a floor right after a call whose float result the floor may read.
- **The third fix.** A leftover is the earlier call's result only in a lane that result may
  occupy: its stated `SourceCallResult` (`Register`, `Pair`) names the lanes, `Void` none, and an
  unproven or unstated result, or no statement, any (`boundaries.rs` `left_result_in`, through
  `call_of_define`, the walk the format lookup already took). After `printf`, `int` in `eax`, the
  `rdx` and `xmm0` it clobbers are no argument, so shapes gcc-O0 `main` writes
  `shape_function_pointer(a, b)` again; after an unproven `g()` the gap stays. Pinned by `arity.rs`
  `a_leftover_outside_the_earlier_calls_stated_result_passes_the_floor` (fails before).
- **Cost.** `O(extra × listed)` for (a); for (b) one reaching walk per register the callee may read
  outside the scan (at most `R` per call to a floor), each asking `BodyWrites` in `O(log V)`.
- **Measured** (CI shell, `sleigh,oracles`, against r20-d776). bash `aa; afi; pdd` over its 1,568
  functions, counted by gap comment, first build: `arity-floor` call gaps 308 → 253, `CallNotRendered`
  2,272 → 2,222, residuals 6,307 → 6,158; functions whose own parameters are a floor 800 → 800 (a
  callee fact this rule does not move). Census: two functions moved, shapes gcc-O0 `main` (now
  `shape_function_pointer(a, b)` as the source writes it) and member_call gcc-O2 `main` (43 → 47
  residuals: `ops_release` and `ops_scale` stay gaps, since `main` leaves a written `xmm0` each
  may hand to its indirect call; `ops_scale` reads it). Equivalence: x86-64 64 → 63 residual
  traps (shapes gcc-O0 `main`), aarch64 63 → 61 (review.c gcc-O0 and gcc-O1 `main`), 0 differs.
  Counted instructions (W = 1, median of three): 0pack `pdd @ 0x58e3d0` +0.11%, vim
  `afi; pdd @ 0x1d52a0` +0.26%, pumasim `pdd @ 0x23fdf0` +0.25%, where 21 calls to
  `QPushButton::setGeometry` (external) become gaps: the caller leaves a written `xmm0` the
  callee hands to its virtual call.
- **Left.** The floors themselves (the gate "floors 836 down"): bash's (796 by the survey's
  count) are a callee fact, moved by D705, D701 and D242, never here. `dispatch(add, argc)` hands
  the slot `main` wrote (x86-64 `rdx`, the 7 `find` keeps) to its indirect call: only an arity
  that call states closes it (P7, D668).

## What it deletes

- In `resolved.rs`: `arity_owners` (history), `arity_open` (history), the arity half of `member_owned` (history), the count and
  floor of `Assumed` and their raise, the exact-arity clause of `proves()`, and the arity chain in
  `bodies()`.
- `Resolved` asked of an arity owner (618 computes on vim), and the callee reads the component
  did not ask (1,447 − 910 = 537 on vim, from `state_asked` and `IncomingWrites`); the A/B read
  1,393 fewer.
- D716: every capture's Sleigh decode on the preparation path (`lift_owned_function` runs only where
  a walk is not the capture's, AArch64 and Thumb runs after an `it`, counted), each preparation
  worker's specification load (`run_alone`'s `shared_profile_for_analysis` (history), the view itself deleted
  once only tests called it, `AloneTask::profile`; `TargetParts::with` stays as the decoding
  workers' target, D696), the `r2ssa::Arch` tables a worker's or an AArch64 preparation built again,
  and `shared_arch_and_disassembler` (history), the non-certifying machine view no caller reads once the
  machine certifies.
- D719: each decoding worker's Sleigh load (35 to 43 MB, 0.13 s; `Apart::load` now makes a decoder
  of the one shared load), each thread's own parse and its counters (`LOADED`, `LOADS`,
  `specification_loads_here` (history), `loaded_here` (history): now `SPECIFICATIONS`, `DECODERS`, `decodes_here`,
  `holds_decoder_here`; the meters `decoders_made_here` (history) and `specification_loads` (history) that only a test
  read are deleted too), and `Sleigh`'s `mutable` decode state, now `SleighDecoder`'s.
- Not deleted: `Walked`'s `Newest` re-walks of skeleton bodies inside the closure. A batch's gathers
  must commute (D695 as built), so each releases the newest walk, and a body walked for a caller's
  kept set is walked again for its own read.
- In r2ssa `name.rs`: first-seen ids, the global `Mutex` and the `u32::MAX` saturation.
- The call model that depends on the asker (`record_reads` stating kept only for owners).
- Stale text: [resolved-bodies](adr-resolved-bodies.md) "Arity" (a cold request pays no arity
  closure) and its Summaries "What is left" (arity on a cold `pdd`, conditional on LP), each
  replaced by a pointer here; [query-database](adr-query-database.md) "Consequences" (evaluation
  is single-threaded), replaced by D695.
- ROADMAP: SM's "arity on a cold `pdd`" clause and P6's remainder fold into D694, and D586's
  attribution is run again by D691.
- With D697, if built: `may_read_unlisted` as a question.

## D812 as built: brackets stop where `settle` is not monotone

T1 (D794 as built) needs `settle` then restate monotone in the bracket order.
Rule 4 is not: an argument-area read behind an unfull register section floors
the body (`ArgumentAreaRead`, no register listed past the counts, so a caller
reads "may read any"), and a callee that rises until it fills the section
withdraws that floor, so the body's may-read set falls from any to its
parameters. bzip2's `main` at x86-64 -O2 met it (`arity.rs:154`, "brackets moved
arity 0x40fde0"): `BZ2_bzWriteClose64` floored at `nothing` and at `top`
alike, so `compressStream` read the same in both and was taken stable, but in
the closure's fixpoint the floor was gone and `compressStream` listed fewer
registers past its counts.

`r2ssa::arity::straddles_area_floor(skeleton, low, high)` names the case: no
save area, `low` not full, `high` full with area slots placed. `Brackets`
checks it on the bodies `frontier` checks anyway (the wave and those `rise`
touched), and the first straddle sets `monotone` false for the rest of the
solve: no read body is stable, the steady bodies are checked again once
(`O(V)`), and the reach spreads to every unread body, as `whole` reads it. The
answer is then the whole closure's, by T1's own argument with nothing pinned.
The engine test's shape (`AN_AREA_FLOOR_A_CALLEE_WITHDRAWS`): `q` calls `m` and
`w`; `m` sets the integer arguments, `xmm0` to `xmm4` and a stack argument and
calls `a`; `a` reads `rsi` and that argument, stores it back and tail-jumps to
`b`, which reads them all. `w` is `STABLE_OVER_AN_OPEN_CALLEE`'s `p` over its
open `x`, whose `y` stays unread. With `b` unread, `a` floors at `nothing` (an
area read behind two registers) and fills its section at `top`.
`r2ssa::arity::tests::a_floor_an_unfull_section_gives_is_withdrawn_where_a_callee_fills_it`
pins the non-monotone step; `an_area_floor_a_callee_withdraws_bounds_no_caller`
pins that the brackets read on past it.

## D971 as built (2026-12-31): a hand-on is a matter of bytes

A callee's proven read of a register makes a parameter of the caller where the caller's entry value may still stand there (rule 1).
`dependents_of` followed that entry value through whole values.
Where a register was rebuilt in parts, a load of its low bytes and zeros above them, the chain of partial writes still named the entry value at its base, though no byte of it was left.
`sqlite3AtoF` (external) in sqlite at O0 for AArch64 loads D0 and D1 before it calls `dekkerMul2` (external), and was given two `double` parameters for it, which its callers then handed on.

- **Invariant.** A value carries a feed with the set of its bytes that may hold a byte of it.
  A call's read of a slot is a read of the feed only where the slot's own bytes hold one.
- **Owner.** The byte relation of [adr-byte-relation](adr-byte-relation.md): `Rule::forward` is `Rule::backward` turned round, and a unit test holds the two to each other for every rule.
  `dependents_of` has no table of its own per operation.
  An operation the relation reads whole passes every byte, so an entry value is dropped only where each of its bytes was written.
- **Cost.** One worklist over the def-use edges.
  Each of the `R + A` feeds rises at most 65 times at a value, so `O(65 (R + A)(V + E))`; before it was `O((R + A)(V + E))`.
- **Above the slot.** A callee's row states the slots it reads and nothing about the rest of their registers.
  An entry value in the bytes of such a register that no slot of the convention covers (`Column::above`) is therefore neither read nor ruled out, and the caller's list is a floor with the cause `HandedAbove`.
  The value is the whole register's, since the slot's own may be older than the last write above it: at a call its `CallUse`'s, and at a tail transfer, which mints none, every definition of the register that reaches it, a call's clobber included.
  `sc_both(double x, double *p)` (external) hands `x` on in the upper half of XMM0 to a callee that reads both halves: its list says "at least".
  At a call, A1 refuses the list where neither the slot nor that floor is there.
- **Limit above the slot.** There is no floor where the caller writes only the slot's 8 bytes, since the upper half is then no value, nor where the callee reads the upper half alone, since its row lists no slot. Both are older than D971.
  At a tail transfer two more shapes get none (D973), on the base as well. It mints no `CallUse`, so its registers are rebuilt by a walk back to the last writes over each slot. The writes over the slots are listed per block once, O(ops × R), and each tail transfer walks those lists, O(R × (blocks + writes)): a made-up body with 800 tail calls costs 56.0 billion instructions against 50.3 on the base, 1.11.
  That walk starts again at each tail transfer, O(T × (blocks + ops)) for T of them, which a call's `CallUse` does not need.
  A body that writes XMM0 in halves and never whole (`movlhps xmm0, xmm1; movsd xmm1, [rdi]; jmp g`) has no wider register than the slot, and the upper half is not asked for.
  A body whose callee disagrees with its declaration at the jump may print `void` although it hands on untouched registers.
  A register that still holds its own entry value adds nothing above its slot: all its bytes belong to that slot's one parameter, which the slot's feed states where the callee reads the slot.
- **The witness by the same bytes.** A1 (D730) follows a result lane by the bytes `handed_back_roots` leaves, as recovery does.
  Before, it took each root whole and failed a right function that writes over the entry's bytes before it returns or calls (`movzx edx, cl; mov dl, 5`), also on the code before D971.
- **Limit.** A value stored to the frame and read back counts as read whole, in recovery and in A1 alike, so a parameter too many may stay.
- **What A1 does not see.** A1 compares the settled list with its own witness of the entry slots read; it does not compare the printed header.
  A header `void` beside a refused call, and an entry value that recovery and the witness both lose (the lower half of D2 after `ld1 {v2.s}[1]`), pass it.
  A tail transfer mints no `CallUse`, so there A1 reads recovery's own columns and is no second witness.
- **Left.** A register that one branch writes and a later, correlated branch reads is still a parameter: the walk joins paths and does not relate their conditions (`sqlite3AddColumn` (external) at O2, R9 and the flag in R11).
