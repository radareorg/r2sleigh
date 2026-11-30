# ADR: the cold closure — arity settles apart, preparation runs in parallel

Status: proposed (ROADMAP round 19: D689 to D699; restates D23 by ruling; amends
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
- The closure is the arity half of the owner graph. `bodies()` chains `arity_owners`, so a body
  that hands an untouched argument slot to a callee of unproven arity makes that callee an owner,
  and `Resolved(f)` waits on `Resolved(g)`: a whole re-preparation (69 ms) that recurses and runs
  `state_asked` again. Owner edges counted in `bodies()`, before the import filter and with
  repeats: arity 5,434, result 1,468. With the
  arity edges dropped (A/B, reverted): `resolved` 1, `callee-reads` 54, `walked` 68, 7.3 s, the
  survey's floor.
- The fact is needed. Of 138 functions (bash, pigz, bomb, 0pack), 7 move without the edges, and
  each, read against disassembly and source, loses proven precision: an exact arity or a rendered
  call (bomb `secret_phase` and `phase_defused`, 0pack `0x6c2730`, bash `0x63a60`, `0x7b380`), a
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
- A pinned body settles to what it reads alone and names no callee, as `arity_owners`'
  all-or-nothing rule does today.
- **One call model, whoever prepares the body.** A call to a walked body kills its convention's
  clobbers less the kept set the callee's held `Summary` states (D320, D363), as the root's
  `read_callees` states it today. The columns then do not depend on which callees are owners.
  The price: an alone read now asks `Summary` of each walked direct callee, so it pulls lift-grade
  rows (`RegisterEffects`, hence walks) over the callees' pruned pending cone.
- D693 is recovery's internal refactor, and the skeleton stays private to r2ssa; D694 exports it
  as its first reader outside recovery.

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
  arity. The statement carries `Premise::ClosedWorld` in `mapped`, as an assumed member's does
  (D592). No resolution asks `Resolved` of an arity owner.
- A body is resolved again only where its settled arity, a result owner or the closed decision
  moves it.
- `Component` is Tarjan over result edges. A cycle's fixpoint tracks results and writes only.

### 4. Alone preparations run in parallel

- **Purity by type.** `native::Program` splits. `AloneProgram` holds what an alone read asks:
  `body::Program`, `name_at`, `import_at`, `control`, `holds_static_data`, `holds_code`,
  `places_function`, `extents`, `language_at`, `load_base`, `site_convention_at`, `target_at`,
  `frame_saves` and `kept_at`. `Program` adds the resolution callbacks: `closed_result`,
  `read_callee`, `callee_statement`, `callee_writes`, `reads_at` and `note_rebuilt`. The alone
  path takes `&dyn AloneProgram`.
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
  `^C` is the mode's key, and exiting would leave the terminal raw.
  r2s-tui: a newer rendering, graph or list key stops the one in flight; a request sent while
  one runs that no pane shows stops it, since the worker is serial (a glance away that asks
  nothing leaves it running); a command (`:`, `z`) stops every one in flight, as its answer makes
  them stale; leaving, however the drawing thread ends, stops every fetch, command and seek by
  name. A write is never stopped.

### 7. Conditional: a ceiling on what a call may read

Built only if D691 measures it net-positive.

- **The row.** r2ssa states each body's lift-grade entry reads: the argument lanes read before
  they are written, with calls killing nothing. The top is reached at an indirect call, an
  unresolved transfer, a `CallOther` or a tail to an unknown target. A known tail adds its
  target's reads and argument area. `AL` and `x8` are named lanes.
- **Composition and carrier.** r2engine composes the rows over the call graph, a least fixpoint
  over unions. `CallReads` carries the result as a `Negative` (`ReadCeiling`, under
  `Premise::ClosedWorld`, guarded by `compile_fail`).
- **One question.** Every reader of `may_read_unlisted` asks `may_read(slot)` of the boundary
  instead, so a slot outside the ceiling is never handed. The readers: the probe, `handed_to`,
  `homed_in_its_home`, deadphi, interproc dependence (twice), interproc and obligation.
- **Cost.** Killing nothing is sound without the ABI premise, but it makes the cone the reachable
  call graph. Its rows come from the survey's walk (D611) or a batch.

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
5. Premises: a settled statement rests on `Premise::ClosedWorld` and the premises of the rows it
   read, as a resolved owner's mapping does (D592).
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
| D690 | Cold cases timed: vim `0x1d52a0`, pumasim `0x23fdf0`, 0pack `0x62ecf0`, bash `pdf @ 0x1e1d0` | instructions at W = 1, wall at pinned W, RSS, work counts in `stats_baseline.txt` |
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
r2ssa recovery's reach for every slot at or past the alone count and every hole, counters on
`View`'s `Program` methods, survey phases, a lift-grade ceiling fixpoint and a spec-load test.
Wall, RSS and instructions come from the build with probes compiled but off, with the four cases
run at once. Self times come from the same build with probes on (+2%). Heap peaks and the
per-preparation pairing come from the `alloc-count` build (+20%). A heap peak is live heap above
the compute's start, nested computes included, not RSS. Perf ran at 49 Hz with dwarf chains; 35%
of samples reach a `compute` frame, so its splits are only indicative.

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

Perf splits both preparations alike: the seal 27–39%, lifting 19–24%, r2types' type analysis
16–19%, `PreparedCalleeSummary::derive` 14–17%. No cost is intrinsic to a resolution.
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
| skeleton re-walks (`Walked` is `Newest`; about 1.1 ms each) | 1,323 | 175 | 30 | 598 |

The rows were counted after the request, so this is the marginal cost over the rows today's
result side already holds; §3 may ask them in another order.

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

| Specification | Alone, per thread | 8 threads at once, median | 64 threads at once, wall | 64 threads at once, RSS |
|---------------|------------------:|--------------------------:|-------------------------:|------------------------:|
| x86-64 | 86–95 ms, 34 MB | 133 ms | 1.5 s (median 1.3 s per thread) | 1.6–1.7 GB |
| AArch64 | 133 ms, 30 MB | 90 ms | 0.26–0.35 s | 1.2–1.5 GB |

53% of the 64-thread x86-64 load is kernel time under `operator new`: page-fault and `mmap`
contention. The test binary allocates with glibc malloc, and libsla's C++ allocations bypass
r2s's mimalloc too, which is not verified in r2s.

**(7) D697's ceiling.** The probe is a lift-grade entry-read fixpoint over register lanes. Calls
kill nothing. The top is an indirect call, a call with no transfer, an unresolved transfer, or an
import that declares no exact list; a declared import reads its listed registers. It models no
argument area and no `AL` or `x8` lanes. Treating `CallOther` as the top or as a plain read gives
the same counts.

| | vim | pumasim | 0pack | bash |
|---|---:|---:|---:|---:|
| floors with only `HandedOn` causes; discharged | 892; 162 | 113; 15 | 22; 6 | 352; 46 |
| §2 closure, without the ceiling → with it | 1,323 → 1,103; SCC 619 → 617 | 175 → 151 | 31 → 23; depth 4 → 2 | 599 → 523 |
| alone CPU saved | 0.93 s | 0.08 s | 0.03 s | 0.33 s |
| ceiling cost: bodies walked + imports; time | 2,383 + 164; 2.7 s | 1,868 + 204; 1.8 s | 118 + 56; 0.3 s | 975 + 191; 0.9 s |
| bodies whose ceiling is the top | 48% | 50% | 36% | 49% |

The ceiling costs more than it saves on every case, so D697 is a no-go for round 19. The 162 floors
it makes exact on vim are precision, and that is OR6's question, not a cost. Measure it again
against D693's `settle`.

**Not measured.** The settle differential needs D693's `settle` and moves to that item's gate.
The monotone survey rounds need §5's scheduler. The full W = 64 run waits on D695.

### Wall budget at W = 64, and recommendations (rulings needed)

vim, from the self times above:

| Part | After D695 as written | After D696 as written | Needed for 4 s |
|------|----------------------:|----------------------:|---------------|
| survey walks and resumes | 2.9 s | ~0.1 s | as D696 |
| table queries | 4.0 s | 4.0 s | on the pool |
| reference index (asked by the closed world, not `afi`) | 5.9 s | 5.9 s | per body on the pool, or read from the survey's walks |
| skeleton walks gathered on the database thread | 1.4 s | 1.4 s | walks on the pool |
| skeleton preparations | 4.9 s (levels) | 4.9 s | an asynchronous `Db::batch`: 1.3 s |
| result side (`site-fates`, `register-effects`) | 2.1 s | 2.1 s | on the pool, or asked once |
| 64 spec loads at once | 1.5 s | 1.5 s | load per worker in the background, or share |
| total | ≈ 23 s | ≈ 20 s | ≈ 3 s |

1. **Targets.** "vim cold ≤ 10 s at W = 64" (D695) and "≤ 4 s" (D696, exit) cannot be met as
   scoped. Either D695 and D696 grow by the parts in the last column, or the targets become
   ≤ 25 s after D695 and ≤ 20 s after D696, with 4 s moved to a later item. Dropping `afi` from
   the case would not help, because `pdd` asks the reference index through the closed world.
2. **`Db::batch` streams.** A body is prepared as soon as an edge names it, not level by level:
   on vim the critical path is 1.28 s against 4.9 s by levels.
3. **OR3 against memory.** At W = 64 the specification alone holds 1.6 GB, about 6× today's
   whole request, and alone preparations peak at up to 116 MB each. Either `anal.threads`
   defaults to fewer threads, or workers load lazily and D588's gate counts them.
4. **D697: no-go** on cost. OR6 stays open as a precision question.
5. **D694's gate** names vim's 619-member component beside the 7 A/B functions. Of today's 1,446
   vim alone reads, 289 lie outside §2's closure (`state_asked`, `IncomingWrites`). D694 deletes
   them.
6. **D696** takes no parallel sort, because the reference index sorts nothing on these paths. Its
   cost is relifting per body.

## What it deletes

- In `resolved.rs`: `arity_owners`, `arity_open`, the arity half of `member_owned`, the count and
  floor of `Assumed` and their raise, the exact-arity clause of `proves()`, and the arity chain in
  `bodies()`.
- `Resolved` asked of an arity owner (618 computes on vim), and the callee reads the component
  did not ask (1,447 − 910 = 537 on vim, from `state_asked` and `IncomingWrites`); the A/B read
  1,393 fewer.
- `Walked`'s `Newest` re-walks of skeleton bodies inside the closure: a batch walks each one once.
- In r2ssa `name.rs`: first-seen ids, the global `Mutex` and the `u32::MAX` saturation.
- The call model that depends on the asker (`record_reads` stating kept only for owners).
- Stale text: [resolved-bodies](adr-resolved-bodies.md) "Arity" (a cold request pays no arity
  closure) and its Summaries "What is left" (arity on a cold `pdd`, conditional on LP), each
  replaced by a pointer here; [query-database](adr-query-database.md) "Consequences" (evaluation
  is single-threaded), replaced by D695.
- ROADMAP: SM's "arity on a cold `pdd`" clause and P6's remainder fold into D694, and D586's
  attribution is run again by D691.
- With D697, if built: `may_read_unlisted` as a question.
