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
- As built (D692): a name carries `text_hash`, a fixed `const fn` of its bytes, and no id; `Hash`
  and `index_hash` read it, `Ord` the text, `Eq` the entry. It is not an identity: a collision
  costs a probe, never a merge, since the table and every map compare the text or the entry. The
  table is 64 shards by the hash's high bits. A shard's probe table holds `&'static` entries in
  `once_cell::race::OnceRef` slots (one atomic pointer, set once), at most half full, doubled by
  copy under the shard's lock; entries are written into 256-entry chunks that never move. A hit
  is one slot load, one deref and one comparison, no lock and no `unsafe` of ours; a miss retries
  under the lock, which keeps one entry per spelling. A superseded table is kept, since a reader
  may hold it, so slots cost at most twice the live table, 8 bytes each. There is no count cap:
  only allocation failure ends growth.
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
