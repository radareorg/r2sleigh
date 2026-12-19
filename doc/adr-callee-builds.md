# ADR: a callee is built once and its owners' statements update the build

Status: built 2026-11-12 (D226, D286 to D289). Owners: r2ssa `TrustedConstruction` and `BuildKey`, r2engine `resolved.rs`.

D573 (round 14) deleted the build search this ADR's decision describes (`built_resolved` (history), `callee_built` (history), `built_read` (history), `resolve_built` (history)): every request now resolves in the closed world (doc/adr-resolved-bodies.md, "One world"), which reads each callee alone and then again against its owners, so `Demand::Result` had no reader. `BuildKey` and the kept build of `restate_against` (D289, D365, D441) stand. D586 measures what the closure pays.

## Problem

A cold `pdd` prepared a callee twice where an owner's statement moves its result ([result-side](adr-result-side.md), D226). `CalleeReads` prepared it alone, and `outside_resolved` prepared it again against the owners that read named. On pumasim `pdd @ 0x23fdf0` S36's float-lane walk made `0x2312c0` (810 blocks) wait on `0x3f0010`, and the run went from 19.91 G to 24.46 G. The two preparations differ only in what the owners state.

## Decision

A cold `pdd` resolves a callee's result from one build of it. What a preparation is, by its stages:

| Stage | Reads of the callees | On an owner's statement |
|---|---|---|
| Lift and capture | none | kept |
| Build (CFG, phis, renaming, promotion, the decided checks, `prepare`) | `BuildKey` | kept where the key is equal, else run again |
| Provisional prep facts | none (the build alone) | kept with the build |
| Recovery (`recover_interface`, its fact collection) | every call-site interface | run again |
| Seal, collect, `CalleeFacts::derive` | the recovered interface | run once, on the stated build |

The owners:

- r2ssa `TrustedConstruction` is a function built and recovered, before its seal. `restated` takes other callee evidence and returns the construction against it.
- r2ssa `BuildKey` is everything the build reads of the callees. Its parts: the carriers a call defines, the carriers a callee keeps among them, a result carrier a call does not already define whole, the return-address proof, the security check, the narrower result widths, each call's argument area, the re-entering callees, the unstated imports and the premises.
- Slot promotion records whether its answer read an argument area (`argument_areas_read` (history): a frame address stored at or above some call's stack pointer). The areas compare only where it did. An owner's statement bounds its call's area, so without the record every restated function with a call to its owner would build again (10 of 38 on pumasim).
- r2engine `built_resolved` (history) (`resolved.rs`) walks the owners depth-first for `Demand::Result`. It builds a function alone, resolves the owners its build names, then updates the build with their statements (`built_read` (history)). A function with no owner, or whose owners prove nothing, is sealed alone and its read deposited as `CalleeReads`. The builds held are those on the path: O(depth) builds, each dropped when its function closes.
- `Demand::Arity` (`aa`) is unchanged: the alone read is the `CallBoundary` supply there (D317).

## Invariants

1. A restated construction equals `construct` over the same lift and evidence. Equal keys give the build equal inputs, so it holds by construction. A debug build checks it: `restated` builds both and compares the function, the machine context, the provisional facts, the body boundary and the premises, and panics on a difference.
2. The owners a build names are the owners its alone read names. They can differ where the alone resolution is not its first build: a second seal for folded text or a declared frame, or a collection that refuses. `close` pays for the alone read and compares where the stated resolution took a second seal, and always in a debug build, which counts a defect. A difference leaves the function to the component's path. Any owner set is sound, since each owner's read is a true statement.

## What runs again

- A callee that keeps a register a call would define removes `CallDefine`s. Renaming, phi placement and every pass after them read those definitions, so the build runs again from the held lift (6 of 38 restated functions on pumasim `pdd @ 0x23fdf0`, 1 of 4 on 0pack `pdd @ 0x62ecf0`).
- Recovery runs again on every restated function. Each phase of its collection takes the machine context, whose call-site interfaces the owner's statement changes (D289).
- An owner cycle, or an alone read that names other owners than its build, leaves the function to `Component` and `least_fixpoint` as before (0 on both commands).
- A callee resolved against owners holds no `CalleeReads`. A later listing that asks its pointer parameters computes `CalleeSummary`, one alone preparation.

## Two costs beside it

- Recovery derived every certificate and read one family, the return controls (`recover_interface.rs`, 3 reads). `Certified::ReturnControls` derives that family alone. A certificate pass that exhausts no longer refuses at recovery; the same pass runs on the sealed function and refuses there.
- `append_call_boundary_defs` initialized every clobbered identity at every call: 3 hashed lookups and 2 `String` clones each. `RenameContext` kept an identity's stack, discriminator and counter in three maps. One `Versions` per identity now serves a read or a write in one lookup, and a call initializes an identity once per function. This is the cost S16's +0.46 G on pumasim `aa; pdd` pointed at: the #371 profile puts `init_identity` under `append_call_boundary_defs` at 150 of 8,253 samples, and the build count is equal at #370 and #371, so the cost is per call, not per preparation. S16 did not change `rename.rs`.

## Measured

Release, Mac, instructions retired in G, median of 3 under one `heavy.sh` lock. Output is byte-identical to master on the four commands.

| Head | pumasim `pdd @ 0x23fdf0` | 0pack `pdd @ 0x62ecf0` | bash `aa; pdd @ 0x2e630` | pumasim `aa; pdd @ 0x3b6b20` |
|---|---|---|---|---|
| master ca413c45c | 23.96 | 15.46 | 14.42 | 64.48 |
| The head without D287 | 20.32 | 15.24 | 14.33 | 63.45 |
| The head | 19.49 | 14.83 | 14.34 | 63.45 |
| Bound | 20.32 | 15.69 | 15.43 | 64.46 |

- pumasim cold builds 123 functions where master builds 155; 9 are built twice (the 6 above, and 3 of 1 to 3 blocks whose alone resolution seals again). `0x2312c0` is built once: its 2 owners keep its build.
- Single runs of the steps on pumasim cold: no alone seal or collection, 22.14 G with 4 builds kept; result carriers a call defines whole and promotion's area record, 20.76 G with 32 kept; one lookup per renamed read or write, 20.65 G.
- The profile of the head before D287 (samply, 1,460 samples) put the second recoveries at 90 samples (6.2%), recovery's collection at 320 (22%) and its certificates at 60 (4.1%). D287 measures 0.83 G on pumasim cold. Under `aa; pdd` recovery is 24 of 8,253 samples, so D287 does not move those two commands.
- An exhausted certificate pass was not observed: 0 of 2,459 compared outputs differ.
- Peak RSS on pumasim cold is 235 MB against 246 MB.

## Checked

- Release, master against the head, cold `pdd` of every function of the 23 census fixtures (369 functions), of 30 aarch64 builds (1,214 functions), of 200 functions each of bash, ls, pumasim and 0pack, and `aa; pdd` of 30 each of bash and ls and 8 each of pumasim and 0pack: 0 outputs differ. The aarch64 builds restate no function and leave 3 to an owner cycle.
- A debug build, cold and traced, over pumasim `0x23fdf0`, 0pack `0x62ecf0`, 79 functions of bash, 69 of ls and 6 large pumasim functions: 160 builds kept and compared with a rebuild, 21 rebuilt, 0 differences, 0 defects, 0 cycles. The census fixtures restate no function cold: none has a callee whose owner proves its result.
- `crates/r2engine/tests/engine/builds.rs`: a kept build (`frees` calls `free`, so it keeps no register a call defines), a rebuilt one (a leaf that keeps every register but its result), and the root rendered the same after its callee was rendered first.

## What a call writes (D376, D377; `rd3-exit`)

A call's stack writes are their own fact, `CallReads::writes`, beside its reads (`CallReads::stack`). Before, D369 bounded what a callee writes by what it reads, so a callee writing above its parameters (`mov dword [rsp+0x10], 0; ret`) rewrote its caller's slot behind a promoted value.

| Callee | What the call may write |
|---|---|
| A complete, fixed declaration (an import's cited row, a typed indirect call) | its argument area; a variadic one, any byte, since its site's tail is not counted |
| A walked body with a statement | `FramePoints::call_writes`, read with the sealed context: the frame walk's stores at or above the entry pointer and its calls' write areas, moved past what the transfer spends (one address or none where no return mechanism is stated) |
| The body itself (a recursive call), or a member of a cycle's fixpoint | its own writes with the self call stated none, kept only where a second round agrees; a cycle member's writes (`Assumed::writes`) rise once from none to its read's, and a second move bounds nothing. Rounds are therefore at most two, whatever the frame's size (`native::a_self_call_whose_writes_move_each_round_bounds_nothing`) |
| Anything else, or a body whose frame address escapes, whose opaque access may write, or with an unplaced or unstated call | any byte up to the caller's entry pointer |
| A body with a tail transfer (D381) | its tail callee's statement at the transfer's pointer, as a call there would be; no bound where the target states none, the source names no site (a conditional or register jump out), or a self call's writes move up past what the transfer spends |

A tail transfer hands its callee every register: a frame address one holds where the transfer runs escapes. A body that never reads its stack pointer still has its transfers at the entry pointer.

The writes are read at ask time from the frame walk's stores and call bases and the sealed context, so a kept build holds no stale bound. `BuildKey` holds each call's read and written areas. A kept build compares them only over what they decide: a read area over the places holding an address (`handed`), a written area over the places only `rewritten` keeps (slot promotion records them) and the bytes above the entry pointer; a call at an unplaced base reads and writes the whole frame either way; a body with a call to itself compares every written area. `by_area` (history) is deleted: every x86-64 return load met it, so a restated function was compared on every area.

D376's asks: the walk names each unstated call whose writes kept a loaded place (`FramePoints::rewriting_calls`, tail transfers excluded). The convention seal and every tier-2 resolution (`Stated::asks`) state those callees' reads from their alone read, their writes from `IncomingWrites` (D441, below), and build again. An alone read (`CalleeReads`) asks none, so a statement never reads a statement. Cold callee builds (`built_resolved` (history)) do not ask yet.

Measured (Mac, instructions retired, median of 3, base `a2ad45017`): cold pumasim `pdd @ 0x23fdf0` 19.84 to 20.25 G (+2.1%; the rd3 merge alone 21.28 G, `0x2312c0` rebuilt); 20 restated functions rebuild where the base rebuilt 10, each because an owner's statement frees a place an unstated call kept.

## D289 as built (`rd5-recovery`)

Recovery's collection has 7 phases that read no callee statement: addresses, call sites, predicates, values, the `ValueContent` base, and (with no interface, as in recovery) declared slots and live-out. They read the build through `semantic::BuildFacts`, which exposes the shape (`cfg`, `domtree`, `block_addrs`, `root`, `entry`, predecessors, successors, dominance) and 6 context reads (`stack_pointer_carrier`, `register_projection`, `raw_call_site_at`, `is_tail_call_site`, `slot_target`, `callee_linkage`). It exposes no `call_passes` (the 6th Δ channel: `set_callee_passes` rewrites it on a kept build), no `function_interface`, no `frame_points`, no call-site interface, call reads, statement, reach, writes or member site. The Dylint `build_facts_reads_a_callee_fact` (deny) rejects any other read in `build_facts.rs` and any `BuildFacts` method returning the function or the context. One decided fact crosses: the address phase reads `FramePoints::unwritten` (D738), and `FrameWalk::restate` keeps a build only where it is unchanged.

- `construct` collects `StaticPrefix` (addresses, call sites, predicates, values as `Arc`, the content base) once per build and holds it in `Reuse` beside `Provisional`; it drops at the seal. A kept restatement borrows it, so its second recovery runs only the dynamic phases. Each collection copies the content base before `declare_same_content`: `O(V)`.
- Live-out without a stated result is `FunctionLiveOut::unstated` (`O(blocks)`, every returning block unresolved), which `compute` with no storages now returns; declared slots are empty there.
- The sealed collection keeps computing every phase: its interface makes declared slots and live-out dynamic.
- Equivalence: the 4 static phases and the base read only `BuildFacts`, the held `Provisional` and its graph, all equal on a kept build. The debug `difference` in `restated` stays the oracle.
- Cost: Θ(C_dyn + T) per second recovery, where it was Θ(C + T); s = 0.225 to 0.255 of the round-2 collection on pumasim cold (round5-measure item 4), about 0.15 to 0.17 G. Peak RSS rises at most 3.9 MB.
- Meter: `AnalysisStats::static_prefixes` counts each collection (a metered `SsaWorkControl::static_prefix_built`); `restated`'s debug oracle runs unmetered. `builds::a_kept_build_collects_its_static_phases_once` reads 8; the parent's flow reads 9.
- Step B (re-solving the region a changed site reaches) is D420.

## D365 as built (`rd5-recovery`): rebuild only where a decided output changes

The frame walk factors into propagation and a decision. Each round's propagation (`Walker`) reads no callee: a `CallUse` handing a frame address to a callee's position records the sink (callee, position, value) instead of escaping it, and the round ends in a `RoundTable` (evidence-free escapes, opaque accesses, the dynamic frame, incoming stores, call bases, each stored address with its widest access, accesses, carriers, and promotion's `PlaceFacts`: saves and each candidate's width, overlap, save and declared bits). The decision (`decide`) reads the table, the walk's `WalkSite` (calls, entry edge, what a transfer spends, the lifted successors) and an `Evidence` view that exposes only `callee_reach_at` and `call_reads` areas. It takes no `SSAFunction` and no `SourceMachineContext`. A fresh walk is propagation then decision; a restatement is the decision alone over the held tables.

Keep rule (`Prior::kept`):
1. A `BuildKey` part other than `upward` and `areas` differs: build again (E_A or an unverified part moved).
2. All parts equal: keep, no decision runs.
3. Only `upward` or `areas` differ: decide every held round, the no-carrier round included. Keep where each round promotes the same places with the same `unplaced` flag and the final points' projection (`unplaced`, the set of `at` over escaped and opaque points, what `names` reads) is equal; the kept function takes the decided `FramePoints`. Otherwise build again.

`same_where_asked` (history), `same_where_read` (history), `areas_alike` (history), `differing`, `Places`, `asked_reach` (history), `held_places` (history) and `rewrite_decides` (history) are deleted. The `FrameWalk` (tables per round) sits in `Reuse` beside `Provisional` and drops at the seal.

- Equivalence: propagation is deterministic and reads no evidence, so equal raw SSA and an equal carried set give an equal table; the decision is pure, so equal promoted sets give equal next rounds; C reads `FramePoints` only through `names` (`stack_protector.rs`). The debug `difference` in `restated` stays the oracle, and now runs unmetered.
- Cost: Θ(rounds x |D|) per restatement, |D| = O(sinks x 64 + calls x places + (B + E) K log K + places x points log saves), with no propagation. The bound Ω(changed coordinates read) is not met: a reach flip still decides every round.
- Meters: `AnalysisStats::frame_walk_steps` (value visits) and `frame_decision_steps` (sink points and candidates). `builds::a_reach_that_moves_no_decision_keeps_the_build`: `middle` hands its slot to `clear`, which turns upward, and also stores it; 0 rebuilt and 34 walk steps where the parent rebuilt (47 steps; checked by rebuilding wherever `upward` moves).
- Measured (`R2S_STATS=1`, release, Mac): cold pumasim `pdd @ 0x23fdf0` rebuilds 10 to 6, `pdd @ 0x4baf30` 10 to 7, the 50-function session 48 to 25, 0pack `pdd @ 0x62ecf0` 2 to 1; `aa; pdd` cases 0 both. Outputs byte-identical on the four timing commands; debug cold pumasim and 0pack run the oracle on every kept build with no difference. Timing in `timing-table` terms: cold pumasim -1.47%, 0pack -0.46%, bash and pumasim `aa; pdd` within 0.1%. Peak RSS on 0pack `pdd @ 0x62ecf0` 235.7 to 243.4 MB (+3.3%): D289's held prefix 2.3 MB, D365's held round tables 5.4 MB; pumasim moves under 0.4 MB.
- Open: no engine test has a restatement whose decision moves (`restate` returning `None`): `call_boundary::a_build_a_callee_s_statement_moves_is_counted_rebuilt` builds again with no held build, and an x86 owner-frees-a-place fixture did not restate (its callee's writes reach the first build). The case is covered by the debug oracle only.

## D441 as built (`rd7-writes`): a callee's writes composed over its write-blocking calls

**Fact.** A walked body's incoming writes are its own stores at or above its entry pointer, plus each call's and each source-correlated tail's stated spans shifted by the call's base. The summary carries writes and nothing else: no interface, no reads, so no caller build sees another statement of the callee (the probe's full statements lost hashes `main`'s `combined` to `CallNotRendered`).

**Owner.** r2engine's `IncomingWrites` query (`program/writes.rs`), keyed by body, held. r2ssa states each body's bound before its blocking calls are stated: `FramePoints::incoming_bound` gives a `WritesBound` (`call_reads.rs`): the fixed spans, the self calls' bases, and each blocking call's base and target (a direct call or a correlated tail nothing states). `WritesBound::solve` is the one composition (`writes_bound`'s rounds, `own_rounds`); `PreparedCalleeSummary::incoming_writes` is `solve` with nothing stated. `FramePoints::call_writes` is deleted.

**Algorithm.** One condensation of the write-dependence graph from the asked body (D412's `Reached`; edges are the bound's blocking targets, imports excluded), `O(V + E)`. Components close callee first. An acyclic one solves each member once against its callees' answers. A cycle assumes `StackWrites::cycle_seed()` (no write) of every member, solves each member once against that assumption, and is accepted only where every member computes the seed; otherwise every member is `None` (refusal evidence `incoming-writes`). A held body ends the search: its component was solved whole, so a second root reaches the same members and the same answers, whatever order the roots are asked in (`a_write_cycle_asked_from_either_root_first_states_one_summary`). Every answer the search solved is deposited; a stop or a query cycle holds none. Cost: each body's bound is solved once per program, `O(calls x spans log spans)`.

**Proof of an accepted cycle.** The assumption satisfies the fixpoint equation (each member's computed writes equal it). Induct on the depth of a returning execution's activations inside the component: the deepest calls no member, so it writes its own stores and its callees' stated writes, inside its summary; an outer one writes its own stores and its calls' writes shifted, inside its summary by the equation. A call that never returns reaches no later load.

**Why no member is rebuilt.** The bound is read off the body's alone build. That walk takes an unstated call to write the whole frame below the entry pointer (`call_events`: "Unbounded, it is still this frame's: it ends at the entry pointer"), so its points hold for every callee whose writes stay below the call's frame. `solve` refuses a substituted span that reaches the entry pointer (`a_composed_write_past_the_entry_pointer_bounds_nothing` (history)), so every composed answer stands on points walked under a weaker assumption than the one substituted. The dry run restated each member; this build moves the same 5 census records.

**Readers.**

| Reader | Writes it states for a callee |
|---|---|
| `aa` root build (`read_callees`, `World::Closed`) | the callee's `Resolved` read; where that bounds none, `IncomingWrites` |
| Tier-2 asks and the convention seal (`state_asked`) | `IncomingWrites` (the depth-one alone read's writes are deleted; its reads stay) |
| An owner stated to a tier-2 build (`Callees::state`) | the owner's `Resolved` read |
| A cycle member in `least_fixpoint` | `Assumed::writes`: rises once from none; a second move bounds nothing |
| A self call | the body's own two rounds (`own_rounds`) |
| A cold build (`World::Open`) | the callee's read; nothing asked (D376's open item) |

**One answer on two paths.** A body in a result cycle and a write cycle has two: `Assumed::writes` and `IncomingWrites`. `IncomingWrites` accepts only the seed, and where it does, the fixpoint seeded at the same assumption computes the same seed for each member, so the two never state two different bounds. Where `IncomingWrites` refuses, `Assumed` may still accept a stable non-empty set; the root reads `Resolved` first, so it takes that. `a_result_cycle_and_a_write_cycle_state_one_answer` reads one body down both paths (`rootA` through `Resolved`, `rootB` through `mid`'s ask). Folding the two into one owner stays D414's.

**Scope.** The ruling put the query at D376's ask sites. Three of the four records (zig aarch64 `float_calls`, `float_moves`, `float_returns` `main`) call bodies whose closed world decides nothing (`call_store`, `forward`), so `closed_alone` returns their alone read and no ask runs. The `aa` root asks instead, for each callee whose own read bounds no write. A cold build (`World::Open`) never asks: cold pumasim `0x23fdf0` builds 108 frames, cold 0pack `0x62ecf0` 24, as before. A tier-2 ask of every write-blocking callee was built and removed: it moved no record the root's ask did not.

**Tests** (`tests/engine/native.rs`). Red on the parent: `a_place_past_a_mutual_recursion_that_writes_nothing_folds`, `a_place_past_a_callee_whose_callee_writes_nothing_folds` (the root's ask: with it off only this test fails, so the tier-2 path and `Resolved`'s each state their answer alone), `a_write_cycle_through_a_correlated_tail_folds`, `a_write_cycle_asked_from_either_root_first_states_one_summary`, `a_result_cycle_and_a_write_cycle_state_one_answer`. Default-deny, each a load, each with a killed mutant: a member storing into the root's place; one writing above it (`a_write_cycle_whose_writes_differ_from_its_seed_bounds_nothing`, kills accepting a cycle without the seed check); an indirect call (kills skipping an unblockable call); a call above `least` (kills the base filter); an uncorrelated tail (kills skipping a transfer with no site); a composed span past the entry pointer (kills the guard).

**Measured** (`rd7-writes`, against `bd9a515b3`). Goldens differing from master 28 to 24: `shape_recurse_mutual` and zig aarch64 `float_calls`, `float_moves`, `float_returns` `main` equal master, shapes `main` 0x402206 moves its `shape_recurse_mutual` prototype to master's; 0 records leave master; hashes 0x401050 unchanged. DecBench 2,621: floors 873, `<< 32` 36 functions / 53 sites, refusals 2, residuals 7,482 held; loads 39,426 to 39,354, stores 24,107 to 24,059 in 25 functions, each a spill reloaded past a call whose callees' callees now compose. Equivalence held record by record: x86-64 744 equal, aarch64 749 (graded by time on contabo). Cost, contabo perf instructions:u, median of 3: cold pumasim `0x23fdf0` -0.05%, cold 0pack `0x62ecf0` -0.05% (frames 108 and 24), bash `aa; pdd @ 0x2e630` +0.00%, pumasim `aa; pdd @ 0x3b6b20` -0.01%; pumasim `aa; pdd @ 0x23fdf0` +1.81%, its alone reads 271 to 352 and frames 376 to 457, the bodies the composition reads. The summary holds the solved writes where no call blocks them: solving the bound on every read cost cold +0.11% and +0.13%.
