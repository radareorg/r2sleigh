# ADR: every layer verified, and the root causes behind 2026-10's defects

Status: accepted (2026-10-15); D34 to D39 and D41 in [ROADMAP](../ROADMAP.md); D43 to D45 added 2026-10-17

## Context

Most of the deep defects fixed in October 2026 share one cause. A layer the
engine trusts had no independent check, so its errors reached the output and
were found by chance.

| Defect | Layer trusted | Found by |
|---|---|---|
| Ghidra's C++ engine 3,928 commits behind its specifications (#280) | vendored engine | a crash whose fix upstream already had |
| `ParserContext` written past its fixed arrays (#278) | Sleigh parser | `pd 2000` on one binary |
| a backward `blx`'s `globalset` leaking into the next decode (W2, #277) | Sleigh context | a listing compared by hand |
| FCVT saturation and fraction bits; x86 AF; `lodsd`; unhidden scratch registers | specifications | the AArch64 CPU oracle, the AO register gate |
| BE32 ARM decoded little-endian (W26, #282) | container byte order | the audit |
| a label inside an instruction naming the op before its own (#280, #281) | the lift's own passes | review, twice |
| 1,477 census lines renamed by a resync | temporary names | every spec change |
| a recursive function's arity left a floor (#279) | r2ssa's arity evidence | equivalence |
| a register only a conditional write defines never merging, so a `cmpxchg` retry or a 64-bit `cmovcc` loop reads its pre-loop value on every pass | SSA construction's def sites, a stale copy of `R2ILOp::output()` | reading the atomic item's output, once a LOCK residual stopped hiding it |
| an op property restated outside r2il behind a wildcard arm, which drops each operation added later: phi placement's `output()` (#287), and the trap, store and read-only lists D41's audit found; the same for `SSAOp`'s calls, where the stack-protector check matched a direct `Call` only and missed a `-fno-plt` `CallInd` | each crate's own op classes | #287, then the `r2il_op_property_outside_r2il` and `ssa_call_class_outside_op` Dylints (D41) |

Every fix that held came with a gate: the CPU oracle, `diff_r2`, AO's register
sets, `decode_sweep`. D31 already states the rule ("every layer has an
executable oracle"). This ADR lists where the rule is not yet met, and the
structural decisions that close each gap.

## Layers and their verifiers

| Layer | What it states | Verifier | Status |
|---|---|---|---|
| Container (`r2image`) | bytes, sections, symbols, relocations, byte orders | `diff_r2` against radare2, DWARF | present; field relocations open (I) |
| Decoder (Sleigh, vendored) | instruction length and text | `diff_r2 pd`; `decode_sweep` (random words per language, no fault) | present |
| Lift semantics (specs) | each instruction's effect | the CPU oracle: AArch64 (Apple M5) and x86-64 (contabo, D35) present; ARM32 refused (D32) | present |
| Lift passes (`translate.rs`) | a rewrite of one instruction's ops | `decode_sweep`: each pass's input and output through `r2il::eval` from the same seeded states, and per language the passes that must have edited an instruction the evaluator ran (D34) | present |
| User-operation expansion (`expand_user_operation`) | what a modelled user operation stands for | AArch64 oracle (`ext`, `tbl`, `ushl`, `rev64`, `umaxv`, `uaddlv`); `packed_extension` (history) and `word_shuffle` against the SDM through `r2il::eval`; shape tests for `umax`/`umin` (`neon_lanes` (history)). **Not the sweep**: `r2il::eval` runs no user operation, so only a run that skips one is compared (edited 0 on x86-64 and aarch64) | partial: a reference per operation next to the sweep (D34) |
| `internal_control` | an instruction's local loops and skips as values and guarded accesses | `local_control_tests`: Sleigh's p-code and the lift through `r2il::eval::run` | present (x86 loops) |
| Temporary names (`r2il::number_temporaries`, r2ssa `naming.rs`) | which value a `tmp_` (history) name is | `stable_temporaries`: every census function's `pdd`, `pdil` and `ao` byte-identical with Sleigh's temporaries shifted or reversed (D36) | present |
| Register effects | reads and writes per instruction | AO against radare2's `aeaj` | present (#284) |
| r2ssa rewrites | value-preserving IR edits | `EditPlan` with stable ids ([stable identity](adr-stable-identity.md)), the semantic kernel | present |
| Arity | how many arguments a callee takes | certification and equivalence; the floor's cause **not typed** (D37) | partial |
| Rendered C | the function's behaviour | equivalence on x86-64 and aarch64; a loop runs on the single-threaded path only, so `tests/gold/loop_carried.c` forces a second pass where a conditional write carries the value | present |
| Cost | time to render | retired instructions natively with a counter (D38); wall time elsewhere, which **depends on host load** | present natively on request; emulated open |
| Upstream pins | Ghidra, testbins, radare2 releases | **none**: the drift was found by hand (D39) | missing |
| Gates themselves (`ci.yml`) | that each gate grades every change | `plan` runs coverage, timing, equivalence and the ratchets only for a PR based on master or labelled `full-ci`, so a stacked PR never ran them: #264 turned the coverage job red on master's push and nobody saw it; `tests/gold/atomics.c` and `loop_carried.c` (72 baseline records) sat in no equivalence shard until #293. Round 19's items merge into `round-19` with no pull request, so only #430 (`round-19`, labelled `full-ci`) grades them: its ratchet named D694's dropped argument (run 46736751426) but had been red since D693 (run 46641288293, `shapes.c` gcc-O0 `main`), and `round-19` requires no check | shard coverage checked by `scripts/check_shards.py` (D43); stack tip labelled by `stack-tip.yml`, **unproven on GitHub** until the first merged stack; a PR on a round's branch (`round-<N>`, `r<N>-*`) runs both equivalence ratchets and a move onto master or `round-*` re-plans (D729, `scripts/ci_plan.py`), **unused** while items land without a PR; the ratchets **block nothing** on a round's branch |
| Oracle breadth | how much of a spec the CPU oracle has seen | x86-64: 387 cases over 117 mnemonic stems of the 1,513 the spec defines (7.7%); AArch64: 489 recorded cases over 783 mnemonics; MIPS, RISC-V and ARM32 none. A resync (GP-6767) swapped the `SHR` arms and only the oracle's 385 cases saw it | **missing**: no ratchet on the fraction (D44) |
| Provers (`tail_count`, `save_area`, the boundary scrub) | that an accepted proof is sound | adversarial tests written by hand; `quality-gate.sh` runs `cargo mutants` for `r2ssa/src/var.rs` alone. The variadic prover accepted a cursor read after its step (found by a hand-written test, not by any gate) | **missing**: no mutation target on a prover (D45) |

## Decisions

**D34. Lift passes edit through one instruction plan, and each is checked by
`r2il::eval`.** Done (2026-10-16). Owner: `r2sleigh-lift`.
- A pass over one instruction's ops states insertions before or after an op,
  a replacement or a removal (`plan::Plan`), in operation order. It never
  pushes into a fresh `Vec`; an empty plan returns the ops untouched.
- One applier keeps every instruction-relative label on the op it named, as
  r2ssa's `EditPlan` does for the IR: a label naming op `t` names the start of
  what `t` became (its insertions before it, or what follows if it was
  removed). A replaced branch keeps its label; inserted ops carry none. The
  per-pass `starts`/`at` vectors and `relabel_local_branches` (history) are deleted
  (D1). `whole_unique_reads`, `canonicalize_memory_operands`,
  `split_odd_register_zeroes`, `forward_repeated_loads` and user-operation
  expansion all edit through it. The last three kept no label (the middle one
  declines an instruction that has one), so an expansion beside a local label
  would have moved it.
- The label's encoding has one owner in r2il: `Varnode::signed_label`,
  `R2ILOp::local_offset` and `set_local_offset`, which `internal_control` and
  its tests read too; `r2il::eval::run` follows the labels of one instruction.
- `internal_control` is not on the plan. It resolves every label into values
  and guarded accesses, so none survives it, and it departs from the
  specification by design where BSF's or BSR's source is zero. It keeps
  `local_control_tests`, now on `eval::run`.
- `canonicalize_memory_operands` exists because SSA would rename a ram-space
  varnode like a register, making a read undefined and a write invisible. A
  read loads into a fresh temporary, a written output stores from one, and a
  copy needs none. A direct transfer's target (`R2ILOp::transfer`) is code,
  not memory; an indirect transfer's slot is loaded like any other operand.
- Gate: `decode_sweep` lifts each word with `Disassembler::lift_passes`, which
  records every pass's input and output, and runs both through `eval::run`
  from four seeded entry states (the registers the input reads, memory every
  byte of which is mapped). The exit, every register either writes and every
  store with its value must agree. A user operation, which `r2il::eval` does
  not run, is given the same seeded value on both sides, except in the pass
  that expands it: there an input that executes one is inconclusive, so the
  sweep compares that pass only where the run skips the operation, and edits
  none on x86-64 or aarch64. It is outside the floor there; its semantics
  stay with the oracles in the table above. A pass that moves a label, drops
  an effect or reads the wrong piece fails it
  (`the_gate_fails_a_pass_that_moves_a_label_or_drops_an_effect` tests the
  comparison, and three live mutants of the passes failed it). Per language,
  the passes that edit in the sweep are listed, and one that stops editing
  (a no-op `forward_repeated_loads` agreed with its input) fails the floor.
  This is D31's "each IR rewrite against `r2il::eval` before and after"
  applied to the lift.
- A piece Sleigh writes into a live temporary (GP-5581: MOVBE bytes, VPADD*
  lanes) is a `replace` of the write plus an `insert_after` that rebuilds the
  holder, so a label naming the next op skips the rebuild. Random words reach
  it about once in 60,000, so the gate names its words
  (`x86_pieces_written_into_a_live_temporary_rebuild_their_holder`: each must
  rebuild a holder and evaluate equal) and live mutants (a dropped write-back,
  the rebuild before the write) failed it. ARM's immediate `vmov`/`vorr`/`vbic`
  read the local back through a `Load` from the const space (Sleigh's
  `export *[const]:n local`), whose value is its address: `translate_load`
  states it as a `Copy` (a width change refuses), so `eval` runs those words
  on `arm`, `arm-be`, `arm-thumb` and `arm-thumb-be`, and a direct
  big-endian `whole_unique_reads` test judges the holder insert from the
  high end. The lift ends in `r2il::validate_block` (`O(ops)`), so IL it
  rejects is `LiftError::Invalid`. The ARM words write over a zero holder, so
  they miss an off-by-one in the bytes above the piece; the direct test does
  not.
  The gate skips a pass that changed nothing (identical operations evaluate
  identically), which cut its debug time from 72 s to 3 s.
- A label crosses an inserted op in few real instructions (a skip over a
  store of a piece of a temporary: AArch64's `stxrb`, `stxrh`), so the
  applier itself is also tested against random programs of forward branches
  with neutral ops inserted around them (`plan::tests`).

**D35. x86-64 has a CPU oracle, and a spec change merges with oracle
evidence.** Owner: VC.
- The AArch64 harness's format (case, input state, the CPU's result, replayed
  through the trusted lift on every host) is reused on x86-64. contabo runs x86-64
  natively; the cases are recorded there and replayed everywhere.
- Gate: CI fails a pull request that changes a `.sinc`, `.slaspec` or `.pspec` under
  `vendor/sleigh-config` unless it also adds or changes an oracle case or an
  `r2il::eval` test, as D28 requires.
- Order: before further x86 spec fixes; the AF and `lodsd` fixes gain cases
  when it lands.
- Done (2026-10-16): 374 cases, 12 listed (VC row); `scripts/spec_evidence.py`.

**D36. A temporary's name comes from where it is defined, not from its
unique-space offset.** Done (2026-10-16). Owners: r2il lays out an
instruction's temporaries, r2ssa names them, r2dec and the low tier spell them.
- The lift's last step (`r2il::number_temporaries`) places each temporary of
  one instruction by first appearance, each after the last, so its offset is a
  function of that instruction's operations, never of Sleigh's allocator.
  `pdil`, `ao` and `r2il::eval` see that layout.
- r2ssa names a temporary `tmp:<instruction>:<offset>`, spelled
  `tmp_<instruction>_<offset>_<version>` in C. Sleigh scopes the unique space
  to an instruction and an instruction lies in one block, so a temporary takes
  no phi and no liveness bits; a read of a temporary its instruction did not
  write is an undefined value, not another instruction's.
- A lane temporary is `tmp:lane:<instruction>:<op in it>:<serial>`.
- Gate: `crates/r2s/tests/stable_temporaries.rs` runs every census function
  with `R2S_MOVE_TEMPORARIES=shift` and `=reverse` (the lift moves each
  instruction's raw temporaries before its passes) and requires `pdd`, `pdil`
  and `ao` byte-identical.

**D37. r2ssa states why an arity is a floor.** Owner: r2ssa (boundaries);
r2engine reads it.
- The cause is a typed fact: `SourceArityFloor`, a sorted set of
  `SourceFloorCause` on the recovered `SourceFunctionInterface`, one variant per
  branch of `recover_interface`'s floor: an unresolved transfer; a supervisor
  entry; an argument area no exit places; an argument area read past an
  unproven register prefix; a register slot read past the prefix; or the next
  slot handed to a call of unproven arity (`SourceUnprovenCall`), split by what
  its callee's statement says: no callee (indirect), no statement (a missing
  prototype, or a body a cycle has yet to resolve), a floor of its own, or an
  arity the call's arguments do not reach. Cycle membership is r2engine's
  fact (`Component`), so r2ssa states the callee's statement and r2engine asks
  whether its owner is a member.
- Since D694 r2ssa's `settle` reads the causes and r2engine composes it over
  the hand-on graph ([cold-closure](adr-cold-closure.md)); `arity_owners` (history) and
  the owner rule it applied are deleted. The old `reads_past_parameters` (history) boolean and the
  `arity_owners` (history) set `SourceMachineContext` carried are gone.
- The cycle fixpoint (#279) needs no discovery round: an open member's callees
  are the ones its causes name, so `Cycle::index` walks nothing. As outside a
  cycle, a statement flows along owner edges only: a member's call to another
  member that is no cause (counted off registers, complete) is not restated.
- A result is unproven for stated causes too (`SourceUnprovenResult` on the
  interface, replacing `result_owners`): a return path holds what a call
  defined and the callee states no result (`Returned`, direct or indirect), a
  tail transfer to such a callee (`Tailed`), tail transfers whose results
  differ, no return path, a supervisor call or unseen transfer left a value
  nothing states, the body hands back what the caller left, two result
  registers with no caller to choose, or a value outside the carrier. r2engine
  reads the callees of `Returned` and `Tailed` as the result's owners where
  every cause is one. The seed of a cycle's fixpoint is stated beside them.
- A cycle's results are the same fixpoint over return values, on the same
  worklist and on every request's result demand (doc/adr-resolved-bodies.md,
  "A cycle's results"). Recovery's own read decides whether a seed stands.
- Gate: an engine test per cause variant
  (`crates/r2engine/tests/engine/arity.rs`, `results.rs`), the cycle tests, and
  the `shape_mutual_even` and `shape_mutual_odd` records moved by the fixpoint.

**D38. The cost verdict counts retired instructions.** Owner: GT.
- A budget is one measure, stated: `time` (wall milliseconds) or
  `instructions` (user-space instructions the call retires). The runtime,
  `tests/equiv/rt/equiv_rt.c`, is the only thing that counts or stops a run, so
  Python carries the measure as a typed `Cost` (`tests/equiv/cost.py`) and
  never infers it from outcomes.
- Native `instructions`: the child opens `perf_event_open` (HW_INSTRUCTIONS,
  `exclude_kernel`, `exclude_hv`) with the budget plus one as sample period, an
  owner signal (`SIGPWR`) and `PERF_EVENT_IOC_REFRESH 1` just before the call.
  The counter overflows once, at the first instruction past the budget, and
  the default action ends the run
  (outcome `budget`); a call that retired more than the budget by the time it
  returned ends the same way, so the verdict is the count and not the
  overflow's skid. Only `budget` is `slow`.
- Wall time is a hang guard under `instructions` (`ITIMER_REAL`, not
  `ITIMER_VIRTUAL` (external): a blocked call retires nothing and uses no CPU, so a
  virtual timer never fires). Its outcome, `hang`, grades nothing: an original
  that hangs is dropped, a rendering that does leaves the vector ungraded.
- Each record, `config` and baseline states its measure and budget. The
  ratchet refuses a run whose measure or budget differs from the baseline's
  before it grades anything, and `merge_shards.py` refuses shards that counted
  differently. A host that cannot count refuses `--measure instructions`
  (`perf_event_open` denied, no virtual PMU, a counter that reads zero); it
  never falls back to time quietly.
- Emulated runs are **open**. The decision named qemu's instruction-count
  plugin (`-plugin libinsn.so`), and the measured toolchain has none:
  Ubuntu 24.04's `qemu-user` 8.2.2 (what CI installs) rejects `-plugin` and
  ships no `libinsn.so`, and qemu-user answers `ENOSYS` to `perf_event_open`
  in the guest. An emulated target therefore keeps `time`, labelled, and
  refuses `instructions`. The route is a qemu built with `--enable-plugins`
  (cached in CI) and a small plugin that counts guest instructions per forked
  child and answers a magic syscall (qemu 9's syscall filter) so the runtime
  can arm and read the budget as it does the counter. Rejected: logging
  executed blocks (`-d exec`, `-one-insn-per-tb`), which is orders of
  magnitude slower and not a budget.
- The alternative considered for native runs: run x86-64 under `qemu-x86_64`
  too, so one software count is host-independent everywhere. It needs the same
  plugin build and makes every shard about five times slower, so it is the
  follow-up that serves a runner without a counter, not the first step.
- Hosted CI may have no counter: a GitHub-hosted runner is a virtual machine
  that commonly exposes no PMU, and runs unprivileged with
  `perf_event_paranoid` at its distribution default. The baselines therefore
  stay `time` until a counting runner is chosen; blessing an `instructions`
  baseline there (`--measure instructions --write-baseline`, the shard
  commands gaining the flag) is the flip.
- Gate: `slow` verdicts are identical on an idle and a loaded host. Measured
  on contabo (2026-10-16, a KVM guest already at load 6): review.c `fact`,
  `fill`, `dispatch` and hashes.c `crc32_bitwise`, `crc32_init` at clang `-O2`
  wrote the same `records.json` byte for byte as it was and beside four more
  busy loops (`fact` `slow`, 47 graded, 1 dropped, 2 slow), and the counts of
  839 runs differed by at most 163 instructions in 3.3 billion. `--measure
  time` on the same five moved `fact` from 48 graded, 0 dropped, 3 slow to 46,
  2 and 1. A fake counter (`Cost.fake`) makes two self-test cases run on every
  host: a rendering one instruction past four times the budget is `slow`, one at
  exactly that is `equal`.

**D339. A rendering's cost is graded against its original on the same runner.**
Owner: GT.
- Problem: under D38's `time` a rendering was `slow` past four times a fixed
  wall budget, and an original past the budget was dropped. Both edges are
  absolute, so a vector whose original needs about the budget was graded on a
  fast runner and dropped on a slow one: review.c `fact` at clang `-O2` read
  `slow` on #358 and `equal` on #360 with the same rendering.
- Rule, with `k` = 4 and the budget `B`, in either measure: an original may
  cost `k*k*B`, and past that the vector is outside its domain. A
  like-for-like run (the identity, the rendering's `-O2` build) may cost
  `k * max(c, B/(k*k))`, `c` the original's cost on that vector; an
  unoptimised build (`-O0`, pattern, UBSan) `k` times that. A faster or slower
  runner scales `c` and the rendering's cost together, so above `B/(k*k)` the
  verdict is a ratio. Below it a cost is too small to compare, so the floors
  are `B/k` and `B`.
- `time` counts the CPU time of the call (`CLOCK_PROCESS_CPUTIME_ID`, armed as
  `ITIMER_PROF`), not wall time: load from other jobs moves wall time and not
  the process's CPU. The wall clock is a hang guard under both measures
  (`hang_ms`, plus four times the allowance under `time`).
- Why the unoptimised builds get `k` more: their `-O0` code is the compiler's
  cost. Counted on review.c and hashes.c, 63 records have an `-O0`, pattern or
  UBSan run past four times its original on some vector (`avg` at clang `-O2`
  51 times), and clang `-O1` `fact`'s `-O0` build retires 4.25 times its
  original where its `-O2` build retires 1.00 times. A `slow` names the `-O2`
  build first, so the reason does not follow an `-O0` build near its own edge.
- Against D38: the `-O2` build's allowance on a vector D38 graded (`c <= B`) is
  at most D38's `k*B`; an unoptimised build's is larger only where `c > B/4`,
  where its `-O0` code's ratio is the compiler's; a vector D38 dropped
  (`B < c <= k*k*B`) is now graded. A rendering twenty times its original is
  `slow` wherever `c > B/80`.
- Where the edges sit: `B/(k*k)` lies 20 times above the small originals and
  at least 1.6 times below `fact`'s big ones on a runner twice contabo's speed;
  a ratio edge at `B/k` put clang `-O2` `fact`'s 2.5 billion vector (0.34 s
  on contabo) under it on such a runner, where its verdict would follow speed.
- Measured, x86-64 on contabo (EPYC under KVM), instructions and CPU time:
  every original in review.c and hashes.c is under 12 million instructions
  (3 ms) or is `fact`'s, 2.5 to 10.7 billion (0.34 to 2.8 s of CPU). `fact`'s
  big vectors cost, against their original, 20.3 times (O0, pattern), 8.55
  (O2) and 21.1 (UBSan) at clang `-O2`, 4.25 and 1.00 at clang `-O1`, 3.00 and
  1.00 at gcc `-O2`; CPU time agrees within 25 % except clang `-O1`'s `-O0`
  builds at 2.8 to 3.7, whose `k*k` allowance is 16. Wall time for the same runs
  moved 2.5 to 3.1 at gcc `-O2` where CPU time moved 2.9 to 3.1.
- The CPU timer counts by the kernel's ticks and `cost` by the scheduler's
  clock, so an expiry short of the allowance re-arms for the rest; a `SIGPROF`
  with the timer still armed is the call's own and ends the run as a signal.
- Gate: self-tests under fake costs pin each edge on every host (one tick past
  the allowance and at it, at four times the original, the floor, either side of
  `B/(k*k)`, by CPU time; twenty times; the original's guard), and one with no
  fake has the CPU timer stop a spinning rendering as `slow`: 60 pass on x86-64
  under both measures and on aarch64. Two runs of review.c and hashes.c per
  target on contabo, one alone and one beside six busy loops on its four cores,
  wrote the same `records.json` byte for byte (188 records each; 332 and 594 s
  on x86-64, 1200 and 1995 s under qemu). The largest original is 2.4 s against
  a 16 s guard on x86-64 and 9.3 s against 80 s under qemu.
- Moved: review.c `fact` at clang `-O2` stays `slow` on both targets and names
  the `-O2` build, where it named `-O0`. Its three vectors at n near 2^31 are
  graded on every run (45 equal, 3 slow), and gcc `-O2` and clang `-O1` `fact`
  grade all 48 vectors, where the ones past the old budget were dropped.
- Win64 (`instructions`, not in CI): a full run under the rule graded 483
  records and none moved, so `baseline-win64.json` states the factor.
- Cost of the gate: a vector whose original costs `c` may take `54c` when every
  build is stopped. The driver's ceiling (`Config.driver_ceiling`) is every run
  at its guard, about two hours a vector at `B` = 1 s, so it no longer bounds a
  shard: the shard's own abort does. review.c at clang `-O1` takes 170 s on x86-64 and at clang
  `-O2` 385 s under qemu, inside the shards' 8 and 22 minutes.

**D341. Under `time` a `slow` is the processor's verdict, and the ratchet holds it as one.**
Owner: GT.
- Problem: D339 assumed a faster or slower runner scales the original and the
  rendering together. Across processor models it does not. review.c clang
  `-O2` `fact` read `equal` on #376's push run and `slow` on its full-ci run,
  from one r2s binary, and master's x86-64 ratchet failed.
- Measured on #378, from the `host:` and `cost:` lines its shards print: six
  processor models graded shards (EPYC 7763, 9V74 and 9V45; Xeon 8370C, 8573C
  and 6973P-C). None counts instructions: `perf_event_open` answers `EACCES` at
  the image's `kernel.perf_event_paranoid` of 4 and `ENOENT` at 1. Two EPYC
  9V74 shards timed the three big originals at 287.5 and 287.9, 215.5 and
  216.2, 388.7 and 388.5 ms, and vector 37's pattern build at 15.90 and 15.87
  times its original against an allowance of 16: load does not move the
  verdict. An EPYC 7763 shard stopped every build too. A Xeon 6973P-C shard
  read `equal`: the `-O2` build took 3.36, 3.20 and 3.45 times its original
  and the `-O0` build 11.40, 8.22 and 9.17 times, inside 4 and 16. CPU time
  does not follow the count: clang `-O1` `fact`'s `-O0`
  build retires 4.25 times its original's instructions (D339) and takes 1.36
  times its CPU time on an EPYC 7763.
- Rule: under `time` the ratchet holds a baseline `slow` by `slow`, naming any
  build, or by `equal` (`gate.timed_slow_holds`), and `baseline_from` keeps the
  blessed entry. A baseline `equal` that reads `slow` is a departure as before,
  and so is every other move. Under `instructions` the ratchet stays exact. The
  allowance, `k` = 4, is the same under both measures.
- Why no other edge: an edge on time holds only where it lies outside the
  pool's range for every record, and the pool gains models. For `fact` such an
  edge exists on the three models measured, between 1.02 (the like-for-like
  builds) and 3.20; three models are unmeasured, and a miss fails every pull
  request. A tighter edge would also call `slow` what the count calls inside
  its allowance. No hosted runner can count, and the packaged qemu has no
  `-plugin`.
- What it gives up: the record's status still follows the processor, and
  under `time` a record blessed `slow` that reads `equal` on every processor
  is not reported. Nothing else reports it for x86-64 ELF today:
  `cost.departure` refuses a counted run against a `time` baseline, and the
  one counted baseline is Win64's. D343 owns a counted x86-64 baseline.
- Gate: `test_a_slow_blessed_under_time_is_held_by_slow_or_equal`,
  `test_an_equal_that_reads_slow_under_time_still_blocks`,
  `test_a_slow_blessed_under_instructions_is_exact` and
  `test_a_bless_under_time_keeps_a_slow_entry_a_processor_reads_equal`.

**D343 as built for aarch64. Under qemu a cost counts the guest's instructions.**
Owner: GT.
- Problem: under `time` the aarch64 shards graded qemu's CPU time, which moved
  four to five times between runs on one processor model. #377 and #379 read
  review.c clang `-O1` `fact` `slow` against a baseline `equal`, with the same
  r2s and the same graded binary as their parents. On EPYC 9V74 the identity,
  a trampoline into the original's own code, read 0.57 and 3.98 times it on
  #377 and 4.00, 0.34 and 0.25 on #379; one vector's original took 4.34 s on
  one run and 0.84 s on the other. The denominator moved, so D341's tolerance
  for a `slow` that reads `equal` did not cover an `equal` that reads `slow`.
- Counter: `tests/equiv/rt/qemu_count.c`, a qemu-user TCG plugin. Each
  translation block adds its instruction count when it starts (an inline add
  in the generated code, `O(1)` a block), so a count is a function of the guest
  code and the qemu build, the same on every host and run. The runtime asks through a syscall
  number no kernel defines (`0x4551`), which the plugin sees and qemu answers
  `ENOSYS`: `ARM` zeroes the count and sets the allowance, `SETTLE` stops it
  and writes it to a memfd the guest names (a guest descriptor is the host's
  under qemu-user; qemu 8.2's API writes neither guest memory nor a syscall's
  result). qemu 8.2 has no conditional callback, so a thread of the plugin's,
  started in each forked child at its first `ARM`, reads the count every
  millisecond and past the allowance sends `SIGPWR` to the thread that armed.
  The runtime calls a `SIGPWR` the budget only when the count it reads is past
  the allowance, and `SETTLE` raises it when the call ends past it, so the
  verdict is the count and the millisecond only delays the stop; a `SIGPWR`
  the rendering raises stays a signal. Every vCPU of the child counts (perf
  counts the calling thread; no graded function starts one). A count of 0 is
  a counter that failed (`unavailable`), never a cost.
- Toolchain: Ubuntu 24.04's qemu-user 8.2.2 has no `-plugin`. CI builds qemu
  8.2.2 (`--enable-plugins`, `aarch64-linux-user` only, the tarball pinned by
  its sha256) in the `aarch64-toolchain` job, cached by version and flags; the
  shards run it by path (`--emulator`), and the harness builds the plugin
  against the `qemu-plugin.h` installed beside it. A baseline states its
  `counter` (`perf` or `qemu`); `cost.departure` and `merge_shards.py` refuse a
  run counted by the other. The budget is `--budget-instructions`' 4 billion,
  Win64's.
- Strictness: the ratchet is exact under `instructions` (D341), so a baseline
  `slow` no longer holds by `equal`. A count misses what CPU time saw beyond
  the guest's instructions: kernel time, qemu's translation and helpers.
- Measured at 410b29d22: CI run 43282330723 held all 828 records unmoved
  under the count on six runner models (EPYC 9V45, 9V74, 7763; Xeon 8370C,
  8573C, 6975P-C), and contabo's review.c and shapes.c gcc `-O2` agree.
  clang `-O1` `fact` reads `equal` on four counted vectors, its identity and
  `-O2` build 1.00 times the original and its `-O0`, pattern and UBSan builds
  4.25 times, inside 16 (D339's x86-64 count read the same 4.25). clang `-O2`
  `fact` stays `slow`, its `-O2` build stopped on three vectors. gcc `-O2`
  `fact` reads 1.00 and 3.40.
- Cost: qemu ran 2.1 billion guest instructions of a loop in 1.70 s with the
  plugin and 1.56 s without (1.09 times); a callback per block took 2.20 s,
  and shapes.c gcc `-O2` ran past 22 minutes with it on contabo. The wall
  guard adds a millisecond per 100,000 counted instructions of the allowance,
  under a tenth of that rate.

**D39. Upstream drift is a gate, not a discovery.** Owner: GT, with VC.
- A scheduled CI job reports how far each pin is behind its upstream (the
  Ghidra fork's base against Ghidra master, `TESTBINS_REF` against
  radare2-testbins, the radare2 release in the judgments against the latest),
  and fails past a stated budget.
- The budget is a resync, not a waiver: D33 says the engine moves with the
  specifications.
- Measure (`scripts/upstream_drift.py`): a pin's drift is the age in days of
  the oldest upstream change it lacks, 0 when it lacks none. A Ghidra pin lacks
  the commits of the default branch after it that change the paths its copy
  vendors (the base: `libsla-sys`'s decompiler `cpp` and `zlib`; a processor: its
  `data/languages`), counted by `git log` over a blobless clone (38 MB, about 4 s;
  trees, no contents), so the count is exact. `TESTBINS_REF` lacks any commit;
  the radare2 judgment lacks the releases published after it. Each pin lives where
  it is used (`vendor/README.md`'s table, `ci.yml`, `diff_r2_judged.toml`) and the
  alarm only reads it.
- A pin is a claim, so the alarm checks it: a vendored file that differs from the
  pin's and equals another upstream version of that file (read from the raw log,
  no blob fetched) refutes the claim, and a file that equals none is the fork's
  own change. A README pin missing a vendored processor, a pin that is no commit
  of the branch, or an unreachable remote is exit 2, never green; the other pins
  are still measured.
- Budget, in days: Ghidra 90 (about one release cycle), `TESTBINS_REF` 180 (the
  corpus is the certification gate's input, so it moves by a reviewed resync, not
  by drift), radare2 90 (about three point releases). `vendor/README.md` states
  the same table and a test holds them equal.
- Cost: one clone per remote, then `git log` over the commits since each pin,
  and one `git log` per vendored file that differs from its pin; the weekly job
  takes under a minute. Rejected: GitHub's commits API, which filters by
  date, not ancestry (RISC-V 11 where git counts 12, AArch64 31 where it counts
  32: a commit dated before its pin can still be unabsorbed), and is rate-limited.
- First run (2026-10-16): the Ghidra base, `TESTBINS_REF` and radare2 6.2.4 are
  within budget; ARM, MIPS, RISC-V and x86, still on 11.4, lack commits 458, 422,
  491 and 443 days old against a budget of 90 (VC's resync); AArch64's pin is
  refuted by five files (`AARCH64.ldefs`, `.opinion`, `_swift.cspec`,
  `_win.cspec`, `AppleSilicon.ldefs`) that are older than `918acd744d`.

**D43. Every gate runs at the tip of a stack, and every baseline source is
graded.** Owner: GT.
- `plan` already has a `full-ci` label that runs the master-only jobs for a stacked
  PR. The tip of a stack carries it automatically: a workflow step labels the PR
  whose head no other open PR names as its base, and removes the label from the
  PR that stops being the tip.
- `scripts/check_shards.py` fails when a source named in `tests/equiv/baseline*.json`
  is in no `ci.yml` equivalence shard list, or a shard lists a source with no
  baseline record. It is a cheap job on every PR, stacked or not.
- Gate: a PR that adds a gold source to a baseline and to no shard fails
  (the `atomics.c` miss of #292, reproduced as a test); a stacked tip runs
  coverage and timing (the #264 miss).
- Tip labelling (`.github/workflows/stack-tip.yml`, `scripts/stack_tip.py`). A tip is
  an open PR, not based on master, whose head no other open PR names as its base; a PR
  whose base was merged and deleted is a tip too. The script plans from every open PR
  (`gh pr list --limit 500`), so each run is idempotent and runs are serialised.
  It labels tips lacking `full-ci` and unlabels non-tips carrying it, so a hand-made
  `full-ci` on a mid-stack PR is removed on the next event; use `workflow_dispatch` of
  `ci.yml` (which `plan` runs in full) for a one-off. PRs based on master are untouched.
- Why `pull_request` with a same-repo guard, not `pull_request_target` (external): the workflow runs
  the PR's own checkout, and only in-repo branches get a write token, so no fork code
  ever runs with one. Fork PRs are not labelled until an in-repo event follows.
- A label added with `GITHUB_TOKEN` starts no workflow, so `labeled` is not in `ci.yml`'s
  trigger list (`ci-on-request.yml` already handles a human's label, and a second
  listener would run the full tier twice). The workflow dispatches `ci.yml` on the new
  tip's branch instead; later pushes see the label in `plan`. There is no ping-pong: the
  label starts nothing, and a second run plans no change.

**D44. The oracle's breadth is ratcheted.** Owner: VC, with GT.
- `scripts/oracle_breadth.py` counts, per processor, the mnemonics each vendored
  specification defines and its instruction constructors (a mnemonic's width,
  addressing-mode and extension forms, identified by table and constructor id in
  the compiled `.sla`), and how many have at least one recorded oracle case. It
  prints the uncovered list sorted by how often a compiler emits them (the
  reference bench's and the corpus' `ao` counts).
- The uncovered count of mnemonics and of constructors may each fall and never
  rise. A resync that adds a mnemonic or a new form of a covered one lowers the
  covered fraction and fails until a case for it is added. The first target is
  x86-64 from 7.7% to every mnemonic the corpus emits, then AArch64 to 100% by
  name, then by constructor. MIPS, RISC-V and ARM32 stay refused (D32) and are
  listed as zero. Until the script lands the gate is not built.
- Gate: CI fails when the uncovered count rises; the baseline moves by a bless
  commit only down.

**D45. A prover has a mutation target and an adversarial table.** Owner: r2ssa.
- Each prover (`tail_count`, `save_area`, the stack-guard scrub, `result_calls`,
  the cycle fixpoint) lists its acceptance rules in its ADR section and carries
  one test per rule that mutates the rule's input so it must be refused (the
  table in `crates/r2engine/tests/engine/variadic.rs` is the model).
- `quality-gate.sh` runs `cargo mutants` over each prover's file, and a surviving
  mutant is either killed by a new test or listed with a reason in
  `mutants-allow.toml`. The variadic prover's read-after-step hole is the mutant
  that must die.
- Gate: no unlisted surviving mutant in the prover files.

## Order

The decisions slot into ROADMAP's order. D35 and D34 come after LS's
typed atomic read-modify-write and before AO's spec follow-ups ship further x86
fixes. D36 is done. D37 is P7's next item. D38 and D39 are
GT's, beside the path whenever a step waits on CI.
D43 comes first: it is a CI file and a script, and every later item is graded by it. D44 and D45 are VC's and r2ssa's, beside the path; D44's x86-64 target runs on contabo.
