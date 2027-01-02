# Principles review 2 (bar of 2026-12-22): in-flight branches and round-20 merges

Read-only review, 2026-12-22. Nothing was built, run or pushed. Every finding comes from reading code at the pinned commits. Where a claim is "should" and not "seen", it says so.

Pins:
- `origin/round-20` = `f32444b52`, which is #520's merge, the round tip.
- `r20-d789` = `ab58e26ae`, 3 ahead and 23 behind, base `10870009a`.
- `r20-d507` = `3397b9e0f`, 1 ahead and 12 behind, base `acc760156`.
- `wip/r20-s5-12221426` = `be5ab6753`, parent `4a41fa465`.
- Merged PRs: #508 `639a241e3`, #514 `acc760156`, #515 `10870009a`, #516 `4b0706422`, #519 `b6068ff17`, #520 `f32444b52`.
- Reference contracts: `r2source::Known`/`Account` (`r20-d836` `confidence.rs:709/781`, not on round-20 yet), `r2ssa::fixpoint::sparse` (`fixpoint.rs:176`), D841 `op/semantics.rs` (`r20-opsem` `e273b419d`).

Every check below is against the bar in AGENT-RULES.md: lattice, OPSEM transfer, driver, `Known` output, Unknown condition, complexity, and a property test or Kani harness per transfer. Not one of the nine diffs adds a proptest or a Kani harness (`grep -c "proptest|kani"` = 0 on each). That is a standing gap on every analysis row below, and I do not repeat it per row.

## Summary

| Item | State | Verdict | When |
|---|---|---|---|
| D669 #520 (`r20-d669-r3`) | merged, round tip | **rebuild**. A soundness hole is live on round-20 | now |
| `wip/r20-s5-12221426` `be5ab6753` | unpushed WIP | **rebuild** (discard). It has no content of its own, and its tree reverts four merged rows | now (do not land) |
| D789 (`r20-d789`) | in flight, no PR | **absorb-later**. Park it; VALUE's origin answers it | with VALUE |
| D507 (`r20-d507`) | in flight, no PR | **meets** (a projection, not an analysis) | rebase and land |
| D667 #514 | merged | **meets** (statement data) | - |
| D740 #516 | merged | **meets** (container statement, O(log n) lookup) | - |
| D362 #519 | merged | **absorb-later** | with ADDR stratum 1 |
| D260 #515 | merged | **absorb-later** | with MEMORY (ADDR/MEMVER frame stratum) |
| P4/D738 #508 | merged | **absorb-later** | with MEMVER and `Known<MemoryRoundTrip>` |

## 1. D669, #520: rework now

**What it is.** This is the count loop and floor truncation in `crates/r2ssa/src/semantic/boundaries.rs` (at `f32444b52`).
- The count loop runs at `:1225-1330`.
- `Unscanned` is at `:1442-1530`: `handed` at `:1454`, `hands_result` at `:1499`, `floor` at `:1517`.
- `left_result_in` is at `:1405`, `unread_past` at `:1431`, and `BodyWrites` (a `OnceCell` index) at `:1055`.

**Against the bar:**
- **Lattice:** none is stated. Facts are a `usize` count, `handed`, plus `Option<CallBoundaryRefusal>`.
- **Transfer:** not from OPSEM. It is per-slot `reaching_abi_value_at` (`shared.rs:833`), a depth-bounded walk per (call, slot), O(calls·slots·blocks).
- **Driver:** a hand-written loop with early `break` (`:1255` and two more inside `:1300-1370`).
- **Output:** a bare `SourceCallArgumentFact` list, not `Known`.
- **Complexity:** stated only as "O(registers) walks" (`:1453`).

**Defect (confirmed by reading; not run).** The early stop keeps a partial result, and the partial result is then taken as complete:
1. `slots` is the whole integer sequence. `call_slots_at` (`:1575`) returns `integer.to_vec()` where no homes are stated (`:1601-1602`), and `homes[..at_least]` plus every integer slot past them otherwise.
2. The count loop `break`s at the first earlier-call leftover (`:1245-1255`). With `left_result = 0`, the slots after that point are never read.
3. `Unscanned::handed` filters `may_read` with `!scanned(register)`, where `scanned` means "in `slots`" (`:1468-1472`), not "visited by the loop".
4. So a register the loop never reached but which is in `slots` counts as scanned. It is never tested. `handed` stays 0, and `floor` (`:1522`) truncates to `at_least`. The call is spelled as exactly the floor.

Concrete case (SysV; it is shared-analyses §3.6 case 1, red there at `f32444b52` and `4a41fa465`):
- The setup: earlier import `h` with a cited `Pair{rax, rdx}`; the caller writes `rdi`; `rsi` is `h`'s leftover; `G` is a floor `AtLeast(0), past=[rdx]`.
- The loop reaches `rsi`. `hands_result(rsi)` is false, because `rsi` is not in the result lanes, so the loop `break`s.
- `rdx` is in `slots`, so `handed` skips it. `unread_past([rdi], [rdx])` holds.
- The call renders as `G()` with 0 arguments, while `rdx` holds `h`'s stated result and `G` may read it.
- Expected: `Unknown(MayHandOn{rdx})`.

This is fabricated call arity: unproven C presented as proven (Non-Negotiable 8).

**Must fix now** (merged code; round-20 renders it):
- (a) Immediately, make `scanned` the slots the loop actually visited (`slots[..=stop]`), so every unvisited slot goes through `handed`'s test. Alternatively, revert the truncation in `floor` (`:1522`) to the pre-#520 "floor is its refusal". Either is a `// TEMPORARY HACK:` naming the BOUNDARY readout as the fix. Pin the case above as an engine test that fails at `f32444b52`.
- (b) Then rebuild D669 as the BOUNDARY readout (shared-analyses §3.4-3.6). That means a flat per-(call, slot) lattice over VALUE's `Origin`/`Demand` and MEMVER. #520's loop, `Unscanned`, `left_result` and the per-slot walks are deleted, not patched (shared-analyses `:360`; Non-Negotiable 9).

Also noticed (not defects):
- `value_is_call_clobber` (`:3239`) is a single-variant `matches!` on `CallDefine`, not a wildcard. It is fine, and it becomes `RegisterWrites::CallResult` from D841.
- `BodyWrites` is a `BTreeSet<CanonicalStorageId>` keyed by storage, not by `SSAVar`. It is fine.

## 2. `wip/r20-s5-12221426` (`be5ab6753`): discard

`git diff --stat 4a41fa465 be5ab6753` shows 45 files, +215 and -2,098. Every hunk is a revert of work merged after the slot's tree was taken:
- D667's rows and `Release` (`types-{expat,pcre2,zlib,selinux}.sdb.txt` deleted, `library.rs` -116);
- D740 (`r2image/src/loader/mod.rs` -93, `reads.rs`);
- D362 (`aggregate_access.rs` -70, `layouts.rs`);
- D779 S2 (`r2types/src/c_types/formals.rs` -114, r2dec `values.rs`/`mod.rs` back to choosing the header type);
- ROADMAP rows D667, D362, D740 and D779 set back to "open".

Against `4858bf4f7` (the nearest base) it adds only D669's own files, which are already on round-20 through #520. Nothing in it is unique. **Do not land it, and do not rebase it.** Delete the ref once the slot owner confirms.

## 3. D789 (`r20-d789`): park, absorb into VALUE

**What it is.** A `call reg` whose target's one reaching definition is a load of a sealed import word becomes `CallSlot`, which then reaches `CallReach::SealedImportSlot`. The change touches:
- `crates/r2ssa/src/reaching_constant.rs` (+216): `loaded_call_slots` `:187`, `Solver::loaded` `:542`, `Flow.unfollowed` `:89/389/425`;
- `crates/r2ssa/src/function/mod.rs` (`CallOperations::reading_slots`, `slots: BTreeMap<(usize, usize), u64>`);
- `crates/r2engine/src/body.rs` (`sealed_loads`, `unslotted`, `slots_across`).

**Against the bar:**
- **Driver.** It extends the D590 `Solver`, whose `solve` (`reaching_constant.rs:475-510`) is a hand-written FIFO worklist (`while let Some(node) = queue.pop_front()`) and not `r2ssa::fixpoint`. No termination is stated where it is written. It terminates because `Reached` is a height-3 flat lattice (`Top < One < Many`), but the code does not say so. `loaded` (`:542`) recurses under a depth bound (`defs + nodes`). Running out of depth returns `None`, which is a refusal and not a kept partial answer, so that part is fine.
- **Transfer.** These are per-pass matches on lifted `R2ILOp` with wildcards: `:205-208` (`Some(CallInd) => ..., _ => Stop(Unreachable)`) and `:548-555` (`Load` / `Copy` / `_ => None`). The wildcard refuses, so it is no confident default. Still, a copy through any op it does not list (`IntZExt` of a whole lane, `Piece`) is silently refused, and the rule wants the D841 columns. Note that D841's table is over `SSAOp`, while this solve runs pre-SSA on `R2ILOp` in the r2engine body walk. The table has no `R2ILOp` face yet.
- **Output.** `Option<u64>`. `loaded` throws away the `Unreached` reason the solver had (`Temporary`, `Entered`, `Join`, the call between). The bar wants `Known<SlotWord, Unreached>`, so the site's `CountFromRegisters` says why.
- **One owner.** The same fact is solved twice: once in r2engine's body walk (`body.rs` `slots_across` → `Flow::new` `:180`), and again in r2ssa's correlation (`CallOperations::reading_slots`, which re-solves over the declared edges). The ADR calls the second a check ("one reader"). It is still two computations of one fact in two crates, which is the "recomputing downstream" smell.
- **Unknown condition.** This part is good. `Flow.unfollowed` (one unresolved stop or landing pad anywhere) turns every cross-block read into `Entered`, and this is the shape `ControlAccount(Account<OpenEdges>)` will state. Today it is a whole-function `bool`, where the plan has a per-region account.
- **Complexity:** stated, `O((B + E) x k)`. A `BTreeMap<(usize, usize), u64>` keyed by (block, op) position is not a `ValueId` map, so it is acceptable pre-SSA.

**Value today.** By the row's own census, 19 `_init` sites go from `count-from-registers` to `import-undeclared` (`__gmon_start__`), and no C moves. VALUE's `Origin` (shared-analyses §3.1) answers the same question in SSA: the call target's origin is `Load(sealed word)`. That covers more shapes (extends, pieces) and needs no second solve.

**Verdict: absorb-later.** Do not merge D789 as is. If it must land first, the must-fix list is below.

## 4. D507 (`r20-d507`): meets

`ArgumentHome` (`r2engine/src/program/info.rs`) is a projection of r2ssa's `FormalHome` (`semantic/facts.rs:1048`) without the SSA ids, and `afv` spells `@ entry.sp+0x8` (`r2s/src/function.rs`). It infers nothing. It has one owner, no defaults and goldens on x86-64 and aarch64 (`tests/db/cmd/member_calls`). It also removes its judged class from `diff_r2_judged.toml`. Rebase it onto the tip (12 behind) and land it under the normal per-PR tier.

## 5. Merged rows

### D667 #514: meets
This is statement data: `r2abi::Release` by soname (`library.rs:66-110`), with rows cited per header line, and `Width::Configured` stated only on LP64 (`data_model.rs`). On LP64 both settings of `XML_LARGE_SIZE`, and readline's `_TIME_BITS`, give 64 bits, so the width is derived, not guessed. An import that binds beside the C library carries `Premise::HeaderLinkage` (`r2engine/src/imports.rs:376-383`). No analysis is involved, so no lattice is needed.

Nit (no rework): the soname-to-release pin is not printed. `libz.so.1` binds to zlib 1.2.13's headers whatever 1.x built it. `HeaderLinkage` covers which library, not which release. See question Q4.

### D740 #516: meets
- r2image states `Container::loader_tables` (`loader/mod.rs`, `merged` `:244`), and `Words` skips a window wholly inside one (`reads.rs:481-484`, `partition_point`, O(log n)).
- `DT_INIT` and `DT_FINI` stay ways in, as `EntryKind::InitHook`/`FiniHook` (`loader/elf.rs:1196-1197`) through the entries loop (`reads.rs:~186`). Skipping `.dynamic` words therefore loses no hook.
- A `.data` word and a word partly outside a table still escape (`a_word_only_the_loader_reads_is_no_way_in`).

Question Q5 is about one census line.

### D362 #519: absorb-later
The merged PR moved one comment and tests (`aggregate_access.rs`, `layouts.rs`). The fact it rests on is r2engine `declared/frame.rs:195` `rebased` and `:260-300` `frame_pointer_distance`:
- **Scan.** It is a hand-written scan over every `value_ids()`. It refuses two distances and refuses none. It skips a frame-pointer definition not rooted at the entry SP, which `pop rbp`/`leave` need, and the DWARF scope justifies that.
- **Output.** `Option<i64>`, with the reason only in `refusal_evidence!` text.
- **Owner.** The frame pointer's distance from the entry SP is a frame-model fact, ADDR stratum 1 (frame expressions, `address.rs`). It belongs in r2ssa, and an r2engine scan of the artifact should not reconstruct it.

The scan is sound, so no rework now. Move it when ADDR stratum 1 lands, as `Known<FrameDistance, FrameRefusal>`.

### D260 #515: absorb-later
It extends the frame walk to selects: a dense `selects: IdMap<VarId, [VarId; 2]>` (`walk.rs:2093-2115`), whose arms are read as merge sources (`merge_sources` `:2294`), and `unplaced_points` (`frame_reach.rs:330`). The default arm is conservative (`walk.rs:2394` `_ => self.points.set_whole()`), so no confident default is introduced.

But it builds on the bespoke walk:
- `Walker::run` is a hand-written worklist plus an outer `loop` (`walk.rs:2166-2183`).
- The rounds `loop` (`walk.rs:1242`) has no termination stated where it is written. Both of these date from D290.
- The read transfer is a per-pass `match` on `SSAOp` (`walk.rs:~2350-2394`), not the D841 columns.

That walk is what MEMORY's ADDR/MEMVER frame stratum replaces (shared-analyses §3.2, owner `frame_reach.rs` + `walk.rs`). No rework now. When MEMORY lands, the select join becomes one transfer row, and D260's engine test (`memory_places.rs`) and `function/tests/frame.rs` become its regression set.

### P4/D738 #508: absorb-later, with one obligation when it is absorbed
A spill survives a call where the frame walk proves no call, escape or unstated write reaches the slot:
- `address.rs:591-616` `written`;
- `:657-661` `unwritten`;
- `entry_places`, a `BTreeMap<StackAddressRoot, Option<i64>>`;
- `walk.rs:1130` `unwritten`, `O(places x width x points x log saves)`, stated.

What is fine:
- The `_ => {}` at `address.rs:615` follows `is_memory_write()`, `is_call()` and `writes_unstated()` (`op.rs:1602-1605`). That makes it guarded by canonical predicates, not a deny-list.
- The maps are keyed by stack root and by place, not by `SSAVar`/`ValueId`.

What the plan must take up:
- (i) **The transfer.** The match is still a per-pass op match. It becomes `MemoryEffect` (D841) under `place()`.
- (ii) **The premise.** Survival across a *direct import* call rests on `Premise::FrameIsolation`. The engine grants that premise to every derivation (`r2engine/src/native.rs:4531`), and it is printed once per function (`r2dec/src/render/proof.rs:93`). The fact itself is a bare `bool`. The ruling ("import calls keep printed `Assumed{FrameIsolation}`") and §3.2's `Known<MemoryRoundTrip>` want the premise on the fact, so that a round trip across an import call is `Assumed{FrameIsolation}` and one across an own-body call is `Stated{Decoded}`.

This is not wrong C today, because the premise is printed at function level, so no rework now. It is an obligation of MEMVER's `Known` output.

## 6. Questions (for the ruling)

- **Q1 (D669, now):** Which interim fix for the live hole: (a) visited-only `scanned`, which keeps #520's renders where they are sound, or (b) revert `floor`'s truncation, which brings back the pre-#520 floor gaps (bash floor call gaps go back by about 44 rendered sites)? Both are labelled `TEMPORARY HACK` until the BOUNDARY readout. My recommendation is (a), with the §3.6 case 1 pinned.
- **Q2 (D789):** Park until VALUE lands, or land now under the must-fix list? It moves 19 sites by one gap class and no C.
- **Q3 (D789/VALUE):** The sealed-slot fact is needed in r2engine's pre-SSA body walk. Is it enough for VALUE to state it post-SSA, with the walk reading it on a second round? Or does D841 need an `R2ILOp` face for pre-SSA readers?
- **Q4 (D667):** Should the soname-to-release pin be a printed premise (`Premise::SonameRelease`), or is "the soname promises the ABI" a `Stated` basis by ruling?
- **Q5 (D740):** The row says `_init` in `noreturn_guards_gcc_aarch64_O2` went closed-world, yet `DT_INIT` is an `InitHook` entry (`loader/elf.rs:1196`). Does that fixture lack `DT_INIT`, or is the hook entry missed on aarch64? This needs a 2-minute check of `r2s -c 'afi @ sym._init'` on the fixture. I did not run it.
- **Q6 (all rows):** None of the nine diffs carries a property test or a Kani harness per transfer. Does the bar apply to rows merged before 2026-12-22, through D835's shared evidence-monotonicity harness when the shared analyses land, or should each merged row get one now?
