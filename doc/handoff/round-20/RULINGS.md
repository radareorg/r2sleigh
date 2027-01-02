# Rulings and working rules carried from the round-20 session

Copied verbatim from the session's memory files on 2026-12-25. Rulings are the user's decisions; the next session follows them.

## round20-autopilot


On 2026-12-11 the user put round 20 on autopilot ("complete everything up, even if it means rewrite in better way") with these rulings:

- Merges: merge each round-20 item PR into `round-20` when CI is green and its adversarial review holds; fast-forward `round-20` into master after the full exit bar. No asking.
- Scope: all of round 20 plus the verified perf plan items (doc: /home/aviuser/r2sleigh-survey/perf-theory/plan.md), pulled forward from rounds 22-24 as they become ready.
- N=256 scaling gate: shapes held OPEN, fixed this run (perf item 8), flipped to blocking when green.
- Rewrites may move census output if equivalence stays green and every moved line is judged.
- OR11: accept the per-body lift store within D588. Orbit lift memo may live beside `shared_specification` (spec-level, outside the query DB). Lazy closure: premises defined on the fixpoint, top added to r2ssa's lattice, land only with 0 unequal roots and D573 green. Walked row may take a measured byte budget (amends the 2026-12-04 ruling for that row only).
- Persistent survey cache: build it this run (checksummed, keyed by binary + spec content hash, through `Source`).
- radare2 PRs: fix review points and reply (no attribution, one-line ##tag commits).
- Mutants budget stays 80: split oversized PRs.

**Why:** the user wants round 20 and the performance plan finished end to end using the 88-core/251 GB host.

**How to apply:** proceed without per-step confirmation inside this scope; still report outcomes, never weaken gates, and ask only for rulings no default covers. Related: [[autopilot-rounds]].

2026-12-12: the user said "keep going, do not wait for my input": after a PR-watch report, act on the proposed next steps without waiting (still never push or comment inside the watch turn itself).

## 2026-12-17 re-plan (user agreed)
Order: correctness first, no rewrite. Round 20 adds the honesty block (D797+): noreturn unknown by default; range-solve exhaustion leaves refusal evidence; assumed frame accesses marked; ub-free premise checked; one owner for callee signatures; source-gold silent wrongs judged. Round 21 = reasoning (signature SCC fixpoint, variadic format arity + alias rows, refusal escalation, demand-driven pdd). Round 22 = one seam: bounded engine iteration (types re-ask SSA). Persistent cache + orbit deferred.
Rulings: unknown-return call renders call + "may not return" marker; assumed frame access = per-access marker (r2ssa states, r2dec spells); grader-wrong silent wrongs go to a judged list with disassembly reason, counted apart; continue rounds 20→21→22 on autopilot.
Basis: /home/aviuser/r2sleigh-survey/thinks/verdict.md (score 6/10).

## 2026-12-17 radare2 upstream ruling
Code flaws (radare2 contradicts its docs/spec, local fix, no policy choice) → fix as one-idea PRs (new or rebase ours per trufae's asks). Design issues (maintainer must choose policy) → raise as issues only, after searching existing issues (ours + others) to avoid duplicates. #27548: let GeunYeongii implement trufae's option 3; we comment agreement and test it. Audit: /home/aviuser/r2sleigh-survey/upstream-gap/report.md.

## 2026-12-18 rulings
- radare2 Plugin RSS gate (crates/r2s/radare2/smoke.py check_files): change to per-file compare (each file vs itself one pass earlier), keep the 4096 kB limit. Stronger gate, not a loosening.
- D242 (cited glibc rows) moves right after D802, ahead of D669/D724/D779 S1-S2 (missing rows cause 2146/2167 D797 markers).
- merge_prefix.sh now stops at a PR not containing the one below (#484 fix was skipped once).

## 2026-12-18 path to 9/10 (user agreed)
- Measure: DWARF-truth corpus (~30 real C programs, -O0/-O2/-O3, x86-64+aarch64, built -g then stripped; grade signatures, types, locals, struct fields, control flow vs DWARF) becomes an up-only CI gate. Build it early (first item after round 20's correctness block lands) so every later item is graded by it.
- Round 21a (new, before round 21): use what the binary states — CFI/eh_frame frame extents (turn assumed frame accesses into proven), DWARF types/names when present, RTTI/vtables, relocation-typed pointers.
- Round 23: rewrite r2types' core as whole-program constraint-based type inference (pointers, structs, subtypes over the call graph): ADR first, build beside old path, judged by the DWARF corpus, delete old path (D1).
- Speed target: release pdd <1 s typical, <5 s for the biggest (pumasim 0x23fdf0 ~21 s today), first answer on libc in a few seconds (D806).
- Order: round 20 (honesty + D242 ...) -> DWARF corpus gate -> 21a -> 21 -> 22 -> 23; autopilot throughout.

## 2026-12-19 rulings
- One toolchain: every CI gcc job is pinned to 13.3.0-6ubuntu2~24.04.2 (the host's), and the equivalence baselines are re-blessed once on CI, with each moved function judged.
- Round-23 r2types ADR (whole-program constraint-based type inference) starts now, design only, in parallel; D810/D811 are designed to fit it.
- Pre-push gate list comes from `r2sleigh-survey/tools/ci_jobs.py HEAD` (every PR job), not a hand list; #500 failed DWARF-Truth because the hand list missed it.
- 2026-12-19 later: temporary breakage OK inside a round. Up-only gates (DWARF, equivalence, certification, census, timing) report-only on the round branch and must be restored at the round exit; fake C, invented facts, panics and Source-Gold still block. merge_prefix.sh tolerates those names and logs them to round-debt.txt.
- Order: round 20, then the type-inference rewrite (old round 23, which absorbs D810, D811 and DWARF types), then the rest of 21a (CFI, RTTI), then 21 and 22.
- Master: fast-forward automatically when a round's exit bar is green, then open the next round; report afterwards. A red exit stops and asks.
- Gate cadence: fast tier per PR, full tier per batch of 3-5 PRs (AGENT-RULES.md).
- 2026-12-19: Round 20 keeps all ~45 rows (typed-C and objects included, on today's r2types). Workflow round20-rows runs 4 lanes at once. Wip from dead slots saved as wip/* branches.
- Type ADR rulings: unproven pointee is spelled `r2sleigh_unproven_u8*` (graded as marked); top-down refinement only for static functions whose address never escapes, with the premise printed; the exit requires no DWARF cell below round 20's exit; the types round is Round 21 (D813 to D822), and the old 21a, 21 and 22 follow it. ADR draft: r2sleigh-survey/adr-type-inference.md.
- 2026-12-20 rulings: merge queue replaces the linear chain. Runs `tools/queue_loop.sh`, which calls `merge_queue.sh` every 5 minutes; open PRs are listed in queue.txt. Each PR is rebased at merge time and needs CI green on its head plus Codex done with nothing unresolved. The reviewer always applies a "confident default" lens. The survey corpus (rust_full, pigz, vim) gets pinned and built locally.
- Recurring defect class found 2026-12-20: missing evidence becomes a confident fact (#508, #514, D801). Audit workflow confident-default-audit writes r2sleigh-survey/confident-defaults.md.
- 2026-12-20 audit result: 23 confident-default defects (16 reproduced), rows D823-D840 in r2sleigh-survey/confident-defaults.md. Rulings: a 5th lane, the round20-evidence workflow, runs them serially. Known<T,R> (D836) moves INTO round 20 and lands first, and every audit row is built on it; the type ADR's Proof/TypeFact are defined on Known.
- Never wait on `pgrep -f` (it matches its own shell); 8 such loops ran for up to 2 days.
- 2026-12-20 rulings: a rewrite to one exhaustive r2ssa OpSemantics table (every old classifier deleted) comes after D836 and before D823. The typed-C rows (D779 S4-S6, D700, D156, D713, T, D261, D263, D83, D70, D71, D703, D728) move to Round 21; D779 S3 only gets finished. D837-D840 move into round 20. Perf: profile now (adr-performance.md), implement after round 20. The workflow is now round20-lanes (5 lanes: evidence, payoff, objects, rest, typed-finish).
- 2026-12-22: no Codex and no Fable (Fable burns credits fast). Default model only; never set model:'fable'.
- 2026-12-22 evidence rulings:
  - Memory ordering is a lifted fact. r2sleigh-lift states plain, acquire, release, seq_cst or exclusive per access; synchronising accesses are never elided. A round trip through escaping memory is Assumed{DataRaceFree}; non-escaping frame memory stays proven.
  - Combined Assumed facts carry the union of their premises.
  - Control: landing pads come from the LSDA as stated edges; returns-twice needs a cited r2abi row; `push; ret` or a return to a non-caller makes the CFG account incomplete, so dependent facts are Unknown.
  - Round 21: Assumed under TypedSource counts as correct for the DWARF exit, with the premise printed.
  - D610: an unproven pointee is `r2sleigh_unproven_u8*` (prior ruling); `word_uN` as a pointee is an integer claim; the loop-phi dereference proof is its own row; the exit gate is restated honestly.

2026-12-22 evidence rulings: evidence-class types in r2ssa; closed reviewed per-library returns-twice list (script-checked) counts as cited r2abi row; glibc only in round 20; import calls keep printed Assumed{FrameIsolation}; unlisted user ops stay sound default. Rows D842–D846 (in confident-defaults.md) fold into round20 lanes.

2026-12-22 rulings: D666 DecBench = clone upstream, pin commit in survey MANIFEST.tsv; trace DWARF report-only debt NOW in parallel (fixes into lanes); measured re-survey after D836+D841 merge; close #433 now.

2026-12-22 principles rulings: principles bar (lattice, OPSEM transfer, fixpoint driver, Known output, complexity, property/Kani per transfer; no hand scans) for ALL analysis rows now, in-flight re-reviewed (text in AGENT-RULES.md); #520 D669 rebuilt on fixpoint (args = caller reaching defs ∩ callee may-read, Unknown when incomplete), scan deleted; audit rows D823–D846 re-planned as a few shared analyses over D841; perf design (cost model, demand-driven queries, summary reuse) written NOW as ADR, built after round 20.

2026-12-23 rulings (re-plan): #520 hole gets interim L0 fix labelled TEMPORARY HACK (BOUNDARY deletes it); merge queue blocks on ANY unresolved Codex thread (any commit) and on DWARF Fast newly-silent facts (count drops stay report-only); BOUNDARY refuses MayHandOn (Unknown, no premise); VALUE origin per byte lane in round 20 (deletes reaching_abi_value_at at once). Plan: shared-analyses.md (VALUE, MEMORY, CONTROL, BOUNDARY; lanes L0–L20); perf design adr-perf-design.md (D858–D861).

2026-12-23 optimization rulings: STOP THE LINE — no feature PR merges while tip-silent.txt is nonempty (queue holds all but L0/SILENT/C1/C6/C3/GATE titles); silent check becomes a hard gate in local fast tier + CI (GATE item). CONTRACT-FIRST — land typed outputs of VALUE/MEMORY/CONTROL/BOUNDARY as Unknown stubs so analyses + consumers build in parallel. Parallel integrators per independent chain; Codex grace 45 min (unresolved threads still block). Measured SCORECARD on round-20 tip every 5 merges replaces estimated ratings.

2026-12-23 type rulings: program-wide type identity (one recovered type unified across functions, no per-function fcn_X_argN tags; no void* for a known pointee) PULLED INTO ROUND 20; DWARF grader grades recovered tags by layout (marked when name says recovered; correct only if members match at stated offsets; silent if any member disagrees); 12 slots + gate-only runs on bincache, never skip a gate for no slot.

2026-12-23 redesign rulings: new component ValueKind (Pointer|Scalar|Unknown + basis) owned by MEMORY ADDR provenance in r2ssa, built FIRST; r2types only consumes it; C5/C6/rest-of-C1 paused (queue holds C5/C6 titles). Separate gate lane: lanes may not edit gates they're graded by; queue blocks PRs touching gate files + crates/. Closed #522 and #528. Fix loop failing same gate twice escalates to redesign. TYPEID blocked: callee layouts don't reach callers (E1: SourceOwnedCalleeSignature carries no records) — redesign on ValueKind + CalleeSummary.

2026-12-24 rulings: VK1 split (VK1a ADDR provenance stratum, VK1b ValueKind on it); X23 shifts/masks give no kind demand; gate lane fixes grader layout (ABI alignment/padding vs cc offsetof) before layout grader lands. valuekind.md = row D863.

2026-12-24 rulings: D827 merged into L10 VALUE (one item; L10 builds the r2abi AAPCS32-VFP s0/d0/q0 result citation and the p1.o floor test). Analysis lanes (CONTRACT then VALUE/MEMVER/EFFECTS/D842/CONTROL/LSDA pads/.cold/BOUNDARY/D789/class gate) start NOW beside vk-chain; VK1a stands in for L11 ADDR.

2026-12-25 VK1a rulings: number⊔address at phi = Unknown(Mixed); base−base same base = Scalar, else Unknown; VK1a moves r2types param/pointee readers in same PR (no compat projection).

2026-12-25 soundness rulings: ALL THREE soundness mechanisms (differential oracle on r2il::eval with random IL programs; Kani-proven per-op transfers + lattice laws; per-function SMT validation of stated facts with budget/refusal). Math→code via ONE GENERIC ENGINE: an analysis = lattice + transfer per op-table column, run by one fixpoint engine, soundness proven once per lattice. VK1a+ and the bespoke analyses wait for the engine design; unblock work continues.

2026-12-25 engine rulings: generic engine design engine-design/engine.md accepted with all 13 recommended answers (see its "Rulings (2026-12-25, user)"). Build plan rows D864–D875: D864 stack base → D865 engine core (L4) → D866 certificate → D867 Machine<W> → D868 oracle + D869 Kani generator (absorbs D835) → D870 SMT (D871 Layer0 lifter vs real machine alongside) → KNOWNBITS(D872) → ADDR → VALUE → MEMVER → CONTROL → EFFECTS+SCC → BOUNDARY → KIND → D873 → D874 Dylints → D875 gates.

2026-12-25: mutants gate bounds missed=0, cost sharded (no 80-mutant count cap); built as a GATE-lane PR. r20-analyses' blocked analysis items (L10/L12/L14/L16-L19) are superseded by engine-build's ports; not relaunched there.

2026-12-25: ARM A32/T32 access ordering is stated by the vendored Sleigh spec (patch ARMinstructions.sinc/ARMv8.sinc), lifter reads it from p-code; delete name-keyed crates/r2sleigh-lift/src/ordering.rs (#544). No semantics keyed on printed mnemonics.

## autopilot-rounds


On 2026-12-05 the user said "keep thing on auto pilot, keep going, we have everything, complete this whole round" for round 19b (r2sleigh #431 successor) plus keeping the user's radare2 PRs healthy.

**Why:** the user wants the round finished end to end without stopping for per-step confirmation.

**How to apply:** within that round, push branches, open/update PRs, rebase stale PRs and reply to reviews without asking; still report outcomes, still never weaken gates, and still ask before anything outside the round (new rounds, rulings like OR33/OR34, irreversible actions such as merging to master or deleting branches). Related: [[pr-watch]].

## questions-first-principles


Every AskUserQuestion offers the 3 best candidate designs, each derived from first principles (state the principle each rests on and its trade-off), not one recommendation plus weak fillers like "keep as is" / "no change".

**Why:** user ruling 2026-12-25 — "the options i select should be also from first principles like 3 best ideas and i chose from them". They want to choose between real designs, mathematically argued.

**How to apply:** for each question, derive 3 genuinely different approaches (e.g. testing vs proof vs construction), name the principle and cost of each, still mark one Recommended. Use multiSelect when options compose. See [[round20-autopilot]].

## audit-workflows


Keep a periodic eye on all running workflows: read live agents' transcripts, find stalls, slow proofs, blind waits, duplicate lanes and leaked slots, hand-check one agent's claim per audit, and fix the cause (relaunch, targeted agent, slot release) on my own. Don't wait for the user to ask "why is it slow".

**Why:** 2026-12-25 the engine-build D864 agent spent 6 h (195 min in Kani runs that timed out on a Vec-sorting lattice) before the user noticed; a verifier also passed #545 whose gate counted 0 under colored Clippy output.

**How to apply:** run `/home/aviuser/r2sleigh-survey/tools/wf_audit.py` (flags STALLED/SLOW/WAIT-HEAVY) on a ~30 min cron; verifiers must show an instrument sees a seeded positive. Related: [[round20-autopilot]], [[build-host-setup]].

## build-host-setup


Agent builds use 8 persistent slot worktrees (/home/aviuser/r2sleigh-survey/slots/s1..s8, acquire/release with tools/slot.sh), a base-binary cache (tools/bincache.sh REV PROFILE FEATURES, built in slots/sbase), and ~/.cargo/config.toml with sccache, 16 jobs, 16 test threads. Every agent prompt should point at /home/aviuser/r2sleigh-survey/AGENT-RULES.md. Cap concurrent building agents at about 8 (one per slot).

Set up because one-worktree-per-agent rebuilt everything (41 target dirs, 381 GB, load 200-300). Related: [[round20-autopilot]].

## radare2-pin-to-master


On 2026-12-08 the user said: once the r2 integration PR (radareorg/radare2#27708) is merged, remove the pin and things should work with master commits.

Today CI pins `RADARE2_URL: https://github.com/0verflowme/radare2` at `RADARE2_COMMIT` (#27708's head, D754) in `.github/workflows/ci.yml`.

**Why:** the fork pin exists only until #27708 lands; the user wants r2sleigh graded against upstream radare2.

**How to apply:** watch #27708 in every PR watch; when it merges, move `RADARE2_URL` to radareorg/radare2 at a master commit that contains it, rerun the plugin/iaito lane and smoke, update D754's row and AGENTS.md's "radare2 master at or after" line, as its own item. Related: [[autopilot-rounds]].
