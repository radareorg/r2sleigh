# Round-20 in-flight items (inventory, 2026-12-25 ~19:30Z)

Each section was produced by a read-only agent from the branch, its logs and the workflow transcripts. "Verified" means run by that agent or read from a gate log; everything else is a claim.

## B1 cjson globals.referenced

**Item.** B1 cjson globals.referenced (D669 floor values): DWARF-Truth Fast Gate regression x86-64/O0/cjson 40->35 and aarch64/O0/cjson 42->41. The cause: a call refused past its arity floor (cJSON_New_Item(&global_hooks)) rendered as a bare `r2sleigh_residual_void(N)` and lost its proven argument 0x40e0b0.

**Branch.**

origin/r20-b1-cjson-globals (one commit on top of base 8f04559de, the D845 L16a review tip; origin/round-20 tip d7a0ba311 has moved past that base). Worktree slot /home/aviuser/r2sleigh-survey/slots/s10 is clean at 37faa2fa9.

**Head.**

37faa2fa966afd86d324edb9ddfab45ab68e0a64 (base 8f04559de0eec9a3509df5ef005f4a3633287346)

**PR.**

none (not opened); body draft at /home/aviuser/r2sleigh-survey/b1/pr-body.md

**State.**

Committed and pushed, no PR open (gh pr list --head r20-b1-cjson-globals returns []). Final mutants run and final x86 equivalence at 37faa2fa9 were interrupted when the user stopped the build agent at about 18:58.

**Done.**

The fix is commit 37faa2fa9, "B1 (D669): a call refused past its floor still passes the floor's values". It touches 20 files, +362/-35.
- r2ssa: adds `SourceCallBoundaryFact::passed`, `passed_arguments()` and `passed_values()` (crates/r2ssa/src/semantic/{facts,boundaries}.rs). This is the proven prefix below a stated floor.
- r2dec: adds `GapMarker::passed`. The residual now spells the passed values, e.g. `r2sleigh_residual_void(1, (uint64_t)0x40e0b0U)`. The prelude helper becomes variadic. Visitors and classes liveness read the passed values (crates/r2dec/src/{ast,codegen,prelude}.rs, render/{calls,values,spelled}.rs, structure/classes.rs).
- census.py and memory_sites.py regexes now accept `residual(N, ...)`.
- Goldens re-blessed and judged by hand: tests/db/census/rv_O2 (`residual_void(3, (uint64_t)0x1370U)`) and tests/db/cmd/landing_pads.
- New tests: r2ssa a_refused_floor_call_passes_the_values_below_its_floor; r2engine tests/engine/arity.rs a_call_refused_past_its_floor_still_passes_the_floor; r2dec tests/staged.rs a_call_refused_past_its_floor_passes_its_floor_in_the_gap; ast::a_gap_s_passed_arguments_are_its_expressions_and_types; classes::a_value_a_call_gap_still_passes_is_read_there (classes.rs:895); pddj.rs check_residual.
- The last amend fixes the MISSED mutants at classes.rs:494 (mut2.log). It removes the `if !marker.passed.is_empty()` guard: the `CStmt::Gap(marker)` arm now always reads `marker.passed`. A hand mutation (`.take(0)`) made the new classes test FAIL (verified).
- PR body draft is ready at /home/aviuser/r2sleigh-survey/b1/pr-body.md. It covers symptom, invariant, design cause, fix, rejected alternatives, complexity, hand-inspected output and tests.

**Verified.**

Run by the build agent (logs in /home/aviuser/r2sleigh-survey/b1/):
- At 37faa2fa9:
  - clippy --workspace --all-features --all-targets -D warnings: clean.
  - fmt --check: OK.
  - structure-report.sh: STRUCT=0.
  - comment_runs.py: no long comment runs.
  - Workspace tests (test4.log, 18:19): 4500 passed, 0 failed, 13 ignored, EXIT=0.
  - DWARF-truth fast gate (dtci4.log, 17:27): 0 REGRESSION, EXIT=0. x86-64/O0/cjson is back to correct 40 (missing 2); aarch64/O0/cjson is back to 42.
  - Silent gate (sgci4.log): 0 failures over 48 cells.
- At earlier amends of the same change:
  - test3.log: 4499 passed, 0 failed. test.log and test2.log failed on goldens rv_O2 and landing_pads plus pddj before the re-bless.
  - Equivalence: x86-64 eq-x86.log and eq-x86b.log EXIT=0 (870 baseline records held). aarch64 eq-a64.log EXIT=0 (870 held). SME 1/1 equal.
  - eq-x86c.log EXIT=1, only for `tests/corpus/shapes.c::gcc-O2::shape_mutual_even: left equal (now slow)`. That is a timing ratchet; its cause was not judged.
  - Certification: cert-base and cert-head are identical (rendered 311, refused 180, no body 8, 0 panics or crashes; arity 107 graded, 0 invented or dropped).
  - Release timing (timing.log): EXIT=0. Worst ratios: pumasim pdd @0x23fdf0 at W=64 1.29x time with heap 1.00; pumasim afl 1.23x.
  - history gate: 15 functions, 0 moved. hostile: 922 files, 0 over budget (both budgets).
  - quality gate qg2: passed.
- Mutants (mut.log, earlier commit): missed ast.rs:840 and :1078 visit_types(_mut), calls.rs:422 and :428 refused_passed, values.rs:1837 refused_arguments. These were addressed by the later tests, but no complete mutants run has confirmed it.
- NOT verified: coverage.log EXIT=1 (`clang: unsupported option '-arch'`, a host toolchain issue, not this change). The engine arity test was never run against the base to show it fails there; it was only inferred from the code.

**Remaining.**

1. The diff-mutants gate at 37faa2fa9 has not completed. mut3.log found 43 mutants, then was interrupted. Need 0 MISSED, including the earlier ast.rs, calls.rs and values.rs misses.
2. x86-64 equivalence at 37faa2fa9 has not completed. eq-x86d.log stopped at 51 timing lines with no EXIT. The final amend changed r2dec liveness, so rendering could move. The shape_mutual_even "now slow" from eq-x86c needs a judgment (most likely load noise on a host running about 8 builders).
3. Optionally re-run aarch64 equivalence and release timing at 37faa2fa9: those ran before the last classes.rs amend.
4. Rebase onto the current origin/round-20 tip (d7a0ba311) or stack it with gh stack link, then open the PR with pr-body.md.
5. Verifier (B1.verdict.5.json) open point: r2engine query/proved.rs `Anchored::calls` still maps refused calls to Err with no arguments, so pddj shows `calls: []`. This commit does not touch proved.rs. Decide whether to fix it here or file it.

**Next steps.**

1. cd /home/aviuser/r2sleigh-survey/slots/s10 (or a fresh worktree at origin/r20-b1-cjson-globals). Run `git log -1` and expect 37faa2fa9. Run `git status` and expect clean.
2. Make sure no stale cargo-mutants process holds target/mutants-diff/mutants.out/lock.json: `pgrep -af cargo-mutants`. Then run `R2SLEIGH_MUTANTS_BASE=8f04559de0eec9a3509df5ef005f4a3633287346 bash scripts/quality-gate.sh --only diff-mutants`. Expect 0 MISSED. For any miss, add a behavior test.
3. Run `cargo build --profile ci -p r2s --features sleigh,oracles`, then `python3 tests/equiv/run_equiv.py --r2s target/ci/r2s --baseline tests/equiv/baseline.json --out <dir>`. Expect 870 held and EXIT=0. If shape_mutual_even shows "now slow" again, re-run it on a quiet host and compare against the base binary.
4. Rebase onto origin/round-20 and re-run `cargo test --workspace --all-features --no-fail-fast` plus `python3 tests/dwarf_truth/grade.py --tier fast --baseline tests/dwarf_truth/baseline.json` (expect cjson x86-64 40, aarch64 42). Push with --force-with-lease.
5. Run `gh pr create --base round-20 --head r20-b1-cjson-globals --body-file /home/aviuser/r2sleigh-survey/b1/pr-body.md`, with gate numbers updated to the final run.
6. Decide on the proved.rs `calls: []` follow-up (see the verdict) and on the separate GATE item: ratchet() compares against the committed baseline, not the PR base.

**Risks.**

- Rendering moves on purpose: refused-floor residuals now carry arguments (goldens rv_O2 and landing_pads, census regexes). Any other golden or census line with a floor-refused call will move too.
- The base has moved: round-20 is now d7a0ba311, so the rebase may conflict in r2dec/r2ssa.
- The prelude helper signature changed to `void r2sleigh_residual_void(uint32_t site, ...)`, so external consumers of the prelude change too.
- The perf tail (pumasim 1.29x at W=64) passed the budget but was measured at a pre-final amend on a loaded host.
- Interrupted runs left output in slot s10's target/mutants-diff. Clean it before re-running.

## L3 OPSEM

**Item.** L3 OPSEM (D841) rebase: #546 is conflicting and its CI never ran. Stacked on it: #540 CONTRACT, then the L13 stack #541-#544.

**Branch.**

origin/wip/handoff/r20-l3-opsem-rebased (45459c365) is the rebased L3. PR #546's head is still origin/r20-l3-opsem (af2f62a16), the old one, never force-pushed. The slot /home/aviuser/r2sleigh-survey/slots/s3 holds the local branch r20-l3-opsem at 45459c365 and is still claimed (slots/s3.claim exists).

**Head.**

45459c365 (rebased L3 tip, 8 commits over round-20 c04c302c1). Old PR head: af2f62a16. origin/round-20 tip is now d7a0ba311, 2 commits past the rebase base (3cf2d2b91 and d7a0ba311, both GATE commits touching ci.yml, quality-gate.sh, mutants_diff.py and test_ci_plan.py).

**PR.**

#546 L3 (r20-l3-opsem->round-20, head af2f62a16, CONFLICTING). #540 CONTRACT (r20-contract->r20-l3-opsem, head 9704c4989, CONFLICTING; failing: Format+Clippy+Unit Tests, Comments stay one or two lines, DWARF-Truth Fast). #541 L13 1/4 (r20-l13a, b94408ebc; failing: Fmt+Clippy+Unit, DWARF Fast). #542 L13 2/4 (r20-l13b, 06cfae4b7; failing: Fmt+Clippy+Unit, Comments, DWARF Fast). #543 L13 3/4 (r20-l13c, 3cf48e3ef; failing: same 3 as #542). #544 L13 4/4 (r20-l13, 325064ea5; 9 failing: Fmt+Clippy+Unit, Timing vs Base, DWARF Fast, and DWARF Full x86-64/aarch64 at O0, O2 and O3). A newer #544 head exists at origin/wip/handoff/r20-l13-sleigh-ordering db29284b7, which is r20-l13 plus one commit: "A32/T32 orderings are stated by the Sleigh, not a mnemonic list".

**State.**

Rebased and fmt/clippy clean, but the workspace tests were interrupted and never finished. Not pushed to PR #546. #546 is still CONFLICTING and its CI never ran (1 check, GitGuardian). #540 is CONFLICTING. #541-#544 are red.

**Done.**

The rebase agent (aea289f877dad98ee, main session) ran `git rebase origin/round-20` of r20-l3-opsem in slot s3 and resolved two conflicts. (1) scripts/structure-baseline.txt: long_comments set to 2211. The resulting baseline differs from round-20's in too_many_lines (232 to 231), excessive_nesting (412 to 405) and long_comments (2216 to 2211). (2) crates/r2source/src/confidence.rs, `ungranted_grade`: kept round-20's `pub` because D833 added callers in r2types/src/function_facts/returns.rs:147 and r2dec/src/render/proof.rs:742, and took L3's `#[inline]`. git dropped df2ad4cd5 (the baseline bless) as already upstream. Commits now go aa6425be4..45459c365. The main session pushed slot s3 to wip/handoff/r20-l3-opsem-rebased. The user then stopped the agent while it was waiting on tests.

Root cause of #540's conflict, found in this survey: r20-contract does not sit on the current L3. It carries an OLD copy of L3, bb22a1e66..ae4c92545 (7 commits, equal to the old L3 minus df2ad4cd5 and af2f62a16), on base 7c6698d22, followed by 3 CONTRACT commits: 73a0d3f45, 95a1d50da and 9704c4989. The L13 stack is linear on top: l13a over 9704c4989, l13b over b94408ebc, l13c over 06cfae4b7, l13 over 3cf48e3ef.

**Verified.**

Run by the rebase agent on 45459c365: `cargo fmt --all -- --check` exit 0, and `cargo clippy --workspace --all-features -- -D warnings` finished with 0 warnings. `cargo test --workspace --all-features --no-fail-fast` was started into /tmp/l3-test.log, but the log stops at "Compiling r2s" with no EXIT line, so there is no test result. Equivalence, quality-gate, mutants, census, DWARF, Source-Gold and structure-report were not run on 45459c365.

Checked read-only in this survey with git merge-tree:
- 45459c365 merges cleanly into current round-20 d7a0ba311.
- Rebasing the 3 CONTRACT commits from ae4c92545 onto 45459c365 merges cleanly.
- The L13 restack was not simulated.

The #546 body's gate numbers (4505 passed, 0 failed, 13 ignored; quality-gate pass with 870 equivalence records; 250 mutants with 197 caught and 53 unviable; census ratios; DWARF Fast exits 1 on cjson globals.referenced, the same as the parent) were measured on the old af2f62a16 over ecc510f96, not on 45459c365.

**Remaining.**

1. Re-verify L3 on the current round-20 tip (rebase or merge-check 45459c365 over d7a0ba311), then run the full exit bar and every job ci_jobs.py lists.
2. Force-push to r20-l3-opsem and update #546's body: new shas, which commit was dropped, how each conflict was resolved, the new gate numbers.
3. Restack #540 onto the new L3 and fix its red jobs: Fmt/Clippy/Unit, Comments stay one or two lines, DWARF Fast.
4. Restack #541-#543 and fix their red jobs.
5. #544: take db29284b7 from the wip branch, restack it, and fix the Timing and DWARF Full failures.
6. Release slot s3.
7. Check whether round-20's new sharded mutants gate (3cf2d2b91) replaces the old budget-of-80 refusal that #546's body warns about.

**Next steps.**

1. `S=$(/home/aviuser/r2sleigh-survey/tools/slot.sh acquire l3)`. In that slot run `git fetch origin && git checkout -B r20-l3-opsem origin/wip/handoff/r20-l3-opsem-rebased && git rebase origin/round-20`. This is expected to be clean; it must still keep `#[inline] pub fn ungranted_grade` and long_comments 2211, or re-bless the baseline.
2. In the slot, run `cargo fmt --all -- --check; cargo clippy --workspace --all-features -- -D warnings; cargo test --workspace --all-features --no-fail-fast; bash scripts/structure-report.sh; scripts/quality-gate.sh`, plus every job from `python3 /home/aviuser/r2sleigh-survey/tools/ci_jobs.py HEAD` (equivalence on x86-64 and aarch64, census, DWARF-Truth fast, Source-Gold, mutants). Record the numbers.
3. `git push --force-with-lease=r20-l3-opsem:af2f62a16 origin HEAD:r20-l3-opsem`, then `gh pr edit 546 --body-file ...` with the updated shas and gates. Confirm CI starts: more than 1 check, mergeable=MERGEABLE.
4. Restack CONTRACT with `git checkout -B r20-contract origin/r20-contract && git rebase --onto r20-l3-opsem ae4c92545`. Fix #540's Fmt/Clippy/Unit, Comments and DWARF-Fast failures (read the logs with `gh run view --log-failed`), then force-push r20-contract.
5. L13: `git rebase --onto r20-contract 9704c4989 r20-l13a`, then do the same onto l13a for l13b (old base b94408ebc) and onto l13b for l13c (old base 06cfae4b7). Restack l13 from origin/wip/handoff/r20-l13-sleigh-ordering (db29284b7) with old base 3cf48e3ef. Fix the red jobs on each, then force-push (or use `gh stack`).
6. `tools/slot.sh release` for s3 and the new slot. Merge bottom first: #546, #540, then #541-#544.

**Risks.**

- r20-contract duplicates the L3 commits under other shas. A plain `git rebase` of the contract branch would re-apply them and conflict, so use `--onto ... ae4c92545`.
- The tests on 45459c365 never finished, so a test break from round-20's D833 changes, or from the 2 newer GATE commits, has not been ruled out.
- #546's body describes af2f62a16 and goes stale after the push.
- Mutants on the L3 diff (250 over 24 files) exceed mutants_diff.py's old budget of 80. Round-20's new sharding (3cf2d2b91) may change how CI treats this. Unverified.
- The DWARF-Truth fast regression on cjson globals.referenced comes from round-20 and also shows on the parent, so expect it red on every PR in the stack.
- #544 is being edited in slot s1 (the ARM ordering rewrite). The agent that pushed db29284b7 may not be finished.
- Slot s3 is still claimed and holds a target directory.

## L13

**Item.** L13 (D842 4/4): ARM A32/T32 memory ordering stated by the vendored Sleigh. User ruling 2026-12-25: delete the name-keyed crates/r2sleigh-lift/src/ordering.rs.

**Branch.**

origin/wip/handoff/r20-l13-sleigh-ordering at db29284b7 (= origin/r20-l13 325064ea5 + 1 commit). PR #544's head is still origin/r20-l13 at 325064ea5. Its base is r20-l13c (3cf48e3ef, D842 3/4), and the stack runs l13a b94408ebc, l13b 06cfae4b7, l13c 3cf48e3ef above round-20. The local branch r20-l13 in slot /home/aviuser/r2sleigh-survey/slots/s1 is also at db29284b7 with a clean tree.

**Head.**

db29284b78458e7cf7bd6b2ac3a1072d354c5070 (parent 325064ea59f3d1ab79adef8b7736aebdb96d12f6)

**PR.**

#544 "L13 (4/4): the lift states each access's ordering; V5' over AArch64 and the A32/T32 list (D842)". It is OPEN and MERGEABLE, base r20-l13c, head r20-l13 at 325064ea5, and its body still describes the A32/T32 mnemonic list.

**State.**

The fix is committed and pushed only to the wip/handoff branch. It is not on r20-l13 or PR #544. Local gates mostly pass, but the structure ratchet still fails and equivalence was not run. The PR's CI is red on the old head 325064ea5.

**Done.**

Commit db29284b7 (20 files, +534/-515):
- Vendored ARM Sleigh patched under vendor/sleigh-config/ghidra/Ghidra/Processors/ARM/data/languages/ (ARM.sinc +8, ARMinstructions.sinc +14, ARMTHUMBinstructions.sinc -2, ARMv8.sinc +124/-):
  - lda*: LoadAcquire after the read.
  - stl*: StoreRelease before the write.
  - A32 ldrex*: ExclusiveAccess.
  - ldaex*: both markings.
  - stlex*: release, then a store conditional on hasExclusiveAccess, with its status.
  - ldaexd/stlexd: word-order fix.
  - swp/swpb: AtomicBegin/AtomicEnd around the read and write.
- The patch is recorded in vendor/README.md.
- Deleted crates/r2sleigh-lift/src/ordering.rs (LISTED, listed()) and its caller state_listed_orderings. Also deleted the pcodeMnemonic passthrough: sleigh.cc/.hh, libsla-sys bridge.cc/.hh, sys.rs, libsla sleigh.rs. disasm/mod.rs is back to the parent's version, so there is no extra re-decode.
- internal_control.rs: conditional_store goes through stores_under, so the second word of strexd/stlexd is now under the monitor.
- skips.rs: an ordering fence is kept inside a predicated run.
- Tests rewritten in crates/r2sleigh-lift/tests/exclusive_access.rs and tests/thumb_mode.rs. They use real A32/T32 bytes and include eval tests for exclusives and swp.
- ROADMAP.md and doc/r2il.md updated.

Old table vs new Sleigh comparison (ran a temporary test, ordering_matrix_dump, before and after the change):
- 100 rows (/tmp/l13s/matrix.tsv, old.tsv, new.tsv): 70 identical, 30 moved.
- The moves, judged in the commit message: strexb/strexh lost an unmodelled callother. Predicated exclusive and swp rows (A32 ...eq, and T32 inside an IT block) now refuse; the old table stamped Exclusive on a LoadGuarded.
- The markdown table for the PR body is /tmp/l13s/pr_table.md (102 lines). It exists only locally in /tmp and has not been posted.

Verified by running, per the builder transcript in wf_9704f876-96b:
- cargo fmt --all.
- cargo clippy --workspace --all-features -D warnings finished clean (run before the last test doc-comment edit).
- cargo test --all-features --no-fail-fast -p r2sleigh-lift -p r2ssa -p r2engine -p r2il: 41 suites, 2730 passed, 0 failed.
- After the final edits, r2sleigh-lift alone: 27 suites, 214 passed, 0 failed.
- With the old .sinc restored, the new tests fail 2 of 8 (every_a32_and_t32_synchronising_access_is_stated_by_its_sleigh, eval_runs_an_a32_exclusive_and_swap_as_the_arm_arm_states), so they detect the patch.
- comment_runs.py --base 3cf48e3ef: the change adds no long run.
- diff_r2.py against radare2 6.2.4 (wrapper /home/aviuser/r2sleigh-survey/r2-6.2.4/radare2-wrapper.sh) on /tmp/l13s/armcorpus: base 325064ea5 and head db29284b7 outputs are byte-identical, both exit 1 with standing judged rows.
- r2s binaries built at /home/aviuser/r2sleigh-survey/bincache/{325064ea5...,db29284b7...}-ci-sleigh/r2s.

**Verified.**

Run locally in slot s1:
- fmt and clippy clean.
- Tests: 2730 passed / 0 failed across lift+ssa+engine+il; 214/0 for lift after the final edits.
- The old-vs-new matrix: 70 identical / 30 moved.
- diff_r2 on ARM: base and head identical.

Not run:
- Equivalence (x86-64 and aarch64).
- The full workspace suite.
- Census, certification, Kani, mutants.
- CI on db29284b7, which has never been pushed to a PR branch.

PR #544 CI on the old head 325064ea5 has these failures:
- "Format + Clippy + Unit Tests": structure ratchet, long_comments rose from 2212 to 2215.
- "Timing vs Base": libarm.so aa instructions 1,538,305 -> 1,572,379 (x1.0222), caused by the re-decode that db29284b7 deletes. This is expected to clear but has not been checked.
- DWARF-Truth Fast plus all 6 Full jobs: cjson globals.referenced, aarch64/O0 42 -> 41 and x86-64/O0 40 -> 35. The cause has not been investigated, and it is not known whether L13 or the stack below causes it.
- Everything else passed, including equivalence x86-64/aarch64 and the radare2 differential.

**Remaining.**

1. Structure ratchet: long_comments is still 2215 against the blessed 2212 on db29284b7. That is the same count as the parent, so the +3 comes from the earlier L13 commits. Shorten three runs to two lines or fewer (find them with scripts/comment_runs.py), or bless at item exit if that is policy.
2. DWARF-Truth regression (cjson globals.referenced on x86-64 and aarch64 O0): find whether it is from L13 4/4, from l13a-c, or pre-existing on round-20. Fix it at the owner or record the cause.
3. Run equivalence on aarch64 and x86-64 (expect no move on x86-64).
4. Move the commit onto r20-l13 with git push --force-with-lease origin db29284b7:r20-l13, then check CI. Timing should clear because the re-decode is gone.
5. Update the PR #544 body: replace the "A32/T32 list" text with the Sleigh patch description and the 100-row table from /tmp/l13s/pr_table.md. That file is in /tmp and may be lost, so regenerate it if it is missing.
6. Coordinate with r20-b2-continuation-value (328425762, which needs a rebase onto round-20). It no longer conflicts on native_parts, because db29284b7 restores the parent's disasm/mod.rs. Read only.
7. Release slot s1 (the /home/aviuser/r2sleigh-survey/slots/s1.claim directory is still present).
8. Optional: offer the .sinc patch to Ghidra upstream.

**Next steps.**

1. cd /home/aviuser/r2sleigh-survey/slots/s1 (or a fresh slot via tools/slot.sh); git fetch origin; git checkout -B r20-l13 origin/wip/handoff/r20-l13-sleigh-ordering
2. python3 scripts/comment_runs.py --base origin/round-20 to list the runs the L13 stack added; shorten them; bash scripts/structure-report.sh until long_comments is at or below 2212.
3. cargo fmt --all -- --check && cargo clippy --workspace --all-features -- -D warnings && cargo test --workspace --all-features --no-fail-fast (report the totals).
4. Equivalence with python3 tests/equiv/run_equiv.py --target aarch64 and --target x86-64, using the r2s from tools/bincache.sh <sha> ci sleigh. Use qemu at /home/aviuser/r2sleigh-survey/tools/qemu (see AGENT-RULES.md).
5. Reproduce the DWARF-Truth gate locally on cjson O0 at origin/round-20, at r20-l13c (3cf48e3ef) and at HEAD. Bisect the drop in globals.referenced and fix it at its owner.
6. git push --force-with-lease=r20-l13:325064ea59f3d1ab79adef8b7736aebdb96d12f6 origin HEAD:r20-l13
7. gh pr edit 544 --body-file <new body: Sleigh patch summary + table from /tmp/l13s/pr_table.md + judged moves + the inspected output>; watch gh pr checks 544, especially Timing vs Base, Format+Clippy, DWARF-Truth.
8. Merge order: the stack r20-l13a, r20-l13b, r20-l13c, r20-l13 merges bottom first, per gh stack.

**Risks.**

- Predicated exclusives and swp (A32 cond, T32 in an IT block) now refuse instead of lifting. This is judged correct, since the IL has no guarded LoadLinked/StoreConditional/Atomic, but it is a visible coverage loss on ARM.
- The vendored Ghidra .sinc now diverges from upstream. It is recorded in vendor/README.md, and a future Ghidra re-vendor must carry it.
- The DWARF-Truth regression has no known cause and may block the merge.
- /tmp/l13s artifacts (the matrix, the old/new TSVs, pr_table.md, armcorpus) are not durable.
- The builder was interrupted by the user mid-run after the diff_r2 step, so it updated neither the PR body nor r20-l13.

## B4

**Item.** B4: parameter-row class lattice in r2types. A slot with no class evidence is spelled unproven, not the integer word. This fixes the SILENT gate failure on #532, where tinyexpr power's parameter 0 became newly silent.

**Branch.**

origin/r20-b4-param-class at 5b8afdb71, one commit on parent c04c302c1. origin/round-20 has since gained 2 commits (3cf2d2b91, d7a0ba311, both mutants-gate changes), so the branch needs a rebase. Local worktree: /home/aviuser/r2sleigh-survey/slots/s8 on branch r20-b4-param-class, clean at 5b8afdb71.

**Head.**

5b8afdb71

**PR.**

none (branch pushed, no PR; it relates to #532 L5c 1/2 and #533 L5c 2/2, both OPEN)

**State.**

Committed and pushed as a safekeeping push (the main session's bulk "pushed ss8 -> r20-b4-param-class"). There is no PR and no CI run (0 check-runs on 5b8afdb71). Most gates were run locally and passed. The quality gate was killed during the Kani phase (EXIT 143) when the user interrupted build agent a899ec60ca79647fb in wf_50b9bc54-103. The workflow journal has no result for this agent.

**Done.**

Commit 5b8afdb71, "SILENT: a parameter row with no class evidence is unproven, never defaulted". 45 files, +664/-415.
- crates/r2types/src/parameter_types.rs (+152): new `ParameterClass` lattice {Top, Integer, Pointer, Float, Bottom} with `meet`, `of_type` and `settle`. Also an exhaustive unit test `the_class_meet_is_a_bounded_semilattice`, the test `a_width_only_integer_row_is_never_a_default_class`, and a Kani harness `kani_proofs::class_meet_is_a_bounded_semilattice`.
- crates/r2types/src/facts.rs: adds `PointerRefusal::NoClassEvidence`.
- crates/r2types/src/function_facts/mod.rs: the exact-source parameter row now meets the declared bound, the certified pointer, the solved value class, its lane's stated sign and the solve's conflict.
  - Only a proven Integer keeps `r2sleigh_word_uN`.
  - Top becomes `unproven_parameter`, refused as NoClassEvidence, or as HandedUnproven where only doubt reached it.
  - A pointer with no stated pointee is refused as PointeeUnstated; Bottom as ClassConflict.
  - The unproven carrier is weak storage, so a later solved type still replaces it.
- New engine test crates/r2engine/tests/engine/class_evidence.rs (`a_parameter_only_spilled_and_stored_is_unproven_for_want_of_class_evidence`). The agent wrote it as a red test on base first.
- Spelling updates in about 15 engine and r2s tests. Re-blessed goldens: 16 census files and 6 tests/db/cmd files (landing_pads, noreturn_guards, rails, refusals, structure, tiers).

**Verified.**

All results below were run by agent a899ec60 in slot s8.
- **Full suite:** `cargo test --workspace --all-features --no-fail-fast` gave 4498 passed, 0 failed, 13 ignored. Clippy `-D warnings` exited 0 and `cargo fmt` was run. Both were on pre-rebase commit 0760badfb (on 8f04559de); after the rebase to c04c302c1 only the ci shell was rebuilt.
- **DWARF-Truth fast tier** (`tests/dwarf_truth/grade.py --tier fast`, head vs base shell c04c302c1): the silent gate (`--silent-gate --require-base`) exited 0. Silent facts went from 4758 at base to 3939 at head: 819 gone, 0 new, all 819 in signature.param_type.
- **Merged with #532:** with #532's head at the time (75baafbd4) merged into a throwaway branch (d19b7b209, census conflicts taken from #532), the silent gate reported "0 silent-gate failures over 1 reports (48 cells graded at the base)". power parameter 0 is silent at neither head nor base, on x86-64/O0 and aarch64/O0.
- **pdd on power** (`s 0x40232e; pdd` on target/dwarf-truth/bin/x86-64/O0/tinyexpr/stripped):
  - #532 alone renders `fcn_40232e(r2sleigh_word_u64 arg0)` with no doubt, which reproduces the bug.
  - With B4 merged it renders `r2sleigh_unproven_u64 arg0` with "parameter 0 is unproven (PointeeUnstated)".
  - At base it was ClassConflict.
- **Equivalence** (`tests/equiv/run_equiv.py` with the baseline, x86-64 and aarch64 with qemu): both exited 0, "870 baseline records held", 0 moved and 0 missing on each. This was B4 alone, not merged with #532.
- **Source-Gold:** the x86-64 job's 8 steps and the aarch64 job, replayed from ci.yml, all gave STEP-EXIT 0.
- **Quality gate** (`R2SLEIGH_MUTANTS_BASE=<round-20> scripts/quality-gate.sh`):
  - Phases [1] through [5] completed: tools, dependencies, fmt+Clippy, r2rewrite tests, and Dylint held to its baseline. The only two warnings are in files this commit does not touch (r2types analysis/mod.rs:675, r2dec render/calls.rs:214).
  - In Kani [6], 10 harnesses were SUCCESSFUL and 0 FAILED before it was killed. The new `class_meet` harness had not run yet.
- Log artifacts are in /tmp/b4g/ (dt.json, dt-merged.json, eq-x86/, eq-a64/, sg-*.log, qg.log) and are lost when this host goes away.

**Remaining.**

1. Rebase onto the current origin/round-20, then re-run the full workspace suite. It has not run on the rebased tree.
2. Finish the quality gate: the Kani phase (including the new `class_meet_is_a_bounded_semilattice` harness), mutants on the changed lines, and the later phases.
3. Not run at all: the census (`scripts/census.py contain`, with each moved line judged), certification (`certify_render.py`), the radare2 differential gate, the hostile gate, release `pdd` timing on the large 0pack/pumasim functions, and `scripts/structure-report.sh`.
4. Open a PR stacked on round-20 (or on #532, depending on merge order) with the hand-inspected output recorded: power at 0x40232e and factor at 0x402434.
5. The claim that this also fixes the 358 full-tier mujs Math_* p0 silent lines is UNVERIFIED. Only the fast tier ran (it has no mujs). The only mujs reference is a test comment about `Math_abs`. A full-tier grade is needed.
6. Fix-plan items not done:
   - (A-ii) Remove UnstatedWord from `is_width_only`, or rule otherwise. The diff does not touch `is_width_only`.
   - (A-iii) Audit the return row (signature.return has 360 silently wrong in the fast tier) and locals.slot_type for the same default.
   - (B) r2image states runtime absence and `only_called` is re-keyed on it. This needs a ROADMAP ruling, and it is what would recover #532's 9 x86-64 and 28 aarch64 unproven-return equivalence moves.
7. Verdict v5 found a D801 violation in #532 that B4 does not address: power's extern for next_token (0x401b18) is `r2sleigh_word_u32*` while its definition is `struct fcn_401b18_arg0*`, so the parameter now depends on only_called.
8. #532's head is now 62962e70d, not the 75baafbd4 that was tested merged.

**Next steps.**

1. `cd /home/aviuser/code/r2sleigh && git fetch origin && git switch -c r20-b4-param-class origin/r20-b4-param-class && git rebase origin/round-20`.
2. `cargo fmt --all -- --check && cargo clippy --workspace --all-features -- -D warnings && cargo test --workspace --all-features --no-fail-fast`. Expect about 4498 passed, 0 failed.
3. `R2SLEIGH_MUTANTS_BASE=$(git rev-parse origin/round-20) bash scripts/quality-gate.sh` and let the Kani phase finish.
4. `cargo build --profile ci -p r2s --features sleigh,oracles`, then `python3 tests/dwarf_truth/grade.py --r2s target/ci/r2s --tier fast --base-r2s <round-20 shell> --head-sha HEAD --base-sha <round-20> --json /tmp/dt.json`, then `grade.py --silent-gate /tmp/dt.json --require-base`. Repeat with `--tier full` to test the mujs Math_* claim.
5. Merge the current #532 head (62962e70d) into a scratch branch and re-run the silent gate and `s 0x40232e; pdd` on target/dwarf-truth/bin/x86-64/O0/tinyexpr/stripped. Expect `r2sleigh_unproven_u64 arg0`.
6. Run the census contain, certify_render.py, diff_r2.py, the hostile sweep, release pdd timing on 0pack/pumasim, and `bash scripts/structure-report.sh`.
7. `gh pr create --base round-20 --head r20-b4-param-class`. Cite blocker B4, the trace and the gate numbers, and state that it unblocks #532's SILENT gate.
8. Track fix-plan items A-ii, A-iii and B as follow-ups. B needs a ROADMAP ruling.

**Risks.**

- The gate numbers predate the rebase onto 3cf2d2b91/d7a0ba311. Those commits change only the mutants gate, so the risk is low, but this is unverified.
- The 16 census and 6 cmd goldens were re-blessed, and the moved lines have not been judged by hand against the census gate.
- Equivalence held at 870/870, but it was not re-run with #532 merged.
- The new Kani harness has never completed a run.
- Merging with #532 will conflict on census goldens (branchy_gcc_x64_O0, rv_O0g_stripped, shapes_gcc_x64_O0), which will need a re-bless.
- The mujs 358 claim is plausible but unproven.

## Q11

**Item.** Q11 (GATE lane: truth per grade, DWARF-Truth and Source-Gold) and L20 / D835 (class gate: the WILDCARD_OVER_OP Dylint)

**Branch.**

Q11: origin/r20-q11, head d6dd6ceec, based on round-20 8f04559de. L20: origin/r20-l20, head 615949d77, plus WIP origin/wip/handoff/r20-l20 at 4a13f4cef (one commit on top of 615949d77), based on 8f04559de. Neither branch has a PR. Both merge into the current origin/round-20 (d7a0ba311) with no conflict (checked with git merge-tree). Neither touches crates/ (checked with a three-dot diff). The 4 round-20 commits since 8f04559de touch none of their files.

**Head.**

Q11 d6dd6ceec (chain 466d243ea, b105dde1f, 1cbbb2fb2, d6dd6ceec on 8f04559de); L20 615949d77 on r20-l20 (chain 06f131343, 59343fbb8, a6b4ff672, 615949d77), WIP 4a13f4cef on wip/handoff/r20-l20

**PR.**

none (r20-q11: no PR; r20-l20: no PR)

**State.**

Q11: pushed, no PR; review round #1's fix is committed (d6dd6ceec) but was never re-reviewed, and its baseline is stale. L20: pushed, no PR; the WIP for review round #2 passes ui but has not been run over the workspace, so STANDING is not recounted.

**Done.**

Q11 (workflow wf_d0fa67e7-96f, slot s4 = /home/aviuser/r2sleigh-survey/slots/s4, currently checked out at d6dd6ceec)
- 466d243ea, impl. A correct fact may fall only to `marked` under a cause from a closed list: MayHandOn, OpenEdges, Mixed, Exhausted. The rule is checked per fact, as a multiset.
- b105dde1f. Baseline schema 2 -> 3. Cells recorded before this change keep the old count floor.
- 1cbbb2fb2, review #0 fix. main() now records correct_facts and marked_facts for each base cell. against_base() runs both falls() and newly_silent. With --require-base, a run that compared zero correct facts fails. The summary line now prints how many base correct facts it compared.
- d6dd6ceec, review #1 fix. A marked fact's causes are now every doubt its record states about that fact, unlisted ones included and spelled as the record spells them (source_verdict.residual_cause, floor_causes). Before this, causes were the listed ones found anywhere in the function. New red-first tests: a return marked unproven-return beside an unrelated open edge, and a param_count marked variadic-tail beside a HandedOn floor, each fail with 'marked under unlisted ...'. Also the source-gold test test_an_open_edge_does_not_excuse_an_unlisted_doubt_beside_it.
- Files: scripts/source_verdict.py, scripts/differential_truth.py, scripts/test_differential_truth.py, tests/dwarf_truth/{facts,grade,test_dwarf_truth}.py, tests/dwarf_truth/baseline.json, doc/adr-dwarf-truth.md (section "Falls").

L20 (workflow wf_3860e745-046, slot s7 = /home/aviuser/r2sleigh-survey/slots/s7 at 4a13f4cef, worktree clean)
- 06f131343, impl. New lint WILDCARD_OVER_OP. It counted 535 sites by file in class-baseline.txt.
- 59343fbb8, review #0 fix. Rules 1-5 of the spec. No owner-file or asks-the-owner exemption. The count is held in an in-lint STANDING list keyed by function (193 sites), checked exactly by check_crate_post. class-baseline.txt is gone. The sibling WILDCARD_OVER_ONE_OP warns on one-variant sites. warning-baseline.txt 2 -> 249. New source invariant no_crate_silences_the_confident_default_class.
- a6b4ff672, review #1 fix. Adds chains, the MachineExprKind view (OPERATION_VIEWS in named.rs), and tuple and slice positions. STANDING 193 -> 213 sites (174 -> 193 entries). unused_pub.py now cuts STANDING lists before counting, and its baseline goes 963 -> 974. warning-baseline 249 -> 277.
- 615949d77. Four lint files go back to the parent's bytes; a rustfmt reflow had slipped in.
- 4a13f4cef, WIP for review #2 (adcbd1fec63f6b433). It changes only src/wildcard_over_op.rs plus the r2engine ui fixture and its .stderr:
  - Grades by walking the pattern, not the peeled scrutinee type: Option of a tuple, a struct field, a nested tuple, Result, Option<Option<_>>, and an op inside an ungraded enum.
  - Treats a method call or an index on the same receiver with the same arguments as one place.
  - Aliases and sequential `if let` statements stay one-variant warnings.
  - The ui fixture holds a probe for each shape. The blessed .stderr shows 23 denies and 11 warnings.

**Verified.**

Q11, verified by running (agent transcripts):
- At 1cbbb2fb2: DWARF-Truth unittests 48 OK; scripts/test_differential_truth.py 182 OK; test_ci_plan OK; quality-gate --only leftovers,contracts passed.
- At d6dd6ceec: DWARF-Truth 50 OK, test_differential_truth 183 OK. The new tests fail on the old owner code (checked by stashing it).
- Fast tier at d6dd6ceec, with the 8f04559de r2s as both head and base binary, output in slots/s4/target/q11fix2/: grade.status = 2, "the harness or corpus changed since the baseline was recorded". d6dd6ceec changed harness files but did not re-record tests/dwarf_truth/baseline.json, so CI's DWARF-Truth step will exit 2 as it stands.
- `grade.py --silent-gate report-fast.json --require-base --expect-head d6dd6ceec --expect-base 8f04559de`: exit 0, "0 silent-gate failures over 1 reports (48 cells graded at the base, 6295 base correct facts compared)".
- Marked-cause census on that fast report: 1198 signature.return and 1065 param_type marked with no cause; 151 marked unproven-return; 5 each for control.* under OpenEdges.
- Full-tier scratch re-record (full.status 0, target/q11fix2/baseline.json): many cells' `facts` moved against the committed baseline, for example locals.count correct -43 and control.* missing -25. These moves are not yet separated from moves caused by the r2s version.
- A parent-harness full run (1cbbb2fb2 worktree at slots/s4/target/q11parent) was started to tell the two apart. The user interrupted it before it finished, so there is no parent.status.
- Review #0 and review #1 both returned 'fix'. There is no review of d6dd6ceec.

L20, verified by running:
- At 06f131343: quality-gate --only dylint,leftovers exit 0; test_dylint_ratchet 11/11.
- At 615949d77, claimed by the fix agent:
  - fmt passes.
  - Workspace tests --no-fail-fast: 4495 passed, 0 failed.
  - quality-gate --only lint,dylint,leftovers,contracts: dylint 277/277, lint crate tests 26+2+24. One contracts failure, test_diff_r2 Sessions...reaped_once (timeout vs done), fails the same way on the parent; the agent suspects host load (~180), not proven.
  - Structure report passes.
  - Lint-crate clippy still has 2 "too nested" errors in graded() (wildcard_over_op.rs ~889/895), plus 11 that already exist on the parent (entry_predicate.rs, named.rs, tests/source_invariants.rs).
- Review #2 at 615949d77: 'fix'. The probes showed no diagnostic for an op in Option of a tuple, a struct field, a nested tuple, Result, or Option<Option<_>>, and named uncounted real sites: frame_address.rs:277 (copied), frame_address.rs:301 (load), values.rs:2641 (transferred), stack_protector.rs:123, security_cookie.rs:101, signature_infer.rs:218.
- At 4a13f4cef: `cargo test --lib` in tools/dylints/r2sleigh_lints gives 26 ui tests passed, 0 failed (run by the agent after reblessing the stderr).
- Not run at 4a13f4cef: the workspace `cargo dylint` (interrupted; slots/s7.l20-dylint.log is a 6.9K partial), the STANDING recount, warning-baseline, quality-gate, lint-crate clippy/fmt.

**Remaining.**

Q11:
1. Re-record the committed baseline so its harness hash matches d6dd6ceec. Judge every moved cell as a harness move or an r2s move: run the full tier under the parent harness (1cbbb2fb2) and under the head harness on one r2s, as the earlier GRADER commits did ("moves 0 cells").
2. Get an independent review of d6dd6ceec.
3. Open the PR on round-20 (gate lane, no crates/ change) and get CI green.
4. Mixed still never attaches, because pddj does not spell it. Most marked facts carry no cause (2263 of 2.4k in the fast tier), so any fall into them fails; that is intended.

L20:
1. Run the workspace dylint at 4a13f4cef.
2. Recount STANDING and add the newly graded sites by function, at least frame_address copied/load, values transferred, stack_protector closure, security_cookie walk and signature_infer.
3. Update warning-baseline.txt.
4. Document the method-call and index place rule and the alias/sequential warning in doc/rewrite_quality_gates.md.
5. Fix the 2 new clippy too-nested errors.
6. Reword the WIP commit with a proper message.
7. Run review #3, open the PR, get CI green.
8. Out of scope, from the impl agent's report: the other halves of D835 (the evidence-monotonicity property test in r2engine tests, red for I3/S4/E2; mutants on place()/Account::absent/Known::granted). Turning the lint into a deny with no baseline waits on D823/D836.

**Next steps.**

Q11:
1. `cd /home/aviuser/r2sleigh-survey/slots/s4` (on r20-q11 at d6dd6ceec). Release the stale worktree: `git worktree remove target/q11parent`, or reuse it.
2. Build or fetch the r2s at round-20, or reuse bincache/8f04559de...-ci-sleigh/r2s. Run the full tier twice on that one r2s: once in a 1cbbb2fb2 worktree and once at d6dd6ceec, each as `python3 tests/dwarf_truth/grade.py --r2s $B --tier full --jobs 12 --baseline <copy> --accept-baseline --truth-changed '<why>' --json <out>`. Diff the per-cell facts, graded and silent values; only the harness's own moves may differ.
3. Commit the re-recorded tests/dwarf_truth/baseline.json with the cell-move count in the history line. Re-run the fast tier with --base-r2s and `grade.py --silent-gate ... --require-base` (expect exit 0 and a nonzero compared count). Re-run the unittests in tests/dwarf_truth and `python3 scripts/test_differential_truth.py`.
4. Review, push r20-q11, then `gh pr create --base round-20 --head r20-q11`.

L20:
1. In slot s7 (claim dir s7.claim still says owner L20-fix pid 1450843; clear it if stale), or a fresh checkout of origin/wip/handoff/r20-l20, run `cargo dylint --path tools/dylints/r2sleigh_lints --workspace -- --all-features --lib --bins 2>&1 | python3 scripts/dylint_ratchet.py`.
2. Update STANDING in src/wildcard_over_op.rs and warning-baseline.txt from the real counts, diffing each moved site against a run at 615949d77.
3. Run `env -C tools/dylints/r2sleigh_lints cargo clippy -- -D warnings` and cargo fmt, then `scripts/quality-gate.sh --only lint,dylint,leftovers,contracts`.
4. Reword 4a13f4cef or squash it into a D835 commit. Push to r20-l20 and delete wip/handoff/r20-l20.
5. Review, then `gh pr create --base round-20 --head r20-l20`.

**Risks.**

Q11:
- The committed baseline's harness hash is stale at d6dd6ceec, so DWARF-Truth will exit 2 until it is re-recorded.
- Re-recording from round-20's r2s could hide real r2s regressions. b105dde1f deliberately avoided that (e.g. cjson globals.referenced correct 40 -> 35). Keep the parent-vs-head harness comparison on one r2s.

L20:
- STANDING at 4a13f4cef is the 213-site list from a6b4ff672. The pattern walk now grades more shapes, so the workspace dylint check_crate_post will very likely fail until STANDING is recounted. This is expected, not yet observed.
- The lint-crate clippy debt that already exists on the parent may block a strict clippy job.
- One test, test_diff_r2 reaped_once, is flaky under host load.

## D864 ADDR base

**Item.** D864 ADDR base: the oracle is ported into the tree, VK1a's join is fixed to {Num, r} -> Mixed, and the lattice element is now an inline BaseSet with no loops. Engine-build workflow wf_d0fa67e7-96f, agent agent-a1893234422e4c0fa.jsonl.

**Branch.**

origin/r20-d864 = a0bfddcab. It is a descendant of origin/r20-l3-opsem = af2f62a16, which is L3, PR #546: OPEN, base round-20, mergeable=CONFLICTING. The stack on L3 is 76775de78 and ee78c161e (D863 VK1a), then 4dc6ffd67 (D864 join + oracle), then a0bfddcab (D864 BaseSet). Slot /home/aviuser/r2sleigh-survey/slots/s6 is checked out on r20-d864 at a0bfddcab with a clean tree.

**Head.**

a0bfddcab

**PR.**

none for r20-d864. Base L3 is #546: OPEN, base round-20, CONFLICTING.

**State.**

Committed and on origin, no PR. The fast tier is incomplete: the workspace tests are red with 5 census failures (cause traced to VK1a's arg0 now rendering void*, not yet judged), anti-hack is red, mutants have 7 missed on the parent commit and the rerun was interrupted, and DWARF-Truth and Source-Gold were not run.

**Done.**

- Ported the oracle prototype to crates/r2ssa/src/address/oracle.rs (seed 7, 3,000 programs).
- Refutation counts, from the commit message and from red.log and live.log in /home/aviuser/r2sleigh-survey/d864/:
  - live L3 af2f62a16: 160 failing of 82,299 checked
  - VK1a ee78c161e: 681 failing of 127,243 checked
  - head: 0 failing of 125,199 checked
- Red first: shrunk_phi_of_a_formal_and_a_number fails on VK1a and passes at head (red.log shows red).
- Lattice: crates/r2ssa/src/address/provenance.rs now has BaseSet {Empty, One, Two(a<b)} over dense BaseId (BaseUniverse interns them). A third base becomes top (Not/NoBase) and is never truncated. Join and order are O(1).
- Deviation from the ruling: the ruling asked for a u64 bitmask; the work uses the 2-element set instead. The commit message justifies this: the per-function universe reaches 15,684 bases on 0pack, and 4,310 of pumasim's 66,972 solves name more than 64 bases. The user has not ratified this.
- Kani, run with --harness-timeout 120s, any u32 base, no unwind bound (kani-seq.log). Seconds, sequential:
  - join commutative/idempotent 6.2
  - associative 12.6
  - greatest lower bound 4.9
  - rank/HEIGHT 0.7
  - join monotone 4.9
  - load-through monotone 3.4
  - sum monotone 64.1
  - difference monotone 23.9
  - with -j 9 in parallel, the slowest was 78.4 (commit message)
- Structure baseline blessed in the commit: too_many_lines 231 to 230, excessive_nesting 405 to 404, long_comments 2211 to 2202.
- Remote branch r20-l8-opsem-address is absent (ls-remote returned nothing).

**Verified.**

Run by me today:
- `scripts/comment_runs.py --base origin/r20-l3-opsem` in s6 passes ("adds no run").
- `scripts/anti_hack.py` (ast-grep on PATH) FAILS: "test-cfg-in-production in crates/r2ssa/src/op/semantics.rs rose to 1 from 0; 14 (baseline 13)". The cause is the `#[cfg_attr(not(test), expect(dead_code))]` on ValueFlow, added by VK1a commit 76775de78.

Read from logs in /home/aviuser/r2sleigh-survey/d864/:
- test.log (17:22, run before the final amend at 18:57): cargo test --workspace, 4512 passed and 5 failed, EXIT=101. All 5 failures are r2s golden census: rv_O0g::0x13e3, rv_O0g_stripped::0x13e3, rv_O0g_stripped::0x1549, rv_O2::0x1510, rv_O2::0x10c0.
  - The agent compared builds: VK1a's output equals head and L3's differs. The arg0 type changes from r2sleigh_word_u8* to void* (copy_name/fcn_13e3). So VK1a caused these failures, not D864, but they have not been judged or re-blessed.
- Census in cen-base and cen-head (base af2f62a16, head 4dc6ffd67 from bincache): ls, bash, pigz and rust_full are byte-identical. vim and pumasim never finished.
- mutants.log, run on 4dc6ffd67 vs its parent: 77 mutants (budget 80), 7 MISSED, 47 caught, 23 unviable. The missed ones:
  - provenance.rs:35:34, 35:42 and 35:47 (BaseSet::contains)
  - provenance.rs:65:49 (holds)
  - address.rs:1011:34 (cell)
  - address.rs:1062:60 (escapes)
  - address.rs:575:13 (frame_expressions field)
- The agent then added tests and amended them into a0bfddcab, but the rerun (mutants2.log) shows "ERROR interrupted".

Not run: DWARF-Truth fast tier against the parent, Source-Gold, release pdd timing on 0pack/pumasim, the full quality-gate.sh, and clippy/test after the amend (the agent reports that fmt and clippy -p r2ssa were clean at the amend). The session stopped when a tool use (the head bincache build) was rejected. Older files in /tmp/d864/ come from the previous attempt in s4 (97ddbe961) and are superseded.

**Remaining.**

1. Fix the anti-hack test-cfg-in-production in op/semantics.rs, from VK1a 76775de78. Make the ValueFlow fields read in production, or remove the dead variants; do not raise the baseline.
2. Judge the 5 rv census golden diffs (void* vs r2sleigh_word_u8* for arg0) and either re-bless with a recorded cause or fix them. They belong to VK1a.
3. Rerun mutants on a0bfddcab vs 4dc6ffd67: 0 missed, at most 80, no timeouts.
4. Rerun cargo test --workspace --all-features --no-fail-fast, clippy and fmt on a0bfddcab.
5. Run the DWARF-Truth fast tier with --base-r2s on the parent, then --silent-gate (0 newly silent). Run Source-Gold.
6. Finish the vim and pumasim census, and time release pdd on 0pack/pumasim.
7. Get the user to ratify, or reject, the BaseSet-instead-of-u64-bitmask deviation.
8. Release slot s6. Its claim is /home/aviuser/r2sleigh-survey/slots/s6.claim, owner d864-bitmask, pid 1270450, which is dead.
9. Open the stacked PR or PRs on #546. Also rebase, because #546 is CONFLICTING against round-20.

**Next steps.**

1. `/home/aviuser/r2sleigh-survey/tools/slot.sh release /home/aviuser/r2sleigh-survey/slots/s6` (stale claim), then `S=$(/home/aviuser/r2sleigh-survey/tools/slot.sh acquire d864)`, and `cd $S && git fetch -q && git checkout -B r20-d864 origin/r20-d864`.
2. Fix the anti-hack finding: `PATH=/home/aviuser/r2sleigh-survey/tools/ast-grep-0.51.3/bin:$PATH python3 scripts/anti_hack.py` must report 13.
3. `cargo fmt --all -- --check; cargo clippy --workspace --all-features -- -D warnings; cargo test --workspace --all-features --no-fail-fast` (about 2h). Judge the 5 rv census golden diffs: compare the output of `tools/bincache.sh <sha> ci sleigh,oracles` at af2f62a16, ee78c161e and HEAD with `-q -c 'aa; pdd @ 0x1510' tests/fixtures/rv_O2`.
4. `python3 scripts/mutants_diff.py --base 4dc6ffd67` (or against origin/r20-l3-opsem for the whole stack): 0 missed.
5. `H=$(tools/bincache.sh HEAD ci sleigh,oracles); B=$(tools/bincache.sh 4dc6ffd67 ci sleigh,oracles)`, then:
   - `python3 tests/dwarf_truth/grade.py --tier fast --head-sha <head> --base-r2s $B --base-sha <parent> --json R`
   - `grade.py --silent-gate R --require-base --expect-head <head> --expect-base <parent>`
   - `scripts/differential_truth.py` with `--base-r2s $B`, following the ci.yml Source-Gold step.
6. Run the census on vim and pumasim; time release pdd on 0pack and pumasim.
7. `bash scripts/quality-gate.sh`, then open the PR stacked on #546 (`gh stack link`) and append it to /home/aviuser/r2sleigh-survey/queue.txt.

**Risks.**

- The bitmask deviation is unratified.
- VK1a's anti-hack finding and its 5 golden diffs are inherited by this branch, and they block the stack.
- Because #546 is CONFLICTING, the whole stack (VK1a, D864, CONTRACT #540, L13 #541, L8a-c) needs a rebase.
- The sum-monotone Kani harness takes 64 s sequentially and 78 s in parallel against the 120 s budget, so the margin is narrow.
- test.log predates the final amend.

## B2

**Item.** B2: the decoder continuation is now a value. The processor context is passed by value and the stamp is gone. Commit "L0: the decoder's processor context is a value; a query cannot change it".

**Branch.**

origin/r20-b2-continuation-value at 10dba7478. Parent is c04c302c1, which was the round-20 tip when the rebase ran. origin/round-20 is now d7a0ba311, 2 commits ahead (3cf2d2b91, d7a0ba311). Those two touch only ci.yml, quality-gate.sh, mutants_diff.py, test_ci_plan.py, test_mutants_diff.py and rewrite_quality_gates.md, so they do not overlap B2's files. The build slot used was /home/aviuser/r2sleigh-survey/slots/s9 (HEAD 10dba7478, clean).

**Head.**

10dba74782220809030038d122f44a1464c7fda3

**PR.**

none (gh pr list --head r20-b2-continuation-value returns [])

**State.**

Pushed with no PR. The exit bar has been run only in part: aarch64 equivalence went red, the contracts phase went red on a flaky test, and no independent verify was ever run.

**Done.**

Design and diagnosis. The trace is blockers/B2.trace.json and the verdict is B2.verdict.5.json (holds=true, with 5 fix-plan problems). The fix commit changes 23 files, +688/-255:
- crates/r2sleigh-lift/src/disasm/mod.rs: Continuation now holds {end, DecodeContext}. DECODE_STATES, the stamp, resume, clear_decode_cache and clear_cache are removed.
- vendor/libsla: sleigh.rs, plus DecodeContext by value and PcodeDisassembly.context_after.
- vendor/libsla-sys: bridge.cc/hh, sys.rs, and the Ghidra sleigh.cc/hh, context.cc/hh and globalcontext.hh. DecoderProxy::beginProxy now starts each decode from the pspec context under the passed bits, so the database is scratch. This answers verdict problems 2 and 3.
- r2engine: body.rs threads the context through block lifts. query/decode.rs and annotate.rs keep each line's decode context for spell, which is verdict problem 4.
- vendor/README.md records that a fork PR is owed.
- doc/adr-next-pass.md marks `clear_decode_cache` as (history).

New or changed tests:
- thumb_mode.rs: an_it_block_keeps_each_condition_whatever_is_asked_between, plus a rewritten a_decode_keeps_only_the_context_its_own_run_left.
- crates/r2engine/tests/engine/arm.rs: every_listing_of_an_it_block_reads_each_line_under_its_condition.
- The commit message says these are red at origin/round-20 and at bd5455f7a. That claim is the build agent's; I did not rerun it.

**Verified.**

All results below come from the build agent (wf_50b9bc54-103, agent-a90627dee67e0ba7e.jsonl), with logs in /home/aviuser/r2sleigh-survey/b2/.
- fmt and clippy --workspace --all-features -D warnings: clean, run in the slot.
- Workspace test suite (--no-fail-fast, test.log): 126 results, 4498 passed, 0 failed, 13 ignored. This ran on the tree before the rebase onto c04c302c1 (old base 8f04559de) and before the doc amend.
- x86-64 equivalence (equiv/x86.log): EXIT 0, 870 records (equal 764, residual-trap 85, slow 1, unsupported 20), "ratchet: 870 baseline records held".
- aarch64 equivalence (equiv/a64.log): EXIT 1, 870 records (equal 785, residual-trap 58, slow 1, unsupported 20, harness-error 6). Six cells regressed equal to harness-error with "the runtime exited 0": shapes.c shape_mutual_odd at clang-O1, clang-O2 and gcc-O2; shape_mutual_even at gcc-O2; review.c fact at clang-O1 and gcc-O2. Nobody investigated them. The agent had two aarch64 runs writing the same --out dir at once (it killed the duplicate, PID 2111370), so a run collision is the likely cause, but this is unproven.
- Quality gate, first run (qg.log): EXIT 143, stopped during Kani. Phases 1-5 passed (tools, deps, fmt/clippy, r2rewrite tests, dylint). The Kani harnesses seen so far reported "0 of N failed".
- Quality gate, second run (qg2.log, `--only lint,leftovers,contracts,frame,equiv`): EXIT 1. Leftovers passed (anti-hack 13, baseline 13; dead doc identifiers 0 after the fix). Contracts failed in scripts/test_diff_r2.py on test_a_session_that_ended_before_its_deadline_fired_is_reaped_once ('timeout' != 'done'). Three reruns gave FAIL, FAIL, OK, so it is flaky under load. The frame and equiv phases never ran.
- Release Thumb run cost (scratch b2/thumb_cost.rs): 7356 ns per instruction on the head against 21553 ns on the base.
- Never run: Source-Gold (b2/source_gold.sh was written and never run), DWARF-Truth, the census, certification, the coverage sweep, release pdd timing on 0pack/pumasim, scripts/structure-report.sh, diff-mutants, and Kani to completion. No verify:B2 agent exists in the journal.

**Remaining.**

1. Rebase onto origin/round-20 d7a0ba311. This should be trivial.
2. Rerun aarch64 equivalence alone to see whether the 6 harness-errors are a real regression in mutual recursion and fact, or the result of the run collision.
3. Run the exit-bar pieces that never ran.
4. Have an independent verifier check verdict problem 1. It asks whether the parse cache is isolated wholesale on every decode, for delay-slot ISAs (MIPS, SPARC, SH). Nothing records whether the fix does this.
5. Open the PR stacked on round-20.
6. The vendored libsla fork PR is still owed (vendor/README.md).

**Next steps.**

1. `S=$(/home/aviuser/r2sleigh-survey/tools/slot.sh acquire b2)`, then `cd $S && git fetch -q origin && git checkout -q -B r20-b2-continuation-value origin/r20-b2-continuation-value && git rebase origin/round-20`.
2. `cargo build --profile ci -p r2s --features sleigh,oracles`, then run a single aarch64 equivalence: `python3 -u tests/equiv/run_equiv.py --r2s target/ci/r2s --target aarch64 --emulator /home/aviuser/r2sleigh-survey/tools/qemu/bin/qemu-aarch64 --measure instructions --baseline tests/equiv/baseline-aarch64.json --jobs 8 --out <fresh dir>`. If shape_mutual_odd/even or fact still give harness-error, run the same cells at the origin/round-20 base to decide whether B2 caused it.
3. `PATH=/home/aviuser/r2sleigh-survey/tools/ast-grep-0.51.3/bin:$PATH R2SLEIGH_MUTANTS_BASE=origin/round-20 bash scripts/quality-gate.sh`, the full gate including kani, diff-mutants, frame and equiv. Rerun test_diff_r2.py on its own if the Sessions timing flake shows up again.
4. `BASE_R2S=<base shell from bincache> bash /home/aviuser/r2sleigh-survey/b2/source_gold.sh`, plus DWARF-Truth, the census, `scripts/certify_render.py`, `bash scripts/structure-report.sh`, and release `pdd` timing on the large 0pack and pumasim functions.
5. `cargo test --workspace --all-features --no-fail-fast` on the rebased head, then record the count.
6. Spawn a verifier on verdict problems 1-5 against 10dba7478, with problem 1 as the main question.
7. Open the PR with `gh pr create --base round-20 --head r20-b2-continuation-value` and link it with `gh stack link`. The body should cover the Thumb `itt eq` before/after output, the 7.4 µs vs 21.6 µs cost, and the gate numbers.

**Risks.**

- The 6 aarch64 cells that went from equal to harness-error are unexplained. They could be a real context regression in the aarch64 decode path.
- Parse-cache isolation for delay-slot ISAs (verdict problem 1) is unverified.
- The commit changes vendored Ghidra C++ (sleigh.cc, context.cc), and the upstream fork PR for it is still owed.
- The workspace suite ran on the pre-rebase base, not on 10dba7478 exactly.
- The commit message says a `bx lr` after an IT block now decodes differently (it was wrong before and is now in the spec context). Rendering may move on ARM, but the census and certification have not run.
- The build agent was interrupted while amending. 10dba7478 does contain the doc fix, but the commit that was pushed was not re-built in the slot afterwards.

## L5c stuck PRs #532

**Item.** L5c stuck PRs #532 (D837+D838, head r20-l5c-go, base round-20) and #533 (D839+D840, head r20-l5c-statements, base r20-l5c-go). The fix splits L5c into a three-PR stack: A (D837) -> B (D838) -> 533.

**Branch.**

The stack, all on origin and all based on 8f04559de (round-20 has moved on to d7a0ba311):
A: origin/r20-l5c-language f38e11f6a (0fb2239f2 D837, 014b6dff0 D837 fix, f38e11f6a D837 review test). No PR yet.
B: origin/wip/handoff/r20-l5c-go 5dc7db3b9 (0404b39da D838, 4cc610603 and 5dc7db3b9 review fixes), on A.
533: origin/wip/handoff/r20-l5c-statements b2f55c98f (385e09de3, fd76d0ded D839; fcb1fef7f, b2f55c98f D840), on B.
The PR heads still hold the old code: origin/r20-l5c-go = 62962e70d (#532) and origin/r20-l5c-statements = 34b94d86e (#533).
Slots: s12 = A, s5 = B, s2 = 533, all clean. Their claims (stuck-532, stuck-532b, stuck-533) are held by pids that are no longer running.

**Head.**

A f38e11f6a2969b169c567cd7d18586bc6be2d6bc; B 5dc7db3b94c6e90bcd9c6e72302a910794672a46; 533 b2f55c98fa0c906982a34714a4a3674cfdf608d8; base 8f04559de0eec9a3509df5ef005f4a3633287346; round-20 d7a0ba311

**PR.**

#532 https://github.com/radareorg/r2sleigh/pull/532 (OPEN, MERGEABLE, head 62962e70d, old code); #533 https://github.com/radareorg/r2sleigh/pull/533 (OPEN, CONFLICTING, head 34b94d86e); A has no PR yet

**State.**

Fix is built and graded locally but not on the PRs. The handoff branches are pushed; the PR heads still point at the old code.

**Done.**

- Why the PRs were stuck: #532 at its old head 75baafbd4 failed four CI jobs (run 51815404651).
  - Equivalence Ratchet x86 and aarch64: cases that were left equal became residual-trap (branchy.c and_chain_effect clang-O1/O2, gcc-O1 inverted_void, shapes.c shape_stash, ...).
  - Silent Facts vs Base: tinyexpr `signature.param_type` for `power` parameter 0 went newly silent on aarch64/O0 and x86-64/O0.
  - DWARF-Truth Fast Gate: also fails at the base (see risks).
  - #533 is CONFLICTING and failed the same DWARF and Ratchet jobs.
- Workflow wf_f55fc812-f1c, STUCK agent a164a5e80a078a6bd, slots s12/s5/s2:
  - Split D837 into its own branch A and added fix 014b6dff0: "an unstated language closes the world under C's premise, which the decision names".
  - Added a field the merge was missing (`unstated_language` in crates/r2dec/tests/staged.rs) and folded it into the fix commit.
  - Rebased B onto A and 533 onto B.
  - The user interrupted it at about 18:55 on 2026-12-25 while it waited on B's equivalence rerun.
- At 19:00 the main session pushed s12 to r20-l5c-language, s5 to wip/handoff/r20-l5c-go and s2 to wip/handoff/r20-l5c-statements.
- At 18:58:39, separately, the r20-l5c-go PR head was force-pushed to 62962e70d under the user's account (0verflowme).
  - It is a pure rebase of 75baafbd4 onto round-20 d7a0ba311; range-diff shows all three commits identical.
  - No transcript records that push.
  - It does not contain the D837 fix, so its in-progress CI (run 51832906131) should fail the same way.

**Verified.**

Local fast tier, by running fast.sh (logs in /home/aviuser/r2sleigh-survey/stuck/<532a|532b|533>/fast/), each graded against its parent:
- A (base 8f04559de):
  - fmt, clippy and build pass; tests 4501 passed, 0 failed.
  - dwarf_silent: 0 silent-gate failures over 48 cells.
  - Source-Gold sg1 to sg8 all exit 0.
  - Mutants: 42 tested, 32 caught, 10 unviable, 0 missed.
  - Full equivalence (eq2) on x86 and aarch64: "870 baseline records held".
  - Quality gate fails only in contracts: `scripts/test_diff_r2.py` `Sessions.test_a_session_that_ended_before_its_deadline_fired_is_reaped_once` ('timeout' != 'done'). It failed on every retry, 25 times running alone plus 5 contracts reruns, at load about 190. A leaves diff_r2.py and its test byte-identical to round-20.
- B (base A):
  - Tests 4505 passed, 0 failed; dwarf_silent 0; sg1 to sg8 exit 0; mutants 70 tested, 63 caught, 7 unviable.
  - Quality fails in the equivalence phase: shapes.c clang-O1 shape_mutual_odd and gcc-O2 shape_mutual_even are "left equal (now slow)" at load about 200.
  - Its rerun (stuck/532b/fast/quality2.log) was killed by the interrupt and has no result. B has no full x86/aarch64 equivalence run.
- 533 (base B):
  - Tests 4512 passed, 0 failed; dwarf_silent 0; sg1 to sg8 exit 0.
  - Mutants 80 tested, 59 caught, 21 unviable.
  - Quality gate passed.
  - Full equivalence on x86 and aarch64: 870 held. The st_clamp "now no-record" line is in the self-test fixture and the gate passed with it.
- dwarf_fast exits 1 on all three because of cjson `globals.referenced` (aarch64 42 -> 41, x86-64 40 -> 35). The agent reproduced this with the base binary (ecc510f96): it is standing at the base, not these PRs' doing.

**Remaining.**

1. Rebase A, B and 533 onto origin/round-20 d7a0ba311 (4 new commits: D830 ×2, GATE mutants sharding/timeout ×2), then rerun the fast tier and equivalence.
2. Get B a clean equivalence run, on both architectures.
3. Judge the test_diff_r2.py reaping test at the base. Nobody has run it on round-20; "load flake" is a claim.
4. Publish: open a PR for A, and point #532 and #533 at the new heads.
5. Fix the stale #532 body. It says "Stacked on r20-l1-d836 (L1, no PR yet)", but L1 #537 has merged, and the body describes the old 2-PR split.
6. Answer any Codex review threads on the new heads.
7. Release slots s12, s5 and s2.

**Next steps.**

1. Acquire slots with /home/aviuser/r2sleigh-survey/tools/slot.sh, or reuse s12/s5/s2 after releasing their stale claims: `tools/slot.sh release s12`, and the same for s5 and s2.
2. In s12: `git fetch origin && git rebase origin/round-20`. Then in s5: `git rebase --onto <new A> f38e11f6a`. Then in s2: `git rebase --onto <new B> 5dc7db3b9`.
3. Run the fast tier for each: `nohup /home/aviuser/r2sleigh-survey/stuck/fast.sh <slot> <parent-sha> <label> &`.
   - Use parent = round-20 for A, new A for B, new B for 533.
   - For B and 533 set BASE_R2S to the parent slot's target/ci/r2s.
   - Then run full equivalence with /home/aviuser/r2sleigh-survey/stuck/equiv.sh on x86 and aarch64, B first.
   - Wait on done.txt with bounded loops.
4. In a clean round-20 checkout: `python3 scripts/test_diff_r2.py Sessions.test_a_session_that_ended_before_its_deadline_fired_is_reaped_once`. If it fails there, record it as a base failure; otherwise investigate.
5. Push A: `git push origin HEAD:r20-l5c-language`. Open a PR with base round-20 and title "L5c (1/3): a language nothing states is unknown (D837)". Append it to /home/aviuser/r2sleigh-survey/queue.txt.
6. Push B: `git push --force-with-lease=r20-l5c-go:62962e70d origin HEAD:r20-l5c-go`. Set #532's base to r20-l5c-language and rewrite its title and body to cover D838 only. If `gh pr edit` fails, use `gh api -X PATCH repos/radareorg/r2sleigh/pulls/532 -f base=r20-l5c-language`.
7. Push 533: `git push --force-with-lease=r20-l5c-statements:34b94d86e origin HEAD:r20-l5c-statements`. This clears CONFLICTING. Update #533's body.
8. Link the stack with `gh stack link`. Watch CI; expect DWARF-Truth Fast Gate to fail on base cjson until B1 lands.
9. Delete the wip/handoff/r20-l5c-go and wip/handoff/r20-l5c-statements branches once they are superseded.

**Risks.**

- 014b6dff0 closes the world under C's premise when no language is stated, and the decision names that premise. That is what restores equivalence and clears the newly silent tinyexpr fact. A reviewer should confirm it is a stated, named premise and not a C default slipped back in (non-negotiable 8).
- The rebase onto d7a0ba311 crosses the GATE mutants-sharding commits (3cf2d2b91, d7a0ba311), so mutant budgets and timeouts may behave differently. Only 533 is at the budget (80 mutants).
- DWARF-Truth Fast Gate stays red until the base cjson globals.referenced regression is fixed (item B1, D669 floor).
- 62962e70d's CI run (51832906131) will look like a regression because it is the old code; ignore it.
- Do not push over r20-l5c-go without the lease. Whoever rebased it at 18:58 is unknown.

## Open PR snapshot

**Item.** Open PR snapshot (radareorg/r2sleigh, plus radareorg/radare2 PRs by 0verflowme). Taken 2026-12-25 after #547 merged.

**Branch.**

Integration branch origin/round-20 is at d7a0ba311 (the #547 merge, 18:53Z). origin/master is at 1b2548bbd.

**Head.**

round-20=d7a0ba311. Heads: 546=af2f62a16, 545=4d11da3ae, 544=325064ea5, 543=3cf48e3ef, 542=06cfae4b7, 541=b94408ebc, 540=9704c4989, 538=f5b394a8c, 533=34b94d86e, 532=62962e70d, 527=0ec60c865, 526=cfc16bea6. radare2 #27535=a7d949473.

**PR.**

r2sleigh open: #526 #527 #532 #533 #538 #540 #541 #542 #543 #544 #545 #546. #547 is merged. radare2 open: #27397 #27398 #27523 #27527 #27529 #27532 #27535 #27539.

**State.**

12 r2sleigh PRs are open and none can be queued now. #545, #538 and #532 are rebased on round-20 (0 behind) with CI running. The rest are red on their own failures, behind round-20, or conflicting.

**Done.**

How this was gathered: by running `gh pr view --json statusCheckRollup`, `gh api .../actions/jobs/<id>/logs` and GraphQL reviewThreads on 2026-12-25. Nothing was edited or pushed.

DWARF-Truth failures are base-wide (checked by running). Merged #547 failed the same 7 DWARF jobs with the same counts:
- Fast gate: 2 REGRESSIONs, "x86-64/O0/cjson globals.referenced: correct 40 -> 35" and "aarch64/O0/cjson globals.referenced 42 -> 41".
- Full gates (REGRESSION lines / newly silent): x86-64 O0 143/132, O2 84/80, O3 103/100; aarch64 O0 32/24, O2 11/10, O3 16/14.
- So DWARF red on #526/#527/#540-#544 is not caused by those PRs, and the gate was not blocking #547's merge.

PRs (number, head, base, mergeable, what is wrong):
- #546 L3 op-semantics D841. Head af2f62a16, base round-20. CONFLICTING, 22 behind round-20, 9 commits ahead. Its rollup shows only 1 check (success), so full CI has not run on this head. No threads.
- #545 GATE structure delta. Head 4d11da3ae, base round-20, 0 behind, MERGEABLE. CI run 51832976710 is in progress (Plan, Format+Clippy+Unit Tests, Structure, Equivalence Harness and others queued or running). 1 Codex thread is unresolved but outdated (scripts/structure_report.py, ANSI-colored clippy output). It looks addressed by 4d11da3ae ("counts clippy's JSON by lint code"); only resolving it is left.
- #544 L13 4/4. Head 325064ea5, base r20-l13c, MERGEABLE.
  - Format+Clippy+Unit Tests: "long_comments rose from 2212 to 2215".
  - Timing vs Base: "libarm.so aa: allocations 1,538,305 -> 1,572,379 (1.0222x, budget 1.02); a rise stands only on a line in scripts/cost_causes.txt". All pdd/afl wall times are 0.99-1.01x.
  - DWARF failures are base-wide.
  - 1 Codex thread is unresolved but outdated (crates/r2sleigh-lift/src/disasm/mod.rs, the decode continuation after native_parts). Probably addressed by 325064ea5 ("the listed ordering reads the mnemonic of the parse the P-code came from"); it needs to be resolved.
- #543 L13 3/4. Head 3cf48e3ef, base r20-l13b. Failing: Format+Clippy ("long_comments rose from 2212 to 2215") and Comments ("crates/r2ssa/src/semantic/private_objects.rs:174-176 3 comment lines in a row"). DWARF is base-wide. 0 threads.
- #542 L13 2/4. Head 06cfae4b7, base r20-l13a. Failing: Format+Clippy ("too_many_lines rose from 231 to 232; long_comments rose from 2212 to 2215") and Comments ("crates/r2ssa/src/function/tests/memory.rs:1061-1063" and ":1145-1147", 3 lines each). DWARF is base-wide. 0 threads.
- #541 L13 1/4. Head b94408ebc, base r20-contract. Failing: Format+Clippy ("too_many_lines rose from 231 to 234; long_comments rose from 2212 to 2213"). DWARF is base-wide. 0 threads.
- #540 CONTRACT. Head 9704c4989, base r20-l3-opsem. CONFLICTING (DIRTY). It sits on the old L3 commits (bb22a1e66..ae4c92545) rather than #546's rebased ones (3d03733f5..af2f62a16), so #540-#544 must be restacked on af2f62a16. Failing: Format+Clippy ("long_comments rose from 2212 to 2213") and Comments ("crates/r2ssa/src/slot_set.rs:8-10 3 lines"). 0 threads.
- #538 L2 D843. Head f5b394a8c, base round-20, 0 behind, MERGEABLE. CI run 51832929731 is in progress (Format+Clippy, Kani, mutants shards, Base Build for Timing, Coverage). Its 1 thread is resolved.
- #533 L5c 2/2. Head 34b94d86e, base r20-l5c-go. CONFLICTING.
  - Equivalence Ratchet: "shapes.c::{clang,gcc}-O{1,2}::shape_stash: left equal (now residual-trap)" and "manual_limits.c::clang-O1::main"; to bless, the empty cause, owner and site fields in baseline.proposed.json must be filled in.
  - Equivalence Ratchet aarch64: 29 ratchet lines, e.g. "branchy.c::aarch64-clang-O0::and_chain_effect: left equal (now residual-trap)".
  - The fast gate also has an extra REGRESSION, "aarch64/O3/zlib signature.return 2 -> 1".
  - gcc-O2 shapes was cancelled. The CI is from 12-23 (stale).
- #532 L5c 1/2. Head 62962e70d, base round-20, 0 behind, MERGEABLE. CI run 51832906131 is in progress. 1 Codex thread is unresolved and NOT outdated at crates/r2image/src/language.rs:276, "Reject overflow in the tenth uvarint byte". `uvarint` still does `take(10)` with no check that byte 10 is <= 1, so this is a real open bug.
- #527 L5a statement rows. Head 0ec60c865, base round-20. CONFLICTING, 10 behind. Only the 7 base-wide DWARF jobs fail. 0 threads.
- #526 L4 fixpoint edges. Head cfc16bea6, base round-20. CONFLICTING, 9 behind. Only the 7 base-wide DWARF jobs fail. Its 1 thread is resolved.

#547 (GATE mutants sharding) is MERGED at d7a0ba311. Its own failures were the 7 DWARF jobs (base-wide) plus a cancelled Whole-Binary Render Coverage.

radareorg/radare2, 8 open PRs by 0verflowme (last human review is trufae's in every case):
- #27535 a7d949473: MERGEABLE, CI SUCCESS. trufae asked "Ready to review?" on 12-20; 0verflowme rebased onto 7cb65449a3 and replied "Yes" on 12-22. Since then it waits on trufae. 1 Codex P1 thread at test/db/anal/x86_64 is unresolved but outdated.
- #27539 (CONFLICTING, CI FAILURE): trufae on 12-06, "I'd hold this for two cases on bins/elf/true".
- #27532 (CONFLICTING, CI FAILURE): trufae on 12-06, "hold this for recover()".
- #27529 (MERGEABLE, CI FAILURE): trufae on 12-06, "Please rebase first" (conflict in cmd_aa).
- #27527 (CONFLICTING, no CI): trufae on 11-20, the segment base needs a separate address space or iobank.
- #27523 (CONFLICTING, CI FAILURE): trufae on 11-26, "one concrete regression in the new unconditional break".
- #27398 (MERGEABLE, CI FAILURE): trufae on 12-06, "Can you rebase this?".
- #27397 (MERGEABLE, CI FAILURE): trufae on 11-09, "One blocker. ldrd r0, r1, [pc, r4] still gets a bogus pointer when ESIL is requested".

**Verified.**

Checked by running (gh and GraphQL, 2026-12-25):
- Head shas, bases, mergeable states and ahead/behind counts against origin/round-20 d7a0ba311.
- Failing check names and the decisive log lines quoted above.
- Thread counts.
- #547's DWARF regression counts are identical to #527's, #526's and #544's, which shows the DWARF failures are base-wide.
- #532's uvarint code still lacks the tenth-byte check.

Not verified:
- Whether DWARF-Truth is a required check under the "Production Safety" ruleset.
- Whether the outdated Codex threads on #545 and #544 are fully addressed; this is inferred from commit titles.
- The outcome of the in-progress CI on #545, #538 and #532.

**Remaining.**

No PR is queue-ready.
- Closest are #545, #538 and #532, once their CI goes green. #532 also needs the uvarint fix; #545 needs its thread resolved.
- #546 must be rebased onto d7a0ba311, CI run, and merged.
- #540-#544 must then be restacked on the new L3 commits and their structure counts fixed: long_comments 2212 -> 2213/2215, too_many_lines 231 -> 232/234, and the 3-line comment runs.
- #544 needs a cost_causes.txt line for the libarm.so aa allocation rise, or the rise removed.
- #533 needs a rebase and its equivalence ratchet residual-traps judged.
- #526 and #527 need rebasing.
- The base-wide DWARF-Truth regression needs an owner: cjson globals.referenced 40 -> 35 on x86-64 O0, plus the full-gate newly-silent cells.
- In radare2, #27535 waits on trufae; the other 7 need a rebase or a response to review.

**Next steps.**

1. `gh pr view 545 538 532 --repo radareorg/r2sleigh --json statusCheckRollup`. When green (DWARF excepted), resolve #545's outdated thread and queue in stack order.
2. #532: in crates/r2image/src/language.rs `uvarint`, refuse when index==9 && byte > 1. Add a test, push, and reply to and resolve the Codex thread.
3. `git rebase origin/round-20` on r20-l3-opsem (#546), run the exit bar, push.
4. Restack r20-contract, r20-l13a, r20-l13b, r20-l13c and r20-l13 onto the new r20-l3-opsem (for example `git rebase --onto origin/r20-l3-opsem ae4c92545 r20-contract`, and so on up the stack). Shorten the 3-line comments at slot_set.rs:8-10, private_objects.rs:174-176 and memory.rs:1061-1063 and :1145-1147. Get long_comments back to <=2212 and too_many_lines to <=231, or let #545's delta grading land first.
5. #544: add `allocations | libarm.so aa | <base sha> | 1.0222 | D842 | <cause>` to scripts/cost_causes.txt, or remove the rise. Resolve the decode-continuation thread.
6. Rebase #526 (r20-l4-fixpoint-edges), #527 (r20-l5a-statement-rows) and #533 (r20-l5c-statements, after #532). Judge the #533 ratchet residual-traps and fill in baseline.proposed.json cause, owner and site.
7. Open an item for the base-wide DWARF-Truth regression (cjson globals.referenced) or re-bless the baseline with causes.
8. radare2: ping trufae on #27535, then rebase #27529, #27398 and #27397 and answer the holds on #27539, #27532, #27523 and #27527.

**Risks.**

- Pushing #546 before restacking strands #540-#544 further.
- A stack-wide rebase invalidates all their CI.
- The DWARF gates are red on round-20 itself, so a real PR-specific DWARF regression can hide in the noise. Compare against #547's counts: O0 143/132, O2 84/80, O3 103/100, aarch64 32/24, 11/10, 16/14.
- The structure ratchet fixes for #540-#544 depend on whether #545 (delta grading) merges first.
