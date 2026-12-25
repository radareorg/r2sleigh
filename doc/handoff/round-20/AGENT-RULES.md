# Build rules for r2sleigh agents on this host (88 cores, 251 GB)

Read this before building anything.

1. **Work in a build slot, not a new worktree.** Slots keep their `target/` between items, so cargo rebuilds only what changed.
   - `S=$(/home/aviuser/r2sleigh-survey/tools/slot.sh acquire <your-label>)` prints a free slot path (8 slots). If none is free, wait a few minutes and retry.
   - In the slot: `git fetch -q origin && git checkout -q -B <your-branch> <base>` (or `--detach <sha>`).
   - When done (commits on your branch, nothing uncommitted you need): `/home/aviuser/r2sleigh-survey/tools/slot.sh release $S`. Never `git worktree remove` a slot.
   - Need a second tree at the same time (e.g. a base build)? Use the binary cache below instead.
2. **Base binaries come from the cache.** `B=$(/home/aviuser/r2sleigh-survey/tools/bincache.sh <rev> <profile> <features>)` prints an r2s built once at that commit, for example `bincache.sh origin/r20-d776 ci sleigh,oracles` (CI's gate shell) or `bincache.sh <sha> ci sleigh` (the counted shell). Use it for every base-side census, count or timing.
3. **cargo is already configured** (`~/.cargo/config.toml`): sccache wrapper, 16 build jobs, 16 test threads. Don't override `CARGO_TARGET_DIR` or `jobs`.
4. **Raw cargo output:** the shell hook filters cargo; use `rtk proxy cargo ...` when you need test totals or full errors.
5. **Memory-hungry profilers** run capped: `systemd-run --user --scope -p MemoryMax=60G -p MemorySwapMax=0 heaptrack ...`. An uncapped heaptrack once took the whole session down.
6. **Processes:** kill by PID only, never `pkill`. Never run `scripts/mutants_*.py` with `--help`.
7. **Durable files** go under `/home/aviuser/r2sleigh-survey/`, never `/tmp` (reboots wipe it; the scratchpad is shared between agents).
8. **aarch64 equivalence** uses qemu with plugins at `/home/aviuser/r2sleigh-survey/tools/qemu`; the host's cross gcc is `13.3.0-6ubuntu2~24.04.2`, matching CI and the baseline.
8b. **Survey corpus (bash, ls, pigz, vim, 0pack, pumasim, rust_full, ...)** is radare2-testbins at CI's `TESTBINS_REF` 3bc992e70, checked out at `/home/aviuser/r2sleigh-survey/testbins-3bc992e` (rust_full is `elf/analysis/rust_full`; the -fno-plt `ls` of D705 is `elf/ls`). Pass `--bins /home/aviuser/r2sleigh-survey/testbins-3bc992e/elf` to census.py `time`/`count`, diff_r2.py and certify_render.py, or the paths to `census.py counters <bin>...`. No env var: the scripts take flags. `survey-corpus/verify.sh` checks every file against `survey-corpus/MANIFEST.tsv` (sha256). `../radare2/test/bins` is at 4cf6ccbef and holds the same bytes for these files, but CI grades against 3bc992e70.
9. **ROADMAP row conflicts:** `git -c merge.conflictStyle=diff3 rebase ...`, then `python3 /home/aviuser/r2sleigh-survey/tools/roadmap_merge.py ROADMAP.md`, then check each changed row against the commit's original.

## Before opening or pushing a PR (2026-12-18)
A PR is pushed only when every gate CI runs is green locally on that PR alone (not just at the stack top):
- `bash scripts/quality-gate.sh` (all phases CI runs: Leftovers = anti-hack, doc_identifiers, unused_pub, lint seeds; comment runs; structure-report),
- fmt, clippy `--workspace --all-features -D warnings`, `cargo test --workspace --all-features --no-fail-fast`,
- a REAL mutants run on the changed lines vs the parent (`scripts/mutants_diff.py`), 0 missed, <= 80,
- Timing vs Base counters (`census.py count` / the CI timing script) with no unjudged counter move,
- the radare2 plugin smoke if `crates/r2s` changed.
- every other job `python3 /home/aviuser/r2sleigh-survey/tools/ci_jobs.py HEAD` lists (run it in the PR's worktree; e.g. DWARF-Truth fast tier, Source-Gold, certification, differential, hostile input). The PR body and your report give one local result per listed job; a job not run says why (e.g. equivalence ratchet: host gcc differs from the blessed toolchain, so a base-vs-head differential on one toolchain ran instead). A hand-picked subset is not "every gate" (2026-12-19: #500 was pushed with DWARF-Truth unrun and failed it).
- (2026-12-19) The equivalence ratchet now runs locally: CI and this host build with the same gcc 13.3.0-6ubuntu2~24.04.2 (`.github/actions/gcc-13`), so run both ratchets (`tests/equiv/run_equiv.py --baseline tests/equiv/baseline.json`, and `--target aarch64 --emulator /home/aviuser/r2sleigh-survey/tools/qemu/bin/qemu-aarch64 --measure instructions --baseline tests/equiv/baseline-aarch64.json`) before every push; they must exit 0, and "host gcc differs" is no longer a reason to skip them.
A red gate is fixed before push, never left for CI. If a tool is missing (e.g. ast-grep), install it or say so in the PR.

## Before posting anything public (2026-12-18)
Every number or output line quoted in a GitHub comment, review reply or PR body must come from a fresh run in this session, checked against the raw output just before posting (never from compacted or remembered output). Post once; edit only to correct, and say so in the report.

## Gate cadence and the breakage window (ruling 2026-12-19, replaces "every job per PR" above for in-round PRs)
- Per PR, locally, before push (fast tier): fmt, clippy, `cargo test --workspace --all-features --no-fail-fast`, quality-gate.sh (leftovers, comment runs, structure), real mutants (0 missed, <= 80, no timeouts), DWARF-Truth fast tier graded against the parent too (`grade.py --tier fast --head-sha <head> --base-r2s $(tools/bincache.sh <parent> ci sleigh,oracles) --base-sha <parent> --json R`, then `grade.py --silent-gate R --require-base --expect-head <head> --expect-base <parent>`: exit 0, 0 newly silent; a count drop is reported, a newly silent fact is never pushed, ROADMAP D847), Source-Gold (`differential_truth.py ... --base-r2s` the same parent shell), radare2 plugin smoke if `crates/r2s` changed. Report one result per item.
- Per batch (every 3-5 stacked PRs, run at the batch's top PR before the merge loop reaches it): the full tier, i.e. every remaining job `tools/ci_jobs.py HEAD` lists (equivalence x86-64 + aarch64 ratchets, census with each moved line judged, certification, timing/counted instructions, differential, hostile input, coverage).
- Inside a round the up-only gates (DWARF-Truth, equivalence, certification, census, timing/counted, scaling, coverage) may go red honestly while a rewrite lands; the merge loop logs each such red to `round-debt.txt`. The PR body names each drop and why it is the right direction. Every one is back at or above its baseline at the round's exit bar before master moves.
- Never allowed, even in the window: fake C, invented loops/switches/args/types/locals (certification `invented` must stay 0, state it), panics, anti-hack rule breaks, test-shaped recovery, weakening or deleting a gate. Source-Gold silent errors still block.
- `quality-gate.sh`'s diff-mutants phase diffs against `origin/master` unless told otherwise; on a stacked round PR always run it as `R2SLEIGH_MUTANTS_BASE=<parent PR head sha> bash scripts/quality-gate.sh` (the parent is what CI grades against). A 1000+ mutant count means the base is wrong, not that the phase may be skipped.

## Merge queue (ruling 2026-12-20, replaces the linear merge chain)
- Each round PR targets the round branch (`round-20`) directly, unless it truly depends on an open PR (a staged row like D779 S2's parts); only then base it on that PR's branch.
- Append the PR number to `/home/aviuser/r2sleigh-survey/queue.txt` (one per line). `tools/merge_queue.sh` runs every 5 minutes: it rebases a green PR onto the tip itself and fast-forwards when CI is green on that head and Codex finished with nothing unresolved. Do not restack other PRs yourself.
- Codex reviews each pushed head; the queue will not merge a head with unresolved Codex findings. A review responder fixes them on the same PR and replies on each thread (with evidence when a finding is judged wrong); integrators do not wait for it.
- Reviewer lens, always: "missing evidence becomes a confident fact" (unplaced write taken as disjoint, soname taken as configuration, unproven slot spelled as proven, a default arm or unwrap_or on a fact, a cap keeping a partial result). See confident-defaults.md once it exists.
- Waiting loops: never wait on `pgrep -f "<pattern>"`. The waiting shell's own command line contains the pattern, so the loop matches itself and never ends; 8 such shells ran for up to 2 days (2026-12-20). Wait on the background task's completion notification, or on a marker file the job writes when it exits (`cmd; echo "exit $?" > done.txt`).
- Never run `find /` (the whole filesystem, slow under build load): tools live under /home/aviuser/r2sleigh-survey/tools (ast-grep is tools/ast-grep-0.51.3/bin). Start one waiter per job: when a wait is moved to the background, read its notification and do not start another waiter for the same marker.
- Before `scripts/quality-gate.sh`, run `export PATH=/home/aviuser/r2sleigh-survey/tools/ast-grep-0.51.3/bin:$PATH`; without it the gate stops at its tool check.

## Principles bar (ruling 2026-12-22, applies to every analysis row, built or in flight)

Before an analysis is built, its row (or PR body) states:
1. the lattice: the domain of facts, its order, bottom/top, and what Unknown is;
2. the transfer for each op, read from the one op-semantics table (D841), never a per-pass `match` with a wildcard;
3. the driver: `r2ssa::fixpoint` (or a worklist whose termination is stated where it is written);
4. the output as `Known<T,R>` (Stated basis / Assumed premise / Unknown), with when it is Unknown;
5. the complexity, asymptotic and practical.
Each transfer has a property test or a Kani harness. A reviewer rejects a hand-written scan, an early-stop loop that keeps a partial result, or a bespoke walk where a fixpoint over OPSEM answers the same question.

## Slots (ruling 2026-12-23)

12 build slots (s1-s12). A gate that needs no fresh build (DWARF-Truth, Source-Gold, differential on an unchanged r2s) runs on the bincache binary for that sha without a slot. If no slot is free, wait and retry (every 2 minutes, `tools/slot.sh acquire` in a loop with a stated cap of 3 hours); never skip a gate because no slot was free.

## Gate ownership and escalation (ruling 2026-12-23)

- A lane may not change a gate, grader or baseline it is graded by (scripts/differential_truth.py, source_verdict.py, certify_render.py, diff_r2.py, census, extern_agree, tests/dwarf_truth/, tests/source_gold/, .github/workflows/). Gate changes are their own PR from the gate lane, reviewed only for "does this let a wrong answer pass?". The queue blocks a PR that changes a gate and crates/ together. A judged entry in diff_r2_judged.toml with its evidence is a judgment, not a gate change.
- A fix loop that fails the same gate twice stops: write why the design fails (in the item's report) and escalate for re-plan; never a third patch.
- Pointer vs integer has one owner: the ValueKind fact (Pointer | Scalar | Unknown, with basis) stated by MEMORY's ADDR provenance in r2ssa. r2types consumes it and never infers pointer-ness from width or sign. C5/C6-type point fixes wait for it.

## Mutants gate (ruling 2026-12-25)

The changed-line mutants gate bounds missed mutants (0), not the count. Every mutant on the changed lines runs, sharded so wall time stays bounded; a large diff costs machine time and is never refused for size. Until the GATE PR lands, a diff over the old 80 budget is not a blocker: run it sharded locally (`--shard K/N` across free slots) and report 0 missed.

## Mutants locally (2026-12-25)

Run `scripts/mutants_diff.py` with `--jobs 8` (the host has 88 cores; `--jobs 1` serialised B1's run for over an hour), or shard it across slots. Find cargo-mutants output under your own slot's `target/`, never with `find /`.
