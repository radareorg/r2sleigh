# Round 20 handoff (2026-12-25)

This is the entry point for the next session. The round-20 autopilot session stopped
on 2026-12-25 about 19:00Z. Every workflow, agent, cron job and the merge-queue loop was
stopped, and every slot's work was pushed to origin. Nothing is running on the build host.

Read in this order:

1. this file;
2. [RULINGS.md](RULINGS.md), the user's standing rulings (later dates supersede earlier ones);
3. [AGENT-RULES.md](AGENT-RULES.md), the working rules every build agent was given;
4. [ITEMS.md](ITEMS.md), the exact state of each in-flight item: branch, sha, what is verified, next commands;
5. the design notes under [design/](design/) for the item you pick up.

## Goal and authority

Round 20 runs on autopilot: build each roadmap item at its canonical owner, merge each item
PR into `round-20` when CI is green and its adversarial review holds, then fast-forward
`round-20` into master after the full exit bar (AGENTS.md "Validation Bar"). The user also
asked for an 8-9/10 result, rewrites over patches, and every question to come with three
options from different first principles, one marked recommended, no strawman.

## Where things are

| What | Where |
|---|---|
| Integration branch | `origin/round-20` at `d7a0ba311`, 154 commits over `origin/master` (`1b2548bbd`) |
| Survey workspace (host only) | `/home/aviuser/r2sleigh-survey` (copies of its small files are in this directory) |
| Build slots | `/home/aviuser/r2sleigh-survey/slots/s1..s12`, worktrees of this repo, via `tools/slot.sh acquire LABEL` / `release PATH` |
| Base binaries | `tools/bincache.sh <rev> <profile> <features>` (cache in `/home/aviuser/r2sleigh-survey/bincache`) |
| Merge queue | `tools/merge_queue.sh`, run every 300 s by `tools/queue_loop.sh`; reads `queue.txt` (leading PR number per line); **stopped**, restart with `cd /home/aviuser/r2sleigh-survey && nohup bash tools/queue_loop.sh >> tools/queue_loop.log 2>&1 &` |
| Workflow audit | `tools/wf_audit.py` (flags STALLED / SLOW / WAIT-HEAVY agents) |
| Scorecard | `tools/scorecard.sh` / `scorecard.py`; history in [state/scorecard.md](state/scorecard.md) |
| Survey corpus | `/home/aviuser/r2sleigh-survey/testbins-3bc992e/elf/` |
| Blocker traces | [blockers/](blockers/) (one JSON per blocker plus its adversarial verdict) |

Copies of the queue tooling are in [tools/](tools/), so they can be rebuilt on another host.

## Merged this session into round-20

#523 (GATE, silent vs base), #524 (L0, cleared 36 silent facts), #525 (L6), #529 (C1
part), #531 (L9), #537 (L1), #535 (L5b 1/2), #539 (GATE layout grader), #530 (L7),
#534 (L16a), #536 (L5b 2/2), #547 (GATE: mutants bound missed, cost sharded).
Closed: #433, #522, #528. Hand checks: #534 and #536 added no DWARF line of their own
(every regression line on their heads is on the tip before them).

## Open PRs (snapshot; detail and decisive log lines in ITEMS.md "Open PR snapshot")

| PR | Head branch -> base | State at handoff |
|---|---|---|
| #545 GATE structure ratchet per-PR delta | r20-b3-structure-delta -> round-20 | Verified (23 tests, JSON clippy counts); CI was running; only inherited DWARF red. Merge next. |
| #546 L3 one op-semantics table (D841) | r20-l3-opsem -> round-20 | CONFLICTING, CI never ran. A rebase is on `wip/handoff/r20-l3-opsem-rebased` (45459c365), fmt/clippy clean, tests unfinished. |
| #540 CONTRACT | r20-contract -> r20-l3-opsem | Waits on #546; `long_comments` rise. Restack after #546. |
| #541-#543 L13 1/4-3/4 | r20-l13a/b/c stack on #540 | Wait on #540; Format+Clippy red at handoff. |
| #544 L13 4/4 | r20-l13 -> r20-l13c | User ruling: ordering stated by Sleigh. The rewrite is on `wip/handoff/r20-l13-sleigh-ordering` (db29284b7), unverified, structure ratchet red. |
| #538 L2 premises union (D843) | r20-l2-d843 -> round-20 | Rebased, CI running; one cancelled job was re-run. |
| #532 L5c 1/2 | r20-l5c-go -> round-20 | Silent gate red (tinyexpr power p0) until B4 lands; one real open Codex thread (uvarint tenth byte, `crates/r2image/src/language.rs:276`). Fixed code on `wip/handoff/r20-l5c-go`. |
| #533 L5c 2/2 | r20-l5c-statements -> r20-l5c-go | Equivalence red; fixed code on `wip/handoff/r20-l5c-statements`. |
| #527 L5a, #526 L4 | -> round-20 | CONFLICTING, only base-wide DWARF red. Rebase. |

## Pushed branches with no PR yet (all in ITEMS.md)

| Branch | Item | Next |
|---|---|---|
| `r20-b4-param-class` (5b8afdb71) | B4 SILENT: a parameter with no class evidence is unproven, never defaulted | Run its gates, open as `SILENT:` PR (stop-the-line lane). Then rebase #532/#533 onto it. Likely clears many of the 358 full-tier silent lines. |
| `r20-b1-cjson-globals` (37faa2fa9) | B1: a call refused past its arity floor keeps the floor's proven values (fixes cjson `globals.referenced` 40->35 / 42->41) | Pin the missed mutants at `crates/r2dec/src/structure/classes.rs:494`, finish equivalence, open PR. Unblocks the DWARF Fast red on every PR. |
| `r20-b2-continuation-value` (10dba7478) | B2 L0: decoder processor context is a value; stamp deleted | aarch64 equivalence went red: judge it, then open PR; #544 rebases onto it. |
| `r20-d864` (a0bfddcab) | D864 ADDR base, on L3 | anti-hack red (from VK1a), 5 census goldens to judge, mutants rerun; **user must ratify BaseSet vs bitmask** (below). |
| `r20-q11` (d6dd6ceec) | Q11 GATE truth per grade | Fix round committed, never re-reviewed; baseline stale. |
| `wip/handoff/r20-l20` (4a13f4cef) | L20 / D835 class gate Dylint | Last commit is an uncommitted-at-handoff WIP; finish the review fix round. |
| `r20-l5c-language` (f38e11f6a) | D837 review commits | Fold into #532's restack. |

`wip/handoff/*` branches hold work that diverged from an existing PR branch; they were not
force-pushed over the PR branch. Compare and replace the PR branch deliberately.

## Order of work (dependencies)

1. **#545** merges (gate lane). Then structure counts grade each PR's own delta.
2. **B1** PR: removes the inherited cjson DWARF Fast red from every PR.
3. **B4** PR (`SILENT:`), then restack **#532/#533** on it and fix the uvarint thread.
4. **B2** PR, then the **L13 Sleigh-ordering** rewrite onto it, replacing #544's head.
5. **#546 L3** from the rebased wip branch, then restack **#540**, **#541-#544**, **VK1a**, **D864**.
6. **#526, #527, #538** rebases.
7. Engine build (design: [design/engine-design/engine.md](design/engine-design/engine.md) and its
   "Rulings (2026-12-25, user)"): D865 core, D866 certificate, D867 `Machine<W>`, then D868
   oracle, D869 Kani generator, D871 lifter vs real machine (need D867), D870 SMT, then the
   analyses KNOWNBITS -> ADDR -> VALUE -> MEMVER -> CONTROL -> EFFECTS -> BOUNDARY -> KIND.
   The `r20-analyses` items L10/L12/L14/L16-L19 are superseded by these ports.
8. Type identity (design/type-identity.md) once VK2 lands; `extern_agree` 10 -> 0;
   casts/line 0.7546 -> < 0.74.
9. Round-20 exit bar, fast-forward master. Perf rows D850-D857 after.

## Decisions waiting for the user

- **D864 representation.** The ruling chose a u64 bitmask over dense base ids. The agent
  built a two-element inline `BaseSet` instead (a third base goes to top with a cause),
  arguing per-function universes reach 15,684 bases on 0pack. All Kani harnesses pass in
  budget (slowest 64 s sequential). Ask: ratify BaseSet, require a wide/hierarchical
  bitmask, or another principled option.

## Known debt and traps

- **358 "newly silent" lines in the full DWARF tier on round-20** (mostly mujs `Math_*`
  parameter 0) against the committed baseline. The queue's stop-the-line check reads only
  the fast tier, so these were invisible to it. List: [state/dwarf-tip-regressions-536.txt](state/dwarf-tip-regressions-536.txt).
  Re-measure after B4; trace the rest to their owner.
- ROADMAP's D769 row still says "4 shards, at most 80 mutants" (superseded by #547).
- The mutants timeout margin is 2.07x over r2s's whole CI suite (353 s); raise `TIMEOUT`
  once that suite passes 367 s.
- Agents read user questions in context as their task and declined to build; every
  workflow prompt must say the user's questions are already answered.
- Verifiers must show an instrument catches a seeded positive (a verifier once passed a
  gate that counted 0 under colored output).
- Serial mutants runs (`--jobs 1`) and `find /` wasted hours; AGENT-RULES now forbids both.
- radare2 PRs by the user, open, no human review since: #27539, #27535, #27532, #27529,
  #27527, #27523, #27398, #27397 (upstream rules: no assistant attribution, one-line
  `##tag` commits, one idea per PR).

## Directory map

- `RULINGS.md`, `AGENT-RULES.md`, `ITEMS.md`, this file.
- `design/`: shared-analyses, valuekind (D863), formal-evidence-opsem (D841), type-identity,
  adr-perf-design, principles reviews, `engine-design/` (engine.md, soundness, survey,
  attack demos, oracle prototype), `dwarf-debt/` (C1-C7 traces), `ref/` (perf plan,
  verdict, upstream-gap report).
- `blockers/`: B1-B5 root-cause traces with verdicts.
- `tools/`: queue, slots, bincache, audit and scorecard scripts as they ran.
- `state/`: queue.txt, round-debt.txt, tip-silent.txt, merge-chain.txt, scorecard history,
  DecBench manifest, the 387 DWARF regression lines on round-20.
