r2sleigh Roadmap
================

This file lists the open work, the owner of each fact and the gate that checks it, in the order the plan below
builds it. Design lives in the ADRs each row links, the why in [doc/engine-vision.md](doc/engine-vision.md), and
the working rules in [AGENTS.md](AGENTS.md). Where this file and an ADR disagree, this file wins.

A row is one line: its id, owner, fact, gate and status; the round that builds it is named in its status. Built,
rejected, merged and superseded rows leave this file when their round merges, except the standing rules, the built
rows the gap table names and the built rows whose gate is open (round 26); a row still cited here is marked "(history)".
[doc/roadmap-history.md](doc/roadmap-history.md) indexes every removed row by number: rows removed on 2026-11-15 read
in full with `git show f011873c0:ROADMAP.md`, rows and measurements removed on 2026-11-30 with
`git show 10c75bd2:ROADMAP.md`. Row ids are never renumbered; the next free row is D776.

Rows cite the [end-to-end audit](doc/reviews/2026-10-end-to-end-audit.md) as `audit W1` (correctness), `M`
(missing), `D` (design), `P` (performance), `B` (build) and `T` (tests), always with the word `audit`, since the
same letters name items and rows. The [2026-11 hand audit](doc/reviews/2026-11-hand-audit.md) is cited as
`hand audit` and its section. Each audit row has one owning item, listed in the history's "Audit rows by
item" (audit T3 is now D699's, audit P10 D55's, audit P32 D689's). A bold id such as **P7** is a program item; `tests/equiv/gate.py`
accepts only these ids as a baseline record's owner, and `scripts/roadmap_gaps.py` reads the gap table and every
`gap G<n>` citation.

What the engine is graded on
----------------------------

A benchmark score is never proof. Output is read by hand before a quality claim (D159).

| Gate | Question | Script or job | Blind spot |
|------|----------|---------------|------------|
| Equivalence | Does the C compute what the machine code computes? | `tests/equiv`, jobs `equivalence`, `equivalence-aarch64` | memory before a residual inside the body (audit T1); stripped builds only, so the DWARF route never runs (audit T5) |
| Census | Did any rendering move? A structural change is byte-identical or names each moved line | `tests/db`, `scripts/census.py`, job `census` | none |
| Certification | Does every rendering read only what it assigns, and never panic? | `scripts/certify_render.py` | invented arguments (audit T6) |
| Source-gold | Are signatures what the source declared, or marked? | `scripts/differential_truth.py`, `scripts/void_soundness.py`, `scripts/scratch_void.py`, job `source-gold` | `pddj` states no basis (D70); `frame_agree.py` in no gate (audit T21) |
| Coverage | How much of a binary renders; does any regress? | `tests/coverage` | stale baseline; clang other than 17 ungated (audit T19) |
| Differential | Where discovery, naming and decoding disagree with radare2, and who is right | `scripts/diff_r2.py`, job `diff-r2` | `ir iz iee i f` not compared (audit T4) |
| Dylints | Does the code keep the structural rules? | `tools/dylints`, job `dylint` | warn-level lints count only |
| Structure | Did nesting, length, arguments or clones rise? | `scripts/structure-report.sh` | none |
| Cost | Did instructions, allocations or work counts rise? | `census.py time`, `count`, `stats`; `scripts/scaling.py`, job `scaling` | the four shapes D404 names; qemu counts in CI unmeasured (D690) |
| Hostile input | Does any hostile file crash or hang a verb? | `scripts/hostile_sweep.py`, job `hostile-gate` | SIGBUS on a truncated open file (item **H**) |
| Specification | Does a vendored spec change bring an oracle case? | `scripts/spec_evidence.py`, job `spec-evidence` | none |
| Roadmap | Does every gap citation resolve and agree with its rows? | `scripts/roadmap_gaps.py` | D ids unique and never renumbered: review only |

Standing rules
--------------

Each rule is enforced by the script or Dylint named beside it. "Review" means no tool enforces it. A rule with an
open part is also placed in a round.

| Row | Rule | Enforced by |
|-----|------|-------------|
| D1 | One item per branch replaces its owner and deletes the old path in that branch; the full bar runs once at the item's exit | review at the exit bar |
| D5 | Gates are blessed in CI, never on a laptop | CI artifacts |
| D6 | Equivalence runs on arm64 too | job `equivalence-aarch64` |
| D10 | DecBench is measured again only where PyPI is reachable | review |
| D11 | No iteration off `r2ssa::fixpoint` or a stated worklist, no silent cap, no entity-keyed map, no cache outside the query database | Dylints `ENTITY_KEYED_MAP`, `CACHE_OUTSIDE_QUERY_DATABASE`, `SCAN_IN_LOOP` |
| D17 | No new crates: a layer boundary inside a crate is a module boundary a Dylint enforces | review; item **L** adds its Dylint |
| D18 | Untrusted input is bounded: a read stops at the bytes the file holds, and every pass states its cost | job `hostile-gate` |
| D19 | Release time, peak RSS and allocation count are budgeted on named workloads | `census.py time` in job `census` |
| D22 | Every pass is an index with a stated bound, `O((V + E) h)`, or says at its definition why not ([next-pass](doc/adr-next-pass.md)) | `SCAN_IN_LOOP`, `scripts/scaling.py` |
| D26 | Allocation is budgeted: one arena per function, indexes sized at the seal, the allocator chosen by measurement | `census.py --alloc-budget 1.02` |
| D27 | On the `rebuild` branch, equivalence, certification and the census reported without blocking until it merged; it merged as #142, so the exemption has ended (open ruling OR15) | AGENTS.md Validation Bar |
| D714 | Round 19 lands on the `round-19` integration branch: the census, certification and timing report without blocking until it merges to master; equivalence blocks every item that changes arity, results, types or rendering (ruling 2026-12-02, after D694 dropped an argument through three merges); tests, fmt, clippy, proofs and Dylints stay green per commit; round 19's CI-debt lanes merge to round-19 before its exit bar, each commit naming its row: `r19-ci-cost` (D718; the counted rises named against base 770cae0c), `r19-ci-judged` (D693, D694 and D729 judgments, aarch64 `review.c` `main` among them), `r19-ci-scaling` (D404's instructions at W = 1, D693's entry index), `r19-ci-struct` (structure and comment counts) | AGENTS.md Validation Bar |
| D733 | An experiment runs on a probe branch or worktree, never behind an environment switch in the tree; a probe is never merged, and its measurement lands with the row that builds it (rebuild plan section 5) | review |
| D28 | A vendored spec defect is fixed in `vendor/` with an `r2il::eval` regression, listed in `vendor/README.md` and reported upstream | `scripts/spec_evidence.py` |
| D30 | A gate grades what it claims or it is red: a check that compares nothing, a lint at a deleted path and an unjudged disagreement are gate defects | item **GT** |
| D31 | Every layer has an executable oracle (container against radare2 and DWARF, lift against the CPU, rewrites against `r2il::eval`, C against the machine); a layer without one does not render | item **GT** |
| D32 | `pdd` renders an architecture only where an equivalence target grades it; elsewhere it refuses with that reason | `crates/r2engine/src/route.rs` |
| D33 | `libsla-sys`'s Ghidra, `sleigh-compiler` and `sleigh-config` sit on one Ghidra commit | `scripts/upstream_drift.py`, `upstream-drift.yml` |
| D41 | A property of an `R2ILOp` has one owner in r2il, an exhaustive list. Open: `obligation.rs`, `proved.rs`, `stack_bound.rs` still name the jump class, so its Dylint waits | Dylints `r2il_op_property_outside_r2il`, `SSA_CALL_CLASS_OUTSIDE_OP` |
| D159 | A hand audit runs at every stack exit and once per review period; each finding becomes an owner and gate row | review |
| D211 | `residual_uN(n) << 32` sites read as the irreducible set (user ruling 2026-11-16; the count target 5 is retired): each judged site names its row (D413, D453, D455, D543, D544, D545, D555) | `scripts/residual_shift_gate.py`, `residual_shift_judged.toml` |
| D326 | A call's arity is proven only by its callee's statement or a declaration (built 8983fce86) | engine tests |
| D338 | Peak RSS is a function of the input alone: one fixed hasher (`clippy.toml`), purging on a byte count (built ce3ef4673). RSS at a pinned W = 64 is graded too (OR2, D690) | census RSS |
| D401 | An allocation rise past 1.02 stands only on a `scripts/cost_causes.txt` line | `census.py time --alloc-budget 1.02`, `test_census.py CountedBudget` |
| D402 | The timing job times analysed cases, and a missing binary fails | `census.py` `TIMED`, `test_census.py TimedCases` |
| D403 | Work counts (rebuilt, frames_built, table_seals) are held exactly. Open: count only release work, through an unmetered control | `census.py stats` against `scripts/stats_baseline.txt` |
| D404 | A cost quadratic in one dimension fails. Open: four fixes it misses at N = 64 need their own generator shape | `scripts/scaling.py`, job `scaling` |
| D405 | Every unknown input is crossed with every negative fact; `OPEN` is empty | `crates/r2engine/tests/engine/default_deny.rs` |
| D411 | Default-deny: a negative fact (unread, kept, void, never, bounded) holds only with its witness; the unknown case takes the safe side. Open: matrix rows "unknown placement", "a CallUse with no call"; mutation of each minter | Dylint `UNPROVEN_NEGATIVE` (deny); `ReadBound`, `Cancelled`, `Transfers` |
| D416 | No pass scans a function-scale table once per item | Dylint `SCAN_IN_LOOP`, deny in r2ssa, r2types, r2dec, r2engine |
| D417 | Element visits are metered per call site | `work-meter` build, `scaling.py --meter` against 2.05 at N = 512 |
| D439 | Timing is read against the chain base: a rise past the budget names a cause line keyed by the base commit with a ratio ceiling | `scripts/cost_causes.txt`, `census.py --base-commit` |
| D460 | Symbol names are hints: `Program::name_at` and `import_at` return `r2abi::SymbolName`; a name decides no fact except where an allowed item states its reason (printed, output contract, C-identifier lookup) | Dylint `name_decides_fact` at deny over r2engine, r2ssa, r2types, r2dec |
| D541 | A judged radare2-only value leaves the ratchet: each value is listed, never a pattern, with its `r2_line` or row; `--bless` refuses a rise | `scripts/test_diff_r2.py` `Missed` |
| D573 | One world: the answer to `pdd`, `pdf`, `afi`, `afv`, `afb` and `pddj` is a function of the bytes and the request; every request answers in the closed world `aa; X` answered; `aa` computes the survey alone ("later answers are faster, never different"); `World::Open` stays only as the supply stage inside one answer; a refusal is an answer too, so `history_gate.py` compares stdout, stderr and exit status and holds D749's refusal at `float_partial` `alone`. Kept by ruling 2026-11-30 | `crates/r2s/tests/history.rs`, `scripts/history_gate.py`, `twin` cause lines in `scripts/cost_causes.txt` |
| D588 | A session's held closed-world facts are shared, not copied: the 50-function session's peak RSS stays within 1.3 times one cold request (default taken). Built round 15 (shared lists); gate met round 16 (460 MB, 1.19 times); D695 keeps it | `census.py` `session_held`; `query::db` shared-list test |

Four rules hold without a row:

- Optimize by bound and algorithm. Derive the bound first, then pick the algorithm (SCC order, semi-naive fixpoint, sparse SSA). A cache or a cap that hides a slow pass is a defect (D11, D22); a cap or cache is a last resort, stated where it is written.
- Each head's instruction counts compare with the stack's base commit. A rise over 2% needs a named cause before it merges (D439).
- Structure counts fall only at an item's exit. `scripts/structure-report.sh` fails a rise, and its baseline is blessed only downward.
- A golden that moves away from master is blessed when its new output is proven and states at least what master proved. It then leaves the regression count and is listed under Judged golden moves. A move toward plausible unproven C is never blessed.

Measurement: cost rows read contabo `instructions:u`, median of 3; RSS is read on contabo (Mac peak RSS moves by up to 36 MB
between two copies of one binary). Each number a row states carries its source: traced, parsed (`pdd` text), estimate or
unpinned. A deposited row that moves moves its owner's answer (`query/db.rs`); a stopped answer is never held.

Plan
----

Round 19 first; then stated facts reach the C, coverage and display, the rest by owner. Each round's
entry checks its items' open clauses against the code (D159); each exit runs the AGENTS.md exit bar once. Design of
round 19: [cold-closure](doc/adr-cold-closure.md).

### Round 19: latency and control

Goal: keep D573 and make cold requests fast, algorithm first. Arity settles apart from preparation, so the resolved
recursion over arity edges goes; `Resolved` waits on results only; alone preparations and survey rounds run on a pool;
any request can be stopped; the local gate is CI's and Dylint predicates name live code. Measured cause: vim
`afi; pdd @ 0x1d52a0` cold takes 90.9 s on one core, about 83 s of it the arity-owner edges in `resolved.rs` `bodies()`.

Items, in order (the tail follows rebuild plan section 6: the CI condition, the A1 test, the decision-free arity
observation, then OR21's row): D689, D55, D698, D699, D690, D403, D358, D691, D692, D693, D694, D695, D587, D696, D23,
D714, D715, D716, D717, D719, D729, D730, D731, D743, D744, D755, D734, D718, D758, D759.

Exit gate: the AGENTS.md exit bar (fmt, clippy `-D warnings`, workspace tests `--no-fail-fast` with the count, structure
report blessed). Latency: vim cold `afi; pdd @ 0x1d52a0` within 4 s at W = 64 on the Linux host, resolved
re-preparations at most 5 (from 618). Cost: on D690's four cold cases, instructions at W = 1 below master. W = 1 and W =
64 give byte-identical output and equal stats. SIGINT stops a cold request within 0.5 s and the next answer equals a
fresh session's. D588 holds at W = 64 (D759). D573: `history_gate.py` and `history.rs` move 0 lines, D358's arm64 case
added. Census: every moved line judged, toward a proven fact or into D694's named loss class with its owner or ruling
(D731's three argv moves: D738); settled-arity proof lines carry no ClosedWorld (D718). D758: `openlog` and `sum3` state
3, AArch64 `narrow64` states its parameter, `HandedBack` deleted. D714's CI-debt lanes merged and D729's ratchets green
on round-19. Equivalence on x86-64 and aarch64; certification 0 panics, 0 invented, 0 dropped; source-gold green;
`diff_r2` 0 unjudged; `quality-gate.sh` equals CI; release `pdd` timing on the large 0pack and pumasim functions not
worse.

### Round 19b: radare2 hosts `pd:s` for iaito (PR #431)

Goal: iaito decompiles with r2s through trufae's core plugin (#431): `pd:s`/`pd:sj` print radare2's `{code,
annotations, errors}` from the same engine `pdd` uses, reading bytes through radare2's I/O and nothing of its analysis.
Runs after round 19 merges and before round 20 (ruling 2026-12-03); lands as a successor PR crediting #431's commits.

Items: D745, D746, D747, D748, D749, D750, D751, D754. D752 is split: dropping the `t` mode's debug dump landed here
with D748, and `pd:sj` carrying D724's verdict waits in round 20, after D724. D753 is closed, met by the port.

Exit gate: iaito's `test_decompileroptions` passes against the pinned radare2 (D754's `RADARE2_COMMIT`) with the
plugin; smoke.py green; ^C in iaito stops a large `pd:s` within a second and leaves no reused partial answer; a seek
inside a function renders the engine's containing function; a patch (`wx`) is seen by the next `pd:s` without a full
re-read (warm bash `pdc` under 0.3 s); `pd:sj` click navigation golden in smoke/host tests (`tests/db/` cannot run
`pd:s`, audit M21); a cold `pd:s` at width W within a few percent of `r2s pdd` at W; memory inside radare2 measured and
recorded; `structure-report.sh` exits 0; the full exit bar.

Exit run (2026-12-05, at 9b83c9cbd; host load 56-70 of 64 cores): fmt and clippy `-D warnings` clean; workspace tests
`--all-features --no-fail-fast` 4,137 passed, 0 failed, 13 ignored; `structure-report.sh` exits 0 (`long_comments`
2,269 to 2,268, blessed); the plugin builds with `-Wall -Wextra` and no warning; smoke.py `--discover` and `--large`
bash green against master with #27708 (break said 0.01 s after SIGINT; bash `main` 200 MB at W = 1, 339 MB at the
default 64); iaito's `test_decompileroptions` 6 passed with the plugin on its local cancel branch (94b74e2);
equivalence x86-64 holds all 828 baseline records (743 equal, 64 residual-trap, 1 slow, 20 unsupported); `diff_r2
--limit 30` on elf 0 unjudged; certification (24 bins, 8 functions) 0 panics, 0 invented, 0 dropped. Release `pdd`
against master 42a0246d7: byte-identical on 0pack `0x58e3d0`, `0x62ecf0` and pumasim `0x23fdf0`, `0x4baf30`;
instructions at W = 1 +0.13% to +0.15% (callgrind; on 0pack `0x58e3d0`, 57 M of the 75 M added are discovery's walk,
now over D750's `Opened`); wall at every core within the spread (medians -1% to +6%, ranges overlapping). Cold `pd:s`
against `r2s pdd`, same C, medians of 3: bash `main` 23.38 s against 23.34 s at W = 1 and 12.11 s against 11.36 s
(+7%) at W = 64; pumasim `0x23fdf0` 45.2 s against 41.3 s at W = 1 and 31.0 s against 28.6 s at W = 64 (+8% to +10%),
2.6 s of it radare2's own open of the file. Open: that clause, met on bash at W = 1 only (retake on a quiet host); ^C
in iaito, which waits on iaito's cancel fix upstream; the pin, #27708's head until it merges; the first CI run on
GitHub. Run after it at ffb2bf2dd against master 42a0246d7: aarch64 equivalence held all 828 baseline records (744 equal, 63 residual-trap, 1 slow, 20 unsupported), the census is byte-identical over 52 binaries and 1122 functions, and the coverage sweep is identical (816/833 rendered); over 10232 functions' `pddj`, only refusal reasons moved, losing the `r2sleigh refused <name>: ` prefix as f6a505bff intends. 8aded3bfb then moved the plugin's engine onto one thread r2s owns, which renders nothing differently.

### Round 19c: owners the round-19 audit named

Goal: what round 19 left with no owner gets one before round 20 builds on it: one worker protocol, a typed recovery
context, batch sizes derived for D719's decoder, counters in place of trace prose, the dense-key lint, the small typed
contracts, the checks that catch such leftovers at the PR, and the standing defects the `contain` corpus and D755 found.
Runs after round 19 merges (D758, D759 first) and before round 20; a row trivially part of round 19b may ride there.

Items: D763, D764, D765, D766, D767, D768, D769, D762, D761, D760, D770.

Exit gate: each row's gate; `census.py contain` over radare2's 172 test ELFs with no A1 or frame-extent panic; the
full exit bar.

### Round 20: stated facts reach the C

Goal: `pdd` spells what the container, DWARF, cited rows and settled interfaces state: one declaration per callee and
per function (D350), typed C without insurance casts, frame and data objects named, imports bound under stated premises,
and the call gaps closed by the facts that state them (D666 to D669).

Items, in the survey's measured order (rebuild plan section 6): D724, D752, D721, D610, D705, D740, D242, D732, D667,
D78, D551, D701, D727, D720, D350, gap G21, HACK-5, D713, **T**, D261, D263, D83, D70, D71, D700, D156, D703, D725,
D728, D738, **P4**, D14, D260, D362, D507, D508, D510, D513, D647, **P8**, D653, D656, D657, D702, D735, D736, D666,
D668, D669, D357, D737, D771, D772.

Exit gate: `pddj` and the proof line print one typed verdict and census.py parses no proof prose (D724); bash's 615
`WidthUnbounded` results to at most 10 undecided widths with a width-unbounded equivalence fixture (D721); ls's 48 GOT
tails render as tail calls and bash's floors fall 796 to at most 602 (D705); 19 bash and 40 vim false escapes go to 0
(D740); generated r2abi rows equal the committed rows against the pinned sysroot (D732); bash's readline imports bind
(D701); bash `0x3ef97`'s tail settles and `builtin_error`'s callers' tails are exact (D727, D720); the survey's 59
128-bit frame loads and D724's certified-elided counter reach 0 (D725), its 24 written stack formals and 20 clone
formals read as parameters (D728, D735); D731's argv lines read their parameter (D738); D736's table committed;
`extern_agree.py` finds 0 callees declared two ways and `decide_prototypes` is deleted; `afi` and `pdd` spell one
declaration (wc `sym.count` reads `size_t n` in both); casts per line on the census sweep below 0.74 with equivalence
green on both architectures; `frame_agree.py` agrees on every offset and `pdd` names D647's objects; D659's (history)
1,390 gap residuals fall by the MayHandOn, ImportUnstated, CountFromRegisters and Floor classes; mtk-su `0x7258` ends at
`__stack_chk_fail`; bomb `phase_2` takes one parameter; source-gold green and `pddj` states each basis (D70, D83);
census judged; the full exit bar.

### Round 21: coverage and display

Goal: r2s finds the functions radare2 finds and reads them (AArch64 tables, refusals as records); the surface works (j
forms, address expressions, relative seek, quit codes); proof state shows in words and colour, the grid holds at any
width, and visual panes stay responsive over the cancellable engine.

Items: D550, D704, D637, D576, D514, **RF**, D29, D49, D509, D706, D707, D708, D566, D582, **V7**, **FS**, **V1**
(V1 to V5 and E here; V6 waits on D418; A to the backlog), **S1**, **S2**, **S3**, **P11**, D281, D623, D407.

Exit gate: libarm64.so `afl` reaches radare2 6.2.4's 55 functions or each missing one is judged; every listing verb has
its j form; `s +16` is relative, address expressions and `@@` work; `q 3` exits 3; V7's scripted key run settles to one
screen across 5 typing speeds; `pdd` reads at widths 0, 80 and 160; refusals are typed records the verbs print;
`diff_r2` 0 unjudged; the full exit bar.

### Round 22: call contracts and result lanes

Goal: no invented or dropped argument and no unstated lane: **P7**'s rows, D211's irreducible remainder, witnesses for
completeness and counted reads, record-by-value results, one owner for indirect-call reads.

Items: **P7**, D726, D372, D378, D471, D543, D544, D545, D555, D231, D325, D342, D423, D464, D421, D432, D433, D425,
D511, D512, D660, D440, D444, D446, D480, **C**, D4, D205, D332, D456, D522, D411.

Exit gate: certification's arity check over the full corpus 0 invented, 0 dropped; the W7 to W11 repros render a
refusal or the true prototype; each D211 function carries an irreducibility proof or a premise row; D425 and D433 carry
their witnesses; `void_soundness.py` 0 false voids; D411's matrix rows filled; lane reads at rust_full `0xd6b0` and the
survey's 11 reads after an uncomposed noreturn at 0 (D726); a forwarding cycle reads `EveryWayIn` as a greatest
fixpoint (D444); equivalence on both architectures; the
full exit bar.

### Round 23: records, frames, structure and the fixpoint driver

Goal: memory reads as typed members and named frame objects; structuring respells only what is licensed; every
iteration runs on `r2ssa::fixpoint`, and no limit keeps a partial result.

Items (rebuild plan section 6's sequence first): D722, D739, **SD**, D654, D674, **P9**, D25, D52, D645, D649, D652,
D670, HACK-7, D671, D360, HACK-8, D655, D675, **B**, **PE**, D16, **P5**, **K**, D54, D415, D478, D479, **D**, D61, D68,
D75, D80, D473, D604, D605, D650, D651, D76, D74, D709.

Exit gate: the survey's uncovered table arms (vim 34, ls-focal 4, pumasim 48) walk or refuse by name (D739); D722
graded on its re-chosen witness; on DecBench typed address sites rise and loads plus stores fall with 0 invented C (D645
to D675); every const
budget deleted or a typed refusal, Dylints at deny (K, D54, D709); D76's 4,500-check chain renders or refuses by name;
every structuring move judged, equivalence green; certification 0 invented; the full exit bar.

### Round 24: cost, one IR and the query database

Goal: one IR indexed once, one walk and one lift per body, a no-op write that recomputes nothing, and summaries with
their build grade, graded against round 19's cold cases.

Items: **SM**, D376, D414, HACK-2, D413, D418, D424, D354, gap G9, D310, D455, D436, D422, D599, D611, D697, D454, D374,
D367, D419, D420, D443, D457, D344, **F2**, D741, D12, **LX**, **MM**, **L**, D41, **Q**, D13, **LF**, D24, **PF**,
D578, D50, D710, D790.

Exit gate: a no-op write recomputes nothing and the first `axt` takes at most 2x `afl`; one walk per body with peak RSS
not above its base, or by ruling (D611); pumasim `aa; pdd @ 0x3b6b20` at or below 64.38 G (D310, gap G9); D414
re-graded against D690's cases; per function cost at most instructions^1.05 and peak RSS linear; spec load under 20 ms;
census time and stats, release `pdd` timing on the large 0pack and pumasim functions; D741's solver replaces the
per-lattice component loops or is recorded as no gain; the full exit bar.

### Round 25: lift, container and discovery

Goal: the machine's semantics and the container's facts stated and graded: hostile input, every container fact, pads on
unwinding images, language profiles, and the radare2 discovery classes left open.

Items: **H**, **I**, D158, D577, D152, D598, D723, D630, D631, D632, D680, D646, D259, D258, gap G5, D230, D232, D355,
D371, **LS**, **VC**, **M**, D15, **LP**, D21, **AO**, D157, D453, D504, D278, gap G16, D53, D65, D503, D285, gap G8,
D375, D531, D466, D468.

Exit gate: `diff_r2` judged clean on elf, mach0 and pe; the hostile sweep shows no SIGBUS; the closed worlds of 0pack
and pumasim decided, the unwinding refusal gone; one uncovered byte refuses only the entries it names, never the image
(D723); RISC-V 64 graded by equivalence or refused by name; the x86-64 oracle list empty; a Go or Rust function renders
under its profile; D453's Slid records restored; the full exit bar.

### Round 26: gates, CI and measurement

Goal: every gate grades what it claims (D30), CI keeps pace with the stack, and published numbers come from the gates.

Items: **GT**, **G0**, **W**, **BD**, Hygiene, D38, D44, D45, D46, D47, D48, D51, D57, D66, D67, D69, D404, D82, D84,
D91, D92, D94, D207, D247, D248, D277, D280, D343, D532, D467, D490, D463, **CL**, D711, D712, and the built rows whose
gate is open (D365, D382, D389, D390, D393, D396, D397, D398, D400, D408, D426).

Exit gate: the full-corpus certification tier and the pass-level `r2il::eval` differential run; tests on `profile.ci`
with nextest timeouts and the Dylint lock committed; coreutils and zlib with DWARF gate against radare2; x86-64 counted
equivalence baselines; the refuter replays the rendered C; `settle` and the Arity fixpoint are mutation targets (D45);
CI wall per stacked PR falling; `diff_r2` baselines at the measured counts; the full exit bar.

### Backlog

Held, deferred and after-the-program rows; each enters a round by a ruling or when the row it waits on lands: D63, D64,
D73, D79, D85, D86, D90, D93, D95, D206, D472, D56, D476, D495, D591 (ruling OR12), D640, **V1**'s A (the agent
surface), gap G18, the after-the-program list, the radare2 pull requests and issue #26992 (Upstream radare2), issue #65,
and the survey's deferred indirect calls over the address-taken union (T1) with function-pointer tail calls (bash
`fcn.0003c420`, 303 floors), which need field-sensitive function-pointer flow and enter only if D736 finds real feeds,
not the `kept` disjunct, carry those floors (information-recovery section 6).

Open rulings
------------

Each question waits on the user; the row named builds nothing the ruling decides until it is answered.

| # | Row | Question | Proposed |
|---|-----|----------|----------|
| OR6 | D697, D326 | If step 0 says go: may a callee's lift-grade entry-read ceiling under `Premise::ClosedWorld` make its caller's arity exact? D326 admits only a statement or a declaration | ask with D697's re-measure beside D611 in round 24 (D691 measured no wall gain at W = 64) |
| OR9 | D414 | Re-grade it against D690's post-round-19 cold cases instead of D23's 2% of the pre-D573 cold time? | re-grade |
| OR10 | D424 | May a cross-root relift seed several roots at once? D354's gate waits on this | none proposed |
| OR11 | D611 | Give up its RSS gate for one walk per body, or hold out for a layout whose held bytes are below the extents it replaces? | none proposed |
| OR12 | D591 | Close it as superseded by the KEEP-D573 ruling? The open world it measured loses hashes O2 0x401680's result and, in the session, 2 callee results, 2 exact arities, 1 call's arguments and 1 residual | close |
| OR13 | D674 | Adopt the premise that an escaped or derived frame address reaches down only to its object's base? It blocks the frame helper sites (rebuild plan ruling 8) | none proposed |
| OR14 | D531 | Does `Never::unreached()` stay a bound that ends the caller's block, as radare2 does in 58% of the census? | the cut stays a bound |
| OR15 | D27 | May the doc commit drop the ended `rebuild` exemption from AGENTS.md's Validation Bar? | drop it |
| OR16 | D280 | The result side's "Decided, pending" 1 to 5 ([result-side](doc/adr-result-side.md)) still wait on answers | none proposed |
| OR18 | D418 | Lift foundation ruling 5's deferral, so D418 lands in round 24 after D413 and the build key? | none proposed |
| OR20 | D716 | AArch64 walks decode with AppleSilicon and captures with v8A: two owners of one decoder choice. Which spec owns AArch64 (output moves on AMX words)? | one owner per container: Apple Mach-O AppleSilicon, else v8A |
| OR19 | D694, **SM**, **LP** | SM's "arity on a cold `pdd`" was conditional on **LP**. Does D694 keep that condition, or does it hold for every language once **LP** profiles it? | keep the condition as written until **LP** lands |
| OR23 | D700, D156, D713 | Is the decompiler rewrite's spelling stage D3 ([decompiler-rewrite](doc/adr-decompiler-rewrite.md) "Spelling (D3)": every term unsigned C at its width) amended for typed declarations and cast lemmas? (rebuild plan ruling 6; not the history row "D3 Stages are types") | amend: a term is spelled at its r2types type where that type holds its class's bits, a cast is deleted only under a lemma (C1 with C's promotion rule) the certificate re-checks, unsigned at its width stays the fallback |
| OR24 | D705 | Do sealed-slot tails stay in D619's (history) survey count of opaque calls and unresolved dispatch (`indirect transfers unread`) once D705 states each as a tail call to its bound import? (rebuild plan ruling 7) | they leave the count once stated; the moved header goldens judged |
| OR25 | D723 | Is P_K (every runtime transfer target is a constant the image holds, a pushed return address or a stated entry; draft 4.2) adopted as a premise named on the proof line, with its precondition that address constants inside walked code land on instruction starts checked? | adopt it, named on the proof line, the precondition checked in `O(constants · log instructions)` |
| OR27 | D730, **P7** | Is an integer argument narrower than 4 bytes rooted at its listed width or at the convention's extension width? psABI 3.2.3 leaves the upper bits unspecified, clang's callees read `edi` as if extended (adr-cold-closure.md "A1 over radare2's ELF corpus"); no corpus row shows it | none proposed |
| OR28 | D715, D694 | May a walked variadic body's row bound the floats past its homes its own calls are handed (a new interface field, or a floor over the float section past them)? A change to D694's save-area rule (adr-cold-closure.md "D715 as built", "No walked body") | none proposed |
| OR31 | D765, D26 | Does `allocator::workers` keep glibc's 64 MiB `M_TOP_PAD` for W > 1 now that no worker loads Sleigh (D719)? Measured with it, vim and bash 0.3 s faster | keep it, its reason restated |
| OR26 | Rejected (three draft entries), D724 | Adopt the rebuild draft's drops (2026-12-02, a draft, not a ruling): void in context (the survey's 39 never-assigned reads where a return merges a value with a void call's clobber), a generic interprocedural driver, an IFDS solver and a frame value-set analysis, the f2 extent mismatch, 128-bit masks and CFI frame rows? Information-recovery 4.2 makes void in context a ruling question | adopt all; void in context stays out until a per-function grade can judge a closed-world void, and its 39 reads stay residuals named by D724's owed cause |
| OR32 | D772 | Is an entry handed back on one merge arm no read only where the kept set states the keep (unwritten on every path, or restored), so a caller reading past the call reads its own value, or is that arm always a read? | gate the no-read on the kept fact, one owner: the arm is a read unless every path keeps the register |

Rulings in force
----------------

| Date | Ruling | Rows |
|------|--------|------|
| 2026-12-10 | OR30 ruled: a wide read is a read of every slot it covers; a double read over s0 and s1 is one double parameter, not two floats | D760, D730 |
| 2026-12-10 | D762: a `va_list` walking from a variadic spill into the stack arguments is a cited r2abi fact: the convention row states, with the passage, that the spill lies directly below the incoming stack arguments, only where the specification says so (AAPCS32, RISC-V; not AAPCS64 or System V AMD64, whose `va_list` holds the register save area apart); `frame_reach` reads it, and no row stating it is today's behavior. The frame-shape rule ("nothing sits at entry.sp") is rejected | D762, D755 |
| 2026-12-10 | OR29 ruled: debug oracles leave the counted run. D716's walked-lift oracle and the kept-construction and collect oracles run under the `oracles` feature, on in CI's gate shell and in tests, off in the counted and timed shell; A1's witness (D730, ruling D743) stays on debug assertions | D770, D716, D690 |
| 2026-12-05 | D752 splits: 19b drops the `t` mode's debug dump (D748); round 20 keeps `pd:sj` carrying D724's verdict | D752, D748 |
| 2026-12-05 | D752 moves to round 20 after D724: the `t` mode has no typed record to print before it | D752, D724 |
| 2026-12-04 | D759: no pool byte budget (nothing it bounds was measured); the worker's process-wide purge at task end is kept (+1.1 s system time on vim cold at W = 64); the session's reference index is a fair fact, compacted by D773 | D759, D773, D588 |
| 2026-12-04 | D758 lands in round 19: the kept set learns a restore from the one owner, removing OR22's interim floor | D758 |
| 2026-12-04 | D588 holds at every thread count: the pool bounds live preparations by heap, not by count | D759, D588, D695 |
| 2026-12-03 | OR22 ruled: a value that only flows back unchanged into the register it came from (push/pop, a save to a slot and back, a `Copy`, `Phi` or byte view of the entry value) is no read of that slot; any other use is | D734, D694, D730 |
| 2026-12-03 | After round 19, PR #431 (radare2 plugin for iaito) comes before round 20: round 19b | D745 to D754 |
| 2026-12-03 | radare2 may host r2s at the `r2s` boundary only; bytes through its I/O, none of its analysis; the engine owns the containing function | D745, D749 |
| 2026-12-03 | #431 drops its r2pipe backend; radare2 master only until a release holds #27362; a successor PR credits trufae's commits | D746, D753 |
| 2026-12-03 | Round 19 closes with instructions at W = 1 above master on bash `pdf` (~1.18×) and pumasim `pdd` (~1.08×): the price of sound arity (D693, D694), named in `cost_causes.txt`; D742 wins part back | D690, D742 |
| 2026-12-03 | The A1 witness runs in the ci profile and gates only | D743, D730 |
| 2026-12-03 | Go functions state no SysV arity until LP's Go profile | D744 |
| 2026-12-03 | A batch of reaching walks may share a clean block's answer within one query compute (walk-local, not a D11 cache) | D693, D404 |
| 2026-12-02 | A result's existence from a reading caller rests on the ub-free source premise, named on the proof line | D721 |
| 2026-12-02 | Arity settled over direct calls carries no ClosedWorld premise (callee facts need no caller); ClosedWorld stays where caller-side facts are used (void, Unread, exhaustive width, indirect target sets). Amends cold-closure invariant 5 (D592) | D718 (owns the change), D694 |
| 2026-12-02 | D705 moves into round 20 | D705 |
| 2026-12-02 | OR21: a body the closed world decides is read for its interface only, then prepared once with the decision known | D718 |
| 2026-12-02 | Equivalence blocks every round-19 item that changes arity, results, types or rendering; only the census, certification and timing report until the merge | D714 |
| 2026-12-02 | Full R3: a result's width is decided from the callee's own values, exact for every reader, full-width words included; existence from any reading call | D721, D610 |
| 2026-12-02 | gettext formats are format-checked: a translated format takes msgid's (msgid_plural's) directives, the premise named on the proof line | D720 |
| 2026-12-02 | An unversioned import binds to the one DT_NEEDED library whose cited headers declare it; glibc rows are completed from the headers | D701, D242 |
| 2026-11-30 | Round 19 may break the core on its way: it lands on the `round-19` integration branch, where equivalence, certification and the census report without blocking until the merge to master; per commit, tests, fmt, clippy, proofs and Dylints stay green. Measure first (D689, D690, D691), then build D693 to D696 | D714, round 19 |
| 2026-11-30 | The query database stays the single-threaded owner; parallelism is pure per-function preparation on a rayon pool through `Db::batch` (no thread-safe database rewrite) | D695, D696 |
| 2026-11-30 | OR2: wall time and RSS at a pinned W = 64 are graded verdicts beside instructions and RSS at W = 1 | D690, D38, D338 |
| 2026-11-30 | OR3: `anal.threads` defaults to every core | D695 |
| 2026-11-30 | OR7: `afb` and `agf` state every walked block, as radare2 does; a block the analysis proves dead is a note, not a removal | D55 |
| 2026-11-30 | OR17: D695's preparation pool is D50's batch-decompilation pool | D50, D55, D695 |
| 2026-11-30 | OR1: D23 restated under D573: no request repeats a preparation to learn an arity; each body is prepared at most once alone and once resolved per session; D690's cold cases grade it | D23, D690 |
| 2026-11-30 | OR4: before D694 lands, each fact a callee loses by being stated by its alone read plus settled arity (D610 handed types, D546 (history) homes, writes) gets its own composed owner (r2types; D441 (history) `IncomingWrites`); no bless | D694 |
| 2026-11-30 | OR5: one call model: every preparation states each walked direct callee's held kept set; alone-read moves (gcc `-fipa-ra`) are accepted, each judged in the census | D693 |
| 2026-11-30 | OR8: interned ids derive from text in a sharded table with a lock-free read path in round 19; D54's per-function interning stays open | D692, D54 |
| 2026-11-30 | Keep D573: every cold answer equals what `aa; X` answers. Cold latency is cut by algorithm and parallelism, never by weakening D573 | D573, round 19 |
| 2026-11-30 | Parallel preparation is in scope and rayon is allowed; the query database may stay the single-threaded owner. Caps and caches only as a last resort | D695, D696, D50, D55 |
| 2026-11-30 | The roadmap is re-planned; new ids start at D689; D ids are never renumbered | this file |
| 2026-11-21 | A member of a pointer-reached record is no lvalue: refuse (origin licence, GNU `packed` and `may_alias` not taken); up to 38,600 sites wait on a later ruling | D658 (history) |
| 2026-11-16 | D211's gate reads as the irreducible set: it passes when every remaining function carries a proof of irreducibility or names a premise row; the count target 5 is retired | D211 |
| 2026-11-16 | D471's frame isolation is a default premise: a callee writes the caller's frame only through pointers the caller handed it; gates `native.rs:6708`, `:6770` read the premise | D471 |
| 2026-11-16 | No guess mode: `pdd` stays proof-only; readability rises only through proven facts (P4, D470 (history), SD, D473); D465 and D469 not added; D468 states questions and reads no answer | D468 |
| 2026-11-16 | No hint service and no network call (D468); no asking script and no recorded answers (D463); D490 before D467 | D468, D463, D467 |
| round 14 | A cold request pays the survey and the caller closure: cold pumasim `pdd @ 0x23fdf0` 19.36 to 147.58 G, 0pack `pdd @ 0x62ecf0` 13.43 to 105.11 G, bash `pdf @ 0x1e1d0` 5.34 to 60.15 G | D573 |
| default | D588's gate stays 1.3 times one cold request; D611 builds a cut only above a 1.0% gain (D586's (history) attribution is now D691's), D454 at 0.3%; a cost recorded rather than cut is a deviation from "cut where the cause is exact" (D570 (history)) | D588, D611, D454 |

r2image
-------

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| **H** | r2image | Hostile input: a truncated open file kills the session with SIGBUS (audit W53); read through owned bytes or a guarded map | job `hostile-gate` | open; round 25 |
| **I** | r2image | Every container fact stated: stub, PE, ELF, Mach-O, COFF and DWARF gaps (audit M4 to M8, W31 to W39, P12, P14, P28; hand audit 3.9 `.pdata` seeds, `entry0` `__libc_start_main`) | `diff_r2.py` judged clean on elf, mach0, pe; no corpus PE refuses at a radare2 entry; `ir` non-empty on every ET_REL | open; round 25 |
| **P8** | r2image | Data objects and strings: `iz` reads Mach-O C-strings, not pointer tables or debug (audit W32); an address constant argument names its object (audit M17); r2ssa `source_string_literals` deleted | `iz` agrees with radare2, each disagreement judged | open; round 20 |
| D152 | r2image (states the pad); r2dec (marks the call) | A call with a C++ landing pad carries a residual mark until pads are recovered (2,712 of 8,430 0pack FDEs carry an LSDA) | an engine test where a catch changes the result; no LSDA function renders without the mark | open; round 25 |
| D158 | r2image | `elf_stripped` (section header table past the file end) does not open; radare2 opens it | a golden `i` and `afl` | open; round 25 |
| D259 | r2image | A static `__stack_chk_guard` guard row (gap G5) | canary elided only with a binding | open; round 25 |
| D702 | r2image (DWARF location lists); r2ssa (binding) | DWARF location lists name SSA versions: a variable's location over a PC range names the values that hold it there | a DWARF golden where a register variable keeps its name across its ranges; source-gold; equivalence | open; round 20 |
| D708 | r2image (DWARF line table); r2s listing | `pdf` states each instruction's source line from the DWARF line table | a `pdf` golden on a DWARF fixture | open; round 21 |
| D710 | r2image `lib.rs` | A write is found in `O(log w)`: `written_since` keeps writes sorted with an interval index instead of scanning every write | `scaling.py` write-count dimension linear; `a_session_answers_as_a_fresh_open_of_its_bytes` | open; round 24 |
| D735 | r2image `debug.rs` (DWARF formals) | A formal whose location is `DW_OP_GNU_parameter_ref` (gcc `.isra` and `.part` clones) is `Arrival::Unpassed`: the clone does not receive it, so it is no register argument (`debug.rs:807-827`; 20 never-assigned reads in the survey) | a DWARF golden on an `.isra` clone; the survey's 20 reads go to 0; source-gold | open; round 20 |

r2abi
-----

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| D78 | r2abi | The noreturn rows fall short of the C libraries (`pthread_exit`, `thrd_exit`, `longjmp`, `_longjmp`, `verr`, `verrx`), so an arm ending in one keeps its else | an engine test per callee; census, corpus and equivalence read line by line | open; round 20 |
| D205 | r2abi | A function whose address flows only into `void (*)(...)` parameters is `Void { Declared, UbFreeSource }`. Open: `twalk`, `tdestroy`, `pthread_once`, `_obstack_begin` rows, `Dispute`, the slot on the proof line | `scratch_void.py` void-closed +4, 0 false | open; round 22 |
| D230 | r2abi | `/GS` past x86-64 UCRT: i386 and live upper bytes built; Windows AArch64 (outlined helpers) open | an engine test per form; testapp `0x140006138` elided | open part; round 25 |
| D242 | r2abi | glibc and POSIX rows read from their header (built 7343a4ad8). Open: the 24 of bash's 201 glibc-bound imports with no row (`getgid`, `getegid`, `setpgid`, `killpg`, `dup`, `alarm`, `tzset`, `stpcpy`, the `__xstat` family, `__sigsetjmp`, …), cited from the headers at the pinned tag (file:line) before D732's generator, which then regenerates them; `re_*`, `gnu_dev_makedev`; 22 `_GNU_SOURCE` rows need a libintl `LibraryId`; `qsort`, `bsearch`, `signal`, `atexit` function-pointer spelling | `crates/r2abi/tests/cited_rows.rs` | built in part; open part; round 20 |
| D258 | r2abi | Android's `tpidr_el0 + 0x28` guard row (gap G5) | canary elided only with a binding | open; round 25 |
| D281 | r2abi | Cited `msvcrt.dll` and `VCRUNTIME140.dll` tables declare those calls by their DLL's row | each call declared by its DLL's row | open; round 21 |
| D332 | r2abi | A mangled row's result in memory (`RSo`, Itanium 5.1.3) is refused by r2abi, so its lanes stay unstated; the parameter half is D263's | a template row returning a pointer states its result Declared in RAX; 0pack `__ostream_insert` forwarders carry no `Returned` cause | open; round 22 |
| D456 | r2abi layouts; r2ssa `ParamClass::of_type`; r2engine `Placement::result` | Record-by-value layouts (`div_t`, `ldiv_t`, `lldiv_t`, `imaxdiv_t`, `in_addr`) so `div` to `inet_ntoa` cite; waits on a call-result member fact (D522), a record reader, r2dec record spelling | `audit_abi_rows.py --cc gcc` with the 5 rows cited | open; round 22 |
| D466 | r2abi rows; r2engine discovery | Library signatures for stripped static binaries: byte patterns with relocation masks, a hint with confidence, never proof | differential against radare2 zignatures and Ghidra FID on stripped census and DecBench twins | open, after **LF** and **P8**; round 25 |
| D476 | r2abi | Preserved sets cited per convention (13). Open: x87 CW and MXCSR under MS x64 and i386; `AnyCall` should not join ABI0 for an ABIInternal caller | `conventions::each_preserved_set_is_the_specification_s_or_names_each_difference` | built (rd11-prototypes); open part; backlog |
| D495 | r2abi | `setjmp` family cited per C library; jumps noreturn. Open: no row states `returns_twice`, so memory SSA may fold a slot across the second return | `imports::code_after_a_longjmp_import_call_is_not_in_the_body` | built (rd11-prototypes); open part; backlog |
| D551 | r2abi bionic rows (cited per D485 (history)) | A bionic `__stack_chk_fail` row states noreturn, cited from bionic source, so its stub ends callers' blocks with proof (libarm64.so `0x6d0`) | D490's libarm64.so `afi 0x6d0` entry leaves the toml | open; round 20 |
| D667 | r2abi rows | Undeclared imports DecBench calls (`re_search` and others, `ImportUnstated(Undeclared)`, 222 sites) gain cited rows | import-undeclared gaps and the 222 sites fall; each row cites its header | open; round 20 |

r2il
----

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| **L** | r2ssa; r2il | Layering: L5 r2ssa's IR and facts layers as modules with a Dylint boundary; L6 trust types move to r2il, only r2sleigh-lift mints them, so r2ssa leaves the C++ chain (audit D9, B5; D17) | r2ssa builds without `libsla-sys` | open; round 24 |

r2sleigh-lift
-------------

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| **LS** | r2sleigh-lift; vendored core | Lifted semantics are the machine's: conditional store and guarded load gaps, BE tables, ARM alignment, `cmpxchg8b/16b`, AtomicBegin/End, NEON `tbl`. ARM32 refuses `pdd` until these and an ARM32 target land (D32) | no `Unimplemented` in place of a branch | open; round 25 |
| **VC** | vendored core (Ghidra fork) | The vendored core is right and cheap: x86-64 oracle list empty (0 of 385); AARCH64_apple `<returnaddress>`, ghidra-918 resync, AArch64 fixed-point conversions, `translate_pcode` 4 allocations per op (audit P23) | the oracle lists only stops it names; every local change names its fork pull request | open; round 25 |
| **M** | r2sleigh-lift | One machine profile: RISC-V 64 qemu equivalence and its 10 frame-base refusals (audit M6); one tuple-to-profile table for AArch64 discovery and the trusted lift (audit D8); MIPS and RV32 profiles or a named refusal | one Sleigh parse per architecture per process | open; round 25 |
| **LF** | r2sleigh-lift | Lift once: `Lifted(address, mode)` for the walk and the trusted lift (inside **SM**); discovery translates ops it never reads (audit P18); block lifting copies the rest of the block per instruction (audit P24) | spec load under 20 ms; `afl` decode under 50% of its time | open; round 24 |
| **LP** | r2sleigh-lift (`LanguageProfile`) | Language profiles: LP1's boundary half (several results, two-register values, Rust scalar pairs), Go `ABIInternal`, `moduledata.textAddr`; LP2 to LP4 Rust, Go, C++ checks, pclntab, demangling, corpora | a Go or Rust function renders under its own convention or refuses with that reason | open; round 25 |
| **AO** | r2sleigh-lift | Per-instruction facts: a shift by an immediate reads flags under an unfolded `count == 0` select (x86 265, ARM 4); ARM `bx<c> lr`, `ldm<c> pc`, `and<c> pc` lift `UNIMPLEMENTED`; radare2 #26992, #27397, #27398 | `diff_r2.py` compares size, bytes and register sets (met) | open; round 25 |
| **P11** | r2sleigh-lift; r2s listing | Names and listings: x86-32 signed negative displacements (audit W27), ARM aliases, `entry.initN` by slot, PLT stubs, `main` in stripped binaries, one spelling per function; unjudged `px` 9, `pd` 8, `iS` 8, `is` 6, `ie` 3 | every disagreement judged on elf, mach0 and pe | open; round 21 |
| D15 | r2sleigh-lift | One machine profile from the trusted Sleigh bundle; no architecture-name match below the lifter ([machine-profile](doc/adr-machine-profile.md)) | item **M**'s exit | open; round 25 |
| D21 | r2sleigh-lift | The source language is a profile; the IR, facts and proof name no language | item **LP**'s exit | open; round 25 |
| D24 | r2sleigh-lift; r2engine query | The lift is a query per address over a compact IL | item **LF**'s exit | open; round 24 |
| D278 | vendored core | The AArch64 `extension="zero"` override goes upstream (gap G16) | its pull request linked in `vendor/README.md` and both r2abi citations | open; round 25 |

r2ssa
-----

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| **K** | r2ssa (fixpoint) | One fixpoint driver: `address.rs` provenance on the driver; the optimiser round budget and address provenance refuse or name a partial result; depth-8 walks; the written-lane while loop. No budget keeps a partial result unnamed | no budget keeps a partial result unnamed | open; round 23 |
| **B** | r2ssa | One byte relation: the forward lane relation reads a byte shift as data; residual traps in bytes a declared result never reads (audit W13); NEON and FP in 256-bit z roots; location liveness is F2.2's | none stated | open; round 23 |
| **PE** | r2ssa | Written-lane result widths; the rest is item **B**'s | item **B** | held: the work is **B**'s; kept as a `tests/equiv` baseline owner; round 23 |
| **P5** | r2ssa | Values as an index: lane carriers read from views; an unresolved weak call is `WriteKind::Import { weak }` with an `UnresolvedWeak` comment; a reloaded bounded index is one value (audit M14; a frame reload a store killed is D739's); `ax` lists call tables | a dynamic ELF whose GOT word names a weak undefined symbol | open; round 23 |
| **F2** | r2ssa | One IR indexed once: F2.1 `FunctionIndex` on `Sealed`; F2.2a byte-granular liveness (F2.2b built); F2.4 builder with incremental def-use; F2.5 machine projection and term arena as indexes; absorbs the frame partition, frame byte array and frame analyses the rebuild plan merged (with **P4**, D14, D647, D513) | one representation of a function at the render peak | open; round 24 |
| **LX** | r2ssa | Linear per function: one `Ram` build, interval index, dense `Import::producers`, `ReachingStorage` once, dense rename and dominator trees, `BlockId` facts, O(1) refusal evidence; LX2: 65 entity-keyed map sites dense; `StackArguments::of` reads `version_at` (D22), no walk of its own | cost at most instructions^1.05 over 300+ instruction functions; peak RSS linear | open; round 24 |
| **MM** | r2ssa | Memory as a linear budget: MM.6 sealed type and `formal_*` maps by `VarId`; MM.4 fixed cost; MM.7 obligation ids; MM.8 interned types; MM.3 seal-only facts; `MachineBuilder` sized from its bound (audit P31) | at most 600 B per operation, then 300 B | open; round 24 |
| **P4** | r2ssa (frame model) | One frame model: `afv` and `pdd` agree on frame offsets (579 of 582; D647 next); DWARF slots refused promotion; the protector behind a trampoline (audit W48); a select of two frame addresses refuses the whole frame (`shape_byte_indexed_buffer`); the promotion predicate as a proof | `frame_agree.py` gated | open; round 20 |
| **P7** | r2ssa; owners per row | Call contracts: the open call-boundary rows and the clauses with no row yet (audit W9 to W12, audit M16, D358; AArch64 `bl g`, printf tails, struct-field and C++ virtual calls), listed in [history](doc/roadmap-history.md) ("FS, Q and P7's clause lists"), each open | no invented or dropped argument in certification's arity check; W7 to W11 repros render a refusal or the true prototype | open; round 22 |
| D12 | r2ssa | One IR, indexed once ([one-ir](doc/adr-one-ir.md)) | item **F2**'s exit | open; round 24 |
| D14 | r2ssa | One frame model ([frame-model](doc/adr-frame-model.md)) | item **P4**'s exit | open; round 20 |
| D16 | r2ssa | One byte relation ([byte-relation](doc/adr-byte-relation.md)) | item **B** | open; round 23 |
| D54 | r2ssa | A cap that keeps a partial result is an error: **K** widens to optimiser rounds, address provenance, the r2rewrite term budget, `COPIES = 8`, the lift's atomic `DEPTH`; the name interner is held per function; `Held` tables get a byte budget | D11's Dylints at deny with a shrinking allowlist | open; round 23 |
| D157 | r2ssa; r2sleigh-lift | `UnsupportedInstruction` prints over ordinary code with no reason (testapp 209, hello_gs 212, pumasim 256): each site names its instruction and why, or decodes | the three counts fall to named reasons | open; round 25 |
| D231 | r2ssa | A result carried across an elided `/GS` call stays a residual: `op_ends_reaching_walk` ends the return walk at any call, so the return boundary and live-out learn the exemption together | `a_call_to_a_proven_check_of_the_load_config_cookie_is_elided` returns `r2sleigh_carrier_u64(7)`; hello_gs 11 elisions hold | open; round 22 |
| D232 | r2ssa | A Microsoft x64 variadic call with five or more arguments passes four (the Win64 target's 3 `ub` records) | those 3 records leave `ub` | open; round 25 |
| D260 | r2ssa | The frame extent apart from the protector call | none set | open; round 20 |
| D325 | r2ssa; r2abi | A float result beside a written and read following lane is one group, from the cited follows row. Open: followers past the first (AAPCS64 q2, q3). gap G19 (gcc's scrub as Undefined) is refused | `a_float_result_beside_a_written_and_read_second_lane_is_no_double` | open; round 22 |
| D342 | r2ssa | `release_undemanded_bytes` keeps a void body's INSERT bases: an empty return-storage list reads every return block unresolved | the pass reads `returns_no_register`; each moved census line read | open; round 22 |
| D344 | r2ssa | The dead-arm select rule's cold cost (S25): 0pack +0.44%, pumasim +0.54% (`edge_fold`, `deadphi`, `obligation`) | both cold cases within 0.3%, output identical | open; round 24 |
| D355 | r2ssa | `DynamicFrame` built for MSVC CRT string helpers. Open: cpp_sample `0x1400026f0` and a wrapper whose arity omits what its tail jump hands on | both render or name each obligation | open part; round 25 |
| D358 | r2ssa | Cold `pdd` of an arm64 float body prints `(void)` (clang 18 -O2 `fadd`, `dmul`) where `aa` prints the prototype: a live D573 difference; `BodyBoundary`'s float section must be stated cold | cold prototypes name s0, s1, w0, d0 or a residual; the case joins `history_gate.py` | built 12340a544, aedd46c93, b879dd322 (round 19): cold prototypes state the float lanes. Since D749 `pdd` renders entry0 at `dcmp` (its walk holds it) and refuses `alone` (no listed body holds it): `history.rs` checks the other four bodies' cold prototypes and `history_gate.py` their history and `alone`'s refusal; `alone`'s prototype is checked through radare2's start (host test `d358s_unlisted_float_bodies_read_as_the_engine_places_them`); `dcmp`'s is checked nowhere until discovery lists it |
| D362 | r2ssa | A frame struct array indexed by a value projects its member (`arr[i].third`). Open: a frame-pointer-based slot certificate | layouts tests | built 508bff4f0; open part; round 20 |
| D371 | r2ssa | An i386 call to a body reading ecx states no ecx read, so `security_cookie::check_calls` takes ecx's last block def; the boundary states a walked callee's register reads and the fallback goes | `gs::an_i386_check_of_the_cookie_in_ecx_is_compiler_inserted` states the read | open; round 25 |
| D372 | r2ssa | A stated call reads RAX whole where it does not state it (`stat`, `ferror`): the recovered half is D413's, the stated fixed half open | D211's 45 leave | open; round 22 |
| D374 | r2ssa | Every dispatch-table read pays a whole convention seal (`read_tables` about 11.0 of 74.7 G on pumasim `aa; pdd @ 0x3b6b20`); a read needing only values pays none | that case falls; every table read identical over D367's sweep | open; round 24 |
| D378 | r2ssa | A callee whose frame address escapes or indexes a frame object it stores through bounds no incoming write (default-deny); D441 (history) recovers some; shapes `main`, `shape_variadic_local`, aarch64 `main` stay (V, I, F; E and O rejected in round 7) | those three records leave their cause | open; round 22 |
| D415 | r2ssa (fixpoint) | `Wto` and `wto_sparse`; `ValueRanges` on the driver. Open: an engine-level test, a fuzz differential, the census on both architectures | `an_irreducible_loops_head_is_its_least_key_whatever_the_numbering` | built f473fc95b; gates open; round 23 |
| D420 | r2ssa | D289 (history) Step B: re-solve only the region of a kept build's second recovery its owners' changed sites reach (typed read set per dynamic phase, seed from differing site views) | per RM-onerec change 8 | open; round 24 |
| D421 | r2ssa (machine context) | A printf format is folded twice (r2engine `formatted_sites`, r2ssa `bind_format_tails`); the literal's one owner is the machine context; D432 adds no third folder | one folder | open; round 22 |
| D422 | r2ssa (certificates) | One frame-object question scanned every access; the index by `ObjectId` is built. Open: `certificates/stack.rs` `accessed_object_storage` per object over every access (3.98x per doubling) | `scaling.py --meter` 2.000 on 5 dimensions, `SCAN_OPEN` empty; `declarable_questions_grow_linearly_with_the_returns`; `the_return_controls_arm_states_the_objects_its_controls_claim` | built 17a7783cf; open part; round 24 |
| D423 | r2ssa | clang x86-64 O1 `branchy.c` `_main` reads `xorps xmm0, xmm0` masked entry bits as a held residual where rd3 spelled `0U`; bisected to 500e93b46, cause unverified | the overwritten bits stated dead at their owner | open; round 22 |
| D432 | r2ssa | A printf format reloaded from a clean frame place is its stored literal (one least fixpoint). Open: aarch64 clang-O0 `main` keeps the slot through E, O, D callees (D378, D414) | aarch64 equal 748 to 749; `a_format_reloaded_from_a_clean_slot_is_its_stored_literal`; `reloaded <= reload_bound` | built efd0ae118; open part; round 22 |
| D433 | r2ssa; r2abi | A counted printf reads only its fixed parameters, counted operands and AL. Unverified: `counted_reads` checks no `Citation`, so an uncited printf-family row may reach it | `a_counted_printf_reads_only_its_placed_registers` | built 59ef32c49; open part; round 22 |
| D436 | r2ssa | `CallReads` is a dense column per machine context. Open, unruled: the demand pass runs twice per body | `a_context_builds_each_call_sites_reads_once` | built ac851af97; open part; round 24 |
| D443 | r2ssa control domains, liveout, optimize; r2dec render | One seal of n compare-and-return arms grows superlinearly (ControlGuard compare, `collect_reaching`, `fuse_compare_chains`); r2dec text quadratic by nested else indentation; every `collect_reaching` walk metered at the code that asked for it, `recover_interface.rs`'s `compute` per return held in `scaling.py` `SCAN_OPEN` at scans 2.192 (`result_register_written`, `written_on_every_return`, each 3.97x), a rise past it failing | `scaling.py` `unproven_returns` linear, the `SCAN_OPEN` entry deleted | open; round 24 |
| D453 | vendored Sleigh; r2sleigh-lift; r2il; r2ssa | A constant states its kind (absolute, image-relative, address-dependent) from Sleigh to SSA so D447 (history) cuts in Slid images; rejected in round 9 (+3 to 13.6% cold); entry: load-time kind within +0.10% | the 5 records equal master | open; round 25 |
| D457 | r2ssa `objects.rs` | Memory SSA asks every held location per access (`memory_locations_may_alias`, 3.98x per doubling); `rmw_round_trips` Ir 2.363 over 2.3, held in `scaling.py` `OPEN` | `rmw_round_trips` within 2.3, the `OPEN` entry deleted | open; round 24 |
| D464 | r2ssa | A variadic body handing a literal format and its own `va_list` to a cited `Tail::VaList` row states the tail count from the literal (pigz `0x404a20`, count 2) | an engine test; 18 DecBench wrappers (143 sites) counted | open; round 22 |
| D468 | r2ssa `LossQuestion`; r2engine merge query | Each Tier A loss point states a typed `LossQuestion { site, kind, candidates }`, merged per callee, printed as `pddj` questions; no hint service and no network call (ruling 2026-11-16) | every Tier A refusal on DecBench has a question (338 indirect sites); D463's `outside` is 0 (3 today); census and goldens unmoved | open, after D466; round 25 |
| D471 | r2ssa; r2engine premises | Frame isolation is a default premise (ruling 2026-11-16), built for indirect calls. Open: D378's kinds E and O need a premise witness in `StackWrites`, `CallReads`, `WritesBound::solve`, `program/writes.rs` | premise tests both ways (`stays_a_load` x3; format reloaded under frame-isolation) | built for indirect calls; open part; round 22 |
| D478 | r2ssa interproc | The interprocedural summary loop (`interproc/mod.rs`, a hand-rolled SCC loop with its own bound) runs on `r2ssa::fixpoint`; a non-converged report refuses | the loop on the driver, its lattice height stated | open; round 23 |
| D479 | r2ssa function build | Natural loops stated once by the build: `natural_loops` `OnceLock` is a private memo; `cache_outside_query_database` is denied only in r2engine | that Dylint at deny in r2ssa with this site gone | open; round 23 |
| D522 | r2ssa; r2types `FunctionCallResultFacts` | A call result register holding members of a declared record states `ResultMember` by byte range (RAX 0-7, RDX 8-15; x0, x1) in a dense `IdMap<ValueId, _>` | `ldiv`'s caller reads quot and rem with no residual (`crates/r2engine/tests/engine/layouts.rs`) | open, with D456; round 22 |
| D543 | r2ssa | An alias premise for a written global code slot: the callee is loaded from a global the program writes, so no statement binds the call (find O2 `0x11730`, sdiff `0x4330`) | the D211 gate's 5 sites leave | open; round 22 |
| D544 | r2abi; r2ssa | A cited libexpat handler binding (C4): the handler an `XML_Set*Handler` call registers is the callee its dispatcher reads (xmlwf O2 `0x3800`, `0x3a70`) | the D211 gate's 4 sites leave | open; round 22 |
| D545 | r2ssa | A pushed slot no call reads: a value pushed for alignment is no argument (grep O2 `0x8150`) | the D211 gate's site leaves | open; round 22 |
| D555 | r2ssa | find O2 `0xeaf0` and O2-noinline `0xf490` hold one `residual << 32` after `fstat`: trace which rax upper-half read keeps it; prove it irreducible or name the removing fact | the D211 gate's 2 entries carry a proof or another row | open; round 22 |
| D660 | r2ssa `recover_interface.rs` (`call_lanes`) | AArch64 v0 is a result lane (`fmov d0, x0; ret` gives an empty `afv`); built 64254c0cd and reverted: 3 of 828 AArch64 equivalence records leave equal; the next owner is untraced | `result_lanes::an_aarch64_float_result_lane_is_read_at_a_return_as_xmm0_is` | open: stopped; round 22 |
| D692 | r2ssa `name.rs` | Interned names are schedule-independent: ids derive from their text in a sharded table, the `u32::MAX` saturation deleted (cold-closure §4); D54's per-function clause stays open | census byte-identical; opposite interning orders on two threads give equal Hash and Ord; 8 threads do not serialise | built r19-d692 (round 19) |
| D693 | r2ssa interface recovery | Arity has one rule: recovery states a skeleton and `settle(skeleton, statements)`, called by recovery itself, decides the arity; every preparation states each walked direct callee's held kept set (cold-closure §1) | inline tests per rule; a `settle` mutant caught; census and DecBench identical except judged moves (OR5) | built 088b1704 (round 19); first-slot-only exactness was unsound, fixed; cold timing regresses until D694 |
| D715 | r2ssa `arity.rs`, `recover_interface.rs` | At a variadic x86-64 call, `AL` bounds the vector registers the callee may read (psABI 3.5.7); `settle`'s may-read set uses it, recovering D694's 108 float floors | `arity.rs` oracle tests; differential judged; a printf call at `al` 0 and 1 | built 4dbc822a (round 19): bounds only cited variadic imports; recovers 2 of 109 float floors |
| D716 | r2engine `native.rs`, `body.rs`; r2sleigh-lift | A preparation reads the lift its walk made, never lifting again: workers hold no Sleigh specification, and each preparation pays no relift (about 20% of it) | W = 64 peak RSS on the D690 cases near W = 1's; bytes identical; instructions at W = 1 fall | built 2a2c0165 (round 19): preparation workers hold no specification; instructions at W = 1 fall 1-3%; AArch64 decoded again until one spec owns it (ruling OR20) |
| D717 | r2engine `program/references.rs` | The reference index reads each body's walked lines on the pool, merged in address order, never relifting (vim 5.9 s serial) | bytes identical; vim cold wall falls | built 2a2c0165 (round 19): graded on `ax` (vim 15.5 -> 8.8 s, 0pack 13.7 -> 5.8 s at W = 64); workers still relift, reuse waits on one specification owner |
| D718 | r2engine `program/resolved.rs`, `fates.rs` | A body the closed world decides is prepared once: the decision is known before its first preparation, or restated without preparing again (0pack `0x58e3d0`: 2.0 s alone plus 2.4 s again); a settled-arity statement over direct calls carries no `Premise::ClosedWorld` (ruling 2026-12-02), which amends cold-closure invariant 5 (adr-cold-closure.md "Invariants"); ClosedWorld stays on caller-side facts | 0pack `0x58e3d0` below its pre-D693 W = 1 time; bytes identical except settled-arity proof lines, which carry no ClosedWorld, each move judged; the ADR's invariant 5 amended in the same change | built 05a117df, 2440bdbaf (round 19): the root is read for its interface (`AloneInterface`) then prepared once; an exact settled arity maps on its alone read's premises, a floor keeps ClosedWorld |
| D719 | r2sleigh-lift, `vendor/libsla-sys` | One immutable Sleigh specification per profile is shared by every thread; a thread holds only its decoder context, so decoding workers load nothing (RSS at W = 64: 0pack 0.98 GB, pumasim 1.06 GB against 0.28 and 0.36 at W = 1) | W = 64 peak RSS within 1.3 times W = 1 on the D690 cases; bytes and counts identical at every W | built afb80220 (round 19): one specification per profile shared by every thread; RSS at W = 64 about halved (vim 0.8 → 0.48 GB, pumasim 1.07 → 0.44 GB); the 1.3× gate holds on pumasim only: the excess at W = 64 is live preparations, not allocator retention (cc177415f), D759's |
| D720 | r2abi gettext rows; r2ssa format dataflow | A printf-family format that is the untouched result of `gettext`, `dgettext` or `dcgettext` on a literal msgid takes msgid's directives (`ngettext`: msgid_plural's), under the premise that catalogs are format-checked (`msgfmt --check-format`), named on the proof line (ruling 2026-12-02; doc/drafts/information-recovery.md V1) | bash `builtin_error` callers' tails exact; the premise on each proof line; equivalence | open; round 20 |
| D721 | r2engine `CallBoundary` (`fates.rs:87`: existence, its premise per variant); r2ssa (the fill at returns; values: `IntSExt` keeps its operand's range); r2types `function_facts/returns.rs` (width, `O(returns)`) | A result's C width is decided from the callee: the least k at which every return's value lies in the unsigned (zero fill) or signed (sign fill) range, full-width words included; a signed type never over a zero fill; existence from any reading call, the float lane's too (today `Read(Float)` is refused where readers disagree on width, fates.rs:1363-1368, so its existence waits on width) (ruling 2026-12-02, full R3; draft R1, R3); k is read from `ValueRanges`, so `IntSExt` keeps its operand's range first (a sign extension goes to top today), before any D722 build; deletes `every_read`, `bounded`, `reads_known` (fates.rs:997-1063), `widest` and the three width causes (`WidthUnbounded`, `WidthBetween`, `PointerWide`, returns.rs:418-427); restates D610's result half; seed: the R3 probe `.claude/worktrees/agent-a859ad6f8072f0297` (D733) | A/B: bash's 615 `WidthUnbounded` results to at most 10 undecided widths; an equivalence fixture with a width-unbounded result; every reader exact; `Read` names the ub-free source premise on its proof line and carries no ClosedWorld, `Unread` carries ClosedWorld (ruling 2026-12-02) | open; round 20 |
| D722 | r2ssa values | One value domain: wrapped signed and unsigned intervals × known bits × stride, reduced, with sound transfer functions (tristate add/sub optimal, CGO'22) and widening with guard thresholds | signed-index jump tables on a witness re-chosen at the round's entry (vim `0x7ab78` is D739's: a reload a store killed, `reload.rs:103-107`, not a domain site); masks keep alignment; `and rsp, -16` frames; equivalence | open; round 23 |
| D723 | r2engine `Escapes`, r2image | The closed world is decided per function: superset decoding of uncovered bytes refuses only the entries they name, D598 only a pad's callees, loader writes to undefined symbols name no function (draft CW-local, P_K on the proof line, ruling OR25); preconditions: container metadata is no stored pointer (D740), D705's noreturn filler, D739's jump tables (they hold most of U) and P_K; seed: the CW-local probe `.claude/worktrees/agent-ae49a4758b2905f34` (D733) | A/B: 4–26% of `pddj` move, labels only; no image-wide refusal from one byte | open; round 25, after D740, D705 and D739 |
| D724 | r2dec `ProofClauses`; `pddj`; `scripts/census.py` | The interface verdict is typed data: arity, floor causes, result state and the cause each unassigned read is owed to (from its SSA definition) print from one value on the proof line and in `pddj`; census and gates read the fields, never the prose (census.py:235, :749); the `pddj` records D640's ratchet and D703's counters read (rebuild plan 3.2) | `pddj` and the proof line agree on every census function; census.py parses no proof prose (the text diff stays; a typed column triages moves, never blesses them); a falling-only counter (D703's file) of never-assigned reads owed to a certified-elided definition (`ElisionReason::DeadStackBase`, `certified.rs:316`), 0 at D725; every never-assigned class of the survey named by an owed cause, its 4 unrendered `va_list` overflow-area copies (r2dec) and 43 flag and parity chain reads included, each then a row or a judged residual; the survey's never-assigned classes sum to its count (911 − 534 = 377 against the reported 354 and the classes' 353, reconciled) | open; round 20, first |
| D725 | r2ssa machine terms | Terms wider than 64 bits: `MAX_LITERAL_BITS = 64` (machine/mod.rs:570) caps a term's width, so a 128-bit frame load reads an address the certificate elided (rust_full `0x8a20`); takes D671's 128-bit half | `movups xmm0, [rbp-0x30]` spells `frame + k`; the 59 never-assigned 128-bit loads of the survey go to 0, and with them D724's certified-elided counter | open; round 20 |
| D726 | r2ssa demand (`function/mod.rs`, `semantic/mod.rs`); r2engine `discovery.rs` (`composed`) | Byte demand per exit and one noreturn owner: an unnamed exit demands only the bytes live into it (today one releases no Insert base for the whole body, function/mod.rs:1074), and r2ssa reads discovery's noreturn fact (pigz `fail`, rust_full `__rdl_oom`); a body `composed` (`crates/r2engine/src/discovery.rs:645`) leaves returning states its typed reason (the survey's 11 reads after an uncomposed noreturn) | lane reads at rust_full `0xd6b0` go to 0; the survey's 11 reads after an uncomposed noreturn go to 0 or each prints its typed reason; the class's share of the survey's ~25 lane merges measured first, and a remainder the exit does not explain (the bits above a fully rewritten lane are dead, r2ssa lanes) gets its own row | open; round 22 |
| D727 | r2ssa format fact; r2abi `format_arg` rows; r2source `contracts.rs` (the gettext `FAMILY`, :3054-3060) | One format fact per call site, read by both arity and rendering (today arity takes formats only from resolved constants, recover_interface.rs:2940); the gettext family is a cited `format_arg` row, not a name table (contracts.rs:3054); `ngettext` reads msgid_plural: today r2source's table (contracts.rs:3058) reads the `ngettext` family's msgid, so a singular with fewer directives drops `n`; that fix lands first, ahead of the plan's listed order (format fact, ngettext fix, D720), since it is a live defect needing no new fact | bash `0x3ef97`'s tail settles; D720's premise named | open; round 20, with D720 |
| D728 | r2ssa `function/caller_stack_slots.rs` | A stack parameter's read whose memory version is live on entry reads `argN`, though the body also writes the slot (one store voids every read today, :32-38, :68); a narrower read is a lane (D647) | the survey's 24 written stack formals read their parameter; equivalence | open; round 20 |
| D729 | CI `ci.yml`, `scripts/ci_plan.py`; tests/equiv baselines | Equivalence grades round items: a PR whose base is a round branch runs both ratchets, and the ratchets are green on round-19 so a new `differs` turns them red. Correction: equivalence did run on #430 (`full-ci`) and named D694's 11 `differs` (run 46736751426), but the ratchet was already red since D693's merge (`shapes.c` gcc-O0 `main`), round items merged locally without their own PRs, and nobody read #430's checks | both ratchets green on round-19; a new `differs` fails them; #430's checks read at every push | built r19-d729 and r19-ci-judged (round 19): both ratchets green on round-19, the aarch64 `review.c` `main` judgment merged |
| D730 | r2ssa `arity.rs` tests; D45 | A1 containment: may(f) holds every entry slot with a raw SSA use, no exemption (a variadic save area's `SlotUse::SaveArea` is in may_read), checked apart from `settle` except what the check shares with recovery (the byte closure, edge folds, `frame_reach` and the frame objects, adr-cold-closure.md "D730 as built"); an engine test over `shapes.c`'s mutual recursion (fails on cb3b5243) and a mutation target | the test and the mutant | built 3938ac24 (round 19): A1 checked on every settled row and recovered body, hand-ons included; 0 violations on the census corpus and the equivalence builds; not witnessed: the argument area a call is handed (`stack_feeds`); hand-backs under OR22 (adr-cold-closure.md "D730 as built", "OR22 as built") |
| D731 | r2ssa `frame_reach/walk.rs`, `address.rs` | Two latent unsound rules: `non_negative` (`semantic/frame_reach/walk.rs`) keeps non-negativity through `<<` and `*` (`zext32(x) << 32` sets bit 63); spill slots survive overlapping stores and calls (`address.rs`) | a red test per rule; equivalence | built 96a874f8 (round 19): both rules sound, each with a red test; equivalence identical record for record; three judged census moves on argv, restored by D738 (adr-frame-model.md "D731 and D755 as built") |
| D732 | r2abi; `scripts/gen_abi_rows.py` | r2abi rows are generated from pinned headers (`clang -Xclang -ast-dump=json` per header and feature mode: prototype, include, `cite=file:line@tag`, noreturn, `format`, `format_arg`); a cited overlay holds only what no header states; bash's 24 missing glibc rows come first under D242, then the generator regenerates them (with D667); readline 7.0's rows are hand-cited under D701 first, then generated; deletes hand transcription (~730 rows), prose citations, most of `crates/r2abi/data/void-rows.txt` and the `-aux-info` reader in `scripts/audit_abi_rows.py` | generated rows equal the committed rows against a sysroot pinned in CI; the deleted paths gone; census judged | open; round 20, after D242's 24 rows |
| D734 | r2ssa `recover_interface.rs`; r2engine `program/resolved.rs` | Arity is observed free of the result decision: a body's own `pdd` states the arity its callers and `Resolved` state (6 against 7 before it, pumasim `QWidget::repaint`'s `xmm0`, adr-cold-closure.md "D734 as built"); the observation and its property test land before D718, and the restatement to the row is deleted after D718 (OR21, ruled 2026-12-02) | a property test over every closed answer: the body's own `pdd` arity equals its row; the restatement deleted and its count gone from `stats_baseline.txt`; `arity_unwitnessed` 0; census judged | built 7e6bb13af, 078586861 (round 19): arity observed free of the result decision, every result lane rooted whatever the decision; the restatement to the row deleted, every closed answer witnessed; baselines blessed (4d54510a0) |
| D736 | r2ssa `arity.rs`; r2engine `program/writes.rs` (measurements) | Floors from arity's own rules are measured before any rule changes (lines at the survey commit 00cf00fc; at HEAD `:374`, `:642`, `:740-746`): the `stacked` blank register's may-read (`arity.rs:366`, likely the larger share), area floors (the `listed` gate, `:660`), and whether the `kept` disjunct of the `MayRead::Any` arm (`return kept \|\| …`, `:717`), rather than a real feed, carries bash `fcn.0003c420`'s `jmp rdx` reach of 303 floors; also what HACK-2's one-shot `cycle_seed` check for a cyclic write component (`program/writes.rs:128`) loses | a committed table per cause with its reach; then a row per rule that pays; if real feeds carry the 303, the backlog's function-pointer flow is the follow-up | open; round 20, step 0 |
| D737 | doc/adr-next-pass.md | May-read and may-kill are distributive gen/kill (IFDS, `O(E·D)`), and must-preserve distributive but not separable (`O(Call·D³ + h·E·D²)`); line 127's claim that these facts are not distributive is corrected, the citations from the survey (section 5.4) | review | open; round 20 |
| D738 | r2ssa frame walk (memory SSA over unpromoted slots); `address.rs` reads it | A reload of a frame slot left in memory reads the store that reaches it: D731 made `address.rs` (a `StaticPrefix` phase that reads no callee statement, D289) kill every spill slot at any call or user operation, so a slot left in memory (mixed widths, overlap, a save, a dynamic frame) loses its parameter's expression across a call (adr-memory-places.md, "Spill slots (D731)"); which store reaches the reload, under the call's stated write area, is the frame walk's or a memory SSA's | the three goldens d0913c5f moved read their parameter again (`manual_limits_O0` `_main` and `rv_O0g_stripped` `fcn_1549` restore `r2sleigh_word_u64* arg1`, `rv_O0g` its scaled index); a reload across a call whose write area may overlap the slot keeps no fact (a red test); equivalence | open; round 20, with **P4** |
| D739 | r2ssa `reload.rs` (held places), jump-table bound; r2engine dispatch reads | Bounded relative jump tables with a sign-extended index (`movsxd; add; jmp rax`) are read: at vim `0x7ab78` the index is a reload a store killed, since `store` (`reload.rs:103-107`) clears every held place on a store that is not an exact frame slot (adr-frame-model.md, "Reloads"), so a store clears only the held places it may overlap. Survey fix 4: these tables hold 94–99% of the uncovered bytes in vim, ls-focal and pumasim, the U D723 decides over. The rebuild plan's "jump tables through D656/D657" lands here (those rows are `.bss` cells); round 21's D514, D550, D576, D637 and D704 own other causes (rust's table, AArch64 register bases and W-to-X bounds, discovery without FDEs, a base through a reused slot) | the survey's uncovered table arms (vim 34, ls-focal 4, pumasim 48; information-recovery 1.4) walk or each refuses by name; vim `0x7ab78` reads its table; `diff_r2` `afb` judged; equivalence | open; round 23, after D722 |
| D697 | r2ssa `call_reads.rs`; r2engine `fates.rs` | A call's reads have a lift-grade ceiling, a `CallReads` Negative under `Premise::ClosedWorld` read through `may_read(slot)` (cold-closure §7) | gain above cost; 0 containment violations | rejected by D691 for the cold-closure item (saves no wall time at W = 64); measured again with D611; round 24 |
| D704 | r2ssa `values.rs` (jump-table bound) | An AArch64 W-register bound carries to its X-register index (libarm64.so `0x77f8` to x9), and 16-bit `adr` tables are read | libarm64.so `afl` gains the functions those tables reach; `diff_r2` judged | open; round 21 |
| D709 | r2ssa; r2engine | The limits D54 does not name keep no partial result: `edge_fold` FUEL 64, `security_cookie` BUDGET 64, `tails` TAIL_LIMIT 4 and each other a census finds are deleted by a lattice-height argument or become typed refusals | `structure-report` counts const budgets down to an allowlist; each refusal has a test | open; round 23 |
| D760 | r2ssa `recover_interface.rs` (`observed_in_slot`) | A wide VFP access is a read of every slot it covers: `observed_in_slot` credits a wide read (`__gnu_Unwind_Save_VFP_D`'s `vstmia r0, {d0-d15}`) to its low lane only, so s1..s3 of each q register state `unread`, an A1 failure (22 rows in 8 binaries of the `contain` corpus, adr-cold-closure.md "A1 over radare2's ELF corpus"); making each covered slot a read renders a double as two floats, so it waits on OR30 | `census.py contain` over the corpus: no VFP `registers:` row; a red engine test (`vstmia` of d0 reads s0 and s1) | built; OR30 ruled: an entry read keeps its byte in its root, and recovery and A1's witness credit a slot by one placement (`machine_context::slot_bytes_read`, the register geometry); a float read wider than its slot is one parameter over the run it covers, placed by r2abi's cited `ConventionRow::floats_backfill` (AAPCS32 6.5 C.1, C.2; no other row); `census.py contain` over radare2's ELF directory (327 binaries, against r19c-d762): A1 panics 26 to 0, misses 28 to 0; libmagic.so `0x7f08` states r0 and d0..d7 as doubles, libarm.so `0x2d8f0` reads d5..d7 and neither s8 nor s9; census byte-identical; two red engine tests; round 19c |
| D761 | r2ssa `semantic/certificates/stack.rs` (`accessed_object_extent`) | A frame object's extent is bounded by the frame: `accessed_object_extent` takes an index bounded only by its 32-bit type as proven, so lab1B `0x80489b7`'s `stack_m33` is `u32::MAX` bytes (`struct r2sleigh_bits_4294967288`, release too) and `program/info.rs` overflows in debug (5 binaries of the `contain` corpus) | `census.py contain` over the corpus: no frame-extent panic; lab1B `afv` states no 4 GiB object; a red test | built; `census.py contain` over the 175 ELFs radare2 opens: frame-extent panics 5 to 0 (glibc-2.34 libc, lab1B, libc-2.32, thumb-movpcadd, thumb-movpcadd2), rows and the 20 A1 panics unchanged; lab1B `0x80489b7` `afv` states `struct r2sleigh_bits_232 stack_m33` (to the saved ebp at entry.sp-4); census byte-identical; red engine test; round 19c; residual (r19c-d760): `displaced_parent` read a 32-bit displacement unsigned (go_stripped `0x080afdb0`'s `ebp-0x30` 4 GiB past the saved ebp), now signed at its width, and an exact access ending past the frame ceiling sizes no object; over radare2's ELF directory frame-extent panics 1 to 0; red engine test |
| D762 | r2abi `ConventionRow::spill_adjoins_stack`, r2ssa `semantic/frame_reach.rs` (`escaped_incoming`) | An escape into the incoming argument area keeps `ArgumentAreaEscapes`: `escaped_incoming` counts offsets at or above 0 only, so libmagic.so's six `_JNIEnv::Call*Method` forwarders (0x6074, 0x60a4, 0x60c0, 0x60ea, 0x695e, 0x697c; 0x8794 is `__cxa_end_catch`, which escapes nothing), whose `va_list` at entry.sp-4 walks through the `r2`/`r3` spill into the incoming area, lose the floor since D755 | the six forwarders floor with `ArgumentAreaEscapes` again; a red engine test | built; the row's cited contiguity (AAPCS32 8.1.4, 6.5 A.3 and C.5; RISC-V psABI "va_list, va_start, and va_arg"; ruling 2026-12-10) extends a run through the last argument register's spill at entry.sp minus its width to offset 0; the six forwarders state `incoming {0}` (no other libmagic function moves); `aa; afi` over 326 openable radare2 test ELFs (114083 functions): 6 move, all RISC-V variadic spills (ip-riscv `color_fprintf` and fcn.00048ed4, rv64 ls fcn.00010faa) or their callers handing them every register (ip-riscv `print_color_hex`, `print_color_0xhex`, nano fcn.00020508), exact 8 (1) to at least 8 (1), each judged right; no AArch64, x86-64 or ARM32 line moves; `contain` identical but 12 more vacuous rows (63058 to 63070; 28 uncontained and 27 standing arity.rs:98 panics at base and head alike); census byte-identical (41 binaries, 698 functions); round 19c |
| D764 | r2ssa `recover_interface.rs` | Recovery's context is typed: the existing `Returns` and `Around` replace tuple parameters (`joined_with_direct_returns`, `direct_returns_beside_void_tails`, `arity_skeleton`, `passed_vectors`); `recover_interface_inner` (about 1,070 lines, nesting 9) splits into the tail-result decision, the lane choice and its closures as methods of a `Recovery<'a>` | `structure-report.sh` counts fall, with a new counter of destructured tuple parameters (each binding one argument) blessed; census byte-identical | built; `tuple_params` (new, `scripts/tuple_params.py`) 313 to 304, `too_many_lines` 236 to 235, `cognitive_complexity` 18 to 17, `excessive_nesting` 424 to 423, `long_comments` 2,266 to 2,262, blessed; census byte-identical over 698 repository and 8,844 radare2 functions; round 19c |
| D766 | r2ssa `arity.rs` (`RawReads::of`, `read_through_stores`); `tools/dylints` `is_function_entity` | `ObjectId` and `CallSiteId` are function entities to `ENTITY_KEYED_MAP` (D11), the maps already keyed by them allowed by name as **LX** debt; `arity.rs`'s `stores` and `drawn` become `IdVec` and `IdSet` over `facts.objects` | the lint fires on a new `ObjectId`-keyed map; Dylint warnings at baseline | built; the UI test's new `ObjectId`- and `CallSiteId`-keyed fields and set fire; 86 standing sites (r2ssa 68, r2types 17, r2rewrite 1) allowed as LX2 debt on 56 items; Dylint warnings 5, the baseline; `census.py contain` identical over 2,048 functions; round 19c |

r2source
--------

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| **C** | r2source | Provenance ([provenance](doc/adr-provenance.md)): C1 r2dec reads the grade; C2 convention, locals and syscalls as facts, JSON with confidence; C3 r2types on `Basis`; C4's Dylint | none stated | open; round 22 |
| D4 | r2source | Provenance on every fact, as `Fact<T>` | item **C** | open; round 22 |
| D261 | r2source | One parameter-type table keyed by `SlotId`, bases Declared and DebugInfo. Open: its `Option` | `a_slot_is_numbered_in_convention_order_whatever_the_formal_order` | open; round 20 |
| D425 | r2source (minting r2ssa) | `SourceCallSiteInterface::new(.., complete: bool, ..)` lets any crate state completeness, and `CallReads::exact` mints arity from it: completeness carries no witness | completeness minted only by r2ssa recovery from an exact arity or a cited declaration | open; round 22 |

r2types
-------

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| **T** | r2types | Types as one monotone system: one parameter declaration for `afv`, `afi`, `pdd`; caller declaration equals callee definition (audit W46); unproven return marked (W47); widths from reads (W49), W50; `named_blocks()` copies and name-keyed def maps deleted; dense `FunctionTypeFacts` before LX2; the solver's types interned densely and a counter per `Bottom` cause (`Element` is D649's) | one declaration per function across verbs; source-gold soundness each run | open; round 20 |
| **P9** | r2types | Types over the graph ([aggregates](doc/adr-aggregates.md)): declared aggregates' members, callers' declarations of inferred structure, arrays of structs, recursive and polymorphic types, a conditional reach pass on `fixpoint::sparse` | a struct pointer renders as its struct or refuses with the reason | open; round 23 |
| D25 | r2types | Types are one monotone system: union-find, one meet per class, incremental | item **T**'s exit | open; round 23 |
| D52 | r2types | Types and structure are the first measured quality gap on DecBench; union levers D65, D66, D67 | D47's improved and worse columns | open; round 23 |
| D71 | r2types | A value flowing into a declared pointer parameter, or defined by a declared pointer return, has that pointer type at `Basis::Declared` unless other evidence refuses. A2 is D262's (history); A3 stays with **T** | typed-values engine tests | open; round 20 |
| D73 | r2types | A declared width is never narrower than a lane the body moved whole (`rotl` prints `uint8_t arg1`); W50 deferred | engine tests per width | held: conditional; backlog |
| D74 | r2types | `certified_parameter_pointers` is a second owner of what `gather_memory_widths` asserts: fold into D71's meet or leave to **P9** (HACK-8) | one owner | held: conditional; round 23 |
| D156 | r2types | Signedness reaches locals' declarations: 0 of 286 int locals typed signed (hand audit 3.6); the parameter half is D265's (history) | DWARF-graded signedness count on bzip2 -O0, gzip -O2 rises; equivalence | open (with **T**); round 20, after D700; locals at their r2types type wait on OR23 |
| D206 | r2types | A write whose only reader is the return as Value evidence (Ghidra `onlyOpUse`): ruled, pending the maintainer | negative engine test: h never declared with a value from its body alone | held: maintainer; backlog |
| D350 | r2types (states it upstream); r2dec (`decide_prototypes` to delete) | One declaration per callee (gap G21): the join is built. Open: r2types states the declaration upstream, keyed by callee in the query database with its result width from D721 (each site copies it today: 64 DeclarationDisagrees gaps in the survey), and r2dec's `decide_prototypes` is deleted; round 18 recount 440 of 6,319 pairs differ, 11 callees declared two ways, 30 disagree | `decide_prototypes` deleted; `extern_agree.py` callees declared two ways 0 | open; round 20 |
| D480 | r2types | Arity authority comes from the signature's basis (Declared or Inferred), not `argN` spelling; `FunctionParamSpec.name` is an `Option` | `a_declared_signature_with_unnamed_parameters_keeps_its_arity`; an engine test red on the parent | built 1cbc03fea; engine gate open; round 22 |
| D610 | r2types `function_facts/returns.rs`; r2ssa `LaneFate::Read`; r2engine `every_read` | A closed answer states no type wider or less pointer-like than its evidence (results and parameters built 1fb4bdb89). Open: the tail, clones `main` p1. The baseline is not re-recorded: the facts are wrong. Its result width is restated by D721 (ruling 2026-12-02, full R3); this row keeps parameters and the tail | source-gold hashes green against `source_gold_baseline.json`; shapes silent set at most #416's | built in part; open part; round 20 |

r2rewrite
---------

No row names r2rewrite as its owner. Its rule proofs run as Kani harnesses in `scripts/quality-gate.sh`.

r2engine
--------

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| **Q** | r2engine | One query database: a no-op write re-runs nothing (audit P8), and the clauses of audit P7, P9, P11, P15 to P17, a per-function interner and the reference index from the survey, listed in [history](doc/roadmap-history.md) ("FS, Q and P7's clause lists"), each open; `afb`/`agf` from `Walked` (audit P10) is D55's | the first `axt` within 2x `afl`; a no-op write recomputes nothing | open; round 24 |
| **FS** | r2engine | One owner for function starts and bodies (audit W4, W6, W29, W30, W40 to W42, W45, M12, audit D1, D2, D6): its clauses, from `LC_FUNCTION_STARTS` before seeding to fragment frames, listed in [history](doc/roadmap-history.md) ("FS, Q and P7's clause lists"), each open | the sweep (**W**) and `diff_r2.py` clean on function sets; `afl`, `afb`, `afi`, `axt` agree on every corpus function | open; round 21 |
| **RF** | r2engine (r2ssa stack balance) | Refusals are records: stack balance at every `ret` (audit W43, 65 of 866), `afi` sealing and `agf` walk refusals as records, the sealing reason typed in `pddj`; D157 | no verb exits 1 on an analysis refusal; `pddj` emits JSON for every function | open; round 21 |
| **SM** | r2engine | Summaries: a body resolved alone, then with its owners, sealed once (pumasim `0x23fdf0` 28 of 36 resolve again); one AArch64 preparation with literal addresses folded before recovery (64 of 281 gzdoom resolutions are a second); the summary-grade r2types run; indirect arity from tables; compact rows that spell at display (bash's margin 0.05 G). Its clause "arity on a cold `pdd` (conditional on **LP**)" is D694's since the 2026-11-30 re-plan | a sweep prepares each body once; callee reads under 10% of sort `0x3f50` `pdd` | open; round 24 |
| D13 | r2engine | One query database ([query-database](doc/adr-query-database.md)) | item **Q**'s exit | open; round 24 |
| D23 | r2engine | Restated (ruling 2026-11-30, OR1): no request repeats a preparation to learn an arity; each body is prepared at most once alone and once resolved per session; lift- and skeleton-grade compositions are paid once per session | D690's cold cases | open; round 19 |
| D29 | r2engine | Every refusal is a record: a typed reason verbs print and `pddj` carries, exit status 0 | item **RF**'s exit | open; round 21 |
| D49 | r2engine | Every refusal and residual cause has a catalog row (symptom, closing fact, owner) feeding `?` help | a test fails on a cause with no row | open; round 21 |
| D50 | r2engine | Batch decompilation is a deterministic pool (longest first, callee-first condensation, per-function budget, positional merge) | one worker and eight give byte-identical output | held: after the cost path; round 24 |
| D53 | r2engine; r2image | Discovery never returns a silent empty list: an unseeded mapped executable range is a D29 refusal; r2image states a Cortex-M vector table as entries (libflutterapp 0 against 6,889) | `afl` prints the refusal | open; round 25 |
| D55 | r2engine | The listing answers from the walked body (`pdf`, `afb`, `afi` 4 to 5 times slower than radare2): `afb` and `agf` state every walked block, a block the analysis proves dead is a note, not a removal (OR7); `ax` and gzdoom enter `TIMED` | the bench's RSS and decompile-all columns; `afb` asks no analysis | built r19-d55 (round 19); ARM32 cold `afb` still pays the survey through `Modes` (audit P11, **Q**) |
| D65 | r2engine stub | A function is an import's stub only where the program says its address is one and its body is only the transfer. Open: `import_stub` keeps the body proof as a second half | engine stub tests | open; round 25 |
| D83 | r2engine | `pddj` states the prototype typed, so `scripts/c_types.py`'s declarator reader goes | `test_differential_truth.py` reads the typed prototype | open; round 20 |
| D285 | r2engine | 12 DecBench images refuse on "code no body holds": (1) dispatch rounds built in Ge; (2) and (3) open (gap G8) | the refused-image count at the exit bar | open; round 25 |
| D310 | r2engine | The result side of the call boundary has one design ([result-side](doc/adr-result-side.md)), slices S15 to S31b. Open: its cost gate, pumasim `0x3b6b20` `aa; pdd` at or below 64.38 G (gap G9) | `void_soundness.py` 0 false voids, `scratch_void.py` exit 0, both equivalence ratchets | open; round 24 |
| D354 | r2engine | `SiteFates` relifts after a callee ask (the lazy variant: 375 walks). Open: 30 of its 50 relifts cross roots (D424) | walks at or under 344 (gap G9) | built d6688a6fe; gate open on D424; round 24 |
| D367 | r2engine | Dispatch rounds cost 8.6% of pumasim `aa; pdd @ 0x3b6b20`; Stage A built; 1.74 G open; next lever D374 | within 2% of 70.75 G; `a_later_round_in_a_loop_copies_its_region_once` | open; round 24 |
| D375 | r2engine | libc-2.32.so `0x160ad4`: round 1's table at `0x160bc7` sends an arm to `0x16e6bc` inside a decoded block, so capture refuses the body | the body captures, or the table refuses with its cause | open; round 25 |
| D376 | r2engine | A walked callee states its reads and incoming stack writes to every caller build (`state_asked`, `callee_statement`; writes from D441 (history) under `aa`). Open: cold builds ask nothing | `a_spilled_format_reloaded_in_another_block_reads_no_vector_register` | built in part dc96ad6a8; open part; round 24 |
| D413 | r2engine | Summary lift grade: `reads` and `kept` a greatest fixpoint, `KeptAcross` deleted. Open: C2 (a walked lane read composed through calls; rejected in round 9 at bash `aa` +5.36%) and `reads` as a least fixpoint | `a_read_past_a_recursive_callee_that_keeps_the_lane_is_the_earlier_calls_read` | built b5cbc65db; open part; round 24 |
| D414 | r2engine | Summary build grade (`writes`, `reach`, `tail`), one grade for cold and `aa`, would delete `state_asked`, `Stated.asks` and the two-round rule; measured 2,073 bodies, about +29 G cold | cold closure within D23's 2% | held: no-go on D23; re-grading is ruling OR9; round 24 |
| D418 | r2engine | Statement firewall: structural equality of `CalleeReads`, `Resolved`, `Summarised`; `revision_identity` leaves `SourceFunctionInterface`; one frame per owner. After D413 and the build key; V6 needs it | none set | deferred (foundation ruling 5); round 24 pending ruling OR18 |
| D419 | r2engine | `later_tables` decodes G(empty) again after `DispatchTables`; continuing round 1 needs a `Newest` or merged query, which the no-cache rule leaves open | G(empty) decoded once per body | open; round 24 |
| D424 | r2engine | Cross-root relifts: a deep read under one `ComponentForwarding` root lifts a body a later root's `DirectSites` asks (30 of D354's 50) | walks at or under 344 | open: ruling OR10; round 24 |
| D440 | r2engine (result lanes); r2dec tail return reader | Where `ClosedWorld` holds, every way in is joined and an integer lane Dead at every site. Open: callers of an undecided callee read weaker parameter types (`closed_alone`); 4 guard mutants run by hand only | `a_result_whose_integer_lane_every_call_overwrites_reads_no_bits_above_a_narrow_callee` | built 6eed238f3; open part; round 22 |
| D444 | r2engine (`EveryWayIn`) | `EveryWayIn` is one query keyed by callee and lane. Open: the all-lane ask waits on forwarders of lanes the callee holds no result in (x87); no test pins a per-lane Unread; a forwarding cycle reads `EveryWayIn` false (fates.rs:1079): the join is a greatest fixpoint on `r2ssa::fixpoint` | `an_integer_lane_dead_at_a_caller_whose_own_way_in_is_open_reads_no_residual`; a forwarding-cycle engine test whose every way in is known reads `EveryWayIn` true (red today) | built 38d9d9b43; open part; round 22 |
| D446 | r2engine `Effects.indirect`; r2ssa `CallUse` | An indirect call may read every result byte (psABI 3.2). Open: one owner of the indirect-call read across r2engine `Effects` and r2ssa `CallUse` | `a_result_left_to_an_indirect_call_keeps_the_bits_above_a_narrow_callee` | built 6e338e8f0; open part; round 22 |
| D454 | r2engine survey walk (`HandingStubs`, `Handles`) | The body walk reads handed constants where the survey seals each body reaching a handing stub; built byte-equal but bash `aa; pdd` -0.12%, under its 0.3% gate. Candidate: read back from a handing call only | D449's (history) two `cost_causes.txt` lines deleted | open: stopped; round 24 |
| D455 | r2engine native (`resolve`, `finish`, `CalleeReads`) | A callee's read is its decided seal (C5's entry): `0x4330` site `0x4400` states Register in the render seal and Unproven in seal `0xa840` reads | gzip `0xa640`, `0xa840`, `0xadb0` | open; round 24 |
| D503 | r2engine native `declared_return`; r2ssa `stack_bound` | A Go routine the runtime model says resumes its caller comes back (`Comes` under Go and `GoRuntime`); stopped round 13: go-cdetect `pdd` moves on 1,370 of 1,841, each D503's own fact | D490's morestack `afb` class moves to equal; go-cdetect `pdd` byte-identical | open: stopped at round 13; round 25 |
| D504 | r2engine body walk; r2abi `LoaderWrite` | An instruction whose relocated field states symbol plus addend ends no walk where only its value is unstated (test.ko `init_module`); waits on D453 | D490's test.ko `afb` class moves to equal | open; round 25 |
| D507 | r2engine `program/info.rs` `Argument`; r2s `function.rs` | `afv` spells a stack formal at its entry offset: `Argument` carries only a register lane, so `FormalHome::Frame` formals print no place (12 facts) | D490's "above formals=" class moves to equal and leaves `diff_r2_judged.toml` | open; round 20 |
| D508 | r2engine `program/info.rs`; r2ssa return boundaries | A callee-saved register's save slot is no local: `push rbp` and x30 saves list as locals (34 facts); the save is r2ssa's preserved-register boundary fact | D490's push-save class moves to equal; the save-slot class stays deliberate | open; round 20 |
| D509 | r2engine `program/info.rs` | An unknown frame prints a refusal, not an empty list (D29): ls `main` lists 2 args where `pdd` refuses (11 facts) | D490's empty-frame class leaves the table: `afv` prints `refused:` there | open; round 21 |
| D510 | r2ssa frame model; r2engine `program/info.rs` | A caller-frame slot a function reads or takes the address of beyond its formals is stated (`_dl_runtime_resolve_xsave`, the va_list overflow area; 22 facts) | D490's caller-frame class moves to equal | open; round 20 |
| D511 | r2abi syscall rows; r2ssa boundaries | An entry register that flows only into a syscall is a formal (libc `__fxstatat`, `__lxstat`); no syscall row states the registers it reads (6 facts) | D490's syscall-formal class moves to equal | open; round 22 |
| D512 | r2ssa `boundaries.parameters`; r2types arity | An entry register an instruction reads is a formal (`CString::_new`, libstdc++ this-only); `.cold` parts state written registers (13 facts). First: does a DWARF subprogram without formals decide arity | D490's missed-formal class moves to equal | open; round 22 |
| D513 | r2ssa frame objects; r2engine `program/info.rs` | An address-taken frame region is an object (bashbot `lea rbp-0x1010`, a 4,096-byte buffer); `afv` states nothing there | D490's address-taken class moves to equal | open; round 20 |
| D514 | r2engine body walk; r2ssa jump-table bound | The walk follows rust's 23-case table: `core::fmt::write` ends at `jmp rdx` with no edge, 9 arms unreached | D490's switch-arm `afl` class moves to equal | open; round 21 |
| D531 | r2engine discovery | Open question: `Never::unreached()` is a bound yet ends a caller's block; radare2 ends at the call in 58% of the census, runs past in 31% (mostly Go) | the census; ruling OR14 | open: ruling; round 25 |
| D550 | r2engine dispatch tables; r2ssa jump-table bound | An AArch64 relative jump table whose base a register (x24) holds across a dispatcher loop is read (libarm64.so `Java_o__003dc_e`: 132 of 1,176 bytes walked) | D490's libarm64.so `axt 0xaeb4` and `afb`/`afv` classes leave the toml | open; round 21 |
| D566 | r2engine frame answer; r2s spells | `pdf` header in radare2's grammar (built in part). Open: the `.` width line; `afb`, `agf` and `VV` pay for a header read they discard | golden headers; `crates/r2s/tests/display.rs` header equals `afi` | built in part; open part; round 21 |
| D576 | r2engine discovery; r2ssa jump-table bound | Discovery without FDEs (built in part). Open: a table base through a stack slot (D637) | `diff_r2` `afl` radare2-only falls on the sweep; no invented function | built in part; open part; round 21 |
| D577 | r2image; r2s | An ELF opens from program headers when section headers are invalid (built in part); `-a`/`-b` open a raw blob; `e_entry` 0 states no entry. Open: the remaining sweep files | the sweep's two refused files open; `crates/r2s/tests/damaged.rs` | built in part; open part; round 25 |
| D578 | r2engine (owner unknown until a dhat run) | Small-binary peak memory: r2s sits above radare2 on small files, cause unproven; dhat first, then the owner of the largest live allocation | peak RSS on the sweep's small files at or under radare2's | open; round 24 |
| D582 | r2s `opcodes.rs`, JSON; r2s-tui | Explain: `ao` notes, typed `aoj`/`pdfj` notes, `pd?` legend, visual `z` (built). Open, stop fact: `aoj` reads its line only because reading the holder's analysis timed out at 90 s on vim; `aoj` keeps its base bytes; re-judged after round 19 | `ao` golden for crackme 0x4006f8; an `aoj` schema test; `every_aoj_note_is_the_note_pd_prints_on_its_line` | built (round 16); open part; round 21 |
| D587 | r2engine `program/returns.rs` `Walking` | A defect reading one body refuses that body's survey walk, never the survey. Open: `Walking::open` is not isolated; an unwalked body states no calls, so every negative closed-world fact over a callee it may reach must be unproven | `a_walk_that_panics_is_the_listings_refusal_and_the_session_goes_on` | built 3f1be47f (round 19) |
| D591 | r2engine (measurement only) | `anal.world=open` measured: withholding closed decisions saves 35 to 46% of instructions; facts lost: none on pumasim, 0pack, bash and gzip, hashes O2 0x401680's own result (8 lines), and in the 50-function session 304 lines (2 callee results decided to undecided, 2 arities exact to floor, 1 call 4 arguments to 1, 1 more residual); no key, no engine branch. Superseded by the KEEP-D573 ruling? | ruling OR12 | open: ruling |
| D598 | r2ssa `site_boundary.rs` | Pads in the flow: parts 1 and 2 built (pad entry state, `CallerFlow::with_unwinds`). Part 3 waits on D632, so pads decide no closed world | D570's (history) clause leaves; 0pack and pumasim closed worlds decided | built in part; open part; round 25 |
| D599 | r2engine `body.rs` (`Unwinds`, `pads_beside`) | Pads are walked only where a reader asks (built). Open cut: derive unwinds from the pad index over block extents, so no walk looks a pad up per call | cold `pdd` rows within noise of ea2f6d6a2 | built (rd14-cxx); open part; round 24 |
| D611 | r2engine `body.rs` `Trace`; `SurveyQuery`; `Walked` | One walk per body feeds the survey and `Walked`: built off-branch in round 17, equal on every body except the order of `Body::unresolved` on 1 bash and 5 pumasim bodies, which the branch sorts; cold -1 to -4%, stopped on peak RSS. Next: one program-wide arena, or a ruling that trades the RSS gate | D573 list and `history_gate.py` identical; peak RSS of `aa; pdd` and the session not above base | open: ruling OR11; round 24 |
| D623 | r2engine `program/naming.rs` | `iz`'s floor: radare2's 4-character rule raises r2s-only `iz` rows 5,420 to 7,543 on 241 ELFs, so it does not land; `chance_run_length` counts the pre-D571 (history) alphabet | r2s-only `iz` rows not raised; no census data word a 1 to 3 character string | open; round 21 |
| D630 | r2ssa SSA entry; r2dec render | `pdd` renders pad blocks: r2ssa states the entry state at a pad; with no handler construct a pad is a visible refusal until ruled | D570's (history) clause leaves; no invented handler | open; round 25 |
| D631 | r2engine `body.rs` | A pad edge into the middle of a normal block splits that block in the walk; needed only by D598 part 3 | every `CallerFlow` pad edge names a block start | open; round 25 |
| D632 | r2engine `body.rs`, dispatch reads | The next closed-world refusal on unwinding images: code no walk holds (0pack via D680, pumasim `0x2ff6ef`); `Escapes` refuses before the reference index | `Escapes` passes on 0pack and pumasim, the `survey.unwinding` refusal gone | open; round 25 |
| D637 | r2ssa `reaching_constant`, frame model; r2engine body walk | A jump table base reloaded from a reused stack slot (`_vfprintf_r [sp, 0x90]`): the read refuses because promotion refuses the frame; needs a width-split place | `diff_r2` `afb` on switch-hello-world; an engine test | open; round 21 |
| D646 | r2ssa jump-table bound; r2engine dispatch reads | pumasim `QVariant::operator==`: index r8 crosses a call to `canCast`; the bound needs the callee's register effect reaching the walk's dispatch read | `unaccounted_code` on pumasim passes `0x2ff6ef` | open: stopped; round 25 |
| D680 | r2engine `program/reads.rs` `unaccounted_code` | 0pack's next closed-world refusal: `0x4786e5` after a proven-noreturn call inside a sized STT_FUNC, counted as unheld | the probe passes `0x4786e5` or names the next byte | open; round 25 |
| D689 | r2engine `query`; r2s; r2s-tui | A request can be stopped at each query boundary and inside the survey and the reference index: SIGINT in r2s, a newer request in r2s-tui; a stopped answer is never held (cold-closure §6) | SIGINT in a cold vim `pdd @ 0x1d52a0` stops within 0.5 s and the next `pdd` prints a fresh session's bytes; a db test | built 505c6727 (round 19); gate manual: `interrupt::a_stop_mid_request_returns_promptly_and_qc_exits_as_sigint` reads vim under `R2S_TESTBINS` and runs by name, in no CI lane yet |
| D691 | r2engine (measurement) | The cold closure is measured before it is cut (cold-closure, step 0), with the smallest 0pack function costing over 20 G past the survey, which D586 (history) left unsearched | numbers in the ADR; every differential explained; D697's go or no-go recorded | built r19-d691 (round 19): measured in cold-closure "Step 0" |
| D694 | r2engine `program/arity.rs`, `resolved.rs` | `Arity` composes `settle` over the hand-on graph; `Resolved` waits on result owners only; the arity half of `resolved.rs` is deleted (cold-closure §2-3; SM's clause, OR19) | 7 A/B arities kept; vim re-preparations ≤ 5; `census.py stats` `arity_restated` held until D734 deleted it; census judged | built cb3b5243, fixed f992cb95 (round 19): a value a return hands back roots the body's reads (the merge dropped the accumulator of shapes.c's mutual recursion, 11 equivalence records); vim cold 87.0 → 39.7 s at W = 1, Resolved once; the fix's Unproven-only rooting replaced by D734's every-lane roots (7e6bb13af); open part: the draft's 9 differing records against the fix's 11 reconciled; round 19 |
| D695 | r2engine `query/db.rs`, `native.rs` | Alone preparations run in parallel: pure by type (`AloneProgram`), a frontier in chunks of W on a rayon pool through `Db::batch`, each row with its own dependencies (cold-closure §4); `anal.threads` defaults to every core (OR3); the pool is D50's (OR17) | W = 1 and 64 byte-identical; a panic refuses one body; vim cold within 10 s at W = 64; D588 at the pinned W | built 3f1be47f (round 19): vim 39 -> 14.2 s, bash 17 -> 8.6 s at W = 64, bytes and counts equal at every W; pumasim, 0pack 0x58e3d0 unchanged (survey, walks, one large body); RSS 1.8 GB at W = 64 (a Sleigh spec per worker) |
| D696 | r2engine discovery, `SurveyQuery` | The survey walks each discovery round in parallel against one snapshot of the returns oracle, merged in address order (cold-closure §5) | `aa; afl` byte-identical over the ELF corpus; W = 1 and 64 identical; vim cold within 4 s at W = 64 | built 2a2c0165 (round 19): survey rounds and table reads on the pool; vim cold 9.8 s, pumasim 23.5 s at W = 64 |
| D701 | r2engine `imports.rs`; r2abi platform rows | Ruling 2026-12-02: an unversioned import binds to the one `DT_NEEDED` library whose cited headers (pinned tag, file:line) declare it, refusing where two do, the premise on the proof line (bash's readline: `using_history`, `rl_add_defun`, …). An unversioned import binds under a stated premise where `DT_NEEDED` names more than the C library, and bionic binds as `Platform::Android` (mtk-su `strtoul`, `access`, `chdir`, `geteuid`); a soname maps to its headers at the pinned tag (libreadline.so.7: readline 7.0, which bundles `history.h`, its rows hand-cited; libdl: glibc's `dlfcn.h`) | mtk-su `0x7258` ends at `__stack_chk_fail`; the premise on the proof line; bash's readline imports (`using_history`, `rl_add_defun`, …) bind; the bash floors row-less imports reach (348 of 796) measured after D242, D732 and this row (estimate 100–120 recovered) | open; round 20 |
| D705 | r2engine body walk; r2ssa `machine_context.rs` (`TailSlot`); r2dec (one tail path) | A jump through an import's GOT slot (`jmp qword [reloc.X]`, 48 sites in audit W8's -fno-plt `ls`) is a tail call to that import, not an unresolved branch: the walk decides it once, a noreturn `call [slot]` is filler, r2dec renders slot and direct tails through one tail path, and `TailSlot` stops ignoring sealing (machine_context.rs:2049); the survey header's count waits on OR24; seed: the probe `.claude/worktrees/agent-adc37d0a08e054efa` (D733) | ls's 48 sites render as tail calls; bash (the survey's A/B): floors 796 to at most 602, own unresolved-transfer pins 149 to 9, `CallNotRendered` down 20%, 126 of 155 slot tails render; equivalence; `diff_r2` judged | open; round 20 (ruling 2026-12-02) |
| D740 | r2engine `Escapes` (`program/reads.rs:475`, `stored_words`); r2image states the metadata ranges | Container metadata is no stored code pointer: words of `.gnu.hash`, `.dynsym`, `.rela` and the ELF header that equal a function address are read as escapes today, so 19 bash and 40 vim functions escape for no reason (information-recovery 1.4); a precondition of D723 | the 19 bash and 40 vim false escapes go to 0; an engine test where a `.data` word still escapes; census judged | open; round 20, with D705 |
| D741 | r2ssa `fixpoint`; r2engine components | One component solver serves the interprocedural lattices once each has settled: one condensation per program and one worklist on `r2ssa::fixpoint`, each lattice a transfer over it, replacing the per-lattice component loops (forwarding D315, `Arity` D694, writes `solved_component`, `EveryWayIn` D444) (rebuild plan section 6) | census and `census.py stats` identical; the loops it replaces deleted; cost not above base, or the row recorded as no gain | open; round 24, after D721, D722 and D444 |
| D742 | r2ssa `recover_interface.rs` skeleton | One linear pass per slot computes every call's reaching state, replacing the per-(call, slot) walks (measured 0.9% of pumasim `pdd`, 2.7% of bash `pdf`) | instructions at W = 1 fall on the D690 cases; outputs identical | open; round 20 |
| D743 | r2ssa `arity.rs` `RawReads`; build profiles | The A1 containment witness runs in the `ci` profile and the gates (`census.py contain`, equivalence shards) only; release builds skip it (0.4–0.8% wall; ruling 2026-12-03) | release instructions drop by the witness's share; the ci-profile gates still run it | built e267722fc (round 19): the witness runs where debug assertions do (`r2ssa::arity::WITNESS`), `census.py contain` refuses a build without it; the release drop not measured apart |
| D744 | r2engine route / r2ssa interface | A function whose language is Go states no SysV arity (refused) until a Go register-ABI profile exists (**LP**); go-cdetect `internal/cpu.Initialize` was stated with 7 parameters (ruling 2026-12-03) | diff_r2 `afv` go-cdetect judged; no Go function prints a SysV prototype | built 3614887b4 (round 19): a Go function states no SysV arity and no call from it counts arguments; diff_r2 `afv` go-cdetect judged |
| D745 | `r2s/src/host`, AGENTS.md, engine-vision | radare2 hosts r2s at the `r2s` boundary only: `core.c` alone links libr, `r2s` stays the only `Source` implementor, bytes come through radare2's I/O (patches and `malloc://` work) and r2image parses the container; no names, types, variables, blocks or conventions from radare2, no write-back. #431 rebased onto master (`Rc` to `Arc` for `Source: Sync`, `GraphBlock.block`), its rows renumbered here | workspace fmt, clippy, tests with the plugin feature; AGENTS and engine-vision state the boundary | built: the rebase (59d1d7abd, 82e586f31); the boundary stated in AGENTS.md (North Star, non-negotiable 2, the `r2s` row, the radare2 section), engine-vision, README (the plugin's build, ABI floor, settings and commands) and BUILDING; workspace fmt, clippy and `--all-features` tests green. Review alone holds it: no lint checks that only `core.c` links libr or that nothing of radare2's analysis but the start hint crosses `R2sCall`; round 19b |
| D746 | `crates/r2s/radare2` build | ABI floor 176 (`R2_ABIVERSION`), `-z defs`, package name and Cargo's version; radare2 master only until a release holds ee55ec5d75 (a plugin's `-e` keys read once plugins load, upstream's landing of #27708) and d6af0a7ff9 (#27362) before it | builds against master, refuses an older ABI at build time; smoke.py green against radare2 with the `-e` fix | built: at the round's exit run (2026-12-05) `core.c` stops at its `#error` on 6.2.3's and 6.2.4's headers and builds on master's with `-Wall -Wextra` and no warning, and smoke.py (`--discover`, and `--large` bash) is green against master with #27708's `-e` fix. On 2026-12-10 radareorg master e2b569007a (ee55ec5d75 and the `-e` follow-ups c688a42781, 6034b0c167) builds the plugin with `-Werror`, a startup `-e r2s.threads=3 -e r2s.mode=offsets` reads back, an unknown `r2s.*` key says "Invalid config key", and smoke.py `--discover --large` bash is green; round 19b |
| D747 | `r2s/src/host`, `core.c`, r2engine `EngineRendering::Listing`, `RenderRefusalJson::of` | A refusal prints `{\"code\":\"\",\"annotations\":[],\"errors\":[reason]}` and exits 0; radare2's I/O overlay is never flipped (D750). Every refusal goes through `answered`: `core.c` passes `cfg.debug`, `io.mask` and `addrbytes != 1` as call flags (each bit exported by `ffi.rs`, which owns it) and r2s refuses them before any read, and an engine listing (an address that is not code, or a rendering the engine refused) answers the reason `EngineRendering::Listing` carries, of its `NativeRefusal`'s kind where it has one, as `pddj` states it, in `errors`, not as `code`; text modes keep the listing, and usage errors stay on stderr | host inline tests (each refusal class, a listing with no record, JSON and text; each call flag's decoding) and smoke.py through radare2 (`io.mask`, `cfg.debug`, `.rodata`, an aarch64 effect-ledger refusal); `crates/r2s/tests` cannot run `pd:s` (audit M21) | built; no radare2 setting reaches `addrbytes != 1`, so only its flag decoding and the host refusal are tested. Under a rebase (`-B`, `bin.baddr`) r2image places the image (`Image::placed`, rule in `r2abi::placement`, doc/adr-radare2-host.md "Placement"), so reasons, notes, `fcn_` names and literals spell radare2's addresses and the host translates nothing (host tests, r2abi/r2image `placed` tests; smoke `check_rebased` against radare2 at the CI pin: the placed `fcn_` names are the unplaced run's plus the base, and each is a start radare2's `aaa` lists, as its `aa` lists no callee of a stripped main). Only a slid `ET_DYN` moves: `-B` on an `ET_EXEC` is now refused, not rendered at link addresses; an unsectioned library's dynamic symbols move with its code, and D239's slot compares the record's placed loader write, not its link-address addend. Open: r2image's base (lowest file-backed segment's vaddr less its offset) and radare2's `get_baddr` (page-masked lowest `PT_LOAD`) are not checked equal hosted, so where they differ without `-B` an image is refused or placed; an absolute write with no symbol, or an `SHN_ABS` value, moves when it falls in the mapped span, as no reader states it a constant. PE base relocations (read as `Unknown`) and PE/Mach-O slide are not stated, so `-B` refuses them too; round 19b |
| D748 | `core.c`, `r2s/src/host`, r2engine `stop_on`, `r2s::threads` | A watcher thread polls the break of the command's console context (`ctx->cons->context`, as radare2's ^C and `r_core_task_cancel` set it) into D689's `EngineCancellationToken`; the engine runs on one thread r2s owns for the session, and only radare2's calling thread calls libr, answering the engine's typed reads (doc/adr-radare2-host.md "Threads"); neither the workers nor the watcher call libr; a stopped request is said on stderr in every mode (radare2's console drops a broken command's output) and the next answers whole; `r2s.threads` (1 to 4096, default `r2s::threads::default`, the shell's own) sets the pool (D695), a refused pool said beside every answer: in a document's `errors[]` (a refused request's after its reason), in radare2's log in every other mode (`host::said`, doc/adr-radare2-host.md "Notes"). iaito's background cancel writes the parent context, not the task's: iaito's fix (`r_core_task_cancel`), tracked as the iaito gate | ^C mid-`pd:s` on a large function refuses within a second; iaito background mode works | built: polling, watcher unit test, stderr break, `r2s.threads` (bash main `pd:sj` W = 1 24-28 s and 170 MB, W = 64 12 s and 320-330 MB; a unit test reads callees on 2 and 4 workers and answers as 1), the default capped at 4096; ^C on bash main refuses in 0.08 s; smoke.py's SIGINT case runs in D754's lane (bash `main`, said within 1 s, the next answer whole); open: the iaito gate (upstream iaito PR; on the local branch 94b74e2 iaito's `cancelRunningDecompilation` passes at the round's exit, but it stops a radare2 `@@s` loop, not `pd:s`), a refused pool reached through a system that refuses one (every mode's note place is tested with a constructed note), and whether a GUI should default to every core (unruled); round 19b |
| D749 | r2engine `function_at`, every r2s function view, `r2s/src/host` | The engine owns the function containing an address: `function_at(address, hint)` answers `Containing::{Listed, Held, Hinted, None(Uncontained)}` and never an entry at the seek; `pdd`, `pddj`, `pddo`, `pdil`, `pdf`, `pdfj`, `afi`, `afv`, `afb`, `agf`, `ao` and the visual panes ask it (the visual copy is gone; a stated start, which the survey always lists, answers without it), and an address no listed body holds is refused. radare2's `af` start is a hint: it breaks a tie between bodies sharing the address and is walked where no listed body holds it, but a listed body holding the address outranks it, even one whose entry is above the address; a start the engine's answer differs from is reported (a document's `errors[]`, radare2's log in every other mode) while the engine's function renders, and agreement (a walked hint included) says nothing | `crates/r2engine/tests/engine/containing.rs`; `tests/db/cmd/interior`; host inline tests; smoke `check_containing`; `history_gate.py`'s refusal case | built: the typed answer, every view on it, the host's hint and its `errors[]` notes (radare2's `af` inside `loop_sum` renders `loop_sum` with the disagreement in `errors[]`, smoke; `r2s pdd @ 0x39ed4` in bash renders `fcn_39ed0`; release `pdd` on 0pack and pumasim unchanged in bytes and time; each view's containment read away from a stated start is one more survey reuse, no walk (`containing.rs` guard; at a stated start none, the survey refusing where it does not list one; `stats_baseline.txt`, blessed +1 before that shortcut, is re-blessed at the exit: `survey.reused` back by one per view, vim's `afi; pdd` by two, at W = 1 and 64, nothing else moved); `afb`/`agf` in bash at `0x1f8cb` equal `@ 0x1e1d0` (main; one invented block before) and at `0x39ed4` equal `@ 0x39ed0`; every host mode says the disagreement once (`every_mode_says_the_notes_once`, smoke `pd:s`/`pd:so` stderr); `function_at` reads the survey isolated, so a survey defect at an address argument is the view's refusal, not an unwind; a `fcn.` spelling, `afl` and the extents still read it unisolated); open: that isolation has no behavior test, since no `Faulting` read makes the survey panic (each body's walk is isolated, D587), nor has a stated start's refusal, which comes from the rendering's own survey read; `afb`/`agf` away from a stated start pay the survey; an uncalled body no listed body holds (`float_partial` `alone`) renders in radare2 only after `af`, and in `r2s` not at all, until discovery lists it; a tail some listed body's walk holds (`float_params` `dcmp`, under entry0) renders as that body in both, even after `af` at it, so it cannot be rendered alone until discovery lists it; iaito's `test_decompileroptions` was rerun at the round's exit only on the local iaito branch (94b74e2, `IAITO_COMMIT` f34be846eb plus the cancel fix): 6 passed, the r2sleigh case among them; round 19b |
| D750 | `r2s/src/host`, `core.c`, `r2s::opened`, r2image segment layout | radare2's view through one program: the host's `Source` is r2s's own `Opened`, an `Image` parsed from the descriptor's file whose patch layer holds radare2's writes; `R_EVENT_IO_WRITE` offsets (under every map of them, the event naming no descriptor) and `io.cache`'s ranges are read again through radare2's maps beneath its relocation overlay and differing bytes patched, so the engine keeps what no write touched; radare2's zero fill (`null://`, which drops writes) is never read, any other map is read in 1 MiB chunks under a 1 GiB pass budget with radare2's break checked between them, another map over the program is another view, and r2image lays segments out in header order (doc/adr-radare2-host.md) | smoke cache, `-w` (a write after a load), reopen and reload cases, a 1 TiB zero fill written under `-w`, a file over 64 MiB, a contained segment; post-write `pd:s` no dearer than r2s's post-write `pdd`; warm bash `pdc` under 0.3 s | built: host inline tests (a write and a cache write in one program, a write elsewhere keeping the function's arity, the zero fill never read, the break and the pass budget, a map over the program, the capture budget, PE headers radare2 leaves unmapped), r2image `tests/segments.rs`, smoke `check_views`; a 64 GiB and a 1 TiB zero fill load in 0.5 s (64 GiB took 75 s before), a 768 MiB `malloc://` map over `.bss` in 1.3 s, 1.25 GiB refused in 0.07 s, ^C stops its read; pumasim `0x4c54f0` after an unrelated `wx` (io.cache) at every core 3.6 to 4.4 s in the plugin against 2.9 to 4.7 s for r2s's `pdd`, at one worker 9.5 to 10.1 s against 8.2 to 10.5 s, the same within the spread (32 s before), warm 0.01 s: the rendering is computed again because the survey reads every body (D790); warm bash `pdc` 0.011 s; the audit's 100 MiB `.bss` and 70 MiB files decode (0.3 s, 2.2 s). Space 2 and the overlay flip are gone. Judged: where an earlier `PT_LOAD` holds a later one, the loader maps the later on top (an r-- one inside `.text` leaves that page r-- under Linux) and r2image does too, while radare2 keeps the earlier on top; the plugin reads radare2's bytes under the container's permissions, only out-of-spec files (`p_vaddr` not ascending) show it. Judged: radare2 maps no PE headers, so where it maps nothing under a container segment the view holds the file's bytes (read again on a write event) and a cache write there is refused until `wc-` drops it; a gap under an executable segment (an `om-` of a code map, a flat PE's RWX headers) is said in every document's `errors`; host PE tests (C equal to the file's alone), smoke's PE case (the `om-` note), plugin C equal to `pdd` on four PE32+ entries by hand (every PE was refused before). Not seen: a flat PE's C (SectionAlignment below 0x1000; only x86-32 ones, `driver.sys` and `multiss.exe`, whose C no target grades, so only the note shows); a write radare2 puts in its relocation overlay (a `wx` over a slot `bin.relocs.apply=true` relocated), a file changed on disk under an open descriptor, or closed and opened again where radare2 reuses the descriptor's address (a reopen, `oo`, is seen); a byte radare2 restores stays patched at its restored value; the file is copied whole (1 GiB budget, 4 MiB of patches), not paged; round 19b |
| D751 | r2ssa `CallSiteFact::reaches` (`CallReach`), r2dec `Emission::references` (`CReference`), `ast::CalleeAddress`, `ExternalKind::Itself`, `r2s/src/host` JSON | `function_name` and `global_variable` annotations, only where the tree states the target: the emitter records each name it writes that refers somewhere (a callee whose declaration `CalleeResolutionFacts` placed at the entry r2ssa's `CallSiteFact::reaches` says the call enters, directly or through a register holding a constant; the function itself where `recursive_call` writes `ExternalKind::Itself`; a `DataObject` at its address), resolved through the tree's own declaration and never through a program symbol name; the host spells them in radare2's addresses. An import called through the sealed slot the source states (`CallSlot`) is `CalleeAddress::Slot` and refers to that slot (`CReference::Import`), its only place in the program, spelled `function_name` where radare2 flags `reloc.<name>` and points its CALL xrefs; any other slot is `Indirect` and refers nowhere | host inline golden (`rv_O0g` rebased to 0x10000000: main's 15 callees and `g_msg`, `fact` calling itself), host inline golden (`got_calls_gcc_x64_O0`: main's 4 imports at their GOT slots), smoke.py `check_navigation` (the same goldens, each target where radare2's `is`, or `ir` for a slot, places the name), r2engine `arity` (a sealed slot's import refers to the slot, an unsealed one nowhere; a call and a tail jump through one sealed slot declare one import; `call f` beside `movabs rax, f; call rax` is one declaration, both refer to `f`), r2dec codegen unit test (a name only spelled like the function refers nowhere); `tests/db/` cannot run `pd:s` (audit M21) | built; bash main hand-checked: 148 `function_name` and 186 `global_variable`, each at radare2's `is` address for its name, for the 6 `fcn_*` at radare2's `afl` after `aac`, and for the 64 calls of 19 imports through GOT slots at radare2's `ir` slot for the name; `pdd` of main and 76 functions (42 calling and tail-jumping one slot) byte-identical. The engine states a tail jump through a sealed slot (`TailSealedSlot`) as it does a call, so the two declare one import. Open: a call or jump reading a slot loaded by an earlier instruction is not stated sealed and refers nowhere; iaito's actions on a `function_name` at a data word are unchecked here; smoke.py's GOT case passes against radare2 at the CI pin (373603d495); declaration names, the header's name and function addresses spelled as literals carry none; `constant_variable`, `local_variable` and `function_parameter` are not emitted; round 19b |
| D752 | `r2s/src/host` | Split (ruling 2026-12-05): (a) the `t` mode's debug dump goes, as it had no consumer; (b) `pd:sj` carries D724's typed verdict | (a) `pd:st` is no mode; (b) golden file | (a) built in 19b with D748: `Mode::parse` knows no `t`, so `pd:st` answers an unknown mode; (b) open; round 20, after D724 |
| D753 | #431 `pipe.rs` | The r2pipe backend is dropped from #431 (ruling 2026-12-03); revisit as its own item if needed | no `/tmp` socket or detached worker remains | closed (audit 7.3): met by the port; at the round's exit run (2026-12-05) a grep of `crates/r2s/src` and `crates/r2s/radare2` for `r2pipe`, `socket`, `/tmp`, `mkdtemp`, `tempfile` and `Command::new` finds only smoke.py's `TemporaryDirectory`, and their only threads are scoped (the break watcher, the visual mode); `crates/r2s/tests` only drives child processes (the `r2s` binary, `cc`, `cargo metadata`, `kill`, `sh`) and joins the threads that pipe them; leaves with round 19b |
| D754 | CI (`ci.yml` `radare2-plugin`, `iaito`); r2s `allocator` | Two first-tier jobs. `radare2-plugin` builds radare2 at `RADARE2_COMMIT` (cached; radareorg master e2b569007a, which holds ee55ec5d75, the `-e` fix upstream landed for #27708, since 2026-12-10; the fork's 373603d495 before it), `core.c` with the Makefile's `-Wall -Wextra` and CI's `-Werror` (`PLUGIN_WARNINGS`), and runs smoke.py with `--large` bash: SIGINT mid `pd:sj @ main` at W = 1 is said within 1 s and the next answer equals an unbroken session's; seven fixtures opened three times grow VmRSS under 4 MiB after the first pass; radare2's peak RSS (its VmHWM) for `pd:sj @ main` at W = 1 and at the default width is a job output. `iaito` builds iaito `IAITO_COMMIT` (7f80f6d231 since 2026-12-10: iaito#324's `const` flag metadata and trufae's radare2 6.2.7 fix, so it builds against radare2 master; f34be846eb before) with Qt 6 and ccache and runs `test_decompileroptions` with the plugin, its r2sleigh case's PASS line read. The plugin's Rust allocates through r2s's mimalloc (`allocator` moved into the lib, `install` from `r2s_host_new`, never `workers`) | required check: `radare2 Plugin` and `iaito Decompiler Test` (branch protection is the repository owner's setting) | built; mimalloc kept, trading peak RSS (radare2's VmHWM) for CPU, release plugin in radare2, one radare2 at a time, the allocators interleaved, on a host already at load 56-60 of 64 cores (the first figures, taken 4-6 radare2 at once, are withdrawn): bash `main` (6 runs each, min/median/max) W = 1 Ir 85.41 to 74.99 G (-12.2%, callgrind), user median 24.4 to 22.4 s (ranges overlap), RSS 164.2/165.4/165.9 to 199.3/200.5/200.5 MB (+21%); W = 4 user 25.6 to 24.3 s (-5%, ranges apart), RSS 241.7 to 238.1 MB (even); W = 64 (the default) user -5% (ranges overlap), RSS 324.2/341.2/369.1 to 328.8/374.1/402.1 MB (+10%; a review's 5 runs +19%); pumasim `0x23fdf0` W = 1 (3 runs) user 47.3 to 41.4 s (-12%), RSS 495.9 to 531.1 MB (+7%); its 50-function session at W = 1 (2 runs) 139.5 to 119.1 s (-15%), 573.1 to 612.7 MB (+7%); D588 at W = 1 inside radare2 (max/max) 1.157 to 1.154. Every answer byte-identical across allocators and widths. Validated locally: actionlint; the plugin job's steps here (break said 0.002 s after SIGINT); the iaito job's in an ubuntu:24.04 container, Qt 6.4.2 (5 passed, the r2sleigh case among them), against 1254edee74, the parent of the earlier pin 9f5412f8c4: either pin changes only radare2's `main`, which iaito does not call; smoke.py with `--large` passed at 9f5412f8c4, and smoke.py `--discover` passes at 373603d495; the iaito job has not run locally at it. Open: the first run on GitHub; the manual iaito session record (sync, background, cancel, navigation); iaito's cancel fix (M7, 53b4696fed) and its test are in `IAITO_COMMIT`; M11's interner gate (entry count back after reopening) waits on D54's clause in 19c; round 19b |
| D755 | r2ssa `frame_address.rs`, `frame_reach/walk.rs` | A shifted immediate is a constant and a stack pointer no offset places is a dynamic frame: AArch64 `sub sp, sp, 1, lsl 12` lifts as `sp - (0x1 << 0xc)`, which `Definitions::constant`'s own arithmetic did not fold, so the frame walk stated an index point whose start, since D731 (f65ae4ac), moved with the next constant, and r2pay-arm64.so `0x9080` stated `struct r2sleigh_bits_27520` over 593 slots from entry.sp-0xda0 to the saves; folded, its loop-stepped sp (alloca and stackrestore) degrades at the frame's bottom and the run swallowed the frame | a red walk test (`sp - (1 << 12)` is `Exact`); a red walk test (sp stepped in a loop states `DynamicFrame`); diff_r2 `afv` r2pay `0x9080` states `uint32_t stack_m3488` again and its judgment goes stale | built 4b9b7f9a7, fixed r19-d755b (round 19): a shifted immediate folds, a stack pointer no offset places states `DynamicFrame`, a tail hands on the version each register holds; r2pay `0x9080` and ld `0xee90` state their objects; equivalence 828 held, census byte-identical; known gaps D757 and D762 (adr-frame-model.md "D731 and D755 as built") |
| D756 | r2ssa `recover_interface.rs` (supervisor entry); r2sleigh-lift `SUPERVISOR_CALLS`; r2abi platform row | An i386 system-call wrapper reads what it hands the kernel: `int n` lifts as `swi(n)` then `call [vector]`, an indirect call bounded by cdecl, and `call gs:[0x10]` calls the vDSO entry glibc's TCB (`tcbhead_t.sysinfo`) holds, so `mov ebx, [esp + 4]` before either is an argument-area read nothing observes (`AreaHeld::Unread`) and `__sysinfo` states exactly 0. Either entry is a supervisor entry (`SupervisorEntry` floor; `int 0x80`'s vector by the kernel citation `Citation::interrupt` reads, `gs:[0x10]` by a cited r2abi row), or a read of the incoming argument area at its exact place counts whatever its value reaches; the caller's object (level01 `__get_phys_pages`' `struct sysinfo`) then escapes. It moves arity on every i386 wrapper, so it is its own item | `arity::an_i386_system_call_wrapper_reads_its_stack_argument` (ignored, red) passes; diff_r2 `afv` level01 0x08078a80, 0x08078ad0 and 754392adc 0x0806fc80, 0x0806fca0 state the object | open; round 20 |
| D757 | r2ssa `phi.rs` `live_in_by_block`; `frame_reach/walk.rs` | A tail transfer reads the registers it may hand on: SSA's liveness reads a call's argument registers and a return's result but nothing at a tail, so the merge of an address one arm alone takes (`je; lea rsi, [rsp + 8]`, then `jmp rax`) is pruned and the walk's held version, the nearest definition up the dominator chain, is the other arm's: the slot is promoted. It matters where the tail is an unresolved jump within the function (calc.file `uw_frame_state_for` `jmp eax`) | `default_deny::an_address_one_arm_takes_before_a_tail_is_handed_on` (ignored, red) passes; census judged; `Holding` deleted: a tail reads the registers it may hand on as uses, which the walk reads as any use | open; round 20 |
| D758 | r2engine `program/fates.rs` (`RegisterEffects`, `Summary`: the kept set), r2ssa `site_boundary.rs` (`RegisterEffect::unwritten`), `recover_interface.rs` (`restores_its_entry`) | A body that saves a caller-saved register and restores it keeps it (`push rdx; ...; pop rdx` in `__lll_lock_wait_private`, `_mcount`'s save of every argument register), but the kept set a caller's SSA reads is the lift grade's `unwritten`, which counts the restoring load as a write: the caller defines the register at the call, so its read past the call reads no entry value (libc.so.6 `openlog` 0xf63b0's facility across `lll_lock`, a `-pg` function's arguments after `call _mcount`). OR22 made the restore no read of the body, which before D734 it already was (`openlog` stated at least 2 at 1a6b56822 too); since then `recover_interface` floors each restored slot (`SourceFloorCause::HandedBack`), so a caller handing it on floors as well, never exact. The kept set should state the restore by OR22's one walk (`arity::hands_back_its_entry`), which reads the body's SSA where the lift grade reads only its lift (the kept set is cycle-free and read alone, D320, D363, D695), so it is its own item | engine `a_register_kept_by_push_and_pop...`'s `reads` takes rdx exactly; `sum3` (`call keep3; rdi + rsi + rdx`) 3; AArch64 gcc-O0 `branchy.c` `narrow64` (`str x0; ldr x0`, argument and result both x0) states its parameter and `main` renders its call; a save a `syscall` may write is no restore (`a_save_an_unstated_write_may_reach_is_no_restore`); `HandedBack` deleted | built (round 19): `RegisterEffect::restored`, the lift's own SSA under no callee's statement read by OR22's walk, kept whatever a callee keeps, under the request's control; an unstated write (`CallOther`, `Unimplemented`) on a path to a return restores nothing; recovery passes a copy back only into its own kept set less its named result; the result side asks the same walk under the machine's `Homes`; `HandedBack` deleted (adr-cold-closure.md "D758 as built"); not stated: a save live across a call (`_mcount`), a restore through another register, a restore across `syscall`: the futex lock helpers read rdx, so radare2's `libc.so.6` floors as at e8c66085 (`openlog` 3, `_IO_seekpos`, `getutline_r` and `_mid_memalign` 3, `getprotobynumber` 3 where C says 1: D771), and `__fopen_internal` 2 where C says 3 (`is32` to `_IO_new_file_fopen`, which floors at an indirect call: D697); round 19 (ruling 2026-12-04) |
| D759 | r2engine `program/lines.rs`, `query/references.rs` (`Claims`: D717's listing), r2s `allocator.rs` and r2il `allocation` (`on_task_end`: a worker's collect) | A session's live heap stays within D588's 1.3x of one cold request at any thread count. Measured, the excess at W = 64 was no preparation in flight (no D695 batch moved the heap past 16 MB): D717's listing held every body's lines until its last part (215 to 511 MB in one batch), and a worker's pages the database thread freed stayed resident, as only its own collect returns them (cc177415f's "not retention" overrode its own variable). A worker hands back the claims the index keeps, and collects as its task ends; the pool's byte budget is not built: nothing it bounds was measured (ruling 2026-12-04) | `census.py time` D588 at W = 64 holds on the pumasim 50-function session (1.94x before); outputs unchanged; wall within budget | built (round 19): 27c58740f, 47325def2; session 1.25x at W = 64 (531 / 425 MB, 1.23 to 1.29x over eight pairs), 1.19x to 1.21x at W = 1; outputs and work counts unchanged; vim cold +1.1 s system time at W = 64 for the process-wide purge, accepted (ruling 2026-12-04); the 46 MB reference index is the session's own fact, compacted by D773 |
| D763 | r2engine `program/` (`returns.rs`, `ahead.rs`, `lines.rs`, `analysis.rs` `run_alone`), `query/db.rs` | The pool's worker protocol has one owner: one `Apart::run` every worker path takes (`run_alone` through `Apart::missed`), one `Walks::comes_back`, and suspend/abandon owned by `Db` (a guard `resume` consumes; both `Abandon` structs deleted); one typed table lookup for the 11 downcasts in `db.rs` and one `held_tables` for `lines.rs` and `requests.rs` | no `struct Abandon` outside `query/db.rs`; the `Missed` test mode fails an alone read too; outputs and stats byte-identical at W = 1 and 64 | open; round 19c, after D759 |
| D765 | r2engine `pool.rs`, `program/ahead.rs`, `lines.rs`, `returns.rs` | The batch sizes kept "until retuned (D719)" are derived for D719's 60 µs decoder: each call site's per-worker size from its measured per-item cost, `MARGIN` and `WARM` re-checked, one caveat comment in `pool.rs`; `allocator::workers`' glibc pad stays on its measured reason (vim and bash 0.3 s faster), OR31 | wall at W = 64 on D690's cases not worse; outputs identical; no "until retuned" comment left | open; round 19c, after D759 |
| D767 | r2ssa `arity.rs` (`Column`); r2engine `query/db.rs`, `program/` | Small typed contracts: `Column`'s parallel `stack`, `stack_feeds` and `stack_loaded` become one `StackHome` per stored slot and `HandedEntries` a `HandedEntry`; `Db::running` is keyed by the query's `TypeId` (6 sites matching `Q::NAME` text); one function key for the four `Node` aliases and the `as Dense` rename; `Apart`'s test modes behind a `pool_faults` feature (last) | no string `running` and no parallel stack arrays left; tests and outputs unchanged | open; round 19c |
| D770 | r2engine `native.rs` (D716's walked-lift oracle); `Cargo.toml` `[profile.ci]` | The ci profile's counted instructions include D716's walked-lift oracle (a block lift of every capture at W = 1: about 3.6 G on pumasim `pdd`, 3.1 G on bash `pdf`, all of the two `aa; pdd` cost lines); OR29 decides whether it leaves the counted profile or stays, named | per OR29: the oracle off the counted path with `cost_causes.txt` lowered, or its lines re-blessed under this row | built: the three whole-function oracles (D716's walked lift, the kept construction, the collect boundary) under `oracles`, on in the gate shell (`r2s`) and tests, off in `r2s-counted`, which the counted and timed jobs grade; ci profile, `perf stat` at W = 1, output identical: bash `pdf` 85.47 to 79.97 G (0.936), pumasim `pdd @ 0x23fdf0` 161.88 to 150.03 G (0.927), bash `aa; pdd` 15.09 to 14.81 G, pumasim `aa; pdd` 59.07 to 57.66 G; the two `aa; pdd` cause lines removed; round 19c |
| D771 | r2abi `syscalls.rs` (a cited row: what a supervisor call writes); r2ssa `semantic/frame_reach/walk.rs` (escape at a supervisor call), `site_boundary.rs` (`unwritten`) | A supervisor call writes user memory only through what its stated effect names: promotion keeps a frame slot whose address an argument register carries to a `syscall` in memory, and the lift grade reads a restore across a call the row states. Today promotion carries a slot across `read(0, rsp, 8)`, so `push rdx; mov rsi, rsp; xor eax, eax; xor edi, edi; mov edx, 8; syscall; pop rax; ret` renders `return arg2` (fabricated, at e8c66085 too), and D758 restores nothing across any `syscall`, so `__lll_lock_wait_private` and `__lll_lock_wake_private` (`push rdx; ...; syscall; pop rdx`, futex) read rdx and their callers floor | that shape renders the bytes read, never `arg2`; the lock helpers restore rdx, r10 and rsi by the cited row; radare2's `libc.so.6` `getprotobynumber` at least 1, `_IO_seekpos`, `getutline_r`, `_mid_memalign` and `openlog` 3; `a_save_an_unstated_write_may_reach_is_no_restore` holds | open; round 20 |
| D772 | r2ssa `arity.rs` (`walk_back`), `site_boundary.rs` (`RegisterEffect`) | OR22's no-read of an entry handed back on one merge arm is not gated on a kept fact: `merge_f` (`test edi, edi; je L; mov edx, 5; L: ret`) hands rdx back on one arm, which is no read, but no kept set states "kept on some paths", so `use_merge` (`call merge_f; lea rax, [rdx + 1]`) states exactly 1 and renders a never-assigned `RDX_1` (byte-identical at 9777ba28f and D758) | as OR32 rules; `use_merge` states no exact arity it cannot back | open; awaits OR32; round 20 |
| D773 | r2engine `query/references.rs` (`Claims`, the reference index) | The session's reference index (46 MB on pumasim's 50-function session, which a cold request never builds) is held as dense claims, winning back D588's margin (1 to 3% at W = 64) | session RSS at W = 64 falls by the index's saving; index byte-identical in output | built: facts are columns (target, role kind and width, support, a `u32` source position; `from` is the source's address), `by_target` `u32`: on pumasim's 50-function session (295,630 facts) the held index falls 20.5 to 6.2 MiB, the heap peak 307.7 to 297.4 MB (-3.3%) and peak RSS 16 to 17 MiB at W = 64 (2 runs each, release `alloc-count`); `ax` on 0pack (168,725) and bash (46,119) and the session's output byte-identical; round 19c |
| D774 | r2ssa `graph.rs` (`SsaGraph::entry_storage`, D693's one entry predicate); its remaining copies: `saved_register`, dependence `entry_bits`, `edge_fold` (rcx), `HeldLaneWidths`, `function/mod.rs` entry-family count, certificates' entry lane and renderable leaf, `assumptions` | Every question "is this value what the caller supplied, and in which lane" asks `entry_storage`; the eight copies 96ffe4db7 left differ at a formal lane's projection or skip the definition check, so each is ruled (projection in or out) before it moves, and a Dylint refuses a new `version == 0` with `def_inst(..).is_none()` or `formal_projection_storage` spelling | no copy left outside `graph.rs`; census moves, if any, read and judged per ruling; the lint's ui test fails on a new copy | open; round 19c |
| D775 | r2ssa `name.rs` (D692's sharded interner) | A grown interner frees what no reader can still hold: today every retired table generation stays alive so lock-free reads never see a freed slot, which costs 16.8 MB (23.6 to 40.4 MB) at the pumasim 50-function session's heap peak and 5.7 MB on `pdd @ 0x4baf30` (`census.py heap`, 770cae0c against round 19) | the session's interner bytes at most the live table plus its entries; reads stay lock-free; the heap lines in `cost_causes.txt` that cite D775 lowered | built: a grown shard frees its old table in the `intern` that unlinked it, once every read section open at the swap has closed (a section is one lock-free probe, its thread's `seq` odd; doc/adr-cold-closure.md, D775 as built); heap peak (release `alloc-count`, W = 1) pumasim's 50-function session 288.18 to 282.93 MB (297.44 to 289.10 at W = 64), `pdd @ 0x4baf30` 202.49 to 198.33, 0pack `pdd @ 0x58e3d0` 188.38 to 187.37, libarm.so `aa` 5.62 to 5.56; after concurrent growth the tables' bytes equal the live tables'; outputs byte-identical; 0pack callgrind +0.011%; round 19c |
| D790 | r2engine `query/db.rs` (`Dep::Bytes`) | What an unrelated write invalidates: `r2s`'s post-write `pdd` costs about 40% of cold (audit L27), and the survey reads every body, so a write in `main` renders `sum_array` again though its arity is kept (D750's host test) | the wide byte dependencies listed and measured on pumasim; a target set afterwards | open; round 24 (measure) |

r2dec
-----

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| **D** | r2dec | Decompiler rewrite ([decompiler-rewrite](doc/adr-decompiler-rewrite.md)): `uncompress2` and `deflateInit2_` read by hand; a function named by its entry, not its loop header (audit W44) | DecBench residual lines, gap lines, tail gotos, unclosed jumps and register temporaries fall, equivalence and certification held | open; round 23 |
| **SD** | r2dec structure | Structuring and readability: inverted empty thens, spliced merges, dead reloads, post-latch exit copies, irreducible entries, joined-return folds, 133 tail gotos, 588 unclosed jumps; the items the control certificate already licenses land before any flag-guard clause | no more labels or nesting than today on the census, each moved line judged | open; round 23 |
| D61 | r2dec structure, certify | A copy's place and text are read and a copy may carry a residual; next: bash `0x65bf0`, `0x48140` goldens without goto, one engine test per guard | `structure/certify.rs` tests | open; round 23 |
| D63 | r2dec | A merge with one gapped and one rendered forward copy reads a residual; relaxing is sound only while the trap and certificate agree (426 edges) | bash `0x2dd90` and `0x48140` read first | held: conditional; backlog |
| D64 | r2dec `render::values` | `Values` keeps interior mutability: the spelling pass as `&mut self`, `Values` immutable once spelled | no `RefCell` in `render::values` outside the pass | deferred; backlog |
| D68 | r2dec | A named value is read as a variable only where its definition dominates the read. Open: a later class member dominating the call (`low_lanes`); `canonical_source` names unchecked | `scripts/mutants_d68.py` | built 390c17289; open part; round 23 |
| D75 | r2dec `control.rs` | The structurer respells only what a contract or the CFG licenses. Open: an exit block outside the body (`.cold`) or an arm past a shared join refuses `EdgeMismatch`; a role cut at seven or more arguments is tested only in r2dec's unit test | `scripts/mutants_d75.py`; census read | open; round 23 |
| D76 | r2dec control | A function of about 4,500 sequential checks overflows the stack (chain4500) where it should render or refuse by name | a 60,000-instruction function exits 0; `control::write` at 10,000 nested arms on a 256 KB stack | open; round 23 |
| D79 | r2dec | One failing guard reverts every guard of its function, since the stage is kept or reverted whole | a unit test where one of two guards fails and the sound one stays | held: until a binary shows a revert; backlog |
| D80 | r2dec control certificate | The control certificate reads no order of plain statements, so a stage moving them across a test is held only by its own tests | the mutant dies with the guard's order tests removed | open; round 23 |
| D263 | r2dec; prelude | Unit declarations of declared types built. Open: the handle and `named_scalar` table, a prelude typedef of a named alias, `compile_check.py`'s binary step in CI | `a_cited_record_pointer_is_declared_and_passed` | open; round 20 |
| D357 | r2dec `CallGap` | The `__libc_start_main` call gap in 17 census `_start` goldens names no argument; `CallGap` states the argument's index (S35 clause 1) | census lines name the argument | open; round 20 |
| D360 | r2types layouts; r2dec | An array member's element projects with its index (built in part eae6214be). Open: r2types names no field and r2dec spells no `a[i]` | `a_bounded_index_into_an_array_member_projects_its_element` | built in part; open part; round 23 |
| D472 | debugger ([debugger](doc/debugger.md)) | The debugger: its first two phases only | the second phase's exit criteria in the doc | held: behind **D**, **F2**, **Q**, **P4**, **M**; backlog |
| D473 | r2rewrite (`TermKind::Rotate`, `rules/shift.rs`) | Rotates read as `r2sleigh_rotlN` (class (a), built round 14). Open: class (b), shift-add chains as `x * k` | no shift-add chain for a constant multiply in the audit's 30 functions; equivalence | built in part; open part; round 23 |
| D604 | r2ssa `values.rs`, `semantic/predicates.rs` | `test r, r` branches compare r with 0: built then reverted at round 17, as narrowing broke the value-range bound on pumasim (`afb` lost 7 arms at `0x52dd60`); the bound is not raised | the chains D474 (history) left for this cause print as `switch`; DecBench switches rise by their count, each judged | open; round 23 |
| D605 | r2ssa; r2dec structure | 15 DecBench else-if chains do not reach D474 (history): zlib 12 (D650), grep 2 refuse condition 5, gzip `0x9c00` waits on D604 | each reads as a chain or refuses with a named condition | open: traced; round 23 |
| D647 | r2ssa frame model; r2dec reads | `pdd` declares a frame object at spell time for a parameter home read at narrower widths, so `afv` lists no member; r2ssa states which objects a rendering names | `frame_agree.py` pdd-only 3 to 0 | open; round 20 |
| D650 | r2ssa `values.rs` (unsolved) | A value-range solve that broke its bound still states each literal's bits (built round 17). Open: why the solve breaks its bound (`WIDENING_MOVES` 67) | `values::tests::an_unsolved_function_still_states_its_literals` | built round 17; open part; round 23 |
| D651 | r2dec `structure/chain.rs` | An equality chain whose last if is followed by a joined tail refuses on D474's (history) condition 4: 39 chains on DecBench, 30 unprobed | reads as `switch` where the certificate proves the tail runs after the cases, or refuses by condition | open; round 23 |
| D700 | r2dec `render/terms.rs`, `ast.rs`; r2types spelling | The C carries types: lowering returns each expression with its C type, and one `O(n)` pass deletes each cast the type environment proves redundant, re-checked by the certificate | casts per line on the census sweep below 0.74 (15,746 in 21,201: the sweep's 0.7427; the survey's 0.72 is another script's); 0 identity casts at the seal; equivalence; certification 0 invented | open; round 20, after D721; cast lemmas wait on OR23 |
| D713 | r2dec `render/calls.rs`; r2types spelling | `pdd` spells the declaration r2types states: the typedef strip at `render/calls.rs:335` is deleted (wc `sym.count`: `afi` reads `size_t n`, `pdd` `uint64_t`) | a wc golden where `afi` and `pdd` both read `size_t n` | open; round 20; typed declarations wait on OR23 |
| D706 | r2dec render; r2s-tui `theme.rs` | Proof state reads in `pdd`: a role per proof mark, a muted role for load and store helpers, a gap comment naming the import and the missing fact | `pdd` goldens; the theme contrast test | open; round 21 |

r2s
---

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| **S1** | r2s | Verb table: `j` on every verb from typed payloads (audit M9); `pi`, `p8`, `pD`, `pr` as flags of `pd`/`px`; `pdc` prints `pdd`; `ii`, `iI`, `iD`, `CL`, `ps`, `pv`, `ts`, `pf.name` on a user's ask | `diff_r2.py` covers the j forms | open; round 21 |
| **S2** | r2s ([scripting-surface](doc/adr-scripting-surface.md)) | `@@`, search, pipes: address expressions, relative seek, `@@` (audit M10, W60); `/x`, `/`, `/w`, `/v` (audit M11) | none stated | open; round 21 |
| **S3** | r2s | Shell hygiene: `q <n>` exits n, `q!` (audit W61); `ax` and `axf` as radare2 has them, one error prefix (audit M20) | no exit status 101 on any hostile run | open; round 21 |
| **CL** | `r2sleigh-cli` | `compile` reads its input (audit W51); `test-arch` and `run --action dec` (audit M21); a spawn test (audit T13) | none stated | open; round 26 |
| D56 | r2engine query inputs; r2s | User facts (rename, retype, comment, save) as query-database inputs with a `Basis` (ADR first); `j` on every verb (now **S1**'s); an agent skill whose verbs a test checks; a thin MCP server; an agent bench of about 30 questions; an i386 equivalence target; cited Windows API rows; library identification by structural hashes; demangling as a `Symbol` hint | a date per item | open; backlog |
| D407 | r2s `tests/db` | `afi` on a body no walk finds returning has no `tests/db` golden for `noreturn: unproven (no return reached)` | a `ud2` fixture and its `afi` golden | open; round 21 |
| D707 | r2s; r2s-tui `theme.rs` | The terminal grid holds at any width: a reported width of 0 keeps the mnemonics (`theme::columns`), and 80 columns lay out | `crates/r2s/tests` at widths 0, 80 and 160 | open; round 21 |

r2s-tui
-------

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| **V7** | r2s-tui | Visual state from engine facts: panes ask FS's containing-function queries (audit W59); seek moves the decompiler pane; pane switches keep the seek (audit W57); one screen at any typing speed; terminal restore; `scr.color`; the xrefs pane keeps `axt`'s caveats (audit M19); requests cancel through D689 | a scripted key run settles to one screen across 5 speeds | open; round 21 |
| **V1** | r2s-tui | V1 the worker asks **Q**; V2 themes; V3 hints and palette; V4 linked cursors; V5 `agf`, `agc`, `agx` off the UI thread; V6 annotation as user facts (after D418); E `ae`, `ar`, `aer`, `aes` over `r2il::eval`; A the agent surface | none stated | open; round 21 (V6 after D418; A in the backlog) |

Gates, CI and build
-------------------

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| **GT** | scripts; CI | Gates grade what they claim (D30, D31): a full-corpus certification tier, a pass-level `r2il::eval` differential, residual position memory (audit T1), the DWARF route (T5), `ir iz iee i f` (T4), a calls ratchet, counted x86-64 (D343) | every confirmed audit row a gate could catch is caught by one | open; round 26 |
| **G0** | scripts; CI | Gates real: a timing verdict where the base refuses and the head renders; tests on `[profile.ci]` (audit T15); nextest timeout (T16); the Dylint lock committed and its tools pinned (T17); per-allocator features (T9); unittest discover (T11, T18); rendered C in artifacts (T22) | none stated | open; round 26 |
| **W** | CI sweep ([sweep](doc/reviews/2026-10-real-binary-sweep.md)) | Real-binary sweep: coreutils and zlib with DWARF as a CI gate against radare2, objdump and DWARF; its discovery exits are **FS**'s | the sweep runs in CI | open; round 26 |
| **BD** | build | Build cost: an iter profile (audit B6); per-processor spec units (B8); thin LTO or dist in the README (B9); unused dependencies (B10) | a clean release critical path under 4 minutes on a quiet machine | open; round 26 |
| **PF** | r2engine; r2ssa | Performance foundation: the C++ heap reported beside the Rust heap peak (audit P27); one arena per function, with **F2** | none stated | open; round 24 |
| **Hygiene** | various | `string_literal_for_value` deleted; `samply_collapse.py` keeps the impl type; README, BUILDING, command-gap and equivalence README truthful (audit M22); generated status (D51); file-length ratchet; pinned containers; macOS arm64 equivalence | none stated | open; round 26 |
| D38 | `census.py`; equivalence | The cost verdict counts retired user-space instructions; wall time is a hang guard, except wall at a pinned W = 64, graded by D690 (OR2). Open: the stack-exhaustion exemption through a sibling-call build; the x86 gcc-O2 `a` shard's 25 s margin | `census.py --measure instructions` | open; round 26 |
| D44 | `scripts/oracle_breadth.py` | Oracle breadth ratcheted per spec (x86-64 117 of 1,513, AArch64 489 of 783); the uncovered count only falls | `scripts/oracle_breadth.py`, not in the tree yet | open; round 26 |
| D45 | cargo mutants | A prover has a mutation target: `tail_count`, `save_area`, the stack-guard scrub, `result_calls`, the cycle fixpoint; added by the 2026-11-30 re-plan: `settle` (D693) and the `Arity` fixpoint (D694); the A1 containment mutants (D730, built) | each survivor killed or listed with a reason | open; round 26 |
| D46 | nightly job ([measurement-discipline](doc/adr-measurement-discipline.md)) | Moves are separated from noise by paired tests: a nightly pinned sample, McNemar and sign tests, Holm-adjusted; timing as A/B in instructions | the nightly job | open; round 26 |
| D47 | `tests/decbench/mined_set.py` | A type or layout change records improved and worse per project; `mined_set.py` splits mining from held-out; next: PR gate and nightly, F1s, timing | the `mined_set.py` pair | open; round 26 |
| D48 | census classifier | The census audits its own hunks: the classifier clears a hunk only where it checks equivalence; a bless needs zero unclassified hunks | the classifier | open; round 26 |
| D51 | generated status table | Published numbers come from the gates: "where this stands" generated, a clean rate beside rendered | the generated table | open; round 26 |
| D57 | CI; process | The loop reaches the field: at most 8 open stacked PRs, merged bottom first; a red nightly opens an issue within 24 h; artifacts off contabo; a release binary per tag; a fuzz and sanitizer gate | review | open; round 26 |
| D66 | `tests/decbench/run_gate.py` | A DecBench run that loses rows fails (exit 71); the backend checkpoints by time. Next: a host run of bash with the 30 s backend | `tests/decbench/run_gate.py` | built in part 0d4c33d9c; open part; round 26 |
| D67 | DecBench | DecBench-ranked fixes after D65 and D66, each with a measured ceiling; large functions, switches, compound conditions and type caps deferred | D47's columns | open; round 26 |
| D69 | `tests/equiv`; `certify_render.py` | A function a change moves is executed against its base on real binaries: a changed-function differential and an uninitialized-read sweep, each with a failing control | both in CI | open; round 26 |
| D70 | `scripts/mutants_d70.py`; r2engine `json.rs` | The soundness gate grades typed-values changes (built). Open (a): `pddj` states no `Basis` for a parameter or return, so the gate cannot mark by grade | `marked_by.basis` counts on hashes -O0 | built in part; open part; round 20 |
| D82 | source-gold scripts | Source-gold places a parameter by DWARF's entry register; ms_abi and clang builds graded | `differential_truth.py` on abi.gcc.O2 | held: on D71; round 26 |
| D84 | source-gold scripts | Source-gold counts a parameter the engine adds (invented beside missing) | grep's insert | held: on D71; round 26 |
| D85 | `tests/equiv`; DecBench | The equivalence gate and DecBench place functions with `Dwarf.placed(starts)`, so 39 split functions are placed | 1,656 call specs unmoved | held: conditional; backlog |
| D86 | baselines | A baseline holds no recovery floor and no refusal ceiling | the shim test with a floor | held: first change that lowers `functions_recovered`; backlog |
| D90 | source-gold and DWARF scripts | A discontiguous function's entry is its first range, even when the cold part is a FUNC symbol listed first | a hand-built range list | held; backlog |
| D91 | source-gold scripts | Plain `char` graded by a rule, so `char*` stops being a silent pointee row | `test_differential_truth.py` Buckets | held: on D71; round 26 |
| D92 | source-gold scripts | The soundness number D71 and D73 gate on | one line of the D71 test | held: on D71; round 26 |
| D93 | `spec.py`; `c_types` | One reader of the DWARF type graph for `Dwarf.type` and `c_types.from_dwarf` | `spec.py` and `c_types` read one graph | held; backlog |
| D94 | `c_types` | `_Atomic int *` and `va_list` graded | a `c_types` test each | held: on D91; round 26 |
| D95 | source-gold scripts | Source-gold grades a declared struct pointer by its tag and refuses builds it states no ABI for | a RISC-V build exits 2 | held: with D93; backlog |
| D207 | scratch-void gate | AArch64 scratch voids on an arm64 DWARF sample, where X0 is an input | D203 (history) on the sample, 0 false voids | open; round 26 |
| D247 | scratch-void gate | An arm64 DecBench sample for the scratch-void gate | D203 (history) on the sample exit 0, 0 unnamed false voids | open; round 26 |
| D248 | scratch-result ADR | gcc's arm64 canary registers measured | counts in the scratch-result ADR | open; round 26 |
| D277 | `scripts/s35_clauses.py` | S35's gate clauses run base against head; a failing clause opens a row at its owner | `scripts/s35_clauses.py` | open; round 26 |
| D280 | maintainer | The result side's "Decided, pending" 1 to 5 answered by the maintainer, then the exit bar run once (ruling OR16) | recorded answers | open: ruling; round 26 |
| D343 | `tests/equiv` (`rt/qemu_count.c`) | Counted equivalence baselines: aarch64 counted under plugin qemu (built 9f02ab662). Open: x86-64 on a host that counts | `CostTests` | built in part; open part; round 26 |
| D463 | `scripts/premise_truth.py` | A premise truth gate grades D468's candidate sets against DWARF twins with equal build IDs; no asking script, no recorded answers (ruling 2026-11-16) | outside printed per kind (`scripts/premise_truth.py`, not in the tree yet) | open, after D468; round 26 |
| D467 | `r2engine::query::replay`; `scripts/run_refuter.py`; r2s `pdie` | Run-based refuter: replay `pdd`'s lift with `r2il::eval` under `REPLAY_BUDGET` (2^22 ops, a refusal past it); step 1 built. Open: `test_run_refuter.py` in no CI job; step 2 is D532 | 0 refuted on the recorded functions | built in part; open part; round 26 |
| D490 | `scripts/diff_r2.py` | The differential gate grades `afl`, `afb`, `afi`, `afv` and `axt` from one `aa` session per tool on the `elf` corpus, with witnesses, each class judged | `diff_r2.py` over the ELF bins, every analysis-verb disagreement judged | built (rounds 12, 16); open part: D503 to D514's classes stay recorded until those rows land; ieee.elf's 18 FDE entries judged on CI's GNU objdump; Mach-O and PE still on the 7 old verbs; round 26 |
| D532 | scripts (refuter, qemu) | D467 step 2: the rendered C replayed on step 1's recordings; `pdie` missing from AGENTS.md's maintainer list | 0 refuted on the recorded functions | open; round 26 |
| D690 | `scripts/census.py`; `stats_baseline.txt` | Cold latency is graded: vim `afi; pdd @ 0x1d52a0` and bash `pdf @ 0x1e1d0` join `TIMED`'s pumasim and 0pack cases; instructions at W = 1, and wall and RSS at a pinned W = 64, fail on a rise (OR2) | census times the four; counts held exactly | built r19-d690 (round 19); qemu counts in CI unmeasured |
| D698 | `scripts/quality-gate.sh`; CI | The local bar is CI's: `quality-gate.sh` runs Dylint as CI does (`--lib --bins`), machete's findings are fixed or allowed with a reason, and CI calls the script | `quality-gate.sh` exits 0 on master; the CI job invokes it | built r19-d698 (round 19) |
| D699 | `tools/dylints/r2sleigh_lints` | Every Dylint predicate names live code: the 78 of 84 `fn X` predicates naming deleted functions become structural predicates or are deleted | a test fails when a predicate names no item; Dylint warnings at baseline | built r19-d699 (round 19) |
| D703 | scripts (census sweep counters) | Readability is ratcheted: casts per statement, helpers per access, gotos and carrier returns over the census sweep fall, or name a cause; one counter per ratchet, named by its script (D700's casts per line is the census sweep's, D30) | a falling-only counter file blessed in CI | open; round 20 |
| D711 | CI | CI keeps pace with the stack: the Timing job split, equivalence shards cached, a docs-only change skips the heavy jobs | median CI wall per stacked PR recorded and falling | open; round 26 |
| D712 | `scripts/diff_r2.py`, `diff_r2_judged.toml` | The differential's baselines ratchet down to the measured counts (`afl` 118, `iS` 216, refused 44 against radare2 6.2.4); stale judgments deleted | the baseline equals the measured counts; no judgment names a value no file holds | open; round 26 |
| D768 | `scripts/census.py`, `scripts/scaling.py`; r2engine stats | `census.py contain` reads counters, not trace prose: r2engine counts `arity_vacuous` and `arity_unchecked` beside `arity_contained`, and one stats parser serves `census.py` and `scaling.py` (three `R2S_STATS` readers in `census.py` today) | rewording an `arity-containment` trace moves no gate; `test_census.py` reads the counters | built; `contain` takes its rows, misses and vacuous checks from `arity_contained`, `arity_uncontained` and `arity_vacuous` (`Uncontained::is_vacuous`, r2ssa) and `arity_unchecked` is counted beside them; the trace only names entries for `afl`'s per-function marks and the miss listing; `census.printed_stats` is the one `R2S_STATS` reader (`scaling.py` imports it); `contain --unchecked` over the 324 ELFs of radare2's test/bins/elf that r2s opens prints byte-identical output before and after (105,472 rows, 63,058 vacuous, 28 misses, 34 panics); the stats baseline gains the two counts, and holds `arity_unchecked` alone; `afl`'s per-function marks still read the trace, as only its lines name the entry a check was for (rows count checks, 105,472 of them for 105,411 functions), and they are report-only, moving no gate; round 19c |
| D769 | CI; `scripts/`; `tools/dylints` | Leftovers are caught at the PR, not by audit: cargo-mutants over each PR's diff lines; a doc-identifier checker (every backticked identifier in `doc/adr-*.md` and ROADMAP names live code or is marked history); `unreachable_pub` and a workspace unused-`pub` check; ast-grep rules for the AGENTS.md anti-hack list; clippy `allow_attributes_without_reason` | each check runs in CI and fails on a seeded case; the round-19 audit's classes (test-only `pub`, dead doc identifiers, unreasoned allows) at 0 | open; round 19c |

Built rows whose gate is open (no test was red on the parent); each needs an engine-level test that fails without it:

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| D365 | r2ssa | A frame address handed to a direct callee escapes only upward, by `callee_reach_at` under the site's model | `a_reach_that_moves_no_decision_keeps_the_build`; no engine test restates into a moved decision | built adaef5bf0; gate open; round 26 |
| D382 | r2types | An argument handed to an unknown call keeps an empty `SummaryArgEffect`; r2types reads proven bits only | `a_handed_on_argument_is_no_pointer_or_out_param_evidence`; no engine-level trigger | built 8d183db39, superseded by 97e57ed19 (D411 deleted the field it added); gate open; round 26 |
| D389 | r2ssa | A promoted stack argument is found by entry offset in `O(log n)` | none red on the parent | built 37bd70411; gate open; round 26 |
| D390 | r2ssa | One `SiteModels` for rename, the frame walk, `callee_write_spans` and `call_reads` | `SiteModels` unit test; no engine test | built af3b87473; gate open; round 26 |
| D393 | r2ssa | `Reads.cancelled` names each cancelled register, at most two | a unit test only | built 86cdcdad3; gate open; round 26 |
| D396 | r2types | `apply_main_signature_override` deleted | `main_name_keeps_its_stated_signature` passes on the parent | built cd3c0874c; gate open; round 26 |
| D397 | r2ssa | The frame walk's opaque points are an `IdMap<OpId, _>` with an O(1) unplaced flag | none red on the parent | built 6e3250060; gate open; round 26 |
| D398 | r2ssa | The frame walk's other costs, each `O(log n)` or once per walk | none red on the parent | built 6e3250060; gate open; round 26 |
| D400 | r2engine | One held `OwnerTakes` per `(owner, thumb)` | none red on the parent | built cb80a1d54; gate open; round 26 |
| D408 | r2engine | A three-member forwarding cycle whose first member a cited slot reads decides `ForwardCycle` after the read joins | an engine test; `aa` census and equivalence moves unread | built 49207be36; gate open; round 26 |
| D426 | r2ssa | Rescans R2 to R5 bounded; R4's virtual phis dropped | R3 against the path union on 200 random graphs; no D417 meter replay, and R3's and R4's counters pass on the parent too | built 5b39265a8; gate open; round 26 |

Memory places and records
-------------------------

[memory-places](doc/adr-memory-places.md). Round 18 graded on DecBench (2,621 functions): body loads 34,819, body stores
20,361, residual sites 7,282, typed address sites 4,721, 0 invented C. The typed address counter grades D642 (history) to D645,
D649 and D652; loads and stores grade D653 to D657. Each number carries its source: traced, parsed, estimate or unpinned.

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| D640 | `scripts/memory_sites.py` | The memory gate counts body sites only (built 5f39d32a6). Open: a census ratchet needs `pddj` records, since `census.py run` writes `pdd` text; it waits on D724 (the census reads `pddj` fields) | the script's test on one committed `pddj` record; output moves 0 | built round 18; open part waits on D724; backlog |
| D645 | r2types | A cycle that record class identity closes through a phi is a recursive record; a cycle a meet invents still refuses | typed addresses up to 1,039 more; a lattice proof harness | open; round 23 |
| D649 | r2types; r2dec | `Constraint::Element`: one scaled term with an inner offset below the stride spells `&p[i]`, `&p[i].f_K` or `&p->f_b[i]`; `IndexPastStride` refuses (extends D360, D362) | typed addresses 1,422 to 1,549 more; layouts tests | open; round 23 |
| D652 | r2ssa interproc; r2engine | `dereferenced_args` states the `(offset, width)` spans of a callee's own accesses; the caller declares the callee's record or spells a cast; cold `pdd` equals `aa; pdd` | typed addresses up to 1,223 more (unpinned); D573's golden count | open; round 23 |
| D653 | r2abi rows; r2engine declared; r2types; r2dec render | stdio and getopt data objects get cited rows; a declared-width access via a COPY relocation is an lvalue. `optarg`/`optind` built (177 of 995 sites). Open: `stdin`, `stdout`, `stderr` (`FILE *` opaque tag) | data type refusals 318 to 0; a negative test at another width | built in part; open part; round 20 |
| D654 | r2ssa `frame_reach`, `slot_promotion` | An unplaced frame address refuses only the objects it may be based on, out to its escape run; an unknown base refuses the whole frame. Stopped on step 0: the probe moved nothing; the largest class is D674's | 4,648 sites in 102 functions leave the whole-frame refusal; loads plus stores down 895 at least; `frame_agree.py`; equivalence | open: stopped; round 23 |
| D655 | r2ssa; r2dec | A kept frame object is declared by name (D647); an lvalue where every reach is proven inside, else a byte array sized from `frame_ceilings` | with D654, loads plus stores down 895 to 5,317 of 9,392 (does not hold: at most 13); named frame objects counter; equivalence | held: on D654 step 0's kept-place table; round 23 |
| D656 | r2engine | Step 0 done: 914 DecBench sites on 72 `.bss` cells are one-width constant-address cells; reading the reference index's widths costs +46% cold pumasim, +41% cold 0pack, +109% pumasim `aa; pdd` | a committed table; cost within the timing gate or a named cause; output moves 0 | open: step 0 done; round 20 |
| D657 | r2engine `GlobalObjectFacts`; r2dec spells | An unnamed global is `g_<addr>`, an lvalue only where D656's predicate holds, naming `Premise::ClosedWorld`. Held: needs a program-wide access fact that lists no body (the reference index is over the 2% stop) | 6,769 sites named; loads plus stores down; timing; peak RSS | held: cost; round 20 |
| D666 | r2ssa `boundaries.rs` | A call whose argument slot may hand on the caller's input (`MayHandOn`) states its boundary, so the 637 registers it defines render with the call | DecBench gap residuals down by the sites whose call renders; `may-hand-on` call gaps down; 0 invented C | open; round 20 |
| D668 | r2ssa call boundary (item **P7**) | An indirect call reading its count from registers (`CountFromRegisters`, 198 sites) states its boundary from the convention's argument registers live at the call | the 198 sites and call gaps fall; equivalence 0 moves | open; round 20 |
| D669 | r2engine arity floors | A call to a function whose arity is a floor (`Floor`, 120 sites) renders once the callee's arity is proven (D694 settles arity) | 120 sites down; floors 836 down | open; round 20 |
| D670 | r2ssa `address.rs` | One owner for load-rooted addresses: `address.rs` states the affine form of every load-rooted address; `memory_places`' loaded-root column becomes a view of it (HACK-7) | `MemoryPlaces` output equal before and after; `O(V)` | open; round 23 |
| D671 | r2dec render | A span the record states (D643 (history)) is spelled at its member's address for every width; a 128-bit access spelled through a path reading no member cell (the term width half is D725's) | the engine test's 16-byte copy prints `&arg0->f_0`; no other line moves | open; round 23 |
| D674 | r2ssa `frame_reach` | An escaped or derived frame address reaches down only to its object's base; promotion reading the seal's run needs that premise (an address escapes at or above its object's base) and a user ruling | loads plus stores down, pinned by a probe before code; equivalence | open: ruling OR13; round 23 |
| D675 | r2ssa `frame_reach`; interproc callee writes | A call's write area over a place a later load reads keeps it in memory (2,747 sites in 357 functions); step 0 names which callee statement each area comes from | the step 0 table; then loads plus stores down | open; round 23 |

Hack ledger
-----------

Open hacks ride with their owners' rounds; the closed hacks 3, 4 and 6 are in history. Hack 1 is closed and stays for the class left open in D425 and D433.

| # | Owner | Hack | Closes when | Status |
|---|-------|------|-------------|--------|
| HACK-1 | r2engine `Placement` | `Placement::reads` passed `stated = true` with no citation check; the same class stays open in D425; D433's `counted_reads` checks no `Citation` (unverified) | closed; its class closes with D425 and D433 | closed by D410 (history) (3926b190b) and D411 (97e57ed19, a00158681) |
| HACK-2 | r2ssa; r2engine `walk.rs` | The two-round rule accepts self-call writes only if round 2 equals round 1; D414 holds its deletion (no-go on D23). A write cycle has 3 owners (`own_rounds`, D441's (history) seed check, `Assumed::writes`); `a_result_cycle_and_a_write_cycle_state_one_answer` holds the last two equal; a cyclic component's writes are a one-shot `cycle_seed` check (`program/writes.rs:128`), measured in round 20 by D736 | no row; proposal: a self call as a one-member `IncomingWrites` component, `own_rounds` deleted | open |
| HACK-5 | r2types; r2dec (D350) | Wrong prototypes printed as fact: 8 wrong facts in 30 functions, all prototype or global types | `extern_agree.py` reads 0 cross-caller pairs; source-gold | open |
| HACK-7 | r2ssa `address.rs` | Two affine walks of a load-rooted address: `memory_places.rs`' loaded-root column walks what `address.rs` walks | D670; `MemoryPlaces` output equal before and after | open |
| HACK-8 | r2types; r2ssa | `certified_parameter_pointers` reads D643's (history) records beside the solve instead of folding in, so two readers state a parameter's pointer | D643's (history) deletion list; D74 | open |

Judged golden moves
-------------------

These records differ from master and are correct; they are not regressions. Each was bisected to its bless commit; the
full records are in `git show 10c75bd2:ROADMAP.md`. Classes: P proof line, G gained fact, S spelling, U unproven, H
header, L line class, N names, R rails, C columns, A arguments. The regression count stands at 10 (5 X for D453's Slid
images, 3 I, 1 V, shapes `main` for D378); it falls as those rows restore their records.

| Class | Records | Row | Commit |
|-------|---------|-----|--------|
| P | branchy, hashes, rv `main` records: D227's (history) closed-world decision rests on `UbFreeSource`, now named | D227 (history) | e508c86bb |
| G | syscalls_static_O2 `0x401050`: the integer lane states a proven result | D440 | 7d5ba5984 |
| G | `register_tm_clones` in 7 records: only entry is a loader call reading no result | D445 (history) | c14a75b3a |
| G | cmd `member_calls`: a DWARF member call named | D359 (history) | e508c86bb |
| P | 104 tests, 590 lines: a constant shift guard folded or `>> 0U` removed | D540 (history) | e70cdf19b |
| P, G | 7 tests: the frame-isolation clause; a loop counter promoted past an indirect call | D471 | b22bd05e2 |
| P, G | 5 tests without `aa` print the closed answer, each equal to the parent's `aa; X` | D573 | D573 |
| P | cmd `relocatable`: the `ret` states its result unproven as `afi` does | D584 (history) | D584 (history) |
| S | 6 tests, 37 lines: note spelling (basis behind `asm.proof`, mark cell, refusal words) | D567 (history), D579 (history) | D567 (history) |
| G | 8 tests, 112 lines: shift pairs print `r2sleigh_rotl32/64` (rule `shift.rotate`) | D473 | rd14-output-2 |
| G | 3 tests: a 3-test equality chain prints as `switch` | D474 (history) | rd14-output-2 |
| G | DecBench 12 functions: a `cmp` literal is a proven constant again, so D474 (history) prints `switch` | D650 | rd17-render-rest |
| S, P | 10 tests, 29 lines re-blessed on the merged round 14 tree | D573, D579 (history), D592 (history), D584 (history) | rebuild-design-14 |
| U | 75 tests: a closed-world result word becomes `r2sleigh_carrier_uN` or `r2sleigh_result_uN` with its cause | D610 | 1fb4bdb89 |
| P | 4 tests, 7 lines: the premise mark leaves notes resting on no premise | D592 (history) | D592 (history) |
| S | cmd `opcodes`: `ao` gains `notes:`; 3 tests: `aoj` gains `"notes":[]` | D582 | D582 |
| N | 3 tests: mangled names printed as c++filt prints them | D574 (history) | D574 (history) |
| R, C | 10 tests, 330 lines: rail and flow lanes | D565 (history) | rd15-listing |
| H, A, R | 5 tests, 83 lines: header, span and gap rows, the args floor mark | D566 | rd15-listing |
| P, N | 3 tests, 14 lines re-blessed on the merged round 15 tree | D592 (history), D574 (history) | rebuild-design-15 |
| U | 4 tests: a combined parameter 0 becomes `r2sleigh_unproven_u64` | D610 | D610 parameters |
| H | 10 tests: the survey counts every opaque call and unresolved dispatch | D619 (history) | rd16-cost-index |
| H | 3 tests: padding no walked body holds reads `? N bytes in no block` | D622 (history) | rd16-cost-index |
| H | 3 tests: the `*` result line rests on the closed world | D566 | rd16-cost-index |
| G | 2 tests: the `__libc_start_main` stub named from its slot | D636 (history) | rd17-stubs-frame-pads |
| L | 61 tests: four local-class moves; equivalence decides semantics | D470 (history) | rd17-classes |
| S | cmd `posture`: a shared object states no `static` row | D663 (history) | D663 (history) |
| G, U | DecBench 548 functions: lvalues, formals at homes, typed member addresses | D653, D546 (history), D661 (history), D643 (history), D644 (history) | round 18 exit |

Rejected, no row
----------------

Rulings: RM-* the math designs, RF the foundation ranking, AWB the ABI write-bound judgement, R6 and R7 the round
rulings (2026-11-14 to 15); "draft; not ruled" marks the rebuild draft's drops, which wait on OR26.

| Candidate | Why | Ruling |
|-----------|-----|--------|
| Dispatch Stage B (incremental re-seal) | missing per-body facts, an incremental-equals-cold proof, a ComesBack cycle answer, RSS | RM-dispatch |
| Build-key rule 3 (held raw SSA) and its RSS fallback | a memo of an unpriced stage; a runtime cap | RM-buildkey |
| Relift heap worklist | 7 fewer walks against 28 required; the lazy variant is D354 | RM-relift |
| Build grade under `aa` alone | one key with two answers by session history breaks fresh-open identity (D153 (history)) | RF ruling 1 |
| early-cutoff as named | `db.rs` already cuts off; the firewall is D418 | RF ruling 5 |
| Write-bound rules E and N | no ABI words state the negative fact; contradicts `native.rs:6708`, `:6770` | AWB |
| `R6_RET` (own result read at 4 bytes, 18 functions) | no proof bounds what callers read | R6 section 3 |
| 13 return-expression functions, 7 unattributed sites | no mechanism | R6 section 3 |
| AL rule at indirect calls (2 functions) | psABI line 410 exempts local functions | R6 section 3 |
| `R6_CITE` (`dcgettext`, `getopt_long`, `fflush_unlocked`, `localtime`, `utimes`) | 0 `<< 32` gain after D431 (history); at most 10 floors | R6 section 3 |
| Reuse of 95 of 230 repeated range solves | input equality unverified | R6 section 1 |
| Unnamed +0.046 / +0.065 G (3f84dbe5f) | no design | R6 section 1 |
| 426 walked non-floor chain roots | unexplained | R6 rows |
| 15 functions with no fact | missing a fact | R7 section 6 |
| `R7_LANEDEAD2` | 0 gain | R7 section 2 |
| C1 with C2 (3 joint functions) | hand traces missing | R7 section 6 |
| C4 (cited libexpat handler slots) | needs a cited binding fact and an expat 2.4.0+ header; no number (now D544) | R7 section 4 |
| D428 (history): a call that may return twice keeps the frame | no failing program | rounds 6 and 7 |
| D429 (history): vfold's escaped incoming area bounds its writes (kind V) | not costed | rounds 6 and 7 |
| D430 (history): record the premise behind `StackWrites::arguments()` | options 2 and 3 print C `native.rs:6708`, `:6770` contradict; option 1 moves no metric | rounds 6 and 7 |
| Void in context: rendering a closed-world `Unread` as `void` (the survey's 39 never-assigned reads where a return merges a value with a void call's clobber) | the CW-local A/B made 0 voids; a void true only in the closed world cannot be graded per function by equivalence and weakens two gates; the 39 stay residuals | draft; not ruled (OR26) |
| A generic interprocedural driver, an IFDS solver, a frame value-set analysis | each recovers 0 residuals: floors trace to roots, and D654 measured 0 records from frame precision; IFDS would undo D694's vim cold cut (87.0 to 39.7 s); the shared component solver is D741 | draft; not ruled (OR26) |
| f2 extent mismatch; 128-bit masks; CFI rows for frames | the u128 load never reaches `inside()`; the IR holds Inserts; CFI cannot root SP after alloca | draft; not ruled (OR26) |

Gap rows
--------

The call-boundary rewrite's gaps, cited as "gap G7". Each row has one owner; its state follows its D-rows, and
`scripts/roadmap_gaps.py` (D349 (history)) fails a citation with no row or a state its D-rows contradict.

| Gap | Fact | Owner | Rows | Gate | State |
|-----|------|-------|------|------|-------|
| G1 | `SourceAbove::Zero` and `Sign` producers | r2ssa `lanes` | S24: D322 | `a_body_result_zero_extended_on_every_path_states_zero_above` | closed |
| G2 | 16 x87 header false voids | r2ssa `unheld_lane_written` | S36: D306 | `void_soundness` x87 16 to 0 | closed |
| G3 | an import with an unstated result keeps its signature | r2engine `declared` | S26: D330 | 0pack `declaration-disagrees` 1,221 to 353 | closed |
| G4 | a declaration disputes its body | r2engine decision | S26: D331 | `Dispute { kept: Declared, lost: Body }` test | closed |
| G5 | guard rows past `ThreadSlot` | r2abi `GuardRow` | S18: D243; S27: D257, D258, D259 | canary elided with a binding only | open |
| G6 | per-function `ConventionId` | r2engine `stated_convention` | S20: D249 | `an_ms_abi_function_in_an_elf_places_rcx_first` | closed |
| G7 | 14 effect-accounting refusals after a declared call | r2ssa effect accounting | S23: D254, D333 | the 14 render or name each obligation | closed |
| G8 | closed-world yield 4 of 102 | r2engine `reads` | S18: D241, D242, D243; S18b: D244; Ge: D285 | `void-closed` rises, 0 false voids | open |
| G9 | one seal; `CalleeEntry` cost | r2engine `fates` | S31a: D314 to D317; D226: D286, D287, D288; S31b: D318, D319, D320, D354 | pumasim `0x3b6b20` `aa; pdd` at or under S31b's parent; cold within 0.3% | open |
| G10 | `SiteBoundary.written` read by nothing | r2ssa `site_boundary` | S31b: D321 | `written` and `written_before` deleted, census byte-identical | closed |
| G11 | `_fini` void by a cited row | r2abi `loader_call` | S22: D237, D238, D239; Ga: D240 | the 9 `_fini` print `void` | closed |
| G12 | the proof line's unproven-return count | r2dec | S21: D233 | census names the residual | closed |
| G13 | the closed-world premise as its own clause | r2dec | S21: D234 | `a_closed_world_read_states_its_premise_and_a_cold_render_stays_unproven` | closed |
| G14 | convention views, `callconv` strings, `AdvisoryCallPrototype` | r2source contracts | S34: D273, D274, D275, D276 | the convention-view lint's allowlist at 0 | closed |
| G15 | `reg_type_hints`, `merge_type_hint` | r2engine | S34: D275 | both deleted | closed |
| G16 | AArch64 `extension` override sent upstream | vendor | S35: D278 | the PR linked in `vendor/README.md` | open |
| G17 | stale text (P7, T, four call-boundary rows, ADR status lines) | docs | S35: D279 | none left | closed |
| G18 | cspec `<rule>` elements, Apple `PackedStack` | r2ssa `place` | none | a conformance test per rule | not sliced |
| G19 | gcc's `xor eax, eax` scrub as `Undefined` | r2ssa `stack_protector` | S24: D325 | `a_guard_scrub_a_return_reads_is_the_returned_zero` | refused |
| G20 | S16 exit-bar findings 1, 2 and 4 | r2engine `fates` | S16: D212; S36: D307; S31b ruling: D353 | rv_O2 `0x1430` prints `double avg(...)` | closed |
| G21 | `decide_prototypes` picks the first call by address | r2types | D350 | `decide_prototypes` deleted | open |

Built rows the gap table names, kept here so the gate reads them:

| Row | Owner | Fact | Gate | Status |
|-----|-------|------|------|--------|
| D212 | r2ssa | Per-lane pass-through at a call | result-side tests | built 0d051bc4f |
| D226 | r2ssa | A cold `pdd` prepares a function once where an owner's statement moves its result | `builds.rs` | built 033e1b76a |
| D233 | r2dec | The proof line's unproven-return count counts every return the text shows (gap G12) | census names the residual | built e1ad8b33b |
| D234 | r2dec | The closed-world premise is its own clause on the proof line (gap G13) | `a_closed_world_read_states_its_premise_and_a_cold_render_stays_unproven` | built e1ad8b33b |
| D237 | r2abi | A termination function the container states is a way in whose call reads nothing (gap G11) | the 9 `_fini` print `void` | built 8a8b2bb65 |
| D238 | r2abi | `SourceLoaderRole` deleted | build | built 2038a953e |
| D239 | r2abi | ELF fini array entries take D237's row | `a_pie_fini_entry_named_by_a_relative_addend_is_unread` | built 420eaa7c8 |
| D240 | r2abi | The loader's constructor call is a cited row per C library | `an_unknown_library_constructor_escapes`, `a_musl_constructor_is_void` | built e9a6d36a7 |
| D241 | r2ssa | What caps the closed world's yield on class C is measured: 102 source-void functions over 35 DecBench builds (result-side ADR) | measured | built 94379e515 |
| D243 | r2abi | bionic states `mode_t` and its guard | `cited_rows.rs` | built 6eeae9da2 |
| D244 | r2ssa | Every executable byte has an owner, so the closed world can answer | result-side tests | built 94379e515 |
| D249 | r2engine | A function's convention is what its debug information states | `an_ms_abi_function_in_an_elf_places_rcx_first` | built 9b1494a16 |
| D254 | r2ssa | An unproven machine return reads the registers reaching it | `an_unproven_machine_return_reads_only_the_registers_reaching_it` | built 92c36d569 |
| D257 | r2abi | An AArch64 canary is read from the C library's `__stack_chk_guard`, placed only by a stated binding | canary elided only with a binding (gap G5) | built fe1b0fc6b |
| D273 | r2source | `ConventionModel` answers every register question the views answered | `the_model_answers_every_register_question_its_views_answer`, deleted with the views in a352026da (D275) | built 70243d460 |
| D274 | r2engine | Go's arm64 call effect under Darwin (x18 reserved) | `every_native_model_and_join_builds_with_its_effect` | built cfe420e33 |
| D275 | r2source | Convention views and `callconv` strings deleted (gap G14, gap G15) | `git grep -w` of the deleted names finds 0 | built dcd716c75 |
| D276 | r2ssa | Under `conventions: None` a call reads and clobbers every outermost register | `a_calling_body_without_a_model_clobbers_every_register_and_a_leaf_builds` | built a352026da |
| D279 | docs | Gap G17's stale text corrected | none left | built 865a4bfe6 |
| D286 | r2ssa | Renaming reads and writes an identity in one lookup | output byte-identical | built cb89c7950 |
| D287 | r2ssa | Interface recovery derives the certificates it reads | output byte-identical | built cb89c7950 |
| D288 | r2engine | A cold `pdd` builds a callee once | `builds.rs` | built a5652bbdb |
| D306 | r2ssa | `void` is default-deny at the header (gap G2) | `void_soundness` x87 16 to 0 | built f57e1cb57 |
| D307 | r2ssa | A call no contract states leaves every killed result lane unstated | census | built f57e1cb57 |
| D314 | r2engine | The closed world's result decision is held (gap G9) | result-side tests | built a67e0f640 |
| D315 | r2engine; r2ssa `fixpoint` | Forwarding is solved per strongly connected component on `r2ssa::fixpoint` | result-side tests | built a67e0f640 |
| D316 | r2engine | The closed world's coverage of loader writes is positive | result-side tests | built c832fafd6 |
| D317 | r2engine | The decision reads its supply from the seal that asks | result-side tests | built 5c2b0288f |
| D318 | r2ssa | `RegisterEffects` keyed by (entry, thumb) | `a_deposited_register_effect_renders_as_the_one_asked_directly` | built 4399ad678 |
| D319 | r2ssa | A read past a callee that keeps the lane is the earlier call's read | `a_read_past_a_callee_that_keeps_the_lane_is_the_earlier_calls_read` | built 4399ad678 |
| D320 | r2ssa | `RegisterEffect.kept` is the one owner of what a callee keeps | `a_callee_whose_register_effect_keeps_rsi_keeps_it_across_the_call` | built c172cd4dc |
| D321 | r2ssa | `SiteBoundary.written` and `written_before` deleted (gap G10) | census byte-identical | built b78e0a711 |
| D322 | r2ssa | A body's result states what lies above it (gap G1) | `a_body_result_zero_extended_on_every_path_states_zero_above` | built cd16feae0 |
| D330 | r2engine | An import whose row states parameters and no result keeps its signature (gap G3) | 0pack `declaration-disagrees` 1,221 to 353 | built 69e8525a4 |
| D331 | r2engine | A declaration disputes its body and stays (gap G4) | `Dispute { kept: Declared, lost: Body }` test | built 69e8525a4 |
| D333 | r2ssa | A newly rendered call exposed two effect-accounting defects | census | built 5ad1db441 |
| D353 | r2types | A pointee every access carries as a float is that float (gap G20) | rv_O2 `double avg(double* arg0, int32_t arg1)` | built 3f07e9965 |

Upstream radare2
----------------

radare2 is the differential target ([radare2-function-walk](doc/adr-radare2-function-walk.md)). Each fix is its own pull
request, measured alone. Open pull requests: no pointer for an ARM pc load indexed by a register (#27397), the address an
ARM pc-relative `pld` prefetches (#27398). Open issue: #26992 (`aea` under a failing ARM condition); edge-labelled path
state needs a design first. The merged and closed list is in history.

After the program, each only once its consumers exist: binary diffing over callee summaries, exception-handler recovery
(D152 marks the calls until then), the #65 techniques (switch prover, SAILR idioms as r2rewrite rules, library
identification, Retypd after **P9**), static rewriting, deobfuscation, trace recording.

Not taken, each against a rule (command-gap sections 2 and 3): shell escapes and file-system verbs (`!`, `rm`, `o`, `prj`);
analysis triggers and hand-made functions (`aa`, `af+`; discovery owns them); zignatures (`z`; a name-owned summary); `tk`
(a stringly store); hints (`ah`; a second owner for a derived fact); the assembler (`pa`, `wa`); custom graphs (`agg`);
`ab` (a flag on `afb`); `as` (debugger work, [debugger](doc/debugger.md)).

Standing debt
-------------

Each item has an owner and no row yet.

- A reload certified as the stored value binds as a copy of the stored temporary in three census functions (item **D**).
- Partition-first's conservatism (read closure, `CallRestore`, return carrier, call-use reads) and the semantic-kernel ADR's rewrite fold into **D**'s ADR.
- Listing claims follow the demand release, valid only for the function's meaning; annotations must read the index before it (**F2**).
- `def_use_graph` seals a raw function to answer a listing (F2.1, in **LX**).
- `seal_body_proven_interface` rewrites the format parameter after the build (**C**, C1).
- Entry condition flags cannot be booleans until the specification carries a flag fact (**LS**).
- `StackObjectRefusal::ParameterHomeWidthMismatch` is shown genuine or deleted (**P4**).
- Address-proven formals change no test or census function: **P7** proves their use or deletes them.
- x87 80-bit floats refuse ([floating-point](doc/adr-floating-point.md)).

Issues
------

| Issue | Fact | Owner |
|-------|------|-------|
| #47, #50 | one liveness model in r2ssa; consumers remain | **F2** |
| #58 | widths fixed; pointee types open | **P9** |
| #61 | 85 of 98 traps | **P4**, **P7** |
| #63 | fixed on CI | close after review |
| #65 | slice library and switch prover landed | after the program |
