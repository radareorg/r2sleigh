# Survey gaps, measured on 459a282d5 (round-19c)

The shell was built as CI builds it: `cargo build --profile ci -p r2s --features sleigh,oracles`, saved as
`gaps/bin/r2s-459a282d5`. Commits from before D770 have no `oracles` feature, so they were built with
`sleigh` alone.

The host is Ubuntu 24.04.5, with gcc 13.3.0, clang 18.1.3 and aarch64-linux-gnu-gcc 13, which is the same
toolchain as CI's image. The host rebooted once mid-run. The aarch64 equivalence run started again from
scratch, and everything else resumed from what was on disk.

## Results

| Gap | Result | Verdict |
|---|---|---|
| 1. aarch64 equivalence | 828 records: 744 equal, 63 residual-trap, 20 unsupported, 1 slow. `merge_shards.py --baseline tests/equiv/baseline-aarch64.json`: **828 baseline records held, 0 moved** | Green, and identical to the baseline |
| 2. DecBench | Built from the public repo (noelo-lab/decbench 991098685) with host gcc 13.3, then measured. D659 gap residuals: **1,304** (1,390 in D659). extern_agree: **19 callees declared two ways** (ROADMAP says 11), 343 of 6,325 pairs differ (440 of 6,319 then), 23 declaration-disagrees (30 then) | Measured. The population and toolchain differ from the original (see below). The 59/24/20 counts cannot be rebuilt |
| 3. D740 false escapes | **bash 15, vim 14** (17 counting 3 import stubs). r2s's own `Escapes`, instrumented, agrees exactly with an independent model. The row's 19/40 **do not reproduce**, although `stored_words` has not changed since 2026-11-13 | Real but smaller than stated. The row's numbers need restating |
| 4. Source-gold recovery 0.373 to 0.216 | Same at 459a282d5 and at origin/master 240c29990, so it did **not** move in 19c. All 8 correct-to-marked facts moved in one commit, 9232da795 (S29/D265, PR #393, 2026-11-13). doc/adr-call-boundary.md:1355 records this ("hashes 19 to 11"). The baseline was never re-recorded because the gate ratchets only silent errors | **Deliberate, plus a stale baseline**. 6 of the 8 facts carry no sign evidence. 2 are missed facts (marked, not wrong): owner r2types sign inference (D156) |
| 5. libarm64.so coverage | radare2 at the CI pin e2b569007a: `aaa` finds **85** functions (`aa` finds 10, after `aap` 78, after `aac` 85). The installed 6.2.3+ finds 55; ROADMAP names 6.2.4's 55. r2s `afl` finds **10**. Of the 75 missing, **73 are FDE starts** (107 FDEs) that r2s never reads, because r2image takes CFI only from a section named `.eh_frame`. This binary has no section headers, only PT_GNU_EH_FRAME | The main cause is an **r2image CFI gap**, not the jump tables |

## 1. aarch64 equivalence

**Tools.** qemu 8.2.2 was built exactly as the `aarch64-toolchain` job builds it: same tarball and sha256,
`--target-list=aarch64-linux-user,x86_64-linux-user --enable-plugins --disable-system --disable-tools
--disable-docs --disable-werror`. It lives in `tools/qemu`, with the source in `tools/qemu-src`. configure
needs `--python=/usr/bin/python3` here, because linuxbrew's 3.14 has no distlib. The harness builds the
counting plugin (`scripts/qemu_insns.c`) itself. The cross gcc and `libc6-dev-arm64-cross` were already
installed.

**Command:**

```
tests/equiv/run_equiv.py --r2s gaps/bin/r2s-459a282d5 --target aarch64 \
    --emulator tools/qemu/bin/qemu-aarch64 --measure instructions --jobs 32 --out gaps/equiv-a64
```

This runs every source in one process instead of 18 shards; the population is the union of CI's parts. The
result was then merged against the baseline with `merge_shards.py`.

**Counts by configuration.**

| Configuration | equal | residual-trap | unsupported | slow |
|---|---|---|---|---|
| clang-O0 | 126 | 10 | 4 | 0 |
| clang-O1 | 122 | 12 | 3 | 0 |
| clang-O2 | 123 | 10 | 3 | 1 |
| gcc-O0 | 132 | 4 | 4 | 0 |
| gcc-O1 | 121 | 13 | 3 | 0 |
| gcc-O2 | 120 | 14 | 3 | 0 |

**Residual-trap records by the cause of the trapped site** (`tools/equiv_trap_causes.py`). The script reads
the record's `residual_cause`. For a call gap, or a value gap beside one, it also takes the call's refusal tag
from `pddj` on the graded stripped build.

| Cause | Records |
|---|---|
| unproven return (D721) | 25 |
| floor callee (D669) | 10 (every one is `main`) |
| may-hand-on (D666) | 8 (`shape_function_pointer`, `table_dispatch`) |
| indirect call (D668, count-from-registers) | 5 |
| unadmitted argument | 3 |
| TermNotSpelled | 3 (`shape_byte_indexed_buffer`) |
| switch-table / unresolved indirect branch | 3 (review `dispatch`) |
| variadic | 2 |
| held from entry | 2 (manual_limits `state_machine`, `table_walk`) |
| never-assigned | 1 |
| slot-skipped | 1 |
| tail | 0 |

Of the 25 unproven returns, 11 are the baseline's "x0 handed back as entered" cases (narrow8/narrow64,
inverted_goto, and_chain_effect, inverted_void). The x86 survey classifies those as held from entry.

The per-record list is in `gaps/equiv-a64/trap_causes.txt`. The run's records and the proposed baseline are
in `gaps/equiv-a64/`.

## 2. DecBench

**What it is.** DecBench is a public benchmark (github.com/noelo-lab/decbench). Its dataset is hosted on
huggingface.co, which was unreachable from this host (connection reset). PyPI's file host was also
unreachable, so `pip install -e` of decbench's dependencies failed.

The sailr projects were therefore compiled with `tools/decbench_build.py`, which replicates decbench's
`pipeline/compile.py` per project TOML: release tarballs, base flags `-g -fno-builtin -save-temps=obj`,
and O0, O2 and O2-noinline (`-O2 -fno-inline`). The output is `gaps/decbench/tree/<opt>/<project>/{compiled,stripped}`,
the layout `history_gate.py --decbench` and `mined_set.py` read.

Projects built: bzip2, diffutils, findutils, grep, gzip, libexpat, zlib. Bash was not built.

**Population.** Targets are the DWARF `low_pc` of each source function, as the README's protocol says.
O2 plus O2-noinline, without bash, gives **2,757 functions (2,745 rendered)** against D659's 2,621. The
difference is mostly zlib: every zlib binary is counted (example, example64, examplesh, minigzip ×3,
libz.so), and decbench's own binary selection is not reproduced.

The toolchain is the host's gcc 13.3. The original runs' compiler is not recorded in the repository.

**D659's gap residuals.** `tools/decbench_gaps.py` rebuilds the uncommitted trace from `pddj` alone. Each
`ValueNotComputed` or `EffectNotRendered` residual is joined to the call gap at the same instruction (the
marker's `at 0xADDR`) and classed by that call's refusal tag. 0 residuals were left unjoined, as in D659.

| Call refusal | VNC | ENR | Sites now | D659 |
|---|---|---|---|---|
| may-hand-on (D666) | 444 | 110 | 554 | 637 |
| import-undeclared (D667) | 183 | 42 | 225 | 222 |
| count-from-registers (D668) | 156 | 44 | 200 | 198 |
| variadic-count (D464) | 45 | 140 | 185 | 177 |
| arity-floor (D669) | 92 | 14 | 106 | 120 |
| count-register-set | 18 | 2 | 20 | 20 |
| slot-skipped | 11 | 0 | 11 | 16 |
| declaration-disagrees | 0 | 2 | 2 | – |
| declared-argument-unreached | 0 | 1 | 1 | – |
| **Total** | **949** | **355** | **1,304** | **1,390** |

**`scripts/extern_agree.py`** over all 34 O2 and O2-noinline stripped builds: 343 of 6,325 pairs differ,
**19 callees declared two ways**, 23 calls refused as `declaration-disagrees`. The log is in
`gaps/decbench/extern_agree.log`.

The 19 callees are spread across these builds:

| Build | Callees declared two ways |
|---|---|
| bzip2 O2 | 1 |
| find O2 | 4 |
| grep O2 | 3 |
| xmlwf O2 | 1 |
| find O2-noinline | 2 |
| grep O2-noinline | 1 |
| gzip O2-noinline | 1 |
| xmlwf O2-noinline | 1 |
| example O2-noinline | 1 |
| example64 O2-noinline | 1 |
| libz O2-noinline | 1 |
| minigzip O2-noinline | 1 |
| minigzip64 O2-noinline | 1 |

zlib's duplicate builds account for 4 of the 19. This population is not the D661 one, so 19 against 11 is
not a like-for-like regression claim.

**The survey's 59 / 24 / 20 cannot be rebuilt.** information-recovery 1.5's classifier lived in an
uncommitted `scratchpad/na/`, over a survey corpus (rust_full, toybox, pigz and others) that is not in the
repository.

The nearest proxy is DecBench's never-assigned residuals, by type:

| Type | Sites | Functions |
|---|---|---|
| u64 | 2,708 | 549 |
| u128 | 38 | 8 |
| u32 | 4 | 2 |

To rebuild the three counts: commit the classifier and pin the corpus.

`history_gate.py --decbench` was not run.

## 3. D740 false escapes

**Definition**, from the row and information-recovery 1.4: a function that `Escapes` (r2engine
`program/reads.rs`) reads as escaping only because a word inside container metadata equals its entry. The
metadata is the ELF header, `.gnu.hash`, `.dynsym` and `.rela*`.

**Two counters, which agree exactly.**

- `tools/false_escapes.py`: an independent reimplementation of `stored_words`, with the location of each
  matching window. It also models the exported symbols, `e_entry`, loader-call slots, D239's addend words
  and loader writes.
- `tools/r2s-escape-probe` with `tools/false_escapes_probe.py`: an untracked copy of 459a282d5 whose
  `Escapes` skips its image-wide refusals under `PROBE_ESCAPES=1` and prints every reason it gives
  (`entry`, `exported`, `reference-*`, `word @ address`). It is built in `gaps/target-probe`.
  - The probe was needed because the stock shell refuses the closed world for the whole image in both
    binaries. Both stop at reads.rs:152, "code no body holds": bash at 0x2fcab, vim at 0x7abaa.
  - So today no false escape is visible in any output. D740 only matters once D723 localizes the closed
    world.

| Binary | afl | Escaping | False escapes | Metadata words matched |
|---|---|---|---|---|
| bash | 1,568 | 1,127 | **15** | `.gnu.hash` 30, `.dynsym` 12 |
| vim | 4,701 | 3,115 | **14**, plus 3 imports (17) | `.gnu.hash` 24, `.dynsym` 14 |

Examples:

- bash: `0x20040` (`.gnu.hash` 0x6e1), `0x29d00` (`.dynsym` 0xac7f and `.gnu.hash`), `0x30400`, `0x30500`,
  `0x32600`.
- vim: `printdigraph` 0x67300 (`.gnu.hash`), `find_option_end` 0x76f00 (`.dynsym`),
  `check_restricted.part.6`, `alist_check_arg_idx`, `__do_global_dtors_aux`.

Every hit is a 4-byte window of a `.gnu.hash` bucket or hash value, or of a `.dynsym` field. In a PIE these
small addresses collide with such fields by chance.

No `.rela` word makes a false escape in either binary. Every RELATIVE addend that names a function is a real
loader write, and the slot in `.data` holds the same word.

**Validation against 19/40 fails, and the code is unchanged.** `stored_words` has been the same since
2026-11-13. The only later change to `Escapes` (D747's placed-write comparison) is equivalent for these
images. Counting every non-exported function with any metadata hit gives 45 and 733, so no simple
definition reaches 19 and 40. The survey's probe is not committed, so its definition cannot be checked. The
ROADMAP exit gate ("19 bash and 40 vim go to 0") should be restated as 15 and 14, measured by these tools.

## 4. Source-gold

**Harness:** `scripts/differential_truth.py` (CI job `source-gold`): `cc -g -O0 tests/corpus/hashes.c`,
graded against `tests/gold/source_gold_baseline.json`. A per-fact dump is in `tools/sg_facts.py`, with the
results in `gaps/sg/facts-*.tsv`.

| Build | correct | marked | silent | recovery | Gate exit |
|---|---|---|---|---|---|
| 32b4703e9, where the baseline was recorded (2026-11-10) | 19 | 18 | 14 | 0.3725 (matches the baseline) | – |
| 6213b0cda (9232da795^) | 19 | 18 | 14 | – | – |
| 9232da795 (S29 D265) | 12 | 26 | 13 | – | – |
| 6fd93a0d2 (merge of PR #393) | 11 | 28 | 12 | – | – |
| 240c29990 (origin/master) | 11 | 28 | 12 | 0.2157 | 0 |
| 459a282d5 | 11 | 28 | 12 | 0.2157 | 0 |

Every fact is identical between master and 459a282d5, so round 19c's 31 commits did not move it. A
first-parent bisect between 9232da795 and master puts the 12-to-11 step inside the first merge, PR #393
(S29).

The baseline is stale: no commit has touched it since 2026-11-10. The gate exits 0 because it ratchets only
silent errors. It prints "no longer silent: pearson, rotl32", and nobody ran `--accept-baseline`.
doc/adr-call-boundary.md:1355 already records the move: "`correct` falls where an unsigned guess was right
(… hashes 19 to 11)".

**The 8 facts that went from correct to marked.** Each went from `uintN_t` to `r2sleigh_word_uN`. That
spelling states the width and leaves the sign open (D265). These are judgments against the -O0 code:

| Fact | Machine evidence for the sign | Judgment |
|---|---|---|
| rotl32 p0 `uint32_t x` | `rol edx, cl` only; a rotate has no sign | Deliberate, correct to mark |
| murmur3_32 p1 `size_t n` | `shr rax, 2` (n/4), a logical shift of n itself | **Missed fact.** Unsigned evidence that r2types does not read (it reads unsigned compares, not logical shifts). Owner r2types sign inference (D156) |
| murmur3_32 p2 `uint32_t seed` | Copied into `h`; no op on seed's own value | Deliberate |
| xxhash32 p2 `uint32_t seed` | add and sub only | Deliberate |
| siphash24 p1 `size_t inlen` | `and ~7`, `shl 56`; both sign-agnostic | Deliberate (weak case) |
| siphash24 p2 `k0`, p3 `k1` | xor only | Deliberate (2 facts) |
| combined p1 `size_t n` | Passed to fnv1a64, djb2 and others, whose parameter r2s states as `uint64_t` | **Missed interprocedural fact**: the callee's stated type does not reach the caller. Owner r2types (T, D156) |

Other moves in the same window:

- rotl32 p1 `int8_t r` went from silent `uint8_t` to correct `int8_t` at 9232da795, and then to marked
  `word_u8` in the same PR. The rule "only a live operation seeds a sign" (0c26c0184) is why: the `movsx`
  only feeds a rotate count.
- pearson p0 went from silently `uint8_t*` to marked.
- Eleven returns went from carrier `result_u32` to `word_u32`. That is more information, not less.

**Conclusion.** The drop is a deliberate move (D265: unproven sign becomes marked) shown against a stale
baseline. It is not a regression and not in 19c. Two of the eight are recoverable facts, which belong in the
D156/T work.

**Action.** Re-record `tests/gold/source_gold_baseline.json`. Consider making the gate also ratchet `correct`,
so a future fall is a decision someone records.

## 5. libarm64.so

`tools/arm64_missing.py` reads radare2's `axtj` for every function. The data is in `gaps/arm64/`.

- **0 functions that r2s finds and radare2 does not.**
- **73 of the 75 missing are `.eh_frame` FDE starts.** The binary has 107 FDEs (`fde_starts.txt`) behind
  PT_GNU_EH_FRAME.
  - r2image reads CFI only through `file.section_by_name(".eh_frame")` (crates/r2image/src/unwind.rs:151-175).
  - libarm64.so has 4 section headers (`.dynstr`, `.dynamic`, `.shstrtab`), so no FDE becomes a stated start.
  - roles.rs already parses the `eh_frame_ptr` from PT_GNU_EH_FRAME, but unwind.rs does not use it.
  - Reading CFI through PT_GNU_EH_FRAME would state 107 starts, including 33 that radare2 itself misses.
- The 2 missing functions that are not FDE starts:
  - 0x690 is the PLT0 resolver stub. radare2 makes a function of it; r2s treats it as linkage. Deliberate.
  - 0x73c is bionic's atexit wrapper. Its only reference is `add x0, x0, 0x73c` at 0x764, in code that no
    function holds.
- How the 75 hang off r2s's 10 through radare2's own reference graph, if CFI is left aside:
  - 9 are called from the unwalked part of `Java_o__003dc_e`. r2s walks 132 of its 1,176 bytes, because it
    stops at the relative table at 0xaab0 (D550).
  - 27 more are reached transitively from those, at depths 2 to 6.
  - 39 have no reference chain at all (24 have no incoming reference). radare2 finds them only by prelude
    scanning (`aap`).
- D704 (W-to-X bound) and D576 (table base through a stack slot) explain none of the 75 on their own.

**Priority.** Reading CFI from PT_GNU_EH_FRAME in a sectionless ELF (r2image) should come before D550, D704
and D576 for this binary. It recovers 73 of 75 functions with container proof and no table reasoning.
ROADMAP round 21's exit gate ("reaches radare2 6.2.4's 55") should also name the radare2 it measures
against: 55 on 6.2.x, 85 at the pin.

## What changes the survey's priorities

1. **libarm64 coverage is an r2image CFI gap, not jump tables.** Add a row for reading CFI through
   PT_GNU_EH_FRAME when section headers are absent. Expect most of round 21's libarm64 gate to close with it.
2. **D740's targets are 15 and 14, not 19 and 40,** and none of them is visible until D723 localizes the
   closed world. Bash and vim refuse the whole image today. D740's value lies entirely in sequencing with
   D723.
3. **The source-gold "regression" is not one.** Re-record the baseline. The two missed sign facts (logical
   shift as unsigned evidence, and a callee's stated parameter type reaching its caller) belong to D156/T.
4. **aarch64 equivalence is exactly at baseline.** The largest residual-trap class is D721's unproven
   returns (25 records), then D669 floors (10, all `main`) and D666 (8).
5. **On DecBench, the D666 to D669 classes are within about 15% of D659.** may-hand-on is 554 against 637.
   extern_agree's two-way callees read 19 on this population, against 11 in the ROADMAP; D350's gate should
   be re-baselined on a pinned DecBench tree.

## What was installed, and where

| What | Where |
|---|---|
| qemu 8.2.2 with TCG plugins (aarch64-linux-user and x86_64-linux-user) | `tools/qemu`; source in `tools/qemu-src` |
| radare2 e2b569007a, built with `./configure --with-rpath` like the plugin job | `tools/radare2`; source in `tools/radare2-src/r2`, cloned from the local fork checkout |
| DecBench checkout 991098685 | `tools/decbench` |
| DecBench venv (its dependencies were not installable, since PyPI was unreachable) | `tools/decbench-venv` |
| DecBench builds | `gaps/decbench/tree` |
| Escape probe source (untracked copy) | `tools/r2s-escape-probe`; its build in `gaps/target-probe` |
| r2s binaries per commit | `gaps/bin/` |
| Build trees | `gaps/target-bisect`, `gaps/target-probe` (deletable) |

Scripts, all uncommitted, in `tools/`:

- `false_escapes.py`, `false_escapes_probe.py`
- `sg_facts.py`, `sg_probe.sh`, `build_at.sh`
- `arm64_missing.py`
- `equiv_trap_causes.py`
- `decbench_build.py`, `decbench_dump.py`, `decbench_gaps.py`

The worktrees `wt-gaps` and `wt-gaps-bisect` have been removed.
