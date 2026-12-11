# r2sleigh output-quality survey at 459a282d5 (round-19c head)

Survey date 2026-12-11. Build: `cargo build --profile ci -p r2s --features sleigh,oracles` (CI's shell build).
Corpus: radare2 test bins at 4cf6ccb (local clone; CI pins 3bc992e70), the census corpus
(`census.py run` defaults: tests/coverage/pinned, tests/fixtures: 41 binaries, 698 functions), the survey's
715-function loss census re-run with its own script (`census_loss.py`, 13 binaries, 80 functions each), and
whole-binary `pddj` sweeps of bash (1,568 functions), ls (273, the `-fno-plt` build with 48 GOT tails) and
rust_full (551).

**Raw data lost.** A host reboot wiped `/tmp`. This report was rewritten from the measuring session's
context. The raw files it cites are gone and would have to be regenerated:
- sweeps `sweep_{bash,ls,rust_full}.jsonl`, `loss.jsonl`;
- runs `census_out/`, `equiv/records.json`, `certify_refused.json`, `diffr2.log`, `aflcmp.json`;
- the helper scripts `sweep.py`, `stats.py`, `gapclass.py`, `casts.py`, `certify_reasons.py`, `aflcmp.py`.

Every number below was measured in that session; none is re-derived.

Headline: nothing the round 20 exit gate measures has moved since the ROADMAP stated it. Round 19c
touched none of the owners. The engine is sound: equivalence gives 743 equal, 64 residual-trap, 0 differs
on x86-64; certification finds 0 undefined reads and 0 invented arguments; source-gold is green. But the C is
hard to read: 0.72 casts per line, 85% of signatures spell an unproven result type, 58% of functions hold a
residual, frame buffers are byte offsets, and every temporary is named after an address.

## 1. Round 20 and 21 gate metrics

| Gate (row) | Stated | Current (measured) | Target | Moved? |
|---|---|---|---|---|
| `pddj` typed verdict; census.py parses no proof prose (D724, D752) | open | `pddj` carries `proof` counts and `clauses{refused_types, unassigned}`, but no arity, floor-cause or result field. census.py:246 still regexes the proof line | typed fields; no prose parse | no |
| bash `WidthUnbounded` results (D721) | 615 | **615** (whole-binary sweep) | ≤ 10 | no |
| bash result causes | Written 756, WidthUnbounded 615, EntryInput 60 | Written 756, WidthUnbounded 615, EntryInput 60, no-return 19, Ambiguous 5, ForwardCycle 2 | | no |
| bash floors (D705) | 796 of 1,568 | **796** | ≤ 602 | no |
| bash own unresolved-transfer pins (D705) | 149 | **149** | 9 | no |
| bash `CallNotRendered` (D705 A/B) | 2,272 | **2,272** | about 1,811 | no |
| ls GOT tails as tail calls (D705) | 0 of 48 | **0 of 48**: objdump counts 48 `jmp *GOT(%rip)` in ls `.text`; they render as `UnresolvedIndirectBranch` residuals (54 such gaps in ls), e.g. `fcn_6b40`'s `jmp [reloc.strcmp]` | 48 | no |
| bash / vim false escapes (D740) | 19 / 40 | no external counter. `stored_words` (reads.rs:478) still scans every segment with no metadata exclusion, so the stated 19 / 40 still apply (not re-measured) | 0 | no (code unchanged) |
| generated r2abi rows (D732) | open | `scripts/gen_abi_rows.py` does not exist | rows = committed | no |
| bash's 24 glibc rows (D242) | 24 missing | 22 glibc imports still undeclared at call sites (`getgid`, `getegid`, `setpgid`, `killpg`, `dup`, `alarm`, `stpcpy`, `__xstat`/`__lxstat`/`__fxstat`, `__sigsetjmp`, `_IO_putc`, …): 119 `CallNotRendered` sites | 0 | no |
| bash readline imports bind (D701) | unbound | unbound: 78 readline/history imports undeclared, 242 `CallNotRendered` sites | bind | no |
| mtk-su `0x7258` ends at `__stack_chk_fail` (D701, D551) | no | **no**: L10 renders `CallNotRendered … __stack_chk_fail: the import has no declaration` and then `goto L11` | yes | no |
| bash `0x3ef97` tail settles (D727, D720) | floor | the call renders (`builtin_error(rax_22, arg0)`), but `make_local_variable` is still "a floor: at least 1" and its result `WidthUnbounded` | settled | no |
| 128-bit frame loads (D725) | 59 | 26 `u128` never-assigned reads in the re-run 715 census (rust_full 25, pigz 1). The survey's classifier is not committed, so the numbers differ by method. Whole rust_full: 145 `u128` never-assigned. `MAX_LITERAL_BITS = 64` is unchanged (machine/mod.rs:570) | 0 | no (code unchanged) |
| written stack formals (D728) | 24 | not reproducible without the survey's classifier. `caller_stack_slots.rs` changed only by D766 (an id rename) | 0 | presumed no |
| clone formals (D735) | 20 | `debug.rs` untouched since the survey. Clones in the 715 census still read never-assigned values (pigz `single_compress.part.20` 23, `EncodeTree.constprop.11` 12, `put_trailer.part.19` 4; vim `TabPageNew.part.4` 3; …) | 0 | no |
| argv lines read their parameter (D738) | open | `manual_limits_O0 _main(r2sleigh_word_u32, r2sleigh_word_u64 arg1)`: not `r2sleigh_word_u64*`; `rv_O0g_stripped fcn_1549(int32_t, r2sleigh_word_u64)` | restored | no |
| `extern_agree.py`: callees declared two ways (D350) | 11 (round-18 recount, DecBench) | census set: **1** (two_units `helper`, a known two-static name clash the script documents); 3 of 199 pairs differ. `decide_prototypes` still at r2dec render/values.rs:1981 | 0; deleted | DecBench not re-run |
| `afi` and `pdd` one declaration (D713) | wc `sym.count`: `size_t n` vs `uint64_t` | the same: `afi` `size_t n`, `pdd` `uint64_t n` (doc/demo/wc) | both `size_t n` | no |
| casts per line on the census sweep (D700) | 0.7427 | my counter on the committed goldens: 0.7516 at the stated commit d5a525921, **0.7538** now. On the 715 census: 0.721 (78,671 / 109,122). On census_out non-brace statement lines: 1.36 | < 0.74 | no (+0.002) |
| `frame_agree.py` (P4, D647) | 579 of 582; pdd-only 3 | **585 of 588**; pdd-only **3**; 133 functions refused; 0 of 139 `pdd reads` name no parameter | all agree | +6 offsets; disagreement unchanged |
| D659 gap residuals by class (D666 to D669) | 1,390 (DecBench) | DecBench not available locally. The same classes on the 715 census: CallNotRendered 1,001 = may-hand-on 368, import-undeclared 237, count-from-registers 113, variadic 92, declaration-disagrees 64, arity-floor 53, import-unplaced 38, other 36. ValueNotComputed 414 and EffectNotRendered 238 (652 gap residuals) | down by class | 1,002 → 1,001 |
| bomb `phase_2` takes one parameter | 0 | **0** (`r2sleigh_result_u32 phase_2(void)`; the `read_six_numbers` call is a gap: "argument slot 0 is unwritten, and a later one is written") | 1 | no |
| source-gold green (hashes.c, gcc 13.3 -O0) | green | **green** (exit 0), 2 facts no longer silent (`pearson` p0, `rotl32` p1). But facts correct 11 / marked 28 / silent 12 (recovery 0.216, soundness 0.478) against a baseline recorded 2026-11-10 at 19 / 18 / 14 (0.373, 0.576): 8 facts moved from correct to marked since the baseline. D610 says the baseline is deliberately not re-recorded | green; `pddj` states basis | gate yes; recovery down (needs a cause) |
| equivalence x86-64 | 64 residual-trap | **743 equal, 64 residual-trap, 1 slow, 20 unsupported, 0 differs** (ratchet held, 828 records) | green | no |
| equivalence aarch64 | 63 residual-trap (baseline) | not run: this host's qemu-aarch64-static has no plugins, so the instruction ratchet refuses ("baseline counted by qemu, this run's by perf") | green | n/a |
| **Round 21** libarm64.so `afl` vs radare2 (D550, D704) | 55 (6.2.4) | r2s **10**; radare2 6.2.4 `aaa` 53 here (43 radare2-only). `aa` finds 10, the same as r2s | 55 or judged | no |
| `diff_r2` unjudged (P11) | 0 | refused to run against local 6.2.3. Against the 6.2.4 .deb (sha256 checked, extracted, not installed) on local testbins (not CI's pin): `afl` 11 unjudged of 76; `afv` 108 of 1,896; `afb` 7,542 (7,190 of them r2pay-arm64.so, absent from CI's pin). radare2-only values: `afl` 127 → 124, `axt` 221 → 237 (refused 95 → 44), so exit 1 on the `axt` rise | 0 | environment-bound |
| `q 3` exits 3 (S3) | no | exits **0** | 3 | no |
| `s +16` relative; address expressions; `@@` (S2) | no | `s +16` seeks 0x10. `s main+4` is "unknown address or flag". `afi @@ …` is refused | relative; expressions | no |
| every listing verb has its j form (S1) | no | `aflj`, `izj` exist. `afij`, `afvj`, `afbj`, `axtj`, `iSj`, `isj`, `pdj` are unknown commands | all | no |

## 2. Certification refusal breakdown

`certify_render.py --bins radare2/test/bins/elf --limit 80 --functions 8` (CI's invocation): **439 rendered,
188 refused** of 627; 0 undefined reads, 0 panics, 0 crashes. Arity: 117 calls graded, 0 invented, 0 dropped,
0 hole arguments. (The quoted 311/180 of 491 came from another limit or bins revision.)

| Refusal class | Functions | Binaries |
|---|---|---|
| D32: "no equivalence target grades x86 32-bit C" | 122 | 16 |
| D32: "no equivalence target grades ARM 32-bit C" | 48 | 6 |
| D32: "… ARM 32-bit big-endian C" | 8 | 1 |
| Go ABI0 "returns results on the stack, which no call boundary states" | 10 | 2 (dwarf_go_tree, go-cdetect) |

So 178 of 188 refusals (95%) are D32's architecture policy, not analysis failures. The certification
sample's coverage is set by which targets equivalence grades.

Other refusals:
- **Census corpus:** 698 functions, 92 import stubs, 41 refused. All 39 `shapes_zig_riscv64_O0` functions
  (D32, riscv64), and 2 control-certificate FAILs on x86-64 (`cxx_cold_split_gcc_x64_O2 _Z5buildi`,
  `noreturn_guards_gcc_x64_O2 first_or_die`): an `EdgeMismatch` where the rendering lacks the
  `(External, True)` edge after a noreturn call. The aarch64 build of `first_or_die` renders cleanly.
- **Whole-binary refusals:** bash 5 of 1,568 (4 dynamic frame, 1 control certificate); ls 2 of 273 (1 native
  effect obligations, 1 dynamic frame); rust_full 74 of 551, all import-stub symbols.
- **The 715 census:** 8 refused (7 in pigz: native effect obligations; 1 dynamic frame; 1 control certificate).

## 3. Equivalence residual-trap records (x86-64, 64) by cause

Trap site mapped to its `r2sleigh_residual_*(site)` line in each record's rendering.c:

| Cause at the trapping site | Records | Owner |
|---|---|---|
| held-from-entry (an entry register no parameter covers) | 13 | arity / interface (D736, OR32) |
| `CallNotRendered`: callee arity is a floor | 12 | **D669** |
| unproven-return | 10 | **D721** / D610 |
| `CallNotRendered`: indirect call, no arity stated (count from registers) | 7 | **D668** (6 indirect, 1 "one of N targets") |
| `CallNotRendered`: indirect call, slot may hand on (MayHandOn) | 6 | **D666** |
| `CallNotRendered`: variadic count unproven | 5 | D464 (round 22), D727 (3 tail-carrier unresolved, 2 no format parameter) |
| never-assigned | 3 | D724 owed-cause |
| `TermNotSpelled` (`shape_byte_indexed_buffer`) | 3 | **P4** (select of two frame addresses) |
| `UnresolvedIndirectBranch` (review.c `dispatch`, a switch table) | 3 | D576 / D637 |
| `TailTransferNotRendered` "r2ssa states no call site here" | 1 | P7 |
| `CallNotRendered`: indirect, slot skipped | 1 | P7 |

- **By source:** shapes 17, branchy 15, review 15, code_pointer_table 8, hashes 4, atomics 4,
  manual_limits 1.
- **By configuration:** clang-O0 9, clang-O1 11, clang-O2 11, gcc-O0 7, gcc-O1 12, gcc-O2 14.
- `CallNotRendered` accounts for 31 of 64. The record set is the same as the baseline, with no new status.
- aarch64 baseline: 744 equal, 63 residual-trap, 20 unsupported, 1 slow (not re-run).
- win64 baseline: 365 equal, 72 residual-trap, 28 unsupported, 15 refused, 3 ub (not re-run).

## 4. Loss census and whole-binary residuals

**715-function census**, re-run with the survey's script; the survey's figures are in parentheses:
- obligations 150,104 (150,122): rendered 100,329, elided 30,560, residual 16,422 (10.9%), assumed 2,580,
  compiler-inserted 213;
- results unproven 574 of 707 (574): Written 361, WidthUnbounded 151, EntryInput 35, Ambiguous 13, Unread 8,
  PointerWide 3, WidthBetween 2, ForwardCycle 1;
- parameter floors 348 of 707 (348): reached a call 179 alone, plus combinations;
- never-assigned reads **902** (911): u64 838, u128 26, u8 22, u32 16; held-from-entry 290 (290);
  unproven-return 100; unadmitted-argument 58;
- `CallNotRendered` 1,001 (1,002); the classes are in the table in section 1. Other gaps: TransferNotFollowed
  70, ValuesNotRendered 56, TailTransferNotRendered 51, TermNotSpelled 46, StoreNotSpelled 45,
  UnresolvedIndirectBranch 26, ValueHasNoCType 14;
- readability:
  - casts 0.721 per line, load/store helpers 0.152 per line;
  - gotos in 160 of 707 functions (22.6%), 1,572 carrier returns;
  - 3,350 residual sites in 408 of 707 functions (58%);
  - 602 of 707 signatures spelling `r2sleigh_result_*` (85%), 718 `r2sleigh_word_*` parameters;
  - 5,645 `(frame + N)` accesses in 209 functions, 9,442 distinct `tmp_<addr>_…` temporaries;
- per binary (functions / floor / result unproven / residuals / gotos):
  - bash 80/49/72/288/248;
  - pigz 80/6/14/598/516 (7 refused);
  - vim 80/46/77/676/344;
  - 0pack 80/40/66/322/65;
  - pumasim 80/59/64/252/79;
  - rust_full 80/53/70/366/100;
  - ls-focal 80/25/76/234/138;
  - ls-toybox 80/31/79/370/228;
  - bomb 38/14/28/75/12;
  - mtk-su 16/11/16/135/86.

**bash (whole binary)** `CallNotRendered` 2,272, by reason:

| Reason | Sites |
|---|---|
| may hand on what this function was passed | 1,173 (52%) |
| import has no declaration | 361 (readline/history 242, glibc 119; 100 distinct imports: 78 readline/history, 22 glibc) |
| callee arity is a floor | 276 |
| an argument has no C spelling (`sigprocmask`, `sigemptyset`, `sigaddset`: `sigset_t*`) | 166 |
| variadic, no format parameter or tail count declared | 114 |
| another call disagrees with its declaration | 73 |
| variadic, the format is no literal | 35 |
| handed a vector count | 26 |
| count from registers (indirect) | 21 |
| slot N unwritten, a later one written | 11 |
| no value reaches its declared argument | 10 |

Other bash gaps: ValueNotComputed 895, EffectNotRendered 540, StoreNotSpelled 13, TermNotSpelled 5,
ValueHasNoCType 5, UnsupportedInstruction 3. Never-assigned reads 1,055 (RAX 936). Held from entry 156.

**ls (whole binary):**
- `CallNotRendered` 123: may-hand-on 53, floor 27, import undeclared 11, count-from-registers 8, declaration
  disagrees 6, …;
- UnresolvedIndirectBranch 54 (the GOT tails), TailTransferNotRendered 21;
- floors 142 (51 "a transfer is unresolved"), WidthUnbounded 84.

**rust_full (whole binary):**
- `CallNotRendered` 598: indirect-call may-hand-on 98, indirect count-from-registers 86; panic, bounds-check
  and oom callees may-hand-on 168;
- never-assigned 563 (XMM lanes 121, u128 145);
- floors 312, WidthUnbounded 74.

## 5. Coverage against radare2 (round 21)

Direct `aa; afl` comparison, r2s vs radare2 6.2.4 (`aa` / `aaa`):

| Binary | r2s | r2 aa | r2 aaa | aaa-only | r2s-only (vs aaa) |
|---|---|---|---|---|---|
| libarm64.so (AArch64) | 10 | 10 | 53 | **43** | 0 |
| mtk-su (AArch64) | 66 | 53 | 105 | **42** | 3 |
| 0pack | 8,699 | 8,709 | 8,718 | 32 (each one byte past an r2s start, 0x4556dd vs 0x4556de: a padding/entry split) | 13 |
| vim | 4,701 | 4,706 | 4,706 | 5 (0x8, 0x20, 0x28, 0x29, 0x130: radare2 defects) | 0 |
| rust_full | 551 | 553 | 553 | 2 (0x18, 0x14160) | 0 |
| bash | 1,568 | 1,120 | 1,387 | 1 (0x8) | 182 |
| ls / ls-focal | 273 / 387 | 11 / 118 | 145 / 261 | 0 | 128 / 126 |
| echo | 20 | 15 | 17 | 0 | 3 |
| ls-toybox | 1,148 | 1,144 | 1,147 | 1 | 2 |
| bashbot.arm.gcc.O0 | 115 | 114 | 115 | 1 | 1 |
| bomb, pigz, dwarf5-crash, bashbot x86-64 | equal | | | 0 | 0 |

On x86-64, r2s finds a superset of radare2. The gap is AArch64 jump-table discovery (D550, D704, D576):
85 functions across two binaries. The larger coverage limit sits outside rounds 20 and 21: D32 refuses
`pdd` for x86-32, ARM32 and riscv64 (178 of 188 certification refusals; 39 of 39 riscv census
functions). D32 is a standing rule; ARM32 waits on **LS** (round 25).

## 6. Hand reads (15 rendered functions plus 2 refusals)

Each was read in full. Census entries come from `census.py run` output; real binaries from
`r2s <bin> -qc 'aa; pdd @ <f>'`, with bins under radare2/test/bins/elf.

1. **x86-64 O2, hashes `fnv1a32`** (census hashes_gcc_x64_O2, 0x401330). Structure is exact (an early
   return, then a do-while over bytes). The parameters are `r2sleigh_word_u64 arg0, arg1` where the source
   has `const uint8_t*, size_t`. The expression
   `(uint32_t)((uint64_t)(int32_t)((uint32_t)(uint8_t)tmp ^ (uint32_t)rax_2) * (uint64_t)0x1000193U)`
   carries 5 casts for `h = (h ^ b) * P`. Temporaries are `tmp_401348_0_1`, `rax_2`, `rdi_1`. Correct,
   unidiomatic.
2. **x86-64 O2, `crc32_table`** (0x401630). `crc_tab` is `extern char[]` ("1 data object type refused"),
   indexed as `load_u32(((u8)(b ^ crc)) * 4 + &crc_tab)` rather than `crc_tab[i]`. The return is right
   (`~crc`). Types are what hurts: the P8 / D653 global-type class.
3. **x86-64 O2, `murmur3_32`** (0x401680). The loop and the tail `switch(len & 3)` are recovered (cases 3
   and 2 fall into a shared block, case 1 joins). The multiplications spell `* (uint64_t)0xffffffffcc9e2d51U`
   with an `(int32_t)` widening, which is correct but reads as noise. 19 temporaries for about 12 source
   variables.
4. **x86-64 O0, shapes_gcc_x64_O0 `shape_struct_array`** (0x4019ec). Loop counters are named locals
   (`stack_m104_1`), but the `struct {u32 a, b;} arr[8]` is spelled `store_u32(frame + 0 + (i*2)*4, …)`, so
   the D362 / P4 projection does not apply. The golden-ratio multiply is written as `0xffffffff9e3779b1U`.
5. **x86-64 O2, rv_O2 `find`** (0x15b0; `sum_array` at 0x1380 read too). Control flow is right; the result
   is `r2sleigh_carrier_u64` of `(uint64_t)0xffffffffU` because the result is `WidthBetween`, so `-1` reads
   as 4294967295 (D721).
6. **x86-64 vim `vim_fgets`** (`pdd @ sym.vim_fgets`, stripped O2). Faithful to the source:
   `buf[size-2]=0`, `fgets`, the drain loop, `return retval == NULL`. `tbuf[200]` is `frame + 16U`
   (D513, D647), the return is `r2sleigh_result_u32` (WidthUnbounded), and `fgets` gets a correct
   `struct _IO_FILE*` prototype. One of the best real-binary outputs.
7. **x86-64 bash `tilde_initialize`** (`pddj @ 0x2e630`). Readable with effort: `strvec_create(3)` calls
   render, but the stores are `store_u64((void*)((uint64_t)rax_3 + (uint64_t)1U * 8U), 0xa3537U)` instead
   of `v[1] = "…"`. String constants are not named (P8), and `char[]` is used for three pointer globals
   ("3 data object types refused").
8. **x86-64 ls `fcn_6b40`** (`pdd @ 0x6b40`, qsort comparator, -fno-plt). `setcc` into a register's low byte
   renders as `rdx_1 = (residual_u64(1) & -0x100) | (zf_1 & 255) << 0`, and the tail
   `jmp [reloc.strcmp]` at 0x6b86 is a `r2sleigh_residual_void(2) /* UnresolvedIndirectBranch */`. So
   `return strcmp(a->name, b->name)` is missing: D705's whole case in one function.
9. **x86-64 bomb `phase_2`** (`pdd @ sym.phase_2`). The loop and the `explode_bomb()` arms are right, but
   the `read_six_numbers(input, nums)` call is a `CallNotRendered` gap (slot 0 is the passed-through input)
   and the signature is `(void)`. A reader loses the key call, which is the bomb gate.
10. **AArch64 -O2g, member_call_gcc_aarch64_O2g `wide`** (0x4008c0). `return a+b+…+i` is right, with 8
    nested `(uint64_t)` casts around the sum and DWARF types on the parameters (`int64_t a`). Good.
11. **AArch64 -O2g, member_call `ops_size` (0x400980), `ops_virtual` (0x400ae4), `ops_log` (0x400a24)**.
    DWARF names `struct ops`, but the rendering keeps it opaque and accesses `(uint64_t)o + 2U*8U` through
    `load_u64`. Dead duplicate loads (`x2_2 = load(o+16)` then the call reloads it). `ops_log`'s indirect
    call is a MayHandOn gap whose result then reads a residual (D666).
12. **AArch64 -O2g, member_call `ops_scale`** (0x400a00). A double return through `z0` produces two
    256-bit bit-carrier helpers (`r2sleigh_bits_extract_256_64`, `…zero_extend_64_256`) and a
    `float_from_bits(...)` chain for `o->scale(x, n) + 1.0`. Correct, unreadable.
13. **AArch64 O2, noreturn_guards_gcc_aarch64_O2 `first_or_die`** (0x7c4). Clean:
    `if (arg0 == 0) abort(); return *arg0 + 1;` apart from `r2sleigh_word_u32*` and a carrier. Its x86-64
    twin is refused by the control certificate.
14. **AArch64 mtk-su `0x7258`** (`pdd @ 0x7258`, Android). A canary epilogue in four copies, `goto`
    spaghetti (L1, L9 to L11), `load_u64(residual_u64(17) + 40)` for `TPIDR_EL0`, and `__stack_chk_fail`
    neither declared nor noreturn, so the failure path `goto`s back into the success path (D551, D701).
15. **AArch64 libarm64.so `Java_o__003dc_e`** (`pdd @ sym.Java_o__003dc_e`, obfuscated dispatcher). Three
    statements and an `UnresolvedIndirectBranch` at 0xaaa8. Nothing useful renders, and r2s lists 10 of
    radare2's 53 functions (D550).
16. **ARM32 bashbot.arm.gcc.O0.elf `main`** (`pdd @ main`):
    `/* r2sleigh refused main: no equivalence target grades ARM 32-bit C */`.
17. **RISC-V `shapes_zig_riscv64_O0`** (census): all 39 functions refused (D32). Note that census `rv_*`
    fixtures are x86-64, not RISC-V.

Across these reads:
- **Soundness holds:** no fabricated call, argument or type was seen, and every gap is marked.
- **Control flow is usually source-shaped:** loops, switch, early returns.
- **The losses are interface and type facts:** undeclared or unbound imports, unproven widths,
  `r2sleigh_word_*` parameters, opaque structs although DWARF states them, and globals typed `char[]`.
- **Spelling adds noise:** casts on every operand, address-named temporaries, and frame byte offsets.

## 7. Rating

**4 / 10** as C a person reads. **8 / 10** for honesty and soundness: 0 differs, 0 undefined reads, 0
invented arguments, and residuals are visible.

A typical O2 function is correct and structurally right but needs 2 to 3 times the reading time of
Ghidra's output. About 58% of functions carry a residual, and bash-scale binaries lose the calls that
matter (readline, GOT tails, pass-through arguments). The rating is held down by casts, unproven result
types, the interface gaps D666, D705 and D721 close, and refusing x86-32, ARM32 and RISC-V outright.

## 8. Ranked items by measured payoff (C quality and coverage)

| # | Item | Number it moves (measured here or by the survey's A/B) | Rough size |
|---|---|---|---|
| 1 | **D666** (MayHandOn boundary) | the largest gap class: bash 1,173 of 2,272 `CallNotRendered` (52%); census 368 of 1,001; DecBench 637 of 1,390 gap residuals; 6 equivalence traps | M (r2ssa `boundaries.rs`) |
| 2 | **D705** (GOT tails) | survey A/B: bash floors 796 → 602 (−24%), `CallNotRendered` −461 (−20%), residual uses −1,250 (−17%); ls 48 sites from residual to `return f(…)`; 126 of 155 slot tails render | M (probe seed exists) |
| 3 | **D721** (+ D610: result width) | survey R3 A/B: bash WidthUnbounded 615 → 10, unproven −42%, carriers −59%; census 151 of 574 unproven; 10 equivalence traps are unproven-return; 85% of signatures spell `r2sleigh_result_*` | M |
| 4 | **D700** (+ D156: typed C, cast deletion) | 0.72 casts per line (78,671 in 109,122 lines) and 0.754 on the goldens; typed literals alone an estimated 20–30% of casts | L (after D721) |
| 5 | **D701** (readline binding, per-name import binding) | bash 242 `CallNotRendered` sites over 78 readline/history imports; `using_history` alone reaches 128 floors; mtk-su `0x7258` | M |
| 6 | **D242 → D732 / D667** (cited and generated r2abi rows) | bash 119 sites over 22 glibc imports; census 237 import-undeclared; DecBench 222; row-less imports reach 348 of 796 bash floors (an estimated 100–120 recovered) | M (the generator) |
| 7 | **D669** (floor callee renders once arity is proven) | bash 276 `CallNotRendered`; census 53; DecBench 120; **12 of 64 equivalence traps** (the largest gap cause) | S–M |
| 8 | **P4 / D647 / D513 / D362** (frame objects named) | 5,645 `(frame + N)` accesses in 209 of 707 census functions; frame_agree pdd-only 3; 3 TermNotSpelled traps | L |
| 9 | **D668** (indirect call counts from registers) | census 113; rust_full 86; DecBench 198; 7 equivalence traps | M (with P7) |
| 10 | **D550 / D704 / D576** (round 21, AArch64 tables) | libarm64.so `afl` 10 → about 53 (43 missing); mtk-su 42 radare2-only; review.c `dispatch` 3 traps | M |

Next by payoff:
- **D725** (wide terms): 26 u128 never-assigned in the census, 145 in rust_full. S–M.
- **D350 / D713** (one declaration): 73 bash and 64 census declaration-disagrees gaps; `afi` and `pdd`
  spell the declaration differently. M.
- **D740** (false escapes): 59 false escapes; affects labels only. S.
- **D263 / D653**: 166 bash "argument has no C spelling" sites (`sigset_t*`). S–M.

D32 / **LS** (outside rounds 20 and 21) is the largest coverage lever: x86-32, ARM32 and riscv64 render
nothing today.

## 9. What could not be measured (for the follow-up agent)

- **aarch64 equivalence:** not run. The host's qemu-aarch64-static has no plugin support, so the
  instruction-count ratchet refuses; CI's plugin qemu is needed.
- **DecBench (D659's 1,390, D667's 222, D350's 11 / 440 of 6,319):** the corpus binaries were not available
  locally. The census classes are the stand-in.
- **False escapes (19 bash / 40 vim, D740):** no public counter or verb exposes `Escapes`. The code is
  unchanged (no metadata exclusion in `stored_words`), but the count was not re-measured.
- **Source-gold recovery drop** (correct 19 → 11, recovery 0.373 → 0.216 vs the 2026-11-10 baseline, gate
  still green): the cause is not bisected.
- **The survey's never-assigned classes** (59 128-bit frame loads, 24 written stack formals, 20 clone formals):
  the survey's classifier is not committed. The figures above are my approximations or rest on the owner
  code being unchanged.
- **`diff_r2`:** run on local testbins 4cf6ccb, not CI's pin 3bc992e70, so its unjudged counts are inflated
  by binaries CI does not have (r2pay-arm64.so).
- **Casts per line:** no committed script defines D700's counter. Mine is calibrated on the goldens at the
  stated commit (0.7516 vs the stated 0.7427), so compare deltas, not absolutes.
- **Raw data files:** all lost in the `/tmp` wipe (see the top of this report).
