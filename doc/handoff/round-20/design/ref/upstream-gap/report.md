# What radare2 still lacks of the fixes in r2s (2026-12-17)

Baseline: radare2 master 6.2.7+50 (352695a), built at `upstream-gap/prefix`. Comparison builds: /usr/local 6.2.3, and the diff_r2 pin 6.2.4.
Sources: the 110 `r2s-right` rows in `scripts/diff_r2_judged.toml`, `doc/adr-radare2-function-walk.md`, `crates/r2abi/data/README.md`, `crates/r2s/src/grep.rs` (`JUDGED`), `doc/survey-2026-12-11/quality.md`, and our 227 radare2 PRs and issues.

## Verification done in this pass

- **Still reproduces on master, rerun by me (8):** U01 (virtEP `ie` 0x401000), U04 (keygen `ii~?` gives 2, with `off > pe->size` twice), U08 (aarch64-relative-linkbase `ie` program 0x502c8), U12 (ls-toybox imp.strtol/strtod size 16), U14 (`ldr r1, [pc, r1] ; [0x3f0:4]`), U20 (`esil: rax,()`), U22 (`A: x0 tmp x1`, `W: tmp x1`), U46 (switch-hello-world 0x120: no afv, `br x1` is rjmp with no srcs). All agree with the checker.
- **Fixed on master, rerun by me (4):** F01 (Lab01-03 `mov ebx, 0x4001d0`), F03 (no0code `format pe`, `xor edx, edx`), F13 (ls-focal `__cxa_finalize` at 0x46f0), F20 (`orr w0, wzr, 1`). All agree.
- **Corrected:** U23's checked status ("fixed-upstream-by-others" while "still-reproduces") contradicts itself. Master `aoj` now gives `regs_read [r1, zf]` and `regs_write [r0]`, and `aea` stays single-path on purpose. I count U23 as **fixed**.
- **Commits confirmed in the master clone:** 85ad5e9 (pancake, 2026-12-17, ARM CJMP srcs) and edac969 (u0c0d3, IRET/SYSRET).

## Gaps the inventory missed, all checked on master

| ID | Idea | Master | Verdict |
|---|---|---|---|
| G1 | radare2's `~` grep departs from its own documentation in about 12 ways. r2s lists them as `grep.rs` `JUDGED` ("Each is a radare2 defect of its own"). | still reproduces. `?e a\nb FUNC\nc FUNC\nd~FUNC:-1` prints nothing (the documented result is `c FUNC`). `~.text` also matches `text y`. `~:-100..` prints nothing. `?e b\na~$,` prints `b a` unsorted. | open, not reported. Our only grep PR is #24882 (merged 2023). |
| G2 | Type db: `fopen`/`fdopen`/`freopen`/`popen`/`tmpfile` return `file*`, a type no header names | still reproduces (`k anal/types/func.fopen.ret` gives `file*`) | open, not reported |
| G3 | Type db: POSIX `dlopen`/`dlsym`/`dlclose`/`dlerror` are not declared | still reproduces (not in any `libr/anal/d/*.txt`, and `k` is empty) | open, not reported |
| G4 | Type db: `assert_rtn` (types-x86-macos-64 and types-arm-ios-16/32/64) uses glibc's argument order (assertion, file, line, function), but Apple calls `__assert_rtn(__func__, __FILE__, __LINE__, #e)`. The three ARM tables also say `cc=amd64`. | still reproduces | open, not reported |
| G5 | rust_full fcn.00014160: the jump target 0x14160 lies inside the sized FUNC `include_cur_dir` (0x14080 + 235 = 0x1416b) | still reproduces with `aaa` | **a new witness for U29/#27535**, not a new defect |
| -- | vim functions at 0x8/0x20/0x28/0x29/0x130 and the bash function at 0x8 (survey quality.md, 6.2.4) | gone on master (`aaa;afl`) | fixed. Probably the #27540 TLS fix, not bisected. |
| -- | Type db: `aligned_alloc` key/result, `srandom` result, and the portable `__*_chk` (the #26743 rework) | fixed on master (`aligned_alloc` returns `void *`, `srandom` returns `void`, `memcpy_chk` is in `types.sdb.txt`) | fixed by others. Update the r2abi README. |
| -- | judged#248 (freebsd-ls `afvf` "prints 0x70" for var_30h) | master and 6.2.3 both give `afvf` 0x38 for var_30h, which is r2s's `entry.sp-0x38` | **not a radare2 defect** now. Re-judge the row in the gate. The only leftover is a cosmetic oddity: register args show frame offsets 0xffff...ffee. |

## 1. Still open upstream, and nothing of ours is open

| ID | Defect | Refs | Master | Proposed upstream plan |
|---|---|---|---|---|
| U03 | PE with SectionAlignment < page: PointerToRawData still rounded to FileAlignment (maxsecXP) | follow-up to #27520 | reproduces | **Quick win.** Skip the round-down when SectionAlignment < 0x1000, and apply the same change in `parse_symbol_table`. |
| U04 | PE VA-form delay imports (Attributes=0): every import is dropped (keygen: 0 against 499) | #27524 fixed only the empty-thunk case | reproduces | **Quick win.** Rebase VA-form delay entries by ImageBase, and on failure drop only that descriptor's entries. relocW7 has low priority, and r2s is wrong there itself (Ordinal_4270). |
| U05 | PE COFF absolute (SectionNumber -1) and C_FILE records not listed (a2: 148 against 430) | #27549 fix a0080596 | reproduces | Two PRs: (a) list absolute records with no address, as ELF already does; (b) list C_FILE records as LOCAL FILE. |
| U09 | DT_INIT/DT_FINI not stated as entries nor seeded (ls 0x4000/0x16784). The init_array half is fixed. | issue #27544, #26686 | reproduces | **Quick win.** Make `ie` state DT_INIT/DT_FINI, as entry.initN already is for arrays. This narrows #27544. |
| U12 | AArch64 PLT import size 16 where entries are 24 bytes | none | reproduces | **Quick win.** Size imports by the measured stride (`arm64_measure_stride`) in both symbol loaders. |
| U31 | .init_array/.fini_array slot has no DATA xref to its target | closed #19623 | reproduces | **Quick win.** Emit a DATA xref from each slot to its entry. |
| U36 | `std::__throw_*` (functexcept.h) not noreturn | issue #27545 row | reproduces | **Quick win.** Declare the family noreturn in types.sdb.txt. |
| U45 | Mach-O arm64 `__stubs` unnamed when nsyms=0 (Alamofire-stripped) | none | reproduces | PR: name a stub from the bind name of the `__got`/`__la_symbol_ptr` slot it loads, as ELF names PLT stubs from GOT relocs. |
| G2 | `file*` result type | none | reproduces | **Quick win.** Respell it `FILE *` in types.sdb.txt and types-linux. |
| G3 | dlfcn family undeclared | none | reproduces | **Quick win.** Add the four `<dlfcn.h>` rows. |
| G4 | `assert_rtn` argument order and `cc=amd64` on ARM iOS | none | reproduces | **Quick win.** Fix the order to func, file, line, expr and drop `cc=amd64` from the ARM tables. |
| U01 | PE entry in the header page (virtEP 0x400fff) moved to the first section | none (related #27523) | reproduces | **Needs maintainer agreement:** `get_entrypoint`'s fallback is a deliberate "hack". Ask first, then send one PR: keep base+RVA when RVA < SizeOfImage. |
| U02 | PE non-code entry (DLL entry 0, past the image, below the first section) listed at the header or a section start | none | reproduces | **Needs agreement.** Send after U01 as its own PR: no entry, no substitution. Land #27523 first. |
| U08 | ELF ET_DYN with e_entry 0 gets an entry at .text | none | reproduces | **Needs agreement.** Ask whether the `.text` fallback exists only for ET_REL, then PR. |
| U43 | Go ABIInternal functions get SysV args (go-cdetect: rdi) | none | reproduces | **Needs agreement.** Use cc `golang` when lang is go (`golang_abi0` for .abi0), and add no args that are never read. File as an issue first. |
| U44 | Walk path state (cmpval, leaddrs, entry delta): the first path wins | none | code reading only, no witness | Design issue first: edge-labelled dataflow, with a concrete witness. Not ready for a PR. |
| G1 | grep `~` semantics (about 12 rows) | none | 4 of them reproduce | **Needs agreement:** ask trufae whether the documentation or the implementation is canonical, then one PR per row (`:-n` count-back, the `.` modifier, window clipping, `$` sort, ...). |
| U30 | try.N.cleanup made at a cold clone's leading nop (0pack 0x4556dd) | same root cause as U28 | reproduces | Do not file separately. Add it as a witness and test to #27529. |

## 2. Still open upstream; our PR is open

| ID | Defect | PR | State (gh, 2026-12-17) | Next |
|---|---|---|---|---|
| U07 | No entry: seek stays at 0 or uses a file offset as an address | #27523 | **CONFLICTING**. Our last comment was 11-26 and there has been no review since. Covers only the Mach-O object half. | Rebase and ping. File the noshdr half (seek to the lowest map) as its own PR. |
| U14 | ARM `ldr rX, [pc, rY]` states a pool ptr | #27397 | **Stale.** Our comment of 11-09, no maintainer reply. | Ping or rebase. |
| U15 | ARM `pld [pc, rN]` states a ptr | #27398 | trufae (12-06) asked for a rebase, keeping only the `!HASMEMINDEX` guard and one test. **Waiting on us.** | Rebase and trim. |
| U21 | x86-64 fs:/gs: base missing in ESIL | #27527 (draft) | Waiting for the design answer since 11-20: io banks against a new ESIL op | Ping for the design, or close in favour of #27543. |
| U28 | nopskip moves a sized FUNC's entry | #27529 (draft) | trufae (12-06): limit it to leading NOPs (not `cc`), handle entry0 the same way, rebase. **Waiting on us.** | Rebase, apply the rule to entry0, add the U30 witness. |
| U29 | A jump target inside a sized FUNC becomes a function | #27535 (draft) | trufae (12-06): rebase, limit to sized FUNC symbols. **Waiting on us.** | Rebase and narrow. Add the rust_full 0x14160 witness (G5). |
| U33 | noreturn not propagated through an import's GOT slot | #27539 (draft) | Opened 12-10, no review yet | Mark ready and ask for review. |
| U35 | Go runtime panic helpers not noreturn | #27532 (draft) | trufae commented 12-06. **Waiting on us.** | Answer and undraft. |
| U41 | arm64 `str [sp, 4]` folded into var_0h | #27537 | **CONFLICTING.** We pushed 12-05 and there has been no re-review. | Rebase and ask trufae to re-review. |
| -- | bx/blx tf in ESIL | #27534 (draft) | Superseded by #27702 (merged) | **Close.** |

## 3. Still open upstream; only our issue is open (most need a maintainer ruling)

| ID | Defect | Issue | Plan |
|---|---|---|---|
| U11 | `reloc.<sym>` flag lands on the last record, so the GOT slot loses its name | #27548 | **Design agreed** (trufae's option 3, 12-13). GeunYeongii offered to implement, so coordinate before writing code. |
| U19 | arm64 MRS ESIL only for profiled sysregs | #27543 | **Quick win:** for an unprofiled MRS, ESIL writes Xt. |
| U20 | SYSCALL ESIL leaves RCX/R11 unwritten | #27543 | **Quick win:** one PR, sets rcx = next rip and r11 = rflags (SDM). |
| U22 | ESIL scratch `tmp` counted by aea as a program register | #27543 | **Quick win:** give `tmp` a non-gpr role, or filter it in aea. |
| U46 | `br`/`blr` target register not a src | #27546 | **Quick win:** extend 85ad5e9 (CJMP) to RJMP/RCALL. |
| U37 | afv skips x86 `[rsp]` at displacement 0 | #27546 | **Quick win:** accept delta 0 for an sp base at a nonzero tracked depth. |
| U42 | cdq writes edx; ldxr has type null | #27546 | Two small decoder PRs. |
| U18 | ARM ldc/stc/mcr/mrc have no ESIL | #27543 | Wait for the unmodelled-marker ruling. |
| U25 | ESIL hole indistinguishable from a no-op | #27543 (no maintainer reply since 11-19) | Ping. Option B (a TODO marker plus a count test) is the smallest. |
| U24 | x86 immediate becomes a DATA xref (imul, and) | #27004 (no reply since 10-16) | Ping, or send the narrowest PR (ptr only for mov/push/lea). |
| U26 | aa ignores .eh_frame FDE starts | #27544 (no maintainer reply) | Needs a design ruling: seed FDE pc_begin after symbols. |
| U27 | A jump to another FDE/function start is absorbed into the caller | #27544 | Fold into the U26 PR (a tail call). |
| U34 | Static exit_group syscall loop not noreturn | #27545 option C | Needs a ruling: syscall-db noreturn plus number def-use. |
| F26b | An exit syscall does not end the block (generic) | #27545 | Same PR as U34. |
| U38 | Vars through a register copied from sp | #27546 option C | Needs a ruling. |
| U39 | Vars entry-relative after `and rsp` realignment | #27546 | Needs a ruling. |
| U40 | Constant depth after `sub rsp, rax` | #27546 | Needs a ruling. A BROKEN=1 test is the first PR. |

## 4. Our PR was closed unmerged, and the defect is still open

| ID | Defect | Ref | Plan |
|---|---|---|---|
| U10 | ELF ARM SHN_ABS Thumb FUNC gets a file offset (0x100) and loses bit 0 | #26960 (its ABS-value half landed as 7f4d83c558) | **Quick win:** a one-idea PR giving SHN_ABS no paddr. |

## 5. Not a radare2 defect, or deliberate (re-judge in r2sleigh)

| ID | What | Why | r2sleigh action |
|---|---|---|---|
| U06 | COFF `.idata$N` section records not listed | a0080596 drops them on purpose | Make judged#112 deliberate. |
| U17 | A64 UDF decoded as invalid | Deliberate `is_valid_mnemonic` filter (361a6ea47a6), type ill | Make judged#90/#134 deliberate. |
| U32 | ET_REL relocated calls give no xref | Default `bin.relocs.apply=false`, with a HINT | Pass `-e bin.relocs.apply=true` for ET_REL in diff_r2, or re-judge #258. |
| F18 | Thumb object decoded as ARM | Never reproduces, even on 6.2.4. The remaining match is data past .text. | Reword judged#122, or stop the aoj sample at the section end. |
| judged#248 | `afvf` offset | Master and 6.2.3 print 0x38, which matches r2s | Re-judge. |

## 6. Fixed on master (flip the judged rows once the pin moves past 6.2.4)

By us: F01 (#27520), F02 (#27521, #27533), F03 (#27531), F04 (#27524), F06 (#27522), F07 (#26963, #26962), F08 (#26970; iS half by trufae #26979), F10 (955b7502a8), F11 (#26803, 7f4d83c558), F12 (7f4d83c558, #27006, #27540), F13 (#26959), F14 (#26982), F15 (#26961, in 6.2.6), F16 (#27530), F19 (#27399), F20 (#27550), F21 (#26988, #26984, #26991, #26997, #27526, 7157d58e), F22 (#26987), F25 (#27540), F26 (#27528), F27 (ec5b4ea912), F29 (#26975, in 6.2.6), F30 (#26717, #26986, #26719), U16 (#27005).
By others: U13 (master zero-fills the dSYM `__text`, a deliberate choice), U23 (090154a8eb: aoj regs), F05 (a0080596), F09 (b5df79912a), F17 (#27154), F23, F24 (#26916), F28 (c8d5ccaddc), and the vim/bash low-address functions and the type-db rows in the gap table above.
Most of these are not in any tag yet (only F15, F17, F29 and #26717/#26719 are released). **Pin bump:** moving diff_r2 to a master commit (or 6.2.8 once tagged) retires about 45 judged rows. U23 also lets diff_r2 read `aoj` regs_read/regs_write for ARM32.

## Quick wins, in order (one idea per PR)

1. Rebase what trufae asked for: #27398, #27529 (+U30), #27535 (+G5), #27532. Close #27534.
2. Ping the stale ones: #27397, #27523 (after a rebase), #27537 (after a rebase), #27539 (undraft).
3. New small PRs: U20 SYSCALL rcx/r11; U19 MRS write; U22 tmp out of aea; U46 br/blr src; U37 `[rsp]+0`; U42 cdq and ldxr (two PRs); U12 arm64 PLT size; U36 `std::__throw_*` noreturn; U09 DT_INIT/DT_FINI entries; U31 init_array xrefs; U10 SHN_ABS paddr; U03 low-alignment PE; U04 keygen delay imports; G2 `FILE *`; G3 dlfcn; G4 `__assert_rtn`; U05a/U05b COFF absolute and C_FILE records; U45 Mach-O stub naming.

## Needs maintainer design agreement first

#27548 (U11: agreed, coordinate with GeunYeongii), #27527 (U21: io banks or an ESIL op), #27543 (U18, U25: unmodelled marker), #27544 (U26, U27: FDE seeding), #27545 (U34, F26b: syscall noreturn), #27546 (U38-U40: sp-derived tracking), #27004 (U24), PE `get_entrypoint` fallbacks (U01, U02), ELF e_entry 0 (U08), Go cc (U43), grep semantics (G1), walk path state (U44).

## r2sleigh-side follow-ups this survey turned up (not upstream)

- ROADMAP.md's "Upstream radare2" section is out of date. It lists only #27397, #27398 and the closed #26992.
- `crates/r2abi/data/README.md` still says radare2 keys `*aligned_alloc` returning void, returns `uint32_t` from srandom, and has `__*_chk` in types-linux only. All three are fixed on master.
- imports_relocW7.exe: r2s prints `msvcrt.dll imp.Ordinal_4270` where the import is printf. Apply relocations before reading thunks, or refuse, and correct judged#27's reason.
- judged#4, #94, #122 and #248 need new wording or a re-judgment (see U13, U16, F18 and section 5).
