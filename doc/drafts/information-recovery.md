# Information recovery: where facts are lost, and the mathematics to recover them

Status: draft for rulings (2026-12-02). Survey on `round-19` 00cf00fc, release build, Linux 64 cores.
Nothing here is built. Each fix names its owner, premise, proof, cost and the ruling it needs.

## 1. Survey

### 1.1 Loss census (715 functions, 13 binaries, x86-64 and AArch64)

`pddj` on up to 80 non-import functions of bash, pigz, bomb, vim, 0pack, pumasim, mtk-su,
libarm64.so, echo, ls-focal, ls-toybox, dwarf5-crash and rust_full (`scratchpad/census_loss.py`).

| Measure | Count |
|---|---|
| Source obligations: rendered / elided / residual / assumed | 100,330 / 30,559 / 16,436 / 2,584 of 150,122 (residual 10.9%) |
| Functions refused whole | 8 (7 in pigz: effect obligations refused) |
| Functions whose result is unproven | 574 of 707 (81%) |
| Functions whose parameters are a floor | 348 of 707 (49%) |
| Parameters spelled `r2sleigh_word_*` (sign unknown) | 705 |
| `CallNotRendered` gaps | 1,002: may-hand-on 369, import-undeclared 237, count-from-registers 113, variadic-count 92, declaration-disagrees 64, arity-floor 53, import-unplaced 38, other 36 |
| Reads of a value never assigned | 911: 534 follow a call that is itself a gap; of the rest, 74% are a result lane (RAX 416, X0 37, XMM0 13) |
| Held from entry | 290 (callee-saved and argument registers read where no parameter covers them) |
| Readability per rendered line | casts 0.72, load/store helpers 0.15, gotos in 23% of functions |

### 1.2 Whole-binary roots (bash, 1,568 functions)

Every function of bash, `aa` paid once (`scratchpad/floor_roots.py`). 796 have a floor (51%),
1,438 an unproven result (92%). A floor names its immediate causes ("a register past them reaches
the call to X"); following the callee edges to the first cause that is not another floor gives the
root. A function may have several roots.

| Root reached | Floored functions (of 796) |
|---|---|
| An unresolved transfer | 627 (78.8%); alone: 267 |
| An import with no row | 348 (43.7%) |
| An indirect call | 258 (32.4%) |
| A cycle the trace closes | 194 (24.4%): propagation from roots elsewhere; no cycle sustains its own floor |
| A callee whose header shows no floor | 107 (13.4%): mostly variadic tails, not a homes rule (below) |

The last bucket, by the `settle` rule that names the callee (53 edges): a variadic callee states its
format but the call's format is not a literal, 23 (16 at `builtin_error`, whose callers pass formats
`dcgettext` returns, e.g. `make_local_variable` at `0x3ef97`); a variadic callee states no format
parameter although the call passes a printf literal, 18 (17 at `0x30090`, a body that interprets its
format itself, so no rule states its tail); a refused callee whose row is a floor, 9; other, 3.
`HOLE_BUDGET`, homes and stack parameters name none.

Of the 149 functions whose own floor is an unresolved transfer, 140 hold `jmp qword [reloc.X]`: a
tail call through an import's GOT slot (ROADMAP D705), whose bound import the walk already knows
(`body.rs` `sealed_import`). 12 hold `jmp reg`. The import roots by reach: `__sigsetjmp` 177,
`using_history` 128, `killpg` 118, `setpgid` 114, `unstifle_history` 113, `__xstat` 50,
`__fprintf_chk` 47: ordinary glibc and libreadline entry points with no r2abi row.

**A/B: the GOT tail stated as a tail call** (temporary patch: `body.rs` records no stop for a
`jmp [slot]` through a sealed import slot; r2ssa already lifts it as a `TailCall`):

| bash | A | B |
|---|---|---|
| Floors | 796 | 602 (−194, −24%) |
| Own unresolved-transfer pins | 149 | 9 (the `jmp reg` ones) |
| `CallNotRendered` | 2,272 | 1,811 (−20%) |
| Residual uses (residual calls in the C) | 7,550 | 6,300 (−17%) |
| Unproven results | 1,438 | 1,438 |

The 78.8% reach was an upper bound: of the 627 floors reached, 194 cleared, 113 kept another root,
and 320 are still reached through the 9 `jmp reg` pins. One of those, `fcn.0003c420`
(`mov rdx, [rax+0x18]; … jmp rdx`, a tail call through a function pointer held in a struct), alone
reaches 303 floors. vim, pigz, bomb and ls-focal reach imports through PLT stubs, so they have no GOT
tails and do not move. r2dec still renders the slot tail as an `UnresolvedIndirectBranch` residual
because its indirect-branch path does not ask the tail certificate its direct tails use (with one tail
path, 126 of 155 sites render, e.g. `return strcpy(xmalloc(strlen(arg0) + 1), arg0)`). Of the 23
signatures B changed, two got weaker (2: the refinement theorem stops at the lattices). The probe's
worktree, a seed for the real D705: `.claude/worktrees/agent-adc37d0a08e054efa`.

### 1.3 Results (bash)

| Cause | Functions | What blocks it |
|---|---|---|
| Written | 756 | No caller read found, and void is never decided: the closed world is refused for the whole image (below) |
| WidthUnbounded | 615 | A caller reads the result, but the width rule (D610) needs every reader, which needs the closed world |
| EntryInput | 60 | A return hands back an entry value |
| Ambiguous, ForwardCycle | 7 | |

`fates.rs` `decided_result` decides `Read` from any reading call with no closed-world condition;
only `Unread` and `Void` ask every way in. Existence evidence is therefore already sound without the
premise; the width is not.

### 1.4 The closed world is refused per image, by one byte

| Binary | First refusal (`program/reads.rs`) | The bytes |
|---|---|---|
| bash | 152: code no body holds, 0x2fcab | `call [reloc.abort]` after a call to the noreturn `programming_error`: dead code, filler if the call were direct. With the A/B's filler fix the refusal moves to 0x2ff2c: an epilogue (`pop rbx; and [mem], imm; ret`) the compiler emitted after the noreturn `command_error` |
| vim | 152: code no body holds, 0x7abaa | alignment padding, then a block only an unresolved transfer reaches |
| ls-focal | 152: code no body holds, 0x11d3e | arms of `main`'s unresolved switch (4,046 bytes) |
| 0pack | 145: unwind flow unread (D598) | landing pads |
| pigz, bomb | none: the InitHook lines are evidence, not refusals | |

One local defect removes `Unread`, `Void` and every exhaustive width for every function of the image.
Measured with a probe that keeps going past the first refusal and superset-decodes each gap:

| Binary | Functions | Uncovered ranges / bytes | Of which jump-table arms | Entries the bytes name | Closed after localizing |
|---|---|---|---|---|---|
| bash | 1,568 | 5 / 74 | 0 (all dead code after noreturn calls) | 0 | 313 (20%; bash exports most of its functions) |
| vim | 4,701 | 35 / 6,089 | 34 | 26 (0.55%) | 1,325 (28%) |
| ls-focal | 387 | 5 / 5,461 | 4 | 10 (2.6%) | 282 (73%) |
| 0pack | 8,699 | 22 / 1,009 | 10 | 5 | 5,155 (59%), once its loader writes are stated |
| pumasim | 15,298 | 53 / 12,655 | 48 | 87 (0.57%) | 1,222 (8%), the same |

No uncovered byte is data in text or padding the filler rule misses. D598 localizes to the callees a
landing pad calls (305 in 0pack, 208 in pumasim). 0pack's and pumasim's remaining image-wide refusals
are `R_X86_64_64` loader writes against undefined `__cxxabiv1` type-info vtables in `.data.rel.ro`,
which name no function of the image. Separately, words in `.gnu.hash`, `.dynsym`, `.rela` and the ELF
header that equal a function address make 19 bash and 40 vim functions escape for no reason.

### 1.5 Never-assigned reads not right after a call gap (354)

Classified by the reaching definition (a script matched 20 hand labels; `scratchpad/na/`):

| Class | Reads | The missing rule | Owner |
|---|---|---|---|
| The defining call is a gap further back (through copies and phis) | 128 | none of its own: falls with the import, variadic and transfer roots | — |
| A 128-bit frame load whose address is never spelled (`movups xmm0, [rbp-0x80]`; rust, toybox, pigz) | 59 | a frame address is its object's place at any access width or direction: the 64-bit loads and the 128-bit stores of the same slots already read `frame + k` | r2ssa frame objects |
| A return merging a value with a void call's clobber (`free`) | 39 | none sound without the caller: C allows a non-void function to fall off its end (C11 6.9.1p12), so only the closed world's `Unread` decides it, and only if `Unread` renders without carrying the merge | rendering of `Unread` |
| A partial-register or lane merge whose live lanes are rewritten whole (`movsx ebx, bl`; four lane inserts) | ~25 | the bits above a fully rewritten lane are dead | r2ssa lanes |
| A stack parameter the body also writes | 24 | a written parameter is still the parameter (C parameters are mutable objects); a narrower read is a lane of it | r2ssa `caller_stack_slots` |
| DWARF formals at `DW_OP_GNU_parameter_ref` in `.isra`/`.part` clones | 20 | a formal the clone does not receive is no register argument | r2image DWARF |
| A call to a function every path of which exits, not stated noreturn (pigz `fail`) | 11 | composed never (D229) | r2engine discovery |
| A `va_list` overflow-area copy never rendered | 4 | — | r2dec |
| Flag and parity chains (unclassified) | 43 | — | — |

## 2. The model

A rendered construct needs facts. Each fact lives in a lattice with a top element for unknown, and a
residual is a needed fact at top. The engine solves a monotone system: per-body local facts, composed
over the call graph with premises. Three kinds of loss follow:

- **(a) A fact the image states and the engine discards.** Recovering it is a citation, not a theorem.
- **(b) A rule that fuses two facts, or applies a premise to the whole image.** These are new
  mathematics; their proofs are in section 4.
- **(c) A domain too weak to state the fact.** Cite the literature; prove only the reductions added.

**Refinement theorem.** Let the system Φ be monotone in its root statements ρ (imports, transfers,
premises) and let S(ρ) be its least fixpoint. If ρ' refines ρ (each root at least as precise), then
S(ρ') refines S(ρ) pointwise. Proof: Φ(·, ρ') ⊑ Φ(·, ρ) pointwise, so every post-fixpoint of Φ(·, ρ)
is a post-fixpoint of Φ(·, ρ'), hence lfp Φ(·, ρ') ⊑ lfp Φ(·, ρ) (Knaster–Tarski). ∎
So within the arity and result lattices a root refined from top can only improve or keep every
dependent fact, and roots are ranked by measured reach. Precision is ordered per component: evidence
sets by ⊇ (more proven reads), may-read sets by ⊆; each is a least fixpoint in its own order. The
theorem stops at the lattices: re-preparation, type inference (D610) and rendering consume them and are
not monotone. The D705 A/B changed 23 signatures; most narrowed toward bash's declared `int`
parameters, but `word_split`'s second parameter went from `u8*` to unproven and `fcn_3bae0`'s first
from `void*` to `u64`, and 45 refusal texts named the wrong cause. Every fix, a root refinement
included, therefore needs the census differential with each moved line judged. The theorem does **not** cover a changed rule: D693 made `settle` sound and moved 232
rows to floors. A rule change is a new Φ and needs its own differential.

## 3. Kind (a): facts stated and discarded

| Fact | Where the image states it | Owner | Reach |
|---|---|---|---|
| `jmp [GOT]` is a tail call to the bound import; `call [GOT]` to a noreturn import is filler | the relocation binding the slot; `body.rs` already resolves `sealed_import` | r2engine walk (D705) | bash floors −24% (A/B, 1.2); none in PLT-stub binaries |
| Prototypes of glibc, libreadline and bionic entry points | the libraries' public headers at a pinned tag | r2abi, rows generated from headers with file:line citations | 43.7% of bash floors; 237 + 38 gaps in the census |
| A translated format has msgid's directives | GNU gettext: `msgfmt --check-format` for `c-format` messages; no translation returns msgid | r2abi row for the gettext family + r2ssa dataflow | `__fprintf_chk(dcgettext(…, "GNU bash, version %s-(%s)\n", …), …)` and the variadic-count class (92 + 113 gaps) |
| The canonical frame address at every PC | `.eh_frame` CFI rows (read, then discarded: `r2image/unwind.rs`) | r2image states, r2ssa cross-checks | `DynamicFrame` and argument-area floors |
| Call-table targets | P5 `table_targets` (computed, used only for names) | r2ssa | indirect-call floors on table calls |
| Address-taken entries | `Escapes.takes` | r2engine | target sets for indirect calls (4.3: measured too coarse) |

## 4. Kind (b): new rules and their proofs

Notation. Sections σ ∈ {int, vec}; argument slots A_σ (x86-64 SysV: rdi…r9 and xmm0…xmm7; AArch64:
x0…x7 and v0…v7); result lanes L (rax, rdx, xmm0, xmm1; x0, x1, v0…v3). A call site cs has a caller
κ(cs) and a target set T(cs): one entry for a direct call, a set for an indirect one. kept(g) is the
set of lanes g's body provably preserves (the one call model, D693).

### 4.1 Result existence and result width are two facts

Today one cause (`WidthUnbounded`) holds 615 bash functions whose existence is proven. Split the
lane's fact into existence E ∈ {⊥, Exists, Void, ⊤} and a type τ.

**R1 (existence from a reader).** Premise P_C: the caller was compiled from well-defined C (or a
language using the C ABI) by a compiler conforming to the platform ABI. If a live use in κ(cs) reads
lane ℓ and its reaching definition is cs's definition of ℓ, then g returns a value in ℓ.
*Proof.* ℓ is call-clobbered in the ABI (SysV psABI v1.0 §3.2.1, and Figure 3.4 in §3.2.3: rax, rdx
and xmm0–xmm1 are "callee saved: No" [V]; AAPCS64 §6.1.1 Table 2, r0–r7 "Parameter/result registers
(Caller-saved)", and §6.1.2 for v0–v7 [V]). A compiler may treat a value in ℓ after the call as
defined only if (i) it is the call's result, or (ii) under interprocedural register allocation
(`-fipa-ra`) the compiler knows g does not write ℓ. The read's reaching definition is cs's definition
of ℓ, which exists only when ℓ ∉ kept(g), that is, when g may write ℓ, so (ii) is impossible. Under
P_C the read corresponds to a source-level use of a value, so (i) holds; using the value of a call to
a function returning void violates C11 6.3.2.2p1 ("shall not be used in any way"), and using the
value of a function whose body falls off its end is undefined (6.9.1p12) [V]. ∎
This holds with no closed world, as `decided_result` already decides `Read`. It refines Van
Emmerik's returns(p) = modifieds(p) ∩ ret-filter ∩ ⋃_{c calls p} live(c) (thesis 2007, eq. 3.11
[V]): the union over callers needs every caller for *void*, not for *existence*.

**R2 (void under a closed world).** If every activation of g returns to the continuation of a known
call site, directly or through forwarding tail calls, and ℓ is dead after every such site, then
declaring g void in ℓ preserves every observable behaviour of the whole program.
*Proof.* `ret` transfers control to the return address the activating call pushed. Under the premise
that address belongs to a known site, or, after a tail call, to the forwarder's caller (covered by
the transitive condition). The value of ℓ at g's return reaches only that continuation, where it is
dead, so no observable event depends on it. ∎

**R3 (exact width from the callee, no premise).** Let v_r be the value of integer lane ℓ (N bits) at
return r. If every v_r lies in [0, 2^k) as an unsigned value, declare `uint{k}_t`; if every v_r lies in
[−2^(k−1), 2^(k−1)) as a signed value, declare `int{k}_t`; take the least such k ∈ {8, 16, 32, 64}.
Then every reader, of any width w, computes from the C call expression the bits the machine leaves.
*Proof.* For w ≤ k the reader truncates: C11 6.3.1.3p2 (conversion to an unsigned type is reduction
modulo 2^w) matches the machine for unsigned targets, and conversion to a signed narrower type is
implementation-defined (GCC and Clang: modulo, the existing ub-free premise). For w > k the C value is
preserved (6.3.1.3p1), so a `uint{k}_t` widens by zero extension and an `int{k}_t` by sign extension,
which equal v_r by the range hypothesis. ∎
The ABI leaves the bits of a narrow returned value above its type unspecified, and the consumer
extends (psABI §3.2.3 and its footnote 20 [V]). R3 does not rest on the ABI: it reads the bits the
analysed callee actually leaves, so it holds for this binary whatever its callers assume.
x86-64 and AArch64 32-bit writes zero the upper half, so where the returned value's definition is
itself a 32-bit write, or an explicit zero or sign extension, k is bounded with no new domain; the
range domain of 5.1 narrows further (masks, `setcc`, wrapping arithmetic). R3 changes policy: D610 seeks the source's type ("only agreement pins it"); R3 prints a type that is
exact for every reader. **Ruling needed.**

**Signedness.** The fill decides the sign the proof allows: a zero fill admits `uint{k}_t` (or the
sign-unknown word), a sign fill `int{k}_t`. A signed type over a zero fill is exact only if every
reader is known to read at most k bits, which needs the closed world; R3 never pairs them.

**A/B (temporary probe in `read_width`, reading the fill r2ssa already states,
`RecoveredResult::above`):**

| | bash (all 1,568) | vim (120) | ls-focal (120) | ls-toybox, AArch64 (120) |
|---|---|---|---|---|
| `WidthUnbounded` | 615 → 10 | 43 → 0 | 39 → 1 | 35 → 3 |
| Unproven results | 1,438 → 833 | 118 → 75 | 114 → 76 | 114 → 82 |
| Decided at 32 / 64 bits | 230 / 375 | 24 / 19 | 6 / 32 | 8 / 24 |
| `r2sleigh_carrier_` | 4,691 → 1,942 | 455 → 175 | 373 → 247 | 308 → 194 |
| Never-assigned reads, `pddj` residual entries (bash 6,307), `CallNotRendered` | unchanged | unchanged | unchanged | unchanged |

R3 recovers widths and removes carriers; it removes no residual. Callers of a result that is read
already render `rax_N = callee()`; the unassigned reads follow calls whose result r2ssa states as void
or unstated, and the 534 after a call gap fall only with the import, variadic and transfer roots.
No 8- or 16-bit result is decided (x86 narrow writes leave the upper bytes, so `movzx eax, al` lands at
32). 62% of bash's decisions are full-width words where the source may hold a pointer (`xmalloc`):
D610 would call those `PointerWide`; R3 calls them a 64-bit word, exact by width, silent on
pointerness. Six functions checked against the disassembly and every caller are exact. The
equivalence corpus has no `WidthUnbounded` record, so its gate cannot grade R3; a fixture is needed.

### 4.2 The closed world decided per function

**Premise P_K (code-address provenance).** Every runtime control-transfer target is a constant the
image holds (an immediate, a PC-relative constant, a data word or relocation), a return address
pushed by a call, or an entry the container states (entry point, init and fini arrays, exports, LSDA
landing pads).

**CW-local.** Let U be the executable bytes no walk decoded, and C(U) the set of direct transfer
targets, fallthrough targets and constants in the *superset decoding* of U, an instruction at every
byte offset (and every instruction set on an interworking machine). If g's entry is not in
C(U) ∪ Escapes ∪ StatedEntries, then the ways into g are exactly its walked call sites.
Precondition: every address constant that lands inside walked code lands on a walked instruction
boundary, or the superset decoding also starts there (overlapping-instruction shapes, audit W6);
checked in O(constants · log instructions).
*Proof.* An execution that reaches g from U executes instructions starting at offsets of U; decoding
is a function of offset and mode, so each such instruction is in the superset. Its transfer into g is
direct (target in C(U)), a fallthrough (in C(U)), or indirect through a value that by P_K is a
constant of the image (in C(U) or Escapes) or a stated entry. All are excluded, so control reaches g
only from walked code, whose transfers into g are its known sites. ∎
Cost O(|U|·d), d the longest instruction; the largest U measured is 12.6 KB. One uncovered byte then
refuses only the entries it can name (under 3% of entries, table 1.4), not the image. Three
consequences stay distinct: a direct call from uncovered code is an unread call of its callee; a
constant naming an entry takes its address; a landing pad (D598, named by the LSDA) refuses only the
callees it calls. Preconditions: the loader-write reader states a relocation against an undefined
symbol as naming that import, and `Escapes` stops reading words of the container's own metadata
(`.gnu.hash`, `.dynsym`, `.rela`, the ELF header) as stored code pointers. Resolving bounded relative
jump tables (vim `0x7ab78`, `movsxd; add; jmp rax`) removes most of U. **Ruling needed** (P_K stated
as a premise on the proof line).

**A/B (temporary switch in `Escapes`, 120 functions each):**

| | ls-focal | vim | bash |
|---|---|---|---|
| `pddj` moved | 31 | 18 | 5 |
| Gained the closed-world premise | 8 | 7 | 2 |
| Result cause moves | WidthUnbounded → PointerWide 16, → WidthBetween 2, → proven word 3; Written → Unread 3 | WidthUnbounded → WidthBetween 3, → word 2, → PointerWide 1; Written → word 2 | 3 to a word or WidthBetween |
| Anything → `void` | 0 | 0 | 0 |
| Never-assigned reads changed | 0 | 0 | 0 |

Constants landing inside walked code all land on instruction starts (0 per binary from the reference
index); the precondition holds. Three moved functions checked against the disassembly are sound. The
payoff is small for two reasons that are rulings, not mathematics: a decided `Unread` renders as an
unproven carrier, not `void` (doc/adr-scratch-result.md, "Rendering of Unproven"), and the
equivalence harness calls each function from outside, comparing `rax` against the source's DWARF
return type (`tests/equiv/spec.py`, `rt/equiv_rt.c`), so a result that is void only in the closed world
cannot be graded per function. CW-local is a correctness cleanup (one byte no longer refuses an image)
worth about +5% wall, not an information lever, unless void-in-context gets its own rendering and
its own grade.

### 4.3 Indirect calls read the union of their possible targets

Today an indirect call may read any slot (`settle`, `MayRead::Any`). Under P_K and 4.2, the targets of
an indirect call lie in AT, the entries named by a constant anywhere (walked code, data words,
C(U), stated entries), or in a P5 table's proved set.

**T1.** may(cs) = ⋃_{g ∈ T(cs)} may(g) is a sound upper bound on the slots cs reads, and
ev(cs) = ⋂_{g ∈ T(cs)} ev(g) is a sound lower bound (whichever target runs reads every slot of the
intersection).
*Proof.* The runtime target is some g ∈ T(cs). By the soundness of may(g) (resp. ev(g)) for direct
calls, the slots read are within may(g) ⊆ ⋃ (resp. include ev(g) ⊇ ⋂). ∎
**Measured: not worth building yet.** Address-taken entries are 7–26% of functions (bash 300, vim
1,221, 0pack 1,441). Their may-read rows already cover every slot: the union is "any slot" in bash,
vim and 0pack (and all 14 slots in pigz). Even over exact rows only, all six integer slots are in the
union, so the only gain would be float slots, and 62–70% of address-taken rows are floors, some caused
by indirect calls themselves. A precise target set needs field-sensitive function-pointer flow (which
entries are stored where a load at `[base + 0x18]` reads), not the address-taken set. P5 call tables
add nothing measurable (one table, 0pack's `.init_array` loop, already stated).

Both operators are monotone, so the arity system keeps its least fixpoint. P_K is BinCFI's premise
(USENIX Sec'13 [V]): sound only where every code pointer starts as a constant or a simple PC-relative
computation. Jakstab (VMCAI'09 [V], Thm 1–2) proves the least CFG solution of such an analysis
unique and reached in any order. Were it built, one summary node for AT,
computed once, would serve every indirect site in O(|AT|).

### 4.4 Arity as an interval, restated

With these rules the D694 lattice reads as an interval. ev(f) is the least fixpoint of
EV_f ∪ {s : (s, cs, t) ∈ H_f, t ∈ ev(T(cs))}. may(f) is the least fixpoint of
MAY_f ∪ {s : (s, cs, t) ∈ H_f, t ∈ may(T(cs))}. Here H_f is the hand-on relation, and EV_f and MAY_f
are f's own reads. Then count(f) = 1 + max ev(f) and exact(f) ⟺ no pin ∧ max may(f) < count(f).

- **A1 (upper bound).** Every entry slot read in any execution is in may(f). By induction on the
  trace prefix ending at the read: the read is in f (in MAY_f) or in a callee reached through H_f
  (in may of the target, which T contains by P_K).
- **A2 (lower bound).** Under P_C a C function reads an argument slot's entry value, or hands it on
  untouched, only if that slot carries a declared parameter or it saves a variadic register area.
  The entry values of other registers have no source-level name.
- No published work proves an arity bound. TypeArmor (S&P'16 [V]) measures its under- and
  over-estimates, and Lin and Gao (S&P'21 [V]) show compilers skip rewriting an argument register
  that already holds the value, which breaks call-site counting. A1 and A2 avoid that: the
  call-site side reads the callee's summary (the one call model), never the ABI's clobber rule.
- **A3 (determinism).** Both are least fixpoints of monotone maps on finite lattices (2^A per body),
  so every fair asynchronous iteration reaches them, whatever the order or the thread count: Cousot,
  "Asynchronous iterative methods", Grenoble R.R. 88, 1977, Thm 2.3.1 [V] (monotone operator, fair
  schedule, from a prefixed point; no continuity or chain condition assumed). Cost O((V + E)·|A|) bit operations, |A| ≤ 16: one word per body.

### 4.5 Variadic counts through gettext

**V1.** Premise P_gettext: for a `c-format` message, every translation has msgid's conversion
directives in number and type, and with no translation the family returns msgid. Under P_gettext and
ub-free, the variadic arguments of a printf-family call whose format is the untouched result of
`gettext`, `dgettext` or `dcgettext` on a literal msgid are those msgid's directives consume; the
vector-register count is bounded by AL on x86-64 (psABI §3.2.3: "an upper bound … in the range 0–8"
[V]). For `ngettext` the directives are msgid_plural's: gettext checks every translated form against
msgid_plural, and allows a form fewer directives, never more ("Translating plural forms"; `format.c`
[V]). A form consuming fewer arguments is harmless: excess arguments are evaluated and ignored (C11
7.21.6.1p2). The premise rests on `msgfmt --check-format` ("both strings should have the same number
of '%' format specifiers, with matching types", for entries flagged `c-format` [V]) and on gettext
returning msgid when no translation exists (gettext(3) [V]); a catalog built without the check
breaks it. **Ruling needed.**

The composition rule (a variadic body that hands its parameter and its own `va_list` to a cited
`v*printf` has a format parameter) already exists: `recover_interface.rs` `body_proven_format_parameter`,
which is how `builtin_error` states its format. V1 is what its gettext-formatted callers lack. A body
that interprets its format itself (bash `0x30090`) has no stated tail, and stays a floor.

## 5. Kind (c): domains

### 5.1 Values: ranges that wrap, and known bits

r2ssa's strided interval is unsigned and does not wrap; overflow, `or`, `xor`, `sext`, `neg` and loads
go to top, and a mask loses alignment. The proposal is a reduced product of wrapped signed and
unsigned intervals, known bits (value/mask pairs) and a stride, as in the Linux eBPF verifier. The
tristate-number transfer functions for add and sub are proven sound and optimal in O(1), and mul sound
(Vishwanathan et al., CGO'22 [V]). These joins are not distributive, so this domain stays a monotone
abstract interpretation with widening on the sparse SSA driver, not an IFDS problem. It serves R3, jump tables with
sign-extended indices, AL bounds, masks and stack realignment (`and rsp, -16`, `DynamicFrame`), and
cast removal. Known bits have height 64 per value; intervals need widening with thresholds taken from
the guards.

### 5.2 Casts: a cast is needed only where high bits are read

**C1.** For op ∈ {+, −, ×, &, |, ^, ~, << k} on W-bit values and w ≤ W,
trunc_w(op(x, y)) = op_w(trunc_w x, trunc_w y).
*Proof.* Reduction modulo 2^w is a ring homomorphism Z/2^W → Z/2^w, since 2^w divides 2^W; the bitwise
operators act per bit; bit i of x << k is bit i − k of x, below w when i < w. ∎

C1 is necessary but not sufficient in C: operands narrower than `int` are promoted to signed `int`,
and `uint16_t a * uint16_t b` overflows `int` at 65535² = 4,294,836,225, which is undefined. So a cast
is dropped only where the promoted evaluation is also free of signed overflow, proven by ranges or
known bits; otherwise one operand keeps an unsigned cast (`(uint32_t)a * b`). LLVM's DemandedBits
gives the per-opcode demand rules [V]; Ghidra's `CastStrategy` models promotion [V]; no published
algorithm proves a minimal cast set (Dramko et al., USENIX Sec'24 [V], classify extra casts as C3).
Comparisons, `/`, `%`, `>>`, widening and float conversions read high bits. So a cast is needed only
where C's conversion of the operand's declared type differs, on the bits its consumer demands, from
the machine's interpretation. One pass bottom-up (C type, known bits) and one top-down (demanded bits
and signedness) decide every cast in O(n). The precondition is the type environment: r2types computes
a type per value and r2dec never reads it (every local is `uintN_t`). Pointer arithmetic is excluded;
a cast that turns pointer scaling into byte offsets stays (the `u32*` example).

### 5.3 Types and structuring (later)

r2types' solver has upper bounds only, no variable-to-variable subtyping and no `Element` constraint.
Subtype constraints with lower and upper bounds (Retypd) are the reference. Structuring: the control
certificate (iii) forbids reaching-condition guards; DREAM-style structuring is semantics-preserving
but needs a certificate ruling. Both follow the roots.

### 5.4 The frameworks this needs

The literature survey (tags: [V] read in the primary text, [S] abstract or snippet only) reduces the
needs to four frameworks, three of which the engine already has in part:

1. **Interprocedural distributive dataflow** (IFDS, Reps–Horwitz–Sagiv POPL'95 [V], Thm 4.1; IDE,
   TCS'96 [V], Thm 4.8; weighted pushdown systems, SCP'05 [V]). May-read and may-kill sets are
   gen/kill: O(E·D). Must-preserve is distributive but not separable: O(Call·D³ + h·E·D²).
   doc/adr-next-pass.md's claim that these facts are not distributive is wrong for both. Pushdown
   witnesses are path certificates for printed facts.
2. **Monotone abstract interpretation with widening** on the sparse SSA driver: the value domain of
   5.1 and jump-table bounds.
3. **Certified structuring.** DREAM's reaching conditions (NDSS'15 [V]) are proven here for acyclic
   single-entry regions under four conditions (exclusive and exhaustive tags, tags fixed when their
   node runs, no condition read before its node runs). DREAM itself has no proof. SAILR (USENIX
   Sec'24 [V]) is closer to source than DREAM (edit distance 22.64 against 45.99).
4. **A demand-driven red-green query database** with from-scratch consistency (Adapton PLDI'14 [V],
   Thm 4.3; build systems à la carte JFP'20 [V]) — what `query::db` already is.

## 6. Order, by measured reach and cost

Ranked by residual reduction (measured where an A/B ran, otherwise estimated from reach, which the
D705 A/B shows overstates about threefold), labels second.

| # | Fix | Kind | Owner | Measured or expected | Ruling |
|---|---|---|---|---|---|
| 1a | Complete the glibc and POSIX rows from the headers: 24 of bash's 201 glibc-bound imports have none (`getgid`, `getegid`, `getppid`, `getpgrp`, `setpgid`, `tcsetpgrp`, `killpg`, `dup`, `alarm`, `tzset`, `stpcpy`, the `__xstat` family, `__sigsetjmp`, …) | a | r2abi | estimated, not A/B'd: these and 1b reach 348 of 796 bash floors; import gaps are 237 + 38 of the census's 1,002 call gaps (27%) before any cascade | none (refines roots) |
| 1b | Bind unversioned imports of a library DT_NEEDED names (readline's `using_history`, `rl_add_defun`, …: today "unversioned and DT_NEEDED names more than its C library"), and cite that library's rows | a | r2engine `imports.rs` (D701), r2abi | the readline share of the same 348 | the D701 binding premise; citation policy for non-libc rows |
| 2 | GOT tail calls and GOT filler (D705), and one tail path in r2dec | a | r2engine walk, r2dec | A/B: bash floors −24%, call gaps −20%, residual uses −17%; PLT-stub binaries unchanged | none |
| 3 | Variadic tails through gettext formats (V1) | a + b | r2abi, r2ssa | up to 23 of 53 bash pin edges (16 at `builtin_error`); a share of the 205 variadic and count gaps in the census (unmeasured) | P_gettext |
| 4 | Bounded relative jump tables (signed index) | c | r2ssa values, indirect | table `jmp reg` pins (vim `0x7ab78`) and 94–99% of the uncovered bytes in vim, ls and pumasim | none |
| 5 | Result width from the callee (R3), existence from a reader (R1) | b | r2types | A/B: bash `WidthUnbounded` 615 → 10, unproven results 1,438 → 833, carriers −59%; 0 residuals | machine-exact types |
| 6 | Wrapped ranges and known bits (5.1) | c | r2ssa values | the precondition of 4; 8- and 16-bit widths for 5; frames | none |
| 7 | Type environment and cast removal (C1 with the promotion rule) | c | r2types → r2dec | casts per line below 0.72 | none |
| 8 | Per-function closed world (CW-local), with the two preconditions | b | r2engine, r2image | A/B: 4–26% of `pddj` move, labels only, 0 `void`, 0 residuals; a cleanup unless void-in-context is ruled | P_K |
| — | Indirect calls over the address-taken union (T1); function-pointer tail calls | b | — | deferred: the union is already "any slot"; a function-pointer tail (bash `fcn.0003c420`, reaching 303 floors) needs field-sensitive function-pointer flow | — |

Fixes 1, 2 and 4 refine roots, so no lattice fact can be lost; fixes 3, 5 and 8 change rules. All of
them need the census differential against round 19, because types and rendering downstream are not
monotone (2).

## 7. Also found

- **A soundness regression, bisected to the D694 merge (cb3b5243); D693's merge is clean.** Under gcc
  and clang -O1/-O2, `shapes.c`'s mutual recursion (`shape_mutual_even` ↔ `shape_mutual_odd`, each a tail
  jump to the other, each base case `xor rax, rsi; ret`) is stated with exactly one parameter: the call
  drops the accumulator and the base case reads `RSI_0` as a residual, so 9 records `differ` where master
  holds all 182. `Arity` composes alone skeletons, where the result is unproven, so a read whose value
  feeds only a return is counted neither as evidence nor in may-read. That breaks A1 (every slot read in
  any execution is in may(f)): the implementation dropped reads the theorem requires. A fix with a
  regression test from the bytes and a blocking equivalence run is in progress.
- **Process.** Equivalence did run on #430 and named D694's `differs` (run 46736751426), but the
  ratchet was already red since D693's merge (one judged residual-trap left unblessed), round items
  merged locally without their own PRs, and #430's checks went unread: that is how a dropped argument
  went unseen for three merges. Equivalence must block every item that changes what is proven
  (arity, results, types, rendering); only the census and timing may report until the round's exit.
- r2s takes no address expressions (`s main+4`, `pd 3 @ 0x2fcab-8`): the survey's S2, met here while
  measuring.
- Probe worktrees, never to be merged, kept as seeds: D705 `.claude/worktrees/agent-adc37d0a08e054efa`;
  CW-local `.claude/worktrees/agent-ae49a4758b2905f34`; R3 `.claude/worktrees/agent-a859ad6f8072f0297`.
