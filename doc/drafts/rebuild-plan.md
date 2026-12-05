# Rebuild plan: what to rewrite, redesign and patch

Status: draft (2026-12-02). Synthesised from four lenses (interprocedural facts; values, memory and frames; types and rendering; stated facts, discovery and process), each critiqued adversarially, over doc/drafts/information-recovery.md and the code. The `non_negative` unsoundness in section 4 was confirmed by hand: `IntLeft`/`IntMult` keep non-negativity, but `zext32(x) << 32` sets bit 63.

# Information recovery: survey and rebuild plan

## 1. What the survey says

- **Census** (715 functions, 13 binaries): 10.9% of obligations residual, 81% of results unproven, 49% of arities floors, 1,002 call gaps, 911 never-assigned reads (534 right after a call gap), 0.72 casts per line, gotos in 23% of functions.
- **Floors come from roots, not the solver.** bash: 796 of 1,568 floored. Roots by reach: unresolved transfers 78.8% (140 of 149 own pins are `jmp [GOT]`), imports without a row 43.7%, indirect calls 32.4%. The GOT-tail A/B cut floors 24%, call gaps 20%, residual uses 17%; reach overstates gains about 3×.
- **Result existence is sound; width is not.** `decided_result` (fates.rs:1300) decides `Read` from any reading call; width waits on every reader, hence on the image-wide closed world. R3 A/B (bash): WidthUnbounded 615→10, unproven −42%, carriers −59%, residuals unchanged (D721).
- **One byte refuses a whole image's closed world** (bash: 74 dead bytes after noreturn calls). Closing per entry moved 4–26% of `pddj`, labels only.
- **Indirect calls:** the address-taken union already covers every slot.
- **Never-assigned** (354 not after a gap): 128 earlier-gap fallout, 59 128-bit frame loads, 39 void-call clobber merges, ~25 lane merges, 24 written stack formals, 20 DWARF clone formals, 11 uncomposed noreturns. In the code, the 59 come from the 64-bit term cap, and the lane merges at rust_full 0xd6b0 from a whole-function exit gate (the class's share unmeasured).
- **Soundness:** D694 (cb3b5243) dropped a read feeding only a return, unseen for three merges (9 differing records per the draft, 11 per fix 42d59ea9).
- **Types:** r2types solves per-value types (evidence.rs:48) that r2dec never reads; locals take their machine class (values.rs:1157).

## 2. Rewrites

**No engine rewrite is justified:** the proposed generic driver, IFDS solver and frame value-set analysis each recover 0 residuals; floors trace to roots, and D654 measured 0 records from frame precision. One tooling rewrite survives: **r2abi rows generated from pinned headers** (D242 open part, D667; feeds D701).
- *Why:* hand-copied rows, checked afterwards, so gaps surface one binary at a time: 24 of bash's 201 glibc imports lack a row, no readline table exists, 163 rows are uncited, no POSIX row cites a line. Row-less imports reach 348 bash floors (est. ~100–120 recovered).
- *New:* `scripts/gen_abi_rows.py` runs `clang -Xclang -ast-dump=json` per pinned header and feature mode, emitting prototype, include, `cite=file:line@lib-tag`, noreturn, `format`, `format_arg`; a cited overlay holds only facts no header states. Offline.
- *Deletes:* hand transcription (~730 rows), prose citations, most of void-rows.txt, the `-aux-info` reader.
- *Gate:* generated rows equal committed rows against a sysroot pinned in CI (else D30); census judged per stage.
- *Size, prerequisites:* M; pin per soname major (bash NEEDs libreadline.so.7: readline 7.0); bash's 24 rows first.

## 3. Redesigns

1. **Result as three facts: existence, width, C type** (D721; restates D610 for results). `SourceReadLanes::Integer{widest}` (lib.rs:156) fuses existence with width; `premises()` (lib.rs:118) stamps ClosedWorld on `Read`; float existence fails when readers disagree on width (fates.rs:1367). *New:* CallBoundary owns existence, each variant naming its premise; r2ssa states the fill at returns; r2types picks the least exact width, O(returns). *Deletes* `every_read`, `bounded`, `reads_known` (fates.rs:997-1063), `widest`, three width causes. *Gate:* a width-unbounded equivalence fixture (none exists); Read carries no ClosedWorld, Unread does. M.
2. **Interface verdict as typed `pddj` fields** (new row; D640, D703). Typed causes (contracts.rs:332) are printed as prose (proof.rs:373-398) and regexed back (census.py:235, :749). *New:* r2dec `ProofClauses` carries arity, floor causes, result state and an `owed` cause per unassigned read (from the SSA def chain); proof line and JSON print one value. S–M; first, since every later differential reads it.
3. **Terms wider than 64 bits** (new row; takes D671's 128-bit half). `MAX_LITERAL_BITS = 64` (machine/mod.rs:570) caps term width (term.rs:35); import refuses wider (import.rs:959, :1438), so a u128 load reads by name an address the certificate elided (reproduced, rust_full 0x8a20). *New:* non-literal terms up to the widest MachineType. *Gate:* `movups xmm0,[rbp-0x30]` spells `frame + k`; the 59 reads go to 0. M.
4. **Byte demand per exit; one noreturn owner** (new row). One unnamed exit stops the whole body from releasing Insert bases (function/mod.rs:1074, semantic/mod.rs:558); at rust_full 0xd6b0 the walk ends a block at `jmp __rdl_oom`, which r2ssa cannot prove noreturn. *New:* an unnamed exit demands only the bytes live into it; r2ssa reads discovery's noreturn fact. O(V+E). *Gate:* lane reads at 0xd6b0 go to 0; measure the class's share first. S–M.
5. **One format fact per call site** (new row, under D720). Arity reads formats only from resolved constants (recover_interface.rs:2940-2951); rendering follows translations (boundaries.rs:189-375), so bash 0x3ef97 traces the translation yet stays a floor. The gettext rule is a name table (contracts.rs:3054). *New:* one r2ssa fact both read; the rule a cited r2abi `format_arg` row. M; est. ≤23 of 53 bash pin edges.
6. **Bind imports per name** (D701). `unversioned` (imports.rs:117) binds per container, refusing every unversioned bash import; `bind` (:215) carries no premise. *New:* the one needed library whose cited table declares the name binds it, under a stated premise; two refuse. Sonames map to headers (libreadline bundles history.h; libdl is glibc's dlfcn). M.
7. **Types reach the C** (D700 + D156). `CExpr` has no type, so lowering casts per operator (terms.rs:100, :272, :377); only adjacent casts collapse (ast.rs:394). *New:* typed literals first (20–30% of casts in two hand samples, est.); `type_of` (Unknown for intrinsics); one O(n) pass deleting a cast only under a proven lemma preserving the parent's type; locals at their r2types type where it holds the class's bits. *Gate:* 0 identity casts at seal. L; after D721.
8. **One declaration per callee** (D350, T, D713, HACK-5). Each site copies the signature, and `return_type` (values.rs:1938) uses that site's read width: 64 DeclarationDisagrees gaps. *New:* key it by callee in the query database, width from D721. M.
9. **Caller stack slots per access** (new row; narrower reads go to D647). One store voids every read of a formal (caller_stack_slots.rs:32-38, :68): 24 reads. *New:* a read whose memory version is live on entry reads `argN`. S.
10. **Closed world per entry** (D723, round 25). `Escapes` refuses the image at its first defect (reads.rs:131-171). Labels only: after the metadata patch, D705's filler and P_K. M.

## 4. Patches at the owner

| Patch (where) | Evidence / gate |
|---|---|
| Land D694's fix (42d59ea9) | It roots written lanes only `if result == Unproven`: restate its invariant. Reconcile 9 vs 11. Add `census.py stats` arity_restated to the gate |
| Decision-free arity observation (recover_interface.rs) | `pdd` states 6 parameters, callers 7 (adr-cold-closure.md:732); property test over every `closed`; `at_row` deletion waits on OR21 |
| D705 GOT tails (body.rs, spelled.rs) | −24% floors. The walk decides once; noreturn `call [slot]` is filler; one r2dec tail path; TailSlot ignores sealing (machine_context.rs:2049) |
| ngettext family reads msgid_plural (contracts.rs:3058) | Can drop `n` today |
| `DW_OP_GNU_parameter_ref` formal is Unpassed (debug.rs:827) | 20 reads |
| Escapes skips LoaderMetadata (reads.rs:475) | 19 bash, 40 vim |
| EveryWayIn as a greatest fixpoint (fates.rs:1079) | A cycle reads as false today |
| Typed reason a noreturn is not composed (discovery.rs:645) | 11 reads |
| `non_negative` (walk.rs:2397) | Unsound: zext32 << 32 sets bit 63 |
| Spill slots killed by overlapping stores and calls (address.rs:641) | Latent wrong `&argN->f_K` |
| IntSExt keeps its range; R3 reads ValueRanges | Before any D722 build |
| r2types Element constraint, dense interning, Bottom-cause counter | Element already decided |
| Area floors and `stacked` blank register may-read (arity.rs:366, :660) | Measure first; `stacked` is likely the larger share |
| Cyclic write components (writes.rs:128) | One-shot seed; measure first |
| Re-choose D722's witness | vim 0x7ab78 is a reload a store killed (reload.rs:105-107), not a domain site |
| `jmp rdx` reach (arity.rs:711-717) | Measure first: does the `kept` arm, not real feeds, carry `fcn.0003c420`'s 303 floors? |
| SD's in-certificate items | Before any flag-guard clause |
| adr-next-pass.md:127 | May-read and may-kill are distributive gen/kill |

## 5. Process

- **Encode D714 in CI.** #430 carries `full-ci`, so equivalence ran and named D694's `differs`, but the ratchet was already red and the checks went unread. Keep the ratchets green on the integration branch, read the PR's checks at every push, and run both ratchets for any PR based on a round branch (D729).
- **A1 containment, independent of recovery:** may(f) ⊇ every entry slot with a raw SSA use, minus A2's exemptions; an engine test over shapes.c (fails on cb3b5243) and a D45 mutant.
- **Census:** keep the text diff; a typed column triages moves, never blesses them.
- **Experiments on probe branches**, never environment switches.
- **One counter per ratchet:** D700's 0.74 is the census sweep's (0.7427), the draft's 0.72 another script's (D30).
- **Gate the contradiction:** count never-assigned reads whose definition was certified-elided (certified.rs:316).
- **Reconcile the survey:** 911 − 534 = 377, yet it reports 354 and its classes sum to 353.

## 6. Order and dependencies

- **Round 19:** CI condition → D694 fix under blocking equivalence → A1 test → decision-free arity observation → OR21 decides D718.
- **Round 20:** typed `pddj` → D721 and its fixture → D705 (moved up from round 21, ruling 5) → bash's 24 rows, then the generator (D242, D667) → D701 (readline 7.0 rows hand-cited) → format fact, ngettext fix, D720 → D350, D700, D156 → width cap and caller slots, alongside P4/D14/D647.
- **Round 22:** per-exit demand and the noreturn owner, alongside P7.
- **Round 23:** D722 with a new witness; jump tables through D656/D657; SD; D654/D674.
- **Round 24:** F2 absorbs the frame-analysis merge; a shared component solver only once lattices settle.
- **Round 25:** D723, with P_K and D598. **Round 26:** D45 adds the containment mutant.

New rows from D724: typed interface; format fact; wide terms; per-exit demand; decision-free arity observation; caller slots; row-less patches.

## 7. Open rulings

1. Does `Read` rest on UbFreeSource (P_C), or on no premise?
2. May settled arity over direct calls drop ClosedWorld (reversing cold-closure invariant 5, D592)?
3. OR21 (D718).
4. Is an identity hand-back on an argument-slot lane (xmm0, x0) accepted as a named loss?
5. Should D705 move into round 20?
6. Should D3 be amended for typed declarations and cast lemmas?
7. Do sealed-slot tails stay in D619's count?
8. Pending: P_K (D723); OR13 (D674, blocking frame helper sites).

## Merged and dropped

- **Merged:** frame partition, frame byte array and the four frame analyses into P4/D14, D647, D513, F2; jump tables into D656/D657.
- **Dropped:**
  - Generic driver: no gain.
  - IFDS solver: no measured loss; it would undo D694's vim cold cut (87.0→39.7 s).
  - f2 extent mismatch: the u128 load never reaches `inside()`.
  - 128-bit masks: the IR holds Inserts.
  - CFI rows: cannot root SP after alloca.
  - Void-in-context: 0 voids; weakens two gates.
