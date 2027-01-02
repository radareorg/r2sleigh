# Does r2s think? Verdict

Sources: five reader lenses (pipeline, evidence, adaptivity, interproc, empirical) and a skeptic pass. Claims the skeptic refuted are dropped. I re-read route.rs:148-160, values.rs:500-505, returns.rs:795-799, native.rs:2080-2085, function_facts/mod.rs:1093 and render/values.rs:2833-2839 at HEAD 002a0a477, and they say what is claimed. Caveat: the release binary used for the observed runs may be one day older than HEAD.

## 1. Direct answer

r2s does both, at different levels. At the strategy level it is a fixed pipeline. Every admitted function goes through the same stages in the same order: admit, walk, read callees, SSA, optimise, seal, types, render. The route chooser is a constant that ignores its inputs ("There is one route now", crates/r2engine/src/route.rs:148-160). Inside that pipeline, the facts and the output are decided by each function's own evidence, and are often proven, not guessed:
- per-instruction obligation states;
- jump tables read from SSA value ranges;
- re-seals when callers disagree with the first seal;
- arity, results and noreturn solved as fixpoints over the call graph;
- certificates that revert a rewrite or refuse the whole function.

When evidence is missing, it normally prints a gap, a floor or a refusal instead of guessing. It does guess in a few places: an optimistic noreturn default, a value-range solve that silently drops to top, render-identical "assumed" frame extents, and a ub-free premise it never checks. It never reasons about which strategy to use, never sends type facts back to SSA, and never retries a refusal with more context.

## 2. Decision points that genuinely depend on evidence

| Decision | What decides it | file:line | Seen on real output |
|---|---|---|---|
| Machine admission | (arch, endian) against a graded list; anything else refused before analysis | crates/r2engine/src/route.rs:201-221; program/analysis.rs:603 | i386, arm32 and MIPS refused with a stated reason |
| Jump-table round | Runs only if the walk stops at a dispatch. Table proven from SSA value ranges, CFG walked again through it | crates/r2engine/src/native.rs:894, 910-923; crates/r2ssa/src/indirect.rs:184, 277, 356 | bomb phase_3: 8-case switch; noreturn:might_not_return: 5 cases checked against the decoded table at 0x2060 |
| Interface recovery | Preliminary SSA built, interface recovered from it, final SSA built under it | crates/r2ssa/src/function/mod.rs:3143-3147, 3206, 3223, 3345-3360 | - |
| Re-seal | Closed-world result decision differs from the first seal; member calls force a 2nd seal, a contract defect a 3rd | crates/r2engine/src/native.rs:2770-2839 | bomb: 5 restatements (3 kept, 2 rebuilt) |
| Indirect-call tables | Proven after the first prep, then resolve runs again | crates/r2engine/src/native.rs:2183, 3039-3049 | - |
| Per-instruction state | Obligation kinds, unsupported set and unproven exits give LiveObligation, UnsupportedUnknown, StructuralControlOnly or ProvenDead | crates/r2ssa/src/obligation.rs:1342-1350, 1415-1430 | ledger totals differ per function (6, 74, 2) |
| Statement or gap | Rendered only if LiveObligation; a call only if calls::plan proves it; otherwise a visible gap | crates/r2dec/src/render/values.rs:566-581, 1574-1612; codegen.rs:1180-1199 | 8676 gapped of 44441 obligations (25 ELFs, 460 functions) |
| Whole-function refusal | Any obligation refused, unaccounted or conflicting replaces the C | crates/r2dec/src/ledger.rs:705-713; crates/r2engine/src/lib.rs:1934-1960, 1993-1999 | 2 dynamic-frame refusals, 17 import stubs |
| Rewrite veto | A structuring stage is reverted if it breaks the control certificate; a final failure refuses | crates/r2dec/src/render/mod.rs:392-415, 116 | 0 reversions on bomb |
| Arity | Solved over the SCC condensation of the reached call graph, callee first | crates/r2engine/src/program/arity.rs:55-72; crates/r2ssa/src/arity.rs:445; dense.rs:858-863 | recursive func4 gets 3 params; phase_4 calls it with 3 args |
| Variadic tail | Count read per call from the format literal or a count argument | crates/r2ssa/src/arity.rs:1240; crates/r2abi/src/format.rs:142; crates/r2ssa/src/machine_context.rs:1801-1804 | the same printf gets its arity in one function and is a residual in another |
| Result resolution | Callee read alone, least fixpoint over a cycle, or outside_resolved | crates/r2engine/src/program/resolved.rs:120-158 | - |
| Closed-world result | Every caller's lane fates joined; disputes recorded | crates/r2engine/src/program/fates.rs:217-249 | proof line: "no call reads the integer result register (assuming closed-world)" |
| Noreturn | Composed from body halts and callee ends; joint least fixpoint | crates/r2engine/src/discovery.rs:408-432, 696; crates/r2engine/src/program/returns.rs:779-798; crates/r2dec/src/render/calls.rs:538-555 | explode_bomb inferred noreturn from exit; dead jump table pruned in might_not_return |
| Halting syscall | Body sealed and constants folded | crates/r2engine/src/program/returns.rs:715-725 | - |
| Stated convention | DWARF convention overrides the default row; an unknown code refuses | crates/r2engine/src/program/mod.rs:286 | - |
| /GS cookie | Proved by dataflow, refused past a 64-op budget | crates/r2ssa/src/security_cookie.rs:19, 90 | - |
| Loop form | Chosen from where the test sits in the loop | crates/r2dec/src/structure/rotate.rs:53 | - |
| Name vs. proof | A symbol `main` whose proven prototype contradicts the name is renamed | crates/r2dec/src/ast.rs:2072-2084 | aarch64 and Mach-O main renamed fcn_<addr> |
| Parameter types | Flow into library rows bound through the container-stated library | crates/r2engine/src/imports.rs:214-221 | ls xstrtoumax: 4 of 5 parameter types, `const char*` from strchr |
| Optimiser | SCCP, cc-fold and inst-combine iterate until no change, within a budget | crates/r2ssa/src/optimize.rs:131-170 | - |

## 3. Uniform or heuristic places, ranked by harm to output correctness

1. **Frame-extent "Assumed" obligations print the same C as proven ones.** crates/r2dec/src/render/values.rs:2835-2838; only a count in the proof line (proof.rs:53-58) says so. That is 1324 obligations in 35 of 460 functions. A reader cannot tell which accesses are unproven, so this is the closest thing to fabricated certainty.
2. **Noreturn defaults to "returns".** A callee the fixpoint never reached gets `unwrap_or(Return::Comes)` (crates/r2engine/src/program/returns.rs:798). If it is wrong, the C continues after a call that never returns and adds false paths. The default should be unknown.
3. **A value-range solve that runs out of budget silently drops to top.** `Err(_) => unsolved(..)` (crates/r2ssa/src/values.rs:504). It emits no refusal evidence and no proof-line clause. Proofs that depend on ranges (tables, pruning) disappear without a trace. This is conservative, not wrong, but it is invisible.
4. **ub-free is a stated premise that is never checked.** crates/r2dec/src/render/proof.rs:17-28. Stack-protector checks are elided under it. (The closed world is different: it is a request mode whose answer comes from joined caller fates. Only "no unseen caller" stays a premise.)
5. **Caller and callee disagree on one fact.** phase_4 declares func4 with u32 parameters while func4's definition renders u64. This is observed. The cause is suspected to be the per-site restatement at crates/r2types/src/function_facts/mod.rs:1570-1600, but that is not verified. It breaks "one fact, one owner".
6. **Type evidence travels only one hop.** CalleeFacts::derive gets `declared_callees`, which covers imports only (crates/r2engine/src/native.rs:2082-2083). Weaker types result, not wrong ones.
7. **Undeclared imports become residuals.** Imports are found by C identifier (native.rs:1559-1597). No row gives UnstatedImport::Undeclared, then a CallNotRendered gap. That is 527 of 765 call gaps (69%). One case: __isoc99_sscanf makes read_six_numbers' arity a floor, and phase_2 then renders as gaps. Honest, but it is the biggest source of residuals.
8. **The convention is a table row keyed by (arch, bits, kernel).** crates/r2abi/src/convention.rs:115, Go at :130. It is never inferred from the body, so a custom or LTO convention is read under the default.
9. **The route is a constant and the plan layer is dead.** semantic_route_plan (route.rs:154-160); select_engine_plan drops `_function_facts` (route.rs:114-131); should_use_prepared_semantic_view is `prepared.is_some()` (route.rs:191-197); the FallbackComment branch sits behind `let compatible = true;` (crates/r2types/src/function_facts/mod.rs:1093). This does no harm today, because the certificates decide the output. But it is dead typed policy, and it shows that no strategy is ever chosen.
10. **Uniform structuring.** One dominator-tree placement (crates/r2dec/src/structure/place.rs), with rewrites always in the same order (render/mod.rs:270-304). There is no node splitting or alternative for irreducible or huge bodies. Loop form ignores trip facts (bomb phase_2 stays `for(;;){..break..}`).
11. **Smaller items.**
    - Tail call means "branch to a known entry" (crates/r2engine/src/body.rs:17, 2037).
    - The escapes scan runs only for Elf/MachO (program/reads.rs:133).
    - Admission is a 2-entry list (route.rs:201), even where a decoder exists.
    - Full program discovery runs before any single pdd: 25 s for one libc function.

## 4. Missing reasoning that would most change output

| Missing loop | Effect on output | Owner (AGENTS.md) | Rough cost |
|---|---|---|---|
| Make noreturn three-valued (unknown instead of Comes) and record value-range Exhausted as refusal evidence | Removes the two silent optimistic defaults (§3 items 2 and 3) | r2engine (returns.rs); r2ssa (values.rs evidence) | Small: days. O(1) per query |
| Per-access marker or refusal for frame-extent Assumed | Ends render-identical unproven C | r2ssa states the extent; r2dec only spells it | Small to medium |
| Signature fixpoint over the call graph (callee typed with its local callees' inferred signatures, SCC least fixpoint like arity) | Deeper types; fixes caller/callee disagreements such as func4 | r2engine orchestrates the query; r2types owns signatures | Medium: weeks. Reuses the arity SCC driver; O(edges × lattice height) |
| One owner for a callee's declared signature, shared by caller and definition | Restores one fact, one owner | r2types | Small to medium; needs root cause first |
| Format-driven arity for undeclared variadic imports, and alias rows (__isoc99_sscanf to sscanf) | Would remove a large share of the 69% of call gaps | r2abi (rows, cited); r2ssa (tail_of already exists) | Small for rows; medium for undeclared inference without fabrication |
| Type to SSA feedback: a proven pointer or struct re-asks memory, slot and argument analysis | Better locals, fields, call args | r2engine orchestrates; r2ssa owns memory/frame; r2types supplies facts | Large: needs a bounded re-run with a stated budget and a query-database key |
| Escalation on refusal: re-ask with caller facts or a larger budget before leaving a residual | Converts some residuals into proofs | r2engine (refusal/fallback policy) | Medium; must state budgets and termination |
| Top-down parameter typing from call sites | Callee parameter types from how callers use them | r2engine (fates join) and r2types | Medium |
| Convention inferred and checked against the body | Correct C for static/LTO/asm functions | r2ssa evidence; r2engine policy; r2abi stays rows | Large |
| Strategy selection (structurer variants such as node splitting; lazy per-function path) | Fewer gotos on irreducible code; interactive cost | r2dec (structuring); r2engine (query laziness) | Large |

## 5. Score: 6 / 10 for "reasons per function on evidence"

**What earns points.**
- Facts are per function and mostly proven: obligations, tables, arity, noreturn, results and the closed-world join.
- Proofs are wired into output. Uncertified rewrites revert, unaccounted effects refuse the function, gaps are visible, and 0 obligations were unaccounted in the 460-function census.
- Several loops re-run on later evidence: table re-walk, re-seal, a third seal, the resolve re-run.
- Observed output differs where a template could not produce it: printf arity, explode_bomb noreturn, the renamed main.

**What costs points.**
- There is no strategy reasoning: a constant route and one structurer.
- There is no type feedback to SSA, and no escalation after a refusal.
- Type facts cross one hop only.
- Some uncertainty is hidden behind unmarked "assumed" accesses, a silent drop to top, a "returns" default and an unchecked ub-free premise.
- Most residuals come from missing library rows, not from limits of the analysis.

**In one line:** it thinks inside each stage, but it does not think about which stages to run or when to go back.
