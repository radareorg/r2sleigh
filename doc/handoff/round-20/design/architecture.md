# r2sleigh architecture audit at 459a282d5 (origin/round-19c)

Scope: the whole workspace (13 crates, ~376k lines of Rust across 538 files), read against AGENTS.md,
ROADMAP.md (Rounds 20 to 26), doc/engine-vision.md and the ADRs. Read-only, in a detached worktree.

Each claim carries one of two tags:
- **[V]** verified, by reading the cited lines or running the cited command at this commit.
- **[S]** suspected: inferred and not traced to the end.

Paths are relative to `crates/` unless they start with `scripts/`, `tools/` or `doc/`.

This is the second version of the report; the first was lost when the host rebooted. It is rebuilt from the
same investigation, and it adds the real output of the Dylint gate and the ast-grep gate (§5, §6), which the
first version did not run.

## Scores

| # | Dimension | Score | One line |
|---|-----------|------:|----------|
| 1 | Ownership | 5 | The crate graph is clean and policy lints work, but r2dec still decides every C type, all callee prototypes and some elision facts, and reads switch proof straight from r2ssa certificates (3 standing Dylint warnings). r2engine formats output for its frontends. |
| 2 | Contracts | 5 | The query DB and the r2source verdict enums are well typed. The engine boundary is not: 37 `Result<_, String>` in requests.rs, a route contract that never varies, boundary verdicts encoded as bools, and facts carried in typedef names. |
| 3 | Algorithmic structure | 5 | The dense-id machinery exists and new code is linted, but 99 "LX2 debt" allows, 45 grandfathered scans-in-loop (56 sites) and 52 block-address-keyed items remain. The CFG, dominator tree and fixpoint driver themselves are keyed by `u64` address. |
| 4 | Size and complexity | 4 | 65 production functions run over 150 lines (19 over 300). r2ssa is 140k lines with a 34-module dependency cycle in which the IR and fact layers depend on each other. Five ADRs exceed 50 KB. |
| 5 | Anti-hack | 7 | Name lints at deny and ast-grep rules hold; the ast-grep gate run confirms exactly 13 findings against a baseline of 13, and 12 of them are benign. The residue: r2dec strips radare2 namespaces and gives an unclassed parameter a default class. |
| 6 | Gates and tests | 7 | The gates are broad and well ratcheted. Ratchets freeze debt rather than reduce it, the allow-with-reason escapes go unaudited, mutation testing covers PR diffs only, and r2types, r2source and r2il have no integration tests. The Dylint gate run passes at exactly 5 warnings, but 3 of the 5 are an r2dec ownership violation that a ratchet freezes rather than fails. |
| 7 | Determinism and concurrency | 8 | Fixed hasher enforced by clippy, interner `Hash`/`Ord` on text, deterministic pool gather with width-equality tests, panic isolation. Residual risks: a process-global interner that is never freed, and the "gathers commute" invariant is tested, not proven. |

**Overall: 6/10** (mean 5.9). The discipline (rules, lints, ratchets, gates) is unusually strong, and the
crate DAG is sound. What remains is concentrated: the semantic core is not yet shaped for Round 20's
"stated facts reach the C". There is no typed per-value C-type fact, refusals and verdicts are strings,
and callsite facts exist in three copies.

---

## 1. Ownership (5/10)

### What holds
- **[V] The crate DAG matches the table** (`cargo metadata --no-deps`):
  - r2engine does not depend on r2image; it reads the container only through `Source`.
  - r2s → {r2engine, r2image, r2s-tui}.
  - r2s-tui depends on no workspace crate.
  - r2dec → {r2il, r2rewrite, r2source, r2ssa, r2types}.
  - `cargo machete` finds no unused dependencies.
- **[V] Route and refusal policy is not in r2dec.** `RenderStop::Refused` goes back to r2engine (handled at `r2engine/src/lib.rs:2193`). The r2dec route and callee-ownership Dylints exist (`tools/dylints/r2sleigh_lints/src/lib.rs:95-135`).
- **[V] Names do not decide facts.** `NAME_DECIDES_FACT` is at deny; there are 17 allows (16 in r2engine, 1 in r2dec), each with a `NAME_READ_REASONS` reason (`lib.rs:303`).
- **[V] r2s is a command surface.** No program-fact caching and no classification. r2s-tui holds only lines and layout.

### Violations

**O1 [V] r2dec decides C types for locals, parameters, results and callee prototypes.** r2types exposes no per-value or local type fact for it to read.
- `r2dec/src/render/terms.rs:56-65`: `c_type(MachineType)` always yields `uintN_t`, `float`/`double` or a bitvector. It is applied to every bound value at `render/values.rs:1157-1164`.
- `render/values.rs:1248-1259`: `value_type` falls back to unsigned at the byte width.
- `render/values.rs:2997-3030` (`parameters`): r2dec reconciles the declaration with the register class via `agreed()`, cuts the parameter list, and, with neither available, uses `CTypeLike::machine_bits` (`:3017`).
- `render/calls.rs:739-817`: argument and result classes. Stack arguments default to unsigned at `:751-756`; pair results are forced unsigned at `:492-499`.
- `render/mod.rs:563-600`: the result falls back to the machine word, in three places counting `values.rs:132-144` and `:2516`.
- `r2types/src/facts.rs:489`: `FunctionTypeFacts` has no local or value type field.
- Unsigned-at-width is sanctioned today by the decompiler-rewrite "Spelling (D3)" rule; OR23 asks to amend it. Even so, the decision lives in the renderer, and Round 20's D700, D156 and D713 all need an r2types owner first.

**O2 [V] Callee declarations are inferred in r2dec.**
- `render/values.rs:175-200`: `extern_decl`.
- `:1954-1984`: `declaration` and `decide_prototypes`.
- `:3195`: `joined`, keyed `BTreeMap<String, Option<CExternDecl>>` at `:95-97`.
- This is D350 and HACK-5. Round 20's exit requires `decide_prototypes` deleted.

**O3 [V] r2dec re-derives facts r2ssa should state.**
- `r2dec/src/certified.rs:85-122` (`close_over_control_copies`) walks `use_sites`/`def_of` to extend r2ssa's return-control and call-target sets. Those sets decide elision, even though the file header says "read off r2ssa's facts alone".
- `render/values.rs:2621-2653` (`restores`): a backward def-use worklist deciding frame-teardown elision.
- `:757-770` (`return_address_slot`) and `:1406-1449` (`entry_read`).
- `render/tags.rs:26-165`: layout and tag reconciliation over `SourceTypeGraph`.

**O4 [V] r2engine formats output for frontends.** engine-vision.md says "the engine never formats output for any of them".
- `r2engine/src/json.rs` (596 lines): presentation payloads.
  - String spellings: `arg:{slot}`, `stack:-0x…`, `addr:` at `:385-393`; residual callee text at `:322-328`.
  - radare2 6.2.4 key layouts: `InfoJson` and `StringJson`, `:547-596`.
- `r2engine/src/lib.rs:2474`: `/* r2sleigh refused … */`.
- `lib.rs:1440`: `Display for EngineRendering`.
- `native.rs:528-560`: the low-tier text listing and register spelling.
- `names.rs:77` and `:218-230`: radare2 string escaping and `r_name_filter` spelling.
- `lib.rs:2560` and `r2dec/src/codegen.rs:1798` are byte-identical comment-escaping functions: two owners of one spelling rule. The ast-grep run reports both (§5).

**O5 [V] One callsite fact lives in three structs, and they have drifted.**
- r2ssa `CallsiteCertificate`, `semantic/certificates/mod.rs:341-360`: `variadic: bool`.
- r2ssa `SourceCallBoundaryFact`, `semantic/facts.rs:919-960`: `variadic: Option<bool>`.
- r2types `CallsiteArgumentFacts`, copied field by field at `function_facts/prepared.rs:1175-1192`.
- r2engine `FunctionInfo.variadic`, `program/info.rs:27`.
- The comment at `certificates/mod.rs:339` still says variadic comes from "radare2's prototype". That is stale: radare2 supplies no analysis now.

**O6 [V] The interprocedural summary exists three times.**
- r2ssa `FunctionSemanticSummary`, `interproc/mod.rs:452`.
- r2types `CalleeFact`, copied by `summary_to_callee_fact` (`r2types/src/analysis/mod.rs:437-481`, including a 1:1 enum remap at `:427-435`).
- `SummaryHelperView`/`InterprocSummaryView`, `function_facts/prepared.rs:648`, `:683`.

**O7 [V] r2types computes certificates no one outside r2types reads.** `field_access_certificates`, `array_index_certificates`, `out_param_certificates`, `scalar_array_render_candidates` and `signature_certificate` are referenced only under `r2types/src` (grep over all crates). **[S]** That is cost per function with no consumer, or a contract r2dec should be reading for Round 23 records.

**O8 [V] radare2 flag namespaces are known in r2dec.**
- `r2dec/src/ast.rs:1991-1998` strips `sym.imp.`, `imp.`, `reloc.imp.` and `sym.func.imp.`.
- `render/globals.rs:145-166` strips `obj.`, `reloc.` and `sym.`.
- Naming belongs in r2engine `names` or r2s.

**O10 [V] r2dec reads switch proof straight from r2ssa's prepared certificates** (found by the Dylint run, §6).
- `r2dec/src/render/values.rs:418`, `:805` and `:2417` read `artifact.certificates().switches`, keyed by block address, including the `BranchInd` selector.
- `R2DEC_DIRECT_PREPARED_CONTROL_FACTS` (`tools/dylints/r2sleigh_lints/src/lib.rs:129`) says control proof reaches rendering through `FunctionFacts`. It is at Warn, so these three sites stand in the baseline of 5.
- Round 23's structuring (**SD**) and Round 21's AArch64 tables (D704) both touch switches. Each will add to this bypass unless `FunctionFacts` carries the switch proof first.

**O9 [V] An r2s analysis smell, minor.** `r2s/src/commands.rs:1150-1190` (`izz`) scans section bytes for strings in the frontend; `section_of` at `:1222` does a linear search per string.

## 2. Contracts (5/10)

### What holds
- **[V] The query DB is typed end to end** (`r2engine/src/query/db.rs:54-114`): associated `Key` and `Value`, `Retention`, `Cycle`, 67 `Query` impls.
- **[V] r2source verdicts are mostly enums**: `SourceArity`, `SourceFunctionReturn`, `SourceUnprovenCall` in `r2source/src/contracts.rs`. r2ssa re-exports these rather than copying them.
- **[V] No internal JSON reparsing** in the 5 semantic crates: `serde_json::Value` appears only in tests.

### Violations

**C1 [V] The engine's request boundary is stringly typed.**
- `r2engine/src/program/requests.rs` has 37 `Result<_, String>` signatures (grep count).
- A typed `Cycle` is flattened with `format!("{cycle:?}")` (`:636`); `NativeRefusal` with `.to_string()`.
- `lib.rs:2483-2546` Debug-formats typed errors into strings.
- `native.rs:384-385`: `NativeRefusal::Prepare(String)` and `Lift(String)` discard the typed `SsaPrepareError`.
- Totals: 71 `Result<_, String>` across r2engine, r2types, r2ssa and r2dec src.
- Round 21's RF, D29 and D49 ("every refusal is a record") cannot land on this surface without rewriting it.

**C2 [V] The route contract is vestigial.**
- `route.rs:154-160`: `semantic_route_plan` ignores all of its arguments and returns `Standard`.
- `:191-197`: `should_use_prepared_semantic_view` returns `prepared.is_some()`.
- `route.rs:48`: `EngineTypedRouteDecision` has one variant.
- `r2types/src/function_facts/mod.rs:1093`: `let compatible = true;` makes the refusal branch and `TypeAnalysisError::IncompatibleDecompileRoute` unreachable.
- `DecompileRouteFacts` holds `reason: Option<String>`, `fallback_comment: Option<String>` and `use_prepared_semantic_view: bool` (`function_facts/mod.rs:697-704`).
- AGENTS.md names `DecompileRouteFacts` a canonical contract, but nothing is decided through it.

**C3 [V] Request types are shaped for the radare2 plugin era.**
- `EngineFunctionInput` (`lib.rs:765-772`) carries `blocks: Vec<R2ILBlock>`, `arch: Option`, `source_snapshot: Option` and `semantic_metadata_enabled: bool`.
- The only production caller, `native.rs:1519-1527`, passes `blocks: Vec::new()` because "the artifact owns the lift".
- `lifted_block_count` (`lib.rs:1276-1281`) chooses between two owners of the lift.
- `EngineFunctionInputQuality` (`lib.rs:775`) duplicates r2types `FunctionInputQualityFacts` (`function_facts/mod.rs:716-743`).
- `decompile_function_from_input` (`lib.rs:1765`) is a second entry point. Tests use it, e.g. `tests/engine/legacy_route_interlock.rs`.

**C4 [V] Boundary verdicts are bool soup.**
- `SourceCallBoundaryFact` (`r2ssa/src/semantic/facts.rs:919-960`) has `complete`, `arguments_complete`, `results_complete` and `arguments_proven` beside `refusal: Option<…>`. The relation "None exactly where both hold" is documented, not typed.
- The `variadic_argument_count_evidence`/`_refusal` pair of Options recurs in 3 structs.
- `FunctionInfo` (`r2engine/src/program/info.rs:17-48`) mixes analysed and refused states.
- `FunctionTypeFacts` and `FunctionTypeFactInputs` (`r2types/src/facts.rs:489`, `:509`) are field-identical.
- Counts: 74 bool fields in r2ssa structs, 37 in r2engine, 25 in r2types (sub-survey count; spot-checked).

**C5 [V] Facts are carried in spelled names and read back.**
- `r2dec/src/prelude.rs:693-725` uses `starts_with(UNREAD_TYPEDEF | RESULT_TYPEDEF | UNSTATED_WORD | UNPROVEN_PARAMETER)` on `CType::Typedef { name }`.
- `codegen.rs:1168` finds the proof line by `starts_with("r2dec proof:")`.
- This is exactly what D724 ("census.py parses no proof prose") has to undo.

**C6 [V] Parallel representations.** `r2ssa/src/defuse.rs:18-48` (`DefUseInfo`) holds presentation-name `String` maps beside exact `SSAVar` maps. Its only consumer is `r2sleigh-cli/src/export.rs:250`.

## 3. Algorithmic structure (5/10)

### What holds
- **[V] Dense-id infrastructure is in place.** `r2ssa/src/dense.rs` defines `dense_id!(BlockId)` and others. `ENTITY_KEYED_MAP` and `SCAN_IN_LOOP` are at deny in r2ssa, r2types, r2dec and r2engine (`*/src/lib.rs`), so new debt fails.
- **[V] Budgets mostly refuse with evidence rather than keep a partial result.** Examples: `r2ssa/src/optimize.rs:1729-1747` (`FOLD_DEPTH` emits `refusal_evidence!`), `r2dec/src/structure/condition.rs:11` (`NODE_BUDGET` refuses the chain), `r2ssa/src/security_cookie.rs:90` (returns false, the safe side). 29 named budget constants in total.

### Debt held by allows and grandfather tables
- **[V] Entity-keyed maps:** 99 `allow(entity_keyed_map, reason = "debt: … (ROADMAP LX2)")` sites, plus 71 more allows justified as "a few ids each".
  - Heaviest files: `r2ssa/src/semantic/facts.rs` (13), `semantic/shared.rs` (11), `interproc/mod.rs` (8), `r2rewrite/src/import.rs` (8).
  - The "few ids" reasons are unaudited claims about input size. **[S]** Some are function-scale on large bodies.
- **[V] Scans in loops:** `STANDING_SCANS` in `tools/dylints/r2sleigh_lints/src/function_scale.rs:122` lists 45 items (56 sites: r2ssa 39, r2types 4, r2dec 2), marked "unaudited".
- **[V] Block-address maps:** `STANDING_BLOCK_KEYS` (`:311`) lists 52 items (72 sites). They include `r2ssa::cfg::CFG::addr_to_node`, `domtree::DomTree::*`, `fixpoint::forward_on_edges` and `Solution::entry/exit`, and `natural_loops`.
  - The IR's own graph spine is keyed by `u64` address over a petgraph `DiGraph` (`r2ssa/src/cfg.rs:9-11`), not by `BlockId`. This is F2.1's.
  - r2dec structuring keys by block address (`r2dec/src/structure/place.rs:18-29`) and by label `String` (`structure/tails.rs:192-326`, `condition.rs:648-1170`).
- **[V] A private memo outside the query DB:** `SSAFunction.natural_loops: OnceLock` (`r2ssa/src/function/mod.rs:3579`), invalidated by hand at `:3861`, `:3963` and `:3989`. `CACHE_OUTSIDE_QUERY_DATABASE` covers r2engine only (`is_cache_owner_span`, `tools/dylints/.../lib.rs`), so r2ssa memos are unguarded.
- **[V] A repeated whole-function rebuild:** `r2dec/src/render/mod.rs:190-218` (`spell_function`) rebuilds `Values::new` (canonicalising, `plan_calls`, `Demand::bind_all`) once per merge retry. **[S]** That is O(merges × n) on large bodies.

## 4. Size and complexity (4/10)

### Measured [V]
- **Lines by crate:** r2ssa 139.8k, r2engine 79.1k, r2dec 31.3k, r2types 22.7k, r2sleigh-lift 21.5k, r2s 20.1k, r2image 12.5k, r2il 11.0k, r2abi 10.6k, r2source 10.5k, r2rewrite 10.2k.
- **Largest files:**
  - `r2ssa/src/recover_interface.rs` 6,390
  - `r2ssa/src/function/mod.rs` 5,573
  - `r2source/src/contracts.rs` 4,720 (~930 of it tests)
  - `r2engine/src/native.rs` 4,703
  - `r2sleigh-lift/src/disasm/mod.rs` 4,654
  - `r2ssa/src/obligation.rs` 4,525
  - `r2ssa/src/machine/mod.rs` 4,451
  - `r2ssa/src/arity.rs` 4,310
  - `r2engine/tests/engine/native.rs` 10,341 (407 KB of tests in one file)
- **Function length** (a brace-matching script): 15,024 fns. 75 run over 150 lines, 65 of them production; 19 production fns run over 300.
  - Top: `r2ssa/src/machine/lowering.rs:71 lower_op` 813; `rename.rs:1227 rename_op` 790; `semantic/certificates/mod.rs:798 collect_prepared_function_certificates` 607; `semantic/boundaries.rs:1578 collect_source_boundary_facts` 599; `r2il/src/validate.rs:822` 569; `r2image/src/lib.rs:697 held` 551; `r2ssa/src/block.rs:581 convert_op` 546; `obligation.rs:890 collect` 506; `function/mod.rs:2918 construct` 478.
  - Several are opcode matches (`lower_op`, `convert_op`, `format_op`), where length is inherent. The certificate and boundary collectors are not.
- **Structure baseline** (`scripts/structure-baseline.txt`; long_comments and tuple_params recomputed): `too_many_lines` 235 (threshold 80), `excessive_nesting` 423, `too_many_arguments` 68, `cognitive_complexity` 17, `long_comments` 2,253, `tuple_params` 287.
- **r2ssa module cycle** (`cargo modules dependencies --package r2ssa --lib --no-fns --no-types --no-traits`, then SCC over top-level modules): 71 modules, 390 edges.
  - One SCC of **34 modules** spans IR and facts together: cfg, domtree, graph, block, phi, rename, fixpoint, function, liveness, semantic, obligation, values, machine_context, site_boundary and optimize.
  - Example edges: `function::build → semantic::certificates::{call_results, returns, shared}`; `function::stage → optimize`; `function → obligation`.
  - Smaller cycles: `arity ↔ recover_interface` and `name ↔ var`.
  - Item **L** (L5, round 24) owns the layering. Meanwhile every Round-20 fact lands inside this knot.
- **r2ssa layering:** it depends on `r2sleigh-lift` and `sleigh-config`, so the IR crate builds the C++ chain. That is L6's.
- **Docs:** `doc/adr-call-boundary.md` 255 KB, `adr-cold-closure.md` 178 KB, `adr-result-side.md` 167 KB, `ROADMAP.md` 199 KB. These read as logs, not designs. **[S]** The "one-to-two-line comment linking the ADR" rule pushes history into ADRs that no one can review.

## 5. Anti-hack (7/10)

**[V] ast-grep gate, run.** Command: `AST_GREP=<ast-grep 0.51.3> python3 scripts/anti_hack.py`, using the release zip pinned in `.github/workflows/ci.yml:190-191`. Its sha256 `22803eb0…97ca47` matched. Result: exit 0, "anti-hack findings: 13 (baseline 13)", and the rules' own seeded cases passed.

The first version of this report located these findings by grepping the rule patterns, because `sg` on this host is `/usr/bin/sg -> newgrp`, not ast-grep. The real scan reports exactly the same 13 sites:

| Rule | Sites (from `ast-grep scan`) | What | Verdict |
|------|-------|------|---------|
| env-switch-below-r2s | `r2dec/src/debug.rs:12,16` | debug trace knobs | benign; one feeds symbol names, see below |
| env-switch-below-r2s | `r2dec/src/placement_mutants.rs:39` | `R2SLEIGH_WRITE_ORDER`, a perturbation gate | benign, but D733 prefers no in-tree switch |
| env-switch-below-r2s | `r2il/src/refusal_evidence.rs:34` | `R2DEC_TRACE_REFUSAL` | trace |
| env-switch-below-r2s | `r2sleigh-lift/src/temporary_move.rs:19` | `R2S_MOVE_TEMPORARIES`, the D36 perturbation gate | benign |
| env-switch-below-r2s | `r2ssa/src/function/mod.rs:5145` | `R2SLEIGH_DUMP_IL` | trace |
| env-switch-below-r2s | `r2ssa/src/semantic/shared.rs:931` | `R2SSA_TRACE_CALLDEF` | trace |
| name-equals-literal | `r2dec/src/ast.rs:2080,2089` | `main` | legitimate: C keys on the identifier |
| rendered-text-rewrite | `r2dec/src/codegen.rs:1798`, `r2engine/src/lib.rs:2560` | `*/` escaping in comments | legitimate but **duplicated** (two owners) |
| test-cfg-in-production | `r2ssa/src/function/edit.rs:30,159` (the attribute starts) | `cfg_attr(not(test), expect(dead_code))` on unused plan variants | benign; dead API kept for a future pass |

The verdicts come from reading each site.

**[V] Remaining anti-hack residue:**
- r2dec's radare2-namespace stripping (O8).
- `symbol.rs:220-230`: identifiers change under a debug environment switch (`__L<line>`).
- `render/values.rs:3017`: an unclassed parameter gets `machine_bits(width)`. That is a type default where no fact exists, not a residual.

**[V] Clean:** name-based callee classification in r2dec is test-only. `summary_*` locals and corpus names do not occur in production; the summary-local-spelled and corpus-name-in-code rules report 0 in the scan.

## 6. Gates and tests (7/10)

### What holds [V]
- 13 CI gate families (`.github/workflows/ci.yml`): quality, dylint, kani (23 harnesses), mutants-diff, leftovers, census, census-count, scaling, source-gold, equivalence on x86-64 and aarch64, diff-r2, hostile, coverage, radare2-plugin, iaito.
- Every structure count is a held ratchet: `structure-report.sh`, `comment_runs.py` (2,253), `tuple_params.py` (287), `unused_pub.py` (1,029, recomputed exactly), `doc_identifiers.py` (0), Dylint warnings (baseline 5), ast-grep (13, confirmed by the run in §5).

### Dylint gate, run

**[V] Run:** `bash scripts/quality-gate.sh --only dylint` in a detached worktree of 459a282d5. It passed: "Dylint warnings: 5 (baseline 5)", "quality gate passed", exit 0. It linted `--lib --bins` across the workspace in 2m17s of checking. The 5 warnings, all at Warn level:

| Lint | Site | What |
|------|------|------|
| `r2dec_direct_prepared_control_facts` | `r2dec/src/render/values.rs:418` | `artifact.certificates().switches.get(&block.addr)` |
| `r2dec_direct_prepared_control_facts` | `r2dec/src/render/values.rs:805` | `artifact.certificates().switches.values()` |
| `r2dec_direct_prepared_control_facts` | `r2dec/src/render/values.rs:2417` | `BranchInd` selector read from `certificates().switches` |
| `r2dec_observed_literal_construction` | `r2dec/src/render/calls.rs:187` | `CExpr::Observed { ids, expr }` built literally instead of via `observe_one`/`observe_all` |
| `display_names_outside_rendering` | `r2types/src/analysis/mod.rs:717` | `source.display_names()` read in type analysis |

Reading of the result:
- **[V]** Three of the five are an ownership violation the gate tolerates. r2dec reads switch proof straight from r2ssa's prepared certificates, keyed by block address, instead of through `FunctionFacts` (see O10). The ratchet holds the count; it does not fail the violation. The same lint at deny would have forced the owner.
- **[V]** The `display_names_outside_rendering` hit is r2types reading display spellings during analysis. That is a small instance of Non-Negotiable 6 (names are hints) outside `NAME_DECIDES_FACT`'s reach. **[S]** Whether it decides anything was not traced.
- **[V]** The baseline of 5 is an exact count, so a fix must lower `tools/dylints/r2sleigh_lints/warning-baseline.txt` in the same change.

### Gaps
- **[V] Ratchets freeze debt but do not retire it.**
  - The 1,029 unused-pub items: r2ssa 461, r2types 189, r2engine 139. Top files: `r2ssa/src/function/mod.rs` 71, `semantic/facts.rs` 53, `r2types/src/function_facts/mod.rs` 50.
  - With 2,253 long comments and 423 excessive-nesting sites, the rule is "may fall" with no owner or slope. Only LX2, F2.1 and D764 have owners.
- **[V] Allow-with-reason is an unaudited escape.** 71 entity-keyed allows rest on a size claim ("a few ids"), and 5 scan-in-loop allows on a stated bound. No gate checks the claim; a `scaling.py` shape per allow would.
- **[V] Some lints are scoped too narrowly.** `CACHE_OUTSIDE_QUERY_DATABASE` covers r2engine only. `R2DEC_*` ownership lints are Warn, so they count toward the warning baseline and do not fail on their own.
- **[V] Mutation testing:**
  - CI runs only `diff-mutants` on PR lines.
  - The `mutants` phase covers `r2ssa/src/var.rs` "local only" (`scripts/quality-gate.sh` usage).
  - `frame_agree.py` is local only, a known blind spot (audit T21).
- **[V] Test pyramid** (`#[test]` counts, src / tests): r2ssa 960/21, r2engine 185/1015, r2types 206/0, r2source 56/0, r2il 134/0, r2dec 248/3.
  - Canonical contracts (r2types, r2source) have no public-surface integration tests, against AGENTS.md's "a crate's public surface → `crates/<crate>/tests/`".
  - r2engine's integration suite is strong but concentrated in one 10k-line file.
  - **[S]** That file's compile time dominates.
- **[V] The route contract has a canonical name but no behaviour** (C2). A test asserting `DecompileRouteKind::FallbackComment` (`tests/engine/legacy_route_interlock.rs`) grades a vestige.

## 7. Determinism and concurrency (8/10)

- **[V]** `clippy.toml` disallows std `HashMap`/`HashSet`/`RandomState` (D338). BTree maps dominate: r2engine 469 vs 3 Fx; r2dec 229 vs 18 Fx.
- **[V]** `r2ssa/src/name.rs:1-2`: `InternedName` `Hash` and `Ord` read the text alone, and `text_hash` is a fixed function (`:67-91`). Interning order cannot reach output through ordering.
  - Equality is pointer identity (`:45-49`), sound because the table is a singleton.
- **[V]** `r2engine/src/pool.rs:1-2`: workers run pure tasks, and the database thread gathers in the workers' order. "Gathers must commute" is the invariant.
  - `tests/engine/pool.rs:64-250` checks equal answers and equal counts across widths, refusals and panics, on synthetic trees.
  - **[S]** Commutation is tested, not proven, for real gathers. Round 19's exit ran W = 1 against W = 64 byte-identical on the corpus (ROADMAP).
- **[V]** Panic isolation: `r2engine/src/isolation.rs:1-25` and `catch_unwind` at `pool.rs:286,432,609,812` and `query/db.rs:1494`. A panic becomes a refusal with its location, and memos never hold what unwound.
- **Risks:**
  - **[V]** The interner is process-global and "stored once and never freed" (`name.rs:1`, `static READERS` at `:315`). **[S]** Hosted in radare2/iaito for long sessions, its memory grows with every name ever seen. D588 bounds held facts, not this.
  - **[V]** Pointer-identity `Hash`: `SsaArtifactAuthority` (`r2ssa/src/function/mod.rs:198-201`), `GenuineLiftAuthority` (`r2sleigh-lift/src/disasm/mod.rs:661-664`), and `query/db.rs:626,720` dedup by `as_ptr`. All are membership-only today; iterating any such set would be address-ordered. No lint guards this.
  - **[V]** Six process-wide `OnceLock` env reads below r2s (§5). The perturbation knobs are meant to change no output; only the gates check that.

---

## Root-cause debts, ranked by how much they block Rounds 20 and 21

| Rank | Debt | Where | Why it matters for R20/R21 | Size | ROADMAP owner |
|---|---|---|---|---|---|
| 1 | No typed per-value, local, parameter or return C-type fact; r2dec decides types | `r2dec/src/render/terms.rs:56`, `render/values.rs:1157,1248,2997-3030`, `render/calls.rs:739-817`, `render/mod.rs:563`; absent from `r2types/src/facts.rs:489` | R20's casts per line below 0.74, signed locals, `size_t n` in `afi` and `pdd`, typed declarations. Every one of these needs r2types to state the type and r2dec to spell it. Until then each R20 item patches the renderer. | Large: a new r2types contract, plus re-plumbing `Values` typing, ~3-5k lines | D700, D156, D713, **T**; blocked on OR23 (still open) |
| 2 | Verdicts and refusals are strings at the engine boundary | `r2engine/src/program/requests.rs` (37 `Result<_,String>`, `:636`), `lib.rs:2483-2546`, `native.rs:384`, `route.rs:33-37`, `DecompileRouteFacts` | R20's D724 (`pddj` and the proof line from one typed value; census parses no prose) and R21's RF, D29 and D49 (refusals are typed records with a catalog). Both need a typed refusal enum from r2ssa up to r2s. | Medium-large: one `Refusal` type threaded through ~70 signatures | D724 (verdict), **RF**/D29/D49 (records); nobody owns the requests.rs signature rewrite as such |
| 3 | Callee declarations inferred in r2dec | `r2dec/src/render/values.rs:95-97,175-200,1954-1984,3195` | R20's exit requires `decide_prototypes` deleted and `extern_agree.py` at 0 (HACK-5: wrong prototypes printed as fact). | Medium: the join moves to r2types keyed in the query DB | D350, HACK-5, gap G21 |
| 4 | Callsite and summary facts copied across three structs, and already drifting | `r2ssa/src/semantic/certificates/mod.rs:341`, `semantic/facts.rs:919`, `r2types/src/function_facts/prepared.rs:1175`, `r2types/src/analysis/mod.rs:437`, `r2engine/src/program/info.rs:27` | R20's D721 (result width from the callee), D350 (one declaration) and D738/D728 each add a field. Today each lands three times or picks a copy. R22's **P7** call contracts inherit it. | Medium: collapse to the r2ssa certificate plus a typed view | None explicit (**T** mentions "name-keyed def maps"; **SM** covers summaries' build, not their copies) |
| 5 | Vestigial route and request contract | `r2engine/src/route.rs:154-197`, `r2types/src/function_facts/mod.rs:1093`, `r2engine/src/lib.rs:765-772,1276,1765`, `tests/engine/legacy_route_interlock.rs` | A canonical contract (AGENTS.md) that decides nothing invites R20/R21 refusals to be bolted onto `reason: Option<String>`. Deleting it first gives D724 and RF a clean seat. | Small-medium: mostly deletion | None; propose a row before D724 |
| 6 | r2dec re-derives r2ssa facts (elision closure, frame teardown, entry reads, layout reconciliation) | `r2dec/src/certified.rs:85-122`, `render/values.rs:757,1406,2621-2653`, `render/tags.rs:26-165` | R20's D647 (r2ssa states which frame objects a rendering names), D725 and D728 (stack formals read as parameters) move these facts upstream. Their r2dec copies must be deleted in the same items, or two owners remain. R23 records inherit `tags.rs`. | Medium | D647 partly; others unowned |
| 7 | Facts encoded in spelled names and read back | `r2dec/src/prelude.rs:693-725`, `codegen.rs:1168` | D724's "census.py parses no proof prose" and R21's D706 (proof state in colour by role) need typed marks, not typedef prefixes. | Small-medium | D724, D706 |
| 8 | r2engine formats frontend output | `r2engine/src/json.rs` (whole), `names.rs:77,218`, `native.rs:528-560`, `lib.rs:1440,2474,2560` | R21 adds every listing's j form, refusal records and display. Built on json.rs, that grows presentation inside the engine and blocks the agent surface (V1 A), which is meant to be a thin layer over typed answers. | Medium: move to r2s, keep typed answers in the engine | None (R21's j-form and display items will touch it) |
| 9 | The r2ssa IR and facts layers form one 34-module cycle; the IR crate links the C++ lift chain | `cargo modules` SCC (`function::build → semantic::certificates::*`, `function::stage → optimize`); `r2ssa → r2sleigh-lift, sleigh-config` | Each R20 fact (D721 returns, D725 frame loads, D740 escapes) lands in the cycle, so no fact can be tested without the whole IR. That also explains why r2ssa has 960 unit tests and 21 integration tests. | Large | **L** (L5, L6), round 24 |
| 10 | Dense-index debt in the spine: CFG, domtree and fixpoint keyed by `u64`; 99 LX2 allows; 45 unaudited scans-in-loop; an `SSAFunction` memo outside the query DB | `r2ssa/src/cfg.rs:9-11`, `function_scale.rs:122,311`, `r2ssa/src/function/mod.rs:3579` | R21 coverage (libarm64 `afl`, AArch64 tables, more functions rendered) multiplies function count and size. The unaudited scans are where the cost will show. R20 adds no new spine, so it blocks less there. | Large | **LX** (LX2), **F2** (F2.1), **K**, **Q**; rounds 23-24 |

### Next in line
- r2dec reading switch proof straight from r2ssa certificates (O10: three standing Dylint warnings; Round 21's D704 tables and Round 23's **SD** structuring add to it unless `FunctionFacts` carries switches first).
- r2types computes certificates with no consumer (O7; R23 records, or delete).
- radare2 namespace stripping in r2dec (O8; R21 `diff_r2`).
- The process-global never-freed interner under long hosted sessions (round 19b's memory clause; **Q**'s "per-function interner" clause).
- r2types, r2source and r2il have no public-surface integration tests.

## Method

Commands run in a detached worktree of 459a282d5:
- `cargo metadata`, `cargo machete`, `cargo modules dependencies` (module-level SCC).
- `scripts/comment_runs.py --count` (2253), `scripts/tuple_params.py --count` (287), `scripts/unused_pub.py` (1029), `scripts/doc_identifiers.py` (0).
- A function-length script, grep counts as cited, and reads of every cited range.
- In this version: `scripts/anti_hack.py` with ast-grep 0.51.3 (§5), and `bash scripts/quality-gate.sh --only dylint` (§6), in the worktree `/home/aviuser/r2sleigh-survey/wt-arch`, removed afterwards.

Not run:
- The full clippy structure pass (`scripts/structure-report.sh`). Its counts are the committed baseline, except long_comments and tuple_params, which were recomputed.
- The test suites, equivalence, census and certification.

Two read-only sub-surveys (r2dec/r2s ownership; contracts) contributed findings. Their key claims were re-read before inclusion: `terms.rs:56`, `values.rs:1157,1981,3017`, `route.rs:154-197`, `function_facts/mod.rs:1093`, `analysis/mod.rs:437`, `certificates/mod.rs:341`, `facts.rs:919`, `prepared.rs:1175`, `requests.rs` count. The bool-field counts per crate are the sub-survey's and were only spot-checked.
