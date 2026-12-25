# DWARF-Truth FULL tier: regression debt carried on round-20

Built 2026-12-22. Inventory only; nothing fixed. Round-20 head graded: acc760156 (#514 merge), CI run 51002986449; #513 head 07e5f1f3a grades the identical set.

## Method

- Every `DWARF-Truth Full *` job log of every `CI` / `CI on request` run since 2026-12-19 was fetched (`gh api .../jobs/<id>/logs`, 289 DWARF jobs; logs in `runs/job-*.log`, index `runs/dwarf-jobs.json`, parsed `runs/parsed.json`, per-commit cell sets `runs/chain.json`; scripts in `tools/`).
- A job counts only if it graded all 32 builds of its cell and did not stop on a harness/corpus fingerprint mismatch or a download error (many early runs died on the zlib.net sha256 drift fixed by #509).
- `tests/dwarf_truth/baseline.json` counts were not re-recorded between e8e27d022 and round-20 (only notes added), so every run's REGRESSION lines are against the same baseline and comparable across commits.
- A cell is *introduced* by the first round-20 PR whose run shows it while the nearest graded first-parent ancestor does not; otherwise *inherited*.

## Per-commit regression counts (first-parent order; '-' = no complete run)

| commit | PR | a64 O0 | a64 O2 | a64 O3 | x86 O0 | x86 O2 | x86 O3 |
|---|---|---|---|---|---|---|---|
| 0e1008557 | #499 D812 (all-clean reference) | 0 | 0 | 0 | 0 | 0 | 0 |
| 439c918c7 | D754 (#500 parent; smoke.py only) | - | - | - | 0 | 0 | - |
| d7b6e88d2 | #500 D801 early push | 20 | 2 | - | 11 | 15 | 11 |
| e7bfd8d61 | #501 D802 (= #500 merged set) | 17 | 0 | 0 | 3 | 11 | - |
| 9685e2eed | #502 D779 S1 | 17 | 0 | 0 | - | - | 7 |
| 2ac5c47a6 | D752 (#508 parent) | 17 | 0 | 0 | 3 | - | 7 |
| 06db12249 | #508 D738 merge | 18 | 9 | 12 | - | - | - |
| eafff06bf | #509 mirrors | 18 | 9 | 12 | 3 | 11 | 13 |
| 10870009a | D260 review | 18 | 9 | 12 | 3 | 11 | 13 |
| 4b0706422 | #516 D740 head/merge | 18 | 9 | 12 | 3 | 11 | 13 |
| b6068ff17 | #519 D362 (#512 parent) | 18 | 9 | 12 | 3 | 11 | 13 |
| 3995cf9fb | #512+1 (5df2dc804 child) | 18 | 9 | 12 | 3 | 11 | 13 |
| acc760156 | #514 D667 merge = round-20 head | 18 | 9 | 12 | 3 | 11 | 13 |
| 07e5f1f3a | #513 head | 18 | 9 | 12 | 3 | 11 | 13 |

The 38 cells of #500 = e7bfd8d61's 31 + the 7 x86-64 O3 cells seen from 9685e2eed on; this equals `d802/b501/full-regressions.txt` exactly (38/38). Between d7b6e88d2 and the merged e8e27d022, #500 itself shed 12 cells (Dp_setTime, sqlite3CollapseDatabaseArray, ZSTD_buildSequencesStatistics, monocypher crypto_elligator_map, Rp_exec, jsB_*URI*, jsB_parseInt, sdb CWISS_RawTable_find_hinted / sdb_array_sort, failIfSafeMode, sqlite3EndTable, deflateSetDictionary, do_meta_command); those are not debt.

## Attribution of the four PRs asked about

| PR | parent (graded) | head (graded) | introduced | inherited |
|---|---|---|---|---|
| #516 D740 (merged) | 10870009a / 026dd1ca8: 66 | 4b0706422: 66, identical set | 0 | 66 |
| #512 D779 S2 (merged) | b6068ff17: 66 | 5df2dc804 ungraded; child 3995cf9fb and merge-successor acc760156: 66, identical | 0 | 66 |
| #514 D667 (merged) | 5df2dc804 (via 3995cf9fb): 66 | acc760156: 66, identical | 0 | 66 |
| #513 review-504 (open) | acc760156: 66 | 07e5f1f3a: 66, identical | 0 | 66 |

All 66 cells come from #500 (38) and #508 (28). Neither ran its full tier green before merging: #500's Full runs were red at d7b6e88d2 (logged as debt); #508 (r20-p4-d738, head 639a241e3) ran only the Fast Gate on its PR; its first full run is the workflow_dispatch on 06db12249 (run 50551651481, aarch64 graded; x86-64 cells died on the zlib download and were first graded on eafff06bf, #509, which changes only the download path).

## Clusters

| id | cells | introduced by | family | hypothesis |
|---|---|---|---|---|
| C1 | 19 | #500 (D801) | mujs builtins `Math_*`, `D_UTC`, `D_parse`, `Np_valueOf`, `jsB_parseFloat`: parameter 0 (`js_State *J`) newly silent; 17 aarch64 O0 + 2 x86-64 O0 | D801 makes each callee carry its definition's one signature. These builtins are reached only through function pointers (jsB_propf registration), so no direct call states a type, and the definition-side inference no longer states `J`'s type at O0, mostly on aarch64. Probably one cause: what D801 dropped (call-site formal type evidence) for indirectly called functions. |
| C3 | 1 | #500 (D801) | zstd `ZSTD_findFrameSizeInfo` parameter 1, x86-64 O0 | Same D801 signature-ownership change; a by-value struct/size_t formal whose type came from call sites. Possibly C1's cause; kept separate because it is not an indirectly called builtin. |
| C4 | 8 | #500 (D801) | mujs x86-64 O2/O3: `jsR_defproperty`/`jsR_setproperty` parameter 2 newly silent (O2), plus count drops globals.referenced 211->209, signature.param_count -1, struct.member -2/-3 (O2 and O3) | D801 at -O2/-O3: the definition's signature of the inlined/cloned jsR_* property setters loses a formal (param_count -1), which also drops member and global facts reached through it. One signature-arity cause. |
| C5 | 8 | #500 (D801) | lodepng `lodepng_encode` parameter 5 -> info_png.background_{r,g,b} newly silent, struct.member -3, x86-64 O2 and O3 | D801: the 6th formal (`LodePNGState *state`) is no longer typed from the definition at O2/O3 (stack/6th-register formal), so its member accesses go silent. Likely the same arity/formal-count cause as C4. |
| C6 | 2 | #500 (D801) | miniz `tdefl_compress` parameter 0 -> m_pLZ_code_buf newly silent, struct.member -1, x86-64 O2 | D801: formal 0's struct type lost for one member access at O2; same signature-ownership change as C4/C5. |
| C7 | 27 | #508 (D738) | zstd `ZSTD_compressBlock_lazy*` (lazy, lazy2, *_extDict, lazy2_dictMatchState) parameter 1 (`seqStore_t *`) -> lit / sequences / sequencesStart newly silent: 9 aarch64 O2, 12 aarch64 O3, 6 x86-64 O3 | D738 states which spill slots no call writes (frame walk, address.rs). In these big lazy matchers formal 1 is spilled and reloaded around calls; the new spill-slot rule apparently stops linking the reload to formal 1, so member accesses through it are no longer attributed. One cause across all 27 cells (same three members of one struct). |
| C8 | 1 | #508 (D738) | sqlite aarch64 O0 locals.slot_type correct 110 -> 109 (aggregate, no function named) | D738 frame-walk change at O0 moves one local's slot type. Same PR as C7 but a different metric; may share the spill-slot cause or be independent. Needs the grader's per-fact diff (dwarf.json) to name the function. |

(C2 merged into C1: the x86-64 O0 mujs cells are the same builtin family and metric.) Hypotheses are unverified: no grader was re-run locally for this inventory.

## Full table (66 cells at round-20 head)

| cluster | binary | function | arch | opt | metric | class | detail | introduced by | bracket evidence |
|---|---|---|---|---|---|---|---|---|---|
| C1 | mujs | D_UTC | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | D_parse | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | D_parse | x86-64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Math_abs | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Math_acos | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Math_asin | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Math_atan | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Math_atan2 | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Math_ceil | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Math_cos | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Math_exp | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Math_floor | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Math_log | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Math_round | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Math_sin | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Math_sqrt | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Math_tan | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | Np_valueOf | aarch64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C1 | mujs | jsB_parseFloat | x86-64 | O0 | signature.param_type | newly-silent | silent: parameter 0 | #500 (D801) | 0e1008557 clean, d7b6e88d2 (#500 push) red |
| C3 | zstd | ZSTD_findFrameSizeInfo | x86-64 | O0 | signature.param_type | newly-silent | silent: parameter 1 | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C4 | mujs | (aggregate) | x86-64 | O2 | globals.referenced | count-drop | correct 211 -> 209 | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C4 | mujs | (aggregate) | x86-64 | O2 | signature.param_count | count-drop | correct 370 -> 369 | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C4 | mujs | (aggregate) | x86-64 | O2 | struct.member | count-drop | correct 309 -> 307 | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C4 | mujs | (aggregate) | x86-64 | O3 | globals.referenced | count-drop | correct 211 -> 209 | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C4 | mujs | (aggregate) | x86-64 | O3 | signature.param_count | count-drop | correct 307 -> 306 | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C4 | mujs | (aggregate) | x86-64 | O3 | struct.member | count-drop | correct 292 -> 289 | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C4 | mujs | jsR_defproperty | x86-64 | O2 | signature.param_type | newly-silent | silent: parameter 2 | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C4 | mujs | jsR_setproperty | x86-64 | O2 | signature.param_type | newly-silent | silent: parameter 2 | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C5 | lodepng | (aggregate) | x86-64 | O2 | struct.member | count-drop | correct 88 -> 85 | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C5 | lodepng | (aggregate) | x86-64 | O3 | struct.member | count-drop | correct 98 -> 95 | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C5 | lodepng | lodepng_encode | x86-64 | O2 | struct.member | newly-silent | silent: parameter 5->info_png.background_b | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C5 | lodepng | lodepng_encode | x86-64 | O2 | struct.member | newly-silent | silent: parameter 5->info_png.background_g | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C5 | lodepng | lodepng_encode | x86-64 | O2 | struct.member | newly-silent | silent: parameter 5->info_png.background_r | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C5 | lodepng | lodepng_encode | x86-64 | O3 | struct.member | newly-silent | silent: parameter 5->info_png.background_b | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C5 | lodepng | lodepng_encode | x86-64 | O3 | struct.member | newly-silent | silent: parameter 5->info_png.background_g | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C5 | lodepng | lodepng_encode | x86-64 | O3 | struct.member | newly-silent | silent: parameter 5->info_png.background_r | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C6 | miniz | (aggregate) | x86-64 | O2 | struct.member | count-drop | correct 185 -> 184 | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C6 | miniz | tdefl_compress | x86-64 | O2 | struct.member | newly-silent | silent: parameter 0->m_pLZ_code_buf | #500 (D801) | 0e1008557/439c918c7 clean, d7b6e88d2 red |
| C7 | zstd | ZSTD_compressBlock_lazy | aarch64 | O2 | struct.member | newly-silent | silent: parameter 1->lit | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy | aarch64 | O2 | struct.member | newly-silent | silent: parameter 1->sequences | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy | aarch64 | O2 | struct.member | newly-silent | silent: parameter 1->sequencesStart | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2 | aarch64 | O2 | struct.member | newly-silent | silent: parameter 1->lit | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2 | aarch64 | O2 | struct.member | newly-silent | silent: parameter 1->sequences | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2 | aarch64 | O2 | struct.member | newly-silent | silent: parameter 1->sequencesStart | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2 | aarch64 | O3 | struct.member | newly-silent | silent: parameter 1->lit | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2 | aarch64 | O3 | struct.member | newly-silent | silent: parameter 1->sequences | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2 | aarch64 | O3 | struct.member | newly-silent | silent: parameter 1->sequencesStart | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2_dictMatchState | aarch64 | O3 | struct.member | newly-silent | silent: parameter 1->lit | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2_dictMatchState | aarch64 | O3 | struct.member | newly-silent | silent: parameter 1->sequences | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2_dictMatchState | aarch64 | O3 | struct.member | newly-silent | silent: parameter 1->sequencesStart | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2_extDict | aarch64 | O3 | struct.member | newly-silent | silent: parameter 1->lit | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2_extDict | aarch64 | O3 | struct.member | newly-silent | silent: parameter 1->sequences | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2_extDict | aarch64 | O3 | struct.member | newly-silent | silent: parameter 1->sequencesStart | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2_extDict | x86-64 | O3 | struct.member | newly-silent | silent: parameter 1->lit | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2_extDict | x86-64 | O3 | struct.member | newly-silent | silent: parameter 1->sequences | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy2_extDict | x86-64 | O3 | struct.member | newly-silent | silent: parameter 1->sequencesStart | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy_extDict | aarch64 | O2 | struct.member | newly-silent | silent: parameter 1->lit | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy_extDict | aarch64 | O2 | struct.member | newly-silent | silent: parameter 1->sequences | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy_extDict | aarch64 | O2 | struct.member | newly-silent | silent: parameter 1->sequencesStart | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy_extDict | aarch64 | O3 | struct.member | newly-silent | silent: parameter 1->lit | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy_extDict | aarch64 | O3 | struct.member | newly-silent | silent: parameter 1->sequences | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy_extDict | aarch64 | O3 | struct.member | newly-silent | silent: parameter 1->sequencesStart | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy_extDict | x86-64 | O3 | struct.member | newly-silent | silent: parameter 1->lit | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy_extDict | x86-64 | O3 | struct.member | newly-silent | silent: parameter 1->sequences | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C7 | zstd | ZSTD_compressBlock_lazy_extDict | x86-64 | O3 | struct.member | newly-silent | silent: parameter 1->sequencesStart | #508 (D738) | 2ac5c47a6 clean, 06db12249 (#508 merge) red |
| C8 | sqlite | (aggregate) | aarch64 | O0 | locals.slot_type | count-drop | correct 110 -> 109 | #508 (D738) | 2ac5c47a6 clean, 06db12249 red |

## Not debt on round-20, noted

- #518 (r20-d779-s3, e2d602dfd, open) grades 19/9/12/58/66/79: about 177 more cells than its base, on x86-64 mostly. Not on round-20; must not merge as is.
- The 119 "count moves" in round-debt.txt's #500 entry are improvement lines (`better:`), which the grader reports but does not fail on; at acc760156 the six cells print 64 `better:` lines. They are a re-bless question, not a regression.
- #508 merged without a full-tier run on its PR; AGENT-RULES requires DWARF-Truth before push.
