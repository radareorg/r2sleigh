# r2sleigh round-20 scorecard

One row per `tools/scorecard.sh` run (after every 5th round-20 merge, ruling 2026-12-23); the machine-readable row is in `scorecard.jsonl`.

## Formula 416e28b7

Computed by `tools/scorecard.py` from the measures `tools/scorecard.sh` takes; nothing in a row is estimated.

```
clamp(x) = min(1, max(0, x)); half(n, h) = 1 / (1 + n/h)   (1 at n = 0, 0.5 at n = h, -> 0)

Soundness   S = 10 * (0.5*s1 + 0.2*s2 + 0.3*s3)
  s1 = clamp(1 - silent_rate / 0.50),  silent_rate = silent / (correct + marked + silent)   [DWARF-Truth fast]
  s2 = half(newly_silent, 1)                                                              [DWARF-Truth fast]
  s3 = half(invented + undefined_reads + panicked + crashed + unlisted, 1)               [certification]
C as read   C = 10 * (0.35*c1 + 0.25*c2 + 0.20*c3 + 0.20*c4)
  c1 = correct / (correct + marked + silent + missing)                                    [DWARF-Truth fast]
  c2 = clamp((1.2 - casts_per_line) / (1.2 - 0.3))   (0.74 -> 0.51, 0.3 -> 1)              [census sweep]
  c3 = clamp(1 - differ_rate / 0.10),  differ_rate = differ / pairs                       [extern_agree, DecBench]
  c4 = rendered / (rendered + refused)                                                    [certification]
Architecture A = 10 * (0.6*half(wildcard_arms, 100) + 0.4*half(defaulting_calls, 800))      [confident defaults]
Performance P = 10 * (0.8*mean_i p_i + 0.2*mean_i r_i) over the 4 cases (vim, bash, pumasim, 0pack)
  p_i = clamp(1 - log2(max(wall_i, 5 s) / 5 s) / 4)      (<= 5 s -> 1, 80 s -> 0)
  r_i = clamp(1 - log2(max(rss_i, 2 GiB) / 2 GiB) / 4)   (<= 2 GiB -> 1, 32 GiB -> 0)
Process     R = 10 * (0.7*gates_passed/gates + 0.3*(1 - debt_in_last_5_merges/5))
  gates: dwarf grade exit 0 (no REGRESSION line); newly_silent = 0; certification exit 0; invented = 0;
         extern_agree analysis ok (exit != 2); casts_per_line < 0.74 (round-20 exit gate);
         census run complete; DecBench tree matches decbench-MANIFEST.tsv; every timing case exit 0
  debt_in_last_5_merges: of the 5 round-20 merges up to the scored sha (tools/queue_loop.log), those with a round-debt.txt line
Overall     = 0.30*S + 0.25*C + 0.15*A + 0.15*P + 0.15*R
A missing measure scores its term 0 and is named in the row's notes.
```

| date (UTC) | sha | S | C | A | P | R | overall | DWARF fast c/m/s/miss (new silent) | cert rendered/refused, invented | casts/line (golden) | extern differ/pairs, two-way | wall s vim/bash/puma/0pack | wildcard/defaulting | gates | notes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 2026-12-23T09:15:18Z | 697590667 | 6.39 | 4.67 | 3.78 | 5.51 | 5.44 | 5.3 | 6276/2369/4877/27674 (0) | 311/180, 0 | 0.7546 (0.8839) | 115/6303, 0 | 39.92/12.04/51.07/12.92 | 236/802 | 7/9 (failed: dwarf_exit_0, casts_below_0.74) | confident defaults: ast-grep approximation (D835 class gate not built) |
| 2026-12-23T16:14:37Z | d2f4d561f | 6.45 | 3.89 | 3.78 | 7.08 | 5.44 | 5.35 | 6276/2440/4806/27674 (0) | 311/180, 0 | 0.7546 (0.8839) | 361/6303, 0 | 26.13/8.86/22.7/6.82 | 236/804 | 7/9 (failed: dwarf_exit_0, casts_below_0.74) | confident defaults: ast-grep approximation (D835 class gate not built) |
| 2026-12-25T14:05:29Z | 8f04559de | 6.47 | 3.89 | 3.78 | 6.58 | 5.44 | 5.28 | 6295/2449/4778/27674 (0) | 311/180, 0 | 0.7546 (0.8839) | 361/6303, 0 | 29.66/9.42/25.74/9.89 | 236/805 | 7/9 (failed: dwarf_exit_0, casts_below_0.74) | confident defaults: ast-grep approximation (D835 class gate not built) |
