#!/bin/bash
# merge_prefix.sh PR...: fast-forward round-20 to the head of the longest bottom prefix of PRs whose CI is all green.
# Per check name only the latest run counts (force-pushes leave cancelled runs behind); FAILURE or TIMED_OUT stops.
# Ruling 2026-12-19: inside a round the up-only gates report without blocking (REPORT_ONLY); each failure is logged to
# round-debt.txt and must be back at or above baseline at the round's exit bar. Everything else still blocks.
REPORT_ONLY='DWARF-Truth|Equivalence|Native Capture Certification Gate|Timing vs Base|Counted Instructions|Scaling Bench|Whole-Binary Render Coverage'
DEBT=/home/aviuser/r2sleigh-survey/round-debt.txt
cd /home/aviuser/code/r2sleigh || exit 1
git fetch -q origin
top=""; for n in "$@"; do
  st=$(gh pr view $n --json state,headRefOid,statusCheckRollup --jq '. as $pr
    | ([.statusCheckRollup[] | {n:(.name // .context), s:(.status // "COMPLETED"), c:(.conclusion // .state), t:(.startedAt // .completedAt // "")}]
       | group_by(.n) | map(sort_by(.t) | last)) as $latest
    | "\($pr.state) \($pr.headRefOid) \([$latest[]|select(.s!="COMPLETED")]|length) \([$latest[]|select((.c=="FAILURE" or .c=="TIMED_OUT" or .c=="ERROR") and (.n|test("'"$REPORT_ONLY"'")|not))]|length) \([$latest[]|select((.c=="FAILURE" or .c=="TIMED_OUT" or .c=="ERROR") and (.n|test("'"$REPORT_ONLY"'")))|.n|gsub(" ";"_")]|join(","))"')
  read s sha pend fail ro <<<"$st"
  if [ "$s" = MERGED ]; then continue; fi
  if [ "$s" = CLOSED ] && git merge-base --is-ancestor $sha origin/round-20; then continue; fi
  if [ "$s" != OPEN ] || [ "$pend" != 0 ] || [ "$fail" != 0 ]; then echo "stop at #$n state=$s pend=$pend fail=$fail"; break; fi
  # A Codex review of this head with unresolved findings blocks until they are answered (2026-12-19, after #504).
  open_findings=$(gh api "repos/radareorg/r2sleigh/issues/$n/comments" --paginate --jq '.[]|select(.user.login=="chatgpt-codex-connector[bot]")|.body' \
    | grep -o '"commit_sha":"'$sha'","has_any_findings":[a-z]*,"has_unresolved_findings":true' | head -1)
  if [ -n "$open_findings" ]; then echo "stop at #$n: Codex findings unresolved on $sha"; break; fi
  if [ -n "$top" ] && ! git merge-base --is-ancestor $top $sha; then echo "stop at #$n: does not contain #$prev ($top)"; break; fi
  top=$sha; prev=$n; echo "green #$n $sha${ro:+ (report-only red: $ro)}"
  [ -n "$ro" ] && echo "$(date -u +%FT%TZ) #$n $sha $ro" >> $DEBT
done
if [ -n "$top" ] && git merge-base --is-ancestor origin/round-20 $top; then
  git push -q origin $top:refs/heads/round-20 && echo "round-20 -> $top"
fi
