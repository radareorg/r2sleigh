#!/bin/bash
# merge_queue.sh: one pass of the round's merge queue (ruling 2026-12-19, replaces the linear merge_prefix chain).
# Every open PR listed in queue.txt is independent: a red PR blocks only itself.
#  - a PR whose head already sits on the round branch's tip, CI green apart from report-only gates, Codex done on that head
#    with nothing unresolved: the round branch fast-forwards to it;
#  - a green PR behind the tip: its own commits are rebased onto the tip, pushed (CI reruns), retargeted to the round branch;
#  - a conflict or a red blocking gate: logged, skipped.
# Only one PR fast-forwards per pass, so every merged head is exactly the one CI graded.
set -u
# DRY=1 prints what a pass would push or retarget, and does neither.
if [ "${DRY:-0}" = 1 ]; then push() { echo "DRY push $*"; }; edit() { echo "DRY edit $*"; }; else push() { git push -q "$@"; }; edit() { gh pr edit "$@" >/dev/null; }; fi
SURVEY=/home/aviuser/r2sleigh-survey
ROUND=${ROUND:-round-20}
QUEUE=$SURVEY/queue.txt
DEBT=$SURVEY/round-debt.txt
WT=$SURVEY/queue-wt
REPORT_ONLY='DWARF-Truth|Equivalence|Native Capture Certification Gate|Timing vs Base|Counted Instructions|Scaling Bench|Whole-Binary Render Coverage'
CODEX_GRACE_MIN=${CODEX_GRACE_MIN:-45}
cd /home/aviuser/code/r2sleigh || exit 1
git fetch -q origin
[ -d $WT ] || git worktree add -q --detach $WT origin/$ROUND
touch $QUEUE $DEBT
# Integrators still append to merge-chain.txt; drain its open PRs into the queue so nobody stacks on them.
# Moving them out also makes "the last open PR in merge-chain.txt" resolve to the round branch, which is the base new PRs take.
keep=""
for n in $(cat $SURVEY/merge-chain.txt); do
  if [ "$(gh pr view $n --json state -q .state)" = OPEN ]; then grep -qx "$n" $QUEUE || echo $n >> $QUEUE; else keep="$keep $n"; fi
done
echo $keep > $SURVEY/merge-chain.txt
unresolved_codex_threads() {
  gh api graphql -F n="$1" -f query='query($n:Int!){repository(owner:"radareorg",name:"r2sleigh"){pullRequest(number:$n){reviewThreads(first:100){nodes{isResolved comments(first:1){nodes{author{login}}}}}}}}' \
    --jq '[.data.repository.pullRequest.reviewThreads.nodes[]|select(.isResolved|not)|select(.comments.nodes[0].author.login|test("codex"))]|length'
}
dwarf_fast_silent() {
  local url job; url=$(gh pr view "$1" --json statusCheckRollup --jq '[.statusCheckRollup[]|select(.name=="DWARF-Truth Fast Gate")]|sort_by(.startedAt)|last|.detailsUrl')
  job=$(grep -oE 'job/[0-9]+' <<<"$url" | cut -d/ -f2); [ -z "$job" ] && return 0
  # Silent lines the round tip already carries are debt, not this PR's (tip-silent.txt is the merged head's set).
  gh api "repos/radareorg/r2sleigh/actions/jobs/$job/logs" 2>/dev/null | grep -oE 'REGRESSION: .*newly silent.*' | sed 's/[[:space:]]*$//' | sort -u > $SURVEY/pr-silent.txt
  [ -s $SURVEY/pr-silent.txt ] || return 1
  [ -n "$(comm -23 $SURVEY/pr-silent.txt <(sort -u $SURVEY/tip-silent.txt 2>/dev/null))" ]
}
# Every 5th merge into the round branch launches the measured scorecard on the new tip (ruling 2026-12-23), detached.
scorecard_tick() {
  [ "${DRY:-0}" = 1 ] && return
  local c=$(( $(cat $SURVEY/scorecard-merges.txt 2>/dev/null || echo 0) + 1 ))
  echo $c > $SURVEY/scorecard-merges.txt
  if [ $(( c % 5 )) = 0 ]; then
    nohup setsid bash $SURVEY/tools/scorecard.sh "$1" >> $SURVEY/tools/scorecard.log 2>&1 < /dev/null &
    echo "scorecard launched on $1 (merge $c)"
  fi
}
tip=$(git rev-parse origin/$ROUND)
merged_one=""
for n in $(awk '{t=$1; sub(/^#/,"",t); if (t ~ /^[0-9]+$/) print t}' $QUEUE); do
  info=$(gh pr view $n --json state,headRefOid,headRefName,baseRefName,updatedAt,statusCheckRollup --jq '. as $pr
    | ([.statusCheckRollup[] | {n:(.name // .context), s:(.status // "COMPLETED"), c:(.conclusion // .state), t:(.startedAt // .completedAt // "")}]
       | group_by(.n) | map(sort_by(.t) | last)) as $l
    | "\($pr.state) \($pr.headRefOid) \($pr.headRefName) \($pr.baseRefName) \([$l[]|select(.s!="COMPLETED")]|length) \([$l[]|select((.c=="FAILURE" or .c=="TIMED_OUT" or .c=="ERROR" or .c=="CANCELLED" or .c=="STARTUP_FAILURE" or .c=="ACTION_REQUIRED") and (.n|test("'"$REPORT_ONLY"'")|not))]|length) \([$l[]|select((.c=="FAILURE" or .c=="TIMED_OUT" or .c=="ERROR") and (.n|test("'"$REPORT_ONLY"'")))|.n|gsub(" ";"_")]|join(","))"')
  read st sha head base pend fail ro <<<"$info"
  # Gate ownership (ruling 2026-12-23): a PR may change a gate or grader, or the code it grades, never both.
  files=$(gh pr view $n --json files --jq '.files[].path')
  if grep -qE '^(scripts/(differential_truth|source_verdict|certify_render|diff_r2|census|extern_agree)[^/]*$|tests/dwarf_truth/|tests/source_gold/|\.github/workflows/)' <<<"$files" && grep -qE '^crates/' <<<"$files"; then echo "#$n blocked: changes a gate and the code it grades together"; continue; fi
  # r2types point fixes wait for ValueKind (ruling 2026-12-23).
  if gh pr view $n --json title --jq .title | grep -qE '^(C5|C6)[:. ]'; then echo "#$n held: pointer-vs-integer fixes wait for ValueKind"; continue; fi
  # Stop the line (ruling 2026-12-23): while the tip carries silent facts, only the items that remove them merge.
  if [ -s $SURVEY/tip-silent.txt ] && ! gh pr view $n --json title --jq .title | grep -qE '^(L0|SILENT|C1|C3|C5|C6|GATE)[:. ]'; then echo "#$n held: stop the line, tip has $(wc -l < $SURVEY/tip-silent.txt) silent facts"; continue; fi
  [ "$st" != OPEN ] && { sed -i "/^$n\$/d" $QUEUE; echo "#$n $st, dropped"; continue; }
  # A red head that does not contain the tip is graded against an old base: rebase it so CI reruns against the tip.
  # Only a red on a head that contains the tip blocks (2026-12-20: #509-#514 sat red on #508's pre-fix base).
  if [ "$fail" != 0 ] && git merge-base --is-ancestor $tip $sha; then echo "#$n blocked: $fail failing gate(s)"; continue; fi
  if [ "$pend" != 0 ]; then echo "#$n pending ($pend)"; continue; fi
  if git merge-base --is-ancestor $tip $sha; then
    [ -n "$merged_one" ] && { echo "#$n ready, next pass"; continue; }
    codex=$(gh api "repos/radareorg/r2sleigh/issues/$n/comments" --paginate --jq '.[]|select(.user.login=="chatgpt-codex-connector[bot]")|.body' \
      | grep -o '"commit_sha":"'$sha'","has_any_findings":[a-z]*,"has_unresolved_findings":[a-z]*' | tail -1)
    if [[ "$codex" == *'unresolved_findings":true' ]]; then echo "#$n blocked: Codex findings unresolved"; continue; fi
    # Any unresolved Codex review thread blocks, whichever commit it was filed on (ruling 2026-12-23: #520 merged past a P1 on an older head).
    open_threads=$(unresolved_codex_threads $n)
    if [ "$open_threads" != 0 ]; then echo "#$n blocked: $open_threads unresolved Codex thread(s)"; continue; fi
    # DWARF-Truth Fast stays report-only for count drops, never for a newly silent fact (ruling 2026-12-23).
    if [[ ",$ro," == *",DWARF-Truth_Fast_Gate,"* ]] && dwarf_fast_silent $n; then echo "#$n blocked: DWARF-Truth Fast states a newly silent fact"; continue; fi
    if [ -z "$codex" ]; then
      pushed=$(gh api repos/radareorg/r2sleigh/commits/$sha --jq .commit.committer.date)
      age=$(( ($(date -u +%s) - $(date -u -d "$pushed" +%s)) / 60 ))
      if [ $age -lt $CODEX_GRACE_MIN ]; then echo "#$n waiting for Codex on $sha (${age}m)"; continue; fi
      echo "#$n no Codex review after ${age}m, merging on CI"
    fi
    push origin $sha:refs/heads/$ROUND && { echo "$ROUND -> #$n $sha"; merged_one=$n; tip=$sha
      [ -n "$ro" ] && echo "$(date -u +%FT%TZ) #$n $sha $ro" >> $DEBT
      [[ ",$ro," == *",DWARF-Truth_Fast_Gate,"* ]] && cp $SURVEY/pr-silent.txt $SURVEY/tip-silent.txt
      sed -i "/^$n\$/d" $QUEUE
      scorecard_tick $sha; }
  else
    # Stacked on a PR still open: it waits for its parent (dependent stages like D779 S2 stay ordered).
    if [ "$base" != "$ROUND" ] && ! git merge-base --is-ancestor origin/$base $tip; then echo "#$n waits for its base $base"; continue; fi
    # Behind the tip: replay only this PR's own commits (those not in its base branch) onto the tip.
    git -C $WT fetch -q origin
    own_base=$(git merge-base origin/$base $sha)
    git -C $WT checkout -q --detach $tip
    if git -C $WT -c merge.conflictStyle=diff3 rebase -q --onto $tip $own_base $sha >/dev/null 2>&1 || \
       { python3 $SURVEY/tools/roadmap_merge.py $WT/ROADMAP.md >/dev/null 2>&1 && git -C $WT add ROADMAP.md && \
         [ -z "$(git -C $WT diff --name-only --diff-filter=U)" ] && GIT_EDITOR=true git -C $WT rebase --continue >/dev/null 2>&1; }; then
      new=$(git -C $WT rev-parse HEAD)
      push --force-with-lease=refs/heads/$head:$sha origin $new:refs/heads/$head && \
        { [ "$base" != "$ROUND" ] && edit $n --base $ROUND; echo "#$n rebased onto $ROUND $new"; }
    else
      git -C $WT rebase --abort >/dev/null 2>&1
      echo "#$n blocked: conflicts rebasing onto $ROUND"
    fi
  fi
done
