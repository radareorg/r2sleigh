#!/bin/bash
# scorecard.sh [SHA]: the measured round-20 scorecard (ruling 2026-12-23) at SHA (default origin/round-20).
# In a build slot: release and CI-profile r2s, then DWARF-Truth fast, certification, the census sweep's casts per line,
# extern_agree on the pinned DecBench tree, release pdd/afi timing and the confident-default count; tools/scorecard.py
# scores them and appends scorecard.jsonl + scorecard.md. Raw outputs stay in scorecard-work/<sha>/.
set -u
SURVEY=/home/aviuser/r2sleigh-survey
TOOLS=$SURVEY/tools
TB=$SURVEY/testbins-3bc992e/elf
DEC=$SURVEY/decbench/tree
export PATH=$TOOLS/ast-grep-0.51.3/bin:$PATH
started=$(date -u +%FT%TZ)
cd /home/aviuser/code/r2sleigh || exit 1
git fetch -q origin
SHA=$(git rev-parse --verify "${1:-origin/round-20}^{commit}") || exit 1
OUT=$SURVEY/scorecard-work/$SHA
mkdir -p $OUT
# One scorecard at a time: a run the queue launches while another is measuring waits its turn.
exec 8>$SURVEY/scorecard-work/.lock; flock 8
echo "$started scorecard $SHA -> $OUT"

S=""
# Slots are shared with the round's builders; wait up to 24 h for one, saying so each hour.
for try in $(seq 1 288); do S=$($TOOLS/slot.sh acquire scorecard-${SHA:0:9} 2>/dev/null) && break
  [ $(( try % 12 )) = 0 ] && echo "$(date -u +%T) still waiting for a slot"; sleep 300; done
[ -n "$S" ] || { echo "no slot free after 24 h"; exit 1; }
echo "$(date -u +%T) slot $S"
trap '$TOOLS/slot.sh release $S >/dev/null' EXIT
cd $S
git fetch -q origin
git checkout -q --detach $SHA || { echo "checkout of $SHA failed in $S"; exit 1; }
step() { echo "$(date -u +%T) $*"; }

step "build release + ci"
cargo build -q --release -p r2s --features sleigh > $OUT/build.log 2>&1 || { echo "release build failed (build.log)"; exit 1; }
cp target/release/r2s $OUT/r2s-release
# DWARF-Truth and certification grade CI's gate shell (ci profile, sleigh + oracles), as CI runs them.
cargo build -q --profile ci -p r2s --features sleigh,oracles >> $OUT/build.log 2>&1 || { echo "ci build failed (build.log)"; exit 1; }
cp target/ci/r2s $OUT/r2s-ci
REL=$OUT/r2s-release; CI=$OUT/r2s-ci

step "dwarf-truth fast"
python3 tests/dwarf_truth/grade.py --r2s $CI --tier fast --jobs 16 --baseline tests/dwarf_truth/baseline.json \
  --json $OUT/dwarf.json > $OUT/dwarf.out 2> $OUT/dwarf.err; echo $? > $OUT/dwarf.exit

step "certification"
python3 scripts/certify_render.py --bins $TB --r2s $CI --limit 80 --functions 8 --no-build > $OUT/cert.out 2>&1
echo $? > $OUT/cert.exit

step "census sweep"
rm -rf $OUT/census
python3 scripts/census.py run --r2s $REL --out $OUT/census > $OUT/census.out 2>&1; echo $? > $OUT/census.exit
python3 scripts/casts.py $OUT/census/*.txt > $OUT/casts.out 2>&1
python3 scripts/casts.py tests/db/census > $OUT/casts-golden.out 2>&1

step "extern_agree on DecBench"
mapfile -t BINS < <(grep -v '^#' $SURVEY/decbench-MANIFEST.tsv | cut -f2 | sed "s|^|$DEC/|")
(cd $DEC && grep -v '^#' $SURVEY/decbench-MANIFEST.tsv | awk -F'\t' '{print $1"  "$2}' | sha256sum -c --quiet) \
  > $OUT/manifest.out 2>&1; echo $? > $OUT/manifest.exit
python3 scripts/extern_agree.py --r2s $REL --max 1000000 --json $OUT/extern.json "${BINS[@]}" > $OUT/extern.out 2> $OUT/extern.err
echo $? > $OUT/extern.exit

step "timing"
# The largest function of each binary by afl size (perf-study/afl.*.txt), one cold session each, W = 64.
: > $OUT/timing.tsv
while read name bin addr; do
  load=$(cut -d' ' -f1 /proc/loadavg)
  sudo perf stat -x, -e instructions:u -o $OUT/t.$name.stat -- sudo -u aviuser env R2S_THREADS=64 \
    /usr/bin/time -f '%e %M' -o $OUT/t.$name.time $REL -q -c "afi @ $addr; pdd @ $addr" $TB/$bin > $OUT/t.$name.out 2> $OUT/t.$name.err
  code=$?
  read wall rss < <(tail -1 $OUT/t.$name.time)
  instr=$(grep instructions $OUT/t.$name.stat | cut -d, -f1)
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' $name $addr "$wall" "$rss" "$instr" $code $load >> $OUT/timing.tsv
done <<'L'
vim vim 0x0015d650
bash bash 0x00055dd0
pumasim pumasim 0x0023fdf0
0pack 0pack 0x0058e3d0
L

step "confident defaults"
if grep -E '^\| D835 ' ROADMAP.md | grep -qE '\| open'; then
  method="confident defaults: ast-grep approximation (D835 class gate not built)"
else
  method="confident defaults: ast-grep approximation (D835 built; its own count not wired here yet)"
fi
for rule in wildcard-over-op fact-defaulting; do
  ast-grep scan -r $TOOLS/scorecard-rules/$rule.yml --json=stream crates > $OUT/sg.$rule.json 2> $OUT/sg.$rule.err
done
python3 - "$OUT" "$method" <<'PY' > $OUT/defaults.json
import json, re, sys
out, method = sys.argv[1], sys.argv[2]
test = re.compile(r"(/tests/|/tests\.rs$|_tests\.rs$|/benches/|/examples/)")
def hits(rule, keep):
    for line in open(f"{out}/sg.{rule}.json"):
        d = json.loads(line)
        if not test.search(d["file"]) and keep(d["file"]):
            yield d
# The op tables themselves (op.rs, opcode.rs) may match exhaustively; every other `_` arm over op variants counts.
wild = list(hits("wildcard-over-op", lambda f: not re.search(r"crates/r2ssa/src/op\.rs$|crates/r2il/src/opcode\.rs$", f)))
analysis = ("crates/r2ssa/", "crates/r2types/", "crates/r2engine/", "crates/r2dec/")
deflt = list(hits("fact-defaulting", lambda f: f.startswith(analysis)))
print(json.dumps({"wildcard_arms": len(wild), "wildcard_empty_arms": sum(bool(re.match(r"_\s*=>\s*\{\s*\}", d["text"])) for d in wild),
                  "defaulting_calls": len(deflt), "method": method,
                  "rules": "tools/scorecard-rules/{wildcard-over-op,fact-defaulting}.yml"}))
PY

step "score"
python3 $TOOLS/scorecard.py $OUT $SHA $started
step "done"
