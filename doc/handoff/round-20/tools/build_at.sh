#!/bin/bash
# build_at.sh COMMIT: build r2s (--profile ci, sleigh[,oracles]) at COMMIT in wt-gaps-bisect, copy to gaps/bin/r2s-COMMIT
set -u
c=$1; cd /home/aviuser/r2sleigh-survey/wt-gaps-bisect || exit 1
git checkout -q --detach "$c" || exit 1
short=$(git rev-parse --short=9 HEAD)
out=/home/aviuser/r2sleigh-survey/gaps/bin/r2s-$short
[ -x "$out" ] && { echo "$out"; exit 0; }
feat=sleigh; grep -q '^oracles' crates/r2s/Cargo.toml && feat=sleigh,oracles
prof=ci; grep -q '^\[profile.ci\]' Cargo.toml || prof=release
CARGO_TARGET_DIR=/home/aviuser/r2sleigh-survey/gaps/target-bisect cargo build -j48 --profile $prof -p r2s --features $feat > /home/aviuser/r2sleigh-survey/gaps/build-$short.log 2>&1 || { echo "BUILD FAIL $short"; exit 2; }
cp /home/aviuser/r2sleigh-survey/gaps/target-bisect/$prof/r2s "$out" && echo "$out ($prof,$feat)"
