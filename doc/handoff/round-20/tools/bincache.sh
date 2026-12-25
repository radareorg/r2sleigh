#!/bin/bash
# bincache.sh REV PROFILE FEATURES -> prints the path of an r2s binary built at REV (cached; built once in slots/sbase).
# e.g. bincache.sh origin/round-20 ci sleigh,oracles    (CI's gate shell)   bincache.sh <sha> ci sleigh   (counted shell)
set -e
cd /home/aviuser/code/r2sleigh
sha=$(git rev-parse --verify "$1^{commit}"); prof=$2; feat=$3
key=$R/bincache/$sha-$prof-${feat//,/+}; R=/home/aviuser/r2sleigh-survey; key=$R/bincache/$sha-$prof-${feat//,/+}
[ -x "$key/r2s" ] && { echo "$key/r2s"; exit 0; }
mkdir -p $R/bincache
exec 9>$R/bincache/.sbase.lock; flock 9
[ -x "$key/r2s" ] && { echo "$key/r2s"; exit 0; }
cd $R/slots/sbase; git checkout -q --detach "$sha"
cargo build -q --profile "$prof" -p r2s --features "$feat" >&2
mkdir -p "$key"; cp "target/$prof/r2s" "$key/r2s"; echo "$key/r2s"
