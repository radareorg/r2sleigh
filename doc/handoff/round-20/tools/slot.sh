#!/bin/bash
# slot.sh acquire LABEL  -> prints a free build-slot worktree path (persistent target/ for incremental builds)
# slot.sh release PATH   -> frees it.   slot.sh list -> who holds what.
R=/home/aviuser/r2sleigh-survey/slots
case "$1" in
  acquire)
    for i in $(seq 1 12); do
      if mkdir "$R/s$i.claim" 2>/dev/null; then echo "$2 $(date -u +%FT%T) pid=$PPID" > "$R/s$i.claim/owner"; echo "$R/s$i"; exit 0; fi
    done; echo "no free slot (all 12 busy); wait and retry" >&2; exit 1 ;;
  release) rm -rf "${2%/}.claim"; echo released ;;
  list) for i in $(seq 1 12); do printf "s%s: %s\n" $i "$(cat $R/s$i.claim/owner 2>/dev/null || echo free)"; done ;;
  *) echo "usage: slot.sh acquire LABEL | release PATH | list" >&2; exit 2 ;;
esac
