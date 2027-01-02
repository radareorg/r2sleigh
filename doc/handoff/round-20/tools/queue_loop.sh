#!/bin/bash
# The round's merge queue, one pass every 5 minutes (tools/merge_queue.sh).
for i in $(seq 1 2000); do
  date -u +%H:%M; timeout 900 /home/aviuser/r2sleigh-survey/tools/merge_queue.sh 2>&1 | tail -20
  sleep 300
done
