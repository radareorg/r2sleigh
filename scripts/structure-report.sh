#!/usr/bin/env bash
# The structure ratchet: a change's own delta against its base may fall, never rise (structure_report.py).
# With no --base or --report, the base is R2SLEIGH_STRUCTURE_BASE, else origin/master (an item's exit).
set -Eeuo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
case " $* " in
*" --base "* | *" --base="* | *" --report "*) ;;
*) set -- --base "${R2SLEIGH_STRUCTURE_BASE:-origin/master}" "$@" ;;
esac
exec python3 "$root/scripts/structure_report.py" "$@"
