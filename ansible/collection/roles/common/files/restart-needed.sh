#!/bin/sh
# Prints why UNIT must be restarted; prints nothing if it runs with the present files.
#   restart-needed.sh UNIT FILE...
set -u
unit=$1; shift
[ "$(systemctl show -P ActiveState "$unit")" = active ] || { echo "$unit is not running"; exit 0; }
start=$(systemctl show --timestamp=unix -P ExecMainStartTimestamp "$unit")
start=${start#@}
for f in "$@"; do
  [ "$(stat -c %Z "$f")" -le "$start" ] || { echo "$f changed after $unit started"; exit 0; }
done
