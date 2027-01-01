#!/bin/sh
# Read-only: timer active? enabled? age of the last snapshot in minutes, owner and mode, whole?
set -u
systemctl is-active blindvault-snapshot.timer
systemctl is-enabled blindvault-snapshot.timer
f=/run/blindvault-snapshot/latest.db
[ -f "$f" ] || { echo "$f is missing" >&2; exit 1; }
echo $((($(date +%s) - $(stat -c %Y "$f")) / 60))
stat -c '%U:%G %a' "$f"
sqlite3 -readonly "$f" 'PRAGMA integrity_check'
