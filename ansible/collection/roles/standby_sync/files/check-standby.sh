#!/bin/sh
# Read-only: how old is the last copy of the primary's database, and does this standby serve everything in it?
# Prints: minutes since the last sync, envelopes that are missing or different here, revocations that are missing here.
set -eu
newest=$(find /var/backups/blindvault -maxdepth 1 -name 'blindvault-*.db' -printf '%T@ %p\n' | sort -n | tail -n 1 | cut -d ' ' -f 2-)
[ -n "$newest" ] || { echo "no copy of the primary's database yet" >&2; exit 1; }
echo $((($(date +%s) - $(stat -c %Y "$newest")) / 60))
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
db() { runuser -u blindvault -- sqlite3 -readonly -cmd '.timeout 10000' /var/lib/blindvault/blindvault.db "$1"; }
for sql in 'SELECT hex(secret_id), version, epoch, hex(envelope) FROM envelopes' 'SELECT hex(signature) FROM revocations'; do
  sqlite3 -readonly "$newest" "$sql" >"$tmp/theirs.raw"
  db "$sql" >"$tmp/ours.raw"
  LC_ALL=C sort "$tmp/theirs.raw" >"$tmp/theirs"
  LC_ALL=C sort "$tmp/ours.raw" >"$tmp/ours"
  LC_ALL=C comm -23 "$tmp/theirs" "$tmp/ours" | wc -l
done
