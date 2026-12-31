#!/bin/sh
# Read-only. Prints "manager NAME" for another firewall that is active, "old-rules" if /etc/nftables.conf has a table for
# blindvault, and "other ..." for each further table in that file. The file is loaded in an empty network namespace, not here.
set -u
for s in ufw firewalld; do
  ! systemctl is-active --quiet "$s" || echo "manager $s"
done
f=/etc/nftables.conf
[ -f "$f" ] && grep -Eq '^[^#]*table[[:space:]]+inet[[:space:]]+blindvault' "$f" || exit 0
echo old-rules
if tables=$(unshare -n sh -c "nft -f $f && nft list tables" 2>&1); then
  printf '%s\n' "$tables" | grep -vx 'table inet blindvault' | sed '/^$/d; s/^/other /'
else
  printf '%s\n' "$tables" | sed 's/^/other error: /'
fi
exit 0
