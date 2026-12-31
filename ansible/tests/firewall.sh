#!/usr/bin/env bash
# Part of run.sh: the role firewall takes over from a hand-written /etc/nftables.conf without a moment in which the port is open.
#   firewall.sh PRIMARY ALLOWED REFUSED INVENTORY ADDRESS CA        (the first three are containers)
set -euo pipefail
primary=$1 allowed=$2 refused=$3 inventory=$4 address=$5
root=$(cd "$(dirname "$0")/../.." && pwd)
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*" >&2; exit 1; }
play() { ansible-playbook -i "$inventory" --limit primary "$root/ansible/examples/site.yml" "$@" >/tmp/bv-fw.out 2>&1; }
reach() { docker exec "$1" timeout 2 bash -c "</dev/tcp/$address/${2:-8443}" 2>/dev/null; }

reach "$allowed" || fail "a client in the list cannot connect"
! reach "$refused" || fail "a client that is not in the list can connect"
reach "$refused" 22 || fail "another port is blocked"
# UDP (the host needs it for DNS and the time), also from a machine that is not in the list, also on the same port number.
docker exec -d "$primary" python3 -c 'import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 8443)); s.sendto(*s.recvfrom(99))'
sleep 1
docker exec "$refused" python3 -c 'import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b"x", (sys.argv[1], 8443)); s.recv(99)' "$address" 2>/dev/null ||
  fail "UDP is blocked: the host would lose DNS and the time"
pass "only the clients in the list reach 8443; port 22 and UDP are not affected"

# Another table, and the hand-written file as it is on a machine that was set up before this role existed.
docker exec -i "$primary" sh -eu <<'E'
systemctl disable -q --now blindvault-firewall; rm /etc/systemd/system/blindvault-firewall.service /etc/blindvault/firewall.nft; systemctl daemon-reload
cat > /etc/nftables.conf <<'N'
#!/usr/sbin/nft -f
flush ruleset
table inet blindvault {
  set clients { type ipv4_addr; flags interval; elements = { 192.0.2.1, 192.0.2.13, 192.0.2.99 } }
  chain input {
    type filter hook input priority filter; policy accept;
    tcp dport 8443 ip saddr @clients accept
    tcp dport 8443 iif lo accept
    tcp dport 8443 drop
  }
}
N
systemctl enable -q nftables; systemctl restart nftables
nft add table inet other; nft 'add chain inet other keepme'
mkdir -p /etc/systemd/system/blindvault-standby-sync.service.d
printf '#!/bin/sh\nnft -f /etc/nftables.conf\n' > /usr/local/sbin/blindvault-firewall; chmod +x /usr/local/sbin/blindvault-firewall
printf '[Service]\nExecStartPre=-/usr/local/sbin/blindvault-firewall\n' > /etc/systemd/system/blindvault-standby-sync.service.d/firewall.conf
E
# One attempt after the other during the takeover, from a machine that must never get through.
docker exec -d "$refused" bash -c "rm -f /tmp/open /tmp/tries; while [ ! -e /tmp/stop ]; do echo >>/tmp/tries; timeout 0.2 bash -c '</dev/tcp/$address/8443' 2>/dev/null && echo >>/tmp/open; done"
play -e blindvault_remove_interim_firewall=true || { tail -n 40 /tmp/bv-fw.out >&2; fail "takeover"; }
docker exec "$refused" touch /tmp/stop; sleep 1
docker exec "$refused" sh -c '[ -s /tmp/tries ] && [ ! -e /tmp/open ]' || fail "the port was open during the takeover"
pass "takeover: $(docker exec "$refused" sh -c 'wc -l < /tmp/tries') attempts from outside the list, none got through"
docker exec "$primary" sh -eu <<'E' || fail "takeover is not clean"
nft list table inet other | grep -q keepme
ls /etc/nftables.conf.before-blindvault-* > /dev/null
! grep -q '^flush' /etc/nftables.conf
[ ! -e /usr/local/sbin/blindvault-firewall ] && [ ! -e /etc/systemd/system/blindvault-standby-sync.service.d/firewall.conf ]
[ -e /var/backups/blindvault-firewall.blindvault-interim ] && [ -e /var/backups/firewall.conf.blindvault-interim ]
! nft list set inet blindvault clients | grep -q 192.0.2.99
E
pass "the other table is still there, the old file is backed up, the interim script is gone"
play || fail "second run"
! grep -Eq 'changed=[1-9]' /tmp/bv-fw.out || fail "the second run changed something"
pass "second run: changed=0"

docker exec "$primary" systemctl restart nftables
! reach "$refused" || fail "restarting nftables.service opened the port"
pass "a restart of nftables.service does not open the port"
play -e '{"blindvault_firewall_allow": [{"address": "192.0.2.1", "port": 8443, "proto": "tcp"}]}' || fail "removing an entry"
! reach "$allowed" || fail "the removed client can still connect"
play || fail "adding it again"
reach "$allowed" || fail "the client cannot connect again"
pass "removing an entry removes the access, adding it gives it back"
docker exec "$primary" nft flush chain inet blindvault input
! ansible-playbook -i "$inventory" --limit primary "$root/ansible/examples/verify.yml" >/tmp/bv-fw.out 2>&1 || fail "verify did not notice missing rules"
grep -q 'is not protected as configured' /tmp/bv-fw.out || fail "verify gives another reason"
play || fail "repair"
! reach "$refused" || fail "not repaired"
pass "verify notices changed rules, a deploy repairs them"
docker restart "$primary" >/dev/null
for _ in $(seq 40); do reach "$allowed" && break; sleep 1; done
reach "$allowed" || fail "the server is not back after a reboot"
! reach "$refused" || fail "the port is open after a reboot"
pass "the rules are back after a reboot"
