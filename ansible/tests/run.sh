#!/usr/bin/env bash
# Tests the collection for real: three machines (Docker containers with systemd), first installed by hand as the README says, then
# taken over by the roles. Needs Docker, ansible-core and the static binaries. Uses only made-up keys and secrets.
#
#   BIN_DIR=target/x86_64-unknown-linux-musl/release ansible/tests/run.sh
#   BASE=ubuntu:26.04 KEEP=1 ...        another system; leave the containers for a look
#
# shellcheck disable=SC2016 # single quotes: those variables are for the shells in the containers
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
: "${BIN_DIR:=$root/target/x86_64-unknown-linux-musl/release}" "${BASE:=debian:13}" "${PREFIX:=orch-blindvault}"
BIN_DIR=$(cd "$BIN_DIR" && pwd)
W=$(mktemp -d)
net=$PREFIX-net
P=192.0.2.11 S=192.0.2.12 G=192.0.2.13
cleanup() {
  [ -z "${KEEP:-}" ] || { echo "kept: $W and the containers $PREFIX-*"; return; }
  docker rm -f "$PREFIX-primary" "$PREFIX-standby" "$PREFIX-web" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$W"
}
trap cleanup EXIT
step() { echo; echo "=== $*"; }
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*" >&2; exit 1; }
on() { local h=$1; shift; docker exec -i "$PREFIX-$h" "$@"; }

# --- machines ------------------------------------------------------------------------------
step "machines ($BASE)"
docker build -q -t "$PREFIX-machine" --build-arg "BASE=$BASE" "$root/ansible/tests" >/dev/null
docker network inspect "$net" >/dev/null 2>&1 || docker network create --subnet 192.0.2.0/24 "$net" >/dev/null
ssh-keygen -q -t ed25519 -N "" -f "$W/ssh"
machine() { # name address
  docker rm -f "$PREFIX-$1" >/dev/null 2>&1 || true
  docker run -d --name "$PREFIX-$1" --hostname "$1" --privileged --cgroupns private --tmpfs /run \
    --network "$net" --ip "$2" "$PREFIX-machine" >/dev/null
  on "$1" install -d -m 0700 /srv/in
  on "$1" install -d -o deploy -g deploy -m 0700 /home/deploy/.ssh
  on "$1" sh -c 'cat > /home/deploy/.ssh/authorized_keys; chown deploy /home/deploy/.ssh/authorized_keys' <"$W/ssh.pub"
  on "$1" sh -c 'ssh-keygen -q -A; for i in $(seq 30); do systemctl is-system-running 2>/dev/null | grep -Eq "running|degraded" && break; sleep 1; done; systemctl restart ssh'
  docker cp -q "$W/repo.git" "$PREFIX-$1:/srv/blindvault.git"
  on "$1" chown -R root:root /srv/blindvault.git
}

# --- releases: two commits with the same binaries, one with a server that does not start ------
step "releases"
mkdir "$W/src"
(cd "$root" && git ls-files -z --cached --others --exclude-standard | xargs -0 cp --parents -t "$W/src" 2>/dev/null) || true
g() { git -C "$W/src" -c user.name=test -c user.email=test@example.invalid "$@"; }
g init -q; g add -A; g commit -qm one; V1=$(g rev-parse HEAD)
g commit -q --allow-empty -m two; V2=$(g rev-parse HEAD)
g commit -q --allow-empty -m broken; V3=$(g rev-parse HEAD)
git clone -q --bare "$W/src" "$W/repo.git"
arch=$(uname -m)
release() { "$root/scripts/package.sh" "$2" "$arch" "$1" "$W/$1" | cut -d' ' -f1 >"$W/$1.sum"; }
mkdir "$W/broken"; cp "$BIN_DIR"/bv-{server,agent,admin} "$W/broken/"
printf '#!/bin/sh\n[ "$1" = --version ] && echo "broken 1" && exit 0\necho "made to fail"; exit 1\n' >"$W/broken/bv-server"
release "$V1" "$BIN_DIR"; release "$V2" "$BIN_DIR"; release "$V3" "$W/broken"
release "$V1" "$BIN_DIR"; cmp <(cut -c1-64 "$W/$V1.sum") <(sha256sum "$W/$V1/blindvault-$arch.tar.gz" | cut -c1-64) && pass "the archive is reproducible"

# --- keys, as in the README ------------------------------------------------------------------
step "keys and certificates"
pki() { "$root/scripts/dev-pki.sh" "$@" >/dev/null; }
pki ca "$W/pki"; pki server "$W/pki" primary "IP:$P"; pki server "$W/pki" standby "IP:$S"
printf 'made up passphrase' >"$W/pass"; chmod 600 "$W/pass"
"$BIN_DIR/bv-admin" init-admin --out "$W/admin.key" --salt-out "$W/admin.salt" --passphrase-file "$W/pass" >"$W/init.out"
ADMIN_PUB=$(sed -n 's/.*: "\([0-9a-f]\{64\}\)".*/\1/p' "$W/init.out")
hostkey() { "$BIN_DIR/bv-admin" host-keygen --host-id "$1" --out "$W/$1.key" | sed -n 's/^host id.*: //p'; }
ADMIN_ID=$(hostkey admin-1); WEB_ID=$(hostkey web)
pki client "$W/pki" admin "$ADMIN_ID"; pki client "$W/pki" web "$WEB_ID"
ADMIN_FP=$(openssl x509 -in "$W/pki/admin.pem" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)
cat "$W/admin-1.key.pub" "$W/web.key.pub" >"$W/recipients.toml"
admin() { # server address, command...
  local s=$1; shift
  printf 'server_url = "https://%s:8443"\nca_cert = "%s"\nclient_cert = "%s"\nclient_key = "%s"\nadmin_key = "%s"\nid_salt_file = "%s"\nadmin_pubkeys = ["%s"]\n' \
    "$s" "$W/pki/ca.pem" "$W/pki/admin.pem" "$W/pki/admin.key" "$W/admin.key" "$W/admin.salt" "$ADMIN_PUB" >"$W/admin.toml"
  "$BIN_DIR/bv-admin" --config "$W/admin.toml" --passphrase-file "$W/pass" "$@"
}
publish() { printf '%s' "$3" | admin "$1" put --secret-id "$2" --version "$4" --epoch 1 --recipients "$W/recipients.toml" --expires-in 30d >/dev/null; }

machine primary $P; machine standby $S; machine web $G

# --- by hand, following README, deploy/systemd and deploy/standby ----------------------------
put() { docker cp -q "$2" "$PREFIX-$1:/srv/in/$3"; }
server_files() { # machine: account, key, certificates
  put "$1" "$W/pki/$1.key" server.key; put "$1" "$W/pki/$1.pem" server.pem; put "$1" "$W/pki/ca.pem" ca.pem
  on "$1" sh -eu <<'E'
useradd --system --no-create-home --shell /usr/sbin/nologin blindvault
install -d -m 0755 /etc/blindvault
install -m 0600 -o blindvault -g blindvault /srv/in/server.key /etc/blindvault/server.key
install -m 0644 /srv/in/server.pem /srv/in/ca.pem /etc/blindvault/
rm /srv/in/server.key
E
}
agent_files() {
  put web "$W/web.key" host.key; put web "$W/pki/web.key" host.tls.key; put web "$W/pki/web.pem" host.pem; put web "$W/pki/ca.pem" ca.pem
  on web sh -eu <<'E'
groupadd --system blindvault-secrets
useradd --system --no-create-home --shell /usr/sbin/nologin -g blindvault-secrets blindvault-agent
install -d -m 0755 /etc/blindvault
install -m 0600 -o blindvault-agent /srv/in/host.key /srv/in/host.tls.key /etc/blindvault/
install -m 0644 /srv/in/host.pem /srv/in/ca.pem /etc/blindvault/
rm /srv/in/host.key /srv/in/host.tls.key
E
}
sync_key() { on standby ssh-keygen -q -t ed25519 -N "" -C standby -f /etc/blindvault/sync.key; }
hand_server() {
  server_files "$1"
  put "$1" "$BIN_DIR/bv-server" bv-server; on "$1" install -m 0755 /srv/in/bv-server /usr/local/bin/
  for f in systemd/blindvault-server.service standby/bv-import standby/bv-snapshot standby/bv-standby-sync standby/blindvault-snapshot.service \
    standby/blindvault-snapshot.timer standby/blindvault-standby-sync.service standby/blindvault-standby-sync.timer; do
    put "$1" "$root/deploy/$f" "$(basename "$f")"
  done
  sed -e "s/^admin_cert_fingerprints.*/admin_cert_fingerprints = [\"$ADMIN_FP\"]/" -e "s/^admin_ed25519_pubkeys.*/admin_ed25519_pubkeys = [\"$ADMIN_PUB\"]/" \
    "$root/deploy/configs/server.example.toml" | on "$1" sh -c 'cat > /etc/blindvault/server.toml'
  on "$1" sh -euc 'install -m 0644 /srv/in/blindvault-server.service /etc/systemd/system/; systemctl daemon-reload; systemctl enable -q --now blindvault-server'
}
by_hand() {
  step "installation by hand"
  hand_server primary; hand_server standby; sync_key
  on primary sh -eu <<'E'
groupadd --system blindvault-sync
useradd --system --home-dir /var/lib/blindvault-sync --create-home --shell /bin/sh -g blindvault-sync blindvault-sync
install -m 0755 /srv/in/bv-import /srv/in/bv-snapshot /usr/local/bin/
install -m 0644 /srv/in/blindvault-snapshot.service /srv/in/blindvault-snapshot.timer /etc/systemd/system/
install -d -m 0755 /var/lib/blindvault-sync/.ssh
E
  on standby cat /etc/blindvault/sync.key.pub | sed 's|^|restrict,command="cat /run/blindvault-snapshot/latest.db" |' |
    on primary sh -c 'cat > /var/lib/blindvault-sync/.ssh/authorized_keys'
  publish $P db-password 'made-up value 1' 1
  on primary sh -euc 'systemctl daemon-reload; systemctl enable -q --now blindvault-snapshot.timer; systemctl start blindvault-snapshot'
  on standby sh -eu <<E
ssh-keyscan -t ed25519 $P 2>/dev/null > /etc/blindvault/sync.known_hosts
echo 'PRIMARY=blindvault-sync@$P' > /etc/blindvault/standby.env
install -m 0755 /srv/in/bv-import /srv/in/bv-snapshot /srv/in/bv-standby-sync /usr/local/bin/
install -m 0644 /srv/in/blindvault-standby-sync.service /srv/in/blindvault-standby-sync.timer /etc/systemd/system/
systemctl daemon-reload; systemctl enable -q --now blindvault-standby-sync.timer; systemctl start blindvault-standby-sync
E
  agent_files
  put web "$BIN_DIR/bv-agent" bv-agent; put web "$root/deploy/systemd/blindvault-agent.service" blindvault-agent.service
  on web sh -c 'cat > /etc/blindvault/agent.toml' <<E
server_url = "https://$P:8443"
fallback_urls = ["https://$S:8443"]
ca_cert = "/etc/blindvault/ca.pem"
client_cert = "/etc/blindvault/host.pem"
client_key = "/etc/blindvault/host.tls.key"
host_id = "$WEB_ID"
host_privkey_path = "/etc/blindvault/host.key"
admin_pubkeys = ["$ADMIN_PUB"]
file_mode = 0o440
state_file = "/var/lib/blindvault-agent/state"
[secrets]
"$DB_ID" = "db-password"
E
  on web sh -euc 'install -m 0755 /srv/in/bv-agent /usr/local/bin/; install -m 0644 /srv/in/blindvault-agent.service /etc/systemd/system/
    systemctl daemon-reload; systemctl enable -q --now blindvault-agent; for i in $(seq 20); do [ -s /run/secrets/db-password ] && exit; sleep 1; done; exit 1'
  pass "a secret reaches the agent, installed by hand"
}

# --- ansible -----------------------------------------------------------------------------------
DB_ID=$(admin $P secret-id --name db-password); API_ID=$(admin $P secret-id --name api-token)
mkdir -p "$W/c/ansible_collections/realsystem"; ln -s "$root/ansible/collection" "$W/c/ansible_collections/realsystem/blindvault"
export ANSIBLE_COLLECTIONS_PATH=$W/c ANSIBLE_HOST_KEY_CHECKING=false ANSIBLE_NOCOLOR=1 ANSIBLE_RETRY_FILES_ENABLED=false ANSIBLE_PIPELINING=true
export ANSIBLE_LOCALHOST_WARNING=false ANSIBLE_PYTHON_INTERPRETER=auto_silent ANSIBLE_SSH_CONTROL_PATH_DIR=$W/cp
inventory() {
  cat >"$W/inventory.yml" <<E
all:
  vars: {ansible_user: deploy, ansible_become_password: made-up-password, ansible_ssh_private_key_file: "$W/ssh", ansible_ssh_common_args: "-o UserKnownHostsFile=/dev/null"}
  children:
    blindvault:
      vars:
        blindvault_version: "$V1"
        blindvault_repo_url: /srv/blindvault.git
        blindvault_binary_archive: {$arch: "$W/{{ blindvault_version }}/blindvault-$arch.tar.gz"}
        blindvault_binary_sha256: {$arch: "{{ lookup('ansible.builtin.file', '$W/' ~ blindvault_version ~ '.sum', errors='ignore') }}"}
        blindvault_admin_pubkeys: ["$ADMIN_PUB"]
        blindvault_admin_cert_fingerprints: ["$ADMIN_FP"]
      children:
        standby:
          hosts:
            standby:
              ansible_host: $S
              blindvault_roles: [server, standby_sync]
              blindvault_sync_primary: blindvault-sync@$P
              blindvault_sync_known_hosts: ["$P $(on primary cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)"]
        primary:
          hosts:
            primary:
              ansible_host: $P
              blindvault_roles: [firewall, server, snapshot]
              blindvault_sync_public_keys: ["$(on standby cat /etc/blindvault/sync.key.pub)"]
              blindvault_firewall_allow:
                - {address: $G, port: 8443, proto: tcp, service: blindvault, text: the agent}
                - {address: 192.0.2.1, port: 8443, proto: tcp, service: blindvault, text: the test itself}
        agents:
          hosts:
            web:
              ansible_host: $G
              blindvault_roles: [agent]
              blindvault_agent_server_url: https://$P:8443
              blindvault_agent_fallback_urls: ["https://$S:8443"]
              blindvault_agent_host_id: "$WEB_ID"
              blindvault_agent_secrets: {"$DB_ID": db-password}
E
}
n=0
play() { # playbook, arguments...; output in $W/out
  local p=$1; shift; n=$((n + 1))
  ansible-playbook -i "$W/inventory.yml" "$root/ansible/examples/$p.yml" "$@" >"$W/out" 2>&1
}
deploy() { play site "$@" || { tail -n 60 "$W/out" >&2; fail "deploy $*"; }; }
unchanged() { ! grep -Eq 'changed=[1-9]' "$W/out" || { grep -B1 -A3 '^changed' "$W/out" | head -n 40 >&2; grep changed= "$W/out" >&2; fail "$1: something changed"; }; pass "$1: changed=0 on every machine"; }
refused() { # what, expected text, arguments...
  local what=$1 text=$2; shift 2
  facts >"$W/before"
  if play site "$@"; then fail "$what was accepted"; fi
  tr -s ' \n' ' ' <"$W/out" | grep -q -- "$text" || { tail -n 40 "$W/out" >&2; fail "$what: the message does not say '$text'"; }
  facts >"$W/after"; diff "$W/before" "$W/after" >&2 || fail "$what: something changed on a machine"
  pass "$what is refused, nothing changed"
}
# What must survive: hashes of keys and certificates, rows of the databases, rendered secrets, and the running processes.
keep() {
  for m in primary standby web; do on "$m" sh -s "$m" <<'E'
find /etc/blindvault -type f \( -name '*.key' -o -name '*.pem' -o -name '*.pub' \) -exec sha256sum {} + -exec stat -c '%n %U %a %i' {} + | sort | sed "s/^/$1 /"
[ ! -f /var/lib/blindvault/blindvault.db ] || runuser -u blindvault -- sqlite3 -readonly /var/lib/blindvault/blindvault.db \
  "select 'envelope', hex(secret_id), version, hex(envelope) from envelopes order by 2, 3; select 'revocation', hex(signature) from revocations order by 2" | sha256sum | sed "s/^/$1 database /"
[ ! -d /run/secrets ] || for f in /run/secrets/*; do echo "$1 $(sha256sum "$f") $(stat -c '%U %G %a' "$f")"; done
[ ! -f /var/lib/blindvault-agent/state ] || sha256sum /var/lib/blindvault-agent/state
E
  done
}
pids() { for m in primary standby web; do on "$m" sh -c 'for u in blindvault-server blindvault-agent; do echo "$(hostname) $u $(systemctl show -P MainPID $u) $(systemctl show -P NRestarts $u)"; done'; done; }
facts() { keep; pids; for m in primary standby web; do on "$m" sh -c 'find /etc/blindvault /etc/systemd/system /usr/local/bin /opt /var/lib/realsystem /etc/nftables.conf /var/lib/blindvault-sync 2>/dev/null -not -name "*.db*" -exec stat -c "%n %Z" {} + | sort'; done; }
same() { "$2" >"$W/after"; diff "$W/$2.before" "$W/after" >&2 || fail "$1"; pass "$1"; }

by_hand
inventory

step "check mode over the hand-made installation"
facts >"$W/facts.before"
deploy --check --diff
grep -q 'Would install blindvault' "$W/out" || fail "check mode does not say what it would do"
same "check mode changed nothing on any machine" facts

step "the roles take over"
keep >"$W/keep.before"
deploy
same "keys, certificates, databases and rendered secrets are untouched" keep
on primary sh -c 'ls /opt/blindvault/manual-*/bv-server' >/dev/null && pass "the binary installed by hand is kept"
pids >"$W/pids.before"
deploy; unchanged "second run"; same "no service was restarted" pids
play verify || fail verify; unchanged "verify alone"
on web sh -c 'echo "{\"version\": broken" > /var/lib/realsystem/blindvault-agent.json'
deploy
on web sh -c 'grep -q broken /var/lib/realsystem/blindvault-agent.json.unreadable-* && grep -q settings_sha256 /var/lib/realsystem/blindvault-agent.json' ||
  fail "the unreadable record was not kept and replaced"
same "an unreadable record is set aside, nothing restarts" pids
deploy --check --diff; unchanged "check mode on a finished installation"

step "a settings change"
printf '%s\n' '{"blindvault_server_max_connections": 128}' >"$W/set.json"
deploy -e "@$W/set.json"
pids >"$W/now"; [ "$(diff "$W/pids.before" "$W/now" | grep -c '^>')" = 2 ] || fail "expected exactly the two servers to restart"
on primary grep -q '^max_connections = 128' /etc/blindvault/server.toml && pass "only the servers restarted, with the new setting"
deploy -e "@$W/set.json"; unchanged "second run with the new setting"
deploy

step "wrong input"
printf '%s' "$(printf '0%.0s' $(seq 64))" >"$W/wrong.sum"
refused "a short commit id" "must be a full 40-digit commit" -e blindvault_version=abc1234
refused "a wrong checksum" "missing or its SHA-256 is not" -e "{\"blindvault_binary_sha256\": {\"$arch\": \"$(cat "$W/wrong.sum")\"}}"
refused "a firewall entry for another port" "may only hold entries for port 8443" -e '{"blindvault_firewall_allow": [{"address": "192.0.2.7", "port": 22, "proto": "tcp"}]}'
refused "a wrong file name" "must be plain" -e "{\"blindvault_agent_secrets\": {\"$DB_ID\": \"../passwd\"}}"
refused "a certificate near its end" "days left" -e blindvault_cert_min_days=400
on web sh -c 'cp -p /etc/blindvault/host.tls.key /root/k; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 2>/dev/null | cat > /etc/blindvault/host.tls.key'
refused "a key of another certificate" "does not belong to"
on web sh -c 'cat /root/k > /etc/blindvault/host.tls.key; chmod 0644 /etc/blindvault/host.tls.key'
refused "a key that others can read" "must be 0600 or 0400"
on web chmod 0600 /etc/blindvault/host.tls.key
on primary mv /etc/blindvault/server.key /root/k
refused "a missing server key" "server.key is missing"
on primary mv /root/k /etc/blindvault/server.key
on standby sh -c 'echo x >> /opt/realsystem/blindvault/README.md'
refused "a checkout with local changes" "has local changes"
on standby git -C /opt/realsystem/blindvault checkout -q README.md

step "upgrade"
keep >"$W/keep.before"
deploy -e "blindvault_version=$V2"
same "keys, databases and secrets are untouched by the upgrade" keep
on primary sh -c 'ls /var/backups/blindvault-upgrade/*-before-*.db' >/dev/null && pass "the database was copied before the upgrade"
sed -i "s/blindvault_version: .*/blindvault_version: \"$V2\"/" "$W/inventory.yml"
deploy; unchanged "second run after the upgrade"

step "a release that does not start"
on primary systemctl show -P MainPID blindvault-server >"$W/pid"
if play site -e "blindvault_version=$V3"; then fail "the broken release was accepted"; fi
tr -s ' \n' ' ' <"$W/out" | grep -q 'The previous binary, settings and unit are back' || { tail -n 40 "$W/out"; fail "no rollback"; }
on standby readlink /usr/local/bin/bv-server | grep -q "$V2" || fail "the standby is not back on the old version"
[ "$(on primary systemctl show -P MainPID blindvault-server)" = "$(cat "$W/pid")" ] || fail "the primary was touched although the standby failed"
play verify || { tail -n 30 "$W/out"; fail "not healthy after the rollback"; }
same "rolled back, the primary was never touched, the data is the same" keep
deploy; pass "the next run with a good release works"
deploy; unchanged "and the run after it"

step "failover and sync"
publish $P db-password 'made-up value 2' 2; publish $P api-token 'made-up token' 1
on primary systemctl start blindvault-snapshot; on standby systemctl start blindvault-standby-sync
sed -i "s/blindvault_agent_secrets: .*/blindvault_agent_secrets: {\"$DB_ID\": db-password, \"$API_ID\": api-token}/" "$W/inventory.yml"
deploy
[ "$(on web cat /run/secrets/db-password)" = 'made-up value 2' ] || fail "the new version did not arrive"
pass "a new secret in the settings is rendered"
on primary systemctl stop blindvault-server
on web sh -c 'rm /run/secrets/*; systemctl restart blindvault-agent; for i in $(seq 20); do [ -s /run/secrets/api-token ] && [ -s /run/secrets/db-password ] && exit; sleep 1; done; exit 1' ||
  fail "the agent did not switch to the standby"
pass "with the primary down, the agent gets every secret from the standby"
if play verify; then fail "verify did not notice the stopped primary"; fi
pass "verify notices the stopped primary"
deploy; pass "a deploy starts it again"
on standby touch -d '1 hour ago' "$(on standby sh -c 'ls /var/backups/blindvault/blindvault-*.db | tail -n 1')"
if play verify; then fail "verify did not notice an old copy"; fi
grep -q 'not up to date' "$W/out" && pass "verify notices a standby that no longer copies"
on standby systemctl start blindvault-standby-sync

step "firewall"
"$root/ansible/tests/firewall.sh" "$PREFIX-primary" "$PREFIX-web" "$PREFIX-standby" "$W/inventory.yml" "$P" "$W/pki/ca.pem"

step "everything from nothing, in the order of site.yml"
machine primary $P; machine standby $S; machine web $G
inventory_fresh() {
  sync_key; inventory
  cat >"$W/enrol.json" <<E
{"blindvault_server_ca_src": "$W/pki/ca.pem", "blindvault_server_cert_src": "$W/pki/{{ inventory_hostname }}.pem", "blindvault_server_key_src": "$W/pki/{{ inventory_hostname }}.key"}
E
}
on standby install -d -m 0755 /etc/blindvault
inventory_fresh
if play site; then fail "a host without keys was accepted"; fi
grep -q 'This role never makes, replaces or moves keys' "$W/out" && pass "a host without keys gets the enrolment message"
agent_files
facts >"$W/facts.before"
deploy --check --diff --limit standby,primary -e "@$W/enrol.json"
same "check mode on new machines changed nothing" facts
if play site -e "@$W/enrol.json"; then fail "an agent without a published secret passed"; fi
tr -s ' \n' ' ' <"$W/out" | grep -q 'was not rendered: publish it' || { tail -n 60 "$W/out"; fail "expected only the missing secret"; }
pass "the servers are up, and the agent says that its secret is not published"
publish $P db-password 'made-up value 1' 1
on primary systemctl start blindvault-snapshot; on standby systemctl start blindvault-standby-sync
deploy; deploy; unchanged "second run on new machines"
[ "$(on web cat /run/secrets/db-password)" = 'made-up value 1' ] && pass "the secret arrives"

echo; echo "ALL COLLECTION TESTS PASSED ($n playbook runs)"
