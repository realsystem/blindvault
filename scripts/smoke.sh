#!/usr/bin/env bash
# End-to-end smoke test with the real binaries and an openssl-generated PKI.
#
#   cargo build --workspace && scripts/smoke.sh          # debug binaries
#   BIN_DIR=target/release scripts/smoke.sh              # release binaries
#
# Runs a server on 127.0.0.1, renders a secret into a real tmpfs (/dev/shm) with an agent, and
# checks the failure modes: conflict, rollback, revocation, loose key permissions.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN_DIR:-$ROOT/target/debug}
for b in bv-server bv-admin bv-agent; do [ -x "$BIN/$b" ] || { echo "missing $BIN/$b (build first)" >&2; exit 2; }; done
command -v python3 >/dev/null && command -v openssl >/dev/null || { echo "needs python3 and openssl" >&2; exit 2; }

W=$(mktemp -d)
SHM=$(mktemp -d /dev/shm/bv-smoke.XXXXXX)
PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
SERVER_PID=""
cleanup() { [ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null || true; rm -rf "$W" "$SHM"; }
trap cleanup EXIT

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*" >&2; exit 1; }
expect_fail() { # description, command...  (must exit non-zero; stderr kept for the next grep)
  local what=$1; shift
  if "$@" >"$W/out" 2>&1; then fail "$what (unexpectedly succeeded)"; fi
}

A() { "$BIN/bv-admin" --config "$W/admin.toml" --passphrase-file "$W/pass" "$@"; }

# --- PKI, keys -----------------------------------------------------------------------------
"$ROOT/scripts/dev-pki.sh" ca "$W/pki" >/dev/null
"$ROOT/scripts/dev-pki.sh" server "$W/pki" server "IP:127.0.0.1" >/dev/null
printf 'correct horse battery staple' > "$W/pass"; chmod 600 "$W/pass"
"$BIN/bv-admin" init-admin --out "$W/admin.key" --salt-out "$W/admin.salt" --passphrase-file "$W/pass" > "$W/init.out"
ADMIN_PUB=$(sed -n 's/.*: "\([0-9a-f]\{64\}\)".*/\1/p' "$W/init.out")
[ ${#ADMIN_PUB} -eq 64 ] || fail "could not read admin public key"

hostkey() { "$BIN/bv-admin" host-keygen --host-id "$1" --out "$W/$1.key" | sed -n 's/^host id.*: //p'; }
ADMIN_HOST=$(hostkey admin-1); WEB=$(hostkey web-1); DB=$(hostkey db-1)
"$ROOT/scripts/dev-pki.sh" client "$W/pki" admin "$ADMIN_HOST" 3e9 >/dev/null
"$ROOT/scripts/dev-pki.sh" client "$W/pki" web-1 "$WEB" 7d1 >/dev/null
"$ROOT/scripts/dev-pki.sh" client "$W/pki" db-1 "$DB" 7d2 >/dev/null
ADMIN_FP=$(openssl x509 -in "$W/pki/admin.pem" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
cat "$W/admin-1.key.pub" "$W/web-1.key.pub" "$W/db-1.key.pub" > "$W/hosts.toml"
# hosts.toml for the secret: admin-1 (break-glass, enables rewrap) and web-1 only; db-1 is NOT a recipient.
cat "$W/admin-1.key.pub" "$W/web-1.key.pub" > "$W/recipients.toml"
pass "PKI and keys generated"

# --- configs -------------------------------------------------------------------------------
cat > "$W/server.toml" <<EOT
listen = "127.0.0.1:$PORT"
db_path = "$W/server.db"
tls_cert = "$W/pki/server.pem"
tls_key = "$W/pki/server.key"
client_ca = "$W/pki/ca.pem"
admin_cert_fingerprints = ["$ADMIN_FP"]
admin_ed25519_pubkeys = ["$ADMIN_PUB"]
EOT
cat > "$W/admin.toml" <<EOT
server_url = "https://127.0.0.1:$PORT"
ca_cert = "$W/pki/ca.pem"
client_cert = "$W/pki/admin.pem"
client_key = "$W/pki/admin.key"
admin_key = "$W/admin.key"
id_salt_file = "$W/admin.salt"
admin_pubkeys = ["$ADMIN_PUB"]
EOT

"$BIN/bv-server" --config "$W/server.toml" >"$W/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 100); do (echo > "/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && break; sleep 0.1; done
kill -0 "$SERVER_PID" 2>/dev/null || { cat "$W/server.log"; fail "server did not start"; }
pass "server listening on 127.0.0.1:$PORT (TLS 1.3, mTLS)"

ID=$(A secret-id --name db-password)
[ ${#ID} -eq 64 ] || fail "secret-id"
agent_cfg() { # host-name host-id outdir
  cat > "$W/agent-$1.toml" <<EOT
server_url = "https://127.0.0.1:$PORT"
ca_cert = "$W/pki/ca.pem"
client_cert = "$W/pki/$1.pem"
client_key = "$W/pki/$1.key"
host_id = "$2"
host_privkey_path = "$W/$1.key"
admin_pubkeys = ["$ADMIN_PUB"]
output_dir = "$3"
require_tmpfs = true
state_file = "$W/state-$1"
[secrets]
"$ID" = "db-password"
EOT
}
mkdir -p "$SHM/web" "$SHM/db"
agent_cfg web-1 "$WEB" "$SHM/web"; agent_cfg db-1 "$DB" "$SHM/db"

# --- put, render ---------------------------------------------------------------------------
printf 's3cr3t-value-v1' | A put --secret-id db-password --version 1 --epoch 1 --recipients "$W/recipients.toml" --expires-in 30d >/dev/null
"$BIN/bv-agent" --config "$W/agent-web-1.toml" --once 2>/dev/null
[ "$(cat "$SHM/web/db-password")" = "s3cr3t-value-v1" ] || fail "rendered content differs"
[ "$(stat -c %a "$SHM/web/db-password")" = "400" ] || fail "rendered file mode is not 0400"
[ "$(stat -f -c %T "$SHM/web")" = "tmpfs" ] || fail "output is not on tmpfs"
pass "agent rendered the secret to tmpfs with mode 0400"

expect_fail "non-recipient host" "$BIN/bv-agent" --config "$W/agent-db-1.toml" --once
grep -q "Unavailable(404)" "$W/out" && [ ! -e "$SHM/db/db-password" ] || fail "non-recipient host should get nothing"
pass "non-recipient host receives nothing (404)"

# --- admin get, conflict, rewrap -----------------------------------------------------------
A get --secret-id db-password --host-privkey "$W/web-1.key" --client-cert "$W/pki/web-1.pem" --client-key "$W/pki/web-1.key" > "$W/got"
[ "$(cat "$W/got")" = "s3cr3t-value-v1" ] || fail "admin get mismatch"
pass "admin get decrypts as a recipient host"

expect_fail "equal version" bash -c "printf x | $BIN/bv-admin --config $W/admin.toml --passphrase-file $W/pass put --secret-id db-password --version 1 --epoch 1 --recipients $W/recipients.toml"
grep -qi conflict "$W/out" || fail "expected a conflict message"
pass "re-uploading version 1 is refused (409)"

A rewrap --secret-id db-password --host-privkey "$W/admin-1.key" --add db-1 --remove web-1 --recipients "$W/hosts.toml" >/dev/null 2>&1
"$BIN/bv-agent" --config "$W/agent-db-1.toml" --once 2>/dev/null
[ "$(cat "$SHM/db/db-password")" = "s3cr3t-value-v1" ] || fail "rewrap did not deliver to db-1"
expect_fail "removed host" "$BIN/bv-agent" --config "$W/agent-web-1.toml" --once
[ "$(cat "$SHM/web/db-password")" = "s3cr3t-value-v1" ] || fail "removed host's existing file must stay"
pass "rewrap: db-1 added (v2), web-1 removed and can no longer fetch"

# --- rollback ------------------------------------------------------------------------------
# v3 and v4 go to the same recipients, so the *older* v3 is a version web-1 may legitimately read.
printf 's3cr3t-value-v3' | A put --secret-id db-password --version 3 --epoch 2 --recipients "$W/recipients.toml" >/dev/null
printf 's3cr3t-value-v4' | A put --secret-id db-password --version 4 --epoch 2 --recipients "$W/recipients.toml" >/dev/null
"$BIN/bv-agent" --config "$W/agent-web-1.toml" --once 2>/dev/null
[ "$(cat "$SHM/web/db-password")" = "s3cr3t-value-v4" ] || fail "v4 not rendered"
python3 - "$W/server.db" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1]); c.execute("DELETE FROM envelopes WHERE version = 4"); c.commit()
PY
expect_fail "rollback" "$BIN/bv-agent" --config "$W/agent-web-1.toml" --once
grep -q "rollback" "$W/out" || { cat "$W/out"; fail "expected a rollback rejection"; }
[ "$(cat "$SHM/web/db-password")" = "s3cr3t-value-v4" ] || fail "rolled-back server must not change the file"
pass "agent rejects a server serving an older (validly signed) version"

# --- audit ---------------------------------------------------------------------------------
A verify-audit --checkpoint "$W/cp" 2>/dev/null | grep -q "audit chain OK" || fail "verify-audit"
A verify-audit --checkpoint "$W/cp" 2>/dev/null | grep -q "audit chain OK" || fail "verify-audit (anchored)"
pass "audit hash chain verifies (with checkpoint)"

# --- revocation ----------------------------------------------------------------------------
A revoke --cert-serial 7d1 --reason "smoke test" >/dev/null
expect_fail "revoked cert" "$BIN/bv-agent" --config "$W/agent-web-1.toml" --once
grep -q "Unavailable(403)" "$W/out" || fail "revoked cert should be refused with 403"
pass "revoked certificate is refused on the next request"

# --- key hygiene ---------------------------------------------------------------------------
chmod 644 "$W/admin.key"
expect_fail "loose admin key" bash -c "printf x | $BIN/bv-admin --config $W/admin.toml --passphrase-file $W/pass put --secret-id db-password --version 9 --epoch 2 --recipients $W/recipients.toml"
pass "admin refuses a group/world-readable key file"
chmod 600 "$W/admin.key"
echo "ALL SMOKE CHECKS PASSED"
