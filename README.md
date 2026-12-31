# blindvault

A small **zero-knowledge ("blind") secrets broker for infrastructure secrets** in a homelab.
Secrets are encrypted on the admin's machine to specific hosts. The server stores and serves ciphertext
and **cannot read, forge, or silently roll back** anything. Each host runs an agent that verifies and
decrypts locally and renders the result into tmpfs.

- One static Rust binary per role (`bv-server`, `bv-agent`, `bv-admin`). SQLite (WAL) only. No Postgres, Redis, SaaS, or phone-home.
- Infrastructure secrets only: DB passwords, API tokens, TLS keys. No browser autofill, passkeys or web UI.
- No AI agents in the code or at runtime. Vulnerability checks run in CI only (`cargo-audit`, `cargo-deny`, Dependabot), and a human merges.
- No custom cryptography and no obfuscation. Established primitives, composed in the open (see [Envelope](#envelope-format)).

> **Where it sits.** blindvault is **Tier 1**. It is bootstrapped by **Tier 0 (SOPS + age)**, which keeps
> holding everything blindvault itself needs in order to start. See [Tier-0 bootstrap](#tier-0-bootstrap-sops--age-vs-the-break-glass-vault).

## Contents

1. [Trust and threat model](#trust-and-threat-model)
2. [Architecture](#architecture)
3. [Envelope format](#envelope-format)
4. [Metadata privacy](#metadata-privacy)
5. [Quick start](#quick-start)
6. [Tier-0 bootstrap](#tier-0-bootstrap-sops--age-vs-the-break-glass-vault)
7. [Cold-start boot order](#cold-start-boot-order)
8. [Failure drill checklist](#failure-drill-checklist)
9. [Operations](#operations)
10. [Supply chain and CI](#supply-chain-and-ci)
11. [Known limitations and deviations](#known-limitations-and-deviations)
12. [Development](#development)

---

## Trust and threat model

**The server is untrusted for confidentiality.** It never holds plaintext, a DEK, or a host private key.

| Adversary / event | What they get | What stops them |
|---|---|---|
| **Read access to the server and its database** | Ciphertext (padded to 4/16/64 KiB buckets), opaque secret ids, each envelope's recipient `host_id`s, version/epoch/expiry, and who fetched what and when | Hybrid X25519 + ML-KEM-768 key wrapping to hosts only |
| **Server is malicious** (serves wrong data) | Nothing readable. It can *withhold* data (denial of service) | Agents verify the pinned admin Ed25519 signature, the id binding, expiry, and version/epoch monotonicity |
| **Server replays an old, validly signed version** | Nothing | Agent keeps a persistent high-water mark per secret and refuses `version`/`epoch` lower than it |
| **Network attacker** | Traffic metadata | TLS 1.3 only, mutual TLS, pinned CA. A client cert from any other CA cannot complete the handshake |
| **Stolen host mTLS cert** | Ability to fetch that host's ciphertext (still undecryptable without the host key) | `bv-admin revoke --cert-serial …` takes effect on the **next request** |
| **Stolen host private key bundle** | Everything addressed to that host, **including old envelopes** the attacker already has | Revoke, rotate the host key, and rotate the underlying secrets. Removing a host does not un-leak what it read |
| **Stolen admin key** | Can publish secrets and revoke hosts | Passphrase-protect the key (Argon2id); keep it offline-capable; pin only the keys you use |
| **Tampered or deleted audit rows** | Detected by `verify-audit` (hash chain). Tail truncation or a complete consistent rewrite is detected **only with a checkpoint stored off the server** | See [Audit](#audit-log) |

**Not in scope / not defended:** a compromised *host* (it has the plaintext by design), a compromised
*admin workstation*, traffic analysis beyond padding and jitter, availability against a hostile server.

## Architecture

```
 admin workstation                    server (untrusted)                    each host
┌────────────────────┐   mTLS 1.3    ┌──────────────────────┐   mTLS 1.3   ┌───────────────────────┐
│ bv-admin           │ ────────────▶ │ bv-server            │ ◀─────────── │ bv-agent              │
│  seal(plaintext)   │  PUT envelope │  SQLite: ciphertext, │  GET latest  │  verify admin sig     │
│  sign(Ed25519)     │  POST revoke  │  revocations, audit  │              │  check id/expiry/     │
│  verify-audit      │  GET audit    │  hash chain          │              │   version/epoch       │
└────────────────────┘               └──────────────────────┘              │  decrypt (mlock)      │
                                                                           │  atomic write → tmpfs │
                                                                           └───────────────────────┘
```

| Crate | Role |
|---|---|
| `bv-mem` | The **only** crate that uses `unsafe`: `mlock`/`munlock` buffers and `prctl(PR_SET_DUMPABLE, 0)`. Safe no-op fallbacks off Linux. |
| `bv-proto` | Wire types (canonical CBOR), errors, safe file helpers, the shared TLS 1.3 provider, and the reference mTLS client. |
| `bv-crypto` | Envelope seal/open, padding, signatures, admin-key file, audit hash chain, `KeyProvider`. |
| `bv-server` | axum + rustls (TLS 1.3 only). SQLite. |
| `bv-admin` | clap CLI. Never accepts plaintext on the command line. |
| `bv-agent` | Poll, verify, decrypt, render. |

Every crate except `bv-mem` has `#![forbid(unsafe_code)]`.

### API

All routes require a client certificate except `GET /healthz` (200, empty body, no banner).

| Route | Caller | Behaviour |
|---|---|---|
| `GET /v1/secrets/{id}` | host | Latest envelope (`application/cbor`). Missing secret and *not a recipient* are both **404**. Revoked cert/host is **403**. |
| `PUT /v1/admin/secrets/{id}` | admin | Verifies the path id, the pinned admin signature, and `version` greater than any stored (**409** otherwise; epoch may not decrease). |
| `POST /v1/admin/revoke` | admin | Signed request, timestamp within `revoke_max_skew_secs`. Persisted, then applied in memory. |
| `GET /v1/admin/audit?after_id=&limit=` | admin | Paginated hash-chained log. |

"Admin" means the certificate's SHA-256 fingerprint is listed in `admin_cert_fingerprints`. It is separate from the
Ed25519 *signing* key, which must also be pinned.

## Envelope format

Per secret **version** (`bv-crypto`):

1. Random 32-byte **DEK** and 24-byte **payload nonce**.
2. Plaintext is framed as `[4-byte LE length][plaintext][zero padding]` into a **4096 / 16384 / 65536**-byte bucket (maximum plaintext 65 532 bytes; larger is rejected). Unpadding checks the bucket size, the length, and that all trailing padding is zero.
3. `Header = {secret_id, version, epoch, created_at, expires_at, bucket_size, created_by}`; `aad = canonical_cbor(Header)`.
4. Payload: **XChaCha20-Poly1305**(DEK, nonce, aad).
5. Per recipient (sorted by `host_id`): fresh ephemeral **X25519** ECDH plus **ML-KEM-768** encapsulation, then
   `KEK = HKDF-SHA256(ikm = ss_ecdh ‖ ss_pq, salt = "blindvault-kek-v1", info = host_id ‖ secret_id ‖ version_le ‖ epoch_le)`,
   and the DEK is wrapped with XChaCha20-Poly1305 under the same `aad`.
6. `admin_sig = Ed25519("blindvault-env-sig-v1" ‖ canonical_cbor(header, slots, payload_nonce, SHA-256(ciphertext)))`.
7. Ephemeral keys, shared secrets, the KEK and the DEK are zeroized immediately.

Decoding is strict: input must re-encode to identical canonical CBOR (definite lengths, shortest integers, fixed
field order) or it is rejected, and a signature-verified envelope is a distinct type (`VerifiedEnvelope`) that is the
only thing `open` accepts.

**Admin key.** `bv-admin init-admin` writes a 0600 file. With a passphrase the seed is encrypted with Argon2id
(default 64 MiB, t=3) and XChaCha20-Poly1305. **Host keys** (`host-keygen`) are X25519 + ML-KEM-768 (stored as a seed).
A `KeyProvider` trait abstracts key loading; only `FileKeyProvider` (enforces 0600/0400) exists. A TPM 2.0 /
`systemd-creds` provider is a documented extension point and is deliberately not stubbed.

## Metadata privacy

blindvault does **not** try to hide that you use it. It reduces what the server and a network observer can infer:

- **Opaque ids.** `secret_id = SHA-256("bv-id-v1" ‖ u32le(len name) ‖ name ‖ salt)`. Without the (private) salt, ids don't reveal names, and the server cannot brute-force them.
- **Fixed buckets.** Every envelope body is 4, 16 or 64 KiB, so size reveals only a coarse class.
- **Jittered polling.** Poll interval plus random jitter, so hosts don't fire in lockstep.
- **Dummy fetches** (optional `dummy_secret_id`). One extra request per poll, at a random position, so request count does not reveal how many secrets a host holds. Point it at a real decoy secret addressed to the host: a nonexistent id gets an empty 404, which a network observer can tell from an envelope by its size.

What the server **still sees**: which host (certificate) asks for which opaque id and when; the recipient `host_id`s on each
envelope; version/epoch/expiry; the approximate size class. Dummy fetches are audited like any other request.

## Quick start

Prerequisites: a Rust toolchain (developed and tested with 1.97.0; the manifests declare `rust-version = 1.89`), `openssl` for the dev PKI.

```sh
cargo build --release --locked
scripts/smoke.sh        # end-to-end run with the real binaries (uses /dev/shm as real tmpfs)
```

### 1. PKI (dev/homelab helper; use a real CA for anything larger)

```sh
scripts/dev-pki.sh ca     pki                                     # keep pki/ca.key OFFLINE afterwards
scripts/dev-pki.sh server pki server "DNS:vault.lan,IP:192.168.1.10"
```

Host and admin client certificates must have **CN = the 64-hex host id** (printed by `host-keygen`):

```sh
bv-admin host-keygen --host-id web-1 --out web-1.key           # writes web-1.key and web-1.key.pub; prints the host id
scripts/dev-pki.sh client pki web-1 <host-id-hex>               # -> pki/web-1.pem, pki/web-1.key (prints serial + SHA-256)
```

### 2. Admin key, server

```sh
bv-admin init-admin --out ~/.config/blindvault/admin.key        # prompts for a passphrase; also writes admin.key.idsalt
# put the printed Ed25519 public key in server.toml (admin_ed25519_pubkeys) and the admin
# certificate's SHA-256 fingerprint in admin_cert_fingerprints
bv-server --config /etc/blindvault/server.toml
```

Annotated examples live in [`deploy/configs/`](deploy/configs) and are parsed by the test-suite, so they cannot drift.

### 3. Publish a secret, render it on a host

```sh
cat hosts/web-1.key.pub hosts/db-1.key.pub > recipients.toml    # who may read
bv-admin secret-id --name db-password                           # the id for the agent's [secrets] map
printf '%s' "$DB_PASSWORD" | bv-admin put --secret-id db-password --version 1 --epoch 1 \
    --recipients recipients.toml --expires-in 90d               # plaintext only from stdin or --file
bv-agent --config /etc/blindvault/agent.toml --once             # -> /run/secrets/db-password (0400)
```

`--version` must exceed every stored version; bump `--epoch` when the recipient set or host keys change.
`bv-admin get` decrypts as a host (`--host-privkey`), refuses to print to a terminal unless `--allow-tty`.

### Deploy

- [`ansible/collection/`](ansible/collection): Ansible roles for the server, a standby, the agents and an optional firewall. They do the steps below, check
  the result and go back if it fails. Keys stay with you.
- [`deploy/systemd/`](deploy/systemd): hardened units (`NoNewPrivileges`, `ProtectSystem=strict`, `MemoryDenyWriteExecute`, empty capability set, syscall filter, `LimitMEMLOCK=infinity` for the agent). `systemd-analyze security` scores both 1.2 (OK).
- [`deploy/Dockerfile`](deploy/Dockerfile): static musl binary in `FROM scratch`, `USER 65532`.
- [`deploy/k8s/agent-sidecar.example.yaml`](deploy/k8s/agent-sidecar.example.yaml): init container + sidecar rendering into `emptyDir{medium: Memory}`. A future External Secrets Operator webhook adapter could serve Kubernetes `Secret`s; it is not implemented.

## Tier-0 bootstrap (SOPS + age vs. the break-glass vault)

blindvault cannot deliver the credentials it needs in order to run. Those stay in **Tier 0**. Design guidance:

| Keep in **SOPS + age** (encrypted in git, decrypted on the node at boot) | Keep in the **KeePassXC break-glass** (offline, two copies) |
|---|---|
| Each host's blindvault **bootstrap credentials**: mTLS client key and the host key bundle | The **age private key** (root of Tier 0) |
| The server's **TLS key** and `server.toml` | The **CA private key** (issues and renews certificates; never online) |
| Anything the node needs *before* blindvault is reachable: k3s/Flux credentials, DNS/ACME tokens, the registry pull secret | The **admin Ed25519 key file and its passphrase** |
| Non-secret pins (admin fingerprints, public keys, `hosts.toml`) | The **secret-id salt**, and the **break-glass recipient host key** (`admin-1`) used for `rewrap`/`get` recovery |
| | A recent **SQLite backup** (ciphertext only) and the last audit **checkpoint** |

Everything else (application database passwords, API tokens, service TLS keys) goes into blindvault.
Rule of thumb: **never store in blindvault anything required to start blindvault.**

The admin signing key lives with the operator and is unlocked only to publish or revoke, so a compromised server or
host cannot publish.

## Cold-start boot order

1. **Network, DNS, time.** Certificates and the revoke-timestamp window depend on a correct clock; run NTP first.
2. **Tier 0.** The node decrypts its SOPS files with the age key. k3s/Flux and the systemd units receive their bootstrap credentials.
3. **`bv-server`.** It needs only its TLS key, config and database. Run it **outside** any workload that itself needs blindvault to boot (a systemd service on a host, not a Pod that waits on its own secrets).
4. **`bv-agent`** on each host. `/run/secrets` is tmpfs and is empty after a reboot **by design**; agents retry with jittered exponential backoff until the server is reachable.
5. **Consumers** (databases, apps). Order them `After=blindvault-agent.service` and make them wait for the file, because the agent unit counts as started before it has rendered anything:
   ```ini
   [Unit]
   StartLimitIntervalSec=0
   [Service]
   ExecStartPre=/usr/bin/test -s /run/secrets/<file>
   Restart=on-failure
   RestartSec=5s
   ```
   (Not `ConditionPathExists=`: a failed condition *skips* the unit without a retry.) Or use `bv-agent --once` as an init container in Kubernetes.

**Trade-off to accept:** after a *full* power loss, nothing that needs a blindvault secret starts until the server is up.
If the server host is lost, recover from Tier 0 plus the break-glass vault (see drill 5).

## Failure drill checklist

Run these once after installation, and again after major changes. Use a test secret and host.

1. **Server outage.** Stop `bv-server`. Wait more than one poll interval. Expect agent warnings (`server unreachable; keeping existing file`), rendered files **unchanged**, consumers still running. Start the server. Expect recovery within `backoff_max_secs`.
2. **Revocation.** `bv-admin revoke --cert-serial <serial> --reason drill`. Expect that host's next poll to log `server has no secret for this host` (403) while other hosts are unaffected, a `REVOKE` audit row, and the revocation to survive a server restart.
3. **Rollback and tamper.** On a *test* server, restore an older database backup, then flip one byte of a stored envelope. Expect `rollback…` then `…verification` rejections in the agent log and the rendered file **never** to change.
4. **Audit integrity.** `bv-admin verify-audit --checkpoint ~/.config/blindvault/audit.cp` passes (keep that file **off the server**). On a copy of the database edit one `audit_log` row and delete the last one; expect `audit chain broken` and `shorter than the checkpoint`.
5. **Disaster recovery.** Rebuild the server host from Tier 0 plus the break-glass vault: restore the SQLite backup, the TLS key and pins; confirm agents reconverge; recover one secret with the break-glass host key (`bv-admin get`); then rotate it (`put` with a higher version). Finally power-cycle the whole lab and time the cold start.

## Operations

### Rotating, adding and removing hosts

- **New secret version:** `put` with `--version N+1`.
- **Change recipients:** `bv-admin rewrap --secret-id … --add web-2 --remove web-1 --recipients hosts.toml --host-privkey admin-1.key`.
  The server is blind, so `rewrap` fetches the latest version, decrypts it with a **recipient** key (`--host-privkey`), and uploads a new
  version with a fresh DEK and `epoch + 1`. The admin certificate's CN must be that recipient's host id, which is why a break-glass recipient (`admin-1`) is recommended for every secret.
  **Removed hosts keep whatever they already read: rotate the real secret too.**
- **Revoke:** by certificate serial (hex) or by `--host-id`. Effective on the next request, no restart.

### Renewing certificates

`dev-pki.sh` certificates last one year (the CA five). `bv-server`, `bv-agent` and `bv-admin` log a warning from 30 days before
their own certificate or CA expires. After expiry, agents can no longer fetch: running hosts keep their files, but a host that
reboots gets **no secrets** until its certificate is renewed. Certificates are read at startup, so restart the service afterwards.

1. **Host:** run `dev-pki.sh client pki <name> <same host id>`, install the new certificate and key, then
   `systemctl restart blindvault-agent`. The host key bundle and the envelopes do not change, and rendered files survive the restart.
2. **Server:** run `dev-pki.sh server …` with the same SANs, install both files, then `systemctl restart blindvault-server`.
3. **Admin:** the new certificate has a new fingerprint. Add it to `admin_cert_fingerprints` next to the old one, restart the
   server, switch `admin.toml` to the new files, then remove the old fingerprint.
4. **CA:** put the old and the new CA certificate in the same `ca.pem` on every machine and restart, reissue all certificates from
   the new CA, then remove the old one.

The old certificate stays valid until it expires. If its key may have leaked, revoke it by serial.

### Audit log

Each entry hashes `prev_hash` (genesis = 32 zero bytes) with its own fields. `verify-audit` always re-computes the whole chain from the first row, with or without a checkpoint.
Without a checkpoint it detects modified, deleted and reordered rows. It cannot detect truncation of the newest rows
or a complete, internally consistent rewrite; **with `--checkpoint FILE`** (stored off the server) it detects both. Failed requests from
*authenticated* callers are audited; unauthenticated connections are not (they must not be able to grow the log).

The log is never pruned. Expect about 32 MB a year per host and secret at the default poll interval. Every read is audited first, so
a full disk **stops secret delivery**; the server warns when less than 512 MB is free, but monitor the disk as well.

### Backup

`sqlite3 blindvault.db ".backup backup.db"`. The database contains only ciphertext and public metadata. Restoring an older backup can
roll the server back; agents refuse the rollback, but affected hosts then show `Rejected: rollback` until you publish a newer version.

### Standby server

[`deploy/standby/`](deploy/standby): a second server that agents switch to by themselves, copied from the first every 5 minutes, with daily
backups and the steps for an outage.

### Agent behaviour worth knowing

- Files are written `O_CREAT|O_EXCL|O_NOFOLLOW`, mode `0400` (or `0440`), `fsync`ed, then renamed over the target: readers never see a partial file.
- The rollback state is saved **before** the file is written; if it cannot be saved, nothing is rendered. Every secret is re-rendered once after an agent restart.
- The agent refuses to start unless `output_dir` is a real directory, not world-writable, and (default) on tmpfs/ramfs.
- It refuses to decrypt if it cannot `mlock` its buffer (fail closed). Containers need a sufficient `RLIMIT_MEMLOCK`.
- `expires_at` stops *delivery* of an expired envelope; it does **not** wipe a file that was rendered earlier.
- `bv-agent --once` exits non-zero unless every secret is rendered and current.

## Supply chain and CI

- `Cargo.toml` pins every direct dependency to an **exact** version (`scripts/pin-versions.py`); `Cargo.lock` is committed and CI builds with `--locked`. Bumps arrive as Dependabot PRs that a human reviews and merges. Nothing auto-merges or auto-deploys.
- [`deny.toml`](deny.toml): permissive licences only (MIT, Apache-2.0, BSD, ISC, MPL-2.0; two narrow per-crate additions for `Zlib` and `Unicode-3.0`), known vulnerabilities and yanked crates fail, and `openssl`, `native-tls`, `aws-lc-*` are banned.
- [`ci.yml`](.github/workflows/ci.yml): `fmt`, `clippy -D warnings`, `test` (+ the smoke test), `cargo audit`, `cargo deny`, and static **musl** release builds for x86-64 and 64-bit ARM (kept as artifacts with SHA-256 sums), and a real run of the Ansible roles on three containers. GitHub Actions are pinned to commit SHAs; Dependabot proposes updates.
- [`release.yml`](.github/workflows/release.yml): a `v*` tag pushed by the owner builds both architectures with a fixed compiler and publishes the archives, `SHA256SUMS` and
  a build attestation (`gh attestation verify blindvault-aarch64.tar.gz --repo realsystem/blindvault`). It deploys nothing.

## Known limitations and deviations

Read this before relying on blindvault.

- **TLS uses the `ring` provider**, which contains C and assembly: the stack is not "pure Rust". `aws-lc-rs` was rejected (worse for musl, and a C dependency as well). `rusqlite` bundles SQLite (C). rustls' `ring` provider has **no post-quantum TLS key exchange**, so the *channel* is classical (X25519/P-256). Secret confidentiality does not depend on it: payload keys are wrapped with the hybrid X25519 + ML-KEM-768 scheme end to end.
- **`ml-kem` describes itself as not independently audited.** The hybrid combiner follows the specification exactly (`ss_ecdh ‖ ss_pq`); it does not additionally bind the ephemeral public key or KEM ciphertext into the HKDF input. Treat the PQ layer as defence in depth, not a proven property.
- **Small deliberate deviations from the written spec:** audit-hash and `secret_id` inputs are *length-prefixed and domain-separated* (the literal concatenation is ambiguous); `rewrap` needs a recipient identity (the server cannot decrypt); extra conveniences were added (`bv-admin secret-id`, `--passphrase-file`, `verify-audit --checkpoint/--server`, `get --out/--allow-tty`, `bv-agent --once`, backoff and `file_mode` settings).
- **Memory protection is best-effort.** Only the decryption buffer is `mlock`ed (and zeroized on drop); the 32-byte DEK and the long-lived host private key are zeroized but not locked. The systemd unit therefore sets `MemorySwapMax=0`; elsewhere (Kubernetes, manual runs) both the key and tmpfs contents can be swapped. `mlock` calls do not nest, so another lock on the same page can release it early (see `bv-mem`). Swap and hibernation images are outside blindvault's control: encrypt swap or disable it.
- **Removing a recipient is not revocation of knowledge.** Old envelopes and plaintext already seen stay compromised. Rotate underlying secrets.
- **No forward secrecy for stored envelopes:** a host key stolen later decrypts old envelopes it was a recipient of (that is why the hybrid KEM matters for "harvest now, decrypt later").
- **Availability is the price of a blind, tmpfs-only design:** see cold start above.
- **`rewrap` trusts the server for "latest".** The admin tool keeps no version history, so a malicious server could offer it an older signed version to re-encrypt. Check that the printed version is the one you expect. Agents that already saw a newer version still refuse the result.
- **Connection slots are finite.** Anonymous peers are refused before their request body is read and stalled requests are cut off, but someone on the network can still occupy `max_connections` with TLS handshakes. Firewall the port.
- **Authenticated hosts can append audit rows** (every poll is one row, fsync'd). Fine at homelab scale; not hardened against a malicious but authenticated host.
- **No schema migration.** Databases created before the `NOT NULL` constraints were added keep working but do not gain them.
- Revocation is checked **per request**, not at handshake; a revoked client can still complete a TLS handshake.
- Linux and macOS only (Unix permissions semantics); `mlock`/core-dump hardening is only effective on Linux.

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked      # unit, integration (in-process TLS 1.3 mTLS), example-config tests
scripts/smoke.sh                      # real binaries, openssl PKI, real tmpfs
cargo deny check                      # licences, bans, advisories, sources
python3 scripts/pin-versions.py --check
```

The integration suite (`crates/bv-agent/tests/e2e.rs`) runs the real server with a generated CA and exercises: unauthenticated and
wrong-CA handshakes, `/healthz`, admin-route denial for non-admin certificates, revocation (and its persistence across restart), 409 on
equal/lower version, agent rollback/epoch/signature/mix-up rejection against a tampered database, offline resilience, expiry, rewrap,
and audit verification including tail truncation and a consistent rewrite.

## License

Apache-2.0. See [LICENSE](LICENSE).
