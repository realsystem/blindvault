# Standby server

A second `bv-server` that agents use when the first one is down. Both only hold ciphertext, so the standby is no
more trusted than the primary.

- **Agents switch by themselves.** With `fallback_urls = ["https://standby:8443"]` an agent asks the standby when the primary
  gives a network error or a 5xx. A 403 or 404 from the primary is final. Every poll starts with the primary again.
- **Data:** the primary writes a snapshot every 5 minutes; the standby fetches and imports it. So a new secret or revocation
  reaches the standby within about 10 minutes. Until then the standby may still serve a certificate that was just revoked.
- **History:** the standby keeps one snapshot a day in `/var/backups/blindvault`, with the primary's audit log.
- **Audit:** each server has its own log. Verify both, with one checkpoint file per server.

The standby gets its **own** TLS key and certificate from the same CA. Never copy the admin key, the CA key, the id salt or a
host key bundle to either server.

## Install

By hand as below, or with the Ansible roles `server`, `snapshot` and `standby_sync` in [`ansible/collection`](../../ansible/collection).

Both servers: `bv-server` as described in [`blindvault-server.service`](../systemd/blindvault-server.service), the same pins in
`server.toml`, the `sqlite3` package, and a firewall that lets only your hosts reach the port.

**Primary**

```sh
groupadd --system blindvault-sync
useradd --system --home-dir /var/lib/blindvault-sync --create-home --shell /bin/sh -g blindvault-sync blindvault-sync
install -m 0755 bv-import bv-snapshot /usr/local/bin/
install -m 0644 blindvault-snapshot.service blindvault-snapshot.timer /etc/systemd/system/
install -d -m 0755 /var/lib/blindvault-sync/.ssh
echo 'restrict,command="cat /run/blindvault-snapshot/latest.db" ssh-ed25519 AAAA... standby' \
  > /var/lib/blindvault-sync/.ssh/authorized_keys      # root-owned: the account cannot change it
systemctl daemon-reload && systemctl enable --now blindvault-snapshot.timer
```

**Standby**

```sh
ssh-keygen -t ed25519 -N "" -f /etc/blindvault/sync.key                  # the .pub goes to the primary
ssh-keyscan -t ed25519 PRIMARY > /etc/blindvault/sync.known_hosts        # compare it on the primary's console
echo 'PRIMARY=blindvault-sync@PRIMARY' > /etc/blindvault/standby.env
install -m 0755 bv-import bv-snapshot bv-standby-sync /usr/local/bin/
install -m 0644 blindvault-standby-sync.service blindvault-standby-sync.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now blindvault-standby-sync.timer
```

**A primary without a hardware clock** (Raspberry Pi): enable `systemd-time-wait-sync` with a limit, so that a cut internet
connection cannot keep the server down (`TimeoutStartSec=90` in a drop-in).

## When the primary is down

1. **Reading needs nothing.** Agents log `primary server failed; using a standby`. Check on the standby:
   `systemctl status blindvault-server` and `journalctl -u blindvault-standby-sync` for the time of the last copy.
2. **Publishing or revoking** during the outage: set `server_url` in `admin.toml` to the standby. Use only one server at a time:
   the same version number published on both gives two different envelopes.
3. **Before the old primary goes back on the network**, if you did step 2, bring the changes over. With `bv-server` stopped on the
   primary, copy a snapshot of the standby to it and import it:

   ```sh
   bv-snapshot /var/lib/blindvault/blindvault.db /root/standby.db               # on the standby, as root
   install -m 0640 -g blindvault standby.db /run/import.db                       # on the primary
   runuser -u blindvault -- bv-import /run/import.db /var/lib/blindvault/blindvault.db
   systemctl start blindvault-server
   ```

4. Set `server_url` in `admin.toml` back.

**Rebuilding a dead primary:** install it as above with a new TLS certificate, stop `bv-server`, put the newest file from
`/var/backups/blindvault` in place as `/var/lib/blindvault/blindvault.db` (owner `blindvault`, mode 0600), then do step 3.
Update the standby's `sync.known_hosts`.

**Both servers are lost:** install one, restore the newest snapshot, start it. Running hosts keep their files meanwhile. The keys come
from your offline vault (see "Tier-0 bootstrap" in the main README).
