# standby_sync

Runs on a standby, after the role `server`: fetches the primary's copy every 5 minutes, imports it and keeps one a day in `/var/backups/blindvault`.

```yaml
- hosts: vault2
  become: true
  roles:
    - role: realsystem.blindvault.standby_sync
      vars:
        blindvault_sync_primary: blindvault-sync@192.0.2.11
        blindvault_sync_known_hosts: ["192.0.2.11 ssh-ed25519 AAAA..."] # compare it on the primary's console
```

plus the shared options, as for [`server`](../server). All options: [`meta/argument_specs.yml`](meta/argument_specs.yml).

**Before the first run**: `ssh-keygen -t ed25519 -N "" -f /etc/blindvault/sync.key` on the standby. The role does not make keys.

**The check**: the timer is active; the last copy is younger than `blindvault_sync_max_age_minutes`; this standby holds every envelope (byte by byte)
and every revocation of that copy. It says "envelopes missing or different" also if the same version was published on both servers.
How fresh the copy was on the primary is checked there, by `snapshot`.

**First installation**: the standby goes before the primary, which does not exist yet. The role then only says so; the timer goes on trying. Run
`tasks_from: verify` when the primary is up.

`blindvault_remove_interim_firewall: true` removes `/usr/local/sbin/blindvault-firewall` and the drop-in that starts it (copies stay in
`/var/backups`). Set it only once another role or tool owns the firewall of this host and covers port 8443.
