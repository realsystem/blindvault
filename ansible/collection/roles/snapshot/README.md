# snapshot

Runs on the primary, after the role `server`: a consistent copy of the database in memory every 5 minutes, and an SSH account for the standbys
that can do nothing but read that copy.

```yaml
- hosts: vault
  become: true
  roles:
    - role: realsystem.blindvault.snapshot
      vars:
        blindvault_sync_public_keys: ["ssh-ed25519 AAAA... standby"] # /etc/blindvault/sync.key.pub of each standby
```

plus the shared options (`blindvault_version`, the binaries), as for [`server`](../server). All options: [`meta/argument_specs.yml`](meta/argument_specs.yml).

**The check**: the timer is active and enabled; the last copy is younger than `blindvault_snapshot_max_age_minutes`, whole, and readable for
the standby only. If your SSH server limits accounts (`AllowUsers`), allow `blindvault-sync`.
