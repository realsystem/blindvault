# realsystem.blindvault

Ansible roles that do what the blindvault README describes by hand: install, upgrade and check servers, a standby and the host agents.

| Role | For | Does |
|---|---|---|
| [`server`](roles/server) | every server | `bv-server`, `server.toml`, the unit |
| [`snapshot`](roles/snapshot) | the primary | a copy of the database every 5 minutes, and the one command a standby may run |
| [`standby_sync`](roles/standby_sync) | a standby | fetches and imports that copy |
| [`agent`](roles/agent) | every host that needs secrets | `bv-agent`, `agent.toml`, the unit |
| [`firewall`](roles/firewall) | a host with **no other** firewall | who may reach port 8443 |

`common` holds shared parts; do not use it directly.

## Use

```sh
ansible-galaxy collection install 'git+https://github.com/realsystem/blindvault.git#/ansible/collection/,<commit>'
```

A complete example for a primary, a standby and an agent: [`ansible/examples`](https://github.com/realsystem/blindvault/tree/main/ansible/examples).
Each role has three entry points: `main` (deploy), `tasks_from: validate` and `tasks_from: verify` (both change nothing).
Deploy the standby first and one machine at a time (`serial: 1`, `any_errors_fatal: true`), so that a bad release never reaches the primary.

## What the roles never do

- **Keys.** They never make, replace, move or print a key. They check that the files of the host exist, belong to the right account, fit
  together, come from the CA and are valid for 30 more days, and otherwise stop and print the commands for the enrolment. One exception
  on request: `blindvault_server_*_src` installs a server's *own* certificate and key once, if the host has neither.
- **Database.** Only the project's `bv-snapshot` and `bv-import` touch it. Before another `bv-server` starts, a copy goes to
  `/var/backups/blindvault-upgrade`.
- **Building.** Binaries come from an archive with a mandatory SHA-256.

## Where the binaries come from

`blindvault_version` is a commit. The scripts and units come from a clone of that commit on the host, the binaries from an archive that must
have been built from the same commit:

- a release: `blindvault_binary_url` and the line of `SHA256SUMS`. Check it once with `gh attestation verify FILE --repo realsystem/blindvault`;
- or a file on the controller: `blindvault_binary_archive`. The CI run of every commit on `main` keeps one
  (`blindvault-<arch>.tar.gz` in the artifact), and `scripts/package.sh` makes one from your own build.

Each release has its own directory, `/opt/blindvault/<commit>`; `/usr/local/bin/bv-*` are links into it, replaced in one step. If the checks fail after
the switch, the old binary, settings and unit come back and the run fails. Old directories stay; remove those no link points to when you like.

## Good to know

- A service restarts only if it is older than its binary, settings, unit, key or certificates. So a certificate you renewed by hand is taken
  into use by the next run.
- `/var/lib/realsystem/blindvault-<role>.json` records the version and a hash of the settings after a successful check. Nothing depends on it.
- Each `verify` of an agent adds one or two rows to the servers' audit log (a request for an id that does not exist).
- Tested: Debian 13 and Ubuntu 26.04 on x86-64 (`ansible/tests/run.sh`), and Debian 13 on two virtual machines with a power-off and reboots.
