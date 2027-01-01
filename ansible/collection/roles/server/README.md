# server

Installs, upgrades and checks `bv-server`.

```yaml
- hosts: vault
  become: true
  roles:
    - role: realsystem.blindvault.server
      vars:
        blindvault_version: "<commit>"
        blindvault_binary_url: {aarch64: "https://github.com/realsystem/blindvault/releases/download/v0.1.0/blindvault-aarch64.tar.gz"}
        blindvault_binary_sha256: {aarch64: "<from SHA256SUMS>"}
        blindvault_admin_pubkeys: ["<printed by bv-admin init-admin>"]
        blindvault_admin_cert_fingerprints: ["<SHA-256 of the admin certificate>"]
        blindvault_wait_for_clock: true # a Raspberry Pi has no battery clock
```

All options: [`meta/argument_specs.yml`](meta/argument_specs.yml).

**Before the first run** the host needs `/etc/blindvault/ca.pem`, `server.pem` and `server.key` (owner `blindvault`, mode 0600). Without them the
role stops and prints the commands.

**The check** (`tasks_from: verify`): the service is active, enabled and runs the wanted file; it answers with TLS 1.3 and a certificate from the
CA; it refuses a caller without a client certificate; the certificate in use is the one in the file. The role `agent` checks the other half, a
caller *with* a certificate.

**An upgrade** copies the database first, then switches. If the new version fails the check, the old one comes back; the database is not
rolled back, and the message names the copy.

The firewall is not part of this role: let only your hosts reach the port.

**ARM64.** The binaries for ARM64 are built and tested on an ARM64 machine in CI. The roles themselves were tested on x86-64 only.
