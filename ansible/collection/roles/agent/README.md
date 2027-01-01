# agent

Installs, upgrades and checks `bv-agent`, which writes this host's secrets to `/run/secrets`.

```yaml
- hosts: web
  become: true
  roles:
    - role: realsystem.blindvault.agent
      vars:
        blindvault_agent_server_url: https://192.0.2.11:8443
        blindvault_agent_fallback_urls: ["https://192.0.2.12:8443"]
        blindvault_agent_host_id: "<printed by bv-admin host-keygen>"
        blindvault_admin_pubkeys: ["<printed by bv-admin init-admin>"]
        blindvault_agent_secrets: {"<printed by bv-admin secret-id>": db-password}
```

plus the shared options, as for [`server`](../server). All options: [`meta/argument_specs.yml`](meta/argument_specs.yml).

**Before the first run** the host needs `/etc/blindvault/ca.pem`, `host.pem`, `host.tls.key` and `host.key`, and its secrets must be published.
Without the files the role stops and prints the commands. It stops before any change if no server accepts the host.

**The check**: the service is active, enabled and runs the wanted file; *every* server accepts the host's certificate and refuses a caller without one;
every secret was rendered since the agent started, with the right owner and mode. The role never reads a secret.

Services that need a secret join the group `blindvault-secrets`. A secret you take out of the settings stays in `/run/secrets` until the next
reboot; the check names such files.
