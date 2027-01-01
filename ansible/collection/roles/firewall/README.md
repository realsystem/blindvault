# firewall

For a host that runs only blindvault and has **no other firewall**: an nftables table `inet blindvault` that decides who may reach port 8443.
It does not touch other ports or tables. Do not use it next to ufw, firewalld or a role that owns the firewall.

```yaml
- hosts: vault
  become: true
  roles:
    - role: realsystem.blindvault.firewall
      vars:
        blindvault_firewall_allow: # an empty list closes the port for everybody
          - {address: 192.0.2.13, port: 8443, proto: tcp, service: blindvault}
```

All options: [`meta/argument_specs.yml`](meta/argument_specs.yml).

- The rules are in `/etc/blindvault/firewall.nft` and are replaced in one step. `blindvault-firewall.service` loads them at boot and again when
  `nftables.service` restarts. Only `systemctl stop nftables` (its `flush ruleset`) removes them; the check notices.
- IPv6 clients cannot reach the port.
- **Taking over** from an `/etc/nftables.conf` with a table `inet blindvault`: the new rules replace the old table first, then the file is
  saved as `/etc/nftables.conf.before-blindvault-<time>` and emptied. If the file holds other tables too, the role stops.
- `blindvault_remove_interim_firewall: true` also removes the stop-gap script `/usr/local/sbin/blindvault-firewall` and its drop-in.
