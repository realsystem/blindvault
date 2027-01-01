# A machine with systemd for run.sh. Nothing of blindvault is in it.
ARG BASE=debian:13
FROM ${BASE}
RUN apt-get update && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus openssh-server sudo python3 python3-apt ca-certificates openssl sqlite3 git iproute2 nftables \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
 && useradd -m -s /bin/bash deploy && echo 'deploy:made-up-password' | chpasswd && adduser deploy sudo \
 && systemctl enable ssh.service && rm -f /etc/machine-id && touch /etc/machine-id
CMD ["/lib/systemd/systemd"]
