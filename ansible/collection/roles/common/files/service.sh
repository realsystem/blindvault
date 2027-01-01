#!/bin/sh
# Read-only: active? enabled? which file runs? where does the link point? started when (seconds)?      service.sh UNIT LINK
set -u
systemctl is-active "$1"
systemctl is-enabled "$1"
readlink "/proc/$(systemctl show -P MainPID "$1")/exe"
readlink "$2"
systemctl show --timestamp=unix -P ExecMainStartTimestamp "$1" | tr -d @
