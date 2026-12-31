#!/bin/sh
# One HTTPS request to a blindvault server; succeeds if the status is EXPECT and the certificate is good.
#   probe.sh CA HOST:PORT NAME PATH EXPECT [CERT KEY]      NAME: what the certificate must be valid for, or "-"
set -u
ca=$1 addr=$2 name=$3 path=$4 expect=$5 cert=${6:-} key=${7:-}
set -- -connect "$addr" -CAfile "$ca" -verify_return_error -tls1_3
case $name in
  -) ;;
  *:* | *[0-9].*[0-9]) case $name in *[g-zG-Z]*) set -- "$@" -servername "$name" -verify_hostname "$name" ;; *) set -- "$@" -verify_ip "$name" ;; esac ;;
  *) set -- "$@" -servername "$name" -verify_hostname "$name" ;;
esac
[ -z "$cert" ] || set -- "$@" -cert "$cert" -key "$key"
out=$(printf 'GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$path" "$addr" | timeout 15 openssl s_client "$@" -quiet 2>&1)
status=$(printf '%s\n' "$out" | tr -d '\r\000' | sed -n 's/^HTTP\/1\.1 \([0-9]*\).*/\1/p' | head -n 1)
[ "$status" = "$expect" ] && exit 0
if [ -n "$status" ]; then echo "$addr$path answered $status, expected $expect"
else echo "$addr$path: no answer: $(printf '%s\n' "$out" | tr -d '\000' | grep -aiE 'error|refused|alert|timed out|unknown' | head -n 2 | tr '\n' ' ')"; fi
exit 1
