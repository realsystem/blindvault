#!/bin/sh
# Read-only: does the running server show the certificate that is in the file?      served-cert.sh HOST:PORT CERT
set -u
served=$(timeout 15 openssl s_client -connect "$1" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null)
[ -n "$served" ] || { echo "the server showed no certificate"; exit 1; }
[ "$served" = "$(openssl x509 -in "$2" -noout -fingerprint -sha256)" ] || { echo "the server still uses another certificate than $2"; exit 1; }
