#!/usr/bin/env bash
# Minimal PKI for development and small homelabs, using only openssl.
#
#   dev-pki.sh ca     <dir>                           create <dir>/ca.pem + ca.key
#   dev-pki.sh server <dir> <name> <SAN,SAN,...>      e.g. "DNS:vault.lan,IP:192.168.1.10"
#   dev-pki.sh client <dir> <name> <CN> [serial-hex]  CN must be the host id (64 hex) for hosts
#
# Output: <dir>/<name>.pem and <dir>/<name>.key (0600). Prints the certificate's serial and
# SHA-256 fingerprint, the two values blindvault pins/revokes by.
#
# For anything beyond a lab: keep ca.key offline (KeePassXC break-glass, see README) or use a
# real CA such as step-ca. Certificates here are valid for one year.
set -euo pipefail
umask 077

die() { echo "error: $*" >&2; exit 1; }
cmd=${1:-}; dir=${2:-}
[ -n "$cmd" ] && [ -n "$dir" ] || die "usage: $0 {ca|server|client} <dir> ..."
mkdir -p "$dir"

show() {
  local serial fp
  serial=$(openssl x509 -in "$1" -noout -serial | cut -d= -f2 | tr 'A-F' 'a-f' | sed 's/^0*//')
  fp=$(openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
  echo "wrote $1  serial=$serial  sha256=$fp"
}

issue() { # name subject extensions serial
  local name=$1 subj=$2 ext=$3 serial=$4
  openssl ecparam -name prime256v1 -genkey -noout -out "$dir/$name.key.tmp"
  openssl pkcs8 -topk8 -nocrypt -in "$dir/$name.key.tmp" -out "$dir/$name.key"
  rm -f "$dir/$name.key.tmp"
  openssl req -new -key "$dir/$name.key" -subj "$subj" -out "$dir/$name.csr"
  openssl x509 -req -in "$dir/$name.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" \
    -set_serial "0x$serial" -days 365 -sha256 -extfile <(printf '%s\n' "$ext") -out "$dir/$name.pem" 2>/dev/null
  rm -f "$dir/$name.csr"
  chmod 600 "$dir/$name.key"; chmod 644 "$dir/$name.pem"
  show "$dir/$name.pem"
}

case "$cmd" in
  ca)
    [ ! -e "$dir/ca.key" ] || die "$dir/ca.key already exists"
    openssl ecparam -name prime256v1 -genkey -noout -out "$dir/ca.key.tmp"
    openssl pkcs8 -topk8 -nocrypt -in "$dir/ca.key.tmp" -out "$dir/ca.key"; rm -f "$dir/ca.key.tmp"
    openssl req -x509 -new -key "$dir/ca.key" -sha256 -days 1825 -subj "/CN=blindvault-ca" \
      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$dir/ca.pem"
    chmod 600 "$dir/ca.key"; chmod 644 "$dir/ca.pem"
    echo "wrote $dir/ca.pem and $dir/ca.key (keep ca.key offline)"
    ;;
  server)
    name=${3:?name}; sans=${4:?SAN list}
    issue "$name" "/CN=$name" $'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName='"$sans" "$(openssl rand -hex 8)"
    ;;
  client)
    name=${3:?name}; cn=${4:?CN}; serial=${5:-$(openssl rand -hex 8)}
    issue "$name" "/CN=$cn" $'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth' "$serial"
    ;;
  *) die "unknown command $cmd" ;;
esac
