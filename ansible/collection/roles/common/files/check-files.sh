#!/bin/sh
# Read-only check of the key and certificate files of one blindvault service. Prints every problem, never a key.
#   check-files.sh ROLE MIN_DAYS OWNER CA CERT KEY [BUNDLE HOST_ID]      ROLE: server | agent; OWNER "-": do not check owners
set -u
role=$1 days=$2 owner=$3 ca=$4 cert=$5 key=$6 bundle=${7:-} host_id=${8:-}
bad=0
problem() { echo "- $*"; bad=1; }
command -v openssl >/dev/null || { echo "- the program openssl is missing (apt install openssl)"; exit 1; }

private() { # a private file: owned by the service, closed to everybody else
  [ -f "$1" ] || { problem "$1 is missing"; return; }
  [ -s "$1" ] || problem "$1 is empty"
  [ "$owner" = - ] && return
  o=$(stat -L -c %U "$1") m=$(stat -L -c %a "$1")
  [ "$o" = "$owner" ] || problem "$1 belongs to $o, must belong to $owner"
  case $m in 600 | 400) ;; *) problem "$1 has mode $m, must be 0600 or 0400" ;; esac
}
public() {
  [ -f "$1" ] || { problem "$1 is missing"; return; }
  [ "$owner" = - ] && return
  case $(stat -L -c %a "$1") in *[4567]) ;; *) problem "$1 must be readable by the service (mode 0644)" ;; esac
}
public "$ca"; public "$cert"; private "$key"
[ -z "$bundle" ] || private "$bundle"
[ "$bad" = 0 ] || exit 1

for f in "$ca" "$cert"; do
  if ! openssl x509 -in "$f" -noout 2>/dev/null; then problem "$f is not a certificate"
  elif ! openssl x509 -in "$f" -noout -checkend 0 >/dev/null; then problem "$f has expired ($(openssl x509 -in "$f" -noout -enddate))"
  elif ! openssl x509 -in "$f" -noout -checkend $((days * 86400)) >/dev/null; then
    problem "$f has less than $days days left ($(openssl x509 -in "$f" -noout -enddate)); renew it"
  fi
done
[ "$bad" = 0 ] || exit 1

of_key=$(openssl pkey -in "$key" -pubout 2>/dev/null </dev/null) || problem "$key is not a readable private key"
of_cert=$(openssl x509 -in "$cert" -noout -pubkey 2>/dev/null)
[ "$of_key" = "$of_cert" ] || problem "$key does not belong to $cert"
purpose=sslclient; [ "$role" = agent ] || purpose=sslserver
why=$(openssl verify -purpose "$purpose" -CAfile "$ca" -untrusted "$cert" "$cert" 2>&1) ||
  problem "$cert is not a $role certificate from the CA in $ca: $(printf '%s' "$why" | grep -m1 '^error' || echo unknown)"
if [ -n "$host_id" ]; then
  cn=$(openssl x509 -in "$cert" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= //p')
  [ "$cn" = "$host_id" ] || problem "$cert is for host id $cn, the settings say $host_id"
fi
exit "$bad"
