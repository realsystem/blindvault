#!/bin/sh
# Read-only: is the loaded table exactly what FILE describes? FILE is loaded in an empty network namespace and the two listings compared.
#   compare.sh FILE
set -eu
# shellcheck disable=SC2016 # $1 is for the inner shell
want=$(unshare -n sh -c 'nft -f "$1" && nft list table inet blindvault' sh "$1")
have=$(nft list table inet blindvault 2>/dev/null) || { echo "the table inet blindvault is not loaded"; exit 1; }
[ "$want" = "$have" ] || { echo "the loaded table differs from $1"; exit 1; }
