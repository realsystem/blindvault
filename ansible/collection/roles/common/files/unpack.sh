#!/bin/sh
# Unpacks archive.tar.gz in the present directory after checking it.      unpack.sh SHA256 COMMIT
set -eu
echo "$1  archive.tar.gz" | sha256sum -c --quiet
# The admin tool has no business on a server.
tar -xzf archive.tar.gz --strip-components=1 --no-same-owner --exclude='*/bv-admin'
grep -v ' bv-admin$' SHA256SUMS >.sums
sha256sum -c --quiet .sums
[ "$(cat COMMIT)" = "$2" ] || { echo "the archive was built from $(cat COMMIT), not from $2" >&2; exit 1; }
./bv-server --version
./bv-agent --version
rm archive.tar.gz .sums
echo "$1" >ARCHIVE_SHA256
