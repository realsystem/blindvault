#!/usr/bin/env bash
# Packs the static binaries of one architecture into the archive that the Ansible roles install.
#
#   package.sh <dir with bv-server bv-agent bv-admin> <x86_64|aarch64> <commit> <out dir>
#
# Writes <out dir>/blindvault-<arch>.tar.gz, the same bytes for the same input, and prints its SHA-256.
set -euo pipefail

[ $# -eq 4 ] || { sed -n '4p' "$0" >&2; exit 2; }
bins=$1 arch=$2 commit=$3 out=$4
[[ $arch =~ ^(x86_64|aarch64)$ ]] || { echo "unknown architecture $arch" >&2; exit 2; }
[[ $commit =~ ^[0-9a-f]{40}$ ]] || { echo "the commit must be a full 40-digit id" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
top=$tmp/blindvault-$arch
mkdir -p "$top" "$out"
install -m 0755 "$bins"/bv-server "$bins"/bv-agent "$bins"/bv-admin "$top/"
install -m 0644 "$root/LICENSE" "$top/"
echo "$commit" > "$top/COMMIT"
(cd "$top" && sha256sum bv-server bv-agent bv-admin > SHA256SUMS)
chmod 0644 "$top/COMMIT" "$top/SHA256SUMS"
tar -C "$tmp" --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - "blindvault-$arch" | gzip -n -9 > "$out/blindvault-$arch.tar.gz"
(cd "$out" && sha256sum "blindvault-$arch.tar.gz")
