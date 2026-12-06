#!/bin/sh
# Builds a release and writes SHA256SUMS, signed with minisign if a key is given.
#
#   scripts/release.sh                      # build + checksums
#   MINISIGN_KEY=~/.minisign/vault.key scripts/release.sh   # also sign
#
# One-time setup of your signing key (keep vault.key private and backed up,
# publish vault.pub in the repository):
#   minisign -G -p vault.pub -s ~/.minisign/vault.key
set -eu
cd "$(dirname "$0")/.."
V=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
OUT=release/$V
mkdir -p "$OUT"
cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.17
cp target/x86_64-unknown-linux-gnu/release/vault "$OUT/vault-$V-linux-x86_64"
if [ -f runtime-x86_64 ]; then
    sh build-appimage.sh && mv "Vault-$V-x86_64.AppImage" "$OUT/"
fi
cp tools/vault3_decrypt.py SPEC.md "$OUT/"
git archive --format=zip -o "$OUT/vault-$V-source.zip" HEAD 2>/dev/null || true
(cd "$OUT" && sha256sum -- * | grep -v SHA256SUMS > SHA256SUMS)
if [ -n "${MINISIGN_KEY:-}" ]; then
    minisign -Sm "$OUT/SHA256SUMS" -s "$MINISIGN_KEY" -t "Vault $V"
    echo "Signed: $OUT/SHA256SUMS.minisig"
else
    echo "Not signed (set MINISIGN_KEY to sign)."
fi
echo "Release files in $OUT"
