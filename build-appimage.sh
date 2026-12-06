#!/bin/sh
# Builds Vault-<version>-x86_64.AppImage. Needs: mksquashfs, curl, sha256sum.
# The AppImage runtime (the small program that starts first) is the official
# one from github.com/AppImage/type2-runtime, checked against a pinned hash.
set -e
RUNTIME_URL=https://github.com/AppImage/type2-runtime/releases/download/continuous/runtime-x86_64
RUNTIME_SHA256=617aa77314d57c8b8e4fae9c3f0b35af7b30d5529cb69e98f64f92510ed98a46
[ -f runtime-x86_64 ] || cp tools/appimage/runtime-x86_64 runtime-x86_64 2>/dev/null || curl -fsSL -o runtime-x86_64 "$RUNTIME_URL"
if ! echo "$RUNTIME_SHA256  runtime-x86_64" | sha256sum -c --quiet; then
  echo "runtime-x86_64 does not match the pinned hash. If upstream released a new runtime, check it and update RUNTIME_SHA256." >&2
  exit 1
fi
V=$(grep '^version' Cargo.toml | head -1 | cut -d'"' -f2)
D=$(mktemp -d)
mkdir -p "$D/usr/bin"
cp target/x86_64-unknown-linux-gnu/release/vault "$D/usr/bin/vault"
cp assets/vault.png "$D/vault.png"; ln -s vault.png "$D/.DirIcon"
printf '[Desktop Entry]\nName=Vault\nExec=vault\nIcon=vault\nType=Application\nCategories=Utility;\n' > "$D/vault.desktop"
printf '#!/bin/sh\nHERE="$(dirname "$(readlink -f "$0")")"\nexec "$HERE/usr/bin/vault" "$@"\n' > "$D/AppRun"
chmod 755 "$D/AppRun" "$D/usr/bin/vault"
mksquashfs "$D" fs.sqfs -comp zstd -root-owned -noappend -quiet
cat runtime-x86_64 fs.sqfs > "Vault-$V-x86_64.AppImage"
chmod +x "Vault-$V-x86_64.AppImage"; rm -rf "$D" fs.sqfs
