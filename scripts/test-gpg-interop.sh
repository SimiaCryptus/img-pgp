#!/usr/bin/env bash
set -euo pipefail

# Automated GnuPG 2.4+ interoperability test suite for img-pgp.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="$ROOT/target/debug/img-pgp"

if [[ ! -x "$CLI" ]]; then
  cargo build --offline --manifest-path "$ROOT/Cargo.toml" -p vkp-cli
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export GNUPGHOME="$TMP/gnupg"
mkdir -p "$GNUPGHOME"
chmod 700 "$GNUPGHOME"

echo "1. Generating deterministic test vectors with img-pgp..."
"$CLI" vectors --write-dir "$TMP/vec" > "$TMP/vec.json"

echo "2. Verifying .vkp bundle and cert+PNG with img-pgp..."
"$CLI" verify --bundle "$TMP/vec/vector1.vkp"
"$CLI" verify --cert "$TMP/vec/vector1.pub.asc" --image "$TMP/vec/vector1.png"

echo "3. Importing VKP public & secret keys into GnuPG..."
gpg --batch --yes --import "$TMP/vec/vector1.pub.asc"
gpg --batch --yes --pinentry-mode loopback --passphrase "" --import "$TMP/vec/vector1.sec.asc"

echo "4. Checking GnuPG key listing, photo attribute, and notations..."
gpg --batch --with-colons --list-keys
gpg --batch --list-packets "$TMP/vec/vector1.pub.asc" | grep -q "vkp-image-sha256@cognotik.com"

echo "5. Signing with img-pgp and verifying with GnuPG..."
printf "Interop test payload\n" > "$TMP/msg.txt"
"$CLI" sign --sec "$TMP/vec/vector1.sec.asc" "$TMP/msg.txt" -o "$TMP/vkp.sig.asc"
gpg --batch --verify "$TMP/vkp.sig.asc" "$TMP/msg.txt"

"$CLI" sign --sec "$TMP/vec/vector1.sec.asc" --cleartext "$TMP/msg.txt" -o "$TMP/vkp.clear.asc"
gpg --batch --verify "$TMP/vkp.clear.asc"

echo "6. Signing with GnuPG and verifying with img-pgp (Tier 1 bundle)..."
gpg --batch --yes --pinentry-mode loopback --passphrase "" --digest-algo SHA256 --armor --detach-sign -o "$TMP/gpg.sig.asc" "$TMP/msg.txt"
"$CLI" verify-sig --cert "$TMP/vec/vector1.vkp" --sig "$TMP/gpg.sig.asc" "$TMP/msg.txt"

echo "PASS: Full bidirectional GnuPG <-> img-pgp interoperability verified!"

