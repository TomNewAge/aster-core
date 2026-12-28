#!/usr/bin/env sh
set -eu
umask 077
if [ "$#" -ne 2 ]; then echo "usage: $0 <identity-id> <output-directory>" >&2; exit 2; fi
id="$1"; out="$2"
case "$id" in *[!A-Za-z0-9._-]*|'') echo "invalid identity id" >&2; exit 2;; esac
mkdir -p "$out"
if [ -e "$out/$id.ed25519.key" ] || [ -e "$out/$id.ed25519.pub.pem" ]; then
  echo "refusing to overwrite existing identity material" >&2; exit 1
fi
openssl genpkey -algorithm ED25519 -out "$out/$id.ed25519.key"
openssl pkey -in "$out/$id.ed25519.key" -pubout -out "$out/$id.ed25519.pub.pem"
chmod 600 "$out/$id.ed25519.key"
chmod 644 "$out/$id.ed25519.pub.pem"
echo "Created independent Ed25519 identity: $id"
echo "Keep private key on its owning operator/witness host; distribute only the .pub.pem file."
