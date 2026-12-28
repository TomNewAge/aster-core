#!/usr/bin/env sh
set -eu
umask 077
if [ "$#" -ne 5 ]; then
  echo "usage: $0 <identity-id> <ca.key> <ca.crt> <output-directory> <dns-or-ip-san>" >&2; exit 2
fi
id="$1"; ca_key="$2"; ca_crt="$3"; out="$4"; san="$5"
case "$id" in *[!A-Za-z0-9._-]*|'') echo "invalid identity id" >&2; exit 2;; esac
mkdir -p "$out"
key="$out/$id-$(date -u +%Y%m%dT%H%M%SZ).key"
csr="$out/$id.csr"
crt="${key%.key}.crt"
ext="$out/$id.ext"
openssl req -new -newkey rsa:3072 -nodes -keyout "$key" -out "$csr" -subj "/CN=$id"
printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=digitalSignature,keyEncipherment\n' "$san" > "$ext"
openssl x509 -req -in "$csr" -CA "$ca_crt" -CAkey "$ca_key" -CAcreateserial -out "$crt" -days 90 -sha256 -extfile "$ext"
chmod 600 "$key"
openssl x509 -in "$crt" -noout -fingerprint -sha256
rm -f "$csr" "$ext"
echo "New certificate generated. Add its fingerprint to the receiver allowlist, deploy it, verify both directions, then remove the old fingerprint/certificate."
