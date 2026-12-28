#!/usr/bin/env sh
set -eu
script_dir=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
script="$script_dir/rotate-mtls-certificate.sh"

rejects_before_writing() {
  san="$1"
  output="$tmp/output-$2"
  if sh "$script" test-identity "$tmp/missing-ca.key" "$tmp/missing-ca.crt" "$output" "$san" >/dev/null 2>&1; then
    echo "expected SAN to be rejected: $2" >&2
    exit 1
  fi
  if [ -e "$output" ]; then
    echo "invalid SAN created output material: $2" >&2
    exit 1
  fi
}

injected=$(printf 'DNS:valid.example\nbasicConstraints=CA:TRUE')
rejects_before_writing "$injected" newline-extension
rejects_before_writing "DNS:" empty-dns
rejects_before_writing "DNS:bad..example" empty-dns-label
rejects_before_writing "IP:127.0.0.1,IP:10.0.0.1" multiple-san-values
echo "certificate SAN validation tests passed"
