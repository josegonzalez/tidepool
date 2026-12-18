#!/bin/sh
# Downloads the Tidepool agent for a server whose template installs it
# with cloud_init (§7.4.2), checks it against the control server's TLS
# CA, and only then installs and starts it.
#
# Usage: install-agent.sh <download URL> <arch> <CA file> <binary path>
set -eu

url=$1
arch=$2
ca=$3
dest=$4

fail() {
  echo "tidepool: $*" >&2
  exit 1
}

dir=$(mktemp -d "${dest%/*}/.tidepool-agent.XXXXXX")
trap 'rm -rf "$dir"' EXIT

# Transient failures are tried again: a busy control server answers 429
# with Retry-After, which --retry honours, as when many servers behind
# one address start at once. A refused protocol or a 4xx isn't.
curl --fail --silent --show-error --location --proto =https --proto-redir =https \
  --connect-timeout 30 --max-time 600 --retry 10 --retry-connrefused --retry-max-time 900 \
  --max-filesize 268435456 --dump-header "$dir/headers" --output "$dir/tidepool" "$url"

# header prints the last value of the header named $1, in lower case,
# from the answers curl saw.
header() {
  awk -F': *' -v name="$1" 'tolower($1) == name { value = $2 } END { print value }' "$dir/headers" | tr -d '\r'
}

sum=$(header tidepool-agent-sha256)
signature=$(header tidepool-agent-signature)
version=$(header tidepool-agent-version)
case $version in
  '' | *[!A-Za-z0-9.+_-]*) fail "the download names no valid agent version" ;;
esac
case $sum in
  '' | *[!0-9a-f]*) fail "the download names no valid SHA-256" ;;
esac

got=$(openssl dgst -sha256 -r "$dir/tidepool" | cut -d' ' -f1)
[ "$got" = "$sum" ] || fail "the agent's SHA-256 isn't the one the control server names"

# The message the TLS CA signs: a prefix, the architecture and the
# version, each ended by a NUL, then the binary's SHA-256.
printf 'tidepool-agent-binary-v1\000%s\000%s\000' "$arch" "$version" >"$dir/message"
openssl dgst -sha256 -binary "$dir/tidepool" >>"$dir/message"
printf '%s' "$signature" | openssl base64 -d -A >"$dir/signature"
# The CA file is a bundle: during a rotation it holds the old and the
# new root (§8.7.4), and either may have signed the binary.
awk -v dir="$dir" '
  /-----BEGIN CERTIFICATE-----/ { n++; out = dir "/ca." n ".pem" }
  out != "" { print > out }
  /-----END CERTIFICATE-----/ { close(out); out = "" }
' "$ca"
verified=
for cert in "$dir"/ca.*.pem; do
  [ -f "$cert" ] || continue
  openssl x509 -in "$cert" -pubkey -noout >"$dir/ca.pub" || continue
  if openssl dgst -sha256 -verify "$dir/ca.pub" -signature "$dir/signature" "$dir/message" >/dev/null 2>&1; then
    verified=1
    break
  fi
done
[ -n "$verified" ] || fail "the agent's signature isn't the control server's TLS CA's"

chmod 0755 "$dir/tidepool"
mv -f "$dir/tidepool" "$dest"
systemctl daemon-reload
systemctl enable --now tidepool-agent.service
