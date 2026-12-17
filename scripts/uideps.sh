#!/usr/bin/env bash
# Vendors the UI's frontend dependencies (HTMX and its SSE and WebSocket
# extensions, Alpine.js's CSP build, xterm.js and its fit add-on,
# asciinema-player and the IBM Plex Mono fonts) into
# internal/ui/static/vendor/, which is committed and embedded in the binary.
#
# Usage: scripts/uideps.sh           vendor the pinned files
#        scripts/uideps.sh --check   fail unless the committed files match
#
# The versions come from internal/ui/package.json (exact pins), cross-checked
# against internal/ui/package-lock.json, so Dependabot can bump them like any
# npm dependency. Nothing is installed from npm: each package's tarball is
# downloaded from the lockfile's `resolved` URL, checked against its sha512
# `integrity`, and only the files the UI serves are extracted. VERSIONS
# lists the packages and SHA256SUMS the files, which a Go test checks
# against the embedded copies.
#
# --check vendors into a temporary directory and compares it with the
# committed one, so it fails when a file was edited by hand or a pin changed
# without vendoring again.
#
# Verified tarballs are kept in a cache (default .vendor-cache/ at the repo
# root, or TIDEPOOL_VENDOR_CACHE). A cached tarball that still matches the
# lockfile is used without the network. Downloads retry
# TIDEPOOL_VENDOR_RETRIES times (default 5).
#
# Requires: bash, curl, jq, openssl, tar.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UI="$ROOT/internal/ui"
VENDOR="$UI/static/vendor"
PKG="$UI/package.json"
LOCK="$UI/package-lock.json"
CACHE="${TIDEPOOL_VENDOR_CACHE:-$ROOT/.vendor-cache}"
RETRIES="${TIDEPOOL_VENDOR_RETRIES:-5}"

check=0
case "${1:-}" in
  "") ;;
  --check) check=1 ;;
  *)
    echo "usage: $0 [--check]" >&2
    exit 2
    ;;
esac

for bin in curl jq openssl tar; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "$0: $bin is required" >&2
    exit 2
  fi
done

for f in "$PKG" "$LOCK"; do
  if [[ ! -f "$f" ]]; then
    echo "$0: missing $f (run: npm install --package-lock-only --ignore-scripts --prefix internal/ui)" >&2
    exit 2
  fi
done

if [[ ! "$RETRIES" =~ ^[0-9]+$ ]]; then
  echo "$0: TIDEPOOL_VENDOR_RETRIES must be a whole number, got \"$RETRIES\"" >&2
  exit 2
fi

# Prints "<name> <version> <resolved> <integrity>" for every dependency in
# package.json, after checking that package.json pins an exact version, that
# the lockfile's root and resolved versions agree with it, that the tarball
# comes from https://registry.npmjs.org/ and that its integrity is sha512.
resolve_versions() {
  jq -r -n --slurpfile pkg "$PKG" --slurpfile lock "$LOCK" '
    def fail($m): ($m + "\n") | halt_error(1);
      $pkg[0]  as $p
    | $lock[0] as $l
    | ( if (($l.lockfileVersion // 0) | tonumber) < 2
        then fail("package-lock.json has lockfileVersion \($l.lockfileVersion // "none"); regenerate it with npm 7 or newer")
        else empty end ),
      ( ($p.dependencies // {}) | keys[] as $n
      | ($p.dependencies[$n])               as $pin
      | ($l.packages[""].dependencies[$n])  as $rootpin
      | ($l.packages["node_modules/" + $n]) as $entry
      | ($entry.version)                    as $ver
      | if ($pin | test("^[0-9]+\\.[0-9]+\\.[0-9]+([-+][0-9A-Za-z.+-]+)?$") | not)
          then fail("\($n): package.json must pin an exact version, got \"\($pin)\"")
        elif $ver == null
          then fail("\($n) is missing from package-lock.json; run: npm install --package-lock-only --ignore-scripts --prefix internal/ui")
        elif $rootpin != $pin or $ver != $pin
          then fail("\($n): package.json pins \($pin) but the lockfile has \($rootpin) and resolved \($ver); run: npm install --package-lock-only --ignore-scripts --prefix internal/ui")
        elif (($entry.resolved // "") | test("^https://registry\\.npmjs\\.org/[^[:space:]]+\\.tgz$") | not)
          then fail("\($n): the lockfile tarball URL is not on https://registry.npmjs.org/ (resolved: \($entry.resolved // "none"))")
        elif (($entry.integrity // "") | test("^sha512-[A-Za-z0-9+/]+=*$") | not)
          then fail("\($n): the lockfile has no sha512 integrity (integrity: \($entry.integrity // "none"))")
        else "\($n) \($ver) \($entry.resolved) \($entry.integrity)"
        end )
  '
}

integrity_of() {
  printf 'sha512-%s' "$(openssl dgst -sha512 -binary "$1" | openssl base64 -A)"
}

sha256_of() {
  openssl dgst -sha256 -r "$1" | cut -d' ' -f1
}

# Puts the verified tarball for a package in the cache and prints its path.
tarball() {
  local name="$1" version="$2" url="$3" integrity="$4"
  local tgz="$CACHE/${name//\//+}@${version}.tgz"

  if [[ -f "$tgz" ]]; then
    if [[ "$(integrity_of "$tgz")" == "$integrity" ]]; then
      echo "cached $name@$version" >&2
      printf '%s\n' "$tgz"
      return
    fi
    echo "$0: cached $tgz does not match the lockfile integrity; downloading it again" >&2
    rm -f "$tgz"
  fi

  echo "downloading $url" >&2
  rm -f "$tgz.download"
  if ! curl --fail --silent --show-error --location \
      --proto '=https' --proto-redir '=https' \
      --connect-timeout 10 --max-time 60 \
      --retry "$RETRIES" --retry-all-errors --retry-max-time 180 \
      --output "$tgz.download" "$url"; then
    rm -f "$tgz.download"
    echo "$0: could not download $url and no cached copy of $name@$version is in $CACHE" >&2
    exit 1
  fi
  local got
  got="$(integrity_of "$tgz.download")"
  if [[ "$got" != "$integrity" ]]; then
    rm -f "$tgz.download"
    echo "$0: $url does not match the lockfile integrity (want $integrity, got $got)" >&2
    exit 1
  fi
  mv "$tgz.download" "$tgz"
  printf '%s\n' "$tgz"
}

# Extracts package/<path> from a tarball to $DEST/<out>.
extract() {
  local tgz="$1" path="$2" out="$3"
  if ! tar -xzOf "$tgz" "package/$path" >"$DEST/$out.download" || [[ ! -s "$DEST/$out.download" ]]; then
    echo "$0: package/$path is missing or empty in $tgz" >&2
    exit 1
  fi
  mv "$DEST/$out.download" "$DEST/$out"
  produced+=("$out")
}

# A plain assignment, so a jq failure aborts under set -e.
resolved="$(resolve_versions)"

mkdir -p "$CACHE"
if [[ "$check" == 1 ]]; then
  DEST="$(mktemp -d)"
  trap 'rm -rf "$DEST"; rm -f "$CACHE"/*.download' EXIT
else
  DEST="$VENDOR"
  mkdir -p "$DEST"
  trap 'rm -f "$DEST"/*.download "$CACHE"/*.download' EXIT
fi

produced=()
versions=""
while read -r name version url integrity; do
  tgz="$(tarball "$name" "$version" "$url" "$integrity")"
  case "$name" in
    htmx.org)
      extract "$tgz" dist/htmx.min.js htmx.min.js
      extract "$tgz" LICENSE htmx-LICENSE.txt
      ;;
    htmx-ext-sse)
      extract "$tgz" dist/sse.min.js htmx-ext-sse.min.js
      ;;
    htmx-ext-ws)
      extract "$tgz" dist/ws.min.js htmx-ext-ws.min.js
      ;;
    @alpinejs/csp)
      # The CSP build evaluates expressions without eval or Function, so
      # the Content-Security-Policy needs no 'unsafe-eval'. It is MIT
      # licensed and ships no LICENSE file.
      extract "$tgz" dist/cdn.min.js alpine-csp.min.js
      ;;
    @xterm/xterm)
      extract "$tgz" lib/xterm.js xterm.js
      extract "$tgz" css/xterm.css xterm.css
      extract "$tgz" LICENSE xterm-LICENSE.txt
      ;;
    @xterm/addon-fit)
      extract "$tgz" lib/addon-fit.js xterm-addon-fit.js
      ;;
    asciinema-player)
      extract "$tgz" dist/bundle/asciinema-player.min.js asciinema-player.min.js
      extract "$tgz" dist/bundle/asciinema-player.css asciinema-player.css
      extract "$tgz" LICENSE asciinema-player-LICENSE.txt
      ;;
    @fontsource/ibm-plex-mono)
      # The Latin subset in the three weights the stylesheet declares, and
      # the SIL Open Font License that travels with them.
      for weight in 400 500 600; do
        extract "$tgz" "files/ibm-plex-mono-latin-${weight}-normal.woff2" "ibm-plex-mono-latin-${weight}-normal.woff2"
      done
      extract "$tgz" LICENSE ibm-plex-mono-OFL.txt
      ;;
    *)
      echo "$0: no file mapping for $name; add one to $0" >&2
      exit 1
      ;;
  esac
  versions+="$name $version"$'\n'
done <<<"$resolved"

printf '%s' "$versions" >"$DEST/VERSIONS"
sums=""
while IFS= read -r f; do
  sums+="$(sha256_of "$DEST/$f")  $f"$'\n'
done < <(printf '%s\n' "${produced[@]}" | LC_ALL=C sort)
printf '%s' "$sums" >"$DEST/SHA256SUMS"
produced+=(VERSIONS SHA256SUMS)

if [[ "$check" == 0 ]]; then
  # Remove files no pin produces any more.
  for f in "$DEST"/*; do
    base="$(basename "$f")"
    keep=0
    for p in "${produced[@]}"; do
      [[ "$p" == "$base" ]] && keep=1
    done
    if [[ "$keep" == 0 ]]; then
      echo "removing stale $base"
      rm -f "$f"
    fi
  done
  echo "vendored ${#produced[@]} files into ${DEST#"$ROOT"/}"
  exit 0
fi

status=0
for f in "${produced[@]}"; do
  if [[ ! -f "$VENDOR/$f" ]]; then
    echo "missing: internal/ui/static/vendor/$f" >&2
    status=1
  elif ! cmp -s "$DEST/$f" "$VENDOR/$f"; then
    echo "differs from the pinned version: internal/ui/static/vendor/$f" >&2
    status=1
  fi
done
for f in "$VENDOR"/*; do
  [[ -e "$f" ]] || continue
  base="$(basename "$f")"
  if [[ ! -e "$DEST/$base" ]]; then
    echo "not produced by any pin: internal/ui/static/vendor/$base" >&2
    status=1
  fi
done
if [[ "$status" != 0 ]]; then
  echo "$0: the vendored files do not match internal/ui/package-lock.json; run scripts/uideps.sh and commit the result" >&2
  exit 1
fi
echo "the vendored files match the pins"
