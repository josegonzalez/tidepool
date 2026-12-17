#!/usr/bin/env bats
# Tests for scripts/uideps.sh against a copy of the script with a one-package
# package.json and lockfile in a temp directory, and a fake tarball. A curl
# shim first on PATH logs each call and either fails like an unreachable
# host or serves the file named by SHIM_SERVE, so no test uses the network.

bats_require_minimum_version 1.5.0

setup() {
  repo="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$repo/scripts" "$repo/internal/ui/static/vendor"
  cp "$BATS_TEST_DIRNAME/../../scripts/uideps.sh" "$repo/scripts/uideps.sh"

  pkgdir="$BATS_TEST_TMPDIR/pkg"
  mkdir -p "$pkgdir/package/dist"
  printf 'console.log("htmx");\n' >"$pkgdir/package/dist/htmx.min.js"
  printf 'Zero-Clause BSD\n' >"$pkgdir/package/LICENSE"
  tgz="$BATS_TEST_TMPDIR/htmx.org-9.9.9.tgz"
  tar -czf "$tgz" -C "$pkgdir" package
  integrity="sha512-$(openssl dgst -sha512 -binary "$tgz" | openssl base64 -A)"

  write_package htmx.org 9.9.9
  write_lock htmx.org 9.9.9 "https://registry.npmjs.org/htmx.org/-/htmx.org-9.9.9.tgz" "$integrity"

  mkdir -p "$BATS_TEST_TMPDIR/bin"
  cat >"$BATS_TEST_TMPDIR/bin/curl" <<'SHIM'
#!/usr/bin/env bash
echo "curl $*" >>"$SHIM_LOG"
if [[ -z "${SHIM_SERVE:-}" ]]; then
  echo "curl: (7) Failed to connect: blocked by uideps.bats" >&2
  exit 7
fi
out=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "--output" ]]; then
    out="$2"
    shift
  fi
  shift
done
cp "$SHIM_SERVE" "$out"
SHIM
  chmod +x "$BATS_TEST_TMPDIR/bin/curl"
  export SHIM_LOG="$BATS_TEST_TMPDIR/curl.log"
  : >"$SHIM_LOG"

  cache="$BATS_TEST_TMPDIR/cache"
  mkdir -p "$cache"
}

# write_package <name> <pin>
write_package() {
  printf '{"name":"t","private":true,"dependencies":{"%s":"%s"}}\n' "$1" "$2" >"$repo/internal/ui/package.json"
}

# write_lock <name> <version> <resolved> <integrity>
write_lock() {
  jq -n --arg n "$1" --arg v "$2" --arg r "$3" --arg i "$4" '{
    name: "t", lockfileVersion: 3,
    packages: {
      "": {name: "t", dependencies: {($n): $v}},
      ("node_modules/" + $n): {version: $v, resolved: $r, integrity: $i}
    }
  }' >"$repo/internal/ui/package-lock.json"
}

warm_cache() {
  cp "$tgz" "$cache/htmx.org@9.9.9.tgz"
}

uideps() {
  PATH="$BATS_TEST_TMPDIR/bin:$PATH" TIDEPOOL_VENDOR_CACHE="$cache" TIDEPOOL_VENDOR_RETRIES=0 \
    run --separate-stderr bash "$repo/scripts/uideps.sh" "$@"
}

vendor="internal/ui/static/vendor"

@test "a warm cache vendors the files without the network" {
  warm_cache
  uideps
  [ "$status" -eq 0 ]
  [ ! -s "$SHIM_LOG" ]
  [ "$(cat "$repo/$vendor/htmx.min.js")" = 'console.log("htmx");' ]
  [ "$(cat "$repo/$vendor/htmx-LICENSE.txt")" = 'Zero-Clause BSD' ]
  [ "$(cat "$repo/$vendor/VERSIONS")" = 'htmx.org 9.9.9' ]
  want="$(openssl dgst -sha256 -r "$repo/$vendor/htmx.min.js" | cut -d' ' -f1)"
  grep -qx "$want  htmx.min.js" "$repo/$vendor/SHA256SUMS"
  grep -q '  htmx-LICENSE.txt$' "$repo/$vendor/SHA256SUMS"
}

@test "an empty cache downloads and caches the verified tarball" {
  SHIM_SERVE="$tgz" uideps
  [ "$status" -eq 0 ]
  grep -q 'https://registry.npmjs.org/htmx.org/-/htmx.org-9.9.9.tgz' "$SHIM_LOG"
  [ -f "$cache/htmx.org@9.9.9.tgz" ]
  [ -f "$repo/$vendor/htmx.min.js" ]
}

@test "a download that does not match the lockfile is rejected" {
  printf 'not the tarball' >"$BATS_TEST_TMPDIR/bad.tgz"
  SHIM_SERVE="$BATS_TEST_TMPDIR/bad.tgz" uideps
  [ "$status" -eq 1 ]
  [[ "$stderr" == *"does not match the lockfile integrity"* ]]
  [ -z "$(ls "$cache")" ]
  [ ! -e "$repo/$vendor/htmx.min.js" ]
}

@test "a corrupted cached tarball is evicted and fetched again" {
  printf 'corrupt' >"$cache/htmx.org@9.9.9.tgz"
  uideps
  [ "$status" -eq 1 ]
  [[ "$stderr" == *"does not match the lockfile integrity; downloading it again"* ]]
  [[ "$stderr" == *"could not download"* ]]
  [ ! -e "$cache/htmx.org@9.9.9.tgz" ]
  grep -q htmx.org "$SHIM_LOG"
}

@test "--check passes when the committed files match the pins" {
  warm_cache
  uideps
  [ "$status" -eq 0 ]
  uideps --check
  [ "$status" -eq 0 ]
  [[ "$output" == *"the vendored files match the pins"* ]]
}

@test "--check fails on an edited, missing or extra file" {
  warm_cache
  uideps
  printf 'edited' >"$repo/$vendor/htmx.min.js"
  uideps --check
  [ "$status" -eq 1 ]
  [[ "$stderr" == *"differs from the pinned version: $vendor/htmx.min.js"* ]]

  rm "$repo/$vendor/htmx.min.js"
  uideps --check
  [ "$status" -eq 1 ]
  [[ "$stderr" == *"missing: $vendor/htmx.min.js"* ]]

  uideps
  printf 'x' >"$repo/$vendor/extra.js"
  uideps --check
  [ "$status" -eq 1 ]
  [[ "$stderr" == *"not produced by any pin: $vendor/extra.js"* ]]
}

@test "--check leaves the committed files alone" {
  warm_cache
  uideps --check
  [ "$status" -eq 1 ]
  [ -z "$(ls "$repo/$vendor")" ]
}

@test "vendoring removes files no pin produces" {
  warm_cache
  printf 'old' >"$repo/$vendor/stale.js"
  uideps
  [ "$status" -eq 0 ]
  [ ! -e "$repo/$vendor/stale.js" ]
}

@test "a range pin is refused" {
  write_package htmx.org '^9.9.9'
  uideps
  [ "$status" -eq 1 ]
  [[ "$stderr" == *"must pin an exact version"* ]]
}

@test "a pin the lockfile does not match is refused" {
  write_package htmx.org 9.9.8
  uideps
  [ "$status" -eq 1 ]
  [[ "$stderr" == *"package.json pins 9.9.8"* ]]
}

@test "a package missing from the lockfile is refused" {
  write_package other 1.0.0
  uideps
  [ "$status" -eq 1 ]
  [[ "$stderr" == *"other is missing from package-lock.json"* ]]
}

@test "a tarball outside the npm registry is refused" {
  write_lock htmx.org 9.9.9 "https://example.com/htmx.tgz" "$integrity"
  uideps
  [ "$status" -eq 1 ]
  [[ "$stderr" == *"not on https://registry.npmjs.org/"* ]]
}

@test "an integrity that is not sha512 is refused" {
  write_lock htmx.org 9.9.9 "https://registry.npmjs.org/htmx.org/-/htmx.org-9.9.9.tgz" "sha1-abc"
  uideps
  [ "$status" -eq 1 ]
  [[ "$stderr" == *"no sha512 integrity"* ]]
}

@test "an old lockfile is refused" {
  jq '.lockfileVersion = 1' "$repo/internal/ui/package-lock.json" >"$BATS_TEST_TMPDIR/lock"
  mv "$BATS_TEST_TMPDIR/lock" "$repo/internal/ui/package-lock.json"
  uideps
  [ "$status" -eq 1 ]
  [[ "$stderr" == *"lockfileVersion 1"* ]]
}

@test "a package without a file mapping is refused" {
  write_package left-pad 1.0.0
  write_lock left-pad 1.0.0 "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz" "$integrity"
  cp "$tgz" "$cache/left-pad@1.0.0.tgz"
  uideps
  [ "$status" -eq 1 ]
  [[ "$stderr" == *"no file mapping for left-pad"* ]]
}

@test "a mapped file missing from the tarball fails without a partial file" {
  rm "$pkgdir/package/LICENSE"
  tar -czf "$tgz" -C "$pkgdir" package
  integrity="sha512-$(openssl dgst -sha512 -binary "$tgz" | openssl base64 -A)"
  write_lock htmx.org 9.9.9 "https://registry.npmjs.org/htmx.org/-/htmx.org-9.9.9.tgz" "$integrity"
  warm_cache
  uideps
  [ "$status" -eq 1 ]
  [[ "$stderr" == *"package/LICENSE is missing or empty"* ]]
  [ -z "$(find "$repo/$vendor" -name '*.download')" ]
}

@test "missing inputs and bad arguments are usage errors" {
  uideps --bogus
  [ "$status" -eq 2 ]
  TIDEPOOL_VENDOR_RETRIES=x run --separate-stderr bash "$repo/scripts/uideps.sh"
  [ "$status" -eq 2 ]
  rm "$repo/internal/ui/package-lock.json"
  uideps
  [ "$status" -eq 2 ]
  [[ "$stderr" == *"missing"*"package-lock.json"* ]]
}
