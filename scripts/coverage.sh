#!/usr/bin/env bash
# Runs the unit tests with the race detector and a coverage profile, prints
# coverage per package and in total, and fails when the total is below
# COVERAGE_THRESHOLD percent (default 95.0).
#
# Only cmd/tidepool/main.go and generated files (those with the standard
# "// Code generated ... DO NOT EDIT." header) are left out of the total.
#
# Usage: scripts/coverage.sh [packages...]   (default ./...)
#
# Environment:
#   COVERAGE_THRESHOLD  minimum total coverage in percent (default 95.0)
#   COVERAGE_PROFILE    where to write the profile (default coverage.out)
#   GOMAXPROCS, or -p in GOFLAGS (also one set with go env -w)
#                       how many packages run at once at most (default half
#                       as many again as the cores)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

threshold="${COVERAGE_THRESHOLD:-95.0}"
profile="${COVERAGE_PROFILE:-coverage.out}"

if ! [[ "$threshold" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
  echo "coverage: COVERAGE_THRESHOLD must be a number, got '$threshold'" >&2
  exit 2
fi

# go test starts packages in the order they are given, and takes each once.
# Those whose tests take longest go first: one that starts late runs on
# alone at the end, and leaves most cores idle.
if [[ $# -eq 0 ]]; then
  for pkg in internal/providers/tofu internal/vms internal/gateway internal/agent internal/ui commands; do
    if [[ -d "$pkg" ]]; then set -- "$@" "./$pkg"; fi
  done
  set -- "$@" ./...
fi

raw="$(mktemp)"
templates="$(mktemp -d)"
trap 'rm -rf "$raw" "$templates"' EXIT

# The test binaries of this run share one migrated database to copy
# (internal/store/storetest) instead of each applying every migration.
export TIDEPOOL_STORETEST_TEMPLATES="$templates"

# A test binary built with the race detector waits a second before it
# exits, so that a race of a goroutine left behind still shows. Half as
# many binaries again as there are cores run at once to use that time. A
# limit the caller set, or the container's on its CPU time, wins.
parallel=()
limit="$(cut -d' ' -f1 /sys/fs/cgroup/cpu.max 2>/dev/null || true)"
flags="$(go env GOFLAGS)"
if [[ -z "${GOMAXPROCS:-}" && ! "$flags" =~ (^|[[:space:]])--?p= && ! "$limit" =~ ^[0-9]+$ ]]; then
  # nproc counts the cores of the CPU set this runs in; macOS has none.
  procs="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN)"
  parallel=(-p "$((procs + (procs + 1) / 2))")
fi

# The SQLite engine (modernc.org/sqlite/lib, C translated to Go) is built
# without the race detector's instrumentation, which made it most of the
# tests' CPU time. Every other package keeps it; see docs/development.md
# for why it is only that package.
go test -race -gcflags='modernc.org/sqlite/lib=-race=false' ${parallel[@]+"${parallel[@]}"} -count=1 -covermode=atomic -coverprofile="$raw" "$@"

module="$(go list -m)"

# Files left out of the total, as module import paths.
excluded=("$module/cmd/tidepool/main.go")
while IFS= read -r file; do
  excluded+=("$module/${file#./}")
done < <(grep -rlE --exclude-dir=.git --exclude-dir=tmp --exclude-dir=node_modules --include='*.go' '^// Code generated .* DO NOT EDIT\.$' . || true)

awk -v threshold="$threshold" -v profile="$profile" -v excluded="${excluded[*]}" '
  BEGIN {
    n = split(excluded, list, " ")
    for (i = 1; i <= n; i++) skip[list[i]] = 1
  }
  NR == 1 { print > profile; next }
  {
    file = $1
    sub(/:.*/, "", file)
    if (file in skip) next
    print > profile
    # A block can appear more than once; it counts as covered if any run
    # covered it.
    block = $1
    statements[block] = $2
    if ($3 > 0) covered[block] = 1
    pkg = file
    sub(/\/[^\/]*$/, "", pkg)
    blockpkg[block] = pkg
  }
  END {
    for (block in statements) {
      pkg = blockpkg[block]
      total[pkg] += statements[block]
      all += statements[block]
      if (block in covered) {
        hit[pkg] += statements[block]
        allhit += statements[block]
      }
    }
    count = 0
    for (pkg in total) names[++count] = pkg
    # Insertion sort, since POSIX awk has no sort.
    for (i = 2; i <= count; i++) {
      v = names[i]
      for (j = i - 1; j > 0 && names[j] > v; j--) names[j + 1] = names[j]
      names[j + 1] = v
    }
    for (i = 1; i <= count; i++) {
      pkg = names[i]
      # A package can have blocks without statements, such as empty
      # functions.
      if (total[pkg] == 0) {
        printf "%-60s %7s\n", pkg, "n/a"
        continue
      }
      printf "%-60s %6.1f%%\n", pkg, 100 * hit[pkg] / total[pkg]
    }
    pct = all > 0 ? 100 * allhit / all : 100
    printf "%-60s %6.1f%%\n", "total", pct
    if (pct + 0.0 < threshold + 0.0) {
      printf "coverage: total %.2f%% is below the %.1f%% threshold\n", pct, threshold > "/dev/stderr"
      exit 1
    }
  }
' "$raw"
