#!/usr/bin/env bash
# Temporary, for #330: compares settings for the unit tests on one runner.
set -uo pipefail
out="$HOME/measure"; mkdir -p "$out"
grep -m 1 'model name' /proc/cpuinfo | tee "$out/cpu.txt"
R=(-race "-gcflags=modernc.org/sqlite/lib=-race=false" -covermode=atomic -count=1 -p 6)
t() { local n=$1; shift; local s=0; /usr/bin/time -a -o "$out/ab.txt" -f "$n wall=%e user=%U sys=%S rss=%MkB" "$@" > "$out/$n.out" 2> "$out/$n.err" || s=$?; echo "$n exit=$s" >> "$out/ab.txt"; tail -3 "$out/ab.txt"; }
fresh() { printf 'package clock\n\n// Measure changes this package.\nconst Measure = %s\n' "$1" > internal/clock/measure.go; }
unit() { local n=$1; shift; local d; d=$(mktemp -d); t "$n" env TIDEPOOL_STORETEST_TEMPLATES="$d" "$@" ./...; rm -rf "$d"; }
export GOFLAGS=
t lint-restored env GOGC=400 golangci-lint run ./...
unit warmup go test "${R[@]}" "-coverprofile=$out/c.out"
# The agent's root tests: the step's way, and reusing the unit run's build.
t root-c go test -race "-gcflags=modernc.org/sqlite/lib=-race=false" -covermode=atomic -c -o "$out/agent.test" ./internal/agent; rm -f "$out/agent.test"
t root-exec go test -race "-gcflags=modernc.org/sqlite/lib=-race=false" -covermode=atomic -count=1 -v -exec sudo -run '^(TestKillAccountAsRoot|TestKillUnreachedAsRoot|TestResetScheduling|TestNetnsDial)$' ./internal/agent
# Compile, vet and link only, with everything above internal/clock changed.
fresh 1; t compile-default-1 go test "${R[@]}" -run '^$' ./...
fresh 2; t compile-gogc400-1 env GOGC=400 go test "${R[@]}" -run '^$' ./...
fresh 3; t compile-novet go test "${R[@]}" -vet=off -run '^$' ./...
fresh 4; t compile-gogc400-2 env GOGC=400 go test "${R[@]}" -run '^$' ./...
fresh 5; t compile-default-2 go test "${R[@]}" -run '^$' ./...
t link-only go test "${R[@]}" -run '^$' ./...
# Tests with everything compiled.
unit tests-default-1 go test "${R[@]}" "-coverprofile=$out/c.out"
unit tests-gogc400-1 env GOGC=400 go test "${R[@]}" "-coverprofile=$out/c.out"
mkdir -p "$HOME/shm"; sudo mount -t tmpfs -o "size=6g,mode=0755,uid=$(id -u),gid=$(id -g)" tmpfs "$HOME/shm"
unit tests-tmpfs env TMPDIR="$HOME/shm" go test "${R[@]}" "-coverprofile=$out/c.out"
unit tests-gogc400-2 env GOGC=400 go test "${R[@]}" "-coverprofile=$out/c.out"
unit tests-default-2 go test "${R[@]}" "-coverprofile=$out/c.out"
for p in vms gateway ui agent commands runs; do
  d=./internal/$p; [ $p = commands ] && d=./commands
  go test "${R[@]}" -o "$out/p.test" -cpuprofile "$out/$p.cpu" $d > "$out/$p.prof.out"
  go tool pprof -top -cum -nodecount=160 "$out/p.test" "$out/$p.cpu" > "$out/$p.cum" 2> /dev/null
  go tool pprof -top -nodecount=40 "$out/p.test" "$out/$p.cpu" > "$out/$p.flat" 2> /dev/null
done
rm -f "$out/p.test" "$out"/*.cpu
cat "$out/ab.txt"
