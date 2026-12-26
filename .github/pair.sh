#!/usr/bin/env bash
# Temporary, for #330: runs the steps before and after the change in turn
# on one runner, each with everything above internal/clock changed.
set -uo pipefail
job=$1; out="$HOME/measure"; mkdir -p "$out"; n=0
grep -m 1 'model name' /proc/cpuinfo | tee "$out/cpu.txt"
new=$(git rev-parse HEAD^2); old=$(git rev-parse HEAD^2~2) # HEAD merges the branch into main
use() { git checkout -q "$1" -- mise.toml scripts/coverage.sh test/e2e; }
fresh() { n=$((n+1)); printf 'package clock\n\n// Measure changes this package.\nconst Measure = %s\n' "$n" > internal/clock/measure.go; }
t() { local v=$1 k=$2 s=0; shift 2; /usr/bin/time -a -o "$out/pair.txt" -f "$v $k wall=%e user=%U sys=%S" "$@" > "$out/$v-$k-$n.out" 2> "$out/$v-$k-$n.err" || s=$?; echo "$v $k exit=$s $(tail -1 "$out/pair.txt")"; }
root_old() { go test -race -gcflags='modernc.org/sqlite/lib=-race=false' -covermode=atomic -c -o "$RUNNER_TEMP/agent.test" ./internal/agent && cd internal/agent && sudo "$RUNNER_TEMP/agent.test" -test.run "$tests" -test.v; }
root_new() { go test -race -gcflags='modernc.org/sqlite/lib=-race=false' -covermode=atomic -count=1 -timeout 1m -v -exec sudo -run "$tests" ./internal/agent; }
export tests='^(TestKillAccountAsRoot|TestKillUnreachedAsRoot|TestResetScheduling|TestNetnsDial)$'
export -f root_old root_new
run() {
  if [ "$1" = old ]; then use "$old"; else use "$new"; fi
  fresh
  if [ "$job" = test ]; then
    t "$1" unit mise run coverage; t "$1" root bash -c "root_$1"
  else
    t "$1" integration mise run integration; t "$1" suites mise run test:docker ::: test:tofu-docker ::: e2e
  fi
}
if [ "$job" = docker ]; then
  # Compiles the modules both ways once, as main's cache would have them.
  use "$old"; mise run integration > /dev/null 2>&1; mise run e2e > /dev/null 2>&1
  use "$new"; mise run integration > /dev/null 2>&1; mise run e2e > /dev/null 2>&1
fi
for v in old new new old; do run "$v"; done
grep -hE '^(--- FAIL|FAIL)|FAIL:' "$out"/*.out | sort | uniq -c
echo RESULT; cat "$out/cpu.txt" "$out/pair.txt"
