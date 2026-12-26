#!/usr/bin/env bash
# Temporary, for #330: records every go build and go test (its action graph,
# times and per-test durations) and the CPU's use. Never merged.
set -euo pipefail
out="$HOME/measure"; mkdir -p "$out"
grep -m 1 'model name' /proc/cpuinfo > "$out/cpu.txt"; nproc >> "$out/cpu.txt"; free -m >> "$out/cpu.txt"
real="$(go env GOROOT)/bin/go"
mv "$real" "$real.real"
cat > "$real" <<W
#!/usr/bin/env bash
id=\$(date +%s.%N)-\$\$
case "\${1:-}" in
  build|test|install)
    sub=\$1; shift; v=()
    if [ "\$sub" = test ] && [[ " \$* " != *" -c "* ]]; then v=(-v); fi
    echo "\$id start \$PWD go \$sub \$*" >> "$out/calls.txt"
    s=0; /usr/bin/time -a -o "$out/calls.txt" -f "\$id end wall=%e user=%U sys=%S" "$real.real" "\$sub" -debug-actiongraph="$out/graph-\$id.json" \${v[@]+"\${v[@]}"} "\$@" || s=\$?
    exit \$s ;;
esac
exec "$real.real" "\$@"
W
chmod +x "$real"
nohup vmstat -t -n 2 > "$out/vmstat.txt" 2> /dev/null < /dev/null &
