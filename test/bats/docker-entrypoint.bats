#!/usr/bin/env bats
# Tests for scripts/docker-entrypoint.sh, with id, stat, chown and setpriv
# replaced by stubs that report what they were asked to do, and a fake
# /proc/self/status.

bats_require_minimum_version 1.5.0

# Capability sets as /proc/self/status prints them.
ALL_CAPS=000001ffffffffff
# Docker's default set: CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, SETGID,
# SETUID, SETPCAP, NET_BIND_SERVICE, NET_RAW, SYS_CHROOT, MKNOD, AUDIT_WRITE
# and SETFCAP.
DEFAULT_CAPS=00000000a80425fb
NO_CAPS=0000000000000000

setup() {
  entrypoint="$BATS_TEST_DIRNAME/../../scripts/docker-entrypoint.sh"
  stubs="$BATS_TEST_TMPDIR/stubs"
  log="$BATS_TEST_TMPDIR/log"
  mkdir -p "$stubs" "$BATS_TEST_TMPDIR/data"
  : >"$log"

  cat >"$stubs/id" <<'EOF'
#!/bin/sh
case "$1" in
  -u) echo "$STUB_UID" ;;
  -G) echo "$STUB_GROUPS" ;;
esac
EOF
  cat >"$stubs/stat" <<'EOF'
#!/bin/sh
echo "$STUB_OWNER"
EOF
  cat >"$stubs/chown" <<'EOF'
#!/bin/sh
echo "chown $*" >>"$STUB_LOG"
EOF
  cat >"$stubs/setpriv" <<'EOF'
#!/bin/sh
echo "setpriv $* HOME=$HOME USER=$USER" >>"$STUB_LOG"
EOF
  chmod +x "$stubs"/*

  export PATH="$stubs:$PATH"
  export STUB_LOG="$log"
  export STUB_UID=0
  export STUB_GROUPS=0
  export STUB_OWNER=65532:65532
  export ENTRYPOINT_DATA_DIR="$BATS_TEST_TMPDIR/data"
  export ENTRYPOINT_PROC_STATUS="$BATS_TEST_TMPDIR/status"
  caps "$DEFAULT_CAPS" "$DEFAULT_CAPS"
}

# caps EFFECTIVE BOUNDING: writes the fake /proc/self/status.
caps() {
  printf 'Name:\tsh\nCapInh:\t0000000000000000\nCapPrm:\t%s\nCapEff:\t%s\nCapBnd:\t%s\nCapAmb:\t0000000000000000\n' \
    "$1" "$1" "$2" >"$ENTRYPOINT_PROC_STATUS"
}

@test "needs a command" {
  run -2 "$entrypoint"
  [[ "$output" == *usage* ]]
}

@test "runs the command unchanged as a user other than root" {
  export STUB_UID=65532
  run -0 "$entrypoint" echo hello
  [ "$output" = "hello" ]
  [ ! -s "$log" ]
}

@test "drops to tidepool with NET_BIND_SERVICE as an ambient capability" {
  run -0 "$entrypoint" /usr/local/bin/tidepool server
  [ "$(cat "$log")" = "setpriv --reuid=65532 --regid=65532 --no-new-privs --inh-caps=+net_bind_service --ambient-caps=+net_bind_service --clear-groups -- /usr/local/bin/tidepool server HOME=/home/tidepool USER=tidepool" ]
}

@test "leaves the ambient capability out when the bounding set lacks it" {
  # Docker's default set without NET_BIND_SERVICE (bit 10).
  caps 00000000a80421fb 00000000a80421fb
  run -0 "$entrypoint" tidepool server
  [ "$(cat "$log")" = "setpriv --reuid=65532 --regid=65532 --no-new-privs --clear-groups -- tidepool server HOME=/home/tidepool USER=tidepool" ]
}

@test "keeps groups added with --group-add but not root's" {
  export STUB_GROUPS="0 998 1001"
  run -0 "$entrypoint" tidepool server
  [[ "$(cat "$log")" == *"--groups=998,1001 -- tidepool server"* ]]
}

@test "gives the data directory to tidepool when someone else owns it" {
  export STUB_OWNER=0:0
  run -0 "$entrypoint" tidepool server
  [ "$(head -n 1 "$log")" = "chown -R 65532:65532 $ENTRYPOINT_DATA_DIR" ]
  [[ "$(tail -n 1 "$log")" == setpriv* ]]
}

@test "leaves the data directory alone when tidepool owns it" {
  run -0 "$entrypoint" tidepool server
  [ "$(grep -c chown "$log")" -eq 0 ]
}

@test "skips a data directory that doesn't exist" {
  export STUB_OWNER=0:0
  export ENTRYPOINT_DATA_DIR="$BATS_TEST_TMPDIR/missing"
  run -0 "$entrypoint" tidepool server
  [ "$(grep -c chown "$log")" -eq 0 ]
}

@test "fails clearly as root without SETUID and SETGID" {
  caps "$NO_CAPS" "$NO_CAPS"
  run -1 "$entrypoint" tidepool server
  [[ "$output" == *"--user 65532:65532"* ]]
  [ ! -s "$log" ]
}

@test "fails clearly when the data directory needs a chown it can't do" {
  # SETUID and SETGID only.
  caps 00000000000000c0 "$ALL_CAPS"
  export STUB_OWNER=0:0
  run -1 "$entrypoint" tidepool server
  [[ "$output" == *"no CHOWN capability"* ]]
  [ ! -s "$log" ]
}
