#!/bin/sh
# The image's entrypoint, run under tini: docker-entrypoint COMMAND [ARGS...]
#
# Started as root, it gives the data directory to the tidepool user when it
# belongs to someone else (a fresh bind mount, for example), then runs
# COMMAND as tidepool. When the container may bind ports below 1024
# (NET_BIND_SERVICE in its bounding set, as by default), COMMAND gets that
# one capability as an ambient capability, so the gateway can listen on port
# 22; the binary itself carries no file capability. Started as any other user
# (`docker run --user`), it runs COMMAND as that user unchanged.
#
# ENTRYPOINT_DATA_DIR and ENTRYPOINT_PROC_STATUS exist for the tests.
set -eu

uid=65532
gid=65532
data_dir=${ENTRYPOINT_DATA_DIR:-/data}
proc_status=${ENTRYPOINT_PROC_STATUS:-/proc/self/status}

if [ "$#" -eq 0 ]; then
  echo "usage: docker-entrypoint COMMAND [ARGS...]" >&2
  exit 2
fi

if [ "$(id -u)" -ne 0 ]; then
  exec "$@"
fi

# has_cap SET BIT: whether capability BIT is in SET (CapEff, CapBnd) of this
# process.
has_cap() {
  hex=$(awk -v set="$1:" '$1 == set { print $2 }' "$proc_status")
  [ -n "$hex" ] && [ $(((0x$hex >> $2) & 1)) -eq 1 ]
}

cap_chown=0
cap_setgid=6
cap_setuid=7
cap_net_bind_service=10

if ! has_cap CapEff "$cap_setuid" || ! has_cap CapEff "$cap_setgid"; then
  echo "docker-entrypoint: running as root without the SETUID and SETGID capabilities, so it can't switch to the tidepool user; run the container with --user $uid:$gid instead" >&2
  exit 1
fi

if [ -d "$data_dir" ] && [ "$(stat -c %u:%g "$data_dir")" != "$uid:$gid" ]; then
  if ! has_cap CapEff "$cap_chown"; then
    echo "docker-entrypoint: $data_dir doesn't belong to $uid:$gid and the container has no CHOWN capability to fix it; chown it on the host" >&2
    exit 1
  fi
  chown -R "$uid:$gid" "$data_dir"
fi

# Keep the groups given with --group-add (such as the Docker socket's), but
# not root's own group.
groups=""
for g in $(id -G); do
  if [ "$g" -ne 0 ]; then
    groups="${groups:+$groups,}$g"
  fi
done
if [ -n "$groups" ]; then
  set -- "--groups=$groups" -- "$@"
else
  set -- --clear-groups -- "$@"
fi

if has_cap CapBnd "$cap_net_bind_service"; then
  set -- --inh-caps=+net_bind_service --ambient-caps=+net_bind_service "$@"
fi

export HOME=/home/tidepool USER=tidepool LOGNAME=tidepool
exec setpriv --reuid="$uid" --regid="$gid" --no-new-privs "$@"
