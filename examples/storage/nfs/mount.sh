#!/bin/sh
# Tidepool network home mount script for NFS (PRD §7.9.6). Paste it into
# a template's home_network.mount_script; see README.md.
#
# The agent runs it as root at every boot, before the user's account is
# made, with these in its environment:
#   TIDEPOOL_USER       the user's login on the server
#   TIDEPOOL_UID        the user's uid, the same on every server
#   TIDEPOOL_GID        the user's gid
#   TIDEPOOL_HOME       where the home is mounted, /home/<login>
#   TIDEPOOL_SERVER_ID  the server's id
#   TIDEPOOL_HOME_NEW   a file to create when the home is new
#
# It mounts the export once per server at NFS_STAGE, makes the user's
# folder there, named by uid, the first time, and bind-mounts it at the
# home. Uids are never reused, so a folder always belongs to one user.
set -eu

# Edit these for your NFS server.
NFS_EXPORT="${NFS_EXPORT:-nfs.example.com:/export/tidepool-homes}"
NFS_OPTIONS="${NFS_OPTIONS:-vers=4.2,hard,noatime}"
NFS_STAGE="${NFS_STAGE:-/run/tidepool-nfs}"

: "${TIDEPOOL_UID:?the agent sets TIDEPOOL_UID}"
: "${TIDEPOOL_GID:?the agent sets TIDEPOOL_GID}"
: "${TIDEPOOL_HOME:?the agent sets TIDEPOOL_HOME}"
: "${TIDEPOOL_HOME_NEW:?the agent sets TIDEPOOL_HOME_NEW}"

case "$TIDEPOOL_UID" in
'' | *[!0-9]*)
  echo "TIDEPOOL_UID must be a number; got $TIDEPOOL_UID" >&2
  exit 1
  ;;
esac

mkdir -p "$NFS_STAGE"
if ! mountpoint -q "$NFS_STAGE"; then
  mount -t nfs -o "$NFS_OPTIONS" "$NFS_EXPORT" "$NFS_STAGE"
fi

dir="$NFS_STAGE/$TIDEPOOL_UID"
# mkdir without -p fails when the folder exists, so of two servers
# mounting a new home at once only one makes it and seeds it.
if mkdir -m 0700 "$dir" 2>/dev/null; then
  chown "$TIDEPOOL_UID:$TIDEPOOL_GID" "$dir"
  : >"$TIDEPOOL_HOME_NEW"
  echo "made the home $dir"
fi

mkdir -p "$TIDEPOOL_HOME"
mount --bind "$dir" "$TIDEPOOL_HOME"
echo "mounted $NFS_EXPORT/$TIDEPOOL_UID at $TIDEPOOL_HOME"
