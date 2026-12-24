#!/bin/sh
# Tidepool network home mount script for JuiceFS (PRD §7.9.6). Paste it
# into a template's home_network.mount_script; see README.md.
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
# It mounts the file system once per server at JFS_STAGE, makes the
# user's folder under homes/, named by uid, the first time, and
# bind-mounts it at the home. Uids are never reused, so a folder always
# belongs to one user.
set -eu

# Edit these for your JuiceFS volume. Keep the metadata engine's
# password out of the URL: the script reads it from JFS_PASSWORD_FILE,
# a root-only file the image or the setup script puts on the server.
JFS_META_URL="${JFS_META_URL:-redis://juicefs.example.com:6379/1}"
JFS_PASSWORD_FILE="${JFS_PASSWORD_FILE:-/etc/tidepool/juicefs.password}"
JFS_CACHE_DIR="${JFS_CACHE_DIR:-/var/cache/juicefs}"
JFS_STAGE="${JFS_STAGE:-/run/tidepool-juicefs}"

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

if ! command -v juicefs >/dev/null 2>&1; then
  echo "juicefs isn't installed; install it in the image or the setup script" >&2
  exit 1
fi

mkdir -p "$JFS_STAGE"
if ! mountpoint -q "$JFS_STAGE"; then
  if [ -r "$JFS_PASSWORD_FILE" ]; then
    META_PASSWORD="$(cat "$JFS_PASSWORD_FILE")"
    export META_PASSWORD
  fi
  juicefs mount --background --cache-dir "$JFS_CACHE_DIR" "$JFS_META_URL" "$JFS_STAGE"
fi

mkdir -p "$JFS_STAGE/homes"
dir="$JFS_STAGE/homes/$TIDEPOOL_UID"
# mkdir without -p fails when the folder exists, so of two servers
# mounting a new home at once only one makes it and seeds it.
if mkdir -m 0700 "$dir" 2>/dev/null; then
  chown "$TIDEPOOL_UID:$TIDEPOOL_GID" "$dir"
  : >"$TIDEPOOL_HOME_NEW"
  echo "made the home $dir"
fi

mkdir -p "$TIDEPOOL_HOME"
mount --bind "$dir" "$TIDEPOOL_HOME"
echo "mounted homes/$TIDEPOOL_UID at $TIDEPOOL_HOME"
