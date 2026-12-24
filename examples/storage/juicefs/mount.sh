#!/bin/sh
# Tidepool network home mount script for JuiceFS (PRD §7.9.6). Paste it
# into a template's home_network.mount_script, with
# home_network.credentials: [meta_url, meta_password]; see README.md.
#
# The agent runs it as root at every boot, before the user's account is
# made, with these in its environment:
#   TIDEPOOL_USER              the user's login on the server
#   TIDEPOOL_UID               the user's uid, the same on every server
#   TIDEPOOL_GID               the user's gid
#   TIDEPOOL_HOME              where the home is mounted, /home/<login>
#   TIDEPOOL_SERVER_ID         the server's id
#   TIDEPOOL_HOME_NEW          a file to create when the home is new
#   TIDEPOOL_HOME_CREDENTIALS  a root-only folder with the user's own
#                              credentials, one file each: meta_url and
#                              meta_password here
#
# Each user has a JuiceFS volume of their own, with its own metadata
# database and password and its own object storage key, so root on one
# user's server can reach that user's home and no one else's. The script
# mounts the user's volume at the home, with juicefs mount as root,
# which lets the user's processes in (allow_other).
set -eu

# Edit this for your servers: JuiceFS's local cache, one per user.
JFS_CACHE_DIR="${JFS_CACHE_DIR:-/var/cache/juicefs}"

: "${TIDEPOOL_UID:?the agent sets TIDEPOOL_UID}"
: "${TIDEPOOL_GID:?the agent sets TIDEPOOL_GID}"
: "${TIDEPOOL_HOME:?the agent sets TIDEPOOL_HOME}"
: "${TIDEPOOL_HOME_NEW:?the agent sets TIDEPOOL_HOME_NEW}"
: "${TIDEPOOL_HOME_CREDENTIALS:?the agent sets TIDEPOOL_HOME_CREDENTIALS}"

case "$TIDEPOOL_UID:$TIDEPOOL_GID" in
*[!0-9:]* | :* | *:)
  echo "TIDEPOOL_UID and TIDEPOOL_GID must be numbers; got $TIDEPOOL_UID and $TIDEPOOL_GID" >&2
  exit 1
  ;;
esac

if ! command -v juicefs >/dev/null 2>&1; then
  echo "juicefs isn't installed; install it in the image or the setup script" >&2
  exit 1
fi

for name in meta_url meta_password; do
  if [ ! -s "$TIDEPOOL_HOME_CREDENTIALS/$name" ]; then
    echo "the user's $name isn't set: name it in home_network.credentials, and set it on the user's admin page" >&2
    exit 1
  fi
done

# A home that is a link would mount, and be checked, where it leads.
if [ -L "$TIDEPOOL_HOME" ]; then
  echo "$TIDEPOOL_HOME is a link; refusing it" >&2
  exit 1
fi
mkdir -p "$TIDEPOOL_HOME"
if ! mountpoint -q "$TIDEPOOL_HOME"; then
  # The password stays out of the URL, the process list and the logs:
  # juicefs reads it from META_PASSWORD.
  META_PASSWORD="$(cat "$TIDEPOOL_HOME_CREDENTIALS/meta_password")"
  export META_PASSWORD
  mkdir -p "$JFS_CACHE_DIR/$TIDEPOOL_UID"
  chmod 0700 "$JFS_CACHE_DIR/$TIDEPOOL_UID"
  juicefs mount --background --cache-dir "$JFS_CACHE_DIR/$TIDEPOOL_UID" "$(cat "$TIDEPOOL_HOME_CREDENTIALS/meta_url")" "$TIDEPOOL_HOME"
fi

# From here on, a failure unmounts the home, so neither the agent's next
# attempt nor its temporary home takes a home this script refused.
unmount_on_failure() {
  status=$?
  if [ "$status" -ne 0 ] && mountpoint -q "$TIDEPOOL_HOME"; then
    juicefs umount "$TIDEPOOL_HOME" || echo "couldn't unmount $TIDEPOOL_HOME after the failure" >&2
  fi
  exit "$status"
}
trap unmount_on_failure EXIT

# The mounted home must be a real folder at the home's path, owned by
# the user. It is new until the marker is written, last, so a run that
# failed part way is taken up again by the next: it chowns the folder
# whenever its owner isn't the user, and says the home is new. Once the
# marker is there, a folder owned by anyone else is refused, never
# taken over.
home="$TIDEPOOL_HOME"
marker="$home/.tidepool-home"
if [ -L "$home" ] || [ ! -d "$home" ] || [ "$(cd -P "$home" && pwd)" != "$(cd -P "$(dirname "$home")" && pwd)/$(basename "$home")" ]; then
  echo "$home isn't a folder of its own; refusing it" >&2
  exit 1
fi
# ls -n, as stat's flags differ between systems.
# shellcheck disable=SC2012
owner="$(ls -nd "$home" | awk '{print $3}')"
if [ ! -e "$marker" ]; then
  if [ "$owner" != "$TIDEPOOL_UID" ]; then
    chown "$TIDEPOOL_UID:$TIDEPOOL_GID" "$home"
  fi
  chmod 0700 "$home"
  : >"$TIDEPOOL_HOME_NEW"
  : >"$marker"
  chown "$TIDEPOOL_UID:$TIDEPOOL_GID" "$marker"
  echo "the home is new"
elif [ "$owner" != "$TIDEPOOL_UID" ]; then
  echo "$home belongs to uid $owner, not $TIDEPOOL_UID; refusing it" >&2
  exit 1
fi
echo "mounted the user's JuiceFS volume at $home"
