#!/bin/sh
# Tidepool network home mount script for NFS with Kerberos (PRD §7.9.6).
# Paste it into a template's home_network.mount_script, with
# home_network.credentials: [keytab]; see README.md.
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
#                              credentials, one file each: keytab here
#
# It mounts only the user's own export, NFS_HOMES/<uid>, at the home,
# with sec=krb5p: the NFS server checks every request against the
# Kerberos principal of the user making it, and encrypts it. The user's
# keytab is their own credential, so root on one user's server can reach
# that user's home and no one else's. rpc.gssd finds the keytab in the
# user's client keytab, for the user's own processes, and in root's,
# for the mount, as the image sets use-machine-creds=0 (README.md).
set -eu

# Edit these for your NFS server.
NFS_SERVER="${NFS_SERVER:-nfs.example.com}"
NFS_HOMES="${NFS_HOMES:-/export/tidepool-homes}"
NFS_OPTIONS="${NFS_OPTIONS:-vers=4.2,sec=krb5p,hard,noatime}"
# MIT Kerberos's default client keytab folder, one per uid.
KRB5_CLIENT_DIR="${KRB5_CLIENT_DIR:-/var/kerberos/krb5/user}"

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

keytab="$TIDEPOOL_HOME_CREDENTIALS/keytab"
if [ ! -s "$keytab" ]; then
  echo "the user's keytab isn't set: name it in home_network.credentials, and set it on the user's admin page" >&2
  exit 1
fi

# The user's client keytab, and root's, which mounts as the user. Both
# stay while the home is mounted, so tickets renew; unmount.sh removes
# them.
for id in "$TIDEPOOL_UID" 0; do
  mkdir -p "$KRB5_CLIENT_DIR/$id"
  chmod 0700 "$KRB5_CLIENT_DIR/$id"
  cp "$keytab" "$KRB5_CLIENT_DIR/$id/client.keytab"
  chmod 0600 "$KRB5_CLIENT_DIR/$id/client.keytab"
done
chown -R "$TIDEPOOL_UID:$TIDEPOOL_GID" "$KRB5_CLIENT_DIR/$TIDEPOOL_UID"

# A home that is a link would mount, and be checked, where it leads.
if [ -L "$TIDEPOOL_HOME" ]; then
  echo "$TIDEPOOL_HOME is a link; refusing it" >&2
  exit 1
fi
mkdir -p "$TIDEPOOL_HOME"
if ! mountpoint -q "$TIDEPOOL_HOME"; then
  mount -t nfs4 -o "$NFS_OPTIONS" "$NFS_SERVER:$NFS_HOMES/$TIDEPOOL_UID" "$TIDEPOOL_HOME"
fi

# From here on, a failure unmounts the home, so neither the agent's next
# attempt nor its temporary home takes a home this script refused.
unmount_on_failure() {
  status=$?
  if [ "$status" -ne 0 ] && mountpoint -q "$TIDEPOOL_HOME"; then
    umount "$TIDEPOOL_HOME" || echo "couldn't unmount $TIDEPOOL_HOME after the failure" >&2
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
echo "mounted $NFS_SERVER:$NFS_HOMES/$TIDEPOOL_UID at $home"
