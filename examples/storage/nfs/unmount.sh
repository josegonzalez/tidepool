#!/bin/sh
# Tidepool network home unmount script for NFS with Kerberos (PRD
# §7.9.6). Paste it into a template's home_network.unmount_script; see
# README.md.
#
# The agent runs it as root before the server stops or is terminated,
# with the same environment as mount.sh. It unmounts the home, and
# removes the client keytabs mount.sh left for ticket renewals, even
# when the unmount fails. A process with a file open in the home keeps
# it busy, which fails the script; the agent logs it, and the server
# stops anyway.
set -eu

KRB5_CLIENT_DIR="${KRB5_CLIENT_DIR:-/var/kerberos/krb5/user}"

: "${TIDEPOOL_UID:?the agent sets TIDEPOOL_UID}"
: "${TIDEPOOL_HOME:?the agent sets TIDEPOOL_HOME}"

# The keytabs go even when the home stays busy.
status=0
if mountpoint -q "$TIDEPOOL_HOME"; then
  if umount "$TIDEPOOL_HOME"; then
    echo "unmounted $TIDEPOOL_HOME"
  else
    status=$?
  fi
fi
rm -f "$KRB5_CLIENT_DIR/$TIDEPOOL_UID/client.keytab" "$KRB5_CLIENT_DIR/0/client.keytab"
exit "$status"
