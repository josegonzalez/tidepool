#!/bin/sh
# Tidepool network home unmount script for JuiceFS (PRD §7.9.6). Paste
# it into a template's home_network.unmount_script; see README.md.
#
# The agent runs it as root before the server stops or is terminated,
# with the same environment as mount.sh. It unmounts the user's volume,
# which writes what JuiceFS still holds in its buffers. A process with a
# file open in the home keeps it busy, which fails the script; the agent
# logs it, and the server stops anyway.
set -eu

: "${TIDEPOOL_HOME:?the agent sets TIDEPOOL_HOME}"

if mountpoint -q "$TIDEPOOL_HOME"; then
  juicefs umount "$TIDEPOOL_HOME"
  echo "unmounted $TIDEPOOL_HOME"
fi
