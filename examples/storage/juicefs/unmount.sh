#!/bin/sh
# Tidepool network home unmount script for JuiceFS (PRD §7.9.6). Paste
# it into a template's home_network.unmount_script; see README.md.
#
# The agent runs it as root before the server stops or is terminated,
# with the same environment as mount.sh. It unmounts the home, and then
# the file system, which writes what JuiceFS still holds in its buffers.
# A home bound from it keeps working after its own mount point is
# unmounted, and mount.sh mounts it again.
set -eu

JFS_STAGE="${JFS_STAGE:-/run/tidepool-juicefs}"

: "${TIDEPOOL_HOME:?the agent sets TIDEPOOL_HOME}"

if mountpoint -q "$TIDEPOOL_HOME"; then
  umount "$TIDEPOOL_HOME"
  echo "unmounted $TIDEPOOL_HOME"
fi

# A process with a file open there keeps the file system busy; it is
# left mounted, and goes with the server.
if mountpoint -q "$JFS_STAGE"; then
  if juicefs umount "$JFS_STAGE"; then
    echo "unmounted $JFS_STAGE"
  else
    echo "left $JFS_STAGE mounted: it is still in use"
  fi
fi
