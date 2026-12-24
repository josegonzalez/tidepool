#!/bin/sh
# Tidepool network home unmount script for NFS (PRD §7.9.6). Paste it
# into a template's home_network.unmount_script; see README.md.
#
# The agent runs it as root before the server stops or is terminated,
# with the same environment as mount.sh. It unmounts the home, and then
# the export. A home bound from the export keeps working after the
# export's own mount point is unmounted, and mount.sh mounts it again.
set -eu

NFS_STAGE="${NFS_STAGE:-/run/tidepool-nfs}"

: "${TIDEPOOL_HOME:?the agent sets TIDEPOOL_HOME}"

if mountpoint -q "$TIDEPOOL_HOME"; then
  umount "$TIDEPOOL_HOME"
  echo "unmounted $TIDEPOOL_HOME"
fi

# A process with a file open there keeps the export busy; it is left
# mounted, and goes with the server.
if mountpoint -q "$NFS_STAGE"; then
  if umount "$NFS_STAGE" 2>/dev/null; then
    echo "unmounted $NFS_STAGE"
  else
    echo "left $NFS_STAGE mounted: it is still in use"
  fi
fi
