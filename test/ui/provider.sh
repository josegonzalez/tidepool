#!/usr/bin/env bash
# A script provider (PRD §7.3.1) for the browser tests: it makes no
# instances, and answers each mode as a provider that did would, so
# servers created in the UI move through their states without a cloud.
# create returns a random instance id and fixed addresses, status and
# list report nothing left (so terminate finishes), start says it
# delivered the user-data with the start's join token (§7.4.5), and
# every other mode the servers use succeeds with an empty response.
set -euo pipefail

# The request on stdin is read and dropped, so Tidepool's write never
# meets a closed pipe.
cat >/dev/null

case "${1:-}" in
  create)
    printf '{"result":{"instance_id":"ui-%s%s","addresses":{"public":["203.0.113.10"],"private":["10.0.0.10"]}}}\n' "$RANDOM" "$RANDOM"
    ;;
  status)
    printf '{"result":{"state":"gone"}}\n'
    ;;
  list)
    printf '{"result":{"instances":[]}}\n'
    ;;
  start)
    printf '{"result":{"user_data_delivered":true}}\n'
    ;;
  stop | destroy)
    ;;
  *)
    exit 64
    ;;
esac
