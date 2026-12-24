#!/usr/bin/env bash
# A script provider (PRD §7.3.1) for the browser tests: it makes no
# instances, and answers each mode as a provider that did would, so
# servers created in the UI move through their states without a cloud.
# create returns a random instance id and fixed addresses, status
# reports nothing left (so terminate finishes), start says it delivered
# the user-data with the start's join token (§7.4.5), and every other
# mode the servers use succeeds with an empty response.
#
# list reports the instances in UI_LIST_FILE, when the provider's env
# sets it and the file exists: one per line, as "<instance id> <state>
# <server id>", each labelled with the request's installation and that
# server, so the needs attention spec can make drift. destroy takes the
# instance off the file.
#
# With UI_VOLUMES set, volume-create and volume-from-snapshot make a
# volume with a random id, snapshot-create a snapshot with a random id,
# and volume-delete and snapshot-delete succeed, as the Docker example's
# would; it can't attach, detach or resize one. Without it every volume
# and snapshot mode is unsupported.
set -euo pipefail

# The request on stdin is read whole, so Tidepool's write never meets a
# closed pipe.
request=$(cat)

# field prints the request's top-level string field named $1.
field() {
  printf '%s' "$request" | sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p"
}

case "${1:-}" in
  create)
    printf '{"result":{"instance_id":"ui-%s%s","addresses":{"public":["203.0.113.10"],"private":["10.0.0.10"]}}}\n' "$RANDOM" "$RANDOM"
    ;;
  status)
    printf '{"result":{"state":"gone"}}\n'
    ;;
  list)
    instances=""
    if [[ -n ${UI_LIST_FILE:-} && -f $UI_LIST_FILE ]]; then
      installation=$(field tidepool.installation)
      while read -r id state vm; do
        [[ -n ${id:-} ]] || continue
        instances+="${instances:+,}{\"instance_id\":\"$id\",\"state\":\"$state\",\"labels\":{\"tidepool.installation\":\"$installation\",\"tidepool.vm\":\"$vm\"}}"
      done <"$UI_LIST_FILE"
    fi
    printf '{"result":{"instances":[%s]}}\n' "$instances"
    ;;
  start)
    printf '{"result":{"user_data_delivered":true}}\n'
    ;;
  destroy)
    id=$(field instance_id)
    if [[ -n $id && -n ${UI_LIST_FILE:-} && -f $UI_LIST_FILE ]]; then
      awk -v id="$id" '$1 != id' "$UI_LIST_FILE" >"$UI_LIST_FILE.$$"
      mv -- "$UI_LIST_FILE.$$" "$UI_LIST_FILE"
    fi
    ;;
  stop)
    ;;
  volume-create)
    [[ -n ${UI_VOLUMES:-} ]] || exit 64
    printf '{"result":{"volume_id":"uivol-%s%s"}}\n' "$RANDOM" "$RANDOM"
    ;;
  volume-delete | snapshot-delete)
    [[ -n ${UI_VOLUMES:-} ]] || exit 64
    ;;
  snapshot-create)
    [[ -n ${UI_VOLUMES:-} ]] || exit 64
    printf '{"result":{"snapshot_id":"uisnap-%s%s"}}\n' "$RANDOM" "$RANDOM"
    ;;
  volume-from-snapshot)
    [[ -n ${UI_VOLUMES:-} ]] || exit 64
    printf '{"result":{"volume_id":"uivol-%s%s"}}\n' "$RANDOM" "$RANDOM"
    ;;
  *)
    exit 64
    ;;
esac
