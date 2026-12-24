#!/usr/bin/env bats
# Tests for test/ui/provider.sh, the script provider the browser tests
# create servers with: each mode's answer, and exit 64 for the modes it
# doesn't support.

bats_require_minimum_version 1.5.0

setup() {
  script="$BATS_TEST_DIRNAME/../ui/provider.sh"
}

@test "create answers an instance id and addresses" {
  run --separate-stderr bash -c "printf '{\"mode\":\"create\"}' | '$script' create"
  [ "$status" -eq 0 ]
  [[ "$output" =~ ^\{\"result\":\{\"instance_id\":\"ui-[0-9]+\",\"addresses\":\{\"public\":\[\"203.0.113.10\"\],\"private\":\[\"10.0.0.10\"\]\}\}\}$ ]]
}

@test "status reports the instance gone" {
  run --separate-stderr bash -c "printf '{}' | '$script' status"
  [ "$status" -eq 0 ]
  [ "$output" = '{"result":{"state":"gone"}}' ]
}

@test "list reports no instances" {
  run --separate-stderr bash -c "printf '{}' | '$script' list"
  [ "$status" -eq 0 ]
  [ "$output" = '{"result":{"instances":[]}}' ]
}

@test "list reports the instances in UI_LIST_FILE with the request's installation" {
  list="$BATS_TEST_TMPDIR/list"
  printf 'ui-a running vmone\n\nui-b stopped vmtwo\n' >"$list"
  run --separate-stderr bash -c "printf '{\"labels\":{\"tidepool.installation\":\"inst1\"}}' | UI_LIST_FILE='$list' '$script' list"
  [ "$status" -eq 0 ]
  [ "$output" = '{"result":{"instances":[{"instance_id":"ui-a","state":"running","labels":{"tidepool.installation":"inst1","tidepool.vm":"vmone"}},{"instance_id":"ui-b","state":"stopped","labels":{"tidepool.installation":"inst1","tidepool.vm":"vmtwo"}}]}}' ]
}

@test "destroy takes the instance off UI_LIST_FILE" {
  list="$BATS_TEST_TMPDIR/list"
  printf 'ui-a running vmone\nui-ab running vmtwo\n' >"$list"
  run --separate-stderr bash -c "printf '{\"instance_id\":\"ui-a\"}' | UI_LIST_FILE='$list' '$script' destroy"
  [ "$status" -eq 0 ]
  [ -z "$output" ]
  [ "$(cat "$list")" = "ui-ab running vmtwo" ]
}

@test "start says it delivered the user-data" {
  run --separate-stderr bash -c "printf '{}' | '$script' start"
  [ "$status" -eq 0 ]
  [ "$output" = '{"result":{"user_data_delivered":true}}' ]
}

@test "stop and destroy succeed with an empty response" {
  for mode in stop destroy; do
    run --separate-stderr bash -c "printf '{}' | '$script' $mode"
    [ "$status" -eq 0 ]
    [ -z "$output" ]
  done
}

@test "with UI_VOLUMES, volume and snapshot modes succeed" {
  run --separate-stderr bash -c "printf '{}' | UI_VOLUMES=1 '$script' volume-create"
  [ "$status" -eq 0 ]
  [[ "$output" =~ ^\{\"result\":\{\"volume_id\":\"uivol-[0-9]+\"\}\}$ ]]
  run --separate-stderr bash -c "printf '{}' | UI_VOLUMES=1 '$script' volume-from-snapshot"
  [ "$status" -eq 0 ]
  [[ "$output" =~ ^\{\"result\":\{\"volume_id\":\"uivol-[0-9]+\"\}\}$ ]]
  run --separate-stderr bash -c "printf '{}' | UI_VOLUMES=1 '$script' snapshot-create"
  [ "$status" -eq 0 ]
  [[ "$output" =~ ^\{\"result\":\{\"snapshot_id\":\"uisnap-[0-9]+\"\}\}$ ]]
  for mode in volume-delete snapshot-delete; do
    run --separate-stderr bash -c "printf '{}' | UI_VOLUMES=1 '$script' $mode"
    [ "$status" -eq 0 ]
    [ -z "$output" ]
  done
}

@test "other modes are unsupported" {
  for mode in volume-create volume-delete snapshot-create snapshot-delete volume-from-snapshot regions ""; do
    run --separate-stderr bash -c "printf '{}' | '$script' '$mode'"
    [ "$status" -eq 64 ]
  done
}
