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

@test "other modes are unsupported" {
  for mode in volume-create regions ""; do
    run --separate-stderr bash -c "printf '{}' | '$script' '$mode'"
    [ "$status" -eq 64 ]
  done
}
