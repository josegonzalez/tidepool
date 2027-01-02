#!/usr/bin/env bats
# Tests for examples/providers/docker/provider.sh, with docker replaced by
# a fake that logs its arguments and answers from files, so no Docker is
# needed. test/dockerprovider runs the script against a real Docker.

bats_require_minimum_version 1.5.0

setup() {
  provider="$BATS_TEST_DIRNAME/../../examples/providers/docker/provider.sh"
  fake="$BATS_TEST_TMPDIR/fake"
  mkdir -p "$fake/bin" "$BATS_TEST_TMPDIR/run"
  : >"$fake/calls"
  : >"$fake/env"

  # The fake docker logs each call as one line of |-separated arguments,
  # and the connection settings it got in env. ps, container inspect,
  # volume ls and run answer the files of those names; cp keeps what it copied;
  # a command named in FAKE_FAIL, as `run` or `volume:create`, fails.
  cat >"$fake/bin/docker" <<'EOF'
#!/usr/bin/env bash
(IFS='|'; printf '%s\n' "$*") >>"$FAKE/calls"
printf 'host=%s tls=%s certs=%s ssh=%s\n' "${DOCKER_HOST:-}" "${DOCKER_TLS_VERIFY:-}" "${DOCKER_CERT_PATH:-}" \
  "$(command -v ssh || true)" >>"$FAKE/env"
if [[ " ${FAKE_FAIL:-} " == *" $1 "* || " ${FAKE_FAIL:-} " == *" $1:${2:-} "* ]]; then
  echo "fake docker: $1 failed" >&2
  exit 1
fi
case "$1 ${2:-}" in
"ps "*) cat "$FAKE/ps" 2>/dev/null || true ;;
"container inspect") cat "$FAKE/inspect" ;;
"volume ls")
  # Each line of volumes is a name, * for any, and its kind label, by
  # default the kind its prefix has; the name=^...$ and
  # label=tidepool.docker.kind= filters keep only those.
  want= want_name=
  for a in "$@"; do
    [[ $a == label=tidepool.docker.kind=* ]] && want=${a#label=tidepool.docker.kind=}
    if [[ $a == name=^*$ ]]; then
      want_name=${a#name=^}
      want_name=${want_name%$}
    fi
  done
  while read -r name kind; do
    [[ -n $kind ]] || case $name in tps-*) kind=snapshot ;; *) kind=volume ;; esac
    [[ $name != "*" ]] || name=${want_name:-*}
    if [[ (-z $want || $want == "$kind") && (-z $want_name || $want_name == "$name") ]]; then
      echo "$name"
    fi
  done < <(cat "$FAKE/volumes" 2>/dev/null || true)
  ;;
"create "*) echo 0123456789abcdef ;;
"cp -")
  # The archive on stdin is kept, and its files extracted as cp.
  cat >"$FAKE/cp.tar"
  mkdir -p "$FAKE/cp.x"
  tar -C "$FAKE/cp.x" -xf "$FAKE/cp.tar"
  cp -R "$FAKE/cp.x/tidepool" "$FAKE/cp"
  ;;
"run "*) cat "$FAKE/run" 2>/dev/null || true ;;
esac
EOF
  chmod +x "$fake/bin/docker"

  export FAKE="$fake"
  export PATH="$fake/bin:$PATH"
  export TMPDIR="$BATS_TEST_TMPDIR/run"
  unset DOCKER_HOST DOCKER_CERT_PATH DOCKER_TLS_VERIFY
  for v in $(compgen -e); do
    [[ $v == DOCKER_PROVIDER_* ]] && unset "$v"
  done
  return 0
}

# call MODE [JSON]: runs the provider for MODE with JSON (default {}) and
# the version and mode filled in.
call() {
  local mode=$1 body=${2:-'{}'}
  jq -c --arg mode "$mode" '. + {version: 1, mode: $mode, provider: "docker", state: null}' <<<"$body" >"$BATS_TEST_TMPDIR/request"
  run "$provider" "$mode" <"$BATS_TEST_TMPDIR/request"
}

# result: the response's result, compact.
result() {
  jq -c .result <<<"$output"
}

calls() {
  cat "$FAKE/calls"
}

# inspect STATUS [IP]: what docker container inspect answers.
inspect() {
  jq -cn --arg status "$1" --arg ip "${2:-}" \
    '[{Name: "/tpi-0123456789abcdef", State: {Status: $status}, Config: {Labels: {a: "1"}},
      NetworkSettings: {Networks: {bridge: {IPAddress: $ip}}}}]' >"$FAKE/inspect"
}

ID="local:tpi-0123456789abcdef"

# root_owned: the archive docker cp read holds tidepool/user-data owned by
# root (uid and gid 0), as GNU tar and bsdtar list it.
root_owned() {
  local line
  line=$(tar --numeric-owner -tvf "$FAKE/cp.tar" | grep 'tidepool/user-data')
  [[ $line =~ \ 0[/\ ]+0\  ]] || {
    echo "not root's: $line"
    return 1
  }
}

@test "unsupported modes exit 64" {
  for mode in volume-attach volume-detach volume-resize bogus; do
    call "$mode"
    [ "$status" -eq 64 ]
  done
  [ ! -s "$FAKE/calls" ]
}

@test "modes lists what the script supports, and nothing else works" {
  # It asks no Docker, and no setting can break it.
  export DOCKER_PROVIDER_SIZES=bad DOCKER_PROVIDER_HOSTS=bad
  call modes
  [ "$status" -eq 0 ]
  [ "$(result)" = '{"modes":["create","start","stop","destroy","status","list","volume-create","volume-delete","snapshot-create","snapshot-delete","volume-from-snapshot","regions","sizes","modes"]}' ]
  [ ! -s "$FAKE/calls" ]
  # A listed mode gets as far as the bad settings.
  for mode in $(jq -r '.result.modes[] | select(. != "modes")' <<<"$output"); do
    call "$mode"
    case $mode in
    volume-create | snapshot-create | volume-from-snapshot) [ "$status" -eq 73 ] ;;
    *) [ "$status" -eq 1 ] ;;
    esac
    [[ $output == *"DOCKER_PROVIDER_HOSTS"* ]]
  done
}

@test "needs exactly one mode" {
  run "$provider"
  [ "$status" -eq 1 ]
  [[ $output == *"usage"* ]]
}

@test "refuses a request that doesn't match" {
  run "$provider" regions <<<'[1]'
  [ "$status" -eq 1 ]
  [[ $output == *"isn't a JSON object"* ]]
  run "$provider" regions <<<'{"version":2,"mode":"regions"}'
  [ "$status" -eq 1 ]
  [[ $output == *"version isn't 1"* ]]
  run "$provider" regions <<<'{"version":1,"mode":"sizes"}'
  [ "$status" -eq 1 ]
  [[ $output == *"mode isn't regions"* ]]
}

@test "regions default to the local Docker" {
  call regions
  [ "$status" -eq 0 ]
  [ "$(result)" = '{"regions":["local"]}' ]
}

@test "DOCKER_HOST is the local region's host" {
  printf '#!/bin/sh\n' >"$FAKE/bin/ssh"
  chmod +x "$FAKE/bin/ssh"
  export DOCKER_HOST="ssh://deploy@build-1.example.com:2222"
  export DOCKER_PROVIDER_SSH_KNOWN_HOSTS="build-1.example.com ssh-ed25519 AAAA"
  call status "{\"instance_id\":\"$ID\"}"
  [ "$status" -eq 0 ]
  [[ $(head -1 "$FAKE/env") == "host=ssh://deploy@build-1.example.com:2222 "* ]]
}

@test "DOCKER_PROVIDER_HOSTS names several hosts" {
  export DOCKER_PROVIDER_HOSTS="local=unix:///var/run/docker.sock,orb=unix:///Users/me/.orbstack/run/docker.sock,gpu=tcp://10.0.0.5:2376"
  call regions
  [ "$status" -eq 0 ]
  [ "$(result)" = '{"regions":["local","orb","gpu"]}' ]
}

@test "refuses host forms it doesn't support" {
  for hosts in "a=ssh://-oProxyCommand=touch" "a=ssh://user@host:22/path" "a=tcp://host" "a=http://host:80" \
    "a=unix:///run/../docker.sock" "a=unix://relative" "a=tcp://host:2376;id" "-a=unix:///x" "a" \
    "a=unix:///x,a=unix:///y" ","; do
    export DOCKER_PROVIDER_HOSTS="$hosts"
    call regions
    [ "$status" -eq 1 ] || {
      echo "accepted $hosts"
      return 1
    }
  done
}

@test "sizes default and can be set" {
  call sizes
  [ "$(result)" = '{"sizes":["1cpu-1g","2cpu-4g","4cpu-8g"]}' ]
  export DOCKER_PROVIDER_SIZES="tiny=0.5:512m,big=8:32g"
  call sizes
  [ "$(result)" = '{"sizes":["tiny","big"]}' ]
}

@test "refuses sizes it can't apply" {
  for sizes in "x=0:1g" "x=1:1t" "x=1" "x=a:1g" "x=1:0g" "x=1:1g,x=2:2g" "-x=1:1g"; do
    export DOCKER_PROVIDER_SIZES="$sizes"
    call sizes
    [ "$status" -eq 1 ] || {
      echo "accepted $sizes"
      return 1
    }
  done
}

# The shell syntax in this test's values is meant literally.
# shellcheck disable=SC2016
@test "create passes every value as its own argument" {
  inspect running 172.17.0.2
  call create '{"region":"local","template":{"image":"ghcr.io/acme/dev:1","size":"2cpu-4g","arch":"arm64"},
    "labels":{"tidepool.vm":"vm 1; rm -rf /","tidepool.installation":"$(id)"},
    "user_data":"#cloud-config\n$(touch /tmp/pwned) `id`\n",
    "volumes":[{"kind":"home","mount_path":"/home/dev"}]}'
  [ "$status" -eq 0 ]
  [[ $(result) =~ ^\{\"instance_id\":\"local:tpi-[0-9a-f]{16}\",\"addresses\":\{\"private\":\[\"172.17.0.2\"\]\}\}$ ]]
  local create
  create=$(grep '^create|' "$FAKE/calls")
  [[ $create == *"|--label|tidepool.vm=vm 1; rm -rf /|"* ]]
  [[ $create == *'|--label|tidepool.installation=$(id)|'* ]]
  [[ $create == *"|--label|tidepool.docker.kind=instance|"* ]]
  [[ $create == *"|--cpus|2|--memory|4g|--platform|linux/arm64|"* ]]
  [[ $create == *"|--sysctl|net.ipv4.ip_unprivileged_port_start=23|"* ]]
  [[ $create == *"|--mount|type=volume,dst=/home/dev|"* ]]
  [[ $create == *"|--|ghcr.io/acme/dev:1" ]]
  [[ $create != *"--runtime"* && $create != *"--privileged"* && $create != *"--network"* ]]
  # The user-data is copied in as a file, as it came.
  [ "$(cat "$FAKE/cp/user-data")" = "$(printf '#cloud-config\n$(touch /tmp/pwned) `id`')" ]
  grep -q '^cp|-|tpi-[0-9a-f]*:/etc/$' "$FAKE/calls"
  root_owned
  grep -q '^start|--|tpi-' "$FAKE/calls"
}

@test "create defaults to the first region and size" {
  inspect running
  call create '{"template":{"image":"img"}}'
  [ "$status" -eq 0 ]
  [[ $(result) == *'"private":[]'* ]]
  grep -q '^create|.*|--cpus|1|--memory|1g|--sysctl|net.ipv4.ip_unprivileged_port_start=23|--|img$' "$FAKE/calls"
  # No user-data, nothing to copy.
  run ! grep -q '^cp|' "$FAKE/calls"
}

@test "create mounts volumes by id" {
  export DOCKER_PROVIDER_BIND_ROOT=/srv/tidepool
  echo tpv-00000000000000aa >"$FAKE/volumes"
  echo present >"$FAKE/run"
  inspect running
  call create '{"template":{"image":"img"},"volumes":[{"id":"local:tpv-00000000000000aa","kind":"home","mount_path":"/home"},
    {"id":"local:tpb-00000000000000bb","kind":"data","mount_path":"/workspace"}]}'
  [ "$status" -eq 0 ]
  grep -q '|--mount|type=volume,src=tpv-00000000000000aa,dst=/home|--mount|type=bind,src=/srv/tidepool/tpb-00000000000000bb,dst=/workspace|' "$FAKE/calls"
  grep -q '^run|.*|--mount|type=bind,src=/srv/tidepool,dst=/root-dir|busybox:1.37@sha256:[0-9a-f]*|sh|-c|.*|sh|/root-dir/tpb-00000000000000bb$' "$FAKE/calls"
}

@test "a missing bind folder isn't mounted" {
  export DOCKER_PROVIDER_BIND_ROOT=/srv/tidepool
  call create '{"template":{"image":"img"},"volumes":[{"id":"local:tpb-00000000000000bb","mount_path":"/workspace"}]}'
  [ "$status" -eq 1 ]
  [[ $output == *"there is no volume"* ]]
}

@test "failing to look for a volume is a failure, not a missing volume" {
  export DOCKER_PROVIDER_BIND_ROOT=/srv/tidepool FAKE_FAIL="run volume"
  call snapshot-create '{"volume":{"id":"local:tpb-00000000000000bb"}}'
  [ "$status" -eq 73 ]
  [[ $output == *"looking for the folder tpb-00000000000000bb failed"* ]]
  call volume-delete '{"volume":{"id":"local:tpv-00000000000000aa"}}'
  [ "$status" -eq 1 ]
  [[ $output == *"listing the volumes failed"* ]]
}

@test "create refuses what it can't use" {
  export DOCKER_PROVIDER_HOSTS="local=unix:///a.sock,other=unix:///b.sock"
  for body in '{"template":{}}' \
    '{"template":{"image":"-v/:/host"}}' \
    '{"template":{"image":"a/../b"}}' \
    '{"template":{"image":"img","size":"huge"}}' \
    '{"template":{"image":"img","arch":"riscv"}}' \
    '{"template":{"image":"img"},"region":"mars"}' \
    '{"template":{"image":"img"},"labels":{"bad key":"x"}}' \
    '{"template":{"image":"img"},"labels":{"tidepool.docker.kind":"helper"}}' \
    '{"template":{"image":"img"},"labels":{"a":"line\nbreak"}}' \
    '{"template":{"image":"img"},"labels":{"a":1}}' \
    '{"template":{"image":"img"},"volumes":[{"mount_path":"relative"}]}' \
    '{"template":{"image":"img"},"volumes":[{"mount_path":"/a/../b"}]}' \
    '{"template":{"image":"img"},"volumes":[{"mount_path":"/a,src=/"}]}' \
    '{"template":{"image":"img"},"volumes":[{"id":"vol-1","mount_path":"/a"}]}' \
    '{"template":{"image":"img"},"volumes":[{"id":"other:tpv-00000000000000aa","mount_path":"/a"}]}' \
    '{"template":{"image":"img"},"volumes":[{"id":"local:tpv-00000000000000aa","mount_path":"/a"}]}'; do
    call create "$body"
    [ "$status" -eq 1 ] || {
      echo "accepted $body"
      return 1
    }
  done
  run ! grep -q '^create|' "$FAKE/calls"
}

@test "create removes a container it couldn't start" {
  export FAKE_FAIL=start
  call create '{"template":{"image":"img"}}'
  [ "$status" -eq 1 ]
  [[ $output == *"removing the half-made container"* ]]
  grep -q '^rm|--force|--volumes|--|tpi-' "$FAKE/calls"
}

@test "provider options choose among what the operator allows" {
  export DOCKER_PROVIDER_RUNTIMES="runc,runsc,sysbox-runc,privileged"
  export DOCKER_PROVIDER_NETWORKS="tidepool,dev"
  export DOCKER_PROVIDER_AGENT_BINARY=/opt/tidepool/agent
  inspect running
  call create '{"template":{"image":"img","provider_options":{"runtime":"sysbox-runc","network":"dev","agent":"mounted"}}}'
  [ "$status" -eq 0 ]
  local create
  create=$(grep '^create|' "$FAKE/calls")
  [[ $create == *"|--runtime|sysbox-runc|--network|dev|"* ]]
  [[ $create == *"|--init|--mount|type=bind,src=/opt/tidepool/agent,dst=/usr/local/bin/tidepool,readonly|--entrypoint|/usr/local/bin/tidepool|--|img|agent|--user-data|/etc/tidepool/user-data" ]]
  : >"$FAKE/calls"
  call create '{"template":{"image":"img","provider_options":{"runtime":"privileged"}}}'
  [ "$status" -eq 0 ]
  grep -q '|--privileged|' "$FAKE/calls"
}

@test "a mounted agent reads the user-data the script copies in, and a prebaked image runs its own entrypoint" {
  export DOCKER_PROVIDER_AGENT_BINARY=/opt/tidepool/agent
  inspect running
  call create '{"template":{"image":"img","provider_options":{"agent":"mounted"}}}'
  [ "$status" -eq 0 ]
  local create
  create=$(grep '^create|' "$FAKE/calls")
  [[ $create == *"|--entrypoint|/usr/local/bin/tidepool|--|img|agent|--user-data|/etc/tidepool/user-data" ]]
  : >"$FAKE/calls"
  call create '{"template":{"image":"img"}}'
  [ "$status" -eq 0 ]
  create=$(grep '^create|' "$FAKE/calls")
  [[ $create == *"|--|img" ]]
  [[ $create != *"--entrypoint"* ]]
}

@test "the runtime defaults to the operator's first" {
  export DOCKER_PROVIDER_RUNTIMES="runsc,runc"
  inspect running
  call create '{"template":{"image":"img"}}'
  [ "$status" -eq 0 ]
  grep -q '|--runtime|runsc|' "$FAKE/calls"
}

@test "provider options refuse what the operator doesn't allow" {
  for options in '{"runtime":"privileged"}' '{"runtime":"sysbox-runc"}' '{"network":"host"}' '{"storage":"bind"}' \
    '{"storage":"tmpfs"}' '{"agent":"mounted"}' '{"agent":"curl"}' '{"color":"blue"}' '{"runtime":1}'; do
    call create "{\"template\":{\"image\":\"img\",\"provider_options\":$options}}"
    [ "$status" -eq 1 ] || {
      echo "accepted $options"
      return 1
    }
    [[ $output == *"provider_options"* ]]
  done
  export DOCKER_PROVIDER_RUNTIMES="runc,kata"
  call create '{"template":{"image":"img"}}'
  [ "$status" -eq 1 ]
  [[ $output == *"DOCKER_PROVIDER_RUNTIMES"* ]]
  export DOCKER_PROVIDER_RUNTIMES="runc" DOCKER_PROVIDER_NETWORKS="ok,-bad"
  call create '{"template":{"image":"img","provider_options":{"network":"-bad"}}}'
  [ "$status" -eq 1 ]
}

@test "status reports the container's state" {
  echo abc >"$FAKE/ps"
  for pair in running:running exited:stopped paused:stopped dead:stopped created:pending restarting:pending; do
    inspect "${pair%%:*}" 10.0.0.9
    call status "{\"instance_id\":\"$ID\"}"
    [ "$status" -eq 0 ]
    [ "$(result)" = "{\"state\":\"${pair#*:}\",\"addresses\":{\"private\":[\"10.0.0.9\"]}}" ]
  done
  # A fixed whole line: grep implementations read a ^ or $ inside a
  # pattern differently.
  grep -qxF 'ps|--all|--quiet|--no-trunc|--filter|name=^tpi-0123456789abcdef$|--filter|label=tidepool.docker.kind=instance' "$FAKE/calls"
}

@test "a missing container is gone" {
  call status "{\"instance_id\":\"$ID\"}"
  [ "$status" -eq 0 ]
  [ "$(result)" = '{"state":"gone"}' ]
}

@test "ids must be ones the provider made" {
  for id in i-0 "local:tpv-0123456789abcdef" "local:tpi-0123" "mars:tpi-0123456789abcdef" "local:tpi-0123456789abcdef;x"; do
    call status "{\"instance_id\":\"$id\"}"
    [ "$status" -eq 1 ] || {
      echo "accepted $id"
      return 1
    }
  done
  call status '{}'
  [ "$status" -eq 1 ]
}

@test "start and stop need the container" {
  call start "{\"instance_id\":\"$ID\"}"
  [ "$status" -eq 1 ]
  call stop "{\"instance_id\":\"$ID\"}"
  [ "$status" -eq 1 ]
  echo abc >"$FAKE/ps"
  inspect exited
  call stop "{\"instance_id\":\"$ID\"}"
  [ "$status" -eq 0 ]
  call start "{\"instance_id\":\"$ID\"}"
  [ "$status" -eq 0 ]
  grep -q '^stop|--|tpi-0123456789abcdef$' "$FAKE/calls"
  grep -q '^start|--|tpi-0123456789abcdef$' "$FAKE/calls"
}

@test "start copies its user-data in before the container starts" {
  echo abc >"$FAKE/ps"
  inspect exited
  call start "{\"instance_id\":\"$ID\",\"user_data\":\"#cloud-config\\nfresh\\n\"}"
  [ "$status" -eq 0 ]
  [ "$(result)" = '{"user_data_delivered":true}' ]
  [ "$(cat "$FAKE/cp/user-data")" = "$(printf '#cloud-config\nfresh')" ]
  [ "$(stat -c %a "$FAKE/cp/user-data" 2>/dev/null || stat -f %Lp "$FAKE/cp/user-data")" = 600 ]
  # The copy comes before the start, and the call's folder keeps nothing.
  [ "$(grep -n '^cp|' "$FAKE/calls" | cut -d: -f1)" -lt "$(grep -n '^start|' "$FAKE/calls" | cut -d: -f1)" ]
  grep -q '^cp|-|tpi-0123456789abcdef:/etc/$' "$FAKE/calls"
  root_owned
  # Without user-data there is nothing to deliver.
  : >"$FAKE/calls"
  call start "{\"instance_id\":\"$ID\"}"
  [ "$status" -eq 0 ]
  [ "$(result)" = '{}' ]
  run ! grep -q '^cp|' "$FAKE/calls"
}

@test "start fails when its user-data can't be copied" {
  echo abc >"$FAKE/ps"
  inspect exited
  export FAKE_FAIL=cp
  call start "{\"instance_id\":\"$ID\",\"user_data\":\"#cloud-config\\n\"}"
  [ "$status" -eq 1 ]
  run ! grep -q '^start|' "$FAKE/calls"
}

@test "start resumes a paused container" {
  echo abc >"$FAKE/ps"
  inspect paused
  call start "{\"instance_id\":\"$ID\"}"
  [ "$status" -eq 0 ]
  grep -q '^unpause|--|tpi-0123456789abcdef$' "$FAKE/calls"
  run ! grep -q '^start|' "$FAKE/calls"
}

@test "destroy removes the container and its scratch volumes, once" {
  call destroy "{\"instance_id\":\"$ID\"}"
  [ "$status" -eq 0 ]
  run ! grep -q '^rm|' "$FAKE/calls"
  echo abc >"$FAKE/ps"
  call destroy "{\"instance_id\":\"$ID\"}"
  [ "$status" -eq 0 ]
  grep -q '^rm|--force|--volumes|--|tpi-0123456789abcdef$' "$FAKE/calls"
}

@test "a docker failure is a failure" {
  export FAKE_FAIL=ps
  call status "{\"instance_id\":\"$ID\"}"
  [ "$status" -eq 1 ]
  [[ $output == *"fake docker: ps failed"* ]]
}

@test "list finds the labeled instances on every host" {
  export DOCKER_PROVIDER_HOSTS="a=unix:///a.sock,b=unix:///b.sock"
  echo abc >"$FAKE/ps"
  inspect running
  call list '{"labels":{"tidepool.installation":"prod"}}'
  [ "$status" -eq 0 ]
  [ "$(result)" = '{"instances":[{"instance_id":"a:tpi-0123456789abcdef","state":"running","labels":{"a":"1"}},{"instance_id":"b:tpi-0123456789abcdef","state":"running","labels":{"a":"1"}}]}' ]
  [ "$(grep -c '^ps|.*|--filter|label=tidepool.docker.kind=instance|--filter|label=tidepool.installation=prod$' "$FAKE/calls")" -eq 2 ]
  grep -q '^host=unix:///b.sock ' "$FAKE/env"
}

@test "list with nothing found" {
  call list '{"labels":{"tidepool.installation":"prod"}}'
  [ "$status" -eq 0 ]
  [ "$(result)" = '{"instances":[]}' ]
}

@test "volumes are named volumes or folders under the bind root" {
  call volume-create '{"labels":{"tidepool.installation":"prod"}}'
  [ "$status" -eq 0 ]
  [[ $(result) =~ ^\{\"volume_id\":\"local:tpv-[0-9a-f]{16}\"\}$ ]]
  grep -q '^volume|create|--label|tidepool.installation=prod|--label|tidepool.docker.kind=volume|--|tpv-' "$FAKE/calls"

  export DOCKER_PROVIDER_BIND_ROOT=/srv/tidepool
  call volume-create '{"template":{"provider_options":{"storage":"bind"}}}'
  [ "$status" -eq 0 ]
  [[ $(result) =~ ^\{\"volume_id\":\"local:tpb-[0-9a-f]{16}\"\}$ ]]
  # shellcheck disable=SC2016 # the inner shell's arguments.
  grep -q '^run|--rm|--network|none|--label|tidepool.docker.kind=helper|--cap-drop|ALL|--cap-add|CHOWN|--cap-add|DAC_OVERRIDE|--cap-add|FOWNER|--cap-add|FSETID|--security-opt|no-new-privileges|--pids-limit|64|--memory|256m|--mount|type=bind,src=/srv/tidepool,dst=/root-dir|busybox:1.37@sha256:[0-9a-f]*|sh|-c|mkdir -m 0700 "$1" || \[ -d "$1" ]|sh|/root-dir/tpb-' "$FAKE/calls"
}

@test "exit 73 only when nothing was made" {
  # The create failed and the volume is there, or Docker can't say.
  echo "*" >"$FAKE/volumes"
  FAKE_FAIL=volume:create call volume-create '{}'
  [ "$status" -eq 1 ]
  rm "$FAKE/volumes"
  FAKE_FAIL=volume call volume-create '{}'
  [ "$status" -eq 1 ]
  # What a failed copy leaves and can't be removed stays.
  echo tpv-00000000000000aa >"$FAKE/volumes"
  FAKE_FAIL="run volume:rm" call snapshot-create '{"volume":{"id":"local:tpv-00000000000000aa"}}'
  [ "$status" -eq 1 ]
  printf '%s\n' tps-00000000000000cc "* volume" >"$FAKE/volumes"
  FAKE_FAIL="run volume:rm" call volume-from-snapshot '{"snapshot_id":"local:tps-00000000000000cc"}'
  [ "$status" -eq 1 ]
  # Another mode's failure is an ordinary one.
  call volume-delete '{"volume":{"id":"bad"}}'
  [ "$status" -eq 1 ]
}

@test "a delete without an id goes by the labels" {
  export DOCKER_PROVIDER_HOSTS="a=unix:///a.sock,b=unix:///b.sock"
  call volume-delete '{"region":"b","volume":{"kind":"home"},"labels":{"tidepool.installation":"prod","tidepool.volume":"v1"}}'
  [ "$status" -eq 0 ]
  [ "$(result)" = '{}' ]
  run ! grep -q '^volume|rm|' "$FAKE/calls"
  printf '%s\n' tpv-00000000000000aa tpv-00000000000000ab tps-00000000000000cc >"$FAKE/volumes"
  : >"$FAKE/calls"
  call volume-delete '{"region":"b","labels":{"tidepool.installation":"prod","tidepool.volume":"v1","other":"x"}}'
  [ "$status" -eq 0 ]
  printf '%s\n' 'volume|ls|--quiet|--filter|label=tidepool.docker.kind=volume|--filter|label=tidepool.installation=prod|--filter|label=tidepool.volume=v1' \
    'volume|rm|--|tpv-00000000000000aa' 'volume|rm|--|tpv-00000000000000ab' | diff - "$FAKE/calls"
  grep -q 'host=unix:///b.sock' "$FAKE/env"
  run ! grep -q 'host=unix:///a.sock' "$FAKE/env"
  : >"$FAKE/calls"
  call snapshot-delete '{"region":"a","labels":{"tidepool.installation":"prod","tidepool.snapshot":"s1","tidepool.volume":"v1"}}'
  [ "$status" -eq 0 ]
  printf '%s\n' 'volume|ls|--quiet|--filter|label=tidepool.docker.kind=snapshot|--filter|label=tidepool.installation=prod|--filter|label=tidepool.snapshot=s1' \
    'volume|rm|--|tps-00000000000000cc' | diff - "$FAKE/calls"
}

@test "a delete without an id lists nothing unless it has both labels and its host" {
  echo tpv-00000000000000aa >"$FAKE/volumes"
  for body in '{"labels":{"tidepool.installation":"prod","tidepool.volume":"v1"}}' \
    '{"region":"local"}' \
    '{"region":"local","labels":[]}' \
    '{"region":"local","labels":{"tidepool.installation":"prod"}}' \
    '{"region":"local","labels":{"tidepool.volume":"v1"}}' \
    '{"region":"local","labels":{"tidepool.installation":"","tidepool.volume":"v1"}}' \
    '{"region":"local","labels":{"tidepool.installation":"prod","tidepool.volume":""}}' \
    '{"region":"local","labels":{"tidepool.installation":"prod","tidepool.volume":1}}' \
    '{"region":"local","labels":{"tidepool.installation":"prod","tidepool.volume":"v1\n"}}' \
    '{"region":"gone","labels":{"tidepool.installation":"prod","tidepool.volume":"v1"}}'; do
    call volume-delete "$body"
    [ "$status" -eq 1 ] || {
      echo "accepted $body"
      return 1
    }
    [ -z "$(result)" ]
  done
  [[ $output == *'the host "gone" can'"'"'t be looked for, since DOCKER_PROVIDER_HOSTS doesn'"'"'t name it: add it back'* ]]
  call snapshot-delete '{"region":"local","labels":{"tidepool.installation":"prod","tidepool.volume":"v1"}}'
  [ "$status" -eq 1 ]
  [ ! -s "$FAKE/calls" ]
}

@test "a delete without an id lists nothing when reading a label fails" {
  echo tpv-00000000000000aa >"$FAKE/volumes"
  real=$(command -v jq)
  for broken in .volume.id .region tidepool.installation tidepool.volume; do
    # shellcheck disable=SC2016 # the inner shell's arguments.
    printf '#!/bin/bash\nfor a in "$@"; do [[ $a != *"%s"* ]] || { echo cut; exit 2; }; done\nexec "%s" "$@"\n' "$broken" "$real" >"$FAKE/bin/jq"
    chmod +x "$FAKE/bin/jq"
    call volume-delete '{"region":"local","labels":{"tidepool.installation":"prod","tidepool.volume":"v1"}}'
    [ "$status" -eq 1 ]
  done
  [ ! -s "$FAKE/calls" ]
}

@test "a delete without an id deletes only what has this provider's names" {
  printf '%s\n' "tpv-00000000000000aa" "precious volume" >"$FAKE/volumes"
  call volume-delete '{"region":"local","labels":{"tidepool.installation":"prod","tidepool.volume":"v1"}}'
  [ "$status" -eq 1 ]
  [[ $output == *'the volume "precious"'* ]]
  run ! grep -q '^volume|rm|' "$FAKE/calls"
  for FAKE_FAIL in volume:ls volume:rm; do
    export FAKE_FAIL
    echo tpv-00000000000000aa >"$FAKE/volumes"
    call volume-delete '{"region":"local","labels":{"tidepool.installation":"prod","tidepool.volume":"v1"}}'
    [ "$status" -eq 1 ]
  done
}

@test "a bind folder is found again by its name" {
  export DOCKER_PROVIDER_BIND_ROOT=/srv/tidepool
  labels='"labels":{"tidepool.installation":"prod","tidepool.volume":"v1"}'
  for _ in 1 2; do
    call volume-create "{$labels,\"template\":{\"provider_options\":{\"storage\":\"bind\"}}}"
    [ "$status" -eq 0 ]
    # The first 16 digits of the SHA-256 of "prod\nv1".
    [ "$(result)" = '{"volume_id":"local:tpb-d1b7c48789d299bf"}' ]
  done
  : >"$FAKE/calls"
  echo present >"$FAKE/run"
  call volume-delete "{\"region\":\"local\",$labels}"
  [ "$status" -eq 0 ]
  grep -q '|find|/v|-mindepth|1|-delete$' "$FAKE/calls"
  grep -q '|rmdir|/root-dir/tpb-d1b7c48789d299bf$' "$FAKE/calls"
  # One that a container still mounts, such as a copy that still runs, stays.
  echo abc >"$FAKE/ps"
  call volume-delete "{\"region\":\"local\",$labels}"
  [ "$status" -eq 1 ]
  # Docker can't say whether there is one.
  FAKE_FAIL=run call volume-delete "{\"region\":\"local\",$labels}"
  [ "$status" -eq 1 ]
  # Another volume's folder has another name.
  call volume-create '{"labels":{"tidepool.installation":"prod","tidepool.volume":"v2"},"template":{"provider_options":{"storage":"bind"}}}'
  [[ $(result) != *tpb-d1b7c48789d299bf* ]]
}

@test "a create whose labels can't all be read makes nothing" {
  real=$(command -v jq)
  printf '#!/bin/bash\n[[ "$*" != *labels*to_entries*u0000* ]] || { printf "a\\0b\\0"; exit 2; }\nexec "%s" "$@"\n' "$real" >"$FAKE/bin/jq"
  chmod +x "$FAKE/bin/jq"
  call volume-create '{"labels":{"a":"b","tidepool.volume":"v1"}}'
  [ "$status" -eq 73 ]
  [ ! -s "$FAKE/calls" ]
}

@test "a volume that can't be made is a failure" {
  export FAKE_FAIL=volume:create
  call volume-create '{}'
  [ "$status" -eq 73 ]
  [[ $output == *"making the volume tpv-"*" failed"* ]]
  [[ $output != *volume_id* ]]

  export DOCKER_PROVIDER_BIND_ROOT=/srv/tidepool FAKE_FAIL=run
  call volume-create '{"template":{"provider_options":{"storage":"bind"}}}'
  [ "$status" -eq 1 ]
  [[ $output == *"making the folder tpb-"*" failed"* ]]
  [[ $output != *volume_id* ]]
}

@test "a restore makes its volume before it copies" {
  echo tps-00000000000000cc >"$FAKE/volumes"
  export FAKE_FAIL=volume:create
  call volume-from-snapshot '{"snapshot_id":"local:tps-00000000000000cc","labels":{"tidepool.installation":"prod"}}'
  [ "$status" -eq 73 ]
  [[ $output == *"making the volume tpv-"*" failed"* ]]
  grep -q '^volume|create|--label|tidepool.installation=prod|--label|tidepool.docker.kind=volume|--|tpv-' "$FAKE/calls"
  run ! grep -q '^run|' "$FAKE/calls"

  export DOCKER_PROVIDER_BIND_ROOT=/srv/tidepool FAKE_FAIL=run
  call volume-from-snapshot '{"snapshot_id":"local:tps-00000000000000cc","template":{"provider_options":{"storage":"bind"}}}'
  [ "$status" -eq 1 ]
  [[ $output == *"making the folder tpb-"*" failed"* ]]
  run ! grep -q '|tar|' "$FAKE/calls"
}

@test "a bind mount needs a good root wherever it is made" {
  # volume_mount is reached only after the root was checked, so it is
  # tested on its own, with the script's functions loaded.
  run bash -c 'source "$1"; volume_mount tpb-00000000000000bb /x' _ "$provider"
  [ "$status" -eq 1 ]
  [[ $output == *"DOCKER_PROVIDER_BIND_ROOT"* ]]
  run env DOCKER_PROVIDER_BIND_ROOT=/srv/tidepool bash -c 'source "$1"; volume_mount tpb-00000000000000bb /x readonly' _ "$provider"
  [ "$status" -eq 0 ]
  [ "$output" = "type=bind,src=/srv/tidepool/tpb-00000000000000bb,dst=/x,readonly" ]
}

@test "labels and options can't hold control characters" {
  for body in '{"labels":{"a":"x\u0000b"}}' '{"labels":{"a\u0000b":"x"}}' '{"labels":{"a":"\u001b[31m"}}' \
    '{"labels":{"a":"\u007f"}}' '{"template":{"provider_options":{"runtime":"runc\u0000storage"}}}' \
    '{"template":{"provider_options":{"storage\n":"volume"}}}' '{"template":{"provider_options":{"network":"a\tb"}}}'; do
    call volume-create "$body"
    [ "$status" -eq 73 ] || {
      echo "accepted $body"
      return 1
    }
    [[ $output == *"without control characters"* ]]
  done
  run ! grep -q '^volume|create|' "$FAKE/calls"
  # A message that quotes a value shows its control characters as '?'.
  call create '{"template":{"image":"img","size":"a\u001b[2Jb"}}'
  [ "$status" -eq 1 ]
  [[ $output == *'no size named "a?[2Jb"'* ]]
}

@test "bind storage refuses a bad root" {
  export DOCKER_PROVIDER_BIND_ROOT=/srv/../etc
  call volume-create '{"template":{"provider_options":{"storage":"bind"}}}'
  [ "$status" -eq 73 ]
}

@test "volume-delete removes what exists" {
  call volume-delete '{"volume":{"id":"local:tpv-00000000000000aa"}}'
  [ "$status" -eq 0 ]
  run ! grep -q '^volume|rm|' "$FAKE/calls"
  echo tpv-00000000000000aa >"$FAKE/volumes"
  call volume-delete '{"volume":{"id":"local:tpv-00000000000000aa"}}'
  [ "$status" -eq 0 ]
  grep -q '^volume|rm|--|tpv-00000000000000aa$' "$FAKE/calls"
  export DOCKER_PROVIDER_BIND_ROOT=/srv/tidepool
  echo present >"$FAKE/run"
  call volume-delete '{"volume":{"id":"local:tpb-00000000000000bb"}}'
  [ "$status" -eq 0 ]
  grep -qxF 'ps|--all|--quiet|--filter|volume=/srv/tidepool/tpb-00000000000000bb' "$FAKE/calls"
  grep -q '|--mount|type=bind,src=/srv/tidepool/tpb-00000000000000bb,dst=/v|busybox:[^|]*|find|/v|-mindepth|1|-delete$' "$FAKE/calls"
  grep -q '|--mount|type=bind,src=/srv/tidepool,dst=/root-dir|busybox:[^|]*|rmdir|/root-dir/tpb-00000000000000bb$' "$FAKE/calls"
  run ! grep -q 'rm|-rf' "$FAKE/calls"
  call volume-delete '{"volume":{"id":"local:tps-00000000000000cc"}}'
  [ "$status" -eq 1 ]
  call volume-delete '{}'
  [ "$status" -eq 1 ]
}

@test "a bind folder in use or already gone isn't removed" {
  export DOCKER_PROVIDER_BIND_ROOT=/srv/tidepool
  call volume-delete '{"volume":{"id":"local:tpb-00000000000000bb"}}'
  [ "$status" -eq 0 ]
  run ! grep -qE '[|](find|rmdir)[|]' "$FAKE/calls"
  echo present >"$FAKE/run"
  echo abc >"$FAKE/ps"
  call volume-delete '{"volume":{"id":"local:tpb-00000000000000bb"}}'
  [ "$status" -eq 1 ]
  [[ $output == *"mounted in a container"* ]]
  run ! grep -q '|find|' "$FAKE/calls"
}

@test "snapshots archive a volume into a snapshot volume" {
  echo tpv-00000000000000aa >"$FAKE/volumes"
  call snapshot-create '{"volume":{"id":"local:tpv-00000000000000aa"}}'
  [ "$status" -eq 0 ]
  [[ $(result) =~ ^\{\"snapshot_id\":\"local:tps-[0-9a-f]{16}\"\}$ ]]
  grep -q '^volume|create|--label|tidepool.docker.kind=snapshot|--|tps-' "$FAKE/calls"
  grep -q '^run|.*|--mount|type=volume,src=tpv-00000000000000aa,dst=/from,readonly|--mount|type=volume,src=tps-[0-9a-f]*,dst=/to|busybox:1.37@sha256:[0-9a-f]*|tar|-C|/from|-cf|/to/snapshot.tar|.$' "$FAKE/calls"
}

@test "a snapshot needs its volume" {
  call snapshot-create '{"volume":{"id":"local:tpv-00000000000000aa"}}'
  [ "$status" -eq 73 ]
  [[ $output == *"there is no volume"* ]]
}

@test "a volume or snapshot counts only with its kind label" {
  # Volumes of the right names that this script didn't make.
  printf '%s\n' "tpv-00000000000000aa other" "tps-00000000000000cc volume" >"$FAKE/volumes"
  inspect running
  call create '{"template":{"image":"img"},"volumes":[{"id":"local:tpv-00000000000000aa","mount_path":"/home"}]}'
  [ "$status" -eq 1 ]
  [[ $output == *"there is no volume local:tpv-00000000000000aa made by this provider"* ]]
  call snapshot-create '{"volume":{"id":"local:tpv-00000000000000aa"}}'
  [ "$status" -eq 73 ]
  [[ $output == *"there is no volume local:tpv-00000000000000aa made by this provider"* ]]
  call volume-from-snapshot '{"snapshot_id":"local:tps-00000000000000cc"}'
  [ "$status" -eq 73 ]
  [[ $output == *"there is no snapshot local:tps-00000000000000cc made by this provider"* ]]
  # Nothing was made, mounted or archived, and the checks named the kind.
  run ! grep -q '^create|\|^run|\|^volume|create|' "$FAKE/calls"
  grep -qxF 'volume|ls|--quiet|--filter|name=^tpv-00000000000000aa$|--filter|label=tidepool.docker.kind=volume' "$FAKE/calls"
  grep -qxF 'volume|ls|--quiet|--filter|name=^tps-00000000000000cc$|--filter|label=tidepool.docker.kind=snapshot' "$FAKE/calls"
}

@test "a failed archive leaves no snapshot" {
  echo tpv-00000000000000aa >"$FAKE/volumes"
  export FAKE_FAIL=run
  call snapshot-create '{"volume":{"id":"local:tpv-00000000000000aa"}}'
  [ "$status" -eq 73 ]
  grep -q '^volume|rm|--|tps-' "$FAKE/calls"
}

@test "volume-from-snapshot restores on the snapshot's host" {
  echo tps-00000000000000cc >"$FAKE/volumes"
  call volume-from-snapshot '{"snapshot_id":"local:tps-00000000000000cc","region":"local"}'
  [ "$status" -eq 0 ]
  [[ $(result) =~ ^\{\"volume_id\":\"local:tpv-[0-9a-f]{16}\"\}$ ]]
  grep -q '|--mount|type=volume,src=tps-00000000000000cc,dst=/from,readonly|--mount|type=volume,src=tpv-[0-9a-f]*,dst=/to|busybox:1.37@sha256:[0-9a-f]*|tar|-C|/to|-xf|/from/snapshot.tar$' "$FAKE/calls"

  export DOCKER_PROVIDER_HOSTS="local=unix:///a.sock,other=unix:///b.sock"
  call volume-from-snapshot '{"snapshot_id":"local:tps-00000000000000cc","region":"other"}'
  [ "$status" -eq 73 ]
  [[ $output == *"snapshots stay on their host"* ]]
}

@test "a failed restore removes the new volume" {
  # The snapshot, and the new volume of whatever name.
  printf '%s\n' tps-00000000000000cc "* volume" >"$FAKE/volumes"
  export FAKE_FAIL=run
  call volume-from-snapshot '{"snapshot_id":"local:tps-00000000000000cc"}'
  [ "$status" -eq 73 ]
  grep -q '^volume|rm|--|tpv-' "$FAKE/calls"
}

@test "snapshot-delete removes the snapshot volume" {
  echo tps-00000000000000cc >"$FAKE/volumes"
  call snapshot-delete '{"snapshot_id":"local:tps-00000000000000cc"}'
  [ "$status" -eq 0 ]
  grep -q '^volume|rm|--|tps-00000000000000cc$' "$FAKE/calls"
  call snapshot-delete '{"snapshot_id":"local:tpv-00000000000000cc"}'
  [ "$status" -eq 1 ]
}

@test "a tcp host needs client TLS" {
  export DOCKER_PROVIDER_HOSTS="remote=tcp://docker.example.com:2376"
  call status '{"instance_id":"remote:tpi-0123456789abcdef"}'
  [ "$status" -eq 1 ]
  [[ $output == *"needs client TLS"* ]]
  export DOCKER_PROVIDER_TLS_CA="ca pem"
  call status '{"instance_id":"remote:tpi-0123456789abcdef"}'
  [ "$status" -eq 1 ]
  [[ $output == *"go together"* ]]
}

@test "a tcp host gets the PEM settings as files" {
  export DOCKER_PROVIDER_HOSTS="remote=tcp://docker.example.com:2376"
  export DOCKER_PROVIDER_TLS_CA="ca pem" DOCKER_PROVIDER_TLS_CERT="cert pem" DOCKER_PROVIDER_TLS_KEY="key pem"
  call status '{"instance_id":"remote:tpi-0123456789abcdef"}'
  [ "$status" -eq 0 ]
  [[ $(head -1 "$FAKE/env") == "host=tcp://docker.example.com:2376 tls=1 certs=$TMPDIR/docker-tls "* ]]
  [ "$(cat "$TMPDIR/docker-tls/key.pem")" = "key pem" ]
  [ "$(stat -c %a "$TMPDIR/docker-tls/key.pem" 2>/dev/null || stat -f %Lp "$TMPDIR/docker-tls/key.pem")" = 600 ]
}

@test "a declared provider's DOCKER_CERT_PATH works for tcp" {
  export DOCKER_PROVIDER_HOSTS="remote=tcp://docker.example.com:2376" DOCKER_CERT_PATH=/etc/docker-certs
  call status '{"instance_id":"remote:tpi-0123456789abcdef"}'
  [ "$status" -eq 0 ]
  [[ $(head -1 "$FAKE/env") == *"tls=1 certs=/etc/docker-certs "* ]]
}

@test "an ssh host needs known hosts" {
  export DOCKER_PROVIDER_HOSTS="remote=ssh://deploy@build-1"
  call status '{"instance_id":"remote:tpi-0123456789abcdef"}'
  [ "$status" -eq 1 ]
  [[ $output == *"DOCKER_PROVIDER_SSH_KNOWN_HOSTS"* ]]
}

@test "an ssh host gets its own ssh config" {
  printf '#!/bin/sh\necho "real ssh $*"\n' >"$FAKE/bin/ssh"
  chmod +x "$FAKE/bin/ssh"
  export DOCKER_PROVIDER_HOSTS="remote=ssh://deploy@build-1"
  export DOCKER_PROVIDER_SSH_KNOWN_HOSTS="build-1 ssh-ed25519 AAAA" DOCKER_PROVIDER_SSH_KEY="private key"
  call status '{"instance_id":"remote:tpi-0123456789abcdef"}'
  [ "$status" -eq 0 ]
  [[ $(head -1 "$FAKE/env") == *" ssh=$TMPDIR/ssh/bin/ssh" ]]
  grep -q 'StrictHostKeyChecking yes' "$TMPDIR/ssh/config"
  grep -q "IdentityFile \"$TMPDIR/ssh/id\"" "$TMPDIR/ssh/config"
  [ "$(cat "$TMPDIR/ssh/id")" = "private key" ]
  run "$TMPDIR/ssh/bin/ssh" -T build-1
  [ "$output" = "real ssh -F $TMPDIR/ssh/config -T build-1" ]
}
