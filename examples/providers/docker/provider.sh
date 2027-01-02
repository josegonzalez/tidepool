#!/usr/bin/env bash
# Tidepool's Docker example provider (PRD §7.3.5): a script provider that
# runs each server as a container on one of its Docker hosts.
#
# Tidepool runs it as `provider.sh <mode>` with the request as JSON on
# stdin, and reads the response as JSON on stdout (§7.3.1). Every value
# from the request is data: it is read with jq, checked, and handed to
# docker as an argument of its own, never through eval or a shell string.
# Diagnostics go to stderr; exit 64 means the mode isn't supported, and
# `modes` lists those that are. A volume or snapshot that couldn't be made
# exits 73 when Docker wasn't asked to make it yet, so nothing was made;
# after any other failure Tidepool keeps it as lost, since it may exist.
#
# The operator's settings come from the provider's env (see README.md):
#   DOCKER_HOST                       the single host, region "local"
#   DOCKER_PROVIDER_HOSTS             name=url,... for several hosts
#   DOCKER_PROVIDER_SIZES             name=cpus:memory,... sizes
#   DOCKER_PROVIDER_RUNTIMES          the runtimes templates may choose (runc,runsc)
#   DOCKER_PROVIDER_NETWORKS          the networks templates may join (none)
#   DOCKER_PROVIDER_BIND_ROOT         the host folder bind storage lives in
#   DOCKER_PROVIDER_AGENT_BINARY      the agent on each host, for agent=mounted
#   DOCKER_PROVIDER_HELPER_IMAGE      the image volume work runs in
#   DOCKER_PROVIDER_TLS_CA, _CERT, _KEY  PEM client TLS for tcp:// hosts
#   DOCKER_PROVIDER_SSH_KEY           a private key for ssh:// hosts
#   DOCKER_PROVIDER_SSH_KNOWN_HOSTS   known_hosts lines for ssh:// hosts
#
# A template chooses among what the operator allows with its
# provider_options (template.provider_options in the request):
#   runtime   one of DOCKER_PROVIDER_RUNTIMES (default: the first)
#   storage   volume (default) or bind (needs DOCKER_PROVIDER_BIND_ROOT)
#   agent     prebaked (default) or mounted (needs DOCKER_PROVIDER_AGENT_BINARY)
#   network   one of DOCKER_PROVIDER_NETWORKS (default: Docker's bridge)
set -euo pipefail
umask 077

readonly EX_USAGE=64
readonly EX_CANTCREAT=73
# What the script supports, as modes answers it; main refuses the rest.
readonly MODES=(create start stop destroy status list
  volume-create volume-delete snapshot-create snapshot-delete volume-from-snapshot
  regions sizes modes)
readonly DEFAULT_SIZES="1cpu-1g=1:1g,2cpu-4g=2:4g,4cpu-8g=4:8g"
readonly DEFAULT_HELPER_IMAGE="busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"
readonly DEFAULT_RUNTIMES="runc,runsc"
# Where the agent finds the user-data the script copies in (§7.3.5).
readonly USER_DATA_DIR="/etc/tidepool"
readonly AGENT_PATH="/usr/local/bin/tidepool"
# The label marking what this provider made, and what it is.
readonly KIND_LABEL="tidepool.docker.kind"

readonly NAME_RE='^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
readonly HOSTNAME_RE='[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?'
readonly PORT_RE='[0-9]{1,5}'
readonly SAFE_PATH_RE='^/[A-Za-z0-9._/@+=-]{0,255}$'
readonly IMAGE_RE='^[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,255}$'
readonly LABEL_KEY_RE='^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$'
readonly HEX_RE='[0-9a-f]{16}'

# say MESSAGE...: writes a diagnostic to stderr. Messages can quote request
# values, so control characters become '?' and can't reach a log as such.
say() {
  local msg="$*"
  printf 'docker provider: %s\n' "${msg//[[:cntrl:]]/?}" >&2
}

# FAIL_STATUS is what die exits with: EX_CANTCREAT while a volume or
# snapshot is being made and Docker wasn't asked to make it yet. After
# that a failure can't say that nothing was made.
FAIL_STATUS=1

die() {
  say "$@"
  exit "$FAIL_STATUS"
}

unsupported() {
  say "$@"
  exit "$EX_USAGE"
}

# field FILTER: the request's value at FILTER, empty when null or absent.
# FILTER is always a constant of this script, never request data. A failed
# read isn't an empty value: it ends the script, or in $(...) where set -e
# doesn't apply, the caller adds || exit.
field() {
  jq -r "$1 // empty" <<<"$REQUEST" || die "reading the request failed"
}

random_hex() {
  od -An -N8 -tx1 /dev/urandom | tr -d ' \n'
}

# check_name WHAT VALUE: a region, size or network name.
check_name() {
  [[ $2 =~ $NAME_RE ]] || die "$1 \"$2\" must be 1-64 letters, digits, '.', '_' and '-', starting with a letter or digit"
}

# check_path WHAT VALUE: a clean absolute path of safe characters.
check_path() {
  local what=$1 p=$2
  [[ $p =~ $SAFE_PATH_RE ]] || die "$what must be an absolute path of letters, digits and . _ / @ + = -"
  case "$p" in
  / | */ | *//* | */./* | */../* | */. | */..) die "$what must be a clean absolute path other than /" ;;
  esac
}

check_image() {
  [[ $2 =~ $IMAGE_RE && $2 != *..* ]] || die "$1 must be 1-256 letters, digits and . _ : / @ + = -, starting with a letter or digit, without '..'"
}

# --- hosts (regions) ------------------------------------------------------

HOST_NAMES=()
HOST_URLS=()

# check_host_url NAME URL: the Docker host forms this provider supports.
check_host_url() {
  local name=$1 url=$2
  local unix_re='^unix:///[A-Za-z0-9._/-]+$'
  local ssh_re="^ssh://([A-Za-z0-9_][A-Za-z0-9._-]{0,31}@)?${HOSTNAME_RE}(:${PORT_RE})?\$"
  local tcp_re="^tcp://${HOSTNAME_RE}:${PORT_RE}\$"
  if [[ $url =~ $unix_re ]]; then
    [[ $url != *..* ]] || die "host $name: a unix socket path can't contain '..'"
  elif [[ $url =~ $ssh_re || $url =~ $tcp_re ]]; then
    :
  else
    die "host $name: \"$url\" must be unix:///path, ssh://[user@]host[:port] or tcp://host:port"
  fi
}

load_hosts() {
  local list entry name url
  if [[ -n ${DOCKER_PROVIDER_HOSTS:-} ]]; then
    list=$DOCKER_PROVIDER_HOSTS
  else
    list="local=${DOCKER_HOST:-unix:///var/run/docker.sock}"
  fi
  local IFS=,
  for entry in $list; do
    [[ $entry == *=* ]] || die "DOCKER_PROVIDER_HOSTS: \"$entry\" must be name=url"
    name=${entry%%=*}
    url=${entry#*=}
    check_name "the host name" "$name"
    check_host_url "$name" "$url"
    if [[ ${#HOST_NAMES[@]} -gt 0 ]] && in_list "$name" "${HOST_NAMES[@]}"; then
      die "DOCKER_PROVIDER_HOSTS names $name twice"
    fi
    HOST_NAMES+=("$name")
    HOST_URLS+=("$url")
  done
  [[ ${#HOST_NAMES[@]} -gt 0 ]] || die "DOCKER_PROVIDER_HOSTS names no host"
}

in_list() {
  local want=$1 v
  shift
  for v in "$@"; do
    [[ $v == "$want" ]] && return 0
  done
  return 1
}

# host_url REGION: prints the region's Docker host.
host_url() {
  local i
  for i in "${!HOST_NAMES[@]}"; do
    if [[ ${HOST_NAMES[$i]} == "$1" ]]; then
      printf '%s' "${HOST_URLS[$i]}"
      return 0
    fi
  done
  die "there is no Docker host named \"$1\"; the hosts are: ${HOST_NAMES[*]}"
}

# region_or_default: the request's region, or the first host.
region_or_default() {
  local r
  r=$(field .region) || exit
  if [[ -z $r ]]; then
    r=${HOST_NAMES[0]}
  fi
  check_name "the region" "$r"
  host_url "$r" >/dev/null
  printf '%s' "$r"
}

CONNECTED_URL=""

# connect REGION: makes dk talk to the region's host, setting up TLS or SSH
# from the provider's env in the call's own TMPDIR.
connect() {
  local region=$1 url
  url=$(host_url "$region")
  CONNECTED_URL=$url
  unset DOCKER_CONTEXT
  case "$url" in
  tcp://*) setup_tls ;;
  ssh://*) setup_ssh ;;
  esac
}

dk() {
  [[ -n $CONNECTED_URL ]] || die "internal error: no host connected"
  DOCKER_HOST=$CONNECTED_URL docker "$@"
}

work_dir() {
  local base=${TMPDIR:-}
  [[ -n $base && -d $base ]] || die "TMPDIR isn't set to a folder"
  [[ $base != *[[:cntrl:]\"\'\\]* ]] || die "TMPDIR has characters the provider can't use"
  printf '%s' "${base%/}"
}

TLS_READY=""
setup_tls() {
  [[ -z $TLS_READY ]] || return 0
  local ca=${DOCKER_PROVIDER_TLS_CA:-} cert=${DOCKER_PROVIDER_TLS_CERT:-} key=${DOCKER_PROVIDER_TLS_KEY:-}
  if [[ -n $ca || -n $cert || -n $key ]]; then
    [[ -n $ca && -n $cert && -n $key ]] || die "DOCKER_PROVIDER_TLS_CA, DOCKER_PROVIDER_TLS_CERT and DOCKER_PROVIDER_TLS_KEY go together"
    local dir
    dir="$(work_dir)/docker-tls"
    mkdir -p "$dir"
    printf '%s\n' "$ca" >"$dir/ca.pem"
    printf '%s\n' "$cert" >"$dir/cert.pem"
    printf '%s\n' "$key" >"$dir/key.pem"
    export DOCKER_CERT_PATH=$dir
  elif [[ -z ${DOCKER_CERT_PATH:-} ]]; then
    die "a tcp:// host needs client TLS: set DOCKER_PROVIDER_TLS_CA, DOCKER_PROVIDER_TLS_CERT and DOCKER_PROVIDER_TLS_KEY"
  fi
  export DOCKER_TLS_VERIFY=1
  TLS_READY=1
}

SSH_READY=""
setup_ssh() {
  [[ -z $SSH_READY ]] || return 0
  local known=${DOCKER_PROVIDER_SSH_KNOWN_HOSTS:-} key=${DOCKER_PROVIDER_SSH_KEY:-} real dir
  [[ -n $known ]] || die "an ssh:// host needs DOCKER_PROVIDER_SSH_KNOWN_HOSTS, the host keys to trust"
  real=$(command -v ssh) || die "ssh isn't installed"
  [[ $real =~ ^/[A-Za-z0-9._/-]+$ ]] || die "the ssh client's path has characters the provider can't use"
  dir="$(work_dir)/ssh"
  mkdir -p "$dir/bin"
  printf '%s\n' "$known" >"$dir/known_hosts"
  {
    printf 'Host *\n'
    printf '  UserKnownHostsFile "%s/known_hosts"\n' "$dir"
    printf '  GlobalKnownHostsFile none\n'
    printf '  StrictHostKeyChecking yes\n'
    printf '  BatchMode yes\n'
    if [[ -n $key ]]; then
      printf '  IdentityFile "%s/id"\n' "$dir"
      printf '  IdentitiesOnly yes\n'
    fi
  } >"$dir/config"
  if [[ -n $key ]]; then
    printf '%s\n' "$key" >"$dir/id"
  fi
  # ssh reads ~/.ssh from the user's home folder, not $HOME, so docker's
  # ssh transport gets a wrapper that names this call's own config.
  {
    printf '#!/bin/sh\n'
    printf "exec '%s' -F '%s/config' \"\$@\"\n" "$real" "$dir"
  } >"$dir/bin/ssh"
  chmod 0700 "$dir/bin/ssh"
  export PATH="$dir/bin:$PATH"
  SSH_READY=1
}

# --- sizes ----------------------------------------------------------------

SIZE_NAMES=()
SIZE_CPUS=()
SIZE_MEMORY=()

load_sizes() {
  local list=${DOCKER_PROVIDER_SIZES:-$DEFAULT_SIZES} entry name limits cpus mem
  local IFS=,
  for entry in $list; do
    [[ $entry == *=*:* ]] || die "DOCKER_PROVIDER_SIZES: \"$entry\" must be name=cpus:memory"
    name=${entry%%=*}
    limits=${entry#*=}
    cpus=${limits%%:*}
    mem=${limits#*:}
    check_name "the size name" "$name"
    [[ $cpus =~ ^[0-9]{1,4}(\.[0-9]{1,3})?$ && ! $cpus =~ ^0+(\.0*)?$ ]] || die "size $name: the CPUs \"$cpus\" must be a number above 0"
    [[ $mem =~ ^[1-9][0-9]{0,12}[bkmg]$ ]] || die "size $name: the memory \"$mem\" must be a number and b, k, m or g"
    if [[ ${#SIZE_NAMES[@]} -gt 0 ]] && in_list "$name" "${SIZE_NAMES[@]}"; then
      die "DOCKER_PROVIDER_SIZES names $name twice"
    fi
    SIZE_NAMES+=("$name")
    SIZE_CPUS+=("$cpus")
    SIZE_MEMORY+=("$mem")
  done
  [[ ${#SIZE_NAMES[@]} -gt 0 ]] || die "DOCKER_PROVIDER_SIZES names no size"
}

# size_index NAME: prints the index of the size.
size_index() {
  local i
  for i in "${!SIZE_NAMES[@]}"; do
    if [[ ${SIZE_NAMES[$i]} == "$1" ]]; then
      printf '%s' "$i"
      return 0
    fi
  done
  die "there is no size named \"$1\"; the sizes are: ${SIZE_NAMES[*]}"
}

# --- ids --------------------------------------------------------------------

# Ids are <region>:<name>, so a call that names only an id finds its host.
# Names are tpi- (instances), tpv- (named volumes), tpb- (bind-mounted
# folders) or tps- (snapshots), and 16 hex digits.
ID_REGION=""
ID_NAME=""

# parse_id WHAT ID PREFIXES: splits ID, whose name must start with one of
# PREFIXES (a regex alternation such as "tpv|tpb").
parse_id() {
  local what=$1 id=$2 prefixes=$3
  local re="^([A-Za-z0-9][A-Za-z0-9._-]{0,63}):((${prefixes})-${HEX_RE})\$"
  [[ $id =~ $re ]] || die "$what \"$id\" isn't an id this provider made"
  ID_REGION=${BASH_REMATCH[1]}
  ID_NAME=${BASH_REMATCH[2]}
  host_url "$ID_REGION" >/dev/null
}

# --- labels -------------------------------------------------------------------

# A jq test that . is an object of strings whose keys and values hold no
# control character, NUL included: the entries are read back NUL-separated,
# so a NUL inside one could shift a value into a key.
readonly JQ_STRING_MAP='type == "object" and all(to_entries[];
  (.value | type == "string") and ([.key, .value] | all(explode | all(. >= 32 and . != 127))))'

# load_labels: --label arguments for the request's labels, into LABEL_ARGS,
# and --filter arguments matching them, into FILTER_ARGS. Both can be
# empty, so they expand as ${X[@]+"${X[@]}"}, which bash before 4.4
# (macOS's /bin/bash) needs under set -u.
LABEL_ARGS=()
FILTER_ARGS=()
load_labels() {
  local key value count
  LABEL_ARGS=()
  FILTER_ARGS=()
  jq -e "(.labels // {}) | $JQ_STRING_MAP" <<<"$REQUEST" >/dev/null ||
    die "the request's labels must be an object of strings without control characters"
  while IFS= read -r -d '' key && IFS= read -r -d '' value; do
    [[ $key =~ $LABEL_KEY_RE ]] || die "the label \"$key\" must be letters, digits and . _ / -"
    [[ $key != tidepool.docker.* ]] || die "the label \"$key\" is the provider's own"
    [[ ${#value} -le 256 && $value != *[[:cntrl:]]* ]] || die "the label $key's value must be at most 256 characters without control characters"
    LABEL_ARGS+=(--label "$key=$value")
    FILTER_ARGS+=(--filter "label=$key=$value")
  done < <(jq -j '(.labels // {}) | to_entries[] | .key, "\u0000", .value, "\u0000"' <<<"$REQUEST")
  # What lacks a label isn't found by it later.
  count=$(jq '(.labels // {}) | length' <<<"$REQUEST") || die "reading the request's labels failed"
  [[ ${#LABEL_ARGS[@]} -eq $((2 * count)) ]] || die "reading the request's labels failed"
}

# --- template options ---------------------------------------------------------

OPT_RUNTIME=""
OPT_STORAGE="volume"
OPT_AGENT="prebaked"
OPT_NETWORK=""

# load_options reads template.provider_options, refusing names it doesn't
# know and values the operator's settings don't allow.
load_options() {
  local name value allowed count=0 want
  jq -e "(.template.provider_options // {}) | $JQ_STRING_MAP" <<<"$REQUEST" >/dev/null ||
    die "the template's provider_options must be an object of strings without control characters"
  allowed=$(allowed_runtimes)
  OPT_RUNTIME=${allowed%%,*}
  while IFS= read -r -d '' name && IFS= read -r -d '' value; do
    count=$((count + 1))
    case "$name" in
    runtime)
      in_csv "$value" "$allowed" || die "provider_options.runtime \"$value\" isn't allowed; the provider allows: $allowed"
      OPT_RUNTIME=$value
      ;;
    storage)
      case "$value" in
      volume) ;;
      bind)
        [[ -n ${DOCKER_PROVIDER_BIND_ROOT:-} ]] || die "provider_options.storage bind needs the provider's DOCKER_PROVIDER_BIND_ROOT"
        bind_root >/dev/null
        ;;
      *) die "provider_options.storage must be volume or bind" ;;
      esac
      OPT_STORAGE=$value
      ;;
    agent)
      case "$value" in
      prebaked) ;;
      mounted)
        [[ -n ${DOCKER_PROVIDER_AGENT_BINARY:-} ]] || die "provider_options.agent mounted needs the provider's DOCKER_PROVIDER_AGENT_BINARY"
        check_path DOCKER_PROVIDER_AGENT_BINARY "$DOCKER_PROVIDER_AGENT_BINARY"
        ;;
      *) die "provider_options.agent must be prebaked or mounted" ;;
      esac
      OPT_AGENT=$value
      ;;
    network)
      local networks=${DOCKER_PROVIDER_NETWORKS:-}
      if [[ -z $networks ]] || ! in_csv "$value" "$networks"; then
        die "provider_options.network \"$value\" isn't allowed; the provider allows: ${networks:-none}"
      fi
      check_name "provider_options.network" "$value"
      OPT_NETWORK=$value
      ;;
    *)
      die "provider_options.$name isn't an option of this provider; it has runtime, storage, agent and network"
      ;;
    esac
  done < <(jq -j '(.template.provider_options // {}) | to_entries[] | .key, "\u0000", .value, "\u0000"' <<<"$REQUEST")
  # One that wasn't read would count as not chosen.
  want=$(jq '(.template.provider_options // {}) | length' <<<"$REQUEST") || die "reading the template's provider_options failed"
  [[ $count -eq $want ]] || die "reading the template's provider_options failed"
}

# in_csv VALUE LIST: whether VALUE is an entry of the comma-separated LIST.
in_csv() {
  local want=$1 entry
  local IFS=,
  for entry in $2; do
    [[ $entry == "$want" ]] && return 0
  done
  return 1
}

# allowed_runtimes: the operator's runtimes, checked.
allowed_runtimes() {
  local list=${DOCKER_PROVIDER_RUNTIMES:-$DEFAULT_RUNTIMES} entry
  local IFS=,
  for entry in $list; do
    case "$entry" in
    runc | runsc | sysbox-runc | privileged) ;;
    *) die "DOCKER_PROVIDER_RUNTIMES: \"$entry\" must be runc, runsc, sysbox-runc or privileged" ;;
    esac
  done
  [[ -n $list ]] || die "DOCKER_PROVIDER_RUNTIMES names no runtime"
  printf '%s' "$list"
}

# --- settings -----------------------------------------------------------------

bind_root() {
  local root=${DOCKER_PROVIDER_BIND_ROOT:-}
  [[ -n $root ]] || die "bind storage needs DOCKER_PROVIDER_BIND_ROOT, the host folder volumes live in"
  check_path DOCKER_PROVIDER_BIND_ROOT "$root"
  printf '%s' "$root"
}

helper_image() {
  local image=${DOCKER_PROVIDER_HELPER_IMAGE:-$DEFAULT_HELPER_IMAGE}
  check_image DOCKER_PROVIDER_HELPER_IMAGE "$image"
  printf '%s' "$image"
}

# helper_run ARGS... -- COMMAND...: runs COMMAND in a throwaway container
# of the helper image, with docker run's ARGS, its output on stdout.
#
# The functions below can run where set -e doesn't apply (in an if or
# after !), so they check what they run themselves: a failure to reach
# Docker must never read as "not there".
helper_run() {
  local image
  image=$(helper_image) || exit 1
  # The helper copies files whose owners and modes come from inside a
  # server, so it keeps only the capabilities that needs: it can't make
  # device nodes, change its own ids or gain privileges, and its processes
  # and memory are capped.
  local -a args=(run --rm --network none --label "$KIND_LABEL=helper"
    --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID
    --security-opt no-new-privileges --pids-limit 64 --memory 256m)
  while [[ $# -gt 0 && $1 != -- ]]; do
    args+=("$1")
    shift
  done
  shift
  dk "${args[@]}" "$image" "$@"
}

# helper ARGS... -- COMMAND...: helper_run with its output on stderr, for
# the progress log.
helper() {
  helper_run "$@" >&2
}

# volume_mount NAME DEST [readonly]: the --mount value for a volume name.
volume_mount() {
  local name=$1 dest=$2 extra=${3:-} spec root
  case "$name" in
  tpv-*) spec="type=volume,src=$name,dst=$dest" ;;
  tpb-*)
    root=$(bind_root) || exit 1
    spec="type=bind,src=$root/$name,dst=$dest"
    ;;
  *) die "internal error: $name isn't a volume" ;;
  esac
  if [[ -n $extra ]]; then
    spec="$spec,$extra"
  fi
  printf '%s' "$spec"
}

# volume_exists NAME: whether the volume or folder exists. A named volume
# counts only with the kind label this script gives it, volume for tpv-
# and snapshot for tps-, so an id can't name another volume on the host.
# That the volume belongs to the caller is Tidepool's to check.
volume_exists() {
  local name=$1 out root kind=volume
  case "$name" in
  tpv-* | tps-*)
    if [[ $name == tps-* ]]; then
      kind=snapshot
    fi
    out=$(dk volume ls --quiet --filter "name=^${name}\$" --filter "label=$KIND_LABEL=$kind") ||
      die "listing the volumes failed"
    [[ -n $out ]]
    ;;
  tpb-*)
    root=$(bind_root) || exit 1
    # shellcheck disable=SC2016 # $1 is the inner shell's argument.
    out=$(helper_run --mount "type=bind,src=$root,dst=/root-dir" -- sh -c 'if [ -d "$1" ]; then echo present; fi' sh "/root-dir/$name") ||
      die "looking for the folder $name failed"
    [[ $out == present ]]
    ;;
  esac
}

# FOLDER_SH ACTION NAME [OWNER [older]]: the helper's script that makes, finds or
# drops the bind folder NAME in the bind root. It prints present, absent or
# why it leaves the folder alone. NAME.owner beside the folder, where no
# server can write, says whose it is. It is there before the folder, so
# that a folder without one isn't this script's, or is an older version's,
# which only an id may name: with older, none is fine, but one that is there
# must be OWNER's. The helper sees the mounts in the root.
readonly FOLDER_OWNER="Made by the Tidepool Docker provider for"
# shellcheck disable=SC2016 # the inner shell's variables.
readonly FOLDER_SH='set -eu
f=/root-dir/$2 r=/root-dir/$2.owner want=${3:-} older=${4:-} known= new=
refuse() { echo "$1"; exit 0; }
if [ -L "$f" ] || [ -L "$r" ]; then refuse "or its .owner file is a symlink"; fi
if [ -e "$r" ]; then known=$(cat "$r"); fi
if [ -e "$f" ]; then
  [ -d "$f" ] || refuse "is not a folder"
  while read -r _ _ _ _ at _; do
    case $at in "$f" | "$f"/*) refuse "is a mount or has one in it" ;; esac
  done </proc/self/mountinfo
  [ -z "$want" ] || [ "$known" = "$want" ] || { [ -n "$older" ] && [ ! -e "$r" ]; } ||
    refuse "has no .owner file that says it was made for this volume"
  case $1 in
  make) [ -n "$want" ] || refuse "is there already" ;;
  drop) rmdir "$f" ;;
  esac
elif [ "$1" = make ]; then
  if [ "$known" != "$want" ]; then
    [ ! -e "$r" ] || refuse "has an .owner file that is not for this volume"
    # A new file of its own, since another create may run beside this one.
    trap "rm -f \"\$new\"" EXIT
    new=$(mktemp "$r.XXXXXX")
    printf "%s\n" "$want" >"$new"
    mv -f "$new" "$r"
  fi
  mkdir -m 0700 "$f"
fi
if [ -d "$f" ]; then echo present; exit 0; fi
case $known in
"") ;;
"$want") rm -f "$r" ;;
"'"$FOLDER_OWNER"'"*) [ -n "$want" ] || rm -f "$r" ;;
esac
echo absent'

# folder ACTION NAME [OWNER]: runs FOLDER_SH, and fails unless the folder
# is present or absent.
folder() {
  local root out
  root=$(bind_root) || exit
  out=$(helper_run --mount "type=bind,src=$root,dst=/root-dir" -- sh -c "$FOLDER_SH" sh "$@") ||
    die "looking after the folder $2 failed"
  [[ $out == present || $out == absent ]] ||
    die "the folder $root/$2 ${out:-is unknown}, so it is left alone: look at it on the host, and unmount it, move it away or delete it by hand"
  printf '%s' "$out"
}

# folder_name INSTALLATION VOLUME and folder_owner, the same: the name and
# the record of the bind folder of Tidepool's volume. A folder has no
# labels, so they find it again when the create that made it gave no id.
folder_name() {
  local hash
  hash=$(printf '%s\n%s' "$1" "$2" | if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi) ||
    die "naming the folder failed"
  [[ ${hash:0:16} =~ ^${HEX_RE}$ ]] || die "naming the folder failed"
  printf 'tpb-%s' "${hash:0:16}"
}

folder_owner() {
  printf '%s\ninstallation=%s\nvolume=%s' "$FOLDER_OWNER" "$1" "$2"
}

# request_owner: folder_owner of the request's labels, or nothing when it
# lacks one of them.
request_owner() {
  local installation id
  installation=$(field '.labels["tidepool.installation"]') || exit
  id=$(field '.labels["tidepool.volume"]') || exit
  [[ -z $installation || -z $id ]] || folder_owner "$installation" "$id"
}

# new_volume: makes an empty volume of the storage mode, labeled, and prints
# its name. Callers run it in $(...), where set -e doesn't apply, so each
# step checks itself and the caller adds || exit. Once Docker is asked to
# make it, no answer but its success is sure: a create that failed may
# still be running there, or have got as far as making it.
new_volume() {
  local name owner="" hex installation id
  hex=$(random_hex) || die "reading random bytes failed"
  [[ $hex =~ ^${HEX_RE}$ ]] || die "reading random bytes failed"
  dk version --format '{{.Server.Version}}' >/dev/null || die "Docker doesn't answer"
  if [[ $OPT_STORAGE == bind ]]; then
    name="tpb-$hex"
    installation=$(field '.labels["tidepool.installation"]') || exit
    id=$(field '.labels["tidepool.volume"]') || exit
    if [[ -n $installation && -n $id ]]; then
      name=$(folder_name "$installation" "$id") || exit
      owner=$(folder_owner "$installation" "$id")
    fi
    FAIL_STATUS=1
    # One that is there with this owner is from an earlier try of the same
    # create, which Tidepool has no id of.
    folder make "$name" "$owner" >/dev/null || exit
  else
    name="tpv-$hex"
    FAIL_STATUS=1
    dk volume create ${LABEL_ARGS[@]+"${LABEL_ARGS[@]}"} --label "$KIND_LABEL=volume" -- "$name" >/dev/null ||
      die "making the volume $name failed"
  fi
  printf '%s' "$name"
}

# delete_volume NAME [OWNER [older]]: deletes the volume or folder if it
# exists. A folder that OWNER is given for must have that record, or with
# older none.
delete_volume() {
  local name=$1 owner=${2:-} older=${3:-} root state users
  case "$name" in
  tpb-*)
    root=$(bind_root) || exit
    state=$(folder find "$name" "$owner" "$older") || exit
    [[ $state == present ]] || return 0
    # Docker refuses to remove a named volume a container uses; a folder
    # needs the same check by hand.
    users=$(dk ps --all --quiet --filter "volume=$root/$name") || die "listing the containers failed"
    [[ -z $users ]] || die "the folder $name is mounted in a container; destroy its instance first"
    # Empty the folder with only it mounted, so nothing in it can reach
    # past it, then remove it from the root.
    helper --mount "type=bind,src=$root/$name,dst=/v" -- find /v -xdev -mindepth 1 -delete ||
      die "emptying the folder $name failed"
    state=$(folder drop "$name" "$owner" "$older") || exit
    [[ $state == absent ]] || die "removing the folder $name failed"
    ;;
  *)
    if volume_exists "$name"; then
      dk volume rm -- "$name" >/dev/null || die "removing the volume $name failed"
    fi
    ;;
  esac
}

# --- results ------------------------------------------------------------------

# answer RESULT_JSON: writes the response.
answer() {
  jq -cn --argjson result "$1" '{result: $result}'
}

# container_exists NAME
container_exists() {
  local out
  out=$(dk ps --all --quiet --no-trunc --filter "name=^${1}\$" --filter "label=$KIND_LABEL=instance") ||
    die "listing the containers failed"
  [[ -n $out ]]
}

# The status jq function, from a container's inspect output.
readonly JQ_STATE='def tp_state: if .State.Status == "running" then "running"
  elif (.State.Status == "exited" or .State.Status == "paused" or .State.Status == "dead") then "stopped"
  else "pending" end;
def tp_private: [(.NetworkSettings.Networks // {})[] | .IPAddress // empty | select(. != "")];'

# --- modes ----------------------------------------------------------------------

mode_create() {
  local region image size arch name idx id
  region=$(region_or_default)
  image=$(field .template.image)
  [[ -n $image ]] || die "the template has no image"
  check_image "the template's image" "$image"
  size=$(field .template.size)
  if [[ -z $size ]]; then
    size=${SIZE_NAMES[0]}
  fi
  idx=$(size_index "$size")
  arch=$(field .template.arch)
  case "$arch" in
  "" | amd64 | arm64) ;;
  *) die "the template's arch must be amd64 or arm64" ;;
  esac
  load_labels
  load_options
  connect "$region"

  name="tpi-$(random_hex)"
  local -a args=(create --name "$name" --hostname "$name" --restart no
    ${LABEL_ARGS[@]+"${LABEL_ARGS[@]}"} --label "$KIND_LABEL=instance"
    --cpus "${SIZE_CPUS[$idx]}" --memory "${SIZE_MEMORY[$idx]}")
  if [[ -n $arch ]]; then
    args+=(--platform "linux/$arch")
  fi
  case "$OPT_RUNTIME" in
  runc) ;;
  runsc | sysbox-runc) args+=(--runtime "$OPT_RUNTIME") ;;
  privileged) args+=(--privileged) ;;
  esac
  if [[ -n $OPT_NETWORK ]]; then
    args+=(--network "$OPT_NETWORK")
  fi
  # Docker lets every user bind every port. sshd's must stay its own while
  # it reloads. A container on the host's network has the host's limit.
  if [[ $OPT_NETWORK != host ]]; then
    args+=(--sysctl net.ipv4.ip_unprivileged_port_start=23)
  fi

  local count i vid mount kind spec
  count=$(jq -r '(.volumes // []) | length' <<<"$REQUEST")
  for ((i = 0; i < count; i++)); do
    mount=$(jq -r --argjson i "$i" '.volumes[$i].mount_path // empty' <<<"$REQUEST")
    check_path "volumes[$i].mount_path" "$mount"
    kind=$(jq -r --argjson i "$i" '.volumes[$i].kind // empty' <<<"$REQUEST")
    vid=$(jq -r --argjson i "$i" '.volumes[$i].id // empty' <<<"$REQUEST")
    if [[ -z $vid ]]; then
      # A volume without an id is scratch space that goes with the
      # container, so nothing Tidepool doesn't know of outlives it.
      args+=(--mount "type=volume,dst=$mount")
      continue
    fi
    parse_id "volumes[$i].id ($kind)" "$vid" "tpv|tpb"
    [[ $ID_REGION == "$region" ]] || die "volumes[$i] is on $ID_REGION, not $region: volumes stay on their host"
    volume_exists "$ID_NAME" || die "volumes[$i]: there is no volume $vid made by this provider"
    spec=$(volume_mount "$ID_NAME" "$mount") || exit 1
    args+=(--mount "$spec")
  done

  local -a agent_args=()
  if [[ $OPT_AGENT == mounted ]]; then
    args+=(--init --mount "type=bind,src=$DOCKER_PROVIDER_AGENT_BINARY,dst=$AGENT_PATH,readonly" --entrypoint "$AGENT_PATH")
    agent_args=(agent --user-data "$USER_DATA_DIR/user-data")
  fi

  dk "${args[@]}" -- "$image" ${agent_args[@]+"${agent_args[@]}"} >/dev/null
  CREATED=$name
  trap 'remove_partial' EXIT

  copy_user_data "$name"
  dk start -- "$name" >/dev/null

  local addresses
  addresses=$(dk container inspect -- "$name" | jq -c "$JQ_STATE"' .[0] | tp_private')
  trap - EXIT
  id="$region:$name"
  answer "$(jq -cn --arg id "$id" --argjson private "$addresses" '{instance_id: $id, addresses: {private: $private}}')"
}

# copy_user_data NAME: copies the request's user-data into the container
# as /etc/tidepool/user-data (root, mode 0600), where the agent reads it,
# and sets DELIVERED to true, or leaves it false when the request has
# none. docker cp keeps a copied file's owner, which is the server's user
# (not root, in the Tidepool image) and which the agent refuses, so it is
# copied as a tar archive whose entries root owns. The file and the
# archive are in the call's own folder, removed with it.
DELIVERED=false
copy_user_data() {
  local user_data base dir
  user_data=$(jq -r 'has("user_data") and .user_data != ""' <<<"$REQUEST")
  if [[ $user_data != true ]]; then
    return
  fi
  base="$(work_dir)/user-data"
  dir="$base/tidepool"
  mkdir -p "$dir"
  jq -j '.user_data' <<<"$REQUEST" >"$dir/user-data"
  chmod 0600 "$dir/user-data"
  # GNU tar (the Tidepool image's) and bsdtar name the owner apart.
  if [[ $(tar --version 2>/dev/null) == *"GNU tar"* ]]; then
    tar -C "$base" --owner=0 --group=0 --numeric-owner -cf "$base/user-data.tar" tidepool
  else
    tar -C "$base" --uid 0 --gid 0 --numeric-owner -cf "$base/user-data.tar" tidepool
  fi
  dk cp - "$1:${USER_DATA_DIR%/*}/" <"$base/user-data.tar" >&2
  DELIVERED=true
}

CREATED=""
remove_partial() {
  local code=$?
  if [[ -n $CREATED && $code -ne 0 ]]; then
    printf 'docker provider: removing the half-made container %s\n' "$CREATED" >&2
    dk rm --force --volumes -- "$CREATED" >/dev/null || true
  fi
}

# instance: parses the request's instance_id and connects to its host.
instance() {
  local id
  id=$(field .instance_id)
  [[ -n $id ]] || die "the request has no instance_id"
  parse_id "the instance_id" "$id" "tpi"
  connect "$ID_REGION"
}

mode_status() {
  instance
  if ! container_exists "$ID_NAME"; then
    answer '{"state":"gone"}'
    return
  fi
  answer "$(dk container inspect -- "$ID_NAME" | jq -c "$JQ_STATE"' .[0] | {state: tp_state, addresses: {private: tp_private}}')"
}

mode_start() {
  instance
  container_exists "$ID_NAME" || die "there is no instance $ID_REGION:$ID_NAME"
  local state
  state=$(dk container inspect -- "$ID_NAME" | jq -r '.[0].State.Status')
  # The start's user-data carries a fresh join token, copied in before the
  # agent starts (§7.4.5), so an agent whose certificate expired while the
  # container was stopped joins again. A paused container's agent is
  # already running, and reads the new token the next time it joins.
  copy_user_data "$ID_NAME"
  # status reports a paused container as stopped, so start resumes it.
  if [[ $state == paused ]]; then
    dk unpause -- "$ID_NAME" >/dev/null
  else
    dk start -- "$ID_NAME" >/dev/null
  fi
  if [[ $DELIVERED == true ]]; then
    answer '{"user_data_delivered":true}'
  else
    answer '{}'
  fi
}

mode_stop() {
  instance
  container_exists "$ID_NAME" || die "there is no instance $ID_REGION:$ID_NAME"
  dk stop -- "$ID_NAME" >/dev/null
  answer '{}'
}

mode_destroy() {
  instance
  # Named volumes and bind mounts stay; the container's scratch volumes go.
  if container_exists "$ID_NAME"; then
    dk rm --force --volumes -- "$ID_NAME" >/dev/null
  fi
  answer '{}'
}

mode_list() {
  load_labels
  local region ids all="[]" found
  for region in "${HOST_NAMES[@]}"; do
    connect "$region"
    ids=$(dk ps --all --quiet --no-trunc --filter "label=$KIND_LABEL=instance" ${FILTER_ARGS[@]+"${FILTER_ARGS[@]}"})
    [[ -n $ids ]] || continue
    local -a id_args=()
    while IFS= read -r line; do
      [[ -n $line ]] && id_args+=("$line")
    done <<<"$ids"
    found=$(dk container inspect -- "${id_args[@]}" |
      jq -c --arg region "$region" "$JQ_STATE"' [.[] | {instance_id: ($region + ":" + (.Name | ltrimstr("/"))), state: tp_state, labels: (.Config.Labels // {})}]')
    all=$(jq -cn --argjson a "$all" --argjson b "$found" '$a + $b')
  done
  answer "$(jq -cn --argjson instances "$all" '{instances: $instances}')"
}

mode_modes() {
  answer "$(jq -cn '{modes: $ARGS.positional}' --args "${MODES[@]}")"
}

mode_regions() {
  answer "$(jq -cn '{regions: $ARGS.positional}' --args "${HOST_NAMES[@]}")"
}

mode_sizes() {
  answer "$(jq -cn '{sizes: $ARGS.positional}' --args "${SIZE_NAMES[@]}")"
}

# request_volume PREFIXES: parses the request's volume.id and connects.
request_volume() {
  local id
  id=$(field .volume.id)
  [[ -n $id ]] || die "the request has no volume.id"
  parse_id "the volume.id" "$id" "$1"
  connect "$ID_REGION"
}

mode_volume_create() {
  local region name
  region=$(region_or_default)
  load_labels
  load_options
  connect "$region"
  name=$(new_volume) || exit
  FAIL_STATUS=1
  answer "$(jq -cn --arg id "$region:$name" '{volume_id: $id}')"
}

# label_of LABEL: the request's LABEL, which must name one thing.
label_of() {
  jq -er --arg label "$1" '.labels[$label] | select(type == "string" and . != "" and length <= 256 and
    all(explode[]; . >= 32 and . != 127))' <<<"$REQUEST"
}

# delete_labeled KIND LABEL PREFIX: deletes what a create made that gave
# no id, which may be nothing: the volumes of KIND on the request's host
# with its installation and its LABEL, and the bind folder of that name.
# It deletes, so each of the three filters is checked before it lists, and
# each name before it deletes.
#
# A request without a region is for a create that had none, which used the
# first host there was then. That may be another one now, so every host is
# looked at. Nothing else can be hit there: Tidepool gives no two volumes
# the same label, on any host.
delete_labeled() {
  local region installation id
  local -a regions=("${HOST_NAMES[@]}")
  region=$(field .region)
  installation=$(label_of tidepool.installation) || die "the request has neither an id nor a tidepool.installation label"
  id=$(label_of "$2") || die "the request has neither an id nor a $2 label"
  if [[ -n $region ]]; then
    in_list "$region" "${HOST_NAMES[@]}" ||
      die "what was made on the host \"$region\" can't be looked for, since DOCKER_PROVIDER_HOSTS doesn't name it: add it back"
    regions=("$region")
  fi
  for region in "${regions[@]}"; do
    connect "$region"
    delete_labeled_here "$1" "$2" "$3" "$installation" "$id"
  done
}

# delete_labeled_here KIND LABEL PREFIX INSTALLATION ID: delete_labeled on
# the connected host.
delete_labeled_here() {
  local names name owner
  names=$(dk volume ls --quiet --filter "label=$KIND_LABEL=$1" --filter "label=tidepool.installation=$4" \
    --filter "label=$2=$5") || die "listing the volumes failed"
  for name in $names; do
    [[ $name =~ ^$3-${HEX_RE}$ ]] || die "the volume \"$name\" has the labels of one this provider made, but not its name"
  done
  for name in $names; do
    dk volume rm -- "$name" >/dev/null || die "removing the volume $name failed"
  done
  if [[ $1 == volume && -n ${DOCKER_PROVIDER_BIND_ROOT:-} ]]; then
    name=$(folder_name "$4" "$5")
    owner=$(folder_owner "$4" "$5")
    delete_volume "$name" "$owner"
  fi
}

mode_volume_delete() {
  local id owner
  id=$(field .volume.id)
  if [[ -z $id ]]; then
    delete_labeled volume tidepool.volume tpv
    answer '{}'
    return
  fi
  request_volume "tpv|tpb"
  owner=$(request_owner)
  delete_volume "$ID_NAME" "$owner" older
  answer '{}'
}

mode_snapshot_create() {
  request_volume "tpv|tpb"
  local region=$ID_REGION volume=$ID_NAME snap from
  volume_exists "$volume" || die "there is no volume $region:$volume made by this provider"
  load_labels
  from=$(volume_mount "$volume" /from readonly) || exit
  snap="tps-$(random_hex)"
  FAIL_STATUS=1
  dk volume create ${LABEL_ARGS[@]+"${LABEL_ARGS[@]}"} --label "$KIND_LABEL=snapshot" -- "$snap" >/dev/null ||
    die "making the snapshot volume $snap failed"
  if ! helper --mount "$from" --mount "type=volume,src=$snap,dst=/to" \
    -- tar -C /from -cf /to/snapshot.tar .; then
    dk volume rm -- "$snap" >/dev/null || true
    die "archiving $region:$volume failed"
  fi
  answer "$(jq -cn --arg id "$region:$snap" '{snapshot_id: $id}')"
}

# request_snapshot: parses the request's snapshot_id and connects.
request_snapshot() {
  local id
  id=$(field .snapshot_id)
  [[ -n $id ]] || die "the request has no snapshot_id"
  parse_id "the snapshot_id" "$id" "tps"
  connect "$ID_REGION"
}

mode_snapshot_delete() {
  local id
  id=$(field .snapshot_id)
  if [[ -z $id ]]; then
    delete_labeled snapshot tidepool.snapshot tps
    answer '{}'
    return
  fi
  request_snapshot
  delete_volume "$ID_NAME"
  answer '{}'
}

mode_volume_from_snapshot() {
  request_snapshot
  local region=$ID_REGION snap=$ID_NAME wanted name to owner
  wanted=$(field .region)
  if [[ -n $wanted && $wanted != "$region" ]]; then
    die "the snapshot is on $region, not $wanted: snapshots stay on their host"
  fi
  volume_exists "$snap" || die "there is no snapshot $region:$snap made by this provider"
  load_labels
  load_options
  owner=$(request_owner)
  name=$(new_volume) || exit
  FAIL_STATUS=1
  to=$(volume_mount "$name" /to) || exit
  if ! helper --mount "type=volume,src=$snap,dst=/from,readonly" --mount "$to" \
    -- tar -C /to -xf /from/snapshot.tar; then
    # A subshell, so a failure to clean up still reports the restore's.
    (delete_volume "$name" "$owner") || true
    die "restoring $region:$snap failed"
  fi
  answer "$(jq -cn --arg id "$region:$name" '{volume_id: $id}')"
}

main() {
  [[ $# -eq 1 ]] || die "usage: provider.sh <mode>"
  local mode=$1
  case "$mode" in
  volume-attach | volume-detach)
    unsupported "$mode: Docker can't change a container's mounts; volumes are mounted when it is created"
    ;;
  volume-resize)
    unsupported "$mode: Docker volumes have no size"
    ;;
  *)
    in_list "$mode" "${MODES[@]}" || unsupported "unknown mode \"$mode\""
    ;;
  esac
  case "$mode" in
  volume-create | snapshot-create | volume-from-snapshot) FAIL_STATUS=$EX_CANTCREAT ;;
  esac
  command -v jq >/dev/null || die "jq isn't installed"

  REQUEST=$(cat)
  jq -e 'type == "object"' <<<"$REQUEST" >/dev/null 2>&1 || die "the request isn't a JSON object"
  local got
  got=$(field .version)
  [[ $got == 1 ]] || die "the request's version isn't 1"
  got=$(field .mode)
  [[ $got == "$mode" ]] || die "the request's mode isn't $mode"

  # The list depends on no setting and asks no Docker.
  if [[ $mode == modes ]]; then
    mode_modes
    return
  fi

  load_hosts
  load_sizes
  case "$mode" in
  regions | sizes) ;;
  *) command -v docker >/dev/null || die "the docker CLI isn't installed" ;;
  esac

  case "$mode" in
  create) mode_create ;;
  start) mode_start ;;
  stop) mode_stop ;;
  destroy) mode_destroy ;;
  status) mode_status ;;
  list) mode_list ;;
  regions) mode_regions ;;
  sizes) mode_sizes ;;
  volume-create) mode_volume_create ;;
  volume-delete) mode_volume_delete ;;
  snapshot-create) mode_snapshot_create ;;
  snapshot-delete) mode_snapshot_delete ;;
  volume-from-snapshot) mode_volume_from_snapshot ;;
  esac
}

# Run as a program; tests can also source the script for its functions.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
