#!/usr/bin/env bats
# Tests for the network home example scripts, examples/storage/nfs and
# examples/storage/juicefs (PRD §7.9.6), with mount, umount, mountpoint,
# chown and juicefs replaced by fakes that log their arguments, so no
# NFS server, JuiceFS volume or root is needed. The fake mountpoint
# answers from a file of mounted paths that the fake mounts keep.

bats_require_minimum_version 1.5.0

setup() {
  examples="$BATS_TEST_DIRNAME/../../examples/storage"
  fake="$BATS_TEST_TMPDIR/fake"
  mkdir -p "$fake/bin"
  : >"$fake/calls"
  : >"$fake/mounted"
  export FAKE="$fake"

  # Each fake logs its name and arguments, |-separated; one named in
  # FAKE_FAIL fails.
  for cmd in mount umount chown juicefs; do
    cat >"$fake/bin/$cmd" <<'EOF'
#!/usr/bin/env bash
name=$(basename "$0")
(IFS='|'; printf '%s|%s\n' "$name" "$*") >>"$FAKE/calls"
if [[ " ${FAKE_FAIL:-} " == *" $name "* ]]; then
  echo "fake $name failed" >&2
  exit 32
fi
case "$name" in
mount | juicefs)
  # The mount point is the last argument; juicefs umount unmounts it.
  if [[ $name == juicefs && $1 == umount ]]; then
    grep -vxF -- "${!#}" "$FAKE/mounted" >"$FAKE/mounted.new" || true
    mv "$FAKE/mounted.new" "$FAKE/mounted"
  else
    echo "${!#}" >>"$FAKE/mounted"
  fi
  ;;
umount)
  grep -vxF -- "$1" "$FAKE/mounted" >"$FAKE/mounted.new" || true
  mv "$FAKE/mounted.new" "$FAKE/mounted"
  ;;
esac
EOF
    chmod +x "$fake/bin/$cmd"
  done
  cat >"$fake/bin/mountpoint" <<'EOF'
#!/usr/bin/env bash
grep -qxF -- "${!#}" "$FAKE/mounted"
EOF
  chmod +x "$fake/bin/mountpoint"
  PATH="$fake/bin:$PATH"

  export TIDEPOOL_USER=jose TIDEPOOL_UID=10001 TIDEPOOL_GID=10001 TIDEPOOL_SERVER_ID=vm1
  export TIDEPOOL_HOME="$BATS_TEST_TMPDIR/home/jose"
  export TIDEPOOL_HOME_NEW="$BATS_TEST_TMPDIR/state/home-new"
  mkdir -p "$BATS_TEST_TMPDIR/state"
  export NFS_STAGE="$BATS_TEST_TMPDIR/nfs" NFS_EXPORT="nfs.test:/homes"
  export JFS_STAGE="$BATS_TEST_TMPDIR/jfs" JFS_META_URL="redis://jfs.test:6379/1"
  export JFS_CACHE_DIR="$BATS_TEST_TMPDIR/cache" JFS_PASSWORD_FILE="$BATS_TEST_TMPDIR/password"
}

@test "nfs: a new home is made, owned by the user, and said to be new" {
  run sh "$examples/nfs/mount.sh"
  [ "$status" -eq 0 ]
  grep -qxF "mount|-t|nfs|-o|vers=4.2,hard,noatime|nfs.test:/homes|$NFS_STAGE" "$FAKE/calls"
  grep -qxF "chown|10001:10001|$NFS_STAGE/10001" "$FAKE/calls"
  grep -qxF "mount|--bind|$NFS_STAGE/10001|$TIDEPOOL_HOME" "$FAKE/calls"
  [ -d "$NFS_STAGE/10001" ]
  [ -e "$TIDEPOOL_HOME_NEW" ]
  [ "$(stat -c %a "$NFS_STAGE/10001" 2>/dev/null || stat -f %Lp "$NFS_STAGE/10001")" = 700 ]
}

@test "nfs: an existing home isn't new, and a mounted export isn't mounted again" {
  mkdir -p "$NFS_STAGE/10001"
  echo "$NFS_STAGE" >>"$FAKE/mounted"
  run sh "$examples/nfs/mount.sh"
  [ "$status" -eq 0 ]
  [ ! -e "$TIDEPOOL_HOME_NEW" ]
  run ! grep -q "|-t|nfs|" "$FAKE/calls"
  run ! grep -q "^chown|" "$FAKE/calls"
  grep -qxF "mount|--bind|$NFS_STAGE/10001|$TIDEPOOL_HOME" "$FAKE/calls"
}

@test "nfs: an unreachable export fails the script" {
  FAKE_FAIL=mount run sh "$examples/nfs/mount.sh"
  [ "$status" -ne 0 ]
  [ ! -e "$TIDEPOOL_HOME_NEW" ]
}

@test "nfs: a uid that isn't a number is refused" {
  TIDEPOOL_UID="../x" run sh "$examples/nfs/mount.sh"
  [ "$status" -eq 1 ]
  [[ $output == *"must be a number"* ]]
  [ ! -s "$FAKE/calls" ]
}

@test "nfs: the script needs the agent's environment" {
  run env -u TIDEPOOL_HOME sh "$examples/nfs/mount.sh"
  [ "$status" -ne 0 ]
  [[ $output == *"the agent sets TIDEPOOL_HOME"* ]]
}

@test "nfs: unmount unmounts the home and the export" {
  printf '%s\n%s\n' "$NFS_STAGE" "$TIDEPOOL_HOME" >>"$FAKE/mounted"
  run sh "$examples/nfs/unmount.sh"
  [ "$status" -eq 0 ]
  grep -qxF "umount|$TIDEPOOL_HOME" "$FAKE/calls"
  grep -qxF "umount|$NFS_STAGE" "$FAKE/calls"
  [ ! -s "$FAKE/mounted" ]
}

@test "nfs: unmount with nothing mounted does nothing" {
  run sh "$examples/nfs/unmount.sh"
  [ "$status" -eq 0 ]
  [ ! -s "$FAKE/calls" ]
}

@test "nfs: a busy export is left mounted" {
  echo "$NFS_STAGE" >>"$FAKE/mounted"
  FAKE_FAIL=umount run sh "$examples/nfs/unmount.sh"
  [ "$status" -eq 0 ]
  [[ $output == *"left $NFS_STAGE mounted"* ]]
}

@test "juicefs: a new home is made with the password from its file" {
  echo "s3cret" >"$JFS_PASSWORD_FILE"
  cat >"$FAKE/bin/juicefs" <<'EOF'
#!/usr/bin/env bash
(IFS='|'; printf 'juicefs|%s\n' "$*") >>"$FAKE/calls"
echo "password=${META_PASSWORD:-}" >>"$FAKE/calls"
echo "${!#}" >>"$FAKE/mounted"
EOF
  chmod +x "$FAKE/bin/juicefs"
  run sh "$examples/juicefs/mount.sh"
  [ "$status" -eq 0 ]
  grep -qxF "juicefs|mount|--background|--cache-dir|$JFS_CACHE_DIR|redis://jfs.test:6379/1|$JFS_STAGE" "$FAKE/calls"
  grep -qxF "password=s3cret" "$FAKE/calls"
  grep -qxF "chown|10001:10001|$JFS_STAGE/homes/10001" "$FAKE/calls"
  grep -qxF "mount|--bind|$JFS_STAGE/homes/10001|$TIDEPOOL_HOME" "$FAKE/calls"
  [ -e "$TIDEPOOL_HOME_NEW" ]
}

@test "juicefs: an existing home on a mounted volume isn't new" {
  mkdir -p "$JFS_STAGE/homes/10001"
  echo "$JFS_STAGE" >>"$FAKE/mounted"
  run sh "$examples/juicefs/mount.sh"
  [ "$status" -eq 0 ]
  [ ! -e "$TIDEPOOL_HOME_NEW" ]
  run ! grep -q "^juicefs|" "$FAKE/calls"
  grep -qxF "mount|--bind|$JFS_STAGE/homes/10001|$TIDEPOOL_HOME" "$FAKE/calls"
}

@test "juicefs: a volume that won't mount fails the script" {
  FAKE_FAIL=juicefs run sh "$examples/juicefs/mount.sh"
  [ "$status" -ne 0 ]
  [ ! -e "$TIDEPOOL_HOME_NEW" ]
}

@test "juicefs: the script says when juicefs isn't installed" {
  rm "$FAKE/bin/juicefs"
  # Only the fakes and the shell's own tools, without any juicefs.
  mkdir -p "$FAKE/sys"
  for t in sh mkdir cat basename grep mv; do ln -s "$(command -v "$t")" "$FAKE/sys/$t"; done
  PATH="$FAKE/bin:$FAKE/sys" run sh "$examples/juicefs/mount.sh"
  [ "$status" -eq 1 ]
  [[ $output == *"juicefs isn't installed"* ]]
}

@test "juicefs: unmount unmounts the home and then the volume" {
  printf '%s\n%s\n' "$JFS_STAGE" "$TIDEPOOL_HOME" >>"$FAKE/mounted"
  run sh "$examples/juicefs/unmount.sh"
  [ "$status" -eq 0 ]
  [ "$(cut -d'|' -f1,2 "$FAKE/calls" | tr '\n' ' ')" = "umount|$TIDEPOOL_HOME juicefs|umount " ]
  [ ! -s "$FAKE/mounted" ]
}

@test "juicefs: a busy volume is left mounted" {
  echo "$JFS_STAGE" >>"$FAKE/mounted"
  FAKE_FAIL=juicefs run sh "$examples/juicefs/unmount.sh"
  [ "$status" -eq 0 ]
  [[ $output == *"left $JFS_STAGE mounted"* ]]
}
