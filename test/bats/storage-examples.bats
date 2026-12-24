#!/usr/bin/env bats
# Tests for the network home example scripts, examples/storage/nfs and
# examples/storage/juicefs (PRD §7.9.6), with mount, umount, mountpoint,
# chown and juicefs replaced by fakes that log their arguments, so no
# NFS server, Kerberos realm, JuiceFS volume or root is needed. The fake
# mountpoint answers from a file of mounted paths that the fake mounts
# keep; the fake juicefs logs the META_PASSWORD it was given.

bats_require_minimum_version 1.5.0

setup() {
  examples="$BATS_TEST_DIRNAME/../../examples/storage"
  fake="$BATS_TEST_TMPDIR/fake"
  mkdir -p "$fake/bin"
  : >"$fake/calls"
  : >"$fake/mounted"
  export FAKE="$fake"

  # Each fake logs its name and arguments, |-separated; one named in
  # FAKE_FAIL fails, as does one whose name and last argument are FAKE_FAIL_ARG.
  for cmd in mount umount chown juicefs; do
    cat >"$fake/bin/$cmd" <<'EOF'
#!/usr/bin/env bash
name=$(basename "$0")
(IFS='|'; printf '%s|%s\n' "$name" "$*") >>"$FAKE/calls"
if [[ $name == juicefs && $1 == mount ]]; then
  echo "META_PASSWORD=${META_PASSWORD:-}" >>"$FAKE/calls"
fi
if [[ " ${FAKE_FAIL:-} " == *" $name "* ]]; then
  echo "fake $name failed" >&2
  exit 32
fi
if [[ -n ${FAKE_FAIL_ARG:-} && "$name ${!#}" == "$FAKE_FAIL_ARG" ]]; then
  echo "fake $name failed on $FAKE_FAIL_ARG" >&2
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
  export TIDEPOOL_HOME_CREDENTIALS="$BATS_TEST_TMPDIR/state/home-credentials"
  mkdir -p "$TIDEPOOL_HOME_CREDENTIALS"
  printf '\005\002keytab' >"$TIDEPOOL_HOME_CREDENTIALS/keytab"
  printf 'postgres://home_jose@jfs.test:5432/home_jose' >"$TIDEPOOL_HOME_CREDENTIALS/meta_url"
  printf 's3cret' >"$TIDEPOOL_HOME_CREDENTIALS/meta_password"
  export NFS_SERVER=nfs.test NFS_HOMES=/homes KRB5_CLIENT_DIR="$BATS_TEST_TMPDIR/krb5"
  export JFS_CACHE_DIR="$BATS_TEST_TMPDIR/cache"
}

# mode prints a file's permission bits.
mode() {
  stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"
}

# existing makes the home an existing one: the marker there, owned by
# the user, here the user running the tests.
existing() {
  mkdir -p "$TIDEPOOL_HOME"
  : >"$TIDEPOOL_HOME/.tidepool-home"
  TIDEPOOL_UID=$(id -u)
  TIDEPOOL_GID=$(id -g)
  export TIDEPOOL_UID TIDEPOOL_GID
}

@test "nfs: only the user's own export is mounted, with krb5p and the user's keytab" {
  run sh "$examples/nfs/mount.sh"
  [ "$status" -eq 0 ]
  grep -qxF "mount|-t|nfs4|-o|vers=4.2,sec=krb5p,hard,noatime|nfs.test:/homes/10001|$TIDEPOOL_HOME" "$FAKE/calls"
  # One mount, of the user's own export: no staging mount of the whole
  # export, so nothing on the server reaches another user's home.
  [ "$(grep -c '^mount|' "$FAKE/calls")" -eq 1 ]
  [ "$(cat "$FAKE/mounted")" = "$TIDEPOOL_HOME" ]
  # The keytab is the user's client keytab, and root's for the mount.
  for id in 10001 0; do
    cmp "$TIDEPOOL_HOME_CREDENTIALS/keytab" "$KRB5_CLIENT_DIR/$id/client.keytab"
    [ "$(mode "$KRB5_CLIENT_DIR/$id/client.keytab")" = 600 ]
    [ "$(mode "$KRB5_CLIENT_DIR/$id")" = 700 ]
  done
  grep -qxF "chown|-R|10001:10001|$KRB5_CLIENT_DIR/10001" "$FAKE/calls"
}

@test "nfs: a new home is given to the user, said to be new, and marked last" {
  run sh "$examples/nfs/mount.sh"
  [ "$status" -eq 0 ]
  grep -qxF "chown|10001:10001|$TIDEPOOL_HOME" "$FAKE/calls"
  grep -qxF "chown|10001:10001|$TIDEPOOL_HOME/.tidepool-home" "$FAKE/calls"
  [ -e "$TIDEPOOL_HOME_NEW" ]
  [ -e "$TIDEPOOL_HOME/.tidepool-home" ]
  [ "$(mode "$TIDEPOOL_HOME")" = 700 ]
  [[ $output == *"the home is new"* ]]
}

@test "nfs: a run that failed giving the home to the user is taken up again, and the home is still new" {
  FAKE_FAIL_ARG="chown $TIDEPOOL_HOME" run sh "$examples/nfs/mount.sh"
  [ "$status" -ne 0 ]
  [ ! -e "$TIDEPOOL_HOME/.tidepool-home" ]
  rm -f "$TIDEPOOL_HOME_NEW"
  : >"$FAKE/calls"
  run sh "$examples/nfs/mount.sh"
  [ "$status" -eq 0 ]
  grep -qxF "chown|10001:10001|$TIDEPOOL_HOME" "$FAKE/calls"
  [ -e "$TIDEPOOL_HOME_NEW" ]
  [ -e "$TIDEPOOL_HOME/.tidepool-home" ]
  # The first run unmounted the home it failed on; this one mounts it again.
  [ "$(grep -c '^mount|' "$FAKE/calls")" -eq 1 ]
}

@test "nfs: an existing home isn't new, isn't chowned, and isn't mounted again" {
  existing
  echo "$TIDEPOOL_HOME" >>"$FAKE/mounted"
  run sh "$examples/nfs/mount.sh"
  [ "$status" -eq 0 ]
  [ ! -e "$TIDEPOOL_HOME_NEW" ]
  run ! grep -q "^mount|" "$FAKE/calls"
  run ! grep -qxF "chown|$TIDEPOOL_UID:$TIDEPOOL_GID|$TIDEPOOL_HOME" "$FAKE/calls"
}

@test "nfs: an existing home owned by someone else is refused, never taken over, and left unmounted" {
  mkdir -p "$TIDEPOOL_HOME"
  : >"$TIDEPOOL_HOME/.tidepool-home"
  run sh "$examples/nfs/mount.sh"
  [ "$status" -eq 1 ]
  [[ $output == *"not 10001; refusing it"* ]]
  run ! grep -qxF "chown|10001:10001|$TIDEPOOL_HOME" "$FAKE/calls"
  [ ! -e "$TIDEPOOL_HOME_NEW" ]
  # Unmounted, so the next attempt mounts and checks it again, and a
  # temporary home isn't made on top of it.
  grep -qxF "umount|$TIDEPOOL_HOME" "$FAKE/calls"
  [ ! -s "$FAKE/mounted" ]
}

@test "nfs: a home found mounted and refused is unmounted" {
  mkdir -p "$TIDEPOOL_HOME"
  : >"$TIDEPOOL_HOME/.tidepool-home"
  echo "$TIDEPOOL_HOME" >>"$FAKE/mounted"
  run sh "$examples/nfs/mount.sh"
  [ "$status" -eq 1 ]
  [ ! -s "$FAKE/mounted" ]
}

@test "nfs: a home that is a link is refused before anything is mounted" {
  mkdir -p "$BATS_TEST_TMPDIR/elsewhere" "$(dirname "$TIDEPOOL_HOME")"
  ln -s "$BATS_TEST_TMPDIR/elsewhere" "$TIDEPOOL_HOME"
  run sh "$examples/nfs/mount.sh"
  [ "$status" -eq 1 ]
  [[ $output == *"is a link; refusing it"* ]]
  run ! grep -q "^chown|10001:10001|$TIDEPOOL_HOME" "$FAKE/calls"
  run ! grep -q "^mount|" "$FAKE/calls"
  [ ! -s "$FAKE/mounted" ]
}

@test "nfs: a missing keytab fails before anything is mounted" {
  rm "$TIDEPOOL_HOME_CREDENTIALS/keytab"
  run sh "$examples/nfs/mount.sh"
  [ "$status" -eq 1 ]
  [[ $output == *"the user's keytab isn't set"* ]]
  run ! grep -q "^mount|" "$FAKE/calls"
}

@test "nfs: a run that fails after the mount leaves the home unmounted" {
  FAKE_FAIL_ARG="chown $TIDEPOOL_HOME" run sh "$examples/nfs/mount.sh"
  [ "$status" -ne 0 ]
  [ ! -s "$FAKE/mounted" ]
}

@test "nfs: an unreachable export fails the script, and the home isn't marked" {
  FAKE_FAIL="mount" run sh "$examples/nfs/mount.sh"
  [ "$status" -ne 0 ]
  [ ! -e "$TIDEPOOL_HOME/.tidepool-home" ]
  [ ! -e "$TIDEPOOL_HOME_NEW" ]
}

@test "nfs: a uid or gid that isn't a number is refused" {
  TIDEPOOL_UID="../10001" run sh "$examples/nfs/mount.sh"
  [ "$status" -eq 1 ]
  TIDEPOOL_GID="" run sh "$examples/nfs/mount.sh"
  [ "$status" -ne 0 ]
  run ! grep -q "^mount|" "$FAKE/calls"
}

@test "nfs: the script needs the agent's environment" {
  unset TIDEPOOL_HOME_CREDENTIALS
  run sh "$examples/nfs/mount.sh"
  [ "$status" -ne 0 ]
  [[ $output == *"the agent sets TIDEPOOL_HOME_CREDENTIALS"* ]]
}

@test "nfs: unmount unmounts the home and removes the client keytabs" {
  sh "$examples/nfs/mount.sh"
  run sh "$examples/nfs/unmount.sh"
  [ "$status" -eq 0 ]
  grep -qxF "umount|$TIDEPOOL_HOME" "$FAKE/calls"
  [ ! -s "$FAKE/mounted" ]
  [ ! -e "$KRB5_CLIENT_DIR/10001/client.keytab" ]
  [ ! -e "$KRB5_CLIENT_DIR/0/client.keytab" ]
}

@test "nfs: unmount with nothing mounted does nothing" {
  run sh "$examples/nfs/unmount.sh"
  [ "$status" -eq 0 ]
  run ! grep -q "^umount|" "$FAKE/calls"
}

@test "nfs: a busy home fails the unmount, and the keytabs go all the same" {
  sh "$examples/nfs/mount.sh"
  FAKE_FAIL="umount" run sh "$examples/nfs/unmount.sh"
  [ "$status" -ne 0 ]
  [ ! -e "$KRB5_CLIENT_DIR/10001/client.keytab" ]
  [ ! -e "$KRB5_CLIENT_DIR/0/client.keytab" ]
}

@test "juicefs: the user's own volume is mounted at the home, its password kept out of the arguments" {
  run sh "$examples/juicefs/mount.sh"
  [ "$status" -eq 0 ]
  grep -qxF "juicefs|mount|--background|--cache-dir|$JFS_CACHE_DIR/10001|postgres://home_jose@jfs.test:5432/home_jose|$TIDEPOOL_HOME" "$FAKE/calls"
  grep -qxF "META_PASSWORD=s3cret" "$FAKE/calls"
  run ! grep -q "^juicefs|.*s3cret" "$FAKE/calls"
  [ "$(cat "$FAKE/mounted")" = "$TIDEPOOL_HOME" ]
  [ "$(mode "$JFS_CACHE_DIR/10001")" = 700 ]
  grep -qxF "chown|10001:10001|$TIDEPOOL_HOME" "$FAKE/calls"
  [ -e "$TIDEPOOL_HOME_NEW" ]
  [ -e "$TIDEPOOL_HOME/.tidepool-home" ]
}

@test "juicefs: an existing home on a mounted volume isn't new" {
  existing
  echo "$TIDEPOOL_HOME" >>"$FAKE/mounted"
  run sh "$examples/juicefs/mount.sh"
  [ "$status" -eq 0 ]
  [ ! -e "$TIDEPOOL_HOME_NEW" ]
  run ! grep -q "^juicefs|mount|" "$FAKE/calls"
}

@test "juicefs: a home that is a link is refused before anything is mounted" {
  mkdir -p "$BATS_TEST_TMPDIR/elsewhere" "$(dirname "$TIDEPOOL_HOME")"
  ln -s "$BATS_TEST_TMPDIR/elsewhere" "$TIDEPOOL_HOME"
  run sh "$examples/juicefs/mount.sh"
  [ "$status" -eq 1 ]
  [[ $output == *"is a link; refusing it"* ]]
  run ! grep -q "^juicefs|mount|" "$FAKE/calls"
}

@test "juicefs: a home owned by someone else is refused and left unmounted" {
  mkdir -p "$TIDEPOOL_HOME"
  : >"$TIDEPOOL_HOME/.tidepool-home"
  run sh "$examples/juicefs/mount.sh"
  [ "$status" -eq 1 ]
  [[ $output == *"not 10001; refusing it"* ]]
  grep -qxF "juicefs|umount|$TIDEPOOL_HOME" "$FAKE/calls"
  [ ! -s "$FAKE/mounted" ]
}

@test "juicefs: a missing credential fails before anything is mounted" {
  rm "$TIDEPOOL_HOME_CREDENTIALS/meta_password"
  run sh "$examples/juicefs/mount.sh"
  [ "$status" -eq 1 ]
  [[ $output == *"the user's meta_password isn't set"* ]]
  run ! grep -q "^juicefs|mount|" "$FAKE/calls"
}

@test "juicefs: a volume that won't mount fails the script" {
  FAKE_FAIL="juicefs" run sh "$examples/juicefs/mount.sh"
  [ "$status" -ne 0 ]
  [ ! -e "$TIDEPOOL_HOME_NEW" ]
}

@test "juicefs: the script says when juicefs isn't installed" {
  rm "$FAKE/bin/juicefs"
  # Only the fakes and the tools the script needs, without juicefs.
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  for tool in sh cat mkdir; do
    ln -s "$(command -v "$tool")" "$BATS_TEST_TMPDIR/bin/$tool"
  done
  PATH="$FAKE/bin:$BATS_TEST_TMPDIR/bin" run "$BATS_TEST_TMPDIR/bin/sh" "$examples/juicefs/mount.sh"
  [ "$status" -eq 1 ]
  [[ $output == *"juicefs isn't installed"* ]]
}

@test "juicefs: unmount unmounts the volume" {
  echo "$TIDEPOOL_HOME" >>"$FAKE/mounted"
  run sh "$examples/juicefs/unmount.sh"
  [ "$status" -eq 0 ]
  grep -qxF "juicefs|umount|$TIDEPOOL_HOME" "$FAKE/calls"
  [ ! -s "$FAKE/mounted" ]
}

@test "juicefs: a busy volume fails the unmount" {
  echo "$TIDEPOOL_HOME" >>"$FAKE/mounted"
  FAKE_FAIL="juicefs" run sh "$examples/juicefs/unmount.sh"
  [ "$status" -ne 0 ]
}
