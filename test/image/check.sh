#!/usr/bin/env bash
# Checks the images a snapshot build loaded into Docker (`mise run
# release:snapshot`, then `mise run test:image`): the binary and its link
# to the agent binary of its architecture, and the tools
# the server and the Docker example provider run, the Docker CLI reaching
# the host's Docker through its socket, the server starting as the default command and stopping
# on SIGTERM, the drop from root to the tidepool user, the
# NET_BIND_SERVICE capability for port 22, running with every capability
# dropped, and the owner of a bind-mounted /data. For the base server
# image: the agent, sshd, sudo and tini, no host keys, sshd's certificate
# only settings, and the entrypoint that runs the agent.
set -euo pipefail
cd "$(dirname "$0")/../.."

version=$(jq -r .version dist/metadata.json)
# Make ports below 1024 privileged inside the container again, as they are
# on the host network the server runs on, so binding 22 needs the capability.
privileged=(--sysctl net.ipv4.ip_unprivileged_port_start=1024)
# Binds 127.0.0.1:PORT and prints the process's uid, capabilities and
# whether it runs in secure mode (AT_SECURE, auxv entry 23), in which Go
# ignores GOTRACEBACK. It's Perl, which the image has, not shell.
# shellcheck disable=SC2016
bind='use IO::Socket::INET;
IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => $ARGV[0], Listen => 1) or die "bind $ARGV[0]: $!\n";
open my $s, "<", "/proc/self/status"; my %s = map { /^(\w+):\s+(.*)/ } <$s>;
open my $a, "<:raw", "/proc/self/auxv"; local $/; my %a = unpack "(Q Q)*", <$a>;
print "bound $ARGV[0] uid=$s{Uid} CapEff=$s{CapEff} CapAmb=$s{CapAmb} AT_SECURE=$a{23}\n";
exit($a{23} ? 1 : 0);'
# Asks 127.0.0.1:8080 for /healthz, retrying for up to 30 seconds while the
# server starts (the arm64 image runs under emulation), and fails unless
# the answer is 200.
# shellcheck disable=SC2016
healthz='use IO::Socket::INET;
for (1 .. 150) {
  my $s = IO::Socket::INET->new("127.0.0.1:8080");
  if (!$s) { select(undef, undef, undef, 0.2); next }
  print $s "GET /healthz HTTP/1.0\r\n\r\n"; local $/; my $r = <$s>;
  print "$r\n"; exit($r =~ m{^HTTP/1\.[01] 200 } ? 0 : 1);
}
die "nothing answered on 127.0.0.1:8080\n";'

for arch in amd64 arm64; do
  image="ghcr.io/josegonzalez/tidepool:${version}-${arch}"
  run=(docker run --rm --platform "linux/${arch}")
  entry=(--entrypoint /usr/local/bin/docker-entrypoint "$image")
  echo "== $image"

  "${run[@]}" "$image" version
  # The server's binary is a link to the agent binary of its own
  # architecture. A snapshot's image holds only that one; a release's
  # holds both (§7.6.4).
  "${run[@]}" --entrypoint /bin/sh "$image" -c \
    "test -x /usr/local/lib/tidepool/agent/linux/${arch}/tidepool && test \"\$(readlink /usr/local/bin/tidepool)\" = /usr/local/lib/tidepool/agent/linux/${arch}/tidepool"
  "${run[@]}" "${entry[@]}" tofu version
  "${run[@]}" "${entry[@]}" mosh-server --version | head -n 1
  "${run[@]}" "${entry[@]}" docker --version
  "${run[@]}" "${entry[@]}" jq --version
  "${run[@]}" "${entry[@]}" ssh -V

  # As the server's user, with the socket's group added (§15.2), the Docker
  # CLI reaches the host's Docker. The socket's group is read in a
  # container, as the host's stat may not be GNU's.
  socket_gid=$("${run[@]}" -v /var/run/docker.sock:/var/run/docker.sock --entrypoint stat "$image" -c %g /var/run/docker.sock)
  "${run[@]}" -v /var/run/docker.sock:/var/run/docker.sock --group-add "$socket_gid" "${entry[@]}" \
    docker version --format 'docker server {{.Server.Version}}'

  # The default command runs the server: /healthz answers 200, and SIGTERM
  # (docker stop) stops it with exit code 0.
  cid=$(docker run -d --platform "linux/${arch}" "$image")
  if ! docker exec --user tidepool "$cid" perl -e "$healthz"; then
    docker logs "$cid"
    docker rm -f "$cid" >/dev/null
    exit 1
  fi
  docker stop -t 10 "$cid" >/dev/null
  code=$(docker inspect -f '{{.State.ExitCode}}' "$cid")
  # The server says it serves the bundled agent binary
  # of its architecture.
  mkdir -p "${RUNNER_TEMP:-$PWD/tmp}"
  logs=$(mktemp "${RUNNER_TEMP:-$PWD/tmp}/logs.XXXXXX")
  docker logs "$cid" >"$logs.out" 2>"$logs"
  tail -n 3 "$logs"
  docker rm "$cid" >/dev/null
  [ "$code" = 0 ]
  if ! cat "$logs.out" "$logs" | grep 'agent binaries: serving' | grep "/usr/local/lib/tidepool/agent/linux/${arch}/tidepool" >/dev/null; then
    echo "the server doesn't serve the bundled ${arch} agent binary" >&2
    cat "$logs"
    exit 1
  fi
  rm -f "$logs" "$logs.out"

  # A default run drops to tidepool and can bind port 22, outside secure
  # mode.
  "${run[@]}" "${privileged[@]}" "${entry[@]}" perl -e "$bind" 22
  # Without NET_BIND_SERVICE it can't.
  if "${run[@]}" "${privileged[@]}" --cap-drop NET_BIND_SERVICE "${entry[@]}" perl -e "$bind" 22; then
    echo "bound port 22 without NET_BIND_SERVICE" >&2
    exit 1
  fi

  # With every capability dropped it runs as --user tidepool, on a high port.
  "${run[@]}" "${privileged[@]}" --cap-drop ALL --user tidepool "$image" version
  "${run[@]}" "${privileged[@]}" --cap-drop ALL --user tidepool "${entry[@]}" perl -e "$bind" 2222
  # Without --user it says what to do.
  if out=$("${run[@]}" --cap-drop ALL "$image" version 2>&1); then
    echo "ran as root without SETUID and SETGID" >&2
    exit 1
  fi
  echo "$out"
  [[ "$out" == *"--user 65532:65532"* ]]

  # A root-owned bind mount is given to tidepool.
  mkdir -p "${RUNNER_TEMP:-$PWD/tmp}"
  dir=$(mktemp -d "${RUNNER_TEMP:-$PWD/tmp}/data.XXXXXX")
  "${run[@]}" -v "$dir:/data" --entrypoint /bin/sh "$image" -c 'chown 0:0 /data && chmod 0755 /data'
  owners=$("${run[@]}" -v "$dir:/data" "${entry[@]}" sh -c 'touch /data/new && stat -c "%u:%g" /data /data/new')
  echo "$owners"
  "${run[@]}" -v "$dir:/data" --entrypoint /bin/rm "$image" -rf /data/new
  rmdir "$dir"
  [ "$owners" = $'65532:65532\n65532:65532' ]
done

# The base server image (§7.3.5).
# shellcheck disable=SC2016
base_checks='set -eu
test -x /usr/bin/tini
command -v sudo visudo useradd >/dev/null
if ls /etc/ssh/ssh_host_* >/dev/null 2>/dev/null; then echo "the image has host keys" >&2; exit 1; fi
ssh-keygen -A >/dev/null
/usr/sbin/sshd -t
settings=$(/usr/sbin/sshd -T)
for want in "passwordauthentication no" "kbdinteractiveauthentication no" "permitrootlogin no"; do
  printf "%s\n" "$settings" | grep -qx "$want" || { echo "sshd: want $want" >&2; exit 1; }
done'
for arch in amd64 arm64; do
  image="ghcr.io/josegonzalez/tidepool-base:${version}-${arch}"
  run=(docker run --rm --platform "linux/${arch}")
  echo "== $image"
  "${run[@]}" --entrypoint /usr/local/bin/tidepool "$image" version
  "${run[@]}" --entrypoint /bin/sh "$image" -c "$base_checks"
  entrypoint=$(docker image inspect -f '{{json .Config.Entrypoint}}' "$image")
  echo "$entrypoint"
  [ "$entrypoint" = '["/usr/bin/tini","--","/usr/local/bin/tidepool","agent","--user-data","/etc/tidepool/user-data"]' ]
done

docker image ls ghcr.io/josegonzalez/tidepool
docker image ls ghcr.io/josegonzalez/tidepool-base
