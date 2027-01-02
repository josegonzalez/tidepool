# Docker provider

`provider.sh` is Tidepool's Docker example provider (PRD §7.3.5): a script provider that runs each server as a container on one of its Docker hosts. It is a starting point to read and change, not code compiled into Tidepool.

It needs `bash`, `jq` and the `docker` CLI on the control server, and `ssh` for `ssh://` hosts. The Tidepool image includes all of them.

## Installing

Scripts live in `<data_dir>/providers` (`/data/providers` in the image), a folder whoever runs the server fills. Tidepool refuses a script, or any folder from it up to `/`, that group or others can write or that isn't owned by the server's user or root, so make the folder root's and leave the script read-only for everyone else:

```shell
sudo install -d -o root -g root -m 0755 /var/lib/tidepool/providers
sudo install -o root -g root -m 0755 examples/providers/docker/provider.sh /var/lib/tidepool/providers/docker.sh
```

Here `/var/lib/tidepool` is the folder mounted at `/data`. A provider managed in the admin pages names a file directly in the providers folder; a declared provider may also use a folder of its own under it (`docker/provider.sh`), made the same way.

### Declared in the configuration file

```yaml
providers:
  - name: docker
    type: script
    script:
      path: docker.sh              # relative to <data_dir>/providers
    env:
      DOCKER_HOST: unix:///var/run/docker.sock
      DOCKER_PROVIDER_RUNTIMES: runc,runsc
```

### Managed in the admin pages

A provider made in the admin pages, the API or the CLI can only set the variables the configuration file lists in `providers_allowed_env`. These are the ones this script reads that are safe to let those admins set:

```yaml
providers_allowed_env:
  - DOCKER_PROVIDER_SIZES
  - DOCKER_PROVIDER_TLS_CA
  - DOCKER_PROVIDER_TLS_CERT
  - DOCKER_PROVIDER_TLS_KEY
  - DOCKER_PROVIDER_SSH_KEY
  - DOCKER_PROVIDER_SSH_KNOWN_HOSTS
```

Then create the provider and choose `docker.sh` as its script:

```shell
tidepool providers create docker --script docker.sh --env-file docker.env
```

`docker.env` holds the values (`DOCKER_PROVIDER_SIZES=small=1:1g`, one per line, with quoted values for PEM keys that span lines).

`DOCKER_PROVIDER_RUNTIMES` and `DOCKER_PROVIDER_NETWORKS` decide what templates may choose, so they belong to declared providers only: an admin who could set them could allow `privileged` or the `host` network, which is what these limits are there to refuse. Keep the others to declared providers too, unless the admins who manage providers may have root on the Docker hosts:

- `DOCKER_HOST` and `DOCKER_PROVIDER_HOSTS` decide which Docker the script drives and where its credentials go. Either can name the control server's own socket, which is root on that host.
- `DOCKER_PROVIDER_BIND_ROOT` and `DOCKER_PROVIDER_AGENT_BINARY` name paths on the Docker hosts that containers get.
- `DOCKER_PROVIDER_HELPER_IMAGE` is an image that runs with volumes and the bind root mounted.

## Hosts

Each Docker host is a region, and a template's regions are host names.

| Setting | Meaning |
| --- | --- |
| `DOCKER_HOST` | The only host, as region `local`. Defaults to `unix:///var/run/docker.sock`. |
| `DOCKER_PROVIDER_HOSTS` | Several hosts, `name=url,name=url`. The first is the default region. Replaces `DOCKER_HOST`. |

A host is one of:

- `unix:///path/to.sock`: the control server's own Docker through its socket mounted into the Tidepool container, or OrbStack's (`unix:///Users/me/.orbstack/run/docker.sock`). Mounting the socket gives Tidepool, and anything that compromises it, root on that host. In the container, add the socket's group: `--group-add "$(stat -c %g /var/run/docker.sock)"`.
- `ssh://[user@]host[:port]`: Docker over SSH. Set `DOCKER_PROVIDER_SSH_KNOWN_HOSTS` to the host's `known_hosts` lines (host keys are always checked) and `DOCKER_PROVIDER_SSH_KEY` to a private key, or, for a declared provider, pass `SSH_AUTH_SOCK` with `pass_env`. The user needs Docker on the host.
- `tcp://host:port` with client TLS: set `DOCKER_PROVIDER_TLS_CA`, `DOCKER_PROVIDER_TLS_CERT` and `DOCKER_PROVIDER_TLS_KEY` to the PEM contents, or, for a declared provider, `DOCKER_CERT_PATH` to a folder holding `ca.pem`, `cert.pem` and `key.pem`. Plain `tcp://` without TLS is refused.

Host names are 1-64 letters, digits, `.`, `_` and `-`. A host can't be IPv6 in brackets, and a URL with a path or anything else is refused.

## Sizes

`DOCKER_PROVIDER_SIZES` names CPU and memory limits, `name=cpus:memory`, such as `small=0.5:512m,2cpu-4g=2:4g`. The default is `1cpu-1g=1:1g,2cpu-4g=2:4g,4cpu-8g=4:8g`. A template's `size` must be one of them; without one, a server gets the first.

## Template options

A template chooses with its `provider_options` among what the operator's settings allow. Any other option, or a value the settings don't allow, fails the call with a message saying why.

| Option | Values | Operator setting |
| --- | --- | --- |
| `runtime` | `runc`, `runsc` (gVisor), `sysbox-runc` or `privileged` | `DOCKER_PROVIDER_RUNTIMES` lists the runtimes templates may choose, `runc,runsc` by default; the first is used without the option. `privileged` is root on the host, and devcontainers need `sysbox-runc` or `privileged`. |
| `storage` | `volume` (named volumes, the default) or `bind` (folders on the host) | `bind` needs `DOCKER_PROVIDER_BIND_ROOT`, the host folder they are made in. Make it mode 0700, owned by root, on a filesystem mounted `nosuid,nodev`, so files from inside a server can't be used on the host. |
| `agent` | `prebaked` (the image runs the agent, the default) or `mounted` | `prebaked` needs an image built from the Tidepool base server image (see "Server images"). `mounted` needs `DOCKER_PROVIDER_AGENT_BINARY`, the agent's path on every host; it is bind-mounted read-only at `/usr/local/bin/tidepool` and run as `tidepool agent --user-data /etc/tidepool/user-data` under Docker's `--init`, and the agent installs sshd when the image has none. |
| `network` | a Docker network name | `DOCKER_PROVIDER_NETWORKS` lists the networks templates may join; none by default, so containers use Docker's bridge and the agent's tunnel. A network shared with the Tidepool container suits containers on the control server's own host. |

For example, in a template: `provider_options: { runtime: runsc, storage: bind }`.

## Server images

A template's `image` with the default `prebaked` agent is built `FROM` the Tidepool base server image, `ghcr.io/josegonzalez/tidepool-base`, published for `linux/amd64` and `linux/arm64` with every release under the release's version, `MAJOR.MINOR` and `latest`, and signed with cosign like the control server image. It is Debian slim with the agent, `openssh-server`, `sudo` and `tini`, and its entrypoint runs `tidepool agent --user-data /etc/tidepool/user-data` under `tini`. Add what your developers need and keep the entrypoint, and pin the base by digest:

```dockerfile
FROM ghcr.io/josegonzalez/tidepool-base:1.4@sha256:<digest>
RUN apt-get update && apt-get install -y --no-install-recommends git build-essential && rm -rf /var/lib/apt/lists/*
```

Check its signature before you build from it:

```sh
cosign verify ghcr.io/josegonzalez/tidepool-base:1.4 \
  --certificate-identity-regexp '^https://github.com/josegonzalez/tidepool/\.github/workflows/release\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The image holds no sshd host keys: each container makes its own the first time the agent starts sshd. Password, keyboard-interactive and root logins are off; users log in with Tidepool's SSH certificates. The agent starts sshd once its `sshd` bootstrap step has made sshd trust Tidepool's SSH CA, starts it again when it stops, and, after a restart, starts it at once when an earlier step already did, so direct SSH works while the control server can't be reached. The agent's version matches the base image's, and it upgrades itself to the control server's (PRD §7.6.4).

With a `mounted` agent, any image works: when it has no sshd, the agent installs `openssh-server` with the first package manager it finds of `apk`, `apt-get`, `dnf`, `microdnf`, `yum` and `zypper`, and the `sshd` step fails when there is none. Either way the agent's settings turn password logins off. The agent never installs or starts sshd where PID 1 is a service manager (systemd, OpenRC, runit, s6, supervisord, or a sysvinit `init` with sshd's init script), as in a Sysbox container with an init system, since the service manager owns it there; under `tini` or Docker's `--init` it always runs sshd itself. sshd's log is `sshd.log` in the agent's state folder (`/var/lib/tidepool-agent`).

## What it does

- `create` makes a container named `tpi-<16 hex digits>` with the request's labels, the size's limits, the template's platform, runtime and network, and no published ports; copies the user-data into it as `/etc/tidepool/user-data` (root, mode 0600) for the agent, as a tar archive whose entries root owns, since the agent refuses a file another user owns; and starts it. Volumes with an id are mounted at their mount paths; a volume without an id gets an anonymous volume that goes with the container. Containers get `net.ipv4.ip_unprivileged_port_start=23`, except on the `host` network, so that nobody but root can take sshd's port 22 while it reloads.
- `start` and `stop` are `docker start` and `docker stop`, which keeps the container and its filesystem. Docker kills a container that isn't stopped after 10 seconds, so a server can't hold up its stop. Before it starts the container, `start` copies the request's user-data, which holds a fresh join token, in as `/etc/tidepool/user-data` (root, mode 0600), so an agent whose certificate expired while the server was stopped joins again, and answers `{"user_data_delivered": true}` (PRD §7.4.5). `start` unpauses a paused container, which `status` reports as stopped. `destroy` removes the container and its anonymous volumes and keeps the named ones; destroying what is gone succeeds.
- `status` maps the container's state to `running`, `stopped`, `pending` or `gone`, with its addresses on its networks. `list` finds the containers with the request's labels on every host.
- `volume-create` makes a named volume (`tpv-…`) or a folder under the bind root (`tpb-…`, mode 0700). Docker volumes have no size, so the requested size isn't applied. `volume-delete` refuses a volume or folder a container still mounts; a folder is emptied with only it mounted, then removed. The folder's name comes from the labels `tidepool.installation` and `tidepool.volume`, so that it can be found again, and a file beside it, named as the folder with `.owner` after it, says whose it is. Servers see only the folder. No delete touches a folder whose file names another volume. A folder with such a file belongs to the script, whatever is in it: if you move a folder away, move its `.owner` file with it. A folder that is a symlink, or that is a mount or has one in it, is neither used for a new volume nor deleted.
- A `volume-delete` or `snapshot-delete` without an id cleans up after a create that failed or never answered. It removes the volumes on the request's host with both labels (`tidepool.installation`, and `tidepool.volume` or `tidepool.snapshot`), and the bind folder of that name when its `.owner` file names the same two. A template without regions gives requests without one. Its volume was made on the host that was first then, so every host in `DOCKER_PROVIDER_HOSTS` is looked at; that deletes nothing else, since no two volumes have the same label.
- Such a delete fails, and Tidepool keeps the entry and tries again, when a label is missing, a host can't be reached or the request's host isn't in `DOCKER_PROVIDER_HOSTS` any more, so keep a host there until its `lost` entries are deleted. It also fails when a folder of that name isn't known to be the volume's; the error names the folder. Look at it on the host, and unmount it, move it away or delete it, with its `.owner` file, and the next try ends the entry. When `DOCKER_PROVIDER_BIND_ROOT` is set, the folder must exist on every host, also on those without bind storage.
- It can't find a bind folder after `DOCKER_PROVIDER_BIND_ROOT` was changed or unset, nor one that an older version of the script made: before you change the root, or if you used bind storage with an older version, look in the root for `tpb-` folders that no volume has as its id.
- `volume-create`, `snapshot-create` and `volume-from-snapshot` exit 73 when they fail before they ask Docker to make anything: a request or a setting that is refused, or a Docker that doesn't answer. Any later failure exits 1, and Tidepool keeps the volume or snapshot as `lost`, also when Docker refused it or a failed copy was cleaned up. The script can't be sure then: after a lost connection, Docker may still be making it. Delete such an entry, which removes whatever there is.
- `snapshot-create` archives a volume with `tar` into a snapshot volume (`tps-…`) on the same host, in a throwaway container of `DOCKER_PROVIDER_HELPER_IMAGE` (`busybox:1.37` pinned by digest by default) with no network, every capability dropped but `CHOWN`, `DAC_OVERRIDE`, `FOWNER` and `FSETID`, `no-new-privileges`, and capped processes and memory. `volume-from-snapshot` makes a volume from it on that host, and `snapshot-delete` removes it. A volume or snapshot id counts only when its volume has the `tidepool.docker.kind` label the script gave it (`volume` or `snapshot`), so an id can't name another volume on the host.
- `volume-attach`, `volume-detach` and `volume-resize` exit 64: Docker can't change a running container's mounts, so volumes are mounted when the container is made.
- `regions` lists the hosts and `sizes` the sizes.
- `modes` lists every mode the script supports. `volume-detach` isn't one, so Tidepool terminates a server without stopping it first.

Ids are `<host>:<name>`, so a call that names only an id finds its host. The script keeps no state, and every value from the request is read with `jq`, checked, and passed to `docker` as an argument of its own. Labels and options with control characters, NUL included, are refused.

## Writing your own provider

Have your script answer `modes` with every mode it supports:

```json
{"result": {"modes": ["create", "start", "stop", "destroy", "status", "list", "modes"]}}
```

Tidepool stops a server that has volumes before it terminates it, unless `volume-detach` isn't listed. A script without `modes`, which exits 64 for it, works too, but when it can't detach volumes and its `stop` keeps failing, a terminate can get stuck. The list has to be complete: if your script supports `volume-detach` and doesn't list it, what a server wrote last can be lost. A list with a name that isn't a mode isn't used, nor is one that takes longer than a minute.

When `volume-create`, `snapshot-create` or `volume-from-snapshot` fails, exit 73, with nothing at all on stdout, only when you are sure that nothing was made and nothing is left, as when a quota is full. An empty list after a failed request isn't enough, since the request may still be running. After any other exit, Tidepool shows the volume or snapshot as `lost`, since it may exist and cost money. So label everything you make with the request's labels, and never pass on a status by accident: a command that fails under `set -e`, or a wrapper, can end your script with its own 73 or 64, which Tidepool would take as yours. Turn the status of each command into one that you chose.

Deleting a `lost` entry runs `volume-delete` without `volume.id`, or `snapshot-delete` without `snapshot_id`. Delete what has both labels of the request, `tidepool.installation` and `tidepool.volume` (or `tidepool.snapshot`), in the request's `region`. A template without regions gives no `region`: look wherever your script may have made it then. Exit 0 when you are sure that there is nothing, and fail when you can't look. Never delete by one label alone: the others with it belong to somebody else.

Before you upgrade a server whose script was written for an earlier version, change all three. An ordinary failure used to leave nothing, and now leaves a `lost` entry. If your script fails for a missing id, the entry stays `deleting` and Tidepool tries again until it works. Such an entry doesn't count toward storage and its name is free, but its owner's offboarding waits for it, and a snapshot's also keeps the owner's servers and volumes from being transferred. To end it, have the script accept a missing id; the next try then deletes the entry. If you can't delete at the provider, exit 64: the entry goes back to `lost` with an error, and offboarding goes on and names it.

A provider that makes containers should also start them with `--sysctl net.ipv4.ip_unprivileged_port_start=23`. Docker's default, 0, lets every user bind every port, so a user could take port 22 while sshd reloads. The agent can't set this in a container whose `/proc/sys` is read-only. Without it, the agent has sshd reload only while no process with a uid of 1000 or more runs. Until then, sshd keeps its old settings: password logins and keys in users' own files may still work, and certificate logins may fail. The `sshd` step in the server's progress names the process that holds it up.

## Testing

`mise run test:bats` runs `test/bats/docker-provider.bats` with a fake `docker`, and `mise run test:docker` runs the conformance suite and more against the local Docker (`test/dockerprovider`).
