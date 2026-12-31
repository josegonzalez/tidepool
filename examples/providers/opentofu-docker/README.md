# OpenTofu Docker module

This folder is Tidepool's OpenTofu Docker example (PRD §7.3.2, §7.3.3), a module provider that runs each server as a container on the operator's Docker host with the [kreuzwerker/docker](https://search.opentofu.org/provider/kreuzwerker/docker) provider. It shows the module contract next to the Docker script example in `../docker`, and it is meant to be read and changed. It isn't compiled into Tidepool.

It needs OpenTofu 1.11 or later (`tofu`, which the Tidepool image ships) and the `docker` CLI on the control server, because the module starts and stops the container with `docker container start` and `docker container stop`, copies the user-data in with `docker container cp`, and reads the container's addresses with `docker container inspect`. The image ships the CLI too. The first `tofu init` downloads the providers from the OpenTofu registry into the plugin cache (`<data_dir>/provider-cache/tofu`), so the control server needs to reach `registry.opentofu.org` and `github.com` once. The committed `.terraform.lock.hcl` pins `kreuzwerker/docker` 4.7.0 and `hashicorp/local` 2.9.1 with checksums for Linux and macOS on amd64 and arm64.

## Installing

Modules live in `<data_dir>/providers` (`/data/providers` in the image), a folder whoever runs the server fills. Tidepool refuses a module with a link or a special file, or with anything, from the module down or from its folder up to `/`, that group or others can write or that isn't owned by the server's user or root. So copy the folder in as root and leave it read-only for everyone else:

```shell
dest=/var/lib/tidepool/providers/opentofu-docker
sudo install -d -o root -g root -m 0755 "$dest" "$dest/volume" "$dest/snapshot" "$dest/catalog"
cd examples/providers/opentofu-docker
sudo install -o root -g root -m 0644 *.tf tidepool.json .terraform.lock.hcl "$dest/"
for d in volume snapshot catalog; do
  sudo install -o root -g root -m 0644 "$d"/*.tf "$dest/$d/"
done
sudo install -o root -g root -m 0644 volume/.terraform.lock.hcl "$dest/volume/"
sudo install -o root -g root -m 0644 snapshot/.terraform.lock.hcl "$dest/snapshot/"
```

Here `/var/lib/tidepool` is the folder mounted at `/data`. Keep the `.terraform.lock.hcl` files, so every call installs the provider from the plugin cache, checked against its checksums.

OpenTofu runs each call in a folder under `<data_dir>/provider-runs`, and the Docker provider makes its Unix socket in a private folder of the call's own in the server's temporary folder (`TMPDIR`, `/tmp` in the container), so the socket's path stays under the 108-byte (Linux) and 104-byte (macOS) limit whatever `storage.data_dir` is.

### Declared in the configuration file

```yaml
providers:
  - name: docker-tofu
    type: opentofu
    module:
      path: opentofu-docker        # relative to <data_dir>/providers
    env:
      DOCKER_HOST: unix:///var/run/docker.sock
      TF_VAR_runtimes: '["runc", "runsc"]'
      TF_VAR_networks: '[]'
      TF_VAR_sizes: '[{name = "small", cpus = 1, memory = 1024}, {name = "large", cpus = 2, memory = 4096}]'
```

The `TF_VAR_` values are OpenTofu expressions, so lists and objects are written as they would be in HCL.

### Managed in the admin pages

A provider made in the admin pages, the API or the CLI can set only the variables that the configuration file lists in `providers_allowed_env`, and of OpenTofu's own variables only `TF_VAR_*` and `TF_TOKEN_*`. These are the module's settings that are safe to let those admins set:

```yaml
providers_allowed_env:
  - TF_VAR_sizes
  - TF_VAR_stop_timeout
```

Then create the provider and choose the module's folder:

```shell
tidepool providers create docker-tofu --type opentofu --module opentofu-docker --env-file docker-tofu.env
```

`docker-tofu.env` holds the values, one `NAME=value` per line.

`TF_VAR_runtimes` and `TF_VAR_networks` decide what templates may choose, so they belong to declared providers only. An admin who could set them could allow `privileged` or the `host` network, and these limits exist to refuse both. Keep the Docker host to declared providers too, unless the admins who manage providers may have root on the Docker host:

- `DOCKER_HOST` decides which Docker the module drives. It can name the control server's own socket, which is root on that host.
- `DOCKER_CERT_PATH` and `DOCKER_TLS_VERIFY` are a `tcp://` host's client TLS. A database provider can't set `DOCKER_CERT_PATH` anyway, because it is a `*PATH` name.
- `TF_VAR_helper_image` is the image snapshots are archived and restored in, with the volumes mounted. An admin who could set it could run any image there.

## Docker host

The host comes only from OpenTofu's environment, that is, from the provider's `env` and `pass_env`. The Docker provider and the `docker` CLI read the same variables, and nothing a template sets reaches them:

- `unix:///path/to.sock` is the control server's own Docker through its socket mounted into the Tidepool container (the default, `/var/run/docker.sock`, when `DOCKER_HOST` is unset), or OrbStack's. Mounting the socket gives Tidepool, and anything that compromises it, root on that host. In the container, add the socket's group: `--group-add "$(stat -c %g /var/run/docker.sock)"`.
- `tcp://host:2376` with client TLS needs `DOCKER_CERT_PATH`, a folder holding `ca.pem`, `cert.pem` and `key.pem`, and `DOCKER_TLS_VERIFY=1`. The Docker provider's `DOCKER_CA_MATERIAL`, `DOCKER_CERT_MATERIAL` and `DOCKER_KEY_MATERIAL` aren't enough, because the CLI that stops containers doesn't read them.
- `ssh://user@host` runs `ssh`, which reads the server user's own `~/.ssh` (its configuration, `known_hosts` and keys), not the call's `HOME`. Set those up for the user the server runs as, or pass `SSH_AUTH_SOCK` with `pass_env`.

The module has one host, and it doesn't use the server's region. Use one provider per host.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `sizes` | `1cpu-1g`, `2cpu-4g`, `4cpu-8g` | The sizes templates may choose, a list of `{ name, cpus, memory, hourly_cents }`, with `memory` in MiB and `hourly_cents` optional. A template's `size` must be one of them; without one, a server gets the first. With `hourly_cents`, the module reports it as the server's cost estimate. |
| `runtimes` | `["runc", "runsc"]` | The runtimes templates may choose, among `runc`, `runsc` (gVisor), `sysbox-runc` and `privileged`. The first is used without the option. `privileged` is root on the host. |
| `networks` | `[]` | The Docker networks templates may join. With none, containers use Docker's bridge and the agent's tunnel. |
| `stop_timeout` | `10` | Seconds a container has to stop on stop and destroy before it is killed. Keep it well below the provider's `timeout`. |
| `helper_image` | `busybox:1.37` pinned by digest | The image snapshots are archived and restored in, with `tar`, as the Docker script's `DOCKER_PROVIDER_HELPER_IMAGE`. |

## Template options

A template chooses with its `provider_options` among what the settings allow. Any other option, or a value the settings don't allow, fails the call with a message saying why.

| Option | Values |
| --- | --- |
| `runtime` | one of `runtimes` |
| `network` | one of `networks`; the container joins it in place of Docker's bridge |

For example, in a template: `provider_options: { runtime: runsc }`. The template also sets the `image`, the `size` and the `arch` (`amd64` or `arm64`, the platform pulled).

A template can't choose the host, privileged mode (except as an allowed `runtime`), host networking (except as an allowed `network`), devices, capabilities or host mounts. The module never sets devices, capabilities or bind mounts.

## What it does

- `create` pulls the template's image for its arch (and keeps it when the server goes), and makes a container named `tpi-<16 hex digits>` with the server's labels, the size's limits, the runtime and network, and no published ports, copies the user-data into it as `/etc/tidepool/user-data` (root, mode 0600) for the agent, which the image runs as PID 1, and only then starts it. The copy is `docker container cp -` reading a tar archive of the file from its standard input, run by the `hashicorp/local` provider's ephemeral `local_command`, so the module writes no file and keeps nothing in OpenTofu's state. Only the runner's inputs file (mode 0600) in the call's working directory holds the user-data, which holds the join token, until the call ends. A volume spec with an id mounts that named volume, which must exist; one without gets an anonymous Docker volume at its mount path, removed with the container. Containers get `net.ipv4.ip_unprivileged_port_start=23`, except on the `host` network, so that nobody but root can take sshd's port 22 while it reloads. A container made before the module set this keeps Docker's limit, 0, until its server is made again.
- `stop` and `start` apply the module again with `tidepool_power` `off` or `on`: the container is stopped with `docker container stop` and kept, filesystem and all, and started again. A `start` copies its user-data, with a fresh join token, into the stopped container before starting it, so an agent whose certificate expired while the server was stopped joins again, and answers `user_data_delivered` (PRD §7.4.5). A container stopped behind Tidepool's back is started at the next apply with the power on, and every `stop` stops the container again, even one started outside Tidepool. An apply with the power on that only checks the container (`status`) copies the same user-data in again.
- `status` refreshes the state and answers `running` or `stopped` by the power, or `gone` once the container no longer exists. A container stopped outside Tidepool keeps being reported as `running` until the next `start`.
- A server keeps the image it was made from: a tag that moves on the host doesn't replace its container.
- `destroy` removes the container and its anonymous volumes, and keeps its named volumes.
- `list` is answered by Tidepool from what it keeps, without running the module.

The outputs are `instance_id` (the container's name), `addresses` (no public addresses, and the container's addresses on its networks as private ones), `cost_estimate` and `user_data_delivered`. The user-data input is `sensitive` and isn't kept in the state, which Tidepool encrypts.

## Volumes and snapshots

`tidepool.json` lists the modes beyond a server's own that the module supports, and each runs a folder of its own, with a state of its own for each volume and snapshot:

- `volume-create` (the `volume` folder) makes a named Docker volume, `tpv-<16 hex digits>`, with the request's labels. Its id is the volume's name, which a server's volume spec names to mount it.
- `snapshot-create` (the `snapshot` folder) makes a snapshot volume, `tps-<16 hex digits>`, and archives the volume into it with `tar`, in a throwaway container of `helper_image` with no network, every capability dropped but `CHOWN`, `DAC_OVERRIDE`, `FOWNER` and `FSETID`, `no-new-privileges`, and capped processes and memory, which mounts the two volumes and nothing else.
- `volume-from-snapshot` makes a new named volume and unpacks the snapshot's archive into it the same way.
- `volume-delete` and `snapshot-delete` remove the volume. Docker refuses to remove a volume a container still mounts.
- `regions` and `sizes` (the `catalog` folder) answer the module's one region, `local`, and the names of `sizes`, without keeping any state.

Tidepool also reads `tidepool.json` before it terminates a server: `volume-detach` isn't listed, so the server isn't stopped first.

Volume and snapshot ids have to be `tpv-` or `tps-` and 16 hex digits, on a volume whose `tidepool.docker.kind` label is `volume` or `snapshot`, so an id can't name a host path or another volume on the host, and a volume or snapshot that doesn't exist fails the call before Docker would make an empty one in its place. The module checks only shape and kind: that a volume belongs to the calling user is Tidepool's to check. Docker can't add or remove a container's mounts, and its volumes have no size, so `volume-attach`, `volume-detach` and `volume-resize` aren't listed and are answered as unsupported, as the Docker script does: a server's volumes are mounted when it is created.

## Not supported

Bind mounts and the script's `agent` and `storage` options. The Docker script example in `../docker` has them. A paused container isn't unpaused by `start`.

## Testing

`mise run lint` checks the module with `tofu fmt -check` and `tofu validate`. `mise run test:tofu-docker` runs the conformance suite and more through Tidepool's OpenTofu runner and its `http` state backend against the local Docker (`test/tofudocker`), one of its tests with encrypted states.
