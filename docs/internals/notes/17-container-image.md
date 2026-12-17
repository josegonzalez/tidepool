# #17 feat: add packaging and release workflows

## What the PRD said

§15.2 showed the image as `ghcr.io/<org>/tidepool:latest`, run with a host directory mounted at `/data`, and said the image includes `tofu`, `mosh-server` and the agent binaries for both architectures. It did not say which user the server runs as, how it binds the gateway's default port 22, or how the image is tagged and signed.

## What was done

The image is `ghcr.io/josegonzalez/tidepool`, built for `linux/amd64` and `linux/arm64` on Debian slim with `mosh`, `tini` and a checksummed OpenTofu. The agent binaries come with the agent (M5), and §15.2 says so. The container starts as root: its entrypoint, under `tini`, gives `/data` to the user `tidepool` (uid and gid 65532) when someone else owns it, then runs the server as `tidepool` with `setpriv`, keeping groups from `--group-add`. When the container's bounding set has `NET_BIND_SERVICE` (the default), the server gets it as an ambient capability, so the gateway can bind port 22; the binary carries no file capability, so it isn't in secure mode and Go keeps honoring `GOTRACEBACK`. With `--cap-drop ALL` the container runs with `--user 65532:65532` and a gateway port of 1024 or above; without `--user` it stops with a message. `docker exec` takes `--user tidepool`. Each release publishes `<version>`, and releases that are not prereleases also move `<major>.<minor>` and `latest`; images and `checksums.txt` are signed with cosign's keyless mode. §15.2 says all of this.

## Why

The user chose to start as root and then drop, so bind mounts work without preparing the host directory (2026-12-16). A file capability on the binary would make the container fail to start under `--cap-drop ALL` and turn off Go's tracebacks, so the capability is ambient and given only when the container has it.
