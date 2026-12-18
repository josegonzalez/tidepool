# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# The control server image (PRD §15). GoReleaser builds it from a context
# that holds the binaries it compiled under <os>/<arch>/tidepool, so this
# file does not compile anything: build it with `mise run release:snapshot`,
# not `docker build .`.
#
# Base images are pinned by digest; Dependabot opens a pull request when a
# tag moves. OpenTofu is pinned by version and per-architecture SHA-256 below
# and is bumped by hand: take the checksums from the release's
# tofu_<version>_SHA256SUMS after verifying its cosign signature. The Docker
# CLI, which the Docker example provider runs (§7.3.5), is pinned the same
# way: Docker publishes no checksums for its static builds, so take them
# from docker-<version>.tgz downloaded over HTTPS from download.docker.com.

ARG DOCKER_VERSION=29.10.2
ARG DOCKER_SHA256_AMD64=6813af07af22b513006ef8c5a06ce9de8e19342274fdd300999ebd11ef5501d9
ARG DOCKER_SHA256_ARM64=99b00c61e432feedd1c723fb95c9d8b639e7d46948d527346764f467611d205f

# Downloads OpenTofu and checks it against its checksum on the build
# machine's own platform, so a cross-platform build doesn't emulate this.
FROM --platform=$BUILDPLATFORM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS tofu
ARG TARGETARCH
ARG TOFU_VERSION=1.13.11
ARG TOFU_SHA256_AMD64=a1a6709a90d0e83a8ad8108df9a1aeec7e9d33127670e5a4ccbe244125a79e44
ARG TOFU_SHA256_ARM64=f161e2190a1b1c743748bc73acb2a0d9f139e01334d10fbf5213ced0cf7484aa
ADD https://github.com/opentofu/opentofu/releases/download/v${TOFU_VERSION}/tofu_${TOFU_VERSION}_linux_${TARGETARCH}.tar.gz /tmp/tofu.tar.gz
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) sum="$TOFU_SHA256_AMD64" ;; \
      arm64) sum="$TOFU_SHA256_ARM64" ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    echo "$sum  /tmp/tofu.tar.gz" | sha256sum -c -; \
    mkdir -p /out; \
    tar -xzf /tmp/tofu.tar.gz -C /out tofu; \
    chmod 0755 /out/tofu

# The Docker CLI from Docker's static build for each architecture, checked
# against its checksum; only the stage for the target platform is built.
FROM --platform=$BUILDPLATFORM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS docker-amd64
ARG DOCKER_VERSION
ARG DOCKER_SHA256_AMD64
ADD https://download.docker.com/linux/static/stable/x86_64/docker-${DOCKER_VERSION}.tgz /tmp/docker.tgz
RUN set -eu; \
    echo "$DOCKER_SHA256_AMD64  /tmp/docker.tgz" | sha256sum -c -; \
    mkdir -p /out; \
    tar -xzf /tmp/docker.tgz -C /out --strip-components=1 docker/docker; \
    chmod 0755 /out/docker

FROM --platform=$BUILDPLATFORM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS docker-arm64
ARG DOCKER_VERSION
ARG DOCKER_SHA256_ARM64
ADD https://download.docker.com/linux/static/stable/aarch64/docker-${DOCKER_VERSION}.tgz /tmp/docker.tgz
RUN set -eu; \
    echo "$DOCKER_SHA256_ARM64  /tmp/docker.tgz" | sha256sum -c -; \
    mkdir -p /out; \
    tar -xzf /tmp/docker.tgz -C /out --strip-components=1 docker/docker; \
    chmod 0755 /out/docker

FROM docker-${TARGETARCH} AS docker

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# mosh provides mosh-server, which the gateway runs for mosh sessions
# (§7.13.2). tini is PID 1: mosh-server detaches from the process that
# started it, so something has to reap it when it exits. setpriv, which the
# entrypoint uses to drop to the tidepool user, comes with util-linux. jq and
# openssh-client are for the Docker example provider: it reads requests with
# jq, and reaches ssh:// Docker hosts through ssh. /usr/local/bin/tidepool
# is a link to the agent binary of the image's own architecture, copied
# below, so the binary is in the image once.
ARG TARGETARCH
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates jq mosh openssh-client tini; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd --system --gid 65532 tidepool; \
    useradd --system --uid 65532 --gid tidepool --home-dir /home/tidepool --create-home --shell /usr/sbin/nologin tidepool; \
    mkdir -p /data; \
    chown tidepool:tidepool /data; \
    chmod 0700 /data; \
    ln -s "/usr/local/lib/tidepool/agent/linux/${TARGETARCH}/tidepool" /usr/local/bin/tidepool

COPY --from=tofu /out/tofu /usr/local/bin/tofu
COPY --from=docker /out/docker /usr/local/bin/docker
COPY --chmod=0755 scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint
# The agent binaries the server serves to servers (§7.6.4), as
# linux/<arch>/tidepool. A release's context holds both architectures'; a
# snapshot builds each platform's image from a context of its own
# binary only.
COPY --chmod=0755 linux /usr/local/lib/tidepool/agent/linux

# mosh-server refuses to start without a UTF-8 locale.
ENV LANG=C.UTF-8

# /data holds the database, the keys and the recordings (§9): it is the
# server user's alone. A new named volume takes that owner and mode from the
# image, and the entrypoint gives a bind mount to the tidepool user.
VOLUME ["/data"]
WORKDIR /data

# The gateway (ssh_listen), the UI and API (http_listen) and the mosh UDP
# range (mosh_udp_ports), at their defaults. The container runs with host
# networking (§15.1), so these document the ports rather than publish them.
# Metrics (metrics_listen) stay on 127.0.0.1:9464 unless configured.
EXPOSE 22/tcp 8080/tcp 8443/tcp 60000-61000/udp

# The container starts as root so the entrypoint can fix /data's owner, and
# the entrypoint runs tidepool as the tidepool user (scripts/
# docker-entrypoint.sh). `docker exec` runs as root: pass `--user tidepool`
# to run CLI commands.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/docker-entrypoint", "/usr/local/bin/tidepool"]
CMD ["server"]
