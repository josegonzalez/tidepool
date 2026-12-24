# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# The Tidepool base server image (PRD §7.3.5), ghcr.io/josegonzalez/tidepool-base:
# the agent and sshd, for the Docker example provider's `prebaked` agent.
# Build a server image `FROM` it and add what your developers need; keep
# its entrypoint, which runs the agent. The agent starts sshd once it has
# made sshd trust Tidepool's SSH CA, and keeps it running.
#
# GoReleaser builds it from a context that holds the binaries it compiled
# under linux/<arch>/tidepool, as for the control server image, so build it
# with `mise run release:snapshot`, or from a folder laid out the same way:
# `docker build -f images/base/Dockerfile <context>`.
#
# The base image is pinned by the same digest as the control server image's,
# and Dependabot moves both. The image has no host keys: each container makes
# its own the first time the agent starts sshd. It runs no service but tini,
# the agent and sshd.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

# openssh-server is sshd; sudo is for the owner's account (§7.9.2); tini is
# PID 1, reaping sshd, which leaves the agent's process as a daemon, and
# passing docker stop's SIGTERM to the agent. The package makes host keys
# when it is installed, which are removed so no two containers share them.
# Password, keyboard-interactive and root logins are off: users log in with
# Tidepool's SSH certificates, which the agent's sshd step makes sshd trust
# in its own drop-in, which turns password logins off too.
ARG TARGETARCH
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates openssh-server sudo tini; \
    rm -rf /var/lib/apt/lists/*; \
    rm -f /etc/ssh/ssh_host_*; \
    printf '%s\n' \
      '# The Tidepool base image: certificate logins only.' \
      'PasswordAuthentication no' \
      'KbdInteractiveAuthentication no' \
      'PermitRootLogin no' \
      > /etc/ssh/sshd_config.d/20-tidepool-base.conf; \
    mkdir -p /etc/tidepool /run/sshd; \
    chmod 0755 /etc/tidepool

COPY --chmod=0755 linux/${TARGETARCH}/tidepool /usr/local/bin/tidepool

ENV LANG=C.UTF-8

# sshd's port, reached through the agent's tunnel (§7.6.2); nothing is
# published.
EXPOSE 22/tcp

# The agent runs as root, as it makes accounts and runs sshd. It reads the
# user-data the provider copies in before each start (§7.4.2).
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/tidepool", "agent", "--user-data", "/etc/tidepool/user-data"]
