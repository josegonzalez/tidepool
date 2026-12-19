# The image the end-to-end suite's servers run: sshd and a prebaked agent,
# as the Docker example provider expects (§7.3.5). The build context holds
# the linux agent the suite built. tini is PID 1, so docker stop's SIGTERM
# reaches the agent and the container stops at once.
# The agent doesn't start sshd yet and there is no shipped base server
# image, so the entrypoint starts sshd itself; swap this image for the
# shipped one when #181 adds it.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache openssh-server sudo tini
COPY tidepool /usr/local/bin/tidepool
# sshd starts first and daemonizes, writing /run/sshd.pid, which the
# agent's sshd step signals to reload; the agent then reads the user-data
# the provider copies in before each start.
ENTRYPOINT ["/sbin/tini", "--", "/bin/sh", "-c", "ssh-keygen -A && /usr/sbin/sshd && exec /usr/local/bin/tidepool agent --user-data /etc/tidepool/user-data"]
