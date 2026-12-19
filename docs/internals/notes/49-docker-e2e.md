# #49 Add Docker end-to-end suite

## What the PRD said

§19 asks that the full cycle of create, idle, stop or terminate, and recreate with the same home and data volume works on every shipped provider example, Docker included. The plan's M6.8 named create, connect, record, stop on idle and recreate with volumes, and the issue left stop on idle to M7.1 and recreate with volumes to M8.1. §7.3.5 says that in a Docker container the agent runs sshd itself, that a `prebaked` image is built from a shipped Tidepool base image with the agent and sshd, and that a `mounted` agent installs sshd when it is missing. It didn't say how an end-to-end run reaches the control server from a container, or where it runs.

## What was done

`test/e2e` (build tag `e2e`, `mise run e2e`) builds the server and a static Linux agent, builds a server image around the agent, writes a configuration that declares the Docker example provider and a template of that image, and starts `tidepool server`. It signs in as the bootstrap admin, registers an SSH key, and runs its steps in order against one server: create (the agent joins, the `sshd` and `account` steps succeed and the container runs), connect (the OpenSSH client runs a command through the gateway), recording (the session's `.cast` parses as asciicast v2 with events in time order and holds the command's output), stop (the container stops and is kept), start (the same container runs again and the agent joins again), reconnect, and terminate (the container goes). The steps are a list that M7.1 and M8.1 add their steps to. On Linux the agents reach the server at the default bridge network's gateway, and elsewhere at `host.docker.internal`; two environment variables override them. It runs side by side with the other Docker suites in the `docker-provider` CI job.

The agent doesn't run or install sshd and there is no shipped base image yet, so the suite's image (Alpine with `openssh-server`, `sudo` and `tini`) starts sshd in its entrypoint before it runs the agent. The gap between §7.3.5 and the code is #181, which will replace the suite's image with the shipped one; the PRD is unchanged.

## Why

The user chose a CI job that runs a Docker provider end-to-end suite (2026-12-16). Running it in the existing `docker-provider` job, beside the suites that already wait on Docker there, costs less of the 10-minute CI budget than a job of its own, which would repeat the checkout, tool install and cache restore. Stop on idle and recreate with volumes wait for the features they test (M7.1, M8.1).
