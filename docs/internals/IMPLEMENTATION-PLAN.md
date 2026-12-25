# Implementation plan

Tidepool is built in milestones, in the order below. Each milestone is a GitHub issue under the umbrella issue, and each feature in it is a sub-issue worked as one PR. A feature includes its API, CLI and UI pieces where the PRD has them, once the UI shell (M3) exists.

Every PR keeps these gates green: `mise run lint`, `mise run test`, `mise run coverage` (at least 95% in total), and the integration and UI suites where the change touches what they cover. Deviations from the PRD are made in the PRD in the same PR, with a note in `docs/internals/notes/`.

## M0 - scaffold

- **M0.1 binary, tooling and CI.** `cmd/tidepool` on cli-skeleton with the `version` command, `mise.toml` and `mise.lock`, `.golangci.yml`, the coverage gate script, `ci.yml` (lock check, generate diff, lint, tests, coverage gate, shellcheck and bats), `docs/development.md`.
- **M0.2 packaging and release.** `.goreleaser.yaml`, `Dockerfile` (with `tofu` and `mosh-server`), `build.yml`, `vulncheck.yml`, `release.yml`, dependabot.

Done when CI runs lint, tests and the coverage gate on a PR, and a snapshot build produces binaries and an image.

## M1 - core

- **M1.1 configuration** (§7.25): YAML and `TIDEPOOL_*`, the defaults blocks, redaction, reload.
- **M1.2 store and migrations** (§10.1): SQLite, embedded migrations, test helpers.
- **M1.3 job queue and clock** (§9): durable jobs with retries and backoff (§7.34.1), injectable clock.
- **M1.4 HTTP server** (§9, §13.1, §13.14): `tidepool server`, router, OpenAPI spec and codegen with response validation in tests, `/healthz`, `/metrics`, graceful shutdown.
- **M1.5 audit log** (§7.27).
- **M1.6 users, sessions and sign-in** (§7.26.1, §7.26.2): argon2id, sessions, rate limiting, proxy-header sign-in, bootstrap admin, invites, profiles, SSH keys.
- **M1.7 API tokens, groups and permission sets** (§7.26.3 to §7.26.5).

Done when users can be invited, sign in, manage keys and tokens, and every write is audited, through the API.

## M2 - design review

- **M2.1 design decisions** (§11, §12, §14): variants in Claude Design for the visual language, main screens, mobile layouts and CLI output, chosen by the user and recorded in the PRD and `docs/internals/ui-layout.md`.

## M3 - UI shell

- **M3.1 layout, theme and asset pipeline** (§11, §12): Tide tokens, theme modes, top bar, vendored HTMX, Alpine, xterm.js and asciinema-player, Playwright harness.
- **M3.2 sign-in and account pages** (§7.24, §7.26).
- **M3.3 admin pages for users, invites, groups, permission sets and the audit log.**
- **M3.4 activity feed and live updates** (§7.24, §13.11, §14.2).

## M4 - templates and providers

- **M4.1 templates, versions and global defaults** (§7.2, §7.28).
- **M4.2 provider framework and script runner** (§7.3.1, §7.3.4).
- **M4.3 OpenTofu runner, state backend and state encryption** (§7.3.2, §7.33.1).
- **M4.4 reconciliation and needs attention** (§7.1.4, §7.34.3).
- **M4.5 Docker provider example** (§7.3.5) with bats tests and an e2e job.
- **M4.6 OpenTofu Docker example module and e2e job.**
- **M4.7 OpenTofu volume and snapshot modes** (§7.3.2): the volume, snapshot and catalog folders and `tidepool.json`, in the runner and the OpenTofu Docker example (#110).

## M5 - agent and server lifecycle basics

- **M5.1 PKI, join tokens and agent enrollment** (§7.4.4, §8.7.1).
- **M5.2 agent tunnel** (§7.6.2).
- **M5.3 agent bootstrap, heartbeat and progress log** (§7.4, §7.6).
- **M5.4 spawn flow and server API and CLI** (§7.1, §7.4, §13.2): create, start, stop, terminate, list, info.
- **M5.4b servers UI** (§7.24, §14.2, §14.3): the servers pages and their Playwright coverage (#135).
- **M5.5 agent download and self-upgrade** (§7.6.4).
- **M5.6 OIDC issuer** (§7.19.3).

## M6 - gateway and recording

- **M6.1 SSH gateway and certificate hop** (§7.11.1, §7.11.3, §7.11.4).
- **M6.2 addressing, interactive menu and connect behavior** (§7.1.3, §7.11.2).
- **M6.3 session recording and playback** (§7.15).
- **M6.4 web terminal** (§7.14).
- **M6.5 mosh through the gateway** (§7.13).
- **M6.6 session limits and forwarding policy** (§7.11.4, §7.11.6).
- **M6.7 direct SSH and mosh through the agent** (§7.12, §7.13.4).
- **M6.8 Docker end-to-end suite**: create, connect, record, stop and start (`test/e2e`, `mise run e2e`); M7.1 adds stop on idle and M8.1 recreate with volumes.
- **M6.9 gateway host key checks for servers** (§7.11.7, §13.2): the agent reports its sshd host keys at bootstrap and on change, Tidepool pins them, and the gateway verifies the key of every server it connects to. Done when a connection to a server presenting an unpinned key is refused, audited and shown on "Needs attention" until an admin accepts the key, and a key change the agent reports is accepted with an audit entry.
- **M6.10 scp and sftp file names and sizes** (§7.11.4, §7.15, #169): scp and sftp sessions list each file's path, direction, size and outcome as session metadata, never contents, parsed with bounded memory. Done when the session detail in the API and UI lists the files, and a transfer that stops speaking its protocol is marked incomplete and recorded from there under a recording policy.
- **M6.11 ProxyJump and ssh-config** (§7.11.2, §7.11.4, §13.2, #170): `ssh -J gateway brave-otter` reaches the server through a nested gateway connection where the same key authenticates again, and `tidepool ssh-config` prints or writes Host entries with ProxyJump and HostKeyAlias. Done when a real OpenSSH client reaches a server with `-J` and the generated config, under the same access rules, connect modes, audit, recording and limits as a direct connection, and other destinations still follow the forwarding policy.
- **M6.12 the agent runs sshd, and the base server image** (§7.3.5, §7.6.1, #181): where no service manager runs, the agent starts sshd once it trusts the SSH CA, keeps it running, and installs it when missing; `ghcr.io/josegonzalez/tidepool-base` ships the agent and sshd for prebaked Docker images. Done when the Docker example's prebaked and mounted agents get a running sshd and the end-to-end suite runs on the shipped image.

## M7 - lifecycle policy

- **M7.1 activity signals, idle and lifetime actions** (§7.7).
- **M7.2 pausing and extending** (§7.8).
- **M7.3 warnings and in-session notices** (§7.22).
- **M7.4 quotas and cost** (§7.21).
- **M7.5 warm pools** (§7.5).
- **M7.6 failure handling** (§7.34): cleanup jobs, provider outages.

## M8 - storage

- **M8.1 volumes, data volumes and block homes** (§7.9.1 to §7.9.4).
- **M8.2 sync home mode** (§7.9.5).
- **M8.3 network home mode and examples** (§7.9.6).
- **M8.4 home seeding** (§7.9.2.1).
- **M8.5 snapshots, cloning and expiry** (§7.29).
- **M8.6 offboarding** (§7.26.2).

## M9 - recordings at scale

- **M9.1 archive, rehydrate, retention and disk reserve** (§7.16).
- **M9.2 recording search** (§7.30.1).
- **M9.3 export bundles and legal hold** (§7.30.3, §7.30.4).
- **M9.4 live view, join approvals and silent watching** (§7.17.2).
- **M9.5 recording retention per template and host profile** (§7.16, §7.2, §7.25.1): `recording_retention` on templates and host profiles, the `retention.recordings.floor` minimums, and the values stored with each recording. Done when a recording follows the retention of the template or profile it was made under, a value below the floor is refused, and legal hold still stops every deletion.

## M10 - previews, secrets, setup and jobs

- **M10.1 HTTP previews** (§7.18).
- **M10.2 TCP forwarding** (§7.18.3).
- **M10.3 secrets** (§7.19).
- **M10.4 dotfiles, repo clone and devcontainers** (§7.20).
- **M10.5 non-interactive jobs** (§7.31).
- **M10.6 sharing** (§7.17.1).

## M11 - registered hosts

- **M11.1 host profiles, enrollment and labels** (§7.35.1, §7.35.2, §7.35.8).
- **M11.2 logins, accounts, sudo and enforcement** (§7.35.3, §7.35.4).
- **M11.3 standing grants and just-in-time requests** (§7.35.5, §7.35.6).
- **M11.4 break-glass and reviews** (§7.35.7).
- **M11.5 health and deregistration** (§7.35.10, §7.35.11).
- **M11.6 hosts and access UI** (§14.7 to §14.9).
- **M11.7 registered hosts end-to-end suite.**
- **M11.8 gateway host key checks for hosts** (§7.11.7, §7.35.1, §13.13, §14.6): agent-reported keys pinned at enrollment, pasted or first-use keys for agentless hosts, mismatches blocked, audited, alerted and shown on "Needs attention". Done when an agentless host with a pasted key connects, a changed key blocks it until an admin accepts the new key or deregisters it, and a first-use key waits for an admin.
- **M11.9 agent relays** (§7.35.12, §7.6, §7.10, §14.7): relay hosts, relay selectors on hosts and profiles, forwarding only to assigned addresses, relay health on the hosts list. Done when an agentless host in a network the control server can't reach is connected to and recorded through a relay agent, a host whose relay is down is shown unreachable, and a relay refuses any address that isn't assigned to it.
- **M11.10 cloud host discovery** (§7.3.1, §7.35.13, §7.25.1, §14.12): the provider `discover` mode, discovery sources in the database and the configuration file, scheduled runs, gone hosts and their grace period. Done when a source registers matching instances as agentless hosts with mapped labels, marks vanished ones gone and deregisters them after the grace, and audits every run, addition and removal.
- **M11.11 injected credentials for agentless hosts** (§7.19.5, §7.35.2, §7.35.3, §8.7.2): the profile's login to secret ref mapping, fetched by the gateway for each login and held in memory only. Done when a login to a host that doesn't trust the CA succeeds with a credential from the secret store, the audit entry names the ref and no log, recording or response holds the value, and the UI marks the profile and its hosts.

## M12 - integrations, backups and examples

- **M12.1 webhooks, Slack/Discord and email** (§7.22, §7.32).
- **M12.2 backups and replication** (§7.33.2, §15.7).
- **M12.3 DigitalOcean and AWS examples** (§7.3.3).
- **M12.4 Incus example and e2e job.**
- **M12.5 OrbStack examples** (local, remote Mac, Docker).
- **M12.6 user documentation and local quick start** (§15).
- **M12.7 external KMS for keys** (§8.7.3, §7.25.1, §15.7): `keys.kms` for AWS KMS, GCP KMS, Azure Key Vault and Vault Transit, wrapped key files, and `tidepool keys wrap` and `unwrap`. Done when a server started with `keys.kms` runs from files that hold only wrapped keys, refuses plain ones, and a restore works with the KMS and the wrapped files alone.
- **M12.8 tidepool connect and the CLI audit** (§7.23, §7.11.2, §7.13.2): `tidepool connect <server>` and `tidepool connect --mosh <server>` through the gateway, and an audit of §7.23 against the CLI. Done when both reach a server by name, id or `<owner>+<name>` with the user's own ssh and mosh.
