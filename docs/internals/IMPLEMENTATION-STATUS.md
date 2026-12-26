# Implementation status

Tick an item in the PR that completes it. Items match `IMPLEMENTATION-PLAN.md`.

## M0 - scaffold

- [x] M0.1 binary, tooling and CI
- [x] M0.2 packaging and release

## M1 - core

- [x] M1.1 configuration
- [x] M1.2 store and migrations
- [x] M1.3 job queue and clock
- [x] M1.4 HTTP server
- [x] M1.5 audit log
- [x] M1.6 users, sessions and sign-in
- [x] M1.7 API tokens, groups and permission sets
- [x] M1.8 linking built-in accounts to proxy identities (#99)

## M2 - design review

- [x] M2.1 design decisions

## M3 - UI shell

- [x] M3.1 layout, theme and asset pipeline
- [x] M3.2 sign-in and account pages
- [x] M3.3 admin pages
- [x] M3.4 activity feed and live updates

## M4 - templates and providers

- [x] M4.1 templates, versions and global defaults
- [x] M4.2 provider framework and script runner
- [x] M4.3 OpenTofu runner, state backend and state encryption
- [x] M4.4 reconciliation and needs attention
- [x] M4.5 Docker provider example
- [x] M4.6 OpenTofu Docker example module
- [x] M4.7 OpenTofu volume and snapshot modes

## M5 - agent and server lifecycle basics

- [x] M5.1 PKI, join tokens and agent enrollment
- [x] M5.2 agent tunnel
- [x] M5.3 agent bootstrap, heartbeat and progress log
- [x] M5.4 spawn flow and server API and CLI
- [x] M5.4b servers UI
- [x] M5.4c live server stream (#139)
- [x] M5.5 agent download and self-upgrade
- [x] M5.6 OIDC issuer
- [x] M5.7 key rotation

## M6 - gateway and recording

- [x] M6.1 SSH gateway and certificate hop
- [x] M6.2 addressing, interactive menu and connect behavior
- [x] M6.3 session recording and playback
- [x] M6.4 web terminal
- [x] M6.5 mosh through the gateway
- [x] M6.6 session limits and forwarding policy
- [x] M6.7 direct SSH and mosh through the agent
- [x] M6.8 Docker end-to-end suite
- [x] M6.9 gateway host key checks for servers
- [x] M6.10 scp and sftp file names and sizes
- [x] M6.11 ProxyJump and ssh-config
- [x] M6.12 the agent runs sshd, and the base server image

## M7 - lifecycle policy

- [x] M7.1 activity signals, idle and lifetime actions
- [x] M7.2 pausing and extending
- [x] M7.3 warnings and in-session notices
- [x] M7.4 quotas and cost
- [x] M7.5 warm pools
- [x] M7.6 failure handling

## M8 - storage

- [x] M8.1 volumes, data volumes and block homes
- [x] M8.2 sync home mode
- [x] M8.3 network home mode and examples
- [x] M8.4 home seeding
- [x] M8.4.1 the user's chosen login shell (#214)
- [x] M8.5 snapshots, cloning and expiry
- [x] M8.5.1 snapshots of sync homes (#215)
- [x] M8.6 offboarding

## M9 - recordings at scale

- [x] M9.1 archive, rehydrate, retention and disk reserve
- [x] M9.2 recording search
- [x] M9.3 export bundles and legal hold
- [x] M9.4 live view, join approvals and silent watching
- [x] M9.5 recording retention per template and host profile (host profiles take it with M11, §7.35.2)

## M10 - previews, secrets, setup and jobs

- [x] M10.1 HTTP previews
- [x] M10.2 TCP forwarding
- [x] M10.3 secrets
- [x] M10.3.1 stored-credential secret store fallback (#240)
- [x] M10.3.2 refresh a server's secrets without a restart (#241)
- [x] M10.4 dotfiles, repo clone and devcontainers
- [x] M10.4.1 sessions inside the devcontainer and the host shell (#260)
- [x] M10.4.2 port forwarding and previews into the devcontainer (#260)
- [x] M10.4.3 SSH agent forwarding into the devcontainer (#290)
- [x] M10.5 non-interactive jobs
- [x] M10.6 sharing

## M11 - registered hosts

- [x] M11.1 host profiles, enrollment and labels
- [x] M11.2 logins, accounts, sudo and enforcement
- [x] M11.2.1 direct logins to registered hosts (#303)
- [x] M11.3 standing grants and just-in-time requests
- [x] M11.4 break-glass and reviews
- [x] M11.5 health and deregistration
- [x] M11.6 hosts and access UI
- [ ] M11.7 registered hosts end-to-end suite
- [x] M11.8 gateway host key checks for hosts
- [ ] M11.9 agent relays
- [ ] M11.10 cloud host discovery
- [ ] M11.11 injected credentials for agentless hosts

## M12 - integrations, backups and examples

- [ ] M12.1 webhooks, Slack/Discord and email
- [ ] M12.2 backups and replication
- [ ] M12.3 DigitalOcean and AWS examples
- [ ] M12.4 Incus example and e2e job
- [ ] M12.5 OrbStack examples
- [ ] M12.6 user documentation and local quick start
- [ ] M12.7 external KMS for keys
- [x] M12.8 tidepool connect and the CLI audit
- [x] M12.9 tidepool login and logout
