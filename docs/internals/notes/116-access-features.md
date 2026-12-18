# #116 Host keys, relays, discovery, retention, KMS and injected credentials

## What the PRD said

The gateway verified nothing about the SSH host key of the servers and hosts it connected to (§7.11.3). Agentless hosts were reached directly by address only (§7.35.1), and registered hosts were enrolled one at a time. Recording retention was one global setting (§7.16). The keys in `/data/keys` were plain files (§8.7, §15.7). Tidepool never held secret values except through a store's stored credential (§7.19.1, §7.19.4), and agentless hosts had to trust Tidepool's SSH CA (§7.35.1, §7.35.3).

## What was done

The PRD now describes six access features, as the user chose them.

Host key checks (new §7.11.7, with §7.11.3, §7.35.1, §7.35.10, §7.6.1, §8.7.1, §8.7.2, §10.1 `host_keys`, §13.2, §13.8, §13.12, §13.13, §14.6, §14.7): the gateway pins and verifies the host key of every server and host. Agents report their keys over their authenticated connection and later changes are accepted with an audit entry. Agentless hosts get a pasted key or one accepted on first connection. A mismatch blocks connections, is audited, alerts admins and sits on "Needs attention" until an admin accepts the key or deregisters the host.

Relays (new §7.35.12, with §7.6, §7.10, §7.35.1, §7.35.2, §7.35.10, §10.1, §13.13, §14.7, §14.9): an admin marks an agent-enrolled host as a relay, and agentless hosts choose a relay by a label selector on the host or the profile. Relays forward only to the addresses assigned to them, recording stays on the gateway, relay health shows on the hosts list and changes are audited.

Discovery (new §7.35.13, with the `discover` row of §7.3.1, §7.25.1 `discovery`, `discovery_sources` and the config-wins paragraph, §10.1 `discovery_sources` and `discovery_runs`, §13.13, new §14.12): sources with a provider, tag filter, profile, label mapping, optional relay selector and schedule register matching instances as agentless hosts, mark vanished ones gone and deregister them after a grace period.

Recording retention (§7.16, §7.2, §7.35.2, §7.25.1, §10.1 `recordings`): templates and host profiles set `recording_retention`, `retention.recordings.floor` sets minimums, and the values in force when a session starts are stored with its recording.

External KMS (new §8.7.3, with §7.25.1 `keys.kms`, §7.25.2, §9, §15.7): `keys.kms` wraps the keys in `/data/keys` with AWS KMS, GCP KMS, Azure Key Vault or Vault Transit, and `tidepool keys wrap` and `unwrap` convert existing keys.

Injected credentials (new §7.19.5, with §7.19.1, §7.35.2, §7.35.3, §8.7.1, §8.7.2, §10.1 `secret_refs` and `sessions`): a host profile maps mapped logins to secret refs that the gateway fetches for each login and holds in memory only.

Three new trade-off callouts are in §7.11.7, §7.19.5 and §7.35.13 and in the §16 index. The plan items are M6.9, M9.5, M11.8 to M11.11 and M12.7, each unticked in `IMPLEMENTATION-STATUS.md`.

## Why

The user asked for these features in #116 and chose the behavior in each case. TCP service targets, brokered service credentials and native OIDC sign-in stay out of v1 (§18). Where the user's answers left a default or detail open, the simplest consistent choice was made and is listed below for the user to confirm.

## Decided by the user (2026-12-17)

- **First-use host keys are held until an admin accepts them**, also for discovered hosts without a provider key.
- **Relays carry SSH only.** Mosh and previews are not offered for relayed hosts.
- **Discovery** runs every 1 hour by default, deregisters hosts after 24 hours of absence (`discovery.gone_grace`), and supports script providers only; OpenTofu module providers do not support `discover` for now.
- **With `keys.kms` set, the key directory may be backed up with the database.**

## Decisions to confirm

The rest are the lead's defaults and can be revisited. The user's decisions above stand, including where the items below elaborate them.

- **Agent-reported key changes replace the pinned keys.** The first report (bootstrap or enrollment) replaces anything pinned before, and later reports replace the set. A key the provider reports for a discovered host that differs from the pinned one is a mismatch an admin must accept, since only an agent's own report is accepted automatically.
- **Host key checks also cover servers whose agent has not reported keys yet**: such a server is refused until it reports or an admin accepts the key.
- **Relay choice.** The host's own relay selector wins over its profile's. A relay is any relay host whose labels include every label of the selector, and the gateway uses the healthy one first by name and falls back to the next.
- **Relay changes affect hosts at once.** Unmarking or deregistering a relay, or relabeling it, leaves its hosts unreachable until another relay matches, after a confirmation that lists them.
- **Discovery details.** The tag filter matches a key and a value or `*`. The label mapping is label name from tag name. The schedule is an interval or cron expression. `discovery.gone_grace` is one global value. A failed run changes nothing. Hosts are named after the instance name (or id), with 6 characters of the id added on a clash. An instance whose address another host already has is skipped. Deleting a source keeps its hosts as ordinary agentless hosts. The address is the private one when there is one. Only admins manage sources.
- **Retention floor.** `retention.recordings.floor` has only `local` and `archive` (the two deletion times), is off by default, and is applied again when a deletion is due, so raising it protects recordings made earlier. A value below it is refused when a template or profile is saved. The stored values are per recording in seconds (`archive_after`, `local_retention`, `archive_retention`).
- **Retention for defaults.** `recording_retention` is a template-only field and a profile field, not part of the `defaults` block, so each unset value inherits from `retention.recordings`.
- **KMS details.** Credentials for the KMS come from the server's environment and never from the config. The server refuses to start, naming the file, when `keys.kms` is set and a key file is plain, when a file is wrapped and `keys.kms` is unset or names another key, and when the KMS is unreachable after retrying for a minute. `keys wrap` and `keys unwrap` run with the server stopped. `keys.kms` does not reload. Changing the KMS key is an unwrap and a wrap. `TIDEPOOL_TOFU_STATE_KEY` is read from the environment as before and is not wrapped.
- **Injected credentials.** The profile's mapping says per login whether the secret is a private key or a password. A login the profile does not map still uses a certificate. The gateway fetches the secret with the OIDC identity token of §7.19.3 carrying the user, host profile and host as claims. The secret ref gets the target kind `gateway` and the owner kind `host_profile`, and the session row stores the ref id used.
- **Plan numbering.** The new items take the next free numbers in their milestones (M6.9, M9.5, M11.8 to M11.11, M12.7) so no existing item is renumbered, even though M11.7 (the end-to-end suite) now comes before four feature items.
